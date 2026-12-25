package infer

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"

	"github.com/yaklang/opentivec/vec"
)

// CurrentClassifierModelVersion is the schema version for ClassifierModel JSON files.
const CurrentClassifierModelVersion = 1

// ClassifierFeatureSpaceV1 identifies the 128-dimensional Matryoshka entity vector feature layout.
const ClassifierFeatureSpaceV1 = "evec128.v1"

// ClassifierNumClasses is the number of canonical visitor entity classes.
const ClassifierNumClasses = 7

// ClassifierModel is the JSON-serializable, immutable artifact for read-only 7-class visitor classification.
type ClassifierModel struct {
	Version      int                                       `json:"version"`
	FeatureSpace string                                    `json:"feature_space"`
	Labels       [ClassifierNumClasses]vec.EntityType      `json:"labels"`
	Bias         [ClassifierNumClasses]float32             `json:"bias"`
	Weights      [ClassifierNumClasses][vec.Dim128]float32 `json:"weights"`
	Learned      bool                                      `json:"learned"`
}

// UnmarshalJSON decodes a model and requires labels, bias and weights of the exact dimensions.
// Models that are not learned may omit all three to select the built-in priors.
func (m *ClassifierModel) UnmarshalJSON(data []byte) error {
	if string(data) == "null" {
		return nil
	}
	type fields ClassifierModel
	var out ClassifierModel
	// encoding/json silently pads or truncates arrays, so decode slices.
	wire := struct {
		*fields
		Labels  []vec.EntityType `json:"labels"`
		Bias    []float32        `json:"bias"`
		Weights [][]float32      `json:"weights"`
	}{fields: (*fields)(&out)}
	if err := json.Unmarshal(data, &wire); err != nil {
		return err
	}
	if out.Learned || wire.Labels != nil || wire.Bias != nil || wire.Weights != nil {
		if len(wire.Labels) != ClassifierNumClasses ||
			len(wire.Bias) != ClassifierNumClasses ||
			len(wire.Weights) != ClassifierNumClasses {
			return fmt.Errorf("infer: classifier model requires %d labels, biases and weight rows (got %d, %d and %d)",
				ClassifierNumClasses, len(wire.Labels), len(wire.Bias), len(wire.Weights))
		}
		out.Labels = [ClassifierNumClasses]vec.EntityType(wire.Labels)
		out.Bias = [ClassifierNumClasses]float32(wire.Bias)
		for c, row := range wire.Weights {
			if len(row) != vec.Dim128 {
				return fmt.Errorf("infer: classifier model requires %d weights for class %d (got %d)", vec.Dim128, c, len(row))
			}
			out.Weights[c] = [vec.Dim128]float32(row)
		}
	}
	*m = out
	return nil
}

// Classifier is an immutable, lock-free 7-class Softmax classifier over vec.EVec128.
type Classifier struct {
	labels  [ClassifierNumClasses]vec.EntityType
	bias    [ClassifierNumClasses]float32
	weights [ClassifierNumClasses][vec.Dim128]float32
	learned bool
	digest  string
}

// NewDefaultClassifier returns an immutable Classifier initialized with calibrated zero-shot priors.
func NewDefaultClassifier() *Classifier {
	labels, bias, weights := vec.DefaultClassifierPriors()
	c := &Classifier{
		labels:  labels,
		bias:    bias,
		weights: weights,
		learned: false,
	}
	c.digest = computeClassifierDigest(c)
	return c
}

// NewClassifier validates a ClassifierModel (version, feature-space constraint, canonical labels,
// and finite parameters) and compiles an immutable Classifier.
func NewClassifier(model ClassifierModel) (*Classifier, error) {
	if model.Version != 0 && model.Version != CurrentClassifierModelVersion {
		return nil, fmt.Errorf("infer: unsupported classifier model version %d", model.Version)
	}
	if model.FeatureSpace != "" && model.FeatureSpace != ClassifierFeatureSpaceV1 {
		return nil, fmt.Errorf("infer: unsupported classifier feature space %q (want %q)",
			model.FeatureSpace, ClassifierFeatureSpaceV1)
	}
	canonical, priorBias, priorWeights := vec.DefaultClassifierPriors()

	var zeroLabels [ClassifierNumClasses]vec.EntityType
	if model.Labels == zeroLabels {
		if model.Learned {
			return nil, errors.New("infer: learned classifier model requires explicit canonical labels")
		}
		c := &Classifier{
			labels:  canonical,
			bias:    priorBias,
			weights: priorWeights,
			learned: false,
		}
		c.digest = computeClassifierDigest(c)
		return c, nil
	}
	if model.Labels != canonical {
		return nil, errors.New("infer: classifier label layout does not match canonical EntityType order")
	}

	for c := range ClassifierNumClasses {
		if math.IsNaN(float64(model.Bias[c])) || math.IsInf(float64(model.Bias[c]), 0) {
			return nil, fmt.Errorf("infer: invalid classifier bias for class %d", c)
		}
		for d := range vec.Dim128 {
			w := float64(model.Weights[c][d])
			if math.IsNaN(w) || math.IsInf(w, 0) {
				return nil, fmt.Errorf("infer: invalid classifier weight at [%d][%d]", c, d)
			}
		}
	}

	c := &Classifier{
		labels:  canonical,
		bias:    model.Bias,
		weights: model.Weights,
		learned: model.Learned,
	}
	c.digest = computeClassifierDigest(c)
	return c, nil
}

// ParseClassifier deserializes a JSON ClassifierModel payload into an immutable Classifier.
func ParseClassifier(data []byte) (*Classifier, error) {
	var model ClassifierModel
	if err := json.Unmarshal(data, &model); err != nil {
		return nil, err
	}
	return NewClassifier(model)
}

// LoadClassifier reads a JSON ClassifierModel file from path and compiles an immutable Classifier.
func LoadClassifier(path string) (*Classifier, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return ParseClassifier(raw)
}

// SaveClassifier writes model as formatted JSON to path with canonical Version and FeatureSpace.
func SaveClassifier(path string, model ClassifierModel) error {
	classifier, err := NewClassifier(model)
	if err != nil {
		return err
	}
	raw, err := json.MarshalIndent(classifier.Model(), "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	return os.WriteFile(path, raw, 0o644)
}

// Learned reports whether offline-trained weights are active (false indicates built-in priors).
func (c *Classifier) Learned() bool {
	if c == nil {
		return false
	}
	return c.learned
}

// Digest returns the deterministic SHA-256 hex digest of the classifier's active parameters.
func (c *Classifier) Digest() string {
	if c == nil {
		return ""
	}
	return c.digest
}

// Model exports a serializable copy of the compiled ClassifierModel.
func (c *Classifier) Model() ClassifierModel {
	if c == nil {
		def := NewDefaultClassifier()
		return def.Model()
	}
	return ClassifierModel{
		Version:      CurrentClassifierModelVersion,
		FeatureSpace: ClassifierFeatureSpaceV1,
		Labels:       c.labels,
		Bias:         c.bias,
		Weights:      c.weights,
		Learned:      c.learned,
	}
}

// PredictLabel returns the highest-probability EntityType and its confidence.
// Performs zero heap allocations.
func (c *Classifier) PredictLabel(v vec.EVec128) (vec.EntityType, float32) {
	probs := c.softmax(v)
	bestIdx := 0
	bestProb := probs[0]
	for k := 1; k < ClassifierNumClasses; k++ {
		if probs[k] > bestProb {
			bestProb = probs[k]
			bestIdx = k
		}
	}
	return c.labels[bestIdx], bestProb
}

// Predict returns the predicted EntityType, its confidence, and the full class probability map.
func (c *Classifier) Predict(v vec.EVec128) vec.Prediction {
	probs := c.softmax(v)
	scores := make(map[vec.EntityType]float32, ClassifierNumClasses)
	bestIdx := 0
	bestProb := probs[0]
	for k := range ClassifierNumClasses {
		scores[c.labels[k]] = probs[k]
		if probs[k] > bestProb {
			bestProb = probs[k]
			bestIdx = k
		}
	}
	return vec.Prediction{
		Label:      c.labels[bestIdx],
		Confidence: bestProb,
		Scores:     scores,
	}
}

func (c *Classifier) softmax(v vec.EVec128) [ClassifierNumClasses]float32 {
	var logits [ClassifierNumClasses]float32
	maxLogit := float32(-math.MaxFloat32)
	for k := range ClassifierNumClasses {
		sum := c.bias[k]
		wk := &c.weights[k]
		for j := range vec.Dim128 {
			sum += wk[j] * v[j]
		}
		logits[k] = sum
		if sum > maxLogit {
			maxLogit = sum
		}
	}

	var probs [ClassifierNumClasses]float32
	var expSum float64
	for k := range ClassifierNumClasses {
		e := math.Exp(float64(logits[k] - maxLogit))
		probs[k] = float32(e)
		expSum += e
	}
	invSum := float32(1.0 / expSum)
	for k := range ClassifierNumClasses {
		probs[k] *= invSum
	}
	return probs
}

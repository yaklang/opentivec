package train

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"math/rand/v2"
	"os"
	"time"

	"github.com/yaklang/opentivec/collect"
	"github.com/yaklang/opentivec/fingerprint"
	"github.com/yaklang/opentivec/infer"
	"github.com/yaklang/opentivec/vec"
)

const (
	defaultClassifierEpochs     = 120
	defaultClassifierLR         = 0.35
	defaultClassifierL2         = 1e-2
	defaultClassifierMinSamples = 10
)

// ClassifierRecord is one JSONL-serializable supervised training record for the 7-class entity classifier.
// Callers may supply either a pre-extracted Vector or a pure-data collect.RequestObservation plus optional Tier-2 fields.
type ClassifierRecord struct {
	Label           vec.EntityType             `json:"label"`
	Weight          float64                    `json:"weight,omitempty"`
	Vector          *vec.EVec128               `json:"vector,omitempty"`
	Observation     collect.RequestObservation `json:"observation,omitempty"`
	Features        fingerprint.Features       `json:"features,omitempty"`
	Signals         []string                   `json:"signals,omitempty"`
	ChurnCount      int                        `json:"churn_count,omitempty"`
	CadenceCV       float64                    `json:"cadence_cv,omitempty"`
	DeviceAgeSec    float64                    `json:"device_age_sec,omitempty"`
	HasDeviceCookie bool                       `json:"has_device_cookie,omitempty"`
	HasSubject      bool                       `json:"has_verified_subject,omitempty"`
	SharedNetwork   bool                       `json:"shared_network,omitempty"`
	BusyEgress      bool                       `json:"busy_egress,omitempty"`
	TwinSplit       bool                       `json:"twin_split,omitempty"`
	BrowserTimezone string                     `json:"browser_timezone,omitempty"`
	BrowserLang     string                     `json:"browser_lang,omitempty"`
}

// ClassifierSample holds a resolved EVec128 vector, verified EntityType label, and sample weight.
type ClassifierSample struct {
	Vector vec.EVec128
	Label  vec.EntityType
	Weight float64
}

// LoadClassifierSamples reads line-delimited JSON ClassifierRecord entries from path.
func LoadClassifierSamples(path string) ([]ClassifierSample, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return ReadClassifierSamples(f)
}

// ReadClassifierSamples streams line-delimited JSON ClassifierRecord entries from r and
// encodes each into an EVec128 ClassifierSample without requiring *http.Request.
func ReadClassifierSamples(r io.Reader) ([]ClassifierSample, error) {
	canonical, _, _ := vec.DefaultClassifierPriors()
	validLabel := make(map[vec.EntityType]bool, len(canonical))
	for _, lbl := range canonical {
		validLabel[lbl] = true
	}

	scanner := bufio.NewScanner(r)
	buf := make([]byte, 64*1024)
	scanner.Buffer(buf, 4*1024*1024)

	var out []ClassifierSample
	lineNo := 0
	for scanner.Scan() {
		lineNo++
		line := bytes.TrimSpace(scanner.Bytes())
		if len(line) == 0 {
			continue
		}
		// Decode the wire vector as a slice. encoding/json silently pads
		// or truncates arrays before we can check the feature dimension.
		var rec struct {
			ClassifierRecord
			Vector []float32 `json:"vector"`
		}
		if err := json.Unmarshal(line, &rec); err != nil {
			return nil, fmt.Errorf("train: classifier line %d: %w", lineNo, err)
		}
		if !validLabel[rec.Label] {
			return nil, fmt.Errorf("train: classifier line %d: unknown label %q", lineNo, rec.Label)
		}
		var v vec.EVec128
		if rec.Vector != nil {
			if len(rec.Vector) != vec.Dim128 {
				return nil, fmt.Errorf("train: classifier line %d: got %d vector elements, want %d", lineNo, len(rec.Vector), vec.Dim128)
			}
			v = vec.EVec128(rec.Vector)
		} else {
			if rec.Observation.IsEmpty() {
				return nil, fmt.Errorf("train: classifier line %d: missing observation or vector", lineNo)
			}
			v = vec.Extract128(vec.Input{
				Observation:        rec.Observation,
				Features:           rec.Features,
				Signals:            rec.Signals,
				ChurnCount:         rec.ChurnCount,
				CadenceCV:          rec.CadenceCV,
				DeviceAge:          time.Duration(rec.DeviceAgeSec * float64(time.Second)),
				HasDeviceCookie:    rec.HasDeviceCookie,
				HasVerifiedSubject: rec.HasSubject,
				SharedNetwork:      rec.SharedNetwork,
				BusyEgress:         rec.BusyEgress,
				TwinSplit:          rec.TwinSplit,
				BrowserTimezone:    rec.BrowserTimezone,
				BrowserLang:        rec.BrowserLang,
			})
		}
		w := positiveOr(rec.Weight, 1.0)
		out = append(out, ClassifierSample{
			Vector: v,
			Label:  rec.Label,
			Weight: w,
		})
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

// ClassifierGateVerdict records offline accuracy comparison against built-in priors.
type ClassifierGateVerdict struct {
	Admitted          bool    `json:"admitted"`
	Reason            string  `json:"reason"`
	CandidateAccuracy float64 `json:"candidate_accuracy"`
	BaselineAccuracy  float64 `json:"baseline_accuracy"`
}

// ClassifierTrainConfig configures offline prior-anchored Softmax classifier training.
type ClassifierTrainConfig struct {
	Epochs       int
	LearningRate float64
	L2           float64
	MinSamples   int
}

// ClassifierTrainReport bundles the exported infer.ClassifierModel and evaluation summary.
type ClassifierTrainReport struct {
	Model             infer.ClassifierModel  `json:"model"`
	Gate              ClassifierGateVerdict  `json:"gate"`
	Samples           int                    `json:"samples"`
	TrainingSamples   int                    `json:"training_samples"`
	ValidationSamples int                    `json:"validation_samples"`
	ClassCounts       map[vec.EntityType]int `json:"class_counts"`
}

// EvaluateClassifier computes weighted classification accuracy over samples.
func EvaluateClassifier(samples []ClassifierSample, clf *infer.Classifier) float64 {
	if len(samples) == 0 || clf == nil {
		return 0
	}
	var correctW, totalW float64
	for _, s := range samples {
		w := positiveOr(s.Weight, 1.0)
		totalW += w
		pred, _ := clf.PredictLabel(s.Vector)
		if pred == s.Label {
			correctW += w
		}
	}
	if totalW == 0 || !finite(totalW) {
		return 0
	}
	return correctW / totalW
}

// Classifier records have no entity key. Shuffle indices within each label
// using a fixed seed, keeping at least one training example per class.
func classifierSplit(samples []ClassifierSample, labelIdx map[vec.EntityType]int) (fit []int, holdout []ClassifierSample) {
	var groups [infer.ClassifierNumClasses][]int
	for i := range samples {
		k := labelIdx[samples[i].Label]
		groups[k] = append(groups[k], i)
	}
	rng := rand.New(rand.NewPCG(DefaultSplitSeed, 0))
	for _, indices := range groups {
		rng.Shuffle(len(indices), func(i, j int) { indices[i], indices[j] = indices[j], indices[i] })
		n := 0
		if len(indices) > 1 {
			n = max(1, int(float64(len(indices))*DefaultValidationRatio))
		}
		for _, i := range indices[:n] {
			holdout = append(holdout, samples[i])
		}
		fit = append(fit, indices[n:]...)
	}
	return fit, holdout
}

// TrainClassifier trains a 7-class Softmax ClassifierModel from independent labeled samples,
// anchoring L2 regularization toward built-in domain priors so unobserved dimensions preserve
// zero-shot classification safety. Only held-out samples determine admission.
func TrainClassifier(samples []ClassifierSample, cfg ClassifierTrainConfig) (*ClassifierTrainReport, error) {
	epochs := cfg.Epochs
	if epochs <= 0 {
		epochs = defaultClassifierEpochs
	}
	lr := positiveOr(cfg.LearningRate, defaultClassifierLR)
	l2 := positiveOr(cfg.L2, defaultClassifierL2)
	minSamples := cfg.MinSamples
	if minSamples <= 0 {
		minSamples = defaultClassifierMinSamples
	}

	canonical, priorBias, priorWeights := vec.DefaultClassifierPriors()
	labelIdx := make(map[vec.EntityType]int, len(canonical))
	for i, lbl := range canonical {
		labelIdx[lbl] = i
	}

	classCounts := make(map[vec.EntityType]int, len(canonical))
	for _, s := range samples {
		if _, ok := labelIdx[s.Label]; !ok {
			return nil, fmt.Errorf("train: unknown entity label %q", s.Label)
		}
		for _, v := range s.Vector {
			if !finite(float64(v)) {
				return nil, fmt.Errorf("train: non-finite classifier input")
			}
		}
		classCounts[s.Label]++
	}

	fit, holdout := classifierSplit(samples, labelIdx)
	var totalWeight float64
	for _, i := range fit {
		totalWeight += positiveOr(samples[i].Weight, 1)
	}
	baseline := infer.NewDefaultClassifier()
	baseAcc := EvaluateClassifier(holdout, baseline)
	report := &ClassifierTrainReport{
		Model:             baseline.Model(),
		Samples:           len(samples),
		TrainingSamples:   len(fit),
		ValidationSamples: len(holdout),
		ClassCounts:       classCounts,
	}

	if len(fit) < minSamples || len(holdout) == 0 || !finite(totalWeight) {
		report.Gate = ClassifierGateVerdict{
			Admitted:          false,
			Reason:            "insufficient_samples",
			CandidateAccuracy: baseAcc,
			BaselineAccuracy:  baseAcc,
		}
		return report, nil
	}

	weights := priorWeights
	bias := priorBias

	for ep := range epochs {
		var gradW [infer.ClassifierNumClasses][vec.Dim128]float64
		var gradB [infer.ClassifierNumClasses]float64

		for _, i := range fit {
			s := &samples[i]
			target := labelIdx[s.Label]
			w := positiveOr(s.Weight, 1.0)
			normW := w / totalWeight

			var logits [infer.ClassifierNumClasses]float64
			maxL := -math.MaxFloat64
			for k := range infer.ClassifierNumClasses {
				sum := float64(bias[k])
				for j := range vec.Dim128 {
					sum += float64(weights[k][j]) * float64(s.Vector[j])
				}
				logits[k] = sum
				if sum > maxL {
					maxL = sum
				}
			}
			var probs [infer.ClassifierNumClasses]float64
			var expSum float64
			for k := range infer.ClassifierNumClasses {
				e := math.Exp(logits[k] - maxL)
				probs[k] = e
				expSum += e
			}
			for k := range infer.ClassifierNumClasses {
				p := probs[k] / expSum
				diff := p
				if k == target {
					diff -= 1.0
				}
				g := diff * normW
				gradB[k] += g
				for j := range vec.Dim128 {
					if s.Vector[j] != 0 {
						gradW[k][j] += g * float64(s.Vector[j])
					}
				}
			}
		}

		step := lr / (1.0 + 0.005*float64(ep))
		for k := range infer.ClassifierNumClasses {
			gb := gradB[k] + l2*float64(bias[k]-priorBias[k])
			bias[k] = float32(float64(bias[k]) - step*gb)
			for j := range vec.Dim128 {
				gw := gradW[k][j] + l2*float64(weights[k][j]-priorWeights[k][j])
				weights[k][j] = float32(float64(weights[k][j]) - step*gw)
			}
		}
	}

	candModel := infer.ClassifierModel{
		Version:      infer.CurrentClassifierModelVersion,
		FeatureSpace: infer.ClassifierFeatureSpaceV1,
		Labels:       canonical,
		Bias:         bias,
		Weights:      weights,
		Learned:      true,
	}
	candClf, err := infer.NewClassifier(candModel)
	if err != nil {
		return nil, err
	}
	candAcc := EvaluateClassifier(holdout, candClf)

	if candAcc+1e-6 < baseAcc {
		report.Gate = ClassifierGateVerdict{
			Admitted:          false,
			Reason:            "accuracy_regression",
			CandidateAccuracy: candAcc,
			BaselineAccuracy:  baseAcc,
		}
		return report, nil
	}

	report.Gate = ClassifierGateVerdict{
		Admitted:          true,
		Reason:            "admitted",
		CandidateAccuracy: candAcc,
		BaselineAccuracy:  baseAcc,
	}
	report.Model = candClf.Model()
	return report, nil
}

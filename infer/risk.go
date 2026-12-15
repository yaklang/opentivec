package infer

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
)

// CurrentRiskModelVersion is the schema version for RiskModel JSON files.
const CurrentRiskModelVersion = 1

// RiskFeatureSpaceV1 identifies the 13-dimensional normalized entity risk feature layout.
const RiskFeatureSpaceV1 = "risk13.v1"

// RiskDim is the dimensionality of the normalized entity risk vector.
const RiskDim = 13

var (
	heuristicRiskWeights = [RiskDim]float64{
		1.5, // ChurnCount
		1.2, // CanvasNoise
		1.0, // EnvMismatch
		0.6, // FeatureMissingRate
		0.4, // LinkedAccounts
		0.3, // LinkedIPs
		0.8, // NewIdentityOnBusyIP
		2.0, // PriorBans
		1.3, // WorkerMismatch
		1.4, // ProtoTamper
		1.1, // HeaderMismatch
		1.2, // TLSMismatch
		1.0, // BotCadence
	}
	heuristicRiskBias = -2.2
)

// RiskInput holds the 13 entity-level primitives scored by RiskScorer.
// Risk scores are strictly advisory / upward-only and must never be used for allowlisting.
type RiskInput struct {
	ChurnCount          int     `json:"churn_count"`
	CanvasNoise         bool    `json:"canvas_noise"`
	EnvMismatch         bool    `json:"env_mismatch"`
	FeatureMissingRate  float64 `json:"feature_missing_rate"`
	LinkedAccounts      int     `json:"linked_accounts"`
	LinkedIPs           int     `json:"linked_ips"`
	NewIdentityOnBusyIP bool    `json:"new_identity_on_busy_ip"`
	PriorBans           int     `json:"prior_bans"`
	WorkerMismatch      bool    `json:"worker_mismatch"`
	ProtoTamper         bool    `json:"proto_tamper"`
	HeaderMismatch      bool    `json:"header_mismatch"`
	TLSMismatch         bool    `json:"tls_mismatch"`
	BotCadence          bool    `json:"bot_cadence"`
}

// RiskModel is the JSON-serializable, immutable artifact for read-only advisory risk scoring.
type RiskModel struct {
	Version      int              `json:"version"`
	FeatureSpace string           `json:"feature_space"`
	Weights      [RiskDim]float64 `json:"weights"`
	Bias         float64          `json:"bias"`
	Learned      bool             `json:"learned"`
}

// RiskScorer is an immutable, lock-free runtime executing a RiskModel.
type RiskScorer struct {
	weights [RiskDim]float64
	bias    float64
	learned bool
	digest  string
}

// NewDefaultRiskScorer returns a read-only RiskScorer using bounded upward-only heuristic priors.
func NewDefaultRiskScorer() *RiskScorer {
	r := &RiskScorer{
		weights: heuristicRiskWeights,
		bias:    heuristicRiskBias,
		learned: false,
	}
	r.digest = computeRiskDigest(r)
	return r
}

// DefaultRiskPriors returns the cold-start heuristic risk weights and bias.
func DefaultRiskPriors() ([RiskDim]float64, float64) {
	return heuristicRiskWeights, heuristicRiskBias
}

// NewRiskScorer validates a RiskModel (including its feature-space identifier) and compiles an immutable RiskScorer.
func NewRiskScorer(model RiskModel) (*RiskScorer, error) {
	if model.Version != 0 && model.Version != CurrentRiskModelVersion {
		return nil, fmt.Errorf("infer: unsupported risk model version %d", model.Version)
	}
	if model.FeatureSpace != "" && model.FeatureSpace != RiskFeatureSpaceV1 {
		return nil, fmt.Errorf("infer: unsupported risk feature space %q (want %q)", model.FeatureSpace, RiskFeatureSpaceV1)
	}
	for i, w := range model.Weights {
		if w < 0 || math.IsNaN(w) || math.IsInf(w, 0) {
			return nil, fmt.Errorf("infer: invalid risk weight at index %d", i)
		}
	}
	if math.IsNaN(model.Bias) || math.IsInf(model.Bias, 0) {
		return nil, errors.New("infer: invalid risk bias")
	}
	if !model.Learned {
		return NewDefaultRiskScorer(), nil
	}
	r := &RiskScorer{
		weights: model.Weights,
		bias:    model.Bias,
		learned: true,
	}
	r.digest = computeRiskDigest(r)
	return r, nil
}

// ParseRiskScorer deserializes a JSON RiskModel payload into an immutable RiskScorer.
func ParseRiskScorer(data []byte) (*RiskScorer, error) {
	var model RiskModel
	if err := json.Unmarshal(data, &model); err != nil {
		return nil, err
	}
	return NewRiskScorer(model)
}

// LoadRiskScorer reads a JSON RiskModel file from path and compiles an immutable RiskScorer.
func LoadRiskScorer(path string) (*RiskScorer, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return ParseRiskScorer(raw)
}

// SaveRiskModel writes model as formatted JSON to path with canonical Version and FeatureSpace.
func SaveRiskModel(path string, model RiskModel) error {
	if model.Version == 0 {
		model.Version = CurrentRiskModelVersion
	}
	if model.FeatureSpace == "" {
		model.FeatureSpace = RiskFeatureSpaceV1
	}
	raw, err := json.MarshalIndent(model, "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	return os.WriteFile(path, raw, 0o644)
}

// Learned reports whether learned logistic weights are active (false indicates heuristic baseline).
func (r *RiskScorer) Learned() bool {
	if r == nil {
		return false
	}
	return r.learned
}

// Digest returns the deterministic SHA-256 hex digest of the risk scorer's active parameters.
func (r *RiskScorer) Digest() string {
	if r == nil {
		return ""
	}
	return r.digest
}

// Model exports a serializable copy of the RiskScorer's active model.
func (r *RiskScorer) Model() RiskModel {
	if r == nil || !r.learned {
		return RiskModel{
			Version:      CurrentRiskModelVersion,
			FeatureSpace: RiskFeatureSpaceV1,
			Weights:      heuristicRiskWeights,
			Bias:         heuristicRiskBias,
			Learned:      false,
		}
	}
	return RiskModel{
		Version:      CurrentRiskModelVersion,
		FeatureSpace: RiskFeatureSpaceV1,
		Weights:      r.weights,
		Bias:         r.bias,
		Learned:      true,
	}
}

// Score computes the advisory risk probability in (0, 1) and reports whether learned parameters are active.
// Performs zero heap allocations.
func (r *RiskScorer) Score(in RiskInput) (prob float64, learned bool) {
	x := EncodeRiskVector(in)
	if r == nil || !r.learned {
		z := heuristicRiskBias
		for i := range RiskDim {
			z += heuristicRiskWeights[i] * x[i]
		}
		return sigmoid(z), false
	}
	z := r.bias
	for i := range RiskDim {
		z += r.weights[i] * x[i]
	}
	return sigmoid(z), true
}

// EncodeRiskVector normalizes RiskInput into the 13-dimensional [0, 1] feature vector with zero heap allocations.
func EncodeRiskVector(in RiskInput) [RiskDim]float64 {
	return [RiskDim]float64{
		clamp01Float(float64(in.ChurnCount) / 5.0),
		boolToFloat(in.CanvasNoise),
		boolToFloat(in.EnvMismatch),
		clamp01Float(in.FeatureMissingRate),
		clamp01Float(float64(in.LinkedAccounts) / 5.0),
		clamp01Float(float64(in.LinkedIPs) / 10.0),
		boolToFloat(in.NewIdentityOnBusyIP),
		clamp01Float(float64(in.PriorBans) / 3.0),
		boolToFloat(in.WorkerMismatch),
		boolToFloat(in.ProtoTamper),
		boolToFloat(in.HeaderMismatch),
		boolToFloat(in.TLSMismatch),
		boolToFloat(in.BotCadence),
	}
}

func clamp01Float(v float64) float64 {
	if math.IsNaN(v) || v < 0 {
		return 0
	}
	if v > 1 {
		return 1
	}
	return v
}

func boolToFloat(b bool) float64 {
	if b {
		return 1.0
	}
	return 0.0
}

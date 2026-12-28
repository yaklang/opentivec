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

const (
	// RiskFeatureSpaceV1 identifies the 13-dimensional normalized client risk feature layout.
	RiskFeatureSpaceV1 = "risk13.v1"
	// RiskFeatureSpaceV2 identifies the 20-dimensional risk feature layout combining
	// the 13 client risk signals with 7 longitudinal entity behavior profile signals.
	RiskFeatureSpaceV2 = "risk20.v2"

	// RiskDim is the dimensionality of the v1 normalized entity risk vector.
	RiskDim = 13
	// RiskBehaviorDim is the number of entity behavior profile features appended in risk20.v2.
	RiskBehaviorDim = 7
	// RiskDimV2 is the total dimensionality of the risk20.v2 feature vector.
	RiskDimV2 = RiskDim + RiskBehaviorDim

	// Canonical DriftSeverity levels for RiskBehaviorInput.DriftSeverity.
	DriftSeverityNone   = 0.0
	DriftSeverityWeak   = 0.5
	DriftSeverityStrict = 1.0

	// DefaultModulateGamma is the default attenuation factor for ModulateDeduction.
	DefaultModulateGamma = 0.85
	// DefaultHardSuppressThreshold is the default malicious probability cutoff that zeros deduction.
	DefaultHardSuppressThreshold = 0.85

	activeDaysHorizon          = 14.0
	cleanReqLogScale           = 100.0
	decayedRiskScale           = 100.0
	defaultSlowLedger7dCap     = 15
	defaultDistinctShape24hCap = 3
)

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
	heuristicRiskBehaviorWeights = [RiskBehaviorDim]float64{
		-0.6, // ActiveDaysNorm (benign maturity lowers risk)
		-0.5, // CleanReqLogNorm (clean request history lowers risk)
		2.0,  // DecayedRiskNorm
		1.4,  // SlowLedgerRatio
		1.2,  // DistinctShapeRatio
		1.6,  // DriftSeverity
		0.0,  // SharedEgressFlag (neutral prior)
	}
	heuristicRiskBias = -2.2
)

// RiskInput holds the 13 entity-level primitives scored by RiskScorer (risk13.v1).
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

// RiskBehaviorInput holds the 7 longitudinal entity behavior features appended in risk20.v2.
type RiskBehaviorInput struct {
	ActiveDays       int     `json:"active_days,omitempty"`
	OKCount          int     `json:"ok_count,omitempty"`
	DecayedR         float64 `json:"decayed_r,omitempty"`
	Slow7d           int     `json:"slow_7d,omitempty"`
	Slow7dCap        int     `json:"slow_7d_cap,omitempty"`
	E2Shapes24h      int     `json:"e2_shapes_24h,omitempty"`
	E2ShapeQuota24h  int     `json:"e2_shape_quota_24h,omitempty"`
	DriftSeverity    float64 `json:"drift_severity,omitempty"`
	SharedEgressFlag bool    `json:"shared_egress_flag,omitempty"`
}

// RiskFeaturesV2 combines the 13 client risk signals (risk13.v1) with the 7 entity
// behavior profile signals defined by risk20.v2.
type RiskFeaturesV2 struct {
	RiskInput
	RiskBehaviorInput
}

// RiskModel is the JSON-serializable, immutable artifact for read-only advisory risk scoring.
// Models with FeatureSpace == RiskFeatureSpaceV1 (or empty) serialize 13 weights; models with
// FeatureSpace == RiskFeatureSpaceV2 serialize all 20 weights in canonical order.
type RiskModel struct {
	Version         int                      `json:"version"`
	FeatureSpace    string                   `json:"feature_space"`
	Weights         [RiskDim]float64         `json:"weights"`
	BehaviorWeights [RiskBehaviorDim]float64 `json:"behavior_weights,omitempty"`
	Bias            float64                  `json:"bias"`
	Learned         bool                     `json:"learned"`
}

type riskModelWire struct {
	Version         int       `json:"version"`
	FeatureSpace    string    `json:"feature_space"`
	Weights         []float64 `json:"weights"`
	BehaviorWeights []float64 `json:"behavior_weights,omitempty"`
	Bias            float64   `json:"bias"`
	Learned         bool      `json:"learned"`
}

// MarshalJSON encodes v1 models with a 13-element "weights" array and v2 models
// with a 20-element "weights" array.
func (m RiskModel) MarshalJSON() ([]byte, error) {
	wire := riskModelWire{
		Version:      m.Version,
		FeatureSpace: m.FeatureSpace,
		Bias:         m.Bias,
		Learned:      m.Learned,
	}
	if m.FeatureSpace == RiskFeatureSpaceV2 {
		all := m.AllWeightsV2()
		wire.Weights = all[:]
	} else {
		wire.Weights = m.Weights[:]
	}
	return json.Marshal(wire)
}

// UnmarshalJSON decodes both risk13.v1 (13 weights) and risk20.v2 (20 weights,
// or 13 weights + 7 behavior_weights) JSON artifacts. Models that are not learned
// may omit the weights to select the built-in priors.
func (m *RiskModel) UnmarshalJSON(data []byte) error {
	if string(data) == "null" {
		return nil
	}
	var wire riskModelWire
	if err := json.Unmarshal(data, &wire); err != nil {
		return err
	}
	out := RiskModel{
		Version:      wire.Version,
		FeatureSpace: wire.FeatureSpace,
		Bias:         wire.Bias,
		Learned:      wire.Learned,
	}
	if err := unpackRiskWeights(&out, wire.Weights, wire.BehaviorWeights); err != nil {
		return err
	}
	*m = out
	return nil
}

func unpackRiskWeights(out *RiskModel, weights, behavior []float64) error {
	if out.FeatureSpace == RiskFeatureSpaceV2 {
		switch {
		case len(weights) == RiskDimV2 && len(behavior) == 0:
			copy(out.Weights[:], weights[:RiskDim])
			copy(out.BehaviorWeights[:], weights[RiskDim:])
			return nil
		case len(weights) == RiskDim && len(behavior) == RiskBehaviorDim:
			copy(out.Weights[:], weights)
			copy(out.BehaviorWeights[:], behavior)
			return nil
		case !out.Learned && len(weights) == 0 && len(behavior) == 0:
			return nil
		default:
			return fmt.Errorf("infer: %s model requires %d weights (got %d + %d)",
				RiskFeatureSpaceV2, RiskDimV2, len(weights), len(behavior))
		}
	}
	if len(behavior) > 0 {
		return fmt.Errorf("infer: behavior_weights are only valid for %s", RiskFeatureSpaceV2)
	}
	if len(weights) != RiskDim && (out.Learned || len(weights) != 0) {
		return fmt.Errorf("infer: %s model requires %d weights (got %d)",
			RiskFeatureSpaceV1, RiskDim, len(weights))
	}
	copy(out.Weights[:], weights)
	return nil
}

// NewRiskModelV2 constructs a RiskModel for RiskFeatureSpaceV2 from a 20-element weight vector.
func NewRiskModelV2(weights [RiskDimV2]float64, bias float64, learned bool) RiskModel {
	var m RiskModel
	m.Version = CurrentRiskModelVersion
	m.FeatureSpace = RiskFeatureSpaceV2
	copy(m.Weights[:], weights[:RiskDim])
	copy(m.BehaviorWeights[:], weights[RiskDim:])
	m.Bias = bias
	m.Learned = learned
	return m
}

// AllWeightsV2 returns the concatenated 20-dimensional weights (13 client + 7 behavior).
func (m RiskModel) AllWeightsV2() [RiskDimV2]float64 {
	var out [RiskDimV2]float64
	copy(out[:RiskDim], m.Weights[:])
	copy(out[RiskDim:], m.BehaviorWeights[:])
	return out
}

// RiskScorer is an immutable, lock-free runtime executing a RiskModel.
type RiskScorer struct {
	featureSpace    string
	weights         [RiskDim]float64
	behaviorWeights [RiskBehaviorDim]float64
	bias            float64
	learned         bool
	digest          string
}

// NewDefaultRiskScorer returns a read-only risk13.v1 RiskScorer using bounded upward-only heuristic priors.
func NewDefaultRiskScorer() *RiskScorer {
	r := &RiskScorer{
		featureSpace: RiskFeatureSpaceV1,
		weights:      heuristicRiskWeights,
		bias:         heuristicRiskBias,
		learned:      false,
	}
	r.digest = computeRiskDigest(r)
	return r
}

// NewDefaultRiskScorerV2 returns a read-only risk20.v2 RiskScorer using heuristic priors.
func NewDefaultRiskScorerV2() *RiskScorer {
	r := &RiskScorer{
		featureSpace:    RiskFeatureSpaceV2,
		weights:         heuristicRiskWeights,
		behaviorWeights: heuristicRiskBehaviorWeights,
		bias:            heuristicRiskBias,
		learned:         false,
	}
	r.digest = computeRiskDigest(r)
	return r
}

// DefaultRiskPriors returns the cold-start heuristic risk13.v1 weights and bias.
func DefaultRiskPriors() ([RiskDim]float64, float64) {
	return heuristicRiskWeights, heuristicRiskBias
}

// DefaultRiskPriorsV2 returns the cold-start heuristic risk20.v2 weights and bias.
func DefaultRiskPriorsV2() ([RiskDimV2]float64, float64) {
	var out [RiskDimV2]float64
	copy(out[:RiskDim], heuristicRiskWeights[:])
	copy(out[RiskDim:], heuristicRiskBehaviorWeights[:])
	return out, heuristicRiskBias
}

// NewRiskScorer validates a RiskModel (including its feature-space identifier) and compiles an immutable RiskScorer.
func NewRiskScorer(model RiskModel) (*RiskScorer, error) {
	if model.Version != 0 && model.Version != CurrentRiskModelVersion {
		return nil, fmt.Errorf("infer: unsupported risk model version %d", model.Version)
	}
	fs, err := canonicalRiskFeatureSpace(model.FeatureSpace)
	if err != nil {
		return nil, err
	}
	if err := validateRiskWeights(fs, model.Weights, model.BehaviorWeights, model.Bias); err != nil {
		return nil, err
	}
	if !model.Learned {
		if fs == RiskFeatureSpaceV2 {
			return NewDefaultRiskScorerV2(), nil
		}
		return NewDefaultRiskScorer(), nil
	}
	r := &RiskScorer{
		featureSpace:    fs,
		weights:         model.Weights,
		behaviorWeights: model.BehaviorWeights,
		bias:            model.Bias,
		learned:         true,
	}
	r.digest = computeRiskDigest(r)
	return r, nil
}

func canonicalRiskFeatureSpace(fs string) (string, error) {
	switch fs {
	case "", RiskFeatureSpaceV1:
		return RiskFeatureSpaceV1, nil
	case RiskFeatureSpaceV2:
		return RiskFeatureSpaceV2, nil
	default:
		return "", fmt.Errorf("infer: unsupported risk feature space %q (want %q or %q)",
			fs, RiskFeatureSpaceV1, RiskFeatureSpaceV2)
	}
}

func validateRiskWeights(fs string, w [RiskDim]float64, bw [RiskBehaviorDim]float64, bias float64) error {
	for i, v := range w {
		if v < 0 || math.IsNaN(v) || math.IsInf(v, 0) {
			return fmt.Errorf("infer: invalid risk weight at index %d", i)
		}
	}
	if math.IsNaN(bias) || math.IsInf(bias, 0) {
		return errors.New("infer: invalid risk bias")
	}
	if fs == RiskFeatureSpaceV1 {
		for i, v := range bw {
			if v != 0 {
				return fmt.Errorf("infer: non-zero behavior weight at index %d is invalid for %s", i, RiskFeatureSpaceV1)
			}
		}
		return nil
	}
	return validateBehaviorWeights(bw)
}

func validateBehaviorWeights(bw [RiskBehaviorDim]float64) error {
	for i, v := range bw {
		if math.IsNaN(v) || math.IsInf(v, 0) {
			return fmt.Errorf("infer: invalid risk behavior weight at index %d", i)
		}
		if i < 2 && v > 0 {
			return fmt.Errorf("infer: maturity behavior weight at index %d must be <= 0", i)
		}
		if i >= 2 && i < 6 && v < 0 {
			return fmt.Errorf("infer: risk behavior weight at index %d must be >= 0", i)
		}
	}
	return nil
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

// FeatureSpace returns the active feature-space identifier (risk13.v1 or risk20.v2).
func (r *RiskScorer) FeatureSpace() string {
	if r == nil || r.featureSpace == "" {
		return RiskFeatureSpaceV1
	}
	return r.featureSpace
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
	fs := r.FeatureSpace()
	if r == nil || !r.learned {
		m := RiskModel{
			Version:      CurrentRiskModelVersion,
			FeatureSpace: fs,
			Weights:      heuristicRiskWeights,
			Bias:         heuristicRiskBias,
			Learned:      false,
		}
		if fs == RiskFeatureSpaceV2 {
			m.BehaviorWeights = heuristicRiskBehaviorWeights
		}
		return m
	}
	return RiskModel{
		Version:         CurrentRiskModelVersion,
		FeatureSpace:    fs,
		Weights:         r.weights,
		BehaviorWeights: r.behaviorWeights,
		Bias:            r.bias,
		Learned:         true,
	}
}

// Score computes the advisory risk probability in (0, 1) from 13 client risk signals
// and reports whether learned parameters are active. Performs zero heap allocations.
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

// ScoreV2 computes the advisory risk probability in (0, 1) using risk20.v2 when the
// scorer is compiled for risk20.v2, and seamlessly falls back to 13-dimensional risk13.v1
// inference when an older risk13.v1 model is loaded. Performs zero heap allocations.
func (r *RiskScorer) ScoreV2(in RiskFeaturesV2) (prob float64, learned bool) {
	if r == nil || r.featureSpace != RiskFeatureSpaceV2 {
		return r.Score(in.RiskInput)
	}
	x := EncodeRiskVectorV2(in)
	weights := heuristicRiskWeights
	behavior := heuristicRiskBehaviorWeights
	bias := heuristicRiskBias
	if r.learned {
		weights = r.weights
		behavior = r.behaviorWeights
		bias = r.bias
	}
	z := bias
	for i := range RiskDim {
		z += weights[i] * x[i]
	}
	for i := range RiskBehaviorDim {
		z += behavior[i] * x[RiskDim+i]
	}
	return sigmoid(z), r.learned
}

// ModulateDeduction applies fail-closed continuous risk-aware attenuation to a base trust deduction:
//   - gamma == 0 uses DefaultModulateGamma (0.85); hardSuppressThreshold == 0 uses DefaultHardSuppressThreshold (0.85).
//   - Any invalid or non-finite input (NaN, ±Inf, baseD <= 0, maliciousProb outside [0, 1],
//     gamma or hardSuppressThreshold outside [0, 1]) returns 0.
//   - Returns 0 when maliciousProb >= hardSuppressThreshold; otherwise returns round2(baseD * (1 - gamma * p))
//     strictly clamped to finite [0, baseD].
func ModulateDeduction(baseD, maliciousProb, gamma, hardSuppressThreshold float64) float64 {
	if !isFiniteFloat(baseD) || baseD <= 0 {
		return 0
	}
	if !isFiniteFloat(maliciousProb) || maliciousProb < 0 || maliciousProb > 1 {
		return 0
	}
	g, ok := normalizeModulateParam(gamma, DefaultModulateGamma)
	if !ok {
		return 0
	}
	thresh, ok := normalizeModulateParam(hardSuppressThreshold, DefaultHardSuppressThreshold)
	if !ok {
		return 0
	}
	if maliciousProb >= thresh {
		return 0
	}
	factor := 1.0 - g*maliciousProb
	if factor <= 0 {
		return 0
	}
	raw := baseD * factor
	if !isFiniteFloat(raw) || raw <= 0 {
		return 0
	}
	var out float64
	if raw >= math.MaxFloat64/100.0 {
		out = raw
	} else {
		out = math.Round(raw*100.0) / 100.0
	}
	if !isFiniteFloat(out) || out <= 0 {
		return 0
	}
	if out > baseD {
		return baseD
	}
	return out
}

func normalizeModulateParam(v, def float64) (float64, bool) {
	if !isFiniteFloat(v) || v < 0 || v > 1 {
		return 0, false
	}
	if v == 0 {
		return def, true
	}
	return v, true
}

func isFiniteFloat(v float64) bool {
	return !math.IsNaN(v) && !math.IsInf(v, 0)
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

// EncodeRiskBehaviorVector normalizes RiskBehaviorInput into the 7-dimensional [0, 1] vector with zero heap allocations.
func EncodeRiskBehaviorVector(in RiskBehaviorInput) [RiskBehaviorDim]float64 {
	activeDays := float64(max(0, in.ActiveDays)) / activeDaysHorizon
	cleanReq := math.Log1p(float64(max(0, in.OKCount))) / math.Log1p(cleanReqLogScale)
	return [RiskBehaviorDim]float64{
		clamp01Float(activeDays),
		clamp01Float(cleanReq),
		clamp01Float(in.DecayedR / decayedRiskScale),
		normalizedCapRatio(in.Slow7d, in.Slow7dCap, defaultSlowLedger7dCap),
		normalizedCapRatio(in.E2Shapes24h, in.E2ShapeQuota24h, defaultDistinctShape24hCap),
		clamp01Float(in.DriftSeverity),
		boolToFloat(in.SharedEgressFlag),
	}
}

// EncodeRiskVectorV2 normalizes RiskFeaturesV2 into the 20-dimensional [0, 1] vector with zero heap allocations.
func EncodeRiskVectorV2(in RiskFeaturesV2) [RiskDimV2]float64 {
	v1 := EncodeRiskVector(in.RiskInput)
	vb := EncodeRiskBehaviorVector(in.RiskBehaviorInput)
	var out [RiskDimV2]float64
	copy(out[:RiskDim], v1[:])
	copy(out[RiskDim:], vb[:])
	return out
}

func normalizedCapRatio(count, capVal, defaultCap int) float64 {
	if count <= 0 {
		return 0
	}
	if capVal <= 0 {
		capVal = defaultCap
	}
	return clamp01Float(float64(count) / float64(capVal))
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

package adaptive

import "sync"

const (
	riskDim = 13

	defaultRiskLR           = 0.35
	defaultRiskLRDecay      = 0.002
	defaultRiskL2           = 1e-4
	defaultRiskGradClip     = 2.0
	defaultRiskWeightClip   = 10.0
	defaultRiskMinPositives = 15
	defaultRiskMinNegatives = 15
	defaultRiskLiftWeight   = 2.0
)

var (
	// Cold-start advisory heuristic baseline weights for RiskInput features.
	heuristicRiskWeights = [riskDim]float64{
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

// RiskInput holds the 13 entity-level signals scored by RiskScorer.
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

// RiskConfig configures a RiskScorer.
type RiskConfig struct {
	LearningRate float64
	LRDecay      float64
	L2           float64
	GradClip     float64
	WeightClip   float64
	MinPositives uint64
	MinNegatives uint64
	LiftWeight   float64
}

// RiskScorer is an online L2-regularized Logistic Regression classifier for
// advisory entity risk scoring.
type RiskScorer struct {
	lr           float64
	lrDecay      float64
	l2           float64
	gradClip     float64
	weightClip   float64
	minPositives uint64
	minNegatives uint64
	liftWeight   float64

	mu        sync.RWMutex
	weights   [riskDim]float64
	bias      float64
	steps     uint64
	positives uint64
	negatives uint64
	lifts     uint64
}

// NewRiskScorer creates a RiskScorer with default hyperparameters.
func NewRiskScorer() *RiskScorer {
	return NewRiskScorerWithConfig(RiskConfig{})
}

// NewRiskScorerWithConfig creates a RiskScorer with explicit configuration.
func NewRiskScorerWithConfig(cfg RiskConfig) *RiskScorer {
	lr := cfg.LearningRate
	if lr <= 0 {
		lr = defaultRiskLR
	}
	decay := cfg.LRDecay
	if decay <= 0 {
		decay = defaultRiskLRDecay
	}
	l2 := cfg.L2
	if l2 <= 0 {
		l2 = defaultRiskL2
	}
	gradClip := cfg.GradClip
	if gradClip <= 0 {
		gradClip = defaultRiskGradClip
	}
	weightClip := cfg.WeightClip
	if weightClip <= 0 {
		weightClip = defaultRiskWeightClip
	}
	minPos := cfg.MinPositives
	if minPos == 0 {
		minPos = defaultRiskMinPositives
	}
	minNeg := cfg.MinNegatives
	if minNeg == 0 {
		minNeg = defaultRiskMinNegatives
	}
	liftW := cfg.LiftWeight
	if liftW <= 0 {
		liftW = defaultRiskLiftWeight
	}

	return &RiskScorer{
		lr:           lr,
		lrDecay:      decay,
		l2:           l2,
		gradClip:     gradClip,
		weightClip:   weightClip,
		minPositives: minPos,
		minNegatives: minNeg,
		liftWeight:   liftW,
	}
}

// ObserveBan records a positive risk label (y=1, weight=1.0).
func (r *RiskScorer) ObserveBan(in RiskInput) {
	r.update(riskVector(in), 1.0, 1.0, false)
}

// ObserveBenign records a negative risk label (y=0, weight=1.0).
func (r *RiskScorer) ObserveBenign(in RiskInput) {
	r.update(riskVector(in), 0.0, 1.0, false)
}

// ObserveLift records false-positive lift feedback (y=0, weight=2.0 by default)
// for faster downward correction on lifted patterns.
func (r *RiskScorer) ObserveLift(in RiskInput) {
	r.update(riskVector(in), 0.0, r.liftWeight, true)
}

func (r *RiskScorer) update(x [riskDim]float64, y, sampleWeight float64, isLift bool) {
	r.mu.Lock()
	defer r.mu.Unlock()

	if y >= 0.5 {
		r.positives++
	} else {
		r.negatives++
		if isLift {
			r.lifts++
		}
	}

	cw := 1.0
	if r.positives > 0 && r.negatives > 0 {
		total := float64(r.positives + r.negatives)
		if y >= 0.5 {
			cw = clamp(total/(2.0*float64(r.positives)), 0.25, 4.0)
		} else {
			cw = clamp(total/(2.0*float64(r.negatives)), 0.25, 4.0)
		}
	}

	z := r.bias
	for i := range riskDim {
		z += r.weights[i] * x[i]
	}
	pred := sigmoid(z)
	err := (pred - y) * cw * sampleWeight
	stepLR := r.lr / (1.0 + r.lrDecay*float64(r.steps))

	for i := range riskDim {
		grad := clamp(err*x[i]+r.l2*r.weights[i], -r.gradClip, r.gradClip)
		r.weights[i] = clamp(r.weights[i]-stepLR*grad, -r.weightClip, r.weightClip)
	}
	biasGrad := clamp(err, -r.gradClip, r.gradClip)
	r.bias = clamp(r.bias-stepLR*biasGrad, -r.weightClip, r.weightClip)
	r.steps++
}

// Ready reports whether the scorer has observed enough positive and negative examples.
func (r *RiskScorer) Ready() bool {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.positives >= r.minPositives && r.negatives >= r.minNegatives
}

// Score returns the advisory risk probability in (0, 1) and whether the learned model is ready.
// Before reaching MinPositives/MinNegatives, it returns a bounded heuristic baseline with ready=false.
func (r *RiskScorer) Score(in RiskInput) (prob float64, ready bool) {
	x := riskVector(in)

	r.mu.RLock()
	ready = r.positives >= r.minPositives && r.negatives >= r.minNegatives
	if !ready {
		r.mu.RUnlock()
		z := heuristicRiskBias
		for i := range riskDim {
			z += heuristicRiskWeights[i] * x[i]
		}
		return sigmoid(z), false
	}
	z := r.bias
	for i := range riskDim {
		z += r.weights[i] * x[i]
	}
	r.mu.RUnlock()
	return sigmoid(z), true
}

func riskVector(in RiskInput) [riskDim]float64 {
	return [riskDim]float64{
		clamp(float64(in.ChurnCount)/5.0, 0, 1),
		boolFloat(in.CanvasNoise),
		boolFloat(in.EnvMismatch),
		clamp(in.FeatureMissingRate, 0, 1),
		clamp(float64(in.LinkedAccounts)/5.0, 0, 1),
		clamp(float64(in.LinkedIPs)/10.0, 0, 1),
		boolFloat(in.NewIdentityOnBusyIP),
		clamp(float64(in.PriorBans)/3.0, 0, 1),
		boolFloat(in.WorkerMismatch),
		boolFloat(in.ProtoTamper),
		boolFloat(in.HeaderMismatch),
		boolFloat(in.TLSMismatch),
		boolFloat(in.BotCadence),
	}
}

func boolFloat(b bool) float64 {
	if b {
		return 1.0
	}
	return 0.0
}

// RiskSnapshot is the JSON-serializable state of a RiskScorer.
// Weights uses a slice so legacy 8-weight snapshots deserialize cleanly and are zero-padded to riskDim.
type RiskSnapshot struct {
	Weights   []float64 `json:"weights"`
	Bias      float64   `json:"bias"`
	Steps     uint64    `json:"steps"`
	Positives uint64    `json:"positives"`
	Negatives uint64    `json:"negatives"`
	Lifts     uint64    `json:"lifts"`
}

// Snapshot returns a serializable copy of the scorer's learned parameters.
func (r *RiskScorer) Snapshot() RiskSnapshot {
	r.mu.RLock()
	defer r.mu.RUnlock()
	weights := make([]float64, riskDim)
	copy(weights, r.weights[:])
	return RiskSnapshot{
		Weights:   weights,
		Bias:      r.bias,
		Steps:     r.steps,
		Positives: r.positives,
		Negatives: r.negatives,
		Lifts:     r.lifts,
	}
}

// LoadSnapshot restores learned parameters from snap.
// Older snapshots with fewer than riskDim weights (e.g. 8) are zero-padded.
func (r *RiskScorer) LoadSnapshot(snap RiskSnapshot) {
	r.mu.Lock()
	defer r.mu.Unlock()
	var weights [riskDim]float64
	copy(weights[:], snap.Weights)
	r.weights = weights
	r.bias = snap.Bias
	r.steps = snap.Steps
	r.positives = snap.Positives
	r.negatives = snap.Negatives
	r.lifts = snap.Lifts
}

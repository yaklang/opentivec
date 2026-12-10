package adaptive

import (
	"sync"

	"github.com/yaklang/opentivec/fingerprint"
)

const (
	matcherDim = 6

	defaultMatcherLR             = 0.4
	defaultMatcherLRDecay        = 0.002
	defaultMatcherL2             = 1e-4
	defaultMatcherGradClip       = 2.0
	defaultMatcherWeightClip     = 10.0
	defaultMatcherMinPositives   = 20
	defaultMatcherMinNegatives   = 20
	defaultMatcherThreshold      = 0.5
	defaultMatcherChurnThreshold = 0.25
)

// MatcherConfig configures an EntityMatcher.
type MatcherConfig struct {
	// BaseProfile supplies fallback matching, stable-feature definitions, and MinCommon.
	// Defaults to fingerprint.DefaultBrowserProfile().
	BaseProfile *fingerprint.Profile
	// Tracker supplies adaptive per-feature weights. If nil, BaseProfile weights are used.
	Tracker *FeatureTracker
	// LearningRate is the initial SGD step size. Defaults to 0.4.
	LearningRate float64
	// LRDecay controls inverse-time learning rate decay: lr / (1 + decay*steps). Defaults to 0.002.
	LRDecay float64
	// L2 is the L2 regularization penalty. Defaults to 1e-4.
	L2 float64
	// GradClip bounds per-step gradient magnitude. Defaults to 2.0.
	GradClip float64
	// WeightClip bounds parameter magnitude. Defaults to 10.0.
	WeightClip float64
	// MinPositives is the minimum positive observations before switching from fallback. Defaults to 20.
	MinPositives uint64
	// MinNegatives is the minimum negative observations before switching from fallback. Defaults to 20.
	MinNegatives uint64
	// Threshold is the probability cutoff for Same(). Defaults to 0.5.
	Threshold float64
	// ChurnThreshold is the probability cutoff below which Churned() returns true when ready. Defaults to 0.25.
	ChurnThreshold float64
}

// EntityMatcher is an online L2-regularized Logistic Regression pairwise entity classifier
// implementing fingerprint.Matcher.
type EntityMatcher struct {
	base           *fingerprint.Profile
	tracker        *FeatureTracker
	totalFeatures  float64
	lr             float64
	lrDecay        float64
	l2             float64
	gradClip       float64
	weightClip     float64
	minPositives   uint64
	minNegatives   uint64
	threshold      float64
	churnThreshold float64

	mu        sync.RWMutex
	weights   [matcherDim]float64
	bias      float64
	steps     uint64
	positives uint64
	negatives uint64
}

var _ fingerprint.Matcher = (*EntityMatcher)(nil)

// NewEntityMatcher creates an EntityMatcher with default hyperparameters.
func NewEntityMatcher(base *fingerprint.Profile, tracker *FeatureTracker) *EntityMatcher {
	return NewEntityMatcherWithConfig(MatcherConfig{
		BaseProfile: base,
		Tracker:     tracker,
	})
}

// NewEntityMatcherWithConfig creates an EntityMatcher with explicit configuration.
func NewEntityMatcherWithConfig(cfg MatcherConfig) *EntityMatcher {
	base := cloneProfile(cfg.BaseProfile)
	lr := cfg.LearningRate
	if lr <= 0 {
		lr = defaultMatcherLR
	}
	decay := cfg.LRDecay
	if decay < 0 {
		decay = defaultMatcherLRDecay
	} else if cfg.LRDecay == 0 {
		decay = defaultMatcherLRDecay
	}
	l2 := cfg.L2
	if l2 < 0 {
		l2 = defaultMatcherL2
	} else if cfg.L2 == 0 {
		l2 = defaultMatcherL2
	}
	gradClip := cfg.GradClip
	if gradClip <= 0 {
		gradClip = defaultMatcherGradClip
	}
	weightClip := cfg.WeightClip
	if weightClip <= 0 {
		weightClip = defaultMatcherWeightClip
	}
	minPos := cfg.MinPositives
	if minPos == 0 {
		minPos = defaultMatcherMinPositives
	}
	minNeg := cfg.MinNegatives
	if minNeg == 0 {
		minNeg = defaultMatcherMinNegatives
	}
	threshold := cfg.Threshold
	if threshold <= 0 || threshold >= 1 {
		threshold = defaultMatcherThreshold
	}
	churnThreshold := cfg.ChurnThreshold
	if churnThreshold <= 0 || churnThreshold >= 1 {
		churnThreshold = defaultMatcherChurnThreshold
	}

	totalFeat := float64(len(base.Weights))
	if totalFeat < 1 {
		totalFeat = 1
	}

	return &EntityMatcher{
		base:           base,
		tracker:        cfg.Tracker,
		totalFeatures:  totalFeat,
		lr:             lr,
		lrDecay:        decay,
		l2:             l2,
		gradClip:       gradClip,
		weightClip:     weightClip,
		minPositives:   minPos,
		minNegatives:   minNeg,
		threshold:      threshold,
		churnThreshold: churnThreshold,
	}
}

// ObserveSame records a positive pairwise training example (same device).
func (m *EntityMatcher) ObserveSame(a, b fingerprint.Features) {
	x, _, common := m.extractFeatures(a, b)
	if common == 0 {
		return
	}
	m.update(x, 1.0)
}

// ObserveDifferent records a negative pairwise training example (different devices / twin split).
func (m *EntityMatcher) ObserveDifferent(a, b fingerprint.Features) {
	x, _, common := m.extractFeatures(a, b)
	if common == 0 {
		return
	}
	m.update(x, 0.0)
}

func (m *EntityMatcher) update(x [matcherDim]float64, y float64) {
	m.mu.Lock()
	defer m.mu.Unlock()

	if y >= 0.5 {
		m.positives++
	} else {
		m.negatives++
	}

	cw := 1.0
	if m.positives > 0 && m.negatives > 0 {
		total := float64(m.positives + m.negatives)
		if y >= 0.5 {
			cw = clamp(total/(2.0*float64(m.positives)), 0.25, 4.0)
		} else {
			cw = clamp(total/(2.0*float64(m.negatives)), 0.25, 4.0)
		}
	}

	var z = m.bias
	for i := range matcherDim {
		z += m.weights[i] * x[i]
	}
	pred := sigmoid(z)
	err := (pred - y) * cw
	stepLR := m.lr / (1.0 + m.lrDecay*float64(m.steps))

	for i := range matcherDim {
		grad := clamp(err*x[i]+m.l2*m.weights[i], -m.gradClip, m.gradClip)
		m.weights[i] = clamp(m.weights[i]-stepLR*grad, -m.weightClip, m.weightClip)
	}
	biasGrad := clamp(err, -m.gradClip, m.gradClip)
	m.bias = clamp(m.bias-stepLR*biasGrad, -m.weightClip, m.weightClip)
	m.steps++
}

// Ready reports whether the matcher has observed enough positive and negative pairs
// to switch from baseProfile fallback to learned classification.
func (m *EntityMatcher) Ready() bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.positives >= m.minPositives && m.negatives >= m.minNegatives
}

// Probability returns the model's same-entity probability and whether the model is ready.
func (m *EntityMatcher) Probability(a, b fingerprint.Features) (prob float64, ready bool) {
	x, _, common := m.extractFeatures(a, b)
	m.mu.RLock()
	ready = m.positives >= m.minPositives && m.negatives >= m.minNegatives
	if common == 0 {
		m.mu.RUnlock()
		return 0, ready
	}
	z := m.bias
	for i := range matcherDim {
		z += m.weights[i] * x[i]
	}
	m.mu.RUnlock()
	return sigmoid(z), ready
}

// Same reports whether a and b belong to the same device.
// Enforces a hard safety floor (common >= MinCommon and stableEqual > 0) and falls back
// to baseProfile.Same during cold start.
func (m *EntityMatcher) Same(a, b fingerprint.Features) bool {
	x, stableEqual, common := m.extractFeatures(a, b)
	if common < m.base.MinCommon || stableEqual == 0 {
		return false
	}
	m.mu.RLock()
	ready := m.positives >= m.minPositives && m.negatives >= m.minNegatives
	if !ready {
		m.mu.RUnlock()
		return m.base.Same(a, b)
	}
	z := m.bias
	for i := range matcherDim {
		z += m.weights[i] * x[i]
	}
	m.mu.RUnlock()
	return sigmoid(z) >= m.threshold
}

// Churned reports whether the transition from prev to next indicates anti-fingerprint randomization.
func (m *EntityMatcher) Churned(prev, next fingerprint.Features) bool {
	x, _, common := m.extractFeatures(prev, next)
	if common < m.base.MinCommon {
		return false
	}
	m.mu.RLock()
	ready := m.positives >= m.minPositives && m.negatives >= m.minNegatives
	if !ready {
		m.mu.RUnlock()
		return m.base.Churned(prev, next)
	}
	z := m.bias
	for i := range matcherDim {
		z += m.weights[i] * x[i]
	}
	m.mu.RUnlock()
	return sigmoid(z) < m.churnThreshold && x[0] < m.base.ChurnThreshold
}

// extractFeatures computes the 6-dimensional pairwise feature vector with zero heap allocations:
//   - x0: adaptive weighted similarity (0..1)
//   - x1: stable-feature match ratio (0..1)
//   - x2: non-stable-feature match ratio (0..1)
//   - x3: common-feature coverage (common / totalProfileFeatures, 0..1)
//   - x4: stable-feature mismatch penalty (stableMismatch / max(1, stableCommon), 0..1)
//   - x5: min-common saturation (min(1, common / MinCommon), 0..1)
func (m *EntityMatcher) extractFeatures(a, b fingerprint.Features) (x [matcherDim]float64, stableEqual, common int) {
	if len(a) == 0 || len(b) == 0 {
		return x, 0, 0
	}

	var adaptiveWeights map[string]float64
	if m.tracker != nil {
		adaptiveWeights = m.tracker.weightMap()
	}

	var (
		totalWeight     float64
		equalWeight     float64
		stableCommon    int
		stableMismatch  int
		nonStableCommon int
		nonStableEqual  int
	)

	for code, digestA := range a {
		digestB, ok := b[code]
		if !ok {
			continue
		}
		baseW := m.base.Weights[code]
		if baseW <= 0 {
			continue
		}

		w := float64(baseW)
		if adaptiveWeights != nil {
			if aw, exists := adaptiveWeights[code]; exists && aw > 0 {
				w = aw
			}
		}

		common++
		totalWeight += w
		isStable := baseW >= m.base.StableWeight
		if isStable {
			stableCommon++
		} else {
			nonStableCommon++
		}

		if digestA == digestB {
			equalWeight += w
			if isStable {
				stableEqual++
			} else {
				nonStableEqual++
			}
		} else if isStable {
			stableMismatch++
		}
	}

	if totalWeight > 0 {
		x[0] = equalWeight / totalWeight
	}
	if stableCommon > 0 {
		x[1] = float64(stableEqual) / float64(stableCommon)
		x[4] = float64(stableMismatch) / float64(stableCommon)
	}
	if nonStableCommon > 0 {
		x[2] = float64(nonStableEqual) / float64(nonStableCommon)
	}
	x[3] = min(1.0, float64(common)/m.totalFeatures)
	x[5] = min(1.0, float64(common)/float64(m.base.MinCommon))
	return x, stableEqual, common
}

// MatcherSnapshot is the JSON-serializable state of an EntityMatcher.
type MatcherSnapshot struct {
	Weights   [matcherDim]float64 `json:"weights"`
	Bias      float64             `json:"bias"`
	Steps     uint64              `json:"steps"`
	Positives uint64              `json:"positives"`
	Negatives uint64              `json:"negatives"`
}

// Snapshot returns a serializable copy of the matcher's learned parameters.
func (m *EntityMatcher) Snapshot() MatcherSnapshot {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return MatcherSnapshot{
		Weights:   m.weights,
		Bias:      m.bias,
		Steps:     m.steps,
		Positives: m.positives,
		Negatives: m.negatives,
	}
}

// LoadSnapshot restores learned parameters from snap.
func (m *EntityMatcher) LoadSnapshot(snap MatcherSnapshot) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.weights = snap.Weights
	m.bias = snap.Bias
	m.steps = snap.Steps
	m.positives = snap.Positives
	m.negatives = snap.Negatives
}

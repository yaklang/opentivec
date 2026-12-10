// Package adaptive provides zero-dependency, pure-Go online adaptive machine learning
// for OpenTIVec: unsupervised feature weighting, pairwise entity classification, and
// advisory risk scoring.
package adaptive

import (
	"maps"
	"math"
	"sync"
	"sync/atomic"

	"github.com/yaklang/opentivec/fingerprint"
)

const (
	defaultTrackerMinSamples     = 20
	defaultStabilityAlpha        = 0.05
	defaultMaxUniquePerFeature   = 256
	defaultMinAdaptiveWeight     = 0.05
	frequencySketchHalveAt       = 1 << 20
)

// TrackerConfig configures a FeatureTracker.
type TrackerConfig struct {
	// BaseProfile provides the prior feature set and integer weights.
	// Defaults to fingerprint.DefaultBrowserProfile().
	BaseProfile *fingerprint.Profile
	// MinSamples is the observation count over which learned weights smoothly
	// blend in over prior weights. Defaults to 20.
	MinSamples int
	// StabilityAlpha is the minimum EMA smoothing factor for per-feature stability.
	// Defaults to 0.05.
	StabilityAlpha float64
	// MaxUniquePerFeature bounds the frequency sketch size per feature.
	// Defaults to 256.
	MaxUniquePerFeature int
}

type featureStat struct {
	prior           float64
	stability       float64
	pairCount       uint64
	counts          map[string]uint64
	overflow        uint64
	total           uint64
	distinctiveness float64
	weight          float64
}

// FeatureTracker performs unsupervised online estimation of per-feature stability
// (match rate on consecutive observations of the same device) and distinctiveness
// (normalized Shannon entropy across the observed fleet).
type FeatureTracker struct {
	base           *fingerprint.Profile
	maxBaseWeight  float64
	minSamples     int
	stabilityAlpha float64
	maxUnique      int

	mu            sync.RWMutex
	stats         map[string]*featureStat
	atomicWeights atomic.Pointer[map[string]float64]
}

// NewFeatureTracker creates a FeatureTracker with default settings using base
// (or fingerprint.DefaultBrowserProfile() if base is nil).
func NewFeatureTracker(base *fingerprint.Profile) *FeatureTracker {
	return NewFeatureTrackerWithConfig(TrackerConfig{BaseProfile: base})
}

// NewFeatureTrackerWithConfig creates a FeatureTracker with explicit configuration.
func NewFeatureTrackerWithConfig(cfg TrackerConfig) *FeatureTracker {
	base := cloneProfile(cfg.BaseProfile)
	minSamples := cfg.MinSamples
	if minSamples <= 0 {
		minSamples = defaultTrackerMinSamples
	}
	alpha := cfg.StabilityAlpha
	if alpha <= 0 || alpha > 1 {
		alpha = defaultStabilityAlpha
	}
	maxUnique := cfg.MaxUniquePerFeature
	if maxUnique <= 1 {
		maxUnique = defaultMaxUniquePerFeature
	}

	maxW := 1.0
	for _, w := range base.Weights {
		if float64(w) > maxW {
			maxW = float64(w)
		}
	}

	ft := &FeatureTracker{
		base:           base,
		maxBaseWeight:  maxW,
		minSamples:     minSamples,
		stabilityAlpha: alpha,
		maxUnique:      maxUnique,
		stats:          make(map[string]*featureStat, len(base.Weights)),
	}
	for code, w := range base.Weights {
		if w <= 0 {
			continue
		}
		prior := float64(w)
		ft.stats[code] = &featureStat{
			prior:     prior,
			stability: clamp(prior/maxW, 0.1, 1.0),
			counts:    make(map[string]uint64),
			weight:    prior,
		}
	}
	ft.publishWeightsLocked()
	return ft
}

// Observe updates per-feature distinctiveness from curr, and per-feature stability
// from consecutive observations (prev, curr) of the same device when prev != nil.
func (ft *FeatureTracker) Observe(prev, curr fingerprint.Features) {
	if len(curr) == 0 {
		return
	}

	ft.mu.Lock()
	defer ft.mu.Unlock()

	changed := false
	for code, digest := range curr {
		if digest == "" {
			continue
		}
		st, ok := ft.stats[code]
		if !ok {
			w := ft.base.Weights[code]
			if w <= 0 {
				continue
			}
			prior := float64(w)
			st = &featureStat{
				prior:     prior,
				stability: clamp(prior/ft.maxBaseWeight, 0.1, 1.0),
				counts:    make(map[string]uint64),
				weight:    prior,
			}
			ft.stats[code] = st
		}

		// Update bounded frequency sketch for distinctiveness.
		if _, exists := st.counts[digest]; exists {
			st.counts[digest]++
		} else if len(st.counts) < ft.maxUnique {
			st.counts[digest] = 1
		} else {
			st.overflow++
		}
		st.total++
		if st.total >= frequencySketchHalveAt {
			halveSketch(st)
		}

		// Update stability EMA if we have a previous observation for the same device.
		if prev != nil {
			if prevDigest, hasPrev := prev[code]; hasPrev && prevDigest != "" {
				st.pairCount++
				match := 0.0
				if prevDigest == digest {
					match = 1.0
				}
				stepAlpha := max(ft.stabilityAlpha, 1.0/float64(st.pairCount))
				if st.pairCount == 1 {
					st.stability = match
				} else {
					st.stability += stepAlpha * (match - st.stability)
				}
			}
		}

		st.distinctiveness = normalizedEntropy(st)
		st.weight = ft.computeWeight(st)
		changed = true
	}

	if changed {
		ft.publishWeightsLocked()
	}
}

// Weight returns the current adaptive weight for a feature code.
func (ft *FeatureTracker) Weight(code string) float64 {
	if ft == nil {
		return 0
	}
	wm := *ft.atomicWeights.Load()
	return wm[code]
}

// Weights returns a copy of all current adaptive feature weights.
func (ft *FeatureTracker) Weights() map[string]float64 {
	if ft == nil {
		return nil
	}
	wm := *ft.atomicWeights.Load()
	return maps.Clone(wm)
}

// Stats returns the current stability, distinctiveness, and sample count for code.
func (ft *FeatureTracker) Stats(code string) (stability, distinctiveness float64, samples uint64) {
	if ft == nil {
		return 0, 0, 0
	}
	ft.mu.RLock()
	defer ft.mu.RUnlock()
	st, ok := ft.stats[code]
	if !ok {
		return 0, 0, 0
	}
	return st.stability, st.distinctiveness, st.total
}

// CalibratedProfile exports a quantized integer-weight *fingerprint.Profile
// compatible with fingerprint.Profile.
func (ft *FeatureTracker) CalibratedProfile() *fingerprint.Profile {
	out := cloneProfile(ft.base)
	wm := *ft.atomicWeights.Load()
	out.Weights = make(map[string]int, len(wm))
	maxInt := int(math.Round(ft.maxBaseWeight))
	if maxInt < 1 {
		maxInt = fingerprint.StableWeight
	}
	for code, w := range wm {
		q := int(math.Round(w))
		if q < 1 {
			q = 1
		}
		if q > maxInt {
			q = maxInt
		}
		out.Weights[code] = q
	}
	return out
}

func (ft *FeatureTracker) weightMap() map[string]float64 {
	return *ft.atomicWeights.Load()
}

func (ft *FeatureTracker) computeWeight(st *featureStat) float64 {
	if st.total == 0 {
		return st.prior
	}
	priorStab := clamp(st.prior/ft.maxBaseWeight, 0.1, 1.0)
	stabBlend := min(1.0, float64(st.pairCount)/float64(ft.minSamples))
	effStab := (1.0-stabBlend)*priorStab + stabBlend*st.stability

	distBlend := min(1.0, float64(st.total)/float64(ft.minSamples))
	learned := effStab * st.distinctiveness * ft.maxBaseWeight
	w := (1.0-distBlend)*st.prior + distBlend*learned
	return max(defaultMinAdaptiveWeight, w)
}

func (ft *FeatureTracker) publishWeightsLocked() {
	wm := make(map[string]float64, len(ft.stats))
	for code, st := range ft.stats {
		wm[code] = st.weight
	}
	ft.atomicWeights.Store(&wm)
}

// FeatureStatSnapshot is the JSON-serializable state of one tracked feature.
type FeatureStatSnapshot struct {
	Stability float64           `json:"stability"`
	PairCount uint64            `json:"pair_count"`
	Counts    map[string]uint64 `json:"counts,omitempty"`
	Overflow  uint64            `json:"overflow,omitempty"`
	Total     uint64            `json:"total"`
}

// TrackerSnapshot is the JSON-serializable state of a FeatureTracker.
type TrackerSnapshot struct {
	MinSamples     int                            `json:"min_samples"`
	StabilityAlpha float64                        `json:"stability_alpha"`
	MaxUnique      int                            `json:"max_unique"`
	Features       map[string]FeatureStatSnapshot `json:"features"`
}

// Snapshot returns a serializable copy of the tracker's internal state.
func (ft *FeatureTracker) Snapshot() TrackerSnapshot {
	ft.mu.RLock()
	defer ft.mu.RUnlock()

	snap := TrackerSnapshot{
		MinSamples:     ft.minSamples,
		StabilityAlpha: ft.stabilityAlpha,
		MaxUnique:      ft.maxUnique,
		Features:       make(map[string]FeatureStatSnapshot, len(ft.stats)),
	}
	for code, st := range ft.stats {
		snap.Features[code] = FeatureStatSnapshot{
			Stability: st.stability,
			PairCount: st.pairCount,
			Counts:    maps.Clone(st.counts),
			Overflow:  st.overflow,
			Total:     st.total,
		}
	}
	return snap
}

// LoadSnapshot restores tracker state from a previously exported TrackerSnapshot.
func (ft *FeatureTracker) LoadSnapshot(snap TrackerSnapshot) {
	ft.mu.Lock()
	defer ft.mu.Unlock()

	if snap.MinSamples > 0 {
		ft.minSamples = snap.MinSamples
	}
	if snap.StabilityAlpha > 0 && snap.StabilityAlpha <= 1 {
		ft.stabilityAlpha = snap.StabilityAlpha
	}
	if snap.MaxUnique > 1 {
		ft.maxUnique = snap.MaxUnique
	}

	for code, fs := range snap.Features {
		st, ok := ft.stats[code]
		if !ok {
			w := ft.base.Weights[code]
			if w <= 0 {
				continue
			}
			st = &featureStat{prior: float64(w)}
			ft.stats[code] = st
		}
		st.stability = clamp(fs.Stability, 0, 1)
		st.pairCount = fs.PairCount
		if fs.Counts != nil {
			st.counts = maps.Clone(fs.Counts)
		} else {
			st.counts = make(map[string]uint64)
		}
		st.overflow = fs.Overflow
		st.total = fs.Total
		st.distinctiveness = normalizedEntropy(st)
		st.weight = ft.computeWeight(st)
	}
	ft.publishWeightsLocked()
}

func normalizedEntropy(st *featureStat) float64 {
	if st.total <= 1 {
		return 0
	}
	n := float64(st.total)
	var h float64
	for _, c := range st.counts {
		if c == 0 {
			continue
		}
		p := float64(c) / n
		h -= p * math.Log2(p)
	}
	if st.overflow > 0 {
		// Overflow digests are distinct unseen values approximated as singletons.
		p := 1.0 / n
		h -= float64(st.overflow) * p * math.Log2(p)
	}
	hMax := math.Log2(n)
	if hMax <= 0 {
		return 0
	}
	return clamp(h/hMax, 0, 1)
}

func halveSketch(st *featureStat) {
	var newTotal uint64
	for k, c := range st.counts {
		nc := c / 2
		if nc == 0 {
			delete(st.counts, k)
			continue
		}
		st.counts[k] = nc
		newTotal += nc
	}
	st.overflow /= 2
	newTotal += st.overflow
	st.total = newTotal
}

func cloneProfile(p *fingerprint.Profile) *fingerprint.Profile {
	if p == nil {
		return fingerprint.DefaultBrowserProfile()
	}
	def := fingerprint.DefaultBrowserProfile()
	out := *p
	if len(out.Weights) == 0 {
		out.Weights = maps.Clone(def.Weights)
	} else {
		out.Weights = maps.Clone(out.Weights)
	}
	if out.SameThreshold <= 0 {
		out.SameThreshold = def.SameThreshold
	}
	if out.StableWeight <= 0 {
		out.StableWeight = def.StableWeight
	}
	if out.MinStableEqual <= 0 {
		out.MinStableEqual = def.MinStableEqual
	}
	if out.MinCommon <= 0 {
		out.MinCommon = def.MinCommon
	}
	if out.ChurnThreshold <= 0 {
		out.ChurnThreshold = def.ChurnThreshold
	}
	if out.FeatureHexChars <= 0 {
		out.FeatureHexChars = def.FeatureHexChars
	}
	return &out
}

func clamp(v, lo, hi float64) float64 {
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}

func sigmoid(z float64) float64 {
	if z >= 0 {
		ez := math.Exp(-z)
		return 1.0 / (1.0 + ez)
	}
	ez := math.Exp(z)
	return ez / (1.0 + ez)
}

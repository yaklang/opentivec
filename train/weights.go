package train

import (
	"math"
	"slices"

	"github.com/yaklang/opentivec/fingerprint"
	"github.com/yaklang/opentivec/infer"
)

const (
	defaultMinWeightSamples = 20
	defaultMinFeatureWeight = 0.05
)

// WeightConfig configures offline unsupervised feature stability and distinctiveness calibration.
type WeightConfig struct {
	BaseProfile *fingerprint.Profile
	MinSamples  int
	MinWeight   float64
}

// FeatureReport summarizes offline stability, fleet distinctiveness, and calibrated weight for one feature.
type FeatureReport struct {
	Prior           float64 `json:"prior"`
	Stability       float64 `json:"stability"`
	Distinctiveness float64 `json:"distinctiveness"`
	Observations    int     `json:"observations"`
	Pairs           int     `json:"pairs"`
	Weight          float64 `json:"weight"`
}

// CalibrateFeatureWeights estimates per-feature same-device stability and fleet-wide
// normalized Shannon entropy from ds, smoothly blending with BaseProfile prior weights.
func CalibrateFeatureWeights(ds *Dataset, cfg WeightConfig) (map[string]float64, map[string]FeatureReport) {
	base := infer.NormalizeProfile(cfg.BaseProfile)
	minSamples := cfg.MinSamples
	if minSamples <= 0 {
		minSamples = defaultMinWeightSamples
	}
	minWeight := positiveOr(cfg.MinWeight, defaultMinFeatureWeight)

	maxBase := 1.0
	for _, w := range base.Weights {
		if float64(w) > maxBase {
			maxBase = float64(w)
		}
	}

	type accum struct {
		prior   float64
		counts  map[string]int
		obs     int
		matches int
		pairs   int
	}
	stats := make(map[string]*accum, len(base.Weights))
	for code, w := range base.Weights {
		if w <= 0 {
			continue
		}
		stats[code] = &accum{
			prior:  float64(w),
			counts: make(map[string]int),
		}
	}

	if ds != nil {
		for _, feats := range ds.Observations {
			for code, digest := range feats {
				if digest == "" {
					continue
				}
				if st, ok := stats[code]; ok {
					st.counts[digest]++
					st.obs++
				}
			}
		}
		for _, pair := range ds.StabilityPairs {
			a, b := pair[0], pair[1]
			for code, va := range a {
				vb, ok := b[code]
				if !ok || va == "" || vb == "" {
					continue
				}
				if st, exists := stats[code]; exists {
					st.pairs++
					if va == vb {
						st.matches++
					}
				}
			}
		}
	}

	weights := make(map[string]float64, len(stats))
	reports := make(map[string]FeatureReport, len(stats))
	for code, st := range stats {
		priorStab := clampFloat(st.prior/maxBase, 0.1, 1.0)
		stab := priorStab
		if st.pairs > 0 {
			stab = float64(st.matches) / float64(st.pairs)
		}
		stabBlend := min(1.0, float64(st.pairs)/float64(minSamples))
		effStab := (1.0-stabBlend)*priorStab + stabBlend*stab

		dist := exactNormalizedEntropy(st.counts, st.obs)
		distBlend := min(1.0, float64(st.obs)/float64(minSamples))
		learned := effStab * dist * maxBase
		w := max(minWeight, (1.0-distBlend)*st.prior+distBlend*learned)

		weights[code] = w
		reports[code] = FeatureReport{
			Prior:           st.prior,
			Stability:       stab,
			Distinctiveness: dist,
			Observations:    st.obs,
			Pairs:           st.pairs,
			Weight:          w,
		}
	}

	return weights, reports
}

func exactNormalizedEntropy(counts map[string]int, total int) float64 {
	if total <= 1 || len(counts) <= 1 {
		return 0
	}
	vals := make([]int, 0, len(counts))
	for _, c := range counts {
		if c > 0 {
			vals = append(vals, c)
		}
	}
	if len(vals) <= 1 {
		return 0
	}
	slices.Sort(vals)
	n := float64(total)
	var h float64
	for _, c := range vals {
		p := float64(c) / n
		h -= p * math.Log2(p)
	}
	hMax := math.Log2(n)
	if hMax <= 0 {
		return 0
	}
	return clampFloat(h/hMax, 0, 1)
}

func finite(v float64) bool {
	return !math.IsNaN(v) && !math.IsInf(v, 0)
}

func finiteParameters(bias float64, weights []float64) bool {
	return finite(bias) && !slices.ContainsFunc(weights, func(w float64) bool { return !finite(w) })
}

func positiveOr(v, fallback float64) float64 {
	if v > 0 && finite(v) {
		return v
	}
	return fallback
}

func clampFloat(v, lo, hi float64) float64 {
	if math.IsNaN(v) {
		v = 0
	}
	return min(hi, max(lo, v))
}

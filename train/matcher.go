package train

import (
	"errors"
	"maps"
	"math"

	"github.com/yaklang/opentivec/fingerprint"
	"github.com/yaklang/opentivec/infer"
)

const (
	defaultEpochs            = 250
	defaultLearningRate      = 0.8
	defaultL2                = 1e-3
	defaultWeightClip        = 12.0
	defaultThreshold         = 0.5
	defaultChurnThreshold    = 0.25
	defaultMinPositives      = 10
	defaultMinHardNegatives  = 5
	defaultMinPositiveRecall = 0.80
)

// MatcherTrainConfig configures feature-weight calibration and pairwise matcher training.
type MatcherTrainConfig struct {
	Profile *fingerprint.Profile
	// Anchor optionally supplies baseline MatcherModel parameters toward which L2 regularization
	// anchors weights and bias during hybrid or rolling online training.
	Anchor            *infer.MatcherModel
	Epochs            int
	LearningRate      float64
	L2                float64
	Threshold         float64
	ChurnThreshold    float64
	MinPositives      int // Total weight of weak positives.
	MinHardNegatives  int // Distinct devices with hard negatives.
	MinPositiveRecall float64
	MinWeightSamples  int
}

// MatcherTrainReport bundles the exported read-only infer.MatcherModel and training diagnostics.
type MatcherTrainReport struct {
	Model             infer.MatcherModel       `json:"model"`
	Features          map[string]FeatureReport `json:"features"`
	Gate              GateVerdict              `json:"gate"`
	HardNegatives     int                      `json:"hard_negatives"`
	WeakPositives     int                      `json:"weak_positives"`
	WeakNegatives     int                      `json:"weak_negatives"`
	UnlabeledRecovers int                      `json:"unlabeled_recovers"`
	AmbiguousRecovers int                      `json:"ambiguous_recovers"`

	// HardNegativeDevices is the independent evidence behind HardNegatives, as counted by
	// Dataset.HardNegativeDevices, which MinHardNegatives is compared against.
	HardNegativeDevices int `json:"hard_negative_devices"`
}

type encodedSample struct {
	x      [infer.MatcherDim]float64
	label  float64
	weight float64
}

// TrainMatcher calibrates feature weights and trains a pairwise logistic matcher from ds,
// automatically falling back to Learned=false (calibrated profile rules) when negative evidence
// is sparse or fails the offline evaluation gate.
func TrainMatcher(ds *Dataset, cfg MatcherTrainConfig) (*MatcherTrainReport, error) {
	if ds == nil {
		return nil, errors.New("train: nil dataset")
	}
	prof := infer.NormalizeProfile(cfg.Profile)
	epochs := cfg.Epochs
	if epochs <= 0 {
		epochs = defaultEpochs
	}
	lr := positiveOr(cfg.LearningRate, defaultLearningRate)
	l2 := positiveOr(cfg.L2, defaultL2)
	threshold := cfg.Threshold
	if !(threshold > 0 && threshold < 1) {
		threshold = defaultThreshold
	}
	churnThreshold := cfg.ChurnThreshold
	if !(churnThreshold > 0 && churnThreshold < 1) {
		churnThreshold = defaultChurnThreshold
	}
	minPos := cfg.MinPositives
	if minPos <= 0 {
		minPos = defaultMinPositives
	}
	minHardNeg := cfg.MinHardNegatives
	if minHardNeg <= 0 {
		minHardNeg = defaultMinHardNegatives
	}
	minRecall := cfg.MinPositiveRecall
	if !(minRecall > 0 && minRecall <= 1) {
		minRecall = defaultMinPositiveRecall
	}

	fw, featReports := CalibrateFeatureWeights(ds, WeightConfig{
		BaseProfile: prof,
		MinSamples:  cfg.MinWeightSamples,
	})

	baselineModel := infer.MatcherModel{
		Version:        infer.CurrentMatcherModelVersion,
		Profile:        *prof,
		FeatureWeights: maps.Clone(fw),
		Threshold:      threshold,
		ChurnThreshold: churnThreshold,
		Learned:        false,
	}
	baselineMatcher, err := infer.NewMatcher(baselineModel)
	if err != nil {
		return nil, err
	}

	report := &MatcherTrainReport{
		Model:               baselineModel,
		Features:            featReports,
		HardNegatives:       ds.HardNegatives,
		HardNegativeDevices: ds.HardNegativeDevices(),
		WeakPositives:       ds.WeakPositives,
		WeakNegatives:       ds.WeakNegatives,
		UnlabeledRecovers:   ds.UnlabeledRecovers,
		AmbiguousRecovers:   ds.AmbiguousRecovers,
	}

	if !sufficientPositives(ds, minPos) || report.HardNegativeDevices < minHardNeg {
		report.Gate = EvaluateMatcherGate(ds, nil, baselineMatcher, minPos, minHardNeg, minRecall)
		return report, nil
	}

	totalFeatures := float64(len(prof.Weights))
	sortedCodes := infer.SortedProfileCodes(prof)
	var encoded []encodedSample
	var posWeightSum, negWeightSum float64
	for _, s := range ds.Samples {
		x, _, _, common := infer.ExtractPairFeaturesOrdered(prof, sortedCodes, fw, totalFeatures, s.A, s.B)
		if common == 0 {
			continue
		}
		if !finite(s.Label) {
			return nil, errors.New("train: non-finite matcher label")
		}
		w := positiveOr(s.Weight, 1.0)
		encoded = append(encoded, encodedSample{
			x:      x,
			label:  s.Label,
			weight: w,
		})
		if s.Label >= 0.5 {
			posWeightSum += w
		} else {
			negWeightSum += w
		}
	}
	if posWeightSum == 0 || negWeightSum == 0 {
		report.Gate = EvaluateMatcherGate(ds, nil, baselineMatcher, minPos, minHardNeg, minRecall)
		return report, nil
	}

	// Deterministic full-batch class-balanced L2 logistic regression (anchored to Anchor when Learned).
	var anchorW [infer.MatcherDim]float64
	var anchorB float64
	hasAnchor := cfg.Anchor != nil && cfg.Anchor.Learned
	if hasAnchor {
		if !finiteParameters(cfg.Anchor.Bias, cfg.Anchor.Weights[:]) {
			return nil, errors.New("train: non-finite matcher anchor")
		}
		anchorW = cfg.Anchor.Weights
		anchorB = cfg.Anchor.Bias
	}
	weights := anchorW
	bias := anchorB
	for ep := range epochs {
		var gradW [infer.MatcherDim]float64
		var gradB float64
		for _, es := range encoded {
			normW := es.weight / (2.0 * negWeightSum)
			if es.LabelPositive() {
				normW = es.weight / (2.0 * posWeightSum)
			}
			z := bias
			for d := range infer.MatcherDim {
				z += weights[d] * es.x[d]
			}
			pred := sigmoid(z)
			diff := (pred - es.label) * normW
			for d := range infer.MatcherDim {
				gradW[d] += diff * es.x[d]
			}
			gradB += diff
		}
		step := lr / (1.0 + 0.005*float64(ep))
		for d := range infer.MatcherDim {
			g := gradW[d] + l2*(weights[d]-anchorW[d])
			weights[d] = clampFloat(weights[d]-step*g, -defaultWeightClip, defaultWeightClip)
		}
		gBias := gradB
		if hasAnchor {
			gBias += l2 * (bias - anchorB)
		}
		bias = clampFloat(bias-step*gBias, -defaultWeightClip, defaultWeightClip)
	}

	candidateModel := infer.MatcherModel{
		Version:        infer.CurrentMatcherModelVersion,
		Profile:        *prof,
		FeatureWeights: maps.Clone(fw),
		Weights:        weights,
		Bias:           bias,
		Threshold:      threshold,
		ChurnThreshold: churnThreshold,
		Learned:        true,
	}
	candidateMatcher, err := infer.NewMatcher(candidateModel)
	if err != nil {
		return nil, err
	}

	gate := EvaluateMatcherGate(ds, candidateMatcher, baselineMatcher, minPos, minHardNeg, minRecall)
	report.Gate = gate
	if gate.Admitted {
		report.Model = candidateMatcher.Model()
	}
	return report, nil
}

func (s encodedSample) LabelPositive() bool {
	return s.label >= 0.5
}

func sigmoid(z float64) float64 {
	if z >= 0 {
		ez := math.Exp(-z)
		return 1.0 / (1.0 + ez)
	}
	ez := math.Exp(z)
	return ez / (1.0 + ez)
}

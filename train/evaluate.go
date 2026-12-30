package train

import (
	"math"

	"github.com/yaklang/opentivec/fingerprint"
	"github.com/yaklang/opentivec/infer"
)

// EvalMetrics summarizes pairwise matching accuracy on positive and hard-negative samples.
// PositiveRecall, HardNegativeFPR and BalancedAccuracy weigh samples by PairSample.Weight,
// while the Correct and Total fields count them.
type EvalMetrics struct {
	PositiveRecall      float64 `json:"positive_recall"`
	HardNegativeFPR     float64 `json:"hard_negative_fpr"`
	HardNegativeCorrect int     `json:"hard_negative_correct"`
	HardNegativeTotal   int     `json:"hard_negative_total"`
	PositiveCorrect     int     `json:"positive_correct"`
	PositiveTotal       int     `json:"positive_total"`
	BalancedAccuracy    float64 `json:"balanced_accuracy"`
}

// GateVerdict records whether a learned pairwise matcher passed offline safety admission
// compared against the calibrated profile-rule baseline.
type GateVerdict struct {
	Admitted  bool        `json:"admitted"`
	Reason    string      `json:"reason"`
	Candidate EvalMetrics `json:"candidate"`
	Baseline  EvalMetrics `json:"baseline"`
}

// EvaluateMatcher computes positive recall and hard-negative false-positive rate for m on ds.
func EvaluateMatcher(ds *Dataset, m fingerprint.Matcher) EvalMetrics {
	var out EvalMetrics
	if ds == nil || m == nil {
		return out
	}
	var recalledWeight, positiveWeight, correctWeight, totalWeight float64
	for _, s := range ds.Samples {
		switch s.Kind {
		case PairWeakPositive:
			w := positiveOr(s.Weight, 1.0)
			out.PositiveTotal++
			positiveWeight += w
			if m.Same(s.A, s.B) {
				out.PositiveCorrect++
				recalledWeight += w
			}
		case PairHardNegative:
			w := positiveOr(s.Weight, 1.0)
			out.HardNegativeTotal++
			totalWeight += w
			if !m.Same(s.A, s.B) {
				out.HardNegativeCorrect++
				correctWeight += w
			}
		}
	}
	if out.PositiveTotal > 0 {
		out.PositiveRecall = recalledWeight / positiveWeight
	}
	var tnr float64
	if out.HardNegativeTotal > 0 {
		tnr = correctWeight / totalWeight
		out.HardNegativeFPR = 1.0 - tnr
	}
	if out.PositiveTotal > 0 && out.HardNegativeTotal > 0 {
		out.BalancedAccuracy = 0.5 * (out.PositiveRecall + tnr)
	} else if out.PositiveTotal > 0 {
		out.BalancedAccuracy = out.PositiveRecall
	}
	return out
}

// sufficientPositives reports whether the weak positives of ds weigh at least minPositives, so
// repeated observations of one device count only up to its weight cap.
func sufficientPositives(ds *Dataset, minPositives int) bool {
	var total float64
	for _, s := range ds.Samples {
		if s.Kind == PairWeakPositive {
			total += positiveOr(s.Weight, 1.0)
		}
	}
	return total+1e-9 >= float64(minPositives)
}

// HardNegativeDevices counts the distinct devices that contributed hard negatives, bounding
// each recovered device, candidate fingerprint, and current fingerprint to at most one so
// repeated recoveries of one device or fingerprint do not add up to sufficient evidence.
func (ds *Dataset) HardNegativeDevices() int {
	if ds == nil {
		return 0
	}
	type hardNegKeys struct {
		oldKey  string
		candKey string
		currKey string
	}
	var items []hardNegKeys
	for _, s := range ds.Samples {
		if s.Kind != PairHardNegative {
			continue
		}
		candFP := featuresFingerprint(s.A)
		if candFP == "" {
			candFP = "dev:" + s.DeviceDigest
		}
		currFP := featuresFingerprint(s.B)
		if currFP == "" {
			currFP = "dev:" + s.DeviceDigest
		}
		items = append(items, hardNegKeys{
			oldKey:  s.Owner + "\x00" + s.DeviceDigest,
			candKey: s.Owner + "\x00" + candFP,
			currKey: s.Owner + "\x00" + currFP,
		})
	}
	if len(items) == 0 {
		return 0
	}
	weights := make([]float64, len(items))
	for i := range weights {
		weights[i] = 1.0
	}
	capBy := func(keyFn func(hardNegKeys) string) {
		groups := make(map[string][]int)
		for i, it := range items {
			k := keyFn(it)
			groups[k] = append(groups[k], i)
		}
		for _, idxs := range groups {
			var total float64
			for _, idx := range idxs {
				total += weights[idx]
			}
			if total > 1.0 {
				scale := 1.0 / total
				for _, idx := range idxs {
					weights[idx] *= scale
				}
			}
		}
	}
	capBy(func(it hardNegKeys) string { return it.oldKey })
	capBy(func(it hardNegKeys) string { return it.candKey })
	capBy(func(it hardNegKeys) string { return it.currKey })
	var total float64
	for _, w := range weights {
		total += w
	}
	return int(math.Floor(total + 1e-9))
}

// EvaluateMatcherGate compares a learned candidate matcher against the calibrated profile-threshold
// baseline and rejects learned parameters when evidence is sparse or regresses on hard negatives.
// minPositives is the total PairSample.Weight of weak positives, which is their number unless
// weights are capped. minHardNegatives is the number of distinct devices with hard negatives.
func EvaluateMatcherGate(
	ds *Dataset,
	candidate *infer.Matcher,
	baseline *infer.Matcher,
	minPositives int,
	minHardNegatives int,
	minPositiveRecall float64,
) GateVerdict {
	baseMetrics := EvaluateMatcher(ds, baseline)
	candMetrics := baseMetrics
	if candidate != nil {
		candMetrics = EvaluateMatcher(ds, candidate)
	}

	if ds == nil || !sufficientPositives(ds, minPositives) {
		return GateVerdict{
			Admitted:  false,
			Reason:    "insufficient_positives",
			Candidate: candMetrics,
			Baseline:  baseMetrics,
		}
	}
	if ds.HardNegativeDevices() < minHardNegatives {
		return GateVerdict{
			Admitted:  false,
			Reason:    "insufficient_hard_negatives",
			Candidate: candMetrics,
			Baseline:  baseMetrics,
		}
	}
	if candidate == nil {
		return GateVerdict{
			Admitted:  false,
			Reason:    "candidate_unavailable",
			Candidate: candMetrics,
			Baseline:  baseMetrics,
		}
	}
	if candMetrics.HardNegativeFPR > baseMetrics.HardNegativeFPR+1e-9 {
		return GateVerdict{
			Admitted:  false,
			Reason:    "hard_negative_fpr_regression",
			Candidate: candMetrics,
			Baseline:  baseMetrics,
		}
	}
	if candMetrics.PositiveRecall+1e-9 < minPositiveRecall {
		return GateVerdict{
			Admitted:  false,
			Reason:    "positive_recall_below_floor",
			Candidate: candMetrics,
			Baseline:  baseMetrics,
		}
	}
	if candMetrics.BalancedAccuracy+1e-9 < baseMetrics.BalancedAccuracy {
		return GateVerdict{
			Admitted:  false,
			Reason:    "balanced_accuracy_regression",
			Candidate: candMetrics,
			Baseline:  baseMetrics,
		}
	}
	return GateVerdict{
		Admitted:  true,
		Reason:    "admitted",
		Candidate: candMetrics,
		Baseline:  baseMetrics,
	}
}

// EvaluateMatcherIncumbentGate evaluates candidate against the currently serving online incumbent
// on an entity-disjoint holdout validation Dataset. When validation samples are sparse or
// candidate regresses on hard-negative FPR, positive recall floor, or balanced accuracy,
// it rejects publication so the serving incumbent remains active.
func EvaluateMatcherIncumbentGate(
	valDS *Dataset,
	candidate *infer.Matcher,
	incumbent *infer.Matcher,
	minValPositives int,
	minValHardNegatives int,
	minPositiveRecall float64,
) GateVerdict {
	if minValPositives <= 0 {
		minValPositives = 4
	}
	if minValHardNegatives <= 0 {
		minValHardNegatives = 2
	}
	if !(minPositiveRecall > 0 && minPositiveRecall <= 1) {
		minPositiveRecall = defaultMinPositiveRecall
	}
	return EvaluateMatcherGate(valDS, candidate, incumbent, minValPositives, minValHardNegatives, minPositiveRecall)
}

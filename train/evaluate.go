package train

import (
	"github.com/yaklang/opentivec/fingerprint"
	"github.com/yaklang/opentivec/infer"
)

// EvalMetrics summarizes pairwise matching accuracy on positive and hard-negative samples.
// HardNegativeFPR and BalancedAccuracy weigh hard negatives by PairSample.Weight, while
// HardNegativeCorrect and HardNegativeTotal count them.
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
	var correctWeight, totalWeight float64
	for _, s := range ds.Samples {
		switch s.Kind {
		case PairWeakPositive:
			out.PositiveTotal++
			if m.Same(s.A, s.B) {
				out.PositiveCorrect++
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
		out.PositiveRecall = float64(out.PositiveCorrect) / float64(out.PositiveTotal)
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

// hardNegativeDevices counts the devices that contributed hard negatives, so repeated
// recoveries of one device do not add up to sufficient evidence.
func hardNegativeDevices(ds *Dataset) int {
	devices := make(map[[2]string]struct{})
	for _, s := range ds.Samples {
		if s.Kind == PairHardNegative {
			devices[[2]string{s.Owner, s.DeviceDigest}] = struct{}{}
		}
	}
	return len(devices)
}

// EvaluateMatcherGate compares a learned candidate matcher against the calibrated profile-threshold
// baseline and rejects learned parameters when evidence is sparse or regresses on hard negatives.
// minHardNegatives is the number of distinct devices with hard negatives.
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

	if ds == nil || ds.WeakPositives < minPositives {
		return GateVerdict{
			Admitted:  false,
			Reason:    "insufficient_positives",
			Candidate: candMetrics,
			Baseline:  baseMetrics,
		}
	}
	if hardNegativeDevices(ds) < minHardNegatives {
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

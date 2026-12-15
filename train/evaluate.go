package train

import (
	"github.com/yaklang/opentivec/fingerprint"
	"github.com/yaklang/opentivec/infer"
)

// EvalMetrics summarizes pairwise matching accuracy on positive and hard-negative samples.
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
	for _, s := range ds.Samples {
		switch s.Kind {
		case PairWeakPositive:
			out.PositiveTotal++
			if m.Same(s.A, s.B) {
				out.PositiveCorrect++
			}
		case PairHardNegative:
			out.HardNegativeTotal++
			if !m.Same(s.A, s.B) {
				out.HardNegativeCorrect++
			}
		}
	}
	if out.PositiveTotal > 0 {
		out.PositiveRecall = float64(out.PositiveCorrect) / float64(out.PositiveTotal)
	}
	var tnr float64
	if out.HardNegativeTotal > 0 {
		tnr = float64(out.HardNegativeCorrect) / float64(out.HardNegativeTotal)
		out.HardNegativeFPR = 1.0 - tnr
	}
	if out.PositiveTotal > 0 && out.HardNegativeTotal > 0 {
		out.BalancedAccuracy = 0.5 * (out.PositiveRecall + tnr)
	} else if out.PositiveTotal > 0 {
		out.BalancedAccuracy = out.PositiveRecall
	}
	return out
}

// EvaluateMatcherGate compares a learned candidate matcher against the calibrated profile-threshold
// baseline and rejects learned parameters when evidence is sparse or regresses on hard negatives.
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
	if ds.HardNegatives < minHardNegatives {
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

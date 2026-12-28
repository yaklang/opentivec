package adaptive

import (
	"cmp"
	"encoding/binary"
	"hash/fnv"
	"math"
	"slices"

	"github.com/yaklang/opentivec/infer"
	"github.com/yaklang/opentivec/telemetry"
	"github.com/yaklang/opentivec/train"
)

const (
	defaultRiskV2Epochs     = 250
	defaultRiskV2LR         = 0.6
	defaultRiskV2L2         = 1e-2
	defaultRiskV2WeightClip = 10.0
)

type riskV2Sample struct {
	entityKey string
	input     infer.RiskFeaturesV2
	label     float64
	weight    float64
}

type riskV2Dataset struct {
	samples   []riskV2Sample
	positives int
	negatives int
}

func evaluateRiskCycleV2(
	fullDS *train.RiskDataset,
	events []telemetry.Event,
	fbBehaviors map[string]infer.RiskBehaviorInput,
	fbStats externalFeedbackStats,
	cfg normalizedConfig,
	anchor *infer.RiskModel,
	incumbent *infer.RiskScorer,
	blocked map[string]bool,
) riskEvalOutcome {
	behaviorByEvent := collectDecisionBehaviors(events, fbBehaviors)
	trainV2, valV2 := buildSplitRiskV2(fullDS, behaviorByEvent, cfg.ValidationRatio, cfg.SplitSeed)

	out := riskEvalOutcome{
		summary: RiskStepSummary{
			TrainPositives:            trainV2.positives,
			TrainNegatives:            trainV2.negatives,
			ValPositives:              valV2.positives,
			ValNegatives:              valV2.negatives,
			ImmatureDecisions:         fullDS.ImmatureDecisions,
			LossTaintedDecisions:      fullDS.LossTaintedDecisions,
			LossTaintedBans:           fullDS.LossTaintedBans,
			QuarantinedDecisions:      fullDS.QuarantinedDecisions,
			NeutralizedPolicyLift:     fullDS.NeutralizedPolicyLift,
			FalsePositiveLifts:        fullDS.FalsePositiveLifts,
			ExternalFeedbackPositives: fbStats.positives,
			ExternalFeedbackNegatives: fbStats.negatives,
			ChallengeCalibrations:     fbStats.challenges,
		},
	}

	candModel, trainGate, err := trainRiskV2(trainV2, anchor, cfg)
	if err != nil {
		out.summary.Error = err.Error()
		return out
	}
	if !candModel.Learned {
		out.summary.Gate = trainGate
		return out
	}
	cand, err := infer.NewRiskScorer(candModel)
	if err != nil {
		out.summary.Error = err.Error()
		return out
	}
	out.summary.Digest = cand.Digest()

	if blocked[cand.Digest()] {
		out.summary.Gate = train.RiskGateVerdict{
			Admitted: false,
			Reason:   "blocked_after_rollback",
		}
		return out
	}

	gate := evaluateRiskIncumbentGateV2(valV2, cand, incumbent, cfg.MinValRiskPositives, cfg.MinValRiskNegatives)
	out.summary.Gate = gate
	if gate.Admitted {
		out.candidate = cand
	}
	return out
}

func collectDecisionBehaviors(
	events []telemetry.Event,
	fbBehaviors map[string]infer.RiskBehaviorInput,
) map[string]infer.RiskBehaviorInput {
	out := make(map[string]infer.RiskBehaviorInput, len(fbBehaviors))
	for k, v := range fbBehaviors {
		out[k] = v
	}
	for _, ev := range events {
		if ev.Kind == telemetry.KindDecision && ev.Decision != nil && ev.Decision.RiskBehavior != nil {
			out[telemetry.EventKey(ev)] = toInferRiskBehavior(*ev.Decision.RiskBehavior)
		}
	}
	return out
}

func buildSplitRiskV2(
	fullDS *train.RiskDataset,
	behaviors map[string]infer.RiskBehaviorInput,
	valRatio float64,
	seed uint64,
) (*riskV2Dataset, *riskV2Dataset) {
	trainV2 := &riskV2Dataset{}
	valV2 := &riskV2Dataset{}
	if fullDS == nil {
		return trainV2, valV2
	}
	for _, s := range fullDS.Samples {
		beh, ok := behaviors[s.EventKey]
		if !ok && s.TriggerEventKey != "" {
			beh = behaviors[s.TriggerEventKey]
		}
		sample := riskV2Sample{
			entityKey: s.EntityKey,
			input:     infer.RiskFeaturesV2{RiskInput: s.Input, RiskBehaviorInput: beh},
			label:     s.Label,
			weight:    s.Weight,
		}
		dst := trainV2
		if selectEntityHoldout("risk:"+s.EntityKey, valRatio, seed) {
			dst = valV2
		}
		dst.samples = append(dst.samples, sample)
		if sample.label >= 0.5 {
			dst.positives++
		} else {
			dst.negatives++
		}
	}
	return trainV2, valV2
}

func selectEntityHoldout(key string, valRatio float64, seed uint64) bool {
	if !(valRatio > 0 && valRatio < 1) {
		return false
	}
	h := fnv.New64a()
	var buf [8]byte
	binary.LittleEndian.PutUint64(buf[:], seed)
	_, _ = h.Write(buf[:])
	_, _ = h.Write([]byte(key))
	const denom = 10000
	threshold := uint64(math.Round(valRatio * denom))
	return h.Sum64()%denom < threshold
}

func trainRiskV2(
	ds *riskV2Dataset,
	anchor *infer.RiskModel,
	cfg normalizedConfig,
) (infer.RiskModel, train.RiskGateVerdict, error) {
	baseline := infer.NewDefaultRiskScorerV2()
	baseMetrics := evalRiskV2Metrics(ds, baseline)

	posEvidence, negEvidence := riskV2Evidence(ds)
	if !sufficientEvidence(posEvidence, cfg.MinTrainRiskPositives) {
		return baseline.Model(), train.RiskGateVerdict{
			Admitted: false, Reason: "insufficient_positives", Candidate: baseMetrics, Baseline: baseMetrics,
		}, nil
	}
	if !sufficientEvidence(negEvidence, cfg.MinTrainRiskNegatives) {
		return baseline.Model(), train.RiskGateVerdict{
			Admitted: false, Reason: "insufficient_negatives", Candidate: baseMetrics, Baseline: baseMetrics,
		}, nil
	}

	priorW, priorB := resolveRiskV2Priors(anchor)
	weights, bias := fitRiskV2Logistic(ds, priorW, priorB, cfg)
	candModel := infer.NewRiskModelV2(weights, bias, true)
	candScorer, err := infer.NewRiskScorer(candModel)
	if err != nil {
		return baseline.Model(), train.RiskGateVerdict{}, err
	}
	candMetrics := evalRiskV2Metrics(ds, candScorer)
	if candMetrics.AUC+1e-6 < baseMetrics.AUC {
		return baseline.Model(), train.RiskGateVerdict{
			Admitted: false, Reason: "auc_regression", Candidate: candMetrics, Baseline: baseMetrics,
		}, nil
	}
	if candMetrics.ScoreGap <= 0.05 {
		return baseline.Model(), train.RiskGateVerdict{
			Admitted: false, Reason: "insufficient_score_separation", Candidate: candMetrics, Baseline: baseMetrics,
		}, nil
	}
	return candScorer.Model(), train.RiskGateVerdict{
		Admitted: true, Reason: "admitted", Candidate: candMetrics, Baseline: baseMetrics,
	}, nil
}

func resolveRiskV2Priors(anchor *infer.RiskModel) ([infer.RiskDimV2]float64, float64) {
	priorW, priorB := infer.DefaultRiskPriorsV2()
	if anchor == nil || !anchor.Learned {
		return priorW, priorB
	}
	limit := infer.RiskDim
	if anchor.FeatureSpace == infer.RiskFeatureSpaceV2 {
		limit = infer.RiskDimV2
	}
	all := anchor.AllWeightsV2()
	for d := range limit {
		if !math.IsNaN(all[d]) && !math.IsInf(all[d], 0) {
			priorW[d] = projectRiskV2Weight(d, all[d])
		}
	}
	if !math.IsNaN(anchor.Bias) && !math.IsInf(anchor.Bias, 0) {
		priorB = clampRange(anchor.Bias, -defaultRiskV2WeightClip, defaultRiskV2WeightClip)
	}
	return priorW, priorB
}

func fitRiskV2Logistic(
	ds *riskV2Dataset,
	priorW [infer.RiskDimV2]float64,
	priorB float64,
	cfg normalizedConfig,
) ([infer.RiskDimV2]float64, float64) {
	epochs := cfg.RiskEpochs
	if epochs <= 0 {
		epochs = defaultRiskV2Epochs
	}
	lr := positiveFinite(cfg.RiskLR, defaultRiskV2LR)
	l2 := positiveFinite(cfg.RiskL2, defaultRiskV2L2)

	type enc struct {
		x      [infer.RiskDimV2]float64
		label  float64
		weight float64
	}
	encoded := make([]enc, 0, len(ds.samples))
	var posW, negW float64
	for _, s := range ds.samples {
		w := positiveFinite(s.weight, 1.0)
		encoded = append(encoded, enc{x: infer.EncodeRiskVectorV2(s.input), label: s.label, weight: w})
		if s.label >= 0.5 {
			posW += w
		} else {
			negW += w
		}
	}

	weights := priorW
	bias := priorB
	for ep := range epochs {
		var gradW [infer.RiskDimV2]float64
		var gradB float64
		for _, es := range encoded {
			normW := es.weight / (2.0 * negW)
			if es.label >= 0.5 {
				normW = es.weight / (2.0 * posW)
			}
			z := bias
			for d := range infer.RiskDimV2 {
				z += weights[d] * es.x[d]
			}
			diff := (sigmoidV2(z) - es.label) * normW
			for d := range infer.RiskDimV2 {
				gradW[d] += diff * es.x[d]
			}
			gradB += diff
		}
		step := lr / (1.0 + 0.005*float64(ep))
		for d := range infer.RiskDimV2 {
			g := gradW[d] + l2*(weights[d]-priorW[d])
			weights[d] = projectRiskV2Weight(d, weights[d]-step*g)
		}
		gBias := gradB + l2*(bias-priorB)
		bias = clampRange(bias-step*gBias, -defaultRiskV2WeightClip, defaultRiskV2WeightClip)
	}
	return weights, bias
}

func projectRiskV2Weight(dim int, v float64) float64 {
	if dim == infer.RiskDim || dim == infer.RiskDim+1 {
		return clampRange(v, -defaultRiskV2WeightClip, 0)
	}
	if dim == infer.RiskDim+6 {
		return clampRange(v, -defaultRiskV2WeightClip, defaultRiskV2WeightClip)
	}
	return clampRange(v, 0, defaultRiskV2WeightClip)
}

func evaluateRiskIncumbentGateV2(
	valDS *riskV2Dataset,
	candidate *infer.RiskScorer,
	incumbent *infer.RiskScorer,
	minValPos int,
	minValNeg int,
) train.RiskGateVerdict {
	if minValPos <= 0 {
		minValPos = defaultMinRiskValPos
	}
	if minValNeg <= 0 {
		minValNeg = defaultMinRiskValNeg
	}
	if incumbent == nil {
		incumbent = infer.NewDefaultRiskScorerV2()
	}
	baseMetrics := evalRiskV2Metrics(valDS, incumbent)
	candMetrics := baseMetrics
	if candidate != nil {
		candMetrics = evalRiskV2Metrics(valDS, candidate)
	}
	var posEvidence, negEvidence float64
	if valDS != nil {
		posEvidence, negEvidence = riskV2Evidence(valDS)
	}
	if !sufficientEvidence(posEvidence, minValPos) {
		return train.RiskGateVerdict{Admitted: false, Reason: "insufficient_positives", Candidate: candMetrics, Baseline: baseMetrics}
	}
	if !sufficientEvidence(negEvidence, minValNeg) {
		return train.RiskGateVerdict{Admitted: false, Reason: "insufficient_negatives", Candidate: candMetrics, Baseline: baseMetrics}
	}
	if candidate == nil {
		return train.RiskGateVerdict{Admitted: false, Reason: "candidate_unavailable", Candidate: candMetrics, Baseline: baseMetrics}
	}
	if candMetrics.AUC+1e-6 < baseMetrics.AUC {
		return train.RiskGateVerdict{Admitted: false, Reason: "auc_regression", Candidate: candMetrics, Baseline: baseMetrics}
	}
	if candMetrics.ScoreGap <= 0.05 || candMetrics.ScoreGap+1e-6 < baseMetrics.ScoreGap*0.9 {
		return train.RiskGateVerdict{Admitted: false, Reason: "insufficient_score_separation", Candidate: candMetrics, Baseline: baseMetrics}
	}
	return train.RiskGateVerdict{Admitted: true, Reason: "admitted", Candidate: candMetrics, Baseline: baseMetrics}
}

// riskV2Evidence sums the sample weights of each class. A sample counts at most once, so
// corrective weights above 1 do not stand in for missing samples.
func riskV2Evidence(ds *riskV2Dataset) (positives, negatives float64) {
	for _, s := range ds.samples {
		w := min(positiveFinite(s.weight, 1.0), 1.0)
		if s.label >= 0.5 {
			positives += w
		} else {
			negatives += w
		}
	}
	return positives, negatives
}

// sufficientEvidence compares a class weight with its minimum, tolerating rounding in scaled weights.
func sufficientEvidence(weight float64, minimum int) bool {
	return weight+1e-9 >= float64(minimum)
}

type weightedScore struct {
	score, weight float64
}

func compareWeightedScores(a, b weightedScore) int {
	return cmp.Or(cmp.Compare(a.score, b.score), cmp.Compare(a.weight, b.weight))
}

func evalRiskV2Metrics(ds *riskV2Dataset, scorer *infer.RiskScorer) train.RiskEvalMetrics {
	var m train.RiskEvalMetrics
	if ds == nil || scorer == nil {
		return m
	}
	var posScores, negScores []weightedScore
	var posSum, negSum, posWeight, negWeight float64
	for _, s := range ds.samples {
		score, _ := scorer.ScoreV2(s.input)
		w := positiveFinite(s.weight, 1.0)
		if s.label >= 0.5 {
			posScores = append(posScores, weightedScore{score, w})
			posSum += w * score
			posWeight += w
		} else {
			negScores = append(negScores, weightedScore{score, w})
			negSum += w * score
			negWeight += w
		}
	}
	if len(posScores) > 0 {
		m.MeanPositive = posSum / posWeight
	}
	if len(negScores) > 0 {
		m.MeanNegative = negSum / negWeight
	}
	m.ScoreGap = m.MeanPositive - m.MeanNegative
	if len(posScores) > 0 && len(negScores) > 0 {
		m.AUC = pairwiseWins(posScores, negScores) / (posWeight * negWeight)
	}
	return m
}

// pairwiseWins sums the weight products of pairs in which the positive ranks higher, and half
// of those that tie.
func pairwiseWins(posScores, negScores []weightedScore) float64 {
	slices.SortFunc(posScores, compareWeightedScores)
	slices.SortFunc(negScores, compareWeightedScores)
	var lower, upper int
	var lowerWeight, upperWeight, wins float64
	for _, ps := range posScores {
		for lower < len(negScores) && ps.score-negScores[lower].score > 1e-12 {
			lowerWeight += negScores[lower].weight
			lower++
		}
		if upper < lower {
			upper, upperWeight = lower, lowerWeight
		}
		for upper < len(negScores) && negScores[upper].score-ps.score <= 1e-12 {
			upperWeight += negScores[upper].weight
			upper++
		}
		wins += ps.weight * (lowerWeight + 0.5*(upperWeight-lowerWeight))
	}
	return wins
}

func sigmoidV2(z float64) float64 {
	if z >= 0 {
		return 1.0 / (1.0 + math.Exp(-z))
	}
	e := math.Exp(z)
	return e / (1.0 + e)
}

func positiveFinite(v, fallback float64) float64 {
	if math.IsNaN(v) || math.IsInf(v, 0) || v <= 0 {
		return fallback
	}
	return v
}

func clampRange(v, lo, hi float64) float64 {
	if math.IsNaN(v) || v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}

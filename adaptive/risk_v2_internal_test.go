package adaptive

import (
	"math"
	"testing"

	"github.com/yaklang/opentivec/infer"
)

func TestRiskV2GateWeighsSamples(t *testing.T) {
	positive := infer.RiskInput{HeaderMismatch: true}
	heavyClean, lightClean := infer.RiskInput{EnvMismatch: true}, infer.RiskInput{CanvasNoise: true}
	// scorer ranks the high group above the positives and the other clean group below them.
	scorer := func(high infer.RiskInput) *infer.RiskScorer {
		var weights [infer.RiskDimV2]float64
		mid := infer.EncodeRiskVectorV2(infer.RiskFeaturesV2{RiskInput: positive})
		top := infer.EncodeRiskVectorV2(infer.RiskFeaturesV2{RiskInput: high})
		for d := range infer.RiskDim {
			weights[d] = 2*mid[d] + 4*top[d]
		}
		s, err := infer.NewRiskScorer(infer.NewRiskModelV2(weights, -2, true))
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	ds := &riskV2Dataset{positives: 3, negatives: 106}
	add := func(n int, input infer.RiskInput, label, weight float64) {
		for range n {
			ds.samples = append(ds.samples, riskV2Sample{input: infer.RiskFeaturesV2{RiskInput: input}, label: label, weight: weight})
		}
	}
	add(3, positive, 1, 1)
	add(6, heavyClean, 0, 1)
	add(100, lightClean, 0, 0.04)

	heavy, light := scorer(lightClean), scorer(heavyClean)
	if auc := evalRiskV2Metrics(ds, heavy).AUC; math.Abs(auc-0.6) > 1e-9 {
		t.Errorf("AUC of the heavy group scorer = %v, want 0.6", auc)
	}
	if gate := evaluateRiskIncumbentGateV2(ds, light, heavy, 3, 3); gate.Admitted || gate.Reason != "auc_regression" {
		t.Errorf("candidate with a lower weighted AUC: %+v", gate)
	}
	// The clean samples weigh 10 in total.
	if gate := evaluateRiskIncumbentGateV2(ds, heavy, heavy, 3, 10); gate.Reason == "insufficient_negatives" {
		t.Errorf("clean weight equal to the minimum: %+v", gate)
	}
	if gate := evaluateRiskIncumbentGateV2(ds, heavy, heavy, 3, 11); gate.Reason != "insufficient_negatives" {
		t.Errorf("clean weight below the minimum: %+v", gate)
	}
	cfg := normalizedConfig{Config: Config{MinTrainRiskPositives: 3, MinTrainRiskNegatives: 11}}
	if _, gate, err := trainRiskV2(ds, nil, cfg); err != nil || gate.Reason != "insufficient_negatives" {
		t.Errorf("training clean weight below the minimum: %+v err=%v", gate, err)
	}
}

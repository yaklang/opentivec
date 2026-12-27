package infer

import (
	"encoding/json"
	"math"
	"path/filepath"
	"testing"
)

func TestEncodeRiskVectorV2FormulaAndBounds(t *testing.T) {
	in := RiskFeaturesV2{
		RiskInput: RiskInput{
			ChurnCount:         5,
			CanvasNoise:        true,
			FeatureMissingRate: 0.5,
			PriorBans:          3,
		},
		RiskBehaviorInput: RiskBehaviorInput{
			ActiveDays:       7,
			OKCount:          10,
			DecayedR:         45.0,
			Slow7d:           6,
			Slow7dCap:        15,
			E2Shapes24h:      2,
			E2ShapeQuota24h:  4,
			DriftSeverity:    DriftSeverityWeak,
			SharedEgressFlag: true,
		},
	}

	got := EncodeRiskVectorV2(in)
	wantBehavior := [RiskBehaviorDim]float64{
		7.0 / 14.0,
		math.Log1p(10) / math.Log1p(100),
		0.45,
		6.0 / 15.0,
		2.0 / 4.0,
		0.5,
		1.0,
	}
	for i, w := range wantBehavior {
		if math.Abs(got[RiskDim+i]-w) > 1e-12 {
			t.Fatalf("behavior dim %d: got %.12f, want %.12f", i, got[RiskDim+i], w)
		}
	}

	extreme := RiskBehaviorInput{
		ActiveDays:       -3,
		OKCount:          1000,
		DecayedR:         math.NaN(),
		Slow7d:           30,
		E2Shapes24h:      9,
		DriftSeverity:    math.Inf(1),
		SharedEgressFlag: false,
	}
	eb := EncodeRiskBehaviorVector(extreme)
	wantExtreme := [RiskBehaviorDim]float64{0, 1, 0, 1, 1, 1, 0}
	for i, w := range wantExtreme {
		if eb[i] != w {
			t.Fatalf("extreme dim %d: got %v, want %v", i, eb[i], w)
		}
	}
}

func TestRiskScorerV1BackwardCompat(t *testing.T) {
	v1JSON := []byte(`{
		"version": 1,
		"feature_space": "risk13.v1",
		"weights": [1.5, 1.2, 1.0, 0.6, 0.4, 0.3, 0.8, 2.0, 1.3, 1.4, 1.1, 1.2, 1.0],
		"bias": -2.2,
		"learned": true
	}`)
	sV1, err := ParseRiskScorer(v1JSON)
	if err != nil {
		t.Fatalf("ParseRiskScorer v1: %v", err)
	}
	if sV1.FeatureSpace() != RiskFeatureSpaceV1 || !sV1.Learned() {
		t.Fatalf("unexpected v1 scorer metadata: fs=%q learned=%v", sV1.FeatureSpace(), sV1.Learned())
	}

	inV2 := RiskFeaturesV2{
		RiskInput: RiskInput{HeaderMismatch: true, ChurnCount: 2},
		RiskBehaviorInput: RiskBehaviorInput{
			ActiveDays:    14,
			OKCount:       100,
			DecayedR:      90,
			Slow7d:        15,
			E2Shapes24h:   3,
			DriftSeverity: DriftSeverityStrict,
		},
	}
	p1, ok1 := sV1.Score(inV2.RiskInput)
	p1v2, ok1v2 := sV1.ScoreV2(inV2)
	if ok1 != ok1v2 || p1 != p1v2 {
		t.Fatalf("v1 scorer must keep exact 13-dim parity in ScoreV2: (%v,%v) vs (%v,%v)", p1, ok1, p1v2, ok1v2)
	}
}

func TestRiskScorerV2SaveLoadZeroAllocAndOrdering(t *testing.T) {
	wV2, bV2 := DefaultRiskPriorsV2()
	wV2[RiskDim+0] = -0.9
	wV2[RiskDim+1] = -0.7
	wV2[RiskDim+2] = 2.4
	wV2[RiskDim+5] = 2.0
	modelV2 := NewRiskModelV2(wV2, bV2, true)

	rawV2, err := json.Marshal(modelV2)
	if err != nil {
		t.Fatalf("marshal v2: %v", err)
	}
	var inspect struct {
		FeatureSpace string    `json:"feature_space"`
		Weights      []float64 `json:"weights"`
	}
	if err := json.Unmarshal(rawV2, &inspect); err != nil {
		t.Fatalf("inspect v2 json: %v", err)
	}
	if inspect.FeatureSpace != RiskFeatureSpaceV2 || len(inspect.Weights) != RiskDimV2 {
		t.Fatalf("expected 20-weight risk20.v2 JSON, got fs=%q len=%d", inspect.FeatureSpace, len(inspect.Weights))
	}

	path := filepath.Join(t.TempDir(), "risk20.json")
	if err := SaveRiskModel(path, modelV2); err != nil {
		t.Fatalf("SaveRiskModel v2: %v", err)
	}
	loadedV2, err := LoadRiskScorer(path)
	if err != nil {
		t.Fatalf("LoadRiskScorer v2: %v", err)
	}
	if loadedV2.FeatureSpace() != RiskFeatureSpaceV2 || !loadedV2.Learned() {
		t.Fatalf("unexpected v2 scorer metadata: fs=%q learned=%v", loadedV2.FeatureSpace(), loadedV2.Learned())
	}
	if loadedV2.Digest() == "" || loadedV2.Digest() == NewDefaultRiskScorer().Digest() || loadedV2.Digest() == NewDefaultRiskScorerV2().Digest() {
		t.Fatalf("expected distinct non-empty v2 digest, got %q", loadedV2.Digest())
	}

	matureBenign, okB := loadedV2.ScoreV2(RiskFeaturesV2{
		RiskBehaviorInput: RiskBehaviorInput{ActiveDays: 14, OKCount: 100},
	})
	freshEmpty, _ := loadedV2.ScoreV2(RiskFeaturesV2{})
	driftedRisky, okR := loadedV2.ScoreV2(RiskFeaturesV2{
		RiskBehaviorInput: RiskBehaviorInput{DecayedR: 85, Slow7d: 12, E2Shapes24h: 3, DriftSeverity: DriftSeverityStrict},
	})
	if !okB || !okR || !(matureBenign < freshEmpty && freshEmpty < driftedRisky && driftedRisky > 0.85) {
		t.Fatalf("unexpected v2 ordering: mature=%.4f fresh=%.4f risky=%.4f", matureBenign, freshEmpty, driftedRisky)
	}

	sampleIn := RiskFeaturesV2{RiskInput: RiskInput{HeaderMismatch: true}, RiskBehaviorInput: RiskBehaviorInput{DriftSeverity: 0.5}}
	if allocs := testing.AllocsPerRun(100, func() { _, _ = loadedV2.ScoreV2(sampleIn) }); allocs != 0 {
		t.Fatalf("expected 0 allocs on RiskScorer.ScoreV2, got %v", allocs)
	}
}

func TestRiskScorerV2Validation(t *testing.T) {
	badMaturity := NewRiskModelV2([RiskDimV2]float64{RiskDim: 0.5}, -2.0, true)
	if _, err := NewRiskScorer(badMaturity); err == nil {
		t.Fatal("expected positive ActiveDaysNorm weight to be rejected")
	}

	badBehaviorRisk := NewRiskModelV2([RiskDimV2]float64{RiskDim + 2: -0.5}, -2.0, true)
	if _, err := NewRiskScorer(badBehaviorRisk); err == nil {
		t.Fatal("expected negative DecayedRiskNorm weight to be rejected")
	}

	v1WithBehavior := RiskModel{
		Version:         CurrentRiskModelVersion,
		FeatureSpace:    RiskFeatureSpaceV1,
		BehaviorWeights: [RiskBehaviorDim]float64{0, 0, 1.0},
		Learned:         true,
	}
	if _, err := NewRiskScorer(v1WithBehavior); err == nil {
		t.Fatal("expected risk13.v1 model with non-zero BehaviorWeights to be rejected")
	}

	badPayloads := []string{
		`{"version":1,"feature_space":"risk20.v2","weights":[1,2,3],"learned":true}`,
		`{"version":1,"feature_space":"risk20.v2","learned":true}`,
		`{"version":1,"feature_space":"risk20.v2","weights":[],"behavior_weights":null,"learned":true}`,
		`{"version":1,"feature_space":"risk20.v2","weights":[0,0,0,0,0,0,0,0,0,0,0,0,0],"behavior_weights":null,"learned":true}`,
		`{"version":1,"feature_space":"risk20.v2","weights":[0,0,0,0,0,0,0,0,0,0,0,0,0],"behavior_weights":[],"learned":true}`,
		`{"version":1,"feature_space":"risk13.v1","weights":[0,0,0,0,0,0,0,0,0,0,0,0,0,1],"learned":true}`,
	}
	for _, raw := range badPayloads {
		if _, err := ParseRiskScorer([]byte(raw)); err == nil {
			t.Fatalf("expected invalid payload to be rejected: %s", raw)
		}
	}
}

func TestRiskModelV1RequiresExactWeights(t *testing.T) {
	const full = `[0,0,0,0,0,0,0,0,0,0,0,0,1]`
	for _, tc := range []struct {
		fields string
		ok     bool
	}{
		{`"learned":true,"weights":` + full, true},
		{`"learned":false,"weights":` + full, true},
		{`"learned":false`, true},
		{`"learned":true`, false},
		{`"learned":true,"weights":[]`, false},
		{`"learned":true,"weights":[1,2,3]`, false},
		{`"learned":false,"weights":[1,2,3]`, false},
	} {
		for _, space := range []string{"", RiskFeatureSpaceV1} {
			raw := `{"version":1,"feature_space":"` + space + `",` + tc.fields + `}`
			if _, err := ParseRiskScorer([]byte(raw)); (err == nil) != tc.ok {
				t.Errorf("%s: err = %v, want accepted = %v", raw, err, tc.ok)
			}
		}
	}
}

func TestModulateDeduction(t *testing.T) {
	cases := []struct {
		name      string
		baseD     float64
		prob      float64
		gamma     float64
		threshold float64
		want      float64
	}{
		{name: "zero_prob_defaults", baseD: 30, prob: 0, gamma: 0, threshold: 0, want: 30},
		{name: "mid_prob_default_gamma", baseD: 30, prob: 0.5, gamma: 0, threshold: 0, want: 17.25},
		{name: "below_threshold", baseD: 25, prob: 0.84, gamma: 0.85, threshold: 0.85, want: 7.15},
		{name: "at_threshold_hard_suppress", baseD: 30, prob: 0.85, gamma: 0.85, threshold: 0.85, want: 0},
		{name: "above_threshold_hard_suppress", baseD: 30, prob: 0.99, gamma: 0.85, threshold: 0.85, want: 0},
		{name: "custom_gamma_and_threshold", baseD: 20, prob: 0.6, gamma: 0.5, threshold: 0.7, want: 14},
		{name: "small_base_never_rounds_above_base", baseD: 0.006, prob: 0, gamma: 0.85, threshold: 0.85, want: 0.006},
		{name: "max_float_finite_and_bounded", baseD: math.MaxFloat64, prob: 0, gamma: 0.85, threshold: 0.85, want: math.MaxFloat64},
		{name: "negative_prob_fail_closed", baseD: 20, prob: -0.25, gamma: 0.85, threshold: 0.85, want: 0},
		{name: "over_one_prob_fail_closed", baseD: 20, prob: 1.5, gamma: 0.85, threshold: 0.85, want: 0},
		{name: "nan_prob_fail_closed", baseD: 20, prob: math.NaN(), gamma: 0.85, threshold: 0.85, want: 0},
		{name: "pos_inf_prob_fail_closed", baseD: 20, prob: math.Inf(1), gamma: 0.85, threshold: 0.85, want: 0},
		{name: "neg_inf_prob_fail_closed", baseD: 20, prob: math.Inf(-1), gamma: 0.85, threshold: 0.85, want: 0},
		{name: "nan_baseD_fail_closed", baseD: math.NaN(), prob: 0.1, gamma: 0.85, threshold: 0.85, want: 0},
		{name: "inf_baseD_fail_closed", baseD: math.Inf(1), prob: 0.1, gamma: 0.85, threshold: 0.85, want: 0},
		{name: "negative_baseD", baseD: -10, prob: 0.1, gamma: 0.85, threshold: 0.85, want: 0},
		{name: "negative_gamma_fail_closed", baseD: 30, prob: 0.5, gamma: -0.1, threshold: 0.85, want: 0},
		{name: "over_one_gamma_fail_closed", baseD: 30, prob: 0.5, gamma: 1.2, threshold: 0.85, want: 0},
		{name: "nan_gamma_fail_closed", baseD: 30, prob: 0.5, gamma: math.NaN(), threshold: 0.85, want: 0},
		{name: "inf_gamma_fail_closed", baseD: 30, prob: 0.5, gamma: math.Inf(1), threshold: 0.85, want: 0},
		{name: "negative_threshold_fail_closed", baseD: 30, prob: 0.5, gamma: 0.85, threshold: -0.2, want: 0},
		{name: "over_one_threshold_fail_closed", baseD: 30, prob: 0.5, gamma: 0.85, threshold: 1.5, want: 0},
		{name: "inf_threshold_fail_closed", baseD: 30, prob: 0.5, gamma: 0.85, threshold: math.Inf(1), want: 0},
	}

	for _, tc := range cases {
		got := ModulateDeduction(tc.baseD, tc.prob, tc.gamma, tc.threshold)
		if math.IsNaN(got) || math.IsInf(got, 0) {
			t.Fatalf("%s: non-finite result %v", tc.name, got)
		}
		if tc.baseD > 0 && !math.IsInf(tc.baseD, 0) && got > tc.baseD {
			t.Fatalf("%s: result %v exceeded baseD %v", tc.name, got, tc.baseD)
		}
		if math.Abs(got-tc.want) > 1e-9 {
			t.Errorf("%s: got %.6f, want %.6f", tc.name, got, tc.want)
		}
	}
}

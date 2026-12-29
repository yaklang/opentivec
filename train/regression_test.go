package train

import (
	"fmt"
	"math"
	"reflect"
	"testing"
	"time"

	"github.com/yaklang/opentivec/fingerprint"
	"github.com/yaklang/opentivec/infer"
	"github.com/yaklang/opentivec/telemetry"
	"github.com/yaklang/opentivec/vec"
)

func TestClassifierRejectsTrainingOnlyImprovement(t *testing.T) {
	labels, _, _ := vec.DefaultClassifierPriors()
	idx := make(map[vec.EntityType]int)
	for i, label := range labels {
		idx[label] = i
	}
	base, _ := infer.NewDefaultClassifier().PredictLabel(vec.EVec128{})
	other := labels[(idx[base]+1)%len(labels)]
	// Identical inputs force a single prediction. The fitting majority is
	// wrong on the held-out rows, even though it wins on the combined data.
	var samples []ClassifierSample
	for range 8 {
		samples = append(samples, ClassifierSample{Label: base, Weight: 10}, ClassifierSample{Label: other, Weight: 1})
	}
	fit, _ := classifierSplit(samples, idx)
	for _, i := range fit {
		samples[i].Weight = 1
		if samples[i].Label == other {
			samples[i].Weight = 20
		}
	}
	report, err := TrainClassifier(samples, ClassifierTrainConfig{})
	if err != nil {
		t.Fatal(err)
	}
	if report.TrainingSamples != 12 || report.ValidationSamples != 4 || report.Model.Learned || report.Gate.Admitted ||
		report.Gate.Reason != "accuracy_regression" || report.Gate.BaselineAccuracy != 10.0/11 || report.Gate.CandidateAccuracy != 1.0/11 {
		t.Fatalf("gate accepted overfit model: %+v", report.Gate)
	}
	report, err = TrainClassifier(samples[:2], ClassifierTrainConfig{MinSamples: 1})
	if err != nil || report.Model.Learned || report.Gate.Admitted || report.ValidationSamples != 0 {
		t.Fatalf("admitted without validation data: %v, %v", report, err)
	}
}

func TestSplitExcludesTokenlessSplitDeviceObservations(t *testing.T) {
	finger := func(owner, token, value string) telemetry.Event {
		return telemetry.Event{Owner: owner, Kind: telemetry.KindFinger, Finger: &telemetry.FingerEvent{
			DeviceDigest: "d", TokenDigest: token, Features: fingerprint.Features{"a": value}}}
	}
	ds := BuildDataset([]telemetry.Event{
		finger("a", "", "contaminated"), finger("a", "new", "clean"), finger("b", "", "unrelated"),
		{Owner: "a", Kind: telemetry.KindTwinSplit, TwinSplit: &telemetry.TwinSplitEvent{OldDeviceDigest: "d", OldTokenDigest: "old"}},
	}, DatasetOptions{})
	for _, ratio := range []float64{0, 1} {
		fit, val := SplitDatasetByEntity(ds, ratio, DefaultSplitSeed)
		if got := append(fit.Observations, val.Observations...); len(got) != 2 || !reflect.DeepEqual(got, ds.Observations) {
			t.Fatalf("split %v leaked observations: %v", ratio, got)
		}
	}
}

func TestRiskRankAUCMatchedPairs(t *testing.T) {
	scorer := infer.NewDefaultRiskScorer()
	ds := &RiskDataset{}
	var pos, neg []float64
	for i, v := range []float64{0.4, 0, 0, 0.4, 0.4 + 1e-13, 1, 1, 0.2, 0.6} {
		input := infer.RiskInput{FeatureMissingRate: v}
		ds.Samples = append(ds.Samples, RiskSample{Input: input, Label: float64(i % 2)})
		s, _ := scorer.Score(input)
		if i%2 == 1 {
			pos = append(pos, s)
		} else {
			neg = append(neg, s)
		}
	}
	var wins float64
	for _, p := range pos {
		for _, n := range neg {
			if p > n+1e-12 {
				wins++
			} else if math.Abs(p-n) <= 1e-12 {
				wins += 0.5
			}
		}
	}
	if got, want := EvaluateRiskScorer(ds, scorer).AUC, wins/float64(len(pos)*len(neg)); got != want {
		t.Fatalf("rank AUC %v, pairwise AUC %v", got, want)
	}
}

func TestNonFiniteTrainingInputs(t *testing.T) {
	a, b := fingerprint.Features{}, fingerprint.Features{}
	for k := range fingerprint.Weights {
		a[k], b[k] = "a", "b"
	}
	for _, bad := range []float64{math.NaN(), math.Inf(1), math.Inf(-1)} {
		if x := clampFloat(bad, -1, 1); !(x >= -1 && x <= 1) {
			t.Fatalf("invalid clamp: %v", x)
		}
		ds := &Dataset{WeakPositives: 1, HardNegatives: 1, Samples: []PairSample{
			{A: a, B: a, Weight: bad, Label: 1, Kind: PairWeakPositive},
			{A: a, B: b, Weight: bad, Kind: PairHardNegative},
		}}
		m, err := TrainMatcher(ds, MatcherTrainConfig{LearningRate: bad, L2: bad, Threshold: bad, ChurnThreshold: bad,
			MinPositiveRecall: bad, MinPositives: 1, MinHardNegatives: 1})
		if err != nil || !m.Model.Learned || m.Model.Threshold != defaultThreshold || m.Model.ChurnThreshold != defaultChurnThreshold {
			t.Fatalf("invalid matcher fallback for %v: %v", bad, err)
		}
		risk := &RiskDataset{Positives: 1, Negatives: 1, Samples: []RiskSample{
			{Label: 1, Weight: bad, Input: infer.RiskInput{ProtoTamper: true, CanvasNoise: true, FeatureMissingRate: bad}},
			{Weight: bad},
		}}
		r, err := TrainRisk(risk, RiskTrainConfig{LearningRate: bad, L2: bad, MinPositives: 1, MinNegatives: 1})
		if err != nil || !r.Model.Learned || !finite(r.Model.Bias) {
			t.Fatalf("invalid risk fallback for %v: %v", bad, err)
		}
		samples := make([]ClassifierSample, 16)
		for i := range samples {
			samples[i] = ClassifierSample{Label: vec.TypeScanner, Weight: bad}
		}
		c, err := TrainClassifier(samples, ClassifierTrainConfig{LearningRate: bad, L2: bad})
		if err != nil || !c.Model.Learned || c.Gate.CandidateAccuracy != 1 {
			t.Fatalf("invalid classifier fallback for %v: %v", bad, err)
		}
		samples[0].Vector[0] = float32(bad)
		if _, err := TrainClassifier(samples, ClassifierTrainConfig{}); err == nil {
			t.Fatal("accepted non-finite classifier feature")
		}
	}
}

// weightedRiskGateCase returns samples in which the positives rank between two groups of clean
// samples, and scorers that rank only the heavy or only the light group below the positives.
func weightedRiskGateCase(t *testing.T) (ds *RiskDataset, heavy, light *infer.RiskScorer) {
	t.Helper()
	positive := infer.RiskInput{HeaderMismatch: true}
	heavyClean, lightClean := infer.RiskInput{EnvMismatch: true}, infer.RiskInput{CanvasNoise: true}
	scorer := func(high infer.RiskInput) *infer.RiskScorer {
		m := infer.RiskModel{Version: infer.CurrentRiskModelVersion, FeatureSpace: infer.RiskFeatureSpaceV1, Learned: true, Bias: -2}
		mid, top := infer.EncodeRiskVector(positive), infer.EncodeRiskVector(high)
		for d := range m.Weights {
			m.Weights[d] = 2*mid[d] + 4*top[d]
		}
		s, err := infer.NewRiskScorer(m)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	ds = &RiskDataset{}
	add := func(n int, input infer.RiskInput, label, weight float64) {
		for range n {
			ds.Samples = append(ds.Samples, RiskSample{Input: input, Label: label, Weight: weight})
		}
	}
	add(3, positive, 1, 1)
	add(6, heavyClean, 0, 1)
	add(100, lightClean, 0, 0.04)
	ds.Positives, ds.Negatives = 3, 106
	return ds, scorer(lightClean), scorer(heavyClean)
}

func TestRiskGateWeighsSamples(t *testing.T) {
	ds, heavy, light := weightedRiskGateCase(t)
	if auc := EvaluateRiskScorer(ds, heavy).AUC; math.Abs(auc-0.6) > 1e-9 {
		t.Errorf("AUC of the heavy group scorer = %v, want 0.6", auc)
	}
	if auc := EvaluateRiskScorer(ds, light).AUC; math.Abs(auc-0.4) > 1e-9 {
		t.Errorf("AUC of the light group scorer = %v, want 0.4", auc)
	}
	if gate := EvaluateRiskIncumbentGate(ds, light, heavy, 3, 3); gate.Admitted || gate.Reason != "auc_regression" {
		t.Errorf("candidate with a lower weighted AUC: %+v", gate)
	}
}

func TestRiskGateMinimumsUseWeight(t *testing.T) {
	bad, good := infer.RiskInput{CanvasNoise: true, ProtoTamper: true}, infer.RiskInput{}
	for _, c := range []struct {
		name                 string
		negatives, positives int
		negWeight, posWeight float64
		reason               string
	}{
		{"full weight", 10, 10, 1, 1, "admitted"},
		{"unset weight", 10, 10, 0, 0, "admitted"},
		{"scaled to exactly the minimum", 30, 10, 1.0 / 3, 1, "admitted"},
		{"negatives below the minimum", 10, 10, 0.4, 1, "insufficient_negatives"},
		{"positives below the minimum", 10, 10, 1, 0.4, "insufficient_positives"},
		{"heavy samples count once", 5, 10, 2, 1, "insufficient_negatives"},
	} {
		ds := &RiskDataset{Positives: c.positives, Negatives: c.negatives}
		for range c.positives {
			ds.Samples = append(ds.Samples, RiskSample{Input: bad, Label: 1, Weight: c.posWeight})
		}
		for range c.negatives {
			ds.Samples = append(ds.Samples, RiskSample{Input: good, Weight: c.negWeight})
		}
		rep, err := TrainRisk(ds, RiskTrainConfig{MinPositives: 10, MinNegatives: 10})
		if err != nil || rep.Gate.Reason != c.reason {
			t.Errorf("%s: train gate %+v err=%v, want %s", c.name, rep.Gate, err, c.reason)
		}
		scorer := infer.NewDefaultRiskScorer()
		if gate := EvaluateRiskIncumbentGate(ds, scorer, scorer, 10, 10); gate.Reason != c.reason {
			t.Errorf("%s: incumbent gate %+v, want %s", c.name, gate, c.reason)
		}
	}
}

func TestRiskEntityWeightCapAppliesToAllClasses(t *testing.T) {
	t0 := time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC)
	var events []telemetry.Event

	// One entity emits many repeated ban events on the same entity ID.
	for i := range 20 {
		events = append(events, telemetry.Event{
			ID:    fmt.Sprintf("ban-repeat-%d", i),
			Kind:  telemetry.KindBan,
			Time:  t0.Add(time.Duration(i) * time.Second),
			Owner: "app.example",
			Ban: &telemetry.BanEvent{
				Scope:       "app.example",
				EntityID:    "ent-repeat",
				Identifiers: []telemetry.DigestRef{{Kind: "device", Digest: "dev-repeat"}},
				Trigger:     &telemetry.RiskFeatures{HeaderMismatch: true},
			},
		})
	}
	// Ten distinct positive entities with a different feature.
	for i := range 10 {
		dev := fmt.Sprintf("dev-pos-%d", i)
		events = append(events, telemetry.Event{
			ID:    fmt.Sprintf("ban-pos-%d", i),
			Kind:  telemetry.KindBan,
			Time:  t0.Add(time.Minute + time.Duration(i)*time.Second),
			Owner: "app.example",
			Ban: &telemetry.BanEvent{
				Scope:       "app.example",
				EntityID:    fmt.Sprintf("ent-pos-%d", i),
				Identifiers: []telemetry.DigestRef{{Kind: "device", Digest: dev}},
				Trigger:     &telemetry.RiskFeatures{ProtoTamper: true},
			},
		})
	}
	// One entity with repeated false-positive lifts and a mature clean decision.
	for i := range 5 {
		entID := fmt.Sprintf("ent-fp-%d", i)
		events = append(events,
			telemetry.Event{
				ID:    fmt.Sprintf("ban-fp-%d", i),
				Kind:  telemetry.KindBan,
				Time:  t0.Add(2*time.Minute + time.Duration(i)*time.Second),
				Owner: "app.example",
				Ban: &telemetry.BanEvent{
					Scope:       "app.example",
					EntityID:    entID,
					Identifiers: []telemetry.DigestRef{{Kind: "device", Digest: "dev-fp"}},
					Trigger:     &telemetry.RiskFeatures{CanvasNoise: true},
				},
			},
			telemetry.Event{
				ID:    fmt.Sprintf("lift-fp-%d", i),
				Kind:  telemetry.KindLift,
				Time:  t0.Add(3*time.Minute + time.Duration(i)*time.Second),
				Owner: "app.example",
				Lift: &telemetry.LiftEvent{
					Scope:         "app.example",
					EntityID:      entID,
					FalsePositive: true,
				},
			},
		)
	}
	// Ten distinct clean negative entities.
	for i := range 10 {
		events = append(events, telemetry.Event{
			ID:    fmt.Sprintf("clean-%d", i),
			Kind:  telemetry.KindDecision,
			Time:  t0.Add(4*time.Minute + time.Duration(i)*time.Second),
			Owner: "app.example",
			Decision: &telemetry.DecisionEvent{
				DeviceDigest: fmt.Sprintf("dev-clean-%d", i),
				Allowed:      true,
			},
		})
	}

	const maxW = 4.0
	ds := BuildRiskDataset(events, RiskDatasetOptions{
		MaxEntityCleanWeight: maxW,
	})

	posW := make(map[string]float64)
	negW := make(map[string]float64)
	for _, s := range ds.Samples {
		if s.Label >= 0.5 {
			posW[s.EntityKey] += s.Weight
		} else {
			negW[s.EntityKey] += s.Weight
		}
	}
	if got := posW["app.example\x00device:dev-repeat"]; math.Abs(got-maxW) > 1e-9 {
		t.Fatalf("repeated positive entity weight = %v, want %v", got, maxW)
	}
	if got := negW["app.example\x00device:dev-fp"]; math.Abs(got-maxW) > 1e-9 {
		t.Fatalf("repeated false-positive lift entity weight = %v, want %v", got, maxW)
	}

	// A scorer focused only on the repeated entity must not beat one focused on the distinct entities.
	scorerFor := func(in infer.RiskInput) *infer.RiskScorer {
		m := infer.RiskModel{Version: infer.CurrentRiskModelVersion, FeatureSpace: infer.RiskFeatureSpaceV1, Learned: true, Bias: -2}
		vec := infer.EncodeRiskVector(in)
		for d := range m.Weights {
			m.Weights[d] = 4 * vec[d]
		}
		s, err := infer.NewRiskScorer(m)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	repeatOnly := scorerFor(infer.RiskInput{HeaderMismatch: true})
	distinctOnly := scorerFor(infer.RiskInput{ProtoTamper: true})
	if gate := EvaluateRiskIncumbentGate(ds, repeatOnly, distinctOnly, 3, 3); gate.Admitted || gate.Reason != "auc_regression" {
		t.Fatalf("repeated entity dominated incumbent gate: %+v", gate)
	}

	// A single entity's repeated ban events alone cannot satisfy MinPositives above the cap.
	onlyRepeat := BuildRiskDataset(events[:20], RiskDatasetOptions{MaxEntityCleanWeight: maxW})
	for i := range 10 {
		onlyRepeat.Samples = append(onlyRepeat.Samples, RiskSample{
			Owner: "app.example", EntityKey: fmt.Sprintf("app.example\x00device:n-%d", i), Label: 0, Weight: 1,
		})
		onlyRepeat.Negatives++
	}
	rep, err := TrainRisk(onlyRepeat, RiskTrainConfig{MinPositives: 10, MinNegatives: 10})
	if err != nil || rep.Gate.Admitted || rep.Gate.Reason != "insufficient_positives" {
		t.Fatalf("single repeated entity passed minimum positive evidence: rep=%+v err=%v", rep, err)
	}
}

package train

import (
	"math"
	"reflect"
	"testing"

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

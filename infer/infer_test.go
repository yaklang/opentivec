package infer

import (
	"encoding/json"
	"fmt"
	"math"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/yaklang/opentivec/fingerprint"
	"github.com/yaklang/opentivec/vec"
)

func makeBrowserFP(seed string) fingerprint.Features {
	out := make(fingerprint.Features, len(fingerprint.Weights))
	for code := range fingerprint.Weights {
		out[code] = fmt.Sprintf("%s-%s", seed, code)
	}
	return out
}

func TestMatcherProfileFallbackAndSaveLoadParity(t *testing.T) {
	base := fingerprint.DefaultBrowserProfile()
	mFallback, err := NewMatcher(MatcherModel{
		Version: CurrentMatcherModelVersion,
		Profile: *base,
		Learned: false,
	})
	if err != nil {
		t.Fatalf("NewMatcher fallback: %v", err)
	}

	a := makeBrowserFP("devA")
	bSame := makeBrowserFP("devA")
	bSame["sc"] = "screen-alt-1"
	bSame["sa"] = "screen-alt-2"
	cDiff := makeBrowserFP("devC")

	if mFallback.Same(a, bSame) != base.Same(a, bSame) {
		t.Fatal("expected uncalibrated fallback matcher to match base.Same on same device")
	}
	if mFallback.Same(a, cDiff) != base.Same(a, cDiff) {
		t.Fatal("expected uncalibrated fallback matcher to match base.Same on different device")
	}
	if mFallback.Churned(a, cDiff) != base.Churned(a, cDiff) {
		t.Fatal("expected uncalibrated fallback matcher to match base.Churned")
	}

	learnedModel := MatcherModel{
		Version: CurrentMatcherModelVersion,
		Profile: *base.WithFeatures(map[string]int{"xp": 3}),
		FeatureWeights: map[string]float64{
			"gl": 2.9,
			"pf": 0.4,
			"xp": 3.0,
		},
		Weights:        [MatcherDim]float64{4.2, 2.5, 0.8, 0.5, -3.5, 0.4},
		Bias:           -3.1,
		Threshold:      0.55,
		ChurnThreshold: 0.25,
		Learned:        true,
	}
	m1, err := NewMatcher(learnedModel)
	if err != nil {
		t.Fatalf("NewMatcher learned: %v", err)
	}

	path := filepath.Join(t.TempDir(), "matcher.json")
	if err := SaveMatcher(path, m1.Model()); err != nil {
		t.Fatalf("SaveMatcher: %v", err)
	}
	m2, err := LoadMatcher(path)
	if err != nil {
		t.Fatalf("LoadMatcher: %v", err)
	}

	a["xp"] = "custom-probe-a"
	bSame["xp"] = "custom-probe-a"
	cDiff["xp"] = "custom-probe-c"

	p1, ok1 := m1.Probability(a, bSame)
	p2, ok2 := m2.Probability(a, bSame)
	if !ok1 || !ok2 || p1 != p2 || m1.Same(a, bSame) != m2.Same(a, bSame) {
		t.Fatalf("loaded matcher parity mismatch on same pair: (%v, %v) vs (%v, %v)", p1, ok1, p2, ok2)
	}
	if m1.Same(a, cDiff) || m2.Same(a, cDiff) {
		t.Fatal("expected distinct devices to be rejected by learned matcher")
	}
	if !CompatibleProfiles(m1.Profile(), m2.Profile()) {
		t.Fatal("expected loaded profile to be compatible")
	}
	if CompatibleProfiles(base, m2.Profile()) {
		t.Fatal("expected 24-feature base profile to be detected as incompatible with 25-feature model profile")
	}
	if _, err := NewMatcher(MatcherModel{FeatureSpace: "pair99.v9"}); err == nil {
		t.Fatal("expected NewMatcher to reject mismatched FeatureSpace")
	}
}

func TestRiskScorerValidationFallbackAndSaveLoad(t *testing.T) {
	if _, err := NewRiskScorer(RiskModel{Learned: true, Weights: [RiskDim]float64{1: -10}}); err == nil {
		t.Fatal("a risk signal must not lower a learned risk score")
	}
	if _, err := NewRiskScorer(RiskModel{FeatureSpace: "risk99.v9"}); err == nil {
		t.Fatal("expected NewRiskScorer to reject unsupported FeatureSpace")
	}

	def := NewDefaultRiskScorer()
	benign, learned := def.Score(RiskInput{})
	malicious, _ := def.Score(RiskInput{
		ChurnCount:          4,
		CanvasNoise:         true,
		ProtoTamper:         true,
		HeaderMismatch:      true,
		NewIdentityOnBusyIP: true,
		PriorBans:           2,
	})
	if learned {
		t.Fatal("expected default risk scorer Learned == false")
	}
	if malicious <= benign+0.4 {
		t.Fatalf("expected heuristic malicious risk (%.3f) >> benign risk (%.3f)", malicious, benign)
	}

	custom := RiskModel{
		Version:      CurrentRiskModelVersion,
		FeatureSpace: RiskFeatureSpaceV1,
		Weights:      [RiskDim]float64{2.0, 1.8, 1.5, 0.5, 0.3, 0.3, 1.2, 2.5, 1.5, 1.8, 1.4, 1.4, 1.2},
		Bias:         -2.5,
		Learned:      true,
	}
	path := filepath.Join(t.TempDir(), "risk.json")
	if err := SaveRiskModel(path, custom); err != nil {
		t.Fatalf("SaveRiskModel: %v", err)
	}
	loaded, err := LoadRiskScorer(path)
	if err != nil {
		t.Fatalf("LoadRiskScorer: %v", err)
	}
	if !loaded.Learned() {
		t.Fatal("expected loaded risk scorer Learned() == true")
	}
	s1, ok1 := loaded.Score(RiskInput{CanvasNoise: true, ProtoTamper: true})
	if !ok1 || s1 <= 0.5 {
		t.Fatalf("expected elevated learned risk score, got %.3f (learned=%v)", s1, ok1)
	}
}

func TestDefaultClassifierArtifactKeepsPriors(t *testing.T) {
	path := filepath.Join(t.TempDir(), "classifier.json")
	if err := SaveClassifier(path, ClassifierModel{}); err != nil {
		t.Fatal(err)
	}
	loaded, err := LoadClassifier(path)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.Digest() != NewDefaultClassifier().Digest() {
		t.Fatal("saving a default classifier changed its parameters")
	}
	if err := SaveClassifier(path, ClassifierModel{Learned: true}); err == nil {
		t.Fatal("missing class labels were silently filled in for a learned classifier")
	}
}

func TestClassifierValidationZeroAllocAndSaveLoad(t *testing.T) {
	if _, err := NewClassifier(ClassifierModel{FeatureSpace: "evec64.v1"}); err == nil {
		t.Fatal("expected NewClassifier to reject unsupported FeatureSpace")
	}

	def := NewDefaultClassifier()
	var scannerVec vec.EVec128
	scannerVec[vec.DimHasUA] = 1
	scannerVec[vec.DimUAIsScanner] = 1

	lbl, conf := def.PredictLabel(scannerVec)
	if lbl != vec.TypeScanner || conf < 0.8 {
		t.Fatalf("expected TypeScanner from default classifier, got %s (%.3f)", lbl, conf)
	}

	allocs := testing.AllocsPerRun(100, func() {
		_, _ = def.PredictLabel(scannerVec)
	})
	if allocs != 0 {
		t.Fatalf("expected 0 allocs on Classifier.PredictLabel, got %v", allocs)
	}

	path := filepath.Join(t.TempDir(), "classifier.json")
	m := def.Model()
	m.Learned = true
	if err := SaveClassifier(path, m); err != nil {
		t.Fatalf("SaveClassifier: %v", err)
	}
	loaded, err := LoadClassifier(path)
	if err != nil {
		t.Fatalf("LoadClassifier: %v", err)
	}
	if !loaded.Learned() {
		t.Fatal("expected loaded classifier Learned() == true")
	}
	lbl2, conf2 := loaded.PredictLabel(scannerVec)
	if lbl2 != lbl || conf2 != conf {
		t.Fatalf("loaded classifier parity mismatch: (%s, %v) vs (%s, %v)", lbl2, conf2, lbl, conf)
	}
	if loaded.Digest() == "" || loaded.Digest() == def.Digest() {
		t.Fatal("expected distinct non-empty digest when Learned changes")
	}
}

func TestModelsRejectWrongParameterLengths(t *testing.T) {
	numbers := func(n int) []any {
		out := make([]any, n)
		for i := range out {
			out[i] = 0.5
		}
		return out
	}
	parseMatcher := func(raw []byte) (string, error) {
		m, err := ParseMatcher(raw)
		return m.Digest(), err
	}
	parseClassifier := func(raw []byte) (string, error) {
		c, err := ParseClassifier(raw)
		return c.Digest(), err
	}
	matcher := MatcherModel{Profile: *fingerprint.DefaultBrowserProfile(), Learned: true}
	classifier := NewDefaultClassifier().Model()
	classifier.Learned = true

	cases := []struct {
		name  string
		model any
		parse func([]byte) (string, error)
		edit  func(map[string]any)
		valid bool
	}{
		{"matcher full", matcher, parseMatcher, func(map[string]any) {}, true},
		{"matcher short", matcher, parseMatcher, func(m map[string]any) { m["weights"] = numbers(MatcherDim - 1) }, false},
		{"matcher long", matcher, parseMatcher, func(m map[string]any) { m["weights"] = numbers(MatcherDim + 1) }, false},
		{"matcher missing", matcher, parseMatcher, func(m map[string]any) { delete(m, "weights") }, false},
		{"matcher missing, not learned", matcher, parseMatcher, func(m map[string]any) { delete(m, "weights"); m["learned"] = false }, true},
		{"matcher short, not learned", matcher, parseMatcher, func(m map[string]any) { m["weights"] = numbers(1); m["learned"] = false }, false},
		{"matcher empty, not learned", matcher, parseMatcher, func(m map[string]any) { m["weights"] = numbers(0); m["learned"] = false }, false},
		{"matcher null, not learned", matcher, parseMatcher, func(m map[string]any) { m["weights"] = nil; m["learned"] = false }, true},
		{"classifier full", classifier, parseClassifier, func(map[string]any) {}, true},
		{"classifier short bias", classifier, parseClassifier, func(m map[string]any) { m["bias"] = numbers(ClassifierNumClasses - 1) }, false},
		{"classifier long bias", classifier, parseClassifier, func(m map[string]any) { m["bias"] = numbers(ClassifierNumClasses + 1) }, false},
		{"classifier long labels", classifier, parseClassifier, func(m map[string]any) { m["labels"] = append(m["labels"].([]any), "extra") }, false},
		{"classifier missing row", classifier, parseClassifier, func(m map[string]any) { m["weights"] = m["weights"].([]any)[1:] }, false},
		{"classifier extra row", classifier, parseClassifier, func(m map[string]any) { m["weights"] = append(m["weights"].([]any), numbers(vec.Dim128)) }, false},
		{"classifier short row", classifier, parseClassifier, func(m map[string]any) { m["weights"].([]any)[2] = numbers(vec.Dim128 - 1) }, false},
		{"classifier long row", classifier, parseClassifier, func(m map[string]any) { m["weights"].([]any)[2] = numbers(vec.Dim128 + 1) }, false},
		{"classifier missing weights, not learned", classifier, parseClassifier, func(m map[string]any) { delete(m, "weights"); m["learned"] = false }, false},
		{"classifier empty labels", classifier, parseClassifier, func(m map[string]any) { clear(m); m["labels"] = numbers(0) }, false},
		{"classifier empty bias", classifier, parseClassifier, func(m map[string]any) { clear(m); m["bias"] = numbers(0) }, false},
		{"classifier empty weights", classifier, parseClassifier, func(m map[string]any) { clear(m); m["weights"] = numbers(0) }, false},
		{"classifier null, not learned", classifier, parseClassifier, func(m map[string]any) { clear(m); m["labels"], m["bias"], m["weights"] = nil, nil, nil }, true},
		{"classifier defaults", classifier, parseClassifier, func(m map[string]any) { clear(m) }, true},
	}
	for _, c := range cases {
		raw, err := json.Marshal(c.model)
		if err != nil {
			t.Fatal(err)
		}
		var fields map[string]any
		if err := json.Unmarshal(raw, &fields); err != nil {
			t.Fatal(err)
		}
		c.edit(fields)
		if raw, err = json.Marshal(fields); err != nil {
			t.Fatal(err)
		}
		if digest, err := c.parse(raw); (err == nil) != c.valid || (digest != "") != c.valid {
			t.Errorf("%s: digest=%q err=%v, want valid=%v", c.name, digest, err, c.valid)
		}
	}
}

func TestModelsDecodeIntoReusedVariable(t *testing.T) {
	matcher := MatcherModel{Profile: *fingerprint.DefaultBrowserProfile(), Weights: [MatcherDim]float64{99}, Learned: true}
	classifier := NewDefaultClassifier().Model()
	classifier.Bias[0] = 99
	classifier.Learned = true
	risk := NewDefaultRiskScorer().Model()
	risk.Bias = -1.5
	risk.Learned = true

	gotMatcher, gotClassifier, gotRisk := matcher, classifier, risk
	if err := json.Unmarshal([]byte("null"), &gotMatcher); err != nil || !reflect.DeepEqual(gotMatcher, matcher) {
		t.Errorf("null changed matcher model: err=%v", err)
	}
	if err := json.Unmarshal([]byte("null"), &gotClassifier); err != nil || gotClassifier != classifier {
		t.Errorf("null changed classifier model: err=%v", err)
	}
	if err := json.Unmarshal([]byte("null"), &gotRisk); err != nil || gotRisk != risk {
		t.Errorf("null changed risk model: %+v err=%v", gotRisk, err)
	}

	if err := json.Unmarshal([]byte(`{"learned": false}`), &gotMatcher); err != nil || !reflect.DeepEqual(gotMatcher, MatcherModel{}) {
		t.Errorf("matcher model kept earlier parameters: %+v err=%v", gotMatcher, err)
	}
	if err := json.Unmarshal([]byte(`{"learned": false}`), &gotClassifier); err != nil || gotClassifier != (ClassifierModel{}) {
		t.Errorf("classifier model kept earlier parameters: bias=%v err=%v", gotClassifier.Bias, err)
	}
	if err := json.Unmarshal([]byte(`{"learned": false}`), &gotRisk); err != nil || gotRisk != (RiskModel{}) {
		t.Errorf("risk model kept earlier parameters: %+v err=%v", gotRisk, err)
	}
}

func TestSameBaseProfileAndDeterministicModelDigests(t *testing.T) {
	base := fingerprint.DefaultBrowserProfile()
	alteredStable := fingerprint.DefaultBrowserProfile()
	alteredStable.StableWeight = 4

	if !CompatibleProfiles(base, alteredStable) {
		t.Fatal("expected parse-level CompatibleProfiles to remain true when only StableWeight changes")
	}
	if SameBaseProfile(base, alteredStable) {
		t.Fatal("expected SameBaseProfile to reject StableWeight change (3 -> 4)")
	}

	alteredBaseWeight := fingerprint.DefaultBrowserProfile()
	alteredBaseWeight.Weights["gl"] = 2
	if SameBaseProfile(base, alteredBaseWeight) {
		t.Fatal("expected SameBaseProfile to reject base integer weight modification")
	}
	if !SameBaseProfile(base, fingerprint.DefaultBrowserProfile()) {
		t.Fatal("expected identical default profiles to pass SameBaseProfile")
	}
	if !SameBaseProfile(base, &fingerprint.Profile{}) {
		t.Fatal("expected zero Profile to match DefaultBrowserProfile under SameBaseProfile")
	}
	disabledA := fingerprint.DefaultBrowserProfile()
	disabledA.MaxStableMismatch = -1
	disabledB := fingerprint.DefaultBrowserProfile()
	disabledB.MaxStableMismatch = -5
	if SameBaseProfile(base, disabledA) {
		t.Fatal("expected SameBaseProfile to reject default vs disabled MaxStableMismatch")
	}
	if !SameBaseProfile(disabledA, disabledB) {
		t.Fatal("expected SameBaseProfile to treat negative MaxStableMismatch values identically")
	}
	if got := NormalizeProfile(&fingerprint.Profile{SameThreshold: 0.82}).MaxStableMismatch; got != fingerprint.MaxStableMismatch {
		t.Fatalf("NormalizeProfile MaxStableMismatch = %d, want %d", got, fingerprint.MaxStableMismatch)
	}
	if got := NormalizeProfile(disabledB).MaxStableMismatch; got != -1 {
		t.Fatalf("NormalizeProfile negative MaxStableMismatch = %d, want -1", got)
	}
	// Legacy JSON without MaxStableMismatch field defaults to fingerprint.MaxStableMismatch.
	var legacyModel MatcherModel
	if err := json.Unmarshal([]byte(`{"profile":{"SameThreshold":0.82},"learned":false}`), &legacyModel); err != nil {
		t.Fatalf("unmarshal legacy model: %v", err)
	}
	legacyMatcher, err := NewMatcher(legacyModel)
	if err != nil {
		t.Fatalf("NewMatcher legacy: %v", err)
	}
	if got := legacyMatcher.Profile().MaxStableMismatch; got != fingerprint.MaxStableMismatch {
		t.Fatalf("legacy JSON matcher MaxStableMismatch = %d, want %d", got, fingerprint.MaxStableMismatch)
	}
	if !SameBaseProfile(base, legacyMatcher.Profile()) {
		t.Fatal("expected legacy JSON matcher profile to match DefaultBrowserProfile")
	}
	// Disabled veto (-1) survives JSON round-trip.
	disabledMatcher, err := NewMatcher(MatcherModel{Profile: *disabledA, Learned: false})
	if err != nil {
		t.Fatalf("NewMatcher disabled: %v", err)
	}
	rawDisabled, err := json.Marshal(disabledMatcher)
	if err != nil {
		t.Fatalf("marshal disabled matcher: %v", err)
	}
	var roundTripModel MatcherModel
	if err := json.Unmarshal(rawDisabled, &roundTripModel); err != nil {
		t.Fatalf("unmarshal disabled matcher: %v", err)
	}
	roundTripMatcher, err := NewMatcher(roundTripModel)
	if err != nil {
		t.Fatalf("NewMatcher round-trip: %v", err)
	}
	if got := roundTripMatcher.Profile().MaxStableMismatch; got != -1 {
		t.Fatalf("round-trip disabled MaxStableMismatch = %d, want -1", got)
	}

	mA, err := NewMatcher(MatcherModel{
		Profile:        *base,
		FeatureWeights: map[string]float64{"gl": 2.8, "cv": 1.7},
		Weights:        [MatcherDim]float64{3.1, 2.0, 0.5, 0.2, -2.1, 0.1},
		Bias:           -2.0,
		Learned:        true,
	})
	if err != nil {
		t.Fatalf("NewMatcher A: %v", err)
	}
	mB, err := NewMatcher(MatcherModel{
		Profile:        *base,
		FeatureWeights: map[string]float64{"cv": 1.7, "gl": 2.8},
		Weights:        [MatcherDim]float64{3.1, 2.0, 0.5, 0.2, -2.1, 0.1},
		Bias:           -2.0,
		Learned:        true,
	})
	if err != nil {
		t.Fatalf("NewMatcher B: %v", err)
	}
	if mA.Digest() == "" || mA.Digest() != mB.Digest() {
		t.Fatalf("expected deterministic map-order-independent Matcher.Digest, got %s vs %s", mA.Digest(), mB.Digest())
	}

	r1 := NewDefaultRiskScorer()
	r2 := NewDefaultRiskScorer()
	if r1.Digest() == "" || r1.Digest() != r2.Digest() {
		t.Fatalf("expected deterministic RiskScorer.Digest, got %s vs %s", r1.Digest(), r2.Digest())
	}
}

func TestNonFiniteRiskAndMatcherInputs(t *testing.T) {
	for _, bad := range []float64{math.NaN(), math.Inf(-1), math.Inf(1)} {
		in := RiskInput{FeatureMissingRate: bad}
		if x := EncodeRiskVector(in)[3]; !(x >= 0 && x <= 1) {
			t.Fatalf("encoded non-finite risk feature %v", x)
		}
		if score, _ := NewDefaultRiskScorer().Score(in); !(score >= 0 && score <= 1) {
			t.Fatalf("non-finite risk score %v", score)
		}
		p := fingerprint.Profile{Weights: map[string]int{"a": 3, "disabled": -1}, SameThreshold: bad, ChurnThreshold: bad}
		profile := NormalizeProfile(&p)
		profile.Weights["a"]++
		def := NormalizeProfile(nil)
		if p.Weights["a"] != 3 || len(profile.Weights) != 1 || profile.SameThreshold != def.SameThreshold || profile.ChurnThreshold != def.ChurnThreshold {
			t.Fatalf("invalid normalized profile: %+v", profile)
		}
		fw := map[string]float64{"a": bad}
		m, err := NewMatcher(MatcherModel{Profile: p, FeatureWeights: fw, Threshold: bad, ChurnThreshold: bad})
		if err != nil {
			t.Fatal(err)
		}
		got := m.Model()
		if got.Threshold != defaultThreshold || got.ChurnThreshold != defaultChurnThreshold || len(got.FeatureWeights) != 0 {
			t.Fatalf("non-finite matcher parameters survived: %+v", got)
		}
		a := fingerprint.Features{"a": "digest"}
		if x, _, _, _ := ExtractPairFeatures(profile, fw, 1, a, a); x[0] != 1 {
			t.Fatalf("invalid pair weight: %v", x)
		}
	}
}

func TestExtractPairFeaturesTreatsEmptyDigestsAsMissing(t *testing.T) {
	prof := fingerprint.DefaultBrowserProfile()
	a := fingerprint.Features{"gl": "", "gp": "", "gx": "x", "ft": "same", "cv": "a", "au": ""}
	b := fingerprint.Features{"gl": "", "gp": "x", "gx": "", "ft": "same", "cv": "b", "tz": ""}
	for _, codes := range [][]string{nil, SortedProfileCodes(prof)} {
		x, stable, mismatch, common := ExtractPairFeaturesOrdered(prof, codes, nil, 24, a, b)
		if x[0] != 3.0/5 || stable != 1 || mismatch != 0 || common != 2 {
			t.Errorf("codes %v: share=%v stable=%d mismatch=%d common=%d", codes, x[0], stable, mismatch, common)
		}
	}
}

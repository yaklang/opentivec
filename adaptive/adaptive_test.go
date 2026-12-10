package adaptive

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/yaklang/opentivec"
	"github.com/yaklang/opentivec/fingerprint"
	"github.com/yaklang/opentivec/store/memory"
)

func makeDeviceFeatures(deviceIdx int, sharedGLPF bool) fingerprint.Features {
	f := make(fingerprint.Features, len(fingerprint.Weights))
	for code := range fingerprint.Weights {
		f[code] = fmt.Sprintf("%s_%04d", code, deviceIdx)
	}
	if sharedGLPF {
		f["gl"] = "corp_gpu_shared"
		f["pf"] = "corp_pf_shared"
	}
	return f
}

func withMonitorDrift(base fingerprint.Features, variant int) fingerprint.Features {
	out := make(fingerprint.Features, len(base))
	for k, v := range base {
		out[k] = v
	}
	// Display/window features drift when docking/undocking an external monitor.
	for _, code := range []string{"sc", "sa", "cd", "pr", "lg", "sq"} {
		out[code] = fmt.Sprintf("%s_drift_%d", code, variant)
	}
	return out
}

func TestFeatureTrackerHomogeneousCorporateFleet(t *testing.T) {
	tracker := NewFeatureTracker(nil)

	// Simulate 100 corporate workstations: 95% share identical gl & pf,
	// while vo & mc are unique per device and stable across consecutive observations.
	for i := range 100 {
		shared := i < 95
		fp1 := makeDeviceFeatures(i, shared)
		fp2 := withMonitorDrift(fp1, i)
		tracker.Observe(nil, fp1)
		tracker.Observe(fp1, fp2)
	}

	wGL := tracker.Weight("gl")
	wPF := tracker.Weight("pf")
	wMC := tracker.Weight("mc")
	wVO := tracker.Weight("vo")
	wSC := tracker.Weight("sc")

	if wGL >= wMC*0.4 {
		t.Fatalf("expected homogeneous gl weight (%.3f) to drop well below distinctive stable mc (%.3f)", wGL, wMC)
	}
	if wPF >= wVO*0.5 {
		t.Fatalf("expected homogeneous pf weight (%.3f) to drop well below distinctive stable vo (%.3f)", wPF, wVO)
	}
	if wSC >= wMC*0.5 {
		t.Fatalf("expected unstable display sc weight (%.3f) to be well below stable mc (%.3f)", wSC, wMC)
	}

	cal := tracker.CalibratedProfile()
	if cal.Weights["gl"] >= cal.Weights["mc"] {
		t.Fatalf("expected calibrated integer weight for gl (%d) < mc (%d)", cal.Weights["gl"], cal.Weights["mc"])
	}

	// Snapshot round-trip.
	snap := tracker.Snapshot()
	raw, err := json.Marshal(snap)
	if err != nil {
		t.Fatalf("marshal tracker snapshot: %v", err)
	}
	var restoredSnap TrackerSnapshot
	if err := json.Unmarshal(raw, &restoredSnap); err != nil {
		t.Fatalf("unmarshal tracker snapshot: %v", err)
	}
	restored := NewFeatureTracker(nil)
	restored.LoadSnapshot(restoredSnap)
	for code, w := range tracker.Weights() {
		if math.Abs(restored.Weight(code)-w) > 1e-9 {
			t.Fatalf("weight mismatch for %s after snapshot restore: got %.6f, want %.6f", code, restored.Weight(code), w)
		}
	}
}

func TestEntityMatcherColdStartConvergenceAndGuardrails(t *testing.T) {
	base := fingerprint.DefaultBrowserProfile()
	tracker := NewFeatureTracker(base)
	matcher := NewEntityMatcher(base, tracker)

	devA := makeDeviceFeatures(1, false)
	devADrift := withMonitorDrift(devA, 1)
	devB := makeDeviceFeatures(2, false)

	// Cold start: not ready yet, must fall back to baseProfile.Same.
	if matcher.Ready() {
		t.Fatal("expected matcher not ready at cold start")
	}
	if _, ready := matcher.Probability(devA, devADrift); ready {
		t.Fatal("expected Probability ready=false at cold start")
	}
	if got, want := matcher.Same(devA, devADrift), base.Same(devA, devADrift); got != want {
		t.Fatalf("cold-start Same(devA, devADrift) = %v, want %v", got, want)
	}
	if got, want := matcher.Same(devA, devB), base.Same(devA, devB); got != want {
		t.Fatalf("cold-start Same(devA, devB) = %v, want %v", got, want)
	}

	// Online training: 30 monitor-drifted positive pairs + 30 twin/different-hardware negative pairs.
	for i := range 30 {
		d1 := makeDeviceFeatures(100+i, false)
		d1Drifted := withMonitorDrift(d1, i)
		tracker.Observe(nil, d1)
		tracker.Observe(d1, d1Drifted)
		matcher.ObserveSame(d1, d1Drifted)

		// Negative pair: different hardware (or twin with different stable hardware features).
		d2 := makeDeviceFeatures(500+i, false)
		// Share some non-stable display features to make negative examples realistic.
		d2["sc"] = d1["sc"]
		d2["sa"] = d1["sa"]
		d2["tz"] = d1["tz"]
		d2["lg"] = d1["lg"]
		matcher.ObserveDifferent(d1, d2)
	}

	if !matcher.Ready() {
		t.Fatal("expected matcher ready after 30 positive and 30 negative observations")
	}

	testDev := makeDeviceFeatures(999, false)
	testDrifted := withMonitorDrift(testDev, 42)
	testOther := makeDeviceFeatures(1000, false)
	testOther["sc"] = testDev["sc"]
	testOther["tz"] = testDev["tz"]

	pSame, ready := matcher.Probability(testDev, testDrifted)
	if !ready {
		t.Fatal("expected ready=true")
	}
	if pSame <= 0.75 {
		t.Fatalf("expected Probability(sameWithDrift) > 0.75, got %.4f", pSame)
	}
	if !matcher.Same(testDev, testDrifted) {
		t.Fatalf("expected Same(sameWithDrift)=true (prob=%.4f)", pSame)
	}

	pDiff, _ := matcher.Probability(testDev, testOther)
	if pDiff >= 0.25 {
		t.Fatalf("expected Probability(differentHW) < 0.25, got %.4f", pDiff)
	}
	if matcher.Same(testDev, testOther) {
		t.Fatalf("expected Same(differentHW)=false (prob=%.4f)", pDiff)
	}

	// Hard safety floor 1: fewer than MinCommon features must NEVER return Same=true.
	smallA := fingerprint.Features{"gl": "a", "gp": "b", "gx": "c", "ft": "d", "hc": "e"}
	if matcher.Same(smallA, smallA) {
		t.Fatal("hard safety floor violated: Same returned true with common < MinCommon")
	}

	// Hard safety floor 2: zero matching stable features must NEVER return Same=true,
	// even if every non-stable feature matches identically.
	noStableA := makeDeviceFeatures(700, false)
	noStableB := makeDeviceFeatures(700, false)
	for code, w := range base.Weights {
		if w >= base.StableWeight {
			noStableB[code] = "different_" + code
		}
	}
	if matcher.Same(noStableA, noStableB) {
		t.Fatal("hard safety floor violated: Same returned true with stableEqual == 0")
	}
}

func TestRiskScorerLearningAndLiftFeedback(t *testing.T) {
	scorer := NewRiskScorer()

	malicious := RiskInput{
		ChurnCount:          4,
		CanvasNoise:         true,
		EnvMismatch:         true,
		FeatureMissingRate:  0.4,
		LinkedAccounts:      3,
		LinkedIPs:           5,
		NewIdentityOnBusyIP: true,
		PriorBans:           2,
	}
	benign := RiskInput{
		ChurnCount:         0,
		CanvasNoise:        false,
		EnvMismatch:        false,
		FeatureMissingRate: 0.0,
		LinkedAccounts:     1,
		LinkedIPs:          1,
	}

	// Cold-start heuristic baseline.
	pMalCold, ready := scorer.Score(malicious)
	if ready {
		t.Fatal("expected ready=false during cold start")
	}
	pBenCold, _ := scorer.Score(benign)
	if pMalCold <= pBenCold {
		t.Fatalf("expected cold-start heuristic malicious (%.4f) > benign (%.4f)", pMalCold, pBenCold)
	}

	// Train with 25 bans and 25 benign observations.
	for range 25 {
		scorer.ObserveBan(malicious)
		scorer.ObserveBenign(benign)
	}

	if !scorer.Ready() {
		t.Fatal("expected RiskScorer ready after 25 bans and 25 benign samples")
	}

	pMal, ready := scorer.Score(malicious)
	if !ready {
		t.Fatal("expected ready=true")
	}
	pBen, _ := scorer.Score(benign)
	if pMal <= 0.75 {
		t.Fatalf("expected malicious risk > 0.75, got %.4f", pMal)
	}
	if pBen >= 0.25 {
		t.Fatalf("expected benign risk < 0.25, got %.4f", pBen)
	}

	// False-positive lift feedback lowers risk for a lifted pattern.
	fpPattern := RiskInput{
		ChurnCount:         1,
		CanvasNoise:        true,
		EnvMismatch:        false,
		FeatureMissingRate: 0.1,
		LinkedAccounts:     1,
		LinkedIPs:          2,
	}
	scorer.ObserveBan(fpPattern)
	scorer.ObserveBan(fpPattern)
	beforeLift, _ := scorer.Score(fpPattern)

	for range 5 {
		scorer.ObserveLift(fpPattern)
	}
	afterLift, _ := scorer.Score(fpPattern)
	if afterLift >= beforeLift {
		t.Fatalf("expected ObserveLift to lower risk score: before=%.4f, after=%.4f", beforeLift, afterLift)
	}
}

func TestRiskScorerNewSignalsAndLegacySnapshot(t *testing.T) {
	scorer := NewRiskScorer()
	base := RiskInput{}
	baseScore, ready := scorer.Score(base)
	if ready {
		t.Fatal("expected ready=false during cold start")
	}

	signalCases := []struct {
		name string
		in   RiskInput
	}{
		{"worker_mismatch", RiskInput{WorkerMismatch: true}},
		{"proto_tamper", RiskInput{ProtoTamper: true}},
		{"header_mismatch", RiskInput{HeaderMismatch: true}},
		{"tls_mismatch", RiskInput{TLSMismatch: true}},
		{"bot_cadence", RiskInput{BotCadence: true}},
	}
	for _, tc := range signalCases {
		score, _ := scorer.Score(tc.in)
		if score <= baseScore {
			t.Fatalf("%s: expected elevated cold-start risk score (> %.4f), got %.4f", tc.name, baseScore, score)
		}
	}

	// Online training on the new cross-layer signals.
	botIn := RiskInput{
		WorkerMismatch: true,
		ProtoTamper:    true,
		HeaderMismatch: true,
		TLSMismatch:    true,
		BotCadence:     true,
	}
	for range 20 {
		scorer.ObserveBan(botIn)
		scorer.ObserveBenign(base)
	}
	pBot, ready := scorer.Score(botIn)
	pBase, _ := scorer.Score(base)
	if !ready || pBot <= 0.75 || pBase >= 0.25 {
		t.Fatalf("unexpected trained scores for new signals: ready=%v pBot=%.4f pBase=%.4f", ready, pBot, pBase)
	}

	// Legacy 8-weight snapshot JSON must deserialize cleanly and zero-pad weights 8..12.
	legacyJSON := `{"weights":[1.5,1.2,1.0,0.6,0.4,0.3,0.8,2.0],"bias":-2.0,"steps":40,"positives":20,"negatives":20,"lifts":0}`
	var legacySnap RiskSnapshot
	if err := json.Unmarshal([]byte(legacyJSON), &legacySnap); err != nil {
		t.Fatalf("unmarshal legacy 8-weight snapshot: %v", err)
	}
	restored := NewRiskScorer()
	restored.LoadSnapshot(legacySnap)
	if !restored.Ready() {
		t.Fatal("expected restored legacy scorer to be ready")
	}
	fullSnap := restored.Snapshot()
	if len(fullSnap.Weights) != riskDim {
		t.Fatalf("expected snapshot weights len %d, got %d", riskDim, len(fullSnap.Weights))
	}
	for i := 8; i < riskDim; i++ {
		if fullSnap.Weights[i] != 0 {
			t.Fatalf("expected zero-padded weight at index %d, got %f", i, fullSnap.Weights[i])
		}
	}
	// New signal has 0 weight in legacy snapshot, so score matches base input.
	sLegacyBase, _ := restored.Score(RiskInput{CanvasNoise: true})
	sLegacyWithNew, _ := restored.Score(RiskInput{CanvasNoise: true, TLSMismatch: true})
	if math.Abs(sLegacyBase-sLegacyWithNew) > 1e-12 {
		t.Fatalf("expected zero-padded new signal weight in legacy snapshot: %.6f vs %.6f", sLegacyBase, sLegacyWithNew)
	}
}

func TestModelAttachEndToEndAndJSONPersistence(t *testing.T) {
	model := NewModel(nil)
	var (
		userFPCount   atomic.Int32
		userTwinCount atomic.Int32
		userBanCount  atomic.Int32
		userLiftCount atomic.Int32
	)

	now := time.Date(2026, 12, 10, 8, 0, 0, 0, time.UTC)
	cfg := opentivec.Config{
		Secret: "test-secret-32-bytes-minimum-1234",
		Store:  memory.New(),
		Now:    func() time.Time { return now },
		OnFingerprint: func(context.Context, string, string, fingerprint.Features, int) {
			userFPCount.Add(1)
		},
		OnTwinSplit: func(context.Context, string, string, string) {
			userTwinCount.Add(1)
		},
		OnBan: func(context.Context, opentivec.Ban, string, []opentivec.Identifier) {
			userBanCount.Add(1)
		},
		OnLift: func(context.Context, string, string) {
			userLiftCount.Add(1)
		},
	}

	model.Attach(&cfg)

	engine, err := opentivec.NewEngine(cfg)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}

	ctx := context.Background()
	req := httptest.NewRequest(http.MethodPost, "https://example.com/otv/report", nil)
	req.RemoteAddr = "203.0.113.10:12345"

	w := httptest.NewRecorder()
	tok, devID := engine.EnsureDevice(w, req, "", nil)
	if tok == "" || devID == "" {
		t.Fatal("EnsureDevice failed to issue token")
	}

	fp1 := makeDeviceFeatures(1, false)
	fp2 := withMonitorDrift(fp1, 1)

	if _, err := engine.RecordFingerprint(ctx, req, devID, fp1); err != nil {
		t.Fatalf("RecordFingerprint 1: %v", err)
	}
	if _, err := engine.RecordFingerprint(ctx, req, devID, fp2); err != nil {
		t.Fatalf("RecordFingerprint 2: %v", err)
	}

	if userFPCount.Load() != 2 {
		t.Fatalf("expected user OnFingerprint callback count=2, got %d", userFPCount.Load())
	}
	if got := model.Matcher.Snapshot().Positives; got != 1 {
		t.Fatalf("expected model matcher positives=1 from consecutive fingerprints, got %d", got)
	}

	// Trigger ban + lift hooks through Engine.
	reqWithCookie := httptest.NewRequest(http.MethodGet, "https://example.com/", nil)
	reqWithCookie.RemoteAddr = "203.0.113.10:12345"
	reqWithCookie.AddCookie(&http.Cookie{Name: opentivec.DefaultDeviceCookieName, Value: tok})

	entityID, err := engine.BanVisitor(ctx, reqWithCookie, "test", "abuse", time.Hour)
	if err != nil {
		t.Fatalf("BanVisitor: %v", err)
	}
	if userBanCount.Load() != 1 {
		t.Fatalf("expected user OnBan callback count=1, got %d", userBanCount.Load())
	}
	if got := model.Risk.Snapshot().Positives; got != 1 {
		t.Fatalf("expected model risk positives=1 after ban, got %d", got)
	}

	if err := engine.LiftEntity(ctx, opentivec.SiteScope("example.com"), entityID); err != nil {
		t.Fatalf("LiftEntity: %v", err)
	}
	if userLiftCount.Load() != 1 {
		t.Fatalf("expected user OnLift callback count=1, got %d", userLiftCount.Load())
	}
	if got := model.Risk.Snapshot().Lifts; got != 1 {
		t.Fatalf("expected model risk lifts=1 after lift, got %d", got)
	}

	// Verify OnTwinSplit chaining directly through cfg.OnTwinSplit (pending -> next FP resolves negative pair).
	owner := opentivec.Owner("example.com", "")
	oldDigest := opentivec.IdentityDigest(cfg.Secret, opentivec.KindDevice, devID)
	newDevID := opentivec.NewDeviceID()
	newDigest := opentivec.IdentityDigest(cfg.Secret, opentivec.KindDevice, newDevID)
	cfg.OnTwinSplit(ctx, owner, oldDigest, newDigest)
	if userTwinCount.Load() != 1 {
		t.Fatalf("expected user OnTwinSplit callback count=1, got %d", userTwinCount.Load())
	}
	fpTwin := makeDeviceFeatures(2, false)
	if _, err := engine.RecordFingerprint(ctx, req, newDevID, fpTwin); err != nil {
		t.Fatalf("RecordFingerprint twin: %v", err)
	}
	if got := model.Matcher.Snapshot().Negatives; got != 1 {
		t.Fatalf("expected model matcher negatives=1 after twin split + twin FP, got %d", got)
	}

	// Train model to ready state and verify JSON round-trip yields identical predictions.
	for i := range 25 {
		d := makeDeviceFeatures(200+i, false)
		dd := withMonitorDrift(d, i)
		model.Tracker.Observe(d, dd)
		model.Matcher.ObserveSame(d, dd)
		model.Matcher.ObserveDifferent(d, makeDeviceFeatures(400+i, false))
		model.Risk.ObserveBan(RiskInput{ChurnCount: 3, CanvasNoise: true, PriorBans: 1})
		model.Risk.ObserveBenign(RiskInput{LinkedAccounts: 1})
	}

	raw, err := json.Marshal(model)
	if err != nil {
		t.Fatalf("MarshalJSON: %v", err)
	}

	restored := NewModel(nil)
	if err := json.Unmarshal(raw, restored); err != nil {
		t.Fatalf("UnmarshalJSON: %v", err)
	}

	probeA := makeDeviceFeatures(888, false)
	probeB := withMonitorDrift(probeA, 7)
	p1, r1 := model.Matcher.Probability(probeA, probeB)
	p2, r2 := restored.Matcher.Probability(probeA, probeB)
	if r1 != r2 || math.Abs(p1-p2) > 1e-12 {
		t.Fatalf("matcher prediction mismatch after JSON round-trip: orig=(%.12f,%v) restored=(%.12f,%v)", p1, r1, p2, r2)
	}

	riskProbe := RiskInput{ChurnCount: 2, CanvasNoise: true, LinkedIPs: 3}
	rp1, rr1 := model.Risk.Score(riskProbe)
	rp2, rr2 := restored.Risk.Score(riskProbe)
	if rr1 != rr2 || math.Abs(rp1-rp2) > 1e-12 {
		t.Fatalf("risk score mismatch after JSON round-trip: orig=(%.12f,%v) restored=(%.12f,%v)", rp1, rr1, rp2, rr2)
	}
}

func TestConcurrencyRaceSafety(t *testing.T) {
	model := NewModel(nil)
	var wg sync.WaitGroup
	for g := range 8 {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := range 50 {
				a := makeDeviceFeatures(id*100+i, i%2 == 0)
				b := withMonitorDrift(a, i)
				c := makeDeviceFeatures(1000+id*100+i, false)
				model.Tracker.Observe(a, b)
				model.Matcher.ObserveSame(a, b)
				model.Matcher.ObserveDifferent(a, c)
				_ = model.Matcher.Same(a, b)
				_ = model.Matcher.Churned(a, c)
				model.Risk.ObserveBan(RiskInput{ChurnCount: 3, CanvasNoise: true})
				model.Risk.ObserveBenign(RiskInput{LinkedAccounts: 1})
				_, _ = model.Risk.Score(RiskInput{ChurnCount: 1})
			}
		}(g)
	}
	wg.Wait()
}

func BenchmarkEntityMatcherSame(b *testing.B) {
	model := NewModel(nil)
	for i := range 25 {
		d := makeDeviceFeatures(i, false)
		dd := withMonitorDrift(d, i)
		model.Tracker.Observe(d, dd)
		model.Matcher.ObserveSame(d, dd)
		model.Matcher.ObserveDifferent(d, makeDeviceFeatures(100+i, false))
	}
	a := makeDeviceFeatures(999, false)
	c := withMonitorDrift(a, 1)

	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		_ = model.Matcher.Same(a, c)
	}
}

func BenchmarkRiskScorerScore(b *testing.B) {
	scorer := NewRiskScorer()
	in := RiskInput{
		ChurnCount:          2,
		CanvasNoise:         true,
		EnvMismatch:         false,
		FeatureMissingRate:  0.15,
		LinkedAccounts:      2,
		LinkedIPs:           3,
		NewIdentityOnBusyIP: false,
		PriorBans:           1,
		WorkerMismatch:      true,
		ProtoTamper:         false,
		HeaderMismatch:      true,
		TLSMismatch:         false,
		BotCadence:          true,
	}
	for range 20 {
		scorer.ObserveBan(in)
		scorer.ObserveBenign(RiskInput{LinkedAccounts: 1})
	}

	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		_, _ = scorer.Score(in)
	}
}

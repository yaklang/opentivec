package adaptive_test

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"hash/fnv"
	"math"
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/yaklang/opentivec"
	"github.com/yaklang/opentivec/adaptive"
	"github.com/yaklang/opentivec/fingerprint"
	"github.com/yaklang/opentivec/infer"
	"github.com/yaklang/opentivec/middleware"
	"github.com/yaklang/opentivec/store/memory"
	"github.com/yaklang/opentivec/telemetry"
	"github.com/yaklang/opentivec/train"
)

func makeScopedFP(tag string, overrides map[string]string) fingerprint.Features {
	out := make(fingerprint.Features, len(fingerprint.Weights))
	for code := range fingerprint.Weights {
		out[code] = fmt.Sprintf("%s-%s", tag, code)
	}
	for k, v := range overrides {
		out[k] = v
	}
	return out
}

func rawFingerJSON(seed string, overrides map[string]string) string {
	codes := make([]string, 0, len(fingerprint.Weights))
	for c := range fingerprint.Weights {
		codes = append(codes, c)
	}
	for i := 0; i < len(codes); i++ {
		for j := i + 1; j < len(codes); j++ {
			if codes[j] < codes[i] {
				codes[i], codes[j] = codes[j], codes[i]
			}
		}
	}
	parts := make([]string, 0, len(codes))
	for _, code := range codes {
		h := fnv.New32a()
		_, _ = h.Write([]byte(seed + ":" + code))
		v := fmt.Sprintf("%08x", h.Sum32())
		if ov, ok := overrides[code]; ok {
			v = ov
		}
		parts = append(parts, code+":"+v)
	}
	return fmt.Sprintf(`{"type":"finger","data":{"f":%q}}`, strings.Join(parts, ","))
}

func sendReport(t *testing.T, h http.Handler, user, body string, cookie *http.Cookie) *http.Cookie {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, middleware.DefaultReportPath, strings.NewReader(body))
	req.Host = "example.com"
	req.Header.Set("Content-Type", "application/json")
	if user != "" {
		req.Header.Set("X-User", user)
	}
	if cookie != nil {
		req.AddCookie(cookie)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("report returned %d", rec.Code)
	}
	if cs := rec.Result().Cookies(); len(cs) > 0 {
		return cs[0]
	}
	return cookie
}

func deterministicDeviceCookie(t *testing.T, secret, domain string, prefix byte, idx int, now time.Time) *http.Cookie {
	t.Helper()
	devID := strings.Repeat(string([]byte{prefix}), 56) + fmt.Sprintf("%08x", idx)
	tokID := strings.Repeat(string([]byte{prefix}), 24) + fmt.Sprintf("%08x", idx)
	tok, _ := opentivec.SealDeviceTokenClaims(secret, domain, opentivec.DeviceTokenClaims{
		DeviceID:  devID,
		TokenID:   tokID,
		IssuedAt:  now,
		ExpiresAt: now.Add(opentivec.DefaultDeviceLifetime),
	})
	if tok == "" {
		t.Fatalf("failed to seal deterministic cookie for %c/%d", prefix, idx)
	}
	return &http.Cookie{Name: opentivec.DefaultDeviceCookieName, Value: tok}
}

func TestAttachEngineOnlineMatcherEvolutionQuietWindowRetentionAndRollbackBlock(t *testing.T) {
	const secret = "adaptive-attach-secret"
	now := time.Date(2026, 12, 14, 6, 0, 0, 0, time.UTC)
	st := memory.New()
	var externalBuf bytes.Buffer

	eng, err := opentivec.NewEngine(opentivec.Config{
		Secret:          secret,
		Store:           st,
		Telemetry:       telemetry.NewJSONLWriter(&externalBuf),
		SubjectResolver: func(r *http.Request) string { return r.Header.Get("X-User") },
		Now:             func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}

	learner, err := adaptive.Attach(eng, adaptive.Config{
		TrainWindow:           24 * time.Hour,
		FeedbackWindow:        7 * 24 * time.Hour,
		ValidationRatio:       0.25,
		SplitSeed:             20261214,
		MinTrainPositives:     6,
		MinTrainHardNegatives: 3,
		MinValPositives:       2,
		MinValHardNegatives:   2,
		Now:                   func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("adaptive.Attach: %v", err)
	}
	defer learner.Close()

	otv := middleware.New(eng)
	mux := http.NewServeMux()
	otv.Mount(mux)
	mux.HandleFunc("/app", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })
	srv := otv.Middleware(mux)

	// 1. Live clean device trajectories with deterministic DeviceIDs so train/val entity split never flakes.
	for i := range 24 {
		user := fmt.Sprintf("clean-user-%02d", i)
		seed := fmt.Sprintf("clean-seed-%02d", i)
		initC := deterministicDeviceCookie(t, secret, "example.com", 'a', i+1, now)
		c := sendReport(t, srv, user, rawFingerJSON(seed, map[string]string{"sc": "11111111"}), initC)
		now = now.Add(5 * time.Second)
		_ = sendReport(t, srv, user, rawFingerJSON(seed, map[string]string{"sc": "22222222"}), c)
	}

	// 2. Live borderline twin_split recoveries (1 stable mismatch "pf" + 2 medium mismatches "tz", "vo")
	// that pass default profile Same() (42/49 = 0.857 >= 0.82, stableMismatch=1 < 2) and then split!
	for i := range 20 {
		user := fmt.Sprintf("victim-user-%02d", i)
		seed := fmt.Sprintf("victim-seed-%02d", i)
		initCA := deterministicDeviceCookie(t, secret, "example.com", 'b', i+1, now)
		cA := sendReport(t, srv, user, rawFingerJSON(seed, nil), initCA)
		reqA := httptest.NewRequest(http.MethodGet, "/app", nil)
		reqA.Host = "example.com"
		reqA.Header.Set("X-User", user)
		reqA.AddCookie(cA)
		_, _ = eng.Evaluate(httptest.NewRecorder(), reqA)

		now = now.Add(10 * time.Second)
		twinPayload := rawFingerJSON(seed, map[string]string{
			"pf": fmt.Sprintf("aa00%04x", i+1),
			"tz": fmt.Sprintf("bb00%04x", i+1),
			"vo": fmt.Sprintf("cc00%04x", i+1),
		})
		cB := sendReport(t, srv, user, twinPayload, nil)

		// Original A returns -> marks B conflicted; B returns -> emits TwinSplit!
		now = now.Add(10 * time.Second)
		_ = sendReport(t, srv, user, rawFingerJSON(seed, nil), cA)
		now = now.Add(10 * time.Second)
		_ = sendReport(t, srv, user, twinPayload, cB)
	}

	if err := learner.Flush(context.Background()); err != nil {
		t.Fatalf("Flush: %v", err)
	}
	rep := learner.Step(now)
	if !rep.Matcher.Published || !eng.Models().Matcher.Learned() || eng.Models().Generation < 2 {
		t.Fatalf("expected online Matcher to pass holdout gate and hot-swap onto Engine, got rep=%+v snap=%+v",
			rep.Matcher, eng.Models())
	}
	publishedDigest := eng.Models().MatcherDigest

	// External user telemetry sink still received all live events via fan-out.
	if externalBuf.Len() == 0 {
		t.Fatal("expected pre-existing Config.Telemetry sink to continue receiving events")
	}

	// 3. Quiet window 8 days later (zero new TwinSplits): incumbent MUST be preserved, never downgraded!
	quietTime := now.Add(8 * 24 * time.Hour)
	repQuiet := learner.Step(quietTime)
	if repQuiet.Matcher.Published {
		t.Fatalf("expected quiet window not to publish unlearned downgrade, got %+v", repQuiet.Matcher)
	}
	if !eng.Models().Matcher.Learned() || eng.Models().MatcherDigest != publishedDigest {
		t.Fatal("expected active learned incumbent Matcher to remain serving during quiet window")
	}

	// 4. Operator rollback blocklists the rolled-back digest so re-running at `now` cannot re-publish it!
	if _, err := eng.RollbackModels(); err != nil {
		t.Fatalf("RollbackModels: %v", err)
	}
	events, err := telemetry.ReadJSONL(&externalBuf)
	if err != nil {
		t.Fatalf("ReadJSONL: %v", err)
	}
	l2, err := adaptive.New(adaptive.Config{
		BaseProfile:           eng.FingerprintProfile(),
		ValidationRatio:       0.25,
		SplitSeed:             20261214,
		MinTrainPositives:     6,
		MinTrainHardNegatives: 3,
		MinValPositives:       2,
		MinValHardNegatives:   2,
	})
	if err != nil {
		t.Fatalf("adaptive.New l2: %v", err)
	}
	defer l2.Close()
	for _, d := range eng.BlockedModelDigests() {
		l2.BlockModelDigest(d)
	}
	for _, ev := range events {
		l2.Emit(context.Background(), ev)
	}
	repBlocked := l2.Step(now)
	if repBlocked.Matcher.Published || repBlocked.Matcher.Gate.Reason != "blocked_after_rollback" {
		t.Fatalf("expected rolled-back model digest to be blocked on re-evaluation, got %+v", repBlocked.Matcher)
	}
}

func TestThreeHorizonProbationIsolationAfterRecoverSlidesOutOfTrainWindow(t *testing.T) {
	t0 := time.Date(2026, 12, 14, 8, 0, 0, 0, time.UTC)
	l, err := adaptive.New(adaptive.Config{
		TrainWindow:    2 * time.Hour,
		FeedbackWindow: 7 * 24 * time.Hour,
		ProbationTTL:   7 * 24 * time.Hour,
	})
	if err != nil {
		t.Fatalf("adaptive.New: %v", err)
	}
	defer l.Close()

	ctx := context.Background()
	fpA := makeScopedFP("devA", nil)
	fpB1 := makeScopedFP("devA", map[string]string{"pf": "win-b", "sc": "b1"})
	fpB2 := makeScopedFP("devA", map[string]string{"pf": "win-b", "sc": "b2"})

	// T0: recover + finger(source=recover)
	l.Emit(ctx, telemetry.Event{ID: "r0", Kind: telemetry.KindRecover, Time: t0, Owner: "a.com", Recover: &telemetry.RecoverEvent{
		DeviceDigest: "dev-a", TokenDigest: "tok-prob", Candidate: fpA, Current: fpB1,
	}})
	l.Emit(ctx, telemetry.Event{ID: "f0", Kind: telemetry.KindFinger, Time: t0, Owner: "a.com", Finger: &telemetry.FingerEvent{
		DeviceDigest: "dev-a", TokenDigest: "tok-prob", Source: "recover", Probation: true, Features: fpB1,
	}})

	// T1 (+4h) and T2 (+4.5h): T0 is now outside the 2h TrainWindow, even if external log omitted Probation=true!
	l.Emit(ctx, telemetry.Event{ID: "f1", Kind: telemetry.KindFinger, Time: t0.Add(4 * time.Hour), Owner: "a.com", Finger: &telemetry.FingerEvent{
		DeviceDigest: "dev-a", TokenDigest: "tok-prob", Source: "cookie", Features: fpB1,
	}})
	l.Emit(ctx, telemetry.Event{ID: "f2", Kind: telemetry.KindFinger, Time: t0.Add(4*time.Hour + 30*time.Minute), Owner: "a.com", Finger: &telemetry.FingerEvent{
		DeviceDigest: "dev-a", TokenDigest: "tok-prob", Source: "cookie", Features: fpB2,
	}})

	repBeforeSplit := l.Step(t0.Add(5 * time.Hour))
	if repBeforeSplit.Matcher.TrainPositives+repBeforeSplit.Matcher.ValPositives != 0 {
		t.Fatalf("expected probation refreshes after TrainWindow eviction of T0 to yield 0 positives, got %+v",
			repBeforeSplit.Matcher)
	}

	// TwinSplit arrives at +5h10m: T0 recover is STILL inside the 7d FeedbackWindow and pairs into 1 hard negative!
	l.Emit(ctx, telemetry.Event{ID: "ts1", Kind: telemetry.KindTwinSplit, Time: t0.Add(5*time.Hour + 10*time.Minute), Owner: "a.com", TwinSplit: &telemetry.TwinSplitEvent{
		OldDeviceDigest: "dev-a", OldTokenDigest: "tok-prob", NewDeviceDigest: "dev-b", NewTokenDigest: "tok-b2",
	}})
	repAfterSplit := l.Step(t0.Add(5*time.Hour + 15*time.Minute))
	if repAfterSplit.Matcher.TrainHardNegatives+repAfterSplit.Matcher.ValHardNegatives != 1 {
		t.Fatalf("expected 7d FeedbackWindow to pair delayed TwinSplit into 1 hard negative, got %+v",
			repAfterSplit.Matcher)
	}
}

func TestOnlineRiskMaturityLabelReversalDropTaintAndCheckpointResume(t *testing.T) {
	t0 := time.Date(2026, 12, 14, 10, 0, 0, 0, time.UTC)
	cfg := adaptive.Config{
		TrainWindow:           24 * time.Hour,
		QuarantineWindow:      24 * time.Hour,
		RiskMaturity:          24 * time.Hour,
		RiskFeedbackWindow:    72 * time.Hour,
		TriggerWindow:         5 * time.Minute,
		ValidationRatio:       0.25,
		MinTrainRiskPositives: 6,
		MinTrainRiskNegatives: 6,
		MinValRiskPositives:   2,
		MinValRiskNegatives:   2,
	}
	l, err := adaptive.New(cfg)
	if err != nil {
		t.Fatalf("adaptive.New: %v", err)
	}
	defer l.Close()
	ctx := context.Background()

	// Label reversal trajectory: T0 clean decision -> T0+6h Ban (preceded by trigger at T0+6h-1m) -> T0+7h Policy Lift!
	revID := []telemetry.DigestRef{{Kind: "device", Digest: "dev-reversal"}}
	l.Ingest(telemetry.Event{ID: "rev-d0", Kind: telemetry.KindDecision, Time: t0, Owner: "a.com", Decision: &telemetry.DecisionEvent{
		DeviceDigest: "dev-reversal", Identifiers: revID, Allowed: true,
	}}, "offset-1")

	// At T0 + 1h: decision is immature (< 24h) -> 0 negatives trained!
	repT1 := l.Step(t0.Add(time.Hour))
	if repT1.Risk.ImmatureDecisions != 1 || repT1.Risk.TrainNegatives+repT1.Risk.ValNegatives != 0 {
		t.Fatalf("expected T0 decision to be held immature at T0+1h, got %+v", repT1.Risk)
	}

	// At T0 + 6h: trigger decision + BanEvent (without inline Trigger: paired via 5m trigger index!).
	l.Ingest(telemetry.Event{ID: "rev-trig", Kind: telemetry.KindDecision, Time: t0.Add(6*time.Hour - time.Minute), Owner: "a.com", Decision: &telemetry.DecisionEvent{
		DeviceDigest: "dev-reversal", Identifiers: revID, Allowed: true,
		Risk: telemetry.RiskFeatures{CanvasNoise: true, ProtoTamper: true, HeaderMismatch: true},
	}}, "offset-2")
	l.Ingest(telemetry.Event{ID: "rev-ban", Kind: telemetry.KindBan, Time: t0.Add(6 * time.Hour), Owner: "a.com", Ban: &telemetry.BanEvent{
		Scope: "a.com", EntityID: "ban-rev", Identifiers: revID,
	}}, "offset-3")

	repT6 := l.Step(t0.Add(6*time.Hour + 10*time.Minute))
	if repT6.Risk.TrainPositives+repT6.Risk.ValPositives != 1 || repT6.Risk.QuarantinedDecisions != 1 {
		t.Fatalf("expected T0+6h ban to pair trigger (1 pos) and quarantine T0 (1 quarantined), got %+v", repT6.Risk)
	}

	// At T0 + 7h: routine operational/policy lift (FalsePositive=false) neutralizes the ban completely!
	l.Ingest(telemetry.Event{ID: "rev-lift", Kind: telemetry.KindLift, Time: t0.Add(7 * time.Hour), Owner: "a.com", Lift: &telemetry.LiftEvent{
		Scope: "a.com", EntityID: "ban-rev", Reason: "policy-expired", FalsePositive: false,
	}}, "offset-4")
	repT7 := l.Step(t0.Add(7*time.Hour + 5*time.Minute))
	if repT7.Risk.NeutralizedPolicyLift != 1 || repT7.Risk.TrainPositives+repT7.Risk.ValPositives != 0 {
		t.Fatalf("expected T0+7h policy lift to neutralize ban to 0 positives, got %+v", repT7.Risk)
	}

	// Ingest a pending RecoverEvent before checkpointing, save checkpoint, reload, and finish TwinSplit + Risk evolution!
	fpOrig := makeScopedFP("ckpt-dev", nil)
	fpTwin := makeScopedFP("ckpt-dev", map[string]string{"pf": "other-pf", "tz": "other-tz"})
	l.Ingest(telemetry.Event{ID: "ckpt-rec", Kind: telemetry.KindRecover, Time: t0.Add(7 * time.Hour), Owner: "a.com", Recover: &telemetry.RecoverEvent{
		DeviceDigest: "ckpt-dev", TokenDigest: "ckpt-tok", Candidate: fpOrig, Current: fpTwin,
	}}, "offset-5")

	ckptPath := filepath.Join(t.TempDir(), "learner-checkpoint.json")
	if err := l.SaveCheckpoint(ckptPath); err != nil {
		t.Fatalf("SaveCheckpoint: %v", err)
	}

	restored, err := adaptive.LoadCheckpoint(ckptPath, cfg)
	if err != nil {
		t.Fatalf("LoadCheckpoint: %v", err)
	}
	defer restored.Close()
	if restored.Cursor() != "offset-5" {
		t.Fatalf("expected restored cursor 'offset-5', got %q", restored.Cursor())
	}

	// Post-restart TwinSplit links back to pre-restart RecoverEvent!
	restored.Ingest(telemetry.Event{ID: "ckpt-split", Kind: telemetry.KindTwinSplit, Time: t0.Add(8 * time.Hour), Owner: "a.com", TwinSplit: &telemetry.TwinSplitEvent{
		OldDeviceDigest: "ckpt-dev", OldTokenDigest: "ckpt-tok", NewDeviceDigest: "ckpt-new", NewTokenDigest: "ckpt-ntok",
	}}, "offset-6")

	for i := range 20 {
		id := fmt.Sprintf("benign-ent-%02d", i)
		restored.Emit(ctx, telemetry.Event{
			ID: "clean-" + id, Kind: telemetry.KindDecision, Time: t0.Add(8 * time.Hour), Owner: "a.com",
			Decision: &telemetry.DecisionEvent{
				DeviceDigest: id,
				Identifiers:  []telemetry.DigestRef{{Kind: "device", Digest: id}},
				Allowed:      true,
				Risk:         telemetry.RiskFeatures{LinkedAccounts: 1},
			},
		})
	}
	restored.Emit(ctx, telemetry.Event{
		ID: "tainted-mature", Kind: telemetry.KindDecision, Time: t0.Add(8*time.Hour + 30*time.Minute), Owner: "a.com",
		Decision: &telemetry.DecisionEvent{
			DeviceDigest: "tainted-mature-dev",
			Identifiers:  []telemetry.DigestRef{{Kind: "device", Digest: "tainted-mature-dev"}},
			Allowed:      true,
		},
	})
	// Pre-outage unlifted ban at 30h MUST also be tainted by the 32h05m feedback outage (in case its Lift was dropped).
	restored.Emit(ctx, telemetry.Event{
		ID: "tainted-pre-outage-ban", Kind: telemetry.KindBan, Time: t0.Add(30 * time.Hour), Owner: "a.com",
		Ban: &telemetry.BanEvent{
			Scope:       "a.com",
			EntityID:    "ent-pre-outage",
			Identifiers: []telemetry.DigestRef{{Kind: "device", Digest: "pre-outage-dev"}},
			Trigger:     &telemetry.RiskFeatures{ProtoTamper: true, CanvasNoise: true},
		},
	})
	restored.RecordFeedbackLoss(telemetry.TimeRange{
		Start: t0.Add(32*time.Hour + 5*time.Minute),
		End:   t0.Add(32*time.Hour + 6*time.Minute),
	})

	for i := range 16 {
		id := fmt.Sprintf("bad-ent-%02d", i)
		restored.Emit(ctx, telemetry.Event{
			ID: "ban-" + id, Kind: telemetry.KindBan, Time: t0.Add(32*time.Hour + 20*time.Minute), Owner: "a.com",
			Ban: &telemetry.BanEvent{
				Scope:       "a.com",
				EntityID:    "ent-" + id,
				Identifiers: []telemetry.DigestRef{{Kind: "device", Digest: id}},
				Trigger: &telemetry.RiskFeatures{
					ChurnCount:     4,
					CanvasNoise:    true,
					ProtoTamper:    true,
					HeaderMismatch: true,
					BotCadence:     true,
				},
			},
		})
	}

	evalTime := t0.Add(32*time.Hour + 40*time.Minute)
	repFinal := restored.Step(evalTime)
	if repFinal.Matcher.TrainHardNegatives+repFinal.Matcher.ValHardNegatives != 1 {
		t.Fatalf("expected checkpointed recover + post-restart twin_split to pair into 1 hard negative, got %+v",
			repFinal.Matcher)
	}
	if repFinal.Risk.LossTaintedDecisions == 0 || repFinal.Risk.LossTaintedBans != 1 {
		t.Fatalf("expected feedback-loss interval to taint both pre-outage decision and pre-outage ban, got %+v", repFinal.Risk)
	}
	if !repFinal.Risk.Published || !restored.RiskScorer().Learned() {
		t.Fatalf("expected post-outage online RiskScorer to pass holdout gate and publish, got %+v", repFinal.Risk)
	}
	for d, w := range restored.RiskModel().Weights {
		if w < 0 {
			t.Fatalf("expected non-negative monotonic Risk weight at %d, got %f", d, w)
		}
	}
}

func TestOnlineAndOfflineReplayProduceIdenticalSamplesAndPredictions(t *testing.T) {
	t0 := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	evalNow := t0.Add(26 * time.Hour)
	baseProfile := fingerprint.DefaultBrowserProfile()

	cfg := adaptive.Config{
		BaseProfile:              baseProfile,
		TrainWindow:              24 * time.Hour,
		FeedbackWindow:           7 * 24 * time.Hour,
		QuarantineWindow:         24 * time.Hour,
		RiskMaturity:             24 * time.Hour,
		RiskFeedbackWindow:       72 * time.Hour,
		ValidationRatio:          0.25,
		SplitSeed:                20261214,
		MaxObservationsPerDevice: 2,
		MaxEntityPositiveWeight:  4.0,
		MaxEntityCleanWeight:     4.0,
		MinTrainPositives:        6,
		MinTrainHardNegatives:    3,
		MinValPositives:          2,
		MinValHardNegatives:      2,
		MinTrainRiskPositives:    6,
		MinTrainRiskNegatives:    6,
		MinValRiskPositives:      2,
		MinValRiskNegatives:      2,
	}

	var stream []telemetry.Event
	for i := range 20 {
		dev := fmt.Sprintf("r-clean-%02d", i)
		stream = append(stream, telemetry.Event{
			ID: "rd-" + dev, Kind: telemetry.KindDecision, Time: t0.Add(time.Hour), Owner: "example.com",
			Decision: &telemetry.DecisionEvent{
				DeviceDigest: dev,
				Identifiers:  []telemetry.DigestRef{{Kind: "device", Digest: dev}},
				Allowed:      true,
				Risk:         telemetry.RiskFeatures{LinkedAccounts: 1},
			},
		})
	}
	for i := range 16 {
		dev := fmt.Sprintf("r-bad-%02d", i)
		stream = append(stream, telemetry.Event{
			ID: "rb-" + dev, Kind: telemetry.KindBan, Time: evalNow.Add(-2 * time.Hour), Owner: "example.com",
			Ban: &telemetry.BanEvent{
				Scope:       "example.com",
				EntityID:    "bent-" + dev,
				Identifiers: []telemetry.DigestRef{{Kind: "device", Digest: dev}},
				Trigger: &telemetry.RiskFeatures{
					ChurnCount:     3,
					CanvasNoise:    true,
					ProtoTamper:    true,
					HeaderMismatch: true,
				},
			},
		})
	}
	for i := range 24 {
		dev := fmt.Sprintf("m-clean-%02d", i)
		tok := fmt.Sprintf("mtok-%02d", i)
		f1 := makeScopedFP(dev, map[string]string{"sc": "s1"})
		f2 := makeScopedFP(dev, map[string]string{"sc": "s2"})
		stream = append(stream,
			telemetry.Event{ID: "mf1-" + dev, Kind: telemetry.KindFinger, Time: evalNow.Add(-3 * time.Hour), Owner: "example.com", Finger: &telemetry.FingerEvent{
				DeviceDigest: dev, TokenDigest: tok, Source: "cookie", FirstSeen: t0.Add(-time.Hour), Features: f1,
			}},
			telemetry.Event{ID: "mf2-" + dev, Kind: telemetry.KindFinger, Time: evalNow.Add(-2 * time.Hour), Owner: "example.com", Finger: &telemetry.FingerEvent{
				DeviceDigest: dev, TokenDigest: tok, Source: "cookie", FirstSeen: t0.Add(-time.Hour), Features: f2,
			}},
		)
	}
	// Hyper-active single flooding device submitting 200 reports cannot poison fleet entropy or online weights.
	floodFP := makeScopedFP("flood-bot", nil)
	for i := range 200 {
		stream = append(stream, telemetry.Event{
			ID: fmt.Sprintf("mflood-%03d", i), Kind: telemetry.KindFinger,
			Time: evalNow.Add(-90*time.Minute + time.Duration(i)*time.Second), Owner: "example.com",
			Finger: &telemetry.FingerEvent{
				DeviceDigest: "m-flood-bot", TokenDigest: "mtok-flood", Source: "cookie", FirstSeen: t0.Add(-time.Hour), Features: floodFP,
			},
		})
	}
	for i := range 16 {
		dev := fmt.Sprintf("m-vic-%02d", i)
		rtok := fmt.Sprintf("mrtok-%02d", i)
		cand := makeScopedFP(dev, nil)
		curr := makeScopedFP(dev, map[string]string{
			"pf": fmt.Sprintf("wpf-%02d", i),
			"tz": fmt.Sprintf("wtz-%02d", i),
			"vo": fmt.Sprintf("wvo-%02d", i),
		})
		recEv := telemetry.Event{
			ID: "mrec-" + dev, Kind: telemetry.KindRecover, Time: evalNow.Add(-90 * time.Minute), Owner: "example.com",
			Recover: &telemetry.RecoverEvent{DeviceDigest: dev, TokenDigest: rtok, Candidate: cand, Current: curr, Account: true},
		}
		splitEv := telemetry.Event{
			ID: "mspl-" + dev, Kind: telemetry.KindTwinSplit, Time: evalNow.Add(-80 * time.Minute), Owner: "example.com",
			TwinSplit: &telemetry.TwinSplitEvent{OldDeviceDigest: dev, OldTokenDigest: rtok, NewDeviceDigest: "new-" + dev, NewTokenDigest: "ntok-" + dev},
		}
		stream = append(stream, splitEv, recEv, recEv)
	}

	// Path A: Online continuous learner.
	learner, err := adaptive.New(cfg)
	if err != nil {
		t.Fatalf("adaptive.New: %v", err)
	}
	defer learner.Close()
	for _, ev := range stream {
		learner.Emit(context.Background(), ev)
	}
	stepRep := learner.Step(evalNow)
	if !stepRep.Matcher.Published || !stepRep.Risk.Published {
		t.Fatalf("expected both Matcher and Risk to publish in online step, got matcher=%+v risk=%+v",
			stepRep.Matcher, stepRep.Risk)
	}

	t.Run("attached callback veto and convergence", func(t *testing.T) {
		eng, err := opentivec.NewEngine(opentivec.Config{Secret: "test", Store: memory.New()})
		if err != nil {
			t.Fatal(err)
		}
		veto := errors.New("publish failed")
		var calls int
		attached := cfg
		attached.OnPublishMatcher = func(*infer.Matcher) error { calls++; return veto }
		attached.OnPublishRisk = func(*infer.RiskScorer) error { calls++; return veto }
		l, err := adaptive.Attach(eng, attached)
		if err != nil {
			t.Fatal(err)
		}
		defer l.Close()
		for _, ev := range stream {
			l.Ingest(ev, "")
		}
		before := eng.Models()
		failed := l.Step(evalNow)
		if failed.Matcher.Error == "" || failed.Risk.Error == "" || failed.Matcher.Published || failed.Risk.Published ||
			eng.Models().Generation != before.Generation || l.Matcher().Learned() || l.RiskScorer().Learned() {
			t.Fatalf("callback failure changed serving models: %+v", failed)
		}
		veto = nil
		if retry := l.Step(evalNow); !retry.Matcher.Published || !retry.Risk.Published {
			t.Fatalf("retry failed: %+v", retry)
		}
		stats := l.Stats()
		repeat := l.Step(evalNow)
		after := l.Stats()
		if calls != 4 || repeat.Matcher.Published || repeat.Risk.Published ||
			!repeat.Matcher.Gate.Admitted || !repeat.Risk.Gate.Admitted ||
			after.MatcherRejected != stats.MatcherRejected || after.RiskRejected != stats.RiskRejected ||
			after.MatcherPublished != 1 || after.RiskPublished != 1 || after.PublishErrors != 1 {
			t.Fatalf("converged step changed publication counts: %+v, %+v", repeat, after)
		}
	})

	// Path B: Offline train pipeline over the identical window-scoped event slice.
	fullMDS := train.BuildDataset(stream, adaptive.DatasetOptionsForConfig(baseProfile, cfg))
	offMTrain, offMVal := train.SplitDatasetByEntity(fullMDS, cfg.ValidationRatio, cfg.SplitSeed)
	if offMTrain.WeakPositives != stepRep.Matcher.TrainPositives ||
		offMTrain.HardNegatives != stepRep.Matcher.TrainHardNegatives ||
		offMVal.WeakPositives != stepRep.Matcher.ValPositives ||
		offMVal.HardNegatives != stepRep.Matcher.ValHardNegatives {
		t.Fatalf("Matcher sample split mismatch: online=%+v vs offline train=(%d,%d) val=(%d,%d)",
			stepRep.Matcher, offMTrain.WeakPositives, offMTrain.HardNegatives, offMVal.WeakPositives, offMVal.HardNegatives)
	}

	anchorM := infer.MatcherModel{Profile: *baseProfile, Learned: false}
	offMRep, err := train.TrainMatcher(offMTrain, train.MatcherTrainConfig{
		Profile:          baseProfile,
		Anchor:           &anchorM,
		MinPositives:     cfg.MinTrainPositives,
		MinHardNegatives: cfg.MinTrainHardNegatives,
	})
	if err != nil {
		t.Fatalf("offline TrainMatcher: %v", err)
	}
	offMatcher, err := infer.NewMatcher(offMRep.Model)
	if err != nil {
		t.Fatalf("offline NewMatcher: %v", err)
	}
	if learner.Matcher().Digest() != offMatcher.Digest() {
		t.Fatalf("Matcher model digest mismatch between online (%s) and offline replay (%s)",
			learner.Matcher().Digest(), offMatcher.Digest())
	}

	fullRDS := train.BuildRiskDataset(stream, adaptive.RiskDatasetOptionsForConfig(evalNow, cfg, nil))
	offRTrain, offRVal := train.SplitRiskDatasetByEntity(fullRDS, cfg.ValidationRatio, cfg.SplitSeed)
	if offRTrain.Positives != stepRep.Risk.TrainPositives ||
		offRTrain.Negatives != stepRep.Risk.TrainNegatives ||
		offRVal.Positives != stepRep.Risk.ValPositives ||
		offRVal.Negatives != stepRep.Risk.ValNegatives {
		t.Fatalf("Risk sample split mismatch: online=%+v vs offline train=(%d,%d) val=(%d,%d)",
			stepRep.Risk, offRTrain.Positives, offRTrain.Negatives, offRVal.Positives, offRVal.Negatives)
	}

	anchorR := infer.NewDefaultRiskScorer().Model()
	offRRep, err := train.TrainRisk(offRTrain, train.RiskTrainConfig{
		Anchor:       &anchorR,
		MinPositives: cfg.MinTrainRiskPositives,
		MinNegatives: cfg.MinTrainRiskNegatives,
	})
	if err != nil {
		t.Fatalf("offline TrainRisk: %v", err)
	}
	offRisk, err := infer.NewRiskScorer(offRRep.Model)
	if err != nil {
		t.Fatalf("offline NewRiskScorer: %v", err)
	}
	if learner.RiskScorer().Digest() != offRisk.Digest() {
		t.Fatalf("RiskScorer model digest mismatch between online (%s) and offline replay (%s)",
			learner.RiskScorer().Digest(), offRisk.Digest())
	}

	// Bit-exact prediction parity on unseen test inputs.
	probeA := makeScopedFP("probe-dev", map[string]string{"sc": "1"})
	probeB := makeScopedFP("probe-dev", map[string]string{"pf": "other", "tz": "other", "vo": "other"})
	pOn, _ := learner.Matcher().Probability(probeA, probeB)
	pOff, _ := offMatcher.Probability(probeA, probeB)
	if pOn != pOff {
		t.Fatalf("Matcher probability mismatch: online=%v offline=%v", pOn, pOff)
	}
	rOn, _ := learner.RiskScorer().Score(infer.RiskInput{CanvasNoise: true, ProtoTamper: true})
	rOff, _ := offRisk.Score(infer.RiskInput{CanvasNoise: true, ProtoTamper: true})
	if rOn != rOff {
		t.Fatalf("RiskScorer score mismatch: online=%v offline=%v", rOn, rOff)
	}
}

func TestReviewRegression1_OutOfOrderBanTriggerParityAndNoDataRace(t *testing.T) {
	t0 := time.Date(2026, 12, 14, 14, 0, 0, 0, time.UTC)
	cfg := adaptive.Config{
		TrainWindow:        24 * time.Hour,
		QuarantineWindow:   24 * time.Hour,
		RiskMaturity:       24 * time.Hour,
		RiskFeedbackWindow: 72 * time.Hour,
		TriggerWindow:      5 * time.Minute,
	}
	l, err := adaptive.New(cfg)
	if err != nil {
		t.Fatalf("adaptive.New: %v", err)
	}
	defer l.Close()

	ids := []telemetry.DigestRef{{Kind: "device", Digest: "dev-ooo"}}
	// Arrival 1: Decision A at 00:00 (low-signal feature: EnvMismatch)
	decA := telemetry.Event{
		ID: "dec-a", Kind: telemetry.KindDecision, Time: t0, Owner: "site.com",
		Decision: &telemetry.DecisionEvent{
			DeviceDigest: "dev-ooo", Identifiers: ids, Allowed: true,
			Risk: telemetry.RiskFeatures{EnvMismatch: true},
		},
	}
	// Arrival 2: Ban at 00:03 without inline Trigger
	banEv := telemetry.Event{
		ID: "ban-1", Kind: telemetry.KindBan, Time: t0.Add(3 * time.Minute), Owner: "site.com",
		Ban: &telemetry.BanEvent{Scope: "site.com", EntityID: "ent-ooo", Identifiers: ids},
	}
	// Arrival 3 (out-of-order late arrival!): Decision B at 00:02 (true trigger: ProtoTamper + CanvasNoise)
	decB := telemetry.Event{
		ID: "dec-b", Kind: telemetry.KindDecision, Time: t0.Add(2 * time.Minute), Owner: "site.com",
		Decision: &telemetry.DecisionEvent{
			DeviceDigest: "dev-ooo", Identifiers: ids, Allowed: true,
			Risk: telemetry.RiskFeatures{ProtoTamper: true, CanvasNoise: true},
		},
	}

	l.Ingest(decA, "1")
	l.Ingest(banEv, "2")
	// Run Step before decB arrives, then ingest decB + 5000 unrelated decisions to wrap trigger ring!
	_ = l.Step(t0.Add(4 * time.Minute))
	l.Ingest(decB, "3")
	for i := range 5000 {
		d := fmt.Sprintf("filler-%04d", i)
		l.Ingest(telemetry.Event{
			ID: "fil-" + d, Kind: telemetry.KindDecision,
			Time: t0.Add(10*time.Minute + time.Duration(i)*time.Millisecond), Owner: "site.com",
			Decision: &telemetry.DecisionEvent{
				DeviceDigest: d, Identifiers: []telemetry.DigestRef{{Kind: "device", Digest: d}}, Allowed: true,
			},
		}, "")
	}

	evalAt := t0.Add(20 * time.Hour)
	_, rEvents := l.ExportWindowEvents(evalAt)
	onDS := train.BuildRiskDataset(rEvents, adaptive.RiskDatasetOptionsForConfig(evalAt, cfg, nil))
	offDS := train.BuildRiskDataset([]telemetry.Event{decA, banEv, decB}, adaptive.RiskDatasetOptionsForConfig(evalAt, cfg, nil))
	if onDS.Positives != 1 || offDS.Positives != 1 {
		t.Fatalf("expected 1 positive in both online (%d) and offline (%d)", onDS.Positives, offDS.Positives)
	}
	if onDS.Samples[0].Input != offDS.Samples[0].Input || !onDS.Samples[0].Input.ProtoTamper || onDS.Samples[0].Input.EnvMismatch {
		t.Fatalf("online picked wrong trigger features: online=%+v offline=%+v", onDS.Samples[0].Input, offDS.Samples[0].Input)
	}

	// Concurrent Step() + late Ingest() race detector stress test.
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for i := range 60 {
			id := []telemetry.DigestRef{{Kind: "device", Digest: fmt.Sprintf("race-dev-%02d", i%12)}}
			ts := t0.Add(time.Duration(i) * time.Second)
			l.Ingest(telemetry.Event{
				ID: fmt.Sprintf("race-d1-%d", i), Kind: telemetry.KindDecision, Time: ts, Owner: "site.com",
				Decision: &telemetry.DecisionEvent{DeviceDigest: id[0].Digest, Identifiers: id, Allowed: true},
			}, "")
			l.Ingest(telemetry.Event{
				ID: fmt.Sprintf("race-ban-%d", i), Kind: telemetry.KindBan, Time: ts.Add(30 * time.Second), Owner: "site.com",
				Ban: &telemetry.BanEvent{Scope: "site.com", EntityID: fmt.Sprintf("re-%d", i), Identifiers: id},
			}, "")
			l.Ingest(telemetry.Event{
				ID: fmt.Sprintf("race-d2-%d", i), Kind: telemetry.KindDecision, Time: ts.Add(20 * time.Second), Owner: "site.com",
				Decision: &telemetry.DecisionEvent{
					DeviceDigest: id[0].Digest, Identifiers: id, Allowed: true,
					Risk: telemetry.RiskFeatures{BotCadence: true},
				},
			}, "")
		}
	}()
	go func() {
		defer wg.Done()
		for i := range 15 {
			_ = l.Step(t0.Add(time.Hour + time.Duration(i)*time.Minute))
		}
	}()
	wg.Wait()
}

func TestReviewRegression2_RolledBackModelNeverResurrectsAcrossCheckpointRestart(t *testing.T) {
	t0 := time.Date(2026, 12, 14, 15, 0, 0, 0, time.UTC)
	eng1, err := opentivec.NewEngine(opentivec.Config{
		Secret: "rollback-restart-secret",
		Store:  memory.New(),
		Now:    func() time.Time { return t0 },
	})
	if err != nil {
		t.Fatalf("NewEngine 1: %v", err)
	}
	cfg := adaptive.Config{
		ValidationRatio:       0.25,
		SplitSeed:             20261214,
		MinTrainPositives:     6,
		MinTrainHardNegatives: 3,
		MinValPositives:       2,
		MinValHardNegatives:   2,
		Now:                   func() time.Time { return t0 },
	}
	l1, err := adaptive.Attach(eng1, cfg)
	if err != nil {
		t.Fatalf("Attach 1: %v", err)
	}

	ctx := context.Background()
	for i := range 24 {
		dev := fmt.Sprintf("rb-clean-%02d", i)
		tok := fmt.Sprintf("rb-ctok-%02d", i)
		l1.Emit(ctx, telemetry.Event{ID: "c1-" + dev, Kind: telemetry.KindFinger, Time: t0, Owner: "a.com", Finger: &telemetry.FingerEvent{
			DeviceDigest: dev, TokenDigest: tok, Source: "fresh", Features: makeScopedFP(dev, map[string]string{"sc": "1"}),
		}})
		l1.Emit(ctx, telemetry.Event{ID: "c2-" + dev, Kind: telemetry.KindFinger, Time: t0.Add(time.Minute), Owner: "a.com", Finger: &telemetry.FingerEvent{
			DeviceDigest: dev, TokenDigest: tok, Source: "cookie", Features: makeScopedFP(dev, map[string]string{"sc": "2"}),
		}})
	}
	for i := range 16 {
		dev := fmt.Sprintf("rb-vic-%02d", i)
		tok := fmt.Sprintf("rb-vtok-%02d", i)
		l1.Emit(ctx, telemetry.Event{ID: "rec-" + dev, Kind: telemetry.KindRecover, Time: t0.Add(2 * time.Minute), Owner: "a.com", Recover: &telemetry.RecoverEvent{
			DeviceDigest: dev, TokenDigest: tok,
			Candidate: makeScopedFP(dev, nil),
			Current:   makeScopedFP(dev, map[string]string{"pf": "x", "tz": "y", "vo": "z"}),
		}})
		l1.Emit(ctx, telemetry.Event{ID: "spl-" + dev, Kind: telemetry.KindTwinSplit, Time: t0.Add(3 * time.Minute), Owner: "a.com", TwinSplit: &telemetry.TwinSplitEvent{
			OldDeviceDigest: dev, OldTokenDigest: tok, NewDeviceDigest: "n-" + dev, NewTokenDigest: "nt-" + dev,
		}})
	}

	rep := l1.Step(t0.Add(5 * time.Minute))
	if !rep.Matcher.Published || eng1.Models().Matcher == nil {
		t.Fatalf("expected Matcher A to publish, got %+v", rep.Matcher)
	}
	digestA := eng1.Models().MatcherDigest

	// Cold-start -> Matcher A -> RollbackModels() back to nil Matcher!
	snapAfterRB, err := eng1.RollbackModels()
	if err != nil || snapAfterRB.Matcher != nil {
		t.Fatalf("expected rollback to nil Matcher, got snap=%+v err=%v", snapAfterRB, err)
	}
	if l1.Matcher().Learned() {
		t.Fatal("expected attached Learner.Matcher() to immediately reflect Engine cold-start rollback")
	}

	// SaveCheckpoint (both right after RollbackModels and after Step) must NOT resurrect Matcher A on restart.
	_ = l1.Step(t0.Add(6 * time.Minute))
	ckptPath := filepath.Join(t.TempDir(), "after-rollback.json")
	if err := l1.SaveCheckpoint(ckptPath); err != nil {
		t.Fatalf("SaveCheckpoint: %v", err)
	}
	_ = l1.Close()

	// Simulated process restart: fresh Engine + LoadCheckpoint + AttachEngine.
	eng2, err := opentivec.NewEngine(opentivec.Config{
		Secret: "rollback-restart-secret",
		Store:  memory.New(),
		Now:    func() time.Time { return t0.Add(10 * time.Minute) },
	})
	if err != nil {
		t.Fatalf("NewEngine 2: %v", err)
	}
	l2, err := adaptive.LoadCheckpoint(ckptPath, cfg)
	if err != nil {
		t.Fatalf("LoadCheckpoint: %v", err)
	}
	defer l2.Close()
	if err := l2.AttachEngine(eng2); err != nil {
		t.Fatalf("AttachEngine 2: %v", err)
	}
	if eng2.Models().Matcher != nil {
		t.Fatalf("rolled-back Matcher A resurrected after restart: %+v", eng2.Models())
	}
	if !eng2.IsModelBlocked(digestA) {
		t.Fatalf("expected Engine 2 to inherit persisted rollback blocklist for %s", digestA)
	}
	repAfterRestart := l2.Step(t0.Add(10 * time.Minute))
	if repAfterRestart.Matcher.Published || eng2.Models().Matcher != nil {
		t.Fatalf("expected Matcher A to remain blocked after restart Step, got %+v", repAfterRestart.Matcher)
	}
}

func TestReviewRegression3_StaleTrainingStepRejectedWhenBetterModelPublishedConcurrently(t *testing.T) {
	base := fingerprint.DefaultBrowserProfile()
	mBetter, err := infer.NewMatcher(infer.MatcherModel{
		Profile:        *base,
		FeatureWeights: map[string]float64{"pf": 3.0},
		Weights:        [infer.MatcherDim]float64{6.0, 3.0, 1.0, 0.5, -5.0, 0.5},
		Bias:           -3.1,
		Learned:        true,
	})
	if err != nil {
		t.Fatalf("NewMatcher mBetter: %v", err)
	}
	mStale, err := infer.NewMatcher(infer.MatcherModel{
		Profile: *base,
		Weights: [infer.MatcherDim]float64{2.0, 1.0, 0.2, 0.1, -1.5, 0.1},
		Bias:    -1.2,
		Learned: true,
	})
	if err != nil {
		t.Fatalf("NewMatcher mStale: %v", err)
	}

	eng, err := opentivec.NewEngine(opentivec.Config{
		Secret: "cas-precondition-secret",
		Store:  memory.New(),
	})
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}

	// 1. Direct CAS precondition verification.
	if _, err := eng.UpdateMatcher(mBetter); err != nil {
		t.Fatalf("UpdateMatcher mBetter: %v", err)
	}
	if _, err := eng.CompareAndSwapMatcher("", mStale); !errors.Is(err, opentivec.ErrModelPrecondition) {
		t.Fatalf("expected ErrModelPrecondition on stale expectedDigest, got %v", err)
	}
	if eng.Models().MatcherDigest != mBetter.Digest() {
		t.Fatal("expected mBetter to remain active on Engine after stale CAS rejection")
	}

	// 2. End-to-end Learner.Step() mid-step concurrent upgrade protection:
	// While Step() finishes training both Matcher and Risk against cold-start Risk (expectedDigest == ""),
	// an operator hot-swaps a superior RiskScorer onto Engine before publishRisk executes.
	t0 := time.Date(2026, 12, 14, 17, 0, 0, 0, time.UTC)
	engLive, err := opentivec.NewEngine(opentivec.Config{
		Secret: "cas-live-step-secret",
		Store:  memory.New(),
		Now:    func() time.Time { return t0 },
	})
	if err != nil {
		t.Fatalf("NewEngine live: %v", err)
	}
	superiorRisk, err := infer.NewRiskScorer(infer.RiskModel{
		Weights: [infer.RiskDim]float64{4.0, 5.0, 3.0, 1.0, 0.5, 0.5, 2.0, 5.0, 3.0, 5.0, 4.0, 4.0, 3.0},
		Bias:    -4.5,
		Learned: true,
	})
	if err != nil {
		t.Fatalf("NewRiskScorer superiorRisk: %v", err)
	}
	learner, err := adaptive.Attach(engLive, adaptive.Config{
		ValidationRatio:       0.25,
		SplitSeed:             20261214,
		MinTrainPositives:     6,
		MinTrainHardNegatives: 3,
		MinValPositives:       2,
		MinValHardNegatives:   2,
		MinTrainRiskPositives: 6,
		MinTrainRiskNegatives: 6,
		MinValRiskPositives:   2,
		MinValRiskNegatives:   2,
		OnPublishMatcher: func(_ *infer.Matcher) error {
			_, uerr := engLive.UpdateRiskScorer(superiorRisk)
			return uerr
		},
	})
	if err != nil {
		t.Fatalf("Attach live: %v", err)
	}
	defer learner.Close()

	ctx := context.Background()
	evalNow := t0.Add(26 * time.Hour)
	for i := range 24 {
		dev := fmt.Sprintf("cas-m-%02d", i)
		tok := fmt.Sprintf("cas-t-%02d", i)
		learner.Emit(ctx, telemetry.Event{ID: "cf1-" + dev, Kind: telemetry.KindFinger, Time: evalNow.Add(-2 * time.Hour), Owner: "a.com", Finger: &telemetry.FingerEvent{
			DeviceDigest: dev, TokenDigest: tok, Source: "fresh", Features: makeScopedFP(dev, map[string]string{"sc": "1"}),
		}})
		learner.Emit(ctx, telemetry.Event{ID: "cf2-" + dev, Kind: telemetry.KindFinger, Time: evalNow.Add(-time.Hour), Owner: "a.com", Finger: &telemetry.FingerEvent{
			DeviceDigest: dev, TokenDigest: tok, Source: "cookie", Features: makeScopedFP(dev, map[string]string{"sc": "2"}),
		}})
	}
	for i := range 16 {
		dev := fmt.Sprintf("cas-v-%02d", i)
		tok := fmt.Sprintf("cas-vt-%02d", i)
		learner.Emit(ctx, telemetry.Event{ID: "cr-" + dev, Kind: telemetry.KindRecover, Time: evalNow.Add(-50 * time.Minute), Owner: "a.com", Recover: &telemetry.RecoverEvent{
			DeviceDigest: dev, TokenDigest: tok, Candidate: makeScopedFP(dev, nil), Current: makeScopedFP(dev, map[string]string{"pf": "x", "tz": "y", "vo": "z"}),
		}})
		learner.Emit(ctx, telemetry.Event{ID: "cs-" + dev, Kind: telemetry.KindTwinSplit, Time: evalNow.Add(-40 * time.Minute), Owner: "a.com", TwinSplit: &telemetry.TwinSplitEvent{
			OldDeviceDigest: dev, OldTokenDigest: tok, NewDeviceDigest: "n-" + dev, NewTokenDigest: "nt-" + dev,
		}})
	}
	for i := range 20 {
		dev := fmt.Sprintf("cas-rc-%02d", i)
		learner.Emit(ctx, telemetry.Event{ID: "crd-" + dev, Kind: telemetry.KindDecision, Time: t0.Add(time.Hour), Owner: "a.com", Decision: &telemetry.DecisionEvent{
			DeviceDigest: dev, Identifiers: []telemetry.DigestRef{{Kind: "device", Digest: dev}}, Allowed: true,
		}})
	}
	for i := range 16 {
		dev := fmt.Sprintf("cas-rb-%02d", i)
		learner.Emit(ctx, telemetry.Event{ID: "crb-" + dev, Kind: telemetry.KindBan, Time: evalNow.Add(-time.Hour), Owner: "a.com", Ban: &telemetry.BanEvent{
			Scope: "a.com", EntityID: "ce-" + dev, Identifiers: []telemetry.DigestRef{{Kind: "device", Digest: dev}},
			Trigger: &telemetry.RiskFeatures{CanvasNoise: true, ProtoTamper: true},
		}})
	}

	rep := learner.Step(evalNow)
	if rep.Risk.Published || rep.Risk.Gate.Reason != "stale_incumbent" {
		t.Fatalf("expected stale Risk candidate to abort with stale_incumbent, got %+v", rep.Risk)
	}
	if engLive.Models().RiskDigest != superiorRisk.Digest() || learner.RiskScorer().Digest() != superiorRisk.Digest() {
		t.Fatalf("expected superiorRisk to remain serving on Engine and synced to Learner")
	}
}

func TestReviewRegression4_NoTrainValEntityLeakageAcrossSubjectAndDeviceSamples(t *testing.T) {
	t0 := time.Date(2026, 12, 14, 16, 0, 0, 0, time.UTC)
	var events []telemetry.Event
	for i := range 60 {
		subj := fmt.Sprintf("subj-%03d", i)
		dev := fmt.Sprintf("dev-%03d", i)
		// Pre-login decision with only DeviceDigest.
		events = append(events, telemetry.Event{
			ID: fmt.Sprintf("pre-%d", i), Kind: telemetry.KindDecision, Time: t0, Owner: "site.com",
			Decision: &telemetry.DecisionEvent{
				DeviceDigest: dev,
				Identifiers:  []telemetry.DigestRef{{Kind: "device", Digest: dev}},
				Allowed:      true,
			},
		})
		// Logged-in decision with both DeviceDigest and subject+device Identifiers.
		events = append(events, telemetry.Event{
			ID: fmt.Sprintf("login-%d", i), Kind: telemetry.KindDecision, Time: t0.Add(time.Minute), Owner: "site.com",
			Decision: &telemetry.DecisionEvent{
				DeviceDigest: dev,
				Identifiers: []telemetry.DigestRef{
					{Kind: "subject", Digest: subj},
					{Kind: "device", Digest: dev},
				},
				Allowed: true,
			},
		})
		// Later (30h later, outside 24h quarantine of t0!) a Ban on the same subject+device.
		events = append(events, telemetry.Event{
			ID: fmt.Sprintf("ban-%d", i), Kind: telemetry.KindBan, Time: t0.Add(30 * time.Hour), Owner: "site.com",
			Ban: &telemetry.BanEvent{
				Scope:    "site.com",
				EntityID: fmt.Sprintf("bent-%d", i),
				Identifiers: []telemetry.DigestRef{
					{Kind: "subject", Digest: subj},
					{Kind: "device", Digest: dev},
				},
				Trigger: &telemetry.RiskFeatures{ProtoTamper: true, CanvasNoise: true},
			},
		})
	}

	ds := train.BuildRiskDataset(events, train.RiskDatasetOptions{
		QuarantineWindow: 24 * time.Hour,
	})
	trainDS, valDS := train.SplitRiskDatasetByEntity(ds, 0.25, 20261214)
	if trainDS.Positives == 0 || valDS.Positives == 0 {
		t.Fatalf("expected non-empty train/val splits, got train=%d val=%d", trainDS.Positives, valDS.Positives)
	}
	trainEntities := make(map[string]bool)
	for _, s := range trainDS.Samples {
		trainEntities[s.EntityKey] = true
	}
	for _, s := range valDS.Samples {
		if trainEntities[s.EntityKey] {
			t.Fatalf("entity %q leaked across train and validation splits!", s.EntityKey)
		}
	}
	// Also verify per-index subject/device pair never produced two distinct EntityKeys.
	seenKeys := make(map[string]bool)
	for _, s := range ds.Samples {
		seenKeys[s.EntityKey] = true
	}
	if len(seenKeys) != 60 {
		t.Fatalf("expected exactly 60 unified entity keys across 180 samples, got %d", len(seenKeys))
	}
}

func TestReviewRegression5_ContinuousTrafficPreservesMatureNegativesAnd49hQuarantine(t *testing.T) {
	t0 := time.Date(2026, 12, 14, 0, 0, 0, 0, time.UTC)
	// 5A: Small bounded MaxDecisionEvents (256) subjected to 10,000 continuous requests across 48h
	// (including a noisy single-entity flood): mature [24h..48h] clean negatives MUST survive!
	l, err := adaptive.New(adaptive.Config{
		TrainWindow:        24 * time.Hour,
		QuarantineWindow:   24 * time.Hour,
		RiskMaturity:       24 * time.Hour,
		RiskFeedbackWindow: 48 * time.Hour,
		MaxDecisionEvents:  256,
	})
	if err != nil {
		t.Fatalf("adaptive.New: %v", err)
	}
	defer l.Close()

	// 5B setup: Ban at T=0h on entity "quar-dev", and allowed Decision on "quar-dev" at T=+2h.
	quarID := []telemetry.DigestRef{{Kind: "device", Digest: "quar-dev"}}
	l.Ingest(telemetry.Event{
		ID: "q-ban", Kind: telemetry.KindBan, Time: t0, Owner: "a.com",
		Ban: &telemetry.BanEvent{
			Scope: "a.com", EntityID: "q-ent", Identifiers: quarID,
			Trigger: &telemetry.RiskFeatures{ProtoTamper: true},
		},
	}, "")
	l.Ingest(telemetry.Event{
		ID: "q-dec", Kind: telemetry.KindDecision, Time: t0.Add(2 * time.Hour), Owner: "a.com",
		Decision: &telemetry.DecisionEvent{DeviceDigest: "quar-dev", Identifiers: quarID, Allowed: true},
	}, "")

	// Verify 5B at hour 47 AND hour 49 before flooding: q-dec MUST remain quarantined at hour 49!
	rep47 := l.Step(t0.Add(47 * time.Hour))
	if rep47.Risk.QuarantinedDecisions != 1 || rep47.Risk.TrainNegatives+rep47.Risk.ValNegatives != 0 {
		t.Fatalf("at 47h expected q-dec quarantined with 0 negatives, got %+v", rep47.Risk)
	}
	rep49 := l.Step(t0.Add(49 * time.Hour))
	if rep49.Risk.QuarantinedDecisions != 1 || rep49.Risk.TrainNegatives+rep47.Risk.ValNegatives != 0 {
		t.Fatalf("at 49h expected q-dec STILL quarantined (0 negatives, 0 expired ban positives), got %+v", rep49.Risk)
	}
	if rep49.Risk.TrainPositives+rep49.Risk.ValPositives != 0 {
		t.Fatalf("at 49h expected 49h-old ban past 48h RiskFeedbackWindow not to emit positive, got %+v", rep49.Risk)
	}

	// Now stream 10,000 continuous allowed decisions across [50h .. 98h] (>> 256 MaxDecisionEvents!),
	// plus noisy poller traffic in the final immature hours.
	base50 := t0.Add(50 * time.Hour)
	stepDur := (48 * time.Hour) / 10000
	for i := range 10000 {
		ts := base50.Add(time.Duration(i) * stepDur)
		dev := fmt.Sprintf("user-%04d", i%400)
		if i%2 == 0 {
			dev = "noisy-poller-bot"
		}
		l.Ingest(telemetry.Event{
			ID: fmt.Sprintf("cont-%05d", i), Kind: telemetry.KindDecision, Time: ts, Owner: "a.com",
			Decision: &telemetry.DecisionEvent{
				DeviceDigest: dev,
				Identifiers:  []telemetry.DigestRef{{Kind: "device", Digest: dev}},
				Allowed:      true,
			},
		}, "")
	}
	rep98 := l.Step(base50.Add(48 * time.Hour))
	matureNegs := rep98.Risk.TrainNegatives + rep98.Risk.ValNegatives
	if matureNegs < 64 {
		t.Fatalf("expected time-stratified reservoir to preserve >= 64 mature negatives under continuous flood, got %d (%+v)",
			matureNegs, rep98.Risk)
	}
}

func TestReviewRegression6_FullWindowIngestConstantMemoryAndLatency(t *testing.T) {
	l, err := adaptive.New(adaptive.Config{
		MaxFingerEvents:   4096,
		MaxDecisionEvents: 4096,
		MaxFeedbackEvents: 2048,
	})
	if err != nil {
		t.Fatalf("adaptive.New: %v", err)
	}
	defer l.Close()

	t0 := time.Date(2026, 12, 14, 0, 0, 0, 0, time.UTC)
	fp := makeScopedFP("perf-dev", nil)
	// Pre-fill past seenSet (65,536) and all window capacities.
	for i := range 70000 {
		l.Ingest(telemetry.Event{
			ID: fmt.Sprintf("fill-%d", i), Kind: telemetry.KindFinger,
			Time: t0.Add(time.Duration(i) * time.Millisecond), Owner: "a.com",
			Finger: &telemetry.FingerEvent{DeviceDigest: "d", TokenDigest: "t", Source: "cookie", Features: fp},
		}, "")
	}

	var mBefore, mAfter runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&mBefore)
	const probes = 1000
	for i := range probes {
		l.Ingest(telemetry.Event{
			ID: fmt.Sprintf("probe-%d", i), Kind: telemetry.KindFinger,
			Time: t0.Add(2*time.Hour + time.Duration(i)*time.Millisecond), Owner: "a.com",
			Finger: &telemetry.FingerEvent{DeviceDigest: "d", TokenDigest: "t", Source: "cookie", Features: fp},
		}, "")
	}
	runtime.ReadMemStats(&mAfter)
	bytesPerIngest := (mAfter.TotalAlloc - mBefore.TotalAlloc) / probes
	// Must stay tiny (< 8 KiB/event for cloning 24-key feature map), nowhere near the old 12.29 MiB/event!
	if bytesPerIngest > 8192 {
		t.Fatalf("expected full-window Ingest allocation <= 8 KiB/event, got %d B/event", bytesPerIngest)
	}
}

func TestReviewRegression7_FrozenFingerprintProfileCannotBeMutatedExternally(t *testing.T) {
	inputProf := fingerprint.DefaultBrowserProfile()
	origStable := inputProf.StableWeight
	origGL := inputProf.Weights["gl"]

	eng, err := opentivec.NewEngine(opentivec.Config{
		Secret:             "frozen-profile-secret",
		Store:              memory.New(),
		FingerprintProfile: inputProf,
	})
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}

	// Attempt external mutation through both original input pointer and FingerprintProfile() getter.
	inputProf.StableWeight = 99
	inputProf.Weights["gl"] = 99
	got1 := eng.FingerprintProfile()
	got1.StableWeight = 77
	got1.Weights["gl"] = 77

	got2 := eng.FingerprintProfile()
	if got2.StableWeight != origStable || got2.Weights["gl"] != origGL {
		t.Fatalf("frozen FingerprintProfile was externally mutated: StableWeight=%d gl=%d", got2.StableWeight, got2.Weights["gl"])
	}

	// Candidate with StableWeight=77 MUST still be rejected by UpdateMatcher.
	badMatcher, err := infer.NewMatcher(infer.MatcherModel{
		Profile: *got1,
		Learned: false,
	})
	if err != nil {
		t.Fatalf("NewMatcher: %v", err)
	}
	if _, err := eng.UpdateMatcher(badMatcher); !errors.Is(err, opentivec.ErrIncompatibleProfile) {
		t.Fatalf("expected ErrIncompatibleProfile after attempted external profile mutation, got %v", err)
	}
}

func TestReviewRegression8_LearnerCloseDetachesTelemetrySinkFromEngine(t *testing.T) {
	now := time.Date(2026, 12, 14, 18, 0, 0, 0, time.UTC)
	var externalCount atomic.Uint64
	eng, err := opentivec.NewEngine(opentivec.Config{
		Secret: "detach-sink-secret",
		Store:  memory.New(),
		Telemetry: telemetry.SinkFunc(func(_ context.Context, _ telemetry.Event) {
			externalCount.Add(1)
		}),
		Now: func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}

	l1, err := adaptive.Attach(eng, adaptive.Config{Now: func() time.Time { return now }})
	if err != nil {
		t.Fatalf("Attach l1: %v", err)
	}
	req1 := httptest.NewRequest(http.MethodGet, "/ping", nil)
	req1.Host = "example.com"
	_, _ = eng.Evaluate(httptest.NewRecorder(), req1)
	_ = l1.Flush(context.Background())
	beforeClose := l1.Stats().IngestedEvents
	if beforeClose == 0 {
		t.Fatal("expected l1 to ingest event before Close")
	}

	if err := l1.Close(); err != nil {
		t.Fatalf("l1.Close: %v", err)
	}

	// Subsequent Engine requests must NOT touch closed l1, while external sink keeps working.
	for i := range 20 {
		now = now.Add(time.Second)
		r := httptest.NewRequest(http.MethodGet, fmt.Sprintf("/ping/%d", i), nil)
		r.Host = "example.com"
		_, _ = eng.Evaluate(httptest.NewRecorder(), r)
	}
	if l1.Stats().IngestedEvents != beforeClose {
		t.Fatalf("expected closed Learner not to receive events after Close: before=%d after=%d",
			beforeClose, l1.Stats().IngestedEvents)
	}
	if externalCount.Load() != 21 {
		t.Fatalf("expected external sink to receive all 21 events, got %d", externalCount.Load())
	}
	standalone, err := adaptive.New(adaptive.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := standalone.Close(); err != nil {
		t.Fatal(err)
	}
	if err := standalone.AttachEngine(eng); err == nil {
		_ = standalone.Close()
		t.Fatal("a closed learner must not create a new telemetry subscription")
	}
}

func BenchmarkLearnerIngestEmptyWindow(b *testing.B) {
	l, err := adaptive.New(adaptive.Config{})
	if err != nil {
		b.Fatal(err)
	}
	defer l.Close()
	t0 := time.Date(2026, 12, 14, 0, 0, 0, 0, time.UTC)
	fp := makeScopedFP("bench", nil)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		l.Ingest(telemetry.Event{
			ID: fmt.Sprintf("e-%d", i), Kind: telemetry.KindFinger,
			Time: t0.Add(time.Duration(i) * time.Millisecond), Owner: "a.com",
			Finger: &telemetry.FingerEvent{DeviceDigest: "d", TokenDigest: "t", Source: "cookie", Features: fp},
		}, "")
	}
}

func TestReReview1_FeedbackRingOverflowNeverTurnsPositiveIntoNegative(t *testing.T) {
	t0 := time.Date(2026, 12, 15, 0, 0, 0, 0, time.UTC)
	l, err := adaptive.New(adaptive.Config{
		TrainWindow:       24 * time.Hour,
		QuarantineWindow:  24 * time.Hour,
		RiskMaturity:      24 * time.Hour,
		MaxFeedbackEvents: 64,
	})
	if err != nil {
		t.Fatalf("adaptive.New: %v", err)
	}
	defer l.Close()

	victimID := []telemetry.DigestRef{{Kind: "device", Digest: "overflow-victim"}}
	// T0: Request A is allowed; T0+1min: A triggers a Ban -> 1 positive!
	l.Ingest(telemetry.Event{
		ID: "ov-dec-a", Kind: telemetry.KindDecision, Time: t0, Owner: "site.com",
		Decision: &telemetry.DecisionEvent{
			DeviceDigest: "overflow-victim", Identifiers: victimID, Allowed: true,
			Risk: telemetry.RiskFeatures{ProtoTamper: true, CanvasNoise: true},
		},
	}, "")
	l.Ingest(telemetry.Event{
		ID: "ov-ban-a", Kind: telemetry.KindBan, Time: t0.Add(time.Minute), Owner: "site.com",
		Ban: &telemetry.BanEvent{Scope: "site.com", EntityID: "ent-a", Identifiers: victimID},
	}, "")

	repEarly := l.Step(t0.Add(2 * time.Minute))
	if repEarly.Risk.TrainPositives+repEarly.Risk.ValPositives != 1 {
		t.Fatalf("expected 1 positive before overflow, got %+v", repEarly.Risk)
	}

	// Overflow riskFeedback ring past capacity (128 > 64) with other bans.
	for i := range 128 {
		other := []telemetry.DigestRef{{Kind: "device", Digest: fmt.Sprintf("other-%03d", i)}}
		l.Ingest(telemetry.Event{
			ID: fmt.Sprintf("ov-other-%d", i), Kind: telemetry.KindBan,
			Time: t0.Add(3*time.Minute + time.Duration(i)*time.Second), Owner: "site.com",
			Ban: &telemetry.BanEvent{
				Scope: "site.com", EntityID: fmt.Sprintf("oe-%d", i), Identifiers: other,
				Trigger: &telemetry.RiskFeatures{BotCadence: true},
			},
		}, "")
	}

	// At T0 + 25h: A is mature, its Ban was evicted by overflow, so A MUST be loss-tainted (0 benign negatives)!
	rep25h := l.Step(t0.Add(25 * time.Hour))
	if rep25h.Risk.TrainNegatives+rep25h.Risk.ValNegatives != 0 || rep25h.Risk.LossTaintedDecisions != 1 {
		t.Fatalf("feedback ring overflow turned malicious trigger A into benign negative! got %+v", rep25h.Risk)
	}
}

func TestReReview2_BlockedBridgeDecisionUnitesStrongEntitiesOnlineMatchingOffline(t *testing.T) {
	t0 := time.Date(2026, 12, 15, 2, 0, 0, 0, time.UTC)
	evalNow := t0.Add(26 * time.Hour)
	var chosenDev, chosenSubj string
	seed := uint64(20261215)
	for i := range 500 {
		d := fmt.Sprintf("bridge-dev-%03d", i)
		s := fmt.Sprintf("bridge-sub-%03d", i)
		dsD := train.BuildRiskDataset([]telemetry.Event{{
			ID: "td", Kind: telemetry.KindDecision, Time: t0, Owner: "site.com",
			Decision: &telemetry.DecisionEvent{DeviceDigest: d, Identifiers: []telemetry.DigestRef{{Kind: "device", Digest: d}}, Allowed: true},
		}}, train.RiskDatasetOptions{})
		_, valD := train.SplitRiskDatasetByEntity(dsD, 0.25, seed)

		dsS := train.BuildRiskDataset([]telemetry.Event{{
			ID: "ts", Kind: telemetry.KindDecision, Time: t0, Owner: "site.com",
			Decision: &telemetry.DecisionEvent{Identifiers: []telemetry.DigestRef{{Kind: "subject", Digest: s}}, Allowed: true},
		}}, train.RiskDatasetOptions{})
		_, valS := train.SplitRiskDatasetByEntity(dsS, 0.25, seed)

		if valD.Negatives != valS.Negatives {
			chosenDev, chosenSubj = d, s
			break
		}
	}
	if chosenDev == "" {
		t.Fatal("failed to construct opposite-bucket (device, subject) test pair")
	}

	evA := telemetry.Event{
		ID: "br-a", Kind: telemetry.KindDecision, Time: t0, Owner: "site.com",
		Decision: &telemetry.DecisionEvent{
			DeviceDigest: chosenDev,
			Identifiers:  []telemetry.DigestRef{{Kind: "device", Digest: chosenDev}},
			Allowed:      true,
		},
	}
	evB := telemetry.Event{
		ID: "br-b", Kind: telemetry.KindDecision, Time: t0.Add(time.Minute), Owner: "site.com",
		Decision: &telemetry.DecisionEvent{
			Identifiers: []telemetry.DigestRef{{Kind: "subject", Digest: chosenSubj}},
			Allowed:     true,
		},
	}
	// C is Allowed=false (denied) and is the ONLY event connecting device:d and subject:s!
	evC := telemetry.Event{
		ID: "br-c", Kind: telemetry.KindDecision, Time: t0.Add(2 * time.Minute), Owner: "site.com",
		Decision: &telemetry.DecisionEvent{
			DeviceDigest: chosenDev,
			Identifiers: []telemetry.DigestRef{
				{Kind: "device", Digest: chosenDev},
				{Kind: "subject", Digest: chosenSubj},
			},
			Allowed: false,
		},
	}

	cfg := adaptive.Config{
		TrainWindow:        24 * time.Hour,
		QuarantineWindow:   24 * time.Hour,
		RiskMaturity:       24 * time.Hour,
		RiskFeedbackWindow: 72 * time.Hour,
		ValidationRatio:    0.25,
		SplitSeed:          seed,
	}
	l, err := adaptive.New(cfg)
	if err != nil {
		t.Fatalf("adaptive.New: %v", err)
	}
	defer l.Close()

	l.Ingest(evA, "")
	l.Ingest(evB, "")
	l.Ingest(evC, "")

	rep := l.Step(evalNow)
	offDS := train.BuildRiskDataset([]telemetry.Event{evA, evB, evC}, adaptive.RiskDatasetOptionsForConfig(evalNow, cfg, nil))
	offTrain, offVal := train.SplitRiskDatasetByEntity(offDS, cfg.ValidationRatio, cfg.SplitSeed)

	if rep.Risk.TrainNegatives != offTrain.Negatives || rep.Risk.ValNegatives != offVal.Negatives {
		t.Fatalf("entity bridge split mismatch: online=(train=%d, val=%d) vs offline=(train=%d, val=%d)",
			rep.Risk.TrainNegatives, rep.Risk.ValNegatives, offTrain.Negatives, offVal.Negatives)
	}
	if rep.Risk.TrainNegatives != 0 && rep.Risk.ValNegatives != 0 {
		t.Fatalf("expected united entity to land strictly on one side, got train=%d val=%d",
			rep.Risk.TrainNegatives, rep.Risk.ValNegatives)
	}
}

func TestReReview3_TriggerCandidateSurvivesUntilBanExpiresAndCheckpointMatchesContinuous(t *testing.T) {
	t0 := time.Date(2026, 12, 15, 4, 0, 0, 0, time.UTC)
	cfg := adaptive.Config{
		TrainWindow:        24 * time.Hour,
		QuarantineWindow:   24 * time.Hour,
		RiskMaturity:       24 * time.Hour,
		RiskFeedbackWindow: 72 * time.Hour,
		TriggerWindow:      5 * time.Minute,
	}
	l, err := adaptive.New(cfg)
	if err != nil {
		t.Fatalf("adaptive.New: %v", err)
	}
	defer l.Close()

	id1 := []telemetry.DigestRef{{Kind: "device", Digest: "trig-life-dev"}}
	// Part A: Decision at T0, Ban at T0+4m. Evaluate at T0 + 72h02m (Ban age = 71h58m <= 72h!).
	l.Ingest(telemetry.Event{
		ID: "tl-dec", Kind: telemetry.KindDecision, Time: t0, Owner: "a.com",
		Decision: &telemetry.DecisionEvent{
			DeviceDigest: "trig-life-dev", Identifiers: id1, Allowed: true,
			Risk: telemetry.RiskFeatures{ProtoTamper: true},
		},
	}, "")
	l.Ingest(telemetry.Event{
		ID: "tl-ban", Kind: telemetry.KindBan, Time: t0.Add(4 * time.Minute), Owner: "a.com",
		Ban: &telemetry.BanEvent{Scope: "a.com", EntityID: "tl-ent", Identifiers: id1},
	}, "")

	rep72h02m := l.Step(t0.Add(72*time.Hour + 2*time.Minute))
	if rep72h02m.Risk.TrainPositives+rep72h02m.Risk.ValPositives != 1 {
		t.Fatalf("expected trigger candidate to survive alongside live Ban at 72h02m (1 positive), got %+v", rep72h02m.Risk)
	}

	// Part B: Late Ban arriving AFTER 1h Step() AND 5,000 subsequent decisions across [1h..5h]
	// completely wrapping the 4,096-slot triggerDecisions ring so decEarly ONLY lives in decisionReservoir!
	// All THREE paths (Offline, Continuous, Checkpoint-Restored) MUST produce 1 positive at Hour 6 AND Hour 49!
	lCont, _ := adaptive.New(cfg)
	defer lCont.Close()
	lCkpt, _ := adaptive.New(cfg)

	id2 := []telemetry.DigestRef{{Kind: "device", Digest: "late-ban-dev"}}
	decEarly := telemetry.Event{
		ID: "lb-dec", Kind: telemetry.KindDecision, Time: t0, Owner: "a.com",
		Decision: &telemetry.DecisionEvent{
			DeviceDigest: "late-ban-dev", Identifiers: id2, Allowed: true,
			Risk: telemetry.RiskFeatures{CanvasNoise: true},
		},
	}
	rawStream := []telemetry.Event{decEarly}
	lCont.Ingest(decEarly, "c1")
	lCkpt.Ingest(decEarly, "c1")

	_ = lCont.Step(t0.Add(time.Hour))
	_ = lCkpt.Step(t0.Add(time.Hour))

	for i := range 5000 {
		fil := telemetry.Event{
			ID: fmt.Sprintf("lb-fil-%d", i), Kind: telemetry.KindDecision,
			Time: t0.Add(time.Hour + time.Duration(i)*2*time.Second), Owner: "a.com",
			Decision: &telemetry.DecisionEvent{
				DeviceDigest: fmt.Sprintf("fil-d-%d", i%200),
				Identifiers:  []telemetry.DigestRef{{Kind: "device", Digest: fmt.Sprintf("fil-d-%d", i%200)}},
				Allowed:      true,
			},
		}
		rawStream = append(rawStream, fil)
		lCont.Ingest(fil, "")
		lCkpt.Ingest(fil, "")
	}

	ckptPath := filepath.Join(t.TempDir(), "late-ban.json")
	if err := lCkpt.SaveCheckpoint(ckptPath); err != nil {
		t.Fatalf("SaveCheckpoint: %v", err)
	}
	_ = lCkpt.Close()
	lRestored, err := adaptive.LoadCheckpoint(ckptPath, cfg)
	if err != nil {
		t.Fatalf("LoadCheckpoint: %v", err)
	}
	defer lRestored.Close()

	lateBan := telemetry.Event{
		ID: "lb-ban", Kind: telemetry.KindBan, Time: t0.Add(3 * time.Minute), Owner: "a.com",
		Ban: &telemetry.BanEvent{Scope: "a.com", EntityID: "lb-ent", Identifiers: id2},
	}
	rawStream = append(rawStream, lateBan)
	lCont.Ingest(lateBan, "c2")
	lRestored.Ingest(lateBan, "c2")

	for _, checkDur := range []time.Duration{5 * time.Hour, 49 * time.Hour} {
		evalAt := t0.Add(checkDur)
		offDS := train.BuildRiskDataset(rawStream, adaptive.RiskDatasetOptionsForConfig(evalAt, cfg, nil))
		repCont := lCont.Step(evalAt)
		repRest := lRestored.Step(evalAt)
		gotCont := repCont.Risk.TrainPositives + repCont.Risk.ValPositives
		gotRest := repRest.Risk.TrainPositives + repRest.Risk.ValPositives
		if offDS.Positives != 1 || gotCont != 1 || gotRest != 1 {
			t.Fatalf("at %v expected 1 positive across offline (%d), continuous (%d), and restored (%d)",
				checkDur, offDS.Positives, gotCont, gotRest)
		}
	}
}

func TestReReview4_StandalonePublishCallbackFailureDoesNotCommitActiveModel(t *testing.T) {
	t0 := time.Date(2026, 12, 15, 6, 0, 0, 0, time.UTC)
	failNext := true
	l, err := adaptive.New(adaptive.Config{
		ValidationRatio:       0.25,
		SplitSeed:             20261214,
		MinTrainPositives:     6,
		MinTrainHardNegatives: 3,
		MinValPositives:       2,
		MinValHardNegatives:   2,
		OnPublishMatcher: func(_ *infer.Matcher) error {
			if failNext {
				return errors.New("remote publish rpc timeout")
			}
			return nil
		},
	})
	if err != nil {
		t.Fatalf("adaptive.New: %v", err)
	}
	defer l.Close()

	ctx := context.Background()
	for i := range 24 {
		dev := fmt.Sprintf("sp-c-%02d", i)
		tok := fmt.Sprintf("sp-ct-%02d", i)
		l.Emit(ctx, telemetry.Event{ID: "1-" + dev, Kind: telemetry.KindFinger, Time: t0, Owner: "a.com", Finger: &telemetry.FingerEvent{
			DeviceDigest: dev, TokenDigest: tok, Source: "fresh", Features: makeScopedFP(dev, map[string]string{"sc": "1"}),
		}})
		l.Emit(ctx, telemetry.Event{ID: "2-" + dev, Kind: telemetry.KindFinger, Time: t0.Add(time.Minute), Owner: "a.com", Finger: &telemetry.FingerEvent{
			DeviceDigest: dev, TokenDigest: tok, Source: "cookie", Features: makeScopedFP(dev, map[string]string{"sc": "2"}),
		}})
	}
	for i := range 16 {
		dev := fmt.Sprintf("sp-v-%02d", i)
		tok := fmt.Sprintf("sp-vt-%02d", i)
		l.Emit(ctx, telemetry.Event{ID: "r-" + dev, Kind: telemetry.KindRecover, Time: t0.Add(2 * time.Minute), Owner: "a.com", Recover: &telemetry.RecoverEvent{
			DeviceDigest: dev, TokenDigest: tok, Candidate: makeScopedFP(dev, nil), Current: makeScopedFP(dev, map[string]string{"pf": "x", "tz": "y", "vo": "z"}),
		}})
		l.Emit(ctx, telemetry.Event{ID: "s-" + dev, Kind: telemetry.KindTwinSplit, Time: t0.Add(3 * time.Minute), Owner: "a.com", TwinSplit: &telemetry.TwinSplitEvent{
			OldDeviceDigest: dev, OldTokenDigest: tok, NewDeviceDigest: "n-" + dev, NewTokenDigest: "nt-" + dev,
		}})
	}

	// 1st Step: callback fails -> Published=false, activeMatcher MUST stay unlearned, Checkpoint ActiveMatcher==nil!
	rep1 := l.Step(t0.Add(5 * time.Minute))
	if rep1.Matcher.Published || rep1.Matcher.Error == "" {
		t.Fatalf("expected 1st Step publish error, got %+v", rep1.Matcher)
	}
	if l.Matcher().Learned() || l.Checkpoint().ActiveMatcher != nil {
		t.Fatal("failed standalone publish must not commit candidate into activeMatcher or Checkpoint")
	}

	// 2nd Step: callback recovers -> candidate MUST NOT be skipped, publishes cleanly!
	failNext = false
	rep2 := l.Step(t0.Add(6 * time.Minute))
	if !rep2.Matcher.Published || !l.Matcher().Learned() || l.Checkpoint().ActiveMatcher == nil {
		t.Fatalf("expected 2nd Step to retry and publish candidate, got %+v", rep2.Matcher)
	}
}

func TestReReview5_SnapshotFingerprintMatcherProfileCannotBeMutatedViaTypeAssertion(t *testing.T) {
	eng, err := opentivec.NewEngine(opentivec.Config{
		Secret: "fp-matcher-immutable-secret",
		Store:  memory.New(),
	})
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	fpA := makeScopedFP("same-dev", nil)
	fpB := makeScopedFP("same-dev", map[string]string{"sc": "diff-sc"})
	if !eng.Models().FingerprintMatcher().Same(fpA, fpB) {
		t.Fatal("expected initial FingerprintMatcher().Same to return true")
	}

	// Adversarial mutation via Models().FingerprintMatcher().(*fingerprint.Profile).
	if p, ok := eng.Models().FingerprintMatcher().(*fingerprint.Profile); ok {
		clear(p.Weights)
		p.StableWeight = 999
		p.SameThreshold = 0.9999
	}

	if !eng.Models().FingerprintMatcher().Same(fpA, fpB) {
		t.Fatal("active snapshot FingerprintMatcher was corrupted via type-assertion mutation!")
	}
	if eng.FingerprintProfile().StableWeight != fingerprint.DefaultBrowserProfile().StableWeight {
		t.Fatal("frozen Engine FingerprintProfile was corrupted via Models().FingerprintMatcher()!")
	}
}

func TestReReview6_CalibratedUnlearnedFeatureWeightsSurviveCheckpointRestart(t *testing.T) {
	base := fingerprint.DefaultBrowserProfile()
	fpA := makeScopedFP("cal-dev", nil)
	fpB := makeScopedFP("cal-dev", map[string]string{
		"pf": "diff1", "cv": "diff2", "sc": "diff3", "sa": "diff4", "cd": "diff5", "lg": "diff6", "tp": "diff7",
	})
	if base.Same(fpA, fpB) {
		t.Fatal("expected uncalibrated base profile Same(fpA, fpB) == false")
	}

	calibratedModel := infer.MatcherModel{
		Profile: *base,
		FeatureWeights: map[string]float64{
			"pf": 0.05, "cv": 0.05, "sc": 0.05, "sa": 0.05, "cd": 0.05, "lg": 0.05,
		},
		Learned: false,
	}
	calMatcher, err := infer.NewMatcher(calibratedModel)
	if err != nil {
		t.Fatalf("NewMatcher calibrated: %v", err)
	}
	if calMatcher.Learned() || !calMatcher.Same(fpA, fpB) {
		t.Fatal("expected Learned=false calibrated Matcher Same(fpA, fpB) == true")
	}

	eng1, _ := opentivec.NewEngine(opentivec.Config{
		Secret:  "cal-restart-secret",
		Store:   memory.New(),
		Matcher: calMatcher,
	})
	l1, err := adaptive.Attach(eng1, adaptive.Config{})
	if err != nil {
		t.Fatalf("Attach 1: %v", err)
	}
	ckptPath := filepath.Join(t.TempDir(), "calibrated-unlearned.json")
	if err := l1.SaveCheckpoint(ckptPath); err != nil {
		t.Fatalf("SaveCheckpoint: %v", err)
	}
	_ = l1.Close()

	// Restart with cold-start Engine 2 + LoadCheckpoint + AttachEngine: calibrated FeatureWeights MUST restore!
	eng2, _ := opentivec.NewEngine(opentivec.Config{
		Secret: "cal-restart-secret",
		Store:  memory.New(),
	})
	l2, err := adaptive.LoadCheckpoint(ckptPath, adaptive.Config{})
	if err != nil {
		t.Fatalf("LoadCheckpoint: %v", err)
	}
	defer l2.Close()
	if err := l2.AttachEngine(eng2); err != nil {
		t.Fatalf("AttachEngine 2: %v", err)
	}
	if eng2.Models().Matcher == nil || !eng2.Models().FingerprintMatcher().Same(fpA, fpB) {
		t.Fatal("restarted Engine lost Learned=false calibrated FeatureWeights from Checkpoint!")
	}
}

func TestReReview7_ConsecutiveRollbacksNeverRestoreBlockedModel(t *testing.T) {
	base := fingerprint.DefaultBrowserProfile()
	mA, _ := infer.NewMatcher(infer.MatcherModel{Profile: *base, FeatureWeights: map[string]float64{"gl": 2.8}, Learned: false})
	mB, _ := infer.NewMatcher(infer.MatcherModel{Profile: *base, FeatureWeights: map[string]float64{"gl": 2.1}, Learned: false})

	// Case 1: ColdStart(nil) -> A -> B -> A -> Rollback (to B, blocks A) -> Rollback (MUST skip A to nil, blocks B!)
	eng, _ := opentivec.NewEngine(opentivec.Config{Secret: "rb-chain-1", Store: memory.New()})
	_, _ = eng.UpdateMatcher(mA)
	_, _ = eng.UpdateMatcher(mB)
	_, _ = eng.UpdateMatcher(mA)

	s1, err := eng.RollbackModels()
	if err != nil || s1.MatcherDigest != mB.Digest() || !eng.IsModelBlocked(mA.Digest()) {
		t.Fatalf("1st rollback unexpected: snap=%+v err=%v", s1, err)
	}
	s2, err := eng.RollbackModels()
	if err != nil || s2.Matcher != nil {
		t.Fatalf("2nd rollback must skip blocked A and restore cold-start nil, got snap=%+v err=%v", s2, err)
	}
	if !eng.IsModelBlocked(mA.Digest()) || !eng.IsModelBlocked(mB.Digest()) {
		t.Fatal("expected both A and B to be blocked after two rollbacks")
	}

	// Case 2: Initialized directly with A (no nil in history) -> B -> A -> Rollback -> Rollback returns ErrNoModelHistory!
	engInitA, _ := opentivec.NewEngine(opentivec.Config{Secret: "rb-chain-2", Store: memory.New(), Matcher: mA})
	_, _ = engInitA.UpdateMatcher(mB)
	_, _ = engInitA.UpdateMatcher(mA)
	_, _ = engInitA.RollbackModels()
	if _, err := engInitA.RollbackModels(); !errors.Is(err, opentivec.ErrNoModelHistory) {
		t.Fatalf("expected ErrNoModelHistory when only remaining history entry is blocked A, got %v", err)
	}
	if engInitA.IsModelBlocked(engInitA.Models().MatcherDigest) {
		t.Fatal("Engine must NEVER actively serve a model whose digest is blocked!")
	}
}

func TestReReview8_ClearBlockedModelsDoesNotResurrectBlockAcrossCheckpointRestart(t *testing.T) {
	base := fingerprint.DefaultBrowserProfile()
	mA, _ := infer.NewMatcher(infer.MatcherModel{
		Profile: *base, Weights: [infer.MatcherDim]float64{3, 2, 1, 0.2, -2, 0.2}, Bias: -1.8, Learned: true,
	})
	eng1, _ := opentivec.NewEngine(opentivec.Config{Secret: "clear-block-secret", Store: memory.New()})
	l1, _ := adaptive.Attach(eng1, adaptive.Config{})

	_, _ = eng1.UpdateMatcher(mA)
	_, _ = eng1.RollbackModels()
	if !eng1.IsModelBlocked(mA.Digest()) {
		t.Fatal("expected mA blocked after rollback")
	}
	_ = l1.Step(time.Date(2026, 12, 15, 8, 0, 0, 0, time.UTC))

	// Operator clears blocks and explicitly re-publishes mA!
	eng1.ClearBlockedModels()
	if _, err := eng1.UpdateMatcher(mA); err != nil {
		t.Fatalf("re-publish mA after ClearBlockedModels: %v", err)
	}

	ckptPath := filepath.Join(t.TempDir(), "cleared-block.json")
	if err := l1.SaveCheckpoint(ckptPath); err != nil {
		t.Fatalf("SaveCheckpoint: %v", err)
	}
	_ = l1.Close()

	eng2, _ := opentivec.NewEngine(opentivec.Config{Secret: "clear-block-secret", Store: memory.New()})
	l2, err := adaptive.LoadCheckpoint(ckptPath, adaptive.Config{})
	if err != nil {
		t.Fatalf("LoadCheckpoint: %v", err)
	}
	defer l2.Close()
	if err := l2.AttachEngine(eng2); err != nil {
		t.Fatalf("AttachEngine 2: %v", err)
	}
	if eng2.IsModelBlocked(mA.Digest()) || eng2.Models().MatcherDigest != mA.Digest() {
		t.Fatalf("cleared block resurrected or mA lost after restart! blocked=%v snap=%+v",
			eng2.IsModelBlocked(mA.Digest()), eng2.Models())
	}
}

func TestReReview9_CheckpointPreservesBucketOrdinalEvictionEquivalence(t *testing.T) {
	t0 := time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)
	cfg := adaptive.Config{
		TrainWindow:       24 * time.Hour,
		QuarantineWindow:  24 * time.Hour,
		RiskMaturity:      24 * time.Hour,
		MaxDecisionEvents: 12, // numSlices=4, bucketCap=3
	}
	hashOf := func(ev telemetry.Event) uint64 {
		h := fnv.New64a()
		_, _ = h.Write([]byte(telemetry.EventKey(ev)))
		return h.Sum64()
	}
	mkDec := func(id, dev string, offset time.Duration, allowChurn int) telemetry.Event {
		return telemetry.Event{
			ID: id, Kind: telemetry.KindDecision, Time: t0.Add(offset), Owner: "a.com",
			Decision: &telemetry.DecisionEvent{
				DeviceDigest: dev,
				Identifiers:  []telemetry.DigestRef{{Kind: "device", Digest: dev}},
				Allowed:      true,
				Risk:         telemetry.RiskFeatures{ChurnCount: allowChurn},
			},
		}
	}

	var b1, b2, x1, x2, x3, c1 telemetry.Event
	for i := range 1000 {
		cand := mkDec(fmt.Sprintf("b-first-%d", i), "ent-b", 2*time.Second, 1)
		if hashOf(cand) > (1 << 62) {
			b1 = cand
			break
		}
	}
	for i := range 1000 {
		cand := mkDec(fmt.Sprintf("b-second-%d", i), "ent-b", time.Second, 2)
		if hashOf(cand) < (1 << 60) {
			b2 = cand
			break
		}
	}
	x1 = mkDec("x1", "ent-x", 0, 7)
	for i := range 1000 {
		cand := mkDec(fmt.Sprintf("x2-high-%d", i), "ent-x", 0, 8)
		if hashOf(cand) > hashOf(b2) {
			x2 = cand
			break
		}
	}
	x3 = mkDec("x3", "ent-x", 0, 9)
	c1 = mkDec("c-keep", "ent-c", 4*time.Second, 4)

	lCont, _ := adaptive.New(cfg)
	defer lCont.Close()
	lCkpt, _ := adaptive.New(cfg)

	for _, ev := range []telemetry.Event{x1, x2, x3, b1, b2} {
		lCont.Ingest(ev, "")
		lCkpt.Ingest(ev, "")
	}

	ckptPath := filepath.Join(t.TempDir(), "bucket-ordinal.json")
	if err := lCkpt.SaveCheckpoint(ckptPath); err != nil {
		t.Fatalf("SaveCheckpoint: %v", err)
	}
	_ = lCkpt.Close()
	lRest, err := adaptive.LoadCheckpoint(ckptPath, cfg)
	if err != nil {
		t.Fatalf("LoadCheckpoint: %v", err)
	}
	defer lRest.Close()

	// Now c1 (ent-c, ord=1) arrives: MUST evict b2 (ord=2), keeping {x1, b1, c1} in BOTH paths!
	lCont.Ingest(c1, "")
	lRest.Ingest(c1, "")

	evalAt := t0.Add(26 * time.Hour)
	_, contEvs := lCont.ExportWindowEvents(evalAt)
	_, restEvs := lRest.ExportWindowEvents(evalAt)
	if len(contEvs) != 3 || len(restEvs) != 3 {
		t.Fatalf("expected 3 events in both buckets, got cont=%d rest=%d", len(contEvs), len(restEvs))
	}
	for i := range 3 {
		if contEvs[i].ID != restEvs[i].ID {
			t.Fatalf("post-checkpoint eviction diverged at %d: continuous=%s vs restored=%s",
				i, contEvs[i].ID, restEvs[i].ID)
		}
		if contEvs[i].ID == b2.ID {
			t.Fatalf("expected b2 (ordinal=2) to be evicted, but b2 survived!")
		}
	}
}

func TestReReview10_EvictedBansDoNotAccumulateInActiveBanIndex(t *testing.T) {
	t0 := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	l, err := adaptive.New(adaptive.Config{
		MaxFeedbackEvents: 1,
	})
	if err != nil {
		t.Fatalf("adaptive.New: %v", err)
	}
	defer l.Close()

	sameID := []telemetry.DigestRef{{Kind: "device", Digest: "hot-ban-dev"}}
	for i := range 4096 {
		l.Ingest(telemetry.Event{
			ID: fmt.Sprintf("hb-%d", i), Kind: telemetry.KindBan,
			Time: t0.Add(time.Duration(i) * time.Second), Owner: "a.com",
			Ban: &telemetry.BanEvent{Scope: "a.com", EntityID: fmt.Sprintf("he-%d", i), Identifiers: sameID},
		}, "")
	}

	l.Ingest(telemetry.Event{
		ID: "hb-dec-old", Kind: telemetry.KindDecision, Time: t0, Owner: "a.com",
		Decision: &telemetry.DecisionEvent{
			DeviceDigest: "hot-ban-dev", Identifiers: sameID, Allowed: true,
			Risk: telemetry.RiskFeatures{ProtoTamper: true},
		},
	}, "")
	_, rEvs := l.ExportWindowEvents(t0.Add(2 * time.Hour))
	banCount := 0
	for _, ev := range rEvs {
		if ev.Kind == telemetry.KindBan {
			banCount++
		}
	}
	if banCount != 1 {
		t.Fatalf("expected exactly 1 live ban in ring of cap=1, got %d", banCount)
	}
}

func BenchmarkLearnerIngestFullWindowDecision(b *testing.B) {
	l, err := adaptive.New(adaptive.Config{})
	if err != nil {
		b.Fatal(err)
	}
	defer l.Close()
	t0 := time.Date(2026, 12, 14, 0, 0, 0, 0, time.UTC)
	step := (48 * time.Hour) / 70000
	for i := range 70000 {
		dev := fmt.Sprintf("d-%d", i%1024)
		l.Ingest(telemetry.Event{
			ID: fmt.Sprintf("dpre-%d", i), Kind: telemetry.KindDecision,
			Time: t0.Add(time.Duration(i) * step), Owner: "a.com",
			Decision: &telemetry.DecisionEvent{
				DeviceDigest: dev,
				Identifiers:  []telemetry.DigestRef{{Kind: "device", Digest: dev}},
				Allowed:      true,
			},
		}, "")
	}
	baseBench := t0.Add(48 * time.Hour)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		dev := fmt.Sprintf("u-%d", i%1024)
		l.Ingest(telemetry.Event{
			ID: fmt.Sprintf("full-d-%d", i), Kind: telemetry.KindDecision,
			Time: baseBench.Add(time.Duration(i) * time.Millisecond), Owner: "a.com",
			Decision: &telemetry.DecisionEvent{
				DeviceDigest: dev,
				Identifiers:  []telemetry.DigestRef{{Kind: "device", Digest: dev}},
				Allowed:      true,
			},
		}, "")
	}
}

func BenchmarkLearnerIngestAfter4096EvictedBansOnSameID(b *testing.B) {
	l, err := adaptive.New(adaptive.Config{
		MaxFeedbackEvents: 1,
	})
	if err != nil {
		b.Fatal(err)
	}
	defer l.Close()
	t0 := time.Date(2026, 12, 14, 0, 0, 0, 0, time.UTC)
	sameID := []telemetry.DigestRef{{Kind: "device", Digest: "hot-id"}}
	for i := range 4096 {
		l.Ingest(telemetry.Event{
			ID: fmt.Sprintf("b-%d", i), Kind: telemetry.KindBan,
			Time: t0.Add(time.Duration(i) * time.Millisecond), Owner: "a.com",
			Ban: &telemetry.BanEvent{Scope: "a.com", EntityID: fmt.Sprintf("e-%d", i), Identifiers: sameID},
		}, "")
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		l.Ingest(telemetry.Event{
			ID: fmt.Sprintf("hd-%d", i), Kind: telemetry.KindDecision,
			Time: t0.Add(10*time.Second + time.Duration(i)*time.Microsecond), Owner: "a.com",
			Decision: &telemetry.DecisionEvent{
				DeviceDigest: "hot-id",
				Identifiers:  sameID,
				Allowed:      true,
			},
		}, "")
	}
}

func BenchmarkLearnerIngestFullWindowFinger(b *testing.B) {
	l, err := adaptive.New(adaptive.Config{})
	if err != nil {
		b.Fatal(err)
	}
	defer l.Close()
	t0 := time.Date(2026, 12, 14, 0, 0, 0, 0, time.UTC)
	fp := makeScopedFP("bench", nil)
	for i := range 70000 {
		l.Ingest(telemetry.Event{
			ID: fmt.Sprintf("fpre-%d", i), Kind: telemetry.KindFinger,
			Time: t0.Add(time.Duration(i) * time.Millisecond), Owner: "a.com",
			Finger: &telemetry.FingerEvent{DeviceDigest: fmt.Sprintf("d-%d", i%512), TokenDigest: "t", Source: "cookie", Features: fp},
		}, "")
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		l.Ingest(telemetry.Event{
			ID: fmt.Sprintf("full-f-%d", i), Kind: telemetry.KindFinger,
			Time: t0.Add(2*time.Hour + time.Duration(i)*time.Millisecond), Owner: "a.com",
			Finger: &telemetry.FingerEvent{DeviceDigest: fmt.Sprintf("u-%d", i%1024), TokenDigest: "t", Source: "cookie", Features: fp},
		}, "")
	}
}

func TestRound3_1_IdentityLinksNeverDuplicateBanTriggerSamples(t *testing.T) {
	t0 := time.Date(2026, 12, 16, 0, 0, 0, 0, time.UTC)
	cfg := adaptive.Config{
		TrainWindow:        24 * time.Hour,
		QuarantineWindow:   24 * time.Hour,
		RiskMaturity:       24 * time.Hour,
		RiskFeedbackWindow: 72 * time.Hour,
		TriggerWindow:      5 * time.Minute,
		MaxDecisionEvents:  1,
	}
	l, err := adaptive.New(cfg)
	if err != nil {
		t.Fatalf("adaptive.New: %v", err)
	}
	defer l.Close()

	ids := []telemetry.DigestRef{
		{Kind: "device", Digest: "dup-dev"},
		{Kind: "subject", Digest: "dup-subj"},
	}
	// Single real multi-identifier Decision followed by reservoir eviction and TWO bans.
	oneDec := telemetry.Event{
		ID: "one", Kind: telemetry.KindDecision, Time: t0, Owner: "a.com",
		Decision: &telemetry.DecisionEvent{
			DeviceDigest: "dup-dev", Identifiers: ids, Allowed: true,
			Risk: telemetry.RiskFeatures{ProtoTamper: true},
		},
	}
	for i := range 16 {
		other := fmt.Sprintf("evict-%d", i)
		l.Ingest(telemetry.Event{
			ID: other, Kind: telemetry.KindDecision, Time: t0.Add(time.Duration(i+1) * time.Second), Owner: "a.com",
			Decision: &telemetry.DecisionEvent{
				DeviceDigest: other, Identifiers: []telemetry.DigestRef{{Kind: "device", Digest: other}}, Allowed: true,
			},
		}, "")
	}
	l.Ingest(oneDec, "")
	for i := range 16 {
		other := fmt.Sprintf("evict-after-%d", i)
		l.Ingest(telemetry.Event{
			ID: other, Kind: telemetry.KindDecision, Time: t0.Add(time.Duration(i+20) * time.Second), Owner: "a.com",
			Decision: &telemetry.DecisionEvent{
				DeviceDigest: other, Identifiers: []telemetry.DigestRef{{Kind: "device", Digest: other}}, Allowed: true,
			},
		}, "")
	}
	ban1 := telemetry.Event{
		ID: "ban-1", Kind: telemetry.KindBan, Time: t0.Add(time.Minute), Owner: "a.com",
		Ban: &telemetry.BanEvent{Scope: "a.com", EntityID: "e1", Identifiers: ids},
	}
	ban2 := telemetry.Event{
		ID: "ban-2", Kind: telemetry.KindBan, Time: t0.Add(2 * time.Minute), Owner: "a.com",
		Ban: &telemetry.BanEvent{Scope: "a.com", EntityID: "e2", Identifiers: ids},
	}
	l.Ingest(ban1, "")
	l.Ingest(ban2, "")

	evalAt := t0.Add(10 * time.Minute)
	_, rEvs := l.ExportWindowEvents(evalAt)
	for _, ev := range rEvs {
		if strings.HasPrefix(ev.ID, "link:") {
			t.Fatalf("synthetic link decision leaked into exported events: %+v", ev)
		}
	}
	onDS := train.BuildRiskDataset(rEvs, l.ExportRiskDatasetOptions(evalAt))
	offDS := train.BuildRiskDataset([]telemetry.Event{oneDec, ban1, ban2}, adaptive.RiskDatasetOptionsForConfig(evalAt, cfg, nil))
	if onDS.Positives != 1 || onDS.UnpairedBans != 1 || offDS.Positives != 1 || offDS.UnpairedBans != 1 {
		t.Fatalf("expected 1 positive and 1 unpaired ban in both online (%d,%d) and offline (%d,%d)",
			onDS.Positives, onDS.UnpairedBans, offDS.Positives, offDS.UnpairedBans)
	}
}

func TestRound3_2_OverflowLossCoalescingBeyond128SpansPreservesMaliciousTaint(t *testing.T) {
	t0 := time.Date(2026, 12, 16, 2, 0, 0, 0, time.UTC)
	l, err := adaptive.New(adaptive.Config{
		TrainWindow:       24 * time.Hour,
		QuarantineWindow:  time.Minute,
		RiskMaturity:      time.Minute,
		MaxFeedbackEvents: 1,
	})
	if err != nil {
		t.Fatalf("adaptive.New: %v", err)
	}
	defer l.Close()

	victimID := []telemetry.DigestRef{{Kind: "device", Digest: "span129-victim"}}
	l.Ingest(telemetry.Event{
		ID: "v-dec", Kind: telemetry.KindDecision, Time: t0, Owner: "a.com",
		Decision: &telemetry.DecisionEvent{DeviceDigest: "span129-victim", Identifiers: victimID, Allowed: true},
	}, "")
	l.Ingest(telemetry.Event{
		ID: "v-ban", Kind: telemetry.KindBan, Time: t0.Add(10 * time.Second), Owner: "a.com",
		Ban: &telemetry.BanEvent{Scope: "a.com", EntityID: "ve", Identifiers: victimID},
	}, "")

	// Push 260 non-overlapping bans spaced 3 minutes apart (> 1m quarantine window -> 260 disjoint spans).
	for i := 1; i <= 260; i++ {
		ts := t0.Add(time.Duration(i) * 3 * time.Minute)
		other := []telemetry.DigestRef{{Kind: "device", Digest: fmt.Sprintf("other-%03d", i)}}
		l.Ingest(telemetry.Event{
			ID: fmt.Sprintf("ob-%d", i), Kind: telemetry.KindBan, Time: ts, Owner: "a.com",
			Ban: &telemetry.BanEvent{
				Scope: "a.com", EntityID: fmt.Sprintf("oe-%d", i), Identifiers: other,
				Trigger: &telemetry.RiskFeatures{ProtoTamper: true},
			},
		}, "")
		if i == 128 || i == 129 || i == 260 {
			rep := l.Step(ts.Add(2 * time.Minute))
			if rep.Risk.LossTaintedDecisions != 1 || rep.Risk.TrainNegatives+rep.Risk.ValNegatives != 0 {
				t.Fatalf("after %d disjoint overflow spans, malicious request turned benign! got %+v", i, rep.Risk)
			}
		}
	}
}

func TestRound3_3_EvictedFalsePositiveLiftNeverTrainsAsMaliciousPositive(t *testing.T) {
	t0 := time.Date(2026, 12, 16, 4, 0, 0, 0, time.UTC)
	cfg := adaptive.Config{
		TrainWindow:        24 * time.Hour,
		QuarantineWindow:   24 * time.Hour,
		RiskMaturity:       24 * time.Hour,
		RiskFeedbackWindow: 72 * time.Hour,
		MaxFeedbackEvents:  1,
	}
	l, err := adaptive.New(cfg)
	if err != nil {
		t.Fatalf("adaptive.New: %v", err)
	}
	defer l.Close()

	ids := []telemetry.DigestRef{{Kind: "device", Digest: "fp-lift-dev"}}
	decEv := telemetry.Event{
		ID: "fp-dec", Kind: telemetry.KindDecision, Time: t0, Owner: "a.com",
		Decision: &telemetry.DecisionEvent{
			DeviceDigest: "fp-lift-dev", Identifiers: ids, Allowed: true,
			Risk: telemetry.RiskFeatures{LinkedIPs: 2},
		},
	}
	liftEv := telemetry.Event{
		ID: "fp-lift", Kind: telemetry.KindLift, Time: t0.Add(2 * time.Minute), Owner: "a.com",
		Lift: &telemetry.LiftEvent{Scope: "a.com", EntityID: "fp-ent", Reason: "verified_fp", FalsePositive: true},
	}
	banEv := telemetry.Event{
		ID: "fp-ban", Kind: telemetry.KindBan, Time: t0.Add(time.Minute), Owner: "a.com",
		Ban: &telemetry.BanEvent{Scope: "a.com", EntityID: "fp-ent", Identifiers: ids},
	}

	// Lift arrives FIRST; late Ban arrives SECOND and evicts Lift from capacity-1 feedback ring!
	l.Ingest(decEv, "")
	l.Ingest(liftEv, "")
	l.Ingest(banEv, "")

	evalAt := t0.Add(10 * time.Minute)
	if len(l.FeedbackLosses(evalAt)) == 0 {
		t.Fatal("expected feedback loss interval to be recorded when Lift was evicted by overflow")
	}
	offDS := train.BuildRiskDataset([]telemetry.Event{decEv, liftEv, banEv}, adaptive.RiskDatasetOptionsForConfig(evalAt, cfg, nil))
	if offDS.Positives != 0 || offDS.FalsePositiveLifts != 1 {
		t.Fatalf("expected offline to emit 1 corrective negative and 0 positives, got %+v", offDS)
	}
	rep := l.Step(evalAt)
	if rep.Risk.TrainPositives+rep.Risk.ValPositives != 0 || rep.Risk.LossTaintedBans != 1 {
		t.Fatalf("confirmed false-positive trained as malicious positive after Lift eviction! got %+v", rep.Risk)
	}
}

func TestRound3_4_EntityLinksWrapAroundCheckpointAndExpiryReappearance(t *testing.T) {
	t0 := time.Date(2026, 12, 16, 6, 0, 0, 0, time.UTC)
	seed := uint64(20261216)
	var chosenDev, chosenSubj string
	for i := range 500 {
		d := fmt.Sprintf("r3-dev-%03d", i)
		s := fmt.Sprintf("r3-sub-%03d", i)
		dsD := train.BuildRiskDataset([]telemetry.Event{{
			ID: "d", Kind: telemetry.KindDecision, Time: t0, Owner: "a.com",
			Decision: &telemetry.DecisionEvent{DeviceDigest: d, Identifiers: []telemetry.DigestRef{{Kind: "device", Digest: d}}, Allowed: true},
		}}, train.RiskDatasetOptions{})
		_, vD := train.SplitRiskDatasetByEntity(dsD, 0.25, seed)
		dsS := train.BuildRiskDataset([]telemetry.Event{{
			ID: "s", Kind: telemetry.KindDecision, Time: t0, Owner: "a.com",
			Decision: &telemetry.DecisionEvent{Identifiers: []telemetry.DigestRef{{Kind: "subject", Digest: s}}, Allowed: true},
		}}, train.RiskDatasetOptions{})
		_, vS := train.SplitRiskDatasetByEntity(dsS, 0.25, seed)
		if vD.Negatives != vS.Negatives {
			chosenDev, chosenSubj = d, s
			break
		}
	}

	cfg := adaptive.Config{
		TrainWindow:        24 * time.Hour,
		QuarantineWindow:   24 * time.Hour,
		RiskMaturity:       24 * time.Hour,
		RiskFeedbackWindow: 72 * time.Hour,
		MaxDecisionEvents:  16, // link table limit = max(256, 16) = 256
		ValidationRatio:    0.25,
		SplitSeed:          seed,
	}

	// Part A: Wrap around 256 link capacity, refresh chosen bridge so it moves to tail, checkpoint, then evict more!
	lCont, _ := adaptive.New(cfg)
	defer lCont.Close()
	lCkpt, _ := adaptive.New(cfg)

	bridge1 := telemetry.Event{
		ID: "br-init", Kind: telemetry.KindDecision, Time: t0, Owner: "a.com",
		Decision: &telemetry.DecisionEvent{
			DeviceDigest: chosenDev,
			Identifiers:  []telemetry.DigestRef{{Kind: "device", Digest: chosenDev}, {Kind: "subject", Digest: chosenSubj}},
			Allowed:      false,
		},
	}
	lCont.Ingest(bridge1, "")
	lCkpt.Ingest(bridge1, "")

	for i := range 300 {
		ev := telemetry.Event{
			ID: fmt.Sprintf("wrap-%d", i), Kind: telemetry.KindDecision,
			Time: t0.Add(time.Duration(i+1) * time.Second), Owner: "a.com",
			Decision: &telemetry.DecisionEvent{
				DeviceDigest: fmt.Sprintf("wd-%d", i),
				Identifiers: []telemetry.DigestRef{
					{Kind: "device", Digest: fmt.Sprintf("wd-%d", i)},
					{Kind: "subject", Digest: fmt.Sprintf("ws-%d", i)},
				},
				Allowed: false,
			},
		}
		if i == 200 {
			// Re-observe chosen bridge before it falls off the 256-entry table so it moves to the newest slot!
			refresh := bridge1
			refresh.ID = "br-refresh"
			refresh.Time = t0.Add(201 * time.Second)
			lCont.Ingest(refresh, "")
			lCkpt.Ingest(refresh, "")
		}
		lCont.Ingest(ev, "")
		lCkpt.Ingest(ev, "")
	}

	ckptPath := filepath.Join(t.TempDir(), "links-wrap.json")
	if err := lCkpt.SaveCheckpoint(ckptPath); err != nil {
		t.Fatalf("SaveCheckpoint: %v", err)
	}
	_ = lCkpt.Close()
	lRest, err := adaptive.LoadCheckpoint(ckptPath, cfg)
	if err != nil {
		t.Fatalf("LoadCheckpoint: %v", err)
	}
	defer lRest.Close()

	// Evict another 140 links (fewer than 156 remaining ahead of refreshed bridge), then ingest A and B!
	for i := 300; i < 440; i++ {
		ev := telemetry.Event{
			ID: fmt.Sprintf("wrap-%d", i), Kind: telemetry.KindDecision,
			Time: t0.Add(time.Duration(i+1) * time.Second), Owner: "a.com",
			Decision: &telemetry.DecisionEvent{
				DeviceDigest: fmt.Sprintf("wd-%d", i),
				Identifiers: []telemetry.DigestRef{
					{Kind: "device", Digest: fmt.Sprintf("wd-%d", i)},
					{Kind: "subject", Digest: fmt.Sprintf("ws-%d", i)},
				},
				Allowed: false,
			},
		}
		lCont.Ingest(ev, "")
		lRest.Ingest(ev, "")
	}
	evA := telemetry.Event{
		ID: "wa", Kind: telemetry.KindDecision, Time: t0.Add(10 * time.Minute), Owner: "a.com",
		Decision: &telemetry.DecisionEvent{DeviceDigest: chosenDev, Identifiers: []telemetry.DigestRef{{Kind: "device", Digest: chosenDev}}, Allowed: true},
	}
	evB := telemetry.Event{
		ID: "wb", Kind: telemetry.KindDecision, Time: t0.Add(11 * time.Minute), Owner: "a.com",
		Decision: &telemetry.DecisionEvent{Identifiers: []telemetry.DigestRef{{Kind: "subject", Digest: chosenSubj}}, Allowed: true},
	}
	lCont.Ingest(evA, "")
	lCont.Ingest(evB, "")
	lRest.Ingest(evA, "")
	lRest.Ingest(evB, "")

	eval1 := t0.Add(26 * time.Hour)
	repCont := lCont.Step(eval1)
	repRest := lRest.Step(eval1)
	if repCont.Risk.TrainNegatives != repRest.Risk.TrainNegatives ||
		repCont.Risk.ValNegatives != repRest.Risk.ValNegatives ||
		(repRest.Risk.TrainNegatives != 0 && repRest.Risk.ValNegatives != 0) {
		t.Fatalf("wrap-around checkpoint altered link eviction order: cont=(%d,%d) rest=(%d,%d)",
			repCont.Risk.TrainNegatives, repCont.Risk.ValNegatives, repRest.Risk.TrainNegatives, repRest.Risk.ValNegatives)
	}

	// Part B: Advance 80h so bridge expires and compacts out, then re-observe same entity and push 100 new links:
	// stale ring slots must NEVER prematurely delete the re-observed bridge!
	t2 := t0.Add(80 * time.Hour)
	_ = lCont.Step(t2)
	lCont.Ingest(telemetry.Event{
		ID: "br-reappear", Kind: telemetry.KindDecision, Time: t2, Owner: "a.com",
		Decision: &telemetry.DecisionEvent{
			DeviceDigest: chosenDev,
			Identifiers:  []telemetry.DigestRef{{Kind: "device", Digest: chosenDev}, {Kind: "subject", Digest: chosenSubj}},
			Allowed:      false,
		},
	}, "")
	for i := range 100 {
		lCont.Ingest(telemetry.Event{
			ID: fmt.Sprintf("post-exp-%d", i), Kind: telemetry.KindDecision,
			Time: t2.Add(time.Duration(i+1) * time.Second), Owner: "a.com",
			Decision: &telemetry.DecisionEvent{
				DeviceDigest: fmt.Sprintf("pd-%d", i),
				Identifiers: []telemetry.DigestRef{
					{Kind: "device", Digest: fmt.Sprintf("pd-%d", i)},
					{Kind: "subject", Digest: fmt.Sprintf("ps-%d", i)},
				},
				Allowed: false,
			},
		}, "")
	}
	lCont.Ingest(telemetry.Event{
		ID: "wa2", Kind: telemetry.KindDecision, Time: t2.Add(5 * time.Minute), Owner: "a.com",
		Decision: &telemetry.DecisionEvent{DeviceDigest: chosenDev, Identifiers: []telemetry.DigestRef{{Kind: "device", Digest: chosenDev}}, Allowed: true},
	}, "")
	lCont.Ingest(telemetry.Event{
		ID: "wb2", Kind: telemetry.KindDecision, Time: t2.Add(6 * time.Minute), Owner: "a.com",
		Decision: &telemetry.DecisionEvent{Identifiers: []telemetry.DigestRef{{Kind: "subject", Digest: chosenSubj}}, Allowed: true},
	}, "")
	repReappear := lCont.Step(t2.Add(26 * time.Hour))
	if repReappear.Risk.TrainNegatives+repReappear.Risk.ValNegatives != 2 ||
		(repReappear.Risk.TrainNegatives != 0 && repReappear.Risk.ValNegatives != 0) {
		t.Fatalf("re-appeared entity link prematurely evicted by stale slot! got %+v", repReappear.Risk)
	}
}

func TestRound3_5_ConfigFingerprintMatcherUnifiedDigestAndConsecutiveRollback(t *testing.T) {
	base := fingerprint.DefaultBrowserProfile()
	mA, _ := infer.NewMatcher(infer.MatcherModel{
		Profile:        *base,
		FeatureWeights: map[string]float64{"pf": 0.05, "cv": 0.05, "sc": 0.05, "sa": 0.05, "cd": 0.05, "lg": 0.05, "tp": 0.05},
		Learned:        false,
	})
	mB, _ := infer.NewMatcher(infer.MatcherModel{
		Profile:        *base,
		FeatureWeights: map[string]float64{"gl": 2.9},
		Learned:        false,
	})
	fp1 := makeScopedFP("fpm-dev", nil)
	fp2 := makeScopedFP("fpm-dev", map[string]string{
		"pf": "1", "cv": "2", "sc": "3", "sa": "4", "cd": "5", "lg": "6", "tp": "7",
	})
	if !mA.Same(fp1, fp2) || mB.Same(fp1, fp2) {
		t.Fatal("expected mA.Same==true and mB.Same==false on probe pair")
	}

	// Configure Engine ONLY via Config.FingerprintMatcher = mA (Config.Matcher == nil).
	eng, err := opentivec.NewEngine(opentivec.Config{
		Secret:             "fpm-digest-secret",
		Store:              memory.New(),
		FingerprintMatcher: mA,
	})
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	if eng.Models().MatcherDigest != mA.Digest() || eng.Models().Matcher == nil {
		t.Fatalf("Config.FingerprintMatcher bypassed ModelSnapshot digest tracking: %+v", eng.Models())
	}

	_, _ = eng.UpdateMatcher(mB)
	_, _ = eng.UpdateMatcher(mA)
	if _, err := eng.RollbackModels(); err != nil {
		t.Fatalf("1st rollback: %v", err)
	}
	if _, err := eng.RollbackModels(); !errors.Is(err, opentivec.ErrNoModelHistory) {
		t.Fatalf("2nd rollback must refuse blocked initial FingerprintMatcher A, got err=%v", err)
	}
	if eng.Models().MatcherDigest != mB.Digest() || eng.Models().FingerprintMatcher().Same(fp1, fp2) {
		t.Fatalf("blocked model A remained active after consecutive rollback! snap=%+v", eng.Models())
	}
}

func TestRound3_6_PreloadedBlockedModelEvictedOnStartupAndAttachEngine(t *testing.T) {
	base := fingerprint.DefaultBrowserProfile()
	mBlocked, _ := infer.NewMatcher(infer.MatcherModel{
		Profile: *base,
		Weights: [infer.MatcherDim]float64{4, 2, 1, 0.2, -3, 0.2},
		Bias:    -2.0,
		Learned: true,
	})
	rBlocked, _ := infer.NewRiskScorer(infer.RiskModel{
		Weights: [infer.RiskDim]float64{2, 2, 1, 0.5, 0.2, 0.2, 1, 2, 1, 2, 1, 1, 1},
		Bias:    -2.5,
		Learned: true,
	})

	// Create Checkpoint that blocklists mBlocked and rBlocked.
	l0, _ := adaptive.New(adaptive.Config{BaseProfile: base})
	l0.BlockModelDigest(mBlocked.Digest())
	l0.BlockModelDigest(rBlocked.Digest())
	ckptPath := filepath.Join(t.TempDir(), "preloaded-blocked.json")
	if err := l0.SaveCheckpoint(ckptPath); err != nil {
		t.Fatalf("SaveCheckpoint: %v", err)
	}
	_ = l0.Close()

	// Simulate restart where Engine boots with preloaded mBlocked (via FingerprintMatcher) and rBlocked!
	eng, err := opentivec.NewEngine(opentivec.Config{
		Secret:             "preload-blocked-secret",
		Store:              memory.New(),
		FingerprintMatcher: mBlocked,
		RiskScorer:         rBlocked,
	})
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	lRestored, err := adaptive.LoadCheckpoint(ckptPath, adaptive.Config{})
	if err != nil {
		t.Fatalf("LoadCheckpoint: %v", err)
	}
	defer lRestored.Close()
	if err := lRestored.AttachEngine(eng); err != nil {
		t.Fatalf("AttachEngine: %v", err)
	}

	snap := eng.Models()
	if snap.Matcher != nil || snap.MatcherDigest != "" || snap.RiskScorer != nil || snap.RiskDigest != "" {
		t.Fatalf("Engine kept serving preloaded blocked models after AttachEngine: %+v", snap)
	}
	if lRestored.Matcher().Learned() || lRestored.Matcher().Digest() == mBlocked.Digest() ||
		lRestored.RiskScorer().Learned() || lRestored.RiskScorer().Digest() == rBlocked.Digest() {
		t.Fatal("Learner kept using preloaded blocked models after AttachEngine")
	}
}

func TestRound3_7_CandidateCapAndSubMillisecondBurstBanCorrelation(t *testing.T) {
	t0 := time.Date(2026, 12, 16, 8, 0, 0, 0, time.UTC)
	sameID := []telemetry.DigestRef{{Kind: "device", Digest: "burst-cand-dev"}}

	// Part A: MaxFeedbackEvents=1, MaxDecisionEvents=1, Ban arrives first followed by 4,200 late candidates.
	lSmall, err := adaptive.New(adaptive.Config{
		MaxFeedbackEvents: 1,
		MaxDecisionEvents: 1,
		TriggerWindow:     5 * time.Minute,
	})
	if err != nil {
		t.Fatalf("adaptive.New small: %v", err)
	}
	defer lSmall.Close()
	lSmall.Ingest(telemetry.Event{
		ID: "late-ban-cap", Kind: telemetry.KindBan, Time: t0.Add(4 * time.Minute), Owner: "a.com",
		Ban: &telemetry.BanEvent{Scope: "a.com", EntityID: "lbe", Identifiers: sameID},
	}, "")
	for i := range 4200 {
		lSmall.Ingest(telemetry.Event{
			ID: fmt.Sprintf("lc-%d", i), Kind: telemetry.KindDecision,
			Time: t0.Add(time.Duration(i) * 50 * time.Millisecond), Owner: "a.com",
			Decision: &telemetry.DecisionEvent{
				DeviceDigest: "burst-cand-dev", Identifiers: sameID, Allowed: true,
				Risk: telemetry.RiskFeatures{ChurnCount: i},
			},
		}, "")
	}
	cpSmall := lSmall.Checkpoint()
	if len(cpSmall.Window.RiskEntries) != 1 || len(cpSmall.Window.RiskEntries[0].Candidates) != 1 {
		t.Fatalf("expected Candidates capped at 1 when MaxFeedbackEvents=1, got %d",
			len(cpSmall.Window.RiskEntries[0].Candidates))
	}
	if cpSmall.Window.RiskEntries[0].Candidates[0].Decision.Risk.ChurnCount != 4199 {
		t.Fatalf("expected latest candidate (4199) retained, got %d",
			cpSmall.Window.RiskEntries[0].Candidates[0].Decision.Risk.ChurnCount)
	}

	// Part B: 4,096 matching candidates arrive first, then 1 Ban arrives -> must finish in < 10ms & < 64 KiB!
	lBurst, err := adaptive.New(adaptive.Config{TriggerWindow: 5 * time.Minute})
	if err != nil {
		t.Fatalf("adaptive.New burst: %v", err)
	}
	defer lBurst.Close()
	for i := range 4096 {
		lBurst.Ingest(telemetry.Event{
			ID: fmt.Sprintf("bc-%d", i), Kind: telemetry.KindDecision,
			Time: t0.Add(time.Duration(i) * 50 * time.Millisecond), Owner: "a.com",
			Decision: &telemetry.DecisionEvent{
				DeviceDigest: "burst-cand-dev", Identifiers: sameID, Allowed: true,
				Risk: telemetry.RiskFeatures{ChurnCount: i},
			},
		}, "")
	}
	var m0, m1 runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&m0)
	start := time.Now()
	lBurst.Ingest(telemetry.Event{
		ID: "burst-ban", Kind: telemetry.KindBan, Time: t0.Add(4 * time.Minute), Owner: "a.com",
		Ban: &telemetry.BanEvent{Scope: "a.com", EntityID: "bbe", Identifiers: sameID},
	}, "")
	elapsed := time.Since(start)
	runtime.ReadMemStats(&m1)
	allocBytes := m1.TotalAlloc - m0.TotalAlloc
	if allocBytes > 65536 {
		t.Fatalf("expected burst Ban correlation allocation <= 64 KiB (was 65 MiB), got %d B", allocBytes)
	}
	if elapsed > 20*time.Millisecond {
		t.Fatalf("expected burst Ban correlation latency << 20ms (was 154ms), got %v", elapsed)
	}
	cpBurst := lBurst.Checkpoint()
	if len(cpBurst.Window.RiskEntries[0].Candidates) > 32 {
		t.Fatalf("expected Candidates <= 32, got %d", len(cpBurst.Window.RiskEntries[0].Candidates))
	}
}

func TestRound3_8_FixedSeedThreeWayDifferentialExactSampleEquivalence(t *testing.T) {
	seeds := []uint64{101, 20261214, 987654321}
	for _, seed := range seeds {
		runThreeWayDifferentialSeed(t, seed)
	}
}

func runThreeWayDifferentialSeed(t *testing.T, seed uint64) {
	t.Helper()
	rng := rand.New(rand.NewPCG(seed, seed^0x5a5a5a5a5a5a5a5a))
	t0 := time.Date(2026, 12, 17, 0, 0, 0, 0, time.UTC)
	baseProfile := fingerprint.DefaultBrowserProfile()
	cfg := adaptive.Config{
		BaseProfile:              baseProfile,
		TrainWindow:              24 * time.Hour,
		FeedbackWindow:           7 * 24 * time.Hour,
		QuarantineWindow:         24 * time.Hour,
		RiskMaturity:             24 * time.Hour,
		RiskFeedbackWindow:       72 * time.Hour,
		TriggerWindow:            5 * time.Minute,
		ValidationRatio:          0.25,
		SplitSeed:                seed,
		MaxObservationsPerDevice: 2,
		MaxEntityPositiveWeight:  4.0,
		MaxEntityCleanWeight:     3.0,
		MinTrainRiskPositives:    4,
		MinTrainRiskNegatives:    4,
		MinValRiskPositives:      2,
		MinValRiskNegatives:      2,
	}

	var canonical []telemetry.Event
	// 28 multi-identifier entities across 54 hours: clean, denied bridges, multiple bans, policy lifts, FP lifts.
	for eIdx := range 28 {
		dev := fmt.Sprintf("ent-dev-%02d", eIdx)
		sub := fmt.Sprintf("ent-sub-%02d", eIdx)
		sharedIP := fmt.Sprintf("ip-%d", eIdx%3)
		baseTime := t0.Add(time.Duration(rng.IntN(50)) * time.Hour).Add(time.Duration(rng.IntN(3600)) * time.Second)

		// Pre-login device-only decision + post-login subject-only decision + bridge decision (sometimes Allowed=false!).
		canonical = append(canonical,
			telemetry.Event{
				ID: fmt.Sprintf("d-dev-%d-%d", seed, eIdx), Kind: telemetry.KindDecision, Time: baseTime, Owner: "app.com",
				Decision: &telemetry.DecisionEvent{
					DeviceDigest: dev,
					Identifiers:  []telemetry.DigestRef{{Kind: "device", Digest: dev}, {Kind: "ip", Digest: sharedIP}},
					Allowed:      true,
					Risk:         telemetry.RiskFeatures{ChurnCount: eIdx % 3, LinkedIPs: 1},
				},
			},
			telemetry.Event{
				ID: fmt.Sprintf("d-sub-%d-%d", seed, eIdx), Kind: telemetry.KindDecision, Time: baseTime.Add(20 * time.Second), Owner: "app.com",
				Decision: &telemetry.DecisionEvent{
					Identifiers: []telemetry.DigestRef{{Kind: "subject", Digest: sub}, {Kind: "ip", Digest: sharedIP}},
					Allowed:     true,
					Risk:        telemetry.RiskFeatures{LinkedAccounts: 1},
				},
			},
			telemetry.Event{
				ID: fmt.Sprintf("d-br-%d-%d", seed, eIdx), Kind: telemetry.KindDecision, Time: baseTime.Add(40 * time.Second), Owner: "app.com",
				Decision: &telemetry.DecisionEvent{
					DeviceDigest: dev,
					Identifiers:  []telemetry.DigestRef{{Kind: "device", Digest: dev}, {Kind: "subject", Digest: sub}},
					Allowed:      eIdx%2 == 0,
					Risk:         telemetry.RiskFeatures{CanvasNoise: eIdx%4 == 0, ProtoTamper: eIdx%3 == 0},
				},
			},
		)

		mode := rng.IntN(4) // 0=clean, 1=unlifted ban(s), 2=policy lift, 3=false-positive lift
		if mode > 0 {
			banID := fmt.Sprintf("ban-ent-%d-%d", seed, eIdx)
			banTime := baseTime.Add(2 * time.Minute)
			canonical = append(canonical, telemetry.Event{
				ID: fmt.Sprintf("b1-%d-%d", seed, eIdx), Kind: telemetry.KindBan, Time: banTime, Owner: "app.com",
				Ban: &telemetry.BanEvent{
					Scope:       "app.com",
					EntityID:    banID,
					Identifiers: []telemetry.DigestRef{{Kind: "device", Digest: dev}},
				},
			})
			if eIdx%5 == 0 {
				// Second ban on same entity to exercise 1-to-1 trigger consumption!
				canonical = append(canonical, telemetry.Event{
					ID: fmt.Sprintf("b2-%d-%d", seed, eIdx), Kind: telemetry.KindBan, Time: banTime.Add(30 * time.Second), Owner: "app.com",
					Ban: &telemetry.BanEvent{
						Scope:       "app.com",
						EntityID:    banID + "-second",
						Identifiers: []telemetry.DigestRef{{Kind: "device", Digest: dev}},
					},
				})
			}
			if mode == 2 || mode == 3 {
				canonical = append(canonical, telemetry.Event{
					ID: fmt.Sprintf("lift-%d-%d", seed, eIdx), Kind: telemetry.KindLift, Time: banTime.Add(15 * time.Minute), Owner: "app.com",
					Lift: &telemetry.LiftEvent{
						Scope:         "app.com",
						EntityID:      banID,
						FalsePositive: mode == 3,
					},
				})
			}
		}
	}

	// Build out-of-order + duplicate delivery stream.
	delivery := slices.Clone(canonical)
	rng.Shuffle(len(delivery), func(i, j int) {
		delivery[i], delivery[j] = delivery[j], delivery[i]
	})
	for i := 0; i < len(canonical); i += 5 {
		delivery = append(delivery, canonical[i])
	}
	rng.Shuffle(len(delivery), func(i, j int) {
		delivery[i], delivery[j] = delivery[j], delivery[i]
	})

	lCont, err := adaptive.New(cfg)
	if err != nil {
		t.Fatalf("adaptive.New cont: %v", err)
	}
	defer lCont.Close()
	lCkpt, err := adaptive.New(cfg)
	if err != nil {
		t.Fatalf("adaptive.New ckpt: %v", err)
	}

	splitIdx := len(delivery) / 2
	for i := 0; i < splitIdx; i++ {
		lCont.Ingest(delivery[i], fmt.Sprintf("c-%d", i))
		lCkpt.Ingest(delivery[i], fmt.Sprintf("c-%d", i))
	}
	// Intermediate Step before checkpoint so compaction & ring rotations execute mid-stream!
	midTime := t0.Add(30 * time.Hour)
	_ = lCont.Step(midTime)
	_ = lCkpt.Step(midTime)

	ckptFile := filepath.Join(t.TempDir(), fmt.Sprintf("diff-%d.json", seed))
	if err := lCkpt.SaveCheckpoint(ckptFile); err != nil {
		t.Fatalf("SaveCheckpoint: %v", err)
	}
	_ = lCkpt.Close()
	lRest, err := adaptive.LoadCheckpoint(ckptFile, cfg)
	if err != nil {
		t.Fatalf("LoadCheckpoint: %v", err)
	}
	defer lRest.Close()

	for i := splitIdx; i < len(delivery); i++ {
		lCont.Ingest(delivery[i], fmt.Sprintf("c-%d", i))
		lRest.Ingest(delivery[i], fmt.Sprintf("c-%d", i))
	}

	// Evaluate 3-way exact sample equivalence at T0+56h (spanning expired <8h, mature [8h..32h], immature [32h..56h]).
	evalNow := t0.Add(56 * time.Hour)
	offDS := train.BuildRiskDataset(canonical, adaptive.RiskDatasetOptionsForConfig(evalNow, cfg, nil))
	_, contEvs := lCont.ExportWindowEvents(evalNow)
	contDS := train.BuildRiskDataset(contEvs, lCont.ExportRiskDatasetOptions(evalNow))
	_, restEvs := lRest.ExportWindowEvents(evalNow)
	restDS := train.BuildRiskDataset(restEvs, lRest.ExportRiskDatasetOptions(evalNow))

	assertExactRiskDatasetParity(t, seed, "offline vs continuous", offDS, contDS)
	assertExactRiskDatasetParity(t, seed, "offline vs checkpoint-restored", offDS, restDS)

	repCont := lCont.Step(evalNow)
	repRest := lRest.Step(evalNow)
	if lCont.RiskScorer().Digest() != lRest.RiskScorer().Digest() || repCont.Risk != repRest.Risk {
		t.Fatalf("seed %d: StepReport / RiskDigest diverged between continuous (%+v) and restored (%+v)",
			seed, repCont.Risk, repRest.Risk)
	}
}

func assertExactRiskDatasetParity(t *testing.T, seed uint64, label string, want, got *train.RiskDataset) {
	t.Helper()
	if want.Positives != got.Positives ||
		want.Negatives != got.Negatives ||
		want.FalsePositiveLifts != got.FalsePositiveLifts ||
		want.NeutralizedPolicyLift != got.NeutralizedPolicyLift ||
		want.QuarantinedDecisions != got.QuarantinedDecisions ||
		want.ImmatureDecisions != got.ImmatureDecisions ||
		want.LossTaintedDecisions != got.LossTaintedDecisions ||
		want.LossTaintedBans != got.LossTaintedBans ||
		want.UnpairedBans != got.UnpairedBans ||
		len(want.Samples) != len(got.Samples) {
		t.Fatalf("seed %d (%s): dataset summary mismatch:\n  want=%+v (samples=%d)\n  got =%+v (samples=%d)",
			seed, label, *want, len(want.Samples), *got, len(got.Samples))
	}
	sortSamples := func(in []train.RiskSample) []train.RiskSample {
		cp := slices.Clone(in)
		slices.SortFunc(cp, func(a, b train.RiskSample) int {
			if c := cmp.Compare(a.EventKey, b.EventKey); c != 0 {
				return c
			}
			return cmp.Compare(string(a.Kind), string(b.Kind))
		})
		return cp
	}
	ws := sortSamples(want.Samples)
	gs := sortSamples(got.Samples)
	for i := range ws {
		w, g := ws[i], gs[i]
		if w.EventKey != g.EventKey ||
			w.TriggerEventKey != g.TriggerEventKey ||
			w.EntityKey != g.EntityKey ||
			w.Kind != g.Kind ||
			w.Label != g.Label ||
			math.Abs(w.Weight-g.Weight) > 1e-9 ||
			w.Input != g.Input {
			t.Fatalf("seed %d (%s): sample[%d] mismatch:\n  want=%+v\n  got =%+v", seed, label, i, w, g)
		}
	}
}

func BenchmarkLearnerIngestBanWith4096Candidates(b *testing.B) {
	t0 := time.Date(2026, 12, 16, 0, 0, 0, 0, time.UTC)
	sameID := []telemetry.DigestRef{{Kind: "device", Digest: "bench-burst-id"}}
	l, err := adaptive.New(adaptive.Config{TriggerWindow: 5 * time.Minute})
	if err != nil {
		b.Fatal(err)
	}
	defer l.Close()
	for i := range 4096 {
		l.Ingest(telemetry.Event{
			ID: fmt.Sprintf("bbc-%d", i), Kind: telemetry.KindDecision,
			Time: t0.Add(time.Duration(i) * 50 * time.Millisecond), Owner: "a.com",
			Decision: &telemetry.DecisionEvent{
				DeviceDigest: "bench-burst-id", Identifiers: sameID, Allowed: true,
				Risk: telemetry.RiskFeatures{ChurnCount: i % 5},
			},
		}, "")
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		l.Ingest(telemetry.Event{
			ID: fmt.Sprintf("bb-ban-%d", i), Kind: telemetry.KindBan,
			Time: t0.Add(4 * time.Minute), Owner: "a.com",
			Ban: &telemetry.BanEvent{Scope: "a.com", EntityID: fmt.Sprintf("bbe-%d", i), Identifiers: sameID},
		}, "")
	}
}

type wrappedTestMatcher struct {
	*infer.Matcher
}

func TestRound4_1_CrossCycleTriggerOwnershipNoReversalAt72h02m(t *testing.T) {
	t0 := time.Date(2026, 12, 18, 0, 0, 0, 0, time.UTC)
	cfg := adaptive.Config{} // 100% default config, zero capacity overflows
	ids := []telemetry.DigestRef{{Kind: "device", Digest: "r4-reuse-dev"}}

	// Part A: 4 events under default config: D(T0), B1(+1m), Lift(B1, FP=true)(+2m), B2(+3m).
	evD := telemetry.Event{
		ID: "r4-1-d", Kind: telemetry.KindDecision, Time: t0, Owner: "a.com",
		Decision: &telemetry.DecisionEvent{
			DeviceDigest: "r4-reuse-dev", Identifiers: ids, Allowed: true,
			Risk: telemetry.RiskFeatures{CanvasNoise: true, ProtoTamper: true},
		},
	}
	evB1 := telemetry.Event{
		ID: "r4-1-b1", Kind: telemetry.KindBan, Time: t0.Add(time.Minute), Owner: "a.com",
		Ban: &telemetry.BanEvent{Scope: "a.com", EntityID: "ent-b1", Identifiers: ids},
	}
	evL1 := telemetry.Event{
		ID: "r4-1-l1", Kind: telemetry.KindLift, Time: t0.Add(2 * time.Minute), Owner: "a.com",
		Lift: &telemetry.LiftEvent{Scope: "a.com", EntityID: "ent-b1", FalsePositive: true},
	}
	evB2 := telemetry.Event{
		ID: "r4-1-b2", Kind: telemetry.KindBan, Time: t0.Add(3 * time.Minute), Owner: "a.com",
		Ban: &telemetry.BanEvent{Scope: "a.com", EntityID: "ent-b2", Identifiers: ids},
	}
	stream := []telemetry.Event{evD, evB1, evL1, evB2}

	lCont, err := adaptive.New(cfg)
	if err != nil {
		t.Fatalf("adaptive.New: %v", err)
	}
	defer lCont.Close()
	for _, ev := range stream {
		lCont.Ingest(ev, "")
	}

	// At +1h: D is paired exclusively with B1 (FP lift -> y=0, weight=2.0); B2 is unpaired.
	t1h := t0.Add(time.Hour)
	off1h := train.BuildRiskDataset(stream, adaptive.RiskDatasetOptionsForConfig(t1h, cfg, nil))
	_, contEvs1h := lCont.ExportWindowEvents(t1h)
	on1h := train.BuildRiskDataset(contEvs1h, lCont.ExportRiskDatasetOptions(t1h))
	if off1h.Positives != 0 || off1h.FalsePositiveLifts != 1 || off1h.UnpairedBans != 1 {
		t.Fatalf("expected offline at +1h to have 0 pos, 1 FP lift, 1 unpaired ban; got %+v", off1h)
	}
	assertExactRiskDatasetParity(t, 401, "round4_1 +1h", off1h, on1h)

	ckptPath := filepath.Join(t.TempDir(), "r4-1.json")
	if err := lCont.SaveCheckpoint(ckptPath); err != nil {
		t.Fatalf("SaveCheckpoint: %v", err)
	}
	lRest, err := adaptive.LoadCheckpoint(ckptPath, cfg)
	if err != nil {
		t.Fatalf("LoadCheckpoint: %v", err)
	}
	defer lRest.Close()

	// At +72h02m: B1 (72h01m > 72h) has aged past PositiveWindow while B2 (71h59m <= 72h) is still live.
	// B2 MUST NOT steal D and reverse its label from y=0 to y=1!
	t72h02m := t0.Add(72*time.Hour + 2*time.Minute)
	off72 := train.BuildRiskDataset(stream, adaptive.RiskDatasetOptionsForConfig(t72h02m, cfg, nil))
	_, contEvs72 := lCont.ExportWindowEvents(t72h02m)
	on72 := train.BuildRiskDataset(contEvs72, lCont.ExportRiskDatasetOptions(t72h02m))
	_, restEvs72 := lRest.ExportWindowEvents(t72h02m)
	rest72 := train.BuildRiskDataset(restEvs72, lRest.ExportRiskDatasetOptions(t72h02m))
	if off72.Positives != 0 || off72.Negatives != 0 || off72.UnpairedBans != 1 {
		t.Fatalf("expected 0 samples and 1 unpaired ban at +72h02m, got offline=%+v", off72)
	}
	assertExactRiskDatasetParity(t, 401, "round4_1 +72h02m continuous", off72, on72)
	assertExactRiskDatasetParity(t, 401, "round4_1 +72h02m restored", off72, rest72)

	// Part B: Policy-lifted B1 (FalsePositive=false) also retains exclusive ownership of D against B2.
	evPolicyLift := telemetry.Event{
		ID: "r4-1-lpol", Kind: telemetry.KindLift, Time: t0.Add(2 * time.Minute), Owner: "a.com",
		Lift: &telemetry.LiftEvent{Scope: "a.com", EntityID: "ent-b1", FalsePositive: false},
	}
	polDS := train.BuildRiskDataset([]telemetry.Event{evD, evB1, evPolicyLift, evB2},
		adaptive.RiskDatasetOptionsForConfig(t1h, cfg, nil))
	if polDS.Positives != 0 || polDS.NeutralizedPolicyLift != 1 || polDS.UnpairedBans != 1 {
		t.Fatalf("policy-lifted B1 failed to retain ownership of trigger D against B2: %+v", polDS)
	}
}

func TestRound4_2_CapacityOverflowTriggerAmbiguityPreventsBothLabelReversalDirections(t *testing.T) {
	t0 := time.Date(2026, 12, 18, 2, 0, 0, 0, time.UTC)
	cfg := adaptive.Config{
		TrainWindow:        24 * time.Hour,
		QuarantineWindow:   24 * time.Hour,
		RiskMaturity:       24 * time.Hour,
		RiskFeedbackWindow: 72 * time.Hour,
		TriggerWindow:      5 * time.Minute,
		MaxFeedbackEvents:  3,
	}
	ids := []telemetry.DigestRef{{Kind: "device", Digest: "r4-ov-dev"}}

	// Part A: Prevent 0 -> 1 reversal when FP-lifted B1 is evicted by overflow while unlifted B2 survives.
	lA, err := adaptive.New(cfg)
	if err != nil {
		t.Fatalf("adaptive.New A: %v", err)
	}
	defer lA.Close()
	lA.Ingest(telemetry.Event{
		ID: "a-d", Kind: telemetry.KindDecision, Time: t0, Owner: "a.com",
		Decision: &telemetry.DecisionEvent{
			DeviceDigest: "r4-ov-dev", Identifiers: ids, Allowed: true,
			Risk: telemetry.RiskFeatures{ProtoTamper: true},
		},
	}, "")
	lA.Ingest(telemetry.Event{
		ID: "a-b1", Kind: telemetry.KindBan, Time: t0.Add(time.Minute), Owner: "a.com",
		Ban: &telemetry.BanEvent{Scope: "a.com", EntityID: "a-e1", Identifiers: ids},
	}, "")
	lA.Ingest(telemetry.Event{
		ID: "a-l1", Kind: telemetry.KindLift, Time: t0.Add(2 * time.Minute), Owner: "a.com",
		Lift: &telemetry.LiftEvent{Scope: "a.com", EntityID: "a-e1", FalsePositive: true},
	}, "")
	repBeforeA := lA.Step(t0.Add(2*time.Minute + 30*time.Second))
	if repBeforeA.Risk.FalsePositiveLifts != 1 || repBeforeA.Risk.TrainPositives+repBeforeA.Risk.ValPositives != 0 {
		t.Fatalf("expected y=0 FP lift before overflow, got %+v", repBeforeA.Risk)
	}
	// B2 arrives at +3m (capturing D), then 2 unrelated lifts evict B1 and L1 while B2 stays in riskRing!
	lA.Ingest(telemetry.Event{
		ID: "a-b2", Kind: telemetry.KindBan, Time: t0.Add(3 * time.Minute), Owner: "a.com",
		Ban: &telemetry.BanEvent{Scope: "a.com", EntityID: "a-e2", Identifiers: ids},
	}, "")
	for i := range 2 {
		lA.Ingest(telemetry.Event{
			ID: fmt.Sprintf("a-fil-%d", i), Kind: telemetry.KindLift,
			Time: t0.Add(4*time.Minute + time.Duration(i)*time.Second), Owner: "a.com",
			Lift: &telemetry.LiftEvent{Scope: "a.com", EntityID: fmt.Sprintf("other-%d", i)},
		}, "")
	}
	ckptA := filepath.Join(t.TempDir(), "r4-2a.json")
	if err := lA.SaveCheckpoint(ckptA); err != nil {
		t.Fatalf("SaveCheckpoint A: %v", err)
	}
	lARest, err := adaptive.LoadCheckpoint(ckptA, cfg)
	if err != nil {
		t.Fatalf("LoadCheckpoint A: %v", err)
	}
	defer lARest.Close()

	for _, checkAt := range []time.Time{t0.Add(10 * time.Minute), t0.Add(25 * time.Hour)} {
		repCont := lA.Step(checkAt)
		repRest := lARest.Step(checkAt)
		if repCont.Risk.TrainPositives+repCont.Risk.ValPositives != 0 ||
			repRest.Risk.TrainPositives+repRest.Risk.ValPositives != 0 {
			t.Fatalf("0 -> 1 label reversal after B1 overflow at %v! cont=%+v rest=%+v",
				checkAt, repCont.Risk, repRest.Risk)
		}
		if repCont.Risk.LossTaintedBans == 0 || repRest.Risk.LossTaintedBans == 0 {
			t.Fatalf("expected surviving B2 to be marked LossTaintedBans, got cont=%+v rest=%+v",
				repCont.Risk, repRest.Risk)
		}
	}

	// Part B: Prevent 1 -> 0 reversal when unlifted B1 is evicted while FP-lifted B2 + L2 survive!
	lB, err := adaptive.New(cfg)
	if err != nil {
		t.Fatalf("adaptive.New B: %v", err)
	}
	defer lB.Close()
	lB.Ingest(telemetry.Event{
		ID: "b-d", Kind: telemetry.KindDecision, Time: t0, Owner: "a.com",
		Decision: &telemetry.DecisionEvent{
			DeviceDigest: "r4-ov-dev", Identifiers: ids, Allowed: true,
			Risk: telemetry.RiskFeatures{CanvasNoise: true},
		},
	}, "")
	lB.Ingest(telemetry.Event{
		ID: "b-b1", Kind: telemetry.KindBan, Time: t0.Add(time.Minute), Owner: "a.com",
		Ban: &telemetry.BanEvent{Scope: "a.com", EntityID: "b-e1", Identifiers: ids},
	}, "")
	repBeforeB := lB.Step(t0.Add(90 * time.Second))
	if repBeforeB.Risk.TrainPositives+repBeforeB.Risk.ValPositives != 1 {
		t.Fatalf("expected y=1 positive before overflow, got %+v", repBeforeB.Risk)
	}
	lB.Ingest(telemetry.Event{
		ID: "b-b2", Kind: telemetry.KindBan, Time: t0.Add(3 * time.Minute), Owner: "a.com",
		Ban: &telemetry.BanEvent{Scope: "a.com", EntityID: "b-e2", Identifiers: ids},
	}, "")
	lB.Ingest(telemetry.Event{
		ID: "b-l2", Kind: telemetry.KindLift, Time: t0.Add(4 * time.Minute), Owner: "a.com",
		Lift: &telemetry.LiftEvent{Scope: "a.com", EntityID: "b-e2", FalsePositive: true},
	}, "")
	// One unrelated lift evicts ONLY B1, leaving B2 and L2 (FalsePositive=true) inside the 3-slot ring!
	lB.Ingest(telemetry.Event{
		ID: "b-fil-0", Kind: telemetry.KindLift, Time: t0.Add(5 * time.Minute), Owner: "a.com",
		Lift: &telemetry.LiftEvent{Scope: "a.com", EntityID: "other-lift"},
	}, "")

	ckptB := filepath.Join(t.TempDir(), "r4-2b.json")
	if err := lB.SaveCheckpoint(ckptB); err != nil {
		t.Fatalf("SaveCheckpoint B: %v", err)
	}
	lBRest, err := adaptive.LoadCheckpoint(ckptB, cfg)
	if err != nil {
		t.Fatalf("LoadCheckpoint B: %v", err)
	}
	defer lBRest.Close()

	repAfterB := lB.Step(t0.Add(10 * time.Minute))
	repAfterBRest := lBRest.Step(t0.Add(10 * time.Minute))
	if repAfterB.Risk.FalsePositiveLifts != 0 || repAfterB.Risk.TrainNegatives+repAfterB.Risk.ValNegatives != 0 ||
		repAfterBRest.Risk.FalsePositiveLifts != 0 || repAfterBRest.Risk.TrainNegatives+repAfterBRest.Risk.ValNegatives != 0 {
		t.Fatalf("1 -> 0 label reversal after B1 overflow! cont=%+v rest=%+v", repAfterB.Risk, repAfterBRest.Risk)
	}
	if repAfterB.Risk.LossTaintedBans != 1 || repAfterBRest.Risk.LossTaintedBans != 1 {
		t.Fatalf("expected B2 to be rejected as LossTaintedBans=1, got cont=%+v rest=%+v",
			repAfterB.Risk, repAfterBRest.Risk)
	}
}

func TestRound4_3_ExternalFeedbackLossBackwardQuarantineProtectsSubsequentDecision(t *testing.T) {
	t0 := time.Date(2026, 12, 18, 4, 0, 0, 0, time.UTC)
	cfg := adaptive.Config{
		TrainWindow:      24 * time.Hour,
		QuarantineWindow: 24 * time.Hour,
		RiskMaturity:     24 * time.Hour,
	}
	ids := []telemetry.DigestRef{{Kind: "device", Digest: "r4-backloss-dev"}}
	banAtT0 := telemetry.Event{
		ID: "dropped-ban", Kind: telemetry.KindBan, Time: t0, Owner: "a.com",
		Ban: &telemetry.BanEvent{
			Scope: "a.com", EntityID: "dropped-ent", Identifiers: ids,
			Trigger: &telemetry.RiskFeatures{ProtoTamper: true},
		},
	}
	decAt1h := telemetry.Event{
		ID: "dec-1h", Kind: telemetry.KindDecision, Time: t0.Add(time.Hour), Owner: "a.com",
		Decision: &telemetry.DecisionEvent{DeviceDigest: "r4-backloss-dev", Identifiers: ids, Allowed: true},
	}

	evalAt := t0.Add(26 * time.Hour)
	// Full offline replay (where banAtT0 was not dropped) quarantines decAt1h (0 negatives).
	offDS := train.BuildRiskDataset([]telemetry.Event{banAtT0, decAt1h},
		adaptive.RiskDatasetOptionsForConfig(evalAt, cfg, nil))
	if offDS.Negatives != 0 || offDS.QuarantinedDecisions != 1 {
		t.Fatalf("expected offline replay to quarantine T0+1h decision, got %+v", offDS)
	}

	// Online learner suffered external FeedbackLoss at T0 (dropping banAtT0) and ingested decAt1h.
	l, err := adaptive.New(cfg)
	if err != nil {
		t.Fatalf("adaptive.New: %v", err)
	}
	defer l.Close()
	l.RecordFeedbackLoss(telemetry.TimeRange{Start: t0, End: t0})
	l.Ingest(decAt1h, "")

	rep := l.Step(evalAt)
	if rep.Risk.TrainNegatives+rep.Risk.ValNegatives != 0 || rep.Risk.LossTaintedDecisions != 1 {
		t.Fatalf("FeedbackLoss at T0 failed to backward-quarantine T0+1h decision! got %+v", rep.Risk)
	}
}

func TestRound4_4_TriggerWindowWiderThanQuarantineProtectsEvictedTriggerDecision(t *testing.T) {
	t0 := time.Date(2026, 12, 18, 6, 0, 0, 0, time.UTC)
	cfg := adaptive.Config{
		TrainWindow:       24 * time.Hour,
		TriggerWindow:     5 * time.Minute,
		RiskMaturity:      time.Minute,
		QuarantineWindow:  time.Minute,
		MaxFeedbackEvents: 1,
	}
	l, err := adaptive.New(cfg)
	if err != nil {
		t.Fatalf("adaptive.New: %v", err)
	}
	defer l.Close()

	ids := []telemetry.DigestRef{{Kind: "device", Digest: "r4-wide-trig-dev"}}
	// D at T0 triggers Ban at T0 + 2m (2m <= 5m TriggerWindow, 2m > 1m QuarantineWindow).
	l.Ingest(telemetry.Event{
		ID: "wt-d", Kind: telemetry.KindDecision, Time: t0, Owner: "a.com",
		Decision: &telemetry.DecisionEvent{
			DeviceDigest: "r4-wide-trig-dev", Identifiers: ids, Allowed: true,
			Risk: telemetry.RiskFeatures{BotCadence: true},
		},
	}, "")
	l.Ingest(telemetry.Event{
		ID: "wt-b1", Kind: telemetry.KindBan, Time: t0.Add(2 * time.Minute), Owner: "a.com",
		Ban: &telemetry.BanEvent{Scope: "a.com", EntityID: "wt-e1", Identifiers: ids},
	}, "")
	if rep0 := l.Step(t0.Add(2*time.Minute + 10*time.Second)); rep0.Risk.TrainPositives+rep0.Risk.ValPositives != 1 {
		t.Fatalf("expected 1 positive before eviction, got %+v", rep0.Risk)
	}

	// Evict wt-b1 with an unrelated ban at T0 + 3m.
	other := []telemetry.DigestRef{{Kind: "device", Digest: "other-dev"}}
	l.Ingest(telemetry.Event{
		ID: "wt-b2", Kind: telemetry.KindBan, Time: t0.Add(3 * time.Minute), Owner: "a.com",
		Ban: &telemetry.BanEvent{
			Scope: "a.com", EntityID: "wt-e2", Identifiers: other,
			Trigger: &telemetry.RiskFeatures{ProtoTamper: true},
		},
	}, "")

	rep := l.Step(t0.Add(4 * time.Minute))
	if rep.Risk.TrainNegatives+rep.Risk.ValNegatives != 0 || rep.Risk.LossTaintedDecisions != 1 {
		t.Fatalf("malicious trigger D turned into benign negative when TriggerWindow > QuarantineWindow! got %+v", rep.Risk)
	}
}

func TestRound4_5_ConcurrentBlockModelDigestDuringAttachEngineNeverLost(t *testing.T) {
	base := fingerprint.DefaultBrowserProfile()
	mA, err := infer.NewMatcher(infer.MatcherModel{
		Profile: *base,
		Weights: [infer.MatcherDim]float64{4.0, 2.0, 1.0, 0.2, -3.0, 0.2},
		Bias:    -2.1,
		Learned: true,
	})
	if err != nil {
		t.Fatalf("NewMatcher: %v", err)
	}
	rA, err := infer.NewRiskScorer(infer.RiskModel{
		Weights: [infer.RiskDim]float64{2, 2, 1, 0.5, 0.2, 0.2, 1, 2, 1, 2, 1, 1, 1},
		Bias:    -2.4,
		Learned: true,
	})
	if err != nil {
		t.Fatalf("NewRiskScorer: %v", err)
	}

	for iter := range 64 {
		l0, err := adaptive.New(adaptive.Config{
			BaseProfile: base,
			BaseMatcher: mA,
			BaseRisk:    rA,
		})
		if err != nil {
			t.Fatalf("adaptive.New l0: %v", err)
		}
		cp := l0.Checkpoint()
		_ = l0.Close()

		l, err := adaptive.FromCheckpoint(cp, adaptive.Config{})
		if err != nil {
			t.Fatalf("FromCheckpoint: %v", err)
		}
		eng, err := opentivec.NewEngine(opentivec.Config{
			Secret: fmt.Sprintf("attach-race-%d", iter),
			Store:  memory.New(),
		})
		if err != nil {
			t.Fatalf("NewEngine: %v", err)
		}

		start := make(chan struct{})
		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			<-start
			if aerr := l.AttachEngine(eng); aerr != nil {
				t.Errorf("iter %d AttachEngine: %v", iter, aerr)
			}
		}()
		go func() {
			defer wg.Done()
			<-start
			l.BlockModelDigest(mA.Digest())
			l.BlockModelDigest(rA.Digest())
		}()
		close(start)
		wg.Wait()

		snap := eng.Models()
		if snap.Matcher != nil || snap.MatcherDigest == mA.Digest() ||
			snap.RiskScorer != nil || snap.RiskDigest == rA.Digest() {
			t.Fatalf("iter %d: blocked model leaked onto Engine during concurrent AttachEngine: %+v", iter, snap)
		}
		if !eng.IsModelBlocked(mA.Digest()) || !eng.IsModelBlocked(rA.Digest()) {
			t.Fatalf("iter %d: BlockModelDigest lost on Engine! blocked=%v", iter, eng.BlockedModelDigests())
		}
		afterCP := l.Checkpoint()
		if !slices.Contains(afterCP.BlockedDigests, mA.Digest()) ||
			!slices.Contains(afterCP.BlockedDigests, rA.Digest()) ||
			afterCP.ActiveMatcher != nil || afterCP.ActiveRisk != nil {
			t.Fatalf("iter %d: Checkpoint lost blocklist or retained blocked active model: %+v", iter, afterCP)
		}
		_ = l.Close()
	}
}

func TestRound4_6_WrappedFingerprintMatcherRejectedAndSingleExecutingIdentity(t *testing.T) {
	base := fingerprint.DefaultBrowserProfile()
	modelA, _ := infer.NewMatcher(infer.MatcherModel{
		Profile:        *base,
		FeatureWeights: map[string]float64{"gl": 2.9},
		Learned:        false,
	})
	modelB, _ := infer.NewMatcher(infer.MatcherModel{
		Profile:        *base,
		FeatureWeights: map[string]float64{"pf": 0.05, "cv": 0.05, "sc": 0.05, "sa": 0.05, "cd": 0.05, "lg": 0.05, "tp": 0.05},
		Learned:        false,
	})

	// 1. Wrapped interface dual-identity configuration MUST be rejected.
	if _, err := opentivec.NewEngine(opentivec.Config{
		Secret:             "wrap-dual-secret",
		Store:              memory.New(),
		Matcher:            modelA,
		FingerprintMatcher: wrappedTestMatcher{modelB},
	}); err == nil {
		t.Fatal("expected NewEngine to reject wrapped FingerprintMatcher paired with Matcher")
	}
	if _, err := opentivec.NewEngine(opentivec.Config{
		Secret:             "wrap-only-secret",
		Store:              memory.New(),
		FingerprintMatcher: wrappedTestMatcher{modelB},
	}); err == nil {
		t.Fatal("expected NewEngine to reject arbitrary wrapped FingerprintMatcher implementation")
	}

	// 2. Profile threshold conflict between FingerprintProfile and Matcher MUST be rejected at NewEngine.
	strictProf := fingerprint.DefaultBrowserProfile()
	strictProf.SameThreshold = 0.95
	if _, err := opentivec.NewEngine(opentivec.Config{
		Secret:             "threshold-conflict-secret",
		Store:              memory.New(),
		FingerprintProfile: strictProf,
		Matcher:            modelA,
	}); !errors.Is(err, opentivec.ErrIncompatibleProfile) {
		t.Fatalf("expected ErrIncompatibleProfile on SameThreshold mismatch, got %v", err)
	}

	// 3. Valid Engine executes strictly one Matcher identity and evicts it atomically on BlockModelDigests.
	eng, err := opentivec.NewEngine(opentivec.Config{
		Secret:  "single-identity-secret",
		Store:   memory.New(),
		Matcher: modelB,
	})
	if err != nil {
		t.Fatalf("NewEngine valid: %v", err)
	}
	fp1 := makeScopedFP("id-dev", nil)
	fp2 := makeScopedFP("id-dev", map[string]string{
		"pf": "1", "cv": "2", "sc": "3", "sa": "4", "cd": "5", "lg": "6", "tp": "7",
	})
	if !eng.Models().FingerprintMatcher().Same(fp1, fp2) {
		t.Fatal("expected modelB to match probe pair before block")
	}
	eng.BlockModelDigests(modelB.Digest())
	if eng.Models().Matcher != nil || eng.Models().FingerprintMatcher().Same(fp1, fp2) {
		t.Fatal("blocked modelB continued executing through FingerprintMatcher()!")
	}
}

func TestRound4_7_CustomThresholdProfileSelfRestoresAcrossCheckpoint(t *testing.T) {
	customProf := &fingerprint.Profile{SameThreshold: 0.95}

	eng1, err := opentivec.NewEngine(opentivec.Config{
		Secret:             "prof-095-secret",
		Store:              memory.New(),
		FingerprintMatcher: customProf,
	})
	if err != nil {
		t.Fatalf("NewEngine 1: %v", err)
	}
	if math.Abs(eng1.FingerprintProfile().SameThreshold-0.95) > 1e-12 {
		t.Fatalf("expected Engine base profile SameThreshold=0.95, got %v", eng1.FingerprintProfile().SameThreshold)
	}

	l1, err := adaptive.Attach(eng1, adaptive.Config{})
	if err != nil {
		t.Fatalf("Attach 1: %v", err)
	}
	ckptPath := filepath.Join(t.TempDir(), "prof-095-ckpt.json")
	if err := l1.SaveCheckpoint(ckptPath); err != nil {
		t.Fatalf("SaveCheckpoint: %v", err)
	}
	_ = l1.Close()

	l2, err := adaptive.LoadCheckpoint(ckptPath, adaptive.Config{})
	if err != nil {
		t.Fatalf("LoadCheckpoint failed on self-saved custom-threshold profile: %v", err)
	}
	defer l2.Close()
	if math.Abs(l2.MatcherModel().Profile.SameThreshold-0.95) > 1e-12 {
		t.Fatalf("expected restored Learner SameThreshold=0.95, got %v", l2.MatcherModel().Profile.SameThreshold)
	}

	eng2, err := opentivec.NewEngine(opentivec.Config{
		Secret:             "prof-095-secret",
		Store:              memory.New(),
		FingerprintProfile: customProf,
	})
	if err != nil {
		t.Fatalf("NewEngine 2: %v", err)
	}
	if err := l2.AttachEngine(eng2); err != nil {
		t.Fatalf("AttachEngine 2: %v", err)
	}
}

func TestRound4_8_EvictedBanStrongIdentifierBridgePreservesEntitySplitIsolation(t *testing.T) {
	t0 := time.Date(2026, 12, 18, 8, 0, 0, 0, time.UTC)
	seed := uint64(20261218)
	var chosenDev, chosenSubj string
	for i := range 500 {
		d := fmt.Sprintf("banbr-dev-%03d", i)
		s := fmt.Sprintf("banbr-sub-%03d", i)
		dsD := train.BuildRiskDataset([]telemetry.Event{{
			ID: "d", Kind: telemetry.KindDecision, Time: t0, Owner: "a.com",
			Decision: &telemetry.DecisionEvent{DeviceDigest: d, Identifiers: []telemetry.DigestRef{{Kind: "device", Digest: d}}, Allowed: true},
		}}, train.RiskDatasetOptions{})
		_, vD := train.SplitRiskDatasetByEntity(dsD, 0.25, seed)
		dsS := train.BuildRiskDataset([]telemetry.Event{{
			ID: "s", Kind: telemetry.KindDecision, Time: t0, Owner: "a.com",
			Decision: &telemetry.DecisionEvent{Identifiers: []telemetry.DigestRef{{Kind: "subject", Digest: s}}, Allowed: true},
		}}, train.RiskDatasetOptions{})
		_, vS := train.SplitRiskDatasetByEntity(dsS, 0.25, seed)
		if vD.Negatives != vS.Negatives {
			chosenDev, chosenSubj = d, s
			break
		}
	}
	if chosenDev == "" {
		t.Fatal("failed to construct opposite-split (device, subject) pair")
	}

	cfg := adaptive.Config{
		TrainWindow:        24 * time.Hour,
		QuarantineWindow:   24 * time.Hour,
		RiskMaturity:       24 * time.Hour,
		RiskFeedbackWindow: 72 * time.Hour,
		MaxFeedbackEvents:  1,
		ValidationRatio:    0.25,
		SplitSeed:          seed,
	}
	l, err := adaptive.New(cfg)
	if err != nil {
		t.Fatalf("adaptive.New: %v", err)
	}
	defer l.Close()

	// Two clean decisions at T0 and T0+1m carrying only device and only subject respectively.
	l.Ingest(telemetry.Event{
		ID: "eb-d1", Kind: telemetry.KindDecision, Time: t0, Owner: "a.com",
		Decision: &telemetry.DecisionEvent{
			DeviceDigest: chosenDev,
			Identifiers:  []telemetry.DigestRef{{Kind: "device", Digest: chosenDev}},
			Allowed:      true,
		},
	}, "")
	l.Ingest(telemetry.Event{
		ID: "eb-d2", Kind: telemetry.KindDecision, Time: t0.Add(time.Minute), Owner: "a.com",
		Decision: &telemetry.DecisionEvent{
			Identifiers: []telemetry.DigestRef{{Kind: "subject", Digest: chosenSubj}},
			Allowed:     true,
		},
	}, "")

	// Bridging Ban at T0 + 30h (outside 24h quarantine of T0!) links chosenDev <-> chosenSubj,
	// and is then evicted from riskRing by an unrelated Ban at T0 + 30h01m!
	l.Ingest(telemetry.Event{
		ID: "eb-bridge-ban", Kind: telemetry.KindBan, Time: t0.Add(30 * time.Hour), Owner: "a.com",
		Ban: &telemetry.BanEvent{
			Scope:    "a.com",
			EntityID: "eb-ent",
			Identifiers: []telemetry.DigestRef{
				{Kind: "device", Digest: chosenDev},
				{Kind: "subject", Digest: chosenSubj},
			},
			Trigger: &telemetry.RiskFeatures{ProtoTamper: true},
		},
	}, "")
	l.Ingest(telemetry.Event{
		ID: "eb-evictor", Kind: telemetry.KindBan, Time: t0.Add(30*time.Hour + time.Minute), Owner: "a.com",
		Ban: &telemetry.BanEvent{
			Scope:       "a.com",
			EntityID:    "eb-other",
			Identifiers: []telemetry.DigestRef{{Kind: "device", Digest: "other-dev"}},
			Trigger:     &telemetry.RiskFeatures{CanvasNoise: true},
		},
	}, "")

	evalAt := t0.Add(31 * time.Hour)
	rep := l.Step(evalAt)
	if rep.Risk.TrainNegatives+rep.Risk.ValNegatives != 2 {
		t.Fatalf("expected 2 mature clean negatives outside 24h quarantine, got %+v", rep.Risk)
	}
	if rep.Risk.TrainNegatives != 0 && rep.Risk.ValNegatives != 0 {
		t.Fatalf("evicted bridging Ban caused cross-split entity leakage! train=%d val=%d",
			rep.Risk.TrainNegatives, rep.Risk.ValNegatives)
	}
}

func TestRound4_9_ThirtyThreeConcurrentBansOnSameEntityRetainAll33PairsAt49h(t *testing.T) {
	t0 := time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)
	cfg := adaptive.Config{
		TrainWindow:        24 * time.Hour,
		QuarantineWindow:   24 * time.Hour,
		RiskMaturity:       24 * time.Hour,
		RiskFeedbackWindow: 72 * time.Hour,
		TriggerWindow:      5 * time.Minute,
	}
	sameID := []telemetry.DigestRef{{Kind: "device", Digest: "r4-33bans-dev"}}

	const count = 33
	decs := make([]telemetry.Event, count)
	bans := make([]telemetry.Event, count)
	for i := range count {
		decs[i] = telemetry.Event{
			ID: fmt.Sprintf("d33-%02d", i), Kind: telemetry.KindDecision,
			Time: t0.Add(time.Duration(i+1) * time.Second), Owner: "a.com",
			Decision: &telemetry.DecisionEvent{
				DeviceDigest: "r4-33bans-dev", Identifiers: sameID, Allowed: true,
				Risk: telemetry.RiskFeatures{ChurnCount: i + 1, ProtoTamper: i%2 == 0},
			},
		}
		bans[i] = telemetry.Event{
			ID: fmt.Sprintf("b33-%02d", i), Kind: telemetry.KindBan,
			Time: t0.Add(time.Minute + time.Duration(i+1)*time.Second), Owner: "a.com",
			Ban: &telemetry.BanEvent{
				Scope: "a.com", EntityID: fmt.Sprintf("e33-%02d", i), Identifiers: sameID,
			},
		}
	}

	var canonical []telemetry.Event
	canonical = append(canonical, decs...)
	canonical = append(canonical, bans...)

	orders := []struct {
		name   string
		events func() []telemetry.Event
	}{
		{
			name: "decisions_then_bans",
			events: func() []telemetry.Event {
				return slices.Clone(canonical)
			},
		},
		{
			name: "bans_then_decisions_ascending",
			events: func() []telemetry.Event {
				out := make([]telemetry.Event, 0, len(canonical))
				out = append(out, bans...)
				out = append(out, decs...)
				return out
			},
		},
		{
			name: "bans_then_decisions_descending",
			events: func() []telemetry.Event {
				out := make([]telemetry.Event, 0, len(canonical))
				out = append(out, bans...)
				for i := len(decs) - 1; i >= 0; i-- {
					out = append(out, decs[i])
				}
				return out
			},
		},
	}

	eval49h := t0.Add(49 * time.Hour)
	offDS := train.BuildRiskDataset(canonical, adaptive.RiskDatasetOptionsForConfig(eval49h, cfg, nil))
	if offDS.Positives != count || offDS.UnpairedBans != 0 {
		t.Fatalf("expected offline 33 positives and 0 unpaired bans at 49h, got %+v", offDS)
	}

	for idx, ord := range orders {
		lCont, err := adaptive.New(cfg)
		if err != nil {
			t.Fatalf("%s New: %v", ord.name, err)
		}
		for _, ev := range ord.events() {
			lCont.Ingest(ev, "")
		}
		// Verify per-ban candidate list stays bounded at <= 32 while union retains all 33.
		cpMid := lCont.Checkpoint()
		for _, re := range cpMid.Window.RiskEntries {
			if len(re.Candidates) > 32 {
				t.Fatalf("%s: expected per-ban Candidates <= 32, got %d", ord.name, len(re.Candidates))
			}
		}
		ckptPath := filepath.Join(t.TempDir(), fmt.Sprintf("r4-9-%d.json", idx))
		if err := lCont.SaveCheckpoint(ckptPath); err != nil {
			t.Fatalf("%s SaveCheckpoint: %v", ord.name, err)
		}
		lRest, err := adaptive.LoadCheckpoint(ckptPath, cfg)
		if err != nil {
			t.Fatalf("%s LoadCheckpoint: %v", ord.name, err)
		}

		_, contEvs := lCont.ExportWindowEvents(eval49h)
		contDS := train.BuildRiskDataset(contEvs, lCont.ExportRiskDatasetOptions(eval49h))
		_, restEvs := lRest.ExportWindowEvents(eval49h)
		restDS := train.BuildRiskDataset(restEvs, lRest.ExportRiskDatasetOptions(eval49h))

		assertExactRiskDatasetParity(t, uint64(4090+idx), ord.name+" continuous@49h", offDS, contDS)
		assertExactRiskDatasetParity(t, uint64(4090+idx), ord.name+" restored@49h", offDS, restDS)

		_ = lCont.Close()
		_ = lRest.Close()
	}
}

func TestRound4_10_LateBan71h59mWith72h03mTriggerAndFullDedupRingCheckpointEquivalence(t *testing.T) {
	t0 := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	cfg := adaptive.Config{} // Default 72h RiskFeedbackWindow, 5m TriggerWindow, 65536 SeenKeys

	// Part A: Decision at T0; Step runs at T0 + 72h03m (D age = 72h03m > 72h, <= 72h05m!);
	// then late Ban (timestamp T0 + 4m, age = 71h59m <= 72h) arrives!
	ids := []telemetry.DigestRef{{Kind: "device", Digest: "r4-late72-dev"}}
	evD := telemetry.Event{
		ID: "r4-10-d", Kind: telemetry.KindDecision, Time: t0, Owner: "a.com",
		Decision: &telemetry.DecisionEvent{
			DeviceDigest: "r4-late72-dev", Identifiers: ids, Allowed: true,
			Risk: telemetry.RiskFeatures{ProtoTamper: true, HeaderMismatch: true},
		},
	}
	evLateBan := telemetry.Event{
		ID: "r4-10-b", Kind: telemetry.KindBan, Time: t0.Add(4 * time.Minute), Owner: "a.com",
		Ban: &telemetry.BanEvent{Scope: "a.com", EntityID: "r4-10-ent", Identifiers: ids},
	}

	lA, err := adaptive.New(cfg)
	if err != nil {
		t.Fatalf("adaptive.New A: %v", err)
	}
	defer lA.Close()
	lA.Ingest(evD, "")

	eval72h03m := t0.Add(72*time.Hour + 3*time.Minute)
	// Trigger compaction at 72h03m BEFORE late ban arrives!
	_ = lA.Step(eval72h03m)

	ckptA := filepath.Join(t.TempDir(), "r4-10a.json")
	if err := lA.SaveCheckpoint(ckptA); err != nil {
		t.Fatalf("SaveCheckpoint A: %v", err)
	}
	lARest, err := adaptive.LoadCheckpoint(ckptA, cfg)
	if err != nil {
		t.Fatalf("LoadCheckpoint A: %v", err)
	}
	defer lARest.Close()

	lA.Ingest(evLateBan, "")
	lARest.Ingest(evLateBan, "")

	offDSA := train.BuildRiskDataset([]telemetry.Event{evD, evLateBan},
		adaptive.RiskDatasetOptionsForConfig(eval72h03m, cfg, nil))
	if offDSA.Positives != 1 {
		t.Fatalf("expected offline 1 positive at 72h03m, got %+v", offDSA)
	}
	_, contEvsA := lA.ExportWindowEvents(eval72h03m)
	onDSA := train.BuildRiskDataset(contEvsA, lA.ExportRiskDatasetOptions(eval72h03m))
	_, restEvsA := lARest.ExportWindowEvents(eval72h03m)
	restDSA := train.BuildRiskDataset(restEvsA, lARest.ExportRiskDatasetOptions(eval72h03m))
	assertExactRiskDatasetParity(t, 4101, "round4_10a continuous", offDSA, onDSA)
	assertExactRiskDatasetParity(t, 4101, "round4_10a restored", offDSA, restDSA)

	// Part B: Fill the entire 65,536-slot SeenKeys ring AFTER resident decision E0 so E0's key
	// is evicted from seenSet while E0 remains resident in decisionReservoir. Checkpoint restore
	// MUST NOT re-mark E0 and evict the oldest live key K1 from seenSet!
	lContB, err := adaptive.New(cfg)
	if err != nil {
		t.Fatalf("adaptive.New B: %v", err)
	}
	defer lContB.Close()

	e0 := telemetry.Event{
		ID: "resident-e0", Kind: telemetry.KindDecision, Time: t0, Owner: "a.com",
		Decision: &telemetry.DecisionEvent{
			DeviceDigest: "e0-dev",
			Identifiers:  []telemetry.DigestRef{{Kind: "device", Digest: "e0-dev"}},
			Allowed:      true,
		},
	}
	lContB.Ingest(e0, "")

	// Push exactly 65,536 distinct events: k=0 ("dup-k1") is now the oldest key in seenSet!
	k1 := telemetry.Event{
		ID: "dup-k1", Kind: telemetry.KindDecision, Time: t0.Add(time.Second), Owner: "a.com",
		Decision: &telemetry.DecisionEvent{
			DeviceDigest: "k1-dev",
			Identifiers:  []telemetry.DigestRef{{Kind: "device", Digest: "k1-dev"}},
			Allowed:      true,
		},
	}
	lContB.Ingest(k1, "")
	fp := makeScopedFP("seen-wrap", nil)
	for i := 1; i < 65536; i++ {
		lContB.Ingest(telemetry.Event{
			ID: fmt.Sprintf("wrap-f-%d", i), Kind: telemetry.KindFinger,
			Time: t0.Add(2*time.Second + time.Duration(i)*time.Millisecond), Owner: "a.com",
			Finger: &telemetry.FingerEvent{
				DeviceDigest: "f-dev", TokenDigest: "f-tok", Source: "cookie", Features: fp,
			},
		}, "")
	}

	ckptB := filepath.Join(t.TempDir(), "r4-10b.json")
	if err := lContB.SaveCheckpoint(ckptB); err != nil {
		t.Fatalf("SaveCheckpoint B: %v", err)
	}
	lRestB, err := adaptive.LoadCheckpoint(ckptB, cfg)
	if err != nil {
		t.Fatalf("LoadCheckpoint B: %v", err)
	}
	defer lRestB.Close()

	// Replay k1 with a later timestamp (simulating duplicate delivery with altered envelope or replay):
	// since ID == "dup-k1" is still in seenSet, BOTH lContB and lRestB MUST reject it as a duplicate!
	k1Replay := k1
	k1Replay.Time = t0.Add(30 * time.Hour)
	lContB.Ingest(k1Replay, "")
	lRestB.Ingest(k1Replay, "")

	if lContB.Stats().DuplicateEvents != 1 || lRestB.Stats().DuplicateEvents != 1 {
		t.Fatalf("SeenKeys ring diverged across Checkpoint restore! cont=%+v rest=%+v",
			lContB.Stats(), lRestB.Stats())
	}
	eval25h := t0.Add(25 * time.Hour)
	repContB := lContB.Step(eval25h)
	repRestB := lRestB.Step(eval25h)
	if repContB.Risk != repRestB.Risk {
		t.Fatalf("post-checkpoint duplicate replay caused Risk step divergence: cont=%+v rest=%+v",
			repContB.Risk, repRestB.Risk)
	}
}

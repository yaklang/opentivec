package opentivec_test

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/yaklang/opentivec"
	"github.com/yaklang/opentivec/fingerprint"
	"github.com/yaklang/opentivec/infer"
	"github.com/yaklang/opentivec/middleware"
	"github.com/yaklang/opentivec/store/memory"
	"github.com/yaklang/opentivec/telemetry"
)

func rawReportPayload(seed string, overrides map[string]string) string {
	codes := make([]string, 0, len(fingerprint.Weights))
	for code := range fingerprint.Weights {
		codes = append(codes, code)
	}
	// Sort codes so feature digests are deterministic across calls.
	for i := 0; i < len(codes); i++ {
		for j := i + 1; j < len(codes); j++ {
			if codes[j] < codes[i] {
				codes[i], codes[j] = codes[j], codes[i]
			}
		}
	}
	parts := make([]string, 0, len(codes))
	for i, code := range codes {
		idx := i + 1
		val := fmt.Sprintf("%02x%06x", idx, len(seed)*17+idx)
		if ov, ok := overrides[code]; ok {
			val = ov
		}
		parts = append(parts, code+":"+val)
	}
	return fmt.Sprintf(`{"type":"finger","data":{"f":%q}}`, strings.Join(parts, ","))
}

func postFingerReport(t *testing.T, handler http.Handler, host, user, payload string, cookie *http.Cookie) *http.Cookie {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "http://"+host+"/otv/report", strings.NewReader(payload))
	req.Header.Set("Content-Type", "application/json")
	if user != "" {
		req.Header.Set("X-Verified-User", user)
	}
	if cookie != nil {
		req.AddCookie(cookie)
	}
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("report status = %d, want 200", rec.Code)
	}
	cookies := rec.Result().Cookies()
	if len(cookies) == 0 {
		return cookie
	}
	return cookies[0]
}

func TestMultiRecoveryCounterexamplesAndBaselineIsolation(t *testing.T) {
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	st := memory.New()
	secret := "test-secret-for-multi-recovery"

	eng, err := opentivec.NewEngine(opentivec.Config{
		Secret:          secret,
		Store:           st,
		SubjectResolver: func(r *http.Request) string { return r.Header.Get("X-Verified-User") },
		Now:             func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	otv := middleware.New(eng)
	mux := http.NewServeMux()
	otv.Mount(mux)
	mux.HandleFunc("/app", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	srv := otv.Middleware(mux)

	// T1: Device A registers fresh fingerprint and links to verified user "alice".
	payloadA := rawReportPayload("machineA", nil)
	cookieA := postFingerReport(t, srv, "example.com", "alice", payloadA, nil)
	if cookieA == nil {
		t.Fatal("expected cookieA to be issued")
	}
	claimsA, ok := opentivec.OpenDeviceTokenClaims(secret, "example.com", cookieA.Value, opentivec.DefaultDeviceLifetime, now)
	if !ok {
		t.Fatal("expected claimsA to open")
	}
	reqEvalA := httptest.NewRequest(http.MethodGet, "http://example.com/app", nil)
	reqEvalA.Header.Set("X-Verified-User", "alice")
	reqEvalA.AddCookie(cookieA)
	if dec, err := eng.Evaluate(httptest.NewRecorder(), reqEvalA); err != nil || !dec.Allowed {
		t.Fatalf("Evaluate A: dec=%+v err=%v", dec, err)
	}

	// T2 (Counterexample 1): Clients B and C both recover A's identity in the EXACT SAME second.
	now = now.Add(10 * time.Minute)
	payloadB := rawReportPayload("machineA", map[string]string{"sc": "11112222", "sa": "33334444"})
	payloadC := rawReportPayload("machineA", map[string]string{"sc": "55556666", "sa": "77778888"})

	cookieB := postFingerReport(t, srv, "example.com", "alice", payloadB, nil)
	cookieC := postFingerReport(t, srv, "example.com", "alice", payloadC, nil)
	if cookieB.Value == cookieC.Value {
		t.Fatal("same-second recoveries B and C must receive distinct signed tokens")
	}
	claimsB, okB := opentivec.OpenDeviceTokenClaims(secret, "example.com", cookieB.Value, opentivec.DefaultDeviceLifetime, now)
	claimsC, okC := opentivec.OpenDeviceTokenClaims(secret, "example.com", cookieC.Value, opentivec.DefaultDeviceLifetime, now)
	if !okB || !okC || claimsB.DeviceID != claimsA.DeviceID || claimsC.DeviceID != claimsA.DeviceID {
		t.Fatalf("expected B and C to recover A's deviceID, got B=%+v C=%+v", claimsB, claimsC)
	}
	if claimsB.TokenID == claimsC.TokenID {
		t.Fatalf("expected distinct TokenIDs for B and C, got %q", claimsB.TokenID)
	}

	// Counterexample 2: Without A returning, B accesses again -> proves B is still live while C recovered after B -> C splits!
	now = now.Add(2 * time.Second)
	cookieB2 := postFingerReport(t, srv, "example.com", "alice", payloadB, cookieB)
	claimsB2, _ := opentivec.OpenDeviceTokenClaims(secret, "example.com", cookieB2.Value, opentivec.DefaultDeviceLifetime, now)
	if claimsB2.DeviceID != claimsA.DeviceID {
		t.Fatalf("expected B to remain unsplit before A returns, got %q", claimsB2.DeviceID)
	}

	now = now.Add(2 * time.Second)
	cookieCSplit := postFingerReport(t, srv, "example.com", "alice", payloadC, cookieC)
	claimsCSplit, _ := opentivec.OpenDeviceTokenClaims(secret, "example.com", cookieCSplit.Value, opentivec.DefaultDeviceLifetime, now)
	if claimsCSplit.DeviceID == claimsA.DeviceID {
		t.Fatal("expected contending recovery C to split into a new device ID after B stayed active")
	}

	// Now original A returns -> B is also marked conflicted and splits into its own distinct device ID!
	now = now.Add(2 * time.Second)
	_ = postFingerReport(t, srv, "example.com", "alice", payloadA, cookieA)

	now = now.Add(2 * time.Second)
	cookieBSplit := postFingerReport(t, srv, "example.com", "alice", payloadB, cookieB)
	claimsBSplit, _ := opentivec.OpenDeviceTokenClaims(secret, "example.com", cookieBSplit.Value, opentivec.DefaultDeviceLifetime, now)
	if claimsBSplit.DeviceID == claimsA.DeviceID || claimsBSplit.DeviceID == claimsCSplit.DeviceID {
		t.Fatalf("expected B to split into a distinct device ID (A=%q B=%q C=%q)", claimsA.DeviceID, claimsBSplit.DeviceID, claimsCSplit.DeviceID)
	}

	// Counterexample 3: Changing DeviceLifetime from 30d to 29d preserves exact IssuedAt on existing tokens.
	eng29, err := opentivec.NewEngine(opentivec.Config{
		Secret:         secret,
		Store:          st,
		DeviceLifetime: 29 * 24 * time.Hour,
		Now:            func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewEngine 29d: %v", err)
	}
	req29 := httptest.NewRequest(http.MethodGet, "http://example.com/app", nil)
	req29.AddCookie(cookieA)
	dec29, err := eng29.Evaluate(httptest.NewRecorder(), req29)
	if err != nil || !dec29.DeviceIssued.Equal(claimsA.IssuedAt) {
		t.Fatalf("expected DeviceIssued %v under 29d config, got %v (err=%v)", claimsA.IssuedAt, dec29.DeviceIssued, err)
	}
}

func TestTwinSplitTelemetryReplayAndMatcherAuthority(t *testing.T) {
	now := time.Date(2026, 12, 13, 15, 0, 0, 0, time.UTC)
	st := memory.New()
	secret := "test-secret-for-telemetry-replay"
	var logBuf bytes.Buffer
	sink := telemetry.NewJSONLWriter(&logBuf)

	customProfile := fingerprint.DefaultBrowserProfile().WithFeatures(map[string]int{"xp": 3})
	matcher, err := infer.NewMatcher(infer.MatcherModel{
		Version: infer.CurrentMatcherModelVersion,
		Profile: *customProfile,
		Learned: false,
	})
	if err != nil {
		t.Fatalf("infer.NewMatcher: %v", err)
	}

	// Conflicting explicit FingerprintProfile and Matcher.Profile must fail fast.
	if _, err := opentivec.NewEngine(opentivec.Config{
		Secret:             secret,
		Store:              st,
		Matcher:            matcher,
		FingerprintProfile: fingerprint.DefaultBrowserProfile(),
	}); err == nil {
		t.Fatal("expected NewEngine to reject conflicting FingerprintProfile and Matcher.Profile")
	}

	// Omitting FingerprintProfile adopts Matcher.Profile() as single source of truth.
	eng, err := opentivec.NewEngine(opentivec.Config{
		Secret:          secret,
		Store:           st,
		Matcher:         matcher,
		Telemetry:       sink,
		SubjectResolver: func(r *http.Request) string { return r.Header.Get("X-Verified-User") },
		Now:             func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewEngine with Matcher: %v", err)
	}
	if _, hasXP := eng.FingerprintProfile().Weights["xp"]; !hasXP {
		t.Fatal("expected Engine to adopt custom feature xp from Matcher.Profile()")
	}

	otv := middleware.New(eng)
	mux := http.NewServeMux()
	otv.Mount(mux)
	mux.HandleFunc("/app", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	srv := otv.Middleware(mux)

	// T1: Device A reports fresh fingerprint and links to "bob".
	payloadA := rawReportPayload("devA", map[string]string{"sc": "aaaaaaaa"})
	cookieA := postFingerReport(t, srv, "example.com", "bob", payloadA, nil)
	reqEvalA := httptest.NewRequest(http.MethodGet, "http://example.com/app", nil)
	reqEvalA.Header.Set("X-Verified-User", "bob")
	reqEvalA.AddCookie(cookieA)
	_, _ = eng.Evaluate(httptest.NewRecorder(), reqEvalA)

	// T2: Device B recovers Device A's identity with slightly different screen features.
	now = now.Add(5 * time.Minute)
	payloadB := rawReportPayload("devA", map[string]string{"sc": "bbbbbbbb"})
	cookieB := postFingerReport(t, srv, "example.com", "bob", payloadB, nil)

	// T3: Device A returns with its original cookie -> marks B's recovery token as conflicted.
	now = now.Add(5 * time.Minute)
	_ = postFingerReport(t, srv, "example.com", "bob", payloadA, cookieA)

	// T4 & T5: Device B reports again -> triggers twin_split and establishes its own new DeviceID.
	now = now.Add(5 * time.Minute)
	cookieB2 := postFingerReport(t, srv, "example.com", "bob", payloadB, cookieB)
	claimsA, _ := opentivec.OpenDeviceTokenClaims(secret, "example.com", cookieA.Value, opentivec.DefaultDeviceLifetime, now)
	claimsB2, _ := opentivec.OpenDeviceTokenClaims(secret, "example.com", cookieB2.Value, opentivec.DefaultDeviceLifetime, now)
	if claimsB2.DeviceID == claimsA.DeviceID {
		t.Fatal("expected B to be split into a new DeviceID at T4")
	}

	// Verify privacy invariant: raw tokens, user IDs, and device IDs never appear in JSONL telemetry.
	rawLog := logBuf.String()
	for _, secretVal := range []string{cookieA.Value, cookieB.Value, claimsA.DeviceID, claimsB2.DeviceID, "bob"} {
		if strings.Contains(rawLog, secretVal) {
			t.Fatalf("telemetry log leaked raw secret/identifier %q", secretVal)
		}
	}

	events, err := telemetry.ReadJSONL(&logBuf)
	if err != nil {
		t.Fatalf("ReadJSONL: %v", err)
	}

	var recovers []*telemetry.RecoverEvent
	var splits []*telemetry.TwinSplitEvent
	var fingers []*telemetry.FingerEvent
	for _, ev := range events {
		switch ev.Kind {
		case telemetry.KindRecover:
			recovers = append(recovers, ev.Recover)
		case telemetry.KindTwinSplit:
			splits = append(splits, ev.TwinSplit)
		case telemetry.KindFinger:
			fingers = append(fingers, ev.Finger)
		}
	}
	if len(recovers) != 1 || len(splits) != 1 {
		t.Fatalf("expected 1 recover and 1 twin_split event, got recovers=%d splits=%d", len(recovers), len(splits))
	}
	if recovers[0].DeviceDigest != splits[0].OldDeviceDigest || recovers[0].TokenDigest != splits[0].OldTokenDigest {
		t.Fatalf("twin_split (%+v) did not link back to recover (%+v)", splits[0], recovers[0])
	}
	if recovers[0].Candidate["sc"] == recovers[0].Current["sc"] {
		t.Fatalf("expected RecoverEvent to preserve distinct (FP_A, FP_B) pair, got candidate=%v current=%v",
			recovers[0].Candidate["sc"], recovers[0].Current["sc"])
	}
	if len(fingers) != 4 {
		t.Fatalf("expected 4 finger events across T1..T5, got %d", len(fingers))
	}
	// T1 fresh -> Probation=false; T2 recover -> Probation=true; T3 original A cookie -> Probation=false; T4 split B -> Probation=false.
	if fingers[0].Probation || !fingers[1].Probation || fingers[2].Probation || fingers[3].Probation {
		t.Fatalf("unexpected FingerEvent.Probation sequence across T1..T4: [%v, %v, %v, %v]",
			fingers[0].Probation, fingers[1].Probation, fingers[2].Probation, fingers[3].Probation)
	}
	seenIDs := make(map[string]bool)
	for _, ev := range events {
		if ev.ID == "" || seenIDs[ev.ID] {
			t.Fatalf("expected unique non-empty Event.ID on every emitted event, got %q", ev.ID)
		}
		seenIDs[ev.ID] = true
	}
}

func TestAllowedRequestMarksConflictUntilCredentialExpiry(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	e, err := opentivec.NewEngine(opentivec.Config{
		Secret: "test-secret", Store: memory.New(), Now: func() time.Time { return now },
		SubjectResolver: func(*http.Request) string { return "alice" },
	})
	if err != nil {
		t.Fatal(err)
	}
	request := func(token string) *http.Request {
		r := httptest.NewRequest(http.MethodGet, "https://example.com/app", nil)
		if token != "" {
			r.AddCookie(&http.Cookie{Name: opentivec.DefaultDeviceCookieName, Value: token})
		}
		return r
	}
	features := make(fingerprint.Features)
	for code := range fingerprint.Weights {
		features[code] = code
	}
	a, original, _, _, err := e.ProcessFingerReport(httptest.NewRecorder(), request(""), "", features)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.Evaluate(httptest.NewRecorder(), request(a)); err != nil {
		t.Fatal(err)
	}
	now = now.Add(time.Minute)
	b, _, src, _, err := e.ProcessFingerReport(httptest.NewRecorder(), request(""), "", features)
	if err != nil || src != opentivec.SourceRecover {
		t.Fatalf("expected fingerprint recovery, got %q err=%v", src, err)
	}
	// The original owner makes a single business request without reporting JS.
	if dec, err := e.Evaluate(httptest.NewRecorder(), request(a)); err != nil || !dec.Allowed || dec.TwinSplit {
		t.Fatalf("original request: %+v err=%v", dec, err)
	}
	now = now.Add(8 * 24 * time.Hour)
	dec, err := e.Evaluate(httptest.NewRecorder(), request(b))
	if err != nil || !dec.Allowed || !dec.TwinSplit || dec.DeviceID == original.DeviceID || dec.Trust.Level != opentivec.TrustNone {
		t.Fatalf("a confirmed conflict graduated into the original identity: %+v err=%v", dec, err)
	}
}

func TestProbationFlagPersistsOnCookieRefreshUntilProbationExpires(t *testing.T) {
	now := time.Date(2026, 12, 14, 2, 0, 0, 0, time.UTC)
	st := memory.New()
	var logBuf bytes.Buffer
	eng, err := opentivec.NewEngine(opentivec.Config{
		Secret:          "probation-cookie-flag-secret",
		Store:           st,
		Telemetry:       telemetry.NewJSONLWriter(&logBuf),
		SubjectResolver: func(r *http.Request) string { return r.Header.Get("X-Verified-User") },
		Now:             func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	otv := middleware.New(eng)
	mux := http.NewServeMux()
	otv.Mount(mux)
	mux.HandleFunc("/app", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })
	srv := otv.Middleware(mux)

	payloadA := rawReportPayload("origDev", nil)
	cookieA := postFingerReport(t, srv, "example.com", "carol", payloadA, nil)
	reqEval := httptest.NewRequest(http.MethodGet, "http://example.com/app", nil)
	reqEval.Header.Set("X-Verified-User", "carol")
	reqEval.AddCookie(cookieA)
	_, _ = eng.Evaluate(httptest.NewRecorder(), reqEval)

	// Client B recovers carol's device at T0 + 1h.
	now = now.Add(time.Hour)
	payloadB := rawReportPayload("origDev", map[string]string{"sc": "abababab"})
	cookieB := postFingerReport(t, srv, "example.com", "carol", payloadB, nil)

	// Client B refreshes with cookieB at T0 + 25h (still inside 7d probation, source="cookie").
	now = now.Add(24 * time.Hour)
	_ = postFingerReport(t, srv, "example.com", "carol", payloadB, cookieB)

	// Client B refreshes after 8 days with no conflict -> probation expired, Probation=false.
	now = now.Add(7 * 24 * time.Hour)
	_ = postFingerReport(t, srv, "example.com", "carol", payloadB, cookieB)

	events, err := telemetry.ReadJSONL(&logBuf)
	if err != nil {
		t.Fatalf("ReadJSONL: %v", err)
	}
	var fingers []*telemetry.FingerEvent
	for _, ev := range events {
		if ev.Kind == telemetry.KindFinger {
			fingers = append(fingers, ev.Finger)
		}
	}
	if len(fingers) != 4 {
		t.Fatalf("expected 4 finger events, got %d", len(fingers))
	}
	if !fingers[2].Probation || fingers[2].Source != opentivec.SourceCookie {
		t.Fatalf("expected 25h cookie refresh under active probation to carry Probation=true, got %+v", fingers[2])
	}
	if fingers[3].Probation {
		t.Fatalf("expected post-7d unsplit refresh to graduate to Probation=false, got %+v", fingers[3])
	}
}

func TestAdvisoryRiskScorerAndLiftTelemetrySemantics(t *testing.T) {
	now := time.Date(2026, 12, 13, 21, 0, 0, 0, time.UTC)
	st := memory.New()
	var logBuf bytes.Buffer
	sink := telemetry.NewJSONLWriter(&logBuf)

	eng, err := opentivec.NewEngine(opentivec.Config{
		Secret:      "test-secret-advisory-risk",
		Store:       st,
		RiskScorer:  infer.NewDefaultRiskScorer(),
		Telemetry:   sink,
		JA4Resolver: opentivec.JA4HeaderResolver("X-JA4"),
		Now:         func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}

	req := httptest.NewRequest(http.MethodGet, "http://example.com/app", nil)
	req.RemoteAddr = "198.51.100.42:54321"
	req.Header.Set("User-Agent", "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36")
	req.Header.Set("Sec-CH-UA-Platform", `"Windows"`)
	req.Header.Set("X-JA4", "t10d151600_8daaf6152771_e5627efa2ab1")

	dec, err := eng.Evaluate(httptest.NewRecorder(), req)
	if err != nil {
		t.Fatalf("Evaluate: %v", err)
	}
	if !dec.Allowed || dec.RiskLearned || dec.RiskScore <= 0.3 {
		t.Fatalf("expected Allowed=true with elevated heuristic RiskScore, got Allowed=%v RiskScore=%.3f Learned=%v",
			dec.Allowed, dec.RiskScore, dec.RiskLearned)
	}

	ent1, err := eng.BanVisitor(req.Context(), req, "waf", "policy-test", time.Hour)
	if err != nil || ent1 == "" {
		t.Fatalf("BanVisitor 1: %v", err)
	}
	if err := eng.LiftEntity(req.Context(), "example.com", ent1); err != nil {
		t.Fatalf("LiftEntity routine: %v", err)
	}

	ent2, err := eng.BanVisitor(req.Context(), req, "waf", "fp-test", time.Hour)
	if err != nil || ent2 == "" {
		t.Fatalf("BanVisitor 2: %v", err)
	}
	if err := eng.LiftEntityWithReason(req.Context(), "example.com", ent2, "customer-verified", true); err != nil {
		t.Fatalf("LiftEntityWithReason: %v", err)
	}

	if strings.Contains(logBuf.String(), "198.51.100.42") {
		t.Fatal("telemetry log leaked raw client IP address")
	}

	events, err := telemetry.ReadJSONL(&logBuf)
	if err != nil {
		t.Fatalf("ReadJSONL: %v", err)
	}
	var lifts []*telemetry.LiftEvent
	for _, ev := range events {
		if ev.Kind == telemetry.KindLift {
			lifts = append(lifts, ev.Lift)
		}
	}
	if len(lifts) != 2 {
		t.Fatalf("expected 2 lift events, got %d", len(lifts))
	}
	if lifts[0].FalsePositive {
		t.Fatal("expected routine LiftEntity to emit FalsePositive=false")
	}
	if !lifts[1].FalsePositive || lifts[1].Reason != "customer-verified" {
		t.Fatalf("expected LiftEntityWithReason to emit FalsePositive=true, got %+v", lifts[1])
	}
}

// Probation reports refresh the network observation index while preserving the
// confirmed baseline, so the device remains recoverable on the same network.
func TestProbationReportKeepsDeviceRecoverableAfterInitialNetworkTTL(t *testing.T) {
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	st := memory.New()
	const secret = "probation-network-secret"
	eng, err := opentivec.NewEngine(opentivec.Config{
		Secret: secret,
		Store:  st,
		Now:    func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	newReq := func(cookie *http.Cookie) *http.Request {
		req := httptest.NewRequest(http.MethodPost, "https://example.com/otv/report", nil)
		req.RemoteAddr = "203.0.113.10:1234"
		if cookie != nil {
			req.AddCookie(cookie)
		}
		return req
	}
	feats := eng.FingerprintProfile().Parse(rawReportPayload("dev-net", nil), opentivec.Owner("example.com", ""))

	rec1 := httptest.NewRecorder()
	_, claims1, src1, _, err := eng.ProcessFingerReport(rec1, newReq(nil), "", feats)
	if err != nil || src1 != opentivec.SourceFresh {
		t.Fatalf("initial report: src=%q err=%v", src1, err)
	}

	now = now.Add(6 * 24 * time.Hour)
	devID := opentivec.Identifier{Kind: opentivec.KindDevice, Digest: opentivec.IdentityDigest(secret, opentivec.KindDevice, claims1.DeviceID)}
	if _, err := eng.BanIdentifiers(t.Context(), opentivec.Ban{Host: "example.com"}, []opentivec.Identifier{devID}, false, false, 48*time.Hour); err != nil {
		t.Fatal(err)
	}
	rec2 := httptest.NewRecorder()
	_, claims2, src2, _, err := eng.ProcessFingerReport(rec2, newReq(nil), "", feats)
	if err != nil || src2 != opentivec.SourceRecover || claims2.DeviceID != claims1.DeviceID {
		t.Fatalf("probation recovery: src=%q dev=%q want %q err=%v", src2, claims2.DeviceID, claims1.DeviceID, err)
	}
	probCookie := rec2.Result().Cookies()[0]

	now = now.Add(12 * time.Hour)
	if _, _, src3, _, err := eng.ProcessFingerReport(httptest.NewRecorder(), newReq(probCookie), "", feats); err != nil || src3 != opentivec.SourceCookie {
		t.Fatalf("probation report: src=%q err=%v", src3, err)
	}

	now = now.Add(13 * time.Hour)
	rec4 := httptest.NewRecorder()
	_, claims4, src4, _, err := eng.ProcessFingerReport(rec4, newReq(nil), "", feats)
	if err != nil || src4 != opentivec.SourceRecover || claims4.DeviceID != claims1.DeviceID {
		t.Fatalf("recovery after network TTL refresh: src=%q dev=%q want %q err=%v", src4, claims4.DeviceID, claims1.DeviceID, err)
	}
	dec, err := eng.Evaluate(httptest.NewRecorder(), newReq(rec4.Result().Cookies()[0]))
	if err != nil || dec.Allowed || len(dec.Hits) == 0 {
		t.Fatalf("Evaluate after recovery: allowed=%t hits=%+v err=%v, want banned", dec.Allowed, dec.Hits, err)
	}
}

func TestEngineLiftEntityRejectsMismatchedScope(t *testing.T) {
	now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	st := memory.New()
	var logBuf bytes.Buffer
	sink := telemetry.NewJSONLWriter(&logBuf)
	var onLiftCalls []string

	eng, err := opentivec.NewEngine(opentivec.Config{
		Secret: "lift-scope-secret",
		Store:  st,
		TenantResolver: func(r *http.Request) string {
			return r.Header.Get("X-Tenant")
		},
		OnLift: func(_ context.Context, scope, entityID string) {
			onLiftCalls = append(onLiftCalls, scope+":"+entityID)
		},
		Telemetry: sink,
		Now:       func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}

	devID := opentivec.Identifier{
		Kind:   opentivec.KindDevice,
		Digest: opentivec.IdentityDigest("lift-scope-secret", opentivec.KindDevice, "dev-tenant-a"),
	}
	ent, err := eng.BanIdentifiers(
		t.Context(),
		opentivec.Ban{Host: "app.example.com", Tenant: "tenant-a", TenantScope: true},
		[]opentivec.Identifier{devID},
		false, false, time.Hour,
	)
	if err != nil || ent == "" {
		t.Fatalf("BanIdentifiers: ent=%q err=%v", ent, err)
	}

	if err := eng.LiftEntityWithReason(t.Context(), opentivec.TenantScope("tenant-b"), ent, "wrong-tenant", true); err == nil {
		t.Fatal("expected error when lifting entity with another tenant scope")
	}
	if len(onLiftCalls) != 0 {
		t.Fatalf("OnLift called on rejected lift: %v", onLiftCalls)
	}
	events, err := telemetry.ReadJSONL(&logBuf)
	if err != nil {
		t.Fatalf("ReadJSONL: %v", err)
	}
	for _, ev := range events {
		if ev.Kind == telemetry.KindLift {
			t.Fatalf("unexpected lift telemetry event on rejected lift: %+v", ev.Lift)
		}
	}

	// Target tenant ban remains active.
	hits, _, err := st.LookupBans(t.Context(), "app.example.com", "tenant-a", []opentivec.Identifier{devID}, now)
	if err != nil || len(hits) != 1 || hits[0].Entity != ent {
		t.Fatalf("ban was modified by wrong-scope lift: hits=%+v err=%v", hits, err)
	}

	// Own tenant scope succeeds and emits telemetry + callback.
	if err := eng.LiftEntityWithReason(t.Context(), opentivec.TenantScope("tenant-a"), ent, "verified", true); err != nil {
		t.Fatalf("own-scope LiftEntityWithReason: %v", err)
	}
	if len(onLiftCalls) != 1 || onLiftCalls[0] != opentivec.TenantScope("tenant-a")+":"+ent {
		t.Fatalf("unexpected OnLift calls: %v", onLiftCalls)
	}
}

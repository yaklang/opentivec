package opentivec_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/yaklang/opentivec"
	"github.com/yaklang/opentivec/store/memory"
)

const (
	testOfficeNATSecret = "test-office-nat-secret"
	testOfficeNATIP     = "198.51.100.42"
	testOfficeNATHost   = "app.example.com"
	testChromeUA        = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
)

type staticNATHarness struct {
	now   time.Time
	store *memory.Store
	eng   *opentivec.Engine
}

func newStaticNATHarness(t *testing.T, trustCfg opentivec.TrustConfig) *staticNATHarness {
	t.Helper()
	now := time.Date(2026, 12, 25, 18, 0, 0, 0, time.UTC)
	store := memory.New()
	eng, err := opentivec.NewEngine(opentivec.Config{
		Secret:      testOfficeNATSecret,
		Store:       store,
		SharedCIDRs: []string{"198.51.100.0/24"},
		Trust:       trustCfg,
		SubjectResolver: func(r *http.Request) string {
			return r.Header.Get("X-Test-Subject")
		},
		ClientIPResolver: func(r *http.Request) string {
			return testOfficeNATIP
		},
		Now: func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}

	// Seed a collateral IP-only ban on the static corporate NAT exit IP.
	// Static SharedCIDRs is NOT BusyEgress, so Engine.Evaluate returns an IP-only hit
	// with Decision.Trust.VetoReason = "active_ban".
	ipID := opentivec.Identifier{
		Kind:   opentivec.KindIP,
		Digest: opentivec.IdentityDigest(testOfficeNATSecret, opentivec.KindIP, opentivec.ClientNetwork(testOfficeNATIP)),
		Label:  testOfficeNATIP,
		TTLMs:  time.Hour.Milliseconds(),
	}
	if _, err := store.PutBan(context.Background(), opentivec.Ban{Host: testOfficeNATHost, Source: "legacy-ip-ban"}, []opentivec.Identifier{ipID}, now); err != nil {
		t.Fatalf("PutBan IP: %v", err)
	}
	return &staticNATHarness{now: now, store: store, eng: eng}
}

func (h *staticNATHarness) newRequest(subject, deviceID string, issued time.Time) *http.Request {
	r := httptest.NewRequest(http.MethodGet, "https://"+testOfficeNATHost+"/dashboard", nil)
	r.Host = testOfficeNATHost
	r.Header.Set("User-Agent", testChromeUA)
	if subject != "" {
		r.Header.Set("X-Test-Subject", subject)
	}
	if deviceID != "" {
		tok, _ := opentivec.SealDeviceTokenClaims(testOfficeNATSecret, opentivec.SiteScope(testOfficeNATHost), opentivec.DeviceTokenClaims{
			DeviceID:  deviceID,
			IssuedAt:  issued,
			ExpiresAt: h.now.Add(24 * time.Hour),
		})
		r.AddCookie(&http.Cookie{Name: opentivec.DefaultDeviceCookieName, Value: tok})
	}
	return r
}

func (h *staticNATHarness) eval(t *testing.T, r *http.Request) opentivec.Decision {
	t.Helper()
	dec, err := h.eng.Evaluate(httptest.NewRecorder(), r)
	if err != nil {
		t.Fatalf("Evaluate: %v", err)
	}
	return dec
}

func TestEngineEvaluateEgress_StaticSharedCIDRProtectsEstablishedEmployee(t *testing.T) {
	ctx := context.Background()
	h := newStaticNATHarness(t, opentivec.TrustConfig{})
	policy := opentivec.DefaultEgressIsolationPolicy()

	empReq := h.newRequest("alice", opentivec.NewDeviceID(), h.now.Add(-24*time.Hour))
	empDec := h.eval(t, empReq)
	if !empDec.SharedNetwork || empDec.BusyEgress || empDec.SharedReason != opentivec.SharedReasonConfiguredCIDR {
		t.Fatalf("expected static shared_egress (non-busy), got %+v", empDec)
	}
	if len(empDec.Hits) != 1 || empDec.Hits[0].MatchedKind != opentivec.KindIP || empDec.Trust.VetoReason != "active_ban" {
		t.Fatalf("expected Engine IP-only hit with active_ban veto, got hits=%+v trust=%+v", empDec.Hits, empDec.Trust)
	}

	empOut := h.eng.EvaluateEgress(ctx, empReq, empDec, opentivec.RiskSnapshot{}, "", policy)
	if empOut.Action != opentivec.ActionAllow || !empOut.Protected || empOut.AllowIPBan || empOut.Scope != opentivec.IsolationScopeNone {
		t.Fatalf("established employee on static corporate NAT must not be challenged: %+v", empOut)
	}

	empAmbig := h.eng.EvaluateEgress(ctx, empReq, empDec, opentivec.RiskSnapshot{Score: 25}, opentivec.EvidenceAmbiguous, policy)
	if empAmbig.Action != opentivec.ActionMonitor || !empAmbig.Protected || empAmbig.AllowIPBan {
		t.Fatalf("established employee with ambiguous rule on static NAT should stay monitored: %+v", empAmbig)
	}

	anonReq := h.newRequest("", "", time.Time{})
	anonDec := h.eval(t, anonReq)
	anonOut := h.eng.EvaluateEgress(ctx, anonReq, anonDec, opentivec.RiskSnapshot{}, "", policy)
	if anonOut.Action != opentivec.ActionChallenge || anonOut.Scope != opentivec.IsolationScopeUnverifiedOnly || anonOut.AllowIPBan {
		t.Fatalf("unverified newcomer behind static NAT IP ban should be challenged unverified_only: %+v", anonOut)
	}
}

func TestEngineEvaluateEgress_RespectsEngineCustomTrustConfig(t *testing.T) {
	ctx := context.Background()
	policy := opentivec.DefaultEgressIsolationPolicy()

	// Strict TrustConfig (MinDeviceAge=48h): a 12h device with no subject gets TrustNone
	// and must not be promoted to TrustLow under default 6h config when facing ambiguous evidence.
	strict := newStaticNATHarness(t, opentivec.TrustConfig{
		MinDeviceAge:    48 * time.Hour,
		MatureDeviceAge: 96 * time.Hour,
	})
	devReq := strict.newRequest("", opentivec.NewDeviceID(), strict.now.Add(-12*time.Hour))
	devDec := strict.eval(t, devReq)
	strictOut := strict.eng.EvaluateEgress(ctx, devReq, devDec, opentivec.RiskSnapshot{}, opentivec.EvidenceAmbiguous, policy)
	if strictOut.Action != opentivec.ActionBlock || strictOut.Scope != opentivec.IsolationScopeEntityOnly || strictOut.AllowIPBan {
		t.Fatalf("strict TrustConfig (48h min) should keep 12h device at TrustNone -> entity block: %+v", strictOut)
	}

	// Fast-ramp TrustConfig (MinDeviceAge=1h, MatureDeviceAge=2h, CleanHistoryHorizon=2h):
	// a 3h authenticated employee reaches TrustHigh -> ActionMonitor on ambiguous evidence
	// (whereas default 6h MinDeviceAge would cap at TrustMedium -> ActionChallenge).
	fast := newStaticNATHarness(t, opentivec.TrustConfig{
		MinDeviceAge:        1 * time.Hour,
		MatureDeviceAge:     2 * time.Hour,
		CleanHistoryHorizon: 2 * time.Hour,
	})
	empReq := fast.newRequest("alice", opentivec.NewDeviceID(), fast.now.Add(-3*time.Hour))
	empDec := fast.eval(t, empReq)
	fastOut := fast.eng.EvaluateEgress(ctx, empReq, empDec, opentivec.RiskSnapshot{}, opentivec.EvidenceAmbiguous, policy)
	if fastOut.Action != opentivec.ActionMonitor || !fastOut.Protected || fastOut.AllowIPBan {
		t.Fatalf("fast-ramp TrustConfig should reach TrustHigh -> ActionMonitor: %+v", fastOut)
	}
}

func TestEngineEvaluateEgress_CollateralIPBanStillVetoesFlaggedSubjectAndDevice(t *testing.T) {
	ctx := context.Background()
	h := newStaticNATHarness(t, opentivec.TrustConfig{})
	policy := opentivec.DefaultEgressIsolationPolicy()

	// 1. Prior expired subject ban within 7d window + collateral IP active_ban:
	//    Engine.BuildEgressInput must automatically detect EntityFlagged without manual Store queries.
	subjID := opentivec.Identifier{
		Kind:   opentivec.KindSubject,
		Digest: opentivec.IdentityDigest(testOfficeNATSecret, opentivec.KindSubject, "carol"),
		Label:  "carol",
		TTLMs:  time.Minute.Milliseconds(),
	}
	if _, err := h.store.PutBan(ctx, opentivec.Ban{Host: testOfficeNATHost, Source: "prior-subject-abuse"}, []opentivec.Identifier{subjID}, h.now.Add(-time.Hour)); err != nil {
		t.Fatalf("PutBan prior subject: %v", err)
	}
	carolReq := h.newRequest("carol", opentivec.NewDeviceID(), h.now.Add(-24*time.Hour))
	carolDec := h.eval(t, carolReq)
	carolIn := h.eng.BuildEgressInput(ctx, carolReq, carolDec, opentivec.RiskSnapshot{}, "")
	if !carolIn.EntityFlagged {
		t.Fatalf("expected Engine.BuildEgressInput to detect flagged subject history: %+v", carolIn)
	}
	carolOut := policy.Evaluate(carolIn)
	if carolOut.Action != opentivec.ActionChallenge || carolOut.Protected || carolOut.AllowIPBan {
		t.Fatalf("flagged subject behind static NAT must not be protected: %+v", carolOut)
	}

	// 2. Prior expired device ban within 7d window + clean subject + collateral IP active_ban:
	//    Engine.BuildEgressInput must also detect flagged device history.
	flaggedDevID := opentivec.NewDeviceID()
	devID := opentivec.Identifier{
		Kind:   opentivec.KindDevice,
		Digest: opentivec.IdentityDigest(testOfficeNATSecret, opentivec.KindDevice, flaggedDevID),
		Label:  flaggedDevID[:8],
		TTLMs:  time.Minute.Milliseconds(),
	}
	if _, err := h.store.PutBan(ctx, opentivec.Ban{Host: testOfficeNATHost, Source: "prior-device-abuse"}, []opentivec.Identifier{devID}, h.now.Add(-time.Hour)); err != nil {
		t.Fatalf("PutBan prior device: %v", err)
	}
	daveReq := h.newRequest("dave", flaggedDevID, h.now.Add(-24*time.Hour))
	daveDec := h.eval(t, daveReq)
	daveIn := h.eng.BuildEgressInput(ctx, daveReq, daveDec, opentivec.RiskSnapshot{}, "")
	if !daveIn.EntityFlagged {
		t.Fatalf("expected Engine.BuildEgressInput to detect flagged device history: %+v", daveIn)
	}
	daveOut := policy.Evaluate(daveIn)
	if daveOut.Action != opentivec.ActionChallenge || daveOut.Protected || daveOut.AllowIPBan {
		t.Fatalf("flagged device behind static NAT must not be protected: %+v", daveOut)
	}
}

func TestEngineEvaluateEgress_AdversarialTwinSplitAndDirectEntityBan(t *testing.T) {
	ctx := context.Background()
	h := newStaticNATHarness(t, opentivec.TrustConfig{})
	policy := opentivec.DefaultEgressIsolationPolicy()

	// 1. Cross-header forgery triggers SignalHeaderMismatch -> entity_only challenge.
	forgedReq := h.newRequest("alice", opentivec.NewDeviceID(), h.now.Add(-24*time.Hour))
	forgedReq.Header.Set("Sec-CH-UA-Platform", `"macOS"`)
	forgedDec := h.eval(t, forgedReq)
	forgedOut := h.eng.EvaluateEgress(ctx, forgedReq, forgedDec, opentivec.RiskSnapshot{}, "", policy)
	if forgedOut.Action != opentivec.ActionChallenge || forgedOut.Scope != opentivec.IsolationScopeEntityOnly || forgedOut.Protected {
		t.Fatalf("forged header request must be challenged at entity scope: %+v", forgedOut)
	}

	// 2. Cloned twin credential behind static NAT -> TwinSplit vetoes protection.
	twinDevID := opentivec.NewDeviceID()
	twinDevDigest := opentivec.IdentityDigest(testOfficeNATSecret, opentivec.KindDevice, twinDevID)
	twinTok, twinClaims := opentivec.SealDeviceTokenClaims(testOfficeNATSecret, opentivec.SiteScope(testOfficeNATHost), opentivec.DeviceTokenClaims{
		DeviceID:  twinDevID,
		IssuedAt:  h.now.Add(-2 * time.Hour),
		ExpiresAt: h.now.Add(24 * time.Hour),
	})
	if err := h.store.MarkRecovered(ctx, opentivec.Owner(testOfficeNATHost, ""), twinDevDigest, opentivec.TokenDigest(testOfficeNATSecret, twinClaims.TokenID), twinClaims.IssuedAt, twinClaims.ExpiresAt); err != nil {
		t.Fatalf("MarkRecovered: %v", err)
	}
	h.eval(t, h.newRequest("bob", twinDevID, h.now.Add(-12*time.Hour)))
	twinReq := h.newRequest("bob", "", time.Time{})
	twinReq.AddCookie(&http.Cookie{Name: opentivec.DefaultDeviceCookieName, Value: twinTok})
	twinDec := h.eval(t, twinReq)
	if !twinDec.TwinSplit {
		t.Fatalf("expected Engine to detect TwinSplit, got %+v", twinDec)
	}
	twinOut := h.eng.EvaluateEgress(ctx, twinReq, twinDec, opentivec.RiskSnapshot{}, "", policy)
	if twinOut.Action != opentivec.ActionChallenge || twinOut.Scope != opentivec.IsolationScopeEntityOnly || twinOut.Protected {
		t.Fatalf("TwinSplit credential must not be protected behind static NAT: %+v", twinOut)
	}

	// 3. Directly banned offending device behind static NAT -> blocked at entity_only without IP ban.
	badReq := h.newRequest("mallory", opentivec.NewDeviceID(), h.now.Add(-24*time.Hour))
	if _, err := h.eng.BanVisitor(ctx, badReq, "waf", "exploit", time.Hour); err != nil {
		t.Fatalf("BanVisitor: %v", err)
	}
	badDec := h.eval(t, badReq)
	badOut := h.eng.EvaluateEgress(ctx, badReq, badDec, opentivec.RiskSnapshot{}, "", policy)
	if badOut.Action != opentivec.ActionBlock || badOut.Scope != opentivec.IsolationScopeEntityOnly || badOut.AllowIPBan {
		t.Fatalf("directly banned device behind static NAT must block entity_only: %+v", badOut)
	}
}

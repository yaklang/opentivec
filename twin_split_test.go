package opentivec_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/yaklang/opentivec"
	"github.com/yaklang/opentivec/store/memory"
	"github.com/yaklang/opentivec/telemetry"
)

func deviceRef(deviceID string) opentivec.Identifier {
	return opentivec.Identifier{
		Kind:   opentivec.KindDevice,
		Digest: opentivec.IdentityDigest("hardening-secret", opentivec.KindDevice, deviceID),
	}
}

// twinCredentials returns the original credential and a recovered one marked as its twin.
func twinCredentials(t *testing.T, eng *opentivec.Engine, now *time.Time) (original, twin *http.Cookie, originalID string) {
	t.Helper()
	r := hardeningRequest("alice", nil)
	feats := reportFeatures(t, eng, r, "machineA", nil)
	rec := httptest.NewRecorder()
	_, claims, _, _, err := eng.ProcessFingerReport(rec, r, "", feats)
	if err != nil {
		t.Fatal(err)
	}
	original = deviceCookie(rec)
	if _, err := eng.Evaluate(httptest.NewRecorder(), hardeningRequest("alice", original)); err != nil {
		t.Fatal(err)
	}

	*now = now.Add(10 * time.Minute)
	rec = httptest.NewRecorder()
	if _, _, source, _, err := eng.ProcessFingerReport(rec, r, "", feats); err != nil || source != opentivec.SourceRecover {
		t.Fatalf("recovery: source=%q err=%v", source, err)
	}
	twin = deviceCookie(rec)

	*now = now.Add(time.Minute)
	if _, err := eng.Evaluate(httptest.NewRecorder(), hardeningRequest("alice", original)); err != nil {
		t.Fatal(err)
	}
	return original, twin, claims.DeviceID
}

func TestTwinCredentialKeepsOneReplacementIdentity(t *testing.T) {
	now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	eng := newHardeningEngine(t, memory.New(), &now, nil)
	_, twin, originalID := twinCredentials(t, eng, &now)

	ids := make([]string, 8)
	var wg sync.WaitGroup
	for i := range ids {
		wg.Add(1)
		go func() {
			defer wg.Done()
			dec, err := eng.Evaluate(httptest.NewRecorder(), hardeningRequest("alice", twin))
			if err == nil && dec.TwinSplit {
				ids[i] = dec.DeviceID
			}
		}()
	}
	wg.Wait()
	if ids[0] == "" || ids[0] == originalID {
		t.Fatalf("replacement = %q, original = %q", ids[0], originalID)
	}
	for _, id := range ids {
		if id != ids[0] {
			t.Fatalf("one credential was split into several identities: %q", ids)
		}
	}
	_, claims, source := eng.EnsureDeviceClaims(httptest.NewRecorder(), hardeningRequest("", nil), twin.Value, nil)
	if source != opentivec.SourceTwinSplit || claims.DeviceID != ids[0] {
		t.Fatalf("restored credential: source=%q device=%q, want %q", source, claims.DeviceID, ids[0])
	}
}

func TestTwinCredentialFollowsReplacementBan(t *testing.T) {
	now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	eng := newHardeningEngine(t, memory.New(), &now, nil)
	_, twin, originalID := twinCredentials(t, eng, &now)
	ctx := context.Background()

	evaluate := func() opentivec.Decision {
		t.Helper()
		dec, err := eng.Evaluate(httptest.NewRecorder(), hardeningRequest("", twin))
		if err != nil {
			t.Fatal(err)
		}
		return dec
	}
	ban := func(deviceID string, ttl time.Duration) {
		t.Helper()
		if _, err := eng.BanIdentifiers(ctx, opentivec.Ban{Host: hardeningHost}, []opentivec.Identifier{deviceRef(deviceID)}, false, false, ttl); err != nil {
			t.Fatal(err)
		}
	}

	first := evaluate()
	if !first.Allowed || !first.TwinSplit {
		t.Fatalf("first split: %+v", first)
	}
	ban(first.DeviceID, 5*time.Hour)
	if dec := evaluate(); dec.Allowed || dec.DeviceID != first.DeviceID {
		t.Fatalf("replacement ban ignored: %+v", dec)
	}

	// A shorter ban on the original must not displace the replacement's own ban.
	ban(originalID, time.Hour)
	evaluate()
	now = now.Add(2 * time.Hour)
	if dec := evaluate(); dec.Allowed || dec.DeviceID != first.DeviceID {
		t.Fatalf("replacement ban ended early: %+v", dec)
	}
	now = now.Add(4 * time.Hour)
	if dec := evaluate(); !dec.Allowed || dec.DeviceID != first.DeviceID {
		t.Fatalf("replacement ban outlived its TTL: %+v", dec)
	}
}

func TestTwinSplitInheritsLongerOriginalBan(t *testing.T) {
	now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	eng := newHardeningEngine(t, memory.New(), &now, nil)
	_, twin, originalID := twinCredentials(t, eng, &now)
	ctx := context.Background()

	firstRec := httptest.NewRecorder()
	first, err := eng.Evaluate(firstRec, hardeningRequest("", twin))
	if err != nil || !first.Allowed || !first.TwinSplit {
		t.Fatalf("first split: dec=%+v err=%v", first, err)
	}
	replacementCookie := deviceCookie(firstRec)
	if replacementCookie == nil {
		t.Fatal("expected replacement cookie after twin split")
	}

	// Replacement must inherit the longer original ban TTL.
	if _, err := eng.BanIdentifiers(ctx, opentivec.Ban{Host: hardeningHost}, []opentivec.Identifier{deviceRef(first.DeviceID)}, false, false, time.Hour); err != nil {
		t.Fatal(err)
	}
	if _, err := eng.BanIdentifiers(ctx, opentivec.Ban{Host: hardeningHost}, []opentivec.Identifier{deviceRef(originalID)}, false, false, 5*time.Hour); err != nil {
		t.Fatal(err)
	}

	now = now.Add(10 * time.Minute)
	if dec, err := eng.Evaluate(httptest.NewRecorder(), hardeningRequest("", twin)); err != nil || dec.Allowed || !dec.TwinSplit {
		t.Fatalf("second split: dec=%+v err=%v", dec, err)
	}

	now = now.Add(time.Hour)
	req := hardeningRequest("", replacementCookie)
	req.RemoteAddr = "198.51.100.20:1234"
	if dec, err := eng.Evaluate(httptest.NewRecorder(), req); err != nil || dec.Allowed {
		t.Fatalf("replacement after short ban expired: dec=%+v err=%v", dec, err)
	}

	now = now.Add(4 * time.Hour)
	req = hardeningRequest("", replacementCookie)
	req.RemoteAddr = "198.51.100.20:1234"
	if dec, err := eng.Evaluate(httptest.NewRecorder(), req); err != nil || !dec.Allowed {
		t.Fatalf("replacement after longer ban expired: dec=%+v err=%v", dec, err)
	}

	// Replacement must also inherit a longer site-scoped ban over a shorter tenant-scoped ban.
	tenantNow := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	tenantEng, err := opentivec.NewEngine(opentivec.Config{
		Secret:          "hardening-secret",
		Store:           memory.New(),
		SubjectResolver: func(r *http.Request) string { return r.Header.Get("X-Verified-User") },
		TenantResolver:  func(r *http.Request) string { return "acme" },
		Now:             func() time.Time { return tenantNow },
	})
	if err != nil {
		t.Fatal(err)
	}
	_, tenantTwin, tenantOrigID := twinCredentials(t, tenantEng, &tenantNow)
	tRec := httptest.NewRecorder()
	tFirst, err := tenantEng.Evaluate(tRec, hardeningRequest("", tenantTwin))
	if err != nil || !tFirst.TwinSplit {
		t.Fatalf("tenant first split: dec=%+v err=%v", tFirst, err)
	}
	tReplCookie := deviceCookie(tRec)
	if _, err := tenantEng.BanIdentifiers(ctx, opentivec.Ban{Host: hardeningHost, Tenant: "acme", TenantScope: true}, []opentivec.Identifier{deviceRef(tFirst.DeviceID)}, false, false, time.Hour); err != nil {
		t.Fatal(err)
	}
	if _, err := tenantEng.BanIdentifiers(ctx, opentivec.Ban{Host: hardeningHost, Tenant: "acme"}, []opentivec.Identifier{deviceRef(tenantOrigID)}, false, false, 5*time.Hour); err != nil {
		t.Fatal(err)
	}
	tenantNow = tenantNow.Add(10 * time.Minute)
	if dec, err := tenantEng.Evaluate(httptest.NewRecorder(), hardeningRequest("", tenantTwin)); err != nil || dec.Allowed || !dec.TwinSplit {
		t.Fatalf("tenant second split: dec=%+v err=%v", dec, err)
	}
	tenantNow = tenantNow.Add(time.Hour)
	tReq := hardeningRequest("", tReplCookie)
	tReq.RemoteAddr = "198.51.100.20:1234"
	if dec, err := tenantEng.Evaluate(httptest.NewRecorder(), tReq); err != nil || dec.Allowed {
		t.Fatalf("tenant replacement after short tenant ban expired: dec=%+v err=%v", dec, err)
	}
}

// twinCheckStore fails CheckTwin while failing is set.
type twinCheckStore struct {
	opentivec.Store
	failing bool
}

var errTwinCheck = errors.New("twin lookup unavailable")

func (s *twinCheckStore) CheckTwin(ctx context.Context, owner, deviceDigest, tokenDigest string, issued, now time.Time) (bool, error) {
	if s.failing {
		return false, errTwinCheck
	}
	return s.Store.CheckTwin(ctx, owner, deviceDigest, tokenDigest, issued, now)
}

func TestFailedTwinCheckIsNotTreatedAsNoTwin(t *testing.T) {
	now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	st := &twinCheckStore{Store: memory.New()}
	eng := newHardeningEngine(t, st, &now, nil)
	_, twin, _ := twinCredentials(t, eng, &now)

	st.failing = true
	rec := httptest.NewRecorder()
	dec, err := eng.Evaluate(rec, hardeningRequest("", twin))
	if !errors.Is(err, errTwinCheck) {
		t.Errorf("Evaluate error = %v, want %v", err, errTwinCheck)
	}
	if dec.Trust.Level == opentivec.TrustLow || dec.Trust.Level == opentivec.TrustHigh || deviceCookie(rec) != nil {
		t.Errorf("credential trusted without a twin check: %+v", dec)
	}
	for name, tc := range map[string]struct {
		cookie  *http.Cookie
		restore string
	}{
		"cookie":  {cookie: twin},
		"restore": {restore: twin.Value},
	} {
		rec := httptest.NewRecorder()
		token, claims, source := eng.EnsureDeviceClaims(rec, hardeningRequest("", tc.cookie), tc.restore, nil)
		if token != "" || claims.DeviceID != "" || source != opentivec.SourceRecoverDenied || deviceCookie(rec) != nil {
			t.Errorf("%s: source=%q claims=%+v, want no identity", name, source, claims)
		}
	}

	st.failing = false
	if dec, err := eng.Evaluate(httptest.NewRecorder(), hardeningRequest("", twin)); err != nil || !dec.TwinSplit {
		t.Fatalf("after the store recovered: twinSplit=%v err=%v", dec.TwinSplit, err)
	}
}

func TestBansHoldWhenTwinCheckFails(t *testing.T) {
	for _, banned := range []string{"original", "replacement"} {
		t.Run(banned, func(t *testing.T) {
			now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
			st := &twinCheckStore{Store: memory.New()}
			eng := newHardeningEngine(t, st, &now, nil)
			_, twin, deviceID := twinCredentials(t, eng, &now)
			if banned == "replacement" {
				dec, err := eng.Evaluate(httptest.NewRecorder(), hardeningRequest("", twin))
				if err != nil || !dec.TwinSplit {
					t.Fatalf("split: twinSplit=%v err=%v", dec.TwinSplit, err)
				}
				deviceID = dec.DeviceID
			}
			if _, err := eng.BanIdentifiers(t.Context(), opentivec.Ban{Host: hardeningHost}, []opentivec.Identifier{deviceRef(deviceID)}, false, false, time.Hour); err != nil {
				t.Fatal(err)
			}

			st.failing = true
			dec, err := eng.Evaluate(httptest.NewRecorder(), hardeningRequest("", twin))
			if err != nil || dec.Allowed || len(dec.Hits) != 1 || dec.Trust.Level != opentivec.TrustNone {
				t.Fatalf("ban not applied: allowed=%v hits=%d trust=%+v err=%v", dec.Allowed, len(dec.Hits), dec.Trust, err)
			}
		})
	}
}

func TestBanVisitorAfterTwinSplitBansReplacement(t *testing.T) {
	now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	var decisionEv *telemetry.DecisionEvent
	sink := telemetry.SinkFunc(func(_ context.Context, ev telemetry.Event) {
		if ev.Decision != nil {
			decisionEv = ev.Decision
		}
	})
	eng := newHardeningEngine(t, memory.New(), &now, sink)
	original, twin, originalID := twinCredentials(t, eng, &now)
	ctx := context.Background()

	// Use a private address so IP bans are omitted and device identity is exercised directly.
	req := hardeningRequest("", twin)
	req.RemoteAddr = "10.0.0.9:1234"
	rec := httptest.NewRecorder()
	dec, err := eng.Evaluate(rec, req)
	if err != nil || !dec.Allowed || !dec.TwinSplit {
		t.Fatalf("split Evaluate: dec=%+v err=%v", dec, err)
	}
	replCookie := deviceCookie(rec)
	if replCookie == nil {
		t.Fatal("expected replacement cookie")
	}

	origDigest := deviceRef(originalID).Digest
	replDigest := deviceRef(dec.DeviceID).Digest
	var gotDevDigest string
	for _, id := range dec.Identifiers {
		if id.Kind == opentivec.KindDevice {
			gotDevDigest = id.Digest
		}
	}
	if gotDevDigest != replDigest {
		t.Fatalf("Decision.Identifiers device digest = %q, want replacement %q (original %q)", gotDevDigest, replDigest, origDigest)
	}
	// Telemetry for the splitting request still attributes incoming identifiers to the old credential.
	if decisionEv == nil || decisionEv.DeviceDigest != origDigest {
		t.Fatalf("decision telemetry device digest = %+v, want %q", decisionEv, origDigest)
	}
	var telDevDigest string
	for _, ref := range decisionEv.Identifiers {
		if ref.Kind == opentivec.KindDevice {
			telDevDigest = ref.Digest
		}
	}
	if telDevDigest != origDigest {
		t.Fatalf("decision telemetry identifier digest = %q, want %q", telDevDigest, origDigest)
	}

	// BanVisitor on the same request carrying the old twin cookie must ban the replacement, not the original.
	if _, err := eng.BanVisitor(ctx, req, "app", "abuse", time.Hour); err != nil {
		t.Fatalf("BanVisitor: %v", err)
	}

	nextRepl := hardeningRequest("", replCookie)
	nextRepl.RemoteAddr = "10.0.0.9:1234"
	if next, err := eng.Evaluate(httptest.NewRecorder(), nextRepl); err != nil || next.Allowed || len(next.Hits) != 1 {
		t.Fatalf("replacement after BanVisitor: allowed=%v hits=%d err=%v", next.Allowed, len(next.Hits), err)
	}

	nextTwin := hardeningRequest("", twin)
	nextTwin.RemoteAddr = "10.0.0.9:1234"
	if next, err := eng.Evaluate(httptest.NewRecorder(), nextTwin); err != nil || next.Allowed || len(next.Hits) != 1 {
		t.Fatalf("replayed twin after BanVisitor: allowed=%v hits=%d err=%v", next.Allowed, len(next.Hits), err)
	}

	nextOrig := hardeningRequest("", original)
	nextOrig.RemoteAddr = "10.0.0.9:1234"
	if next, err := eng.Evaluate(httptest.NewRecorder(), nextOrig); err != nil || !next.Allowed || len(next.Hits) != 0 {
		t.Fatalf("original device should stay allowed: allowed=%v hits=%d err=%v", next.Allowed, len(next.Hits), err)
	}
}

func TestBanVisitorFailsClosedWhenTwinCheckFails(t *testing.T) {
	now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	st := &twinCheckStore{Store: memory.New()}
	eng := newHardeningEngine(t, st, &now, nil)
	original, twin, _ := twinCredentials(t, eng, &now)

	st.failing = true
	req := hardeningRequest("", twin)
	req.RemoteAddr = "10.0.0.9:1234"
	if _, err := eng.BanVisitor(context.Background(), req, "app", "abuse", time.Hour); !errors.Is(err, errTwinCheck) {
		t.Fatalf("BanVisitor err = %v, want %v", err, errTwinCheck)
	}

	st.failing = false
	origReq := hardeningRequest("", original)
	origReq.RemoteAddr = "10.0.0.9:1234"
	if dec, err := eng.Evaluate(httptest.NewRecorder(), origReq); err != nil || !dec.Allowed {
		t.Fatalf("original device affected by failed BanVisitor: allowed=%v err=%v", dec.Allowed, err)
	}
}

func TestBusyEgressDoesNotSpareTwinCredential(t *testing.T) {
	now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	st := memory.New()
	eng := newHardeningEngine(t, st, &now, nil)
	original, twin, _ := twinCredentials(t, eng, &now)

	now = now.Add(2 * time.Hour)
	markBusyEgress(t, st, now)
	if _, err := st.PutBan(t.Context(), opentivec.Ban{Host: hardeningHost}, []opentivec.Identifier{busyEgressIPRef()}, now); err != nil {
		t.Fatal(err)
	}
	now = now.Add(time.Minute)

	// The original established credential is still spared from the IP ban.
	origDec, err := eng.Evaluate(httptest.NewRecorder(), hardeningRequest("", original))
	if err != nil || !origDec.Allowed || !origDec.BusyEgress || len(origDec.Hits) != 0 || origDec.TwinSplit {
		t.Fatalf("original credential: allowed=%v busy=%v hits=%d twinSplit=%v err=%v",
			origDec.Allowed, origDec.BusyEgress, len(origDec.Hits), origDec.TwinSplit, err)
	}

	// A conflicted twin credential must not be spared on busy egress, including on repeated requests.
	var replCookie *http.Cookie
	for i := range 2 {
		rec := httptest.NewRecorder()
		dec, err := eng.Evaluate(rec, hardeningRequest("", twin))
		if err != nil || dec.Allowed || !dec.BusyEgress || !dec.TwinSplit || len(dec.Hits) != 1 || dec.Hits[0].MatchedKind != opentivec.KindIP || dec.Trust.Level != opentivec.TrustNone {
			t.Fatalf("twin request %d: allowed=%v busy=%v twinSplit=%v hits=%+v trust=%+v err=%v",
				i+1, dec.Allowed, dec.BusyEgress, dec.TwinSplit, dec.Hits, dec.Trust, err)
		}
		if i == 0 {
			replCookie = deviceCookie(rec)
			if replCookie == nil {
				t.Fatal("expected replacement cookie on twin split")
			}
		}
	}

	replDec, err := eng.Evaluate(httptest.NewRecorder(), hardeningRequest("", replCookie))
	if err != nil || replDec.Allowed || !replDec.BusyEgress || len(replDec.Hits) != 1 || replDec.Hits[0].MatchedKind != opentivec.KindIP {
		t.Fatalf("replacement credential: allowed=%v busy=%v hits=%+v err=%v",
			replDec.Allowed, replDec.BusyEgress, replDec.Hits, err)
	}
}

func TestBusyEgressDoesNotSpareWhenTwinCheckFails(t *testing.T) {
	now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	st := &twinCheckStore{Store: memory.New()}
	eng := newHardeningEngine(t, st, &now, nil)

	established := issuedDeviceCookie(t, opentivec.NewDeviceID(), now)
	now = now.Add(2 * time.Hour)
	markBusyEgress(t, st, now)
	if _, err := st.PutBan(t.Context(), opentivec.Ban{Host: hardeningHost}, []opentivec.Identifier{busyEgressIPRef()}, now); err != nil {
		t.Fatal(err)
	}
	now = now.Add(time.Minute)

	// Confirm the established credential is spared when CheckTwin succeeds.
	okDec, err := eng.Evaluate(httptest.NewRecorder(), hardeningRequest("", established))
	if err != nil || !okDec.Allowed || !okDec.BusyEgress || len(okDec.Hits) != 0 {
		t.Fatalf("baseline established credential: allowed=%v busy=%v hits=%d err=%v",
			okDec.Allowed, okDec.BusyEgress, len(okDec.Hits), err)
	}

	// When CheckTwin fails, the IP ban must still hold rather than being cleared.
	st.failing = true
	dec, err := eng.Evaluate(httptest.NewRecorder(), hardeningRequest("", established))
	if err != nil || dec.Allowed || !dec.BusyEgress || len(dec.Hits) != 1 || dec.Hits[0].MatchedKind != opentivec.KindIP || dec.Trust.Level != opentivec.TrustNone {
		t.Fatalf("failed twin check on busy egress: allowed=%v busy=%v hits=%+v trust=%+v err=%v",
			dec.Allowed, dec.BusyEgress, dec.Hits, dec.Trust, err)
	}
}

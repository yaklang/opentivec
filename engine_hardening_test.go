package opentivec_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/yaklang/opentivec"
	"github.com/yaklang/opentivec/fingerprint"
	"github.com/yaklang/opentivec/store/memory"
	"github.com/yaklang/opentivec/telemetry"
)

const hardeningHost = "example.com"

func reportFeatures(t *testing.T, eng *opentivec.Engine, r *http.Request, seed string, overrides map[string]string) fingerprint.Features {
	t.Helper()
	var rep struct {
		Data struct {
			F string `json:"f"`
		} `json:"data"`
	}
	if err := json.Unmarshal([]byte(rawReportPayload(seed, overrides)), &rep); err != nil {
		t.Fatal(err)
	}
	return eng.ParseFingerprint(rep.Data.F, r)
}

func hardeningRequest(user string, cookie *http.Cookie) *http.Request {
	r := httptest.NewRequest(http.MethodGet, "http://"+hardeningHost+"/app", nil)
	if user != "" {
		r.Header.Set("X-Verified-User", user)
	}
	if cookie != nil {
		r.AddCookie(cookie)
	}
	return r
}

func deviceCookie(rec *httptest.ResponseRecorder) *http.Cookie {
	for _, c := range rec.Result().Cookies() {
		if c.Value != "" {
			return c
		}
	}
	return nil
}

func newHardeningEngine(t *testing.T, st opentivec.Store, now *time.Time, sink telemetry.Sink) *opentivec.Engine {
	t.Helper()
	eng, err := opentivec.NewEngine(opentivec.Config{
		Secret:          "hardening-secret",
		Store:           st,
		Telemetry:       sink,
		SubjectResolver: func(r *http.Request) string { return r.Header.Get("X-Verified-User") },
		Now:             func() time.Time { return *now },
	})
	if err != nil {
		t.Fatal(err)
	}
	return eng
}

func TestRecoveryCapacityKeepsFlaggedDeviceBanned(t *testing.T) {
	now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	eng := newHardeningEngine(t, memory.New(), &now, nil)
	ctx := context.Background()

	req := hardeningRequest("", nil)
	feats := reportFeatures(t, eng, req, "banned-machine", nil)
	recA := httptest.NewRecorder()
	_, claimsA, source, _, err := eng.ProcessFingerReport(recA, req, "", feats)
	if err != nil || source != opentivec.SourceFresh {
		t.Fatalf("initial report: source=%q err=%v", source, err)
	}
	if _, err := eng.BanVisitor(ctx, hardeningRequest("", deviceCookie(recA)), "test", "abuse", time.Hour); err != nil {
		t.Fatal(err)
	}

	denied := 0
	for i := range 17 {
		now = now.Add(time.Second)
		rec := httptest.NewRecorder()
		r := hardeningRequest("", nil)
		_, claims, source, _, err := eng.ProcessFingerReport(rec, r, "", feats)
		if err != nil {
			t.Fatalf("attempt %d: %v", i, err)
		}
		cookie := deviceCookie(rec)
		switch source {
		case opentivec.SourceRecover:
			if claims.DeviceID != claimsA.DeviceID || cookie == nil {
				t.Fatalf("attempt %d recovered %q, want banned device %q", i, claims.DeviceID, claimsA.DeviceID)
			}
			dec, err := eng.Evaluate(httptest.NewRecorder(), hardeningRequest("", cookie))
			if err != nil || dec.Allowed {
				t.Fatalf("attempt %d: recovered credential escaped the ban: dec=%+v err=%v", i, dec, err)
			}
		case opentivec.SourceRecoverDenied:
			denied++
			if claims.DeviceID != "" || cookie != nil {
				t.Fatalf("attempt %d: denied recovery issued identity %q", i, claims.DeviceID)
			}
		default:
			t.Fatalf("attempt %d: source %q issued device %q, want recover or denial", i, source, claims.DeviceID)
		}
	}
	if denied != 1 {
		t.Fatalf("denied = %d, want exactly the 17th attempt denied at capacity", denied)
	}
}

func TestBanTelemetryCarriesTrigger(t *testing.T) {
	now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	var bans []*telemetry.BanEvent
	sink := telemetry.SinkFunc(func(_ context.Context, ev telemetry.Event) {
		if ev.Kind == telemetry.KindBan {
			bans = append(bans, ev.Ban)
		}
	})
	eng := newHardeningEngine(t, memory.New(), &now, sink)
	ctx := context.Background()

	if _, err := eng.BanVisitor(ctx, hardeningRequest("mallory", nil), "auto", "abuse", time.Hour); err != nil {
		t.Fatal(err)
	}
	ids := []opentivec.Identifier{{Kind: opentivec.KindSubject, Digest: "subject-digest"}}
	ban := opentivec.Ban{Host: hardeningHost, Source: "manual"}
	if _, err := eng.BanIdentifiers(ctx, ban, ids, false, false, time.Hour); err != nil {
		t.Fatal(err)
	}
	trigger := &telemetry.RiskFeatures{PriorBans: 2, BotCadence: true}
	if _, err := eng.BanIdentifiersWithTrigger(ctx, ban, ids, false, false, time.Hour, trigger); err != nil {
		t.Fatal(err)
	}
	trigger.PriorBans = 99

	if len(bans) != 3 {
		t.Fatalf("ban events = %d, want 3", len(bans))
	}
	if bans[0].Trigger == nil || bans[0].Trigger.LinkedAccounts != 1 || bans[0].Trigger.LinkedIPs != 1 {
		t.Fatalf("BanVisitor trigger = %+v, want request snapshot", bans[0].Trigger)
	}
	if bans[1].Trigger != nil {
		t.Fatalf("BanIdentifiers trigger = %+v, want nil", bans[1].Trigger)
	}
	if got := bans[2].Trigger; got == nil || got.PriorBans != 2 || !got.BotCadence {
		t.Fatalf("BanIdentifiersWithTrigger trigger = %+v, want detached copy", got)
	}
}

type inheritFailStore struct {
	*memory.Store
}

func (inheritFailStore) InheritBan(context.Context, string, string, opentivec.Identifier, opentivec.Identifier, time.Time) error {
	return errors.New("inherit unavailable")
}

func TestTwinSplitKeepsCredentialWhenInheritBanFails(t *testing.T) {
	now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	eng := newHardeningEngine(t, inheritFailStore{memory.New()}, &now, nil)

	reqA := hardeningRequest("alice", nil)
	featsA := reportFeatures(t, eng, reqA, "machineA", nil)
	recA := httptest.NewRecorder()
	if _, _, source, _, err := eng.ProcessFingerReport(recA, reqA, "", featsA); err != nil || source != opentivec.SourceFresh {
		t.Fatalf("A: source=%q err=%v", source, err)
	}
	cookieA := deviceCookie(recA)
	if _, err := eng.Evaluate(httptest.NewRecorder(), hardeningRequest("alice", cookieA)); err != nil {
		t.Fatal(err)
	}

	now = now.Add(10 * time.Minute)
	reqB := hardeningRequest("alice", nil)
	featsB := reportFeatures(t, eng, reqB, "machineA", map[string]string{"sc": "11112222"})
	recB := httptest.NewRecorder()
	if _, _, source, _, err := eng.ProcessFingerReport(recB, reqB, "", featsB); err != nil || source != opentivec.SourceRecover {
		t.Fatalf("B: source=%q err=%v", source, err)
	}
	cookieB := deviceCookie(recB)

	// The original returns, marking B as a twin copy.
	now = now.Add(time.Minute)
	if _, err := eng.Evaluate(httptest.NewRecorder(), hardeningRequest("alice", cookieA)); err != nil {
		t.Fatal(err)
	}

	now = now.Add(time.Minute)
	rec := httptest.NewRecorder()
	dec, err := eng.Evaluate(rec, hardeningRequest("alice", cookieB))
	if err != nil {
		t.Fatal(err)
	}
	if dec.TwinSplit || deviceCookie(rec) != nil {
		t.Fatalf("twin split issued a replacement without inheriting bans: dec=%+v", dec)
	}

	rec = httptest.NewRecorder()
	_, claims, source, _, err := eng.ProcessFingerReport(rec, hardeningRequest("alice", cookieB), "", featsB)
	if err != nil || source != opentivec.SourceTwinSplit || claims.DeviceID != "" || deviceCookie(rec) != nil {
		t.Fatalf("report split: source=%q claims=%+v err=%v", source, claims, err)
	}
}

func TestTwinSplitFailureVetoesTrustAndSkipsObservations(t *testing.T) {
	now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	baseStore := memory.New()
	eng := newHardeningEngine(t, inheritFailStore{baseStore}, &now, nil)

	reqA := hardeningRequest("alice", nil)
	featsA := reportFeatures(t, eng, reqA, "machineA", nil)
	recA := httptest.NewRecorder()
	if _, _, source, _, err := eng.ProcessFingerReport(recA, reqA, "", featsA); err != nil || source != opentivec.SourceFresh {
		t.Fatalf("A: source=%q err=%v", source, err)
	}
	cookieA := deviceCookie(recA)
	if _, err := eng.Evaluate(httptest.NewRecorder(), hardeningRequest("alice", cookieA)); err != nil {
		t.Fatal(err)
	}

	now = now.Add(10 * time.Minute)
	reqB := hardeningRequest("alice", nil)
	featsB := reportFeatures(t, eng, reqB, "machineA", map[string]string{"sc": "11112222"})
	recB := httptest.NewRecorder()
	if _, _, source, _, err := eng.ProcessFingerReport(recB, reqB, "", featsB); err != nil || source != opentivec.SourceRecover {
		t.Fatalf("B: source=%q err=%v", source, err)
	}
	cookieB := deviceCookie(recB)

	// The original returns, marking B as a twin copy.
	now = now.Add(time.Minute)
	if _, err := eng.Evaluate(httptest.NewRecorder(), hardeningRequest("alice", cookieA)); err != nil {
		t.Fatal(err)
	}

	// Advance past MinDeviceAge so a non-vetoed verified request would earn high trust.
	now = now.Add(7 * time.Hour)
	req := hardeningRequest("bob", cookieB)
	rec := httptest.NewRecorder()
	dec, err := eng.Evaluate(rec, req)
	if err != nil {
		t.Fatal(err)
	}
	if !dec.Allowed || dec.TwinSplit || deviceCookie(rec) != nil {
		t.Fatalf("unexpected split state: allowed=%v twinSplit=%v cookie=%v", dec.Allowed, dec.TwinSplit, deviceCookie(rec) != nil)
	}
	if dec.Trust.Level != opentivec.TrustNone || dec.Trust.Score != 0 || dec.Trust.VetoReason != "twin_split" {
		t.Fatalf("trust = %+v, want none/twin_split veto", dec.Trust)
	}
	if got := opentivec.ResolveAction(opentivec.EvidenceAmbiguous, dec.Trust); got != opentivec.ActionBlock {
		t.Fatalf("ResolveAction(ambiguous) = %q, want %q", got, opentivec.ActionBlock)
	}
	egressOut := eng.EvaluateEgress(t.Context(), req, dec, opentivec.RiskSnapshot{}, "", opentivec.DefaultEgressIsolationPolicy())
	if egressOut.Action != opentivec.ActionChallenge || egressOut.Protected {
		t.Fatalf("EvaluateEgress = %+v, want un-protected challenge", egressOut)
	}

	// Failed twin split must not record observations linking the twin request's subject.
	bobID := opentivec.Identifier{
		Kind:   opentivec.KindSubject,
		Digest: opentivec.IdentityDigest("hardening-secret", opentivec.KindSubject, "bob"),
	}
	linked, err := baseStore.Linked(t.Context(), opentivec.Owner(hardeningHost, ""), []opentivec.Identifier{bobID}, opentivec.DefaultSpreadPolicy().Edges, now)
	if err != nil {
		t.Fatal(err)
	}
	if len(linked) != 0 {
		t.Fatalf("observations were recorded for a known twin after split failure: linked=%+v", linked)
	}
}

func TestBannedSubjectHistoryVetoesTrust(t *testing.T) {
	now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	eng := newHardeningEngine(t, memory.New(), &now, nil)

	if _, err := eng.BanVisitor(context.Background(), hardeningRequest("mallory", nil), "auto", "abuse", time.Minute); err != nil {
		t.Fatal(err)
	}
	now = now.Add(time.Hour)

	dec, err := eng.Evaluate(httptest.NewRecorder(), hardeningRequest("mallory", nil))
	if err != nil || !dec.Allowed {
		t.Fatalf("expired ban still active: dec=%+v err=%v", dec, err)
	}
	if dec.Trust.VetoReason != "recent_ban_history" {
		t.Fatalf("trust = %+v, want recent_ban_history veto for subject banned within 7 days", dec.Trust)
	}
}

type recoveryFailStore struct {
	*memory.Store
	failing string
}

func (s *recoveryFailStore) fail(op string) error {
	if s.failing == op {
		return errors.New(op + " unavailable")
	}
	return nil
}

func (s *recoveryFailStore) Linked(ctx context.Context, owner string, ids []opentivec.Identifier, spreads map[string][]string, now time.Time) ([]opentivec.Identifier, error) {
	if err := s.fail("Linked"); err != nil {
		return nil, err
	}
	return s.Store.Linked(ctx, owner, ids, spreads, now)
}

func (s *recoveryFailStore) RecoverFingerprint(ctx context.Context, owner string, features fingerprint.Features, network string, accountDevices []string, matcher fingerprint.Matcher, now time.Time) (opentivec.RecoverMatch, error) {
	if err := s.fail("RecoverFingerprint"); err != nil {
		return opentivec.RecoverMatch{}, err
	}
	return s.Store.RecoverFingerprint(ctx, owner, features, network, accountDevices, matcher, now)
}

func (s *recoveryFailStore) Flagged(ctx context.Context, host, tenant string, id opentivec.Identifier, now time.Time) (bool, error) {
	if err := s.fail("Flagged"); err != nil {
		return false, err
	}
	return s.Store.Flagged(ctx, host, tenant, id, now)
}

func TestRecoveryLookupErrorIssuesNoIdentity(t *testing.T) {
	const otherNetwork = "198.51.100.7:1234"
	for _, tc := range []struct {
		name, failing, user, remoteAddr string
		banned                          bool
	}{
		{"RecoverFingerprint", "RecoverFingerprint", "", "", true},
		{"Flagged", "Flagged", "", "", true},
		{"Linked", "Linked", "alice", otherNetwork, true},
		{"Linked with unflagged network match", "Linked", "alice", "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
			st := &recoveryFailStore{Store: memory.New()}
			eng := newHardeningEngine(t, st, &now, nil)

			req := hardeningRequest(tc.user, nil)
			feats := reportFeatures(t, eng, req, "banned-machine", nil)
			recA := httptest.NewRecorder()
			_, claimsA, source, _, err := eng.ProcessFingerReport(recA, req, "", feats)
			if err != nil || source != opentivec.SourceFresh {
				t.Fatalf("initial report: source=%q err=%v", source, err)
			}
			// Evaluate links the device to the account when there is one.
			if _, err := eng.Evaluate(httptest.NewRecorder(), hardeningRequest(tc.user, deviceCookie(recA))); err != nil {
				t.Fatal(err)
			}
			if tc.banned {
				if _, err := eng.BanVisitor(context.Background(), hardeningRequest(tc.user, deviceCookie(recA)), "test", "abuse", time.Hour); err != nil {
					t.Fatal(err)
				}
			}

			returning := func() *http.Request {
				r := hardeningRequest(tc.user, nil)
				if tc.remoteAddr != "" {
					r.RemoteAddr = tc.remoteAddr
				}
				return r
			}
			now = now.Add(time.Second)
			st.failing = tc.failing
			rec := httptest.NewRecorder()
			token, claims, source, _, err := eng.ProcessFingerReport(rec, returning(), "", feats)
			if err != nil || source != opentivec.SourceRecoverDenied {
				t.Fatalf("failed lookup: source=%q err=%v, want %q", source, err, opentivec.SourceRecoverDenied)
			}
			if token != "" || claims.DeviceID != "" || deviceCookie(rec) != nil {
				t.Fatalf("failed lookup issued identity %q", claims.DeviceID)
			}

			st.failing = ""
			_, claims, source, _, err = eng.ProcessFingerReport(httptest.NewRecorder(), returning(), "", feats)
			if err != nil || source != opentivec.SourceRecover || claims.DeviceID != claimsA.DeviceID {
				t.Fatalf("after store recovery: source=%q device=%q err=%v, want device %q recovered", source, claims.DeviceID, err, claimsA.DeviceID)
			}
		})
	}
}

func TestFlaggedDeviceRecoversAfterManyNetworkReports(t *testing.T) {
	now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	eng := newHardeningEngine(t, memory.New(), &now, nil)

	req := hardeningRequest("", nil)
	feats := reportFeatures(t, eng, req, "flagged-machine", nil)
	recA := httptest.NewRecorder()
	_, claimsA, source, _, err := eng.ProcessFingerReport(recA, req, "", feats)
	if err != nil || source != opentivec.SourceFresh {
		t.Fatalf("initial report: source=%q err=%v", source, err)
	}
	if _, err := eng.BanVisitor(context.Background(), hardeningRequest("", deviceCookie(recA)), "test", "abuse", time.Hour); err != nil {
		t.Fatal(err)
	}

	// Record additional devices on the same network before the flagged device returns.
	now = now.Add(31 * time.Minute)
	for i := range 210 {
		now = now.Add(time.Millisecond)
		otherFeats := fingerprint.Features{"gl": fmt.Sprintf("%08x", i+1)}
		if _, _, _, _, err := eng.ProcessFingerReport(httptest.NewRecorder(), hardeningRequest("", nil), "", otherFeats); err != nil {
			t.Fatalf("report %d: %v", i, err)
		}
	}

	now = now.Add(time.Second)
	recBack := httptest.NewRecorder()
	_, claimsBack, source, _, err := eng.ProcessFingerReport(recBack, hardeningRequest("", nil), "", feats)
	if err != nil || source != opentivec.SourceRecover || claimsBack.DeviceID != claimsA.DeviceID {
		t.Fatalf("returning flagged device: source=%q device=%q err=%v, want %q", source, claimsBack.DeviceID, err, claimsA.DeviceID)
	}
	dec, err := eng.Evaluate(httptest.NewRecorder(), hardeningRequest("", deviceCookie(recBack)))
	if err != nil || dec.Allowed || len(dec.Hits) == 0 {
		t.Fatalf("recovered device should stay blocked: allowed=%v hits=%d err=%v", dec.Allowed, len(dec.Hits), err)
	}
}

func TestTenantDeviceJoiningBanStaysBlockedOnNewNetwork(t *testing.T) {
	now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	eng, err := opentivec.NewEngine(opentivec.Config{
		Secret:         "hardening-secret",
		Store:          memory.New(),
		TenantResolver: func(*http.Request) string { return "acme" },
		Now:            func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	request := func(ip string, cookie *http.Cookie) *http.Request {
		r := hardeningRequest("", cookie)
		r.RemoteAddr = ip + ":1234"
		return r
	}
	report := func(ip string, cookie *http.Cookie, feats fingerprint.Features) (*http.Cookie, string, string) {
		t.Helper()
		now = now.Add(time.Millisecond)
		rec := httptest.NewRecorder()
		_, claims, source, _, err := eng.ProcessFingerReport(rec, request(ip, cookie), "", feats)
		if err != nil {
			t.Fatal(err)
		}
		if c := deviceCookie(rec); c != nil {
			cookie = c
		}
		return cookie, claims.DeviceID, source
	}

	// Both devices are banned from one address, so the second joins the ban of the first.
	const homeIP, newIP = "8.8.8.8", "9.9.9.9"
	var second *http.Cookie
	var secondID string
	var feats fingerprint.Features
	for _, seed := range []string{"first-machine", "second-machine"} {
		feats = reportFeatures(t, eng, request(homeIP, nil), seed, nil)
		second, secondID, _ = report(homeIP, nil, feats)
		if _, err := eng.BanVisitor(context.Background(), request(homeIP, second), "test", "abuse", 5*time.Hour); err != nil {
			t.Fatal(err)
		}
	}
	if bans, err := eng.ListBans(context.Background(), hardeningHost); err != nil || len(bans) != 1 {
		t.Fatalf("bans=%d err=%v, want one shared ban", len(bans), err)
	}

	report(newIP, second, feats)
	for i := range 210 {
		report(newIP, nil, fingerprint.Features{"gl": fmt.Sprintf("%08x", i+1)})
	}
	back, id, source := report(newIP, nil, feats)
	if source != opentivec.SourceRecover || id != secondID {
		t.Fatalf("returning device: source=%q device=%q, want %q", source, id, secondID)
	}
	dec, err := eng.Evaluate(httptest.NewRecorder(), request(newIP, back))
	if err != nil || dec.Allowed || len(dec.Hits) == 0 {
		t.Fatalf("recovered device should stay blocked: allowed=%v hits=%d err=%v", dec.Allowed, len(dec.Hits), err)
	}
}

func TestBanDoesNotExtendNetworkRecoveryWindow(t *testing.T) {
	tests := []struct {
		name     string
		banDelay time.Duration
		visitAt  time.Duration
	}{
		{
			name:     "ban_within_window_expires_on_original_observation",
			banDelay: 6 * 24 * time.Hour,
			visitAt:  8 * 24 * time.Hour,
		},
		{
			name:     "ban_after_window_does_not_reintroduce_network",
			banDelay: 8 * 24 * time.Hour,
			visitAt:  10 * 24 * time.Hour,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			start := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
			now := start
			eng := newHardeningEngine(t, memory.New(), &now, nil)

			req := hardeningRequest("", nil)
			feats := reportFeatures(t, eng, req, "window-bound-machine", nil)
			recA := httptest.NewRecorder()
			_, claimsA, source, _, err := eng.ProcessFingerReport(recA, req, "", feats)
			if err != nil || source != opentivec.SourceFresh {
				t.Fatalf("initial report: source=%q err=%v", source, err)
			}

			now = start.Add(tc.banDelay)
			if _, err := eng.BanIdentifiers(context.Background(), opentivec.Ban{Host: hardeningHost}, []opentivec.Identifier{deviceRef(claimsA.DeviceID)}, false, false, 4*24*time.Hour); err != nil {
				t.Fatalf("BanIdentifiers: %v", err)
			}

			now = start.Add(tc.visitAt)
			recNew := httptest.NewRecorder()
			_, claimsNew, source, _, err := eng.ProcessFingerReport(recNew, hardeningRequest("", nil), "", feats)
			if err != nil || source != opentivec.SourceFresh || claimsNew.DeviceID == claimsA.DeviceID {
				t.Fatalf("visitor after 7d network window: source=%q device=%q old=%q err=%v, want fresh new device", source, claimsNew.DeviceID, claimsA.DeviceID, err)
			}
			dec, err := eng.Evaluate(httptest.NewRecorder(), hardeningRequest("", deviceCookie(recNew)))
			if err != nil || !dec.Allowed || len(dec.Hits) != 0 {
				t.Fatalf("fresh visitor after 7d network window should be allowed: allowed=%v hits=%d err=%v", dec.Allowed, len(dec.Hits), err)
			}
		})
	}
}

// A visitor banned while signed in must stay banned when it returns signed out without its cookie.
func TestDeviceBannedAfterSignInStaysBlockedSignedOut(t *testing.T) {
	now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	eng, err := opentivec.NewEngine(opentivec.Config{
		Secret:         "hardening-secret",
		Store:          memory.New(),
		TenantResolver: func(r *http.Request) string { return r.Header.Get("X-Test-Tenant") },
		Now:            func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	request := func(ip string, cookie *http.Cookie) *http.Request {
		now = now.Add(time.Millisecond)
		r := hardeningRequest("", cookie)
		r.RemoteAddr = ip + ":1234"
		return r
	}
	const firstIP, returnIP = "8.8.8.8", "8.8.8.9" // the same /24, but not the banned address
	feats := reportFeatures(t, eng, request(firstIP, nil), "banned-machine", nil)
	rec := httptest.NewRecorder()
	_, banned, _, _, err := eng.ProcessFingerReport(rec, request(firstIP, nil), "", feats)
	if err != nil {
		t.Fatal(err)
	}
	signedIn := request(firstIP, deviceCookie(rec))
	signedIn.Header.Set("X-Test-Tenant", "acme")
	if _, err := eng.BanVisitor(context.Background(), signedIn, "test", "abuse", 5*time.Hour); err != nil {
		t.Fatal(err)
	}
	for i := range 210 {
		other := fingerprint.Features{"gl": fmt.Sprintf("%08x", i+1)}
		if _, _, _, _, err := eng.ProcessFingerReport(httptest.NewRecorder(), request(firstIP, nil), "", other); err != nil {
			t.Fatal(err)
		}
	}
	rec = httptest.NewRecorder()
	_, claims, source, _, err := eng.ProcessFingerReport(rec, request(returnIP, nil), "", feats)
	if err != nil || source != opentivec.SourceRecover || claims.DeviceID != banned.DeviceID {
		t.Fatalf("returning device: source=%q device=%q err=%v, want %q", source, claims.DeviceID, err, banned.DeviceID)
	}
	dec, err := eng.Evaluate(httptest.NewRecorder(), request(returnIP, deviceCookie(rec)))
	if err != nil || dec.Allowed || len(dec.Hits) == 0 {
		t.Fatalf("recovered device should stay blocked: allowed=%v hits=%d err=%v", dec.Allowed, len(dec.Hits), err)
	}
}

func TestRecoveryFailsClosedOnBusyEgressLookupError(t *testing.T) {
	now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	st := &failingEgressStore{Store: memory.New()}
	eng := newHardeningEngine(t, st, &now, nil)
	ctx := t.Context()

	request := func(ip string, cookie *http.Cookie) *http.Request {
		r := hardeningRequest("", cookie)
		r.RemoteAddr = ip + ":44321"
		return r
	}
	const publicIP = "203.0.113.10"
	feats := reportFeatures(t, eng, request(publicIP, nil), "egress-err-device", nil)

	// Initial registration on a failing egress lookup must not issue a credential or drop network state.
	st.err = errors.New("egress lookup failed")
	recInitErr := httptest.NewRecorder()
	tok, claims, source, _, err := eng.ProcessFingerReport(recInitErr, request(publicIP, nil), "", feats)
	if err != nil || source != opentivec.SourceRecoverDenied || tok != "" || claims.DeviceID != "" || deviceCookie(recInitErr) != nil {
		t.Fatalf("initial report on egress error: source=%q tok=%q claims=%+v cookie=%v err=%v, want SourceRecoverDenied", source, tok, claims, deviceCookie(recInitErr), err)
	}

	// Once the store is healthy, register and ban the device.
	st.err = nil
	recA := httptest.NewRecorder()
	_, claimsA, source, _, err := eng.ProcessFingerReport(recA, request(publicIP, nil), "", feats)
	if err != nil || source != opentivec.SourceFresh {
		t.Fatalf("healthy initial report: source=%q err=%v", source, err)
	}
	cookieA := deviceCookie(recA)
	if _, err := eng.BanIdentifiers(ctx, opentivec.Ban{Host: hardeningHost}, []opentivec.Identifier{deviceRef(claimsA.DeviceID)}, false, false, time.Hour); err != nil {
		t.Fatalf("BanIdentifiers: %v", err)
	}

	// Recording a fingerprint with an existing cookie returns the egress lookup error instead of dropping network state.
	now = now.Add(time.Minute)
	st.err = errors.New("egress lookup failed")
	if _, err := eng.RecordFingerprintClaims(ctx, request(publicIP, cookieA), claimsA, opentivec.SourceCookie, feats); err == nil {
		t.Fatal("RecordFingerprintClaims on egress error: expected error, got nil")
	}

	// Recovery without a cookie must deny rather than skip network candidates and issue a fresh identity.
	recReturn := httptest.NewRecorder()
	tok, claims, source, _, err = eng.ProcessFingerReport(recReturn, request(publicIP, nil), "", feats)
	if err != nil || source != opentivec.SourceRecoverDenied || tok != "" || claims.DeviceID != "" || deviceCookie(recReturn) != nil {
		t.Fatalf("recovery on egress error: source=%q tok=%q claims=%+v cookie=%v err=%v, want SourceRecoverDenied", source, tok, claims, deviceCookie(recReturn), err)
	}

	// Static shared networks still skip egress lookup and proceed without error.
	recPrivate := httptest.NewRecorder()
	_, claimsPriv, sourcePriv, _, err := eng.ProcessFingerReport(recPrivate, request("10.0.0.5", nil), "", feats)
	if err != nil || sourcePriv != opentivec.SourceFresh || claimsPriv.DeviceID == "" {
		t.Fatalf("private IP report while egress lookup errors: source=%q claims=%+v err=%v, want SourceFresh", sourcePriv, claimsPriv, err)
	}

	// Once egress lookup recovers, the banned device is recovered normally.
	st.err = nil
	recRecover := httptest.NewRecorder()
	_, claimsRec, sourceRec, _, err := eng.ProcessFingerReport(recRecover, request(publicIP, nil), "", feats)
	if err != nil || sourceRec != opentivec.SourceRecover || claimsRec.DeviceID != claimsA.DeviceID {
		t.Fatalf("recovery after egress store heals: source=%q got=%q want=%q err=%v", sourceRec, claimsRec.DeviceID, claimsA.DeviceID, err)
	}
}

func TestPreferBannedRecovery(t *testing.T) {
	for _, prefer := range []bool{false, true} {
		t.Run(fmt.Sprintf("prefer=%t", prefer), func(t *testing.T) {
			now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
			eng, err := opentivec.NewEngine(opentivec.Config{
				Secret:               "hardening-secret",
				Store:                memory.New(),
				PreferBannedRecovery: prefer,
				Now:                  func() time.Time { return now },
			})
			if err != nil {
				t.Fatal(err)
			}
			report := func() (*http.Cookie, opentivec.DeviceTokenClaims, string) {
				t.Helper()
				rec, req := httptest.NewRecorder(), hardeningRequest("", nil)
				_, claims, source, _, err := eng.ProcessFingerReport(rec, req, "", reportFeatures(t, eng, req, "same", nil))
				if err != nil {
					t.Fatal(err)
				}
				now = now.Add(time.Second)
				return deviceCookie(rec), claims, source
			}

			cookie, banned, _ := report()
			if _, _, source := report(); source != opentivec.SourceFresh {
				t.Fatalf("second device: source = %q, want fresh", source)
			}
			if _, err := eng.BanVisitor(context.Background(), hardeningRequest("", cookie), "test", "abuse", time.Hour); err != nil {
				t.Fatal(err)
			}

			_, claims, source := report()
			if prefer != (source == opentivec.SourceRecover) || prefer != (claims.DeviceID == banned.DeviceID) {
				t.Fatalf("source = %q, recovered banned device = %t", source, claims.DeviceID == banned.DeviceID)
			}
		})
	}
}

func TestPreferBannedRecoveryFailsClosedOnLinkedError(t *testing.T) {
	now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	st := &recoveryFailStore{Store: memory.New()}
	eng, err := opentivec.NewEngine(opentivec.Config{
		Secret:               "hardening-secret",
		Store:                st,
		PreferBannedRecovery: true,
		SubjectResolver:      func(r *http.Request) string { return r.Header.Get("X-Verified-User") },
		Now:                  func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	report := func(user string) (*http.Cookie, opentivec.DeviceTokenClaims, string) {
		t.Helper()
		now = now.Add(time.Second)
		rec, req := httptest.NewRecorder(), hardeningRequest(user, nil)
		_, claims, source, _, err := eng.ProcessFingerReport(rec, req, "", reportFeatures(t, eng, req, "same", nil))
		if err != nil {
			t.Fatal(err)
		}
		return deviceCookie(rec), claims, source
	}

	// The account's own device and another one share a network and a fingerprint.
	own, _, _ := report("alice")
	if _, err := eng.Evaluate(httptest.NewRecorder(), hardeningRequest("alice", own)); err != nil {
		t.Fatal(err)
	}
	other, banned, source := report("")
	if source != opentivec.SourceFresh {
		t.Fatalf("second device: source = %q, want fresh", source)
	}
	if _, err := eng.BanVisitor(context.Background(), hardeningRequest("", other), "test", "abuse", time.Hour); err != nil {
		t.Fatal(err)
	}

	st.failing = "Linked"
	cookie, claims, source := report("alice")
	if source != opentivec.SourceRecoverDenied || claims.DeviceID != "" || cookie != nil {
		t.Fatalf("failed lookup: source = %q, recovered banned device = %t", source, claims.DeviceID == banned.DeviceID)
	}

	st.failing = ""
	if _, claims, source = report("alice"); source != opentivec.SourceFresh || claims.DeviceID == banned.DeviceID {
		t.Fatalf("after store recovery: source = %q, recovered banned device = %t", source, claims.DeviceID == banned.DeviceID)
	}
}

func TestPreferBannedRecoveryNeedsStoreSupport(t *testing.T) {
	st := struct{ opentivec.Store }{memory.New()}
	cfg := opentivec.Config{Secret: "hardening-secret", Store: st}
	if _, err := opentivec.NewEngine(cfg); err != nil {
		t.Fatal(err)
	}
	cfg.PreferBannedRecovery = true
	if _, err := opentivec.NewEngine(cfg); err == nil {
		t.Fatal("expected an error for a Store without BannedRecoveryStore")
	}
}

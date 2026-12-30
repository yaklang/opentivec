package opentivec_test

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/yaklang/opentivec"
	"github.com/yaklang/opentivec/fingerprint"
	"github.com/yaklang/opentivec/store/memory"
	"github.com/yaklang/opentivec/telemetry"
)

func distinctFeatures(tag string) fingerprint.Features {
	f := make(fingerprint.Features, len(fingerprint.Weights))
	for code := range fingerprint.Weights {
		f[code] = fmt.Sprintf("%s-%s", tag, code)
	}
	return f
}

type minimalPhase1Store struct {
	opentivec.Store
}

type phase1MemorySink struct {
	mu     sync.Mutex
	events []telemetry.Event
}

func (s *phase1MemorySink) Emit(_ context.Context, ev telemetry.Event) {
	s.mu.Lock()
	s.events = append(s.events, ev)
	s.mu.Unlock()
}

func (s *phase1MemorySink) recovers() []*telemetry.RecoverEvent {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []*telemetry.RecoverEvent
	for _, ev := range s.events {
		if ev.Kind == telemetry.KindRecover && ev.Recover != nil {
			out = append(out, ev.Recover)
		}
	}
	return out
}

func TestPhase1ConfigValidation(t *testing.T) {
	bare := minimalPhase1Store{Store: memory.New()}
	for name, cfg := range map[string]opentivec.Config{
		"BannedViews without FingerprintViewStore": {
			Secret:      "s",
			Store:       bare,
			BannedViews: true,
		},
		"ReportRecoveryAmbiguity without FingerprintViewStore": {
			Secret:                  "s",
			Store:                   bare,
			ReportRecoveryAmbiguity: true,
		},
		"BusyEgressMinIntervals without EgressActivityStore": {
			Secret:                 "s",
			Store:                  bare,
			BusyEgressMinIntervals: 2,
		},
		"BusyEgressMinIntervals exceeds 64": {
			Secret:                 "s",
			Store:                  memory.New(),
			BusyEgressMinIntervals: 65,
		},
		"BusyEgressActivityInterval too large for window": {
			Secret:                     "s",
			Store:                      memory.New(),
			BusyEgressWindow:           10 * time.Minute,
			BusyEgressMinIntervals:     3,
			BusyEgressActivityInterval: 5 * time.Minute,
		},
		"BusyEgressRequireFingerprint without DeviceRiskStore": {
			Secret:                       "s",
			Store:                        bare,
			BusyEgressRequireFingerprint: true,
		},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := opentivec.NewEngine(cfg); err == nil {
				t.Fatalf("expected NewEngine error for %s", name)
			}
		})
	}
}

func TestBannedViewsDriftAndRevertRecovery(t *testing.T) {
	ctx := t.Context()
	now := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	st := memory.New()
	sink := &phase1MemorySink{}

	eng, err := opentivec.NewEngine(opentivec.Config{
		Secret:      "hardening-secret",
		Store:       st,
		BannedViews: true,
		Telemetry:   sink,
		Now:         func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}

	req := hardeningRequest("", nil)
	f1 := distinctFeatures("orig-device")
	f2 := distinctFeatures("drifted-v2")
	f3 := distinctFeatures("drifted-v3")

	// 1. Clean baseline report before ban.
	rec := httptest.NewRecorder()
	_, claimsA, source, _, err := eng.ProcessFingerReport(rec, req, "", f1)
	if err != nil || source != opentivec.SourceFresh {
		t.Fatalf("initial report: source=%q err=%v", source, err)
	}
	cookieA := deviceCookie(rec)

	// 2. Ban device A.
	now = now.Add(time.Minute)
	if _, err := eng.BanVisitor(ctx, hardeningRequest("", cookieA), "waf", "abuse", 2*time.Hour); err != nil {
		t.Fatal(err)
	}

	// 3. While carrying the banned cookie, attacker mutates features twice (F1 -> F2 -> F3).
	// Anchor 'a' must preserve pre-ban F1 and must NOT be overwritten by F2 on the second report.
	now = now.Add(time.Minute)
	if _, _, _, _, err := eng.ProcessFingerReport(httptest.NewRecorder(), hardeningRequest("", cookieA), "", f2); err != nil {
		t.Fatal(err)
	}
	now = now.Add(time.Minute)
	if _, _, _, _, err := eng.ProcessFingerReport(httptest.NewRecorder(), hardeningRequest("", cookieA), "", f3); err != nil {
		t.Fatal(err)
	}

	// 4. Attacker clears cookies and reverts to original F1: anchor 'a' catches it!
	now = now.Add(time.Minute)
	_, recClaims, source, _, err := eng.ProcessFingerReport(httptest.NewRecorder(), hardeningRequest("", nil), "", f1)
	if err != nil || source != opentivec.SourceRecover || recClaims.DeviceID != claimsA.DeviceID {
		t.Fatalf("revert to F1: source=%q device=%q err=%v, want recover %q", source, recClaims.DeviceID, err, claimsA.DeviceID)
	}
	recs := sink.recovers()
	if len(recs) != 1 || recs[0].View != opentivec.RecoverViewAnchor {
		t.Fatalf("recover telemetry = %+v, want 1 event with View=%q", recs, opentivec.RecoverViewAnchor)
	}

	// 5. Clearing cookies with current drifted F3 recovers via live baseline (View == "").
	now = now.Add(time.Minute)
	_, recClaimsF3, source, _, err := eng.ProcessFingerReport(httptest.NewRecorder(), hardeningRequest("", nil), "", f3)
	if err != nil || source != opentivec.SourceRecover || recClaimsF3.DeviceID != claimsA.DeviceID {
		t.Fatalf("visit with F3: source=%q device=%q err=%v, want recover %q", source, recClaimsF3.DeviceID, err, claimsA.DeviceID)
	}
	recs = sink.recovers()
	if len(recs) != 2 || recs[1].View != opentivec.RecoverViewBaseline {
		t.Fatalf("second recover telemetry View=%q, want %q", recs[1].View, opentivec.RecoverViewBaseline)
	}

	// 6. Intermediate drifted F2 (never pre-ban baseline and no longer live) must NOT match.
	now = now.Add(time.Minute)
	_, freshClaims, source, _, err := eng.ProcessFingerReport(httptest.NewRecorder(), hardeningRequest("", nil), "", f2)
	if err != nil || source != opentivec.SourceFresh || freshClaims.DeviceID == claimsA.DeviceID {
		t.Fatalf("intermediate F2 should not recover: source=%q device=%q err=%v", source, freshClaims.DeviceID, err)
	}
}

func TestBannedViewsSharedNetworkDriftStillPreservesAnchor(t *testing.T) {
	ctx := t.Context()
	now := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	st := memory.New()
	eng, err := opentivec.NewEngine(opentivec.Config{
		Secret:      "hardening-secret",
		Store:       st,
		BannedViews: true,
		SharedCIDRs: []string{"198.51.100.0/24"},
		Now:         func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}

	homeReq := hardeningRequest("", nil)
	f1 := distinctFeatures("home-orig")
	f2 := distinctFeatures("proxy-drift")

	rec := httptest.NewRecorder()
	_, claimsA, _, _, err := eng.ProcessFingerReport(rec, homeReq, "", f1)
	if err != nil {
		t.Fatal(err)
	}
	cookieA := deviceCookie(rec)

	now = now.Add(time.Minute)
	if _, err := eng.BanVisitor(ctx, hardeningRequest("", cookieA), "waf", "abuse", 2*time.Hour); err != nil {
		t.Fatal(err)
	}

	// Attacker switches to a shared proxy while carrying the banned cookie and overwrites dev:fp.
	now = now.Add(time.Minute)
	proxyReq := hardeningRequest("", cookieA)
	proxyReq.RemoteAddr = "198.51.100.55:44321"
	if _, _, _, _, err := eng.ProcessFingerReport(httptest.NewRecorder(), proxyReq, "", f2); err != nil {
		t.Fatal(err)
	}

	// Returning to home network without cookie and with F1 still recovers via anchor 'a'.
	now = now.Add(time.Minute)
	_, gotClaims, source, _, err := eng.ProcessFingerReport(httptest.NewRecorder(), hardeningRequest("", nil), "", f1)
	if err != nil || source != opentivec.SourceRecover || gotClaims.DeviceID != claimsA.DeviceID {
		t.Fatalf("home revert after shared-network drift: source=%q device=%q err=%v, want recover %q",
			source, gotClaims.DeviceID, err, claimsA.DeviceID)
	}
}

func TestBannedViewsPostBanFirstReportNeverBecomesAnchor(t *testing.T) {
	ctx := t.Context()
	now := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	st := memory.New()
	eng, err := opentivec.NewEngine(opentivec.Config{
		Secret:      "hardening-secret",
		Store:       st,
		BannedViews: true,
		Now:         func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}

	// Device is issued and banned BEFORE ever submitting a fingerprint (dev:fp is empty).
	bannedID := opentivec.NewDeviceID()
	cookieA := issuedDeviceCookie(t, bannedID, now)
	if _, err := eng.BanIdentifiers(ctx, opentivec.Ban{Host: hardeningHost}, []opentivec.Identifier{deviceRef(bannedID)}, false, false, 2*time.Hour); err != nil {
		t.Fatal(err)
	}

	fPoison1 := distinctFeatures("victim-office-pc")
	fPoison2 := distinctFeatures("attacker-next")

	// Attacker sends two reports AFTER being banned trying to plant victim-office-pc as anchor.
	now = now.Add(time.Minute)
	if _, _, _, _, err := eng.ProcessFingerReport(httptest.NewRecorder(), hardeningRequest("", cookieA), "", fPoison1); err != nil {
		t.Fatal(err)
	}
	now = now.Add(time.Minute)
	if _, _, _, _, err := eng.ProcessFingerReport(httptest.NewRecorder(), hardeningRequest("", cookieA), "", fPoison2); err != nil {
		t.Fatal(err)
	}

	// Victim with fPoison1 must NOT recover the attacker's banned ID via anchor 'a'.
	now = now.Add(time.Minute)
	_, gotClaims, source, _, err := eng.ProcessFingerReport(httptest.NewRecorder(), hardeningRequest("", nil), "", fPoison1)
	if err != nil || source != opentivec.SourceFresh || gotClaims.DeviceID == bannedID {
		t.Fatalf("post-ban first report poisoned anchor: source=%q device=%q err=%v", source, gotClaims.DeviceID, err)
	}
}

func TestBannedViewsLiftInvalidatesAndRebanDoesNotResurrect(t *testing.T) {
	ctx := t.Context()
	now := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	st := memory.New()
	eng, err := opentivec.NewEngine(opentivec.Config{
		Secret:      "hardening-secret",
		Store:       st,
		BannedViews: true,
		Now:         func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}

	req := hardeningRequest("", nil)
	f1 := distinctFeatures("pre-ban-1")
	f2 := distinctFeatures("post-drift-2")
	f3 := distinctFeatures("post-reban-3")

	rec := httptest.NewRecorder()
	_, claimsA, _, _, err := eng.ProcessFingerReport(rec, req, "", f1)
	if err != nil {
		t.Fatal(err)
	}
	cookieA := deviceCookie(rec)

	now = now.Add(time.Minute)
	ent1, err := eng.BanVisitor(ctx, hardeningRequest("", cookieA), "waf", "abuse", 2*time.Hour)
	if err != nil {
		t.Fatal(err)
	}

	// Drift to F2 -> anchor 'a' holds F1 bound to ent1.
	now = now.Add(time.Minute)
	if _, _, _, _, err := eng.ProcessFingerReport(httptest.NewRecorder(), hardeningRequest("", cookieA), "", f2); err != nil {
		t.Fatal(err)
	}

	// Lift ent1 -> anchor F1 must immediately stop matching.
	now = now.Add(time.Minute)
	if err := eng.LiftEntity(ctx, opentivec.Owner(hardeningHost, ""), ent1); err != nil {
		t.Fatal(err)
	}
	now = now.Add(time.Minute)
	_, freshClaims, source, _, err := eng.ProcessFingerReport(httptest.NewRecorder(), hardeningRequest("", nil), "", f1)
	if err != nil || source != opentivec.SourceFresh || freshClaims.DeviceID == claimsA.DeviceID {
		t.Fatalf("lifted anchor still recovered: source=%q device=%q err=%v", source, freshClaims.DeviceID, err)
	}

	// Re-ban under new entity ent2 (after release mark expires): old ent1 anchor F1 must NOT resurrect!
	now = now.Add(15 * time.Minute)
	if _, err := eng.BanIdentifiers(ctx, opentivec.Ban{Host: hardeningHost}, []opentivec.Identifier{deviceRef(claimsA.DeviceID)}, false, false, 2*time.Hour); err != nil {
		t.Fatal(err)
	}
	now = now.Add(time.Minute)
	_, noResurrect, source, _, err := eng.ProcessFingerReport(httptest.NewRecorder(), hardeningRequest("", nil), "", f1)
	if err != nil || source != opentivec.SourceFresh || noResurrect.DeviceID == claimsA.DeviceID {
		t.Fatalf("old ent1 anchor resurrected after re-ban: source=%q device=%q err=%v", source, noResurrect.DeviceID, err)
	}

	// Drift under ent2 (F2 -> F3): new anchor captures F2 (not F1).
	now = now.Add(time.Minute)
	if _, _, _, _, err := eng.ProcessFingerReport(httptest.NewRecorder(), hardeningRequest("", cookieA), "", f3); err != nil {
		t.Fatal(err)
	}
	now = now.Add(time.Minute)
	_, recF2, source, _, err := eng.ProcessFingerReport(httptest.NewRecorder(), hardeningRequest("", nil), "", f2)
	if err != nil || source != opentivec.SourceRecover || recF2.DeviceID != claimsA.DeviceID {
		t.Fatalf("new ent2 anchor F2 should recover: source=%q device=%q err=%v", source, recF2.DeviceID, err)
	}
}

func TestBannedViewsProbationNeverWritesAnchor(t *testing.T) {
	ctx := t.Context()
	now := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	st := memory.New()
	eng, err := opentivec.NewEngine(opentivec.Config{
		Secret:      "hardening-secret",
		Store:       st,
		BannedViews: true,
		Now:         func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}

	req := hardeningRequest("", nil)
	f1 := distinctFeatures("prob-orig")
	fProb := distinctFeatures("prob-drift")

	recA := httptest.NewRecorder()
	_, claimsA, _, _, err := eng.ProcessFingerReport(recA, req, "", f1)
	if err != nil {
		t.Fatal(err)
	}
	cookieA := deviceCookie(recA)
	if _, err := eng.BanVisitor(ctx, hardeningRequest("", cookieA), "waf", "abuse", 2*time.Hour); err != nil {
		t.Fatal(err)
	}

	// Recover A -> receives probation credential.
	now = now.Add(time.Minute)
	recProb := httptest.NewRecorder()
	_, probClaims, source, _, err := eng.ProcessFingerReport(recProb, hardeningRequest("", nil), "", f1)
	if err != nil || source != opentivec.SourceRecover || probClaims.DeviceID != claimsA.DeviceID {
		t.Fatalf("recover: source=%q device=%q err=%v", source, probClaims.DeviceID, err)
	}
	cookieProb := deviceCookie(recProb)

	// Probation credential reports drifted features: must stay isolated (dev:fp stays F1, no anchor).
	now = now.Add(time.Minute)
	if _, _, _, _, err := eng.ProcessFingerReport(httptest.NewRecorder(), hardeningRequest("", cookieProb), "", fProb); err != nil {
		t.Fatal(err)
	}

	// fProb must NOT recover A; f1 recovers via live baseline (View == "").
	now = now.Add(time.Minute)
	_, fresh, source, _, err := eng.ProcessFingerReport(httptest.NewRecorder(), hardeningRequest("", nil), "", fProb)
	if err != nil || source != opentivec.SourceFresh || fresh.DeviceID == claimsA.DeviceID {
		t.Fatalf("probation drift leaked into recovery: source=%q device=%q err=%v", source, fresh.DeviceID, err)
	}
}

func TestRecoveryAmbiguousSignalAndNoIdentityMerge(t *testing.T) {
	ctx := t.Context()
	now := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	st := memory.New()
	var signals []opentivec.Signal
	eng, err := opentivec.NewEngine(opentivec.Config{
		Secret:                  "hardening-secret",
		Store:                   st,
		ReportRecoveryAmbiguity: true,
		SignalHandler: func(_ context.Context, _ *http.Request, sig opentivec.Signal) {
			signals = append(signals, sig)
		},
		Now: func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}

	// Two clean identical machines on the same /24.
	feats := reportFeatures(t, eng, hardeningRequest("", nil), "same-office-model", nil)
	rec1 := httptest.NewRecorder()
	_, c1, _, _, err := eng.ProcessFingerReport(rec1, hardeningRequest("", nil), "", feats)
	if err != nil {
		t.Fatal(err)
	}
	cookie1 := deviceCookie(rec1)

	now = now.Add(time.Second)
	rec2 := httptest.NewRecorder()
	_, c2, _, _, err := eng.ProcessFingerReport(rec2, hardeningRequest("", nil), "", feats)
	if err != nil || c2.DeviceID == c1.DeviceID {
		t.Fatalf("second clean machine should get distinct ID: c1=%q c2=%q err=%v", c1.DeviceID, c2.DeviceID, err)
	}

	// Neither is flagged: third visitor gets fresh ID and NO SignalRecoveryAmbiguous.
	now = now.Add(time.Second)
	if _, _, source, _, err := eng.ProcessFingerReport(httptest.NewRecorder(), hardeningRequest("", nil), "", feats); err != nil || source != opentivec.SourceFresh {
		t.Fatalf("clean ambiguity: source=%q err=%v", source, err)
	}
	if len(signals) != 0 {
		t.Fatalf("clean ambiguity should not emit signal, got %+v", signals)
	}

	// Ban device 1; attacker clears cookies with same fingerprint (now ambiguous with 1 flagged).
	now = now.Add(time.Second)
	if _, err := eng.BanIdentifiers(ctx, opentivec.Ban{Host: hardeningHost}, []opentivec.Identifier{deviceRef(c1.DeviceID)}, false, false, time.Hour); err != nil {
		t.Fatal(err)
	}
	now = now.Add(time.Second)
	rec3 := httptest.NewRecorder()
	_, c3, source, _, err := eng.ProcessFingerReport(rec3, hardeningRequest("", nil), "", feats)
	if err != nil || source != opentivec.SourceFresh || c3.DeviceID == c1.DeviceID || c3.DeviceID == c2.DeviceID {
		t.Fatalf("flagged ambiguity must not merge identity: source=%q device=%q err=%v", source, c3.DeviceID, err)
	}
	if len(signals) != 1 {
		t.Fatalf("expected 1 recovery_ambiguous signal, got %+v", signals)
	}
	sig := signals[0]
	if sig.Name != opentivec.SignalRecoveryAmbiguous || sig.DeviceID != c3.DeviceID || sig.Count != 1 {
		t.Fatalf("unexpected signal: %+v", sig)
	}
	if sig.Detail["status"] != string(opentivec.RecoveryAmbiguous) || sig.Detail["flagged_candidates"] != "1" || sig.Detail["truncated"] != "false" {
		t.Fatalf("unexpected signal detail: %+v", sig.Detail)
	}

	// Verify advisory signal does NOT ban or veto the fresh device on subsequent Evaluate.
	_ = cookie1
	dec, err := eng.Evaluate(httptest.NewRecorder(), hardeningRequest("", deviceCookie(rec3)))
	if err != nil || !dec.Allowed {
		t.Fatalf("advisory ambiguity signal must not block fresh device: allowed=%t err=%v", dec.Allowed, err)
	}
}

func TestBannedViewsWithPreferBannedRecoverySettlesAnchor(t *testing.T) {
	ctx := t.Context()
	now := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	st := memory.New()
	sink := &phase1MemorySink{}
	eng, err := opentivec.NewEngine(opentivec.Config{
		Secret:               "hardening-secret",
		Store:                st,
		BannedViews:          true,
		PreferBannedRecovery: true,
		Telemetry:            sink,
		Now:                  func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}

	f1 := distinctFeatures("shared-model")
	fDrift := distinctFeatures("attacker-drift")

	// Device 1 and Device 2 (both clean) report f1 on the same /24.
	rec1 := httptest.NewRecorder()
	_, c1, _, _, err := eng.ProcessFingerReport(rec1, hardeningRequest("", nil), "", f1)
	if err != nil {
		t.Fatal(err)
	}
	now = now.Add(time.Minute)
	rec2 := httptest.NewRecorder()
	_, c2, _, _, err := eng.ProcessFingerReport(rec2, hardeningRequest("", nil), "", f1)
	if err != nil || c2.DeviceID == c1.DeviceID {
		t.Fatalf("clean device 2: c1=%q c2=%q err=%v", c1.DeviceID, c2.DeviceID, err)
	}

	// Ban Device 1, then Device 1 drifts to fDrift (anchor 'a' preserves f1).
	now = now.Add(time.Minute)
	if _, err := eng.BanIdentifiers(ctx, opentivec.Ban{Host: hardeningHost}, []opentivec.Identifier{deviceRef(c1.DeviceID)}, false, false, 2*time.Hour); err != nil {
		t.Fatal(err)
	}
	now = now.Add(time.Minute)
	if _, _, _, _, err := eng.ProcessFingerReport(httptest.NewRecorder(), hardeningRequest("", deviceCookie(rec1)), "", fDrift); err != nil {
		t.Fatal(err)
	}

	// Clearing cookies with f1 matches D1 (via anchor) + D2 (clean); PreferBannedRecovery picks D1!
	now = now.Add(time.Minute)
	_, got, source, _, err := eng.ProcessFingerReport(httptest.NewRecorder(), hardeningRequest("", nil), "", f1)
	if err != nil || source != opentivec.SourceRecover || got.DeviceID != c1.DeviceID {
		t.Fatalf("PreferBannedRecovery+BannedViews: source=%q device=%q err=%v, want %q", source, got.DeviceID, err, c1.DeviceID)
	}
	recs := sink.recovers()
	if len(recs) != 1 || recs[0].View != opentivec.RecoverViewAnchor {
		t.Fatalf("expected anchor view telemetry, got %+v", recs)
	}
}

func TestBusyEgressActiveIntervalsBlocksEmptyShellWash(t *testing.T) {
	now := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	st := memory.New()
	eng, err := opentivec.NewEngine(opentivec.Config{
		Secret:                     "hardening-secret",
		Store:                      st,
		BusyEgressThreshold:        5,
		BusyEgressWindow:           2 * time.Hour,
		BusyEgressDeviceAge:        time.Hour,
		BusyEgressMinIntervals:     2,
		BusyEgressActivityInterval: 15 * time.Minute,
		Now:                        func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}

	shells := make([]*http.Cookie, 5)
	for i := range shells {
		shells[i] = issuedDeviceCookie(t, opentivec.NewDeviceID(), now.Add(-2*time.Hour))
	}

	// Attacker fires a burst (multiple requests each) from 5 aged shells within bucket 1.
	for step := range 3 {
		for _, c := range shells {
			dec, err := eng.Evaluate(httptest.NewRecorder(), hardeningRequest("", c))
			if err != nil {
				t.Fatal(err)
			}
			if dec.BusyEgress {
				t.Fatalf("step %d: single-interval shell burst must NOT flip BusyEgress", step)
			}
		}
		now = now.Add(2 * time.Minute)
	}
	stats, err := eng.EgressStats(t.Context(), hardeningRequest("", nil))
	if err != nil {
		t.Fatal(err)
	}
	if stats.RawDevices != 5 || stats.ActiveDevices != 0 || stats.Busy {
		t.Fatalf("after bucket 1 burst: stats=%+v, want raw=5 active=0 busy=false", stats)
	}

	// Genuine devices returning in a second 15-minute interval qualify and activate BusyEgress.
	now = now.Add(15 * time.Minute)
	for i, c := range shells {
		dec, err := eng.Evaluate(httptest.NewRecorder(), hardeningRequest("", c))
		if err != nil {
			t.Fatal(err)
		}
		if i < 4 && dec.BusyEgress {
			t.Fatalf("device %d should not yet trigger BusyEgress before 5th active device", i)
		}
	}
	stats, err = eng.EgressStats(t.Context(), hardeningRequest("", nil))
	if err != nil {
		t.Fatal(err)
	}
	if stats.RawDevices != 5 || stats.ActiveDevices != 5 || !stats.Busy {
		t.Fatalf("after bucket 2: stats=%+v, want raw=5 active=5 busy=true", stats)
	}

	// Verify BusyEgress never exempts an actively banned device entity.
	bannedID := opentivec.NewDeviceID()
	bannedCookie := issuedDeviceCookie(t, bannedID, now.Add(-3*time.Hour))
	if _, err := eng.BanIdentifiers(t.Context(), opentivec.Ban{Host: hardeningHost}, []opentivec.Identifier{deviceRef(bannedID)}, false, false, time.Hour); err != nil {
		t.Fatal(err)
	}
	dec, err := eng.Evaluate(httptest.NewRecorder(), hardeningRequest("", bannedCookie))
	if err != nil || dec.Allowed || !dec.BusyEgress {
		t.Fatalf("BusyEgress must never exempt an entity ban: allowed=%t busy=%t err=%v", dec.Allowed, dec.BusyEgress, err)
	}
}

func TestBusyEgressExcludesAdversarialAndFlaggedAndFingerprintlessDevices(t *testing.T) {
	ctx := t.Context()
	now := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)

	t.Run("veto signals excluded", func(t *testing.T) {
		st := memory.New()
		eng, err := opentivec.NewEngine(opentivec.Config{
			Secret:              "hardening-secret",
			Store:               st,
			BusyEgressThreshold: 2,
			BusyEgressWindow:    time.Hour,
			BusyEgressDeviceAge: time.Hour,
			Now:                 func() time.Time { return now },
		})
		if err != nil {
			t.Fatal(err)
		}
		d1 := issuedDeviceCookie(t, opentivec.NewDeviceID(), now.Add(-2*time.Hour))
		d2 := issuedDeviceCookie(t, opentivec.NewDeviceID(), now.Add(-2*time.Hour))
		eng.ReportSignal(ctx, hardeningRequest("", d1), opentivec.SignalWebDriver, nil)
		eng.ReportSignal(ctx, hardeningRequest("", d2), opentivec.SignalCanvasNoise, nil)
		for _, c := range []*http.Cookie{d1, d2} {
			if _, err := eng.Evaluate(httptest.NewRecorder(), hardeningRequest("", c)); err != nil {
				t.Fatal(err)
			}
		}
		dec, err := eng.Evaluate(httptest.NewRecorder(), hardeningRequest("", d1))
		if err != nil || dec.BusyEgress {
			t.Fatalf("devices with adversarial veto signals must not activate BusyEgress: busy=%t err=%v", dec.BusyEgress, err)
		}
	})

	t.Run("recently flagged device excluded under IP ban", func(t *testing.T) {
		tNow := now
		st := memory.New()
		eng, err := opentivec.NewEngine(opentivec.Config{
			Secret:              "hardening-secret",
			Store:               st,
			BusyEgressThreshold: 2,
			BusyEgressWindow:    time.Hour,
			BusyEgressDeviceAge: time.Hour,
			Now:                 func() time.Time { return tNow },
		})
		if err != nil {
			t.Fatal(err)
		}
		flaggedID := opentivec.NewDeviceID()
		flaggedCookie := issuedDeviceCookie(t, flaggedID, tNow.Add(-3*time.Hour))
		cleanCookie := issuedDeviceCookie(t, opentivec.NewDeviceID(), tNow.Add(-3*time.Hour))
		// Short device ban expires, leaving device 7d-flagged.
		if _, err := eng.BanIdentifiers(ctx, opentivec.Ban{Host: hardeningHost}, []opentivec.Identifier{deviceRef(flaggedID)}, false, false, time.Minute); err != nil {
			t.Fatal(err)
		}
		tNow = tNow.Add(2 * time.Minute)
		if _, err := st.PutBan(ctx, opentivec.Ban{Host: hardeningHost}, []opentivec.Identifier{busyEgressIPRef()}, tNow); err != nil {
			t.Fatal(err)
		}
		tNow = tNow.Add(time.Minute)
		for _, c := range []*http.Cookie{flaggedCookie, cleanCookie} {
			dec, err := eng.Evaluate(httptest.NewRecorder(), hardeningRequest("", c))
			if err != nil {
				t.Fatal(err)
			}
			if dec.BusyEgress || dec.Allowed {
				t.Fatalf("recently flagged device must not combine with 1 clean device to flip BusyEgress: %+v", dec)
			}
		}
	})

	t.Run("require stored fingerprint", func(t *testing.T) {
		st := memory.New()
		eng, err := opentivec.NewEngine(opentivec.Config{
			Secret:                       "hardening-secret",
			Store:                        st,
			BusyEgressThreshold:          2,
			BusyEgressWindow:             time.Hour,
			BusyEgressDeviceAge:          time.Hour,
			BusyEgressRequireFingerprint: true,
			Now:                          func() time.Time { return now },
		})
		if err != nil {
			t.Fatal(err)
		}
		d1 := issuedDeviceCookie(t, opentivec.NewDeviceID(), now.Add(-2*time.Hour))
		d2 := issuedDeviceCookie(t, opentivec.NewDeviceID(), now.Add(-2*time.Hour))
		for _, c := range []*http.Cookie{d1, d2} {
			if _, err := eng.Evaluate(httptest.NewRecorder(), hardeningRequest("", c)); err != nil {
				t.Fatal(err)
			}
		}
		dec, err := eng.Evaluate(httptest.NewRecorder(), hardeningRequest("", d1))
		if err != nil || dec.BusyEgress {
			t.Fatalf("fingerprintless cookies must not activate BusyEgress when BusyEgressRequireFingerprint=true: busy=%t err=%v", dec.BusyEgress, err)
		}

		// Once both devices store fingerprints, they qualify.
		f1 := reportFeatures(t, eng, hardeningRequest("", d1), "fp-dev-1", nil)
		f2 := reportFeatures(t, eng, hardeningRequest("", d2), "fp-dev-2", nil)
		if _, _, _, _, err := eng.ProcessFingerReport(httptest.NewRecorder(), hardeningRequest("", d1), "", f1); err != nil {
			t.Fatal(err)
		}
		if _, _, _, _, err := eng.ProcessFingerReport(httptest.NewRecorder(), hardeningRequest("", d2), "", f2); err != nil {
			t.Fatal(err)
		}
		for _, c := range []*http.Cookie{d1, d2} {
			if _, err := eng.Evaluate(httptest.NewRecorder(), hardeningRequest("", c)); err != nil {
				t.Fatal(err)
			}
		}
		dec, err = eng.Evaluate(httptest.NewRecorder(), hardeningRequest("", d1))
		if err != nil || !dec.BusyEgress {
			t.Fatalf("fingerprinted devices should activate BusyEgress: busy=%t err=%v", dec.BusyEgress, err)
		}
	})
}

func TestBannedViewsBanRenewalMergeAndDualScopeKeepsAnchorAndTombstone(t *testing.T) {
	ctx := t.Context()

	t.Run("ban renewal keeps anchor and blocks post-ban overwrite", func(t *testing.T) {
		now := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
		st := memory.New()
		eng, err := opentivec.NewEngine(opentivec.Config{
			Secret:      "hardening-secret",
			Store:       st,
			BannedViews: true,
			Now:         func() time.Time { return now },
		})
		if err != nil {
			t.Fatal(err)
		}

		f0 := distinctFeatures("renew-f0")
		f1 := distinctFeatures("renew-f1")
		f2 := distinctFeatures("renew-f2")

		rec := httptest.NewRecorder()
		_, claimsA, _, _, err := eng.ProcessFingerReport(rec, hardeningRequest("", nil), "", f0)
		if err != nil {
			t.Fatal(err)
		}
		cookieA := deviceCookie(rec)

		// Ban 1h -> drift to f1 (anchor=f0) -> extend 3h at +49m -> past original 1h (+65m).
		now = now.Add(time.Minute)
		if _, err := eng.BanIdentifiers(ctx, opentivec.Ban{Host: hardeningHost}, []opentivec.Identifier{deviceRef(claimsA.DeviceID)}, false, false, time.Hour); err != nil {
			t.Fatal(err)
		}
		now = now.Add(time.Minute)
		if _, _, _, _, err := eng.ProcessFingerReport(httptest.NewRecorder(), hardeningRequest("", cookieA), "", f1); err != nil {
			t.Fatal(err)
		}
		now = now.Add(47 * time.Minute) // +49m
		if _, err := eng.BanIdentifiers(ctx, opentivec.Ban{Host: hardeningHost}, []opentivec.Identifier{deviceRef(claimsA.DeviceID)}, false, false, 3*time.Hour); err != nil {
			t.Fatal(err)
		}

		// Past original 1h expiry (+65m), WITHOUT any new report: f0 must still recover via anchor!
		now = now.Add(16 * time.Minute)
		_, got, src, _, err := eng.ProcessFingerReport(httptest.NewRecorder(), hardeningRequest("", nil), "", f0)
		if err != nil || src != opentivec.SourceRecover || got.DeviceID != claimsA.DeviceID {
			t.Fatalf("after ban renewal past original expiry: src=%q dev=%q err=%v, want recover %q", src, got.DeviceID, err, claimsA.DeviceID)
		}

		// Reporting f2 at +66m must NOT replace anchor f0 with post-ban f1!
		now = now.Add(time.Minute)
		if _, _, _, _, err := eng.ProcessFingerReport(httptest.NewRecorder(), hardeningRequest("", cookieA), "", f2); err != nil {
			t.Fatal(err)
		}
		now = now.Add(time.Minute)
		_, gotF0, srcF0, _, err := eng.ProcessFingerReport(httptest.NewRecorder(), hardeningRequest("", nil), "", f0)
		if err != nil || srcF0 != opentivec.SourceRecover || gotF0.DeviceID != claimsA.DeviceID {
			t.Fatalf("f0 after renewal + f2 overwrite: src=%q dev=%q err=%v", srcF0, gotF0.DeviceID, err)
		}
		_, gotF1, srcF1, _, err := eng.ProcessFingerReport(httptest.NewRecorder(), hardeningRequest("", nil), "", f1)
		if err != nil || srcF1 != opentivec.SourceFresh || gotF1.DeviceID == claimsA.DeviceID {
			t.Fatalf("post-ban f1 must not have become anchor: src=%q dev=%q err=%v", srcF1, gotF1.DeviceID, err)
		}
	})

	t.Run("ban renewal keeps empty tombstone locked", func(t *testing.T) {
		now := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
		st := memory.New()
		eng, err := opentivec.NewEngine(opentivec.Config{
			Secret:      "hardening-secret",
			Store:       st,
			BannedViews: true,
			Now:         func() time.Time { return now },
		})
		if err != nil {
			t.Fatal(err)
		}

		bannedID := opentivec.NewDeviceID()
		cookieA := issuedDeviceCookie(t, bannedID, now)
		if _, err := eng.BanIdentifiers(ctx, opentivec.Ban{Host: hardeningHost}, []opentivec.Identifier{deviceRef(bannedID)}, false, false, time.Hour); err != nil {
			t.Fatal(err)
		}
		f1 := distinctFeatures("tomb-renew-f1")
		f2 := distinctFeatures("tomb-renew-f2")
		now = now.Add(time.Minute)
		if _, _, _, _, err := eng.ProcessFingerReport(httptest.NewRecorder(), hardeningRequest("", cookieA), "", f1); err != nil {
			t.Fatal(err)
		}
		now = now.Add(48 * time.Minute)
		if _, err := eng.BanIdentifiers(ctx, opentivec.Ban{Host: hardeningHost}, []opentivec.Identifier{deviceRef(bannedID)}, false, false, 3*time.Hour); err != nil {
			t.Fatal(err)
		}
		now = now.Add(20 * time.Minute) // past original 1h expiry
		if _, _, _, _, err := eng.ProcessFingerReport(httptest.NewRecorder(), hardeningRequest("", cookieA), "", f2); err != nil {
			t.Fatal(err)
		}
		now = now.Add(time.Minute)
		_, got, src, _, err := eng.ProcessFingerReport(httptest.NewRecorder(), hardeningRequest("", nil), "", f1)
		if err != nil || src != opentivec.SourceFresh || got.DeviceID == bannedID {
			t.Fatalf("post-ban f1 bypassed renewed tombstone: src=%q dev=%q err=%v", src, got.DeviceID, err)
		}
	})
}

func TestBusyEgressLargeOfficeAndContinuousIntervalsAndYoungFlagged(t *testing.T) {
	ctx := t.Context()

	t.Run("large office 200 devices activates BusyEgress with min=3", func(t *testing.T) {
		now := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
		st := memory.New()
		eng, err := opentivec.NewEngine(opentivec.Config{
			Secret:                     "hardening-secret",
			Store:                      st,
			BusyEgressThreshold:        5,
			BusyEgressWindow:           6 * time.Hour,
			BusyEgressDeviceAge:        time.Hour,
			BusyEgressMinIntervals:     3,
			BusyEgressActivityInterval: 30 * time.Minute,
			Now:                        func() time.Time { return now },
		})
		if err != nil {
			t.Fatal(err)
		}
		cookies := make([]*http.Cookie, 200)
		for i := range cookies {
			cookies[i] = issuedDeviceCookie(t, opentivec.NewDeviceID(), now.Add(-2*time.Hour))
		}
		activated := false
		for round := range 4 {
			for _, c := range cookies {
				dec, err := eng.Evaluate(httptest.NewRecorder(), hardeningRequest("", c))
				if err != nil {
					t.Fatal(err)
				}
				if dec.BusyEgress {
					activated = true
				}
			}
			now = now.Add(31 * time.Minute)
			_ = round
		}
		if !activated {
			t.Fatal("200-device office failed to activate BusyEgress with min=3")
		}
	})

	t.Run("continuous activity stays busy when min=6 window=1h", func(t *testing.T) {
		now := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
		st := memory.New()
		eng, err := opentivec.NewEngine(opentivec.Config{
			Secret:                     "hardening-secret",
			Store:                      st,
			BusyEgressThreshold:        5,
			BusyEgressWindow:           time.Hour,
			BusyEgressDeviceAge:        time.Hour,
			BusyEgressMinIntervals:     6,
			BusyEgressActivityInterval: 5 * time.Minute,
			Now:                        func() time.Time { return now },
		})
		if err != nil {
			t.Fatal(err)
		}
		cookies := make([]*http.Cookie, 5)
		for i := range cookies {
			cookies[i] = issuedDeviceCookie(t, opentivec.NewDeviceID(), now.Add(-2*time.Hour))
		}
		seenBusy := false
		for tick := range 40 {
			for _, c := range cookies {
				dec, err := eng.Evaluate(httptest.NewRecorder(), hardeningRequest("", c))
				if err != nil {
					t.Fatal(err)
				}
				if dec.BusyEgress {
					seenBusy = true
				} else if seenBusy {
					t.Fatalf("tick %d: BusyEgress lapsed under continuous activity", tick)
				}
			}
			now = now.Add(5 * time.Minute)
		}
		if !seenBusy {
			t.Fatal("never activated BusyEgress")
		}
	})

	t.Run("2h-aged recently flagged devices excluded from BusyEgress", func(t *testing.T) {
		now := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
		st := memory.New()
		eng, err := opentivec.NewEngine(opentivec.Config{
			Secret:              "hardening-secret",
			Store:               st,
			BusyEgressThreshold: 5,
			BusyEgressWindow:    24 * time.Hour,
			BusyEgressDeviceAge: time.Hour,
			Now:                 func() time.Time { return now },
		})
		if err != nil {
			t.Fatal(err)
		}
		cookies := make([]*http.Cookie, 5)
		for i := range cookies {
			id := opentivec.NewDeviceID()
			cookies[i] = issuedDeviceCookie(t, id, now.Add(-2*time.Hour))
			if _, err := eng.BanIdentifiers(ctx, opentivec.Ban{Host: hardeningHost}, []opentivec.Identifier{deviceRef(id)}, false, false, time.Minute); err != nil {
				t.Fatal(err)
			}
		}
		// Let all 5 short bans expire -> devices are 2h old (< 6h Trust.MinDeviceAge) and 7d-flagged.
		now = now.Add(2 * time.Minute)
		for _, c := range cookies {
			dec, err := eng.Evaluate(httptest.NewRecorder(), hardeningRequest("", c))
			if err != nil {
				t.Fatal(err)
			}
			if dec.BusyEgress {
				t.Fatalf("2h-aged flagged devices must not flip BusyEgress: %+v", dec)
			}
		}
	})
}

func TestBannedViewsSisterSiteDriftPreservesSiteAnchor(t *testing.T) {
	ctx := t.Context()
	now := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	st := memory.New()
	eng, err := opentivec.NewEngine(opentivec.Config{
		Secret:         "hardening-secret",
		Store:          st,
		BannedViews:    true,
		TenantResolver: func(_ *http.Request) string { return "t1" },
		CookieDomains:  []string{".example.com"},
		Now:            func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}

	reqOn := func(host string, c *http.Cookie) *http.Request {
		r := httptest.NewRequest(http.MethodGet, "https://"+host+"/", nil)
		r.Host = host
		r.RemoteAddr = "198.51.100.44:50000"
		if c != nil {
			r.AddCookie(c)
		}
		return r
	}

	f0 := distinctFeatures("sister-site-f0")
	f1 := distinctFeatures("sister-site-f1")

	rec := httptest.NewRecorder()
	_, claimsA, _, _, err := eng.ProcessFingerReport(rec, reqOn("a.example.com", nil), "", f0)
	if err != nil {
		t.Fatal(err)
	}
	cookieA := deviceCookie(rec)

	// Site-scoped ban on a.example.com (TenantScopeBan=false by default).
	now = now.Add(time.Minute)
	if _, err := eng.BanIdentifiers(ctx, opentivec.Ban{Host: "a.example.com", Tenant: "t1"}, []opentivec.Identifier{deviceRef(claimsA.DeviceID)}, false, false, time.Hour); err != nil {
		t.Fatal(err)
	}

	// Attacker drifts on unbanned sister site b.example.com sharing tenant t1's baseline.
	now = now.Add(time.Minute)
	if _, _, _, _, err := eng.ProcessFingerReport(httptest.NewRecorder(), reqOn("b.example.com", cookieA), "", f1); err != nil {
		t.Fatal(err)
	}

	// Clearing cookies and returning to a.example.com with f0 must still recover via anchor.
	now = now.Add(time.Minute)
	_, gotA, srcA, _, err := eng.ProcessFingerReport(httptest.NewRecorder(), reqOn("a.example.com", nil), "", f0)
	if err != nil || srcA != opentivec.SourceRecover || gotA.DeviceID != claimsA.DeviceID {
		t.Fatalf("sister-site drift bypassed site-a anchor: src=%q dev=%q err=%v, want recover %q", srcA, gotA.DeviceID, err, claimsA.DeviceID)
	}

	// b.example.com has no ban of its own, so f0 must not cross-recover there.
	_, gotB, srcB, _, err := eng.ProcessFingerReport(httptest.NewRecorder(), reqOn("b.example.com", nil), "", f0)
	if err != nil || srcB != opentivec.SourceFresh || gotB.DeviceID == claimsA.DeviceID {
		t.Fatalf("site-a anchor cross-fired on unbanned sister site b: src=%q dev=%q err=%v", srcB, gotB.DeviceID, err)
	}
}

var _ fingerprint.Features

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

func TestEngineToEgressIsolationPolicy_StaticSharedCIDRCollateralIPBan(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 25, 18, 0, 0, 0, time.UTC)
	secret := "test-office-nat-secret"
	officeIP := "198.51.100.42"
	host := "app.example.com"

	store := memory.New()
	eng, err := opentivec.NewEngine(opentivec.Config{
		Secret:      secret,
		Store:       store,
		SharedCIDRs: []string{"198.51.100.0/24"},
		SubjectResolver: func(r *http.Request) string {
			return r.Header.Get("X-Test-Subject")
		},
		ClientIPResolver: func(r *http.Request) string {
			return officeIP
		},
		Now: func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}

	// Seed a collateral IP-only ban on the static corporate NAT exit IP.
	// Static SharedCIDRs is NOT BusyEgress, so Engine.Evaluate does not strip the IP hit
	// and sets Decision.Trust.VetoReason = "active_ban".
	ipID := opentivec.Identifier{
		Kind:   opentivec.KindIP,
		Digest: opentivec.IdentityDigest(secret, opentivec.KindIP, opentivec.ClientNetwork(officeIP)),
		Label:  officeIP,
		TTLMs:  time.Hour.Milliseconds(),
	}
	if _, err := store.PutBan(ctx, opentivec.Ban{Host: host, Source: "legacy-ip-ban"}, []opentivec.Identifier{ipID}, now); err != nil {
		t.Fatalf("PutBan IP: %v", err)
	}

	policy := opentivec.DefaultEgressIsolationPolicy()
	makeReq := func(subject, deviceID string, issued time.Time, ua string) *http.Request {
		r := httptest.NewRequest(http.MethodGet, "https://"+host+"/dashboard", nil)
		r.Host = host
		r.Header.Set("User-Agent", ua)
		if subject != "" {
			r.Header.Set("X-Test-Subject", subject)
		}
		if deviceID != "" {
			tok, _ := opentivec.SealDeviceTokenClaims(secret, opentivec.SiteScope(host), opentivec.DeviceTokenClaims{
				DeviceID:  deviceID,
				IssuedAt:  issued,
				ExpiresAt: now.Add(24 * time.Hour),
			})
			r.AddCookie(&http.Cookie{Name: opentivec.DefaultDeviceCookieName, Value: tok})
		}
		return r
	}

	chromeUA := "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"

	// 1. Established clean employee on static corporate NAT CIDR:
	//    Engine emits IP-only hit + active_ban trust veto, yet policy MUST protect & allow.
	empReq := makeReq("alice", opentivec.NewDeviceID(), now.Add(-24*time.Hour), chromeUA)
	empDec, err := eng.Evaluate(httptest.NewRecorder(), empReq)
	if err != nil {
		t.Fatalf("Evaluate employee: %v", err)
	}
	if !empDec.SharedNetwork || empDec.BusyEgress || empDec.SharedReason != opentivec.SharedReasonConfiguredCIDR {
		t.Fatalf("expected static shared_egress (non-busy), got %+v", empDec)
	}
	if len(empDec.Hits) != 1 || empDec.Hits[0].MatchedKind != opentivec.KindIP || empDec.Trust.VetoReason != "active_ban" {
		t.Fatalf("expected Engine IP-only hit with active_ban veto, got hits=%+v trust=%+v", empDec.Hits, empDec.Trust)
	}

	empIn := opentivec.EgressInputFromDecision(empDec, opentivec.RiskSnapshot{}, "", now)
	empOut := policy.Evaluate(empIn)
	if empOut.Action != opentivec.ActionAllow || !empOut.Protected || empOut.AllowIPBan || empOut.Scope != opentivec.IsolationScopeNone {
		t.Fatalf("established employee on static corporate NAT must not be challenged: %+v", empOut)
	}

	// Same employee triggering an ambiguous form-save rule should still be monitored (not blocked).
	empAmbig := policy.Evaluate(opentivec.EgressInputFromDecision(empDec, opentivec.RiskSnapshot{Score: 25}, opentivec.EvidenceAmbiguous, now))
	if empAmbig.Action != opentivec.ActionMonitor || !empAmbig.Protected || empAmbig.AllowIPBan {
		t.Fatalf("established employee with ambiguous rule on static NAT should stay monitored: %+v", empAmbig)
	}

	// 2. Unverified newcomer behind the same static corporate NAT: challenged (unverified_only).
	anonDec, err := eng.Evaluate(httptest.NewRecorder(), makeReq("", "", time.Time{}, chromeUA))
	if err != nil {
		t.Fatalf("Evaluate newcomer: %v", err)
	}
	anonOut := policy.Evaluate(opentivec.EgressInputFromDecision(anonDec, opentivec.RiskSnapshot{}, "", now))
	if anonOut.Action != opentivec.ActionChallenge || anonOut.Scope != opentivec.IsolationScopeUnverifiedOnly || anonOut.AllowIPBan {
		t.Fatalf("unverified newcomer behind static NAT IP ban should be challenged unverified_only: %+v", anonOut)
	}

	// 3. Employee request with cross-header forgery signal: fail-closed entity challenge.
	forgedReq := makeReq("alice", opentivec.NewDeviceID(), now.Add(-24*time.Hour), chromeUA)
	forgedReq.Header.Set("Sec-CH-UA-Platform", `"macOS"`)
	forgedDec, err := eng.Evaluate(httptest.NewRecorder(), forgedReq)
	if err != nil {
		t.Fatalf("Evaluate forged: %v", err)
	}
	forgedOut := policy.Evaluate(opentivec.EgressInputFromDecision(forgedDec, opentivec.RiskSnapshot{}, "", now))
	if forgedOut.Action != opentivec.ActionChallenge || forgedOut.Scope != opentivec.IsolationScopeEntityOnly || forgedOut.Protected {
		t.Fatalf("forged header request must be challenged at entity scope: %+v (signals=%v)", forgedOut, forgedDec.Signals)
	}

	// 4. Cloned twin credential behind the same static NAT: TwinSplit must veto protection.
	twinDevID := opentivec.NewDeviceID()
	twinDevDigest := opentivec.IdentityDigest(secret, opentivec.KindDevice, twinDevID)
	olderReq := makeReq("bob", twinDevID, now.Add(-12*time.Hour), chromeUA)
	twinTok, twinClaims := opentivec.SealDeviceTokenClaims(secret, opentivec.SiteScope(host), opentivec.DeviceTokenClaims{
		DeviceID:  twinDevID,
		IssuedAt:  now.Add(-2 * time.Hour),
		ExpiresAt: now.Add(24 * time.Hour),
	})
	if err := store.MarkRecovered(ctx, opentivec.Owner(host, ""), twinDevDigest, opentivec.TokenDigest(secret, twinClaims.TokenID), twinClaims.IssuedAt, twinClaims.ExpiresAt); err != nil {
		t.Fatalf("MarkRecovered: %v", err)
	}
	// Trigger older credential first so the recovered twin is marked conflicted.
	if _, err := eng.Evaluate(httptest.NewRecorder(), olderReq); err != nil {
		t.Fatalf("Evaluate older credential: %v", err)
	}
	twinReq := httptest.NewRequest(http.MethodGet, "https://"+host+"/dashboard", nil)
	twinReq.Host = host
	twinReq.Header.Set("User-Agent", chromeUA)
	twinReq.Header.Set("X-Test-Subject", "bob")
	twinReq.AddCookie(&http.Cookie{Name: opentivec.DefaultDeviceCookieName, Value: twinTok})
	twinDec, err := eng.Evaluate(httptest.NewRecorder(), twinReq)
	if err != nil {
		t.Fatalf("Evaluate twin: %v", err)
	}
	if !twinDec.TwinSplit {
		t.Fatalf("expected Engine to detect TwinSplit, got %+v", twinDec)
	}
	twinOut := policy.Evaluate(opentivec.EgressInputFromDecision(twinDec, opentivec.RiskSnapshot{}, "", now))
	if twinOut.Action != opentivec.ActionChallenge || twinOut.Scope != opentivec.IsolationScopeEntityOnly || twinOut.Protected {
		t.Fatalf("TwinSplit credential must not be protected behind static NAT: %+v", twinOut)
	}

	// 5. Entity with recent 7-day ban history (Store.Flagged) behind static NAT: must not be protected.
	flaggedSubj := "carol"
	flaggedSubjID := opentivec.Identifier{
		Kind:   opentivec.KindSubject,
		Digest: opentivec.IdentityDigest(secret, opentivec.KindSubject, flaggedSubj),
		Label:  "carol",
		TTLMs:  time.Minute.Milliseconds(),
	}
	if _, err := store.PutBan(ctx, opentivec.Ban{Host: host, Source: "prior-abuse"}, []opentivec.Identifier{flaggedSubjID}, now.Add(-time.Hour)); err != nil {
		t.Fatalf("PutBan prior subject: %v", err)
	}
	carolDec, err := eng.Evaluate(httptest.NewRecorder(), makeReq(flaggedSubj, opentivec.NewDeviceID(), now.Add(-24*time.Hour), chromeUA))
	if err != nil {
		t.Fatalf("Evaluate carol: %v", err)
	}
	flagged, err := store.Flagged(ctx, host, "", flaggedSubjID, now)
	if err != nil || !flagged {
		t.Fatalf("expected carol to be flagged in 7d history, flagged=%v err=%v", flagged, err)
	}
	carolIn := opentivec.EgressInputFromDecision(carolDec, opentivec.RiskSnapshot{}, "", now)
	carolIn.EntityFlagged = flagged
	carolOut := policy.Evaluate(carolIn)
	if carolOut.Action != opentivec.ActionChallenge || carolOut.Protected {
		t.Fatalf("recently banned entity must not be protected behind static NAT: %+v", carolOut)
	}

	// 6. Directly banned offending device behind static NAT: blocked at entity_only without IP ban.
	badDevReq := makeReq("mallory", opentivec.NewDeviceID(), now.Add(-24*time.Hour), chromeUA)
	if _, err := eng.BanVisitor(ctx, badDevReq, "waf", "exploit", time.Hour); err != nil {
		t.Fatalf("BanVisitor: %v", err)
	}
	badDec, err := eng.Evaluate(httptest.NewRecorder(), badDevReq)
	if err != nil {
		t.Fatalf("Evaluate banned device: %v", err)
	}
	badOut := policy.Evaluate(opentivec.EgressInputFromDecision(badDec, opentivec.RiskSnapshot{}, "", now))
	if badOut.Action != opentivec.ActionBlock || badOut.Scope != opentivec.IsolationScopeEntityOnly || badOut.AllowIPBan {
		t.Fatalf("directly banned device behind static NAT must block entity_only: %+v", badOut)
	}
}

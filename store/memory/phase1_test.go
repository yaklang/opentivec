package memory_test

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/yaklang/opentivec"
	"github.com/yaklang/opentivec/fingerprint"
	"github.com/yaklang/opentivec/store/memory"
)

func TestAnchorPreserveLiftRebanAndNoPoison(t *testing.T) {
	ctx := context.Background()
	s := memory.New()
	now := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	const host, net = "a.com", "203.0.113.0"

	f1 := makeFeatures("base-f1")
	f2 := makeFeatures("drift-f2")
	f3 := makeFeatures("drift-f3")
	devID := "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	devDigest := "dev-anchor-1"
	devRef := opentivec.Identifier{Kind: opentivec.KindDevice, Digest: devDigest, Label: "d1", TTLMs: (2 * time.Hour).Milliseconds()}

	if _, _, err := s.StoreFingerprintWithAnchor(ctx, host, "", devDigest, devID, "tok1", f1, net, nil, true, now); err != nil {
		t.Fatal(err)
	}
	ent1, err := s.PutBan(ctx, opentivec.Ban{Host: host}, []opentivec.Identifier{devRef}, now.Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}

	// Drift F1 -> F2 -> F3 while banned: anchor locks F1 and never overwrites with F2.
	if _, _, err := s.StoreFingerprintWithAnchor(ctx, host, "", devDigest, devID, "tok1", f2, net, nil, true, now.Add(2*time.Minute)); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.StoreFingerprintWithAnchor(ctx, host, "", devDigest, devID, "tok1", f3, net, nil, true, now.Add(3*time.Minute)); err != nil {
		t.Fatal(err)
	}

	// Anchor matches F1; baseline matches F3; F2 matches neither.
	res, err := s.RecoverFingerprintViews(ctx, host, "", f1, net, nil, nil, opentivec.RecoveryOptions{IncludeBannedAnchors: true}, now.Add(4*time.Minute))
	if err != nil || res.Status != opentivec.RecoveryMatched || res.Match.ID != devID || res.Match.View != opentivec.RecoverViewAnchor || res.FlaggedCandidates != 1 {
		t.Fatalf("anchor recovery F1: res=%+v err=%v", res, err)
	}
	resF3, err := s.RecoverFingerprintViews(ctx, host, "", f3, net, nil, nil, opentivec.RecoveryOptions{IncludeBannedAnchors: true}, now.Add(4*time.Minute))
	if err != nil || resF3.Status != opentivec.RecoveryMatched || resF3.Match.ID != devID || resF3.Match.View != opentivec.RecoverViewBaseline {
		t.Fatalf("baseline recovery F3: res=%+v err=%v", resF3, err)
	}
	resF2, err := s.RecoverFingerprintViews(ctx, host, "", f2, net, nil, nil, opentivec.RecoveryOptions{IncludeBannedAnchors: true}, now.Add(4*time.Minute))
	if err != nil || resF2.Status != opentivec.RecoveryNone {
		t.Fatalf("intermediate F2 should not match: res=%+v err=%v", resF2, err)
	}

	// With IncludeBannedAnchors=false, F1 does not match.
	resOff, err := s.RecoverFingerprintViews(ctx, host, "", f1, net, nil, nil, opentivec.RecoveryOptions{IncludeBannedAnchors: false}, now.Add(4*time.Minute))
	if err != nil || resOff.Status != opentivec.RecoveryNone {
		t.Fatalf("IncludeBannedAnchors=false should not match anchor: res=%+v err=%v", resOff, err)
	}

	// Lift invalidates anchor immediately; re-ban does not resurrect old ent1 anchor.
	if err := s.LiftEntity(ctx, opentivec.Owner(host, ""), ent1, now.Add(5*time.Minute)); err != nil {
		t.Fatal(err)
	}
	resLifted, err := s.RecoverFingerprintViews(ctx, host, "", f1, net, nil, nil, opentivec.RecoveryOptions{IncludeBannedAnchors: true}, now.Add(6*time.Minute))
	if err != nil || resLifted.Status != opentivec.RecoveryNone {
		t.Fatalf("lifted anchor must not match: res=%+v err=%v", resLifted, err)
	}
	if _, err := s.PutBan(ctx, opentivec.Ban{Host: host}, []opentivec.Identifier{devRef}, now.Add(20*time.Minute)); err != nil {
		t.Fatal(err)
	}
	resReban, err := s.RecoverFingerprintViews(ctx, host, "", f1, net, nil, nil, opentivec.RecoveryOptions{IncludeBannedAnchors: true}, now.Add(21*time.Minute))
	if err != nil || resReban.Status != opentivec.RecoveryNone {
		t.Fatalf("old ent1 anchor resurrected after re-ban: res=%+v err=%v", resReban, err)
	}

	// Post-ban first report (empty baseline) must leave empty tombstone and never become anchor.
	poisonDigest := "dev-poison-1"
	poisonID := "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	poisonRef := opentivec.Identifier{Kind: opentivec.KindDevice, Digest: poisonDigest, Label: "p1", TTLMs: (2 * time.Hour).Milliseconds()}
	if _, err := s.PutBan(ctx, opentivec.Ban{Host: host}, []opentivec.Identifier{poisonRef}, now.Add(25*time.Minute)); err != nil {
		t.Fatal(err)
	}
	fp1 := makeFeatures("poison-1")
	fp2 := makeFeatures("poison-2")
	if _, _, err := s.StoreFingerprintWithAnchor(ctx, host, "", poisonDigest, poisonID, "tp1", fp1, net, nil, true, now.Add(26*time.Minute)); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.StoreFingerprintWithAnchor(ctx, host, "", poisonDigest, poisonID, "tp1", fp2, net, nil, true, now.Add(27*time.Minute)); err != nil {
		t.Fatal(err)
	}
	resPoison, err := s.RecoverFingerprintViews(ctx, host, "", fp1, net, nil, nil, opentivec.RecoveryOptions{IncludeBannedAnchors: true}, now.Add(28*time.Minute))
	if err != nil || resPoison.Status != opentivec.RecoveryNone {
		t.Fatalf("post-ban first report became anchor: res=%+v err=%v", resPoison, err)
	}
}

func TestAnchorOversizedSkippedAndConcurrentSafe(t *testing.T) {
	ctx := context.Background()
	s := memory.New()
	now := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	const host, net = "a.com", "203.0.113.0"

	// Oversized baseline (>8192 bytes) is safely skipped without erroring StoreFingerprintWithAnchor.
	huge := make(fingerprint.Features)
	for i := range 80 {
		huge[fmt.Sprintf("f%02d", i)] = strings.Repeat("x", 120)
	}
	hugeDigest := "dev-huge"
	hugeID := "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
	if _, _, err := s.StoreFingerprintWithAnchor(ctx, host, "", hugeDigest, hugeID, "t", huge, net, nil, true, now); err != nil {
		t.Fatal(err)
	}
	if _, err := s.PutBan(ctx, opentivec.Ban{Host: host}, []opentivec.Identifier{{Kind: opentivec.KindDevice, Digest: hugeDigest, TTLMs: time.Hour.Milliseconds()}}, now.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.StoreFingerprintWithAnchor(ctx, host, "", hugeDigest, hugeID, "t", makeFeatures("small"), net, nil, true, now.Add(2*time.Second)); err != nil {
		t.Fatalf("oversized anchor should be skipped without error, got %v", err)
	}

	// Concurrent post-ban writes must preserve the pre-ban baseline F1 under -race.
	orig := makeFeatures("race-orig")
	raceDigest := "dev-race"
	raceID := "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd"
	if _, _, err := s.StoreFingerprintWithAnchor(ctx, host, "", raceDigest, raceID, "t", orig, net, nil, true, now); err != nil {
		t.Fatal(err)
	}
	if _, err := s.PutBan(ctx, opentivec.Ban{Host: host}, []opentivec.Identifier{{Kind: opentivec.KindDevice, Digest: raceDigest, TTLMs: time.Hour.Milliseconds()}}, now.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for i := range 16 {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			drifted := makeFeatures(fmt.Sprintf("race-drift-%d", idx))
			if _, _, err := s.StoreFingerprintWithAnchor(ctx, host, "", raceDigest, raceID, "t", drifted, net, nil, true, now.Add(time.Duration(idx+2)*time.Second)); err != nil {
				t.Errorf("goroutine %d: %v", idx, err)
			}
		}(i)
	}
	wg.Wait()

	res, err := s.RecoverFingerprintViews(ctx, host, "", orig, net, nil, nil, opentivec.RecoveryOptions{IncludeBannedAnchors: true}, now.Add(time.Minute))
	if err != nil || res.Status != opentivec.RecoveryMatched || res.Match.ID != raceID || res.Match.View != opentivec.RecoverViewAnchor {
		t.Fatalf("concurrent anchor lost pre-ban baseline: res=%+v err=%v", res, err)
	}
}

func TestRecoverySummaryTruncationAndDedup(t *testing.T) {
	ctx := context.Background()
	s := memory.New()
	now := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	const host, net = "a.com", "203.0.113.0"

	// Fill network index to maxPerNetwork (200) -> miss must report RecoveryTruncated.
	for i := range 205 {
		d := fmt.Sprintf("dev-%03d", i)
		id := fmt.Sprintf("%064x", i+1)
		if _, _, err := s.StoreFingerprintWithAnchor(ctx, host, "", d, id, "t", makeFeatures(d), net, nil, false, now.Add(time.Duration(i)*time.Second)); err != nil {
			t.Fatal(err)
		}
	}
	resMiss, err := s.RecoverFingerprintViews(ctx, host, "", makeFeatures("non-existent"), net, nil, nil, opentivec.RecoveryOptions{}, now.Add(10*time.Minute))
	if err != nil || resMiss.Status != opentivec.RecoveryTruncated || !resMiss.Truncated {
		t.Fatalf("expected truncated miss, got res=%+v err=%v", resMiss, err)
	}

	// Same device matching both baseline and anchor deduplicates to 1 match with View == "".
	sameNet := "198.51.100.0"
	f := makeFeatures("same-dev")
	devDigest := "dev-dedup"
	devID := "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"
	if _, _, err := s.StoreFingerprintWithAnchor(ctx, host, "", devDigest, devID, "t", f, sameNet, nil, true, now); err != nil {
		t.Fatal(err)
	}
	if _, err := s.PutBan(ctx, opentivec.Ban{Host: host}, []opentivec.Identifier{{Kind: opentivec.KindDevice, Digest: devDigest, TTLMs: time.Hour.Milliseconds()}}, now.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.StoreFingerprintWithAnchor(ctx, host, "", devDigest, devID, "t", f, sameNet, nil, true, now.Add(2*time.Second)); err != nil {
		t.Fatal(err)
	}
	resDedup, err := s.RecoverFingerprintViews(ctx, host, "", f, sameNet, nil, nil, opentivec.RecoveryOptions{IncludeBannedAnchors: true}, now.Add(3*time.Second))
	if err != nil || resDedup.Status != opentivec.RecoveryMatched || resDedup.MatchedCandidates != 1 || resDedup.Match.View != opentivec.RecoverViewBaseline {
		t.Fatalf("dedup failed: res=%+v err=%v", resDedup, err)
	}
}

func TestEgressActivityIntervalsAndExpiry(t *testing.T) {
	ctx := context.Background()
	s := memory.New()
	now := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	window := 2 * time.Hour
	step := 15 * time.Minute

	// 5 devices in bucket 0 -> RawDevices=5, ActiveDevices=0, Busy=false.
	for i := range 5 {
		st, err := s.RecordEgressActivity(ctx, "a.com", "ip1", fmt.Sprintf("d%d", i), window, 5, 2, step, now.Add(time.Duration(i)*time.Second))
		if err != nil {
			t.Fatal(err)
		}
		if st.ActiveDevices != 0 || st.DeviceActive || st.Busy {
			t.Fatalf("bucket 0 dev %d: %+v", i, st)
		}
	}
	// Repeat inside bucket 0 still keeps ActiveDevices=0.
	st, err := s.RecordEgressActivity(ctx, "a.com", "ip1", "d0", window, 5, 2, step, now.Add(5*time.Minute))
	if err != nil || st.RawDevices != 5 || st.ActiveDevices != 0 || st.Busy {
		t.Fatalf("same bucket repeat: %+v err=%v", st, err)
	}

	// Crossing into bucket 1 qualifies each device; 5th flips Busy=true.
	t2 := now.Add(16 * time.Minute)
	for i := range 5 {
		st, err = s.RecordEgressActivity(ctx, "a.com", "ip1", fmt.Sprintf("d%d", i), window, 5, 2, step, t2.Add(time.Duration(i)*time.Second))
		if err != nil {
			t.Fatal(err)
		}
		if !st.DeviceActive || st.ActiveDevices != i+1 || st.Busy != (i == 4) {
			t.Fatalf("bucket 1 dev %d: %+v", i, st)
		}
	}

	// At +2h05m, bucket 0 (+0m) has expired while bucket 1 (+16m) is still within window.
	// Without a new visit, EgressStats must immediately drop all 5 devices from ActiveDevices
	// (each now only has 1 live bucket < 2) while keeping RawDevices == 5!
	t3 := now.Add(2*time.Hour + 5*time.Minute)
	midStats, err := s.EgressStats(ctx, "a.com", "ip1", window, t3)
	if err != nil || midStats.RawDevices != 5 || midStats.ActiveDevices != 0 {
		t.Fatalf("after bucket 0 aged out: stats=%+v err=%v, want raw=5 active=0", midStats, err)
	}
	// Visiting again at +2h05m gives d0 bucket 1 (+16m) + current bucket (+2h05m) -> active again!
	st, err = s.RecordEgressActivity(ctx, "a.com", "ip1", "d0", window, 5, 2, step, t3)
	if err != nil || !st.DeviceActive || st.ActiveDevices != 1 {
		t.Fatalf("d0 re-activated at +2h05m: %+v err=%v", st, err)
	}

	// After full window expiry with no activity, EgressStats returns all zeros and Busy=false.
	tExpired := t3.Add(3 * time.Hour)
	stats, err := s.EgressStats(ctx, "a.com", "ip1", window, tExpired)
	if err != nil || stats.RawDevices != 0 || stats.ActiveDevices != 0 || stats.Busy {
		t.Fatalf("expired EgressStats: %+v err=%v", stats, err)
	}
}

func TestAnchorRenewalTakeoverDualScopeLegacyAndExternal(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	const host, tenant, net = "a.com", "acme", "203.0.113.0"

	t.Run("pre-upgrade undated dev:fp never becomes anchor", func(t *testing.T) {
		s := memory.New()
		fLegacy := makeFeatures("legacy-undated")
		fDrift := makeFeatures("legacy-drift")
		devID := "1111111111111111111111111111111111111111111111111111111111111111"
		// Legacy StoreFingerprint leaves timestamp metadata unset.
		if _, err := s.StoreFingerprint(ctx, host, "d-leg", devID, "t", fLegacy, net, nil, now); err != nil {
			t.Fatal(err)
		}
		if _, err := s.PutBan(ctx, opentivec.Ban{Host: host}, []opentivec.Identifier{{Kind: opentivec.KindDevice, Digest: "d-leg", TTLMs: time.Hour.Milliseconds()}}, now.Add(time.Minute)); err != nil {
			t.Fatal(err)
		}
		if _, _, err := s.StoreFingerprintWithAnchor(ctx, host, "", "d-leg", devID, "t", fDrift, net, nil, true, now.Add(2*time.Minute)); err != nil {
			t.Fatal(err)
		}
		res, err := s.RecoverFingerprintViews(ctx, host, "", fLegacy, net, nil, nil, opentivec.RecoveryOptions{IncludeBannedAnchors: true}, now.Add(3*time.Minute))
		if err != nil || res.Status != opentivec.RecoveryNone {
			t.Fatalf("undated pre-upgrade dev:fp became anchor: res=%+v err=%v", res, err)
		}
	})

	t.Run("entity merge takeover and dual site+tenant expiry preserve anchor", func(t *testing.T) {
		s := memory.New()
		f0 := makeFeatures("merge-f0")
		f1 := makeFeatures("merge-f1")
		devID := "2222222222222222222222222222222222222222222222222222222222222222"
		devRef := opentivec.Identifier{Kind: opentivec.KindDevice, Digest: "d-merge", TTLMs: time.Hour.Milliseconds()}
		subjRef := opentivec.Identifier{Kind: opentivec.KindSubject, Digest: "s-merge", TTLMs: (3 * time.Hour).Milliseconds()}

		if _, _, err := s.StoreFingerprintWithAnchor(ctx, host, tenant, "d-merge", devID, "t", f0, net, nil, true, now); err != nil {
			t.Fatal(err)
		}
		// Site ban E1 (1h), separate subject ban E2 (3h).
		if _, err := s.PutBan(ctx, opentivec.Ban{Host: host, Tenant: tenant}, []opentivec.Identifier{devRef}, now.Add(time.Minute)); err != nil {
			t.Fatal(err)
		}
		if _, err := s.PutBan(ctx, opentivec.Ban{Host: host, Tenant: tenant}, []opentivec.Identifier{subjRef}, now.Add(time.Minute)); err != nil {
			t.Fatal(err)
		}
		// Drift F0 -> F1 under E1.
		if _, _, err := s.StoreFingerprintWithAnchor(ctx, host, tenant, "d-merge", devID, "t", f1, net, nil, true, now.Add(2*time.Minute)); err != nil {
			t.Fatal(err)
		}
		// Merge device from E1 into E2 via PutBan{subj, dev}.
		if _, err := s.PutBan(ctx, opentivec.Ban{Host: host, Tenant: tenant}, []opentivec.Identifier{subjRef, devRef}, now.Add(3*time.Minute)); err != nil {
			t.Fatal(err)
		}
		resMerged, err := s.RecoverFingerprintViews(ctx, host, tenant, f0, net, nil, nil, opentivec.RecoveryOptions{IncludeBannedAnchors: true}, now.Add(4*time.Minute))
		if err != nil || resMerged.Status != opentivec.RecoveryMatched || resMerged.Match.ID != devID || resMerged.Match.View != opentivec.RecoverViewAnchor {
			t.Fatalf("anchor lost after PutBan takeover: res=%+v err=%v", resMerged, err)
		}

		// Add tenant ban (4h) while site ban (1h) is still live -> site expires at +1h05m, tenant still keeps anchor alive!
		tenantDev := opentivec.Identifier{Kind: opentivec.KindDevice, Digest: "d-merge", TTLMs: (4 * time.Hour).Milliseconds()}
		if _, err := s.PutBan(ctx, opentivec.Ban{Host: host, Tenant: tenant, TenantScope: true}, []opentivec.Identifier{tenantDev}, now.Add(10*time.Minute)); err != nil {
			t.Fatal(err)
		}
		resAfterSiteExp, err := s.RecoverFingerprintViews(ctx, host, tenant, f0, net, nil, nil, opentivec.RecoveryOptions{IncludeBannedAnchors: true}, now.Add(2*time.Hour))
		if err != nil || resAfterSiteExp.Status != opentivec.RecoveryMatched || resAfterSiteExp.Match.ID != devID || resAfterSiteExp.Match.View != opentivec.RecoverViewAnchor {
			t.Fatalf("anchor lost after site ban expired while tenant ban active: res=%+v err=%v", resAfterSiteExp, err)
		}
	})

	t.Run("external ban checker backs and invalidates anchor", func(t *testing.T) {
		extActive := false
		checker := func(_ context.Context, _, _, dev string, cur time.Time) ([]opentivec.ActiveBanRef, error) {
			if !extActive || dev != "d-ext" {
				return nil, nil
			}
			return []opentivec.ActiveBanRef{{
				Scope:     "scored:a.com",
				Entity:    "scored-ent-1",
				SinceMs:   now.Add(time.Minute).UnixMilli(),
				ExpiresMs: now.Add(2 * time.Hour).UnixMilli(),
			}}, nil
		}
		s := memory.New(memory.WithExternalBanChecker(checker))
		f0 := makeFeatures("ext-f0")
		f1 := makeFeatures("ext-f1")
		devID := "3333333333333333333333333333333333333333333333333333333333333333"

		// Pre-ban baseline at T0 (before external ban starts at T+1m).
		if _, _, err := s.StoreFingerprintWithAnchor(ctx, host, "", "d-ext", devID, "t", f0, net, nil, true, now); err != nil {
			t.Fatal(err)
		}
		// External scored ban activates at T+1m, then post-ban drift at T+2m captures anchor.
		extActive = true
		if _, _, err := s.StoreFingerprintWithAnchor(ctx, host, "", "d-ext", devID, "t", f1, net, nil, true, now.Add(2*time.Minute)); err != nil {
			t.Fatal(err)
		}
		res, err := s.RecoverFingerprintViews(ctx, host, "", f0, net, nil, nil, opentivec.RecoveryOptions{IncludeBannedAnchors: true}, now.Add(3*time.Minute))
		if err != nil || res.Status != opentivec.RecoveryMatched || res.Match.ID != devID || res.Match.View != opentivec.RecoverViewAnchor || res.FlaggedCandidates != 1 {
			t.Fatalf("external ban anchor recovery: res=%+v err=%v", res, err)
		}
		// External ban lifted -> immediately invalid!
		extActive = false
		resLifted, err := s.RecoverFingerprintViews(ctx, host, "", f0, net, nil, nil, opentivec.RecoveryOptions{IncludeBannedAnchors: true}, now.Add(4*time.Minute))
		if err != nil || resLifted.Status != opentivec.RecoveryNone {
			t.Fatalf("lifted external ban anchor still matched: res=%+v err=%v", resLifted, err)
		}
	})

	t.Run("large office 200 devices activates EgressActivityStore", func(t *testing.T) {
		s := memory.New()
		step := 30 * time.Minute
		win := 12 * time.Hour
		for i := range 200 {
			st, err := s.RecordEgressActivity(ctx, host, "ip-big", fmt.Sprintf("d-%03d", i), win, 5, 2, step, now.Add(time.Duration(i)*time.Second))
			if err != nil || st.Busy {
				t.Fatalf("bucket 0 dev %d: st=%+v err=%v", i, st, err)
			}
		}
		t2 := now.Add(31 * time.Minute)
		busy := false
		for i := range 200 {
			st, err := s.RecordEgressActivity(ctx, host, "ip-big", fmt.Sprintf("d-%03d", i), win, 5, 2, step, t2.Add(time.Duration(i)*time.Second))
			if err != nil {
				t.Fatal(err)
			}
			if st.Busy {
				busy = true
				break
			}
		}
		if !busy {
			t.Fatal("200-device fixed-order office did not activate BusyEgress in memory store")
		}
	})

	t.Run("sister-site drift on shared tenant preserves site-a anchor", func(t *testing.T) {
		s := memory.New()
		f0 := makeFeatures("mem-sister-f0")
		f1 := makeFeatures("mem-sister-f1")
		if _, _, err := s.StoreFingerprintWithAnchor(ctx, "a.example.com", "t1", "d-sis", "dev-sis", "t", f0, net, nil, true, now); err != nil {
			t.Fatal(err)
		}
		if _, err := s.PutBan(ctx, opentivec.Ban{Host: "a.example.com", Tenant: "t1"}, []opentivec.Identifier{{Kind: opentivec.KindDevice, Digest: "d-sis", TTLMs: time.Hour.Milliseconds()}}, now.Add(time.Minute)); err != nil {
			t.Fatal(err)
		}
		// Drift reported on unbanned sister site b.example.com sharing tenant t1 baseline.
		if _, _, err := s.StoreFingerprintWithAnchor(ctx, "b.example.com", "t1", "d-sis", "dev-sis", "t", f1, net, nil, true, now.Add(2*time.Minute)); err != nil {
			t.Fatal(err)
		}
		resA, err := s.RecoverFingerprintViews(ctx, "a.example.com", "t1", f0, net, nil, nil, opentivec.RecoveryOptions{IncludeBannedAnchors: true}, now.Add(3*time.Minute))
		if err != nil || resA.Status != opentivec.RecoveryMatched || resA.Match.ID != "dev-sis" || resA.Match.View != opentivec.RecoverViewAnchor {
			t.Fatalf("site-a recovery after sister-site drift: res=%+v err=%v", resA, err)
		}
		resB, err := s.RecoverFingerprintViews(ctx, "b.example.com", "t1", f0, net, nil, nil, opentivec.RecoveryOptions{IncludeBannedAnchors: true}, now.Add(3*time.Minute))
		if err != nil || resB.Status != opentivec.RecoveryNone {
			t.Fatalf("unbanned sister site b must not recover site-a anchor: res=%+v err=%v", resB, err)
		}
	})

	t.Run("external ban with zero SinceMs fails closed to tombstone", func(t *testing.T) {
		extActive := false
		checker := func(_ context.Context, _, _, dev string, _ time.Time) ([]opentivec.ActiveBanRef, error) {
			if !extActive || dev != "d-ext0" {
				return nil, nil
			}
			return []opentivec.ActiveBanRef{{
				Scope:     "scored:a.example.com",
				Entity:    "scored-zero-since",
				SinceMs:   0,
				ExpiresMs: now.Add(2 * time.Hour).UnixMilli(),
			}}, nil
		}
		s := memory.New(memory.WithExternalBanChecker(checker))
		f0 := makeFeatures("mem-ext0-f0")
		f1 := makeFeatures("mem-ext0-f1")
		if _, _, err := s.StoreFingerprintWithAnchor(ctx, host, "", "d-ext0", "dev-ext0", "t", f0, net, nil, true, now); err != nil {
			t.Fatal(err)
		}
		extActive = true
		if _, _, err := s.StoreFingerprintWithAnchor(ctx, host, "", "d-ext0", "dev-ext0", "t", f1, net, nil, true, now.Add(2*time.Minute)); err != nil {
			t.Fatal(err)
		}
		res, err := s.RecoverFingerprintViews(ctx, host, "", f0, net, nil, nil, opentivec.RecoveryOptions{IncludeBannedAnchors: true}, now.Add(3*time.Minute))
		if err != nil || res.Status != opentivec.RecoveryNone {
			t.Fatalf("external ban with SinceMs=0 must fail closed to tombstone: res=%+v err=%v", res, err)
		}
	})

	t.Run("200 sequential entity migrations prune bindings and keep anchor", func(t *testing.T) {
		s := memory.New()
		f0 := makeFeatures("mem-mig-f0")
		f1 := makeFeatures("mem-mig-f1")
		cur := now
		if _, _, err := s.StoreFingerprintWithAnchor(ctx, host, "", "d-mig", "dev-mig", "t", f0, net, nil, true, cur); err != nil {
			t.Fatal(err)
		}
		dev := opentivec.Identifier{Kind: opentivec.KindDevice, Digest: "d-mig", TTLMs: time.Hour.Milliseconds()}
		cur = cur.Add(time.Minute)
		if _, err := s.PutBan(ctx, opentivec.Ban{Host: host}, []opentivec.Identifier{dev}, cur); err != nil {
			t.Fatal(err)
		}
		cur = cur.Add(time.Minute)
		if _, _, err := s.StoreFingerprintWithAnchor(ctx, host, "", "d-mig", "dev-mig", "t", f1, net, nil, true, cur); err != nil {
			t.Fatal(err)
		}
		for i := range 200 {
			cur = cur.Add(time.Second)
			subj := opentivec.Identifier{Kind: opentivec.KindSubject, Digest: fmt.Sprintf("sub-%03d", i), TTLMs: (2 * time.Hour).Milliseconds()}
			if _, err := s.PutBan(ctx, opentivec.Ban{Host: host}, []opentivec.Identifier{subj}, cur); err != nil {
				t.Fatal(err)
			}
			cur = cur.Add(time.Second)
			devExt := opentivec.Identifier{Kind: opentivec.KindDevice, Digest: "d-mig", TTLMs: (2 * time.Hour).Milliseconds()}
			if _, err := s.PutBan(ctx, opentivec.Ban{Host: host}, []opentivec.Identifier{subj, devExt}, cur); err != nil {
				t.Fatal(err)
			}
		}
		res, err := s.RecoverFingerprintViews(ctx, host, "", f0, net, nil, nil, opentivec.RecoveryOptions{IncludeBannedAnchors: true}, cur.Add(time.Minute))
		if err != nil || res.Status != opentivec.RecoveryMatched || res.Match.ID != "dev-mig" || res.Match.View != opentivec.RecoverViewAnchor {
			t.Fatalf("after 200 entity migrations: res=%+v err=%v", res, err)
		}
	})
}

func TestEgressActivityEvictsUnqualifiedWhenFull(t *testing.T) {
	ctx := context.Background()
	s := memory.New()
	now := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	window := 24 * time.Hour
	step := 30 * time.Minute

	// Fill the bucket table with 1024 single-interval transient devices.
	for i := range 1024 {
		st, err := s.RecordEgressActivity(ctx, "a.com", "ip-full", fmt.Sprintf("transient-%04d", i), window, 5, 2, step, now.Add(time.Duration(i)*time.Millisecond))
		if err != nil || st.ActiveDevices != 0 || st.Busy {
			t.Fatalf("transient %d: st=%+v err=%v", i, st, err)
		}
	}

	// Five recurring devices arriving in bucket 0 should evict oldest unqualified entries and
	// qualify when they return in bucket 1.
	t1 := now.Add(5 * time.Minute)
	for i := range 5 {
		st, err := s.RecordEgressActivity(ctx, "a.com", "ip-full", fmt.Sprintf("recurring-%d", i), window, 5, 2, step, t1.Add(time.Duration(i)*time.Second))
		if err != nil || st.DeviceActive || st.Busy {
			t.Fatalf("recurring bucket 0 dev %d: st=%+v err=%v", i, st, err)
		}
	}

	t2 := now.Add(35 * time.Minute)
	for i := range 5 {
		st, err := s.RecordEgressActivity(ctx, "a.com", "ip-full", fmt.Sprintf("recurring-%d", i), window, 5, 2, step, t2.Add(time.Duration(i)*time.Second))
		if err != nil {
			t.Fatalf("recurring bucket 1 dev %d: %v", i, err)
		}
		if !st.DeviceActive || st.ActiveDevices != i+1 || st.Busy != (i == 4) {
			t.Fatalf("recurring bucket 1 dev %d: got %+v, want active=%d deviceActive=true busy=%t", i, st, i+1, i == 4)
		}
	}

	// Additional single-interval transient devices must not evict already-qualified entries.
	t3 := t2.Add(time.Minute)
	for i := range 1024 {
		if _, err := s.RecordEgressActivity(ctx, "a.com", "ip-full", fmt.Sprintf("late-transient-%04d", i), window, 5, 2, step, t3.Add(time.Duration(i)*time.Millisecond)); err != nil {
			t.Fatalf("late transient %d: %v", i, err)
		}
	}
	st, err := s.RecordEgressActivity(ctx, "a.com", "ip-full", "recurring-0", window, 5, 2, step, t3.Add(35*time.Minute))
	if err != nil || !st.DeviceActive || !st.Busy {
		t.Fatalf("qualified device lost after transient traffic: st=%+v err=%v", st, err)
	}
}

func TestEgressDedupActivityBoundsPerSlotBuckets(t *testing.T) {
	ctx := context.Background()
	s := memory.New()
	now := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	window := 24 * time.Hour
	step := 30 * time.Minute

	// Two devices sharing one slot across two intervals still deduplicate to one active slot.
	for _, dev := range []string{"dup-a", "dup-b"} {
		st, err := s.RecordEgressDedupActivity(ctx, "a.com", "ip-pair", dev, "fp:pair", window, 2, 2, step, now)
		if err != nil || st.DeviceActive || st.ActiveDevices != 0 || st.Busy {
			t.Fatalf("pair bucket 0 %s: st=%+v err=%v", dev, st, err)
		}
	}
	tPair := now.Add(step + time.Minute)
	for _, dev := range []string{"dup-a", "dup-b"} {
		st, err := s.RecordEgressDedupActivity(ctx, "a.com", "ip-pair", dev, "fp:pair", window, 2, 2, step, tPair)
		if err != nil || !st.DeviceActive || st.ActiveDevices != 1 || st.Busy {
			t.Fatalf("pair bucket 1 %s: st=%+v err=%v", dev, st, err)
		}
	}

	// Many devices sharing one slot must not saturate the bucket table for distinct slots.
	for i := range 1024 {
		st, err := s.RecordEgressDedupActivity(ctx, "a.com", "ip-dedup", fmt.Sprintf("same-slot-%04d", i), "fp:shared", window, 5, 2, step, now.Add(time.Duration(i)*time.Millisecond))
		if err != nil || st.ActiveDevices != 0 || st.Busy {
			t.Fatalf("shared-slot %d: st=%+v err=%v", i, st, err)
		}
	}

	t1 := now.Add(5 * time.Minute)
	for i := range 5 {
		st, err := s.RecordEgressDedupActivity(ctx, "a.com", "ip-dedup", fmt.Sprintf("distinct-%d", i), fmt.Sprintf("fp:distinct-%d", i), window, 5, 2, step, t1.Add(time.Duration(i)*time.Second))
		if err != nil || st.DeviceActive || st.Busy {
			t.Fatalf("distinct bucket 0 dev %d: st=%+v err=%v", i, st, err)
		}
	}

	t2 := now.Add(35 * time.Minute)
	for i := range 5 {
		st, err := s.RecordEgressDedupActivity(ctx, "a.com", "ip-dedup", fmt.Sprintf("distinct-%d", i), fmt.Sprintf("fp:distinct-%d", i), window, 5, 2, step, t2.Add(time.Duration(i)*time.Second))
		if err != nil {
			t.Fatalf("distinct bucket 1 dev %d: %v", i, err)
		}
		if !st.DeviceActive || st.ActiveDevices != i+1 || st.Busy != (i == 4) {
			t.Fatalf("distinct bucket 1 dev %d: got %+v, want active=%d deviceActive=true busy=%t", i, st, i+1, i == 4)
		}
	}
}

func TestEgressActivityExpiryDoesNotStayLockedAfterSweep(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	window := 24 * time.Hour

	for _, tc := range []struct {
		name string
		step time.Duration
	}{
		{"explicit_30m", 30 * time.Minute},
		{"default_fallback_step", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := memory.New()
			effStep := tc.step
			if effStep <= 0 {
				effStep = window / 3 // 8h fallback for minIntervals=2
			}
			// Fill 1024 qualified devices across buckets 0 and 1 so all entries are active.
			for i := range 1024 {
				dev := fmt.Sprintf("qual-%04d", i)
				if _, err := s.RecordEgressActivity(ctx, "a.com", "ip-exp", dev, window, 5, 2, tc.step, now.Add(time.Duration(i)*time.Millisecond)); err != nil {
					t.Fatal(err)
				}
			}
			tSecond := now.Add(effStep + time.Minute)
			for i := range 1024 {
				dev := fmt.Sprintf("qual-%04d", i)
				if _, err := s.RecordEgressActivity(ctx, "a.com", "ip-exp", dev, window, 5, 2, tc.step, tSecond.Add(time.Duration(i)*time.Millisecond)); err != nil {
					t.Fatal(err)
				}
			}

			// Probe just before bucket 0 expires: all 1024 are still live and qualified,
			// so this probe is untracked and must not extend table expiry or block post-expiry admission.
			tBeforeExp := now.Add(window - time.Minute)
			if _, err := s.RecordEgressActivity(ctx, "a.com", "ip-exp", "probe-before-exp", window, 5, 2, tc.step, tBeforeExp); err != nil {
				t.Fatal(err)
			}

			// Immediately after bucket 0 expires (only 2 minutes after the pre-expiry probe,
			// well inside effStep), the older bucket has aged out so all 1024 drop to 1 live bucket.
			// New recurring devices must be admitted immediately without waiting for effStep.
			tAfterB0 := now.Add(window + time.Minute)
			for i := range 5 {
				st, err := s.RecordEgressActivity(ctx, "a.com", "ip-exp", fmt.Sprintf("fresh-%d", i), window, 5, 2, tc.step, tAfterB0.Add(time.Duration(i)*time.Second))
				if err != nil {
					t.Fatal(err)
				}
				if st.DeviceActive {
					t.Fatalf("fresh-%d bucket 0 unexpectedly active: %+v", i, st)
				}
			}
			tAfterB0Next := tAfterB0.Add(effStep + time.Minute)
			for i := range 5 {
				st, err := s.RecordEgressActivity(ctx, "a.com", "ip-exp", fmt.Sprintf("fresh-%d", i), window, 5, 2, tc.step, tAfterB0Next.Add(time.Duration(i)*time.Second))
				if err != nil {
					t.Fatal(err)
				}
				if !st.DeviceActive {
					t.Fatalf("fresh-%d bucket 1 not admitted after expiry: %+v", i, st)
				}
			}

			// Separately verify rejected probes do not extend bucket-set expiry across a full window.
			s2 := memory.New()
			for i := range 1024 {
				dev := fmt.Sprintf("q2-%04d", i)
				if _, err := s2.RecordEgressActivity(ctx, "a.com", "ip-exp2", dev, window, 5, 2, tc.step, now.Add(time.Duration(i)*time.Millisecond)); err != nil {
					t.Fatal(err)
				}
			}
			for i := range 1024 {
				dev := fmt.Sprintf("q2-%04d", i)
				if _, err := s2.RecordEgressActivity(ctx, "a.com", "ip-exp2", dev, window, 5, 2, tc.step, tSecond.Add(time.Duration(i)*time.Millisecond)); err != nil {
					t.Fatal(err)
				}
			}
			for m := 1; m <= 3; m++ {
				probeAt := now.Add(window - time.Duration(4-m)*time.Minute)
				if _, err := s2.RecordEgressActivity(ctx, "a.com", "ip-exp2", fmt.Sprintf("rejected-%d", m), window, 5, 2, tc.step, probeAt); err != nil {
					t.Fatal(err)
				}
			}
			tFullExp := tSecond.Add(window + time.Minute)
			st, err := s2.RecordEgressActivity(ctx, "a.com", "ip-exp2", "post-exp", window, 5, 2, tc.step, tFullExp)
			if err != nil || st.DeviceActive {
				t.Fatalf("post-exp bucket 0: st=%+v err=%v", st, err)
			}
			st, err = s2.RecordEgressActivity(ctx, "a.com", "ip-exp2", "post-exp", window, 5, 2, tc.step, tFullExp.Add(effStep+time.Minute))
			if err != nil || !st.DeviceActive || st.ActiveDevices != 1 {
				t.Fatalf("post-exp bucket 1: st=%+v err=%v", st, err)
			}
		})
	}
}

func TestEgressActivityConcurrentSaturation(t *testing.T) {
	ctx := context.Background()
	s := memory.New()
	now := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	window := 24 * time.Hour
	step := 30 * time.Minute

	var wg sync.WaitGroup
	for g := range 8 {
		wg.Add(1)
		go func(worker int) {
			defer wg.Done()
			for i := range 150 {
				dev := fmt.Sprintf("w%d-tr-%03d", worker, i)
				if _, err := s.RecordEgressActivity(ctx, "a.com", "ip-conc", dev, window, 5, 2, step, now.Add(time.Duration(worker*150+i)*time.Millisecond)); err != nil {
					t.Errorf("worker %d iter %d: %v", worker, i, err)
				}
			}
		}(g)
	}
	wg.Wait()

	t1 := now.Add(5 * time.Minute)
	for i := range 5 {
		if _, err := s.RecordEgressActivity(ctx, "a.com", "ip-conc", fmt.Sprintf("steady-%d", i), window, 5, 2, step, t1.Add(time.Duration(i)*time.Second)); err != nil {
			t.Fatal(err)
		}
	}
	t2 := now.Add(35 * time.Minute)
	for i := range 5 {
		st, err := s.RecordEgressActivity(ctx, "a.com", "ip-conc", fmt.Sprintf("steady-%d", i), window, 5, 2, step, t2.Add(time.Duration(i)*time.Second))
		if err != nil {
			t.Fatal(err)
		}
		if !st.DeviceActive || st.ActiveDevices != i+1 || st.Busy != (i == 4) {
			t.Fatalf("steady-%d bucket 1: got %+v, want active=%d deviceActive=true busy=%t", i, st, i+1, i == 4)
		}
	}
}

func TestExternalBanSurvivesNetworkIndexEviction(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	const host, net = "a.com", "203.0.113.0"

	t.Run("anchor and baseline survive 205 neighbors while externally banned", func(t *testing.T) {
		extActive := false
		checker := func(_ context.Context, _, _, dev string, _ time.Time) ([]opentivec.ActiveBanRef, error) {
			if !extActive || dev != "d-ext-evict" {
				return nil, nil
			}
			return []opentivec.ActiveBanRef{{
				Scope:     "scored:a.com",
				Entity:    "ext-ent-1",
				SinceMs:   now.Add(time.Minute).UnixMilli(),
				ExpiresMs: now.Add(2 * time.Hour).UnixMilli(),
			}}, nil
		}
		s := memory.New(memory.WithExternalBanChecker(checker))
		f0 := makeFeatures("ext-evict-f0")
		f1 := makeFeatures("ext-evict-f1")
		devID := "4444444444444444444444444444444444444444444444444444444444444444"

		if _, _, err := s.StoreFingerprintWithAnchor(ctx, host, "", "d-ext-evict", devID, "tok", f0, net, nil, true, now); err != nil {
			t.Fatal(err)
		}
		extActive = true
		if _, _, err := s.StoreFingerprintWithAnchor(ctx, host, "", "d-ext-evict", devID, "tok", f1, net, nil, true, now.Add(2*time.Minute)); err != nil {
			t.Fatal(err)
		}

		// Push d-ext-evict out of the regular 200-entry network index.
		tFill := now.Add(3 * time.Minute)
		for i := range 205 {
			d := fmt.Sprintf("neighbor-%03d", i)
			id := fmt.Sprintf("%064x", i+100)
			if _, _, err := s.StoreFingerprintWithAnchor(ctx, host, "", d, id, "tok", makeFeatures(d), net, nil, true, tFill.Add(time.Duration(i)*time.Second)); err != nil {
				t.Fatal(err)
			}
		}

		tCheck := now.Add(10 * time.Minute)
		resAnchor, err := s.RecoverFingerprintViews(ctx, host, "", f0, net, nil, nil, opentivec.RecoveryOptions{IncludeBannedAnchors: true}, tCheck)
		if err != nil || resAnchor.Status != opentivec.RecoveryMatched || resAnchor.Match.ID != devID || resAnchor.Match.View != opentivec.RecoverViewAnchor || resAnchor.FlaggedCandidates != 1 {
			t.Fatalf("anchor recovery after 205 neighbors: res=%+v err=%v", resAnchor, err)
		}
		resBase, err := s.RecoverFingerprintViews(ctx, host, "", f1, net, nil, nil, opentivec.RecoveryOptions{IncludeBannedAnchors: true}, tCheck)
		if err != nil || resBase.Status != opentivec.RecoveryMatched || resBase.Match.ID != devID || resBase.Match.View != opentivec.RecoverViewBaseline || resBase.FlaggedCandidates != 1 {
			t.Fatalf("baseline recovery after 205 neighbors: res=%+v err=%v", resBase, err)
		}
		matchBanned, err := s.RecoverBannedFingerprint(ctx, host, "", f1, net, nil, nil, tCheck)
		if err != nil || matchBanned.ID != devID {
			t.Fatalf("RecoverBannedFingerprint after 205 neighbors: match=%+v err=%v", matchBanned, err)
		}

		// Once the external ban is lifted, neither anchor nor evicted baseline matches.
		extActive = false
		resLiftedAnchor, err := s.RecoverFingerprintViews(ctx, host, "", f0, net, nil, nil, opentivec.RecoveryOptions{IncludeBannedAnchors: true}, tCheck.Add(time.Minute))
		if err != nil || resLiftedAnchor.Status != opentivec.RecoveryTruncated {
			t.Fatalf("lifted external anchor after eviction: res=%+v err=%v, want truncated", resLiftedAnchor, err)
		}
		resLiftedBase, err := s.RecoverFingerprintViews(ctx, host, "", f1, net, nil, nil, opentivec.RecoveryOptions{IncludeBannedAnchors: true}, tCheck.Add(time.Minute))
		if err != nil || resLiftedBase.Status != opentivec.RecoveryTruncated {
			t.Fatalf("lifted external baseline after eviction: res=%+v err=%v, want truncated", resLiftedBase, err)
		}
	})

	t.Run("existing flagged network entry remains readable under external ban after builtin lift", func(t *testing.T) {
		extActive := true
		checker := func(_ context.Context, _, _, dev string, _ time.Time) ([]opentivec.ActiveBanRef, error) {
			if !extActive || dev != "d-ext-read" {
				return nil, nil
			}
			return []opentivec.ActiveBanRef{{
				Scope:     "scored:a.com",
				Entity:    "ext-ent-2",
				SinceMs:   now.Add(time.Minute).UnixMilli(),
				ExpiresMs: now.Add(2 * time.Hour).UnixMilli(),
			}}, nil
		}
		s := memory.New(memory.WithExternalBanChecker(checker))
		f0 := makeFeatures("ext-read-f0")
		devID := "5555555555555555555555555555555555555555555555555555555555555555"

		if _, _, err := s.StoreFingerprintWithAnchor(ctx, host, "", "d-ext-read", devID, "tok", f0, net, nil, false, now); err != nil {
			t.Fatal(err)
		}
		// Built-in ban places the device into flaggedNetworks, then is lifted while the external ban stays active.
		ent, err := s.PutBan(ctx, opentivec.Ban{Host: host}, []opentivec.Identifier{{Kind: opentivec.KindDevice, Digest: "d-ext-read", TTLMs: time.Hour.Milliseconds()}}, now.Add(time.Minute))
		if err != nil {
			t.Fatal(err)
		}
		if err := s.LiftEntity(ctx, opentivec.SiteScope(host), ent, now.Add(2*time.Minute)); err != nil {
			t.Fatal(err)
		}
		tFill := now.Add(3 * time.Minute)
		for i := range 205 {
			d := fmt.Sprintf("nbr2-%03d", i)
			id := fmt.Sprintf("%064x", i+500)
			if _, _, err := s.StoreFingerprintWithAnchor(ctx, host, "", d, id, "tok", makeFeatures(d), net, nil, false, tFill.Add(time.Duration(i)*time.Second)); err != nil {
				t.Fatal(err)
			}
		}

		res, err := s.RecoverFingerprintViews(ctx, host, "", f0, net, nil, nil, opentivec.RecoveryOptions{IncludeBannedAnchors: true}, now.Add(10*time.Minute))
		if err != nil || res.Status != opentivec.RecoveryMatched || res.Match.ID != devID || res.FlaggedCandidates != 1 {
			t.Fatalf("external-only flagged recovery after builtin lift: res=%+v err=%v", res, err)
		}
	})

	t.Run("external ban report without network indexes prior network into flagged index", func(t *testing.T) {
		extActive := false
		checker := func(_ context.Context, _, _, dev string, _ time.Time) ([]opentivec.ActiveBanRef, error) {
			if !extActive || dev != "d-ext-nonet" {
				return nil, nil
			}
			return []opentivec.ActiveBanRef{{
				Scope:     "scored:a.com",
				Entity:    "ext-ent-3",
				SinceMs:   now.Add(time.Minute).UnixMilli(),
				ExpiresMs: now.Add(2 * time.Hour).UnixMilli(),
			}}, nil
		}
		s := memory.New(memory.WithExternalBanChecker(checker))
		f0 := makeFeatures("ext-nonet-f0")
		f1 := makeFeatures("ext-nonet-f1")
		devID := "6666666666666666666666666666666666666666666666666666666666666666"

		if _, _, err := s.StoreFingerprintWithAnchor(ctx, host, "", "d-ext-nonet", devID, "tok", f0, net, nil, true, now); err != nil {
			t.Fatal(err)
		}
		extActive = true
		if _, _, err := s.StoreFingerprintWithAnchor(ctx, host, "", "d-ext-nonet", devID, "tok", f1, "", nil, true, now.Add(2*time.Minute)); err != nil {
			t.Fatal(err)
		}
		tFill := now.Add(3 * time.Minute)
		for i := range 205 {
			d := fmt.Sprintf("nbr3-%03d", i)
			id := fmt.Sprintf("%064x", i+900)
			if _, _, err := s.StoreFingerprintWithAnchor(ctx, host, "", d, id, "tok", makeFeatures(d), net, nil, true, tFill.Add(time.Duration(i)*time.Second)); err != nil {
				t.Fatal(err)
			}
		}

		res, err := s.RecoverFingerprintViews(ctx, host, "", f0, net, nil, nil, opentivec.RecoveryOptions{IncludeBannedAnchors: true}, now.Add(10*time.Minute))
		if err != nil || res.Status != opentivec.RecoveryMatched || res.Match.ID != devID || res.Match.View != opentivec.RecoverViewAnchor {
			t.Fatalf("anchor recovery when post-ban report omitted network: res=%+v err=%v", res, err)
		}
	})
}

func TestAnchorIsolationAcrossTenantsAndEmptyTombstones(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	const net = "203.0.113.0"

	for _, tc := range []struct {
		name        string
		alphaTenant string
		liftAlpha   bool
	}{
		{"other_tenant_site_ban_kept", "alpha", false},
		{"other_tenant_site_ban_lifted", "alpha", true},
		{"unrelated_anonymous_site_ban", "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := memory.New()
			devDigest := "d-xtenant"
			devID := "7777777777777777777777777777777777777777777777777777777777777777"
			devRef := opentivec.Identifier{Kind: opentivec.KindDevice, Digest: devDigest, TTLMs: (2 * time.Hour).Milliseconds()}
			fReal := makeFeatures("beta-real")
			fAlt := makeFeatures("beta-alt")

			entAlpha, err := s.PutBan(ctx, opentivec.Ban{Host: "alpha.example.com", Tenant: tc.alphaTenant}, []opentivec.Identifier{devRef}, now)
			if err != nil {
				t.Fatal(err)
			}
			// First report on beta.example.com under tenant beta establishes a clean pre-ban baseline.
			if _, _, err := s.StoreFingerprintWithAnchor(ctx, "beta.example.com", "beta", devDigest, devID, "tok", fReal, net, nil, true, now.Add(time.Minute)); err != nil {
				t.Fatal(err)
			}
			// Beta later bans the device.
			if _, err := s.PutBan(ctx, opentivec.Ban{Host: "beta.example.com", Tenant: "beta"}, []opentivec.Identifier{devRef}, now.Add(2*time.Minute)); err != nil {
				t.Fatal(err)
			}
			if tc.liftAlpha {
				if err := s.LiftEntity(ctx, opentivec.SiteScope("alpha.example.com"), entAlpha, now.Add(2*time.Minute+30*time.Second)); err != nil {
					t.Fatal(err)
				}
			}
			// Post-ban drift on beta must preserve fReal as beta's pre-ban anchor.
			if _, _, err := s.StoreFingerprintWithAnchor(ctx, "beta.example.com", "beta", devDigest, devID, "tok", fAlt, net, nil, true, now.Add(3*time.Minute)); err != nil {
				t.Fatal(err)
			}

			resBeta, err := s.RecoverFingerprintViews(ctx, "beta.example.com", "beta", fReal, net, nil, nil, opentivec.RecoveryOptions{IncludeBannedAnchors: true}, now.Add(4*time.Minute))
			if err != nil || resBeta.Status != opentivec.RecoveryMatched || resBeta.Match.ID != devID || resBeta.Match.View != opentivec.RecoverViewAnchor {
				t.Fatalf("beta anchor recovery: res=%+v err=%v", resBeta, err)
			}
			resAlpha, err := s.RecoverFingerprintViews(ctx, "alpha.example.com", tc.alphaTenant, fReal, net, nil, nil, opentivec.RecoveryOptions{IncludeBannedAnchors: true}, now.Add(4*time.Minute))
			if err != nil || resAlpha.Status != opentivec.RecoveryNone {
				t.Fatalf("alpha must not recover beta anchor: res=%+v err=%v", resAlpha, err)
			}
		})
	}

	t.Run("same-tenant earlier empty tombstone does not block later site ban anchor", func(t *testing.T) {
		s := memory.New()
		devDigest := "d-tombstone"
		devID := "8888888888888888888888888888888888888888888888888888888888888888"
		devRef := opentivec.Identifier{Kind: opentivec.KindDevice, Digest: devDigest, TTLMs: (2 * time.Hour).Milliseconds()}
		fReal := makeFeatures("same-t1-real")
		fAlt1 := makeFeatures("same-t1-alt1")
		fAlt2 := makeFeatures("same-t1-alt2")

		// Site A bans before any report under tenant t1.
		if _, err := s.PutBan(ctx, opentivec.Ban{Host: "a.example.com", Tenant: "t1"}, []opentivec.Identifier{devRef}, now); err != nil {
			t.Fatal(err)
		}
		// Device reports fReal on sister site B under t1 (post-ban for A, pre-ban for B).
		if _, _, err := s.StoreFingerprintWithAnchor(ctx, "b.example.com", "t1", devDigest, devID, "tok", fReal, net, nil, true, now.Add(time.Minute)); err != nil {
			t.Fatal(err)
		}
		// Site B later bans the device at T+2m (strictly after fReal at T+1m).
		if _, err := s.PutBan(ctx, opentivec.Ban{Host: "b.example.com", Tenant: "t1"}, []opentivec.Identifier{devRef}, now.Add(2*time.Minute)); err != nil {
			t.Fatal(err)
		}
		// Two post-ban drifts on B while A's earlier ban is still active.
		if _, _, err := s.StoreFingerprintWithAnchor(ctx, "b.example.com", "t1", devDigest, devID, "tok", fAlt1, net, nil, true, now.Add(3*time.Minute)); err != nil {
			t.Fatal(err)
		}
		if _, _, err := s.StoreFingerprintWithAnchor(ctx, "b.example.com", "t1", devDigest, devID, "tok", fAlt2, net, nil, true, now.Add(4*time.Minute)); err != nil {
			t.Fatal(err)
		}

		resB, err := s.RecoverFingerprintViews(ctx, "b.example.com", "t1", fReal, net, nil, nil, opentivec.RecoveryOptions{IncludeBannedAnchors: true}, now.Add(5*time.Minute))
		if err != nil || resB.Status != opentivec.RecoveryMatched || resB.Match.ID != devID || resB.Match.View != opentivec.RecoverViewAnchor {
			t.Fatalf("site B anchor recovery: res=%+v err=%v", resB, err)
		}
		resA, err := s.RecoverFingerprintViews(ctx, "a.example.com", "t1", fReal, net, nil, nil, opentivec.RecoveryOptions{IncludeBannedAnchors: true}, now.Add(5*time.Minute))
		if err != nil || resA.Status != opentivec.RecoveryNone {
			t.Fatalf("site A (banned before fReal) must not recover fReal as anchor: res=%+v err=%v", resA, err)
		}
	})
}

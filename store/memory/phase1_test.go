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

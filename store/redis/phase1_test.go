package redis_test

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	goredis "github.com/redis/go-redis/v9"

	"github.com/yaklang/opentivec"
	"github.com/yaklang/opentivec/fingerprint"
	"github.com/yaklang/opentivec/store/redis"
)

type cmdCountHook struct {
	cmds atomic.Int64
	rtts atomic.Int64
}

func (h *cmdCountHook) DialHook(next goredis.DialHook) goredis.DialHook { return next }

func (h *cmdCountHook) ProcessHook(next goredis.ProcessHook) goredis.ProcessHook {
	return func(ctx context.Context, cmd goredis.Cmder) error {
		h.cmds.Add(1)
		h.rtts.Add(1)
		return next(ctx, cmd)
	}
}

func (h *cmdCountHook) ProcessPipelineHook(next goredis.ProcessPipelineHook) goredis.ProcessPipelineHook {
	return func(ctx context.Context, cmds []goredis.Cmder) error {
		h.cmds.Add(int64(len(cmds)))
		h.rtts.Add(1)
		return next(ctx, cmds)
	}
}

func TestRedisAnchorLifecycleLegacyLiftSizeAndClusterTags(t *testing.T) {
	for _, clusterTags := range []bool{false, true} {
		t.Run(fmt.Sprintf("clusterTags=%t", clusterTags), func(t *testing.T) {
			ctx := context.Background()
			s, mr := newTestStore(t, redis.WithClusterHashTags(clusterTags))
			now := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
			const host, net = "a.com", "203.0.113.0"

			f1 := makeFeatures("redis-orig-f1")
			f2 := makeFeatures("redis-drift-f2")
			f3 := makeFeatures("redis-drift-f3")
			devID := "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
			devDigest := "dev-redis-anchor"
			devRef := opentivec.Identifier{Kind: opentivec.KindDevice, Digest: devDigest, Label: "d1", TTLMs: (2 * time.Hour).Milliseconds()}

			// 1. Pre-ban baseline F1.
			if _, _, err := s.StoreFingerprintWithAnchor(ctx, host, "", devDigest, devID, "tok1", f1, net, nil, true, now); err != nil {
				t.Fatal(err)
			}
			// Non-banned device creates NO dev:fpv key.
			fpvKey := "otv:dev:fpv:" + host + ":" + devDigest
			if clusterTags {
				fpvKey = "otv:dev:fpv:{" + host + ":" + devDigest + "}"
			}
			if mr.Exists(fpvKey) {
				t.Fatalf("non-banned device must not create %s", fpvKey)
			}

			// 2. Ban device and drift F1 -> F2 -> F3.
			ent1, err := s.PutBan(ctx, opentivec.Ban{Host: host}, []opentivec.Identifier{devRef}, now.Add(time.Minute))
			if err != nil {
				t.Fatal(err)
			}
			if _, _, err := s.StoreFingerprintWithAnchor(ctx, host, "", devDigest, devID, "tok1", f2, net, nil, true, now.Add(2*time.Minute)); err != nil {
				t.Fatal(err)
			}
			if !mr.Exists(fpvKey) {
				t.Fatalf("expected anchor key %s to be created on banned drift", fpvKey)
			}
			anchorRaw := mr.HGet(fpvKey, "a")
			if len(anchorRaw) == 0 || len(anchorRaw) > 8192 {
				t.Fatalf("unexpected anchor JSON size: %d bytes", len(anchorRaw))
			}
			t.Logf("measured 24-feature anchor JSON size: %d bytes (clusterTags=%t)", len(anchorRaw), clusterTags)
			ttlAfterF2 := mr.TTL(fpvKey)
			if ttlAfterF2 <= 0 || ttlAfterF2 > 2*time.Hour {
				t.Fatalf("anchor TTL %v must be >0 and <= ban remaining 2h", ttlAfterF2)
			}

			// Advance miniredis clock slightly; second drift F3 must NOT overwrite anchor or renew TTL!
			mr.FastForward(10 * time.Minute)
			if _, _, err := s.StoreFingerprintWithAnchor(ctx, host, "", devDigest, devID, "tok1", f3, net, nil, true, now.Add(12*time.Minute)); err != nil {
				t.Fatal(err)
			}
			if mr.HGet(fpvKey, "a") != anchorRaw {
				t.Fatal("second drift report must not overwrite existing live anchor")
			}
			if mr.TTL(fpvKey) > ttlAfterF2-9*time.Minute {
				t.Fatalf("self-report renewed anchor TTL: before=%v after=%v", ttlAfterF2, mr.TTL(fpvKey))
			}

			// Verify dev:fp itself has NO extra non-feature fields (DeviceRisk.Features intact).
			risk, err := s.DeviceRisk(ctx, host, devDigest, "tok1", now.Add(12*time.Minute))
			if err != nil {
				t.Fatal(err)
			}
			if len(risk.Features) != len(f3) {
				t.Fatalf("dev:fp polluted with extra fields: got %d features, want %d", len(risk.Features), len(f3))
			}

			// 3. Recovery with F1 hits anchor 'a'; F3 hits live baseline.
			res, err := s.RecoverFingerprintViews(ctx, host, "", f1, net, nil, nil, opentivec.RecoveryOptions{IncludeBannedAnchors: true}, now.Add(13*time.Minute))
			if err != nil || res.Status != opentivec.RecoveryMatched || res.Match.ID != devID || res.Match.View != opentivec.RecoverViewAnchor || res.FlaggedCandidates != 1 {
				t.Fatalf("anchor recovery F1: res=%+v err=%v", res, err)
			}
			resF3, err := s.RecoverFingerprintViews(ctx, host, "", f3, net, nil, nil, opentivec.RecoveryOptions{IncludeBannedAnchors: true}, now.Add(13*time.Minute))
			if err != nil || resF3.Status != opentivec.RecoveryMatched || resF3.Match.ID != devID || resF3.Match.View != opentivec.RecoverViewBaseline {
				t.Fatalf("baseline recovery F3: res=%+v err=%v", resF3, err)
			}

			// 4. Simulate legacy / Django console lift (deletes ban pointer directly WITHOUT touching dev:fpv!).
			mr.Del(s.IDKey(opentivec.Owner(host, ""), devRef))
			if !mr.Exists(fpvKey) {
				t.Fatal("test precondition: dev:fpv should still exist after legacy lift")
			}
			resAfterLegacyLift, err := s.RecoverFingerprintViews(ctx, host, "", f1, net, nil, nil, opentivec.RecoveryOptions{IncludeBannedAnchors: true}, now.Add(14*time.Minute))
			if err != nil || resAfterLegacyLift.Status != opentivec.RecoveryNone {
				t.Fatalf("legacy lift must immediately invalidate anchor: res=%+v err=%v", resAfterLegacyLift, err)
			}

			// 5. Re-ban creates new entity ent2 != ent1: old ent1 anchor must NOT resurrect!
			ent2, err := s.PutBan(ctx, opentivec.Ban{Host: host}, []opentivec.Identifier{devRef}, now.Add(15*time.Minute))
			if err != nil || ent2 == ent1 {
				t.Fatalf("re-ban: ent2=%q ent1=%q err=%v", ent2, ent1, err)
			}
			resReban, err := s.RecoverFingerprintViews(ctx, host, "", f1, net, nil, nil, opentivec.RecoveryOptions{IncludeBannedAnchors: true}, now.Add(16*time.Minute))
			if err != nil || resReban.Status != opentivec.RecoveryNone {
				t.Fatalf("re-ban must not resurrect old ent1 anchor: res=%+v err=%v", resReban, err)
			}
		})
	}
}

func TestRedisAnchorPostBanNoPoisonAndConcurrentCAS(t *testing.T) {
	ctx := context.Background()
	s, _ := newTestStore(t, redis.WithClusterHashTags(true))
	now := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	const host, net = "a.com", "203.0.113.0"

	// Post-ban first report with empty dev:fp must store tombstone so 2nd report cannot poison anchor.
	pDigest := "dev-redis-poison"
	pID := "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	pRef := opentivec.Identifier{Kind: opentivec.KindDevice, Digest: pDigest, TTLMs: time.Hour.Milliseconds()}
	if _, err := s.PutBan(ctx, opentivec.Ban{Host: host}, []opentivec.Identifier{pRef}, now); err != nil {
		t.Fatal(err)
	}
	fp1 := makeFeatures("redis-poison-1")
	fp2 := makeFeatures("redis-poison-2")
	if _, _, err := s.StoreFingerprintWithAnchor(ctx, host, "", pDigest, pID, "t", fp1, net, nil, true, now.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.StoreFingerprintWithAnchor(ctx, host, "", pDigest, pID, "t", fp2, net, nil, true, now.Add(2*time.Second)); err != nil {
		t.Fatal(err)
	}
	resPoison, err := s.RecoverFingerprintViews(ctx, host, "", fp1, net, nil, nil, opentivec.RecoveryOptions{IncludeBannedAnchors: true}, now.Add(3*time.Second))
	if err != nil || resPoison.Status != opentivec.RecoveryNone {
		t.Fatalf("post-ban first report poisoned Redis anchor: res=%+v err=%v", resPoison, err)
	}

	// Concurrent post-ban drift writes must preserve pre-ban baseline via CAS retry loop.
	rDigest := "dev-redis-race"
	rID := "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
	orig := makeFeatures("redis-race-orig")
	if _, _, err := s.StoreFingerprintWithAnchor(ctx, host, "", rDigest, rID, "t", orig, net, nil, true, now); err != nil {
		t.Fatal(err)
	}
	if _, err := s.PutBan(ctx, opentivec.Ban{Host: host}, []opentivec.Identifier{{Kind: opentivec.KindDevice, Digest: rDigest, TTLMs: time.Hour.Milliseconds()}}, now.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for i := range 12 {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			drifted := makeFeatures(fmt.Sprintf("redis-race-drift-%d", idx))
			if _, _, err := s.StoreFingerprintWithAnchor(ctx, host, "", rDigest, rID, "t", drifted, net, nil, true, now.Add(time.Duration(idx+2)*time.Second)); err != nil {
				t.Errorf("goroutine %d: %v", idx, err)
			}
		}(i)
	}
	wg.Wait()

	resRace, err := s.RecoverFingerprintViews(ctx, host, "", orig, net, nil, nil, opentivec.RecoveryOptions{IncludeBannedAnchors: true}, now.Add(time.Minute))
	if err != nil || resRace.Status != opentivec.RecoveryMatched || resRace.Match.ID != rID || resRace.Match.View != opentivec.RecoverViewAnchor {
		t.Fatalf("concurrent Redis CAS lost pre-ban anchor: res=%+v err=%v", resRace, err)
	}
}

func TestRedisEvaluateZeroExtraRTTWithBannedViews(t *testing.T) {
	now := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)

	measure := func(bannedViews bool) (cmds, rtts int64) {
		mr := miniredis.RunT(t)
		client := goredis.NewClient(&goredis.Options{Addr: mr.Addr()})
		t.Cleanup(func() { _ = client.Close() })
		hook := &cmdCountHook{}
		client.AddHook(hook)

		st := redis.New(client, redis.WithClusterHashTags(true))
		eng, err := opentivec.NewEngine(opentivec.Config{
			Secret:      "bench-secret",
			Store:       st,
			BannedViews: bannedViews,
			Now:         func() time.Time { return now },
		})
		if err != nil {
			t.Fatal(err)
		}

		devID := opentivec.NewDeviceID()
		tok, _ := opentivec.SealDeviceTokenClaims("bench-secret", "example.com", opentivec.DeviceTokenClaims{
			DeviceID:  devID,
			IssuedAt:  now.Add(-2 * time.Hour),
			ExpiresAt: now.Add(28 * 24 * time.Hour),
		})
		makeReq := func() *http.Request {
			r := httptest.NewRequest(http.MethodGet, "http://example.com/api", nil)
			r.RemoteAddr = "203.0.113.10:12345"
			r.AddCookie(&http.Cookie{Name: opentivec.DefaultDeviceCookieName, Value: tok})
			return r
		}

		// Warm up egressCache / linkCache once.
		if _, err := eng.Evaluate(httptest.NewRecorder(), makeReq()); err != nil {
			t.Fatal(err)
		}
		hook.cmds.Store(0)
		hook.rtts.Store(0)

		for range 10 {
			dec, err := eng.Evaluate(httptest.NewRecorder(), makeReq())
			if err != nil || !dec.Allowed {
				t.Fatalf("Evaluate: allowed=%t err=%v", dec.Allowed, err)
			}
		}
		return hook.cmds.Load(), hook.rtts.Load()
	}

	baseCmds, baseRTTs := measure(false)
	bvCmds, bvRTTs := measure(true)
	t.Logf("10 ordinary Evaluate requests: baseline=(cmds=%d, rtts=%d) bannedViews=(cmds=%d, rtts=%d)",
		baseCmds, baseRTTs, bvCmds, bvRTTs)
	if bvCmds != baseCmds || bvRTTs != baseRTTs {
		t.Fatalf("BannedViews added Redis overhead on Evaluate: baseline=(%d,%d) vs bannedViews=(%d,%d)",
			baseCmds, baseRTTs, bvCmds, bvRTTs)
	}
}

func TestRedisEgressActivityIntervalsAndBoundedBuckets(t *testing.T) {
	ctx := context.Background()
	s, mr := newTestStore(t, redis.WithClusterHashTags(true))
	now := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	window := 2 * time.Hour
	step := 15 * time.Minute

	// 5 devices in bucket 0 -> RawDevices=5, ActiveDevices=0, Busy=false.
	for i := range 5 {
		st, err := s.RecordEgressActivity(ctx, "a.com", "ip1", fmt.Sprintf("d%d", i), window, 5, 2, step, now.Add(time.Duration(i)*time.Second))
		if err != nil {
			t.Fatal(err)
		}
		if st.RawDevices != i+1 || st.ActiveDevices != 0 || st.DeviceActive || st.Busy {
			t.Fatalf("bucket 0 dev %d: %+v", i, st)
		}
	}

	// Repeat inside bucket 0 keeps ActiveDevices=0.
	st, err := s.RecordEgressActivity(ctx, "a.com", "ip1", "d0", window, 5, 2, step, now.Add(5*time.Minute))
	if err != nil || st.ActiveDevices != 0 || st.Busy {
		t.Fatalf("same bucket repeat: %+v err=%v", st, err)
	}

	// Bucket 1 activates all 5 devices and triggers Busy=true on the 5th.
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

	stats, err := s.EgressStats(ctx, "a.com", "ip1", window, t2.Add(time.Minute))
	if err != nil || stats.RawDevices != 5 || stats.ActiveDevices != 5 || !stats.Busy {
		t.Fatalf("EgressStats: %+v err=%v", stats, err)
	}

	// At +2h05m, bucket 0 (+0m) aged past cutoff while bucket 1 (+16m) is still live:
	// ActiveDevices must drop immediately to 0 (only 1 live bucket per device) while RawDevices stays 5.
	t3 := now.Add(2*time.Hour + 5*time.Minute)
	midStats, err := s.EgressStats(ctx, "a.com", "ip1", window, t3)
	if err != nil || midStats.RawDevices != 5 || midStats.ActiveDevices != 0 {
		t.Fatalf("after bucket 0 aged out: stats=%+v err=%v, want raw=5 active=0", midStats, err)
	}
	st, err = s.RecordEgressActivity(ctx, "a.com", "ip1", "d0", window, 5, 2, step, t3)
	if err != nil || !st.DeviceActive || st.ActiveDevices != 1 {
		t.Fatalf("d0 re-activated at +2h05m: %+v err=%v", st, err)
	}

	// Rotating 1200 distinct devices keeps egress:bkt strictly bounded to <= 1025 (1024 + "_s").
	for i := range 1200 {
		if _, err := s.RecordEgressActivity(ctx, "a.com", "ip-bound", fmt.Sprintf("rot-%04d", i), window, 5, 2, step, now.Add(time.Duration(i)*time.Second)); err != nil {
			t.Fatal(err)
		}
	}
	bktKey := "otv:egress:bkt:{a.com:ip-bound}"
	keys, err := mr.HKeys(bktKey)
	if err != nil {
		t.Fatal(err)
	}
	if len(keys) > 1025 {
		t.Fatalf("egress:bkt grew unboundedly: %d fields (want <= 1025)", len(keys))
	}

	// Large office (200 devices, fixed order, min=2) activates BusyEgress reliably (no 64-cap eviction thrashing).
	for i := range 200 {
		st, err := s.RecordEgressActivity(ctx, "a.com", "ip-office200", fmt.Sprintf("emp-%03d", i), 12*time.Hour, 5, 2, 30*time.Minute, now.Add(time.Duration(i)*time.Second))
		if err != nil || st.Busy {
			t.Fatalf("office200 bucket 0 dev %d: st=%+v err=%v", i, st, err)
		}
	}
	tOffice2 := now.Add(31 * time.Minute)
	officeBusy := false
	for i := range 200 {
		st, err := s.RecordEgressActivity(ctx, "a.com", "ip-office200", fmt.Sprintf("emp-%03d", i), 12*time.Hour, 5, 2, 30*time.Minute, tOffice2.Add(time.Duration(i)*time.Second))
		if err != nil {
			t.Fatal(err)
		}
		if st.Busy {
			officeBusy = true
			break
		}
	}
	if !officeBusy {
		t.Fatal("200-device fixed-order office did not activate BusyEgress in Redis store")
	}

	// Expiry clears all stats cleanly.
	mr.FastForward(3 * time.Hour)
	statsAfter, err := s.EgressStats(ctx, "a.com", "ip1", window, t2.Add(3*time.Hour))
	if err != nil || statsAfter.RawDevices != 0 || statsAfter.ActiveDevices != 0 || statsAfter.Busy {
		t.Fatalf("expired EgressStats: %+v err=%v", statsAfter, err)
	}
}

func TestRedisRecoverySummaryAmbiguousAndTruncated(t *testing.T) {
	ctx := context.Background()
	s, _ := newTestStore(t, redis.WithClusterHashTags(true))
	now := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	const host, net = "a.com", "203.0.113.0"

	// 2 identical devices, 1 banned -> ambiguous with MatchedCandidates=2, FlaggedCandidates=1.
	f := makeFeatures("redis-ambig")
	id1 := "1111111111111111111111111111111111111111111111111111111111111111"
	id2 := "2222222222222222222222222222222222222222222222222222222222222222"
	if _, _, err := s.StoreFingerprintWithAnchor(ctx, host, "", "d1", id1, "t1", f, net, nil, true, now); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.StoreFingerprintWithAnchor(ctx, host, "", "d2", id2, "t2", f, net, nil, true, now.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := s.PutBan(ctx, opentivec.Ban{Host: host}, []opentivec.Identifier{{Kind: opentivec.KindDevice, Digest: "d1", TTLMs: time.Hour.Milliseconds()}}, now.Add(2*time.Second)); err != nil {
		t.Fatal(err)
	}
	res, err := s.RecoverFingerprintViews(ctx, host, "", f, net, nil, nil, opentivec.RecoveryOptions{IncludeBannedAnchors: true}, now.Add(3*time.Second))
	if err != nil || res.Status != opentivec.RecoveryAmbiguous || res.MatchedCandidates != 2 || res.FlaggedCandidates != 1 || res.Truncated {
		t.Fatalf("ambiguous summary: res=%+v err=%v", res, err)
	}

	// Oversized anchor (> 8192 bytes) is safely skipped without failing StoreFingerprintWithAnchor.
	huge := make(fingerprint.Features)
	for i := range 80 {
		huge[fmt.Sprintf("f%02d", i)] = strings.Repeat("y", 120)
	}
	if _, _, err := s.StoreFingerprintWithAnchor(ctx, host, "", "d1", id1, "t1", huge, net, nil, true, now.Add(4*time.Second)); err != nil {
		t.Fatal(err)
	}
}

func TestRedisAnchorSingleSiteLiftRenewalTakeoverLegacyAndExternal(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	const siteA, siteB, tenant, net = "a.com", "b.com", "acme", "203.0.113.0"

	t.Run("tenant ban lifted on one site via ban:lifted invalidates only lifted site", func(t *testing.T) {
		s, mr := newTestStore(t, redis.WithClusterHashTags(true))
		f0 := makeFeatures("lift-site-f0")
		f1 := makeFeatures("lift-site-f1")
		devID := "1111111111111111111111111111111111111111111111111111111111111111"
		devRef := opentivec.Identifier{Kind: opentivec.KindDevice, Digest: "d-tenant", TTLMs: (2 * time.Hour).Milliseconds()}

		if _, _, err := s.StoreFingerprintWithAnchor(ctx, siteA, tenant, "d-tenant", devID, "t", f0, net, nil, true, now); err != nil {
			t.Fatal(err)
		}
		ent, err := s.PutBan(ctx, opentivec.Ban{Host: siteA, Tenant: tenant, TenantScope: true}, []opentivec.Identifier{devRef}, now.Add(time.Minute))
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err := s.StoreFingerprintWithAnchor(ctx, siteA, tenant, "d-tenant", devID, "t", f1, net, nil, true, now.Add(2*time.Minute)); err != nil {
			t.Fatal(err)
		}

		// Simulate DynamicDefend console single-site lift of tenant ban on siteA (writes ban:lifted only).
		mr.Set(s.LiftedKey(siteA, ent), "1")

		// On siteA: anchor must immediately stop matching!
		resA, err := s.RecoverFingerprintViews(ctx, siteA, tenant, f0, net, nil, nil, opentivec.RecoveryOptions{IncludeBannedAnchors: true}, now.Add(3*time.Minute))
		if err != nil || resA.Status != opentivec.RecoveryNone {
			t.Fatalf("siteA lifted tenant ban still matched anchor: res=%+v err=%v", resA, err)
		}
		// On siteB (same tenant, NOT lifted): anchor must remain active!
		resB, err := s.RecoverFingerprintViews(ctx, siteB, tenant, f0, net, nil, nil, opentivec.RecoveryOptions{IncludeBannedAnchors: true}, now.Add(3*time.Minute))
		if err != nil || resB.Status != opentivec.RecoveryMatched || resB.Match.ID != devID || resB.Match.View != opentivec.RecoverViewAnchor {
			t.Fatalf("siteB unlifted tenant ban should still match anchor: res=%+v err=%v", resB, err)
		}
	})

	t.Run("ban renewal, entity takeover, and dual site+tenant expiry keep anchor alive", func(t *testing.T) {
		s, mr := newTestStore(t, redis.WithClusterHashTags(true))
		f0 := makeFeatures("redis-renew-f0")
		f1 := makeFeatures("redis-renew-f1")
		f2 := makeFeatures("redis-renew-f2")
		devID := "2222222222222222222222222222222222222222222222222222222222222222"
		devRef := opentivec.Identifier{Kind: opentivec.KindDevice, Digest: "d-renew", TTLMs: time.Hour.Milliseconds()}

		if _, _, err := s.StoreFingerprintWithAnchor(ctx, siteA, tenant, "d-renew", devID, "t", f0, net, nil, true, now); err != nil {
			t.Fatal(err)
		}
		if _, err := s.PutBan(ctx, opentivec.Ban{Host: siteA, Tenant: tenant}, []opentivec.Identifier{devRef}, now.Add(time.Minute)); err != nil {
			t.Fatal(err)
		}
		if _, _, err := s.StoreFingerprintWithAnchor(ctx, siteA, tenant, "d-renew", devID, "t", f1, net, nil, true, now.Add(2*time.Minute)); err != nil {
			t.Fatal(err)
		}

		// Extend same ban entity by 3h at +49m -> fast-forward past original 1h expiry (+65m).
		mr.FastForward(47 * time.Minute)
		extDev := opentivec.Identifier{Kind: opentivec.KindDevice, Digest: "d-renew", TTLMs: (3 * time.Hour).Milliseconds()}
		if _, err := s.PutBan(ctx, opentivec.Ban{Host: siteA, Tenant: tenant}, []opentivec.Identifier{extDev}, now.Add(49*time.Minute)); err != nil {
			t.Fatal(err)
		}
		mr.FastForward(20 * time.Minute)
		resRenewed, err := s.RecoverFingerprintViews(ctx, siteA, tenant, f0, net, nil, nil, opentivec.RecoveryOptions{IncludeBannedAnchors: true}, now.Add(69*time.Minute))
		if err != nil || resRenewed.Status != opentivec.RecoveryMatched || resRenewed.Match.ID != devID || resRenewed.Match.View != opentivec.RecoverViewAnchor {
			t.Fatalf("renewed ban lost anchor after original TTL: res=%+v err=%v", resRenewed, err)
		}

		// Reporting f2 must NOT overwrite f0 with post-ban f1.
		if _, _, err := s.StoreFingerprintWithAnchor(ctx, siteA, tenant, "d-renew", devID, "t", f2, net, nil, true, now.Add(70*time.Minute)); err != nil {
			t.Fatal(err)
		}
		resF1, err := s.RecoverFingerprintViews(ctx, siteA, tenant, f1, net, nil, nil, opentivec.RecoveryOptions{IncludeBannedAnchors: true}, now.Add(71*time.Minute))
		if err != nil || resF1.Status != opentivec.RecoveryNone {
			t.Fatalf("post-ban f1 replaced renewed anchor: res=%+v err=%v", resF1, err)
		}

		// Merge into a separate subject entity E2 via PutBan{subj, dev}.
		subjRef := opentivec.Identifier{Kind: opentivec.KindSubject, Digest: "s-takeover", TTLMs: (4 * time.Hour).Milliseconds()}
		if _, err := s.PutBan(ctx, opentivec.Ban{Host: siteA, Tenant: tenant}, []opentivec.Identifier{subjRef}, now.Add(72*time.Minute)); err != nil {
			t.Fatal(err)
		}
		if _, err := s.PutBan(ctx, opentivec.Ban{Host: siteA, Tenant: tenant}, []opentivec.Identifier{subjRef, devRef}, now.Add(73*time.Minute)); err != nil {
			t.Fatal(err)
		}
		resMerged, err := s.RecoverFingerprintViews(ctx, siteA, tenant, f0, net, nil, nil, opentivec.RecoveryOptions{IncludeBannedAnchors: true}, now.Add(74*time.Minute))
		if err != nil || resMerged.Status != opentivec.RecoveryMatched || resMerged.Match.ID != devID || resMerged.Match.View != opentivec.RecoverViewAnchor {
			t.Fatalf("entity takeover lost anchor: res=%+v err=%v", resMerged, err)
		}

		// Add a longer tenant-scoped ban (6h) while site ban is still live, then expire site ban:
		// anchor must remain live via the tenant binding.
		tenantDev := opentivec.Identifier{Kind: opentivec.KindDevice, Digest: "d-renew", TTLMs: (6 * time.Hour).Milliseconds()}
		if _, err := s.PutBan(ctx, opentivec.Ban{Host: siteA, Tenant: tenant, TenantScope: true}, []opentivec.Identifier{tenantDev}, now.Add(75*time.Minute)); err != nil {
			t.Fatal(err)
		}
		mr.FastForward(5 * time.Hour)
		resDual, err := s.RecoverFingerprintViews(ctx, siteA, tenant, f0, net, nil, nil, opentivec.RecoveryOptions{IncludeBannedAnchors: true}, now.Add(375*time.Minute))
		if err != nil || resDual.Status != opentivec.RecoveryMatched || resDual.Match.ID != devID || resDual.Match.View != opentivec.RecoverViewAnchor {
			t.Fatalf("anchor lost after site ban expired while tenant ban active: res=%+v err=%v", resDual, err)
		}

		// InheritBan takeover on another device also preserves its live anchor.
		otherID := "5555555555555555555555555555555555555555555555555555555555555555"
		fOther0 := makeFeatures("redis-inh-f0")
		fOther1 := makeFeatures("redis-inh-f1")
		inhNow := now.Add(380 * time.Minute)
		if _, _, err := s.StoreFingerprintWithAnchor(ctx, siteA, "", "d-inh", otherID, "t", fOther0, net, nil, true, inhNow); err != nil {
			t.Fatal(err)
		}
		dInh := opentivec.Identifier{Kind: opentivec.KindDevice, Digest: "d-inh", TTLMs: time.Hour.Milliseconds()}
		dSrc := opentivec.Identifier{Kind: opentivec.KindDevice, Digest: "d-src", TTLMs: (3 * time.Hour).Milliseconds()}
		if _, err := s.PutBan(ctx, opentivec.Ban{Host: siteA}, []opentivec.Identifier{dInh}, inhNow.Add(time.Minute)); err != nil {
			t.Fatal(err)
		}
		if _, _, err := s.StoreFingerprintWithAnchor(ctx, siteA, "", "d-inh", otherID, "t", fOther1, net, nil, true, inhNow.Add(2*time.Minute)); err != nil {
			t.Fatal(err)
		}
		if _, err := s.PutBan(ctx, opentivec.Ban{Host: siteA}, []opentivec.Identifier{dSrc}, inhNow.Add(3*time.Minute)); err != nil {
			t.Fatal(err)
		}
		if err := s.InheritBan(ctx, siteA, "", dSrc, dInh, inhNow.Add(4*time.Minute)); err != nil {
			t.Fatal(err)
		}
		mr.FastForward(90 * time.Minute)
		resInh, err := s.RecoverFingerprintViews(ctx, siteA, "", fOther0, net, nil, nil, opentivec.RecoveryOptions{IncludeBannedAnchors: true}, inhNow.Add(95*time.Minute))
		if err != nil || resInh.Status != opentivec.RecoveryMatched || resInh.Match.ID != otherID || resInh.Match.View != opentivec.RecoverViewAnchor {
			t.Fatalf("InheritBan takeover lost anchor: res=%+v err=%v", resInh, err)
		}
	})

	t.Run("pre-upgrade legacy dev:fp without dev:fpm never becomes anchor", func(t *testing.T) {
		s, _ := newTestStore(t, redis.WithClusterHashTags(true))
		fLegacy := makeFeatures("redis-legacy")
		fDrift := makeFeatures("redis-legacy-drift")
		devID := "3333333333333333333333333333333333333333333333333333333333333333"
		if _, err := s.StoreFingerprint(ctx, siteA, "d-leg", devID, "t", fLegacy, net, nil, now); err != nil {
			t.Fatal(err)
		}
		if _, err := s.PutBan(ctx, opentivec.Ban{Host: siteA}, []opentivec.Identifier{{Kind: opentivec.KindDevice, Digest: "d-leg", TTLMs: time.Hour.Milliseconds()}}, now.Add(time.Minute)); err != nil {
			t.Fatal(err)
		}
		if _, _, err := s.StoreFingerprintWithAnchor(ctx, siteA, "", "d-leg", devID, "t", fDrift, net, nil, true, now.Add(2*time.Minute)); err != nil {
			t.Fatal(err)
		}
		res, err := s.RecoverFingerprintViews(ctx, siteA, "", fLegacy, net, nil, nil, opentivec.RecoveryOptions{IncludeBannedAnchors: true}, now.Add(3*time.Minute))
		if err != nil || res.Status != opentivec.RecoveryNone {
			t.Fatalf("undated pre-upgrade dev:fp became Redis anchor: res=%+v err=%v", res, err)
		}
	})

	t.Run("external ban checker backs and invalidates Redis anchor", func(t *testing.T) {
		extActive := false
		checker := func(_ context.Context, _, _, dev string, _ time.Time) ([]opentivec.ActiveBanRef, error) {
			if !extActive || dev != "d-ext" {
				return nil, nil
			}
			return []opentivec.ActiveBanRef{{
				Scope:     "scored:a.com",
				Entity:    "scored-ent-9",
				SinceMs:   now.Add(time.Minute).UnixMilli(),
				ExpiresMs: now.Add(2 * time.Hour).UnixMilli(),
			}}, nil
		}
		s, _ := newTestStore(t, redis.WithClusterHashTags(true), redis.WithExternalBanChecker(checker))
		f0 := makeFeatures("redis-ext-f0")
		f1 := makeFeatures("redis-ext-f1")
		devID := "4444444444444444444444444444444444444444444444444444444444444444"
		if _, _, err := s.StoreFingerprintWithAnchor(ctx, siteA, "", "d-ext", devID, "t", f0, net, nil, true, now); err != nil {
			t.Fatal(err)
		}
		extActive = true
		if _, _, err := s.StoreFingerprintWithAnchor(ctx, siteA, "", "d-ext", devID, "t", f1, net, nil, true, now.Add(2*time.Minute)); err != nil {
			t.Fatal(err)
		}
		res, err := s.RecoverFingerprintViews(ctx, siteA, "", f0, net, nil, nil, opentivec.RecoveryOptions{IncludeBannedAnchors: true}, now.Add(3*time.Minute))
		if err != nil || res.Status != opentivec.RecoveryMatched || res.Match.ID != devID || res.Match.View != opentivec.RecoverViewAnchor || res.FlaggedCandidates != 1 {
			t.Fatalf("external ban Redis anchor recovery: res=%+v err=%v", res, err)
		}
		extActive = false
		resLifted, err := s.RecoverFingerprintViews(ctx, siteA, "", f0, net, nil, nil, opentivec.RecoveryOptions{IncludeBannedAnchors: true}, now.Add(4*time.Minute))
		if err != nil || resLifted.Status != opentivec.RecoveryNone {
			t.Fatalf("lifted external ban Redis anchor still matched: res=%+v err=%v", resLifted, err)
		}
	})
}

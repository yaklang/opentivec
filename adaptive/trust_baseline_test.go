package adaptive

import (
	"encoding/json"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/yaklang/opentivec/infer"
)

func TestTrustBaselineTrackerEvolutionAndSmoothBurst(t *testing.T) {
	start := time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)
	now := start
	tr := NewTrustBaselineTracker(TrustBaselineConfig{
		Now: func() time.Time { return now },
	})

	// Simulate a veteran employee submitting normally on a business endpoint over 14 days.
	for day := range 14 {
		dayTime := start.Add(time.Duration(day) * 24 * time.Hour)
		for i := range 20 {
			ts := dayTime.Add(time.Duration(i) * 2 * time.Minute)
			tr.Observe(TrustObservation{
				EntityKey: "user:alice",
				Endpoint:  fmt.Sprintf("POST /api/tickets/%d/submit", 1000+day*20+i),
				Time:      ts,
			})
		}
		now = dayTime.Add(time.Hour)
	}

	base, ok := tr.Baseline("user:alice", now)
	if !ok {
		t.Fatal("expected baseline for mature entity user:alice")
	}
	if base.ActiveDays != 14 {
		t.Fatalf("ActiveDays = %d, want 14", base.ActiveDays)
	}
	if base.StableRequests != 280 {
		t.Fatalf("StableRequests = %d, want 280", base.StableRequests)
	}
	if base.DriftFreeDuration < 13*24*time.Hour {
		t.Fatalf("DriftFreeDuration = %v, want >= 13d", base.DriftFreeDuration)
	}
	if base.BehaviorStability < 0.90 {
		t.Fatalf("BehaviorStability = %.3f, want >= 0.90", base.BehaviorStability)
	}
	if base.KnownEndpoints != 1 {
		t.Fatalf("KnownEndpoints = %d, want 1 (normalized dynamic IDs)", base.KnownEndpoints)
	}

	// Assess with 4 distinct values in a 10-minute window: veteran on familiar endpoint
	// should remain strongly trusted with smooth positive deduction (no cliff drop at 3).
	assess := tr.Assess("user:alice", infer.TrustInput{
		HasVerifiedSubject:   true,
		HasDeviceIdentity:    true,
		DeviceAge:            14 * 24 * time.Hour,
		Endpoint:             "POST /api/tickets/99999/submit",
		RecentDistinctValues: 4,
	}, infer.DefaultTrustConfig(), now)
	if assess.Tier != infer.TrustTierHigh || assess.DeductionFactor < 0.55 {
		t.Fatalf("expected veteran smooth tightening on familiar endpoint, got %+v", assess)
	}

	// Same veteran hitting a sensitive endpoint still fails closed.
	sens := tr.Assess("user:alice", infer.TrustInput{
		HasVerifiedSubject: true,
		HasDeviceIdentity:  true,
		DeviceAge:          14 * 24 * time.Hour,
		Endpoint:           "POST /api/auth/login",
	}, infer.DefaultTrustConfig(), now)
	if sens.TrustScore != 0 || sens.DeductionFactor != 0 || sens.VetoReason != "sensitive_path" {
		t.Fatalf("expected sensitive path protection, got %+v", sens)
	}
}

func TestTrustBaselineTrackerDriftResetAndRecovery(t *testing.T) {
	t0 := time.Date(2026, 12, 1, 8, 0, 0, 0, time.UTC)
	tr := NewTrustBaselineTracker(TrustBaselineConfig{})

	for day := range 10 {
		for i := range 10 {
			tr.Observe(TrustObservation{
				EntityKey: "dev:bob",
				Endpoint:  "POST /api/reports/create",
				Time:      t0.Add(time.Duration(day)*24*time.Hour + time.Duration(i)*time.Minute),
			})
		}
	}

	beforeDrift := t0.Add(10 * 24 * time.Hour)
	bBefore, ok := tr.Baseline("dev:bob", beforeDrift)
	if !ok || bBefore.DriftFreeDuration < 9*24*time.Hour || bBefore.BehaviorStability < 0.90 {
		t.Fatalf("unexpected pre-drift baseline: %+v (ok=%v)", bBefore, ok)
	}

	// Observe cross-layer contradiction / fingerprint drift.
	driftAt := beforeDrift.Add(time.Hour)
	tr.Observe(TrustObservation{
		EntityKey: "dev:bob",
		Endpoint:  "POST /api/reports/create",
		Time:      driftAt,
		Signals:   []string{"fingerprint_churn"},
	})

	bAfter, ok := tr.Baseline("dev:bob", driftAt.Add(30*time.Minute))
	if !ok {
		t.Fatal("expected entity to remain tracked after drift")
	}
	if bAfter.DriftFreeDuration != 0 {
		t.Fatalf("expected DriftFreeDuration == 0 before clean activity resumes, got %v", bAfter.DriftFreeDuration)
	}
	if bAfter.BehaviorStability != 0 {
		t.Fatalf("expected BehaviorStability == 0 immediately after drift, got %.3f", bAfter.BehaviorStability)
	}

	// Clean activity resumes 2 days later -> drift-free duration restarts from driftAt.
	resumeAt := driftAt.Add(48 * time.Hour)
	tr.Observe(TrustObservation{
		EntityKey: "dev:bob",
		Endpoint:  "POST /api/reports/create",
		Time:      resumeAt,
	})
	bResumed, ok := tr.Baseline("dev:bob", resumeAt.Add(time.Hour))
	if !ok || bResumed.DriftFreeDuration != 49*time.Hour {
		t.Fatalf("expected DriftFreeDuration == 49h after recovery, got %v (ok=%v)", bResumed.DriftFreeDuration, ok)
	}

	// Out-of-band ResetDrift also zeroes stability and resets drift-free clock.
	tr.ResetDrift("dev:bob", resumeAt.Add(2*time.Hour))
	bReset, _ := tr.Baseline("dev:bob", resumeAt.Add(3*time.Hour))
	if bReset.DriftFreeDuration != 0 || bReset.BehaviorStability != 0 {
		t.Fatalf("expected ResetDrift to zero drift-free duration and stability, got %+v", bReset)
	}
}

func TestTrustBaselineTrackerBoundsCompactAndSnapshotRoundTrip(t *testing.T) {
	t0 := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	tr := NewTrustBaselineTracker(TrustBaselineConfig{
		MaxEntities:           3,
		MaxEndpointsPerEntity: 2,
		EntityTTL:             7 * 24 * time.Hour,
		Now:                   func() time.Time { return t0 },
	})

	// Insert 4 entities -> oldest ("e1") evicted by LRU bound.
	for i := 1; i <= 4; i++ {
		tr.Observe(TrustObservation{
			EntityKey: fmt.Sprintf("e%d", i),
			Endpoint:  "GET /api/items",
			Time:      t0.Add(time.Duration(i) * time.Minute),
		})
	}
	if tr.Len() != 3 {
		t.Fatalf("Len = %d, want 3", tr.Len())
	}
	if _, ok := tr.Baseline("e1", t0.Add(10*time.Minute)); ok {
		t.Fatal("expected LRU-evicted entity e1 to be absent")
	}

	// Insert 3 distinct endpoints for e2 -> capped at 2, oldest endpoint evicted.
	tr.Observe(TrustObservation{EntityKey: "e2", Endpoint: "GET /api/a", Time: t0.Add(5 * time.Minute)})
	tr.Observe(TrustObservation{EntityKey: "e2", Endpoint: "GET /api/b", Time: t0.Add(6 * time.Minute)})
	b2, ok := tr.Baseline("e2", t0.Add(7*time.Minute))
	if !ok || len(b2.TopEndpoints) != 2 {
		t.Fatalf("expected 2 bounded endpoints for e2, got %+v", b2.TopEndpoints)
	}
	if _, exists := b2.TopEndpoints["GET /api/items"]; exists {
		t.Fatal("expected oldest endpoint GET /api/items to be evicted")
	}

	// JSON Snapshot & Restore round-trip parity.
	raw, err := json.Marshal(tr.Snapshot())
	if err != nil {
		t.Fatalf("marshal snapshot: %v", err)
	}
	var decoded TrustBaselineSnapshot
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatalf("unmarshal snapshot: %v", err)
	}
	restored := NewTrustBaselineTracker(TrustBaselineConfig{
		MaxEntities:           3,
		MaxEndpointsPerEntity: 2,
		EntityTTL:             7 * 24 * time.Hour,
		Now:                   func() time.Time { return t0 },
	})
	if err := restored.Restore(decoded); err != nil {
		t.Fatalf("Restore: %v", err)
	}
	if restored.Len() != tr.Len() {
		t.Fatalf("restored Len=%d != %d", restored.Len(), tr.Len())
	}
	famOrig, ok1 := tr.EndpointFamiliarity("e2", "GET /api/b", t0.Add(7*time.Minute))
	famRest, ok2 := restored.EndpointFamiliarity("e2", "GET /api/b", t0.Add(7*time.Minute))
	if !ok1 || !ok2 || famOrig != famRest {
		t.Fatalf("snapshot round-trip mismatch: %+v vs %+v", famOrig, famRest)
	}

	// Unsupported snapshot version must fail cleanly.
	if err := restored.Restore(TrustBaselineSnapshot{Version: 99}); err == nil {
		t.Fatal("expected error for unsupported snapshot version")
	}

	// Compact evicts TTL-expired entities.
	removed := restored.Compact(t0.Add(8 * 24 * time.Hour))
	if removed != 3 || restored.Len() != 0 {
		t.Fatalf("Compact removed=%d remaining=%d, want 3 and 0", removed, restored.Len())
	}
}

func TestTrustBaselineTrackerResetDriftDoesNotResurrectExpiredEntity(t *testing.T) {
	t0 := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	tr := NewTrustBaselineTracker(TrustBaselineConfig{
		EntityTTL: 7 * 24 * time.Hour,
		Now:       func() time.Time { return t0 },
	})

	for i := range 10 {
		tr.Observe(TrustObservation{
			EntityKey: "stale:ent",
			Endpoint:  "POST /api/orders/create",
			Time:      t0.Add(time.Duration(i) * time.Minute),
		})
	}

	expiredAt := t0.Add(8 * 24 * time.Hour)
	tr.ResetDrift("stale:ent", expiredAt)
	if tr.Len() != 0 {
		t.Fatalf("expected expired entity to be evicted by ResetDrift, got Len=%d", tr.Len())
	}
	if _, ok := tr.Baseline("stale:ent", expiredAt.Add(time.Minute)); ok {
		t.Fatal("ResetDrift resurrected an expired entity baseline")
	}
}

func TestTrustBaselineTrackerRestoreShrinksEndpointsByRecency(t *testing.T) {
	t0 := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	src := NewTrustBaselineTracker(TrustBaselineConfig{
		MaxEndpointsPerEntity: 4,
		Now:                   func() time.Time { return t0 },
	})

	// "alpha" is lexicographically first but least recently used; "beta" and "gamma" are newer.
	src.Observe(TrustObservation{EntityKey: "u1", Endpoint: "GET /api/alpha", Time: t0.Add(1 * time.Minute)})
	src.Observe(TrustObservation{EntityKey: "u1", Endpoint: "GET /api/gamma", Time: t0.Add(2 * time.Minute)})
	src.Observe(TrustObservation{EntityKey: "u1", Endpoint: "GET /api/beta", Time: t0.Add(3 * time.Minute)})

	snap := src.Snapshot()
	dst := NewTrustBaselineTracker(TrustBaselineConfig{
		MaxEndpointsPerEntity: 2,
		Now:                   func() time.Time { return t0 },
	})
	if err := dst.Restore(snap); err != nil {
		t.Fatalf("Restore: %v", err)
	}

	base, ok := dst.Baseline("u1", t0.Add(5*time.Minute))
	if !ok || len(base.TopEndpoints) != 2 {
		t.Fatalf("expected 2 restored endpoints, got %+v (ok=%v)", base.TopEndpoints, ok)
	}
	if _, hasAlpha := base.TopEndpoints["GET /api/alpha"]; hasAlpha {
		t.Fatalf("expected oldest endpoint GET /api/alpha to be evicted on shrink restore, got %+v", base.TopEndpoints)
	}
	if _, hasBeta := base.TopEndpoints["GET /api/beta"]; !hasBeta {
		t.Fatalf("expected recent endpoint GET /api/beta to survive, got %+v", base.TopEndpoints)
	}
	if _, hasGamma := base.TopEndpoints["GET /api/gamma"]; !hasGamma {
		t.Fatalf("expected recent endpoint GET /api/gamma to survive, got %+v", base.TopEndpoints)
	}
}

func TestNormalizeDaysReleasesOversizedBackingArray(t *testing.T) {
	dups := make([]int64, 1024)
	for i := range dups {
		dups[i] = 20400
	}
	got := normalizeDays(dups, 30)
	if len(got) != 1 || got[0] != 20400 {
		t.Fatalf("unexpected normalized days: %v", got)
	}
	if cap(got) != 1 {
		t.Fatalf("expected compact backing array cap=1, got cap=%d", cap(got))
	}
}

func TestTrustBaselineTrackerConcurrencySafety(t *testing.T) {
	t0 := time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)
	tr := NewTrustBaselineTracker(TrustBaselineConfig{
		MaxEntities:           64,
		MaxEndpointsPerEntity: 16,
		Now:                   func() time.Time { return t0 },
	})

	var wg sync.WaitGroup
	for g := range 8 {
		wg.Add(1)
		go func(worker int) {
			defer wg.Done()
			for i := range 200 {
				key := fmt.Sprintf("ent:%d", (worker*17+i)%40)
				ep := fmt.Sprintf("POST /api/svc/%d/item/%d", i%6, i)
				ts := t0.Add(time.Duration(i) * time.Minute)
				tr.Observe(TrustObservation{
					EntityKey:        key,
					Endpoint:         ep,
					Time:             ts,
					IsError:          i%19 == 0,
					FingerprintDrift: i%47 == 0,
				})
				if i%11 == 0 {
					tr.ResetDrift(key, ts)
				}
				if i%5 == 0 {
					_, _ = tr.Baseline(key, ts)
					_, _ = tr.EndpointFamiliarity(key, ep, ts)
					_ = tr.Assess(key, infer.TrustInput{
						HasVerifiedSubject:   true,
						HasDeviceIdentity:    true,
						DeviceAge:            48 * time.Hour,
						Endpoint:             ep,
						RecentDistinctValues: i % 6,
					}, infer.DefaultTrustConfig(), ts)
				}
				if i%50 == 0 {
					_ = tr.Snapshot()
					_ = tr.Compact(ts)
				}
			}
		}(g)
	}
	wg.Wait()
	if tr.Len() == 0 || tr.Len() > 64 {
		t.Fatalf("unexpected tracked entity count after concurrent stress: %d", tr.Len())
	}
}

package opentivec

import (
	"fmt"
	"math"
	"sync"
	"testing"
	"time"
)

func TestDecayRiskScore(t *testing.T) {
	halfLife := 10 * time.Minute
	if got := DecayRiskScore(80, 0, halfLife); got != 80 {
		t.Fatalf("0 elapsed: got %v, want 80", got)
	}
	if got := DecayRiskScore(80, -time.Minute, halfLife); got != 80 {
		t.Fatalf("negative elapsed: got %v, want 80", got)
	}
	if got := DecayRiskScore(80, halfLife, halfLife); math.Abs(got-40) > 1e-9 {
		t.Fatalf("1 half-life: got %v, want 40", got)
	}
	if got := DecayRiskScore(80, 2*halfLife, halfLife); math.Abs(got-20) > 1e-9 {
		t.Fatalf("2 half-lives: got %v, want 20", got)
	}
	if got := DecayRiskScore(80, 40*halfLife, halfLife); got != 0 {
		t.Fatalf("long tail should snap to 0, got %v", got)
	}
	if got := DecayRiskScore(math.NaN(), halfLife, halfLife); got != 0 {
		t.Fatalf("NaN score should return 0, got %v", got)
	}
}

func TestRiskLedger_SameShapeRepeated12TimesNoSpike(t *testing.T) {
	cfg := RiskLedgerConfig{
		MaxScore:        100,
		HalfLife:        30 * time.Minute,
		DedupWindow:     5 * time.Minute,
		FreezeThreshold: 100,
		FreezeDuration:  10 * time.Minute,
	}
	ledger := NewRiskLedger(cfg)
	base := time.Date(2026, 12, 25, 9, 0, 0, 0, time.UTC)
	shape := ShapeDigest("POST", "/api/form/save", "rule:special-chars-ambiguous")

	for i := range 12 {
		ts := base.Add(time.Duration(i) * 30 * time.Second)
		out := ledger.Record("dev:employee-1", RiskEvent{
			Shape:     shape,
			Delta:     25,
			Certainty: EvidenceAmbiguous,
		}, ts)
		if i == 0 {
			if out.Deduplicated || out.Score != 25 || out.AddedDelta != 25 {
				t.Fatalf("first click unexpected: %+v", out)
			}
			continue
		}
		if !out.Deduplicated {
			t.Fatalf("click %d should be deduplicated", i+1)
		}
		if out.AddedDelta != 0 {
			t.Fatalf("click %d should add 0 delta, got %v", i+1, out.AddedDelta)
		}
		if out.Score > 25 {
			t.Fatalf("click %d score spiked to %v (>25)", i+1, out.Score)
		}
		if out.Frozen {
			t.Fatalf("click %d must not freeze employee", i+1)
		}
	}

	// Sliding window refresh check: last click was at +5m30s, so +9m (3m30s later) is still deduped.
	stillDeduped := ledger.Record("dev:employee-1", RiskEvent{
		Shape:     shape,
		Delta:     25,
		Certainty: EvidenceAmbiguous,
	}, base.Add(9*time.Minute))
	if !stillDeduped.Deduplicated || stillDeduped.Score > 25 {
		t.Fatalf("expected refreshed dedup window to remain active: %+v", stillDeduped)
	}

	// Once DedupWindow elapses without retries, the same shape may accumulate again.
	afterWindow := ledger.Record("dev:employee-1", RiskEvent{
		Shape:     shape,
		Delta:     25,
		Certainty: EvidenceAmbiguous,
	}, base.Add(15*time.Minute))
	if afterWindow.Deduplicated || afterWindow.AddedDelta <= 0 {
		t.Fatalf("expected accumulation after dedup window expired: %+v", afterWindow)
	}
}

func TestRiskLedger_DistinctShapesAndCertainEventsAccumulateFast(t *testing.T) {
	cfg := RiskLedgerConfig{
		MaxScore:        100,
		HalfLife:        20 * time.Minute,
		DedupWindow:     5 * time.Minute,
		FreezeThreshold: 100,
		FreezeDuration:  10 * time.Minute,
	}
	ledger := NewRiskLedger(cfg)
	base := time.Date(2026, 12, 25, 10, 0, 0, 0, time.UTC)

	shapes := []string{
		ShapeDigest("GET", "/login", "sqli-probe"),
		ShapeDigest("GET", "/search", "xss-probe"),
		ShapeDigest("GET", "/files", "path-traversal"),
		ShapeDigest("POST", "/admin", "cmd-inject"),
	}
	var last RiskOutcome
	for i, sh := range shapes {
		last = ledger.Record("dev:attacker-1", RiskEvent{
			Shape:     sh,
			Delta:     30,
			Certainty: EvidenceAmbiguous,
		}, base.Add(time.Duration(i)*time.Second))
		if last.Deduplicated {
			t.Fatalf("distinct shape %d should not be deduplicated", i)
		}
	}
	if last.Score != 100 || !last.Frozen || !last.FreezeChanged {
		t.Fatalf("expected distinct attack shapes to hit cap & freeze: %+v", last)
	}

	// High-certainty exploits bypass same-shape deduplication and escalate rapidly.
	certainShape := ShapeDigest("POST", "/api/eval", "rce-certain")
	for i := range 3 {
		out := ledger.Record("dev:attacker-2", RiskEvent{
			Shape:     certainShape,
			Delta:     40,
			Certainty: EvidenceCertain,
		}, base.Add(time.Duration(i)*time.Second))
		if out.Deduplicated {
			t.Fatalf("certain evidence attempt %d must bypass dedup", i+1)
		}
		if i == 2 && (!out.Frozen || out.Score != 100) {
			t.Fatalf("expected 3rd certain exploit to freeze entity: %+v", out)
		}
	}
}

func TestRiskLedger_FreezeWindowAndGracefulRecovery(t *testing.T) {
	cfg := RiskLedgerConfig{
		MaxScore:        100,
		HalfLife:        10 * time.Minute,
		DedupWindow:     5 * time.Minute,
		FreezeThreshold: 90,
		FreezeDuration:  10 * time.Minute,
	}
	ledger := NewRiskLedger(cfg)
	t0 := time.Date(2026, 12, 25, 11, 0, 0, 0, time.UTC)

	out := ledger.Record("dev:burst", RiskEvent{
		Shape:     ShapeDigest("POST", "/checkout", "burst-1"),
		Delta:     100,
		Certainty: EvidenceAmbiguous,
	}, t0)
	if !out.Frozen || !out.FreezeUntil.Equal(t0.Add(10*time.Minute)) {
		t.Fatalf("expected 10m freeze window, got %+v", out)
	}

	// Repeating the same shape during freeze must NOT extend FreezeUntil.
	retry := ledger.Record("dev:burst", RiskEvent{
		Shape:     ShapeDigest("POST", "/checkout", "burst-1"),
		Delta:     100,
		Certainty: EvidenceAmbiguous,
	}, t0.Add(4*time.Minute))
	if !retry.Deduplicated || retry.FreezeChanged || !retry.FreezeUntil.Equal(t0.Add(10*time.Minute)) {
		t.Fatalf("deduplicated retry during freeze must not extend freeze: %+v", retry)
	}

	// Mid-freeze: still frozen.
	mid := ledger.Inspect("dev:burst", t0.Add(5*time.Minute))
	if !mid.Frozen || mid.FreezeLeft != 5*time.Minute {
		t.Fatalf("expected frozen with 5m left, got %+v", mid)
	}

	// At freeze expiry (+10m = 1 half-life): naturally unfrozen with score gracefully decayed to ~50.
	unfrozen := ledger.Inspect("dev:burst", t0.Add(10*time.Minute))
	if unfrozen.Frozen {
		t.Fatalf("expected entity to unfreeze at FreezeUntil, got %+v", unfrozen)
	}
	if math.Abs(unfrozen.Score-50) > 0.1 {
		t.Fatalf("expected graceful decayed score ~50 after 1 half-life, got %v", unfrozen.Score)
	}

	// Explicit Freeze + Recover (e.g. after passing MFA/challenge).
	frozenAgain := ledger.Freeze("dev:burst", t0.Add(25*time.Minute), t0.Add(11*time.Minute))
	if !frozenAgain.Frozen {
		t.Fatalf("expected explicit Freeze to take effect: %+v", frozenAgain)
	}
	recovered := ledger.Recover("dev:burst", 0.25, t0.Add(11*time.Minute))
	if recovered.Frozen {
		t.Fatalf("expected Recover to lift freeze: %+v", recovered)
	}
	if recovered.Score >= frozenAgain.Score {
		t.Fatalf("expected Recover(0.25) to reduce score from %v, got %v", frozenAgain.Score, recovered.Score)
	}
}

func TestApplyRiskEvent_PureAndBoundedShapes(t *testing.T) {
	cfg := RiskLedgerConfig{
		MaxScore:           100,
		HalfLife:           15 * time.Minute,
		DedupWindow:        5 * time.Minute,
		MaxShapesPerEntity: 2,
		FreezeDuration:     -1,
	}
	t0 := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)

	initial := RiskState{
		Score:     10,
		UpdatedAt: t0,
		Shapes:    map[string]time.Time{"s1": t0},
	}
	origSnapshot := initial.Clone()

	s2, _ := ApplyRiskEvent(initial, RiskEvent{Shape: "s2", Delta: 10}, t0.Add(time.Second), cfg)
	if len(initial.Shapes) != len(origSnapshot.Shapes) || initial.Score != origSnapshot.Score {
		t.Fatalf("ApplyRiskEvent mutated input state: %+v", initial)
	}
	s3, out3 := ApplyRiskEvent(s2, RiskEvent{Shape: "s3", Delta: 10}, t0.Add(2*time.Second), cfg)
	if out3.ActiveShapes != 2 {
		t.Fatalf("expected MaxShapesPerEntity=2, got %d", out3.ActiveShapes)
	}
	if _, hasOldest := s3.Shapes["s1"]; hasOldest {
		t.Fatalf("expected oldest shape s1 to be evicted, got %+v", s3.Shapes)
	}
}

func TestRiskLedger_CapacityAndPrune(t *testing.T) {
	cfg := RiskLedgerConfig{
		MaxScore:       100,
		HalfLife:       time.Minute,
		DedupWindow:    time.Minute,
		MaxEntities:    2,
		FreezeDuration: 10 * time.Minute,
	}
	ledger := NewRiskLedger(cfg)
	t0 := time.Date(2026, 12, 25, 13, 0, 0, 0, time.UTC)

	ledger.Record("frozen-entity", RiskEvent{Shape: "a", Delta: 100}, t0)
	ledger.Record("normal-entity", RiskEvent{Shape: "b", Delta: 20}, t0.Add(time.Second))
	// Adding a 3rd entity must prefer evicting unfrozen normal-entity over frozen-entity.
	ledger.Record("new-entity", RiskEvent{Shape: "c", Delta: 30}, t0.Add(2*time.Second))

	if ledger.Len() != 2 {
		t.Fatalf("expected bounded Len() == 2, got %d", ledger.Len())
	}
	if !ledger.Inspect("frozen-entity", t0.Add(3*time.Second)).Frozen {
		t.Fatal("expected frozen-entity to survive eviction over unfrozen entry")
	}
	if ledger.Inspect("normal-entity", t0.Add(3*time.Second)).Score != 0 {
		t.Fatal("expected unfrozen normal-entity to be evicted")
	}

	// Far in the future, all entries decay to zero and are prunable.
	pruned := ledger.Prune(t0.Add(2 * time.Hour))
	if pruned != 2 || ledger.Len() != 0 {
		t.Fatalf("expected Prune to remove 2 stale entries, pruned=%d len=%d", pruned, ledger.Len())
	}
}

func TestRiskLedger_DisableAutoFreezeIdempotentAndConsistent(t *testing.T) {
	t0 := time.Date(2026, 12, 25, 13, 30, 0, 0, time.UTC)
	for _, rawDur := range []time.Duration{DisableAutoFreeze, -5 * time.Minute} {
		cfg := RiskLedgerConfig{
			MaxScore:        100,
			HalfLife:        15 * time.Minute,
			DedupWindow:     5 * time.Minute,
			FreezeThreshold: 50,
			FreezeDuration:  rawDur,
		}
		norm1 := cfg.normalized()
		norm2 := norm1.normalized()
		if norm1 != norm2 || norm1.FreezeDuration != DisableAutoFreeze {
			t.Fatalf("normalized() not idempotent for FreezeDuration=%v: norm1=%+v norm2=%+v", rawDur, norm1, norm2)
		}

		ev := RiskEvent{Shape: "burst", Delta: 100, Certainty: EvidenceCertain}
		_, pureOut := ApplyRiskEvent(RiskState{}, ev, t0, cfg)
		ledger := NewRiskLedger(cfg)
		ledgerOut := ledger.Record("ent-1", ev, t0)
		_, pureFromLedgerCfg := ApplyRiskEvent(RiskState{}, ev, t0, ledger.Config())

		if pureOut.Frozen || ledgerOut.Frozen || pureFromLedgerCfg.Frozen {
			t.Fatalf("negative FreezeDuration=%v must disable auto-freeze consistently: pure=%+v ledger=%+v reapplied=%+v",
				rawDur, pureOut, ledgerOut, pureFromLedgerCfg)
		}

		// Per-event positive FreezeDuration override still works even when default auto-freeze is disabled.
		overrideOut := ledger.Record("ent-2", RiskEvent{
			Shape:          "override",
			Delta:          100,
			Certainty:      EvidenceCertain,
			FreezeDuration: 3 * time.Minute,
		}, t0)
		if !overrideOut.Frozen || !overrideOut.FreezeUntil.Equal(t0.Add(3*time.Minute)) {
			t.Fatalf("expected per-event FreezeDuration override to freeze for 3m: %+v", overrideOut)
		}
	}
}

func TestRiskLedger_FrozenSaturationProtectsActiveFreezes(t *testing.T) {
	cfg := RiskLedgerConfig{
		MaxScore:        100,
		HalfLife:        15 * time.Minute,
		DedupWindow:     5 * time.Minute,
		MaxEntities:     2,
		FreezeThreshold: 100,
		FreezeDuration:  10 * time.Minute,
	}
	ledger := NewRiskLedger(cfg)
	t0 := time.Date(2026, 12, 25, 13, 45, 0, 0, time.UTC)

	// Fill all slots with active freezes: f-short expires at +5m, f-long expires at +20m.
	ledger.Freeze("f-short", t0.Add(5*time.Minute), t0)
	ledger.Freeze("f-long", t0.Add(20*time.Minute), t0.Add(time.Second))

	// Low-risk unfrozen flood must NOT evict any active freeze.
	for i := range 10 {
		out := ledger.Record(fmt.Sprintf("noise-%d", i), RiskEvent{Shape: "s", Delta: 10}, t0.Add(2*time.Second))
		if out.Score != 10 || out.Frozen {
			t.Fatalf("expected accurate stateless outcome for noise-%d, got %+v", i, out)
		}
	}
	if ledger.Len() != 2 {
		t.Fatalf("expected ledger size capped at 2, got %d", ledger.Len())
	}
	if !ledger.Inspect("f-short", t0.Add(3*time.Second)).Frozen || !ledger.Inspect("f-long", t0.Add(3*time.Second)).Frozen {
		t.Fatal("unfrozen newcomers must not evict active freezes when ledger is saturated")
	}

	// A newly frozen newcomer evicts the soonest-expiring freeze (f-short) and keeps f-long.
	newFrozen := ledger.Record("f-new", RiskEvent{
		Shape:          "critical",
		Delta:          100,
		Certainty:      EvidenceCertain,
		FreezeDuration: 15 * time.Minute,
	}, t0.Add(4*time.Second))
	if !newFrozen.Frozen || ledger.Len() != 2 {
		t.Fatalf("expected f-new to be frozen and stored within capacity: %+v len=%d", newFrozen, ledger.Len())
	}
	if !ledger.Inspect("f-long", t0.Add(5*time.Second)).Frozen || !ledger.Inspect("f-new", t0.Add(5*time.Second)).Frozen {
		t.Fatal("expected f-long and f-new to be retained")
	}
	if ledger.Inspect("f-short", t0.Add(5*time.Second)).Frozen {
		t.Fatal("expected soonest-expiring freeze f-short to be evicted")
	}
}

func TestRiskLedger_ConcurrentSafety(t *testing.T) {
	ledger := NewRiskLedger(RiskLedgerConfig{
		MaxEntities:        64,
		MaxShapesPerEntity: 16,
		HalfLife:           5 * time.Minute,
		DedupWindow:        time.Minute,
	})
	base := time.Date(2026, 12, 25, 14, 0, 0, 0, time.UTC)

	var wg sync.WaitGroup
	for g := range 8 {
		wg.Add(1)
		go func(worker int) {
			defer wg.Done()
			for i := range 100 {
				key := fmt.Sprintf("entity-%d", (worker*13+i)%32)
				ts := base.Add(time.Duration(i) * time.Second)
				ledger.Record(key, RiskEvent{
					Shape:     ShapeDigest("POST", "/op", fmt.Sprintf("s-%d", i%5)),
					Delta:     15,
					Certainty: EvidenceAmbiguous,
				}, ts)
				_ = ledger.Inspect(key, ts)
				if i%25 == 0 {
					ledger.Recover(key, 0.5, ts)
				}
				if i%40 == 0 {
					ledger.Prune(ts.Add(2 * time.Hour))
				}
			}
		}(g)
	}
	wg.Wait()
	if ledger.Len() > 64 {
		t.Fatalf("ledger exceeded MaxEntities=64: %d", ledger.Len())
	}
}

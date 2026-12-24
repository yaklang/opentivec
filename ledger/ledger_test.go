package ledger

import (
	"math"
	"slices"
	"testing"
	"time"
)

func TestProfileParseMarshalAndValidation(t *testing.T) {
	if ParseProfile(nil) != nil || ParseProfile(map[string]string{}) != nil {
		t.Fatal("empty fields must decode to nil")
	}
	var nilProf *Profile
	if nilProf.MarshalFields() != nil {
		t.Fatal("nil profile must marshal to nil")
	}

	raw := map[string]string{
		"v":            "1",
		"first_day":    "20100",
		"last_day":     "20110",
		"days_bm":      "7",
		"ok_cnt":       "120",
		"day_ok":       "15",
		"vouched":      "1",
		"chal_at":      "1800000100",
		"zeroed_at":    "1799000000",
		"risk":         "42.50",
		"risk_ts":      "1800000200",
		"risk_fz":      "1800003800",
		"risk_hits":    "3",
		"risk_keys":    "1800000000:a1b2c3d4,e5f60708",
		"ja4":          "t13d1516h2_aaa_bbb,t13d1516h2_ccc_ddd",
		"ua_fam":       "chrome,firefox",
		"asn_type":     "isp,mobile",
		"scored_until": "1800001100000",
		"updated_at":   "1800000200",
	}
	if !ValidProfileFields(raw) {
		t.Fatal("expected valid profile fields")
	}
	p := ParseProfile(raw)
	if p == nil || !p.Vouched || p.Version != 1 || p.DaysBitmap != 7 || p.ScoredUntil != 1800001100000 || p.UpdatedAt != 1800000200 {
		t.Fatalf("unexpected decoded profile: %+v", p)
	}
	if !slices.Equal(p.JA4s, []string{"t13d1516h2_aaa_bbb", "t13d1516h2_ccc_ddd"}) {
		t.Fatalf("unexpected ja4s: %v", p.JA4s)
	}

	marshaled := p.MarshalFields()
	if !ValidProfileFields(marshaled) {
		t.Fatalf("marshaled fields failed validation: %v", marshaled)
	}
	reparsed := ParseProfile(marshaled)
	if reparsed.Risk != p.Risk || reparsed.RiskKeys != p.RiskKeys || reparsed.ScoredUntil != p.ScoredUntil || !slices.Equal(reparsed.UAFamilies, p.UAFamilies) {
		t.Fatalf("round-trip mismatch: got %+v want %+v", reparsed, p)
	}

	for name, bad := range map[string]map[string]string{
		"bad_version":   {"v": "2"},
		"neg_ok":        {"ok_cnt": "-1"},
		"days_bm_over":  {"days_bm": "16384"},
		"risk_over_100": {"risk": "100.01"},
		"risk_nan":      {"risk": "NaN"},
		"risk_inf":      {"risk": "+Inf"},
		"bad_scored":    {"scored_until": "-5"},
		"bad_updated":   {"updated_at": "abc"},
	} {
		if ValidProfileFields(bad) {
			t.Errorf("%s: expected ValidProfileFields=false", name)
		}
	}
}

func TestProfileActiveDaysAndZeroedWithin(t *testing.T) {
	day := int64(20000)
	now := time.Unix(day*86400+3600, 0).UTC()
	p := &Profile{LastDay: day, DaysBitmap: 0b10101}
	if got := p.ActiveDays(now); got != 3 {
		t.Fatalf("same day active days: got %d want 3", got)
	}
	// Advance 12 days: bit 0 shifts to bit 12 (kept), bit 2 shifts to bit 14 (dropped), bit 4 dropped -> 1 bit left.
	if got := p.ActiveDays(now.Add(12 * 24 * time.Hour)); got != 1 {
		t.Fatalf("12d later active days: got %d want 1", got)
	}
	if got := p.ActiveDays(now.Add(14 * 24 * time.Hour)); got != 0 {
		t.Fatalf("14d later active days: got %d want 0", got)
	}

	p.ZeroedAt = now.Add(-6 * 24 * time.Hour).Unix()
	if !p.ZeroedWithin(now, 7*24*time.Hour) {
		t.Fatal("expected ZeroedWithin=true inside 7d window")
	}
	if p.ZeroedWithin(now, 5*24*time.Hour) {
		t.Fatal("expected ZeroedWithin=false outside 5d window")
	}
}

func TestProfileNextRiskKeys(t *testing.T) {
	base := time.Unix(1800000000, 0).UTC()
	p := &Profile{}

	next, repeat := p.NextRiskKeys(base, "k1", 3, 24*time.Hour)
	if repeat || next != "1800000000:k1" {
		t.Fatalf("first key: next=%q repeat=%v", next, repeat)
	}
	p.RiskKeys = next

	next, repeat = p.NextRiskKeys(base.Add(time.Hour), "k1", 3, 24*time.Hour)
	if !repeat || next != "1800000000:k1" {
		t.Fatalf("repeat key: next=%q repeat=%v", next, repeat)
	}

	for _, k := range []string{"k2", "k3", "k4"} {
		next, repeat = p.NextRiskKeys(base.Add(2*time.Hour), k, 3, 24*time.Hour)
		if repeat {
			t.Fatalf("unexpected repeat for %s", k)
		}
		p.RiskKeys = next
	}
	if p.RiskKeys != "1800000000:k2,k3,k4" {
		t.Fatalf("eviction failed: got %q", p.RiskKeys)
	}

	// After window expires, window resets cleanly.
	after := base.Add(24 * time.Hour)
	next, repeat = p.NextRiskKeys(after, "k2", 3, 24*time.Hour)
	if repeat || next != "1800086400:k2" {
		t.Fatalf("window reset failed: next=%q repeat=%v", next, repeat)
	}
}

func TestEvaluateRiskUpdateDualHalfLifeFreezeAndDedup(t *testing.T) {
	params := DefaultPolicyParams()
	t0 := time.Unix(1800000000, 0).UTC()

	// Low-risk half-life = 1800s: R=40 decays to 20 after 30m.
	pLow := &Profile{Risk: 40, RiskTS: t0.Unix()}
	if got := pLow.DecayedRisk(t0.Add(30*time.Minute), params); math.Abs(got-20.0) > 0.01 {
		t.Fatalf("low-risk half-life decay: got %.2f want 20.00", got)
	}

	// High-risk half-life = 21600s (6h): R=60 decays to 30 after 6h.
	pHigh := &Profile{Risk: 60, RiskTS: t0.Unix()}
	if got := pHigh.DecayedRisk(t0.Add(6*time.Hour), params); math.Abs(got-30.0) > 0.01 {
		t.Fatalf("high-risk half-life decay: got %.2f want 30.00", got)
	}

	// Freeze window holds risk steady until RiskFreezeUntil.
	pFrozen := &Profile{Risk: 40, RiskTS: t0.Unix(), RiskFreezeUntil: t0.Add(time.Hour).Unix()}
	if got := pFrozen.DecayedRisk(t0.Add(45*time.Minute), params); got != 40.0 {
		t.Fatalf("frozen risk must not decay: got %.2f", got)
	}
	if got := pFrozen.DecayedRisk(t0.Add(90*time.Minute), params); math.Abs(got-20.0) > 0.01 {
		t.Fatalf("post-freeze decay: got %.2f want 20.00", got)
	}

	// Accumulation with low trust (alpha=0.8), net residual = 50 - 10 = 40 >= 20 -> +32.
	sig := EvidenceSignal{
		RequestScore:   50,
		RiskScore:      50,
		Level:          LevelE2,
		AccumulateRisk: true,
		RiskDedupKey:   "shape-a",
	}
	res := EvaluateRiskUpdate(pLow, sig, 10, 10, t0.Add(30*time.Minute), params)
	if !res.Accumulated || res.Deduplicated || math.Abs(res.NewRisk-52.0) > 0.01 || res.NewFreezeUntil != t0.Add(90*time.Minute).Unix() {
		t.Fatalf("unexpected risk update: %+v", res)
	}

	// Repeating the same dedup key does not accumulate or extend freeze.
	pAfter := &Profile{
		Risk:            res.NewRisk,
		RiskTS:          res.NewRiskTS,
		RiskFreezeUntil: res.NewFreezeUntil,
		RiskHits:        res.NewRiskHits,
		RiskKeys:        res.NextRiskKeys,
	}
	rep := EvaluateRiskUpdate(pAfter, sig, 10, 10, t0.Add(35*time.Minute), params)
	if rep.Accumulated || !rep.Deduplicated || rep.NewRisk != res.NewRisk || rep.NewFreezeUntil != res.NewFreezeUntil {
		t.Fatalf("repeat dedup key must not accumulate: %+v", rep)
	}

	// Residual below NetResidualMin (20) does not accumulate.
	small := EvidenceSignal{RequestScore: 25, RiskScore: 25, Level: LevelE1, AccumulateRisk: true, RiskDedupKey: "shape-b"}
	noAcc := EvaluateRiskUpdate(pAfter, small, 50, 10, t0.Add(40*time.Minute), params)
	if noAcc.Accumulated || noAcc.NetResidual != 15 || noAcc.NextRiskKeys != pAfter.RiskKeys {
		t.Fatalf("below-min residual must not accumulate: %+v", noAcc)
	}

	// HardBlock pins risk to 100 regardless of dedup key.
	hb := EvaluateRiskUpdate(pAfter, EvidenceSignal{HardBlock: true, Level: LevelE3, RiskDedupKey: "shape-a"}, 90, 35, t0.Add(40*time.Minute), params)
	if !hb.Accumulated || hb.NewRisk != 100.0 || hb.NewRiskHits != pAfter.RiskHits+1 {
		t.Fatalf("hard block must set risk=100: %+v", hb)
	}
}

func TestAdvanceHysteresisHoldParameterized(t *testing.T) {
	params := DefaultPolicyParams()
	start := time.Unix(1800000000, 0).UTC()
	var st HoldState

	step := func(offsetSec int64, net float64, wantLevel int) {
		t.Helper()
		next, ok := AdvanceHysteresisHold(st, net, start.Add(time.Duration(offsetSec)*time.Second), params)
		if !ok || next.Level != wantLevel {
			t.Fatalf("t+%d net=%.2f: got %+v ok=%v want level %d", offsetSec, net, next, ok, wantLevel)
		}
		st = next
	}

	step(0, 49.99, 0)
	step(1, 50.00, 1)
	step(2, 69.99, 1)
	step(3, 70.00, 2)
	step(4, 84.99, 2)
	step(5, 85.00, 3)
	step(6, 79.99, 3)
	step(605, 0.00, 3)   // 599s below exit -> still level 3
	step(606, 80.00, 3)  // rebounds to exit -> resets below timer
	step(607, 30.00, 3)  // drops below again -> starts timer at 607
	step(1207, 30.00, 2) // 600s elapsed -> drops one step to level 2
	step(1208, 65.00, 2) // at level 2 exit
	step(1808, 64.99, 2) // starts timer at 1808
	step(2408, 10.00, 1) // drops to level 1
	step(2409, 45.00, 1) // at level 1 exit
	step(3009, 44.99, 1) // starts timer at 3009
	step(3609, 0.00, 0)  // drops to 0 (cleared)
	if st != (HoldState{}) {
		t.Fatalf("level 0 must reset HoldState to zero, got %+v", st)
	}

	// Custom exit thresholds and cooldown work without hardcoding.
	custom := DefaultPolicyParams()
	custom.HoldEntryThresholds = [3]float64{40, 60, 80}
	custom.HoldExitThresholds = [3]float64{30, 50, 70}
	custom.HoldCooldown = 120 * time.Second
	st = HoldState{}
	st, ok := AdvanceHysteresisHold(st, 65, start, custom)
	if !ok || st.Level != 2 {
		t.Fatalf("custom entry: got %+v ok=%v", st, ok)
	}
	st, ok = AdvanceHysteresisHold(st, 49, start.Add(10*time.Second), custom)
	if !ok || st.Level != 2 || st.Below != start.Add(10*time.Second).Unix() {
		t.Fatalf("custom below start: got %+v ok=%v", st, ok)
	}
	st, ok = AdvanceHysteresisHold(st, 49, start.Add(130*time.Second), custom)
	if !ok || st.Level != 1 {
		t.Fatalf("custom step down after 120s: got %+v ok=%v", st, ok)
	}

	// Clock regression fails cleanly.
	if _, ok := AdvanceHysteresisHold(st, 49, start.Add(129*time.Second), custom); ok {
		t.Fatal("clock regression must return ok=false")
	}

	// Non-finite netRisk and negative timestamps at level=0 are rejected.
	if _, ok := AdvanceHysteresisHold(HoldState{}, math.NaN(), start, custom); ok {
		t.Fatal("NaN netRisk must return ok=false")
	}
	if _, ok := AdvanceHysteresisHold(HoldState{}, math.Inf(1), start, custom); ok {
		t.Fatal("+Inf netRisk must return ok=false")
	}
	if _, ok := AdvanceHysteresisHold(HoldState{Level: 0, Since: -1}, 10, start, custom); ok {
		t.Fatal("negative Since at level=0 must return ok=false")
	}

	// ParseHoldState accepts absent fields and "0", rejects "", "0.0", "01", "-1".
	if hs, ok := ParseHoldState(map[string]string{"level": "0"}); !ok || hs.Level != 0 {
		t.Fatalf("expected absent since to default to 0, got %+v ok=%v", hs, ok)
	}
	for _, bad := range []map[string]string{
		{"level": "0", "since": ""},
		{"level": "0", "since": "0.0"},
		{"level": "0", "since": "01"},
		{"level": "0", "since": "-1"},
	} {
		if _, ok := ParseHoldState(bad); ok {
			t.Fatalf("ParseHoldState(%v) must fail", bad)
		}
	}
}

func TestPolicyZeroValueSafetyMaxRiskAndCeilSeconds(t *testing.T) {
	// Partial PolicyParams (e.g. changing only ProfileTTL) keeps net-residual enabled by default.
	partial := PolicyParams{ProfileTTL: 7 * 24 * time.Hour}.Normalized()
	if partial.DisableNetResidual {
		t.Fatal("partial PolicyParams must keep net residual enabled by default")
	}
	if partial.ProfileTTL != 7*24*time.Hour || partial.HalfLifeLowRisk != 1800*time.Second {
		t.Fatalf("unexpected normalized partial params: %+v", partial)
	}

	// Custom MaxRisk is aligned to 2 decimals so HardBlock output always passes ValidProfileFieldsForPolicy.
	fracMax := PolicyParams{MaxRisk: 100.009}
	hb := EvaluateRiskUpdate(nil, EvidenceSignal{HardBlock: true, Level: LevelE3}, 0, 0, time.Unix(1800000000, 0).UTC(), fracMax)
	if hb.NewRisk != 100.00 {
		t.Fatalf("MaxRisk=100.009 HardBlock: got %.2f want 100.00", hb.NewRisk)
	}
	if !ValidProfileFieldsForPolicy((&Profile{Risk: hb.NewRisk}).MarshalFields(), fracMax) {
		t.Fatal("HardBlock output under MaxRisk=100.009 must pass ValidProfileFieldsForPolicy")
	}

	customMax := PolicyParams{MaxRisk: 200}
	if !ValidProfileFieldsForPolicy(map[string]string{"v": "1", "risk": "150.00"}, customMax) {
		t.Fatal("risk=150 should be valid when MaxRisk=200")
	}
	if ValidProfileFieldsForPolicy(map[string]string{"v": "1", "risk": "200.01"}, customMax) {
		t.Fatal("risk=200.01 should be rejected when MaxRisk=200")
	}
	if got := (&Profile{Risk: 150}).MarshalFields()["risk"]; got != "150.00" {
		t.Fatalf("MarshalFields should not clamp custom risk=150: got %q", got)
	}

	// Sub-second positive durations round up to 1s (never truncate to 0).
	if got := CeilSeconds(500 * time.Millisecond); got != 1 {
		t.Fatalf("CeilSeconds(500ms) = %d, want 1", got)
	}
	if got := CeilSeconds(1500 * time.Millisecond); got != 2 {
		t.Fatalf("CeilSeconds(1500ms) = %d, want 2", got)
	}
	if got := CeilSeconds(0); got != 0 {
		t.Fatalf("CeilSeconds(0) = %d, want 0", got)
	}

	badParams := DefaultPolicyParams()
	badParams.NetResidualMin = math.NaN()
	if badParams.ValidateFinite() {
		t.Fatal("NaN in PolicyParams must fail ValidateFinite")
	}
}

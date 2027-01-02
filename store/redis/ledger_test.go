package redis_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"math"
	"math/rand/v2"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	goredis "github.com/redis/go-redis/v9"

	"github.com/yaklang/opentivec"
	"github.com/yaklang/opentivec/ledger"
	"github.com/yaklang/opentivec/store/redis"
)

func TestLedgerKeyCompatibility(t *testing.T) {
	s, _ := newTestStore(t,
		redis.WithPrefix("dd:"),
		redis.WithClusterHashTags(true),
		redis.WithReleaseSegment("lift-behavior"),
	)

	cases := []struct {
		name string
		got  string
		want string
	}{
		{"profile", s.ProfileKey("t:acme", "device", "d1"), "dd:entity:p:{t:acme}:device:d1"},
		{"q24", s.QuotaKey24h("t:acme", "device", "d1"), "dd:entity:q24:{t:acme}:device:d1"},
		{"q10", s.QuotaKey10m("t:acme", "device", "d1"), "dd:entity:q10:{t:acme}:device:d1"},
		{"qs", s.SlowLedgerKey("t:acme", "device", "d1"), "dd:entity:qs:{t:acme}:device:d1"},
		{"hold", s.HoldKey("t:acme", "site42", "device", "d1"), "dd:entity:hold:{t:acme}:site42:v1:device:d1"},
		{"scored", s.IsolatedBanKey("App.Example.COM", "acme", "site42", "device", "d1"), "dd:ban:scored:{app.example.com}:acme:site42:device:d1"},
		{"scored_lift", s.IsolatedBanLiftKey("App.Example.COM", "acme", "site42", "device", "d1"), "dd:ban:scored-lift:{app.example.com}:acme:site42:device:d1"},
		{"ban_epoch", s.BanEpochKey(), "dd:entity:ban-epoch"},
		{"probation", s.ProbationKey("t:acme", "d1"), "dd:dev:probation:{t:acme:d1}"},
	}
	for _, tc := range cases {
		if tc.got != tc.want {
			t.Errorf("%s key: got %q want %q", tc.name, tc.got, tc.want)
		}
	}

	untagged, _ := newTestStore(t)
	if got := untagged.ProfileKey("t:acme", "device", "d1"); got != "otv:entity:p:t:acme:device:d1" {
		t.Errorf("default untagged profile key: got %q", got)
	}
}

func TestLedgerGoVsLuaDifferentialParity(t *testing.T) {
	type diffStep struct {
		offsetSec int64
		trust     float64
		deduction float64
		sig       ledger.EvidenceSignal
	}
	runScenario := func(t *testing.T, params ledger.PolicyParams, steps []diffStep) {
		t.Helper()
		ctx := context.Background()
		s, mr := newTestStore(t, redis.WithPrefix("dd:"), redis.WithClusterHashTags(true))
		owner := "t:diff"
		site := "site-1"
		id := opentivec.Identifier{Kind: opentivec.KindDevice, Digest: "dev-diff"}
		base := time.Unix(1800000000, 0).UTC()

		var goProf *ledger.Profile
		var goHold ledger.HoldState

		for i, st := range steps {
			now := base.Add(time.Duration(st.offsetSec) * time.Second)
			goRes := ledger.EvaluateRiskUpdate(goProf, st.sig, st.trust, st.deduction, now, params)
			nextHold, ok := ledger.AdvanceHysteresisHold(goHold, goRes.NetRisk, now, params)
			if !ok {
				t.Fatalf("step %d: Go AdvanceHysteresisHold failed", i)
			}
			if goRes.Accumulated {
				if goProf == nil {
					goProf = &ledger.Profile{Version: ledger.ProfileVersion}
				}
				goProf.Risk = goRes.NewRisk
				goProf.RiskTS = goRes.NewRiskTS
				goProf.RiskFreezeUntil = goRes.NewFreezeUntil
				goProf.RiskHits = goRes.NewRiskHits
				goProf.RiskKeys = goRes.NextRiskKeys
				goProf.UpdatedAt = now.Unix()
			}
			goHold = nextHold

			luaCommit, err := s.CommitRiskAndHold(ctx, redis.LedgerCommitRequest{
				Owner:     owner,
				SiteScope: site,
				Now:       now,
				Params:    params,
				Targets: []redis.LedgerCommitTarget{{
					ID:         id,
					TrustScore: st.trust,
					Deduction:  st.deduction,
					Signal:     st.sig,
				}},
			})
			if err != nil || luaCommit.Conflict || len(luaCommit.Targets) != 1 {
				t.Fatalf("step %d: CommitRiskAndHold err=%v conflict=%v len=%d", i, err, luaCommit.Conflict, len(luaCommit.Targets))
			}
			lr := luaCommit.Targets[0]

			if math.Abs(lr.DecayedRisk-goRes.DecayedRisk) > 0.01 {
				t.Fatalf("step %d: DecayedRisk lua=%.4f go=%.4f", i, lr.DecayedRisk, goRes.DecayedRisk)
			}
			if math.Abs(lr.NewRisk-goRes.NewRisk) > 0.01 {
				t.Fatalf("step %d: NewRisk lua=%.4f go=%.4f", i, lr.NewRisk, goRes.NewRisk)
			}
			if math.Abs(lr.NetRisk-goRes.NetRisk) > 0.01 {
				t.Fatalf("step %d: NetRisk lua=%.4f go=%.4f", i, lr.NetRisk, goRes.NetRisk)
			}
			if lr.NewFreezeUntil != goRes.NewFreezeUntil ||
				lr.Accumulated != goRes.Accumulated ||
				lr.Deduplicated != goRes.Deduplicated ||
				lr.RiskHits != goRes.NewRiskHits ||
				lr.RiskTS != goRes.NewRiskTS ||
				lr.RiskKeys != goRes.NextRiskKeys {
				t.Fatalf("step %d: risk metadata mismatch\nlua=%+v\ngo =%+v", i, lr, goRes)
			}
			if lr.HoldLevel != goHold.Level || lr.HoldSince != goHold.Since || lr.HoldBelow != goHold.Below {
				t.Fatalf("step %d: hold mismatch lua=(%d,%d,%d) go=(%d,%d,%d)",
					i, lr.HoldLevel, lr.HoldSince, lr.HoldBelow, goHold.Level, goHold.Since, goHold.Below)
			}

			pKey := s.ProfileKey(owner, id.Kind, id.Digest)
			if mr.Exists(pKey) {
				fields := make(map[string]string)
				for _, k := range mustHKeys(t, mr, pKey) {
					fields[k] = mr.HGet(pKey, k)
				}
				if !ledger.ValidProfileFieldsForPolicy(fields, params) {
					t.Fatalf("step %d: persisted profile failed ValidProfileFieldsForPolicy: %v", i, fields)
				}
			}
			hKey := s.HoldKey(owner, site, id.Kind, id.Digest)
			if goHold.Level == 0 && mr.Exists(hKey) {
				t.Fatalf("step %d: expected hold key deleted at level 0", i)
			}
		}
	}

	t.Run("default_policy_full_lifecycle", func(t *testing.T) {
		runScenario(t, ledger.DefaultPolicyParams(), []diffStep{
			{0, 10, 10, ledger.EvidenceSignal{RiskScore: 25, AccumulateRisk: true, RiskDedupKey: "k0"}},
			// Precision boundary P1-4: 19.99999 < 20.0 must NOT accumulate in Go or Lua.
			{5, 10, 0, ledger.EvidenceSignal{RiskScore: 19.99999, AccumulateRisk: true, RiskDedupKey: "k-sub20"}},
			// Precision boundary P1-4: trust=29.99999 (<30 => alpha=0.8) and risk=29.99999 (<30 => no freeze).
			{8, 29.99999, 0, ledger.EvidenceSignal{RiskScore: 29.99999, AccumulateRisk: true, RiskDedupKey: "k-sub30"}},
			{10, 10, 5, ledger.EvidenceSignal{RiskScore: 50, Level: ledger.LevelE2, AccumulateRisk: true, RiskDedupKey: "k1"}},
			{100, 10, 5, ledger.EvidenceSignal{RiskScore: 60, Level: ledger.LevelE2, AccumulateRisk: true, RiskDedupKey: "k1"}},
			{500, 50, 5, ledger.EvidenceSignal{RiskScore: 45, Level: ledger.LevelE2, AccumulateRisk: true, RiskDedupKey: "k2"}},
			{600, 50, 0, ledger.EvidenceSignal{RiskScore: 40, Level: ledger.LevelE2, AccumulateRisk: true, RiskDedupKey: "k3"}},
			{4200 + 3600, 50, 0, ledger.EvidenceSignal{RiskScore: 0, AccumulateRisk: false}},
			{4200 + 18000, 50, 0, ledger.EvidenceSignal{RiskScore: 15, AccumulateRisk: false}},
			{4200 + 18599, 50, 0, ledger.EvidenceSignal{RiskScore: 0, AccumulateRisk: false}},
			{4200 + 18600, 50, 0, ledger.EvidenceSignal{RiskScore: 0, AccumulateRisk: false}},
			{4200 + 19000, 80, 10, ledger.EvidenceSignal{HardBlock: true, Level: ledger.LevelE3, RiskDedupKey: "k1"}},
			{90000, 10, 0, ledger.EvidenceSignal{RiskScore: 30, Level: ledger.LevelE1, AccumulateRisk: true, RiskDedupKey: "k1"}},
			{300000, 10, 0, ledger.EvidenceSignal{}},
			{300600, 10, 0, ledger.EvidenceSignal{}},
			{300601, 10, 0, ledger.EvidenceSignal{}},
			{301201, 10, 0, ledger.EvidenceSignal{}},
			{301202, 10, 0, ledger.EvidenceSignal{}},
			{301802, 10, 0, ledger.EvidenceSignal{}},
		})
	})

	t.Run("custom_policy_and_dedup_eviction", func(t *testing.T) {
		p := ledger.DefaultPolicyParams()
		p.HalfLifeLowRisk = 600 * time.Second
		p.HalfLifeHighRisk = 3600 * time.Second
		p.RiskHighSplit = 50
		p.FreezeWindow = 300 * time.Second
		p.DisableNetResidual = true
		p.NetResidualMin = 10
		p.MaxRiskKeys = 3
		p.RiskKeyWindow = 3600 * time.Second
		p.HoldEntryThresholds = [3]float64{30, 55, 80}
		p.HoldExitThresholds = [3]float64{25, 45, 70}
		p.HoldCooldown = 120 * time.Second

		runScenario(t, p, []diffStep{
			{0, 10, 20, ledger.EvidenceSignal{RiskScore: 15, AccumulateRisk: true, RiskDedupKey: "a"}},
			{10, 10, 0, ledger.EvidenceSignal{RiskScore: 25, AccumulateRisk: true, RiskDedupKey: "b"}},
			{20, 10, 0, ledger.EvidenceSignal{RiskScore: 25, AccumulateRisk: true, RiskDedupKey: "c"}},
			{30, 10, 0, ledger.EvidenceSignal{RiskScore: 20, AccumulateRisk: true, RiskDedupKey: "d"}},
			{40, 10, 0, ledger.EvidenceSignal{RiskScore: 15, AccumulateRisk: true, RiskDedupKey: "a"}},
			{50, 10, 0, ledger.EvidenceSignal{RiskScore: 15, AccumulateRisk: true, RiskDedupKey: "d"}},
			{5000, 10, 0, ledger.EvidenceSignal{}},
			{5120, 10, 0, ledger.EvidenceSignal{}},
		})
	})
}

func TestCommitRiskAndHoldPreChecksQuotasCASAndSafety(t *testing.T) {
	ctx := context.Background()
	s, mr := newTestStore(t, redis.WithPrefix("dd:"), redis.WithClusterHashTags(true))
	now := time.Unix(1800000000, 0).UTC()
	owner := "t:acme"
	site := "site1"
	id := opentivec.Identifier{Kind: opentivec.KindDevice, Digest: "d1"}

	mr.Set("guard:win", "snap-v1")
	mr.Set("guard:epoch", "full:7")

	// Failing PreCheck aborts with zero side effects.
	mr.HSet("guard:breaker", site, "tripped")
	_, err := s.CommitRiskAndHold(ctx, redis.LedgerCommitRequest{
		Owner:     owner,
		SiteScope: site,
		Now:       now,
		PreCheckKeys: []redis.PreCheckKey{
			{Key: "guard:breaker", Op: redis.PreCheckHashFieldAbsent, Field: site},
			{Key: "guard:win", Op: redis.PreCheckStringEquals, Expected: "snap-v1"},
			{Key: "guard:epoch", Op: redis.PreCheckKeyPrefix, Expected: "full:"},
		},
		Targets: []redis.LedgerCommitTarget{{
			ID: id,
			Signal: ledger.EvidenceSignal{
				RiskScore:      75,
				AccumulateRisk: true,
				ShapeKeys:      []string{"shape1"},
				SlowLedger:     true,
			},
		}},
	})
	if !errors.Is(err, redis.ErrPreCheckFailed) {
		t.Fatalf("expected ErrPreCheckFailed, got %v", err)
	}
	if mr.Exists(s.ProfileKey(owner, id.Kind, id.Digest)) || mr.Exists(s.QuotaKey24h(owner, id.Kind, id.Digest)) {
		t.Fatal("failed precheck must not write any profile or quota key")
	}

	// Clear breaker: commit succeeds with ExpectedProfileFields (empty map = expects absent hash) & ExpectedQuotaCounts.
	mr.HDel("guard:breaker", site)
	commit, err := s.CommitRiskAndHold(ctx, redis.LedgerCommitRequest{
		Owner:     owner,
		SiteScope: site,
		Now:       now,
		PreCheckKeys: []redis.PreCheckKey{
			{Key: "guard:breaker", Op: redis.PreCheckHashFieldAbsent, Field: site},
			{Key: "guard:win", Op: redis.PreCheckStringEquals, Expected: "snap-v1"},
			{Key: "guard:epoch", Op: redis.PreCheckKeyPrefix, Expected: "full:"},
		},
		Targets: []redis.LedgerCommitTarget{{
			ID:                    id,
			TrustScore:            10,
			ExpectedProfileFields: map[string]string{},
			ExpectedQuotaCounts:   &redis.ExpectedQuotaCounts{Q10Fields: map[string]string{}},
			Signal: ledger.EvidenceSignal{
				RiskScore:          75,
				AccumulateRisk:     true,
				ShapeKeys:          []string{"s1", "s2"},
				ScopedValueDigests: []ledger.ShapeValueDigest{{Shape: "s1", Digest: "v1"}, {Shape: "s1", Digest: "v2"}},
				SlowLedger:         true,
				SlowDedupMember:    "weak:form-a",
			},
		}},
	})
	if err != nil || commit.Conflict || len(commit.Targets) != 1 || commit.Targets[0].NewRisk != 60.0 || commit.Targets[0].HoldLevel != 1 {
		t.Fatalf("commit with prechecks+CAS: res=%+v err=%v", commit, err)
	}

	// P1-3: Stale ExpectedProfileFields returns Conflict=true with zero writes across targets.
	idOther := opentivec.Identifier{Kind: opentivec.KindSubject, Digest: "u-cas"}
	conflictRes, err := s.CommitRiskAndHold(ctx, redis.LedgerCommitRequest{
		Owner:     owner,
		SiteScope: site,
		Now:       now.Add(10 * time.Second),
		Targets: []redis.LedgerCommitTarget{
			{
				ID:     idOther,
				Signal: ledger.EvidenceSignal{RiskScore: 80, AccumulateRisk: true, ShapeKeys: []string{"s-other"}},
			},
			{
				ID:                    id,
				ExpectedProfileFields: map[string]string{"v": "1", "risk": "99.99"},
				Signal:                ledger.EvidenceSignal{RiskScore: 80, AccumulateRisk: true},
			},
		},
	})
	if err != nil || !conflictRes.Conflict || len(conflictRes.Targets) != 0 {
		t.Fatalf("expected CAS conflict, got res=%+v err=%v", conflictRes, err)
	}
	if mr.Exists(s.ProfileKey(owner, idOther.Kind, idOther.Digest)) || mr.Exists(s.QuotaKey24h(owner, idOther.Kind, idOther.Digest)) {
		t.Fatal("CAS conflict must leave zero writes on sibling targets")
	}

	// P1-3: Stale ExpectedQuotaCounts also returns Conflict=true with zero writes.
	quotaConflict, err := s.CommitRiskAndHold(ctx, redis.LedgerCommitRequest{
		Owner:     owner,
		SiteScope: site,
		Now:       now.Add(20 * time.Second),
		Targets: []redis.LedgerCommitTarget{{
			ID:                  id,
			ExpectedQuotaCounts: &redis.ExpectedQuotaCounts{Shapes24h: 99, Slow24h: 1, Slow7d: 1},
			Signal:              ledger.EvidenceSignal{RiskScore: 80, AccumulateRisk: true},
		}},
	})
	if err != nil || !quotaConflict.Conflict {
		t.Fatalf("expected quota CAS conflict, got res=%+v err=%v", quotaConflict, err)
	}
	if mr.HGet(s.ProfileKey(owner, id.Kind, id.Digest), "risk_hits") != "1" {
		t.Fatal("quota CAS conflict must not modify profile")
	}

	// P2: Default empty SlowDedupMember uses pure UnixNano (no :ordinal suffix).
	idQS := opentivec.Identifier{Kind: opentivec.KindDevice, Digest: "d-qs"}
	if _, err := s.CommitRiskAndHold(ctx, redis.LedgerCommitRequest{
		Owner: owner,
		Now:   now,
		Targets: []redis.LedgerCommitTarget{{
			ID:     idQS,
			Signal: ledger.EvidenceSignal{SlowLedger: true},
		}},
	}); err != nil {
		t.Fatalf("default slow member commit: %v", err)
	}
	members, err := mr.ZMembers(s.SlowLedgerKey(owner, idQS.Kind, idQS.Digest))
	if err != nil || len(members) != 1 || members[0] != strconv.FormatInt(now.UnixNano(), 10) {
		t.Fatalf("expected pure UnixNano slow member, got %v err=%v", members, err)
	}

	// P1-1: Duplicate target is rejected with zero writes.
	idDup := opentivec.Identifier{Kind: opentivec.KindDevice, Digest: "d-dup"}
	if _, err := s.CommitRiskAndHold(ctx, redis.LedgerCommitRequest{
		Owner: owner,
		Now:   now,
		Targets: []redis.LedgerCommitTarget{
			{ID: idDup, Signal: ledger.EvidenceSignal{RiskScore: 50, AccumulateRisk: true}},
			{ID: idDup, Signal: ledger.EvidenceSignal{RiskScore: 50, AccumulateRisk: true}},
		},
	}); !errors.Is(err, redis.ErrDuplicateTarget) {
		t.Fatalf("expected ErrDuplicateTarget, got %v", err)
	}
	if mr.Exists(s.ProfileKey(owner, idDup.Kind, idDup.Digest)) {
		t.Fatal("duplicate target must write zero keys")
	}

	// P1-1: Non-canonical risk_hits ("", "01") or MaxInt64 on target 2 aborts atomically before writing target 1.
	idClean := opentivec.Identifier{Kind: opentivec.KindDevice, Digest: "d-clean"}
	for name, badHits := range map[string]string{
		"empty":     "",
		"lead_zero": "01",
		"max_int64": "9223372036854775807",
	} {
		idBad := opentivec.Identifier{Kind: opentivec.KindDevice, Digest: "d-badhits-" + name}
		mr.HSet(s.ProfileKey(owner, idBad.Kind, idBad.Digest), "v", "1", "risk", "10.00", "risk_hits", badHits)
		if _, err := s.CommitRiskAndHold(ctx, redis.LedgerCommitRequest{
			Owner: owner,
			Now:   now,
			Targets: []redis.LedgerCommitTarget{
				{ID: idClean, Signal: ledger.EvidenceSignal{RiskScore: 50, AccumulateRisk: true}},
				{ID: idBad, Signal: ledger.EvidenceSignal{RiskScore: 50, AccumulateRisk: true}},
			},
		}); err == nil {
			t.Fatalf("risk_hits=%q (%s): expected pre-write validation error", badHits, name)
		}
		if mr.Exists(s.ProfileKey(owner, idClean.Kind, idClean.Digest)) {
			t.Fatalf("risk_hits=%q (%s): must abort writes on target 1", badHits, name)
		}
	}

	// P1-1: MaxInt64 - 1 increments cleanly to exact MaxInt64 without scientific notation or RiskHits=0.
	idMaxMinusOne := opentivec.Identifier{Kind: opentivec.KindDevice, Digest: "d-max-minus-1"}
	mr.HSet(s.ProfileKey(owner, idMaxMinusOne.Kind, idMaxMinusOne.Digest), "v", "1", "risk", "10.00", "risk_hits", "9223372036854775806")
	maxRes, err := s.CommitRiskAndHold(ctx, redis.LedgerCommitRequest{
		Owner:   owner,
		Now:     now,
		Targets: []redis.LedgerCommitTarget{{ID: idMaxMinusOne, Signal: ledger.EvidenceSignal{RiskScore: 50, AccumulateRisk: true}}},
	})
	if err != nil || len(maxRes.Targets) != 1 || maxRes.Targets[0].RiskHits != math.MaxInt64 {
		t.Fatalf("MaxInt64-1 increment: res=%+v err=%v want RiskHits=%d", maxRes, err, math.MaxInt64)
	}
	if got := mr.HGet(s.ProfileKey(owner, idMaxMinusOne.Kind, idMaxMinusOne.Digest), "risk_hits"); got != "9223372036854775807" {
		t.Fatalf("persisted MaxInt64 risk_hits = %q", got)
	}

	// P1-4: Persisted NaN/Inf or >2^53-1 (MaxInt64) in risk_ts or risk_fz aborts atomically before writing target 1.
	for name, pair := range map[string][2]string{
		"ts_nan":      {"risk_ts", "nan"},
		"fz_inf":      {"risk_fz", "inf"},
		"ts_maxint64": {"risk_ts", "9223372036854775807"},
		"fz_maxint64": {"risk_fz", "9223372036854775807"},
		"fz_over2p53": {"risk_fz", "9007199254740992"},
	} {
		idBadTS := opentivec.Identifier{Kind: opentivec.KindDevice, Digest: "d-badts-" + name}
		mr.HSet(s.ProfileKey(owner, idBadTS.Kind, idBadTS.Digest), "v", "1", "risk", "10.00", pair[0], pair[1])
		if _, err := s.CommitRiskAndHold(ctx, redis.LedgerCommitRequest{
			Owner:     owner,
			SiteScope: site,
			Now:       now,
			Targets: []redis.LedgerCommitTarget{
				{ID: idClean, Signal: ledger.EvidenceSignal{RiskScore: 50, AccumulateRisk: true, ShapeKeys: []string{"s-clean"}}},
				{ID: idBadTS, Signal: ledger.EvidenceSignal{RiskScore: 50, AccumulateRisk: true}},
			},
		}); err == nil {
			t.Fatalf("%s: expected invalid persisted timestamp error", name)
		}
		if mr.Exists(s.ProfileKey(owner, idClean.Kind, idClean.Digest)) ||
			mr.Exists(s.QuotaKey24h(owner, idClean.Kind, idClean.Digest)) ||
			mr.Exists(s.HoldKey(owner, site, idClean.Kind, idClean.Digest)) {
			t.Fatalf("%s: must abort all writes on target 1", name)
		}
	}

	// P1-4: MaxRisk=100.009 + HardBlock writes 100.00 and reads back cleanly under the same PolicyParams.
	idFracMax := opentivec.Identifier{Kind: opentivec.KindDevice, Digest: "d-frac-max"}
	fracParams := ledger.PolicyParams{MaxRisk: 100.009}
	fracCommit, err := s.CommitRiskAndHold(ctx, redis.LedgerCommitRequest{
		Owner:   owner,
		Now:     now,
		Params:  fracParams,
		Targets: []redis.LedgerCommitTarget{{ID: idFracMax, Signal: ledger.EvidenceSignal{HardBlock: true, Level: ledger.LevelE3}}},
	})
	if err != nil || len(fracCommit.Targets) != 1 || fracCommit.Targets[0].NewRisk != 100.00 {
		t.Fatalf("MaxRisk=100.009 HardBlock commit: res=%+v err=%v", fracCommit, err)
	}
	fracPipe, err := s.EvalLookupLedgerPipeline(ctx, redis.LedgerPipelineRequest{
		Host: "app.example.com", Tenant: "acme", IDs: []opentivec.Identifier{idFracMax},
		ReadProfiles: true, Params: fracParams, Now: now,
	})
	if err != nil || fracPipe.Profiles[idFracMax.Kind+":"+idFracMax.Digest] == nil || fracPipe.Profiles[idFracMax.Kind+":"+idFracMax.Digest].Risk != 100.00 {
		t.Fatalf("MaxRisk=100.009 pipeline readback failed: res=%+v err=%v", fracPipe, err)
	}

	// P1-4 & P2: Invalid hold fields (since="-1", "", "0.0") rejected identically in Lua and Go.
	for name, badSince := range map[string]string{"neg": "-1", "empty": "", "float": "0.0"} {
		idHoldBad := opentivec.Identifier{Kind: opentivec.KindDevice, Digest: "d-hold-" + name}
		mr.HSet(s.HoldKey(owner, site, idHoldBad.Kind, idHoldBad.Digest), "level", "0", "since", badSince, "below", "0", "last", "0")
		if _, err := s.CommitRiskAndHold(ctx, redis.LedgerCommitRequest{
			Owner:     owner,
			SiteScope: site,
			Now:       now,
			Targets:   []redis.LedgerCommitTarget{{ID: idHoldBad, Signal: ledger.EvidenceSignal{RiskScore: 60, AccumulateRisk: true}}},
		}); !errors.Is(err, redis.ErrHoldStateInvalid) {
			t.Fatalf("hold since=%q (%s): expected ErrHoldStateInvalid, got %v", badSince, name, err)
		}
	}

	// P1-4: Non-finite inputs rejected cleanly.
	if _, err := s.CommitRiskAndHold(ctx, redis.LedgerCommitRequest{
		Owner: owner,
		Now:   now,
		Targets: []redis.LedgerCommitTarget{{
			ID:     idClean,
			Signal: ledger.EvidenceSignal{RiskScore: math.NaN(), AccumulateRisk: true},
		}},
	}); !errors.Is(err, redis.ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for NaN, got %v", err)
	}

	// P1-4: Sub-second TTLs (500ms) round up to 1s instead of truncating to 0 and deleting the key.
	idShortTTL := opentivec.Identifier{Kind: opentivec.KindDevice, Digest: "d-short-ttl"}
	shortParams := ledger.PolicyParams{
		ProfileTTL:             500 * time.Millisecond,
		ShapeQuota24hTTL:       500 * time.Millisecond,
		ScopedValueQuota10mTTL: 500 * time.Millisecond,
		SlowLedger7dTTL:        500 * time.Millisecond,
	}
	if _, err := s.CommitRiskAndHold(ctx, redis.LedgerCommitRequest{
		Owner:     owner,
		SiteScope: site,
		Now:       now,
		Params:    shortParams,
		Targets: []redis.LedgerCommitTarget{{
			ID: idShortTTL,
			Signal: ledger.EvidenceSignal{
				RiskScore:          75,
				AccumulateRisk:     true,
				ShapeKeys:          []string{"s1"},
				ScopedValueDigests: []ledger.ShapeValueDigest{{Shape: "s1", Digest: "v1"}},
				SlowLedger:         true,
			},
		}},
	}); err != nil {
		t.Fatalf("sub-second TTL commit: %v", err)
	}
	for _, k := range []string{
		s.ProfileKey(owner, idShortTTL.Kind, idShortTTL.Digest),
		s.QuotaKey24h(owner, idShortTTL.Kind, idShortTTL.Digest),
		s.QuotaKey10m(owner, idShortTTL.Kind, idShortTTL.Digest),
		s.SlowLedgerKey(owner, idShortTTL.Kind, idShortTTL.Digest),
		s.HoldKey(owner, site, idShortTTL.Kind, idShortTTL.Digest),
	} {
		want := time.Second
		if k == s.QuotaKey24h(owner, idShortTTL.Kind, idShortTTL.Digest) {
			want -= time.Millisecond // one short of the window: see inspectQ24
		}
		if !mr.Exists(k) || mr.TTL(k) < want {
			t.Fatalf("key %s vanished or TTL < %v: exists=%v ttl=%v", k, want, mr.Exists(k), mr.TTL(k))
		}
	}
}

func TestStrictClusterSlotChecks(t *testing.T) {
	ctx := context.Background()
	s, mr := newTestStore(t,
		redis.WithPrefix("dd:"),
		redis.WithClusterHashTags(true),
		redis.WithStrictClusterSlots(true),
	)
	now := time.Unix(1800000000, 0).UTC()
	owner := "t:acme"
	dev := opentivec.Identifier{Kind: opentivec.KindDevice, Digest: "d1"}
	subj := opentivec.Identifier{Kind: opentivec.KindSubject, Digest: "u1"}

	// Same-slot multi-target CommitRiskAndHold (all share {t:acme}) succeeds in strict cluster mode.
	res, err := s.CommitRiskAndHold(ctx, redis.LedgerCommitRequest{
		Owner:     owner,
		SiteScope: "site1",
		Now:       now,
		Targets: []redis.LedgerCommitTarget{
			{ID: dev, Signal: ledger.EvidenceSignal{RiskScore: 50, AccumulateRisk: true}},
			{ID: subj, Signal: ledger.EvidenceSignal{RiskScore: 50, AccumulateRisk: true}},
		},
	})
	if err != nil || len(res.Targets) != 2 {
		t.Fatalf("same-slot strict cluster commit failed: res=%+v err=%v", res, err)
	}

	// Cross-slot PreCheckKey is rejected with ErrCrossSlot before touching Redis.
	_, err = s.CommitRiskAndHold(ctx, redis.LedgerCommitRequest{
		Owner:        owner,
		SiteScope:    "site1",
		Now:          now,
		PreCheckKeys: []redis.PreCheckKey{{Key: "dd:entity:window:{other}:site1:v1", Op: redis.PreCheckStringEquals, Expected: "ok"}},
		Targets:      []redis.LedgerCommitTarget{{ID: dev, Signal: ledger.EvidenceSignal{RiskScore: 50, AccumulateRisk: true}}},
	})
	if !errors.Is(err, redis.ErrCrossSlot) {
		t.Fatalf("expected ErrCrossSlot for cross-slot PreCheckKey, got %v", err)
	}

	// Isolated ban keys span epoch/owner/host/entity slots -> rejected cleanly in strict cluster mode.
	if _, err := s.PutIsolatedBan(ctx, redis.IsolatedBanRequest{
		Host: "app.example.com", Tenant: "acme", SiteScope: "site1", ID: dev, Revision: "1:1", Now: now,
	}); !errors.Is(err, redis.ErrCrossSlot) {
		t.Fatalf("PutIsolatedBan expected ErrCrossSlot, got %v", err)
	}
	if _, err := s.IsIsolatedBanned(ctx, redis.IsolatedBanQuery{
		Host: "app.example.com", Tenant: "acme", SiteScope: "site1", ID: dev, Now: now,
	}); !errors.Is(err, redis.ErrCrossSlot) {
		t.Fatalf("IsIsolatedBanned expected ErrCrossSlot, got %v", err)
	}
	if err := s.LiftIsolatedBan(ctx, redis.IsolatedBanLiftRequest{
		Host: "app.example.com", Tenant: "acme", SiteScope: "site1", ID: dev, Now: now,
	}); !errors.Is(err, redis.ErrCrossSlot) {
		t.Fatalf("LiftIsolatedBan expected ErrCrossSlot, got %v", err)
	}
	if mr.Exists(s.IsolatedBanKey("app.example.com", "acme", "site1", dev.Kind, dev.Digest)) {
		t.Fatal("cross-slot rejected isolated ban must not write keys")
	}
}

func TestIsolatedBanEpochRetiredCompatLiftValueAndIndexWrongType(t *testing.T) {
	ctx := context.Background()
	s, mr := newTestStore(t,
		redis.WithPrefix("dd:"),
		redis.WithClusterHashTags(true),
		redis.WithReleaseSegment("lift-behavior"),
	)
	now := time.Unix(1800000000, 0).UTC()
	host := "app.example.com"
	tenant := "acme"
	owner := opentivec.Owner(host, tenant)
	site := "site7"
	guardKey := "dd:entity:guard:{t:acme}:v1"
	retiredField := "retired:" + site
	dev := opentivec.Identifier{Kind: opentivec.KindDevice, Digest: "dev-compat"}

	mr.Set(s.BanEpochKey(), "full:abc")
	mr.HSet(s.ProfileKey(owner, dev.Kind, dev.Digest), "v", "1", "risk", "92.00", "risk_ts", "1800000000", "risk_hits", "3")
	mr.HSet(s.HoldKey(owner, site, dev.Kind, dev.Digest), "level", "3")

	// P0-1 Direction A: PutIsolatedBan writes exact "full:abc:" (with trailing colon when retired is absent).
	hit, err := s.PutIsolatedBan(ctx, redis.IsolatedBanRequest{
		Host: host, Tenant: tenant, SiteScope: site, ID: dev,
		Revision: "1800000000:3", UseEpochKey: true, EpochPrefix: "full:",
		EpochHashKey: guardKey, EpochHashField: retiredField,
		MinRisk: 85, RequireHoldLevel: 3, Now: now,
	})
	if err != nil || hit.Entity == "" {
		t.Fatalf("PutIsolatedBan with EpochHash: hit=%+v err=%v", hit, err)
	}
	scoredKey := s.IsolatedBanKey(host, tenant, site, dev.Kind, dev.Digest)
	if got := mr.HGet(scoredKey, "epoch"); got != "full:abc:" {
		t.Fatalf("stored epoch = %q, want byte-for-byte %q", got, "full:abc:")
	}

	// P0-1 Direction B: Setting guard retired:<site> immediately invalidates the old ban.
	mr.HSet(guardKey, retiredField, "inc-42")
	afterRetired, err := s.IsIsolatedBanned(ctx, redis.IsolatedBanQuery{
		Host: host, Tenant: tenant, SiteScope: site, ID: dev,
		UseEpochKey: true, EpochPrefix: "full:",
		EpochHashKey: guardKey, EpochHashField: retiredField, Now: now.Add(time.Minute),
	})
	if err != nil || afterRetired.Entity != "" {
		t.Fatalf("retired field change must invalidate old ban: hit=%+v err=%v", afterRetired, err)
	}

	// Seed a ban directly in legacy format with retired="inc-42" -> epoch="full:abc:inc-42" and verify IsIsolatedBanned reads it.
	mr.HSet(scoredKey, "epoch", "full:abc:inc-42")
	matched, err := s.IsIsolatedBanned(ctx, redis.IsolatedBanQuery{
		Host: host, Tenant: tenant, SiteScope: site, ID: dev,
		UseEpochKey: true, EpochPrefix: "full:",
		EpochHashKey: guardKey, EpochHashField: retiredField, Now: now.Add(time.Minute),
	})
	if err != nil || matched.Entity != hit.Entity {
		t.Fatalf("expected bidirectional read of full:abc:inc-42 ban: hit=%+v err=%v", matched, err)
	}

	// P0-2: LiftIsolatedBan writes explicit LiftValue (entity ID) to scored-lift key.
	if err := s.LiftIsolatedBan(ctx, redis.IsolatedBanLiftRequest{
		Host: host, Tenant: tenant, SiteScope: site, ID: dev,
		LiftTTL: 5 * time.Minute, LiftValue: hit.Entity, Now: now.Add(2 * time.Minute),
	}); err != nil {
		t.Fatalf("LiftIsolatedBan: %v", err)
	}
	liftVal, err := mr.Get(s.IsolatedBanLiftKey(host, tenant, site, dev.Kind, dev.Digest))
	if err != nil || liftVal != hit.Entity {
		t.Fatalf("scored-lift value = %q (err=%v), want %q", liftVal, err, hit.Entity)
	}

	// P1-1: WRONGTYPE on indexKey aborts PutIsolatedBan BEFORE creating any orphan ban:e:{id} entity!
	dev2 := opentivec.Identifier{Kind: opentivec.KindDevice, Digest: "dev-idx-wt"}
	mr.HSet(s.ProfileKey(owner, dev2.Kind, dev2.Digest), "v", "1", "risk", "95.00", "risk_ts", "1800000000", "risk_hits", "1")
	mr.HSet(s.HoldKey(owner, site, dev2.Kind, dev2.Digest), "level", "3")
	mr.Del(s.IndexKey(host))
	mr.Set(s.IndexKey(host), "corrupted-index")
	keysBefore := len(mr.Keys())
	if _, err := s.PutIsolatedBan(ctx, redis.IsolatedBanRequest{
		Host: host, Tenant: tenant, SiteScope: site, ID: dev2,
		Revision: "1800000000:1", UseEpochKey: true, EpochPrefix: "full:",
		MinRisk: 85, RequireHoldLevel: 3, Now: now,
	}); err == nil {
		t.Fatal("expected WRONGTYPE error on corrupted indexKey")
	}
	if len(mr.Keys()) != keysBefore {
		t.Fatalf("WRONGTYPE indexKey left orphan keys: before=%d after=%d keys=%v", keysBefore, len(mr.Keys()), mr.Keys())
	}
}

func TestIsolatedBanLifecycleIdempotencyAndNoResurrection(t *testing.T) {
	for _, hashTags := range []bool{true, false} {
		t.Run(fmt.Sprintf("hashTags=%v", hashTags), func(t *testing.T) {
			ctx := context.Background()
			s, mr := newTestStore(t,
				redis.WithPrefix("dd:"),
				redis.WithClusterHashTags(hashTags),
				redis.WithReleaseSegment("lift-behavior"),
			)
			now := time.Unix(1800000000, 0).UTC()
			host := "app.example.com"
			tenant := "acme"
			owner := opentivec.Owner(host, tenant)
			site := "site7"
			dev := opentivec.Identifier{Kind: opentivec.KindDevice, Digest: "dev111222333"}
			subj := opentivec.Identifier{Kind: opentivec.KindSubject, Digest: "sub111222333"}

			if err := s.Link(ctx, owner, dev, subj, time.Hour, true, now); err != nil {
				t.Fatalf("Link: %v", err)
			}

			mr.Set(s.BanEpochKey(), "full:1")
			mr.Set("win:site7", "ready")
			mr.HSet(s.ProfileKey(owner, dev.Kind, dev.Digest), "v", "1", "risk", "92.00", "risk_ts", "1800000000", "risk_hits", "3")
			mr.HSet(s.HoldKey(owner, site, dev.Kind, dev.Digest), "level", "3", "since", "1800000000", "below", "0", "last", "1800000000")

			pre := []redis.PreCheckKey{
				{Key: "guard:acme", Op: redis.PreCheckHashFieldAbsent, Field: site},
				{Key: "win:site7", Op: redis.PreCheckStringEquals, Expected: "ready"},
			}

			if _, err := s.PutIsolatedBan(ctx, redis.IsolatedBanRequest{
				Host: host, Tenant: tenant, SiteScope: site, ID: dev,
				Revision: "1800000000:2", UseEpochKey: true, EpochPrefix: "full:",
				MinRisk: 85, RequireHoldLevel: 3, PreCheckKeys: pre, Now: now,
			}); !errors.Is(err, redis.ErrIsolatedBanRejected) {
				t.Fatalf("stale revision: expected ErrIsolatedBanRejected, got %v", err)
			}

			hit, err := s.PutIsolatedBan(ctx, redis.IsolatedBanRequest{
				Host: host, Tenant: tenant, SiteScope: site, ID: dev,
				Revision: "1800000000:3", UseEpochKey: true, EpochPrefix: "full:",
				MinRisk: 85, RequireHoldLevel: 3, PreCheckKeys: pre, Now: now,
			})
			if err != nil || hit.Entity == "" || hit.Source != "entity_scoring" || hit.Left != 15*time.Minute {
				t.Fatalf("PutIsolatedBan create: hit=%+v err=%v", hit, err)
			}

			var ids []opentivec.Identifier
			if err := json.Unmarshal([]byte(mr.HGet(s.EntityKey(hit.Entity), "ids")), &ids); err != nil || len(ids) != 1 || ids[0].Digest != dev.Digest {
				t.Fatalf("unexpected entity ids: %+v err=%v", ids, err)
			}
			if mr.Exists(s.IDKey(host, dev)) || mr.Exists(s.IDKey(host, subj)) {
				t.Fatal("isolated ban must never write generic ban:id pointers")
			}

			mr.FastForward(2 * time.Minute)
			again, err := s.PutIsolatedBan(ctx, redis.IsolatedBanRequest{
				Host: host, Tenant: tenant, SiteScope: site, ID: dev,
				Revision: "1800000000:3", UseEpochKey: true, EpochPrefix: "full:",
				PreCheckKeys: pre, Now: now.Add(2 * time.Minute),
			})
			if err != nil || again.Entity != hit.Entity || again.Left != 13*time.Minute {
				t.Fatalf("idempotent PutIsolatedBan: got %+v err=%v", again, err)
			}

			if err := s.LiftIsolatedBan(ctx, redis.IsolatedBanLiftRequest{
				Host: host, Tenant: tenant, SiteScope: site, ID: dev,
				LiftTTL: 5 * time.Minute, Now: now.Add(3 * time.Minute),
			}); err != nil {
				t.Fatalf("LiftIsolatedBan: %v", err)
			}

			mr.FastForward(6 * time.Minute)
			resurrect, err := s.PutIsolatedBan(ctx, redis.IsolatedBanRequest{
				Host: host, Tenant: tenant, SiteScope: site, ID: dev,
				Revision: "1800000000:3", UseEpochKey: true, EpochPrefix: "full:",
				PreCheckKeys: pre, Now: now.Add(9 * time.Minute),
			})
			if err != nil || resurrect.Entity != "" {
				t.Fatalf("lifted revision must not resurrect ban: hit=%+v err=%v", resurrect, err)
			}

			mr.HSet(s.ProfileKey(owner, dev.Kind, dev.Digest), "risk_ts", "1800000600", "risk_hits", "4")
			mr.HSet(s.HoldKey(owner, site, dev.Kind, dev.Digest), "level", "3")
			fresh, err := s.PutIsolatedBan(ctx, redis.IsolatedBanRequest{
				Host: host, Tenant: tenant, SiteScope: site, ID: dev,
				Revision: "1800000600:4", UseEpochKey: true, EpochPrefix: "full:",
				MinRisk: 85, RequireHoldLevel: 3, PreCheckKeys: pre, Now: now.Add(10 * time.Minute),
			})
			if err != nil || fresh.Entity == "" || fresh.Entity == hit.Entity {
				t.Fatalf("fresh revision must create new isolated ban: hit=%+v err=%v", fresh, err)
			}
		})
	}
}

func TestEvalLookupLedgerPipelineAndErrScoringReadIsolation(t *testing.T) {
	ctx := context.Background()
	s, mr := newTestStore(t, redis.WithPrefix("dd:"), redis.WithClusterHashTags(true))
	now := time.Unix(1800000000, 0).UTC()
	host := "shop.example.com"
	tenant := "acme"
	owner := opentivec.Owner(host, tenant)
	site := "site9"

	dev := opentivec.Identifier{Kind: opentivec.KindDevice, Digest: "dev9", Label: "d9", TTLMs: (10 * time.Minute).Milliseconds()}
	subj := opentivec.Identifier{Kind: opentivec.KindSubject, Digest: "sub9", Label: "u9", TTLMs: (10 * time.Minute).Milliseconds()}
	ip := opentivec.Identifier{Kind: opentivec.KindIP, Digest: "ip9", Label: "203.0.113.9", TTLMs: (5 * time.Minute).Milliseconds()}

	banID, err := s.PutBan(ctx, opentivec.Ban{Host: host, Tenant: tenant, Source: "manual", Reason: "test"}, []opentivec.Identifier{dev}, now)
	if err != nil || banID == "" {
		t.Fatalf("PutBan: %v", err)
	}
	mr.Set(s.ReleaseKey(opentivec.SiteScope(host), subj), "1799999500000")
	mr.Set("custom:vouch:key", "acct-9")

	if err := s.MarkRecovered(ctx, owner, dev.Digest, "tok-rec", now.Add(-time.Hour), now.Add(24*time.Hour)); err != nil {
		t.Fatalf("MarkRecovered: %v", err)
	}
	_, err = s.CommitRiskAndHold(ctx, redis.LedgerCommitRequest{
		Owner:     owner,
		SiteScope: site,
		Now:       now,
		Targets: []redis.LedgerCommitTarget{{
			ID:         dev,
			TrustScore: 10,
			Signal: ledger.EvidenceSignal{
				RiskScore:          70,
				AccumulateRisk:     true,
				ShapeKeys:          []string{"sh1", "sh2"},
				ScopedValueDigests: []ledger.ShapeValueDigest{{Shape: "sh1", Digest: "val1"}},
				SlowLedger:         true,
				SlowDedupMember:    "m1",
			},
		}},
	})
	if err != nil {
		t.Fatalf("CommitRiskAndHold: %v", err)
	}

	var extraCmd *goredis.StringCmd
	res, err := s.EvalLookupLedgerPipeline(ctx, redis.LedgerPipelineRequest{
		Host:          host,
		Tenant:        tenant,
		SiteScope:     site,
		IDs:           []opentivec.Identifier{ip, dev, subj},
		Links:         []redis.LinkWrite{{Owner: owner, From: dev, To: subj, TTL: time.Hour, BothWays: true}},
		SharedIP:      true,
		ReadProfiles:  true,
		ReadProbation: true,
		ReadHolds:     true,
		ReadQuotas:    true,
		Now:           now.Add(time.Minute),
		ExtraHook: func(ctx context.Context, pipe goredis.Pipeliner) {
			extraCmd = pipe.Get(ctx, "custom:vouch:key")
		},
	})
	if err != nil {
		t.Fatalf("EvalLookupLedgerPipeline: %v", err)
	}
	if !res.LinksOK || len(res.Hits) != 1 || res.Hits[0].Entity != banID || res.ReleasedMs != 1799999500000 {
		t.Fatalf("unexpected core results: %+v", res)
	}
	if extraCmd == nil || extraCmd.Val() != "acct-9" {
		t.Fatalf("ExtraHook did not execute in same pipeline")
	}

	// P0-2: Corrupted probation entry format triggers ErrScoringRead while preserving Hits & ReleasedMs.
	mr.HSet(s.ProbationKey(owner, dev.Digest), "tok-corrupt", "not|valid")
	probBad, err := s.EvalLookupLedgerPipeline(ctx, redis.LedgerPipelineRequest{
		Host: host, Tenant: tenant, SiteScope: site, IDs: []opentivec.Identifier{dev, subj},
		ReadProfiles: true, ReadProbation: true, Now: now.Add(2 * time.Minute),
	})
	if !errors.Is(err, redis.ErrScoringRead) || len(probBad.Hits) != 1 || probBad.Probations != nil {
		t.Fatalf("corrupted probation format must return ErrScoringRead with intact hits: res=%+v err=%v", probBad, err)
	}
	mr.HDel(s.ProbationKey(owner, dev.Digest), "tok-corrupt")

	// P0-2: Malformed Q10 field (no '|') triggers ErrScoringRead while preserving Hits & ReleasedMs.
	mr.HSet(s.QuotaKey10m(owner, dev.Kind, dev.Digest), "badfield-no-pipe", "1")
	q10Bad, err := s.EvalLookupLedgerPipeline(ctx, redis.LedgerPipelineRequest{
		Host: host, Tenant: tenant, SiteScope: site, IDs: []opentivec.Identifier{dev, subj},
		ReadProfiles: true, ReadQuotas: true, Now: now.Add(2 * time.Minute),
	})
	if !errors.Is(err, redis.ErrScoringRead) || len(q10Bad.Hits) != 1 || q10Bad.Quotas != nil {
		t.Fatalf("malformed Q10 field must return ErrScoringRead with intact hits: res=%+v err=%v", q10Bad, err)
	}
	mr.HDel(s.QuotaKey10m(owner, dev.Kind, dev.Digest), "badfield-no-pipe")

	// P0-2: ExtraHook error MUST NOT be silently swallowed.
	mr.Set("hook:wrongtype", "a-string")
	hookRes, err := s.EvalLookupLedgerPipeline(ctx, redis.LedgerPipelineRequest{
		Host: host, Tenant: tenant, SiteScope: site, IDs: []opentivec.Identifier{dev, subj},
		ReadProfiles: true, Now: now.Add(2 * time.Minute),
		ExtraHook: func(ctx context.Context, pipe goredis.Pipeliner) {
			pipe.HGetAll(ctx, "hook:wrongtype")
		},
	})
	if err == nil || hookRes.ExtraHookErr == nil || len(hookRes.Hits) != 1 {
		t.Fatalf("ExtraHook error must be surfaced while keeping ban hits: res=%+v err=%v", hookRes, err)
	}

	// P1-4: Custom PolicyParams.MaxRisk honored during profile validation in pipeline.
	mr.HSet(s.ProfileKey(owner, dev.Kind, dev.Digest), "v", "1", "risk", "150.00")
	customRes, err := s.EvalLookupLedgerPipeline(ctx, redis.LedgerPipelineRequest{
		Host: host, Tenant: tenant, IDs: []opentivec.Identifier{dev},
		ReadProfiles: true, Params: ledger.PolicyParams{MaxRisk: 200}, Now: now.Add(2 * time.Minute),
	})
	if err != nil || customRes.Profiles[dev.Kind+":"+dev.Digest] == nil || customRes.Profiles[dev.Kind+":"+dev.Digest].Risk != 150.0 {
		t.Fatalf("custom MaxRisk=200 should accept risk=150: res=%+v err=%v", customRes, err)
	}

	// WRONGTYPE on every optional ledger key type isolates to ErrScoringRead while keeping Hits intact.
	mr.HSet(s.ProfileKey(owner, dev.Kind, dev.Digest), "v", "1", "risk", "10.00")
	for name, corruptKey := range map[string]string{
		"profile":   s.ProfileKey(owner, dev.Kind, dev.Digest),
		"hold":      s.HoldKey(owner, site, dev.Kind, dev.Digest),
		"q24":       s.QuotaKey24h(owner, dev.Kind, dev.Digest),
		"q10":       s.QuotaKey10m(owner, dev.Kind, dev.Digest),
		"qs":        s.SlowLedgerKey(owner, dev.Kind, dev.Digest),
		"probation": s.ProbationKey(owner, dev.Digest),
	} {
		t.Run("wrongtype_"+name, func(t *testing.T) {
			mr.Del(corruptKey)
			mr.Set(corruptKey, "wrong-type")
			defer mr.Del(corruptKey)

			out, err := s.EvalLookupLedgerPipeline(ctx, redis.LedgerPipelineRequest{
				Host: host, Tenant: tenant, SiteScope: site, IDs: []opentivec.Identifier{dev, subj},
				ReadProfiles: true, ReadProbation: true, ReadHolds: true, ReadQuotas: true,
				Now: now.Add(2 * time.Minute),
			})
			if !errors.Is(err, redis.ErrScoringRead) || len(out.Hits) != 1 || out.Hits[0].Entity != banID || out.ReleasedMs != 1799999500000 {
				t.Fatalf("%s WRONGTYPE: expected ErrScoringRead with intact ban hit, got out=%+v err=%v", name, out, err)
			}
			if out.Profiles != nil || out.Holds != nil || out.Quotas != nil || out.Probations != nil {
				t.Fatalf("%s WRONGTYPE: expected cleared ledger maps, got %+v", name, out)
			}
		})
	}
}

func mustHKeys(t *testing.T, mr interface {
	HKeys(string) ([]string, error)
}, key string) []string {
	t.Helper()
	keys, err := mr.HKeys(key)
	if err != nil {
		t.Fatalf("HKeys(%s): %v", key, err)
	}
	return keys
}

func TestIsolatedSiteBanIsSeparateFromTenant(t *testing.T) {
	for _, tags := range []bool{false, true} {
		t.Run(fmt.Sprintf("cluster_tags=%t", tags), func(t *testing.T) {
			ctx := t.Context()
			s, mr := newTestStore(t, redis.WithClusterHashTags(tags))
			now := time.Unix(1_800_000_000, 0).UTC()
			site := opentivec.Ban{Host: "t:443"}
			tenant := opentivec.TenantScope("443")
			dev := opentivec.Identifier{Kind: opentivec.KindDevice, Digest: "d1"}

			// A release mark of the tenant does not suppress a ban on the site.
			if err := mr.Set(s.ReleaseKey(tenant, dev), "1"); err != nil {
				t.Fatal(err)
			}
			mr.HSet(s.ProfileKey(site.Scope(), dev.Kind, dev.Digest), "risk", "90", "risk_ts", "1", "risk_hits", "1")
			hit, err := s.PutIsolatedBan(ctx, redis.IsolatedBanRequest{Host: site.Host, ID: dev, Revision: "1:1", Now: now})
			if err != nil || hit.Entity == "" {
				t.Fatalf("PutIsolatedBan = %+v, err=%v", hit, err)
			}
			if scope, host := mr.HGet(s.EntityKey(hit.Entity), "scope"), mr.HGet(s.EntityKey(hit.Entity), "host"); scope != site.Scope() || host != site.Host {
				t.Errorf("entity scope=%q host=%q, want %q and %q", scope, host, site.Scope(), site.Host)
			}
			if mr.Exists(s.IndexKey(tenant)) || !mr.Exists(s.IndexKey(site.Scope())) {
				t.Errorf("the ban is not indexed under the site only: %v", mr.Keys())
			}
			if active, err := s.IsIsolatedBanned(ctx, redis.IsolatedBanQuery{Host: site.Host, ID: dev, Now: now}); err != nil || active.Entity != hit.Entity {
				t.Errorf("IsIsolatedBanned = %+v, err=%v, want %q", active, err, hit.Entity)
			}

			banned := opentivec.Identifier{Kind: opentivec.KindDevice, Digest: "d2", TTLMs: 60_000}
			if _, err := s.PutBan(ctx, opentivec.Ban{Host: "app.example.com", Tenant: "443", TenantScope: true}, []opentivec.Identifier{banned}, now); err != nil {
				t.Fatal(err)
			}
			res, err := s.EvalLookupLedgerPipeline(ctx, redis.LedgerPipelineRequest{Host: site.Host, IDs: []opentivec.Identifier{dev, banned}, Now: now})
			if err != nil || len(res.Hits) != 0 || res.ReleasedMs != 0 {
				t.Errorf("EvalLookupLedgerPipeline = %+v, err=%v, want no tenant state", res, err)
			}
		})
	}
}

func TestListBansIncludesIsolatedBans(t *testing.T) {
	for _, tags := range []bool{false, true} {
		t.Run(fmt.Sprintf("cluster_tags=%v", tags), func(t *testing.T) {
			s, mr := newTestStore(t, redis.WithClusterHashTags(tags))
			ctx := t.Context()
			now := time.Now()
			const host = "app.example.com"
			dev := opentivec.Identifier{Kind: opentivec.KindDevice, Digest: "d1"}
			list := func(want ...string) []opentivec.BanRecord {
				t.Helper()
				bans, err := s.ListBans(ctx, opentivec.Owner(host, ""), now)
				if err != nil {
					t.Fatal(err)
				}
				var got []string
				for _, ban := range bans {
					got = append(got, ban.ID)
					if len(ban.Identifiers) != 1 || ban.Identifiers[0].Digest != dev.Digest {
						t.Fatalf("identifiers of %s = %+v", ban.ID, ban.Identifiers)
					}
				}
				slices.Sort(got)
				slices.Sort(want)
				if !slices.Equal(got, want) {
					t.Fatalf("ListBans = %v, want %v", got, want)
				}
				return bans
			}
			put := func(epoch, revision string) string {
				t.Helper()
				hit, err := s.PutIsolatedBan(ctx, redis.IsolatedBanRequest{
					Host: host, Tenant: "acme", SiteScope: "site1", ID: dev, Revision: revision, Epoch: epoch, TTL: time.Hour, Now: now,
				})
				if err != nil || hit.Entity == "" {
					t.Fatalf("PutIsolatedBan = %+v, err=%v", hit, err)
				}
				return hit.Entity
			}

			first := put("1", "0:0")
			if ban := list(first)[0]; ban.Host != host || ban.Tenant != "acme" || !ban.ExpiresAt.After(now) {
				t.Fatalf("record = %+v", ban)
			}

			// A generic ban on the same identifier does not hide the isolated one.
			generic, err := s.PutBan(ctx, opentivec.Ban{Host: host, Reason: "manual"}, []opentivec.Identifier{{Kind: dev.Kind, Digest: dev.Digest, TTLMs: time.Hour.Milliseconds()}}, now)
			if err != nil {
				t.Fatal(err)
			}
			list(first, generic)

			// A new epoch replaces the isolated ban.
			mr.HSet(s.ProfileKey(opentivec.Owner(host, "acme"), dev.Kind, dev.Digest), "risk_hits", "1")
			second := put("2", "0:1")
			list(second, generic)

			if err := s.LiftIsolatedBan(ctx, redis.IsolatedBanLiftRequest{Host: host, Tenant: "acme", SiteScope: "site1", ID: dev, Now: now}); err != nil {
				t.Fatal(err)
			}
			list(generic)
		})
	}
}

func TestLiftEntityLiftsListedIsolatedBan(t *testing.T) {
	s, _ := newTestStore(t)
	now := time.Now()
	const host = "app.example.com"
	dev := opentivec.Identifier{Kind: opentivec.KindDevice, Digest: "d1"}
	if _, err := s.PutIsolatedBan(t.Context(), redis.IsolatedBanRequest{Host: host, ID: dev, Revision: "0:0", Now: now}); err != nil {
		t.Fatal(err)
	}
	bans, err := s.ListBans(t.Context(), host, now)
	if err != nil || len(bans) != 1 {
		t.Fatalf("ListBans = %+v, err=%v", bans, err)
	}
	if err := s.LiftEntity(t.Context(), bans[0].Scope, bans[0].ID, now); err != nil {
		t.Fatal(err)
	}
	if hit, err := s.IsIsolatedBanned(t.Context(), redis.IsolatedBanQuery{Host: host, ID: dev, Now: now}); err != nil || hit.Entity != "" {
		t.Fatalf("IsIsolatedBanned after lift = %+v, err=%v", hit, err)
	}
	if bans, err := s.ListBans(t.Context(), host, now); err != nil || len(bans) != 0 {
		t.Fatalf("ListBans after lift = %+v, err=%v", bans, err)
	}
}

func TestLiftEntityKeepsOtherTenantIsolatedBan(t *testing.T) {
	for _, tags := range []bool{false, true} {
		t.Run(fmt.Sprintf("cluster_tags=%v", tags), func(t *testing.T) {
			s, mr := newTestStore(t, redis.WithClusterHashTags(tags))
			ctx, now := t.Context(), time.Now()
			const host = "app.example.com"
			dev := opentivec.Identifier{Kind: opentivec.KindDevice, Digest: "d1"}
			put := func(tenant string) string {
				t.Helper()
				hit, err := s.PutIsolatedBan(ctx, redis.IsolatedBanRequest{
					Host: host, Tenant: tenant, SiteScope: "site", ID: dev, Revision: "0:0", Now: now,
				})
				if err != nil || hit.Entity == "" {
					t.Fatalf("PutIsolatedBan(%s) = %+v, err=%v", tenant, hit, err)
				}
				return hit.Entity
			}
			first, second := put("first"), put("second")
			if err := s.LiftEntity(ctx, host, first, now); err != nil {
				t.Fatal(err)
			}
			hit, err := s.IsIsolatedBanned(ctx, redis.IsolatedBanQuery{
				Host: host, Tenant: "second", SiteScope: "site", ID: dev, Now: now,
			})
			if err != nil || hit.Entity != second {
				t.Fatalf("remaining ban = %+v, err=%v, want %s", hit, err, second)
			}
			if !mr.Exists(s.ReleaseKey(opentivec.Owner(host, "first"), dev)) || mr.Exists(s.ReleaseKey(host, dev)) {
				t.Fatal("expected a release mark only for the lifted tenant")
			}
		})
	}
}

func TestLiftEntityRejectsMismatchedScopeForIsolatedBan(t *testing.T) {
	s, _ := newTestStore(t)
	ctx, now := t.Context(), time.Now()
	const host = "a.example.com"
	dev := opentivec.Identifier{Kind: opentivec.KindDevice, Digest: "d1"}
	hit, err := s.PutIsolatedBan(ctx, redis.IsolatedBanRequest{Host: host, ID: dev, Revision: "0:0", Now: now})
	if err != nil || hit.Entity == "" {
		t.Fatalf("PutIsolatedBan = %+v, err=%v", hit, err)
	}
	for _, wrong := range []string{"b.example.com", opentivec.TenantScope("other"), ""} {
		if err := s.LiftEntity(ctx, wrong, hit.Entity, now); err == nil {
			t.Fatalf("LiftEntity(%q, %q) = nil, want error", wrong, hit.Entity)
		}
	}
	still, err := s.IsIsolatedBanned(ctx, redis.IsolatedBanQuery{Host: host, ID: dev, Now: now})
	if err != nil || still.Entity != hit.Entity {
		t.Fatalf("IsIsolatedBanned after wrong-scope lifts = %+v, err=%v, want %s", still, err, hit.Entity)
	}
	if err := s.LiftEntity(ctx, opentivec.Owner(host, ""), hit.Entity, now); err != nil {
		t.Fatalf("own-scope LiftEntity: %v", err)
	}
}

func TestIsolatedBanProfileExpires(t *testing.T) {
	const profileTTL = 5 * time.Minute
	for _, tc := range []struct {
		name     string
		existing time.Duration // TTL of an existing profile, 0 for none, -1 for no expiry
		banTTL   time.Duration
		want     time.Duration
	}{
		{"new profile", 0, time.Minute, profileTTL},
		{"new profile with a longer ban", 0, 15 * time.Minute, 15 * time.Minute},
		{"profile without expiry", -1, time.Minute, profileTTL},
		{"profile with expiry", time.Hour, time.Minute, time.Hour},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, mr := newTestStore(t)
			dev := opentivec.Identifier{Kind: opentivec.KindDevice, Digest: "d1"}
			key := s.ProfileKey("app.example.com", dev.Kind, dev.Digest)
			if tc.existing != 0 {
				mr.HSet(key, "risk_ts", "0")
			}
			if tc.existing > 0 {
				mr.SetTTL(key, tc.existing)
			}
			hit, err := s.PutIsolatedBan(t.Context(), redis.IsolatedBanRequest{
				Host: "app.example.com", ID: dev, Revision: "0:0", TTL: tc.banTTL, ProfileTTL: profileTTL,
				Now: time.Unix(1_800_000_000, 0),
			})
			if err != nil || hit.Entity == "" {
				t.Fatalf("PutIsolatedBan = %+v, err=%v", hit, err)
			}
			if got := mr.TTL(key); mr.HGet(key, "scored_until") == "" || got != tc.want {
				t.Fatalf("profile TTL = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestIsolatedBanStateCoversBanAndProfile(t *testing.T) {
	const profileTTL = 5 * time.Minute
	for _, tc := range []struct {
		name    string
		profile time.Duration // TTL of the existing profile
		banTTL  time.Duration
		want    time.Duration
	}{
		{"profile TTL outlives the ban", time.Minute, 2 * time.Minute, profileTTL},
		{"ban outlives the profile TTL", time.Minute, 15 * time.Minute, 15 * time.Minute},
		{"ban with a fractional second", time.Minute, 15*time.Minute + time.Millisecond, 15*time.Minute + time.Second},
		{"stored profile outlives both", time.Hour, 15 * time.Minute, time.Hour},
		{"stored profile with a fractional second", time.Hour + 400*time.Millisecond, 15 * time.Minute, time.Hour + time.Second},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, mr := newTestStore(t)
			now := time.Unix(1_800_000_000, 0)
			dev := opentivec.Identifier{Kind: opentivec.KindDevice, Digest: "d1"}
			key := s.ProfileKey("app.example.com", dev.Kind, dev.Digest)
			mr.HSet(key, "risk_ts", "0")
			mr.SetTTL(key, tc.profile)
			req := redis.IsolatedBanRequest{
				Host: "app.example.com", ID: dev, Revision: "0:0", TTL: tc.banTTL, ProfileTTL: profileTTL, Now: now,
			}
			hit, err := s.PutIsolatedBan(t.Context(), req)
			if err != nil || hit.Entity == "" {
				t.Fatalf("PutIsolatedBan = %+v, err=%v", hit, err)
			}
			if got := mr.TTL(s.IsolatedBanKey("app.example.com", "", "", dev.Kind, dev.Digest)); got != tc.want {
				t.Fatalf("ban state TTL = %v, want %v", got, tc.want)
			}

			elapsed := tc.banTTL - time.Second
			mr.FastForward(elapsed)
			req.Now = now.Add(elapsed)
			query := redis.IsolatedBanQuery{Host: req.Host, ID: dev, Now: req.Now}
			if got, err := s.IsIsolatedBanned(t.Context(), query); err != nil || got.Entity != hit.Entity {
				t.Fatalf("IsIsolatedBanned before expiry = %+v, err=%v, want entity %q", got, err, hit.Entity)
			}
			if got, err := s.PutIsolatedBan(t.Context(), req); err != nil || got.Entity != hit.Entity {
				t.Fatalf("repeated PutIsolatedBan = %+v, err=%v, want entity %q", got, err, hit.Entity)
			}
		})
	}
}

func TestQuota24hPerMemberExpiry(t *testing.T) {
	ctx := t.Context()
	s, mr := newTestStore(t, redis.WithPrefix("dd:"), redis.WithClusterHashTags(true))
	base := time.Unix(1800000000, 0).UTC()
	host, tenant := "app.example.com", "acme"
	owner := opentivec.Owner(host, tenant)
	dev := opentivec.Identifier{Kind: opentivec.KindDevice, Digest: "d-q24-expiry"}

	if _, err := s.CommitRiskAndHold(ctx, redis.LedgerCommitRequest{
		Owner: owner,
		Now:   base,
		Targets: []redis.LedgerCommitTarget{{
			ID:     dev,
			Signal: ledger.EvidenceSignal{ShapeKeys: []string{"shapeA"}},
		}},
	}); err != nil {
		t.Fatalf("commit shapeA: %v", err)
	}

	mr.FastForward(12 * time.Hour)
	if _, err := s.CommitRiskAndHold(ctx, redis.LedgerCommitRequest{
		Owner: owner,
		Now:   base.Add(12 * time.Hour),
		Targets: []redis.LedgerCommitTarget{{
			ID:     dev,
			Signal: ledger.EvidenceSignal{ShapeKeys: []string{"shapeB"}},
		}},
	}); err != nil {
		t.Fatalf("commit shapeB: %v", err)
	}

	mr.FastForward(13 * time.Hour)
	readAt := base.Add(25 * time.Hour)
	res, err := s.EvalLookupLedgerPipeline(ctx, redis.LedgerPipelineRequest{
		Host: host, Tenant: tenant, IDs: []opentivec.Identifier{dev},
		ReadQuotas: true, Now: readAt,
	})
	if err != nil {
		t.Fatalf("EvalLookupLedgerPipeline: %v", err)
	}
	snap := res.Quotas[dev.Kind+":"+dev.Digest]
	if snap.Shapes24h != 1 {
		t.Fatalf("Shapes24h at +25h = %d, want 1", snap.Shapes24h)
	}

	// CAS with the expired-filtered snapshot count succeeds.
	commit, err := s.CommitRiskAndHold(ctx, redis.LedgerCommitRequest{
		Owner: owner,
		Now:   readAt,
		Targets: []redis.LedgerCommitTarget{{
			ID:                  dev,
			ExpectedQuotaCounts: &redis.ExpectedQuotaCounts{Shapes24h: snap.Shapes24h},
			Signal:              ledger.EvidenceSignal{ShapeKeys: []string{"shapeC"}},
		}},
	})
	if err != nil || commit.Conflict {
		t.Fatalf("CAS commit after partial q24 expiry: res=%+v err=%v", commit, err)
	}

	// Full capacity does not extend TTL on rejected writes, and expired entries free slots.
	devCap := opentivec.Identifier{Kind: opentivec.KindDevice, Digest: "d-q24-cap"}
	params := ledger.DefaultPolicyParams()
	params.MaxQuotaMembers = 3
	if _, err := s.CommitRiskAndHold(ctx, redis.LedgerCommitRequest{
		Owner:  owner,
		Now:    base,
		Params: params,
		Targets: []redis.LedgerCommitTarget{{
			ID:     devCap,
			Signal: ledger.EvidenceSignal{ShapeKeys: []string{"s1", "s2"}},
		}},
	}); err != nil {
		t.Fatalf("fill q24 capacity: %v", err)
	}

	mr.FastForward(6 * time.Hour)
	if _, err := s.CommitRiskAndHold(ctx, redis.LedgerCommitRequest{
		Owner:  owner,
		Now:    base.Add(6 * time.Hour),
		Params: params,
		Targets: []redis.LedgerCommitTarget{{
			ID:     devCap,
			Signal: ledger.EvidenceSignal{ShapeKeys: []string{"s3"}},
		}},
	}); err != nil {
		t.Fatalf("reach q24 capacity: %v", err)
	}

	mr.FastForward(6 * time.Hour)
	if _, err := s.CommitRiskAndHold(ctx, redis.LedgerCommitRequest{
		Owner:  owner,
		Now:    base.Add(12 * time.Hour),
		Params: params,
		Targets: []redis.LedgerCommitTarget{{
			ID:     devCap,
			Signal: ledger.EvidenceSignal{ShapeKeys: []string{"rejected"}},
		}},
	}); err != nil {
		t.Fatalf("write over q24 capacity: %v", err)
	}
	if ttl := mr.TTL(s.QuotaKey24h(owner, devCap.Kind, devCap.Digest)); ttl > 18*time.Hour {
		t.Fatalf("rejected q24 write extended TTL to %v, want <= 18h", ttl)
	}

	// At 25h the set is still alive because of s3; pruning s1 and s2 frees space for a fresh member.
	mr.FastForward(13 * time.Hour)
	if _, err := s.CommitRiskAndHold(ctx, redis.LedgerCommitRequest{
		Owner:  owner,
		Now:    base.Add(25 * time.Hour),
		Params: params,
		Targets: []redis.LedgerCommitTarget{{
			ID:     devCap,
			Signal: ledger.EvidenceSignal{ShapeKeys: []string{"fresh"}},
		}},
	}); err != nil {
		t.Fatalf("commit fresh after expiry: %v", err)
	}
	capRes, err := s.EvalLookupLedgerPipeline(ctx, redis.LedgerPipelineRequest{
		Host: host, Tenant: tenant, IDs: []opentivec.Identifier{devCap},
		ReadQuotas: true, Params: params, Now: base.Add(25 * time.Hour),
	})
	if err != nil {
		t.Fatalf("EvalLookupLedgerPipeline cap: %v", err)
	}
	if got := capRes.Quotas[devCap.Kind+":"+devCap.Digest].Shapes24h; got != 2 {
		t.Fatalf("Shapes24h after capacity prune = %d, want 2", got)
	}
}

func TestQuota10mPerMemberExpiry(t *testing.T) {
	ctx := t.Context()
	s, mr := newTestStore(t, redis.WithPrefix("dd:"), redis.WithClusterHashTags(true))
	base := time.Unix(1800000000, 0).UTC()
	host, tenant := "app.example.com", "acme"
	owner := opentivec.Owner(host, tenant)
	dev := opentivec.Identifier{Kind: opentivec.KindDevice, Digest: "d-q10-expiry"}

	if _, err := s.CommitRiskAndHold(ctx, redis.LedgerCommitRequest{
		Owner: owner,
		Now:   base,
		Targets: []redis.LedgerCommitTarget{{
			ID: dev,
			Signal: ledger.EvidenceSignal{
				ScopedValueDigests: []ledger.ShapeValueDigest{{Shape: "shapeA", Digest: "v1"}},
			},
		}},
	}); err != nil {
		t.Fatalf("commit v1: %v", err)
	}

	mr.FastForward(6 * time.Minute)
	if _, err := s.CommitRiskAndHold(ctx, redis.LedgerCommitRequest{
		Owner: owner,
		Now:   base.Add(6 * time.Minute),
		Targets: []redis.LedgerCommitTarget{{
			ID: dev,
			Signal: ledger.EvidenceSignal{
				ScopedValueDigests: []ledger.ShapeValueDigest{{Shape: "shapeA", Digest: "v2"}},
			},
		}},
	}); err != nil {
		t.Fatalf("commit v2: %v", err)
	}

	mr.FastForward(5 * time.Minute)
	readAt := base.Add(11 * time.Minute)
	res, err := s.EvalLookupLedgerPipeline(ctx, redis.LedgerPipelineRequest{
		Host: host, Tenant: tenant, IDs: []opentivec.Identifier{dev},
		ReadQuotas: true, Now: readAt,
	})
	if err != nil {
		t.Fatalf("EvalLookupLedgerPipeline: %v", err)
	}
	snap := res.Quotas[dev.Kind+":"+dev.Digest]
	vals := snap.ScopedValues10m["shapeA"]
	if len(vals) != 1 {
		t.Fatalf("ScopedValues10m[shapeA] at +11m = %v, want only v2", vals)
	}
	if _, ok := vals["v2"]; !ok {
		t.Fatalf("ScopedValues10m[shapeA] missing v2: %v", vals)
	}
	if len(snap.ShapeFields) != 1 {
		t.Fatalf("ShapeFields at +11m = %v, want 1 active field", snap.ShapeFields)
	}

	// CAS with the expired-filtered Q10Fields succeeds.
	commit, err := s.CommitRiskAndHold(ctx, redis.LedgerCommitRequest{
		Owner: owner,
		Now:   readAt,
		Targets: []redis.LedgerCommitTarget{{
			ID:                  dev,
			ExpectedQuotaCounts: &redis.ExpectedQuotaCounts{Q10Fields: snap.ShapeFields},
			Signal: ledger.EvidenceSignal{
				ScopedValueDigests: []ledger.ShapeValueDigest{{Shape: "shapeA", Digest: "v3"}},
			},
		}},
	})
	if err != nil || commit.Conflict {
		t.Fatalf("CAS commit after partial q10 expiry: res=%+v err=%v", commit, err)
	}

	// Full capacity does not extend TTL on rejected writes, and expired entries free slots.
	devCap := opentivec.Identifier{Kind: opentivec.KindDevice, Digest: "d-q10-cap"}
	params := ledger.DefaultPolicyParams()
	params.MaxQuotaMembers = 2
	if _, err := s.CommitRiskAndHold(ctx, redis.LedgerCommitRequest{
		Owner:  owner,
		Now:    base,
		Params: params,
		Targets: []redis.LedgerCommitTarget{{
			ID: devCap,
			Signal: ledger.EvidenceSignal{
				ScopedValueDigests: []ledger.ShapeValueDigest{
					{Shape: "s", Digest: "a"},
					{Shape: "s", Digest: "b"},
				},
			},
		}},
	}); err != nil {
		t.Fatalf("fill q10 capacity: %v", err)
	}

	mr.FastForward(6 * time.Minute)
	if _, err := s.CommitRiskAndHold(ctx, redis.LedgerCommitRequest{
		Owner:  owner,
		Now:    base.Add(6 * time.Minute),
		Params: params,
		Targets: []redis.LedgerCommitTarget{{
			ID: devCap,
			Signal: ledger.EvidenceSignal{
				ScopedValueDigests: []ledger.ShapeValueDigest{{Shape: "s", Digest: "rejected"}},
			},
		}},
	}); err != nil {
		t.Fatalf("write over q10 capacity: %v", err)
	}
	if ttl := mr.TTL(s.QuotaKey10m(owner, devCap.Kind, devCap.Digest)); ttl > 4*time.Minute {
		t.Fatalf("rejected q10 write extended TTL to %v, want <= 4m", ttl)
	}

	if _, err := s.CommitRiskAndHold(ctx, redis.LedgerCommitRequest{
		Owner:  owner,
		Now:    base.Add(11 * time.Minute),
		Params: params,
		Targets: []redis.LedgerCommitTarget{{
			ID: devCap,
			Signal: ledger.EvidenceSignal{
				ScopedValueDigests: []ledger.ShapeValueDigest{{Shape: "s", Digest: "fresh"}},
			},
		}},
	}); err != nil {
		t.Fatalf("commit fresh q10 after expiry: %v", err)
	}
	capRes, err := s.EvalLookupLedgerPipeline(ctx, redis.LedgerPipelineRequest{
		Host: host, Tenant: tenant, IDs: []opentivec.Identifier{devCap},
		ReadQuotas: true, Params: params, Now: base.Add(11 * time.Minute),
	})
	if err != nil {
		t.Fatalf("EvalLookupLedgerPipeline q10 cap: %v", err)
	}
	capVals := capRes.Quotas[devCap.Kind+":"+devCap.Digest].ScopedValues10m["s"]
	if len(capVals) != 1 {
		t.Fatalf("q10 values after capacity prune = %v, want only fresh", capVals)
	}
	if _, ok := capVals["fresh"]; !ok {
		t.Fatalf("q10 values missing fresh: %v", capVals)
	}
}

func TestLegacyQuotaCompatibility(t *testing.T) {
	ctx := t.Context()
	s, mr := newTestStore(t, redis.WithPrefix("dd:"), redis.WithClusterHashTags(true))
	base := time.Unix(1800000000, 0).UTC()
	mr.SetTime(base)
	host, tenant := "app.example.com", "acme"
	owner := opentivec.Owner(host, tenant)
	dev := opentivec.Identifier{Kind: opentivec.KindDevice, Digest: "d-legacy-quota"}

	// Seed pre-existing SET q24 (10h left) and HASH q10 with legacy value "1" (4m left).
	q24Key := s.QuotaKey24h(owner, dev.Kind, dev.Digest)
	q10Key := s.QuotaKey10m(owner, dev.Kind, dev.Digest)
	if _, err := mr.SAdd(q24Key, "legacyA", "legacyB"); err != nil {
		t.Fatal(err)
	}
	mr.SetTTL(q24Key, 10*time.Hour)
	mr.HSet(q10Key, "shapeA|old", "1")
	mr.SetTTL(q10Key, 4*time.Minute)

	res, err := s.EvalLookupLedgerPipeline(ctx, redis.LedgerPipelineRequest{
		Host: host, Tenant: tenant, IDs: []opentivec.Identifier{dev},
		ReadQuotas: true, Now: base,
	})
	if err != nil {
		t.Fatalf("legacy EvalLookupLedgerPipeline: %v", err)
	}
	snap := res.Quotas[dev.Kind+":"+dev.Digest]
	if snap.Shapes24h != 2 || snap.ShapeFields["shapeA|old"] != "1" {
		t.Fatalf("unexpected legacy quota snapshot: %+v", snap)
	}

	// CAS commit against legacy keys migrates them while preserving remaining TTL.
	commit, err := s.CommitRiskAndHold(ctx, redis.LedgerCommitRequest{
		Owner: owner,
		Now:   base,
		Targets: []redis.LedgerCommitTarget{{
			ID: dev,
			ExpectedQuotaCounts: &redis.ExpectedQuotaCounts{
				Shapes24h: snap.Shapes24h,
				Q10Fields: snap.ShapeFields,
			},
			Signal: ledger.EvidenceSignal{
				ShapeKeys:          []string{"newShape"},
				ScopedValueDigests: []ledger.ShapeValueDigest{{Shape: "shapeA", Digest: "new"}},
			},
		}},
	})
	if err != nil || commit.Conflict {
		t.Fatalf("legacy CAS commit: res=%+v err=%v", commit, err)
	}

	// After 5m, legacy q10 member (4m left) expires while "new" stays.
	mr.FastForward(5 * time.Minute)
	res5m, err := s.EvalLookupLedgerPipeline(ctx, redis.LedgerPipelineRequest{
		Host: host, Tenant: tenant, IDs: []opentivec.Identifier{dev},
		ReadQuotas: true, Now: base.Add(5 * time.Minute),
	})
	if err != nil {
		t.Fatalf("EvalLookupLedgerPipeline +5m: %v", err)
	}
	snap5m := res5m.Quotas[dev.Kind+":"+dev.Digest]
	if snap5m.Shapes24h != 3 {
		t.Fatalf("Shapes24h at +5m = %d, want 3", snap5m.Shapes24h)
	}
	if vals := snap5m.ScopedValues10m["shapeA"]; len(vals) != 1 {
		t.Fatalf("ScopedValues10m[shapeA] at +5m = %v, want only new", vals)
	} else if _, ok := vals["new"]; !ok {
		t.Fatalf("ScopedValues10m[shapeA] at +5m missing new: %v", vals)
	}

	// After 11h, legacy q24 members (10h left) expire while "newShape" stays.
	mr.FastForward(11*time.Hour - 5*time.Minute)
	res11h, err := s.EvalLookupLedgerPipeline(ctx, redis.LedgerPipelineRequest{
		Host: host, Tenant: tenant, IDs: []opentivec.Identifier{dev},
		ReadQuotas: true, Now: base.Add(11 * time.Hour),
	})
	if err != nil {
		t.Fatalf("EvalLookupLedgerPipeline +11h: %v", err)
	}
	if got := res11h.Quotas[dev.Kind+":"+dev.Digest].Shapes24h; got != 1 {
		t.Fatalf("Shapes24h at +11h = %d, want 1", got)
	}

	// Malformed q10 timestamp fails both pipeline read and commit validation without partial writes.
	devBad := opentivec.Identifier{Kind: opentivec.KindDevice, Digest: "d-bad-q10-ts"}
	devClean := opentivec.Identifier{Kind: opentivec.KindDevice, Digest: "d-clean-q10-ts"}
	mr.HSet(s.QuotaKey10m(owner, devBad.Kind, devBad.Digest), "shapeA|v1", "not-a-ts")
	badPipe, err := s.EvalLookupLedgerPipeline(ctx, redis.LedgerPipelineRequest{
		Host: host, Tenant: tenant, IDs: []opentivec.Identifier{devBad},
		ReadQuotas: true, Now: base,
	})
	if !errors.Is(err, redis.ErrScoringRead) || badPipe.Quotas != nil {
		t.Fatalf("malformed q10 timestamp read: res=%+v err=%v, want ErrScoringRead", badPipe, err)
	}
	if _, err := s.CommitRiskAndHold(ctx, redis.LedgerCommitRequest{
		Owner: owner,
		Now:   base,
		Targets: []redis.LedgerCommitTarget{
			{ID: devClean, Signal: ledger.EvidenceSignal{RiskScore: 50, AccumulateRisk: true}},
			{ID: devBad, Signal: ledger.EvidenceSignal{ScopedValueDigests: []ledger.ShapeValueDigest{{Shape: "shapeA", Digest: "v2"}}}},
		},
	}); err == nil {
		t.Fatal("malformed q10 timestamp commit: expected error, got nil")
	}
	if mr.Exists(s.ProfileKey(owner, devClean.Kind, devClean.Digest)) {
		t.Fatal("malformed q10 timestamp on target 2 must abort writes on target 1")
	}
}

func TestLegacyQuotaSubsecondExpiryNotExtended(t *testing.T) {
	ctx := t.Context()
	s, mr := newTestStore(t, redis.WithPrefix("dd:"), redis.WithClusterHashTags(true))
	base := time.Unix(1800000000, 0).UTC()
	mr.SetTime(base)
	host, tenant := "app.example.com", "acme"
	owner := opentivec.Owner(host, tenant)

	// Sub-second legacy keys at capacity=1 must not be extended to full 24h/10m windows.
	devFull := opentivec.Identifier{Kind: opentivec.KindDevice, Digest: "d-legacy-subsec-full"}
	q24Key := s.QuotaKey24h(owner, devFull.Kind, devFull.Digest)
	q10Key := s.QuotaKey10m(owner, devFull.Kind, devFull.Digest)
	if _, err := mr.SAdd(q24Key, "legacyA"); err != nil {
		t.Fatal(err)
	}
	mr.SetTTL(q24Key, 400*time.Millisecond)
	mr.HSet(q10Key, "shapeA|old", "1")
	mr.SetTTL(q10Key, 400*time.Millisecond)

	params := ledger.DefaultPolicyParams()
	params.MaxQuotaMembers = 1
	if _, err := s.CommitRiskAndHold(ctx, redis.LedgerCommitRequest{
		Owner:  owner,
		Now:    base,
		Params: params,
		Targets: []redis.LedgerCommitTarget{{
			ID: devFull,
			Signal: ledger.EvidenceSignal{
				ShapeKeys:          []string{"rejectedShape"},
				ScopedValueDigests: []ledger.ShapeValueDigest{{Shape: "shapeA", Digest: "rejectedVal"}},
			},
		}},
	}); err != nil {
		t.Fatalf("commit against near-expiry legacy quota: %v", err)
	}

	if ttl := mr.TTL(q24Key); ttl > time.Second {
		t.Fatalf("near-expiry legacy q24 TTL extended to %v, want <= 1s", ttl)
	}
	if ttl := mr.TTL(q10Key); ttl > time.Second {
		t.Fatalf("near-expiry legacy q10 TTL extended to %v, want <= 1s", ttl)
	}

	mr.FastForward(2 * time.Second)
	res2s, err := s.EvalLookupLedgerPipeline(ctx, redis.LedgerPipelineRequest{
		Host: host, Tenant: tenant, IDs: []opentivec.Identifier{devFull},
		ReadQuotas: true, Params: params, Now: base.Add(2 * time.Second),
	})
	if err != nil {
		t.Fatalf("EvalLookupLedgerPipeline +2s: %v", err)
	}
	snap2s := res2s.Quotas[devFull.Kind+":"+devFull.Digest]
	if snap2s.Shapes24h != 0 || len(snap2s.ScopedValues10m) != 0 {
		t.Fatalf("near-expiry legacy quota still active at +2s: %+v", snap2s)
	}

	// Sub-second legacy keys with free capacity keep the new member while letting the legacy entry expire.
	devRoom := opentivec.Identifier{Kind: opentivec.KindDevice, Digest: "d-legacy-subsec-room"}
	q24Room := s.QuotaKey24h(owner, devRoom.Kind, devRoom.Digest)
	q10Room := s.QuotaKey10m(owner, devRoom.Kind, devRoom.Digest)
	if _, err := mr.SAdd(q24Room, "legacyA"); err != nil {
		t.Fatal(err)
	}
	mr.SetTTL(q24Room, 400*time.Millisecond)
	mr.HSet(q10Room, "shapeA|old", "1")
	mr.SetTTL(q10Room, 400*time.Millisecond)

	paramsRoom := ledger.DefaultPolicyParams()
	paramsRoom.MaxQuotaMembers = 2
	nowRoom := base.Add(2 * time.Second)
	if _, err := s.CommitRiskAndHold(ctx, redis.LedgerCommitRequest{
		Owner:  owner,
		Now:    nowRoom,
		Params: paramsRoom,
		Targets: []redis.LedgerCommitTarget{{
			ID: devRoom,
			Signal: ledger.EvidenceSignal{
				ShapeKeys:          []string{"freshShape"},
				ScopedValueDigests: []ledger.ShapeValueDigest{{Shape: "shapeA", Digest: "freshVal"}},
			},
		}},
	}); err != nil {
		t.Fatalf("commit with free capacity: %v", err)
	}

	mr.FastForward(2 * time.Second)
	roomRes, err := s.EvalLookupLedgerPipeline(ctx, redis.LedgerPipelineRequest{
		Host: host, Tenant: tenant, IDs: []opentivec.Identifier{devRoom},
		ReadQuotas: true, Params: paramsRoom, Now: nowRoom.Add(2 * time.Second),
	})
	if err != nil {
		t.Fatalf("EvalLookupLedgerPipeline room +2s: %v", err)
	}
	roomSnap := roomRes.Quotas[devRoom.Kind+":"+devRoom.Digest]
	if roomSnap.Shapes24h != 1 {
		t.Fatalf("room Shapes24h at +2s = %d, want 1", roomSnap.Shapes24h)
	}
	if vals := roomSnap.ScopedValues10m["shapeA"]; len(vals) != 1 {
		t.Fatalf("room ScopedValues10m at +2s = %v, want only freshVal", vals)
	} else if _, ok := vals["freshVal"]; !ok {
		t.Fatalf("room ScopedValues10m missing freshVal: %v", vals)
	}

	// Persistent legacy keys (no TTL, PTTL == -1) still migrate cleanly and remain active.
	devNoTTL := opentivec.Identifier{Kind: opentivec.KindDevice, Digest: "d-legacy-nottl"}
	q24NoTTL := s.QuotaKey24h(owner, devNoTTL.Kind, devNoTTL.Digest)
	q10NoTTL := s.QuotaKey10m(owner, devNoTTL.Kind, devNoTTL.Digest)
	if _, err := mr.SAdd(q24NoTTL, "legacyPersistent"); err != nil {
		t.Fatal(err)
	}
	mr.HSet(q10NoTTL, "shapeA|persistent", "1")

	nowNoTTL := nowRoom.Add(2 * time.Second)
	if _, err := s.CommitRiskAndHold(ctx, redis.LedgerCommitRequest{
		Owner:  owner,
		Now:    nowNoTTL,
		Params: params,
		Targets: []redis.LedgerCommitTarget{{
			ID: devNoTTL,
			Signal: ledger.EvidenceSignal{
				ShapeKeys:          []string{"rejectedShape"},
				ScopedValueDigests: []ledger.ShapeValueDigest{{Shape: "shapeA", Digest: "rejectedVal"}},
			},
		}},
	}); err != nil {
		t.Fatalf("commit against persistent legacy quota: %v", err)
	}
	mr.FastForward(2 * time.Second)
	noTTLRes, err := s.EvalLookupLedgerPipeline(ctx, redis.LedgerPipelineRequest{
		Host: host, Tenant: tenant, IDs: []opentivec.Identifier{devNoTTL},
		ReadQuotas: true, Params: params, Now: nowNoTTL.Add(2 * time.Second),
	})
	if err != nil {
		t.Fatalf("EvalLookupLedgerPipeline persistent +2s: %v", err)
	}
	noTTLSnap := noTTLRes.Quotas[devNoTTL.Kind+":"+devNoTTL.Digest]
	if noTTLSnap.Shapes24h != 1 || len(noTTLSnap.ScopedValues10m["shapeA"]) != 1 {
		t.Fatalf("persistent legacy quota should remain active at +2s: %+v", noTTLSnap)
	}
}

type pipelineAfterHook struct {
	armed     atomic.Bool
	targetKey string
	onAfter   func()
}

func (h *pipelineAfterHook) DialHook(next goredis.DialHook) goredis.DialHook { return next }
func (h *pipelineAfterHook) ProcessHook(next goredis.ProcessHook) goredis.ProcessHook {
	return next
}
func (h *pipelineAfterHook) ProcessPipelineHook(next goredis.ProcessPipelineHook) goredis.ProcessPipelineHook {
	return func(ctx context.Context, cmds []goredis.Cmder) error {
		err := next(ctx, cmds)
		if !h.armed.Load() || h.onAfter == nil {
			return err
		}
		matched := false
		for _, cmd := range cmds {
			for _, arg := range cmd.Args() {
				if s, ok := arg.(string); ok && s == h.targetKey {
					matched = true
					break
				}
			}
			if matched {
				break
			}
		}
		if matched && h.armed.CompareAndSwap(true, false) {
			h.onAfter()
		}
		return err
	}
}

func TestLegacyQuotaReadDuringConcurrentMigration(t *testing.T) {
	ctx := t.Context()
	mr := miniredis.RunT(t)
	base := time.Unix(1800000000, 0).UTC()
	mr.SetTime(base)
	host, tenant := "app.example.com", "acme"
	owner := opentivec.Owner(host, tenant)
	dev := opentivec.Identifier{Kind: opentivec.KindDevice, Digest: "d-legacy-race"}

	writerClient := goredis.NewClient(&goredis.Options{Addr: mr.Addr()})
	t.Cleanup(func() { _ = writerClient.Close() })
	writerStore := redis.New(writerClient, redis.WithPrefix("dd:"), redis.WithClusterHashTags(true))

	readerClient := goredis.NewClient(&goredis.Options{Addr: mr.Addr()})
	t.Cleanup(func() { _ = readerClient.Close() })
	readerStore := redis.New(readerClient, redis.WithPrefix("dd:"), redis.WithClusterHashTags(true))

	q24Key := writerStore.QuotaKey24h(owner, dev.Kind, dev.Digest)
	if _, err := mr.SAdd(q24Key, "legacyA"); err != nil {
		t.Fatal(err)
	}
	mr.SetTTL(q24Key, 10*time.Hour)

	var migrateErr error
	hook := &pipelineAfterHook{
		targetKey: q24Key,
		onAfter: func() {
			_, migrateErr = writerStore.CommitRiskAndHold(ctx, redis.LedgerCommitRequest{
				Owner: owner,
				Now:   base,
				Targets: []redis.LedgerCommitTarget{{
					ID:     dev,
					Signal: ledger.EvidenceSignal{ShapeKeys: []string{"shapeB"}},
				}},
			})
		},
	}
	hook.armed.Store(true)
	readerClient.AddHook(hook)

	res, err := readerStore.EvalLookupLedgerPipeline(ctx, redis.LedgerPipelineRequest{
		Host: host, Tenant: tenant, IDs: []opentivec.Identifier{dev},
		ReadQuotas: true, Now: base,
	})
	if migrateErr != nil {
		t.Fatalf("concurrent migration commit failed: %v", migrateErr)
	}
	if err != nil {
		t.Fatalf("EvalLookupLedgerPipeline during migration failed: %v", err)
	}
	if got := res.Quotas[dev.Kind+":"+dev.Digest].Shapes24h; got != 1 && got != 2 {
		t.Fatalf("Shapes24h during migration = %d, want 1 or 2", got)
	}

	afterRes, err := readerStore.EvalLookupLedgerPipeline(ctx, redis.LedgerPipelineRequest{
		Host: host, Tenant: tenant, IDs: []opentivec.Identifier{dev},
		ReadQuotas: true, Now: base,
	})
	if err != nil {
		t.Fatalf("EvalLookupLedgerPipeline after migration failed: %v", err)
	}
	if got := afterRes.Quotas[dev.Kind+":"+dev.Digest].Shapes24h; got != 2 {
		t.Fatalf("Shapes24h after migration = %d, want 2", got)
	}

	// Concurrent readers racing with a live legacy SET migration must never see ErrScoringRead.
	devConc := opentivec.Identifier{Kind: opentivec.KindDevice, Digest: "d-legacy-conc"}
	q24Conc := writerStore.QuotaKey24h(owner, devConc.Kind, devConc.Digest)
	if _, err := mr.SAdd(q24Conc, "legacyA"); err != nil {
		t.Fatal(err)
	}
	mr.SetTTL(q24Conc, 10*time.Hour)

	const readers = 8
	start := make(chan struct{})
	errCh := make(chan error, readers+1)
	var wg sync.WaitGroup
	for range readers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			out, rerr := writerStore.EvalLookupLedgerPipeline(ctx, redis.LedgerPipelineRequest{
				Host: host, Tenant: tenant, IDs: []opentivec.Identifier{devConc},
				ReadQuotas: true, Now: base,
			})
			if rerr != nil {
				errCh <- fmt.Errorf("reader error: %w", rerr)
				return
			}
			got := out.Quotas[devConc.Kind+":"+devConc.Digest].Shapes24h
			if got != 1 && got != 2 {
				errCh <- fmt.Errorf("unexpected Shapes24h=%d", got)
			}
		}()
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		<-start
		if _, werr := writerStore.CommitRiskAndHold(ctx, redis.LedgerCommitRequest{
			Owner: owner,
			Now:   base,
			Targets: []redis.LedgerCommitTarget{{
				ID:     devConc,
				Signal: ledger.EvidenceSignal{ShapeKeys: []string{"shapeB"}},
			}},
		}); werr != nil {
			errCh <- fmt.Errorf("writer error: %w", werr)
		}
	}()
	close(start)
	wg.Wait()
	close(errCh)
	for e := range errCh {
		t.Fatal(e)
	}
}

func TestQuotaLateWritePreservesNewerTimestamp(t *testing.T) {
	ctx := t.Context()
	s, mr := newTestStore(t, redis.WithPrefix("dd:"), redis.WithClusterHashTags(true))
	base := time.Unix(1800000000, 0).UTC()
	host, tenant := "app.example.com", "acme"
	owner := opentivec.Owner(host, tenant)
	dev := opentivec.Identifier{Kind: opentivec.KindDevice, Digest: "d-late-write"}

	sig := ledger.EvidenceSignal{
		ShapeKeys:          []string{"shapeA"},
		ScopedValueDigests: []ledger.ShapeValueDigest{{Shape: "shapeA", Digest: "v1"}},
	}

	if _, err := s.CommitRiskAndHold(ctx, redis.LedgerCommitRequest{
		Owner:   owner,
		Now:     base,
		Targets: []redis.LedgerCommitTarget{{ID: dev, Signal: sig}},
	}); err != nil {
		t.Fatalf("commit at t: %v", err)
	}

	// Out-of-order commit with an earlier timestamp must not move the member's expiry backward.
	if _, err := s.CommitRiskAndHold(ctx, redis.LedgerCommitRequest{
		Owner:   owner,
		Now:     base.Add(-time.Second),
		Targets: []redis.LedgerCommitTarget{{ID: dev, Signal: sig}},
	}); err != nil {
		t.Fatalf("late commit at t-1s: %v", err)
	}

	mr.FastForward(599 * time.Second)
	res599, err := s.EvalLookupLedgerPipeline(ctx, redis.LedgerPipelineRequest{
		Host: host, Tenant: tenant, IDs: []opentivec.Identifier{dev},
		ReadQuotas: true, Now: base.Add(599 * time.Second),
	})
	if err != nil {
		t.Fatalf("EvalLookupLedgerPipeline +599s: %v", err)
	}
	snap599 := res599.Quotas[dev.Kind+":"+dev.Digest]
	if vals := snap599.ScopedValues10m["shapeA"]; len(vals) != 1 {
		t.Fatalf("ScopedValues10m at +599s = %v, want 1", vals)
	}
	if snap599.Shapes24h != 1 {
		t.Fatalf("Shapes24h at +599s = %d, want 1", snap599.Shapes24h)
	}

	mr.FastForward(time.Second)
	res600, err := s.EvalLookupLedgerPipeline(ctx, redis.LedgerPipelineRequest{
		Host: host, Tenant: tenant, IDs: []opentivec.Identifier{dev},
		ReadQuotas: true, Now: base.Add(600 * time.Second),
	})
	if err != nil {
		t.Fatalf("EvalLookupLedgerPipeline +600s: %v", err)
	}
	if vals := res600.Quotas[dev.Kind+":"+dev.Digest].ScopedValues10m["shapeA"]; len(vals) != 0 {
		t.Fatalf("ScopedValues10m at +600s = %v, want 0", vals)
	}

	mr.FastForward(86399*time.Second - 600*time.Second)
	res86399, err := s.EvalLookupLedgerPipeline(ctx, redis.LedgerPipelineRequest{
		Host: host, Tenant: tenant, IDs: []opentivec.Identifier{dev},
		ReadQuotas: true, Now: base.Add(86399 * time.Second),
	})
	if err != nil {
		t.Fatalf("EvalLookupLedgerPipeline +86399s: %v", err)
	}
	if got := res86399.Quotas[dev.Kind+":"+dev.Digest].Shapes24h; got != 1 {
		t.Fatalf("Shapes24h at +86399s = %d, want 1", got)
	}

	mr.FastForward(time.Second)
	res86400, err := s.EvalLookupLedgerPipeline(ctx, redis.LedgerPipelineRequest{
		Host: host, Tenant: tenant, IDs: []opentivec.Identifier{dev},
		ReadQuotas: true, Now: base.Add(86400 * time.Second),
	})
	if err != nil {
		t.Fatalf("EvalLookupLedgerPipeline +86400s: %v", err)
	}
	if got := res86400.Quotas[dev.Kind+":"+dev.Digest].Shapes24h; got != 0 {
		t.Fatalf("Shapes24h at +86400s = %d, want 0", got)
	}
}

func TestRepeatedRejectedQuotaWritesPreserveSubsecondExpiry(t *testing.T) {
	ctx := t.Context()
	s, mr := newTestStore(t, redis.WithPrefix("dd:"), redis.WithClusterHashTags(true))
	base := time.Unix(1800000000, 0).UTC()
	mr.SetTime(base)
	host, tenant := "app.example.com", "acme"
	owner := opentivec.Owner(host, tenant)
	dev := opentivec.Identifier{Kind: opentivec.KindDevice, Digest: "d-repeat-reject"}

	q24Key := s.QuotaKey24h(owner, dev.Kind, dev.Digest)
	q10Key := s.QuotaKey10m(owner, dev.Kind, dev.Digest)
	if _, err := mr.SAdd(q24Key, "legacyA"); err != nil {
		t.Fatal(err)
	}
	mr.SetTTL(q24Key, 400*time.Millisecond)
	mr.HSet(q10Key, "shapeA|old", "1")
	mr.SetTTL(q10Key, 400*time.Millisecond)

	params := ledger.DefaultPolicyParams()
	params.MaxQuotaMembers = 1

	for i, suffix := range []string{"rej1", "rej2"} {
		if i > 0 {
			mr.FastForward(50 * time.Millisecond)
		}
		if _, err := s.CommitRiskAndHold(ctx, redis.LedgerCommitRequest{
			Owner:  owner,
			Now:    base,
			Params: params,
			Targets: []redis.LedgerCommitTarget{{
				ID: dev,
				Signal: ledger.EvidenceSignal{
					ShapeKeys:          []string{"shape_" + suffix},
					ScopedValueDigests: []ledger.ShapeValueDigest{{Shape: "shapeA", Digest: suffix}},
				},
			}},
		}); err != nil {
			t.Fatalf("rejected commit %d: %v", i+1, err)
		}
	}

	if ttl := mr.TTL(q24Key); ttl <= 0 || ttl >= 500*time.Millisecond {
		t.Fatalf("q24 TTL after repeated rejected commits = %v, want (0, 500ms)", ttl)
	}
	if ttl := mr.TTL(q10Key); ttl <= 0 || ttl >= 500*time.Millisecond {
		t.Fatalf("q10 TTL after repeated rejected commits = %v, want (0, 500ms)", ttl)
	}

	// At 600ms total elapsed (50ms + 550ms), both legacy keys must have expired.
	mr.FastForward(550 * time.Millisecond)
	res, err := s.EvalLookupLedgerPipeline(ctx, redis.LedgerPipelineRequest{
		Host: host, Tenant: tenant, IDs: []opentivec.Identifier{dev},
		ReadQuotas: true, Params: params, Now: base,
	})
	if err != nil {
		t.Fatalf("EvalLookupLedgerPipeline at +600ms: %v", err)
	}
	snap := res.Quotas[dev.Kind+":"+dev.Digest]
	if snap.Shapes24h != 0 || len(snap.ScopedValues10m) != 0 {
		t.Fatalf("legacy quotas still active at +600ms: %+v", snap)
	}

	// A subsequent write now admits the fresh member instead of keeping the expired legacy entry.
	if _, err := s.CommitRiskAndHold(ctx, redis.LedgerCommitRequest{
		Owner:  owner,
		Now:    base,
		Params: params,
		Targets: []redis.LedgerCommitTarget{{
			ID: dev,
			Signal: ledger.EvidenceSignal{
				ShapeKeys:          []string{"freshShape"},
				ScopedValueDigests: []ledger.ShapeValueDigest{{Shape: "shapeA", Digest: "freshVal"}},
			},
		}},
	}); err != nil {
		t.Fatalf("commit fresh after expiry: %v", err)
	}
	freshRes, err := s.EvalLookupLedgerPipeline(ctx, redis.LedgerPipelineRequest{
		Host: host, Tenant: tenant, IDs: []opentivec.Identifier{dev},
		ReadQuotas: true, Params: params, Now: base,
	})
	if err != nil {
		t.Fatalf("EvalLookupLedgerPipeline after fresh commit: %v", err)
	}
	freshSnap := freshRes.Quotas[dev.Kind+":"+dev.Digest]
	if freshSnap.Shapes24h != 1 {
		t.Fatalf("Shapes24h after fresh commit = %d, want 1", freshSnap.Shapes24h)
	}
	if vals := freshSnap.ScopedValues10m["shapeA"]; len(vals) != 1 {
		t.Fatalf("ScopedValues10m after fresh commit = %v, want only freshVal", vals)
	} else if _, ok := vals["freshVal"]; !ok {
		t.Fatalf("ScopedValues10m missing freshVal: %v", vals)
	}

	// Already-migrated (non-legacy) keys with sub-second remaining TTL must also not be extended
	// by repeated rejected writes within the same second.
	devNative := opentivec.Identifier{Kind: opentivec.KindDevice, Digest: "d-repeat-reject-native"}
	q24Native := s.QuotaKey24h(owner, devNative.Kind, devNative.Digest)
	q10Native := s.QuotaKey10m(owner, devNative.Kind, devNative.Digest)
	if _, err := s.CommitRiskAndHold(ctx, redis.LedgerCommitRequest{
		Owner:  owner,
		Now:    base,
		Params: params,
		Targets: []redis.LedgerCommitTarget{{
			ID: devNative,
			Signal: ledger.EvidenceSignal{
				ShapeKeys:          []string{"origShape"},
				ScopedValueDigests: []ledger.ShapeValueDigest{{Shape: "shapeA", Digest: "origVal"}},
			},
		}},
	}); err != nil {
		t.Fatalf("seed native quota: %v", err)
	}
	mr.FastForward(10*time.Minute - 400*time.Millisecond)
	nearExpQ10Now := base.Add(10*time.Minute - time.Second)
	mr.SetTTL(q24Native, 400*time.Millisecond)
	mr.SetTTL(q10Native, 400*time.Millisecond)
	for i, suffix := range []string{"nrej1", "nrej2"} {
		if i > 0 {
			mr.FastForward(50 * time.Millisecond)
		}
		if _, err := s.CommitRiskAndHold(ctx, redis.LedgerCommitRequest{
			Owner:  owner,
			Now:    nearExpQ10Now,
			Params: params,
			Targets: []redis.LedgerCommitTarget{{
				ID: devNative,
				Signal: ledger.EvidenceSignal{
					ShapeKeys:          []string{"shape_" + suffix},
					ScopedValueDigests: []ledger.ShapeValueDigest{{Shape: "shapeA", Digest: suffix}},
				},
			}},
		}); err != nil {
			t.Fatalf("native rejected commit %d: %v", i+1, err)
		}
	}
	if ttl := mr.TTL(q24Native); ttl <= 0 || ttl >= 500*time.Millisecond {
		t.Fatalf("native q24 TTL after repeated rejected commits = %v, want (0, 500ms)", ttl)
	}
	if ttl := mr.TTL(q10Native); ttl <= 0 || ttl >= 500*time.Millisecond {
		t.Fatalf("native q10 TTL after repeated rejected commits = %v, want (0, 500ms)", ttl)
	}
}

func TestQuota24hPreservesSetTypeForMixedAndRollback(t *testing.T) {
	ctx := t.Context()
	mr := miniredis.RunT(t)
	client := goredis.NewClient(&goredis.Options{Addr: mr.Addr()})
	t.Cleanup(func() { _ = client.Close() })
	s := redis.New(client, redis.WithPrefix("dd:"), redis.WithClusterHashTags(true))

	base := time.Unix(1800000000, 0).UTC()
	mr.SetTime(base)
	host, tenant := "app.example.com", "acme"
	owner := opentivec.Owner(host, tenant)
	dev := opentivec.Identifier{Kind: opentivec.KindDevice, Digest: "d-mixed-q24"}
	q24Key := s.QuotaKey24h(owner, dev.Kind, dev.Digest)

	// Old instance writes a legacy SET member with 10h TTL.
	if _, err := mr.SAdd(q24Key, "legacyA"); err != nil {
		t.Fatal(err)
	}
	mr.SetTTL(q24Key, 10*time.Hour)

	// New instance reads and writes another member.
	beforeRes, err := s.EvalLookupLedgerPipeline(ctx, redis.LedgerPipelineRequest{
		Host: host, Tenant: tenant, IDs: []opentivec.Identifier{dev},
		ReadQuotas: true, Now: base,
	})
	if err != nil || beforeRes.Quotas[dev.Kind+":"+dev.Digest].Shapes24h != 1 {
		t.Fatalf("read before commit: res=%+v err=%v", beforeRes, err)
	}
	if _, err := s.CommitRiskAndHold(ctx, redis.LedgerCommitRequest{
		Owner: owner,
		Now:   base,
		Targets: []redis.LedgerCommitTarget{{
			ID:     dev,
			Signal: ledger.EvidenceSignal{ShapeKeys: []string{"newB"}},
		}},
	}); err != nil {
		t.Fatalf("new commit newB: %v", err)
	}

	// q24 must remain a Redis SET so older instances and rollbacks never hit WRONGTYPE.
	if gotType := mr.Type(q24Key); gotType != "set" {
		t.Fatalf("q24 Redis type = %q, want %q", gotType, "set")
	}
	if card, err := client.SCard(ctx, q24Key).Result(); err != nil || card != 2 {
		t.Fatalf("legacy SCARD on q24 = %d err=%v, want 2", card, err)
	}

	// Simulate an older instance adding a member via SET commands while running alongside new instances.
	if err := client.SAdd(ctx, q24Key, "oldC").Err(); err != nil {
		t.Fatalf("legacy SADD on q24 failed: %v", err)
	}
	if err := client.Expire(ctx, q24Key, 24*time.Hour).Err(); err != nil {
		t.Fatalf("legacy EXPIRE on q24 failed: %v", err)
	}

	// New instance sees the member added by the older instance and accepts CAS against that count.
	mixedRes, err := s.EvalLookupLedgerPipeline(ctx, redis.LedgerPipelineRequest{
		Host: host, Tenant: tenant, IDs: []opentivec.Identifier{dev},
		ReadQuotas: true, Now: base,
	})
	if err != nil || mixedRes.Quotas[dev.Kind+":"+dev.Digest].Shapes24h != 3 {
		t.Fatalf("read after legacy SADD: res=%+v err=%v, want Shapes24h=3", mixedRes, err)
	}
	casRes, err := s.CommitRiskAndHold(ctx, redis.LedgerCommitRequest{
		Owner: owner,
		Now:   base,
		Targets: []redis.LedgerCommitTarget{{
			ID:                  dev,
			ExpectedQuotaCounts: &redis.ExpectedQuotaCounts{Shapes24h: 3},
			Signal:              ledger.EvidenceSignal{ShapeKeys: []string{"newD"}},
		}},
	})
	if err != nil || casRes.Conflict {
		t.Fatalf("CAS commit after legacy SADD: res=%+v err=%v", casRes, err)
	}

	// The older EXPIRE refreshed every member, legacyA included, for a full window.
	mr.FastForward(11 * time.Hour)
	at11h := base.Add(11 * time.Hour)
	res11h, err := s.EvalLookupLedgerPipeline(ctx, redis.LedgerPipelineRequest{
		Host: host, Tenant: tenant, IDs: []opentivec.Identifier{dev},
		ReadQuotas: true, Now: at11h,
	})
	if err != nil || res11h.Quotas[dev.Kind+":"+dev.Digest].Shapes24h != 4 {
		t.Fatalf("read at +11h: res=%+v err=%v, want Shapes24h=4", res11h, err)
	}
	if _, err := s.CommitRiskAndHold(ctx, redis.LedgerCommitRequest{
		Owner: owner,
		Now:   at11h,
		Targets: []redis.LedgerCommitTarget{{
			ID:     dev,
			Signal: ledger.EvidenceSignal{ShapeKeys: []string{"newE"}},
		}},
	}); err != nil {
		t.Fatalf("commit at +11h: %v", err)
	}
	if card, err := client.SCard(ctx, q24Key).Result(); err != nil || card != 5 {
		t.Fatalf("q24 SCARD at +11h = %d err=%v, want 5", card, err)
	}

	// One window after the older write only newE is left, and the next write prunes the rest.
	mr.FastForward(13 * time.Hour)
	if _, err := s.CommitRiskAndHold(ctx, redis.LedgerCommitRequest{
		Owner: owner,
		Now:   base.Add(24 * time.Hour),
		Targets: []redis.LedgerCommitTarget{{
			ID:                  dev,
			ExpectedQuotaCounts: &redis.ExpectedQuotaCounts{Shapes24h: 1},
			Signal:              ledger.EvidenceSignal{ShapeKeys: []string{"newF"}},
		}},
	}); err != nil {
		t.Fatalf("commit at +24h: %v", err)
	}
	members, err := client.SMembers(ctx, q24Key).Result()
	slices.Sort(members)
	if err != nil || !slices.Equal(members, []string{"newE", "newF"}) {
		t.Fatalf("q24 SET members at +24h = %v err=%v, want [newE newF]", members, err)
	}

	// Strict cluster slot mode without hash tags still reads quotas.
	untaggedStrict := redis.New(client, redis.WithPrefix("dd:"), redis.WithStrictClusterSlots(true))
	devUntagged := opentivec.Identifier{Kind: opentivec.KindDevice, Digest: "d-untagged-strict"}
	uQ24 := untaggedStrict.QuotaKey24h(owner, devUntagged.Kind, devUntagged.Digest)
	if _, err := mr.SAdd(uQ24, "u1", "u2"); err != nil {
		t.Fatal(err)
	}
	uRes, err := untaggedStrict.EvalLookupLedgerPipeline(ctx, redis.LedgerPipelineRequest{
		Host: host, Tenant: tenant, IDs: []opentivec.Identifier{devUntagged},
		ReadQuotas: true, Now: at11h,
	})
	if err != nil || uRes.Quotas[devUntagged.Kind+":"+devUntagged.Digest].Shapes24h != 2 {
		t.Fatalf("strict untagged quota read: res=%+v err=%v, want Shapes24h=2", uRes, err)
	}

	// Concurrent new reads/commits racing with legacy SET readers/writers must never hit WRONGTYPE.
	devRace := opentivec.Identifier{Kind: opentivec.KindDevice, Digest: "d-mixed-race"}
	raceQ24 := s.QuotaKey24h(owner, devRace.Kind, devRace.Digest)
	if _, err := mr.SAdd(raceQ24, "seed0"); err != nil {
		t.Fatal(err)
	}
	mr.SetTTL(raceQ24, 10*time.Hour)

	const workers = 4
	start := make(chan struct{})
	errCh := make(chan error, workers*3)
	var wg sync.WaitGroup
	for i := range workers {
		wg.Add(3)
		go func() {
			defer wg.Done()
			<-start
			out, rerr := s.EvalLookupLedgerPipeline(ctx, redis.LedgerPipelineRequest{
				Host: host, Tenant: tenant, IDs: []opentivec.Identifier{devRace},
				ReadQuotas: true, Now: at11h,
			})
			if rerr != nil {
				errCh <- fmt.Errorf("new reader: %w", rerr)
				return
			}
			if out.Quotas[devRace.Kind+":"+devRace.Digest].Shapes24h < 1 {
				errCh <- fmt.Errorf("new reader got Shapes24h=%d, want >= 1", out.Quotas[devRace.Kind+":"+devRace.Digest].Shapes24h)
			}
		}()
		go func(idx int) {
			defer wg.Done()
			<-start
			if _, werr := s.CommitRiskAndHold(ctx, redis.LedgerCommitRequest{
				Owner: owner,
				Now:   at11h,
				Targets: []redis.LedgerCommitTarget{{
					ID:     devRace,
					Signal: ledger.EvidenceSignal{ShapeKeys: []string{fmt.Sprintf("new_%d", idx)}},
				}},
			}); werr != nil {
				errCh <- fmt.Errorf("new writer %d: %w", idx, werr)
			}
		}(i)
		go func(idx int) {
			defer wg.Done()
			<-start
			if _, serr := client.SCard(ctx, raceQ24).Result(); serr != nil {
				errCh <- fmt.Errorf("legacy SCARD %d: %w", idx, serr)
				return
			}
			if aerr := client.SAdd(ctx, raceQ24, fmt.Sprintf("old_%d", idx)).Err(); aerr != nil {
				errCh <- fmt.Errorf("legacy SADD %d: %w", idx, aerr)
			}
		}(i)
	}
	close(start)
	wg.Wait()
	close(errCh)
	for e := range errCh {
		t.Fatal(e)
	}
}

// quotaFixture drives current instances through the Store and older instances
// through the raw commands they issue.
type quotaFixture struct {
	t      *testing.T
	s      *redis.Store
	mr     *miniredis.Miniredis
	client *goredis.Client
	start  time.Time
	now    time.Time
	host   string
	tenant string
	owner  string
	dev    opentivec.Identifier
	params ledger.PolicyParams
}

func newQuotaFixture(t *testing.T, capacity int, opts ...redis.Option) *quotaFixture {
	t.Helper()
	mr := miniredis.RunT(t)
	client := goredis.NewClient(&goredis.Options{Addr: mr.Addr()})
	t.Cleanup(func() { _ = client.Close() })
	start := time.Unix(1800000000, 0).UTC()
	f := &quotaFixture{
		t: t, mr: mr, client: client, start: start, now: start,
		s:    redis.New(client, append([]redis.Option{redis.WithPrefix("dd:")}, opts...)...),
		host: "app.example.com", tenant: "acme",
		owner:  opentivec.Owner("app.example.com", "acme"),
		dev:    opentivec.Identifier{Kind: opentivec.KindDevice, Digest: "d-quota"},
		params: ledger.DefaultPolicyParams(),
	}
	f.params.MaxQuotaMembers = capacity
	mr.SetTime(start)
	return f
}

func (f *quotaFixture) at(d time.Duration) {
	f.t.Helper()
	next := f.start.Add(d)
	f.mr.FastForward(next.Sub(f.now))
	f.mr.SetTime(next)
	f.now = next
}

func (f *quotaFixture) q24() string { return f.s.QuotaKey24h(f.owner, f.dev.Kind, f.dev.Digest) }
func (f *quotaFixture) q10() string { return f.s.QuotaKey10m(f.owner, f.dev.Kind, f.dev.Digest) }

// olderQuotaLua is what instances without per-member expiry run for one member.
const olderQuotaLua = `
if redis.call('SCARD', KEYS[1]) < tonumber(ARGV[2]) then redis.call('SADD', KEYS[1], ARGV[1]) end
redis.call('EXPIRE', KEYS[1], 86400)
if redis.call('HLEN', KEYS[2]) < tonumber(ARGV[2]) then redis.call('HSETNX', KEYS[2], 's|' .. ARGV[1], '1') end
redis.call('EXPIRE', KEYS[2], 600)
return 1`

func (f *quotaFixture) oldWrite(member string) {
	f.t.Helper()
	err := f.client.Eval(f.t.Context(), olderQuotaLua, []string{f.q24(), f.q10()}, member, f.params.MaxQuotaMembers).Err()
	if err != nil {
		f.t.Fatalf("old instance write %s: %v", member, err)
	}
}

func (f *quotaFixture) read(s *redis.Store) ledger.QuotaSnapshot {
	f.t.Helper()
	res, err := s.EvalLookupLedgerPipeline(f.t.Context(), redis.LedgerPipelineRequest{
		Host: f.host, Tenant: f.tenant, IDs: []opentivec.Identifier{f.dev},
		ReadQuotas: true, Params: f.params, Now: f.now,
	})
	if err != nil {
		f.t.Fatalf("read quotas: %v", err)
	}
	return res.Quotas[f.dev.Kind+":"+f.dev.Digest]
}

// write commits member with a CAS on the counts just read.
func (f *quotaFixture) write(member string) {
	f.t.Helper()
	snap := f.read(f.s)
	res, err := f.s.CommitRiskAndHold(f.t.Context(), redis.LedgerCommitRequest{
		Owner: f.owner, Now: f.now, Params: f.params,
		Targets: []redis.LedgerCommitTarget{{
			ID:                  f.dev,
			ExpectedQuotaCounts: &redis.ExpectedQuotaCounts{Shapes24h: snap.Shapes24h, Q10Fields: snap.ShapeFields},
			Signal: ledger.EvidenceSignal{
				ShapeKeys:          []string{member},
				ScopedValueDigests: []ledger.ShapeValueDigest{{Shape: "s", Digest: member}},
			},
		}},
	})
	if err != nil || res.Conflict {
		f.t.Fatalf("write %s: res=%+v err=%v", member, res, err)
	}
}

func (f *quotaFixture) wantShapes(want int) {
	f.t.Helper()
	if got := f.read(f.s).Shapes24h; got != want {
		f.t.Fatalf("Shapes24h at +%v = %d, want %d", f.now.Sub(f.start), got, want)
	}
}

// wantMembers checks the raw set, which is also what older instances see.
func (f *quotaFixture) wantMembers(want ...string) {
	f.t.Helper()
	got, err := f.client.SMembers(f.t.Context(), f.q24()).Result()
	if err != nil {
		f.t.Fatal(err)
	}
	slices.Sort(got)
	if !slices.Equal(got, want) {
		f.t.Fatalf("q24 members at +%v = %v, want %v", f.now.Sub(f.start), got, want)
	}
}

func TestQuota24hMixedVersions(t *testing.T) {
	fixture := func(t *testing.T, capacity int) *quotaFixture {
		return newQuotaFixture(t, capacity, redis.WithClusterHashTags(true))
	}
	t.Run("a member takes one slot whichever version wrote it", func(t *testing.T) {
		f := fixture(t, 2)
		f.write("a")
		f.oldWrite("a")
		f.wantMembers("a")
		f.oldWrite("b")
		f.wantMembers("a", "b")
		f.wantShapes(2)
		f.write("b")
		f.write("a")
		f.wantMembers("a", "b")
	})
	t.Run("an older write keeps every member for one window", func(t *testing.T) {
		for _, refreshed := range []string{"a", "b", "c"} {
			f := fixture(t, 4)
			f.write("a")
			f.at(6 * time.Hour)
			f.write("b")
			f.at(12 * time.Hour)
			f.oldWrite(refreshed)
			want := 2
			if refreshed == "c" {
				want = 3
			}
			f.at(25 * time.Hour)
			f.wantShapes(want)
			f.write("d")
			f.wantShapes(want + 1)
			f.at(36*time.Hour - time.Millisecond)
			f.wantShapes(want + 1)
			f.at(36 * time.Hour)
			f.wantShapes(1)
			f.write("e")
			f.wantMembers("d", "e")
		}
	})
	t.Run("an older write in the same millisecond keeps every member", func(t *testing.T) {
		f := fixture(t, 3)
		f.write("a")
		f.at(12 * time.Hour)
		f.write("b")
		f.oldWrite("a")
		f.at(25 * time.Hour)
		f.wantShapes(2)
		f.write("c")
		f.wantMembers("a", "b", "c")
		f.at(36 * time.Hour)
		f.wantShapes(1)
	})
	t.Run("current writes in the same millisecond still expire on their own", func(t *testing.T) {
		f := fixture(t, 3)
		f.write("a")
		f.at(12 * time.Hour)
		f.write("b")
		f.write("b")
		f.at(25 * time.Hour)
		f.wantShapes(1)
		f.write("c")
		f.wantMembers("b", "c")
	})
	t.Run("members expire on their own once older writes stop", func(t *testing.T) {
		f := fixture(t, 3)
		f.write("a")
		f.at(time.Hour)
		f.oldWrite("b")
		f.at(2 * time.Hour)
		f.write("a")
		f.at(25 * time.Hour)
		f.wantShapes(1)
		f.write("c")
		f.wantMembers("a", "c")
		f.at(26 * time.Hour)
		f.wantShapes(1)
	})
	t.Run("an older write recreates an expired set", func(t *testing.T) {
		f := fixture(t, 3)
		f.write("a")
		f.write("b")
		f.at(30 * time.Hour)
		f.wantShapes(0)
		f.oldWrite("a")
		f.wantShapes(1)
		f.write("c")
		f.wantMembers("a", "c")
	})
	t.Run("a lost index keeps the members", func(t *testing.T) {
		f := fixture(t, 3)
		f.write("a")
		f.write("b")
		for _, key := range f.mr.Keys() {
			if strings.Contains(key, "q24t") {
				f.mr.Del(key)
			}
		}
		f.wantShapes(2)
		f.write("c")
		f.wantMembers("a", "b", "c")
	})
}

// late runs commit as a request made at the current time that reaches Redis after delay.
func (f *quotaFixture) late(delay time.Duration, commit func(*quotaFixture)) {
	f.t.Helper()
	request := *f
	f.at(f.now.Sub(f.start) + delay)
	commit(&request)
}

func TestQuota24hDelayedCommitKeepsRequestTime(t *testing.T) {
	f := newQuotaFixture(t, 2, redis.WithClusterHashTags(true))
	f.late(500*time.Millisecond, func(r *quotaFixture) { r.write("a") })
	f.at(12 * time.Hour)
	f.write("b")
	f.at(24*time.Hour - time.Millisecond)
	f.wantShapes(2)
	f.at(24 * time.Hour)
	f.wantShapes(1)
	f.write("c")
	f.wantMembers("b", "c")
}

func TestLegacyQuotaDelayedMigrationKeepsExpiry(t *testing.T) {
	f := newQuotaFixture(t, 2, redis.WithClusterHashTags(true))
	f.oldWrite("a")
	f.mr.SetTTL(f.q24(), 1500*time.Millisecond)
	f.mr.SetTTL(f.q10(), 1500*time.Millisecond)
	f.late(500*time.Millisecond, func(r *quotaFixture) { r.write("b") })
	for _, step := range []struct {
		at   time.Duration
		want int
	}{{1200 * time.Millisecond, 2}, {1499 * time.Millisecond, 2}, {1500 * time.Millisecond, 1}} {
		f.at(step.at)
		snap := f.read(f.s)
		if snap.Shapes24h != step.want || len(snap.ScopedValues10m["s"]) != step.want {
			t.Fatalf("quotas at +%v = %+v, want %d active in both windows", step.at, snap, step.want)
		}
	}
}

func TestLegacyQuotaMigrationWithRequestClockAhead(t *testing.T) {
	f := newQuotaFixture(t, 2, redis.WithClusterHashTags(true))
	f.oldWrite("a")
	f.now = f.now.Add(time.Hour) // the instance's clock runs an hour fast
	f.write("b")
	f.mr.FastForward(23*time.Hour + 30*time.Minute)
	f.now = f.now.Add(23*time.Hour + 30*time.Minute)
	f.wantShapes(2)
}

func TestQuota24hIndexSharesSlot(t *testing.T) {
	for _, tagged := range []bool{false, true} {
		f := newQuotaFixture(t, 2, redis.WithClusterHashTags(tagged))
		f.write("a")
		keys := slices.DeleteFunc(f.mr.Keys(), func(k string) bool { return !strings.Contains(k, "q24") })
		if len(keys) != 2 || redisHashSlot(keys[0]) != redisHashSlot(keys[1]) {
			t.Fatalf("tagged=%v: q24 keys %v, want two in one slot", tagged, keys)
		}
	}
}

func TestLegacyQuotaMigrationKeepsMillisecondExpiry(t *testing.T) {
	// The outcome must not depend on where in a wall-clock second the write lands.
	for _, offset := range []time.Duration{0, 300 * time.Millisecond, 999 * time.Millisecond} {
		t.Run(offset.String(), func(t *testing.T) {
			f := newQuotaFixture(t, 2, redis.WithClusterHashTags(true))
			f.at(offset)
			f.oldWrite("a")
			f.mr.SetTTL(f.q24(), 400*time.Millisecond)
			f.mr.SetTTL(f.q10(), 400*time.Millisecond)
			f.write("b")

			want := func(n int) {
				t.Helper()
				snap := f.read(f.s)
				if snap.Shapes24h != n || len(snap.ScopedValues10m["s"]) != n {
					t.Fatalf("quotas at +%v = %+v, want %d active in both windows", f.now.Sub(f.start), snap, n)
				}
			}
			f.at(offset + 399*time.Millisecond)
			want(2)
			f.at(offset + 400*time.Millisecond)
			want(1)
			f.at(offset + 600*time.Millisecond)
			want(1)
			f.write("c")
			want(2)
			f.wantMembers("b", "c")
			vals := f.read(f.s).ScopedValues10m["s"]
			if _, ok := vals["a"]; ok {
				t.Fatalf("expired q10 member still present: %v", vals)
			}
		})
	}
}

func TestQuota24hExpiredMemberWrittenAgain(t *testing.T) {
	f := newQuotaFixture(t, 2, redis.WithClusterHashTags(true))
	f.write("a")
	f.at(12 * time.Hour)
	f.write("b")
	f.at(25 * time.Hour)
	f.wantShapes(1)
	f.write("a")
	f.wantMembers("a", "b")
	f.wantShapes(2)
	f.at(36 * time.Hour)
	f.wantShapes(1)
	f.at(49 * time.Hour)
	f.wantShapes(0)
}

// quotaModel is the intended behavior of one quota: member -> last seen.
type quotaModel struct {
	window time.Duration
	seen   map[string]time.Time
}

func (m *quotaModel) active(now time.Time) []string {
	maps.DeleteFunc(m.seen, func(_ string, at time.Time) bool { return now.Sub(at) >= m.window })
	return slices.Sorted(maps.Keys(m.seen))
}

func (m *quotaModel) write(member string, now time.Time, capacity int) {
	active := m.active(now)
	if slices.Contains(active, member) || len(active) < capacity {
		m.seen[member] = now
	}
}

func TestQuotaMatchesModel(t *testing.T) {
	const capacity = 3
	for seed := range uint64(10) {
		// Steps are sized so that members of either window often expire between writes.
		for _, step := range []time.Duration{10 * time.Hour, 4 * time.Minute} {
			t.Run(fmt.Sprintf("seed=%d/step=%v", seed, step), func(t *testing.T) {
				rng := rand.New(rand.NewPCG(seed, 0))
				f := newQuotaFixture(t, capacity, redis.WithClusterHashTags(true))
				q24 := &quotaModel{window: 24 * time.Hour, seen: map[string]time.Time{}}
				q10 := &quotaModel{window: 10 * time.Minute, seen: map[string]time.Time{}}
				check := func() {
					t.Helper()
					f.wantShapes(len(q24.active(f.now)))
					got := slices.Sorted(maps.Keys(f.read(f.s).ScopedValues10m["s"]))
					if want := q10.active(f.now); !slices.Equal(got, want) {
						t.Fatalf("q10 members at +%v = %v, want %v", f.now.Sub(f.start), got, want)
					}
				}
				for range 60 {
					f.at(f.now.Sub(f.start) + time.Duration(rng.Int64N(int64(step))).Truncate(time.Millisecond))
					check()
					member := string(rune('a' + rng.IntN(5)))
					f.write(member)
					q24.write(member, f.now, capacity)
					q10.write(member, f.now, capacity)
					check()
					f.wantMembers(q24.active(f.now)...)
				}
			})
		}
	}
}

// oldWrite is a write by an older instance: it counts expired members that are
// still stored, and refreshes the whole set.
func (m *quotaModel) oldWrite(member string, now time.Time, capacity int) {
	stored := maps.Clone(m.seen)
	if len(m.active(now)) == 0 {
		stored = map[string]time.Time{}
	}
	if len(stored) < capacity {
		stored[member] = now
	}
	for name := range stored {
		stored[name] = now
	}
	m.seen = stored
}

func (m *quotaModel) count(now time.Time) int {
	n := 0
	for _, at := range m.seen {
		if now.Sub(at) < m.window {
			n++
		}
	}
	return n
}

func TestQuota24hMixedVersionsMatchModel(t *testing.T) {
	const capacity = 3
	for seed := range uint64(10) {
		t.Run(fmt.Sprintf("seed=%d", seed), func(t *testing.T) {
			rng := rand.New(rand.NewPCG(seed, 1))
			f := newQuotaFixture(t, capacity, redis.WithClusterHashTags(true))
			m := &quotaModel{window: 24 * time.Hour, seen: map[string]time.Time{}}
			for i := range 80 {
				// Often stay in the same millisecond, or move by just one.
				var step time.Duration
				switch rng.IntN(4) {
				case 0:
				case 1:
					step = time.Millisecond
				default:
					step = time.Duration(rng.Int64N(int64(14 * time.Hour))).Truncate(time.Millisecond)
				}
				f.at(f.now.Sub(f.start) + step)
				f.wantShapes(m.count(f.now))
				member := string(rune('a' + rng.IntN(5)))
				// Alternate mixed and current-only periods.
				if i/20%2 == 0 && rng.IntN(3) == 0 {
					f.oldWrite(member)
					m.oldWrite(member, f.now, capacity)
				} else {
					f.write(member)
					m.write(member, f.now, capacity)
				}
				f.wantShapes(m.count(f.now))
				f.wantMembers(slices.Sorted(maps.Keys(m.seen))...)
			}
		})
	}
}

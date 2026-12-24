package redis_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"testing"
	"time"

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
	runScenario := func(t *testing.T, params ledger.PolicyParams, steps []struct {
		offsetSec int64
		trust     float64
		deduction float64
		sig       ledger.EvidenceSignal
	}) {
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

			luaResList, err := s.CommitRiskAndHold(ctx, redis.LedgerCommitRequest{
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
			if err != nil || len(luaResList) != 1 {
				t.Fatalf("step %d: CommitRiskAndHold err=%v len=%d", i, err, len(luaResList))
			}
			lr := luaResList[0]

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

			// Verify persisted hash validity and hold key cleanup at level 0.
			pKey := s.ProfileKey(owner, id.Kind, id.Digest)
			if mr.Exists(pKey) {
				fields := make(map[string]string)
				for _, k := range mustHKeys(t, mr, pKey) {
					fields[k] = mr.HGet(pKey, k)
				}
				if !ledger.ValidProfileFields(fields) {
					t.Fatalf("step %d: persisted profile failed ValidProfileFields: %v", i, fields)
				}
			}
			hKey := s.HoldKey(owner, site, id.Kind, id.Digest)
			if goHold.Level == 0 && mr.Exists(hKey) {
				t.Fatalf("step %d: expected hold key deleted at level 0", i)
			}
		}
	}

	t.Run("default_policy_full_lifecycle", func(t *testing.T) {
		runScenario(t, ledger.DefaultPolicyParams(), []struct {
			offsetSec int64
			trust     float64
			deduction float64
			sig       ledger.EvidenceSignal
		}{
			// Below NetResidualMin (15 < 20): no accumulation.
			{0, 10, 10, ledger.EvidenceSignal{RiskScore: 25, AccumulateRisk: true, RiskDedupKey: "k0"}},
			// Accumulate low trust (alpha=0.8), residual=45 -> R=36, freeze +3600s.
			{10, 10, 5, ledger.EvidenceSignal{RiskScore: 50, Level: ledger.LevelE2, AccumulateRisk: true, RiskDedupKey: "k1"}},
			// Repeat dedup key inside 24h -> skipped, still frozen at 36.
			{100, 10, 5, ledger.EvidenceSignal{RiskScore: 60, Level: ledger.LevelE2, AccumulateRisk: true, RiskDedupKey: "k1"}},
			// New shape during freeze, high trust (alpha=0.5), residual=40 -> R=36+20=56, net=51 -> hold level 1!
			{500, 50, 5, ledger.EvidenceSignal{RiskScore: 45, Level: ledger.LevelE2, AccumulateRisk: true, RiskDedupKey: "k2"}},
			// High trust accumulation pushes past 60 (into high-risk half-life 21600s) and hold level 2 (>=70).
			{600, 50, 0, ledger.EvidenceSignal{RiskScore: 40, Level: ledger.LevelE2, AccumulateRisk: true, RiskDedupKey: "k3"}},
			// Still frozen until 600+3600=4200 -> decays after 4200 with high half-life 21600s.
			{4200 + 3600, 50, 0, ledger.EvidenceSignal{RiskScore: 0, AccumulateRisk: false}},
			// Non-accumulating weak signal after 6h more decay -> drops below level 2 exit (65), starts below timer.
			{4200 + 18000, 50, 0, ledger.EvidenceSignal{RiskScore: 15, AccumulateRisk: false}},
			// 599s later: still level 2.
			{4200 + 18599, 50, 0, ledger.EvidenceSignal{RiskScore: 0, AccumulateRisk: false}},
			// 600s later: steps down to level 1.
			{4200 + 18600, 50, 0, ledger.EvidenceSignal{RiskScore: 0, AccumulateRisk: false}},
			// HardBlock overrides dedup key and jumps directly to level 3 (R=100).
			{4200 + 19000, 80, 10, ledger.EvidenceSignal{HardBlock: true, Level: ledger.LevelE3, RiskDedupKey: "k1"}},
			// After 24h+1s, risk_keys window resets and k1 can accumulate again.
			{90000, 10, 0, ledger.EvidenceSignal{RiskScore: 30, Level: ledger.LevelE1, AccumulateRisk: true, RiskDedupKey: "k1"}},
			// Long silence decays risk near zero; step down 3->2->1->0 across cooldowns.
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
		p.UseNetResidual = false
		p.NetResidualMin = 10
		p.MaxRiskKeys = 3
		p.RiskKeyWindow = 3600 * time.Second
		p.HoldEntryThresholds = [3]float64{30, 55, 80}
		p.HoldExitThresholds = [3]float64{25, 45, 70}
		p.HoldCooldown = 120 * time.Second

		runScenario(t, p, []struct {
			offsetSec int64
			trust     float64
			deduction float64
			sig       ledger.EvidenceSignal
		}{
			{0, 10, 20, ledger.EvidenceSignal{RiskScore: 15, AccumulateRisk: true, RiskDedupKey: "a"}},
			{10, 10, 0, ledger.EvidenceSignal{RiskScore: 25, AccumulateRisk: true, RiskDedupKey: "b"}},
			{20, 10, 0, ledger.EvidenceSignal{RiskScore: 25, AccumulateRisk: true, RiskDedupKey: "c"}},
			// 4th key evicts "a" from 3-slot window.
			{30, 10, 0, ledger.EvidenceSignal{RiskScore: 20, AccumulateRisk: true, RiskDedupKey: "d"}},
			// "a" is no longer in window -> accumulates again!
			{40, 10, 0, ledger.EvidenceSignal{RiskScore: 15, AccumulateRisk: true, RiskDedupKey: "a"}},
			// "d" is still in window -> deduplicated!
			{50, 10, 0, ledger.EvidenceSignal{RiskScore: 15, AccumulateRisk: true, RiskDedupKey: "d"}},
			// Decay and cooldown step-down with custom 120s cooldown.
			{5000, 10, 0, ledger.EvidenceSignal{}},
			{5120, 10, 0, ledger.EvidenceSignal{}},
		})
	})
}

func TestCommitRiskAndHoldPreChecksQuotasAndAtomicity(t *testing.T) {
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

	// Clear breaker: commit succeeds and writes profile + Q24 + Q10 + QS (with SlowDedupMember) + Hold.
	mr.HDel("guard:breaker", site)
	res, err := s.CommitRiskAndHold(ctx, redis.LedgerCommitRequest{
		Owner:     owner,
		SiteScope: site,
		Now:       now,
		PreCheckKeys: []redis.PreCheckKey{
			{Key: "guard:breaker", Op: redis.PreCheckHashFieldAbsent, Field: site},
			{Key: "guard:win", Op: redis.PreCheckStringEquals, Expected: "snap-v1"},
			{Key: "guard:epoch", Op: redis.PreCheckKeyPrefix, Expected: "full:"},
		},
		Targets: []redis.LedgerCommitTarget{{
			ID:         id,
			TrustScore: 10,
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
	if err != nil || len(res) != 1 || res[0].NewRisk != 60.0 || res[0].HoldLevel != 1 {
		t.Fatalf("commit with prechecks: res=%+v err=%v", res, err)
	}

	// Re-submitting same SlowDedupMember updates score without increasing ZSET cardinality.
	_, err = s.CommitRiskAndHold(ctx, redis.LedgerCommitRequest{
		Owner: owner,
		Now:   now.Add(time.Minute),
		Targets: []redis.LedgerCommitTarget{{
			ID: id,
			Signal: ledger.EvidenceSignal{
				SlowLedger:      true,
				SlowDedupMember: "weak:form-a",
			},
		}},
	})
	if err != nil {
		t.Fatalf("second slow dedup commit: %v", err)
	}
	members, err := mr.ZMembers(s.SlowLedgerKey(owner, id.Kind, id.Digest))
	if err != nil || len(members) != 1 || members[0] != "weak:form-a" {
		t.Fatalf("expected deduplicated slow member, got %v (err=%v)", members, err)
	}

	// Corrupted hold state aborts atomically without writing profile or quota.
	id2 := opentivec.Identifier{Kind: opentivec.KindSubject, Digest: "u2"}
	mr.HSet(s.HoldKey(owner, site, id2.Kind, id2.Digest), "level", "9")
	_, err = s.CommitRiskAndHold(ctx, redis.LedgerCommitRequest{
		Owner:     owner,
		SiteScope: site,
		Now:       now,
		Targets: []redis.LedgerCommitTarget{{
			ID:     id2,
			Signal: ledger.EvidenceSignal{RiskScore: 80, AccumulateRisk: true, ShapeKeys: []string{"s9"}},
		}},
	})
	if !errors.Is(err, redis.ErrHoldStateInvalid) {
		t.Fatalf("expected ErrHoldStateInvalid, got %v", err)
	}
	if mr.Exists(s.ProfileKey(owner, id2.Kind, id2.Digest)) || mr.Exists(s.QuotaKey24h(owner, id2.Kind, id2.Digest)) {
		t.Fatal("invalid hold must abort all writes")
	}

	// WRONGTYPE on quota key aborts atomically before writing profile.
	id3 := opentivec.Identifier{Kind: opentivec.KindDevice, Digest: "d3"}
	mr.Set(s.QuotaKey24h(owner, id3.Kind, id3.Digest), "not-a-set")
	_, err = s.CommitRiskAndHold(ctx, redis.LedgerCommitRequest{
		Owner:     owner,
		SiteScope: site,
		Now:       now,
		Targets: []redis.LedgerCommitTarget{{
			ID:     id3,
			Signal: ledger.EvidenceSignal{RiskScore: 80, AccumulateRisk: true, ShapeKeys: []string{"s9"}},
		}},
	})
	if err == nil {
		t.Fatal("expected WRONGTYPE error")
	}
	if mr.Exists(s.ProfileKey(owner, id3.Kind, id3.Digest)) {
		t.Fatal("WRONGTYPE must abort profile writes")
	}
}

func TestIsolatedBanLifecycleIdempotencyAndNoResurrection(t *testing.T) {
	for _, hashTags := range []bool{true, false} {
		name := fmt.Sprintf("hashTags=%v", hashTags)
		t.Run(name, func(t *testing.T) {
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

			// Link device <-> subject to prove isolated ban never spreads along links.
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

			// Stale revision rejected.
			if _, err := s.PutIsolatedBan(ctx, redis.IsolatedBanRequest{
				Host: host, Tenant: tenant, SiteScope: site, ID: dev,
				Revision: "1800000000:2", UseEpochKey: true, EpochPrefix: "full:",
				MinRisk: 85, RequireHoldLevel: 3, PreCheckKeys: pre, Now: now,
			}); !errors.Is(err, redis.ErrIsolatedBanRejected) {
				t.Fatalf("stale revision: expected ErrIsolatedBanRejected, got %v", err)
			}

			// Create isolated ban on committed revision 1800000000:3.
			hit, err := s.PutIsolatedBan(ctx, redis.IsolatedBanRequest{
				Host: host, Tenant: tenant, SiteScope: site, ID: dev,
				Revision: "1800000000:3", UseEpochKey: true, EpochPrefix: "full:",
				MinRisk: 85, RequireHoldLevel: 3, PreCheckKeys: pre, Now: now,
			})
			if err != nil || hit.Entity == "" || hit.Source != "entity_scoring" || hit.Left != 15*time.Minute {
				t.Fatalf("PutIsolatedBan create: hit=%+v err=%v", hit, err)
			}

			// Verify entity hash and NO generic ban:id pointer created (no co-occurrence pollution).
			var ids []opentivec.Identifier
			if err := json.Unmarshal([]byte(mr.HGet(s.EntityKey(hit.Entity), "ids")), &ids); err != nil || len(ids) != 1 || ids[0].Digest != dev.Digest {
				t.Fatalf("unexpected entity ids: %+v err=%v", ids, err)
			}
			if mr.Exists(s.IDKey(host, dev)) || mr.Exists(s.IDKey(host, subj)) {
				t.Fatal("isolated ban must never write generic ban:id pointers")
			}
			genericHits, _, err := s.LookupBans(ctx, host, tenant, []opentivec.Identifier{dev, subj}, now)
			if err != nil || len(genericHits) != 0 {
				t.Fatalf("generic LookupBans must not see isolated ban: %+v err=%v", genericHits, err)
			}

			// Idempotent repeat does NOT extend deadline and returns same entity.
			mr.FastForward(2 * time.Minute)
			again, err := s.PutIsolatedBan(ctx, redis.IsolatedBanRequest{
				Host: host, Tenant: tenant, SiteScope: site, ID: dev,
				Revision: "1800000000:3", UseEpochKey: true, EpochPrefix: "full:",
				PreCheckKeys: pre, Now: now.Add(2 * time.Minute),
			})
			if err != nil || again.Entity != hit.Entity || again.Left != 13*time.Minute {
				t.Fatalf("idempotent PutIsolatedBan: got %+v err=%v", again, err)
			}

			// IsIsolatedBanned returns active hit for dev, empty for linked subj.
			chk, err := s.IsIsolatedBanned(ctx, redis.IsolatedBanQuery{
				Host: host, Tenant: tenant, SiteScope: site, ID: dev,
				UseEpochKey: true, EpochPrefix: "full:", PreCheckKeys: pre, Now: now.Add(2 * time.Minute),
			})
			if err != nil || chk.Entity != hit.Entity || chk.Left != 13*time.Minute {
				t.Fatalf("IsIsolatedBanned dev: got %+v err=%v", chk, err)
			}
			chkSubj, err := s.IsIsolatedBanned(ctx, redis.IsolatedBanQuery{
				Host: host, Tenant: tenant, SiteScope: site, ID: subj,
				UseEpochKey: true, EpochPrefix: "full:", PreCheckKeys: pre, Now: now.Add(2 * time.Minute),
			})
			if err != nil || chkSubj.Entity != "" {
				t.Fatalf("linked subject must not inherit isolated ban: got %+v err=%v", chkSubj, err)
			}

			// LiftIsolatedBan clears ban:e, hold, writes scored-lift, and keeps consumed revision.
			if err := s.LiftIsolatedBan(ctx, redis.IsolatedBanLiftRequest{
				Host: host, Tenant: tenant, SiteScope: site, ID: dev,
				LiftTTL: 5 * time.Minute, Now: now.Add(3 * time.Minute),
			}); err != nil {
				t.Fatalf("LiftIsolatedBan: %v", err)
			}
			if mr.Exists(s.EntityKey(hit.Entity)) || mr.Exists(s.HoldKey(owner, site, dev.Kind, dev.Digest)) {
				t.Fatal("lift must delete entity hash and hold key")
			}

			// After scored-lift expires, old revision 1800000000:3 MUST NOT resurrect the ban!
			mr.FastForward(6 * time.Minute)
			resurrect, err := s.PutIsolatedBan(ctx, redis.IsolatedBanRequest{
				Host: host, Tenant: tenant, SiteScope: site, ID: dev,
				Revision: "1800000000:3", UseEpochKey: true, EpochPrefix: "full:",
				PreCheckKeys: pre, Now: now.Add(9 * time.Minute),
			})
			if err != nil || resurrect.Entity != "" {
				t.Fatalf("lifted revision must not resurrect ban: hit=%+v err=%v", resurrect, err)
			}

			// Fresh revision 1800000600:4 CAN create a new isolated ban once hold is back to 3.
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

			// Epoch bump invalidates active isolated ban immediately.
			mr.Set(s.BanEpochKey(), "full:2")
			afterEpoch, err := s.IsIsolatedBanned(ctx, redis.IsolatedBanQuery{
				Host: host, Tenant: tenant, SiteScope: site, ID: dev,
				UseEpochKey: true, EpochPrefix: "full:", PreCheckKeys: pre, Now: now.Add(11 * time.Minute),
			})
			if err != nil || afterEpoch.Entity != "" {
				t.Fatalf("epoch change must invalidate old ban: hit=%+v err=%v", afterEpoch, err)
			}

			// Restore epoch and verify CreatedAfterMs cutoff and generic releaseKey suppression.
			mr.Set(s.BanEpochKey(), "full:1")
			afterCutoff, err := s.IsIsolatedBanned(ctx, redis.IsolatedBanQuery{
				Host: host, Tenant: tenant, SiteScope: site, ID: dev,
				UseEpochKey: true, EpochPrefix: "full:", CreatedAfterMs: now.Add(10 * time.Minute).UnixMilli(),
				PreCheckKeys: pre, Now: now.Add(11 * time.Minute),
			})
			if err != nil || afterCutoff.Entity != "" {
				t.Fatalf("CreatedAfterMs cutoff must suppress older ban: hit=%+v err=%v", afterCutoff, err)
			}

			mr.Set(s.ReleaseKey(host, dev), "1")
			afterRelease, err := s.IsIsolatedBanned(ctx, redis.IsolatedBanQuery{
				Host: host, Tenant: tenant, SiteScope: site, ID: dev,
				UseEpochKey: true, EpochPrefix: "full:", PreCheckKeys: pre, Now: now.Add(11 * time.Minute),
			})
			if err != nil || afterRelease.Entity != "" {
				t.Fatalf("releaseKey must suppress isolated ban: hit=%+v err=%v", afterRelease, err)
			}
			if mr.Exists(s.HoldKey(owner, site, dev.Kind, dev.Digest)) {
				t.Fatal("releaseKey suppression must clear hold key")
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

	// Seed active ban on dev, release mark on subj, profile/hold/quota on dev, probation on dev, extra hook key.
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
	devKey := dev.Kind + ":" + dev.Digest
	if res.Profiles[devKey] == nil || res.Profiles[devKey].Risk != 56.0 {
		t.Fatalf("unexpected profile: %+v", res.Profiles[devKey])
	}
	if res.Holds[devKey].Level != 1 {
		t.Fatalf("unexpected hold: %+v", res.Holds[devKey])
	}
	if res.Quotas[devKey].Shapes24h != 2 || res.Quotas[devKey].Slow24h != 1 || res.Quotas[devKey].Slow7d != 1 {
		t.Fatalf("unexpected quota snapshot: %+v", res.Quotas[devKey])
	}
	if _, ok := res.Probations[dev.Digest]["tok-rec"]; !ok {
		t.Fatalf("expected probation entry for dev, got %+v", res.Probations)
	}
	// SharedIP must skip IP ledger reads.
	if _, ok := res.Profiles[ip.Kind+":"+ip.Digest]; ok {
		t.Fatal("shared IP must be skipped from ledger reads")
	}
	// Link write must have landed.
	linked, err := s.Linked(ctx, owner, []opentivec.Identifier{dev}, nil, now.Add(time.Minute))
	if err != nil || len(linked) != 1 || linked[0].Digest != subj.Digest {
		t.Fatalf("expected link written in pipeline, got %+v err=%v", linked, err)
	}

	// Corrupt profile key with WRONGTYPE: must return ErrScoringRead while preserving Hits & ReleasedMs!
	mr.Del(s.ProfileKey(owner, dev.Kind, dev.Digest))
	mr.Set(s.ProfileKey(owner, dev.Kind, dev.Digest), "corrupted-string")

	degraded, err := s.EvalLookupLedgerPipeline(ctx, redis.LedgerPipelineRequest{
		Host:          host,
		Tenant:        tenant,
		SiteScope:     site,
		IDs:           []opentivec.Identifier{dev, subj},
		ReadProfiles:  true,
		ReadProbation: true,
		ReadHolds:     true,
		ReadQuotas:    true,
		Now:           now.Add(2 * time.Minute),
	})
	if !errors.Is(err, redis.ErrScoringRead) || !errors.Is(degraded.ScoringErr, redis.ErrScoringRead) {
		t.Fatalf("expected ErrScoringRead, got err=%v scoringErr=%v", err, degraded.ScoringErr)
	}
	if !degraded.LinksOK || len(degraded.Hits) != 1 || degraded.Hits[0].Entity != banID || degraded.ReleasedMs != 1799999500000 {
		t.Fatalf("scoring key error must never break ban hits or release mark: %+v", degraded)
	}
	if degraded.Profiles != nil || degraded.RawProfiles != nil || degraded.Holds != nil || degraded.Quotas != nil || degraded.Probations != nil {
		t.Fatalf("incomplete scoring snapshot must be cleared on ErrScoringRead: %+v", degraded)
	}

	// Invalid profile field values (e.g. risk=999) also trigger ErrScoringRead without losing ban hits.
	mr.Del(s.ProfileKey(owner, dev.Kind, dev.Digest))
	mr.HSet(s.ProfileKey(owner, dev.Kind, dev.Digest), "v", "1", "risk", "999")
	invalidProf, err := s.EvalLookupLedgerPipeline(ctx, redis.LedgerPipelineRequest{
		Host:         host,
		Tenant:       tenant,
		IDs:          []opentivec.Identifier{dev, subj},
		ReadProfiles: true,
		Now:          now.Add(2 * time.Minute),
	})
	if !errors.Is(err, redis.ErrScoringRead) || len(invalidProf.Hits) != 1 || invalidProf.Profiles != nil {
		t.Fatalf("invalid profile fields must yield ErrScoringRead while keeping hits: %+v err=%v", invalidProf, err)
	}

	// Corrupt each remaining optional ledger key type (hold, q24, q10, qs, probation): all isolate as ErrScoringRead.
	mr.HSet(s.ProfileKey(owner, dev.Kind, dev.Digest), "v", "1", "risk", "10.00")
	for name, corruptKey := range map[string]string{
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
				Host:          host,
				Tenant:        tenant,
				SiteScope:     site,
				IDs:           []opentivec.Identifier{dev, subj},
				ReadProfiles:  true,
				ReadProbation: true,
				ReadHolds:     true,
				ReadQuotas:    true,
				Now:           now.Add(2 * time.Minute),
			})
			if !errors.Is(err, redis.ErrScoringRead) || len(out.Hits) != 1 || out.Hits[0].Entity != banID || out.ReleasedMs != 1799999500000 {
				t.Fatalf("%s WRONGTYPE: expected ErrScoringRead with intact ban hit, got out=%+v err=%v", name, out, err)
			}
			if out.Profiles != nil || out.Holds != nil || out.Quotas != nil || out.Probations != nil {
				t.Fatalf("%s WRONGTYPE: expected cleared ledger maps, got %+v", name, out)
			}
		})
	}

	// Nil client returns ErrStoreUnavailable across all new ledger methods.
	nilStore := redis.New(nil)
	if _, err := nilStore.CommitRiskAndHold(ctx, redis.LedgerCommitRequest{Owner: owner}); !errors.Is(err, opentivec.ErrStoreUnavailable) {
		t.Fatalf("nil CommitRiskAndHold: %v", err)
	}
	if _, err := nilStore.PutIsolatedBan(ctx, redis.IsolatedBanRequest{Host: host, ID: dev}); !errors.Is(err, opentivec.ErrStoreUnavailable) {
		t.Fatalf("nil PutIsolatedBan: %v", err)
	}
	if _, err := nilStore.IsIsolatedBanned(ctx, redis.IsolatedBanQuery{Host: host, ID: dev}); !errors.Is(err, opentivec.ErrStoreUnavailable) {
		t.Fatalf("nil IsIsolatedBanned: %v", err)
	}
	if err := nilStore.LiftIsolatedBan(ctx, redis.IsolatedBanLiftRequest{Host: host, ID: dev}); !errors.Is(err, opentivec.ErrStoreUnavailable) {
		t.Fatalf("nil LiftIsolatedBan: %v", err)
	}
	if _, err := nilStore.EvalLookupLedgerPipeline(ctx, redis.LedgerPipelineRequest{Host: host}); !errors.Is(err, opentivec.ErrStoreUnavailable) {
		t.Fatalf("nil EvalLookupLedgerPipeline: %v", err)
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

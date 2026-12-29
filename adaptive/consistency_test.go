package adaptive_test

import (
	"encoding/json"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/yaklang/opentivec"
	"github.com/yaklang/opentivec/adaptive"
	"github.com/yaklang/opentivec/fingerprint"
	"github.com/yaklang/opentivec/infer"
	"github.com/yaklang/opentivec/store/memory"
	"github.com/yaklang/opentivec/telemetry"
	"github.com/yaklang/opentivec/train"
)

var riskEpoch = time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)

func riskDecision(id, device, subject string, at time.Duration) telemetry.Event {
	d := &telemetry.DecisionEvent{DeviceDigest: device, Allowed: true}
	if subject != "" {
		d.Identifiers = []telemetry.DigestRef{{Kind: "subject", Digest: subject}}
	}
	return telemetry.Event{ID: id, Owner: "site", Time: riskEpoch.Add(at), Kind: telemetry.KindDecision, Decision: d}
}

func riskBan(id, kind, digest string, at time.Duration) telemetry.Event {
	return telemetry.Event{ID: id, Owner: "site", Time: riskEpoch.Add(at), Kind: telemetry.KindBan,
		Ban: &telemetry.BanEvent{EntityID: id, Scope: "site", Identifiers: []telemetry.DigestRef{{Kind: kind, Digest: digest}}}}
}

func riskLearner(t *testing.T, cfg adaptive.Config, from *adaptive.Learner) *adaptive.Learner {
	t.Helper()
	var l *adaptive.Learner
	var err error
	if from == nil {
		l, err = adaptive.New(cfg)
	} else {
		data, marshalErr := from.MarshalCheckpoint()
		if marshalErr != nil {
			t.Fatal(marshalErr)
		}
		l, err = adaptive.UnmarshalCheckpoint(data, cfg)
	}
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	return l
}

func rollingRiskDataset(l *adaptive.Learner, at time.Duration) *train.RiskDataset {
	now := riskEpoch.Add(at)
	_, events := l.ExportWindowEvents(now)
	return train.BuildRiskDataset(events, l.ExportRiskDatasetOptions(now))
}

func TestPartialOverlapTriggerOwnership(t *testing.T) {
	// The 32 subject bans precede the device ban in event time. Only the
	// device ban can consume the 33rd most recent decision. The oldest
	// decision belongs to a subsequent confirmed false positive.
	events := []telemetry.Event{
		riskDecision("corrected", "d", "z", 0),
		riskDecision("only-device", "d", "", time.Second),
	}
	var narrow []telemetry.Event
	for i := range 32 {
		events = append(events, riskDecision(fmt.Sprint("recent", i), "d", "s", time.Duration(i+2)*time.Second))
		narrow = append(narrow, riskBan(fmt.Sprint("subject", i), "subject", "s", time.Duration(i+61)*time.Second))
	}
	wide := riskBan("wide", "device", "d", 93*time.Second)
	tail := []telemetry.Event{
		riskBan("last", "subject", "z", 94*time.Second),
		{ID: "correction", Owner: "site", Time: riskEpoch.Add(95 * time.Second), Kind: telemetry.KindLift,
			Lift: &telemetry.LiftEvent{Scope: "site", EntityID: "last", FalsePositive: true}},
	}
	cfg := adaptive.Config{}
	raw := slices.Concat(events, narrow, []telemetry.Event{wide}, tail)
	l := riskLearner(t, cfg, nil)
	for _, ev := range append(events, wide) {
		l.Ingest(ev, "")
	}
	resumed := riskLearner(t, cfg, l)
	for _, ev := range slices.Concat(narrow, tail) {
		l.Ingest(ev, "")
		resumed.Ingest(ev, "")
	}
	for _, age := range []time.Duration{time.Hour, 49 * time.Hour} {
		want := train.BuildRiskDataset(raw, adaptive.RiskDatasetOptionsForConfig(riskEpoch.Add(age), cfg, nil))
		if want.Positives != 33 || want.FalsePositiveLifts != 1 {
			t.Fatalf("unexpected offline counts at %v", age)
		}
		assertExactRiskDatasetParity(t, 0, "out of order", want, rollingRiskDataset(l, age))
		assertExactRiskDatasetParity(t, 0, "checkpoint", want, rollingRiskDataset(resumed, age))
	}
	// If the raw ring overflows, the device ban must never take the
	// corrected decision, even if its own candidate list is exhausted.
	for i := range 4096 {
		ev := riskDecision(fmt.Sprint("noise", i), "other", "", 49*time.Hour)
		ev.Decision.Allowed = false
		l.Ingest(ev, "")
	}
	for _, source := range []*adaptive.Learner{l, riskLearner(t, cfg, l)} {
		ds := rollingRiskDataset(source, 50*time.Hour)
		for _, s := range ds.Samples {
			if s.TriggerEventKey == "id:corrected" && s.Label != 0 {
				t.Fatalf("reassigned confirmed false positive after ring overflow: %+v", s)
			}
		}
		if ds.Positives+ds.LossTaintedBans < 33 {
			t.Fatalf("missing trigger loss accounting: positives=%d tainted=%d", ds.Positives, ds.LossTaintedBans)
		}
	}
}

func TestCandidateOutlivesOtherBan(t *testing.T) {
	cfg := adaptive.Config{MaxFeedbackEvents: 1}
	l := riskLearner(t, cfg, nil)
	best := riskDecision("best", "d", "", time.Minute)
	best.Decision.Allowed = false
	best.Decision.Risk.ProtoTamper = true
	for _, ev := range []telemetry.Event{
		riskDecision("older", "d", "", 0), best,
		riskBan("later", "device", "d", 3*time.Minute),
		riskBan("earlier", "device", "d", 2*time.Minute),
	} {
		l.Ingest(ev, "")
	}
	for _, source := range []*adaptive.Learner{l, riskLearner(t, cfg, l)} {
		ds := rollingRiskDataset(source, 49*time.Hour)
		if len(ds.Samples) != 1 || ds.Samples[0].TriggerEventKey != "id:best" || !ds.Samples[0].Input.ProtoTamper {
			t.Fatalf("lost most recent candidate when later ban was evicted: %+v", ds)
		}
	}
}

func TestFutureBanCannotHideEarlierTrigger(t *testing.T) {
	cfg := adaptive.Config{}
	l := riskLearner(t, cfg, nil)
	denied := riskDecision("denied", "d", "", 10*time.Second)
	denied.Decision.Allowed = false
	raw := []telemetry.Event{
		riskDecision("corrected", "d", "z", 0), denied,
		riskBan("future", "device", "d", 121*time.Second),
		riskBan("correct", "subject", "z", 30*time.Second),
		{ID: "lift", Owner: "site", Kind: telemetry.KindLift, Time: riskEpoch.Add(35 * time.Second),
			Lift: &telemetry.LiftEvent{Scope: "site", EntityID: "correct", FalsePositive: true}},
	}
	for _, e := range raw {
		l.Ingest(e, "")
	}
	// The only remaining copy of the denied request is held by the future ban.
	for i := range 4096 {
		e := riskDecision(fmt.Sprint("rotate", i), "other", "", time.Minute)
		e.Decision.Allowed = false
		l.Ingest(e, "")
	}
	late := riskBan("late", "device", "d", 20*time.Second)
	raw = append(raw, late)
	for _, source := range []*adaptive.Learner{l, riskLearner(t, cfg, l)} {
		source.Ingest(late, "")
		for _, age := range []time.Duration{120 * time.Second, 121 * time.Second} {
			want := train.BuildRiskDataset(raw, adaptive.RiskDatasetOptionsForConfig(riskEpoch.Add(age), cfg, nil))
			assertExactRiskDatasetParity(t, 0, "future holder", want, rollingRiskDataset(source, age))
		}
	}
}

func TestCheckpointResamplesByEventTime(t *testing.T) {
	small := adaptive.Config{MaxDecisionEvents: 32}
	large := adaptive.Config{MaxDecisionEvents: 4096}
	l := riskLearner(t, small, nil)
	legacy := l.Checkpoint()
	legacy.Version = 1
	if old, err := adaptive.FromCheckpoint(legacy, small); err == nil {
		old.Close()
		t.Fatal("accepted a checkpoint without tenant-scoped loss history")
	}
	l.Ingest(riskDecision("clean", "x", "", 0), "")
	larger := riskLearner(t, large, l)
	assertExactRiskDatasetParity(t, 0, "wider capacity", rollingRiskDataset(l, 25*time.Hour), rollingRiskDataset(larger, 25*time.Hour))

	// Nine decisions share an old bucket. The new bucket holds eight.
	// Ensure the one discarded by the sampler has no other physical copy.
	l = riskLearner(t, large, nil)
	for i := range 9 {
		l.Ingest(riskDecision(fmt.Sprint("choice", i), "d", "", time.Duration(i)*time.Second), "")
	}
	for i := range 4096 {
		e := riskDecision(fmt.Sprint("rotate", i), "other", "", time.Minute)
		e.Decision.Allowed = false
		l.Ingest(e, "")
	}
	smaller := riskLearner(t, small, l)
	smaller.Ingest(riskBan("late", "device", "d", 10*time.Second), "")
	ds := rollingRiskDataset(smaller, 2*time.Minute)
	if ds.LossTaintedBans != 1 || ds.Positives != 0 {
		t.Fatalf("lost newest request after resizing: %+v", ds)
	}
}

func TestRiskLinkVisibilityAndLoss(t *testing.T) {
	cfg := adaptive.Config{MaxDecisionEvents: 32}
	bridge := riskDecision("bridge", "d", "s", 2*time.Minute)
	bridge.Decision.Allowed = false
	events := []telemetry.Event{
		riskDecision("a", "d", "", 0), riskDecision("b", "", "s", time.Minute),
		riskDecision("unrelated", "other", "", time.Minute), bridge,
	}
	t.Run("future observation", func(t *testing.T) {
		future := bridge
		future.ID = "future"
		future.Time = riskEpoch.Add(26*time.Hour + time.Second)
		raw := append(slices.Clone(events), future)
		want := train.BuildRiskDataset(raw, adaptive.RiskDatasetOptionsForConfig(riskEpoch.Add(26*time.Hour), cfg, nil))
		for _, order := range [][]telemetry.Event{raw, slices.Concat([]telemetry.Event{future}, events)} {
			l := riskLearner(t, cfg, nil)
			for _, ev := range order {
				l.Ingest(ev, "")
			}
			assertExactRiskDatasetParity(t, 0, "future bridge", want, rollingRiskDataset(l, 26*time.Hour))
			assertExactRiskDatasetParity(t, 0, "restored bridge", want, rollingRiskDataset(riskLearner(t, cfg, l), 26*time.Hour))
		}
	})
	t.Run("evicted bridge", func(t *testing.T) {
		l := riskLearner(t, cfg, nil)
		for _, ev := range events {
			l.Ingest(ev, "")
		}
		for i := range 256 {
			id := fmt.Sprint("unrelated-", i)
			ev := riskDecision(id, id, id, 25*time.Hour)
			ev.Decision.Allowed = false
			l.Ingest(ev, "")
		}
		for _, source := range []*adaptive.Learner{l, riskLearner(t, cfg, l)} {
			ds := rollingRiskDataset(source, 26*time.Hour)
			if ds.LossTaintedDecisions != 2 || len(ds.Samples) != 1 || ds.Samples[0].EventKey != "id:unrelated" {
				t.Fatalf("only endpoints of the lost bridge should be excluded: %+v", ds)
			}
			source.Ingest(riskDecision("fresh", "d", "", 50*time.Hour), "")
			after := rollingRiskDataset(source, 75*time.Hour)
			if len(after.Samples) != 1 || after.Samples[0].EventKey != "id:fresh" {
				t.Fatalf("loss survived its retention horizon: %+v", after)
			}
		}
	})
}

func TestIPOnlyBanFollowsTriggerComponent(t *testing.T) {
	// IP alone may locate a trigger. Its feature vector still belongs to
	// the device, including any missing links on the device's component.
	d := riskDecision("request", "d", "s", 0)
	d.Decision.Identifiers = append(d.Decision.Identifiers, telemetry.DigestRef{Kind: "ip", Digest: "shared"})
	events := []telemetry.Event{d, riskBan("ip", "ip", "shared", time.Minute)}
	opts := adaptive.RiskDatasetOptionsForConfig(riskEpoch.Add(time.Hour), adaptive.Config{}, nil)
	ds := train.BuildRiskDataset(events, opts)
	if len(ds.Samples) != 1 || ds.Samples[0].EntityKey != "site\x00subject:s" {
		t.Fatalf("IP ban split the triggering request from its subject: %+v", ds)
	}
	opts.LinkLosses = make(train.RiskLinkLosses, 256)
	opts.LinkLosses.Record(train.RiskEntityLink{Owner: d.Owner, Time: d.Time, Identifiers: []telemetry.DigestRef{
		{Kind: "device", Digest: "d"}, {Kind: "session", Digest: "lost"},
	}}, d.Time.Add(2*time.Hour))
	ds = train.BuildRiskDataset(events, opts)
	if ds.LossTaintedBans != 1 || len(ds.Samples) != 0 {
		t.Fatalf("IP ban bypassed the device's incomplete graph: %+v", ds)
	}
}

func TestLostLinkTimeBoundsAndCollisions(t *testing.T) {
	// A single slot forces all identifiers to collide, including across owners.
	// A later write must never shorten the first exclusion or move its start.
	losses := make(train.RiskLinkLosses, 1)
	link := train.RiskEntityLink{Owner: "site", Time: riskEpoch.Add(25 * time.Hour),
		Identifiers: []telemetry.DigestRef{{Kind: "device", Digest: "d"}, {Kind: "subject", Digest: "s"}}}
	losses.Record(link, riskEpoch.Add(30*time.Hour))
	link.Owner = "other"
	link.Time = riskEpoch.Add(26 * time.Hour)
	losses.Record(link, riskEpoch.Add(27*time.Hour))
	events := []telemetry.Event{riskDecision("a", "d", "", 0)}
	for _, hour := range []time.Duration{24, 25, 28, 30, 31} {
		opts := adaptive.RiskDatasetOptionsForConfig(riskEpoch.Add(hour*time.Hour), adaptive.Config{}, nil)
		opts.LinkLosses = losses
		ds := train.BuildRiskDataset(events, opts)
		if excluded := hour >= 25 && hour <= 30; (ds.LossTaintedDecisions == 1) != excluded || ds.Negatives+ds.LossTaintedDecisions != 1 {
			t.Fatalf("unexpected loss at hour %d: %+v", hour, ds)
		}
	}
}

func TestLinkLossCollisionDoesNotCrossOwners(t *testing.T) {
	// Every node hashes to the same slot. Both tenants have actually lost
	// a bridge, but their exclusion windows are disjoint.
	losses := make(train.RiskLinkLosses, 1)
	for i, owner := range []string{"a", "b"} {
		at := riskEpoch.Add(time.Duration(2*i) * time.Hour)
		losses.Record(train.RiskEntityLink{Owner: owner, Time: at, Identifiers: []telemetry.DigestRef{
			{Kind: "device", Digest: "d"}, {Kind: "subject", Digest: "s"},
		}}, at.Add(time.Hour))
	}
	raw, err := json.Marshal(losses)
	if err != nil {
		t.Fatal(err)
	}
	var restored train.RiskLinkLosses
	if err := json.Unmarshal(raw, &restored); err != nil {
		t.Fatal(err)
	}
	for _, table := range []train.RiskLinkLosses{losses, restored.Resize(8).Resize(1)} {
		for _, owner := range []string{"a", "b", "unaffected"} {
			d := riskDecision(owner, "d", "", 0)
			d.Owner = owner
			ds := train.BuildRiskDataset([]telemetry.Event{d}, train.RiskDatasetOptions{ReferenceTime: riskEpoch.Add(30 * time.Minute), LinkLosses: table})
			if (ds.LossTaintedDecisions == 1) != (owner == "a") {
				t.Fatalf("%s inherited another tenant's loss: %+v", owner, ds)
			}
		}
	}
}

func TestFeedbackLossUsesOriginalScope(t *testing.T) {
	cfg := adaptive.Config{MaxFeedbackEvents: 1}
	l := riskLearner(t, cfg, nil)
	l.Ingest(telemetry.Event{ID: "lift", Owner: "site", Time: riskEpoch.Add(time.Minute), Kind: telemetry.KindLift,
		Lift: &telemetry.LiftEvent{Scope: "site", EntityID: "corrected", FalsePositive: true}}, "")
	// Site-scoped bans can have a device Owner distinct from the scope in
	// which LiftEntity was called. Only the original ban ID was corrected.
	for _, id := range []string{"other", "corrected"} {
		source := riskLearner(t, cfg, l)
		b := riskBan(id, "device", "d", 0)
		b.Owner = "t:a"
		b.Ban.Trigger = &telemetry.RiskFeatures{ProtoTamper: true}
		source.Ingest(b, "")
		ds := rollingRiskDataset(riskLearner(t, cfg, source), 2*time.Minute)
		if (ds.Positives == 1) != (id == "other") || (ds.LossTaintedBans == 1) != (id == "corrected") {
			t.Fatalf("scope match %s: %+v", id, ds)
		}
	}
}

func TestCheckpointDuringRollback(t *testing.T) {
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	matcher := func(bias float64) *infer.Matcher {
		t.Helper()
		m, err := infer.NewMatcher(infer.MatcherModel{Profile: *fingerprint.DefaultBrowserProfile(), Learned: true, Bias: bias})
		check(err)
		return m
	}
	a, b := matcher(-1), matcher(1)
	engine, err := opentivec.NewEngine(opentivec.Config{Secret: "test-only", Store: memory.New()})
	check(err)
	_, err = engine.UpdateMatcher(a)
	check(err)
	l, err := adaptive.Attach(engine, adaptive.Config{})
	check(err)
	defer l.Close()
	for trial := range 64 {
		_, err = engine.UpdateMatcher(b)
		check(err)
		done := make(chan error, 1)
		go func() {
			_, err := engine.RollbackModels()
			done <- err
		}()
		cp := l.Checkpoint()
		check(<-done)
		if cp.ActiveMatcher == nil {
			t.Fatal("both sides of the rollback have an active matcher")
		}
		m, err := infer.NewMatcher(*cp.ActiveMatcher)
		check(err)
		blocked := slices.Contains(cp.BlockedDigests, b.Digest())
		if (blocked && m.Digest() != a.Digest()) || (!blocked && m.Digest() != b.Digest()) {
			t.Fatalf("trial %d mixed model and blocklist generations", trial)
		}
		engine.ClearBlockedModels()
	}
}

func TestDelayedBanAfterTriggerRingRotationNeverFlipsLabel(t *testing.T) {
	t.Run("delayed_ban_0_to_1_protection", func(t *testing.T) {
		cfg := adaptive.Config{}
		l := riskLearner(t, cfg, nil)

		dFP := riskDecision("d-fp", "dev-v", "sub-z", 0)
		dTrue := riskDecision("d-true", "dev-v", "", 10*time.Second)
		dTrue.Decision.Allowed = false
		bFP := riskBan("b-fp", "subject", "sub-z", 30*time.Second)
		lFP := telemetry.Event{
			ID: "l-fp", Owner: "site", Time: riskEpoch.Add(35 * time.Second), Kind: telemetry.KindLift,
			Lift: &telemetry.LiftEvent{Scope: "site", EntityID: "b-fp", FalsePositive: true},
		}
		for _, ev := range []telemetry.Event{dFP, dTrue, bFP, lFP} {
			l.Ingest(ev, "")
		}
		// 4,096 normal Allowed=true requests rotate d-true out of triggerDecisions.
		for i := range 4096 {
			l.Ingest(riskDecision(fmt.Sprint("bg-", i), fmt.Sprint("clean-", i%512), "", 40*time.Second+time.Duration(i)*time.Millisecond), "")
		}
		// 40s-delayed malicious ban (event time 20s, arriving at 60s) must never steal d-fp and flip 0 -> 1.
		bMal := riskBan("b-mal", "device", "dev-v", 20*time.Second)
		l.Ingest(bMal, "")

		for _, source := range []*adaptive.Learner{l, riskLearner(t, cfg, l)} {
			ds := rollingRiskDataset(source, 2*time.Minute)
			for _, s := range ds.Samples {
				if s.TriggerEventKey == "id:d-fp" && s.Label != 0 {
					t.Fatalf("delayed ban caused 0 -> 1 label reversal on d-fp: %+v", s)
				}
			}
			if ds.Positives != 0 || ds.LossTaintedBans == 0 {
				t.Fatalf("expected delayed b-mal to be loss-tainted (0 positives), got %+v", ds)
			}
		}
	})

	t.Run("delayed_multi_ban_1_to_0_mirror_protection", func(t *testing.T) {
		cfg := adaptive.Config{}
		dOld := riskDecision("d-old", "dev-v", "sub-z", 0)
		dLost := riskDecision("d-lost", "dev-v", "", 10*time.Second)
		dLost.Decision.Allowed = false
		b0 := riskBan("b0", "device", "dev-v", 15*time.Second)
		bMal := riskBan("b-mal", "device", "dev-v", 20*time.Second)
		bFP := riskBan("b-fp", "subject", "sub-z", 30*time.Second)
		lFP := telemetry.Event{
			ID: "l-fp", Owner: "site", Time: riskEpoch.Add(35 * time.Second), Kind: telemetry.KindLift,
			Lift: &telemetry.LiftEvent{Scope: "site", EntityID: "b-fp", FalsePositive: true},
		}

		// Verify complete-evidence ground truth assigns d-old Label = 1.0 (consumed by b-mal after b0 takes d-lost).
		offDS := train.BuildRiskDataset(
			[]telemetry.Event{dOld, dLost, b0, bMal, bFP, lFP},
			adaptive.RiskDatasetOptionsForConfig(riskEpoch.Add(2*time.Minute), cfg, nil),
		)
		if offDS.Positives != 2 || offDS.FalsePositiveLifts != 0 {
			t.Fatalf("unexpected offline ground truth: %+v", offDS)
		}

		l := riskLearner(t, cfg, nil)
		l.Ingest(dOld, "")
		l.Ingest(dLost, "")
		for i := range 4096 {
			l.Ingest(riskDecision(fmt.Sprint("bg-", i), fmt.Sprint("clean-", i%512), "", 40*time.Second+time.Duration(i)*time.Millisecond), "")
		}
		for _, ev := range []telemetry.Event{b0, bMal, bFP, lFP} {
			l.Ingest(ev, "")
		}
		for _, source := range []*adaptive.Learner{l, riskLearner(t, cfg, l)} {
			ds := rollingRiskDataset(source, 2*time.Minute)
			for _, s := range ds.Samples {
				if s.TriggerEventKey == "id:d-old" && s.Label != 1.0 {
					t.Fatalf("delayed multi-ban cascade caused 1 -> 0 label reversal on d-old: %+v", s)
				}
			}
		}
	})

	t.Run("transitive_partial_id_diamond_cascade", func(t *testing.T) {
		cfg := adaptive.Config{MaxFeedbackEvents: 4}
		d2 := telemetry.Event{
			ID: "d2", Owner: "site", Time: riskEpoch, Kind: telemetry.KindDecision,
			Decision: &telemetry.DecisionEvent{
				Allowed: true,
				Identifiers: []telemetry.DigestRef{
					{Kind: "subject", Digest: "sub-y"},
					{Kind: "session", Digest: "sess-z"},
				},
			},
		}
		d1 := riskDecision("d1", "dev-x", "sub-y", time.Second)
		bLost := riskBan("b-lost", "device", "dev-x", 2*time.Second)
		bMid := riskBan("b-mid", "subject", "sub-y", 3*time.Second)
		bTail := riskBan("b-tail", "session", "sess-z", 4*time.Second)
		lTail := telemetry.Event{
			ID: "l-tail", Owner: "site", Time: riskEpoch.Add(5 * time.Second), Kind: telemetry.KindLift,
			Lift: &telemetry.LiftEvent{Scope: "site", EntityID: "b-tail", FalsePositive: true},
		}
		// In complete evidence: b-lost takes d1, b-mid (y=1) takes d2 -> d2 has Label = 1.0.
		offDS := train.BuildRiskDataset(
			[]telemetry.Event{d2, d1, bLost, bMid, bTail, lTail},
			adaptive.RiskDatasetOptionsForConfig(riskEpoch.Add(time.Minute), cfg, nil),
		)
		if offDS.Positives != 2 || offDS.FalsePositiveLifts != 0 {
			t.Fatalf("unexpected diamond offline ground truth: %+v", offDS)
		}

		l := riskLearner(t, cfg, nil)
		for _, ev := range []telemetry.Event{d2, d1, bLost, bMid, bTail, lTail} {
			l.Ingest(ev, "")
		}
		// Evict bLost from the 4-slot feedback ring while bMid, bTail, lTail survive.
		l.Ingest(telemetry.Event{
			ID: "evictor-lift", Owner: "other", Time: riskEpoch.Add(6 * time.Second), Kind: telemetry.KindLift,
			Lift: &telemetry.LiftEvent{Scope: "other", EntityID: "unrelated"},
		}, "")

		for _, source := range []*adaptive.Learner{l, riskLearner(t, cfg, l)} {
			ds := rollingRiskDataset(source, time.Minute)
			for _, s := range ds.Samples {
				if s.TriggerEventKey == "id:d2" && s.Label != 1.0 {
					t.Fatalf("diamond cascade caused 1 -> 0 label reversal on d2: %+v", s)
				}
			}
		}
	})
}

func TestCrossTenantScopedTriggerLossIsolationAnd33BanBackgroundRetention(t *testing.T) {
	t.Run("cross_tenant_and_same_tenant_isolation", func(t *testing.T) {
		cfg := adaptive.Config{}
		l := riskLearner(t, cfg, nil)
		var raw []telemetry.Event

		// Tenant A noisy bot sends 33 blocked requests + 1 ban.
		for i := range 33 {
			ev := telemetry.Event{
				ID: fmt.Sprint("ta-bot-d-", i), Owner: "tenant_a", Time: riskEpoch.Add(time.Duration(i+1) * time.Millisecond),
				Kind: telemetry.KindDecision,
				Decision: &telemetry.DecisionEvent{
					DeviceDigest: "bot-1",
					Identifiers:  []telemetry.DigestRef{{Kind: "device", Digest: "bot-1"}},
					Allowed:      false,
				},
			}
			raw = append(raw, ev)
			l.Ingest(ev, "")
		}
		botBan := telemetry.Event{
			ID: "ta-bot-ban", Owner: "tenant_a", Time: riskEpoch.Add(50 * time.Millisecond), Kind: telemetry.KindBan,
			Ban: &telemetry.BanEvent{Scope: "tenant_a", EntityID: "bot-e", Identifiers: []telemetry.DigestRef{{Kind: "device", Digest: "bot-1"}}},
		}
		raw = append(raw, botBan)
		l.Ingest(botBan, "")

		// 10 unrelated bans on tenant_a and 20 bans on tenant_b.
		for i := range 10 {
			dev := fmt.Sprint("ta-other-", i)
			d := telemetry.Event{
				ID: "d-" + dev, Owner: "tenant_a", Time: riskEpoch.Add(10 * time.Millisecond), Kind: telemetry.KindDecision,
				Decision: &telemetry.DecisionEvent{DeviceDigest: dev, Allowed: true},
			}
			b := telemetry.Event{
				ID: "b-" + dev, Owner: "tenant_a", Time: riskEpoch.Add(20 * time.Millisecond), Kind: telemetry.KindBan,
				Ban: &telemetry.BanEvent{Scope: "tenant_a", EntityID: "e-" + dev, Identifiers: []telemetry.DigestRef{{Kind: "device", Digest: dev}}},
			}
			raw = append(raw, d, b)
			l.Ingest(d, "")
			l.Ingest(b, "")
		}
		for i := range 20 {
			dev := fmt.Sprint("tb-user-", i)
			d := telemetry.Event{
				ID: "d-" + dev, Owner: "tenant_b", Time: riskEpoch.Add(10 * time.Millisecond), Kind: telemetry.KindDecision,
				Decision: &telemetry.DecisionEvent{DeviceDigest: dev, Allowed: true},
			}
			b := telemetry.Event{
				ID: "b-" + dev, Owner: "tenant_b", Time: riskEpoch.Add(25 * time.Millisecond), Kind: telemetry.KindBan,
				Ban: &telemetry.BanEvent{Scope: "tenant_b", EntityID: "e-" + dev, Identifiers: []telemetry.DigestRef{{Kind: "device", Digest: dev}}},
			}
			raw = append(raw, d, b)
			l.Ingest(d, "")
			l.Ingest(b, "")
		}

		// Rotate triggerDecisions with 4,096 normal requests spread across 23h (<= 135 per 45m reservoir slice -> 0 bucket overflow).
		for i := range 4096 {
			ev := telemetry.Event{
				ID: fmt.Sprint("norm-", i), Owner: "tenant_c", Time: riskEpoch.Add(time.Minute + time.Duration(i)*20*time.Second),
				Kind:     telemetry.KindDecision,
				Decision: &telemetry.DecisionEvent{DeviceDigest: fmt.Sprint("nc-", i%256), Allowed: true},
			}
			raw = append(raw, ev)
			l.Ingest(ev, "")
		}

		want := train.BuildRiskDataset(raw, adaptive.RiskDatasetOptionsForConfig(riskEpoch.Add(24*time.Hour), cfg, nil))
		if want.Positives != 31 || want.LossTaintedBans != 0 {
			t.Fatalf("unexpected offline counts: %+v", want)
		}
		assertExactRiskDatasetParity(t, 6021, "cross-tenant continuous", want, rollingRiskDataset(l, 24*time.Hour))
		assertExactRiskDatasetParity(t, 6021, "cross-tenant checkpoint", want, rollingRiskDataset(riskLearner(t, cfg, l), 24*time.Hour))

		// Even if tenant_a floods 20,000 spoofed blocked device IDs (exceeding maxScopedExactKeys=16384),
		// tenant_a coalesces into its own owner wildcard without poisoning tenant_b's 20 positives.
		for i := range 20000 {
			l.Ingest(telemetry.Event{
				ID: fmt.Sprint("flood-ta-", i), Owner: "tenant_a", Time: riskEpoch.Add(15 * time.Millisecond),
				Kind:     telemetry.KindDecision,
				Decision: &telemetry.DecisionEvent{DeviceDigest: fmt.Sprint("spoof-", i), Allowed: false},
			}, "")
		}
		dsAfterFlood := rollingRiskDataset(l, 24*time.Hour)
		tbPos := 0
		for _, s := range dsAfterFlood.Samples {
			if s.Owner == "tenant_b" && s.Label == 1.0 {
				tbPos++
			}
		}
		if tbPos != 20 {
			t.Fatalf("tenant_a flood poisoned tenant_b positives: got %d/20", tbPos)
		}
	})

	t.Run("33_bans_survive_4096_background_requests_in_all_orders", func(t *testing.T) {
		cfg := adaptive.Config{}
		var decs, bans, bg []telemetry.Event
		for i := range 33 {
			d := riskDecision(fmt.Sprint("d33-", i), "dev33", "", time.Duration(i+1)*time.Second)
			d.Decision.Risk.ChurnCount = i + 1
			decs = append(decs, d)
			bans = append(bans, riskBan(fmt.Sprint("b33-", i), "device", "dev33", time.Minute+time.Duration(i+1)*time.Second))
		}
		for i := range 4096 {
			bg = append(bg, riskDecision(fmt.Sprint("bg33-", i), fmt.Sprint("bg-dev-", i%600), "", 2*time.Minute+time.Duration(i)*20*time.Second))
		}
		revDecs := slices.Clone(decs)
		slices.Reverse(revDecs)

		orders := [][]telemetry.Event{
			slices.Concat(decs, bans, bg),
			slices.Concat(bans, decs, bg),
			slices.Concat(bans, revDecs, bg),
		}
		raw := slices.Concat(decs, bans, bg)
		for idx, order := range orders {
			l := riskLearner(t, cfg, nil)
			for _, ev := range order {
				l.Ingest(ev, "")
			}
			cp := l.Checkpoint()
			for _, re := range cp.Window.RiskEntries {
				if len(re.Candidates) > 32 {
					t.Fatalf("order %d exceeded 32 candidates per ban: %d", idx, len(re.Candidates))
				}
			}
			if len(cp.Window.OverflowCandidates) != 1 {
				t.Fatalf("order %d expected 1 supplemental overflow candidate (O(M) not O(M^2)), got %d", idx, len(cp.Window.OverflowCandidates))
			}
			resumed := riskLearner(t, cfg, l)
			for _, age := range []time.Duration{24 * time.Hour, 49 * time.Hour} {
				want := train.BuildRiskDataset(raw, adaptive.RiskDatasetOptionsForConfig(riskEpoch.Add(age), cfg, nil))
				if want.Positives != 33 || want.UnpairedBans != 0 {
					t.Fatalf("unexpected offline counts at %v: %+v", age, want)
				}
				assertExactRiskDatasetParity(t, uint64(6022+idx), fmt.Sprintf("order-%d@%v", idx, age), want, rollingRiskDataset(l, age))
				assertExactRiskDatasetParity(t, uint64(6022+idx), fmt.Sprintf("ckpt-%d@%v", idx, age), want, rollingRiskDataset(resumed, age))
			}
		}
	})
}

func TestUnifiedEntityLinkWindow73hParityAndBanBridgeExpiry(t *testing.T) {
	seed := uint64(20261220)
	var chosenDev, chosenSub string
	for i := range 500 {
		d := fmt.Sprintf("u73-dev-%03d", i)
		s := fmt.Sprintf("u73-sub-%03d", i)
		_, vD := train.SplitRiskDatasetByEntity(train.BuildRiskDataset([]telemetry.Event{riskDecision("d", d, "", 0)}, train.RiskDatasetOptions{}), 0.25, seed)
		_, vS := train.SplitRiskDatasetByEntity(train.BuildRiskDataset([]telemetry.Event{riskDecision("s", "", s, 0)}, train.RiskDatasetOptions{}), 0.25, seed)
		if vD.Negatives != vS.Negatives {
			chosenDev, chosenSub = d, s
			break
		}
	}
	if chosenDev == "" {
		t.Fatal("failed to find opposite-split (device, subject) pair")
	}

	cfg := adaptive.Config{ValidationRatio: 0.25, SplitSeed: seed}
	// Bridge via a BanEvent at T=0h (testing both resident and non-overflow time-expired Ban links!),
	// followed by two clean single-ID decisions at T=30h (outside 24h quarantine of T=0h).
	banBridge := telemetry.Event{
		ID: "ban-bridge", Owner: "site", Time: riskEpoch, Kind: telemetry.KindBan,
		Ban: &telemetry.BanEvent{
			Scope:    "site",
			EntityID: "ent-bridge",
			Identifiers: []telemetry.DigestRef{
				{Kind: "device", Digest: chosenDev},
				{Kind: "subject", Digest: chosenSub},
			},
			Trigger: &telemetry.RiskFeatures{ProtoTamper: true},
		},
	}
	dDev := riskDecision("d-dev", chosenDev, "", 30*time.Hour)
	dSub := riskDecision("d-sub", "", chosenSub, 30*time.Hour+time.Minute)
	raw := []telemetry.Event{banBridge, dDev, dSub}

	l := riskLearner(t, cfg, nil)
	for _, ev := range raw {
		l.Ingest(ev, "")
	}
	resumed := riskLearner(t, cfg, l)

	// At 55h and 72h05m (within 72h05m EntityLinkWindow): bridge unites chosenDev <-> chosenSub (zero split leak).
	// At 73h (past 72h05m EntityLinkWindow): offline, continuous, and checkpoint all expire the T0 bridge identically.
	for _, age := range []time.Duration{55 * time.Hour, 72*time.Hour + 5*time.Minute, 73 * time.Hour} {
		want := train.BuildRiskDataset(raw, adaptive.RiskDatasetOptionsForConfig(riskEpoch.Add(age), cfg, nil))
		gotCont := rollingRiskDataset(l, age)
		gotCkpt := rollingRiskDataset(resumed, age)
		assertExactRiskDatasetParity(t, 603, fmt.Sprintf("continuous@%v", age), want, gotCont)
		assertExactRiskDatasetParity(t, 603, fmt.Sprintf("checkpoint@%v", age), want, gotCkpt)
		if age <= 72*time.Hour+5*time.Minute {
			tr, va := train.SplitRiskDatasetByEntity(gotCont, cfg.ValidationRatio, cfg.SplitSeed)
			if tr.Negatives != 0 && va.Negatives != 0 {
				t.Fatalf("cross-split entity leakage inside EntityLinkWindow at %v: train=%d val=%d", age, tr.Negatives, va.Negatives)
			}
		}
	}
}

func TestSlidingEntityLinkIntervalsAcrossBoundaryAndOutOfOrderBridging(t *testing.T) {
	t.Run("no_truncate_boundary_self_eviction", func(t *testing.T) {
		cfg := adaptive.Config{MaxDecisionEvents: 32} // entityLinks limit = 256
		retention := 72*time.Hour + 5*time.Minute
		boundary := riskEpoch.UTC().Truncate(retention).Add(retention)
		offsetBefore := boundary.Sub(riskEpoch) - time.Minute
		offsetAfter := boundary.Sub(riskEpoch) + time.Minute

		var raw []telemetry.Event
		l := riskLearner(t, cfg, nil)
		b1 := riskDecision("b1", "dev-0", "sub-0", offsetBefore)
		b1.Decision.Allowed = false
		b2 := riskDecision("b2", "dev-0", "sub-0", offsetAfter)
		b2.Decision.Allowed = false
		d1 := riskDecision("d1", "dev-0", "", offsetAfter+time.Minute)
		d2 := riskDecision("d2", "", "sub-0", offsetAfter+2*time.Minute)
		for _, ev := range []telemetry.Event{b1, b2, d1, d2} {
			raw = append(raw, ev)
			l.Ingest(ev, "")
		}
		// 255 additional distinct entities -> 256 total unique entities (== 256 table capacity).
		for i := 1; i <= 255; i++ {
			id := fmt.Sprint("other-", i)
			ev := riskDecision(id, "d-"+id, "s-"+id, offsetAfter+3*time.Minute)
			ev.Decision.Allowed = false
			raw = append(raw, ev)
			l.Ingest(ev, "")
		}
		evalAt := offsetAfter + 26*time.Hour
		want := train.BuildRiskDataset(raw, adaptive.RiskDatasetOptionsForConfig(riskEpoch.Add(evalAt), cfg, nil))
		if want.Negatives != 2 || want.LossTaintedDecisions != 0 {
			t.Fatalf("unexpected offline baseline: %+v", want)
		}
		assertExactRiskDatasetParity(t, 6041, "boundary continuous", want, rollingRiskDataset(l, evalAt))
		assertExactRiskDatasetParity(t, 6041, "boundary checkpoint", want, rollingRiskDataset(riskLearner(t, cfg, l), evalAt))
	})

	t.Run("out_of_order_event_bridges_two_disjoint_intervals", func(t *testing.T) {
		cfg := adaptive.Config{MaxDecisionEvents: 32}
		l := riskLearner(t, cfg, nil)
		ev0 := riskDecision("e0", "dev-br", "sub-br", 0)
		ev0.Decision.Allowed = false
		ev100 := riskDecision("e100", "dev-br", "sub-br", 100*time.Hour)
		ev100.Decision.Allowed = false
		ev50 := riskDecision("e50", "dev-br", "sub-br", 50*time.Hour)
		ev50.Decision.Allowed = false

		l.Ingest(ev0, "")
		l.Ingest(ev100, "")
		if got := len(l.Checkpoint().Window.EntityLinks); got != 2 {
			t.Fatalf("expected 2 disjoint link intervals before bridging event, got %d", got)
		}
		// Out-of-order middle event at 50h overlaps both [0h, 0h] and [100h, 100h] within 72h05m.
		l.Ingest(ev50, "")
		cp := l.Checkpoint()
		if len(cp.Window.EntityLinks) != 1 {
			t.Fatalf("expected out-of-order bridging event to coalesce into 1 interval, got %+v", cp.Window.EntityLinks)
		}
		merged := cp.Window.EntityLinks[0]
		if !merged.Time.Equal(riskEpoch) || !merged.LastSeen.Equal(riskEpoch.Add(100*time.Hour)) {
			t.Fatalf("unexpected merged interval bounds: %+v", merged)
		}
	})
}

func TestSparseLinkLossesResizeAndBlockedAnchorDemotion(t *testing.T) {
	t.Run("sparse_link_losses_size_compaction_and_resize", func(t *testing.T) {
		largeLosses := make(train.RiskLinkLosses, 131072)
		largeLosses.Record(train.RiskEntityLink{
			Owner: "site",
			Time:  riskEpoch,
			Identifiers: []telemetry.DigestRef{
				{Kind: "device", Digest: "evicted-dev"},
				{Kind: "subject", Digest: "evicted-sub"},
			},
		}, riskEpoch.Add(72*time.Hour+5*time.Minute))
		rawLossesJSON, err := json.Marshal(largeLosses)
		if err != nil {
			t.Fatalf("Marshal sparse RiskLinkLosses: %v", err)
		}
		if len(rawLossesJSON) > 256 {
			t.Fatalf("expected 1-link sparse 131072-slot RiskLinkLosses JSON <= 256 B (was 1.25 MiB), got %d B: %s",
				len(rawLossesJSON), string(rawLossesJSON))
		}

		// End-to-end Checkpoint across config MaxDecisionEvents resize (512 -> 32 and 512 -> 4096).
		cfgInit := adaptive.Config{MaxDecisionEvents: 512}
		l := riskLearner(t, cfgInit, nil)
		l.Ingest(riskDecision("v-dev", "lost-d", "", 0), "")
		l.Ingest(riskDecision("v-sub", "", "lost-s", time.Minute), "")
		lostBridge := riskDecision("v-br", "lost-d", "lost-s", 2*time.Minute)
		lostBridge.Decision.Allowed = false
		l.Ingest(lostBridge, "")
		for i := range 512 {
			id := fmt.Sprint("ev-", i)
			ev := riskDecision(id, "d-"+id, "s-"+id, time.Hour)
			ev.Decision.Allowed = false
			l.Ingest(ev, "")
		}
		rawCkpt, err := l.MarshalCheckpoint()
		if err != nil {
			t.Fatalf("MarshalCheckpoint: %v", err)
		}
		for _, newMaxDec := range []int{32, 4096} {
			resumed, err := adaptive.UnmarshalCheckpoint(rawCkpt, adaptive.Config{MaxDecisionEvents: newMaxDec})
			if err != nil {
				t.Fatalf("UnmarshalCheckpoint(MaxDecisionEvents=%d): %v", newMaxDec, err)
			}
			ds := rollingRiskDataset(resumed, 26*time.Hour)
			_ = resumed.Close()
			if ds.LossTaintedDecisions != 2 || ds.Negatives != 0 {
				t.Fatalf("resized MaxDecisionEvents=%d dropped active LinkLosses taint: %+v", newMaxDec, ds)
			}
		}

		// Once past 75h, LinkLosses compacts to nil (0 JSON bytes).
		_ = rollingRiskDataset(l, 75*time.Hour)
		if len(l.Checkpoint().Window.LinkLosses) != 0 {
			t.Fatalf("expected expired LinkLosses to compact to empty, got %d slots", len(l.Checkpoint().Window.LinkLosses))
		}
	})

	t.Run("rolled_back_model_demoted_from_training_anchor", func(t *testing.T) {
		poisonedMatcher, err := infer.NewMatcher(infer.MatcherModel{
			Profile:        *fingerprint.DefaultBrowserProfile(),
			FeatureWeights: map[string]float64{"pf": 9.5},
			Weights:        [infer.MatcherDim]float64{9, 9, 9, 9, -9, 9},
			Bias:           4.5,
			Learned:        true,
		})
		if err != nil {
			t.Fatal(err)
		}
		poisonedRisk, err := infer.NewRiskScorer(infer.RiskModel{
			Weights: [infer.RiskDim]float64{9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9},
			Bias:    4.5,
			Learned: true,
		})
		if err != nil {
			t.Fatal(err)
		}

		engine, err := opentivec.NewEngine(opentivec.Config{
			Secret:     "anchor-demote-secret",
			Store:      memory.New(),
			Matcher:    poisonedMatcher,
			RiskScorer: poisonedRisk,
		})
		if err != nil {
			t.Fatal(err)
		}
		l, err := adaptive.Attach(engine, adaptive.Config{})
		if err != nil {
			t.Fatal(err)
		}
		defer l.Close()

		// Initially seeded from Engine's unblocked models.
		cpBefore := l.Checkpoint()
		if cpBefore.AnchorMatcher == nil || !cpBefore.AnchorMatcher.Learned ||
			cpBefore.AnchorRisk == nil || !cpBefore.AnchorRisk.Learned {
			t.Fatalf("expected initial anchors seeded from active Engine models: %+v", cpBefore)
		}

		// Operator blocks/rolls back the poisoned models AFTER Attach.
		engine.BlockModelDigests(poisonedMatcher.Digest(), poisonedRisk.Digest())
		cpAfter := l.Checkpoint()
		if cpAfter.AnchorMatcher != nil && cpAfter.AnchorMatcher.Learned {
			t.Fatalf("blocked Matcher remained L2 regularization anchor after blocklist update: %+v", cpAfter.AnchorMatcher)
		}
		if cpAfter.AnchorRisk != nil && cpAfter.AnchorRisk.Learned {
			t.Fatalf("blocked RiskModel remained L2 regularization anchor after blocklist update: %+v", cpAfter.AnchorRisk)
		}

		// Also verify FromCheckpoint strips an anchor whose digest appears in BlockedDigests.
		rawTampered := cpBefore
		rawTampered.BlockedDigests = []string{poisonedMatcher.Digest(), poisonedRisk.Digest()}
		lFromTampered, err := adaptive.FromCheckpoint(rawTampered, adaptive.Config{})
		if err != nil {
			t.Fatalf("FromCheckpoint: %v", err)
		}
		defer lFromTampered.Close()
		cpSanitized := lFromTampered.Checkpoint()
		if (cpSanitized.AnchorMatcher != nil && cpSanitized.AnchorMatcher.Learned) ||
			(cpSanitized.AnchorRisk != nil && cpSanitized.AnchorRisk.Learned) {
			t.Fatalf("FromCheckpoint retained blocklisted training anchor: %+v", cpSanitized)
		}
	})
}

func TestNormalTrafficRotationStillTrainsRisk(t *testing.T) {
	l := riskLearner(t, adaptive.Config{}, nil)
	// More than 4096 ring slots + 512 sampled slots + 32768 / 4 identities.
	// Use the same timestamp so a spurious wildcard would cover every pair.
	for i := range 13000 {
		id := fmt.Sprint("visitor-", i)
		d := riskDecision(id, id, "", 0)
		d.Decision.Identifiers = []telemetry.DigestRef{
			{Kind: "device", Digest: id}, {Kind: "subject", Digest: id},
			{Kind: "session", Digest: id}, {Kind: "ip", Digest: id},
		}
		l.Ingest(d, "")
	}
	for i := range 64 {
		id := fmt.Sprint("bad-", i)
		d := riskDecision(id, id, "", 0)
		d.Decision.Risk = telemetry.RiskFeatures{ProtoTamper: true, CanvasNoise: true, ChurnCount: 4}
		l.Ingest(d, "")
		l.Ingest(riskBan("ban-"+id, "device", id, time.Second), "")
	}
	now := riskEpoch.Add(25 * time.Hour)
	if losses := l.ExportRiskDatasetOptions(now).ScopedCandidateLosses; len(losses) != 0 {
		t.Fatalf("ordinary rotation reported %d unrelated losses", len(losses))
	}
	got := l.Step(now).Risk
	if got.LossTaintedBans != 0 || got.TrainPositives+got.ValPositives != 64 || !got.Published {
		t.Fatalf("normal traffic starved risk training: %+v", got)
	}
}

func TestSteadyTrafficRotationKeepsUnrelatedPairs(t *testing.T) {
	l := riskLearner(t, adaptive.Config{}, nil)
	for i := range 70000 {
		id := fmt.Sprint("visitor-", i)
		l.Ingest(riskDecision(id, id, "", time.Duration(i)*24*time.Hour/70000), "")
	}
	for i := range 64 {
		id := fmt.Sprint("bad-", i)
		at := 22*time.Hour + time.Duration(i)*2*time.Hour/64
		l.Ingest(riskDecision(id, id, "", at), "")
		l.Ingest(riskBan("ban-"+id, "device", id, at+time.Second), "")
	}
	ds := rollingRiskDataset(l, 25*time.Hour)
	if ds.LossTaintedBans != 0 || ds.Positives != 64 {
		t.Fatalf("got %d positives and %d tainted bans, want 64 and 0", ds.Positives, ds.LossTaintedBans)
	}
}

func TestNormalRotationDoesNotReportFeedbackLosses(t *testing.T) {
	l := riskLearner(t, adaptive.Config{}, nil)
	for i := range 5000 {
		id := fmt.Sprint("visitor-", i)
		l.Ingest(riskDecision(id, id, "", time.Duration(i)*time.Millisecond), "")
	}
	for _, source := range []*adaptive.Learner{l, riskLearner(t, adaptive.Config{}, l)} {
		if n := len(source.FeedbackLosses(riskEpoch.Add(time.Minute))); n != 0 {
			t.Errorf("ordinary rotation reported %d feedback losses", n)
		}
	}
}

func TestRebinRestoresMissingDecisionKeys(t *testing.T) {
	l := riskLearner(t, adaptive.Config{MaxDecisionEvents: 32}, nil)
	l.Ingest(riskDecision("kept", "d", "", 0), "")
	cp := l.Checkpoint()
	cp.Window.TriggerDecisions = nil
	cp.Window.DecisionBuckets[0].Items[0].Key = ""
	cp.Window.DecisionBuckets[0].ID++ // force rebin without evicting the item
	resumed, err := adaptive.FromCheckpoint(cp, adaptive.Config{MaxDecisionEvents: 32})
	if err != nil {
		t.Fatal(err)
	}
	defer resumed.Close()
	window := resumed.Checkpoint().Window
	if key := window.DecisionBuckets[0].Items[0].Key; key != "id:kept" || len(window.ScopedCandidateLosses) != 0 {
		t.Fatalf("restored key %q with losses %v", key, window.ScopedCandidateLosses)
	}
	resumed.Ingest(riskBan("late", "device", "d", time.Minute), "")
	if ds := rollingRiskDataset(resumed, time.Hour); ds.Positives != 1 || ds.LossTaintedBans != 0 {
		t.Fatalf("lost trigger after rebin: %+v", ds)
	}
}

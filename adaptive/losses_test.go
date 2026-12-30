package adaptive

import (
	"context"
	"fmt"
	"reflect"
	"runtime"
	"testing"
	"time"

	"github.com/yaklang/opentivec"
	"github.com/yaklang/opentivec/store/memory"
	"github.com/yaklang/opentivec/telemetry"
	"github.com/yaklang/opentivec/train"
)

func TestScopedLossBudgetAndRestore(t *testing.T) {
	at := time.Unix(1_800_000_000, 0)
	span := telTimeRange{Start: at, End: at}
	var live scopedLossTable
	const protected = "z\x00device\x00first"
	live.record(protected, span)
	for i := range maxScopedExactKeys {
		live.record(fmt.Sprintf("a\x00device\x00%d", i), span)
	}
	var restored scopedLossTable
	restored.restore(live.export())
	for _, table := range []*scopedLossTable{&live, &restored} {
		table.record("a\x00device\x00new", span)
		table.record("b\x00device\x00one", span)
		got := table.export()
		if got[protected] == nil || got["b\x00device\x00one"] == nil ||
			got["a"+ownerWildcard] == nil || got["z"+ownerWildcard] != nil || got["b"+ownerWildcard] != nil {
			t.Fatal("only tenant a should have an overflow interval")
		}
	}
	if !reflect.DeepEqual(live.export(), restored.export()) {
		t.Fatal("restart changed loss coverage")
	}
	live.compactBefore(at.Add(time.Second))
	if len(live) != 0 {
		t.Fatal("expired owner partitions survived compaction")
	}
}

func TestScopedLossRestoreMergesOverflowWithWildcard(t *testing.T) {
	at := time.Unix(1_800_000_000, 0)
	span := func(start, end time.Duration) telTimeRange {
		return telTimeRange{Start: at.Add(start), End: at.Add(end)}
	}
	const wildcard = "a" + ownerWildcard
	in := map[string][]telTimeRange{
		wildcard:           {span(0, time.Minute)},
		"a\x00device\x00x": {span(4*time.Minute, 5*time.Minute), span(time.Minute, 2*time.Minute)},
		"a\x00device\x00y": {span(3*time.Minute, 4*time.Minute)},
		"b\x00device\x00x": {span(0, 0)},
	}
	for i := range maxScopedExactKeys {
		in[fmt.Sprintf("a\x00device\x00%05d", i)] = []telTimeRange{span(0, 0)}
	}
	var table scopedLossTable
	table.restore(in)
	want := []telTimeRange{span(0, 2*time.Minute), span(3*time.Minute, 5*time.Minute)}
	if got := table["a"][wildcard].spans; !reflect.DeepEqual(got, want) {
		t.Fatalf("restored wildcard = %v, want %v", got, want)
	}
	if len(table["a"]) != maxScopedExactKeys+1 || table["b"]["b\x00device\x00x"] == nil {
		t.Fatal("restore changed per-owner budgets")
	}
}

func TestMalformedRiskEventsDoNotClaimNamespaceOrEventID(t *testing.T) {
	l, err := New(Config{})
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	for _, ev := range []telemetry.Event{
		{ID: "d", Kind: telemetry.KindDecision},
		{ID: "b", Kind: telemetry.KindBan},
		{ID: "b", Kind: telemetry.KindBan, Ban: &telemetry.BanEvent{Scope: "site"}},
		{ID: "l", Kind: telemetry.KindLift},
		{ID: "l", Kind: telemetry.KindLift, Lift: &telemetry.LiftEvent{Scope: "site"}},
	} {
		ev.Owner = "owner"
		l.Ingest(ev, "invalid")
	}
	if len(l.window.riskNamespaces) != 0 || len(l.window.seenSet) != 0 || l.Stats() != (LearnerStats{}) || l.Cursor() != "invalid" {
		t.Fatal("malformed events should only advance the stream cursor")
	}
	l.Ingest(telemetry.Event{ID: "d", Kind: telemetry.KindDecision, Owner: "owner", Decision: &telemetry.DecisionEvent{}}, "corrected")
	if l.Stats().IngestedEvents != 1 {
		t.Fatal("malformed event hid its corrected delivery")
	}
}

func TestRiskNamespaceAdmissionIsAtomicAndDeduplicated(t *testing.T) {
	l, err := New(Config{})
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	at := time.Unix(1_800_000_000, 0)
	for i := range maxRiskNamespaces - 1 {
		l.window.trackRiskNamespace(fmt.Sprint(i), at)
	}
	ban := telemetry.Event{ID: "two-new", Kind: telemetry.KindBan, Owner: "new", Time: at,
		Ban: &telemetry.BanEvent{Scope: "site", EntityID: "b", Identifiers: []telemetry.DigestRef{{Kind: "device", Digest: "d"}}}}
	l.Ingest(ban, "1")
	l.Ingest(ban, "2")
	if len(l.window.riskNamespaces) != maxRiskNamespaces-1 || len(l.window.banLosses) != 0 || !l.window.lastUntrackedRisk.Equal(at) {
		t.Fatal("rejected ban left a partial namespace or missed the gap")
	}
	if s := l.Stats(); s.UntrackedRiskEvents != 1 || s.DuplicateEvents != 1 || l.Cursor() != "2" {
		t.Fatalf("replayed ban affected admission twice: %+v", s)
	}
	// Owner and scope coincide, so the last slot is sufficient.
	l.Ingest(telemetry.Event{ID: "last", Kind: telemetry.KindBan, Owner: "last", Time: at,
		Ban: &telemetry.BanEvent{Scope: "last", EntityID: "last"}}, "")
	if ns, ok := l.window.riskNamespaces["last"]; !ok || !ns.MissingThrough.Equal(at) {
		t.Fatal("last slot was unavailable or missing history was forgotten")
	}
	// Existing owners still need quarantine evidence for an untracked site.
	ban.ID, ban.Owner = "known", "0"
	l.Ingest(ban, "")
	if l.window.banLosses["0"]["0\x00device\x00d"] == nil || l.window.scopedTriggerLosses["0"]["0\x00device\x00d"] == nil {
		t.Fatal("rejected site ban lost quarantine or trigger evidence for the existing owner")
	}
	resumed, err := FromCheckpoint(l.Checkpoint(), Config{})
	if err != nil {
		t.Fatal(err)
	}
	defer resumed.Close()
	resumed.Ingest(ban, "3")
	if s := resumed.Stats(); s.UntrackedRiskEvents != 2 || s.DuplicateEvents != 2 || s.IngestedEvents != 1 {
		t.Fatalf("restart recounted a rejected event: %+v", s)
	}
}

func TestNamespaceSaturationDoesNotExtendExistingGaps(t *testing.T) {
	l, err := New(Config{})
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	at := time.Unix(1_800_000_000, 0)
	for i := range maxRiskNamespaces {
		l.window.trackRiskNamespace(fmt.Sprint(i), at)
	}
	ban := func(owner string, ts time.Time) telemetry.Event {
		// Separate bans for one owner need distinct event keys.
		return telemetry.Event{Kind: telemetry.KindBan, Owner: owner, Time: ts,
			Ban: &telemetry.BanEvent{Scope: owner, EntityID: owner, Trigger: &telemetry.RiskFeatures{ProtoTamper: true}}}
	}
	rejected := ban("late", at.Add(time.Hour))
	l.Ingest(rejected, "")
	l.Ingest(ban("0", at.Add(time.Hour)), "")
	if l.Stats().UntrackedRiskEvents != 1 {
		t.Fatal("missing capacity rejection")
	}
	now := at.Add(l.window.quarantineRetention + time.Minute)
	if d := l.Step(now).Risk; d.TrainPositives+d.ValPositives != 1 {
		t.Fatalf("saturation affected resident owner: %+v", d)
	}
	l.Ingest(rejected, "")
	if s := l.Stats(); s.DuplicateEvents != 1 || s.IngestedEvents != 1 {
		t.Fatalf("replay after capacity freed was treated as a new ban: %+v", s)
	}
	l.Ingest(ban("late", now), "")
	resumed, err := FromCheckpoint(l.Checkpoint(), Config{})
	if err != nil {
		t.Fatal(err)
	}
	defer resumed.Close()
	for _, source := range []*Learner{l, resumed} {
		if d := source.Step(now).Risk; d.LossTaintedBans != 1 {
			t.Fatalf("unknown history admitted: %+v", d)
		}
		if d := source.Step(now.Add(time.Hour)).Risk; d.TrainPositives+d.ValPositives != 1 || d.LossTaintedBans != 0 {
			t.Fatalf("rejoined namespace did not recover: %+v", d)
		}
	}
}

func TestDroppedChannelDecisionDoesNotReassignCorrectedTrigger(t *testing.T) {
	e, err := opentivec.NewEngine(opentivec.Config{Secret: "test", Store: memory.New()})
	if err != nil {
		t.Fatal(err)
	}
	cfg := Config{ChannelBufferSize: 1}
	l, err := Attach(e, cfg)
	if err != nil {
		t.Fatal(err)
	}
	at := time.Unix(1_800_000_000, 0)
	sub := telemetry.DigestRef{Kind: "subject", Digest: "s"}
	session := telemetry.DigestRef{Kind: "session", Digest: "z"}
	decision := func(owner, id string, sec int, refs ...telemetry.DigestRef) telemetry.Event {
		return telemetry.Event{Owner: owner, ID: id, Kind: telemetry.KindDecision, Time: at.Add(time.Duration(sec) * time.Second),
			Decision: &telemetry.DecisionEvent{Allowed: true, Identifiers: refs}}
	}
	ban := func(owner, id string, sec int, ref telemetry.DigestRef) telemetry.Event {
		return telemetry.Event{Owner: owner, ID: id, Kind: telemetry.KindBan, Time: at.Add(time.Duration(sec) * time.Second),
			Ban: &telemetry.BanEvent{EntityID: id, Scope: owner, Identifiers: []telemetry.DigestRef{ref}}}
	}
	l.Ingest(decision("a", "corrected", 0, sub, session), "")
	l.Ingest(decision("b", "other", 0, sub), "")
	// The worker can remove one event but cannot consume it while mu is held.
	// Once a second event is accepted it fills the observation lane, so the
	// newest request drops. Rejected fingers leave no decision loss behind.
	l.mu.Lock()
	for s := l.channelSink.Stats(); s.Emitted-s.Dropped < 2; s = l.channelSink.Stats() {
		l.channelSink.Emit(t.Context(), telemetry.Event{Owner: "a", Kind: telemetry.KindFinger, Time: at})
		runtime.Gosched()
	}
	l.channelSink.Emit(t.Context(), decision("a", "latest", 3, sub))
	l.mu.Unlock()
	l.Ingest(ban("a", "first", 4, sub), "")
	l.Ingest(ban("a", "second", 5, session), "")
	l.Ingest(telemetry.Event{Owner: "a", ID: "lift", Kind: telemetry.KindLift, Time: at.Add(6 * time.Second),
		Lift: &telemetry.LiftEvent{EntityID: "second", Scope: "a", FalsePositive: true}}, "")
	l.Ingest(ban("b", "unrelated", 4, sub), "")
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	if stats := l.ChannelStats(); stats.DroppedByKind[telemetry.KindDecision] != 1 || stats.DroppedFeedback != 0 {
		t.Fatalf("unexpected channel loss: %+v", stats)
	}
	data, err := l.MarshalCheckpoint()
	if err != nil {
		t.Fatal(err)
	}
	restored, err := UnmarshalCheckpoint(data, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer restored.Close()
	for _, source := range []*Learner{l, restored} {
		now := at.Add(time.Hour)
		_, window := source.ExportWindowEvents(now)
		ds := train.BuildRiskDataset(window, source.ExportRiskDatasetOptions(now))
		if ds.LossTaintedBans == 0 || len(ds.Samples) != 1 || ds.Samples[0].Owner != "b" || ds.Positives != 1 {
			t.Fatalf("dropped decision reassigned a trigger or affected another owner: %+v", ds)
		}
	}
}

func TestDroppedDecisionBacklogIsBoundedAndScoped(t *testing.T) {
	cfg := Config{MaxDecisionEvents: 1}
	l, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	at := time.Unix(1_800_000_000, 0)
	w := l.window
	w.trackRiskNamespace("resident", at)
	d := telemetry.Event{Kind: telemetry.KindDecision, Time: at, Owner: "first",
		Decision: &telemetry.DecisionEvent{DeviceDigest: "d", Identifiers: []telemetry.DigestRef{{Kind: "subject", Digest: "s"}}}}
	drop := w.channelDropHandler()
	drop(telemetry.Event{Kind: telemetry.KindFinger, Owner: "ignored", Time: at})
	drop(d)
	for i := range maxRiskNamespaces {
		d.Owner = fmt.Sprint(i)
		drop(d)
	}
	d.Owner = "untracked"
	drop(d)
	d.Owner = "resident"
	drop(d)
	if len(w.drops.events) != 1 || len(w.drops.gaps) != maxRiskNamespaces+1 || w.drops.rejected != 1 {
		t.Fatal("an untracked owner displaced evidence for an active namespace")
	}
	cp := l.Checkpoint()
	if !cp.Window.RiskNamespaces["resident"].MissingThrough.Equal(at) || !cp.Window.LastUntrackedRisk.Equal(at) {
		t.Fatal("missing backlog gaps at checkpoint")
	}
	if len(cp.Window.EntityLinks) != 1 || len(cp.Window.ScopedCandidateLosses["first\x00device\x00d"]) != 1 {
		t.Fatal("lost a decision's identity edge or candidate loss")
	}
	if cp.Stats.UntrackedRiskEvents != 3 || cp.Stats != l.Stats() {
		t.Fatalf("unexpected rejected drop count: %+v", cp.Stats)
	}
	if len(l.ExportRiskDatasetOptions(at.Add(w.quarantineRetention+time.Second)).IncompleteNamespaces) != 0 {
		t.Fatal("expired queue gaps held back new samples")
	}
}

func TestCompactionClearsPointerTails(t *testing.T) {
	w := newRollingWindow(normalizeConfig(nil, Config{}))
	first, second := &RiskFeedbackEntry{id: 1, indexedIDs: []string{"id"}}, &RiskFeedbackEntry{id: 2}
	bans := []*RiskFeedbackEntry{first, second}
	w.activeBanIndex["id"] = bans
	w.detachRiskEntry(first, false)
	if bans[0] != second || bans[1] != nil {
		t.Fatal("ban index retained a stale pointer")
	}

	links := w.entityLinks
	refs := []telemetry.DigestRef{{Kind: "subject", Digest: "s"}}
	at := time.Unix(1800000000, 0)
	links.observe("site", "d", refs, at)
	links.observe("site", "d", refs, at.Add(2*links.retention))
	key, _, _ := extractCanonicalStrongLink("site", "d", refs, at)
	elems := links.byTuple[key]
	links.removeElemFromTuple(key, elems[0])
	if elems[0] == nil || elems[1] != nil {
		t.Fatal("identity link index retained a stale pointer")
	}
}

func TestChannelDecisionDropAllocations(t *testing.T) {
	w := newRollingWindow(normalizeConfig(nil, Config{MaxDecisionEvents: 128}))
	entered, resume := make(chan struct{}, 1), make(chan struct{})
	sink := telemetry.NewChannelSink(telemetry.ChannelConfig{
		BufferSize: 1, OnDrop: w.channelDropHandler(),
		Target: telemetry.SinkFunc(func(context.Context, telemetry.Event) {
			entered <- struct{}{}
			<-resume
		}),
	})
	defer sink.Close()
	defer close(resume)
	ev := telemetry.Event{Owner: "a", Kind: telemetry.KindDecision, Time: time.Unix(1800000000, 0),
		Decision: &telemetry.DecisionEvent{DeviceDigest: "d", Identifiers: []telemetry.DigestRef{{Kind: "subject", Digest: "s"}}}}
	ctx := t.Context()
	sink.Emit(ctx, ev)
	<-entered
	sink.Emit(ctx, ev) // fill the queue while the worker is blocked
	if n := testing.AllocsPerRun(100, func() { sink.Emit(ctx, ev) }); n != 0 {
		t.Fatalf("steady-state backpressure allocated %v times per decision", n)
	}
	w.drainDecisionDrops()
	if len(w.scopedCandidateLosses["a"]) != 2 || w.entityLinks.order.Len() != 1 {
		t.Fatal("missing dropped decision identities")
	}
}

func TestDroppedCredentialEventsDoNotTaintRiskSamples(t *testing.T) {
	at := time.Unix(1_800_000_000, 0)
	for _, tc := range []struct {
		kind    telemetry.EventKind
		tainted int
	}{
		{telemetry.KindRecover, 0},
		{telemetry.KindTwinSplit, 0},
		{telemetry.KindBan, 1},
		{telemetry.KindLift, 1},
		{telemetry.KindFeedback, 1},
	} {
		t.Run(string(tc.kind), func(t *testing.T) {
			e, err := opentivec.NewEngine(opentivec.Config{Secret: "test", Store: memory.New()})
			if err != nil {
				t.Fatal(err)
			}
			l, err := Attach(e, Config{})
			if err != nil {
				t.Fatal(err)
			}
			defer l.Close()
			l.Ingest(telemetry.Event{ID: "ban", Kind: telemetry.KindBan, Owner: "a", Time: at,
				Ban: &telemetry.BanEvent{Scope: "a", EntityID: "b", Trigger: &telemetry.RiskFeatures{ProtoTamper: true}}}, "")
			// A closed channel drops every event.
			if err := l.channelSink.Close(); err != nil {
				t.Fatal(err)
			}
			l.channelSink.Emit(t.Context(), telemetry.Event{Kind: tc.kind, Owner: "b", Time: at})

			now := at.Add(time.Hour)
			if len(l.FeedbackLosses(now)) != 1 {
				t.Fatal("dropped event is missing from the reported losses")
			}
			restored, err := FromCheckpoint(l.Checkpoint(), Config{})
			if err != nil {
				t.Fatal(err)
			}
			defer restored.Close()
			for _, source := range []*Learner{l, restored} {
				_, window := source.ExportWindowEvents(now)
				ds := train.BuildRiskDataset(window, source.ExportRiskDatasetOptions(now))
				if ds.LossTaintedBans != tc.tainted || ds.Positives != 1-tc.tainted {
					t.Fatalf("positives=%d tainted=%d, want tainted=%d", ds.Positives, ds.LossTaintedBans, tc.tainted)
				}
			}
		})
	}
}

func TestCandidateLossBudgetAcrossOwners(t *testing.T) {
	w := newRollingWindow(normalizeConfig(nil, Config{}))
	at := time.Unix(1800000000, 0)
	drop := w.channelDropHandler()
	// Fill the shared budget with separate owners. Two keys per owner
	// are reserved even when no shared space remains.
	const extra = maxScopedExactKeys - reservedCandidateKeys
	for i, remaining := 0, maxSharedCandidateKeys; remaining > 0; i, remaining = i+1, remaining-extra {
		n := reservedCandidateKeys + min(extra, remaining)
		for j := range n {
			drop(telemetry.Event{Owner: fmt.Sprint(i), Kind: telemetry.KindDecision, Time: at,
				Decision: &telemetry.DecisionEvent{DeviceDigest: fmt.Sprint(j)}})
		}
		w.drainDecisionDrops()
	}
	record := func(window *rollingWindow, owner, device string, ts time.Time) {
		window.recordCandidateLoss(telemetry.Event{Owner: owner, Time: ts, Decision: &telemetry.DecisionEvent{DeviceDigest: device}})
	}
	record(w, "site", "a", at)
	record(w, "site", "b", at)
	record(w, "site", "overflow", at)
	record(w, "other", "first", at)
	for _, window := range []*rollingWindow{w, restoredWindow(t, w)} {
		record(window, "site", "next", at.Add(time.Second))
		got := window.snapshot().ScopedCandidateLosses
		if len(got["site"+ownerWildcard]) != 2 || got["site\x00device\x00next"] != nil {
			t.Fatal("new keys did not coalesce within their owner")
		}
		if got["site\x00device\x00a"] == nil || got["other\x00device\x00first"] == nil || got["other"+ownerWildcard] != nil {
			t.Fatal("lost an existing key or another owner's precision")
		}
		window.compact(at.Add(window.lossRetentionHorizon() + time.Minute))
		if len(window.scopedCandidateLosses) != 0 || window.sharedCandidateKeys != 0 {
			t.Fatal("expired losses still occupy the budget")
		}
	}
}

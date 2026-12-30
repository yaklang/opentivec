package adaptive

import (
	"math"
	"testing"
	"time"

	"github.com/yaklang/opentivec/telemetry"
	"github.com/yaklang/opentivec/train"
)

func TestExternalFeedbackEntityPrecedenceQuarantineAndLinkLosses(t *testing.T) {
	t0 := time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC)
	ref := t0.Add(48 * time.Hour)

	// Clean decision carries only device:dev-a; later FN links subject:sub-z + device:dev-a.
	// Representative must follow subject > device precedence (not lexical "device:" < "subject:")
	// and quarantine the same-device clean decision so it cannot leak into the opposite split.
	linkedIDs := []telemetry.DigestRef{
		{Kind: "device", Digest: "dev-a"},
		{Kind: "subject", Digest: "sub-z"},
	}
	events := []telemetry.Event{
		{
			ID: "clean-dev-a", Kind: telemetry.KindDecision, Time: t0, Owner: "app.example",
			Decision: &telemetry.DecisionEvent{
				DeviceDigest: "dev-a",
				Identifiers:  []telemetry.DigestRef{{Kind: "device", Digest: "dev-a"}},
				Allowed:      true,
			},
		},
		{
			ID: "fn-sub-z", Kind: telemetry.KindFeedback, Time: t0.Add(3 * time.Hour), Owner: "app.example",
			Feedback: &telemetry.FeedbackEvent{
				Scope:       "app.example",
				Label:       telemetry.FeedbackFalseNegative,
				Identifiers: linkedIDs,
				Features:    &telemetry.RiskFeatures{ProtoTamper: true},
			},
		},
	}

	opts := train.RiskDatasetOptions{
		ReferenceTime:    ref,
		MinMaturity:      24 * time.Hour,
		QuarantineWindow: 24 * time.Hour,
		TriggerWindow:    5 * time.Minute,
	}
	ds := train.BuildRiskDataset(events, opts)
	stats, _ := mergeExternalFeedback(ds, events, opts)

	if ds.QuarantinedDecisions != 1 || ds.Negatives != 0 || ds.Positives != 1 || stats.positives != 1 {
		t.Fatalf("expected clean decision quarantined and 1 FN kept, got ds=%+v stats=%+v", ds, stats)
	}
	wantKey := "app.example\x00subject:sub-z"
	if ds.Samples[0].EntityKey != wantKey {
		t.Fatalf("expected subject>device EntityKey %q, got %q", wantKey, ds.Samples[0].EntityKey)
	}

	// When LinkLosses excludes device:dev-a, the entire component must be excluded fail-closed.
	losses := make(train.RiskLinkLosses, 16)
	losses.Record(train.RiskEntityLink{
		Owner:       "app.example",
		Time:        t0,
		Identifiers: []telemetry.DigestRef{{Kind: "device", Digest: "dev-a"}},
	}, ref.Add(time.Hour))
	opts.LinkLosses = losses

	dsLost := train.BuildRiskDataset(events, opts)
	mergeExternalFeedback(dsLost, events, opts)
	if len(dsLost.Samples) != 0 || dsLost.LossTaintedBans == 0 {
		t.Fatalf("expected LinkLosses-tainted component excluded, got %+v", dsLost)
	}
}

func TestExternalFeedbackPostQuarantineWeightCaps(t *testing.T) {
	t0 := time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC)
	ref := t0.Add(48 * time.Hour)

	// Clean A is quarantined by FN A (compacting ds.Samples). Entity B has both a mature clean
	// decision and an external FP feedback; Entity A has two FN positives. Both negative (clean+FP)
	// and positive (2x FN) totals must be capped to MaxEntityCleanWeight after compaction.
	events := []telemetry.Event{
		{
			ID: "clean-A", Kind: telemetry.KindDecision, Time: t0, Owner: "app.example",
			Decision: &telemetry.DecisionEvent{
				Identifiers: []telemetry.DigestRef{{Kind: "subject", Digest: "sub-A"}},
				Allowed:     true,
			},
		},
		{
			ID: "clean-B", Kind: telemetry.KindDecision, Time: t0.Add(time.Minute), Owner: "app.example",
			Decision: &telemetry.DecisionEvent{
				Identifiers: []telemetry.DigestRef{{Kind: "subject", Digest: "sub-B"}},
				Allowed:     true,
			},
		},
		{
			ID: "fp-B", Kind: telemetry.KindFeedback, Time: t0.Add(2 * time.Hour), Owner: "app.example",
			Feedback: &telemetry.FeedbackEvent{
				Scope: "app.example", Label: telemetry.FeedbackFalsePositive,
				Identifiers: []telemetry.DigestRef{{Kind: "subject", Digest: "sub-B"}},
				Features:    &telemetry.RiskFeatures{TLSMismatch: true},
			},
		},
		{
			ID: "fn-A-1", Kind: telemetry.KindFeedback, Time: t0.Add(3 * time.Hour), Owner: "app.example",
			Feedback: &telemetry.FeedbackEvent{
				Scope: "app.example", Label: telemetry.FeedbackFalseNegative,
				Identifiers: []telemetry.DigestRef{{Kind: "subject", Digest: "sub-A"}},
				Features:    &telemetry.RiskFeatures{ProtoTamper: true},
			},
		},
		{
			ID: "fn-A-2", Kind: telemetry.KindFeedback, Time: t0.Add(4 * time.Hour), Owner: "app.example",
			Feedback: &telemetry.FeedbackEvent{
				Scope: "app.example", Label: telemetry.FeedbackFalseNegative,
				Identifiers: []telemetry.DigestRef{{Kind: "subject", Digest: "sub-A"}},
				Features:    &telemetry.RiskFeatures{HeaderMismatch: true},
			},
		},
	}

	opts := train.RiskDatasetOptions{
		ReferenceTime:        ref,
		MinMaturity:          24 * time.Hour,
		QuarantineWindow:     24 * time.Hour,
		MaxEntityCleanWeight: 1.5,
	}
	ds := train.BuildRiskDataset(events, opts)
	mergeExternalFeedback(ds, events, opts)

	var posSumA, negSumB float64
	for _, s := range ds.Samples {
		if s.EntityKey == "app.example\x00subject:sub-A" && s.Label >= 0.5 {
			posSumA += s.Weight
		}
		if s.EntityKey == "app.example\x00subject:sub-B" && s.Label < 0.5 {
			negSumB += s.Weight
		}
	}
	if math.Abs(posSumA-1.5) > 1e-9 {
		t.Fatalf("expected entity A positive weights capped to 1.5, got %.6f", posSumA)
	}
	if math.Abs(negSumB-1.5) > 1e-9 {
		t.Fatalf("expected entity B combined clean+FP weights capped to 1.5, got %.6f", negSumB)
	}
}

func TestExternalFeedbackUnpairedQuarantineAndCandidateLossFailClosed(t *testing.T) {
	t0 := time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC)
	ref := t0.Add(48 * time.Hour)

	// Part 1: Featureless FN arriving 1h after clean decision (outside 5m TriggerWindow)
	// cannot pair a training sample, yet MUST still quarantine the mature clean decision.
	unpairedEvents := []telemetry.Event{
		{
			ID: "clean-late", Kind: telemetry.KindDecision, Time: t0, Owner: "app.example",
			Decision: &telemetry.DecisionEvent{
				Identifiers: []telemetry.DigestRef{{Kind: "subject", Digest: "sub-late"}},
				Allowed:     true,
			},
		},
		{
			ID: "fn-late-no-features", Kind: telemetry.KindFeedback, Time: t0.Add(time.Hour), Owner: "app.example",
			Feedback: &telemetry.FeedbackEvent{
				Scope:       "app.example",
				Label:       telemetry.FeedbackFalseNegative,
				Identifiers: []telemetry.DigestRef{{Kind: "subject", Digest: "sub-late"}},
			},
		},
	}
	opts := train.RiskDatasetOptions{
		ReferenceTime:    ref,
		MinMaturity:      24 * time.Hour,
		QuarantineWindow: 24 * time.Hour,
		TriggerWindow:    5 * time.Minute,
	}
	ds1 := train.BuildRiskDataset(unpairedEvents, opts)
	stats1, _ := mergeExternalFeedback(ds1, unpairedEvents, opts)
	if ds1.QuarantinedDecisions != 1 || len(ds1.Samples) != 0 || stats1.unpaired != 1 {
		t.Fatalf("expected unpaired featureless FN to quarantine clean decision, got ds=%+v stats=%+v", ds1, stats1)
	}

	// Part 2: Featureless feedback with an older DecisionEvent in TriggerWindow MUST fail-closed
	// when ScopedCandidateLosses overlaps [ts - TriggerWindow, ts].
	lossEvents := []telemetry.Event{
		{
			ID: "older-dec", Kind: telemetry.KindDecision, Time: t0.Add(time.Minute), Owner: "app.example",
			Decision: &telemetry.DecisionEvent{
				Identifiers: []telemetry.DigestRef{{Kind: "subject", Digest: "sub-loss"}},
				Allowed:     false,
				Risk:        telemetry.RiskFeatures{TLSMismatch: true},
			},
		},
		{
			ID: "fp-loss", Kind: telemetry.KindFeedback, Time: t0.Add(4 * time.Minute), Owner: "app.example",
			Feedback: &telemetry.FeedbackEvent{
				Scope:       "app.example",
				Label:       telemetry.FeedbackFalsePositive,
				Identifiers: []telemetry.DigestRef{{Kind: "subject", Digest: "sub-loss"}},
			},
		},
	}
	opts.ScopedCandidateLosses = map[string][]telemetry.TimeRange{
		"app.example\x00subject\x00sub-loss": {{Start: t0.Add(2 * time.Minute), End: t0.Add(3 * time.Minute)}},
	}
	ds2 := train.BuildRiskDataset(lossEvents, opts)
	stats2, _ := mergeExternalFeedback(ds2, lossEvents, opts)
	if len(ds2.Samples) != 0 || ds2.LossTaintedBans != 1 || stats2.negatives != 0 {
		t.Fatalf("expected ScopedCandidateLosses to block fallback pairing, got ds=%+v stats=%+v", ds2, stats2)
	}
}

func makeIPOnlyBanTriggerFixtures(t0 time.Time) ([]telemetry.Event, []telemetry.DigestRef) {
	strongRefs := []telemetry.DigestRef{
		{Kind: "subject", Digest: "A"},
		{Kind: "device", Digest: "3"},
	}
	decRefs := []telemetry.DigestRef{
		{Kind: "ip", Digest: "a"},
		{Kind: "subject", Digest: "A"},
		{Kind: "device", Digest: "3"},
	}
	baseEvents := []telemetry.Event{
		{
			ID: "dec-ip-strong", Kind: telemetry.KindDecision, Time: t0, Owner: "app.example",
			Decision: &telemetry.DecisionEvent{
				DeviceDigest: "3", Identifiers: decRefs, Allowed: false,
				Risk: telemetry.RiskFeatures{HeaderMismatch: true},
			},
		},
		{
			ID: "ban-ip-only", Kind: telemetry.KindBan, Time: t0.Add(time.Minute), Owner: "app.example",
			Ban: &telemetry.BanEvent{
				Scope: "app.example", EntityID: "ent-ban-1",
				Identifiers: []telemetry.DigestRef{{Kind: "ip", Digest: "a"}},
			},
		},
	}
	return baseEvents, strongRefs
}

func TestIPOnlyBanPreservesStrongTriggerEntityWithExternalFeedback(t *testing.T) {
	t0 := time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC)
	baseEvents, strongRefs := makeIPOnlyBanTriggerFixtures(t0)
	ban2 := telemetry.Event{
		ID: "ban-strong", Kind: telemetry.KindBan, Time: t0.Add(2 * time.Minute), Owner: "app.example",
		Ban: &telemetry.BanEvent{
			Scope: "app.example", EntityID: "ent-ban-2", Identifiers: strongRefs,
			Trigger: &telemetry.RiskFeatures{ProtoTamper: true},
		},
	}
	neutralLift := telemetry.Event{
		ID: "neutral-lift", Kind: telemetry.KindFeedback, Time: t0.Add(3 * time.Minute), Owner: "app.example",
		Feedback: &telemetry.FeedbackEvent{
			Scope: "app.example", Label: telemetry.FeedbackManualLift, Outcome: "policy",
			Identifiers: []telemetry.DigestRef{{Kind: "subject", Digest: "unrelated"}},
			Features:    &telemetry.RiskFeatures{TLSMismatch: true},
		},
	}
	sameFN := telemetry.Event{
		ID: "fn-strong", Kind: telemetry.KindFeedback, Time: t0.Add(2 * time.Minute), Owner: "app.example",
		Feedback: &telemetry.FeedbackEvent{
			Scope: "app.example", Label: telemetry.FeedbackFalseNegative, Identifiers: strongRefs,
			Features: &telemetry.RiskFeatures{ProtoTamper: true},
		},
	}

	opts := train.RiskDatasetOptions{
		ReferenceTime:        t0.Add(time.Hour),
		TriggerWindow:        5 * time.Minute,
		QuarantineWindow:     24 * time.Hour,
		MaxEntityCleanWeight: 1.0,
	}
	byEntity := sameFN
	byEntity.Feedback = &telemetry.FeedbackEvent{Scope: "app.example", EntityID: "ent-ban-1", Label: telemetry.FeedbackFalseNegative, Features: &telemetry.RiskFeatures{}}
	for name, extra := range map[string][]telemetry.Event{
		"feedback_by_entity":                   {byEntity},
		"ban2_plus_neutral_policy_manual_lift": {ban2, neutralLift},
		"same_entity_fn_replaces_ban2":         {sameFN},
	} {
		events := append(append([]telemetry.Event(nil), baseEvents...), extra...)
		ds := train.BuildRiskDataset(events, opts)
		mergeExternalFeedback(ds, events, opts)
		assertSameStrongEntitySplitAndCap(t, name, ds, "app.example\x00subject:A", 1.0)
	}
}

func assertSameStrongEntitySplitAndCap(t *testing.T, name string, ds *train.RiskDataset, wantKey string, maxW float64) {
	t.Helper()
	if len(ds.Samples) != 2 || ds.Positives != 2 {
		t.Fatalf("%s: expected 2 positive samples, got %+v", name, ds)
	}
	var totalW float64
	for i, s := range ds.Samples {
		if s.EntityKey != wantKey {
			t.Fatalf("%s: sample[%d] EntityKey=%q, want %q", name, i, s.EntityKey, wantKey)
		}
		totalW += s.Weight
	}
	if totalW > maxW+1e-9 {
		t.Fatalf("%s: combined positive weight %.6f exceeded cap %.6f", name, totalW, maxW)
	}
	trainDS, valDS := train.SplitRiskDatasetByEntity(ds, 0.3, 42)
	if trainDS.Positives > 0 && valDS.Positives > 0 {
		t.Fatalf("%s: same entity split across train (%d) and val (%d)", name, trainDS.Positives, valDS.Positives)
	}
}

func TestFeatureFeedbackUsesScopedBanEntity(t *testing.T) {
	at := time.Unix(1800000000, 0)
	events := []telemetry.Event{
		{ID: "ban", Kind: telemetry.KindBan, Owner: "site", Time: at,
			Ban: &telemetry.BanEvent{Scope: "site", EntityID: "e", Trigger: &telemetry.RiskFeatures{},
				Identifiers: []telemetry.DigestRef{{Kind: "device", Digest: "d"}}}},
		{ID: "feedback", Kind: telemetry.KindFeedback, Owner: "site", Time: at.Add(time.Minute),
			Feedback: &telemetry.FeedbackEvent{EntityID: "e", Label: telemetry.FeedbackFalseNegative, Features: &telemetry.RiskFeatures{}}},
	}
	opts := train.RiskDatasetOptions{MaxEntityCleanWeight: 1}
	ds := BuildRiskDataset(events, opts)
	assertSameStrongEntitySplitAndCap(t, "direct", ds, "site\x00device:d", 1)
	if len(events[1].Feedback.Identifiers) != 0 {
		t.Fatal("feedback input was modified")
	}
	events[1].Feedback.Scope = "other"
	ds = BuildRiskDataset(events, opts)
	if len(ds.Samples) != 2 || ds.Samples[1].EntityKey != "site\x00entity:e" {
		t.Fatalf("unrelated scope inherited a ban: %+v", ds.Samples)
	}
}

func TestRenewedBanFeedback(t *testing.T) {
	at := time.Unix(1_800_000_000, 0)
	ban := func(id, kind, digest string, when time.Time) telemetry.Event {
		return telemetry.Event{ID: id, Kind: telemetry.KindBan, Owner: "site", Time: when,
			Ban: &telemetry.BanEvent{Scope: "site", EntityID: "e", Trigger: &telemetry.RiskFeatures{},
				Identifiers: []telemetry.DigestRef{{Kind: kind, Digest: digest}}}}
	}
	first := ban("first", "device", "a", at)
	renewal := ban("renewal", "ip", "ip", at.Add(time.Minute))
	fb := telemetry.Event{ID: "feedback", Kind: telemetry.KindFeedback, Owner: "site", Time: at.Add(2 * time.Minute),
		Feedback: &telemetry.FeedbackEvent{EntityID: "e", Label: telemetry.FeedbackFalseNegative, Features: &telemetry.RiskFeatures{}}}
	opts := train.RiskDatasetOptions{MaxEntityCleanWeight: 1, ReferenceTime: at.Add(48 * time.Hour)}

	t.Run("weight and split", func(t *testing.T) {
		for _, next := range []telemetry.Event{renewal, ban("second", "device", "b", renewal.Time)} {
			ds := BuildRiskDataset([]telemetry.Event{first, next, fb}, opts)
			if ds.Positives != 3 {
				t.Fatalf("got %d positives", ds.Positives)
			}
			var weight float64
			for _, s := range ds.Samples {
				if s.EntityKey != "site\x00device:a" {
					t.Errorf("unexpected entity %q", s.EntityKey)
				}
				weight += s.Weight
			}
			if weight > 1+1e-9 {
				t.Errorf("combined weight = %v", weight)
			}
		}
	})
	t.Run("trigger identity and distinct refs", func(t *testing.T) {
		events, _ := makeIPOnlyBanTriggerFixtures(at)
		next := ban("renewal", "ip", "b", at.Add(2*time.Minute))
		next.Owner, next.Ban.Scope, next.Ban.EntityID = "app.example", "app.example", "ent-ban-1"
		next.Ban.Identifiers = append(next.Ban.Identifiers, telemetry.DigestRef{Kind: "ip", Digest: "b"})
		events = append(events, next)
		ctx := indexFeedbackContext(events, opts)
		reconcileExistingSamples(train.BuildRiskDataset(events, opts), ctx)
		key, complete, refs := ctx.feedbackEntityKey(next.Owner, &telemetry.FeedbackEvent{EntityID: next.Ban.EntityID}, nil)
		if key != "app.example\x00subject:A" || !complete || len(refs) != 2 || refs[0].Digest != "a" || refs[1].Digest != "b" {
			t.Fatalf("key=%q complete=%v refs=%v", key, complete, refs)
		}
	})
	t.Run("quarantine", func(t *testing.T) {
		expired := ban("expired", "device", "z", at.Add(-48*time.Hour))
		clean := telemetry.Event{ID: "clean", Kind: telemetry.KindDecision, Owner: "site", Time: at,
			Decision: &telemetry.DecisionEvent{DeviceDigest: "z", Allowed: true}}
		o := opts
		o.PositiveWindow = 72 * time.Hour
		ds := BuildRiskDataset([]telemetry.Event{expired, first, clean, fb}, o)
		if ds.QuarantinedDecisions != 1 || ds.Negatives != 0 || ds.Positives != 2 {
			t.Fatalf("quarantined=%d negatives=%d positives=%d", ds.QuarantinedDecisions, ds.Negatives, ds.Positives)
		}
	})
	t.Run("link loss", func(t *testing.T) {
		events := []telemetry.Event{first, renewal, fb}
		ds := train.BuildRiskDataset(events, opts)
		o := opts
		o.LinkLosses = make(train.RiskLinkLosses, 16)
		o.LinkLosses.Record(train.RiskEntityLink{Owner: "site", Time: at, Identifiers: first.Ban.Identifiers}, o.ReferenceTime.Add(time.Hour))
		stats, _ := mergeExternalFeedback(ds, events, o)
		if stats.positives != 0 || ds.LossTaintedBans < 2 {
			t.Fatalf("feedback positives=%d tainted=%d", stats.positives, ds.LossTaintedBans)
		}
		lift := telemetry.Event{ID: "lift", Kind: telemetry.KindLift, Owner: "site", Time: at.Add(time.Hour),
			Lift: &telemetry.LiftEvent{Scope: "site", EntityID: "e", FalsePositive: true}}
		ds = BuildRiskDataset(append(events, lift), o)
		if len(ds.Samples) != 0 || ds.FalsePositiveLifts != 0 || ds.LossTaintedBans != 3 {
			t.Fatalf("incomplete entity with lift: %+v", ds)
		}
	})
}

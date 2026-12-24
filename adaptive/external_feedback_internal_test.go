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

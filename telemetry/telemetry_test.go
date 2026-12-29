package telemetry

import (
	"bytes"
	"context"
	"errors"
	"math"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/yaklang/opentivec/fingerprint"
)

func TestJSONLRoundTrip(t *testing.T) {
	var buf bytes.Buffer
	sink := NewJSONLWriter(&buf)
	ts := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)

	fA := fingerprint.Features{"gl": "gpu-vendor-a", "pf": "platform-mac"}
	fB := fingerprint.Features{"gl": "gpu-vendor-a", "pf": "platform-win"}

	sink.Emit(context.Background(), Event{
		Kind:  KindFinger,
		Time:  ts,
		Owner: "example.com",
		Finger: &FingerEvent{
			DeviceDigest: "dev-a",
			TokenDigest:  "tok-a",
			Source:       "fresh",
			Features:     fA,
		},
	})
	sink.Emit(context.Background(), Event{
		Kind:  KindRecover,
		Time:  ts.Add(time.Minute),
		Owner: "example.com",
		Recover: &RecoverEvent{
			DeviceDigest: "dev-a",
			TokenDigest:  "tok-b",
			Candidate:    fA,
			Current:      fB,
			Account:      true,
		},
	})
	sink.Emit(context.Background(), Event{
		Kind:  KindTwinSplit,
		Time:  ts.Add(2 * time.Minute),
		Owner: "example.com",
		TwinSplit: &TwinSplitEvent{
			OldDeviceDigest: "dev-a",
			OldTokenDigest:  "tok-b",
			NewDeviceDigest: "dev-b",
			NewTokenDigest:  "tok-b2",
		},
	})

	if err := sink.Err(); err != nil {
		t.Fatalf("JSONLWriter error: %v", err)
	}

	events, err := ReadJSONL(&buf)
	if err != nil {
		t.Fatalf("ReadJSONL: %v", err)
	}
	if len(events) != 3 {
		t.Fatalf("expected 3 events, got %d", len(events))
	}
	if events[0].Version != CurrentVersion || events[0].Kind != KindFinger || events[0].Finger.TokenDigest != "tok-a" {
		t.Fatalf("unexpected finger event: %+v", events[0])
	}
	if events[1].Kind != KindRecover || events[1].Recover.Candidate["pf"] != fA["pf"] || events[1].Recover.Current["pf"] != fB["pf"] {
		t.Fatalf("unexpected recover event: %+v", events[1].Recover)
	}
	if events[2].Kind != KindTwinSplit || events[2].TwinSplit.OldTokenDigest != "tok-b" || events[2].TwinSplit.NewDeviceDigest != "dev-b" {
		t.Fatalf("unexpected twin_split event: %+v", events[2].TwinSplit)
	}
}

func TestDecisionBanLiftTelemetryRoundTrip(t *testing.T) {
	var buf bytes.Buffer
	sink := NewJSONLWriter(&buf)
	ts := time.Date(2026, 12, 13, 20, 0, 0, 0, time.UTC)

	risk := RiskFeatures{
		ChurnCount:          2,
		CanvasNoise:         true,
		HeaderMismatch:      true,
		NewIdentityOnBusyIP: true,
	}
	ids := []DigestRef{
		{Kind: "device", Digest: "dev-digest-1"},
		{Kind: "ip", Digest: "ip-digest-1", Linked: true},
	}

	sink.Emit(context.Background(), Event{
		Kind:  KindDecision,
		Time:  ts,
		Owner: "example.com",
		Decision: &DecisionEvent{
			DeviceDigest: "dev-digest-1",
			TokenDigest:  "tok-digest-1",
			Identifiers:  ids,
			Allowed:      true,
			BusyEgress:   true,
			Signals:      []string{"canvas_noise", "header_mismatch"},
			Risk:         risk,
			RiskScore:    0.81,
		},
	})
	sink.Emit(context.Background(), Event{
		Kind:  KindBan,
		Time:  ts.Add(time.Minute),
		Owner: "example.com",
		Ban: &BanEvent{
			Scope:       "example.com",
			EntityID:    "ent-1",
			Source:      "waf",
			Reason:      "credential-stuffing",
			Identifiers: ids,
			Trigger:     &risk,
		},
	})
	sink.Emit(context.Background(), Event{
		Kind:  KindLift,
		Time:  ts.Add(2 * time.Minute),
		Owner: "example.com",
		Lift: &LiftEvent{
			Scope:         "example.com",
			EntityID:      "ent-1",
			Reason:        "confirmed-fp",
			FalsePositive: true,
		},
	})

	events, err := ReadJSONL(&buf)
	if err != nil {
		t.Fatalf("ReadJSONL: %v", err)
	}
	if len(events) != 3 {
		t.Fatalf("expected 3 events, got %d", len(events))
	}
	if events[0].Decision == nil || !events[0].Decision.Risk.CanvasNoise || len(events[0].Decision.Identifiers) != 2 {
		t.Fatalf("unexpected decision event: %+v", events[0].Decision)
	}
	if events[1].Ban == nil || events[1].Ban.Trigger == nil || events[1].Ban.EntityID != "ent-1" {
		t.Fatalf("unexpected ban event: %+v", events[1].Ban)
	}
	if events[2].Lift == nil || !events[2].Lift.FalsePositive || events[2].Lift.Reason != "confirmed-fp" {
		t.Fatalf("unexpected lift event: %+v", events[2].Lift)
	}
}

func TestFlushCompletesUnderContinuousFeedback(t *testing.T) {
	// Each delivery produces its successor, so the feedback lane never goes
	// idle. Flush must still drain the observation that was already queued.
	var cs *ChannelSink
	first := make(chan struct{})
	observed := make(chan struct{})
	cs = NewChannelSink(ChannelConfig{
		Target: SinkFunc(func(ctx context.Context, ev Event) {
			if ev.Kind == KindDecision {
				close(observed)
				return
			}
			cs.Emit(ctx, ev)
			select {
			case first <- struct{}{}:
			default:
			}
		}),
		BufferSize: 1, FeedbackBufferSize: 1,
	})
	defer cs.Close()
	cs.Emit(t.Context(), Event{Kind: KindBan})
	<-first
	cs.Emit(t.Context(), Event{Kind: KindDecision})
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	if err := cs.Flush(ctx); err != nil {
		t.Fatal(err)
	}
	select {
	case <-observed:
	default:
		t.Fatal("flush skipped an already queued decision")
	}
}

func TestChannelSinkConcurrentCloseAccountsForEveryEvent(t *testing.T) {
	for range 100 {
		cs := NewChannelSink(ChannelConfig{BufferSize: 2, FeedbackBufferSize: 2})
		start := make(chan struct{})
		var wg sync.WaitGroup
		for _, kind := range []EventKind{KindDecision, KindBan} {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				cs.Emit(t.Context(), Event{Kind: kind})
			}()
		}
		close(start)
		if err := cs.Close(); err != nil {
			t.Fatal(err)
		}
		wg.Wait()
		if s := cs.Stats(); s.Delivered+s.Dropped != s.Emitted {
			t.Fatalf("an event was orphaned at shutdown: %+v", s)
		}
	}
}

func TestChannelSinkPriorityNonBlockingDropAndLossIntervals(t *testing.T) {
	ts := time.Date(2026, 12, 14, 1, 0, 0, 0, time.UTC)
	blockCh := make(chan struct{})
	var delivered []Event
	target := SinkFunc(func(_ context.Context, ev Event) {
		<-blockCh
		delivered = append(delivered, ev)
	})

	cs := NewChannelSink(ChannelConfig{
		Target:             target,
		BufferSize:         2,
		FeedbackBufferSize: 2,
	})
	ctx := context.Background()

	// First event enters target and blocks on blockCh; next 2 obs buffer; subsequent obs drop without blocking.
	for i := range 6 {
		cs.Emit(ctx, Event{
			ID:       "obs-" + string(rune('a'+i)),
			Kind:     KindDecision,
			Time:     ts.Add(time.Duration(i) * time.Second),
			Owner:    "example.com",
			Decision: &DecisionEvent{Allowed: true},
		})
	}

	// Feedback lane remains unblocked even though observation lane overflowed; overflow feedback lane too.
	for i := range 4 {
		cs.Emit(ctx, Event{
			ID:    "fb-" + string(rune('a'+i)),
			Kind:  KindBan,
			Time:  ts.Add(10*time.Minute + time.Duration(i)*time.Second),
			Owner: "example.com",
			Ban:   &BanEvent{Scope: "example.com", EntityID: "ent"},
		})
	}

	close(blockCh)
	if err := cs.Flush(ctx); err != nil {
		t.Fatalf("Flush: %v", err)
	}
	if err := cs.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	stats := cs.Stats()
	if stats.Emitted != 10 {
		t.Fatalf("expected Emitted=10, got %d", stats.Emitted)
	}
	if stats.DroppedObservations == 0 || len(stats.ObservationLosses) == 0 {
		t.Fatalf("expected observation drops and loss ranges to be recorded, got %+v", stats)
	}
	if stats.DroppedFeedback == 0 || len(stats.FeedbackLosses) == 0 {
		t.Fatalf("expected feedback drops and loss ranges to be recorded, got %+v", stats)
	}
	if !stats.FeedbackLosses[0].Overlaps(ts.Add(9*time.Minute), ts.Add(11*time.Minute)) {
		t.Fatalf("expected feedback loss window to overlap drop timestamp, got %+v", stats.FeedbackLosses)
	}
	if stats.Delivered+stats.Dropped != stats.Emitted {
		t.Fatalf("conservation mismatch: delivered=%d + dropped=%d != emitted=%d",
			stats.Delivered, stats.Dropped, stats.Emitted)
	}

	// EventKey idempotency: explicit ID vs payload hash fallback.
	ev1 := Event{Kind: KindRecover, Time: ts, Owner: "a.com", Recover: &RecoverEvent{DeviceDigest: "d1", TokenDigest: "t1"}}
	ev2 := Event{Kind: KindRecover, Time: ts, Owner: "a.com", Recover: &RecoverEvent{DeviceDigest: "d1", TokenDigest: "t1"}}
	ev3 := Event{Kind: KindRecover, Time: ts, Owner: "a.com", Recover: &RecoverEvent{DeviceDigest: "d1", TokenDigest: "t2"}}
	if EventKey(ev1) != EventKey(ev2) {
		t.Fatal("expected identical content+timestamp events without ID to produce same EventKey")
	}
	if EventKey(ev1) == EventKey(ev3) {
		t.Fatal("expected distinct recovery tokens to produce different EventKeys")
	}
}

func TestChannelConcurrentDropCountersAndRanges(t *testing.T) {
	cs := NewChannelSink(ChannelConfig{MaxLossRanges: 2})
	if err := cs.Close(); err != nil {
		t.Fatal(err)
	}
	at := time.Unix(1800000000, 0)
	var wg sync.WaitGroup
	for _, kind := range channelKinds {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range 100 {
				cs.Emit(t.Context(), Event{Kind: kind, Time: at.Add(time.Duration(i) * time.Second)})
				if i%10 == 0 {
					cs.Stats()
				}
			}
		}()
	}
	wg.Wait()
	got := cs.Stats()
	for _, kind := range channelKinds {
		if got.EmittedByKind[kind] != 100 || got.DroppedByKind[kind] != 100 {
			t.Fatalf("bad counts for %s: %+v", kind, got)
		}
	}
	for _, spans := range [][]TimeRange{got.FeedbackLosses, got.ObservationLosses} {
		if len(spans) != 1 || !spans[0].Start.Equal(at) || !spans[0].End.Equal(at.Add(99*time.Second)) {
			t.Fatalf("lost concurrent timestamps: %v", spans)
		}
	}
	for _, d := range []time.Duration{time.Hour, -time.Hour, 2 * time.Hour} {
		cs.Emit(t.Context(), Event{Kind: KindDecision, Time: at.Add(d)})
	}
	spans := cs.Stats().ObservationLosses
	if len(spans) != 2 || !spans[1].Start.Equal(at.Add(-time.Hour)) || !spans[1].End.Equal(at.Add(2*time.Hour)) {
		t.Fatalf("bounded tail forgot a loss: %v", spans)
	}
}

func makeFeedbackFixtures(ts time.Time) []Event {
	specs := []struct {
		label   FeedbackLabel
		outcome string
	}{
		{FeedbackFalsePositive, ""},
		{FeedbackFalseNegative, ""},
		{FeedbackAPIHarm, ""},
		{FeedbackAttackerVerdict, "malicious"},
		{FeedbackChallengeOutcome, string(ChallengePassed)},
		{FeedbackManualLift, "false_positive"},
	}
	out := make([]Event, 0, len(specs))
	for i, item := range specs {
		out = append(out, Event{
			ID:    "ext-fb-" + string(rune('a'+i)),
			Kind:  KindFeedback,
			Time:  ts.Add(time.Duration(i) * time.Second),
			Owner: "example.com",
			Feedback: &FeedbackEvent{
				Scope:       "example.com",
				EntityID:    "ent-fb",
				Label:       item.label,
				Outcome:     item.outcome,
				Confidence:  0.9,
				Source:      "operator",
				Identifiers: []DigestRef{{Kind: "subject", Digest: "sub-1"}},
				Features:    &RiskFeatures{HeaderMismatch: true},
				Behavior:    &RiskBehaviorFeatures{ActiveDays: 10, OKCount: 80, DriftSeverity: 0.5},
			},
		})
	}
	return out
}

func TestFeedbackEventJSONLRoundTrip(t *testing.T) {
	if !IsFeedbackKind(KindFeedback) {
		t.Fatal("expected IsFeedbackKind(KindFeedback) == true")
	}
	ts := time.Date(2026, 12, 25, 4, 0, 0, 0, time.UTC)
	fixtures := makeFeedbackFixtures(ts)

	var buf bytes.Buffer
	jw := NewJSONLWriter(&buf)
	for _, ev := range fixtures {
		jw.Emit(context.Background(), ev)
	}
	if err := jw.Err(); err != nil {
		t.Fatalf("JSONLWriter error: %v", err)
	}
	events, err := ReadJSONL(&buf)
	if err != nil {
		t.Fatalf("ReadJSONL: %v", err)
	}
	if len(events) != len(fixtures) {
		t.Fatalf("expected %d events, got %d", len(fixtures), len(events))
	}
	for i, ev := range events {
		if ev.Kind != KindFeedback || ev.Feedback == nil || ev.Feedback.Label != fixtures[i].Feedback.Label {
			t.Fatalf("event %d mismatch: %+v", i, ev)
		}
		if ev.Feedback.Behavior == nil || ev.Feedback.Behavior.ActiveDays != 10 {
			t.Fatalf("event %d missing behavior features: %+v", i, ev.Feedback)
		}
	}
}

func TestJSONLRoundTripLongLine(t *testing.T) {
	reason := strings.Repeat("a", 4<<20)
	var buf bytes.Buffer
	jw := NewJSONLWriter(&buf)
	jw.Emit(t.Context(), Event{Kind: KindFeedback, Feedback: &FeedbackEvent{Reason: reason}})
	jw.Emit(t.Context(), Event{Kind: KindDecision})
	if err := jw.Err(); err != nil {
		t.Fatal(err)
	}
	events, err := ReadJSONL(&buf)
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != 2 || events[0].Feedback.Reason != reason || events[1].Kind != KindDecision {
		t.Fatalf("events changed in the round trip: got %d", len(events))
	}
}

func TestFeedbackEventChannelPriority(t *testing.T) {
	fixtures := makeFeedbackFixtures(time.Date(2026, 12, 25, 4, 0, 0, 0, time.UTC))
	var delivered int
	cs := NewChannelSink(ChannelConfig{
		Target: SinkFunc(func(_ context.Context, ev Event) {
			if ev.Kind == KindFeedback {
				delivered++
			}
		}),
		BufferSize:         4,
		FeedbackBufferSize: 8,
	})
	for _, ev := range fixtures {
		cs.Emit(context.Background(), ev)
	}
	if err := cs.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	stats := cs.Stats()
	if delivered != len(fixtures) || stats.EmittedByKind[KindFeedback] != uint64(len(fixtures)) {
		t.Fatalf("unexpected KindFeedback channel stats: delivered=%d stats=%+v", delivered, stats)
	}
}

func TestChannelSinkCloseContextBoundsBlockedTarget(t *testing.T) {
	for _, honorsContext := range []bool{true, false} {
		entered, release := make(chan struct{}), make(chan struct{})
		var calls, discarded atomic.Uint64
		cs := NewChannelSink(ChannelConfig{
			Target: SinkFunc(func(ctx context.Context, _ Event) {
				if calls.Add(1) == 1 {
					close(entered)
				}
				if honorsContext {
					<-ctx.Done()
				} else {
					<-release
				}
			}),
			OnDrop: func(Event) { discarded.Add(1) },
		})
		cs.Emit(t.Context(), Event{Kind: KindDecision})
		<-entered
		cs.Emit(t.Context(), Event{Kind: KindDecision})
		cs.Emit(t.Context(), Event{Kind: KindBan})

		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Millisecond)
		if err := cs.CloseContext(ctx); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("CloseContext = %v, want %v", err, context.DeadlineExceeded)
		}
		cancel()
		close(release)
		if err := cs.Close(); err != nil {
			t.Fatal(err)
		}
		if err := cs.Flush(t.Context()); err == nil {
			t.Error("Flush reported discarded events as delivered")
		}

		stats := cs.Stats()
		if calls.Load() != 1 || stats.Delivered != 0 || stats.Dropped != 3 || discarded.Load() != 3 ||
			stats.DroppedByKind[KindDecision] != 2 || stats.DroppedByKind[KindBan] != 1 ||
			len(stats.ObservationLosses) != 1 || len(stats.RiskFeedbackLosses) != 1 {
			t.Fatalf("honorsContext=%v: %d calls, %d discarded, stats %+v", honorsContext, calls.Load(), discarded.Load(), stats)
		}
	}
}

func TestChannelSinkFlushReturnsWhenCloseContextGivesUp(t *testing.T) {
	entered, release := make(chan struct{}), make(chan struct{})
	defer close(release)
	cs := NewChannelSink(ChannelConfig{
		Target: SinkFunc(func(context.Context, Event) {
			entered <- struct{}{}
			<-release
		}),
	})
	flush := func() <-chan error {
		result := make(chan error, 1)
		go func() { result <- cs.Flush(context.Background()) }()
		return result
	}
	cs.Emit(t.Context(), Event{Kind: KindDecision})
	<-entered
	cs.Emit(t.Context(), Event{Kind: KindDecision})

	// The worker accepts this flush, then blocks on the second event.
	accepted := flush()
	time.Sleep(10 * time.Millisecond)
	release <- struct{}{}
	<-entered
	// The blocked worker cannot accept this one.
	waiting := flush()
	time.Sleep(10 * time.Millisecond)

	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	if err := cs.CloseContext(canceled); !errors.Is(err, context.Canceled) {
		t.Fatalf("CloseContext = %v, want %v", err, context.Canceled)
	}
	for name, result := range map[string]<-chan error{"accepted": accepted, "waiting": waiting, "later": flush()} {
		select {
		case err := <-result:
			if !errors.Is(err, context.Canceled) {
				t.Errorf("%s Flush = %v, want %v", name, err, context.Canceled)
			}
		case <-time.After(2 * time.Second):
			t.Errorf("%s Flush is still blocked", name)
		}
	}
}

func TestChannelSinkCloseContextDeliversBufferedEvents(t *testing.T) {
	cs := NewChannelSink(ChannelConfig{})
	for range 10 {
		cs.Emit(t.Context(), Event{Kind: KindDecision})
	}
	if err := cs.CloseContext(t.Context()); err != nil {
		t.Fatal(err)
	}
	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	if err := cs.CloseContext(canceled); err != nil {
		t.Errorf("closing a drained sink again: %v", err)
	}
	if err := cs.Flush(t.Context()); err != nil {
		t.Errorf("Flush after a clean close: %v", err)
	}
	if stats := cs.Stats(); stats.Delivered != 10 || stats.Dropped != 0 {
		t.Fatalf("unexpected stats: %+v", stats)
	}
}

type failingWriter struct{ err error }

func (w failingWriter) Write([]byte) (int, error) { return 0, w.err }

func TestJSONLWriterKeepsFirstError(t *testing.T) {
	writeErr := errors.New("write failed")
	unmarshalable := Event{Time: time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC)}

	jw := NewJSONLWriter(failingWriter{writeErr})
	jw.Emit(t.Context(), Event{})
	jw.Emit(t.Context(), unmarshalable)
	if err := jw.Err(); !errors.Is(err, writeErr) {
		t.Errorf("write error first: Err() = %v, want %v", err, writeErr)
	}

	jw = NewJSONLWriter(failingWriter{writeErr})
	jw.Emit(t.Context(), unmarshalable)
	jw.Emit(t.Context(), Event{})
	if err := jw.Err(); err == nil || errors.Is(err, writeErr) {
		t.Errorf("serialization error first: Err() = %v", err)
	}
}

func TestEventKeyDistinguishesEventsJSONCannotEncode(t *testing.T) {
	ts := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	far := time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC)
	nan, inf := math.NaN(), math.Inf(1)
	ban := func(entity string, rate float64) Event {
		return Event{Kind: KindBan, Time: ts, Owner: "a.com", Ban: &BanEvent{EntityID: entity, Trigger: &RiskFeatures{FeatureMissingRate: rate}}}
	}
	finger := func(device string, firstSeen time.Time) Event {
		return Event{Kind: KindFinger, Time: ts, Owner: "a.com", Finger: &FingerEvent{
			DeviceDigest: device, FirstSeen: firstSeen, Features: fingerprint.Features{"a": "1", "b": "2"},
		}}
	}
	decision := func(d DecisionEvent) Event {
		return Event{Kind: KindDecision, Time: ts, Owner: "a.com", Decision: &d}
	}
	feedback := func(f FeedbackEvent) Event {
		return Event{Kind: KindFeedback, Time: ts, Owner: "a.com", Feedback: &f}
	}
	lift := func(entity string, at time.Time) Event {
		return Event{Kind: KindLift, Time: at, Owner: "a.com", Lift: &LiftEvent{EntityID: entity}}
	}
	// Each call builds the events anew, so equal keys cannot depend on pointer identity.
	build := func() []Event {
		return []Event{
			ban("e1", nan), ban("e2", nan), ban("e1", inf),
			finger("d1", far), finger("d2", far), finger("d1", far.Add(time.Second)),
			lift("e1", far), lift("e2", far), lift("e1", far.Add(time.Second)),
			decision(DecisionEvent{Risk: RiskFeatures{FeatureMissingRate: nan}}),
			decision(DecisionEvent{RiskScore: nan}),
			decision(DecisionEvent{RiskScore: nan, RiskBehavior: &RiskBehaviorFeatures{}}),
			decision(DecisionEvent{RiskBehavior: &RiskBehaviorFeatures{DecayedR: nan}}),
			decision(DecisionEvent{RiskBehavior: &RiskBehaviorFeatures{DriftSeverity: nan}}),
			feedback(FeedbackEvent{Confidence: nan}),
			feedback(FeedbackEvent{Features: &RiskFeatures{FeatureMissingRate: nan}}),
			feedback(FeedbackEvent{Behavior: &RiskBehaviorFeatures{DecayedR: nan}}),
			feedback(FeedbackEvent{Behavior: &RiskBehaviorFeatures{DriftSeverity: nan}}),
		}
	}
	events, replays := build(), build()
	seen := make(map[string]int)
	for i, ev := range events {
		key := EventKey(ev)
		if EventKey(replays[i]) != key {
			t.Errorf("event %d: replay has a different key", i)
		}
		if j, dup := seen[key]; dup {
			t.Errorf("events %d and %d share key %q", j, i, key)
		}
		seen[key] = i
	}
	if !math.IsNaN(events[0].Ban.Trigger.FeatureMissingRate) || !events[3].Finger.FirstSeen.Equal(far) {
		t.Error("EventKey modified its argument")
	}
}

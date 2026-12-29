package telemetry

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"math"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"time"
)

const (
	defaultChannelBufferSize         = 8192
	defaultFeedbackChannelBufferSize = 1024
	defaultMaxLossRanges             = 64
	lossMergeSlack                   = 5 * time.Minute
)

// EventKey returns a deterministic idempotency key for ev.
// When ev.ID is populated, it returns "id:" + ev.ID; otherwise it computes a canonical
// SHA-256 digest over ev's normalized payload and timestamp so at-least-once delivery replays
// deduplicate without collapsing genuinely distinct events.
func EventKey(ev Event) string {
	if ev.ID != "" {
		return "id:" + ev.ID
	}
	cp := ev
	cp.Version = CurrentVersion
	cp.Time = ev.Time.UTC()
	raw, err := json.Marshal(cp)
	if err != nil {
		raw = encodeUnmarshalable(cp)
	}
	sum := sha256.Sum256(raw)
	return "sha256:" + hex.EncodeToString(sum[:16])
}

// encodeUnmarshalable encodes an event holding values JSON cannot represent, such as NaN or a
// year beyond 9999, by moving every timestamp and float into a list of strings.
func encodeUnmarshalable(ev Event) []byte {
	var values []string
	takeTime := func(t *time.Time) {
		values = append(values, t.UTC().Format(time.RFC3339Nano))
		*t = time.Time{}
	}
	takeFloat := func(f *float64) {
		values = append(values, strconv.FormatFloat(*f, 'g', -1, 64))
		*f = 0
	}
	takeBehavior := func(b *RiskBehaviorFeatures) *RiskBehaviorFeatures {
		if b == nil {
			return nil
		}
		cp := *b
		takeFloat(&cp.DecayedR)
		takeFloat(&cp.DriftSeverity)
		return &cp
	}
	takeRisk := func(r *RiskFeatures) *RiskFeatures {
		if r == nil {
			return nil
		}
		cp := *r
		takeFloat(&cp.FeatureMissingRate)
		return &cp
	}

	takeTime(&ev.Time)
	if ev.Finger != nil {
		cp := *ev.Finger
		takeTime(&cp.FirstSeen)
		ev.Finger = &cp
	}
	if ev.Decision != nil {
		cp := *ev.Decision
		takeFloat(&cp.Risk.FeatureMissingRate)
		takeFloat(&cp.RiskScore)
		cp.RiskBehavior = takeBehavior(cp.RiskBehavior)
		ev.Decision = &cp
	}
	if ev.Ban != nil {
		cp := *ev.Ban
		cp.Trigger = takeRisk(cp.Trigger)
		ev.Ban = &cp
	}
	if ev.Feedback != nil {
		cp := *ev.Feedback
		takeFloat(&cp.Confidence)
		cp.Features = takeRisk(cp.Features)
		cp.Behavior = takeBehavior(cp.Behavior)
		ev.Feedback = &cp
	}
	// Only timestamps and floats can fail to encode, and none are left.
	raw, _ := json.Marshal(struct {
		Event  Event    `json:"event"`
		Values []string `json:"values"`
	}{ev, values})
	return raw
}

// TimeRange represents an inclusive timestamp span [Start, End] during which telemetry events were dropped.
type TimeRange struct {
	Start time.Time `json:"start"`
	End   time.Time `json:"end"`
}

// Overlaps reports whether [start, end] intersects r.
func (r TimeRange) Overlaps(start, end time.Time) bool {
	if r.Start.IsZero() && r.End.IsZero() {
		return false
	}
	if end.Before(start) {
		start, end = end, start
	}
	return !end.Before(r.Start) && !start.After(r.End)
}

// ChannelConfig configures a non-blocking bounded ChannelSink.
type ChannelConfig struct {
	// Target receives asynchronously drained events. Required for delivery.
	Target Sink
	// BufferSize bounds the high-volume observation queue (finger, decision). Defaults to 8192.
	BufferSize int
	// FeedbackBufferSize bounds the high-priority supervision queue (recover, twin_split, ban, lift).
	// Defaults to 1024.
	FeedbackBufferSize int
	// MaxLossRanges bounds the number of recorded [Start, End] drop intervals per lane. Defaults to 64.
	MaxLossRanges int
	// OnDrop receives discarded events on the producer goroutine, or on the closing
	// or delivering goroutine once CloseContext gives up. It must not wait for
	// delivery or call back into the channel.
	OnDrop func(Event)
}

// ChannelStats summarizes emitted, delivered, and dropped event counts and loss intervals.
type ChannelStats struct {
	Emitted             uint64               `json:"emitted"`
	Delivered           uint64               `json:"delivered"`
	Dropped             uint64               `json:"dropped"`
	DroppedFeedback     uint64               `json:"dropped_feedback"`
	DroppedObservations uint64               `json:"dropped_observations"`
	EmittedByKind       map[EventKind]uint64 `json:"emitted_by_kind"`
	DroppedByKind       map[EventKind]uint64 `json:"dropped_by_kind"`
	FeedbackLosses      []TimeRange          `json:"feedback_losses,omitempty"`
	// RiskFeedbackLosses covers only the dropped feedback that labels risk samples (ban, lift, feedback).
	RiskFeedbackLosses []TimeRange `json:"risk_feedback_losses,omitempty"`
	ObservationLosses  []TimeRange `json:"observation_losses,omitempty"`
}

var channelKinds = [...]EventKind{KindFinger, KindRecover, KindTwinSplit, KindDecision, KindBan, KindLift, KindFeedback}

type kindCounters [len(channelKinds)]atomic.Uint64

func (c *kindCounters) snapshot() map[EventKind]uint64 {
	out := make(map[EventKind]uint64, len(c))
	for i, kind := range channelKinds {
		if n := c[i].Load(); n != 0 {
			out[kind] = n
		}
	}
	return out
}

// ChannelSink is a non-blocking, bounded asynchronous Sink that prioritizes supervision feedback
// ahead of background observations and records explicit drop time intervals under backpressure.
type ChannelSink struct {
	target     Sink
	onDrop     func(Event)
	feedbackCh chan Event
	obsCh      chan Event
	flushCh    chan chan struct{}
	stopCh     chan struct{}
	doneCh     chan struct{}

	// ctx is passed to target. It is canceled only when CloseContext gives up.
	ctx    context.Context
	cancel context.CancelFunc

	emitted             atomic.Uint64
	delivered           atomic.Uint64
	dropped             atomic.Uint64
	droppedFeedback     atomic.Uint64
	droppedObservations atomic.Uint64

	mu                 sync.RWMutex
	closed             bool
	emittedByKind      kindCounters
	droppedByKind      kindCounters
	feedbackLosses     *lossLog
	riskFeedbackLosses *lossLog
	observationLosses  *lossLog
}

// NewChannelSink creates and starts a background-draining ChannelSink.
func NewChannelSink(cfg ChannelConfig) *ChannelSink {
	obsCap := cfg.BufferSize
	if obsCap <= 0 {
		obsCap = defaultChannelBufferSize
	}
	fbCap := cfg.FeedbackBufferSize
	if fbCap <= 0 {
		fbCap = defaultFeedbackChannelBufferSize
	}
	maxRanges := cfg.MaxLossRanges
	if maxRanges <= 0 {
		maxRanges = defaultMaxLossRanges
	}

	cs := &ChannelSink{
		target:             cfg.Target,
		onDrop:             cfg.OnDrop,
		feedbackCh:         make(chan Event, fbCap),
		obsCh:              make(chan Event, obsCap),
		flushCh:            make(chan chan struct{}),
		stopCh:             make(chan struct{}),
		doneCh:             make(chan struct{}),
		feedbackLosses:     newLossLog(maxRanges),
		riskFeedbackLosses: newLossLog(maxRanges),
		observationLosses:  newLossLog(maxRanges),
	}
	cs.ctx, cs.cancel = context.WithCancel(context.Background())
	go cs.loop()
	return cs
}

// Emit enqueues ev without blocking. If the lane buffer is full (or the sink is closed),
// ev is discarded immediately and its timestamp is recorded in the lane's loss interval list.
// Event payloads must remain immutable after Emit, including on backpressure.
func (cs *ChannelSink) Emit(_ context.Context, ev Event) {
	if cs == nil {
		return
	}
	if ev.Version == 0 {
		ev.Version = CurrentVersion
	}
	lane := cs.obsCh
	if IsFeedbackKind(ev.Kind) {
		lane = cs.feedbackCh
	}
	cs.emitted.Add(1)
	if idx := slices.Index(channelKinds[:], ev.Kind); idx >= 0 {
		cs.emittedByKind[idx].Add(1)
	}
	// Exclude Close's final drain without serializing producers.
	cs.mu.RLock()
	if !cs.closed {
		select {
		case lane <- ev:
			cs.mu.RUnlock()
			return
		default:
		}
	}
	cs.mu.RUnlock()
	cs.drop(ev)
}

func (cs *ChannelSink) drop(ev Event) {
	if idx := slices.Index(channelKinds[:], ev.Kind); idx >= 0 {
		cs.droppedByKind[idx].Add(1)
	}
	if cs.onDrop != nil {
		cs.onDrop(ev)
	}
	ts := ev.Time
	if ts.IsZero() {
		ts = time.Now().UTC()
	}
	cs.dropped.Add(1)
	if IsFeedbackKind(ev.Kind) {
		cs.droppedFeedback.Add(1)
		cs.feedbackLosses.record(ts)
		if ev.Kind != KindRecover && ev.Kind != KindTwinSplit {
			cs.riskFeedbackLosses.record(ts)
		}
	} else {
		cs.droppedObservations.Add(1)
		cs.observationLosses.record(ts)
	}
}

// Slots are append-only. A writer that races with opening a new interval
// can safely finish widening the previous one. The final slot absorbs overflow.
type lossLog struct {
	last  atomic.Int64
	slots []lossRange
}

type lossRange struct {
	start, end atomic.Int64
}

func newLossLog(limit int) *lossLog {
	l := &lossLog{slots: make([]lossRange, limit)}
	for i := range l.slots {
		l.slots[i].start.Store(math.MaxInt64)
		l.slots[i].end.Store(math.MinInt64)
	}
	return l
}

func (l *lossLog) record(ts time.Time) {
	ns := ts.UnixNano()
	for {
		i := l.last.Load()
		r := &l.slots[i]
		start, end := r.start.Load(), r.end.Load()
		if start <= end && i+1 < int64(len(l.slots)) &&
			(ts.Before(time.Unix(0, start).Add(-lossMergeSlack)) || ts.After(time.Unix(0, end).Add(lossMergeSlack))) {
			l.last.CompareAndSwap(i, i+1)
			continue
		}
		for ns < start && !r.start.CompareAndSwap(start, ns) {
			start = r.start.Load()
		}
		for ns > end && !r.end.CompareAndSwap(end, ns) {
			end = r.end.Load()
		}
		return
	}
}

func (l *lossLog) snapshot() []TimeRange {
	n := l.last.Load() + 1
	out := make([]TimeRange, 0, n)
	for i := range n {
		r := &l.slots[i]
		start, end := r.start.Load(), r.end.Load()
		if start <= end {
			out = append(out, TimeRange{Start: time.Unix(0, start).UTC(), End: time.Unix(0, end).UTC()})
		}
	}
	return out
}

func (cs *ChannelSink) deliver(ev Event) {
	if cs.target != nil && cs.ctx.Err() == nil {
		cs.target.Emit(cs.ctx, ev)
	}
	// Emit reports no result, so an event interrupted by cancellation counts as dropped.
	if cs.ctx.Err() != nil {
		cs.drop(ev)
		return
	}
	cs.delivered.Add(1)
}

func (cs *ChannelSink) drainAvailable() {
	// Later arrivals cannot extend a flush.
	feedback, observations := len(cs.feedbackCh), len(cs.obsCh)
	cs.drainLane(cs.feedbackCh, feedback)
	cs.drainLane(cs.obsCh, observations)
}

// drainLane delivers up to n buffered events. CloseContext may be draining the
// same lane, so it stops early when the lane is empty.
func (cs *ChannelSink) drainLane(lane <-chan Event, n int) {
	for range n {
		select {
		case ev := <-lane:
			cs.deliver(ev)
		default:
			return
		}
	}
}

func (cs *ChannelSink) loop() {
	defer close(cs.doneCh)
	for {
		// Control requests must make progress even under sustained feedback.
		select {
		case ack := <-cs.flushCh:
			cs.drainAvailable()
			close(ack)
			continue
		case <-cs.stopCh:
			cs.drainAvailable()
			return
		default:
		}
		select {
		case ev := <-cs.feedbackCh:
			cs.deliver(ev)
			continue
		default:
		}

		select {
		case ev := <-cs.feedbackCh:
			cs.deliver(ev)
		case ev := <-cs.obsCh:
			cs.deliver(ev)
		case ack := <-cs.flushCh:
			cs.drainAvailable()
			close(ack)
		case <-cs.stopCh:
			cs.drainAvailable()
			return
		}
	}
}

// Flush waits until all events currently buffered in the ChannelSink have been delivered to Target.
// It returns an error as soon as CloseContext gives up on delivering them, even if Target is still blocked.
func (cs *ChannelSink) Flush(ctx context.Context) error {
	if cs == nil {
		return nil
	}
	ack := make(chan struct{})
	select {
	case cs.flushCh <- ack:
	case <-cs.doneCh:
		return cs.ctx.Err()
	case <-cs.ctx.Done():
		return cs.ctx.Err()
	case <-ctx.Done():
		return ctx.Err()
	}
	select {
	case <-ack:
		return cs.ctx.Err()
	case <-cs.doneCh:
		return cs.ctx.Err()
	case <-cs.ctx.Done():
		return cs.ctx.Err()
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Close stops future enqueues, drains remaining buffered events to Target, and waits for worker shutdown.
// It waits as long as Target blocks. Use CloseContext to bound the wait.
func (cs *ChannelSink) Close() error {
	return cs.CloseContext(context.Background())
}

// CloseContext is Close bounded by ctx. When ctx is done first, it cancels the context
// passed to Target, counts the undelivered events as dropped, and returns ctx.Err()
// without waiting for Target. An event Target is still handling is counted once Target returns.
// With concurrent Close and CloseContext calls, Stats is final only after all of them and Target return.
func (cs *ChannelSink) CloseContext(ctx context.Context) error {
	if cs == nil {
		return nil
	}
	cs.mu.Lock()
	if !cs.closed {
		cs.closed = true
		close(cs.stopCh)
	}
	cs.mu.Unlock()
	select {
	case <-cs.doneCh:
		return nil
	default:
	}
	select {
	case <-cs.doneCh:
		return nil
	case <-ctx.Done():
		cs.cancel()
		cs.drainAvailable()
		return ctx.Err()
	}
}

// Stats returns a point-in-time snapshot of channel counters and loss intervals.
func (cs *ChannelSink) Stats() ChannelStats {
	if cs == nil {
		return ChannelStats{}
	}
	return ChannelStats{
		Emitted:             cs.emitted.Load(),
		Delivered:           cs.delivered.Load(),
		Dropped:             cs.dropped.Load(),
		DroppedFeedback:     cs.droppedFeedback.Load(),
		DroppedObservations: cs.droppedObservations.Load(),
		EmittedByKind:       cs.emittedByKind.snapshot(),
		DroppedByKind:       cs.droppedByKind.snapshot(),
		FeedbackLosses:      cs.feedbackLosses.snapshot(),
		RiskFeedbackLosses:  cs.riskFeedbackLosses.snapshot(),
		ObservationLosses:   cs.observationLosses.snapshot(),
	}
}

package adaptive

import (
	"cmp"
	"maps"
	"slices"
	"sync"
	"time"

	"github.com/yaklang/opentivec/telemetry"
	"github.com/yaklang/opentivec/train"
)

const (
	defaultTrainWindow        = 24 * time.Hour
	defaultFeedbackWindow     = 7 * 24 * time.Hour
	defaultRiskFeedbackWindow = 72 * time.Hour
	defaultQuarantineWindow   = 24 * time.Hour
	defaultTriggerWindow      = 5 * time.Minute
	defaultProbationTTL       = 7 * 24 * time.Hour

	defaultMaxFingerEvents     = 32768
	defaultMaxDecisionEvents   = 32768
	defaultMaxFeedbackEvents   = 16384
	defaultMaxTriggerDecisions = 4096
	defaultMaxCandidatesPerBan = 32
	defaultMaxSeenKeys         = 65536
	maxRiskNamespaces          = defaultMaxSeenKeys
	defaultMaxCredentials      = defaultMaxSeenKeys
	defaultDecisionBuckets     = 64
)

// RiskFeedbackEntry bundles one live Ban or Lift feedback event together with its bounded
// top-recent trigger candidate DecisionEvents so trigger evidence shares the exact lifecycle of its parent Ban.
type RiskFeedbackEntry struct {
	id         uint64
	indexedIDs []string
	candKeys   []string
	candSet    map[string]struct{}
	worstIdx   int
	Event      telemetry.Event   `json:"event"`
	Candidates []telemetry.Event `json:"candidates,omitempty"`

	// Latest possible trigger that rotated out before this event arrived,
	// and the identifier key it matched.
	MissingKey string    `json:"missing_key,omitempty"`
	MissingAt  time.Time `json:"missing_at,omitzero"`
}

func (e *RiskFeedbackEntry) recordMissing(key string, at time.Time) {
	if at.After(e.MissingAt) {
		e.MissingKey, e.MissingAt = key, at
	}
}

func compareCandidateCanonical(evA telemetry.Event, keyA string, evB telemetry.Event, keyB string) int {
	if c := evA.Time.Compare(evB.Time); c != 0 {
		return c
	}
	return cmp.Compare(keyA, keyB)
}

func (e *RiskFeedbackEntry) recomputeWorstIdx() {
	if len(e.Candidates) == 0 {
		e.worstIdx = 0
		return
	}
	newWorst := 0
	for i := 1; i < len(e.Candidates); i++ {
		if compareCandidateCanonical(e.Candidates[i], e.candKeys[i], e.Candidates[newWorst], e.candKeys[newWorst]) < 0 {
			newWorst = i
		}
	}
	e.worstIdx = newWorst
}

// Keep the latest decisions independently of other bans. Their lifetimes and
// delivery order cannot affect which candidates survive in this entry.
func (e *RiskFeedbackEntry) addCandidate(key string, ev telemetry.Event, limit int) (inserted bool, displacedKey string, displacedEv telemetry.Event, hasDisplaced bool) {
	if limit <= 0 {
		return false, "", telemetry.Event{}, false
	}
	if _, dup := e.candSet[key]; dup {
		return false, "", telemetry.Event{}, false
	}
	if len(e.Candidates) >= limit && compareCandidateCanonical(ev, key, e.Candidates[e.worstIdx], e.candKeys[e.worstIdx]) <= 0 {
		return false, key, ev, true
	}
	if e.candSet == nil {
		e.candSet = make(map[string]struct{}, min(limit, 8))
	}
	e.candSet[key] = struct{}{}
	if len(e.Candidates) < limit {
		slot := len(e.Candidates)
		e.Candidates = append(e.Candidates, ev)
		e.candKeys = append(e.candKeys, key)
		if slot == 0 || compareCandidateCanonical(ev, key, e.Candidates[e.worstIdx], e.candKeys[e.worstIdx]) < 0 {
			e.worstIdx = slot
		}
		return true, "", telemetry.Event{}, false
	}
	i := e.worstIdx
	oldKey, oldEv := e.candKeys[i], e.Candidates[i]
	delete(e.candSet, oldKey)
	e.candKeys[i], e.Candidates[i] = key, ev
	e.recomputeWorstIdx()
	return true, oldKey, oldEv, true
}

func (e *RiskFeedbackEntry) sortedCandidatesCloned() []telemetry.Event {
	n := len(e.Candidates)
	if n == 0 {
		return nil
	}
	type pair struct {
		ev  telemetry.Event
		key string
	}
	pairs := make([]pair, n)
	for i := range n {
		k := ""
		if i < len(e.candKeys) {
			k = e.candKeys[i]
		}
		if k == "" {
			k = telemetry.EventKey(e.Candidates[i])
		}
		pairs[i] = pair{ev: cloneEventImmutable(e.Candidates[i]), key: k}
	}
	slices.SortFunc(pairs, func(a, b pair) int {
		return compareCandidateCanonical(a.ev, a.key, b.ev, b.key)
	})
	out := make([]telemetry.Event, n)
	for i, p := range pairs {
		out[i] = p.ev
	}
	return out
}

// ReservoirEntrySnapshot persists the exact eviction-ordering metadata of one decision slot.
type ReservoirEntrySnapshot struct {
	Event     telemetry.Event `json:"event"`
	Key       string          `json:"key"`
	EntityKey string          `json:"entity_key"`
	Ordinal   int             `json:"ordinal"`
	Hash      uint64          `json:"hash"`
}

func (item *ReservoirEntrySnapshot) eventKey() string {
	if item.Key != "" {
		return item.Key
	}
	return telemetry.EventKey(item.Event)
}

// DecisionBucketSnapshot persists one time slice of the stratified decision reservoir.
type DecisionBucketSnapshot struct {
	ID    int64                    `json:"id"`
	Items []ReservoirEntrySnapshot `json:"items,omitempty"`
}

// A newly admitted namespace can still have missing evidence from a previous
// period of saturation. Continue collecting while that history expires.
type riskNamespace struct {
	LastSeen       time.Time `json:"last_seen"`
	MissingThrough time.Time `json:"missing_through,omitzero"`
}

// A dropped observation only needs its time and digested identities. The
// learner consumes these batches independently of the busy delivery queue.
type droppedDecision struct {
	owner, device string
	at            time.Time
	refs          []telemetry.DigestRef
}

type decisionDrops struct {
	events   chan droppedDecision
	gaps     map[string]time.Time
	through  time.Time
	rejected uint64
}

// WindowSnapshot captures the JSON-serializable state of the three-horizon rolling window.
type WindowSnapshot struct {
	RiskNamespaces        map[string]riskNamespace         `json:"risk_namespaces,omitempty"`
	LastUntrackedRisk     time.Time                        `json:"last_untracked_risk,omitzero"`
	MatcherFeedback       []telemetry.Event                `json:"matcher_feedback,omitempty"`
	RiskEntries           []RiskFeedbackEntry              `json:"risk_entries,omitempty"`
	RiskFeedback          []telemetry.Event                `json:"risk_feedback,omitempty"`
	TriggerDecisions      []telemetry.Event                `json:"trigger_decisions,omitempty"`
	OverflowCandidates    []telemetry.Event                `json:"overflow_candidates,omitempty"`
	EntityLinks           []riskEntLink                    `json:"entity_links,omitempty"`
	LinkLosses            train.RiskLinkLosses             `json:"link_losses,omitempty"`
	IdentityLinks         []telemetry.Event                `json:"identity_links,omitempty"`
	FingerEvents          []telemetry.Event                `json:"finger_events,omitempty"`
	DecisionBuckets       []DecisionBucketSnapshot         `json:"decision_buckets,omitempty"`
	DecisionEvents        []telemetry.Event                `json:"decision_events,omitempty"`
	BanLosses             map[string][]telemetry.TimeRange `json:"ban_losses,omitempty"`
	LiftLosses            map[string][]telemetry.TimeRange `json:"lift_losses,omitempty"`
	ScopedTriggerLosses   map[string][]telemetry.TimeRange `json:"scoped_trigger_losses,omitempty"`
	ScopedCandidateLosses map[string][]telemetry.TimeRange `json:"scoped_candidate_losses,omitempty"`
	RotationLosses        map[string][]telemetry.TimeRange `json:"rotation_losses,omitempty"` // Legacy; read only.
	RotationHistory       *rotationSnapshot                `json:"rotation_history,omitempty"`
	KnownRecovered        map[string]time.Time             `json:"known_recovered,omitempty"`
	KnownSplit            map[string]time.Time             `json:"known_split,omitempty"`
	SeenKeys              []string                         `json:"seen_keys,omitempty"`
	SeenKeysSaved         bool                             `json:"seen_keys_saved,omitempty"`
}

type rollingWindow struct {
	trainWindow         time.Duration
	feedbackWindow      time.Duration
	riskFeedbackWindow  time.Duration
	quarantineWindow    time.Duration
	quarantineRetention time.Duration
	triggerWindow       time.Duration
	riskMaturity        time.Duration
	probationTTL        time.Duration

	maxFingerEvents     int
	maxDecisionEvents   int
	maxFeedbackEvents   int
	maxTriggerDecisions int
	maxSeenKeys         int
	maxCredentials      int // Applies to knownRecovered and knownSplit separately.

	matcherFeedback    eventRing
	triggerDecisions   keyedEventRing
	overflowCandidates dedupEventRing
	fingerEvents       eventRing
	decisionReservoir  *decisionReservoir
	residentDecCount   map[string]int
	rotations          rotationHistory

	// Only batch handoff and individual namespace writes need this lock.
	// The producer never waits for training, window traversal or serialization.
	dropMu            sync.Mutex
	drops             decisionDrops
	riskNamespaces    map[string]riskNamespace
	lastUntrackedRisk time.Time

	// Unified risk feedback ring: each entry owns its bounded trigger Candidates and activeBanIndex hooks.
	riskRing              []*RiskFeedbackEntry
	riskHead              int
	riskCount             int
	nextRiskID            uint64
	activeBanIndex        map[string][]*RiskFeedbackEntry
	banLosses             scopedLossTable
	liftLosses            scopedLossTable
	scopedTriggerLosses   scopedLossTable
	scopedCandidateLosses scopedLossTable
	sharedCandidateKeys   int

	// Pure strong-ID co-occurrence graph edges (never emitted as synthetic DecisionEvents).
	entityLinks *identityLinkTable

	knownRecovered map[string]time.Time
	knownSplit     map[string]time.Time

	seenOrder []string
	seenHead  int
	seenSet   map[string]struct{}
}

func newRollingWindow(cfg normalizedConfig) *rollingWindow {
	decisionSpan := cfg.RiskMaturity + cfg.TrainWindow
	quarantineRetention := max(cfg.RiskFeedbackWindow+cfg.TriggerWindow, decisionSpan+cfg.QuarantineWindow)
	return &rollingWindow{
		trainWindow:         cfg.TrainWindow,
		feedbackWindow:      cfg.FeedbackWindow,
		riskFeedbackWindow:  cfg.RiskFeedbackWindow,
		quarantineWindow:    cfg.QuarantineWindow,
		quarantineRetention: quarantineRetention,
		triggerWindow:       cfg.TriggerWindow,
		riskMaturity:        cfg.RiskMaturity,
		probationTTL:        cfg.ProbationTTL,
		maxFingerEvents:     cfg.MaxFingerEvents,
		maxDecisionEvents:   cfg.MaxDecisionEvents,
		maxFeedbackEvents:   cfg.MaxFeedbackEvents,
		maxTriggerDecisions: defaultMaxTriggerDecisions,
		maxSeenKeys:         defaultMaxSeenKeys,
		maxCredentials:      defaultMaxCredentials,
		matcherFeedback:     newEventRing(cfg.MaxFeedbackEvents),
		triggerDecisions:    newKeyedEventRing(defaultMaxTriggerDecisions),
		overflowCandidates:  newDedupEventRing(min(cfg.MaxFeedbackEvents, defaultMaxTriggerDecisions)),
		fingerEvents:        newEventRing(cfg.MaxFingerEvents),
		decisionReservoir:   newDecisionReservoir(decisionSpan, cfg.MaxDecisionEvents),
		residentDecCount:    make(map[string]int),
		riskNamespaces:      make(map[string]riskNamespace),
		activeBanIndex:      make(map[string][]*RiskFeedbackEntry),
		entityLinks:         newIdentityLinkTable(max(256, cfg.MaxDecisionEvents), quarantineRetention),
		knownRecovered:      make(map[string]time.Time),
		knownSplit:          make(map[string]time.Time),
		seenSet:             make(map[string]struct{}),
	}
}

func (w *rollingWindow) candidateCap() int {
	if w.maxFeedbackEvents <= 0 {
		return 0
	}
	return min(defaultMaxCandidatesPerBan, w.maxFeedbackEvents)
}

// trimCredentials drops the oldest entries of m once it exceeds limit. It frees an eighth of the
// limit at a time, so that a steady stream of new credentials does not sort m for each of them.
func trimCredentials(m map[string]time.Time, limit int) {
	if len(m) <= limit {
		return
	}
	keys := slices.SortedFunc(maps.Keys(m), func(a, b string) int {
		return cmp.Or(m[a].Compare(m[b]), cmp.Compare(a, b))
	})
	for _, key := range keys[:len(keys)-limit+limit/8] {
		delete(m, key)
	}
}

func windowCredKey(owner, deviceDigest, tokenDigest string) string {
	return owner + "\x00" + deviceDigest + "\x00" + tokenDigest
}

func cloneEventImmutable(ev telemetry.Event) telemetry.Event {
	out := ev
	if ev.Finger != nil {
		cp := *ev.Finger
		cp.Features = maps.Clone(ev.Finger.Features)
		out.Finger = &cp
	}
	if ev.Recover != nil {
		cp := *ev.Recover
		cp.Candidate = maps.Clone(ev.Recover.Candidate)
		cp.Current = maps.Clone(ev.Recover.Current)
		out.Recover = &cp
	}
	if ev.TwinSplit != nil {
		cp := *ev.TwinSplit
		out.TwinSplit = &cp
	}
	if ev.Decision != nil {
		cp := *ev.Decision
		cp.Identifiers = slices.Clone(ev.Decision.Identifiers)
		cp.Signals = slices.Clone(ev.Decision.Signals)
		if ev.Decision.RiskBehavior != nil {
			beh := *ev.Decision.RiskBehavior
			cp.RiskBehavior = &beh
		}
		out.Decision = &cp
	}
	if ev.Ban != nil {
		cp := *ev.Ban
		cp.Identifiers = slices.Clone(ev.Ban.Identifiers)
		if ev.Ban.Trigger != nil {
			trig := *ev.Ban.Trigger
			cp.Trigger = &trig
		}
		out.Ban = &cp
	}
	if ev.Lift != nil {
		cp := *ev.Lift
		out.Lift = &cp
	}
	if ev.Feedback != nil {
		cp := *ev.Feedback
		cp.Identifiers = slices.Clone(ev.Feedback.Identifiers)
		if ev.Feedback.Features != nil {
			f := *ev.Feedback.Features
			cp.Features = &f
		}
		if ev.Feedback.Behavior != nil {
			b := *ev.Feedback.Behavior
			cp.Behavior = &b
		}
		out.Feedback = &cp
	}
	return out
}

func (w *rollingWindow) markSeen(key string) bool {
	if _, exists := w.seenSet[key]; exists {
		return false
	}
	w.seenSet[key] = struct{}{}
	if len(w.seenOrder) < w.maxSeenKeys {
		w.seenOrder = append(w.seenOrder, key)
		return true
	}
	old := w.seenOrder[w.seenHead]
	delete(w.seenSet, old)
	w.seenOrder[w.seenHead] = key
	w.seenHead = (w.seenHead + 1) % w.maxSeenKeys
	return true
}

func (w *rollingWindow) lossRetentionHorizon() time.Duration {
	return max(w.quarantineRetention, w.riskMaturity+w.trainWindow)
}

func (w *rollingWindow) compactLosses(cutoff time.Time) {
	w.banLosses.compactBefore(cutoff)
	w.liftLosses.compactBefore(cutoff)
	w.scopedTriggerLosses.compactBefore(cutoff)
	w.scopedCandidateLosses.compactBefore(cutoff)
	w.sharedCandidateKeys = 0
	for owner := range w.scopedCandidateLosses {
		w.sharedCandidateKeys += max(0, w.scopedCandidateLosses.exactKeys(owner)-reservedCandidateKeys)
	}
}

// This aggregate is for diagnostics only. Training always receives the
// individual scoped tables, so it never projects one owner's loss onto another.
func (w *rollingWindow) allOverflowLosses(now time.Time) []telemetry.TimeRange {
	if !now.IsZero() {
		w.compactLosses(now.Add(-w.lossRetentionHorizon()))
	}
	var merged lossTracker
	for _, table := range []*scopedLossTable{&w.banLosses, &w.liftLosses, &w.scopedTriggerLosses, &w.scopedCandidateLosses} {
		for _, spans := range table.export() {
			merged.recordAll(spans)
		}
	}
	return merged.export()
}

func (w *rollingWindow) retainDecisionRef(key string) {
	if key != "" {
		w.residentDecCount[key]++
	}
}

// candidateLosses combines real drops with the rotated decisions that live
// bans could have selected.
func (w *rollingWindow) candidateLosses() map[string][]telTimeRange {
	missing := make(map[string]*lossTracker)
	w.forEachRiskEntry(func(e *RiskFeedbackEntry) {
		if e.MissingAt.IsZero() {
			return
		}
		tr := missing[e.MissingKey]
		if tr == nil {
			tr = &lossTracker{limit: maxScopedPerKeySpans}
			missing[e.MissingKey] = tr
		}
		tr.record(telTimeRange{Start: e.MissingAt, End: e.MissingAt})
	})
	dst := w.scopedCandidateLosses.export()
	if len(missing) > 0 && dst == nil {
		dst = make(map[string][]telTimeRange, len(missing))
	}
	for k, tr := range missing {
		dst[k] = append(dst[k], tr.spans...)
	}
	return dst
}

func (w *rollingWindow) recordCandidateLoss(ev telemetry.Event) {
	if ev.Decision == nil || ev.Time.IsZero() {
		return
	}
	span := telemetry.TimeRange{Start: ev.Time, End: ev.Time}
	for _, r := range decisionTriggerRefs(ev.Decision) {
		if r.Kind == "" || r.Digest == "" {
			continue
		}
		if tr := w.candidateTracker(ev.Owner+"\x00"+r.Kind+"\x00"+r.Digest, ev.Time); tr != nil {
			tr.record(span)
		}
	}
}

// Allocate the bounded drop lane only when attaching a channel. Standalone
// learners never need its storage.
func (w *rollingWindow) channelDropHandler() func(telemetry.Event) {
	w.drops.events = make(chan droppedDecision, w.maxDecisionEvents)
	return w.recordChannelDrop
}

func (w *rollingWindow) recordChannelDrop(ev telemetry.Event) {
	if ev.Kind != telemetry.KindDecision || ev.Decision == nil {
		return
	}
	// ChannelSink owns immutable payloads. Retain only the identity slice,
	// without cloning it or contending with namespace updates on every drop.
	select {
	case w.drops.events <- droppedDecision{ev.Owner, ev.Decision.DeviceDigest, ev.Time, ev.Decision.Identifiers}:
		return
	default:
	}
	w.dropMu.Lock()
	defer w.dropMu.Unlock()
	d := &w.drops
	// Once the batch fills, retain only the latest gap per owner. Reserve
	// space for active owners even when new namespaces flood the channel.
	if d.gaps == nil {
		d.gaps = make(map[string]time.Time)
	}
	last, known := d.gaps[ev.Owner]
	if !known && len(d.gaps) >= maxRiskNamespaces {
		if _, active := w.riskNamespaces[ev.Owner]; !active {
			if ev.Time.After(d.through) {
				d.through = ev.Time
			}
			d.rejected++
			return
		}
	}
	if !known || ev.Time.After(last) {
		d.gaps[ev.Owner] = ev.Time
	}
}

func (w *rollingWindow) drainDecisionDrops() uint64 {
	w.dropMu.Lock()
	d := w.drops
	w.drops.gaps = nil
	w.drops.through = time.Time{}
	w.drops.rejected = 0
	w.dropMu.Unlock()
	if d.through.After(w.lastUntrackedRisk) {
		w.lastUntrackedRisk = d.through
	}
	for range len(d.events) {
		ev := <-d.events
		if !w.trackRiskNamespace(ev.owner, ev.at) {
			d.rejected++
			continue
		}
		w.recordCandidateLoss(telemetry.Event{Owner: ev.owner, Time: ev.at,
			Decision: &telemetry.DecisionEvent{DeviceDigest: ev.device, Identifiers: ev.refs}})
		w.entityLinks.observe(ev.owner, ev.device, ev.refs, ev.at)
	}
	for _, id := range slices.Sorted(maps.Keys(d.gaps)) {
		at := d.gaps[id]
		if !w.trackRiskNamespace(id, at) {
			d.rejected++
			continue
		}
		ns := w.riskNamespaces[id]
		if at.After(ns.MissingThrough) {
			ns.MissingThrough = at
			w.dropMu.Lock()
			w.riskNamespaces[id] = ns
			w.dropMu.Unlock()
		}
	}
	return d.rejected
}

// releaseDecisionRef reports whether the last copy was removed.
func (w *rollingWindow) releaseDecisionRef(key string, ev telemetry.Event, byOverflow bool) bool {
	if key == "" {
		return false
	}
	if w.residentDecCount[key] > 1 {
		w.residentDecCount[key]--
		return false
	}
	delete(w.residentDecCount, key)
	if byOverflow {
		w.recordCandidateLoss(ev)
	}
	return true
}

func (w *rollingWindow) pushOverflowCandidate(key string, ev telemetry.Event) {
	inserted, evicted, hasEvicted := w.overflowCandidates.push(key, ev)
	if inserted {
		w.retainDecisionRef(key)
		if hasEvicted {
			w.releaseDecisionRef(evicted.key, evicted.ev, true)
		}
	}
}

// The raw buffers already supply matching decisions to the pairing pass.
// On rotation, keep a displaced match even if competing bans use different IDs.
func (w *rollingWindow) releaseRawDecision(key string, ev telemetry.Event, cutoff time.Time) {
	expired := !cutoff.IsZero() && ev.Time.Before(cutoff)
	if !expired && !w.overflowCandidates.contains(key) {
		w.visitMatchingBans(ev, func(entry *RiskFeedbackEntry) bool {
			if _, pinned := entry.candSet[key]; pinned {
				return false
			}
			w.pushOverflowCandidate(key, ev)
			return true
		})
	}
	// Bans that already arrived kept their matches above. Later ones may
	// match a resident decision through a different identifier.
	if w.releaseDecisionRef(key, ev, false) && !expired {
		w.rotations.record(ev)
	}
}

func (w *rollingWindow) bindCandidateToEntry(
	entry *RiskFeedbackEntry,
	dKey string,
	dev telemetry.Event,
	candCap int,
	allowOverflow bool,
) {
	inserted, dispKey, dispEv, hasDisp := entry.addCandidate(dKey, dev, candCap)
	if inserted {
		w.retainDecisionRef(dKey)
	}
	if inserted && hasDisp {
		// A late decision can displace a candidate after both raw buffers rotated.
		if allowOverflow && w.residentDecCount[dispKey] == 1 {
			w.pushOverflowCandidate(dispKey, dispEv)
		}
		w.releaseDecisionRef(dispKey, dispEv, true)
	}
}

func decisionTriggerRefs(dec *telemetry.DecisionEvent) []telemetry.DigestRef {
	if dec == nil {
		return nil
	}
	if dec.DeviceDigest == "" {
		return dec.Identifiers
	}
	for _, r := range dec.Identifiers {
		if r.Kind == "device" && r.Digest == dec.DeviceDigest {
			return dec.Identifiers
		}
	}
	out := make([]telemetry.DigestRef, 0, len(dec.Identifiers)+1)
	out = append(out, telemetry.DigestRef{Kind: "device", Digest: dec.DeviceDigest})
	out = append(out, dec.Identifiers...)
	return out
}

func banTriggerIndexKeys(ev telemetry.Event) []string {
	owner := ev.Owner
	var ids []telemetry.DigestRef
	switch {
	case ev.Ban != nil && ev.Ban.Trigger == nil:
		ids = ev.Ban.Identifiers
	case ev.Feedback != nil && ev.Feedback.Features == nil:
		owner = cmp.Or(ev.Owner, ev.Feedback.Scope)
		ids = ev.Feedback.Identifiers
	default:
		return nil
	}
	hasStrong := false
	for _, b := range ids {
		if !b.Linked && b.Kind != "ip" && b.Kind != "" && b.Digest != "" {
			hasStrong = true
			break
		}
	}
	var keys []string
	for _, b := range ids {
		if b.Linked || b.Kind == "" || b.Digest == "" {
			continue
		}
		if hasStrong && b.Kind == "ip" {
			continue
		}
		idKey := owner + "\x00" + b.Kind + "\x00" + b.Digest
		if !slices.Contains(keys, idKey) {
			keys = append(keys, idKey)
		}
	}
	return keys
}

func (w *rollingWindow) attachBanIndex(entry *RiskFeedbackEntry) {
	keys := banTriggerIndexKeys(entry.Event)
	entry.indexedIDs = keys
	for _, k := range keys {
		w.activeBanIndex[k] = append(w.activeBanIndex[k], entry)
	}
}

func (w *rollingWindow) detachRiskEntry(entry *RiskFeedbackEntry, byOverflow bool) {
	if entry == nil {
		return
	}
	indexedIDs := entry.indexedIDs
	oldCands := entry.Candidates
	oldKeys := entry.candKeys
	for _, k := range indexedIDs {
		list := w.activeBanIndex[k]
		kept := list[:0]
		for _, item := range list {
			if item.id != entry.id {
				kept = append(kept, item)
			}
		}
		clear(list[len(kept):])
		if len(kept) == 0 {
			delete(w.activeBanIndex, k)
		} else {
			w.activeBanIndex[k] = kept
		}
	}
	entry.indexedIDs = nil
	entry.Candidates = nil
	entry.candKeys = nil
	entry.candSet = nil
	entry.worstIdx = 0
	for i, cand := range oldCands {
		ck := ""
		if i < len(oldKeys) {
			ck = oldKeys[i]
		}
		if ck == "" {
			ck = telemetry.EventKey(cand)
		}
		w.releaseDecisionRef(ck, cand, byOverflow)
	}
	if byOverflow && !entry.Event.Time.IsZero() {
		span := telemetry.TimeRange{
			Start: entry.Event.Time,
			End:   entry.Event.Time,
		}
		if lift := entry.Event.Lift; lift != nil {
			// Lifts are issued in the ban's scope, which may differ from
			// the owner's device namespace for a site-scoped ban.
			w.liftLosses.record(lift.Scope+"\x00lift\x00"+lift.EntityID, span)
		} else if b := entry.Event.Ban; b != nil {
			for _, ref := range b.Identifiers {
				if ref.Kind != "" && ref.Digest != "" {
					w.banLosses.record(entry.Event.Owner+"\x00"+ref.Kind+"\x00"+ref.Digest, span)
				}
			}
			if b.Trigger == nil {
				keys := indexedIDs
				if len(keys) == 0 {
					keys = banTriggerIndexKeys(entry.Event)
				}
				for _, idKey := range keys {
					w.scopedTriggerLosses.record(idKey, span)
				}
			}
		} else if fb := entry.Event.Feedback; fb != nil {
			w.recordFeedbackOverflowLoss(entry.Event, indexedIDs, span)
		}
	}
}

func (w *rollingWindow) recordFeedbackOverflowLoss(ev telemetry.Event, indexedIDs []string, span telemetry.TimeRange) {
	fb := ev.Feedback
	owner := cmp.Or(ev.Owner, fb.Scope)
	sup, ok := classifyFeedbackSupervision(fb, defaultFeedbackFalsePositiveWeight)
	if ok && sup.label >= 0.5 {
		for _, ref := range fb.Identifiers {
			if ref.Kind != "" && ref.Digest != "" {
				w.banLosses.record(owner+"\x00"+ref.Kind+"\x00"+ref.Digest, span)
			}
		}
	}
	if fb.Features == nil {
		keys := indexedIDs
		if len(keys) == 0 {
			keys = banTriggerIndexKeys(ev)
		}
		for _, idKey := range keys {
			w.scopedTriggerLosses.record(idKey, span)
		}
	}
}

func (w *rollingWindow) pushRiskEntry(entry *RiskFeedbackEntry) {
	if w.maxFeedbackEvents <= 0 {
		w.detachRiskEntry(entry, true)
		return
	}
	w.nextRiskID++
	entry.id = w.nextRiskID
	if entry.Event.Kind == telemetry.KindBan ||
		(entry.Event.Kind == telemetry.KindFeedback && entry.Event.Feedback != nil && entry.Event.Feedback.Features == nil) {
		w.attachBanIndex(entry)
	}
	if w.riskCount < len(w.riskRing) {
		idx := (w.riskHead + w.riskCount) % len(w.riskRing)
		w.riskRing[idx] = entry
		w.riskCount++
		return
	}
	if len(w.riskRing) < w.maxFeedbackEvents {
		w.riskRing = append(w.riskRing, entry)
		w.riskCount = len(w.riskRing)
		return
	}
	old := w.riskRing[w.riskHead]
	w.detachRiskEntry(old, true)
	w.riskRing[w.riskHead] = entry
	w.riskHead = (w.riskHead + 1) % w.maxFeedbackEvents
}

func (w *rollingWindow) forEachRiskEntry(fn func(*RiskFeedbackEntry)) {
	if w.riskCount == 0 || len(w.riskRing) == 0 {
		return
	}
	n := len(w.riskRing)
	for i := 0; i < w.riskCount; i++ {
		if entry := w.riskRing[(w.riskHead+i)%n]; entry != nil {
			fn(entry)
		}
	}
}

func (w *rollingWindow) compactRiskEntriesBefore(cutoff time.Time) {
	if cutoff.IsZero() || w.riskCount == 0 || len(w.riskRing) == 0 {
		return
	}
	if w.riskHead == 0 {
		hasExpired := false
		for i := 0; i < w.riskCount; i++ {
			e := w.riskRing[i]
			if e != nil && !e.Event.Time.IsZero() && e.Event.Time.Before(cutoff) {
				hasExpired = true
				break
			}
		}
		if !hasExpired {
			return
		}
	}
	kept := make([]*RiskFeedbackEntry, 0, w.riskCount)
	w.forEachRiskEntry(func(entry *RiskFeedbackEntry) {
		if !entry.Event.Time.IsZero() && entry.Event.Time.Before(cutoff) {
			w.detachRiskEntry(entry, false)
			return
		}
		kept = append(kept, entry)
	})
	clear(w.riskRing)
	copy(w.riskRing, kept)
	w.riskHead = 0
	w.riskCount = len(kept)
}

// visitMatchingBans stops when visit returns true. The index already excludes
// linked IDs and IP fallbacks on bans with a direct strong ID.
func (w *rollingWindow) visitMatchingBans(ev telemetry.Event, visit func(*RiskFeedbackEntry) bool) {
	if ev.Decision == nil || len(w.activeBanIndex) == 0 {
		return
	}
	for _, r := range decisionTriggerRefs(ev.Decision) {
		if r.Kind == "" || r.Digest == "" {
			continue
		}
		bans := w.activeBanIndex[ev.Owner+"\x00"+r.Kind+"\x00"+r.Digest]
		for _, entry := range bans {
			bt := entry.Event.Time
			if !ev.Time.After(bt) && bt.Sub(ev.Time) <= w.triggerWindow && visit(entry) {
				return
			}
		}
	}
}

func (w *rollingWindow) collectBanTriggerCandidates(entry *RiskFeedbackEntry) {
	ev := entry.Event
	owner := ev.Owner
	var ids []telemetry.DigestRef
	switch {
	case ev.Ban != nil && ev.Ban.Trigger == nil:
		ids = ev.Ban.Identifiers
	case ev.Feedback != nil && ev.Feedback.Features == nil:
		owner = cmp.Or(ev.Owner, ev.Feedback.Scope)
		ids = ev.Feedback.Identifiers
	default:
		return
	}
	candCap := w.candidateCap()
	if candCap <= 0 || len(ids) == 0 {
		return
	}
	winStart := ev.Time.Add(-w.triggerWindow)
	tryBind := func(dKey string, dev telemetry.Event) {
		if dev.Decision == nil || dev.Owner != owner {
			return
		}
		if dev.Time.After(ev.Time) || dev.Time.Before(winStart) {
			return
		}
		if matchesTriggerIdentifiers(ids, decisionTriggerRefs(dev.Decision)) {
			w.bindCandidateToEntry(entry, dKey, dev, candCap, false)
		}
	}
	w.triggerDecisions.forEachReverse(tryBind)
	w.decisionReservoir.forEachInTimeRange(winStart, ev.Time, tryBind)
	w.overflowCandidates.forEach(tryBind)
}

// Check the existing per-kind requirements before consuming a deduplication
// key or admitting a risk namespace.
func validWindowEvent(ev telemetry.Event) bool {
	switch ev.Kind {
	case telemetry.KindRecover:
		return ev.Recover != nil && ev.Recover.DeviceDigest != ""
	case telemetry.KindTwinSplit:
		return ev.TwinSplit != nil && ev.TwinSplit.OldDeviceDigest != ""
	case telemetry.KindFinger:
		return ev.Finger != nil && ev.Finger.DeviceDigest != "" && len(ev.Finger.Features) > 0
	case telemetry.KindDecision:
		return validDecisionEvent(ev.Decision)
	case telemetry.KindBan:
		return ev.Ban != nil && ev.Ban.EntityID != "" &&
			(ev.Ban.Trigger == nil || isFiniteFloat(ev.Ban.Trigger.FeatureMissingRate))
	case telemetry.KindLift:
		return ev.Lift != nil && ev.Lift.EntityID != ""
	case telemetry.KindFeedback:
		return validFeedbackEvent(ev.Feedback)
	}
	return false
}

// Bound the number of independent loss namespaces without folding one
// tenant's evidence into another's. New losses cannot extend the gap for
// already admitted namespaces.
func (w *rollingWindow) trackRiskNamespace(id string, at time.Time) bool {
	ns, active := w.riskNamespaces[id]
	if !active && len(w.riskNamespaces) >= maxRiskNamespaces {
		if at.After(w.lastUntrackedRisk) {
			w.lastUntrackedRisk = at
		}
		return false
	}
	if !active || at.After(ns.LastSeen) {
		w.dropMu.Lock()
		if !active {
			ns.MissingThrough = w.lastUntrackedRisk
			if w.drops.through.After(ns.MissingThrough) {
				ns.MissingThrough = w.drops.through
			}
		}
		ns.LastSeen = at
		w.riskNamespaces[id] = ns
		w.dropMu.Unlock()
	}
	return true
}

func (w *rollingWindow) admitRiskEvent(ev telemetry.Event) bool {
	switch ev.Kind {
	case telemetry.KindDecision:
		return w.trackRiskNamespace(ev.Owner, ev.Time)
	case telemetry.KindBan:
		b := ev.Ban
		// A site ban can require two new slots. Reserve both before
		// recording either, so a rejected ban cannot claim the last slot.
		if b.Scope != ev.Owner && len(w.riskNamespaces)+2 > maxRiskNamespaces {
			_, ownerKnown := w.riskNamespaces[ev.Owner]
			_, scopeKnown := w.riskNamespaces[b.Scope]
			if !ownerKnown && !scopeKnown {
				if ev.Time.After(w.lastUntrackedRisk) {
					w.lastUntrackedRisk = ev.Time
				}
				return false
			}
		}
		if !w.trackRiskNamespace(ev.Owner, ev.Time) {
			return false
		}
		if b.Scope != ev.Owner && !w.trackRiskNamespace(b.Scope, ev.Time) {
			// This owner's decisions are already live but the site-scoped
			// lift history is incomplete. Preserve the ban's quarantine.
			w.entityLinks.observe(ev.Owner, "", b.Identifiers, ev.Time)
			w.detachRiskEntry(&RiskFeedbackEntry{Event: ev}, true)
			return false
		}
	case telemetry.KindLift:
		return w.trackRiskNamespace(ev.Lift.Scope, ev.Time)
	case telemetry.KindFeedback:
		owner := cmp.Or(ev.Owner, ev.Feedback.Scope)
		return w.trackRiskNamespace(owner, ev.Time)
	}
	return true
}

// ingest stores an admitted event as an immutable observation.
func (w *rollingWindow) ingest(ev telemetry.Event, key string) {
	ev = cloneEventImmutable(ev)

	switch ev.Kind {
	case telemetry.KindRecover:
		if ev.Recover.TokenDigest != "" {
			ck := windowCredKey(ev.Owner, ev.Recover.DeviceDigest, ev.Recover.TokenDigest)
			if prev, ok := w.knownRecovered[ck]; !ok || (!ev.Time.IsZero() && ev.Time.Before(prev)) {
				w.knownRecovered[ck] = ev.Time
				trimCredentials(w.knownRecovered, w.maxCredentials)
			}
		}
		w.matcherFeedback.push(ev)

	case telemetry.KindTwinSplit:
		ck := windowCredKey(ev.Owner, ev.TwinSplit.OldDeviceDigest, ev.TwinSplit.OldTokenDigest)
		w.knownSplit[ck] = ev.Time
		trimCredentials(w.knownSplit, w.maxCredentials)
		w.matcherFeedback.push(ev)

	case telemetry.KindFinger:
		if ev.Finger.Source == "recover" && ev.Finger.TokenDigest != "" {
			ck := windowCredKey(ev.Owner, ev.Finger.DeviceDigest, ev.Finger.TokenDigest)
			if _, ok := w.knownRecovered[ck]; !ok {
				w.knownRecovered[ck] = ev.Time
				trimCredentials(w.knownRecovered, w.maxCredentials)
			}
			ev.Finger.Probation = true
		}
		w.annotateFingerProbation(&ev)
		w.fingerEvents.push(ev)

	case telemetry.KindDecision:
		w.entityLinks.observe(ev.Owner, ev.Decision.DeviceDigest, ev.Decision.Identifiers, ev.Time)
		dropped := w.triggerDecisions.push(key, ev)
		w.retainDecisionRef(key)
		candCap := w.candidateCap()
		w.visitMatchingBans(ev, func(entry *RiskFeedbackEntry) bool {
			w.bindCandidateToEntry(entry, key, ev, candCap, true)
			return false
		})
		if ev.Decision.Allowed && !ev.Decision.Exempt {
			if w.decisionReservoir.add(ev, key, func(ek string, eev telemetry.Event) {
				w.releaseRawDecision(ek, eev, time.Time{})
			}) {
				w.retainDecisionRef(key)
			}
		}
		if dropped.key != "" {
			w.releaseRawDecision(dropped.key, dropped.ev, time.Time{})
		}

	case telemetry.KindBan:
		w.entityLinks.observe(ev.Owner, "", ev.Ban.Identifiers, ev.Time)
		entry := &RiskFeedbackEntry{Event: ev}
		w.collectBanTriggerCandidates(entry)
		w.rotations.annotate(entry, w.triggerWindow)
		w.pushRiskEntry(entry)

	case telemetry.KindLift:
		w.pushRiskEntry(&RiskFeedbackEntry{Event: ev})

	case telemetry.KindFeedback:
		owner := cmp.Or(ev.Owner, ev.Feedback.Scope)
		if len(ev.Feedback.Identifiers) > 0 {
			w.entityLinks.observe(owner, "", ev.Feedback.Identifiers, ev.Time)
		}
		entry := &RiskFeedbackEntry{Event: ev}
		w.collectBanTriggerCandidates(entry)
		w.rotations.annotate(entry, w.triggerWindow)
		w.pushRiskEntry(entry)
	}
}

func (w *rollingWindow) annotateFingerProbation(ev *telemetry.Event) {
	if ev == nil || ev.Finger == nil || ev.Finger.Probation || ev.Finger.TokenDigest == "" {
		return
	}
	ck := windowCredKey(ev.Owner, ev.Finger.DeviceDigest, ev.Finger.TokenDigest)
	if recTime, ok := w.knownRecovered[ck]; ok {
		if recTime.IsZero() || ev.Time.IsZero() || ev.Time.Sub(recTime) < w.probationTTL {
			ev.Finger.Probation = true
		}
	}
}

func matchesTriggerIdentifiers(banIDs, decIDs []telemetry.DigestRef) bool {
	hasStrongBanID := false
	for _, b := range banIDs {
		if b.Kind != "ip" && !b.Linked && b.Kind != "" && b.Digest != "" {
			hasStrongBanID = true
			break
		}
	}
	for _, b := range banIDs {
		if b.Linked || b.Kind == "" || b.Digest == "" {
			continue
		}
		if hasStrongBanID && b.Kind == "ip" {
			continue
		}
		for _, d := range decIDs {
			if d.Kind == b.Kind && d.Digest == b.Digest {
				return true
			}
		}
	}
	return false
}

func (w *rollingWindow) compact(now time.Time) {
	if now.IsZero() {
		return
	}
	trigCutoff := now.Add(-w.quarantineRetention)
	if w.lastUntrackedRisk.Before(trigCutoff) {
		w.lastUntrackedRisk = time.Time{}
	}
	for id, ns := range w.riskNamespaces {
		if ns.LastSeen.Before(trigCutoff) {
			w.dropMu.Lock()
			delete(w.riskNamespaces, id)
			w.dropMu.Unlock()
		} else if !ns.MissingThrough.IsZero() && ns.MissingThrough.Before(trigCutoff) {
			ns.MissingThrough = time.Time{}
			w.dropMu.Lock()
			w.riskNamespaces[id] = ns
			w.dropMu.Unlock()
		}
	}
	decCutoff := now.Add(-(w.riskMaturity + w.trainWindow))
	w.matcherFeedback.compactBefore(now.Add(-w.feedbackWindow))
	w.compactRiskEntriesBefore(trigCutoff)
	w.triggerDecisions.compactBefore(trigCutoff, func(k string, dev telemetry.Event) {
		w.releaseDecisionRef(k, dev, false)
	})
	w.overflowCandidates.compactBefore(trigCutoff, func(k string, dev telemetry.Event) {
		w.releaseDecisionRef(k, dev, false)
	})
	w.fingerEvents.compactBefore(now.Add(-w.trainWindow))
	// A decision can trigger a ban for TriggerWindow, and that ban yields a
	// positive for RiskFeedbackWindow. Move the cutoff before the reservoir
	// releases old decisions.
	w.rotations.compactBefore(now.Add(-(w.riskFeedbackWindow + w.triggerWindow)))
	w.decisionReservoir.compactBefore(decCutoff, func(k string, dev telemetry.Event) {
		w.releaseRawDecision(k, dev, trigCutoff)
	})
	w.compactLosses(now.Add(-w.lossRetentionHorizon()))
	w.entityLinks.compact(now)

	stateHorizon := max(w.feedbackWindow, w.probationTTL)
	stateCutoff := now.Add(-stateHorizon)
	for ck, ts := range w.knownRecovered {
		if !ts.IsZero() && ts.Before(stateCutoff) {
			delete(w.knownRecovered, ck)
		}
	}
	for ck, ts := range w.knownSplit {
		if !ts.IsZero() && ts.Before(stateCutoff) {
			delete(w.knownSplit, ck)
		}
	}
}

// matcherEvents returns a fully detached immutable event slice for Matcher dataset construction at now.
func (w *rollingWindow) matcherEvents(now time.Time) []telemetry.Event {
	out := make([]telemetry.Event, 0, w.matcherFeedback.len()+w.fingerEvents.len())
	w.matcherFeedback.forEach(func(ev telemetry.Event) {
		if !now.IsZero() && ev.Time.After(now) {
			return
		}
		out = append(out, cloneEventImmutable(ev))
	})
	w.fingerEvents.forEach(func(ev telemetry.Event) {
		if !now.IsZero() && ev.Time.After(now) {
			return
		}
		cp := cloneEventImmutable(ev)
		if cp.Finger != nil {
			w.annotateFingerProbation(&cp)
			ck := windowCredKey(cp.Owner, cp.Finger.DeviceDigest, cp.Finger.TokenDigest)
			if splitAt, wasSplit := w.knownSplit[ck]; wasSplit && (now.IsZero() || !splitAt.After(now)) {
				cp.Finger.Probation = true
			}
		}
		out = append(out, cp)
	})
	return out
}

// riskEvents returns a fully detached immutable event slice of real telemetry observations for Risk dataset construction at now.
func (w *rollingWindow) riskEvents(now time.Time) []telemetry.Event {
	var decCutoff time.Time
	if !now.IsZero() {
		decCutoff = now.Add(-(w.riskMaturity + w.trainWindow))
	}
	reservoirEvents := w.decisionReservoir.exportSorted(decCutoff, now)
	out := make([]telemetry.Event, 0, w.riskCount*2+len(reservoirEvents))
	emitted := make(map[string]struct{}, w.riskCount+len(reservoirEvents))
	for _, ev := range reservoirEvents {
		key := telemetry.EventKey(ev)
		if _, seen := emitted[key]; !seen {
			emitted[key] = struct{}{}
			out = append(out, ev)
		}
	}

	// A future ban can hold the last copy of a past decision. Evaluate
	// visibility at the decision's own time and require a visible matching
	// ban before including anything outside the clean sample reservoir.
	emitCandidate := func(key string, ev telemetry.Event) {
		if _, seen := emitted[key]; seen || (!now.IsZero() && ev.Time.After(now)) {
			return
		}
		w.visitMatchingBans(ev, func(entry *RiskFeedbackEntry) bool {
			if !now.IsZero() && entry.Event.Time.After(now) {
				return false
			}
			emitted[key] = struct{}{}
			out = append(out, cloneEventImmutable(ev))
			return true
		})
	}
	w.forEachRiskEntry(func(entry *RiskFeedbackEntry) {
		visible := now.IsZero() || !entry.Event.Time.After(now)
		if visible {
			out = append(out, cloneEventImmutable(entry.Event))
		}
		for i, cand := range entry.Candidates {
			key := entry.candKeys[i]
			if !visible {
				emitCandidate(key, cand)
			} else if _, seen := emitted[key]; !seen {
				emitted[key] = struct{}{}
				out = append(out, cloneEventImmutable(cand))
			}
		}
	})
	w.triggerDecisions.forEach(emitCandidate)
	w.overflowCandidates.forEach(emitCandidate)
	return out
}

func (w *rollingWindow) orderedSeenKeys() []string {
	if len(w.seenOrder) == 0 {
		return nil
	}
	out := make([]string, 0, len(w.seenOrder))
	n := len(w.seenOrder)
	for i := 0; i < n; i++ {
		k := w.seenOrder[(w.seenHead+i)%n]
		if _, live := w.seenSet[k]; live {
			out = append(out, k)
		}
	}
	return out
}

func (w *rollingWindow) exportRiskEntries() []RiskFeedbackEntry {
	if w.riskCount == 0 {
		return nil
	}
	out := make([]RiskFeedbackEntry, 0, w.riskCount)
	w.forEachRiskEntry(func(entry *RiskFeedbackEntry) {
		out = append(out, RiskFeedbackEntry{
			Event:      cloneEventImmutable(entry.Event),
			Candidates: entry.sortedCandidatesCloned(),
			MissingKey: entry.MissingKey,
			MissingAt:  entry.MissingAt,
		})
	})
	return out
}

func (w *rollingWindow) snapshot() WindowSnapshot {
	return WindowSnapshot{
		RiskNamespaces:        maps.Clone(w.riskNamespaces),
		LastUntrackedRisk:     w.lastUntrackedRisk,
		MatcherFeedback:       w.matcherFeedback.exportCloned(),
		RiskEntries:           w.exportRiskEntries(),
		TriggerDecisions:      w.triggerDecisions.exportCloned(),
		OverflowCandidates:    w.overflowCandidates.exportCloned(),
		EntityLinks:           w.entityLinks.snapshot(),
		LinkLosses:            w.entityLinks.exportLosses(),
		FingerEvents:          w.fingerEvents.exportCloned(),
		DecisionBuckets:       w.decisionReservoir.exportBuckets(),
		BanLosses:             w.banLosses.export(),
		LiftLosses:            w.liftLosses.export(),
		ScopedTriggerLosses:   w.scopedTriggerLosses.export(),
		ScopedCandidateLosses: w.scopedCandidateLosses.export(),
		RotationHistory:       w.rotations.snapshot(),
		KnownRecovered:        maps.Clone(w.knownRecovered),
		KnownSplit:            maps.Clone(w.knownSplit),
		SeenKeys:              w.orderedSeenKeys(),
		SeenKeysSaved:         true,
	}
}

func (w *rollingWindow) restore(snap WindowSnapshot) {
	w.riskNamespaces = make(map[string]riskNamespace, len(snap.RiskNamespaces))
	maps.Copy(w.riskNamespaces, snap.RiskNamespaces)
	w.lastUntrackedRisk = snap.LastUntrackedRisk
	decisionSpan := w.riskMaturity + w.trainWindow
	w.matcherFeedback = newEventRing(w.maxFeedbackEvents)
	w.triggerDecisions = newKeyedEventRing(w.maxTriggerDecisions)
	w.overflowCandidates = newDedupEventRing(min(w.maxFeedbackEvents, w.maxTriggerDecisions))
	w.fingerEvents = newEventRing(w.maxFingerEvents)
	w.decisionReservoir = newDecisionReservoir(decisionSpan, w.maxDecisionEvents)
	w.residentDecCount = make(map[string]int)
	w.rotations.restore(snap.RotationHistory, snap.RotationLosses)
	w.riskRing = nil
	w.riskHead = 0
	w.riskCount = 0
	w.nextRiskID = 0
	w.activeBanIndex = make(map[string][]*RiskFeedbackEntry)
	w.banLosses.restore(snap.BanLosses)
	w.liftLosses.restore(snap.LiftLosses)
	w.scopedTriggerLosses.restore(snap.ScopedTriggerLosses)
	w.restoreCandidateLosses(snap.ScopedCandidateLosses)
	w.entityLinks = newIdentityLinkTable(max(256, w.maxDecisionEvents), w.quarantineRetention)
	w.entityLinks.restoreLosses(snap.LinkLosses)
	w.knownRecovered = make(map[string]time.Time)
	w.knownSplit = make(map[string]time.Time)
	w.seenOrder = nil
	w.seenHead = 0
	w.seenSet = make(map[string]struct{})

	seedSeenFromEvents := !snap.SeenKeysSaved && len(snap.SeenKeys) == 0
	for _, k := range snap.SeenKeys {
		w.markSeen(k)
	}
	for k, v := range snap.KnownRecovered {
		w.knownRecovered[k] = v
	}
	for k, v := range snap.KnownSplit {
		w.knownSplit[k] = v
	}
	trimCredentials(w.knownRecovered, w.maxCredentials)
	trimCredentials(w.knownSplit, w.maxCredentials)
	// Legacy snapshots can have more owners than we can track losses for.
	// Apply live admission to every restored copy, including bucket replays.
	admit := func(ev telemetry.Event) bool {
		return validWindowEvent(ev) && w.admitRiskEvent(ev)
	}
	rebinned := w.decisionReservoir.restoreBuckets(snap.DecisionBuckets, admit, func(key string, _ telemetry.Event) {
		w.retainDecisionRef(key)
	})
	if len(snap.DecisionBuckets) > 0 {
		if seedSeenFromEvents {
			for _, bs := range snap.DecisionBuckets {
				for _, item := range bs.Items {
					w.markSeen(item.eventKey())
				}
			}
		}
	} else {
		for _, ev := range snap.DecisionEvents {
			if !admit(ev) {
				continue
			}
			k := telemetry.EventKey(ev)
			if seedSeenFromEvents {
				w.markSeen(k)
			}
			if w.decisionReservoir.add(cloneEventImmutable(ev), k, func(ek string, eev telemetry.Event) {
				w.releaseDecisionRef(ek, eev, true)
			}) {
				w.retainDecisionRef(k)
			}
		}
	}
	for _, ev := range snap.TriggerDecisions {
		if !admit(ev) {
			continue
		}
		k := telemetry.EventKey(ev)
		if seedSeenFromEvents {
			w.markSeen(k)
		}
		evicted := w.triggerDecisions.push(k, cloneEventImmutable(ev))
		w.retainDecisionRef(k)
		if evicted.key != "" {
			w.releaseDecisionRef(evicted.key, evicted.ev, true)
		}
	}
	for _, ev := range snap.OverflowCandidates {
		if !admit(ev) {
			continue
		}
		k := telemetry.EventKey(ev)
		if seedSeenFromEvents {
			w.markSeen(k)
		}
		w.pushOverflowCandidate(k, cloneEventImmutable(ev))
	}
	for _, ev := range snap.MatcherFeedback {
		if seedSeenFromEvents {
			w.markSeen(telemetry.EventKey(ev))
		}
		w.matcherFeedback.push(cloneEventImmutable(ev))
	}
	w.entityLinks.restore(snap.EntityLinks, snap.IdentityLinks)
	legacyLinks := len(snap.EntityLinks) == 0
	candCap := w.candidateCap()
	if len(snap.RiskEntries) > 0 {
		for _, re := range snap.RiskEntries {
			if !admit(re.Event) {
				continue
			}
			if seedSeenFromEvents {
				w.markSeen(telemetry.EventKey(re.Event))
			}
			clonedEv := cloneEventImmutable(re.Event)
			if legacyLinks && clonedEv.Ban != nil {
				w.entityLinks.observe(clonedEv.Owner, "", clonedEv.Ban.Identifiers, clonedEv.Time)
			}
			if legacyLinks && clonedEv.Feedback != nil && len(clonedEv.Feedback.Identifiers) > 0 {
				w.entityLinks.observe(cmp.Or(clonedEv.Owner, clonedEv.Feedback.Scope), "", clonedEv.Feedback.Identifiers, clonedEv.Time)
			}
			entry := &RiskFeedbackEntry{Event: clonedEv, MissingKey: re.MissingKey, MissingAt: re.MissingAt}
			entry.recordLegacyMissing(snap.RotationLosses, w.triggerWindow)
			for _, c := range re.Candidates {
				if !admit(c) {
					continue
				}
				ck := telemetry.EventKey(c)
				if seedSeenFromEvents {
					w.markSeen(ck)
				}
				w.bindCandidateToEntry(entry, ck, cloneEventImmutable(c), candCap, false)
			}
			w.pushRiskEntry(entry)
		}
	} else {
		for _, ev := range snap.RiskFeedback {
			if !admit(ev) {
				continue
			}
			if seedSeenFromEvents {
				w.markSeen(telemetry.EventKey(ev))
			}
			clonedEv := cloneEventImmutable(ev)
			if legacyLinks && clonedEv.Ban != nil {
				w.entityLinks.observe(clonedEv.Owner, "", clonedEv.Ban.Identifiers, clonedEv.Time)
			}
			if legacyLinks && clonedEv.Feedback != nil && len(clonedEv.Feedback.Identifiers) > 0 {
				w.entityLinks.observe(cmp.Or(clonedEv.Owner, clonedEv.Feedback.Scope), "", clonedEv.Feedback.Identifiers, clonedEv.Time)
			}
			entry := &RiskFeedbackEntry{Event: clonedEv}
			entry.recordLegacyMissing(snap.RotationLosses, w.triggerWindow)
			w.pushRiskEntry(entry)
		}
	}
	for _, ev := range snap.FingerEvents {
		if seedSeenFromEvents {
			w.markSeen(telemetry.EventKey(ev))
		}
		w.fingerEvents.push(cloneEventImmutable(ev))
	}
	// A bucket eviction is a loss only when no ring or feedback entry
	// restored another copy of that decision.
	if rebinned {
		for _, bs := range snap.DecisionBuckets {
			for _, item := range bs.Items {
				if w.residentDecCount[item.eventKey()] == 0 {
					w.recordCandidateLoss(item.Event)
				}
			}
		}
	}
}

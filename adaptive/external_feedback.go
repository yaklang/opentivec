package adaptive

import (
	"cmp"
	"encoding/json"
	"hash/fnv"
	"math"
	"slices"
	"strings"
	"time"

	"github.com/yaklang/opentivec/infer"
	"github.com/yaklang/opentivec/telemetry"
	"github.com/yaklang/opentivec/train"
)

const (
	// RiskSampleExternalFalsePositive marks a negative sample from external false_positive feedback.
	RiskSampleExternalFalsePositive train.RiskSampleKind = "feedback:false_positive"
	// RiskSampleExternalFalseNegative marks a positive sample from external false_negative feedback.
	RiskSampleExternalFalseNegative train.RiskSampleKind = "feedback:false_negative"
	// RiskSampleExternalAPIHarm marks a negative sample from external api_harm feedback.
	RiskSampleExternalAPIHarm train.RiskSampleKind = "feedback:api_harm"
	// RiskSampleExternalAttackerVerdict marks a sample from external attacker_verdict feedback.
	RiskSampleExternalAttackerVerdict train.RiskSampleKind = "feedback:attacker_verdict"
	// RiskSampleExternalChallenge marks a calibration sample from challenge_outcome feedback.
	RiskSampleExternalChallenge train.RiskSampleKind = "feedback:challenge_outcome"
	// RiskSampleExternalManualLift marks a negative sample from manual_lift feedback.
	RiskSampleExternalManualLift train.RiskSampleKind = "feedback:manual_lift"

	defaultFeedbackFalsePositiveWeight = 2.0
	defaultFeedbackAPIHarmWeight       = 2.5
	defaultFeedbackFalseNegativeWeight = 2.0
	defaultFeedbackAttackerWeight      = 2.0
	defaultFeedbackBenignVerdictWeight = 1.5
	defaultChallengePassedWeight       = 0.75
	defaultChallengeFailedWeight       = 1.25
	defaultChallengeExpiredWeight      = 0.50
)

type externalFeedbackStats struct {
	positives  int
	negatives  int
	challenges int
	unpaired   int
}

type feedbackSupervision struct {
	label  float64
	weight float64
	kind   train.RiskSampleKind
}

func isValidFeedbackLabel(label telemetry.FeedbackLabel) bool {
	switch label {
	case telemetry.FeedbackFalsePositive,
		telemetry.FeedbackFalseNegative,
		telemetry.FeedbackAPIHarm,
		telemetry.FeedbackAttackerVerdict,
		telemetry.FeedbackChallengeOutcome,
		telemetry.FeedbackManualLift:
		return true
	default:
		return false
	}
}

func isFiniteFloat(v float64) bool {
	return !math.IsNaN(v) && !math.IsInf(v, 0)
}

func validFeedbackEvent(fb *telemetry.FeedbackEvent) bool {
	if fb == nil || !isValidFeedbackLabel(fb.Label) {
		return false
	}
	if !isFiniteFloat(fb.Confidence) || fb.Confidence < 0 {
		return false
	}
	if fb.Features != nil && !isFiniteFloat(fb.Features.FeatureMissingRate) {
		return false
	}
	if fb.Behavior != nil {
		if !isFiniteFloat(fb.Behavior.DecayedR) || !isFiniteFloat(fb.Behavior.DriftSeverity) {
			return false
		}
	}
	return true
}

func validDecisionEvent(dec *telemetry.DecisionEvent) bool {
	if dec == nil {
		return false
	}
	if !isFiniteFloat(dec.RiskScore) || !isFiniteFloat(dec.Risk.FeatureMissingRate) {
		return false
	}
	if dec.RiskBehavior != nil {
		if !isFiniteFloat(dec.RiskBehavior.DecayedR) || !isFiniteFloat(dec.RiskBehavior.DriftSeverity) {
			return false
		}
	}
	return true
}

func isManualLiftCorrective(fb *telemetry.FeedbackEvent) bool {
	token := strings.ToLower(strings.TrimSpace(fb.Outcome))
	if token == "" {
		token = strings.ToLower(strings.TrimSpace(fb.Reason))
	}
	switch token {
	case "false_positive", "mistaken_ban", "operator_override":
		return true
	default:
		return false
	}
}

func classifyFeedbackSupervision(fb *telemetry.FeedbackEvent, fpLiftWeight float64) (feedbackSupervision, bool) {
	if !validFeedbackEvent(fb) {
		return feedbackSupervision{}, false
	}
	fpW := defaultFeedbackFalsePositiveWeight
	if fpLiftWeight > 0 && isFiniteFloat(fpLiftWeight) {
		fpW = fpLiftWeight
	}
	outcome := strings.ToLower(strings.TrimSpace(fb.Outcome))

	var sup feedbackSupervision
	switch fb.Label {
	case telemetry.FeedbackFalsePositive:
		sup = feedbackSupervision{label: 0, weight: fpW, kind: RiskSampleExternalFalsePositive}
	case telemetry.FeedbackManualLift:
		if !isManualLiftCorrective(fb) {
			return feedbackSupervision{}, false
		}
		sup = feedbackSupervision{label: 0, weight: fpW, kind: RiskSampleExternalManualLift}
	case telemetry.FeedbackAPIHarm:
		sup = feedbackSupervision{label: 0, weight: max(fpW, defaultFeedbackAPIHarmWeight), kind: RiskSampleExternalAPIHarm}
	case telemetry.FeedbackFalseNegative:
		sup = feedbackSupervision{label: 1, weight: defaultFeedbackFalseNegativeWeight, kind: RiskSampleExternalFalseNegative}
	case telemetry.FeedbackAttackerVerdict:
		sup = classifyAttackerVerdict(outcome)
	case telemetry.FeedbackChallengeOutcome:
		sup = classifyChallengeSupervision(outcome)
	default:
		return feedbackSupervision{}, false
	}
	if sup.weight <= 0 {
		return feedbackSupervision{}, false
	}
	if fb.Confidence > 0 {
		sup.weight *= min(fb.Confidence, 1.0)
	}
	return sup, sup.weight > 0
}

func classifyAttackerVerdict(outcome string) feedbackSupervision {
	switch outcome {
	case "", "malicious":
		return feedbackSupervision{label: 1, weight: defaultFeedbackAttackerWeight, kind: RiskSampleExternalAttackerVerdict}
	case "benign":
		return feedbackSupervision{label: 0, weight: defaultFeedbackBenignVerdictWeight, kind: RiskSampleExternalAttackerVerdict}
	default:
		return feedbackSupervision{}
	}
}

func classifyChallengeSupervision(outcome string) feedbackSupervision {
	switch telemetry.ChallengeOutcome(outcome) {
	case telemetry.ChallengePassed:
		return feedbackSupervision{label: 0, weight: defaultChallengePassedWeight, kind: RiskSampleExternalChallenge}
	case telemetry.ChallengeFailed:
		return feedbackSupervision{label: 1, weight: defaultChallengeFailedWeight, kind: RiskSampleExternalChallenge}
	case telemetry.ChallengeExpired:
		return feedbackSupervision{label: 1, weight: defaultChallengeExpiredWeight, kind: RiskSampleExternalChallenge}
	default:
		return feedbackSupervision{}
	}
}

func hasExternalFeedback(events []telemetry.Event) bool {
	for i := range events {
		if events[i].Kind == telemetry.KindFeedback && events[i].Feedback != nil {
			return true
		}
	}
	return false
}

type fbDecisionRecord struct {
	owner string
	key   string
	ts    time.Time
	refs  []telemetry.DigestRef
	ev    *telemetry.DecisionEvent
}

func strongIDRank(kind string) int {
	switch kind {
	case "subject":
		return 0
	case "device":
		return 1
	case "session":
		return 2
	default:
		return 3
	}
}

type fbLinkLossEntry struct {
	Index    int    `json:"i"`
	Owner    string `json:"o"`
	Hash     uint64 `json:"h,omitzero"`
	Collided bool   `json:"c,omitzero"`
	From     int64  `json:"f"`
	Until    int64  `json:"u"`
}

type fbLinkLossIndex struct {
	size  int
	slots map[int][]fbLinkLossEntry
}

func decodeLinkLosses(losses train.RiskLinkLosses) *fbLinkLossIndex {
	if !losses.HasActive() {
		return nil
	}
	raw, err := json.Marshal(losses)
	if err != nil {
		return nil
	}
	var wire struct {
		Size  int               `json:"n"`
		Slots []fbLinkLossEntry `json:"s"`
	}
	if err := json.Unmarshal(raw, &wire); err != nil || wire.Size <= 0 || len(wire.Slots) == 0 {
		return nil
	}
	idx := &fbLinkLossIndex{
		size:  wire.Size,
		slots: make(map[int][]fbLinkLossEntry, len(wire.Slots)),
	}
	for _, e := range wire.Slots {
		idx.slots[e.Index] = append(idx.slots[e.Index], e)
	}
	return idx
}

func (idx *fbLinkLossIndex) excludes(node string, now time.Time) bool {
	if idx == nil || idx.size <= 0 {
		return false
	}
	owner, _, _ := strings.Cut(node, "\x00")
	h := fnv.New64a()
	_, _ = h.Write([]byte(node))
	sum := h.Sum64()
	for _, s := range idx.slots[int(sum%uint64(idx.size))] {
		if s.Owner != owner || s.Until == 0 || (!s.Collided && s.Hash != sum) {
			continue
		}
		if now.IsZero() || (s.From <= now.UnixNano() && now.UnixNano() <= s.Until) {
			return true
		}
	}
	return false
}

type fbEntityResolver struct {
	parent     map[string]string
	bestRank   map[string]int
	bestLabel  map[string]string
	incomplete map[string]bool
}

func newFBEntityResolver() *fbEntityResolver {
	return &fbEntityResolver{
		parent:    make(map[string]string),
		bestRank:  make(map[string]int),
		bestLabel: make(map[string]string),
	}
}

func (r *fbEntityResolver) find(k string) string {
	p, ok := r.parent[k]
	if !ok || p == k {
		return k
	}
	root := r.find(p)
	r.parent[k] = root
	return root
}

func (r *fbEntityResolver) ensure(node, label string, rank int) string {
	if _, ok := r.parent[node]; !ok {
		r.parent[node] = node
		r.bestRank[node] = rank
		r.bestLabel[node] = label
		return node
	}
	return r.find(node)
}

func (r *fbEntityResolver) observe(owner, deviceDigest string, refs []telemetry.DigestRef) {
	labels, ranks := strongLabelsAndRanks(deviceDigest, refs)
	if len(labels) == 0 {
		return
	}
	root := r.ensure(owner+"\x00"+labels[0], labels[0], ranks[0])
	for i := 1; i < len(labels); i++ {
		other := r.ensure(owner+"\x00"+labels[i], labels[i], ranks[i])
		if other == root {
			continue
		}
		if r.bestRank[other] < r.bestRank[root] ||
			(r.bestRank[other] == r.bestRank[root] && r.bestLabel[other] < r.bestLabel[root]) {
			r.bestRank[root] = r.bestRank[other]
			r.bestLabel[root] = r.bestLabel[other]
		}
		r.parent[other] = root
	}
}

func (r *fbEntityResolver) markIncomplete(losses train.RiskLinkLosses, now time.Time) {
	idx := decodeLinkLosses(losses)
	if idx == nil {
		return
	}
	r.incomplete = make(map[string]bool)
	for node := range r.parent {
		if idx.excludes(node, now) {
			r.incomplete[r.find(node)] = true
		}
	}
}

func (r *fbEntityResolver) resolve(owner, deviceDigest string, refs []telemetry.DigestRef) (string, bool) {
	labels, _ := strongLabelsAndRanks(deviceDigest, refs)
	if len(labels) > 0 {
		root := r.find(owner + "\x00" + labels[0])
		if best := r.bestLabel[root]; best != "" {
			return owner + "\x00" + best, !r.incomplete[root]
		}
		return train.PrimaryRiskEntityKey(owner, deviceDigest, refs), true
	}
	return train.PrimaryRiskEntityKey(owner, deviceDigest, refs), true
}

func (r *fbEntityResolver) resolveNodeKey(existingKey string) (string, bool) {
	if _, ok := r.parent[existingKey]; !ok {
		return existingKey, true
	}
	owner, _, _ := strings.Cut(existingKey, "\x00")
	root := r.find(existingKey)
	best := r.bestLabel[root]
	if best == "" {
		return existingKey, !r.incomplete[root]
	}
	return owner + "\x00" + best, !r.incomplete[root]
}

func strongLabelsAndRanks(deviceDigest string, refs []telemetry.DigestRef) ([]string, []int) {
	labels := make([]string, 0, len(refs)+1)
	ranks := make([]int, 0, len(refs)+1)
	seenDevice := false
	for _, ref := range refs {
		if ref.Kind == "" || ref.Digest == "" || ref.Kind == "ip" {
			continue
		}
		if ref.Kind == "device" && ref.Digest == deviceDigest {
			seenDevice = true
		}
		labels = append(labels, ref.Kind+":"+ref.Digest)
		ranks = append(ranks, strongIDRank(ref.Kind))
	}
	if deviceDigest != "" && !seenDevice {
		labels = append(labels, "device:"+deviceDigest)
		ranks = append(ranks, strongIDRank("device"))
	}
	return labels, ranks
}

type feedbackEntity struct {
	owner, scope, id string
}

type feedbackBan struct {
	refs       []telemetry.DigestRef
	seen       map[telemetry.DigestRef]bool
	key        string
	incomplete bool
}

func (b *feedbackBan) consider(key string, complete bool) {
	b.incomplete = b.incomplete || !complete
	if key == "" {
		return
	}
	rank, best := entityKeyRank(key), entityKeyRank(b.key)
	if b.key == "" || rank < best || (rank == best && key < b.key) {
		b.key = key
	}
}

type feedbackContext struct {
	bans           map[feedbackEntity]feedbackBan
	resolver       *fbEntityResolver
	decisions      []fbDecisionRecord
	fbEvents       []telemetry.Event
	refsByEventKey map[string][]telemetry.DigestRef
	banEntities    map[string]feedbackEntity
	fpLiftTimes    map[string]time.Time // scope and entity ID -> latest false-positive lift
}

// triggerSlot is the sample that a trigger decision yields.
type triggerSlot struct {
	index int
	// latest is the time of the last verdict with the sample's label. It can differ from the
	// sample's own time: a lift sample has the time of its ban, and an earlier but heavier
	// verdict can replace a later one.
	latest time.Time
}

type feedbackMergeState struct {
	ds         *train.RiskDataset
	opts       train.RiskDatasetOptions
	ctx        *feedbackContext
	triggerWin time.Duration
	posCutoff  time.Time
	behaviors  map[string]infer.RiskBehaviorInput
	stats      externalFeedbackStats
	byTrigger  map[string]triggerSlot // keyed by trigger event key
}

func mergeExternalFeedback(
	ds *train.RiskDataset,
	events []telemetry.Event,
	opts train.RiskDatasetOptions,
) (externalFeedbackStats, map[string]infer.RiskBehaviorInput) {
	if ds == nil || !hasExternalFeedback(events) {
		return externalFeedbackStats{}, nil
	}
	triggerWin := opts.TriggerWindow
	if triggerWin <= 0 {
		triggerWin = defaultTriggerWindow
	}
	quarantineWin := opts.QuarantineWindow
	if quarantineWin <= 0 {
		quarantineWin = defaultQuarantineWindow
	}
	var posCutoff time.Time
	if !opts.ReferenceTime.IsZero() && opts.PositiveWindow > 0 {
		posCutoff = opts.ReferenceTime.Add(-opts.PositiveWindow)
	}

	fbCtx := indexFeedbackContext(events, opts)
	reconcileExistingSamples(ds, fbCtx)

	posEntTimes, posIDTimes := collectPositiveFeedbackQuarantine(fbCtx, opts)
	if len(posEntTimes) > 0 || len(posIDTimes) > 0 {
		quarantineCleanSamples(ds, fbCtx.refsByEventKey, posEntTimes, posIDTimes, quarantineWin)
	}

	st := &feedbackMergeState{
		ds:         ds,
		opts:       opts,
		ctx:        fbCtx,
		triggerWin: triggerWin,
		posCutoff:  posCutoff,
		behaviors:  make(map[string]infer.RiskBehaviorInput),
		byTrigger:  make(map[string]triggerSlot),
	}
	for i, s := range ds.Samples {
		if s.TriggerEventKey != "" {
			st.byTrigger[s.TriggerEventKey] = triggerSlot{index: i, latest: fbCtx.verdictTime(s)}
		}
	}
	for _, ev := range fbCtx.fbEvents {
		st.appendEvent(ev)
	}
	if opts.MaxEntityCleanWeight > 0 {
		capEntitySampleWeights(ds, opts.MaxEntityCleanWeight)
	}
	return st.stats, st.behaviors
}

func indexFeedbackContext(events []telemetry.Event, opts train.RiskDatasetOptions) *feedbackContext {
	ordered := canonicalOrderEvents(events, opts.ReferenceTime)
	var linkCutoff time.Time
	if !opts.ReferenceTime.IsZero() && opts.EntityLinkWindow > 0 {
		linkCutoff = opts.ReferenceTime.Add(-opts.EntityLinkWindow)
	}
	ctx := &feedbackContext{
		resolver:       newFBEntityResolver(),
		refsByEventKey: make(map[string][]telemetry.DigestRef),
		banEntities:    make(map[string]feedbackEntity),
		bans:           make(map[feedbackEntity]feedbackBan),
		fpLiftTimes:    make(map[string]time.Time),
	}
	for _, link := range opts.EntityLinks {
		if !opts.ReferenceTime.IsZero() && !link.Time.IsZero() && link.Time.After(opts.ReferenceTime) {
			continue
		}
		last := cmp.Or(link.LastSeen, link.Time)
		if !linkCutoff.IsZero() && !last.IsZero() && last.Before(linkCutoff) {
			continue
		}
		ctx.resolver.observe(link.Owner, "", link.Identifiers)
	}
	for _, item := range ordered {
		observeFeedbackContextEvent(ctx, item.ev, item.key, linkCutoff)
	}
	ctx.resolver.markIncomplete(opts.LinkLosses, opts.ReferenceTime)
	// Resolve each renewal separately. Its identifiers can belong to a
	// different component, even when the ban no longer yields a sample.
	for key, entity := range ctx.banEntities {
		if refs := ctx.refsByEventKey[key]; entity.id != "" && len(refs) > 0 {
			ban := ctx.bans[entity]
			ban.consider(ctx.resolver.resolve(entity.owner, "", refs))
			ctx.bans[entity] = ban
		}
	}
	return ctx
}

type keyedTelemetryEvent struct {
	ev  telemetry.Event
	key string
}

func canonicalOrderEvents(events []telemetry.Event, refTime time.Time) []keyedTelemetryEvent {
	seen := make(map[string]struct{}, len(events))
	out := make([]keyedTelemetryEvent, 0, len(events))
	for _, ev := range events {
		if !refTime.IsZero() && !ev.Time.IsZero() && ev.Time.After(refTime) {
			continue
		}
		key := telemetry.EventKey(ev)
		if _, dup := seen[key]; dup {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, keyedTelemetryEvent{ev: ev, key: key})
	}
	slices.SortFunc(out, func(a, b keyedTelemetryEvent) int {
		if c := a.ev.Time.Compare(b.ev.Time); c != 0 {
			return c
		}
		return cmp.Compare(a.key, b.key)
	})
	return out
}

func observeFeedbackContextEvent(ctx *feedbackContext, ev telemetry.Event, key string, linkCutoff time.Time) {
	inLinkWin := linkCutoff.IsZero() || ev.Time.IsZero() || !ev.Time.Before(linkCutoff)
	switch ev.Kind {
	case telemetry.KindDecision:
		if !validDecisionEvent(ev.Decision) {
			return
		}
		refs := decisionTriggerRefs(ev.Decision)
		ctx.refsByEventKey[key] = refs
		if inLinkWin {
			ctx.resolver.observe(ev.Owner, ev.Decision.DeviceDigest, refs)
		}
		ctx.decisions = append(ctx.decisions, fbDecisionRecord{
			owner: ev.Owner, key: key, ts: ev.Time, refs: refs, ev: ev.Decision,
		})
	case telemetry.KindBan:
		if ev.Ban == nil {
			return
		}
		ctx.refsByEventKey[key] = ev.Ban.Identifiers
		b := ev.Ban
		entity := feedbackEntity{ev.Owner, b.Scope, b.EntityID}
		ctx.banEntities[key] = entity
		if b.EntityID != "" && len(b.Identifiers) > 0 {
			ban := ctx.bans[entity]
			if ban.seen == nil {
				ban.seen = make(map[telemetry.DigestRef]bool)
			}
			for _, ref := range b.Identifiers {
				if !ban.seen[ref] {
					ban.seen[ref] = true
					ban.refs = append(ban.refs, ref)
				}
			}
			ctx.bans[entity] = ban
		}
		if inLinkWin {
			ctx.resolver.observe(ev.Owner, "", ev.Ban.Identifiers)
		}
	case telemetry.KindLift:
		if ev.Lift != nil && ev.Lift.FalsePositive {
			ctx.fpLiftTimes[ev.Lift.Scope+"\x00"+ev.Lift.EntityID] = ev.Time // events are in time order
		}
	case telemetry.KindFeedback:
		if !validFeedbackEvent(ev.Feedback) {
			return
		}
		owner := cmp.Or(ev.Owner, ev.Feedback.Scope)
		if inLinkWin && len(ev.Feedback.Identifiers) > 0 {
			ctx.resolver.observe(owner, "", ev.Feedback.Identifiers)
		}
		ctx.fbEvents = append(ctx.fbEvents, ev)
	}
}

// verdictTime returns when the label of a ban or lift sample was decided.
func (ctx *feedbackContext) verdictTime(s train.RiskSample) time.Time {
	if s.Kind == train.RiskSampleFalsePositiveLift {
		entity := ctx.banEntities[s.EventKey]
		if t := ctx.fpLiftTimes[entity.scope+"\x00"+entity.id]; t.After(s.Time) {
			return t
		}
	}
	return s.Time
}

func reconcileExistingSamples(ds *train.RiskDataset, ctx *feedbackContext) {
	// Collect all trigger identities before assigning a shared key to renewals.
	for _, s := range ds.Samples {
		if entity := ctx.banEntities[s.EventKey]; entity.id != "" {
			ban := ctx.bans[entity]
			ban.consider(resolveSampleEntity(ctx, s))
			ctx.bans[entity] = ban
		}
	}
	kept := ds.Samples[:0]
	for _, s := range ds.Samples {
		var complete bool
		if entity := ctx.banEntities[s.EventKey]; entity.id != "" {
			ban := ctx.bans[entity]
			s.EntityKey, complete = ban.key, !ban.incomplete
		} else {
			s.EntityKey, complete = resolveSampleEntity(ctx, s)
		}
		if !complete {
			dropTaintedSample(ds, s)
			continue
		}
		kept = append(kept, s)
	}
	ds.Samples = kept
}

func resolveSampleEntity(ctx *feedbackContext, s train.RiskSample) (string, bool) {
	var best feedbackBan
	if s.TriggerEventKey != "" {
		if refs := ctx.refsByEventKey[s.TriggerEventKey]; len(refs) > 0 {
			best.consider(ctx.resolver.resolve(s.Owner, "", refs))
		}
	}
	if s.EntityKey != "" {
		best.consider(ctx.resolver.resolveNodeKey(s.EntityKey))
	}
	if refs := ctx.refsByEventKey[s.EventKey]; len(refs) > 0 {
		best.consider(ctx.resolver.resolve(s.Owner, "", refs))
	}
	return best.key, !best.incomplete
}

func entityKeyRank(key string) int {
	_, rest, ok := strings.Cut(key, "\x00")
	if !ok || rest == "" || rest == "anon" {
		return 5
	}
	kind, _, hasKind := strings.Cut(rest, ":")
	if !hasKind {
		return 5
	}
	if kind == "ip" {
		return 4
	}
	return strongIDRank(kind)
}

func dropTaintedSample(ds *train.RiskDataset, s train.RiskSample) {
	if s.Label >= 0.5 {
		ds.Positives--
		ds.LossTaintedBans++
		return
	}
	ds.Negatives--
	if s.Kind == train.RiskSampleFalsePositiveLift {
		ds.FalsePositiveLifts--
	}
	if s.Kind == train.RiskSampleCleanDecision {
		ds.LossTaintedDecisions++
	} else {
		ds.LossTaintedBans++
	}
}

func collectPositiveFeedbackQuarantine(
	ctx *feedbackContext,
	opts train.RiskDatasetOptions,
) (map[string][]time.Time, map[string][]time.Time) {
	byEntity := make(map[string][]time.Time)
	byID := make(map[string][]time.Time)
	for _, ev := range ctx.fbEvents {
		fb := ev.Feedback
		sup, ok := classifyFeedbackSupervision(fb, opts.FalsePositiveLiftWeight)
		if !ok || sup.label < 0.5 {
			continue
		}
		owner := cmp.Or(ev.Owner, fb.Scope)
		entKey, _, refs := ctx.feedbackEntityKey(owner, fb, fb.Identifiers)
		byEntity[entKey] = append(byEntity[entKey], ev.Time)
		for _, ref := range refs {
			if ref.Kind == "" || ref.Digest == "" {
				continue
			}
			idKey := owner + "\x00" + ref.Kind + "\x00" + ref.Digest
			byID[idKey] = append(byID[idKey], ev.Time)
		}
	}
	return byEntity, byID
}

func (st *feedbackMergeState) appendEvent(ev telemetry.Event) {
	if !st.posCutoff.IsZero() && !ev.Time.IsZero() && ev.Time.Before(st.posCutoff) {
		return
	}
	fb := ev.Feedback
	owner := cmp.Or(ev.Owner, fb.Scope)
	if st.opts.IncompleteNamespaces[owner] || (fb.Scope != "" && st.opts.IncompleteNamespaces[fb.Scope]) {
		return
	}
	sup, ok := classifyFeedbackSupervision(fb, st.opts.FalsePositiveLiftWeight)
	if !ok {
		return
	}
	feats, beh, trigKey, matchedRefs, paired, tainted := resolveFeedbackFeatures(owner, ev.Time, fb, st.ctx.decisions, st.triggerWin, st.opts)
	if tainted {
		st.ds.LossTaintedBans++
		return
	}
	if !paired {
		st.stats.unpaired++
		return
	}
	entKey, complete, _ := st.ctx.feedbackEntityKey(owner, fb, matchedRefs)
	if !complete {
		st.ds.LossTaintedBans++
		return
	}
	sample := train.RiskSample{
		Owner:           owner,
		EntityKey:       entKey,
		EventKey:        telemetry.EventKey(ev),
		TriggerEventKey: trigKey,
		Kind:            sup.kind,
		Input:           toInferRiskInput(feats),
		Label:           sup.label,
		Weight:          sup.weight,
		Time:            ev.Time,
	}
	if !st.putSample(sample) {
		return
	}
	if beh != nil {
		st.behaviors[sample.EventKey] = toInferRiskBehavior(*beh)
	}
}

// putSample adds s. If a ban or other feedback already uses the same decision as its trigger, only
// the sample that takes precedence stays, so that no trigger counts twice or under both labels.
func (st *feedbackMergeState) putSample(s train.RiskSample) bool {
	slot, taken := st.byTrigger[s.TriggerEventKey]
	if !taken {
		if s.TriggerEventKey != "" {
			st.byTrigger[s.TriggerEventKey] = triggerSlot{index: len(st.ds.Samples), latest: s.Time}
		}
		st.ds.Samples = append(st.ds.Samples, s)
		st.count(s, 1)
		return true
	}
	old := st.ds.Samples[slot.index]
	if !supersedes(s, old, slot.latest) {
		return false
	}
	if s.Label != old.Label || s.Time.After(slot.latest) {
		slot.latest = s.Time
		st.byTrigger[s.TriggerEventKey] = slot
	}
	st.count(old, -1)
	delete(st.behaviors, old.EventKey)
	st.ds.Samples[slot.index] = s
	st.count(s, 1)
	return true
}

// supersedes reports whether feedback sample s replaces old, which came from the same decision.
// A verdict outranks a challenge outcome. Otherwise the heavier sample stays if the labels agree,
// and the later verdict wins if they do not. latest is the time of the last verdict for old's label.
func supersedes(s, old train.RiskSample, latest time.Time) bool {
	challenge := s.Kind == RiskSampleExternalChallenge
	if challenge != (old.Kind == RiskSampleExternalChallenge) {
		return !challenge
	}
	if s.Label == old.Label {
		return s.Weight > old.Weight
	}
	return !s.Time.Before(latest)
}

// count adds n to the counters that s belongs to.
func (st *feedbackMergeState) count(s train.RiskSample, n int) {
	external := s.Kind != train.RiskSampleBanTrigger && s.Kind != train.RiskSampleFalsePositiveLift
	if s.Kind == RiskSampleExternalChallenge {
		st.stats.challenges += n
	}
	if s.Kind == train.RiskSampleFalsePositiveLift {
		st.ds.FalsePositiveLifts += n
	}
	if s.Label >= 0.5 {
		st.ds.Positives += n
		if external {
			st.stats.positives += n
		}
		return
	}
	st.ds.Negatives += n
	if external {
		st.stats.negatives += n
	}
}

func resolveFeedbackFeatures(
	owner string,
	ts time.Time,
	fb *telemetry.FeedbackEvent,
	decisions []fbDecisionRecord,
	triggerWin time.Duration,
	opts train.RiskDatasetOptions,
) (telemetry.RiskFeatures, *telemetry.RiskBehaviorFeatures, string, []telemetry.DigestRef, bool, bool) {
	if fb.Features != nil {
		return *fb.Features, fb.Behavior, "", fb.Identifiers, true, false
	}
	if len(fb.Identifiers) == 0 {
		return telemetry.RiskFeatures{}, nil, "", nil, false, false
	}
	bestIdx := -1
	for i := range decisions {
		d := &decisions[i]
		if d.owner != owner || d.ts.After(ts) || ts.Sub(d.ts) > triggerWin {
			continue
		}
		if !matchesTriggerIdentifiers(fb.Identifiers, d.refs) {
			continue
		}
		if bestIdx < 0 || d.ts.After(decisions[bestIdx].ts) {
			bestIdx = i
		}
	}
	// A missing decision can only displace the choice if it is at least as recent.
	start := ts.Add(-triggerWin)
	if bestIdx >= 0 {
		start = decisions[bestIdx].ts
	}
	if overlapsCandidateLoss(owner, fb.Identifiers, start, ts, opts) {
		return telemetry.RiskFeatures{}, nil, "", nil, false, true
	}
	if bestIdx < 0 {
		return telemetry.RiskFeatures{}, nil, "", nil, false, false
	}
	d := &decisions[bestIdx]
	beh := fb.Behavior
	if beh == nil {
		beh = d.ev.RiskBehavior
	}
	return d.ev.Risk, beh, d.key, d.refs, true, false
}

func overlapsCandidateLoss(
	owner string,
	refs []telemetry.DigestRef,
	start, end time.Time,
	opts train.RiskDatasetOptions,
) bool {
	if start.IsZero() || end.IsZero() {
		return false
	}
	if overlapsTimeRanges(start, end, opts.FeedbackLosses) || overlapsTimeRanges(start, end, opts.TriggerLosses) {
		return true
	}
	if len(opts.ScopedCandidateLosses) == 0 {
		return false
	}
	if overlapsTimeRanges(start, end, opts.ScopedCandidateLosses[owner+"\x00*\x00*"]) {
		return true
	}
	for _, r := range refs {
		if r.Linked || r.Kind == "" || r.Digest == "" {
			continue
		}
		if overlapsTimeRanges(start, end, opts.ScopedCandidateLosses[owner+"\x00"+r.Kind+"\x00"+r.Digest]) {
			return true
		}
	}
	return false
}

func overlapsTimeRanges(start, end time.Time, spans []telemetry.TimeRange) bool {
	for _, sp := range spans {
		if sp.Overlaps(start, end) {
			return true
		}
	}
	return false
}

func (ctx *feedbackContext) feedbackEntityKey(owner string, fb *telemetry.FeedbackEvent, refs []telemetry.DigestRef) (string, bool, []telemetry.DigestRef) {
	if len(refs) == 0 && fb.EntityID != "" {
		ban, found := ctx.bans[feedbackEntity{owner, fb.Scope, fb.EntityID}]
		if !found && fb.Scope == "" {
			ban = ctx.bans[feedbackEntity{owner, owner, fb.EntityID}]
		}
		if ban.key != "" {
			return ban.key, !ban.incomplete, ban.refs
		}
		refs = ban.refs
		if len(refs) == 0 {
			return owner + "\x00entity:" + fb.EntityID, true, nil
		}
	}
	if len(refs) == 0 {
		return owner + "\x00anon", true, nil
	}
	key, complete := ctx.resolver.resolve(owner, "", refs)
	return key, complete, refs
}

func quarantineCleanSamples(
	ds *train.RiskDataset,
	refsByEventKey map[string][]telemetry.DigestRef,
	posEntTimes map[string][]time.Time,
	posIDTimes map[string][]time.Time,
	win time.Duration,
) {
	kept := ds.Samples[:0]
	for _, s := range ds.Samples {
		if s.Kind == train.RiskSampleCleanDecision && isCleanSampleQuarantined(s, refsByEventKey[s.EventKey], posEntTimes, posIDTimes, win) {
			ds.Negatives--
			ds.QuarantinedDecisions++
			continue
		}
		kept = append(kept, s)
	}
	ds.Samples = kept
}

func isCleanSampleQuarantined(
	s train.RiskSample,
	refs []telemetry.DigestRef,
	posEntTimes map[string][]time.Time,
	posIDTimes map[string][]time.Time,
	win time.Duration,
) bool {
	if withinAnyWindow(s.Time, posEntTimes[s.EntityKey], win) {
		return true
	}
	for _, r := range refs {
		if r.Kind == "" || r.Digest == "" {
			continue
		}
		if withinAnyWindow(s.Time, posIDTimes[s.Owner+"\x00"+r.Kind+"\x00"+r.Digest], win) {
			return true
		}
	}
	return false
}

func withinAnyWindow(ts time.Time, times []time.Time, win time.Duration) bool {
	for _, t := range times {
		diff := t.Sub(ts)
		if diff < 0 {
			diff = -diff
		}
		if diff <= win {
			return true
		}
	}
	return false
}

func capEntitySampleWeights(ds *train.RiskDataset, maxW float64) {
	if ds == nil || maxW <= 0 || !isFiniteFloat(maxW) {
		return
	}
	posByEnt := make(map[string][]int)
	negByEnt := make(map[string][]int)
	for i, s := range ds.Samples {
		if s.Label >= 0.5 {
			posByEnt[s.EntityKey] = append(posByEnt[s.EntityKey], i)
		} else {
			negByEnt[s.EntityKey] = append(negByEnt[s.EntityKey], i)
		}
	}
	scaleEntityWeightGroups(ds, posByEnt, maxW)
	scaleEntityWeightGroups(ds, negByEnt, maxW)
}

func scaleEntityWeightGroups(ds *train.RiskDataset, groups map[string][]int, maxW float64) {
	for _, idxs := range groups {
		var total float64
		for _, idx := range idxs {
			total += ds.Samples[idx].Weight
		}
		if total <= maxW || total <= 0 {
			continue
		}
		scale := maxW / total
		for _, idx := range idxs {
			ds.Samples[idx].Weight *= scale
		}
	}
}

func toInferRiskInput(r telemetry.RiskFeatures) infer.RiskInput {
	return infer.RiskInput{
		ChurnCount:          r.ChurnCount,
		CanvasNoise:         r.CanvasNoise,
		EnvMismatch:         r.EnvMismatch,
		FeatureMissingRate:  r.FeatureMissingRate,
		LinkedAccounts:      r.LinkedAccounts,
		LinkedIPs:           r.LinkedIPs,
		NewIdentityOnBusyIP: r.NewIdentityOnBusyIP,
		PriorBans:           r.PriorBans,
		WorkerMismatch:      r.WorkerMismatch,
		ProtoTamper:         r.ProtoTamper,
		HeaderMismatch:      r.HeaderMismatch,
		TLSMismatch:         r.TLSMismatch,
		BotCadence:          r.BotCadence,
	}
}

func toInferRiskBehavior(b telemetry.RiskBehaviorFeatures) infer.RiskBehaviorInput {
	return infer.RiskBehaviorInput{
		ActiveDays:       b.ActiveDays,
		OKCount:          b.OKCount,
		DecayedR:         b.DecayedR,
		Slow7d:           b.Slow7d,
		Slow7dCap:        b.Slow7dCap,
		E2Shapes24h:      b.E2Shapes24h,
		E2ShapeQuota24h:  b.E2ShapeQuota24h,
		DriftSeverity:    b.DriftSeverity,
		SharedEgressFlag: b.SharedEgressFlag,
	}
}

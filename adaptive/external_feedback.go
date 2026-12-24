package adaptive

import (
	"cmp"
	"math"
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
	label       float64
	weight      float64
	kind        train.RiskSampleKind
	isChallenge bool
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

func classifyFeedbackSupervision(fb *telemetry.FeedbackEvent, fpLiftWeight float64) (feedbackSupervision, bool) {
	if fb == nil {
		return feedbackSupervision{}, false
	}
	fpW := defaultFeedbackFalsePositiveWeight
	if fpLiftWeight > 0 && !math.IsNaN(fpLiftWeight) && !math.IsInf(fpLiftWeight, 0) {
		fpW = fpLiftWeight
	}
	outcome := strings.ToLower(strings.TrimSpace(fb.Outcome))

	var sup feedbackSupervision
	switch fb.Label {
	case telemetry.FeedbackFalsePositive:
		sup = feedbackSupervision{label: 0, weight: fpW, kind: RiskSampleExternalFalsePositive}
	case telemetry.FeedbackManualLift:
		if outcome == "policy" || outcome == "expiry" {
			return feedbackSupervision{}, false
		}
		sup = feedbackSupervision{label: 0, weight: fpW, kind: RiskSampleExternalManualLift}
	case telemetry.FeedbackAPIHarm:
		sup = feedbackSupervision{label: 0, weight: max(fpW, defaultFeedbackAPIHarmWeight), kind: RiskSampleExternalAPIHarm}
	case telemetry.FeedbackFalseNegative:
		sup = feedbackSupervision{label: 1, weight: defaultFeedbackFalseNegativeWeight, kind: RiskSampleExternalFalseNegative}
	case telemetry.FeedbackAttackerVerdict:
		switch outcome {
		case "", "malicious":
			sup = feedbackSupervision{label: 1, weight: defaultFeedbackAttackerWeight, kind: RiskSampleExternalAttackerVerdict}
		case "benign":
			sup = feedbackSupervision{label: 0, weight: defaultFeedbackBenignVerdictWeight, kind: RiskSampleExternalAttackerVerdict}
		default:
			return feedbackSupervision{}, false
		}
	case telemetry.FeedbackChallengeOutcome:
		sup = classifyChallengeSupervision(outcome)
		if sup.weight <= 0 {
			return feedbackSupervision{}, false
		}
	default:
		return feedbackSupervision{}, false
	}

	if fb.Confidence > 0 && !math.IsNaN(fb.Confidence) && !math.IsInf(fb.Confidence, 0) {
		sup.weight *= min(fb.Confidence, 1.0)
	}
	return sup, sup.weight > 0
}

func classifyChallengeSupervision(outcome string) feedbackSupervision {
	switch telemetry.ChallengeOutcome(outcome) {
	case telemetry.ChallengePassed:
		return feedbackSupervision{label: 0, weight: defaultChallengePassedWeight, kind: RiskSampleExternalChallenge, isChallenge: true}
	case telemetry.ChallengeFailed:
		return feedbackSupervision{label: 1, weight: defaultChallengeFailedWeight, kind: RiskSampleExternalChallenge, isChallenge: true}
	case telemetry.ChallengeExpired:
		return feedbackSupervision{label: 1, weight: defaultChallengeExpiredWeight, kind: RiskSampleExternalChallenge, isChallenge: true}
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

type fbEntityResolver struct {
	parent map[string]string
	best   map[string]string
}

func newFBEntityResolver() *fbEntityResolver {
	return &fbEntityResolver{
		parent: make(map[string]string),
		best:   make(map[string]string),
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

func (r *fbEntityResolver) observe(owner, deviceDigest string, refs []telemetry.DigestRef) {
	primary := train.PrimaryRiskEntityKey(owner, deviceDigest, refs)
	nodes := strongNodeKeys(owner, deviceDigest, refs)
	if len(nodes) == 0 {
		return
	}
	root := r.ensure(nodes[0], primary)
	for _, n := range nodes[1:] {
		other := r.ensure(n, primary)
		if other == root {
			continue
		}
		if r.best[other] < r.best[root] {
			r.best[root] = r.best[other]
		}
		r.parent[other] = root
	}
}

func (r *fbEntityResolver) ensure(node, label string) string {
	if _, ok := r.parent[node]; !ok {
		r.parent[node] = node
		r.best[node] = label
		return node
	}
	return r.find(node)
}

func (r *fbEntityResolver) resolve(owner string, refs []telemetry.DigestRef) string {
	nodes := strongNodeKeys(owner, "", refs)
	if len(nodes) > 0 {
		root := r.find(nodes[0])
		if best := r.best[root]; best != "" {
			return best
		}
	}
	return train.PrimaryRiskEntityKey(owner, "", refs)
}

func strongNodeKeys(owner, deviceDigest string, refs []telemetry.DigestRef) []string {
	out := make([]string, 0, len(refs)+1)
	seenDevice := false
	for _, ref := range refs {
		if ref.Kind == "" || ref.Digest == "" || ref.Kind == "ip" {
			continue
		}
		if ref.Kind == "device" && ref.Digest == deviceDigest {
			seenDevice = true
		}
		out = append(out, owner+"\x00"+ref.Kind+":"+ref.Digest)
	}
	if deviceDigest != "" && !seenDevice {
		out = append(out, owner+"\x00device:"+deviceDigest)
	}
	return out
}

type feedbackMergeState struct {
	ds            *train.RiskDataset
	opts          train.RiskDatasetOptions
	resolver      *fbEntityResolver
	decisions     []fbDecisionRecord
	triggerWin    time.Duration
	posCutoff     time.Time
	behaviors     map[string]infer.RiskBehaviorInput
	posQuarantine map[string][]time.Time
	entityCapIdxs map[string][]int
	stats         externalFeedbackStats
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

	resolver, decisions, fbEvents := indexFeedbackContext(events, opts)
	st := &feedbackMergeState{
		ds:            ds,
		opts:          opts,
		resolver:      resolver,
		decisions:     decisions,
		triggerWin:    triggerWin,
		posCutoff:     posCutoff,
		behaviors:     make(map[string]infer.RiskBehaviorInput),
		posQuarantine: make(map[string][]time.Time),
		entityCapIdxs: make(map[string][]int),
	}
	for _, ev := range fbEvents {
		st.appendEvent(ev)
	}
	if len(st.posQuarantine) > 0 {
		quarantineCleanSamples(ds, st.posQuarantine, quarantineWin)
	}
	if opts.MaxEntityCleanWeight > 0 && len(st.entityCapIdxs) > 0 {
		capExternalNegativeWeight(ds, st.entityCapIdxs, opts.MaxEntityCleanWeight)
	}
	return st.stats, st.behaviors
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
	feats, beh, trigKey, matchedRefs, paired := resolveFeedbackFeatures(owner, ev.Time, fb, st.decisions, st.triggerWin)
	if !paired {
		st.stats.unpaired++
		return
	}
	evKey := telemetry.EventKey(ev)
	entKey := resolveFeedbackEntityKey(st.resolver, owner, fb.EntityID, matchedRefs)
	sampleIdx := len(st.ds.Samples)
	st.ds.Samples = append(st.ds.Samples, train.RiskSample{
		Owner:           owner,
		EntityKey:       entKey,
		EventKey:        evKey,
		TriggerEventKey: trigKey,
		Kind:            sup.kind,
		Input:           toInferRiskInput(feats),
		Label:           sup.label,
		Weight:          sup.weight,
		Time:            ev.Time,
	})
	if beh != nil {
		st.behaviors[evKey] = toInferRiskBehavior(*beh)
	}
	if sup.isChallenge {
		st.stats.challenges++
	}
	if sup.label >= 0.5 {
		st.ds.Positives++
		st.stats.positives++
		st.posQuarantine[entKey] = append(st.posQuarantine[entKey], ev.Time)
		return
	}
	st.ds.Negatives++
	st.stats.negatives++
	st.entityCapIdxs[entKey] = append(st.entityCapIdxs[entKey], sampleIdx)
}

func indexFeedbackContext(
	events []telemetry.Event,
	opts train.RiskDatasetOptions,
) (*fbEntityResolver, []fbDecisionRecord, []telemetry.Event) {
	resolver := newFBEntityResolver()
	for _, link := range opts.EntityLinks {
		resolver.observe(link.Owner, "", link.Identifiers)
	}
	seen := make(map[string]struct{}, len(events))
	var decisions []fbDecisionRecord
	var fbEvents []telemetry.Event
	for _, ev := range events {
		if !opts.ReferenceTime.IsZero() && !ev.Time.IsZero() && ev.Time.After(opts.ReferenceTime) {
			continue
		}
		key := telemetry.EventKey(ev)
		if _, dup := seen[key]; dup {
			continue
		}
		seen[key] = struct{}{}
		switch ev.Kind {
		case telemetry.KindDecision:
			if ev.Decision == nil {
				continue
			}
			refs := decisionTriggerRefs(ev.Decision)
			resolver.observe(ev.Owner, ev.Decision.DeviceDigest, refs)
			decisions = append(decisions, fbDecisionRecord{
				owner: ev.Owner, key: key, ts: ev.Time, refs: refs, ev: ev.Decision,
			})
		case telemetry.KindBan:
			if ev.Ban != nil {
				resolver.observe(ev.Owner, "", ev.Ban.Identifiers)
			}
		case telemetry.KindFeedback:
			if ev.Feedback == nil {
				continue
			}
			owner := cmp.Or(ev.Owner, ev.Feedback.Scope)
			resolver.observe(owner, "", ev.Feedback.Identifiers)
			fbEvents = append(fbEvents, ev)
		}
	}
	return resolver, decisions, fbEvents
}

func resolveFeedbackFeatures(
	owner string,
	ts time.Time,
	fb *telemetry.FeedbackEvent,
	decisions []fbDecisionRecord,
	triggerWin time.Duration,
) (telemetry.RiskFeatures, *telemetry.RiskBehaviorFeatures, string, []telemetry.DigestRef, bool) {
	if fb.Features != nil {
		return *fb.Features, fb.Behavior, "", fb.Identifiers, true
	}
	if len(fb.Identifiers) == 0 {
		return telemetry.RiskFeatures{}, nil, "", nil, false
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
	if bestIdx < 0 {
		return telemetry.RiskFeatures{}, nil, "", nil, false
	}
	d := &decisions[bestIdx]
	beh := fb.Behavior
	if beh == nil {
		beh = d.ev.RiskBehavior
	}
	return d.ev.Risk, beh, d.key, d.refs, true
}

func resolveFeedbackEntityKey(r *fbEntityResolver, owner, entityID string, refs []telemetry.DigestRef) string {
	if len(refs) > 0 {
		return r.resolve(owner, refs)
	}
	if entityID != "" {
		return owner + "\x00entity:" + entityID
	}
	return owner + "\x00anon"
}

func quarantineCleanSamples(ds *train.RiskDataset, posTimes map[string][]time.Time, win time.Duration) {
	kept := ds.Samples[:0]
	for _, s := range ds.Samples {
		if s.Kind == train.RiskSampleCleanDecision && withinAnyWindow(s.Time, posTimes[s.EntityKey], win) {
			ds.Negatives--
			ds.QuarantinedDecisions++
			continue
		}
		kept = append(kept, s)
	}
	ds.Samples = kept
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

func capExternalNegativeWeight(ds *train.RiskDataset, byEntity map[string][]int, maxW float64) {
	for _, idxs := range byEntity {
		var total float64
		for _, idx := range idxs {
			if idx < len(ds.Samples) {
				total += ds.Samples[idx].Weight
			}
		}
		if total <= maxW || total <= 0 {
			continue
		}
		scale := maxW / total
		for _, idx := range idxs {
			if idx < len(ds.Samples) {
				ds.Samples[idx].Weight *= scale
			}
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

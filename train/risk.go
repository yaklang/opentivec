package train

import (
	"cmp"
	"encoding/json"
	"errors"
	"hash/fnv"
	"io"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/yaklang/opentivec/infer"
	"github.com/yaklang/opentivec/telemetry"
)

const (
	defaultRiskTriggerWindow    = 5 * time.Minute
	defaultRiskQuarantineWindow = 24 * time.Hour
	defaultRiskLiftWeight       = 2.0
	defaultRiskEpochs           = 250
	defaultRiskLR               = 0.6
	defaultRiskL2               = 1e-2
	defaultRiskWeightClip       = 10.0
	defaultRiskMinPositives     = 10
	defaultRiskMinNegatives     = 10

	// maxDecodedLinkLosses bounds the table allocated for decoded link losses.
	maxDecodedLinkLosses = 1 << 20
)

// RiskSampleKind classifies the conservative supervision source of an offline risk sample.
type RiskSampleKind string

const (
	RiskSampleBanTrigger        RiskSampleKind = "ban_trigger"
	RiskSampleFalsePositiveLift RiskSampleKind = "false_positive_lift"
	RiskSampleCleanDecision     RiskSampleKind = "clean_decision"
)

// RiskEntityLink records strong identifiers observed together. Time is the first
// observation in a retention bucket. LastSeen is used for expiry, not visibility.
// Entity links participate strictly in Union-Find entity resolution and never emit or pair with training samples.
type RiskEntityLink struct {
	Owner       string                `json:"owner,omitempty"`
	Time        time.Time             `json:"time"`
	LastSeen    time.Time             `json:"last_seen,omitzero"`
	Identifiers []telemetry.DigestRef `json:"identifiers"`
}

// RiskLinkLossSlot stores one owner's time interval at a hash index. Only
// collisions within the same owner may widen the exclusion for that owner.
type RiskLinkLossSlot struct {
	Owner    string `json:"o"`
	Hash     uint64 `json:"h,omitzero"`
	Collided bool   `json:"c,omitzero"`
	From     int64  `json:"f"`
	Until    int64  `json:"u"`
	next     *RiskLinkLossSlot
}

type RiskLinkLosses []RiskLinkLossSlot

func riskLinkNodeHash(node string) uint64 {
	h := fnv.New64a()
	_, _ = h.Write([]byte(node))
	return h.Sum64()
}

func (losses RiskLinkLosses) merge(index int, s RiskLinkLossSlot) {
	dst := &losses[index]
	for dst.Until != 0 && dst.Owner != s.Owner {
		if dst.next == nil {
			dst.next = new(RiskLinkLossSlot)
		}
		dst = dst.next
	}
	if dst.Until == 0 {
		s.next = nil
		*dst = s
		return
	}
	if dst.Collided || s.Collided || dst.Hash != s.Hash {
		dst.Collided = true
		dst.Hash = 0
	}
	dst.From = min(dst.From, s.From)
	dst.Until = max(dst.Until, s.Until)
}

func (losses RiskLinkLosses) excludes(node string, now time.Time) bool {
	owner, _, _ := strings.Cut(node, "\x00")
	h := riskLinkNodeHash(node)
	for s := &losses[h%uint64(len(losses))]; s != nil; s = s.next {
		if s.Owner == owner && s.Until != 0 && (s.Collided || s.Hash == h) {
			return now.IsZero() || (s.From <= now.UnixNano() && now.UnixNano() <= s.Until)
		}
	}
	return false
}

// Record excludes each endpoint until the last observation would have expired.
func (losses RiskLinkLosses) Record(link RiskEntityLink, until time.Time) {
	if len(losses) == 0 {
		return
	}
	for _, ref := range link.Identifiers {
		if ref.Kind == "" || ref.Digest == "" || ref.Kind == "ip" {
			continue
		}
		h := riskLinkNodeHash(link.Owner + "\x00" + ref.Kind + ":" + ref.Digest)
		losses.merge(int(h%uint64(len(losses))), RiskLinkLossSlot{Owner: link.Owner, Hash: h, From: link.Time.UnixNano(), Until: until.UnixNano()})
	}
}

func (losses RiskLinkLosses) HasActive() bool {
	for i := range losses {
		if losses[i].Until != 0 {
			return true
		}
	}
	return false
}

// CompactBefore expires each owner independently, including colliding keys.
func (losses RiskLinkLosses) CompactBefore(now time.Time) {
	if now.IsZero() {
		return
	}
	cutoff := now.UnixNano()
	for i := range losses {
		head := &losses[i]
		for head.Until != 0 && head.Until < cutoff {
			if head.next == nil {
				*head = RiskLinkLossSlot{}
				break
			}
			*head = *head.next
		}
		for s := head; s.next != nil; {
			if s.next.Until < cutoff {
				s.next = s.next.next
			} else {
				s = s.next
			}
		}
	}
}

// Resize also detaches snapshots from the live table. For a collided slot
// the original hash is unknown, so preserve every compatible residue.
func (losses RiskLinkLosses) Resize(newLen int) RiskLinkLosses {
	if newLen <= 0 || !losses.HasActive() {
		return nil
	}
	out := make(RiskLinkLosses, newLen)
	stride, b := len(losses), newLen
	for b != 0 {
		stride, b = b, stride%b
	}
	for i := range losses {
		for s := &losses[i]; s != nil && s.Until != 0; s = s.next {
			if !s.Collided {
				out.merge(int(s.Hash%uint64(newLen)), *s)
				continue
			}
			for j := i % stride; j < newLen; j += stride {
				out.merge(j, *s)
			}
		}
	}
	return out
}

type sparseRiskLinkLossEntry struct {
	Index int `json:"i"`
	RiskLinkLossSlot
}

type sparseRiskLinkLossesWire struct {
	Size  int                       `json:"n"`
	Slots []sparseRiskLinkLossEntry `json:"s,omitempty"`
}

func (losses RiskLinkLosses) MarshalJSON() ([]byte, error) {
	wire := sparseRiskLinkLossesWire{Size: len(losses)}
	for i := range losses {
		for s := &losses[i]; s != nil && s.Until != 0; s = s.next {
			wire.Slots = append(wire.Slots, sparseRiskLinkLossEntry{i, *s})
		}
	}
	if len(wire.Slots) == 0 {
		return []byte("null"), nil
	}
	return json.Marshal(wire)
}

func (losses *RiskLinkLosses) UnmarshalJSON(data []byte) error {
	var wire sparseRiskLinkLossesWire
	if err := json.Unmarshal(data, &wire); err != nil {
		return err
	}
	if len(wire.Slots) == 0 {
		*losses = nil
		return nil
	}
	if wire.Size <= 0 {
		return errors.New("train: invalid link loss table size")
	}
	// Larger power-of-two tables fold into the limit: it divides their size,
	// so index modulo the limit is the slot Resize would choose.
	size := min(wire.Size, maxDecodedLinkLosses)
	if wire.Size%size != 0 {
		return errors.New("train: link loss table size exceeds limit")
	}
	out := make(RiskLinkLosses, size)
	for _, e := range wire.Slots {
		if e.Index < 0 || e.Index >= wire.Size {
			return errors.New("train: invalid link loss slot")
		}
		out.merge(e.Index%size, e.RiskLinkLossSlot)
	}
	*losses = out
	return nil
}

// RiskSample is one conservatively labeled point-in-time entity risk sample.
type RiskSample struct {
	Owner           string
	EntityKey       string
	EventKey        string
	TriggerEventKey string
	Kind            RiskSampleKind
	Input           infer.RiskInput
	Label           float64 // 1.0 = malicious trigger, 0.0 = verified clean / confirmed false-positive lift
	Weight          float64
	Time            time.Time
}

// RiskDatasetOptions configures conservative ban/lift/decision pairing, maturity, and loss-taint safety.
type RiskDatasetOptions struct {
	// TriggerWindow bounds how close before a BanEvent a matching strong-ID DecisionEvent
	// may be paired as the ban's point-in-time trigger when BanEvent.Trigger is omitted.
	// Defaults to 5 minutes (never 24 hours).
	TriggerWindow time.Duration
	// QuarantineWindow excludes DecisionEvents around any ban on overlapping identifiers
	// from entering benign negative samples. Defaults to 24 hours.
	QuarantineWindow time.Duration
	// FalsePositiveLiftWeight sets the corrective negative weight for confirmed false-positive lifts.
	// Defaults to 2.0.
	FalsePositiveLiftWeight float64
	// ReferenceTime and MinMaturity optionally require ReferenceTime.Sub(decision.Time) >= MinMaturity
	// before an allowed DecisionEvent becomes eligible as a clean negative (y=0).
	ReferenceTime time.Time
	MinMaturity   time.Duration
	// DecisionWindow optionally bounds how recent an allowed DecisionEvent must be relative to
	// ReferenceTime to emit a clean negative sample; older DecisionEvents in the slice continue
	// serving as candidate triggers for live BanEvents.
	DecisionWindow time.Duration
	// PositiveWindow optionally bounds how recent a BanEvent must be relative to ReferenceTime
	// to emit a positive or false-positive-lift sample; older BanEvents in the slice continue
	// serving as quarantine evidence for surviving candidate DecisionEvents.
	PositiveWindow time.Duration
	// EntityLinkWindow optionally bounds how recent strong-identifier co-occurrence observations
	// (across DecisionEvents, BanEvents, and EntityLinks) must be relative to ReferenceTime to
	// unite entities in Union-Find resolution. Zero retains all historical links in the slice.
	EntityLinkWindow time.Duration
	// EntityLinks supplies pure strong-identifier co-occurrence edges for Union-Find entity resolution
	// without introducing synthetic DecisionEvents or altering 1-to-1 ban trigger pairing.
	EntityLinks []RiskEntityLink
	// LinkLosses excludes components that could be joined by missing strong IDs.
	LinkLosses RiskLinkLosses
	// IncompleteNamespaces isolates newly admitted owners or ban scopes
	// whose history still overlaps a period of exhausted namespace capacity.
	IncompleteNamespaces map[string]bool
	// FeedbackLosses lists time spans during which external supervision feedback events (ban or lift)
	// were dropped. Overlapping clean decisions are excluded from y=0 and overlapping unlifted bans
	// are excluded from y=1.
	FeedbackLosses []telemetry.TimeRange
	// BanLosses quarantines only decisions sharing an owner and identifier
	// with an evicted ban. LiftLosses follows the original scope and ban ID.
	BanLosses  map[string][]telemetry.TimeRange
	LiftLosses map[string][]telemetry.TimeRange
	// TriggerLosses identifies unkeyed/global trigger-pairing loss intervals.
	TriggerLosses []telemetry.TimeRange
	// ScopedTriggerLosses maps identifier keys (owner + "\x00" + kind + "\x00" + digest, or
	// owner wildcard owner + "\x00*\x00*") to time spans of overflow-evicted triggerless BanEvents.
	ScopedTriggerLosses map[string][]telemetry.TimeRange
	// ScopedCandidateLosses maps identifier keys (owner + "\x00" + kind + "\x00" + digest, or
	// owner wildcard owner + "\x00*\x00*") to time spans of overflow-evicted candidate DecisionEvents.
	ScopedCandidateLosses map[string][]telemetry.TimeRange
	// MaxEntityCleanWeight optionally caps the total sample weight contributed by a single entity
	// per class (positive and negative).
	MaxEntityCleanWeight float64
}

// RiskDataset holds conservatively paired risk training samples and audit counters.
type RiskDataset struct {
	Samples               []RiskSample
	Positives             int
	Negatives             int
	FalsePositiveLifts    int
	NeutralizedPolicyLift int
	QuarantinedDecisions  int
	ImmatureDecisions     int
	LossTaintedDecisions  int
	LossTaintedBans       int
	UnpairedBans          int
	Deduplicated          int
}

type liftStatus struct {
	lifted        bool
	falsePositive bool
}

type timedDecision struct {
	owner string
	key   string
	time  time.Time
	ev    telemetry.DecisionEvent
	refs  []telemetry.DigestRef
}

type timedBan struct {
	ev  telemetry.Event
	key string
}

// LoadRiskDataset reads line-delimited JSON telemetry events from path and constructs a conservative RiskDataset.
func LoadRiskDataset(path string, opts RiskDatasetOptions) (*RiskDataset, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return ReadRiskDataset(f, opts)
}

// ReadRiskDataset streams line-delimited JSON telemetry events from r and constructs a conservative RiskDataset.
func ReadRiskDataset(r io.Reader, opts RiskDatasetOptions) (*RiskDataset, error) {
	events, err := telemetry.ReadJSONL(r)
	if err != nil {
		return nil, err
	}
	return BuildRiskDataset(events, opts), nil
}

func strongIdentifierRank(kind string) int {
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

func normalizeDecisionRefs(deviceDigest string, refs []telemetry.DigestRef) []telemetry.DigestRef {
	if deviceDigest == "" {
		return refs
	}
	for _, r := range refs {
		if r.Kind == "device" && r.Digest == deviceDigest {
			return refs
		}
	}
	out := make([]telemetry.DigestRef, 0, len(refs)+1)
	out = append(out, telemetry.DigestRef{Kind: "device", Digest: deviceDigest})
	out = append(out, refs...)
	return out
}

func extractStrongAndFallbackIDs(deviceDigest string, refs []telemetry.DigestRef) (strong []string, strongRanks []int, ipFallback string) {
	hasDevice := false
	for _, r := range refs {
		if r.Kind == "" || r.Digest == "" {
			continue
		}
		label := r.Kind + ":" + r.Digest
		if r.Kind == "ip" {
			if ipFallback == "" || label < ipFallback {
				ipFallback = label
			}
			continue
		}
		if r.Kind == "device" && r.Digest == deviceDigest {
			hasDevice = true
		}
		strong = append(strong, label)
		strongRanks = append(strongRanks, strongIdentifierRank(r.Kind))
	}
	if deviceDigest != "" && !hasDevice {
		strong = append(strong, "device:"+deviceDigest)
		strongRanks = append(strongRanks, strongIdentifierRank("device"))
	}
	return strong, strongRanks, ipFallback
}

// PrimaryRiskEntityKey computes a consistent single-event entity grouping key across
// DecisionEvents and BanEvents using identical identifier precedence (subject > device > session > custom > ip).
func PrimaryRiskEntityKey(owner, deviceDigest string, refs []telemetry.DigestRef) string {
	strong, ranks, ipFallback := extractStrongAndFallbackIDs(deviceDigest, refs)
	if len(strong) > 0 {
		best := strong[0]
		bestRank := ranks[0]
		for i := 1; i < len(strong); i++ {
			if ranks[i] < bestRank || (ranks[i] == bestRank && strong[i] < best) {
				bestRank = ranks[i]
				best = strong[i]
			}
		}
		return owner + "\x00" + best
	}
	if ipFallback != "" {
		return owner + "\x00" + ipFallback
	}
	return owner + "\x00anon"
}

type riskEntityGraph struct {
	parent     map[string]string
	bestRank   map[string]int
	bestLabel  map[string]string
	incomplete map[string]bool
}

func newRiskEntityGraph() *riskEntityGraph {
	return &riskEntityGraph{
		parent:    make(map[string]string),
		bestRank:  make(map[string]int),
		bestLabel: make(map[string]string),
	}
}

func (g *riskEntityGraph) ensure(nodeKey, label string, rank int) string {
	if _, ok := g.parent[nodeKey]; !ok {
		g.parent[nodeKey] = nodeKey
		g.bestRank[nodeKey] = rank
		g.bestLabel[nodeKey] = label
		return nodeKey
	}
	return g.find(nodeKey)
}

func (g *riskEntityGraph) find(nodeKey string) string {
	p, ok := g.parent[nodeKey]
	if !ok || p == nodeKey {
		return nodeKey
	}
	root := g.find(p)
	g.parent[nodeKey] = root
	return root
}

func (g *riskEntityGraph) observe(owner, deviceDigest string, refs []telemetry.DigestRef) {
	strong, ranks, _ := extractStrongAndFallbackIDs(deviceDigest, refs)
	if len(strong) == 0 {
		return
	}
	firstRoot := g.ensure(owner+"\x00"+strong[0], strong[0], ranks[0])
	for i := 1; i < len(strong); i++ {
		r := g.ensure(owner+"\x00"+strong[i], strong[i], ranks[i])
		if r == firstRoot {
			continue
		}
		if g.bestRank[r] < g.bestRank[firstRoot] ||
			(g.bestRank[r] == g.bestRank[firstRoot] && g.bestLabel[r] < g.bestLabel[firstRoot]) {
			g.bestRank[firstRoot] = g.bestRank[r]
			g.bestLabel[firstRoot] = g.bestLabel[r]
		}
		g.parent[r] = firstRoot
	}
}

// Resolve losses only after all unions, so a missing edge also excludes
// indirectly connected samples on either side of the missing edge.
func (g *riskEntityGraph) markIncomplete(losses RiskLinkLosses, now time.Time) {
	if len(losses) == 0 {
		return
	}
	g.incomplete = make(map[string]bool)
	for node := range g.parent {
		if losses.excludes(node, now) {
			g.incomplete[g.find(node)] = true
		}
	}
}

func (g *riskEntityGraph) resolve(owner, deviceDigest string, refs []telemetry.DigestRef) (string, bool) {
	strong, _, ipFallback := extractStrongAndFallbackIDs(deviceDigest, refs)
	if len(strong) > 0 {
		root := g.find(owner + "\x00" + strong[0])
		if label, ok := g.bestLabel[root]; ok && label != "" {
			return owner + "\x00" + label, !g.incomplete[root]
		}
		return PrimaryRiskEntityKey(owner, deviceDigest, refs), true
	}
	if ipFallback != "" {
		return owner + "\x00" + ipFallback, true
	}
	return owner + "\x00anon", true
}

func overlapsClosedSpan(start, end time.Time, losses []telemetry.TimeRange) bool {
	if len(losses) == 0 || start.IsZero() || end.IsZero() {
		return false
	}
	if end.Before(start) {
		start, end = end, start
	}
	for _, lr := range losses {
		if lr.Overlaps(start, end) {
			return true
		}
	}
	return false
}

func overlapsScopedTriggerLoss(
	owner string,
	refs []telemetry.DigestRef,
	requireStrong bool,
	checkAllRefs bool,
	start, end time.Time,
	scoped map[string][]telemetry.TimeRange,
) bool {
	if len(scoped) == 0 || start.IsZero() || end.IsZero() {
		return false
	}
	if overlapsClosedSpan(start, end, scoped[owner+"\x00*\x00*"]) {
		return true
	}
	for _, r := range refs {
		if r.Kind == "" || r.Digest == "" {
			continue
		}
		if !checkAllRefs {
			if r.Linked || (requireStrong && r.Kind == "ip") {
				continue
			}
		}
		if overlapsClosedSpan(start, end, scoped[owner+"\x00"+r.Kind+"\x00"+r.Digest]) {
			return true
		}
	}
	return false
}

func overlapsDecisionLoss(ts time.Time, backward, forward time.Duration, losses []telemetry.TimeRange) bool {
	if len(losses) == 0 || ts.IsZero() {
		return false
	}
	start := ts.Add(-max(backward, time.Duration(0)))
	end := ts.Add(max(forward, time.Duration(0)))
	for _, lr := range losses {
		if lr.Overlaps(start, end) {
			return true
		}
	}
	return false
}

func overlapsBanSupervisionLoss(
	banTime time.Time,
	triggerWin time.Duration,
	maxHorizon time.Duration,
	refTime time.Time,
	losses []telemetry.TimeRange,
) bool {
	if len(losses) == 0 || banTime.IsZero() {
		return false
	}
	start := banTime.Add(-max(triggerWin, time.Duration(0)))
	end := banTime.Add(max(maxHorizon, time.Duration(0)))
	if !refTime.IsZero() && refTime.After(start) && refTime.Before(end) {
		end = refTime
	}
	for _, lr := range losses {
		if lr.Overlaps(start, end) {
			return true
		}
	}
	return false
}

// BuildRiskDataset constructs a conservatively labeled RiskDataset from telemetry events:
//   - Pre-groups co-occurring strong identifiers (subject, device, session, custom IDs) across all
//     decisions, bans, and explicit EntityLinks so every sample of an entity shares one canonical EntityKey.
//   - Only direct BanEvent.Trigger snapshots or strong-ID decisions within TriggerWindow before a ban become positives.
//   - Policy/operational lifts (FalsePositive=false) neutralize the ban (excluded from both y=1 and y=0).
//   - Confirmed false-positive lifts (FalsePositive=true) convert the ban trigger into a corrective negative (y=0).
//   - Unlifted bans overlapping FeedbackLosses or LiftLosses are excluded from y=1 positives.
//   - Decisions sharing any identifier with a ban within QuarantineWindow or overlapping FeedbackLosses/BanLosses are excluded from y=0.
//
// External feedback events are not used. adaptive.BuildRiskDataset combines them with these samples.
func BuildRiskDataset(events []telemetry.Event, opts RiskDatasetOptions) *RiskDataset {
	triggerWin := opts.TriggerWindow
	if triggerWin <= 0 {
		triggerWin = defaultRiskTriggerWindow
	}
	quarantineWin := opts.QuarantineWindow
	if quarantineWin <= 0 {
		quarantineWin = defaultRiskQuarantineWindow
	}
	liftWeight := positiveOr(opts.FalsePositiveLiftWeight, defaultRiskLiftWeight)
	var positiveCutoff, decisionCutoff, linkCutoff time.Time
	if !opts.ReferenceTime.IsZero() {
		if opts.PositiveWindow > 0 {
			positiveCutoff = opts.ReferenceTime.Add(-opts.PositiveWindow)
		}
		if opts.DecisionWindow > 0 {
			decisionCutoff = opts.ReferenceTime.Add(-opts.DecisionWindow)
		}
		if opts.EntityLinkWindow > 0 {
			linkCutoff = opts.ReferenceTime.Add(-opts.EntityLinkWindow)
		}
	}
	maxLiftHorizon := max(quarantineWin*3, 7*24*time.Hour)
	if opts.PositiveWindow > maxLiftHorizon {
		maxLiftHorizon = opts.PositiveWindow
	}

	ordered, dups := CanonicalizeEvents(events)
	lifts := make(map[string]liftStatus)
	var bans []timedBan
	var decisions []timedDecision
	banTimesByID := make(map[string][]time.Time)
	entityGraph := newRiskEntityGraph()

	for _, link := range opts.EntityLinks {
		if !opts.ReferenceTime.IsZero() && !link.Time.IsZero() && link.Time.After(opts.ReferenceTime) {
			continue
		}
		effectiveLast := cmp.Or(link.LastSeen, link.Time)
		if !linkCutoff.IsZero() && !effectiveLast.IsZero() && effectiveLast.Before(linkCutoff) {
			continue
		}
		entityGraph.observe(link.Owner, "", link.Identifiers)
	}

	for _, ev := range ordered {
		if !opts.ReferenceTime.IsZero() && !ev.Time.IsZero() && ev.Time.After(opts.ReferenceTime) {
			continue
		}
		switch ev.Kind {
		case telemetry.KindLift:
			if ev.Lift == nil || ev.Lift.EntityID == "" {
				continue
			}
			key := ev.Lift.Scope + "\x00" + ev.Lift.EntityID
			st := lifts[key]
			st.lifted = true
			if ev.Lift.FalsePositive {
				st.falsePositive = true
			}
			lifts[key] = st

		case telemetry.KindBan:
			if ev.Ban == nil || ev.Ban.EntityID == "" {
				continue
			}
			bans = append(bans, timedBan{ev: ev, key: telemetry.EventKey(ev)})
			if linkCutoff.IsZero() || ev.Time.IsZero() || !ev.Time.Before(linkCutoff) {
				entityGraph.observe(ev.Owner, "", ev.Ban.Identifiers)
			}
			for _, ref := range ev.Ban.Identifiers {
				if ref.Kind == "" || ref.Digest == "" {
					continue
				}
				idKey := ev.Owner + "\x00" + ref.Kind + "\x00" + ref.Digest
				banTimesByID[idKey] = append(banTimesByID[idKey], ev.Time)
			}

		case telemetry.KindDecision:
			if ev.Decision == nil {
				continue
			}
			normRefs := normalizeDecisionRefs(ev.Decision.DeviceDigest, ev.Decision.Identifiers)
			if linkCutoff.IsZero() || ev.Time.IsZero() || !ev.Time.Before(linkCutoff) {
				entityGraph.observe(ev.Owner, ev.Decision.DeviceDigest, normRefs)
			}
			decisions = append(decisions, timedDecision{
				owner: ev.Owner,
				key:   telemetry.EventKey(ev),
				time:  ev.Time,
				ev:    *ev.Decision,
				refs:  normRefs,
			})
		}
	}

	entityGraph.markIncomplete(opts.LinkLosses, opts.ReferenceTime)
	ds := &RiskDataset{Deduplicated: dups}
	observed := newTriggerPool(decisions, triggerWin)
	// Greedy matching preserves inclusion of available candidate sets.
	// Missing bans can only shrink the set, and missing decisions can only
	// leave more observed decisions free. Advance both bounds independently
	// so uncertainty follows a shared candidate across different identifiers.
	var lower, upper *triggerPool
	if len(opts.FeedbackLosses)+len(opts.TriggerLosses)+len(opts.ScopedTriggerLosses) > 0 {
		lower = newTriggerPool(decisions, triggerWin)
		lower.missingBans = &opts
	}
	if len(opts.ScopedCandidateLosses) > 0 {
		upper = newTriggerPool(decisions, triggerWin)
		upper.missingCandidates = opts.ScopedCandidateLosses
	}

	// 1. Resolve each BanEvent according to 1-to-1 trigger ownership, Lift outcome, and loss-taint safety.
	// Trigger pairing always runs BEFORE policy-lift or PositiveWindow-expiry exits so an earlier
	// policy-lifted or expired ban retains exclusive ownership of its paired trigger DecisionEvent.
	for _, tb := range bans {
		bev := tb.ev
		b := bev.Ban
		expiredForPositive := !positiveCutoff.IsZero() && !bev.Time.IsZero() && bev.Time.Before(positiveCutoff)
		lKey := b.Scope + "\x00" + b.EntityID
		lst := lifts[lKey]

		var (
			trig             *telemetry.RiskFeatures
			trigKey          string
			triggerAmbiguous bool
		)
		entityRefs := b.Identifiers
		if b.Trigger != nil {
			cp := *b.Trigger
			trig = &cp
		} else {
			bestIdx := observed.take(bev)
			if lower != nil && lower.take(bev) != bestIdx {
				triggerAmbiguous = true
			}
			if upper != nil && upper.take(bev) != bestIdx {
				triggerAmbiguous = true
			}
			if bestIdx >= 0 {
				td := &decisions[bestIdx]
				trig, trigKey = &td.ev.Risk, td.key
				// An IP-only ban can match a request with a known device.
				// Keep the request in its own strong-ID component.
				entityRefs = td.refs
			}
		}

		if lst.lifted && !lst.falsePositive {
			if !expiredForPositive {
				ds.NeutralizedPolicyLift++
			}
			continue
		}
		if expiredForPositive {
			continue
		}
		if trig == nil {
			ds.UnpairedBans++
			continue
		}
		entKey, complete := entityGraph.resolve(bev.Owner, "", entityRefs)
		if triggerAmbiguous || !complete || opts.IncompleteNamespaces[bev.Owner] || opts.IncompleteNamespaces[b.Scope] {
			ds.LossTaintedBans++
			continue
		}

		in := toInferRiskInput(*trig)
		if lst.lifted && lst.falsePositive {
			ds.Samples = append(ds.Samples, RiskSample{
				Owner:           bev.Owner,
				EntityKey:       entKey,
				EventKey:        tb.key,
				TriggerEventKey: trigKey,
				Kind:            RiskSampleFalsePositiveLift,
				Input:           in,
				Label:           0.0,
				Weight:          liftWeight,
				Time:            bev.Time,
			})
			ds.Negatives++
			ds.FalsePositiveLifts++
			continue
		}

		if overlapsBanSupervisionLoss(bev.Time, triggerWin, maxLiftHorizon, opts.ReferenceTime, opts.FeedbackLosses) ||
			overlapsBanSupervisionLoss(bev.Time, triggerWin, maxLiftHorizon, opts.ReferenceTime, opts.LiftLosses[b.Scope+"\x00lift\x00"+b.EntityID]) ||
			overlapsBanSupervisionLoss(bev.Time, triggerWin, maxLiftHorizon, opts.ReferenceTime, opts.LiftLosses[b.Scope+"\x00*\x00*"]) {
			ds.LossTaintedBans++
			continue
		}

		ds.Samples = append(ds.Samples, RiskSample{
			Owner:           bev.Owner,
			EntityKey:       entKey,
			EventKey:        tb.key,
			TriggerEventKey: trigKey,
			Kind:            RiskSampleBanTrigger,
			Input:           in,
			Label:           1.0,
			Weight:          1.0,
			Time:            bev.Time,
		})
		ds.Positives++
	}

	// 2. Collect mature, untainted clean negative decisions outside QuarantineWindow.
	// A missing/evicted BanEvent at T_ban can quarantine decisions in [T_ban - QuarantineWindow, T_ban + QuarantineWindow]
	// or consume a trigger decision in [T_ban - TriggerWindow, T_ban].
	forwardLossHorizon := max(quarantineWin, max(opts.MinMaturity, triggerWin))
	for idx, td := range decisions {
		if observed.used[idx] || !td.ev.Allowed || td.ev.Exempt {
			continue
		}
		if lower != nil && lower.used[idx] {
			ds.LossTaintedDecisions++
			continue
		}
		if !decisionCutoff.IsZero() && !td.time.IsZero() && td.time.Before(decisionCutoff) {
			continue
		}
		if isDecisionQuarantined(td.owner, td.time, td.refs, banTimesByID, quarantineWin) {
			ds.QuarantinedDecisions++
			continue
		}
		if opts.MinMaturity > 0 && !opts.ReferenceTime.IsZero() && opts.ReferenceTime.Sub(td.time) < opts.MinMaturity {
			ds.ImmatureDecisions++
			continue
		}
		entKey, complete := entityGraph.resolve(td.owner, td.ev.DeviceDigest, td.refs)
		if !complete || opts.IncompleteNamespaces[td.owner] || overlapsDecisionLoss(td.time, quarantineWin, forwardLossHorizon, opts.FeedbackLosses) ||
			overlapsScopedTriggerLoss(td.owner, td.refs, false, true, td.time.Add(-quarantineWin), td.time.Add(forwardLossHorizon), opts.BanLosses) ||
			overlapsScopedTriggerLoss(td.owner, td.refs, false, true, td.time, td.time.Add(triggerWin), opts.ScopedTriggerLosses) {
			ds.LossTaintedDecisions++
			continue
		}
		ds.Samples = append(ds.Samples, RiskSample{
			Owner:     td.owner,
			EntityKey: entKey,
			EventKey:  td.key,
			Kind:      RiskSampleCleanDecision,
			Input:     toInferRiskInput(td.ev.Risk),
			Label:     0.0,
			Weight:    1.0,
			Time:      td.time,
		})
		ds.Negatives++
	}

	if opts.MaxEntityCleanWeight > 0 && finite(opts.MaxEntityCleanWeight) {
		capRiskEntityWeights(ds, opts.MaxEntityCleanWeight)
	}

	return ds
}

func capRiskEntityWeights(ds *RiskDataset, maxW float64) {
	posByEntity := make(map[string][]int)
	negByEntity := make(map[string][]int)
	for i, s := range ds.Samples {
		if s.Label >= 0.5 {
			posByEntity[s.EntityKey] = append(posByEntity[s.EntityKey], i)
		} else {
			negByEntity[s.EntityKey] = append(negByEntity[s.EntityKey], i)
		}
	}
	for _, groups := range []map[string][]int{posByEntity, negByEntity} {
		for _, idxs := range groups {
			var total float64
			for _, sIdx := range idxs {
				total += ds.Samples[sIdx].Weight
			}
			if total > maxW {
				scale := maxW / total
				for _, sIdx := range idxs {
					ds.Samples[sIdx].Weight *= scale
				}
			}
		}
	}
}

// SplitRiskDatasetByEntity deterministically partitions ds into entity-disjoint train and
// validation RiskDatasets using primary entity digests.
func SplitRiskDatasetByEntity(ds *RiskDataset, valRatio float64, seed uint64) (trainDS, valDS *RiskDataset) {
	trainDS = &RiskDataset{}
	valDS = &RiskDataset{}
	if ds == nil {
		return trainDS, valDS
	}
	trainDS.Deduplicated = ds.Deduplicated
	trainDS.NeutralizedPolicyLift = ds.NeutralizedPolicyLift
	trainDS.QuarantinedDecisions = ds.QuarantinedDecisions
	trainDS.ImmatureDecisions = ds.ImmatureDecisions
	trainDS.LossTaintedDecisions = ds.LossTaintedDecisions
	trainDS.LossTaintedBans = ds.LossTaintedBans
	trainDS.UnpairedBans = ds.UnpairedBans

	for _, s := range ds.Samples {
		dst := trainDS
		if entityHoldoutSelected("risk:"+s.EntityKey, valRatio, seed) {
			dst = valDS
		}
		dst.Samples = append(dst.Samples, s)
		if s.Label >= 0.5 {
			dst.Positives++
		} else {
			dst.Negatives++
			if s.Kind == RiskSampleFalsePositiveLift {
				dst.FalsePositiveLifts++
			}
		}
	}
	return trainDS, valDS
}

func isDecisionQuarantined(
	owner string,
	ts time.Time,
	ids []telemetry.DigestRef,
	banTimesByID map[string][]time.Time,
	quarantineWin time.Duration,
) bool {
	for _, ref := range ids {
		if ref.Kind == "" || ref.Digest == "" {
			continue
		}
		times := banTimesByID[owner+"\x00"+ref.Kind+"\x00"+ref.Digest]
		for _, bt := range times {
			diff := bt.Sub(ts)
			if diff < 0 {
				diff = -diff
			}
			if diff <= quarantineWin {
				return true
			}
		}
	}
	return false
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

// RiskEvalMetrics summarizes ranking and score separation on a RiskDataset, weighing samples by
// RiskSample.Weight.
type RiskEvalMetrics struct {
	AUC          float64 `json:"auc"`
	MeanPositive float64 `json:"mean_positive"`
	MeanNegative float64 `json:"mean_negative"`
	ScoreGap     float64 `json:"score_gap"`
}

// RiskGateVerdict records whether a trained RiskModel passed offline admission over the heuristic baseline.
type RiskGateVerdict struct {
	Admitted  bool            `json:"admitted"`
	Reason    string          `json:"reason"`
	Candidate RiskEvalMetrics `json:"candidate"`
	Baseline  RiskEvalMetrics `json:"baseline"`
}

// RiskTrainConfig configures prior-anchored or baseline-anchored monotonic risk model training.
type RiskTrainConfig struct {
	// Anchor optionally supplies baseline RiskModel parameters toward which L2 regularization
	// anchors non-negative weights and bias during hybrid or rolling online training.
	Anchor       *infer.RiskModel
	Epochs       int
	LearningRate float64
	L2           float64
	MinPositives int // Total weight of positives, counting each sample at most once.
	MinNegatives int // Total weight of negatives, counting each sample at most once.
}

// RiskTrainReport bundles the exported infer.RiskModel and offline diagnostics.
type RiskTrainReport struct {
	Model                 infer.RiskModel `json:"model"`
	Gate                  RiskGateVerdict `json:"gate"`
	Positives             int             `json:"positives"`
	Negatives             int             `json:"negatives"`
	FalsePositiveLifts    int             `json:"false_positive_lifts"`
	NeutralizedPolicyLift int             `json:"neutralized_policy_lifts"`
	QuarantinedDecisions  int             `json:"quarantined_decisions"`
	UnpairedBans          int             `json:"unpaired_bans"`
}

type weightedScore struct {
	score, weight float64
}

func compareWeightedScores(a, b weightedScore) int {
	return cmp.Or(cmp.Compare(a.score, b.score), cmp.Compare(a.weight, b.weight))
}

// EvaluateRiskScorer computes pairwise ROC-AUC and positive/negative mean score separation,
// weighing each sample by RiskSample.Weight.
func EvaluateRiskScorer(ds *RiskDataset, scorer *infer.RiskScorer) RiskEvalMetrics {
	var m RiskEvalMetrics
	if ds == nil || scorer == nil {
		return m
	}
	var posScores, negScores []weightedScore
	var posSum, negSum, posWeight, negWeight float64
	for _, s := range ds.Samples {
		score, _ := scorer.Score(s.Input)
		w := positiveOr(s.Weight, 1.0)
		if s.Label >= 0.5 {
			posScores = append(posScores, weightedScore{score, w})
			posSum += w * score
			posWeight += w
		} else {
			negScores = append(negScores, weightedScore{score, w})
			negSum += w * score
			negWeight += w
		}
	}
	if len(posScores) > 0 {
		m.MeanPositive = posSum / posWeight
	}
	if len(negScores) > 0 {
		m.MeanNegative = negSum / negWeight
	}
	m.ScoreGap = m.MeanPositive - m.MeanNegative
	if len(posScores) > 0 && len(negScores) > 0 {
		// Sum the weight of strictly lower and tied negatives with two monotone
		// cursors, preserving the pairwise scorer's 1e-12 tie tolerance.
		slices.SortFunc(posScores, compareWeightedScores)
		slices.SortFunc(negScores, compareWeightedScores)
		var lower, upper int
		var lowerWeight, upperWeight, wins float64
		for _, ps := range posScores {
			for lower < len(negScores) && ps.score-negScores[lower].score > 1e-12 {
				lowerWeight += negScores[lower].weight
				lower++
			}
			if upper < lower {
				upper, upperWeight = lower, lowerWeight
			}
			for upper < len(negScores) && negScores[upper].score-ps.score <= 1e-12 {
				upperWeight += negScores[upper].weight
				upper++
			}
			wins += ps.weight * (lowerWeight + 0.5*(upperWeight-lowerWeight))
		}
		m.AUC = wins / (posWeight * negWeight)
	}
	return m
}

// riskEvidence sums the sample weights of each class. A sample counts at most once, so
// corrective weights above 1 do not stand in for missing samples.
func riskEvidence(ds *RiskDataset) (positives, negatives float64) {
	for _, s := range ds.Samples {
		w := min(positiveOr(s.Weight, 1.0), 1.0)
		if s.Label >= 0.5 {
			positives += w
		} else {
			negatives += w
		}
	}
	return positives, negatives
}

// sufficientEvidence compares a class weight with its minimum, tolerating rounding in scaled weights.
func sufficientEvidence(weight float64, minimum int) bool {
	return weight+1e-9 >= float64(minimum)
}

// TrainRisk trains an upward-only (non-negative weight) L2-regularized RiskModel anchored
// toward built-in heuristic priors and falls back to Learned=false when data is insufficient
// or ranking AUC regresses.
func TrainRisk(ds *RiskDataset, cfg RiskTrainConfig) (*RiskTrainReport, error) {
	if ds == nil {
		return nil, errors.New("train: nil risk dataset")
	}
	epochs := cfg.Epochs
	if epochs <= 0 {
		epochs = defaultRiskEpochs
	}
	lr := positiveOr(cfg.LearningRate, defaultRiskLR)
	l2 := positiveOr(cfg.L2, defaultRiskL2)
	minPos := cfg.MinPositives
	if minPos <= 0 {
		minPos = defaultRiskMinPositives
	}
	minNeg := cfg.MinNegatives
	if minNeg <= 0 {
		minNeg = defaultRiskMinNegatives
	}

	baseline := infer.NewDefaultRiskScorer()
	baseMetrics := EvaluateRiskScorer(ds, baseline)

	report := &RiskTrainReport{
		Model:                 baseline.Model(),
		Positives:             ds.Positives,
		Negatives:             ds.Negatives,
		FalsePositiveLifts:    ds.FalsePositiveLifts,
		NeutralizedPolicyLift: ds.NeutralizedPolicyLift,
		QuarantinedDecisions:  ds.QuarantinedDecisions,
		UnpairedBans:          ds.UnpairedBans,
	}

	posEvidence, negEvidence := riskEvidence(ds)
	if !sufficientEvidence(posEvidence, minPos) {
		report.Gate = RiskGateVerdict{
			Admitted:  false,
			Reason:    "insufficient_positives",
			Candidate: baseMetrics,
			Baseline:  baseMetrics,
		}
		return report, nil
	}
	if !sufficientEvidence(negEvidence, minNeg) {
		report.Gate = RiskGateVerdict{
			Admitted:  false,
			Reason:    "insufficient_negatives",
			Candidate: baseMetrics,
			Baseline:  baseMetrics,
		}
		return report, nil
	}

	type riskEnc struct {
		x      [infer.RiskDim]float64
		label  float64
		weight float64
	}
	encoded := make([]riskEnc, 0, len(ds.Samples))
	var posW, negW float64
	for _, s := range ds.Samples {
		if !finite(s.Label) {
			return nil, errors.New("train: non-finite risk label")
		}
		w := positiveOr(s.Weight, 1.0)
		encoded = append(encoded, riskEnc{
			x:      infer.EncodeRiskVector(s.Input),
			label:  s.Label,
			weight: w,
		})
		if s.Label >= 0.5 {
			posW += w
		} else {
			negW += w
		}
	}

	priorW, priorB := infer.DefaultRiskPriors()
	if cfg.Anchor != nil && cfg.Anchor.Learned {
		if !finiteParameters(cfg.Anchor.Bias, cfg.Anchor.Weights[:]) {
			return nil, errors.New("train: non-finite risk anchor")
		}
		for d := range infer.RiskDim {
			priorW[d] = clampFloat(cfg.Anchor.Weights[d], 0, defaultRiskWeightClip)
		}
		priorB = clampFloat(cfg.Anchor.Bias, -defaultRiskWeightClip, defaultRiskWeightClip)
	}
	weights := priorW
	bias := priorB

	for ep := range epochs {
		var gradW [infer.RiskDim]float64
		var gradB float64
		for _, es := range encoded {
			normW := es.weight / (2.0 * negW)
			if es.label >= 0.5 {
				normW = es.weight / (2.0 * posW)
			}
			z := bias
			for d := range infer.RiskDim {
				z += weights[d] * es.x[d]
			}
			pred := sigmoid(z)
			diff := (pred - es.label) * normW
			for d := range infer.RiskDim {
				gradW[d] += diff * es.x[d]
			}
			gradB += diff
		}
		step := lr / (1.0 + 0.005*float64(ep))
		for d := range infer.RiskDim {
			g := gradW[d] + l2*(weights[d]-priorW[d])
			weights[d] = clampFloat(weights[d]-step*g, 0, defaultRiskWeightClip)
		}
		gBias := gradB + l2*(bias-priorB)
		bias = clampFloat(bias-step*gBias, -defaultRiskWeightClip, defaultRiskWeightClip)
	}

	candModel := infer.RiskModel{
		Version:      infer.CurrentRiskModelVersion,
		FeatureSpace: infer.RiskFeatureSpaceV1,
		Weights:      weights,
		Bias:         bias,
		Learned:      true,
	}
	candScorer, err := infer.NewRiskScorer(candModel)
	if err != nil {
		return nil, err
	}
	candMetrics := EvaluateRiskScorer(ds, candScorer)

	switch {
	case candMetrics.AUC+1e-6 < baseMetrics.AUC:
		report.Gate = RiskGateVerdict{
			Admitted:  false,
			Reason:    "auc_regression",
			Candidate: candMetrics,
			Baseline:  baseMetrics,
		}
	case candMetrics.ScoreGap <= 0.05:
		report.Gate = RiskGateVerdict{
			Admitted:  false,
			Reason:    "insufficient_score_separation",
			Candidate: candMetrics,
			Baseline:  baseMetrics,
		}
	default:
		report.Gate = RiskGateVerdict{
			Admitted:  true,
			Reason:    "admitted",
			Candidate: candMetrics,
			Baseline:  baseMetrics,
		}
		report.Model = candScorer.Model()
	}
	return report, nil
}

// EvaluateRiskIncumbentGate evaluates candidate against the currently serving online incumbent
// (or built-in heuristic priors when incumbent is nil) on an entity-disjoint holdout RiskDataset.
// minValPositives and minValNegatives are total sample weights, counting each sample at most once.
func EvaluateRiskIncumbentGate(
	valDS *RiskDataset,
	candidate *infer.RiskScorer,
	incumbent *infer.RiskScorer,
	minValPositives int,
	minValNegatives int,
) RiskGateVerdict {
	if minValPositives <= 0 {
		minValPositives = 3
	}
	if minValNegatives <= 0 {
		minValNegatives = 3
	}
	if incumbent == nil {
		incumbent = infer.NewDefaultRiskScorer()
	}
	baseMetrics := EvaluateRiskScorer(valDS, incumbent)
	candMetrics := baseMetrics
	if candidate != nil {
		candMetrics = EvaluateRiskScorer(valDS, candidate)
	}
	var posEvidence, negEvidence float64
	if valDS != nil {
		posEvidence, negEvidence = riskEvidence(valDS)
	}
	if !sufficientEvidence(posEvidence, minValPositives) {
		return RiskGateVerdict{
			Admitted:  false,
			Reason:    "insufficient_positives",
			Candidate: candMetrics,
			Baseline:  baseMetrics,
		}
	}
	if !sufficientEvidence(negEvidence, minValNegatives) {
		return RiskGateVerdict{
			Admitted:  false,
			Reason:    "insufficient_negatives",
			Candidate: candMetrics,
			Baseline:  baseMetrics,
		}
	}
	if candidate == nil {
		return RiskGateVerdict{
			Admitted:  false,
			Reason:    "candidate_unavailable",
			Candidate: candMetrics,
			Baseline:  baseMetrics,
		}
	}
	if candMetrics.AUC+1e-6 < baseMetrics.AUC {
		return RiskGateVerdict{
			Admitted:  false,
			Reason:    "auc_regression",
			Candidate: candMetrics,
			Baseline:  baseMetrics,
		}
	}
	if candMetrics.ScoreGap <= 0.05 || candMetrics.ScoreGap+1e-6 < baseMetrics.ScoreGap*0.9 {
		return RiskGateVerdict{
			Admitted:  false,
			Reason:    "insufficient_score_separation",
			Candidate: candMetrics,
			Baseline:  baseMetrics,
		}
	}
	return RiskGateVerdict{
		Admitted:  true,
		Reason:    "admitted",
		Candidate: candMetrics,
		Baseline:  baseMetrics,
	}
}

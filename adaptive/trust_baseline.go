package adaptive

import (
	"cmp"
	"container/list"
	"fmt"
	"math"
	"slices"
	"sync"
	"time"

	"github.com/yaklang/opentivec/infer"
)

// CurrentTrustBaselineSnapshotVersion is the schema version for TrustBaselineSnapshot JSON payloads.
const CurrentTrustBaselineSnapshotVersion = 1

const (
	defaultMaxBaselineEntities         = 65536
	defaultMaxEndpointsPerEntity       = 64
	defaultBaselineEntityTTL           = 30 * 24 * time.Hour
	defaultBaselineActiveDayHorizon    = 30
	defaultBaselineStabilityAlpha      = 0.15
	defaultBaselineErrorAlpha          = 0.15
	defaultBaselineFamiliarMinRequests = 5
)

// TrustBaselineConfig configures bounded-memory online tracking of per-entity
// behavioral baselines and endpoint familiarity profiles.
type TrustBaselineConfig struct {
	MaxEntities           int
	MaxEndpointsPerEntity int
	EntityTTL             time.Duration
	ActiveDayHorizon      int
	StabilityAlpha        float64
	ErrorAlpha            float64
	FamiliarMinRequests   uint64
	Now                   func() time.Time
}

// DefaultTrustBaselineConfig returns bounded, production-safe defaults for TrustBaselineTracker.
func DefaultTrustBaselineConfig() TrustBaselineConfig {
	return TrustBaselineConfig{
		MaxEntities:           defaultMaxBaselineEntities,
		MaxEndpointsPerEntity: defaultMaxEndpointsPerEntity,
		EntityTTL:             defaultBaselineEntityTTL,
		ActiveDayHorizon:      defaultBaselineActiveDayHorizon,
		StabilityAlpha:        defaultBaselineStabilityAlpha,
		ErrorAlpha:            defaultBaselineErrorAlpha,
		FamiliarMinRequests:   defaultBaselineFamiliarMinRequests,
		Now:                   time.Now,
	}
}

func (c TrustBaselineConfig) normalized() TrustBaselineConfig {
	if c.MaxEntities <= 0 {
		c.MaxEntities = defaultMaxBaselineEntities
	}
	if c.MaxEndpointsPerEntity <= 0 {
		c.MaxEndpointsPerEntity = defaultMaxEndpointsPerEntity
	}
	if c.EntityTTL <= 0 {
		c.EntityTTL = defaultBaselineEntityTTL
	}
	if c.ActiveDayHorizon <= 0 {
		c.ActiveDayHorizon = defaultBaselineActiveDayHorizon
	}
	if !isUnitFinite(c.StabilityAlpha) || c.StabilityAlpha == 0 {
		c.StabilityAlpha = defaultBaselineStabilityAlpha
	}
	if !isUnitFinite(c.ErrorAlpha) || c.ErrorAlpha == 0 {
		c.ErrorAlpha = defaultBaselineErrorAlpha
	}
	if c.FamiliarMinRequests == 0 {
		c.FamiliarMinRequests = defaultBaselineFamiliarMinRequests
	}
	if c.Now == nil {
		c.Now = time.Now
	}
	return c
}

// TrustObservation records one live request or security event for an entity.
// Zero BehaviorAnomaly represents normal, consistent behavior.
type TrustObservation struct {
	EntityKey               string
	Endpoint                string
	Time                    time.Time
	IsError                 bool
	BehaviorAnomaly         float64
	FingerprintDrift        bool
	CrossLayerContradiction bool
	ActiveBan               bool
	Signals                 []string
}

// EndpointBaselineSnapshot serializes one entity's per-endpoint baseline state.
type EndpointBaselineSnapshot struct {
	Endpoint   string    `json:"endpoint"`
	Requests   uint64    `json:"requests"`
	ActiveDays []int64   `json:"active_days,omitempty"`
	ErrorRate  float64   `json:"error_rate"`
	Stability  float64   `json:"stability"`
	FirstSeen  time.Time `json:"first_seen,omitzero"`
	LastSeen   time.Time `json:"last_seen,omitzero"`
}

// EntityBaselineSnapshot serializes one entity's longitudinal baseline state.
type EntityBaselineSnapshot struct {
	EntityKey         string                     `json:"entity_key"`
	FirstSeen         time.Time                  `json:"first_seen,omitzero"`
	LastSeen          time.Time                  `json:"last_seen,omitzero"`
	LastCleanAt       time.Time                  `json:"last_clean_at,omitzero"`
	LastDriftAt       time.Time                  `json:"last_drift_at,omitzero"`
	ActiveDays        []int64                    `json:"active_days,omitempty"`
	StableRequests    uint64                     `json:"stable_requests"`
	BehaviorStability float64                    `json:"behavior_stability"`
	Endpoints         []EndpointBaselineSnapshot `json:"endpoints,omitempty"`
}

// TrustBaselineSnapshot captures a JSON-serializable, LRU-ordered checkpoint of TrustBaselineTracker.
type TrustBaselineSnapshot struct {
	Version  int                      `json:"version"`
	SavedAt  time.Time                `json:"saved_at"`
	Entities []EntityBaselineSnapshot `json:"entities,omitempty"`
}

type endpointBaselineState struct {
	endpoint   string
	requests   uint64
	activeDays []int64
	errorRate  float64
	stability  float64
	firstSeen  time.Time
	lastSeen   time.Time
}

type entityBaselineNode struct {
	key               string
	firstSeen         time.Time
	lastSeen          time.Time
	lastCleanAt       time.Time
	lastDriftAt       time.Time
	activeDays        []int64
	stableRequests    uint64
	behaviorStability float64
	endpoints         map[string]*endpointBaselineState
}

// TrustBaselineTracker maintains bounded-memory, concurrency-safe longitudinal entity
// baselines and endpoint familiarity profiles for continuous trust evaluation.
type TrustBaselineTracker struct {
	mu       sync.RWMutex
	cfg      TrustBaselineConfig
	order    *list.List
	entities map[string]*list.Element
}

// NewTrustBaselineTracker constructs a bounded, thread-safe TrustBaselineTracker.
func NewTrustBaselineTracker(cfg TrustBaselineConfig) *TrustBaselineTracker {
	nc := cfg.normalized()
	return &TrustBaselineTracker{
		cfg:      nc,
		order:    list.New(),
		entities: make(map[string]*list.Element),
	}
}

// Observe ingests one request or security observation and updates the entity's
// longitudinal baseline and endpoint familiarity profile.
func (t *TrustBaselineTracker) Observe(obs TrustObservation) {
	if obs.EntityKey == "" {
		return
	}
	ts := obs.Time
	if ts.IsZero() {
		ts = t.cfg.Now()
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	node := t.getOrCreateLocked(obs.EntityKey, ts)
	if isAdverseObservation(obs) {
		t.applyAdverseLocked(node, obs.Endpoint, ts)
		return
	}

	anomaly := sanitizeAnomaly(obs.BehaviorAnomaly)
	sampleStab := 1.0 - anomaly
	if obs.IsError {
		sampleStab *= 0.25
	} else {
		node.stableRequests++
		node.activeDays = recordActiveDay(node.activeDays, utcDay(ts), t.cfg.ActiveDayHorizon)
		if ts.After(node.lastCleanAt) {
			node.lastCleanAt = ts
		}
	}
	node.behaviorStability = updateEWMA(node.behaviorStability, sampleStab, t.cfg.StabilityAlpha)

	if obs.Endpoint != "" {
		t.updateEndpointLocked(node, obs.Endpoint, ts, obs.IsError, sampleStab)
	}
}

// ResetDrift records an out-of-band fingerprint drift or cross-layer contradiction for
// entityKey, resetting its drift-free clock and behavioral stability.
func (t *TrustBaselineTracker) ResetDrift(entityKey string, at time.Time) {
	if entityKey == "" {
		return
	}
	if at.IsZero() {
		at = t.cfg.Now()
	}
	t.mu.Lock()
	defer t.mu.Unlock()

	elem, ok := t.entities[entityKey]
	if !ok {
		return
	}
	node := elem.Value.(*entityBaselineNode)
	if at.Sub(node.lastSeen) > t.cfg.EntityTTL {
		t.order.Remove(elem)
		delete(t.entities, entityKey)
		return
	}
	t.order.MoveToFront(elem)
	if at.After(node.lastSeen) {
		node.lastSeen = at
	}
	if at.After(node.lastDriftAt) {
		node.lastDriftAt = at
	}
	node.behaviorStability = 0
	for _, ep := range node.endpoints {
		ep.stability *= 0.25
	}
}

// Baseline returns a defensive snapshot of entityKey's infer.TrustBaseline as of now.
func (t *TrustBaselineTracker) Baseline(entityKey string, now time.Time) (infer.TrustBaseline, bool) {
	if entityKey == "" {
		return infer.TrustBaseline{}, false
	}
	if now.IsZero() {
		now = t.cfg.Now()
	}
	t.mu.RLock()
	defer t.mu.RUnlock()

	elem, ok := t.entities[entityKey]
	if !ok {
		return infer.TrustBaseline{}, false
	}
	node := elem.Value.(*entityBaselineNode)
	if now.Sub(node.lastSeen) > t.cfg.EntityTTL {
		return infer.TrustBaseline{}, false
	}
	return t.buildBaselineLocked(node, now), true
}

// EndpointFamiliarity returns a defensive snapshot of entityKey's familiarity on endpoint.
func (t *TrustBaselineTracker) EndpointFamiliarity(entityKey, endpoint string, now time.Time) (infer.EndpointFamiliarity, bool) {
	norm := infer.NormalizeEndpoint(endpoint)
	if entityKey == "" || norm == "" {
		return infer.EndpointFamiliarity{}, false
	}
	if now.IsZero() {
		now = t.cfg.Now()
	}
	t.mu.RLock()
	defer t.mu.RUnlock()

	elem, ok := t.entities[entityKey]
	if !ok {
		return infer.EndpointFamiliarity{}, false
	}
	node := elem.Value.(*entityBaselineNode)
	if now.Sub(node.lastSeen) > t.cfg.EntityTTL {
		return infer.EndpointFamiliarity{}, false
	}
	ep, ok := node.endpoints[norm]
	if !ok {
		return infer.EndpointFamiliarity{}, false
	}
	return buildEndpointFamiliarity(ep, utcDay(now), t.cfg.ActiveDayHorizon), true
}

// Assess hydrates in.Baseline and in.EndpointFamiliarity from the tracker's live state
// for entityKey and evaluates continuous trust via infer.AssessTrustWithConfig.
func (t *TrustBaselineTracker) Assess(entityKey string, in infer.TrustInput, cfg infer.TrustConfig, now time.Time) infer.TrustAssessment {
	if now.IsZero() {
		now = t.cfg.Now()
	}
	baseline, ok := t.Baseline(entityKey, now)
	if !ok {
		return infer.AssessTrustWithConfig(in, cfg)
	}
	in.Baseline = baseline
	if in.EndpointFamiliarity == nil && in.Endpoint != "" {
		norm := infer.NormalizeEndpoint(in.Endpoint)
		if ef, exists := baseline.TopEndpoints[norm]; exists {
			efCopy := ef
			in.EndpointFamiliarity = &efCopy
		}
	}
	return infer.AssessTrustWithConfig(in, cfg)
}

// Compact evicts all entities inactive longer than EntityTTL relative to now and returns
// the number of removed entities.
func (t *TrustBaselineTracker) Compact(now time.Time) int {
	if now.IsZero() {
		now = t.cfg.Now()
	}
	t.mu.Lock()
	defer t.mu.Unlock()

	removed := 0
	for e := t.order.Back(); e != nil; {
		prev := e.Prev()
		node := e.Value.(*entityBaselineNode)
		if now.Sub(node.lastSeen) > t.cfg.EntityTTL {
			t.order.Remove(e)
			delete(t.entities, node.key)
			removed++
		}
		e = prev
	}
	return removed
}

// Len returns the number of entities currently tracked in memory.
func (t *TrustBaselineTracker) Len() int {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return len(t.entities)
}

// Snapshot exports a JSON-serializable, LRU-ordered checkpoint of all tracked entities.
func (t *TrustBaselineTracker) Snapshot() TrustBaselineSnapshot {
	t.mu.RLock()
	defer t.mu.RUnlock()

	entities := make([]EntityBaselineSnapshot, 0, t.order.Len())
	for e := t.order.Back(); e != nil; e = e.Prev() {
		node := e.Value.(*entityBaselineNode)
		entities = append(entities, snapshotEntityNode(node))
	}
	return TrustBaselineSnapshot{
		Version:  CurrentTrustBaselineSnapshotVersion,
		SavedAt:  t.cfg.Now(),
		Entities: entities,
	}
}

// Restore replaces the tracker's in-memory state from snap while enforcing configured bounds.
func (t *TrustBaselineTracker) Restore(snap TrustBaselineSnapshot) error {
	if snap.Version != CurrentTrustBaselineSnapshotVersion {
		return fmt.Errorf("adaptive: unsupported trust baseline snapshot version %d", snap.Version)
	}
	t.mu.Lock()
	defer t.mu.Unlock()

	t.order.Init()
	clear(t.entities)
	for _, es := range snap.Entities {
		if es.EntityKey == "" {
			continue
		}
		node := restoreEntityNode(es, t.cfg)
		if existing, dup := t.entities[node.key]; dup {
			t.order.Remove(existing)
			delete(t.entities, node.key)
		}
		t.evictEntityIfFullLocked()
		t.entities[node.key] = t.order.PushFront(node)
	}
	return nil
}

func (t *TrustBaselineTracker) getOrCreateLocked(key string, ts time.Time) *entityBaselineNode {
	if elem, ok := t.entities[key]; ok {
		node := elem.Value.(*entityBaselineNode)
		t.order.MoveToFront(elem)
		if ts.Sub(node.lastSeen) > t.cfg.EntityTTL {
			resetEntityNode(node, ts)
			return node
		}
		if node.firstSeen.IsZero() || ts.Before(node.firstSeen) {
			node.firstSeen = ts
		}
		if ts.After(node.lastSeen) {
			node.lastSeen = ts
		}
		return node
	}
	t.evictEntityIfFullLocked()
	node := &entityBaselineNode{
		key:       key,
		firstSeen: ts,
		lastSeen:  ts,
		endpoints: make(map[string]*endpointBaselineState),
	}
	t.entities[key] = t.order.PushFront(node)
	return node
}

func (t *TrustBaselineTracker) evictEntityIfFullLocked() {
	for t.order.Len() >= t.cfg.MaxEntities {
		back := t.order.Back()
		if back == nil {
			return
		}
		old := back.Value.(*entityBaselineNode)
		t.order.Remove(back)
		delete(t.entities, old.key)
	}
}

func (t *TrustBaselineTracker) applyAdverseLocked(node *entityBaselineNode, endpoint string, ts time.Time) {
	if ts.After(node.lastDriftAt) {
		node.lastDriftAt = ts
	}
	node.behaviorStability = 0
	for _, ep := range node.endpoints {
		ep.stability *= 0.25
	}
	norm := infer.NormalizeEndpoint(endpoint)
	if norm == "" {
		return
	}
	if ep, ok := node.endpoints[norm]; ok {
		ep.errorRate = updateEWMA(ep.errorRate, 1.0, t.cfg.ErrorAlpha)
		if ts.After(ep.lastSeen) {
			ep.lastSeen = ts
		}
	}
}

func (t *TrustBaselineTracker) updateEndpointLocked(node *entityBaselineNode, rawEndpoint string, ts time.Time, isError bool, sampleStab float64) {
	norm := infer.NormalizeEndpoint(rawEndpoint)
	if norm == "" {
		return
	}
	ep, ok := node.endpoints[norm]
	if !ok {
		t.evictEndpointIfFullLocked(node)
		ep = &endpointBaselineState{
			endpoint:  norm,
			firstSeen: ts,
			lastSeen:  ts,
		}
		node.endpoints[norm] = ep
	}
	if ts.Before(ep.firstSeen) {
		ep.firstSeen = ts
	}
	if ts.After(ep.lastSeen) {
		ep.lastSeen = ts
	}
	errSample := 0.0
	if isError {
		errSample = 1.0
	}
	ep.errorRate = updateEWMA(ep.errorRate, errSample, t.cfg.ErrorAlpha)
	ep.stability = updateEWMA(ep.stability, sampleStab, t.cfg.StabilityAlpha)
	if !isError {
		ep.requests++
		ep.activeDays = recordActiveDay(ep.activeDays, utcDay(ts), t.cfg.ActiveDayHorizon)
	}
}

func (t *TrustBaselineTracker) evictEndpointIfFullLocked(node *entityBaselineNode) {
	if len(node.endpoints) < t.cfg.MaxEndpointsPerEntity {
		return
	}
	if victimKey, _ := findEvictEndpoint(node.endpoints); victimKey != "" {
		delete(node.endpoints, victimKey)
	}
}

func findEvictEndpoint(endpoints map[string]*endpointBaselineState) (string, *endpointBaselineState) {
	var victimKey string
	var victim *endpointBaselineState
	for k, ep := range endpoints {
		if victim == nil || endpointEvictBefore(ep, k, victim, victimKey) {
			victimKey = k
			victim = ep
		}
	}
	return victimKey, victim
}

func insertEndpointBounded(endpoints map[string]*endpointBaselineState, key string, state *endpointBaselineState, limit int) {
	if existing, ok := endpoints[key]; ok {
		if !endpointEvictBefore(state, key, existing, key) {
			endpoints[key] = state
		}
		return
	}
	if len(endpoints) < limit {
		endpoints[key] = state
		return
	}
	victimKey, victim := findEvictEndpoint(endpoints)
	if victim != nil && endpointEvictBefore(victim, victimKey, state, key) {
		delete(endpoints, victimKey)
		endpoints[key] = state
	}
}

func endpointEvictBefore(a *endpointBaselineState, ka string, b *endpointBaselineState, kb string) bool {
	if !a.lastSeen.Equal(b.lastSeen) {
		return a.lastSeen.Before(b.lastSeen)
	}
	if a.requests != b.requests {
		return a.requests < b.requests
	}
	return ka < kb
}

func (t *TrustBaselineTracker) buildBaselineLocked(node *entityBaselineNode, now time.Time) infer.TrustBaseline {
	nowDay := utcDay(now)
	top := make(map[string]infer.EndpointFamiliarity, len(node.endpoints))
	known := 0
	for k, ep := range node.endpoints {
		fam := buildEndpointFamiliarity(ep, nowDay, t.cfg.ActiveDayHorizon)
		top[k] = fam
		if ep.requests >= t.cfg.FamiliarMinRequests {
			known++
		}
	}
	return infer.TrustBaseline{
		ActiveDays:        countRecentDays(node.activeDays, nowDay, t.cfg.ActiveDayHorizon),
		StableRequests:    node.stableRequests,
		DriftFreeDuration: computeDriftFreeDuration(node, now),
		BehaviorStability: node.behaviorStability,
		KnownEndpoints:    known,
		TopEndpoints:      top,
	}
}

func buildEndpointFamiliarity(ep *endpointBaselineState, nowDay int64, horizon int) infer.EndpointFamiliarity {
	var span time.Duration
	if !ep.firstSeen.IsZero() && ep.lastSeen.After(ep.firstSeen) {
		span = ep.lastSeen.Sub(ep.firstSeen)
	}
	return infer.EndpointFamiliarity{
		Endpoint:          ep.endpoint,
		RequestCount:      ep.requests,
		ActiveDays:        countRecentDays(ep.activeDays, nowDay, horizon),
		ErrorRate:         ep.errorRate,
		BehaviorStability: ep.stability,
		FirstSeenAt:       ep.firstSeen,
		LastSeenAt:        ep.lastSeen,
		Span:              span,
	}
}

func computeDriftFreeDuration(node *entityBaselineNode, now time.Time) time.Duration {
	if node.stableRequests == 0 || node.lastCleanAt.IsZero() {
		return 0
	}
	anchor := node.firstSeen
	if !node.lastDriftAt.IsZero() {
		if !node.lastCleanAt.After(node.lastDriftAt) {
			return 0
		}
		if node.lastDriftAt.After(anchor) {
			anchor = node.lastDriftAt
		}
	}
	if anchor.IsZero() || !now.After(anchor) {
		return 0
	}
	return now.Sub(anchor)
}

func snapshotEntityNode(node *entityBaselineNode) EntityBaselineSnapshot {
	eps := make([]EndpointBaselineSnapshot, 0, len(node.endpoints))
	for _, ep := range node.endpoints {
		eps = append(eps, EndpointBaselineSnapshot{
			Endpoint:   ep.endpoint,
			Requests:   ep.requests,
			ActiveDays: slices.Clone(ep.activeDays),
			ErrorRate:  ep.errorRate,
			Stability:  ep.stability,
			FirstSeen:  ep.firstSeen,
			LastSeen:   ep.lastSeen,
		})
	}
	slices.SortFunc(eps, func(a, b EndpointBaselineSnapshot) int {
		return cmp.Compare(a.Endpoint, b.Endpoint)
	})
	return EntityBaselineSnapshot{
		EntityKey:         node.key,
		FirstSeen:         node.firstSeen,
		LastSeen:          node.lastSeen,
		LastCleanAt:       node.lastCleanAt,
		LastDriftAt:       node.lastDriftAt,
		ActiveDays:        slices.Clone(node.activeDays),
		StableRequests:    node.stableRequests,
		BehaviorStability: node.behaviorStability,
		Endpoints:         eps,
	}
}

func restoreEntityNode(es EntityBaselineSnapshot, cfg TrustBaselineConfig) *entityBaselineNode {
	node := &entityBaselineNode{
		key:               es.EntityKey,
		firstSeen:         es.FirstSeen,
		lastSeen:          es.LastSeen,
		lastCleanAt:       es.LastCleanAt,
		lastDriftAt:       es.LastDriftAt,
		activeDays:        normalizeDays(es.ActiveDays, cfg.ActiveDayHorizon),
		stableRequests:    es.StableRequests,
		behaviorStability: clampUnit(es.BehaviorStability),
		endpoints:         make(map[string]*endpointBaselineState, min(len(es.Endpoints), cfg.MaxEndpointsPerEntity)),
	}
	for _, ep := range es.Endpoints {
		norm := infer.NormalizeEndpoint(ep.Endpoint)
		if norm == "" {
			continue
		}
		state := &endpointBaselineState{
			endpoint:   norm,
			requests:   ep.Requests,
			activeDays: normalizeDays(ep.ActiveDays, cfg.ActiveDayHorizon),
			errorRate:  clampUnit(ep.ErrorRate),
			stability:  clampUnit(ep.Stability),
			firstSeen:  ep.FirstSeen,
			lastSeen:   ep.LastSeen,
		}
		insertEndpointBounded(node.endpoints, norm, state, cfg.MaxEndpointsPerEntity)
	}
	return node
}

func resetEntityNode(node *entityBaselineNode, ts time.Time) {
	node.firstSeen = ts
	node.lastSeen = ts
	node.lastCleanAt = time.Time{}
	node.lastDriftAt = time.Time{}
	node.activeDays = nil
	node.stableRequests = 0
	node.behaviorStability = 0
	clear(node.endpoints)
}

func isAdverseObservation(obs TrustObservation) bool {
	if obs.FingerprintDrift || obs.CrossLayerContradiction || obs.ActiveBan {
		return true
	}
	for _, sig := range obs.Signals {
		if infer.ClassifyTrustSignal(sig) != infer.TrustSignalNone {
			return true
		}
	}
	return false
}

func utcDay(ts time.Time) int64 {
	return ts.UTC().Unix() / 86400
}

func recordActiveDay(days []int64, day int64, horizon int) []int64 {
	idx, found := slices.BinarySearch(days, day)
	if !found {
		days = slices.Insert(days, idx, day)
	}
	if len(days) == 0 {
		return days
	}
	cutoff := days[len(days)-1] - int64(horizon) + 1
	return pruneDaysBefore(days, cutoff)
}

func normalizeDays(days []int64, horizon int) []int64 {
	if len(days) == 0 {
		return nil
	}
	out := slices.Clone(days)
	slices.Sort(out)
	out = slices.Compact(out)
	cutoff := out[len(out)-1] - int64(horizon) + 1
	out = pruneDaysBefore(out, cutoff)
	if cap(out) > len(out) {
		return slices.Clone(out)
	}
	return out
}

func pruneDaysBefore(days []int64, cutoff int64) []int64 {
	drop := 0
	for drop < len(days) && days[drop] < cutoff {
		drop++
	}
	if drop == 0 {
		return days
	}
	return slices.Clone(days[drop:])
}

func countRecentDays(days []int64, nowDay int64, horizon int) int {
	if len(days) == 0 {
		return 0
	}
	cutoff := nowDay - int64(horizon) + 1
	count := 0
	for _, d := range days {
		if d >= cutoff && d <= nowDay {
			count++
		}
	}
	return count
}

func updateEWMA(prev, sample, alpha float64) float64 {
	return clampUnit(prev*(1-alpha) + sample*alpha)
}

func sanitizeAnomaly(v float64) float64 {
	if math.IsNaN(v) || math.IsInf(v, 1) {
		return 1.0
	}
	return clampUnit(v)
}

func clampUnit(v float64) float64 {
	if math.IsNaN(v) || v < 0 {
		return 0
	}
	if v > 1 {
		return 1
	}
	return v
}

func isUnitFinite(v float64) bool {
	return !math.IsNaN(v) && !math.IsInf(v, 0) && v >= 0 && v <= 1
}

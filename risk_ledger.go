package opentivec

import (
	"crypto/sha256"
	"encoding/hex"
	"maps"
	"math"
	"sync"
	"time"
)

const (
	defaultRiskMaxScore           = 100.0
	defaultRiskHalfLife           = 15 * time.Minute
	defaultRiskDedupWindow        = 5 * time.Minute
	defaultRiskMaxShapesPerEntity = 64
	defaultRiskMaxEntities        = 16384
	defaultRiskFreezeThreshold    = 100.0
	defaultRiskFreezeDuration     = 10 * time.Minute
	riskDecayZeroFloor            = 1e-6

	// DisableAutoFreeze disables automatic freeze windows when assigned to RiskLedgerConfig.FreezeDuration.
	DisableAutoFreeze time.Duration = -1
)

// RiskLedgerConfig configures exponential decay, shape deduplication,
// bounded capacity, and freeze windows for RiskLedger and its pure transitions.
type RiskLedgerConfig struct {
	// MaxScore caps an entity's accumulated risk score. Defaults to 100.
	MaxScore float64
	// HalfLife controls exponential score decay: score(t) = score0 * 2^(-elapsed / HalfLife).
	// Defaults to 15m.
	HalfLife time.Duration
	// DedupWindow is the sliding window within which repeated identical shapes refresh
	// their timestamp without re-adding risk score. Defaults to 5m.
	DedupWindow time.Duration
	// MaxShapesPerEntity bounds per-entity deduplication entries. Defaults to 64.
	MaxShapesPerEntity int
	// MaxEntities bounds total tracked entities in RiskLedger. Defaults to 16384.
	MaxEntities int
	// FreezeThreshold triggers a freeze window once accumulated score reaches it.
	// Defaults to MaxScore when <= 0 and FreezeDuration > 0.
	FreezeThreshold float64
	// FreezeDuration is the default freeze duration applied when FreezeThreshold is reached.
	// Set to a negative value to disable automatic freezing. Defaults to 10m when 0.
	FreezeDuration time.Duration
}

// DefaultRiskLedgerConfig returns production defaults for entity risk tracking.
func DefaultRiskLedgerConfig() RiskLedgerConfig {
	return RiskLedgerConfig{
		MaxScore:           defaultRiskMaxScore,
		HalfLife:           defaultRiskHalfLife,
		DedupWindow:        defaultRiskDedupWindow,
		MaxShapesPerEntity: defaultRiskMaxShapesPerEntity,
		MaxEntities:        defaultRiskMaxEntities,
		FreezeThreshold:    defaultRiskFreezeThreshold,
		FreezeDuration:     defaultRiskFreezeDuration,
	}
}

func (c RiskLedgerConfig) normalized() RiskLedgerConfig {
	if c.MaxScore <= 0 || math.IsNaN(c.MaxScore) || math.IsInf(c.MaxScore, 0) {
		c.MaxScore = defaultRiskMaxScore
	}
	if c.HalfLife <= 0 {
		c.HalfLife = defaultRiskHalfLife
	}
	if c.DedupWindow <= 0 {
		c.DedupWindow = defaultRiskDedupWindow
	}
	if c.MaxShapesPerEntity <= 0 {
		c.MaxShapesPerEntity = defaultRiskMaxShapesPerEntity
	}
	if c.MaxEntities <= 0 {
		c.MaxEntities = defaultRiskMaxEntities
	}
	if c.FreezeDuration == 0 {
		c.FreezeDuration = defaultRiskFreezeDuration
	} else if c.FreezeDuration < 0 {
		c.FreezeDuration = DisableAutoFreeze
	}
	if c.FreezeThreshold <= 0 || math.IsNaN(c.FreezeThreshold) || math.IsInf(c.FreezeThreshold, 0) {
		c.FreezeThreshold = c.MaxScore
	}
	if c.FreezeThreshold > c.MaxScore {
		c.FreezeThreshold = c.MaxScore
	}
	return c
}

// RiskEvent represents one risk-bearing observation attributed to an entity.
type RiskEvent struct {
	// Shape identifies the canonical request/rule shape (e.g. from ShapeDigest).
	// Repeated events with the same Shape inside DedupWindow refresh the shape timestamp
	// without re-adding Delta. Leave empty to always accumulate.
	Shape string
	// Delta is the positive risk score increment contributed by this event.
	Delta float64
	// Certainty classifies detection conclusiveness. EvidenceCertain events bypass
	// shape deduplication so repeated unambiguous exploit attempts escalate rapidly.
	Certainty EvidenceCertainty
	// BypassDedup forces accumulation even when Shape was seen within DedupWindow.
	BypassDedup bool
	// FreezeDuration optionally overrides the ledger's default freeze duration if triggered.
	FreezeDuration time.Duration
}

// RiskState is the serializable, per-entity ledger state used by pure transition functions.
type RiskState struct {
	Score       float64              `json:"score"`
	UpdatedAt   time.Time            `json:"updated_at"`
	FreezeUntil time.Time            `json:"freeze_until,omitempty"`
	Shapes      map[string]time.Time `json:"shapes,omitempty"`
}

// Clone returns a deep copy of RiskState so callers cannot alias the Shapes map.
func (s RiskState) Clone() RiskState {
	s.Shapes = maps.Clone(s.Shapes)
	return s
}

// RiskSnapshot is a point-in-time read view of an entity's decayed risk and freeze status.
type RiskSnapshot struct {
	Score          float64       `json:"score"`
	Frozen         bool          `json:"frozen"`
	FreezeUntil    time.Time     `json:"freeze_until,omitempty"`
	FreezeLeft     time.Duration `json:"freeze_left,omitempty"`
	ActiveShapes   int           `json:"active_shapes"`
	LastObservedAt time.Time     `json:"last_observed_at,omitempty"`
}

// RiskOutcome describes the result of applying a single RiskEvent.
type RiskOutcome struct {
	RiskSnapshot
	PriorScore    float64 `json:"prior_score"`
	AddedDelta    float64 `json:"added_delta"`
	Deduplicated  bool    `json:"deduplicated"`
	FreezeChanged bool    `json:"freeze_changed"`
}

// ShapeDigest produces a compact, deterministic 24-hex-character digest for a
// canonical event shape (e.g. route template, rule ID, normalized payload signature).
func ShapeDigest(parts ...string) string {
	h := sha256.New()
	for i, part := range parts {
		if i > 0 {
			_, _ = h.Write([]byte{0})
		}
		_, _ = h.Write([]byte(part))
	}
	return hex.EncodeToString(h.Sum(nil))[:24]
}

// DecayRiskScore applies pure exponential decay with the given half-life.
// Non-positive elapsed durations leave score unchanged; tiny tails snap to zero.
func DecayRiskScore(score float64, elapsed, halfLife time.Duration) float64 {
	if score <= 0 || math.IsNaN(score) || math.IsInf(score, 0) {
		return 0
	}
	if elapsed <= 0 || halfLife <= 0 {
		return score
	}
	decayed := score * math.Exp2(-float64(elapsed)/float64(halfLife))
	if decayed < riskDecayZeroFloor {
		return 0
	}
	return decayed
}

// EvaluateRiskState computes a point-in-time RiskSnapshot without mutating state.
func EvaluateRiskState(state RiskState, now time.Time, cfg RiskLedgerConfig) RiskSnapshot {
	cfg = cfg.normalized()
	score := decayedStateScore(state, now, cfg)
	frozen := !state.FreezeUntil.IsZero() && now.Before(state.FreezeUntil)
	var freezeLeft time.Duration
	var freezeUntil time.Time
	if frozen {
		freezeUntil = state.FreezeUntil
		freezeLeft = state.FreezeUntil.Sub(now)
	}
	activeShapes := 0
	for _, seenAt := range state.Shapes {
		if isShapeActive(seenAt, now, cfg.DedupWindow) {
			activeShapes++
		}
	}
	return RiskSnapshot{
		Score:          roundRiskScore(score),
		Frozen:         frozen,
		FreezeUntil:    freezeUntil,
		FreezeLeft:     freezeLeft,
		ActiveShapes:   activeShapes,
		LastObservedAt: state.UpdatedAt,
	}
}

// ApplyRiskEvent is a pure state transition that decays state to now, applies bounded
// same-shape deduplication, accumulates risk score, and updates FreezeUntil when needed.
// The input state is never modified.
func ApplyRiskEvent(state RiskState, ev RiskEvent, now time.Time, cfg RiskLedgerConfig) (RiskState, RiskOutcome) {
	cfg = cfg.normalized()
	effectiveNow := now
	if !state.UpdatedAt.IsZero() && effectiveNow.Before(state.UpdatedAt) {
		effectiveNow = state.UpdatedAt
	}

	prior := decayedStateScore(state, effectiveNow, cfg)
	shapes := pruneShapes(state.Shapes, effectiveNow, cfg.DedupWindow)
	score := prior
	deduped := false
	added := 0.0

	if isValidPositiveDelta(ev.Delta) {
		bypass := ev.Shape == "" || ev.BypassDedup || ev.Certainty == EvidenceCertain
		_, exists := shapes[ev.Shape]
		deduped = !bypass && exists
		if ev.Shape != "" {
			shapes = upsertShape(shapes, ev.Shape, effectiveNow, cfg.MaxShapesPerEntity)
		}
		if !deduped {
			score = math.Min(cfg.MaxScore, prior+ev.Delta)
			added = math.Max(0, score-prior)
		}
	}

	freezeUntil, freezeChanged := resolveFreezeWindow(state.FreezeUntil, score, deduped, ev, effectiveNow, cfg)
	next := RiskState{
		Score:       score,
		UpdatedAt:   effectiveNow,
		FreezeUntil: freezeUntil,
		Shapes:      shapes,
	}
	snap := EvaluateRiskState(next, effectiveNow, cfg)
	return next, RiskOutcome{
		RiskSnapshot:  snap,
		PriorScore:    roundRiskScore(prior),
		AddedDelta:    roundRiskScore(added),
		Deduplicated:  deduped,
		FreezeChanged: freezeChanged,
	}
}

// RecoverRiskState gracefully lifts any active freeze window on state and scales
// the decayed risk score by retention (clamped to [0, 1]; 0 resets score to zero).
func RecoverRiskState(state RiskState, retention float64, now time.Time, cfg RiskLedgerConfig) RiskState {
	cfg = cfg.normalized()
	if math.IsNaN(retention) || retention < 0 {
		retention = 0
	}
	if retention > 1 {
		retention = 1
	}
	effectiveNow := now
	if !state.UpdatedAt.IsZero() && effectiveNow.Before(state.UpdatedAt) {
		effectiveNow = state.UpdatedAt
	}
	decayed := decayedStateScore(state, effectiveNow, cfg) * retention
	if decayed < riskDecayZeroFloor {
		decayed = 0
	}
	return RiskState{
		Score:       decayed,
		UpdatedAt:   effectiveNow,
		FreezeUntil: time.Time{},
		Shapes:      pruneShapes(state.Shapes, effectiveNow, cfg.DedupWindow),
	}
}

func decayedStateScore(state RiskState, now time.Time, cfg RiskLedgerConfig) float64 {
	if state.Score <= 0 {
		return 0
	}
	if state.UpdatedAt.IsZero() {
		return math.Min(cfg.MaxScore, state.Score)
	}
	return math.Min(cfg.MaxScore, DecayRiskScore(state.Score, now.Sub(state.UpdatedAt), cfg.HalfLife))
}

func isValidPositiveDelta(d float64) bool {
	return d > 0 && !math.IsNaN(d) && !math.IsInf(d, 0)
}

func isShapeActive(seenAt, now time.Time, window time.Duration) bool {
	if seenAt.IsZero() {
		return false
	}
	return now.Sub(seenAt) < window
}

func pruneShapes(src map[string]time.Time, now time.Time, window time.Duration) map[string]time.Time {
	if len(src) == 0 {
		return nil
	}
	var out map[string]time.Time
	for k, seenAt := range src {
		if !isShapeActive(seenAt, now, window) {
			continue
		}
		if out == nil {
			out = make(map[string]time.Time, len(src))
		}
		out[k] = seenAt
	}
	return out
}

func upsertShape(shapes map[string]time.Time, shape string, now time.Time, limit int) map[string]time.Time {
	if shapes == nil {
		shapes = make(map[string]time.Time, 1)
	}
	if _, exists := shapes[shape]; !exists && len(shapes) >= limit {
		evictOldestShape(shapes)
	}
	shapes[shape] = now
	return shapes
}

func evictOldestShape(shapes map[string]time.Time) {
	var oldestKey string
	var oldestTime time.Time
	first := true
	for k, ts := range shapes {
		if first || ts.Before(oldestTime) {
			oldestKey = k
			oldestTime = ts
			first = false
		}
	}
	if !first {
		delete(shapes, oldestKey)
	}
}

func resolveFreezeWindow(current time.Time, score float64, deduped bool, ev RiskEvent, now time.Time, cfg RiskLedgerConfig) (time.Time, bool) {
	freezeUntil := current
	if !freezeUntil.IsZero() && !now.Before(freezeUntil) {
		freezeUntil = time.Time{}
	}
	if deduped || score < cfg.FreezeThreshold {
		return freezeUntil, false
	}
	dur := cfg.FreezeDuration
	if ev.FreezeDuration > 0 {
		dur = ev.FreezeDuration
	} else if ev.FreezeDuration < 0 {
		dur = 0
	}
	if dur <= 0 {
		return freezeUntil, false
	}
	candidate := now.Add(dur)
	if candidate.After(freezeUntil) {
		return candidate, true
	}
	return freezeUntil, false
}

func roundRiskScore(v float64) float64 {
	if v < riskDecayZeroFloor {
		return 0
	}
	return math.Round(v*1000) / 1000
}

// RiskLedger is a concurrency-safe, bounded in-memory ledger that tracks decaying
// entity risk scores, same-shape deduplication windows, and freeze windows.
type RiskLedger struct {
	cfg     RiskLedgerConfig
	mu      sync.RWMutex
	entries map[string]RiskState
}

// NewRiskLedger creates a RiskLedger configured by cfg (zero fields use defaults).
func NewRiskLedger(cfg RiskLedgerConfig) *RiskLedger {
	return &RiskLedger{
		cfg:     cfg.normalized(),
		entries: make(map[string]RiskState),
	}
}

// Config returns the normalized RiskLedgerConfig in use.
func (l *RiskLedger) Config() RiskLedgerConfig {
	return l.cfg
}

// Record applies ev to entityKey at now and returns the resulting RiskOutcome.
// Empty entityKey is a no-op returning the zero outcome.
// When the ledger is at MaxEntities capacity after pruning stale entries, unfrozen entries are
// evicted oldest-first; if every slot holds an active freeze, unfrozen newcomers are not stored
// (protecting active freezes from eviction floods) while a newly frozen newcomer evicts the
// active freeze that expires soonest.
func (l *RiskLedger) Record(entityKey string, ev RiskEvent, now time.Time) RiskOutcome {
	if entityKey == "" {
		return RiskOutcome{}
	}
	l.mu.Lock()
	defer l.mu.Unlock()

	state, exists := l.entries[entityKey]
	next, out := ApplyRiskEvent(state, ev, now, l.cfg)
	if !exists && len(l.entries) >= l.cfg.MaxEntities {
		l.pruneLocked(now)
		if len(l.entries) >= l.cfg.MaxEntities && !l.evictOneLocked(now, out.Frozen) {
			return out
		}
	}
	l.entries[entityKey] = next
	return out
}

// Inspect returns the current decayed RiskSnapshot for entityKey without mutating the ledger.
func (l *RiskLedger) Inspect(entityKey string, now time.Time) RiskSnapshot {
	if entityKey == "" {
		return RiskSnapshot{}
	}
	l.mu.RLock()
	state, ok := l.entries[entityKey]
	if !ok {
		l.mu.RUnlock()
		return RiskSnapshot{}
	}
	snap := EvaluateRiskState(state, now, l.cfg)
	l.mu.RUnlock()
	return snap
}

// Freeze sets or extends an entity's freeze window to at least until.
// When the ledger is saturated with active freezes, the soonest-expiring active freeze is evicted.
func (l *RiskLedger) Freeze(entityKey string, until, now time.Time) RiskSnapshot {
	if entityKey == "" || !until.After(now) {
		return l.Inspect(entityKey, now)
	}
	l.mu.Lock()
	defer l.mu.Unlock()

	state, exists := l.entries[entityKey]
	if !exists && len(l.entries) >= l.cfg.MaxEntities {
		l.pruneLocked(now)
		if len(l.entries) >= l.cfg.MaxEntities {
			l.evictOneLocked(now, true)
		}
	}
	state.Score = decayedStateScore(state, now, l.cfg)
	if state.UpdatedAt.IsZero() || now.After(state.UpdatedAt) {
		state.UpdatedAt = now
	}
	if until.After(state.FreezeUntil) {
		state.FreezeUntil = until
	}
	state.Shapes = pruneShapes(state.Shapes, now, l.cfg.DedupWindow)
	l.entries[entityKey] = state
	return EvaluateRiskState(state, now, l.cfg)
}

// Recover gracefully lifts an entity's freeze window and scales its current decayed score
// by retention (clamped to [0, 1]).
func (l *RiskLedger) Recover(entityKey string, retention float64, now time.Time) RiskSnapshot {
	if entityKey == "" {
		return RiskSnapshot{}
	}
	l.mu.Lock()
	defer l.mu.Unlock()

	state, ok := l.entries[entityKey]
	if !ok {
		return RiskSnapshot{}
	}
	next := RecoverRiskState(state, retention, now, l.cfg)
	l.entries[entityKey] = next
	return EvaluateRiskState(next, now, l.cfg)
}

// Delete removes entityKey from the ledger.
func (l *RiskLedger) Delete(entityKey string) {
	if entityKey == "" {
		return
	}
	l.mu.Lock()
	delete(l.entries, entityKey)
	l.mu.Unlock()
}

// Prune deletes entries that have fully decayed to zero, are not frozen, and hold no active shapes.
// Returns the number of removed entities.
func (l *RiskLedger) Prune(now time.Time) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.pruneLocked(now)
}

// Len returns the number of currently tracked entities in the ledger.
func (l *RiskLedger) Len() int {
	l.mu.RLock()
	n := len(l.entries)
	l.mu.RUnlock()
	return n
}

func (l *RiskLedger) pruneLocked(now time.Time) int {
	removed := 0
	for k, state := range l.entries {
		snap := EvaluateRiskState(state, now, l.cfg)
		if snap.Score == 0 && !snap.Frozen && snap.ActiveShapes == 0 {
			delete(l.entries, k)
			removed++
		}
	}
	return removed
}

func (l *RiskLedger) evictOneLocked(now time.Time, allowEvictFrozen bool) bool {
	if victim := l.oldestUnfrozenLocked(now); victim != "" {
		delete(l.entries, victim)
		return true
	}
	if !allowEvictFrozen {
		return false
	}
	if victim := l.soonestExpiringFrozenLocked(); victim != "" {
		delete(l.entries, victim)
		return true
	}
	return false
}

func (l *RiskLedger) oldestUnfrozenLocked(now time.Time) string {
	var victim string
	var victimTime time.Time
	for k, state := range l.entries {
		if !state.FreezeUntil.IsZero() && now.Before(state.FreezeUntil) {
			continue
		}
		if victim == "" || state.UpdatedAt.Before(victimTime) {
			victim = k
			victimTime = state.UpdatedAt
		}
	}
	return victim
}

func (l *RiskLedger) soonestExpiringFrozenLocked() string {
	var victim string
	var earliestFreeze time.Time
	for k, state := range l.entries {
		if victim == "" || state.FreezeUntil.Before(earliestFreeze) {
			victim = k
			earliestFreeze = state.FreezeUntil
		}
	}
	return victim
}

package opentivec

import (
	"context"
	"errors"
	"maps"
	"net/http"
	"slices"
	"time"

	"github.com/yaklang/opentivec/fingerprint"
	"github.com/yaklang/opentivec/infer"
	"github.com/yaklang/opentivec/telemetry"
)

const maxModelHistory = 16

var (
	// ErrIncompatibleProfile indicates that a candidate Matcher modifies the engine's frozen base Profile.
	ErrIncompatibleProfile = errors.New("opentivec: matcher profile conflicts with frozen engine base profile")
	// ErrModelBlocked indicates that a candidate model digest was blocked after a rollback.
	ErrModelBlocked = errors.New("opentivec: model parameter digest is blocked after rollback")
	// ErrModelPrecondition indicates that the active model changed while a concurrent update was in flight.
	ErrModelPrecondition = errors.New("opentivec: active model changed during concurrent update")
	// ErrNoModelHistory indicates that no previous model snapshot exists for rollback.
	ErrNoModelHistory = errors.New("opentivec: no previous model snapshot available for rollback")
)

type modelSnapshotKey struct{}

type telemetrySinkEntry struct {
	id   uint64
	sink telemetry.Sink
}

func cloneFingerprintProfile(p *fingerprint.Profile) *fingerprint.Profile {
	if p == nil {
		return nil
	}
	cp := *p
	if p.Weights != nil {
		cp.Weights = make(map[string]int, len(p.Weights))
		for k, v := range p.Weights {
			cp.Weights[k] = v
		}
	}
	return &cp
}

func normalizeEngineProfile(p *fingerprint.Profile) *fingerprint.Profile {
	return infer.NormalizeProfile(p)
}

// ModelSnapshot is an immutable, point-in-time bundle of read-only inference models owned by Engine.
type ModelSnapshot struct {
	Generation       uint64
	UpdatedAt        time.Time
	Matcher          *infer.Matcher
	MatcherDigest    string
	RiskScorer       *infer.RiskScorer
	RiskDigest       string
	Classifier       *infer.Classifier
	ClassifierDigest string
	baseProfile      *fingerprint.Profile
}

// FingerprintMatcher returns the single authoritative fingerprint.Matcher bound to this snapshot.
// When Matcher is nil (cold-start), a defensive deep copy of the engine's frozen base Profile is returned.
func (s ModelSnapshot) FingerprintMatcher() fingerprint.Matcher {
	if s.Matcher != nil {
		return s.Matcher
	}
	return cloneFingerprintProfile(s.baseProfile)
}

// WithModelSnapshot pins snap onto ctx so multiple Engine calls within one logical operation
// execute against the exact same model snapshot version.
func WithModelSnapshot(ctx context.Context, snap ModelSnapshot) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	cp := snap
	return context.WithValue(ctx, modelSnapshotKey{}, &cp)
}

// ModelSnapshotFromContext returns the ModelSnapshot pinned onto ctx, if any.
func ModelSnapshotFromContext(ctx context.Context) (ModelSnapshot, bool) {
	if ctx == nil {
		return ModelSnapshot{}, false
	}
	snap, ok := ctx.Value(modelSnapshotKey{}).(*ModelSnapshot)
	if !ok || snap == nil {
		return ModelSnapshot{}, false
	}
	return *snap, true
}

func (e *Engine) loadModels(ctx context.Context) *ModelSnapshot {
	if ctx != nil {
		if pinned, ok := ctx.Value(modelSnapshotKey{}).(*ModelSnapshot); ok && pinned != nil {
			return pinned
		}
	}
	return e.models.Load()
}

// Models returns the currently active immutable ModelSnapshot lock-free.
func (e *Engine) Models() ModelSnapshot {
	snap := e.models.Load()
	if snap == nil {
		return ModelSnapshot{}
	}
	return *snap
}

// ModelsAndBlockedDigests reads the serving snapshot and a detached copy of its
// blocklist at one point in time. Request handlers can use Models without locking.
func (e *Engine) ModelsAndBlockedDigests() (ModelSnapshot, map[string]bool) {
	e.modelMu.Lock()
	defer e.modelMu.Unlock()
	return e.Models(), maps.Clone(e.blockedDigests)
}

// UpdateMatcher validates that next preserves the engine's frozen base FingerprintProfile,
// checks the rollback digest blocklist, and atomically publishes a new ModelSnapshot.
func (e *Engine) UpdateMatcher(next *infer.Matcher) (ModelSnapshot, error) {
	return e.updateMatcherInternal("", false, next)
}

// CompareAndSwapMatcher atomically publishes next only if the currently active MatcherDigest
// equals expectedDigest ("" when no learned/explicit Matcher is active), returning
// ErrModelPrecondition without modifying state if a concurrent update changed the incumbent.
func (e *Engine) CompareAndSwapMatcher(expectedDigest string, next *infer.Matcher) (ModelSnapshot, error) {
	return e.updateMatcherInternal(expectedDigest, true, next)
}

func (e *Engine) updateMatcherInternal(expectedDigest string, checkExpected bool, next *infer.Matcher) (ModelSnapshot, error) {
	if next == nil {
		return ModelSnapshot{}, errors.New("opentivec: nil matcher")
	}
	if !infer.SameBaseProfile(e.fpProfile, next.Profile()) {
		return ModelSnapshot{}, ErrIncompatibleProfile
	}
	digest := next.Digest()

	e.modelMu.Lock()
	defer e.modelMu.Unlock()

	cur := e.models.Load()
	if checkExpected && cur.MatcherDigest != expectedDigest {
		return *cur, ErrModelPrecondition
	}
	if e.blockedDigests[digest] {
		return *cur, ErrModelBlocked
	}
	if cur.MatcherDigest == digest && cur.Matcher != nil {
		return *cur, nil
	}
	e.pushModelHistoryLocked(cur)
	nextSnap := *cur
	nextSnap.Generation = cur.Generation + 1
	nextSnap.UpdatedAt = e.now()
	nextSnap.Matcher = next
	nextSnap.MatcherDigest = digest
	e.models.Store(&nextSnap)
	return nextSnap, nil
}

// UpdateRiskScorer checks the rollback digest blocklist and atomically publishes a new RiskScorer.
func (e *Engine) UpdateRiskScorer(next *infer.RiskScorer) (ModelSnapshot, error) {
	return e.updateRiskInternal("", false, next)
}

// CompareAndSwapRiskScorer atomically publishes next only if the currently active RiskDigest
// equals expectedDigest ("" when no RiskScorer is active), returning ErrModelPrecondition otherwise.
func (e *Engine) CompareAndSwapRiskScorer(expectedDigest string, next *infer.RiskScorer) (ModelSnapshot, error) {
	return e.updateRiskInternal(expectedDigest, true, next)
}

func (e *Engine) updateRiskInternal(expectedDigest string, checkExpected bool, next *infer.RiskScorer) (ModelSnapshot, error) {
	if next == nil {
		return ModelSnapshot{}, errors.New("opentivec: nil risk scorer")
	}
	digest := next.Digest()

	e.modelMu.Lock()
	defer e.modelMu.Unlock()

	cur := e.models.Load()
	if checkExpected && cur.RiskDigest != expectedDigest {
		return *cur, ErrModelPrecondition
	}
	if e.blockedDigests[digest] {
		return *cur, ErrModelBlocked
	}
	if cur.RiskDigest == digest && cur.RiskScorer != nil {
		return *cur, nil
	}
	e.pushModelHistoryLocked(cur)
	nextSnap := *cur
	nextSnap.Generation = cur.Generation + 1
	nextSnap.UpdatedAt = e.now()
	nextSnap.RiskScorer = next
	nextSnap.RiskDigest = digest
	e.models.Store(&nextSnap)
	return nextSnap, nil
}

// UpdateClassifier checks the rollback digest blocklist and atomically publishes a new Classifier.
func (e *Engine) UpdateClassifier(next *infer.Classifier) (ModelSnapshot, error) {
	return e.updateClassifierInternal("", false, next)
}

// CompareAndSwapClassifier atomically publishes next only if the currently active ClassifierDigest
// equals expectedDigest ("" when no Classifier is active), returning ErrModelPrecondition otherwise.
func (e *Engine) CompareAndSwapClassifier(expectedDigest string, next *infer.Classifier) (ModelSnapshot, error) {
	return e.updateClassifierInternal(expectedDigest, true, next)
}

func (e *Engine) updateClassifierInternal(expectedDigest string, checkExpected bool, next *infer.Classifier) (ModelSnapshot, error) {
	if next == nil {
		return ModelSnapshot{}, errors.New("opentivec: nil classifier")
	}
	digest := next.Digest()

	e.modelMu.Lock()
	defer e.modelMu.Unlock()

	cur := e.models.Load()
	if checkExpected && cur.ClassifierDigest != expectedDigest {
		return *cur, ErrModelPrecondition
	}
	if e.blockedDigests[digest] {
		return *cur, ErrModelBlocked
	}
	if cur.ClassifierDigest == digest && cur.Classifier != nil {
		return *cur, nil
	}
	e.pushModelHistoryLocked(cur)
	nextSnap := *cur
	nextSnap.Generation = cur.Generation + 1
	nextSnap.UpdatedAt = e.now()
	nextSnap.Classifier = next
	nextSnap.ClassifierDigest = digest
	e.models.Store(&nextSnap)
	return nextSnap, nil
}

func (e *Engine) isSnapshotBlockedLocked(s *ModelSnapshot) bool {
	if s == nil {
		return false
	}
	if s.MatcherDigest != "" && e.blockedDigests[s.MatcherDigest] {
		return true
	}
	if s.RiskDigest != "" && e.blockedDigests[s.RiskDigest] {
		return true
	}
	if s.ClassifierDigest != "" && e.blockedDigests[s.ClassifierDigest] {
		return true
	}
	return false
}

func sameSnapshotDigests(a, b *ModelSnapshot) bool {
	if a == nil || b == nil {
		return a == b
	}
	return a.MatcherDigest == b.MatcherDigest &&
		a.RiskDigest == b.RiskDigest &&
		a.ClassifierDigest == b.ClassifierDigest
}

// RollbackModels atomically restores the most recent unblocked preceding ModelSnapshot and adds
// the rolled-back model parameter digest(s) to the engine's blocklist so a blocked model can
// never become active via re-publication or consecutive rollbacks.
func (e *Engine) RollbackModels() (ModelSnapshot, error) {
	e.modelMu.Lock()
	defer e.modelMu.Unlock()

	cur := e.models.Load()
	targetIdx := -1
	for i := len(e.modelHistory) - 1; i >= 0; i-- {
		cand := e.modelHistory[i]
		if e.isSnapshotBlockedLocked(cand) || sameSnapshotDigests(cur, cand) {
			continue
		}
		targetIdx = i
		break
	}
	if targetIdx < 0 {
		return *cur, ErrNoModelHistory
	}
	prev := e.modelHistory[targetIdx]
	e.modelHistory = e.modelHistory[:targetIdx]

	if cur.MatcherDigest != "" && cur.MatcherDigest != prev.MatcherDigest {
		e.blockedDigests[cur.MatcherDigest] = true
	}
	if cur.RiskDigest != "" && cur.RiskDigest != prev.RiskDigest {
		e.blockedDigests[cur.RiskDigest] = true
	}
	if cur.ClassifierDigest != "" && cur.ClassifierDigest != prev.ClassifierDigest {
		e.blockedDigests[cur.ClassifierDigest] = true
	}

	restored := *prev
	restored.Generation = cur.Generation + 1
	restored.UpdatedAt = e.now()
	e.models.Store(&restored)
	return restored, nil
}

// BlockModelDigests adds one or more model parameter digests to the engine's publication blocklist
// and immediately evicts any currently serving model whose digest is blocked back to the most
// recent unblocked historical version (or cold-start fallback).
func (e *Engine) BlockModelDigests(digests ...string) {
	if len(digests) == 0 {
		return
	}
	e.modelMu.Lock()
	defer e.modelMu.Unlock()
	added := false
	for _, d := range digests {
		if d != "" && !e.blockedDigests[d] {
			e.blockedDigests[d] = true
			added = true
		}
	}
	if added {
		e.evictBlockedActiveLocked()
	}
}

func (e *Engine) evictBlockedActiveLocked() {
	cur := e.models.Load()
	if cur == nil || !e.isSnapshotBlockedLocked(cur) {
		return
	}
	next := *cur
	if next.MatcherDigest != "" && e.blockedDigests[next.MatcherDigest] {
		next.Matcher = nil
		next.MatcherDigest = ""
		for i := len(e.modelHistory) - 1; i >= 0; i-- {
			h := e.modelHistory[i]
			if h != nil && (h.MatcherDigest == "" || !e.blockedDigests[h.MatcherDigest]) {
				next.Matcher = h.Matcher
				next.MatcherDigest = h.MatcherDigest
				break
			}
		}
	}
	if next.RiskDigest != "" && e.blockedDigests[next.RiskDigest] {
		next.RiskScorer = nil
		next.RiskDigest = ""
		for i := len(e.modelHistory) - 1; i >= 0; i-- {
			h := e.modelHistory[i]
			if h != nil && (h.RiskDigest == "" || !e.blockedDigests[h.RiskDigest]) {
				next.RiskScorer = h.RiskScorer
				next.RiskDigest = h.RiskDigest
				break
			}
		}
	}
	if next.ClassifierDigest != "" && e.blockedDigests[next.ClassifierDigest] {
		next.Classifier = nil
		next.ClassifierDigest = ""
		for i := len(e.modelHistory) - 1; i >= 0; i-- {
			h := e.modelHistory[i]
			if h != nil && (h.ClassifierDigest == "" || !e.blockedDigests[h.ClassifierDigest]) {
				next.Classifier = h.Classifier
				next.ClassifierDigest = h.ClassifierDigest
				break
			}
		}
	}
	next.Generation = cur.Generation + 1
	next.UpdatedAt = e.now()
	e.models.Store(&next)
}

// IsModelBlocked reports whether digest is currently blocklisted due to a prior rollback.
func (e *Engine) IsModelBlocked(digest string) bool {
	if digest == "" {
		return false
	}
	e.modelMu.Lock()
	defer e.modelMu.Unlock()
	return e.blockedDigests[digest]
}

// BlockedModelDigests returns a sorted copy of currently blocklisted model parameter digests.
func (e *Engine) BlockedModelDigests() []string {
	e.modelMu.Lock()
	out := slices.Collect(maps.Keys(e.blockedDigests))
	e.modelMu.Unlock()
	slices.Sort(out)
	return out
}

// ClearBlockedModels clears all rollback-blocklisted model parameter digests.
func (e *Engine) ClearBlockedModels() {
	e.modelMu.Lock()
	clear(e.blockedDigests)
	e.modelMu.Unlock()
}

// AddTelemetrySink appends a live telemetry.Sink atomically using copy-on-write fan-out
// and returns an idempotent unsubscribe callback that detaches the sink when closed.
func (e *Engine) AddTelemetrySink(sink telemetry.Sink) func() {
	if sink == nil {
		return func() {}
	}
	entryID := e.telemetrySinkSeq.Add(1)
	e.modelMu.Lock()
	var next []telemetrySinkEntry
	if cur := e.telemetrySinks.Load(); cur != nil {
		next = make([]telemetrySinkEntry, len(*cur)+1)
		copy(next, *cur)
		next[len(*cur)] = telemetrySinkEntry{id: entryID, sink: sink}
	} else {
		next = []telemetrySinkEntry{{id: entryID, sink: sink}}
	}
	e.telemetrySinks.Store(&next)
	e.modelMu.Unlock()

	return func() {
		e.modelMu.Lock()
		defer e.modelMu.Unlock()
		cur := e.telemetrySinks.Load()
		if cur == nil || len(*cur) == 0 {
			return
		}
		filtered := make([]telemetrySinkEntry, 0, len(*cur))
		removed := false
		for _, item := range *cur {
			if item.id == entryID {
				removed = true
				continue
			}
			filtered = append(filtered, item)
		}
		if !removed {
			return
		}
		e.telemetrySinks.Store(&filtered)
	}
}

// ProcessFingerReport executes device identity resolution/recovery and fingerprint storage/churn
// evaluation within a single pinned ModelSnapshot so hot-swaps mid-report cannot mix model versions.
func (e *Engine) ProcessFingerReport(
	w http.ResponseWriter,
	r *http.Request,
	restoreToken string,
	features fingerprint.Features,
) (token string, claims DeviceTokenClaims, source string, churn int, err error) {
	snap := e.loadModels(r.Context())
	token, claims, source = e.ensureDeviceClaimsWithSnap(w, r, restoreToken, features, snap)
	if claims.DeviceID != "" && len(features) > 0 {
		churn, err = e.recordFingerprintClaimsWithSnap(r.Context(), r, claims, source, features, snap)
	}
	return token, claims, source, churn, err
}

func (e *Engine) pushModelHistoryLocked(cur *ModelSnapshot) {
	if cur == nil {
		return
	}
	cp := *cur
	if len(e.modelHistory) >= maxModelHistory {
		copy(e.modelHistory, e.modelHistory[1:])
		e.modelHistory[len(e.modelHistory)-1] = &cp
		return
	}
	e.modelHistory = append(e.modelHistory, &cp)
}

package adaptive

import (
	"context"
	"errors"
	"maps"
	"math"
	"sync"
	"sync/atomic"
	"time"

	"github.com/yaklang/opentivec"
	"github.com/yaklang/opentivec/fingerprint"
	"github.com/yaklang/opentivec/infer"
	"github.com/yaklang/opentivec/telemetry"
	"github.com/yaklang/opentivec/train"
)

const (
	defaultMinTrainPos     = 8
	defaultMinTrainHardNeg = 4
	defaultMinValPos       = 3
	defaultMinValHardNeg   = 2
	defaultMinPosRecall    = 0.80
	defaultMinRiskTrainPos = 8
	defaultMinRiskTrainNeg = 8
	defaultMinRiskValPos   = 3
	defaultMinRiskValNeg   = 3
)

// Config configures an online continuous learning runtime (Learner).
type Config struct {
	// BaseProfile freezes the fingerprint feature schema and safety thresholds.
	// Defaults to BaseMatcher.Profile() when BaseMatcher is set, or fingerprint.DefaultBrowserProfile().
	BaseProfile *fingerprint.Profile
	// BaseMatcher optionally supplies an offline pre-trained baseline Matcher.
	// Serves as both the initial incumbent and the L2 regularization anchor.
	BaseMatcher *infer.Matcher
	// BaseRisk optionally supplies an offline pre-trained baseline RiskScorer.
	// Serves as both the initial incumbent and the L2 regularization anchor.
	BaseRisk *infer.RiskScorer
	// RiskFeatureSpace selects the RiskScorer feature space trained by Learner
	// ("risk13.v1" or "risk20.v2"). Defaults to BaseRisk.FeatureSpace() or "risk13.v1".
	RiskFeatureSpace string

	// Three-horizon window durations:
	// TrainWindow bounds active FingerEvent and mature DecisionEvent retention (default 24h).
	TrainWindow time.Duration
	// FeedbackWindow bounds RecoverEvent and TwinSplitEvent correlation retention (default 7d).
	FeedbackWindow time.Duration
	// RiskFeedbackWindow bounds BanEvent and LiftEvent supervision retention (default 72h).
	RiskFeedbackWindow time.Duration
	// QuarantineWindow excludes allowed decisions within +/-QuarantineWindow of a ban (default 24h).
	QuarantineWindow time.Duration
	// RiskMaturity is the minimum age required before an allowed decision enters y=0 training.
	// Defaults to QuarantineWindow (24h).
	RiskMaturity time.Duration
	// TriggerWindow bounds strong-ID decision lookup before a BanEvent (default 5m).
	TriggerWindow time.Duration
	// ProbationTTL is the active recovery probation horizon (default 7d).
	ProbationTTL time.Duration

	// Bounded memory & asynchronous channel capacities:
	ChannelBufferSize  int
	FeedbackBufferSize int
	MaxFingerEvents    int
	MaxDecisionEvents  int
	MaxFeedbackEvents  int

	// Anti-poisoning & entity-disjoint holdout gate thresholds:
	MaxObservationsPerDevice int
	MaxEntityPositiveWeight  float64
	MaxEntityCleanWeight     float64
	FalsePositiveLiftWeight  float64
	ValidationRatio          float64
	SplitSeed                uint64

	MinTrainPositives     int // Total weight of weak positives.
	MinTrainHardNegatives int // Distinct devices with hard negatives.
	MinValPositives       int // Total weight of weak positives.
	MinValHardNegatives   int // Distinct devices with hard negatives.
	MinPositiveRecall     float64
	MinWeightSamples      int

	// Total sample weight per class, counting each sample at most once.
	MinTrainRiskPositives int
	MinTrainRiskNegatives int
	MinValRiskPositives   int
	MinValRiskNegatives   int

	// Optional optimizer overrides (0 uses package train defaults):
	MatcherEpochs         int
	MatcherLR             float64
	MatcherL2             float64
	MatcherThreshold      float64
	MatcherChurnThreshold float64
	RiskEpochs            int
	RiskLR                float64
	RiskL2                float64

	// TrainInterval optionally runs periodic background Step ticks when > 0.
	TrainInterval time.Duration
	// OnPublishMatcher and OnPublishRisk run before committing admitted models.
	// Returning an error vetoes publication. An attached engine still checks
	// the incumbent atomically after the callback.
	OnPublishMatcher func(*infer.Matcher) error
	OnPublishRisk    func(*infer.RiskScorer) error
	// Now supplies the current clock (defaults to time.Now).
	Now func() time.Time
}

type normalizedConfig struct {
	Config
}

func normalizeConfig(overrideProfile *fingerprint.Profile, cfg Config) normalizedConfig {
	prof := overrideProfile
	if prof == nil {
		prof = cfg.BaseProfile
	}
	if prof == nil && cfg.BaseMatcher != nil {
		prof = cfg.BaseMatcher.Profile()
	}
	cfg.BaseProfile = infer.NormalizeProfile(prof)

	if cfg.TrainWindow <= 0 {
		cfg.TrainWindow = defaultTrainWindow
	}
	if cfg.FeedbackWindow <= 0 {
		cfg.FeedbackWindow = defaultFeedbackWindow
	}
	if cfg.QuarantineWindow <= 0 {
		cfg.QuarantineWindow = defaultQuarantineWindow
	}
	if cfg.RiskMaturity <= 0 {
		cfg.RiskMaturity = cfg.QuarantineWindow
	}
	if cfg.RiskFeedbackWindow <= 0 {
		cfg.RiskFeedbackWindow = max(defaultRiskFeedbackWindow, cfg.RiskMaturity+cfg.TrainWindow+cfg.QuarantineWindow)
	}
	if cfg.TriggerWindow <= 0 {
		cfg.TriggerWindow = defaultTriggerWindow
	}
	if cfg.ProbationTTL <= 0 {
		cfg.ProbationTTL = defaultProbationTTL
	}
	if cfg.MaxFingerEvents <= 0 {
		cfg.MaxFingerEvents = defaultMaxFingerEvents
	}
	if cfg.MaxDecisionEvents <= 0 {
		cfg.MaxDecisionEvents = defaultMaxDecisionEvents
	}
	if cfg.MaxFeedbackEvents <= 0 {
		cfg.MaxFeedbackEvents = defaultMaxFeedbackEvents
	}
	if cfg.MaxObservationsPerDevice <= 0 {
		cfg.MaxObservationsPerDevice = train.DefaultMaxObservationsPerDevice
	}
	if !(cfg.MaxEntityPositiveWeight > 0 && cfg.MaxEntityPositiveWeight <= math.MaxFloat64) {
		cfg.MaxEntityPositiveWeight = train.DefaultMaxEntityWeight
	}
	if !(cfg.MaxEntityCleanWeight > 0 && cfg.MaxEntityCleanWeight <= math.MaxFloat64) {
		cfg.MaxEntityCleanWeight = train.DefaultMaxEntityWeight
	}
	if !(cfg.ValidationRatio > 0 && cfg.ValidationRatio < 0.8) {
		cfg.ValidationRatio = train.DefaultValidationRatio
	}
	if cfg.SplitSeed == 0 {
		cfg.SplitSeed = train.DefaultSplitSeed
	}
	if cfg.MinTrainPositives <= 0 {
		cfg.MinTrainPositives = defaultMinTrainPos
	}
	if cfg.MinTrainHardNegatives <= 0 {
		cfg.MinTrainHardNegatives = defaultMinTrainHardNeg
	}
	if cfg.MinValPositives <= 0 {
		cfg.MinValPositives = defaultMinValPos
	}
	if cfg.MinValHardNegatives <= 0 {
		cfg.MinValHardNegatives = defaultMinValHardNeg
	}
	if !(cfg.MinPositiveRecall > 0 && cfg.MinPositiveRecall <= 1) {
		cfg.MinPositiveRecall = defaultMinPosRecall
	}
	if cfg.MinTrainRiskPositives <= 0 {
		cfg.MinTrainRiskPositives = defaultMinRiskTrainPos
	}
	if cfg.MinTrainRiskNegatives <= 0 {
		cfg.MinTrainRiskNegatives = defaultMinRiskTrainNeg
	}
	if cfg.MinValRiskPositives <= 0 {
		cfg.MinValRiskPositives = defaultMinRiskValPos
	}
	if cfg.MinValRiskNegatives <= 0 {
		cfg.MinValRiskNegatives = defaultMinRiskValNeg
	}
	if cfg.RiskFeatureSpace == "" {
		if cfg.BaseRisk != nil {
			cfg.RiskFeatureSpace = cfg.BaseRisk.FeatureSpace()
		} else {
			cfg.RiskFeatureSpace = infer.RiskFeatureSpaceV1
		}
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	return normalizedConfig{Config: cfg}
}

// LearnerStats tracks lifetime ingestion, training, admission, and rejection counters.
type LearnerStats struct {
	IngestedEvents      uint64 `json:"ingested_events"`
	DuplicateEvents     uint64 `json:"duplicate_events"`
	UntrackedRiskEvents uint64 `json:"untracked_risk_events"`
	Steps               uint64 `json:"steps"`
	MatcherPublished    uint64 `json:"matcher_published"`
	MatcherRejected     uint64 `json:"matcher_rejected"`
	RiskPublished       uint64 `json:"risk_published"`
	RiskRejected        uint64 `json:"risk_rejected"`
	PublishErrors       uint64 `json:"publish_errors"`
	LastMatcherReason   string `json:"last_matcher_reason,omitempty"`
	LastRiskReason      string `json:"last_risk_reason,omitempty"`
}

// Learner manages the online continuous learning lifecycle (telemetry ingestion, three-horizon
// rolling windows, entity-disjoint holdout validation gating, atomic CAS publication, and checkpoints).
type Learner struct {
	cfg normalizedConfig

	coldMatcher   *infer.Matcher
	coldRisk      *infer.RiskScorer
	activeMatcher atomic.Pointer[infer.Matcher]
	activeRisk    atomic.Pointer[infer.RiskScorer]
	enginePtr     atomic.Pointer[opentivec.Engine]

	stepMu sync.Mutex

	mu                 sync.Mutex
	window             *rollingWindow
	hasExplicitMatcher bool
	hasExplicitRisk    bool
	anchorMatcher      *infer.MatcherModel
	anchorRisk         *infer.RiskModel
	blockedDigests     map[string]bool
	persistedLosses    lossTracker
	cursor             string
	stats              LearnerStats
	engine             *opentivec.Engine
	channelSink        *telemetry.ChannelSink
	unsubscribeSink    func()

	stopOnce sync.Once
	stopCh   chan struct{}
	doneCh   chan struct{}
}

var _ telemetry.Sink = (*Learner)(nil)

// New constructs a standalone online continuous Learner.
func New(cfg Config) (*Learner, error) {
	if cfg.BaseMatcher != nil && cfg.BaseProfile != nil && !infer.SameBaseProfile(cfg.BaseProfile, cfg.BaseMatcher.Profile()) {
		return nil, opentivec.ErrIncompatibleProfile
	}
	if cfg.RiskFeatureSpace != "" && cfg.RiskFeatureSpace != infer.RiskFeatureSpaceV1 && cfg.RiskFeatureSpace != infer.RiskFeatureSpaceV2 {
		return nil, errors.New("adaptive: unsupported risk feature space")
	}
	nc := normalizeConfig(nil, cfg)

	coldMatcher, err := infer.NewMatcher(infer.MatcherModel{
		Profile: *nc.BaseProfile,
		Learned: false,
	})
	if err != nil {
		return nil, err
	}
	coldRisk := infer.NewDefaultRiskScorer()
	if nc.RiskFeatureSpace == infer.RiskFeatureSpaceV2 {
		coldRisk = infer.NewDefaultRiskScorerV2()
	}

	initMatcher := nc.BaseMatcher
	hasExplicitM := initMatcher != nil
	if initMatcher == nil {
		initMatcher = coldMatcher
	}
	initRisk := nc.BaseRisk
	hasExplicitR := initRisk != nil
	if initRisk == nil {
		initRisk = coldRisk
	}

	anchorM := initMatcher.Model()
	anchorR := initRisk.Model()

	l := &Learner{
		cfg:                nc,
		coldMatcher:        coldMatcher,
		coldRisk:           coldRisk,
		window:             newRollingWindow(nc),
		hasExplicitMatcher: hasExplicitM,
		hasExplicitRisk:    hasExplicitR,
		anchorMatcher:      &anchorM,
		anchorRisk:         &anchorR,
		blockedDigests:     make(map[string]bool),
		stopCh:             make(chan struct{}),
		doneCh:             make(chan struct{}),
	}
	l.activeMatcher.Store(initMatcher)
	l.activeRisk.Store(initRisk)

	if nc.TrainInterval > 0 {
		go l.backgroundLoop(nc.TrainInterval)
	} else {
		close(l.doneCh)
	}
	return l, nil
}

// Attach creates a Learner seeded from engine's authoritative FingerprintProfile and active
// ModelSnapshot, connects a non-blocking telemetry.ChannelSink to engine, and publishes
// gate-admitted models atomically back into engine.
func Attach(engine *opentivec.Engine, cfg Config) (*Learner, error) {
	if engine == nil {
		return nil, errors.New("adaptive: nil engine")
	}
	engProfile := engine.FingerprintProfile()
	if cfg.BaseProfile != nil && !infer.SameBaseProfile(engProfile, cfg.BaseProfile) {
		return nil, opentivec.ErrIncompatibleProfile
	}
	snap, blocked := engine.ModelsAndBlockedDigests()
	if cfg.BaseMatcher != nil && blocked[cfg.BaseMatcher.Digest()] {
		return nil, opentivec.ErrModelBlocked
	}
	if cfg.BaseRisk != nil && blocked[cfg.BaseRisk.Digest()] {
		return nil, opentivec.ErrModelBlocked
	}
	cfg.BaseProfile = engProfile
	if cfg.BaseMatcher == nil && snap.Matcher != nil && !blocked[snap.MatcherDigest] {
		cfg.BaseMatcher = snap.Matcher
	}
	if cfg.BaseRisk == nil && snap.RiskScorer != nil && !blocked[snap.RiskDigest] {
		cfg.BaseRisk = snap.RiskScorer
	}

	l, err := New(cfg)
	if err != nil {
		return nil, err
	}
	if err := l.AttachEngine(engine); err != nil {
		_ = l.Close()
		return nil, err
	}
	return l, nil
}

// A blocked anchor falls back to the cold baseline, then the current incumbent.
// Leave it nil if both are blocked and retry on the next synchronization.
func (l *Learner) sanitizeAnchorsLocked() {
	if len(l.blockedDigests) == 0 && l.anchorMatcher != nil && l.anchorRisk != nil {
		return
	}
	if l.anchorMatcher != nil {
		if am, err := infer.NewMatcher(*l.anchorMatcher); err == nil && l.blockedDigests[am.Digest()] {
			l.anchorMatcher = nil
		}
	}
	if l.anchorMatcher == nil {
		for _, m := range []*infer.Matcher{l.coldMatcher, l.activeMatcher.Load()} {
			if !l.blockedDigests[m.Digest()] {
				model := m.Model()
				l.anchorMatcher = &model
				break
			}
		}
	}
	if l.anchorRisk != nil {
		if ar, err := infer.NewRiskScorer(*l.anchorRisk); err == nil && l.blockedDigests[ar.Digest()] {
			l.anchorRisk = nil
		}
	}
	if l.anchorRisk == nil {
		for _, r := range []*infer.RiskScorer{l.coldRisk, l.activeRisk.Load()} {
			if !l.blockedDigests[r.Digest()] {
				model := r.Model()
				l.anchorRisk = &model
				break
			}
		}
	}
}

func (l *Learner) syncFromEngineLocked() (eng *opentivec.Engine, expectedMatcherDigest, expectedRiskDigest string) {
	if l.engine != nil {
		// In attached mode, Engine is the single source of truth for both active models and
		// blocklisted digests (so Engine.ClearBlockedModels() immediately clears Learner state).
		snap, blocked := l.engine.ModelsAndBlockedDigests()
		l.blockedDigests = blocked
		if snap.Matcher != nil && !l.blockedDigests[snap.MatcherDigest] {
			l.activeMatcher.Store(snap.Matcher)
			l.hasExplicitMatcher = true
		} else {
			l.activeMatcher.Store(l.coldMatcher)
			l.hasExplicitMatcher = false
		}
		if snap.RiskScorer != nil && !l.blockedDigests[snap.RiskDigest] {
			l.activeRisk.Store(snap.RiskScorer)
			l.hasExplicitRisk = true
		} else {
			l.activeRisk.Store(l.coldRisk)
			l.hasExplicitRisk = false
		}
		l.sanitizeAnchorsLocked()
		return l.engine, snap.MatcherDigest, snap.RiskDigest
	}
	l.sanitizeAnchorsLocked()
	m := l.activeMatcher.Load()
	r := l.activeRisk.Load()
	return nil, m.Digest(), r.Digest()
}

// AttachEngine binds an existing (or checkpoint-restored) Learner to engine, treating engine
// as the authoritative owner of serving model state while bidirectionally syncing rollback blocklists
// and immediately evicting any preloaded blocked models on either Engine or Learner.
func (l *Learner) AttachEngine(engine *opentivec.Engine) error {
	if engine == nil {
		return errors.New("adaptive: nil engine")
	}
	if !infer.SameBaseProfile(engine.FingerprintProfile(), l.cfg.BaseProfile) {
		return opentivec.ErrIncompatibleProfile
	}

	l.stepMu.Lock()
	defer l.stepMu.Unlock()

	l.mu.Lock()
	defer l.mu.Unlock()
	select {
	case <-l.stopCh:
		return errors.New("adaptive: learner is closed")
	default:
	}
	if l.engine != nil {
		return errors.New("adaptive: learner is already attached to an engine")
	}

	persistedBlocked := make([]string, 0, len(l.blockedDigests))
	for d := range l.blockedDigests {
		persistedBlocked = append(persistedBlocked, d)
	}
	hasExplicitM := l.hasExplicitMatcher
	hasExplicitR := l.hasExplicitRisk
	restoredM := l.activeMatcher.Load()
	restoredR := l.activeRisk.Load()

	// Push persisted rollback blocklist onto Engine first; Engine.BlockModelDigests immediately
	// evicts any preloaded blocked model from Engine's active ModelSnapshot.
	if len(persistedBlocked) > 0 {
		engine.BlockModelDigests(persistedBlocked...)
	}

	// Restore any explicit unblocked Checkpoint model (including calibrated Learned=false
	// FeatureWeights models) onto a cold-start Engine slot without overwriting explicit unblocked Engine models.
	engSnap := engine.Models()
	if engSnap.Matcher == nil && hasExplicitM && restoredM != nil && !engine.IsModelBlocked(restoredM.Digest()) {
		_, _ = engine.CompareAndSwapMatcher("", restoredM)
	}
	if engSnap.RiskScorer == nil && hasExplicitR && restoredR != nil && !engine.IsModelBlocked(restoredR.Digest()) {
		_, _ = engine.CompareAndSwapRiskScorer("", restoredR)
	}

	cs := telemetry.NewChannelSink(telemetry.ChannelConfig{
		Target:             l,
		OnDrop:             l.window.channelDropHandler(),
		BufferSize:         l.cfg.ChannelBufferSize,
		FeedbackBufferSize: l.cfg.FeedbackBufferSize,
	})
	unsub := engine.AddTelemetrySink(cs)

	l.engine = engine
	l.enginePtr.Store(engine)
	l.channelSink = cs
	l.unsubscribeSink = unsub
	l.syncFromEngineLocked()
	return nil
}

func (l *Learner) backgroundLoop(interval time.Duration) {
	defer close(l.doneCh)
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ticker.C:
			_ = l.Flush(context.Background())
			l.Step(l.cfg.Now())
		case <-l.stopCh:
			return
		}
	}
}

// Emit ingests one telemetry.Event directly into the learner's rolling window.
func (l *Learner) Emit(_ context.Context, ev telemetry.Event) {
	l.Ingest(ev, "")
}

// Ingest records ev and optionally updates the persisted replay cursor.
func (l *Learner) Ingest(ev telemetry.Event, cursor string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if cursor != "" {
		l.cursor = cursor
	}
	if !validWindowEvent(ev) {
		return
	}
	key := telemetry.EventKey(ev)
	if !l.window.markSeen(key) {
		l.stats.DuplicateEvents++
	} else if !l.window.admitRiskEvent(ev) {
		l.stats.UntrackedRiskEvents++
	} else {
		l.window.ingest(ev, key)
		l.stats.IngestedEvents++
	}
}

// RecordFeedbackLoss records an external stream feedback-loss time interval using conservative
// minimum-gap coalescing so neither clean decisions nor unlifted bans overlapping span are trusted.
func (l *Learner) RecordFeedbackLoss(span telemetry.TimeRange) {
	if span.Start.IsZero() && span.End.IsZero() {
		return
	}
	l.mu.Lock()
	l.persistedLosses.record(span)
	l.mu.Unlock()
}

// BlockModelDigest adds digest to the learner's publication blocklist (and attached Engine, if any),
// immediately demoting any active serving model matching digest.
func (l *Learner) BlockModelDigest(digest string) {
	if digest == "" {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.blockedDigests[digest] = true
	if l.engine == nil {
		l.sanitizeAnchorsLocked()
		if m := l.activeMatcher.Load(); m != nil && m.Digest() == digest {
			l.activeMatcher.Store(l.coldMatcher)
			l.hasExplicitMatcher = false
		}
		if r := l.activeRisk.Load(); r != nil && r.Digest() == digest {
			l.activeRisk.Store(l.coldRisk)
			l.hasExplicitRisk = false
		}
		return
	}
	l.engine.BlockModelDigests(digest)
	l.syncFromEngineLocked()
}

func (l *Learner) externalFeedbackLossesLocked(now time.Time) []telemetry.TimeRange {
	if !now.IsZero() {
		l.persistedLosses.compactBefore(now.Add(-l.window.lossRetentionHorizon()))
	}
	var merged lossTracker
	merged.restore(l.persistedLosses.export())
	if l.channelSink != nil {
		csStats := l.channelSink.Stats()
		for _, sp := range csStats.RiskFeedbackLosses {
			merged.record(sp)
		}
	}
	return merged.export()
}

func (l *Learner) allFeedbackLossesLocked(now time.Time) []telemetry.TimeRange {
	l.stats.UntrackedRiskEvents += l.window.drainDecisionDrops()
	var merged lossTracker
	merged.restore(l.externalFeedbackLossesLocked(now))
	if l.channelSink != nil {
		for _, sp := range l.channelSink.Stats().FeedbackLosses {
			merged.record(sp)
		}
	}
	for _, sp := range l.window.allOverflowLosses(now) {
		merged.record(sp)
	}
	return merged.export()
}

func (l *Learner) compactLocked(now time.Time) {
	l.stats.UntrackedRiskEvents += l.window.drainDecisionDrops()
	l.window.compact(now)
}

func (l *Learner) riskDatasetOptionsLocked(now time.Time) train.RiskDatasetOptions {
	var incomplete map[string]bool
	for id, ns := range l.window.riskNamespaces {
		if !ns.MissingThrough.IsZero() {
			if incomplete == nil {
				incomplete = make(map[string]bool)
			}
			incomplete[id] = true
		}
	}
	return train.RiskDatasetOptions{
		IncompleteNamespaces:    incomplete,
		TriggerWindow:           l.cfg.TriggerWindow,
		QuarantineWindow:        l.cfg.QuarantineWindow,
		FalsePositiveLiftWeight: l.cfg.FalsePositiveLiftWeight,
		ReferenceTime:           now,
		MinMaturity:             l.cfg.RiskMaturity,
		DecisionWindow:          l.cfg.RiskMaturity + l.cfg.TrainWindow,
		PositiveWindow:          l.cfg.RiskFeedbackWindow,
		EntityLinkWindow:        l.window.quarantineRetention,
		EntityLinks:             l.window.entityLinks.exportActive(now),
		LinkLosses:              l.window.entityLinks.exportLosses(),
		FeedbackLosses:          l.externalFeedbackLossesLocked(now),
		BanLosses:               l.window.banLosses.export(),
		LiftLosses:              l.window.liftLosses.export(),
		ScopedTriggerLosses:     l.window.scopedTriggerLosses.export(),
		ScopedCandidateLosses:   l.window.appendRotationLosses(l.window.scopedCandidateLosses.export()),
		MaxEntityCleanWeight:    l.cfg.MaxEntityCleanWeight,
	}
}

// ExportRiskDatasetOptions returns the exact train.RiskDatasetOptions (including pure EntityLinks
// and separated external/ban/lift supervision-loss intervals) evaluated by Step(now).
func (l *Learner) ExportRiskDatasetOptions(now time.Time) train.RiskDatasetOptions {
	if now.IsZero() {
		now = l.cfg.Now()
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.compactLocked(now)
	return l.riskDatasetOptionsLocked(now)
}

// FeedbackLosses returns all external, ChannelSink, and internal feedback-ring overflow loss intervals.
func (l *Learner) FeedbackLosses(now time.Time) []telemetry.TimeRange {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.allFeedbackLossesLocked(now)
}

// ExportWindowEvents returns the active rolling-window Matcher and Risk event slices at now,
// enabling deterministic offline replay parity verification against the learner's state.
func (l *Learner) ExportWindowEvents(now time.Time) (matcherEvents, riskEvents []telemetry.Event) {
	if now.IsZero() {
		now = l.cfg.Now()
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.compactLocked(now)
	return l.window.matcherEvents(now), l.window.riskEvents(now)
}

// Flush drains any queued events in the attached non-blocking ChannelSink into the rolling window.
func (l *Learner) Flush(ctx context.Context) error {
	l.mu.Lock()
	cs := l.channelSink
	l.mu.Unlock()
	if cs == nil {
		return nil
	}
	if err := cs.Flush(ctx); err != nil {
		return err
	}
	l.mu.Lock()
	l.stats.UntrackedRiskEvents += l.window.drainDecisionDrops()
	l.mu.Unlock()
	return nil
}

// Step executes one deterministic rolling-window training, entity-disjoint holdout validation,
// and atomic compare-and-swap publication cycle as of now.
func (l *Learner) Step(now time.Time) StepReport {
	l.stepMu.Lock()
	defer l.stepMu.Unlock()

	if now.IsZero() {
		now = l.cfg.Now()
	}

	l.mu.Lock()
	eng, expectedMatcherDigest, expectedRiskDigest := l.syncFromEngineLocked()
	l.compactLocked(now)
	mEvents := l.window.matcherEvents(now)
	rEvents := l.window.riskEvents(now)
	rOpts := l.riskDatasetOptionsLocked(now)
	blocked := maps.Clone(l.blockedDigests)
	anchorM := l.anchorMatcher
	anchorR := l.anchorRisk
	incMatcher := l.activeMatcher.Load()
	incRisk := l.activeRisk.Load()
	l.mu.Unlock()

	// A nil anchor would make the trainers implicitly reuse the blocked default.
	var mOut matcherEvalOutcome
	if anchorM != nil {
		mOut = evaluateMatcherCycle(mEvents, l.cfg, anchorM, incMatcher, blocked)
	} else {
		mOut.summary.Gate.Reason = "no_unblocked_anchor"
	}
	var rOut riskEvalOutcome
	if anchorR != nil {
		rOut = evaluateRiskCycle(rEvents, rOpts, l.cfg, anchorR, incRisk, blocked)
	} else {
		rOut.summary.Gate.Reason = "no_unblocked_anchor"
	}

	// Publish admitted candidates outside window lock using compare-and-swap precondition checks
	// so stale training steps never overwrite a newer model published during training.
	if mOut.candidate != nil {
		candDigest := mOut.candidate.Digest()
		alreadyServing := (eng != nil && expectedMatcherDigest == candDigest) ||
			(eng == nil && incMatcher != nil && incMatcher.Digest() == candDigest)
		if !alreadyServing {
			err := l.publishMatcher(eng, expectedMatcherDigest, mOut.candidate)
			if err != nil {
				mOut.summary.Error = err.Error()
				if errors.Is(err, opentivec.ErrModelPrecondition) {
					mOut.summary.Gate.Admitted = false
					mOut.summary.Gate.Reason = "stale_incumbent"
				} else if errors.Is(err, opentivec.ErrModelBlocked) {
					mOut.summary.Gate.Admitted = false
					mOut.summary.Gate.Reason = "blocked_after_rollback"
				}
			} else {
				mOut.summary.Published = true
			}
		}
	}
	if rOut.candidate != nil {
		candDigest := rOut.candidate.Digest()
		alreadyServing := (eng != nil && expectedRiskDigest == candDigest) ||
			(eng == nil && incRisk != nil && incRisk.Digest() == candDigest)
		if !alreadyServing {
			err := l.publishRisk(eng, expectedRiskDigest, rOut.candidate)
			if err != nil {
				rOut.summary.Error = err.Error()
				if errors.Is(err, opentivec.ErrModelPrecondition) {
					rOut.summary.Gate.Admitted = false
					rOut.summary.Gate.Reason = "stale_incumbent"
				} else if errors.Is(err, opentivec.ErrModelBlocked) {
					rOut.summary.Gate.Admitted = false
					rOut.summary.Gate.Reason = "blocked_after_rollback"
				}
			} else {
				rOut.summary.Published = true
			}
		}
	}

	l.mu.Lock()
	if l.engine != nil {
		l.syncFromEngineLocked()
	}
	l.stats.Steps++
	l.stats.LastMatcherReason = mOut.summary.Gate.Reason
	l.stats.LastRiskReason = rOut.summary.Gate.Reason
	if mOut.summary.Published {
		l.stats.MatcherPublished++
	} else if !mOut.summary.Gate.Admitted || mOut.summary.Error != "" {
		l.stats.MatcherRejected++
	}
	if rOut.summary.Published {
		l.stats.RiskPublished++
	} else if !rOut.summary.Gate.Admitted || rOut.summary.Error != "" {
		l.stats.RiskRejected++
	}
	if mOut.summary.Error != "" || rOut.summary.Error != "" {
		l.stats.PublishErrors++
	}
	l.mu.Unlock()

	return StepReport{
		StepTime: now,
		Matcher:  mOut.summary,
		Risk:     rOut.summary,
	}
}

func (l *Learner) publishMatcher(eng *opentivec.Engine, expectedDigest string, next *infer.Matcher) error {
	if eng != nil {
		if l.cfg.OnPublishMatcher != nil {
			if err := l.cfg.OnPublishMatcher(next); err != nil {
				return err
			}
		}
		if _, err := eng.CompareAndSwapMatcher(expectedDigest, next); err != nil {
			if errors.Is(err, opentivec.ErrModelBlocked) {
				l.BlockModelDigest(next.Digest())
			}
			return err
		}
		l.mu.Lock()
		l.activeMatcher.Store(next)
		l.hasExplicitMatcher = true
		l.mu.Unlock()
		return nil
	}

	// Standalone worker mode: verify precondition first, invoke external publication callback,
	// and commit activeMatcher ONLY if external publication succeeds.
	l.mu.Lock()
	if l.blockedDigests[next.Digest()] {
		l.mu.Unlock()
		return opentivec.ErrModelBlocked
	}
	if l.activeMatcher.Load().Digest() != expectedDigest {
		l.mu.Unlock()
		return opentivec.ErrModelPrecondition
	}
	l.mu.Unlock()

	if l.cfg.OnPublishMatcher != nil {
		if err := l.cfg.OnPublishMatcher(next); err != nil {
			return err
		}
	}

	l.mu.Lock()
	defer l.mu.Unlock()
	if l.blockedDigests[next.Digest()] {
		return opentivec.ErrModelBlocked
	}
	if l.activeMatcher.Load().Digest() != expectedDigest {
		return opentivec.ErrModelPrecondition
	}
	l.activeMatcher.Store(next)
	l.hasExplicitMatcher = true
	return nil
}

func (l *Learner) publishRisk(eng *opentivec.Engine, expectedDigest string, next *infer.RiskScorer) error {
	if eng != nil {
		if l.cfg.OnPublishRisk != nil {
			if err := l.cfg.OnPublishRisk(next); err != nil {
				return err
			}
		}
		if _, err := eng.CompareAndSwapRiskScorer(expectedDigest, next); err != nil {
			if errors.Is(err, opentivec.ErrModelBlocked) {
				l.BlockModelDigest(next.Digest())
			}
			return err
		}
		l.mu.Lock()
		l.activeRisk.Store(next)
		l.hasExplicitRisk = true
		l.mu.Unlock()
		return nil
	}

	// Standalone worker mode: commit activeRisk ONLY after OnPublishRisk succeeds.
	l.mu.Lock()
	if l.blockedDigests[next.Digest()] {
		l.mu.Unlock()
		return opentivec.ErrModelBlocked
	}
	if l.activeRisk.Load().Digest() != expectedDigest {
		l.mu.Unlock()
		return opentivec.ErrModelPrecondition
	}
	l.mu.Unlock()

	if l.cfg.OnPublishRisk != nil {
		if err := l.cfg.OnPublishRisk(next); err != nil {
			return err
		}
	}

	l.mu.Lock()
	defer l.mu.Unlock()
	if l.blockedDigests[next.Digest()] {
		return opentivec.ErrModelBlocked
	}
	if l.activeRisk.Load().Digest() != expectedDigest {
		return opentivec.ErrModelPrecondition
	}
	l.activeRisk.Store(next)
	l.hasExplicitRisk = true
	return nil
}

// Matcher returns the currently active immutable infer.Matcher (reading directly from the
// attached Engine when bound so rollbacks to cold-start take effect immediately).
func (l *Learner) Matcher() *infer.Matcher {
	if eng := l.enginePtr.Load(); eng != nil {
		if m := eng.Models().Matcher; m != nil {
			return m
		}
		return l.coldMatcher
	}
	return l.activeMatcher.Load()
}

// RiskScorer returns the currently active immutable infer.RiskScorer (reading directly from
// the attached Engine when bound so rollbacks to cold-start take effect immediately).
func (l *Learner) RiskScorer() *infer.RiskScorer {
	if eng := l.enginePtr.Load(); eng != nil {
		if r := eng.Models().RiskScorer; r != nil {
			return r
		}
		return l.coldRisk
	}
	return l.activeRisk.Load()
}

// MatcherModel exports a serializable copy of the active MatcherModel.
func (l *Learner) MatcherModel() infer.MatcherModel {
	if m := l.Matcher(); m != nil {
		return m.Model()
	}
	return infer.MatcherModel{Profile: *l.cfg.BaseProfile}
}

// RiskModel exports a serializable copy of the active RiskModel.
func (l *Learner) RiskModel() infer.RiskModel {
	if r := l.RiskScorer(); r != nil {
		return r.Model()
	}
	return infer.NewDefaultRiskScorer().Model()
}

// Cursor returns the latest persisted stream cursor recorded via Ingest.
func (l *Learner) Cursor() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.cursor
}

// Stats returns a snapshot of lifetime learner metrics.
func (l *Learner) Stats() LearnerStats {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.stats
}

// ChannelStats returns delivery and loss statistics of the attached ChannelSink, if any.
func (l *Learner) ChannelStats() telemetry.ChannelStats {
	l.mu.Lock()
	cs := l.channelSink
	l.mu.Unlock()
	if cs == nil {
		return telemetry.ChannelStats{}
	}
	return cs.Stats()
}

// Close stops any background training ticker, detaches the telemetry sink subscription from
// any attached Engine, and drains the ChannelSink cleanly.
func (l *Learner) Close() error {
	l.stopOnce.Do(func() {
		close(l.stopCh)
	})
	<-l.doneCh
	l.mu.Lock()
	unsub := l.unsubscribeSink
	l.unsubscribeSink = nil
	cs := l.channelSink
	l.mu.Unlock()
	if unsub != nil {
		unsub()
	}
	if cs != nil {
		err := cs.Close()
		l.mu.Lock()
		l.stats.UntrackedRiskEvents += l.window.drainDecisionDrops()
		l.mu.Unlock()
		return err
	}
	return nil
}

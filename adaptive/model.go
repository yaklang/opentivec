package adaptive

import (
	"container/list"
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"sync"

	"github.com/yaklang/opentivec"
	"github.com/yaklang/opentivec/fingerprint"
)

const (
	modelSnapshotVersion = 1
	defaultMaxCachedFP   = 4096
)

// ModelConfig configures a unified adaptive Model.
type ModelConfig struct {
	BaseProfile      *fingerprint.Profile
	Tracker          TrackerConfig
	Matcher          MatcherConfig
	Risk             RiskConfig
	MaxCachedDevices int
}

type fpCacheEntry struct {
	key         string
	features    fingerprint.Features
	churnCount  int
	missingRate float64
}

// Model aggregates FeatureTracker, EntityMatcher, and RiskScorer with bounded
// per-device state so it can attach directly to opentivec.Config lifecycle hooks.
type Model struct {
	Tracker *FeatureTracker
	Matcher *EntityMatcher
	Risk    *RiskScorer

	totalProfileFeatures float64
	maxCached            int

	mu           sync.Mutex
	lastFP       map[string]*list.Element
	lru          *list.List
	pendingTwins map[string]string // newDeviceKey -> oldDeviceKey
	banInputs    map[string]RiskInput
}

// NewModel creates a unified adaptive Model using base (or DefaultBrowserProfile if nil).
func NewModel(base *fingerprint.Profile) *Model {
	return NewModelWithConfig(ModelConfig{BaseProfile: base})
}

// NewModelWithConfig creates a unified adaptive Model with explicit configuration.
func NewModelWithConfig(cfg ModelConfig) *Model {
	base := cloneProfile(cfg.BaseProfile)

	tCfg := cfg.Tracker
	if tCfg.BaseProfile == nil {
		tCfg.BaseProfile = base
	}
	tracker := NewFeatureTrackerWithConfig(tCfg)

	mCfg := cfg.Matcher
	if mCfg.BaseProfile == nil {
		mCfg.BaseProfile = base
	}
	if mCfg.Tracker == nil {
		mCfg.Tracker = tracker
	}
	matcher := NewEntityMatcherWithConfig(mCfg)
	risk := NewRiskScorerWithConfig(cfg.Risk)

	maxCached := cfg.MaxCachedDevices
	if maxCached <= 0 {
		maxCached = defaultMaxCachedFP
	}
	totalFeat := float64(len(base.Weights))
	if totalFeat < 1 {
		totalFeat = 1
	}

	return &Model{
		Tracker:              tracker,
		Matcher:              matcher,
		Risk:                 risk,
		totalProfileFeatures: totalFeat,
		maxCached:            maxCached,
		lastFP:               make(map[string]*list.Element),
		lru:                  list.New(),
		pendingTwins:         make(map[string]string),
		banInputs:            make(map[string]RiskInput),
	}
}

// Attach wires the Model into cfg: sets cfg.FingerprintMatcher to m.Matcher and chains
// OnFingerprint, OnTwinSplit, OnBan, and OnLift while preserving any existing user callbacks.
func (m *Model) Attach(cfg *opentivec.Config) {
	if cfg == nil {
		return
	}
	cfg.FingerprintMatcher = m.Matcher

	prevOnFP := cfg.OnFingerprint
	cfg.OnFingerprint = func(ctx context.Context, owner, deviceDigest string, features fingerprint.Features, churn int) {
		m.handleFingerprint(owner, deviceDigest, features, churn)
		if prevOnFP != nil {
			prevOnFP(ctx, owner, deviceDigest, features, churn)
		}
	}

	prevOnTwin := cfg.OnTwinSplit
	cfg.OnTwinSplit = func(ctx context.Context, owner, oldDigest, newDigest string) {
		m.handleTwinSplit(owner, oldDigest, newDigest)
		if prevOnTwin != nil {
			prevOnTwin(ctx, owner, oldDigest, newDigest)
		}
	}

	prevOnBan := cfg.OnBan
	cfg.OnBan = func(ctx context.Context, ban opentivec.Ban, entityID string, ids []opentivec.Identifier) {
		m.handleBan(ban, entityID, ids)
		if prevOnBan != nil {
			prevOnBan(ctx, ban, entityID, ids)
		}
	}

	prevOnLift := cfg.OnLift
	cfg.OnLift = func(ctx context.Context, scope, entityID string) {
		m.handleLift(scope, entityID)
		if prevOnLift != nil {
			prevOnLift(ctx, scope, entityID)
		}
	}
}

func (m *Model) handleFingerprint(owner, deviceDigest string, features fingerprint.Features, churn int) {
	if deviceDigest == "" || len(features) == 0 {
		return
	}
	key := owner + "\x00" + deviceDigest
	missingRate := clamp(1.0-float64(len(features))/m.totalProfileFeatures, 0, 1)

	var (
		prevFP    fingerprint.Features
		twinOldFP fingerprint.Features
	)

	m.mu.Lock()
	if elem, ok := m.lastFP[key]; ok {
		entry := elem.Value.(*fpCacheEntry)
		prevFP = entry.features
		entry.features = maps.Clone(features)
		if churn > entry.churnCount {
			entry.churnCount = churn
		}
		entry.missingRate = missingRate
		m.lru.MoveToFront(elem)
	} else {
		entry := &fpCacheEntry{
			key:         key,
			features:    maps.Clone(features),
			churnCount:  churn,
			missingRate: missingRate,
		}
		elem := m.lru.PushFront(entry)
		m.lastFP[key] = elem
		for m.lru.Len() > m.maxCached {
			back := m.lru.Back()
			if back == nil {
				break
			}
			evicted := m.lru.Remove(back).(*fpCacheEntry)
			delete(m.lastFP, evicted.key)
		}
	}

	if oldKey, pending := m.pendingTwins[key]; pending {
		delete(m.pendingTwins, key)
		if oldElem, ok := m.lastFP[oldKey]; ok {
			twinOldFP = oldElem.Value.(*fpCacheEntry).features
		}
	}
	m.mu.Unlock()

	m.Tracker.Observe(prevFP, features)
	if prevFP != nil && churn == 0 {
		m.Matcher.ObserveSame(prevFP, features)
	}
	if twinOldFP != nil {
		m.Matcher.ObserveDifferent(twinOldFP, features)
	}
}

func (m *Model) handleTwinSplit(owner, oldDigest, newDigest string) {
	if oldDigest == "" || newDigest == "" {
		return
	}
	oldKey := owner + "\x00" + oldDigest
	newKey := owner + "\x00" + newDigest

	var oldFP, newFP fingerprint.Features

	m.mu.Lock()
	if oldElem, ok := m.lastFP[oldKey]; ok {
		oldFP = oldElem.Value.(*fpCacheEntry).features
	}
	if newElem, ok := m.lastFP[newKey]; ok {
		newFP = newElem.Value.(*fpCacheEntry).features
	} else if oldFP != nil {
		if len(m.pendingTwins) >= m.maxCached {
			clear(m.pendingTwins)
		}
		m.pendingTwins[newKey] = oldKey
	}
	m.mu.Unlock()

	if oldFP != nil && newFP != nil {
		m.Matcher.ObserveDifferent(oldFP, newFP)
	}
}

func (m *Model) handleBan(ban opentivec.Ban, entityID string, ids []opentivec.Identifier) {
	if entityID == "" {
		return
	}
	owner := opentivec.Owner(ban.Host, ban.Tenant)
	in := RiskInput{}
	var deviceKeys []string
	for _, id := range ids {
		switch id.Kind {
		case opentivec.KindSubject:
			in.LinkedAccounts++
		case opentivec.KindIP:
			in.LinkedIPs++
		case opentivec.KindDevice:
			deviceKeys = append(deviceKeys, owner+"\x00"+id.Digest)
		}
	}

	m.mu.Lock()
	for _, dk := range deviceKeys {
		if elem, ok := m.lastFP[dk]; ok {
			entry := elem.Value.(*fpCacheEntry)
			if entry.churnCount > in.ChurnCount {
				in.ChurnCount = entry.churnCount
			}
			if entry.missingRate > in.FeatureMissingRate {
				in.FeatureMissingRate = entry.missingRate
			}
		}
	}
	if len(m.banInputs) >= m.maxCached {
		clear(m.banInputs)
	}
	m.banInputs[ban.Scope()+"\x00"+entityID] = in
	m.mu.Unlock()

	m.Risk.ObserveBan(in)
}

func (m *Model) handleLift(scope, entityID string) {
	if entityID == "" {
		return
	}
	banKey := scope + "\x00" + entityID

	m.mu.Lock()
	in, ok := m.banInputs[banKey]
	if ok {
		delete(m.banInputs, banKey)
	}
	m.mu.Unlock()

	if ok {
		m.Risk.ObserveLift(in)
	}
}

type modelSnapshot struct {
	Version int             `json:"version"`
	Tracker TrackerSnapshot `json:"tracker"`
	Matcher MatcherSnapshot `json:"matcher"`
	Risk    RiskSnapshot    `json:"risk"`
}

// MarshalJSON serializes the full adaptive model state (Tracker, Matcher, Risk) to JSON.
func (m *Model) MarshalJSON() ([]byte, error) {
	snap := modelSnapshot{
		Version: modelSnapshotVersion,
		Tracker: m.Tracker.Snapshot(),
		Matcher: m.Matcher.Snapshot(),
		Risk:    m.Risk.Snapshot(),
	}
	return json.Marshal(snap)
}

// UnmarshalJSON restores the full adaptive model state from JSON.
func (m *Model) UnmarshalJSON(data []byte) error {
	var snap modelSnapshot
	if err := json.Unmarshal(data, &snap); err != nil {
		return err
	}
	if snap.Version != 0 && snap.Version != modelSnapshotVersion {
		return fmt.Errorf("adaptive: unsupported snapshot version %d", snap.Version)
	}
	if m.Tracker == nil {
		m.Tracker = NewFeatureTracker(nil)
	}
	if m.Matcher == nil {
		m.Matcher = NewEntityMatcher(nil, m.Tracker)
	}
	if m.Risk == nil {
		m.Risk = NewRiskScorer()
	}
	m.Tracker.LoadSnapshot(snap.Tracker)
	m.Matcher.LoadSnapshot(snap.Matcher)
	m.Risk.LoadSnapshot(snap.Risk)
	return nil
}

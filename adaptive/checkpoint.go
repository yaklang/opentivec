package adaptive

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/yaklang/opentivec/fingerprint"
	"github.com/yaklang/opentivec/infer"
	"github.com/yaklang/opentivec/telemetry"
)

// CurrentCheckpointVersion is the schema version for adaptive Checkpoint JSON files.
const CurrentCheckpointVersion = 2

// Checkpoint persists resumable online continuous learning state separately from read-only
// infer.MatcherModel and infer.RiskModel serving artifacts.
type Checkpoint struct {
	Version          int                   `json:"version"`
	SavedAt          time.Time             `json:"saved_at"`
	Cursor           string                `json:"cursor,omitempty"`
	BaseProfile      fingerprint.Profile   `json:"base_profile"`
	RiskFeatureSpace string                `json:"risk_feature_space,omitempty"`
	AnchorMatcher    *infer.MatcherModel   `json:"anchor_matcher,omitempty"`
	AnchorRisk       *infer.RiskModel      `json:"anchor_risk,omitempty"`
	ActiveMatcher    *infer.MatcherModel   `json:"active_matcher,omitempty"`
	ActiveRisk       *infer.RiskModel      `json:"active_risk,omitempty"`
	BlockedDigests   []string              `json:"blocked_digests,omitempty"`
	FeedbackLosses   []telemetry.TimeRange `json:"feedback_losses,omitempty"`
	Window           WindowSnapshot        `json:"window"`
	Stats            LearnerStats          `json:"stats"`
}

// Checkpoint exports a point-in-time resumable snapshot of the learner's state.
// When attached to an Engine, Engine's active ModelSnapshot (including nil/cold-start rollback
// states and calibrated Learned=false models) and rollback blocklist are synchronized authoritatively.
func (l *Learner) Checkpoint() Checkpoint {
	l.mu.Lock()
	defer l.mu.Unlock()

	l.syncFromEngineLocked()

	bp := *l.cfg.BaseProfile
	bp.Weights = maps.Clone(l.cfg.BaseProfile.Weights)

	var anchorM, activeM *infer.MatcherModel
	if l.anchorMatcher != nil {
		cp := *l.anchorMatcher
		cp.Profile.Weights = maps.Clone(l.anchorMatcher.Profile.Weights)
		cp.FeatureWeights = maps.Clone(l.anchorMatcher.FeatureWeights)
		anchorM = &cp
	}
	if l.hasExplicitMatcher {
		if m := l.activeMatcher.Load(); m != nil && !l.blockedDigests[m.Digest()] {
			cp := m.Model()
			activeM = &cp
		}
	}

	var anchorR, activeR *infer.RiskModel
	if l.anchorRisk != nil {
		cp := *l.anchorRisk
		anchorR = &cp
	}
	if l.hasExplicitRisk {
		if r := l.activeRisk.Load(); r != nil && !l.blockedDigests[r.Digest()] {
			cp := r.Model()
			activeR = &cp
		}
	}

	blocked := slices.Sorted(maps.Keys(l.blockedDigests))

	losses := l.externalFeedbackLossesLocked(time.Time{})
	l.stats.UntrackedRiskEvents += l.window.drainDecisionDrops()

	return Checkpoint{
		Version:          CurrentCheckpointVersion,
		SavedAt:          l.cfg.Now(),
		Cursor:           l.cursor,
		BaseProfile:      bp,
		RiskFeatureSpace: l.cfg.RiskFeatureSpace,
		AnchorMatcher:    anchorM,
		AnchorRisk:       anchorR,
		ActiveMatcher:    activeM,
		ActiveRisk:       activeR,
		BlockedDigests:   blocked,
		FeedbackLosses:   losses,
		Window:           l.window.snapshot(),
		Stats:            l.stats,
	}
}

// MarshalCheckpoint serializes the learner's Checkpoint as compact JSON.
func (l *Learner) MarshalCheckpoint() ([]byte, error) {
	cp := l.Checkpoint()
	raw, err := json.Marshal(cp)
	if err != nil {
		return nil, err
	}
	return append(raw, '\n'), nil
}

// SaveCheckpoint atomically writes the learner's Checkpoint JSON to path.
func (l *Learner) SaveCheckpoint(path string) error {
	if path == "" {
		return errors.New("adaptive: empty checkpoint path")
	}
	raw, err := l.MarshalCheckpoint()
	if err != nil {
		return err
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".otv-checkpoint-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	_, writeErr := tmp.Write(raw)
	closeErr := tmp.Close()
	if writeErr != nil {
		_ = os.Remove(tmpName)
		return writeErr
	}
	if closeErr != nil {
		_ = os.Remove(tmpName)
		return closeErr
	}
	if err := os.Rename(tmpName, path); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	return nil
}

// LoadCheckpoint restores a Learner from a saved JSON Checkpoint file.
func LoadCheckpoint(path string, cfg Config) (*Learner, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return UnmarshalCheckpoint(raw, cfg)
}

// UnmarshalCheckpoint restores a Learner from serialized Checkpoint JSON bytes.
func UnmarshalCheckpoint(data []byte, cfg Config) (*Learner, error) {
	var cp Checkpoint
	if err := json.Unmarshal(data, &cp); err != nil {
		return nil, err
	}
	return FromCheckpoint(cp, cfg)
}

// FromCheckpoint constructs a Learner restored from cp, validating frozen base-profile compatibility,
// preserving calibrated Learned=false models, and stripping any active model whose digest is blocklisted.
func FromCheckpoint(cp Checkpoint, cfg Config) (*Learner, error) {
	if cp.Version != CurrentCheckpointVersion {
		return nil, fmt.Errorf("adaptive: unsupported checkpoint version %d", cp.Version)
	}
	if n := len(cp.Window.RiskNamespaces); n > maxRiskNamespaces {
		return nil, fmt.Errorf("adaptive: checkpoint has %d risk namespaces, limit is %d", n, maxRiskNamespaces)
	}
	cpProfile := cp.BaseProfile
	if cfg.BaseProfile != nil && !infer.SameBaseProfile(cfg.BaseProfile, &cpProfile) {
		return nil, errors.New("adaptive: checkpoint BaseProfile conflicts with configured BaseProfile")
	}
	cfg.BaseProfile = &cpProfile
	cfg.BaseMatcher = nil
	cfg.BaseRisk = nil

	blockedSet := make(map[string]bool, len(cp.BlockedDigests))
	for _, d := range cp.BlockedDigests {
		if d != "" {
			blockedSet[d] = true
		}
	}

	var anchorM *infer.Matcher
	if cp.AnchorMatcher != nil {
		am, err := infer.NewMatcher(*cp.AnchorMatcher)
		if err != nil {
			return nil, fmt.Errorf("adaptive: invalid checkpoint anchor matcher: %w", err)
		}
		if !infer.SameBaseProfile(&cpProfile, am.Profile()) {
			return nil, errors.New("adaptive: checkpoint anchor matcher profile conflicts with checkpoint BaseProfile")
		}
		anchorM = am
	}
	var anchorR *infer.RiskScorer
	if cp.AnchorRisk != nil {
		ar, err := infer.NewRiskScorer(*cp.AnchorRisk)
		if err != nil {
			return nil, fmt.Errorf("adaptive: invalid checkpoint anchor risk model: %w", err)
		}
		anchorR = ar
	}

	if cp.ActiveMatcher != nil {
		m, err := infer.NewMatcher(*cp.ActiveMatcher)
		if err != nil {
			return nil, fmt.Errorf("adaptive: invalid checkpoint active matcher: %w", err)
		}
		if !infer.SameBaseProfile(&cpProfile, m.Profile()) {
			return nil, errors.New("adaptive: checkpoint active matcher profile conflicts with checkpoint BaseProfile")
		}
		if !blockedSet[m.Digest()] {
			cfg.BaseMatcher = m
		}
	}
	if cfg.RiskFeatureSpace == "" && cp.RiskFeatureSpace != "" {
		cfg.RiskFeatureSpace = cp.RiskFeatureSpace
	}
	if cp.ActiveRisk != nil {
		r, err := infer.NewRiskScorer(*cp.ActiveRisk)
		if err != nil {
			return nil, fmt.Errorf("adaptive: invalid checkpoint active risk scorer: %w", err)
		}
		if cfg.RiskFeatureSpace == "" {
			cfg.RiskFeatureSpace = r.FeatureSpace()
		}
		if !blockedSet[r.Digest()] {
			cfg.BaseRisk = r
		}
	} else if anchorR != nil && cfg.RiskFeatureSpace == "" {
		cfg.RiskFeatureSpace = anchorR.FeatureSpace()
	}

	l, err := New(cfg)
	if err != nil {
		return nil, err
	}
	l.mu.Lock()
	defer l.mu.Unlock()

	// Apply the same fallback order as live rollback after restoring the blocklist.
	if anchorM != nil {
		mCopy := anchorM.Model()
		l.anchorMatcher = &mCopy
	}
	if anchorR != nil {
		rCopy := anchorR.Model()
		l.anchorRisk = &rCopy
	}
	for d := range blockedSet {
		l.blockedDigests[d] = true
	}
	l.sanitizeAnchorsLocked()
	l.persistedLosses.restore(cp.FeedbackLosses)
	l.cursor = cp.Cursor
	l.stats = cp.Stats
	l.window.restore(cp.Window)
	return l, nil
}

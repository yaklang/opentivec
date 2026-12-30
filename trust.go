package opentivec

import (
	"math"
	"time"
)

// TrustLevel classifies how much positive trust an entity has earned.
// By design (fail-closed), entities without strong identities (IP-only or weak signals)
// always receive TrustNone so attackers behind shared NATs cannot inherit benign trust.
type TrustLevel string

const (
	TrustNone   TrustLevel = "none"   // score == 0 (no strong identity, fresh device, or vetoed)
	TrustLow    TrustLevel = "low"    // 0 < score < 0.50
	TrustMedium TrustLevel = "medium" // 0.50 <= score < 0.80
	TrustHigh   TrustLevel = "high"   // score >= 0.80
)

// EvidenceCertainty represents how conclusive a WAF/detection rule hit is for a single request.
type EvidenceCertainty string

const (
	// EvidenceCertain indicates unambiguous exploit syntax (e.g. verified SQLi/RCE/CVE payload).
	// Certain evidence is NEVER downgraded by entity trust.
	EvidenceCertain EvidenceCertainty = "certain"
	// EvidenceAmbiguous indicates a noisy or context-dependent rule hit prone to false positives.
	EvidenceAmbiguous EvidenceCertainty = "ambiguous"
	// EvidenceWeak indicates a low-confidence heuristic or anomaly signal.
	EvidenceWeak EvidenceCertainty = "weak"
)

// PolicyAction is the enforcement action resolved from EvidenceCertainty x TrustAssessment.
type PolicyAction string

const (
	ActionBlock     PolicyAction = "block"
	ActionChallenge PolicyAction = "challenge"
	ActionMonitor   PolicyAction = "monitor"
)

// TrustConfig configures fail-closed entity trust scoring.
type TrustConfig struct {
	// MinDeviceAge is the minimum age a signed device token must reach before earning trust.
	// Defaults to 6 hours so ephemeral/freshly-issued devices receive zero trust.
	MinDeviceAge time.Duration
	// MatureDeviceAge is the device age at which device-age trust saturates (default 7 days).
	MatureDeviceAge time.Duration
	// CleanHistoryHorizon is the clean-history duration at which the history bonus saturates (default 7 days).
	CleanHistoryHorizon time.Duration
	// RequireFingerprint prevents a device token from earning device-age trust unless a browser
	// fingerprint has been recorded for that credential. A verified subject still retains its
	// subject trust, preventing script clients from inflating trust with empty cookies.
	RequireFingerprint bool
	// MaxFeatureMissingRate, when > 0, vetoes trust (TrustNone, "incomplete_fingerprint") when a
	// recorded fingerprint is missing more than this fraction of required profile features (e.g. 0.5).
	MaxFeatureMissingRate float64
}

const (
	defaultTrustMinDeviceAge        = 6 * time.Hour
	defaultTrustMatureDeviceAge     = 7 * 24 * time.Hour
	defaultTrustCleanHistoryHorizon = 7 * 24 * time.Hour
)

func (c TrustConfig) normalized() TrustConfig {
	if c.MinDeviceAge <= 0 {
		c.MinDeviceAge = defaultTrustMinDeviceAge
	}
	if c.MatureDeviceAge <= c.MinDeviceAge {
		c.MatureDeviceAge = max(defaultTrustMatureDeviceAge, c.MinDeviceAge*2)
	}
	if c.CleanHistoryHorizon <= 0 {
		c.CleanHistoryHorizon = defaultTrustCleanHistoryHorizon
	}
	return c
}

// TrustInput captures the strong-identity and veto signals used to assess entity trust.
type TrustInput struct {
	HasVerifiedSubject bool
	HasDeviceIdentity  bool
	HasFingerprint     bool
	FeatureMissingRate float64
	DeviceAge          time.Duration
	CleanHistoryAge    time.Duration
	ActiveBan          bool
	Flagged            bool // banned now or within the last 7 days
	TwinSplit          bool
	Signals            []string // cross-layer, anti-fingerprint, or cadence anomaly signals
	SignalsUnknown     bool     // true when Signals may be incomplete because a lookup failed
}

// TrustAssessment is the explainable, fail-closed trust score for a visitor entity.
type TrustAssessment struct {
	Score      float64    `json:"score"`
	Level      TrustLevel `json:"level"`
	VetoReason string     `json:"veto_reason,omitempty"`
	Reasons    []string   `json:"reasons,omitempty"`
}

// vetoSignals are anomaly signals that immediately zero out positive entity trust.
// webrtc_mismatch and tls_client_mismatch are not among them: split-tunnel VPNs and antivirus
// software of ordinary users cause them too.
var vetoSignals = map[string]bool{
	SignalHeaderMismatch:     true,
	SignalTLSMismatch:        true,
	SignalCanvasNoise:        true,
	SignalEnvMismatch:        true,
	SignalWorkerMismatch:     true,
	SignalProtoTamper:        true,
	SignalFingerprintChurn:   true,
	SignalWebDriver:          true,
	SignalChromeInconsistent: true,
	SignalGPUOSMismatch:      true,
	SignalBotCadence:         true,
	SignalIdentityDrift:      true,
	SignalEngineMismatch:     true,
	SignalRoboticInput:       true,
}

// AssessTrust computes a fail-closed TrustAssessment from strong identity and veto signals.
//
// Invariants:
//  1. Any active ban, 7-day ban history (Flagged), twin split, or adversarial/cross-layer signal
//     immediately vetoes trust to 0 (TrustNone). So does a failed signal lookup (SignalsUnknown).
//  2. Visitors without a verified subject or an established device token (age >= MinDeviceAge)
//     always receive 0 (TrustNone); IP-only or weak-signal entities never accumulate trust.
func AssessTrust(in TrustInput, cfg TrustConfig) TrustAssessment {
	cfg = cfg.normalized()

	if in.ActiveBan {
		return TrustAssessment{Level: TrustNone, VetoReason: "active_ban"}
	}
	if in.Flagged {
		return TrustAssessment{Level: TrustNone, VetoReason: "recent_ban_history"}
	}
	if in.TwinSplit {
		return TrustAssessment{Level: TrustNone, VetoReason: "twin_split"}
	}
	for _, sig := range in.Signals {
		if vetoSignals[sig] {
			return TrustAssessment{Level: TrustNone, VetoReason: "signal:" + sig}
		}
	}
	if in.SignalsUnknown {
		return TrustAssessment{Level: TrustNone, VetoReason: "signals_unknown"}
	}
	if !math.IsNaN(cfg.MaxFeatureMissingRate) && !math.IsInf(cfg.MaxFeatureMissingRate, 0) &&
		cfg.MaxFeatureMissingRate > 0 && in.HasFingerprint && in.FeatureMissingRate > cfg.MaxFeatureMissingRate {
		return TrustAssessment{Level: TrustNone, VetoReason: "incomplete_fingerprint"}
	}

	deviceEligible := in.HasDeviceIdentity && (!cfg.RequireFingerprint || in.HasFingerprint)
	establishedDevice := deviceEligible && in.DeviceAge >= cfg.MinDeviceAge
	if !in.HasVerifiedSubject && !establishedDevice {
		if in.HasDeviceIdentity && cfg.RequireFingerprint && !in.HasFingerprint {
			return TrustAssessment{Level: TrustNone, VetoReason: "missing_fingerprint"}
		}
		if in.HasDeviceIdentity {
			return TrustAssessment{Level: TrustNone, VetoReason: "device_too_new"}
		}
		return TrustAssessment{Level: TrustNone, VetoReason: "no_strong_identity"}
	}

	var score float64
	var reasons []string

	if in.HasVerifiedSubject {
		score += 0.55
		reasons = append(reasons, "verified_subject")
	}

	if establishedDevice {
		// Smooth log ramp from 0.25 at MinDeviceAge up to 0.45 at MatureDeviceAge.
		excess := (in.DeviceAge - cfg.MinDeviceAge).Hours()
		span := (cfg.MatureDeviceAge - cfg.MinDeviceAge).Hours()
		ratio := math.Log1p(excess) / math.Log1p(span)
		if ratio > 1 {
			ratio = 1
		}
		if ratio < 0 {
			ratio = 0
		}
		score += 0.25 + 0.20*ratio
		reasons = append(reasons, "established_device")
	}

	if in.CleanHistoryAge > 0 {
		ratio := math.Log1p(in.CleanHistoryAge.Hours()) / math.Log1p(cfg.CleanHistoryHorizon.Hours())
		if ratio > 1 {
			ratio = 1
		}
		score += 0.15 * ratio
		reasons = append(reasons, "clean_history")
	}

	if score > 1.0 {
		score = 1.0
	}

	return TrustAssessment{
		Score:   math.Round(score*1000) / 1000,
		Level:   trustLevelFromScore(score),
		Reasons: reasons,
	}
}

func trustLevelFromScore(score float64) TrustLevel {
	switch {
	case score >= 0.80:
		return TrustHigh
	case score >= 0.50:
		return TrustMedium
	case score > 0:
		return TrustLow
	default:
		return TrustNone
	}
}

// ResolveAction combines single-request rule EvidenceCertainty with fail-closed entity TrustAssessment.
//   - EvidenceCertain: ALWAYS returns ActionBlock (trust never weakens high-certainty detection).
//   - EvidenceAmbiguous: TrustHigh -> ActionMonitor, TrustMedium -> ActionChallenge, TrustLow/None -> ActionBlock.
//   - EvidenceWeak: TrustMedium/High -> ActionMonitor, TrustLow/None -> ActionChallenge.
func ResolveAction(certainty EvidenceCertainty, trust TrustAssessment) PolicyAction {
	switch certainty {
	case EvidenceCertain:
		return ActionBlock
	case EvidenceAmbiguous:
		switch trust.Level {
		case TrustHigh:
			return ActionMonitor
		case TrustMedium:
			return ActionChallenge
		default:
			return ActionBlock
		}
	case EvidenceWeak:
		switch trust.Level {
		case TrustHigh, TrustMedium:
			return ActionMonitor
		default:
			return ActionChallenge
		}
	default:
		return ActionBlock
	}
}

// Package telemetry defines the privacy-preserving event contract shared between
// online visitor identification and offline model training.
package telemetry

import (
	"time"

	"github.com/yaklang/opentivec/fingerprint"
)

// CurrentVersion is the current schema version for telemetry Event records.
const CurrentVersion = 1

// EventKind identifies the lifecycle event recorded in an Event envelope.
type EventKind string

const (
	KindFinger    EventKind = "finger"
	KindRecover   EventKind = "recover"
	KindTwinSplit EventKind = "twin_split"
	KindDecision  EventKind = "decision"
	KindBan       EventKind = "ban"
	KindLift      EventKind = "lift"
	KindFeedback  EventKind = "feedback"
)

// FeedbackLabel classifies a domain-agnostic security operations supervision signal.
type FeedbackLabel string

const (
	FeedbackFalsePositive    FeedbackLabel = "false_positive"
	FeedbackFalseNegative    FeedbackLabel = "false_negative"
	FeedbackAPIHarm          FeedbackLabel = "api_harm"
	FeedbackAttackerVerdict  FeedbackLabel = "attacker_verdict"
	FeedbackChallengeOutcome FeedbackLabel = "challenge_outcome"
	FeedbackManualLift       FeedbackLabel = "manual_lift"
)

// ChallengeOutcome classifies the terminal result of an interactive verification challenge.
type ChallengeOutcome string

const (
	ChallengePassed  ChallengeOutcome = "passed"
	ChallengeFailed  ChallengeOutcome = "failed"
	ChallengeExpired ChallengeOutcome = "expired"
)

// IsFeedbackKind reports whether kind carries supervision feedback
// (recover, twin_split, ban, lift, feedback) that must be prioritized
// over high-volume background observations.
func IsFeedbackKind(kind EventKind) bool {
	switch kind {
	case KindRecover, KindTwinSplit, KindBan, KindLift, KindFeedback:
		return true
	default:
		return false
	}
}

// Event is a single JSONL-serializable lifecycle record emitted by the online engine.
// Raw tokens, cookies, IPs, and raw user identifiers are never stored in Event payloads.
type Event struct {
	Version int       `json:"version"`
	ID      string    `json:"id,omitempty"`
	Kind    EventKind `json:"kind"`
	Time    time.Time `json:"time"`
	Owner   string    `json:"owner"`

	Finger    *FingerEvent    `json:"finger,omitempty"`
	Recover   *RecoverEvent   `json:"recover,omitempty"`
	TwinSplit *TwinSplitEvent `json:"twin_split,omitempty"`
	Decision  *DecisionEvent  `json:"decision,omitempty"`
	Ban       *BanEvent       `json:"ban,omitempty"`
	Lift      *LiftEvent      `json:"lift,omitempty"`
	Feedback  *FeedbackEvent  `json:"feedback,omitempty"`
}

// DigestRef identifies a digested visitor attribute without display labels or raw PII/IP strings.
type DigestRef struct {
	Kind   string `json:"kind"`
	Digest string `json:"digest"`
	Linked bool   `json:"linked,omitempty"`
}

// RiskFeatures captures the 13 point-in-time entity risk primitives observed at decision or ban time.
type RiskFeatures struct {
	ChurnCount          int     `json:"churn_count,omitempty"`
	CanvasNoise         bool    `json:"canvas_noise,omitempty"`
	EnvMismatch         bool    `json:"env_mismatch,omitempty"`
	FeatureMissingRate  float64 `json:"feature_missing_rate,omitempty"`
	LinkedAccounts      int     `json:"linked_accounts,omitempty"`
	LinkedIPs           int     `json:"linked_ips,omitempty"`
	NewIdentityOnBusyIP bool    `json:"new_identity_on_busy_ip,omitempty"`
	PriorBans           int     `json:"prior_bans,omitempty"`
	WorkerMismatch      bool    `json:"worker_mismatch,omitempty"`
	ProtoTamper         bool    `json:"proto_tamper,omitempty"`
	HeaderMismatch      bool    `json:"header_mismatch,omitempty"`
	TLSMismatch         bool    `json:"tls_mismatch,omitempty"`
	BotCadence          bool    `json:"bot_cadence,omitempty"`
}

// FingerEvent records one scoped fingerprint observation bound to a device and credential instance.
type FingerEvent struct {
	DeviceDigest string               `json:"device_digest"`
	TokenDigest  string               `json:"token_digest,omitempty"`
	Source       string               `json:"source,omitempty"`
	Probation    bool                 `json:"probation,omitempty"`
	Features     fingerprint.Features `json:"features"`
	Churn        int                  `json:"churn,omitempty"`
	// FirstSeen is when the device identity was issued.
	FirstSeen time.Time `json:"first_seen,omitzero"`
	// NetworkDigest identifies the client's /24 (IPv4) or /48 (IPv6) network.
	NetworkDigest string `json:"network_digest,omitempty"`
}

// RecoverEvent records the baseline Candidate fingerprint and incoming Current fingerprint
// matched during a fingerprint-based device recovery, keyed by the newly issued TokenDigest.
type RecoverEvent struct {
	DeviceDigest string               `json:"device_digest"`
	TokenDigest  string               `json:"token_digest"`
	Candidate    fingerprint.Features `json:"candidate"`
	Current      fingerprint.Features `json:"current"`
	Account      bool                 `json:"account,omitempty"`
	// View identifies which stored fingerprint snapshot matched ("" for live baseline, "anchor"
	// for a preserved pre-ban anchor) so offline training can exclude historical views.
	View string `json:"view,omitempty"`
}

// TwinSplitEvent records that a previously issued credential (OldDeviceDigest, OldTokenDigest)
// conflicted with an established or earlier credential and was split into (NewDeviceDigest, NewTokenDigest).
type TwinSplitEvent struct {
	OldDeviceDigest string `json:"old_device_digest"`
	OldTokenDigest  string `json:"old_token_digest,omitempty"`
	NewDeviceDigest string `json:"new_device_digest"`
	NewTokenDigest  string `json:"new_token_digest"`
}

// RiskBehaviorFeatures captures the 7 longitudinal entity behavior primitives for risk20.v2.
type RiskBehaviorFeatures struct {
	ActiveDays       int     `json:"active_days,omitempty"`
	OKCount          int     `json:"ok_count,omitempty"`
	DecayedR         float64 `json:"decayed_r,omitempty"`
	Slow7d           int     `json:"slow_7d,omitempty"`
	Slow7dCap        int     `json:"slow_7d_cap,omitempty"`
	E2Shapes24h      int     `json:"e2_shapes_24h,omitempty"`
	E2ShapeQuota24h  int     `json:"e2_shape_quota_24h,omitempty"`
	DriftSeverity    float64 `json:"drift_severity,omitempty"`
	SharedEgressFlag bool    `json:"shared_egress_flag,omitempty"`
}

// DecisionEvent records an evaluated request's digested identifiers and point-in-time risk primitives.
type DecisionEvent struct {
	DeviceDigest string                `json:"device_digest,omitempty"`
	TokenDigest  string                `json:"token_digest,omitempty"`
	Identifiers  []DigestRef           `json:"identifiers,omitempty"`
	Allowed      bool                  `json:"allowed"`
	Exempt       bool                  `json:"exempt,omitempty"`
	SharedNet    bool                  `json:"shared_net,omitempty"`
	BusyEgress   bool                  `json:"busy_egress,omitempty"`
	Signals      []string              `json:"signals,omitempty"`
	Risk         RiskFeatures          `json:"risk"`
	RiskBehavior *RiskBehaviorFeatures `json:"risk_behavior,omitempty"`
	RiskScore    float64               `json:"risk_score,omitempty"`
}

// BanEvent records an enforced ban entity, its digested identifiers, and optional point-in-time trigger features.
type BanEvent struct {
	Scope       string        `json:"scope"`
	EntityID    string        `json:"entity_id"`
	Source      string        `json:"source,omitempty"`
	Reason      string        `json:"reason,omitempty"`
	Identifiers []DigestRef   `json:"identifiers,omitempty"`
	Trigger     *RiskFeatures `json:"trigger,omitempty"`
}

// LiftEvent records an administrative or operational ban lift, explicitly distinguishing
// confirmed false positives from routine policy or expiry adjustments.
type LiftEvent struct {
	Scope         string `json:"scope"`
	EntityID      string `json:"entity_id"`
	Reason        string `json:"reason,omitempty"`
	FalsePositive bool   `json:"false_positive,omitempty"`
}

// FeedbackEvent records external security operations or verification supervision feedback
// (such as false_positive, false_negative, api_harm, attacker_verdict, challenge_outcome,
// or manual_lift) without coupling to any specific detection engine or rule format.
type FeedbackEvent struct {
	// Set Scope to the ban's site when reporting an EntityID for a
	// site-scoped ban under a tenant owner.
	Scope       string                `json:"scope,omitempty"`
	EntityID    string                `json:"entity_id,omitempty"`
	Label       FeedbackLabel         `json:"label"`
	Outcome     string                `json:"outcome,omitempty"`
	Confidence  float64               `json:"confidence,omitempty"`
	Source      string                `json:"source,omitempty"`
	Reason      string                `json:"reason,omitempty"`
	Identifiers []DigestRef           `json:"identifiers,omitempty"`
	Features    *RiskFeatures         `json:"features,omitempty"`
	Behavior    *RiskBehaviorFeatures `json:"behavior,omitempty"`
}

package opentivec

import (
	"context"
	"math"
	"net/http"
	"time"
)

// ActionAllow permits a request without friction or downgrade.
const ActionAllow PolicyAction = "allow"

// IsolationScope specifies the blast-radius boundary for an enforcement action.
type IsolationScope string

const (
	// IsolationScopeNone indicates no isolation or enforcement is required.
	IsolationScopeNone IsolationScope = "none"
	// IsolationScopeEntityOnly isolates only the specific offending device, account, or soft entity,
	// leaving the shared egress IP untouched for other users behind the same office NAT.
	IsolationScopeEntityOnly IsolationScope = "entity_only"
	// IsolationScopeUnverifiedOnly applies friction only to fresh or unverified identities
	// arriving from a shared egress during an active incident, sparing established devices.
	IsolationScopeUnverifiedOnly IsolationScope = "unverified_only"
	// IsolationScopeEntityAndIP allows isolating both the offending entity and its individual IP.
	IsolationScopeEntityAndIP IsolationScope = "entity_and_ip"
)

const (
	defaultEgressBlockRiskThreshold     = 80.0
	defaultEgressChallengeRiskThreshold = 40.0
)

// EgressIsolationPolicy defines fine-grained shared-egress / office-NAT protection rules.
// Behind a shared egress (busy egress, corporate NAT CIDR, CGNAT, or private network),
// enforcement is strictly scoped to offending entities or unverified newcomers so that
// established benign devices sharing the same exit IP are never collaterally downgraded or blocked.
type EgressIsolationPolicy struct {
	// MinEstablishedDeviceAge is the minimum signed device token age required for a clean
	// device without a verified account to be treated as an established office device.
	// Defaults to 1h (matching Engine's busy-egress device age).
	MinEstablishedDeviceAge time.Duration
	// MinProtectedTrust is the minimum positive TrustLevel that qualifies an entity for
	// shared-egress collateral protection. Defaults to TrustLow.
	MinProtectedTrust TrustLevel
	// BlockRiskThreshold is the entity ledger risk score at which the entity itself is blocked.
	// Defaults to 80.
	BlockRiskThreshold float64
	// ChallengeRiskThreshold is the entity ledger risk score at which the entity is challenged.
	// Defaults to 40.
	ChallengeRiskThreshold float64
	// ChallengeUnverifiedOnIncident controls whether fresh/unverified identities behind a shared
	// egress are challenged while an active incident exists on that exit IP. Defaults to true.
	ChallengeUnverifiedOnIncident *bool
	// ProtectAllSharedNetworks enables NAT protection for all SharedNetwork classifications
	// (busy_egress, shared_egress CIDR, CGNAT, private). When false, only BusyEgress is protected.
	// Defaults to true.
	ProtectAllSharedNetworks *bool
}

// DefaultEgressIsolationPolicy returns the recommended office-NAT / shared-egress isolation policy.
func DefaultEgressIsolationPolicy() EgressIsolationPolicy {
	challengeUnverified := true
	protectAllShared := true
	return EgressIsolationPolicy{
		MinEstablishedDeviceAge:       defaultBusyEgressDeviceAge,
		MinProtectedTrust:             TrustLow,
		BlockRiskThreshold:            defaultEgressBlockRiskThreshold,
		ChallengeRiskThreshold:        defaultEgressChallengeRiskThreshold,
		ChallengeUnverifiedOnIncident: &challengeUnverified,
		ProtectAllSharedNetworks:      &protectAllShared,
	}
}

func (p EgressIsolationPolicy) normalized() EgressIsolationPolicy {
	if p.MinEstablishedDeviceAge <= 0 {
		p.MinEstablishedDeviceAge = defaultBusyEgressDeviceAge
	}
	if p.MinProtectedTrust == "" || p.MinProtectedTrust == TrustNone {
		p.MinProtectedTrust = TrustLow
	}
	if p.BlockRiskThreshold <= 0 || math.IsNaN(p.BlockRiskThreshold) || math.IsInf(p.BlockRiskThreshold, 0) {
		p.BlockRiskThreshold = defaultEgressBlockRiskThreshold
	}
	if p.ChallengeRiskThreshold <= 0 || math.IsNaN(p.ChallengeRiskThreshold) || math.IsInf(p.ChallengeRiskThreshold, 0) {
		p.ChallengeRiskThreshold = defaultEgressChallengeRiskThreshold
	}
	if p.ChallengeRiskThreshold > p.BlockRiskThreshold {
		p.ChallengeRiskThreshold = p.BlockRiskThreshold
	}
	if p.ChallengeUnverifiedOnIncident == nil {
		t := true
		p.ChallengeUnverifiedOnIncident = &t
	}
	if p.ProtectAllSharedNetworks == nil {
		t := true
		p.ProtectAllSharedNetworks = &t
	}
	return p
}

// EgressEvaluationInput carries the identity, shared-egress context, entity risk snapshot,
// and single-request detection certainty needed to compute an EgressDecision.
type EgressEvaluationInput struct {
	SharedNetwork        bool
	SharedReason         string
	BusyEgress           bool
	HasVerifiedSubject   bool
	HasDeviceIdentity    bool
	HasFingerprint       bool
	FeatureMissingRate   float64
	DeviceAge            time.Duration
	Trust                TrustAssessment
	TrustConfig          *TrustConfig // optional trust scoring config used when re-evaluating collateral IP bans
	Risk                 RiskSnapshot
	Certainty            EvidenceCertainty
	Signals              []string
	SignalsUnknown       bool // true when Signals may be incomplete because a lookup failed
	TwinSplit            bool // true when the request credential conflicted as a cloned twin
	EntityFlagged        bool // true when the entity's strong identity (subject/device) has recent ban history
	EntityBanHit         bool // true when a strong entity identifier (device/subject/session) matched an active ban
	EgressIncidentActive bool // true when another entity on this exit IP has an active incident
	EgressIPHitOnly      bool // true when the request only matched an IP-level ban/throttle
}

// EgressDecision is the fine-grained enforcement decision returned by EgressIsolationPolicy.
type EgressDecision struct {
	Action     PolicyAction   `json:"action"`
	Scope      IsolationScope `json:"scope"`
	Protected  bool           `json:"protected"`
	AllowIPBan bool           `json:"allow_ip_ban"`
	Reason     string         `json:"reason"`
}

// EgressInputFromDecision constructs an EgressEvaluationInput from a Decision without an Engine.
// trustCfg is optional and falls back to default TrustConfig when nil.
// When calling from an Engine-backed gateway, prefer Engine.BuildEgressInput or Engine.EvaluateEgress
// so recent subject/device ban history and the Engine's effective TrustConfig are applied automatically.
func EgressInputFromDecision(dec Decision, risk RiskSnapshot, certainty EvidenceCertainty, now time.Time, trustCfg *TrustConfig) EgressEvaluationInput {
	var deviceAge time.Duration
	if dec.DeviceID != "" && !dec.DeviceIssued.IsZero() && now.After(dec.DeviceIssued) {
		deviceAge = now.Sub(dec.DeviceIssued)
	}
	ipHitOnly := len(dec.Hits) > 0
	for _, h := range dec.Hits {
		if h.MatchedKind != KindIP {
			ipHitOnly = false
			break
		}
	}
	var cfgCopy *TrustConfig
	if trustCfg != nil {
		cp := *trustCfg
		cfgCopy = &cp
	}
	return EgressEvaluationInput{
		SharedNetwork:      dec.SharedNetwork,
		SharedReason:       dec.SharedReason,
		BusyEgress:         dec.BusyEgress || dec.SharedReason == SharedReasonBusyEgress,
		HasVerifiedSubject: dec.Subject != "",
		HasDeviceIdentity:  dec.DeviceID != "",
		HasFingerprint:     dec.HasFingerprint,
		FeatureMissingRate: dec.FeatureMissingRate,
		DeviceAge:          deviceAge,
		Trust:              dec.Trust,
		TrustConfig:        cfgCopy,
		Risk:               risk,
		Certainty:          certainty,
		Signals:            dec.Signals,
		SignalsUnknown:     dec.SignalsUnknown,
		TwinSplit:          dec.TwinSplit || dec.Trust.VetoReason == "twin_split",
		EntityFlagged:      dec.Trust.VetoReason == "recent_ban_history",
		EntityBanHit:       len(dec.Hits) > 0 && !ipHitOnly,
		EgressIPHitOnly:    ipHitOnly,
	}
}

// BuildEgressInput builds a complete EgressEvaluationInput from an Engine Decision.
// It propagates the Engine's effective TrustConfig and checks the Store for 7-day subject and
// device ban history whenever Engine.Evaluate short-circuited (such as a collateral IP-only ban
// behind a shared egress or a young device token below TrustConfig.MinDeviceAge).
func (e *Engine) BuildEgressInput(ctx context.Context, r *http.Request, dec Decision, risk RiskSnapshot, certainty EvidenceCertainty) EgressEvaluationInput {
	now := e.now()
	trustCfg := e.trustCfg
	in := EgressInputFromDecision(dec, risk, certainty, now, &trustCfg)
	if in.EntityFlagged || in.EntityBanHit || in.TwinSplit || r == nil {
		return in
	}
	needsFlagCheck := in.EgressIPHitOnly ||
		(in.HasDeviceIdentity && dec.Trust.Level == TrustNone)
	if !needsFlagCheck {
		return in
	}
	if ctx == nil {
		ctx = r.Context()
	}
	if e.entityRecentlyFlagged(ctx, r.Host, e.tenant(r), dec.Subject, dec.DeviceID, now) {
		in.EntityFlagged = true
	}
	return in
}

// EvaluateEgress evaluates policy against an Engine Decision using Engine.BuildEgressInput.
func (e *Engine) EvaluateEgress(ctx context.Context, r *http.Request, dec Decision, risk RiskSnapshot, certainty EvidenceCertainty, policy EgressIsolationPolicy) EgressDecision {
	return policy.Evaluate(e.BuildEgressInput(ctx, r, dec, risk, certainty))
}

func (e *Engine) entityRecentlyFlagged(ctx context.Context, host, tenant, subject, deviceID string, now time.Time) bool {
	if subject != "" {
		subID := Identifier{Kind: KindSubject, Digest: IdentityDigest(e.secret, KindSubject, subject)}
		if flagged, err := e.store.Flagged(ctx, host, tenant, subID, now); err != nil || flagged {
			return true
		}
	}
	if deviceID != "" {
		if flagged, err := e.store.Flagged(ctx, host, tenant, e.deviceIdentifier(deviceID), now); err != nil || flagged {
			return true
		}
	}
	return false
}

// IsProtectedSharedEgress reports whether shared-egress isolation protection applies.
func (p EgressIsolationPolicy) IsProtectedSharedEgress(sharedNetwork, busyEgress bool, sharedReason string) bool {
	p = p.normalized()
	if busyEgress || sharedReason == SharedReasonBusyEgress {
		return true
	}
	if !*p.ProtectAllSharedNetworks {
		return false
	}
	return sharedNetwork || sharedReason != ""
}

// AllowsIPBan reports whether an IP-level ban may be issued for this network classification.
// Protected shared egresses never allow IP-level bans.
func (p EgressIsolationPolicy) AllowsIPBan(sharedNetwork, busyEgress bool, sharedReason string) bool {
	return !p.IsProtectedSharedEgress(sharedNetwork, busyEgress, sharedReason)
}

// Evaluate determines the enforcement action and isolation scope for a request.
//
// Guarantees:
//  1. Unambiguous exploit evidence (EvidenceCertain) and entity-frozen/high-risk states
//     always enforce ActionBlock, but behind a shared egress they isolate only the offending
//     entity (IsolationScopeEntityOnly, AllowIPBan=false).
//  2. Behind a shared egress, established clean devices with positive trust or established
//     device tokens are never collaterally downgraded, challenged, or blocked due to another
//     device's incident or an IP-level hit on the same exit IP.
//  3. Fresh/unverified identities behind an incident-active shared egress receive targeted
//     challenges (IsolationScopeUnverifiedOnly) without touching established peers.
func (p EgressIsolationPolicy) Evaluate(in EgressEvaluationInput) EgressDecision {
	p = p.normalized()
	shared := p.IsProtectedSharedEgress(in.SharedNetwork, in.BusyEgress, in.SharedReason)
	hasAdversarialSignal := hasVetoSignal(in.Signals)
	effectiveTrust := effectiveTrustForEgress(in, shared, hasAdversarialSignal)
	established := isEstablishedCleanEntity(in, effectiveTrust, hasAdversarialSignal, p)

	if in.Certainty == EvidenceCertain {
		return blockDecision(shared, "certain_evidence_blocked", "certain_evidence_entity_isolated")
	}
	if in.EntityBanHit {
		return blockDecision(shared, "entity_ban_active", "shared_egress_entity_ban_isolated")
	}
	if in.Risk.Frozen {
		return blockDecision(shared, "entity_risk_frozen", "shared_egress_entity_frozen")
	}
	if in.Risk.Score >= p.BlockRiskThreshold {
		return blockDecision(shared, "entity_risk_threshold", "shared_egress_entity_risk_blocked")
	}

	if dec, handled := evaluateDirectEvidence(in, effectiveTrust, shared, hasAdversarialSignal, p); handled {
		return dec
	}
	return evaluateEgressCollateral(in, shared, established, p)
}

func evaluateDirectEvidence(in EgressEvaluationInput, trust TrustAssessment, shared, hasSignal bool, p EgressIsolationPolicy) (EgressDecision, bool) {
	if in.Certainty == EvidenceAmbiguous || in.Certainty == EvidenceWeak {
		action := ResolveAction(in.Certainty, trust)
		reason := "rule_" + string(in.Certainty)
		if in.Risk.Score >= p.ChallengeRiskThreshold && actionRank(action) < actionRank(ActionChallenge) {
			action = ActionChallenge
			reason = "entity_risk_challenge"
		}
		return actionDecision(action, shared, action == ActionMonitor && shared, reason), true
	}
	if in.TwinSplit {
		return actionDecision(ActionChallenge, shared, false, "twin_split"), true
	}
	if hasSignal {
		return actionDecision(ActionChallenge, shared, false, "adversarial_signal"), true
	}
	if in.Risk.Score >= p.ChallengeRiskThreshold {
		return actionDecision(ActionChallenge, shared, false, "entity_risk_challenge"), true
	}
	return EgressDecision{}, false
}

func evaluateEgressCollateral(in EgressEvaluationInput, shared, established bool, p EgressIsolationPolicy) EgressDecision {
	if !in.EgressIncidentActive && !in.EgressIPHitOnly {
		return EgressDecision{
			Action:     ActionAllow,
			Scope:      IsolationScopeNone,
			Protected:  shared && established,
			AllowIPBan: false,
			Reason:     "clean",
		}
	}
	if !shared && in.EgressIPHitOnly {
		return EgressDecision{
			Action:     ActionBlock,
			Scope:      IsolationScopeEntityAndIP,
			AllowIPBan: true,
			Reason:     "individual_ip_ban_enforced",
		}
	}
	if !shared {
		return EgressDecision{
			Action:     ActionChallenge,
			Scope:      IsolationScopeEntityAndIP,
			AllowIPBan: true,
			Reason:     "individual_ip_incident_challenge",
		}
	}
	if established {
		return EgressDecision{
			Action:     ActionAllow,
			Scope:      IsolationScopeNone,
			Protected:  true,
			AllowIPBan: false,
			Reason:     "shared_egress_established_entity_protected",
		}
	}
	if in.EgressIPHitOnly || *p.ChallengeUnverifiedOnIncident {
		return EgressDecision{
			Action:     ActionChallenge,
			Scope:      IsolationScopeUnverifiedOnly,
			Protected:  false,
			AllowIPBan: false,
			Reason:     "shared_egress_unverified_challenged",
		}
	}
	return EgressDecision{
		Action:     ActionAllow,
		Scope:      IsolationScopeNone,
		AllowIPBan: false,
		Reason:     "shared_egress_incident_observed",
	}
}

func blockDecision(shared bool, individualReason, sharedReason string) EgressDecision {
	if shared {
		return EgressDecision{
			Action:     ActionBlock,
			Scope:      IsolationScopeEntityOnly,
			AllowIPBan: false,
			Reason:     sharedReason,
		}
	}
	return EgressDecision{
		Action:     ActionBlock,
		Scope:      IsolationScopeEntityAndIP,
		AllowIPBan: true,
		Reason:     individualReason,
	}
}

func actionDecision(action PolicyAction, shared, protected bool, reason string) EgressDecision {
	if action == ActionMonitor || action == ActionAllow {
		return EgressDecision{
			Action:     action,
			Scope:      IsolationScopeNone,
			Protected:  protected,
			AllowIPBan: false,
			Reason:     reason,
		}
	}
	if shared {
		return EgressDecision{
			Action:     action,
			Scope:      IsolationScopeEntityOnly,
			AllowIPBan: false,
			Reason:     "shared_egress_" + reason,
		}
	}
	return EgressDecision{
		Action:     action,
		Scope:      IsolationScopeEntityAndIP,
		AllowIPBan: action == ActionBlock,
		Reason:     reason,
	}
}

func hasVetoSignal(signals []string) bool {
	for _, sig := range signals {
		if vetoSignals[sig] {
			return true
		}
	}
	return false
}

func effectiveTrustForEgress(in EgressEvaluationInput, shared, hasAdversarialSignal bool) TrustAssessment {
	if hasAdversarialSignal {
		return TrustAssessment{Level: TrustNone, VetoReason: "adversarial_signal"}
	}
	if in.TwinSplit {
		return TrustAssessment{Level: TrustNone, VetoReason: "twin_split"}
	}
	if in.EntityFlagged {
		return TrustAssessment{Level: TrustNone, VetoReason: "recent_ban_history"}
	}
	if in.SignalsUnknown {
		return TrustAssessment{Level: TrustNone, VetoReason: "signals_unknown"}
	}
	// On a shared egress where Engine only matched a collateral IP ban (e.g. static corporate NAT
	// CIDR not spared by busy-egress), Engine marks Decision.Trust as active_ban. Re-evaluate the
	// entity's own strong identity using the effective TrustConfig without treating the collateral
	// IP hit as an entity ban.
	if shared && in.EgressIPHitOnly && !in.EntityBanHit && in.Trust.VetoReason == "active_ban" {
		var trustCfg TrustConfig
		if in.TrustConfig != nil {
			trustCfg = *in.TrustConfig
		}
		return AssessTrust(TrustInput{
			HasVerifiedSubject: in.HasVerifiedSubject,
			HasDeviceIdentity:  in.HasDeviceIdentity,
			HasFingerprint:     in.HasFingerprint,
			FeatureMissingRate: in.FeatureMissingRate,
			DeviceAge:          in.DeviceAge,
			CleanHistoryAge:    in.DeviceAge,
		}, trustCfg)
	}
	return in.Trust
}

func isEstablishedCleanEntity(in EgressEvaluationInput, trust TrustAssessment, hasSignal bool, p EgressIsolationPolicy) bool {
	if hasSignal || in.TwinSplit || in.EntityFlagged || in.Risk.Frozen || in.Risk.Score >= p.ChallengeRiskThreshold {
		return false
	}
	if hasHardVeto(trust.VetoReason) {
		return false
	}
	if trustRank(trust.Level) >= trustRank(p.MinProtectedTrust) {
		return true
	}
	if in.HasDeviceIdentity && in.DeviceAge >= p.MinEstablishedDeviceAge {
		if in.TrustConfig == nil || !in.TrustConfig.RequireFingerprint || in.HasFingerprint {
			return true
		}
	}
	return false
}

func hasHardVeto(vetoReason string) bool {
	return vetoReason != "" && vetoReason != "device_too_new" && vetoReason != "no_strong_identity"
}

func actionRank(action PolicyAction) int {
	switch action {
	case ActionBlock:
		return 3
	case ActionChallenge:
		return 2
	case ActionMonitor:
		return 1
	default:
		return 0
	}
}

func trustRank(level TrustLevel) int {
	switch level {
	case TrustHigh:
		return 3
	case TrustMedium:
		return 2
	case TrustLow:
		return 1
	default:
		return 0
	}
}

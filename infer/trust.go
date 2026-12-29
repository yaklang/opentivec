package infer

import (
	"math"
	"path"
	"strings"
	"time"
)

// TrustTier classifies continuous entity trust into four ordered enforcement tiers.
type TrustTier string

const (
	TrustTierNone   TrustTier = "none"   // score == 0 (untrusted, fresh, drifted, vetoed, or protected path)
	TrustTierLow    TrustTier = "low"    // 0 < score < 0.45
	TrustTierMedium TrustTier = "medium" // 0.45 <= score < 0.75
	TrustTierHigh   TrustTier = "high"   // score >= 0.75
)

// TrustSignalKind classifies advisory security signals for fail-closed trust gating.
type TrustSignalKind int

const (
	TrustSignalNone TrustSignalKind = iota
	TrustSignalDrift
	TrustSignalContradiction
)

var trustVetoSignals = map[string]TrustSignalKind{
	"fingerprint_churn":   TrustSignalDrift,
	"identity_drift":      TrustSignalDrift,
	"header_mismatch":     TrustSignalContradiction,
	"tls_mismatch":        TrustSignalContradiction,
	"canvas_noise":        TrustSignalContradiction,
	"env_mismatch":        TrustSignalContradiction,
	"worker_mismatch":     TrustSignalContradiction,
	"proto_tamper":        TrustSignalContradiction,
	"webdriver":           TrustSignalContradiction,
	"chrome_inconsistent": TrustSignalContradiction,
	"gpu_os_mismatch":     TrustSignalContradiction,
	"bot_cadence":         TrustSignalContradiction,
	"engine_mismatch":     TrustSignalContradiction,
	"robotic_input":       TrustSignalContradiction,
}

var defaultSensitiveTokens = map[string]bool{
	"admin":         true,
	"administrator": true,
	"auth":          true,
	"oauth":         true,
	"oauth2":        true,
	"login":         true,
	"signin":        true,
	"logout":        true,
	"password":      true,
	"passwd":        true,
	"mfa":           true,
	"2fa":           true,
	"totp":          true,
	"token":         true,
	"apikey":        true,
	"secret":        true,
	"pay":           true,
	"payment":       true,
	"payments":      true,
	"checkout":      true,
	"billing":       true,
	"transfer":      true,
	"privilege":     true,
	"rbac":          true,
}

var httpMethods = map[string]bool{
	"GET":     true,
	"POST":    true,
	"PUT":     true,
	"PATCH":   true,
	"DELETE":  true,
	"HEAD":    true,
	"OPTIONS": true,
}

// ClassifyTrustSignal reports whether sig is a fail-closed drift or cross-layer
// contradiction signal.
func ClassifyTrustSignal(sig string) TrustSignalKind {
	return trustVetoSignals[sig]
}

// EndpointFamiliarity describes an entity's historical familiarity and behavioral
// stability on a specific normalized site endpoint (e.g. "POST /api/tickets/:id").
type EndpointFamiliarity struct {
	Endpoint          string        `json:"endpoint"`
	RequestCount      uint64        `json:"request_count"`
	ActiveDays        int           `json:"active_days"`
	ErrorRate         float64       `json:"error_rate"`
	BehaviorStability float64       `json:"behavior_stability"`
	FirstSeenAt       time.Time     `json:"first_seen_at,omitzero"`
	LastSeenAt        time.Time     `json:"last_seen_at,omitzero"`
	Span              time.Duration `json:"span,omitempty"`
}

// TrustBaseline summarizes an entity's longitudinal site baseline across active days,
// stable request volume, drift-free duration, and familiar business endpoints.
type TrustBaseline struct {
	ActiveDays        int                            `json:"active_days"`
	StableRequests    uint64                         `json:"stable_requests"`
	DriftFreeDuration time.Duration                  `json:"drift_free_duration"`
	BehaviorStability float64                        `json:"behavior_stability"`
	KnownEndpoints    int                            `json:"known_endpoints"`
	TopEndpoints      map[string]EndpointFamiliarity `json:"top_endpoints,omitempty"`
}

// TrustInput carries identity strength, longitudinal baseline, endpoint familiarity,
// short-window burst/probing observations, and fail-closed safety guards.
type TrustInput struct {
	HasVerifiedSubject bool          `json:"has_verified_subject"`
	HasDeviceIdentity  bool          `json:"has_device_identity"`
	DeviceAge          time.Duration `json:"device_age"`

	Baseline            TrustBaseline        `json:"baseline"`
	Endpoint            string               `json:"endpoint,omitempty"`
	EndpointFamiliarity *EndpointFamiliarity `json:"endpoint_familiarity,omitempty"`

	RecentDistinctValues  int `json:"recent_distinct_values"`
	RecentAmbiguousHits   int `json:"recent_ambiguous_hits"`
	RecentUniqueEndpoints int `json:"recent_unique_endpoints"`
	RecentUnfamiliarHits  int `json:"recent_unfamiliar_hits"`

	RiskScore float64 `json:"risk_score,omitempty"`

	SensitivePath           bool     `json:"sensitive_path,omitempty"`
	ActiveBan               bool     `json:"active_ban,omitempty"`
	Flagged                 bool     `json:"flagged,omitempty"`
	TwinSplit               bool     `json:"twin_split,omitempty"`
	FingerprintDrift        bool     `json:"fingerprint_drift,omitempty"`
	CrossLayerContradiction bool     `json:"cross_layer_contradiction,omitempty"`
	Signals                 []string `json:"signals,omitempty"`
}

// TrustAssessment is the continuous, explainable trust evaluation for one request.
type TrustAssessment struct {
	TrustScore       float64   `json:"trust_score"`
	Tier             TrustTier `json:"tier"`
	DeductionFactor  float64   `json:"deduction_factor"`
	FamiliarityScore float64   `json:"familiarity_score"`
	VetoReason       string    `json:"veto_reason,omitempty"`
	Reasons          []string  `json:"reasons,omitempty"`
}

// TrustConfig tunes continuous trust saturation horizons, smooth burst tightening,
// and sensitive-path fail-closed guards.
type TrustConfig struct {
	MinDeviceAge             time.Duration
	MatureDeviceAge          time.Duration
	MatureActiveDays         int
	MatureStableRequests     uint64
	MatureDriftFreeDuration  time.Duration
	FamiliarEndpointRequests uint64
	FamiliarEndpointDays     int
	UnfamiliarBaseFactor     float64
	BurstGraceCount          float64
	MinBurstDecay            float64
	MaxBurstDecay            float64
	NormalEndpointSpread     int
	ProbingVetoThreshold     int
	HardRiskVetoThreshold    float64
	DisableDefaultSensitive  bool
	ExtraSensitivePrefixes   []string
}

const (
	defaultMinDeviceAge             = 6 * time.Hour
	defaultMatureDeviceAge          = 14 * 24 * time.Hour
	defaultMatureActiveDays         = 14
	defaultMatureStableRequests     = 500
	defaultMatureDriftFreeDuration  = 14 * 24 * time.Hour
	defaultFamiliarEndpointRequests = 50
	defaultFamiliarEndpointDays     = 7
	defaultUnfamiliarBaseFactor     = 0.35
	defaultBurstGraceCount          = 2.0
	defaultMinBurstDecay            = 0.08
	defaultMaxBurstDecay            = 0.65
	defaultNormalEndpointSpread     = 8
	defaultProbingVetoThreshold     = 5
	defaultHardRiskVetoThreshold    = 0.75
)

// DefaultTrustConfig returns calibrated fail-closed defaults for continuous trust evaluation.
func DefaultTrustConfig() TrustConfig {
	return TrustConfig{
		MinDeviceAge:             defaultMinDeviceAge,
		MatureDeviceAge:          defaultMatureDeviceAge,
		MatureActiveDays:         defaultMatureActiveDays,
		MatureStableRequests:     defaultMatureStableRequests,
		MatureDriftFreeDuration:  defaultMatureDriftFreeDuration,
		FamiliarEndpointRequests: defaultFamiliarEndpointRequests,
		FamiliarEndpointDays:     defaultFamiliarEndpointDays,
		UnfamiliarBaseFactor:     defaultUnfamiliarBaseFactor,
		BurstGraceCount:          defaultBurstGraceCount,
		MinBurstDecay:            defaultMinBurstDecay,
		MaxBurstDecay:            defaultMaxBurstDecay,
		NormalEndpointSpread:     defaultNormalEndpointSpread,
		ProbingVetoThreshold:     defaultProbingVetoThreshold,
		HardRiskVetoThreshold:    defaultHardRiskVetoThreshold,
	}
}

func (c TrustConfig) normalized() TrustConfig {
	if c.MinDeviceAge <= 0 {
		c.MinDeviceAge = defaultMinDeviceAge
	}
	if c.MatureDeviceAge <= c.MinDeviceAge {
		c.MatureDeviceAge = max(defaultMatureDeviceAge, c.MinDeviceAge*2)
	}
	if c.MatureActiveDays <= 0 {
		c.MatureActiveDays = defaultMatureActiveDays
	}
	if c.MatureStableRequests == 0 {
		c.MatureStableRequests = defaultMatureStableRequests
	}
	if c.MatureDriftFreeDuration <= 0 {
		c.MatureDriftFreeDuration = defaultMatureDriftFreeDuration
	}
	if c.FamiliarEndpointRequests == 0 {
		c.FamiliarEndpointRequests = defaultFamiliarEndpointRequests
	}
	if c.FamiliarEndpointDays <= 0 {
		c.FamiliarEndpointDays = defaultFamiliarEndpointDays
	}
	if !isFiniteInRange(c.UnfamiliarBaseFactor, 0, 1) || c.UnfamiliarBaseFactor == 0 {
		c.UnfamiliarBaseFactor = defaultUnfamiliarBaseFactor
	}
	if !isFiniteInRange(c.BurstGraceCount, 0, 100) {
		c.BurstGraceCount = defaultBurstGraceCount
	}
	if !isFiniteInRange(c.MinBurstDecay, 0.001, 5) {
		c.MinBurstDecay = defaultMinBurstDecay
	}
	if !isFiniteInRange(c.MaxBurstDecay, c.MinBurstDecay, 10) {
		c.MaxBurstDecay = max(defaultMaxBurstDecay, c.MinBurstDecay)
	}
	if c.NormalEndpointSpread <= 0 {
		c.NormalEndpointSpread = defaultNormalEndpointSpread
	}
	if c.ProbingVetoThreshold <= 0 {
		c.ProbingVetoThreshold = defaultProbingVetoThreshold
	}
	if !isFiniteInRange(c.HardRiskVetoThreshold, 0.1, 1.0) {
		c.HardRiskVetoThreshold = defaultHardRiskVetoThreshold
	}
	return c
}

// AssessTrust computes a continuous, explainable TrustAssessment using DefaultTrustConfig.
func AssessTrust(input TrustInput) TrustAssessment {
	return AssessTrustWithConfig(input, DefaultTrustConfig())
}

// AssessTrustWithConfig computes a continuous, explainable TrustAssessment.
//
// Invariants:
//  1. Active bans, recent ban history, twin splits, fingerprint drift, cross-layer
//     contradictions, sensitive paths, high risk scores, and weak/fresh identities
//     strictly fail closed with TrustScore=0, Tier=none, DeductionFactor=0.
//  2. Mature, drift-free entities on familiar endpoints smoothly tighten DeductionFactor
//     under burst submissions rather than suffering a cliff drop to zero at a fixed count.
//  3. Unfamiliar-endpoint lateral probing rapidly attenuates and vetoes trust.
func AssessTrustWithConfig(input TrustInput, cfg TrustConfig) TrustAssessment {
	cfg = cfg.normalized()

	if veto, reason := checkTrustVeto(input, cfg); veto != "" {
		return TrustAssessment{
			Tier:       TrustTierNone,
			VetoReason: veto,
			Reasons:    []string{reason},
		}
	}

	epFam, hasEP := resolveEndpointFamiliarity(input)
	famScore := computeFamiliarityScore(epFam, hasEP, cfg)
	if input.RecentUnfamiliarHits >= cfg.ProbingVetoThreshold && famScore < 0.25 {
		return TrustAssessment{
			Tier:             TrustTierNone,
			FamiliarityScore: round3(famScore),
			VetoReason:       "cross_endpoint_probing",
			Reasons:          []string{"cross_endpoint_probing_veto"},
		}
	}

	var reasons []string
	idScore, idReasons := scoreIdentityPillar(input, cfg)
	reasons = append(reasons, idReasons...)

	baseScore, baseReasons := scoreBaselinePillar(input.Baseline, cfg)
	reasons = append(reasons, baseReasons...)

	epScore, epReason := scoreEndpointPillar(famScore, input.Endpoint)
	if epReason != "" {
		reasons = append(reasons, epReason)
	}

	atten, attenReasons := computeAttenuation(input, cfg)
	reasons = append(reasons, attenReasons...)

	trustScore := clamp01Float((idScore + baseScore + epScore) * atten)
	deduction, burstTightened := computeDeductionFactor(trustScore, famScore, input, cfg)
	if burstTightened {
		reasons = append(reasons, "smooth_burst_tightening")
	}

	roundedTrust := round3(trustScore)
	if roundedTrust == 0 {
		deduction = 0
	}
	return TrustAssessment{
		TrustScore:       roundedTrust,
		Tier:             trustTierFromScore(roundedTrust),
		DeductionFactor:  round3(deduction),
		FamiliarityScore: round3(famScore),
		Reasons:          reasons,
	}
}

func checkTrustVeto(in TrustInput, cfg TrustConfig) (veto, reason string) {
	if in.ActiveBan {
		return "active_ban", "active_ban"
	}
	if in.Flagged {
		return "recent_ban_history", "recent_ban_history"
	}
	if in.TwinSplit {
		return "twin_split", "twin_split"
	}
	if in.FingerprintDrift {
		return "fingerprint_drift", "fingerprint_drift"
	}
	if in.CrossLayerContradiction {
		return "cross_layer_contradiction", "cross_layer_contradiction"
	}
	for _, sig := range in.Signals {
		switch ClassifyTrustSignal(sig) {
		case TrustSignalDrift:
			return "signal:" + sig, "fingerprint_drift_signal"
		case TrustSignalContradiction:
			return "signal:" + sig, "cross_layer_contradiction_signal"
		}
	}
	if isProtectedSensitivePath(in, cfg) {
		return "sensitive_path", "sensitive_path_protected"
	}
	risk := sanitizeRiskScore(in.RiskScore)
	if risk >= cfg.HardRiskVetoThreshold {
		return "high_risk_score", "high_risk_score"
	}
	if in.HasDeviceIdentity && in.DeviceAge < cfg.MinDeviceAge {
		return "device_too_new", "device_too_new"
	}
	if !in.HasVerifiedSubject && !in.HasDeviceIdentity {
		return "no_strong_identity", "no_strong_identity"
	}
	return "", ""
}

func isProtectedSensitivePath(in TrustInput, cfg TrustConfig) bool {
	if in.SensitivePath {
		return true
	}
	if in.Endpoint == "" {
		return false
	}
	if !cfg.DisableDefaultSensitive && IsSensitiveEndpoint(in.Endpoint) {
		return true
	}
	_, cleanPath := splitEndpoint(in.Endpoint)
	for _, prefix := range cfg.ExtraSensitivePrefixes {
		_, normPrefix := splitEndpoint(prefix)
		if normPrefix == "/" || normPrefix == "" {
			continue
		}
		if cleanPath == normPrefix || strings.HasPrefix(cleanPath, normPrefix+"/") {
			return true
		}
	}
	return false
}

func scoreIdentityPillar(in TrustInput, cfg TrustConfig) (float64, []string) {
	var score float64
	var reasons []string
	if in.HasVerifiedSubject {
		score += 0.22
		reasons = append(reasons, "verified_subject")
	}
	if in.HasDeviceIdentity && in.DeviceAge >= cfg.MinDeviceAge {
		excess := (in.DeviceAge - cfg.MinDeviceAge).Hours()
		span := (cfg.MatureDeviceAge - cfg.MinDeviceAge).Hours()
		ratio := logRatio(excess, span)
		score += 0.10 + 0.10*ratio
		reasons = append(reasons, "established_device")
		if ratio >= 0.70 {
			reasons = append(reasons, "mature_device")
		}
	}
	return score, reasons
}

func scoreBaselinePillar(b TrustBaseline, cfg TrustConfig) (float64, []string) {
	var reasons []string
	dayScore := logRatio(float64(max(0, b.ActiveDays)), float64(cfg.MatureActiveDays))
	volScore := logRatio(float64(b.StableRequests), float64(cfg.MatureStableRequests))
	driftHours := max(0.0, b.DriftFreeDuration.Hours())
	driftScore := logRatio(driftHours, cfg.MatureDriftFreeDuration.Hours())
	stabScore := clamp01Float(b.BehaviorStability)

	score := 0.10*dayScore + 0.08*volScore + 0.09*driftScore + 0.06*stabScore
	if score >= 0.22 {
		reasons = append(reasons, "mature_baseline")
	}
	if b.DriftFreeDuration >= 72*time.Hour {
		reasons = append(reasons, "drift_free_history")
	}
	return score, reasons
}

func resolveEndpointFamiliarity(in TrustInput) (EndpointFamiliarity, bool) {
	if in.EndpointFamiliarity != nil {
		return *in.EndpointFamiliarity, true
	}
	if in.Endpoint == "" || len(in.Baseline.TopEndpoints) == 0 {
		return EndpointFamiliarity{}, false
	}
	if ef, ok := in.Baseline.TopEndpoints[in.Endpoint]; ok {
		return ef, true
	}
	norm := NormalizeEndpoint(in.Endpoint)
	if ef, ok := in.Baseline.TopEndpoints[norm]; ok {
		return ef, true
	}
	var best EndpointFamiliarity
	var bestKey string
	found := false
	for k, ef := range in.Baseline.TopEndpoints {
		if NormalizeEndpoint(k) != norm {
			continue
		}
		if !found || ef.RequestCount > best.RequestCount || (ef.RequestCount == best.RequestCount && k < bestKey) {
			best = ef
			bestKey = k
			found = true
		}
	}
	return best, found
}

func computeFamiliarityScore(ef EndpointFamiliarity, hasEP bool, cfg TrustConfig) float64 {
	if !hasEP || ef.RequestCount == 0 {
		return 0
	}
	vol := logRatio(float64(ef.RequestCount), float64(cfg.FamiliarEndpointRequests))
	days := float64(max(0, ef.ActiveDays))
	if days == 0 {
		span := ef.Span
		if span <= 0 && !ef.FirstSeenAt.IsZero() && ef.LastSeenAt.After(ef.FirstSeenAt) {
			span = ef.LastSeenAt.Sub(ef.FirstSeenAt)
		}
		if span > 0 {
			days = span.Hours() / 24.0
		}
	}
	dayRatio := logRatio(days, float64(cfg.FamiliarEndpointDays))
	stab := clamp01Float(ef.BehaviorStability)
	errRate := sanitizeErrorRate(ef.ErrorRate)

	raw := 0.40*vol + 0.30*dayRatio + 0.30*stab
	return clamp01Float(raw * (1.0 - 0.80*errRate))
}

func scoreEndpointPillar(famScore float64, endpoint string) (float64, string) {
	score := 0.25 * famScore
	switch {
	case famScore >= 0.65:
		return score, "familiar_endpoint"
	case famScore > 0:
		return score, "partially_familiar_endpoint"
	case endpoint != "":
		return 0, "unfamiliar_endpoint"
	default:
		return 0, ""
	}
}

func computeAttenuation(in TrustInput, cfg TrustConfig) (float64, []string) {
	atten := 1.0
	var reasons []string

	risk := sanitizeRiskScore(in.RiskScore)
	if risk > 0 {
		atten *= 1.0 - (risk/cfg.HardRiskVetoThreshold)*0.65
		if risk >= 0.25 {
			reasons = append(reasons, "elevated_risk_attenuation")
		}
	}
	if in.RecentUnfamiliarHits > 0 {
		atten *= 1.0 / (1.0 + 0.65*float64(in.RecentUnfamiliarHits))
		reasons = append(reasons, "unfamiliar_endpoint_probing")
	}
	spreadLimit := max(cfg.NormalEndpointSpread, in.Baseline.KnownEndpoints)
	if in.RecentUniqueEndpoints > spreadLimit {
		excess := float64(in.RecentUniqueEndpoints - spreadLimit)
		atten *= 1.0 / (1.0 + 0.15*excess)
		reasons = append(reasons, "broad_endpoint_spread")
	}
	return clamp01Float(atten), reasons
}

func computeDeductionFactor(trustScore, famScore float64, in TrustInput, cfg TrustConfig) (float64, bool) {
	if trustScore <= 0 {
		return 0, false
	}
	epWeight := cfg.UnfamiliarBaseFactor + (1.0-cfg.UnfamiliarBaseFactor)*famScore
	base := trustScore * epWeight

	distinct := float64(max(0, in.RecentDistinctValues))
	ambiguous := float64(max(0, in.RecentAmbiguousHits))
	burst := distinct + 0.5*ambiguous
	if burst <= 0 {
		return clamp01Float(base), false
	}

	stabilityBlend := 0.5*famScore + 0.5*clamp01Float(in.Baseline.BehaviorStability)
	decayRate := cfg.MaxBurstDecay - (cfg.MaxBurstDecay-cfg.MinBurstDecay)*stabilityBlend
	grace := cfg.BurstGraceCount * stabilityBlend
	excess := max(0.0, burst-grace)
	burstFactor := math.Exp(-decayRate * excess)
	return clamp01Float(base * burstFactor), burstFactor < 0.99
}

// NormalizeEndpoint canonicalizes an HTTP endpoint string ("METHOD /path?query")
// by lowercasing and cleaning the path, stripping query/fragment strings, and
// folding numeric or UUID/long-hex path segments into ":id".
func NormalizeEndpoint(raw string) string {
	method, cleanPath := splitEndpoint(raw)
	if cleanPath == "" {
		return ""
	}
	parts := strings.Split(cleanPath, "/")
	for i, seg := range parts {
		if seg != "" && isDynamicSegment(seg) {
			parts[i] = ":id"
		}
	}
	canon := strings.Join(parts, "/")
	if method != "" {
		return method + " " + canon
	}
	return canon
}

// IsSensitiveEndpoint reports whether endpoint targets an authentication, privilege,
// administration, credential, or payment path that must fail closed without trust deduction.
func IsSensitiveEndpoint(endpoint string) bool {
	_, cleanPath := splitEndpoint(endpoint)
	if cleanPath == "" || cleanPath == "/" {
		return false
	}
	for _, seg := range strings.Split(cleanPath, "/") {
		if isSensitiveSegment(seg) {
			return true
		}
	}
	return false
}

func isSensitiveSegment(seg string) bool {
	if seg == "" {
		return false
	}
	if defaultSensitiveTokens[seg] {
		return true
	}
	for _, tok := range strings.FieldsFunc(seg, isTokenSeparator) {
		if defaultSensitiveTokens[tok] {
			return true
		}
	}
	return false
}

func splitEndpoint(raw string) (method, cleanPath string) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", ""
	}
	if sp := strings.IndexByte(s, ' '); sp > 0 {
		cand := strings.ToUpper(s[:sp])
		if httpMethods[cand] {
			method = cand
			s = strings.TrimSpace(s[sp+1:])
		}
	}
	if q := strings.IndexAny(s, "?#"); q >= 0 {
		s = s[:q]
	}
	if s == "" {
		return method, ""
	}
	s = strings.ReplaceAll(s, "\\", "/")
	if !strings.HasPrefix(s, "/") {
		s = "/" + s
	}
	return method, path.Clean(strings.ToLower(s))
}

func isTokenSeparator(r rune) bool {
	return r == '-' || r == '_' || r == '.'
}

func isDynamicSegment(seg string) bool {
	allDigits := true
	allHex := true
	hexDigits := 0
	for i := range len(seg) {
		ch := seg[i]
		isDigit := ch >= '0' && ch <= '9'
		isHex := isDigit || (ch >= 'a' && ch <= 'f')
		if !isDigit {
			allDigits = false
		}
		if isHex {
			hexDigits++
		} else if ch != '-' {
			allHex = false
		}
	}
	if allDigits {
		return true
	}
	return allHex && hexDigits >= 16
}

func trustTierFromScore(score float64) TrustTier {
	switch {
	case score >= 0.75:
		return TrustTierHigh
	case score >= 0.45:
		return TrustTierMedium
	case score > 0:
		return TrustTierLow
	default:
		return TrustTierNone
	}
}

func logRatio(value, target float64) float64 {
	if math.IsNaN(value) || value <= 0 || math.IsNaN(target) || target <= 0 {
		return 0
	}
	if math.IsInf(value, 1) {
		return 1
	}
	r := math.Log1p(value) / math.Log1p(target)
	return clamp01Float(r)
}

func sanitizeRiskScore(v float64) float64 {
	if math.IsNaN(v) || math.IsInf(v, 1) {
		return 1.0
	}
	if math.IsInf(v, -1) || v < 0 {
		return 0
	}
	if v > 1 {
		return 1
	}
	return v
}

func sanitizeErrorRate(v float64) float64 {
	if math.IsNaN(v) || math.IsInf(v, 1) {
		return 1.0
	}
	if math.IsInf(v, -1) || v < 0 {
		return 0
	}
	if v > 1 {
		return 1
	}
	return v
}

func isFiniteInRange(v, lo, hi float64) bool {
	return !math.IsNaN(v) && !math.IsInf(v, 0) && v >= lo && v <= hi
}

func round3(v float64) float64 {
	return math.Round(v*1000) / 1000
}

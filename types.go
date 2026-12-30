package opentivec

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/yaklang/opentivec/fingerprint"
)

// Identifier kinds ordered from strongest to weakest.
const (
	KindSubject = "subject"
	KindDevice  = "device"
	KindSession = "session"
	KindIP      = "ip"
)

// Anti-fingerprint, cross-layer, and behavioral risk signal names.
const (
	SignalFingerprintChurn   = "fingerprint_churn"
	SignalCanvasNoise        = "canvas_noise"
	SignalEnvMismatch        = "env_mismatch"
	SignalWorkerMismatch     = "worker_mismatch"
	SignalProtoTamper        = "proto_tamper"
	SignalHeaderMismatch     = "header_mismatch"
	SignalTLSMismatch        = "tls_mismatch"
	SignalTLSClientMismatch  = "tls_client_mismatch"
	SignalBotCadence         = "bot_cadence"
	SignalWebDriver          = "webdriver"
	SignalChromeInconsistent = "chrome_inconsistent"
	SignalGPUOSMismatch      = "gpu_os_mismatch"
	SignalIdentityDrift      = "identity_drift"
	SignalEngineMismatch     = "engine_mismatch"
	SignalRoboticInput       = "robotic_input"
	SignalWebRTCMismatch     = "webrtc_mismatch"
	// SignalPossibleSameMachine is not an anomaly, see Engine.LinkMachine.
	SignalPossibleSameMachine = "possible_same_machine"
	// SignalRecoveryAmbiguous reports that fingerprint recovery matched multiple distinct devices
	// (including at least one flagged or actively banned device) and therefore declined to recover
	// an identity. It is strictly advisory (not a trust veto and never triggers a ban on its own).
	SignalRecoveryAmbiguous = "recovery_ambiguous"
)

// Fingerprint view names reported on RecoverMatch.View and telemetry.RecoverEvent.View.
const (
	RecoverViewBaseline = ""
	RecoverViewAnchor   = "anchor"
)

// RecoveryStatus classifies the outcome of a fingerprint recovery search.
type RecoveryStatus string

const (
	RecoveryNone      RecoveryStatus = "none"
	RecoveryMatched   RecoveryStatus = "matched"
	RecoveryAmbiguous RecoveryStatus = "ambiguous"
	RecoveryTruncated RecoveryStatus = "truncated"
)

// Shared network classification reasons.
const (
	SharedReasonCGNAT          = "cgnat"
	SharedReasonPrivate        = "private"
	SharedReasonConfiguredCIDR = "shared_egress"
	SharedReasonBusyEgress     = "busy_egress"
)

// ErrStoreUnavailable is returned when no Store backend is configured.
var ErrStoreUnavailable = errors.New("opentivec: store unavailable")

// Identifier represents one strong identifier attached to a visitor or ban entity.
// Digest is what storage keys hold (raw values never reach storage).
// Label is safe for display (e.g. IP text or digest prefix).
type Identifier struct {
	Kind   string `json:"kind"`
	Digest string `json:"digest"`
	Label  string `json:"label"`
	// TTLMs is how long this identifier stays banned; an IP next to a stronger identifier gets half.
	TTLMs int64 `json:"ttl_ms,omitempty"`
	// Linked marks an identifier joined through co-occurrence spreading rather than direct request observation.
	Linked bool `json:"linked,omitempty"`
}

// Ban describes a ban action on a visitor entity.
type Ban struct {
	Host        string
	Tenant      string
	Source      string
	Reason      string
	TenantScope bool
	GraceKey    string
}

// BanRecord is a full ban entity returned for inspection or administration.
type BanRecord struct {
	ID          string       `json:"id"`
	Scope       string       `json:"scope"`
	Host        string       `json:"host"`
	Tenant      string       `json:"tenant,omitempty"`
	Source      string       `json:"source,omitempty"`
	Reason      string       `json:"reason,omitempty"`
	Level       int          `json:"level"`
	CreatedAt   time.Time    `json:"created_at"`
	ExpiresAt   time.Time    `json:"expires_at"`
	Identifiers []Identifier `json:"identifiers"`
}

// Hit represents an active ban matched during lookup.
type Hit struct {
	Entity      string        `json:"entity"`
	Source      string        `json:"source,omitempty"`
	Left        time.Duration `json:"left"`
	Created     time.Time     `json:"created"`
	MatchedKind string        `json:"matched_kind,omitempty"`
	// Since is when the matched identifier's own ban began, which can be later than Created if
	// it joined an existing entity. Stores that do not track it leave it zero.
	Since time.Time `json:"since,omitzero"`
}

// RecoverMatch is a known device matched by fingerprint recovery.
type RecoverMatch struct {
	ID        string
	Device    string               // device digest
	Account   bool                 // true if matched among the verified account's devices
	Candidate fingerprint.Features // matched baseline or preserved pre-ban anchor features
	// View identifies which stored fingerprint snapshot matched: RecoverViewBaseline ("") for the
	// live baseline, or RecoverViewAnchor ("anchor") for a preserved pre-ban anchor.
	View string
}

// RecoveryOptions controls how FingerprintViewStore.RecoverFingerprintViews searches candidates.
type RecoveryOptions struct {
	// IncludeBannedAnchors matches each candidate's preserved pre-ban anchor view (only while still
	// backed by an active ban in the request's site or tenant scope) when its live baseline does
	// not match.
	IncludeBannedAnchors bool
	// PreferBanned settles an ambiguous non-account match in favor of the most recently seen
	// actively banned device (matching Config.PreferBannedRecovery).
	PreferBanned bool
}

// RecoveryResult carries the selected RecoverMatch (if any) together with a bounded summary of
// the candidate search so callers can distinguish clean misses from multi-device ambiguity or
// truncated network indexes without merging identities.
type RecoveryResult struct {
	Match             RecoverMatch
	Status            RecoveryStatus
	MatchedCandidates int  // distinct devices matching features
	FlaggedCandidates int  // subset of MatchedCandidates that are banned or recently flagged
	Truncated         bool // true if a network candidate index reached its retention cap
}

// EgressStats reports bounded distinct device counts observed on one exit IP within the
// busy-egress rolling window, separating raw seen devices from cross-interval active devices.
type EgressStats struct {
	RawDevices    int  // distinct established devices observed on this IP in window
	ActiveDevices int  // distinct devices active across at least MinIntervals buckets in window
	DeviceActive  bool // whether the recorded device (if any) currently qualifies as active
	Busy          bool // whether the IP is currently flagged as a busy egress
}

// ActiveBanRef identifies one currently active (non-lifted, unexpired) ban backing a preserved
// pre-ban fingerprint anchor.
type ActiveBanRef struct {
	Scope     string
	Entity    string
	SinceMs   int64 // when this device's ban began (Unix ms); must be > 0 to qualify a pre-ban baseline
	ExpiresMs int64 // when this ban expires (Unix ms)
}

// ExternalBanChecker optionally resolves additional active bans for a device (such as an upper
// layer's scored-entity ban store outside opentivec's built-in ban:id pointers) so pre-ban
// anchors can bind to and validate against external bans as well. Returned entries must already
// exclude lifted or expired bans for (host, tenant) at now and set SinceMs > 0 (entries with
// SinceMs <= 0 fail closed to an empty anchor marker so post-ban baselines are never promoted).
// External ban TTL extensions are synced on the next StoreFingerprintWithAnchor report.
type ExternalBanChecker func(ctx context.Context, host, tenant, deviceDigest string, now time.Time) ([]ActiveBanRef, error)

// Signal is an anti-fingerprint or environment risk signal observed on a device/visitor.
type Signal struct {
	Name       string
	Host       string
	Tenant     string
	DeviceID   string
	Subject    string
	IP         string
	Count      int
	Detail     map[string]string
	ObservedAt time.Time
}

// Decision is the result of evaluating an incoming HTTP request.
type Decision struct {
	Allowed       bool
	Exempt        bool
	ExemptReason  string
	Hits          []Hit
	DeviceID      string
	DeviceIssued  time.Time // zero for a device shared through CookieDomains without a fingerprint on this site
	Subject       string
	SessionID     string
	ClientIP      string
	Identifiers   []Identifier
	SharedNetwork bool
	SharedReason  string
	BusyEgress    bool
	TwinSplit     bool
	ReleasedMs    int64
	Signals       []string
	// SignalsUnknown is true when the signals remembered for the device could not be read,
	// so Signals may be incomplete.
	SignalsUnknown     bool
	HasFingerprint     bool
	FeatureMissingRate float64
	RiskScore          float64
	RiskLearned        bool
	Trust              TrustAssessment
	Entity             ResolvedEntity
}

// IdentifierExtractor extracts additional custom strong identifiers (e.g. app_device, api_key, openid, ja4)
// from an HTTP request. Returned identifiers participate in ban lookup, banning, and co-occurrence linking.
type IdentifierExtractor func(r *http.Request) []Identifier

// ExemptFunc evaluates whether a request should be exempted from blocking (e.g. verified crawlers,
// allowlisted partners, known internal testers). Return a non-empty reason to allow the request
// while keeping Decision.Hits populated for audit logging.
type ExemptFunc func(r *http.Request, d *Decision) string

// SharedNetworkClassifier allows callers to extend shared-network detection (e.g. untrusted forwarding peers).
// Return a non-empty reason string if ip should be treated as a shared egress.
type SharedNetworkClassifier func(r *http.Request, ip string) string

// LinkRule defines a co-occurrence edge automatically recorded between two identifier kinds.
type LinkRule struct {
	From            string
	To              string
	TTL             time.Duration
	BothWays        bool
	SkipIfSharedNet bool
}

// SpreadPolicy configures how bans spread across co-occurring identifiers and how edges are recorded.
type SpreadPolicy struct {
	// Edges maps a source identifier kind to the target kinds a ban may spread to.
	// Example: {"device": {"subject", "ip"}, "subject": {"device"}}.
	Edges map[string][]string
	// LinkRules defines which co-occurring identifier pairs are recorded during request evaluation.
	LinkRules []LinkRule
}

// DefaultSpreadPolicy returns the built-in entity spreading and co-occurrence rules:
//   - Spread: device -> {subject, ip}, subject -> {device}; ip never spreads to devices.
//   - Links: device <-> subject (30d), device -> non-shared ip (7d).
func DefaultSpreadPolicy() SpreadPolicy {
	return SpreadPolicy{
		Edges: map[string][]string{
			KindDevice:  {KindSubject, KindIP},
			KindSubject: {KindDevice},
		},
		LinkRules: []LinkRule{
			{From: KindDevice, To: KindSubject, TTL: 30 * 24 * time.Hour, BothWays: true},
			{From: KindDevice, To: KindIP, TTL: 7 * 24 * time.Hour, BothWays: false, SkipIfSharedNet: true},
		},
	}
}

// SubjectResolver extracts a verified account identifier from an HTTP request.
// Return "" for unauthenticated requests.
type SubjectResolver func(r *http.Request) string

// SessionResolver extracts an optional application/page session ID from an HTTP request.
type SessionResolver func(r *http.Request) string

// TenantResolver extracts the tenant key for a request ("" means single-tenant / site-scoped).
type TenantResolver func(r *http.Request) string

// ClientIPResolver extracts the visitor's real client IP from an HTTP request.
// The port of an address such as http.Request.RemoteAddr is ignored.
type ClientIPResolver func(r *http.Request) string

// JA4Resolver extracts an optional TLS/JA4 fingerprint string from an HTTP request
// (e.g. from a reverse proxy header such as X-JA4 or Go tls.Config).
type JA4Resolver func(r *http.Request) string

// JA4HeaderResolver returns a JA4Resolver reading the named HTTP header.
func JA4HeaderResolver(header string) JA4Resolver {
	return func(r *http.Request) string {
		if r == nil {
			return ""
		}
		return strings.TrimSpace(r.Header.Get(header))
	}
}

// H2FingerprintResolver extracts an optional HTTP/2 transport fingerprint (e.g. Akamai/SETTINGS+WINDOW_UPDATE+pseudo-header order).
type H2FingerprintResolver func(r *http.Request) string

// H2HeaderResolver returns an H2FingerprintResolver reading the named HTTP header.
func H2HeaderResolver(header string) H2FingerprintResolver {
	return func(r *http.Request) string {
		if r == nil {
			return ""
		}
		return strings.TrimSpace(r.Header.Get(header))
	}
}

// SignalHandler receives anti-fingerprint risk signals (churn, canvas noise, env mismatch).
type SignalHandler func(ctx context.Context, r *http.Request, sig Signal)

// SiteScope normalizes a host into a site scope string, preserving any explicit port
// (e.g. "App.Example.com:8080" -> "app.example.com:8080"). Device tokens are bound to this value.
// For store scopes and owners use Owner(host, "") or Ban.Scope, which never match a tenant scope.
func SiteScope(host string) string {
	return strings.ToLower(strings.TrimSpace(host))
}

const tenantPrefix = "t:"

// TenantScope returns the canonical tenant scope prefix.
func TenantScope(tenant string) string {
	return tenantPrefix + tenant
}

// Owner returns whose history, links, and fingerprints an identifier belongs to:
// the tenant when set, otherwise the normalized site host. A site host that starts with "t:" is
// prefixed with "site/", which no valid host contains, to keep it apart from tenant scopes.
func Owner(host, tenant string) string {
	if tenant != "" {
		return TenantScope(tenant)
	}
	site := SiteScope(host)
	if strings.HasPrefix(site, tenantPrefix) {
		return "site/" + site
	}
	return site
}

// BanScope returns the effective scope of a Ban.
func (b Ban) Scope() string {
	if b.TenantScope && b.Tenant != "" {
		return TenantScope(b.Tenant)
	}
	return Owner(b.Host, "")
}

// IdentityDigest computes a truncated HMAC-SHA256 (24 hex chars / 96 bits) for an identifier.
// When secret is empty, falls back to plain SHA-256 so callers without a secret still get deterministic digests.
func IdentityDigest(secret, kind, value string) string {
	if secret != "" {
		mac := hmac.New(sha256.New, []byte(secret))
		_, _ = mac.Write([]byte(kind + "\x00" + value))
		return hex.EncodeToString(mac.Sum(nil))[:24]
	}
	sum := sha256.Sum256([]byte(kind + "\x00" + value))
	return hex.EncodeToString(sum[:])[:24]
}

// BuildBanIdentifiers turns a request's identifiers (strongest first) into ban entries:
// - non-linked shared IPs are omitted (except when keepSharedIP is true, e.g. busy egress where IP is kept for new identities)
// - an IP banned alongside a stronger identifier gets half the TTL.
func BuildBanIdentifiers(ids []Identifier, sharedIP, keepSharedIP bool, ttl time.Duration) []Identifier {
	out := make([]Identifier, 0, len(ids))
	for _, id := range ids {
		if id.Kind == KindIP && sharedIP && !keepSharedIP && !id.Linked {
			continue
		}
		id.TTLMs = ttl.Milliseconds()
		if id.Kind == KindIP && slices.ContainsFunc(out, func(o Identifier) bool { return o.Kind != KindIP }) {
			id.TTLMs /= 2
		}
		out = append(out, id)
	}
	return out
}

// AllowedClientSignals is the whitelist of browser-reported anti-fingerprint anomaly signals.
var AllowedClientSignals = map[string]bool{
	SignalCanvasNoise:        true,
	SignalEnvMismatch:        true,
	SignalWorkerMismatch:     true,
	SignalProtoTamper:        true,
	SignalWebDriver:          true,
	SignalChromeInconsistent: true,
	SignalGPUOSMismatch:      true,
	SignalEngineMismatch:     true,
	SignalRoboticInput:       true,
}

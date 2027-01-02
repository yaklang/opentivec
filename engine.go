package opentivec

import (
	"cmp"
	"context"
	"encoding/hex"
	"errors"
	"maps"
	"math"
	"math/rand/v2"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/yaklang/opentivec/collect"
	"github.com/yaklang/opentivec/fingerprint"
	"github.com/yaklang/opentivec/infer"
	"github.com/yaklang/opentivec/telemetry"
)

// Device identity acquisition sources for EnsureDeviceClaims and telemetry.
const (
	SourceCookie    = "cookie"
	SourceRestore   = "restore"
	SourceRecover   = "recover"
	SourceFresh     = "fresh"
	SourceTwinSplit = "twin_split"
	// SourceRecoverDenied reports that a flagged device was matched but its recovery
	// credential could not be registered, or that the recovery or twin lookup itself
	// failed; no identity is issued so the ban history holds.
	SourceRecoverDenied = "recover_denied"
)

const (
	defaultBusyEgressThreshold = 5
	defaultBusyEgressWindow    = 24 * time.Hour
	defaultBusyEgressDeviceAge = time.Hour
	defaultChurnLimit          = 3
	inheritRetryBudget         = time.Second
	inheritRetryDelay          = 4 * time.Millisecond
	inheritRetryMaxDelay       = 64 * time.Millisecond

	// Shorter busy egress windows use a shorter one, see recordBusyEgress.
	egressDedupWindow = time.Hour
	// linkDedupWindow must not exceed the time stores keep a release mark. Otherwise a link
	// cached before a lift on another replica could outlive the mark that invalidates it.
	// Links with a short TTL use a shorter window, see recordObservations.
	linkDedupWindow = 10 * time.Minute
	maxCacheSize    = 4096
)

// Config configures an Engine instance.
type Config struct {
	// Secret signs device tokens and HMAC identity digests. Required.
	Secret string
	// Store persists bans, links, fingerprints, twin probation, and busy egress state. Required.
	Store Store

	// CookieName is the HttpOnly cookie carrying the signed device token.
	// Defaults to DefaultDeviceCookieName.
	CookieName string
	// CookieDomains is an optional list of parent domains for cross-subdomain device cookies.
	CookieDomains []string
	// CookieSecure controls the Secure flag on the device cookie.
	// When nil, it is set if r.TLS != nil or the first non-empty X-Forwarded-Proto value is "https".
	// Set it to true in production when TLS terminates at a proxy, so that it does not
	// depend on that header.
	CookieSecure *bool
	// DeviceLifetime is the lifetime of a signed device token. Defaults to 30 days.
	DeviceLifetime time.Duration
	// LocalCopyEnabled controls whether the report handler returns the token in JSON for
	// localStorage/IndexedDB backup. Defaults to true.
	LocalCopyEnabled *bool

	// SharedCIDRs lists additional shared egress CIDRs or IPs (e.g. corporate proxies).
	SharedCIDRs []string
	// PrivateIPsIndividual treats RFC1918/loopback/ULA addresses as individual rather than shared.
	PrivateIPsIndividual bool
	// TenantScopeBan scopes new bans to the tenant across all its sites when a tenant is present.
	TenantScopeBan bool

	// BusyEgressThreshold is the distinct established device count that marks an IP as a busy egress.
	// Defaults to 5.
	BusyEgressThreshold int
	// BusyEgressWindow is the rolling window for busy egress detection. Defaults to 24h.
	BusyEgressWindow time.Duration
	// BusyEgressDeviceAge is the minimum device token age to count as an established device.
	// Defaults to 1h.
	BusyEgressDeviceAge time.Duration
	// BusyEgressMinIntervals requires a device to show activity in at least this many distinct
	// BusyEgressActivityInterval buckets within BusyEgressWindow before counting toward
	// BusyEgressThreshold. Values <= 1 preserve single-observation activation. Values >= 2 require
	// a Store implementing EgressActivityStore and are capped at 64. Because buckets are aligned
	// to fixed intervals, min=2 only guarantees crossing one bucket boundary; set >= 3 to require
	// at least one full BusyEgressActivityInterval of elapsed activity.
	BusyEgressMinIntervals int
	// BusyEgressActivityInterval is the bucket width for cross-interval BusyEgress qualification
	// when BusyEgressMinIntervals >= 2. Defaults to min(30m, BusyEgressWindow/(minIntervals+1)).
	BusyEgressActivityInterval time.Duration
	// BusyEgressRequireFingerprint requires a device to have a stored baseline fingerprint with
	// at least MinCommon required profile features (and <= 50% missing required features) before
	// contributing to BusyEgress activation. Custom profiles with fewer than 10 required features
	// should set Profile.MinCommon accordingly. Requires a Store implementing DeviceRiskStore.
	BusyEgressRequireFingerprint bool
	// BusyEgressDeduplicateFingerprint collapses anonymous devices sharing an identical stored
	// fingerprint into a single BusyEgress slot while preserving per-device identity tracking
	// so one device rotating features or subjects can never inflate counts. Implies the same
	// stored-fingerprint completeness requirement as BusyEgressRequireFingerprint so empty cookies
	// cannot bypass deduplication. Devices authenticated under distinct verified subjects on
	// identical hardware still count separately. Off by default because identical-image offices
	// or homogeneous mobile fleets browsing anonymously share identical fingerprints.
	// Requires DeviceRiskStore and EgressDeduplicationStore.
	BusyEgressDeduplicateFingerprint bool
	// ChurnLimit is the 24h fingerprint churn count that triggers SignalFingerprintChurn.
	// Defaults to 3.
	ChurnLimit int
	// PreferBannedRecovery recovers a banned device when several devices on the visitor's network
	// match its fingerprint and none belongs to its account. If several are banned, the one that
	// reported last is recovered. By default such a visitor gets a new identity. Visitors who share
	// a network and a fingerprint with a banned device are then banned more often by mistake.
	// The Store has to implement BannedRecoveryStore.
	PreferBannedRecovery bool
	// BannedViews preserves a single immutable pre-ban baseline anchor when an actively banned
	// device overwrites its fingerprint, so clearing cookies and reverting to the pre-ban
	// fingerprint still recovers the banned device until the ban is lifted or expires.
	// Also enables bounded recovery ambiguity summaries (SignalRecoveryAmbiguous).
	// The Store has to implement FingerprintViewStore.
	BannedViews bool
	// ReportRecoveryAmbiguity emits SignalRecoveryAmbiguous when fingerprint recovery matches
	// multiple distinct devices including at least one flagged or actively banned device and
	// declines to recover an identity. Enabled automatically when BannedViews is true.
	// The Store has to implement FingerprintViewStore.
	ReportRecoveryAmbiguity bool

	SubjectResolver SubjectResolver
	SessionResolver SessionResolver
	// TenantResolver should return a trusted tenant ID. An unset resolver or
	// empty result uses the request host as owner. Restrict hosts and ports
	// at the gateway, including for site-scoped bans on known tenants.
	TenantResolver        TenantResolver
	ClientIPResolver      ClientIPResolver
	JA4Resolver           JA4Resolver
	H2FingerprintResolver H2FingerprintResolver
	SignalHandler         SignalHandler
	// Resolver configures the cookieless soft-entity disambiguator and strong-ID drift detector.
	Resolver ResolverConfig

	// EnableHeaderChecks enables HTTP cross-header consistency checks during Evaluate.
	// Defaults to true.
	EnableHeaderChecks *bool
	// EnableCadenceCheck enables per-identity robotic request cadence detection during Evaluate.
	// Defaults to false.
	EnableCadenceCheck bool
	// Trust configures fail-closed entity trust scoring (strong identities only; IP/weak signals stay TrustNone).
	Trust TrustConfig

	// Matcher configures an immutable read-only infer.Matcher built offline.
	// When set and FingerprintProfile is nil, Engine adopts Matcher.Profile() as its
	// authoritative profile; if FingerprintProfile is also set and conflicts, NewEngine returns an error.
	Matcher *infer.Matcher
	// FingerprintProfile configures feature parsing and default weighted matching.
	// Defaults to Matcher.Profile() when Matcher is set, or fingerprint.DefaultBrowserProfile().
	FingerprintProfile *fingerprint.Profile
	// Deprecated: Use Matcher (*infer.Matcher) or FingerprintProfile (*fingerprint.Profile).
	// Only *infer.Matcher and *fingerprint.Profile values are accepted; arbitrary wrapper types
	// are rejected so Engine maintains a single authoritative executing Matcher identity.
	FingerprintMatcher fingerprint.Matcher
	// RiskScorer optionally attaches an immutable advisory infer.RiskScorer to Evaluate.
	// Evaluate only holds the 13 client risk signals (it does not own external entity ledger
	// state) and therefore invokes RiskScorer.Score. Upper-layer ledger callers should call
	// Engine.ScoreRiskV2(client, behavior) for 20-dimensional risk20.v2 inference and pair it
	// with infer.ModulateDeduction. Risk scores are strictly advisory and never auto-ban or grant trust.
	RiskScorer *infer.RiskScorer
	// Classifier optionally attaches an immutable read-only infer.Classifier to Engine.Models().
	Classifier *infer.Classifier
	// Telemetry receives privacy-preserving lifecycle events (finger, recover, twin_split, decision, ban, lift)
	// for offline dataset construction and model training.
	Telemetry telemetry.Sink
	// SpreadPolicy configures co-occurrence link recording and ban spreading rules.
	// Defaults to DefaultSpreadPolicy().
	SpreadPolicy *SpreadPolicy
	// IdentifierExtractors extract additional custom strong identifiers (e.g. api_key, app_device, ja4).
	IdentifierExtractors []IdentifierExtractor
	// ExemptFunc optionally exempts a request with active ban hits while preserving Decision.Hits for audit.
	ExemptFunc ExemptFunc
	// SharedNetworkClassifiers extend shared-network detection after built-in CGNAT/private/CIDR checks.
	SharedNetworkClassifiers []SharedNetworkClassifier
	// AllowedClientSignals adds extra allowed anomaly signal names on top of the built-in AllowedClientSignals.
	AllowedClientSignals map[string]bool

	// Optional lifecycle observation hooks.
	OnFingerprint func(ctx context.Context, owner, deviceDigest string, features fingerprint.Features, churn int)
	OnTwinSplit   func(ctx context.Context, owner, oldDigest, newDigest string)
	OnBan         func(ctx context.Context, ban Ban, entityID string, ids []Identifier)
	OnLift        func(ctx context.Context, scope, entityID string)

	// Now provides the current time. Defaults to time.Now.
	Now func() time.Time
}

// Engine coordinates multi-dimensional visitor identification, entity bans,
// fingerprint recovery, twin splitting, and busy egress protection.
type Engine struct {
	secret                     string
	store                      Store
	cookieName                 string
	cookieDomains              []string
	cookieSecure               *bool
	deviceLifetime             time.Duration
	localCopyEnabled           bool
	sharedPrefixes             []netip.Prefix
	privateIPsIndividual       bool
	tenantScopeBan             bool
	busyEgressThreshold        int
	busyEgressWindow           time.Duration
	busyEgressDeviceAge        time.Duration
	busyEgressMinIntervals     int
	busyEgressActivityInterval time.Duration
	busyEgressRequireFP        bool
	busyEgressDeduplicateFP    bool
	churnLimit                 int
	bannedRecovery             BannedRecoveryStore  // nil unless PreferBannedRecovery is set
	viewStore                  FingerprintViewStore // nil unless BannedViews or ReportRecoveryAmbiguity is set
	bannedViews                bool
	egressActivityStore        EgressActivityStore      // non-nil whenever Store implements it
	egressDedupStore           EgressDeduplicationStore // non-nil when BusyEgressDeduplicateFingerprint is set

	subjectResolver       SubjectResolver
	sessionResolver       SessionResolver
	tenantResolver        TenantResolver
	clientIPResolver      ClientIPResolver
	ja4Resolver           JA4Resolver
	h2FingerprintResolver H2FingerprintResolver
	signalHandler         SignalHandler
	enableHeaderChecks    bool
	enableCadenceCheck    bool
	trustCfg              TrustConfig
	fpProfile             *fingerprint.Profile
	models                atomic.Pointer[ModelSnapshot]
	telemetrySinks        atomic.Pointer[[]telemetrySinkEntry]
	telemetrySinkSeq      atomic.Uint64
	telemetryBoot         string
	telemetrySeq          atomic.Uint64
	modelMu               sync.Mutex
	modelHistory          []*ModelSnapshot
	blockedDigests        map[string]bool
	spreadPolicy          SpreadPolicy
	idExtractors          []IdentifierExtractor
	exemptFunc            ExemptFunc
	sharedClassifiers     []SharedNetworkClassifier
	allowedSignals        map[string]bool
	onFingerprint         func(ctx context.Context, owner, deviceDigest string, features fingerprint.Features, churn int)
	onTwinSplit           func(ctx context.Context, owner, oldDigest, newDigest string)
	onBan                 func(ctx context.Context, ban Ban, entityID string, ids []Identifier)
	onLift                func(ctx context.Context, scope, entityID string)
	nowFn                 func() time.Time

	linkCache   ttlCache
	egressCache ttlCache
	cadence     cadenceTracker
	resolver    *EntityResolver
}

// NewEngine validates cfg, applies defaults, and returns a ready Engine.
func NewEngine(cfg Config) (*Engine, error) {
	if cfg.Store == nil {
		return nil, ErrStoreUnavailable
	}
	if cfg.Secret == "" {
		return nil, errors.New("opentivec: secret is required")
	}

	cookieName := cfg.CookieName
	if cookieName == "" {
		cookieName = DefaultDeviceCookieName
	}
	lifetime := cfg.DeviceLifetime
	if lifetime <= 0 {
		lifetime = DefaultDeviceLifetime
	}
	localCopy := true
	if cfg.LocalCopyEnabled != nil {
		localCopy = *cfg.LocalCopyEnabled
	}
	enableHeaderChecks := true
	if cfg.EnableHeaderChecks != nil {
		enableHeaderChecks = *cfg.EnableHeaderChecks
	}
	busyThreshold := cfg.BusyEgressThreshold
	if busyThreshold <= 0 {
		busyThreshold = defaultBusyEgressThreshold
	}
	busyWindow := cfg.BusyEgressWindow
	if busyWindow <= 0 {
		busyWindow = defaultBusyEgressWindow
	}
	busyAge := cfg.BusyEgressDeviceAge
	if busyAge <= 0 {
		busyAge = defaultBusyEgressDeviceAge
	}
	busyMinIntervals := cfg.BusyEgressMinIntervals
	if busyMinIntervals > 64 {
		return nil, errors.New("opentivec: BusyEgressMinIntervals cannot exceed 64")
	}
	var busyActivityInterval time.Duration
	var egressActivityStore EgressActivityStore
	if ea, ok := cfg.Store.(EgressActivityStore); ok {
		egressActivityStore = ea
	}
	if busyMinIntervals >= 2 {
		if egressActivityStore == nil {
			return nil, errors.New("opentivec: BusyEgressMinIntervals >= 2 needs a Store that implements EgressActivityStore")
		}
		if cfg.BusyEgressActivityInterval > 0 {
			busyActivityInterval = cfg.BusyEgressActivityInterval
			if busyActivityInterval*time.Duration(busyMinIntervals-1) >= busyWindow {
				return nil, errors.New("opentivec: BusyEgressActivityInterval is too large for BusyEgressMinIntervals within BusyEgressWindow")
			}
		} else {
			busyActivityInterval = min(30*time.Minute, busyWindow/time.Duration(busyMinIntervals+1))
			if busyActivityInterval <= 0 {
				busyActivityInterval = time.Second
			}
		}
	}
	if cfg.BusyEgressRequireFingerprint {
		if _, ok := cfg.Store.(DeviceRiskStore); !ok {
			return nil, errors.New("opentivec: BusyEgressRequireFingerprint needs a Store that implements DeviceRiskStore")
		}
	}
	var egressDedupStore EgressDeduplicationStore
	if cfg.BusyEgressDeduplicateFingerprint {
		if _, ok := cfg.Store.(DeviceRiskStore); !ok {
			return nil, errors.New("opentivec: BusyEgressDeduplicateFingerprint needs a Store that implements DeviceRiskStore")
		}
		var ok bool
		if egressDedupStore, ok = cfg.Store.(EgressDeduplicationStore); !ok {
			return nil, errors.New("opentivec: BusyEgressDeduplicateFingerprint needs a Store that implements EgressDeduplicationStore")
		}
	}
	if math.IsNaN(cfg.Trust.MaxFeatureMissingRate) || math.IsInf(cfg.Trust.MaxFeatureMissingRate, 0) ||
		cfg.Trust.MaxFeatureMissingRate < 0 || cfg.Trust.MaxFeatureMissingRate > 1 {
		return nil, errors.New("opentivec: Trust.MaxFeatureMissingRate must be in [0, 1]")
	}
	if cfg.Trust.RequireFingerprint || cfg.Trust.MaxFeatureMissingRate > 0 {
		if _, ok := cfg.Store.(DeviceRiskStore); !ok {
			return nil, errors.New("opentivec: Trust fingerprint requirements need a Store that implements DeviceRiskStore")
		}
	}
	churnLimit := cfg.ChurnLimit
	if churnLimit <= 0 {
		churnLimit = defaultChurnLimit
	}
	var bannedRecovery BannedRecoveryStore
	if cfg.PreferBannedRecovery {
		var ok bool
		if bannedRecovery, ok = cfg.Store.(BannedRecoveryStore); !ok {
			return nil, errors.New("opentivec: PreferBannedRecovery needs a Store that implements BannedRecoveryStore")
		}
	}
	var viewStore FingerprintViewStore
	if cfg.BannedViews || cfg.ReportRecoveryAmbiguity {
		var ok bool
		if viewStore, ok = cfg.Store.(FingerprintViewStore); !ok {
			if cfg.BannedViews {
				return nil, errors.New("opentivec: BannedViews needs a Store that implements FingerprintViewStore")
			}
			return nil, errors.New("opentivec: ReportRecoveryAmbiguity needs a Store that implements FingerprintViewStore")
		}
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}

	var cookieSecure *bool
	if cfg.CookieSecure != nil {
		v := *cfg.CookieSecure
		cookieSecure = &v
	}

	var fpProfile *fingerprint.Profile
	if cfg.FingerprintProfile != nil {
		fpProfile = normalizeEngineProfile(cfg.FingerprintProfile)
	}
	initMatcher := cfg.Matcher
	if cfg.FingerprintMatcher != nil {
		switch fm := cfg.FingerprintMatcher.(type) {
		case *infer.Matcher:
			if fm != nil {
				if initMatcher != nil && initMatcher.Digest() != fm.Digest() {
					return nil, errors.New("opentivec: FingerprintMatcher conflicts with Matcher")
				}
				initMatcher = fm
			}
		case *fingerprint.Profile:
			if fm != nil {
				if initMatcher != nil {
					return nil, errors.New("opentivec: FingerprintMatcher conflicts with Matcher")
				}
				normP := normalizeEngineProfile(fm)
				if fpProfile != nil && !infer.SameBaseProfile(fpProfile, normP) {
					return nil, ErrIncompatibleProfile
				}
				if fpProfile == nil {
					fpProfile = normP
				}
				pm, err := infer.NewMatcher(infer.MatcherModel{Profile: *fpProfile, Learned: false})
				if err != nil {
					return nil, err
				}
				initMatcher = pm
			}
		default:
			return nil, errors.New("opentivec: FingerprintMatcher must be *infer.Matcher or *fingerprint.Profile")
		}
	}
	if initMatcher != nil {
		matcherProfile := initMatcher.Profile()
		if fpProfile != nil && !infer.SameBaseProfile(fpProfile, matcherProfile) {
			return nil, ErrIncompatibleProfile
		}
		if fpProfile == nil {
			fpProfile = normalizeEngineProfile(matcherProfile)
		}
	}
	if fpProfile == nil {
		fpProfile = fingerprint.DefaultBrowserProfile()
	}
	if len(fpProfile.Weights) == 0 {
		return nil, errors.New("opentivec: FingerprintProfile has no active features")
	}
	fpProfile = cloneFingerprintProfile(fpProfile)
	initMatcherDigest := initMatcher.Digest()
	spreadPolicy := DefaultSpreadPolicy()
	if cfg.SpreadPolicy != nil {
		spreadPolicy = cloneSpreadPolicy(*cfg.SpreadPolicy)
	}
	var idExtractors []IdentifierExtractor
	for _, fn := range cfg.IdentifierExtractors {
		if fn != nil {
			idExtractors = append(idExtractors, fn)
		}
	}
	var sharedClassifiers []SharedNetworkClassifier
	for _, fn := range cfg.SharedNetworkClassifiers {
		if fn != nil {
			sharedClassifiers = append(sharedClassifiers, fn)
		}
	}
	allowedSignals := maps.Clone(AllowedClientSignals)
	for k, v := range cfg.AllowedClientSignals {
		if v {
			allowedSignals[k] = true
		}
	}

	eng := &Engine{
		secret:                     cfg.Secret,
		store:                      cfg.Store,
		cookieName:                 cookieName,
		cookieDomains:              slices.Clone(cfg.CookieDomains),
		cookieSecure:               cookieSecure,
		deviceLifetime:             lifetime,
		localCopyEnabled:           localCopy,
		sharedPrefixes:             ParseCIDRs(cfg.SharedCIDRs),
		privateIPsIndividual:       cfg.PrivateIPsIndividual,
		tenantScopeBan:             cfg.TenantScopeBan,
		busyEgressThreshold:        busyThreshold,
		busyEgressWindow:           busyWindow,
		busyEgressDeviceAge:        busyAge,
		busyEgressMinIntervals:     busyMinIntervals,
		busyEgressActivityInterval: busyActivityInterval,
		busyEgressRequireFP:        cfg.BusyEgressRequireFingerprint,
		busyEgressDeduplicateFP:    cfg.BusyEgressDeduplicateFingerprint,
		churnLimit:                 churnLimit,
		bannedRecovery:             bannedRecovery,
		viewStore:                  viewStore,
		bannedViews:                cfg.BannedViews,
		egressActivityStore:        egressActivityStore,
		egressDedupStore:           egressDedupStore,
		subjectResolver:            cfg.SubjectResolver,
		sessionResolver:            cfg.SessionResolver,
		tenantResolver:             cfg.TenantResolver,
		clientIPResolver:           cfg.ClientIPResolver,
		ja4Resolver:                cfg.JA4Resolver,
		h2FingerprintResolver:      cfg.H2FingerprintResolver,
		signalHandler:              cfg.SignalHandler,
		resolver:                   NewEntityResolver(cfg.Resolver),
		enableHeaderChecks:         enableHeaderChecks,
		enableCadenceCheck:         cfg.EnableCadenceCheck,
		trustCfg:                   cfg.Trust.normalized(),
		fpProfile:                  fpProfile,
		telemetryBoot:              NewTokenID()[:16],
		blockedDigests:             make(map[string]bool),
		spreadPolicy:               spreadPolicy,
		idExtractors:               idExtractors,
		exemptFunc:                 cfg.ExemptFunc,
		sharedClassifiers:          sharedClassifiers,
		allowedSignals:             allowedSignals,
		onFingerprint:              cfg.OnFingerprint,
		onTwinSplit:                cfg.OnTwinSplit,
		onBan:                      cfg.OnBan,
		onLift:                     cfg.OnLift,
		nowFn:                      nowFn,
	}
	initSnap := &ModelSnapshot{
		Generation:       1,
		UpdatedAt:        nowFn(),
		Matcher:          initMatcher,
		MatcherDigest:    initMatcherDigest,
		RiskScorer:       cfg.RiskScorer,
		RiskDigest:       cfg.RiskScorer.Digest(),
		Classifier:       cfg.Classifier,
		ClassifierDigest: cfg.Classifier.Digest(),
		baseProfile:      cloneFingerprintProfile(fpProfile),
	}
	eng.models.Store(initSnap)
	if cfg.Telemetry != nil {
		sinks := []telemetrySinkEntry{{id: eng.telemetrySinkSeq.Add(1), sink: cfg.Telemetry}}
		eng.telemetrySinks.Store(&sinks)
	}
	return eng, nil
}

// LocalCopyEnabled reports whether the browser should retain a localStorage/IndexedDB copy of its device token.
func (e *Engine) LocalCopyEnabled() bool {
	return e.localCopyEnabled
}

// FingerprintProfile returns a defensive copy of the engine's frozen base fingerprint profile.
func (e *Engine) FingerprintProfile() *fingerprint.Profile {
	return cloneFingerprintProfile(e.fpProfile)
}

// AllowedSignals returns a copy of the allowed client-reported anomaly signal names.
func (e *Engine) AllowedSignals() map[string]bool {
	return maps.Clone(e.allowedSignals)
}

// FingerprintScope returns the tenant/site scope used to re-hash browser feature digests.
func (e *Engine) FingerprintScope(r *http.Request) string {
	return Owner(r.Host, e.tenant(r))
}

// DeviceClaims returns the verified device token claims from r's device cookie, if any.
func (e *Engine) DeviceClaims(r *http.Request) (DeviceTokenClaims, bool) {
	if r == nil {
		return DeviceTokenClaims{}, false
	}
	_, claims, ok := e.requestDeviceClaims(r, e.now())
	return claims, ok
}

// ParseFingerprint parses a client feature payload using the configured FingerprintProfile and request scope.
func (e *Engine) ParseFingerprint(raw string, r *http.Request) fingerprint.Features {
	return e.fpProfile.Parse(raw, e.FingerprintScope(r))
}

// Evaluate inspects an incoming HTTP request, checks active bans, applies busy-egress sparing
// and twin splitting, and records co-occurrence links and busy-egress observations.
func (e *Engine) Evaluate(w http.ResponseWriter, r *http.Request) (Decision, error) {
	ctx := r.Context()
	snap := e.loadModels(ctx)
	now := e.now()
	ip := e.clientIP(r)
	tenant := e.tenant(r)
	subject := e.subject(r)
	session := e.session(r)
	token, claims, hasClaims := e.requestDeviceClaims(r, now)
	deviceID := claims.DeviceID
	issued := claims.IssuedAt

	ids := e.buildIdentifiers(r, subject, deviceID, session, ip)
	owner := Owner(r.Host, tenant)
	sharedReason := e.sharedNetworkReason(ctx, r, owner, ip, now)
	busyEgress := sharedReason == SharedReasonBusyEgress

	dec := Decision{
		Allowed:       true,
		DeviceID:      deviceID,
		DeviceIssued:  issued,
		Subject:       subject,
		SessionID:     session,
		ClientIP:      ip,
		Identifiers:   ids,
		SharedNetwork: sharedReason != "",
		SharedReason:  sharedReason,
		BusyEgress:    busyEgress,
	}

	var ja4, h2fp string
	if e.ja4Resolver != nil {
		ja4 = e.ja4Resolver(r)
	}
	if e.h2FingerprintResolver != nil {
		h2fp = e.h2FingerprintResolver(r)
	}
	e.evaluateSignals(ctx, r, owner, tenant, deviceID, subject, ip, ids, ja4, h2fp, now, &dec)
	risk, riskErr := e.deviceRisk(ctx, owner, claims, now)
	dec.SignalsUnknown = riskErr != nil
	dec.HasFingerprint = e.hasRequiredFingerprint(risk)
	dec.FeatureMissingRate = e.featureMissingRate(risk)
	if len(risk.Features) == 0 && e.isSharedCredential(r, token, now) {
		// The age was earned on another subdomain, and recovery has not run on this site yet.
		issued = time.Time{}
		dec.DeviceIssued = time.Time{}
	}
	for _, sig := range e.rememberedSignals(risk) {
		if !slices.Contains(dec.Signals, sig) {
			dec.Signals = append(dec.Signals, sig)
		}
	}
	e.resolveRequestEntity(ctx, r, owner, tenant, deviceID, subject, ip, ids, ja4, h2fp, sharedReason != "", now, &dec)

	// An ordinary request can be the only evidence that the original
	// credential is still in use. Observe it even when no ban matches.
	var twin bool
	var twinErr error
	if hasClaims {
		twin, twinErr = e.isTwinCopy(ctx, owner, claims, now)
	}
	lookupIDs := ids
	if twin || twinErr != nil {
		// The replacement's own bans also apply to the credential it replaces. A replacement
		// exists only for a twin, so looking it up is safe when the twin state is unknown.
		lookupIDs = append(slices.Clone(ids), e.deviceIdentifier(e.twinDeviceID(claims)))
	}
	hits, releasedMs, err := e.store.LookupBans(ctx, r.Host, tenant, lookupIDs, now)
	if err != nil {
		return dec, err
	}
	dec.ReleasedMs = releasedMs

	// Established pre-ban devices hitting only an IP ban still contribute to busy-egress
	// activation and renewal so an existing IP ban cannot prevent sparing them.
	if !busyEgress && sharedReason == "" && !twin && twinErr == nil && ip != "" &&
		len(hits) > 0 && len(e.spareEstablishedDevices(true, deviceID, issued, hits, now)) == 0 &&
		e.busyEgressEligible(dec, risk) {
		ipDigest := IdentityDigest(e.secret, KindIP, ClientNetwork(ip))
		devDigest := e.deviceIdentifier(deviceID).Digest
		slot := e.egressSlot(subject, devDigest, risk)
		if e.recordBusyEgress(ctx, r.Host, tenant, owner, subject, devDigest, slot, ipDigest, issued, true, now) {
			busyEgress = true
			sharedReason = SharedReasonBusyEgress
			dec.SharedNetwork = true
			dec.SharedReason = SharedReasonBusyEgress
			dec.BusyEgress = true
		}
	}

	if !twin && twinErr == nil {
		hits = e.spareEstablishedDevices(busyEgress, deviceID, issued, hits, now)
	}
	if len(hits) > 0 {
		dec.Allowed = false
		dec.Hits = hits
		if e.exemptFunc != nil {
			if reason := e.exemptFunc(r, &dec); reason != "" {
				dec.Allowed = true
				dec.Exempt = true
				dec.ExemptReason = reason
			}
		}
	}
	if twinErr != nil && len(hits) == 0 {
		// Bans hold without the twin state, but trust in the credential does not.
		return dec, twinErr
	}
	if twin {
		if _, next, err := e.splitTwin(w, r, claims, now); err == nil && next.DeviceID != "" {
			dec.TwinSplit = true
			dec.DeviceID = next.DeviceID
			dec.DeviceIssued = next.IssuedAt
			dec.Identifiers = replaceDeviceIdentifier(ids, e.deviceIdentifier(next.DeviceID))
		}
	}
	if len(hits) > 0 || twin {
		dec.Trust = AssessTrust(TrustInput{ActiveBan: len(hits) > 0, TwinSplit: twin, Signals: dec.Signals, SignalsUnknown: dec.SignalsUnknown}, e.trustCfg)
		e.finalizeDecisionRiskAndTelemetry(ctx, owner, claims, ids, snap, risk, now, &dec)
		return dec, nil
	}

	var checkedFlagged bool
	dec.Trust, checkedFlagged = e.assessRequestTrust(ctx, r.Host, tenant, subject, deviceID, dec.DeviceIssued, dec.HasFingerprint, dec.FeatureMissingRate, dec.Signals, dec.SignalsUnknown, now)
	e.finalizeDecisionRiskAndTelemetry(ctx, owner, claims, ids, snap, risk, now, &dec)

	if len(ids) > 0 {
		needsFlagCheck := !checkedFlagged
		egressSlot := ""
		if deviceID != "" {
			egressSlot = e.egressSlot(subject, e.deviceIdentifier(deviceID).Digest, risk)
		}
		e.recordObservations(ctx, r.Host, tenant, owner, subject, ids, egressSlot, issued, sharedReason, releasedMs, e.busyEgressEligible(dec, risk), needsFlagCheck, now)
	}
	return dec, nil
}

func (e *Engine) assessRequestTrust(ctx context.Context, host, tenant, subject, deviceID string, issued time.Time, hasFingerprint bool, featureMissingRate float64, signals []string, signalsUnknown bool, now time.Time) (TrustAssessment, bool) {
	var deviceAge time.Duration
	if deviceID != "" && !issued.IsZero() && now.After(issued) {
		deviceAge = now.Sub(issued)
	}
	in := TrustInput{
		HasVerifiedSubject: subject != "",
		HasDeviceIdentity:  deviceID != "",
		HasFingerprint:     hasFingerprint,
		FeatureMissingRate: featureMissingRate,
		DeviceAge:          deviceAge,
		CleanHistoryAge:    deviceAge,
		Signals:            signals,
		SignalsUnknown:     signalsUnknown,
	}
	// Fast path: if already vetoed by signals or lacking strong identity, skip store Flagged checks.
	prelim := AssessTrust(in, e.trustCfg)
	if prelim.Level == TrustNone {
		return prelim, false
	}
	// Check 7-day ban history on strong identifiers (fail-closed: unknown history counts as recent).
	if subject != "" {
		subID := Identifier{Kind: KindSubject, Digest: IdentityDigest(e.secret, KindSubject, subject)}
		if flagged, err := e.store.Flagged(ctx, host, tenant, subID, now); err != nil || flagged {
			in.Flagged = true
			return AssessTrust(in, e.trustCfg), true
		}
	}
	if deviceID != "" {
		if flagged, err := e.store.Flagged(ctx, host, tenant, e.deviceIdentifier(deviceID), now); err != nil || flagged {
			in.Flagged = true
			return AssessTrust(in, e.trustCfg), true
		}
	}
	return prelim, true
}

// BanVisitor bans the visitor identified by r for ttl, expanding co-occurrence links.
// The ban telemetry event carries a risk snapshot of the triggering request.
func (e *Engine) BanVisitor(ctx context.Context, r *http.Request, source, reason string, ttl time.Duration) (string, error) {
	now := e.now()
	ip := e.clientIP(r)
	tenant := e.tenant(r)
	subject := e.subject(r)
	session := e.session(r)
	_, claims, hasClaims := e.requestDeviceClaims(r, now)
	deviceID := claims.DeviceID
	owner := Owner(r.Host, tenant)
	if hasClaims {
		twin, err := e.isTwinCopy(ctx, owner, claims, now)
		if err != nil {
			return "", err
		}
		if twin {
			deviceID = e.twinDeviceID(claims)
		}
	}

	ids := e.buildIdentifiers(r, subject, deviceID, session, ip)
	sharedReason := e.sharedNetworkReason(ctx, r, owner, ip, now)

	ban := Ban{
		Host:        r.Host,
		Tenant:      tenant,
		Source:      source,
		Reason:      reason,
		TenantScope: e.tenantScopeBan,
	}
	busyEgress := sharedReason == SharedReasonBusyEgress
	risk, _ := e.deviceRisk(ctx, owner, claims, now) // the snapshot is best effort
	_, trigger := buildDecisionRisk(&Decision{
		DeviceID:    deviceID,
		Identifiers: ids,
		BusyEgress:  busyEgress,
		Signals:     e.rememberedSignals(risk),
	}, risk.Churn, e.featureMissingRate(risk))
	return e.BanIdentifiersWithTrigger(ctx, ban, ids, sharedReason != "", busyEgress, ttl, &trigger)
}

// BanIdentifiers expands linked identifiers, applies shared-IP rules, and persists the ban.
func (e *Engine) BanIdentifiers(ctx context.Context, ban Ban, ids []Identifier, sharedIP, busyEgress bool, ttl time.Duration) (string, error) {
	return e.BanIdentifiersWithTrigger(ctx, ban, ids, sharedIP, busyEgress, ttl, nil)
}

// BanIdentifiersWithTrigger is BanIdentifiers with a point-in-time risk snapshot of the
// triggering request attached to the ban telemetry event (nil when there is none).
func (e *Engine) BanIdentifiersWithTrigger(ctx context.Context, ban Ban, ids []Identifier, sharedIP, busyEgress bool, ttl time.Duration, trigger *telemetry.RiskFeatures) (string, error) {
	now := e.now()
	owner := Owner(ban.Host, ban.Tenant)

	linked, err := e.store.Linked(ctx, owner, ids, e.spreadPolicy.Edges, now)
	if err != nil {
		return "", err
	}

	all := dedupIdentifiers(ids, linked)
	banIDs := BuildBanIdentifiers(all, sharedIP, busyEgress, ttl)
	entityID, err := e.store.PutBan(ctx, ban, banIDs, now)
	if err == nil && entityID != "" {
		e.emitTelemetry(ctx, now, owner, telemetry.KindBan, func(ev *telemetry.Event) {
			ev.Ban = &telemetry.BanEvent{
				Scope:       ban.Scope(),
				EntityID:    entityID,
				Source:      ban.Source,
				Reason:      ban.Reason,
				Identifiers: toTelemetryRefs(banIDs),
				Trigger:     cloneRiskFeatures(trigger),
			}
		})
		if e.onBan != nil {
			e.onBan(ctx, ban, entityID, banIDs)
		}
	}
	return entityID, err
}

// LiftEntity lifts a ban entity and clears its associated state.
// Routine lifts emit a non-false-positive lift telemetry event; use LiftEntityWithReason
// when marking a confirmed false positive for offline model training.
func (e *Engine) LiftEntity(ctx context.Context, scope, entityID string) error {
	return e.LiftEntityWithReason(ctx, scope, entityID, "", false)
}

// LiftEntityWithReason lifts a ban entity with an explicit reason and false-positive flag.
func (e *Engine) LiftEntityWithReason(ctx context.Context, scope, entityID, reason string, falsePositive bool) error {
	now := e.now()
	err := e.store.LiftEntity(ctx, scope, entityID, now)
	// The store dropped edges the cache still reports as recorded, possibly even on error.
	e.linkCache.clear()
	if err == nil {
		e.emitTelemetry(ctx, now, scope, telemetry.KindLift, func(ev *telemetry.Event) {
			ev.Lift = &telemetry.LiftEvent{
				Scope:         scope,
				EntityID:      entityID,
				Reason:        reason,
				FalsePositive: falsePositive,
			}
		})
		if e.onLift != nil {
			e.onLift(ctx, scope, entityID)
		}
	}
	return err
}

// ListBans returns all active ban entities in scope.
func (e *Engine) ListBans(ctx context.Context, scope string) ([]BanRecord, error) {
	return e.store.ListBans(ctx, scope, e.now())
}

// EmitFeedback publishes an external operational or verification feedback event to all
// attached telemetry sinks (including any attached adaptive.Learner).
func (e *Engine) EmitFeedback(ctx context.Context, owner string, fb telemetry.FeedbackEvent) {
	if e == nil || fb.Label == "" {
		return
	}
	cp := fb
	cp.Identifiers = slices.Clone(fb.Identifiers)
	cp.Features = cloneRiskFeatures(fb.Features)
	if fb.Behavior != nil {
		b := *fb.Behavior
		cp.Behavior = &b
	}
	e.emitTelemetry(ctx, e.now(), owner, telemetry.KindFeedback, func(ev *telemetry.Event) {
		ev.Feedback = &cp
	})
}

var defaultRiskScorerV2 = infer.NewDefaultRiskScorerV2()

// ScoreRiskV2 evaluates the currently serving RiskScorer using all 20 risk20.v2 dimensions
// (13 client signals + 7 external entity behavior profile signals) with zero heap allocations.
// Engine.Evaluate intentionally remains 13-dimensional because it does not own external ledger
// state; callers integrating a reputation/risk ledger should invoke ScoreRiskV2 explicitly and
// apply infer.ModulateDeduction to the returned probability. If a risk13.v1 model is serving,
// ScoreV2 transparently falls back to 13-dimensional inference; if no RiskScorer is configured,
// built-in risk20.v2 heuristic priors are used with learned=false.
func (e *Engine) ScoreRiskV2(client infer.RiskInput, behavior infer.RiskBehaviorInput) (prob float64, learned bool) {
	in := infer.RiskFeaturesV2{RiskInput: client, RiskBehaviorInput: behavior}
	if e != nil {
		if snap := e.models.Load(); snap != nil && snap.RiskScorer != nil {
			return snap.RiskScorer.ScoreV2(in)
		}
	}
	return defaultRiskScorerV2.ScoreV2(in)
}

// EnsureDevice guarantees the browser has a valid device identity cookie and returns (token, deviceID).
// Priority: valid cookie -> valid restoreToken -> unique fingerprint recovery -> fresh random device ID.
func (e *Engine) EnsureDevice(w http.ResponseWriter, r *http.Request, restoreToken string, features fingerprint.Features) (token, deviceID string) {
	tok, claims, _ := e.EnsureDeviceClaims(w, r, restoreToken, features)
	return tok, claims.DeviceID
}

// EnsureDeviceClaims guarantees the browser has a valid device identity cookie and returns
// the encoded token, decoded DeviceTokenClaims, and identity acquisition source.
func (e *Engine) EnsureDeviceClaims(w http.ResponseWriter, r *http.Request, restoreToken string, features fingerprint.Features) (token string, claims DeviceTokenClaims, source string) {
	return e.ensureDeviceClaimsWithSnap(w, r, restoreToken, features, e.loadModels(r.Context()))
}

func (e *Engine) ensureDeviceClaimsWithSnap(w http.ResponseWriter, r *http.Request, restoreToken string, features fingerprint.Features, snap *ModelSnapshot) (token string, claims DeviceTokenClaims, source string) {
	ctx := r.Context()
	now := e.now()
	owner := Owner(r.Host, e.tenant(r))

	if tok, c, tokDomain, ok := e.requestDeviceToken(r, now); ok {
		twin, err := e.isTwinCopy(ctx, owner, c, now)
		if err != nil {
			// A failed lookup cannot rule out a twin.
			return "", DeviceTokenClaims{}, SourceRecoverDenied
		}
		if twin {
			newTok, newClaims, _ := e.splitTwin(w, r, c, now)
			return newTok, newClaims, SourceTwinSplit
		}
		if newTok, newClaims, src := e.recoverSharedDevice(w, r, owner, tok, c, features, snap, now); src != "" {
			return newTok, newClaims, src
		}
		if tokDomain == "" && MatchCookieDomain(r.Host, e.cookieDomains) != "" && !e.otherDeviceOnDomain(r, now) {
			newTok, sealed := e.issueDeviceClaims(w, r, c, "", now)
			return newTok, sealed, SourceCookie
		}
		return tok, c, SourceCookie
	}

	if c, ok := e.openRequestDeviceClaims(r, restoreToken, now); ok {
		twin, err := e.isTwinCopy(ctx, owner, c, now)
		if err != nil {
			// A failed lookup cannot rule out a twin.
			return "", DeviceTokenClaims{}, SourceRecoverDenied
		}
		if twin {
			newTok, newClaims, _ := e.splitTwin(w, r, c, now)
			return newTok, newClaims, SourceTwinSplit
		}
		if newTok, newClaims, src := e.recoverSharedDevice(w, r, owner, restoreToken, c, features, snap, now); src != "" {
			return newTok, newClaims, src
		}
		targetScope := SiteScope(r.Host)
		if domain := MatchCookieDomain(r.Host, e.cookieDomains); domain != "" {
			targetScope = domain
		}
		if _, targetOK := OpenDeviceTokenClaims(e.secret, targetScope, restoreToken, e.deviceLifetime, now); targetOK {
			tok, sealed := e.issueDeviceClaims(w, r, c, restoreToken, now)
			return tok, sealed, SourceRestore
		}
		tok, sealed := e.issueDeviceClaims(w, r, c, "", now)
		return tok, sealed, SourceRestore
	}

	fpMatcher := e.fpProfileMatcher(snap)
	res, err := e.recoverDeviceMatch(ctx, r, owner, features, fpMatcher, now)
	if err != nil {
		// A failed lookup cannot rule out a flagged device.
		return "", DeviceTokenClaims{}, SourceRecoverDenied
	}
	if len(res.Match.ID) == deviceIDHexLen {
		if tok, sealed, src := e.issueRecovered(w, r, owner, res.Match, features, false, now); src != "" {
			return tok, sealed, src
		}
	}

	id := NewDeviceID()
	tok, sealed := e.issueDeviceClaims(w, r, DeviceTokenClaims{
		DeviceID:  id,
		IssuedAt:  now,
		ExpiresAt: now.Add(e.deviceLifetime),
	}, "", now)
	if res.Status == RecoveryAmbiguous && res.FlaggedCandidates > 0 {
		e.emitRecoveryAmbiguous(ctx, r, id, res, now)
	}
	return tok, sealed, SourceFresh
}

// issueRecovered issues a credential for the matched device, on a host-only cookie if hostOnly.
// The source is empty when registration failed for a device that is not flagged.
func (e *Engine) issueRecovered(w http.ResponseWriter, r *http.Request, owner string, match RecoverMatch, features fingerprint.Features, hostOnly bool, now time.Time) (string, DeviceTokenClaims, string) {
	ctx := r.Context()
	// Seal first but do not expose the recovered credential until the
	// store can isolate its observations from the confirmed baseline.
	tok, sealed := e.issueScopedClaims(nil, r, DeviceTokenClaims{
		DeviceID:  match.ID,
		IssuedAt:  now,
		ExpiresAt: now.Add(e.deviceLifetime),
	}, "", hostOnly, now)
	devDigest := IdentityDigest(e.secret, KindDevice, match.ID)
	tokDigest := e.tokenDigest(sealed.TokenID)
	if tok != "" && e.store.MarkRecovered(ctx, owner, devDigest, tokDigest, sealed.IssuedAt, sealed.ExpiresAt) == nil {
		e.issueScopedClaims(w, r, sealed, tok, hostOnly, now)
		e.emitTelemetry(ctx, now, owner, telemetry.KindRecover, func(ev *telemetry.Event) {
			ev.Recover = &telemetry.RecoverEvent{
				DeviceDigest: devDigest,
				TokenDigest:  tokDigest,
				Candidate:    maps.Clone(match.Candidate),
				Current:      maps.Clone(features),
				Account:      match.Account,
				View:         match.View,
			}
		})
		return tok, sealed, SourceRecover
	}
	// Another identity would erase the flagged device's ban history.
	if flagged, err := e.store.Flagged(ctx, r.Host, e.tenant(r), Identifier{Kind: KindDevice, Digest: match.Device}, now); err != nil || flagged {
		return "", DeviceTokenClaims{}, SourceRecoverDenied
	}
	return "", DeviceTokenClaims{}, ""
}

// isSharedCredential reports whether token is a parent domain credential, which any subdomain can
// have issued. It is false with a Store that does not implement DeviceRiskStore, because the engine
// cannot tell there whether the device has a fingerprint on the site.
func (e *Engine) isSharedCredential(r *http.Request, token string, now time.Time) bool {
	if len(e.cookieDomains) == 0 {
		return false
	}
	if _, ok := e.store.(DeviceRiskStore); !ok {
		return false
	}
	_, domain, ok := e.openRequestDeviceToken(r, token, now)
	return ok && domain != ""
}

// recoverSharedDevice applies fingerprint recovery to a parent domain credential whose device has no
// fingerprint under owner yet. Such a device is new to this site even though another subdomain issued
// it, so a flagged device of this site is recovered as it is for a visitor without a credential.
// The source is empty when the credential stays in use.
func (e *Engine) recoverSharedDevice(w http.ResponseWriter, r *http.Request, owner, token string, claims DeviceTokenClaims, features fingerprint.Features, snap *ModelSnapshot, now time.Time) (string, DeviceTokenClaims, string) {
	if len(features) == 0 || !e.isSharedCredential(r, token, now) {
		return "", DeviceTokenClaims{}, ""
	}
	ctx := r.Context()
	tenant := e.tenant(r)
	known, err := e.deviceRisk(ctx, owner, claims, now)
	if err == nil && len(known.Features) > 0 {
		return "", DeviceTokenClaims{}, ""
	}
	var res RecoveryResult
	if err == nil {
		res, err = e.recoverDeviceMatch(ctx, r, owner, features, e.fpProfileMatcher(snap), now)
	}
	if err == nil && res.Status == RecoveryAmbiguous && res.FlaggedCandidates > 0 {
		e.emitRecoveryAmbiguous(ctx, r, claims.DeviceID, res, now)
		return "", DeviceTokenClaims{}, ""
	}
	match := res.Match
	if err == nil && (len(match.ID) != deviceIDHexLen || match.ID == claims.DeviceID) {
		return "", DeviceTokenClaims{}, ""
	}
	current, matched := e.deviceIdentifier(claims.DeviceID), Identifier{Kind: KindDevice, Digest: match.Device}
	var flagged bool
	if err == nil {
		if e.viewStore != nil {
			flagged = res.FlaggedCandidates > 0
		} else {
			// Matches among the account's devices need not be flagged.
			flagged, err = e.store.Flagged(ctx, r.Host, tenant, matched, now)
		}
	}
	if err == nil && !flagged {
		return "", DeviceTokenClaims{}, ""
	}
	if err != nil {
		// A failed lookup cannot rule out a flagged device.
		return "", DeviceTokenClaims{}, SourceRecoverDenied
	}
	tok, sealed, source := "", DeviceTokenClaims{}, SourceRecoverDenied
	// The recovered identity replaces the shared one on this site, so it takes over its bans here.
	if e.inheritContendedBan(ctx, r.Host, tenant, current, matched, now) == nil {
		// The parent domain cookie still carries the device's bans on other subdomains.
		tok, sealed, source = e.issueRecovered(w, r, owner, match, features, true, now)
	}
	if source == SourceRecoverDenied {
		// The browser keeps the shared credential, so the matched device's bans must hold for it here.
		// If this fails, the next report tries again.
		_ = e.inheritContendedBan(ctx, r.Host, tenant, matched, current, now)
	}
	return tok, sealed, source
}

// inheritContendedBan calls InheritBan until it succeeds or inheritRetryBudget is spent. Reports of
// several browsers can update the ban of one flagged device at once, and a store with optimistic
// locking, such as store/redis, then rejects all but one of them.
func (e *Engine) inheritContendedBan(ctx context.Context, host, tenant string, from, to Identifier, now time.Time) error {
	ctx, cancel := context.WithTimeout(ctx, inheritRetryBudget)
	defer cancel()
	for delay := inheritRetryDelay; ; delay = min(2*delay, inheritRetryMaxDelay) {
		err := e.store.InheritBan(ctx, host, tenant, from, to, now)
		if err == nil {
			return nil
		}
		select {
		case <-ctx.Done():
			return err
		case <-time.After(rand.N(delay)): // Spread the retries of concurrent reports.
		}
	}
}

// RecordFingerprint records an observation for the signed device cookie on r.
// Use ProcessFingerReport when issuing or recovering a credential on this request.
func (e *Engine) RecordFingerprint(ctx context.Context, r *http.Request, deviceID string, features fingerprint.Features) (int, error) {
	if deviceID == "" || len(features) == 0 {
		return 0, nil
	}
	_, claims, ok := e.requestDeviceClaims(r, e.now())
	if !ok || claims.DeviceID != deviceID {
		return 0, errors.New("opentivec: RecordFingerprint requires a matching request cookie, use ProcessFingerReport for a new credential")
	}
	return e.RecordFingerprintClaims(ctx, r, claims, SourceCookie, features)
}

// RecordFingerprintClaims stores a device's feature map scoped to its credential instance
// and fires SignalFingerprintChurn when churn reaches ChurnLimit.
func (e *Engine) RecordFingerprintClaims(ctx context.Context, r *http.Request, claims DeviceTokenClaims, source string, features fingerprint.Features) (int, error) {
	return e.recordFingerprintClaimsWithSnap(ctx, r, claims, source, features, e.loadModels(ctx))
}

func (e *Engine) recordFingerprintClaimsWithSnap(ctx context.Context, r *http.Request, claims DeviceTokenClaims, source string, features fingerprint.Features, snap *ModelSnapshot) (int, error) {
	deviceID := claims.DeviceID
	if deviceID == "" || len(features) == 0 {
		return 0, nil
	}
	if claims.TokenID == "" {
		return 0, errors.New("opentivec: fingerprint observation requires a credential instance")
	}
	now := e.now()
	tenant := e.tenant(r)
	owner := Owner(r.Host, tenant)
	ip := e.clientIP(r)

	clientNet := RecoveryNetwork(ip)
	netDigest := ""
	if clientNet != "" {
		netDigest = IdentityDigest(e.secret, "network", clientNet)
	}
	network := clientNet
	if sharedReason, sharedErr := e.lookupSharedNetworkReason(ctx, r, owner, ip, now); sharedErr != nil {
		return 0, sharedErr
	} else if sharedReason != "" {
		network = ""
	}

	deviceDigest := IdentityDigest(e.secret, KindDevice, deviceID)
	tokDigest := e.tokenDigest(claims.TokenID)
	fpMatcher := e.fpProfileMatcher(snap)
	var (
		churn     int
		probation bool
		err       error
	)
	if e.bannedViews && e.viewStore != nil {
		churn, probation, err = e.viewStore.StoreFingerprintWithAnchor(ctx, r.Host, tenant, deviceDigest, deviceID, tokDigest, features, network, fpMatcher, true, now)
	} else if ps, ok := e.store.(ProbationFingerprintStore); ok {
		churn, probation, err = ps.StoreFingerprintWithStatus(ctx, owner, deviceDigest, deviceID, tokDigest, features, network, fpMatcher, now)
	} else {
		churn, err = e.store.StoreFingerprint(ctx, owner, deviceDigest, deviceID, tokDigest, features, network, fpMatcher, now)
	}
	if err != nil {
		return 0, err
	}
	if source == SourceRecover {
		probation = true
	}
	e.emitTelemetry(ctx, now, owner, telemetry.KindFinger, func(ev *telemetry.Event) {
		ev.Finger = &telemetry.FingerEvent{
			DeviceDigest:  deviceDigest,
			TokenDigest:   tokDigest,
			Source:        source,
			Probation:     probation,
			Features:      maps.Clone(features),
			Churn:         churn,
			FirstSeen:     claims.IssuedAt,
			NetworkDigest: netDigest,
		}
	})
	if e.onFingerprint != nil {
		e.onFingerprint(ctx, owner, deviceDigest, features, churn)
	}
	if churn >= e.churnLimit && e.signalHandler != nil {
		e.signalHandler(ctx, r, Signal{
			Name:       SignalFingerprintChurn,
			Host:       r.Host,
			Tenant:     tenant,
			DeviceID:   deviceID,
			Subject:    e.subject(r),
			IP:         ip,
			Count:      churn,
			ObservedAt: now,
		})
	}
	return churn, nil
}

func (e *Engine) fpProfileMatcher(snap *ModelSnapshot) fingerprint.Matcher {
	if snap != nil && snap.Matcher != nil {
		return snap.Matcher
	}
	return e.fpProfile
}

// ReportSignal validates a client-reported anomaly against allowed signals, dispatches it to
// SignalHandler, and, when the Store implements DeviceRiskStore, remembers it for 24 hours so
// later decisions on the same device carry it in Decision.Signals and risk scoring.
func (e *Engine) ReportSignal(ctx context.Context, r *http.Request, action string, detail map[string]string) bool {
	if !e.allowedSignals[action] {
		return false
	}
	e.recordBrowserSignal(ctx, r, action, detail)
	return true
}

// ReportSignalClaims is like ReportSignal, attributing the signal directly to claims (for example
// signals bundled with a finger report on a visitor's first visit before the cookie is stored).
// When claims.DeviceID is empty it falls back to the request cookie.
func (e *Engine) ReportSignalClaims(ctx context.Context, r *http.Request, claims DeviceTokenClaims, action string, detail map[string]string) bool {
	if !e.allowedSignals[action] {
		return false
	}
	if claims.DeviceID == "" {
		e.recordBrowserSignal(ctx, r, action, detail)
		return true
	}
	e.recordSignalForClaims(ctx, r, claims, action, detail)
	return true
}

// ReportContext builds a collect.ReportContext from r for binding report challenges to the
// visitor's owner scope, client IP, User-Agent, and optional JA4 TLS fingerprint.
func (e *Engine) ReportContext(r *http.Request) collect.ReportContext {
	if r == nil {
		return collect.ReportContext{}
	}
	var ja4 string
	if e.ja4Resolver != nil {
		ja4 = e.ja4Resolver(r)
	}
	return collect.ReportContext{
		Owner:     Owner(r.Host, e.tenant(r)),
		ClientIP:  ClientNetwork(e.clientIP(r)),
		UserAgent: r.Header.Get("User-Agent"),
		JA4:       ja4,
	}
}

// ReportWebRTCAddress compares the public address that a STUN server saw for the browser with the
// address of its HTTP requests, and records webrtc_mismatch when they belong to different networks.
// It reports whether they do. Only global unicast addresses of the same IP version are compared, and
// no private, carrier-grade NAT or Config.SharedCIDRs addresses, which say nothing about a proxy.
// The browser supplies address and can send any value, so never ban the webrtc_ip of the signal.
// Behind a reverse proxy, Config.ClientIPResolver has to return the visitor's address.
func (e *Engine) ReportWebRTCAddress(ctx context.Context, r *http.Request, address string) bool {
	if r == nil {
		return false
	}
	stun, err := netip.ParseAddr(address)
	web, webErr := netip.ParseAddr(e.clientIP(r))
	if err != nil || webErr != nil {
		return false
	}
	stun, web = stun.Unmap(), web.Unmap()
	if stun.Is4() != web.Is4() || !e.isIndividualPublic(stun) || !e.isIndividualPublic(web) ||
		RecoveryNetwork(stun.String()) == RecoveryNetwork(web.String()) {
		return false
	}
	e.recordBrowserSignal(ctx, r, SignalWebRTCMismatch, map[string]string{"webrtc_ip": stun.String()})
	return true
}

func (e *Engine) isIndividualPublic(ip netip.Addr) bool {
	return ip.IsGlobalUnicast() && ClassifySharedIP(ip.String(), e.sharedPrefixes, false) == ""
}

// LinkMachine looks for another device identity that may belong to a different browser on the
// visitor's machine, and returns its device ID or "". See LinkMachines for the full set of matching
// identities and matching conditions.
func (e *Engine) LinkMachine(ctx context.Context, r *http.Request, address string, features fingerprint.Features) (string, error) {
	ids, err := e.LinkMachines(ctx, r, address, features)
	if err != nil || len(ids) == 0 {
		return "", err
	}
	return ids[0], nil
}

// LinkMachines looks for other device identities that may belong to different browsers on the
// visitor's machine. Standard SameMachine matches come first (most-recent first), followed by
// mutually compatible same-screen SameMachineBuild matches, SameHardware matches, and finally
// cross-screen SameMachineBuild matches (most-recent first; build and hardware matches only when
// using the unmodified default browser profile without a learned matcher or custom
// FingerprintMatcher). Within the last seven days each has to have reported the same address, the
// public one that a STUN server saw for the browser. A web-only proxy does not change that address.
//
// It is a hint: two equal computers behind one router look the same, and without STUNVerifier the
// browser supplies both address and features. It never merges identities and never spreads bans. A
// match goes to SignalHandler as possible_same_machine with the highest-priority matched identity
// in Detail["device_id"]. When the standard matches cannot all be one machine, or
// MaxMachineSightings identities used the address, there is no match. Conflicting build-only or
// hardware-only candidates are dropped without discarding valid standard matches.
//
// r needs the visitor's device cookie. The Store has to implement MachineStore.
func (e *Engine) LinkMachines(ctx context.Context, r *http.Request, address string, features fingerprint.Features) ([]string, error) {
	store, ok := e.store.(MachineStore)
	if !ok || r == nil || len(features) == 0 {
		return nil, nil
	}
	ip, err := netip.ParseAddr(address)
	if err != nil {
		return nil, nil
	}
	ip = ip.Unmap()
	now := e.now()
	_, claims, _ := e.requestDeviceClaims(r, now)
	owner := Owner(r.Host, e.tenant(r))
	if claims.DeviceID == "" || !e.isIndividualPublic(ip) || e.sharedNetworkReason(ctx, r, owner, ip.String(), now) != "" {
		return nil, nil
	}
	bits := 32
	if ip.Is6() {
		bits = 64 // browsers use different temporary addresses of one network
	}
	prefix, err := ip.Prefix(bits)
	if err != nil {
		return nil, err
	}
	devices, err := store.RecordMachine(ctx, owner, IdentityDigest(e.secret, "machine_address", prefix.String()),
		MachineSighting{DeviceID: claims.DeviceID, Features: features, SeenAt: now})
	if err != nil || len(devices) >= MaxMachineSightings {
		return nil, err
	}
	snap := e.loadModels(ctx)
	matcher := e.fpProfileMatcher(snap)
	var envMatches, buildOnly, hwOnly, crossBuildOnly []MachineSighting
	allowHW := e.usesDefaultBrowserProfile(snap)
	sameScreen := func(a, b fingerprint.Features) bool {
		return a["sc"] != "" && a["sc"] == b["sc"] && a["pr"] != "" && a["pr"] == b["pr"]
	}
	sameEnv := func(a, b fingerprint.Features) bool {
		return fingerprint.SameMachine(a, b, matcher) || (allowHW && sameScreen(a, b) && fingerprint.SameMachineBuild(a, b))
	}
	sameHW := func(a, b fingerprint.Features) bool {
		return sameEnv(a, b) || fingerprint.SameHardware(a, b)
	}
	sameHWOrBuild := func(a, b fingerprint.Features) bool {
		return sameHW(a, b) || fingerprint.SameMachineBuild(a, b)
	}
	for _, d := range devices {
		if d.DeviceID == claims.DeviceID {
			continue
		}
		if fingerprint.SameMachine(d.Features, features, matcher) {
			envMatches = append(envMatches, d)
		} else if allowHW && sameScreen(d.Features, features) && fingerprint.SameMachineBuild(d.Features, features) {
			buildOnly = append(buildOnly, d)
		} else if allowHW && fingerprint.SameHardware(d.Features, features) {
			hwOnly = append(hwOnly, d)
		} else if allowHW && fingerprint.SameMachineBuild(d.Features, features) {
			crossBuildOnly = append(crossBuildOnly, d)
		}
	}
	sortSightings := func(xs []MachineSighting) {
		slices.SortFunc(xs, func(a, b MachineSighting) int {
			return cmp.Or(b.SeenAt.Compare(a.SeenAt), cmp.Compare(a.DeviceID, b.DeviceID))
		})
	}
	sortSightings(envMatches)
	for i, a := range envMatches {
		for _, b := range envMatches[i+1:] {
			if !sameEnv(a.Features, b.Features) {
				return nil, nil
			}
		}
	}
	appendCompatibleLayer := func(matched, cands []MachineSighting, compat func(a, b fingerprint.Features) bool) []MachineSighting {
		if len(cands) == 0 {
			return matched
		}
		sortSightings(cands)
		var kept []MachineSighting
		for _, cand := range cands {
			ok := true
			for _, prev := range matched {
				if !compat(prev.Features, cand.Features) {
					ok = false
					break
				}
			}
			if ok {
				kept = append(kept, cand)
			}
		}
		for i, a := range kept {
			for _, b := range kept[i+1:] {
				if !compat(a.Features, b.Features) {
					return matched
				}
			}
		}
		return append(matched, kept...)
	}
	matched := envMatches
	matched = appendCompatibleLayer(matched, buildOnly, sameEnv)
	matched = appendCompatibleLayer(matched, hwOnly, sameHW)
	matched = appendCompatibleLayer(matched, crossBuildOnly, sameHWOrBuild)
	if len(matched) == 0 {
		return nil, nil
	}
	ids := make([]string, len(matched))
	for i, d := range matched {
		ids[i] = d.DeviceID
	}
	if e.signalHandler != nil {
		e.signalHandler(ctx, r, Signal{
			Name: SignalPossibleSameMachine, Host: r.Host, Tenant: e.tenant(r), DeviceID: claims.DeviceID, Subject: e.subject(r),
			IP: e.clientIP(r), Count: len(matched), Detail: map[string]string{"device_id": ids[0]}, ObservedAt: now,
		})
	}
	return ids, nil
}

// usesDefaultBrowserProfile reports whether the engine is using the unmodified built-in browser
// fingerprint profile without a learned model matcher or custom FingerprintMatcher, so default
// 26-feature hardware semantics apply.
func (e *Engine) usesDefaultBrowserProfile(snap *ModelSnapshot) bool {
	if snap != nil && snap.Matcher != nil {
		return false
	}
	if e.fpProfile == nil {
		return true
	}
	def := fingerprint.DefaultBrowserProfile()
	p := e.fpProfile
	return p.SameThreshold == def.SameThreshold &&
		p.StableWeight == def.StableWeight &&
		p.MinStableEqual == def.MinStableEqual &&
		p.MaxStableMismatch == def.MaxStableMismatch &&
		p.MinCommon == def.MinCommon &&
		maps.Equal(p.Weights, def.Weights)
}

func (e *Engine) recordBrowserSignal(ctx context.Context, r *http.Request, action string, detail map[string]string) {
	if r == nil {
		return
	}
	_, claims, _ := e.requestDeviceClaims(r, e.now())
	e.recordSignalForClaims(ctx, r, claims, action, detail)
}

func (e *Engine) recordSignalForClaims(ctx context.Context, r *http.Request, claims DeviceTokenClaims, action string, detail map[string]string) {
	rs, remember := e.store.(DeviceRiskStore)
	if r == nil || (!remember && e.signalHandler == nil) {
		return
	}
	now := e.now()
	deviceID := claims.DeviceID
	// Remember the signal so later decisions on this credential can score it. Reporting is
	// best effort: a store failure must not reject the client's report.
	if remember && deviceID != "" {
		_ = rs.RecordDeviceSignal(ctx, Owner(r.Host, e.tenant(r)),
			IdentityDigest(e.secret, KindDevice, deviceID), e.tokenDigest(claims.TokenID), action, now)
	}
	if e.signalHandler != nil {
		e.signalHandler(ctx, r, Signal{
			Name:       action,
			Host:       r.Host,
			Tenant:     e.tenant(r),
			DeviceID:   deviceID,
			Subject:    e.subject(r),
			IP:         e.clientIP(r),
			Count:      1,
			Detail:     detail,
			ObservedAt: now,
		})
	}
}

func (e *Engine) now() time.Time {
	return e.nowFn()
}

func (e *Engine) evaluateSignals(ctx context.Context, r *http.Request, owner, tenant, deviceID, subject, ip string, ids []Identifier, ja4, h2fp string, now time.Time, dec *Decision) {
	emit := func(name string, detail map[string]string) {
		dec.Signals = append(dec.Signals, name)
		if e.signalHandler != nil {
			e.signalHandler(ctx, r, Signal{
				Name:       name,
				Host:       r.Host,
				Tenant:     tenant,
				DeviceID:   deviceID,
				Subject:    subject,
				IP:         ip,
				Count:      1,
				Detail:     detail,
				ObservedAt: now,
			})
		}
	}

	if e.enableHeaderChecks {
		if mismatch, reason := CheckHTTPHeaderConsistency(r); mismatch {
			emit(SignalHeaderMismatch, map[string]string{"reason": reason})
		}
	}

	if ja4 != "" {
		if mismatch, reason := CheckTLSConsistency(r, ja4); mismatch {
			emit(SignalTLSMismatch, map[string]string{"reason": reason, "ja4": ja4})
		} else if mismatch, reason := CheckTLSClient(r, ja4, h2fp); mismatch {
			emit(SignalTLSClientMismatch, map[string]string{"reason": reason, "ja4": ja4})
		}
	}

	if e.enableCadenceCheck && len(ids) > 0 {
		key := owner + "|" + ids[0].Kind + ":" + ids[0].Digest
		if botCadence, cv := e.cadence.Observe(key, now); botCadence {
			emit(SignalBotCadence, map[string]string{"cv": strconv.FormatFloat(cv, 'f', 4, 64)})
		}
	}
}

func (e *Engine) resolveRequestEntity(ctx context.Context, r *http.Request, owner, tenant, deviceID, subject, ip string, ids []Identifier, ja4, h2fp string, sharedIP bool, now time.Time, dec *Decision) {
	if e.resolver == nil {
		return
	}
	profile := ExtractClientProfile(r, ja4, h2fp)

	// The first strong identifier anchors the entity and the device is checked next to it. Other
	// identifiers, such as an API key or a JA4, can belong to many clients with different stacks,
	// so they have a baseline only when they are the anchor.
	var strongIDs []string
	for _, id := range ids {
		if id.Kind == KindIP || id.Kind == KindSession {
			continue
		}
		if len(strongIDs) == 0 || id.Kind == KindDevice {
			strongIDs = append(strongIDs, id.Kind+":"+id.Digest)
		}
	}

	var res ResolvedEntity
	if len(strongIDs) == 0 {
		res = e.resolver.Resolve(owner, ip, sharedIP, "", profile, now)
	} else {
		shared, hasShared := e.store.(IdentityBaselineStore)
		for i, strongID := range strongIDs {
			var cur ResolvedEntity
			err := errors.ErrUnsupported
			if hasShared {
				cur, err = e.resolver.resolveStrongShared(ctx, shared, owner, strongID, profile, now)
			}
			// Without a shared baseline, drift is judged by what this engine has seen.
			if err != nil {
				cur = e.resolver.Resolve(owner, ip, sharedIP, strongID, profile, now)
			}
			if i == 0 {
				res = cur
			} else if cur.DriftDetected && !res.DriftDetected {
				res.DriftDetected = true
				res.DriftReason = cur.DriftReason
			}
		}
	}
	dec.Entity = res
	if res.DriftDetected {
		if !slices.Contains(dec.Signals, SignalIdentityDrift) {
			dec.Signals = append(dec.Signals, SignalIdentityDrift)
		}
		if e.signalHandler != nil {
			e.signalHandler(ctx, r, Signal{
				Name:       SignalIdentityDrift,
				Host:       r.Host,
				Tenant:     tenant,
				DeviceID:   deviceID,
				Subject:    subject,
				IP:         ip,
				Count:      1,
				Detail:     map[string]string{"reason": res.DriftReason, "entity": res.EntityKey},
				ObservedAt: now,
			})
		}
	}
}

func (e *Engine) clientIP(r *http.Request) string {
	if e.clientIPResolver != nil {
		ip := strings.TrimSpace(e.clientIPResolver(r))
		// Any other value, even one with a colon, can be a key of the caller's own.
		if addr, err := netip.ParseAddrPort(ip); err == nil {
			return addr.Addr().String()
		}
		return ip
	}
	return WithoutPort(r.RemoteAddr)
}

func (e *Engine) tenant(r *http.Request) string {
	if e.tenantResolver != nil {
		return e.tenantResolver(r)
	}
	return ""
}

func (e *Engine) subject(r *http.Request) string {
	if e.subjectResolver != nil {
		return e.subjectResolver(r)
	}
	return ""
}

func (e *Engine) session(r *http.Request) string {
	if e.sessionResolver != nil {
		return e.sessionResolver(r)
	}
	return ""
}

// openRequestDeviceToken verifies token for r and returns its claims along with the matching
// configured parent cookie domain that verified it (empty for a host-only scope).
func (e *Engine) openRequestDeviceToken(r *http.Request, token string, now time.Time) (DeviceTokenClaims, string, bool) {
	if token == "" {
		return DeviceTokenClaims{}, "", false
	}
	domains := matchingCookieDomains(r.Host, e.cookieDomains)
	if len(domains) == 0 {
		c, ok := OpenDeviceTokenClaims(e.secret, SiteScope(r.Host), token, e.deviceLifetime, now)
		return c, "", ok
	}
	if c, ok := OpenDeviceTokenClaims(e.secret, hostOnlyScope(r.Host, domains[0]), token, e.deviceLifetime, now); ok {
		return c, "", true
	}
	for _, domain := range domains {
		if c, ok := OpenDeviceTokenClaims(e.secret, domain, token, e.deviceLifetime, now); ok {
			return c, domain, true
		}
	}
	return DeviceTokenClaims{}, "", false
}

func (e *Engine) openRequestDeviceClaims(r *http.Request, token string, now time.Time) (DeviceTokenClaims, bool) {
	c, _, ok := e.openRequestDeviceToken(r, token, now)
	return c, ok
}

// requestDeviceToken returns the request's device credential and the matching configured parent
// domain that verified it (empty for a host-only credential). Host-only credentials precede
// parent domain ones, and more specific parent domains precede shorter ones, because cookie
// order changes in browsers when a cookie is rewritten.
func (e *Engine) requestDeviceToken(r *http.Request, now time.Time) (token string, claims DeviceTokenClaims, domain string, ok bool) {
	for _, cookie := range r.CookiesNamed(e.cookieName) {
		c, d, valid := e.openRequestDeviceToken(r, cookie.Value, now)
		if !valid {
			continue
		}
		if d == "" {
			return cookie.Value, c, "", true
		}
		if !ok || len(d) > len(domain) {
			token, claims, domain, ok = cookie.Value, c, d, true
		}
	}
	return token, claims, domain, ok
}

// requestDeviceClaims returns the request's device credential. A host-only credential precedes
// a parent domain one, because cookie order changes in browsers when a cookie is rewritten.
func (e *Engine) requestDeviceClaims(r *http.Request, now time.Time) (token string, claims DeviceTokenClaims, ok bool) {
	token, claims, _, ok = e.requestDeviceToken(r, now)
	return token, claims, ok
}

// otherDeviceOnDomain reports whether the request also carries a parent domain credential of a
// device other than the current one. Overwriting it would drop that device's bans on other subdomains.
func (e *Engine) otherDeviceOnDomain(r *http.Request, now time.Time) bool {
	if len(e.cookieDomains) == 0 {
		return false
	}
	_, current, _ := e.requestDeviceClaims(r, now)
	return slices.ContainsFunc(r.CookiesNamed(e.cookieName), func(cookie *http.Cookie) bool {
		c, domain, ok := e.openRequestDeviceToken(r, cookie.Value, now)
		return ok && domain != "" && c.DeviceID != current.DeviceID
	})
}

// hostOnlyScope is the token scope of a host-only cookie issued next to a parent domain cookie.
// On the parent domain itself, the site scope alone would not tell the two apart.
func hostOnlyScope(host, domain string) string {
	if scope := SiteScope(host); scope != domain {
		return scope
	}
	return "host-only:" + domain
}

func (e *Engine) requestDeviceIdentity(r *http.Request, now time.Time) (string, string, time.Time) {
	tok, c, ok := e.requestDeviceClaims(r, now)
	if !ok {
		return "", "", time.Time{}
	}
	return tok, c.DeviceID, c.IssuedAt
}

func (e *Engine) tokenDigest(tokenID string) string {
	return TokenDigest(e.secret, tokenID)
}

func (e *Engine) buildIdentifiers(r *http.Request, subject, deviceID, sessionID, ip string) []Identifier {
	var ids []Identifier
	seen := make(map[string]struct{}, 8)
	add := func(id Identifier) {
		if id.Kind == "" || id.Digest == "" {
			return
		}
		key := id.Kind + "\x00" + id.Digest
		if _, ok := seen[key]; ok {
			return
		}
		seen[key] = struct{}{}
		if id.Label == "" {
			if len(id.Digest) > 8 {
				id.Label = id.Digest[:8]
			} else {
				id.Label = id.Digest
			}
		}
		ids = append(ids, id)
	}
	if subject != "" {
		d := IdentityDigest(e.secret, KindSubject, subject)
		add(Identifier{Kind: KindSubject, Digest: d, Label: d[:8]})
	}
	if deviceID != "" {
		d := IdentityDigest(e.secret, KindDevice, deviceID)
		add(Identifier{Kind: KindDevice, Digest: d, Label: d[:8]})
	}
	if sessionID != "" {
		d := IdentityDigest(e.secret, KindSession, sessionID)
		add(Identifier{Kind: KindSession, Digest: d, Label: d[:8]})
	}
	for _, fn := range e.idExtractors {
		for _, id := range fn(r) {
			add(id)
		}
	}
	if ip != "" {
		d := IdentityDigest(e.secret, KindIP, ClientNetwork(ip))
		add(Identifier{Kind: KindIP, Digest: d, Label: ip})
	}
	return ids
}

func (e *Engine) lookupSharedNetworkReason(ctx context.Context, r *http.Request, owner, ip string, now time.Time) (string, error) {
	if ip == "" {
		return "", nil
	}
	if IsCGNAT(ip) {
		return SharedReasonCGNAT, nil
	}
	if !e.privateIPsIndividual && IsPrivateIP(ip) {
		return SharedReasonPrivate, nil
	}
	if InPrefixes(ip, e.sharedPrefixes) {
		return SharedReasonConfiguredCIDR, nil
	}
	for _, fn := range e.sharedClassifiers {
		if reason := fn(r, ip); reason != "" {
			return reason, nil
		}
	}
	ipDigest := IdentityDigest(e.secret, KindIP, ClientNetwork(ip))
	busy, err := e.store.IsBusyEgress(ctx, owner, ipDigest, now)
	if err != nil {
		return "", err
	}
	if busy {
		return SharedReasonBusyEgress, nil
	}
	return "", nil
}

func (e *Engine) sharedNetworkReason(ctx context.Context, r *http.Request, owner, ip string, now time.Time) string {
	reason, err := e.lookupSharedNetworkReason(ctx, r, owner, ip, now)
	if err != nil {
		// An unknown state counts as busy, so that a failed lookup cannot expose established devices to IP bans.
		return SharedReasonBusyEgress
	}
	return reason
}

func (e *Engine) spareEstablishedDevices(busyEgress bool, deviceID string, issued time.Time, hits []Hit, now time.Time) []Hit {
	if !busyEgress || len(hits) == 0 || deviceID == "" || issued.IsZero() || now.Sub(issued) < e.busyEgressDeviceAge {
		return hits
	}
	return slices.DeleteFunc(slices.Clone(hits), func(hit Hit) bool {
		since := hit.Since
		if since.IsZero() {
			since = hit.Created
		}
		return hit.MatchedKind == KindIP && issued.Before(since)
	})
}

func (e *Engine) isTwinCopy(ctx context.Context, owner string, claims DeviceTokenClaims, now time.Time) (bool, error) {
	if claims.DeviceID == "" || claims.IssuedAt.IsZero() {
		return false, nil
	}
	return e.store.CheckTwin(ctx, owner, IdentityDigest(e.secret, KindDevice, claims.DeviceID), e.tokenDigest(claims.TokenID), claims.IssuedAt, now)
}

// twinDeviceID derives the device ID that replaces a twinned credential, so every use of
// that credential, on any replica, resolves to the same replacement.
func (e *Engine) twinDeviceID(claims DeviceTokenClaims) string {
	return hex.EncodeToString(signTokenPayload(e.secret, "twin-split", claims.DeviceID+"|"+claims.TokenID))
}

func (e *Engine) splitTwin(w http.ResponseWriter, r *http.Request, oldClaims DeviceTokenClaims, now time.Time) (string, DeviceTokenClaims, error) {
	ctx := r.Context()
	owner := Owner(r.Host, e.tenant(r))
	nextID := e.twinDeviceID(oldClaims)
	from := e.deviceIdentifier(oldClaims.DeviceID)
	to := e.deviceIdentifier(nextID)
	if err := e.store.InheritBan(ctx, r.Host, e.tenant(r), from, to, now); err != nil {
		// An unbanned replacement would let a banned twin escape; keep the old credential.
		return "", DeviceTokenClaims{}, err
	}
	tok, newClaims := e.issueDeviceClaims(w, r, DeviceTokenClaims{
		DeviceID:  nextID,
		IssuedAt:  now,
		ExpiresAt: now.Add(e.deviceLifetime),
	}, "", now)
	e.emitTelemetry(ctx, now, owner, telemetry.KindTwinSplit, func(ev *telemetry.Event) {
		ev.TwinSplit = &telemetry.TwinSplitEvent{
			OldDeviceDigest: from.Digest,
			OldTokenDigest:  e.tokenDigest(oldClaims.TokenID),
			NewDeviceDigest: to.Digest,
			NewTokenDigest:  e.tokenDigest(newClaims.TokenID),
		}
	})
	if e.onTwinSplit != nil {
		e.onTwinSplit(ctx, owner, from.Digest, to.Digest)
	}
	return tok, newClaims, nil
}

func (e *Engine) finalizeDecisionRiskAndTelemetry(ctx context.Context, owner string, claims DeviceTokenClaims, requestIDs []Identifier, snap *ModelSnapshot, risk DeviceRisk, now time.Time, dec *Decision) {
	var riskScorer *infer.RiskScorer
	if snap != nil {
		riskScorer = snap.RiskScorer
	}
	sinks := e.telemetrySinks.Load()
	if riskScorer == nil && (sinks == nil || len(*sinks) == 0) {
		return
	}
	riskIn, riskFeats := buildDecisionRisk(dec, risk.Churn, e.featureMissingRate(risk))
	// Engine.Evaluate does not hold external entity ledger state (active days, decayed risk,
	// slow ledger, 24h shapes), so it always scores the 13 client primitives here. Callers
	// that maintain a ledger should invoke Engine.ScoreRiskV2(client, behavior) explicitly.
	if riskScorer != nil {
		dec.RiskScore, dec.RiskLearned = riskScorer.Score(riskIn)
	}
	if sinks != nil && len(*sinks) > 0 {
		devDigest := ""
		// Decision identifiers describe the incoming request. A replacement
		// credential belongs to the twin_split event and subsequent requests.
		if claims.DeviceID != "" {
			devDigest = IdentityDigest(e.secret, KindDevice, claims.DeviceID)
		}
		e.emitTelemetry(ctx, now, owner, telemetry.KindDecision, func(ev *telemetry.Event) {
			ev.Decision = &telemetry.DecisionEvent{
				DeviceDigest: devDigest,
				TokenDigest:  e.tokenDigest(claims.TokenID),
				Identifiers:  toTelemetryRefs(requestIDs),
				Allowed:      dec.Allowed,
				Exempt:       dec.Exempt,
				SharedNet:    dec.SharedNetwork,
				BusyEgress:   dec.BusyEgress,
				Signals:      slices.Clone(dec.Signals),
				Risk:         riskFeats,
				RiskScore:    dec.RiskScore,
			}
		})
	}
}

// deviceRisk loads what the store remembers about the request's credential. It returns the
// zero value when the store does not implement DeviceRiskStore.
func (e *Engine) deviceRisk(ctx context.Context, owner string, claims DeviceTokenClaims, now time.Time) (DeviceRisk, error) {
	rs, ok := e.store.(DeviceRiskStore)
	if !ok || claims.DeviceID == "" {
		return DeviceRisk{}, nil
	}
	return rs.DeviceRisk(ctx, owner, IdentityDigest(e.secret, KindDevice, claims.DeviceID), e.tokenDigest(claims.TokenID), now)
}

// rememberedSignals lists the device's recent browser signals, plus fingerprint_churn
// once churn has reached ChurnLimit.
func (e *Engine) rememberedSignals(risk DeviceRisk) []string {
	if risk.Churn < e.churnLimit {
		return risk.Signals
	}
	return append(slices.Clone(risk.Signals), SignalFingerprintChurn)
}

// featureMissingRate is the share of the current fingerprint profile absent from the stored
// fingerprint; 0 when there is none, since nothing was observed to be missing. Codes outside
// the profile (e.g. from a profile in use before a restart) do not count as present, and
// fingerprint.Optional features do not count at all.
func (e *Engine) featureMissingRate(risk DeviceRisk) float64 {
	total := 0
	for code := range e.fpProfile.Weights {
		if !fingerprint.Optional[code] {
			total++
		}
	}
	present, observed := 0, 0
	for _, code := range risk.Features {
		if fingerprint.Optional[code] {
			continue
		}
		observed++
		if e.fpProfile.Weights[code] > 0 {
			present++
		}
	}
	if observed == 0 || total == 0 {
		return 0
	}
	return 1 - float64(present)/float64(total)
}

func buildDecisionRisk(dec *Decision, churn int, missingRate float64) (infer.RiskInput, telemetry.RiskFeatures) {
	in := infer.RiskInput{ChurnCount: churn, FeatureMissingRate: missingRate}
	tf := telemetry.RiskFeatures{ChurnCount: churn, FeatureMissingRate: missingRate}
	for _, id := range dec.Identifiers {
		switch id.Kind {
		case KindSubject:
			in.LinkedAccounts++
			tf.LinkedAccounts++
		case KindIP:
			in.LinkedIPs++
			tf.LinkedIPs++
		}
	}
	if dec.BusyEgress && dec.DeviceID == "" {
		in.NewIdentityOnBusyIP = true
		tf.NewIdentityOnBusyIP = true
	}
	if len(dec.Hits) > 0 {
		in.PriorBans = len(dec.Hits)
		tf.PriorBans = len(dec.Hits)
	}
	for _, sig := range dec.Signals {
		switch sig {
		case SignalCanvasNoise:
			in.CanvasNoise, tf.CanvasNoise = true, true
		case SignalEnvMismatch:
			in.EnvMismatch, tf.EnvMismatch = true, true
		case SignalWorkerMismatch:
			in.WorkerMismatch, tf.WorkerMismatch = true, true
		case SignalProtoTamper:
			in.ProtoTamper, tf.ProtoTamper = true, true
		case SignalHeaderMismatch:
			in.HeaderMismatch, tf.HeaderMismatch = true, true
		case SignalTLSMismatch:
			in.TLSMismatch, tf.TLSMismatch = true, true
		case SignalBotCadence:
			in.BotCadence, tf.BotCadence = true, true
		}
	}
	return in, tf
}

func cloneRiskFeatures(f *telemetry.RiskFeatures) *telemetry.RiskFeatures {
	if f == nil {
		return nil
	}
	cp := *f
	return &cp
}

func toTelemetryRefs(ids []Identifier) []telemetry.DigestRef {
	if len(ids) == 0 {
		return nil
	}
	out := make([]telemetry.DigestRef, 0, len(ids))
	for _, id := range ids {
		if id.Kind == "" || id.Digest == "" {
			continue
		}
		out = append(out, telemetry.DigestRef{
			Kind:   id.Kind,
			Digest: id.Digest,
			Linked: id.Linked,
		})
	}
	return out
}

func (e *Engine) emitTelemetry(ctx context.Context, now time.Time, owner string, kind telemetry.EventKind, build func(*telemetry.Event)) {
	sinks := e.telemetrySinks.Load()
	if sinks == nil || len(*sinks) == 0 {
		return
	}
	ev := telemetry.Event{
		Version: telemetry.CurrentVersion,
		ID:      e.telemetryBoot + "-" + strconv.FormatUint(e.telemetrySeq.Add(1), 16),
		Kind:    kind,
		Time:    now,
		Owner:   owner,
	}
	build(&ev)
	for _, entry := range *sinks {
		entry.sink.Emit(ctx, ev)
	}
}

func (e *Engine) deviceIdentifier(deviceID string) Identifier {
	d := IdentityDigest(e.secret, KindDevice, deviceID)
	return Identifier{Kind: KindDevice, Digest: d, Label: d[:8]}
}

func replaceDeviceIdentifier(ids []Identifier, dev Identifier) []Identifier {
	out := slices.Clone(ids)
	for i := range out {
		if out[i].Kind == KindDevice {
			out[i] = dev
			return out
		}
	}
	return append(out, dev)
}

func (e *Engine) issueDeviceClaims(w http.ResponseWriter, r *http.Request, claims DeviceTokenClaims, existingToken string, now time.Time) (string, DeviceTokenClaims) {
	return e.issueScopedClaims(w, r, claims, existingToken, e.otherDeviceOnDomain(r, now), now)
}

// issueScopedClaims issues a parent domain credential if the host has one configured and hostOnly
// is false, and a host-only credential otherwise.
func (e *Engine) issueScopedClaims(w http.ResponseWriter, r *http.Request, claims DeviceTokenClaims, existingToken string, hostOnly bool, now time.Time) (string, DeviceTokenClaims) {
	domain := MatchCookieDomain(r.Host, e.cookieDomains)
	key := domain
	if domain == "" {
		key = SiteScope(r.Host)
	} else if hostOnly {
		key, domain = hostOnlyScope(r.Host, domain), ""
	}
	token := existingToken
	sealed := claims
	if token == "" {
		if sealed.IssuedAt.IsZero() {
			sealed.IssuedAt = now
		}
		if sealed.ExpiresAt.IsZero() {
			sealed.ExpiresAt = now.Add(e.deviceLifetime)
		}
		token, sealed = SealDeviceTokenClaims(e.secret, key, sealed)
		if token == "" {
			return "", DeviceTokenClaims{}
		}
	}
	if w != nil {
		secure := r.TLS != nil || forwardedHTTPS(r)
		if e.cookieSecure != nil {
			secure = *e.cookieSecure
		}
		// A token stays valid through its expiry second, and http.Cookie omits a zero MaxAge.
		maxAge := max(1, int(sealed.ExpiresAt.Sub(now).Seconds()))
		cookie := http.Cookie{
			Name:     e.cookieName,
			Value:    token,
			Path:     "/",
			Domain:   domain,
			MaxAge:   maxAge,
			HttpOnly: true,
			Secure:   secure,
			SameSite: http.SameSiteLaxMode,
		}
		if domain != "" && len(r.CookiesNamed(e.cookieName)) > 0 {
			// Browsers keep a host-only cookie next to the parent domain cookie and send the older
			// one first. Remove it before setting the new cookie, since some clients store both
			// under one key.
			hostOnly := cookie
			hostOnly.Value, hostOnly.Domain, hostOnly.MaxAge = "", "", -1
			http.SetCookie(w, &hostOnly)
		}
		http.SetCookie(w, &cookie)
	}
	return token, sealed
}

// forwardedHTTPS reports whether the client-facing (first non-empty) value in X-Forwarded-Proto
// is "https". Proxies append outer-to-inner as a comma-separated list or repeated header lines,
// so only the leftmost non-empty entry reflects the external client connection.
func forwardedHTTPS(r *http.Request) bool {
	for _, raw := range r.Header.Values("X-Forwarded-Proto") {
		for _, part := range strings.Split(raw, ",") {
			proto := strings.TrimSpace(part)
			if proto == "" {
				continue
			}
			return strings.EqualFold(proto, "https")
		}
	}
	return false
}

func (e *Engine) recoverDeviceMatch(ctx context.Context, r *http.Request, owner string, features fingerprint.Features, fpMatcher fingerprint.Matcher, now time.Time) (RecoveryResult, error) {
	if len(features) == 0 {
		return RecoveryResult{Status: RecoveryNone}, nil
	}
	var (
		accountDevices []string
		linkErr        error
	)
	if subject := e.subject(r); subject != "" {
		subjID := Identifier{Kind: KindSubject, Digest: IdentityDigest(e.secret, KindSubject, subject)}
		var linked []Identifier
		linked, linkErr = e.store.Linked(ctx, owner, []Identifier{subjID}, e.spreadPolicy.Edges, now)
		for _, id := range linked {
			if id.Kind == KindDevice {
				accountDevices = append(accountDevices, id.Digest)
			}
		}
	}
	network := ""
	if ip := e.clientIP(r); ip != "" {
		sharedReason, err := e.lookupSharedNetworkReason(ctx, r, owner, ip, now)
		if err != nil {
			return RecoveryResult{}, err
		}
		if sharedReason == "" {
			network = RecoveryNetwork(ip)
		}
	}
	// Several matches stay ambiguous if the account's devices are unknown, since one could be among them.
	if e.viewStore != nil {
		res, err := e.viewStore.RecoverFingerprintViews(ctx, r.Host, e.tenant(r), features, network, accountDevices, fpMatcher, RecoveryOptions{
			IncludeBannedAnchors: e.bannedViews,
			PreferBanned:         e.bannedRecovery != nil && linkErr == nil,
		}, now)
		if err != nil {
			return RecoveryResult{}, err
		}
		if len(res.Match.ID) != deviceIDHexLen {
			if linkErr != nil {
				return RecoveryResult{}, linkErr
			}
			return res, nil
		}
		if !res.Match.Account && res.FlaggedCandidates == 0 {
			return RecoveryResult{
				Status:            RecoveryNone,
				MatchedCandidates: res.MatchedCandidates,
				Truncated:         res.Truncated,
			}, linkErr
		}
		return res, nil
	}
	var match RecoverMatch
	var err error
	if e.bannedRecovery != nil && linkErr == nil {
		match, err = e.bannedRecovery.RecoverBannedFingerprint(ctx, r.Host, e.tenant(r), features, network, accountDevices, fpMatcher, now)
	} else {
		match, err = e.store.RecoverFingerprint(ctx, owner, features, network, accountDevices, fpMatcher, now)
	}
	if err != nil {
		return RecoveryResult{}, err
	}
	if len(match.ID) != deviceIDHexLen {
		// Without the account's devices, a lookup that recovers nothing is inconclusive.
		return RecoveryResult{Status: RecoveryNone}, linkErr
	}
	flagged := false
	if !match.Account {
		flagged, err = e.store.Flagged(ctx, r.Host, e.tenant(r), Identifier{Kind: KindDevice, Digest: match.Device}, now)
		if err != nil {
			return RecoveryResult{}, err
		}
		if !flagged {
			return RecoveryResult{Status: RecoveryNone, MatchedCandidates: 1}, linkErr
		}
	}
	flaggedCount := 0
	if flagged {
		flaggedCount = 1
	}
	return RecoveryResult{
		Match:             match,
		Status:            RecoveryMatched,
		MatchedCandidates: 1,
		FlaggedCandidates: flaggedCount,
	}, nil
}

func (e *Engine) emitRecoveryAmbiguous(ctx context.Context, r *http.Request, deviceID string, res RecoveryResult, now time.Time) {
	if e.signalHandler == nil {
		return
	}
	e.signalHandler(ctx, r, Signal{
		Name:     SignalRecoveryAmbiguous,
		Host:     r.Host,
		Tenant:   e.tenant(r),
		DeviceID: deviceID,
		Subject:  e.subject(r),
		IP:       e.clientIP(r),
		Count:    res.FlaggedCandidates,
		Detail: map[string]string{
			"status":             string(res.Status),
			"matched_candidates": strconv.Itoa(res.MatchedCandidates),
			"flagged_candidates": strconv.Itoa(res.FlaggedCandidates),
			"truncated":          strconv.FormatBool(res.Truncated),
		},
		ObservedAt: now,
	})
}

func (e *Engine) requiredFeatureCount(risk DeviceRisk) int {
	present := 0
	for _, code := range risk.Features {
		if !fingerprint.Optional[code] && e.fpProfile.Weights[code] > 0 {
			present++
		}
	}
	return present
}

func (e *Engine) hasRequiredFingerprint(risk DeviceRisk) bool {
	return e.requiredFeatureCount(risk) > 0
}

func (e *Engine) busyEgressEligible(dec Decision, risk DeviceRisk) bool {
	if dec.TwinSplit || dec.SignalsUnknown || hasVetoSignal(dec.Signals) || risk.Churn >= e.churnLimit {
		return false
	}
	if dec.Trust.VetoReason == "recent_ban_history" {
		return false
	}
	if e.busyEgressRequireFP || e.busyEgressDeduplicateFP {
		if e.requiredFeatureCount(risk) < e.fpProfile.MinCommon || e.featureMissingRate(risk) > 0.5 {
			return false
		}
		if e.busyEgressDeduplicateFP && risk.FingerprintDigest == "" {
			return false
		}
	}
	return true
}

func (e *Engine) egressSlot(subject, deviceDigest string, risk DeviceRisk) string {
	if e.busyEgressDeduplicateFP && risk.FingerprintDigest != "" {
		if subject != "" {
			return "fp:" + risk.FingerprintDigest + "|sub:" + IdentityDigest(e.secret, KindSubject, subject)
		}
		return "fp:" + risk.FingerprintDigest
	}
	return deviceDigest
}

// EgressStats reports the current rolling window's raw and cross-interval active device counts
// plus the busy-egress flag for r's client network. Returns zero EgressStats when the Store does
// not implement EgressActivityStore or r has no client IP.
func (e *Engine) EgressStats(ctx context.Context, r *http.Request) (EgressStats, error) {
	if e.egressActivityStore == nil || r == nil {
		return EgressStats{}, nil
	}
	ip := e.clientIP(r)
	if ip == "" {
		return EgressStats{}, nil
	}
	owner := Owner(r.Host, e.tenant(r))
	ipDigest := IdentityDigest(e.secret, KindIP, ClientNetwork(ip))
	return e.egressActivityStore.EgressStats(ctx, owner, ipDigest, e.busyEgressWindow, e.now())
}

func (e *Engine) recordObservations(ctx context.Context, host, tenant, owner, subject string, ids []Identifier, egressSlot string, issued time.Time, sharedReason string, releasedMs int64, egressEligible, needsFlagCheck bool, now time.Time) {
	byKind := make(map[string][]Identifier, len(ids))
	for _, id := range ids {
		byKind[id.Kind] = append(byKind[id.Kind], id)
	}

	for _, rule := range e.spreadPolicy.LinkRules {
		if rule.From == "" || rule.To == "" || rule.TTL <= 0 {
			continue
		}
		if rule.SkipIfSharedNet && sharedReason != "" {
			continue
		}
		// Renewing a link halfway through its TTL keeps it alive while its identifiers stay active.
		window := min(linkDedupWindow, rule.TTL/2)
		// Links cached up to the latest lift of these identifiers no longer exist in the store.
		// Stores truncate the release time to milliseconds, so the whole millisecond counts as before it.
		validAt := now
		if stale := time.UnixMilli(releasedMs + 1).Add(window); stale.After(now) {
			validAt = stale
		}
		froms := byKind[rule.From]
		tos := byKind[rule.To]
		for _, a := range froms {
			for _, b := range tos {
				if a.Kind == b.Kind && a.Digest == b.Digest {
					continue
				}
				key := owner + "|" + a.Kind + "|" + a.Digest + "|" + b.Kind + "|" + b.Digest
				if e.linkCache.has(key, validAt) {
					continue
				}
				if e.store.Link(ctx, owner, a, b, rule.TTL, rule.BothWays, now) == nil {
					e.linkCache.set(key, now, window)
				}
			}
		}
	}

	devices := byKind[KindDevice]
	ips := byKind[KindIP]
	if egressEligible && len(devices) > 0 && len(ips) > 0 && (sharedReason == "" || sharedReason == SharedReasonBusyEgress) {
		slot := egressSlot
		if slot == "" {
			slot = devices[0].Digest
		}
		e.recordBusyEgress(ctx, host, tenant, owner, subject, devices[0].Digest, slot, ips[0].Digest, issued, needsFlagCheck, now)
	}
}

func cloneSpreadPolicy(p SpreadPolicy) SpreadPolicy {
	var edges map[string][]string
	if p.Edges != nil {
		edges = make(map[string][]string, len(p.Edges))
		for k, v := range p.Edges {
			edges[k] = slices.Clone(v)
		}
	}
	return SpreadPolicy{
		Edges:     edges,
		LinkRules: slices.Clone(p.LinkRules),
	}
}

func (e *Engine) recordBusyEgress(ctx context.Context, host, tenant, owner, subject, deviceDigest, slot, ipDigest string, issued time.Time, checkFlagged bool, now time.Time) bool {
	if issued.IsZero() || now.Sub(issued) < e.busyEgressDeviceAge {
		return false
	}
	if slot == "" {
		slot = deviceDigest
	}
	key := owner + "|" + deviceDigest + "|" + slot + "|" + ipDigest
	if e.egressCache.has(key, now) {
		return false
	}
	dedupTTL := min(egressDedupWindow, e.busyEgressWindow/2)
	if checkFlagged {
		subDigest := ""
		if subject != "" {
			subDigest = IdentityDigest(e.secret, KindSubject, subject)
		}
		flagKey := "flagged|" + owner + "|" + deviceDigest + "|" + subDigest
		if e.egressCache.has(flagKey, now) {
			return false
		}
		flagged, err := e.store.Flagged(ctx, host, tenant, Identifier{Kind: KindDevice, Digest: deviceDigest}, now)
		if err != nil || flagged {
			if err == nil && flagged {
				e.egressCache.set(flagKey, now, min(time.Minute, dedupTTL))
			}
			return false
		}
		if subDigest != "" {
			subID := Identifier{Kind: KindSubject, Digest: subDigest}
			flagged, err = e.store.Flagged(ctx, host, tenant, subID, now)
			if err != nil || flagged {
				if err == nil && flagged {
					e.egressCache.set(flagKey, now, min(time.Minute, dedupTTL))
				}
				return false
			}
		}
	}
	if e.busyEgressDeduplicateFP && e.egressDedupStore != nil {
		minIntervals := max(e.busyEgressMinIntervals, 1)
		stats, err := e.egressDedupStore.RecordEgressDedupActivity(
			ctx, owner, ipDigest, deviceDigest, slot,
			e.busyEgressWindow, e.busyEgressThreshold,
			minIntervals, e.busyEgressActivityInterval,
			now,
		)
		if err != nil {
			return false
		}
		if minIntervals >= 2 && e.busyEgressActivityInterval > 0 {
			stepMs := e.busyEgressActivityInterval.Milliseconds()
			if stepMs > 0 {
				nextBucketMs := (now.UnixMilli()/stepMs + 1) * stepMs
				bucketLeft := max(time.Duration(nextBucketMs-now.UnixMilli())*time.Millisecond, time.Millisecond)
				dedupTTL = min(dedupTTL, bucketLeft)
			}
		}
		e.egressCache.set(key, now, dedupTTL)
		return stats.Busy
	}
	if e.busyEgressMinIntervals >= 2 && e.egressActivityStore != nil {
		stats, err := e.egressActivityStore.RecordEgressActivity(
			ctx, owner, ipDigest, deviceDigest,
			e.busyEgressWindow, e.busyEgressThreshold,
			e.busyEgressMinIntervals, e.busyEgressActivityInterval,
			now,
		)
		if err != nil {
			return false
		}
		if e.busyEgressActivityInterval > 0 {
			stepMs := e.busyEgressActivityInterval.Milliseconds()
			if stepMs > 0 {
				nextBucketMs := (now.UnixMilli()/stepMs + 1) * stepMs
				bucketLeft := max(time.Duration(nextBucketMs-now.UnixMilli())*time.Millisecond, time.Millisecond)
				dedupTTL = min(dedupTTL, bucketLeft)
			}
		}
		e.egressCache.set(key, now, dedupTTL)
		return stats.Busy
	}
	busy, err := e.store.RecordEgressDevice(ctx, owner, ipDigest, deviceDigest, e.busyEgressWindow, e.busyEgressThreshold, now)
	if err != nil {
		return false
	}
	// Renewing halfway through the window keeps the egress busy while its devices stay active.
	e.egressCache.set(key, now, dedupTTL)
	return busy
}

func dedupIdentifiers(primary, linked []Identifier) []Identifier {
	out := make([]Identifier, 0, len(primary)+len(linked))
	seen := make(map[string]struct{}, len(primary)+len(linked))
	for _, id := range primary {
		key := id.Kind + "\x00" + id.Digest
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, id)
	}
	for _, id := range linked {
		key := id.Kind + "\x00" + id.Digest
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		id.Linked = true
		out = append(out, id)
	}
	return out
}

type ttlCache struct {
	mu      sync.Mutex
	entries map[string]time.Time
}

func (c *ttlCache) has(key string, now time.Time) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	exp, ok := c.entries[key]
	return ok && now.Before(exp)
}

func (c *ttlCache) clear() {
	c.mu.Lock()
	defer c.mu.Unlock()
	clear(c.entries)
}

func (c *ttlCache) set(key string, now time.Time, ttl time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.entries == nil {
		c.entries = make(map[string]time.Time)
	}
	if len(c.entries) >= maxCacheSize {
		for k, v := range c.entries {
			if !now.Before(v) {
				delete(c.entries, k)
			}
		}
		// Entries only save repeated store writes, so any of them may go. Freeing a
		// quarter keeps a full cache from being scanned again on every insert.
		for k := range c.entries {
			if len(c.entries) <= maxCacheSize*3/4 {
				break
			}
			delete(c.entries, k)
		}
	}
	c.entries[key] = now.Add(ttl)
}

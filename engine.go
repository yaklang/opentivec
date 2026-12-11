package opentivec

import (
	"context"
	"errors"
	"maps"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/yaklang/opentivec/fingerprint"
)

const (
	defaultBusyEgressThreshold = 5
	defaultBusyEgressWindow    = 24 * time.Hour
	defaultBusyEgressDeviceAge = time.Hour
	defaultChurnLimit          = 3

	dedupWindow  = time.Hour
	maxCacheSize = 4096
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
	// When nil, auto-detected from r.TLS != nil || X-Forwarded-Proto == "https".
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
	// ChurnLimit is the 24h fingerprint churn count that triggers SignalFingerprintChurn.
	// Defaults to 3.
	ChurnLimit int

	SubjectResolver  SubjectResolver
	SessionResolver  SessionResolver
	TenantResolver   TenantResolver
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

	// FingerprintProfile configures feature parsing and default weighted matching.
	// Defaults to fingerprint.DefaultBrowserProfile().
	FingerprintProfile *fingerprint.Profile
	// FingerprintMatcher overrides fingerprint equivalence and churn checks.
	// Defaults to FingerprintProfile.
	FingerprintMatcher fingerprint.Matcher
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

	// Optional lifecycle observation hooks (e.g. for adaptive online learning).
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
	secret               string
	store                Store
	cookieName           string
	cookieDomains        []string
	cookieSecure         *bool
	deviceLifetime       time.Duration
	localCopyEnabled     bool
	sharedPrefixes       []netip.Prefix
	privateIPsIndividual bool
	tenantScopeBan       bool
	busyEgressThreshold  int
	busyEgressWindow     time.Duration
	busyEgressDeviceAge  time.Duration
	churnLimit           int

	subjectResolver    SubjectResolver
	sessionResolver    SessionResolver
	tenantResolver     TenantResolver
	clientIPResolver      ClientIPResolver
	ja4Resolver           JA4Resolver
	h2FingerprintResolver H2FingerprintResolver
	signalHandler         SignalHandler
	enableHeaderChecks bool
	enableCadenceCheck bool
	trustCfg           TrustConfig
	fpProfile         *fingerprint.Profile
	fpMatcher         fingerprint.Matcher
	spreadPolicy      SpreadPolicy
	idExtractors      []IdentifierExtractor
	exemptFunc        ExemptFunc
	sharedClassifiers []SharedNetworkClassifier
	allowedSignals    map[string]bool
	onFingerprint     func(ctx context.Context, owner, deviceDigest string, features fingerprint.Features, churn int)
	onTwinSplit       func(ctx context.Context, owner, oldDigest, newDigest string)
	onBan             func(ctx context.Context, ban Ban, entityID string, ids []Identifier)
	onLift            func(ctx context.Context, scope, entityID string)
	nowFn             func() time.Time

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
	churnLimit := cfg.ChurnLimit
	if churnLimit <= 0 {
		churnLimit = defaultChurnLimit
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

	fpProfile := cfg.FingerprintProfile
	if fpProfile == nil {
		fpProfile = fingerprint.DefaultBrowserProfile()
	}
	fpMatcher := cfg.FingerprintMatcher
	if fpMatcher == nil {
		fpMatcher = fpProfile
	}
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

	return &Engine{
		secret:               cfg.Secret,
		store:                cfg.Store,
		cookieName:           cookieName,
		cookieDomains:        slices.Clone(cfg.CookieDomains),
		cookieSecure:         cookieSecure,
		deviceLifetime:       lifetime,
		localCopyEnabled:     localCopy,
		sharedPrefixes:       ParseCIDRs(cfg.SharedCIDRs),
		privateIPsIndividual: cfg.PrivateIPsIndividual,
		tenantScopeBan:       cfg.TenantScopeBan,
		busyEgressThreshold:  busyThreshold,
		busyEgressWindow:     busyWindow,
		busyEgressDeviceAge:  busyAge,
		churnLimit:           churnLimit,
		subjectResolver:      cfg.SubjectResolver,
		sessionResolver:      cfg.SessionResolver,
		tenantResolver:       cfg.TenantResolver,
		clientIPResolver:      cfg.ClientIPResolver,
		ja4Resolver:           cfg.JA4Resolver,
		h2FingerprintResolver: cfg.H2FingerprintResolver,
		signalHandler:         cfg.SignalHandler,
		resolver:              NewEntityResolver(cfg.Resolver),
		enableHeaderChecks:   enableHeaderChecks,
		enableCadenceCheck:   cfg.EnableCadenceCheck,
		trustCfg:             cfg.Trust.normalized(),
		fpProfile:            fpProfile,
		fpMatcher:            fpMatcher,
		spreadPolicy:         spreadPolicy,
		idExtractors:         idExtractors,
		exemptFunc:           cfg.ExemptFunc,
		sharedClassifiers:    sharedClassifiers,
		allowedSignals:       allowedSignals,
		onFingerprint:        cfg.OnFingerprint,
		onTwinSplit:          cfg.OnTwinSplit,
		onBan:                cfg.OnBan,
		onLift:               cfg.OnLift,
		nowFn:                nowFn,
	}, nil
}

// LocalCopyEnabled reports whether the browser should retain a localStorage/IndexedDB copy of its device token.
func (e *Engine) LocalCopyEnabled() bool {
	return e.localCopyEnabled
}

// FingerprintScope returns the tenant/site scope used to re-hash browser feature digests.
func (e *Engine) FingerprintScope(r *http.Request) string {
	return Owner(r.Host, e.tenant(r))
}

// ParseFingerprint parses a client feature payload using the configured FingerprintProfile and request scope.
func (e *Engine) ParseFingerprint(raw string, r *http.Request) fingerprint.Features {
	return e.fpProfile.Parse(raw, e.FingerprintScope(r))
}

// Evaluate inspects an incoming HTTP request, checks active bans, applies busy-egress sparing
// and twin splitting, and records co-occurrence links and busy-egress observations.
func (e *Engine) Evaluate(w http.ResponseWriter, r *http.Request) (Decision, error) {
	ctx := r.Context()
	now := e.now()
	ip := e.clientIP(r)
	tenant := e.tenant(r)
	subject := e.subject(r)
	session := e.session(r)
	_, deviceID, issued := e.requestDeviceIdentity(r, now)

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

	e.evaluateSignals(ctx, r, owner, tenant, deviceID, subject, ip, ids, now, &dec)
	e.resolveRequestEntity(ctx, r, owner, tenant, deviceID, subject, ip, ids, sharedReason != "", now, &dec)

	hits, releasedMs, err := e.store.LookupBans(ctx, r.Host, tenant, ids, now)
	if err != nil {
		return dec, err
	}
	dec.ReleasedMs = releasedMs

	hits = e.spareEstablishedDevices(busyEgress, deviceID, issued, hits, now)
	if len(hits) > 0 {
		dec.Allowed = false
		dec.Hits = hits
		if e.exemptFunc != nil {
			if reason := e.exemptFunc(r, &dec); reason != "" {
				dec.Allowed = true
				dec.Exempt = true
				dec.ExemptReason = reason
				dec.Trust = AssessTrust(TrustInput{ActiveBan: true, Signals: dec.Signals}, e.trustCfg)
				return dec, nil
			}
		}
		if deviceID != "" && !issued.IsZero() && e.isTwinCopy(ctx, owner, deviceID, issued, now) {
			if _, nextID := e.splitTwin(w, r, deviceID, now); nextID != "" {
				dec.TwinSplit = true
				dec.DeviceID = nextID
			}
		}
		dec.Trust = AssessTrust(TrustInput{ActiveBan: true, TwinSplit: dec.TwinSplit, Signals: dec.Signals}, e.trustCfg)
		return dec, nil
	}

	dec.Trust = e.assessRequestTrust(ctx, r.Host, tenant, subject, deviceID, issued, dec.Signals, now)

	if len(ids) > 0 {
		e.recordObservations(ctx, owner, ids, issued, sharedReason, now)
	}
	return dec, nil
}

func (e *Engine) assessRequestTrust(ctx context.Context, host, tenant, subject, deviceID string, issued time.Time, signals []string, now time.Time) TrustAssessment {
	var deviceAge time.Duration
	if deviceID != "" && !issued.IsZero() && now.After(issued) {
		deviceAge = now.Sub(issued)
	}
	in := TrustInput{
		HasVerifiedSubject: subject != "",
		HasDeviceIdentity:  deviceID != "",
		DeviceAge:          deviceAge,
		CleanHistoryAge:    deviceAge,
		Signals:            signals,
	}
	// Fast path: if already vetoed by signals or lacking strong identity, skip store Flagged checks.
	prelim := AssessTrust(in, e.trustCfg)
	if prelim.Level == TrustNone {
		return prelim
	}
	// Check 7-day ban history on strong identifiers (fail-closed on recent ban history).
	if subject != "" {
		subID := Identifier{Kind: KindSubject, Digest: IdentityDigest(e.secret, KindSubject, Owner(host, tenant)+"\x00"+subject)}
		if flagged, err := e.store.Flagged(ctx, host, tenant, subID, now); err == nil && flagged {
			in.Flagged = true
			return AssessTrust(in, e.trustCfg)
		}
	}
	if deviceID != "" {
		if flagged, err := e.store.Flagged(ctx, host, tenant, e.deviceIdentifier(deviceID), now); err == nil && flagged {
			in.Flagged = true
			return AssessTrust(in, e.trustCfg)
		}
	}
	return prelim
}

// BanVisitor bans the visitor identified by r for ttl, expanding co-occurrence links.
func (e *Engine) BanVisitor(ctx context.Context, r *http.Request, source, reason string, ttl time.Duration) (string, error) {
	now := e.now()
	ip := e.clientIP(r)
	tenant := e.tenant(r)
	subject := e.subject(r)
	session := e.session(r)
	_, deviceID, _ := e.requestDeviceIdentity(r, now)

	ids := e.buildIdentifiers(r, subject, deviceID, session, ip)
	owner := Owner(r.Host, tenant)
	sharedReason := e.sharedNetworkReason(ctx, r, owner, ip, now)

	ban := Ban{
		Host:        r.Host,
		Tenant:      tenant,
		Source:      source,
		Reason:      reason,
		TenantScope: e.tenantScopeBan,
	}
	return e.BanIdentifiers(ctx, ban, ids, sharedReason != "", sharedReason == SharedReasonBusyEgress, ttl)
}

// BanIdentifiers expands linked identifiers, applies shared-IP rules, and persists the ban.
func (e *Engine) BanIdentifiers(ctx context.Context, ban Ban, ids []Identifier, sharedIP, busyEgress bool, ttl time.Duration) (string, error) {
	now := e.now()
	owner := Owner(ban.Host, ban.Tenant)

	linked, err := e.store.Linked(ctx, owner, ids, e.spreadPolicy.Edges, now)
	if err != nil {
		return "", err
	}

	all := dedupIdentifiers(ids, linked)
	banIDs := BuildBanIdentifiers(all, sharedIP, busyEgress, ttl)
	entityID, err := e.store.PutBan(ctx, ban, banIDs, now)
	if err == nil && entityID != "" && e.onBan != nil {
		e.onBan(ctx, ban, entityID, banIDs)
	}
	return entityID, err
}

// LiftEntity lifts a ban entity and clears its associated state.
func (e *Engine) LiftEntity(ctx context.Context, scope, entityID string) error {
	err := e.store.LiftEntity(ctx, scope, entityID, e.now())
	if err == nil && e.onLift != nil {
		e.onLift(ctx, scope, entityID)
	}
	return err
}

// ListBans returns all active ban entities in scope.
func (e *Engine) ListBans(ctx context.Context, scope string) ([]BanRecord, error) {
	return e.store.ListBans(ctx, scope, e.now())
}

// EnsureDevice guarantees the browser has a valid device identity cookie and returns (token, deviceID).
// Priority: valid cookie -> valid restoreToken -> unique fingerprint recovery -> fresh random device ID.
func (e *Engine) EnsureDevice(w http.ResponseWriter, r *http.Request, restoreToken string, features fingerprint.Features) (token, deviceID string) {
	ctx := r.Context()
	now := e.now()
	owner := Owner(r.Host, e.tenant(r))

	if tok, id, issued := e.requestDeviceIdentity(r, now); id != "" {
		if e.isTwinCopy(ctx, owner, id, issued, now) {
			return e.splitTwin(w, r, id, now)
		}
		if domain := MatchCookieDomain(r.Host, e.cookieDomains); domain != "" {
			if openedID, _ := OpenDeviceToken(e.secret, domain, tok, e.deviceLifetime, now); openedID == "" {
				return e.issueDevice(w, r, id, "", now), id
			}
		}
		return tok, id
	}

	if id, issued := e.openRequestDeviceToken(r, restoreToken, now); id != "" {
		if e.isTwinCopy(ctx, owner, id, issued, now) {
			return e.splitTwin(w, r, id, now)
		}
		return e.issueDevice(w, r, id, restoreToken, now), id
	}

	if id := e.recoverDevice(ctx, r, owner, features, now); len(id) == deviceIDHexLen {
		tok := e.issueDevice(w, r, id, "", now)
		if _, issued := e.openRequestDeviceToken(r, tok, now); !issued.IsZero() {
			_ = e.store.MarkRecovered(ctx, owner, IdentityDigest(e.secret, KindDevice, id), issued)
		}
		return tok, id
	}

	id := NewDeviceID()
	return e.issueDevice(w, r, id, "", now), id
}

// RecordFingerprint stores a device's feature map and fires SignalFingerprintChurn when churn reaches ChurnLimit.
func (e *Engine) RecordFingerprint(ctx context.Context, r *http.Request, deviceID string, features fingerprint.Features) (int, error) {
	if deviceID == "" || len(features) == 0 {
		return 0, nil
	}
	now := e.now()
	tenant := e.tenant(r)
	owner := Owner(r.Host, tenant)
	ip := e.clientIP(r)

	network := ""
	if ip != "" && e.sharedNetworkReason(ctx, r, owner, ip, now) == "" {
		network = RecoveryNetwork(ip)
	}

	deviceDigest := IdentityDigest(e.secret, KindDevice, deviceID)
	churn, err := e.store.StoreFingerprint(ctx, owner, deviceDigest, deviceID, features, network, e.fpMatcher, now)
	if err != nil {
		return 0, err
	}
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

// ReportSignal validates a client-reported anomaly against allowed signals and dispatches it to SignalHandler.
func (e *Engine) ReportSignal(ctx context.Context, r *http.Request, action string, detail map[string]string) bool {
	if !e.allowedSignals[action] {
		return false
	}
	if e.signalHandler != nil {
		now := e.now()
		_, deviceID, _ := e.requestDeviceIdentity(r, now)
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
	return true
}

func (e *Engine) now() time.Time {
	return e.nowFn()
}

func (e *Engine) evaluateSignals(ctx context.Context, r *http.Request, owner, tenant, deviceID, subject, ip string, ids []Identifier, now time.Time, dec *Decision) {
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

	if e.ja4Resolver != nil {
		if ja4 := e.ja4Resolver(r); ja4 != "" {
			if mismatch, reason := CheckTLSConsistency(r, ja4); mismatch {
				emit(SignalTLSMismatch, map[string]string{"reason": reason, "ja4": ja4})
			}
		}
	}

	if e.enableCadenceCheck && len(ids) > 0 {
		key := owner + "|" + ids[0].Kind + ":" + ids[0].Digest
		if botCadence, cv := e.cadence.Observe(key, now); botCadence {
			emit(SignalBotCadence, map[string]string{"cv": strconv.FormatFloat(cv, 'f', 4, 64)})
		}
	}
}

func (e *Engine) resolveRequestEntity(ctx context.Context, r *http.Request, owner, tenant, deviceID, subject, ip string, ids []Identifier, sharedIP bool, now time.Time, dec *Decision) {
	if e.resolver == nil {
		return
	}
	var ja4, h2fp string
	if e.ja4Resolver != nil {
		ja4 = e.ja4Resolver(r)
	}
	if e.h2FingerprintResolver != nil {
		h2fp = e.h2FingerprintResolver(r)
	}
	profile := ExtractClientProfile(r, ja4, h2fp)

	strongID := ""
	for _, id := range ids {
		if id.Kind != KindIP && id.Kind != KindSession {
			strongID = id.Kind + ":" + id.Digest
			break
		}
	}

	res := e.resolver.Resolve(owner, ip, sharedIP, strongID, profile, now)
	dec.Entity = res
	if res.DriftDetected {
		dec.Signals = append(dec.Signals, SignalIdentityDrift)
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
		return strings.TrimSpace(e.clientIPResolver(r))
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

func (e *Engine) openRequestDeviceToken(r *http.Request, token string, now time.Time) (string, time.Time) {
	if token == "" {
		return "", time.Time{}
	}
	if id, issued := OpenDeviceToken(e.secret, SiteScope(r.Host), token, e.deviceLifetime, now); id != "" {
		return id, issued
	}
	if domain := MatchCookieDomain(r.Host, e.cookieDomains); domain != "" {
		return OpenDeviceToken(e.secret, domain, token, e.deviceLifetime, now)
	}
	return "", time.Time{}
}

func (e *Engine) requestDeviceIdentity(r *http.Request, now time.Time) (string, string, time.Time) {
	for _, cookie := range r.CookiesNamed(e.cookieName) {
		if id, issued := e.openRequestDeviceToken(r, cookie.Value, now); id != "" {
			return cookie.Value, id, issued
		}
	}
	return "", "", time.Time{}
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

func (e *Engine) sharedNetworkReason(ctx context.Context, r *http.Request, owner, ip string, now time.Time) string {
	if ip == "" {
		return ""
	}
	if IsCGNAT(ip) {
		return SharedReasonCGNAT
	}
	if !e.privateIPsIndividual && IsPrivateIP(ip) {
		return SharedReasonPrivate
	}
	if InPrefixes(ip, e.sharedPrefixes) {
		return SharedReasonConfiguredCIDR
	}
	for _, fn := range e.sharedClassifiers {
		if reason := fn(r, ip); reason != "" {
			return reason
		}
	}
	ipDigest := IdentityDigest(e.secret, KindIP, ClientNetwork(ip))
	if busy, err := e.store.IsBusyEgress(ctx, owner, ipDigest, now); err == nil && busy {
		return SharedReasonBusyEgress
	}
	return ""
}

func (e *Engine) spareEstablishedDevices(busyEgress bool, deviceID string, issued time.Time, hits []Hit, now time.Time) []Hit {
	if !busyEgress || len(hits) == 0 || deviceID == "" || issued.IsZero() || now.Sub(issued) < e.busyEgressDeviceAge {
		return hits
	}
	return slices.DeleteFunc(slices.Clone(hits), func(hit Hit) bool {
		return hit.MatchedKind == KindIP && issued.Before(hit.Created)
	})
}

func (e *Engine) isTwinCopy(ctx context.Context, owner, deviceID string, issued, now time.Time) bool {
	if issued.IsZero() {
		return false
	}
	twin, err := e.store.CheckTwin(ctx, owner, IdentityDigest(e.secret, KindDevice, deviceID), issued, now)
	return err == nil && twin
}

func (e *Engine) splitTwin(w http.ResponseWriter, r *http.Request, oldDeviceID string, now time.Time) (string, string) {
	nextID := NewDeviceID()
	from := e.deviceIdentifier(oldDeviceID)
	to := e.deviceIdentifier(nextID)
	_ = e.store.InheritBan(r.Context(), r.Host, e.tenant(r), from, to, now)
	if e.onTwinSplit != nil {
		e.onTwinSplit(r.Context(), Owner(r.Host, e.tenant(r)), from.Digest, to.Digest)
	}
	return e.issueDevice(w, r, nextID, "", now), nextID
}

func (e *Engine) deviceIdentifier(deviceID string) Identifier {
	d := IdentityDigest(e.secret, KindDevice, deviceID)
	return Identifier{Kind: KindDevice, Digest: d, Label: d[:8]}
}

func (e *Engine) issueDevice(w http.ResponseWriter, r *http.Request, deviceID, token string, now time.Time) string {
	domain := MatchCookieDomain(r.Host, e.cookieDomains)
	if token == "" {
		key := SiteScope(r.Host)
		if domain != "" {
			key = domain
		}
		token = SealDeviceToken(e.secret, key, deviceID, now.Add(e.deviceLifetime))
		if token == "" {
			return ""
		}
	}
	if w != nil {
		secure := r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https")
		if e.cookieSecure != nil {
			secure = *e.cookieSecure
		}
		http.SetCookie(w, &http.Cookie{
			Name:     e.cookieName,
			Value:    token,
			Path:     "/",
			Domain:   domain,
			MaxAge:   int(e.deviceLifetime.Seconds()),
			HttpOnly: true,
			Secure:   secure,
			SameSite: http.SameSiteLaxMode,
		})
	}
	return token
}

func (e *Engine) recoverDevice(ctx context.Context, r *http.Request, owner string, features fingerprint.Features, now time.Time) string {
	if len(features) == 0 {
		return ""
	}
	var accountDevices []string
	if subject := e.subject(r); subject != "" {
		subjID := Identifier{Kind: KindSubject, Digest: IdentityDigest(e.secret, KindSubject, subject)}
		if linked, err := e.store.Linked(ctx, owner, []Identifier{subjID}, e.spreadPolicy.Edges, now); err == nil {
			for _, id := range linked {
				if id.Kind == KindDevice {
					accountDevices = append(accountDevices, id.Digest)
				}
			}
		}
	}
	network := ""
	if ip := e.clientIP(r); ip != "" && e.sharedNetworkReason(ctx, r, owner, ip, now) == "" {
		network = RecoveryNetwork(ip)
	}
	match, err := e.store.RecoverFingerprint(ctx, owner, features, network, accountDevices, e.fpMatcher, now)
	if err != nil || len(match.ID) != deviceIDHexLen {
		return ""
	}
	if !match.Account {
		flagged, err := e.store.Flagged(ctx, r.Host, e.tenant(r), Identifier{Kind: KindDevice, Digest: match.Device}, now)
		if err != nil || !flagged {
			return ""
		}
	}
	return match.ID
}

func (e *Engine) recordObservations(ctx context.Context, owner string, ids []Identifier, issued time.Time, sharedReason string, now time.Time) {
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
		froms := byKind[rule.From]
		tos := byKind[rule.To]
		for _, a := range froms {
			for _, b := range tos {
				if a.Kind == b.Kind && a.Digest == b.Digest {
					continue
				}
				key := owner + "|" + a.Kind + "|" + a.Digest + "|" + b.Kind + "|" + b.Digest
				if e.linkCache.has(key, now) {
					continue
				}
				if e.store.Link(ctx, owner, a, b, rule.TTL, rule.BothWays, now) == nil {
					e.linkCache.set(key, now.Add(dedupWindow))
				}
			}
		}
	}

	devices := byKind[KindDevice]
	ips := byKind[KindIP]
	if len(devices) > 0 && len(ips) > 0 && (sharedReason == "" || sharedReason == SharedReasonBusyEgress) {
		e.recordBusyEgress(ctx, owner, devices[0].Digest, ips[0].Digest, issued, now)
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

func (e *Engine) recordBusyEgress(ctx context.Context, owner, deviceDigest, ipDigest string, issued, now time.Time) {
	if issued.IsZero() || now.Sub(issued) < e.busyEgressDeviceAge {
		return
	}
	key := owner + "|" + deviceDigest + "|" + ipDigest
	if e.egressCache.has(key, now) {
		return
	}
	if _, err := e.store.RecordEgressDevice(ctx, owner, ipDigest, deviceDigest, e.busyEgressWindow, e.busyEgressThreshold, now); err == nil {
		e.egressCache.set(key, now.Add(dedupWindow))
	}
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

func (c *ttlCache) set(key string, exp time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.entries == nil {
		c.entries = make(map[string]time.Time)
	}
	if len(c.entries) >= maxCacheSize {
		now := exp.Add(-dedupWindow)
		for k, v := range c.entries {
			if !now.Before(v) {
				delete(c.entries, k)
			}
		}
	}
	c.entries[key] = exp
}

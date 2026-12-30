package opentivec

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/yaklang/opentivec/collect"
)

// AnchorKind describes how an entity identity was anchored during resolution.
type AnchorKind string

const (
	// AnchorStrong means the entity was anchored by a strong identifier (verified subject, signed device token, or custom strong ID).
	AnchorStrong AnchorKind = "strong"
	// AnchorSoftUnique means the entity was disambiguated without a strong ID on a non-shared (individual) IP.
	AnchorSoftUnique AnchorKind = "soft_unique"
	// AnchorSoftShared means the entity was disambiguated without a strong ID behind a shared/NAT egress IP.
	AnchorSoftShared AnchorKind = "soft_shared"
)

// ClientProfile captures only cross-request stable client stack traits that remain invariant
// across page navigations, XHR/fetch calls, and subresource requests from the same client.
// Volatile per-request headers (Accept, Accept-Encoding, Sec-Fetch-*, Referer, Method) and
// unstable TLS extension permutation hashes (JA4c) are intentionally excluded to prevent
// splitting a single visitor's SPA session into multiple entities.
type ClientProfile struct {
	JA4Stable     string // JA4a (ALPN masked) + "_" + JA4b (cipher hash), immune to JA4c extension permutation & h2/h1 switch
	H2Fingerprint string // Optional HTTP/2 SETTINGS/WINDOW_UPDATE/pseudo-header fingerprint
	BrowserFamily string // Normalized browser or tool family (chrome, edge, firefox, safari, curl, python, go, powershell, ...)
	BrowserMajor  int    // Major browser/client version (0 if unknown); minor updates do not split
	OSFamily      string // Normalized OS family (windows, macos, ios, android, linux, chromeos)
	OSMajor       string // Normalized OS major version when meaningful (e.g. "10", "15")
	Mobile        int8   // 0 = unknown, 1 = desktop/non-mobile, 2 = mobile
	PrimaryLang   string // Normalized primary language tag (e.g. "zh-cn", "en-us"), empty if omitted
	CHPlatform    string // Normalized Sec-CH-UA-Platform, empty if omitted
}

// ExtractClientProfile extracts the cross-request stable client stack profile from an HTTP request
// and optional transport-layer fingerprints (JA4, HTTP/2 fingerprint).
func ExtractClientProfile(r *http.Request, ja4, h2fp string) ClientProfile {
	var p ClientProfile
	p.JA4Stable = collect.NormalizeJA4Stable(ja4)
	p.H2Fingerprint = strings.TrimSpace(h2fp)
	if r == nil {
		return p
	}

	if ua := strings.TrimSpace(r.Header.Get("User-Agent")); ua != "" {
		traits := collect.ParseUA(ua)
		p.BrowserFamily, p.BrowserMajor = traits.BrowserFamily, traits.BrowserMajor
		p.OSFamily, p.OSMajor, p.Mobile = traits.OSFamily, traits.OSMajor, traits.Mobile
	}

	if plat := strings.TrimSpace(r.Header.Get("Sec-CH-UA-Platform")); plat != "" {
		p.CHPlatform = normalizeCHPlatform(plat)
		if p.OSFamily == "" && p.CHPlatform != "" {
			p.OSFamily = p.CHPlatform
		}
	}

	if mob := strings.TrimSpace(r.Header.Get("Sec-CH-UA-Mobile")); mob != "" {
		switch mob {
		case "?1":
			p.Mobile = 2
		case "?0":
			if p.Mobile == 0 {
				p.Mobile = 1
			}
		}
	}

	if lang := strings.TrimSpace(r.Header.Get("Accept-Language")); lang != "" {
		p.PrimaryLang = normalizePrimaryLang(lang)
	}

	return p
}

// NormalizeJA4Stable extracts the cross-request stable portion of a JA4 fingerprint:
// JA4a with the 2-char ALPN field (indices 8..9) masked to "**" plus JA4b (cipher suite hash).
// JA4c (extension hash) is intentionally dropped because modern Chromium/BoringSSL permutes
// TLS extensions and varies session-resumption extensions across connections of the same browser.
func NormalizeJA4Stable(ja4 string) string {
	return collect.NormalizeJA4Stable(ja4)
}

// Specificity returns the number of populated stable signal dimensions in p.
func (p ClientProfile) Specificity() int {
	n := 0
	if p.JA4Stable != "" {
		n += 2
	}
	if p.H2Fingerprint != "" {
		n += 2
	}
	if p.BrowserFamily != "" {
		n++
	}
	if p.BrowserMajor > 0 {
		n++
	}
	if p.OSFamily != "" {
		n++
	}
	if p.PrimaryLang != "" {
		n++
	}
	if p.CHPlatform != "" {
		n++
	}
	return n
}

// Compatible reports whether two profiles can belong to the same client instance.
// Missing fields never cause a conflict (e.g. a subresource request omitting Accept-Language
// or Sec-CH-UA stays compatible with the page navigation); only explicit contradictions between
// two populated fields split them.
func (p ClientProfile) Compatible(other ClientProfile) (bool, string) {
	if p.JA4Stable != "" && other.JA4Stable != "" && p.JA4Stable != other.JA4Stable {
		return false, "ja4_conflict"
	}
	if p.H2Fingerprint != "" && other.H2Fingerprint != "" && p.H2Fingerprint != other.H2Fingerprint {
		return false, "h2_conflict"
	}
	if p.BrowserFamily != "" && other.BrowserFamily != "" && p.BrowserFamily != other.BrowserFamily {
		return false, "browser_family_conflict"
	}
	if p.BrowserMajor > 0 && other.BrowserMajor > 0 {
		diff := p.BrowserMajor - other.BrowserMajor
		if diff < 0 {
			diff = -diff
		}
		if diff > 1 {
			return false, "browser_major_conflict"
		}
	}
	if p.OSFamily != "" && other.OSFamily != "" && p.OSFamily != other.OSFamily {
		return false, "os_family_conflict"
	}
	if p.OSMajor != "" && other.OSMajor != "" && p.OSFamily == other.OSFamily && p.OSMajor != other.OSMajor {
		return false, "os_major_conflict"
	}
	if p.Mobile != 0 && other.Mobile != 0 && p.Mobile != other.Mobile {
		return false, "device_class_conflict"
	}
	if p.CHPlatform != "" && other.CHPlatform != "" && p.CHPlatform != other.CHPlatform {
		return false, "ch_platform_conflict"
	}
	if p.PrimaryLang != "" && other.PrimaryLang != "" {
		if !langCompatible(p.PrimaryLang, other.PrimaryLang) {
			return false, "lang_conflict"
		}
	}
	return true, ""
}

// OverlapScore measures how many populated stable dimensions match between p and other.
// Higher score breaks ties when a request is compatible with multiple clusters in the same IP bucket.
func (p ClientProfile) OverlapScore(other ClientProfile) int {
	score := 0
	if p.JA4Stable != "" && p.JA4Stable == other.JA4Stable {
		score += 4
	}
	if p.H2Fingerprint != "" && p.H2Fingerprint == other.H2Fingerprint {
		score += 4
	}
	if p.BrowserFamily != "" && p.BrowserFamily == other.BrowserFamily {
		score += 2
		if p.BrowserMajor > 0 && p.BrowserMajor == other.BrowserMajor {
			score += 2
		}
	}
	if p.OSFamily != "" && p.OSFamily == other.OSFamily {
		score += 2
		if p.OSMajor != "" && p.OSMajor == other.OSMajor {
			score++
		}
	}
	if p.PrimaryLang != "" && p.PrimaryLang == other.PrimaryLang {
		score += 2
	}
	if p.CHPlatform != "" && p.CHPlatform == other.CHPlatform {
		score++
	}
	if p.Mobile != 0 && p.Mobile == other.Mobile {
		score++
	}
	return score
}

// MergeInto enriches dst with any newly observed non-empty stable fields from src
// without overwriting existing populated fields.
func (p *ClientProfile) MergeFrom(src ClientProfile) {
	if p.JA4Stable == "" && src.JA4Stable != "" {
		p.JA4Stable = src.JA4Stable
	}
	if p.H2Fingerprint == "" && src.H2Fingerprint != "" {
		p.H2Fingerprint = src.H2Fingerprint
	}
	if p.BrowserFamily == "" && src.BrowserFamily != "" {
		p.BrowserFamily = src.BrowserFamily
	}
	if p.BrowserMajor == 0 && src.BrowserMajor > 0 {
		p.BrowserMajor = src.BrowserMajor
	}
	if p.OSFamily == "" && src.OSFamily != "" {
		p.OSFamily = src.OSFamily
	}
	if p.OSMajor == "" && src.OSMajor != "" {
		p.OSMajor = src.OSMajor
	}
	if p.Mobile == 0 && src.Mobile != 0 {
		p.Mobile = src.Mobile
	}
	if p.PrimaryLang == "" && src.PrimaryLang != "" {
		p.PrimaryLang = src.PrimaryLang
	}
	if p.CHPlatform == "" && src.CHPlatform != "" {
		p.CHPlatform = src.CHPlatform
	}
}

// StrictDrift checks whether next represents an unexplainable cross-stack jump from baseline
// for an already anchored strong identity (e.g. stolen dd_device cookie replayed from curl/Go
// or a different OS/browser family). Minor version updates and missing optional headers never trigger drift.
func (p ClientProfile) StrictDrift(next ClientProfile) (bool, string) {
	if p.JA4Stable != "" && next.JA4Stable != "" && p.JA4Stable != next.JA4Stable {
		return true, "drift_ja4"
	}
	if p.H2Fingerprint != "" && next.H2Fingerprint != "" && p.H2Fingerprint != next.H2Fingerprint {
		return true, "drift_h2"
	}
	if p.BrowserFamily != "" && next.BrowserFamily != "" && p.BrowserFamily != next.BrowserFamily {
		return true, "drift_browser_family"
	}
	if p.OSFamily != "" && next.OSFamily != "" && p.OSFamily != next.OSFamily {
		return true, "drift_os_family"
	}
	if p.Mobile != 0 && next.Mobile != 0 && p.Mobile != next.Mobile {
		return true, "drift_device_class"
	}
	// Profiles built by callers can hold tags such as "zh-CN".
	if p.PrimaryLang != "" && next.PrimaryLang != "" && !langCompatible(normalizePrimaryLang(p.PrimaryLang), normalizePrimaryLang(next.PrimaryLang)) {
		return true, "drift_lang"
	}
	return false, ""
}

// StableKey returns a deterministic string representation of the populated profile fields.
func (p ClientProfile) StableKey() string {
	var b strings.Builder
	b.Grow(96)
	b.WriteString(p.JA4Stable)
	b.WriteByte('|')
	b.WriteString(p.H2Fingerprint)
	b.WriteByte('|')
	b.WriteString(p.BrowserFamily)
	if p.BrowserMajor > 0 {
		b.WriteByte('/')
		b.WriteString(strconv.Itoa(p.BrowserMajor))
	}
	b.WriteByte('|')
	b.WriteString(p.OSFamily)
	if p.OSMajor != "" {
		b.WriteByte('/')
		b.WriteString(p.OSMajor)
	}
	b.WriteByte('|')
	b.WriteString(p.PrimaryLang)
	return b.String()
}

// ResolvedEntity is the output of EntityResolver.Resolve.
type ResolvedEntity struct {
	EntityKey     string        // Canonical entity key ("strong:<kind>:<digest>" or "soft:<hash>")
	Anchor        AnchorKind    // How the entity was anchored
	Profile       ClientProfile // Extracted stable client stack profile
	Ambiguous     bool          // True when weak disambiguation behind a shared IP or low-specificity stack has collision risk
	DriftDetected bool          // True when a strong identity exhibited an unexplainable client stack jump
	DriftReason   string        // Specific drift reason when DriftDetected is true
}

// ResolverConfig configures an EntityResolver.
type ResolverConfig struct {
	// Window is the idle TTL for soft-entity clusters and strong-ID baseline profiles.
	// Defaults to 30 minutes.
	Window time.Duration
	// MaxBuckets caps the number of IP buckets tracked concurrently to prevent scanner OOM.
	// Defaults to 16384.
	MaxBuckets int
	// MaxClustersPerBucket caps soft-entity clusters under a single IP bucket.
	// Defaults to 64.
	MaxClustersPerBucket int
	// MaxStrongProfiles caps strong-ID baseline profiles tracked for drift detection.
	// Defaults to 32768.
	MaxStrongProfiles int
	// DriftConfirmHits is how many conflicting-stack requests on a strong ID trigger DriftDetected.
	// Defaults to 1 (fail-closed immediately on cross-stack hijack).
	DriftConfirmHits int
}

func (c ResolverConfig) normalized() ResolverConfig {
	if c.Window <= 0 {
		c.Window = 30 * time.Minute
	}
	if c.MaxBuckets <= 0 {
		c.MaxBuckets = 16384
	}
	if c.MaxClustersPerBucket <= 0 {
		c.MaxClustersPerBucket = 64
	}
	if c.MaxStrongProfiles <= 0 {
		c.MaxStrongProfiles = 32768
	}
	if c.DriftConfirmHits <= 0 {
		c.DriftConfirmHits = 1
	}
	return c
}

type softCluster struct {
	id       string
	profile  ClientProfile
	hits     int
	lastSeen time.Time
}

type ipBucket struct {
	clusters []*softCluster
	lastSeen time.Time
}

type strongBaseline struct {
	profile   ClientProfile
	driftHits int
	lastSeen  time.Time
}

// observe applies a request's profile to the baseline and returns the drift reason, or ""
// when the profile matches or drift is not confirmed yet.
func (b *strongBaseline) observe(profile ClientProfile, confirmHits int) string {
	if drifted, reason := b.profile.StrictDrift(profile); drifted {
		b.driftHits = min(b.driftHits+1, confirmHits)
		if b.driftHits < confirmHits {
			return ""
		}
		return reason
	}
	b.profile.MergeFrom(profile)
	return ""
}

// baselineRecordVersion must change whenever ExtractClientProfile derives different values
// from the same request. Otherwise baselines written before an upgrade look like drift after it.
const baselineRecordVersion = 1

// baselineRecord is the form in which an IdentityBaselineStore keeps a strongBaseline.
type baselineRecord struct {
	Version   int           `json:"v"`
	Profile   ClientProfile `json:"profile"`
	DriftHits int           `json:"drift_hits,omitempty"`
}

// maxRetainedBytes caps each string the resolver keeps. Ordinary values are far shorter.
const maxRetainedBytes = 128

// retained returns the form in which the resolver keeps s: a copy, so that a short substring
// does not keep the header it came from alive, or a digest when s is oversized, so that
// distinct values stay distinct.
func retained(s string) string {
	if len(s) <= maxRetainedBytes {
		return strings.Clone(s)
	}
	sum := sha256.Sum256([]byte(s))
	return "sha256:" + hex.EncodeToString(sum[:])
}

// isSHA256Digest reports whether s has the exact shape produced by boundedBaselinePart.
func isSHA256Digest(s string) bool {
	if len(s) != len("sha256:")+sha256.Size*2 || !strings.HasPrefix(s, "sha256:") {
		return false
	}
	for i := len("sha256:"); i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

// boundedBaselinePart bounds an owner or strongID passed to an IdentityBaselineStore
// while keeping normal short values unchanged and preventing collisions with literal
// digest-shaped values.
func boundedBaselinePart(s string) string {
	if len(s) <= maxRetainedBytes && !isSHA256Digest(s) {
		return strings.Clone(s)
	}
	sum := sha256.Sum256([]byte(s))
	return "sha256:" + hex.EncodeToString(sum[:])
}

// selfBoundingBaselineStore is implemented by IdentityBaselineStore backends (such as
// store/redis) that bound oversized keys themselves and migrate legacy baseline keys.
type selfBoundingBaselineStore interface {
	BoundsIdentityBaselineKeys() bool
}

// retained returns p with every string in the form the resolver keeps.
func (p ClientProfile) retained() ClientProfile {
	p.JA4Stable = retained(p.JA4Stable)
	p.H2Fingerprint = retained(p.H2Fingerprint)
	p.BrowserFamily = retained(p.BrowserFamily)
	p.OSFamily = retained(p.OSFamily)
	p.OSMajor = retained(p.OSMajor)
	p.PrimaryLang = retained(p.PrimaryLang)
	p.CHPlatform = retained(p.CHPlatform)
	return p
}

// EntityResolver disambiguates visitors into distinct entities with two mechanisms:
//  1. Strong-ID anchoring with real-time cross-stack drift/hijack detection.
//  2. Cookieless soft-entity clustering per IP bucket using compatibility matching over
//     cross-request stable client stack traits (never splitting SPA navigations from XHRs).
type EntityResolver struct {
	cfg     ResolverConfig
	mu      sync.Mutex
	buckets map[string]*ipBucket
	strong  map[string]*strongBaseline
	seq     uint64
}

// NewEntityResolver constructs a bounded, concurrency-safe EntityResolver.
func NewEntityResolver(cfg ResolverConfig) *EntityResolver {
	c := cfg.normalized()
	return &EntityResolver{
		cfg:     c,
		buckets: make(map[string]*ipBucket, 256),
		strong:  make(map[string]*strongBaseline, 256),
	}
}

// Resolve assigns a canonical entity key, anchor kind, ambiguity flag, and drift verdict
// for a single request. strongID should be non-empty only for verified/signed strong identities
// (e.g. "sub:<digest>" or "dev:<digest>").
func (er *EntityResolver) Resolve(owner, ip string, sharedIP bool, strongID string, profile ClientProfile, now time.Time) ResolvedEntity {
	if now.IsZero() {
		now = time.Now()
	}
	profile = profile.retained()

	er.mu.Lock()
	defer er.mu.Unlock()

	if strongID != "" {
		return er.resolveStrongLocked(owner, strongID, profile, now)
	}
	return er.resolveSoftLocked(owner, ip, sharedIP, profile, now)
}

func (er *EntityResolver) resolveStrongLocked(owner, strongID string, profile ClientProfile, now time.Time) ResolvedEntity {
	key := retained(owner + "\x00" + strongID)
	res := ResolvedEntity{
		EntityKey: "strong:" + strongID,
		Anchor:    AnchorStrong,
		Profile:   profile,
	}

	base, ok := er.strong[key]
	if !ok || now.Sub(base.lastSeen) > er.cfg.Window {
		er.storeStrongLocked(key, &strongBaseline{
			profile:  profile,
			lastSeen: now,
		}, now)
		return res
	}

	res.DriftReason = base.observe(profile, er.cfg.DriftConfirmHits)
	res.DriftDetected = res.DriftReason != ""
	base.lastSeen = now
	return res
}

// storeStrongLocked saves a baseline. Only a key that is not tracked yet needs room in a full map.
func (er *EntityResolver) storeStrongLocked(key string, base *strongBaseline, now time.Time) {
	if _, ok := er.strong[key]; !ok && len(er.strong) >= er.cfg.MaxStrongProfiles {
		er.evictExpiredStrongLocked(now)
		evictOldest(er.strong, er.cfg.MaxStrongProfiles, func(b *strongBaseline) time.Time { return b.lastSeen })
	}
	er.strong[key] = base
}

// resolveStrongShared resolves a strong identity against the baseline kept in store. The local
// baseline follows the shared one, and stands in for it when store has no usable record.
func (er *EntityResolver) resolveStrongShared(ctx context.Context, store IdentityBaselineStore, owner, strongID string, profile ClientProfile, now time.Time) (ResolvedEntity, error) {
	key := retained(owner + "\x00" + strongID)
	profile = profile.retained()
	initial := strongBaseline{profile: profile}
	er.mu.Lock()
	if base, ok := er.strong[key]; ok && now.Sub(base.lastSeen) <= er.cfg.Window {
		initial = *base
	}
	er.mu.Unlock()

	var next strongBaseline
	var reason string
	storeOwner, storeID := owner, strongID
	if sb, ok := store.(selfBoundingBaselineStore); !ok || !sb.BoundsIdentityBaselineKeys() {
		storeOwner = boundedBaselinePart(owner)
		storeID = boundedBaselinePart(strongID)
	}
	err := store.UpdateIdentityBaseline(ctx, storeOwner, storeID, er.cfg.Window, func(prev []byte) []byte {
		next = initial
		var rec baselineRecord
		if json.Unmarshal(prev, &rec) == nil && rec.Version == baselineRecordVersion {
			next = strongBaseline{profile: rec.Profile.retained(), driftHits: rec.DriftHits}
		}
		reason = next.observe(profile, er.cfg.DriftConfirmHits)
		// Strings and integers always marshal.
		data, _ := json.Marshal(baselineRecord{Version: baselineRecordVersion, Profile: next.profile, DriftHits: next.driftHits})
		return data
	})
	if err != nil {
		return ResolvedEntity{}, err
	}

	next.lastSeen = now
	er.mu.Lock()
	defer er.mu.Unlock()
	er.storeStrongLocked(key, &next, now)
	return ResolvedEntity{
		EntityKey:     "strong:" + strongID,
		Anchor:        AnchorStrong,
		Profile:       profile,
		DriftDetected: reason != "",
		DriftReason:   reason,
	}, nil
}

func (er *EntityResolver) resolveSoftLocked(owner, ip string, sharedIP bool, profile ClientProfile, now time.Time) ResolvedEntity {
	bucketKey := retained(owner + "\x00" + ip)
	bucket, ok := er.buckets[bucketKey]
	if !ok || now.Sub(bucket.lastSeen) > er.cfg.Window {
		if len(er.buckets) >= er.cfg.MaxBuckets {
			er.evictExpiredBucketsLocked(now)
			evictOldest(er.buckets, er.cfg.MaxBuckets, func(b *ipBucket) time.Time { return b.lastSeen })
		}
		bucket = &ipBucket{lastSeen: now}
		er.buckets[bucketKey] = bucket
	}

	// Prune expired clusters inside this IP bucket.
	active := bucket.clusters[:0]
	for _, cl := range bucket.clusters {
		if now.Sub(cl.lastSeen) <= er.cfg.Window {
			active = append(active, cl)
		}
	}
	bucket.clusters = active
	bucket.lastSeen = now

	// Find the best compatible cluster (highest overlap score; tie-break by specificity then recency).
	var best *softCluster
	bestScore := -1
	for _, cl := range bucket.clusters {
		if ok, _ := cl.profile.Compatible(profile); !ok {
			continue
		}
		score := cl.profile.OverlapScore(profile)
		if score > bestScore || (score == bestScore && best != nil && cl.lastSeen.After(best.lastSeen)) {
			best = cl
			bestScore = score
		}
	}

	if best != nil {
		best.profile.MergeFrom(profile)
		best.hits++
		best.lastSeen = now
		return er.buildSoftResult(best, sharedIP, len(bucket.clusters))
	}

	// No compatible cluster found: allocate a new soft entity cluster.
	er.seq++
	id := shortSoftID(owner, ip, profile.StableKey(), er.seq)
	cl := &softCluster{
		id:       id,
		profile:  profile,
		hits:     1,
		lastSeen: now,
	}
	if len(bucket.clusters) >= er.cfg.MaxClustersPerBucket {
		// Evict the oldest cluster in this IP bucket to keep memory bounded.
		oldestIdx := 0
		for i := 1; i < len(bucket.clusters); i++ {
			if bucket.clusters[i].lastSeen.Before(bucket.clusters[oldestIdx].lastSeen) {
				oldestIdx = i
			}
		}
		bucket.clusters[oldestIdx] = cl
	} else {
		bucket.clusters = append(bucket.clusters, cl)
	}
	return er.buildSoftResult(cl, sharedIP, len(bucket.clusters))
}

func (er *EntityResolver) buildSoftResult(cl *softCluster, sharedIP bool, bucketClusters int) ResolvedEntity {
	anchor := AnchorSoftUnique
	ambiguous := false
	if sharedIP {
		anchor = AnchorSoftShared
		// Behind a shared NAT/CGNAT without a strong ID, collision risk is inherently non-zero
		// unless high-entropy transport fingerprints are present; mark ambiguous honestly.
		ambiguous = true
	} else if cl.profile.Specificity() < 2 && bucketClusters > 1 {
		ambiguous = true
	}
	return ResolvedEntity{
		EntityKey: "soft:" + cl.id,
		Anchor:    anchor,
		Profile:   cl.profile,
		Ambiguous: ambiguous,
	}
}

func (er *EntityResolver) evictExpiredBucketsLocked(now time.Time) {
	for k, b := range er.buckets {
		if now.Sub(b.lastSeen) > er.cfg.Window {
			delete(er.buckets, k)
		}
	}
}

func (er *EntityResolver) evictExpiredStrongLocked(now time.Time) {
	for k, b := range er.strong {
		if now.Sub(b.lastSeen) > er.cfg.Window {
			delete(er.strong, k)
		}
	}
}

// evictOldest deletes the least recently seen entries of m until a sixteenth of limit, and
// at least one entry, is free. Freeing several at once keeps a full map from being scanned
// again on every insert.
func evictOldest[V any](m map[string]V, limit int, lastSeen func(V) time.Time) {
	excess := len(m) - limit + max(limit/16, 1)
	if excess <= 0 {
		return
	}
	type entry struct {
		key  string
		seen time.Time
	}
	entries := make([]entry, 0, len(m))
	for k, v := range m {
		entries = append(entries, entry{k, lastSeen(v)})
	}
	slices.SortFunc(entries, func(a, b entry) int { return a.seen.Compare(b.seen) })
	for _, e := range entries[:excess] {
		delete(m, e.key)
	}
}

func shortSoftID(owner, ip, stableKey string, seq uint64) string {
	sum := sha256.Sum256([]byte(owner + "\x00" + ip + "\x00" + stableKey + "\x00" + strconv.FormatUint(seq, 10)))
	return hex.EncodeToString(sum[:8])
}

func normalizeCHPlatform(raw string) string {
	s := strings.ToLower(strings.Trim(strings.TrimSpace(raw), `"'`))
	switch s {
	case "windows":
		return "windows"
	case "macos", "mac os x":
		return "macos"
	case "android":
		return "android"
	case "ios":
		return "ios"
	case "linux":
		return "linux"
	case "chrome os", "chromeos":
		return "chromeos"
	default:
		return s
	}
}

func normalizePrimaryLang(raw string) string {
	// Extract ordered unique language root families (up to 3), e.g.
	// "zh-CN,zh;q=0.9,it;q=0.8" -> "zh,it"
	// "zh-CN,zh;q=0.9"         -> "zh"
	// "zh-CN"                  -> "zh"
	// This keeps "zh-CN" and "zh-CN,zh;q=0.9" identical while separating users with distinct secondary languages.
	parts := strings.Split(raw, ",")
	roots := make([]string, 0, 3)
	for _, part := range parts {
		if idx := strings.IndexByte(part, ';'); idx >= 0 {
			part = part[:idx]
		}
		tag := strings.ToLower(strings.TrimSpace(part))
		tag = strings.ReplaceAll(tag, "_", "-")
		if tag == "" || tag == "*" {
			continue
		}
		r := langRoot(tag)
		if r == "" {
			continue
		}
		dup := false
		for _, prev := range roots {
			if prev == r {
				dup = true
				break
			}
		}
		if !dup {
			roots = append(roots, r)
			if len(roots) == 3 {
				break
			}
		}
	}
	return strings.Join(roots, ",")
}

func langRoot(tag string) string {
	if idx := strings.IndexByte(tag, '-'); idx >= 0 {
		return tag[:idx]
	}
	return tag
}

// langCompatible checks two normalized language lists (e.g. "zh", "zh,en", "zh,it").
// Primary language root must match; adding/omitting the universal "en" fallback stays
// compatible across page/XHR requests, while distinct non-English secondary languages split.
func langCompatible(a, b string) bool {
	if a == b {
		return true
	}
	if langFirst(a) != langFirst(b) {
		return false
	}
	return stripFallbackEn(a) == stripFallbackEn(b)
}

func langFirst(s string) string {
	if idx := strings.IndexByte(s, ','); idx >= 0 {
		return s[:idx]
	}
	return s
}

func stripFallbackEn(s string) string {
	parts := strings.Split(s, ",")
	if len(parts) <= 1 {
		return s
	}
	out := parts[:1]
	for _, p := range parts[1:] {
		if p != "en" {
			out = append(out, p)
		}
	}
	return strings.Join(out, ",")
}

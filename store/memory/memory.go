// Package memory provides a zero-dependency, thread-safe in-memory implementation of opentivec.Store.
package memory

import (
	"cmp"
	"context"
	"crypto/rand"
	"encoding/hex"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/yaklang/opentivec"
	"github.com/yaklang/opentivec/fingerprint"
)

const (
	historyWindow    = 7 * 24 * time.Hour
	maxBan           = 7 * 24 * time.Hour
	minBanMs         = int64(1000)
	releaseTTL       = 10 * time.Minute
	maxEdges         = 64
	fingerprintTTL   = 30 * 24 * time.Hour
	networkTTL       = 7 * 24 * time.Hour
	churnWindow      = 24 * time.Hour
	maxPerNetwork    = 200
	maxCandidates    = 64
	twinWatch        = 7 * 24 * time.Hour
	maxEgressTracked = 64
)

var _ opentivec.Store = (*Store)(nil)

type pointerEntry struct {
	entityID  string
	expiresAt time.Time
}

type counterEntry struct {
	count     int
	expiresAt time.Time
}

type releaseEntry struct {
	tsMs      int64
	expiresAt time.Time
}

type edgeSet struct {
	items     map[string]int64
	expiresAt time.Time
}

type fpEntry struct {
	deviceID  string
	features  fingerprint.Features
	expiresAt time.Time
}

type netSet struct {
	devices   map[string]int64
	expiresAt time.Time
}

type recoveryEntry struct {
	at        int64
	twin      bool
	expiresAt time.Time
}

type egressSet struct {
	devices   map[string]int64
	expiresAt time.Time
}

// Store is an in-memory opentivec.Store suitable for single-instance deployments and tests.
type Store struct {
	mu           sync.RWMutex
	pointers     map[string]pointerEntry
	entities     map[string]*opentivec.BanRecord
	index        map[string]map[string]struct{}
	history      map[string]counterEntry
	releaseMarks map[string]releaseEntry
	graceKeys    map[string]time.Time
	edges        map[string]*edgeSet
	fingerprints map[string]fpEntry
	networks     map[string]*netSet
	churns       map[string]counterEntry
	recoveries   map[string]*recoveryEntry
	egressDevs   map[string]*egressSet
	egressBusy   map[string]time.Time
}

// New creates an initialized in-memory Store.
func New() *Store {
	return &Store{
		pointers:     make(map[string]pointerEntry),
		entities:     make(map[string]*opentivec.BanRecord),
		index:        make(map[string]map[string]struct{}),
		history:      make(map[string]counterEntry),
		releaseMarks: make(map[string]releaseEntry),
		graceKeys:    make(map[string]time.Time),
		edges:        make(map[string]*edgeSet),
		fingerprints: make(map[string]fpEntry),
		networks:     make(map[string]*netSet),
		churns:       make(map[string]counterEntry),
		recoveries:   make(map[string]*recoveryEntry),
		egressDevs:   make(map[string]*egressSet),
		egressBusy:   make(map[string]time.Time),
	}
}

// SetGrace records a grace key active for ttl starting at now.
// PutBan calls with a matching GraceKey are skipped while active.
func (s *Store) SetGrace(key string, ttl time.Duration, now time.Time) {
	if key == "" || ttl <= 0 {
		return
	}
	s.mu.Lock()
	s.graceKeys[key] = now.Add(ttl)
	s.mu.Unlock()
}

// PutBan records or extends a ban entity for ids.
func (s *Store) PutBan(_ context.Context, ban opentivec.Ban, ids []opentivec.Identifier, now time.Time) (string, error) {
	if len(ids) == 0 {
		return "", nil
	}
	localIDs := slices.Clone(ids)
	scope := ban.Scope()
	host := opentivec.SiteScope(ban.Host)
	owner := opentivec.Owner(ban.Host, ban.Tenant)

	s.mu.Lock()
	defer s.mu.Unlock()

	if ban.GraceKey != "" && s.graceActiveLocked(ban.GraceKey, now) {
		return "", nil
	}

	var existing *opentivec.BanRecord
	for _, id := range localIDs {
		ptr, ok := s.pointers[ptrKey(scope, id)]
		if !ok || !now.Before(ptr.expiresAt) {
			continue
		}
		ent, ok := s.entities[ptr.entityID]
		if !ok || !now.Before(ent.ExpiresAt) {
			continue
		}
		existing = ent
		break
	}

	var (
		entityID  string
		known     []opentivec.Identifier
		createdAt time.Time
		expiresMs int64
		level     int
	)
	if existing != nil {
		entityID = existing.ID
		known = existing.Identifiers
		createdAt = existing.CreatedAt
		expiresMs = existing.ExpiresAt.UnixMilli()
		level = existing.Level
		if ban.Reason == "" {
			ban.Reason = existing.Reason
		}
		if ban.Source == "" {
			ban.Source = existing.Source
		}
	} else {
		entityID = newID()
		createdAt = time.UnixMilli(now.UnixMilli())
		priors := 0
		for _, id := range localIDs {
			hk := histKey(owner, id)
			entry := s.history[hk]
			if !now.Before(entry.expiresAt) {
				entry.count = 0
			}
			entry.count++
			entry.expiresAt = now.Add(historyWindow)
			s.history[hk] = entry
			priors = max(priors, entry.count-1)
		}
		level = priors + 1
	}
	if level < 1 {
		level = 1
	}

	nowMs := now.UnixMilli()
	for i := range localIDs {
		localIDs[i].TTLMs = scaleTTL(localIDs[i].TTLMs, level)
		expiresMs = max(expiresMs, nowMs+localIDs[i].TTLMs)
	}
	merged := mergeIdentifiers(known, localIDs)

	for _, id := range localIDs {
		s.pointers[ptrKey(scope, id)] = pointerEntry{
			entityID:  entityID,
			expiresAt: time.UnixMilli(nowMs + id.TTLMs),
		}
	}
	s.entities[entityID] = &opentivec.BanRecord{
		ID:          entityID,
		Scope:       scope,
		Host:        host,
		Tenant:      ban.Tenant,
		Source:      ban.Source,
		Reason:      ban.Reason,
		Level:       level,
		CreatedAt:   createdAt,
		ExpiresAt:   time.UnixMilli(expiresMs),
		Identifiers: merged,
	}
	if s.index[scope] == nil {
		s.index[scope] = make(map[string]struct{})
	}
	s.index[scope][entityID] = struct{}{}

	return entityID, nil
}

// LookupBans checks all ids in site scope (and tenant scope when tenant != "").
func (s *Store) LookupBans(_ context.Context, host, tenant string, ids []opentivec.Identifier, now time.Time) ([]opentivec.Hit, int64, error) {
	if len(ids) == 0 {
		return nil, 0, nil
	}
	ordered := orderByStrength(ids)
	site := opentivec.SiteScope(host)
	scopes := []string{site}
	if tenant != "" {
		scopes = append(scopes, opentivec.TenantScope(tenant))
	}

	s.mu.RLock()
	defer s.mu.RUnlock()

	var releasedMs int64
	for _, id := range ordered {
		if rm, ok := s.releaseMarks[releaseKey(site, id)]; ok && now.Before(rm.expiresAt) {
			releasedMs = max(releasedMs, rm.tsMs)
		}
	}

	seen := make(map[string]int) // entityID -> index in hits
	var hits []opentivec.Hit
	for _, scope := range scopes {
		for _, id := range ordered {
			ptr, ok := s.pointers[ptrKey(scope, id)]
			if !ok || !now.Before(ptr.expiresAt) {
				continue
			}
			ent, ok := s.entities[ptr.entityID]
			if !ok || !now.Before(ent.ExpiresAt) {
				continue
			}
			if idx, exists := seen[ent.ID]; exists {
				if kindRank(id.Kind) < kindRank(hits[idx].MatchedKind) {
					hits[idx].MatchedKind = id.Kind
				}
				continue
			}
			seen[ent.ID] = len(hits)
			hits = append(hits, opentivec.Hit{
				Entity:      ent.ID,
				Source:      ent.Source,
				Left:        ent.ExpiresAt.Sub(now),
				Created:     ent.CreatedAt,
				MatchedKind: id.Kind,
			})
		}
	}
	return hits, releasedMs, nil
}

// Flagged reports whether id is currently banned on the site/tenant or was banned within the last 7 days.
func (s *Store) Flagged(ctx context.Context, host, tenant string, id opentivec.Identifier, now time.Time) (bool, error) {
	hits, _, err := s.LookupBans(ctx, host, tenant, []opentivec.Identifier{id}, now)
	if err != nil {
		return false, err
	}
	if len(hits) > 0 {
		return true, nil
	}
	owner := opentivec.Owner(host, tenant)
	s.mu.RLock()
	entry, ok := s.history[histKey(owner, id)]
	s.mu.RUnlock()
	return ok && now.Before(entry.expiresAt) && entry.count > 0, nil
}

// InheritBan copies every active ban on from to to for the remaining TTL.
func (s *Store) InheritBan(_ context.Context, host, tenant string, from, to opentivec.Identifier, now time.Time) error {
	scopes := []string{opentivec.SiteScope(host)}
	if tenant != "" {
		scopes = append(scopes, opentivec.TenantScope(tenant))
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	for _, scope := range scopes {
		ptr, ok := s.pointers[ptrKey(scope, from)]
		if !ok || !now.Before(ptr.expiresAt) {
			continue
		}
		ent, ok := s.entities[ptr.entityID]
		if !ok || !now.Before(ent.ExpiresAt) {
			continue
		}
		left := ptr.expiresAt.Sub(now)
		if left <= 0 {
			continue
		}
		toCopy := to
		toCopy.TTLMs = left.Milliseconds()
		toCopy.Linked = true
		ent.Identifiers = mergeIdentifiers(ent.Identifiers, []opentivec.Identifier{toCopy})
		s.pointers[ptrKey(scope, toCopy)] = pointerEntry{
			entityID:  ent.ID,
			expiresAt: ptr.expiresAt,
		}
	}
	return nil
}

// LiftEntity removes a ban entity, its identifier pointers, co-occurrence edges, repeat history,
// and writes a 10-minute release mark for its identifiers.
func (s *Store) LiftEntity(_ context.Context, scope, entityID string, now time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	ent, ok := s.entities[entityID]
	if !ok {
		if set := s.index[scope]; set != nil {
			delete(set, entityID)
		}
		return nil
	}

	entScope := ent.Scope
	if entScope == "" {
		entScope = scope
	}
	owner := opentivec.Owner(ent.Host, ent.Tenant)
	site := opentivec.SiteScope(ent.Host)
	nowMs := now.UnixMilli()
	relExp := now.Add(releaseTTL)

	for _, id := range ent.Identifiers {
		pk := ptrKey(entScope, id)
		if ptr, exists := s.pointers[pk]; exists && ptr.entityID == entityID {
			delete(s.pointers, pk)
		}
		delete(s.history, histKey(owner, id))
		delete(s.edges, edgeKey(owner, id))
		if site != "" {
			s.releaseMarks[releaseKey(site, id)] = releaseEntry{
				tsMs:      nowMs,
				expiresAt: relExp,
			}
		}
	}

	delete(s.entities, entityID)
	if set := s.index[entScope]; set != nil {
		delete(set, entityID)
	}
	if scope != entScope {
		if set := s.index[scope]; set != nil {
			delete(set, entityID)
		}
	}
	return nil
}

// ListBans returns all active ban entities in scope.
func (s *Store) ListBans(_ context.Context, scope string, now time.Time) ([]opentivec.BanRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	set := s.index[scope]
	if len(set) == 0 {
		return nil, nil
	}
	out := make([]opentivec.BanRecord, 0, len(set))
	for entityID := range set {
		ent, ok := s.entities[entityID]
		if !ok || !now.Before(ent.ExpiresAt) {
			delete(set, entityID)
			continue
		}
		rec := *ent
		rec.Identifiers = slices.Clone(ent.Identifiers)
		out = append(out, rec)
	}
	return out, nil
}

// Link records a co-occurrence edge between a and b under owner for ttl.
func (s *Store) Link(_ context.Context, owner string, a, b opentivec.Identifier, ttl time.Duration, bothWays bool, now time.Time) error {
	if ttl <= 0 {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	add := func(from, to opentivec.Identifier) {
		k := edgeKey(owner, from)
		es := s.edges[k]
		if es == nil || !now.Before(es.expiresAt) {
			es = &edgeSet{items: make(map[string]int64)}
			s.edges[k] = es
		}
		member := to.Kind + "|" + to.Digest + "|" + to.Label
		es.items[member] = now.UnixMilli()
		es.expiresAt = now.Add(ttl)
		evictOldest(es.items, maxEdges)
	}
	add(a, b)
	if bothWays {
		add(b, a)
	}
	return nil
}

// Linked returns identifiers that bans should spread to from ids according to spreads
// (source kind -> allowed target kinds). When spreads is nil, DefaultSpreadPolicy().Edges is used.
func (s *Store) Linked(_ context.Context, owner string, ids []opentivec.Identifier, spreads map[string][]string, now time.Time) ([]opentivec.Identifier, error) {
	if spreads == nil {
		spreads = opentivec.DefaultSpreadPolicy().Edges
	}

	seen := make(map[string]bool, len(ids))
	for _, id := range ids {
		seen[id.Kind+":"+id.Digest] = true
	}

	s.mu.RLock()
	defer s.mu.RUnlock()

	var out []opentivec.Identifier
	for _, id := range ids {
		allowed := spreads[id.Kind]
		if len(allowed) == 0 {
			continue
		}
		es := s.edges[edgeKey(owner, id)]
		if es == nil || !now.Before(es.expiresAt) {
			continue
		}
		for member := range es.items {
			parts := strings.SplitN(member, "|", 3)
			if len(parts) != 3 || !slices.Contains(allowed, parts[0]) || seen[parts[0]+":"+parts[1]] {
				continue
			}
			seen[parts[0]+":"+parts[1]] = true
			out = append(out, opentivec.Identifier{
				Kind:   parts[0],
				Digest: parts[1],
				Label:  parts[2],
				Linked: true,
			})
		}
	}
	return out, nil
}

// StoreFingerprint saves a device's feature map and network observation.
func (s *Store) StoreFingerprint(_ context.Context, owner, deviceDigest, deviceID string, features fingerprint.Features, network string, matcher fingerprint.Matcher, now time.Time) (int, error) {
	if deviceDigest == "" || len(features) == 0 {
		return 0, nil
	}
	if matcher == nil {
		matcher = fingerprint.DefaultBrowserProfile()
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	fk := fpKey(owner, deviceDigest)
	churn := 0
	if prev, ok := s.fingerprints[fk]; ok && now.Before(prev.expiresAt) {
		if matcher.Churned(prev.features, features) {
			ck := churnKey(owner, deviceDigest)
			c := s.churns[ck]
			if !now.Before(c.expiresAt) {
				c.count = 0
			}
			c.count++
			c.expiresAt = now.Add(churnWindow)
			s.churns[ck] = c
			churn = c.count
		}
	}

	cloned := make(fingerprint.Features, len(features))
	for k, v := range features {
		cloned[k] = v
	}
	s.fingerprints[fk] = fpEntry{
		deviceID:  deviceID,
		features:  cloned,
		expiresAt: now.Add(fingerprintTTL),
	}

	if network != "" {
		nk := netKey(owner, network)
		ns := s.networks[nk]
		if ns == nil || !now.Before(ns.expiresAt) {
			ns = &netSet{devices: make(map[string]int64)}
			s.networks[nk] = ns
		}
		ns.devices[deviceDigest] = now.UnixMilli()
		ns.expiresAt = now.Add(networkTTL)
		evictOldest(ns.devices, maxPerNetwork)
	}

	return churn, nil
}

// RecoverFingerprint searches accountDevices and recent devices on network (last 7 days)
// for a unique match against features.
func (s *Store) RecoverFingerprint(_ context.Context, owner string, features fingerprint.Features, network string, accountDevices []string, matcher fingerprint.Matcher, now time.Time) (opentivec.RecoverMatch, error) {
	if len(features) == 0 {
		return opentivec.RecoverMatch{}, nil
	}
	if matcher == nil {
		matcher = fingerprint.DefaultBrowserProfile()
	}

	s.mu.RLock()
	defer s.mu.RUnlock()

	candidates := append([]string(nil), accountDevices...)
	if network != "" {
		if ns := s.networks[netKey(owner, network)]; ns != nil && now.Before(ns.expiresAt) {
			sinceMs := now.Add(-networkTTL).UnixMilli()
			type scored struct {
				device string
				ts     int64
			}
			recent := make([]scored, 0, len(ns.devices))
			for dev, ts := range ns.devices {
				if ts >= sinceMs {
					recent = append(recent, scored{device: dev, ts: ts})
				}
			}
			slices.SortFunc(recent, func(a, b scored) int {
				if c := cmp.Compare(b.ts, a.ts); c != 0 {
					return c
				}
				return cmp.Compare(a.device, b.device)
			})
			if len(recent) > maxCandidates {
				recent = recent[:maxCandidates]
			}
			for _, item := range recent {
				candidates = append(candidates, item.device)
			}
		}
	}

	unique := make([]string, 0, min(len(candidates), maxCandidates))
	seen := make(map[string]bool, len(candidates))
	for _, dev := range candidates {
		if seen[dev] || len(unique) >= maxCandidates {
			continue
		}
		seen[dev] = true
		unique = append(unique, dev)
	}

	var match opentivec.RecoverMatch
	for _, dev := range unique {
		entry, ok := s.fingerprints[fpKey(owner, dev)]
		if !ok || !now.Before(entry.expiresAt) {
			continue
		}
		if entry.deviceID == "" || entry.deviceID == match.ID || !matcher.Same(entry.features, features) {
			continue
		}
		if match.ID != "" {
			return opentivec.RecoverMatch{}, nil
		}
		match = opentivec.RecoverMatch{
			ID:      entry.deviceID,
			Device:  dev,
			Account: slices.Contains(accountDevices, dev),
		}
	}
	return match, nil
}

// MarkRecovered places a recovered device identity on 7-day twin probation.
func (s *Store) MarkRecovered(_ context.Context, owner, deviceDigest string, issued time.Time) error {
	if deviceDigest == "" {
		return nil
	}
	s.mu.Lock()
	s.recoveries[recKey(owner, deviceDigest)] = &recoveryEntry{
		at:        issued.Unix(),
		twin:      false,
		expiresAt: time.Unix(issued.Unix(), 0).Add(twinWatch),
	}
	s.mu.Unlock()
	return nil
}

// CheckTwin reports whether a token issued at issued is a twin copy handed out by recovery.
func (s *Store) CheckTwin(_ context.Context, owner, deviceDigest string, issued time.Time, now time.Time) (bool, error) {
	if deviceDigest == "" {
		return false, nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	rec, ok := s.recoveries[recKey(owner, deviceDigest)]
	if !ok || !now.Before(rec.expiresAt) {
		return false, nil
	}
	issuedSec := issued.Unix()
	switch {
	case issuedSec < rec.at:
		rec.twin = true
		return false, nil
	case issuedSec == rec.at:
		return rec.twin, nil
	default:
		return false, nil
	}
}

// RecordEgressDevice records an established device using ipDigest under owner within window.
func (s *Store) RecordEgressDevice(_ context.Context, owner, ipDigest, deviceDigest string, window time.Duration, threshold int, now time.Time) (bool, error) {
	if ipDigest == "" || deviceDigest == "" || window <= 0 || threshold <= 0 {
		return false, nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	k := egressKey(owner, ipDigest)
	es := s.egressDevs[k]
	if es == nil || !now.Before(es.expiresAt) {
		es = &egressSet{devices: make(map[string]int64)}
		s.egressDevs[k] = es
	}
	es.devices[deviceDigest] = now.UnixMilli()
	cutoff := now.Add(-window).UnixMilli()
	for dev, ts := range es.devices {
		if ts <= cutoff {
			delete(es.devices, dev)
		}
	}
	evictOldest(es.devices, maxEgressTracked)
	es.expiresAt = now.Add(window)

	if len(es.devices) >= threshold {
		s.egressBusy[k] = now.Add(window)
		return true, nil
	}
	return false, nil
}

// IsBusyEgress reports whether ipDigest is currently flagged as a busy egress under owner.
func (s *Store) IsBusyEgress(_ context.Context, owner, ipDigest string, now time.Time) (bool, error) {
	if ipDigest == "" {
		return false, nil
	}
	s.mu.RLock()
	exp, ok := s.egressBusy[egressKey(owner, ipDigest)]
	s.mu.RUnlock()
	return ok && now.Before(exp), nil
}

func (s *Store) graceActiveLocked(key string, now time.Time) bool {
	if exp, ok := s.graceKeys[key]; ok && now.Before(exp) {
		return true
	}
	if rm, ok := s.releaseMarks[key]; ok && now.Before(rm.expiresAt) {
		return true
	}
	return false
}

func ptrKey(scope string, id opentivec.Identifier) string {
	return scope + "|" + id.Kind + "|" + id.Digest
}

func histKey(owner string, id opentivec.Identifier) string {
	return owner + "|" + id.Kind + "|" + id.Digest
}

func edgeKey(owner string, id opentivec.Identifier) string {
	return owner + "|" + id.Kind + "|" + id.Digest
}

func releaseKey(site string, id opentivec.Identifier) string {
	return site + "|" + id.Kind + "|" + id.Digest
}

func fpKey(owner, deviceDigest string) string {
	return owner + "|" + deviceDigest
}

func netKey(owner, network string) string {
	return owner + "|" + network
}

func churnKey(owner, deviceDigest string) string {
	return owner + "|" + deviceDigest
}

func recKey(owner, deviceDigest string) string {
	return owner + "|" + deviceDigest
}

func egressKey(owner, ipDigest string) string {
	return owner + "|" + ipDigest
}

func kindRank(kind string) int {
	switch kind {
	case opentivec.KindSubject:
		return 0
	case opentivec.KindDevice:
		return 1
	case opentivec.KindSession:
		return 2
	case opentivec.KindIP:
		return 3
	default:
		return 4
	}
}

func orderByStrength(ids []opentivec.Identifier) []opentivec.Identifier {
	out := slices.Clone(ids)
	slices.SortStableFunc(out, func(a, b opentivec.Identifier) int {
		return cmp.Compare(kindRank(a.Kind), kindRank(b.Kind))
	})
	return out
}

func scaleTTL(ttlMs int64, level int) int64 {
	maxMs := maxBan.Milliseconds()
	var scaled int64
	if ttlMs >= maxMs {
		scaled = maxMs
	} else if ttlMs > 0 {
		scaled = ttlMs << min(level-1, 10)
	}
	return min(max(scaled, minBanMs), maxMs)
}

func mergeIdentifiers(known, ids []opentivec.Identifier) []opentivec.Identifier {
	seen := make(map[string]bool, len(known)+len(ids))
	out := make([]opentivec.Identifier, 0, len(known)+len(ids))
	for _, id := range known {
		key := id.Kind + ":" + id.Digest
		if !seen[key] {
			seen[key] = true
			out = append(out, id)
		}
	}
	for _, id := range ids {
		key := id.Kind + ":" + id.Digest
		if !seen[key] {
			seen[key] = true
			out = append(out, id)
		}
	}
	return out
}

func evictOldest(m map[string]int64, limit int) {
	if len(m) <= limit {
		return
	}
	type item struct {
		key string
		ts  int64
	}
	items := make([]item, 0, len(m))
	for k, v := range m {
		items = append(items, item{key: k, ts: v})
	}
	slices.SortFunc(items, func(a, b item) int {
		if c := cmp.Compare(a.ts, b.ts); c != 0 {
			return c
		}
		return cmp.Compare(a.key, b.key)
	})
	for _, it := range items[:len(m)-limit] {
		delete(m, it.key)
	}
}

func newID() string {
	buf := make([]byte, 8)
	_, _ = rand.Read(buf)
	return hex.EncodeToString(buf)
}

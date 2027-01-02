// Package memory provides a zero-dependency, thread-safe in-memory implementation of opentivec.Store.
package memory

import (
	"cmp"
	"container/heap"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"maps"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/yaklang/opentivec"
	"github.com/yaklang/opentivec/fingerprint"
)

const (
	historyWindow           = 7 * 24 * time.Hour
	maxBan                  = 7 * 24 * time.Hour
	minBanMs                = int64(1000)
	releaseTTL              = 10 * time.Minute
	maxEdges                = 64
	fingerprintTTL          = 30 * 24 * time.Hour
	networkTTL              = 7 * 24 * time.Hour
	churnWindow             = 24 * time.Hour
	maxPerNetwork           = 200
	twinWatch               = 7 * 24 * time.Hour
	sweepInterval           = time.Minute
	maxProbationsPerDevice  = 16
	minEgressTracked        = 64
	minEgressBucketsTracked = 1024
	maxEgressBucketsPerSlot = 2
	maxChurnEvents          = 64
	maxAnchorBytes          = 8192
	maxEgressIntervals      = 64
)

var (
	_ opentivec.Store                     = (*Store)(nil)
	_ opentivec.ProbationFingerprintStore = (*Store)(nil)
	_ opentivec.BannedRecoveryStore       = (*Store)(nil)
	_ opentivec.FingerprintViewStore      = (*Store)(nil)
	_ opentivec.EgressActivityStore       = (*Store)(nil)
	_ opentivec.EgressDeduplicationStore  = (*Store)(nil)
	_ opentivec.DeviceRiskStore           = (*Store)(nil)
	_ opentivec.MachineStore              = (*Store)(nil)
)

type pointerEntry struct {
	entityID  string
	since     time.Time // Start of the identifier's current ban, under any entity.
	expiresAt time.Time
}

type lastEntityEntry struct {
	entityID  string
	expiresAt time.Time
}

// banEntity is a ban record with the owners that banned each of its identifiers, by idKey.
type banEntity struct {
	opentivec.BanRecord
	owners map[string][]string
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
	network   string
	networkAt time.Time
	sites     map[string]struct{} // site scopes observed via host-aware StoreFingerprintWithAnchor
	firstAt   time.Time           // non-zero when written by anchor-aware StoreFingerprintWithAnchor
	updatedAt time.Time           // non-zero when written by anchor-aware StoreFingerprintWithAnchor
	expiresAt time.Time
}

type anchorBinding struct {
	Scope    string `json:"scope"`
	Entity   string `json:"entity"`
	External bool   `json:"ext,omitempty"`
}

type activeBanInfo struct {
	ref      opentivec.ActiveBanRef
	external bool
}

type fpAnchorEntry struct {
	bindings   []anchorBinding
	deviceID   string
	features   fingerprint.Features
	empty      bool
	baselineAt time.Time
	at         time.Time
	expiresAt  time.Time
}

type anchorPayload struct {
	Bindings []anchorBinding      `json:"bindings"`
	ID       string               `json:"id,omitempty"`
	AtMs     int64                `json:"at_ms"`
	Empty    bool                 `json:"empty,omitempty"`
	Features fingerprint.Features `json:"features,omitempty"`
}

type netSet struct {
	devices   map[string]int64
	expiresAt time.Time
}

type probationEntry struct {
	seq        uint64
	issuedSec  int64
	twin       bool
	expiresSec int64
	features   fingerprint.Features
}

func (p *probationEntry) active(now int64) bool {
	return now <= p.expiresSec && (p.twin || now < p.issuedSec+int64(twinWatch/time.Second))
}

type probationTable struct {
	seq     uint64
	entries map[string]*probationEntry
}

type egressSet struct {
	devices   map[string]int64
	expiresAt time.Time
}

type egressBucketSet struct {
	buckets      map[string]map[int64]int64     // deviceDigest -> bucketID -> latest obsMs
	devSlot      map[string]string              // deviceDigest -> deduplication slot
	slotDevs     map[string]map[string]struct{} // deduplication slot -> tracked deviceDigests
	minBucketMs  int64                          // lower bound on minimum live bucket obsMs; 0 if unknown
	allQualified bool                           // true when last sweep found maxBktKeep live qualified entries
	lastMinInt   int                            // minIntervals used when allQualified was set
	expiresAt    time.Time
}

func (bs *egressBucketSet) removeDevice(dev string) {
	delete(bs.buckets, dev)
	if oldSlot, ok := bs.devSlot[dev]; ok {
		delete(bs.devSlot, dev)
		if devs := bs.slotDevs[oldSlot]; devs != nil {
			delete(devs, dev)
			if len(devs) == 0 {
				delete(bs.slotDevs, oldSlot)
			}
		}
	}
}

func (bs *egressBucketSet) setSlot(dev, slot string) {
	if bs.devSlot == nil {
		bs.devSlot = make(map[string]string)
	}
	if bs.slotDevs == nil {
		bs.slotDevs = make(map[string]map[string]struct{})
	}
	if oldSlot, ok := bs.devSlot[dev]; ok && oldSlot != slot {
		if devs := bs.slotDevs[oldSlot]; devs != nil {
			delete(devs, dev)
			if len(devs) == 0 {
				delete(bs.slotDevs, oldSlot)
			}
		}
	}
	bs.devSlot[dev] = slot
	if bs.slotDevs[slot] == nil {
		bs.slotDevs[slot] = make(map[string]struct{})
	}
	bs.slotDevs[slot][dev] = struct{}{}
}

func (bs *egressBucketSet) pruneSlot(slot string, cutoffMs int64) int {
	devs := bs.slotDevs[slot]
	for dev := range devs {
		bmap := bs.buckets[dev]
		for b, ts := range bmap {
			if ts <= cutoffMs {
				delete(bmap, b)
			}
		}
		if len(bmap) == 0 {
			bs.removeDevice(dev)
			bs.allQualified = false
		}
	}
	return len(bs.slotDevs[slot])
}

type egressSlotSet struct {
	slots     map[string]string // deviceDigest -> latest deduplication slot
	expiresAt time.Time
}

// Option configures an in-memory Store.
type Option func(*Store)

// WithExternalBanChecker attaches an optional external active-ban resolver (such as a scored
// entity ban store outside opentivec's built-in ban pointers) used by pre-ban anchors and
// recovery lookups.
func WithExternalBanChecker(fn opentivec.ExternalBanChecker) Option {
	return func(s *Store) {
		s.externalBanChecker = fn
	}
}

// Store is an in-memory opentivec.Store suitable for single-instance deployments and tests.
type Store struct {
	mu                 sync.RWMutex
	externalBanChecker opentivec.ExternalBanChecker
	pointers           map[string]pointerEntry
	lastEntity         map[string]lastEntityEntry
	entities           map[string]*banEntity
	index              map[string]map[string]struct{}
	history            map[string]counterEntry
	releaseMarks       map[string]releaseEntry
	graceKeys          map[string]time.Time
	edges              map[string]*edgeSet
	fingerprints       map[string]fpEntry
	fpAnchors          map[string]fpAnchorEntry
	networks           map[string]*netSet
	flaggedNetworks    map[string]*netSet
	banSites           map[string]map[string]struct{} // sites that may ban the device, by digest
	deviceOwners       map[string]map[string]struct{} // owners with a fingerprint of the device, by digest
	machines           map[string]*machineOwner
	maxMachineNets     int
	churns             map[string][]time.Time
	signals            map[string]map[string]time.Time
	recoveries         map[string]*probationTable
	egressDevs         map[string]*egressSet
	egressAct          map[string]*egressSet
	egressBkt          map[string]*egressBucketSet
	egressSlots        map[string]*egressSlotSet
	egressBusy         map[string]time.Time
	nextSweep          time.Time
}

// New creates an initialized in-memory Store.
func New(opts ...Option) *Store {
	return NewWithMachineNetworkLimit(opentivec.DefaultMaxMachineNetworks, opts...)
}

// NewWithMachineNetworkLimit limits the number of networks remembered per owner.
// Nonpositive values select opentivec.DefaultMaxMachineNetworks.
func NewWithMachineNetworkLimit(limit int, opts ...Option) *Store {
	if limit <= 0 {
		limit = opentivec.DefaultMaxMachineNetworks
	}
	s := &Store{
		pointers:        make(map[string]pointerEntry),
		lastEntity:      make(map[string]lastEntityEntry),
		entities:        make(map[string]*banEntity),
		index:           make(map[string]map[string]struct{}),
		history:         make(map[string]counterEntry),
		releaseMarks:    make(map[string]releaseEntry),
		graceKeys:       make(map[string]time.Time),
		edges:           make(map[string]*edgeSet),
		fingerprints:    make(map[string]fpEntry),
		fpAnchors:       make(map[string]fpAnchorEntry),
		networks:        make(map[string]*netSet),
		flaggedNetworks: make(map[string]*netSet),
		banSites:        make(map[string]map[string]struct{}),
		deviceOwners:    make(map[string]map[string]struct{}),
		machines:        make(map[string]*machineOwner),
		maxMachineNets:  limit,
		churns:          make(map[string][]time.Time),
		signals:         make(map[string]map[string]time.Time),
		recoveries:      make(map[string]*probationTable),
		egressDevs:      make(map[string]*egressSet),
		egressAct:       make(map[string]*egressSet),
		egressBkt:       make(map[string]*egressBucketSet),
		egressSlots:     make(map[string]*egressSlotSet),
		egressBusy:      make(map[string]time.Time),
	}
	for _, opt := range opts {
		if opt != nil {
			opt(s)
		}
	}
	return s
}

// SetGrace records a grace key active for ttl starting at now.
// PutBan calls with a matching GraceKey are skipped while active.
func (s *Store) SetGrace(key string, ttl time.Duration, now time.Time) {
	if key == "" || ttl <= 0 {
		return
	}
	s.mu.Lock()
	s.sweepLocked(now)
	s.graceKeys[key] = now.Add(ttl)
	s.mu.Unlock()
}

// PutBan records or extends a ban entity for ids.
func (s *Store) PutBan(_ context.Context, ban opentivec.Ban, ids []opentivec.Identifier, now time.Time) (string, error) {
	if len(ids) == 0 {
		return "", nil
	}
	localIDs := uniqueIdentifiers(ids)
	scope := ban.Scope()
	host := opentivec.SiteScope(ban.Host)
	owner := opentivec.Owner(ban.Host, ban.Tenant)

	s.mu.Lock()
	defer s.mu.Unlock()
	s.sweepLocked(now)

	if s.graceActiveLocked(ban, now) {
		return "", nil
	}

	var existing *banEntity
	for _, id := range localIDs {
		if existing, _ = s.activeBanLocked(scope, id, now); existing != nil {
			break
		}
	}

	var (
		entityID  string
		known     []opentivec.Identifier
		createdAt time.Time
		expiresMs int64
		level     int
		owners    = make(map[string][]string)
	)
	if existing != nil {
		entityID = existing.ID
		known = existing.Identifiers
		createdAt = existing.CreatedAt
		expiresMs = existing.ExpiresAt.UnixMilli()
		level = existing.Level
		owners = existing.owners
		if ban.Reason == "" {
			ban.Reason = existing.Reason
		}
		if ban.Source == "" {
			ban.Source = existing.Source
		}
	} else {
		entityID = newID()
		createdAt = time.UnixMilli(now.UnixMilli())
		for _, id := range localIDs {
			level = max(level, s.recordHistoryLocked(owner, id, now))
		}
	}
	if level < 1 {
		level = 1
	}

	nowMs := now.UnixMilli()
	prevDeviceEntity := make(map[string]string)
	for i := range localIDs {
		localIDs[i].TTLMs = scaleTTL(localIDs[i].TTLMs, level)
		since := s.bannedSinceLocked(scope, localIDs[i], now)
		if localIDs[i].Kind == opentivec.KindDevice {
			if prevEnt, _ := s.activeBanLocked(scope, localIDs[i], now); prevEnt != nil {
				prevDeviceEntity[localIDs[i].Digest] = prevEnt.ID
			}
		}
		left, others := s.takeOverLocked(scope, localIDs[i], entityID, now)
		localIDs[i].TTLMs = max(localIDs[i].TTLMs, left.Milliseconds())
		key := idKey(localIDs[i])
		owners[key] = addOwners(addOwners(owners[key], []string{owner}), others)
		pk := ptrKey(scope, localIDs[i])
		exp := time.UnixMilli(nowMs + localIDs[i].TTLMs)
		s.pointers[pk] = pointerEntry{
			entityID:  entityID,
			since:     since,
			expiresAt: exp,
		}
		s.lastEntity[pk] = lastEntityEntry{
			entityID:  entityID,
			expiresAt: exp.Add(historyWindow),
		}
		expiresMs = max(expiresMs, nowMs+localIDs[i].TTLMs)
	}
	merged, added := mergeIdentifiers(known, localIDs)
	if existing != nil {
		for _, id := range added {
			if id.Kind == opentivec.KindSubject {
				s.recordHistoryLocked(owner, id, now)
			}
		}
	}

	s.entities[entityID] = &banEntity{
		BanRecord: opentivec.BanRecord{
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
		},
		owners: owners,
	}
	if s.index[scope] == nil {
		s.index[scope] = make(map[string]struct{})
	}
	s.index[scope][entityID] = struct{}{}
	for _, id := range localIDs {
		if id.Kind == opentivec.KindDevice {
			s.recordDeviceBanLocked(scope, id.Digest, now)
			s.syncDeviceAnchorsLocked(scope, entityID, prevDeviceEntity[id.Digest], id.Digest, time.UnixMilli(nowMs+id.TTLMs), now)
		}
	}

	return entityID, nil
}

// activeBanLocked returns the active entity that id points to in scope and how long id stays banned.
func (s *Store) activeBanLocked(scope string, id opentivec.Identifier, now time.Time) (*banEntity, time.Duration) {
	ptr, ok := s.pointers[ptrKey(scope, id)]
	if !ok || !now.Before(ptr.expiresAt) {
		return nil, 0
	}
	ent, ok := s.entities[ptr.entityID]
	if !ok || !now.Before(ent.ExpiresAt) {
		return nil, 0
	}
	return ent, ptr.expiresAt.Sub(now)
}

// bannedSinceLocked returns when id's active ban began, or now if it has none.
func (s *Store) bannedSinceLocked(scope string, id opentivec.Identifier, now time.Time) time.Time {
	if ent, _ := s.activeBanLocked(scope, id, now); ent != nil {
		return s.pointers[ptrKey(scope, id)].since
	}
	return time.UnixMilli(now.UnixMilli())
}

// takeOverLocked prepares id to point to entityID. If id belongs to another entity (whether
// its pointer is still active, expired, or swept), it is removed from that entity, which is
// dropped if it has no identifiers left. When id is still actively banned under the previous
// entity, that entity's expiry is shortened if needed and its remaining TTL and owners are returned.
func (s *Store) takeOverLocked(scope string, id opentivec.Identifier, entityID string, now time.Time) (time.Duration, []string) {
	activeEnt, left := s.activeBanLocked(scope, id, now)
	pk := ptrKey(scope, id)
	prevID := ""
	if activeEnt != nil {
		prevID = activeEnt.ID
	} else if ptr, ok := s.pointers[pk]; ok {
		prevID = ptr.entityID
	} else if last, ok := s.lastEntity[pk]; ok {
		prevID = last.entityID
	}
	if prevID == "" || prevID == entityID {
		return left, nil
	}
	ent := s.entities[prevID]
	if ent == nil {
		return left, nil
	}
	ent.Identifiers = slices.DeleteFunc(slices.Clone(ent.Identifiers), func(known opentivec.Identifier) bool {
		return known.Kind == id.Kind && known.Digest == id.Digest
	})
	if len(ent.Identifiers) == 0 {
		delete(s.entities, ent.ID)
		delete(s.index[scope], ent.ID)
	} else if activeEnt != nil {
		var last time.Time
		for _, known := range ent.Identifiers {
			if ptr := s.pointers[ptrKey(scope, known)]; ptr.entityID == ent.ID && ptr.expiresAt.After(last) {
				last = ptr.expiresAt
			}
		}
		if now.Before(last) && last.Before(ent.ExpiresAt) {
			ent.ExpiresAt = last
		}
	}
	var owners []string
	if activeEnt != nil {
		owners = ent.owners[idKey(id)]
	}
	delete(ent.owners, idKey(id))
	return left, owners
}

func addOwners(owners, more []string) []string {
	for _, owner := range more {
		if !slices.Contains(owners, owner) {
			owners = append(owners, owner)
		}
	}
	return owners
}

func (s *Store) recordHistoryLocked(owner string, id opentivec.Identifier, now time.Time) int {
	key := histKey(owner, id)
	entry := s.history[key]
	if !now.Before(entry.expiresAt) {
		entry.count = 0
	}
	entry.count++
	entry.expiresAt = now.Add(historyWindow)
	s.history[key] = entry
	return entry.count
}

// LookupBans checks all ids in site scope (and tenant scope when tenant != "").
func (s *Store) LookupBans(_ context.Context, host, tenant string, ids []opentivec.Identifier, now time.Time) ([]opentivec.Hit, int64, error) {
	if len(ids) == 0 {
		return nil, 0, nil
	}
	ordered := orderByStrength(ids)
	site := opentivec.Owner(host, "")
	scopes := []string{site}
	if tenant != "" {
		scopes = append(scopes, opentivec.TenantScope(tenant))
	}

	s.mu.RLock()
	defer s.mu.RUnlock()

	var releasedMs int64
	for _, scope := range scopes {
		for _, id := range ordered {
			if rm, ok := s.releaseMarks[releaseKey(scope, id)]; ok && now.Before(rm.expiresAt) {
				releasedMs = max(releasedMs, rm.tsMs)
			}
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
					hits[idx].Since = ptr.since
				} else if id.Kind == hits[idx].MatchedKind && ptr.since.Before(hits[idx].Since) {
					hits[idx].Since = ptr.since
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
				Since:       ptr.since,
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
	scopes := []string{opentivec.Owner(host, "")}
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
		since := s.bannedSinceLocked(scope, to, now)
		prevEntity := ""
		if to.Kind == opentivec.KindDevice {
			if prevEnt, _ := s.activeBanLocked(scope, to, now); prevEnt != nil {
				prevEntity = prevEnt.ID
			}
		}
		toLeft, others := s.takeOverLocked(scope, to, ent.ID, now)
		until := ptr.expiresAt
		if toLeft > left {
			left, until = toLeft, now.Add(toLeft)
		}
		if until.After(ent.ExpiresAt) {
			ent.ExpiresAt = until
		}
		// Whoever banned from also bans to.
		key := idKey(to)
		ent.owners[key] = addOwners(addOwners(ent.owners[key], ent.owners[idKey(from)]), others)
		toCopy := to
		toCopy.TTLMs = left.Milliseconds()
		toCopy.Linked = true
		ent.Identifiers, _ = mergeIdentifiers(ent.Identifiers, []opentivec.Identifier{toCopy})
		pk := ptrKey(scope, toCopy)
		s.pointers[pk] = pointerEntry{
			entityID:  ent.ID,
			since:     since,
			expiresAt: until,
		}
		s.lastEntity[pk] = lastEntityEntry{
			entityID:  ent.ID,
			expiresAt: until.Add(historyWindow),
		}
		if to.Kind == opentivec.KindDevice {
			s.recordDeviceBanLocked(scope, to.Digest, now)
			s.syncDeviceAnchorsLocked(scope, ent.ID, prevEntity, to.Digest, until, now)
		}
	}
	return nil
}

var errLiftScopeMismatch = errors.New("opentivec/memory: entity does not belong to scope")

// LiftEntity removes a ban entity in scope, its identifier pointers, co-occurrence edges, repeat
// history, and writes a 10-minute release mark for its identifiers in the ban's scope. History and
// edges of an identifier are removed for every owner that banned it. Identifiers that a later ban
// reassigned to another entity are left untouched. Entities belonging to a different scope are rejected.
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
	if entScope != "" && entScope != scope {
		return errLiftScopeMismatch
	}
	if entScope == "" {
		entScope = scope
	}
	nowMs := now.UnixMilli()
	relExp := now.Add(releaseTTL)

	for _, id := range ent.Identifiers {
		pk := ptrKey(entScope, id)
		if ptr, exists := s.pointers[pk]; exists && ptr.entityID != entityID {
			continue
		}
		if last, exists := s.lastEntity[pk]; exists && last.entityID != entityID {
			continue
		}
		delete(s.pointers, pk)
		for _, owner := range ent.owners[idKey(id)] {
			delete(s.history, histKey(owner, id))
			delete(s.edges, edgeKey(owner, id))
		}
		if entScope != "" {
			s.releaseMarks[releaseKey(entScope, id)] = releaseEntry{
				tsMs:      nowMs,
				expiresAt: relExp,
			}
		}
	}

	delete(s.entities, entityID)
	if set := s.index[entScope]; set != nil {
		delete(set, entityID)
	}
	return nil
}

// ListBans returns all active ban entities in scope. An entity is omitted once none of its
// identifiers is banned any more, which can precede its expiry if others have left it.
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
		// An expired identifier can have been banned again under another entity.
		banned := false
		var ids []opentivec.Identifier
		for _, id := range ent.Identifiers {
			current, _ := s.activeBanLocked(scope, id, now)
			banned = banned || current == ent
			if current == ent || current == nil {
				ids = append(ids, id)
			}
		}
		if !banned {
			continue
		}
		rec := ent.BanRecord
		rec.Identifiers = ids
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
	s.sweepLocked(now)

	exp := now.Add(ttl)
	expNano := exp.UnixNano()
	nowNano := now.UnixNano()

	add := func(from, to opentivec.Identifier) {
		k := edgeKey(owner, from)
		es := s.edges[k]
		if es == nil || !now.Before(es.expiresAt) {
			es = &edgeSet{items: make(map[string]int64)}
			s.edges[k] = es
		} else {
			for m, mExp := range es.items {
				if mExp <= nowNano {
					delete(es.items, m)
				}
			}
		}
		member := to.Kind + "|" + to.Digest + "|" + to.Label
		if existing, ok := es.items[member]; !ok || expNano > existing {
			es.items[member] = expNano
		}
		if exp.After(es.expiresAt) {
			es.expiresAt = exp
		}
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

	nowNano := now.UnixNano()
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
		for member, mExp := range es.items {
			if mExp <= nowNano {
				continue
			}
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
// While tokenDigest is under active recovery probation on deviceDigest, observations are
// isolated to that credential so the device's confirmed baseline fingerprint is preserved.
func (s *Store) StoreFingerprint(ctx context.Context, owner, deviceDigest, deviceID, tokenDigest string, features fingerprint.Features, network string, matcher fingerprint.Matcher, now time.Time) (int, error) {
	churn, _, err := s.StoreFingerprintWithStatus(ctx, owner, deviceDigest, deviceID, tokenDigest, features, network, matcher, now)
	return churn, err
}

// StoreFingerprintWithStatus saves a device's feature map and reports both the 24h churn count
// and whether tokenDigest is currently isolated under active recovery probation.
func (s *Store) StoreFingerprintWithStatus(ctx context.Context, owner, deviceDigest, deviceID, tokenDigest string, features fingerprint.Features, network string, matcher fingerprint.Matcher, now time.Time) (int, bool, error) {
	return s.storeFingerprint(ctx, "", "", owner, deviceDigest, deviceID, tokenDigest, features, network, matcher, false, now)
}

// StoreFingerprintWithAnchor implements opentivec.FingerprintViewStore.
func (s *Store) StoreFingerprintWithAnchor(ctx context.Context, host, tenant, deviceDigest, deviceID, tokenDigest string, features fingerprint.Features, network string, matcher fingerprint.Matcher, preserveAnchor bool, now time.Time) (int, bool, error) {
	return s.storeFingerprint(ctx, host, tenant, opentivec.Owner(host, tenant), deviceDigest, deviceID, tokenDigest, features, network, matcher, preserveAnchor, now)
}

func banScopes(host, tenant string) []string {
	var scopes []string
	if host != "" {
		scopes = append(scopes, opentivec.Owner(host, ""))
	}
	if tenant != "" {
		scopes = append(scopes, opentivec.TenantScope(tenant))
	}
	return scopes
}

func mergeBindings(existing []anchorBinding, add ...anchorBinding) []anchorBinding {
	out := slices.Clone(existing)
	for _, b := range add {
		if b.Scope == "" || b.Entity == "" {
			continue
		}
		found := false
		for i := range out {
			if out[i].Scope == b.Scope && out[i].Entity == b.Entity {
				if !b.External {
					out[i].External = false
				}
				found = true
				break
			}
		}
		if !found {
			out = append(out, b)
		}
	}
	return out
}

func (s *Store) activeDeviceBansLocked(host, tenant, owner, deviceDigest string, external []opentivec.ActiveBanRef, now time.Time) []activeBanInfo {
	if deviceDigest == "" {
		return nil
	}
	id := opentivec.Identifier{Kind: opentivec.KindDevice, Digest: deviceDigest}
	scopes := banScopes(host, tenant)
	if isTenantScope(owner) {
		for site := range s.banSites[deviceDigest] {
			if slices.Contains(scopes, site) {
				continue
			}
			ent, left := s.activeBanLocked(site, id, now)
			if ent == nil || left <= 0 {
				continue
			}
			if s.siteBanAppliesLocked(site, owner, host, deviceDigest, id, ent, false, now) {
				scopes = append(scopes, site)
			}
		}
	}
	nowMs := now.UnixMilli()
	var out []activeBanInfo
	for _, scope := range scopes {
		ent, left := s.activeBanLocked(scope, id, now)
		if ent == nil || left <= 0 {
			continue
		}
		since := s.pointers[ptrKey(scope, id)].since
		if since.IsZero() {
			since = ent.CreatedAt
		}
		out = append(out, activeBanInfo{
			ref: opentivec.ActiveBanRef{
				Scope:     scope,
				Entity:    ent.ID,
				SinceMs:   since.UnixMilli(),
				ExpiresMs: nowMs + left.Milliseconds(),
			},
		})
	}
	for _, ext := range external {
		if ext.Scope == "" || ext.Entity == "" || ext.ExpiresMs <= nowMs {
			continue
		}
		dup := false
		for i := range out {
			if out[i].ref.Scope == ext.Scope && out[i].ref.Entity == ext.Entity {
				if ext.ExpiresMs > out[i].ref.ExpiresMs {
					out[i].ref.ExpiresMs = ext.ExpiresMs
				}
				if ext.SinceMs > 0 && (out[i].ref.SinceMs == 0 || ext.SinceMs < out[i].ref.SinceMs) {
					out[i].ref.SinceMs = ext.SinceMs
				}
				dup = true
				break
			}
		}
		if !dup {
			out = append(out, activeBanInfo{ref: ext, external: true})
		}
	}
	return out
}

// syncDeviceAnchorsLocked extends or rebinds any currently-live non-empty anchor on deviceDigest
// when PutBan or InheritBan extends, merges, or adds a secondary active ban. Dead, lifted, or
// empty tombstone entries are never rebound or propagated.
func (s *Store) syncDeviceAnchorsLocked(scope, entityID, prevEntity, deviceDigest string, until, now time.Time) {
	if deviceDigest == "" || scope == "" || entityID == "" || !until.After(now) {
		return
	}
	devID := opentivec.Identifier{Kind: opentivec.KindDevice, Digest: deviceDigest}
	scopeEnt := s.entities[entityID]
	scopeSince := s.pointers[ptrKey(scope, devID)].since
	if scopeSince.IsZero() && scopeEnt != nil {
		scopeSince = scopeEnt.CreatedAt
	}
	owners := make([]string, 0, len(s.deviceOwners[deviceDigest])+1)
	for owner := range s.deviceOwners[deviceDigest] {
		if scope == owner || s.siteBanAppliesLocked(scope, owner, "", deviceDigest, devID, scopeEnt, false, now) {
			owners = append(owners, owner)
		}
	}
	if !slices.Contains(owners, scope) {
		owners = append(owners, scope)
	}
	for _, owner := range owners {
		fk := fpKey(owner, deviceDigest)
		a, ok := s.fpAnchors[fk]
		if !ok || a.empty {
			continue
		}
		live := false
		sameScopeLive := false
		kept := make([]anchorBinding, 0, len(a.bindings)+1)
		for _, b := range a.bindings {
			if b.External {
				// External bans are checked outside s.mu during StoreFingerprintWithAnchor;
				// preserve them if a store binding proves the anchor is still live, but never
				// treat an unchecked external binding as proof of liveness on its own.
				kept = append(kept, b)
				continue
			}
			if b.Scope == scope {
				if b.Entity == entityID || (prevEntity != "" && b.Entity == prevEntity) {
					live = true
					sameScopeLive = true
				}
				// Drop superseded bindings in this scope; (scope, entityID) is added below.
				continue
			}
			if ent, _ := s.activeBanLocked(b.Scope, devID, now); ent != nil && ent.ID == b.Entity {
				live = true
				kept = append(kept, b)
			}
		}
		if !live {
			continue
		}
		if !sameScopeLive && !a.baselineAt.IsZero() && (scopeSince.IsZero() || scopeSince.UnixMilli() <= a.baselineAt.UnixMilli()) {
			continue
		}
		a.bindings = mergeBindings(kept, anchorBinding{Scope: scope, Entity: entityID})
		if until.After(a.expiresAt) {
			a.expiresAt = until
		}
		s.fpAnchors[fk] = a
	}
}

func (s *Store) preserveAnchorLocked(fk, host, tenant, owner, deviceDigest, deviceID string, prev fpEntry, hasPrev bool, external []opentivec.ActiveBanRef, now time.Time) {
	activeBans := s.activeDeviceBansLocked(host, tenant, owner, deviceDigest, external, now)
	if len(activeBans) == 0 {
		return
	}
	nowMs := now.UnixMilli()
	maxExpMs := int64(0)
	allHaveSince := true
	activeBindings := make([]anchorBinding, 0, len(activeBans))
	for _, ab := range activeBans {
		if ab.ref.ExpiresMs > maxExpMs {
			maxExpMs = ab.ref.ExpiresMs
		}
		if ab.ref.SinceMs <= 0 {
			allHaveSince = false
		}
		activeBindings = mergeBindings(activeBindings, anchorBinding{Scope: ab.ref.Scope, Entity: ab.ref.Entity, External: ab.external})
	}
	if maxExpMs <= nowMs {
		return
	}
	anchorExp := time.UnixMilli(maxExpMs)

	// If an existing non-empty anchor still has at least one active binding, keep its content
	// immutable, prune stale bindings, attach active bans that postdate its baseline, and sync
	// storage expiry.
	if existing, ok := s.fpAnchors[fk]; ok && !existing.empty {
		stillLive := false
		var kept []anchorBinding
		var keptExpMs int64
		for _, ab := range activeBans {
			alreadyBound := false
			for _, b := range existing.bindings {
				if b.Scope == ab.ref.Scope && b.Entity == ab.ref.Entity {
					stillLive = true
					alreadyBound = true
					break
				}
			}
			if alreadyBound || (!existing.baselineAt.IsZero() && ab.ref.SinceMs > 0 && existing.baselineAt.UnixMilli() < ab.ref.SinceMs) {
				kept = mergeBindings(kept, anchorBinding{Scope: ab.ref.Scope, Entity: ab.ref.Entity, External: ab.external})
				if ab.ref.ExpiresMs > keptExpMs {
					keptExpMs = ab.ref.ExpiresMs
				}
			}
		}
		if stillLive {
			existing.bindings = kept
			if keptExp := time.UnixMilli(keptExpMs); keptExp.After(existing.expiresAt) {
				existing.expiresAt = keptExp
			}
			s.fpAnchors[fk] = existing
			return
		}
	}

	// Only a baseline whose recorded write timestamp strictly predates active bans (with
	// known SinceMs > 0) can become a feature anchor, bound only to the bans it predates;
	// otherwise record an empty marker instead.
	if hasPrev && len(prev.features) > 0 && !prev.updatedAt.IsZero() && allHaveSince {
		prevMs := prev.updatedAt.UnixMilli()
		var qualBindings []anchorBinding
		var qualExpMs int64
		for _, ab := range activeBans {
			if ab.ref.SinceMs > 0 && prevMs < ab.ref.SinceMs {
				qualBindings = mergeBindings(qualBindings, anchorBinding{Scope: ab.ref.Scope, Entity: ab.ref.Entity, External: ab.external})
				if ab.ref.ExpiresMs > qualExpMs {
					qualExpMs = ab.ref.ExpiresMs
				}
			}
		}
		if len(qualBindings) > 0 && qualExpMs > nowMs {
			aid := cmp.Or(prev.deviceID, deviceID)
			raw, err := json.Marshal(anchorPayload{
				Bindings: qualBindings,
				ID:       aid,
				AtMs:     nowMs,
				Features: prev.features,
			})
			if err != nil || len(raw) > maxAnchorBytes {
				return
			}
			s.fpAnchors[fk] = fpAnchorEntry{
				bindings:   qualBindings,
				deviceID:   aid,
				features:   maps.Clone(prev.features),
				baselineAt: prev.updatedAt,
				at:         now,
				expiresAt:  time.UnixMilli(qualExpMs),
			}
			return
		}
	}
	s.fpAnchors[fk] = fpAnchorEntry{
		bindings:  activeBindings,
		empty:     true,
		at:        now,
		expiresAt: anchorExp,
	}
}

func hasActiveExternalBan(external []opentivec.ActiveBanRef, now time.Time) bool {
	nowMs := now.UnixMilli()
	for _, ext := range external {
		if ext.ExpiresMs > nowMs {
			return true
		}
	}
	return false
}

func (s *Store) storeFingerprint(ctx context.Context, host, tenant, owner, deviceDigest, deviceID, tokenDigest string, features fingerprint.Features, network string, matcher fingerprint.Matcher, preserveAnchor bool, now time.Time) (int, bool, error) {
	if deviceDigest == "" || len(features) == 0 {
		return 0, false, nil
	}
	if matcher == nil {
		matcher = fingerprint.DefaultBrowserProfile()
	}

	var external []opentivec.ActiveBanRef
	if (preserveAnchor || host != "" || tenant != "") && s.externalBanChecker != nil {
		var err error
		external, err = s.externalBanChecker(ctx, host, tenant, deviceDigest, now)
		if err != nil {
			return 0, false, err
		}
	}
	externalFlagged := hasActiveExternalBan(external, now)

	s.mu.Lock()
	defer s.mu.Unlock()
	s.sweepLocked(now)

	fk := fpKey(owner, deviceDigest)
	if tokenDigest != "" {
		if tbl := s.recoveries[recKey(owner, deviceDigest)]; tbl != nil {
			if pe, ok := tbl.entries[tokenDigest]; ok && pe.active(now.Unix()) {
				var prev fingerprint.Features
				if len(pe.features) > 0 {
					prev = pe.features
				} else if base, ok := s.fingerprints[fk]; ok && now.Before(base.expiresAt) {
					prev = base.features
				}
				churn := 0
				if len(prev) > 0 && matcher.Churned(prev, features) {
					churn = s.addChurnLocked(probChurnKey(owner, deviceDigest, tokenDigest), now)
				}
				pe.features = maps.Clone(features)
				if host != "" {
					if base, ok := s.fingerprints[fk]; ok && now.Before(base.expiresAt) {
						if base.sites == nil {
							base.sites = make(map[string]struct{})
						}
						base.sites[opentivec.Owner(host, "")] = struct{}{}
						s.fingerprints[fk] = base
					}
				}
				if network != "" {
					if base, ok := s.fingerprints[fk]; ok && now.Before(base.expiresAt) {
						if base.network == "" || base.networkAt.IsZero() || now.UnixMilli() >= base.networkAt.UnixMilli() {
							base.network = network
							base.networkAt = now
							s.fingerprints[fk] = base
						}
					}
					s.recordNetworkObservationLocked(owner, host, deviceDigest, network, externalFlagged, now)
				} else if externalFlagged {
					s.recordFlaggedNetworkLocked(owner, deviceDigest, now)
				}
				return churn, true, nil
			}
		}
	}

	churn := 0
	lastNet := network
	lastNetAt := now
	expiresAt := now.Add(fingerprintTTL)
	prev, ok := s.fingerprints[fk]
	hasPrev := ok && now.Before(prev.expiresAt)
	if hasPrev {
		if matcher.Churned(prev.features, features) {
			churn = s.addChurnLocked(churnKey(owner, deviceDigest), now)
		}
		if prev.expiresAt.After(expiresAt) {
			expiresAt = prev.expiresAt
		}
		if lastNet == "" || (prev.network != "" && !prev.networkAt.IsZero() && prev.networkAt.UnixMilli() > lastNetAt.UnixMilli()) {
			lastNet = prev.network
			lastNetAt = prev.networkAt
		}
	}
	if lastNet == "" {
		lastNetAt = time.Time{}
	}
	if preserveAnchor {
		s.preserveAnchorLocked(fk, host, tenant, owner, deviceDigest, deviceID, prev, hasPrev, external, now)
	}

	var firstAt, updatedAt time.Time
	if preserveAnchor {
		updatedAt = now
		if hasPrev && !prev.firstAt.IsZero() {
			firstAt = prev.firstAt
		} else {
			firstAt = now
		}
	}
	var sites map[string]struct{}
	if hasPrev && len(prev.sites) > 0 {
		sites = maps.Clone(prev.sites)
	}
	if host != "" {
		if sites == nil {
			sites = make(map[string]struct{})
		}
		sites[opentivec.Owner(host, "")] = struct{}{}
	}

	s.fingerprints[fk] = fpEntry{
		deviceID:  deviceID,
		features:  maps.Clone(features),
		network:   lastNet,
		networkAt: lastNetAt,
		sites:     sites,
		firstAt:   firstAt,
		updatedAt: updatedAt,
		expiresAt: expiresAt,
	}
	addToSet(s.deviceOwners, deviceDigest, owner)

	s.recordNetworkObservationLocked(owner, host, deviceDigest, network, externalFlagged, now)
	if externalFlagged && network == "" {
		s.recordFlaggedNetworkLocked(owner, deviceDigest, now)
	}

	return churn, false, nil
}

func (s *Store) recordNetworkObservationLocked(owner, host, deviceDigest, network string, externalFlagged bool, now time.Time) {
	if network == "" {
		return
	}
	s.addNetworkDeviceLocked(s.networks, owner, network, deviceDigest, now, now)
	if externalFlagged || s.deviceFlaggedLocked(owner, host, deviceDigest, now) {
		s.addNetworkDeviceLocked(s.flaggedNetworks, owner, network, deviceDigest, now, now)
	}
}

func (s *Store) addNetworkDeviceLocked(m map[string]*netSet, owner, network, deviceDigest string, observedAt, now time.Time) {
	exp := observedAt.Add(networkTTL)
	if !now.Before(exp) {
		return
	}
	nk := netKey(owner, network)
	ns := m[nk]
	if ns == nil || !now.Before(ns.expiresAt) {
		ns = &netSet{devices: make(map[string]int64)}
		m[nk] = ns
	}
	observedMs := observedAt.UnixMilli()
	if prev, ok := ns.devices[deviceDigest]; !ok || observedMs > prev {
		ns.devices[deviceDigest] = observedMs
	}
	if exp.After(ns.expiresAt) {
		ns.expiresAt = exp
	}
	evictOldest(ns.devices, maxPerNetwork)
}

func (s *Store) deviceFlaggedLocked(owner, host, deviceDigest string, now time.Time) bool {
	devID := opentivec.Identifier{Kind: opentivec.KindDevice, Digest: deviceDigest}
	if entry, ok := s.history[histKey(owner, devID)]; ok && now.Before(entry.expiresAt) && entry.count > 0 {
		return true
	}
	if ent, _ := s.activeBanLocked(owner, devID, now); ent != nil {
		return true
	}
	for site := range s.banSites[deviceDigest] {
		ent, _ := s.activeBanLocked(site, devID, now)
		if ent == nil {
			continue
		}
		if s.siteBanAppliesLocked(site, owner, host, deviceDigest, devID, ent, true, now) {
			return true
		}
	}
	return false
}

// siteBanAppliesLocked reports whether an active ban in site scope applies to a device under owner.
// When host or stored per-device site provenance is available, only matching sites or bans owned by
// owner apply; hostless legacy StoreFingerprint/RecoverFingerprint calls fall back to matching
// site bans when allowHostlessFallback is true.
func (s *Store) siteBanAppliesLocked(site, owner, host, deviceDigest string, devID opentivec.Identifier, ent *banEntity, allowHostlessFallback bool, now time.Time) bool {
	if site == owner {
		return true
	}
	if !isTenantScope(owner) || isTenantScope(site) {
		return false
	}
	if host != "" && opentivec.Owner(host, "") == site {
		return true
	}
	if ent != nil && slices.Contains(ent.owners[idKey(devID)], owner) {
		return true
	}
	if fp, ok := s.fingerprints[fpKey(owner, deviceDigest)]; ok && now.Before(fp.expiresAt) && len(fp.sites) > 0 {
		_, seen := fp.sites[site]
		return seen
	}
	if host != "" {
		return false
	}
	return allowHostlessFallback
}

func isTenantScope(scope string) bool {
	return strings.HasPrefix(scope, opentivec.TenantScope(""))
}

func addToSet(sets map[string]map[string]struct{}, key, member string) {
	if sets[key] == nil {
		sets[key] = make(map[string]struct{})
	}
	sets[key][member] = struct{}{}
}

// recordDeviceBanLocked makes a ban on the device in scope visible to later reports of tenants,
// which do not know the site, and indexes the last network that each owner covered by the ban
// observed. Those owners can differ from the one that banned the device, since a visitor can
// report before signing in or under another tenant.
func (s *Store) recordDeviceBanLocked(scope, deviceDigest string, now time.Time) {
	if !isTenantScope(scope) {
		addToSet(s.banSites, deviceDigest, scope)
	}
	devID := opentivec.Identifier{Kind: opentivec.KindDevice, Digest: deviceDigest}
	ent, _ := s.activeBanLocked(scope, devID, now)
	for owner := range s.deviceOwners[deviceDigest] {
		if scope == owner || s.siteBanAppliesLocked(scope, owner, "", deviceDigest, devID, ent, true, now) {
			s.recordFlaggedNetworkLocked(owner, deviceDigest, now)
		}
	}
}

func (s *Store) recordFlaggedNetworkLocked(owner, deviceDigest string, now time.Time) {
	fp, ok := s.fingerprints[fpKey(owner, deviceDigest)]
	if !ok || !now.Before(fp.expiresAt) || fp.network == "" || fp.networkAt.IsZero() {
		return
	}
	s.addNetworkDeviceLocked(s.flaggedNetworks, owner, fp.network, deviceDigest, fp.networkAt, now)
}

type sighting struct {
	device string
	ts     int64
}

// recentNetwork returns the devices last seen on network within networkTTL, the latest first.
func recentNetwork(m map[string]*netSet, owner, network string, now time.Time) []sighting {
	ns := m[netKey(owner, network)]
	if ns == nil || !now.Before(ns.expiresAt) {
		return nil
	}
	sinceMs := now.Add(-networkTTL).UnixMilli()
	recent := make([]sighting, 0, len(ns.devices))
	for dev, ts := range ns.devices {
		if ts >= sinceMs {
			recent = append(recent, sighting{device: dev, ts: ts})
		}
	}
	slices.SortFunc(recent, func(a, b sighting) int {
		if c := cmp.Compare(b.ts, a.ts); c != 0 {
			return c
		}
		return cmp.Compare(a.device, b.device)
	})
	if len(recent) > maxPerNetwork {
		recent = recent[:maxPerNetwork]
	}
	return recent
}

// RecoverFingerprint searches accountDevices and recent devices on network (last 7 days)
// for a unique match against confirmed baseline features.
func (s *Store) RecoverFingerprint(_ context.Context, owner string, features fingerprint.Features, network string, accountDevices []string, matcher fingerprint.Matcher, now time.Time) (opentivec.RecoverMatch, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	matches, _, _, _ := s.matchFingerprintsLocked(owner, "", nil, features, network, accountDevices, matcher, false, false, now)
	if len(matches) != 1 {
		return opentivec.RecoverMatch{}, nil
	}
	return matches[0], nil
}

// RecoverBannedFingerprint implements opentivec.BannedRecoveryStore.
func (s *Store) RecoverBannedFingerprint(ctx context.Context, host, tenant string, features fingerprint.Features, network string, accountDevices []string, matcher fingerprint.Matcher, now time.Time) (opentivec.RecoverMatch, error) {
	res, err := s.RecoverFingerprintViews(ctx, host, tenant, features, network, accountDevices, matcher, opentivec.RecoveryOptions{PreferBanned: true}, now)
	if err != nil {
		return opentivec.RecoverMatch{}, err
	}
	return res.Match, nil
}

type pendingExternalMatch struct {
	match    opentivec.RecoverMatch
	bindings []anchorBinding // non-empty for anchor matches; empty for flaggedNetworks-only baseline matches
}

// RecoverFingerprintViews implements opentivec.FingerprintViewStore.
func (s *Store) RecoverFingerprintViews(ctx context.Context, host, tenant string, features fingerprint.Features, network string, accountDevices []string, matcher fingerprint.Matcher, opts opentivec.RecoveryOptions, now time.Time) (opentivec.RecoveryResult, error) {
	if len(features) == 0 {
		return opentivec.RecoveryResult{Status: opentivec.RecoveryNone}, nil
	}
	owner := opentivec.Owner(host, tenant)
	scopes := banScopes(host, tenant)

	s.mu.RLock()
	matches, pendingExt, seenAt, truncated := s.matchFingerprintsLocked(owner, host, scopes, features, network, accountDevices, matcher, opts.IncludeBannedAnchors, s.externalBanChecker != nil, now)
	s.mu.RUnlock()

	nowMs := now.UnixMilli()
	extVerified := make(map[string]bool)
	if len(pendingExt) > 0 && s.externalBanChecker != nil {
		for _, pa := range pendingExt {
			known := func(m opentivec.RecoverMatch) bool { return m.ID == pa.match.ID }
			if slices.ContainsFunc(matches, known) {
				continue
			}
			extBans, err := s.externalBanChecker(ctx, host, tenant, pa.match.Device, now)
			if err != nil {
				return opentivec.RecoveryResult{}, err
			}
			active := false
			if len(pa.bindings) == 0 {
				active = hasActiveExternalBan(extBans, now)
			} else {
				for _, b := range pa.bindings {
					for _, eb := range extBans {
						if eb.Scope == b.Scope && eb.Entity == b.Entity && eb.ExpiresMs > nowMs {
							active = true
							break
						}
					}
					if active {
						break
					}
				}
			}
			if active {
				matches = append(matches, pa.match)
				extVerified[pa.match.Device] = true
			}
		}
	}

	if len(matches) == 0 {
		status := opentivec.RecoveryNone
		if truncated {
			status = opentivec.RecoveryTruncated
		}
		return opentivec.RecoveryResult{Status: status, Truncated: truncated}, nil
	}

	banned := make(map[string]bool, len(matches))
	flagged := make(map[string]bool, len(matches))
	var checkExternal []string

	s.mu.RLock()
	for _, m := range matches {
		if extVerified[m.Device] {
			banned[m.Device] = true
			flagged[m.Device] = true
			continue
		}
		id := opentivec.Identifier{Kind: opentivec.KindDevice, Digest: m.Device}
		isBanned := m.View == opentivec.RecoverViewAnchor || slices.ContainsFunc(scopes, func(scope string) bool {
			ent, _ := s.activeBanLocked(scope, id, now)
			return ent != nil
		})
		if isBanned {
			banned[m.Device] = true
			flagged[m.Device] = true
			continue
		}
		if entry, ok := s.history[histKey(owner, id)]; ok && now.Before(entry.expiresAt) && entry.count > 0 {
			flagged[m.Device] = true
		}
		if s.externalBanChecker != nil {
			checkExternal = append(checkExternal, m.Device)
		}
	}
	s.mu.RUnlock()

	for _, dev := range checkExternal {
		extBans, err := s.externalBanChecker(ctx, host, tenant, dev, now)
		if err != nil {
			return opentivec.RecoveryResult{}, err
		}
		for _, eb := range extBans {
			if eb.ExpiresMs > nowMs {
				banned[dev] = true
				flagged[dev] = true
				break
			}
		}
	}

	flaggedCount := 0
	for _, m := range matches {
		if flagged[m.Device] {
			flaggedCount++
		}
	}

	if len(matches) == 1 {
		return opentivec.RecoveryResult{
			Match:             matches[0],
			Status:            opentivec.RecoveryMatched,
			MatchedCandidates: 1,
			FlaggedCandidates: flaggedCount,
			Truncated:         truncated,
		}, nil
	}

	if opts.PreferBanned && !slices.ContainsFunc(matches, func(m opentivec.RecoverMatch) bool { return m.Account }) {
		var best opentivec.RecoverMatch
		for _, m := range matches {
			if banned[m.Device] && (best.ID == "" || seenAt[m.Device] > seenAt[best.Device] ||
				(seenAt[m.Device] == seenAt[best.Device] && m.Device < best.Device)) {
				best = m
			}
		}
		if best.ID != "" {
			return opentivec.RecoveryResult{
				Match:             best,
				Status:            opentivec.RecoveryMatched,
				MatchedCandidates: len(matches),
				FlaggedCandidates: flaggedCount,
				Truncated:         truncated,
			}, nil
		}
	}

	return opentivec.RecoveryResult{
		Status:            opentivec.RecoveryAmbiguous,
		MatchedCandidates: len(matches),
		FlaggedCandidates: flaggedCount,
		Truncated:         truncated,
	}, nil
}

func (s *Store) anchorBuiltInActiveLocked(a fpAnchorEntry, scopes []string, deviceDigest string, now time.Time) bool {
	if a.empty || len(a.features) == 0 || a.deviceID == "" || len(a.bindings) == 0 {
		return false
	}
	id := opentivec.Identifier{Kind: opentivec.KindDevice, Digest: deviceDigest}
	for _, b := range a.bindings {
		if b.Scope == "" || b.Entity == "" || !slices.Contains(scopes, b.Scope) {
			continue
		}
		ptr, ok := s.pointers[ptrKey(b.Scope, id)]
		if !ok || !now.Before(ptr.expiresAt) || ptr.entityID != b.Entity {
			continue
		}
		if ent, ok := s.entities[b.Entity]; ok && now.Before(ent.ExpiresAt) {
			return true
		}
	}
	return false
}

// matchFingerprintsLocked returns the devices among accountDevices and the recent ones on network
// whose baseline (or live active-ban anchor when includeAnchors is true) matches features,
// any matches awaiting externalBanChecker validation, when each device was last seen on
// network, and whether a network index hit maxPerNetwork.
func (s *Store) matchFingerprintsLocked(owner, host string, scopes []string, features fingerprint.Features, network string, accountDevices []string, matcher fingerprint.Matcher, includeAnchors, allowExternalFlagged bool, now time.Time) ([]opentivec.RecoverMatch, []pendingExternalMatch, map[string]int64, bool) {
	if len(features) == 0 {
		return nil, nil, nil, false
	}
	if matcher == nil {
		matcher = fingerprint.DefaultBrowserProfile()
	}

	candidates := append([]string(nil), accountDevices...)
	trusted := make(map[string]bool, len(accountDevices))
	for _, dev := range accountDevices {
		trusted[dev] = true
	}
	seenAt := make(map[string]int64)
	truncated := false
	if network != "" {
		// Lifts and expired bans leave their entries behind.
		flaggedRecent := recentNetwork(s.flaggedNetworks, owner, network, now)
		if len(flaggedRecent) >= maxPerNetwork {
			truncated = true
		}
		for _, item := range flaggedRecent {
			if s.deviceFlaggedLocked(owner, host, item.device, now) {
				candidates = append(candidates, item.device)
				trusted[item.device] = true
				seenAt[item.device] = item.ts
			} else if allowExternalFlagged {
				candidates = append(candidates, item.device)
				seenAt[item.device] = item.ts
			}
		}
		netRecent := recentNetwork(s.networks, owner, network, now)
		if len(netRecent) >= maxPerNetwork {
			truncated = true
		}
		for _, item := range netRecent {
			candidates = append(candidates, item.device)
			trusted[item.device] = true
			seenAt[item.device] = max(seenAt[item.device], item.ts)
		}
	}

	unique := make([]string, 0, len(candidates))
	seen := make(map[string]bool, len(candidates))
	for _, dev := range candidates {
		if seen[dev] {
			continue
		}
		seen[dev] = true
		unique = append(unique, dev)
	}

	var matches []opentivec.RecoverMatch
	var pendingExt []pendingExternalMatch
	for _, dev := range unique {
		fk := fpKey(owner, dev)
		entry, ok := s.fingerprints[fk]
		hasBase := ok && now.Before(entry.expiresAt)
		if hasBase && entry.deviceID != "" && matcher.Same(entry.features, features) {
			known := func(m opentivec.RecoverMatch) bool { return m.ID == entry.deviceID }
			if !slices.ContainsFunc(matches, known) {
				m := opentivec.RecoverMatch{
					ID:        entry.deviceID,
					Device:    dev,
					Account:   slices.Contains(accountDevices, dev),
					Candidate: maps.Clone(entry.features),
					View:      opentivec.RecoverViewBaseline,
				}
				if trusted[dev] {
					matches = append(matches, m)
				} else {
					pendingExt = append(pendingExt, pendingExternalMatch{match: m})
				}
			}
			continue
		}
		if !includeAnchors {
			continue
		}
		a, ok := s.fpAnchors[fk]
		if !ok || a.empty || len(a.features) == 0 || a.deviceID == "" || len(a.bindings) == 0 {
			continue
		}
		if hasBase && entry.deviceID != "" && entry.deviceID != a.deviceID {
			continue
		}
		known := func(m opentivec.RecoverMatch) bool { return m.ID == a.deviceID }
		if slices.ContainsFunc(matches, known) || !matcher.Same(a.features, features) {
			continue
		}
		m := opentivec.RecoverMatch{
			ID:        a.deviceID,
			Device:    dev,
			Account:   slices.Contains(accountDevices, dev),
			Candidate: maps.Clone(a.features),
			View:      opentivec.RecoverViewAnchor,
		}
		if s.anchorBuiltInActiveLocked(a, scopes, dev, now) {
			matches = append(matches, m)
		} else if s.externalBanChecker != nil {
			pendingExt = append(pendingExt, pendingExternalMatch{
				match:    m,
				bindings: slices.Clone(a.bindings),
			})
		}
	}
	return matches, pendingExt, seenAt, truncated
}

// sweepLocked drops all expired state at most once per sweepInterval so visitors that never
// return do not leak memory.
func (s *Store) sweepLocked(now time.Time) {
	if now.Before(s.nextSweep) {
		return
	}
	s.nextSweep = now.Add(sweepInterval)
	maps.DeleteFunc(s.churns, func(_ string, events []time.Time) bool {
		return liveChurns(events, now) == 0
	})
	maps.DeleteFunc(s.signals, func(_ string, sigs map[string]time.Time) bool {
		maps.DeleteFunc(sigs, func(_ string, exp time.Time) bool { return !now.Before(exp) })
		return len(sigs) == 0
	})
	maps.DeleteFunc(s.pointers, func(_ string, p pointerEntry) bool { return !now.Before(p.expiresAt) })
	maps.DeleteFunc(s.banSites, func(digest string, sites map[string]struct{}) bool {
		id := opentivec.Identifier{Kind: opentivec.KindDevice, Digest: digest}
		maps.DeleteFunc(sites, func(site string, _ struct{}) bool {
			ent, _ := s.activeBanLocked(site, id, now)
			return ent == nil
		})
		return len(sites) == 0
	})
	maps.DeleteFunc(s.history, func(_ string, c counterEntry) bool { return !now.Before(c.expiresAt) })
	maps.DeleteFunc(s.releaseMarks, func(_ string, m releaseEntry) bool { return !now.Before(m.expiresAt) })
	maps.DeleteFunc(s.graceKeys, func(_ string, exp time.Time) bool { return !now.Before(exp) })
	maps.DeleteFunc(s.edges, func(_ string, es *edgeSet) bool { return !now.Before(es.expiresAt) })
	maps.DeleteFunc(s.fingerprints, func(_ string, fp fpEntry) bool { return !now.Before(fp.expiresAt) })
	maps.DeleteFunc(s.fpAnchors, func(_ string, a fpAnchorEntry) bool { return !now.Before(a.expiresAt) })
	maps.DeleteFunc(s.deviceOwners, func(digest string, owners map[string]struct{}) bool {
		maps.DeleteFunc(owners, func(owner string, _ struct{}) bool {
			_, ok := s.fingerprints[fpKey(owner, digest)]
			return !ok
		})
		return len(owners) == 0
	})
	maps.DeleteFunc(s.networks, func(_ string, ns *netSet) bool { return !now.Before(ns.expiresAt) })
	maps.DeleteFunc(s.flaggedNetworks, func(_ string, ns *netSet) bool { return !now.Before(ns.expiresAt) })
	maps.DeleteFunc(s.machines, func(_ string, o *machineOwner) bool {
		for len(o.oldest) > 0 && now.Sub(o.oldest[0].last) >= opentivec.MachineRetention {
			o.evict()
		}
		for _, n := range o.networks {
			dropOldSightings(n.seen, now)
		}
		return len(o.networks) == 0
	})
	maps.DeleteFunc(s.egressDevs, func(_ string, es *egressSet) bool { return !now.Before(es.expiresAt) })
	maps.DeleteFunc(s.egressAct, func(_ string, es *egressSet) bool { return !now.Before(es.expiresAt) })
	maps.DeleteFunc(s.egressBkt, func(_ string, bs *egressBucketSet) bool { return !now.Before(bs.expiresAt) })
	maps.DeleteFunc(s.egressSlots, func(_ string, ss *egressSlotSet) bool { return !now.Before(ss.expiresAt) })
	maps.DeleteFunc(s.egressBusy, func(_ string, exp time.Time) bool { return !now.Before(exp) })
	// An expired entity can still be lifted to clear the history it left behind.
	maps.DeleteFunc(s.entities, func(_ string, ent *banEntity) bool {
		return !now.Before(ent.ExpiresAt.Add(historyWindow))
	})
	maps.DeleteFunc(s.lastEntity, func(_ string, last lastEntityEntry) bool {
		_, exists := s.entities[last.entityID]
		return !exists && !now.Before(last.expiresAt)
	})
	maps.DeleteFunc(s.index, func(_ string, set map[string]struct{}) bool {
		maps.DeleteFunc(set, func(id string, _ struct{}) bool {
			ent, ok := s.entities[id]
			return !ok || !now.Before(ent.ExpiresAt)
		})
		return len(set) == 0
	})
	// Probation churn counters left behind expire with the churn sweep above.
	sec := now.Unix()
	maps.DeleteFunc(s.recoveries, func(_ string, tbl *probationTable) bool {
		maps.DeleteFunc(tbl.entries, func(_ string, pe *probationEntry) bool { return !pe.active(sec) })
		return len(tbl.entries) == 0
	})
}

type machineOwner struct {
	networks map[string]*machineNetwork
	oldest   machineHeap
}

type machineNetwork struct {
	name  string
	last  time.Time
	index int
	seen  map[string]opentivec.MachineSighting
}

// Keep one entry per network, ordered like the Redis sorted set.
type machineHeap []*machineNetwork

func (h machineHeap) Len() int { return len(h) }
func (h machineHeap) Less(i, j int) bool {
	if h[i].last.Equal(h[j].last) {
		return h[i].name < h[j].name
	}
	return h[i].last.Before(h[j].last)
}
func (h machineHeap) Swap(i, j int) {
	h[i], h[j] = h[j], h[i]
	h[i].index, h[j].index = i, j
}
func (h *machineHeap) Push(x any) {
	n := x.(*machineNetwork)
	n.index = len(*h)
	*h = append(*h, n)
}
func (h *machineHeap) Pop() any {
	i := len(*h) - 1
	n := (*h)[i]
	(*h)[i] = nil
	*h = (*h)[:i]
	return n
}
func (o *machineOwner) evict() {
	n := heap.Pop(&o.oldest).(*machineNetwork)
	delete(o.networks, n.name)
}

func dropOldSightings(seen map[string]opentivec.MachineSighting, now time.Time) {
	maps.DeleteFunc(seen, func(_ string, m opentivec.MachineSighting) bool {
		return now.Sub(m.SeenAt) >= opentivec.MachineRetention
	})
}

// RecordMachine implements opentivec.MachineStore.
func (s *Store) RecordMachine(_ context.Context, owner, network string, m opentivec.MachineSighting) ([]opentivec.MachineSighting, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sweepLocked(m.SeenAt)

	m.SeenAt = time.UnixMilli(m.SeenAt.UnixMilli())
	o := s.machines[owner]
	if o == nil {
		o = &machineOwner{networks: make(map[string]*machineNetwork)}
		s.machines[owner] = o
	}
	n := o.networks[network]
	if n == nil {
		if len(o.networks) >= s.maxMachineNets {
			o.evict()
		}
		n = &machineNetwork{name: network, last: m.SeenAt, seen: make(map[string]opentivec.MachineSighting)}
		o.networks[network] = n
		heap.Push(&o.oldest, n)
	} else if m.SeenAt.After(n.last) {
		n.last = m.SeenAt
		heap.Fix(&o.oldest, n.index)
	}
	seen := n.seen
	if seen[m.DeviceID].SeenAt.After(m.SeenAt) {
		return nil, nil
	}
	dropOldSightings(seen, m.SeenAt)
	m.Features = maps.Clone(m.Features)
	seen[m.DeviceID] = m
	if len(seen) > opentivec.MaxMachineSightings {
		oldest := m
		for _, other := range seen {
			if other.SeenAt.Before(oldest.SeenAt) {
				oldest = other
			}
		}
		delete(seen, oldest.DeviceID)
	}
	out := slices.Collect(maps.Values(seen))
	for i := range out {
		out[i].Features = maps.Clone(out[i].Features)
	}
	return out, nil
}

// addChurnLocked records a churn at now under key and returns the churns within the last
// churnWindow. Counting event times keeps the window from sliding forward on every churn.
func (s *Store) addChurnLocked(key string, now time.Time) int {
	cut := now.Add(-churnWindow)
	events := slices.DeleteFunc(s.churns[key], func(t time.Time) bool { return !t.After(cut) })
	events = append(events, now)
	if len(events) > maxChurnEvents {
		events = events[len(events)-maxChurnEvents:]
	}
	s.churns[key] = events
	return len(events)
}

// liveChurns counts the churns within the last churnWindow.
func liveChurns(events []time.Time, now time.Time) int {
	cut := now.Add(-churnWindow)
	n := 0
	for _, t := range events {
		if t.After(cut) {
			n++
		}
	}
	return n
}

// RecordDeviceSignal remembers that the credential reported signal at now, for 24 hours.
func (s *Store) RecordDeviceSignal(_ context.Context, owner, deviceDigest, tokenDigest, signal string, now time.Time) error {
	if deviceDigest == "" || signal == "" {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sweepLocked(now)

	k := probChurnKey(owner, deviceDigest, tokenDigest)
	sigs := s.signals[k]
	if sigs == nil {
		sigs = make(map[string]time.Time)
		s.signals[k] = sigs
	}
	if exp := now.Add(churnWindow); exp.After(sigs[signal]) {
		sigs[signal] = exp
	}
	return nil
}

// DeviceRisk returns the credential's recent signals, churn count, and stored feature codes.
func (s *Store) DeviceRisk(_ context.Context, owner, deviceDigest, tokenDigest string, now time.Time) (opentivec.DeviceRisk, error) {
	var risk opentivec.DeviceRisk
	if deviceDigest == "" {
		return risk, nil
	}
	s.mu.RLock()
	defer s.mu.RUnlock()

	for sig, exp := range s.signals[probChurnKey(owner, deviceDigest, tokenDigest)] {
		if now.Before(exp) {
			risk.Signals = append(risk.Signals, sig)
		}
	}
	slices.Sort(risk.Signals)

	var feats fingerprint.Features
	if base, ok := s.fingerprints[fpKey(owner, deviceDigest)]; ok && now.Before(base.expiresAt) {
		feats = base.features
	}
	churnK := churnKey(owner, deviceDigest)
	if tbl := s.recoveries[recKey(owner, deviceDigest)]; tbl != nil && tokenDigest != "" {
		if pe, ok := tbl.entries[tokenDigest]; ok && pe.active(now.Unix()) {
			churnK = probChurnKey(owner, deviceDigest, tokenDigest)
			if len(pe.features) > 0 {
				feats = pe.features
			}
		}
	}
	risk.Churn = liveChurns(s.churns[churnK], now)
	risk.Features = slices.Sorted(maps.Keys(feats))
	risk.FingerprintDigest = fingerprint.Digest(feats)
	return risk, nil
}

func (s *Store) pruneProbations(tbl *probationTable, owner, deviceDigest string, now int64) {
	maps.DeleteFunc(tbl.entries, func(tok string, pe *probationEntry) bool {
		if pe.active(now) {
			return false
		}
		delete(s.churns, probChurnKey(owner, deviceDigest, tok))
		return true
	})
}

var errProbationExpiry = errors.New("opentivec/memory: recovery credential must expire after issuance")

// MarkRecovered registers a recovered credential without displacing an existing one.
func (s *Store) MarkRecovered(_ context.Context, owner, deviceDigest, tokenDigest string, issued, expiresAt time.Time) error {
	if deviceDigest == "" || tokenDigest == "" {
		return nil
	}
	if !expiresAt.After(issued) {
		return errProbationExpiry
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sweepLocked(issued)

	rk := recKey(owner, deviceDigest)
	tbl := s.recoveries[rk]
	if tbl == nil {
		tbl = &probationTable{entries: make(map[string]*probationEntry)}
		s.recoveries[rk] = tbl
	}
	s.pruneProbations(tbl, owner, deviceDigest, issued.Unix())
	if tbl.entries[tokenDigest] != nil {
		return nil
	}
	if len(tbl.entries) >= maxProbationsPerDevice {
		return opentivec.ErrRecoveryCapacity
	}
	tbl.seq++
	tbl.entries[tokenDigest] = &probationEntry{
		seq:        tbl.seq,
		issuedSec:  issued.Unix(),
		expiresSec: expiresAt.Unix(),
	}
	return nil
}

// CheckTwin reports whether the credential instance (tokenDigest, issued) on deviceDigest
// conflicts with an older established credential or a contending recovery credential.
func (s *Store) CheckTwin(_ context.Context, owner, deviceDigest, tokenDigest string, issued time.Time, now time.Time) (bool, error) {
	if deviceDigest == "" {
		return false, nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	rk := recKey(owner, deviceDigest)
	tbl := s.recoveries[rk]
	if tbl == nil {
		return false, nil
	}
	s.pruneProbations(tbl, owner, deviceDigest, now.Unix())
	if len(tbl.entries) == 0 {
		delete(s.recoveries, rk)
		return false, nil
	}

	if tokenDigest != "" {
		if self, isProb := tbl.entries[tokenDigest]; isProb {
			if self.twin {
				return true, nil
			}
			for other := range maps.Values(tbl.entries) {
				if other.seq > self.seq {
					other.twin = true
				}
			}
			return false, nil
		}
	}

	// Mark every newer entry before answering: map order is unspecified.
	issuedSec := issued.Unix()
	twin := false
	for pe := range maps.Values(tbl.entries) {
		if tokenDigest == "" && issuedSec == pe.issuedSec {
			twin = twin || pe.twin
		} else if issuedSec <= pe.issuedSec {
			pe.twin = true
		}
	}
	return twin, nil
}

// RecordEgressDevice records an established device using ipDigest under owner within window.
func (s *Store) RecordEgressDevice(_ context.Context, owner, ipDigest, deviceDigest string, window time.Duration, threshold int, now time.Time) (bool, error) {
	if ipDigest == "" || deviceDigest == "" || window <= 0 || threshold <= 0 {
		return false, nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sweepLocked(now)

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
	evictOldest(es.devices, max(minEgressTracked, threshold))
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

// RecordEgressActivity implements opentivec.EgressActivityStore.
func (s *Store) RecordEgressActivity(_ context.Context, owner, ipDigest, deviceDigest string, window time.Duration, threshold int, minIntervals int, intervalStep time.Duration, now time.Time) (opentivec.EgressStats, error) {
	return s.recordEgressActivity(owner, ipDigest, deviceDigest, "", false, window, threshold, minIntervals, intervalStep, now)
}

// RecordEgressDedupActivity implements opentivec.EgressDeduplicationStore.
func (s *Store) RecordEgressDedupActivity(_ context.Context, owner, ipDigest, deviceDigest, slot string, window time.Duration, threshold int, minIntervals int, intervalStep time.Duration, now time.Time) (opentivec.EgressStats, error) {
	if slot == "" {
		slot = deviceDigest
	}
	return s.recordEgressActivity(owner, ipDigest, deviceDigest, slot, true, window, threshold, minIntervals, intervalStep, now)
}

func (s *Store) recordEgressActivity(owner, ipDigest, deviceDigest, slot string, dedup bool, window time.Duration, threshold int, minIntervals int, intervalStep time.Duration, now time.Time) (opentivec.EgressStats, error) {
	if ipDigest == "" || deviceDigest == "" || window <= 0 || threshold <= 0 {
		return opentivec.EgressStats{}, nil
	}
	if minIntervals < 1 {
		minIntervals = 1
	}
	if minIntervals > maxEgressIntervals {
		minIntervals = maxEgressIntervals
	}
	if intervalStep <= 0 {
		if minIntervals <= 1 {
			intervalStep = window
		} else {
			intervalStep = max(window/time.Duration(minIntervals+1), time.Second)
		}
	}
	stepMs := max(intervalStep.Milliseconds(), int64(1))
	nowMs := now.UnixMilli()
	cutoffMs := now.Add(-window).UnixMilli()
	bucketID := nowMs / stepMs
	maxKeep := max(minEgressTracked, threshold)

	s.mu.Lock()
	defer s.mu.Unlock()
	s.sweepLocked(now)

	k := egressKey(owner, ipDigest)
	es := s.egressDevs[k]
	if es == nil || !now.Before(es.expiresAt) {
		es = &egressSet{devices: make(map[string]int64)}
		s.egressDevs[k] = es
	}
	if prev, ok := es.devices[deviceDigest]; !ok || nowMs > prev {
		es.devices[deviceDigest] = nowMs
	}
	for dev, ts := range es.devices {
		if ts <= cutoffMs {
			delete(es.devices, dev)
		}
	}
	evictOldest(es.devices, maxKeep)
	es.expiresAt = now.Add(window)

	tracked := true
	deviceActive := false
	var qualScore int64
	if minIntervals <= 1 {
		deviceActive = true
		qualScore = nowMs
	} else {
		bs := s.egressBkt[k]
		if bs == nil || !now.Before(bs.expiresAt) {
			bs = &egressBucketSet{buckets: make(map[string]map[int64]int64)}
			s.egressBkt[k] = bs
		}
		maxBktKeep := max(minEgressBucketsTracked, threshold*4)
		devBuckets, exists := bs.buckets[deviceDigest]
		tracked = exists
		if !tracked {
			slotBlocked := dedup && bs.pruneSlot(slot, cutoffMs) >= maxEgressBucketsPerSlot
			if !slotBlocked {
				if len(bs.buckets) >= maxBktKeep && !(bs.allQualified && bs.lastMinInt == minIntervals && bs.minBucketMs > 0 && cutoffMs < bs.minBucketMs) {
					var (
						minBkt       int64
						victimDev    string
						victimCount  int
						victimLatest int64
					)
					for dev, bmap := range bs.buckets {
						var latest int64
						for b, ts := range bmap {
							if ts <= cutoffMs {
								delete(bmap, b)
								continue
							}
							if minBkt == 0 || ts < minBkt {
								minBkt = ts
							}
							if ts > latest {
								latest = ts
							}
						}
						if len(bmap) == 0 {
							bs.removeDevice(dev)
							continue
						}
						if len(bmap) < minIntervals {
							if victimDev == "" || len(bmap) < victimCount ||
								(len(bmap) == victimCount && (latest < victimLatest || (latest == victimLatest && dev < victimDev))) {
								victimDev = dev
								victimCount = len(bmap)
								victimLatest = latest
							}
						}
					}
					bs.minBucketMs = minBkt
					bs.lastMinInt = minIntervals
					if len(bs.buckets) >= maxBktKeep && victimDev != "" {
						bs.removeDevice(victimDev)
						bs.allQualified = false
					} else {
						bs.allQualified = victimDev == "" && len(bs.buckets) >= maxBktKeep
					}
				}
				if len(bs.buckets) < maxBktKeep {
					devBuckets = make(map[int64]int64)
					bs.buckets[deviceDigest] = devBuckets
					if dedup {
						bs.setSlot(deviceDigest, slot)
					}
					tracked = true
				}
			}
		} else if dedup {
			bs.setSlot(deviceDigest, slot)
		}
		if tracked {
			for b, ts := range devBuckets {
				if ts <= cutoffMs {
					delete(devBuckets, b)
				}
			}
			if prev, ok := devBuckets[bucketID]; !ok || nowMs > prev {
				devBuckets[bucketID] = nowMs
			}
			type bEntry struct {
				id int64
				ts int64
			}
			all := make([]bEntry, 0, len(devBuckets))
			for b, ts := range devBuckets {
				all = append(all, bEntry{id: b, ts: ts})
			}
			slices.SortFunc(all, func(a, b bEntry) int {
				return cmp.Or(cmp.Compare(b.ts, a.ts), cmp.Compare(b.id, a.id))
			})
			if len(all) > minIntervals {
				for _, drop := range all[minIntervals:] {
					delete(devBuckets, drop.id)
				}
				all = all[:minIntervals]
			}
			if len(all) >= minIntervals {
				deviceActive = true
				qualScore = all[minIntervals-1].ts
			} else {
				bs.allQualified = false
			}
			if len(all) > 0 {
				oldestTs := all[len(all)-1].ts
				if bs.minBucketMs == 0 || oldestTs < bs.minBucketMs {
					bs.minBucketMs = oldestTs
				}
			}
			if exp := now.Add(window); exp.After(bs.expiresAt) {
				bs.expiresAt = exp
			}
		}
	}

	act := s.egressAct[k]
	if act == nil || !now.Before(act.expiresAt) {
		act = &egressSet{devices: make(map[string]int64)}
		s.egressAct[k] = act
	}
	if tracked {
		if deviceActive {
			// Score by the minIntervals-th newest bucket so the device drops out of egressAct
			// at the exact millisecond its oldest qualifying bucket ages past cutoffMs.
			act.devices[deviceDigest] = qualScore
		} else {
			delete(act.devices, deviceDigest)
		}
	}
	for dev, ts := range act.devices {
		if ts <= cutoffMs {
			delete(act.devices, dev)
		}
	}

	activeCount := len(act.devices)
	if dedup {
		ss := s.egressSlots[k]
		if ss == nil || !now.Before(ss.expiresAt) {
			ss = &egressSlotSet{slots: make(map[string]string)}
			s.egressSlots[k] = ss
		}
		ss.slots[deviceDigest] = slot
		// Collapse duplicate devices sharing the same slot before truncating so a flood of
		// cloned cookies can only occupy one active slot and never evict distinct real slots.
		type bestEntry struct {
			dev string
			ts  int64
		}
		bestBySlot := make(map[string]bestEntry, len(act.devices))
		for dev, ts := range act.devices {
			sl := ss.slots[dev]
			if sl == "" {
				sl = dev
			}
			cur, ok := bestBySlot[sl]
			if !ok {
				bestBySlot[sl] = bestEntry{dev: dev, ts: ts}
			} else if ts > cur.ts || (ts == cur.ts && dev > cur.dev) {
				delete(act.devices, cur.dev)
				bestBySlot[sl] = bestEntry{dev: dev, ts: ts}
			} else {
				delete(act.devices, dev)
			}
		}
		evictOldest(act.devices, maxKeep)
		for dev := range ss.slots {
			if _, inAct := act.devices[dev]; !inAct {
				if _, inDev := es.devices[dev]; !inDev {
					delete(ss.slots, dev)
				}
			}
		}
		ss.expiresAt = now.Add(window)
		activeCount = len(act.devices)
	} else {
		evictOldest(act.devices, maxKeep)
		activeCount = len(act.devices)
	}
	act.expiresAt = now.Add(window)

	if activeCount >= threshold {
		s.egressBusy[k] = now.Add(window)
	}
	busy := now.Before(s.egressBusy[k])
	return opentivec.EgressStats{
		RawDevices:    len(es.devices),
		ActiveDevices: activeCount,
		DeviceActive:  deviceActive,
		Busy:          busy,
	}, nil
}

// EgressStats implements opentivec.EgressActivityStore.
func (s *Store) EgressStats(_ context.Context, owner, ipDigest string, window time.Duration, now time.Time) (opentivec.EgressStats, error) {
	if ipDigest == "" || window <= 0 {
		return opentivec.EgressStats{}, nil
	}
	cutoffMs := now.Add(-window).UnixMilli()
	k := egressKey(owner, ipDigest)

	s.mu.RLock()
	defer s.mu.RUnlock()

	raw := 0
	if es := s.egressDevs[k]; es != nil && now.Before(es.expiresAt) {
		for _, ts := range es.devices {
			if ts > cutoffMs {
				raw++
			}
		}
	}
	active := 0
	if act := s.egressAct[k]; act != nil && now.Before(act.expiresAt) {
		ss := s.egressSlots[k]
		if ss != nil && now.Before(ss.expiresAt) && len(ss.slots) > 0 {
			seenSlots := make(map[string]struct{}, len(act.devices))
			for dev, ts := range act.devices {
				if ts <= cutoffMs {
					continue
				}
				sl := ss.slots[dev]
				if sl == "" {
					sl = dev
				}
				seenSlots[sl] = struct{}{}
			}
			active = len(seenSlots)
		} else {
			for _, ts := range act.devices {
				if ts > cutoffMs {
					active++
				}
			}
		}
	}
	busy := now.Before(s.egressBusy[k])
	return opentivec.EgressStats{
		RawDevices:    raw,
		ActiveDevices: active,
		Busy:          busy,
	}, nil
}

// graceActiveLocked reports whether the grace key of ban is active. A release key of the ban's
// site also covers lifts in the ban's tenant.
func (s *Store) graceActiveLocked(ban opentivec.Ban, now time.Time) bool {
	keys := []string{ban.GraceKey}
	if id, ok := strings.CutPrefix(ban.GraceKey, opentivec.Owner(ban.Host, "")+"|"); ok && ban.Tenant != "" {
		keys = append(keys, opentivec.TenantScope(ban.Tenant)+"|"+id)
	}
	return slices.ContainsFunc(keys, func(key string) bool {
		return now.Before(s.graceKeys[key]) || now.Before(s.releaseMarks[key].expiresAt)
	})
}

func idKey(id opentivec.Identifier) string {
	return id.Kind + "|" + id.Digest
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

func releaseKey(scope string, id opentivec.Identifier) string {
	return scope + "|" + id.Kind + "|" + id.Digest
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

func probChurnKey(owner, deviceDigest, tokenDigest string) string {
	return owner + "|" + deviceDigest + "|" + tokenDigest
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
		return 4
	default:
		return 3 // Custom strong identifiers follow sessions and precede IP.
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

func mergeIdentifiers(known, ids []opentivec.Identifier) (merged, added []opentivec.Identifier) {
	seen := make(map[string]bool, len(known)+len(ids))
	out := make([]opentivec.Identifier, 0, len(known)+len(ids))
	for _, id := range known {
		key := id.Kind + ":" + id.Digest
		if !seen[key] {
			seen[key] = true
			out = append(out, id)
		}
	}
	firstNew := len(out)
	for _, id := range ids {
		key := id.Kind + ":" + id.Digest
		if !seen[key] {
			seen[key] = true
			out = append(out, id)
		}
	}
	return out, out[firstNew:]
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

// uniqueIdentifiers merges repeated identifiers and keeps the longest TTL of each.
func uniqueIdentifiers(ids []opentivec.Identifier) []opentivec.Identifier {
	out := make([]opentivec.Identifier, 0, len(ids))
	for _, id := range ids {
		i := slices.IndexFunc(out, func(known opentivec.Identifier) bool {
			return known.Kind == id.Kind && known.Digest == id.Digest
		})
		if i < 0 {
			out = append(out, id)
			continue
		}
		out[i].TTLMs = max(out[i].TTLMs, id.TTLMs)
	}
	return out
}

func newID() string {
	buf := make([]byte, 8)
	_, _ = rand.Read(buf)
	return hex.EncodeToString(buf)
}

// Package redis provides a Redis-backed implementation of opentivec.Store using go-redis/v9.
//
// Scope boundary: this package manages a single Redis key layout for entity bans,
// co-occurrence edges, repeat-ban history, lift release marks, device fingerprints,
// twin probation, busy-egress tracking, identity baselines, and the entity
// risk/quota/hold/isolated-ban ledger. Legacy dual-layout rolling migrations and static IP-rule/platform allowlist
// exception keys are outside opentivec and must be managed by the caller or integration
// adapter. Production deployments sharing legacy behavior-lift release keys should
// configure WithReleaseSegment("lift-behavior").
//
// PutBan, InheritBan and LiftEntity can return redis.TxFailedErr if a concurrent
// update invalidates the entity's membership, or if it moves an identifier or extends
// its ban beyond the one being written. PutBan and InheritBan also return it if the entity
// was extended or otherwise changed meanwhile. PutBan calls that race to create an entity for
// the same identifier retry and join a single entity. With cluster hash tags, the
// entity, its pointers and its other cross-slot references commit separately, in that
// order: pointers are still replaced only if unchanged, and the entity is restored if they
// are not, but a change to the entity that an identifier leaves is no longer noticed once
// they are. Until the pointers are settled, other updates of the entity wait. If PutBan fails
// after the ban took effect, repeating it completes the ban history, and repeating a failed
// LiftEntity completes the lift. Multi-key ledger
// Lua operations require either a standalone Redis instance or all keys in a single
// Cluster hash slot.
package redis

import (
	"bytes"
	"cmp"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"maps"
	"math"
	"slices"
	"strconv"
	"strings"
	"time"

	goredis "github.com/redis/go-redis/v9"

	"github.com/yaklang/opentivec"
	"github.com/yaklang/opentivec/fingerprint"
)

const (
	defaultPrefix           = "otv:"
	defaultReleaseSegment   = "release"
	defaultTimeout          = 150 * time.Millisecond
	historyWindow           = 7 * 24 * time.Hour
	maxBan                  = 7 * 24 * time.Hour
	minBanMs                = int64(1000)
	releaseTTL              = 10 * time.Minute
	maxEdges                = 64
	maxClaimScan            = 1000
	fingerprintTTL          = 30 * 24 * time.Hour
	networkTTL              = 7 * 24 * time.Hour
	churnWindow             = 24 * time.Hour
	maxPerNetwork           = 200
	twinWatch               = 7 * 24 * time.Hour
	maxProbationsPerDevice  = 16
	minEgressTracked        = 64
	minEgressBucketsTracked = 1024
	maxChurnEvents          = 64
	maxAnchorBytes          = 8192
	maxEgressIntervals      = 64
	pendingPoll             = 2 * time.Millisecond
	baselineAttempts        = 16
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
	_ opentivec.IdentityBaselineStore     = (*Store)(nil)
)

// Option configures a Redis Store.
type Option func(*Store)

// WithPrefix sets the Redis key prefix (default "otv:").
func WithPrefix(prefix string) Option {
	return func(s *Store) {
		s.prefix = prefix
	}
}

// WithTimeout sets the per-operation Redis timeout (default 150ms).
func WithTimeout(d time.Duration) Option {
	return func(s *Store) {
		if d > 0 {
			s.timeout = d
		}
	}
}

// WithMachineNetworkLimit sets the maximum number of networks remembered per owner.
// Nonpositive values leave the default (opentivec.DefaultMaxMachineNetworks) unchanged.
func WithMachineNetworkLimit(limit int) Option {
	return func(s *Store) {
		if limit > 0 {
			s.maxMachineNets = limit
		}
	}
}

// WithClusterHashTags enables or disables Redis Cluster hash-tag key layouts (default false).
func WithClusterHashTags(enabled bool) Option {
	return func(s *Store) {
		s.clusterHashTags = enabled
	}
}

// WithStrictClusterSlots enforces single-slot validation before executing multi-key
// ledger Lua scripts (CommitRiskAndHold, PutIsolatedBan, IsIsolatedBanned, LiftIsolatedBan),
// returning ErrCrossSlot if keys span multiple Redis Cluster hash slots.
// This check is always active automatically when the underlying client is a *goredis.ClusterClient.
func WithStrictClusterSlots(enabled bool) Option {
	return func(s *Store) {
		s.strictClusterSlots = enabled
	}
}

// WithReleaseSegment sets the key segment used for release mark keys (default "release").
func WithReleaseSegment(segment string) Option {
	return func(s *Store) {
		if segment != "" {
			s.releaseSegment = segment
		}
	}
}

// WithIDGenerator overrides the random entity ID generator (defaults to 16 lowercase hex chars).
func WithIDGenerator(fn func() string) Option {
	return func(s *Store) {
		if fn != nil {
			s.newIDFn = fn
		}
	}
}

// WithExternalBanChecker attaches an optional external active-ban resolver (such as a scored
// entity ban store outside opentivec's built-in ban:id pointers) used by pre-ban anchors and
// recovery lookups.
func WithExternalBanChecker(fn opentivec.ExternalBanChecker) Option {
	return func(s *Store) {
		s.externalBanChecker = fn
	}
}

// Store is a Redis-backed opentivec.Store.
type Store struct {
	client             goredis.UniversalClient
	prefix             string
	timeout            time.Duration
	clusterHashTags    bool
	strictClusterSlots bool
	maxMachineNets     int
	releaseSegment     string
	newIDFn            func() string
	externalBanChecker opentivec.ExternalBanChecker
}

// New creates a Redis-backed Store with the given client and options.
func New(client goredis.UniversalClient, opts ...Option) *Store {
	s := &Store{
		client:         client,
		prefix:         defaultPrefix,
		timeout:        defaultTimeout,
		releaseSegment: defaultReleaseSegment,
		newIDFn:        newID,
		maxMachineNets: opentivec.DefaultMaxMachineNetworks,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(s)
		}
	}
	return s
}

func (s *Store) withTimeout(ctx context.Context) (context.Context, context.CancelFunc) {
	if s.timeout > 0 {
		return context.WithTimeout(ctx, s.timeout)
	}
	return context.WithCancel(ctx)
}

func (s *Store) tag(v string) string {
	if s.clusterHashTags {
		return "{" + v + "}"
	}
	return v
}

func (s *Store) idKey(scope string, id opentivec.Identifier) string {
	return s.prefix + "ban:id:" + s.tag(scope) + ":" + id.Kind + ":" + id.Digest
}

// idOwnerKey remembers the latest ban entity that claimed id in scope for at least historyWindow,
// sharing the slot of idKey so LiftEntity can still tell after idKey expires whether a later ban
// reassigned id to another entity.
func (s *Store) idOwnerKey(scope string, id opentivec.Identifier) string {
	return s.prefix + "ban:idowner:" + s.tag(scope) + ":" + id.Kind + ":" + id.Digest
}

func (s *Store) entityKey(entity string) string {
	return s.prefix + "ban:e:" + s.tag(entity)
}

// pendingKey marks an entity whose pointers are not settled yet. It shares the entity's slot
// and is used only with cluster hash tags.
func (s *Store) pendingKey(entity string) string {
	return s.entityKey(entity) + ":pending"
}

// unrecordedKey lists the offenses of an entity that are not in its identifiers' histories yet,
// each as the mark of the update that added it and the history key. It shares the entity's slot
// and is used only with cluster hash tags.
func (s *Store) unrecordedKey(entity string) string {
	return s.entityKey(entity) + ":unrecorded"
}

// liftKey keeps the fields of a lifted entity until everything that referred to it is cleaned
// up. It shares the entity's slot and is used only with cluster hash tags.
func (s *Store) liftKey(entity string) string {
	return s.entityKey(entity) + ":lift"
}

func (s *Store) indexKey(scope string) string {
	return s.prefix + "ban:idx:" + s.tag(scope)
}

func (s *Store) historyKey(owner string, id opentivec.Identifier) string {
	return s.prefix + "ban:n:" + s.tag(owner+":"+id.Kind+":"+id.Digest)
}

func (s *Store) edgeKey(owner string, id opentivec.Identifier) string {
	return s.prefix + "ban:edge:" + s.tag(owner+":"+id.Kind+":"+id.Digest)
}

func (s *Store) liftedKey(host, entity string) string {
	return s.prefix + "ban:lifted:" + s.tag(opentivec.SiteScope(host)) + ":" + entity
}

func (s *Store) releasePrefix(scope string) string {
	return s.prefix + "ban:" + s.releaseSegment + ":" + s.tag(scope) + ":"
}

func (s *Store) releaseKey(scope string, id opentivec.Identifier) string {
	return s.releasePrefix(scope) + id.Kind + ":" + id.Digest
}

// graceKeys returns the keys that suppress ban while any of them exists. A release key of the
// ban's site also covers lifts in the ban's tenant.
func (s *Store) graceKeys(ban opentivec.Ban) []string {
	if ban.GraceKey == "" {
		return nil
	}
	keys := []string{ban.GraceKey}
	if id, ok := strings.CutPrefix(ban.GraceKey, s.releasePrefix(opentivec.Owner(ban.Host, ""))); ok && ban.Tenant != "" {
		keys = append(keys, s.releasePrefix(opentivec.TenantScope(ban.Tenant))+id)
	}
	return keys
}

// graceActive checks the keys one by one because they can live in different slots.
func graceActive(ctx context.Context, client goredis.Cmdable, keys []string) (bool, error) {
	for _, key := range keys {
		n, err := client.Exists(ctx, key).Result()
		if err != nil || n != 0 {
			return n != 0, err
		}
	}
	return false, nil
}

// IDKey returns the Redis key used for an identifier ban pointer.
func (s *Store) IDKey(scope string, id opentivec.Identifier) string {
	return s.idKey(scope, id)
}

// EntityKey returns the Redis key used for a ban entity hash.
func (s *Store) EntityKey(entity string) string {
	return s.entityKey(entity)
}

// IndexKey returns the Redis key used for a scope's ban index zset.
func (s *Store) IndexKey(scope string) string {
	return s.indexKey(scope)
}

// HistoryKey returns the Redis key used for repeat-offense escalation history.
func (s *Store) HistoryKey(owner string, id opentivec.Identifier) string {
	return s.historyKey(owner, id)
}

// EdgeKey returns the Redis key used for co-occurrence edges of an identifier.
func (s *Store) EdgeKey(owner string, id opentivec.Identifier) string {
	return s.edgeKey(owner, id)
}

// LiftedKey returns the Redis key used for a lifted ban entity marker.
func (s *Store) LiftedKey(host, entity string) string {
	return s.liftedKey(host, entity)
}

// ReleaseKey returns the Redis key used for an identifier's post-lift release mark in
// scope, which is the scope of the lifted ban: Owner(host, "") or TenantScope(tenant).
func (s *Store) ReleaseKey(scope string, id opentivec.Identifier) string {
	return s.releaseKey(scope, id)
}

func (s *Store) fpKey(owner, deviceDigest string) string {
	return s.prefix + "dev:fp:" + s.tag(owner+":"+deviceDigest)
}

func (s *Store) fpMetaKey(owner, deviceDigest string) string {
	return s.prefix + "dev:fpm:" + s.tag(owner+":"+deviceDigest)
}

func (s *Store) fpViewKey(owner, deviceDigest string) string {
	return s.prefix + "dev:fpv:" + s.tag(owner+":"+deviceDigest)
}

// fpViewOwnersKey lists the owners that currently hold a preserved fingerprint anchor for the device.
func (s *Store) fpViewOwnersKey(deviceDigest string) string {
	return s.prefix + "dev:fpvowners:" + s.tag(deviceDigest)
}

func (s *Store) probFPKey(owner, deviceDigest, tokenDigest string) string {
	return s.prefix + "dev:pfp:" + s.tag(owner+":"+deviceDigest) + ":" + tokenDigest
}

func (s *Store) netKey(owner, network string) string {
	return s.prefix + "dev:net:" + s.tag(owner+":"+network)
}

func (s *Store) flaggedNetKey(owner, network string) string {
	return s.prefix + "dev:fnet:" + s.tag(owner+":"+network)
}

// deviceBanSitesKey lists the sites that may hold a ban on the device.
func (s *Store) deviceBanSitesKey(deviceDigest string) string {
	return s.prefix + "dev:fsites:" + s.tag(deviceDigest)
}

// deviceNetworksKey maps each owner that observed the device to the last network it saw.
func (s *Store) deviceNetworksKey(deviceDigest string) string {
	return s.prefix + "dev:lastnets:" + s.tag(deviceDigest)
}

// Churn keys are sorted sets of churn times. They use new names because the former
// "dev:churn:" and "dev:pchurn:" keys were plain counters.
func (s *Store) churnKey(owner, deviceDigest string) string {
	return s.prefix + "dev:churnlog:" + s.tag(owner+":"+deviceDigest)
}

func (s *Store) sigKey(owner, deviceDigest, tokenDigest string) string {
	return s.prefix + "dev:sig:" + s.tag(owner+":"+deviceDigest) + ":" + tokenDigest
}

func (s *Store) probChurnKey(owner, deviceDigest, tokenDigest string) string {
	return s.prefix + "dev:pchurnlog:" + s.tag(owner+":"+deviceDigest) + ":" + tokenDigest
}

func (s *Store) recKey(owner, deviceDigest string) string {
	return s.prefix + "dev:probation:" + s.tag(owner+":"+deviceDigest)
}

func (s *Store) baselineKey(owner, strongID string) string {
	return s.prefix + "ident:base:" + s.tag(owner+":"+strongID)
}

func (s *Store) egressDevKey(owner, ipDigest string) string {
	return s.prefix + "egress:dev:" + s.tag(owner+":"+ipDigest)
}

func (s *Store) egressActKey(owner, ipDigest string) string {
	return s.prefix + "egress:act:" + s.tag(owner+":"+ipDigest)
}

func (s *Store) egressBktKey(owner, ipDigest string) string {
	return s.prefix + "egress:bkt:" + s.tag(owner+":"+ipDigest)
}

func (s *Store) egressSlotKey(owner, ipDigest string) string {
	return s.prefix + "egress:slot:" + s.tag(owner+":"+ipDigest)
}

func (s *Store) egressBusyKey(owner, ipDigest string) string {
	return s.prefix + "egress:busy:" + s.tag(owner+":"+ipDigest)
}

type banSyncInfo struct {
	deviceTTLMs map[string]int64
	prevEntity  map[string]string
}

// PutBan records or extends a ban entity for ids.
func (s *Store) PutBan(ctx context.Context, ban opentivec.Ban, ids []opentivec.Identifier, now time.Time) (string, error) {
	if s.client == nil {
		return "", opentivec.ErrStoreUnavailable
	}
	if len(ids) == 0 {
		return "", nil
	}
	ctx, cancel := s.withTimeout(ctx)
	defer cancel()

	// A caller that loses the race to create an entity joins the winner's entity. Stale
	// extensions of an entity that already existed, or that is gone again, stay rejected.
	lostCreate, joined := false, ""
	for {
		entity, target, syncInfo, err := s.tryPutBan(ctx, ban, ids, now, joined)
		if !errors.Is(err, goredis.TxFailedErr) {
			if err == nil && entity != "" {
				s.indexBannedDevices(ctx, ban.Scope(), ids, now)
				s.syncDeviceAnchorsOnBan(ctx, ban.Host, ban.Tenant, ban.Scope(), entity, syncInfo, now)
			}
			return entity, err
		}
		if (target != "" && !lostCreate) || (joined != "" && target != joined) {
			return "", err
		}
		lostCreate, joined = true, target
	}
}

// tryPutBan makes one attempt at PutBan. It also returns the active entity it found, or ""
// if it had to create one. A non-empty joined rejects any other outcome than extending it.
func (s *Store) tryPutBan(ctx context.Context, ban opentivec.Ban, ids []opentivec.Identifier, now time.Time, joined string) (string, string, banSyncInfo, error) {
	localIDs := uniqueIdentifiers(ids)
	scope := ban.Scope()
	host := opentivec.SiteScope(ban.Host)
	owner := opentivec.Owner(ban.Host, ban.Tenant)
	nowMs := now.UnixMilli()

	graceKeys := s.graceKeys(ban)
	if active, err := graceActive(ctx, s.client, graceKeys); err != nil || active {
		return "", "", banSyncInfo{}, err
	}

	pointers := make([]string, len(localIDs))
	ownerKeys := make([]string, len(localIDs))
	for i, id := range localIDs {
		pointers[i] = s.idKey(scope, id)
		ownerKeys[i] = s.idOwnerKey(scope, id)
	}
	pointed, lasts, lastOwners, err := readPointersAndOwners(ctx, s.client, pointers, ownerKeys)
	if err != nil {
		return "", "", banSyncInfo{}, err
	}
	entities := distinctEntities(pointed)
	// Pointers can outlive their entity, so join the first one that is still active.
	var entity string
	active := make(map[string]activeBan)
	for _, candidate := range entities {
		found, err := s.readActiveBan(ctx, candidate, nowMs)
		if err != nil {
			return "", "", banSyncInfo{}, err
		}
		if found.leftMs <= 0 {
			continue
		}
		active[candidate] = found
		if entity == "" {
			entity = candidate
		}
	}
	fields := active[entity].fields

	var known []opentivec.Identifier
	recorded := banOwners{all: []string{owner}}
	createdMs, expiresMs, level := nowMs, int64(0), 1
	since := make(map[string]int64)
	if entity != "" {
		if err := json.Unmarshal([]byte(fields["ids"]), &known); err != nil {
			return "", "", banSyncInfo{}, err
		}
		if recorded, err = entityOwners(fields); err != nil {
			return "", "", banSyncInfo{}, err
		}
		createdMs, _ = strconv.ParseInt(fields["created_ms"], 10, 64)
		maps.Copy(since, active[entity].since)
		expiresMs = nowMs + active[entity].leftMs
		level, _ = strconv.Atoi(fields["level"])
		if ban.Reason == "" {
			ban.Reason = fields["reason"]
		}
		if ban.Source == "" {
			ban.Source = fields["source"]
		}
	}

	target := entity
	if joined != "" && target != joined {
		return "", target, banSyncInfo{}, goredis.TxFailedErr
	}
	var history []string
	if target == "" {
		if s.newIDFn != nil {
			entity = s.newIDFn()
		} else {
			entity = newID()
		}
		for _, id := range localIDs {
			history = append(history, s.historyKey(owner, id))
		}
		if level, err = nextLevel(ctx, s.client.Pipeline(), history); err != nil {
			return "", "", banSyncInfo{}, err
		}
	}
	if level < 1 {
		level = 1
	}

	limits := make([]time.Duration, len(localIDs))
	owners := recorded.byIdentifier(known)
	sources := make(map[string]activeBan)
	moved := make(map[string][]opentivec.Identifier)      // Active entity -> identifiers leaving it.
	staleMoved := make(map[string][]opentivec.Identifier) // Older entity -> expired identifiers leaving it.
	syncInfo := banSyncInfo{
		deviceTTLMs: make(map[string]int64),
		prevEntity:  make(map[string]string),
	}
	for i := range localIDs {
		localIDs[i].TTLMs = scaleTTL(localIDs[i].TTLMs, level)
		source, _ := pointed[i].(string)
		current := active[source]
		setSince(since, localIDs[i], current.bannedSince(localIDs[i], nowMs), createdMs)
		localIDs[i].TTLMs = max(localIDs[i].TTLMs, current.pointerLeftMs(lasts[i]))
		limits[i] = max(lasts[i], time.Duration(localIDs[i].TTLMs)*time.Millisecond)
		if localIDs[i].Kind == opentivec.KindDevice && localIDs[i].Digest != "" {
			syncInfo.deviceTTLMs[localIDs[i].Digest] = localIDs[i].TTLMs
			if current.leftMs > 0 {
				syncInfo.prevEntity[localIDs[i].Digest] = source
			}
		}
		key := memberKey(localIDs[i])
		owners[key] = addOwners(owners[key], []string{owner})
		if current.leftMs > 0 && source != target {
			limits[i] = lasts[i] // Any extension changes the entity being left.
			others, err := entityOwners(current.fields)
			if err != nil {
				return "", "", banSyncInfo{}, err
			}
			owners[key] = addOwners(owners[key], others.of(localIDs[i]))
			sources[source] = current
			moved[source] = append(moved[source], localIDs[i])
		} else if current.leftMs <= 0 {
			if prevOwner, _, _ := parseIDOwner(lastOwners[i]); prevOwner != "" && prevOwner != entity {
				staleMoved[prevOwner] = append(staleMoved[prevOwner], localIDs[i])
			}
		}
		expiresMs = max(expiresMs, nowMs+localIDs[i].TTLMs)
	}
	merged, added := mergeIdentifiers(known, localIDs)
	encoded, _ := json.Marshal(merged)
	entityTTL := max(time.Duration(expiresMs-nowMs)*time.Millisecond, time.Second)
	ownerTTL := max(entityTTL, historyWindow)

	setEntity := func(pipe goredis.Pipeliner) {
		pipe.HSet(ctx, s.entityKey(entity),
			"scope", scope,
			"host", host,
			"tenant", ban.Tenant,
			"source", ban.Source,
			"reason", ban.Reason,
			"level", level,
			"created_ms", createdMs,
			"expires_ms", expiresMs,
			"ids", string(encoded),
		)
		s.setOwners(ctx, pipe, entity, recorded, owners)
		if !maps.Equal(since, active[target].since) {
			encoded, _ := json.Marshal(since)
			pipe.HSet(ctx, s.entityKey(entity), "since", string(encoded))
		}
		pipe.PExpire(ctx, s.entityKey(entity), entityTTL)
	}
	setPointers := func(pipe goredis.Pipeliner) {
		for _, id := range localIDs {
			ttl := time.Duration(id.TTLMs) * time.Millisecond
			claimedMs := createdMs
			if ms, ok := since[memberKey(id)]; ok {
				claimedMs = ms
			}
			pipe.Set(ctx, s.idKey(scope, id), entity, ttl)
			pipe.Set(ctx, s.idOwnerKey(scope, id), formatIDOwner(entity, claimedMs), ownerTTL)
		}
		pipe.ZAdd(ctx, s.indexKey(scope), goredis.Z{Score: float64(expiresMs), Member: entity})
		pipe.ZRemRangeByScore(ctx, s.indexKey(scope), "-inf", strconv.FormatInt(nowMs, 10))
	}

	if target == "" {
		if err := s.createBan(ctx, entity, graceKeys, pointers, entities, history, level, staleMoved, setEntity, setPointers); err != nil {
			return "", "", banSyncInfo{}, err
		}
		return entity, "", syncInfo, nil
	}
	for _, id := range added {
		if id.Kind == opentivec.KindSubject {
			history = append(history, s.historyKey(owner, id))
		}
	}
	update := pointerUpdate{keys: pointers, read: pointed, limits: limits, sources: sources, moved: moved, history: history, write: setPointers}
	entity, err = s.commitBan(ctx, entity, active[entity], graceKeys, update, func(hash, refs goredis.Pipeliner) {
		setEntity(hash)
		for _, id := range known {
			if !slices.ContainsFunc(localIDs, func(cur opentivec.Identifier) bool { return memberKey(cur) == memberKey(id) }) {
				refreshOwnerTTLScript.Eval(ctx, refs, []string{s.idOwnerKey(scope, id)}, entity, ownerTTL.Milliseconds())
			}
		}
		for source, ids := range moved {
			s.removeIdentifiers(ctx, refs, source, sources[source].fields, ids)
		}
		for prev, gone := range staleMoved {
			s.queueRemoval(ctx, refs, prev, nil, 0, gone)
		}
	})
	return entity, target, syncInfo, err
}

// activeBan holds an entity's stored fields and remaining time. The zero value is an inactive entity.
type activeBan struct {
	fields map[string]string
	leftMs int64
	since  map[string]int64
}

// bannedSince returns when id's ban through b began, or nowMs if b is inactive.
func (b activeBan) bannedSince(id opentivec.Identifier, nowMs int64) int64 {
	if b.leftMs <= 0 {
		return nowMs
	}
	return earliestSince(b.fields, b.since, id)
}

// entitySince decodes when identifiers of an entity were banned, in Unix milliseconds. The
// "since" field lists only those whose ban did not begin with the entity.
func entitySince(fields map[string]string) (map[string]int64, error) {
	raw := fields["since"]
	if raw == "" {
		return nil, nil
	}
	var since map[string]int64
	err := json.Unmarshal([]byte(raw), &since)
	return since, err
}

func setSince(since map[string]int64, id opentivec.Identifier, ms, createdMs int64) {
	key := id.Kind + ":" + id.Digest
	if ms == createdMs {
		delete(since, key)
		return
	}
	since[key] = ms
}

// earliestSince returns when the first of ids was banned under the entity stored in fields.
func earliestSince(fields map[string]string, since map[string]int64, ids ...opentivec.Identifier) int64 {
	createdMs, _ := strconv.ParseInt(fields["created_ms"], 10, 64)
	earliest := int64(math.MaxInt64)
	for _, id := range ids {
		ms, ok := since[id.Kind+":"+id.Digest]
		if !ok {
			ms = createdMs
		}
		earliest = min(earliest, ms)
	}
	return earliest
}

func (s *Store) readActiveBan(ctx context.Context, entity string, nowMs int64) (activeBan, error) {
	fields, err := s.client.HGetAll(ctx, s.entityKey(entity)).Result()
	if err != nil {
		return activeBan{}, err
	}
	expiresMs, _ := strconv.ParseInt(fields["expires_ms"], 10, 64)
	if expiresMs <= nowMs {
		return activeBan{}, nil
	}
	since, err := entitySince(fields)
	if err != nil {
		return activeBan{}, err
	}
	return activeBan{fields, expiresMs - nowMs, since}, nil
}

// pointerLeftMs returns how long an identifier stays banned through a pointer that lasts for
// ttl. The pointer outlives the entity when the caller's clock runs ahead of the server's.
func (b activeBan) pointerLeftMs(ttl time.Duration) int64 {
	return min(ttl.Milliseconds(), b.leftMs)
}

// removeIdentifiersScript removes the members in ARGV after the first two from the entity in
// KEYS[1] with ID ARGV[1] and drops the entity once it has no identifiers left. ListBans ignores
// the index entry, which expires by its score. Otherwise the entity expires with the last
// pointer to it among the remaining KEYS, or after ARGV[2] milliseconds if that is later. It
// keeps its expiry if neither is known, and is not written at all if the members have left.
var removeIdentifiersScript = goredis.NewScript(`
local ids = redis.call("HGET", KEYS[1], "ids")
if not ids then
	return 0
end
local removed = {}
for i = 3, #ARGV do
	removed[ARGV[i]] = true
end
local former = cjson.decode(ids)
local kept = {}
for _, id in ipairs(former) do
	if not removed[id.kind .. ":" .. id.digest] then
		kept[#kept + 1] = id
	end
end
if #kept == #former then
	return 0
end
if #kept == 0 then
	return redis.call("DEL", KEYS[1])
end
redis.call("HSET", KEYS[1], "ids", cjson.encode(kept))
local left = tonumber(ARGV[2])
for i = 2, #KEYS do
	if redis.call("GET", KEYS[i]) == ARGV[1] then
		left = math.max(left, redis.call("PTTL", KEYS[i]))
	end
end
-- expires_ms follows the clock of the callers, so shift it by the change of the key's TTL.
local ttl = redis.call("PTTL", KEYS[1])
if left > 0 and left < ttl then
	redis.call("HINCRBY", KEYS[1], "expires_ms", left - ttl)
	redis.call("PEXPIRE", KEYS[1], left)
end
return 0
`)

// removeIdentifiers queues the removal of ids from entity, whose stored fields were read before.
// With cluster hash tags the pointers live in another slot, so the entity keeps its expiry.
func (s *Store) removeIdentifiers(ctx context.Context, pipe goredis.Pipeliner, entity string, fields map[string]string, ids []opentivec.Identifier) {
	var pointers []string
	if !s.clusterHashTags {
		pointers = s.remainingPointers(fields, ids)
	}
	s.queueRemoval(ctx, pipe, entity, pointers, 0, ids)
}

func (s *Store) queueRemoval(ctx context.Context, pipe goredis.Pipeliner, entity string, pointers []string, leftMs int64, ids []opentivec.Identifier) {
	args := []any{entity, leftMs}
	for _, id := range ids {
		args = append(args, memberKey(id))
	}
	removeIdentifiersScript.Eval(ctx, pipe, append([]string{s.entityKey(entity)}, pointers...), args...)
}

// remainingPointers returns the pointer keys of an entity's identifiers other than ids.
func (s *Store) remainingPointers(fields map[string]string, ids []opentivec.Identifier) []string {
	var known []opentivec.Identifier
	_ = json.Unmarshal([]byte(fields["ids"]), &known)
	var keys []string
	for _, id := range known {
		if !slices.ContainsFunc(ids, func(gone opentivec.Identifier) bool { return memberKey(gone) == memberKey(id) }) {
			keys = append(keys, s.idKey(fields["scope"], id))
		}
	}
	return keys
}

// removeAndShorten removes ids, whose pointers have moved, from entity and lets it expire with
// its last remaining pointer. It is for cluster hash tags, where a script cannot read both.
// Every extension writes the entity before its pointers and is pending in between, so the
// pointers read here are current if the entity is neither pending nor written meanwhile.
// Otherwise it fails and changes nothing.
func (s *Store) removeAndShorten(ctx context.Context, entity string, ids []opentivec.Identifier) error {
	key := s.entityKey(entity)
	return s.client.Watch(ctx, func(tx *goredis.Tx) error {
		pending, err := tx.Exists(ctx, s.pendingKey(entity)).Result()
		if err != nil {
			return err
		}
		if pending != 0 {
			return errPending
		}
		fields, err := tx.HGetAll(ctx, key).Result()
		if err != nil {
			return err
		}
		values, lasts, err := readPointers(ctx, s.client, s.remainingPointers(fields, ids))
		if err != nil {
			return err
		}
		var left time.Duration
		for i, value := range values {
			if value == entity {
				left = max(left, lasts[i])
			}
		}
		_, err = tx.TxPipelined(ctx, func(pipe goredis.Pipeliner) error {
			s.queueRemoval(ctx, pipe, entity, nil, left.Milliseconds(), ids)
			return nil
		})
		return err
	}, key)
}

// memberKey identifies id within an entity.
func memberKey(id opentivec.Identifier) string {
	return id.Kind + ":" + id.Digest
}

func addOwners(owners, more []string) []string {
	out := slices.Clone(owners)
	for _, owner := range more {
		if !slices.Contains(out, owner) {
			out = append(out, owner)
		}
	}
	return out
}

func formatIDOwner(entity string, claimedMs int64) string {
	return entity + ":" + strconv.FormatInt(claimedMs, 10)
}

func parseIDOwner(raw string) (entity string, claimedMs int64, hasMs bool) {
	if raw == "" {
		return "", 0, false
	}
	if i := strings.LastIndexByte(raw, ':'); i > 0 {
		if ms, err := strconv.ParseInt(raw[i+1:], 10, 64); err == nil {
			return raw[:i], ms, true
		}
	}
	return raw, 0, false
}

// refreshOwnerTTLScript extends an idowner key's TTL while it still belongs to ARGV[1],
// so the ownership record outlives renewals of that entity via other members.
var refreshOwnerTTLScript = goredis.NewScript(`
local cur = redis.call("GET", KEYS[1])
if not cur or cur == "" then
	return 0
end
local owner = string.match(cur, "^(.*):%d+$") or cur
if owner == ARGV[1] then
	local ttl = redis.call("PTTL", KEYS[1])
	local want = tonumber(ARGV[2])
	if ttl >= 0 and ttl < want then
		redis.call("PEXPIRE", KEYS[1], want)
	end
end
return 0
`)

// readPointers returns the entity that each pointer references, or nil, and how long the
// pointer lasts.
func readPointers(ctx context.Context, client goredis.Cmdable, keys []string) ([]any, []time.Duration, error) {
	values, lasts, _, err := readPointersAndOwners(ctx, client, keys, nil)
	return values, lasts, err
}

func readPointersAndOwners(ctx context.Context, client goredis.Cmdable, keys, ownerKeys []string) ([]any, []time.Duration, []string, error) {
	pipe := client.Pipeline()
	gets := make([]*goredis.StringCmd, len(keys))
	ttls := make([]*goredis.DurationCmd, len(keys))
	for i, key := range keys {
		gets[i] = pipe.Get(ctx, key)
		ttls[i] = pipe.PTTL(ctx, key)
	}
	ownerGets := make([]*goredis.StringCmd, len(ownerKeys))
	for i, key := range ownerKeys {
		ownerGets[i] = pipe.Get(ctx, key)
	}
	if _, err := pipe.Exec(ctx); err != nil && !errors.Is(err, goredis.Nil) {
		return nil, nil, nil, err
	}
	values := make([]any, len(keys))
	lasts := make([]time.Duration, len(keys))
	for i := range keys {
		value, err := gets[i].Result()
		if errors.Is(err, goredis.Nil) {
			continue
		}
		if err != nil {
			return nil, nil, nil, err
		}
		if lasts[i], err = ttls[i].Result(); err != nil {
			return nil, nil, nil, err
		}
		values[i] = value
	}
	owners := make([]string, len(ownerKeys))
	for i := range ownerKeys {
		val, err := ownerGets[i].Result()
		if errors.Is(err, goredis.Nil) {
			continue
		}
		if err != nil {
			return nil, nil, nil, err
		}
		owners[i] = val
	}
	return values, lasts, owners, nil
}

// pointerUpdate replaces pointers of one scope, based on a snapshot of them and of the
// entities that identifiers leave.
type pointerUpdate struct {
	keys    []string
	read    []any           // Entity that each key referenced, or nil.
	limits  []time.Duration // A pointer that lasts longer by now has been extended.
	sources map[string]activeBan
	moved   map[string][]opentivec.Identifier // Identifiers leaving each source.
	history []string                          // History keys that gain an offense.
	write   func(goredis.Pipeliner)
}

func (u pointerUpdate) checkPointers(ctx context.Context, client goredis.Cmdable) error {
	values, lasts, err := readPointers(ctx, client, u.keys)
	if err != nil {
		return err
	}
	for i := range u.keys {
		if values[i] != u.read[i] || lasts[i] > u.limits[i] {
			return goredis.TxFailedErr
		}
	}
	return nil
}

// checkSnapshot returns redis.TxFailedErr if the pointers or the entities being left changed.
func (s *Store) checkSnapshot(ctx context.Context, client goredis.Cmdable, u pointerUpdate) error {
	if len(u.keys) == 0 {
		return nil
	}
	if err := u.checkPointers(ctx, client); err != nil {
		return err
	}
	for source, read := range u.sources {
		if s.clusterHashTags {
			pending, err := client.Exists(ctx, s.pendingKey(source)).Result()
			if err != nil {
				return err
			}
			if pending != 0 {
				return goredis.TxFailedErr
			}
		}
		fields, err := client.HGetAll(ctx, s.entityKey(source)).Result()
		if err != nil {
			return err
		}
		if !maps.Equal(fields, read.fields) {
			return goredis.TxFailedErr
		}
	}
	return nil
}

// createBan publishes a new entity and counts its offenses, unless the pointers no longer
// reference exactly the inactive entities in stale or the history no longer yields level.
func (s *Store) createBan(ctx context.Context, entity string, graceKeys, pointers, stale, history []string, level int, staleMoved map[string][]opentivec.Identifier, setEntity, setPointers func(goredis.Pipeliner)) error {
	watch := pointers
	if s.clusterHashTags {
		active, err := graceActive(ctx, s.client, graceKeys)
		if err != nil {
			return err
		}
		if active {
			return goredis.TxFailedErr // The retry finds the grace key and skips the ban.
		}
		// Only the pointers and the index share a slot. Store the entity first: nothing
		// refers to it until its pointers are claimed.
		pipe := s.client.TxPipeline()
		setEntity(pipe)
		s.addUnrecorded(ctx, pipe, entity, newID(), history)
		if _, err := pipe.Exec(ctx); err != nil {
			return err
		}
	} else {
		watch = slices.Concat(pointers, history, graceKeys)
	}

	err := s.client.Watch(ctx, func(tx *goredis.Tx) error {
		values, err := tx.MGet(ctx, pointers...).Result()
		if err != nil {
			return err
		}
		if !slices.Equal(distinctEntities(values), stale) {
			return goredis.TxFailedErr
		}
		if s.clusterHashTags {
			_, err = tx.TxPipelined(ctx, func(pipe goredis.Pipeliner) error {
				setPointers(pipe)
				return nil
			})
			return err
		}

		active, err := graceActive(ctx, tx, graceKeys)
		if err != nil {
			return err
		}
		if active {
			return goredis.TxFailedErr
		}
		current, err := nextLevel(ctx, tx.Pipeline(), history)
		if err != nil {
			return err
		}
		if current != level {
			return goredis.TxFailedErr
		}
		_, err = tx.TxPipelined(ctx, func(pipe goredis.Pipeliner) error {
			setEntity(pipe)
			setPointers(pipe)
			for _, key := range history {
				recordHistory(ctx, pipe, key)
			}
			for prev, gone := range staleMoved {
				s.queueRemoval(ctx, pipe, prev, nil, 0, gone)
			}
			return nil
		})
		return err
	}, watch...)
	if !s.clusterHashTags {
		return err
	}

	if errors.Is(err, goredis.TxFailedErr) {
		if delErr := s.client.Del(ctx, s.entityKey(entity), s.unrecordedKey(entity)).Err(); delErr != nil {
			return delErr
		}
	}
	if err != nil {
		return err
	}
	if len(staleMoved) > 0 {
		pipe := s.client.Pipeline()
		for prev, gone := range staleMoved {
			s.queueRemoval(ctx, pipe, prev, nil, 0, gone)
		}
		if _, err := pipe.Exec(ctx); err != nil {
			return err
		}
	}
	return s.recordUnrecorded(ctx, entity)
}

func unrecordedEntries(mark string, history []string) []any {
	entries := make([]any, len(history))
	for i, key := range history {
		entries[i] = mark + " " + key
	}
	return entries
}

// addUnrecorded queues the offenses that recordUnrecorded counts once the update is settled.
func (s *Store) addUnrecorded(ctx context.Context, pipe goredis.Pipeliner, entity, mark string, history []string) {
	if len(history) == 0 {
		return
	}
	pipe.SAdd(ctx, s.unrecordedKey(entity), unrecordedEntries(mark, history)...)
	pipe.PExpire(ctx, s.unrecordedKey(entity), historyWindow)
}

// recordOffenseScript counts an offense in the history in KEYS[1] unless KEYS[2] shows that it
// has been counted already.
var recordOffenseScript = goredis.NewScript(`
if not redis.call("SET", KEYS[2], "1", "NX", "PX", ARGV[1]) then
	return 0
end
redis.call("INCR", KEYS[1])
redis.call("PEXPIRE", KEYS[1], ARGV[1])
return 1
`)

// recordUnrecorded counts the offenses that settled updates of entity have not recorded yet,
// including those of earlier calls that failed. Repeating it does not count an offense twice.
func (s *Store) recordUnrecorded(ctx context.Context, entity string) error {
	pipe := s.client.TxPipeline()
	pending := pipe.Get(ctx, s.pendingKey(entity))
	members := pipe.SMembers(ctx, s.unrecordedKey(entity))
	if _, err := pipe.Exec(ctx); err != nil && !errors.Is(err, goredis.Nil) {
		return err
	}
	entries, err := members.Result()
	if err != nil {
		return err
	}

	pipe = s.client.Pipeline()
	var recorded []any
	for _, entry := range entries {
		mark, key, _ := strings.Cut(entry, " ")
		if mark == pending.Val() {
			continue // Its update can still be undone.
		}
		recordOffenseScript.Eval(ctx, pipe, []string{key, key + ":" + mark}, historyWindow.Milliseconds())
		recorded = append(recorded, entry)
	}
	if len(recorded) == 0 {
		return nil
	}
	if _, err := pipe.Exec(ctx); err != nil {
		return err
	}
	return s.client.SRem(ctx, s.unrecordedKey(entity), recorded...).Err()
}

// banOwners holds the owners that banned an entity. excluded lists those that did not ban a
// given identifier of it, by memberKey.
type banOwners struct {
	all      []string
	excluded map[string][]string
}

// of returns the owners that banned id.
func (o banOwners) of(id opentivec.Identifier) []string {
	excluded := o.excluded[memberKey(id)]
	return slices.DeleteFunc(slices.Clone(o.all), func(owner string) bool {
		return slices.Contains(excluded, owner)
	})
}

func (o banOwners) byIdentifier(ids []opentivec.Identifier) map[string][]string {
	owners := make(map[string][]string, len(ids))
	for _, id := range ids {
		owners[memberKey(id)] = o.of(id)
	}
	return owners
}

// entityOwners returns the owners whose history an entity's bans were recorded under.
// The "owners" field exists only once a second owner has extended the entity, and
// "excluded_owners" only once they banned different identifiers. Entities stored without the
// latter count every owner for every identifier.
func entityOwners(fields map[string]string) (banOwners, error) {
	var owners banOwners
	if raw := fields["owners"]; raw != "" {
		if err := json.Unmarshal([]byte(raw), &owners.all); err != nil {
			return banOwners{}, err
		}
	}
	if raw := fields["excluded_owners"]; raw != "" {
		if err := json.Unmarshal([]byte(raw), &owners.excluded); err != nil {
			return banOwners{}, err
		}
	}
	if last := opentivec.Owner(fields["host"], fields["tenant"]); !slices.Contains(owners.all, last) {
		owners.all = append(owners.all, last)
	}
	return owners, nil
}

// setOwners stores the owners of each identifier of entity if they differ from recorded.
func (s *Store) setOwners(ctx context.Context, pipe goredis.Pipeliner, entity string, recorded banOwners, owners map[string][]string) {
	all := recorded.all
	for _, key := range slices.Sorted(maps.Keys(owners)) {
		all = addOwners(all, owners[key])
	}
	if len(all) > len(recorded.all) {
		encoded, _ := json.Marshal(all)
		pipe.HSet(ctx, s.entityKey(entity), "owners", string(encoded))
	}
	excluded := make(map[string][]string)
	for key, banned := range owners {
		for _, owner := range all {
			if !slices.Contains(banned, owner) {
				excluded[key] = append(excluded[key], owner)
			}
		}
	}
	if !maps.EqualFunc(excluded, recorded.excluded, slices.Equal) {
		encoded, _ := json.Marshal(excluded)
		pipe.HSet(ctx, s.entityKey(entity), "excluded_owners", string(encoded))
	}
}

// errPending reports that another caller has not settled the pointers of an entity yet.
var errPending = errors.New("opentivec/redis: ban entity has a pending update")

// settleScript drops the pending mark in KEYS[1] if it still holds ARGV[1].
var settleScript = goredis.NewScript(`
if redis.call("GET", KEYS[1]) ~= ARGV[1] then
	return 0
end
return redis.call("DEL", KEYS[1])
`)

// restoreScript undoes an update of the entity in KEYS[1] whose pending mark in KEYS[2] still
// holds ARGV[1]. ARGV[2] is the entity's former remaining time, ARGV[3] its former identifiers
// and the rest are its former fields. Identifiers that have left it since are not restored.
var restoreScript = goredis.NewScript(`
if redis.call("GET", KEYS[2]) ~= ARGV[1] then
	return 0
end
redis.call("DEL", KEYS[2])
local ids = redis.call("HGET", KEYS[1], "ids")
redis.call("DEL", KEYS[1])
if not ids then
	return 0
end
local present = {}
for _, id in ipairs(cjson.decode(ids)) do
	present[id.kind .. ":" .. id.digest] = true
end
local former = cjson.decode(ARGV[3])
local kept = {}
for _, id in ipairs(former) do
	if present[id.kind .. ":" .. id.digest] then
		kept[#kept + 1] = id
	end
end
if #kept == 0 then
	return 0
end
redis.call("HSET", KEYS[1], unpack(ARGV, 4))
if #kept < #former then
	redis.call("HSET", KEYS[1], "ids", cjson.encode(kept))
end
redis.call("PEXPIRE", KEYS[1], ARGV[2])
return 1
`)

// restoreBan reverts entity to previous after its pointers could not be replaced.
func (s *Store) restoreBan(ctx context.Context, entity, mark string, previous activeBan, history []string) error {
	ctx, cancel := s.withTimeout(context.WithoutCancel(ctx))
	defer cancel()
	args := []any{mark, previous.leftMs, previous.fields["ids"]}
	for field, value := range previous.fields {
		args = append(args, field, value)
	}
	pipe := s.client.TxPipeline()
	if len(history) > 0 {
		pipe.SRem(ctx, s.unrecordedKey(entity), unrecordedEntries(mark, history)...)
	}
	restoreScript.Eval(ctx, pipe, []string{s.entityKey(entity), s.pendingKey(entity)}, args...)
	_, err := pipe.Exec(ctx)
	return err
}

// commitBan checks the entity and pointer snapshots used to compute additions or removals.
// An extension, inheritance or lift based on stale ones must not commit its side effects.
// With cluster hash tags it waits while another caller's update of the entity is pending.
func (s *Store) commitBan(ctx context.Context, entity string, previous activeBan, graceKeys []string, update pointerUpdate, write func(hash, refs goredis.Pipeliner)) (string, error) {
	for {
		committed, err := s.tryCommitBan(ctx, entity, previous, graceKeys, update, write)
		if !errors.Is(err, errPending) {
			return committed, err
		}
		select {
		case <-ctx.Done():
			return "", ctx.Err()
		case <-time.After(pendingPoll):
		}
	}
}

func (s *Store) tryCommitBan(ctx context.Context, entity string, previous activeBan, graceKeys []string, update pointerUpdate, write func(hash, refs goredis.Pipeliner)) (string, error) {
	key := s.entityKey(entity)
	watch := []string{key}
	if s.clusterHashTags {
		// The grace keys can live in a different slot from the entity.
		if active, err := graceActive(ctx, s.client, graceKeys); err != nil || active {
			return "", err
		}
		if err := s.checkSnapshot(ctx, s.client, update); err != nil {
			return "", err
		}
	} else {
		watch = append(watch, graceKeys...)
		watch = append(watch, update.keys...)
		for source := range update.sources {
			watch = append(watch, s.entityKey(source))
		}
	}

	var crossSlot goredis.Pipeliner
	mark := newID()
	err := s.client.Watch(ctx, func(tx *goredis.Tx) error {
		if !s.clusterHashTags {
			if active, err := graceActive(ctx, tx, graceKeys); err != nil || active {
				entity = ""
				return err
			}
		}
		if s.clusterHashTags {
			// The mark is not watched: setting it also writes the entity, and dropping it is harmless.
			pending, err := tx.Exists(ctx, s.pendingKey(entity)).Result()
			if err != nil {
				return err
			}
			if pending != 0 {
				return errPending
			}
		}
		current, err := tx.HGetAll(ctx, key).Result()
		if err != nil {
			return err
		}
		stale := current["ids"] != previous.fields["ids"] || current["owners"] != previous.fields["owners"] ||
			current["excluded_owners"] != previous.fields["excluded_owners"]
		if len(update.keys) > 0 {
			// Unlike a lift, an update writes or restores the other fields too.
			stale = !maps.Equal(current, previous.fields)
		}
		if stale {
			return goredis.TxFailedErr
		}
		if !s.clusterHashTags {
			if err := s.checkSnapshot(ctx, tx, update); err != nil {
				return err
			}
		}
		pipe := tx.TxPipeline()
		if s.clusterHashTags {
			// Publish pointers and indexes only after the single-slot EXEC wins.
			crossSlot = s.client.Pipeline()
			write(pipe, crossSlot)
			if len(update.keys) > 0 {
				// The mark outlasts this call and the undoing of its update.
				pipe.Set(ctx, s.pendingKey(entity), mark, 2*s.timeout)
				settleScript.Eval(ctx, crossSlot, []string{s.pendingKey(entity)}, mark)
				s.addUnrecorded(ctx, pipe, entity, mark, update.history)
			}
		} else {
			if update.write != nil {
				update.write(pipe)
			}
			for _, key := range update.history {
				recordHistory(ctx, pipe, key)
			}
			write(pipe, pipe)
		}
		_, err = pipe.Exec(ctx)
		return err
	}, watch...)
	if err != nil {
		return "", err
	}
	if crossSlot == nil {
		return entity, nil
	}
	if len(update.keys) > 0 {
		// The pointers and the index share a slot.
		err := s.client.Watch(ctx, func(tx *goredis.Tx) error {
			if err := update.checkPointers(ctx, tx); err != nil {
				return err
			}
			_, err := tx.TxPipelined(ctx, func(pipe goredis.Pipeliner) error {
				update.write(pipe)
				return nil
			})
			return err
		}, update.keys...)
		if errors.Is(err, goredis.TxFailedErr) {
			if undoErr := s.restoreBan(ctx, entity, mark, previous, update.history); undoErr != nil {
				return "", undoErr
			}
		}
		if err != nil {
			return "", err
		}
	}
	for source, ids := range update.moved {
		// If it fails, crossSlot still removes them. The entity then expires later than its
		// last pointer, which does not extend any ban.
		_ = s.removeAndShorten(ctx, source, ids)
	}
	if _, err = crossSlot.Exec(ctx); err != nil || len(update.keys) == 0 {
		return entity, err
	}
	// Offenses of an entity that identifiers left are no longer found through their pointers.
	for source := range update.sources {
		if err := s.recordUnrecorded(ctx, source); err != nil {
			return entity, err
		}
	}
	return entity, s.recordUnrecorded(ctx, entity)
}

func recordHistory(ctx context.Context, pipe goredis.Pipeliner, key string) {
	pipe.Incr(ctx, key)
	pipe.Expire(ctx, key, historyWindow)
}

// nextLevel returns the level of a new ban that adds one offense per entry in history.
func nextLevel(ctx context.Context, pipe goredis.Pipeliner, history []string) (int, error) {
	reads := make(map[string]*goredis.StringCmd, len(history))
	for _, key := range history {
		reads[key] = pipe.Get(ctx, key)
	}
	if _, err := pipe.Exec(ctx); err != nil && !errors.Is(err, goredis.Nil) {
		return 0, err
	}
	counts := make(map[string]int, len(history))
	for key, read := range reads {
		count, err := read.Int()
		if err != nil && !errors.Is(err, goredis.Nil) {
			return 0, err
		}
		counts[key] = count
	}
	level := 1
	for _, key := range history {
		counts[key]++
		level = max(level, counts[key])
	}
	return level, nil
}

// distinctEntities returns the entities referenced by pointer values in order of appearance.
func distinctEntities(values []any) []string {
	var out []string
	for _, val := range values {
		if entity, ok := val.(string); ok && entity != "" && !slices.Contains(out, entity) {
			out = append(out, entity)
		}
	}
	return out
}

// LookupBans checks all ids in site scope (and tenant scope when tenant != "").
func (s *Store) LookupBans(ctx context.Context, host, tenant string, ids []opentivec.Identifier, now time.Time) ([]opentivec.Hit, int64, error) {
	if s.client == nil {
		return nil, 0, opentivec.ErrStoreUnavailable
	}
	if len(ids) == 0 {
		return nil, 0, nil
	}
	ctx, cancel := s.withTimeout(ctx)
	defer cancel()

	ordered := orderByStrength(ids)
	site := opentivec.Owner(host, "")
	scopes := []string{site}
	if tenant != "" {
		scopes = append(scopes, opentivec.TenantScope(tenant))
	}
	marks := make([]string, 0, len(scopes)*len(ordered))
	for _, scope := range scopes {
		for _, id := range ordered {
			marks = append(marks, s.releaseKey(scope, id))
		}
	}

	entities, matched, values, err := s.lookupPointers(ctx, scopes, ordered, marks...)
	if err != nil {
		return nil, 0, err
	}

	var releasedMs int64
	for _, val := range values {
		if text, ok := val.(string); ok {
			mark, _ := strconv.ParseInt(text, 10, 64)
			releasedMs = max(releasedMs, mark)
		}
	}
	if len(entities) == 0 {
		return nil, releasedMs, nil
	}

	pipe := s.client.Pipeline()
	cmds := make([]*goredis.MapStringStringCmd, len(entities))
	for i, entity := range entities {
		cmds[i] = pipe.HGetAll(ctx, s.entityKey(entity))
	}
	if _, err := pipe.Exec(ctx); err != nil && !errors.Is(err, goredis.Nil) {
		return nil, releasedMs, err
	}

	nowMs := now.UnixMilli()
	var hits []opentivec.Hit
	for i, entity := range entities {
		fields := cmds[i].Val()
		if len(fields) == 0 {
			continue
		}
		expiresMs, _ := strconv.ParseInt(fields["expires_ms"], 10, 64)
		left := time.Duration(expiresMs-nowMs) * time.Millisecond
		if left <= 0 {
			continue
		}
		createdMs, _ := strconv.ParseInt(fields["created_ms"], 10, 64)
		since, _ := entitySince(fields)
		hits = append(hits, opentivec.Hit{
			Entity:      entity,
			Source:      fields["source"],
			Left:        left,
			Created:     time.UnixMilli(createdMs),
			MatchedKind: matched[entity][0].Kind,
			Since:       time.UnixMilli(earliestSince(fields, since, matched[entity]...)),
		})
	}
	return hits, releasedMs, nil
}

func (s *Store) lookupPointers(ctx context.Context, scopes []string, ids []opentivec.Identifier, extra ...string) ([]string, map[string][]opentivec.Identifier, []any, error) {
	keys := make([]string, 0, len(scopes)*len(ids)+len(extra))
	pointerIDs := make([]opentivec.Identifier, 0, len(scopes)*len(ids))
	for _, scope := range scopes {
		for _, id := range ids {
			keys = append(keys, s.idKey(scope, id))
			pointerIDs = append(pointerIDs, id)
		}
	}
	pointerCount := len(keys)
	keys = append(keys, extra...)

	if len(keys) == 0 {
		return nil, nil, nil, nil
	}
	pipe := s.client.Pipeline()
	cmds := make([]*goredis.StringCmd, len(keys))
	for i, key := range keys {
		cmds[i] = pipe.Get(ctx, key)
	}
	_, execErr := pipe.Exec(ctx)
	values := make([]any, len(keys))
	for i, cmd := range cmds {
		val, err := cmd.Result()
		if errors.Is(err, goredis.Nil) {
			continue
		}
		if err != nil {
			return nil, nil, nil, err
		}
		values[i] = val
	}
	if execErr != nil && !errors.Is(execErr, goredis.Nil) {
		return nil, nil, nil, execErr
	}

	var entities []string
	matched := make(map[string][]opentivec.Identifier)
	for i, val := range values[:pointerCount] {
		if entity, ok := val.(string); ok && entity != "" {
			entities = addMatch(entities, matched, entity, pointerIDs[i])
		}
	}
	return entities, matched, values[pointerCount:], nil
}

// addMatch records that id references entity. matched keeps each entity's identifiers of
// its strongest kind, the first one seen if several are equally strong.
func addMatch(entities []string, matched map[string][]opentivec.Identifier, entity string, id opentivec.Identifier) []string {
	known := matched[entity]
	if len(known) == 0 {
		entities = append(entities, entity)
	} else if kindRank(id.Kind) < kindRank(known[0].Kind) {
		known = nil
	} else if id.Kind != known[0].Kind {
		return entities
	}
	matched[entity] = append(known, id)
	return entities
}

// Flagged reports whether id is currently banned on the site/tenant or was banned within the last 7 days.
func (s *Store) Flagged(ctx context.Context, host, tenant string, id opentivec.Identifier, now time.Time) (bool, error) {
	if s.client == nil {
		return false, opentivec.ErrStoreUnavailable
	}
	hits, _, err := s.LookupBans(ctx, host, tenant, []opentivec.Identifier{id}, now)
	if err != nil {
		return false, err
	}
	if len(hits) > 0 {
		return true, nil
	}
	ctx, cancel := s.withTimeout(ctx)
	defer cancel()
	n, err := s.client.Exists(ctx, s.historyKey(opentivec.Owner(host, tenant), id)).Result()
	if err != nil {
		return false, err
	}
	return n > 0, nil
}

// InheritBan copies every active ban on from to to for the remaining TTL.
func (s *Store) InheritBan(ctx context.Context, host, tenant string, from, to opentivec.Identifier, now time.Time) error {
	if s.client == nil {
		return opentivec.ErrStoreUnavailable
	}
	ctx, cancel := s.withTimeout(ctx)
	defer cancel()

	scopes := []string{opentivec.Owner(host, "")}
	if tenant != "" {
		scopes = append(scopes, opentivec.TenantScope(tenant))
	}
	nowMs := now.UnixMilli()

	for _, scope := range scopes {
		fromKey := s.idKey(scope, from)
		entity, err := s.client.Get(ctx, fromKey).Result()
		if errors.Is(err, goredis.Nil) {
			continue
		}
		if err != nil {
			return err
		}
		pttl, err := s.client.PTTL(ctx, fromKey).Result()
		if err != nil {
			return err
		}
		if pttl <= 0 {
			continue
		}
		ban, err := s.readActiveBan(ctx, entity, nowMs)
		if err != nil {
			return err
		}
		if ban.leftMs <= 0 {
			// An entity is dropped once its last identifier has moved to another one.
			moved, err := s.client.Get(ctx, fromKey).Result()
			if err != nil && !errors.Is(err, goredis.Nil) {
				return err
			}
			if moved != "" && moved != entity {
				return goredis.TxFailedErr
			}
			continue
		}
		fields := ban.fields
		leftMs := ban.pointerLeftMs(pttl)

		toKey := s.idKey(scope, to)
		pointed, lasts, toLastOwners, err := readPointersAndOwners(ctx, s.client, []string{toKey}, []string{s.idOwnerKey(scope, to)})
		if err != nil {
			return err
		}
		recorded, err := entityOwners(fields)
		if err != nil {
			return err
		}
		// Whoever banned from also bans to.
		toOwners := recorded.of(from)
		sources := make(map[string]activeBan)
		moved := make(map[string][]opentivec.Identifier)
		stalePrev := ""
		source, _ := pointed[0].(string)
		current := ban
		if source != "" && source != entity {
			if current, err = s.readActiveBan(ctx, source, nowMs); err != nil {
				return err
			}
		}
		moving := source != "" && source != entity && current.leftMs > 0
		if moving {
			others, err := entityOwners(current.fields)
			if err != nil {
				return err
			}
			toOwners = addOwners(toOwners, others.of(to))
			sources[source] = current
			moved[source] = []opentivec.Identifier{to}
		} else if source == "" || current.leftMs <= 0 {
			if prevOwner, _, _ := parseIDOwner(toLastOwners[0]); prevOwner != "" && prevOwner != entity {
				stalePrev = prevOwner
			}
		}
		leftMs = max(leftMs, current.pointerLeftMs(lasts[0]))
		left := time.Duration(leftMs) * time.Millisecond

		var known []opentivec.Identifier
		if err := json.Unmarshal([]byte(fields["ids"]), &known); err != nil {
			return err
		}
		toCopy := to
		toCopy.TTLMs = leftMs
		toCopy.Linked = true
		merged, _ := mergeIdentifiers(known, []opentivec.Identifier{toCopy})
		owners := recorded.byIdentifier(known)
		owners[memberKey(to)] = addOwners(owners[memberKey(to)], toOwners)
		encoded, _ := json.Marshal(merged)
		createdMs, _ := strconv.ParseInt(fields["created_ms"], 10, 64)
		since := make(map[string]int64)
		maps.Copy(since, ban.since)
		sinceMs := nowMs
		if source != "" {
			sinceMs = current.bannedSince(to, nowMs)
		}
		setSince(since, to, sinceMs, createdMs)

		limit := max(lasts[0], left)
		if moving {
			limit = lasts[0] // Any extension changes the entity being left.
		}
		entLeftMs := max(ban.leftMs, leftMs)
		ownerTTL := max(time.Duration(entLeftMs)*time.Millisecond, historyWindow)
		claimedMs := createdMs
		if ms, ok := since[memberKey(to)]; ok {
			claimedMs = ms
		}
		update := pointerUpdate{
			keys:    []string{fromKey, toKey},
			read:    []any{entity, pointed[0]},
			limits:  []time.Duration{math.MaxInt64, limit}, // from is not replaced.
			sources: sources,
			moved:   moved,
			write: func(pipe goredis.Pipeliner) {
				if leftMs > ban.leftMs {
					pipe.ZAdd(ctx, s.indexKey(scope), goredis.Z{Score: float64(nowMs + leftMs), Member: entity})
				}
				pipe.Set(ctx, toKey, entity, left)
				pipe.Set(ctx, s.idOwnerKey(scope, to), formatIDOwner(entity, claimedMs), ownerTTL)
			},
		}
		_, err = s.commitBan(ctx, entity, ban, nil, update, func(hash, refs goredis.Pipeliner) {
			hash.HSet(ctx, s.entityKey(entity), "ids", string(encoded))
			s.setOwners(ctx, hash, entity, recorded, owners)
			if !maps.Equal(since, ban.since) {
				encodedSince, _ := json.Marshal(since)
				hash.HSet(ctx, s.entityKey(entity), "since", string(encodedSince))
			}
			if leftMs > ban.leftMs {
				hash.HSet(ctx, s.entityKey(entity), "expires_ms", nowMs+leftMs)
				hash.PExpire(ctx, s.entityKey(entity), left)
				for _, id := range known {
					if memberKey(id) != memberKey(to) {
						refreshOwnerTTLScript.Eval(ctx, refs, []string{s.idOwnerKey(scope, id)}, entity, ownerTTL.Milliseconds())
					}
				}
			}
			if moving {
				s.removeIdentifiers(ctx, refs, source, current.fields, moved[source])
			}
			if stalePrev != "" {
				s.queueRemoval(ctx, refs, stalePrev, nil, 0, []opentivec.Identifier{to})
			}
		})
		if err != nil {
			return err
		}
		s.indexBannedDevices(ctx, scope, []opentivec.Identifier{to}, now)
		if to.Kind == opentivec.KindDevice && to.Digest != "" {
			info := banSyncInfo{
				deviceTTLMs: map[string]int64{to.Digest: leftMs},
				prevEntity:  map[string]string{},
			}
			if source != "" && current.leftMs > 0 {
				info.prevEntity[to.Digest] = source
			}
			s.syncDeviceAnchorsOnBan(ctx, host, tenant, scope, entity, info, now)
		}
	}
	return nil
}

// A later ban can reassign an identifier to another entity, so an identifier is
// released only when:
//   - its live pointer (KEYS[1]) points to the lifted entity (taking precedence over any
//     stale last-owner record written before an older binary created this entity), OR
//   - its live pointer is gone and, for regular bans (ARGV[5] == "1"), its last-owner key
//     (KEYS[2]) is absent, references the lifted entity, or carries a strictly older claim
//     timestamp than ARGV[6].
//
// When a regular ban releases an identifier, KEYS[2] is updated to ARGV[1]:ARGV[6] with
// at least ARGV[7] ms TTL so stale records are healed, older entities lifted later still
// see the reassignment, and retried lifts remain idempotent.
// Without cluster hash tags, history, edge and release keys are updated atomically too:
// KEYS[1] and KEYS[3..ARGV[4]] are deleted and a key after them receives the release mark.
var releaseIdentifierScript = goredis.NewScript(`
local owner = redis.call("GET", KEYS[1])
if owner and owner ~= ARGV[1] then
	return 0
end
local checkLast = ARGV[5] == "1"
if checkLast and not owner then
	local raw = redis.call("GET", KEYS[2])
	if raw and raw ~= "" then
		local lastOwner, lastMsStr = string.match(raw, "^(.*):(%d+)$")
		local lastMs = tonumber(lastMsStr)
		if not lastOwner then
			lastOwner = raw
		end
		local claimedMs = tonumber(ARGV[6])
		if lastOwner ~= ARGV[1] then
			if (not lastMs) or (not claimedMs) or lastMs >= claimedMs then
				return 0
			end
		end
	end
end
redis.call("DEL", KEYS[1])
if checkLast then
	local ownerVal = ARGV[1] .. ":" .. ARGV[6]
	local cur = redis.call("GET", KEYS[2])
	local curPttl = redis.call("PTTL", KEYS[2])
	local wantPttl = tonumber(ARGV[7])
	if cur ~= ownerVal then
		redis.call("SET", KEYS[2], ownerVal, "PX", math.max(wantPttl, curPttl))
	elseif curPttl >= 0 and curPttl < wantPttl then
		redis.call("PEXPIRE", KEYS[2], wantPttl)
	end
end
local deletions = tonumber(ARGV[4])
for i = 3, deletions do
	redis.call("DEL", KEYS[i])
end
if KEYS[deletions + 1] then
	redis.call("SET", KEYS[deletions + 1], ARGV[2], "PX", ARGV[3])
end
return 1
`)

type memberClaim struct {
	entityID   string
	activePtr  bool
	exactOwner bool
	claimedMs  int64
}

// eligibleMemberClaim evaluates an active regular entity's claim on a member given its
// current live pointer and idowner record. When the live pointer is absent, an entity
// whose claim timestamp is strictly newer than a stale idowner record remains eligible
// to supersede it.
func eligibleMemberClaim(entityID, currentPtr, rawOwner string, claimedMs int64) (memberClaim, bool) {
	if currentPtr == entityID {
		return memberClaim{entityID: entityID, activePtr: true, claimedMs: claimedMs}, true
	}
	if currentPtr != "" {
		return memberClaim{}, false
	}
	lastOwner, lastMs, hasMs := parseIDOwner(rawOwner)
	if lastOwner != "" && lastOwner != entityID && (!hasMs || lastMs >= claimedMs) {
		return memberClaim{}, false
	}
	return memberClaim{
		entityID:   entityID,
		exactOwner: lastOwner == entityID,
		claimedMs:  claimedMs,
	}, true
}

func betterMemberClaim(a, b memberClaim) bool {
	if a.activePtr != b.activePtr {
		return a.activePtr
	}
	if a.claimedMs != b.claimedMs {
		return a.claimedMs > b.claimedMs
	}
	if a.exactOwner != b.exactOwner {
		return a.exactOwner
	}
	return a.entityID > b.entityID
}

// reassignedToActiveEntity returns indices of ids whose live pointer is absent and that
// entityID would otherwise be eligible to release, yet another active regular entity in
// scope holds a better claim on the same identifier (e.g. pre-upgrade duplicate members
// or stale idowner records left behind by mixed-version writes). Only entities written by an
// older version need this, and it reads every active ban, so a scope with more than
// maxClaimScan of them relies on the idowner records alone and lifts stay within the timeout.
func (s *Store) reassignedToActiveEntity(ctx context.Context, scope, entityID string, fields map[string]string, since map[string]int64, ids []opentivec.Identifier, now time.Time) (map[int]bool, error) {
	pipe := s.client.Pipeline()
	ptrCmds := make([]*goredis.StringCmd, len(ids))
	ownerCmds := make([]*goredis.StringCmd, len(ids))
	for i, id := range ids {
		ptrCmds[i] = pipe.Get(ctx, s.idKey(scope, id))
		ownerCmds[i] = pipe.Get(ctx, s.idOwnerKey(scope, id))
	}
	if _, err := pipe.Exec(ctx); err != nil && !errors.Is(err, goredis.Nil) {
		return nil, err
	}

	type ambiguousMember struct {
		idx      int
		claim    memberClaim
		rawOwner string
	}
	ambiguous := make(map[string]ambiguousMember)
	for i, id := range ids {
		if ptrCmds[i].Val() != "" {
			continue
		}
		rawOwner := ownerCmds[i].Val()
		myClaimed := earliestSince(fields, since, id)
		claim, ok := eligibleMemberClaim(entityID, "", rawOwner, myClaimed)
		if !ok {
			continue
		}
		ambiguous[memberKey(id)] = ambiguousMember{
			idx:      i,
			claim:    claim,
			rawOwner: rawOwner,
		}
	}
	if len(ambiguous) == 0 {
		return nil, nil
	}

	nowMs := now.UnixMilli()
	otherIDs, err := s.client.ZRangeByScore(ctx, s.indexKey(scope), &goredis.ZRangeBy{
		Min:   "(" + strconv.FormatInt(nowMs, 10),
		Max:   "+inf",
		Count: maxClaimScan + 1,
	}).Result()
	if err != nil || len(otherIDs) > maxClaimScan {
		return nil, err
	}
	otherIDs = slices.DeleteFunc(otherIDs, func(id string) bool { return id == entityID })
	if len(otherIDs) == 0 {
		return nil, nil
	}

	pipe = s.client.Pipeline()
	otherCmds := make([]*goredis.MapStringStringCmd, len(otherIDs))
	for i, oid := range otherIDs {
		otherCmds[i] = pipe.HGetAll(ctx, s.entityKey(oid))
	}
	if _, err := pipe.Exec(ctx); err != nil && !errors.Is(err, goredis.Nil) {
		return nil, err
	}

	type candidate struct {
		id      string
		members []opentivec.Identifier
		matched []int
		ptrs    []*goredis.StringCmd
	}
	var candidates []candidate
	for i, oid := range otherIDs {
		of := otherCmds[i].Val()
		if len(of) == 0 || of["scored_key"] != "" {
			continue
		}
		expMs, _ := strconv.ParseInt(of["expires_ms"], 10, 64)
		if expMs <= nowMs {
			continue
		}
		var otherMembers []opentivec.Identifier
		if err := json.Unmarshal([]byte(of["ids"]), &otherMembers); err != nil {
			continue
		}
		otherSince, _ := entitySince(of)
		var matched []int
		for _, m := range otherMembers {
			amb, ok := ambiguous[memberKey(m)]
			if !ok {
				continue
			}
			otherClaimed := earliestSince(of, otherSince, m)
			if otherClaim, ok := eligibleMemberClaim(oid, "", amb.rawOwner, otherClaimed); ok && betterMemberClaim(otherClaim, amb.claim) {
				matched = append(matched, amb.idx)
			}
		}
		if len(matched) > 0 {
			candidates = append(candidates, candidate{id: oid, members: otherMembers, matched: matched})
		}
	}
	if len(candidates) == 0 {
		return nil, nil
	}

	// Only skip when the newer candidate entity still has at least one active pointer.
	pipe = s.client.Pipeline()
	for i := range candidates {
		candidates[i].ptrs = make([]*goredis.StringCmd, len(candidates[i].members))
		for j, m := range candidates[i].members {
			candidates[i].ptrs[j] = pipe.Get(ctx, s.idKey(scope, m))
		}
	}
	if _, err := pipe.Exec(ctx); err != nil && !errors.Is(err, goredis.Nil) {
		return nil, err
	}

	skipped := make(map[int]bool)
	for _, c := range candidates {
		active := false
		for _, cmd := range c.ptrs {
			if cmd.Val() == c.id {
				active = true
				break
			}
		}
		if active {
			for _, idx := range c.matched {
				skipped[idx] = true
			}
		}
	}
	return skipped, nil
}

var errLiftScopeMismatch = errors.New("opentivec/redis: entity does not belong to scope")

// LiftEntity removes a ban entity in scope, its identifier pointers, co-occurrence edges, repeat
// history, and writes a 10-minute release mark for its identifiers in the ban's scope. History and
// edges of an identifier are removed for every owner that banned it. Identifiers that a later ban
// reassigned to another entity are left untouched. Entities belonging to a different scope are
// rejected. If it fails, repeating it completes the lift.
func (s *Store) LiftEntity(ctx context.Context, scope, entityID string, now time.Time) error {
	if s.client == nil {
		return opentivec.ErrStoreUnavailable
	}
	ctx, cancel := s.withTimeout(ctx)
	defer cancel()

	// Identifiers can move to another entity during the lift, which does not make it stale.
	ids, err := s.tryLiftEntity(ctx, scope, entityID, now, nil)
	for errors.Is(err, goredis.TxFailedErr) && len(ids) > 0 {
		ids, err = s.tryLiftEntity(ctx, scope, entityID, now, ids)
	}
	return err
}

// tryLiftEntity makes one attempt at LiftEntity and returns the identifiers it read. A retry
// passes those of the previous attempt and is rejected unless some of them have left.
func (s *Store) tryLiftEntity(ctx context.Context, scope, entityID string, now time.Time, previous []opentivec.Identifier) ([]opentivec.Identifier, error) {
	fields, err := s.client.HGetAll(ctx, s.entityKey(entityID)).Result()
	if err != nil {
		return nil, err
	}
	lifted := len(fields) == 0
	if lifted && s.clusterHashTags {
		if fields, err = s.client.HGetAll(ctx, s.liftKey(entityID)).Result(); err != nil {
			return nil, err
		}
	}
	if len(fields) == 0 {
		return nil, s.client.ZRem(ctx, s.indexKey(scope), entityID).Err()
	}

	entScope := fields["scope"]
	if entScope != "" && entScope != scope {
		return nil, errLiftScopeMismatch
	}
	if entScope == "" {
		entScope = scope
	}
	// Isolated entities are indexed by site even when their release belongs to a tenant.
	releaseScope := entScope
	if fields["scored_key"] != "" && fields["tenant"] != "" {
		releaseScope = opentivec.Owner(fields["host"], fields["tenant"])
	}
	owners, err := entityOwners(fields)
	if err != nil {
		return nil, err
	}

	var ids []opentivec.Identifier
	if err := json.Unmarshal([]byte(fields["ids"]), &ids); err != nil {
		return nil, err
	}
	if previous != nil && !lifted {
		if _, added := mergeIdentifiers(previous, ids); len(added) > 0 || len(ids) >= len(previous) {
			return nil, goredis.TxFailedErr
		}
	}

	nowMsStr := strconv.FormatInt(now.UnixMilli(), 10)
	since, _ := entitySince(fields)
	checkLastOwner := "1"
	if fields["scored_key"] != "" {
		checkLastOwner = "0"
	}
	var skipped map[int]bool
	if checkLastOwner == "1" && len(ids) > 0 {
		skipped, err = s.reassignedToActiveEntity(ctx, entScope, entityID, fields, since, ids, now)
		if err != nil {
			return nil, err
		}
	}
	released := make([]*goredis.Cmd, len(ids))
	release := func(refs goredis.Pipeliner) {
		for i, id := range ids {
			if skipped[i] {
				continue
			}
			keys := []string{s.idKey(entScope, id), s.idOwnerKey(entScope, id)}
			if !s.clusterHashTags {
				for _, owner := range owners.of(id) {
					keys = append(keys, s.historyKey(owner, id), s.edgeKey(owner, id))
				}
			}
			deletions := len(keys)
			if !s.clusterHashTags && releaseScope != "" {
				keys = append(keys, s.releaseKey(releaseScope, id))
			}
			claimedMs := earliestSince(fields, since, id)
			released[i] = releaseIdentifierScript.Eval(ctx, refs, keys,
				entityID, nowMsStr, releaseTTL.Milliseconds(), deletions, checkLastOwner,
				strconv.FormatInt(claimedMs, 10), historyWindow.Milliseconds())
		}
		refs.ZRem(ctx, s.indexKey(entScope), entityID)
	}
	if lifted {
		pipe := s.client.Pipeline()
		release(pipe)
		_, err = pipe.Exec(ctx)
	} else {
		_, err = s.commitBan(ctx, entityID, activeBan{fields: fields}, nil, pointerUpdate{}, func(hash, refs goredis.Pipeliner) {
			hash.Del(ctx, s.entityKey(entityID))
			if s.clusterHashTags {
				hash.Del(ctx, s.unrecordedKey(entityID), s.liftKey(entityID))
				hash.HSet(ctx, s.liftKey(entityID), fields)
				hash.PExpire(ctx, s.liftKey(entityID), historyWindow)
			}
			release(refs)
		})
	}
	if err != nil || !s.clusterHashTags {
		return ids, err
	}

	// These keys can live in different slots from the pointer.
	pipe := s.client.Pipeline()
	for i, id := range ids {
		if released[i] == nil || released[i].Val() != int64(1) {
			continue
		}
		for _, owner := range owners.of(id) {
			pipe.Del(ctx, s.historyKey(owner, id))
			pipe.Del(ctx, s.edgeKey(owner, id))
		}
		if releaseScope != "" {
			pipe.Set(ctx, s.releaseKey(releaseScope, id), nowMsStr, releaseTTL)
		}
	}
	if _, err = pipe.Exec(ctx); err != nil {
		return nil, err
	}
	return nil, s.client.Del(ctx, s.liftKey(entityID)).Err()
}

// ListBans returns all active ban entities in scope. An entity is omitted once none of its
// identifiers is banned any more, which can precede its expiry if others have left it.
func (s *Store) ListBans(ctx context.Context, scope string, now time.Time) ([]opentivec.BanRecord, error) {
	if s.client == nil {
		return nil, opentivec.ErrStoreUnavailable
	}
	ctx, cancel := s.withTimeout(ctx)
	defer cancel()

	nowMs := now.UnixMilli()
	entityIDs, err := s.client.ZRangeByScore(ctx, s.indexKey(scope), &goredis.ZRangeBy{
		Min: "(" + strconv.FormatInt(nowMs, 10),
		Max: "+inf",
	}).Result()
	if err != nil {
		return nil, err
	}
	if len(entityIDs) == 0 {
		return nil, nil
	}

	pipe := s.client.Pipeline()
	cmds := make([]*goredis.MapStringStringCmd, len(entityIDs))
	for i, id := range entityIDs {
		cmds[i] = pipe.HGetAll(ctx, s.entityKey(id))
	}
	if _, err := pipe.Exec(ctx); err != nil && !errors.Is(err, goredis.Nil) {
		return nil, err
	}

	members := make([][]opentivec.Identifier, len(entityIDs))
	pointers := make([][]*goredis.StringCmd, len(entityIDs))
	lastOwners := make([][]*goredis.StringCmd, len(entityIDs))
	pipe = s.client.Pipeline()
	for i := range entityIDs {
		_ = json.Unmarshal([]byte(cmds[i].Val()["ids"]), &members[i])
		// An isolated ban is referenced by its state hash instead of generic pointers.
		if key := cmds[i].Val()["scored_key"]; key != "" {
			for range members[i] {
				pointers[i] = append(pointers[i], pipe.HGet(ctx, key, "id"))
			}
			continue
		}
		for _, id := range members[i] {
			pointers[i] = append(pointers[i], pipe.Get(ctx, s.idKey(scope, id)))
			lastOwners[i] = append(lastOwners[i], pipe.Get(ctx, s.idOwnerKey(scope, id)))
		}
	}
	if _, err := pipe.Exec(ctx); err != nil && !errors.Is(err, goredis.Nil) {
		return nil, err
	}

	// First pass: find active entities and pick the single owning regular entity for each
	// member, deduplicating pre-upgrade, expired-owner-key, or mixed-version duplicates.
	activeEntity := make([]bool, len(entityIDs))
	sinceByEntity := make([]map[string]int64, len(entityIDs))
	winners := make(map[string]memberClaim)
	for i, id := range entityIDs {
		fields := cmds[i].Val()
		if len(fields) == 0 {
			continue
		}
		expiresMs, _ := strconv.ParseInt(fields["expires_ms"], 10, 64)
		if expiresMs <= nowMs {
			continue
		}
		banned := false
		for j := range members[i] {
			if pointers[i][j].Val() == id {
				banned = true
				break
			}
		}
		if !banned {
			continue
		}
		activeEntity[i] = true
		if fields["scored_key"] != "" {
			continue
		}
		sinceByEntity[i], _ = entitySince(fields)
		for j, member := range members[i] {
			current := pointers[i][j].Val()
			var rawOwner string
			if j < len(lastOwners[i]) {
				rawOwner = lastOwners[i][j].Val()
			}
			claimedMs := earliestSince(fields, sinceByEntity[i], member)
			claim, ok := eligibleMemberClaim(id, current, rawOwner, claimedMs)
			if !ok {
				continue
			}
			mk := memberKey(member)
			if prev, exists := winners[mk]; !exists || betterMemberClaim(claim, prev) {
				winners[mk] = claim
			}
		}
	}

	out := make([]opentivec.BanRecord, 0, len(entityIDs))
	for i, id := range entityIDs {
		if !activeEntity[i] {
			continue
		}
		fields := cmds[i].Val()
		expiresMs, _ := strconv.ParseInt(fields["expires_ms"], 10, 64)
		createdMs, _ := strconv.ParseInt(fields["created_ms"], 10, 64)
		level, _ := strconv.Atoi(fields["level"])
		isolated := fields["scored_key"] != ""
		var ids []opentivec.Identifier
		for j, member := range members[i] {
			if isolated {
				current := pointers[i][j].Val()
				if current == id || current == "" {
					ids = append(ids, member)
				}
				continue
			}
			if w, ok := winners[memberKey(member)]; ok && w.entityID == id {
				ids = append(ids, member)
			}
		}
		out = append(out, opentivec.BanRecord{
			ID:          id,
			Scope:       fields["scope"],
			Host:        fields["host"],
			Tenant:      fields["tenant"],
			Source:      fields["source"],
			Reason:      fields["reason"],
			Level:       level,
			CreatedAt:   time.UnixMilli(createdMs),
			ExpiresAt:   time.UnixMilli(expiresMs),
			Identifiers: ids,
		})
	}
	return out, nil
}

// edgeExpOffset separates per-member expiration scores (edgeExpOffset + expMs)
// from legacy observation-time scores (< edgeExpOffset) in the same edge ZSET.
// 1e15 is far above Unix milliseconds (~1.8e12) and well below IEEE-754's 2^53
// exact-integer bound (~9e15), keeping millisecond precision exact in Redis/Lua.
const edgeExpOffset int64 = 1_000_000_000_000_000

// linkEdgeLua maintains per-member expiration timestamps in a single-key ZSET
// while staying backward-compatible with legacy observation-time entries:
//   - migrates any legacy members (score < offset) to offset + nowMs + PTTL
//   - prunes only expired new-format members in [offset, offset + nowMs]
//   - monotonically updates member expiry only when the new expScore is greater
//   - enforces maxEdges by evicting the earliest-expiring members
//   - reconciles key PTTL against the highest surviving member expiry so shorter
//     renewals never cut longer edges short and rolling-upgrade PTTL truncation
//     from legacy writers is healed on the next new write (rolling-upgrade note:
//     if a legacy writer truncates PTTL and no new write arrives before that
//     truncated TTL elapses, Redis expires the key as usual).
const linkEdgeLua = `
local offset = tonumber(ARGV[1])
local nowMs = tonumber(ARGV[2])
local nowScoreStr = ARGV[3]
local expScore = tonumber(ARGV[4])
local expScoreStr = ARGV[4]
local member = ARGV[5]
local maxE = tonumber(ARGV[6])
local ttlMs = tonumber(ARGV[7])

local pttl = redis.call('PTTL', KEYS[1])
local legacy = redis.call('ZRANGEBYSCORE', KEYS[1], '-inf', '(' .. ARGV[1])
if #legacy > 0 then
	local remMs = pttl
	if remMs < 0 then
		remMs = ttlMs
	end
	local legScore = string.format('%.0f', offset + nowMs + remMs)
	for i = 1, #legacy do
		redis.call('ZADD', KEYS[1], legScore, legacy[i])
	end
end

redis.call('ZREMRANGEBYSCORE', KEYS[1], ARGV[1], nowScoreStr)

local cur = redis.call('ZSCORE', KEYS[1], member)
if (not cur) or (expScore > tonumber(cur)) then
	redis.call('ZADD', KEYS[1], expScoreStr, member)
end

local card = redis.call('ZCARD', KEYS[1])
if card > maxE then
	redis.call('ZREMRANGEBYRANK', KEYS[1], 0, card - maxE - 1)
end

local curPttl = redis.call('PTTL', KEYS[1])
local wantPttl = ttlMs
local top = redis.call('ZRANGE', KEYS[1], -1, -1, 'WITHSCORES')
if #top == 2 then
	local maxRem = tonumber(top[2]) - offset - nowMs
	if maxRem > wantPttl then
		wantPttl = maxRem
	end
end
if wantPttl > 0 and (curPttl < 0 or curPttl < wantPttl) then
	redis.call('PEXPIRE', KEYS[1], wantPttl)
end
return 1
`

func (s *Store) queueLinkEdgeCmd(ctx context.Context, pipe goredis.Pipeliner, owner string, from, to opentivec.Identifier, ttl time.Duration, now time.Time) goredis.Cmder {
	if now.IsZero() {
		now = time.Now()
	}
	nowMs := now.UnixMilli()
	if nowMs < 0 {
		nowMs = 0
	}
	expMs := now.Add(ttl).UnixMilli()
	ttlMs := ttl.Milliseconds()
	if ttlMs < 1 {
		ttlMs = 1
	}
	if expMs <= nowMs {
		expMs = nowMs + 1
	}
	key := s.edgeKey(owner, from)
	member := to.Kind + "|" + to.Digest + "|" + to.Label
	return pipe.Eval(ctx, linkEdgeLua, []string{key},
		strconv.FormatInt(edgeExpOffset, 10),
		strconv.FormatInt(nowMs, 10),
		strconv.FormatInt(edgeExpOffset+nowMs, 10),
		strconv.FormatInt(edgeExpOffset+expMs, 10),
		member,
		maxEdges,
		ttlMs,
	)
}

// Link records a co-occurrence edge between a and b under owner for ttl.
func (s *Store) Link(ctx context.Context, owner string, a, b opentivec.Identifier, ttl time.Duration, bothWays bool, now time.Time) error {
	if s.client == nil {
		return opentivec.ErrStoreUnavailable
	}
	if ttl <= 0 {
		return nil
	}
	ctx, cancel := s.withTimeout(ctx)
	defer cancel()

	pipe := s.client.Pipeline()
	s.queueLinkEdgeCmd(ctx, pipe, owner, a, b, ttl, now)
	if bothWays {
		s.queueLinkEdgeCmd(ctx, pipe, owner, b, a, ttl, now)
	}
	_, err := pipe.Exec(ctx)
	return err
}

// Linked returns identifiers that bans should spread to from ids according to spreads
// (source kind -> allowed target kinds). When spreads is nil, DefaultSpreadPolicy().Edges is used.
func (s *Store) Linked(ctx context.Context, owner string, ids []opentivec.Identifier, spreads map[string][]string, now time.Time) ([]opentivec.Identifier, error) {
	if s.client == nil {
		return nil, opentivec.ErrStoreUnavailable
	}
	if spreads == nil {
		spreads = opentivec.DefaultSpreadPolicy().Edges
	}
	if now.IsZero() {
		now = time.Now()
	}
	nowMs := now.UnixMilli()
	if nowMs < 0 {
		nowMs = 0
	}
	ctx, cancel := s.withTimeout(ctx)
	defer cancel()

	// Read each edge ZSET in one atomic ZRANGE WITHSCORES command (bounded by
	// maxEdges) so concurrent legacy-to-new migration never splits a member across
	// two range queries.
	pipe := s.client.Pipeline()
	var reads []*goredis.ZSliceCmd
	var froms []opentivec.Identifier
	for _, id := range ids {
		if len(spreads[id.Kind]) > 0 {
			reads = append(reads, pipe.ZRangeWithScores(ctx, s.edgeKey(owner, id), 0, -1))
			froms = append(froms, id)
		}
	}
	if len(reads) == 0 {
		return nil, nil
	}
	if _, err := pipe.Exec(ctx); err != nil && !errors.Is(err, goredis.Nil) {
		return nil, err
	}

	seen := make(map[string]bool, len(ids))
	for _, id := range ids {
		seen[id.Kind+":"+id.Digest] = true
	}

	legacyBound := float64(edgeExpOffset)
	minLiveScore := float64(edgeExpOffset + nowMs)
	var out []opentivec.Identifier
	for i, read := range reads {
		allowed := spreads[froms[i].Kind]
		for _, z := range read.Val() {
			if z.Score >= legacyBound && z.Score <= minLiveScore {
				continue
			}
			member, ok := z.Member.(string)
			if !ok {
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

type anchorBinding struct {
	Scope    string `json:"scope"`
	Entity   string `json:"entity"`
	External bool   `json:"ext,omitempty"`
}

type activeBanInfo struct {
	ref      opentivec.ActiveBanRef
	external bool
}

type anchorPayload struct {
	Bindings []anchorBinding      `json:"bindings"`
	ID       string               `json:"id,omitempty"`
	AtMs     int64                `json:"at_ms"`
	Empty    bool                 `json:"empty,omitempty"`
	Features fingerprint.Features `json:"features,omitempty"`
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

func bindingsEqual(a, b []anchorBinding) bool {
	if len(a) != len(b) {
		return false
	}
	for _, x := range a {
		if !slices.Contains(b, x) {
			return false
		}
	}
	return true
}

func featuresDigest(f fingerprint.Features) string {
	if len(f) == 0 {
		return ""
	}
	codes := make([]string, 0, len(f))
	for k := range f {
		codes = append(codes, k)
	}
	slices.Sort(codes)
	h := sha256.New()
	for _, k := range codes {
		h.Write([]byte(k))
		h.Write([]byte{0})
		h.Write([]byte(f[k]))
		h.Write([]byte{0})
	}
	var sum [sha256.Size]byte
	h.Sum(sum[:0])
	return hex.EncodeToString(sum[:16])
}

func decodeFPMeta(raw string) (firstMs, lastMs int64, digest string, ok bool) {
	a, rest, sep := strings.Cut(raw, "|")
	if !sep {
		return 0, 0, "", false
	}
	b, d, sep := strings.Cut(rest, "|")
	if !sep || d == "" {
		return 0, 0, "", false
	}
	f, err1 := strconv.ParseInt(a, 10, 64)
	l, err2 := strconv.ParseInt(b, 10, 64)
	if err1 != nil || err2 != nil || f <= 0 || l <= 0 {
		return 0, 0, "", false
	}
	return f, l, d, true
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

var rebindAnchorScript = goredis.NewScript(`
local cur = redis.call("HGET", KEYS[1], "a")
if cur ~= ARGV[1] then
	return 0
end
redis.call("HSET", KEYS[1], "a", ARGV[2])
local ttl = tonumber(ARGV[3])
local curTTL = tonumber(redis.call("PTTL", KEYS[1]))
if ttl > 0 and (curTTL < 0 or ttl > curTTL) then
	redis.call("PEXPIRE", KEYS[1], ttl)
end
return 1
`)

var addAnchorOwnerScript = goredis.NewScript(`
redis.call("SADD", KEYS[1], ARGV[1])
local ttl = tonumber(ARGV[2])
local cur = tonumber(redis.call("PTTL", KEYS[1]))
if ttl > 0 and (cur < 0 or ttl > cur) then
	redis.call("PEXPIRE", KEYS[1], ttl)
end
return 1
`)

func (s *Store) bindingLiveOnStore(ctx context.Context, deviceDigest string, b anchorBinding, now time.Time) bool {
	if b.Scope == "" || b.Entity == "" {
		return false
	}
	id := opentivec.Identifier{Kind: opentivec.KindDevice, Digest: deviceDigest}
	ent, err := s.client.Get(ctx, s.idKey(b.Scope, id)).Result()
	if err != nil || ent != b.Entity {
		return false
	}
	pipe := s.client.Pipeline()
	expCmd := pipe.HGet(ctx, s.entityKey(b.Entity), "expires_ms")
	var liftedCmd *goredis.IntCmd
	if !isTenantScope(b.Scope) {
		if siteHost := strings.TrimPrefix(b.Scope, "site/"); siteHost != "" {
			liftedCmd = pipe.Exists(ctx, s.liftedKey(siteHost, b.Entity))
		}
	}
	if _, err := pipe.Exec(ctx); err != nil && !errors.Is(err, goredis.Nil) {
		return false
	}
	expMs, err := expCmd.Int64()
	if err != nil || expMs <= now.UnixMilli() {
		return false
	}
	if liftedCmd != nil && liftedCmd.Val() > 0 {
		return false
	}
	return true
}

// syncDeviceAnchorsOnBan extends or rebinds any currently-live anchor on banned devices after
// PutBan or InheritBan commits. Dead or lifted anchors are never rebound or resurrected.
// A single pipelined SMEMBERS against dev:fpvowners:{device} keeps the cost to one RTT when
// no anchors exist (including default deployments with BannedViews=false).
func (s *Store) syncDeviceAnchorsOnBan(ctx context.Context, host, tenant, scope, entity string, info banSyncInfo, now time.Time) {
	if len(info.deviceTTLMs) == 0 || scope == "" || entity == "" {
		return
	}
	type devSync struct {
		digest  string
		ttlMs   int64
		prevEnt string
	}
	devs := make([]devSync, 0, len(info.deviceTTLMs))
	for devDigest, ttlMs := range info.deviceTTLMs {
		if devDigest == "" || ttlMs <= 0 {
			continue
		}
		devs = append(devs, devSync{
			digest:  devDigest,
			ttlMs:   ttlMs,
			prevEnt: info.prevEntity[devDigest],
		})
	}
	if len(devs) == 0 {
		return
	}

	pipe := s.client.Pipeline()
	ownerCmds := make([]*goredis.StringSliceCmd, len(devs))
	for i, d := range devs {
		ownerCmds[i] = pipe.SMembers(ctx, s.fpViewOwnersKey(d.digest))
	}
	if _, err := pipe.Exec(ctx); err != nil && !errors.Is(err, goredis.Nil) {
		return
	}

	type anchorTarget struct {
		devSync
		owner   string
		viewKey string
	}
	var targets []anchorTarget
	for i, d := range devs {
		owners, err := ownerCmds[i].Result()
		if err != nil || len(owners) == 0 {
			continue
		}
		for _, owner := range owners {
			if banApplies(scope, owner) {
				targets = append(targets, anchorTarget{
					devSync: d,
					owner:   owner,
					viewKey: s.fpViewKey(owner, d.digest),
				})
			}
		}
	}
	if len(targets) == 0 {
		return
	}

	pipe = s.client.Pipeline()
	rawCmds := make([]*goredis.StringCmd, len(targets))
	for i, t := range targets {
		rawCmds[i] = pipe.HGet(ctx, t.viewKey, "a")
	}
	if _, err := pipe.Exec(ctx); err != nil && !errors.Is(err, goredis.Nil) {
		return
	}

	for i, t := range targets {
		raw, err := rawCmds[i].Result()
		if err != nil || raw == "" {
			continue
		}
		for attempt := range 4 {
			if attempt > 0 {
				raw, err = s.client.HGet(ctx, t.viewKey, "a").Result()
				if err != nil || raw == "" {
					break
				}
			}
			var a anchorPayload
			if json.Unmarshal([]byte(raw), &a) != nil || len(a.Bindings) == 0 {
				break
			}
			live := false
			kept := make([]anchorBinding, 0, len(a.Bindings)+1)
			for _, b := range a.Bindings {
				if b.External {
					kept = append(kept, b)
					continue
				}
				if b.Scope == scope {
					if b.Entity == entity || (t.prevEnt != "" && b.Entity == t.prevEnt) {
						live = true
					}
					// Drop superseded store bindings in this scope; (scope, entity) is added below.
					continue
				}
				if s.bindingLiveOnStore(ctx, t.digest, b, now) {
					live = true
					kept = append(kept, b)
				}
			}
			if !live {
				break
			}
			a.Bindings = mergeBindings(kept, anchorBinding{Scope: scope, Entity: entity})
			updated, mErr := json.Marshal(a)
			if mErr != nil || len(updated) > maxAnchorBytes {
				break
			}
			ok, rErr := rebindAnchorScript.Run(ctx, s.client, []string{t.viewKey}, raw, string(updated), t.ttlMs).Int()
			if rErr != nil {
				break
			}
			if ok == 1 {
				_ = addAnchorOwnerScript.Run(ctx, s.client, []string{s.fpViewOwnersKey(t.digest)}, t.owner, t.ttlMs).Err()
				break
			}
		}
	}
}

func (s *Store) activeDeviceBans(ctx context.Context, host, tenant, owner, deviceDigest string, now time.Time) ([]activeBanInfo, error) {
	if deviceDigest == "" {
		return nil, nil
	}
	scopes := banScopes(host, tenant)
	if isTenantScope(owner) {
		sites, err := s.client.ZRange(ctx, s.deviceBanSitesKey(deviceDigest), 0, -1).Result()
		if err != nil {
			return nil, err
		}
		for _, site := range sites {
			if banApplies(site, owner) && !slices.Contains(scopes, site) {
				scopes = append(scopes, site)
			}
		}
	}
	nowMs := now.UnixMilli()
	var out []activeBanInfo
	if len(scopes) > 0 {
		id := opentivec.Identifier{Kind: opentivec.KindDevice, Digest: deviceDigest}
		pipe := s.client.Pipeline()
		ptrCmds := make([]*goredis.StringCmd, len(scopes))
		for i, scope := range scopes {
			ptrCmds[i] = pipe.Get(ctx, s.idKey(scope, id))
		}
		if _, err := pipe.Exec(ctx); err != nil && !errors.Is(err, goredis.Nil) {
			return nil, err
		}
		type scopeEntity struct {
			scope  string
			entity string
		}
		var pairs []scopeEntity
		for i, cmd := range ptrCmds {
			ent, err := cmd.Result()
			if errors.Is(err, goredis.Nil) || ent == "" {
				continue
			}
			if err != nil {
				return nil, err
			}
			pairs = append(pairs, scopeEntity{scope: scopes[i], entity: ent})
		}
		if len(pairs) > 0 {
			pipe = s.client.Pipeline()
			entCmds := make([]*goredis.MapStringStringCmd, len(pairs))
			liftedCmds := make([]*goredis.IntCmd, len(pairs))
			for i, p := range pairs {
				entCmds[i] = pipe.HGetAll(ctx, s.entityKey(p.entity))
				// Only filter site-scoped bans by ban:lifted:{site}:{entity}. A tenant-scoped
				// ban lifted on one site remains active on sister sites sharing the tenant
				// baseline, so write-time preservation keeps the anchor intact while read-time
				// verifyAnchorMatches still enforces ban:lifted per host.
				if !isTenantScope(p.scope) {
					if siteHost := strings.TrimPrefix(p.scope, "site/"); siteHost != "" {
						liftedCmds[i] = pipe.Exists(ctx, s.liftedKey(siteHost, p.entity))
					}
				}
			}
			if _, err := pipe.Exec(ctx); err != nil && !errors.Is(err, goredis.Nil) {
				return nil, err
			}
			for i, cmd := range entCmds {
				fields, err := cmd.Result()
				if err != nil {
					return nil, err
				}
				if len(fields) == 0 {
					continue
				}
				if liftedCmds[i] != nil && liftedCmds[i].Val() > 0 {
					continue
				}
				expMs, _ := strconv.ParseInt(fields["expires_ms"], 10, 64)
				if expMs <= nowMs {
					continue
				}
				sinceMap, _ := entitySince(fields)
				sinceMs := earliestSince(fields, sinceMap, id)
				out = append(out, activeBanInfo{
					ref: opentivec.ActiveBanRef{
						Scope:     pairs[i].scope,
						Entity:    pairs[i].entity,
						SinceMs:   sinceMs,
						ExpiresMs: expMs,
					},
				})
			}
		}
	}

	if s.externalBanChecker != nil {
		extBans, err := s.externalBanChecker(ctx, host, tenant, deviceDigest, now)
		if err != nil {
			return nil, err
		}
		for _, ext := range extBans {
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
	}
	return out, nil
}

func (s *Store) storeFingerprint(ctx context.Context, host, tenant, owner, deviceDigest, deviceID, tokenDigest string, features fingerprint.Features, network string, matcher fingerprint.Matcher, preserveAnchor bool, now time.Time) (int, bool, error) {
	if s.client == nil {
		return 0, false, opentivec.ErrStoreUnavailable
	}
	if deviceDigest == "" || len(features) == 0 {
		return 0, false, nil
	}
	if matcher == nil {
		matcher = fingerprint.DefaultBrowserProfile()
	}
	ctx, cancel := s.withTimeout(ctx)
	defer cancel()

	fpk := s.fpKey(owner, deviceDigest)
	if tokenDigest != "" {
		expires, err := probationScript.Run(ctx, s.client, []string{s.recKey(owner, deviceDigest)},
			"status", tokenDigest, now.Unix(), int64(twinWatch/time.Second)).Int64()
		if err != nil {
			return 0, false, err
		}
		if expires != 0 {
			pfpk := s.probFPKey(owner, deviceDigest, tokenDigest)
			// A conflict can isolate the credential through its last valid second. Truncating now
			// keeps the TTL at a whole millisecond or more, since PEXPIRE 0 deletes the key.
			ttl := time.Unix(expires+1, 0).Sub(now.Truncate(time.Millisecond))
			churn, err := s.replaceFeatures(ctx, pfpk, fpk, s.probChurnKey(owner, deviceDigest, tokenDigest), "", features, ttl, now, matcher)
			if err != nil {
				return 0, false, err
			}
			if err := s.recordNetworkObservation(ctx, owner, deviceDigest, network, now); err != nil {
				return 0, false, err
			}
			return churn, true, nil
		}
	}

	var churn int
	var err error
	if preserveAnchor {
		activeBans, banErr := s.activeDeviceBans(ctx, host, tenant, owner, deviceDigest, now)
		if banErr != nil {
			return 0, false, banErr
		}
		churn, err = s.replaceFeaturesWithAnchor(
			ctx, fpk, s.churnKey(owner, deviceDigest), s.fpMetaKey(owner, deviceDigest), s.fpViewKey(owner, deviceDigest),
			owner, deviceDigest, deviceID, features, fingerprintTTL, activeBans, now, matcher,
		)
	} else {
		churn, err = s.replaceFeatures(ctx, fpk, "", s.churnKey(owner, deviceDigest), deviceID, features, fingerprintTTL, now, matcher)
	}
	if err != nil {
		return 0, false, err
	}
	if err := s.recordNetworkObservation(ctx, owner, deviceDigest, network, now); err != nil {
		return 0, false, err
	}
	return churn, false, nil
}

func (s *Store) recordNetworkObservation(ctx context.Context, owner, deviceDigest, network string, now time.Time) error {
	if network == "" {
		return nil
	}
	// The network index lives in another Cluster slot, so it cannot join the transaction.
	nk := s.netKey(owner, network)
	observedMs := now.UnixMilli()
	if err := s.recordNetworkIndex(ctx, nk, deviceDigest, observedMs, maxPerNetwork, now); err != nil {
		return err
	}
	if err := updateDeviceNetworkScript.Run(ctx, s.client, []string{s.deviceNetworksKey(deviceDigest)},
		owner, observedMs, network, networkTTL.Milliseconds()).Err(); err != nil {
		return err
	}
	flagged, err := s.flaggedDevices(ctx, owner, []string{deviceDigest})
	if err != nil {
		return err
	}
	if flagged[deviceDigest] {
		if err := s.recordNetworkIndex(ctx, s.flaggedNetKey(owner, network), deviceDigest, observedMs, maxPerNetwork, now); err != nil {
			return err
		}
	}
	return nil
}

var networkIndexScript = goredis.NewScript(`
local key = KEYS[1]
local member = ARGV[1]
local score = tonumber(ARGV[2])
local maxKeep = tonumber(ARGV[3])
local ttlMs = tonumber(ARGV[4])
local prev = tonumber(redis.call('ZSCORE', key, member))
if not prev or score > prev then
	redis.call('ZADD', key, score, member)
	redis.call('ZREMRANGEBYRANK', key, 0, -(maxKeep + 1))
	local cur = redis.call('PTTL', key)
	if cur < 0 or ttlMs > cur then
		redis.call('PEXPIRE', key, ttlMs)
	end
end
return 1
`)

// updateDeviceNetworkScript keeps the newest observation of each owner as "<observedMs>|<network>"
// and drops those that have left the network window.
var updateDeviceNetworkScript = goredis.NewScript(`
local key = KEYS[1]
local owner = ARGV[1]
local observedMs = tonumber(ARGV[2])
local ttlMs = tonumber(ARGV[4])
local entries = redis.call('HGETALL', key)
for i = 1, #entries, 2 do
	local prevMs = tonumber(string.match(entries[i + 1], '^(%d+)|'))
	if entries[i] == owner then
		if prevMs and observedMs < prevMs then
			return 0
		end
	elseif not prevMs or prevMs <= observedMs - ttlMs then
		redis.call('HDEL', key, entries[i])
	end
end
redis.call('HSET', key, owner, ARGV[2] .. '|' .. ARGV[3])
redis.call('PEXPIRE', key, ttlMs)
return 1
`)

func decodeDeviceNetwork(raw string) (network string, observedMs int64, ok bool) {
	msStr, net, hasSep := strings.Cut(raw, "|")
	if !hasSep || net == "" {
		return "", 0, false
	}
	ms, err := strconv.ParseInt(msStr, 10, 64)
	if err != nil {
		return "", 0, false
	}
	return net, ms, true
}

func (s *Store) recordNetworkIndex(ctx context.Context, key, member string, observedMs int64, maxKeep int, now time.Time) error {
	ttlMs := observedMs + networkTTL.Milliseconds() - now.UnixMilli()
	if ttlMs <= 0 {
		return nil
	}
	if maxTTL := networkTTL.Milliseconds(); ttlMs > maxTTL {
		ttlMs = maxTTL
	}
	return networkIndexScript.Run(ctx, s.client, []string{key},
		member, observedMs, maxKeep, ttlMs).Err()
}

// banApplies reports whether a ban in scope can cover a device reported under owner. A site ban
// also covers visitors of every tenant, whose reports do not say which site they came from.
func banApplies(scope, owner string) bool {
	return scope == owner || (isTenantScope(owner) && !isTenantScope(scope))
}

func isTenantScope(scope string) bool {
	return strings.HasPrefix(scope, opentivec.TenantScope(""))
}

// flaggedDevices returns the devices of owner that have a ban history or are banned in the owner's
// scope or, for a tenant, on a site recorded by indexBannedDevices. Recorded sites only say where
// to look: the ban itself decides, so one left behind by a lift has no effect.
func (s *Store) flaggedDevices(ctx context.Context, owner string, digests []string) (map[string]bool, error) {
	flagged := make(map[string]bool, len(digests))
	if len(digests) == 0 {
		return flagged, nil
	}
	device := func(digest string) opentivec.Identifier {
		return opentivec.Identifier{Kind: opentivec.KindDevice, Digest: digest}
	}
	type check struct {
		digest string
		found  *goredis.IntCmd
	}
	run := func(pipe goredis.Pipeliner, checks []check) error {
		if len(checks) == 0 {
			return nil
		}
		if _, err := pipe.Exec(ctx); err != nil {
			return err
		}
		for _, c := range checks {
			if c.found.Val() > 0 {
				flagged[c.digest] = true
			}
		}
		return nil
	}

	pipe := s.client.Pipeline()
	var checks []check
	sites := make(map[string]*goredis.StringSliceCmd)
	for _, digest := range digests {
		id := device(digest)
		checks = append(checks,
			check{digest, pipe.Exists(ctx, s.historyKey(owner, id))},
			check{digest, pipe.Exists(ctx, s.idKey(owner, id))})
		if isTenantScope(owner) {
			sites[digest] = pipe.ZRange(ctx, s.deviceBanSitesKey(digest), 0, -1)
		}
	}
	if err := run(pipe, checks); err != nil {
		return nil, err
	}

	pipe = s.client.Pipeline()
	checks = nil
	for digest, recorded := range sites {
		if flagged[digest] {
			continue
		}
		for _, site := range recorded.Val() {
			checks = append(checks, check{digest, pipe.Exists(ctx, s.idKey(site, device(digest)))})
		}
	}
	if err := run(pipe, checks); err != nil {
		return nil, err
	}
	return flagged, nil
}

// indexBannedDevices makes a ban on the devices among ids in scope visible to later reports of
// tenants, which do not know the site, and indexes the last network that each owner covered by
// the ban observed. Those owners can differ from the one that banned the device, since a visitor
// can report before signing in or under another tenant. A report stores its network before it
// reads the sites, so one of the two always sees the other. It is best effort, since the ban
// itself is already in effect. Lifts leave the entries behind: RecoverFingerprint ignores those
// of devices that are no longer flagged.
func (s *Store) indexBannedDevices(ctx context.Context, scope string, ids []opentivec.Identifier, now time.Time) {
	for _, id := range uniqueIdentifiers(ids) {
		if id.Kind != opentivec.KindDevice || id.Digest == "" {
			continue
		}
		if !isTenantScope(scope) {
			key := s.deviceBanSitesKey(id.Digest)
			nowMs := now.UnixMilli()
			pipe := s.client.Pipeline()
			pipe.ZRemRangeByScore(ctx, key, "-inf", strconv.FormatInt(nowMs, 10))
			pipe.ZAdd(ctx, key, goredis.Z{Score: float64(nowMs + maxBan.Milliseconds()), Member: scope})
			pipe.PExpire(ctx, key, maxBan)
			if _, err := pipe.Exec(ctx); err != nil {
				return
			}
		}
		// The networks are read only once the site is stored.
		observed, err := s.client.HGetAll(ctx, s.deviceNetworksKey(id.Digest)).Result()
		if err != nil {
			return
		}
		for owner, raw := range observed {
			network, observedMs, ok := decodeDeviceNetwork(raw)
			if !ok || !banApplies(scope, owner) {
				continue
			}
			if err := s.recordNetworkIndex(ctx, s.flaggedNetKey(owner, network), id.Digest, observedMs, maxPerNetwork, now); err != nil {
				return
			}
		}
	}
}

// RecoverFingerprint searches accountDevices and recent devices on network (last 7 days)
// for a unique match against confirmed baseline features.
func (s *Store) RecoverFingerprint(ctx context.Context, owner string, features fingerprint.Features, network string, accountDevices []string, matcher fingerprint.Matcher, now time.Time) (opentivec.RecoverMatch, error) {
	if s.client == nil {
		return opentivec.RecoverMatch{}, opentivec.ErrStoreUnavailable
	}
	ctx, cancel := s.withTimeout(ctx)
	defer cancel()
	matches, _, _, err := s.matchFingerprints(ctx, "", "", owner, nil, features, network, accountDevices, matcher, false, now)
	if err != nil || len(matches) != 1 {
		return opentivec.RecoverMatch{}, err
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

// RecoverFingerprintViews implements opentivec.FingerprintViewStore.
func (s *Store) RecoverFingerprintViews(ctx context.Context, host, tenant string, features fingerprint.Features, network string, accountDevices []string, matcher fingerprint.Matcher, opts opentivec.RecoveryOptions, now time.Time) (opentivec.RecoveryResult, error) {
	if s.client == nil {
		return opentivec.RecoveryResult{}, opentivec.ErrStoreUnavailable
	}
	if len(features) == 0 {
		return opentivec.RecoveryResult{Status: opentivec.RecoveryNone}, nil
	}
	ctx, cancel := s.withTimeout(ctx)
	defer cancel()

	owner := opentivec.Owner(host, tenant)
	scopes := banScopes(host, tenant)
	matches, seenAt, truncated, err := s.matchFingerprints(ctx, host, tenant, owner, scopes, features, network, accountDevices, matcher, opts.IncludeBannedAnchors, now)
	if err != nil {
		return opentivec.RecoveryResult{}, err
	}
	if len(matches) == 0 {
		status := opentivec.RecoveryNone
		if truncated {
			status = opentivec.RecoveryTruncated
		}
		return opentivec.RecoveryResult{Status: status, Truncated: truncated}, nil
	}

	banned, flagged, err := s.matchBanAndFlagStatus(ctx, host, tenant, owner, matches, now)
	if err != nil {
		return opentivec.RecoveryResult{}, err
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

func (s *Store) matchBanAndFlagStatus(ctx context.Context, host, tenant, owner string, matches []opentivec.RecoverMatch, now time.Time) (banned, flagged map[string]bool, err error) {
	banned = make(map[string]bool, len(matches))
	flagged = make(map[string]bool, len(matches))
	var toCheck []opentivec.RecoverMatch
	for _, m := range matches {
		if m.View == opentivec.RecoverViewAnchor {
			// Live active-ban pointer, entity expiry, and site lift were already verified.
			banned[m.Device] = true
			flagged[m.Device] = true
			continue
		}
		toCheck = append(toCheck, m)
	}
	if len(toCheck) == 0 {
		return banned, flagged, nil
	}
	activeBanned, err := s.bannedDevices(ctx, host, tenant, toCheck, now)
	if err != nil {
		return nil, nil, err
	}
	nowMs := now.UnixMilli()
	var checkHistory []string
	for _, m := range toCheck {
		if activeBanned[m.Device] {
			banned[m.Device] = true
			flagged[m.Device] = true
			continue
		}
		if s.externalBanChecker != nil {
			extBans, extErr := s.externalBanChecker(ctx, host, tenant, m.Device, now)
			if extErr != nil {
				return nil, nil, extErr
			}
			extActive := false
			for _, eb := range extBans {
				if eb.ExpiresMs > nowMs {
					extActive = true
					break
				}
			}
			if extActive {
				banned[m.Device] = true
				flagged[m.Device] = true
				continue
			}
		}
		checkHistory = append(checkHistory, m.Device)
	}
	if len(checkHistory) == 0 {
		return banned, flagged, nil
	}
	pipe := s.client.Pipeline()
	cmds := make([]*goredis.IntCmd, len(checkHistory))
	for i, dev := range checkHistory {
		cmds[i] = pipe.Exists(ctx, s.historyKey(owner, opentivec.Identifier{Kind: opentivec.KindDevice, Digest: dev}))
	}
	if _, err := pipe.Exec(ctx); err != nil {
		return nil, nil, err
	}
	for i, cmd := range cmds {
		if cmd.Val() > 0 {
			flagged[checkHistory[i]] = true
		}
	}
	return banned, flagged, nil
}

// bannedDevices returns the matched devices with an active (non-lifted, unexpired) ban on the site or tenant.
func (s *Store) bannedDevices(ctx context.Context, host, tenant string, matches []opentivec.RecoverMatch, now time.Time) (map[string]bool, error) {
	scopes := banScopes(host, tenant)
	if len(scopes) == 0 || len(matches) == 0 {
		return nil, nil
	}
	ids := make([]opentivec.Identifier, len(matches))
	for i, m := range matches {
		ids[i] = opentivec.Identifier{Kind: opentivec.KindDevice, Digest: m.Device}
	}
	entities, matched, _, err := s.lookupPointers(ctx, scopes, ids)
	if err != nil || len(entities) == 0 {
		return nil, err
	}
	pipe := s.client.Pipeline()
	cmds := make([]*goredis.StringCmd, len(entities))
	var liftedCmds []*goredis.IntCmd
	if host != "" {
		liftedCmds = make([]*goredis.IntCmd, len(entities))
	}
	for i, entity := range entities {
		cmds[i] = pipe.HGet(ctx, s.entityKey(entity), "expires_ms")
		if liftedCmds != nil {
			liftedCmds[i] = pipe.Exists(ctx, s.liftedKey(host, entity))
		}
	}
	if _, err := pipe.Exec(ctx); err != nil && !errors.Is(err, goredis.Nil) {
		return nil, err
	}
	banned := make(map[string]bool)
	for i, entity := range entities {
		if liftedCmds != nil && liftedCmds[i].Val() > 0 {
			continue
		}
		expiresMs, err := cmds[i].Int64()
		if errors.Is(err, goredis.Nil) {
			continue
		}
		if err != nil {
			return nil, err
		}
		if expiresMs <= now.UnixMilli() {
			continue
		}
		for _, id := range matched[entity] {
			banned[id.Digest] = true
		}
	}
	return banned, nil
}

type pendingAnchorMatch struct {
	device  string
	account bool
	anchor  anchorPayload
}

func (s *Store) verifyAnchorMatches(ctx context.Context, host, tenant string, scopes []string, pending []pendingAnchorMatch, now time.Time) ([]opentivec.RecoverMatch, error) {
	if len(pending) == 0 {
		return nil, nil
	}
	type bindingCheck struct {
		pendingIdx int
		binding    anchorBinding
		cmd        *goredis.StringCmd
	}
	var checks []bindingCheck
	if len(scopes) > 0 {
		pipe := s.client.Pipeline()
		for idx, p := range pending {
			id := opentivec.Identifier{Kind: opentivec.KindDevice, Digest: p.device}
			for _, b := range p.anchor.Bindings {
				if b.Scope == "" || b.Entity == "" || !slices.Contains(scopes, b.Scope) {
					continue
				}
				checks = append(checks, bindingCheck{
					pendingIdx: idx,
					binding:    b,
					cmd:        pipe.Get(ctx, s.idKey(b.Scope, id)),
				})
			}
		}
		if len(checks) > 0 {
			if _, err := pipe.Exec(ctx); err != nil && !errors.Is(err, goredis.Nil) {
				return nil, err
			}
		}
	}

	var matchedChecks []bindingCheck
	entitySeen := make(map[string]bool)
	var entities []string
	for _, c := range checks {
		ent, err := c.cmd.Result()
		if errors.Is(err, goredis.Nil) {
			continue
		}
		if err != nil {
			return nil, err
		}
		if ent != c.binding.Entity {
			continue
		}
		matchedChecks = append(matchedChecks, c)
		if !entitySeen[ent] {
			entitySeen[ent] = true
			entities = append(entities, ent)
		}
	}

	nowMs := now.UnixMilli()
	liveEntities := make(map[string]bool, len(entities))
	if len(entities) > 0 {
		pipe := s.client.Pipeline()
		expCmds := make([]*goredis.StringCmd, len(entities))
		var liftedCmds []*goredis.IntCmd
		if host != "" {
			liftedCmds = make([]*goredis.IntCmd, len(entities))
		}
		for i, ent := range entities {
			expCmds[i] = pipe.HGet(ctx, s.entityKey(ent), "expires_ms")
			if liftedCmds != nil {
				liftedCmds[i] = pipe.Exists(ctx, s.liftedKey(host, ent))
			}
		}
		if _, err := pipe.Exec(ctx); err != nil && !errors.Is(err, goredis.Nil) {
			return nil, err
		}
		for i, cmd := range expCmds {
			if liftedCmds != nil && liftedCmds[i].Val() > 0 {
				continue
			}
			expMs, err := cmd.Int64()
			if errors.Is(err, goredis.Nil) {
				continue
			}
			if err != nil {
				return nil, err
			}
			if expMs > nowMs {
				liveEntities[entities[i]] = true
			}
		}
	}

	verified := make([]bool, len(pending))
	for _, c := range matchedChecks {
		if liveEntities[c.binding.Entity] {
			verified[c.pendingIdx] = true
		}
	}

	if s.externalBanChecker != nil {
		for idx, p := range pending {
			if verified[idx] {
				continue
			}
			extBans, err := s.externalBanChecker(ctx, host, tenant, p.device, now)
			if err != nil {
				return nil, err
			}
			for _, b := range p.anchor.Bindings {
				for _, eb := range extBans {
					if eb.Scope == b.Scope && eb.Entity == b.Entity && eb.ExpiresMs > nowMs {
						verified[idx] = true
						break
					}
				}
				if verified[idx] {
					break
				}
			}
		}
	}

	var out []opentivec.RecoverMatch
	for idx, p := range pending {
		if !verified[idx] {
			continue
		}
		out = append(out, opentivec.RecoverMatch{
			ID:        p.anchor.ID,
			Device:    p.device,
			Account:   p.account,
			Candidate: maps.Clone(p.anchor.Features),
			View:      opentivec.RecoverViewAnchor,
		})
	}
	return out, nil
}

// matchFingerprints returns the devices among accountDevices and the recent ones on network whose
// baseline (or live active-ban anchor when includeAnchors is true) matches features, when each
// device was last seen on network, and whether a network index reached maxPerNetwork.
func (s *Store) matchFingerprints(ctx context.Context, host, tenant, owner string, scopes []string, features fingerprint.Features, network string, accountDevices []string, matcher fingerprint.Matcher, includeAnchors bool, now time.Time) ([]opentivec.RecoverMatch, map[string]float64, bool, error) {
	if len(features) == 0 {
		return nil, nil, false, nil
	}
	if matcher == nil {
		matcher = fingerprint.DefaultBrowserProfile()
	}

	candidates := append([]string(nil), accountDevices...)
	seenAt := make(map[string]float64)
	truncated := false
	// Devices found only in the flagged index count only while they are flagged.
	flaggedOnly := make(map[string]bool)
	if network != "" {
		since := strconv.FormatInt(now.Add(-networkTTL).UnixMilli(), 10)
		q := &goredis.ZRangeBy{
			Min:   since,
			Max:   "+inf",
			Count: maxPerNetwork,
		}
		pipe := s.client.Pipeline()
		flaggedCmd := pipe.ZRevRangeByScoreWithScores(ctx, s.flaggedNetKey(owner, network), q)
		netCmd := pipe.ZRevRangeByScoreWithScores(ctx, s.netKey(owner, network), q)
		if _, err := pipe.Exec(ctx); err != nil {
			return nil, nil, false, err
		}
		if len(flaggedCmd.Val()) >= maxPerNetwork || len(netCmd.Val()) >= maxPerNetwork {
			truncated = true
		}
		for _, z := range flaggedCmd.Val() {
			dev, _ := z.Member.(string)
			candidates = append(candidates, dev)
			flaggedOnly[dev] = true
			seenAt[dev] = z.Score
		}
		for _, z := range netCmd.Val() {
			dev, _ := z.Member.(string)
			candidates = append(candidates, dev)
			delete(flaggedOnly, dev)
			seenAt[dev] = max(seenAt[dev], z.Score)
		}
		for _, dev := range accountDevices {
			delete(flaggedOnly, dev)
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
	if len(unique) == 0 {
		return nil, nil, truncated, nil
	}

	pipe := s.client.Pipeline()
	cmds := make([]*goredis.MapStringStringCmd, len(unique))
	var viewCmds []*goredis.StringCmd
	if includeAnchors && (len(scopes) > 0 || s.externalBanChecker != nil) {
		viewCmds = make([]*goredis.StringCmd, len(unique))
	}
	for i, dev := range unique {
		cmds[i] = pipe.HGetAll(ctx, s.fpKey(owner, dev))
		if viewCmds != nil {
			viewCmds[i] = pipe.HGet(ctx, s.fpViewKey(owner, dev), "a")
		}
	}
	if _, err := pipe.Exec(ctx); err != nil && !errors.Is(err, goredis.Nil) {
		return nil, nil, truncated, err
	}

	var matches []opentivec.RecoverMatch
	var unconfirmed []string
	var pendingAnchors []pendingAnchorMatch
	for i, cmd := range cmds {
		fields, err := cmd.Result()
		if err != nil {
			return nil, nil, truncated, err
		}
		id := fields["_id"]
		delete(fields, "_id")
		candidateFeats := fingerprint.Features(fields)
		if id != "" && len(candidateFeats) > 0 && matcher.Same(candidateFeats, features) {
			if flaggedOnly[unique[i]] {
				unconfirmed = append(unconfirmed, unique[i])
			}
			matches = append(matches, opentivec.RecoverMatch{
				ID:        id,
				Device:    unique[i],
				Account:   slices.Contains(accountDevices, unique[i]),
				Candidate: maps.Clone(candidateFeats),
				View:      opentivec.RecoverViewBaseline,
			})
			continue
		}
		if viewCmds == nil {
			continue
		}
		raw, err := viewCmds[i].Result()
		if errors.Is(err, goredis.Nil) || raw == "" {
			continue
		}
		if err != nil {
			return nil, nil, truncated, err
		}
		var a anchorPayload
		if json.Unmarshal([]byte(raw), &a) != nil {
			continue
		}
		if a.Empty || len(a.Features) == 0 || a.ID == "" || len(a.Bindings) == 0 {
			continue
		}
		if id != "" && id != a.ID {
			continue
		}
		if !matcher.Same(a.Features, features) {
			continue
		}
		pendingAnchors = append(pendingAnchors, pendingAnchorMatch{
			device:  unique[i],
			account: slices.Contains(accountDevices, unique[i]),
			anchor:  a,
		})
	}

	flagged, err := s.flaggedDevices(ctx, owner, unconfirmed)
	if err != nil {
		return nil, nil, truncated, err
	}
	anchorMatches, err := s.verifyAnchorMatches(ctx, host, tenant, scopes, pendingAnchors, now)
	if err != nil {
		return nil, nil, truncated, err
	}

	var confirmed []opentivec.RecoverMatch
	for _, m := range matches {
		known := func(c opentivec.RecoverMatch) bool { return c.ID == m.ID }
		if slices.ContainsFunc(confirmed, known) || (flaggedOnly[m.Device] && !flagged[m.Device]) {
			continue
		}
		confirmed = append(confirmed, m)
	}
	for _, m := range anchorMatches {
		known := func(c opentivec.RecoverMatch) bool { return c.ID == m.ID }
		if slices.ContainsFunc(confirmed, known) {
			continue
		}
		confirmed = append(confirmed, m)
	}
	return confirmed, seenAt, truncated, nil
}

// recordMachineScript keeps a hash of device ID -> "milliseconds|features as JSON" and returns the
// entries it keeps. One script does it all, or concurrent calls would drop each other's entries.
var recordMachineScript = goredis.NewScript(`
local id, now, features, retention, max = ARGV[1], tonumber(ARGV[2]), ARGV[3], tonumber(ARGV[4]), tonumber(ARGV[5])
local function seen_at(value) return tonumber(string.match(value, '^(%d+)|') or 0) end
local network, limit, prefix = ARGV[6], tonumber(ARGV[7]), ARGV[8]
local current = redis.call('HGET', KEYS[1], id)
if current and seen_at(current) > now then return {} end
-- Import the old per-network hash only on a successful write.
for i = 9, #ARGV, 2 do
  if ARGV[i] == id and seen_at(ARGV[i+1]) > now then return {} end
end
for i = 9, #ARGV, 2 do
  local prev = redis.call('HGET', KEYS[1], ARGV[i])
  if not prev or seen_at(prev) < seen_at(ARGV[i+1]) then
    redis.call('HSET', KEYS[1], ARGV[i], ARGV[i+1])
  end
end
redis.call('HSET', KEYS[1], id, ARGV[2] .. '|' .. features)
redis.call('PEXPIRE', KEYS[1], retention)
local all, live = redis.call('HGETALL', KEYS[1]), {}
for i = 1, #all, 2 do
  local at = seen_at(all[i + 1])
  if now - at >= retention then
    redis.call('HDEL', KEYS[1], all[i])
  else
    live[#live + 1] = {id = all[i], at = at, value = all[i + 1]}
  end
end
table.sort(live, function(a, b)
  if a.at ~= b.at then return a.at > b.at end
  return a.id < b.id
end)
-- Remove the current member first so ties evict an existing network.
-- If the configured limit shrinks, retire at most two per write.
redis.call('ZREM', KEYS[2], network)
local excess = redis.call('ZCARD', KEYS[2]) - limit + 1
if excess > 0 then
  for _, victim in ipairs(redis.call('ZRANGE', KEYS[2], 0, math.min(excess, 2) - 1)) do
    redis.call('ZREM', KEYS[2], victim)
    redis.call('DEL', prefix .. victim)
  end
end
redis.call('ZADD', KEYS[2], live[1].at, network)
redis.call('PEXPIRE', KEYS[2], retention)
local out = {}
for i, entry in ipairs(live) do
  if i > max then
    redis.call('HDEL', KEYS[1], entry.id)
  else
    out[#out + 1] = entry.id
    out[#out + 1] = entry.value
  end
end
return out
`)

// A legacy hash can occupy a different cluster slot. Remove only values
// successfully copied and still unchanged if an older writer is active.
var retireMachineScript = goredis.NewScript(`
for i = 1, #ARGV, 2 do
  if redis.call('HGET', KEYS[1], ARGV[i]) == ARGV[i+1] then
    redis.call('HDEL', KEYS[1], ARGV[i])
  end
end
return 1
`)

// RecordMachine implements opentivec.MachineStore.
func (s *Store) RecordMachine(ctx context.Context, owner, network string, m opentivec.MachineSighting) ([]opentivec.MachineSighting, error) {
	if s.client == nil {
		return nil, opentivec.ErrStoreUnavailable
	}
	ctx, cancel := s.withTimeout(ctx)
	defer cancel()
	features, err := json.Marshal(m.Features)
	if err != nil {
		return nil, err
	}
	prefix := s.prefix + "machine:" + owner + ":"
	index := s.prefix + "machine-networks:" + owner
	args := []any{m.DeviceID, m.SeenAt.UnixMilli(), features, opentivec.MachineRetention.Milliseconds(), opentivec.MaxMachineSightings, network, s.maxMachineNets}
	var legacy string
	_, cluster := s.client.(*goredis.ClusterClient)
	if s.clusterHashTags || cluster || s.strictClusterSlots {
		// All new hashes and the eviction index share the owner's slot.
		tag := "{o" + hex.EncodeToString([]byte(owner)) + "}"
		prefix = s.prefix + "machine-v2:" + tag + ":"
		index = s.prefix + "machine-networks:" + tag
		legacy = s.prefix + "machine:" + s.tag(owner+":"+network)
	}
	args = append(args, prefix)
	if legacy != "" {
		old, err := s.client.HGetAll(ctx, legacy).Result()
		if err != nil {
			return nil, err
		}
		for id, value := range old {
			args = append(args, id, value)
		}
	}
	keys := []string{prefix + network, index}
	if err := s.checkSingleSlot(keys); err != nil {
		return nil, err
	}
	kept, err := recordMachineScript.Run(ctx, s.client, keys, args...).StringSlice()
	if err != nil {
		return nil, err
	}
	if len(kept) > 0 && len(args) > 8 {
		if err := retireMachineScript.Run(ctx, s.client, []string{legacy}, args[8:]...).Err(); err != nil {
			return nil, err
		}
	}
	out := make([]opentivec.MachineSighting, 0, len(kept)/2)
	for pair := range slices.Chunk(kept, 2) {
		at, raw, _ := strings.Cut(pair[1], "|")
		ms, err := strconv.ParseInt(at, 10, 64)
		if err != nil {
			return nil, err
		}
		sighting := opentivec.MachineSighting{DeviceID: pair[0], SeenAt: time.UnixMilli(ms)}
		if err := json.Unmarshal([]byte(raw), &sighting.Features); err != nil {
			return nil, err
		}
		out = append(out, sighting)
	}
	return out, nil
}

// Each device has a bounded hash of token -> sequence|issued|expires|conflict.
// Execute registration and conflict marking on the same Redis key so concurrent
// clients cannot reuse sequence numbers, overfill the hash or undo a conflict.
// The status operation returns the last valid Unix second of an active entry, or 0.
var probationScript = goredis.NewScript(`
local key = KEYS[1]
local op, token = ARGV[1], ARGV[2]
local now, watch = tonumber(ARGV[3]), tonumber(ARGV[4])

local function active(raw)
    if not raw then return nil end
    local seq, issued, expires, twin = raw:match('^(%d+)|(%-?%d+)|(%-?%d+)|([01])$')
    if not seq then error('invalid probation entry') end
    issued, expires = tonumber(issued), tonumber(expires)
    if now > expires or (twin == '0' and now >= issued + watch) then return nil end
    return {seq=tonumber(seq), issued=issued, expires=expires, twin=twin=='1'}
end

if op == 'status' then
    local entry = active(redis.call('HGET', key, token))
    return entry and entry.expires or 0
end

local fields = redis.call('HGETALL', key)
local entries, count, lastSeq, lastExpiry = {}, 0, 0, 0
for i = 1, #fields, 2 do
    local tok = fields[i]
    local entry = active(fields[i+1])
    if entry then
        entries[tok] = entry
        count = count + 1
        lastSeq = math.max(lastSeq, entry.seq)
        lastExpiry = math.max(lastExpiry, entry.expires)
    else
        redis.call('HDEL', key, tok)
    end
end

local self = entries[token]
if op == 'mark' then
    if self then return 1 end
    if count >= tonumber(ARGV[6]) then return 0 end
    local expires = tonumber(ARGV[5])
    redis.call('HSET', key, token, (lastSeq+1)..'|'..now..'|'..expires..'|0')
    -- A shorter-lived credential must not shorten another token's conflict record.
    -- EXPIRE with a non-positive TTL would delete every probation record on the device.
    redis.call('EXPIRE', key, math.max(1, math.max(lastExpiry, expires) - now + 1))
    return 1
end

if self and self.twin then return 1 end
local issued = tonumber(ARGV[5])
-- Mark every newer entry before answering: HGETALL order is unspecified.
local result = 0
for tok, entry in pairs(entries) do
    local newer = self and entry.seq > self.seq
    if not self then
        if token == '' and issued == entry.issued then
            if entry.twin then result = 1 end
            newer = false
        else
            newer = issued <= entry.issued
        end
    end
    if newer and not entry.twin then
        redis.call('HSET', key, tok, entry.seq..'|'..entry.issued..'|'..entry.expires..'|1')
    end
end
return result
`)

var errProbationExpiry = errors.New("opentivec/redis: recovery credential must expire after issuance")

// MarkRecovered registers a recovered credential without displacing an existing one.
func (s *Store) MarkRecovered(ctx context.Context, owner, deviceDigest, tokenDigest string, issued, expiresAt time.Time) error {
	if s.client == nil {
		return opentivec.ErrStoreUnavailable
	}
	if deviceDigest == "" || tokenDigest == "" {
		return nil
	}
	if !expiresAt.After(issued) {
		return errProbationExpiry
	}
	ctx, cancel := s.withTimeout(ctx)
	defer cancel()
	ok, err := probationScript.Run(ctx, s.client, []string{s.recKey(owner, deviceDigest)},
		"mark", tokenDigest, issued.Unix(), int64(twinWatch/time.Second), expiresAt.Unix(), maxProbationsPerDevice).Bool()
	if err != nil {
		return err
	}
	if !ok {
		return opentivec.ErrRecoveryCapacity
	}
	return nil
}

// CheckTwin reports whether a credential conflicts with an older established or recovering credential.
func (s *Store) CheckTwin(ctx context.Context, owner, deviceDigest, tokenDigest string, issued time.Time, now time.Time) (bool, error) {
	if s.client == nil {
		return false, opentivec.ErrStoreUnavailable
	}
	if deviceDigest == "" {
		return false, nil
	}
	ctx, cancel := s.withTimeout(ctx)
	defer cancel()
	return probationScript.Run(ctx, s.client, []string{s.recKey(owner, deviceDigest)},
		"check", tokenDigest, now.Unix(), int64(twinWatch/time.Second), issued.Unix()).Bool()
}

// replaceFeaturesScript atomically verifies the fingerprint snapshot in KEYS[1] (and optional
// fallback baseline in KEYS[3]), replaces KEYS[1], and records the churn event in KEYS[2] when
// ARGV[2] == "1". All keys share the owner:deviceDigest hash tag.
//
// Returns -1 when a snapshot changed concurrently (caller must retry), 0 when replaced without
// churn, or the post-update churn count within the window when churn was recorded.
//
// ARGV layout:
//
//	[1] ttlMs                 [2] recordChurn (0|1)   [3] nowMs
//	[4] cutoffMs              [5] churnMember         [6] maxChurnEvents
//	[7] churnWindowMs         [8] expectedCount       [9] fallbackExpectedCount
//	[10 .. 10+2*expected-1]   expected fields of KEYS[1] (excluding "_id")
//	[.. +2*fallback-1]        expected fields of KEYS[3] (excluding "_id")
//	[remaining]               new fields for KEYS[1]
var replaceFeaturesScript = goredis.NewScript(`
local function matchesHash(key, startIdx, count)
	local current = {}
	local stored = redis.call("HGETALL", key)
	for i = 1, #stored, 2 do
		current[stored[i]] = stored[i + 1]
	end
	current["_id"] = nil
	local stopIdx = startIdx + 2 * count - 1
	for i = startIdx, stopIdx, 2 do
		if current[ARGV[i]] ~= ARGV[i + 1] then
			return false
		end
		current[ARGV[i]] = nil
	end
	return next(current) == nil
end

local ttlMs = ARGV[1]
local recordChurn = tonumber(ARGV[2])
local nowMs = ARGV[3]
local cutoffMs = ARGV[4]
local churnMember = ARGV[5]
local maxChurn = tonumber(ARGV[6])
local churnTTLMs = ARGV[7]
local expCount = tonumber(ARGV[8])
local fbCount = tonumber(ARGV[9])

local expStart = 10
local fbStart = expStart + 2 * expCount
local newStart = fbStart + 2 * fbCount

if recordChurn == 1 then
	local t = redis.call("TYPE", KEYS[2]).ok
	if t ~= "none" and t ~= "zset" then
		return redis.error_reply("WRONGTYPE Operation against a key holding the wrong kind of value")
	end
end

if not matchesHash(KEYS[1], expStart, expCount) then
	return -1
end
if #KEYS >= 3 and not matchesHash(KEYS[3], fbStart, fbCount) then
	return -1
end

redis.call("DEL", KEYS[1])
for i = newStart, #ARGV, 2 do
	redis.call("HSET", KEYS[1], ARGV[i], ARGV[i + 1])
end
redis.call("PEXPIRE", KEYS[1], ttlMs)

if recordChurn == 1 then
	redis.call("ZREMRANGEBYSCORE", KEYS[2], "-inf", cutoffMs)
	redis.call("ZADD", KEYS[2], nowMs, churnMember)
	redis.call("ZREMRANGEBYRANK", KEYS[2], 0, -(maxChurn + 1))
	redis.call("PEXPIRE", KEYS[2], churnTTLMs)
	return redis.call("ZCARD", KEYS[2])
end
return 0
`)

// replaceFeatures atomically stores features at key and records churn in churnKey when features
// churned from the previous ones at key (or fallback when key is empty). If either snapshot
// changed concurrently, it re-reads and compares again so concurrent reports behave strictly as
// if they had arrived in serial order.
func (s *Store) replaceFeatures(ctx context.Context, key, fallback, churnKey, deviceID string, features fingerprint.Features, ttl time.Duration, now time.Time, matcher fingerprint.Matcher) (int, error) {
	ms := now.UnixMilli()
	cutoff := ms - churnWindow.Milliseconds()
	for {
		stored, err := s.readFeatures(ctx, key)
		if err != nil {
			return 0, err
		}
		previous := stored
		var fallbackSnapshot fingerprint.Features
		keys := []string{key, churnKey}
		if len(previous) == 0 && fallback != "" {
			if fallbackSnapshot, err = s.readFeatures(ctx, fallback); err != nil {
				return 0, err
			}
			previous = fallbackSnapshot
			keys = append(keys, fallback)
		}
		churned := len(previous) > 0 && matcher.Churned(previous, features)
		recordChurn := 0
		churnMember := ""
		if churned {
			recordChurn = 1
			churnMember = rand.Text()
		}

		args := make([]any, 0, 9+2*len(stored)+2*len(fallbackSnapshot)+2*(len(features)+1))
		args = append(args,
			ttl.Milliseconds(),
			recordChurn,
			ms,
			cutoff,
			churnMember,
			maxChurnEvents,
			churnWindow.Milliseconds(),
			len(stored),
			len(fallbackSnapshot),
		)
		for code, digest := range stored {
			args = append(args, code, digest)
		}
		for code, digest := range fallbackSnapshot {
			args = append(args, code, digest)
		}
		if deviceID != "" {
			args = append(args, "_id", deviceID)
		}
		for code, digest := range features {
			args = append(args, code, digest)
		}
		res, err := replaceFeaturesScript.Run(ctx, s.client, keys, args...).Int()
		if err != nil {
			return 0, err
		}
		if res >= 0 {
			return res, nil
		}
	}
}

// replaceFeaturesWithAnchorScript atomically updates dev:fp (KEYS[1]), dev:churnlog (KEYS[2]),
// dev:fpm (KEYS[3], baseline first|last write timestamps), and optionally dev:fpv (KEYS[4],
// single-slot pre-ban anchor). All keys share the owner:deviceDigest cluster hash tag.
var replaceFeaturesWithAnchorScript = goredis.NewScript(`
local function matchesHash(key, startIdx, count)
	local current = {}
	local stored = redis.call("HGETALL", key)
	for i = 1, #stored, 2 do
		current[stored[i]] = stored[i + 1]
	end
	current["_id"] = nil
	local stopIdx = startIdx + 2 * count - 1
	for i = startIdx, stopIdx, 2 do
		if current[ARGV[i]] ~= ARGV[i + 1] then
			return false
		end
		current[ARGV[i]] = nil
	end
	return next(current) == nil
end

local ttlMs = ARGV[1]
local recordChurn = tonumber(ARGV[2])
local nowMs = ARGV[3]
local cutoffMs = ARGV[4]
local churnMember = ARGV[5]
local maxChurn = tonumber(ARGV[6])
local churnTTLMs = ARGV[7]
local expectedMeta = ARGV[8]
local newMeta = ARGV[9]
local writeAnchor = tonumber(ARGV[10])
local expectedAnchor = ARGV[11]
local anchorValue = ARGV[12]
local anchorTTLMs = tonumber(ARGV[13])
local expCount = tonumber(ARGV[14])

local expStart = 15
local newStart = expStart + 2 * expCount

if recordChurn == 1 then
	local t = redis.call("TYPE", KEYS[2]).ok
	if t ~= "none" and t ~= "zset" then
		return redis.error_reply("WRONGTYPE Operation against a key holding the wrong kind of value")
	end
end

if not matchesHash(KEYS[1], expStart, expCount) then
	return -1
end

local curMeta = redis.call("GET", KEYS[3])
if curMeta == false then
	curMeta = ""
end
if curMeta ~= expectedMeta then
	return -1
end

if writeAnchor == 1 then
	local curAnchor = redis.call("HGET", KEYS[4], "a")
	if curAnchor == false then
		curAnchor = ""
	end
	if curAnchor ~= expectedAnchor then
		return -1
	end
	redis.call("HSET", KEYS[4], "a", anchorValue)
	redis.call("PEXPIRE", KEYS[4], anchorTTLMs)
end

redis.call("DEL", KEYS[1])
for i = newStart, #ARGV, 2 do
	redis.call("HSET", KEYS[1], ARGV[i], ARGV[i + 1])
end
redis.call("PEXPIRE", KEYS[1], ttlMs)
redis.call("SET", KEYS[3], newMeta, "PX", ttlMs)

if recordChurn == 1 then
	redis.call("ZREMRANGEBYSCORE", KEYS[2], "-inf", cutoffMs)
	redis.call("ZADD", KEYS[2], nowMs, churnMember)
	redis.call("ZREMRANGEBYRANK", KEYS[2], 0, -(maxChurn + 1))
	redis.call("PEXPIRE", KEYS[2], churnTTLMs)
	return redis.call("ZCARD", KEYS[2])
end
return 0
`)

func (s *Store) replaceFeaturesWithAnchor(ctx context.Context, key, churnKey, metaKey, viewKey, owner, deviceDigest, deviceID string, features fingerprint.Features, ttl time.Duration, activeBans []activeBanInfo, now time.Time, matcher fingerprint.Matcher) (int, error) {
	ms := now.UnixMilli()
	cutoff := ms - churnWindow.Milliseconds()
	var maxExpMs, minSinceMs int64
	allHaveSince := true
	var activeBindings []anchorBinding
	for _, ab := range activeBans {
		if ab.ref.ExpiresMs > maxExpMs {
			maxExpMs = ab.ref.ExpiresMs
		}
		if ab.ref.SinceMs <= 0 {
			allHaveSince = false
		} else if minSinceMs == 0 || ab.ref.SinceMs < minSinceMs {
			minSinceMs = ab.ref.SinceMs
		}
		activeBindings = mergeBindings(activeBindings, anchorBinding{Scope: ab.ref.Scope, Entity: ab.ref.Entity, External: ab.external})
	}
	newDigest := featuresDigest(features)

	for {
		pipe := s.client.Pipeline()
		fpCmd := pipe.HGetAll(ctx, key)
		metaCmd := pipe.Get(ctx, metaKey)
		var viewCmd *goredis.StringCmd
		var pttlCmd *goredis.DurationCmd
		if len(activeBans) > 0 && maxExpMs > ms {
			viewCmd = pipe.HGet(ctx, viewKey, "a")
			pttlCmd = pipe.PTTL(ctx, viewKey)
		}
		if _, err := pipe.Exec(ctx); err != nil && !errors.Is(err, goredis.Nil) {
			return 0, err
		}
		fields, err := fpCmd.Result()
		if err != nil {
			return 0, err
		}
		oldDeviceID := fields["_id"]
		delete(fields, "_id")
		stored := fingerprint.Features(fields)

		rawMeta, err := metaCmd.Result()
		if errors.Is(err, goredis.Nil) {
			rawMeta = ""
		} else if err != nil {
			return 0, err
		}
		prevFirstMs, prevLastMs, prevDigest, hasMeta := decodeFPMeta(rawMeta)
		if hasMeta && (len(stored) == 0 || prevDigest != featuresDigest(stored)) {
			hasMeta = false
		}
		firstMs := ms
		if len(stored) > 0 && hasMeta {
			firstMs = prevFirstMs
		}
		lastMs := ms
		if len(stored) > 0 && hasMeta && prevLastMs > lastMs {
			lastMs = prevLastMs
		}
		newMeta := strconv.FormatInt(firstMs, 10) + "|" + strconv.FormatInt(lastMs, 10) + "|" + newDigest

		writeAnchor := 0
		expectedAnchor := ""
		anchorValue := ""
		var anchorTTLMs int64
		keys := []string{key, churnKey, metaKey}

		if viewCmd != nil {
			rawAnchor, err := viewCmd.Result()
			if errors.Is(err, goredis.Nil) {
				rawAnchor = ""
			} else if err != nil {
				return 0, err
			}
			curPTTL, err := pttlCmd.Result()
			if err != nil && !errors.Is(err, goredis.Nil) {
				return 0, err
			}
			wantTTLMs := maxExpMs - ms

			anchorLive := false
			var existing anchorPayload
			if rawAnchor != "" && json.Unmarshal([]byte(rawAnchor), &existing) == nil && len(existing.Bindings) > 0 {
				for _, b := range existing.Bindings {
					for _, ab := range activeBans {
						if b.Scope == ab.ref.Scope && b.Entity == ab.ref.Entity {
							anchorLive = true
							break
						}
					}
					if anchorLive {
						break
					}
				}
			}

			if anchorLive {
				needBindingUpdate := !bindingsEqual(existing.Bindings, activeBindings)
				needTTLUpdate := curPTTL < 0 || curPTTL.Milliseconds()+1000 < wantTTLMs
				if needBindingUpdate || needTTLUpdate {
					existing.Bindings = activeBindings
					if raw, mErr := json.Marshal(existing); mErr == nil && len(raw) <= maxAnchorBytes {
						writeAnchor = 1
						expectedAnchor = rawAnchor
						anchorValue = string(raw)
						anchorTTLMs = max(wantTTLMs, curPTTL.Milliseconds())
						keys = append(keys, viewKey)
					}
				}
			} else {
				// Only a baseline whose recorded write timestamp strictly predates all active bans
				// (with known SinceMs > 0) and whose content matches the digest in dev:fpm can
				// become a feature anchor; empty, pre-upgrade, desynced, or post-ban baselines
				// record an empty marker instead.
				payload := anchorPayload{
					Bindings: activeBindings,
					AtMs:     ms,
				}
				if len(stored) > 0 && hasMeta && allHaveSince && minSinceMs > 0 && prevLastMs < minSinceMs {
					payload.ID = cmp.Or(oldDeviceID, deviceID)
					payload.Features = stored
				} else {
					payload.Empty = true
				}
				if raw, mErr := json.Marshal(payload); mErr == nil && len(raw) <= maxAnchorBytes {
					writeAnchor = 1
					expectedAnchor = rawAnchor
					anchorValue = string(raw)
					anchorTTLMs = wantTTLMs
					keys = append(keys, viewKey)
				}
			}
		}

		churned := len(stored) > 0 && matcher.Churned(stored, features)
		recordChurn := 0
		churnMember := ""
		if churned {
			recordChurn = 1
			churnMember = rand.Text()
		}

		args := make([]any, 0, 14+2*len(stored)+2*(len(features)+1))
		args = append(args,
			ttl.Milliseconds(),
			recordChurn,
			ms,
			cutoff,
			churnMember,
			maxChurnEvents,
			churnWindow.Milliseconds(),
			rawMeta,
			newMeta,
			writeAnchor,
			expectedAnchor,
			anchorValue,
			anchorTTLMs,
			len(stored),
		)
		for code, digest := range stored {
			args = append(args, code, digest)
		}
		if deviceID != "" {
			args = append(args, "_id", deviceID)
		}
		for code, digest := range features {
			args = append(args, code, digest)
		}
		res, err := replaceFeaturesWithAnchorScript.Run(ctx, s.client, keys, args...).Int()
		if err != nil {
			return 0, err
		}
		if res >= 0 {
			if writeAnchor == 1 && owner != "" && deviceDigest != "" && anchorTTLMs > 0 {
				if err := addAnchorOwnerScript.Run(ctx, s.client, []string{s.fpViewOwnersKey(deviceDigest)}, owner, anchorTTLMs).Err(); err != nil {
					return res, err
				}
			}
			return res, nil
		}
	}
}

func (s *Store) readFeatures(ctx context.Context, key string) (fingerprint.Features, error) {
	fields, err := s.client.HGetAll(ctx, key).Result()
	delete(fields, "_id")
	return fields, err
}

// RecordDeviceSignal remembers that the credential reported signal at now, for 24 hours.
// ZADD GT keeps the newest report time, so a late write with an older time is a no-op.
func (s *Store) RecordDeviceSignal(ctx context.Context, owner, deviceDigest, tokenDigest, signal string, now time.Time) error {
	if s.client == nil {
		return opentivec.ErrStoreUnavailable
	}
	if deviceDigest == "" || signal == "" {
		return nil
	}
	ctx, cancel := s.withTimeout(ctx)
	defer cancel()

	k := s.sigKey(owner, deviceDigest, tokenDigest)
	ms := now.UnixMilli()
	pipe := s.client.TxPipeline()
	pipe.ZAddGT(ctx, k, goredis.Z{Score: float64(ms), Member: signal})
	pipe.ZRemRangeByScore(ctx, k, "-inf", strconv.FormatInt(ms-churnWindow.Milliseconds(), 10))
	pipe.PExpire(ctx, k, churnWindow)
	_, err := pipe.Exec(ctx)
	return err
}

// DeviceRisk returns the credential's recent signals, churn count, and stored feature codes.
// A credential under active recovery probation reads its isolated churn and fingerprint,
// matching StoreFingerprint.
func (s *Store) DeviceRisk(ctx context.Context, owner, deviceDigest, tokenDigest string, now time.Time) (opentivec.DeviceRisk, error) {
	var risk opentivec.DeviceRisk
	if s.client == nil {
		return risk, opentivec.ErrStoreUnavailable
	}
	if deviceDigest == "" {
		return risk, nil
	}
	ctx, cancel := s.withTimeout(ctx)
	defer cancel()

	isolated := false
	if tokenDigest != "" {
		var err error
		isolated, err = probationScript.Run(ctx, s.client, []string{s.recKey(owner, deviceDigest)},
			"status", tokenDigest, now.Unix(), int64(twinWatch/time.Second)).Bool()
		if err != nil {
			return risk, err
		}
	}

	// Every key shares the owner:device hash tag, so one pipeline stays in one slot.
	since := "(" + strconv.FormatInt(now.UnixMilli()-churnWindow.Milliseconds(), 10)
	churnK := s.churnKey(owner, deviceDigest)
	if isolated {
		churnK = s.probChurnKey(owner, deviceDigest, tokenDigest)
	}
	pipe := s.client.Pipeline()
	sigs := pipe.ZRangeByScore(ctx, s.sigKey(owner, deviceDigest, tokenDigest), &goredis.ZRangeBy{Min: since, Max: "+inf"})
	churn := pipe.ZCount(ctx, churnK, since, "+inf")
	feats := pipe.HGetAll(ctx, s.fpKey(owner, deviceDigest))
	var probFeats *goredis.MapStringStringCmd
	if isolated {
		probFeats = pipe.HGetAll(ctx, s.probFPKey(owner, deviceDigest, tokenDigest))
	}
	if _, err := pipe.Exec(ctx); err != nil {
		return risk, err
	}

	risk.Signals = slices.Sorted(slices.Values(sigs.Val()))
	risk.Churn = int(churn.Val())
	activeFeats := feats.Val()
	if probFeats != nil && len(probFeats.Val()) > 0 {
		activeFeats = probFeats.Val()
	}
	// The baseline hash carries the device ID in its "_id" field.
	delete(activeFeats, "_id")
	risk.Features = slices.Sorted(maps.Keys(activeFeats))
	risk.FingerprintDigest = fingerprint.Digest(fingerprint.Features(activeFeats))
	return risk, nil
}

// RecordEgressDevice records an established device using ipDigest under owner within window.
func (s *Store) RecordEgressDevice(ctx context.Context, owner, ipDigest, deviceDigest string, window time.Duration, threshold int, now time.Time) (bool, error) {
	if s.client == nil {
		return false, opentivec.ErrStoreUnavailable
	}
	if ipDigest == "" || deviceDigest == "" || window <= 0 || threshold <= 0 {
		return false, nil
	}
	ctx, cancel := s.withTimeout(ctx)
	defer cancel()

	devKey := s.egressDevKey(owner, ipDigest)
	flagKey := s.egressBusyKey(owner, ipDigest)

	pipe := s.client.TxPipeline()
	pipe.ZAdd(ctx, devKey, goredis.Z{Score: float64(now.UnixMilli()), Member: deviceDigest})
	pipe.ZRemRangeByScore(ctx, devKey, "-inf", strconv.FormatInt(now.Add(-window).UnixMilli(), 10))
	pipe.ZRemRangeByRank(ctx, devKey, 0, -int64(max(minEgressTracked, threshold))-1)
	pipe.PExpire(ctx, devKey, window)
	count := pipe.ZCard(ctx, devKey)
	if _, err := pipe.Exec(ctx); err != nil {
		return false, err
	}
	if int(count.Val()) >= threshold {
		if err := s.client.Set(ctx, flagKey, "1", window).Err(); err != nil {
			return false, err
		}
		return true, nil
	}
	return false, nil
}

// IsBusyEgress reports whether ipDigest is currently flagged as a busy egress under owner.
func (s *Store) IsBusyEgress(ctx context.Context, owner, ipDigest string, _ time.Time) (bool, error) {
	if s.client == nil {
		return false, opentivec.ErrStoreUnavailable
	}
	if ipDigest == "" {
		return false, nil
	}
	ctx, cancel := s.withTimeout(ctx)
	defer cancel()

	n, err := s.client.Exists(ctx, s.egressBusyKey(owner, ipDigest)).Result()
	if err != nil {
		return false, err
	}
	return n > 0, nil
}

// recordEgressActivityScript atomically updates raw devices, per-device distinct activity
// intervals, qualified active devices, and the busy-egress flag in one cluster hash slot.
// Bucket tracking (bktKey) is decoupled from devKey's 64-entry cap and admits up to maxBktKeep
// live devices without evicting in-progress devices, so large offices (>64 devices) reliably
// accumulate cross-interval activity.
var recordEgressActivityScript = goredis.NewScript(`
local devKey = KEYS[1]
local actKey = KEYS[2]
local bktKey = KEYS[3]
local busyKey = KEYS[4]

local dev = ARGV[1]
local nowMs = tonumber(ARGV[2])
local cutoffMs = tonumber(ARGV[3])
local windowMs = tonumber(ARGV[4])
local maxKeep = tonumber(ARGV[5])
local threshold = tonumber(ARGV[6])
local minIntervals = tonumber(ARGV[7])
local bucketID = tonumber(ARGV[8])
local maxBktKeep = tonumber(ARGV[9])
local stepMs = tonumber(ARGV[10])

local prevRaw = tonumber(redis.call("ZSCORE", devKey, dev))
if not prevRaw or nowMs > prevRaw then
	redis.call("ZADD", devKey, nowMs, dev)
end
redis.call("ZREMRANGEBYSCORE", devKey, "-inf", cutoffMs)
redis.call("ZREMRANGEBYRANK", devKey, 0, -(maxKeep + 1))

local rawBkt = redis.call("HGET", bktKey, dev)
local tracked = (rawBkt ~= false and rawBkt ~= "")
if not tracked then
	local curLen = tonumber(redis.call("HLEN", bktKey))
	local lastSweep = tonumber(redis.call("HGET", bktKey, "_s")) or 0
	if lastSweep > 0 then
		curLen = curLen - 1
	end
	if curLen >= maxBktKeep and (lastSweep == 0 or nowMs - lastSweep >= stepMs) then
		local all = redis.call("HGETALL", bktKey)
		for i = 1, #all, 2 do
			local f = all[i]
			if f ~= "_s" then
				local hasLive = false
				for _, tsStr in string.gmatch(all[i + 1], "(%d+):(%d+)") do
					local ts = tonumber(tsStr)
					if ts and ts > cutoffMs then
						hasLive = true
						break
					end
				end
				if not hasLive then
					redis.call("HDEL", bktKey, f)
					curLen = curLen - 1
				end
			end
		end
		redis.call("HSET", bktKey, "_s", string.format("%.0f", nowMs))
	end
	if curLen < maxBktKeep then
		tracked = true
	end
end

local deviceActive = 0
if tracked then
	local buckets = {}
	if rawBkt and rawBkt ~= "" then
		for bStr, tsStr in string.gmatch(rawBkt, "(%d+):(%d+)") do
			local ts = tonumber(tsStr)
			if ts and ts > cutoffMs then
				if not buckets[bStr] or ts > buckets[bStr] then
					buckets[bStr] = ts
				end
			end
		end
	end
	local bucketKey = string.format("%.0f", bucketID)
	if not buckets[bucketKey] or nowMs > buckets[bucketKey] then
		buckets[bucketKey] = nowMs
	end

	local list = {}
	for bStr, ts in pairs(buckets) do
		list[#list + 1] = {b = tonumber(bStr), bStr = bStr, ts = ts}
	end
	table.sort(list, function(a, b)
		if a.ts ~= b.ts then
			return a.ts > b.ts
		end
		return a.b > b.b
	end)

	local keep = #list
	if keep > minIntervals then
		keep = minIntervals
	end
	local parts = {}
	for i = 1, keep do
		parts[i] = string.format("%s:%.0f", list[i].bStr, list[i].ts)
	end
	redis.call("HSET", bktKey, dev, table.concat(parts, ","))

	if keep >= minIntervals then
		deviceActive = 1
		-- Score by the minIntervals-th newest bucket so the device drops out of actKey
		-- at the exact millisecond its oldest qualifying bucket ages past cutoffMs.
		local qualScore = list[minIntervals].ts
		redis.call("ZADD", actKey, qualScore, dev)
	else
		redis.call("ZREM", actKey, dev)
	end
end
redis.call("ZREMRANGEBYSCORE", actKey, "-inf", cutoffMs)
redis.call("ZREMRANGEBYRANK", actKey, 0, -(maxKeep + 1))

redis.call("PEXPIRE", devKey, windowMs)
redis.call("PEXPIRE", bktKey, windowMs)
local actCount = tonumber(redis.call("ZCARD", actKey))
if actCount > 0 then
	redis.call("PEXPIRE", actKey, windowMs)
end
local rawCount = tonumber(redis.call("ZCARD", devKey))

local busy = 0
if actCount >= threshold then
	redis.call("SET", busyKey, "1", "PX", windowMs)
	busy = 1
elseif redis.call("EXISTS", busyKey) == 1 then
	busy = 1
end

return {rawCount, actCount, deviceActive, busy}
`)

// RecordEgressActivity implements opentivec.EgressActivityStore.
func (s *Store) RecordEgressActivity(ctx context.Context, owner, ipDigest, deviceDigest string, window time.Duration, threshold int, minIntervals int, intervalStep time.Duration, now time.Time) (opentivec.EgressStats, error) {
	if s.client == nil {
		return opentivec.EgressStats{}, opentivec.ErrStoreUnavailable
	}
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
	ctx, cancel := s.withTimeout(ctx)
	defer cancel()

	stepMs := max(intervalStep.Milliseconds(), int64(1))
	nowMs := now.UnixMilli()
	cutoffMs := now.Add(-window).UnixMilli()
	bucketID := nowMs / stepMs
	maxKeep := max(minEgressTracked, threshold)
	maxBktKeep := max(minEgressBucketsTracked, threshold*4)

	keys := []string{
		s.egressDevKey(owner, ipDigest),
		s.egressActKey(owner, ipDigest),
		s.egressBktKey(owner, ipDigest),
		s.egressBusyKey(owner, ipDigest),
	}
	vals, err := recordEgressActivityScript.Run(ctx, s.client, keys,
		deviceDigest, nowMs, cutoffMs, window.Milliseconds(), maxKeep, threshold, minIntervals, bucketID, maxBktKeep, stepMs,
	).Int64Slice()
	if err != nil {
		return opentivec.EgressStats{}, err
	}
	if len(vals) < 4 {
		return opentivec.EgressStats{}, errors.New("opentivec/redis: unexpected egress activity result")
	}
	return opentivec.EgressStats{
		RawDevices:    int(vals[0]),
		ActiveDevices: int(vals[1]),
		DeviceActive:  vals[2] == 1,
		Busy:          vals[3] == 1,
	}, nil
}

// recordEgressDedupScript atomically tracks per-device activity (single-observation or
// cross-interval) together with a 1-to-1 device -> deduplication slot mapping in one cluster hash
// slot so a single device rotating its slot can never inflate counts.
var recordEgressDedupScript = goredis.NewScript(`
local devKey = KEYS[1]
local actKey = KEYS[2]
local bktKey = KEYS[3]
local slotKey = KEYS[4]
local busyKey = KEYS[5]

local dev = ARGV[1]
local nowMs = tonumber(ARGV[2])
local cutoffMs = tonumber(ARGV[3])
local windowMs = tonumber(ARGV[4])
local maxKeep = tonumber(ARGV[5])
local threshold = tonumber(ARGV[6])
local minIntervals = tonumber(ARGV[7])
local bucketID = tonumber(ARGV[8])
local maxBktKeep = tonumber(ARGV[9])
local stepMs = tonumber(ARGV[10])
local slot = ARGV[11]
if slot == "" then
	slot = dev
end

local prevRaw = tonumber(redis.call("ZSCORE", devKey, dev))
if not prevRaw or nowMs > prevRaw then
	redis.call("ZADD", devKey, nowMs, dev)
end
redis.call("ZREMRANGEBYSCORE", devKey, "-inf", cutoffMs)
redis.call("ZREMRANGEBYRANK", devKey, 0, -(maxKeep + 1))

local tracked = true
local deviceActive = 0
if minIntervals <= 1 then
	deviceActive = 1
	redis.call("ZADD", actKey, nowMs, dev)
else
	local rawBkt = redis.call("HGET", bktKey, dev)
	tracked = (rawBkt ~= false and rawBkt ~= "")
	if not tracked then
		local curLen = tonumber(redis.call("HLEN", bktKey))
		local lastSweep = tonumber(redis.call("HGET", bktKey, "_s")) or 0
		if lastSweep > 0 then
			curLen = curLen - 1
		end
		if curLen >= maxBktKeep and (lastSweep == 0 or nowMs - lastSweep >= stepMs) then
			local all = redis.call("HGETALL", bktKey)
			for i = 1, #all, 2 do
				local f = all[i]
				if f ~= "_s" then
					local hasLive = false
					for _, tsStr in string.gmatch(all[i + 1], "(%d+):(%d+)") do
						local ts = tonumber(tsStr)
						if ts and ts > cutoffMs then
							hasLive = true
							break
						end
					end
					if not hasLive then
						redis.call("HDEL", bktKey, f)
						curLen = curLen - 1
					end
				end
			end
			redis.call("HSET", bktKey, "_s", string.format("%.0f", nowMs))
		end
		if curLen < maxBktKeep then
			tracked = true
		end
	end

	if tracked then
		local buckets = {}
		if rawBkt and rawBkt ~= "" then
			for bStr, tsStr in string.gmatch(rawBkt, "(%d+):(%d+)") do
				local ts = tonumber(tsStr)
				if ts and ts > cutoffMs then
					if not buckets[bStr] or ts > buckets[bStr] then
						buckets[bStr] = ts
					end
				end
			end
		end
		local bucketKey = string.format("%.0f", bucketID)
		if not buckets[bucketKey] or nowMs > buckets[bucketKey] then
			buckets[bucketKey] = nowMs
		end

		local list = {}
		for bStr, ts in pairs(buckets) do
			list[#list + 1] = {b = tonumber(bStr), bStr = bStr, ts = ts}
		end
		table.sort(list, function(a, b)
			if a.ts ~= b.ts then
				return a.ts > b.ts
			end
			return a.b > b.b
		end)

		local keep = #list
		if keep > minIntervals then
			keep = minIntervals
		end
		local parts = {}
		for i = 1, keep do
			parts[i] = string.format("%s:%.0f", list[i].bStr, list[i].ts)
		end
		redis.call("HSET", bktKey, dev, table.concat(parts, ","))

		if keep >= minIntervals then
			deviceActive = 1
			local qualScore = list[minIntervals].ts
			redis.call("ZADD", actKey, qualScore, dev)
		else
			redis.call("ZREM", actKey, dev)
		end
	end
	redis.call("PEXPIRE", bktKey, windowMs)
end

redis.call("ZREMRANGEBYSCORE", actKey, "-inf", cutoffMs)
redis.call("HSET", slotKey, dev, slot)

local devMembers = redis.call("ZRANGE", devKey, 0, -1)
local allSlots = redis.call("HGETALL", slotKey)
local slotByDev = {}
for i = 1, #allSlots, 2 do
	slotByDev[allSlots[i]] = allSlots[i + 1]
end

local actWithScores = redis.call("ZRANGE", actKey, 0, -1, "WITHSCORES")
local bestBySlot = {}
for i = 1, #actWithScores, 2 do
	local d = actWithScores[i]
	local sc = tonumber(actWithScores[i + 1]) or 0
	local sl = slotByDev[d]
	if not sl or sl == "" then
		sl = d
	end
	local cur = bestBySlot[sl]
	if not cur then
		bestBySlot[sl] = {dev = d, score = sc}
	elseif sc > cur.score or (sc == cur.score and d > cur.dev) then
		redis.call("ZREM", actKey, cur.dev)
		bestBySlot[sl] = {dev = d, score = sc}
	else
		redis.call("ZREM", actKey, d)
	end
end

redis.call("ZREMRANGEBYRANK", actKey, 0, -(maxKeep + 1))

local actMembers = redis.call("ZRANGE", actKey, 0, -1)
local liveDevs = {}
for i = 1, #devMembers do
	liveDevs[devMembers[i]] = true
end
for i = 1, #actMembers do
	liveDevs[actMembers[i]] = true
end
for d, _ in pairs(slotByDev) do
	if not liveDevs[d] then
		redis.call("HDEL", slotKey, d)
	end
end

local distinctCount = #actMembers

redis.call("PEXPIRE", devKey, windowMs)
redis.call("PEXPIRE", slotKey, windowMs)
if #actMembers > 0 then
	redis.call("PEXPIRE", actKey, windowMs)
end
local rawCount = #devMembers

local busy = 0
if distinctCount >= threshold then
	redis.call("SET", busyKey, "1", "PX", windowMs)
	busy = 1
elseif redis.call("EXISTS", busyKey) == 1 then
	busy = 1
end

return {rawCount, distinctCount, deviceActive, busy}
`)

// RecordEgressDedupActivity implements opentivec.EgressDeduplicationStore.
func (s *Store) RecordEgressDedupActivity(ctx context.Context, owner, ipDigest, deviceDigest, slot string, window time.Duration, threshold int, minIntervals int, intervalStep time.Duration, now time.Time) (opentivec.EgressStats, error) {
	if s.client == nil {
		return opentivec.EgressStats{}, opentivec.ErrStoreUnavailable
	}
	if ipDigest == "" || deviceDigest == "" || window <= 0 || threshold <= 0 {
		return opentivec.EgressStats{}, nil
	}
	if slot == "" {
		slot = deviceDigest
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
	ctx, cancel := s.withTimeout(ctx)
	defer cancel()

	stepMs := max(intervalStep.Milliseconds(), int64(1))
	nowMs := now.UnixMilli()
	cutoffMs := now.Add(-window).UnixMilli()
	bucketID := nowMs / stepMs
	maxKeep := max(minEgressTracked, threshold)
	maxBktKeep := max(minEgressBucketsTracked, threshold*4)

	keys := []string{
		s.egressDevKey(owner, ipDigest),
		s.egressActKey(owner, ipDigest),
		s.egressBktKey(owner, ipDigest),
		s.egressSlotKey(owner, ipDigest),
		s.egressBusyKey(owner, ipDigest),
	}
	vals, err := recordEgressDedupScript.Run(ctx, s.client, keys,
		deviceDigest, nowMs, cutoffMs, window.Milliseconds(), maxKeep, threshold, minIntervals, bucketID, maxBktKeep, stepMs, slot,
	).Int64Slice()
	if err != nil {
		return opentivec.EgressStats{}, err
	}
	if len(vals) < 4 {
		return opentivec.EgressStats{}, errors.New("opentivec/redis: unexpected egress dedup activity result")
	}
	return opentivec.EgressStats{
		RawDevices:    int(vals[0]),
		ActiveDevices: int(vals[1]),
		DeviceActive:  vals[2] == 1,
		Busy:          vals[3] == 1,
	}, nil
}

// EgressStats implements opentivec.EgressActivityStore.
func (s *Store) EgressStats(ctx context.Context, owner, ipDigest string, window time.Duration, now time.Time) (opentivec.EgressStats, error) {
	if s.client == nil {
		return opentivec.EgressStats{}, opentivec.ErrStoreUnavailable
	}
	if ipDigest == "" || window <= 0 {
		return opentivec.EgressStats{}, nil
	}
	ctx, cancel := s.withTimeout(ctx)
	defer cancel()

	since := "(" + strconv.FormatInt(now.Add(-window).UnixMilli(), 10)
	pipe := s.client.Pipeline()
	rawCmd := pipe.ZCount(ctx, s.egressDevKey(owner, ipDigest), since, "+inf")
	actCmd := pipe.ZRangeByScore(ctx, s.egressActKey(owner, ipDigest), &goredis.ZRangeBy{Min: since, Max: "+inf"})
	slotCmd := pipe.HGetAll(ctx, s.egressSlotKey(owner, ipDigest))
	busyCmd := pipe.Exists(ctx, s.egressBusyKey(owner, ipDigest))
	if _, err := pipe.Exec(ctx); err != nil {
		return opentivec.EgressStats{}, err
	}
	actDevs := actCmd.Val()
	slots := slotCmd.Val()
	active := len(actDevs)
	if len(slots) > 0 && len(actDevs) > 0 {
		seen := make(map[string]struct{}, len(actDevs))
		for _, dev := range actDevs {
			sl := slots[dev]
			if sl == "" {
				sl = dev
			}
			seen[sl] = struct{}{}
		}
		active = len(seen)
	}
	return opentivec.EgressStats{
		RawDevices:    int(rawCmd.Val()),
		ActiveDevices: active,
		Busy:          busyCmd.Val() > 0,
	}, nil
}

// swapBaselineScript replaces the record in KEYS[1] with ARGV[2] for ARGV[3] milliseconds
// if it is still ARGV[1], where "" stands for no record.
var swapBaselineScript = goredis.NewScript(`
if (redis.call("GET", KEYS[1]) or "") ~= ARGV[1] then
	return 0
end
redis.call("SET", KEYS[1], ARGV[2], "PX", ARGV[3])
return 1
`)

// UpdateIdentityBaseline atomically replaces the baseline record of strongID under owner.
// It returns redis.TxFailedErr if concurrent updates keep changing the record.
func (s *Store) UpdateIdentityBaseline(ctx context.Context, owner, strongID string, ttl time.Duration, update func(prev []byte) []byte) error {
	if s.client == nil {
		return opentivec.ErrStoreUnavailable
	}
	ctx, cancel := s.withTimeout(ctx)
	defer cancel()

	key := s.baselineKey(owner, strongID)
	ttlMs := max(ttl.Milliseconds(), 1)
	for range baselineAttempts {
		pipe := s.client.Pipeline()
		get := pipe.Get(ctx, key)
		pipe.PExpire(ctx, key, time.Duration(ttlMs)*time.Millisecond)
		if _, err := pipe.Exec(ctx); err != nil && !errors.Is(err, goredis.Nil) {
			return err
		}
		var prev []byte
		if get.Err() == nil {
			prev = []byte(get.Val())
		}
		next := update(prev)
		if bytes.Equal(prev, next) {
			return nil
		}
		swapped, err := swapBaselineScript.Run(ctx, s.client, []string{key}, prev, next, ttlMs).Bool()
		if err != nil {
			return err
		}
		if swapped {
			return nil
		}
	}
	return goredis.TxFailedErr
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

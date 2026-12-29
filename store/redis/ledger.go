package redis

import (
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"slices"
	"strconv"
	"strings"
	"time"

	goredis "github.com/redis/go-redis/v9"

	"github.com/yaklang/opentivec"
	"github.com/yaklang/opentivec/ledger"
)

//go:embed ledger_commit.lua
var ledgerCommitLua string

//go:embed isolated_ban.lua
var isolatedBanLua string

var (
	ledgerCommitScript = goredis.NewScript(ledgerCommitLua)
	isolatedBanScript  = goredis.NewScript(isolatedBanLua)
)

// quota24hCountLua mirrors countActiveQ24 in ledger_commit.lua.
const quota24hCountLua = `
local tSet = redis.call('TYPE', KEYS[1]).ok
if tSet ~= 'none' and tSet ~= 'set' then
  return redis.error_reply('WRONGTYPE Operation against a key holding the wrong kind of value')
end
local tZ = redis.call('TYPE', KEYS[2]).ok
if tZ ~= 'none' and tZ ~= 'zset' then
  return redis.error_reply('WRONGTYPE Operation against a key holding the wrong kind of value')
end
local setPTTL = redis.call('PTTL', KEYS[1])
if setPTTL == -2 then
  return 0
end
local indexPTTL = redis.call('PTTL', KEYS[2])
if indexPTTL == -2 or (indexPTTL >= 0 and setPTTL >= indexPTTL) then
  return redis.call('SCARD', KEYS[1])
end
local cutoff = tonumber(ARGV[1])
local count = 0
for _, m in ipairs(redis.call('SMEMBERS', KEYS[1])) do
  local sc = redis.call('ZSCORE', KEYS[2], m)
  if sc == false or tonumber(sc) > cutoff then
    count = count + 1
  end
end
return math.max(1, count)
`

const (
	defaultIsolatedBanSource = "entity_scoring"
	defaultIsolatedBanReason = "entity_ban"
	defaultIsolatedBanTTL    = 15 * time.Minute
)

var (
	// ErrScoringRead reports that one or more optional ledger reads (profile, probation,
	// hold, or quota) failed or contained malformed entries in EvalLookupLedgerPipeline.
	// Core ban Hits, ReleasedMs, and LinksOK remain valid; partial ledger maps are cleared.
	ErrScoringRead = errors.New("opentivec/redis: incomplete ledger read")
	// ErrPreCheckFailed reports that an atomic PreCheckKey guard failed before commit.
	ErrPreCheckFailed = errors.New("opentivec/redis: precheck failed")
	// ErrHoldStateInvalid reports malformed or future-dated hold hash fields.
	ErrHoldStateInvalid = errors.New("opentivec/redis: invalid hold state")
	// ErrIsolatedBanRejected reports that an isolated ban failed epoch, revision, or threshold gates.
	ErrIsolatedBanRejected = errors.New("opentivec/redis: isolated ban gate rejected")
	// ErrDuplicateTarget reports duplicate entity identifiers within one CommitRiskAndHold call.
	ErrDuplicateTarget = errors.New("opentivec/redis: duplicate commit target")
	// ErrCrossSlot reports that a multi-key Lua command spans multiple Redis Cluster hash slots.
	ErrCrossSlot = errors.New("opentivec/redis: cross-slot keys not allowed in cluster mode")
	// ErrInvalidInput reports non-finite numeric parameters or malformed inputs.
	ErrInvalidInput = errors.New("opentivec/redis: invalid non-finite input")
)

// ProfileKey returns the Redis key for an entity reputation/risk profile hash.
func (s *Store) ProfileKey(owner, kind, digest string) string {
	return s.prefix + "entity:p:" + s.tag(owner) + ":" + kind + ":" + digest
}

// QuotaKey24h returns the Redis key for an entity's 24-hour distinct shape set.
func (s *Store) QuotaKey24h(owner, kind, digest string) string {
	return s.prefix + "entity:q24:" + s.tag(owner) + ":" + kind + ":" + digest
}

func (s *Store) quotaKey24hIndex(owner, kind, digest string) string {
	return s.prefix + "entity:q24z:" + s.tag(owner) + ":" + kind + ":" + digest
}

// QuotaKey10m returns the Redis key for an entity's 10-minute scoped value hash.
func (s *Store) QuotaKey10m(owner, kind, digest string) string {
	return s.prefix + "entity:q10:" + s.tag(owner) + ":" + kind + ":" + digest
}

// SlowLedgerKey returns the Redis key for an entity's 7-day slow-ledger sorted set.
func (s *Store) SlowLedgerKey(owner, kind, digest string) string {
	return s.prefix + "entity:qs:" + s.tag(owner) + ":" + kind + ":" + digest
}

// HoldKey returns the Redis key for a site-scoped hysteresis hold hash.
func (s *Store) HoldKey(owner, siteScope, kind, digest string) string {
	return s.prefix + "entity:hold:" + s.tag(owner) + ":" + siteScope + ":v1:" + kind + ":" + digest
}

// IsolatedBanKey returns the Redis key for an isolated scoring ban state hash.
func (s *Store) IsolatedBanKey(host, tenant, siteScope, kind, digest string) string {
	return s.prefix + "ban:scored:" + s.tag(opentivec.SiteScope(host)) + ":" + tenant + ":" + siteScope + ":" + kind + ":" + digest
}

// IsolatedBanLiftKey returns the Redis key for an isolated ban lift grace marker.
func (s *Store) IsolatedBanLiftKey(host, tenant, siteScope, kind, digest string) string {
	return s.prefix + "ban:scored-lift:" + s.tag(opentivec.SiteScope(host)) + ":" + tenant + ":" + siteScope + ":" + kind + ":" + digest
}

// BanEpochKey returns the Redis key holding the active isolated-ban epoch value.
func (s *Store) BanEpochKey() string {
	return s.prefix + "entity:ban-epoch"
}

// ProbationKey returns the Redis key holding a device's recovery probation hash.
func (s *Store) ProbationKey(owner, deviceDigest string) string {
	return s.recKey(owner, deviceDigest)
}

// PreCheckOp identifies an atomic read-only guard evaluated inside ledger Lua scripts.
type PreCheckOp string

const (
	// PreCheckHashFieldAbsent requires HEXISTS key field == 0.
	PreCheckHashFieldAbsent PreCheckOp = "hexists_zero"
	// PreCheckStringEquals requires GET key == expected.
	PreCheckStringEquals PreCheckOp = "get_eq"
	// PreCheckKeyPrefix requires GET key starts with expected and has length > len(expected).
	PreCheckKeyPrefix PreCheckOp = "get_prefix"
)

// PreCheckKey specifies one optional precondition evaluated atomically before ledger mutations.
type PreCheckKey struct {
	Key      string
	Op       PreCheckOp
	Field    string
	Expected string
}

// ExpectedQuotaCounts defines optional optimistic CAS expectations for an entity's
// sliding-window quota keys checked atomically before CommitRiskAndHold writes.
type ExpectedQuotaCounts struct {
	// Q10Fields, when non-nil, requires exact HLEN and field-value match on the q10 hash.
	Q10Fields map[string]string
	Shapes24h int
	Slow24h   int
	Slow7d    int
}

// LedgerCommitTarget describes risk, quota, optional CAS snapshot, and hold inputs
// for one entity identifier.
type LedgerCommitTarget struct {
	ID         opentivec.Identifier
	TrustScore float64
	Deduction  float64
	Signal     ledger.EvidenceSignal
	Quota      *ledger.QuotaUpdate
	// ExpectedProfileFields, when non-nil, requires exact HLEN and field-value match on
	// the persisted profile hash before committing (empty non-nil map expects absent hash).
	ExpectedProfileFields map[string]string
	// ExpectedQuotaCounts, when non-nil, requires Q24/Q10/QS snapshot parity before committing.
	ExpectedQuotaCounts *ExpectedQuotaCounts
}

// LedgerCommitRequest configures an atomic CommitRiskAndHold execution.
type LedgerCommitRequest struct {
	Owner        string
	SiteScope    string
	Now          time.Time
	Params       ledger.PolicyParams
	PreCheckKeys []PreCheckKey
	Targets      []LedgerCommitTarget
}

// LedgerCommitTargetResult reports the post-commit risk and hold state for one target.
type LedgerCommitTargetResult struct {
	ID             opentivec.Identifier
	DecayedRisk    float64
	NewRisk        float64
	NetRisk        float64
	NewFreezeUntil int64
	Accumulated    bool
	Deduplicated   bool
	RiskHits       int
	RiskTS         int64
	RiskKeys       string
	HoldLevel      int
	HoldSince      int64
	HoldBelow      int64
}

// LedgerCommitResult reports the outcome of CommitRiskAndHold.
// When Conflict is true, an optional CAS expectation failed and zero writes were performed.
type LedgerCommitResult struct {
	Conflict bool
	Targets  []LedgerCommitTargetResult
}

// CommitRiskAndHold atomically validates PreCheckKeys, optional CAS snapshots, key types,
// and target uniqueness, then evolves each target's profile risk, writes Q24/Q10/QS quotas,
// and advances HysteresisHold in a single Lua script call.
//
// Cluster constraint: all entity keys for one Owner share the {<owner>} hash tag when
// WithClusterHashTags(true) is set. Supplying cross-slot PreCheckKeys requires a standalone
// Redis server; when strict cluster slot checks are active (ClusterClient or
// WithStrictClusterSlots(true)), cross-slot calls are rejected with ErrCrossSlot before execution.
func (s *Store) CommitRiskAndHold(ctx context.Context, req LedgerCommitRequest) (LedgerCommitResult, error) {
	if s.client == nil {
		return LedgerCommitResult{}, opentivec.ErrStoreUnavailable
	}
	if req.Owner == "" || len(req.Targets) == 0 {
		return LedgerCommitResult{}, nil
	}
	if err := validateCommitInputs(req); err != nil {
		return LedgerCommitResult{}, err
	}
	now := normalizeNow(req.Now)
	cfg := req.Params.Normalized()
	keys, args := s.buildLedgerCommitArgs(req, now, cfg)
	if err := s.checkSingleSlot(keys); err != nil {
		return LedgerCommitResult{}, err
	}

	ctx, cancel := s.withTimeout(ctx)
	defer cancel()
	raw, err := ledgerCommitScript.Run(ctx, s.client, keys, args...).StringSlice()
	if err != nil {
		return LedgerCommitResult{}, err
	}
	return parseLedgerCommitResult(raw, req.Targets)
}

func validateCommitInputs(req LedgerCommitRequest) error {
	if !req.Params.ValidateFinite() {
		return ErrInvalidInput
	}
	seen := make(map[string]struct{}, len(req.Targets))
	for _, t := range req.Targets {
		if !ledger.IsFinite(t.TrustScore) || !ledger.IsFinite(t.Deduction) ||
			!ledger.IsFinite(t.Signal.RiskScore) || !ledger.IsFinite(t.Signal.RequestScore) {
			return ErrInvalidInput
		}
		key := t.ID.Kind + ":" + t.ID.Digest
		if _, dup := seen[key]; dup {
			return ErrDuplicateTarget
		}
		seen[key] = struct{}{}
	}
	return nil
}

func (s *Store) buildLedgerCommitArgs(req LedgerCommitRequest, now time.Time, cfg ledger.PolicyParams) ([]string, []any) {
	keys := make([]string, 0, len(req.PreCheckKeys)+len(req.Targets)*6)
	args := make([]any, 0, 37+len(req.PreCheckKeys)*3+len(req.Targets)*14)

	args = append(args, len(req.PreCheckKeys))
	for _, pc := range req.PreCheckKeys {
		keys = append(keys, pc.Key)
		args = append(args, string(pc.Op), pc.Field, pc.Expected)
	}

	useHold := boolToInt(req.SiteScope != "")
	args = append(args,
		now.Unix(),
		now.UnixMilli(),
		useHold,
		formatExactFloat(cfg.HalfLifeLowRisk.Seconds()),
		formatExactFloat(cfg.HalfLifeHighRisk.Seconds()),
		formatExactFloat(cfg.RiskHighSplit),
		ledger.CeilSeconds(cfg.FreezeWindow),
		formatExactFloat(cfg.FreezeMinRiskScore),
		formatExactFloat(cfg.MaxRisk),
		formatExactFloat(cfg.AlphaLowTrust),
		formatExactFloat(cfg.AlphaHighTrust),
		formatExactFloat(cfg.AlphaTrustSplit),
		boolToInt(!cfg.DisableNetResidual),
		formatExactFloat(cfg.NetResidualMin),
		ledger.CeilSeconds(cfg.RiskKeyWindow),
		cfg.MaxRiskKeys,
		ledger.CeilSeconds(cfg.ProfileTTL),
		ledger.CeilSeconds(cfg.ShapeQuota24hTTL),
		ledger.CeilSeconds(cfg.ScopedValueQuota10mTTL),
		ledger.CeilSeconds(cfg.SlowLedger7dTTL),
		cfg.MaxQuotaMembers,
		toHundredthsInt(cfg.HoldEntryThresholds[0]),
		toHundredthsInt(cfg.HoldEntryThresholds[1]),
		toHundredthsInt(cfg.HoldEntryThresholds[2]),
		toHundredthsInt(cfg.HoldExitThresholds[0]),
		toHundredthsInt(cfg.HoldExitThresholds[1]),
		toHundredthsInt(cfg.HoldExitThresholds[2]),
		ledger.CeilSeconds(cfg.HoldCooldown),
		len(req.Targets),
	)

	for _, t := range req.Targets {
		pKey := s.ProfileKey(req.Owner, t.ID.Kind, t.ID.Digest)
		holdKey := pKey
		if useHold == 1 {
			holdKey = s.HoldKey(req.Owner, req.SiteScope, t.ID.Kind, t.ID.Digest)
		}
		keys = append(keys,
			pKey,
			s.QuotaKey24h(req.Owner, t.ID.Kind, t.ID.Digest),
			s.quotaKey24hIndex(req.Owner, t.ID.Kind, t.ID.Digest),
			s.QuotaKey10m(req.Owner, t.ID.Kind, t.ID.Digest),
			s.SlowLedgerKey(req.Owner, t.ID.Kind, t.ID.Digest),
			holdKey,
		)
		args = append(args, buildTargetCommitArgs(t, now)...)
	}
	return keys, args
}

func buildTargetCommitArgs(t LedgerCommitTarget, now time.Time) []any {
	quota := ledger.QuotaUpdateFromSignal(t.Signal)
	if t.Quota != nil {
		quota = *t.Quota
	}
	slowMem := quota.SlowDedupMember
	if quota.RecordSlow && slowMem == "" {
		slowMem = strconv.FormatInt(now.UnixNano(), 10)
	}
	args := []any{
		formatExactFloat(t.TrustScore),
		formatExactFloat(t.Deduction),
		formatExactFloat(t.Signal.RiskScore),
		boolToInt(t.Signal.HardBlock),
		boolToInt(t.Signal.AccumulateRisk),
		t.Signal.RiskDedupKey,
		boolToInt(quota.HasWrites()),
		ledger.SanitizeQuotaCSV(quota.ShapeKeys),
		encodeScopedValuesCSV(quota.ScopedValueDigests),
		boolToInt(quota.RecordSlow),
		slowMem,
	}
	args = appendHashExpectation(args, t.ExpectedProfileFields)
	if t.ExpectedQuotaCounts == nil {
		return append(args, 0)
	}
	args = append(args, 1)
	args = appendHashExpectation(args, t.ExpectedQuotaCounts.Q10Fields)
	return append(args,
		t.ExpectedQuotaCounts.Shapes24h,
		t.ExpectedQuotaCounts.Slow24h,
		t.ExpectedQuotaCounts.Slow7d,
	)
}

func appendHashExpectation(args []any, fields map[string]string) []any {
	if fields == nil {
		return append(args, 0)
	}
	args = append(args, 1, len(fields))
	names := make([]string, 0, len(fields))
	for k := range fields {
		names = append(names, k)
	}
	slices.Sort(names)
	for _, k := range names {
		args = append(args, k, fields[k])
	}
	return args
}

func parseLedgerCommitResult(raw []string, targets []LedgerCommitTarget) (LedgerCommitResult, error) {
	if len(raw) == 0 {
		return LedgerCommitResult{}, ErrPreCheckFailed
	}
	switch raw[0] {
	case "PRECHECK_FAILED":
		return LedgerCommitResult{}, ErrPreCheckFailed
	case "HOLD_INVALID":
		return LedgerCommitResult{}, ErrHoldStateInvalid
	case "DUPLICATE_TARGET":
		return LedgerCommitResult{}, ErrDuplicateTarget
	case "CONFLICT":
		return LedgerCommitResult{Conflict: true}, nil
	case "OK":
	default:
		return LedgerCommitResult{}, fmt.Errorf("opentivec/redis: unexpected ledger commit status %q", raw[0])
	}
	const stride = 12
	if len(raw) != 1+len(targets)*stride {
		return LedgerCommitResult{}, fmt.Errorf("opentivec/redis: unexpected ledger commit length %d", len(raw))
	}
	out := make([]LedgerCommitTargetResult, len(targets))
	for i, t := range targets {
		base := 1 + i*stride
		decayed, err1 := strconv.ParseFloat(raw[base], 64)
		newR, err2 := strconv.ParseFloat(raw[base+1], 64)
		netR, err3 := strconv.ParseFloat(raw[base+2], 64)
		fz, err4 := strconv.ParseInt(raw[base+3], 10, 64)
		hits, err5 := strconv.Atoi(raw[base+6])
		ts, err6 := strconv.ParseInt(raw[base+7], 10, 64)
		hLevel, err7 := strconv.Atoi(raw[base+9])
		hSince, err8 := strconv.ParseInt(raw[base+10], 10, 64)
		hBelow, err9 := strconv.ParseInt(raw[base+11], 10, 64)
		if err := errors.Join(err1, err2, err3, err4, err5, err6, err7, err8, err9); err != nil {
			return LedgerCommitResult{}, fmt.Errorf("opentivec/redis: malformed ledger commit result: %w", err)
		}
		out[i] = LedgerCommitTargetResult{
			ID:             t.ID,
			DecayedRisk:    decayed,
			NewRisk:        newR,
			NetRisk:        netR,
			NewFreezeUntil: fz,
			Accumulated:    raw[base+4] == "1",
			Deduplicated:   raw[base+5] == "1",
			RiskHits:       hits,
			RiskTS:         ts,
			RiskKeys:       raw[base+8],
			HoldLevel:      hLevel,
			HoldSince:      hSince,
			HoldBelow:      hBelow,
		}
	}
	return LedgerCommitResult{Targets: out}, nil
}

// IsolatedBanRequest creates or checks an isolated scoring ban that never writes
// generic ban:id pointers and never spreads along co-occurrence edges.
//
// When EpochHashKey and EpochHashField are configured, isolated_ban.lua atomically
// executes HGET EpochHashKey EpochHashField and appends EpochSeparator (default ":")
// plus that hash value (empty string when absent) to the resolved epoch, matching
// "<epoch>:<retired>" layouts byte-for-byte.
type IsolatedBanRequest struct {
	Host             string
	Tenant           string
	Owner            string
	SiteScope        string
	ID               opentivec.Identifier
	Source           string
	Reason           string
	TTL              time.Duration
	ProfileTTL       time.Duration
	Revision         string
	Epoch            string
	UseEpochKey      bool
	EpochPrefix      string
	EpochSuffix      string
	EpochHashKey     string
	EpochHashField   string
	EpochSeparator   string
	MinRisk          float64
	RequireHoldLevel int
	CreatedAfterMs   int64
	PreCheckKeys     []PreCheckKey
	Now              time.Time
}

// IsolatedBanQuery checks whether an entity currently holds an active isolated ban.
type IsolatedBanQuery struct {
	Host           string
	Tenant         string
	Owner          string
	SiteScope      string
	ID             opentivec.Identifier
	Source         string
	Epoch          string
	UseEpochKey    bool
	EpochPrefix    string
	EpochSuffix    string
	EpochHashKey   string
	EpochHashField string
	EpochSeparator string
	CreatedAfterMs int64
	PreCheckKeys   []PreCheckKey
	Now            time.Time
}

// IsolatedBanLiftRequest lifts an active isolated ban while keeping its consumed
// revision record so expired or lifted revisions cannot resurrect the ban.
type IsolatedBanLiftRequest struct {
	Host      string
	Tenant    string
	Owner     string
	SiteScope string
	ID        opentivec.Identifier
	LiftTTL   time.Duration
	// LiftValue sets the value stored in the lift marker key (e.g. lifted entity ID).
	// When empty, defaults to Now in Unix milliseconds.
	LiftValue string
	Now       time.Time
}

// PutIsolatedBan atomically checks for an existing active isolated ban or creates one
// for the exact committed risk revision without spreading along co-occurrence links.
//
// Cluster constraint: isolated bans touch epoch, owner profile/hold, host scored/index,
// and entity keys which typically hash to distinct Cluster slots. Use on standalone Redis;
// under ClusterClient or WithStrictClusterSlots(true), cross-slot calls return ErrCrossSlot.
func (s *Store) PutIsolatedBan(ctx context.Context, req IsolatedBanRequest) (opentivec.Hit, error) {
	if s.client == nil {
		return opentivec.Hit{}, opentivec.ErrStoreUnavailable
	}
	if !ledger.IsFinite(req.MinRisk) {
		return opentivec.Hit{}, ErrInvalidInput
	}
	if req.Host == "" || req.ID.Kind == "" || req.ID.Digest == "" || req.ID.Linked {
		return opentivec.Hit{}, nil
	}
	now := normalizeNow(req.Now)
	host := opentivec.SiteScope(req.Host)
	owner := resolveOwner(req.Owner, host, req.Tenant)
	source := defaultString(req.Source, defaultIsolatedBanSource)
	reason := defaultString(req.Reason, defaultIsolatedBanReason)
	ttl := req.TTL
	if ttl <= 0 {
		ttl = defaultIsolatedBanTTL
	}
	profTTL := req.ProfileTTL
	if profTTL <= 0 {
		profTTL = ledger.DefaultProfileTTL
	}
	ttlMs := ceilMillis(ttl)
	entityID := s.genID()
	idEntry := req.ID
	idEntry.TTLMs = ttlMs
	if idEntry.Label == "" {
		idEntry.Label = idEntry.Digest[:min(8, len(idEntry.Digest))]
	}
	encodedIDs, _ := json.Marshal([]opentivec.Identifier{idEntry})

	keys, args := s.buildIsolatedBanBase("put", host, req.Tenant, owner, req.SiteScope, req.ID, req.PreCheckKeys, req.EpochHashKey, s.entityKey(entityID))
	if err := s.checkSingleSlot(keys); err != nil {
		return opentivec.Hit{}, err
	}
	args = appendIsolatedEpochArgs(args, host, req.Tenant, source, reason, now.UnixMilli(), req.CreatedAfterMs,
		req.UseEpochKey, req.EpochPrefix, req.Epoch, req.EpochSuffix, req.EpochHashKey, req.EpochHashField, req.EpochSeparator)
	args = append(args,
		req.Revision,
		formatExactFloat(req.MinRisk),
		req.RequireHoldLevel,
		entityID, ttlMs, string(encodedIDs), ledger.CeilSeconds(profTTL),
	)

	ctx, cancel := s.withTimeout(ctx)
	defer cancel()
	raw, err := isolatedBanScript.Run(ctx, s.client, keys, args...).StringSlice()
	if err != nil {
		return opentivec.Hit{}, err
	}
	return parseIsolatedBanHit(raw, source, req.ID.Kind)
}

// IsIsolatedBanned checks whether an entity currently has an active isolated ban.
// Subject to the same standalone / single-slot Cluster constraint as PutIsolatedBan.
func (s *Store) IsIsolatedBanned(ctx context.Context, req IsolatedBanQuery) (opentivec.Hit, error) {
	if s.client == nil {
		return opentivec.Hit{}, opentivec.ErrStoreUnavailable
	}
	if req.Host == "" || req.ID.Kind == "" || req.ID.Digest == "" || req.ID.Linked {
		return opentivec.Hit{}, nil
	}
	now := normalizeNow(req.Now)
	host := opentivec.SiteScope(req.Host)
	owner := resolveOwner(req.Owner, host, req.Tenant)
	source := defaultString(req.Source, defaultIsolatedBanSource)
	scoredKey := s.IsolatedBanKey(host, req.Tenant, req.SiteScope, req.ID.Kind, req.ID.Digest)

	keys, args := s.buildIsolatedBanBase("check", host, req.Tenant, owner, req.SiteScope, req.ID, req.PreCheckKeys, req.EpochHashKey, scoredKey)
	if err := s.checkSingleSlot(keys); err != nil {
		return opentivec.Hit{}, err
	}
	args = appendIsolatedEpochArgs(args, host, req.Tenant, source, "", now.UnixMilli(), req.CreatedAfterMs,
		req.UseEpochKey, req.EpochPrefix, req.Epoch, req.EpochSuffix, req.EpochHashKey, req.EpochHashField, req.EpochSeparator)
	args = append(args, "")

	ctx, cancel := s.withTimeout(ctx)
	defer cancel()
	raw, err := isolatedBanScript.Run(ctx, s.client, keys, args...).StringSlice()
	if err != nil {
		return opentivec.Hit{}, err
	}
	return parseIsolatedBanHit(raw, source, req.ID.Kind)
}

// LiftIsolatedBan removes an active isolated ban and writes a lift grace marker while
// retaining the consumed revision hash so the lifted revision cannot re-ban the entity.
// Subject to the same standalone / single-slot Cluster constraint as PutIsolatedBan.
func (s *Store) LiftIsolatedBan(ctx context.Context, req IsolatedBanLiftRequest) error {
	if s.client == nil {
		return opentivec.ErrStoreUnavailable
	}
	if req.Host == "" || req.ID.Kind == "" || req.ID.Digest == "" {
		return nil
	}
	now := normalizeNow(req.Now)
	host := opentivec.SiteScope(req.Host)
	owner := resolveOwner(req.Owner, host, req.Tenant)
	liftTTL := req.LiftTTL
	if liftTTL <= 0 {
		liftTTL = releaseTTL
	}
	liftVal := req.LiftValue
	if liftVal == "" {
		liftVal = strconv.FormatInt(now.UnixMilli(), 10)
	}
	scoredKey := s.IsolatedBanKey(host, req.Tenant, req.SiteScope, req.ID.Kind, req.ID.Digest)
	keys, args := s.buildIsolatedBanBase("lift", host, req.Tenant, owner, req.SiteScope, req.ID, nil, "", scoredKey)
	if err := s.checkSingleSlot(keys); err != nil {
		return err
	}
	args = append(args, liftVal, ceilMillis(liftTTL))

	ctx, cancel := s.withTimeout(ctx)
	defer cancel()
	_, err := isolatedBanScript.Run(ctx, s.client, keys, args...).StringSlice()
	return err
}

func (s *Store) buildIsolatedBanBase(mode, host, tenant, owner, siteScope string, id opentivec.Identifier, preChecks []PreCheckKey, epochHashKey, newEntityKey string) ([]string, []any) {
	keys := make([]string, 0, len(preChecks)+10)
	args := make([]any, 0, 28+len(preChecks)*3)
	args = append(args, mode, len(preChecks))
	for _, pc := range preChecks {
		keys = append(keys, pc.Key)
		args = append(args, string(pc.Op), pc.Field, pc.Expected)
	}
	site := opentivec.Owner(host, "")
	scoredKey := s.IsolatedBanKey(host, tenant, siteScope, id.Kind, id.Digest)
	pKey := s.ProfileKey(owner, id.Kind, id.Digest)
	useHold := boolToInt(siteScope != "")
	holdKey := pKey
	if useHold == 1 {
		holdKey = s.HoldKey(owner, siteScope, id.Kind, id.Digest)
	}
	ehKey := scoredKey
	if epochHashKey != "" {
		ehKey = epochHashKey
	}
	keys = append(keys,
		s.BanEpochKey(),
		ehKey,
		pKey,
		scoredKey,
		s.IsolatedBanLiftKey(host, tenant, siteScope, id.Kind, id.Digest),
		s.releaseKey(site, id),
		s.releaseKey(opentivec.Owner(host, tenant), id),
		holdKey,
		s.indexKey(site),
		newEntityKey,
	)
	ePrefix, eSuffix := s.entityKeyParts()
	args = append(args, ePrefix, eSuffix, useHold)
	return keys, args
}

func appendIsolatedEpochArgs(args []any, host, tenant, source, reason string, nowMs, createdAfter int64, useEpochKey bool, epochPrefix, staticEpoch, epochSuffix, epochHashKey, epochHashField, epochSep string) []any {
	epochArg := staticEpoch
	if useEpochKey {
		epochArg = epochSuffix
	}
	useHash := epochHashKey != "" && epochHashField != ""
	sep := epochSep
	if useHash && sep == "" {
		sep = ":"
	}
	return append(args,
		opentivec.Owner(host, ""), host, tenant, source, reason, nowMs, createdAfter,
		boolToInt(useEpochKey), epochPrefix, epochArg,
		boolToInt(useHash), epochHashField, sep,
	)
}

func (s *Store) entityKeyParts() (prefix, suffix string) {
	if s.clusterHashTags {
		return s.prefix + "ban:e:{", "}"
	}
	return s.prefix + "ban:e:", ""
}

func parseIsolatedBanHit(raw []string, source, kind string) (opentivec.Hit, error) {
	if len(raw) == 0 {
		return opentivec.Hit{}, ErrIsolatedBanRejected
	}
	switch raw[0] {
	case "PRECHECK_FAILED":
		return opentivec.Hit{}, ErrPreCheckFailed
	case "EPOCH_MISMATCH", "STALE_REVISION", "GATE_FAILED":
		return opentivec.Hit{}, ErrIsolatedBanRejected
	case "NONE", "CONSUMED":
		return opentivec.Hit{}, nil
	case "ACTIVE", "CREATED":
		if len(raw) < 4 {
			return opentivec.Hit{}, ErrIsolatedBanRejected
		}
		leftMs, err := strconv.ParseInt(raw[2], 10, 64)
		if err != nil || leftMs <= 0 {
			return opentivec.Hit{}, ErrIsolatedBanRejected
		}
		createdMs, _ := strconv.ParseInt(raw[3], 10, 64)
		return opentivec.Hit{
			Entity:      raw[1],
			Source:      source,
			Left:        time.Duration(leftMs) * time.Millisecond,
			Created:     time.UnixMilli(createdMs),
			MatchedKind: kind,
		}, nil
	default:
		return opentivec.Hit{}, fmt.Errorf("opentivec/redis: unexpected isolated ban status %q", raw[0])
	}
}

// LinkWrite specifies one co-occurrence link to write inside EvalLookupLedgerPipeline.
type LinkWrite struct {
	Owner    string
	From     opentivec.Identifier
	To       opentivec.Identifier
	TTL      time.Duration
	BothWays bool
}

// LedgerPipelineRequest bundles link writes, ban lookups, and optional ledger reads
// into a single initial Redis pipeline with zero extra RTT for scoring/ledger reads.
type LedgerPipelineRequest struct {
	Host          string
	Tenant        string
	Owner         string
	SiteScope     string
	IDs           []opentivec.Identifier
	Links         []LinkWrite
	SharedIP      bool
	ReadProfiles  bool
	ReadProbation bool
	ReadHolds     bool
	ReadQuotas    bool
	Params        ledger.PolicyParams
	Now           time.Time
	ExtraHook     func(ctx context.Context, pipe goredis.Pipeliner)
}

// LedgerPipelineResult holds the combined ban lookup and ledger state from EvalLookupLedgerPipeline.
type LedgerPipelineResult struct {
	Hits         []opentivec.Hit
	ReleasedMs   int64
	LinksOK      bool
	RawProfiles  map[string]map[string]string
	Profiles     map[string]*ledger.Profile
	Probations   map[string]map[string]string
	Holds        map[string]ledger.HoldState
	Quotas       map[string]ledger.QuotaSnapshot
	ScoringErr   error
	ExtraHookErr error
}

type pipelineQuotaCmds struct {
	q24         *goredis.Cmd
	q24Set      *goredis.StringSliceCmd
	q24Index    *goredis.ZSliceCmd
	q24TTL      *goredis.DurationCmd
	q24IndexTTL *goredis.DurationCmd
	q10         *goredis.MapStringStringCmd
	slow24      *goredis.IntCmd
	slow7d      *goredis.IntCmd
}

type ledgerPipelineCmds struct {
	links      []goredis.Cmder
	pointers   []*goredis.StringCmd
	pointerIDs []opentivec.Identifier
	releases   []*goredis.StringCmd
	profiles   map[string]*goredis.MapStringStringCmd
	probations map[string]*goredis.MapStringStringCmd
	holds      map[string]*goredis.MapStringStringCmd
	quotas     map[string]pipelineQuotaCmds
}

// EvalLookupLedgerPipeline executes link writes, ban pointer + release reads, and optional
// profile, probation, hold, and quota reads in one initial Redis pipeline round trip,
// adding zero extra RTT for scoring reads (1 RTT on pointer miss; 2 RTT on pointer hit to
// fetch entity metadata, matching legacy banstore).
//
// Any error or malformed persisted entry on optional ledger keys (profile, probation, hold,
// or quota) returns ErrScoringRead while preserving complete ban Hits, ReleasedMs, and LinksOK.
// Non-Nil errors from ExtraHook commands are recorded in ExtraHookErr and returned (never dropped).
func (s *Store) EvalLookupLedgerPipeline(ctx context.Context, req LedgerPipelineRequest) (LedgerPipelineResult, error) {
	if s.client == nil {
		return LedgerPipelineResult{}, opentivec.ErrStoreUnavailable
	}
	now := normalizeNow(req.Now)
	owner := resolveOwner(req.Owner, req.Host, req.Tenant)
	cfg := req.Params.Normalized()

	ctx, cancel := s.withTimeout(ctx)
	defer cancel()

	pipe := s.client.Pipeline()
	ordered := orderByStrength(req.IDs)
	cmds := s.queueLedgerPipeline(ctx, pipe, req, owner, ordered, now, cfg)
	extraStart := pipe.Len()
	if req.ExtraHook != nil {
		req.ExtraHook(ctx, pipe)
	}
	allCmds, execErr := pipe.Exec(ctx)

	if err := checkCorePipelineErrs(cmds); err != nil {
		return LedgerPipelineResult{}, err
	}
	res := LedgerPipelineResult{LinksOK: true}
	entities, matched, releasedMs := decodeBanPointers(cmds)
	res.ReleasedMs = releasedMs

	if hasScoringPipelineErr(cmds) {
		res.ScoringErr = ErrScoringRead
	} else {
		populateLedgerResults(&res, cmds, now, cfg)
	}
	if extraStart < len(allCmds) {
		res.ExtraHookErr = firstNonNilCmdErr(allCmds[extraStart:])
	}
	if res.ScoringErr == nil && res.ExtraHookErr == nil && isNonNilErr(execErr) {
		return LedgerPipelineResult{}, execErr
	}
	if len(entities) > 0 {
		hits, err := s.fetchEntityHits(ctx, entities, matched, now)
		if err != nil {
			return LedgerPipelineResult{}, err
		}
		res.Hits = hits
	}
	return res, errors.Join(res.ScoringErr, res.ExtraHookErr)
}

func (s *Store) queueLedgerPipeline(ctx context.Context, pipe goredis.Pipeliner, req LedgerPipelineRequest, owner string, ordered []opentivec.Identifier, now time.Time, cfg ledger.PolicyParams) ledgerPipelineCmds {
	var c ledgerPipelineCmds
	for _, lw := range req.Links {
		if lw.TTL <= 0 || lw.Owner == "" {
			continue
		}
		c.links = append(c.links, s.queueLinkEdge(ctx, pipe, lw.Owner, lw.From, lw.To, lw.TTL, now)...)
		if lw.BothWays {
			c.links = append(c.links, s.queueLinkEdge(ctx, pipe, lw.Owner, lw.To, lw.From, lw.TTL, now)...)
		}
	}
	site := opentivec.Owner(req.Host, "")
	scopes := []string{site}
	if req.Tenant != "" {
		scopes = append(scopes, opentivec.TenantScope(req.Tenant))
	}
	for _, scope := range scopes {
		for _, id := range ordered {
			c.pointers = append(c.pointers, pipe.Get(ctx, s.idKey(scope, id)))
			c.pointerIDs = append(c.pointerIDs, id)
			c.releases = append(c.releases, pipe.Get(ctx, s.releaseKey(scope, id)))
		}
	}

	targets := filterLedgerTargets(ordered, req.SharedIP)
	if req.ReadProfiles && owner != "" && len(targets) > 0 {
		c.profiles = make(map[string]*goredis.MapStringStringCmd, len(targets))
		for _, t := range targets {
			c.profiles[t.Kind+":"+t.Digest] = pipe.HGetAll(ctx, s.ProfileKey(owner, t.Kind, t.Digest))
		}
	}
	if req.ReadProbation && owner != "" {
		for _, id := range ordered {
			if id.Kind != opentivec.KindDevice || id.Digest == "" {
				continue
			}
			if c.probations == nil {
				c.probations = make(map[string]*goredis.MapStringStringCmd)
			}
			c.probations[id.Digest] = pipe.HGetAll(ctx, s.ProbationKey(owner, id.Digest))
		}
	}
	if req.ReadHolds && owner != "" && req.SiteScope != "" && len(targets) > 0 {
		c.holds = make(map[string]*goredis.MapStringStringCmd, len(targets))
		for _, t := range targets {
			c.holds[t.Kind+":"+t.Digest] = pipe.HGetAll(ctx, s.HoldKey(owner, req.SiteScope, t.Kind, t.Digest))
		}
	}
	if req.ReadQuotas && owner != "" && len(targets) > 0 {
		nowSec := now.Unix()
		min24 := strconv.FormatInt(nowSec-ledger.CeilSeconds(cfg.ShapeQuota24hTTL), 10)
		min7d := strconv.FormatInt(nowSec-ledger.CeilSeconds(cfg.SlowLedger7dTTL), 10)
		c.quotas = make(map[string]pipelineQuotaCmds, len(targets))
		for _, t := range targets {
			q24Key := s.QuotaKey24h(owner, t.Kind, t.Digest)
			q24zKey := s.quotaKey24hIndex(owner, t.Kind, t.Digest)
			qsKey := s.SlowLedgerKey(owner, t.Kind, t.Digest)
			grp := pipelineQuotaCmds{
				q10:    pipe.HGetAll(ctx, s.QuotaKey10m(owner, t.Kind, t.Digest)),
				slow24: pipe.ZCount(ctx, qsKey, min24, "+inf"),
				slow7d: pipe.ZCount(ctx, qsKey, min7d, "+inf"),
			}
			if s.checkSingleSlot([]string{q24Key, q24zKey}) == nil {
				grp.q24 = pipe.Eval(ctx, quota24hCountLua, []string{q24Key, q24zKey}, quotaCutoffMs(now, cfg.ShapeQuota24hTTL))
			} else {
				grp.q24Set = pipe.SMembers(ctx, q24Key)
				grp.q24Index = pipe.ZRangeWithScores(ctx, q24zKey, 0, -1)
				grp.q24TTL = pipe.PTTL(ctx, q24Key)
				grp.q24IndexTTL = pipe.PTTL(ctx, q24zKey)
			}
			c.quotas[t.Kind+":"+t.Digest] = grp
		}
	}
	return c
}

func (s *Store) queueLinkEdge(ctx context.Context, pipe goredis.Pipeliner, owner string, from, to opentivec.Identifier, ttl time.Duration, now time.Time) []goredis.Cmder {
	return []goredis.Cmder{
		s.queueLinkEdgeCmd(ctx, pipe, owner, from, to, ttl, now),
	}
}

func checkCorePipelineErrs(c ledgerPipelineCmds) error {
	if err := firstNonNilCmdErr(c.links); err != nil {
		return err
	}
	for _, cmd := range c.pointers {
		if isNonNilErr(cmd.Err()) {
			return cmd.Err()
		}
	}
	for _, cmd := range c.releases {
		if isNonNilErr(cmd.Err()) {
			return cmd.Err()
		}
	}
	return nil
}

func firstNonNilCmdErr(cmds []goredis.Cmder) error {
	for _, cmd := range cmds {
		if isNonNilErr(cmd.Err()) {
			return cmd.Err()
		}
	}
	return nil
}

func hasScoringPipelineErr(c ledgerPipelineCmds) bool {
	for _, cmd := range c.profiles {
		if isNonNilErr(cmd.Err()) {
			return true
		}
	}
	for _, cmd := range c.probations {
		if isNonNilErr(cmd.Err()) {
			return true
		}
	}
	for _, cmd := range c.holds {
		if isNonNilErr(cmd.Err()) {
			return true
		}
	}
	for _, grp := range c.quotas {
		if (grp.q24 != nil && isNonNilErr(grp.q24.Err())) ||
			(grp.q24Set != nil && isNonNilErr(grp.q24Set.Err())) ||
			(grp.q24Index != nil && isNonNilErr(grp.q24Index.Err())) ||
			(grp.q24TTL != nil && isNonNilErr(grp.q24TTL.Err())) ||
			(grp.q24IndexTTL != nil && isNonNilErr(grp.q24IndexTTL.Err())) ||
			isNonNilErr(grp.q10.Err()) || isNonNilErr(grp.slow24.Err()) || isNonNilErr(grp.slow7d.Err()) {
			return true
		}
	}
	return false
}

func decodeBanPointers(c ledgerPipelineCmds) ([]string, map[string][]opentivec.Identifier, int64) {
	var entities []string
	matched := make(map[string][]opentivec.Identifier)
	for i, cmd := range c.pointers {
		entity, err := cmd.Result()
		if err != nil || entity == "" {
			continue
		}
		entities = addMatch(entities, matched, entity, c.pointerIDs[i])
	}
	var releasedMs int64
	for _, cmd := range c.releases {
		if text, err := cmd.Result(); err == nil && text != "" {
			mark, _ := strconv.ParseInt(text, 10, 64)
			releasedMs = max(releasedMs, mark)
		}
	}
	return entities, matched, releasedMs
}

func populateLedgerResults(res *LedgerPipelineResult, c ledgerPipelineCmds, now time.Time, cfg ledger.PolicyParams) {
	if !decodePipelineProfiles(res, c.profiles, cfg) ||
		!decodePipelineProbations(res, c.probations) ||
		!decodePipelineHolds(res, c.holds) ||
		!decodePipelineQuotas(res, c.quotas, now, cfg) {
		markIncompleteLedger(res)
	}
}

func decodePipelineProfiles(res *LedgerPipelineResult, cmds map[string]*goredis.MapStringStringCmd, cfg ledger.PolicyParams) bool {
	if len(cmds) == 0 {
		return true
	}
	rawProfs := make(map[string]map[string]string, len(cmds))
	profs := make(map[string]*ledger.Profile, len(cmds))
	for k, cmd := range cmds {
		fields := cmd.Val()
		if len(fields) == 0 {
			continue
		}
		if !ledger.ValidProfileFieldsForPolicy(fields, cfg) {
			return false
		}
		rawProfs[k] = fields
		profs[k] = ledger.ParseProfile(fields)
	}
	if len(rawProfs) > 0 {
		res.RawProfiles = rawProfs
		res.Profiles = profs
	}
	return true
}

func decodePipelineProbations(res *LedgerPipelineResult, cmds map[string]*goredis.MapStringStringCmd) bool {
	if len(cmds) == 0 {
		return true
	}
	probs := make(map[string]map[string]string, len(cmds))
	for digest, cmd := range cmds {
		fields := cmd.Val()
		if len(fields) == 0 {
			continue
		}
		for _, raw := range fields {
			if !validProbationEntry(raw) {
				return false
			}
		}
		probs[digest] = fields
	}
	if len(probs) > 0 {
		res.Probations = probs
	}
	return true
}

func decodePipelineHolds(res *LedgerPipelineResult, cmds map[string]*goredis.MapStringStringCmd) bool {
	if len(cmds) == 0 {
		return true
	}
	holds := make(map[string]ledger.HoldState, len(cmds))
	for k, cmd := range cmds {
		fields := cmd.Val()
		if len(fields) == 0 {
			continue
		}
		hs, ok := ledger.ParseHoldState(fields)
		if !ok {
			return false
		}
		if hs.Level > 0 {
			holds[k] = hs
		}
	}
	if len(holds) > 0 {
		res.Holds = holds
	}
	return true
}

func decodePipelineQuotas(res *LedgerPipelineResult, cmds map[string]pipelineQuotaCmds, now time.Time, cfg ledger.PolicyParams) bool {
	if len(cmds) == 0 {
		return true
	}
	q24Cutoff := quotaCutoffMs(now, cfg.ShapeQuota24hTTL)
	q10Cutoff := quotaCutoffMs(now, cfg.ScopedValueQuota10mTTL)
	quotas := make(map[string]ledger.QuotaSnapshot, len(cmds))
	for k, grp := range cmds {
		var q24 int
		if grp.q24 != nil {
			var err error
			q24, err = grp.q24.Int()
			if err != nil {
				return false
			}
		} else {
			q24 = countActiveQ24Go(grp.q24Set.Val(), grp.q24Index.Val(), grp.q24TTL.Val(), grp.q24IndexTTL.Val(), q24Cutoff)
		}
		q10Active, ok := filterScopedValues10m(grp.q10.Val(), q10Cutoff)
		if !ok {
			return false
		}
		s24 := int(grp.slow24.Val())
		s7d := int(grp.slow7d.Val())
		if q24 <= 0 && len(q10Active) == 0 && s24 <= 0 && s7d <= 0 {
			continue
		}
		quotas[k] = ledger.QuotaSnapshot{
			ShapeFields:     q10Active,
			Shapes24h:       q24,
			ScopedValues10m: ledger.ParseScopedValues10m(q10Active),
			Slow24h:         s24,
			Slow7d:          s7d,
		}
	}
	if len(quotas) > 0 {
		res.Quotas = quotas
	}
	return true
}

// quotaCutoffMs returns the millisecond timestamp at or before which quota members have expired.
func quotaCutoffMs(now time.Time, window time.Duration) int64 {
	return now.UnixMilli() - ledger.CeilSeconds(window)*1000
}

// countActiveQ24Go mirrors countActiveQ24 in ledger_commit.lua for keys in different cluster slots.
func countActiveQ24Go(members []string, indexed []goredis.Z, setTTL, indexTTL time.Duration, cutoff int64) int {
	if len(members) == 0 {
		return 0
	}
	if len(indexed) == 0 || (indexTTL >= 0 && setTTL >= indexTTL) {
		return len(members)
	}
	scores := make(map[string]float64, len(indexed))
	for _, z := range indexed {
		if m, ok := z.Member.(string); ok {
			scores[m] = z.Score
		}
	}
	cutoffF := float64(cutoff)
	count := 0
	for _, m := range members {
		sc, ok := scores[m]
		if !ok || sc > cutoffF {
			count++
		}
	}
	return max(1, count)
}

func validProbationEntry(raw string) bool {
	parts := strings.Split(raw, "|")
	if len(parts) != 4 || (parts[3] != "0" && parts[3] != "1") {
		return false
	}
	seq, err1 := strconv.ParseInt(parts[0], 10, 64)
	_, err2 := strconv.ParseInt(parts[1], 10, 64)
	_, err3 := strconv.ParseInt(parts[2], 10, 64)
	return err1 == nil && err2 == nil && err3 == nil && seq >= 0
}

const maxSafeUnixMs = (1 << 53) - 1

func filterScopedValues10m(raw map[string]string, cutoff int64) (map[string]string, bool) {
	active := make(map[string]string, len(raw))
	for k, v := range raw {
		idx := strings.LastIndexByte(k, '|')
		if idx <= 0 || idx >= len(k)-1 {
			return nil, false
		}
		if v != "1" {
			ts, err := strconv.ParseInt(v, 10, 64)
			if err != nil || ts <= 0 || ts > maxSafeUnixMs || strconv.FormatInt(ts, 10) != v {
				return nil, false
			}
			if ts <= cutoff {
				continue
			}
		}
		active[k] = v
	}
	return active, true
}

func markIncompleteLedger(res *LedgerPipelineResult) {
	res.RawProfiles = nil
	res.Profiles = nil
	res.Probations = nil
	res.Holds = nil
	res.Quotas = nil
	res.ScoringErr = ErrScoringRead
}

func (s *Store) fetchEntityHits(ctx context.Context, entities []string, matched map[string][]opentivec.Identifier, now time.Time) ([]opentivec.Hit, error) {
	pipe := s.client.Pipeline()
	cmds := make([]*goredis.MapStringStringCmd, len(entities))
	for i, entity := range entities {
		cmds[i] = pipe.HGetAll(ctx, s.entityKey(entity))
	}
	if _, err := pipe.Exec(ctx); err != nil && !errors.Is(err, goredis.Nil) {
		return nil, err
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
	return hits, nil
}

func (s *Store) checkSingleSlot(keys []string) error {
	_, isCluster := s.client.(*goredis.ClusterClient)
	if (!s.strictClusterSlots && !isCluster) || len(keys) <= 1 {
		return nil
	}
	slot := redisHashSlot(keys[0])
	for _, k := range keys[1:] {
		if redisHashSlot(k) != slot {
			return ErrCrossSlot
		}
	}
	return nil
}

func redisHashSlot(key string) uint16 {
	sub := key
	if start := strings.IndexByte(key, '{'); start >= 0 {
		if end := strings.IndexByte(key[start+1:], '}'); end > 0 {
			sub = key[start+1 : start+1+end]
		}
	}
	var crc uint16
	for i := range len(sub) {
		crc ^= uint16(sub[i]) << 8
		for range 8 {
			if crc&0x8000 != 0 {
				crc = (crc << 1) ^ 0x1021
			} else {
				crc <<= 1
			}
		}
	}
	return crc & 0x3FFF
}

func filterLedgerTargets(ids []opentivec.Identifier, sharedIP bool) []opentivec.Identifier {
	out := make([]opentivec.Identifier, 0, len(ids))
	seen := make(map[string]bool, len(ids))
	for _, id := range ids {
		if id.Digest == "" {
			continue
		}
		if id.Kind != opentivec.KindSubject && id.Kind != opentivec.KindDevice && id.Kind != opentivec.KindIP {
			continue
		}
		if id.Kind == opentivec.KindIP && sharedIP {
			continue
		}
		k := id.Kind + ":" + id.Digest
		if !seen[k] {
			seen[k] = true
			out = append(out, id)
		}
	}
	return out
}

func encodeScopedValuesCSV(items []ledger.ShapeValueDigest) string {
	if len(items) == 0 {
		return ""
	}
	parts := make([]string, 0, len(items))
	for _, sv := range items {
		sh := ledger.CleanQuotaToken(sv.Shape)
		dg := ledger.CleanQuotaToken(sv.Digest)
		if sh != "" && dg != "" {
			parts = append(parts, sh+"|"+dg)
		}
	}
	return strings.Join(parts, ",")
}

func (s *Store) genID() string {
	if s.newIDFn != nil {
		return s.newIDFn()
	}
	return newID()
}

func normalizeNow(now time.Time) time.Time {
	if now.IsZero() {
		return time.Now().UTC()
	}
	return now.UTC()
}

func resolveOwner(owner, host, tenant string) string {
	if owner != "" {
		return owner
	}
	return opentivec.Owner(host, tenant)
}

func defaultString(v, def string) string {
	if v == "" {
		return def
	}
	return v
}

func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

func formatExactFloat(v float64) string {
	return strconv.FormatFloat(v, 'g', 17, 64)
}

func ceilMillis(d time.Duration) int64 {
	if d <= 0 {
		return 0
	}
	ms := int64(d / time.Millisecond)
	if d%time.Millisecond != 0 {
		ms++
	}
	return max(ms, 1)
}

func toHundredthsInt(v float64) int64 {
	return int64(math.Round(v * 100))
}

func isNonNilErr(err error) bool {
	return err != nil && !errors.Is(err, goredis.Nil)
}

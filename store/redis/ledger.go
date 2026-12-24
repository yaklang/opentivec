package redis

import (
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"math"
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

const (
	defaultIsolatedBanSource = "entity_scoring"
	defaultIsolatedBanReason = "entity_ban"
	defaultIsolatedBanTTL    = 15 * time.Minute
)

var (
	// ErrScoringRead reports that one or more optional ledger reads (profile, probation,
	// hold, or quota) failed in EvalLookupLedgerPipeline. Core ban Hits, ReleasedMs,
	// and LinksOK remain valid; partial ledger snapshots are cleared.
	ErrScoringRead = errors.New("opentivec/redis: incomplete ledger read")
	// ErrPreCheckFailed reports that an atomic PreCheckKey guard failed before commit.
	ErrPreCheckFailed = errors.New("opentivec/redis: precheck failed")
	// ErrHoldStateInvalid reports malformed or future-dated hold hash fields.
	ErrHoldStateInvalid = errors.New("opentivec/redis: invalid hold state")
	// ErrIsolatedBanRejected reports that an isolated ban failed epoch, revision, or threshold gates.
	ErrIsolatedBanRejected = errors.New("opentivec/redis: isolated ban gate rejected")
)

// ProfileKey returns the Redis key for an entity reputation/risk profile hash.
func (s *Store) ProfileKey(owner, kind, digest string) string {
	return s.prefix + "entity:p:" + s.tag(owner) + ":" + kind + ":" + digest
}

// QuotaKey24h returns the Redis key for an entity's 24-hour distinct shape set.
func (s *Store) QuotaKey24h(owner, kind, digest string) string {
	return s.prefix + "entity:q24:" + s.tag(owner) + ":" + kind + ":" + digest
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

// LedgerCommitTarget describes risk, quota, and hold inputs for one entity identifier.
type LedgerCommitTarget struct {
	ID         opentivec.Identifier
	TrustScore float64
	Deduction  float64
	Signal     ledger.EvidenceSignal
	Quota      *ledger.QuotaUpdate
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

// CommitRiskAndHold atomically validates PreCheckKeys, evolves each target's profile risk
// (dual-half-life lazy decay, freeze window, 24h DedupKey check, net residual accumulation),
// writes Q24/Q10/QS sliding quotas, and advances HysteresisHold in a single Lua script call.
func (s *Store) CommitRiskAndHold(ctx context.Context, req LedgerCommitRequest) ([]LedgerCommitTargetResult, error) {
	if s.client == nil {
		return nil, opentivec.ErrStoreUnavailable
	}
	if req.Owner == "" || len(req.Targets) == 0 {
		return nil, nil
	}
	now := normalizeNow(req.Now)
	cfg := req.Params.Normalized()
	keys, args := s.buildLedgerCommitArgs(req, now, cfg)

	ctx, cancel := s.withTimeout(ctx)
	defer cancel()
	raw, err := ledgerCommitScript.Run(ctx, s.client, keys, args...).StringSlice()
	if err != nil {
		return nil, err
	}
	return parseLedgerCommitResult(raw, req.Targets)
}

func (s *Store) buildLedgerCommitArgs(req LedgerCommitRequest, now time.Time, cfg ledger.PolicyParams) ([]string, []any) {
	keys := make([]string, 0, len(req.PreCheckKeys)+len(req.Targets)*5)
	args := make([]any, 0, 32+len(req.PreCheckKeys)*3+len(req.Targets)*11)

	args = append(args, len(req.PreCheckKeys))
	for _, pc := range req.PreCheckKeys {
		keys = append(keys, pc.Key)
		args = append(args, string(pc.Op), pc.Field, pc.Expected)
	}

	useHold := 0
	if req.SiteScope != "" {
		useHold = 1
	}
	args = append(args,
		now.Unix(),
		useHold,
		strconv.FormatFloat(cfg.HalfLifeLowRisk.Seconds(), 'f', 2, 64),
		strconv.FormatFloat(cfg.HalfLifeHighRisk.Seconds(), 'f', 2, 64),
		strconv.FormatFloat(cfg.RiskHighSplit, 'f', 2, 64),
		int64(cfg.FreezeWindow/time.Second),
		strconv.FormatFloat(cfg.FreezeMinRiskScore, 'f', 2, 64),
		strconv.FormatFloat(cfg.MaxRisk, 'f', 2, 64),
		strconv.FormatFloat(cfg.AlphaLowTrust, 'f', 4, 64),
		strconv.FormatFloat(cfg.AlphaHighTrust, 'f', 4, 64),
		strconv.FormatFloat(cfg.AlphaTrustSplit, 'f', 2, 64),
		boolToInt(cfg.UseNetResidual),
		strconv.FormatFloat(cfg.NetResidualMin, 'f', 2, 64),
		int64(cfg.RiskKeyWindow/time.Second),
		cfg.MaxRiskKeys,
		int64(cfg.ProfileTTL/time.Second),
		int64(cfg.ShapeQuota24hTTL/time.Second),
		int64(cfg.ScopedValueQuota10mTTL/time.Second),
		int64(cfg.SlowLedger7dTTL/time.Second),
		cfg.MaxQuotaMembers,
		toHundredthsInt(cfg.HoldEntryThresholds[0]),
		toHundredthsInt(cfg.HoldEntryThresholds[1]),
		toHundredthsInt(cfg.HoldEntryThresholds[2]),
		toHundredthsInt(cfg.HoldExitThresholds[0]),
		toHundredthsInt(cfg.HoldExitThresholds[1]),
		toHundredthsInt(cfg.HoldExitThresholds[2]),
		int64(cfg.HoldCooldown/time.Second),
		len(req.Targets),
	)

	for i, t := range req.Targets {
		pKey := s.ProfileKey(req.Owner, t.ID.Kind, t.ID.Digest)
		holdKey := pKey
		if useHold == 1 {
			holdKey = s.HoldKey(req.Owner, req.SiteScope, t.ID.Kind, t.ID.Digest)
		}
		keys = append(keys,
			pKey,
			s.QuotaKey24h(req.Owner, t.ID.Kind, t.ID.Digest),
			s.QuotaKey10m(req.Owner, t.ID.Kind, t.ID.Digest),
			s.SlowLedgerKey(req.Owner, t.ID.Kind, t.ID.Digest),
			holdKey,
		)
		args = append(args, buildTargetCommitArgs(t, now, i)...)
	}
	return keys, args
}

func buildTargetCommitArgs(t LedgerCommitTarget, now time.Time, ordinal int) []any {
	quota := ledger.QuotaUpdateFromSignal(t.Signal)
	if t.Quota != nil {
		quota = *t.Quota
	}
	hasQuota := boolToInt(quota.HasWrites())
	q24CSV := ledger.SanitizeQuotaCSV(quota.ShapeKeys)
	q10CSV := encodeScopedValuesCSV(quota.ScopedValueDigests)
	slowMem := quota.SlowDedupMember
	if quota.RecordSlow && slowMem == "" {
		slowMem = strconv.FormatInt(now.UnixNano(), 10) + ":" + strconv.Itoa(ordinal)
	}
	return []any{
		strconv.FormatFloat(t.TrustScore, 'f', 4, 64),
		strconv.FormatFloat(t.Deduction, 'f', 4, 64),
		strconv.FormatFloat(t.Signal.RiskScore, 'f', 4, 64),
		boolToInt(t.Signal.HardBlock),
		boolToInt(t.Signal.AccumulateRisk),
		t.Signal.RiskDedupKey,
		hasQuota,
		q24CSV,
		q10CSV,
		boolToInt(quota.RecordSlow),
		slowMem,
	}
}

func parseLedgerCommitResult(raw []string, targets []LedgerCommitTarget) ([]LedgerCommitTargetResult, error) {
	if len(raw) == 0 {
		return nil, ErrPreCheckFailed
	}
	switch raw[0] {
	case "PRECHECK_FAILED":
		return nil, ErrPreCheckFailed
	case "HOLD_INVALID":
		return nil, ErrHoldStateInvalid
	case "OK":
	default:
		return nil, fmt.Errorf("opentivec/redis: unexpected ledger commit status %q", raw[0])
	}
	const stride = 12
	if len(raw) != 1+len(targets)*stride {
		return nil, fmt.Errorf("opentivec/redis: unexpected ledger commit length %d", len(raw))
	}
	out := make([]LedgerCommitTargetResult, len(targets))
	for i, t := range targets {
		base := 1 + i*stride
		decayed, _ := strconv.ParseFloat(raw[base], 64)
		newR, _ := strconv.ParseFloat(raw[base+1], 64)
		netR, _ := strconv.ParseFloat(raw[base+2], 64)
		fz, _ := strconv.ParseInt(raw[base+3], 10, 64)
		hits, _ := strconv.Atoi(raw[base+6])
		ts, _ := strconv.ParseInt(raw[base+7], 10, 64)
		hLevel, _ := strconv.Atoi(raw[base+9])
		hSince, _ := strconv.ParseInt(raw[base+10], 10, 64)
		hBelow, _ := strconv.ParseInt(raw[base+11], 10, 64)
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
	return out, nil
}

// IsolatedBanRequest creates or checks an isolated scoring ban that never writes
// generic ban:id pointers and never spreads along co-occurrence edges.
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
	Now       time.Time
}

// PutIsolatedBan atomically checks for an existing active isolated ban or creates one
// for the exact committed risk revision without spreading along co-occurrence links.
func (s *Store) PutIsolatedBan(ctx context.Context, req IsolatedBanRequest) (opentivec.Hit, error) {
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
	reason := defaultString(req.Reason, defaultIsolatedBanReason)
	ttl := req.TTL
	if ttl <= 0 {
		ttl = defaultIsolatedBanTTL
	}
	profTTL := req.ProfileTTL
	if profTTL <= 0 {
		profTTL = ledger.DefaultProfileTTL
	}
	entityID := s.genID()
	idEntry := req.ID
	idEntry.TTLMs = ttl.Milliseconds()
	if idEntry.Label == "" {
		idEntry.Label = idEntry.Digest[:min(8, len(idEntry.Digest))]
	}
	encodedIDs, _ := json.Marshal([]opentivec.Identifier{idEntry})

	keys, args := s.buildIsolatedBanBase("put", host, req.Tenant, owner, req.SiteScope, req.ID, req.PreCheckKeys, s.entityKey(entityID))
	epochArg := req.Epoch
	if req.UseEpochKey {
		epochArg = req.EpochSuffix
	}
	args = append(args,
		host, req.Tenant, source, reason, now.UnixMilli(), req.CreatedAfterMs,
		boolToInt(req.UseEpochKey), req.EpochPrefix, epochArg,
		req.Revision,
		strconv.FormatFloat(req.MinRisk, 'f', 2, 64),
		req.RequireHoldLevel,
		entityID, ttl.Milliseconds(), string(encodedIDs), int64(profTTL/time.Second),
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

	keys, args := s.buildIsolatedBanBase("check", host, req.Tenant, owner, req.SiteScope, req.ID, req.PreCheckKeys, scoredKey)
	epochArg := req.Epoch
	if req.UseEpochKey {
		epochArg = req.EpochSuffix
	}
	args = append(args,
		host, req.Tenant, source, "", now.UnixMilli(), req.CreatedAfterMs,
		boolToInt(req.UseEpochKey), req.EpochPrefix, epochArg,
		"",
	)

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
	scoredKey := s.IsolatedBanKey(host, req.Tenant, req.SiteScope, req.ID.Kind, req.ID.Digest)
	keys, args := s.buildIsolatedBanBase("lift", host, req.Tenant, owner, req.SiteScope, req.ID, nil, scoredKey)
	args = append(args, strconv.FormatInt(now.UnixMilli(), 10), liftTTL.Milliseconds())

	ctx, cancel := s.withTimeout(ctx)
	defer cancel()
	_, err := isolatedBanScript.Run(ctx, s.client, keys, args...).StringSlice()
	return err
}

func (s *Store) buildIsolatedBanBase(mode, host, tenant, owner, siteScope string, id opentivec.Identifier, preChecks []PreCheckKey, newEntityKey string) ([]string, []any) {
	keys := make([]string, 0, len(preChecks)+8)
	args := make([]any, 0, 24+len(preChecks)*3)
	args = append(args, mode, len(preChecks))
	for _, pc := range preChecks {
		keys = append(keys, pc.Key)
		args = append(args, string(pc.Op), pc.Field, pc.Expected)
	}
	pKey := s.ProfileKey(owner, id.Kind, id.Digest)
	useHold := 0
	holdKey := pKey
	if siteScope != "" {
		useHold = 1
		holdKey = s.HoldKey(owner, siteScope, id.Kind, id.Digest)
	}
	keys = append(keys,
		s.BanEpochKey(),
		pKey,
		s.IsolatedBanKey(host, tenant, siteScope, id.Kind, id.Digest),
		s.IsolatedBanLiftKey(host, tenant, siteScope, id.Kind, id.Digest),
		s.releaseKey(host, id),
		holdKey,
		s.indexKey(host),
		newEntityKey,
	)
	ePrefix, eSuffix := s.entityKeyParts()
	args = append(args, ePrefix, eSuffix, useHold)
	return keys, args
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

// LedgerPipelineRequest bundles single-RTT link writes, ban lookups, and optional ledger reads.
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
	Hits        []opentivec.Hit
	ReleasedMs  int64
	LinksOK     bool
	RawProfiles map[string]map[string]string
	Profiles    map[string]*ledger.Profile
	Probations  map[string]map[string]string
	Holds       map[string]ledger.HoldState
	Quotas      map[string]ledger.QuotaSnapshot
	ScoringErr  error
}

type pipelineQuotaCmds struct {
	q24    *goredis.IntCmd
	q10    *goredis.MapStringStringCmd
	slow24 *goredis.IntCmd
	slow7d *goredis.IntCmd
}

type ledgerPipelineCmds struct {
	links       []goredis.Cmder
	pointers    []*goredis.StringCmd
	pointerKind []string
	releases    []*goredis.StringCmd
	profiles    map[string]*goredis.MapStringStringCmd
	probations  map[string]*goredis.MapStringStringCmd
	holds       map[string]*goredis.MapStringStringCmd
	quotas      map[string]pipelineQuotaCmds
}

// EvalLookupLedgerPipeline executes link writes, ban pointer + release reads, and optional
// profile, probation, hold, and quota reads in a single Redis pipeline round trip.
// Any error reading optional scoring/ledger keys returns ErrScoringRead while preserving
// complete ban Hits, ReleasedMs, and LinksOK.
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
	if req.ExtraHook != nil {
		req.ExtraHook(ctx, pipe)
	}
	_, execErr := pipe.Exec(ctx)

	if err := checkCorePipelineErrs(cmds); err != nil {
		return LedgerPipelineResult{}, err
	}
	res := LedgerPipelineResult{LinksOK: true}
	entities, matchedKinds, releasedMs := decodeBanPointers(cmds)
	res.ReleasedMs = releasedMs

	if hasScoringPipelineErr(cmds) {
		res.ScoringErr = ErrScoringRead
	} else {
		populateLedgerResults(&res, cmds)
	}
	if res.ScoringErr == nil && execErr != nil && !errors.Is(execErr, goredis.Nil) && req.ExtraHook == nil {
		return LedgerPipelineResult{}, execErr
	}
	if len(entities) > 0 {
		hits, err := s.fetchEntityHits(ctx, entities, matchedKinds, now)
		if err != nil {
			return LedgerPipelineResult{}, err
		}
		res.Hits = hits
	}
	return res, res.ScoringErr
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
	site := opentivec.SiteScope(req.Host)
	scopes := []string{site}
	if req.Tenant != "" {
		scopes = append(scopes, opentivec.TenantScope(req.Tenant))
	}
	for _, scope := range scopes {
		for _, id := range ordered {
			c.pointers = append(c.pointers, pipe.Get(ctx, s.idKey(scope, id)))
			c.pointerKind = append(c.pointerKind, id.Kind)
		}
	}
	for _, id := range ordered {
		c.releases = append(c.releases, pipe.Get(ctx, s.releaseKey(site, id)))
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
		min24 := strconv.FormatInt(nowSec-int64(cfg.ShapeQuota24hTTL/time.Second), 10)
		min7d := strconv.FormatInt(nowSec-int64(cfg.SlowLedger7dTTL/time.Second), 10)
		c.quotas = make(map[string]pipelineQuotaCmds, len(targets))
		for _, t := range targets {
			qsKey := s.SlowLedgerKey(owner, t.Kind, t.Digest)
			c.quotas[t.Kind+":"+t.Digest] = pipelineQuotaCmds{
				q24:    pipe.SCard(ctx, s.QuotaKey24h(owner, t.Kind, t.Digest)),
				q10:    pipe.HGetAll(ctx, s.QuotaKey10m(owner, t.Kind, t.Digest)),
				slow24: pipe.ZCount(ctx, qsKey, min24, "+inf"),
				slow7d: pipe.ZCount(ctx, qsKey, min7d, "+inf"),
			}
		}
	}
	return c
}

func (s *Store) queueLinkEdge(ctx context.Context, pipe goredis.Pipeliner, owner string, from, to opentivec.Identifier, ttl time.Duration, now time.Time) []goredis.Cmder {
	key := s.edgeKey(owner, from)
	return []goredis.Cmder{
		pipe.ZAdd(ctx, key, goredis.Z{
			Score:  float64(now.UnixMilli()),
			Member: to.Kind + "|" + to.Digest + "|" + to.Label,
		}),
		pipe.ZRemRangeByRank(ctx, key, 0, -(maxEdges + 1)),
		pipe.PExpire(ctx, key, ttl),
	}
}

func checkCorePipelineErrs(c ledgerPipelineCmds) error {
	for _, cmd := range c.links {
		if err := cmd.Err(); err != nil && !errors.Is(err, goredis.Nil) {
			return err
		}
	}
	for _, cmd := range c.pointers {
		if err := cmd.Err(); err != nil && !errors.Is(err, goredis.Nil) {
			return err
		}
	}
	for _, cmd := range c.releases {
		if err := cmd.Err(); err != nil && !errors.Is(err, goredis.Nil) {
			return err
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
		if isNonNilErr(grp.q24.Err()) || isNonNilErr(grp.q10.Err()) || isNonNilErr(grp.slow24.Err()) || isNonNilErr(grp.slow7d.Err()) {
			return true
		}
	}
	return false
}

func decodeBanPointers(c ledgerPipelineCmds) ([]string, map[string]string, int64) {
	var entities []string
	matchedKind := make(map[string]string)
	for i, cmd := range c.pointers {
		entity, err := cmd.Result()
		if err != nil || entity == "" {
			continue
		}
		if prevKind, exists := matchedKind[entity]; exists {
			if kindRank(c.pointerKind[i]) < kindRank(prevKind) {
				matchedKind[entity] = c.pointerKind[i]
			}
			continue
		}
		entities = append(entities, entity)
		matchedKind[entity] = c.pointerKind[i]
	}
	var releasedMs int64
	for _, cmd := range c.releases {
		if text, err := cmd.Result(); err == nil && text != "" {
			mark, _ := strconv.ParseInt(text, 10, 64)
			releasedMs = max(releasedMs, mark)
		}
	}
	return entities, matchedKind, releasedMs
}

func populateLedgerResults(res *LedgerPipelineResult, c ledgerPipelineCmds) {
	if len(c.profiles) > 0 {
		rawProfs := make(map[string]map[string]string, len(c.profiles))
		profs := make(map[string]*ledger.Profile, len(c.profiles))
		for k, cmd := range c.profiles {
			fields := cmd.Val()
			if len(fields) == 0 {
				continue
			}
			if !ledger.ValidProfileFields(fields) {
				markIncompleteLedger(res)
				return
			}
			rawProfs[k] = fields
			profs[k] = ledger.ParseProfile(fields)
		}
		if len(rawProfs) > 0 {
			res.RawProfiles = rawProfs
			res.Profiles = profs
		}
	}
	if len(c.probations) > 0 {
		probs := make(map[string]map[string]string, len(c.probations))
		for digest, cmd := range c.probations {
			if fields := cmd.Val(); len(fields) > 0 {
				probs[digest] = fields
			}
		}
		if len(probs) > 0 {
			res.Probations = probs
		}
	}
	if len(c.holds) > 0 {
		holds := make(map[string]ledger.HoldState, len(c.holds))
		for k, cmd := range c.holds {
			fields := cmd.Val()
			if len(fields) == 0 {
				continue
			}
			hs, ok := ledger.ParseHoldState(fields)
			if !ok {
				markIncompleteLedger(res)
				return
			}
			if hs.Level > 0 {
				holds[k] = hs
			}
		}
		if len(holds) > 0 {
			res.Holds = holds
		}
	}
	if len(c.quotas) > 0 {
		quotas := make(map[string]ledger.QuotaSnapshot, len(c.quotas))
		for k, grp := range c.quotas {
			q24 := int(grp.q24.Val())
			q10Raw := grp.q10.Val()
			s24 := int(grp.slow24.Val())
			s7d := int(grp.slow7d.Val())
			if q24 <= 0 && len(q10Raw) == 0 && s24 <= 0 && s7d <= 0 {
				continue
			}
			quotas[k] = ledger.QuotaSnapshot{
				ShapeFields:     q10Raw,
				Shapes24h:       q24,
				ScopedValues10m: ledger.ParseScopedValues10m(q10Raw),
				Slow24h:         s24,
				Slow7d:          s7d,
			}
		}
		if len(quotas) > 0 {
			res.Quotas = quotas
		}
	}
}

func markIncompleteLedger(res *LedgerPipelineResult) {
	res.RawProfiles = nil
	res.Profiles = nil
	res.Probations = nil
	res.Holds = nil
	res.Quotas = nil
	res.ScoringErr = ErrScoringRead
}

func (s *Store) fetchEntityHits(ctx context.Context, entities []string, matchedKinds map[string]string, now time.Time) ([]opentivec.Hit, error) {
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
		hits = append(hits, opentivec.Hit{
			Entity:      entity,
			Source:      fields["source"],
			Left:        left,
			Created:     time.UnixMilli(createdMs),
			MatchedKind: matchedKinds[entity],
		})
	}
	return hits, nil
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

func toHundredthsInt(v float64) int64 {
	return int64(math.Round(v * 100))
}

func isNonNilErr(err error) bool {
	return err != nil && !errors.Is(err, goredis.Nil)
}

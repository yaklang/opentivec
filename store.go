package opentivec

import (
	"context"
	"errors"
	"time"

	"github.com/yaklang/opentivec/fingerprint"
)

// ErrRecoveryCapacity reports that all probation slots for a device are occupied.
var ErrRecoveryCapacity = errors.New("opentivec: recovery probation capacity reached")

// Store abstracts all persistent state for entity bans, co-occurrence links,
// device fingerprints, twin-device probation, and busy-egress tracking.
type Store interface {
	// PutBan records or extends a ban entity for ids.
	// If any identifier already belongs to an active ban in the same scope, ids join that entity.
	// Identifiers that belong to other active bans leave them and join the first one found, and an
	// entity left without identifiers is removed. No identifier's ban is shortened.
	// Otherwise a new entity is created with TTL scaled by 2^priorBans (7-day window, capped at 7 days).
	// A subject joining an existing entity for the first time adds one offense to its owner's
	// seven-day history. Extensions preserve the entity's level and existing members' history.
	// Returns the entity ID.
	PutBan(ctx context.Context, ban Ban, ids []Identifier, now time.Time) (string, error)

	// LookupBans checks all ids in site scope (and tenant scope when tenant != "").
	// Returns active hits (deduplicated per entity, strongest identifier first) and the latest
	// lift release timestamp (Unix ms, 0 if none) for any of the ids in those scopes.
	LookupBans(ctx context.Context, host, tenant string, ids []Identifier, now time.Time) (hits []Hit, releasedMs int64, err error)

	// Flagged reports whether id is currently banned on the site/tenant or was banned within the last 7 days.
	Flagged(ctx context.Context, host, tenant string, id Identifier, now time.Time) (bool, error)

	// InheritBan copies every active ban on from to to (for the remaining TTL) and appends to to the entity's
	// identifier list as Linked so lifting the entity lifts both. If to is already banned, it leaves
	// its other entity and keeps the longer remaining time.
	InheritBan(ctx context.Context, host, tenant string, from, to Identifier, now time.Time) error

	// LiftEntity removes a ban entity in scope, its identifier pointers, co-occurrence edges,
	// repeat history, and writes a short-lived release mark for its identifiers in the scope of
	// the ban. It returns an error without modifying state when the entity belongs to a different scope.
	LiftEntity(ctx context.Context, scope, entityID string, now time.Time) error

	// ListBans returns all active ban entities in scope.
	ListBans(ctx context.Context, scope string, now time.Time) ([]BanRecord, error)

	// Link records a co-occurrence edge between a and b under owner for ttl.
	Link(ctx context.Context, owner string, a, b Identifier, ttl time.Duration, bothWays bool, now time.Time) error

	// Linked returns identifiers that bans should spread to from ids according to spreads
	// (source kind -> allowed target kinds). When spreads is nil, DefaultSpreadPolicy().Edges is used.
	Linked(ctx context.Context, owner string, ids []Identifier, spreads map[string][]string, now time.Time) ([]Identifier, error)

	// StoreFingerprint saves a device's feature map and network observation (/24 or /48).
	// When tokenDigest belongs to an active recovery-probation credential on deviceDigest,
	// the observation is isolated to that credential so the device's confirmed baseline fingerprint
	// is not overwritten until probation completes without conflict.
	// matcher is used to detect fingerprint churn (nil defaults to fingerprint.DefaultBrowserProfile()).
	// Returns the 24-hour churn count (how many times similarity dropped below churn threshold).
	StoreFingerprint(ctx context.Context, owner, deviceDigest, deviceID, tokenDigest string, features fingerprint.Features, network string, matcher fingerprint.Matcher, now time.Time) (churn int, err error)

	// RecoverFingerprint searches accountDevices and recent devices on network (last 7 days)
	// for a unique match against confirmed baseline features using matcher
	// (nil defaults to fingerprint.DefaultBrowserProfile()).
	// Returns zero RecoverMatch if none or ambiguous (>1 match), or the matched device and its
	// baseline Candidate features on unique match.
	RecoverFingerprint(ctx context.Context, owner string, features fingerprint.Features, network string, accountDevices []string, matcher fingerprint.Matcher, now time.Time) (RecoverMatch, error)

	// MarkRecovered registers a credential before issuance. A clean credential graduates
	// after 7 days. A conflict persists through the credential's last valid Unix second.
	// Repeating a registration is idempotent. A full device returns ErrRecoveryCapacity.
	MarkRecovered(ctx context.Context, owner, deviceDigest, tokenDigest string, issued, expiresAt time.Time) error

	// CheckTwin reports whether the credential instance (tokenDigest, issued) on deviceDigest
	// conflicts with an older established credential or a contending recovery credential.
	// An older established credential (or an earlier active probation credential) marks newer
	// probation credentials as twinned and returns false for itself; conflicted probation
	// credentials then return true.
	CheckTwin(ctx context.Context, owner, deviceDigest, tokenDigest string, issued time.Time, now time.Time) (bool, error)

	// RecordEgressDevice records an established device using ipDigest under owner within window.
	// When distinct devices reach threshold, marks the IP as a busy egress for window and returns true.
	RecordEgressDevice(ctx context.Context, owner, ipDigest, deviceDigest string, window time.Duration, threshold int, now time.Time) (busy bool, err error)

	// IsBusyEgress reports whether ipDigest is currently flagged as a busy egress under owner.
	IsBusyEgress(ctx context.Context, owner, ipDigest string, now time.Time) (bool, error)
}

// ProbationFingerprintStore is an optional extension implemented by Stores that report
// whether a stored fingerprint observation fell within an active recovery-probation window.
// Both store/memory and store/redis implement this interface with zero extra I/O.
type ProbationFingerprintStore interface {
	StoreFingerprintWithStatus(
		ctx context.Context,
		owner, deviceDigest, deviceID, tokenDigest string,
		features fingerprint.Features,
		network string,
		matcher fingerprint.Matcher,
		now time.Time,
	) (churn int, probation bool, err error)
}

// BannedRecoveryStore is an optional extension implemented by Stores that can settle an ambiguous
// fingerprint recovery in favor of a banned device. Config.PreferBannedRecovery needs it.
// Both store/memory and store/redis implement this interface.
type BannedRecoveryStore interface {
	// RecoverBannedFingerprint is RecoverFingerprint for the owner of host and tenant, except when
	// several devices match and none of them is among accountDevices. It then returns the one with
	// an active ban on the site or tenant, and if several have one, the one that last reported from
	// network. It still returns zero RecoverMatch if none of them is banned.
	RecoverBannedFingerprint(ctx context.Context, host, tenant string, features fingerprint.Features, network string, accountDevices []string, matcher fingerprint.Matcher, now time.Time) (RecoverMatch, error)
}

// FingerprintViewStore is an optional extension implemented by Stores that preserve a single
// immutable pre-ban baseline anchor before an actively banned device overwrites its fingerprint,
// and return bounded recovery ambiguity summaries. Config.BannedViews needs it.
// Both store/memory and store/redis implement this interface.
type FingerprintViewStore interface {
	// StoreFingerprintWithAnchor saves a device's feature map and network observation like
	// StoreFingerprintWithStatus. When preserveAnchor is true and tokenDigest is not under active
	// recovery probation, if the device has an active ban in the site or tenant scope and no live
	// anchor yet for an active ban entity, the store atomically preserves the pre-overwrite
	// baseline features as a single anchor bound to that (scope, entity) — or records an empty
	// marker when no pre-ban baseline existed so a post-ban first report cannot become the anchor.
	StoreFingerprintWithAnchor(
		ctx context.Context,
		host, tenant, deviceDigest, deviceID, tokenDigest string,
		features fingerprint.Features,
		network string,
		matcher fingerprint.Matcher,
		preserveAnchor bool,
		now time.Time,
	) (churn int, probation bool, err error)

	// RecoverFingerprintViews searches accountDevices and recent devices on network for a match
	// against confirmed baselines (and live active-ban anchors when opts.IncludeBannedAnchors is
	// true), returning the selected match (if any) together with a bounded candidate summary.
	RecoverFingerprintViews(
		ctx context.Context,
		host, tenant string,
		features fingerprint.Features,
		network string,
		accountDevices []string,
		matcher fingerprint.Matcher,
		opts RecoveryOptions,
		now time.Time,
	) (RecoveryResult, error)
}

// EgressActivityStore is an optional extension implemented by Stores that separate raw egress
// device sightings from devices with repeated cross-interval activity before activating
// BusyEgress. Config.BusyEgressMinIntervals >= 2 needs it.
// Both store/memory and store/redis implement this interface.
type EgressActivityStore interface {
	// RecordEgressActivity records deviceDigest on ipDigest under owner at now, tracking both raw
	// distinct devices and per-device distinct activity intervals (each of width intervalStep,
	// requiring minIntervals distinct live buckets within window to count as an active device).
	// When active devices reach threshold, marks the IP as a busy egress for window and returns
	// EgressStats with Busy=true.
	RecordEgressActivity(
		ctx context.Context,
		owner, ipDigest, deviceDigest string,
		window time.Duration,
		threshold int,
		minIntervals int,
		intervalStep time.Duration,
		now time.Time,
	) (EgressStats, error)

	// EgressStats returns the current window's raw/active device counts and busy flag for ipDigest
	// under owner without mutating state.
	EgressStats(ctx context.Context, owner, ipDigest string, window time.Duration, now time.Time) (EgressStats, error)
}

// EgressDeduplicationStore is an optional extension implemented by Stores that deduplicate
// egress devices by a secondary slot key (such as a fingerprint digest) while preserving strict
// per-device identity tracking so a single device rotating its slot can never inflate counts.
// Config.BusyEgressDeduplicateFingerprint needs it.
// Both store/memory and store/redis implement this interface.
type EgressDeduplicationStore interface {
	// RecordEgressDedupActivity records deviceDigest with its current deduplication slot on
	// ipDigest under owner at now. Each device maps to at most one live slot (updating on
	// rotation), so distinct slot counts are always <= distinct qualified device counts.
	// When distinct qualified slots reach threshold, marks the IP as a busy egress for window.
	RecordEgressDedupActivity(
		ctx context.Context,
		owner, ipDigest, deviceDigest, slot string,
		window time.Duration,
		threshold int,
		minIntervals int,
		intervalStep time.Duration,
		now time.Time,
	) (EgressStats, error)
}

const (
	// MachineRetention is how long a MachineStore remembers a sighting.
	MachineRetention = 7 * 24 * time.Hour
	// MaxMachineSightings is how many sightings a MachineStore keeps per network.
	MaxMachineSightings = 64
	// DefaultMaxMachineNetworks bounds the networks retained per owner by the built-in stores.
	DefaultMaxMachineNetworks = 4096
)

// MachineSighting is what one device identity last reported from a network.
type MachineSighting struct {
	DeviceID string
	Features fingerprint.Features
	SeenAt   time.Time // in milliseconds
}

// MachineStore is an optional extension implemented by Stores that remember which device identities
// shared a network. Engine.LinkMachine needs it. Sightings are apart from the fingerprints of
// StoreFingerprint, so they never affect churn, recovery or risk.
// At capacity the built-in stores evict the network with the least recent activity
// for that owner. Configure the limit with memory.NewWithMachineNetworkLimit or
// redis.WithMachineNetworkLimit.
type MachineStore interface {
	// RecordMachine saves s as the sighting of its device on network, in place of an earlier one. It
	// returns the sightings it keeps there, including s, in any order and without those older than
	// MachineRetention at s.SeenAt.
	// Beyond MaxMachineSightings the oldest are dropped, so that many mean that some may be missing.
	// If the device has a later sighting there, RecordMachine changes nothing and returns none.
	// Concurrent calls must not drop each other's sightings.
	RecordMachine(ctx context.Context, owner, network string, s MachineSighting) ([]MachineSighting, error)
}

// DeviceRisk is the recent risk state a Store remembers for one credential instance.
type DeviceRisk struct {
	Signals           []string // browser signals the credential reported within the last 24 hours, sorted
	Churn             int      // fingerprint churns observed within the last 24 hours
	Features          []string // feature codes of the stored fingerprint, sorted; empty when none
	FingerprintDigest string   // deterministic digest of the stored feature map, empty when none
}

// DeviceRiskStore is an optional extension implemented by Stores that remember the anomaly
// signals a browser reports, so later decisions on the same credential can score them.
// Both store/memory and store/redis implement this interface.
//
// Signals belong to the credential instance (deviceDigest, tokenDigest) that reported them.
// Churn and Features follow StoreFingerprint's isolation: a credential under active recovery
// probation sees its own isolated observations, any other credential sees the device baseline.
type DeviceRiskStore interface {
	// RecordDeviceSignal remembers that the credential reported signal at now, for 24 hours.
	// A late write carrying an older time never shortens a newer report's window.
	RecordDeviceSignal(ctx context.Context, owner, deviceDigest, tokenDigest, signal string, now time.Time) error

	// DeviceRisk returns the credential's recent signals, churn count, and stored feature codes.
	DeviceRisk(ctx context.Context, owner, deviceDigest, tokenDigest string, now time.Time) (DeviceRisk, error)
}

// IdentityBaselineStore is an optional extension implemented by Stores that share the client
// stack baselines used for identity drift detection. Engines on such a Store judge a strong
// identity by the same baseline, also after a restart. With any other Store, each Engine keeps
// its own baselines in memory. store/redis implements this interface.
type IdentityBaselineStore interface {
	// UpdateIdentityBaseline atomically replaces the record of strongID under owner with the
	// result of update and keeps it for ttl. update receives nil when there is no record, and
	// may be called again if the record changed meanwhile. Returning an equal record only
	// renews ttl.
	UpdateIdentityBaseline(ctx context.Context, owner, strongID string, ttl time.Duration, update func(prev []byte) []byte) error
}

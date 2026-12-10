package opentivec

import (
	"context"
	"time"

	"github.com/yaklang/opentivec/fingerprint"
)

// Store abstracts all persistent state for entity bans, co-occurrence links,
// device fingerprints, twin-device probation, and busy-egress tracking.
type Store interface {
	// PutBan records or extends a ban entity for ids.
	// If any identifier already belongs to an active ban in the same scope, ids join that entity.
	// Otherwise a new entity is created with TTL scaled by 2^priorBans (7-day window, capped at 7 days).
	// Returns the entity ID.
	PutBan(ctx context.Context, ban Ban, ids []Identifier, now time.Time) (string, error)

	// LookupBans checks all ids in site scope (and tenant scope when tenant != "").
	// Returns active hits (deduplicated per entity, strongest identifier first) and the latest
	// lift release timestamp (Unix ms, 0 if none) for any of the ids on the site.
	LookupBans(ctx context.Context, host, tenant string, ids []Identifier, now time.Time) (hits []Hit, releasedMs int64, err error)

	// Flagged reports whether id is currently banned on the site/tenant or was banned within the last 7 days.
	Flagged(ctx context.Context, host, tenant string, id Identifier, now time.Time) (bool, error)

	// InheritBan copies every active ban on from to to (for the remaining TTL) and appends to to the entity's
	// identifier list as Linked so lifting the entity lifts both.
	InheritBan(ctx context.Context, host, tenant string, from, to Identifier, now time.Time) error

	// LiftEntity removes a ban entity, its identifier pointers, co-occurrence edges, repeat history,
	// and writes a short-lived release mark for its identifiers.
	LiftEntity(ctx context.Context, scope, entityID string, now time.Time) error

	// ListBans returns all active ban entities in scope.
	ListBans(ctx context.Context, scope string, now time.Time) ([]BanRecord, error)

	// Link records a co-occurrence edge between a and b under owner for ttl.
	Link(ctx context.Context, owner string, a, b Identifier, ttl time.Duration, bothWays bool, now time.Time) error

	// Linked returns identifiers that bans should spread to from ids according to spreads
	// (source kind -> allowed target kinds). When spreads is nil, DefaultSpreadPolicy().Edges is used.
	Linked(ctx context.Context, owner string, ids []Identifier, spreads map[string][]string, now time.Time) ([]Identifier, error)

	// StoreFingerprint saves a device's feature map and network observation (/24 or /48).
	// matcher is used to detect fingerprint churn (nil defaults to fingerprint.DefaultBrowserProfile()).
	// Returns the 24-hour churn count (how many times similarity dropped below churn threshold).
	StoreFingerprint(ctx context.Context, owner, deviceDigest, deviceID string, features fingerprint.Features, network string, matcher fingerprint.Matcher, now time.Time) (churn int, err error)

	// RecoverFingerprint searches accountDevices and recent devices on network (last 7 days)
	// for a unique match against features using matcher (nil defaults to fingerprint.DefaultBrowserProfile()).
	// Returns zero RecoverMatch if none or ambiguous (>1 match).
	RecoverFingerprint(ctx context.Context, owner string, features fingerprint.Features, network string, accountDevices []string, matcher fingerprint.Matcher, now time.Time) (RecoverMatch, error)

	// MarkRecovered places a recovered device identity on 7-day twin probation with its newly issued token timestamp.
	MarkRecovered(ctx context.Context, owner, deviceDigest string, issued time.Time) error

	// CheckTwin reports whether a token issued at issued is a twin copy handed out by recovery
	// while the original browser still holds an older token. An older token marks the device as twinned
	// and returns false; the recovered copy then returns true.
	CheckTwin(ctx context.Context, owner, deviceDigest string, issued time.Time, now time.Time) (bool, error)

	// RecordEgressDevice records an established device using ipDigest under owner within window.
	// When distinct devices reach threshold, marks the IP as a busy egress for window and returns true.
	RecordEgressDevice(ctx context.Context, owner, ipDigest, deviceDigest string, window time.Duration, threshold int, now time.Time) (busy bool, err error)

	// IsBusyEgress reports whether ipDigest is currently flagged as a busy egress under owner.
	IsBusyEgress(ctx context.Context, owner, ipDigest string, now time.Time) (bool, error)
}

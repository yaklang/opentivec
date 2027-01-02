package redis_test

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	goredis "github.com/redis/go-redis/v9"

	"github.com/yaklang/opentivec"
	"github.com/yaklang/opentivec/fingerprint"
	"github.com/yaklang/opentivec/store/redis"
)

func newTestStore(t *testing.T, opts ...redis.Option) (*redis.Store, *miniredis.Miniredis) {
	t.Helper()
	mr := miniredis.RunT(t)
	client := goredis.NewClient(&goredis.Options{Addr: mr.Addr()})
	t.Cleanup(func() { _ = client.Close() })
	return redis.New(client, opts...), mr
}

func makeFeatures(seed string) fingerprint.Features {
	codes := []string{
		"gl", "gp", "gx", "ft", "hc", "dm", "pf", "mp", "mc",
		"cv", "au", "tz", "to", "it", "vo", "sr",
		"sc", "sa", "cd", "pr", "tp", "pt", "lg", "sq",
	}
	f := make(fingerprint.Features, len(codes))
	for _, c := range codes {
		f[c] = fmt.Sprintf("%s-%s", seed, c)
	}
	return f
}

func TestNilClientUnavailable(t *testing.T) {
	ctx := context.Background()
	s := redis.New(nil)
	now := time.Now()
	id := opentivec.Identifier{Kind: opentivec.KindDevice, Digest: "d1", TTLMs: 60000}

	if _, err := s.PutBan(ctx, opentivec.Ban{Host: "a.com"}, []opentivec.Identifier{id}, now); !errors.Is(err, opentivec.ErrStoreUnavailable) {
		t.Fatalf("expected ErrStoreUnavailable, got %v", err)
	}
	if _, _, err := s.LookupBans(ctx, "a.com", "", []opentivec.Identifier{id}, now); !errors.Is(err, opentivec.ErrStoreUnavailable) {
		t.Fatalf("expected ErrStoreUnavailable, got %v", err)
	}
	if _, err := s.IsBusyEgress(ctx, "a.com", "ip1", now); !errors.Is(err, opentivec.ErrStoreUnavailable) {
		t.Fatalf("expected ErrStoreUnavailable, got %v", err)
	}
	if _, err := s.RecoverBannedFingerprint(ctx, "a.com", "", nil, "", nil, nil, now); !errors.Is(err, opentivec.ErrStoreUnavailable) {
		t.Fatalf("expected ErrStoreUnavailable, got %v", err)
	}
}

func TestCustomPrefixAndPutLookupJoin(t *testing.T) {
	ctx := context.Background()
	s, mr := newTestStore(t, redis.WithPrefix("custom:"), redis.WithTimeout(500*time.Millisecond))
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)

	dev := opentivec.Identifier{Kind: opentivec.KindDevice, Digest: "dev1", Label: "d1", TTLMs: (10 * time.Minute).Milliseconds()}
	ip := opentivec.Identifier{Kind: opentivec.KindIP, Digest: "ip1", Label: "1.2.3.4", TTLMs: (5 * time.Minute).Milliseconds()}
	subj := opentivec.Identifier{Kind: opentivec.KindSubject, Digest: "sub1", Label: "u1", TTLMs: (15 * time.Minute).Milliseconds()}

	ban := opentivec.Ban{Host: "Example.COM:443", Tenant: "t1", Source: "behavior", Reason: "abuse"}
	ent1, err := s.PutBan(ctx, ban, []opentivec.Identifier{dev, ip}, now)
	if err != nil {
		t.Fatalf("PutBan: %v", err)
	}
	if len(ent1) != 16 {
		t.Fatalf("expected 16-char hex entity ID, got %q", ent1)
	}
	if !mr.Exists("custom:ban:e:" + ent1) {
		t.Fatalf("expected custom prefix key to exist")
	}

	// Pass IP before Device: MatchedKind must still be device.
	hits, releasedMs, err := s.LookupBans(ctx, "example.com:443", "t1", []opentivec.Identifier{ip, dev}, now.Add(time.Minute))
	if err != nil {
		t.Fatalf("LookupBans: %v", err)
	}
	if releasedMs != 0 || len(hits) != 1 || hits[0].Entity != ent1 || hits[0].MatchedKind != opentivec.KindDevice {
		t.Fatalf("unexpected lookup: hits=%+v releasedMs=%d", hits, releasedMs)
	}
	if hits[0].Left != 9*time.Minute {
		t.Fatalf("expected 9m left, got %v", hits[0].Left)
	}

	// Join existing entity with subject.
	ent2, err := s.PutBan(ctx, ban, []opentivec.Identifier{dev, subj}, now.Add(time.Minute))
	if err != nil || ent2 != ent1 {
		t.Fatalf("expected join to %q, got %q, err=%v", ent1, ent2, err)
	}
	hits, _, err = s.LookupBans(ctx, "example.com:443", "t1", []opentivec.Identifier{ip, dev, subj}, now.Add(2*time.Minute))
	if err != nil || len(hits) != 1 || hits[0].MatchedKind != opentivec.KindSubject || hits[0].Left != 14*time.Minute {
		t.Fatalf("unexpected hit after join: %+v, err=%v", hits, err)
	}

	// Tenant-scoped ban comes after site-scoped ban.
	tenantBan := opentivec.Ban{Host: "other.com", Tenant: "t1", Source: "manual", TenantScope: true}
	tEnt, err := s.PutBan(ctx, tenantBan, []opentivec.Identifier{subj}, now.Add(2*time.Minute))
	if err != nil {
		t.Fatalf("PutBan tenant: %v", err)
	}
	hits, _, err = s.LookupBans(ctx, "example.com:443", "t1", []opentivec.Identifier{subj}, now.Add(3*time.Minute))
	if err != nil || len(hits) != 2 || hits[0].Entity != ent1 || hits[1].Entity != tEnt {
		t.Fatalf("expected site then tenant hits, got %+v, err=%v", hits, err)
	}
	if hits[1].Left != 29*time.Minute {
		t.Fatalf("expected a doubled 15-minute ban after the site extension, got %v remaining", hits[1].Left)
	}
}

func TestSubjectHistoryOnBanExtension(t *testing.T) {
	ctx := t.Context()
	s, mr := newTestStore(t)
	now := time.Unix(1_800_000_000, 0)
	ban := opentivec.Ban{Host: "App.Example.com:443", Tenant: "north", GraceKey: "grace"}
	dev := opentivec.Identifier{Kind: opentivec.KindDevice, Digest: "dev", TTLMs: 600_000}
	sub := opentivec.Identifier{Kind: opentivec.KindSubject, Digest: "alice", TTLMs: 60_000, Linked: true}
	key := s.HistoryKey(opentivec.TenantScope(ban.Tenant), sub)
	entity, err := s.PutBan(ctx, ban, []opentivec.Identifier{dev}, now)
	if err != nil || entity == "" {
		t.Fatalf("PutBan: id=%q err=%v", entity, err)
	}
	advance := func(d time.Duration) {
		now = now.Add(d)
		mr.FastForward(d)
	}
	advance(time.Minute)
	if err := mr.Set(ban.GraceKey, "1"); err != nil {
		t.Fatal(err)
	}
	if id, err := s.PutBan(ctx, ban, []opentivec.Identifier{dev, sub}, now); err != nil || id != "" || mr.Exists(key) {
		t.Fatalf("grace should suppress extension and history: id=%q err=%v", id, err)
	}
	mr.Del(ban.GraceKey)
	extend := func() {
		t.Helper()
		id, err := s.PutBan(ctx, ban, []opentivec.Identifier{dev, sub, sub}, now)
		if err != nil || id != entity {
			t.Fatalf("extension: id=%q err=%v", id, err)
		}
	}
	extend()
	advance(2 * time.Minute)
	sub.Linked = false
	extend()
	window := 7 * 24 * time.Hour
	if count, err := mr.Get(key); err != nil || count != "1" || mr.TTL(key) != window-2*time.Minute {
		t.Errorf("unexpected subject history: count=%q ttl=%v err=%v", count, mr.TTL(key), err)
	}
	advance(window - 2*time.Minute - time.Second)
	if flagged, err := s.Flagged(ctx, "other.example.com", ban.Tenant, sub, now); err != nil || !flagged {
		t.Errorf("missing subject history after natural expiry: flagged=%t err=%v", flagged, err)
	}
	advance(time.Second)
	if flagged, err := s.Flagged(ctx, ban.Host, ban.Tenant, sub, now); err != nil || flagged {
		t.Fatalf("expected history to expire: flagged=%t err=%v", flagged, err)
	}
}

// Interleave a second store's write after the first has read the entity.
type interleavedRead struct {
	goredis.UniversalClient
	afterRead func()
}

func (c interleavedRead) HGetAll(ctx context.Context, key string) *goredis.MapStringStringCmd {
	original := c.UniversalClient.HGetAll(ctx, key)
	c.afterRead()
	return original
}

func TestConcurrentSubjectExtension(t *testing.T) {
	for _, tagged := range []bool{false, true} {
		for _, action := range []string{"extend", "inherit", "lift", "refresh-after-lift", "grace"} {
			t.Run(fmt.Sprintf("%s/cluster_tags=%t", action, tagged), func(t *testing.T) {
				testSubjectInterleaving(t, action, tagged)
			})
		}
	}
}

func testSubjectInterleaving(t *testing.T, action string, tagged bool) {
	ctx := t.Context()
	opt := redis.WithClusterHashTags(tagged)
	s, mr := newTestStore(t, opt)
	now := time.Unix(1_800_000_000, 0)
	ban := opentivec.Ban{Host: "example.com"}
	dev := opentivec.Identifier{Kind: opentivec.KindDevice, Digest: "d", TTLMs: 60_000}
	sub := opentivec.Identifier{Kind: opentivec.KindSubject, Digest: "s", TTLMs: 60_000}
	entity, err := s.PutBan(ctx, ban, []opentivec.Identifier{dev}, now)
	if err != nil || entity == "" {
		t.Fatalf("initial ban: id=%q err=%v", entity, err)
	}

	ids := []opentivec.Identifier{dev, sub}
	client := goredis.NewClient(&goredis.Options{Addr: mr.Addr()})
	t.Cleanup(func() { _ = client.Close() })
	other := redis.New(interleavedRead{client, func() {
		switch action {
		case "refresh-after-lift":
			if err := s.LiftEntity(ctx, ban.Scope(), entity, now); err != nil {
				t.Fatal(err)
			}
		case "grace":
			if err := mr.Set(ban.GraceKey, "1"); err != nil {
				t.Fatal(err)
			}
		default:
			if id, err := s.PutBan(ctx, ban, ids, now); err != nil || id != entity {
				t.Fatalf("concurrent extension: id=%q err=%v", id, err)
			}
		}
	}}, opt)
	key := s.HistoryKey(ban.Scope(), sub)
	switch action {
	case "extend":
		_, err = other.PutBan(ctx, ban, ids, now)
	case "inherit":
		err = other.InheritBan(ctx, ban.Host, "", dev, opentivec.Identifier{Kind: opentivec.KindDevice, Digest: "twin"}, now)
	case "lift":
		err = other.LiftEntity(ctx, ban.Scope(), entity, now)
	case "refresh-after-lift":
		_, err = other.PutBan(ctx, ban, []opentivec.Identifier{dev}, now)
	case "grace":
		ban.GraceKey = "grace"
		if id, err := other.PutBan(ctx, ban, ids, now); err != nil || id != "" || mr.Exists(key) {
			t.Fatalf("late grace must suppress the addition: id=%q err=%v", id, err)
		}
		return
	}
	if !errors.Is(err, goredis.TxFailedErr) {
		t.Fatalf("expected a stale membership conflict, got %v", err)
	}
	if action == "refresh-after-lift" {
		if mr.Exists(s.EntityKey(entity)) {
			t.Fatal("stale refresh recreated the lifted entity")
		}
		return
	}
	if id, err := s.PutBan(ctx, ban, ids, now); err != nil || id != entity {
		t.Fatalf("replay: id=%q err=%v", id, err)
	}
	if count, err := mr.Get(key); err != nil || count != "1" {
		t.Fatalf("concurrent additions counted %q times, err=%v", count, err)
	}
	if err := s.LiftEntity(ctx, ban.Scope(), entity, now); err != nil || mr.Exists(key) {
		t.Fatalf("lift should remove subject history, err=%v", err)
	}
}

func TestEscalationCapsAndGraceKey(t *testing.T) {
	ctx := context.Background()
	s, mr := newTestStore(t)
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)

	dev := opentivec.Identifier{Kind: opentivec.KindDevice, Digest: "dev-esc", Label: "d", TTLMs: (10 * time.Minute).Milliseconds()}
	ban := opentivec.Ban{Host: "a.com", Source: "behavior"}

	// 1st ban: level 1 -> 10m
	e1, err := s.PutBan(ctx, ban, []opentivec.Identifier{dev}, now)
	if err != nil || e1 == "" {
		t.Fatalf("1st PutBan: %q, %v", e1, err)
	}

	// Expire 1st ban in Redis.
	mr.FastForward(15 * time.Minute)
	t2 := now.Add(15 * time.Minute)

	// GraceKey active skips PutBan without escalating.
	_ = mr.Set("grace:1", "1")
	mr.SetTTL("grace:1", 5*time.Minute)
	graceBan := ban
	graceBan.GraceKey = "grace:1"
	skipped, err := s.PutBan(ctx, graceBan, []opentivec.Identifier{dev}, t2)
	if err != nil || skipped != "" {
		t.Fatalf("expected grace skip, got %q, %v", skipped, err)
	}

	// 2nd ban: level 2 -> 20m
	e2, err := s.PutBan(ctx, ban, []opentivec.Identifier{dev}, t2)
	if err != nil || e2 == "" || e2 == e1 {
		t.Fatalf("2nd PutBan: %q, %v", e2, err)
	}
	hits, _, _ := s.LookupBans(ctx, "a.com", "", []opentivec.Identifier{dev}, t2)
	if len(hits) != 1 || hits[0].Left != 20*time.Minute {
		t.Fatalf("expected 20m escalated TTL, got %+v", hits)
	}

	// 3rd ban: level 3 -> 40m
	mr.FastForward(25 * time.Minute)
	t3 := t2.Add(25 * time.Minute)
	_, err = s.PutBan(ctx, ban, []opentivec.Identifier{dev}, t3)
	if err != nil {
		t.Fatalf("3rd PutBan: %v", err)
	}
	hits, _, _ = s.LookupBans(ctx, "a.com", "", []opentivec.Identifier{dev}, t3)
	if len(hits) != 1 || hits[0].Left != 40*time.Minute {
		t.Fatalf("expected 40m escalated TTL, got %+v", hits)
	}

	// Cap at 7 days and min 1s.
	huge := opentivec.Identifier{Kind: opentivec.KindDevice, Digest: "dev-huge", Label: "h", TTLMs: (10 * 24 * time.Hour).Milliseconds()}
	_, _ = s.PutBan(ctx, ban, []opentivec.Identifier{huge}, t3)
	hits, _, _ = s.LookupBans(ctx, "a.com", "", []opentivec.Identifier{huge}, t3)
	if len(hits) != 1 || hits[0].Left != 7*24*time.Hour {
		t.Fatalf("expected 7d cap, got %+v", hits)
	}

	tiny := opentivec.Identifier{Kind: opentivec.KindDevice, Digest: "dev-tiny", Label: "t", TTLMs: 100}
	_, _ = s.PutBan(ctx, ban, []opentivec.Identifier{tiny}, t3)
	hits, _, _ = s.LookupBans(ctx, "a.com", "", []opentivec.Identifier{tiny}, t3)
	if len(hits) != 1 || hits[0].Left != time.Second {
		t.Fatalf("expected 1s min, got %+v", hits)
	}

	// After 7d history window expires, escalation resets to level 1.
	mr.FastForward(8 * 24 * time.Hour)
	t4 := t3.Add(8 * 24 * time.Hour)
	_, err = s.PutBan(ctx, ban, []opentivec.Identifier{dev}, t4)
	if err != nil {
		t.Fatalf("reset PutBan: %v", err)
	}
	hits, _, _ = s.LookupBans(ctx, "a.com", "", []opentivec.Identifier{dev}, t4)
	if len(hits) != 1 || hits[0].Left != 10*time.Minute {
		t.Fatalf("expected reset to 10m, got %+v", hits)
	}
}

func TestFlaggedInheritAndLift(t *testing.T) {
	ctx := context.Background()
	s, mr := newTestStore(t)
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)

	dev1 := opentivec.Identifier{Kind: opentivec.KindDevice, Digest: "d1", Label: "d1", TTLMs: (10 * time.Minute).Milliseconds()}
	dev2 := opentivec.Identifier{Kind: opentivec.KindDevice, Digest: "d2", Label: "d2"}
	subj := opentivec.Identifier{Kind: opentivec.KindSubject, Digest: "u1", Label: "u1"}

	owner := opentivec.Owner("a.com", "t1")
	_ = s.Link(ctx, owner, dev1, subj, time.Hour, true, now)

	ban := opentivec.Ban{Host: "a.com", Tenant: "t1", Source: "behavior"}
	ent, err := s.PutBan(ctx, ban, []opentivec.Identifier{dev1}, now)
	if err != nil {
		t.Fatalf("PutBan: %v", err)
	}

	// InheritBan copies active ban to dev2 for remaining TTL and marks Linked.
	mr.FastForward(3 * time.Minute)
	tInherit := now.Add(3 * time.Minute)
	if err := s.InheritBan(ctx, "a.com", "t1", dev1, dev2, tInherit); err != nil {
		t.Fatalf("InheritBan: %v", err)
	}
	hits, _, err := s.LookupBans(ctx, "a.com", "t1", []opentivec.Identifier{dev2}, tInherit)
	if err != nil || len(hits) != 1 || hits[0].Entity != ent {
		t.Fatalf("expected inherited hit on dev2, got %+v, err=%v", hits, err)
	}
	recs, err := s.ListBans(ctx, opentivec.SiteScope("a.com"), tInherit)
	if err != nil || len(recs) != 1 || len(recs[0].Identifiers) != 2 || !recs[0].Identifiers[1].Linked {
		t.Fatalf("expected dev2 appended as Linked, got %+v, err=%v", recs, err)
	}

	// Flagged is true while banned.
	flagged, err := s.Flagged(ctx, "a.com", "t1", dev1, tInherit)
	if err != nil || !flagged {
		t.Fatalf("expected flagged=true while banned")
	}

	// LiftEntity clears pointers, history, edges, and writes 10m release mark.
	mr.FastForward(time.Minute)
	tLift := tInherit.Add(time.Minute)
	if err := s.LiftEntity(ctx, opentivec.SiteScope("a.com"), ent, tLift); err != nil {
		t.Fatalf("LiftEntity: %v", err)
	}
	hits, relMs, err := s.LookupBans(ctx, "a.com", "t1", []opentivec.Identifier{dev1, dev2}, tLift.Add(time.Minute))
	if err != nil || len(hits) != 0 {
		t.Fatalf("expected no hits after lift, got %+v, err=%v", hits, err)
	}
	if relMs != tLift.UnixMilli() {
		t.Fatalf("expected releasedMs=%d, got %d", tLift.UnixMilli(), relMs)
	}

	// History and edges cleared.
	flagged, _ = s.Flagged(ctx, "a.com", "t1", dev1, tLift.Add(time.Minute))
	if flagged {
		t.Fatalf("expected flagged=false after lift")
	}
	linked, _ := s.Linked(ctx, owner, []opentivec.Identifier{dev1}, nil, tLift.Add(time.Minute))
	if len(linked) != 0 {
		t.Fatalf("expected edges cleared after lift, got %+v", linked)
	}

	// Release mark expires after 10 minutes.
	mr.FastForward(11 * time.Minute)
	_, relMsExpired, _ := s.LookupBans(ctx, "a.com", "t1", []opentivec.Identifier{dev1}, tLift.Add(11*time.Minute))
	if relMsExpired != 0 {
		t.Fatalf("expected release mark expired, got %d", relMsExpired)
	}
}

func TestLiftEntityKeepsReassignedIdentifiers(t *testing.T) {
	for _, tagged := range []bool{false, true} {
		for _, during := range []bool{false, true} {
			t.Run(fmt.Sprintf("cluster_tags=%t/reassigned_during_lift=%t", tagged, during), func(t *testing.T) {
				testLiftAfterReassignment(t, tagged, during)
			})
		}
	}
}

func testLiftAfterReassignment(t *testing.T, tagged, during bool) {
	ctx := t.Context()
	opt := redis.WithClusterHashTags(tagged)
	s, mr := newTestStore(t, opt)
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	ban := opentivec.Ban{Host: "a.com", Source: "test"}
	device := func(digest string) opentivec.Identifier {
		return opentivec.Identifier{Kind: opentivec.KindDevice, Digest: digest, TTLMs: time.Hour.Milliseconds()}
	}
	put := func(ids ...opentivec.Identifier) string {
		t.Helper()
		entity, err := s.PutBan(ctx, ban, ids, now)
		if err != nil {
			t.Fatalf("PutBan: %v", err)
		}
		return entity
	}
	check := func(id opentivec.Identifier, wantOwner string, wantReleasedMs int64, wantKept bool) {
		t.Helper()
		hits, releasedMs, err := s.LookupBans(ctx, ban.Host, "", []opentivec.Identifier{id}, now)
		if err != nil {
			t.Fatalf("LookupBans: %v", err)
		}
		owner := ""
		if len(hits) > 0 {
			owner = hits[0].Entity
		}
		if owner != wantOwner || releasedMs != wantReleasedMs {
			t.Errorf("%s: owner=%q releasedMs=%d, want %q and %d", id.Digest, owner, releasedMs, wantOwner, wantReleasedMs)
		}
		// Every ban has expired by then, so only the repeat history can flag id.
		if flagged, err := s.Flagged(ctx, ban.Host, "", id, now.Add(2*time.Hour)); err != nil || flagged != wantKept {
			t.Errorf("%s: flagged=%t err=%v, want %t", id.Digest, flagged, err, wantKept)
		}
		linked, err := s.Linked(ctx, ban.Scope(), []opentivec.Identifier{id}, nil, now)
		if err != nil || (len(linked) == 1) != wantKept {
			t.Errorf("%s: linked=%+v err=%v, want kept=%t", id.Digest, linked, err, wantKept)
		}
	}

	own, shared, other := device("own"), device("shared"), device("other")
	for _, id := range []opentivec.Identifier{own, shared} {
		subject := opentivec.Identifier{Kind: opentivec.KindSubject, Digest: "subject-" + id.Digest}
		if err := s.Link(ctx, ban.Scope(), id, subject, time.Hour, false, now); err != nil {
			t.Fatalf("Link: %v", err)
		}
	}
	isolated, err := s.PutIsolatedBan(ctx, redis.IsolatedBanRequest{Host: ban.Host, ID: shared, Revision: "0:0", Now: now})
	if err != nil || isolated.Entity == "" {
		t.Fatalf("PutIsolatedBan: hit=%+v err=%v", isolated, err)
	}

	previous := put(shared, own)
	current := put(other)
	reassign := func() {
		t.Helper()
		if got := put(other, shared); got != current {
			t.Fatalf("reassignment extended %q, want %q", got, current)
		}
	}
	lifter := s
	if during {
		client := goredis.NewClient(&goredis.Options{Addr: mr.Addr()})
		t.Cleanup(func() { _ = client.Close() })
		lifter = redis.New(interleavedRead{client, reassign}, opt)
	} else {
		reassign()
	}
	if err := lifter.LiftEntity(ctx, ban.Scope(), previous, now); err != nil {
		t.Fatalf("LiftEntity(previous): %v", err)
	}
	check(shared, current, 0, true)
	check(own, "", now.UnixMilli(), false)
	hit, err := s.IsIsolatedBanned(ctx, redis.IsolatedBanQuery{Host: ban.Host, ID: shared, Now: now})
	if err != nil || hit.Entity != isolated.Entity {
		t.Errorf("isolated ban after lifting the previous entity: hit=%+v err=%v, want %q", hit, err, isolated.Entity)
	}

	if err := s.LiftEntity(ctx, ban.Scope(), current, now); err != nil {
		t.Fatalf("LiftEntity(current): %v", err)
	}
	check(shared, "", now.UnixMilli(), false)
}

func TestLiftEntityKeepsExpiredReassignedIdentifier(t *testing.T) {
	for _, tagged := range []bool{false, true} {
		t.Run(fmt.Sprintf("cluster_tags=%t", tagged), func(t *testing.T) {
			ctx := t.Context()
			s, mr := newTestStore(t, redis.WithClusterHashTags(tagged))
			now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
			ban := opentivec.Ban{Host: "a.com", Source: "test"}
			device := func(digest string, ttl time.Duration) opentivec.Identifier {
				return opentivec.Identifier{Kind: opentivec.KindDevice, Digest: digest, TTLMs: ttl.Milliseconds()}
			}
			x := device("x", 10*time.Second)
			y := device("y", time.Hour)
			z := device("z", time.Hour)
			peer := opentivec.Identifier{Kind: opentivec.KindSubject, Digest: "peer-x"}

			if err := s.Link(ctx, ban.Scope(), x, peer, 2*time.Hour, false, now); err != nil {
				t.Fatalf("Link: %v", err)
			}
			entA, err := s.PutBan(ctx, ban, []opentivec.Identifier{x, y}, now)
			if err != nil {
				t.Fatalf("PutBan(A): %v", err)
			}

			// x's pointer expires, then x is banned again under a new entity B.
			now = now.Add(15 * time.Second)
			mr.FastForward(15 * time.Second)
			entB, err := s.PutBan(ctx, ban, []opentivec.Identifier{x, z}, now)
			if err != nil || entB == entA {
				t.Fatalf("PutBan(B): entB=%q entA=%q err=%v", entB, entA, err)
			}

			// B's x pointer (scaled to 20s at level 2) also expires while B stays active via z;
			// lifting A must leave x intact.
			now = now.Add(25 * time.Second)
			mr.FastForward(25 * time.Second)
			if err := s.LiftEntity(ctx, ban.Scope(), entA, now); err != nil {
				t.Fatalf("LiftEntity(A): %v", err)
			}
			if flagged, err := s.Flagged(ctx, ban.Host, "", x, now); err != nil || !flagged {
				t.Fatalf("Flagged(x) after LiftEntity(A) = %t, err=%v, want true", flagged, err)
			}
			if linked, err := s.Linked(ctx, ban.Scope(), []opentivec.Identifier{x}, nil, now); err != nil || len(linked) != 1 {
				t.Fatalf("Linked(x) after LiftEntity(A) = %+v, err=%v, want 1", linked, err)
			}
			if _, releasedMs, err := s.LookupBans(ctx, ban.Host, "", []opentivec.Identifier{x}, now); err != nil || releasedMs != 0 {
				t.Fatalf("LookupBans(x) after LiftEntity(A): releasedMs=%d, err=%v, want 0", releasedMs, err)
			}

			// A third ban on x must escalate to level 3.
			entC, err := s.PutBan(ctx, ban, []opentivec.Identifier{x}, now)
			if err != nil {
				t.Fatalf("PutBan(C): %v", err)
			}
			recs, err := s.ListBans(ctx, ban.Scope(), now)
			if err != nil {
				t.Fatalf("ListBans: %v", err)
			}
			foundC := false
			for _, rec := range recs {
				if rec.ID == entC {
					foundC = true
					if rec.Level != 3 {
						t.Fatalf("PutBan(C) level = %d, want 3", rec.Level)
					}
				}
			}
			if !foundC {
				t.Fatalf("ListBans missing %q: %+v", entC, recs)
			}

			// Lifting the current owner C clears x normally; lifting B afterwards must not write a new release mark.
			if err := s.LiftEntity(ctx, ban.Scope(), entC, now); err != nil {
				t.Fatalf("LiftEntity(C): %v", err)
			}
			if flagged, err := s.Flagged(ctx, ban.Host, "", x, now); err != nil || flagged {
				t.Fatalf("Flagged(x) after LiftEntity(C) = %t, err=%v, want false", flagged, err)
			}
			now = now.Add(15 * time.Minute)
			mr.FastForward(15 * time.Minute)
			if err := s.LiftEntity(ctx, ban.Scope(), entB, now); err != nil {
				t.Fatalf("LiftEntity(B): %v", err)
			}
			if _, releasedMs, err := s.LookupBans(ctx, ban.Host, "", []opentivec.Identifier{x}, now); err != nil || releasedMs != 0 {
				t.Fatalf("LookupBans(x) after LiftEntity(B): releasedMs=%d, err=%v, want 0", releasedMs, err)
			}
		})
	}
}

func TestLiftEntityReassignedAfterRenewalPastHistoryWindow(t *testing.T) {
	for _, tagged := range []bool{false, true} {
		t.Run(fmt.Sprintf("cluster_tags=%t", tagged), func(t *testing.T) {
			ctx := t.Context()
			s, mr := newTestStore(t, redis.WithClusterHashTags(tagged))
			now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
			ban := opentivec.Ban{Host: "a.com", Source: "test"}
			device := func(digest string, ttl time.Duration) opentivec.Identifier {
				return opentivec.Identifier{Kind: opentivec.KindDevice, Digest: digest, TTLMs: ttl.Milliseconds()}
			}
			x := device("x", 10*time.Second)
			y := device("y", 7*24*time.Hour)
			z := device("z", 7*24*time.Hour)
			peer := opentivec.Identifier{Kind: opentivec.KindSubject, Digest: "peer-x"}

			entA, err := s.PutBan(ctx, ban, []opentivec.Identifier{x, y}, now)
			if err != nil {
				t.Fatalf("PutBan(A): %v", err)
			}
			now = now.Add(15 * time.Second)
			mr.FastForward(15 * time.Second)
			entB, err := s.PutBan(ctx, ban, []opentivec.Identifier{x, z}, now)
			if err != nil || entB == entA {
				t.Fatalf("PutBan(B): entB=%q entA=%q err=%v", entB, entA, err)
			}

			// Day 6: renew both entities via their long-lived members.
			step6 := 6 * 24 * time.Hour
			now = now.Add(step6)
			mr.FastForward(step6)
			if got, err := s.PutBan(ctx, ban, []opentivec.Identifier{y}, now); err != nil || got != entA {
				t.Fatalf("renew A: got=%q want=%q err=%v", got, entA, err)
			}
			if got, err := s.PutBan(ctx, ban, []opentivec.Identifier{z}, now); err != nil || got != entB {
				t.Fatalf("renew B: got=%q want=%q err=%v", got, entB, err)
			}

			// Day 8: past original 7d owner-key TTL, add a new edge on x.
			step2 := 2 * 24 * time.Hour
			now = now.Add(step2)
			mr.FastForward(step2)
			if err := s.Link(ctx, ban.Scope(), x, peer, 2*time.Hour, false, now); err != nil {
				t.Fatalf("Link: %v", err)
			}

			recs, err := s.ListBans(ctx, ban.Scope(), now)
			if err != nil {
				t.Fatalf("ListBans: %v", err)
			}
			xOwners := 0
			for _, rec := range recs {
				for _, id := range rec.Identifiers {
					if id.Kind == x.Kind && id.Digest == x.Digest {
						xOwners++
						if rec.ID != entB {
							t.Errorf("ListBans listed x under %q, want %q", rec.ID, entB)
						}
					}
				}
			}
			if xOwners != 1 {
				t.Fatalf("x appeared in %d entities, want 1: %+v", xOwners, recs)
			}

			if err := s.LiftEntity(ctx, ban.Scope(), entA, now); err != nil {
				t.Fatalf("LiftEntity(A): %v", err)
			}
			if linked, err := s.Linked(ctx, ban.Scope(), []opentivec.Identifier{x}, nil, now); err != nil || len(linked) != 1 {
				t.Fatalf("Linked(x) after LiftEntity(A) = %+v, err=%v, want 1", linked, err)
			}
			if _, releasedMs, err := s.LookupBans(ctx, ban.Host, "", []opentivec.Identifier{x}, now); err != nil || releasedMs != 0 {
				t.Fatalf("LookupBans(x) after LiftEntity(A): releasedMs=%d, err=%v, want 0", releasedMs, err)
			}
		})
	}
}

func TestLiftEntityPreUpgradeDuplicateMembersWithoutOwnerKey(t *testing.T) {
	for _, tagged := range []bool{false, true} {
		t.Run(fmt.Sprintf("cluster_tags=%t", tagged), func(t *testing.T) {
			ctx := t.Context()
			s, mr := newTestStore(t, redis.WithClusterHashTags(tagged))
			now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
			ban := opentivec.Ban{Host: "a.com", Source: "test"}
			device := func(digest string, ttl time.Duration) opentivec.Identifier {
				return opentivec.Identifier{Kind: opentivec.KindDevice, Digest: digest, TTLMs: ttl.Milliseconds()}
			}
			x := device("x", 10*time.Second)
			y := device("y", time.Hour)
			z := device("z", time.Hour)
			peer := opentivec.Identifier{Kind: opentivec.KindSubject, Digest: "peer-x"}

			if err := s.Link(ctx, ban.Scope(), x, peer, 2*time.Hour, false, now); err != nil {
				t.Fatalf("Link: %v", err)
			}
			entA, err := s.PutBan(ctx, ban, []opentivec.Identifier{x, y}, now)
			if err != nil {
				t.Fatalf("PutBan(A): %v", err)
			}
			// Snapshot A's legacy ids before B removes x, and delete owner keys to simulate pre-upgrade state.
			legacyAIds := mr.HGet(s.EntityKey(entA), "ids")
			for _, k := range mr.Keys() {
				if strings.Contains(k, "ban:idowner:") {
					mr.Del(k)
				}
			}

			now = now.Add(15 * time.Second)
			mr.FastForward(15 * time.Second)
			entB, err := s.PutBan(ctx, ban, []opentivec.Identifier{x, z}, now)
			if err != nil || entB == entA {
				t.Fatalf("PutBan(B): entB=%q entA=%q err=%v", entB, entA, err)
			}
			// Restore pre-upgrade state: A still has x in ids and no idowner key exists.
			mr.HSet(s.EntityKey(entA), "ids", legacyAIds)
			for _, k := range mr.Keys() {
				if strings.Contains(k, "ban:idowner:") {
					mr.Del(k)
				}
			}

			// Expire B's x pointer too while both A and B remain active via y and z.
			now = now.Add(25 * time.Second)
			mr.FastForward(25 * time.Second)

			recs, err := s.ListBans(ctx, ban.Scope(), now)
			if err != nil {
				t.Fatalf("ListBans: %v", err)
			}
			xOwners := 0
			for _, rec := range recs {
				for _, id := range rec.Identifiers {
					if id.Kind == x.Kind && id.Digest == x.Digest {
						xOwners++
						if rec.ID != entB {
							t.Errorf("ListBans listed pre-upgrade duplicate x under %q, want %q", rec.ID, entB)
						}
					}
				}
			}
			if xOwners != 1 {
				t.Fatalf("x appeared in %d entities, want 1: %+v", xOwners, recs)
			}

			// Lifting older pre-upgrade entity A must leave x intact.
			if err := s.LiftEntity(ctx, ban.Scope(), entA, now); err != nil {
				t.Fatalf("LiftEntity(A): %v", err)
			}
			if flagged, err := s.Flagged(ctx, ban.Host, "", x, now); err != nil || !flagged {
				t.Fatalf("Flagged(x) after LiftEntity(A) = %t, err=%v, want true", flagged, err)
			}
			if linked, err := s.Linked(ctx, ban.Scope(), []opentivec.Identifier{x}, nil, now); err != nil || len(linked) != 1 {
				t.Fatalf("Linked(x) after LiftEntity(A) = %+v, err=%v, want 1", linked, err)
			}
			if _, releasedMs, err := s.LookupBans(ctx, ban.Host, "", []opentivec.Identifier{x}, now); err != nil || releasedMs != 0 {
				t.Fatalf("LookupBans(x) after LiftEntity(A): releasedMs=%d, err=%v, want 0", releasedMs, err)
			}

			// Lifting newer pre-upgrade entity B clears x normally.
			if err := s.LiftEntity(ctx, ban.Scope(), entB, now); err != nil {
				t.Fatalf("LiftEntity(B): %v", err)
			}
			if flagged, err := s.Flagged(ctx, ban.Host, "", x, now); err != nil || flagged {
				t.Fatalf("Flagged(x) after LiftEntity(B) = %t, err=%v, want false", flagged, err)
			}
			if _, releasedMs, err := s.LookupBans(ctx, ban.Host, "", []opentivec.Identifier{x}, now); err != nil || releasedMs != now.UnixMilli() {
				t.Fatalf("LookupBans(x) after LiftEntity(B): releasedMs=%d, err=%v, want %d", releasedMs, err, now.UnixMilli())
			}
		})
	}

	// Reverse order: lifting newer pre-upgrade B first records ownership so lifting A later
	// does not clear a newly linked edge or write a second release mark.
	for _, tagged := range []bool{false, true} {
		t.Run(fmt.Sprintf("reverse_order/cluster_tags=%t", tagged), func(t *testing.T) {
			ctx := t.Context()
			s, mr := newTestStore(t, redis.WithClusterHashTags(tagged))
			now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
			ban := opentivec.Ban{Host: "a.com", Source: "test"}
			device := func(digest string, ttl time.Duration) opentivec.Identifier {
				return opentivec.Identifier{Kind: opentivec.KindDevice, Digest: digest, TTLMs: ttl.Milliseconds()}
			}
			x := device("x", 10*time.Second)
			y := device("y", time.Hour)
			z := device("z", time.Hour)
			peer := opentivec.Identifier{Kind: opentivec.KindSubject, Digest: "peer-x"}

			entA, err := s.PutBan(ctx, ban, []opentivec.Identifier{x, y}, now)
			if err != nil {
				t.Fatalf("PutBan(A): %v", err)
			}
			legacyAIds := mr.HGet(s.EntityKey(entA), "ids")
			for _, k := range mr.Keys() {
				if strings.Contains(k, "ban:idowner:") {
					mr.Del(k)
				}
			}

			now = now.Add(15 * time.Second)
			mr.FastForward(15 * time.Second)
			entB, err := s.PutBan(ctx, ban, []opentivec.Identifier{x, z}, now)
			if err != nil || entB == entA {
				t.Fatalf("PutBan(B): entB=%q entA=%q err=%v", entB, entA, err)
			}
			mr.HSet(s.EntityKey(entA), "ids", legacyAIds)
			for _, k := range mr.Keys() {
				if strings.Contains(k, "ban:idowner:") {
					mr.Del(k)
				}
			}

			now = now.Add(25 * time.Second)
			mr.FastForward(25 * time.Second)
			if err := s.LiftEntity(ctx, ban.Scope(), entB, now); err != nil {
				t.Fatalf("LiftEntity(B): %v", err)
			}

			now = now.Add(15 * time.Minute)
			mr.FastForward(15 * time.Minute)
			if err := s.Link(ctx, ban.Scope(), x, peer, 2*time.Hour, false, now); err != nil {
				t.Fatalf("Link: %v", err)
			}
			if err := s.LiftEntity(ctx, ban.Scope(), entA, now); err != nil {
				t.Fatalf("LiftEntity(A): %v", err)
			}
			if linked, err := s.Linked(ctx, ban.Scope(), []opentivec.Identifier{x}, nil, now); err != nil || len(linked) != 1 {
				t.Fatalf("Linked(x) after LiftEntity(A) = %+v, err=%v, want 1", linked, err)
			}
			if _, releasedMs, err := s.LookupBans(ctx, ban.Host, "", []opentivec.Identifier{x}, now); err != nil || releasedMs != 0 {
				t.Fatalf("LookupBans(x) after LiftEntity(A): releasedMs=%d, err=%v, want 0", releasedMs, err)
			}
		})
	}
}

func TestLiftEntityMixedVersionLivePointerOverridesStaleOwner(t *testing.T) {
	for _, tagged := range []bool{false, true} {
		t.Run(fmt.Sprintf("cluster_tags=%t", tagged), func(t *testing.T) {
			ctx := t.Context()
			s, mr := newTestStore(t, redis.WithClusterHashTags(tagged))
			now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
			ban := opentivec.Ban{Host: "a.com", Source: "test"}
			device := func(digest string, ttl time.Duration) opentivec.Identifier {
				return opentivec.Identifier{Kind: opentivec.KindDevice, Digest: digest, TTLMs: ttl.Milliseconds()}
			}
			x := device("x", 10*time.Second)
			y := device("y", time.Hour)
			z := device("z", time.Hour)
			peer := opentivec.Identifier{Kind: opentivec.KindSubject, Digest: "peer-x"}

			if err := s.Link(ctx, ban.Scope(), x, peer, 2*time.Hour, false, now); err != nil {
				t.Fatalf("Link: %v", err)
			}
			entA, err := s.PutBan(ctx, ban, []opentivec.Identifier{x, y}, now)
			if err != nil {
				t.Fatalf("PutBan(A): %v", err)
			}
			// Capture the idowner key written by the new version for A.
			var ownerKey, ownerVal string
			for _, k := range mr.Keys() {
				if strings.Contains(k, "ban:idowner:") && strings.HasSuffix(k, ":x") {
					ownerKey = k
					ownerVal, _ = mr.Get(k)
					break
				}
			}
			if ownerKey == "" {
				t.Fatalf("expected ban:idowner key for x, keys=%v", mr.Keys())
			}

			// x expires, then an older binary writes B with x without updating ban:idowner:x.
			now = now.Add(15 * time.Second)
			mr.FastForward(15 * time.Second)
			xLong := device("x", 10*time.Minute)
			entB, err := s.PutBan(ctx, ban, []opentivec.Identifier{xLong, z}, now)
			if err != nil || entB == entA {
				t.Fatalf("PutBan(B): entB=%q entA=%q err=%v", entB, entA, err)
			}
			// Restore stale idowner key pointing to A, simulating an older writer creating B.
			if err := mr.Set(ownerKey, ownerVal); err != nil {
				t.Fatal(err)
			}
			mr.SetTTL(ownerKey, 7*24*time.Hour)

			// Lift B while x's live pointer still points to B.
			if err := s.LiftEntity(ctx, ban.Scope(), entB, now); err != nil {
				t.Fatalf("LiftEntity(B): %v", err)
			}
			if mr.Exists(s.IDKey(ban.Scope(), x)) {
				t.Fatalf("expected pointer for x to be deleted by LiftEntity(B)")
			}
			if flagged, err := s.Flagged(ctx, ban.Host, "", x, now); err != nil || flagged {
				t.Fatalf("Flagged(x) after LiftEntity(B) = %t, err=%v, want false", flagged, err)
			}
			if linked, err := s.Linked(ctx, ban.Scope(), []opentivec.Identifier{x}, nil, now); err != nil || len(linked) != 0 {
				t.Fatalf("Linked(x) after LiftEntity(B) = %+v, err=%v, want 0", linked, err)
			}
			if _, releasedMs, err := s.LookupBans(ctx, ban.Host, "", []opentivec.Identifier{x}, now); err != nil || releasedMs != now.UnixMilli() {
				t.Fatalf("LookupBans(x) after LiftEntity(B): releasedMs=%d, err=%v, want %d", releasedMs, err, now.UnixMilli())
			}

			// Later lifting A must see the healed owner record and leave a new edge on x intact.
			now = now.Add(15 * time.Minute)
			mr.FastForward(15 * time.Minute)
			if err := s.Link(ctx, ban.Scope(), x, peer, 2*time.Hour, false, now); err != nil {
				t.Fatalf("Link after lift: %v", err)
			}
			if err := s.LiftEntity(ctx, ban.Scope(), entA, now); err != nil {
				t.Fatalf("LiftEntity(A): %v", err)
			}
			if linked, err := s.Linked(ctx, ban.Scope(), []opentivec.Identifier{x}, nil, now); err != nil || len(linked) != 1 {
				t.Fatalf("Linked(x) after LiftEntity(A) = %+v, err=%v, want 1", linked, err)
			}
			if _, releasedMs, err := s.LookupBans(ctx, ban.Host, "", []opentivec.Identifier{x}, now); err != nil || releasedMs != 0 {
				t.Fatalf("LookupBans(x) after LiftEntity(A): releasedMs=%d, err=%v, want 0", releasedMs, err)
			}
		})
	}
}

func TestLiftEntityMixedVersionExpiredPointerSupersedesStaleOwner(t *testing.T) {
	snapshotEntity := func(mr *miniredis.Miniredis, key string) map[string]string {
		keys, err := mr.HKeys(key)
		if err != nil {
			t.Fatalf("HKeys(%q): %v", key, err)
		}
		out := make(map[string]string, len(keys))
		for _, k := range keys {
			out[k] = mr.HGet(key, k)
		}
		return out
	}
	restoreEntity := func(mr *miniredis.Miniredis, key string, fields map[string]string) {
		for k, v := range fields {
			mr.HSet(key, k, v)
		}
	}

	for _, tagged := range []bool{false, true} {
		t.Run(fmt.Sprintf("lift_old_first/cluster_tags=%t", tagged), func(t *testing.T) {
			ctx := t.Context()
			s, mr := newTestStore(t, redis.WithClusterHashTags(tagged))
			now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
			ban := opentivec.Ban{Host: "a.com", Source: "test"}
			device := func(digest string, ttl time.Duration) opentivec.Identifier {
				return opentivec.Identifier{Kind: opentivec.KindDevice, Digest: digest, TTLMs: ttl.Milliseconds()}
			}
			x := device("x", 10*time.Second)
			y := device("y", time.Hour)
			z := device("z", time.Hour)
			peer := opentivec.Identifier{Kind: opentivec.KindSubject, Digest: "peer-x"}

			if err := s.Link(ctx, ban.Scope(), x, peer, 2*time.Hour, false, now); err != nil {
				t.Fatalf("Link: %v", err)
			}
			entA, err := s.PutBan(ctx, ban, []opentivec.Identifier{x, y}, now)
			if err != nil {
				t.Fatalf("PutBan(A): %v", err)
			}
			snapA := snapshotEntity(mr, s.EntityKey(entA))
			var ownerKey, ownerVal string
			for _, k := range mr.Keys() {
				if strings.Contains(k, "ban:idowner:") && strings.HasSuffix(k, ":x") {
					ownerKey = k
					ownerVal, _ = mr.Get(k)
					break
				}
			}
			if ownerKey == "" {
				t.Fatalf("expected ban:idowner key for x, keys=%v", mr.Keys())
			}

			// x expires, then an older binary creates B with x (short TTL) and z (long TTL):
			// it neither removes x from A nor updates ban:idowner:x.
			now = now.Add(15 * time.Second)
			mr.FastForward(15 * time.Second)
			entB, err := s.PutBan(ctx, ban, []opentivec.Identifier{x, z}, now)
			if err != nil || entB == entA {
				t.Fatalf("PutBan(B): entB=%q entA=%q err=%v", entB, entA, err)
			}
			restoreEntity(mr, s.EntityKey(entA), snapA)
			if err := mr.Set(ownerKey, ownerVal); err != nil {
				t.Fatal(err)
			}
			mr.SetTTL(ownerKey, 7*24*time.Hour)

			// x expires in B too while A and B stay active via y and z.
			now = now.Add(25 * time.Second)
			mr.FastForward(25 * time.Second)

			recs, err := s.ListBans(ctx, ban.Scope(), now)
			if err != nil {
				t.Fatalf("ListBans: %v", err)
			}
			xOwners := 0
			for _, rec := range recs {
				for _, id := range rec.Identifiers {
					if id.Kind == x.Kind && id.Digest == x.Digest {
						xOwners++
						if rec.ID != entB {
							t.Errorf("ListBans listed mixed-version expired x under %q, want %q", rec.ID, entB)
						}
					}
				}
			}
			if xOwners != 1 {
				t.Fatalf("x appeared in %d entities, want 1: %+v", xOwners, recs)
			}

			// Lifting older entity A must leave x's history, links, and release mark untouched.
			if err := s.LiftEntity(ctx, ban.Scope(), entA, now); err != nil {
				t.Fatalf("LiftEntity(A): %v", err)
			}
			if flagged, err := s.Flagged(ctx, ban.Host, "", x, now); err != nil || !flagged {
				t.Fatalf("Flagged(x) after LiftEntity(A) = %t, err=%v, want true", flagged, err)
			}
			if linked, err := s.Linked(ctx, ban.Scope(), []opentivec.Identifier{x}, nil, now); err != nil || len(linked) != 1 {
				t.Fatalf("Linked(x) after LiftEntity(A) = %+v, err=%v, want 1", linked, err)
			}
			if _, releasedMs, err := s.LookupBans(ctx, ban.Host, "", []opentivec.Identifier{x}, now); err != nil || releasedMs != 0 {
				t.Fatalf("LookupBans(x) after LiftEntity(A): releasedMs=%d, err=%v, want 0", releasedMs, err)
			}

			// Lifting newer entity B clears x normally.
			if err := s.LiftEntity(ctx, ban.Scope(), entB, now); err != nil {
				t.Fatalf("LiftEntity(B): %v", err)
			}
			if flagged, err := s.Flagged(ctx, ban.Host, "", x, now); err != nil || flagged {
				t.Fatalf("Flagged(x) after LiftEntity(B) = %t, err=%v, want false", flagged, err)
			}
			if linked, err := s.Linked(ctx, ban.Scope(), []opentivec.Identifier{x}, nil, now); err != nil || len(linked) != 0 {
				t.Fatalf("Linked(x) after LiftEntity(B) = %+v, err=%v, want 0", linked, err)
			}
			if _, releasedMs, err := s.LookupBans(ctx, ban.Host, "", []opentivec.Identifier{x}, now); err != nil || releasedMs != now.UnixMilli() {
				t.Fatalf("LookupBans(x) after LiftEntity(B): releasedMs=%d, err=%v, want %d", releasedMs, err, now.UnixMilli())
			}
		})

		t.Run(fmt.Sprintf("lift_new_first/cluster_tags=%t", tagged), func(t *testing.T) {
			ctx := t.Context()
			s, mr := newTestStore(t, redis.WithClusterHashTags(tagged))
			now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
			ban := opentivec.Ban{Host: "a.com", Source: "test"}
			device := func(digest string, ttl time.Duration) opentivec.Identifier {
				return opentivec.Identifier{Kind: opentivec.KindDevice, Digest: digest, TTLMs: ttl.Milliseconds()}
			}
			x := device("x", 10*time.Second)
			y := device("y", time.Hour)
			z := device("z", time.Hour)
			peer := opentivec.Identifier{Kind: opentivec.KindSubject, Digest: "peer-x"}

			entA, err := s.PutBan(ctx, ban, []opentivec.Identifier{x, y}, now)
			if err != nil {
				t.Fatalf("PutBan(A): %v", err)
			}
			snapA := snapshotEntity(mr, s.EntityKey(entA))
			var ownerKey, ownerVal string
			for _, k := range mr.Keys() {
				if strings.Contains(k, "ban:idowner:") && strings.HasSuffix(k, ":x") {
					ownerKey = k
					ownerVal, _ = mr.Get(k)
					break
				}
			}

			now = now.Add(15 * time.Second)
			mr.FastForward(15 * time.Second)
			entB, err := s.PutBan(ctx, ban, []opentivec.Identifier{x, z}, now)
			if err != nil || entB == entA {
				t.Fatalf("PutBan(B): entB=%q entA=%q err=%v", entB, entA, err)
			}
			restoreEntity(mr, s.EntityKey(entA), snapA)
			if err := mr.Set(ownerKey, ownerVal); err != nil {
				t.Fatal(err)
			}
			mr.SetTTL(ownerKey, 7*24*time.Hour)

			now = now.Add(25 * time.Second)
			mr.FastForward(25 * time.Second)
			if err := s.LiftEntity(ctx, ban.Scope(), entB, now); err != nil {
				t.Fatalf("LiftEntity(B): %v", err)
			}

			now = now.Add(15 * time.Minute)
			mr.FastForward(15 * time.Minute)
			if err := s.Link(ctx, ban.Scope(), x, peer, 2*time.Hour, false, now); err != nil {
				t.Fatalf("Link: %v", err)
			}
			if err := s.LiftEntity(ctx, ban.Scope(), entA, now); err != nil {
				t.Fatalf("LiftEntity(A): %v", err)
			}
			if linked, err := s.Linked(ctx, ban.Scope(), []opentivec.Identifier{x}, nil, now); err != nil || len(linked) != 1 {
				t.Fatalf("Linked(x) after LiftEntity(A) = %+v, err=%v, want 1", linked, err)
			}
			if _, releasedMs, err := s.LookupBans(ctx, ban.Host, "", []opentivec.Identifier{x}, now); err != nil || releasedMs != 0 {
				t.Fatalf("LookupBans(x) after LiftEntity(A): releasedMs=%d, err=%v, want 0", releasedMs, err)
			}
		})
	}
}

func TestReassignedSubjectReturningToOriginalEntityHistory(t *testing.T) {
	for _, tagged := range []bool{false, true} {
		t.Run(fmt.Sprintf("cluster_tags=%t", tagged), func(t *testing.T) {
			ctx := t.Context()
			s, mr := newTestStore(t, redis.WithClusterHashTags(tagged))
			now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
			ban := opentivec.Ban{Host: "a.com", Source: "test"}
			sub := opentivec.Identifier{Kind: opentivec.KindSubject, Digest: "u1", TTLMs: (10 * time.Second).Milliseconds()}
			y := opentivec.Identifier{Kind: opentivec.KindDevice, Digest: "y", TTLMs: time.Hour.Milliseconds()}
			z := opentivec.Identifier{Kind: opentivec.KindDevice, Digest: "z", TTLMs: time.Hour.Milliseconds()}

			entA, err := s.PutBan(ctx, ban, []opentivec.Identifier{y}, now)
			if err != nil {
				t.Fatalf("PutBan(A): %v", err)
			}
			if got, err := s.PutBan(ctx, ban, []opentivec.Identifier{y, sub}, now); err != nil || got != entA {
				t.Fatalf("join A: got=%q want=%q err=%v", got, entA, err)
			}
			// sub expires, joins B.
			now = now.Add(20 * time.Second)
			mr.FastForward(20 * time.Second)
			entB, err := s.PutBan(ctx, ban, []opentivec.Identifier{sub, z}, now)
			if err != nil || entB == entA {
				t.Fatalf("PutBan(B): entB=%q entA=%q err=%v", entB, entA, err)
			}
			// sub expires in B (20s at level 2), returns to A with y.
			now = now.Add(30 * time.Second)
			mr.FastForward(30 * time.Second)
			if got, err := s.PutBan(ctx, ban, []opentivec.Identifier{y, sub}, now); err != nil || got != entA {
				t.Fatalf("return to A: got=%q want=%q err=%v", got, entA, err)
			}
			// sub expires in A (10s at A's level 1), next independent ban escalates to level 4 (80s).
			now = now.Add(20 * time.Second)
			mr.FastForward(20 * time.Second)
			entC, err := s.PutBan(ctx, ban, []opentivec.Identifier{sub}, now)
			if err != nil {
				t.Fatalf("PutBan(C): %v", err)
			}
			hits, _, err := s.LookupBans(ctx, ban.Host, "", []opentivec.Identifier{sub}, now)
			if err != nil || len(hits) != 1 || hits[0].Entity != entC || hits[0].Left != 80*time.Second {
				t.Fatalf("LookupBans(C) = %+v, err=%v, want entity=%q left=80s", hits, err, entC)
			}
			recs, err := s.ListBans(ctx, ban.Scope(), now)
			if err != nil {
				t.Fatalf("ListBans: %v", err)
			}
			for _, rec := range recs {
				if rec.ID == entC && rec.Level != 4 {
					t.Fatalf("PutBan(C) level = %d, want 4", rec.Level)
				}
			}
		})
	}
}

func TestLinkSpreadAndCap(t *testing.T) {
	ctx := context.Background()
	s, _ := newTestStore(t)
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	owner := "a.com"

	dev := opentivec.Identifier{Kind: opentivec.KindDevice, Digest: "d1", Label: "d1"}
	subj := opentivec.Identifier{Kind: opentivec.KindSubject, Digest: "u1", Label: "u1"}
	ip := opentivec.Identifier{Kind: opentivec.KindIP, Digest: "ip1", Label: "1.2.3.4"}

	_ = s.Link(ctx, owner, dev, subj, time.Hour, true, now)
	_ = s.Link(ctx, owner, dev, ip, time.Hour, true, now)

	got, err := s.Linked(ctx, owner, []opentivec.Identifier{dev}, nil, now)
	if err != nil || len(got) != 2 {
		t.Fatalf("expected 2 linked from device, got %+v, err=%v", got, err)
	}
	got, _ = s.Linked(ctx, owner, []opentivec.Identifier{subj}, nil, now)
	if len(got) != 1 || got[0].Kind != opentivec.KindDevice {
		t.Fatalf("expected 1 device linked from subject, got %+v", got)
	}
	got, _ = s.Linked(ctx, owner, []opentivec.Identifier{ip}, nil, now)
	if len(got) != 0 {
		t.Fatalf("expected IP never spreads, got %+v", got)
	}

	// Cap at 64 edges per node.
	devCap := opentivec.Identifier{Kind: opentivec.KindDevice, Digest: "dcap", Label: "dcap"}
	for i := range 70 {
		u := opentivec.Identifier{Kind: opentivec.KindSubject, Digest: fmt.Sprintf("u%02d", i), Label: "u"}
		_ = s.Link(ctx, owner, devCap, u, time.Hour, false, now.Add(time.Duration(i)*time.Second))
	}
	got, _ = s.Linked(ctx, owner, []opentivec.Identifier{devCap}, nil, now.Add(2*time.Minute))
	if len(got) != 64 {
		t.Fatalf("expected 64 capped edges, got %d", len(got))
	}
}

func TestFingerprintStoreChurnRecoverAndConflict(t *testing.T) {
	ctx := context.Background()
	s, _ := newTestStore(t)
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	owner := "t:1"

	f1 := makeFeatures("machine-a")
	churn, err := s.StoreFingerprint(ctx, owner, "dig-a", "id-a", "tok-a", f1, "1.2.3.0", nil, now)
	if err != nil || churn != 0 {
		t.Fatalf("initial StoreFingerprint: churn=%d, err=%v", churn, err)
	}

	match, err := s.RecoverFingerprint(ctx, owner, f1, "1.2.3.0", nil, nil, now.Add(time.Hour))
	if err != nil || match.ID != "id-a" || match.Device != "dig-a" || match.Account || len(match.Candidate) != len(f1) {
		t.Fatalf("expected network recovery match, got %+v, err=%v", match, err)
	}

	match, err = s.RecoverFingerprint(ctx, owner, f1, "1.2.3.0", []string{"dig-a"}, nil, now.Add(time.Hour))
	if err != nil || match.ID != "id-a" || !match.Account {
		t.Fatalf("expected account recovery match, got %+v, err=%v", match, err)
	}

	// Conflict abort when >1 distinct device IDs match.
	_, err = s.StoreFingerprint(ctx, owner, "dig-b", "id-b", "tok-b", f1, "1.2.3.0", nil, now.Add(2*time.Hour))
	if err != nil {
		t.Fatalf("StoreFingerprint b: %v", err)
	}
	match, err = s.RecoverFingerprint(ctx, owner, f1, "1.2.3.0", nil, nil, now.Add(3*time.Hour))
	if err != nil || match.ID != "" {
		t.Fatalf("expected strict abort on conflict, got %+v, err=%v", match, err)
	}

	// Churn detection.
	fOther := makeFeatures("completely-different")
	churn, err = s.StoreFingerprint(ctx, owner, "dig-a", "id-a", "tok-a", fOther, "1.2.3.0", nil, now.Add(4*time.Hour))
	if err != nil || churn != 1 {
		t.Fatalf("expected churn=1, got %d, err=%v", churn, err)
	}
	churn, err = s.StoreFingerprint(ctx, owner, "dig-a", "id-a", "tok-a", f1, "1.2.3.0", nil, now.Add(5*time.Hour))
	if err != nil || churn != 2 {
		t.Fatalf("expected churn=2, got %d, err=%v", churn, err)
	}
}

func TestLinkedCustomSpreads(t *testing.T) {
	ctx := context.Background()
	s, _ := newTestStore(t)
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	owner := "a.com"

	apiKey := opentivec.Identifier{Kind: "api_key", Digest: "k1", Label: "k1"}
	appDev := opentivec.Identifier{Kind: "app_device", Digest: "ad1", Label: "ad1"}
	dev := opentivec.Identifier{Kind: opentivec.KindDevice, Digest: "d1", Label: "d1"}
	subj := opentivec.Identifier{Kind: opentivec.KindSubject, Digest: "u1", Label: "u1"}
	ip := opentivec.Identifier{Kind: opentivec.KindIP, Digest: "ip1", Label: "1.2.3.4"}

	_ = s.Link(ctx, owner, apiKey, ip, time.Hour, true, now)
	_ = s.Link(ctx, owner, apiKey, subj, time.Hour, true, now)
	_ = s.Link(ctx, owner, appDev, subj, time.Hour, true, now)
	_ = s.Link(ctx, owner, appDev, ip, time.Hour, true, now)
	_ = s.Link(ctx, owner, dev, subj, time.Hour, true, now)

	customSpreads := map[string][]string{
		"api_key":    {opentivec.KindIP},
		"app_device": {opentivec.KindSubject, opentivec.KindIP},
	}

	// api_key spreads only to ip, not subject.
	got, err := s.Linked(ctx, owner, []opentivec.Identifier{apiKey}, customSpreads, now)
	if err != nil || len(got) != 1 || got[0].Kind != opentivec.KindIP || got[0].Digest != "ip1" || !got[0].Linked {
		t.Fatalf("expected api_key -> [ip], got %+v, err=%v", got, err)
	}

	// app_device spreads to both subject and ip.
	got, err = s.Linked(ctx, owner, []opentivec.Identifier{appDev}, customSpreads, now)
	if err != nil || len(got) != 2 {
		t.Fatalf("expected app_device -> [subject, ip], got %+v, err=%v", got, err)
	}

	// device is not in customSpreads, so it does not spread.
	got, err = s.Linked(ctx, owner, []opentivec.Identifier{dev}, customSpreads, now)
	if err != nil || len(got) != 0 {
		t.Fatalf("expected device not to spread under customSpreads, got %+v, err=%v", got, err)
	}

	// Empty non-nil spreads disables all spreading (distinct from nil default).
	got, err = s.Linked(ctx, owner, []opentivec.Identifier{dev}, map[string][]string{}, now)
	if err != nil || len(got) != 0 {
		t.Fatalf("expected empty spreads to return nothing, got %+v, err=%v", got, err)
	}
}

func TestFingerprintCustomProfile(t *testing.T) {
	ctx := context.Background()
	s, _ := newTestStore(t)
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	owner := "t:mobile"

	mobileProfile := &fingerprint.Profile{
		Weights: map[string]int{
			"model":  3,
			"os":     3,
			"screen": 2,
			"lang":   1,
		},
		SameThreshold:  0.75,
		StableWeight:   3,
		MinStableEqual: 2,
		MinCommon:      3,
		ChurnThreshold: 0.5,
	}

	f1 := fingerprint.Features{
		"model":  "m-1",
		"os":     "ios-18",
		"screen": "1179x2556",
		"lang":   "zh-CN",
	}
	churn, err := s.StoreFingerprint(ctx, owner, "dig-m1", "id-m1", "tok-m1", f1, "10.0.1.0", mobileProfile, now)
	if err != nil || churn != 0 {
		t.Fatalf("initial StoreFingerprint: churn=%d, err=%v", churn, err)
	}

	// Default browser profile cannot match 4-feature mobile fingerprint.
	match, err := s.RecoverFingerprint(ctx, owner, f1, "10.0.1.0", nil, nil, now.Add(time.Minute))
	if err != nil || match.ID != "" {
		t.Fatalf("expected no match under default browser profile, got %+v, err=%v", match, err)
	}

	// Custom mobile profile matches even when low-weight feature (lang) changes (8/9 = 0.89 >= 0.75, stable=2, common=4).
	fMinor := fingerprint.Features{
		"model":  "m-1",
		"os":     "ios-18",
		"screen": "1179x2556",
		"lang":   "en-US",
	}
	match, err = s.RecoverFingerprint(ctx, owner, fMinor, "10.0.1.0", nil, mobileProfile, now.Add(2*time.Minute))
	if err != nil || match.ID != "id-m1" || match.Device != "dig-m1" {
		t.Fatalf("expected match under mobile profile, got %+v, err=%v", match, err)
	}

	// Changing a stable feature fails MinStableEqual (1 < 2) and SameThreshold (6/9 < 0.75).
	fDiffStable := fingerprint.Features{
		"model":  "m-2",
		"os":     "ios-18",
		"screen": "1179x2556",
		"lang":   "zh-CN",
	}
	match, err = s.RecoverFingerprint(ctx, owner, fDiffStable, "10.0.1.0", nil, mobileProfile, now.Add(3*time.Minute))
	if err != nil || match.ID != "" {
		t.Fatalf("expected no match when stable feature differs, got %+v, err=%v", match, err)
	}

	// Minor change does not trigger churn.
	churn, err = s.StoreFingerprint(ctx, owner, "dig-m1", "id-m1", "tok-m1", fMinor, "10.0.1.0", mobileProfile, now.Add(4*time.Minute))
	if err != nil || churn != 0 {
		t.Fatalf("expected churn=0 for minor change, got %d, err=%v", churn, err)
	}

	// Drastic change triggers churn under mobile profile (share 1/9 < 0.5, common 4 >= 3).
	fChurn := fingerprint.Features{
		"model":  "m-99",
		"os":     "android-15",
		"screen": "1080x2400",
		"lang":   "en-US",
	}
	churn, err = s.StoreFingerprint(ctx, owner, "dig-m1", "id-m1", "tok-m1", fChurn, "10.0.1.0", mobileProfile, now.Add(5*time.Minute))
	if err != nil || churn != 1 {
		t.Fatalf("expected churn=1 under mobile profile, got %d, err=%v", churn, err)
	}
}

func TestCredentialTableIsSeparateFromDeviceOnlyRecovery(t *testing.T) {
	s, mr := newTestStore(t, redis.WithPrefix("test:"))
	now := time.Unix(1_800_000_000, 0)
	const oldKey = "test:dev:rec:site:device"
	mr.HSet(oldKey, "at", "1799999000", "twin", "1")
	if err := s.MarkRecovered(t.Context(), "site", "device", "new", now, now.Add(opentivec.DefaultDeviceLifetime)); err != nil {
		t.Fatal(err)
	}
	if mr.HGet(oldKey, "at") != "1799999000" || mr.HGet(oldKey, "new") != "" {
		t.Fatal("credential registration modified the device-only recovery hash")
	}
}

func TestTwinProbation(t *testing.T) {
	ctx := t.Context()
	s, mr := newTestStore(t)
	tOrig := time.Date(2026, 12, 10, 10, 0, 0, 0, time.UTC)
	tRec := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)

	expires := tRec.Add(12 * 24 * time.Hour)
	if err := s.MarkRecovered(ctx, "a.com", "dev1", "tok-rec", tRec, expires); err != nil {
		t.Fatalf("MarkRecovered: %v", err)
	}

	twin, err := s.CheckTwin(ctx, "a.com", "dev1", "tok-rec", tRec, tRec.Add(time.Minute))
	if err != nil || twin {
		t.Fatalf("expected twin=false before original appears, got %v, err=%v", twin, err)
	}

	twin, err = s.CheckTwin(ctx, "a.com", "dev1", "tok-orig", tOrig, tRec.Add(2*time.Minute))
	if err != nil || twin {
		t.Fatalf("expected twin=false for original browser, got %v, err=%v", twin, err)
	}

	twin, err = s.CheckTwin(ctx, "a.com", "dev1", "tok-rec", tRec, tRec.Add(3*time.Minute))
	if err != nil || !twin {
		t.Fatalf("expected twin=true for recovered copy, got %v, err=%v", twin, err)
	}

	if err := s.MarkRecovered(ctx, "a.com", "dev1", "tok-rec", tRec, expires); err != nil {
		t.Fatal(err)
	}
	if err := s.MarkRecovered(ctx, "a.com", "dev1", "short", tRec, tRec.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := s.MarkRecovered(ctx, "a.com", "dev1", "clean", tRec, expires); err != nil {
		t.Fatal(err)
	}
	mr.FastForward(7 * 24 * time.Hour)
	if _, isolated, err := s.StoreFingerprintWithStatus(ctx, "a.com", "dev1", "id", "clean", makeFeatures("clean"), "", nil, tRec.Add(7*24*time.Hour)); err != nil || isolated {
		t.Fatalf("clean credential did not graduate: isolated=%v err=%v", isolated, err)
	}
	mr.FastForward(5 * 24 * time.Hour)
	last := expires.Add(999 * time.Millisecond)
	if twin, err := s.CheckTwin(ctx, "a.com", "dev1", "tok-rec", tRec, last); err != nil || !twin {
		t.Fatalf("conflict lost in last valid second: twin=%v err=%v", twin, err)
	}
	if _, isolated, err := s.StoreFingerprintWithStatus(ctx, "a.com", "dev1", "id", "tok-rec", makeFeatures("late"), "", nil, last); err != nil || !isolated {
		t.Fatalf("late conflicted report entered the baseline: isolated=%v err=%v", isolated, err)
	}
	if twin, err := s.CheckTwin(ctx, "a.com", "dev1", "tok-rec", tRec, expires.Add(time.Second)); err != nil || twin {
		t.Fatalf("expired credential retained a conflict: twin=%v err=%v", twin, err)
	}
}

func TestConcurrentRecoveryCapacityAndOrder(t *testing.T) {
	ctx := t.Context()
	s, _ := newTestStore(t, redis.WithTimeout(5*time.Second))
	issued := time.Unix(1700000000, 0)
	expires := issued.Add(opentivec.DefaultDeviceLifetime)
	start := make(chan struct{})
	accepted := make(chan string, 32)
	var wg sync.WaitGroup
	for i := range cap(accepted) {
		wg.Go(func() {
			<-start
			tok := fmt.Sprint(i)
			err := s.MarkRecovered(ctx, "site", "dev", tok, issued, expires)
			if err == nil {
				accepted <- tok
			} else if !errors.Is(err, opentivec.ErrRecoveryCapacity) {
				t.Error(err)
			}
		})
	}
	close(start)
	wg.Wait()
	close(accepted)
	if len(accepted) != 16 {
		t.Fatalf("accepted %d registrations, want 16", len(accepted))
	}
	check := func(tok string) bool {
		t.Helper()
		twin, err := s.CheckTwin(ctx, "site", "dev", tok, issued, issued.Add(time.Minute))
		if err != nil {
			t.Fatal(err)
		}
		return twin
	}
	var tokens []string
	for tok := range accepted {
		tokens = append(tokens, tok)
		check(tok)
	}
	// After all credentials have returned once, only the oldest can be unconflicted.
	survivors := 0
	for _, tok := range tokens {
		if !check(tok) {
			survivors++
		}
	}
	if survivors != 1 {
		t.Fatalf("concurrent recoveries left %d unconflicted credentials", survivors)
	}
}

func TestBusyEgress(t *testing.T) {
	ctx := context.Background()
	s, mr := newTestStore(t)
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	window := 24 * time.Hour

	for i := range 4 {
		busy, err := s.RecordEgressDevice(ctx, "a.com", "ip1", fmt.Sprintf("d%d", i), window, 5, now)
		if err != nil || busy {
			t.Fatalf("device %d: expected busy=false, got %v, err=%v", i, busy, err)
		}
	}
	busy, _ := s.RecordEgressDevice(ctx, "a.com", "ip1", "d0", window, 5, now.Add(time.Minute))
	if busy {
		t.Fatalf("duplicate device should not trigger busy")
	}
	busy, err := s.RecordEgressDevice(ctx, "a.com", "ip1", "d4", window, 5, now.Add(2*time.Minute))
	if err != nil || !busy {
		t.Fatalf("5th device: expected busy=true, got %v, err=%v", busy, err)
	}
	isBusy, err := s.IsBusyEgress(ctx, "a.com", "ip1", now.Add(time.Hour))
	if err != nil || !isBusy {
		t.Fatalf("expected IsBusyEgress=true, got %v, err=%v", isBusy, err)
	}
	mr.FastForward(25 * time.Hour)
	isBusy, _ = s.IsBusyEgress(ctx, "a.com", "ip1", now.Add(25*time.Hour))
	if isBusy {
		t.Fatalf("expected IsBusyEgress=false after window")
	}
}

func TestBusyEgressThresholdAboveTrackingFloor(t *testing.T) {
	ctx := context.Background()
	s, _ := newTestStore(t)
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	const threshold = 70

	for i := 1; i <= threshold; i++ {
		busy, err := s.RecordEgressDevice(ctx, "a.com", "ip1", fmt.Sprintf("d%d", i), time.Hour, threshold, now.Add(time.Duration(i)*time.Second))
		if err != nil || busy != (i == threshold) {
			t.Fatalf("device %d: busy=%t err=%v", i, busy, err)
		}
	}
	if busy, err := s.IsBusyEgress(ctx, "a.com", "ip1", now.Add(2*time.Minute)); err != nil || !busy {
		t.Fatalf("IsBusyEgress: busy=%t err=%v", busy, err)
	}
}

// manualBanGolden matches the cross-language Redis golden contract fixture
// copied verbatim from DynamicDefend commit eb546e53
// (services/proxy/internal/banstore/testdata/manual_ban.json).
type manualBanGolden struct {
	Expires map[string]int64             `json:"expires"`
	Hashes  map[string]map[string]string `json:"hashes"`
	Strings map[string]string            `json:"strings"`
	ZSets   map[string]map[string]int64  `json:"zsets"`
}

func isClusterTaggedKey(key string) bool {
	return strings.Contains(key, "{") && strings.Contains(key, "}")
}

func TestClusterHashTagGoldenContract(t *testing.T) {
	// Golden fixture copied verbatim from DynamicDefend origin/main (commit eb546e53):
	// services/proxy/internal/banstore/testdata/manual_ban.json.
	// Legacy untagged keys in the fixture belong to the caller's dual-write transition adapter;
	// opentivec strictly verifies byte-for-byte parity on all Cluster hash-tagged keys.
	raw, err := os.ReadFile(filepath.Join("testdata", "manual_ban.json"))
	if err != nil {
		t.Fatalf("read golden fixture: %v", err)
	}
	var fx manualBanGolden
	if err := json.Unmarshal(raw, &fx); err != nil {
		t.Fatalf("unmarshal golden fixture: %v", err)
	}

	const (
		entityID  = "a1b2c3d4e5f60718"
		host      = "w-btrp.example.com"
		tenant    = "7"
		scope     = "t:7"
		createdMs = int64(1763500000000)
		expiresMs = int64(1763503600000)
	)
	ids := []opentivec.Identifier{
		{Kind: opentivec.KindSubject, Digest: "5f2c4a9e1b7d3c6a8e0f1a2b", Label: "5f2c4a9e", TTLMs: 3600000},
		{Kind: opentivec.KindDevice, Digest: "9a8b7c6d5e4f3a2b1c0d9e8f", Label: "9a8b7c6d", TTLMs: 3600000},
		{Kind: opentivec.KindIP, Digest: "86eb771c1699da66476843ab", Label: "45.79.10.20", TTLMs: 1800000},
	}

	ctx := context.Background()
	opts := []redis.Option{
		redis.WithPrefix("dd:"),
		redis.WithClusterHashTags(true),
		redis.WithReleaseSegment("lift-behavior"),
		redis.WithIDGenerator(func() string { return entityID }),
	}

	// Part 1: Run PutBan with the exact inputs from manual_ban.json and assert every Cluster-tagged
	// key in hashes, strings, zsets, and expires matches byte-for-byte.
	sWrite, mrWrite := newTestStore(t, opts...)
	now := time.UnixMilli(createdMs).UTC()
	mrWrite.SetTime(now)
	ban := opentivec.Ban{
		Host:        host,
		Tenant:      tenant,
		TenantScope: true,
		Source:      "manual",
		Reason:      "人工封禁",
	}
	gotEnt, err := sWrite.PutBan(ctx, ban, ids, now)
	if err != nil {
		t.Fatalf("PutBan: %v", err)
	}
	if gotEnt != entityID {
		t.Fatalf("PutBan entity: got %q, want %q", gotEnt, entityID)
	}

	// Assert all Cluster-tagged string keys match byte-for-byte.
	for k, wantVal := range fx.Strings {
		if !isClusterTaggedKey(k) {
			continue // legacy untagged key handled by caller's dual-write transition adapter
		}
		gotVal, err := mrWrite.Get(k)
		if err != nil || gotVal != wantVal {
			t.Fatalf("string key %q: got %q (err=%v), want %q", k, gotVal, err, wantVal)
		}
	}

	// Assert all Cluster-tagged hash keys and every field match byte-for-byte.
	for k, wantFields := range fx.Hashes {
		if !isClusterTaggedKey(k) {
			continue
		}
		gotKeys, err := mrWrite.HKeys(k)
		if err != nil {
			t.Fatalf("hash key %q missing: %v", k, err)
		}
		if len(gotKeys) != len(wantFields) {
			t.Fatalf("hash key %q field count: got %d (%v), want %d", k, len(gotKeys), gotKeys, len(wantFields))
		}
		for field, wantVal := range wantFields {
			if gotVal := mrWrite.HGet(k, field); gotVal != wantVal {
				t.Fatalf("hash %q[%q]: got %q, want %q", k, field, gotVal, wantVal)
			}
		}
	}

	// Assert all Cluster-tagged zset keys, members, and scores match byte-for-byte.
	for k, wantMembers := range fx.ZSets {
		if !isClusterTaggedKey(k) {
			continue
		}
		gotMembers, err := mrWrite.ZMembers(k)
		if err != nil || len(gotMembers) != len(wantMembers) {
			t.Fatalf("zset %q members: got %v (err=%v), want %v", k, gotMembers, err, wantMembers)
		}
		for member, wantScore := range wantMembers {
			gotScore, err := mrWrite.ZScore(k, member)
			if err != nil || int64(gotScore) != wantScore {
				t.Fatalf("zset %q[%q] score: got %v (err=%v), want %d", k, member, gotScore, err, wantScore)
			}
		}
	}

	// Assert all Cluster-tagged key expirations match the fixture (id keys use relative TTL ms;
	// entity hash key uses absolute unix ms PExpireAt).
	for k, wantExp := range fx.Expires {
		if !isClusterTaggedKey(k) {
			continue
		}
		ttl := mrWrite.TTL(k)
		if ttl <= 0 {
			t.Fatalf("key %q expected positive TTL, got %v", k, ttl)
		}
		wantDur := time.Duration(wantExp) * time.Millisecond
		if wantExp > createdMs {
			wantDur = time.Duration(wantExp-createdMs) * time.Millisecond
		}
		diff := ttl - wantDur
		if diff < 0 {
			diff = -diff
		}
		if diff > 2*time.Second {
			t.Fatalf("key %q TTL: got %v, want ~%v", k, ttl, wantDur)
		}
	}

	// Part 2: Seed a fresh miniredis directly from manual_ban.json (Cluster-tagged keys)
	// and verify LookupBans and ListBans decode it cleanly.
	sRead, mrRead := newTestStore(t, opts...)
	for k, v := range fx.Strings {
		if isClusterTaggedKey(k) {
			_ = mrRead.Set(k, v)
		}
	}
	for k, fields := range fx.Hashes {
		if isClusterTaggedKey(k) {
			for f, v := range fields {
				mrRead.HSet(k, f, v)
			}
		}
	}
	for k, members := range fx.ZSets {
		if isClusterTaggedKey(k) {
			for m, sc := range members {
				_, _ = mrRead.ZAdd(k, float64(sc), m)
			}
		}
	}

	lookupAt := time.UnixMilli(createdMs + 60_000).UTC()
	hits, _, err := sRead.LookupBans(ctx, host, tenant, ids, lookupAt)
	if err != nil || len(hits) != 1 || hits[0].Entity != entityID || hits[0].Source != "manual" || hits[0].MatchedKind != opentivec.KindSubject {
		t.Fatalf("LookupBans on golden fixture: hits=%+v err=%v", hits, err)
	}
	recs, err := sRead.ListBans(ctx, scope, lookupAt)
	if err != nil || len(recs) != 1 || recs[0].ID != entityID || recs[0].ExpiresAt.UnixMilli() != expiresMs || len(recs[0].Identifiers) != 3 {
		t.Fatalf("ListBans on golden fixture: recs=%+v err=%v", recs, err)
	}
}

func TestClusterHostWithPortAndTenantScopes(t *testing.T) {
	s, mr := newTestStore(t,
		redis.WithPrefix("dd:"),
		redis.WithClusterHashTags(true),
		redis.WithReleaseSegment("lift-behavior"),
	)
	ctx := context.Background()
	now := time.Date(2026, 12, 11, 10, 0, 0, 0, time.UTC)

	dev := opentivec.Identifier{Kind: opentivec.KindDevice, Digest: "d123456789abcdef01234567", Label: "d1234567", TTLMs: (10 * time.Minute).Milliseconds()}

	// Site with explicit port must preserve port in lowercase scope and hash tag.
	host8080 := "App.Example.COM:8080"
	host8443 := "app.example.com:8443"
	if got, want := opentivec.SiteScope(host8080), "app.example.com:8080"; got != want {
		t.Fatalf("SiteScope(%q) = %q, want %q", host8080, got, want)
	}
	if got, want := s.IDKey(opentivec.SiteScope(host8080), dev), "dd:ban:id:{app.example.com:8080}:device:d123456789abcdef01234567"; got != want {
		t.Fatalf("IDKey with port: got %q, want %q", got, want)
	}
	if got, want := s.IndexKey(opentivec.SiteScope(host8080)), "dd:ban:idx:{app.example.com:8080}"; got != want {
		t.Fatalf("IndexKey with port: got %q, want %q", got, want)
	}
	if got, want := s.LiftedKey(host8080, "ent1"), "dd:ban:lifted:{app.example.com:8080}:ent1"; got != want {
		t.Fatalf("LiftedKey with port: got %q, want %q", got, want)
	}
	if got, want := s.ReleaseKey(opentivec.SiteScope(host8080), dev), "dd:ban:lift-behavior:{app.example.com:8080}:device:d123456789abcdef01234567"; got != want {
		t.Fatalf("ReleaseKey with port: got %q, want %q", got, want)
	}

	// Site-scoped ban on :8080 must NOT block :8443.
	entPort, err := s.PutBan(ctx, opentivec.Ban{Host: host8080, Source: "manual", Reason: "port-site"}, []opentivec.Identifier{dev}, now)
	if err != nil || entPort == "" {
		t.Fatalf("PutBan on host:8080: ent=%q err=%v", entPort, err)
	}
	hits8080, _, err := s.LookupBans(ctx, host8080, "", []opentivec.Identifier{dev}, now.Add(time.Minute))
	if err != nil || len(hits8080) != 1 || hits8080[0].Entity != entPort {
		t.Fatalf("expected hit on :8080, got %+v err=%v", hits8080, err)
	}
	hits8443, _, err := s.LookupBans(ctx, host8443, "", []opentivec.Identifier{dev}, now.Add(time.Minute))
	if err != nil || len(hits8443) != 0 {
		t.Fatalf("expected no hit on :8443 for :8080 site ban, got %+v err=%v", hits8443, err)
	}

	// Lift on :8080 writes lift-behavior under {app.example.com:8080}.
	liftAt := now.Add(2 * time.Minute)
	if err := s.LiftEntity(ctx, opentivec.SiteScope(host8080), entPort, liftAt); err != nil {
		t.Fatalf("LiftEntity(:8080): %v", err)
	}
	if !mr.Exists(s.ReleaseKey("app.example.com:8080", dev)) {
		t.Fatalf("expected lift-behavior key under {app.example.com:8080}")
	}

	// Tenant-scoped ban (t:42) must match both :8080 and :8443 under tenant 42, and not tenant 99.
	entTenant, err := s.PutBan(ctx, opentivec.Ban{Host: host8080, Tenant: "42", TenantScope: true, Source: "manual"}, []opentivec.Identifier{dev}, now.Add(3*time.Minute))
	if err != nil || entTenant == "" {
		t.Fatalf("PutBan tenant 42: ent=%q err=%v", entTenant, err)
	}
	if !mr.Exists("dd:ban:id:{t:42}:device:d123456789abcdef01234567") || !mr.Exists("dd:ban:idx:{t:42}") {
		t.Fatalf("expected tenant-scoped cluster keys under {t:42}")
	}
	h1, _, _ := s.LookupBans(ctx, host8443, "42", []opentivec.Identifier{dev}, now.Add(4*time.Minute))
	h2, _, _ := s.LookupBans(ctx, host8443, "99", []opentivec.Identifier{dev}, now.Add(4*time.Minute))
	if len(h1) != 1 || h1[0].Entity != entTenant {
		t.Fatalf("expected tenant 42 ban to hit :8443, got %+v", h1)
	}
	if len(h2) != 0 {
		t.Fatalf("expected tenant 99 not to be affected, got %+v", h2)
	}
}

// crc16CCITT implements Redis Cluster's CRC16-CCITT (XMODEM, poly 0x1021, init 0x0000).
func crc16CCITT(data []byte) uint16 {
	var crc uint16
	for _, b := range data {
		crc ^= uint16(b) << 8
		for range 8 {
			if crc&0x8000 != 0 {
				crc = (crc << 1) ^ 0x1021
			} else {
				crc <<= 1
			}
		}
	}
	return crc
}

func redisHashSlot(key string) uint16 {
	if s := strings.IndexByte(key, '{'); s >= 0 {
		if e := strings.IndexByte(key[s+1:], '}'); e > 0 {
			return crc16CCITT([]byte(key[s+1:s+1+e])) % 16384
		}
	}
	return crc16CCITT([]byte(key)) % 16384
}

func cmdKeys(cmd goredis.Cmder) []string {
	args := cmd.Args()
	if len(args) < 2 {
		return nil
	}
	name := strings.ToUpper(fmt.Sprint(args[0]))
	switch name {
	case "MGET", "DEL", "UNLINK", "EXISTS", "WATCH", "TOUCH":
		keys := make([]string, 0, len(args)-1)
		for _, a := range args[1:] {
			keys = append(keys, fmt.Sprint(a))
		}
		return keys
	case "MSET", "MSETNX":
		var keys []string
		for i := 1; i < len(args); i += 2 {
			keys = append(keys, fmt.Sprint(args[i]))
		}
		return keys
	case "MULTI", "EXEC", "DISCARD", "UNWATCH", "PING", "SELECT", "AUTH", "HELLO", "CLIENT":
		return nil
	default:
		return []string{fmt.Sprint(args[1])}
	}
}

type clusterSlotGuardHook struct {
	mu         sync.Mutex
	violations []string
}

func (h *clusterSlotGuardHook) record(msg string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.violations = append(h.violations, msg)
}

func (h *clusterSlotGuardHook) reset() {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.violations = nil
}

func (h *clusterSlotGuardHook) list() []string {
	h.mu.Lock()
	defer h.mu.Unlock()
	out := make([]string, len(h.violations))
	copy(out, h.violations)
	return out
}

func (h *clusterSlotGuardHook) checkKeys(label string, keys []string) {
	if len(keys) <= 1 {
		return
	}
	first := redisHashSlot(keys[0])
	for _, k := range keys[1:] {
		if slot := redisHashSlot(k); slot != first {
			h.record(fmt.Sprintf("%s cross-slot: %q (slot %d) vs %q (slot %d)", label, keys[0], first, k, slot))
			return
		}
	}
}

func (h *clusterSlotGuardHook) DialHook(next goredis.DialHook) goredis.DialHook {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		return next(ctx, network, addr)
	}
}

func (h *clusterSlotGuardHook) ProcessHook(next goredis.ProcessHook) goredis.ProcessHook {
	return func(ctx context.Context, cmd goredis.Cmder) error {
		keys := cmdKeys(cmd)
		if len(keys) > 1 {
			h.checkKeys(strings.ToUpper(cmd.Name()), keys)
		}
		return next(ctx, cmd)
	}
}

func (h *clusterSlotGuardHook) ProcessPipelineHook(next goredis.ProcessPipelineHook) goredis.ProcessPipelineHook {
	fnName := ""
	if v := reflect.ValueOf(next); v.IsValid() && v.Kind() == reflect.Func {
		if fn := runtime.FuncForPC(v.Pointer()); fn != nil {
			fnName = strings.ToLower(fn.Name())
		}
	}
	isTxPipeline := strings.Contains(fnName, "txpipeline")

	return func(ctx context.Context, cmds []goredis.Cmder) error {
		inMulti := isTxPipeline
		var txKeys []string
		for _, cmd := range cmds {
			name := strings.ToUpper(cmd.Name())
			if name == "MULTI" {
				inMulti = true
				continue
			}
			if name == "EXEC" {
				h.checkKeys("MULTI/EXEC", txKeys)
				txKeys = nil
				inMulti = false
				continue
			}
			keys := cmdKeys(cmd)
			if len(keys) > 1 {
				h.checkKeys("PIPELINE:"+name, keys)
			}
			if inMulti {
				txKeys = append(txKeys, keys...)
			}
		}
		if isTxPipeline {
			h.checkKeys("MULTI/EXEC", txKeys)
		}
		return next(ctx, cmds)
	}
}

func TestClusterNoCrossSlotCommands(t *testing.T) {
	ctx := context.Background()
	mr := miniredis.RunT(t)
	client := goredis.NewClient(&goredis.Options{Addr: mr.Addr()})
	t.Cleanup(func() { _ = client.Close() })

	guard := &clusterSlotGuardHook{}
	client.AddHook(guard)

	// Sanity check: ensure the guard detects cross-slot MGET and cross-slot TxPipeline.
	_ = client.MGet(ctx, "k:{slotA}", "k:{slotB}").Err()
	if len(guard.list()) == 0 {
		t.Fatalf("slot guard failed to detect cross-slot MGET")
	}
	guard.reset()

	tx := client.TxPipeline()
	tx.Set(ctx, "k:{slotA}", "1", time.Minute)
	tx.Set(ctx, "k:{slotB}", "2", time.Minute)
	_, _ = tx.Exec(ctx)
	if len(guard.list()) == 0 {
		t.Fatalf("slot guard failed to detect cross-slot TxPipeline")
	}
	guard.reset()

	// Run full store lifecycle under WithClusterHashTags(true).
	s := redis.New(client,
		redis.WithPrefix("dd:"),
		redis.WithClusterHashTags(true),
		redis.WithReleaseSegment("lift-behavior"),
	)
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)

	dev1 := opentivec.Identifier{Kind: opentivec.KindDevice, Digest: "dev-1", Label: "d1", TTLMs: (10 * time.Minute).Milliseconds()}
	dev2 := opentivec.Identifier{Kind: opentivec.KindDevice, Digest: "dev-2", Label: "d2", TTLMs: (10 * time.Minute).Milliseconds()}
	subj := opentivec.Identifier{Kind: opentivec.KindSubject, Digest: "sub-1", Label: "u1", TTLMs: (15 * time.Minute).Milliseconds()}
	ip := opentivec.Identifier{Kind: opentivec.KindIP, Digest: "ip-1", Label: "1.2.3.4", TTLMs: (5 * time.Minute).Milliseconds()}

	// PutBan: site scope (no GraceKey)
	siteEnt, err := s.PutBan(ctx, opentivec.Ban{Host: "example.com", Tenant: "7", Source: "behavior", Reason: "abuse"}, []opentivec.Identifier{dev1, ip}, now)
	if err != nil || siteEnt == "" {
		t.Fatalf("PutBan site: ent=%q err=%v", siteEnt, err)
	}
	appended := opentivec.Identifier{Kind: opentivec.KindSubject, Digest: "appended", TTLMs: 60_000}
	extend := opentivec.Ban{Host: "example.com", Tenant: "7", GraceKey: "dd:grace:{example.com}:1"}
	if id, err := s.PutBan(ctx, extend, []opentivec.Identifier{dev1, appended}, now); err != nil || id != siteEnt {
		t.Fatalf("PutBan extension: id=%q err=%v", id, err)
	}
	appendedKey := s.HistoryKey(opentivec.TenantScope("7"), appended)
	if count, err := mr.Get(appendedKey); err != nil || count != "1" {
		t.Fatalf("missing subject history: count=%q err=%v", count, err)
	}

	// PutBan: tenant scope with inactive GraceKey
	tenantEnt, err := s.PutBan(ctx, opentivec.Ban{Host: "example.com", Tenant: "7", Source: "manual", TenantScope: true, GraceKey: "dd:grace:{example.com}:1"}, []opentivec.Identifier{subj}, now)
	if err != nil || tenantEnt == "" {
		t.Fatalf("PutBan tenant with GraceKey: ent=%q err=%v", tenantEnt, err)
	}

	// PutBan: active GraceKey skip
	_ = mr.Set("dd:grace:{example.com}:active", "1")
	if skipped, err := s.PutBan(ctx, opentivec.Ban{Host: "example.com", Tenant: "7", GraceKey: "dd:grace:{example.com}:active"}, []opentivec.Identifier{dev2}, now); err != nil || skipped != "" {
		t.Fatalf("PutBan active grace: ent=%q err=%v", skipped, err)
	}

	// LookupBans with site + tenant scopes
	hits, _, err := s.LookupBans(ctx, "example.com", "7", []opentivec.Identifier{dev1, subj, ip}, now.Add(time.Minute))
	if err != nil || len(hits) != 2 {
		t.Fatalf("LookupBans: hits=%+v err=%v", hits, err)
	}

	// Flagged
	if flagged, err := s.Flagged(ctx, "example.com", "7", dev1, now.Add(time.Minute)); err != nil || !flagged {
		t.Fatalf("Flagged: flagged=%v err=%v", flagged, err)
	}

	// InheritBan across site + tenant scopes
	if err := s.InheritBan(ctx, "example.com", "7", dev1, dev2, now.Add(2*time.Minute)); err != nil {
		t.Fatalf("InheritBan: %v", err)
	}

	// ListBans
	if recs, err := s.ListBans(ctx, opentivec.SiteScope("example.com"), now.Add(2*time.Minute)); err != nil || len(recs) != 1 {
		t.Fatalf("ListBans site: recs=%+v err=%v", recs, err)
	}

	// PutBan and InheritBan that move identifiers out of another active entity
	moved := []opentivec.Identifier{
		{Kind: opentivec.KindDevice, Digest: "moved-1", TTLMs: 60_000},
		{Kind: opentivec.KindDevice, Digest: "moved-2", TTLMs: 60_000},
	}
	if _, err := s.PutBan(ctx, opentivec.Ban{Host: "example.com"}, moved, now); err != nil {
		t.Fatalf("PutBan other entity: %v", err)
	}
	if id, err := s.PutBan(ctx, opentivec.Ban{Host: "example.com"}, []opentivec.Identifier{dev1, moved[0]}, now); err != nil || id != siteEnt {
		t.Fatalf("PutBan merge: id=%q err=%v", id, err)
	}
	if err := s.InheritBan(ctx, "example.com", "", dev1, moved[1], now); err != nil {
		t.Fatalf("InheritBan merge: %v", err)
	}
	if recs, err := s.ListBans(ctx, opentivec.SiteScope("example.com"), now); err != nil || len(recs) != 1 {
		t.Fatalf("ListBans after merge: recs=%+v err=%v", recs, err)
	}

	// Link & Linked
	owner := opentivec.Owner("example.com", "7")
	if err := s.Link(ctx, owner, dev1, subj, time.Hour, true, now); err != nil {
		t.Fatalf("Link: %v", err)
	}
	if linked, err := s.Linked(ctx, owner, []opentivec.Identifier{dev1, subj}, nil, now); err != nil || len(linked) != 0 {
		// dev1 and subj are both in input ids so seen filters them; query dev1 alone too.
		t.Fatalf("Linked both: linked=%+v err=%v", linked, err)
	}
	if linked, err := s.Linked(ctx, owner, []opentivec.Identifier{dev1}, nil, now); err != nil || len(linked) != 1 {
		t.Fatalf("Linked dev1: linked=%+v err=%v", linked, err)
	}

	// LiftEntity
	if err := s.LiftEntity(ctx, opentivec.SiteScope("example.com"), siteEnt, now.Add(3*time.Minute)); err != nil {
		t.Fatalf("LiftEntity: %v", err)
	}
	if mr.Exists(appendedKey) {
		t.Fatal("lift left the appended subject's history behind")
	}

	// StoreFingerprint (touches fpKey + netKey in different slots) + churn + RecoverFingerprint
	f1 := makeFeatures("cluster-a")
	f2 := makeFeatures("cluster-b")
	if _, err := s.StoreFingerprint(ctx, owner, "dig-1", "id-1", "tok-1", f1, "10.1.2.0", nil, now); err != nil {
		t.Fatalf("StoreFingerprint 1: %v", err)
	}
	if _, err := s.StoreFingerprint(ctx, owner, "dig-1", "id-1", "tok-1", f2, "10.1.2.0", nil, now.Add(time.Minute)); err != nil {
		t.Fatalf("StoreFingerprint 2 (churn): %v", err)
	}
	if match, err := s.RecoverFingerprint(ctx, owner, f2, "10.1.2.0", []string{"dig-1"}, nil, now.Add(2*time.Minute)); err != nil || match.ID != "id-1" {
		t.Fatalf("RecoverFingerprint: match=%+v err=%v", match, err)
	}

	// MarkRecovered & CheckTwin + probation fingerprint isolation
	if err := s.MarkRecovered(ctx, owner, "dig-1", "tok-rec", now, now.Add(opentivec.DefaultDeviceLifetime)); err != nil {
		t.Fatalf("MarkRecovered: %v", err)
	}
	if _, err := s.StoreFingerprint(ctx, owner, "dig-1", "id-1", "tok-rec", f1, "10.1.2.0", nil, now.Add(10*time.Second)); err != nil {
		t.Fatalf("StoreFingerprint probation: %v", err)
	}
	if _, err := s.CheckTwin(ctx, owner, "dig-1", "tok-1", now.Add(-time.Hour), now.Add(time.Minute)); err != nil {
		t.Fatalf("CheckTwin orig: %v", err)
	}
	if twin, err := s.CheckTwin(ctx, owner, "dig-1", "tok-rec", now, now.Add(2*time.Minute)); err != nil || !twin {
		t.Fatalf("CheckTwin recovered: twin=%v err=%v", twin, err)
	}

	// RecordEgressDevice & IsBusyEgress
	for i := range 3 {
		if _, err := s.RecordEgressDevice(ctx, owner, "ip-egress", fmt.Sprintf("dev-%d", i), time.Hour, 3, now); err != nil {
			t.Fatalf("RecordEgressDevice %d: %v", i, err)
		}
	}
	if busy, err := s.IsBusyEgress(ctx, owner, "ip-egress", now.Add(time.Minute)); err != nil || !busy {
		t.Fatalf("IsBusyEgress: busy=%v err=%v", busy, err)
	}

	// UpdateIdentityBaseline
	if err := s.UpdateIdentityBaseline(ctx, owner, "subject:s1", time.Minute, func([]byte) []byte { return []byte("v1") }); err != nil {
		t.Fatalf("UpdateIdentityBaseline: %v", err)
	}

	if violations := guard.list(); len(violations) > 0 {
		t.Fatalf("detected %d Redis Cluster cross-slot violations:\n%s", len(violations), strings.Join(violations, "\n"))
	}
}

func TestMarkRecoveredRejectsNonPositiveLifetime(t *testing.T) {
	ctx := context.Background()
	s, mr := newTestStore(t)
	now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	mr.SetTime(now)

	if err := s.MarkRecovered(ctx, "o", "dev", "tok-1", now, now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	for _, exp := range []time.Time{now, now.Add(-time.Hour)} {
		if err := s.MarkRecovered(ctx, "o", "dev", "tok-bad", now, exp); err == nil {
			t.Fatalf("expiresAt %v accepted, want error", exp)
		}
	}
	if twin, err := s.CheckTwin(ctx, "o", "dev", "tok-1", now, now.Add(time.Second)); err != nil || twin {
		t.Fatalf("existing probation disturbed: twin=%v err=%v", twin, err)
	}
	if n := len(mr.Keys()); n != 1 {
		t.Fatalf("keys = %v, want the probation hash to survive", mr.Keys())
	}
}

func TestCheckTwinTokenlessMarksEveryNewerProbation(t *testing.T) {
	ctx := context.Background()
	s, mr := newTestStore(t)
	t0 := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	mr.SetTime(t0)

	// "a-" sorts first so the matching entry is visited before the newer ones.
	if err := s.MarkRecovered(ctx, "o", "dev", "a-tok", t0, t0.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	newer := []string{"b-tok", "c-tok", "d-tok"}
	for i, tok := range newer {
		if err := s.MarkRecovered(ctx, "o", "dev", tok, t0.Add(time.Duration(i+1)*time.Second), t0.Add(time.Hour)); err != nil {
			t.Fatal(err)
		}
	}
	now := t0.Add(time.Minute)
	if twin, err := s.CheckTwin(ctx, "o", "dev", "", t0, now); err != nil || twin {
		t.Fatalf("tokenless check: twin=%v err=%v", twin, err)
	}
	for _, tok := range newer {
		if twin, _ := s.CheckTwin(ctx, "o", "dev", tok, time.Time{}, now); !twin {
			t.Fatalf("%s left unmarked after tokenless check", tok)
		}
	}
}

type pipelineRecorder struct {
	mu      sync.Mutex
	batches [][]string
	scripts int // Successful scripts that take a fingerprint.
}

func (h *pipelineRecorder) DialHook(next goredis.DialHook) goredis.DialHook { return next }
func (h *pipelineRecorder) ProcessHook(next goredis.ProcessHook) goredis.ProcessHook {
	return func(ctx context.Context, cmd goredis.Cmder) error {
		err := next(ctx, cmd)
		if err == nil && strings.HasPrefix(cmd.Name(), "eval") && strings.Contains(cmd.String(), "fp:") {
			h.mu.Lock()
			h.scripts++
			h.mu.Unlock()
		}
		return err
	}
}
func (h *pipelineRecorder) ProcessPipelineHook(next goredis.ProcessPipelineHook) goredis.ProcessPipelineHook {
	return func(ctx context.Context, cmds []goredis.Cmder) error {
		names := make([]string, len(cmds))
		for i, cmd := range cmds {
			names[i] = strings.ToUpper(cmd.Name())
		}
		h.mu.Lock()
		h.batches = append(h.batches, names)
		h.mu.Unlock()
		return next(ctx, cmds)
	}
}

func TestStoreFingerprintRewritesBaselineAtomically(t *testing.T) {
	ctx := context.Background()
	mr := miniredis.RunT(t)
	client := goredis.NewClient(&goredis.Options{Addr: mr.Addr()})
	t.Cleanup(func() { _ = client.Close() })
	rec := &pipelineRecorder{}
	client.AddHook(rec)
	s := redis.New(client, redis.WithClusterHashTags(true))
	now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)

	if err := s.MarkRecovered(ctx, "o", "dev", "tok", now, now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.StoreFingerprintWithStatus(ctx, "o", "dev", "id", "tok", makeFeatures("p"), "", nil, now); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.StoreFingerprintWithStatus(ctx, "o", "dev", "id", "", makeFeatures("b"), "net", nil, now); err != nil {
		t.Fatal(err)
	}
	for _, batch := range rec.batches {
		if slices.Contains(batch, "DEL") || slices.Contains(batch, "HSET") {
			t.Fatalf("batch %v rewrites a fingerprint outside the script", batch)
		}
	}
	if rec.scripts != 2 {
		t.Fatalf("fingerprint scripts = %d, want baseline and probation rewrites", rec.scripts)
	}
}

// fingerprintBarrier holds each client's first fingerprint read until every client has
// finished its own.
type fingerprintBarrier struct {
	once    sync.Once
	pending *sync.WaitGroup
}

func (b *fingerprintBarrier) DialHook(next goredis.DialHook) goredis.DialHook { return next }
func (b *fingerprintBarrier) ProcessHook(next goredis.ProcessHook) goredis.ProcessHook {
	return func(ctx context.Context, cmd goredis.Cmder) error {
		err := next(ctx, cmd)
		if cmd.Name() == "hgetall" {
			b.once.Do(func() {
				b.pending.Done()
				b.pending.Wait()
			})
		}
		return err
	}
}
func (b *fingerprintBarrier) ProcessPipelineHook(next goredis.ProcessPipelineHook) goredis.ProcessPipelineHook {
	return next
}

// stepMatcher reports churn when the single-letter "v" feature moves by more than one step.
type stepMatcher struct{}

func (stepMatcher) Same(a, b fingerprint.Features) bool { return a["v"] == b["v"] }
func (stepMatcher) Churned(prev, next fingerprint.Features) bool {
	diff := int(prev["v"][0]) - int(next["v"][0])
	return diff > 1 || diff < -1
}

func TestConcurrentFingerprintsCountChurnOnce(t *testing.T) {
	tests := []struct {
		name    string
		reports []string // Concurrent reports after "c"; any order yields one churn.
	}{
		{"same_change", []string{"e", "e", "e"}},
		{"changes_apart", []string{"b", "d"}},
	}
	for _, tagged := range []bool{false, true} {
		for _, isolated := range []bool{false, true} {
			for _, tt := range tests {
				t.Run(fmt.Sprintf("cluster_tags=%t/isolated=%t/%s", tagged, isolated, tt.name), func(t *testing.T) {
					for range 30 {
						testConcurrentFingerprints(t, tagged, isolated, tt.reports)
					}
				})
			}
		}
	}
}

func testConcurrentFingerprints(t *testing.T, tagged, isolated bool, reports []string) {
	t.Helper()
	ctx := t.Context()
	opts := []redis.Option{redis.WithClusterHashTags(tagged), redis.WithTimeout(10 * time.Second)}
	s, mr := newTestStore(t, opts...)
	now := time.Unix(1_800_000_000, 0)
	store := func(s *redis.Store, value string) error {
		_, got, err := s.StoreFingerprintWithStatus(ctx, "o", "dev", "id", "tok", fingerprint.Features{"v": value}, "", stepMatcher{}, now)
		if err == nil && got != isolated {
			err = fmt.Errorf("isolated = %t, want %t", got, isolated)
		}
		return err
	}
	if isolated {
		if err := s.MarkRecovered(ctx, "o", "dev", "tok", now, now.Add(time.Hour)); err != nil {
			t.Fatal(err)
		}
	}
	if err := store(s, "c"); err != nil {
		t.Fatal(err)
	}

	errs := make([]error, len(reports))
	var wg, pending sync.WaitGroup
	pending.Add(len(reports))
	for i, value := range reports {
		client := goredis.NewClient(&goredis.Options{Addr: mr.Addr()})
		defer func() { _ = client.Close() }()
		client.AddHook(&fingerprintBarrier{pending: &pending})
		wg.Go(func() { errs[i] = store(redis.New(client, opts...), value) })
	}
	wg.Wait()
	if err := errors.Join(errs...); err != nil {
		t.Fatal(err)
	}
	risk, err := s.DeviceRisk(ctx, "o", "dev", "tok", now)
	if err != nil || risk.Churn != 1 {
		t.Fatalf("churn = %d, err=%v, want 1", risk.Churn, err)
	}
}

type anyChangeMatcher struct{}

func (anyChangeMatcher) Same(a, b fingerprint.Features) bool    { return a["v"] == b["v"] }
func (anyChangeMatcher) Churned(a, b fingerprint.Features) bool { return a["v"] != b["v"] }

type pauseAfterEvalHook struct {
	once    sync.Once
	paused  chan struct{}
	release chan struct{}
	cancel  context.CancelFunc
}

func (h *pauseAfterEvalHook) DialHook(next goredis.DialHook) goredis.DialHook { return next }
func (h *pauseAfterEvalHook) ProcessPipelineHook(next goredis.ProcessPipelineHook) goredis.ProcessPipelineHook {
	return next
}
func (h *pauseAfterEvalHook) ProcessHook(next goredis.ProcessHook) goredis.ProcessHook {
	return func(ctx context.Context, cmd goredis.Cmder) error {
		err := next(ctx, cmd)
		name := strings.ToLower(cmd.Name())
		if err == nil && (name == "evalsha" || name == "eval") {
			if args := cmd.Args(); len(args) >= 3 {
				if nkeys, ok := args[2].(int); ok && nkeys >= 2 {
					h.once.Do(func() {
						close(h.paused)
						<-h.release
						if h.cancel != nil {
							h.cancel()
						}
					})
				}
			}
		}
		return err
	}
}

func TestStoreFingerprintAtomicChurnOrderAndCancel(t *testing.T) {
	for _, isolated := range []bool{false, true} {
		t.Run(fmt.Sprintf("isolated=%t", isolated), func(t *testing.T) {
			ctx := t.Context()
			opts := []redis.Option{redis.WithClusterHashTags(true), redis.WithTimeout(10 * time.Second)}
			s, mr := newTestStore(t, opts...)
			now := time.Unix(1_800_000_000, 0)
			if isolated {
				if err := s.MarkRecovered(ctx, "o", "dev", "tok", now, now.Add(time.Hour)); err != nil {
					t.Fatal(err)
				}
			}
			// Seed initial fingerprint "A".
			if churn, _, err := s.StoreFingerprintWithStatus(ctx, "o", "dev", "id", "tok", fingerprint.Features{"v": "A"}, "", anyChangeMatcher{}, now); err != nil || churn != 0 {
				t.Fatalf("seed A: churn=%d err=%v", churn, err)
			}

			// 1. Interleaving: pause B right after its atomic Lua commits while C commits;
			// B must still return 1 and C must return 2 (never inverted).
			hook := &pauseAfterEvalHook{paused: make(chan struct{}), release: make(chan struct{})}
			clientB := goredis.NewClient(&goredis.Options{Addr: mr.Addr()})
			t.Cleanup(func() { _ = clientB.Close() })
			clientB.AddHook(hook)
			storeB := redis.New(clientB, opts...)

			var churnB int
			var errB error
			doneB := make(chan struct{})
			go func() {
				defer close(doneB)
				churnB, _, errB = storeB.StoreFingerprintWithStatus(ctx, "o", "dev", "id", "tok", fingerprint.Features{"v": "B"}, "", anyChangeMatcher{}, now)
			}()
			<-hook.paused

			churnC, _, errC := s.StoreFingerprintWithStatus(ctx, "o", "dev", "id", "tok", fingerprint.Features{"v": "C"}, "", anyChangeMatcher{}, now)
			close(hook.release)
			<-doneB

			if errB != nil || errC != nil {
				t.Fatalf("interleaved errors: errB=%v errC=%v", errB, errC)
			}
			if churnB != 1 || churnC != 2 {
				t.Fatalf("expected serial order churnB=1 churnC=2, got churnB=%d churnC=%d", churnB, churnC)
			}
			risk, err := s.DeviceRisk(ctx, "o", "dev", "tok", now)
			if err != nil || risk.Churn != 2 {
				t.Fatalf("DeviceRisk.Churn = %d, err=%v, want 2", risk.Churn, err)
			}

			// 2. Post-commit cancellation: even if caller's ctx cancels right after Lua commits,
			// the churn event was already recorded atomically alongside the new hash.
			ctxD, cancelD := context.WithCancel(ctx)
			hookD := &pauseAfterEvalHook{paused: make(chan struct{}), release: make(chan struct{}), cancel: cancelD}
			clientD := goredis.NewClient(&goredis.Options{Addr: mr.Addr()})
			t.Cleanup(func() { _ = clientD.Close() })
			clientD.AddHook(hookD)
			storeD := redis.New(clientD, opts...)

			doneD := make(chan struct{})
			go func() {
				defer close(doneD)
				_, _, _ = storeD.StoreFingerprintWithStatus(ctxD, "o", "dev", "id", "tok", fingerprint.Features{"v": "D"}, "", anyChangeMatcher{}, now)
			}()
			<-hookD.paused
			close(hookD.release)
			<-doneD

			riskAfterCancel, err := s.DeviceRisk(ctx, "o", "dev", "tok", now)
			if err != nil || riskAfterCancel.Churn != 3 {
				t.Fatalf("churn must not be lost after post-commit cancel: got %d err=%v, want 3", riskAfterCancel.Churn, err)
			}
		})
	}
}

func TestStoreFingerprintWrongTypeChurnNoHalfWrite(t *testing.T) {
	ctx := t.Context()
	s, mr := newTestStore(t, redis.WithClusterHashTags(true))
	now := time.Unix(1_800_000_000, 0)
	if _, _, err := s.StoreFingerprintWithStatus(ctx, "o", "dev", "id", "tok", fingerprint.Features{"v": "A"}, "", anyChangeMatcher{}, now); err != nil {
		t.Fatal(err)
	}
	// Corrupt churn key with wrong type (string); writing "B" must fail before modifying fp hash.
	_ = mr.Set("otv:dev:churnlog:{o:dev}", "not-a-zset")
	if _, _, err := s.StoreFingerprintWithStatus(ctx, "o", "dev", "id", "tok", fingerprint.Features{"v": "B"}, "", anyChangeMatcher{}, now); err == nil {
		t.Fatal("expected WRONGTYPE error on corrupted churn key")
	}
	if got := mr.HGet("otv:dev:fp:{o:dev}", "v"); got != "A" {
		t.Fatalf("fp hash was half-written on churn WRONGTYPE: got %q, want %q", got, "A")
	}
}

func TestDeviceRisk(t *testing.T) {
	s, mr := newTestStore(t, redis.WithClusterHashTags(true))
	testDeviceRisk(t, s, s, mr.FastForward)
}

func testDeviceRisk(t *testing.T, s opentivec.DeviceRiskStore, fp opentivec.Store, advance func(time.Duration)) {
	t.Helper()
	ctx := context.Background()
	t0 := time.Unix(1700000000, 0).UTC()
	const owner, dev, tokA, tokB = "example.com|", "dev-1", "tok-a", "tok-b"
	elapsed := time.Duration(0)
	at := func(d time.Duration) time.Time {
		if d > elapsed {
			advance(d - elapsed)
			elapsed = d
		}
		return t0.Add(d)
	}
	full := slices.Sorted(maps.Keys(makeFeatures("x")))
	partial := func(seed string) fingerprint.Features {
		f := fingerprint.Features{}
		for _, c := range full[:12] {
			f[c] = seed + c
		}
		return f
	}
	store := func(tok string, f fingerprint.Features, d time.Duration) int {
		t.Helper()
		churn, err := fp.StoreFingerprint(ctx, owner, dev, "id-1", tok, f, "", nil, at(d))
		if err != nil {
			t.Fatal(err)
		}
		return churn
	}
	signal := func(tok, sig string, d time.Duration) {
		t.Helper()
		if err := s.RecordDeviceSignal(ctx, owner, dev, tok, sig, t0.Add(d)); err != nil {
			t.Fatal(err)
		}
	}
	expect := func(tok string, d time.Duration, want opentivec.DeviceRisk) {
		t.Helper()
		got, err := s.DeviceRisk(ctx, owner, dev, tok, at(d))
		if err != nil || !reflect.DeepEqual(got, want) {
			t.Fatalf("DeviceRisk(%s, +%v) = %+v, %v; want %+v", tok, d, got, err, want)
		}
	}

	store(tokA, makeFeatures("a"), 0)
	if churn := store(tokA, makeFeatures("b"), 0); churn != 1 {
		t.Fatalf("first churn = %d, want 1", churn)
	}
	at(2 * time.Hour)
	signal(tokA, opentivec.SignalCanvasNoise, 2*time.Hour)
	signal(tokA, opentivec.SignalCanvasNoise, time.Hour) // a late write with an older time
	if churn := store(tokA, makeFeatures("a"), 13*time.Hour); churn != 2 {
		t.Fatalf("second churn = %d, want 2", churn)
	}

	digestA := fingerprint.Digest(makeFeatures("a"))
	digestB := fingerprint.Digest(makeFeatures("b"))
	digestPartialD := fingerprint.Digest(partial("d"))

	expect(tokA, 14*time.Hour, opentivec.DeviceRisk{Signals: []string{opentivec.SignalCanvasNoise}, Churn: 2, Features: full, FingerprintDigest: digestA})
	expect(tokB, 14*time.Hour, opentivec.DeviceRisk{Churn: 2, Features: full, FingerprintDigest: digestA}) // signals belong to the reporting credential
	// The late write did not shorten the window, and the 0h churn has left the 24h window.
	expect(tokA, 25*time.Hour+30*time.Minute, opentivec.DeviceRisk{Signals: []string{opentivec.SignalCanvasNoise}, Churn: 1, Features: full, FingerprintDigest: digestA})
	// Churns at 13h and 26h: the window counts events, it does not restart on each churn.
	if churn := store(tokA, makeFeatures("b"), 26*time.Hour); churn != 2 {
		t.Fatalf("churn at 26h = %d, want 2", churn)
	}
	expect(tokA, 26*time.Hour, opentivec.DeviceRisk{Churn: 2, Features: full, FingerprintDigest: digestB})

	// A recovered credential on the same device stays isolated during probation.
	if err := fp.MarkRecovered(ctx, owner, dev, tokB, t0.Add(26*time.Hour), t0.Add(30*24*time.Hour)); err != nil {
		t.Fatal(err)
	}
	store(tokB, makeFeatures("c"), 26*time.Hour)
	store(tokB, partial("d"), 26*time.Hour)
	signal(tokB, opentivec.SignalProtoTamper, 26*time.Hour)
	expect(tokB, 27*time.Hour, opentivec.DeviceRisk{Signals: []string{opentivec.SignalProtoTamper}, Churn: 2, Features: full[:12], FingerprintDigest: digestPartialD})
	expect(tokA, 27*time.Hour, opentivec.DeviceRisk{Churn: 2, Features: full, FingerprintDigest: digestB})
	if got, err := s.DeviceRisk(ctx, owner, "dev-2", tokA, t0); err != nil || !reflect.DeepEqual(got, opentivec.DeviceRisk{}) {
		t.Fatalf("unknown device: %+v, %v", got, err)
	}
}

func TestConcurrentPutBanCreatesOneEntity(t *testing.T) {
	for _, tagged := range []bool{false, true} {
		t.Run(fmt.Sprintf("cluster_tags=%t", tagged), func(t *testing.T) {
			for range 30 {
				testConcurrentCreate(t, tagged, false)
				testConcurrentCreate(t, tagged, true)
			}
		})
	}
}

// readBarrier holds each client's first pipeline, the pointer lookup, until every client has
// finished its own.
type readBarrier struct {
	once    sync.Once
	pending *sync.WaitGroup
}

func (b *readBarrier) DialHook(next goredis.DialHook) goredis.DialHook          { return next }
func (b *readBarrier) ProcessHook(next goredis.ProcessHook) goredis.ProcessHook { return next }
func (b *readBarrier) ProcessPipelineHook(next goredis.ProcessPipelineHook) goredis.ProcessPipelineHook {
	return func(ctx context.Context, cmds []goredis.Cmder) error {
		err := next(ctx, cmds)
		if len(cmds) > 0 && cmds[0].Name() == "get" {
			b.once.Do(func() {
				b.pending.Done()
				b.pending.Wait()
			})
		}
		return err
	}
}

// testConcurrentCreate bans one shared identifier from several callers at once. With stale set,
// each caller's own identifier comes first and still points to a missing entity.
func testConcurrentCreate(t *testing.T, tagged, stale bool) {
	t.Helper()
	ctx := t.Context()
	opts := []redis.Option{redis.WithClusterHashTags(tagged), redis.WithTimeout(10 * time.Second)}
	s, mr := newTestStore(t, opts...)
	now := time.Unix(1_800_000_000, 0)
	ban := opentivec.Ban{Host: "example.com"}
	shared := opentivec.Identifier{Kind: opentivec.KindDevice, Digest: "shared", TTLMs: 60_000}

	const callers = 8
	entities := make([]string, callers)
	errs := make([]error, callers)
	var wg, pending sync.WaitGroup
	pending.Add(callers)
	for i := range callers {
		client := goredis.NewClient(&goredis.Options{Addr: mr.Addr()})
		defer func() { _ = client.Close() }()
		client.AddHook(&readBarrier{pending: &pending})
		caller := redis.New(client, opts...)
		own := opentivec.Identifier{Kind: opentivec.KindSession, Digest: fmt.Sprint(i), TTLMs: 60_000}
		if stale {
			if err := mr.Set(s.IDKey(ban.Scope(), own), "missing"); err != nil {
				t.Fatal(err)
			}
		}
		wg.Go(func() {
			entities[i], errs[i] = caller.PutBan(ctx, ban, []opentivec.Identifier{own, shared}, now)
		})
	}
	wg.Wait()

	if err := errors.Join(errs...); err != nil {
		t.Fatalf("PutBan: %v", err)
	}
	if got := slices.Compact(slices.Sorted(slices.Values(entities))); len(got) != 1 {
		t.Fatalf("callers got different entities: %v", got)
	}
	recs, err := s.ListBans(ctx, ban.Scope(), now)
	if err != nil || len(recs) != 1 || recs[0].Level != 1 || len(recs[0].Identifiers) != callers+1 {
		t.Fatalf("expected one level-1 entity with every identifier, got %+v, err=%v", recs, err)
	}
	if count, err := mr.Get(s.HistoryKey(ban.Scope(), shared)); err != nil || count != "1" {
		t.Fatalf("one ban counted %q times, err=%v", count, err)
	}
	stored := 0
	for _, key := range mr.Keys() {
		if strings.HasPrefix(key, "otv:ban:e:") {
			stored++
		}
	}
	if stored != 1 {
		t.Fatalf("expected one stored entity, got %d", stored)
	}
}

func TestPutBanJoinsActiveEntityBehindStalePointers(t *testing.T) {
	for _, tagged := range []bool{false, true} {
		t.Run(fmt.Sprintf("cluster_tags=%t", tagged), func(t *testing.T) {
			ctx := t.Context()
			s, mr := newTestStore(t, redis.WithClusterHashTags(tagged))
			start := time.Unix(1_800_000_000, 0)
			now := start.Add(2 * time.Minute)
			ban := opentivec.Ban{Host: "example.com"}
			missing := opentivec.Identifier{Kind: opentivec.KindSession, Digest: "missing", TTLMs: 60_000}
			expired := opentivec.Identifier{Kind: opentivec.KindSession, Digest: "expired", TTLMs: 60_000}
			live := opentivec.Identifier{Kind: opentivec.KindDevice, Digest: "live", TTLMs: 60_000}
			if err := mr.Set(s.IDKey(ban.Scope(), missing), "missing"); err != nil {
				t.Fatal(err)
			}
			// The server clock does not move, so this entity stays stored past its expiry.
			if _, err := s.PutBan(ctx, ban, []opentivec.Identifier{expired}, start); err != nil {
				t.Fatal(err)
			}
			want, err := s.PutBan(ctx, ban, []opentivec.Identifier{live}, now)
			if err != nil {
				t.Fatal(err)
			}

			got, err := s.PutBan(ctx, ban, []opentivec.Identifier{missing, expired, live}, now)
			if err != nil || got != want {
				t.Fatalf("PutBan: got %q err=%v, want the active entity %q", got, err, want)
			}
			recs, err := s.ListBans(ctx, ban.Scope(), now)
			if err != nil || len(recs) != 1 || recs[0].Level != 1 || len(recs[0].Identifiers) != 3 {
				t.Fatalf("expected one level-1 entity with every identifier, got %+v, err=%v", recs, err)
			}
			if count, err := mr.Get(s.HistoryKey(ban.Scope(), live)); err != nil || count != "1" {
				t.Fatalf("one ban counted %q times, err=%v", count, err)
			}
		})
	}
}

func TestLateGraceKeySuppressesNewEntity(t *testing.T) {
	for _, tagged := range []bool{false, true} {
		t.Run(fmt.Sprintf("cluster_tags=%t", tagged), func(t *testing.T) {
			ctx := t.Context()
			opt := redis.WithClusterHashTags(tagged)
			s, mr := newTestStore(t, opt)
			now := time.Unix(1_800_000_000, 0)
			ban := opentivec.Ban{Host: "example.com", GraceKey: "grace"}
			dev := opentivec.Identifier{Kind: opentivec.KindDevice, Digest: "d", TTLMs: 60_000}
			// A pointer to a missing entity makes PutBan read it before creating a new one.
			if err := mr.Set(s.IDKey(ban.Scope(), dev), "missing"); err != nil {
				t.Fatal(err)
			}
			client := goredis.NewClient(&goredis.Options{Addr: mr.Addr()})
			t.Cleanup(func() { _ = client.Close() })
			other := redis.New(interleavedRead{client, func() { _ = mr.Set(ban.GraceKey, "1") }}, opt)
			if id, err := other.PutBan(ctx, ban, []opentivec.Identifier{dev}, now); err != nil || id != "" {
				t.Fatalf("late grace must suppress the ban: id=%q err=%v", id, err)
			}
			if mr.Exists(s.HistoryKey(ban.Scope(), dev)) || mr.Exists(s.IndexKey(ban.Scope())) {
				t.Fatal("a suppressed ban left history or an index entry behind")
			}

			mr.Del(ban.GraceKey)
			id, err := s.PutBan(ctx, ban, []opentivec.Identifier{dev}, now)
			if err != nil || id == "" {
				t.Fatalf("PutBan over a stale pointer: id=%q err=%v", id, err)
			}
			if hits, _, err := s.LookupBans(ctx, ban.Host, "", []opentivec.Identifier{dev}, now); err != nil || len(hits) != 1 || hits[0].Entity != id {
				t.Fatalf("expected the new entity, got %+v, err=%v", hits, err)
			}
		})
	}
}

func TestLiftEntityClearsEveryOwner(t *testing.T) {
	for _, tagged := range []bool{false, true} {
		t.Run(fmt.Sprintf("cluster_tags=%t", tagged), func(t *testing.T) {
			ctx := t.Context()
			s, _ := newTestStore(t, redis.WithClusterHashTags(tagged))
			now := time.Unix(1_800_000_000, 0)
			dev := opentivec.Identifier{Kind: opentivec.KindDevice, Digest: "d", TTLMs: 60_000}
			sub := opentivec.Identifier{Kind: opentivec.KindSubject, Digest: "s"}
			tenants := []string{"north", "south", ""}
			entity := ""
			for _, tenant := range tenants {
				if err := s.Link(ctx, opentivec.Owner("example.com", tenant), dev, sub, time.Hour, false, now); err != nil {
					t.Fatalf("Link: %v", err)
				}
				id, err := s.PutBan(ctx, opentivec.Ban{Host: "example.com", Tenant: tenant}, []opentivec.Identifier{dev}, now)
				if err != nil || (entity != "" && id != entity) {
					t.Fatalf("PutBan(%q): id=%q err=%v, want %q", tenant, id, err, entity)
				}
				entity = id
			}
			if err := s.LiftEntity(ctx, opentivec.SiteScope("example.com"), entity, now); err != nil {
				t.Fatalf("LiftEntity: %v", err)
			}
			for _, tenant := range tenants {
				if flagged, err := s.Flagged(ctx, "example.com", tenant, dev, now); err != nil || flagged {
					t.Errorf("tenant %q: flagged=%t err=%v after lift", tenant, flagged, err)
				}
				if linked, err := s.Linked(ctx, opentivec.Owner("example.com", tenant), []opentivec.Identifier{dev}, nil, now); err != nil || len(linked) != 0 {
					t.Errorf("tenant %q: linked=%+v err=%v after lift", tenant, linked, err)
				}
			}
		})
	}
}

func TestReleaseMarkFollowsBanScope(t *testing.T) {
	for _, tagged := range []bool{false, true} {
		t.Run(fmt.Sprintf("cluster_tags=%t", tagged), func(t *testing.T) {
			ctx := t.Context()
			s, _ := newTestStore(t, redis.WithClusterHashTags(tagged))
			now := time.Unix(1_800_000_000, 0)
			dev := opentivec.Identifier{Kind: opentivec.KindDevice, Digest: "d", TTLMs: 60_000}
			siteBan := opentivec.Identifier{Kind: opentivec.KindDevice, Digest: "site", TTLMs: 60_000}
			for _, ban := range []struct {
				opentivec.Ban
				id opentivec.Identifier
			}{
				{opentivec.Ban{Host: "a.com", Tenant: "north", TenantScope: true}, dev},
				{opentivec.Ban{Host: "a.com", Tenant: "north"}, siteBan},
			} {
				entity, err := s.PutBan(ctx, ban.Ban, []opentivec.Identifier{ban.id}, now)
				if err != nil || entity == "" {
					t.Fatalf("PutBan: id=%q err=%v", entity, err)
				}
				if err := s.LiftEntity(ctx, ban.Scope(), entity, now); err != nil {
					t.Fatalf("LiftEntity: %v", err)
				}
			}
			for _, tc := range []struct {
				host, tenant string
				id           opentivec.Identifier
				want         int64
			}{
				{"a.com", "north", dev, now.UnixMilli()},
				{"b.com", "north", dev, now.UnixMilli()},
				{"a.com", "south", dev, 0},
				{"a.com", "", dev, 0},
				{"a.com", "north", siteBan, now.UnixMilli()},
				{"a.com", "south", siteBan, now.UnixMilli()},
				{"a.com", "", siteBan, now.UnixMilli()},
				{"b.com", "north", siteBan, 0},
			} {
				if _, released, err := s.LookupBans(ctx, tc.host, tc.tenant, []opentivec.Identifier{tc.id}, now); err != nil || released != tc.want {
					t.Errorf("LookupBans(%q, %q, %s): released=%d err=%v, want %d", tc.host, tc.tenant, tc.id.Digest, released, err, tc.want)
				}
				res, err := s.EvalLookupLedgerPipeline(ctx, redis.LedgerPipelineRequest{Host: tc.host, Tenant: tc.tenant, IDs: []opentivec.Identifier{tc.id}, Now: now})
				if err != nil || res.ReleasedMs != tc.want {
					t.Errorf("EvalLookupLedgerPipeline(%q, %q, %s): released=%d err=%v, want %d", tc.host, tc.tenant, tc.id.Digest, res.ReleasedMs, err, tc.want)
				}
			}

			// A site release key as GraceKey also covers the lifts of the ban's own tenant.
			for _, tc := range []struct {
				ban        opentivec.Ban
				id         opentivec.Identifier
				suppressed bool
			}{
				{opentivec.Ban{Host: "a.com", Tenant: "north", TenantScope: true}, dev, true},
				{opentivec.Ban{Host: "a.com", Tenant: "north"}, dev, true},
				{opentivec.Ban{Host: "a.com", Tenant: "south", TenantScope: true}, dev, false},
				{opentivec.Ban{Host: "a.com", Tenant: "south", TenantScope: true}, siteBan, true},
			} {
				tc.ban.GraceKey = s.ReleaseKey("a.com", tc.id)
				if entity, err := s.PutBan(ctx, tc.ban, []opentivec.Identifier{tc.id}, now); err != nil || (entity == "") != tc.suppressed {
					t.Errorf("PutBan(%+v, %s): id=%q err=%v, want suppressed=%t", tc.ban, tc.id.Digest, entity, err, tc.suppressed)
				}
			}
		})
	}
}

func TestIsolatedBanHonorsReleaseMarkOfOwnTenant(t *testing.T) {
	ctx := t.Context()
	s, mr := newTestStore(t)
	now := time.Unix(1_800_000_000, 0)
	dev := opentivec.Identifier{Kind: opentivec.KindDevice, Digest: "d", TTLMs: 60_000}
	entity, err := s.PutBan(ctx, opentivec.Ban{Host: "a.com", Tenant: "north", TenantScope: true}, []opentivec.Identifier{dev}, now)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.LiftEntity(ctx, opentivec.TenantScope("north"), entity, now); err != nil {
		t.Fatal(err)
	}
	for tenant, suppressed := range map[string]bool{"north": true, "south": false, "": false} {
		mr.HSet(s.ProfileKey(opentivec.Owner("a.com", tenant), dev.Kind, dev.Digest), "risk_ts", "1", "risk_hits", "1")
		hit, err := s.PutIsolatedBan(ctx, redis.IsolatedBanRequest{Host: "a.com", Tenant: tenant, ID: dev, Revision: "1:1", Now: now})
		if err != nil || (hit.Entity == "") != suppressed {
			t.Errorf("tenant %q: hit=%+v err=%v, want suppressed=%t", tenant, hit, err, suppressed)
		}
	}
}

// Entities stored without the "owners" field belong to the owner of their host and tenant.
func TestLiftEntityStoredWithoutOwners(t *testing.T) {
	ctx := t.Context()
	s, mr := newTestStore(t)
	now := time.Unix(1_800_000_000, 0)
	dev := opentivec.Identifier{Kind: opentivec.KindDevice, Digest: "d", TTLMs: 60_000}
	put := func(tenant string) string {
		t.Helper()
		id, err := s.PutBan(ctx, opentivec.Ban{Host: "example.com", Tenant: tenant}, []opentivec.Identifier{dev}, now)
		if err != nil {
			t.Fatalf("PutBan: %v", err)
		}
		return id
	}
	entity := put("north")
	if owners := mr.HGet(s.EntityKey(entity), "owners"); owners != "" {
		t.Fatalf("a single-owner entity must keep its stored layout, got owners=%q", owners)
	}
	if id := put("south"); id != entity {
		t.Fatalf("extension: got %q, want %q", id, entity)
	}
	if err := s.LiftEntity(ctx, opentivec.SiteScope("example.com"), entity, now); err != nil {
		t.Fatalf("LiftEntity: %v", err)
	}
	if key := s.HistoryKey(opentivec.TenantScope("north"), dev); mr.Exists(key) {
		t.Fatal("lift left the first owner's history behind")
	}
}

func TestShorterExtensionKeepsBan(t *testing.T) {
	for _, tagged := range []bool{false, true} {
		t.Run(fmt.Sprintf("cluster_tags=%t", tagged), func(t *testing.T) {
			ctx := t.Context()
			s, mr := newTestStore(t, redis.WithClusterHashTags(tagged))
			start := time.Unix(1_800_000_000, 0)
			now := start
			ban := opentivec.Ban{Host: "example.com"}
			id := opentivec.Identifier{Kind: opentivec.KindDevice, Digest: "d"}
			put := func(ttl time.Duration) {
				t.Helper()
				id.TTLMs = ttl.Milliseconds()
				if _, err := s.PutBan(ctx, ban, []opentivec.Identifier{id}, now); err != nil {
					t.Fatal(err)
				}
			}
			checkLeft := func(want time.Duration) {
				t.Helper()
				hits, _, err := s.LookupBans(ctx, ban.Host, "", []opentivec.Identifier{id}, now)
				if err != nil {
					t.Fatal(err)
				}
				var got time.Duration
				if len(hits) > 0 {
					got = hits[0].Left
				}
				if got != want {
					t.Errorf("after %v: %v left, want %v", now.Sub(start), got, want)
				}
			}
			advance := func(d time.Duration) {
				now = now.Add(d)
				mr.FastForward(d)
			}

			put(time.Hour)
			advance(10 * time.Minute)
			put(time.Minute)
			advance(20 * time.Minute)
			checkLeft(30 * time.Minute)
			put(time.Hour)
			advance(50 * time.Minute)
			checkLeft(10 * time.Minute)
			advance(10 * time.Minute)
			checkLeft(0)
		})
	}
}

// checkBans verifies that scope lists exactly want (entity -> identifier digests) and that a
// lookup of every listed identifier hits the entity that lists it.
func checkBans(t *testing.T, s opentivec.Store, host string, want map[string][]string, now time.Time) {
	t.Helper()
	recs, err := s.ListBans(t.Context(), opentivec.SiteScope(host), now)
	if err != nil {
		t.Fatal(err)
	}
	got := make(map[string][]string)
	for _, rec := range recs {
		for _, id := range rec.Identifiers {
			got[rec.ID] = append(got[rec.ID], id.Digest)
			hits, _, err := s.LookupBans(t.Context(), host, "", []opentivec.Identifier{id}, now)
			if err != nil || len(hits) != 1 || hits[0].Entity != rec.ID {
				t.Errorf("%s is listed by %s but its lookup returned %+v, err=%v", id.Digest, rec.ID, hits, err)
			}
		}
		slices.Sort(got[rec.ID])
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("listed bans = %v, want %v", got, want)
	}
}

func TestPutBanMergesActiveEntities(t *testing.T) {
	for _, tagged := range []bool{false, true} {
		t.Run(fmt.Sprintf("cluster_tags=%t", tagged), func(t *testing.T) { testPutBanMergesActiveEntities(t, tagged) })
	}
}

func testPutBanMergesActiveEntities(t *testing.T, tagged bool) {
	ctx := t.Context()
	s, mr := newTestStore(t, redis.WithClusterHashTags(tagged))
	now := time.Unix(1_800_000_000, 0)
	const host = "example.com"
	device := func(digest string, ttl time.Duration) opentivec.Identifier {
		return opentivec.Identifier{Kind: opentivec.KindDevice, Digest: digest, TTLMs: ttl.Milliseconds()}
	}
	put := func(tenant string, ids ...opentivec.Identifier) string {
		t.Helper()
		entity, err := s.PutBan(ctx, opentivec.Ban{Host: host, Tenant: tenant}, ids, now)
		if err != nil {
			t.Fatal(err)
		}
		return entity
	}
	advance := func(d time.Duration) {
		now = now.Add(d)
		mr.FastForward(d)
	}

	first := put("north", device("a", 10*time.Minute))
	second := put("south", device("b", time.Hour))
	third := put("", device("c", time.Hour), device("d", time.Hour))
	if got := put("north", device("a", time.Minute), device("b", time.Minute), device("c", time.Minute), device("b", time.Minute)); got != first {
		t.Fatalf("merge returned %q, want the first entity %q", got, first)
	}
	checkBans(t, s, host, map[string][]string{first: {"a", "b", "c"}, third: {"d"}}, now)
	if err := s.LiftEntity(ctx, opentivec.SiteScope(host), second, now); err != nil {
		t.Fatal(err)
	}

	advance(30 * time.Minute)
	for digest, want := range map[string]time.Duration{"a": 0, "b": 30 * time.Minute, "c": 30 * time.Minute, "d": 30 * time.Minute} {
		hits, _, err := s.LookupBans(ctx, host, "", []opentivec.Identifier{device(digest, 0)}, now)
		var left time.Duration
		if len(hits) > 0 {
			left = hits[0].Left
		}
		if err != nil || left != want {
			t.Errorf("%s: %v left, err=%v, want %v", digest, left, err, want)
		}
	}

	if err := s.LiftEntity(ctx, opentivec.SiteScope(host), first, now); err != nil {
		t.Fatal(err)
	}
	checkBans(t, s, host, map[string][]string{third: {"d"}}, now)
	if flagged, err := s.Flagged(ctx, host, "south", device("b", 0), now); err != nil || flagged {
		t.Errorf("lift kept the history of an absorbed entity: flagged=%t err=%v", flagged, err)
	}
}

func TestInheritBanMovesBannedTarget(t *testing.T) {
	for _, tagged := range []bool{false, true} {
		t.Run(fmt.Sprintf("cluster_tags=%t", tagged), func(t *testing.T) { testInheritBanMovesBannedTarget(t, tagged) })
	}
}

func testInheritBanMovesBannedTarget(t *testing.T, tagged bool) {
	ctx := t.Context()
	s, mr := newTestStore(t, redis.WithClusterHashTags(tagged))
	now := time.Unix(1_800_000_000, 0)
	const host = "example.com"
	put := func(tenant, digest string, ttl time.Duration) (string, opentivec.Identifier) {
		t.Helper()
		id := opentivec.Identifier{Kind: opentivec.KindDevice, Digest: digest, TTLMs: ttl.Milliseconds()}
		entity, err := s.PutBan(ctx, opentivec.Ban{Host: host, Tenant: tenant}, []opentivec.Identifier{id}, now)
		if err != nil {
			t.Fatal(err)
		}
		return entity, id
	}
	entity, from := put("north", "from", 10*time.Minute)
	_, to := put("south", "to", time.Hour)
	for range 2 {
		if err := s.InheritBan(ctx, host, "", from, to, now); err != nil {
			t.Fatal(err)
		}
		checkBans(t, s, host, map[string][]string{entity: {"from", "to"}}, now)
	}

	now = now.Add(30 * time.Minute)
	mr.FastForward(30 * time.Minute)
	hits, _, err := s.LookupBans(ctx, host, "", []opentivec.Identifier{to}, now)
	if err != nil || len(hits) != 1 || hits[0].Entity != entity || hits[0].Left != 30*time.Minute {
		t.Errorf("inheriting a shorter ban left %+v, err=%v, want 30m", hits, err)
	}
	if err := s.LiftEntity(ctx, opentivec.SiteScope(host), entity, now); err != nil {
		t.Fatal(err)
	}
	checkBans(t, s, host, map[string][]string{}, now)
	if flagged, err := s.Flagged(ctx, host, "south", to, now); err != nil || flagged {
		t.Errorf("lift kept the history of an absorbed entity: flagged=%t err=%v", flagged, err)
	}
}

func TestPutBanMergesDuplicateIdentifiers(t *testing.T) {
	ctx := t.Context()
	const host = "example.com"
	device := func(digest string, ttl time.Duration) opentivec.Identifier {
		return opentivec.Identifier{Kind: opentivec.KindDevice, Digest: digest, TTLMs: ttl.Milliseconds()}
	}
	for _, tagged := range []bool{false, true} {
		for _, existing := range []bool{false, true} {
			t.Run(fmt.Sprintf("cluster_tags=%t/existing=%t", tagged, existing), func(t *testing.T) {
				s, mr := newTestStore(t, redis.WithClusterHashTags(tagged))
				now := time.Unix(1_800_000_000, 0)
				put := func(ids ...opentivec.Identifier) string {
					t.Helper()
					entity, err := s.PutBan(ctx, opentivec.Ban{Host: host}, ids, now)
					if err != nil {
						t.Fatal(err)
					}
					return entity
				}
				advance := func(d time.Duration) {
					now = now.Add(d)
					mr.FastForward(d)
				}
				if existing {
					put(device("d", 10*time.Minute))
				}
				entity := put(device("d", time.Hour), device("d", time.Minute))
				advance(time.Hour - time.Second)
				checkBans(t, s, host, map[string][]string{entity: {"d"}}, now)
				advance(time.Second)
				checkBans(t, s, host, map[string][]string{}, now)
			})
		}
	}
}

func TestListBansOmitsEntityWithoutBannedIdentifiers(t *testing.T) {
	ctx := t.Context()
	const host = "example.com"
	device := func(digest string, ttl time.Duration) opentivec.Identifier {
		return opentivec.Identifier{Kind: opentivec.KindDevice, Digest: digest, TTLMs: ttl.Milliseconds()}
	}
	for _, tagged := range []bool{false, true} {
		t.Run(fmt.Sprintf("cluster_tags=%t", tagged), func(t *testing.T) {
			s, mr := newTestStore(t, redis.WithClusterHashTags(tagged))
			now := time.Unix(1_800_000_000, 0)
			put := func(ids ...opentivec.Identifier) string {
				t.Helper()
				entity, err := s.PutBan(ctx, opentivec.Ban{Host: host}, ids, now)
				if err != nil {
					t.Fatal(err)
				}
				return entity
			}
			left := put(device("c", time.Hour), device("d", 10*time.Minute))
			joined := put(device("a", 10*time.Minute))
			put(device("a", 10*time.Minute), device("c", time.Minute))
			checkBans(t, s, host, map[string][]string{joined: {"a", "c"}, left: {"d"}}, now)

			now = now.Add(30 * time.Minute)
			mr.FastForward(30 * time.Minute)
			recs, err := s.ListBans(ctx, opentivec.SiteScope(host), now)
			if err != nil || len(recs) != 1 || recs[0].ID != joined {
				t.Errorf("listed bans = %+v, err=%v, want only %s", recs, err, joined)
			}
		})
	}
}

// beforeWatch runs action once, after a caller has read its snapshot and before it watches
// the first key.
type beforeWatch struct {
	once   sync.Once
	action func()
}

func (h *beforeWatch) DialHook(next goredis.DialHook) goredis.DialHook { return next }
func (h *beforeWatch) ProcessHook(next goredis.ProcessHook) goredis.ProcessHook {
	return func(ctx context.Context, cmd goredis.Cmder) error {
		if cmd.Name() == "watch" {
			h.once.Do(h.action)
		}
		return next(ctx, cmd)
	}
}
func (h *beforeWatch) ProcessPipelineHook(next goredis.ProcessPipelineHook) goredis.ProcessPipelineHook {
	return next
}

func TestListBansOmitsReassignedIdentifiers(t *testing.T) {
	ctx := t.Context()
	const host = "example.com"
	device := func(digest string, ttl time.Duration) opentivec.Identifier {
		return opentivec.Identifier{Kind: opentivec.KindDevice, Digest: digest, TTLMs: ttl.Milliseconds()}
	}
	for _, tagged := range []bool{false, true} {
		t.Run(fmt.Sprintf("cluster_tags=%t", tagged), func(t *testing.T) {
			s, mr := newTestStore(t, redis.WithClusterHashTags(tagged))
			now := time.Unix(1_800_000_000, 0)
			put := func(ids ...opentivec.Identifier) string {
				t.Helper()
				entity, err := s.PutBan(ctx, opentivec.Ban{Host: host}, ids, now)
				if err != nil {
					t.Fatal(err)
				}
				return entity
			}
			first := put(device("a", time.Hour), device("b", 10*time.Minute))
			now = now.Add(20 * time.Minute)
			mr.FastForward(20 * time.Minute)
			second := put(device("b", time.Hour))
			checkBans(t, s, host, map[string][]string{first: {"a"}, second: {"b"}}, now)
		})
	}
}

func TestMoveRejectsStaleSnapshot(t *testing.T) {
	for _, tagged := range []bool{false, true} {
		for _, inherit := range []bool{false, true} {
			for _, concurrent := range []string{"move", "extend"} {
				// The other caller runs right after the entity of b is read or right before the commit.
				for _, late := range []bool{false, true} {
					name := fmt.Sprintf("cluster_tags=%t/inherit=%t/%s/late=%t", tagged, inherit, concurrent, late)
					t.Run(name, func(t *testing.T) { testStaleMove(t, tagged, inherit, concurrent == "move", late) })
				}
			}
		}
	}
}

func testStaleMove(t *testing.T, tagged, inherit, move, late bool) {
	ctx := t.Context()
	opt := redis.WithClusterHashTags(tagged)
	s, mr := newTestStore(t, opt)
	now := time.Unix(1_800_000_000, 0)
	const host = "example.com"
	device := func(digest string, ttl time.Duration) opentivec.Identifier {
		return opentivec.Identifier{Kind: opentivec.KindDevice, Digest: digest, TTLMs: ttl.Milliseconds()}
	}
	put := func(tenant string, ids ...opentivec.Identifier) string {
		t.Helper()
		entity, err := s.PutBan(ctx, opentivec.Ban{Host: host, Tenant: tenant}, ids, now)
		if err != nil {
			t.Fatal(err)
		}
		return entity
	}
	first := put("north", device("a", 10*time.Minute))
	second := put("north", device("b", 10*time.Minute))
	third := put("north", device("c", 10*time.Minute))

	action := func() {
		if move {
			put("south", device("c", time.Minute), device("b", time.Hour))
		} else {
			put("south", device("b", time.Hour))
		}
	}
	client := goredis.NewClient(&goredis.Options{Addr: mr.Addr()})
	t.Cleanup(func() { _ = client.Close() })
	stale := redis.New(client, opt)
	if late {
		client.AddHook(&beforeWatch{action: action})
	} else {
		reads := 0
		stale = redis.New(interleavedRead{client, func() {
			if reads++; reads == 2 {
				action()
			}
		}}, opt)
	}
	run := func(s *redis.Store) error {
		if inherit {
			return s.InheritBan(ctx, host, "", device("a", 0), device("b", 0), now)
		}
		_, err := s.PutBan(ctx, opentivec.Ban{Host: host, Tenant: "north"}, []opentivec.Identifier{device("a", time.Minute), device("b", time.Minute)}, now)
		return err
	}

	if err := run(stale); !errors.Is(err, goredis.TxFailedErr) {
		t.Fatalf("stale snapshot: err=%v, want %v", err, goredis.TxFailedErr)
	}
	want := map[string][]string{first: {"a"}, second: {"b"}, third: {"c"}}
	if move {
		want = map[string][]string{first: {"a"}, third: {"b", "c"}}
	}
	checkBans(t, s, host, want, now)

	if err := run(s); err != nil {
		t.Fatal(err)
	}
	want = map[string][]string{first: {"a", "b"}, third: {"c"}}
	checkBans(t, s, host, want, now)

	now = now.Add(30 * time.Minute)
	mr.FastForward(30 * time.Minute)
	hits, _, err := s.LookupBans(ctx, host, "", []opentivec.Identifier{device("b", 0)}, now)
	if err != nil || len(hits) != 1 || hits[0].Entity != first || hits[0].Left != 30*time.Minute {
		t.Errorf("extended ban = %+v, err=%v, want 30m left in %s", hits, err, first)
	}
	if err := s.LiftEntity(ctx, opentivec.SiteScope(host), first, now); err != nil {
		t.Fatal(err)
	}
	if flagged, err := s.Flagged(ctx, host, "south", device("b", 0), now); err != nil || flagged {
		t.Errorf("lift kept the history of a concurrent owner: flagged=%t err=%v", flagged, err)
	}
}

// Interleave a second store's write between the reads of a pointer and of its entity.
type interleavedPTTL struct {
	goredis.UniversalClient
	afterRead func()
}

func (c interleavedPTTL) PTTL(ctx context.Context, key string) *goredis.DurationCmd {
	ttl := c.UniversalClient.PTTL(ctx, key)
	c.afterRead()
	return ttl
}

// The banned identifier moves to another entity, which drops its own, right after its pointer is read.
func TestInheritBanNoticesMovedSource(t *testing.T) {
	const host = "example.com"
	device := func(digest string, ttl time.Duration) opentivec.Identifier {
		return opentivec.Identifier{Kind: opentivec.KindDevice, Digest: digest, TTLMs: ttl.Milliseconds()}
	}
	for _, tagged := range []bool{false, true} {
		t.Run(fmt.Sprintf("cluster_tags=%t", tagged), func(t *testing.T) {
			ctx := t.Context()
			opt := redis.WithClusterHashTags(tagged)
			s, mr := newTestStore(t, opt)
			now := time.Unix(1_800_000_000, 0)
			put := func(id opentivec.Identifier) string {
				t.Helper()
				entity, err := s.PutBan(ctx, opentivec.Ban{Host: host}, []opentivec.Identifier{id}, now)
				if err != nil {
					t.Fatal(err)
				}
				return entity
			}
			put(device("a", time.Hour))
			second := put(device("b", time.Hour))

			client := goredis.NewClient(&goredis.Options{Addr: mr.Addr()})
			t.Cleanup(func() { _ = client.Close() })
			stale := redis.New(interleavedPTTL{client, func() {
				if err := s.InheritBan(ctx, host, "", device("b", 0), device("a", 0), now); err != nil {
					t.Error(err)
				}
			}}, opt)
			if err := stale.InheritBan(ctx, host, "", device("a", 0), device("c", 0), now); !errors.Is(err, goredis.TxFailedErr) {
				t.Fatalf("moved source: err=%v, want %v", err, goredis.TxFailedErr)
			}
			if err := s.InheritBan(ctx, host, "", device("a", 0), device("c", 0), now); err != nil {
				t.Fatal(err)
			}
			checkBans(t, s, host, map[string][]string{second: {"a", "b", "c"}}, now)
		})
	}
}

func TestRejectedMoveLeavesEntityUnchanged(t *testing.T) {
	for _, tagged := range []bool{false, true} {
		for _, inherit := range []bool{false, true} {
			t.Run(fmt.Sprintf("cluster_tags=%t/inherit=%t", tagged, inherit), func(t *testing.T) { testRejectedMove(t, tagged, inherit) })
		}
	}
}

func testRejectedMove(t *testing.T, tagged, inherit bool) {
	ctx := t.Context()
	opt := redis.WithClusterHashTags(tagged)
	s, mr := newTestStore(t, opt)
	now := time.Unix(1_800_000_000, 0)
	const host = "example.com"
	subject := func(digest string, ttl time.Duration) opentivec.Identifier {
		return opentivec.Identifier{Kind: opentivec.KindSubject, Digest: digest, TTLMs: ttl.Milliseconds()}
	}
	put := func(s *redis.Store, tenant string, ids ...opentivec.Identifier) (string, error) {
		return s.PutBan(ctx, opentivec.Ban{Host: host, Tenant: tenant, Reason: tenant}, ids, now)
	}
	mustPut := func(tenant string, ids ...opentivec.Identifier) string {
		t.Helper()
		entity, err := put(s, tenant, ids...)
		if err != nil {
			t.Fatal(err)
		}
		return entity
	}
	first := mustPut("north", subject("a", time.Hour))
	mustPut("south", subject("b", 2*time.Hour))
	third := mustPut("east", subject("c", 10*time.Minute))
	hash := func() map[string]string {
		t.Helper()
		fields := make(map[string]string)
		keys, err := mr.HKeys(s.EntityKey(first))
		if err != nil {
			t.Fatal(err)
		}
		for _, field := range keys {
			fields[field] = mr.HGet(s.EntityKey(first), field)
		}
		return fields
	}
	before, beforeTTL := hash(), mr.TTL(s.EntityKey(first))

	client := goredis.NewClient(&goredis.Options{Addr: mr.Addr()})
	t.Cleanup(func() { _ = client.Close() })
	client.AddHook(&beforeWatch{action: func() { mustPut("east", subject("c", time.Minute), subject("b", time.Minute)) }})
	move := func(s *redis.Store) error {
		if inherit {
			return s.InheritBan(ctx, host, "", subject("a", 0), subject("b", 0), now)
		}
		_, err := put(s, "west", subject("a", time.Minute), subject("b", time.Minute))
		return err
	}
	if err := move(redis.New(client, opt)); !errors.Is(err, goredis.TxFailedErr) {
		t.Fatalf("stale move: err=%v, want %v", err, goredis.TxFailedErr)
	}
	if after, ttl := hash(), mr.TTL(s.EntityKey(first)); !reflect.DeepEqual(after, before) || ttl != beforeTTL {
		t.Errorf("rejected move left %v (%v), want %v (%v)", after, ttl, before, beforeTTL)
	}
	if err := s.LiftEntity(ctx, opentivec.SiteScope(host), third, now); err != nil {
		t.Fatal(err)
	}
	checkBans(t, s, host, map[string][]string{first: {"a"}}, now)

	// b is free again, so a new attempt adds it like any other new member.
	if _, err := put(s, "north", subject("a", time.Minute), subject("b", time.Minute)); err != nil {
		t.Fatal(err)
	}
	checkBans(t, s, host, map[string][]string{first: {"a", "b"}}, now)
	if count, err := mr.Get(s.HistoryKey(opentivec.Owner(host, "north"), subject("b", 0))); err != nil || count != "1" {
		t.Errorf("history of the new member = %q, err=%v, want 1", count, err)
	}
}

func TestLiftAfterRejectedMoveKeepsUnrelatedHistory(t *testing.T) {
	for _, tagged := range []bool{false, true} {
		t.Run(fmt.Sprintf("cluster_tags=%t", tagged), func(t *testing.T) {
			ctx := t.Context()
			opt := redis.WithClusterHashTags(tagged)
			s, mr := newTestStore(t, opt)
			now := time.Unix(1_800_000_000, 0)
			const host = "example.com"
			device := func(digest string, ttl time.Duration) opentivec.Identifier {
				return opentivec.Identifier{Kind: opentivec.KindDevice, Digest: digest, TTLMs: ttl.Milliseconds()}
			}
			put := func(s *redis.Store, tenant string, ids ...opentivec.Identifier) (string, error) {
				return s.PutBan(ctx, opentivec.Ban{Host: host, Tenant: tenant}, ids, now)
			}
			first, err := put(s, "north", device("a", time.Hour))
			if err != nil {
				t.Fatal(err)
			}
			for tenant, digest := range map[string]string{"south": "b", "east": "c"} {
				if _, err := put(s, tenant, device(digest, 10*time.Minute)); err != nil {
					t.Fatal(err)
				}
			}
			client := goredis.NewClient(&goredis.Options{Addr: mr.Addr()})
			t.Cleanup(func() { _ = client.Close() })
			client.AddHook(&beforeWatch{action: func() {
				if _, err := put(s, "east", device("c", time.Minute), device("b", time.Minute)); err != nil {
					t.Error(err)
				}
			}})
			if _, err := put(redis.New(client, opt), "north", device("a", time.Minute), device("b", time.Minute)); !errors.Is(err, goredis.TxFailedErr) {
				t.Fatalf("stale move: err=%v, want %v", err, goredis.TxFailedErr)
			}

			now = now.Add(15 * time.Minute)
			mr.FastForward(15 * time.Minute)
			checkBans(t, s, host, map[string][]string{first: {"a"}}, now)
			if err := s.LiftEntity(ctx, opentivec.SiteScope(host), first, now); err != nil {
				t.Fatal(err)
			}
			if flagged, err := s.Flagged(ctx, host, "south", device("b", 0), now); err != nil || !flagged {
				t.Errorf("lift cleared the history of an identifier that never joined: flagged=%t err=%v", flagged, err)
			}
			if _, released, err := s.LookupBans(ctx, host, "", []opentivec.Identifier{device("b", 0)}, now); err != nil || released != 0 {
				t.Errorf("lift released an identifier that never joined: released=%d err=%v", released, err)
			}
		})
	}
}

// The other caller bans b for longer than the snapshot says but for less than the move does.
func TestMoveRejectsShorterConcurrentExtension(t *testing.T) {
	for _, tagged := range []bool{false, true} {
		for _, inherit := range []bool{false, true} {
			t.Run(fmt.Sprintf("cluster_tags=%t/inherit=%t", tagged, inherit), func(t *testing.T) {
				ctx := t.Context()
				opt := redis.WithClusterHashTags(tagged)
				s, mr := newTestStore(t, opt)
				now := time.Unix(1_800_000_000, 0)
				const host = "example.com"
				device := func(digest string, ttl time.Duration) opentivec.Identifier {
					return opentivec.Identifier{Kind: opentivec.KindDevice, Digest: digest, TTLMs: ttl.Milliseconds()}
				}
				put := func(s *redis.Store, tenant string, ids ...opentivec.Identifier) string {
					t.Helper()
					entity, err := s.PutBan(ctx, opentivec.Ban{Host: host, Tenant: tenant}, ids, now)
					if err != nil {
						t.Fatal(err)
					}
					return entity
				}
				first := put(s, "north", device("a", 2*time.Hour))
				put(s, "north", device("b", 10*time.Minute))
				south := opentivec.Owner(host, "south")
				if err := s.Link(ctx, south, device("b", 0), device("peer", 0), time.Hour, false, now); err != nil {
					t.Fatal(err)
				}
				client := goredis.NewClient(&goredis.Options{Addr: mr.Addr()})
				t.Cleanup(func() { _ = client.Close() })
				client.AddHook(&beforeWatch{action: func() { put(s, "south", device("b", time.Hour)) }})
				move := func(s *redis.Store) error {
					if inherit {
						return s.InheritBan(ctx, host, "", device("a", 0), device("b", 0), now)
					}
					_, err := s.PutBan(ctx, opentivec.Ban{Host: host, Tenant: "north"}, []opentivec.Identifier{device("a", time.Minute), device("b", 2*time.Hour)}, now)
					return err
				}
				if err := move(redis.New(client, opt)); !errors.Is(err, goredis.TxFailedErr) {
					t.Fatalf("stale move: err=%v, want %v", err, goredis.TxFailedErr)
				}
				if err := move(s); err != nil {
					t.Fatal(err)
				}
				checkBans(t, s, host, map[string][]string{first: {"a", "b"}}, now)
				if err := s.LiftEntity(ctx, opentivec.SiteScope(host), first, now); err != nil {
					t.Fatal(err)
				}
				linked, err := s.Linked(ctx, south, []opentivec.Identifier{device("b", 0)}, map[string][]string{opentivec.KindDevice: {opentivec.KindDevice}}, now)
				if err != nil || len(linked) != 0 {
					t.Errorf("lift kept the links of a concurrent owner: %+v, err=%v", linked, err)
				}
			})
		}
	}
}

// The other caller extends the entity being updated, through an identifier that is not replaced.
func TestStaleUpdateKeepsConcurrentExtension(t *testing.T) {
	const host = "example.com"
	device := func(digest string, ttl time.Duration) opentivec.Identifier {
		return opentivec.Identifier{Kind: opentivec.KindDevice, Digest: digest, TTLMs: ttl.Milliseconds()}
	}
	put := func(s *redis.Store, now time.Time, reason string, ids ...opentivec.Identifier) error {
		_, err := s.PutBan(t.Context(), opentivec.Ban{Host: host, Reason: reason}, ids, now)
		return err
	}
	updates := map[string]func(s *redis.Store, now time.Time) error{
		"extend": func(s *redis.Store, now time.Time) error {
			return put(s, now, "", device("x", 30*time.Minute))
		},
		"inherit": func(s *redis.Store, now time.Time) error {
			return s.InheritBan(t.Context(), host, "", device("a", 0), device("b", 0), now)
		},
		"move": func(s *redis.Store, now time.Time) error {
			return put(s, now, "", device("x", time.Minute), device("c", time.Minute))
		},
	}
	for _, tagged := range []bool{false, true} {
		for name, update := range updates {
			t.Run(fmt.Sprintf("cluster_tags=%t/%s", tagged, name), func(t *testing.T) {
				opt := redis.WithClusterHashTags(tagged)
				s, mr := newTestStore(t, opt)
				now := time.Unix(1_800_000_000, 0)
				mustPut := func(reason string, ids ...opentivec.Identifier) {
					t.Helper()
					if err := put(s, now, reason, ids...); err != nil {
						t.Fatal(err)
					}
				}
				mustPut("first", device("a", 10*time.Minute), device("x", 10*time.Minute))
				mustPut("second", device("b", time.Hour))
				mustPut("third", device("c", 3*time.Hour))
				mustPut("fourth", device("d", 10*time.Minute))

				client := goredis.NewClient(&goredis.Options{Addr: mr.Addr()})
				t.Cleanup(func() { _ = client.Close() })
				// If the stale move got past the entity, moving c away would make it undo its update.
				client.AddHook(&pointerWatch{
					beforeWatch: beforeWatch{action: func() { mustPut("", device("d", time.Minute), device("c", time.Minute)) }},
					first:       func() { mustPut("extended", device("a", 2*time.Hour)) },
				})
				if err := update(redis.New(client, opt), now); !errors.Is(err, goredis.TxFailedErr) {
					t.Errorf("stale update: err=%v, want %v", err, goredis.TxFailedErr)
				}

				later := now.Add(90 * time.Minute)
				mr.FastForward(90 * time.Minute)
				hits, _, err := s.LookupBans(t.Context(), host, "", []opentivec.Identifier{device("a", 0)}, later)
				if err != nil || len(hits) != 1 || hits[0].Left != 30*time.Minute {
					t.Fatalf("extended ban = %+v, err=%v, want 30m left", hits, err)
				}
				recs, err := s.ListBans(t.Context(), opentivec.SiteScope(host), later)
				if err != nil {
					t.Fatal(err)
				}
				i := slices.IndexFunc(recs, func(rec opentivec.BanRecord) bool { return rec.ID == hits[0].Entity })
				if i < 0 || recs[i].Reason != "extended" {
					t.Errorf("listed bans = %+v, want the extended one", recs)
				}
			})
		}
	}
}

// Extending an entity does not change what lifting it removes.
func TestLiftIgnoresConcurrentExtension(t *testing.T) {
	for _, tagged := range []bool{false, true} {
		t.Run(fmt.Sprintf("cluster_tags=%t", tagged), func(t *testing.T) {
			ctx := t.Context()
			opt := redis.WithClusterHashTags(tagged)
			s, mr := newTestStore(t, opt)
			now := time.Unix(1_800_000_000, 0)
			ban := opentivec.Ban{Host: "example.com"}
			id := opentivec.Identifier{Kind: opentivec.KindDevice, Digest: "a", TTLMs: time.Minute.Milliseconds()}
			entity, err := s.PutBan(ctx, ban, []opentivec.Identifier{id}, now)
			if err != nil {
				t.Fatal(err)
			}
			client := goredis.NewClient(&goredis.Options{Addr: mr.Addr()})
			t.Cleanup(func() { _ = client.Close() })
			client.AddHook(&beforeWatch{action: func() {
				id.TTLMs = time.Hour.Milliseconds()
				if _, err := s.PutBan(ctx, ban, []opentivec.Identifier{id}, now); err != nil {
					t.Error(err)
				}
			}})
			if err := redis.New(client, opt).LiftEntity(ctx, ban.Scope(), entity, now); err != nil {
				t.Fatal(err)
			}
			checkBans(t, s, ban.Host, map[string][]string{}, now)
			if hits, _, err := s.LookupBans(ctx, ban.Host, "", []opentivec.Identifier{id}, now); err != nil || len(hits) != 0 {
				t.Errorf("lifted ban still hits: %+v, err=%v", hits, err)
			}
		})
	}
}

// pointerWatch runs action once, after an entity is written and before its pointers are. It
// runs first, if set, before the entity is watched.
type pointerWatch struct {
	beforeWatch
	first   func()
	watches int
}

func (h *pointerWatch) ProcessHook(next goredis.ProcessHook) goredis.ProcessHook {
	return func(ctx context.Context, cmd goredis.Cmder) error {
		if cmd.Name() == "watch" {
			h.watches++
			if h.watches == 1 && h.first != nil {
				h.first()
			}
			if h.watches == 2 {
				h.action()
			}
		}
		return next(ctx, cmd)
	}
}

func TestPendingUpdateHoldsOffOtherCallers(t *testing.T) {
	for _, action := range []string{"extend", "lift"} {
		for _, rejected := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/rejected=%t", action, rejected), func(t *testing.T) {
				ctx := t.Context()
				opts := []redis.Option{redis.WithClusterHashTags(true), redis.WithTimeout(10 * time.Second)}
				s, mr := newTestStore(t, opts...)
				now := time.Unix(1_800_000_000, 0)
				const host = "example.com"
				device := func(digest string, ttl time.Duration) opentivec.Identifier {
					return opentivec.Identifier{Kind: opentivec.KindDevice, Digest: digest, TTLMs: ttl.Milliseconds()}
				}
				put := func(s *redis.Store, ids ...opentivec.Identifier) (string, error) {
					return s.PutBan(ctx, opentivec.Ban{Host: host}, ids, now)
				}
				entities := make(map[string]string)
				for _, digest := range []string{"a", "b", "c"} {
					entity, err := put(s, device(digest, time.Hour))
					if err != nil {
						t.Fatal(err)
					}
					entities[digest] = entity
				}
				first := entities["a"]

				// The other caller has read the unsettled entity by the time the move goes on.
				done, read := make(chan error, 1), make(chan struct{})
				reader := goredis.NewClient(&goredis.Options{Addr: mr.Addr()})
				client := goredis.NewClient(&goredis.Options{Addr: mr.Addr()})
				t.Cleanup(func() { _, _ = reader.Close(), client.Close() })
				var once sync.Once
				other := redis.New(interleavedRead{reader, func() { once.Do(func() { close(read) }) }}, opts...)
				client.AddHook(&pointerWatch{beforeWatch: beforeWatch{action: func() {
					go func() {
						if action == "lift" {
							done <- other.LiftEntity(ctx, opentivec.SiteScope(host), first, now)
							return
						}
						_, err := put(other, device("a", 2*time.Hour))
						done <- err
					}()
					<-read
					select {
					case err := <-done:
						t.Errorf("the other caller did not wait: err=%v", err)
						done <- err
					case <-time.After(20 * time.Millisecond):
					}
					if rejected {
						if _, err := put(s, device("c", time.Minute), device("b", time.Minute)); err != nil {
							t.Error(err)
						}
					}
				}}})
				_, err := put(redis.New(client, opts...), device("a", time.Minute), device("b", time.Minute))
				if rejected != errors.Is(err, goredis.TxFailedErr) || (!rejected && err != nil) {
					t.Fatalf("move: err=%v, rejected=%t", err, rejected)
				}
				// An extension based on an undone update is stale. A lift goes on with the remaining members.
				err = <-done
				if stale := action == "extend" && rejected; stale != errors.Is(err, goredis.TxFailedErr) || (!stale && err != nil) {
					t.Fatalf("other caller: err=%v, want stale=%t", err, stale)
				}

				want := map[string][]string{first: {"a", "b"}, entities["c"]: {"c"}}
				if rejected {
					want = map[string][]string{first: {"a"}, entities["c"]: {"b", "c"}}
				}
				if action == "lift" {
					delete(want, first)
				}
				checkBans(t, s, host, want, now)
			})
		}
	}
}

func TestConcurrentMovesKeepOneEntityPerIdentifier(t *testing.T) {
	for _, tagged := range []bool{false, true} {
		t.Run(fmt.Sprintf("cluster_tags=%t", tagged), func(t *testing.T) { testConcurrentMoves(t, tagged) })
	}
}

func testConcurrentMoves(t *testing.T, tagged bool) {
	ctx := t.Context()
	s, _ := newTestStore(t, redis.WithTimeout(10*time.Second), redis.WithClusterHashTags(tagged))
	now := time.Unix(1_800_000_000, 0)
	const host = "example.com"
	ids := make([]opentivec.Identifier, 6)
	for i := range ids {
		ids[i] = opentivec.Identifier{Kind: opentivec.KindDevice, Digest: fmt.Sprint(i), TTLMs: time.Hour.Milliseconds()}
		if _, err := s.PutBan(ctx, opentivec.Ban{Host: host}, ids[i:i+1], now); err != nil {
			t.Fatal(err)
		}
	}
	var wg sync.WaitGroup
	for i := range ids {
		wg.Go(func() {
			a, b := ids[i], ids[(i+1)%len(ids)]
			a.TTLMs, b.TTLMs = 60_000, 60_000
			var err error
			if i%2 == 0 {
				_, err = s.PutBan(ctx, opentivec.Ban{Host: host}, []opentivec.Identifier{a, b}, now)
			} else {
				err = s.InheritBan(ctx, host, "", a, b, now)
			}
			if err != nil && !errors.Is(err, goredis.TxFailedErr) {
				t.Error(err)
			}
		})
	}
	wg.Wait()

	recs, err := s.ListBans(ctx, opentivec.SiteScope(host), now)
	if err != nil {
		t.Fatal(err)
	}
	listed := make(map[string]string)
	for _, rec := range recs {
		for _, id := range rec.Identifiers {
			if other, ok := listed[id.Digest]; ok {
				t.Errorf("%s is listed by %s and %s", id.Digest, other, rec.ID)
			}
			listed[id.Digest] = rec.ID
		}
	}
	for _, id := range ids {
		hits, _, err := s.LookupBans(ctx, host, "", []opentivec.Identifier{id}, now.Add(30*time.Minute))
		if err != nil || len(hits) != 1 || hits[0].Entity != listed[id.Digest] {
			t.Errorf("%s: hits=%+v err=%v, want one in %s", id.Digest, hits, err, listed[id.Digest])
		}
	}
}

func TestConflictedProbationKeepsFingerprintUntilExpiry(t *testing.T) {
	ctx := t.Context()
	s, mr := newTestStore(t)
	t0 := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	expires := t0.Add(opentivec.DefaultDeviceLifetime)
	store := func(tok string, f fingerprint.Features, now time.Time) (int, bool) {
		t.Helper()
		churn, isolated, err := s.StoreFingerprintWithStatus(ctx, "o", "dev", "id", tok, f, "", nil, now)
		if err != nil {
			t.Fatal(err)
		}
		return churn, isolated
	}
	own := makeFeatures("own")
	delete(own, "gl")

	store("old", makeFeatures("base"), t0)
	if err := s.MarkRecovered(ctx, "o", "dev", "tok", t0, expires); err != nil {
		t.Fatal(err)
	}
	store("tok", own, t0)
	if _, err := s.CheckTwin(ctx, "o", "dev", "old", t0.Add(-time.Hour), t0); err != nil {
		t.Fatal(err)
	}

	mr.FastForward(expires.Sub(t0))
	risk, err := s.DeviceRisk(ctx, "o", "dev", "tok", expires)
	if want := slices.Sorted(maps.Keys(own)); err != nil || !slices.Equal(risk.Features, want) {
		t.Errorf("features = %v, %v; want the credential's own %v", risk.Features, err, want)
	}
	if churn, isolated := store("tok", own, expires); churn != 0 || !isolated {
		t.Errorf("unchanged fingerprint: churn=%d isolated=%v, want 0 and true", churn, isolated)
	}
	mr.FastForward(time.Second)
	for _, key := range mr.Keys() {
		if strings.Contains(key, "tok") {
			t.Errorf("%s outlived the credential", key)
		}
	}
}

func TestProbationFingerprintSurvivesLastMillisecond(t *testing.T) {
	ctx := t.Context()
	s, _ := newTestStore(t)
	t0 := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	expires := t0.Add(time.Hour)
	now := expires.Add(time.Second - 500*time.Microsecond)
	own := makeFeatures("own")
	delete(own, "gl")

	if _, _, err := s.StoreFingerprintWithStatus(ctx, "o", "dev", "id", "old", makeFeatures("base"), "", nil, t0); err != nil {
		t.Fatal(err)
	}
	if err := s.MarkRecovered(ctx, "o", "dev", "tok", t0, expires); err != nil {
		t.Fatal(err)
	}
	if _, isolated, err := s.StoreFingerprintWithStatus(ctx, "o", "dev", "id", "tok", own, "", nil, now); err != nil || !isolated {
		t.Fatalf("isolated=%v err=%v, want an active probation", isolated, err)
	}
	risk, err := s.DeviceRisk(ctx, "o", "dev", "tok", now)
	if want := slices.Sorted(maps.Keys(own)); err != nil || !slices.Equal(risk.Features, want) {
		t.Errorf("features = %v, %v; want the credential's own %v", risk.Features, err, want)
	}
}

func TestSiteAndTenantStateIsSeparate(t *testing.T) {
	for _, tags := range []bool{false, true} {
		t.Run(fmt.Sprintf("cluster_tags=%t", tags), func(t *testing.T) {
			s, _ := newTestStore(t, redis.WithClusterHashTags(tags))
			ctx := t.Context()
			now := time.Unix(1_800_000_000, 0)
			const siteHost, tenantHost, tenant = "t:443", "app.example.com", "443"
			site := opentivec.Ban{Host: siteHost}
			shared := opentivec.Ban{Host: tenantHost, Tenant: tenant, TenantScope: true}
			siteDev := opentivec.Identifier{Kind: opentivec.KindDevice, Digest: "site-device", TTLMs: 60_000}
			tenantDev := opentivec.Identifier{Kind: opentivec.KindDevice, Digest: "tenant-device", TTLMs: 60_000}
			copied := opentivec.Identifier{Kind: opentivec.KindDevice, Digest: "site-copy"}

			siteEntity, err := s.PutBan(ctx, site, []opentivec.Identifier{siteDev}, now)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := s.PutBan(ctx, shared, []opentivec.Identifier{tenantDev}, now); err != nil {
				t.Fatal(err)
			}
			if err := s.InheritBan(ctx, siteHost, "", siteDev, copied, now); err != nil {
				t.Fatal(err)
			}

			check := func(host, tenant string, id opentivec.Identifier, want bool) {
				t.Helper()
				hits, _, err := s.LookupBans(ctx, host, tenant, []opentivec.Identifier{id}, now)
				if err != nil || (len(hits) == 1) != want {
					t.Errorf("LookupBans(%q, %q, %s) = %+v, err=%v, want hit=%t", host, tenant, id.Digest, hits, err, want)
				}
				flagged, err := s.Flagged(ctx, host, tenant, id, now)
				if err != nil || flagged != want {
					t.Errorf("Flagged(%q, %q, %s) = %t, err=%v, want %t", host, tenant, id.Digest, flagged, err, want)
				}
			}
			check(siteHost, "", siteDev, true)
			check(siteHost, "", copied, true)
			check(siteHost, "", tenantDev, false)
			check(tenantHost, tenant, tenantDev, true)
			check(tenantHost, tenant, siteDev, false)
			check(tenantHost, tenant, copied, false)

			for _, ban := range []opentivec.Ban{site, shared} {
				if recs, err := s.ListBans(ctx, ban.Scope(), now); err != nil || len(recs) != 1 || recs[0].Scope != ban.Scope() || recs[0].Host != ban.Host {
					t.Errorf("ListBans(%q) = %+v, err=%v", ban.Scope(), recs, err)
				}
			}

			// A lift on the site leaves its release mark on the site only, also when used as GraceKey.
			if err := s.LiftEntity(ctx, site.Scope(), siteEntity, now); err != nil {
				t.Fatal(err)
			}
			check(siteHost, "", siteDev, false)
			for _, tc := range []struct {
				host, tenant string
				want         int64
			}{{siteHost, "", now.UnixMilli()}, {tenantHost, tenant, 0}} {
				if _, released, err := s.LookupBans(ctx, tc.host, tc.tenant, []opentivec.Identifier{siteDev}, now); err != nil || released != tc.want {
					t.Errorf("LookupBans(%q, %q): released=%d err=%v, want %d", tc.host, tc.tenant, released, err, tc.want)
				}
			}
			tenantEntity, err := s.PutBan(ctx, opentivec.Ban{Host: siteHost, Tenant: "north", TenantScope: true}, []opentivec.Identifier{tenantDev}, now)
			if err != nil {
				t.Fatal(err)
			}
			if err := s.LiftEntity(ctx, opentivec.TenantScope("north"), tenantEntity, now); err != nil {
				t.Fatal(err)
			}
			again := opentivec.Ban{Host: siteHost, Tenant: "north", TenantScope: true, GraceKey: s.ReleaseKey(site.Scope(), tenantDev)}
			if entity, err := s.PutBan(ctx, again, []opentivec.Identifier{tenantDev}, now); err != nil || entity != "" {
				t.Errorf("PutBan with an active grace key: id=%q err=%v, want it suppressed", entity, err)
			}
		})
	}
}

func TestHitReportsStartOfIdentifierBan(t *testing.T) {
	for _, tagged := range []bool{false, true} {
		t.Run(fmt.Sprintf("cluster_tags=%t", tagged), func(t *testing.T) { testHitReportsStartOfIdentifierBan(t, tagged) })
	}
}

func testHitReportsStartOfIdentifierBan(t *testing.T, tagged bool) {
	ctx := t.Context()
	s, mr := newTestStore(t, redis.WithClusterHashTags(tagged))
	start := time.Unix(1_800_000_000, 0)
	now := start
	advance := func(d time.Duration) {
		now = now.Add(d)
		mr.FastForward(d)
	}
	const host = "example.com"
	id := func(kind, digest string, ttl time.Duration) opentivec.Identifier {
		return opentivec.Identifier{Kind: kind, Digest: digest, TTLMs: ttl.Milliseconds()}
	}
	device := id(opentivec.KindDevice, "a", 10*time.Hour)
	ip := id(opentivec.KindIP, "ip", time.Hour)
	put := func(ids ...opentivec.Identifier) {
		t.Helper()
		if _, err := s.PutBan(ctx, opentivec.Ban{Host: host}, ids, now); err != nil {
			t.Fatal(err)
		}
	}
	check := func(created, since time.Duration, ids ...opentivec.Identifier) {
		t.Helper()
		hits, _, err := s.LookupBans(ctx, host, "", ids, now)
		if err != nil || len(hits) != 1 {
			t.Fatalf("hits=%+v err=%v", hits, err)
		}
		if !hits[0].Created.Equal(start.Add(created)) || !hits[0].Since.Equal(start.Add(since)) {
			t.Errorf("created=%v since=%v, want %v and %v", hits[0].Created.Sub(start), hits[0].Since.Sub(start), created, since)
		}
	}

	put(device)
	check(0, 0, device)
	advance(30 * time.Minute)
	put(device, ip)
	check(0, 30*time.Minute, ip)
	check(0, 0, device, ip)

	// Extending an active ban does not restart it.
	advance(30 * time.Minute)
	put(device, ip)
	check(0, 30*time.Minute, ip)

	// A ban that ran out does restart.
	advance(2 * time.Hour)
	put(device, ip)
	check(0, 3*time.Hour, ip)

	// Several identifiers of one kind count from the first of them.
	advance(10 * time.Minute)
	other := id(opentivec.KindIP, "other", time.Hour)
	put(device, other)
	check(0, 3*time.Hour+10*time.Minute, other)
	check(0, 3*time.Hour, other, ip)

	// Moving to another entity continues the ban.
	second := id(opentivec.KindDevice, "b", 10*time.Hour)
	put(second)
	advance(10 * time.Minute)
	put(second, ip)
	check(3*time.Hour+10*time.Minute, 3*time.Hour, ip)

	// An inherited ban starts when it is inherited.
	heir := id(opentivec.KindDevice, "heir", 0)
	for range 2 {
		if err := s.InheritBan(ctx, host, "", second, heir, now); err != nil {
			t.Fatal(err)
		}
		check(3*time.Hour+10*time.Minute, 3*time.Hour+20*time.Minute, heir)
		advance(time.Minute)
	}

	// Identifiers of another kind do not affect the reported kind's start, even at equal strength.
	third := id(opentivec.KindDevice, "c", 10*time.Hour)
	customA := id("custom_a", "a", time.Hour)
	customB := id("custom_b", "b", time.Hour)
	created := now.Sub(start)
	put(third)
	advance(10 * time.Minute)
	put(third, customB)
	advance(10 * time.Minute)
	put(third, customA)
	check(created, created+20*time.Minute, customA, customB)
	check(created, created+10*time.Minute, customB, customA)

	pipeline, err := s.EvalLookupLedgerPipeline(ctx, redis.LedgerPipelineRequest{Host: host, IDs: []opentivec.Identifier{ip}, Now: now})
	if err != nil || len(pipeline.Hits) != 1 || !pipeline.Hits[0].Since.Equal(start.Add(3*time.Hour)) {
		t.Errorf("pipeline hits=%+v err=%v", pipeline.Hits, err)
	}
	pipeline, err = s.EvalLookupLedgerPipeline(ctx, redis.LedgerPipelineRequest{Host: host, IDs: []opentivec.Identifier{customA, customB}, Now: now})
	if err != nil || len(pipeline.Hits) != 1 || pipeline.Hits[0].MatchedKind != customA.Kind || !pipeline.Hits[0].Since.Equal(now) {
		t.Errorf("pipeline hits=%+v err=%v, want the start of %s", pipeline.Hits, err, customA.Kind)
	}
}

func TestHitOfEntityStoredWithoutIdentifierStarts(t *testing.T) {
	ctx := t.Context()
	s, mr := newTestStore(t)
	now := time.Unix(1_800_000_000, 0)
	device := opentivec.Identifier{Kind: opentivec.KindDevice, Digest: "a", TTLMs: time.Hour.Milliseconds()}
	ip := opentivec.Identifier{Kind: opentivec.KindIP, Digest: "ip", TTLMs: time.Hour.Milliseconds()}
	entity, err := s.PutBan(ctx, opentivec.Ban{Host: "example.com"}, []opentivec.Identifier{device}, now)
	if err != nil {
		t.Fatal(err)
	}
	later := now.Add(time.Minute)
	if _, err := s.PutBan(ctx, opentivec.Ban{Host: "example.com"}, []opentivec.Identifier{device, ip}, later); err != nil {
		t.Fatal(err)
	}
	mr.HDel(s.EntityKey(entity), "since")

	for range 2 {
		hits, _, err := s.LookupBans(ctx, "example.com", "", []opentivec.Identifier{ip}, later)
		if err != nil || len(hits) != 1 || !hits[0].Since.Equal(now) {
			t.Fatalf("hits=%+v err=%v, want the start of the entity", hits, err)
		}
		if _, err := s.PutBan(ctx, opentivec.Ban{Host: "example.com"}, []opentivec.Identifier{ip}, later); err != nil {
			t.Fatal(err)
		}
	}
}

func TestLinkMixedTTLAndOutOfOrderMonotonicity(t *testing.T) {
	ctx := t.Context()
	s, mr := newTestStore(t)
	t0 := time.Unix(1_800_000_000, 0).UTC()
	owner := opentivec.Owner("example.com", "")
	asset := opentivec.Identifier{Kind: "asset", Digest: "asset-1", Label: "asset-1"}
	short := opentivec.Identifier{Kind: "short", Digest: "short-1", Label: "short-1"}
	long := opentivec.Identifier{Kind: "long", Digest: "long-1", Label: "long-1"}
	spreads := map[string][]string{"asset": {"short", "long"}}

	// Link short (4m) and long (30m) at t=0.
	if err := s.Link(ctx, owner, asset, short, 4*time.Minute, false, t0); err != nil {
		t.Fatal(err)
	}
	if err := s.Link(ctx, owner, asset, long, 30*time.Minute, false, t0); err != nil {
		t.Fatal(err)
	}
	// Advance to t=2m and renew short (4m -> expires at t=6m). Must not cut long (30m) short.
	mr.FastForward(2 * time.Minute)
	if err := s.Link(ctx, owner, asset, short, 4*time.Minute, false, t0.Add(2*time.Minute)); err != nil {
		t.Fatal(err)
	}

	// Advance to t=6m: short expired, long must remain alive.
	mr.FastForward(4 * time.Minute)
	linked, err := s.Linked(ctx, owner, []opentivec.Identifier{asset}, spreads, t0.Add(6*time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if len(linked) != 1 || linked[0].Kind != "long" || linked[0].Digest != "long-1" {
		t.Fatalf("at t=6m linked = %+v, want only [long:long-1]", linked)
	}

	// Out-of-order write: newer t=7m write completes before delayed t=6m write; expiry stays t=11m.
	if err := s.Link(ctx, owner, asset, short, 4*time.Minute, false, t0.Add(7*time.Minute)); err != nil {
		t.Fatal(err)
	}
	if err := s.Link(ctx, owner, asset, short, 4*time.Minute, false, t0.Add(6*time.Minute)); err != nil {
		t.Fatal(err)
	}
	linked, err = s.Linked(ctx, owner, []opentivec.Identifier{asset}, spreads, t0.Add(10*time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(linked, func(id opentivec.Identifier) bool { return id.Kind == "short" }) {
		t.Fatalf("stale write shortened newer expiry: at t=10m linked = %+v", linked)
	}
	linked, err = s.Linked(ctx, owner, []opentivec.Identifier{asset}, spreads, t0.Add(11*time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if len(linked) != 1 || linked[0].Kind != "long" {
		t.Fatalf("at t=11m linked = %+v, want short expired and long kept", linked)
	}
}

func TestLinkUpgradeCompatibilityWithLegacyObservedScores(t *testing.T) {
	ctx := t.Context()
	s, mr := newTestStore(t)
	t0 := time.Unix(1_800_000_000, 0).UTC()
	owner := opentivec.Owner("example.com", "")
	asset := opentivec.Identifier{Kind: "asset", Digest: "asset-u", Label: "asset-u"}
	legacySub := opentivec.Identifier{Kind: opentivec.KindSubject, Digest: "b", Label: "b"}
	newShort := opentivec.Identifier{Kind: opentivec.KindSession, Digest: "d", Label: "d"}
	newLong := opentivec.Identifier{Kind: opentivec.KindDevice, Digest: "e", Label: "e"}
	spreads := map[string][]string{"asset": {opentivec.KindSubject, opentivec.KindSession, opentivec.KindDevice}}
	edgeKey := s.EdgeKey(owner, asset)

	// 1. Seed a legacy 30m edge (score = observedAt ms, PTTL = 30m).
	if _, err := mr.ZAdd(edgeKey, float64(t0.UnixMilli()), legacySub.Kind+"|"+legacySub.Digest+"|"+legacySub.Label); err != nil {
		t.Fatal(err)
	}
	mr.SetTTL(edgeKey, 30*time.Minute)

	// Advance 1m (PTTL = 29m): new Linked must still read the legacy member.
	mr.FastForward(1 * time.Minute)
	t1 := t0.Add(1 * time.Minute)
	linked, err := s.Linked(ctx, owner, []opentivec.Identifier{asset}, spreads, t1)
	if err != nil {
		t.Fatal(err)
	}
	if len(linked) != 1 || linked[0].Digest != "b" {
		t.Fatalf("legacy read after 1m = %+v, want [subject:b]", linked)
	}

	// 2. First new write (4m) to the same source must migrate legacy member in-place,
	// keep both readable, and preserve the ~29m PTTL instead of cutting it to 4m.
	if err := s.Link(ctx, owner, asset, newShort, 4*time.Minute, false, t1); err != nil {
		t.Fatal(err)
	}
	if ttl := mr.TTL(edgeKey); ttl < 28*time.Minute {
		t.Fatalf("edge key TTL after 4m write = %v, want ~29m preserved", ttl)
	}
	linked, err = s.Linked(ctx, owner, []opentivec.Identifier{asset}, spreads, t1)
	if err != nil {
		t.Fatal(err)
	}
	if len(linked) != 2 {
		t.Fatalf("after first new write linked = %+v, want 2 members [b, d]", linked)
	}
	// Old readers run ZRANGE 0 -1 and must also see both members during rolling upgrade.
	rawMembers, err := mr.ZMembers(edgeKey)
	if err != nil || len(rawMembers) != 2 {
		t.Fatalf("rolling-upgrade old reader ZRANGE = %v err=%v, want 2 members", rawMembers, err)
	}

	// Advance to t=6m: newShort (exp t=5m) expired, migrated legacySub (exp t=30m) remains.
	mr.FastForward(5 * time.Minute)
	t6 := t0.Add(6 * time.Minute)
	linked, err = s.Linked(ctx, owner, []opentivec.Identifier{asset}, spreads, t6)
	if err != nil {
		t.Fatal(err)
	}
	if len(linked) != 1 || linked[0].Digest != "b" {
		t.Fatalf("at t=6m linked = %+v, want only migrated legacy [b]", linked)
	}

	// 3. Writing a longer 60m edge at t=6m extends key PTTL to 60m without over-extending legacySub beyond t=30m.
	if err := s.Link(ctx, owner, asset, newLong, 60*time.Minute, false, t6); err != nil {
		t.Fatal(err)
	}
	mr.FastForward(25 * time.Minute)
	t31 := t0.Add(31 * time.Minute)
	linked, err = s.Linked(ctx, owner, []opentivec.Identifier{asset}, spreads, t31)
	if err != nil {
		t.Fatal(err)
	}
	if len(linked) != 1 || linked[0].Digest != "e" {
		t.Fatalf("at t=31m linked = %+v, want legacy [b] expired and [e] kept", linked)
	}

	// 4. Rolling upgrade: an old node writes a legacy 4m edge and truncates PTTL to 4m;
	// new Linked still sees both, and the next new write self-heals key PTTL for surviving long edge [e].
	if _, err := mr.ZAdd(edgeKey, float64(t31.UnixMilli()), newShort.Kind+"|"+newShort.Digest+"|"+newShort.Label); err != nil {
		t.Fatal(err)
	}
	mr.SetTTL(edgeKey, 4*time.Minute)
	linked, err = s.Linked(ctx, owner, []opentivec.Identifier{asset}, spreads, t31)
	if err != nil {
		t.Fatal(err)
	}
	if len(linked) != 2 {
		t.Fatalf("rolling mixed read = %+v, want [e, d]", linked)
	}
	// Another new 4m write at t=32m heals key PTTL back to ~34m (for [e] expiring at t=66m).
	mr.FastForward(1 * time.Minute)
	t32 := t0.Add(32 * time.Minute)
	extra := opentivec.Identifier{Kind: opentivec.KindSession, Digest: "f", Label: "f"}
	if err := s.Link(ctx, owner, asset, extra, 4*time.Minute, false, t32); err != nil {
		t.Fatal(err)
	}
	if ttl := mr.TTL(edgeKey); ttl < 33*time.Minute {
		t.Fatalf("key TTL after rolling-upgrade self-heal = %v, want >= 33m", ttl)
	}

	// 5. Persistent legacy key (no TTL, PTTL == -1): readable before write and preserved across write.
	assetNoTTL := opentivec.Identifier{Kind: "asset", Digest: "asset-nottl", Label: "asset-nottl"}
	noTTLKey := s.EdgeKey(owner, assetNoTTL)
	if _, err := mr.ZAdd(noTTLKey, float64(t32.UnixMilli()), legacySub.Kind+"|"+legacySub.Digest+"|"+legacySub.Label); err != nil {
		t.Fatal(err)
	}
	linked, err = s.Linked(ctx, owner, []opentivec.Identifier{assetNoTTL}, spreads, t32)
	if err != nil || len(linked) != 1 || linked[0].Digest != "b" {
		t.Fatalf("no-TTL legacy read = %+v err=%v, want [b]", linked, err)
	}
	if err := s.Link(ctx, owner, assetNoTTL, newShort, 4*time.Minute, false, t32); err != nil {
		t.Fatal(err)
	}
	if ttl := mr.TTL(noTTLKey); ttl <= 0 {
		t.Fatalf("no-TTL legacy key after write should gain positive TTL, got %v", ttl)
	}
	linked, err = s.Linked(ctx, owner, []opentivec.Identifier{assetNoTTL}, spreads, t32)
	if err != nil || len(linked) != 2 {
		t.Fatalf("no-TTL legacy after write = %+v err=%v, want 2 members", linked, err)
	}
}

func TestLinkFullCapRollingUpgradeHealsPTTLAndReadsAtomically(t *testing.T) {
	ctx := t.Context()
	s, mr := newTestStore(t)
	t0 := time.Unix(1_800_000_000, 0).UTC()
	owner := opentivec.Owner("example.com", "")
	asset := opentivec.Identifier{Kind: "asset", Digest: "asset-cap", Label: "asset-cap"}
	spreads := map[string][]string{"asset": {opentivec.KindSubject, opentivec.KindSession}}
	edgeKey := s.EdgeKey(owner, asset)

	// Fill to maxEdges (64) with 30m long edges.
	for i := range 64 {
		id := opentivec.Identifier{
			Kind:   opentivec.KindSubject,
			Digest: fmt.Sprintf("long-%02d", i),
			Label:  fmt.Sprintf("long-%02d", i),
		}
		if err := s.Link(ctx, owner, asset, id, 30*time.Minute, false, t0); err != nil {
			t.Fatal(err)
		}
	}

	// Simulate an old node writing a 4m legacy edge at t=1m:
	// old ZADD + ZREMRANGEBYRANK evicts its own lowest-score legacy entry, leaving
	// 64 new-format entries (#legacy == 0), then old PEXPIRE truncates TTL to 4m.
	mr.FastForward(1 * time.Minute)
	mr.SetTTL(edgeKey, 4*time.Minute)

	// At t=2m, a new node writes a short 4m edge (evicted by cap, #legacy == 0).
	// PTTL must still heal back to >= 28m for the surviving 64 long edges.
	mr.FastForward(1 * time.Minute)
	t2 := t0.Add(2 * time.Minute)
	shortNew := opentivec.Identifier{Kind: opentivec.KindSession, Digest: "short-new", Label: "short-new"}
	if err := s.Link(ctx, owner, asset, shortNew, 4*time.Minute, false, t2); err != nil {
		t.Fatal(err)
	}
	if ttl := mr.TTL(edgeKey); ttl < 28*time.Minute {
		t.Fatalf("after short write at cap, TTL = %v, want >= 28m", ttl)
	}

	// Truncate again and verify a duplicate write (no score change) also heals PTTL.
	mr.SetTTL(edgeKey, 4*time.Minute)
	dupLong := opentivec.Identifier{Kind: opentivec.KindSubject, Digest: "long-00", Label: "long-00"}
	if err := s.Link(ctx, owner, asset, dupLong, 4*time.Minute, false, t2); err != nil {
		t.Fatal(err)
	}
	if ttl := mr.TTL(edgeKey); ttl < 28*time.Minute {
		t.Fatalf("after duplicate write at cap, TTL = %v, want >= 28m", ttl)
	}

	// Advance to t=6m: all 64 long edges must still survive.
	mr.FastForward(4 * time.Minute)
	linked, err := s.Linked(ctx, owner, []opentivec.Identifier{asset}, spreads, t0.Add(6*time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if len(linked) != 64 {
		t.Fatalf("at t=6m linked count = %d, want 64", len(linked))
	}

	// Verify Linked issues exactly 1 Redis command (ZRANGE WITHSCORES) per source key,
	// providing a single-command atomic snapshot across concurrent legacy migration.
	client := goredis.NewClient(&goredis.Options{
		Addr:            mr.Addr(),
		PoolSize:        1,
		DisableIdentity: true,
	})
	t.Cleanup(func() { _ = client.Close() })
	if err := client.Ping(ctx).Err(); err != nil {
		t.Fatal(err)
	}
	var cmdNames []string
	client.AddHook(pipelineCmdCounterHook{onPipeline: func(cmds []goredis.Cmder) {
		for _, c := range cmds {
			cmdNames = append(cmdNames, c.Name())
		}
	}})
	hookStore := redis.New(client)
	got, err := hookStore.Linked(ctx, owner, []opentivec.Identifier{asset}, spreads, t0.Add(6*time.Minute))
	if err != nil || len(got) != 64 {
		t.Fatalf("hooked Linked = %d err=%v, want 64", len(got), err)
	}
	if len(cmdNames) != 1 || cmdNames[0] != "zrange" {
		t.Fatalf("Linked issued commands %v for 1 key, want [zrange]", cmdNames)
	}
}

type pipelineCmdCounterHook struct {
	onPipeline func([]goredis.Cmder)
}

func (pipelineCmdCounterHook) DialHook(next goredis.DialHook) goredis.DialHook { return next }
func (pipelineCmdCounterHook) ProcessHook(next goredis.ProcessHook) goredis.ProcessHook {
	return next
}
func (h pipelineCmdCounterHook) ProcessPipelineHook(next goredis.ProcessPipelineHook) goredis.ProcessPipelineHook {
	return func(ctx context.Context, cmds []goredis.Cmder) error {
		if h.onPipeline != nil {
			h.onPipeline(cmds)
		}
		return next(ctx, cmds)
	}
}

// failOnce fails the first command or pipeline with a matching command, given its name and key.
// With applied set, it is executed and only its reply is lost.
type failOnce struct {
	match   func(name, key string) bool
	applied bool
	fired   bool
}

func (h *failOnce) fails(cmds ...goredis.Cmder) bool {
	if h.fired {
		return false
	}
	h.fired = slices.ContainsFunc(cmds, func(cmd goredis.Cmder) bool {
		args, i := cmd.Args(), 1
		if cmd.Name() == "eval" {
			i = 3
		}
		return i < len(args) && h.match(cmd.Name(), fmt.Sprint(args[i]))
	})
	return h.fired
}

func (h *failOnce) DialHook(next goredis.DialHook) goredis.DialHook { return next }
func (h *failOnce) ProcessHook(next goredis.ProcessHook) goredis.ProcessHook {
	return func(ctx context.Context, cmd goredis.Cmder) error {
		if !h.fails(cmd) {
			return next(ctx, cmd)
		}
		if h.applied {
			_ = next(ctx, cmd)
		}
		cmd.SetErr(context.DeadlineExceeded)
		return context.DeadlineExceeded
	}
}
func (h *failOnce) ProcessPipelineHook(next goredis.ProcessPipelineHook) goredis.ProcessPipelineHook {
	return func(ctx context.Context, cmds []goredis.Cmder) error {
		if !h.fails(cmds...) {
			return next(ctx, cmds)
		}
		if h.applied {
			_ = next(ctx, cmds)
		}
		for _, cmd := range cmds {
			cmd.SetErr(context.DeadlineExceeded)
		}
		return context.DeadlineExceeded
	}
}

func TestRepeatedPutBanCompletesHistory(t *testing.T) {
	stages := map[string]func(name, key string) bool{
		"record": func(name, key string) bool { return name != "get" && strings.Contains(key, "ban:n:") },
		"clear":  func(name, _ string) bool { return name == "srem" },
	}
	for stage, match := range stages {
		for _, applied := range []bool{false, true} {
			for _, retry := range []string{"create", "extend", "move", "inherit"} {
				t.Run(fmt.Sprintf("%s/applied=%t/%s", stage, applied, retry), func(t *testing.T) {
					ctx := t.Context()
					opt := redis.WithClusterHashTags(true)
					s, mr := newTestStore(t, opt)
					now := time.Unix(1_800_000_000, 0)
					ban := opentivec.Ban{Host: "example.com"}
					dev := opentivec.Identifier{Kind: opentivec.KindDevice, Digest: "d", TTLMs: 60_000}
					other := opentivec.Identifier{Kind: opentivec.KindDevice, Digest: "o", TTLMs: 60_000}
					sub := opentivec.Identifier{Kind: opentivec.KindSubject, Digest: "s", TTLMs: 60_000}
					put := func(s *redis.Store, ids ...opentivec.Identifier) error {
						_, err := s.PutBan(ctx, ban, ids, now)
						return err
					}
					first := []opentivec.Identifier{sub}
					if retry == "extend" {
						first = []opentivec.Identifier{dev, sub}
						if err := put(s, dev); err != nil {
							t.Fatal(err)
						}
					}
					if retry == "move" || retry == "inherit" {
						if err := put(s, other); err != nil {
							t.Fatal(err)
						}
					}

					client := goredis.NewClient(&goredis.Options{Addr: mr.Addr()})
					t.Cleanup(func() { _ = client.Close() })
					client.AddHook(&failOnce{match: match, applied: applied})
					failing := redis.New(client, opt)
					if err := put(failing, first...); !errors.Is(err, context.DeadlineExceeded) {
						t.Fatalf("first call: err=%v, want %v", err, context.DeadlineExceeded)
					}
					var err error
					switch retry {
					case "move":
						err = put(failing, other, sub)
					case "inherit":
						err = failing.InheritBan(ctx, ban.Host, "", other, sub, now)
					default:
						err = put(failing, first...)
					}
					if err != nil {
						t.Fatal(err)
					}
					if err := put(failing, sub); err != nil {
						t.Fatal(err)
					}
					want := "1"
					if retry == "move" {
						want = "2" // It also joined another ban.
					}
					if count, err := mr.Get(s.HistoryKey(ban.Scope(), sub)); err != nil || count != want {
						t.Errorf("history = %q, err=%v, want %s", count, err, want)
					}
				})
			}
		}
	}
}

func TestRejectedExtensionLeavesNoHistory(t *testing.T) {
	ctx := t.Context()
	opt := redis.WithClusterHashTags(true)
	s, mr := newTestStore(t, opt)
	now := time.Unix(1_800_000_000, 0)
	ban := opentivec.Ban{Host: "example.com"}
	dev := opentivec.Identifier{Kind: opentivec.KindDevice, Digest: "d", TTLMs: 60_000}
	sub := opentivec.Identifier{Kind: opentivec.KindSubject, Digest: "s", TTLMs: 60_000}
	put := func(s *redis.Store, ids ...opentivec.Identifier) error {
		_, err := s.PutBan(ctx, ban, ids, now)
		return err
	}
	if err := put(s, dev); err != nil {
		t.Fatal(err)
	}
	client := goredis.NewClient(&goredis.Options{Addr: mr.Addr()})
	t.Cleanup(func() { _ = client.Close() })
	client.AddHook(&pointerWatch{beforeWatch: beforeWatch{action: func() {
		if err := put(s, sub); err != nil {
			t.Error(err)
		}
	}}})
	if err := put(redis.New(client, opt), dev, sub); !errors.Is(err, goredis.TxFailedErr) {
		t.Fatalf("extension: err=%v, want %v", err, goredis.TxFailedErr)
	}
	if err := put(s, dev); err != nil {
		t.Fatal(err)
	}
	if count, err := mr.Get(s.HistoryKey(ban.Scope(), sub)); err != nil || count != "1" {
		t.Errorf("history = %q, err=%v, want 1", count, err)
	}
}

func TestRepeatedLiftCompletesCleanup(t *testing.T) {
	stages := map[string]func(name, key string) bool{
		"commit":   func(name, key string) bool { return name == "del" && strings.Contains(key, "ban:e:") },
		"pointers": func(name, key string) bool { return name == "eval" && strings.Contains(key, "ban:id:") },
		"history":  func(name, key string) bool { return name == "del" && strings.Contains(key, "ban:n:") },
		"finish":   func(name, key string) bool { return name == "del" && strings.HasSuffix(key, ":lift") },
	}
	for stage, match := range stages {
		for _, applied := range []bool{false, true} {
			for _, rebanned := range []bool{false, true} {
				t.Run(fmt.Sprintf("%s/applied=%t/rebanned=%t", stage, applied, rebanned), func(t *testing.T) {
					ctx := t.Context()
					opt := redis.WithClusterHashTags(true)
					s, mr := newTestStore(t, opt)
					now := time.Unix(1_800_000_000, 0)
					ban := opentivec.Ban{Host: "example.com"}
					dev := opentivec.Identifier{Kind: opentivec.KindDevice, Digest: "d", TTLMs: 60_000}
					sub := opentivec.Identifier{Kind: opentivec.KindSubject, Digest: "s", TTLMs: 60_000}
					entity, err := s.PutBan(ctx, ban, []opentivec.Identifier{dev, sub}, now)
					if err != nil {
						t.Fatal(err)
					}
					if err := s.Link(ctx, ban.Scope(), dev, sub, time.Hour, true, now); err != nil {
						t.Fatal(err)
					}

					client := goredis.NewClient(&goredis.Options{Addr: mr.Addr()})
					t.Cleanup(func() { _ = client.Close() })
					client.AddHook(&failOnce{match: match, applied: applied})
					failing := redis.New(client, opt)
					if err := failing.LiftEntity(ctx, ban.Scope(), entity, now); !errors.Is(err, context.DeadlineExceeded) {
						t.Fatalf("first lift: err=%v, want %v", err, context.DeadlineExceeded)
					}
					later := ""
					if rebanned {
						if later, err = s.PutBan(ctx, ban, []opentivec.Identifier{sub}, now); err != nil {
							t.Fatal(err)
						}
					}
					if err := failing.LiftEntity(ctx, ban.Scope(), entity, now); err != nil {
						t.Fatal(err)
					}

					for _, id := range []opentivec.Identifier{dev, sub} {
						kept := id.Kind == sub.Kind && rebanned && later != entity
						if mr.Exists(s.IDKey(ban.Scope(), id)) != kept || mr.Exists(s.HistoryKey(ban.Scope(), id)) != kept {
							t.Errorf("%s: pointer=%t history=%t, want %t", id.Kind,
								mr.Exists(s.IDKey(ban.Scope(), id)), mr.Exists(s.HistoryKey(ban.Scope(), id)), kept)
						}
						if !kept && (mr.Exists(s.EdgeKey(ban.Scope(), id)) || !mr.Exists(s.ReleaseKey(ban.Scope(), id))) {
							t.Errorf("%s: edge=%t release=%t, want only the release mark", id.Kind,
								mr.Exists(s.EdgeKey(ban.Scope(), id)), mr.Exists(s.ReleaseKey(ban.Scope(), id)))
						}
					}
					for _, key := range mr.Keys() {
						if strings.HasPrefix(key, s.EntityKey(entity)) {
							t.Errorf("%s was not cleaned up", key)
						}
					}
				})
			}
		}
	}
}

func TestLiftEntityKeepsHistoryOfOtherOwners(t *testing.T) {
	const host = "example.com"
	start := time.Unix(1_800_000_000, 0)
	x := opentivec.Identifier{Kind: opentivec.KindDevice, Digest: "x", TTLMs: 60_000}
	y := opentivec.Identifier{Kind: opentivec.KindDevice, Digest: "y", TTLMs: 60_000}
	sub := opentivec.Identifier{Kind: opentivec.KindSubject, Digest: "s"}
	for _, tagged := range []bool{false, true} {
		// "legacy" drops the field that entities stored by earlier versions lack.
		for _, join := range []string{"extend", "absorb", "inherit", "legacy"} {
			t.Run(fmt.Sprintf("%s/cluster_tags=%t", join, tagged), func(t *testing.T) {
				ctx := t.Context()
				s, mr := newTestStore(t, redis.WithClusterHashTags(tagged))
				now := start
				put := func(tenant string, ids ...opentivec.Identifier) string {
					t.Helper()
					entity, err := s.PutBan(ctx, opentivec.Ban{Host: host, Tenant: tenant}, ids, now)
					if err != nil {
						t.Fatal(err)
					}
					return entity
				}
				for _, tenant := range []string{"north", "south"} {
					for _, id := range []opentivec.Identifier{x, y} {
						if err := s.Link(ctx, opentivec.Owner(host, tenant), id, sub, time.Hour, false, now); err != nil {
							t.Fatal(err)
						}
					}
				}
				put("south", y)
				now = now.Add(2 * time.Minute)
				mr.FastForward(2 * time.Minute)

				entity := put("north", y)
				switch join {
				case "extend":
					put("north", y, x)
					put("south", x)
				case "absorb", "legacy":
					put("south", x)
					put("north", y, x)
				case "inherit":
					put("south", x)
					if err := s.InheritBan(ctx, host, "", y, x, now); err != nil {
						t.Fatal(err)
					}
				}
				if join == "legacy" {
					mr.HDel(s.EntityKey(entity), "excluded_owners")
				}
				if err := s.LiftEntity(ctx, opentivec.SiteScope(host), entity, now); err != nil {
					t.Fatal(err)
				}
				for _, tc := range []struct {
					tenant string
					id     opentivec.Identifier
					kept   bool
				}{{"north", x, false}, {"north", y, false}, {"south", x, false}, {"south", y, join != "legacy"}} {
					if flagged, err := s.Flagged(ctx, host, tc.tenant, tc.id, now); err != nil || flagged != tc.kept {
						t.Errorf("%s/%s: flagged=%t err=%v, want %t", tc.tenant, tc.id.Digest, flagged, err, tc.kept)
					}
					linked, err := s.Linked(ctx, opentivec.Owner(host, tc.tenant), []opentivec.Identifier{tc.id}, nil, now)
					if err != nil || (len(linked) == 1) != tc.kept {
						t.Errorf("%s/%s: linked=%+v err=%v, want kept=%t", tc.tenant, tc.id.Digest, linked, err, tc.kept)
					}
				}
			})
		}
	}
}

// A lift must not miss an owner that bans another identifier of the entity meanwhile, even if
// the entity already had that owner.
func TestLiftEntityRejectsStaleIdentifierOwners(t *testing.T) {
	for _, tagged := range []bool{false, true} {
		t.Run(fmt.Sprintf("cluster_tags=%t", tagged), func(t *testing.T) {
			ctx := t.Context()
			opt := redis.WithClusterHashTags(tagged)
			s, mr := newTestStore(t, opt)
			now := time.Unix(1_800_000_000, 0)
			x := opentivec.Identifier{Kind: opentivec.KindDevice, Digest: "x", TTLMs: 60_000}
			y := opentivec.Identifier{Kind: opentivec.KindDevice, Digest: "y", TTLMs: 60_000}
			put := func(tenant string, ids ...opentivec.Identifier) string {
				t.Helper()
				entity, err := s.PutBan(ctx, opentivec.Ban{Host: "example.com", Tenant: tenant}, ids, now)
				if err != nil {
					t.Fatal(err)
				}
				return entity
			}
			entity := put("north", x, y)
			put("south", x)

			client := goredis.NewClient(&goredis.Options{Addr: mr.Addr()})
			t.Cleanup(func() { _ = client.Close() })
			lifter := redis.New(interleavedRead{client, func() { put("south", y) }}, opt)
			if err := lifter.LiftEntity(ctx, opentivec.SiteScope("example.com"), entity, now); !errors.Is(err, goredis.TxFailedErr) {
				t.Fatalf("expected a stale owner conflict, got %v", err)
			}
		})
	}
}

func TestMovedIdentifierShortensEntityItLeft(t *testing.T) {
	for _, tagged := range []bool{false, true} {
		for _, inherit := range []bool{false, true} {
			t.Run(fmt.Sprintf("cluster_tags=%t/inherit=%t", tagged, inherit), func(t *testing.T) {
				ctx := t.Context()
				s, mr := newTestStore(t, redis.WithClusterHashTags(tagged))
				now := time.Unix(1_800_000_000, 0)
				const host = "example.com"
				device := func(digest string, ttl time.Duration) opentivec.Identifier {
					return opentivec.Identifier{Kind: opentivec.KindDevice, Digest: digest, TTLMs: ttl.Milliseconds()}
				}
				put := func(ids ...opentivec.Identifier) string {
					t.Helper()
					entity, err := s.PutBan(ctx, opentivec.Ban{Host: host}, ids, now)
					if err != nil {
						t.Fatal(err)
					}
					return entity
				}
				check := func(digest, entity string, want time.Duration) {
					t.Helper()
					hits, _, err := s.LookupBans(ctx, host, "", []opentivec.Identifier{device(digest, 0)}, now)
					if err != nil || len(hits) != 1 || hits[0].Entity != entity || hits[0].Left != want {
						t.Errorf("%s: hits = %+v, err=%v, want %v left under %s", digest, hits, err, want, entity)
					}
					bans, err := s.ListBans(ctx, opentivec.SiteScope(host), now)
					i := slices.IndexFunc(bans, func(b opentivec.BanRecord) bool { return b.ID == entity })
					if err != nil || i < 0 || !bans[i].ExpiresAt.Equal(now.Add(want)) {
						t.Errorf("%s: bans = %+v, err=%v, want %s to expire in %v", digest, bans, err, entity, want)
					}
				}

				first := put(device("a", time.Hour), device("b", time.Minute), device("c", 10*time.Minute))
				second := put(device("d", 2*time.Hour))
				now = now.Add(30 * time.Second)
				mr.FastForward(30 * time.Second)
				move := func(digest string) {
					t.Helper()
					if !inherit {
						put(device("d", time.Minute), device(digest, time.Minute))
					} else if err := s.InheritBan(ctx, host, "", device("d", 0), device(digest, 0), now); err != nil {
						t.Fatal(err)
					}
				}
				move("a")
				check("b", first, 9*time.Minute+30*time.Second)
				check("a", second, 2*time.Hour-30*time.Second)
				move("c")
				check("b", first, 30*time.Second)

				// The entity can still be extended.
				if got := put(device("b", 5*time.Minute)); got != first {
					t.Fatalf("extension returned %q, want %q", got, first)
				}
				check("b", first, 5*time.Minute)
				now = now.Add(5 * time.Minute)
				mr.FastForward(5 * time.Minute)
				if hits, _, err := s.LookupBans(ctx, host, "", []opentivec.Identifier{device("b", 0)}, now); err != nil || len(hits) != 0 {
					t.Errorf("b is still banned: %+v, err=%v", hits, err)
				}
				check("a", second, 2*time.Hour-5*time.Minute-30*time.Second)
			})
		}
	}
}

// afterPointerRead runs action once, after a pipeline has read the pointer key.
type afterPointerRead struct {
	key    string
	once   sync.Once
	action func()
}

func (h *afterPointerRead) DialHook(next goredis.DialHook) goredis.DialHook          { return next }
func (h *afterPointerRead) ProcessHook(next goredis.ProcessHook) goredis.ProcessHook { return next }
func (h *afterPointerRead) ProcessPipelineHook(next goredis.ProcessPipelineHook) goredis.ProcessPipelineHook {
	return func(ctx context.Context, cmds []goredis.Cmder) error {
		err := next(ctx, cmds)
		if slices.ContainsFunc(cmds, func(cmd goredis.Cmder) bool { return cmd.Name() == "get" && cmd.Args()[1] == h.key }) {
			h.once.Do(h.action)
		}
		return err
	}
}

// The extension leaves the stored fields of the entity as they were and only renews the pointer.
func TestMovedIdentifierKeepsConcurrentExtension(t *testing.T) {
	ctx := t.Context()
	opts := []redis.Option{redis.WithClusterHashTags(true), redis.WithTimeout(10 * time.Second)}
	s, mr := newTestStore(t, opts...)
	now := time.Unix(1_800_000_000, 0)
	const host = "example.com"
	device := func(digest string, ttl time.Duration) opentivec.Identifier {
		return opentivec.Identifier{Kind: opentivec.KindDevice, Digest: digest, TTLMs: ttl.Milliseconds()}
	}
	put := func(s *redis.Store, ids ...opentivec.Identifier) {
		t.Helper()
		if _, err := s.PutBan(ctx, opentivec.Ban{Host: host}, ids, now); err != nil {
			t.Fatal(err)
		}
	}
	put(s, device("a", time.Hour), device("b", time.Minute))
	put(s, device("c", time.Hour))
	now = now.Add(30 * time.Second)
	mr.FastForward(30 * time.Second)

	extended := false
	client := goredis.NewClient(&goredis.Options{Addr: mr.Addr()})
	t.Cleanup(func() { _ = client.Close() })
	client.AddHook(&afterPointerRead{key: s.IDKey(opentivec.SiteScope(host), device("b", 0)), action: func() {
		extended = true
		put(s, device("b", time.Minute))
	}})
	put(redis.New(client, opts...), device("c", time.Minute), device("a", time.Minute))
	if !extended {
		t.Fatal("the pointer of the remaining identifier was not read")
	}

	now = now.Add(45 * time.Second)
	mr.FastForward(45 * time.Second)
	hits, _, err := s.LookupBans(ctx, host, "", []opentivec.Identifier{device("b", 0)}, now)
	if err != nil || len(hits) != 1 {
		t.Fatalf("the move cut the extended ban short: hits=%+v err=%v", hits, err)
	}
}

func TestMachineNetworkLimit(t *testing.T) {
	for _, tagged := range []bool{false, true} {
		t.Run(fmt.Sprint("tagged=", tagged), func(t *testing.T) {
			s, mr := newTestStore(t, redis.WithMachineNetworkLimit(2), redis.WithClusterHashTags(tagged))
			now := time.Unix(1800000000, 0)
			record := func(owner, network, device string, sec int) int {
				t.Helper()
				got, err := s.RecordMachine(t.Context(), owner, network, opentivec.MachineSighting{
					DeviceID: device, SeenAt: now.Add(time.Duration(sec) * time.Second),
				})
				if err != nil {
					t.Fatal(err)
				}
				return len(got)
			}
			legacy := "otv:machine:a:one"
			if tagged {
				legacy = "otv:machine:{a:one}"
			}
			mr.HSet(legacy, "first", fmt.Sprintf("%d|{}", now.UnixMilli()))
			if record("a", "one", "legacy", 0) != 2 {
				t.Fatal("missing legacy sighting")
			}
			record("b", "one", "first", 0)
			record("a", "one", "first", 1)
			record("a", "two", "first", 2)
			record("a", "one", "first", 3)
			record("a", "three", "first", 4)
			if record("a", "one", "next", 5) != 3 || record("b", "one", "next", 6) != 2 {
				t.Fatal("lost a refreshed network or another owner's sightings")
			}
			if record("a", "two", "next", 7) != 1 {
				t.Fatal("least recently seen network survived eviction")
			}
			if len(mr.Keys()) != 5 {
				t.Fatalf("unexpected network hashes or indexes: %v", mr.Keys())
			}
			for _, key := range mr.Keys() {
				if mr.TTL(key) != opentivec.MachineRetention {
					t.Fatalf("wrong retention for %s", key)
				}
			}
			if tagged {
				if mr.Exists(legacy) {
					t.Fatal("legacy hash was not retired")
				}
				var ownerKeys []string
				for _, key := range mr.Keys() {
					if strings.Contains(key, "{o61}") {
						ownerKeys = append(ownerKeys, key)
					}
				}
				if len(ownerKeys) != 3 || redisHashSlot(ownerKeys[0]) != redisHashSlot(ownerKeys[1]) || redisHashSlot(ownerKeys[1]) != redisHashSlot(ownerKeys[2]) {
					t.Fatalf("expected two hashes and their index in one owner slot: %v", ownerKeys)
				}
			}
			mr.FastForward(opentivec.MachineRetention)
			if len(mr.Keys()) != 0 {
				t.Fatalf("stale machine state: %v", mr.Keys())
			}
		})
	}
}

func TestRecordMachine(t *testing.T) {
	s, _ := newTestStore(t)
	ctx, now := context.Background(), time.UnixMilli(1_800_000_000_000)
	record := func(owner, network, dev, screen string, at time.Time) map[string]string {
		t.Helper()
		got, err := s.RecordMachine(ctx, owner, network, opentivec.MachineSighting{DeviceID: dev, Features: fingerprint.Features{"sc": screen}, SeenAt: at})
		if err != nil {
			t.Fatal(err)
		}
		out := map[string]string{}
		for _, m := range got {
			out[m.DeviceID] = m.Features["sc"] + "@" + m.SeenAt.Sub(now).String()
		}
		return out
	}
	record("a.com", "net", "old", "1", now.Add(-opentivec.MachineRetention))
	record("a.com", "net", "first", "1", now.Add(-time.Hour))
	record("a.com", "other", "first", "2", now) // must not change what it reported from net
	record("b.com", "net", "tenant", "1", now)
	record("a.com", "net", "second", "1", now.Add(-time.Minute))
	got := record("a.com", "net", "second", "3", now)
	if want := map[string]string{"first": "1@-1h0m0s", "second": "3@0s"}; !maps.Equal(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	if got := record("a.com", "net", "second", "late", now.Add(-time.Second)); len(got) != 0 {
		t.Errorf("a late report got %v", got)
	}
	if got := record("a.com", "net", "first", "1", now); got["second"] != "3@0s" {
		t.Errorf("a late report replaced a newer one: %v", got)
	}

	var wg sync.WaitGroup
	for i := range 2 * opentivec.MaxMachineSightings {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := s.RecordMachine(ctx, "a.com", "busy", opentivec.MachineSighting{DeviceID: fmt.Sprint(i), Features: fingerprint.Features{"sc": "1"}, SeenAt: now})
			if err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	if got := record("a.com", "busy", "0", "1", now); len(got) != opentivec.MaxMachineSightings {
		t.Errorf("%d sightings after concurrent reports", len(got))
	}

	for i := range opentivec.MaxMachineSightings {
		got = record("a.com", "net", fmt.Sprint("dev", i), "1", now.Add(time.Duration(i+1)*time.Second))
	}
	if len(got) != opentivec.MaxMachineSightings || got["first"] != "" || got["second"] != "" || got["dev0"] == "" {
		t.Fatalf("%d sightings kept: %v", len(got), got)
	}
}

func TestRecoverFingerprintSearchesAllRetainedNetworkDevices(t *testing.T) {
	for _, tagged := range []bool{false, true} {
		t.Run(fmt.Sprintf("cluster_tags=%t", tagged), func(t *testing.T) {
			ctx := context.Background()
			s, mr := newTestStore(t, redis.WithClusterHashTags(tagged))
			now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
			mr.SetTime(now)
			const (
				host    = "example.com"
				owner   = "example.com"
				network = "192.0.2.0/24"
			)

			targetFeats := makeFeatures("target-device")
			if _, err := s.StoreFingerprint(ctx, owner, "dig-target", "target-id", "tok-target", targetFeats, network, nil, now); err != nil {
				t.Fatal(err)
			}

			for i := range 100 {
				t1 := now.Add(time.Duration(i+1) * time.Second)
				dig := fmt.Sprintf("dig-other-%03d", i)
				id := fmt.Sprintf("id-other-%03d", i)
				if _, err := s.StoreFingerprint(ctx, owner, dig, id, "tok", makeFeatures(id), network, nil, t1); err != nil {
					t.Fatal(err)
				}
			}

			match, err := s.RecoverFingerprint(ctx, owner, targetFeats, network, []string{"acct-1", "acct-2"}, nil, now.Add(200*time.Second))
			if err != nil || match.ID != "target-id" {
				t.Fatalf("RecoverFingerprint with 100 newer devices: match=%+v err=%v", match, err)
			}

			banTime := now.Add(201 * time.Second)
			if _, err := s.PutBan(ctx, opentivec.Ban{Host: host}, []opentivec.Identifier{
				{Kind: opentivec.KindDevice, Digest: "dig-target", TTLMs: time.Hour.Milliseconds()},
			}, banTime); err != nil {
				t.Fatal(err)
			}
			for i := range 210 {
				t1 := banTime.Add(time.Duration(i+1) * time.Second)
				dig := fmt.Sprintf("dig-more-%03d", i)
				id := fmt.Sprintf("id-more-%03d", i)
				if _, err := s.StoreFingerprint(ctx, owner, dig, id, "tok", makeFeatures(id), network, nil, t1); err != nil {
					t.Fatal(err)
				}
			}

			match, err = s.RecoverFingerprint(ctx, owner, targetFeats, network, nil, nil, banTime.Add(220*time.Second))
			if err != nil || match.ID != "target-id" {
				t.Fatalf("RecoverFingerprint for flagged device after 210 newer devices: match=%+v err=%v", match, err)
			}
		})
	}
}

func TestRecoverFingerprintBanPreservesNetworkWindow(t *testing.T) {
	const (
		host    = "example.com"
		owner   = "example.com"
		network = "192.0.2.0/24"
	)

	for _, tagged := range []bool{false, true} {
		t.Run(fmt.Sprintf("cluster_tags=%t", tagged), func(t *testing.T) {
			t.Run("ban_within_window_expires_at_original_observation", func(t *testing.T) {
				ctx := context.Background()
				s, mr := newTestStore(t, redis.WithClusterHashTags(tagged))
				now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
				mr.SetTime(now)
				advance := func(d time.Duration) {
					now = now.Add(d)
					mr.FastForward(d)
				}

				targetFeats := makeFeatures("target-device")
				if _, err := s.StoreFingerprint(ctx, owner, "dig-target", "target-id", "tok-target", targetFeats, network, nil, now); err != nil {
					t.Fatal(err)
				}

				advance(5 * 24 * time.Hour)
				if _, err := s.StoreFingerprint(ctx, owner, "dig-target", "target-id", "tok-target", targetFeats, "", nil, now); err != nil {
					t.Fatal(err)
				}

				advance(24 * time.Hour) // Day 6
				if _, err := s.PutBan(ctx, opentivec.Ban{Host: host}, []opentivec.Identifier{
					{Kind: opentivec.KindDevice, Digest: "dig-target", TTLMs: (4 * 24 * time.Hour).Milliseconds()},
				}, now); err != nil {
					t.Fatal(err)
				}

				advance(23 * time.Hour) // Day 6 + 23h
				if match, err := s.RecoverFingerprint(ctx, owner, targetFeats, network, nil, nil, now); err != nil || match.ID != "target-id" {
					t.Fatalf("within 7d window: match=%+v err=%v, want target-id", match, err)
				}

				// Keep the flagged network key alive past Day 7 with a newer flagged device.
				otherFeats := makeFeatures("newer-flagged-device")
				if _, err := s.StoreFingerprint(ctx, owner, "dig-other", "other-id", "tok-other", otherFeats, network, nil, now); err != nil {
					t.Fatal(err)
				}
				if _, err := s.PutBan(ctx, opentivec.Ban{Host: host}, []opentivec.Identifier{
					{Kind: opentivec.KindDevice, Digest: "dig-other", TTLMs: (4 * 24 * time.Hour).Milliseconds()},
				}, now); err != nil {
					t.Fatal(err)
				}

				advance(25 * time.Hour) // Day 8
				if match, err := s.RecoverFingerprint(ctx, owner, targetFeats, network, nil, nil, now); err != nil || match.ID != "" {
					t.Fatalf("day 8 expired target: match=%+v err=%v, want empty", match, err)
				}
				if match, err := s.RecoverFingerprint(ctx, owner, otherFeats, network, nil, nil, now); err != nil || match.ID != "other-id" {
					t.Fatalf("day 8 newer flagged device: match=%+v err=%v, want other-id", match, err)
				}
			})

			t.Run("ban_after_window_does_not_readd_expired_network", func(t *testing.T) {
				for _, fastForward := range []bool{true, false} {
					t.Run(fmt.Sprintf("fast_forward=%t", fastForward), func(t *testing.T) {
						ctx := context.Background()
						s, mr := newTestStore(t, redis.WithClusterHashTags(tagged))
						start := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
						now := start
						mr.SetTime(now)
						advance := func(d time.Duration) {
							now = now.Add(d)
							if fastForward {
								mr.FastForward(d)
							}
						}

						targetFeats := makeFeatures("delayed-ban-device")
						if _, err := s.StoreFingerprint(ctx, owner, "dig-target", "target-id", "tok-target", targetFeats, network, nil, now); err != nil {
							t.Fatal(err)
						}

						advance(8 * 24 * time.Hour)
						if _, err := s.PutBan(ctx, opentivec.Ban{Host: host}, []opentivec.Identifier{
							{Kind: opentivec.KindDevice, Digest: "dig-target", TTLMs: (4 * 24 * time.Hour).Milliseconds()},
						}, now); err != nil {
							t.Fatal(err)
						}

						advance(2 * 24 * time.Hour) // Day 10
						if match, err := s.RecoverFingerprint(ctx, owner, targetFeats, network, nil, nil, now); err != nil || match.ID != "" {
							t.Fatalf("day 10 after delayed ban: match=%+v err=%v, want empty", match, err)
						}
					})
				}
			})

			t.Run("older_ban_does_not_shorten_newer_flagged_device_window", func(t *testing.T) {
				ctx := context.Background()
				s, mr := newTestStore(t, redis.WithClusterHashTags(tagged))
				now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
				mr.SetTime(now)
				advance := func(d time.Duration) {
					now = now.Add(d)
					mr.FastForward(d)
				}

				oldFeats := makeFeatures("old-device")
				newFeats := makeFeatures("new-device")
				if _, err := s.StoreFingerprint(ctx, owner, "dig-old", "old-id", "tok-old", oldFeats, network, nil, now); err != nil {
					t.Fatal(err)
				}

				advance(5 * 24 * time.Hour) // Day 5
				if _, err := s.StoreFingerprint(ctx, owner, "dig-new", "new-id", "tok-new", newFeats, network, nil, now); err != nil {
					t.Fatal(err)
				}
				if _, err := s.PutBan(ctx, opentivec.Ban{Host: host}, []opentivec.Identifier{
					{Kind: opentivec.KindDevice, Digest: "dig-new", TTLMs: (4 * 24 * time.Hour).Milliseconds()},
				}, now); err != nil {
					t.Fatal(err)
				}

				advance(24 * time.Hour) // Day 6
				if _, err := s.PutBan(ctx, opentivec.Ban{Host: host}, []opentivec.Identifier{
					{Kind: opentivec.KindDevice, Digest: "dig-old", TTLMs: (4 * 24 * time.Hour).Milliseconds()},
				}, now); err != nil {
					t.Fatal(err)
				}

				advance(2 * 24 * time.Hour) // Day 8
				if match, err := s.RecoverFingerprint(ctx, owner, oldFeats, network, nil, nil, now); err != nil || match.ID != "" {
					t.Fatalf("day 8 old device: match=%+v err=%v, want empty", match, err)
				}
				if match, err := s.RecoverFingerprint(ctx, owner, newFeats, network, nil, nil, now); err != nil || match.ID != "new-id" {
					t.Fatalf("day 8 new device: match=%+v err=%v, want new-id", match, err)
				}
			})
		})
	}
}

func TestRecoverFingerprintOutOfOrderNetworkWrites(t *testing.T) {
	const (
		host       = "example.com"
		owner      = "example.com"
		network    = "192.0.2.0/24"
		oldNetwork = "198.51.100.0/24"
	)

	for _, tagged := range []bool{false, true} {
		t.Run(fmt.Sprintf("cluster_tags=%t", tagged), func(t *testing.T) {
			for _, reverse := range []bool{false, true} {
				name := "in_order"
				if reverse {
					name = "out_of_order"
				}
				t.Run("normal_device/"+name, func(t *testing.T) {
					ctx := context.Background()
					s, mr := newTestStore(t, redis.WithClusterHashTags(tagged))
					base := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
					mr.SetTime(base)
					targetFeats := makeFeatures("target-device")
					otherFeats := makeFeatures("other-device")

					if reverse {
						mr.FastForward(time.Second)
						if _, err := s.StoreFingerprint(ctx, owner, "dig-target", "target-id", "tok-target", targetFeats, network, nil, base.Add(time.Second)); err != nil {
							t.Fatal(err)
						}
						if _, err := s.StoreFingerprint(ctx, owner, "dig-target", "target-id", "tok-target", targetFeats, network, nil, base); err != nil {
							t.Fatal(err)
						}
						mr.FastForward(time.Second)
					} else {
						if _, err := s.StoreFingerprint(ctx, owner, "dig-target", "target-id", "tok-target", targetFeats, network, nil, base); err != nil {
							t.Fatal(err)
						}
						mr.FastForward(time.Second)
						if _, err := s.StoreFingerprint(ctx, owner, "dig-target", "target-id", "tok-target", targetFeats, network, nil, base.Add(time.Second)); err != nil {
							t.Fatal(err)
						}
						mr.FastForward(time.Second)
					}
					if _, err := s.StoreFingerprint(ctx, owner, "dig-other", "other-id", "tok-other", otherFeats, network, nil, base.Add(2*time.Second)); err != nil {
						t.Fatal(err)
					}

					mr.FastForward(7*24*time.Hour - 1500*time.Millisecond)
					inWindow := base.Add(7*24*time.Hour + 500*time.Millisecond)
					if match, err := s.RecoverFingerprint(ctx, owner, targetFeats, network, nil, nil, inWindow); err != nil || match.ID != "target-id" {
						t.Fatalf("within 7d of newer observation: match=%+v err=%v, want target-id", match, err)
					}
					mr.FastForward(time.Second)
					afterWindow := base.Add(7*24*time.Hour + 1500*time.Millisecond)
					if match, err := s.RecoverFingerprint(ctx, owner, targetFeats, network, nil, nil, afterWindow); err != nil || match.ID != "" {
						t.Fatalf("past 7d of newer observation: match=%+v err=%v, want empty", match, err)
					}
				})

				for _, sameNetwork := range []bool{true, false} {
					netCase := "different_network"
					if sameNetwork {
						netCase = "same_network"
					}
					t.Run("flagged_after_writes/"+netCase+"/"+name, func(t *testing.T) {
						ctx := context.Background()
						s, mr := newTestStore(t, redis.WithClusterHashTags(tagged))
						base := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
						mr.SetTime(base)
						targetFeats := makeFeatures("target-device")

						olderNet := oldNetwork
						if sameNetwork {
							olderNet = network
						}
						if reverse {
							mr.FastForward(time.Second)
							if _, err := s.StoreFingerprint(ctx, owner, "dig-target", "target-id", "tok-target", targetFeats, network, nil, base.Add(time.Second)); err != nil {
								t.Fatal(err)
							}
							if _, err := s.StoreFingerprint(ctx, owner, "dig-target", "target-id", "tok-target", targetFeats, olderNet, nil, base); err != nil {
								t.Fatal(err)
							}
						} else {
							if _, err := s.StoreFingerprint(ctx, owner, "dig-target", "target-id", "tok-target", targetFeats, olderNet, nil, base); err != nil {
								t.Fatal(err)
							}
							mr.FastForward(time.Second)
							if _, err := s.StoreFingerprint(ctx, owner, "dig-target", "target-id", "tok-target", targetFeats, network, nil, base.Add(time.Second)); err != nil {
								t.Fatal(err)
							}
						}

						mr.FastForward(6*24*time.Hour - time.Second)
						banTime := base.Add(6 * 24 * time.Hour)
						if _, err := s.PutBan(ctx, opentivec.Ban{Host: host}, []opentivec.Identifier{
							{Kind: opentivec.KindDevice, Digest: "dig-target", TTLMs: (4 * 24 * time.Hour).Milliseconds()},
						}, banTime); err != nil {
							t.Fatal(err)
						}
						for i := range 210 {
							t1 := banTime.Add(time.Duration(i+1) * time.Second)
							dig := fmt.Sprintf("dig-more-%03d", i)
							id := fmt.Sprintf("id-more-%03d", i)
							if _, err := s.StoreFingerprint(ctx, owner, dig, id, "tok", makeFeatures(id), network, nil, t1); err != nil {
								t.Fatal(err)
							}
						}

						mr.FastForward(24*time.Hour + 500*time.Millisecond)
						inWindow := base.Add(7*24*time.Hour + 500*time.Millisecond)
						if match, err := s.RecoverFingerprint(ctx, owner, targetFeats, network, nil, nil, inWindow); err != nil || match.ID != "target-id" {
							t.Fatalf("flagged within 7d of newer observation: match=%+v err=%v, want target-id", match, err)
						}
						mr.FastForward(time.Second)
						afterWindow := base.Add(7*24*time.Hour + 1500*time.Millisecond)
						if match, err := s.RecoverFingerprint(ctx, owner, targetFeats, network, nil, nil, afterWindow); err != nil || match.ID != "" {
							t.Fatalf("flagged past 7d of newer observation: match=%+v err=%v, want empty", match, err)
						}
					})
				}
			}
		})
	}
}

func TestLiftEntityClearsAllFlaggedNetworks(t *testing.T) {
	for _, tagged := range []bool{false, true} {
		const (
			host     = "example.com"
			networkA = "192.0.2.0/24"
			networkB = "198.51.100.0/24"
		)
		for _, tc := range []struct {
			name      string
			tenant    string
			networks  []string
			secondBan bool
			want      string
		}{
			{name: "same_network", networks: []string{networkA}, want: "id-plain"},
			{name: "moved_network", networks: []string{networkA, networkB}, want: "id-plain"},
			{name: "moved_network_tenant", tenant: "acme", networks: []string{networkA, networkB}, want: "id-plain"},
			// The device is still banned, so it stays a candidate and the match stays ambiguous.
			{name: "other_scope_still_banned", tenant: "acme", networks: []string{networkA, networkB}, secondBan: true},
		} {
			t.Run(fmt.Sprintf("%s/cluster_tags=%t", tc.name, tagged), func(t *testing.T) {
				ctx := context.Background()
				now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
				s, mr := newTestStore(t, redis.WithClusterHashTags(tagged))
				mr.SetTime(now)
				owner := opentivec.Owner(host, tc.tenant)
				feats := makeFeatures("shared-device")
				store := func(digest, id string, f fingerprint.Features, network string) {
					t.Helper()
					now = now.Add(time.Second)
					if _, err := s.StoreFingerprint(ctx, owner, digest, id, "tok", f, network, nil, now); err != nil {
						t.Fatal(err)
					}
				}

				store("dig-lifted", "id-lifted", feats, networkA)
				dev := []opentivec.Identifier{{Kind: opentivec.KindDevice, Digest: "dig-lifted", TTLMs: time.Hour.Milliseconds()}}
				ban := opentivec.Ban{Host: host, Tenant: tc.tenant}
				entity, err := s.PutBan(ctx, ban, dev, now)
				if err != nil {
					t.Fatal(err)
				}
				if tc.secondBan {
					if _, err := s.PutBan(ctx, opentivec.Ban{Host: host, Tenant: tc.tenant, TenantScope: true}, dev, now); err != nil {
						t.Fatal(err)
					}
				}
				for _, network := range tc.networks {
					store("dig-lifted", "id-lifted", feats, network)
				}
				if err := s.LiftEntity(ctx, ban.Scope(), entity, now); err != nil {
					t.Fatal(err)
				}

				// Newer devices push the lifted one out of the regular index of network A.
				for i := range 200 {
					id := fmt.Sprintf("other-%03d", i)
					store("dig-"+id, id, makeFeatures(id), networkA)
				}
				store("dig-plain", "id-plain", feats, networkA)

				match, err := s.RecoverFingerprint(ctx, owner, feats, networkA, nil, nil, now)
				if err != nil || match.ID != tc.want {
					t.Fatalf("match=%+v err=%v, want %q", match, err, tc.want)
				}
			})
		}
	}
}

// beforeCommand runs action before the client's n-th command or pipeline, counting from zero.
type beforeCommand struct {
	n, seen int
	action  func()
}

func (h *beforeCommand) step() {
	h.seen++
	if h.seen == h.n+1 {
		h.action()
	}
}

func (h *beforeCommand) DialHook(next goredis.DialHook) goredis.DialHook { return next }
func (h *beforeCommand) ProcessHook(next goredis.ProcessHook) goredis.ProcessHook {
	return func(ctx context.Context, cmd goredis.Cmder) error {
		h.step()
		return next(ctx, cmd)
	}
}
func (h *beforeCommand) ProcessPipelineHook(next goredis.ProcessPipelineHook) goredis.ProcessPipelineHook {
	return func(ctx context.Context, cmds []goredis.Cmder) error {
		h.step()
		return next(ctx, cmds)
	}
}

// Whichever command of one operation the other runs before, a device stays a candidate on its
// networks exactly while it is flagged.
func TestFlaggedNetworksFollowInterleavedLift(t *testing.T) {
	const (
		host    = "example.com"
		tenant  = "acme"
		network = "192.0.2.0/24"
	)
	ctx := t.Context()
	owner := opentivec.Owner(host, tenant) // of the reports, set per case
	feats := makeFeatures("shared-device")
	dev := opentivec.Identifier{Kind: opentivec.KindDevice, Digest: "dig-banned", TTLMs: time.Hour.Milliseconds()}
	siteBan := opentivec.Ban{Host: host, Tenant: tenant}
	tenantBan := opentivec.Ban{Host: host, Tenant: tenant, TenantScope: true}
	otherBan := opentivec.Ban{Host: host, Tenant: "other"}

	type operation func(s *redis.Store, now time.Time) error
	report := func(s *redis.Store, now time.Time) error {
		_, err := s.StoreFingerprint(ctx, owner, dev.Digest, "id-banned", "tok", feats, network, nil, now)
		return err
	}
	put := func(ban opentivec.Ban) operation {
		return func(s *redis.Store, now time.Time) error {
			_, err := s.PutBan(ctx, ban, []opentivec.Identifier{dev}, now)
			return err
		}
	}
	// These bans reach the device through another one, which leaves it without a ban history.
	first := opentivec.Identifier{Kind: opentivec.KindDevice, Digest: "dig-first", TTLMs: time.Hour.Milliseconds()}
	ip := opentivec.Identifier{Kind: opentivec.KindIP, Digest: "ip", TTLMs: time.Hour.Milliseconds()}
	putFirst := func(s *redis.Store, now time.Time) error {
		_, err := s.PutBan(ctx, siteBan, []opentivec.Identifier{first, ip}, now)
		return err
	}
	join := func(s *redis.Store, now time.Time) error {
		_, err := s.PutBan(ctx, siteBan, []opentivec.Identifier{dev, ip}, now)
		return err
	}
	inherit := func(s *redis.Store, now time.Time) error {
		return s.InheritBan(ctx, host, tenant, first, dev, now)
	}
	lift := func(ban opentivec.Ban) operation {
		return func(s *redis.Store, now time.Time) error {
			bans, err := s.ListBans(ctx, ban.Scope(), now)
			for _, b := range bans {
				err = errors.Join(err, s.LiftEntity(ctx, ban.Scope(), b.ID, now))
			}
			return err
		}
	}
	type testCase struct {
		name         string
		setup        []operation
		outer, inner operation
	}
	cases := []testCase{
		{"lift_during_report", []operation{put(siteBan)}, report, lift(siteBan)},
		{"lift_during_report_after_earlier_report", []operation{put(siteBan), report}, report, lift(siteBan)},
		{"covered_lift_during_report", []operation{put(siteBan), put(tenantBan), report}, report, lift(tenantBan)},
		{"report_during_lift", []operation{put(siteBan), report}, lift(siteBan), report},
		{"lift_during_ban", []operation{report}, put(siteBan), lift(siteBan)},
		{"other_lift_during_ban", []operation{report, put(siteBan)}, put(tenantBan), lift(siteBan)},
		{"ban_during_other_lift", []operation{report, put(siteBan)}, lift(siteBan), put(tenantBan)},
		{"both_lifts", []operation{report, put(siteBan), put(tenantBan)}, lift(siteBan), lift(tenantBan)},
		{"report_during_joining_ban", []operation{putFirst}, join, report},
		{"joining_ban_during_report", []operation{putFirst}, report, join},
		{"lift_during_report_after_join", []operation{putFirst, join}, report, lift(siteBan)},
		{"report_during_lift_after_join", []operation{putFirst, join, report}, lift(siteBan), report},
		{"lift_during_joining_ban", []operation{putFirst, report}, join, lift(siteBan)},
		{"report_during_inherit", []operation{putFirst}, inherit, report},
		{"inherit_during_report", []operation{putFirst}, report, inherit},
		{"lift_during_inherit", []operation{putFirst, report}, inherit, lift(siteBan)},
	}
	type variant struct {
		reportTenant string
		testCase
	}
	var variants []variant
	for _, tc := range cases {
		variants = append(variants, variant{tenant, tc})
	}
	// The device can be reported under another owner than the one that bans it.
	for _, by := range []struct {
		name, reportTenant string
		ban                opentivec.Ban
	}{
		{"site_report", "", siteBan},
		{"other_tenant", tenant, otherBan},
	} {
		for _, tc := range []testCase{
			{"ban_during_report", nil, report, put(by.ban)},
			{"report_during_ban", nil, put(by.ban), report},
			{"lift_during_report", []operation{put(by.ban)}, report, lift(by.ban)},
			{"lift_during_first_report_after_ban", []operation{report, put(by.ban)}, report, lift(by.ban)},
			{"report_during_lift", []operation{put(by.ban), report}, lift(by.ban), report},
			{"first_report_during_lift", []operation{put(by.ban)}, lift(by.ban), report},
			{"lift_during_ban", []operation{report}, put(by.ban), lift(by.ban)},
			{"ban_during_lift", []operation{report, put(by.ban)}, lift(by.ban), put(by.ban)},
		} {
			tc.name = by.name + "/" + tc.name
			variants = append(variants, variant{by.reportTenant, tc})
		}
	}
	for _, tc := range variants {
		for _, tagged := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/cluster_tags=%t", tc.name, tagged), func(t *testing.T) {
				owner = opentivec.Owner(host, tc.reportTenant)
				opts := []redis.Option{redis.WithClusterHashTags(tagged), redis.WithTimeout(10 * time.Second)}
				_, mr := newTestStore(t)
				client := goredis.NewClient(&goredis.Options{Addr: mr.Addr()})
				t.Cleanup(func() { _ = client.Close() })
				s := redis.New(client, opts...)
				inner := redis.New(client, redis.WithClusterHashTags(tagged), redis.WithTimeout(time.Second))
				for n := 0; ; n++ {
					if err := client.FlushDB(ctx).Err(); err != nil {
						t.Fatal(err)
					}
					now := time.Now()
					run := func(s *redis.Store, op operation) {
						t.Helper()
						now = now.Add(time.Millisecond)
						// A conflicting update may be rejected, but must leave the index consistent.
						// The inner operation gives up if it has to wait for the interrupted one.
						err := op(s, now)
						if err != nil && !errors.Is(err, goredis.TxFailedErr) && (s != inner || !errors.Is(err, context.DeadlineExceeded)) {
							t.Fatalf("command %d: %v", n, err)
						}
					}
					for _, op := range tc.setup {
						run(s, op)
					}
					hook := &beforeCommand{n: n, action: func() { run(inner, tc.inner) }}
					hooked := goredis.NewClient(&goredis.Options{Addr: mr.Addr()})
					hooked.AddHook(hook)
					run(redis.New(hooked, opts...), tc.outer)
					_ = hooked.Close()
					if hook.seen <= n {
						if n == 0 {
							t.Fatal("no command was intercepted")
						}
						return
					}

					// Leave the regular index to the unbanned device alone.
					regular, err := client.Keys(ctx, "*dev:net:*").Result()
					if err != nil || len(regular) != 1 {
						t.Fatalf("regular indexes = %v, err=%v", regular, err)
					}
					if err := client.Del(ctx, regular...).Err(); err != nil {
						t.Fatal(err)
					}
					if _, err := s.StoreFingerprint(ctx, owner, "dig-plain", "id-plain", "tok", feats, network, nil, now); err != nil {
						t.Fatal(err)
					}
					flagged, err := s.Flagged(ctx, host, tc.reportTenant, dev, now)
					if err != nil {
						t.Fatal(err)
					}
					want := "id-plain"
					if flagged {
						want = "" // Both devices match, so recovery is ambiguous.
					}
					match, err := s.RecoverFingerprint(ctx, owner, feats, network, nil, nil, now)
					if err != nil || match.ID != want {
						t.Fatalf("command %d: flagged=%t match=%q err=%v, want %q", n, flagged, match.ID, err, want)
					}
				}
			})
		}
	}
}

// Whichever command of a lift fails, repeating the lift must leave the device out of recovery
// unless another ban still covers it.
func TestRepeatedLiftKeepsRecoveryConsistent(t *testing.T) {
	const (
		host    = "example.com"
		tenant  = "acme"
		network = "192.0.2.0/24"
	)
	owner := opentivec.Owner(host, tenant)
	feats := makeFeatures("shared-device")
	dev := opentivec.Identifier{Kind: opentivec.KindDevice, Digest: "dig-lifted", TTLMs: time.Hour.Milliseconds()}
	for _, tagged := range []bool{false, true} {
		for _, applied := range []bool{false, true} {
			for _, stillBanned := range []bool{false, true} {
				t.Run(fmt.Sprintf("cluster_tags=%t/applied=%t/still_banned=%t", tagged, applied, stillBanned), func(t *testing.T) {
					ctx := t.Context()
					opt := redis.WithClusterHashTags(tagged)
					for n := 0; ; n++ {
						s, mr := newTestStore(t, opt)
						now := time.Unix(1_800_000_000, 0)
						mr.SetTime(now)
						ban := opentivec.Ban{Host: host, Tenant: tenant}
						entity, err := s.PutBan(ctx, ban, []opentivec.Identifier{dev}, now)
						if err != nil {
							t.Fatal(err)
						}
						if stillBanned {
							if _, err := s.PutBan(ctx, opentivec.Ban{Host: host, Tenant: tenant, TenantScope: true}, []opentivec.Identifier{dev}, now); err != nil {
								t.Fatal(err)
							}
						}
						if _, err := s.StoreFingerprint(ctx, owner, dev.Digest, "id-lifted", "tok", feats, network, nil, now); err != nil {
							t.Fatal(err)
						}

						seen := 0
						hook := &failOnce{applied: applied, match: func(_, _ string) bool {
							seen++
							return seen == n+1
						}}
						client := goredis.NewClient(&goredis.Options{Addr: mr.Addr()})
						client.AddHook(hook)
						failing := redis.New(client, opt)
						// The failure may be reported or not. Either way a repeated lift completes it.
						_ = failing.LiftEntity(ctx, ban.Scope(), entity, now)
						_ = client.Close()
						if err := s.LiftEntity(ctx, ban.Scope(), entity, now); err != nil {
							t.Fatalf("command %d: repeated lift: %v", n, err)
						}

						dropRegularNetworkIndexes(mr)
						if _, err := s.StoreFingerprint(ctx, owner, "dig-plain", "id-plain", "tok", feats, network, nil, now); err != nil {
							t.Fatal(err)
						}
						want := "id-plain"
						if stillBanned {
							want = "" // Both devices match, so recovery is ambiguous.
						}
						match, err := s.RecoverFingerprint(ctx, owner, feats, network, nil, nil, now)
						if err != nil || match.ID != want {
							t.Fatalf("command %d: match=%q err=%v, want %q", n, match.ID, err, want)
						}
						if !hook.fired {
							if n == 0 {
								t.Fatal("no command failed")
							}
							return
						}
					}
				})
			}
		}
	}
}

// dropRegularNetworkIndexes has the effect of many newer devices on every network.
func dropRegularNetworkIndexes(mr *miniredis.Miniredis) {
	for _, key := range mr.Keys() {
		if strings.Contains(key, "dev:net:") {
			mr.Del(key)
		}
	}
}

// Bans that leave no history for the device and are stored outside the owner's scope must still
// keep it a recovery candidate on networks it reports from later.
func TestRecoverFingerprintFindsJoinedAndInheritedBans(t *testing.T) {
	const (
		site     = "example.com"
		networkA = "192.0.2.0/24"
		networkB = "198.51.100.0/24"
	)
	device := func(digest string) opentivec.Identifier {
		return opentivec.Identifier{Kind: opentivec.KindDevice, Digest: digest, TTLMs: (5 * time.Hour).Milliseconds()}
	}
	ip := opentivec.Identifier{Kind: opentivec.KindIP, Digest: "ip", TTLMs: (5 * time.Hour).Milliseconds()}
	for _, tenant := range []string{"", "acme"} {
		for _, how := range []string{"joined", "inherited"} {
			for _, reportFirst := range []bool{false, true} {
				for _, lifted := range []bool{false, true} {
					for _, tagged := range []bool{false, true} {
						t.Run(fmt.Sprintf("%s/tenant=%q/report_first=%t/lifted=%t/cluster_tags=%t", how, tenant, reportFirst, lifted, tagged), func(t *testing.T) {
							ctx := context.Background()
							now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
							s, mr := newTestStore(t, redis.WithClusterHashTags(tagged))
							mr.SetTime(now)
							owner := opentivec.Owner(site, tenant)
							ban := opentivec.Ban{Host: site, Tenant: tenant}
							feats := makeFeatures("shared-device")
							store := func(digest, id string, f fingerprint.Features, network string) {
								t.Helper()
								now = now.Add(time.Second)
								if _, err := s.StoreFingerprint(ctx, owner, digest, id, "tok", f, network, nil, now); err != nil {
									t.Fatal(err)
								}
							}

							recoverOn := networkB
							if reportFirst {
								recoverOn = networkA // The only report precedes the ban.
								store("dig-second", "id-second", feats, networkA)
							}
							entity, err := s.PutBan(ctx, ban, []opentivec.Identifier{device("dig-first"), ip}, now)
							if err != nil {
								t.Fatal(err)
							}
							if how == "joined" {
								joined, err := s.PutBan(ctx, ban, []opentivec.Identifier{device("dig-second"), ip}, now)
								if err != nil || joined != entity {
									t.Fatalf("joined %q err=%v, want %q", joined, err, entity)
								}
							} else if err := s.InheritBan(ctx, site, tenant, device("dig-first"), device("dig-second"), now); err != nil {
								t.Fatal(err)
							}
							if !reportFirst {
								store("dig-second", "id-second", feats, networkB)
							}
							want := "id-second"
							if lifted {
								if err := s.LiftEntity(ctx, ban.Scope(), entity, now); err != nil {
									t.Fatal(err)
								}
								// A report after the lift must not be taken for a banned one.
								store("dig-second", "id-second", feats, recoverOn)
								want = ""
							}
							dropRegularNetworkIndexes(mr)
							match, err := s.RecoverFingerprint(ctx, owner, feats, recoverOn, nil, nil, now)
							if err != nil || match.ID != want {
								t.Fatalf("match=%+v err=%v, want %q", match, err, want)
							}
						})
					}
				}
			}
		}
	}
}

// One tenant can serve several sites, and each site keeps its own ban.
func TestLiftEntityKeepsDeviceBannedOnAnotherSite(t *testing.T) {
	const network = "192.0.2.0/24"
	for _, tagged := range []bool{false, true} {
		t.Run(fmt.Sprintf("cluster_tags=%t", tagged), func(t *testing.T) {
			ctx := context.Background()
			now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
			s, mr := newTestStore(t, redis.WithClusterHashTags(tagged))
			mr.SetTime(now)
			owner := opentivec.Owner("a.example.com", "acme")
			feats := makeFeatures("shared-device")
			dev := opentivec.Identifier{Kind: opentivec.KindDevice, Digest: "dig-banned", TTLMs: (5 * time.Hour).Milliseconds()}
			entities := make(map[string]string)
			for _, host := range []string{"a.example.com", "b.example.com"} {
				entity, err := s.PutBan(ctx, opentivec.Ban{Host: host, Tenant: "acme"}, []opentivec.Identifier{dev}, now)
				if err != nil {
					t.Fatal(err)
				}
				entities[host] = entity
			}
			store := func(digest, id string, f fingerprint.Features) {
				t.Helper()
				now = now.Add(time.Second)
				if _, err := s.StoreFingerprint(ctx, owner, digest, id, "tok", f, network, nil, now); err != nil {
					t.Fatal(err)
				}
			}
			store(dev.Digest, "id-banned", feats)
			for _, step := range []struct{ host, want string }{{"a.example.com", "id-banned"}, {"b.example.com", ""}} {
				if err := s.LiftEntity(ctx, step.host, entities[step.host], now); err != nil {
					t.Fatal(err)
				}
				dropRegularNetworkIndexes(mr)
				match, err := s.RecoverFingerprint(ctx, owner, feats, network, nil, nil, now)
				if err != nil || match.ID != step.want {
					t.Fatalf("after lift on %s: match=%+v err=%v, want %q", step.host, match, err, step.want)
				}
			}
		})
	}
}

// A ban covers its whole scope, so the owner that reports a device can differ from the one that
// banned it: a visitor can sign in between the two, or be served by several tenants of a site.
func TestRecoverFingerprintFindsBansByOtherOwners(t *testing.T) {
	const (
		site    = "example.com"
		network = "192.0.2.0/24"
	)
	for _, tc := range []struct {
		name         string
		reportTenant string
		ban          opentivec.Ban
		covered      bool
	}{
		{"site_report_tenant_ban", "", opentivec.Ban{Host: site, Tenant: "acme"}, true},
		{"tenant_report_site_ban", "acme", opentivec.Ban{Host: site}, true},
		{"other_tenant_ban", "acme", opentivec.Ban{Host: site, Tenant: "other"}, true},
		{"other_tenant_scope", "acme", opentivec.Ban{Host: site, Tenant: "other", TenantScope: true}, false},
		{"other_site", "", opentivec.Ban{Host: "b.example.com", Tenant: "acme"}, false},
	} {
		for _, reportFirst := range []bool{false, true} {
			for _, lifted := range []bool{false, true} {
				for _, tagged := range []bool{false, true} {
					t.Run(fmt.Sprintf("%s/report_first=%t/lifted=%t/cluster_tags=%t", tc.name, reportFirst, lifted, tagged), func(t *testing.T) {
						ctx := context.Background()
						now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
						s, mr := newTestStore(t, redis.WithClusterHashTags(tagged))
						mr.SetTime(now)
						owner := opentivec.Owner(site, tc.reportTenant)
						feats := makeFeatures("shared-device")
						store := func(digest, id string, f fingerprint.Features) {
							t.Helper()
							now = now.Add(time.Second)
							if _, err := s.StoreFingerprint(ctx, owner, digest, id, "tok", f, network, nil, now); err != nil {
								t.Fatal(err)
							}
						}
						if reportFirst {
							store("dig-banned", "id-banned", feats)
						}
						dev := opentivec.Identifier{Kind: opentivec.KindDevice, Digest: "dig-banned", TTLMs: (5 * time.Hour).Milliseconds()}
						entity, err := s.PutBan(ctx, tc.ban, []opentivec.Identifier{dev}, now)
						if err != nil {
							t.Fatal(err)
						}
						if !reportFirst {
							store("dig-banned", "id-banned", feats)
						}
						want := ""
						if tc.covered && !lifted {
							want = "id-banned"
						}
						if lifted {
							if err := s.LiftEntity(ctx, tc.ban.Scope(), entity, now); err != nil {
								t.Fatal(err)
							}
						}
						dropRegularNetworkIndexes(mr)
						match, err := s.RecoverFingerprint(ctx, owner, feats, network, nil, nil, now)
						if err != nil || match.ID != want {
							t.Fatalf("match=%+v err=%v, want %q", match, err, want)
						}
					})
				}
			}
		}
	}
}

// A device that joined a ban has no ban history, so it stops being flagged when the ban expires.
func TestRecoverFingerprintIgnoresExpiredJoinedBan(t *testing.T) {
	const network = "192.0.2.0/24"
	for _, tagged := range []bool{false, true} {
		t.Run(fmt.Sprintf("cluster_tags=%t", tagged), func(t *testing.T) {
			ctx := t.Context()
			now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
			s, mr := newTestStore(t, redis.WithClusterHashTags(tagged))
			mr.SetTime(now)
			feats := makeFeatures("shared-device")
			store := func(digest, id string, f fingerprint.Features) {
				t.Helper()
				now = now.Add(time.Second)
				if _, err := s.StoreFingerprint(ctx, "example.com", digest, id, "tok", f, network, nil, now); err != nil {
					t.Fatal(err)
				}
			}
			ttl := time.Hour.Milliseconds()
			ip := opentivec.Identifier{Kind: opentivec.KindIP, Digest: "ip", TTLMs: ttl}
			for _, digest := range []string{"dig-first", "dig-joined"} {
				ids := []opentivec.Identifier{{Kind: opentivec.KindDevice, Digest: digest, TTLMs: ttl}, ip}
				if _, err := s.PutBan(ctx, opentivec.Ban{Host: "example.com"}, ids, now); err != nil {
					t.Fatal(err)
				}
			}
			store("dig-joined", "id-joined", feats)
			now = now.Add(2 * time.Hour)
			mr.FastForward(2 * time.Hour)
			mr.SetTime(now)
			// Newer devices push the joined one out of the regular index.
			for i := range 200 {
				id := fmt.Sprintf("other-%03d", i)
				store("dig-"+id, id, makeFeatures(id))
			}
			store("dig-plain", "id-plain", feats)
			match, err := s.RecoverFingerprint(ctx, "example.com", feats, network, nil, nil, now)
			if err != nil || match.ID != "id-plain" {
				t.Fatalf("match=%+v err=%v, want id-plain", match, err)
			}
		})
	}
}

func TestRecoverBannedFingerprint(t *testing.T) {
	const (
		site    = "example.com"
		network = "192.0.2.0/24"
	)
	feats := makeFeatures("same")
	now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		name    string
		tenant  string
		reports []string // devices in the order they report
		bans    map[string]opentivec.Ban
		late    string // device banned for a minute only, so its ban has expired
		account []string
		network string
		want    string
	}{
		{name: "single match", reports: []string{"a"}, want: "a"},
		{name: "none banned", reports: []string{"a", "b"}},
		{name: "one banned", reports: []string{"a", "b"}, bans: map[string]opentivec.Ban{"a": {Host: site}}, want: "a"},
		{name: "latest of several banned", reports: []string{"a", "b", "c"}, bans: map[string]opentivec.Ban{"a": {Host: site}, "b": {Host: site}}, want: "b"},
		{name: "later report of the first device", reports: []string{"a", "b", "a", "c"}, bans: map[string]opentivec.Ban{"a": {Host: site}, "b": {Host: site}}, want: "a"},
		{name: "expired ban", reports: []string{"a", "b"}, late: "a"},
		{name: "account device", reports: []string{"a", "b"}, bans: map[string]opentivec.Ban{"a": {Host: site}}, account: []string{"dig-b"}},
		{name: "banned account device", reports: []string{"a", "b"}, bans: map[string]opentivec.Ban{"a": {Host: site}}, account: []string{"dig-a"}},
		{name: "other network", reports: []string{"a", "b"}, bans: map[string]opentivec.Ban{"a": {Host: site}}, network: "198.51.100.0/24"},
		{name: "tenant ban", tenant: "t1", reports: []string{"a", "b"}, bans: map[string]opentivec.Ban{"a": {Host: site, Tenant: "t1", TenantScope: true}}, want: "a"},
		{name: "site ban for tenant", tenant: "t1", reports: []string{"a", "b"}, bans: map[string]opentivec.Ban{"a": {Host: site, Tenant: "t1"}}, want: "a"},
		{name: "ban on another site", tenant: "t1", reports: []string{"a", "b"}, bans: map[string]opentivec.Ban{"a": {Host: site, Tenant: "t1"}, "b": {Host: "other.example", Tenant: "t1"}}, want: "a"},
	} {
		for _, tagged := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/cluster_tags=%t", tc.name, tagged), func(t *testing.T) {
				ctx := context.Background()
				s, mr := newTestStore(t, redis.WithClusterHashTags(tagged))
				mr.SetTime(now)
				owner := opentivec.Owner(site, tc.tenant)
				at := now
				for _, dev := range tc.reports {
					if _, err := s.StoreFingerprint(ctx, owner, "dig-"+dev, "id-"+dev, "tok-"+dev, feats, network, nil, at); err != nil {
						t.Fatal(err)
					}
					at = at.Add(time.Minute)
				}
				ban := func(dev string, b opentivec.Ban, ttl time.Duration) {
					t.Helper()
					id := opentivec.Identifier{Kind: opentivec.KindDevice, Digest: "dig-" + dev, TTLMs: ttl.Milliseconds()}
					if _, err := s.PutBan(ctx, b, []opentivec.Identifier{id}, at); err != nil {
						t.Fatal(err)
					}
				}
				for dev, b := range tc.bans {
					ban(dev, b, time.Hour)
				}
				if tc.late != "" {
					ban(tc.late, opentivec.Ban{Host: site}, time.Minute)
				}
				at = at.Add(2 * time.Minute)
				mr.FastForward(at.Sub(now))
				on := cmp.Or(tc.network, network)

				match, err := s.RecoverBannedFingerprint(ctx, site, tc.tenant, feats, on, tc.account, nil, at)
				if err != nil {
					t.Fatal(err)
				}
				want := opentivec.RecoverMatch{}
				if tc.want != "" {
					want = opentivec.RecoverMatch{ID: "id-" + tc.want, Device: "dig-" + tc.want, Candidate: feats}
				}
				if !reflect.DeepEqual(match, want) {
					t.Fatalf("RecoverBannedFingerprint = %+v, want %+v", match, want)
				}
				// RecoverFingerprint still requires a unique match.
				match, err = s.RecoverFingerprint(ctx, owner, feats, on, tc.account, nil, at)
				if err != nil || (len(tc.reports) > 1 && match.ID != "") {
					t.Fatalf("RecoverFingerprint = %+v, %v, want no match", match, err)
				}
			})
		}
	}
}

func TestCustomIdentifierRanksAboveIP(t *testing.T) {
	s, _ := newTestStore(t)
	ctx, now := t.Context(), time.Now()
	const host = "example.com"
	ids := []opentivec.Identifier{
		{Kind: opentivec.KindIP, Digest: "ip1", TTLMs: 60000},
		{Kind: "api_key", Digest: "key1", TTLMs: 60000},
	}
	if _, err := s.PutBan(ctx, opentivec.Ban{Host: host}, ids, now); err != nil {
		t.Fatal(err)
	}
	hits, _, err := s.LookupBans(ctx, host, "", ids, now)
	if err != nil || len(hits) != 1 || hits[0].MatchedKind != "api_key" {
		t.Errorf("LookupBans hits=%+v err=%v, want a custom identifier match", hits, err)
	}
	res, err := s.EvalLookupLedgerPipeline(ctx, redis.LedgerPipelineRequest{Host: host, IDs: ids, Now: now})
	if err != nil || len(res.Hits) != 1 || res.Hits[0].MatchedKind != "api_key" {
		t.Errorf("EvalLookupLedgerPipeline hits=%+v err=%v, want a custom identifier match", res.Hits, err)
	}
}

// A lift must not read every active ban of a busy scope, or it can never finish within the
// store timeout. Reassignments written by this version are still honored.
func TestLiftEntityDoesNotReadEveryBanInBusyScope(t *testing.T) {
	for _, tagged := range []bool{false, true} {
		t.Run(fmt.Sprintf("cluster_tags=%t", tagged), func(t *testing.T) {
			ctx := t.Context()
			mr := miniredis.RunT(t)
			client := goredis.NewClient(&goredis.Options{Addr: mr.Addr()})
			t.Cleanup(func() { _ = client.Close() })
			s := redis.New(client, redis.WithClusterHashTags(tagged))
			now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
			ban := opentivec.Ban{Host: "a.com", Source: "test"}
			x := opentivec.Identifier{Kind: opentivec.KindIP, Digest: "x", TTLMs: (10 * time.Second).Milliseconds()}
			y := opentivec.Identifier{Kind: opentivec.KindDevice, Digest: "y", TTLMs: time.Hour.Milliseconds()}
			z := opentivec.Identifier{Kind: opentivec.KindDevice, Digest: "z", TTLMs: time.Hour.Milliseconds()}
			entA, err := s.PutBan(ctx, ban, []opentivec.Identifier{x, y}, now)
			if err != nil {
				t.Fatal(err)
			}
			now = now.Add(time.Minute)
			mr.FastForward(time.Minute)
			entB, err := s.PutBan(ctx, ban, []opentivec.Identifier{x, z}, now)
			if err != nil || entB == entA {
				t.Fatalf("PutBan(B) = %q, %v, want an entity other than %q", entB, err, entA)
			}
			now = now.Add(time.Minute)
			mr.FastForward(time.Minute)

			var index string
			for _, key := range mr.Keys() {
				if strings.Contains(key, "ban:idx:") {
					index = key
				}
			}
			for i := range 1000 {
				if _, err := mr.ZAdd(index, float64(now.Add(time.Hour).UnixMilli()), fmt.Sprintf("other-%d", i)); err != nil {
					t.Fatal(err)
				}
			}
			rec := &pipelineRecorder{}
			client.AddHook(rec)
			for _, ent := range []string{entA, entB} {
				if err := s.LiftEntity(ctx, ban.Scope(), ent, now); err != nil {
					t.Fatal(err)
				}
				flagged, err := s.Flagged(ctx, ban.Host, "", x, now)
				if err != nil || flagged != (ent == entA) {
					t.Fatalf("after lifting %q (A=%q): flagged = %t, %v", ent, entA, flagged, err)
				}
			}
			for _, batch := range rec.batches {
				if len(batch) > 100 {
					t.Fatalf("lift sent a pipeline of %d %s commands", len(batch), batch[0])
				}
			}
		})
	}
}

func TestProbationReportRefreshesNetworkIndex(t *testing.T) {
	ctx := t.Context()
	s, mr := newTestStore(t)
	t0 := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	const owner, dev, id, net = "example.com", "dev-1", "id-1", "203.0.113.0/24"
	base := makeFeatures("base")
	if _, err := s.StoreFingerprint(ctx, owner, dev, id, "tok-orig", base, net, nil, t0); err != nil {
		t.Fatal(err)
	}

	tRec := t0.Add(6 * 24 * time.Hour)
	mr.FastForward(6 * 24 * time.Hour)
	if err := s.MarkRecovered(ctx, owner, dev, "tok-rec", tRec, tRec.Add(opentivec.DefaultDeviceLifetime)); err != nil {
		t.Fatal(err)
	}
	drifted := makeFeatures("base")
	drifted["sc"] = "drifted-sc"
	tProb := tRec.Add(12 * time.Hour)
	mr.FastForward(12 * time.Hour)
	if _, inProb, err := s.StoreFingerprintWithStatus(ctx, owner, dev, id, "tok-rec", drifted, net, nil, tProb); err != nil || !inProb {
		t.Fatalf("StoreFingerprintWithStatus probation: inProb=%t err=%v, want true, nil", inProb, err)
	}
	banID := opentivec.Identifier{Kind: opentivec.KindDevice, Digest: dev, TTLMs: (48 * time.Hour).Milliseconds()}
	if _, err := s.PutBan(ctx, opentivec.Ban{Host: owner}, []opentivec.Identifier{banID}, tProb.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}

	// Past the initial 7-day baseline network window, but within 7 days of the probation report.
	tAfter := t0.Add(7*24*time.Hour + time.Hour)
	mr.FastForward(13 * time.Hour)
	match, err := s.RecoverFingerprint(ctx, owner, base, net, nil, nil, tAfter)
	if err != nil {
		t.Fatal(err)
	}
	if match.ID != id || match.Candidate["sc"] != base["sc"] {
		t.Fatalf("RecoverFingerprint after probation refresh = %+v, want id=%q with baseline preserved", match, id)
	}
}

func TestRecordEgressDedupActivity(t *testing.T) {
	for _, cluster := range []bool{false, true} {
		name := "standalone"
		if cluster {
			name = "cluster"
		}
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			var s *redis.Store
			var mr *miniredis.Miniredis
			if cluster {
				s, mr = newTestStore(t, redis.WithClusterHashTags(true))
			} else {
				s, mr = newTestStore(t)
			}
			now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
			window := 24 * time.Hour

			// Single device rotating its slot (feature tweak or subject rotation) must never
			// occupy more than one active deduplicated slot.
			for i := range 6 {
				stats, err := s.RecordEgressDedupActivity(
					ctx, "a.com", "ip1", "dev-single", fmt.Sprintf("fp:rot-%d", i),
					window, 3, 1, 0, now.Add(time.Duration(i)*time.Minute),
				)
				if err != nil {
					t.Fatalf("rotate %d: %v", i, err)
				}
				if stats.RawDevices != 1 || stats.ActiveDevices != 1 || !stats.DeviceActive || stats.Busy {
					t.Fatalf("rotate %d: got %+v, want raw=1 active=1 deviceActive=true busy=false", i, stats)
				}
			}

			// Five distinct devices sharing one fingerprint slot must collapse to one active slot.
			for i := range 5 {
				stats, err := s.RecordEgressDedupActivity(
					ctx, "a.com", "ip2", fmt.Sprintf("clone-%d", i), "fp:shared",
					window, 3, 1, 0, now.Add(time.Duration(i)*time.Minute),
				)
				if err != nil {
					t.Fatalf("clone %d: %v", i, err)
				}
				if stats.RawDevices != i+1 || stats.ActiveDevices != 1 || stats.Busy {
					t.Fatalf("clone %d: got %+v, want raw=%d active=1 busy=false", i, stats, i+1)
				}
			}
			// Two additional distinct devices with distinct slots bring active slots to 3 -> busy.
			for i, sl := range []string{"fp:other-1", "fp:other-2"} {
				stats, err := s.RecordEgressDedupActivity(
					ctx, "a.com", "ip2", fmt.Sprintf("real-%d", i), sl,
					window, 3, 1, 0, now.Add(time.Duration(10+i)*time.Minute),
				)
				if err != nil {
					t.Fatalf("real %d: %v", i, err)
				}
				wantBusy := i == 1
				if stats.ActiveDevices != i+2 || stats.Busy != wantBusy {
					t.Fatalf("real %d: got %+v, want active=%d busy=%t", i, stats, i+2, wantBusy)
				}
			}
			gotStats, err := s.EgressStats(ctx, "a.com", "ip2", window, now.Add(15*time.Minute))
			if err != nil {
				t.Fatalf("EgressStats: %v", err)
			}
			if gotStats.RawDevices != 7 || gotStats.ActiveDevices != 3 || !gotStats.Busy {
				t.Fatalf("EgressStats = %+v, want raw=7 active=3 busy=true", gotStats)
			}

			// Cross-interval deduplication (minIntervals=2): two clones sharing a slot across two
			// intervals count as 1 active slot; a second distinct slot across two intervals hits threshold=2.
			step := time.Hour
			for _, dev := range []string{"m-clone-1", "m-clone-2"} {
				st, err := s.RecordEgressDedupActivity(ctx, "a.com", "ip3", dev, "fp:same", window, 2, 2, step, now)
				if err != nil || st.DeviceActive || st.ActiveDevices != 0 || st.Busy {
					t.Fatalf("bucket1 %s: st=%+v err=%v", dev, st, err)
				}
			}
			t2 := now.Add(step + time.Minute)
			mr.FastForward(step + time.Minute)
			for _, dev := range []string{"m-clone-1", "m-clone-2"} {
				st, err := s.RecordEgressDedupActivity(ctx, "a.com", "ip3", dev, "fp:same", window, 2, 2, step, t2)
				if err != nil || !st.DeviceActive || st.ActiveDevices != 1 || st.Busy {
					t.Fatalf("bucket2 %s: st=%+v err=%v", dev, st, err)
				}
			}
			st, err := s.RecordEgressDedupActivity(ctx, "a.com", "ip3", "m-real", "fp:distinct", window, 2, 2, step, t2)
			if err != nil || st.DeviceActive || st.ActiveDevices != 1 || st.Busy {
				t.Fatalf("m-real bucket1: st=%+v err=%v", st, err)
			}
			t3 := t2.Add(step + time.Minute)
			mr.FastForward(step + time.Minute)
			st, err = s.RecordEgressDedupActivity(ctx, "a.com", "ip3", "m-real", "fp:distinct", window, 2, 2, step, t3)
			if err != nil || !st.DeviceActive || st.ActiveDevices != 2 || !st.Busy {
				t.Fatalf("m-real bucket2: st=%+v err=%v", st, err)
			}

			// 200 cloned devices sharing one slot must not evict earlier distinct real slots
			// from the 64-entry active set.
			tFlood := t3.Add(time.Minute)
			for i := range 3 {
				st, err := s.RecordEgressDedupActivity(ctx, "a.com", "ip4", fmt.Sprintf("real-%d", i), fmt.Sprintf("fp:real-%d", i), window, 5, 1, 0, tFlood.Add(time.Duration(i)*time.Second))
				if err != nil || st.ActiveDevices != i+1 || st.Busy {
					t.Fatalf("flood real-%d: st=%+v err=%v", i, st, err)
				}
			}
			for i := range 200 {
				st, err := s.RecordEgressDedupActivity(ctx, "a.com", "ip4", fmt.Sprintf("clone-%03d", i), "fp:clone", window, 5, 1, 0, tFlood.Add(time.Duration(10+i)*time.Second))
				if err != nil || st.ActiveDevices != 4 || st.Busy {
					t.Fatalf("flood clone-%d: st=%+v err=%v", i, st, err)
				}
			}
			st, err = s.RecordEgressDedupActivity(ctx, "a.com", "ip4", "real-3", "fp:real-3", window, 5, 1, 0, tFlood.Add(250*time.Second))
			if err != nil || st.ActiveDevices != 5 || !st.Busy {
				t.Fatalf("flood 4th real: st=%+v err=%v", st, err)
			}
			if cluster {
				for _, k := range mr.Keys() {
					if strings.Contains(k, "egress:") && !isClusterTaggedKey(k) {
						t.Fatalf("untagged egress key under cluster hash tags: %q", k)
					}
				}
			}
		})
	}
}

func TestLiftEntityRejectsMismatchedScope(t *testing.T) {
	ctx := t.Context()
	now := time.Unix(1_800_000_000, 0)

	for _, tags := range []bool{false, true} {
		t.Run(fmt.Sprintf("cluster_tags=%t", tags), func(t *testing.T) {
			for _, tc := range []struct {
				name        string
				ban         opentivec.Ban
				wrongScopes []string
			}{
				{
					name:        "tenant scope",
					ban:         opentivec.Ban{Host: "app.example.com", Tenant: "tenant-a", TenantScope: true},
					wrongScopes: []string{opentivec.TenantScope("tenant-b"), opentivec.Owner("app.example.com", ""), ""},
				},
				{
					name:        "site scope",
					ban:         opentivec.Ban{Host: "a.example.com"},
					wrongScopes: []string{opentivec.Owner("b.example.com", ""), opentivec.TenantScope("tenant-a"), ""},
				},
			} {
				t.Run(tc.name, func(t *testing.T) {
					s, mr := newTestStore(t, redis.WithClusterHashTags(tags))
					dev := opentivec.Identifier{Kind: opentivec.KindDevice, Digest: "dev-1", TTLMs: time.Hour.Milliseconds()}
					sub := opentivec.Identifier{Kind: opentivec.KindSubject, Digest: "sub-1", TTLMs: time.Hour.Milliseconds()}
					owner := opentivec.Owner(tc.ban.Host, tc.ban.Tenant)
					if err := s.Link(ctx, owner, dev, sub, time.Hour, true, now); err != nil {
						t.Fatal(err)
					}
					ent, err := s.PutBan(ctx, tc.ban, []opentivec.Identifier{dev, sub}, now)
					if err != nil {
						t.Fatal(err)
					}

					for _, wrong := range tc.wrongScopes {
						if err := s.LiftEntity(ctx, wrong, ent, now.Add(time.Minute)); err == nil {
							t.Fatalf("LiftEntity(%q, %q) = nil, want error", wrong, ent)
						}
					}

					hits, releasedMs, err := s.LookupBans(ctx, tc.ban.Host, tc.ban.Tenant, []opentivec.Identifier{dev}, now.Add(time.Minute))
					if err != nil || len(hits) != 1 || hits[0].Entity != ent || releasedMs != 0 {
						t.Fatalf("LookupBans after rejected lifts: hits=%+v releasedMs=%d err=%v", hits, releasedMs, err)
					}
					if flagged, err := s.Flagged(ctx, tc.ban.Host, tc.ban.Tenant, dev, now.Add(time.Minute)); err != nil || !flagged {
						t.Fatalf("Flagged after rejected lifts: flagged=%t err=%v", flagged, err)
					}
					if linked, err := s.Linked(ctx, owner, []opentivec.Identifier{dev}, nil, now.Add(time.Minute)); err != nil || len(linked) != 1 {
						t.Fatalf("Linked after rejected lifts: linked=%+v err=%v", linked, err)
					}
					if !mr.Exists(s.EntityKey(ent)) {
						t.Fatal("entity key deleted on wrong-scope lift")
					}

					// Own scope succeeds.
					if err := s.LiftEntity(ctx, tc.ban.Scope(), ent, now.Add(2*time.Minute)); err != nil {
						t.Fatalf("own-scope LiftEntity: %v", err)
					}
					hits, releasedMs, err = s.LookupBans(ctx, tc.ban.Host, tc.ban.Tenant, []opentivec.Identifier{dev}, now.Add(2*time.Minute))
					if err != nil || len(hits) != 0 || releasedMs == 0 {
						t.Fatalf("LookupBans after own-scope lift: hits=%+v releasedMs=%d err=%v", hits, releasedMs, err)
					}
				})
			}
		})
	}

	t.Run("cluster lift retry rejects mismatched scope", func(t *testing.T) {
		opt := redis.WithClusterHashTags(true)
		s, mr := newTestStore(t, opt)
		ban := opentivec.Ban{Host: "app.example.com", Tenant: "tenant-a", TenantScope: true}
		dev := opentivec.Identifier{Kind: opentivec.KindDevice, Digest: "dev-retry", TTLMs: time.Hour.Milliseconds()}
		ent, err := s.PutBan(ctx, ban, []opentivec.Identifier{dev}, now)
		if err != nil {
			t.Fatal(err)
		}

		// Simulate an interrupted cluster lift that committed the lift journal (liftKey)
		// before finishing cross-slot history/release cleanup.
		client := goredis.NewClient(&goredis.Options{Addr: mr.Addr()})
		t.Cleanup(func() { _ = client.Close() })
		client.AddHook(&failOnce{match: func(name, key string) bool {
			return name == "del" && strings.Contains(key, "ban:n:")
		}})
		failing := redis.New(client, opt)
		if err := failing.LiftEntity(ctx, ban.Scope(), ent, now); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("first lift: err=%v, want %v", err, context.DeadlineExceeded)
		}

		// A different scope must not finish or delete the lift journal.
		if err := s.LiftEntity(ctx, opentivec.TenantScope("tenant-b"), ent, now); err == nil {
			t.Fatal("expected error on wrong-scope retry of interrupted cluster lift")
		}
		if mr.Exists(s.ReleaseKey(ban.Scope(), dev)) {
			t.Fatal("wrong-scope retry wrote release mark for target scope")
		}

		// The owning scope can still complete the retry cleanly.
		if err := s.LiftEntity(ctx, ban.Scope(), ent, now); err != nil {
			t.Fatalf("own-scope retry: %v", err)
		}
		if !mr.Exists(s.ReleaseKey(ban.Scope(), dev)) {
			t.Fatal("own-scope retry did not write release mark")
		}
	})
}

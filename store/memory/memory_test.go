package memory_test

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"maps"
	"reflect"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/yaklang/opentivec"
	"github.com/yaklang/opentivec/fingerprint"
	"github.com/yaklang/opentivec/store/memory"
)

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

func TestPutLookupJoinAndMatchedKind(t *testing.T) {
	ctx := context.Background()
	s := memory.New()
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

	// Pass IP before Device: MatchedKind must still be the strongest matching identifier (device).
	hits, releasedMs, err := s.LookupBans(ctx, "example.com:443", "t1", []opentivec.Identifier{ip, dev}, now.Add(time.Minute))
	if err != nil {
		t.Fatalf("LookupBans: %v", err)
	}
	if releasedMs != 0 {
		t.Fatalf("expected releasedMs=0, got %d", releasedMs)
	}
	if len(hits) != 1 {
		t.Fatalf("expected 1 hit, got %d", len(hits))
	}
	if hits[0].Entity != ent1 || hits[0].MatchedKind != opentivec.KindDevice || hits[0].Source != "behavior" {
		t.Fatalf("unexpected hit: %+v", hits[0])
	}
	if hits[0].Left != 9*time.Minute {
		t.Fatalf("expected 9m left, got %v", hits[0].Left)
	}

	// Joining existing entity with subject should return same entity ID and extend expiry.
	ent2, err := s.PutBan(ctx, ban, []opentivec.Identifier{dev, subj}, now.Add(time.Minute))
	if err != nil {
		t.Fatalf("PutBan join: %v", err)
	}
	if ent2 != ent1 {
		t.Fatalf("expected joined entity %q, got %q", ent1, ent2)
	}
	hits, _, err = s.LookupBans(ctx, "example.com:443", "t1", []opentivec.Identifier{ip, dev, subj}, now.Add(2*time.Minute))
	if err != nil {
		t.Fatalf("LookupBans after join: %v", err)
	}
	if len(hits) != 1 || hits[0].MatchedKind != opentivec.KindSubject {
		t.Fatalf("expected single hit with subject matched kind, got %+v", hits)
	}
	if hits[0].Left != 14*time.Minute {
		t.Fatalf("expected 14m left after join, got %v", hits[0].Left)
	}

	// Tenant-scoped ban appears after site-scoped ban.
	tenantBan := opentivec.Ban{Host: "other.com", Tenant: "t1", Source: "manual", TenantScope: true}
	tEnt, err := s.PutBan(ctx, tenantBan, []opentivec.Identifier{subj}, now.Add(2*time.Minute))
	if err != nil {
		t.Fatalf("PutBan tenant: %v", err)
	}
	hits, _, err = s.LookupBans(ctx, "example.com:443", "t1", []opentivec.Identifier{subj}, now.Add(3*time.Minute))
	if err != nil {
		t.Fatalf("LookupBans site+tenant: %v", err)
	}
	if len(hits) != 2 || hits[0].Entity != ent1 || hits[1].Entity != tEnt {
		t.Fatalf("expected site hit first then tenant hit, got %+v", hits)
	}
}

func TestSubjectHistoryOnBanExtension(t *testing.T) {
	ctx := t.Context()
	s := memory.New()
	start := time.Unix(1_800_000_000, 0)
	ban := opentivec.Ban{Host: "app.example.com", Tenant: "north"}
	dev := opentivec.Identifier{Kind: opentivec.KindDevice, Digest: "same", TTLMs: 600_000}
	sub := opentivec.Identifier{Kind: opentivec.KindSubject, Digest: "same", TTLMs: 60_000}
	prior := opentivec.Identifier{Kind: opentivec.KindSubject, Digest: "prior", TTLMs: 60_000}
	put := func(at time.Time, ids ...opentivec.Identifier) string {
		t.Helper()
		id, err := s.PutBan(ctx, ban, ids, at)
		if err != nil || id == "" {
			t.Fatalf("PutBan: id=%q err=%v", id, err)
		}
		return id
	}
	put(start.Add(-time.Hour), prior)
	entity := put(start, dev)
	s.SetGrace("grace", time.Minute, start)
	skipped := ban
	skipped.GraceKey = "grace"
	if id, err := s.PutBan(ctx, skipped, []opentivec.Identifier{dev, sub}, start); err != nil || id != "" {
		t.Fatalf("grace should suppress extension: id=%q err=%v", id, err)
	}
	if flagged, err := s.Flagged(ctx, ban.Host, ban.Tenant, sub, start); err != nil || flagged {
		t.Fatalf("unexpected history during grace: flagged=%t err=%v", flagged, err)
	}
	joined := start.Add(time.Minute)
	if put(joined, dev, prior, sub, prior) != entity {
		t.Fatal("expected subjects to join the device ban")
	}
	// The subject pointer expires first. It is still a member of the same ban.
	sub.Label = "updated"
	if put(joined.Add(2*time.Minute), dev, sub, prior) != entity {
		t.Fatal("expected the same entity after extending the subject pointer")
	}
	records, err := s.ListBans(ctx, ban.Scope(), joined.Add(3*time.Minute))
	if err != nil || len(records) != 1 || records[0].Level != 1 || len(records[0].Identifiers) != 3 {
		t.Fatalf("unexpected extended ban: %+v err=%v", records, err)
	}
	after := joined.Add(time.Hour)
	check := func(at time.Time, tenant string, id opentivec.Identifier, want bool) {
		t.Helper()
		got, err := s.Flagged(ctx, "other.example.com", tenant, id, at)
		if err != nil || got != want {
			t.Errorf("Flagged(%s, %s, %v) = %t, %v, want %t", tenant, id.Kind, at, got, err, want)
		}
	}
	check(after, "south", sub, false)
	check(after, "north", sub, true)
	// The prior offense and the extension count towards the next independent ban.
	put(after, prior)
	hits, _, err := s.LookupBans(ctx, ban.Host, ban.Tenant, []opentivec.Identifier{prior}, after)
	if err != nil || len(hits) != 1 || hits[0].Left != 4*time.Minute {
		t.Fatalf("expected level-three ban, got %+v err=%v", hits, err)
	}
	end := joined.Add(7 * 24 * time.Hour)
	check(end.Add(-time.Second), "north", dev, false)
	check(end.Add(-time.Second), "north", sub, true)
	check(end, "north", sub, false)
}

func TestEscalationCapsAndGraceKey(t *testing.T) {
	ctx := context.Background()
	s := memory.New()
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)

	dev := opentivec.Identifier{Kind: opentivec.KindDevice, Digest: "dev-esc", Label: "d", TTLMs: (10 * time.Minute).Milliseconds()}
	ban := opentivec.Ban{Host: "a.com", Source: "behavior"}

	// 1st ban: level 1 -> 10m
	e1, err := s.PutBan(ctx, ban, []opentivec.Identifier{dev}, now)
	if err != nil || e1 == "" {
		t.Fatalf("1st PutBan failed: %q, %v", e1, err)
	}
	recs, err := s.ListBans(ctx, opentivec.SiteScope("a.com"), now)
	if err != nil || len(recs) != 1 || recs[0].Level != 1 {
		t.Fatalf("expected level 1, got %+v, err=%v", recs, err)
	}

	// GraceKey skips PutBan without escalating.
	t2 := now.Add(20 * time.Minute)
	s.SetGrace("grace:1", 5*time.Minute, t2)
	graceBan := ban
	graceBan.GraceKey = "grace:1"
	skipped, err := s.PutBan(ctx, graceBan, []opentivec.Identifier{dev}, t2.Add(time.Minute))
	if err != nil || skipped != "" {
		t.Fatalf("expected grace skip, got %q, %v", skipped, err)
	}

	// 2nd ban after expiry: level 2 -> 20m
	t3 := t2.Add(10 * time.Minute)
	e2, err := s.PutBan(ctx, ban, []opentivec.Identifier{dev}, t3)
	if err != nil || e2 == "" || e2 == e1 {
		t.Fatalf("2nd PutBan failed: %q, %v", e2, err)
	}
	hits, _, err := s.LookupBans(ctx, "a.com", "", []opentivec.Identifier{dev}, t3)
	if err != nil || len(hits) != 1 || hits[0].Left != 20*time.Minute {
		t.Fatalf("expected 20m escalated TTL, got %+v, err=%v", hits, err)
	}

	// 3rd ban after expiry: level 3 -> 40m
	t4 := t3.Add(30 * time.Minute)
	_, err = s.PutBan(ctx, ban, []opentivec.Identifier{dev}, t4)
	if err != nil {
		t.Fatalf("3rd PutBan: %v", err)
	}
	hits, _, _ = s.LookupBans(ctx, "a.com", "", []opentivec.Identifier{dev}, t4)
	if len(hits) != 1 || hits[0].Left != 40*time.Minute {
		t.Fatalf("expected 40m escalated TTL, got %+v", hits)
	}

	// Cap at 7 days and min 1s.
	huge := opentivec.Identifier{Kind: opentivec.KindDevice, Digest: "dev-huge", Label: "h", TTLMs: (10 * 24 * time.Hour).Milliseconds()}
	_, _ = s.PutBan(ctx, ban, []opentivec.Identifier{huge}, t4)
	hits, _, _ = s.LookupBans(ctx, "a.com", "", []opentivec.Identifier{huge}, t4)
	if len(hits) != 1 || hits[0].Left != 7*24*time.Hour {
		t.Fatalf("expected 7d cap, got %+v", hits)
	}

	tiny := opentivec.Identifier{Kind: opentivec.KindDevice, Digest: "dev-tiny", Label: "t", TTLMs: 100}
	_, _ = s.PutBan(ctx, ban, []opentivec.Identifier{tiny}, t4)
	hits, _, _ = s.LookupBans(ctx, "a.com", "", []opentivec.Identifier{tiny}, t4)
	if len(hits) != 1 || hits[0].Left != time.Second {
		t.Fatalf("expected 1s min, got %+v", hits)
	}

	// After 7-day history window, escalation resets to level 1.
	t5 := t4.Add(8 * 24 * time.Hour)
	_, err = s.PutBan(ctx, ban, []opentivec.Identifier{dev}, t5)
	if err != nil {
		t.Fatalf("reset PutBan: %v", err)
	}
	hits, _, _ = s.LookupBans(ctx, "a.com", "", []opentivec.Identifier{dev}, t5)
	if len(hits) != 1 || hits[0].Left != 10*time.Minute {
		t.Fatalf("expected reset to 10m after 7d window, got %+v", hits)
	}
}

func TestFlaggedInheritAndLift(t *testing.T) {
	ctx := context.Background()
	s := memory.New()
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

	// InheritBan copies ban to dev2 for remaining TTL and marks Linked.
	tInherit := now.Add(3 * time.Minute)
	if err := s.InheritBan(ctx, "a.com", "t1", dev1, dev2, tInherit); err != nil {
		t.Fatalf("InheritBan: %v", err)
	}
	hits, _, err := s.LookupBans(ctx, "a.com", "t1", []opentivec.Identifier{dev2}, tInherit)
	if err != nil || len(hits) != 1 || hits[0].Entity != ent {
		t.Fatalf("expected inherited hit on dev2, got %+v, err=%v", hits, err)
	}
	recs, _ := s.ListBans(ctx, opentivec.SiteScope("a.com"), tInherit)
	if len(recs) != 1 || len(recs[0].Identifiers) != 2 || !recs[0].Identifiers[1].Linked {
		t.Fatalf("expected dev2 appended as Linked, got %+v", recs)
	}

	// Flagged is true while banned and after ban expires (within 7d history).
	flagged, err := s.Flagged(ctx, "a.com", "t1", dev1, tInherit)
	if err != nil || !flagged {
		t.Fatalf("expected flagged=true while banned")
	}
	flagged, err = s.Flagged(ctx, "a.com", "t1", dev1, now.Add(20*time.Minute))
	if err != nil || !flagged {
		t.Fatalf("expected flagged=true from 7d history after ban expires")
	}

	if id, err := s.PutBan(ctx, ban, []opentivec.Identifier{dev1, subj}, tInherit); err != nil || id != ent {
		t.Fatalf("append before lift: id=%q err=%v", id, err)
	}
	// LiftEntity clears pointers, history, edges, and writes 10m release mark.
	tLift := now.Add(4 * time.Minute)
	if err := s.LiftEntity(ctx, opentivec.SiteScope("a.com"), ent, tLift); err != nil {
		t.Fatalf("LiftEntity: %v", err)
	}
	if flagged, err := s.Flagged(ctx, "a.com", "t1", subj, tLift); err != nil || flagged {
		t.Fatalf("subject history after lift: flagged=%t err=%v", flagged, err)
	}
	hits, relMs, err := s.LookupBans(ctx, "a.com", "t1", []opentivec.Identifier{dev1, dev2}, tLift.Add(time.Minute))
	if err != nil || len(hits) != 0 {
		t.Fatalf("expected no hits after lift, got %+v, err=%v", hits, err)
	}
	if relMs != tLift.UnixMilli() {
		t.Fatalf("expected releasedMs=%d, got %d", tLift.UnixMilli(), relMs)
	}

	// Release mark expires after 10 minutes.
	_, relMsExpired, _ := s.LookupBans(ctx, "a.com", "t1", []opentivec.Identifier{dev1}, tLift.Add(11*time.Minute))
	if relMsExpired != 0 {
		t.Fatalf("expected release mark expired, got %d", relMsExpired)
	}

	// History cleared -> Flagged is false.
	flagged, _ = s.Flagged(ctx, "a.com", "t1", dev1, tLift.Add(time.Minute))
	if flagged {
		t.Fatalf("expected flagged=false after lift")
	}

	// Edges cleared -> Linked returns nothing for dev1.
	linked, _ := s.Linked(ctx, owner, []opentivec.Identifier{dev1}, nil, tLift.Add(time.Minute))
	if len(linked) != 0 {
		t.Fatalf("expected edges cleared after lift, got %+v", linked)
	}
}

func TestLiftEntityKeepsReassignedIdentifiers(t *testing.T) {
	ctx := t.Context()
	s := memory.New()
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	ban := opentivec.Ban{Host: "a.com", Source: "test"}
	device := func(digest string, ttl time.Duration) opentivec.Identifier {
		return opentivec.Identifier{Kind: opentivec.KindDevice, Digest: digest, TTLMs: ttl.Milliseconds()}
	}
	put := func(ids ...opentivec.Identifier) string {
		t.Helper()
		entity, err := s.PutBan(ctx, ban, ids, now)
		if err != nil {
			t.Fatalf("PutBan: %v", err)
		}
		return entity
	}
	check := func(id opentivec.Identifier, at time.Time, wantOwner string, wantReleasedMs int64, wantKept bool) {
		t.Helper()
		hits, releasedMs, err := s.LookupBans(ctx, ban.Host, "", []opentivec.Identifier{id}, at)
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
		if flagged, err := s.Flagged(ctx, ban.Host, "", id, now.Add(3*time.Hour)); err != nil || flagged != wantKept {
			t.Errorf("%s: flagged=%t err=%v, want %t", id.Digest, flagged, err, wantKept)
		}
		linked, err := s.Linked(ctx, ban.Scope(), []opentivec.Identifier{id}, nil, at)
		if err != nil || (len(linked) == 1) != wantKept {
			t.Errorf("%s: linked=%+v err=%v, want kept=%t", id.Digest, linked, err, wantKept)
		}
	}

	own, shared, brief := device("own", 2*time.Hour), device("shared", time.Hour), device("brief", time.Minute)
	other := device("other", time.Hour)
	for _, id := range []opentivec.Identifier{own, shared, brief} {
		subject := opentivec.Identifier{Kind: opentivec.KindSubject, Digest: "subject-" + id.Digest}
		if err := s.Link(ctx, ban.Scope(), id, subject, time.Hour, false, now); err != nil {
			t.Fatalf("Link: %v", err)
		}
	}
	previous := put(own, shared, brief)
	current := put(other)
	if got := put(other, shared, brief); got != current {
		t.Fatalf("reassignment extended %q, want %q", got, current)
	}

	// The ban of brief has expired by now, but it still belongs to the entity it moved to.
	lifted := now.Add(10 * time.Minute)
	if err := s.LiftEntity(ctx, ban.Scope(), previous, lifted); err != nil {
		t.Fatalf("LiftEntity(previous): %v", err)
	}
	check(shared, lifted, current, 0, true)
	check(own, lifted, "", lifted.UnixMilli(), false)
	check(brief, lifted, "", 0, true)

	if err := s.LiftEntity(ctx, ban.Scope(), current, lifted); err != nil {
		t.Fatalf("LiftEntity(current): %v", err)
	}
	check(shared, lifted, "", lifted.UnixMilli(), false)
	check(brief, lifted, "", lifted.UnixMilli(), false)
}

func TestLiftEntityKeepsExpiredReassignedIdentifier(t *testing.T) {
	for _, tc := range []struct {
		name string
		step time.Duration
	}{
		{name: "before_sweep", step: 25 * time.Second},
		{name: "after_sweep", step: 2 * time.Minute},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			s := memory.New()
			t0 := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
			ban := opentivec.Ban{Host: "a.com", Source: "test"}
			device := func(digest string, ttl time.Duration) opentivec.Identifier {
				return opentivec.Identifier{Kind: opentivec.KindDevice, Digest: digest, TTLMs: ttl.Milliseconds()}
			}
			x := device("x", 10*time.Second)
			y := device("y", time.Hour)
			z := device("z", time.Hour)
			peer := opentivec.Identifier{Kind: opentivec.KindSubject, Digest: "peer-x"}

			if err := s.Link(ctx, ban.Scope(), x, peer, 2*time.Hour, false, t0); err != nil {
				t.Fatalf("Link: %v", err)
			}
			entA, err := s.PutBan(ctx, ban, []opentivec.Identifier{x, y}, t0)
			if err != nil {
				t.Fatalf("PutBan(A): %v", err)
			}

			// x's pointer expires, then x is banned again under a new entity B.
			t1 := t0.Add(tc.step)
			entB, err := s.PutBan(ctx, ban, []opentivec.Identifier{x, z}, t1)
			if err != nil || entB == entA {
				t.Fatalf("PutBan(B): entB=%q entA=%q err=%v", entB, entA, err)
			}

			// B's x pointer also expires while B stays active via z; lifting A must leave x intact.
			t2 := t1.Add(tc.step)
			if err := s.LiftEntity(ctx, ban.Scope(), entA, t2); err != nil {
				t.Fatalf("LiftEntity(A): %v", err)
			}
			if flagged, err := s.Flagged(ctx, ban.Host, "", x, t2); err != nil || !flagged {
				t.Fatalf("Flagged(x) after LiftEntity(A) = %t, err=%v, want true", flagged, err)
			}
			if linked, err := s.Linked(ctx, ban.Scope(), []opentivec.Identifier{x}, nil, t2); err != nil || len(linked) != 1 {
				t.Fatalf("Linked(x) after LiftEntity(A) = %+v, err=%v, want 1", linked, err)
			}
			if _, releasedMs, err := s.LookupBans(ctx, ban.Host, "", []opentivec.Identifier{x}, t2); err != nil || releasedMs != 0 {
				t.Fatalf("LookupBans(x) after LiftEntity(A): releasedMs=%d, err=%v, want 0", releasedMs, err)
			}

			// A third ban on x must escalate to level 3.
			entC, err := s.PutBan(ctx, ban, []opentivec.Identifier{x}, t2)
			if err != nil {
				t.Fatalf("PutBan(C): %v", err)
			}
			recs, err := s.ListBans(ctx, ban.Scope(), t2)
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

			// Lifting the current owner C clears x normally.
			if err := s.LiftEntity(ctx, ban.Scope(), entC, t2); err != nil {
				t.Fatalf("LiftEntity(C): %v", err)
			}
			if flagged, err := s.Flagged(ctx, ban.Host, "", x, t2); err != nil || flagged {
				t.Fatalf("Flagged(x) after LiftEntity(C) = %t, err=%v, want false", flagged, err)
			}
			if _, releasedMs, err := s.LookupBans(ctx, ban.Host, "", []opentivec.Identifier{x}, t2); err != nil || releasedMs != t2.UnixMilli() {
				t.Fatalf("LookupBans(x) after LiftEntity(C): releasedMs=%d, err=%v, want %d", releasedMs, err, t2.UnixMilli())
			}
			_ = entB
		})
	}
}

func TestLiftEntityReassignedAfterRenewalPastHistoryWindow(t *testing.T) {
	ctx := t.Context()
	s := memory.New()
	t0 := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	ban := opentivec.Ban{Host: "a.com", Source: "test"}
	device := func(digest string, ttl time.Duration) opentivec.Identifier {
		return opentivec.Identifier{Kind: opentivec.KindDevice, Digest: digest, TTLMs: ttl.Milliseconds()}
	}
	x := device("x", 10*time.Second)
	y := device("y", 7*24*time.Hour)
	z := device("z", 7*24*time.Hour)
	peer := opentivec.Identifier{Kind: opentivec.KindSubject, Digest: "peer-x"}

	entA, err := s.PutBan(ctx, ban, []opentivec.Identifier{x, y}, t0)
	if err != nil {
		t.Fatalf("PutBan(A): %v", err)
	}
	// Renew A on day 6 before x is reassigned on day 8 so lastEntity must outlive A's renewal.
	t6 := t0.Add(6 * 24 * time.Hour)
	if got, err := s.PutBan(ctx, ban, []opentivec.Identifier{y}, t6); err != nil || got != entA {
		t.Fatalf("renew A: got=%q want=%q err=%v", got, entA, err)
	}
	t8 := t0.Add(8 * 24 * time.Hour)
	entB, err := s.PutBan(ctx, ban, []opentivec.Identifier{x, z}, t8)
	if err != nil || entB == entA {
		t.Fatalf("PutBan(B): entB=%q entA=%q err=%v", entB, entA, err)
	}
	// Advance past B's x pointer and renew both entities on day 12 (before A's day 13 expiry).
	t12 := t0.Add(12 * 24 * time.Hour)
	if got, err := s.PutBan(ctx, ban, []opentivec.Identifier{y}, t12); err != nil || got != entA {
		t.Fatalf("renew A day 12: got=%q want=%q err=%v", got, entA, err)
	}
	if got, err := s.PutBan(ctx, ban, []opentivec.Identifier{z}, t12); err != nil || got != entB {
		t.Fatalf("renew B day 12: got=%q want=%q err=%v", got, entB, err)
	}
	t16 := t0.Add(16 * 24 * time.Hour)
	if err := s.Link(ctx, ban.Scope(), x, peer, 2*time.Hour, false, t16); err != nil {
		t.Fatalf("Link: %v", err)
	}
	recs, err := s.ListBans(ctx, ban.Scope(), t16)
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
	if err := s.LiftEntity(ctx, ban.Scope(), entA, t16); err != nil {
		t.Fatalf("LiftEntity(A): %v", err)
	}
	if linked, err := s.Linked(ctx, ban.Scope(), []opentivec.Identifier{x}, nil, t16); err != nil || len(linked) != 1 {
		t.Fatalf("Linked(x) after LiftEntity(A) = %+v, err=%v, want 1", linked, err)
	}
	if _, releasedMs, err := s.LookupBans(ctx, ban.Host, "", []opentivec.Identifier{x}, t16); err != nil || releasedMs != 0 {
		t.Fatalf("LookupBans(x) after LiftEntity(A): releasedMs=%d, err=%v, want 0", releasedMs, err)
	}
}

func TestReassignedSubjectReturningToOriginalEntityHistory(t *testing.T) {
	ctx := t.Context()
	s := memory.New()
	t0 := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	ban := opentivec.Ban{Host: "a.com", Source: "test"}
	sub := opentivec.Identifier{Kind: opentivec.KindSubject, Digest: "u1", TTLMs: (10 * time.Second).Milliseconds()}
	y := opentivec.Identifier{Kind: opentivec.KindDevice, Digest: "y", TTLMs: time.Hour.Milliseconds()}
	z := opentivec.Identifier{Kind: opentivec.KindDevice, Digest: "z", TTLMs: time.Hour.Milliseconds()}

	entA, err := s.PutBan(ctx, ban, []opentivec.Identifier{y}, t0)
	if err != nil {
		t.Fatalf("PutBan(A): %v", err)
	}
	if got, err := s.PutBan(ctx, ban, []opentivec.Identifier{y, sub}, t0); err != nil || got != entA {
		t.Fatalf("join A: got=%q want=%q err=%v", got, entA, err)
	}
	// sub expires, joins B.
	t1 := t0.Add(20 * time.Second)
	entB, err := s.PutBan(ctx, ban, []opentivec.Identifier{sub, z}, t1)
	if err != nil || entB == entA {
		t.Fatalf("PutBan(B): entB=%q entA=%q err=%v", entB, entA, err)
	}
	// sub expires in B (20s at level 2), returns to A with y.
	t2 := t1.Add(30 * time.Second)
	if got, err := s.PutBan(ctx, ban, []opentivec.Identifier{y, sub}, t2); err != nil || got != entA {
		t.Fatalf("return to A: got=%q want=%q err=%v", got, entA, err)
	}
	// sub expires in A (10s at A's level 1), next independent ban escalates to level 4 (80s).
	t3 := t2.Add(20 * time.Second)
	entC, err := s.PutBan(ctx, ban, []opentivec.Identifier{sub}, t3)
	if err != nil {
		t.Fatalf("PutBan(C): %v", err)
	}
	hits, _, err := s.LookupBans(ctx, ban.Host, "", []opentivec.Identifier{sub}, t3)
	if err != nil || len(hits) != 1 || hits[0].Entity != entC || hits[0].Left != 80*time.Second {
		t.Fatalf("LookupBans(C) = %+v, err=%v, want entity=%q left=80s", hits, err, entC)
	}
	recs, err := s.ListBans(ctx, ban.Scope(), t3)
	if err != nil {
		t.Fatalf("ListBans: %v", err)
	}
	for _, rec := range recs {
		if rec.ID == entC && rec.Level != 4 {
			t.Fatalf("PutBan(C) level = %d, want 4", rec.Level)
		}
	}
}

func TestLinkSpreadAndCap(t *testing.T) {
	ctx := context.Background()
	s := memory.New()
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	owner := "a.com"

	dev := opentivec.Identifier{Kind: opentivec.KindDevice, Digest: "d1", Label: "d1"}
	subj := opentivec.Identifier{Kind: opentivec.KindSubject, Digest: "u1", Label: "u1"}
	ip := opentivec.Identifier{Kind: opentivec.KindIP, Digest: "ip1", Label: "1.2.3.4"}

	_ = s.Link(ctx, owner, dev, subj, time.Hour, true, now)
	_ = s.Link(ctx, owner, dev, ip, time.Hour, true, now)

	// Device spreads to subject and ip.
	got, err := s.Linked(ctx, owner, []opentivec.Identifier{dev}, nil, now)
	if err != nil || len(got) != 2 {
		t.Fatalf("expected 2 linked from device, got %+v, err=%v", got, err)
	}
	for _, id := range got {
		if !id.Linked {
			t.Fatalf("expected Linked=true on %+v", id)
		}
	}

	// Subject spreads to device only.
	got, _ = s.Linked(ctx, owner, []opentivec.Identifier{subj}, nil, now)
	if len(got) != 1 || got[0].Kind != opentivec.KindDevice {
		t.Fatalf("expected 1 device linked from subject, got %+v", got)
	}

	// IP never spreads.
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
	s := memory.New()
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	owner := "t:1"

	f1 := makeFeatures("machine-a")
	churn, err := s.StoreFingerprint(ctx, owner, "dig-a", "id-a", "tok-a", f1, "1.2.3.0", nil, now)
	if err != nil || churn != 0 {
		t.Fatalf("initial StoreFingerprint: churn=%d, err=%v", churn, err)
	}

	// Unique recovery via network returns matched baseline Candidate features.
	match, err := s.RecoverFingerprint(ctx, owner, f1, "1.2.3.0", nil, nil, now.Add(time.Hour))
	if err != nil || match.ID != "id-a" || match.Device != "dig-a" || match.Account || len(match.Candidate) != len(f1) {
		t.Fatalf("expected network recovery match with Candidate, got %+v, err=%v", match, err)
	}

	// Recovery via accountDevices sets Account=true, and duplicate in network does not conflict.
	match, err = s.RecoverFingerprint(ctx, owner, f1, "1.2.3.0", []string{"dig-a"}, nil, now.Add(time.Hour))
	if err != nil || match.ID != "id-a" || !match.Account {
		t.Fatalf("expected account recovery match, got %+v, err=%v", match, err)
	}

	// Conflict abort: another distinct device ID with identical fingerprint on same network.
	_, err = s.StoreFingerprint(ctx, owner, "dig-b", "id-b", "tok-b", f1, "1.2.3.0", nil, now.Add(2*time.Hour))
	if err != nil {
		t.Fatalf("StoreFingerprint b: %v", err)
	}
	match, err = s.RecoverFingerprint(ctx, owner, f1, "1.2.3.0", nil, nil, now.Add(3*time.Hour))
	if err != nil || match.ID != "" {
		t.Fatalf("expected strict abort on conflict, got %+v, err=%v", match, err)
	}

	// Churn detection when features change drastically.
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
	s := memory.New()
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
	s := memory.New()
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

func TestTwinProbationMultiRecoveryAndBaselineIsolation(t *testing.T) {
	ctx := t.Context()
	s := memory.New()
	tOrig := time.Date(2026, 12, 10, 10, 0, 0, 0, time.UTC)
	tRec := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)

	// Establish baseline fingerprint for dev1 (A).
	fA := makeFeatures("orig-a")
	if _, err := s.StoreFingerprint(ctx, "a.com", "dev1", "id-dev1", "tok-orig", fA, "1.2.3.0", nil, tOrig); err != nil {
		t.Fatalf("StoreFingerprint A: %v", err)
	}

	// B and C recover dev1 in the SAME second with distinct credential digests.
	expires := tRec.Add(opentivec.DefaultDeviceLifetime)
	if err := s.MarkRecovered(ctx, "a.com", "dev1", "tok-b", tRec, expires); err != nil {
		t.Fatalf("MarkRecovered B: %v", err)
	}
	if err := s.MarkRecovered(ctx, "a.com", "dev1", "tok-c", tRec, expires); err != nil {
		t.Fatalf("MarkRecovered C: %v", err)
	}

	// B reports drifted probation fingerprint (low-weight display features changed).
	fB := makeFeatures("orig-a")
	fB["sc"] = "drifted-sc"
	fB["sa"] = "drifted-sa"
	fB["lg"] = "drifted-lg"
	if _, inProb, err := s.StoreFingerprintWithStatus(ctx, "a.com", "dev1", "id-dev1", "tok-b", fB, "1.2.3.0", nil, tRec); err != nil || !inProb {
		t.Fatalf("StoreFingerprintWithStatus probation B: expected inProb=true, got %v, err=%v", inProb, err)
	}
	if _, inProbOrig, err := s.StoreFingerprintWithStatus(ctx, "a.com", "dev1", "id-dev1", "tok-orig", fA, "1.2.3.0", nil, tRec); err != nil || inProbOrig {
		t.Fatalf("StoreFingerprintWithStatus original A: expected inProb=false, got %v, err=%v", inProbOrig, err)
	}

	// Confirmed baseline MUST remain A's unpolluted fingerprint, not B's probation observation.
	match, err := s.RecoverFingerprint(ctx, "a.com", fA, "1.2.3.0", nil, nil, tRec.Add(10*time.Second))
	if err != nil || match.ID != "id-dev1" || match.Candidate["sc"] != fA["sc"] {
		t.Fatalf("expected baseline Candidate to remain fA (got sc=%q, want %q)", match.Candidate["sc"], fA["sc"])
	}

	// Without original A returning, B accesses again -> proves B is still active while C recovered later -> C is marked conflicted!
	twinB, err := s.CheckTwin(ctx, "a.com", "dev1", "tok-b", tRec, tRec.Add(time.Minute))
	if err != nil || twinB {
		t.Fatalf("expected twin=false for B before A returns, got %v, err=%v", twinB, err)
	}
	twinC, err := s.CheckTwin(ctx, "a.com", "dev1", "tok-c", tRec, tRec.Add(2*time.Minute))
	if err != nil || !twinC {
		t.Fatalf("expected twin=true for contending C after B stayed active, got %v, err=%v", twinC, err)
	}

	// Now original browser A shows up with older token: marks B conflicted too, returns false for A itself.
	twinA, err := s.CheckTwin(ctx, "a.com", "dev1", "tok-orig", tOrig, tRec.Add(3*time.Minute))
	if err != nil || twinA {
		t.Fatalf("expected twin=false for original browser A, got %v, err=%v", twinA, err)
	}
	twinBAfterA, err := s.CheckTwin(ctx, "a.com", "dev1", "tok-b", tRec, tRec.Add(4*time.Minute))
	if err != nil || !twinBAfterA {
		t.Fatalf("expected twin=true for B after original A returned, got %v, err=%v", twinBAfterA, err)
	}

	// After 7-day probation expires without split on another device dev2, observation promotes to baseline.
	if _, err := s.StoreFingerprint(ctx, "a.com", "dev2", "id-dev2", "tok-2-orig", fA, "1.2.4.0", nil, tOrig); err != nil {
		t.Fatal(err)
	}
	if err := s.MarkRecovered(ctx, "a.com", "dev2", "tok-2-rec", tRec, expires); err != nil {
		t.Fatal(err)
	}
	_, _ = s.StoreFingerprint(ctx, "a.com", "dev2", "id-dev2", "tok-2-rec", fB, "1.2.4.0", nil, tRec.Add(time.Hour))
	// Still isolated during 7d probation:
	mDuring, _ := s.RecoverFingerprint(ctx, "a.com", fA, "1.2.4.0", nil, nil, tRec.Add(2*time.Hour))
	if mDuring.Candidate["sc"] != fA["sc"] {
		t.Fatalf("expected baseline isolated during probation, got %q", mDuring.Candidate["sc"])
	}
	// After 8 days, probation expired unsplit -> new report promotes to baseline:
	_, _ = s.StoreFingerprint(ctx, "a.com", "dev2", "id-dev2", "tok-2-rec", fB, "1.2.4.0", nil, tRec.Add(8*24*time.Hour))
	mAfter, _ := s.RecoverFingerprint(ctx, "a.com", fB, "1.2.4.0", nil, nil, tRec.Add(8*24*time.Hour+time.Minute))
	if mAfter.Candidate["sc"] != fB["sc"] {
		t.Fatalf("expected baseline promoted after probation expiry, got %q", mAfter.Candidate["sc"])
	}
}

func TestRecoveryCapacityAndConflictLifetime(t *testing.T) {
	ctx := t.Context()
	s := memory.New()
	issued := time.Unix(1700000000, 0)
	expires := issued.Add(12 * 24 * time.Hour)
	mark := func(tok string) error {
		return s.MarkRecovered(ctx, "site", "dev", tok, issued, expires)
	}
	for i := range 16 {
		if err := mark(fmt.Sprint(i)); err != nil {
			t.Fatal(err)
		}
	}
	if err := mark("overflow"); !errors.Is(err, opentivec.ErrRecoveryCapacity) {
		t.Fatalf("17th registration returned %v", err)
	}
	if _, err := s.CheckTwin(ctx, "site", "dev", "original", issued.Add(-time.Minute), issued); err != nil {
		t.Fatal(err)
	}
	if err := mark("0"); err != nil {
		t.Fatal(err)
	}
	last := expires.Add(999 * time.Millisecond)
	if twin, err := s.CheckTwin(ctx, "site", "dev", "0", issued, last); err != nil || !twin {
		t.Fatalf("oldest conflict lost before credential expired: twin=%v err=%v", twin, err)
	}
	if _, isolated, err := s.StoreFingerprintWithStatus(ctx, "site", "dev", "id", "0", makeFeatures("late"), "", nil, last); err != nil || !isolated {
		t.Fatalf("late conflicted report entered the baseline: isolated=%v err=%v", isolated, err)
	}
	if err := s.MarkRecovered(ctx, "site", "dev", "new", last, last.Add(time.Hour)); !errors.Is(err, opentivec.ErrRecoveryCapacity) {
		t.Fatalf("last valid second freed a capacity slot: %v", err)
	}
	if err := s.MarkRecovered(ctx, "site", "dev", "new", expires.Add(time.Second), expires.Add(time.Hour)); err != nil {
		t.Fatalf("expired credentials still consume capacity: %v", err)
	}
}

func TestBusyEgress(t *testing.T) {
	ctx := context.Background()
	s := memory.New()
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	window := 24 * time.Hour

	for i := range 4 {
		busy, err := s.RecordEgressDevice(ctx, "a.com", "ip1", fmt.Sprintf("d%d", i), window, 5, now)
		if err != nil || busy {
			t.Fatalf("device %d: expected busy=false, got %v, err=%v", i, busy, err)
		}
	}
	// Duplicate device does not trigger threshold.
	busy, _ := s.RecordEgressDevice(ctx, "a.com", "ip1", "d0", window, 5, now.Add(time.Minute))
	if busy {
		t.Fatalf("duplicate device should not trigger busy")
	}
	// 5th distinct device triggers busy.
	busy, err := s.RecordEgressDevice(ctx, "a.com", "ip1", "d4", window, 5, now.Add(2*time.Minute))
	if err != nil || !busy {
		t.Fatalf("5th device: expected busy=true, got %v, err=%v", busy, err)
	}
	isBusy, err := s.IsBusyEgress(ctx, "a.com", "ip1", now.Add(time.Hour))
	if err != nil || !isBusy {
		t.Fatalf("expected IsBusyEgress=true, got %v, err=%v", isBusy, err)
	}
	// Expires after window.
	isBusy, _ = s.IsBusyEgress(ctx, "a.com", "ip1", now.Add(25*time.Hour))
	if isBusy {
		t.Fatalf("expected IsBusyEgress=false after window")
	}
}

func TestBusyEgressThresholdAboveTrackingFloor(t *testing.T) {
	ctx := context.Background()
	s := memory.New()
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

func TestConcurrentAccess(t *testing.T) {
	ctx := context.Background()
	s := memory.New()
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)

	var wg sync.WaitGroup
	for i := range 16 {
		wg.Add(1)
		go func(n int) {
			defer wg.Done()
			id := opentivec.Identifier{
				Kind:   opentivec.KindDevice,
				Digest: fmt.Sprintf("dev-%d", n),
				Label:  "d",
				TTLMs:  (5 * time.Minute).Milliseconds(),
			}
			ent, _ := s.PutBan(ctx, opentivec.Ban{Host: "a.com"}, []opentivec.Identifier{id}, now)
			_, _, _ = s.LookupBans(ctx, "a.com", "", []opentivec.Identifier{id}, now)
			_, _ = s.ListBans(ctx, "a.com", now)
			_ = s.LiftEntity(ctx, "a.com", ent, now)
		}(i)
	}
	wg.Wait()
}

func TestSweepDropsExpiredChurnsAndRecoveries(t *testing.T) {
	ctx := context.Background()
	s := memory.New()
	t0 := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)

	if err := s.MarkRecovered(ctx, "o", "dev-r", "tok-r", t0, t0.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	for i, seed := range []string{"a", "b"} {
		if _, err := s.StoreFingerprint(ctx, "o", "dev-c", "id-c", "", makeFeatures(seed), "", nil, t0.Add(time.Duration(i)*time.Second)); err != nil {
			t.Fatal(err)
		}
	}
	if churns, recs := memory.ProbationStateSize(s); churns != 1 || recs != 1 {
		t.Fatalf("before expiry: churns=%d recoveries=%d, want 1/1", churns, recs)
	}

	later := t0.Add(25 * time.Hour)
	if _, err := s.StoreFingerprint(ctx, "o", "dev-z", "id-z", "", makeFeatures("z"), "", nil, later); err != nil {
		t.Fatal(err)
	}
	if churns, recs := memory.ProbationStateSize(s); churns != 0 || recs != 0 {
		t.Fatalf("after expiry: churns=%d recoveries=%d, want 0/0", churns, recs)
	}
}

func TestCheckTwinTokenlessMarksEveryNewerProbation(t *testing.T) {
	ctx := context.Background()
	t0 := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	newer := []string{"tok-2", "tok-3", "tok-4", "tok-5"}
	for range 100 {
		s := memory.New()
		if err := s.MarkRecovered(ctx, "o", "dev", "tok-1", t0, t0.Add(time.Hour)); err != nil {
			t.Fatal(err)
		}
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
}

func TestDeviceRisk(t *testing.T) {
	s := memory.New()
	testDeviceRisk(t, s, s, func(time.Duration) {})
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

func TestLiftEntityClearsEveryOwner(t *testing.T) {
	ctx := t.Context()
	s := memory.New()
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
}

func TestReleaseMarkFollowsBanScope(t *testing.T) {
	ctx := t.Context()
	s := memory.New()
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
		tc.ban.GraceKey = "a.com|" + tc.id.Kind + "|" + tc.id.Digest
		if entity, err := s.PutBan(ctx, tc.ban, []opentivec.Identifier{tc.id}, now); err != nil || (entity == "") != tc.suppressed {
			t.Errorf("PutBan(%+v, %s): id=%q err=%v, want suppressed=%t", tc.ban, tc.id.Digest, entity, err, tc.suppressed)
		}
	}
}

func TestSweepDropsExpiredState(t *testing.T) {
	ctx := t.Context()
	now := time.Unix(1_800_000_000, 0)
	// populate writes at least one entry of every kind for the visitor named by seed.
	populate := func(s *memory.Store, seed string, now time.Time) {
		t.Helper()
		host := seed + ".example.com"
		dev := opentivec.Identifier{Kind: opentivec.KindDevice, Digest: seed, TTLMs: 60_000}
		other := opentivec.Identifier{Kind: opentivec.KindDevice, Digest: "other-" + seed, TTLMs: 60_000}
		lifted, err := s.PutBan(ctx, opentivec.Ban{Host: host}, []opentivec.Identifier{other}, now)
		if err != nil {
			t.Fatal(err)
		}
		if err := s.LiftEntity(ctx, opentivec.SiteScope(host), lifted, now); err != nil {
			t.Fatal(err)
		}
		if _, err := s.PutBan(ctx, opentivec.Ban{Host: host}, []opentivec.Identifier{dev}, now); err != nil {
			t.Fatal(err)
		}
		if err := s.Link(ctx, host, dev, other, time.Hour, false, now); err != nil {
			t.Fatal(err)
		}
		if _, err := s.StoreFingerprint(ctx, host, seed, seed, "", makeFeatures(seed), "10.0.0.0", nil, now); err != nil {
			t.Fatal(err)
		}
		if _, err := s.RecordEgressDevice(ctx, host, "ip", seed, time.Hour, 1, now); err != nil {
			t.Fatal(err)
		}
		s.SetGrace(seed, time.Minute, now)
	}

	s := memory.New()
	populate(s, "a", now)
	populate(s, "b", now)
	later := now.Add(31 * 24 * time.Hour)
	populate(s, "c", later)
	for kind, size := range s.StateSize() {
		if size != 1 {
			t.Errorf("%s: %d entries tracked after expiry, want only the live one", kind, size)
		}
	}
}

func TestEveryWriterSweeps(t *testing.T) {
	ctx := t.Context()
	now := time.Unix(1_800_000_000, 0)
	later := now.Add(31 * 24 * time.Hour)
	dev := opentivec.Identifier{Kind: opentivec.KindDevice, Digest: "d", TTLMs: 60_000}
	for name, write := range map[string]func(*memory.Store) error{
		"PutBan": func(s *memory.Store) error {
			_, err := s.PutBan(ctx, opentivec.Ban{Host: "a.com"}, []opentivec.Identifier{dev}, later)
			return err
		},
		"Link": func(s *memory.Store) error { return s.Link(ctx, "a.com", dev, dev, time.Hour, false, later) },
		"RecordEgressDevice": func(s *memory.Store) error {
			_, err := s.RecordEgressDevice(ctx, "a.com", "ip", "d", time.Hour, 1, later)
			return err
		},
		"SetGrace": func(s *memory.Store) error { s.SetGrace("later", time.Hour, later); return nil },
	} {
		t.Run(name, func(t *testing.T) {
			s := memory.New()
			if _, err := s.StoreFingerprint(ctx, "a.com", "d", "d", "", makeFeatures("d"), "", nil, now); err != nil {
				t.Fatal(err)
			}
			if err := write(s); err != nil {
				t.Fatal(err)
			}
			if size := s.StateSize()["fingerprints"]; size != 0 {
				t.Fatalf("%d expired fingerprints left", size)
			}
		})
	}
}

func TestSweepKeepsLiveState(t *testing.T) {
	ctx := t.Context()
	s := memory.New()
	now := time.Unix(1_800_000_000, 0)
	dev := opentivec.Identifier{Kind: opentivec.KindDevice, Digest: "d", TTLMs: 60_000}
	entity, err := s.PutBan(ctx, opentivec.Ban{Host: "a.com"}, []opentivec.Identifier{dev}, now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.StoreFingerprint(ctx, "a.com", "d", "d", "", makeFeatures("d"), "", nil, now); err != nil {
		t.Fatal(err)
	}

	// The ban has expired, but its history and fingerprint have not.
	now = now.Add(6 * 24 * time.Hour)
	s.SetGrace("sweep", time.Minute, now)
	if flagged, err := s.Flagged(ctx, "a.com", "", dev, now); err != nil || !flagged {
		t.Fatalf("expected live history: flagged=%t err=%v", flagged, err)
	}
	if risk, err := s.DeviceRisk(ctx, "a.com", "d", "", now); err != nil || len(risk.Features) == 0 {
		t.Fatalf("expected a live fingerprint, got %+v, err=%v", risk, err)
	}
	// Lifting an expired ban still clears the history it left.
	if err := s.LiftEntity(ctx, opentivec.SiteScope("a.com"), entity, now); err != nil {
		t.Fatal(err)
	}
	if flagged, err := s.Flagged(ctx, "a.com", "", dev, now); err != nil || flagged {
		t.Fatalf("expected no history after lift: flagged=%t err=%v", flagged, err)
	}
}

func TestShorterExtensionKeepsBan(t *testing.T) {
	ctx := t.Context()
	s := memory.New()
	now := time.Unix(1_800_000_000, 0)
	ban := opentivec.Ban{Host: "example.com"}
	id := opentivec.Identifier{Kind: opentivec.KindDevice, Digest: "d"}
	left := func(at time.Time) time.Duration {
		t.Helper()
		hits, _, err := s.LookupBans(ctx, ban.Host, "", []opentivec.Identifier{id}, at)
		if err != nil || len(hits) > 1 {
			t.Fatalf("LookupBans: hits=%+v err=%v", hits, err)
		}
		if len(hits) == 0 {
			return 0
		}
		return hits[0].Left
	}
	for _, ttl := range []time.Duration{time.Hour, time.Minute} {
		id.TTLMs = ttl.Milliseconds()
		if _, err := s.PutBan(ctx, ban, []opentivec.Identifier{id}, now); err != nil {
			t.Fatal(err)
		}
	}
	if got := left(now.Add(30 * time.Minute)); got != 30*time.Minute {
		t.Errorf("a shorter extension left %v, want 30m", got)
	}

	id.TTLMs = (2 * time.Hour).Milliseconds()
	if _, err := s.PutBan(ctx, ban, []opentivec.Identifier{id}, now); err != nil {
		t.Fatal(err)
	}
	if got := left(now.Add(90 * time.Minute)); got != 30*time.Minute {
		t.Errorf("a longer extension left %v, want 30m", got)
	}
	if got := left(now.Add(2 * time.Hour)); got != 0 {
		t.Errorf("ban still has %v left after its expiry", got)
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
	ctx := t.Context()
	s := memory.New()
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
	ctx := t.Context()
	s := memory.New()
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
	for _, existing := range []bool{false, true} {
		s := memory.New()
		now := time.Unix(1_800_000_000, 0)
		put := func(ids ...opentivec.Identifier) string {
			t.Helper()
			entity, err := s.PutBan(ctx, opentivec.Ban{Host: host}, ids, now)
			if err != nil {
				t.Fatal(err)
			}
			return entity
		}
		if existing {
			put(device("d", 10*time.Minute))
		}
		entity := put(device("d", time.Hour), device("d", time.Minute))
		now = now.Add(time.Hour - time.Second)
		checkBans(t, s, host, map[string][]string{entity: {"d"}}, now)
		now = now.Add(time.Second)
		checkBans(t, s, host, map[string][]string{}, now)
	}
}

func TestListBansOmitsEntityWithoutBannedIdentifiers(t *testing.T) {
	ctx := t.Context()
	s := memory.New()
	now := time.Unix(1_800_000_000, 0)
	const host = "example.com"
	put := func(ids ...opentivec.Identifier) string {
		t.Helper()
		entity, err := s.PutBan(ctx, opentivec.Ban{Host: host}, ids, now)
		if err != nil {
			t.Fatal(err)
		}
		return entity
	}
	device := func(digest string, ttl time.Duration) opentivec.Identifier {
		return opentivec.Identifier{Kind: opentivec.KindDevice, Digest: digest, TTLMs: ttl.Milliseconds()}
	}
	left := put(device("c", time.Hour), device("d", 10*time.Minute))
	joined := put(device("a", 10*time.Minute))
	put(device("a", 10*time.Minute), device("c", time.Minute))
	checkBans(t, s, host, map[string][]string{joined: {"a", "c"}, left: {"d"}}, now)

	now = now.Add(30 * time.Minute)
	recs, err := s.ListBans(ctx, opentivec.SiteScope(host), now)
	if err != nil || len(recs) != 1 || recs[0].ID != joined {
		t.Errorf("listed bans = %+v, err=%v, want only %s", recs, err, joined)
	}
}

func TestListBansOmitsReassignedIdentifiers(t *testing.T) {
	ctx := t.Context()
	s := memory.New()
	now := time.Unix(1_800_000_000, 0)
	const host = "example.com"
	put := func(ids ...opentivec.Identifier) string {
		t.Helper()
		entity, err := s.PutBan(ctx, opentivec.Ban{Host: host}, ids, now)
		if err != nil {
			t.Fatal(err)
		}
		return entity
	}
	device := func(digest string, ttl time.Duration) opentivec.Identifier {
		return opentivec.Identifier{Kind: opentivec.KindDevice, Digest: digest, TTLMs: ttl.Milliseconds()}
	}
	first := put(device("a", time.Hour), device("b", 10*time.Minute))
	now = now.Add(20 * time.Minute)
	second := put(device("b", time.Hour))
	checkBans(t, s, host, map[string][]string{first: {"a"}, second: {"b"}}, now)
}

func TestMarkRecoveredRejectsNonPositiveLifetime(t *testing.T) {
	ctx := t.Context()
	s := memory.New()
	now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)

	if err := s.MarkRecovered(ctx, "o", "dev", "tok-1", now, now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	for _, exp := range []time.Time{now, now.Add(-time.Hour)} {
		if err := s.MarkRecovered(ctx, "o", "dev", "tok-bad", now, exp); err == nil {
			t.Errorf("expiresAt %v accepted, want error", exp)
		}
		if _, isolated, err := s.StoreFingerprintWithStatus(ctx, "o", "dev", "id", "tok-bad", makeFeatures("a"), "", nil, now); err != nil || isolated {
			t.Errorf("expiresAt %v: isolated=%v err=%v, want no probation", exp, isolated, err)
		}
	}
	if twin, err := s.CheckTwin(ctx, "o", "dev", "tok-1", now, now.Add(time.Second)); err != nil || twin {
		t.Fatalf("existing probation disturbed: twin=%v err=%v", twin, err)
	}
}

func TestSiteAndTenantStateIsSeparate(t *testing.T) {
	s := memory.New()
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
	again := opentivec.Ban{Host: siteHost, Tenant: "north", TenantScope: true, GraceKey: site.Scope() + "|" + tenantDev.Kind + "|" + tenantDev.Digest}
	if entity, err := s.PutBan(ctx, again, []opentivec.Identifier{tenantDev}, now); err != nil || entity != "" {
		t.Errorf("PutBan with an active grace key: id=%q err=%v, want it suppressed", entity, err)
	}
}

func TestHitReportsStartOfIdentifierBan(t *testing.T) {
	ctx := t.Context()
	s := memory.New()
	start := time.Unix(1_800_000_000, 0)
	now := start
	advance := func(d time.Duration) { now = now.Add(d) }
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
}

func TestLiftEntityKeepsHistoryOfOtherOwners(t *testing.T) {
	const host = "example.com"
	start := time.Unix(1_800_000_000, 0)
	x := opentivec.Identifier{Kind: opentivec.KindDevice, Digest: "x", TTLMs: 60_000}
	y := opentivec.Identifier{Kind: opentivec.KindDevice, Digest: "y", TTLMs: 60_000}
	sub := opentivec.Identifier{Kind: opentivec.KindSubject, Digest: "s"}
	for _, join := range []string{"extend", "absorb", "inherit"} {
		t.Run(join, func(t *testing.T) {
			ctx := t.Context()
			s := memory.New()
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

			entity := put("north", y)
			switch join {
			case "extend":
				put("north", y, x)
				put("south", x)
			case "absorb":
				put("south", x)
				put("north", y, x)
			case "inherit":
				put("south", x)
				if err := s.InheritBan(ctx, host, "", y, x, now); err != nil {
					t.Fatal(err)
				}
			}
			checkBans(t, s, host, map[string][]string{entity: {"x", "y"}}, now)
			if err := s.LiftEntity(ctx, opentivec.SiteScope(host), entity, now); err != nil {
				t.Fatal(err)
			}
			for _, tc := range []struct {
				tenant string
				id     opentivec.Identifier
				kept   bool
			}{{"north", x, false}, {"north", y, false}, {"south", x, false}, {"south", y, true}} {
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

func TestMovedIdentifierShortensEntityItLeft(t *testing.T) {
	for _, inherit := range []bool{false, true} {
		t.Run(fmt.Sprintf("inherit=%t", inherit), func(t *testing.T) {
			ctx := t.Context()
			s := memory.New()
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
			if hits, _, err := s.LookupBans(ctx, host, "", []opentivec.Identifier{device("b", 0)}, now); err != nil || len(hits) != 0 {
				t.Errorf("b is still banned: %+v, err=%v", hits, err)
			}
			check("a", second, 2*time.Hour-5*time.Minute-30*time.Second)
		})
	}
}

func TestMachineNetworkLimit(t *testing.T) {
	s := memory.NewWithMachineNetworkLimit(2)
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
	record("b", "one", "first", 0)
	record("a", "one", "first", 1)
	record("a", "two", "first", 2)
	record("a", "one", "first", 3)
	record("a", "three", "first", 4)
	if record("a", "one", "next", 5) != 2 || record("b", "one", "next", 6) != 2 {
		t.Fatal("lost a refreshed network or another owner's sightings")
	}
	if record("a", "two", "next", 7) != 1 {
		t.Fatal("least recently seen network survived eviction")
	}
}

func TestRecordMachine(t *testing.T) {
	s := memory.New()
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
	ctx := context.Background()
	s := memory.New()
	now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	const (
		host    = "example.com"
		owner   = "example.com"
		network = "192.0.2.0/24"
	)

	targetFeats := makeFeatures("target-device")
	if _, err := s.StoreFingerprint(ctx, owner, "dig-target", "target-id", "tok-target", targetFeats, network, nil, now); err != nil {
		t.Fatal(err)
	}

	// Record additional devices within the per-network candidate set.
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

	// Flag the target device and verify it stays recoverable as newer unflagged devices are recorded.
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
}

func TestRecoverFingerprintBanPreservesNetworkWindow(t *testing.T) {
	const (
		host    = "example.com"
		owner   = "example.com"
		network = "192.0.2.0/24"
	)

	t.Run("ban_within_window_expires_at_original_observation", func(t *testing.T) {
		ctx := context.Background()
		s := memory.New()
		start := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)

		targetFeats := makeFeatures("target-device")
		if _, err := s.StoreFingerprint(ctx, owner, "dig-target", "target-id", "tok-target", targetFeats, network, nil, start); err != nil {
			t.Fatal(err)
		}
		// A later report without a network observation must not refresh the prior network timestamp.
		if _, err := s.StoreFingerprint(ctx, owner, "dig-target", "target-id", "tok-target", targetFeats, "", nil, start.Add(5*24*time.Hour)); err != nil {
			t.Fatal(err)
		}

		banTime := start.Add(6 * 24 * time.Hour)
		if _, err := s.PutBan(ctx, opentivec.Ban{Host: host}, []opentivec.Identifier{
			{Kind: opentivec.KindDevice, Digest: "dig-target", TTLMs: (4 * 24 * time.Hour).Milliseconds()},
		}, banTime); err != nil {
			t.Fatal(err)
		}

		// Still within 7 days of the Day 0 observation.
		day6h23 := start.Add(6*24*time.Hour + 23*time.Hour)
		if match, err := s.RecoverFingerprint(ctx, owner, targetFeats, network, nil, nil, day6h23); err != nil || match.ID != "target-id" {
			t.Fatalf("within 7d window: match=%+v err=%v, want target-id", match, err)
		}

		// Keep the flagged network index alive with a newer flagged device to verify per-device expiry.
		otherFeats := makeFeatures("newer-flagged-device")
		if _, err := s.StoreFingerprint(ctx, owner, "dig-other", "other-id", "tok-other", otherFeats, network, nil, day6h23); err != nil {
			t.Fatal(err)
		}
		if _, err := s.PutBan(ctx, opentivec.Ban{Host: host}, []opentivec.Identifier{
			{Kind: opentivec.KindDevice, Digest: "dig-other", TTLMs: (4 * 24 * time.Hour).Milliseconds()},
		}, day6h23); err != nil {
			t.Fatal(err)
		}

		// Day 8: target's network observation is past the 7-day window; newer device remains recoverable.
		day8 := start.Add(8 * 24 * time.Hour)
		if match, err := s.RecoverFingerprint(ctx, owner, targetFeats, network, nil, nil, day8); err != nil || match.ID != "" {
			t.Fatalf("day 8 expired target: match=%+v err=%v, want empty", match, err)
		}
		if match, err := s.RecoverFingerprint(ctx, owner, otherFeats, network, nil, nil, day8); err != nil || match.ID != "other-id" {
			t.Fatalf("day 8 newer flagged device: match=%+v err=%v, want other-id", match, err)
		}
	})

	t.Run("ban_after_window_does_not_readd_expired_network", func(t *testing.T) {
		ctx := context.Background()
		s := memory.New()
		start := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)

		targetFeats := makeFeatures("delayed-ban-device")
		if _, err := s.StoreFingerprint(ctx, owner, "dig-target", "target-id", "tok-target", targetFeats, network, nil, start); err != nil {
			t.Fatal(err)
		}

		banTime := start.Add(8 * 24 * time.Hour)
		if _, err := s.PutBan(ctx, opentivec.Ban{Host: host}, []opentivec.Identifier{
			{Kind: opentivec.KindDevice, Digest: "dig-target", TTLMs: (4 * 24 * time.Hour).Milliseconds()},
		}, banTime); err != nil {
			t.Fatal(err)
		}

		day10 := start.Add(10 * 24 * time.Hour)
		if match, err := s.RecoverFingerprint(ctx, owner, targetFeats, network, nil, nil, day10); err != nil || match.ID != "" {
			t.Fatalf("day 10 after delayed ban: match=%+v err=%v, want empty", match, err)
		}
	})

	t.Run("older_ban_does_not_shorten_newer_flagged_device_window", func(t *testing.T) {
		ctx := context.Background()
		s := memory.New()
		start := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)

		oldFeats := makeFeatures("old-device")
		newFeats := makeFeatures("new-device")
		if _, err := s.StoreFingerprint(ctx, owner, "dig-old", "old-id", "tok-old", oldFeats, network, nil, start); err != nil {
			t.Fatal(err)
		}

		day5 := start.Add(5 * 24 * time.Hour)
		if _, err := s.StoreFingerprint(ctx, owner, "dig-new", "new-id", "tok-new", newFeats, network, nil, day5); err != nil {
			t.Fatal(err)
		}
		if _, err := s.PutBan(ctx, opentivec.Ban{Host: host}, []opentivec.Identifier{
			{Kind: opentivec.KindDevice, Digest: "dig-new", TTLMs: (4 * 24 * time.Hour).Milliseconds()},
		}, day5); err != nil {
			t.Fatal(err)
		}

		day6 := start.Add(6 * 24 * time.Hour)
		if _, err := s.PutBan(ctx, opentivec.Ban{Host: host}, []opentivec.Identifier{
			{Kind: opentivec.KindDevice, Digest: "dig-old", TTLMs: (4 * 24 * time.Hour).Milliseconds()},
		}, day6); err != nil {
			t.Fatal(err)
		}

		day8 := start.Add(8 * 24 * time.Hour)
		if match, err := s.RecoverFingerprint(ctx, owner, oldFeats, network, nil, nil, day8); err != nil || match.ID != "" {
			t.Fatalf("day 8 old device: match=%+v err=%v, want empty", match, err)
		}
		if match, err := s.RecoverFingerprint(ctx, owner, newFeats, network, nil, nil, day8); err != nil || match.ID != "new-id" {
			t.Fatalf("day 8 new device: match=%+v err=%v, want new-id", match, err)
		}
	})
}

func TestRecoverFingerprintOutOfOrderNetworkWrites(t *testing.T) {
	const (
		host       = "example.com"
		owner      = "example.com"
		network    = "192.0.2.0/24"
		oldNetwork = "198.51.100.0/24"
	)

	for _, reverse := range []bool{false, true} {
		name := "in_order"
		if reverse {
			name = "out_of_order"
		}
		t.Run("normal_device/"+name, func(t *testing.T) {
			ctx := context.Background()
			s := memory.New()
			base := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
			targetFeats := makeFeatures("target-device")
			otherFeats := makeFeatures("other-device")

			first, second := base, base.Add(time.Second)
			if reverse {
				first, second = second, first
			}
			if _, err := s.StoreFingerprint(ctx, owner, "dig-target", "target-id", "tok-target", targetFeats, network, nil, first); err != nil {
				t.Fatal(err)
			}
			if _, err := s.StoreFingerprint(ctx, owner, "dig-target", "target-id", "tok-target", targetFeats, network, nil, second); err != nil {
				t.Fatal(err)
			}
			if _, err := s.StoreFingerprint(ctx, owner, "dig-other", "other-id", "tok-other", otherFeats, network, nil, base.Add(2*time.Second)); err != nil {
				t.Fatal(err)
			}

			inWindow := base.Add(7*24*time.Hour + 500*time.Millisecond)
			if match, err := s.RecoverFingerprint(ctx, owner, targetFeats, network, nil, nil, inWindow); err != nil || match.ID != "target-id" {
				t.Fatalf("within 7d of newer observation: match=%+v err=%v, want target-id", match, err)
			}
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
				s := memory.New()
				base := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
				targetFeats := makeFeatures("target-device")

				olderNet := oldNetwork
				if sameNetwork {
					olderNet = network
				}
				type write struct {
					at  time.Time
					net string
				}
				writes := []write{
					{at: base, net: olderNet},
					{at: base.Add(time.Second), net: network},
				}
				if reverse {
					writes[0], writes[1] = writes[1], writes[0]
				}
				for _, w := range writes {
					if _, err := s.StoreFingerprint(ctx, owner, "dig-target", "target-id", "tok-target", targetFeats, w.net, nil, w.at); err != nil {
						t.Fatal(err)
					}
				}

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

				inWindow := base.Add(7*24*time.Hour + 500*time.Millisecond)
				if match, err := s.RecoverFingerprint(ctx, owner, targetFeats, network, nil, nil, inWindow); err != nil || match.ID != "target-id" {
					t.Fatalf("flagged within 7d of newer observation: match=%+v err=%v, want target-id", match, err)
				}
				afterWindow := base.Add(7*24*time.Hour + 1500*time.Millisecond)
				if match, err := s.RecoverFingerprint(ctx, owner, targetFeats, network, nil, nil, afterWindow); err != nil || match.ID != "" {
					t.Fatalf("flagged past 7d of newer observation: match=%+v err=%v, want empty", match, err)
				}
			})
		}
	}
}

func TestLiftEntityClearsAllFlaggedNetworks(t *testing.T) {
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
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
			s := memory.New()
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

					t.Run(fmt.Sprintf("%s/tenant=%q/report_first=%t/lifted=%t", how, tenant, reportFirst, lifted), func(t *testing.T) {
						ctx := context.Background()
						now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
						s := memory.New()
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
						for i := range 210 {
							id := fmt.Sprintf("other-%03d", i)
							store("dig-"+id, id, makeFeatures(id), recoverOn)
						}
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

// One tenant can serve several sites, and each site keeps its own ban.
func TestLiftEntityKeepsDeviceBannedOnAnotherSite(t *testing.T) {
	const network = "192.0.2.0/24"

	ctx := context.Background()
	now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	s := memory.New()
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
		for i := range 210 {
			id := fmt.Sprintf("other-%03d", i)
			store("dig-"+id, id, makeFeatures(id))
		}
		match, err := s.RecoverFingerprint(ctx, owner, feats, network, nil, nil, now)
		if err != nil || match.ID != step.want {
			t.Fatalf("after lift on %s: match=%+v err=%v, want %q", step.host, match, err, step.want)
		}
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
				t.Run(fmt.Sprintf("%s/report_first=%t/lifted=%t", tc.name, reportFirst, lifted), func(t *testing.T) {
					ctx := context.Background()
					now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
					s := memory.New()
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
					for i := range 210 {
						id := fmt.Sprintf("other-%03d", i)
						store("dig-"+id, id, makeFeatures(id))
					}
					match, err := s.RecoverFingerprint(ctx, owner, feats, network, nil, nil, now)
					if err != nil || match.ID != want {
						t.Fatalf("match=%+v err=%v, want %q", match, err, want)
					}
				})
			}
		}
	}
}

// A device that joined a ban has no ban history, so it stops being flagged when the ban expires.
func TestRecoverFingerprintIgnoresExpiredJoinedBan(t *testing.T) {
	const network = "192.0.2.0/24"
	ctx := t.Context()
	now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	s := memory.New()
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
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			s := memory.New()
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

func TestProbationReportRefreshesNetworkIndex(t *testing.T) {
	ctx := t.Context()
	s := memory.New()
	t0 := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	const owner, dev, id, net = "example.com", "dev-1", "id-1", "203.0.113.0/24"
	base := makeFeatures("base")
	if _, err := s.StoreFingerprint(ctx, owner, dev, id, "tok-orig", base, net, nil, t0); err != nil {
		t.Fatal(err)
	}

	tRec := t0.Add(6 * 24 * time.Hour)
	if err := s.MarkRecovered(ctx, owner, dev, "tok-rec", tRec, tRec.Add(opentivec.DefaultDeviceLifetime)); err != nil {
		t.Fatal(err)
	}
	drifted := makeFeatures("base")
	drifted["sc"] = "drifted-sc"
	tProb := tRec.Add(12 * time.Hour)
	if _, inProb, err := s.StoreFingerprintWithStatus(ctx, owner, dev, id, "tok-rec", drifted, net, nil, tProb); err != nil || !inProb {
		t.Fatalf("StoreFingerprintWithStatus probation: inProb=%t err=%v, want true, nil", inProb, err)
	}
	banID := opentivec.Identifier{Kind: opentivec.KindDevice, Digest: dev, TTLMs: (48 * time.Hour).Milliseconds()}
	if _, err := s.PutBan(ctx, opentivec.Ban{Host: owner}, []opentivec.Identifier{banID}, tProb.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}

	// Past the initial 7-day baseline network window, but within 7 days of the probation report.
	tAfter := t0.Add(7*24*time.Hour + time.Hour)
	match, err := s.RecoverFingerprint(ctx, owner, base, net, nil, nil, tAfter)
	if err != nil {
		t.Fatal(err)
	}
	if match.ID != id || match.Candidate["sc"] != base["sc"] {
		t.Fatalf("RecoverFingerprint after probation refresh = %+v, want id=%q with baseline preserved", match, id)
	}
}

func TestLiftEntityRejectsMismatchedScope(t *testing.T) {
	ctx := t.Context()
	now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)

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
			s := memory.New()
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

			// Lifting with the entity's own scope still succeeds.
			if err := s.LiftEntity(ctx, tc.ban.Scope(), ent, now.Add(2*time.Minute)); err != nil {
				t.Fatalf("LiftEntity(%q, %q): %v", tc.ban.Scope(), ent, err)
			}
			hits, releasedMs, err = s.LookupBans(ctx, tc.ban.Host, tc.ban.Tenant, []opentivec.Identifier{dev}, now.Add(2*time.Minute))
			if err != nil || len(hits) != 0 || releasedMs == 0 {
				t.Fatalf("LookupBans after own-scope lift: hits=%+v releasedMs=%d err=%v", hits, releasedMs, err)
			}
		})
	}
}

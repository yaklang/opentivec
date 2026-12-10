package redis_test

import (
	"context"
	"errors"
	"fmt"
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
	hits, releasedMs, err := s.LookupBans(ctx, "example.com", "t1", []opentivec.Identifier{ip, dev}, now.Add(time.Minute))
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
	hits, _, err = s.LookupBans(ctx, "example.com", "t1", []opentivec.Identifier{ip, dev, subj}, now.Add(2*time.Minute))
	if err != nil || len(hits) != 1 || hits[0].MatchedKind != opentivec.KindSubject || hits[0].Left != 14*time.Minute {
		t.Fatalf("unexpected hit after join: %+v, err=%v", hits, err)
	}

	// Tenant-scoped ban comes after site-scoped ban.
	tenantBan := opentivec.Ban{Host: "other.com", Tenant: "t1", Source: "manual", TenantScope: true}
	tEnt, err := s.PutBan(ctx, tenantBan, []opentivec.Identifier{subj}, now.Add(2*time.Minute))
	if err != nil {
		t.Fatalf("PutBan tenant: %v", err)
	}
	hits, _, err = s.LookupBans(ctx, "example.com", "t1", []opentivec.Identifier{subj}, now.Add(3*time.Minute))
	if err != nil || len(hits) != 2 || hits[0].Entity != ent1 || hits[1].Entity != tEnt {
		t.Fatalf("expected site then tenant hits, got %+v, err=%v", hits, err)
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
	linked, _ := s.Linked(ctx, owner, []opentivec.Identifier{dev1}, tLift.Add(time.Minute))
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

	got, err := s.Linked(ctx, owner, []opentivec.Identifier{dev}, now)
	if err != nil || len(got) != 2 {
		t.Fatalf("expected 2 linked from device, got %+v, err=%v", got, err)
	}
	got, _ = s.Linked(ctx, owner, []opentivec.Identifier{subj}, now)
	if len(got) != 1 || got[0].Kind != opentivec.KindDevice {
		t.Fatalf("expected 1 device linked from subject, got %+v", got)
	}
	got, _ = s.Linked(ctx, owner, []opentivec.Identifier{ip}, now)
	if len(got) != 0 {
		t.Fatalf("expected IP never spreads, got %+v", got)
	}

	// Cap at 64 edges per node.
	devCap := opentivec.Identifier{Kind: opentivec.KindDevice, Digest: "dcap", Label: "dcap"}
	for i := range 70 {
		u := opentivec.Identifier{Kind: opentivec.KindSubject, Digest: fmt.Sprintf("u%02d", i), Label: "u"}
		_ = s.Link(ctx, owner, devCap, u, time.Hour, false, now.Add(time.Duration(i)*time.Second))
	}
	got, _ = s.Linked(ctx, owner, []opentivec.Identifier{devCap}, now.Add(2*time.Minute))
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
	churn, err := s.StoreFingerprint(ctx, owner, "dig-a", "id-a", f1, "1.2.3.0", now)
	if err != nil || churn != 0 {
		t.Fatalf("initial StoreFingerprint: churn=%d, err=%v", churn, err)
	}

	match, err := s.RecoverFingerprint(ctx, owner, f1, "1.2.3.0", nil, now.Add(time.Hour))
	if err != nil || match.ID != "id-a" || match.Device != "dig-a" || match.Account {
		t.Fatalf("expected network recovery match, got %+v, err=%v", match, err)
	}

	match, err = s.RecoverFingerprint(ctx, owner, f1, "1.2.3.0", []string{"dig-a"}, now.Add(time.Hour))
	if err != nil || match.ID != "id-a" || !match.Account {
		t.Fatalf("expected account recovery match, got %+v, err=%v", match, err)
	}

	// Conflict abort when >1 distinct device IDs match.
	_, err = s.StoreFingerprint(ctx, owner, "dig-b", "id-b", f1, "1.2.3.0", now.Add(2*time.Hour))
	if err != nil {
		t.Fatalf("StoreFingerprint b: %v", err)
	}
	match, err = s.RecoverFingerprint(ctx, owner, f1, "1.2.3.0", nil, now.Add(3*time.Hour))
	if err != nil || match.ID != "" {
		t.Fatalf("expected strict abort on conflict, got %+v, err=%v", match, err)
	}

	// Churn detection.
	fOther := makeFeatures("completely-different")
	churn, err = s.StoreFingerprint(ctx, owner, "dig-a", "id-a", fOther, "1.2.3.0", now.Add(4*time.Hour))
	if err != nil || churn != 1 {
		t.Fatalf("expected churn=1, got %d, err=%v", churn, err)
	}
	churn, err = s.StoreFingerprint(ctx, owner, "dig-a", "id-a", f1, "1.2.3.0", now.Add(5*time.Hour))
	if err != nil || churn != 2 {
		t.Fatalf("expected churn=2, got %d, err=%v", churn, err)
	}
}

func TestTwinProbation(t *testing.T) {
	ctx := context.Background()
	s, mr := newTestStore(t)
	tOrig := time.Date(2026, 12, 10, 10, 0, 0, 0, time.UTC)
	tRec := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)

	if err := s.MarkRecovered(ctx, "a.com", "dev1", tRec); err != nil {
		t.Fatalf("MarkRecovered: %v", err)
	}

	twin, err := s.CheckTwin(ctx, "a.com", "dev1", tRec, tRec.Add(time.Minute))
	if err != nil || twin {
		t.Fatalf("expected twin=false before original appears, got %v, err=%v", twin, err)
	}

	twin, err = s.CheckTwin(ctx, "a.com", "dev1", tOrig, tRec.Add(2*time.Minute))
	if err != nil || twin {
		t.Fatalf("expected twin=false for original browser, got %v, err=%v", twin, err)
	}

	twin, err = s.CheckTwin(ctx, "a.com", "dev1", tRec, tRec.Add(3*time.Minute))
	if err != nil || !twin {
		t.Fatalf("expected twin=true for recovered copy, got %v, err=%v", twin, err)
	}

	mr.FastForward(8 * 24 * time.Hour)
	twin, err = s.CheckTwin(ctx, "a.com", "dev1", tRec, tRec.Add(8*24*time.Hour))
	if err != nil || twin {
		t.Fatalf("expected twin=false after 7d probation, got %v, err=%v", twin, err)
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

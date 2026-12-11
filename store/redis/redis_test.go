package redis_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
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
	churn, err := s.StoreFingerprint(ctx, owner, "dig-a", "id-a", f1, "1.2.3.0", nil, now)
	if err != nil || churn != 0 {
		t.Fatalf("initial StoreFingerprint: churn=%d, err=%v", churn, err)
	}

	match, err := s.RecoverFingerprint(ctx, owner, f1, "1.2.3.0", nil, nil, now.Add(time.Hour))
	if err != nil || match.ID != "id-a" || match.Device != "dig-a" || match.Account {
		t.Fatalf("expected network recovery match, got %+v, err=%v", match, err)
	}

	match, err = s.RecoverFingerprint(ctx, owner, f1, "1.2.3.0", []string{"dig-a"}, nil, now.Add(time.Hour))
	if err != nil || match.ID != "id-a" || !match.Account {
		t.Fatalf("expected account recovery match, got %+v, err=%v", match, err)
	}

	// Conflict abort when >1 distinct device IDs match.
	_, err = s.StoreFingerprint(ctx, owner, "dig-b", "id-b", f1, "1.2.3.0", nil, now.Add(2*time.Hour))
	if err != nil {
		t.Fatalf("StoreFingerprint b: %v", err)
	}
	match, err = s.RecoverFingerprint(ctx, owner, f1, "1.2.3.0", nil, nil, now.Add(3*time.Hour))
	if err != nil || match.ID != "" {
		t.Fatalf("expected strict abort on conflict, got %+v, err=%v", match, err)
	}

	// Churn detection.
	fOther := makeFeatures("completely-different")
	churn, err = s.StoreFingerprint(ctx, owner, "dig-a", "id-a", fOther, "1.2.3.0", nil, now.Add(4*time.Hour))
	if err != nil || churn != 1 {
		t.Fatalf("expected churn=1, got %d, err=%v", churn, err)
	}
	churn, err = s.StoreFingerprint(ctx, owner, "dig-a", "id-a", f1, "1.2.3.0", nil, now.Add(5*time.Hour))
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
	churn, err := s.StoreFingerprint(ctx, owner, "dig-m1", "id-m1", f1, "10.0.1.0", mobileProfile, now)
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
	churn, err = s.StoreFingerprint(ctx, owner, "dig-m1", "id-m1", fMinor, "10.0.1.0", mobileProfile, now.Add(4*time.Minute))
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
	churn, err = s.StoreFingerprint(ctx, owner, "dig-m1", "id-m1", fChurn, "10.0.1.0", mobileProfile, now.Add(5*time.Minute))
	if err != nil || churn != 1 {
		t.Fatalf("expected churn=1 under mobile profile, got %d, err=%v", churn, err)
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

type goldenZMember struct {
	Member string  `json:"member"`
	Score  float64 `json:"score"`
}

type goldenClusterFixture struct {
	Prefix         string                       `json:"prefix"`
	ReleaseSegment string                       `json:"release_segment"`
	Host           string                       `json:"host"`
	Tenant         string                       `json:"tenant"`
	Scope          string                       `json:"scope"`
	Owner          string                       `json:"owner"`
	Site           string                       `json:"site"`
	Entity         string                       `json:"entity"`
	CreatedMs      int64                        `json:"created_ms"`
	ExpiresMs      int64                        `json:"expires_ms"`
	LookupMs       int64                        `json:"lookup_ms"`
	ReleasedMs     int64                        `json:"released_ms"`
	Keys           map[string]string            `json:"keys"`
	Strings        map[string]string            `json:"strings"`
	Hashes         map[string]map[string]string `json:"hashes"`
	ZSets          map[string][]goldenZMember   `json:"zsets"`
}

func TestClusterHashTagGoldenContract(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("testdata", "manual_ban_cluster.json"))
	if err != nil {
		t.Fatalf("read golden fixture: %v", err)
	}
	var fx goldenClusterFixture
	if err := json.Unmarshal(raw, &fx); err != nil {
		t.Fatalf("unmarshal golden fixture: %v", err)
	}

	ctx := context.Background()
	opts := []redis.Option{
		redis.WithPrefix(fx.Prefix),
		redis.WithClusterHashTags(true),
		redis.WithReleaseSegment(fx.ReleaseSegment),
	}

	dev := opentivec.Identifier{Kind: opentivec.KindDevice, Digest: "dev111", Label: "d1", TTLMs: (10 * time.Minute).Milliseconds()}
	subj := opentivec.Identifier{Kind: opentivec.KindSubject, Digest: "sub222", Label: "u1", TTLMs: (15 * time.Minute).Milliseconds()}

	// Part 1: Verify exported key inspection helpers match golden keys byte-for-byte.
	sRead, mrRead := newTestStore(t, opts...)
	gotKeys := map[string]string{
		"id_device":       sRead.IDKey(fx.Scope, dev),
		"id_subject":      sRead.IDKey(fx.Scope, subj),
		"entity":          sRead.EntityKey(fx.Entity),
		"index":           sRead.IndexKey(fx.Scope),
		"history_device":  sRead.HistoryKey(fx.Owner, dev),
		"history_subject": sRead.HistoryKey(fx.Owner, subj),
		"edge_device":     sRead.EdgeKey(fx.Owner, dev),
		"lifted":          sRead.LiftedKey(fx.Host, fx.Entity),
		"release_device":  sRead.ReleaseKey(fx.Site, dev),
		"release_subject": sRead.ReleaseKey(fx.Site, subj),
	}
	for name, want := range fx.Keys {
		if got := gotKeys[name]; got != want {
			t.Fatalf("key %s: got %q, want %q", name, got, want)
		}
	}

	// Part 2: Pre-populate miniredis from the golden fixture and verify LookupBans + ListBans read it directly.
	for k, v := range fx.Strings {
		if err := mrRead.Set(k, v); err != nil {
			t.Fatalf("seed string %s: %v", k, err)
		}
	}
	for k, fields := range fx.Hashes {
		for field, val := range fields {
			mrRead.HSet(k, field, val)
		}
	}
	for k, members := range fx.ZSets {
		for _, m := range members {
			if _, err := mrRead.ZAdd(k, m.Score, m.Member); err != nil {
				t.Fatalf("seed zset %s: %v", k, err)
			}
		}
	}

	lookupAt := time.UnixMilli(fx.LookupMs).UTC()
	hits, releasedMs, err := sRead.LookupBans(ctx, fx.Host, fx.Tenant, []opentivec.Identifier{dev, subj}, lookupAt)
	if err != nil {
		t.Fatalf("LookupBans on golden fixture: %v", err)
	}
	if releasedMs != fx.ReleasedMs {
		t.Fatalf("releasedMs: got %d, want %d", releasedMs, fx.ReleasedMs)
	}
	if len(hits) != 1 {
		t.Fatalf("expected 1 hit from golden fixture, got %+v", hits)
	}
	if hits[0].Entity != fx.Entity || hits[0].Source != "manual" || hits[0].MatchedKind != opentivec.KindSubject || hits[0].Left != 14*time.Minute {
		t.Fatalf("unexpected hit from golden fixture: %+v", hits[0])
	}

	recs, err := sRead.ListBans(ctx, fx.Scope, lookupAt)
	if err != nil {
		t.Fatalf("ListBans on golden fixture: %v", err)
	}
	if len(recs) != 1 {
		t.Fatalf("expected 1 BanRecord from golden fixture, got %+v", recs)
	}
	rec := recs[0]
	if rec.ID != fx.Entity || rec.Scope != fx.Scope || rec.Host != fx.Host || rec.Tenant != fx.Tenant ||
		rec.Source != "manual" || rec.Reason != "abuse" || rec.Level != 1 ||
		rec.CreatedAt.UnixMilli() != fx.CreatedMs || rec.ExpiresAt.UnixMilli() != fx.ExpiresMs ||
		len(rec.Identifiers) != 2 {
		t.Fatalf("unexpected BanRecord from golden fixture: %+v", rec)
	}

	// Part 3: Write with Store and verify Redis keys/hashes/strings/zsets match the golden contract.
	sWrite, mrWrite := newTestStore(t, opts...)
	createdAt := time.UnixMilli(fx.CreatedMs).UTC()
	ban := opentivec.Ban{
		Host:        fx.Host,
		Tenant:      fx.Tenant,
		Source:      "manual",
		Reason:      "abuse",
		TenantScope: true,
	}
	ent, err := sWrite.PutBan(ctx, ban, []opentivec.Identifier{dev, subj}, createdAt)
	if err != nil {
		t.Fatalf("PutBan: %v", err)
	}
	if err := sWrite.Link(ctx, fx.Owner, dev, subj, time.Hour, false, createdAt); err != nil {
		t.Fatalf("Link: %v", err)
	}

	// Verify string keys (id pointers + history).
	for _, idKey := range []string{fx.Keys["id_device"], fx.Keys["id_subject"]} {
		got, err := mrWrite.Get(idKey)
		if err != nil || got != ent {
			t.Fatalf("id key %s: got %q (err=%v), want %q", idKey, got, err, ent)
		}
	}
	for _, histKey := range []string{fx.Keys["history_device"], fx.Keys["history_subject"]} {
		got, err := mrWrite.Get(histKey)
		if err != nil || got != fx.Strings[histKey] {
			t.Fatalf("history key %s: got %q (err=%v), want %q", histKey, got, err, fx.Strings[histKey])
		}
	}

	// Verify entity hash structure and fields.
	writtenEntKey := sWrite.EntityKey(ent)
	wantEntKeyPrefix := fx.Prefix + "ban:e:{" + ent + "}"
	if writtenEntKey != wantEntKeyPrefix {
		t.Fatalf("entity key format: got %q, want %q", writtenEntKey, wantEntKeyPrefix)
	}
	wantHash := fx.Hashes[fx.Keys["entity"]]
	for field, wantVal := range wantHash {
		if gotVal := mrWrite.HGet(writtenEntKey, field); gotVal != wantVal {
			t.Fatalf("entity hash field %q: got %q, want %q", field, gotVal, wantVal)
		}
	}

	// Verify index and edge zsets.
	idxMembers, err := mrWrite.ZMembers(fx.Keys["index"])
	if err != nil || len(idxMembers) != 1 || idxMembers[0] != ent {
		t.Fatalf("index zset %s: got %v (err=%v), want [%s]", fx.Keys["index"], idxMembers, err, ent)
	}
	idxScore, err := mrWrite.ZScore(fx.Keys["index"], ent)
	if err != nil || idxScore != float64(fx.ExpiresMs) {
		t.Fatalf("index zset score: got %v (err=%v), want %v", idxScore, err, float64(fx.ExpiresMs))
	}
	edgeMembers, err := mrWrite.ZMembers(fx.Keys["edge_device"])
	if err != nil || len(edgeMembers) != 1 || edgeMembers[0] != fx.ZSets[fx.Keys["edge_device"]][0].Member {
		t.Fatalf("edge zset %s: got %v (err=%v)", fx.Keys["edge_device"], edgeMembers, err)
	}

	// Verify LiftEntity writes release marks at the exact configured release segment key.
	releasedAt := time.UnixMilli(fx.ReleasedMs).UTC()
	if err := sWrite.LiftEntity(ctx, fx.Scope, ent, releasedAt); err != nil {
		t.Fatalf("LiftEntity: %v", err)
	}
	gotRel, err := mrWrite.Get(fx.Keys["release_device"])
	if err != nil || gotRel != fx.Strings[fx.Keys["release_device"]] {
		t.Fatalf("release key %s: got %q (err=%v), want %q", fx.Keys["release_device"], gotRel, err, fx.Strings[fx.Keys["release_device"]])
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
			return crc16CCITT([]byte(key[s+1 : s+1+e])) % 16384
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

	// StoreFingerprint (touches fpKey + netKey in different slots) + churn + RecoverFingerprint
	f1 := makeFeatures("cluster-a")
	f2 := makeFeatures("cluster-b")
	if _, err := s.StoreFingerprint(ctx, owner, "dig-1", "id-1", f1, "10.1.2.0", nil, now); err != nil {
		t.Fatalf("StoreFingerprint 1: %v", err)
	}
	if _, err := s.StoreFingerprint(ctx, owner, "dig-1", "id-1", f2, "10.1.2.0", nil, now.Add(time.Minute)); err != nil {
		t.Fatalf("StoreFingerprint 2 (churn): %v", err)
	}
	if match, err := s.RecoverFingerprint(ctx, owner, f2, "10.1.2.0", []string{"dig-1"}, nil, now.Add(2*time.Minute)); err != nil || match.ID != "id-1" {
		t.Fatalf("RecoverFingerprint: match=%+v err=%v", match, err)
	}

	// MarkRecovered & CheckTwin
	if err := s.MarkRecovered(ctx, owner, "dig-1", now); err != nil {
		t.Fatalf("MarkRecovered: %v", err)
	}
	if _, err := s.CheckTwin(ctx, owner, "dig-1", now.Add(-time.Hour), now.Add(time.Minute)); err != nil {
		t.Fatalf("CheckTwin orig: %v", err)
	}
	if twin, err := s.CheckTwin(ctx, owner, "dig-1", now, now.Add(2*time.Minute)); err != nil || !twin {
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

	if violations := guard.list(); len(violations) > 0 {
		t.Fatalf("detected %d Redis Cluster cross-slot violations:\n%s", len(violations), strings.Join(violations, "\n"))
	}
}

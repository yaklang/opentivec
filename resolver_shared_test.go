package opentivec

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"
	"unsafe"
)

// recordStore holds one shared baseline record per identity.
type recordStore map[string][]byte

func (s recordStore) UpdateIdentityBaseline(_ context.Context, owner, strongID string, _ time.Duration, update func([]byte) []byte) error {
	key := owner + "\x00" + strongID
	s[key] = update(s[key])
	return nil
}

func TestSharedBaselineLocalCopiesWhenFull(t *testing.T) {
	er := NewEntityResolver(ResolverConfig{MaxStrongProfiles: 2, Window: time.Hour})
	store := recordStore{}
	start := time.Date(2026, 12, 12, 2, 0, 0, 0, time.UTC)
	resolve := func(id string, at time.Duration) {
		t.Helper()
		if _, err := er.resolveStrongShared(t.Context(), store, "app", id, ClientProfile{OSFamily: "macos"}, start.Add(at)); err != nil {
			t.Fatal(err)
		}
	}
	wantTracked := func(ids ...string) {
		t.Helper()
		if len(er.strong) != len(ids) {
			t.Errorf("tracked %d identities, want %v", len(er.strong), ids)
		}
		for _, id := range ids {
			if er.strong["app\x00"+id] == nil {
				t.Errorf("%s is not tracked, want %v", id, ids)
			}
		}
	}

	resolve("sub:a", 0)
	resolve("sub:b", time.Minute)
	resolve("sub:a", 2*time.Minute)
	resolve("sub:c", 3*time.Minute) // replaces sub:b, the least recently seen
	wantTracked("sub:a", "sub:c")

	// Updating a tracked identity does not sweep the map, so the expired sub:a stays.
	resolve("sub:c", 63*time.Minute-time.Second)
	wantTracked("sub:a", "sub:c")
}

func TestResolverBoundsRetainedStrings(t *testing.T) {
	long := strings.Repeat("a", 4*maxRetainedBytes)
	profile := ClientProfile{
		JA4Stable: long, H2Fingerprint: long, BrowserFamily: long, OSFamily: long,
		OSMajor: long, PrimaryLang: long, CHPlatform: long,
	}
	check := func(what, s string) {
		t.Helper()
		if len(s) > maxRetainedBytes {
			t.Errorf("%s keeps %d bytes, want at most %d", what, len(s), maxRetainedBytes)
		}
	}
	checkProfile := func(p ClientProfile) {
		t.Helper()
		for _, s := range []string{p.JA4Stable, p.H2Fingerprint, p.BrowserFamily, p.OSFamily, p.OSMajor, p.PrimaryLang, p.CHPlatform} {
			check("profile field", s)
		}
	}
	now := time.Date(2026, 12, 12, 2, 0, 0, 0, time.UTC)
	store := recordStore{}
	er := NewEntityResolver(ResolverConfig{})
	// The second pass fills in a baseline and a cluster that started out empty.
	for _, p := range []ClientProfile{{}, profile} {
		er.Resolve(long, long, false, "", p, now)
		er.Resolve(long, "", false, long, p, now)
		if _, err := er.resolveStrongShared(t.Context(), store, "app", "sub:a", p, now); err != nil {
			t.Fatal(err)
		}
	}

	if len(er.strong) != 2 || len(er.buckets) != 1 {
		t.Fatalf("tracked %d identities and %d buckets, want 2 and 1", len(er.strong), len(er.buckets))
	}
	for key, base := range er.strong {
		check("strong key", key)
		checkProfile(base.profile)
	}
	for key, bucket := range er.buckets {
		check("bucket key", key)
		for _, cl := range bucket.clusters {
			checkProfile(cl.profile)
		}
	}
	for _, record := range store {
		if len(record) > 8*maxRetainedBytes {
			t.Errorf("shared record has %d bytes", len(record))
		}
	}
}

func TestResolverDoesNotRetainSourceHeader(t *testing.T) {
	header := "zh," + strings.Repeat("a", 4*maxRetainedBytes)
	er := NewEntityResolver(ResolverConfig{})
	er.Resolve("app", "", false, "sub:a", ClientProfile{PrimaryLang: header[:2]}, time.Now())
	got := er.strong["app\x00sub:a"].profile.PrimaryLang
	if got != "zh" || unsafe.StringData(got) == unsafe.StringData(header) {
		t.Fatalf("baseline language %q shares memory with the header it came from", got)
	}
}

func TestResolverComparesOversizedValues(t *testing.T) {
	long := strings.Repeat("a", 4*maxRetainedBytes)
	er := NewEntityResolver(ResolverConfig{})
	resolve := func(lang string) ResolvedEntity {
		return er.Resolve("app", "", false, "sub:a", ClientProfile{PrimaryLang: lang}, time.Now())
	}
	resolve(long + "b")
	if res := resolve(long + "b"); res.DriftDetected {
		t.Errorf("unchanged value reported as %s", res.DriftReason)
	}
	if res := resolve(long + "c"); !res.DriftDetected {
		t.Error("different value not reported as drift")
	}
}

func TestSharedBaselineAcceptsOversizedStoredValues(t *testing.T) {
	profile := ClientProfile{PrimaryLang: strings.Repeat("a", 4*maxRetainedBytes)}
	record, err := json.Marshal(baselineRecord{Version: baselineRecordVersion, Profile: profile})
	if err != nil {
		t.Fatal(err)
	}
	store := recordStore{"app\x00sub:a": record}
	er := NewEntityResolver(ResolverConfig{})
	res, err := er.resolveStrongShared(t.Context(), store, "app", "sub:a", profile, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if res.DriftDetected {
		t.Fatalf("unchanged profile reported as %s against a stored record", res.DriftReason)
	}
	if len(store["app\x00sub:a"]) >= len(record) {
		t.Fatal("stored record was not reduced")
	}
}

func TestSharedBaselineBoundsOwnerAndStrongID(t *testing.T) {
	now := time.Date(2026, 12, 12, 2, 0, 0, 0, time.UTC)
	longA := strings.Repeat("a", 4*maxRetainedBytes) + ".1"
	longB := strings.Repeat("a", 4*maxRetainedBytes) + ".2"
	longID := "sub:" + strings.Repeat("b", 4*maxRetainedBytes)

	var seenOwners, seenIDs []string
	store := recordStore{}
	recorder := baselineFuncStore(func(ctx context.Context, owner, strongID string, ttl time.Duration, update func([]byte) []byte) error {
		seenOwners = append(seenOwners, owner)
		seenIDs = append(seenIDs, strongID)
		return store.UpdateIdentityBaseline(ctx, owner, strongID, ttl, update)
	})

	er := NewEntityResolver(ResolverConfig{DriftConfirmHits: 1})
	mac := ClientProfile{OSFamily: "macos", BrowserFamily: "chrome"}
	win := ClientProfile{OSFamily: "windows", BrowserFamily: "firefox"}

	if res, err := er.resolveStrongShared(t.Context(), recorder, longA, longID, mac, now); err != nil || res.DriftDetected {
		t.Fatalf("first longA: res=%+v err=%v", res, err)
	}
	if len(seenOwners) != 1 || len(seenOwners[0]) > maxRetainedBytes || len(seenIDs[0]) > maxRetainedBytes {
		t.Fatalf("oversized key parts passed to store: owner=%d strongID=%d", len(seenOwners[0]), len(seenIDs[0]))
	}
	// Distinct oversized owners stay isolated.
	if res, err := er.resolveStrongShared(t.Context(), recorder, longB, longID, win, now); err != nil || res.DriftDetected {
		t.Fatalf("longB collided with longA: res=%+v err=%v", res, err)
	}
	// A literal owner equal to the bounded digest of longA does not collide with longA.
	if res, err := er.resolveStrongShared(t.Context(), recorder, seenOwners[0], longID, win, now); err != nil || res.DriftDetected {
		t.Fatalf("literal digest owner collided with longA: res=%+v err=%v", res, err)
	}
	// Normal short owner and strongID (including host:port values like "sha256:443") are passed unchanged.
	if _, err := er.resolveStrongShared(t.Context(), recorder, "app", "sub:a", mac, now); err != nil {
		t.Fatal(err)
	}
	if seenOwners[len(seenOwners)-1] != "app" || seenIDs[len(seenIDs)-1] != "sub:a" {
		t.Fatalf("short key parts changed: owner=%q strongID=%q", seenOwners[len(seenOwners)-1], seenIDs[len(seenIDs)-1])
	}
	if _, err := er.resolveStrongShared(t.Context(), recorder, "sha256:443", "sub:a", mac, now); err != nil {
		t.Fatal(err)
	}
	// Values up to the cap, such as the longest valid host, are passed unchanged.
	atCap := strings.Repeat("c", maxBaselineKeyPart)
	if _, err := er.resolveStrongShared(t.Context(), recorder, atCap, atCap, mac, now); err != nil {
		t.Fatal(err)
	}
	if n := len(seenOwners); seenOwners[n-1] != atCap || seenIDs[n-1] != atCap {
		t.Fatal("key parts at the cap changed")
	}
	seenOwners = seenOwners[:len(seenOwners)-1]
	if seenOwners[len(seenOwners)-1] != "sha256:443" {
		t.Fatalf("short host:port owner changed: owner=%q, want %q", seenOwners[len(seenOwners)-1], "sha256:443")
	}
}

type baselineFuncStore func(ctx context.Context, owner, strongID string, ttl time.Duration, update func([]byte) []byte) error

func (f baselineFuncStore) UpdateIdentityBaseline(ctx context.Context, owner, strongID string, ttl time.Duration, update func([]byte) []byte) error {
	return f(ctx, owner, strongID, ttl, update)
}

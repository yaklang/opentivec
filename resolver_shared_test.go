package opentivec

import (
	"context"
	"testing"
	"time"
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

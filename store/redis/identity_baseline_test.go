package redis_test

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	goredis "github.com/redis/go-redis/v9"

	"github.com/yaklang/opentivec"
	"github.com/yaklang/opentivec/store/redis"
)

const (
	macChrome  = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
	winFirefox = "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:133.0) Gecko/20100101 Firefox/133.0"
)

// newReplica returns an engine with its own client and store on mr.
func newReplica(t *testing.T, mr *miniredis.Miniredis, now *time.Time, confirmHits int) *opentivec.Engine {
	t.Helper()
	client := goredis.NewClient(&goredis.Options{Addr: mr.Addr()})
	t.Cleanup(func() { _ = client.Close() })
	eng, err := opentivec.NewEngine(opentivec.Config{
		Secret:          "replica-secret",
		Store:           redis.New(client),
		SubjectResolver: func(r *http.Request) string { return r.Header.Get("X-User") },
		Resolver:        opentivec.ResolverConfig{DriftConfirmHits: confirmHits},
		Now:             func() time.Time { return *now },
	})
	if err != nil {
		t.Fatal(err)
	}
	return eng
}

func evaluateAs(t *testing.T, eng *opentivec.Engine, user, ua string) opentivec.Decision {
	t.Helper()
	r := httptest.NewRequest(http.MethodGet, "https://app.example.com/", nil)
	r.Header.Set("X-User", user)
	r.Header.Set("User-Agent", ua)
	dec, err := eng.Evaluate(httptest.NewRecorder(), r)
	if err != nil {
		t.Fatal(err)
	}
	return dec
}

func TestIdentityBaselineSharedAcrossEngines(t *testing.T) {
	mr := miniredis.RunT(t)
	now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	a, b := newReplica(t, mr, &now, 1), newReplica(t, mr, &now, 1)

	if dec := evaluateAs(t, a, "alice", macChrome); dec.Entity.DriftDetected || dec.Trust.Level == opentivec.TrustNone {
		t.Fatalf("first request: entity=%+v trust=%+v", dec.Entity, dec.Trust)
	}
	if dec := evaluateAs(t, b, "alice", winFirefox); !dec.Entity.DriftDetected || dec.Trust.Level != opentivec.TrustNone {
		t.Fatalf("other stack on second engine: entity=%+v trust=%+v", dec.Entity, dec.Trust)
	}
	if dec := evaluateAs(t, b, "alice", macChrome); dec.Entity.DriftDetected || dec.Trust.Level == opentivec.TrustNone {
		t.Fatalf("original stack on second engine: entity=%+v trust=%+v", dec.Entity, dec.Trust)
	}
	if dec := evaluateAs(t, b, "bob", winFirefox); dec.Entity.DriftDetected {
		t.Fatalf("baseline leaked to another identity: %+v", dec.Entity)
	}

	// An idle baseline expires.
	mr.FastForward(31 * time.Minute)
	now = now.Add(31 * time.Minute)
	if dec := evaluateAs(t, a, "alice", winFirefox); dec.Entity.DriftDetected {
		t.Fatalf("expired baseline still applies: %+v", dec.Entity)
	}
}

func TestIdentityBaselineCountsDriftHitsAcrossEngines(t *testing.T) {
	mr := miniredis.RunT(t)
	now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	a, b := newReplica(t, mr, &now, 2), newReplica(t, mr, &now, 2)

	evaluateAs(t, a, "alice", macChrome)
	if dec := evaluateAs(t, a, "alice", winFirefox); dec.Entity.DriftDetected {
		t.Fatalf("drift reported before the second hit: %+v", dec.Entity)
	}
	if dec := evaluateAs(t, b, "alice", winFirefox); !dec.Entity.DriftDetected {
		t.Fatalf("second hit on another engine not counted: %+v", dec.Entity)
	}
}

func TestIdentityBaselineRestoredAfterRedisLoss(t *testing.T) {
	mr := miniredis.RunT(t)
	now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	a, b := newReplica(t, mr, &now, 1), newReplica(t, mr, &now, 1)

	evaluateAs(t, a, "alice", macChrome)
	mr.FlushAll()
	if dec := evaluateAs(t, a, "alice", winFirefox); !dec.Entity.DriftDetected {
		t.Fatalf("known baseline ignored: %+v", dec.Entity)
	}
	if dec := evaluateAs(t, b, "alice", winFirefox); !dec.Entity.DriftDetected {
		t.Fatalf("known baseline not written back: %+v", dec.Entity)
	}
}

func TestUpdateIdentityBaseline(t *testing.T) {
	ctx := context.Background()
	const owner, id = "example.com", "subject:d1"

	if err := redis.New(nil).UpdateIdentityBaseline(ctx, owner, id, time.Minute, func(p []byte) []byte { return p }); !errors.Is(err, opentivec.ErrStoreUnavailable) {
		t.Fatalf("expected ErrStoreUnavailable, got %v", err)
	}

	s, mr := newTestStore(t, redis.WithTimeout(10*time.Second))
	update := func(want, next string) {
		t.Helper()
		if err := s.UpdateIdentityBaseline(ctx, owner, id, time.Minute, func(prev []byte) []byte {
			if string(prev) != want {
				t.Errorf("prev = %q, want %q", prev, want)
			}
			return []byte(next)
		}); err != nil {
			t.Fatal(err)
		}
	}
	update("", "x")
	mr.FastForward(40 * time.Second)
	update("x", "x") // an unchanged record still renews its expiry
	mr.FastForward(40 * time.Second)
	update("x", "y")
	mr.FastForward(61 * time.Second)
	update("", "")

	// Concurrent updates must not overwrite each other.
	const writers = 8
	var wg sync.WaitGroup
	for range writers {
		wg.Go(func() {
			for {
				err := s.UpdateIdentityBaseline(ctx, owner, id, time.Minute, func(prev []byte) []byte {
					return append(bytes.Clone(prev), '+')
				})
				if errors.Is(err, goredis.TxFailedErr) {
					continue
				}
				if err != nil {
					t.Error(err)
				}
				return
			}
		})
	}
	wg.Wait()
	update("++++++++", "")
}

func TestUpdateIdentityBaselineBoundsKeyLength(t *testing.T) {
	ctx := context.Background()
	longA := strings.Repeat("a", 512) + ".1"
	longB := strings.Repeat("a", 512) + ".2"
	longID := "device:" + strings.Repeat("b", 512)

	for _, tagged := range []bool{false, true} {
		t.Run(map[bool]string{false: "plain", true: "cluster_tags"}[tagged], func(t *testing.T) {
			s, mr := newTestStore(t, redis.WithClusterHashTags(tagged))
			write := func(owner, id, val string) {
				t.Helper()
				if err := s.UpdateIdentityBaseline(ctx, owner, id, time.Minute, func([]byte) []byte { return []byte(val) }); err != nil {
					t.Fatal(err)
				}
			}
			read := func(owner, id string) string {
				t.Helper()
				var got string
				if err := s.UpdateIdentityBaseline(ctx, owner, id, time.Minute, func(prev []byte) []byte {
					got = string(prev)
					return prev
				}); err != nil {
					t.Fatal(err)
				}
				return got
			}

			// Normal short inputs keep the existing key layout.
			write("example.com", "subject:d1", "short")
			wantShort := "otv:ident:base:example.com:subject:d1"
			if tagged {
				wantShort = "otv:ident:base:{example.com:subject:d1}"
			}
			if !mr.Exists(wantShort) {
				t.Fatalf("expected existing short key %q, keys=%v", wantShort, mr.Keys())
			}

			// Oversized inputs produce bounded, distinct keys.
			write(longA, longID, "A")
			write(longB, longID, "B")
			if got := read(longA, longID); got != "A" {
				t.Fatalf("longA = %q, want A", got)
			}
			if got := read(longB, longID); got != "B" {
				t.Fatalf("longB = %q, want B", got)
			}
			for _, k := range mr.Keys() {
				if len(k) > 128 {
					t.Errorf("redis baseline key too long (%d bytes): %q", len(k), k[:64])
				}
			}
		})
	}
}

func TestIdentityBaselineUpgradeCompatibilityAndMigration(t *testing.T) {
	domain133 := strings.Repeat("a", 121) + ".example.com"
	if len(domain133) != 133 {
		t.Fatalf("len(domain133) = %d, want 133", len(domain133))
	}

	for _, tagged := range []bool{false, true} {
		t.Run(map[bool]string{false: "plain", true: "cluster_tags"}[tagged], func(t *testing.T) {
			mr := miniredis.RunT(t)
			now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
			client := goredis.NewClient(&goredis.Options{Addr: mr.Addr()})
			t.Cleanup(func() { _ = client.Close() })
			store := redis.New(client, redis.WithClusterHashTags(tagged))
			eng, err := opentivec.NewEngine(opentivec.Config{
				Secret:          "upgrade-secret",
				Store:           store,
				SubjectResolver: func(r *http.Request) string { return r.Header.Get("X-User") },
				Resolver:        opentivec.ResolverConfig{DriftConfirmHits: 1},
				Now:             func() time.Time { return now },
			})
			if err != nil {
				t.Fatal(err)
			}

			// Capture the exact baseline payload and strongID produced for macChrome on a short host.
			seedReq := httptest.NewRequest(http.MethodGet, "https://seed.example.com/", nil)
			seedReq.Header.Set("X-User", "alice")
			seedReq.Header.Set("User-Agent", macChrome)
			if dec, err := eng.Evaluate(httptest.NewRecorder(), seedReq); err != nil || dec.Entity.DriftDetected {
				t.Fatalf("seed request: dec=%+v err=%v", dec, err)
			}
			var seedPayload, strongID string
			for _, k := range mr.Keys() {
				if strings.Contains(k, "ident:base:") {
					val, err := mr.Get(k)
					if err != nil {
						t.Fatal(err)
					}
					seedPayload = val
					trimmed := strings.TrimPrefix(k, "otv:ident:base:")
					trimmed = strings.TrimPrefix(trimmed, "{")
					trimmed = strings.TrimSuffix(trimmed, "}")
					strongID = strings.TrimPrefix(trimmed, "seed.example.com:")
					break
				}
			}
			if seedPayload == "" || strongID == "" {
				t.Fatalf("failed to locate seeded baseline key: keys=%v", mr.Keys())
			}
			mr.FlushAll()

			legacyKey := func(host string) string {
				raw := opentivec.Owner(host, "") + ":" + strongID
				if tagged {
					return "otv:ident:base:{" + raw + "}"
				}
				return "otv:ident:base:" + raw
			}

			// Populate legacy keys written by an older engine for short, sha256:443, and 133-byte hosts.
			hosts := []string{"app.example.com", "sha256:443", domain133}
			for _, host := range hosts {
				k := legacyKey(host)
				if err := mr.Set(k, seedPayload); err != nil {
					t.Fatal(err)
				}
				mr.SetTTL(k, 30*time.Minute)
			}

			// Start a fresh upgraded engine (no local resolver memory) and evaluate drifted requests.
			upgraded, err := opentivec.NewEngine(opentivec.Config{
				Secret:          "upgrade-secret",
				Store:           store,
				SubjectResolver: func(r *http.Request) string { return r.Header.Get("X-User") },
				Resolver:        opentivec.ResolverConfig{DriftConfirmHits: 1},
				Now:             func() time.Time { return now },
			})
			if err != nil {
				t.Fatal(err)
			}

			for _, host := range hosts {
				r := httptest.NewRequest(http.MethodGet, "https://placeholder/", nil)
				r.Host = host
				r.Header.Set("X-User", "alice")
				r.Header.Set("User-Agent", winFirefox)
				dec, err := upgraded.Evaluate(httptest.NewRecorder(), r)
				if err != nil {
					t.Fatalf("host %q: Evaluate err=%v", host, err)
				}
				if !dec.Entity.DriftDetected {
					t.Errorf("host %q: expected DriftDetected=true against legacy baseline, got %+v", host, dec.Entity)
				}
			}

			// sha256:443 keeps its original ident:base: key.
			if !mr.Exists(legacyKey("sha256:443")) {
				t.Errorf("expected sha256:443 to stay on legacy key %q, keys=%v", legacyKey("sha256:443"), mr.Keys())
			}
			// 133-byte host migrated to a bounded ident:base2: key and removed the oversized legacy key.
			if mr.Exists(legacyKey(domain133)) {
				t.Errorf("expected oversized legacy key for 133-byte host to be removed after migration")
			}
			foundMigrated := false
			for _, k := range mr.Keys() {
				if strings.Contains(k, "ident:base2:") {
					foundMigrated = true
				}
				if len(k) > 128 {
					t.Errorf("redis key too long after migration (%d bytes): %q", len(k), k)
				}
			}
			if !foundMigrated {
				t.Errorf("expected migrated ident:base2: key for 133-byte host, keys=%v", mr.Keys())
			}

			// A 64 KiB host must stay bounded and never write an oversized key.
			hugeHost := strings.Repeat("h", 64*1024) + ".example.com"
			rHuge := httptest.NewRequest(http.MethodGet, "https://placeholder/", nil)
			rHuge.Host = hugeHost
			rHuge.Header.Set("X-User", "alice")
			rHuge.Header.Set("User-Agent", macChrome)
			if dec, err := upgraded.Evaluate(httptest.NewRecorder(), rHuge); err != nil || dec.Entity.DriftDetected {
				t.Fatalf("huge host first request: dec=%+v err=%v", dec, err)
			}
			for _, k := range mr.Keys() {
				if len(k) > 128 {
					t.Errorf("huge host left oversized key (%d bytes): %q", len(k), k[:64])
				}
			}

			// Concurrent migration of a legacy oversized key must not lose updates.
			const writers = 8
			concurrentOwner := strings.Repeat("c", 140) + ".example.com"
			concurrentLegacy := legacyKey(concurrentOwner)
			if err := mr.Set(concurrentLegacy, "seed:"); err != nil {
				t.Fatal(err)
			}
			mr.SetTTL(concurrentLegacy, 30*time.Minute)
			var wg sync.WaitGroup
			for range writers {
				wg.Go(func() {
					for {
						err := store.UpdateIdentityBaseline(context.Background(), concurrentOwner, strongID, time.Minute, func(prev []byte) []byte {
							return append(bytes.Clone(prev), '+')
						})
						if errors.Is(err, goredis.TxFailedErr) {
							continue
						}
						if err != nil {
							t.Error(err)
						}
						return
					}
				})
			}
			wg.Wait()
			var finalVal string
			if err := store.UpdateIdentityBaseline(context.Background(), concurrentOwner, strongID, time.Minute, func(prev []byte) []byte {
				finalVal = string(prev)
				return prev
			}); err != nil {
				t.Fatal(err)
			}
			if finalVal != "seed:++++++++" {
				t.Fatalf("concurrent migration finalVal = %q, want %q", finalVal, "seed:++++++++")
			}
			if mr.Exists(concurrentLegacy) {
				t.Fatalf("expected legacy key %q to be deleted after concurrent migration", concurrentLegacy)
			}
		})
	}
}

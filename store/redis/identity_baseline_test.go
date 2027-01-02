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

// Hosts up to the longest valid length stay on the key earlier versions use, so instances of
// both versions share one baseline during a rolling upgrade. Longer hosts get a bounded key.
func TestSharedBaselineKeysAcrossVersions(t *testing.T) {
	label := strings.Repeat("a", 63)
	longest := strings.Join([]string{label, label, label, label[:61]}, ".") + ":65535"
	hosts := []string{"app.example.com", "sha256:443", strings.Repeat("a", 63) + "." + strings.Repeat("b", 57) + ".example.com", longest}

	for _, tagged := range []bool{false, true} {
		t.Run(map[bool]string{false: "plain", true: "cluster_tags"}[tagged], func(t *testing.T) {
			now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
			store, mr := newTestStore(t, redis.WithClusterHashTags(tagged))
			evaluate := func(host, ua string) opentivec.Decision {
				t.Helper()
				// A new Engine has no local baselines, as after an upgrade.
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
				r := httptest.NewRequest(http.MethodGet, "https://placeholder/", nil)
				r.Host = host
				r.Header.Set("X-User", "alice")
				r.Header.Set("User-Agent", ua)
				dec, err := eng.Evaluate(httptest.NewRecorder(), r)
				if err != nil {
					t.Fatal(err)
				}
				return dec
			}
			baselineKeys := func() []string {
				var keys []string
				for _, k := range mr.Keys() {
					if strings.HasPrefix(k, "otv:ident:") {
						keys = append(keys, k)
					}
				}
				return keys
			}

			// Learn the record and strongID an earlier version stores.
			evaluate("seed.example.com", macChrome)
			keys := baselineKeys()
			if len(keys) != 1 {
				t.Fatalf("baseline keys = %v, want one", keys)
			}
			record, err := mr.Get(keys[0])
			if err != nil {
				t.Fatal(err)
			}

			for _, host := range hosts {
				mr.FlushAll()
				key := strings.Replace(keys[0], "seed.example.com", opentivec.Owner(host, ""), 1)
				if err := mr.Set(key, record); err != nil {
					t.Fatal(err)
				}
				mr.SetTTL(key, 30*time.Minute)
				if dec := evaluate(host, winFirefox); !dec.Entity.DriftDetected {
					t.Errorf("%d-byte host: existing baseline ignored", len(host))
				}
				if got := baselineKeys(); len(got) != 1 || got[0] != key {
					t.Errorf("%d-byte host: baseline keys = %v, want only %q", len(host), got, key)
				}
			}

			mr.FlushAll()
			huge := strings.Repeat("h", 64*1024) + ".example.com"
			evaluate(huge, macChrome)
			if got := baselineKeys(); len(got) != 1 || len(got[0]) > 256 {
				t.Errorf("oversized host: got %d baseline keys, want one bounded key", len(got))
			}
			if dec := evaluate(huge, winFirefox); !dec.Entity.DriftDetected {
				t.Error("oversized host: baseline not shared between engines")
			}
		})
	}
}

func TestIdentityBaselineChecksSecondaryStrongIdentifiersAcrossEngines(t *testing.T) {
	mr := miniredis.RunT(t)
	now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	a, b := newReplica(t, mr, &now, 1), newReplica(t, mr, &now, 1)

	tok, _ := opentivec.SealDeviceTokenClaims("replica-secret", opentivec.SiteScope("app.example.com"), opentivec.DeviceTokenClaims{
		DeviceID:  opentivec.NewDeviceID(),
		IssuedAt:  now.Add(-2 * time.Hour),
		ExpiresAt: now.Add(24 * time.Hour),
	})
	cookie := &http.Cookie{Name: opentivec.DefaultDeviceCookieName, Value: tok}

	eval := func(eng *opentivec.Engine, user, ua string) opentivec.Decision {
		t.Helper()
		r := httptest.NewRequest(http.MethodGet, "https://app.example.com/", nil)
		if user != "" {
			r.Header.Set("X-User", user)
		}
		r.Header.Set("User-Agent", ua)
		r.AddCookie(cookie)
		dec, err := eng.Evaluate(httptest.NewRecorder(), r)
		if err != nil {
			t.Fatal(err)
		}
		return dec
	}

	if dec := eval(a, "alice", macChrome); dec.Entity.DriftDetected {
		t.Fatalf("initial authenticated request: entity=%+v", dec.Entity)
	}
	if dec := eval(b, "bob", winFirefox); !dec.Entity.DriftDetected || dec.Trust.Level != opentivec.TrustNone {
		t.Fatalf("mismatched stack with other subject on replica b: entity=%+v trust=%+v", dec.Entity, dec.Trust)
	}
	if dec := eval(b, "", macChrome); dec.Entity.DriftDetected {
		t.Fatalf("original stack anonymously on replica b: entity=%+v", dec.Entity)
	}
}

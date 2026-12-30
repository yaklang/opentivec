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

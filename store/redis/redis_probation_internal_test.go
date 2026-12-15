package redis

import (
	"context"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	goredis "github.com/redis/go-redis/v9"
)

func TestProbationScriptKeepsPositiveTTL(t *testing.T) {
	mr := miniredis.RunT(t)
	client := goredis.NewClient(&goredis.Options{Addr: mr.Addr()})
	t.Cleanup(func() { _ = client.Close() })

	// An expiry already in the past would yield EXPIRE <= 0 and delete the hash.
	const key = "dev:probation:o:dev"
	ok, err := probationScript.Run(context.Background(), client, []string{key},
		"mark", "tok", 1000, int64(twinWatch/time.Second), 500, maxProbationsPerDevice).Bool()
	if err != nil || !ok {
		t.Fatalf("mark: ok=%v err=%v", ok, err)
	}
	if !mr.Exists(key) || mr.TTL(key) <= 0 {
		t.Fatalf("probation hash exists=%v ttl=%v, want positive TTL", mr.Exists(key), mr.TTL(key))
	}
}

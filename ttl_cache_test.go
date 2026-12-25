package opentivec

import (
	"strconv"
	"testing"
	"time"
)

func TestTTLCacheStaysBounded(t *testing.T) {
	now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	var c ttlCache
	for i := range 2*maxCacheSize + 1 {
		key := strconv.Itoa(i)
		c.set(key, now, time.Hour)
		if len(c.entries) > maxCacheSize {
			t.Fatalf("%d entries after %d inserts, limit %d", len(c.entries), i+1, maxCacheSize)
		}
		if !c.has(key, now) {
			t.Fatalf("entry %s missing right after insert", key)
		}
	}
}

func TestTTLCacheEvictsExpiredEntriesFirst(t *testing.T) {
	now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	var c ttlCache
	for i := range maxCacheSize {
		ttl := time.Minute
		if i%2 == 0 {
			ttl = time.Hour
		}
		c.set(strconv.Itoa(i), now, ttl)
	}
	now = now.Add(time.Minute)
	c.set("new", now, time.Hour)
	for i := 0; i < maxCacheSize; i += 2 {
		if !c.has(strconv.Itoa(i), now) {
			t.Fatalf("live entry %d evicted while expired entries were available", i)
		}
	}
	if want := maxCacheSize/2 + 1; len(c.entries) != want {
		t.Fatalf("%d entries, want %d", len(c.entries), want)
	}
}

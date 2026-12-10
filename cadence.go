package opentivec

import (
	"math"
	"sync"
	"time"
)

const (
	cadenceMaxKeys     = 4096
	cadenceRingSize    = 8
	cadenceMinPoints   = 7 // 6 intervals
	cadenceMaxGap      = 60 * time.Second
	cadenceMinMean     = 50 * time.Millisecond
	cadenceMaxMean     = 30 * time.Second
	cadenceCVThreshold = 0.08
)

type cadenceWindow struct {
	times [cadenceRingSize]time.Time
	head  int
	count int
	last  time.Time
}

// cadenceTracker tracks per-key inter-request timing in a bounded ring buffer
// to detect robotic fixed-period polling (low coefficient of variation).
type cadenceTracker struct {
	mu      sync.Mutex
	entries map[string]*cadenceWindow
}

// Observe records a request timestamp for key and reports whether the recent
// inter-request intervals exhibit robotic fixed-period cadence (CV < 0.08).
func (t *cadenceTracker) Observe(key string, now time.Time) (botCadence bool, cv float64) {
	if key == "" {
		return false, 0
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	if t.entries == nil {
		t.entries = make(map[string]*cadenceWindow)
	}

	w, ok := t.entries[key]
	if !ok {
		if len(t.entries) >= cadenceMaxKeys {
			t.evictLocked(now)
		}
		w = &cadenceWindow{}
		t.entries[key] = w
	}

	if w.count > 0 {
		gap := now.Sub(w.last)
		if gap < 0 || gap > cadenceMaxGap {
			w.head = 0
			w.count = 0
		}
	}

	w.times[w.head] = now
	w.head = (w.head + 1) % cadenceRingSize
	if w.count < cadenceRingSize {
		w.count++
	}
	w.last = now

	if w.count < cadenceMinPoints {
		return false, 0
	}

	start := (w.head - w.count + cadenceRingSize) % cadenceRingSize
	n := w.count - 1
	var gaps [cadenceRingSize - 1]float64
	var sum float64
	prev := w.times[start]
	for i := range n {
		cur := w.times[(start+i+1)%cadenceRingSize]
		d := cur.Sub(prev).Seconds()
		gaps[i] = d
		sum += d
		prev = cur
	}

	mean := sum / float64(n)
	if mean < cadenceMinMean.Seconds() || mean > cadenceMaxMean.Seconds() {
		return false, 0
	}

	var sqDiffSum float64
	for i := range n {
		diff := gaps[i] - mean
		sqDiffSum += diff * diff
	}
	stddev := math.Sqrt(sqDiffSum / float64(n))
	cv = stddev / mean
	return cv < cadenceCVThreshold, cv
}

func (t *cadenceTracker) evictLocked(now time.Time) {
	var oldestKey string
	var oldestTime time.Time
	removed := 0
	for k, w := range t.entries {
		if now.Sub(w.last) > cadenceMaxGap {
			delete(t.entries, k)
			removed++
			continue
		}
		if oldestKey == "" || w.last.Before(oldestTime) {
			oldestKey = k
			oldestTime = w.last
		}
	}
	if removed == 0 && oldestKey != "" {
		delete(t.entries, oldestKey)
	}
}

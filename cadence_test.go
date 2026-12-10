package opentivec

import (
	"fmt"
	"sync"
	"testing"
	"time"
)

func TestCadenceTrackerRoboticPolling(t *testing.T) {
	var tr cadenceTracker
	base := time.Unix(1700000000, 0).UTC()

	// First 6 points (5 intervals) are below the 6-interval minimum.
	for i := range 6 {
		bot, _ := tr.Observe("bot-1", base.Add(time.Duration(i)*time.Second))
		if bot {
			t.Fatalf("point %d: expected false before 6 intervals", i)
		}
	}

	// 7th point completes 6 intervals of exactly 1s -> CV == 0 -> bot cadence.
	bot, cv := tr.Observe("bot-1", base.Add(6*time.Second))
	if !bot || cv >= cadenceCVThreshold {
		t.Fatalf("expected robotic cadence detection, got bot=%v cv=%.6f", bot, cv)
	}
}

func TestCadenceTrackerHumanJitterNotFlagged(t *testing.T) {
	var tr cadenceTracker
	base := time.Unix(1700000000, 0).UTC()
	deltas := []time.Duration{
		0,
		800 * time.Millisecond,
		2300 * time.Millisecond,
		3100 * time.Millisecond,
		7400 * time.Millisecond,
		8900 * time.Millisecond,
		15200 * time.Millisecond,
		16100 * time.Millisecond,
	}
	for i, d := range deltas {
		bot, cv := tr.Observe("human-1", base.Add(d))
		if bot {
			t.Fatalf("point %d: unexpected bot cadence for human jitter (cv=%.4f)", i, cv)
		}
	}
}

func TestCadenceTrackerStaleGapResetsWindow(t *testing.T) {
	var tr cadenceTracker
	base := time.Unix(1700000000, 0).UTC()

	for i := range 5 {
		tr.Observe("k", base.Add(time.Duration(i)*time.Second))
	}
	// Gap > 60s resets the window.
	afterGap := base.Add(5*time.Second + 65*time.Second)
	for i := range 5 {
		bot, _ := tr.Observe("k", afterGap.Add(time.Duration(i)*time.Second))
		if bot {
			t.Fatalf("expected window reset after stale gap at step %d", i)
		}
	}
}

func TestCadenceTrackerMeanBounds(t *testing.T) {
	var tr cadenceTracker
	base := time.Unix(1700000000, 0).UTC()

	// Too fast (< 50ms mean): 10ms intervals.
	for i := range 8 {
		if bot, _ := tr.Observe("fast", base.Add(time.Duration(i)*10*time.Millisecond)); bot {
			t.Fatalf("too-fast burst should not trigger bot cadence at point %d", i)
		}
	}

	// Too slow (> 30s mean): 40s intervals.
	for i := range 8 {
		if bot, _ := tr.Observe("slow", base.Add(time.Duration(i)*40*time.Second)); bot {
			t.Fatalf("too-slow polling should not trigger bot cadence at point %d", i)
		}
	}
}

func TestCadenceTrackerBoundedAndConcurrent(t *testing.T) {
	var tr cadenceTracker
	base := time.Unix(1700000000, 0).UTC()

	for i := range cadenceMaxKeys + 200 {
		tr.Observe(fmt.Sprintf("k-%d", i), base.Add(time.Duration(i)*time.Millisecond))
	}
	tr.mu.Lock()
	size := len(tr.entries)
	tr.mu.Unlock()
	if size > cadenceMaxKeys {
		t.Fatalf("expected entries <= %d, got %d", cadenceMaxKeys, size)
	}

	var wg sync.WaitGroup
	for g := range 8 {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			key := fmt.Sprintf("conc-%d", id)
			for i := range 20 {
				tr.Observe(key, base.Add(time.Duration(i)*500*time.Millisecond))
			}
		}(g)
	}
	wg.Wait()
}

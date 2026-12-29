package adaptive

import (
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"github.com/yaklang/opentivec/telemetry"
	"github.com/yaklang/opentivec/train"
)

func rotationDecision(owner, id string, at time.Time) telemetry.Event {
	ev := telemetry.Event{ID: fmt.Sprint(owner, "/", id, "/", at.UnixNano()), Kind: telemetry.KindDecision, Owner: owner, Time: at,
		Decision: &telemetry.DecisionEvent{Allowed: true, DeviceDigest: id}}
	for _, kind := range []string{"ip", "subject"} {
		ev.Decision.Identifiers = append(ev.Decision.Identifiers, telemetry.DigestRef{Kind: kind, Digest: id})
	}
	return ev
}

func rotationBan(owner, id string, at time.Time) telemetry.Event {
	return telemetry.Event{ID: "ban/" + owner + "/" + id, Kind: telemetry.KindBan, Owner: owner, Time: at,
		Ban: &telemetry.BanEvent{EntityID: owner + "/" + id, Scope: owner, Reason: "abuse",
			Identifiers: []telemetry.DigestRef{{Kind: "device", Digest: id}}}}
}

func restoredWindow(t *testing.T, w *rollingWindow) *rollingWindow {
	t.Helper()
	data, err := json.Marshal(w.snapshot())
	if err != nil {
		t.Fatal(err)
	}
	var snap WindowSnapshot
	if err := json.Unmarshal(data, &snap); err != nil {
		t.Fatal(err)
	}
	out := newRollingWindow(normalizeConfig(nil, Config{}))
	out.restore(snap)
	return out
}

func TestRotationKeepsUnrelatedPairsAcrossSites(t *testing.T) {
	const day = 24 * time.Hour
	for _, tc := range []struct {
		name            string
		sites, requests int
		interval        time.Duration
	}{
		{"one busy site", 1, 300_000, day / 300_000},
		{"many sites at once", 100, 300_000, 3 * time.Millisecond},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l, err := New(Config{})
			if err != nil {
				t.Fatal(err)
			}
			at := time.Unix(1_800_000_000, 0)
			bans := 0
			for i := range tc.requests {
				now := at.Add(time.Duration(i) * tc.interval)
				l.window.ingest(rotationDecision(fmt.Sprint("busy", i%tc.sites), fmt.Sprint(i), now), fmt.Sprint(i))
				// A quiet site has its own ordinary rotation.
				if i%15 == 0 {
					l.window.ingest(rotationDecision("quiet", fmt.Sprint(i), now), fmt.Sprint("quiet", i))
				}
				if i > tc.requests/2 && i%(tc.requests/200) == 0 {
					owner := []string{"quiet", fmt.Sprint("busy", bans%tc.sites)}[bans%2]
					id := fmt.Sprint("bad", bans)
					l.window.ingest(rotationDecision(owner, id, now), id)
					l.window.ingest(rotationBan(owner, id, now.Add(time.Second)), "ban"+id)
					bans++
				}
			}
			end := at.Add(time.Duration(tc.requests)*tc.interval + time.Hour)
			opts := l.riskDatasetOptionsLocked(end)
			// The bounded identity graph has its own exclusions at this volume.
			opts.LinkLosses = nil
			ds := train.BuildRiskDataset(l.window.riskEvents(end), opts)
			if ds.Positives != bans || ds.LossTaintedBans != 0 {
				t.Fatalf("got %d positives and %d tainted bans, want %d and 0", ds.Positives, ds.LossTaintedBans, bans)
			}
		})
	}
}

func TestRotationHistoryBudgetAndRestore(t *testing.T) {
	w := newRollingWindow(normalizeConfig(nil, Config{}))
	at := time.Unix(1_800_000_000, 0)
	step := time.Millisecond
	const extra = 100
	for i := range maxRotationRecords + extra {
		w.rotations.record(telemetry.Event{Owner: fmt.Sprint(i), Time: at.Add(time.Duration(i) * step),
			Decision: &telemetry.DecisionEvent{DeviceDigest: "d"}})
	}
	forgotten := at.Add((extra - 1) * step)
	for _, window := range []*rollingWindow{w, restoredWindow(t, w)} {
		if len(window.rotations.records) != maxRotationRecords || !window.rotations.forgotten.Equal(forgotten) {
			t.Fatalf("got %d records, forgotten through %v", len(window.rotations.records), window.rotations.forgotten)
		}
		missing := func(owner string, at time.Time) time.Time {
			entry := &RiskFeedbackEntry{Event: rotationBan(owner, "d", at)}
			window.rotations.annotate(entry, window.triggerWindow)
			return entry.MissingAt
		}
		last := at.Add((maxRotationRecords + extra) * step)
		for _, i := range []int{extra, maxRotationRecords / 2, maxRotationRecords + extra - 1} {
			want := at.Add(time.Duration(i) * step)
			if got := missing(fmt.Sprint(i), want.Add(time.Second)); !got.Equal(want) {
				t.Errorf("record %d: missing at %v, want %v", i, got, want)
			}
		}
		// Overwritten history stays conservative without affecting other times.
		if got := missing("0", at.Add(time.Second)); !got.Equal(forgotten) {
			t.Errorf("overwritten record: missing at %v, want %v", got, forgotten)
		}
		if got := missing("0", at); !got.Equal(at) {
			t.Errorf("missing time %v is after the ban", got)
		}
		if got := missing("other", last.Add(window.triggerWindow)); !got.IsZero() {
			t.Errorf("unrelated ban is missing a decision at %v", got)
		}
	}
}

func TestRotationExpiresAfterLastEligibleBan(t *testing.T) {
	cfg := normalizeConfig(nil, Config{RiskFeedbackWindow: time.Hour, TriggerWindow: time.Minute})
	w := newRollingWindow(cfg)
	at := time.Unix(1_800_000_000, 0)
	ev := rotationDecision("a", "d", at)
	w.rotations.record(ev)
	last := at.Add(cfg.TriggerWindow + cfg.RiskFeedbackWindow)
	w.compact(last)
	if w.rotations.count != 3 {
		t.Fatal("dropped evidence at the inclusive pairing boundary")
	}
	w.compact(last.Add(time.Nanosecond))
	if w.rotations.count != 0 {
		t.Fatal("kept rotation history past the last eligible ban")
	}
	// The reservoir can release a decision long after that boundary.
	w.rotations.record(ev)
	if w.rotations.count != 0 {
		t.Fatal("recorded an expired decision")
	}
}

func TestRotationReadsOlderCheckpoints(t *testing.T) {
	at := time.Unix(1_800_000_000, 0)
	w := newRollingWindow(normalizeConfig(nil, Config{}))
	old := func(id string) RiskFeedbackEntry {
		return RiskFeedbackEntry{Event: rotationBan("a", id, at.Add(time.Minute))}
	}
	w.restore(WindowSnapshot{
		RiskEntries: []RiskFeedbackEntry{old("hit"), old("other")},
		RotationLosses: map[string][]telTimeRange{
			"a\x00device\x00hit": {{Start: at, End: at.Add(2 * time.Minute)}},
		},
	})
	for _, window := range []*rollingWindow{w, restoredWindow(t, w)} {
		losses := window.candidateLosses()
		if got := losses["a\x00device\x00hit"]; len(losses) != 1 || len(got) != 1 || !got[0].End.Equal(at.Add(time.Minute)) {
			t.Errorf("restored losses %v", losses)
		}
		for _, tc := range []struct {
			at      time.Time
			missing bool
		}{{at.Add(3 * time.Minute), true}, {at.Add(time.Hour), false}} {
			entry := &RiskFeedbackEntry{Event: rotationBan("a", "late", tc.at)}
			window.rotations.annotate(entry, window.triggerWindow)
			if entry.MissingAt.IsZero() == tc.missing {
				t.Errorf("ban at %v: missing decision at %v", tc.at, entry.MissingAt)
			}
		}
	}
}

func BenchmarkRotationAnnotate(b *testing.B) {
	var h rotationHistory
	at := time.Unix(1_800_000_000, 0)
	for i := range maxRotationRecords {
		h.push(rotationRecord{uint64(i), at.Add(time.Duration(i) * time.Millisecond).UnixNano()})
	}
	ban := rotationBan("a", "d", at.Add(maxRotationRecords*time.Millisecond))
	for b.Loop() {
		h.annotate(&RiskFeedbackEntry{Event: ban}, 5*time.Minute)
	}
}

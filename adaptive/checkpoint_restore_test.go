package adaptive

import (
	"fmt"
	"math"
	"testing"
	"time"

	"github.com/yaklang/opentivec/telemetry"
)

func TestBanWithNonFiniteTriggerIsRejected(t *testing.T) {
	for _, rate := range []float64{math.NaN(), math.Inf(1), math.Inf(-1)} {
		l, err := New(Config{})
		if err != nil {
			t.Fatal(err)
		}
		defer l.Close()
		ban := telemetry.Event{ID: "b", Kind: telemetry.KindBan, Owner: "o", Time: time.Unix(1_800_000_000, 0),
			Ban: &telemetry.BanEvent{Scope: "o", EntityID: "e", Trigger: &telemetry.RiskFeatures{FeatureMissingRate: rate}}}
		l.Ingest(ban, "")
		if l.Stats() != (LearnerStats{}) || len(l.window.riskNamespaces) != 0 {
			t.Errorf("rate %v: ban was admitted: %+v", rate, l.Stats())
		}
		if _, err := l.MarshalCheckpoint(); err != nil {
			t.Errorf("rate %v: %v", rate, err)
		}
		// The rejected ban must not claim the ID of its corrected delivery.
		ban.Ban.Trigger = &telemetry.RiskFeatures{FeatureMissingRate: 0.5}
		l.Ingest(ban, "")
		if l.Stats().IngestedEvents != 1 {
			t.Errorf("rate %v: corrected ban was not ingested: %+v", rate, l.Stats())
		}
	}
}

func TestFromCheckpointEnforcesRiskNamespaceLimit(t *testing.T) {
	l, err := New(Config{})
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	at := time.Unix(1_800_000_000, 0)
	for i := range maxRiskNamespaces {
		l.window.trackRiskNamespace(fmt.Sprint(i), at)
	}
	cp := l.Checkpoint()
	resumed, err := FromCheckpoint(cp, Config{})
	if err != nil {
		t.Fatalf("checkpoint at the limit: %v", err)
	}
	defer resumed.Close()
	if got := len(resumed.window.riskNamespaces); got != maxRiskNamespaces {
		t.Fatalf("restored %d namespaces, want %d", got, maxRiskNamespaces)
	}
	cp.Window.RiskNamespaces["extra"] = riskNamespace{LastSeen: at}
	if over, err := FromCheckpoint(cp, Config{}); err == nil {
		over.Close()
		t.Fatal("checkpoint above the namespace limit was accepted")
	}
}

func TestRestoreMergesBucketsWithTheSameID(t *testing.T) {
	l, err := New(Config{})
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	at := time.Unix(1_800_000_000, 0)
	for _, id := range []string{"a", "b"} {
		l.Ingest(telemetry.Event{ID: id, Kind: telemetry.KindDecision, Owner: "o", Time: at,
			Decision: &telemetry.DecisionEvent{Allowed: true, DeviceDigest: id}}, "")
	}
	cp := l.Checkpoint()
	cp.Window.TriggerDecisions = nil
	bucket := cp.Window.DecisionBuckets[0]
	if len(cp.Window.DecisionBuckets) != 1 || len(bucket.Items) != 2 {
		t.Fatalf("unexpected buckets: %+v", cp.Window.DecisionBuckets)
	}
	cp.Window.DecisionBuckets = []DecisionBucketSnapshot{
		{ID: bucket.ID, Items: bucket.Items[:1]},
		{ID: bucket.ID, Items: bucket.Items[1:]},
	}
	resumed, err := FromCheckpoint(cp, Config{})
	if err != nil {
		t.Fatal(err)
	}
	defer resumed.Close()
	w := resumed.window
	if got := len(w.riskEvents(at)); got != 2 {
		t.Errorf("restored %d decisions, want 2", got)
	}
	w.compact(at.Add(365 * 24 * time.Hour))
	if len(w.decisionReservoir.buckets) != 0 || len(w.residentDecCount) != 0 {
		t.Errorf("references outlived their decisions: buckets=%d decisions=%v",
			len(w.decisionReservoir.buckets), w.residentDecCount)
	}
}

func TestRestoreCandidateLossesAtNamespaceLimit(t *testing.T) {
	l, err := New(Config{})
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	at := time.Unix(1_800_000_000, 0)
	decision := telemetry.Event{ID: "old", Owner: "site", Kind: telemetry.KindDecision, Time: at,
		Decision: &telemetry.DecisionEvent{DeviceDigest: "d", Allowed: true}}
	ban := telemetry.Event{ID: "ban", Owner: "site", Kind: telemetry.KindBan, Time: at.Add(time.Minute),
		Ban: &telemetry.BanEvent{Scope: "site", EntityID: "e", Identifiers: []telemetry.DigestRef{{Kind: "device", Digest: "d"}}}}
	control := telemetry.Event{ID: "control", Owner: "0", Kind: telemetry.KindBan, Time: at,
		Ban: &telemetry.BanEvent{Scope: "0", EntityID: "control", Trigger: &telemetry.RiskFeatures{}}}
	l.Ingest(decision, "")
	l.Ingest(ban, "")
	l.Ingest(control, "")
	base := l.Checkpoint()
	base.Window.RiskNamespaces = nil
	base.Window.OverflowCandidates = []telemetry.Event{decision}
	lost := at.Add(30 * time.Second)
	for _, mode := range []string{"legacy", "rebin"} {
		t.Run(mode, func(t *testing.T) {
			cp := base
			switch mode {
			case "legacy":
				spans := []telTimeRange{{Start: lost, End: lost}}
				cp.Window.ScopedCandidateLosses = map[string][]telTimeRange{"site\x00device\x00d": spans}
				for i := range maxRiskNamespaces {
					cp.Window.ScopedCandidateLosses[fmt.Sprint(i)+ownerWildcard] = spans
				}
			case "rebin":
				cp.Window.RiskNamespaces = make(map[string]riskNamespace)
				for i := range maxRiskNamespaces {
					cp.Window.RiskNamespaces[fmt.Sprint(i)] = riskNamespace{LastSeen: at}
				}
				newer := decision
				newer.ID, newer.Time = "new", lost
				cp.Window.DecisionBuckets = []DecisionBucketSnapshot{{Items: []ReservoirEntrySnapshot{{Event: decision}, {Event: newer}}}}
			}
			resumed, err := FromCheckpoint(cp, Config{MaxDecisionEvents: 1})
			if err != nil {
				t.Fatal(err)
			}
			defer resumed.Close()
			if resumed.window.residentDecCount[telemetry.EventKey(decision)] != 0 {
				t.Error("restored a decision for an untracked owner")
			}
			now := at.Add(time.Hour)
			_, events := resumed.ExportWindowEvents(now)
			ds := BuildRiskDataset(events, resumed.ExportRiskDatasetOptions(now))
			if ds.Positives != 1 || len(ds.Samples) != 1 || ds.Samples[0].Owner != "0" {
				t.Fatalf("expected only the unaffected owner, got %+v", ds.Samples)
			}
		})
	}
}

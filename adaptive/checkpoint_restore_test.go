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
	if len(w.decisionReservoir.buckets) != 0 || len(w.residentDecCount) != 0 || len(w.residentIDs) != 0 {
		t.Errorf("references outlived their decisions: buckets=%d decisions=%v ids=%v",
			len(w.decisionReservoir.buckets), w.residentDecCount, w.residentIDs)
	}
}

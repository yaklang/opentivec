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

package adaptive_test

import (
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/yaklang/opentivec/adaptive"
	"github.com/yaklang/opentivec/telemetry"
	"github.com/yaklang/opentivec/train"
)

func TestMixedIdentifierCandidateRotation(t *testing.T) {
	cfg := adaptive.Config{}
	var decisions, bans []telemetry.Event
	for i := range 33 {
		decisions = append(decisions, riskDecision(fmt.Sprint("d", i), "device", "user", time.Duration(i+1)*time.Second))
	}
	for i := range 32 {
		bans = append(bans, riskBan(fmt.Sprint("b", i), "subject", "user", time.Duration(i+61)*time.Second))
	}
	// The device ban needs d0 after the subject bans consume d1 through d32.
	bans = append(bans, riskBan("wide", "device", "device", 93*time.Second))
	unrelated := []telemetry.Event{riskBan("outside", "subject", "user", 10*time.Minute)}
	at := 49 * time.Hour
	raw := slices.Concat(decisions, bans, unrelated)
	want := train.BuildRiskDataset(raw, adaptive.RiskDatasetOptionsForConfig(riskEpoch.Add(at), cfg, nil))
	if want.Positives != 33 {
		t.Fatalf("expected 33 offline pairs, got %d", want.Positives)
	}

	for _, tc := range []struct {
		name        string
		first, late []telemetry.Event
		checkpoint  time.Duration
	}{
		{"unrelated first", slices.Concat(unrelated, bans, decisions), nil, time.Hour},
		{"unrelated last", slices.Concat(bans, decisions, unrelated), nil, time.Hour},
		{"bans after ring rotation", decisions, slices.Concat(bans, unrelated), time.Hour},
		{"decision after reservoir expiry", slices.Concat(bans, decisions[:32], unrelated), decisions[32:], at},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l := riskLearner(t, cfg, nil)
			for _, ev := range tc.first {
				l.Ingest(ev, "")
			}
			for i := range 4096 {
				ev := riskDecision(fmt.Sprint("noise", i), "other", "", 11*time.Minute)
				ev.Decision.Allowed = false
				l.Ingest(ev, "")
			}
			l.ExportWindowEvents(riskEpoch.Add(tc.checkpoint))
			for _, source := range []*adaptive.Learner{l, riskLearner(t, cfg, l)} {
				for _, ev := range tc.late {
					source.Ingest(ev, "")
				}
				assertExactRiskDatasetParity(t, 0, tc.name, want, rollingRiskDataset(source, at))
				if extra := source.Checkpoint().Window.OverflowCandidates; len(extra) != 1 || extra[0].ID != "d0" {
					t.Fatalf("expected only d0 in the shared pool, got %d candidates", len(extra))
				}
			}
		})
	}
}

func TestDelayedBanAfterDisjointCandidateRotation(t *testing.T) {
	cfg := adaptive.Config{}
	l := riskLearner(t, cfg, nil)
	l.Ingest(riskDecision("earlier", "", "user", 0), "")
	later := riskDecision("later", "device", "", time.Second)
	later.Decision.Allowed = false
	l.Ingest(later, "")
	for i := range 4096 {
		ev := riskDecision(fmt.Sprint("other", i), "other", "", 2*time.Second)
		ev.Decision.Allowed = false
		l.Ingest(ev, "")
	}

	ban := riskBan("ban", "device", "device", 3*time.Second)
	ban.Ban.Identifiers = append(ban.Ban.Identifiers, telemetry.DigestRef{Kind: "subject", Digest: "user"})
	for _, source := range []*adaptive.Learner{l, riskLearner(t, cfg, l)} {
		source.Ingest(ban, "")
		ds := rollingRiskDataset(source, time.Minute)
		if ds.Positives != 0 || ds.LossTaintedBans != 1 {
			t.Errorf("positives = %d, tainted bans = %d, want 0 and 1", ds.Positives, ds.LossTaintedBans)
		}
	}
}

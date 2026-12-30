package adaptive_test

import (
	"context"
	"fmt"
	"math"
	"testing"
	"time"

	"github.com/yaklang/opentivec"
	"github.com/yaklang/opentivec/adaptive"
	"github.com/yaklang/opentivec/infer"
	"github.com/yaklang/opentivec/store/memory"
	"github.com/yaklang/opentivec/telemetry"
	"github.com/yaklang/opentivec/train"
)

func emitMixedV1ExternalFeedback(eng *opentivec.Engine, learner *adaptive.Learner, t0 time.Time, setNow func(time.Time)) {
	ctx := context.Background()
	for i := range 24 {
		now := t0.Add(time.Duration(i) * time.Minute)
		setNow(now)
		emitV1PositiveFeedback(ctx, eng, i)
		emitV1NegativeFeedback(ctx, eng, learner, now, i)
	}
}

func emitV1PositiveFeedback(ctx context.Context, eng *opentivec.Engine, i int) {
	label, outcome := telemetry.FeedbackAttackerVerdict, "malicious"
	if i%3 == 1 {
		label, outcome = telemetry.FeedbackFalseNegative, ""
	} else if i%3 == 2 {
		label, outcome = telemetry.FeedbackChallengeOutcome, string(telemetry.ChallengeFailed)
	}
	eng.EmitFeedback(ctx, "app.example", telemetry.FeedbackEvent{
		Scope:       "app.example",
		EntityID:    fmt.Sprintf("atk-ent-%02d", i),
		Label:       label,
		Outcome:     outcome,
		Source:      "retrospective",
		Identifiers: []telemetry.DigestRef{{Kind: "subject", Digest: fmt.Sprintf("atk-%02d", i)}},
		Features: &telemetry.RiskFeatures{
			ChurnCount: 4, ProtoTamper: true, HeaderMismatch: true, BotCadence: true, PriorBans: 2,
		},
	})
}

func emitV1NegativeFeedback(ctx context.Context, eng *opentivec.Engine, learner *adaptive.Learner, now time.Time, i int) {
	idNeg := []telemetry.DigestRef{{Kind: "subject", Digest: fmt.Sprintf("usr-%02d", i)}}
	label, outcome := telemetry.FeedbackFalsePositive, ""
	switch i % 4 {
	case 1:
		label, outcome = telemetry.FeedbackManualLift, "false_positive"
	case 2:
		label = telemetry.FeedbackAPIHarm
	case 3:
		label, outcome = telemetry.FeedbackChallengeOutcome, string(telemetry.ChallengePassed)
	}
	if i%4 == 0 {
		learner.Ingest(telemetry.Event{
			ID: fmt.Sprintf("dec-fp-%02d", i), Kind: telemetry.KindDecision, Time: now.Add(-30 * time.Second), Owner: "app.example",
			Decision: &telemetry.DecisionEvent{Identifiers: idNeg, Allowed: false, Risk: telemetry.RiskFeatures{TLSMismatch: true}},
		}, "")
		eng.EmitFeedback(ctx, "app.example", telemetry.FeedbackEvent{
			Scope: "app.example", EntityID: fmt.Sprintf("usr-ent-%02d", i),
			Label: label, Outcome: outcome, Source: "operator", Identifiers: idNeg,
		})
		return
	}
	eng.EmitFeedback(ctx, "app.example", telemetry.FeedbackEvent{
		Scope: "app.example", EntityID: fmt.Sprintf("usr-ent-%02d", i),
		Label: label, Outcome: outcome, Source: "operator", Identifiers: idNeg,
		Features: &telemetry.RiskFeatures{TLSMismatch: true},
	})
}

func TestExternalFeedbackEndToEndV1GateAndRollbackBlocklist(t *testing.T) {
	t0 := time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC)
	now := t0

	eng, err := opentivec.NewEngine(opentivec.Config{
		Secret: "test-secret-ext-fb-v1",
		Store:  memory.New(),
		Now:    func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	learner, err := adaptive.Attach(eng, adaptive.Config{
		Now:                   func() time.Time { return now },
		MinTrainRiskPositives: 8, MinTrainRiskNegatives: 8,
		MinValRiskPositives: 3, MinValRiskNegatives: 3,
	})
	if err != nil {
		t.Fatalf("Attach: %v", err)
	}
	defer learner.Close()

	emitMixedV1ExternalFeedback(eng, learner, t0, func(ts time.Time) { now = ts })
	if err := learner.Flush(context.Background()); err != nil {
		t.Fatalf("Flush: %v", err)
	}

	stepTime := t0.Add(2 * time.Hour)
	rep := learner.Step(stepTime)
	if !rep.Risk.Published || !rep.Risk.Gate.Admitted {
		t.Fatalf("expected external-feedback v1 RiskScorer to publish, got %+v", rep.Risk)
	}
	if rep.Risk.ExternalFeedbackPositives < 20 || rep.Risk.ExternalFeedbackNegatives < 20 || rep.Risk.ChallengeCalibrations < 10 {
		t.Fatalf("expected external feedback counters populated, got %+v", rep.Risk)
	}

	pAtk, _ := eng.Models().RiskScorer.Score(infer.RiskInput{
		ChurnCount: 4, ProtoTamper: true, HeaderMismatch: true, BotCadence: true, PriorBans: 2,
	})
	pFP, _ := eng.Models().RiskScorer.Score(infer.RiskInput{TLSMismatch: true})
	if !(pAtk > 0.8 && pFP < 0.35 && pAtk-pFP > 0.5) {
		t.Fatalf("unexpected score separation: atk=%.4f fp=%.4f", pAtk, pFP)
	}

	publishedDigest := eng.Models().RiskDigest
	if _, err := eng.RollbackModels(); err != nil {
		t.Fatalf("RollbackModels: %v", err)
	}
	if !eng.IsModelBlocked(publishedDigest) {
		t.Fatalf("expected rolled-back digest %q blocklisted", publishedDigest)
	}
	repAfter := learner.Step(stepTime.Add(time.Minute))
	if repAfter.Risk.Published || repAfter.Risk.Gate.Reason != "blocked_after_rollback" {
		t.Fatalf("expected blocklisted digest rejected after rollback, got %+v", repAfter.Risk)
	}
}

func emitRisk20FeedbackBatch(eng *opentivec.Engine, t0 time.Time, setNow func(time.Time)) {
	ctx := context.Background()
	for i := range 28 {
		setNow(t0.Add(time.Duration(i) * time.Minute))
		eng.EmitFeedback(ctx, "site.example", telemetry.FeedbackEvent{
			Scope: "site.example", EntityID: fmt.Sprintf("v2-atk-%02d", i),
			Label: telemetry.FeedbackAttackerVerdict, Outcome: "malicious",
			Identifiers: []telemetry.DigestRef{{Kind: "subject", Digest: fmt.Sprintf("v2-atk-%02d", i)}},
			Features:    &telemetry.RiskFeatures{HeaderMismatch: true, ProtoTamper: i%2 == 0},
			Behavior: &telemetry.RiskBehaviorFeatures{
				ActiveDays: 1, OKCount: 2, DecayedR: 75, Slow7d: 12, Slow7dCap: 15,
				E2Shapes24h: 3, E2ShapeQuota24h: 3, DriftSeverity: infer.DriftSeverityStrict,
			},
		})
		label, outcome := telemetry.FeedbackFalsePositive, ""
		if i%3 == 1 {
			label, outcome = telemetry.FeedbackChallengeOutcome, string(telemetry.ChallengePassed)
		} else if i%3 == 2 {
			label, outcome = telemetry.FeedbackManualLift, "mistaken_ban"
		}
		eng.EmitFeedback(ctx, "site.example", telemetry.FeedbackEvent{
			Scope: "site.example", EntityID: fmt.Sprintf("v2-usr-%02d", i),
			Label: label, Outcome: outcome,
			Identifiers: []telemetry.DigestRef{{Kind: "subject", Digest: fmt.Sprintf("v2-usr-%02d", i)}},
			Features:    &telemetry.RiskFeatures{TLSMismatch: true},
			Behavior: &telemetry.RiskBehaviorFeatures{
				ActiveDays: 14, OKCount: 100, DecayedR: 5, Slow7dCap: 15, E2ShapeQuota24h: 3,
				DriftSeverity: infer.DriftSeverityNone, SharedEgressFlag: i%2 == 0,
			},
		})
	}
}

func TestExternalFeedbackEndToEndRisk20V2GateAndRollbackBlocklist(t *testing.T) {
	t0 := time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC)
	now := t0

	eng, err := opentivec.NewEngine(opentivec.Config{
		Secret: "test-secret-ext-fb-v2", Store: memory.New(),
		RiskScorer: infer.NewDefaultRiskScorerV2(), Now: func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	learner, err := adaptive.Attach(eng, adaptive.Config{
		RiskFeatureSpace: infer.RiskFeatureSpaceV2, Now: func() time.Time { return now },
		MinTrainRiskPositives: 8, MinTrainRiskNegatives: 8,
		MinValRiskPositives: 3, MinValRiskNegatives: 3,
	})
	if err != nil {
		t.Fatalf("Attach v2: %v", err)
	}
	defer learner.Close()

	emitRisk20FeedbackBatch(eng, t0, func(ts time.Time) { now = ts })
	if err := learner.Flush(context.Background()); err != nil {
		t.Fatalf("Flush: %v", err)
	}

	stepTime := t0.Add(2 * time.Hour)
	rep := learner.Step(stepTime)
	if !rep.Risk.Published || !rep.Risk.Gate.Admitted {
		t.Fatalf("expected risk20.v2 model to publish, got %+v", rep.Risk)
	}
	scorer := eng.Models().RiskScorer
	if scorer == nil || scorer.FeatureSpace() != infer.RiskFeatureSpaceV2 || !scorer.Learned() {
		t.Fatalf("expected learned risk20.v2 RiskScorer on Engine, got %+v", scorer)
	}

	// Explicit Engine.ScoreRiskV2 + ModulateDeduction closed-loop check.
	pMature, learnedM := eng.ScoreRiskV2(
		infer.RiskInput{TLSMismatch: true},
		infer.RiskBehaviorInput{ActiveDays: 14, OKCount: 100, DecayedR: 5},
	)
	pAttacker, learnedA := eng.ScoreRiskV2(
		infer.RiskInput{HeaderMismatch: true, ProtoTamper: true},
		infer.RiskBehaviorInput{DecayedR: 80, Slow7d: 14, E2Shapes24h: 3, DriftSeverity: infer.DriftSeverityStrict},
	)
	if !learnedM || !learnedA {
		t.Fatalf("expected Engine.ScoreRiskV2 learned=true, got (%v,%v)", learnedM, learnedA)
	}
	if dMature, dAtk := infer.ModulateDeduction(30, pMature, 0, 0), infer.ModulateDeduction(30, pAttacker, 0, 0); !(dMature > 20 && dAtk == 0) {
		t.Fatalf("unexpected deduction modulation: mature=%.2f (p=%.4f) atk=%.2f (p=%.4f)", dMature, pMature, dAtk, pAttacker)
	}

	if _, err := eng.RollbackModels(); err != nil {
		t.Fatalf("RollbackModels: %v", err)
	}
	repBlocked := learner.Step(stepTime.Add(time.Minute))
	if repBlocked.Risk.Published || repBlocked.Risk.Gate.Reason != "blocked_after_rollback" {
		t.Fatalf("expected rolled-back risk20.v2 digest blocked, got %+v", repBlocked.Risk)
	}
}

func TestV1IncumbentUpgradeToRisk20V2AcrossCheckpointReload(t *testing.T) {
	t0 := time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC)
	now := t0

	v1Incumbent, err := infer.NewRiskScorer(infer.RiskModel{
		Version:      infer.CurrentRiskModelVersion,
		FeatureSpace: infer.RiskFeatureSpaceV1,
		Weights:      [infer.RiskDim]float64{1.0, 1.0, 1.0, 0.5, 0.2, 0.2, 0.5, 1.5, 1.0, 1.0, 1.0, 1.0, 0.8},
		Bias:         -2.0,
		Learned:      true,
	})
	if err != nil {
		t.Fatalf("NewRiskScorer v1: %v", err)
	}
	eng, err := opentivec.NewEngine(opentivec.Config{
		Secret: "test-v1-to-v2-upgrade", Store: memory.New(),
		RiskScorer: v1Incumbent, Now: func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	learner, err := adaptive.Attach(eng, adaptive.Config{
		RiskFeatureSpace: infer.RiskFeatureSpaceV2, Now: func() time.Time { return now },
		MinTrainRiskPositives: 8, MinTrainRiskNegatives: 8,
		MinValRiskPositives: 3, MinValRiskNegatives: 3,
	})
	if err != nil {
		t.Fatalf("Attach heterogeneous v1->v2: %v", err)
	}

	// Save checkpoint BEFORE v2 upgrade completes while v1 incumbent is still serving.
	rawCP, err := learner.MarshalCheckpoint()
	if err != nil {
		t.Fatalf("MarshalCheckpoint: %v", err)
	}
	_ = learner.Close()

	// Reload checkpoint WITHOUT specifying RiskFeatureSpace; target must remain risk20.v2.
	restored, err := adaptive.UnmarshalCheckpoint(rawCP, adaptive.Config{
		Now:                   func() time.Time { return now },
		MinTrainRiskPositives: 8, MinTrainRiskNegatives: 8,
		MinValRiskPositives: 3, MinValRiskNegatives: 3,
	})
	if err != nil {
		t.Fatalf("UnmarshalCheckpoint: %v", err)
	}
	defer restored.Close()
	if err := restored.AttachEngine(eng); err != nil {
		t.Fatalf("AttachEngine: %v", err)
	}

	emitRisk20FeedbackBatch(eng, t0, func(ts time.Time) { now = ts })
	if err := restored.Flush(context.Background()); err != nil {
		t.Fatalf("Flush: %v", err)
	}
	rep := restored.Step(t0.Add(2 * time.Hour))
	if !rep.Risk.Published || eng.Models().RiskScorer.FeatureSpace() != infer.RiskFeatureSpaceV2 {
		t.Fatalf("expected checkpoint-reloaded learner to upgrade v1 incumbent to risk20.v2, got rep=%+v fs=%q",
			rep.Risk, eng.Models().RiskScorer.FeatureSpace())
	}
}

func TestExternalFeedbackRejectsNonFiniteAndNonWhitelistManualLift(t *testing.T) {
	t0 := time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC)
	l, err := adaptive.New(adaptive.Config{Now: func() time.Time { return t0.Add(time.Hour) }})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer l.Close()

	badEvents := []telemetry.Event{
		{
			ID: "nan-conf", Kind: telemetry.KindFeedback, Time: t0, Owner: "app.example",
			Feedback: &telemetry.FeedbackEvent{Label: telemetry.FeedbackFalsePositive, Confidence: math.NaN(), Features: &telemetry.RiskFeatures{}},
		},
		{
			ID: "inf-miss", Kind: telemetry.KindFeedback, Time: t0, Owner: "app.example",
			Feedback: &telemetry.FeedbackEvent{Label: telemetry.FeedbackFalsePositive, Features: &telemetry.RiskFeatures{FeatureMissingRate: math.Inf(1)}},
		},
		{
			ID: "nan-beh", Kind: telemetry.KindFeedback, Time: t0, Owner: "app.example",
			Feedback: &telemetry.FeedbackEvent{Label: telemetry.FeedbackFalsePositive, Features: &telemetry.RiskFeatures{}, Behavior: &telemetry.RiskBehaviorFeatures{DriftSeverity: math.NaN()}},
		},
		{
			ID: "inf-dec", Kind: telemetry.KindDecision, Time: t0, Owner: "app.example",
			Decision: &telemetry.DecisionEvent{Allowed: true, RiskScore: math.Inf(-1)},
		},
	}
	for _, ev := range badEvents {
		l.Ingest(ev, "")
	}
	if st := l.Stats(); st.IngestedEvents != 0 {
		t.Fatalf("expected all non-finite events rejected at ingest, got stats=%+v", st)
	}
	if _, err := l.MarshalCheckpoint(); err != nil {
		t.Fatalf("MarshalCheckpoint must succeed after rejecting non-finite events: %v", err)
	}

	// Verify manual_lift strict allowlist: only false_positive / mistaken_ban / operator_override produce negatives.
	for i, outcome := range []string{"", "neutral", "policy", "expired", "unknown_reason", "false_positive", "mistaken_ban", "operator_override"} {
		l.Ingest(telemetry.Event{
			ID: fmt.Sprintf("ml-%d", i), Kind: telemetry.KindFeedback, Time: t0.Add(time.Duration(i) * time.Minute), Owner: "app.example",
			Feedback: &telemetry.FeedbackEvent{
				Scope: "app.example", Label: telemetry.FeedbackManualLift, Outcome: outcome,
				Identifiers: []telemetry.DigestRef{{Kind: "subject", Digest: fmt.Sprintf("ml-%d", i)}},
				Features:    &telemetry.RiskFeatures{TLSMismatch: true},
			},
		}, "")
	}
	rep := l.Step(t0.Add(time.Hour))
	if rep.Risk.ExternalFeedbackNegatives != 3 {
		t.Fatalf("expected exactly 3 allowlisted manual_lift negatives, got %+v", rep.Risk)
	}
}

func TestBuildRiskDatasetIncludesExternalFeedback(t *testing.T) {
	ids := []telemetry.DigestRef{{Kind: "device", Digest: "d1"}}
	events := []telemetry.Event{
		{
			ID: "clean", Kind: telemetry.KindDecision, Time: riskEpoch, Owner: "app.example",
			Decision: &telemetry.DecisionEvent{Identifiers: ids, Allowed: true},
		},
		{
			ID: "fn", Kind: telemetry.KindFeedback, Time: riskEpoch.Add(time.Hour), Owner: "app.example",
			Feedback: &telemetry.FeedbackEvent{
				Label: telemetry.FeedbackFalseNegative, Identifiers: ids, Features: &telemetry.RiskFeatures{ProtoTamper: true},
			},
		},
	}
	ds := adaptive.BuildRiskDataset(events, train.RiskDatasetOptions{})
	if len(ds.Samples) != 1 || ds.Samples[0].Kind != adaptive.RiskSampleExternalFalseNegative ||
		ds.Positives != 1 || ds.Negatives != 0 || ds.QuarantinedDecisions != 1 {
		t.Fatalf("unexpected risk dataset: %+v", ds)
	}
}

func TestFeedbackSharesDecisionSampleWithBan(t *testing.T) {
	ids := []telemetry.DigestRef{{Kind: "device", Digest: "d1"}}
	at := func(d time.Duration) time.Time { return riskEpoch.Add(d) }
	decision := telemetry.Event{
		ID: "decision", Kind: telemetry.KindDecision, Time: riskEpoch, Owner: "app.example",
		Decision: &telemetry.DecisionEvent{Identifiers: ids, Risk: telemetry.RiskFeatures{ProtoTamper: true}},
	}
	ban := telemetry.Event{
		ID: "ban", Kind: telemetry.KindBan, Time: at(time.Minute), Owner: "app.example",
		Ban: &telemetry.BanEvent{Scope: "app.example", EntityID: "e1", Identifiers: ids},
	}
	lift := telemetry.Event{
		ID: "lift", Kind: telemetry.KindLift, Time: at(2 * time.Minute), Owner: "app.example",
		Lift: &telemetry.LiftEvent{Scope: "app.example", EntityID: "e1", FalsePositive: true},
	}
	feedback := func(id string, after time.Duration, label telemetry.FeedbackLabel, outcome string, confidence float64) telemetry.Event {
		return telemetry.Event{
			ID: id, Kind: telemetry.KindFeedback, Time: at(after), Owner: "app.example",
			Feedback: &telemetry.FeedbackEvent{Label: label, Outcome: outcome, Confidence: confidence, Identifiers: ids},
		}
	}
	fp := feedback("fp", 3*time.Minute, telemetry.FeedbackFalsePositive, "", 0)
	fn := feedback("fn", 3*time.Minute, telemetry.FeedbackFalseNegative, "", 0)
	passed := feedback("passed", 3*time.Minute, telemetry.FeedbackChallengeOutcome, "passed", 0)
	lateBan, lateLift := ban, lift
	lateBan.Time, lateLift.Time = at(4*time.Minute), at(4*time.Minute+30*time.Second)

	for _, tc := range []struct {
		name   string
		events []telemetry.Event
		kind   train.RiskSampleKind
		label  float64
		weight float64
	}{
		{"false positive corrects ban", []telemetry.Event{ban, fp}, adaptive.RiskSampleExternalFalsePositive, 0, 2},
		{"manual lift corrects ban", []telemetry.Event{ban, feedback("ml", 3*time.Minute, telemetry.FeedbackManualLift, "false_positive", 0)}, adaptive.RiskSampleExternalManualLift, 0, 2},
		{"false negative confirms ban", []telemetry.Event{ban, fn}, adaptive.RiskSampleExternalFalseNegative, 1, 2},
		{"weaker confirmation keeps ban", []telemetry.Event{ban, feedback("fn", 3*time.Minute, telemetry.FeedbackFalseNegative, "", 0.25)}, train.RiskSampleBanTrigger, 1, 1},
		{"ban after false positive", []telemetry.Event{feedback("fp", 30*time.Second, telemetry.FeedbackFalsePositive, "", 0), ban}, train.RiskSampleBanTrigger, 1, 1},
		{"challenge does not correct ban", []telemetry.Event{ban, passed}, train.RiskSampleBanTrigger, 1, 1},
		{"ban overrides earlier challenge", []telemetry.Event{feedback("passed", 30*time.Second, telemetry.FeedbackChallengeOutcome, "passed", 0), ban}, train.RiskSampleBanTrigger, 1, 1},
		{"false positive repeats lift", []telemetry.Event{ban, lift, fp}, train.RiskSampleFalsePositiveLift, 0, 2},
		{"false negative overrides lift", []telemetry.Event{ban, lift, fn}, adaptive.RiskSampleExternalFalseNegative, 1, 2},
		{"false negative before lift", []telemetry.Event{ban, fn, lateLift}, train.RiskSampleFalsePositiveLift, 0, 2},
		{"earlier confirmation keeps time of ban", []telemetry.Event{feedback("fn", time.Minute, telemetry.FeedbackFalseNegative, "", 0), fp, lateBan}, adaptive.RiskSampleExternalFalseNegative, 1, 2},
		{"earlier correction keeps time of lift", []telemetry.Event{ban, feedback("harm", 2*time.Minute, telemetry.FeedbackAPIHarm, "", 0), fn, lateLift}, adaptive.RiskSampleExternalAPIHarm, 0, 2.5},
		{"false negative after late lift", []telemetry.Event{ban, lateLift, feedback("fn", 5*time.Minute, telemetry.FeedbackFalseNegative, "", 0)}, adaptive.RiskSampleExternalFalseNegative, 1, 2},
		{"repeated false negative", []telemetry.Event{fn, feedback("fn2", 4*time.Minute, telemetry.FeedbackFalseNegative, "", 0)}, adaptive.RiskSampleExternalFalseNegative, 1, 2},
		{"later verdict wins", []telemetry.Event{fn, feedback("fp", 4*time.Minute, telemetry.FeedbackFalsePositive, "", 0)}, adaptive.RiskSampleExternalFalsePositive, 0, 2},
		{"verdict overrides later challenge", []telemetry.Event{fn, feedback("passed", 4*time.Minute, telemetry.FeedbackChallengeOutcome, "passed", 0)}, adaptive.RiskSampleExternalFalseNegative, 1, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ds := adaptive.BuildRiskDataset(append([]telemetry.Event{decision}, tc.events...), train.RiskDatasetOptions{})
			if len(ds.Samples) != 1 {
				t.Fatalf("samples = %+v, want one", ds.Samples)
			}
			s := ds.Samples[0]
			if s.Kind != tc.kind || s.Label != tc.label || s.Weight != tc.weight || s.TriggerEventKey == "" {
				t.Fatalf("sample = %+v, want %s label %v weight %v", s, tc.kind, tc.label, tc.weight)
			}
			lifts := 0
			if tc.kind == train.RiskSampleFalsePositiveLift {
				lifts = 1
			}
			if ds.Positives != int(tc.label) || ds.Negatives != 1-int(tc.label) || ds.FalsePositiveLifts != lifts {
				t.Fatalf("counters do not match the sample: %+v", ds)
			}
		})
	}
}

func TestLearnerCountsOneSamplePerDecision(t *testing.T) {
	l, err := adaptive.New(adaptive.Config{})
	if err != nil {
		t.Fatal(err)
	}
	ids := []telemetry.DigestRef{{Kind: "device", Digest: "d1"}}
	l.Ingest(telemetry.Event{
		ID: "decision", Kind: telemetry.KindDecision, Time: riskEpoch, Owner: "app.example",
		Decision: &telemetry.DecisionEvent{Identifiers: ids},
	}, "")
	for i, label := range []telemetry.FeedbackLabel{telemetry.FeedbackFalseNegative, telemetry.FeedbackFalsePositive} {
		l.Ingest(telemetry.Event{
			ID: string(label), Kind: telemetry.KindFeedback, Time: riskEpoch.Add(time.Duration(i+1) * time.Minute), Owner: "app.example",
			Feedback: &telemetry.FeedbackEvent{Label: label, Identifiers: ids},
		}, "")
	}
	rep := l.Step(riskEpoch.Add(10 * time.Minute)).Risk
	if rep.ExternalFeedbackPositives != 0 || rep.ExternalFeedbackNegatives != 1 ||
		rep.TrainPositives+rep.ValPositives != 0 || rep.TrainNegatives+rep.ValNegatives != 1 {
		t.Fatalf("expected only the later verdict, got %+v", rep)
	}

	// A ban after both verdicts makes the decision positive again.
	l.Ingest(telemetry.Event{
		ID: "ban", Kind: telemetry.KindBan, Time: riskEpoch.Add(3 * time.Minute), Owner: "app.example",
		Ban: &telemetry.BanEvent{Scope: "app.example", EntityID: "e1", Identifiers: ids},
	}, "")
	rep = l.Step(riskEpoch.Add(20 * time.Minute)).Risk
	if rep.ExternalFeedbackPositives != 1 || rep.ExternalFeedbackNegatives != 0 ||
		rep.TrainPositives+rep.ValPositives != 1 || rep.TrainNegatives+rep.ValNegatives != 0 {
		t.Fatalf("expected the ban to settle the label, got %+v", rep)
	}

	// So does a false positive lift the other way.
	l.Ingest(telemetry.Event{
		ID: "lift", Kind: telemetry.KindLift, Time: riskEpoch.Add(4 * time.Minute), Owner: "app.example",
		Lift: &telemetry.LiftEvent{Scope: "app.example", EntityID: "e1", FalsePositive: true},
	}, "")
	rep = l.Step(riskEpoch.Add(30 * time.Minute)).Risk
	if rep.ExternalFeedbackPositives != 0 || rep.TrainPositives+rep.ValPositives != 0 || rep.TrainNegatives+rep.ValNegatives != 1 {
		t.Fatalf("expected the lift to settle the label, got %+v", rep)
	}
}

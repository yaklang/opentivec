package adaptive_test

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/yaklang/opentivec"
	"github.com/yaklang/opentivec/adaptive"
	"github.com/yaklang/opentivec/infer"
	"github.com/yaklang/opentivec/store/memory"
	"github.com/yaklang/opentivec/telemetry"
)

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
		MinTrainRiskPositives: 8,
		MinTrainRiskNegatives: 8,
		MinValRiskPositives:   3,
		MinValRiskNegatives:   3,
	})
	if err != nil {
		t.Fatalf("Attach: %v", err)
	}
	defer learner.Close()

	// Emit mixed external security operations feedback for disjoint entities.
	// Positive labels (attacker_verdict, false_negative, challenge_outcome=failed) carry
	// strong tamper/header/bot signals; negative corrective labels (false_positive, manual_lift,
	// api_harm, challenge_outcome=passed) carry benign or single-weak-signal profiles.
	ctx := context.Background()
	for i := range 24 {
		now = t0.Add(time.Duration(i) * time.Minute)
		idPos := []telemetry.DigestRef{{Kind: "subject", Digest: fmt.Sprintf("atk-%02d", i)}}
		label := telemetry.FeedbackAttackerVerdict
		outcome := "malicious"
		if i%3 == 1 {
			label = telemetry.FeedbackFalseNegative
			outcome = ""
		} else if i%3 == 2 {
			label = telemetry.FeedbackChallengeOutcome
			outcome = string(telemetry.ChallengeFailed)
		}
		eng.EmitFeedback(ctx, "app.example", telemetry.FeedbackEvent{
			Scope:       "app.example",
			EntityID:    fmt.Sprintf("atk-ent-%02d", i),
			Label:       label,
			Outcome:     outcome,
			Source:      "retrospective",
			Identifiers: idPos,
			Features: &telemetry.RiskFeatures{
				ChurnCount:     4,
				ProtoTamper:    true,
				HeaderMismatch: true,
				BotCadence:     true,
				PriorBans:      2,
			},
		})

		// Negative corrective feedback: false_positive, manual_lift, api_harm, challenge_outcome=passed.
		idNeg := []telemetry.DigestRef{{Kind: "subject", Digest: fmt.Sprintf("usr-%02d", i)}}
		negLabel := telemetry.FeedbackFalsePositive
		negOutcome := ""
		switch i % 4 {
		case 1:
			negLabel = telemetry.FeedbackManualLift
		case 2:
			negLabel = telemetry.FeedbackAPIHarm
		case 3:
			negLabel = telemetry.FeedbackChallengeOutcome
			negOutcome = string(telemetry.ChallengePassed)
		}
		// Exercise automatic trigger-decision feature pairing when Features is omitted.
		if i%4 == 0 {
			learner.Ingest(telemetry.Event{
				ID:    fmt.Sprintf("dec-fp-%02d", i),
				Kind:  telemetry.KindDecision,
				Time:  now.Add(-30 * time.Second),
				Owner: "app.example",
				Decision: &telemetry.DecisionEvent{
					Identifiers: idNeg,
					Allowed:     false,
					Risk:        telemetry.RiskFeatures{TLSMismatch: true},
				},
			}, "")
			eng.EmitFeedback(ctx, "app.example", telemetry.FeedbackEvent{
				Scope:       "app.example",
				EntityID:    fmt.Sprintf("usr-ent-%02d", i),
				Label:       negLabel,
				Outcome:     negOutcome,
				Source:      "operator",
				Identifiers: idNeg,
			})
		} else {
			eng.EmitFeedback(ctx, "app.example", telemetry.FeedbackEvent{
				Scope:       "app.example",
				EntityID:    fmt.Sprintf("usr-ent-%02d", i),
				Label:       negLabel,
				Outcome:     negOutcome,
				Source:      "operator",
				Identifiers: idNeg,
				Features:    &telemetry.RiskFeatures{TLSMismatch: true},
			})
		}
	}

	if err := learner.Flush(ctx); err != nil {
		t.Fatalf("Flush: %v", err)
	}

	stepTime := t0.Add(2 * time.Hour)
	rep := learner.Step(stepTime)
	if !rep.Risk.Published || !rep.Risk.Gate.Admitted {
		t.Fatalf("expected external-feedback v1 RiskScorer to pass gate and publish, got %+v", rep.Risk)
	}
	if rep.Risk.ExternalFeedbackPositives < 20 || rep.Risk.ExternalFeedbackNegatives < 20 || rep.Risk.ChallengeCalibrations < 10 {
		t.Fatalf("expected external feedback counters to reflect ingested labels, got %+v", rep.Risk)
	}

	publishedDigest := eng.Models().RiskDigest
	if publishedDigest == "" || !eng.Models().RiskScorer.Learned() {
		t.Fatalf("expected learned RiskScorer live on Engine, got %+v", eng.Models())
	}

	// Verify learned model separates attacker features from false-positive-corrected features.
	pAtk, _ := eng.Models().RiskScorer.Score(infer.RiskInput{
		ChurnCount: 4, ProtoTamper: true, HeaderMismatch: true, BotCadence: true, PriorBans: 2,
	})
	pFP, _ := eng.Models().RiskScorer.Score(infer.RiskInput{TLSMismatch: true})
	if !(pAtk > 0.8 && pFP < 0.35 && pAtk-pFP > 0.5) {
		t.Fatalf("unexpected score separation after external feedback: atk=%.4f fp=%.4f", pAtk, pFP)
	}

	// Rollback must permanently blocklist the rolled-back digest from being re-published.
	if _, err := eng.RollbackModels(); err != nil {
		t.Fatalf("RollbackModels: %v", err)
	}
	if !eng.IsModelBlocked(publishedDigest) {
		t.Fatalf("expected rolled-back digest %q to be blocklisted", publishedDigest)
	}
	repAfter := learner.Step(stepTime.Add(time.Minute))
	if repAfter.Risk.Published || repAfter.Risk.Gate.Reason != "blocked_after_rollback" {
		t.Fatalf("expected blocklisted digest to be rejected after rollback, got %+v", repAfter.Risk)
	}
}

func TestExternalFeedbackEndToEndRisk20V2GateAndRollbackBlocklist(t *testing.T) {
	t0 := time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC)
	now := t0

	eng, err := opentivec.NewEngine(opentivec.Config{
		Secret:     "test-secret-ext-fb-v2",
		Store:      memory.New(),
		RiskScorer: infer.NewDefaultRiskScorerV2(),
		Now:        func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}

	learner, err := adaptive.Attach(eng, adaptive.Config{
		RiskFeatureSpace:      infer.RiskFeatureSpaceV2,
		Now:                   func() time.Time { return now },
		MinTrainRiskPositives: 8,
		MinTrainRiskNegatives: 8,
		MinValRiskPositives:   3,
		MinValRiskNegatives:   3,
	})
	if err != nil {
		t.Fatalf("Attach v2: %v", err)
	}
	defer learner.Close()

	ctx := context.Background()
	for i := range 28 {
		now = t0.Add(time.Duration(i) * time.Minute)
		// Malicious entities: high decayed risk, slow ledger pressure, multi-shape probing, strict drift.
		eng.EmitFeedback(ctx, "site.example", telemetry.FeedbackEvent{
			Scope:       "site.example",
			EntityID:    fmt.Sprintf("v2-atk-%02d", i),
			Label:       telemetry.FeedbackAttackerVerdict,
			Outcome:     "malicious",
			Identifiers: []telemetry.DigestRef{{Kind: "subject", Digest: fmt.Sprintf("v2-atk-%02d", i)}},
			Features: &telemetry.RiskFeatures{
				HeaderMismatch: true,
				ProtoTamper:    i%2 == 0,
			},
			Behavior: &telemetry.RiskBehaviorFeatures{
				ActiveDays:      1,
				OKCount:         2,
				DecayedR:        75,
				Slow7d:          12,
				Slow7dCap:       15,
				E2Shapes24h:     3,
				E2ShapeQuota24h: 3,
				DriftSeverity:   infer.DriftSeverityStrict,
			},
		})

		// Benign established entities: 14 active days, 100 clean requests, occasional weak TLS mismatch.
		label := telemetry.FeedbackFalsePositive
		outcome := ""
		if i%3 == 1 {
			label = telemetry.FeedbackChallengeOutcome
			outcome = string(telemetry.ChallengePassed)
		} else if i%3 == 2 {
			label = telemetry.FeedbackManualLift
		}
		eng.EmitFeedback(ctx, "site.example", telemetry.FeedbackEvent{
			Scope:       "site.example",
			EntityID:    fmt.Sprintf("v2-usr-%02d", i),
			Label:       label,
			Outcome:     outcome,
			Identifiers: []telemetry.DigestRef{{Kind: "subject", Digest: fmt.Sprintf("v2-usr-%02d", i)}},
			Features: &telemetry.RiskFeatures{
				TLSMismatch: true,
			},
			Behavior: &telemetry.RiskBehaviorFeatures{
				ActiveDays:       14,
				OKCount:          100,
				DecayedR:         5,
				Slow7d:           0,
				Slow7dCap:        15,
				E2Shapes24h:      0,
				E2ShapeQuota24h:  3,
				DriftSeverity:    infer.DriftSeverityNone,
				SharedEgressFlag: i%2 == 0,
			},
		})
	}

	if err := learner.Flush(ctx); err != nil {
		t.Fatalf("Flush: %v", err)
	}

	stepTime := t0.Add(2 * time.Hour)
	rep := learner.Step(stepTime)
	if !rep.Risk.Published || !rep.Risk.Gate.Admitted {
		t.Fatalf("expected risk20.v2 model to pass Incumbent Gate and publish, got %+v", rep.Risk)
	}

	scorer := eng.Models().RiskScorer
	if scorer == nil || scorer.FeatureSpace() != infer.RiskFeatureSpaceV2 || !scorer.Learned() {
		t.Fatalf("expected learned risk20.v2 RiskScorer on Engine, got %+v", scorer)
	}
	model := scorer.Model()
	if model.BehaviorWeights[0] > 0 || model.BehaviorWeights[1] > 0 {
		t.Fatalf("maturity weights must remain <= 0, got %v", model.BehaviorWeights[:2])
	}
	for i := 2; i < 6; i++ {
		if model.BehaviorWeights[i] < 0 {
			t.Fatalf("behavior risk weight[%d] must remain >= 0, got %v", i, model.BehaviorWeights[i])
		}
	}

	// Score + ModulateDeduction end-to-end check.
	pMature, _ := scorer.ScoreV2(infer.RiskFeaturesV2{
		RiskInput:         infer.RiskInput{TLSMismatch: true},
		RiskBehaviorInput: infer.RiskBehaviorInput{ActiveDays: 14, OKCount: 100, DecayedR: 5},
	})
	pAttacker, _ := scorer.ScoreV2(infer.RiskFeaturesV2{
		RiskInput: infer.RiskInput{HeaderMismatch: true, ProtoTamper: true},
		RiskBehaviorInput: infer.RiskBehaviorInput{
			DecayedR: 80, Slow7d: 14, E2Shapes24h: 3, DriftSeverity: infer.DriftSeverityStrict,
		},
	})
	dMature := infer.ModulateDeduction(30, pMature, 0, 0)
	dAttacker := infer.ModulateDeduction(30, pAttacker, 0, 0)
	if !(dMature > 20 && dAttacker == 0) {
		t.Fatalf("expected mature entity to retain deduction and attacker to be suppressed: pMature=%.4f dMature=%.2f pAtk=%.4f dAtk=%.2f",
			pMature, dMature, pAttacker, dAttacker)
	}

	// Checkpoint round-trip preserves risk20.v2 feature space and learned model.
	rawCP, err := learner.MarshalCheckpoint()
	if err != nil {
		t.Fatalf("MarshalCheckpoint: %v", err)
	}
	restored, err := adaptive.UnmarshalCheckpoint(rawCP, adaptive.Config{Now: func() time.Time { return stepTime }})
	if err != nil {
		t.Fatalf("UnmarshalCheckpoint: %v", err)
	}
	defer restored.Close()
	if restored.RiskScorer().FeatureSpace() != infer.RiskFeatureSpaceV2 || restored.RiskScorer().Digest() != scorer.Digest() {
		t.Fatalf("restored v2 risk scorer mismatch: fs=%q digest=%q want=%q",
			restored.RiskScorer().FeatureSpace(), restored.RiskScorer().Digest(), scorer.Digest())
	}

	// Rollback permanently blocks the rolled-back risk20.v2 digest.
	badDigest := scorer.Digest()
	if _, err := eng.RollbackModels(); err != nil {
		t.Fatalf("RollbackModels: %v", err)
	}
	repBlocked := learner.Step(stepTime.Add(time.Minute))
	if repBlocked.Risk.Published || repBlocked.Risk.Gate.Reason != "blocked_after_rollback" {
		t.Fatalf("expected rolled-back risk20.v2 digest %q to stay blocked, got %+v", badDigest, repBlocked.Risk)
	}
}

func TestExternalFeedbackQuarantineAndNeutralPolicyLift(t *testing.T) {
	t0 := time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC)
	l, err := adaptive.New(adaptive.Config{
		Now:                   func() time.Time { return t0.Add(48 * time.Hour) },
		MinTrainRiskPositives: 1,
		MinTrainRiskNegatives: 1,
		MinValRiskPositives:   1,
		MinValRiskNegatives:   1,
		MaxEntityCleanWeight:  2.0,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer l.Close()

	// Mature clean decision for sub-bad, followed by attacker_verdict=malicious within QuarantineWindow.
	l.Ingest(telemetry.Event{
		ID:    "clean-sub-bad",
		Kind:  telemetry.KindDecision,
		Time:  t0,
		Owner: "app.example",
		Decision: &telemetry.DecisionEvent{
			Identifiers: []telemetry.DigestRef{{Kind: "subject", Digest: "sub-bad"}},
			Allowed:     true,
		},
	}, "")
	l.Ingest(telemetry.Event{
		ID:    "verdict-sub-bad",
		Kind:  telemetry.KindFeedback,
		Time:  t0.Add(2 * time.Hour),
		Owner: "app.example",
		Feedback: &telemetry.FeedbackEvent{
			Scope:       "app.example",
			Label:       telemetry.FeedbackAttackerVerdict,
			Outcome:     "malicious",
			Identifiers: []telemetry.DigestRef{{Kind: "subject", Digest: "sub-bad"}},
			Features:    &telemetry.RiskFeatures{ProtoTamper: true},
		},
	}, "")
	// Routine policy manual_lift must be neutralized (not counted as negative).
	l.Ingest(telemetry.Event{
		ID:    "policy-lift",
		Kind:  telemetry.KindFeedback,
		Time:  t0.Add(3 * time.Hour),
		Owner: "app.example",
		Feedback: &telemetry.FeedbackEvent{
			Scope:       "app.example",
			Label:       telemetry.FeedbackManualLift,
			Outcome:     "policy",
			Identifiers: []telemetry.DigestRef{{Kind: "subject", Digest: "sub-policy"}},
			Features:    &telemetry.RiskFeatures{HeaderMismatch: true},
		},
	}, "")

	rep := l.Step(t0.Add(48 * time.Hour))
	if rep.Risk.QuarantinedDecisions != 1 {
		t.Fatalf("expected clean decision for confirmed attacker to be quarantined, got %+v", rep.Risk)
	}
	if rep.Risk.ExternalFeedbackPositives != 1 || rep.Risk.ExternalFeedbackNegatives != 0 {
		t.Fatalf("expected 1 external positive and 0 external negatives (policy lift neutralized), got %+v", rep.Risk)
	}
}

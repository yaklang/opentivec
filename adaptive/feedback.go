package adaptive

import (
	"time"

	"github.com/yaklang/opentivec/fingerprint"
	"github.com/yaklang/opentivec/infer"
	"github.com/yaklang/opentivec/telemetry"
	"github.com/yaklang/opentivec/train"
)

type (
	telEvent     = telemetry.Event
	telTimeRange = telemetry.TimeRange
	telDigestRef = telemetry.DigestRef
	riskEntLink  = train.RiskEntityLink
)

// MatcherStepSummary reports one rolling Matcher training and holdout gate evaluation cycle.
type MatcherStepSummary struct {
	TrainPositives     int               `json:"train_positives"`
	TrainHardNegatives int               `json:"train_hard_negatives"`
	ValPositives       int               `json:"val_positives"`
	ValHardNegatives   int               `json:"val_hard_negatives"`
	Gate               train.GateVerdict `json:"gate"`
	Published          bool              `json:"published"`
	Digest             string            `json:"digest,omitempty"`
	Error              string            `json:"error,omitempty"`
}

// RiskStepSummary reports one rolling RiskScorer training and holdout gate evaluation cycle.
type RiskStepSummary struct {
	TrainPositives            int                   `json:"train_positives"`
	TrainNegatives            int                   `json:"train_negatives"`
	ValPositives              int                   `json:"val_positives"`
	ValNegatives              int                   `json:"val_negatives"`
	ImmatureDecisions         int                   `json:"immature_decisions"`
	LossTaintedDecisions      int                   `json:"loss_tainted_decisions"`
	LossTaintedBans           int                   `json:"loss_tainted_bans"`
	QuarantinedDecisions      int                   `json:"quarantined_decisions"`
	NeutralizedPolicyLift     int                   `json:"neutralized_policy_lifts"`
	FalsePositiveLifts        int                   `json:"false_positive_lifts"`
	ExternalFeedbackPositives int                   `json:"external_feedback_positives,omitempty"`
	ExternalFeedbackNegatives int                   `json:"external_feedback_negatives,omitempty"`
	ChallengeCalibrations     int                   `json:"challenge_calibrations,omitempty"`
	Gate                      train.RiskGateVerdict `json:"gate"`
	Published                 bool                  `json:"published"`
	Digest                    string                `json:"digest,omitempty"`
	Error                     string                `json:"error,omitempty"`
}

// StepReport summarizes one complete deterministic online learning tick at StepTime.
type StepReport struct {
	StepTime time.Time          `json:"step_time"`
	Matcher  MatcherStepSummary `json:"matcher"`
	Risk     RiskStepSummary    `json:"risk"`
}

type matcherEvalOutcome struct {
	summary   MatcherStepSummary
	candidate *infer.Matcher
}

type riskEvalOutcome struct {
	summary   RiskStepSummary
	candidate *infer.RiskScorer
}

// DatasetOptionsForConfig returns the exact train.DatasetOptions used by online Matcher learning
// so offline replay and online rolling evaluation share identical sample construction parameters.
func DatasetOptionsForConfig(baseProfile *fingerprint.Profile, cfg Config) train.DatasetOptions {
	nc := normalizeConfig(baseProfile, cfg)
	return train.DatasetOptions{
		Profile:                     nc.BaseProfile,
		ProbationTTL:                nc.ProbationTTL,
		MaxObservationsPerDevice:    nc.MaxObservationsPerDevice,
		MinDeviceAge:                train.DefaultMinDeviceAge,
		MaxObservationsPerNetwork:   train.DefaultMaxObservationsPerNetwork,
		MaxEntityPositiveWeight:     nc.MaxEntityPositiveWeight,
		MaxEntityHardNegativeWeight: train.DefaultMaxEntityHardNegativeWeight,
		ReadOnlyFeatures:            true,
	}
}

func riskEntityKeyForDecision(ev telemetry.Event) string {
	if ev.Decision == nil {
		return ev.Owner + "\x00anon"
	}
	return train.PrimaryRiskEntityKey(ev.Owner, ev.Decision.DeviceDigest, ev.Decision.Identifiers)
}

// RiskDatasetOptionsForConfig returns the exact train.RiskDatasetOptions used by online Risk learning.
func RiskDatasetOptionsForConfig(now time.Time, cfg Config, feedbackLosses []telemetry.TimeRange) train.RiskDatasetOptions {
	nc := normalizeConfig(nil, cfg)
	decisionSpan := nc.RiskMaturity + nc.TrainWindow
	entityLinkWin := max(nc.RiskFeedbackWindow+nc.TriggerWindow, decisionSpan+nc.QuarantineWindow)
	return train.RiskDatasetOptions{
		TriggerWindow:           nc.TriggerWindow,
		QuarantineWindow:        nc.QuarantineWindow,
		FalsePositiveLiftWeight: nc.FalsePositiveLiftWeight,
		ReferenceTime:           now,
		MinMaturity:             nc.RiskMaturity,
		DecisionWindow:          decisionSpan,
		PositiveWindow:          nc.RiskFeedbackWindow,
		EntityLinkWindow:        entityLinkWin,
		FeedbackLosses:          feedbackLosses,
		MaxEntityCleanWeight:    nc.MaxEntityCleanWeight,
	}
}

// BuildRiskDataset builds the risk samples a Learner trains on: those of train.BuildRiskDataset
// combined with external feedback events, whose positives also quarantine nearby clean decisions.
func BuildRiskDataset(events []telemetry.Event, opts train.RiskDatasetOptions) *train.RiskDataset {
	ds := train.BuildRiskDataset(events, opts)
	mergeExternalFeedback(ds, events, opts)
	return ds
}

func evaluateMatcherCycle(
	events []telemetry.Event,
	cfg normalizedConfig,
	anchor *infer.MatcherModel,
	incumbent *infer.Matcher,
	blocked map[string]bool,
) matcherEvalOutcome {
	fullDS := train.BuildDataset(events, train.DatasetOptions{
		Profile:                     cfg.BaseProfile,
		ProbationTTL:                cfg.ProbationTTL,
		MaxObservationsPerDevice:    cfg.MaxObservationsPerDevice,
		MinDeviceAge:                train.DefaultMinDeviceAge,
		MaxObservationsPerNetwork:   train.DefaultMaxObservationsPerNetwork,
		MaxEntityPositiveWeight:     cfg.MaxEntityPositiveWeight,
		MaxEntityHardNegativeWeight: train.DefaultMaxEntityHardNegativeWeight,
		ReadOnlyFeatures:            true,
	})
	trainDS, valDS := train.SplitDatasetByEntity(fullDS, cfg.ValidationRatio, cfg.SplitSeed)

	out := matcherEvalOutcome{
		summary: MatcherStepSummary{
			TrainPositives:     trainDS.WeakPositives,
			TrainHardNegatives: trainDS.HardNegatives,
			ValPositives:       valDS.WeakPositives,
			ValHardNegatives:   valDS.HardNegatives,
		},
	}

	rep, err := train.TrainMatcher(trainDS, train.MatcherTrainConfig{
		Profile:           cfg.BaseProfile,
		Anchor:            anchor,
		Epochs:            cfg.MatcherEpochs,
		LearningRate:      cfg.MatcherLR,
		L2:                cfg.MatcherL2,
		Threshold:         cfg.MatcherThreshold,
		ChurnThreshold:    cfg.MatcherChurnThreshold,
		MinPositives:      cfg.MinTrainPositives,
		MinHardNegatives:  cfg.MinTrainHardNegatives,
		MinPositiveRecall: cfg.MinPositiveRecall,
		MinWeightSamples:  cfg.MinWeightSamples,
	})
	if err != nil {
		out.summary.Error = err.Error()
		return out
	}

	if !rep.Model.Learned {
		out.summary.Gate = train.GateVerdict{
			Admitted: false,
			Reason:   rep.Gate.Reason,
		}
		return out
	}

	cand, err := infer.NewMatcher(rep.Model)
	if err != nil {
		out.summary.Error = err.Error()
		return out
	}
	out.summary.Digest = cand.Digest()

	if blocked[cand.Digest()] {
		out.summary.Gate = train.GateVerdict{
			Admitted: false,
			Reason:   "blocked_after_rollback",
		}
		return out
	}

	base := incumbent
	if base == nil {
		base, _ = infer.NewMatcher(infer.MatcherModel{
			Profile: *cfg.BaseProfile,
			Learned: false,
		})
	}
	gate := train.EvaluateMatcherIncumbentGate(
		valDS,
		cand,
		base,
		cfg.MinValPositives,
		cfg.MinValHardNegatives,
		cfg.MinPositiveRecall,
	)
	out.summary.Gate = gate
	if gate.Admitted {
		out.candidate = cand
	}
	return out
}

func evaluateRiskCycle(
	events []telemetry.Event,
	opts train.RiskDatasetOptions,
	cfg normalizedConfig,
	anchor *infer.RiskModel,
	incumbent *infer.RiskScorer,
	blocked map[string]bool,
) riskEvalOutcome {
	fullDS := train.BuildRiskDataset(events, opts)
	fbStats, fbBehaviors := mergeExternalFeedback(fullDS, events, opts)
	if cfg.RiskFeatureSpace == infer.RiskFeatureSpaceV2 {
		return evaluateRiskCycleV2(fullDS, events, fbBehaviors, fbStats, cfg, anchor, incumbent, blocked)
	}
	trainDS, valDS := train.SplitRiskDatasetByEntity(fullDS, cfg.ValidationRatio, cfg.SplitSeed)

	out := riskEvalOutcome{
		summary: RiskStepSummary{
			TrainPositives:            trainDS.Positives,
			TrainNegatives:            trainDS.Negatives,
			ValPositives:              valDS.Positives,
			ValNegatives:              valDS.Negatives,
			ImmatureDecisions:         fullDS.ImmatureDecisions,
			LossTaintedDecisions:      fullDS.LossTaintedDecisions,
			LossTaintedBans:           fullDS.LossTaintedBans,
			QuarantinedDecisions:      fullDS.QuarantinedDecisions,
			NeutralizedPolicyLift:     fullDS.NeutralizedPolicyLift,
			FalsePositiveLifts:        fullDS.FalsePositiveLifts,
			ExternalFeedbackPositives: fbStats.positives,
			ExternalFeedbackNegatives: fbStats.negatives,
			ChallengeCalibrations:     fbStats.challenges,
		},
	}

	rep, err := train.TrainRisk(trainDS, train.RiskTrainConfig{
		Anchor:       anchor,
		Epochs:       cfg.RiskEpochs,
		LearningRate: cfg.RiskLR,
		L2:           cfg.RiskL2,
		MinPositives: cfg.MinTrainRiskPositives,
		MinNegatives: cfg.MinTrainRiskNegatives,
	})
	if err != nil {
		out.summary.Error = err.Error()
		return out
	}
	if !rep.Model.Learned {
		out.summary.Gate = train.RiskGateVerdict{
			Admitted: false,
			Reason:   rep.Gate.Reason,
		}
		return out
	}

	cand, err := infer.NewRiskScorer(rep.Model)
	if err != nil {
		out.summary.Error = err.Error()
		return out
	}
	out.summary.Digest = cand.Digest()

	if blocked[cand.Digest()] {
		out.summary.Gate = train.RiskGateVerdict{
			Admitted: false,
			Reason:   "blocked_after_rollback",
		}
		return out
	}

	gate := train.EvaluateRiskIncumbentGate(
		valDS,
		cand,
		incumbent,
		cfg.MinValRiskPositives,
		cfg.MinValRiskNegatives,
	)
	out.summary.Gate = gate
	if gate.Admitted {
		out.candidate = cand
	}
	return out
}

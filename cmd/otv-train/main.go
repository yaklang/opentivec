package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/yaklang/opentivec/adaptive"
	"github.com/yaklang/opentivec/fingerprint"
	"github.com/yaklang/opentivec/infer"
	"github.com/yaklang/opentivec/telemetry"
	"github.com/yaklang/opentivec/train"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		printUsage(stderr)
		return 2
	}
	switch args[0] {
	case "matcher":
		if err := runMatcher(args[1:], stdout, stderr); err != nil {
			fmt.Fprintf(stderr, "otv-train matcher: %v\n", err)
			return 1
		}
		return 0
	case "risk":
		if err := runRisk(args[1:], stdout, stderr); err != nil {
			fmt.Fprintf(stderr, "otv-train risk: %v\n", err)
			return 1
		}
		return 0
	case "classifier":
		if err := runClassifier(args[1:], stdout, stderr); err != nil {
			fmt.Fprintf(stderr, "otv-train classifier: %v\n", err)
			return 1
		}
		return 0
	case "-h", "--help", "help":
		printUsage(stdout)
		return 0
	default:
		fmt.Fprintf(stderr, "otv-train: unknown subcommand %q\n", args[0])
		printUsage(stderr)
		return 2
	}
}

func printUsage(w io.Writer) {
	fmt.Fprintln(w, "Usage: otv-train <subcommand> [flags]")
	fmt.Fprintln(w, "")
	fmt.Fprintln(w, "Subcommands:")
	fmt.Fprintln(w, "  matcher      Train and validate a read-only infer.MatcherModel from telemetry JSONL")
	fmt.Fprintln(w, "  risk         Train and validate a read-only infer.RiskModel from decision/ban/lift/feedback JSONL")
	fmt.Fprintln(w, "  classifier   Train and validate a read-only infer.ClassifierModel from labeled JSONL")
}

func runMatcher(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("matcher", flag.ContinueOnError)
	fs.SetOutput(stderr)

	eventsPath := fs.String("events", "", "Path to input telemetry events.jsonl file (required)")
	outPath := fs.String("out", "", "Path to output infer.MatcherModel JSON file (required)")
	profilePath := fs.String("profile", "", "Optional path to base fingerprint.Profile JSON file")
	reportPath := fs.String("report", "", "Optional path to write full MatcherTrainReport JSON")
	epochs := fs.Int("epochs", 250, "Training epochs for batch L2 logistic regression")
	lr := fs.Float64("lr", 0.8, "Initial learning rate")
	l2 := fs.Float64("l2", 1e-3, "L2 regularization penalty")
	threshold := fs.Float64("threshold", 0.5, "Same-device probability cutoff")
	minPos := fs.Int("min-positives", 10, "Minimum total weight of clean positive pairs required for learned admission")
	minHardNeg := fs.Int("min-hard-negatives", 5, "Minimum devices with twin_split hard negative pairs required for learned admission")
	weakNeg := fs.Int("weak-negatives", 0, "Optional maximum sampled cross-device weak negative pairs")

	if err := fs.Parse(args); err != nil {
		return err
	}
	if *eventsPath == "" || *outPath == "" {
		return errors.New("--events and --out are required")
	}

	var prof *fingerprint.Profile
	if *profilePath != "" {
		rawProf, err := os.ReadFile(*profilePath)
		if err != nil {
			return fmt.Errorf("read profile: %w", err)
		}
		var p fingerprint.Profile
		if err := json.Unmarshal(rawProf, &p); err != nil {
			return fmt.Errorf("decode profile: %w", err)
		}
		prof = &p
	}

	ds, err := train.LoadDataset(*eventsPath, train.DatasetOptions{
		Profile:                     prof,
		MaxWeakNegatives:            *weakNeg,
		MaxObservationsPerDevice:    train.DefaultMaxObservationsPerDevice,
		MinDeviceAge:                train.DefaultMinDeviceAge,
		MaxObservationsPerNetwork:   train.DefaultMaxObservationsPerNetwork,
		MaxEntityPositiveWeight:     train.DefaultMaxEntityWeight,
		MaxEntityHardNegativeWeight: train.DefaultMaxEntityHardNegativeWeight,
	})
	if err != nil {
		return fmt.Errorf("load dataset: %w", err)
	}

	fit, holdout := train.SplitDatasetByEntity(ds, train.DefaultValidationRatio, train.DefaultSplitSeed)
	report, err := train.TrainMatcher(fit, train.MatcherTrainConfig{
		Profile:          prof,
		Epochs:           *epochs,
		LearningRate:     *lr,
		L2:               *l2,
		Threshold:        *threshold,
		MinPositives:     *minPos,
		MinHardNegatives: *minHardNeg,
	})
	if err != nil {
		return fmt.Errorf("train matcher: %w", err)
	}
	// Recovery diagnostics describe the source log, including excluded records.
	report.UnlabeledRecovers = ds.UnlabeledRecovers
	report.AmbiguousRecovers = ds.AmbiguousRecovers
	if report.Model.Learned {
		candidate, err := infer.NewMatcher(report.Model)
		if err != nil {
			return err
		}
		// Compare against the same rules and training-only feature calibration
		// that will be deployed if the learned model fails the holdout gate.
		baseline, err := infer.NewMatcher(infer.MatcherModel{
			Profile:        report.Model.Profile,
			FeatureWeights: report.Model.FeatureWeights,
			Threshold:      report.Model.Threshold,
			ChurnThreshold: report.Model.ChurnThreshold,
		})
		if err != nil {
			return err
		}
		report.Gate = train.EvaluateMatcherIncumbentGate(holdout, candidate, baseline, 3, 2, 0)
		if !report.Gate.Admitted {
			report.Model = baseline.Model()
		}
	}

	if err := infer.SaveMatcher(*outPath, report.Model); err != nil {
		return fmt.Errorf("save matcher: %w", err)
	}

	if *reportPath != "" {
		rawRep, err := json.MarshalIndent(report, "", "  ")
		if err != nil {
			return fmt.Errorf("marshal report: %w", err)
		}
		rawRep = append(rawRep, '\n')
		if err := os.WriteFile(*reportPath, rawRep, 0o644); err != nil {
			return fmt.Errorf("write report: %w", err)
		}
	}

	summary := map[string]any{
		"out":                              *outPath,
		"learned":                          report.Model.Learned,
		"gate_admitted":                    report.Gate.Admitted,
		"gate_reason":                      report.Gate.Reason,
		"weak_positives":                   report.WeakPositives,
		"hard_negatives":                   report.HardNegatives,
		"hard_negative_devices":            report.HardNegativeDevices,
		"validation_weak_positives":        holdout.WeakPositives,
		"validation_hard_negatives":        holdout.HardNegatives,
		"validation_hard_negative_devices": holdout.HardNegativeDevices(),
		"unlabeled_recovers":               report.UnlabeledRecovers,
		"ambiguous_recovers":               report.AmbiguousRecovers,
	}
	enc := json.NewEncoder(stdout)
	_ = enc.Encode(summary)
	return nil
}

func runRisk(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("risk", flag.ContinueOnError)
	fs.SetOutput(stderr)

	eventsPath := fs.String("events", "", "Path to input telemetry events.jsonl file (required)")
	outPath := fs.String("out", "", "Path to output infer.RiskModel JSON file (required)")
	reportPath := fs.String("report", "", "Optional path to write full RiskTrainReport JSON")
	triggerWin := fs.Duration("trigger-window", 5*time.Minute, "Maximum pre-ban window to pair trigger decision")
	quarantineWin := fs.Duration("quarantine-window", 24*time.Hour, "Window around bans excluded from benign negatives")
	epochs := fs.Int("epochs", 250, "Training epochs")
	lr := fs.Float64("lr", 0.6, "Initial learning rate")
	l2 := fs.Float64("l2", 1e-2, "Prior-anchored L2 regularization")
	minPos := fs.Int("min-positives", 10, "Minimum total weight of positives, counting each sample at most once")
	minNeg := fs.Int("min-negatives", 10, "Minimum total weight of negatives, counting each sample at most once")

	if err := fs.Parse(args); err != nil {
		return err
	}
	if *eventsPath == "" || *outPath == "" {
		return errors.New("--events and --out are required")
	}

	eventsFile, err := os.Open(*eventsPath)
	if err != nil {
		return fmt.Errorf("load risk dataset: %w", err)
	}
	defer eventsFile.Close()
	events, err := telemetry.ReadJSONL(eventsFile)
	if err != nil {
		return fmt.Errorf("load risk dataset: %w", err)
	}
	ds := adaptive.BuildRiskDataset(events, train.RiskDatasetOptions{
		TriggerWindow:        *triggerWin,
		QuarantineWindow:     *quarantineWin,
		MaxEntityCleanWeight: train.DefaultMaxEntityWeight,
	})

	fit, holdout := train.SplitRiskDatasetByEntity(ds, train.DefaultValidationRatio, train.DefaultSplitSeed)
	report, err := train.TrainRisk(fit, train.RiskTrainConfig{
		Epochs:       *epochs,
		LearningRate: *lr,
		L2:           *l2,
		MinPositives: *minPos,
		MinNegatives: *minNeg,
	})
	if err != nil {
		return fmt.Errorf("train risk: %w", err)
	}
	if report.Model.Learned {
		candidate, err := infer.NewRiskScorer(report.Model)
		if err != nil {
			return err
		}
		baseline := infer.NewDefaultRiskScorer()
		report.Gate = train.EvaluateRiskIncumbentGate(holdout, candidate, baseline, 3, 3)
		if !report.Gate.Admitted {
			report.Model = baseline.Model()
		}
	}

	if err := infer.SaveRiskModel(*outPath, report.Model); err != nil {
		return fmt.Errorf("save risk model: %w", err)
	}
	if *reportPath != "" {
		rawRep, err := json.MarshalIndent(report, "", "  ")
		if err != nil {
			return fmt.Errorf("marshal report: %w", err)
		}
		rawRep = append(rawRep, '\n')
		if err := os.WriteFile(*reportPath, rawRep, 0o644); err != nil {
			return fmt.Errorf("write report: %w", err)
		}
	}

	summary := map[string]any{
		"out":                      *outPath,
		"learned":                  report.Model.Learned,
		"gate_admitted":            report.Gate.Admitted,
		"gate_reason":              report.Gate.Reason,
		"positives":                report.Positives,
		"negatives":                report.Negatives,
		"validation_positives":     holdout.Positives,
		"validation_negatives":     holdout.Negatives,
		"false_positive_lifts":     report.FalsePositiveLifts,
		"neutralized_policy_lifts": report.NeutralizedPolicyLift,
		"quarantined_decisions":    report.QuarantinedDecisions,
	}
	_ = json.NewEncoder(stdout).Encode(summary)
	return nil
}

func runClassifier(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("classifier", flag.ContinueOnError)
	fs.SetOutput(stderr)

	dataPath := fs.String("data", "", "Path to input labeled classifier JSONL file (required)")
	outPath := fs.String("out", "", "Path to output infer.ClassifierModel JSON file (required)")
	reportPath := fs.String("report", "", "Optional path to write full ClassifierTrainReport JSON")
	epochs := fs.Int("epochs", 120, "Training epochs")
	lr := fs.Float64("lr", 0.35, "Initial learning rate")
	l2 := fs.Float64("l2", 1e-2, "Prior-anchored L2 regularization")
	minSamples := fs.Int("min-samples", 10, "Minimum training samples after stratified holdout")

	if err := fs.Parse(args); err != nil {
		return err
	}
	if *dataPath == "" || *outPath == "" {
		return errors.New("--data and --out are required")
	}

	samples, err := train.LoadClassifierSamples(*dataPath)
	if err != nil {
		return fmt.Errorf("load classifier samples: %w", err)
	}

	report, err := train.TrainClassifier(samples, train.ClassifierTrainConfig{
		Epochs:       *epochs,
		LearningRate: *lr,
		L2:           *l2,
		MinSamples:   *minSamples,
	})
	if err != nil {
		return fmt.Errorf("train classifier: %w", err)
	}

	if err := infer.SaveClassifier(*outPath, report.Model); err != nil {
		return fmt.Errorf("save classifier: %w", err)
	}
	if *reportPath != "" {
		rawRep, err := json.MarshalIndent(report, "", "  ")
		if err != nil {
			return fmt.Errorf("marshal report: %w", err)
		}
		rawRep = append(rawRep, '\n')
		if err := os.WriteFile(*reportPath, rawRep, 0o644); err != nil {
			return fmt.Errorf("write report: %w", err)
		}
	}

	summary := map[string]any{
		"out":                *outPath,
		"learned":            report.Model.Learned,
		"gate_admitted":      report.Gate.Admitted,
		"gate_reason":        report.Gate.Reason,
		"samples":            report.Samples,
		"training_samples":   report.TrainingSamples,
		"validation_samples": report.ValidationSamples,
		"accuracy":           report.Gate.CandidateAccuracy,
	}
	_ = json.NewEncoder(stdout).Encode(summary)
	return nil
}

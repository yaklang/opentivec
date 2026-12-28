package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/yaklang/opentivec/collect"
	"github.com/yaklang/opentivec/fingerprint"
	"github.com/yaklang/opentivec/infer"
	"github.com/yaklang/opentivec/telemetry"
	"github.com/yaklang/opentivec/train"
	"github.com/yaklang/opentivec/vec"
)

func TestCLIMatcherEndToEnd(t *testing.T) {
	dir := t.TempDir()
	eventsFile := filepath.Join(dir, "events.jsonl")
	outFile := filepath.Join(dir, "matcher.json")
	reportFile := filepath.Join(dir, "report.json")

	var buf bytes.Buffer
	sink := telemetry.NewJSONLWriter(&buf)
	ts := time.Date(2026, 12, 13, 19, 0, 0, 0, time.UTC)

	makeFP := func(tag string, sc string) fingerprint.Features {
		f := make(fingerprint.Features, len(fingerprint.Weights))
		for code := range fingerprint.Weights {
			f[code] = fmt.Sprintf("%s-%s", tag, code)
		}
		f["sc"] = sc
		return f
	}

	for i := range 24 {
		dev := fmt.Sprintf("dev-%02d", i)
		tok := fmt.Sprintf("tok-%02d", i)
		sink.Emit(nil, telemetry.Event{Kind: telemetry.KindFinger, Time: ts, Owner: "example.com", Finger: &telemetry.FingerEvent{
			DeviceDigest: dev, TokenDigest: tok, Source: "fresh", Features: makeFP(dev, "s1"),
		}})
		sink.Emit(nil, telemetry.Event{Kind: telemetry.KindFinger, Time: ts.Add(time.Minute), Owner: "example.com", Finger: &telemetry.FingerEvent{
			DeviceDigest: dev, TokenDigest: tok, Source: "cookie", Features: makeFP(dev, "s2"),
		}})
	}
	if err := os.WriteFile(eventsFile, buf.Bytes(), 0o644); err != nil {
		t.Fatalf("WriteFile events: %v", err)
	}

	var stdout, stderr bytes.Buffer
	code := run([]string{"matcher", "--events", eventsFile, "--out", outFile, "--report", reportFile}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("run exited with %d: stderr=%s", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), `"gate_reason":"insufficient_hard_negatives"`) {
		t.Fatalf("unexpected CLI stdout: %s", stdout.String())
	}

	loaded, err := infer.LoadMatcher(outFile)
	if err != nil {
		t.Fatalf("LoadMatcher(%s): %v", outFile, err)
	}
	if loaded.Learned() {
		t.Fatal("expected CLI fallback matcher to have Learned() == false on zero-negative log")
	}
	if _, err := os.Stat(reportFile); err != nil {
		t.Fatalf("expected report file to exist: %v", err)
	}
}

func TestCLIRiskAndClassifierEndToEnd(t *testing.T) {
	dir := t.TempDir()

	riskEventsFile := filepath.Join(dir, "risk_events.jsonl")
	riskOutFile := filepath.Join(dir, "risk_model.json")
	var rbuf bytes.Buffer
	rsink := telemetry.NewJSONLWriter(&rbuf)
	ts := time.Date(2026, 12, 13, 22, 0, 0, 0, time.UTC)

	for i := range 24 {
		rsink.Emit(nil, telemetry.Event{
			Kind: telemetry.KindBan, Time: ts, Owner: "example.com",
			Ban: &telemetry.BanEvent{
				Scope: "example.com", EntityID: fmt.Sprintf("b-%d", i),
				Identifiers: []telemetry.DigestRef{{Kind: "device", Digest: fmt.Sprintf("bad-%d", i)}},
				Trigger:     &telemetry.RiskFeatures{CanvasNoise: true, ProtoTamper: true, ChurnCount: 3},
			},
		})
		rsink.Emit(nil, telemetry.Event{
			Kind: telemetry.KindDecision, Time: ts, Owner: "example.com",
			Decision: &telemetry.DecisionEvent{
				Identifiers: []telemetry.DigestRef{{Kind: "device", Digest: fmt.Sprintf("good-%d", i)}},
				Allowed:     true,
				Risk:        telemetry.RiskFeatures{},
			},
		})
	}
	if err := os.WriteFile(riskEventsFile, rbuf.Bytes(), 0o644); err != nil {
		t.Fatalf("WriteFile risk events: %v", err)
	}
	var rOut, rErr bytes.Buffer
	if code := run([]string{"risk", "--events", riskEventsFile, "--out", riskOutFile}, &rOut, &rErr); code != 0 {
		t.Fatalf("otv-train risk failed (%d): %s", code, rErr.String())
	}
	loadedRisk, err := infer.LoadRiskScorer(riskOutFile)
	if err != nil || !loadedRisk.Learned() {
		t.Fatalf("LoadRiskScorer: learned=%v err=%v", loadedRisk != nil && loadedRisk.Learned(), err)
	}

	clfDataFile := filepath.Join(dir, "clf_samples.jsonl")
	clfOutFile := filepath.Join(dir, "classifier.json")
	var cbuf bytes.Buffer
	enc := json.NewEncoder(&cbuf)
	for range 8 {
		_ = enc.Encode(train.ClassifierRecord{
			Label: vec.TypeScanner,
			Observation: collect.RequestObservation{
				HTTP: collect.HTTPMeta{Method: "GET", ProtoMajor: 1, ProtoMinor: 1, UserAgent: "sqlmap/1.8"},
				UA:   collect.ParseUA("sqlmap/1.8"),
			},
		})
		_ = enc.Encode(train.ClassifierRecord{
			Label: vec.TypeScriptClient,
			Observation: collect.RequestObservation{
				HTTP: collect.HTTPMeta{Method: "GET", ProtoMajor: 1, ProtoMinor: 1, UserAgent: "curl/8.7.1"},
				UA:   collect.ParseUA("curl/8.7.1"),
			},
		})
	}
	if err := os.WriteFile(clfDataFile, cbuf.Bytes(), 0o644); err != nil {
		t.Fatalf("WriteFile clf samples: %v", err)
	}
	var cOut, cErr bytes.Buffer
	if code := run([]string{"classifier", "--data", clfDataFile, "--out", clfOutFile}, &cOut, &cErr); code != 0 {
		t.Fatalf("otv-train classifier failed (%d): %s", code, cErr.String())
	}
	var counts map[string]any
	if err := json.Unmarshal(cOut.Bytes(), &counts); err != nil || counts["training_samples"] != 12.0 || counts["validation_samples"] != 4.0 {
		t.Fatalf("missing stratified classifier counts: %s (%v)", cOut.String(), err)
	}
	loadedClf, err := infer.LoadClassifier(clfOutFile)
	if err != nil || !loadedClf.Learned() {
		t.Fatalf("LoadClassifier: learned=%v err=%v", loadedClf != nil && loadedClf.Learned(), err)
	}
}

func runTraining(t *testing.T, kind string, events []telemetry.Event) string {
	t.Helper()
	dir := t.TempDir()
	input, output := filepath.Join(dir, "log.jsonl"), filepath.Join(dir, kind+".json")
	var buf bytes.Buffer
	sink := telemetry.NewJSONLWriter(&buf)
	for _, ev := range events {
		sink.Emit(t.Context(), ev)
	}
	if err := os.WriteFile(input, buf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	if code := run([]string{kind, "--events", input, "--out", output}, &stdout, &stderr); code != 0 {
		t.Fatalf("training exited with %d: %s", code, stderr.String())
	}
	t.Log(stdout.String())
	return output
}

func TestCLIMatcherLearnsOnlyWithIndependentEvidence(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	var events []telemetry.Event
	addDevice := func(dev string) {
		fp := make(fingerprint.Features)
		for code := range maps.Keys(fingerprint.Weights) {
			fp[code] = dev + "-" + code
		}
		for i := range 11 {
			events = append(events, telemetry.Event{
				Owner: "site", Kind: telemetry.KindFinger, Time: now.Add(time.Duration(i) * 6 * time.Hour),
				Finger: &telemetry.FingerEvent{DeviceDigest: dev, TokenDigest: dev, Features: fp, Source: "cookie"},
			})
		}
		different := maps.Clone(fp)
		different["pf"], different["tz"], different["vo"] = "other-pf", "other-tz", "other-vo"
		for i := range 5 {
			token := fmt.Sprintf("%s-%d", dev, i)
			events = append(events, telemetry.Event{
				Owner: "site", Kind: telemetry.KindRecover, Time: now.Add(time.Minute),
				Recover: &telemetry.RecoverEvent{DeviceDigest: dev, TokenDigest: token, Candidate: fp, Current: different},
			}, telemetry.Event{
				Owner: "site", Kind: telemetry.KindTwinSplit, Time: now.Add(2 * time.Minute),
				TwinSplit: &telemetry.TwinSplitEvent{OldDeviceDigest: dev, OldTokenDigest: token, NewDeviceDigest: "new-" + token},
			})
		}
	}
	for _, dev := range []string{"a", "d", "e", "f", "g"} { // Training side for the default partition.
		addDevice(dev)
	}
	fallback, err := infer.LoadMatcher(runTraining(t, "matcher", events))
	if err != nil || fallback.Learned() || len(fallback.Model().FeatureWeights) == 0 {
		t.Fatalf("empty holdout must keep calibrated rules: %v", err)
	}
	if got, prior := fallback.Model().FeatureWeights["gl"], float64(fingerprint.Weights["gl"]); got == prior {
		t.Fatalf("returning devices did not calibrate the gl weight %v", got)
	}
	for _, dev := range []string{"b", "c"} { // Validation side.
		addDevice(dev)
	}
	learned, err := infer.LoadMatcher(runTraining(t, "matcher", events))
	if err != nil || !learned.Learned() {
		t.Fatalf("independent evidence must admit the separable model: %v", err)
	}
	if !maps.Equal(fallback.Model().FeatureWeights, learned.Model().FeatureWeights) {
		t.Fatal("holdout changed matcher calibration")
	}
}

func TestCLIRiskRejectsEmptyAndRegressingHoldout(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	var events []telemetry.Event
	addDevice := func(dev string, reversed bool) {
		ids := []telemetry.DigestRef{{Kind: "device", Digest: dev}}
		good, bad := telemetry.RiskFeatures{}, telemetry.RiskFeatures{CanvasNoise: true, ProtoTamper: true}
		if reversed {
			good, bad = bad, good
		}
		for i := range 10 {
			ts := now.Add(time.Duration(i) * time.Second)
			events = append(events, telemetry.Event{
				Owner: "site", Kind: telemetry.KindDecision, Time: ts,
				Decision: &telemetry.DecisionEvent{Identifiers: ids, Risk: good, Allowed: true},
			}, telemetry.Event{
				Owner: "site", Kind: telemetry.KindBan, Time: ts.Add(25 * time.Hour),
				Ban: &telemetry.BanEvent{Scope: "site", EntityID: fmt.Sprintf("%s-%d", dev, i), Identifiers: ids, Trigger: &bad},
			})
		}
	}
	for _, dev := range []string{"a", "c", "d"} {
		addDevice(dev, false)
	}
	for _, stage := range []string{"empty", "regressing"} {
		if stage == "regressing" {
			addDevice("b", true)
		}
		got, err := infer.LoadRiskScorer(runTraining(t, "risk", events))
		if err != nil || got.Digest() != infer.NewDefaultRiskScorer().Digest() {
			t.Fatalf("%s holdout should keep the risk prior: %v", stage, err)
		}
	}
}

func TestCLIRiskUsesExternalFeedback(t *testing.T) {
	ts := time.Unix(1_800_000_000, 0)
	var events []telemetry.Event
	for i := range 24 {
		bad := []telemetry.DigestRef{{Kind: "device", Digest: fmt.Sprintf("bad-%d", i)}}
		good := []telemetry.DigestRef{{Kind: "device", Digest: fmt.Sprintf("good-%d", i)}}
		events = append(events, telemetry.Event{
			Owner: "site", Kind: telemetry.KindDecision, Time: ts,
			Decision: &telemetry.DecisionEvent{Identifiers: bad, Allowed: true, Risk: telemetry.RiskFeatures{CanvasNoise: true, ProtoTamper: true}},
		}, telemetry.Event{
			Owner: "site", Kind: telemetry.KindFeedback, Time: ts.Add(time.Minute),
			Feedback: &telemetry.FeedbackEvent{Scope: "site", Label: telemetry.FeedbackFalseNegative, Identifiers: bad},
		}, telemetry.Event{
			Owner: "site", Kind: telemetry.KindDecision, Time: ts,
			Decision: &telemetry.DecisionEvent{Identifiers: good, Allowed: true},
		})
	}
	got, err := infer.LoadRiskScorer(runTraining(t, "risk", events))
	if err != nil || !got.Learned() {
		t.Fatalf("feedback positives should train a risk model: err=%v", err)
	}
}

func TestCLIMatcherReportsHardNegativeDevices(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	var buf bytes.Buffer
	sink := telemetry.NewJSONLWriter(&buf)
	for _, dev := range []string{"a", "b"} { // One training and one validation device.
		for i := range 5 {
			token := fmt.Sprintf("%s-%d", dev, i)
			sink.Emit(t.Context(), telemetry.Event{
				Owner: "site", Kind: telemetry.KindRecover, Time: now,
				Recover: &telemetry.RecoverEvent{
					DeviceDigest: dev, TokenDigest: token,
					Candidate: fingerprint.Features{"pf": "one"}, Current: fingerprint.Features{"pf": "two"},
				},
			})
			sink.Emit(t.Context(), telemetry.Event{
				Owner: "site", Kind: telemetry.KindTwinSplit, Time: now.Add(time.Minute),
				TwinSplit: &telemetry.TwinSplitEvent{OldDeviceDigest: dev, OldTokenDigest: token, NewDeviceDigest: "new-" + token},
			})
		}
	}
	dir := t.TempDir()
	input, reportFile := filepath.Join(dir, "events.jsonl"), filepath.Join(dir, "report.json")
	if err := os.WriteFile(input, buf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	if code := run([]string{"matcher", "--events", input, "--out", filepath.Join(dir, "matcher.json"), "--report", reportFile}, &stdout, &stderr); code != 0 {
		t.Fatalf("training exited with %d: %s", code, stderr.String())
	}
	rawReport, err := os.ReadFile(reportFile)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		raw  []byte
		want map[string]float64
	}{
		{"summary", stdout.Bytes(), map[string]float64{
			"hard_negatives": 5, "hard_negative_devices": 1,
			"validation_hard_negatives": 5, "validation_hard_negative_devices": 1,
		}},
		{"report", rawReport, map[string]float64{"hard_negatives": 5, "hard_negative_devices": 1}},
	} {
		var got map[string]any
		if err := json.Unmarshal(tc.raw, &got); err != nil {
			t.Fatal(err)
		}
		for key, want := range tc.want {
			if got[key] != want {
				t.Errorf("%s %s = %v, want %v", tc.name, key, got[key], want)
			}
		}
	}
}

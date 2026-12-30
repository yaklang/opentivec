package train_test

import (
	"bytes"
	"context"
	"fmt"
	"math"
	"math/rand"
	"slices"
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

func makeTestFP(deviceTag string, overrides map[string]string) fingerprint.Features {
	out := make(fingerprint.Features, len(fingerprint.Weights))
	for code := range fingerprint.Weights {
		out[code] = fmt.Sprintf("%s-%s", deviceTag, code)
	}
	for k, v := range overrides {
		out[k] = v
	}
	return out
}

func TestWeakNegativesRespectOwnerAndBothDevicePartitions(t *testing.T) {
	var events []telemetry.Event
	for _, dev := range []string{"a", "b", "c", "d", "other"} {
		owner := "site"
		if dev == "other" {
			owner = "another"
		}
		events = append(events, telemetry.Event{
			ID: dev, Kind: telemetry.KindFinger, Owner: owner, Time: time.Unix(1_800_000_000, 0),
			Finger: &telemetry.FingerEvent{DeviceDigest: dev, TokenDigest: dev, Features: makeTestFP(dev, nil)},
		})
	}
	full := train.BuildDataset(events, train.DatasetOptions{MaxWeakNegatives: 20})
	if full.WeakNegatives != 6 { // Four devices on site, no peer on another.
		t.Fatalf("expected six same-owner pairs, got %d", full.WeakNegatives)
	}
	fit, holdout := train.SplitDatasetByEntity(full, 0.25, 0x4f54565f5631)
	for _, part := range []*train.Dataset{fit, holdout} {
		if part.WeakNegatives != 1 || len(part.Samples) != 1 {
			t.Fatalf("expected one pair within this partition, got %d", part.WeakNegatives)
		}
		devices := make(map[string]bool)
		for _, tr := range part.Trajectories {
			if tr.Owner == "site" {
				devices[tr.DeviceDigest] = true
			}
		}
		s := part.Samples[0]
		if s.Owner != "site" || !devices[s.DeviceDigest] || !devices[s.PeerDeviceDigest] ||
			s.A["gl"] != s.DeviceDigest+"-gl" || s.B["gl"] != s.PeerDeviceDigest+"-gl" {
			t.Fatalf("weak pair crossed entity partition: %+v", s)
		}
	}
}

func TestTwinSplitDatasetPairingPreventsSampleMislabelling(t *testing.T) {
	ts := time.Date(2026, 12, 13, 16, 0, 0, 0, time.UTC)
	var buf bytes.Buffer
	sink := telemetry.NewJSONLWriter(&buf)
	ctx := context.Background()

	fpA1 := makeTestFP("macA", map[string]string{"sc": "screen-a1"})
	fpA2 := makeTestFP("macA", map[string]string{"sc": "screen-a2"})
	fpB1 := makeTestFP("macA", map[string]string{"pf": "win-b", "tz": "tz-b", "sc": "screen-b1"})
	fpB2 := makeTestFP("macA", map[string]string{"pf": "win-b", "tz": "tz-b", "sc": "screen-b2"})

	// T1: Device A establishes credential tok-a and refreshes once.
	sink.Emit(ctx, telemetry.Event{Kind: telemetry.KindFinger, Time: ts, Owner: "example.com", Finger: &telemetry.FingerEvent{
		DeviceDigest: "dev-a", TokenDigest: "tok-a", Source: "fresh", Features: fpA1,
	}})
	sink.Emit(ctx, telemetry.Event{Kind: telemetry.KindFinger, Time: ts.Add(time.Minute), Owner: "example.com", Finger: &telemetry.FingerEvent{
		DeviceDigest: "dev-a", TokenDigest: "tok-a", Source: "cookie", Features: fpA2,
	}})

	// T2: Device B recovers dev-a under tok-b and refreshes once during probation.
	sink.Emit(ctx, telemetry.Event{Kind: telemetry.KindRecover, Time: ts.Add(2 * time.Minute), Owner: "example.com", Recover: &telemetry.RecoverEvent{
		DeviceDigest: "dev-a", TokenDigest: "tok-b", Candidate: fpA2, Current: fpB1, Account: true,
	}})
	sink.Emit(ctx, telemetry.Event{Kind: telemetry.KindFinger, Time: ts.Add(2 * time.Minute), Owner: "example.com", Finger: &telemetry.FingerEvent{
		DeviceDigest: "dev-a", TokenDigest: "tok-b", Source: "recover", Features: fpB1,
	}})
	sink.Emit(ctx, telemetry.Event{Kind: telemetry.KindFinger, Time: ts.Add(3 * time.Minute), Owner: "example.com", Finger: &telemetry.FingerEvent{
		DeviceDigest: "dev-a", TokenDigest: "tok-b", Source: "cookie", Features: fpB2,
	}})

	// T3: Device A returns with tok-a.
	sink.Emit(ctx, telemetry.Event{Kind: telemetry.KindFinger, Time: ts.Add(4 * time.Minute), Owner: "example.com", Finger: &telemetry.FingerEvent{
		DeviceDigest: "dev-a", TokenDigest: "tok-a", Source: "cookie", Features: fpA2,
	}})

	// T4 & T5: Device B triggers twin_split -> dev-b / tok-b2 and reports twice on its new identity.
	sink.Emit(ctx, telemetry.Event{Kind: telemetry.KindTwinSplit, Time: ts.Add(5 * time.Minute), Owner: "example.com", TwinSplit: &telemetry.TwinSplitEvent{
		OldDeviceDigest: "dev-a", OldTokenDigest: "tok-b", NewDeviceDigest: "dev-b", NewTokenDigest: "tok-b2",
	}})
	sink.Emit(ctx, telemetry.Event{Kind: telemetry.KindFinger, Time: ts.Add(5 * time.Minute), Owner: "example.com", Finger: &telemetry.FingerEvent{
		DeviceDigest: "dev-b", TokenDigest: "tok-b2", Source: "twin_split", Features: fpB1,
	}})
	sink.Emit(ctx, telemetry.Event{Kind: telemetry.KindFinger, Time: ts.Add(6 * time.Minute), Owner: "example.com", Finger: &telemetry.FingerEvent{
		DeviceDigest: "dev-b", TokenDigest: "tok-b2", Source: "cookie", Features: fpB2,
	}})

	// Unsplit recovery (must remain unlabeled) + duplicate ambiguous recovery (must be excluded).
	sink.Emit(ctx, telemetry.Event{Kind: telemetry.KindRecover, Time: ts.Add(7 * time.Minute), Owner: "example.com", Recover: &telemetry.RecoverEvent{
		DeviceDigest: "dev-unsplit", TokenDigest: "tok-unsplit", Candidate: fpA1, Current: fpA2,
	}})
	sink.Emit(ctx, telemetry.Event{Kind: telemetry.KindRecover, Time: ts.Add(8 * time.Minute), Owner: "example.com", Recover: &telemetry.RecoverEvent{
		DeviceDigest: "dev-amb", TokenDigest: "tok-amb", Candidate: fpA1, Current: fpB1,
	}})
	sink.Emit(ctx, telemetry.Event{Kind: telemetry.KindRecover, Time: ts.Add(8 * time.Minute), Owner: "example.com", Recover: &telemetry.RecoverEvent{
		DeviceDigest: "dev-amb", TokenDigest: "tok-amb", Candidate: fpA1, Current: fpB2,
	}})

	ds, err := train.ReadDataset(strings.NewReader(buf.String()), train.DatasetOptions{})
	if err != nil {
		t.Fatalf("ReadDataset: %v", err)
	}
	if ds.HardNegatives != 1 {
		t.Fatalf("expected 1 hard negative, got %d", ds.HardNegatives)
	}
	if ds.UnlabeledRecovers != 1 || ds.AmbiguousRecovers != 2 {
		t.Fatalf("expected unlabeled=1 ambiguous=2, got unlabeled=%d ambiguous=%d", ds.UnlabeledRecovers, ds.AmbiguousRecovers)
	}

	for _, s := range ds.Samples {
		if s.Kind == train.PairHardNegative {
			if s.A["pf"] != fpA2["pf"] || s.B["pf"] != fpB1["pf"] {
				t.Fatalf("expected hard negative (FP_A2, FP_B1), got (%v, %v)", s.A["pf"], s.B["pf"])
			}
			if s.A["pf"] == "win-b" && s.B["pf"] == "win-b" {
				t.Fatal("regression: (B, B) was mislabeled as a negative pair")
			}
		}
		if s.Kind == train.PairWeakPositive {
			if s.A["pf"] != s.B["pf"] {
				t.Fatalf("regression: cross-device pair (%v, %v) polluted same-device positive sequence", s.A["pf"], s.B["pf"])
			}
		}
	}
}

func TestZeroHardNegativesTriggersSafeCalibratedFallback(t *testing.T) {
	var events []telemetry.Event
	ts := time.Date(2026, 12, 13, 17, 0, 0, 0, time.UTC)

	for i := range 25 {
		dev := fmt.Sprintf("dev-%02d", i)
		tok := fmt.Sprintf("tok-%02d", i)
		f1 := makeTestFP(dev, map[string]string{"sc": fmt.Sprintf("volatile-%d-1", i)})
		f2 := makeTestFP(dev, map[string]string{"sc": fmt.Sprintf("volatile-%d-2", i)})
		events = append(events,
			telemetry.Event{Kind: telemetry.KindFinger, Time: ts, Owner: "example.com", Finger: &telemetry.FingerEvent{
				DeviceDigest: dev, TokenDigest: tok, Source: "fresh", Features: f1,
			}},
			telemetry.Event{Kind: telemetry.KindFinger, Time: ts.Add(time.Minute), Owner: "example.com", Finger: &telemetry.FingerEvent{
				DeviceDigest: dev, TokenDigest: tok, Source: "cookie", Features: f2,
			}},
		)
	}

	ds := train.BuildDataset(events, train.DatasetOptions{})
	report, err := train.TrainMatcher(ds, train.MatcherTrainConfig{})
	if err != nil {
		t.Fatalf("TrainMatcher: %v", err)
	}
	if report.Model.Learned {
		t.Fatal("expected Learned=false when zero hard negatives exist")
	}
	if report.Gate.Admitted || report.Gate.Reason != "insufficient_hard_negatives" {
		t.Fatalf("unexpected gate verdict: %+v", report.Gate)
	}
	if report.Model.FeatureWeights["gl"] <= report.Model.FeatureWeights["sc"] {
		t.Fatalf("expected stable high-entropy gl (%.3f) > volatile sc (%.3f)",
			report.Model.FeatureWeights["gl"], report.Model.FeatureWeights["sc"])
	}

	compiled, err := infer.NewMatcher(report.Model)
	if err != nil {
		t.Fatalf("infer.NewMatcher: %v", err)
	}
	if compiled.Learned() {
		t.Fatal("expected compiled infer.Matcher.Learned() == false")
	}
}

func TestSufficientHardNegativesAdmitsLearnedMatcher(t *testing.T) {
	var events []telemetry.Event
	ts := time.Date(2026, 12, 13, 18, 0, 0, 0, time.UTC)
	base := fingerprint.DefaultBrowserProfile()

	// 20 clean devices with minor volatile screen drift (0 stable mismatches).
	for i := range 20 {
		dev := fmt.Sprintf("clean-%02d", i)
		tok := fmt.Sprintf("ctok-%02d", i)
		f1 := makeTestFP(dev, map[string]string{"sc": "s1", "sa": "a1"})
		f2 := makeTestFP(dev, map[string]string{"sc": "s2", "sa": "a2"})
		events = append(events,
			telemetry.Event{Kind: telemetry.KindFinger, Time: ts, Owner: "example.com", Finger: &telemetry.FingerEvent{
				DeviceDigest: dev, TokenDigest: tok, Source: "fresh", Features: f1,
			}},
			telemetry.Event{Kind: telemetry.KindFinger, Time: ts.Add(time.Minute), Owner: "example.com", Finger: &telemetry.FingerEvent{
				DeviceDigest: dev, TokenDigest: tok, Source: "cookie", Features: f2,
			}},
		)
	}

	// 10 borderline false recoveries (1 stable mismatch "pf" + 2 medium mismatches "tz", "vo")
	// that pass naive base.Same (42/49 = 0.857 >= 0.82, stableMismatch=1 < 2) and later twin_split.
	var sampleNegA, sampleNegB fingerprint.Features
	for i := range 10 {
		dev := fmt.Sprintf("victim-%02d", i)
		rtok := fmt.Sprintf("rtok-%02d", i)
		cand := makeTestFP(dev, nil)
		curr := makeTestFP(dev, map[string]string{
			"pf": fmt.Sprintf("other-pf-%d", i),
			"tz": fmt.Sprintf("other-tz-%d", i),
			"vo": fmt.Sprintf("other-vo-%d", i),
		})
		if !base.Same(cand, curr) {
			t.Fatal("expected borderline collision pair to fool naive base.Same before offline learning")
		}
		if i == 0 {
			sampleNegA, sampleNegB = cand, curr
		}
		events = append(events,
			telemetry.Event{Kind: telemetry.KindRecover, Time: ts.Add(2 * time.Minute), Owner: "example.com", Recover: &telemetry.RecoverEvent{
				DeviceDigest: dev, TokenDigest: rtok, Candidate: cand, Current: curr, Account: true,
			}},
			telemetry.Event{Kind: telemetry.KindTwinSplit, Time: ts.Add(3 * time.Minute), Owner: "example.com", TwinSplit: &telemetry.TwinSplitEvent{
				OldDeviceDigest: dev, OldTokenDigest: rtok, NewDeviceDigest: fmt.Sprintf("split-%02d", i), NewTokenDigest: fmt.Sprintf("ntok-%02d", i),
			}},
		)
	}

	ds := train.BuildDataset(events, train.DatasetOptions{})
	report, err := train.TrainMatcher(ds, train.MatcherTrainConfig{})
	if err != nil {
		t.Fatalf("TrainMatcher: %v", err)
	}
	if !report.Gate.Admitted || !report.Model.Learned {
		t.Fatalf("expected learned matcher to pass gate, got gate=%+v learned=%v", report.Gate, report.Model.Learned)
	}

	compiled, err := infer.NewMatcher(report.Model)
	if err != nil {
		t.Fatalf("infer.NewMatcher: %v", err)
	}
	if compiled.Same(sampleNegA, sampleNegB) {
		t.Fatal("expected learned matcher to reject twin_split hard-negative collision pair")
	}
	posA := makeTestFP("new-dev", map[string]string{"sc": "1"})
	posB := makeTestFP("new-dev", map[string]string{"sc": "2"})
	if !compiled.Same(posA, posB) {
		t.Fatal("expected learned matcher to accept genuine same-device pair")
	}
}

func TestConservativeRiskPairingAndMonotonicTraining(t *testing.T) {
	ts := time.Date(2026, 12, 13, 21, 0, 0, 0, time.UTC)
	var events []telemetry.Event

	attackerRef := []telemetry.DigestRef{{Kind: "device", Digest: "dev-attacker-0"}}
	events = append(events,
		telemetry.Event{Kind: telemetry.KindDecision, Time: ts.Add(-6 * time.Hour), Owner: "example.com", Decision: &telemetry.DecisionEvent{
			Identifiers: attackerRef, Allowed: true, Risk: telemetry.RiskFeatures{},
		}},
		telemetry.Event{Kind: telemetry.KindDecision, Time: ts.Add(-1 * time.Minute), Owner: "example.com", Decision: &telemetry.DecisionEvent{
			Identifiers: attackerRef, Allowed: true, Risk: telemetry.RiskFeatures{CanvasNoise: true, ProtoTamper: true, HeaderMismatch: true},
		}},
		telemetry.Event{Kind: telemetry.KindBan, Time: ts, Owner: "example.com", Ban: &telemetry.BanEvent{
			Scope: "example.com", EntityID: "ban-0", Identifiers: attackerRef,
		}},
	)

	policyRef := []telemetry.DigestRef{{Kind: "device", Digest: "dev-policy"}}
	events = append(events,
		telemetry.Event{Kind: telemetry.KindBan, Time: ts, Owner: "example.com", Ban: &telemetry.BanEvent{
			Scope: "example.com", EntityID: "ban-policy", Identifiers: policyRef,
			Trigger: &telemetry.RiskFeatures{BotCadence: true},
		}},
		telemetry.Event{Kind: telemetry.KindLift, Time: ts.Add(10 * time.Minute), Owner: "example.com", Lift: &telemetry.LiftEvent{
			Scope: "example.com", EntityID: "ban-policy", Reason: "campaign-ended", FalsePositive: false,
		}},
	)

	fpRef := []telemetry.DigestRef{{Kind: "device", Digest: "dev-fp"}}
	events = append(events,
		telemetry.Event{Kind: telemetry.KindBan, Time: ts, Owner: "example.com", Ban: &telemetry.BanEvent{
			Scope: "example.com", EntityID: "ban-fp", Identifiers: fpRef,
			Trigger: &telemetry.RiskFeatures{LinkedIPs: 2},
		}},
		telemetry.Event{Kind: telemetry.KindLift, Time: ts.Add(10 * time.Minute), Owner: "example.com", Lift: &telemetry.LiftEvent{
			Scope: "example.com", EntityID: "ban-fp", Reason: "false-positive", FalsePositive: true,
		}},
	)

	for i := 1; i <= 11; i++ {
		ref := []telemetry.DigestRef{{Kind: "device", Digest: fmt.Sprintf("dev-attacker-%d", i)}}
		events = append(events, telemetry.Event{
			Kind: telemetry.KindBan, Time: ts.Add(time.Duration(i) * time.Minute), Owner: "example.com",
			Ban: &telemetry.BanEvent{
				Scope: "example.com", EntityID: fmt.Sprintf("ban-%d", i), Identifiers: ref,
				Trigger: &telemetry.RiskFeatures{
					ChurnCount:     3,
					CanvasNoise:    true,
					ProtoTamper:    true,
					HeaderMismatch: true,
				},
			},
		})
	}
	for i := range 15 {
		ref := []telemetry.DigestRef{{Kind: "device", Digest: fmt.Sprintf("dev-benign-%d", i)}}
		events = append(events, telemetry.Event{
			Kind: telemetry.KindDecision, Time: ts.Add(time.Duration(i) * time.Minute), Owner: "example.com",
			Decision: &telemetry.DecisionEvent{
				Identifiers: ref, Allowed: true, Risk: telemetry.RiskFeatures{LinkedAccounts: 1, LinkedIPs: 1},
			},
		})
	}

	ds := train.BuildRiskDataset(events, train.RiskDatasetOptions{})
	if ds.Positives != 12 {
		t.Fatalf("expected 12 confirmed ban trigger positives, got %d", ds.Positives)
	}
	if ds.QuarantinedDecisions != 1 {
		t.Fatalf("expected 6h pre-ban decision to be quarantined (1), got %d", ds.QuarantinedDecisions)
	}
	if ds.NeutralizedPolicyLift != 1 {
		t.Fatalf("expected 1 policy lift to be neutralized, got %d", ds.NeutralizedPolicyLift)
	}
	if ds.FalsePositiveLifts != 1 || ds.Negatives != 16 {
		t.Fatalf("expected 1 FP lift and 16 total negatives, got fp=%d neg=%d", ds.FalsePositiveLifts, ds.Negatives)
	}

	rep, err := train.TrainRisk(ds, train.RiskTrainConfig{})
	if err != nil {
		t.Fatalf("TrainRisk: %v", err)
	}
	if !rep.Gate.Admitted || !rep.Model.Learned {
		t.Fatalf("expected risk model to pass gate, got %+v", rep.Gate)
	}
	for idx, w := range rep.Model.Weights {
		if w < 0 {
			t.Fatalf("expected monotonic non-negative weight at dim %d, got %f", idx, w)
		}
	}
}

func TestTrainClassifierFromPureRequestObservation(t *testing.T) {
	customUA := "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131.0.0.0 CustomAuditProbe/9.1"
	customObs := collect.RequestObservation{
		HTTP: collect.HTTPMeta{
			Method:      "GET",
			Proto:       "HTTP/2.0",
			ProtoMajor:  2,
			HeaderCount: 4,
			UserAgent:   customUA,
			HeaderNames: []string{"Accept", "User-Agent"},
		},
		UA: collect.ParseUA(customUA),
	}

	var samples []train.ClassifierSample
	for range 12 {
		samples = append(samples, train.ClassifierSample{
			Vector: vec.Extract128(vec.Input{Observation: customObs}),
			Label:  vec.TypeScanner,
			Weight: 2.0,
		})
	}
	chromeUA := "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
	browserObs := collect.RequestObservation{
		HTTP: collect.HTTPMeta{
			Method:         "GET",
			Proto:          "HTTP/2.0",
			ProtoMajor:     2,
			HeaderCount:    10,
			UserAgent:      chromeUA,
			Accept:         "text/html",
			AcceptLanguage: "en-US,en;q=0.9",
			AcceptEncoding: "gzip, deflate, br",
			SecFetchSite:   "same-origin",
			SecCHUA:        `"Chromium";v="131"`,
			HasCookie:      true,
			HeaderNames:    []string{"Accept", "Accept-Encoding", "Accept-Language", "Cookie", "Sec-Ch-Ua", "Sec-Fetch-Site", "User-Agent"},
		},
		UA:  collect.ParseUA(chromeUA),
		JA4: "t13d1516h2_8daaf6152771_e5627efa2ab1",
	}
	for range 12 {
		samples = append(samples, train.ClassifierSample{
			Vector: vec.Extract128(vec.Input{Observation: browserObs, HasDeviceCookie: true}),
			Label:  vec.TypeHumanBrowser,
			Weight: 1.0,
		})
	}

	rep, err := train.TrainClassifier(samples, train.ClassifierTrainConfig{Epochs: 150, LearningRate: 0.4})
	if err != nil {
		t.Fatalf("TrainClassifier: %v", err)
	}
	if !rep.Gate.Admitted || !rep.Model.Learned {
		t.Fatalf("expected classifier to pass gate, got %+v", rep.Gate)
	}

	clf, err := infer.NewClassifier(rep.Model)
	if err != nil {
		t.Fatalf("infer.NewClassifier: %v", err)
	}
	gotCustom, _ := clf.PredictLabel(vec.Extract128(vec.Input{Observation: customObs}))
	if gotCustom != vec.TypeScanner {
		t.Fatalf("expected trained classifier to predict TypeScanner for custom observation, got %s", gotCustom)
	}
	gotHuman, _ := clf.PredictLabel(vec.Extract128(vec.Input{Observation: browserObs, HasDeviceCookie: true}))
	if gotHuman != vec.TypeHumanBrowser {
		t.Fatalf("expected trained classifier to preserve TypeHumanBrowser, got %s", gotHuman)
	}

	botUA := "Mozilla/5.0 (compatible; Googlebot/2.1)"
	botVec := vec.Extract128(vec.Input{Observation: collect.RequestObservation{
		HTTP: collect.HTTPMeta{Method: "GET", ProtoMajor: 1, ProtoMinor: 1, UserAgent: botUA},
		UA:   collect.ParseUA(botUA),
	}})
	if gotBot, _ := clf.PredictLabel(botVec); gotBot != vec.TypeGoodBot {
		t.Fatalf("expected prior-anchored classifier to retain zero-shot TypeGoodBot, got %s", gotBot)
	}
}

func TestOutOfOrderReplayAndTruncatedProbationWindowInBuildDataset(t *testing.T) {
	ts := time.Date(2026, 12, 14, 3, 0, 0, 0, time.UTC)
	fpA := makeTestFP("devA", nil)
	fpB1 := makeTestFP("devA", map[string]string{"pf": "win-b", "sc": "b1"})
	fpB2 := makeTestFP("devA", map[string]string{"pf": "win-b", "sc": "b2"})

	recEv := telemetry.Event{
		ID:    "rec-1",
		Kind:  telemetry.KindRecover,
		Time:  ts,
		Owner: "example.com",
		Recover: &telemetry.RecoverEvent{
			DeviceDigest: "dev-a",
			TokenDigest:  "tok-prob",
			Candidate:    fpA,
			Current:      fpB1,
			Account:      true,
		},
	}
	splitEv := telemetry.Event{
		ID:    "split-1",
		Kind:  telemetry.KindTwinSplit,
		Time:  ts.Add(2 * time.Minute),
		Owner: "example.com",
		TwinSplit: &telemetry.TwinSplitEvent{
			OldDeviceDigest: "dev-a",
			OldTokenDigest:  "tok-prob",
			NewDeviceDigest: "dev-b",
			NewTokenDigest:  "tok-b2",
		},
	}

	// 1. Out-of-order: TwinSplit arrives BEFORE Recover, plus duplicate Recover replay.
	dsOutOrder := train.BuildDataset([]telemetry.Event{splitEv, recEv, recEv}, train.DatasetOptions{})
	if dsOutOrder.HardNegatives != 1 || dsOutOrder.UnlabeledRecovers != 0 || dsOutOrder.AmbiguousRecovers != 0 {
		t.Fatalf("expected TwinSplit->Recover+replay to yield hardNeg=1 unlabeled=0 ambiguous=0, got hardNeg=%d unlabeled=%d ambiguous=%d",
			dsOutOrder.HardNegatives, dsOutOrder.UnlabeledRecovers, dsOutOrder.AmbiguousRecovers)
	}

	// 2. Truncated window where T0 recover aged out, leaving only T1/T2 cookie refreshes under active probation.
	truncated := []telemetry.Event{
		{
			ID: "f-t1", Kind: telemetry.KindFinger, Time: ts.Add(10 * time.Hour), Owner: "example.com",
			Finger: &telemetry.FingerEvent{
				DeviceDigest: "dev-a", TokenDigest: "tok-prob", Source: "cookie", Probation: true, Features: fpB1,
			},
		},
		{
			ID: "f-t2", Kind: telemetry.KindFinger, Time: ts.Add(11 * time.Hour), Owner: "example.com",
			Finger: &telemetry.FingerEvent{
				DeviceDigest: "dev-a", TokenDigest: "tok-prob", Source: "cookie", Probation: true, Features: fpB2,
			},
		},
	}
	dsTrunc := train.BuildDataset(truncated, train.DatasetOptions{})
	if dsTrunc.WeakPositives != 0 || len(dsTrunc.StabilityPairs) != 0 {
		t.Fatalf("expected truncated probation observations to be excluded, got weakPos=%d stabPairs=%d",
			dsTrunc.WeakPositives, len(dsTrunc.StabilityPairs))
	}
}

func TestAntiPoisoningCapsAndEntityDisjointHoldoutSplit(t *testing.T) {
	ts := time.Date(2026, 12, 14, 4, 0, 0, 0, time.UTC)
	var events []telemetry.Event

	// 15 normal devices with diverse gl values.
	for i := range 15 {
		dev := fmt.Sprintf("norm-%02d", i)
		tok := fmt.Sprintf("ntok-%02d", i)
		f1 := makeTestFP(dev, map[string]string{"sc": "s1"})
		f2 := makeTestFP(dev, map[string]string{"sc": "s2"})
		events = append(events,
			telemetry.Event{Kind: telemetry.KindFinger, Time: ts, Owner: "example.com", Finger: &telemetry.FingerEvent{
				DeviceDigest: dev, TokenDigest: tok, Source: "fresh", Features: f1,
			}},
			telemetry.Event{Kind: telemetry.KindFinger, Time: ts.Add(time.Minute), Owner: "example.com", Finger: &telemetry.FingerEvent{
				DeviceDigest: dev, TokenDigest: tok, Source: "cookie", Features: f2,
			}},
		)
	}

	// Single bot flooding 200 refreshes with identical gl="flood-gl".
	floodFP1 := makeTestFP("flood-bot", map[string]string{"gl": "flood-gl", "sc": "s1"})
	floodFP2 := makeTestFP("flood-bot", map[string]string{"gl": "flood-gl", "sc": "s2"})
	for i := range 200 {
		fp := floodFP1
		if i%2 == 1 {
			fp = floodFP2
		}
		events = append(events, telemetry.Event{
			Kind:  telemetry.KindFinger,
			Time:  ts.Add(time.Duration(i) * time.Second),
			Owner: "example.com",
			Finger: &telemetry.FingerEvent{
				DeviceDigest: "flood-bot",
				TokenDigest:  "flood-tok",
				Source:       "cookie",
				Features:     fp,
			},
		})
	}

	dsUncapped := train.BuildDataset(events, train.DatasetOptions{})
	_, uncappedRep := train.CalibrateFeatureWeights(dsUncapped, train.WeightConfig{})
	if uncappedRep["gl"].Distinctiveness > 0.25 {
		t.Fatalf("expected uncapped single-bot flood to collapse gl entropy (<0.25), got %.3f",
			uncappedRep["gl"].Distinctiveness)
	}

	dsCapped := train.BuildDataset(events, train.DatasetOptions{
		MaxObservationsPerDevice: 1,
		MaxEntityPositiveWeight:  2.0,
	})
	_, reports := train.CalibrateFeatureWeights(dsCapped, train.WeightConfig{})
	if reports["gl"].Distinctiveness < 0.99 {
		t.Fatalf("expected MaxObservationsPerDevice=1 to protect gl Shannon entropy (~1.0), got %.3f",
			reports["gl"].Distinctiveness)
	}
	var floodWeight float64
	for _, s := range dsCapped.Samples {
		if s.DeviceDigest == "flood-bot" {
			floodWeight += s.Weight
		}
	}
	if floodWeight > 2.0001 {
		t.Fatalf("expected flood-bot total positive weight <= 2.0, got %.4f", floodWeight)
	}

	trainDS, valDS := train.SplitDatasetByEntity(dsCapped, 0.25, 42)
	trainDevs := make(map[string]bool)
	for _, s := range trainDS.Samples {
		trainDevs[s.DeviceDigest] = true
	}
	for _, s := range valDS.Samples {
		if trainDevs[s.DeviceDigest] {
			t.Fatalf("entity %q leaked across train and validation splits", s.DeviceDigest)
		}
	}

	// Verify Risk maturity and feedback-loss tainting.
	decTime := ts.Add(time.Hour)
	riskEvents := []telemetry.Event{
		{
			ID: "d1", Kind: telemetry.KindDecision, Time: decTime, Owner: "example.com",
			Decision: &telemetry.DecisionEvent{
				DeviceDigest: "clean-1", Allowed: true,
			},
		},
	}
	immature := train.BuildRiskDataset(riskEvents, train.RiskDatasetOptions{
		ReferenceTime: decTime.Add(30 * time.Minute),
		MinMaturity:   24 * time.Hour,
	})
	if immature.Negatives != 0 || immature.ImmatureDecisions != 1 {
		t.Fatalf("expected immature decision to be held back, got neg=%d immature=%d",
			immature.Negatives, immature.ImmatureDecisions)
	}
	tainted := train.BuildRiskDataset(riskEvents, train.RiskDatasetOptions{
		ReferenceTime: decTime.Add(25 * time.Hour),
		MinMaturity:   24 * time.Hour,
		FeedbackLosses: []telemetry.TimeRange{
			{Start: decTime.Add(2 * time.Hour), End: decTime.Add(2*time.Hour + time.Minute)},
		},
	})
	if tainted.Negatives != 0 || tainted.LossTaintedDecisions != 1 {
		t.Fatalf("expected feedback-loss-tainted decision to be excluded from y=0, got neg=%d tainted=%d",
			tainted.Negatives, tainted.LossTaintedDecisions)
	}
}

func TestStabilityPairsRespectPerDeviceCap(t *testing.T) {
	const (
		normalDevices = 30
		perDevice     = 2
	)
	ts := time.Date(2026, 12, 14, 4, 0, 0, 0, time.UTC)
	var events []telemetry.Event
	report := func(dev, tok string, at time.Time, fp fingerprint.Features) {
		events = append(events, telemetry.Event{
			Kind: telemetry.KindFinger, Time: at, Owner: "example.com",
			Finger: &telemetry.FingerEvent{DeviceDigest: dev, TokenDigest: tok, Source: "cookie", Features: fp},
		})
	}
	for i := range normalDevices {
		dev := fmt.Sprintf("norm-%02d", i)
		for j := range 2 {
			report(dev, dev+"-tok", ts.Add(time.Duration(j)*time.Minute), makeTestFP(dev, nil))
		}
	}
	// One device reports a new screen value every time, spread over two credentials.
	for i := range 200 {
		tok := fmt.Sprintf("busy-tok-%d", i%2)
		report("busy", tok, ts.Add(time.Duration(i)*time.Second), makeTestFP("busy", map[string]string{"sc": fmt.Sprintf("s%d", i)}))
	}

	ds := train.BuildDataset(events, train.DatasetOptions{MaxObservationsPerDevice: perDevice})
	if got, want := len(ds.StabilityPairs), normalDevices+perDevice; got != want {
		t.Fatalf("stability pairs = %d, want %d", got, want)
	}
	fit, holdout := train.SplitDatasetByEntity(ds, 0.25, 42)
	if got, want := len(fit.StabilityPairs)+len(holdout.StabilityPairs), len(ds.StabilityPairs); got != want {
		t.Fatalf("stability pairs after split = %d, want %d", got, want)
	}
	_, reports := train.CalibrateFeatureWeights(ds, train.WeightConfig{})
	if got := reports["sc"].Stability; got < 0.9 {
		t.Fatalf("sc stability = %.3f, want one device to have bounded influence (>= 0.9)", got)
	}

	uncapped := train.BuildDataset(events, train.DatasetOptions{})
	if len(uncapped.StabilityPairs) != uncapped.WeakPositives {
		t.Fatalf("uncapped stability pairs = %d, want %d", len(uncapped.StabilityPairs), uncapped.WeakPositives)
	}
}

func TestHardNegativesHaveBoundedWeightPerDevice(t *testing.T) {
	ts := time.Date(2026, 12, 14, 4, 0, 0, 0, time.UTC)
	var events []telemetry.Event
	split := func(dev, tok string, candidate, current fingerprint.Features) {
		events = append(events,
			telemetry.Event{Kind: telemetry.KindRecover, Time: ts, Owner: "example.com", Recover: &telemetry.RecoverEvent{
				DeviceDigest: dev, TokenDigest: tok, Candidate: candidate, Current: current,
			}},
			telemetry.Event{Kind: telemetry.KindTwinSplit, Time: ts.Add(time.Minute), Owner: "example.com", TwinSplit: &telemetry.TwinSplitEvent{
				OldDeviceDigest: dev, OldTokenDigest: tok,
			}},
		)
	}
	for i := range 20 {
		dev := fmt.Sprintf("norm-%02d", i)
		for j := range 2 {
			events = append(events, telemetry.Event{
				Kind: telemetry.KindFinger, Time: ts.Add(time.Duration(j) * time.Minute), Owner: "example.com",
				Finger: &telemetry.FingerEvent{
					DeviceDigest: dev, TokenDigest: dev, Source: "cookie", Features: makeTestFP(dev, map[string]string{"sc": fmt.Sprint(j)}),
				},
			})
		}
		dev = fmt.Sprintf("split-%02d", i)
		split(dev, dev, makeTestFP(dev, nil), makeTestFP(dev, map[string]string{"pf": "p", "tz": "t", "vo": "v"}))
	}
	const repeats = 16
	before, after := makeTestFP("repeated", nil), makeTestFP("repeated", map[string]string{"sc": "s", "tz": "t", "lg": "l"})
	for i := range repeats {
		split("repeated", fmt.Sprintf("tok-%02d", i), before, after)
	}

	for _, limit := range []float64{train.DefaultMaxEntityHardNegativeWeight, 0} {
		ds := train.BuildDataset(events, train.DatasetOptions{MaxEntityHardNegativeWeight: limit})
		weights := make(map[string]float64)
		for _, s := range ds.Samples {
			if s.Kind == train.PairHardNegative {
				weights[s.DeviceDigest] += s.Weight
			}
		}
		want := float64(repeats)
		if limit > 0 {
			want = limit
		}
		if got := weights["repeated"]; math.Abs(got-want) > 1e-9 || weights["split-00"] != 1 || ds.HardNegatives != 20+repeats {
			t.Errorf("limit %v: repeated device weight = %v, single split weight = %v, hard negatives = %d, want %v, 1 and %d",
				limit, got, weights["split-00"], ds.HardNegatives, want, 20+repeats)
		}
		report, err := train.TrainMatcher(ds, train.MatcherTrainConfig{})
		if err != nil {
			t.Fatal(err)
		}
		m, err := infer.NewMatcher(report.Model)
		if err != nil {
			t.Fatal(err)
		}
		if !m.Model().Learned {
			t.Fatalf("limit %v: matcher was not learned: %+v", limit, report.Gate)
		}
		if got := m.Same(before, after); got != (limit > 0) {
			t.Errorf("limit %v: learned matcher accepts the drift = %t", limit, got)
		}
	}
}

func TestRepeatedHardNegativesOfOneDeviceAreNotSufficientEvidence(t *testing.T) {
	ts := time.Date(2026, 12, 14, 4, 0, 0, 0, time.UTC)
	build := func(devices, repeats int) *train.Dataset {
		var events []telemetry.Event
		for i := range 20 {
			dev := fmt.Sprintf("norm-%02d", i)
			for j := range 2 {
				events = append(events, telemetry.Event{
					Kind: telemetry.KindFinger, Time: ts.Add(time.Duration(j) * time.Minute), Owner: "example.com",
					Finger: &telemetry.FingerEvent{
						DeviceDigest: dev, TokenDigest: dev, Source: "cookie", Features: makeTestFP(dev, map[string]string{"sc": fmt.Sprint(j)}),
					},
				})
			}
		}
		for i := range devices * repeats {
			dev, tok := fmt.Sprintf("split-%02d", i%devices), fmt.Sprintf("tok-%02d", i)
			before := makeTestFP(dev, nil)
			after := makeTestFP(dev, map[string]string{"sc": "s", "tz": "t", "lg": "l"})
			events = append(events,
				telemetry.Event{Kind: telemetry.KindRecover, Time: ts, Owner: "example.com", Recover: &telemetry.RecoverEvent{
					DeviceDigest: dev, TokenDigest: tok, Candidate: before, Current: after,
				}},
				telemetry.Event{Kind: telemetry.KindTwinSplit, Time: ts.Add(time.Minute), Owner: "example.com", TwinSplit: &telemetry.TwinSplitEvent{
					OldDeviceDigest: dev, OldTokenDigest: tok,
				}},
			)
		}
		return train.BuildDataset(events, train.DatasetOptions{MaxEntityHardNegativeWeight: train.DefaultMaxEntityHardNegativeWeight})
	}

	for devices, admitted := range map[int]bool{1: false, 4: false, 5: true} {
		ds := build(devices, 16)
		report, err := train.TrainMatcher(ds, train.MatcherTrainConfig{MinHardNegatives: 5})
		if err != nil {
			t.Fatal(err)
		}
		if report.Model.Learned != admitted || !admitted && report.Gate.Reason != "insufficient_hard_negatives" {
			t.Errorf("%d devices: learned = %t, gate = %q, want learned = %t", devices, report.Model.Learned, report.Gate.Reason, admitted)
		}
	}

	learned, err := train.TrainMatcher(build(5, 1), train.MatcherTrainConfig{})
	if err != nil {
		t.Fatal(err)
	}
	candidate, err := infer.NewMatcher(learned.Model)
	if err != nil {
		t.Fatal(err)
	}
	for devices, reason := range map[int]string{1: "insufficient_hard_negatives", 2: "admitted"} {
		gate := train.EvaluateMatcherIncumbentGate(build(devices, 4), candidate, candidate, 4, 2, 0)
		if gate.Reason != reason {
			t.Errorf("validation with %d devices: gate = %q, want %q", devices, gate.Reason, reason)
		}
	}
}

type matcherFunc func(a, b fingerprint.Features) bool

func (f matcherFunc) Same(a, b fingerprint.Features) bool    { return f(a, b) }
func (f matcherFunc) Churned(_, _ fingerprint.Features) bool { return false }

func TestEvaluateMatcherWeighsHardNegativesPerDevice(t *testing.T) {
	ds := &train.Dataset{Samples: []train.PairSample{{Kind: train.PairWeakPositive, Label: 1, Weight: 1, DeviceDigest: "p"}}}
	for i := range 4 {
		ds.Samples = append(ds.Samples, train.PairSample{Kind: train.PairHardNegative, Weight: 1, DeviceDigest: fmt.Sprint(i)})
	}
	for range 16 {
		ds.Samples = append(ds.Samples, train.PairSample{
			Kind: train.PairHardNegative, Weight: 1.0 / 16, DeviceDigest: "repeated", B: fingerprint.Features{"repeated": "1"},
		})
	}
	// Rejects only the drift of the repeated device, which is one device in five.
	got := train.EvaluateMatcher(ds, matcherFunc(func(_, b fingerprint.Features) bool { return len(b) == 0 }))
	if math.Abs(got.HardNegativeFPR-0.8) > 1e-9 || math.Abs(got.BalancedAccuracy-0.6) > 1e-9 ||
		got.HardNegativeCorrect != 16 || got.HardNegativeTotal != 20 {
		t.Errorf("metrics = %+v, want FPR 0.8, balanced accuracy 0.6 and 16 of 20 correct", got)
	}
}

func TestHardNegativeDevicesOfNilDataset(t *testing.T) {
	if got := (*train.Dataset)(nil).HardNegativeDevices(); got != 0 {
		t.Errorf("HardNegativeDevices() = %d, want 0", got)
	}
}

func TestEvaluateMatcherWeighsPositivesPerDevice(t *testing.T) {
	repeated := fingerprint.Features{"repeated": "1"}
	ds := &train.Dataset{Samples: []train.PairSample{{Kind: train.PairHardNegative, Weight: 1, DeviceDigest: "n", B: fingerprint.Features{"n": "1"}}}}
	for i := range 4 {
		ds.Samples = append(ds.Samples, train.PairSample{Kind: train.PairWeakPositive, Label: 1, Weight: 1, DeviceDigest: fmt.Sprint(i)})
	}
	for range 16 {
		ds.Samples = append(ds.Samples, train.PairSample{
			Kind: train.PairWeakPositive, Label: 1, Weight: 1.0 / 16, DeviceDigest: "repeated", B: repeated,
		})
	}
	ds.WeakPositives, ds.HardNegatives = 20, 1
	// Accepts only the drift of the repeated device, which is one device in five.
	got := train.EvaluateMatcher(ds, matcherFunc(func(_, b fingerprint.Features) bool { return b["repeated"] != "" }))
	if math.Abs(got.PositiveRecall-0.2) > 1e-9 || math.Abs(got.BalancedAccuracy-0.6) > 1e-9 ||
		got.PositiveCorrect != 16 || got.PositiveTotal != 20 {
		t.Errorf("metrics = %+v, want recall 0.2, balanced accuracy 0.6 and 16 of 20 correct", got)
	}
}

func TestRepeatedPositivesOfOneDeviceAreNotSufficientEvidence(t *testing.T) {
	ts := time.Date(2026, 12, 14, 4, 0, 0, 0, time.UTC)
	build := func(devices, reports int, limit float64) *train.Dataset {
		var events []telemetry.Event
		for i := range devices * reports {
			dev := fmt.Sprintf("dev-%02d", i%devices)
			events = append(events, telemetry.Event{
				Kind: telemetry.KindFinger, Time: ts.Add(time.Duration(i) * time.Minute), Owner: "example.com",
				Finger: &telemetry.FingerEvent{
					DeviceDigest: dev, TokenDigest: dev, Source: "cookie", Features: makeTestFP(dev, map[string]string{"sc": fmt.Sprint(i / devices)}),
				},
			})
		}
		return train.BuildDataset(events, train.DatasetOptions{MaxEntityPositiveWeight: limit})
	}
	for _, tc := range []struct {
		devices, reports int
		limit            float64
		reason           string
	}{
		{1, 21, train.DefaultMaxEntityWeight, "insufficient_positives"},
		{3, 21, train.DefaultMaxEntityWeight, "insufficient_hard_negatives"},
		{10, 2, train.DefaultMaxEntityWeight, "insufficient_hard_negatives"},
		{1, 11, 0, "insufficient_hard_negatives"},
	} {
		report, err := train.TrainMatcher(build(tc.devices, tc.reports, tc.limit), train.MatcherTrainConfig{MinPositives: 10})
		if err != nil {
			t.Fatal(err)
		}
		if report.Gate.Reason != tc.reason {
			t.Errorf("%d devices with %d reports, limit %v: gate = %q, want %q", tc.devices, tc.reports, tc.limit, report.Gate.Reason, tc.reason)
		}
	}
}

func TestRepeatedFingerprintHardNegativesAcrossDevicesAreBounded(t *testing.T) {
	ts := time.Date(2026, 12, 14, 4, 0, 0, 0, time.UTC)
	target := makeTestFP("shared-target", nil)

	makePositives := func(n int) []telemetry.Event {
		var events []telemetry.Event
		for i := range n {
			dev := fmt.Sprintf("norm-%02d", i)
			for j := range 2 {
				events = append(events, telemetry.Event{
					Kind: telemetry.KindFinger, Time: ts.Add(time.Duration(j) * time.Minute), Owner: "example.com",
					Finger: &telemetry.FingerEvent{
						DeviceDigest: dev, TokenDigest: dev, Source: "cookie",
						Features: makeTestFP(dev, map[string]string{"sc": fmt.Sprint(j)}),
					},
				})
			}
		}
		return events
	}

	splitEvs := func(dev, tok string, cand, curr fingerprint.Features) []telemetry.Event {
		return []telemetry.Event{
			{Kind: telemetry.KindRecover, Time: ts, Owner: "example.com", Recover: &telemetry.RecoverEvent{
				DeviceDigest: dev, TokenDigest: tok, Candidate: cand, Current: curr,
			}},
			{Kind: telemetry.KindTwinSplit, Time: ts.Add(time.Minute), Owner: "example.com", TwinSplit: &telemetry.TwinSplitEvent{
				OldDeviceDigest: dev, OldTokenDigest: tok,
			}},
		}
	}

	t.Run("same self-pair across many old devices", func(t *testing.T) {
		events := makePositives(20)
		for i := range 10 {
			dev := fmt.Sprintf("old-%02d", i)
			events = append(events, splitEvs(dev, "tok-"+dev, target, target)...)
		}
		ds := train.BuildDataset(events, train.DatasetOptions{
			MaxEntityHardNegativeWeight: train.DefaultMaxEntityHardNegativeWeight,
		})
		var totalWeight float64
		for _, s := range ds.Samples {
			if s.Kind == train.PairHardNegative {
				totalWeight += s.Weight
			}
		}
		if math.Abs(totalWeight-train.DefaultMaxEntityHardNegativeWeight) > 1e-9 {
			t.Errorf("hard-negative total weight = %v, want %v", totalWeight, train.DefaultMaxEntityHardNegativeWeight)
		}
		if got := ds.HardNegativeDevices(); got != 1 {
			t.Errorf("HardNegativeDevices() = %d, want 1", got)
		}
		report, err := train.TrainMatcher(ds, train.MatcherTrainConfig{MinHardNegatives: 5})
		if err != nil {
			t.Fatal(err)
		}
		if report.Model.Learned || report.Gate.Reason != "insufficient_hard_negatives" {
			t.Fatalf("learned=%t reason=%q, want unlearned with insufficient_hard_negatives", report.Model.Learned, report.Gate.Reason)
		}
		m, err := infer.NewMatcher(report.Model)
		if err != nil {
			t.Fatal(err)
		}
		if !m.Same(target, target) {
			t.Fatal("Same(target, target) = false, want true")
		}
	})

	t.Run("same current fingerprint across distinct candidates", func(t *testing.T) {
		events := makePositives(20)
		for i := range 10 {
			dev := fmt.Sprintf("old-cur-%02d", i)
			cand := makeTestFP("shared-target", map[string]string{"sc": fmt.Sprintf("c-%02d", i)})
			events = append(events, splitEvs(dev, "tok-"+dev, cand, target)...)
		}
		ds := train.BuildDataset(events, train.DatasetOptions{
			MaxEntityHardNegativeWeight: train.DefaultMaxEntityHardNegativeWeight,
		})
		var totalWeight float64
		for _, s := range ds.Samples {
			if s.Kind == train.PairHardNegative {
				totalWeight += s.Weight
			}
		}
		if math.Abs(totalWeight-train.DefaultMaxEntityHardNegativeWeight) > 1e-9 {
			t.Errorf("hard-negative total weight = %v, want %v", totalWeight, train.DefaultMaxEntityHardNegativeWeight)
		}
		if got := ds.HardNegativeDevices(); got != 1 {
			t.Errorf("HardNegativeDevices() = %d, want 1", got)
		}
	})

	t.Run("repeated self-pair alongside distinct devices stays bounded", func(t *testing.T) {
		events := makePositives(20)
		for i := range 20 {
			dev := fmt.Sprintf("legit-%02d", i)
			events = append(events, splitEvs(dev, "tok-"+dev,
				makeTestFP(dev, nil),
				makeTestFP(dev, map[string]string{"pf": "p", "tz": "t", "vo": "v"}),
			)...)
		}
		for i := range 20 {
			dev := fmt.Sprintf("dup-%02d", i)
			events = append(events, splitEvs(dev, "tok-"+dev, target, target)...)
		}
		ds := train.BuildDataset(events, train.DatasetOptions{
			MaxEntityHardNegativeWeight: train.DefaultMaxEntityHardNegativeWeight,
		})
		var dupWeight, legitWeight float64
		for _, s := range ds.Samples {
			if s.Kind != train.PairHardNegative {
				continue
			}
			if strings.HasPrefix(s.DeviceDigest, "dup-") {
				dupWeight += s.Weight
			} else {
				legitWeight += s.Weight
			}
		}
		if math.Abs(dupWeight-1.0) > 1e-9 || math.Abs(legitWeight-20.0) > 1e-9 {
			t.Errorf("weights: dup=%v legit=%v, want 1 and 20", dupWeight, legitWeight)
		}
		if got := ds.HardNegativeDevices(); got != 21 {
			t.Errorf("HardNegativeDevices() = %d, want 21", got)
		}
		report, err := train.TrainMatcher(ds, train.MatcherTrainConfig{})
		if err != nil {
			t.Fatal(err)
		}
		m, err := infer.NewMatcher(report.Model)
		if err != nil {
			t.Fatal(err)
		}
		if !m.Model().Learned || !m.Same(target, target) {
			t.Fatalf("learned=%t same(target,target)=%t, want true, true", m.Model().Learned, m.Same(target, target))
		}
	})

	t.Run("cross-overlapping record does not reduce independent evidence", func(t *testing.T) {
		baseEvents := makePositives(20)
		cands := make([]fingerprint.Features, 5)
		currs := make([]fingerprint.Features, 5)
		for i := range 5 {
			dev := fmt.Sprintf("indep-%02d", i)
			cands[i] = makeTestFP(dev, nil)
			currs[i] = makeTestFP(dev, map[string]string{"pf": "p", "tz": "t", "vo": "v"})
			baseEvents = append(baseEvents, splitEvs(dev, "tok-"+dev, cands[i], currs[i])...)
		}

		baseDS := train.BuildDataset(baseEvents, train.DatasetOptions{
			MaxEntityHardNegativeWeight: train.DefaultMaxEntityHardNegativeWeight,
		})
		if got := baseDS.HardNegativeDevices(); got != 5 {
			t.Fatalf("base HardNegativeDevices() = %d, want 5", got)
		}
		baseReport, err := train.TrainMatcher(baseDS, train.MatcherTrainConfig{})
		if err != nil {
			t.Fatal(err)
		}
		if !baseReport.Model.Learned || baseReport.HardNegativeDevices != 5 {
			t.Fatalf("base train: devices=%d learned=%t reason=%q, want 5, true, admitted",
				baseReport.HardNegativeDevices, baseReport.Model.Learned, baseReport.Gate.Reason)
		}

		// Add another split on the first device reusing its candidate and the second device's current fingerprint.
		extEvents := append(slices.Clone(baseEvents), splitEvs("indep-00", "tok-indep-00-extra", cands[0], currs[1])...)
		extDS := train.BuildDataset(extEvents, train.DatasetOptions{
			MaxEntityHardNegativeWeight: train.DefaultMaxEntityHardNegativeWeight,
		})
		if got := extDS.HardNegativeDevices(); got != 5 {
			t.Fatalf("extended HardNegativeDevices() = %d, want 5", got)
		}
		extReport, err := train.TrainMatcher(extDS, train.MatcherTrainConfig{})
		if err != nil {
			t.Fatal(err)
		}
		if !extReport.Model.Learned || extReport.HardNegativeDevices != 5 {
			t.Fatalf("extended train: devices=%d learned=%t reason=%q, want 5, true, admitted",
				extReport.HardNegativeDevices, extReport.Model.Learned, extReport.Gate.Reason)
		}

		// Additional cross-overlapping records among the same 5 devices keep the count at 5.
		moreEvents := append(slices.Clone(extEvents),
			splitEvs("indep-00", "tok-indep-00-extra-2", cands[0], currs[2])...,
		)
		moreEvents = append(moreEvents,
			splitEvs("indep-01", "tok-indep-01-extra", cands[1], currs[3])...,
		)
		moreDS := train.BuildDataset(moreEvents, train.DatasetOptions{
			MaxEntityHardNegativeWeight: train.DefaultMaxEntityHardNegativeWeight,
		})
		if got := moreDS.HardNegativeDevices(); got != 5 {
			t.Fatalf("multi-overlap HardNegativeDevices() = %d, want 5", got)
		}
	})

	t.Run("combined single-key bursts stay bounded", func(t *testing.T) {
		var events []telemetry.Event
		sharedCand := makeTestFP("burst-cand", nil)
		sharedCurr := makeTestFP("burst-curr", nil)
		// Burst 1: one old device with distinct candidate and current fingerprints.
		for i := range 8 {
			events = append(events, splitEvs("burst-dev", fmt.Sprintf("tok-d-%02d", i),
				makeTestFP(fmt.Sprintf("b1-c-%02d", i), nil),
				makeTestFP(fmt.Sprintf("b1-u-%02d", i), nil),
			)...)
		}
		// Burst 2: one candidate fingerprint across distinct old devices and current fingerprints.
		for i := range 8 {
			dev := fmt.Sprintf("b2-dev-%02d", i)
			events = append(events, splitEvs(dev, "tok-"+dev,
				sharedCand,
				makeTestFP(fmt.Sprintf("b2-u-%02d", i), nil),
			)...)
		}
		// Burst 3: one current fingerprint across distinct old devices and candidate fingerprints.
		for i := range 8 {
			dev := fmt.Sprintf("b3-dev-%02d", i)
			events = append(events, splitEvs(dev, "tok-"+dev,
				makeTestFP(fmt.Sprintf("b3-c-%02d", i), nil),
				sharedCurr,
			)...)
		}
		// Bridge records connecting the bursts into one component.
		events = append(events, splitEvs("burst-dev", "tok-bridge-1", sharedCand, makeTestFP("b1-u-00", nil))...)
		events = append(events, splitEvs("b2-dev-00", "tok-bridge-2", sharedCand, sharedCurr)...)

		ds := train.BuildDataset(events, train.DatasetOptions{
			MaxEntityHardNegativeWeight: train.DefaultMaxEntityHardNegativeWeight,
		})
		if got := ds.HardNegativeDevices(); got != 3 {
			t.Fatalf("combined bursts HardNegativeDevices() = %d, want 3", got)
		}
	})

	t.Run("pairwise conflicting triangle is not overcounted", func(t *testing.T) {
		cand0 := makeTestFP("tri-c-0", nil)
		cand1 := makeTestFP("tri-c-1", nil)
		curr0 := makeTestFP("tri-c-0", map[string]string{"pf": "p", "tz": "t", "vo": "v"})
		curr1 := makeTestFP("tri-c-1", map[string]string{"pf": "p", "tz": "t", "vo": "v"})
		curr2 := makeTestFP("tri-c-1", map[string]string{"pf": "p2", "tz": "t2", "vo": "v2"})

		// Three triples where every pair shares one dimension (old device, candidate, or current):
		// (0,0,0), (0,1,1), (1,0,1) -> at most 1 mutually disjoint record can be chosen.
		triEvents := append([]telemetry.Event{}, splitEvs("tri-dev-0", "tok-000", cand0, curr0)...)
		triEvents = append(triEvents, splitEvs("tri-dev-0", "tok-011", cand1, curr1)...)
		triEvents = append(triEvents, splitEvs("tri-dev-1", "tok-101", cand0, curr1)...)

		triDS := train.BuildDataset(triEvents, train.DatasetOptions{
			MaxEntityHardNegativeWeight: train.DefaultMaxEntityHardNegativeWeight,
		})
		if got := triDS.HardNegativeDevices(); got != 1 {
			t.Fatalf("triangle HardNegativeDevices() = %d, want 1", got)
		}

		// Add 3 independent records and 20 positives: maximum independent hard negatives is 4 (< default 5).
		events := makePositives(20)
		events = append(events, triEvents...)
		for i := range 3 {
			dev := fmt.Sprintf("tri-indep-%02d", i)
			events = append(events, splitEvs(dev, "tok-"+dev,
				makeTestFP(dev, nil),
				makeTestFP(dev, map[string]string{"pf": "p", "tz": "t", "vo": "v"}),
			)...)
		}

		ds := train.BuildDataset(events, train.DatasetOptions{
			MaxEntityHardNegativeWeight: train.DefaultMaxEntityHardNegativeWeight,
		})
		if got := ds.HardNegativeDevices(); got != 4 {
			t.Fatalf("triangle + 3 independent HardNegativeDevices() = %d, want 4", got)
		}
		report, err := train.TrainMatcher(ds, train.MatcherTrainConfig{})
		if err != nil {
			t.Fatal(err)
		}
		if report.HardNegativeDevices != 4 || report.Model.Learned || report.Gate.Reason != "insufficient_hard_negatives" {
			t.Fatalf("got devices=%d learned=%t reason=%q, want 4, false, insufficient_hard_negatives",
				report.HardNegativeDevices, report.Model.Learned, report.Gate.Reason)
		}

		// Adding (1,1,0) still conflicts pairwise with all three triangle records, so the count stays 4.
		fourConflict := append(slices.Clone(events), splitEvs("tri-dev-1", "tok-110", cand1, curr0)...)
		fourDS := train.BuildDataset(fourConflict, train.DatasetOptions{
			MaxEntityHardNegativeWeight: train.DefaultMaxEntityHardNegativeWeight,
		})
		if got := fourDS.HardNegativeDevices(); got != 4 {
			t.Fatalf("4-way conflicting + 3 independent HardNegativeDevices() = %d, want 4", got)
		}

		// Adding (1,1,2) allows selecting (0,0,0) and (1,1,2) simultaneously -> 2 + 3 = 5 independent records.
		fiveEvents := append(slices.Clone(fourConflict), splitEvs("tri-dev-1", "tok-112", cand1, curr2)...)
		fiveDS := train.BuildDataset(fiveEvents, train.DatasetOptions{
			MaxEntityHardNegativeWeight: train.DefaultMaxEntityHardNegativeWeight,
		})
		if got := fiveDS.HardNegativeDevices(); got != 5 {
			t.Fatalf("resolved triangle + 3 independent HardNegativeDevices() = %d, want 5", got)
		}
		fiveReport, err := train.TrainMatcher(fiveDS, train.MatcherTrainConfig{})
		if err != nil {
			t.Fatal(err)
		}
		if fiveReport.HardNegativeDevices != 5 || !fiveReport.Model.Learned || fiveReport.Gate.Reason != "admitted" {
			t.Fatalf("got devices=%d learned=%t reason=%q, want 5, true, admitted",
				fiveReport.HardNegativeDevices, fiveReport.Model.Learned, fiveReport.Gate.Reason)
		}
	})

	t.Run("matches exact 3d matching and stays monotone and order-independent", func(t *testing.T) {
		type triple struct{ o, c, u int }
		bruteMax := func(ts []triple) int {
			best := 0
			n := len(ts)
			for mask := 1; mask < (1 << n); mask++ {
				var usedO, usedC, usedU uint32
				cnt := 0
				ok := true
				for i := range n {
					if mask&(1<<i) == 0 {
						continue
					}
					ob, cb, ub := uint32(1)<<ts[i].o, uint32(1)<<ts[i].c, uint32(1)<<ts[i].u
					if usedO&ob != 0 || usedC&cb != 0 || usedU&ub != 0 {
						ok = false
						break
					}
					usedO |= ob
					usedC |= cb
					usedU |= ub
					cnt++
				}
				if ok && cnt > best {
					best = cnt
				}
			}
			return best
		}

		fps := make([]fingerprint.Features, 6)
		for i := range fps {
			fps[i] = makeTestFP(fmt.Sprintf("exact-fp-%d", i), nil)
		}
		buildDS := func(ts []triple) *train.Dataset {
			samples := make([]train.PairSample, len(ts))
			for i, tr := range ts {
				samples[i] = train.PairSample{
					Owner:        "example.com",
					DeviceDigest: fmt.Sprintf("dev-%d", tr.o),
					Kind:         train.PairHardNegative,
					Weight:       1.0,
					A:            fps[tr.c],
					B:            fps[tr.u],
				}
			}
			return &train.Dataset{Samples: samples, HardNegatives: len(samples)}
		}

		var state uint64 = 0x9e3779b97f4a7c15
		nextInt := func(n int) int {
			state = state*6364136223846793005 + 1442695040888963407
			return int((state >> 33) % uint64(n))
		}

		for trial := range 200 {
			dimO := 2 + nextInt(4)
			dimC := 2 + nextInt(4)
			dimU := 2 + nextInt(4)
			m := 2 + nextInt(10)
			ts := make([]triple, 0, m)
			for range m {
				ts = append(ts, triple{nextInt(dimO), nextInt(dimC), nextInt(dimU)})
			}

			want := bruteMax(ts)
			ds := buildDS(ts)
			got := ds.HardNegativeDevices()
			if got != want {
				t.Fatalf("trial %d (%v): HardNegativeDevices() = %d, want exact %d", trial, ts, got, want)
			}

			// Reversed sample order must produce the exact same count.
			rev := slices.Clone(ts)
			slices.Reverse(rev)
			if gotRev := buildDS(rev).HardNegativeDevices(); gotRev != want {
				t.Fatalf("trial %d reversed: HardNegativeDevices() = %d, want %d", trial, gotRev, want)
			}

			// Adding an extra triple must never decrease the count.
			ext := append(slices.Clone(ts), triple{nextInt(dimO), nextInt(dimC), nextInt(dimU)})
			wantExt := bruteMax(ext)
			gotExt := buildDS(ext).HardNegativeDevices()
			if gotExt != wantExt || gotExt < got {
				t.Fatalf("trial %d extended: got=%d want=%d prev=%d", trial, gotExt, wantExt, got)
			}
		}
	})

	t.Run("later confirmation of an earlier recovery keeps independent evidence", func(t *testing.T) {
		const n = 7
		cands := make([]fingerprint.Features, n)
		currs := make([]fingerprint.Features, n)
		for i := range n {
			cands[i] = makeTestFP(fmt.Sprintf("confirm-fp-%d", i), nil)
			currs[i] = makeTestFP(fmt.Sprintf("confirm-fp-%d", i), map[string]string{"pf": "p", "tz": "t", "vo": "v"})
		}
		// Each entry is the device, candidate, and current index of one recovery. The seven
		// entries with equal indices are independent of each other.
		triples := strings.Fields("345 510 004 322 111 036 210 631 666 424 116 025 655 105 112 332 " +
			"235 422 362 501 014 213 255 341 444 333 430 000 222 351 555")
		events := makePositives(20)
		var last telemetry.Event
		for i, tr := range triples {
			split := splitEvs(fmt.Sprintf("old-%c", tr[0]), fmt.Sprintf("tok-%02d", i), cands[tr[1]-'0'], currs[tr[2]-'0'])
			split[0].Time = ts.Add(time.Duration(100+i) * time.Second)
			split[1].Time = ts.Add(time.Duration(200+i) * time.Second)
			events = append(events, split[0])
			if i == 0 {
				last = split[1]
				last.Time = ts.Add(300 * time.Second)
				continue
			}
			events = append(events, split[1])
		}
		for _, evs := range [][]telemetry.Event{events, append(slices.Clone(events), last)} {
			ds := train.BuildDataset(evs, train.DatasetOptions{
				MaxEntityHardNegativeWeight: train.DefaultMaxEntityHardNegativeWeight,
			})
			report, err := train.TrainMatcher(ds, train.MatcherTrainConfig{MinHardNegatives: n})
			if err != nil {
				t.Fatal(err)
			}
			if report.HardNegativeDevices != n || !report.Model.Learned {
				t.Fatalf("%d hard negatives: devices=%d learned=%t reason=%q, want %d, true, admitted",
					ds.HardNegatives, report.HardNegativeDevices, report.Model.Learned, report.Gate.Reason, n)
			}
		}
	})

	t.Run("later overlapping records never reduce a large independent set", func(t *testing.T) {
		const n = 60
		fps := make([]fingerprint.Features, n)
		currs := make([]fingerprint.Features, n)
		for i := range n {
			fps[i] = makeTestFP(fmt.Sprintf("large-fp-%d", i), nil)
			currs[i] = makeTestFP(fmt.Sprintf("large-fp-%d", i), map[string]string{"pf": "p", "tz": "t", "vo": "v"})
		}
		for seed := range int64(2) {
			rng := rand.New(rand.NewSource(seed))
			ds := &train.Dataset{}
			add := func(o, c, u int) {
				ds.Samples = append(ds.Samples, train.PairSample{
					Owner: "example.com", DeviceDigest: fmt.Sprintf("old-%03d", o), Kind: train.PairHardNegative,
					Weight: 1, A: fps[c], B: currs[u], Time: ts.Add(time.Duration(len(ds.Samples)) * time.Second),
				})
			}
			for i := range n {
				add(i, i, i)
			}
			for i := range 200 {
				add(rng.Intn(n), rng.Intn(n), rng.Intn(n))
				if i%10 != 9 {
					continue
				}
				if got := ds.HardNegativeDevices(); got != n {
					t.Fatalf("seed %d, %d records: HardNegativeDevices() = %d, want %d", seed, len(ds.Samples), got, n)
				}
			}

			// Without a complete set to start from, the count still never drops as records arrive.
			ds.Samples = ds.Samples[n:]
			all, prev := ds.Samples, 0
			for i := 0; i < len(all); i += 5 {
				ds.Samples = all[:i+1]
				got := ds.HardNegativeDevices()
				if got < prev {
					t.Fatalf("seed %d, %d records: HardNegativeDevices() dropped from %d to %d", seed, i+1, prev, got)
				}
				prev = got
			}
		}
	})
}

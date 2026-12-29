package opentivec_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
	"time"

	"github.com/yaklang/opentivec"
	"github.com/yaklang/opentivec/fingerprint"
	"github.com/yaklang/opentivec/infer"
	"github.com/yaklang/opentivec/store/memory"
	"github.com/yaklang/opentivec/telemetry"
)

// halfProfile fills 12 of the 24 non-optional default browser features with digests derived from seed.
func halfProfile(seed string) fingerprint.Features {
	codes := []string{"gl", "gp", "gx", "ft", "hc", "dm", "pf", "mp", "mc", "cv", "au", "tz"}
	f := fingerprint.Features{}
	for _, c := range codes {
		f[c] = seed + c
	}
	return f
}

func TestBrowserSignalsReachLaterDecisions(t *testing.T) {
	now := time.Unix(1700000000, 0).UTC()
	var decisions []*telemetry.DecisionEvent
	var bans []*telemetry.BanEvent
	eng, err := opentivec.NewEngine(opentivec.Config{
		Secret:           "secret",
		Store:            memory.New(),
		ChurnLimit:       1,
		RiskScorer:       infer.NewDefaultRiskScorer(),
		ClientIPResolver: func(*http.Request) string { return "203.0.113.10" },
		Telemetry: telemetry.SinkFunc(func(_ context.Context, ev telemetry.Event) {
			if ev.Decision != nil {
				decisions = append(decisions, ev.Decision)
			}
			if ev.Ban != nil {
				bans = append(bans, ev.Ban)
			}
		}),
		Now: func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}

	// Each credential is sealed once and reused, as a browser keeps its cookie.
	credential := func(id string) func() *http.Request {
		tok := opentivec.SealDeviceToken("secret", "example.com", id, now.Add(opentivec.DefaultDeviceLifetime))
		return func() *http.Request {
			r := httptest.NewRequest(http.MethodGet, "https://example.com/", nil)
			r.AddCookie(&http.Cookie{Name: opentivec.DefaultDeviceCookieName, Value: tok})
			return r
		}
	}
	evaluate := func(r *http.Request) (opentivec.Decision, telemetry.RiskFeatures) {
		t.Helper()
		dec, err := eng.Evaluate(httptest.NewRecorder(), r)
		if err != nil {
			t.Fatal(err)
		}
		return dec, decisions[len(decisions)-1].Risk
	}

	id := opentivec.NewDeviceID()
	reqA, reqB := credential(id), credential(opentivec.NewDeviceID())
	for _, seed := range []string{"a", "b"} {
		if _, err := eng.RecordFingerprint(t.Context(), reqA(), id, halfProfile(seed)); err != nil {
			t.Fatal(err)
		}
	}
	if !eng.ReportSignal(t.Context(), reqA(), opentivec.SignalCanvasNoise, nil) ||
		!eng.ReportSignal(t.Context(), reqA(), opentivec.SignalProtoTamper, nil) {
		t.Fatal("expected browser signals to be accepted")
	}

	dec, risk := evaluate(reqA())
	for _, sig := range []string{opentivec.SignalCanvasNoise, opentivec.SignalProtoTamper, opentivec.SignalFingerprintChurn} {
		if !slices.Contains(dec.Signals, sig) {
			t.Fatalf("Decision.Signals = %v, missing %s", dec.Signals, sig)
		}
	}
	if !risk.CanvasNoise || !risk.ProtoTamper || risk.ChurnCount != 1 || risk.FeatureMissingRate != 0.5 {
		t.Fatalf("risk features = %+v, want canvas_noise, proto_tamper, churn 1, missing rate 0.5", risk)
	}
	if dec.Trust.VetoReason != "signal:"+opentivec.SignalCanvasNoise {
		t.Fatalf("trust veto = %q, want the remembered canvas_noise", dec.Trust.VetoReason)
	}

	clean, cleanRisk := evaluate(reqB())
	if len(clean.Signals) != 0 || cleanRisk.CanvasNoise || cleanRisk.ChurnCount != 0 || cleanRisk.FeatureMissingRate != 0 {
		t.Fatalf("another device must not inherit signals: signals=%v risk=%+v", clean.Signals, cleanRisk)
	}
	if dec.RiskScore <= clean.RiskScore {
		t.Fatalf("remembered signals must raise the risk score: %v <= %v", dec.RiskScore, clean.RiskScore)
	}

	if _, err := eng.BanVisitor(t.Context(), reqA(), "test", "manual", time.Minute); err != nil {
		t.Fatal(err)
	}
	if len(bans) != 1 || bans[0].Trigger == nil || !bans[0].Trigger.CanvasNoise || bans[0].Trigger.ChurnCount != 1 {
		t.Fatalf("ban trigger must carry the device risk state, got %+v", bans)
	}

	now = now.Add(25 * time.Hour)
	dec, risk = evaluate(reqA())
	if len(dec.Signals) != 0 || risk.CanvasNoise || risk.ProtoTamper || risk.ChurnCount != 0 {
		t.Fatalf("signals must expire after 24h: signals=%v risk=%+v", dec.Signals, risk)
	}
	if risk.FeatureMissingRate != 0.5 {
		t.Fatalf("missing rate follows the stored fingerprint, got %v", risk.FeatureMissingRate)
	}
}

func TestRecoveredCredentialSignalsStayIsolated(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	e, err := opentivec.NewEngine(opentivec.Config{
		Secret: "test-secret", Store: memory.New(), Now: func() time.Time { return now },
		SubjectResolver: func(*http.Request) string { return "alice" },
	})
	if err != nil {
		t.Fatal(err)
	}
	request := func(token string) *http.Request {
		r := httptest.NewRequest(http.MethodGet, "https://example.com/app", nil)
		if token != "" {
			r.AddCookie(&http.Cookie{Name: opentivec.DefaultDeviceCookieName, Value: token})
		}
		return r
	}
	features := make(fingerprint.Features)
	for code := range fingerprint.Weights {
		features[code] = code
	}
	a, _, _, _, err := e.ProcessFingerReport(httptest.NewRecorder(), request(""), "", features)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.Evaluate(httptest.NewRecorder(), request(a)); err != nil {
		t.Fatal(err)
	}
	now = now.Add(time.Minute)
	// A second browser recovers the same device ID under probation with its own credential.
	b, _, src, _, err := e.ProcessFingerReport(httptest.NewRecorder(), request(""), "", features)
	if err != nil || src != opentivec.SourceRecover {
		t.Fatalf("expected fingerprint recovery, got %q err=%v", src, err)
	}
	if !e.ReportSignal(t.Context(), request(b), opentivec.SignalCanvasNoise, nil) {
		t.Fatal("expected canvas_noise to be accepted")
	}

	decA, err := e.Evaluate(httptest.NewRecorder(), request(a))
	if err != nil || slices.Contains(decA.Signals, opentivec.SignalCanvasNoise) {
		t.Fatalf("the original credential inherited the recovered browser's signal: %v err=%v", decA.Signals, err)
	}
	decB, err := e.Evaluate(httptest.NewRecorder(), request(b))
	if err != nil || !slices.Contains(decB.Signals, opentivec.SignalCanvasNoise) {
		t.Fatalf("the reporting credential lost its signal: %v err=%v", decB.Signals, err)
	}
}

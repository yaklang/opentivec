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
	"github.com/yaklang/opentivec/store/memory"
	"github.com/yaklang/opentivec/telemetry"
)

// halfProfile fills the first n default browser features with digests derived from seed.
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
	eng, err := opentivec.NewEngine(opentivec.Config{
		Secret:           "secret",
		Store:            memory.New(),
		ChurnLimit:       1,
		ClientIPResolver: func(*http.Request) string { return "203.0.113.10" },
		Telemetry: telemetry.SinkFunc(func(_ context.Context, ev telemetry.Event) {
			if ev.Decision != nil {
				decisions = append(decisions, ev.Decision)
			}
		}),
		Now: func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}

	request := func(id string) *http.Request {
		r := httptest.NewRequest(http.MethodGet, "https://example.com/", nil)
		r.AddCookie(&http.Cookie{
			Name:  opentivec.DefaultDeviceCookieName,
			Value: opentivec.SealDeviceToken("secret", r.Host, id, now.Add(opentivec.DefaultDeviceLifetime)),
		})
		return r
	}
	evaluate := func(r *http.Request) (opentivec.Decision, telemetry.RiskFeatures) {
		t.Helper()
		dec, err := eng.Evaluate(httptest.NewRecorder(), r)
		if err != nil {
			t.Fatal(err)
		}
		return dec, decisions[len(decisions)-1].Risk
	}

	id, other := opentivec.NewDeviceID(), opentivec.NewDeviceID()
	req := request(id)
	if _, err := eng.RecordFingerprint(t.Context(), req, id, halfProfile("a")); err != nil {
		t.Fatal(err)
	}
	if _, err := eng.RecordFingerprint(t.Context(), req, id, halfProfile("b")); err != nil {
		t.Fatal(err)
	}
	if !eng.ReportSignal(t.Context(), req, opentivec.SignalCanvasNoise, nil) ||
		!eng.ReportSignal(t.Context(), req, opentivec.SignalProtoTamper, nil) {
		t.Fatal("expected browser signals to be accepted")
	}

	dec, risk := evaluate(request(id))
	for _, sig := range []string{opentivec.SignalCanvasNoise, opentivec.SignalProtoTamper, opentivec.SignalFingerprintChurn} {
		if !slices.Contains(dec.Signals, sig) {
			t.Fatalf("Decision.Signals = %v, missing %s", dec.Signals, sig)
		}
	}
	if !risk.CanvasNoise || !risk.ProtoTamper || risk.ChurnCount != 1 || risk.FeatureMissingRate != 0.5 {
		t.Fatalf("risk features = %+v, want canvas_noise, proto_tamper, churn 1, missing rate 0.5", risk)
	}
	if dec.Trust.Level != opentivec.TrustNone || dec.Trust.VetoReason == "" {
		t.Fatalf("browser signals must veto trust, got %+v", dec.Trust)
	}

	if dec, risk := evaluate(request(other)); len(dec.Signals) != 0 || risk.CanvasNoise || risk.ChurnCount != 0 || risk.FeatureMissingRate != 0 {
		t.Fatalf("another device must not inherit signals: signals=%v risk=%+v", dec.Signals, risk)
	}

	now = now.Add(25 * time.Hour)
	dec, risk = evaluate(request(id))
	if len(dec.Signals) != 0 || risk.CanvasNoise || risk.ProtoTamper || risk.ChurnCount != 0 {
		t.Fatalf("signals must expire after 24h: signals=%v risk=%+v", dec.Signals, risk)
	}
	if risk.FeatureMissingRate != 0.5 {
		t.Fatalf("missing rate follows the stored fingerprint, got %v", risk.FeatureMissingRate)
	}
}

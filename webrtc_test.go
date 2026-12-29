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

func TestReportWebRTCAddress(t *testing.T) {
	var clientIP string
	eng, err := opentivec.NewEngine(opentivec.Config{
		Secret: "secret", Store: memory.New(), SharedCIDRs: []string{"192.0.2.0/24"},
		ClientIPResolver: func(*http.Request) string { return clientIP },
	})
	if err != nil {
		t.Fatal(err)
	}
	request := func() *http.Request {
		r := httptest.NewRequest(http.MethodGet, "https://example.com/", nil)
		tok := opentivec.SealDeviceToken("secret", "example.com", "0123456789abcdef0123456789abcdef", time.Now().Add(time.Hour))
		r.AddCookie(&http.Cookie{Name: opentivec.DefaultDeviceCookieName, Value: tok})
		return r
	}
	for _, tt := range []struct {
		name, web, stun string
		want            bool
	}{
		{"same address", "203.0.113.10", "203.0.113.10", false},
		{"same /24 of one egress pool", "203.0.113.10", "203.0.113.99", false},
		{"other network", "203.0.113.10", "198.51.100.7", true},
		{"other IPv6 network", "2001:db8:1::1", "2001:db8:2::1", true},
		{"IPv6 web and IPv4 UDP", "2001:db8:1::1", "198.51.100.7", false},
		{"private next to public", "10.0.0.5", "198.51.100.7", false},
		{"carrier-grade NAT", "100.64.0.2", "198.51.100.7", false},
		{"two private networks", "10.0.0.5", "192.168.1.5", false},
		{"unspecified", "0.0.0.0", "198.51.100.7", false},
		{"multicast", "224.0.0.1", "198.51.100.7", false},
		{"shared egress", "192.0.2.10", "198.51.100.7", false},
		{"not an address", "203.0.113.10", "abc.local", false},
	} {
		clientIP = tt.web
		if got := eng.ReportWebRTCAddress(t.Context(), request(), tt.stun); got != tt.want {
			t.Errorf("%s: got %v", tt.name, got)
		}
	}

	// Browsers cannot claim the signal themselves, and it must not cost ordinary VPN users their trust.
	if eng.ReportSignal(t.Context(), request(), opentivec.SignalWebRTCMismatch, nil) {
		t.Error("accepted webrtc_mismatch as a browser signal")
	}
	trusted := opentivec.TrustInput{HasVerifiedSubject: true, Signals: []string{opentivec.SignalWebRTCMismatch}}
	if got := opentivec.AssessTrust(trusted, opentivec.TrustConfig{}); got.VetoReason != "" || got.Score == 0 {
		t.Errorf("webrtc_mismatch vetoed trust: %+v", got)
	}
	for _, signal := range []string{opentivec.SignalEngineMismatch, opentivec.SignalRoboticInput} {
		trusted.Signals = []string{signal}
		if got := opentivec.AssessTrust(trusted, opentivec.TrustConfig{}); got.VetoReason != "signal:"+signal {
			t.Errorf("%s did not veto trust: %+v", signal, got)
		}
	}
}

func TestWebRTCMismatchReachesLaterDecisions(t *testing.T) {
	eng, err := opentivec.NewEngine(opentivec.Config{
		Secret: "secret", Store: memory.New(),
		ClientIPResolver: func(*http.Request) string { return "203.0.113.10" },
	})
	if err != nil {
		t.Fatal(err)
	}
	tok := opentivec.SealDeviceToken("secret", "example.com", opentivec.NewDeviceID(), time.Now().Add(opentivec.DefaultDeviceLifetime))
	r := httptest.NewRequest(http.MethodGet, "https://example.com/", nil)
	r.AddCookie(&http.Cookie{Name: opentivec.DefaultDeviceCookieName, Value: tok})
	if !eng.ReportWebRTCAddress(t.Context(), r, "198.51.100.7") {
		t.Fatal("no mismatch")
	}
	dec, err := eng.Evaluate(httptest.NewRecorder(), r)
	if err != nil || !slices.Contains(dec.Signals, opentivec.SignalWebRTCMismatch) || !dec.Allowed {
		t.Fatalf("decision %+v, err %v", dec, err)
	}
}

// Firefox and Safari lack some optional features. That must not raise their risk.
func TestOptionalFeaturesDoNotCountAsMissing(t *testing.T) {
	required := fingerprint.Features{}
	for code := range fingerprint.Weights {
		if !fingerprint.Optional[code] {
			required[code] = "0123456789abcdef"
		}
	}
	for name, features := range map[string]fingerprint.Features{
		"all others present": required,
		"only an optional":   {"sv": "0123456789abcdef"},
	} {
		var risk telemetry.RiskFeatures
		eng, err := opentivec.NewEngine(opentivec.Config{
			Secret: "secret", Store: memory.New(),
			Telemetry: telemetry.SinkFunc(func(_ context.Context, ev telemetry.Event) {
				if ev.Decision != nil {
					risk = ev.Decision.Risk
				}
			}),
		})
		if err != nil {
			t.Fatal(err)
		}
		w := httptest.NewRecorder()
		if _, _, _, _, err := eng.ProcessFingerReport(w, httptest.NewRequest(http.MethodPost, "https://example.com/", nil), "", features); err != nil {
			t.Fatal(err)
		}
		r := httptest.NewRequest(http.MethodGet, "https://example.com/", nil)
		for _, c := range w.Result().Cookies() {
			r.AddCookie(c)
		}
		if _, err := eng.Evaluate(httptest.NewRecorder(), r); err != nil {
			t.Fatal(err)
		}
		if risk.FeatureMissingRate != 0 {
			t.Errorf("%s: missing rate = %v", name, risk.FeatureMissingRate)
		}
	}
}

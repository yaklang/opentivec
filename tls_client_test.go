package opentivec_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"

	"github.com/yaklang/opentivec"
	"github.com/yaklang/opentivec/store/memory"
)

func TestTLSClientMismatchIsAdvisory(t *testing.T) {
	var ja4 string
	handled := 0
	evaluate := func(fingerprint string) opentivec.Decision {
		ja4 = fingerprint
		// A new engine, or the change of client would count as identity_drift.
		eng, err := opentivec.NewEngine(opentivec.Config{
			Secret: "secret", Store: memory.New(),
			SubjectResolver: func(*http.Request) string { return "alice" },
			JA4Resolver:     func(*http.Request) string { return ja4 },
			H2FingerprintResolver: func(*http.Request) string {
				return "4:33554432;1:65536;2:0;4:33554432;6:262144|33488897|0|m,a,s,p"
			},
			SignalHandler: func(_ context.Context, _ *http.Request, s opentivec.Signal) {
				if s.Name == opentivec.SignalTLSClientMismatch && s.Detail["ja4"] == ja4 {
					handled++
				}
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		r := httptest.NewRequest(http.MethodGet, "https://example.com/", nil)
		r.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36")
		dec, err := eng.Evaluate(httptest.NewRecorder(), r)
		if err != nil {
			t.Fatal(err)
		}
		return dec
	}

	genuine := evaluate("t13d1517h2_8daaf6152771_cb7bf5808d99")
	decrypted := evaluate("t13d1613h2_1711a4c0508c_65df7edfe3b3")
	if len(genuine.Signals) != 0 || !slices.Equal(decrypted.Signals, []string{opentivec.SignalTLSClientMismatch}) || handled != 1 {
		t.Fatalf("signals = %v and %v, handled %d", genuine.Signals, decrypted.Signals, handled)
	}
	if decrypted.Trust.VetoReason != genuine.Trust.VetoReason || decrypted.RiskScore != genuine.RiskScore {
		t.Errorf("trust %+v and risk %v changed from %+v and %v", decrypted.Trust, decrypted.RiskScore, genuine.Trust, genuine.RiskScore)
	}
	// Only the more serious finding is reported.
	if old := evaluate("t11d1613h2_1711a4c0508c_65df7edfe3b3"); !slices.Equal(old.Signals, []string{opentivec.SignalTLSMismatch}) {
		t.Errorf("signals with TLS 1.1 = %v", old.Signals)
	}
}

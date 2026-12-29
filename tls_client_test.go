package opentivec_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"testing"

	"github.com/yaklang/opentivec"
	"github.com/yaklang/opentivec/infer"
	"github.com/yaklang/opentivec/store/memory"
	"github.com/yaklang/opentivec/vec"
)

func TestTLSClientMismatchIsAdvisory(t *testing.T) {
	var ja4 string
	handled, resolved := 0, 0
	evaluate := func(fingerprint string) opentivec.Decision {
		ja4 = fingerprint
		// A new engine, or the change of client would count as identity_drift.
		eng, err := opentivec.NewEngine(opentivec.Config{
			Secret: "secret", Store: memory.New(), RiskScorer: infer.NewDefaultRiskScorer(),
			SubjectResolver: func(*http.Request) string { return "alice" },
			JA4Resolver:     func(*http.Request) string { return ja4 },
			H2FingerprintResolver: func(*http.Request) string {
				resolved++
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
	if resolved != 2 {
		t.Errorf("resolved the HTTP/2 fingerprint %d times for 2 requests", resolved)
	}
	if genuine.Trust.Score == 0 || genuine.RiskScore == 0 || !reflect.DeepEqual(decrypted.Trust, genuine.Trust) || decrypted.RiskScore != genuine.RiskScore {
		t.Errorf("trust %+v and risk %v changed from %+v and %v", decrypted.Trust, decrypted.RiskScore, genuine.Trust, genuine.RiskScore)
	}
	in := vec.Input{JA4: ja4, HasDeviceCookie: true}
	with := in
	with.Signals = []string{opentivec.SignalTLSClientMismatch}
	if vec.Extract128(with) != vec.Extract128(in) {
		t.Error("the signal changed the entity vector")
	}
	// Only the more serious finding is reported.
	if old := evaluate("t11d1613h2_1711a4c0508c_65df7edfe3b3"); !slices.Equal(old.Signals, []string{opentivec.SignalTLSMismatch}) {
		t.Errorf("signals with TLS 1.1 = %v", old.Signals)
	}
}

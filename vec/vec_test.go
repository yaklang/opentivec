package vec

import (
	"encoding/json"
	"maps"
	"math"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/yaklang/opentivec/collect"
	"github.com/yaklang/opentivec/fingerprint"
)

func makeChromeRequest() *http.Request {
	r := httptest.NewRequest(http.MethodGet, "https://example.com/app", nil)
	r.Proto = "HTTP/2.0"
	r.ProtoMajor = 2
	r.ProtoMinor = 0
	r.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36")
	r.Header.Set("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8")
	r.Header.Set("Accept-Language", "en-US,en;q=0.9,zh-CN;q=0.8")
	r.Header.Set("Accept-Encoding", "gzip, deflate, br")
	r.Header.Set("Sec-Fetch-Site", "same-origin")
	r.Header.Set("Sec-Fetch-Mode", "navigate")
	r.Header.Set("Sec-Fetch-Dest", "document")
	r.Header.Set("Sec-Ch-Ua", `"Chromium";v="131", "Google Chrome";v="131"`)
	r.Header.Set("Sec-Ch-Ua-Platform", `"Windows"`)
	r.Header.Set("Cookie", "sid=abc123")
	return r
}

func makeFullBrowserFeatures() fingerprint.Features {
	out := make(fingerprint.Features, len(fingerprint.Weights))
	for code := range fingerprint.Weights {
		out[code] = "a1b2c3d4e5f60718"
	}
	return out
}

func TestPrefixIdentity(t *testing.T) {
	cases := []struct {
		name string
		in   Input
	}{
		{name: "empty", in: Input{}},
		{
			name: "http_only",
			in: Input{
				Request:     makeChromeRequest(),
				HeaderOrder: []string{"Host", "User-Agent", "Accept", "Accept-Language", "Accept-Encoding"},
				JA4:         "t13d1516h2_8daaf6152771_e5627efa2ab1",
			},
		},
		{
			name: "full_browser_tcp_signals",
			in: Input{
				Request:            makeChromeRequest(),
				HeaderOrder:        []string{"Host", "User-Agent", "Sec-Ch-Ua", "Accept", "Accept-Language"},
				JA4:                "t13d1516h2_8daaf6152771_e5627efa2ab1",
				TCP:                &TCPMeta{TTL: 120, WindowSize: 64240, MSS: 1460, WindowScale: 8, DF: true, Options: []string{"mss", "nop", "ws", "nop", "nop", "sack"}},
				Features:           makeFullBrowserFeatures(),
				Signals:            []string{"canvas_noise", "env_mismatch"},
				ChurnCount:         2,
				CadenceCV:          0.12,
				DeviceAge:          7 * 24 * time.Hour,
				HasDeviceCookie:    true,
				HasVerifiedSubject: true,
				SharedNetwork:      true,
				LinkedAccounts:     2,
				LinkedIPs:          3,
				BrowserTimezone:    "America/New_York",
				BrowserLang:        "en-US",
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			v64 := Extract64(tc.in)
			v128 := Extract128(tc.in)
			if got := v128.To64(); got != v64 {
				t.Fatalf("prefix identity violated: Extract128(in).To64() != Extract64(in)")
			}
			// Also verify Upgrade128 -> To64 round-trip is bit-exact.
			if rt := v64.Upgrade128().To64(); rt != v64 {
				t.Fatalf("Upgrade128().To64() round-trip mismatch")
			}
		})
	}
}

func TestTierUnitAndActiveCosine(t *testing.T) {
	in := Input{
		Request:         makeChromeRequest(),
		JA4:             "t13d1516h2_8daaf6152771_e5627efa2ab1",
		Features:        makeFullBrowserFeatures(),
		HasDeviceCookie: true,
		DeviceAge:       10 * 24 * time.Hour,
		BrowserTimezone: "America/New_York",
		BrowserLang:     "en-US",
	}

	v64 := Extract64(in)
	v128 := Extract128(in)

	// Verify TierUnit64 and TierUnit128 unit L2 norms.
	u64 := TierUnit64(v64)
	if n := sliceNorm(u64[:]); math.Abs(n-1.0) > 1e-5 {
		t.Fatalf("TierUnit64 norm = %f, want 1.0", n)
	}
	u128 := TierUnit128(v128)
	if n1 := sliceNorm(u128[:Dim64]); math.Abs(n1-1.0) > 1e-5 {
		t.Fatalf("TierUnit128 tier1 norm = %f, want 1.0", n1)
	}
	if n2 := sliceNorm(u128[Dim64:]); math.Abs(n2-1.0) > 1e-5 {
		t.Fatalf("TierUnit128 tier2 norm = %f, want 1.0", n2)
	}

	// Zero Tier-2 stays all-zero under TierUnit128.
	u64Up := TierUnit128(v64.Upgrade128())
	if n2 := sliceNorm(u64Up[Dim64:]); n2 != 0 {
		t.Fatalf("expected zero Tier-2 norm for upgraded 64d vector, got %f", n2)
	}

	// ActiveCosine between 128d and 64d-only upgraded vector must be ~1.0 (no 1/sqrt(2) dilution).
	simCrossTier := ActiveCosine(u128, u64Up)
	if math.Abs(float64(simCrossTier)-1.0) > 1e-5 {
		t.Fatalf("ActiveCosine(128d, 64d) = %f, want 1.0 (no 1/sqrt(2) dilution)", simCrossTier)
	}

	// ActiveCosine of identical 128d vectors must be ~1.0.
	if simSelf := ActiveCosine(u128, u128); math.Abs(float64(simSelf)-1.0) > 1e-5 {
		t.Fatalf("ActiveCosine(128d, 128d) = %f, want 1.0", simSelf)
	}

	// Different client (curl) should have substantially lower ActiveCosine.
	curlReq := httptest.NewRequest(http.MethodGet, "https://example.com/", nil)
	curlReq.Header.Set("User-Agent", "curl/8.7.1")
	curlVec := Extract128(Input{Request: curlReq})
	simDiff := ActiveCosine(u128, curlVec)
	if simDiff >= 0.75 {
		t.Fatalf("ActiveCosine(chrome, curl) = %f, expected < 0.75", simDiff)
	}
}

func TestTCPOSAndCrossLayerMismatch(t *testing.T) {
	// Windows TCP stack.
	win, lin, mac, dist, guess := InferTCPOS(TCPMeta{
		TTL:        118,
		WindowSize: 64240,
		MSS:        1460,
		Options:    []string{"mss", "nop", "ws", "nop", "nop", "sack"},
	})
	if guess != "windows" || win <= lin || win <= mac {
		t.Fatalf("Windows TCP inference failed: win=%f lin=%f mac=%f guess=%q", win, lin, mac, guess)
	}
	if dist <= 0 || dist >= 1 {
		t.Fatalf("unexpected TTL distance: %f", dist)
	}

	// Linux TCP stack.
	win, lin, mac, _, guess = InferTCPOS(TCPMeta{
		TTL:        58,
		WindowSize: 29200,
		Options:    []string{"mss", "sack", "ts", "nop", "ws"},
	})
	if guess != "linux" || lin <= win || lin <= mac {
		t.Fatalf("Linux TCP inference failed: win=%f lin=%f mac=%f guess=%q", win, lin, mac, guess)
	}

	// macOS/iOS Darwin TCP stack via JA4T.
	win, lin, mac, _, guess = InferTCPOS(TCPMeta{
		TTL:  60,
		JA4T: "65535_2-1-3-1-1-8-4-0_1460_6",
	})
	if guess != "macos" || mac <= win || mac <= lin {
		t.Fatalf("macOS JA4T inference failed: win=%f lin=%f mac=%f guess=%q", win, lin, mac, guess)
	}

	// Cross-layer mismatch: Windows Chrome UA coming from a Linux TCP stack.
	vMismatch := Extract64(Input{
		Request: makeChromeRequest(),
		TCP: &TCPMeta{
			TTL:        58,
			WindowSize: 29200,
			Options:    []string{"mss", "sack", "ts", "nop", "ws"},
		},
	})
	if vMismatch[DimCrossLayerTLSTCPMismatch] != 1 {
		t.Fatalf("expected cross_layer_tls_tcp_mismatch=1 for Windows UA + Linux TCP")
	}

	// Consistent Windows Chrome UA + Windows TCP stack + modern TLS 1.3 h2 JA4.
	vConsistent := Extract64(Input{
		Request: makeChromeRequest(),
		JA4:     "t13d1516h2_8daaf6152771_e5627efa2ab1",
		TCP: &TCPMeta{
			TTL:        120,
			WindowSize: 64240,
			Options:    []string{"mss", "nop", "ws", "nop", "nop", "sack"},
		},
	})
	if vConsistent[DimCrossLayerTLSTCPMismatch] != 0 {
		t.Fatalf("expected cross_layer_tls_tcp_mismatch=0 for consistent Windows Chrome")
	}
}

func TestComputeJA4H(t *testing.T) {
	chromeReq := makeChromeRequest()

	curlReq := httptest.NewRequest(http.MethodGet, "https://example.com/", nil)
	curlReq.ProtoMajor, curlReq.ProtoMinor = 1, 1
	curlReq.Header.Set("User-Agent", "curl/8.7.1")
	curlReq.Header.Set("Accept", "*/*")

	goReq := httptest.NewRequest(http.MethodGet, "https://example.com/", nil)
	goReq.ProtoMajor, goReq.ProtoMinor = 1, 1
	goReq.Header.Set("User-Agent", "Go-http-client/1.1")
	goReq.Header.Set("Accept-Encoding", "gzip")

	hChrome := ComputeJA4H(chromeReq)
	hCurl := ComputeJA4H(curlReq)
	hGo := ComputeJA4H(goReq)

	if hChrome == "" || hCurl == "" || hGo == "" {
		t.Fatalf("expected non-empty JA4H values: chrome=%q curl=%q go=%q", hChrome, hCurl, hGo)
	}
	if hChrome == hCurl || hChrome == hGo || hCurl == hGo {
		t.Fatalf("expected distinct JA4H fingerprints: chrome=%q curl=%q go=%q", hChrome, hCurl, hGo)
	}
	// Chrome has HTTP/2, Cookie, no Referer, en-US lang prefix -> "ge20cn..enus_..."
	if hChrome[:6] != "ge20cn" {
		t.Fatalf("unexpected Chrome JA4H prefix: %q", hChrome)
	}
	if ComputeJA4H(nil) != "" {
		t.Fatalf("expected empty JA4H for nil request")
	}
}

func TestTypeClassifierPriors(t *testing.T) {
	clf := NewTypeClassifier()

	// 1. Human Desktop Browser (64d-only and 128d)
	humanIn := Input{
		Request:         makeChromeRequest(),
		JA4:             "t13d1516h2_8daaf6152771_e5627efa2ab1",
		Features:        makeFullBrowserFeatures(),
		HasDeviceCookie: true,
		DeviceAge:       14 * 24 * time.Hour,
	}

	// 2. Mobile Client (iOS Safari)
	mobileReq := httptest.NewRequest(http.MethodGet, "https://example.com/", nil)
	mobileReq.ProtoMajor = 2
	mobileReq.Header.Set("User-Agent", "Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Mobile/15E148 Safari/604.1")
	mobileReq.Header.Set("Accept", "text/html,application/xhtml+xml")
	mobileReq.Header.Set("Accept-Language", "en-US,en;q=0.9")
	mobileReq.Header.Set("Accept-Encoding", "gzip, deflate, br")
	mobileReq.Header.Set("Sec-Fetch-Site", "none")

	// 3. Good Bot (Googlebot)
	botReq := httptest.NewRequest(http.MethodGet, "https://example.com/", nil)
	botReq.Header.Set("User-Agent", "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)")
	botReq.Header.Set("Accept", "*/*")

	// 4. Headless Browser (64d HeadlessChrome + 128d disguised webdriver)
	headlessReq := httptest.NewRequest(http.MethodGet, "https://example.com/", nil)
	headlessReq.Header.Set("User-Agent", "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) HeadlessChrome/131.0.0.0 Safari/537.36")
	headlessDisguisedIn := Input{
		Request: makeChromeRequest(),
		Signals: []string{"webdriver", "chrome_inconsistent", "gpu_os_mismatch", "bot_cadence"},
		Features: fingerprint.Features{
			"tz": "1111111111111111",
			"sc": "2222222222222222",
		},
		CadenceCV: 0.02,
	}

	// 5. Script Client (curl)
	scriptReq := httptest.NewRequest(http.MethodGet, "https://example.com/api", nil)
	scriptReq.Header.Set("User-Agent", "curl/8.7.1")
	scriptReq.Header.Set("Accept", "*/*")

	// 6. Scanner (nuclei / sqlmap)
	scannerReq := httptest.NewRequest(http.MethodGet, "https://example.com/admin", nil)
	scannerReq.Header.Set("User-Agent", "sqlmap/1.8.4#stable (https://sqlmap.org)")

	// 7. Anti-Detect Browser (spoofed Chrome + canvas_noise + env_mismatch + proto_tamper + cross-layer mismatch)
	antiDetectIn := Input{
		Request: makeChromeRequest(),
		TCP: &TCPMeta{
			TTL:        58,
			WindowSize: 29200,
			Options:    []string{"mss", "sack", "ts", "nop", "ws"},
		},
		Features:        makeFullBrowserFeatures(),
		Signals:         []string{"canvas_noise", "env_mismatch", "proto_tamper", "fingerprint_churn"},
		BrowserTimezone: "America/New_York",
		BrowserLang:     "zh-CN",
		TwinSplit:       true,
	}

	cases := []struct {
		name string
		vec  EVec128
		want EntityType
	}{
		{"human_64d", Extract64(humanIn).Upgrade128(), TypeHumanBrowser},
		{"human_128d", Extract128(humanIn), TypeHumanBrowser},
		{"mobile_64d", Extract64(Input{Request: mobileReq}).Upgrade128(), TypeMobileClient},
		{"good_bot_64d", Extract64(Input{Request: botReq}).Upgrade128(), TypeGoodBot},
		{"headless_64d", Extract64(Input{Request: headlessReq}).Upgrade128(), TypeHeadless},
		{"headless_128d_disguised", Extract128(headlessDisguisedIn), TypeHeadless},
		{"script_64d", Extract64(Input{Request: scriptReq}).Upgrade128(), TypeScriptClient},
		{"scanner_64d", Extract64(Input{Request: scannerReq}).Upgrade128(), TypeScanner},
		{"anti_detect_128d", Extract128(antiDetectIn), TypeAntiDetect},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			pred := clf.Predict(tc.vec)
			if pred.Label != tc.want {
				t.Fatalf("Predict() = %s (conf=%.3f, scores=%v), want %s", pred.Label, pred.Confidence, pred.Scores, tc.want)
			}
			lbl, conf := clf.PredictLabel(tc.vec)
			if lbl != pred.Label || math.Abs(float64(conf-pred.Confidence)) > 1e-6 {
				t.Fatalf("PredictLabel mismatch: (%s, %f) vs (%s, %f)", lbl, conf, pred.Label, pred.Confidence)
			}
		})
	}
}

func TestTypeClassifierTrainAndJSON(t *testing.T) {
	clf := NewTypeClassifier()

	// Create a synthetic custom pattern in the opaque sketch and train it as TypeScanner.
	var customVec EVec128
	customVec[DimHasUA] = 1
	customVec[DimUABrowserChrome] = 1
	customVec[DimTransportL7Sketch0] = 0.9
	customVec[DimTransportL7Sketch0+1] = -0.4

	before := clf.Predict(customVec)
	for i := 0; i < 60; i++ {
		clf.Train(customVec, TypeScanner, 0.15)
	}
	after := clf.Predict(customVec)
	if after.Label != TypeScanner {
		t.Fatalf("expected trained classifier to predict %s, got %s (before=%s, scores=%v)", TypeScanner, after.Label, before.Label, after.Scores)
	}
	if after.Scores[TypeScanner] <= before.Scores[TypeScanner] {
		t.Fatalf("expected scanner probability to increase after training: before=%f after=%f", before.Scores[TypeScanner], after.Scores[TypeScanner])
	}

	// JSON persistence round-trip.
	raw, err := json.Marshal(clf)
	if err != nil {
		t.Fatalf("MarshalJSON: %v", err)
	}
	var restored TypeClassifier
	if err := json.Unmarshal(raw, &restored); err != nil {
		t.Fatalf("UnmarshalJSON: %v", err)
	}

	p1 := clf.Predict(customVec)
	p2 := restored.Predict(customVec)
	if p1.Label != p2.Label || math.Abs(float64(p1.Confidence-p2.Confidence)) > 1e-6 {
		t.Fatalf("restored prediction mismatch: (%s, %f) vs (%s, %f)", p1.Label, p1.Confidence, p2.Label, p2.Confidence)
	}
}

func TestExtract128FixedCadence(t *testing.T) {
	for _, tc := range []struct {
		signals []string
		cv      float64
		want    float32
	}{
		{[]string{"bot_cadence"}, 0, 1},
		{[]string{"bot_cadence"}, 0.25, 0.5},
		{nil, 0.25, 0.5},
		{[]string{"webdriver"}, 0, 0},
		{nil, 0, 0},
	} {
		v := Extract128(Input{Signals: tc.signals, CadenceCV: tc.cv})
		if got := v[DimBehaviorCadenceCVInv]; got != tc.want {
			t.Errorf("signals %v with CV %v: got %v, want %v", tc.signals, tc.cv, got, tc.want)
		}
	}
}

func TestTypeClassifierJSONRequiresExactDimensions(t *testing.T) {
	encode := func(labels, bias, rows, cols int) []byte {
		weights := make([][]float32, rows)
		for i := range weights {
			weights[i] = make([]float32, cols)
		}
		raw, err := json.Marshal(map[string]any{
			"version": 1,
			"labels":  append(AllEntityTypes(), "extra")[:labels],
			"bias":    make([]float32, bias),
			"weights": weights,
		})
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}

	const n = numEntityTypes
	for _, dims := range [][4]int{
		{n - 1, n, n, Dim128}, {n + 1, n, n, Dim128},
		{n, n - 1, n, Dim128}, {n, n + 1, n, Dim128},
		{n, n, n - 1, Dim128}, {n, n, n + 1, Dim128},
		{n, n, n, Dim128 - 1}, {n, n, n, Dim128 + 1},
	} {
		clf := NewTypeClassifier()
		if err := json.Unmarshal(encode(dims[0], dims[1], dims[2], dims[3]), clf); err == nil {
			t.Errorf("labels, bias, rows, columns %v accepted", dims)
		}
		if *clf != *NewTypeClassifier() {
			t.Errorf("labels, bias, rows, columns %v: rejected model changed the classifier", dims)
		}
	}

	clf := NewTypeClassifier()
	if err := json.Unmarshal(encode(n, n, n, Dim128), clf); err != nil || *clf != (TypeClassifier{}) {
		t.Fatalf("model with exact dimensions could not be restored: %v", err)
	}
}

func sliceNorm(s []float32) float64 {
	var sum float64
	for _, x := range s {
		sum += float64(x) * float64(x)
	}
	return math.Sqrt(sum)
}

func BenchmarkExtract64(b *testing.B) {
	in := Input{
		Request:     makeChromeRequest(),
		HeaderOrder: []string{"Host", "User-Agent", "Accept", "Accept-Language", "Accept-Encoding", "Sec-Fetch-Site"},
		JA4:         "t13d1516h2_8daaf6152771_e5627efa2ab1",
		TCP: &TCPMeta{
			TTL:        120,
			WindowSize: 64240,
			MSS:        1460,
			Options:    []string{"mss", "nop", "ws", "nop", "nop", "sack"},
		},
	}
	b.ReportAllocs()
	b.ResetTimer()
	var sink EVec64
	for i := 0; i < b.N; i++ {
		sink = Extract64(in)
	}
	_ = sink
}

func TestExtract128FeaturesDoNotAllocate(t *testing.T) {
	in := Input{Features: makeFullBrowserFeatures()}
	in.Features["wg"], in.Features["sv"] = "0123456789abcdef", "0123456789abcdef"
	if n := testing.AllocsPerRun(100, func() { Extract128(in) }); n != 0 {
		t.Errorf("Extract128 allocates %v times", n)
	}
}

func BenchmarkExtract128(b *testing.B) {
	in := Input{
		Request:         makeChromeRequest(),
		HeaderOrder:     []string{"Host", "User-Agent", "Accept", "Accept-Language", "Accept-Encoding", "Sec-Fetch-Site"},
		JA4:             "t13d1516h2_8daaf6152771_e5627efa2ab1",
		TCP:             &TCPMeta{TTL: 120, WindowSize: 64240, Options: []string{"mss", "nop", "ws", "nop", "nop", "sack"}},
		Features:        makeFullBrowserFeatures(),
		Signals:         []string{"canvas_noise"},
		HasDeviceCookie: true,
		DeviceAge:       7 * 24 * time.Hour,
		BrowserTimezone: "America/New_York",
		BrowserLang:     "en-US",
	}
	b.ReportAllocs()
	b.ResetTimer()
	var sink EVec128
	for i := 0; i < b.N; i++ {
		sink = Extract128(in)
	}
	_ = sink
}

func BenchmarkPredictLabel(b *testing.B) {
	clf := NewTypeClassifier()
	v := Extract128(Input{
		Request:         makeChromeRequest(),
		JA4:             "t13d1516h2_8daaf6152771_e5627efa2ab1",
		Features:        makeFullBrowserFeatures(),
		HasDeviceCookie: true,
	})
	b.ReportAllocs()
	b.ResetTimer()
	var sink EntityType
	for i := 0; i < b.N; i++ {
		sink, _ = clf.PredictLabel(v)
	}
	_ = sink
}

func TestTypeClassifierTrainWeighted(t *testing.T) {
	clf := NewTypeClassifier()
	req := httptest.NewRequest(http.MethodGet, "https://example.com/", nil)
	req.Header.Set("User-Agent", "CustomInternalTool/2.1")
	v := Extract128(Input{Request: req})

	// Train with higher sample weight for minority scanner class.
	for i := 0; i < 15; i++ {
		clf.TrainWeighted(v, TypeScanner, 0.1, 4.0)
	}
	label, conf := clf.PredictLabel(v)
	if label != TypeScanner || conf < 0.7 {
		t.Fatalf("expected TypeScanner with conf>=0.7 after weighted training, got %s (%.2f)", label, conf)
	}
}

func TestOfflineObservationExtractionParity(t *testing.T) {
	req := makeChromeRequest()
	order := []string{"Host", "User-Agent", "Sec-Ch-Ua", "Accept", "Accept-Language"}
	ja4 := "t13d1516h2_8daaf6152771_e5627efa2ab1"
	tcp := &TCPMeta{
		TTL:         120,
		WindowSize:  64240,
		MSS:         1460,
		WindowScale: 8,
		DF:          true,
		Options:     []string{"mss", "nop", "ws", "nop", "nop", "sack"},
	}

	obs := collect.ObserveRequest(req,
		collect.WithJA4(ja4),
		collect.WithHeaderOrder(order),
		collect.WithTCP(tcp),
	)
	rawJSON, err := json.Marshal(obs)
	if err != nil {
		t.Fatalf("json.Marshal(obs): %v", err)
	}
	var offlineObs collect.RequestObservation
	if err := json.Unmarshal(rawJSON, &offlineObs); err != nil {
		t.Fatalf("json.Unmarshal(obs): %v", err)
	}

	feats := makeFullBrowserFeatures()
	onlineIn := Input{
		Request:            req,
		HeaderOrder:        order,
		JA4:                ja4,
		TCP:                tcp,
		Features:           feats,
		Signals:            []string{"canvas_noise"},
		DeviceAge:          48 * time.Hour,
		HasDeviceCookie:    true,
		HasVerifiedSubject: true,
		BrowserTimezone:    "Asia/Shanghai",
	}
	offlineIn := Input{
		Observation:        offlineObs,
		Features:           feats,
		Signals:            []string{"canvas_noise"},
		DeviceAge:          48 * time.Hour,
		HasDeviceCookie:    true,
		HasVerifiedSubject: true,
		BrowserTimezone:    "Asia/Shanghai",
	}

	v64Online := Extract64(onlineIn)
	v64Offline := Extract64(offlineIn)
	if v64Online != v64Offline {
		t.Fatalf("offline Extract64 mismatch:\nonline:  %v\noffline: %v", v64Online, v64Offline)
	}

	v128Online := Extract128(onlineIn)
	v128Offline := Extract128(offlineIn)
	if v128Online != v128Offline {
		t.Fatalf("offline Extract128 mismatch:\nonline:  %v\noffline: %v", v128Online, v128Offline)
	}
	if v128Offline.To64() != v64Offline {
		t.Fatal("offline prefix identity violated: Extract128(offlineIn).To64() != Extract64(offlineIn)")
	}
}

func TestRequestAndObservationMismatchParity(t *testing.T) {
	cases := []struct{ ua, platform, chua, ja4 string }{
		{"Mozilla/5.0 (X11; FreeBSD amd64; rv:120.0) Gecko/20100101 Firefox/120.0", `"Windows"`, "", ""},
		{"Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) HeadlessChrome/120.0.0.0 Safari/537.36", "", "", "t13d151600_8daaf6152771_e5627efa2ab1"},
		{"Mozilla/5.0 (Unknown; Linux x86_64) AppleWebKit/538.1 (KHTML, like Gecko) PhantomJS/2.1.1 Safari/538.1", "", `"Chromium";v="131"`, ""},
		{"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.1 Safari/605.1.15", "", `"Chromium";v="131"`, ""},
	}
	for _, c := range cases {
		r := httptest.NewRequest(http.MethodGet, "/", nil)
		r.Header.Set("User-Agent", c.ua)
		if c.platform != "" {
			r.Header.Set("Sec-Ch-Ua-Platform", c.platform)
		}
		if c.chua != "" {
			r.Header.Set("Sec-Ch-Ua", c.chua)
		}
		online := Extract64(Input{Request: r, JA4: c.ja4})
		offline := Extract64(Input{Observation: collect.ObserveRequest(r, collect.WithJA4(c.ja4))})
		if online != offline {
			t.Errorf("UA %q: request and observation vectors differ:\nonline:  %v\noffline: %v", c.ua, online, offline)
		}
	}
}

func TestTypeClassifierSingleCrossLayerMismatchStaysHuman(t *testing.T) {
	// An old Chrome behind a TLS-terminating proxy: sparse headers and no ALPN, so the
	// TLS check fires. One mismatch without browser anti-fingerprint evidence is not anti_detect.
	r := httptest.NewRequest(http.MethodGet, "https://example.com/api", nil)
	r.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; WOW64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/58.0.3029.110 Safari/537.36")
	r.Header.Set("Accept", "application/json, text/javascript, */*; q=0.01")
	r.Header.Set("Accept-Language", "zh-CN,zh;q=0.8")
	r.Header.Set("Accept-Encoding", "gzip, deflate, br")
	r.Header.Set("X-Requested-With", "XMLHttpRequest")
	in := Input{Request: r, JA4: "t12d190900_d34a8e72043a_b39be8c56a14"}

	v := Extract128(in)
	if v[DimCrossLayerTLSTCPMismatch] != 1 {
		t.Fatalf("expected the TLS mismatch dimension to fire")
	}
	if label, conf := NewTypeClassifier().PredictLabel(v); label != TypeHumanBrowser {
		t.Fatalf("PredictLabel() = %s (%.3f), want %s", label, conf, TypeHumanBrowser)
	}

	in.Signals = []string{"canvas_noise", "proto_tamper"}
	if label, conf := NewTypeClassifier().PredictLabel(Extract128(in)); label != TypeAntiDetect {
		t.Fatalf("with anti-fingerprint signals PredictLabel() = %s (%.3f), want %s", label, conf, TypeAntiDetect)
	}
}

func TestNormalizeSliceL2SubnormalValues(t *testing.T) {
	for _, x := range []float32{1e-38, 1e-40, math.SmallestNonzeroFloat32, math.MaxFloat32} {
		s := []float32{3 * (x / 4), 0, -x}
		want := math.Hypot(float64(s[0]), float64(s[2]))
		w0, w2 := float64(s[0])/want, float64(s[2])/want
		NormalizeSliceL2(s)
		if math.Abs(float64(s[0])-w0) > 1e-6 || s[1] != 0 || math.Abs(float64(s[2])-w2) > 1e-6 {
			t.Errorf("magnitude %g: got %v, want [%v 0 %v]", x, s, w0, w2)
		}
	}
}

func TestPartialObservationKeepsHTTPFeatures(t *testing.T) {
	const ua = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
	cases := []struct {
		name         string
		http         collect.HTTPMeta
		mismatch     float32
		completeness float32
	}{
		{"platform", collect.HTTPMeta{SecCHUAPlatform: `"Windows"`}, 1, 0.15},
		{"mobile", collect.HTTPMeta{SecCHUAMobile: "?0"}, 0, 0.15},
		{"requested with", collect.HTTPMeta{XRequestedWith: "XMLHttpRequest"}, 0, 0.15},
		{"upgrade", collect.HTTPMeta{UpgradeInsecureRequests: true}, 0, 0.30},
		{"header order", collect.HTTPMeta{HeaderOrder: []string{"Host", "User-Agent"}}, 0, 0.15},
	}
	for _, c := range cases {
		v := Extract64(Input{Observation: collect.RequestObservation{HTTP: c.http, UA: collect.ParseUA(ua)}})
		if v[DimHTTPProtoVersion] != 0.5 ||
			v[DimCrossLayerHeaderMismatch] != c.mismatch ||
			math.Abs(float64(v[DimHeaderBrowserCompleteness]-c.completeness)) > 1e-6 {
			t.Errorf("%s: proto=%v mismatch=%v completeness=%v", c.name,
				v[DimHTTPProtoVersion], v[DimCrossLayerHeaderMismatch], v[DimHeaderBrowserCompleteness])
		}
	}
}

func TestHeaderOrderObservationKeepsRequestFeatures(t *testing.T) {
	r := makeChromeRequest()
	order := []string{"Host", "User-Agent", "Accept"}
	want := Extract64(Input{Request: r, HeaderOrder: order})
	got := Extract64(Input{Request: r, Observation: collect.ObserveRequest(nil, collect.WithHeaderOrder(order))})
	if got != want {
		t.Fatalf("header order in the observation changed request features:\ngot:  %v\nwant: %v", got, want)
	}
}

// Saved classifiers depend on the meaning of EVec128 v1, so new features must not shift it.
func TestOptionalFeaturesKeepVectorLayout(t *testing.T) {
	full := makeFullBrowserFeatures()
	without := maps.Clone(full)
	for code := range fingerprint.Optional {
		if full[code] == "" {
			t.Fatalf("test features lack %q", code)
		}
		delete(without, code)
	}
	a, b := Extract128(Input{Features: full}), Extract128(Input{Features: without})
	if a != b {
		t.Error("optional features changed the vector")
	}
	if Extract128(Input{Features: fingerprint.Features{"sv": "0123456789abcdef"}}) != Extract128(Input{}) {
		t.Error("an optional feature alone created a browser context")
	}
	in := Input{Signals: []string{"canvas_noise"}}
	want := Extract128(in)
	in.Features = fingerprint.Features{"sv": "0123456789abcdef"}
	if Extract128(in) != want {
		t.Error("an optional feature changed the vector of a visitor with a signal")
	}
	if a[DimFPCoverageRatio] != 1 {
		t.Errorf("coverage = %v", a[DimFPCoverageRatio])
	}
}

func TestEngineAndInputSignals(t *testing.T) {
	v := Extract128(Input{Signals: []string{"engine_mismatch", "robotic_input"}})
	if v[DimAntiFPEnvMismatch] != 1 || v[DimAntiFPWebDriver] != 0 {
		t.Errorf("env_mismatch = %v, webdriver = %v", v[DimAntiFPEnvMismatch], v[DimAntiFPWebDriver])
	}
}

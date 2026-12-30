package collect

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	"github.com/yaklang/opentivec/fingerprint"
)

func TestObserveRequestAndJSONRoundTrip(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "https://example.com/app", nil)
	req.Proto = "HTTP/2.0"
	req.ProtoMajor = 2
	req.ProtoMinor = 0
	req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36")
	req.Header.Set("Accept", "text/html")
	req.Header.Set("Accept-Language", "en-US,en;q=0.9")
	req.Header.Set("Accept-Encoding", "gzip, deflate, br")
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	req.Header.Set("Sec-Ch-Ua", `"Chromium";v="131"`)
	req.Header.Set("Sec-Ch-Ua-Platform", `"Windows"`)
	req.Header.Set("Cookie", "sid=1")

	obs := ObserveRequest(req,
		WithJA4("t13d1516h2_8daaf6152771_e5627efa2ab1"),
		WithHeaderOrder([]string{"User-Agent", "Accept", "Accept-Language"}),
		WithTCP(&TCPMeta{TTL: 120, WindowSize: 64240, Options: []string{"mss", "nop", "ws", "nop", "nop", "sack"}}),
	)
	if obs.IsEmpty() {
		t.Fatal("expected non-empty RequestObservation")
	}
	if !obs.UA.BrowserChrome || !obs.UA.OSWindows || obs.UA.BrowserFamily != "chrome" || obs.UA.BrowserMajor != 131 {
		t.Fatalf("unexpected UA traits: %+v", obs.UA)
	}
	if obs.HeaderMismatch || obs.TLSMismatch {
		t.Fatalf("expected zero mismatches on consistent Chrome request, got header=%v tls=%v", obs.HeaderMismatchReason, obs.TLSMismatchReason)
	}
	if ComputeJA4H(req) != ComputeJA4HFromMeta(obs.HTTP) {
		t.Fatalf("ComputeJA4H mismatch: %q vs %q", ComputeJA4H(req), ComputeJA4HFromMeta(obs.HTTP))
	}

	raw, err := json.Marshal(obs)
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}
	var decoded RequestObservation
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatalf("json.Unmarshal: %v", err)
	}
	if decoded.JA4 != obs.JA4 || decoded.UA.BrowserFamily != obs.UA.BrowserFamily || decoded.TCP == nil || decoded.TCP.TTL != 120 {
		t.Fatalf("round-trip observation mismatch: %+v", decoded)
	}
}

func TestRequestObservationIsEmpty(t *testing.T) {
	for _, obs := range []RequestObservation{
		{},
		{TCP: &TCPMeta{}},
		{HTTP: HTTPMeta{HeaderNames: []string{}, HeaderOrder: []string{}}},
		{HTTP: HTTPMeta{ProtoMinor: 1}}, // meaningless without the major version
	} {
		if !obs.IsEmpty() {
			t.Errorf("expected empty: %+v", obs)
		}
	}
	for _, obs := range []RequestObservation{{HeaderMismatch: true}, {TLSMismatch: true}} {
		if obs.IsEmpty() {
			t.Errorf("expected non-empty: %+v", obs)
		}
	}

	typ := reflect.TypeFor[HTTPMeta]()
	for i := range typ.NumField() {
		name := typ.Field(i).Name
		if name == "ProtoMinor" {
			continue
		}
		var obs RequestObservation
		switch f := reflect.ValueOf(&obs.HTTP).Elem().Field(i); f.Kind() {
		case reflect.String:
			f.SetString("x")
		case reflect.Int:
			f.SetInt(1)
		case reflect.Bool:
			f.SetBool(true)
		case reflect.Slice:
			f.Set(reflect.ValueOf([]string{"x"}))
		default:
			t.Fatalf("unhandled kind %s of HTTPMeta.%s", f.Kind(), name)
		}
		if obs.IsEmpty() {
			t.Errorf("observation with only HTTP.%s reported as empty", name)
		}
	}
}

func TestObserveRequestDetectsMismatches(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "https://example.com/", nil)
	req.Header.Set("User-Agent", "Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0")
	req.Header.Set("Sec-CH-UA", `"Chromium";v="131"`)

	obs := ObserveRequest(req, WithJA4("t13d151600_8daaf6152771_e5627efa2ab1"))
	if !obs.HeaderMismatch || obs.HeaderMismatchReason != "sec_ch_ua_for_non_chromium" {
		t.Fatalf("expected header mismatch, got %v/%q", obs.HeaderMismatch, obs.HeaderMismatchReason)
	}
	if !obs.TLSMismatch || obs.TLSMismatchReason != "missing_alpn_for_browser_ua" {
		t.Fatalf("expected tls mismatch, got %v/%q", obs.TLSMismatch, obs.TLSMismatchReason)
	}
}

func TestParseReportStandalone(t *testing.T) {
	prof := fingerprint.DefaultBrowserProfile().WithFeatures(map[string]int{"xp": 3})

	// 1. Valid finger report
	reqFinger := httptest.NewRequest(http.MethodPost, "https://example.com/otv/report",
		strings.NewReader(`{"type":"finger","data":{"f":"gl:a1b2c3d4,xp:11223344,bad:99999999","restore":"tok-restore"}}`))
	reqFinger.Header.Set("Content-Type", "application/json; charset=utf-8")
	rep, code, err := ParseReport(reqFinger, prof, "example.com", nil)
	if err != nil || code != http.StatusOK {
		t.Fatalf("ParseReport finger: code=%d err=%v", code, err)
	}
	if rep.Type != ReportTypeFinger || rep.RestoreToken != "tok-restore" || len(rep.Features) != 2 || rep.Features["xp"] == "" {
		t.Fatalf("unexpected parsed finger report: %+v", rep)
	}

	// 2. Valid abnormal report
	reqAbn := httptest.NewRequest(http.MethodPost, "https://example.com/otv/report",
		strings.NewReader(`{"type":"abnormal","data":{"action":"canvas_noise","src":"2d"}}`))
	reqAbn.Header.Set("Content-Type", "application/json")
	repAbn, code, err := ParseReport(reqAbn, prof, "example.com", nil)
	if err != nil || code != http.StatusNoContent || repAbn.Action != "canvas_noise" || repAbn.Detail["src"] != "2d" {
		t.Fatalf("ParseReport abnormal: code=%d err=%v rep=%+v", code, err, repAbn)
	}

	// 3. Error statuses: 405, 415, 413, 400
	if _, c, _ := ParseReport(httptest.NewRequest(http.MethodGet, "https://example.com/otv/report", nil), prof, "s", nil); c != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405, got %d", c)
	}
	r415 := httptest.NewRequest(http.MethodPost, "https://example.com/otv/report", strings.NewReader("{}"))
	r415.Header.Set("Content-Type", "text/plain")
	if _, c, _ := ParseReport(r415, prof, "s", nil); c != http.StatusUnsupportedMediaType {
		t.Fatalf("expected 415, got %d", c)
	}
	r413 := httptest.NewRequest(http.MethodPost, "https://example.com/otv/report", bytes.NewReader(bytes.Repeat([]byte("a"), MaxReportBytes+10)))
	r413.Header.Set("Content-Type", "application/json")
	if _, c, _ := ParseReport(r413, prof, "s", nil); c != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413, got %d", c)
	}
	r400 := httptest.NewRequest(http.MethodPost, "https://example.com/otv/report", strings.NewReader(`{"type":"abnormal","action":"disallowed"}`))
	r400.Header.Set("Content-Type", "application/json")
	if _, c, _ := ParseReport(r400, prof, "s", nil); c != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d", c)
	}
	rNil, err := http.NewRequest(http.MethodPost, "https://example.com/otv/report", nil)
	if err != nil {
		t.Fatal(err)
	}
	rNil.Header.Set("Content-Type", "application/json")
	if _, c, err := ParseReport(rNil, prof, "s", nil); c != http.StatusBadRequest || err == nil {
		t.Fatalf("nil body: expected 400 and an error, got %d, err=%v", c, err)
	}
}

func TestParseWebRTCReport(t *testing.T) {
	parse := func(address string) (Report, int, error) {
		body := strings.NewReader(`{"type":"webrtc","data":{"address":"` + address + `"}}`)
		r := httptest.NewRequest(http.MethodPost, "https://example.com/otv/report", body)
		r.Header.Set("Content-Type", "application/json")
		return ParseReport(r, nil, "s", nil)
	}
	if rep, code, err := parse("::ffff:198.51.100.7"); err != nil || code != http.StatusNoContent || rep.Type != ReportTypeWebRTC || rep.Address != "198.51.100.7" {
		t.Fatalf("rep=%+v code=%d err=%v", rep, code, err)
	}
	if rep, _, err := parse(`198.51.100.7","f":"sc:0a1b2c3d,zz:0a1b2c3d`); err != nil || len(rep.Features) != 1 || rep.Features["sc"] == "" {
		t.Fatalf("features: rep=%+v err=%v", rep, err)
	}
	for _, address := range []string{"", "abc.local", "fe80::1%eth0", "198.51.100.7:80"} {
		if _, code, err := parse(address); err == nil || code != http.StatusBadRequest {
			t.Errorf("%q: code=%d err=%v", address, code, err)
		}
	}

	reqProof := httptest.NewRequest(http.MethodPost, "https://example.com/otv/report",
		strings.NewReader(`{"type":"webrtc","data":{"proof":"abc123","f":"sc:0a1b2c3d"}}`))
	reqProof.Header.Set("Content-Type", "application/json")
	if rep, code, err := ParseReport(reqProof, nil, "s", nil); err != nil || code != http.StatusNoContent || rep.Proof != "abc123" || rep.Address != "" || len(rep.Features) != 1 {
		t.Fatalf("proof report: rep=%+v code=%d err=%v", rep, code, err)
	}
	reqLong := httptest.NewRequest(http.MethodPost, "https://example.com/otv/report",
		strings.NewReader(`{"type":"webrtc","data":{"proof":"`+strings.Repeat("a", 129)+`"}}`))
	reqLong.Header.Set("Content-Type", "application/json")
	if _, code, err := ParseReport(reqLong, nil, "s", nil); err == nil || code != http.StatusBadRequest {
		t.Fatalf("overlong proof: code=%d err=%v", code, err)
	}
}

func TestParseReportChallengeAndEmbeddedSignals(t *testing.T) {
	// 1. Challenge request
	reqCh := httptest.NewRequest(http.MethodPost, "https://example.com/otv/report",
		strings.NewReader(`{"type":"challenge"}`))
	reqCh.Header.Set("Content-Type", "application/json")
	repCh, code, err := ParseReport(reqCh, nil, "example.com", nil)
	if err != nil || code != http.StatusOK || repCh.Type != ReportTypeChallenge {
		t.Fatalf("challenge parse: rep=%+v code=%d err=%v", repCh, code, err)
	}

	// 2. Finger report with challenge, nonce, and embedded signals (string + object)
	body := `{"type":"finger","data":{"f":"gl:a1b2c3d4","c":"tok-1","n":"1a"},"signals":["webdriver",{"action":"engine_mismatch","claim":"firefox","engine":"v8"}]}`
	reqF := httptest.NewRequest(http.MethodPost, "https://example.com/otv/report", strings.NewReader(body))
	reqF.Header.Set("Content-Type", "application/json")
	repF, code, err := ParseReport(reqF, nil, "example.com", nil)
	if err != nil || code != http.StatusOK {
		t.Fatalf("finger embedded signals: code=%d err=%v", code, err)
	}
	if repF.Challenge != "tok-1" || repF.Nonce != "1a" || len(repF.Signals) != 2 {
		t.Fatalf("unexpected finger report: %+v", repF)
	}
	if repF.Signals[0].Action != "webdriver" || repF.Signals[1].Action != "engine_mismatch" || repF.Signals[1].Detail["claim"] != "firefox" {
		t.Fatalf("unexpected embedded signals: %+v", repF.Signals)
	}

	// 3. Disallowed embedded signal -> 400
	reqBad := httptest.NewRequest(http.MethodPost, "https://example.com/otv/report",
		strings.NewReader(`{"type":"finger","data":{"f":"gl:a1b2c3d4"},"signals":["evil_signal"]}`))
	reqBad.Header.Set("Content-Type", "application/json")
	if _, code, err := ParseReport(reqBad, nil, "example.com", nil); err == nil || code != http.StatusBadRequest {
		t.Fatalf("disallowed embedded signal: code=%d err=%v", code, err)
	}
}

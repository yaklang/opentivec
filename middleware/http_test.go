package middleware

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/yaklang/opentivec"
	"github.com/yaklang/opentivec/collect"
	"github.com/yaklang/opentivec/collect/web"
	"github.com/yaklang/opentivec/fingerprint"
	"github.com/yaklang/opentivec/store/memory"
)

type testStore struct {
	hits         []opentivec.Hit
	storedFPs    int
	churn        int
	busyEgress   bool
	recoverMatch opentivec.RecoverMatch
	flagged      bool
	twin         bool
	fpErr        error
	lookupErr    error
	inheritErr   error
}

func (s *testStore) PutBan(_ context.Context, _ opentivec.Ban, _ []opentivec.Identifier, _ time.Time) (string, error) {
	return "ent-1", nil
}
func (s *testStore) LookupBans(_ context.Context, _, _ string, _ []opentivec.Identifier, _ time.Time) ([]opentivec.Hit, int64, error) {
	return s.hits, 0, s.lookupErr
}
func (s *testStore) Flagged(_ context.Context, _, _ string, _ opentivec.Identifier, _ time.Time) (bool, error) {
	return s.flagged, nil
}
func (s *testStore) InheritBan(_ context.Context, _, _ string, _, _ opentivec.Identifier, _ time.Time) error {
	return s.inheritErr
}
func (s *testStore) LiftEntity(_ context.Context, _, _ string, _ time.Time) error { return nil }
func (s *testStore) ListBans(_ context.Context, _ string, _ time.Time) ([]opentivec.BanRecord, error) {
	return nil, nil
}
func (s *testStore) Link(_ context.Context, _ string, _, _ opentivec.Identifier, _ time.Duration, _ bool, _ time.Time) error {
	return nil
}
func (s *testStore) Linked(_ context.Context, _ string, _ []opentivec.Identifier, _ map[string][]string, _ time.Time) ([]opentivec.Identifier, error) {
	return nil, nil
}
func (s *testStore) StoreFingerprint(_ context.Context, _, _, _, _ string, _ fingerprint.Features, _ string, _ fingerprint.Matcher, _ time.Time) (int, error) {
	s.storedFPs++
	return s.churn, s.fpErr
}
func (s *testStore) RecoverFingerprint(_ context.Context, _ string, _ fingerprint.Features, _ string, _ []string, _ fingerprint.Matcher, _ time.Time) (opentivec.RecoverMatch, error) {
	return s.recoverMatch, nil
}
func (s *testStore) MarkRecovered(_ context.Context, _, _, _ string, _, _ time.Time) error {
	return nil
}
func (s *testStore) CheckTwin(_ context.Context, _, _, _ string, _, _ time.Time) (bool, error) {
	return s.twin, nil
}
func (s *testStore) RecordEgressDevice(_ context.Context, _, _, _ string, _ time.Duration, _ int, _ time.Time) (bool, error) {
	return s.busyEgress, nil
}
func (s *testStore) IsBusyEgress(_ context.Context, _, _ string, _ time.Time) (bool, error) {
	return s.busyEgress, nil
}

func TestMiddlewareAllowAndBlock(t *testing.T) {
	st := &testStore{}
	eng, err := opentivec.NewEngine(opentivec.Config{
		Secret: "secret",
		Store:  st,
	})
	if err != nil {
		t.Fatal(err)
	}
	h := New(eng)

	var gotDecision opentivec.Decision
	var hasDecision bool
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotDecision, hasDecision = DecisionFromContext(r.Context())
		w.WriteHeader(http.StatusOK)
	})

	// Allowed request
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "http://example.com/hello", nil)
	h.Middleware(next).ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !hasDecision || !gotDecision.Allowed {
		t.Fatalf("expected 200 with Allowed decision, got code=%d has=%v dec=%+v", rec.Code, hasDecision, gotDecision)
	}

	// Blocked request (default 403 JSON)
	st.hits = []opentivec.Hit{{Entity: "ent-1", Source: "waf", Left: time.Hour, MatchedKind: opentivec.KindIP}}
	recBlocked := httptest.NewRecorder()
	h.Middleware(next).ServeHTTP(recBlocked, req)
	if recBlocked.Code != http.StatusForbidden {
		t.Fatalf("expected 403, got %d", recBlocked.Code)
	}
	if !strings.Contains(recBlocked.Header().Get("Content-Type"), "application/json") {
		t.Fatalf("expected JSON content-type, got %q", recBlocked.Header().Get("Content-Type"))
	}

	// Custom OnBlock
	h.OnBlock = func(w http.ResponseWriter, _ *http.Request, d opentivec.Decision) {
		w.Header().Set("X-Entity", d.Hits[0].Entity)
		w.WriteHeader(http.StatusTooManyRequests)
	}
	recCustom := httptest.NewRecorder()
	h.Middleware(next).ServeHTTP(recCustom, req)
	if recCustom.Code != http.StatusTooManyRequests || recCustom.Header().Get("X-Entity") != "ent-1" {
		t.Fatalf("custom OnBlock failed: code=%d entity=%q", recCustom.Code, recCustom.Header().Get("X-Entity"))
	}
}

func TestMiddlewareExemptsOnlyCollectorRoutes(t *testing.T) {
	eng, err := opentivec.NewEngine(opentivec.Config{
		Secret: "secret",
		Store:  &testStore{hits: []opentivec.Hit{{Entity: "ent-1", Left: time.Hour, MatchedKind: opentivec.KindIP}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	h := New(eng)
	h.ScriptPath = "/otv/my collector.js"
	mux := http.NewServeMux()
	mux.HandleFunc("GET /otv/my%20collector.js", h.ScriptHandler())
	mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNotFound) })
	srv := h.Middleware(mux)

	for path, want := range map[string]int{
		"/":                        http.StatusForbidden,
		"/otv/my%20collector.js":   http.StatusOK,
		"/otv/m%79%20collector.js": http.StatusOK,
		"/otv%2Fmy%20collector.js": http.StatusForbidden,
		"/otv%2Freport":            http.StatusForbidden,
	} {
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://example.com"+path, nil))
		if rec.Code != want {
			t.Errorf("GET %s = %d, want %d", path, rec.Code, want)
		}
	}
}

func TestMountedCustomPathsAreExempt(t *testing.T) {
	eng, err := opentivec.NewEngine(opentivec.Config{
		Secret: "secret",
		Store:  &testStore{hits: []opentivec.Hit{{Entity: "ent-1", Left: time.Hour, MatchedKind: opentivec.KindIP}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ script, report string }{
		{"/otv/my collector.js", "/otv/my report"},
		{"/otv/my%20collector.js", "/otv/my%20report"},
	} {
		h := New(eng)
		h.ScriptPath, h.ReportPath = tc.script, tc.report
		mux := http.NewServeMux()
		h.Mount(mux)
		mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNotFound) })
		srv := h.Middleware(mux)

		for path, want := range map[string]int{
			"/otv/my%20collector.js":   http.StatusOK,
			"/otv/m%79%20collector.js": http.StatusOK,
			"/otv/my%20report":         http.StatusMethodNotAllowed,
			"/otv%2Fmy%20collector.js": http.StatusForbidden,
			"/otv/my%2520collector.js": http.StatusForbidden,
		} {
			rec := httptest.NewRecorder()
			srv.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://example.com"+path, nil))
			if rec.Code != want {
				t.Errorf("ScriptPath %q: GET %s = %d, want %d", tc.script, path, rec.Code, want)
			}
		}
	}
}

func TestMalformedEscapeInCustomPathIsNotExempt(t *testing.T) {
	eng, err := opentivec.NewEngine(opentivec.Config{
		Secret: "secret",
		Store:  &testStore{hits: []opentivec.Hit{{Entity: "ent-1", Left: time.Hour, MatchedKind: opentivec.KindIP}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	h := New(eng)
	h.ScriptPath, h.ReportPath = "/otv/my 100% collector.js", "/otv/my 100% report"
	mux := http.NewServeMux()
	h.Mount(mux)
	mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNotFound) })
	srv := h.Middleware(mux)

	// ServeMux keeps a segment with a malformed escape verbatim, including the escaped blanks.
	for path, want := range map[string]int{
		"/otv/my%20100%25%20collector.js":     http.StatusForbidden,
		"/otv/my%20100%25%20report":           http.StatusForbidden,
		"/otv/my%2520100%25%2520collector.js": http.StatusOK,
		"/otv/my%2520100%25%2520report":       http.StatusMethodNotAllowed,
	} {
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://example.com"+path, nil))
		if rec.Code != want {
			t.Errorf("GET %s = %d, want %d", path, rec.Code, want)
		}
	}
}

func TestMiddlewareEvaluationError(t *testing.T) {
	storeErr := errors.New("store down")
	for _, tc := range []struct {
		name       string
		failClosed bool
		lookupErr  error
		wantCode   int
		wantErrs   int
	}{
		{"default allows", false, storeErr, http.StatusOK, 1},
		{"fail closed rejects", true, storeErr, http.StatusServiceUnavailable, 1},
		{"fail closed allows healthy store", true, nil, http.StatusOK, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			eng, err := opentivec.NewEngine(opentivec.Config{Secret: "secret", Store: &testStore{lookupErr: tc.lookupErr}})
			if err != nil {
				t.Fatal(err)
			}
			h := New(eng)
			h.FailClosed = tc.failClosed
			h.OnBlock = func(http.ResponseWriter, *http.Request, opentivec.Decision) {
				t.Error("OnBlock called without a ban decision")
			}
			var errs []error
			h.OnError = func(_ *http.Request, err error) { errs = append(errs, err) }
			nextCalled := false
			next := http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
				nextCalled = true
				if d, ok := DecisionFromContext(r.Context()); !ok || !d.Allowed {
					t.Errorf("unexpected decision: ok=%t %+v", ok, d)
				}
			})

			rec := httptest.NewRecorder()
			h.Middleware(next).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://example.com/", nil))
			if rec.Code != tc.wantCode || nextCalled != (tc.wantCode == http.StatusOK) {
				t.Errorf("code=%d nextCalled=%t, want code %d", rec.Code, nextCalled, tc.wantCode)
			}
			if len(errs) != tc.wantErrs || (tc.wantErrs > 0 && !errors.Is(errs[0], storeErr)) {
				t.Errorf("OnError received %v, want %d errors", errs, tc.wantErrs)
			}
		})
	}
}

func TestScriptHandler(t *testing.T) {
	eng, err := opentivec.NewEngine(opentivec.Config{
		Secret: "secret",
		Store:  &testStore{},
	})
	if err != nil {
		t.Fatal(err)
	}
	h := New(eng)
	h.ReportPath = "/custom/report"

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "http://example.com/otv/collector.js", nil)
	h.ScriptHandler().ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec.Code)
	}
	if rec.Header().Get("Cache-Control") != "public, max-age=300" {
		t.Fatalf("unexpected Cache-Control: %q", rec.Header().Get("Cache-Control"))
	}
	if rec.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("unexpected X-Content-Type-Options: %q", rec.Header().Get("X-Content-Type-Options"))
	}
	if strings.Contains(rec.Body.String(), web.ReportEndpointPlaceholder) {
		t.Fatal("placeholder was not replaced in collector.js")
	}

	// Method not allowed
	recPost := httptest.NewRecorder()
	h.ScriptHandler().ServeHTTP(recPost, httptest.NewRequest(http.MethodPost, "http://example.com/otv/collector.js", nil))
	if recPost.Code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405, got %d", recPost.Code)
	}
}

func TestScriptHandlerEscapesBlanksInReportPath(t *testing.T) {
	for path, want := range map[string]string{
		"/otv/my\treport":  `"/otv/my%09report"`,
		"/otv/my report":   `"/otv/my%20report"`,
		"/otv/my%20report": `"/otv/my%20report"`,
	} {
		h := &Handler{ReportPath: path}
		rec := httptest.NewRecorder()
		h.ScriptHandler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://example.com/otv/collector.js", nil))
		if !strings.Contains(rec.Body.String(), want) {
			t.Errorf("ReportPath %q: collector.js does not contain %s", path, want)
		}
	}
}

func TestReportHandlerFingerAndAbnormal(t *testing.T) {
	st := &testStore{}
	var signals []opentivec.Signal
	eng, err := opentivec.NewEngine(opentivec.Config{
		Secret: "secret",
		Store:  st,
		SignalHandler: func(_ context.Context, _ *http.Request, sig opentivec.Signal) {
			signals = append(signals, sig)
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	h := New(eng)
	handler := h.ReportHandler()

	// 1. Finger report -> issues device cookie & returns {"d": token}
	body := `{"type":"finger","data":{"f":"gl:a1b2c3d4,gp:11223344","restore":""}}`
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "http://example.com/otv/report", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json; charset=utf-8")
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec.Code)
	}
	var resp map[string]string
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("invalid json response: %v", err)
	}
	if resp["d"] == "" {
		t.Fatal("expected non-empty token in response")
	}
	if len(rec.Result().Cookies()) != 1 {
		t.Fatalf("expected device cookie to be set, got %d", len(rec.Result().Cookies()))
	}
	if st.storedFPs != 1 {
		t.Fatalf("expected fingerprint to be stored, got %d", st.storedFPs)
	}

	// 2. LocalCopyEnabled=false returns empty "d"
	disabled := false
	engNoCopy, _ := opentivec.NewEngine(opentivec.Config{
		Secret:           "secret",
		Store:            st,
		LocalCopyEnabled: &disabled,
	})
	recNoCopy := httptest.NewRecorder()
	reqNoCopy := httptest.NewRequest(http.MethodPost, "http://example.com/otv/report", strings.NewReader(`{"type":"finger","f":"gl:a1b2c3d4"}`))
	reqNoCopy.Header.Set("Content-Type", "application/json")
	New(engNoCopy).ReportHandler().ServeHTTP(recNoCopy, reqNoCopy)
	var respNoCopy map[string]string
	_ = json.Unmarshal(recNoCopy.Body.Bytes(), &respNoCopy)
	if respNoCopy["d"] != "" {
		t.Fatalf("expected empty d when LocalCopyEnabled=false, got %q", respNoCopy["d"])
	}

	// 3. Abnormal report -> 204 & dispatches signal
	recAbn := httptest.NewRecorder()
	reqAbn := httptest.NewRequest(http.MethodPost, "http://example.com/otv/report", strings.NewReader(`{"type":"abnormal","data":{"action":"canvas_noise","hint":"2d"}}`))
	reqAbn.Header.Set("Content-Type", "application/json")
	handler.ServeHTTP(recAbn, reqAbn)
	if recAbn.Code != http.StatusNoContent {
		t.Fatalf("expected 204, got %d", recAbn.Code)
	}
	if len(signals) != 1 || signals[0].Name != opentivec.SignalCanvasNoise || signals[0].Detail["hint"] != "2d" {
		t.Fatalf("unexpected signals: %+v", signals)
	}

	// 4. Disallowed abnormal action -> 400
	recBadAction := httptest.NewRecorder()
	reqBadAction := httptest.NewRequest(http.MethodPost, "http://example.com/otv/report", strings.NewReader(`{"type":"abnormal","action":"not_allowed"}`))
	reqBadAction.Header.Set("Content-Type", "application/json")
	handler.ServeHTTP(recBadAction, reqBadAction)
	if recBadAction.Code != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d", recBadAction.Code)
	}

	// 5. Validation errors: wrong method, wrong content-type, oversized body
	recMethod := httptest.NewRecorder()
	handler.ServeHTTP(recMethod, httptest.NewRequest(http.MethodGet, "http://example.com/otv/report", nil))
	if recMethod.Code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405, got %d", recMethod.Code)
	}

	recCT := httptest.NewRecorder()
	reqCT := httptest.NewRequest(http.MethodPost, "http://example.com/otv/report", strings.NewReader(`{}`))
	reqCT.Header.Set("Content-Type", "text/plain")
	handler.ServeHTTP(recCT, reqCT)
	if recCT.Code != http.StatusUnsupportedMediaType {
		t.Fatalf("expected 415, got %d", recCT.Code)
	}

	recBig := httptest.NewRecorder()
	reqBig := httptest.NewRequest(http.MethodPost, "http://example.com/otv/report", bytes.NewReader(bytes.Repeat([]byte("a"), maxReportBytes+10)))
	reqBig.Header.Set("Content-Type", "application/json")
	handler.ServeHTTP(recBig, reqBig)
	if recBig.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413, got %d", recBig.Code)
	}
}

func TestReportHandlerFailsWhenFingerprintStoreFails(t *testing.T) {
	st := &testStore{fpErr: errors.New("store down")}
	var signals []opentivec.Signal
	eng, err := opentivec.NewEngine(opentivec.Config{
		Secret: "secret",
		Store:  st,
		SignalHandler: func(_ context.Context, _ *http.Request, s opentivec.Signal) {
			signals = append(signals, s)
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	body := `{"type":"finger","data":{"f":"gl:a1b2c3d4,gp:11223344","restore":""},"signals":["webdriver"]}`
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "http://example.com/otv/report", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json; charset=utf-8")
	New(eng).ReportHandler().ServeHTTP(rec, req)

	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("status = %d, want 500 when fingerprint storage fails", rec.Code)
	}
	if strings.Contains(rec.Body.String(), `"d"`) {
		t.Fatalf("failed report leaked a token body: %q", rec.Body.String())
	}
	if len(signals) != 1 || signals[0].Name != opentivec.SignalWebDriver {
		t.Fatalf("bundled signals dropped on StoreFingerprint error: %+v", signals)
	}
}

func TestReportHandlerOmitsTokenWhenNoneIssued(t *testing.T) {
	report := func(st *testStore, localCopy bool, restore string) (map[string]string, []*http.Cookie) {
		t.Helper()
		eng, err := opentivec.NewEngine(opentivec.Config{Secret: "secret", Store: st, LocalCopyEnabled: &localCopy})
		if err != nil {
			t.Fatal(err)
		}
		body := `{"type":"finger","data":{"f":"gl:a1b2c3d4,gp:11223344","restore":"` + restore + `"}}`
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "http://example.com/otv/report", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		New(eng).ReportHandler().ServeHTTP(rec, req)
		var resp map[string]string
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil || rec.Code != http.StatusOK {
			t.Fatalf("status = %d, body = %q, err = %v", rec.Code, rec.Body.String(), err)
		}
		return resp, rec.Result().Cookies()
	}

	issued, _ := report(&testStore{}, true, "")
	failing := &testStore{twin: true, inheritErr: errors.New("store down")}
	resp, cookies := report(failing, true, issued["d"])
	if _, ok := resp["d"]; ok || len(cookies) != 0 {
		t.Errorf("no token issued: response = %v, cookies = %v, want neither", resp, cookies)
	}
	resp, _ = report(failing, false, issued["d"])
	if d, ok := resp["d"]; !ok || d != "" {
		t.Errorf("local copies disabled: response = %v, want an empty d", resp)
	}
}

func TestSTUNServerAndWebRTCReport(t *testing.T) {
	var signals []string
	eng, err := opentivec.NewEngine(opentivec.Config{
		Secret: "secret", Store: &testStore{},
		ClientIPResolver: func(*http.Request) string { return "203.0.113.10" },
		SignalHandler:    func(_ context.Context, _ *http.Request, s opentivec.Signal) { signals = append(signals, s.Name) },
	})
	if err != nil {
		t.Fatal(err)
	}
	script := func(h *Handler) string {
		w := httptest.NewRecorder()
		h.ScriptHandler()(w, httptest.NewRequest(http.MethodGet, DefaultScriptPath, nil))
		return w.Body.String()
	}
	h := New(eng)
	if strings.Contains(script(h), web.STUNServerPlaceholder) {
		t.Error("placeholder left in the script")
	}
	h.STUNServer = `x";alert(1)//`
	if strings.Contains(script(h), h.STUNServer) {
		t.Error("STUNServer is not escaped")
	}

	r := httptest.NewRequest(http.MethodPost, DefaultReportPath, strings.NewReader(`{"type":"webrtc","data":{"address":"198.51.100.7"}}`))
	r.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	h.ReportHandler()(w, r)
	if w.Code != http.StatusNoContent || len(signals) != 1 || signals[0] != opentivec.SignalWebRTCMismatch {
		t.Errorf("code %d, signals %v", w.Code, signals)
	}
}

func TestReportHandlerLinksBrowsersOnOneMachine(t *testing.T) {
	var linked []string
	eng, err := opentivec.NewEngine(opentivec.Config{
		Secret: "secret", Store: memory.New(),
		SignalHandler: func(_ context.Context, _ *http.Request, s opentivec.Signal) {
			if s.Name == opentivec.SignalPossibleSameMachine {
				linked = append(linked, s.DeviceID, s.Detail["device_id"])
			}
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	const machine = "pf:00000001,tz:00000002,sc:00000003,pr:00000005"
	ids := []string{opentivec.NewDeviceID(), opentivec.NewDeviceID()}
	for i, vendor := range []string{"sr:0000000a", "sr:0000000b"} {
		r := httptest.NewRequest(http.MethodPost, DefaultReportPath, strings.NewReader(`{"type":"webrtc","data":{"address":"203.0.113.10","f":"`+machine+","+vendor+`"}}`))
		r.Header.Set("Content-Type", "application/json")
		r.AddCookie(&http.Cookie{Name: opentivec.DefaultDeviceCookieName, Value: opentivec.SealDeviceToken("secret", "example.com", ids[i], time.Now().Add(opentivec.DefaultDeviceLifetime))})
		w := httptest.NewRecorder()
		New(eng).ReportHandler()(w, r)
		if w.Code != http.StatusNoContent {
			t.Fatalf("code %d", w.Code)
		}
	}
	if len(linked) != 2 || linked[0] != ids[1] || linked[1] != ids[0] {
		t.Errorf("linked %v, ids %v", linked, ids)
	}
}

func TestReportHandlerSTUNVerifierRejectsUnverifiedAddresses(t *testing.T) {
	var signals []string
	eng, err := opentivec.NewEngine(opentivec.Config{
		Secret: "secret", Store: memory.New(),
		ClientIPResolver: func(*http.Request) string { return "203.0.113.10" },
		SignalHandler: func(_ context.Context, _ *http.Request, s opentivec.Signal) {
			signals = append(signals, s.Name)
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	h := New(eng)
	h.STUNServer = "example.com:3478"
	h.STUNVerifier = collect.NewSTUNVerifier("secret")

	// Finger response issues a one-time STUN challenge.
	fingerReq := httptest.NewRequest(http.MethodPost, "http://example.com"+DefaultReportPath,
		strings.NewReader(`{"type":"finger","data":{"f":"pf:00000001,tz:00000002,sc:00000003,pr:00000005,sr:0000000a"}}`))
	fingerReq.Header.Set("Content-Type", "application/json")
	fingerRec := httptest.NewRecorder()
	h.ReportHandler()(fingerRec, fingerReq)
	var fingerResp map[string]string
	if err := json.Unmarshal(fingerRec.Body.Bytes(), &fingerResp); err != nil || fingerResp["su"] == "" || fingerResp["sp"] == "" {
		t.Fatalf("finger resp = %v err=%v", fingerResp, err)
	}
	cookies := fingerRec.Result().Cookies()
	if len(cookies) == 0 {
		t.Fatal("missing device cookie")
	}

	// Self-reported address without a verified UDP proof must be ignored.
	spoofReq := httptest.NewRequest(http.MethodPost, "http://example.com"+DefaultReportPath,
		strings.NewReader(`{"type":"webrtc","data":{"address":"198.51.100.7","f":"pf:00000001,tz:00000002,sc:00000003,pr:00000005,sr:0000000a"}}`))
	spoofReq.Header.Set("Content-Type", "application/json")
	spoofReq.AddCookie(cookies[0])
	spoofRec := httptest.NewRecorder()
	h.ReportHandler()(spoofRec, spoofReq)
	if spoofRec.Code != http.StatusNoContent || len(signals) != 0 {
		t.Fatalf("unverified address accepted: code=%d signals=%v", spoofRec.Code, signals)
	}

	// Proof without completing UDP challenge also yields nothing.
	unprovenReq := httptest.NewRequest(http.MethodPost, "http://example.com"+DefaultReportPath,
		strings.NewReader(`{"type":"webrtc","data":{"proof":"`+fingerResp["su"]+`","address":"198.51.100.7"}}`))
	unprovenReq.Header.Set("Content-Type", "application/json")
	unprovenReq.AddCookie(cookies[0])
	unprovenRec := httptest.NewRecorder()
	h.ReportHandler()(unprovenRec, unprovenReq)
	if unprovenRec.Code != http.StatusNoContent || len(signals) != 0 {
		t.Fatalf("unproven challenge accepted: code=%d signals=%v", unprovenRec.Code, signals)
	}
}

func TestReportHandlerChallengeAndEmbeddedSignals(t *testing.T) {
	now := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	var signals []opentivec.Signal
	eng, err := opentivec.NewEngine(opentivec.Config{
		Secret: "secret",
		Store:  memory.New(),
		Now:    func() time.Time { return now },
		SignalHandler: func(_ context.Context, _ *http.Request, s opentivec.Signal) {
			signals = append(signals, s)
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	h := New(eng)
	h.ReportVerifier = collect.NewReportVerifier("secret", collect.ReportVerifierOptions{
		BaseDifficulty: 8,
		Now:            func() time.Time { return now },
	})

	// 1. ScriptHandler injects challenge flag "1" and leaves no placeholder.
	scriptRec := httptest.NewRecorder()
	h.ScriptHandler()(scriptRec, httptest.NewRequest(http.MethodGet, "http://example.com/otv/collector.js", nil))
	if strings.Contains(scriptRec.Body.String(), web.ChallengeModePlaceholder) {
		t.Fatal("challenge placeholder left in collector.js")
	}
	if !strings.Contains(scriptRec.Body.String(), `const CHALLENGE_PLACEHOLDER = "1"`) {
		t.Fatal("expected challenge mode to be enabled in served script")
	}

	// 2. Finger report without challenge gets 428 + fresh challenge (no cookie issued).
	rawF := "gl:a1b2c3d4,gp:11223344"
	noChReq := httptest.NewRequest(http.MethodPost, "http://example.com/otv/report",
		strings.NewReader(`{"type":"finger","data":{"f":"`+rawF+`"}}`))
	noChReq.Header.Set("Content-Type", "application/json")
	noChReq.Header.Set("User-Agent", "Mozilla/5.0 Chrome/131.0.0.0")
	noChRec := httptest.NewRecorder()
	h.ReportHandler()(noChRec, noChReq)
	if noChRec.Code != http.StatusPreconditionRequired || len(noChRec.Result().Cookies()) != 0 {
		t.Fatalf("missing challenge: code=%d cookies=%d", noChRec.Code, len(noChRec.Result().Cookies()))
	}
	var chResp struct {
		C string `json:"c"`
		D int    `json:"d"`
	}
	if err := json.Unmarshal(noChRec.Body.Bytes(), &chResp); err != nil || chResp.C == "" || chResp.D != 8 {
		t.Fatalf("unexpected 428 challenge body: %q err=%v", noChRec.Body.String(), err)
	}

	// 3. Explicit type:"challenge" endpoint issues a challenge too.
	chReq := httptest.NewRequest(http.MethodPost, "http://example.com/otv/report", strings.NewReader(`{"type":"challenge"}`))
	chReq.Header.Set("Content-Type", "application/json")
	chReq.Header.Set("User-Agent", "Mozilla/5.0 Chrome/131.0.0.0")
	chRec := httptest.NewRecorder()
	h.ReportHandler()(chRec, chReq)
	if chRec.Code != http.StatusOK || json.Unmarshal(chRec.Body.Bytes(), &chResp) != nil || chResp.C == "" {
		t.Fatalf("challenge endpoint failed: code=%d body=%q", chRec.Code, chRec.Body.String())
	}

	// 4. Solve PoW covering both rawF and embedded signals, then try stripping signals (must fail 403).
	embedded := []collect.ReportSignal{
		{Action: "webdriver"},
		{Action: "engine_mismatch", Detail: map[string]string{"claim": "firefox", "engine": "v8"}},
	}
	nonce := collect.SolveReportChallenge(chResp.C, rawF, collect.CanonicalSignals(embedded), chResp.D)

	strippedReq := httptest.NewRequest(http.MethodPost, "http://example.com/otv/report",
		strings.NewReader(`{"type":"finger","data":{"f":"`+rawF+`","c":"`+chResp.C+`","n":"`+nonce+`"}}`))
	strippedReq.Header.Set("Content-Type", "application/json")
	strippedReq.Header.Set("User-Agent", "Mozilla/5.0 Chrome/131.0.0.0")
	strippedRec := httptest.NewRecorder()
	h.ReportHandler()(strippedRec, strippedReq)
	if strippedRec.Code != http.StatusForbidden || len(strippedRec.Result().Cookies()) != 0 {
		t.Fatalf("stripped signals must fail PoW with 403: code=%d cookies=%d", strippedRec.Code, len(strippedRec.Result().Cookies()))
	}

	// 5. Submit unmodified finger + embedded signals -> 200, cookie issued, signals recorded on new credential.
	validBody := `{"type":"finger","data":{"f":"` + rawF + `","c":"` + chResp.C + `","n":"` + nonce + `"},"signals":["webdriver",{"action":"engine_mismatch","claim":"firefox","engine":"v8"}]}`
	validReq := httptest.NewRequest(http.MethodPost, "http://example.com/otv/report", strings.NewReader(validBody))
	validReq.Header.Set("Content-Type", "application/json")
	validReq.Header.Set("User-Agent", "Mozilla/5.0 Chrome/131.0.0.0")
	validRec := httptest.NewRecorder()
	h.ReportHandler()(validRec, validReq)
	if validRec.Code != http.StatusOK {
		t.Fatalf("valid challenged finger failed: code=%d body=%q", validRec.Code, validRec.Body.String())
	}
	cookies := validRec.Result().Cookies()
	if len(cookies) != 1 {
		t.Fatalf("expected 1 device cookie, got %d", len(cookies))
	}
	if len(signals) != 2 || signals[0].Name != opentivec.SignalWebDriver || signals[1].Name != opentivec.SignalEngineMismatch {
		t.Fatalf("embedded signals not dispatched: %+v", signals)
	}

	// Later Evaluate on the freshly issued credential sees the remembered signals and vetoes trust.
	now = now.Add(8 * time.Hour)
	evalReq := httptest.NewRequest(http.MethodGet, "http://example.com/app", nil)
	evalReq.AddCookie(cookies[0])
	dec, err := eng.Evaluate(httptest.NewRecorder(), evalReq)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(dec.Signals, opentivec.SignalWebDriver) || !slices.Contains(dec.Signals, opentivec.SignalEngineMismatch) {
		t.Fatalf("remembered embedded signals missing from Decision.Signals: %v", dec.Signals)
	}
	if dec.Trust.Level != opentivec.TrustNone {
		t.Fatalf("expected trust veto from embedded signal, got %+v", dec.Trust)
	}

	// 6. Replaying the same challenge/nonce must fail 403 and return a fresh retryable challenge.
	replayReq := httptest.NewRequest(http.MethodPost, "http://example.com/otv/report", strings.NewReader(validBody))
	replayReq.Header.Set("Content-Type", "application/json")
	replayReq.Header.Set("User-Agent", "Mozilla/5.0 Chrome/131.0.0.0")
	replayRec := httptest.NewRecorder()
	h.ReportHandler()(replayRec, replayReq)
	if replayRec.Code != http.StatusForbidden || len(replayRec.Result().Cookies()) != 0 {
		t.Fatalf("replayed challenge: code=%d cookies=%d, want 403 and 0 cookies", replayRec.Code, len(replayRec.Result().Cookies()))
	}
	var retryResp struct {
		Error string `json:"error"`
		C     string `json:"c"`
		D     int    `json:"d"`
	}
	if err := json.Unmarshal(replayRec.Body.Bytes(), &retryResp); err != nil || retryResp.C == "" || retryResp.C == chResp.C {
		t.Fatalf("expected fresh retryable challenge on 403: body=%q err=%v", replayRec.Body.String(), err)
	}

	// 7. Capacity exhaustion returns 503 without issuing a new challenge or cookie.
	hCap := New(eng)
	hCap.ReportVerifier = collect.NewReportVerifier("secret", collect.ReportVerifierOptions{
		BaseDifficulty:     8,
		MaxChallenges:      16,
		MaxChallengesPerIP: 1,
		Now:                func() time.Time { return now },
	})
	c1, d1 := hCap.ReportVerifier.Issue(collect.ReportContext{Owner: "example.com", ClientIP: "192.0.2.1", UserAgent: "Mozilla/5.0 Chrome/131.0.0.0"})
	n1 := collect.SolveReportChallenge(c1, rawF, "", d1)
	okReq := httptest.NewRequest(http.MethodPost, "http://example.com/otv/report",
		strings.NewReader(`{"type":"finger","data":{"f":"`+rawF+`","c":"`+c1+`","n":"`+n1+`"}}`))
	okReq.Header.Set("Content-Type", "application/json")
	okReq.Header.Set("User-Agent", "Mozilla/5.0 Chrome/131.0.0.0")
	okRec := httptest.NewRecorder()
	hCap.ReportHandler()(okRec, okReq)
	if okRec.Code != http.StatusOK {
		t.Fatalf("first report under cap failed: code=%d", okRec.Code)
	}
	c2, d2 := hCap.ReportVerifier.Issue(collect.ReportContext{Owner: "example.com", ClientIP: "192.0.2.1", UserAgent: "Mozilla/5.0 Chrome/131.0.0.0"})
	n2 := collect.SolveReportChallenge(c2, rawF, "", d2)
	overReq := httptest.NewRequest(http.MethodPost, "http://example.com/otv/report",
		strings.NewReader(`{"type":"finger","data":{"f":"`+rawF+`","c":"`+c2+`","n":"`+n2+`"}}`))
	overReq.Header.Set("Content-Type", "application/json")
	overReq.Header.Set("User-Agent", "Mozilla/5.0 Chrome/131.0.0.0")
	overRec := httptest.NewRecorder()
	hCap.ReportHandler()(overRec, overReq)
	if overRec.Code != http.StatusServiceUnavailable || len(overRec.Result().Cookies()) != 0 || strings.Contains(overRec.Body.String(), `"c"`) {
		t.Fatalf("capacity exceeded: code=%d cookies=%d body=%q", overRec.Code, len(overRec.Result().Cookies()), overRec.Body.String())
	}
}

func TestHandlerAllowedHosts(t *testing.T) {
	eng, err := opentivec.NewEngine(opentivec.Config{Secret: "secret", Store: &testStore{}})
	if err != nil {
		t.Fatal(err)
	}
	h := New(eng)
	h.AllowedHosts = []string{"example.com", "app.example.com:8443", "*.svc.example.com"}
	mux := http.NewServeMux()
	h.Mount(mux)
	mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })
	srv := h.Middleware(mux)

	for host, want := range map[string]int{
		"example.com":             http.StatusOK,
		"EXAMPLE.COM":             http.StatusOK,
		"example.com:8080":        http.StatusMisdirectedRequest,
		"app.example.com:8443":    http.StatusOK,
		"app.example.com":         http.StatusMisdirectedRequest,
		"api.svc.example.com":     http.StatusOK,
		"svc.example.com":         http.StatusMisdirectedRequest,
		"api.svc.example.com:443": http.StatusMisdirectedRequest,
		"evil.com":                http.StatusMisdirectedRequest,
	} {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "http://"+host+"/", nil)
		srv.ServeHTTP(rec, req)
		if rec.Code != want {
			t.Errorf("GET / Host=%q: got %d, want %d", host, rec.Code, want)
		}

		// Collector routes must also enforce AllowedHosts.
		recScript := httptest.NewRecorder()
		srv.ServeHTTP(recScript, httptest.NewRequest(http.MethodGet, "http://"+host+DefaultScriptPath, nil))
		if recScript.Code != want {
			t.Errorf("GET script Host=%q: got %d, want %d", host, recScript.Code, want)
		}
	}
}

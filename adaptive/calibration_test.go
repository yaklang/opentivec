package adaptive_test

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/yaklang/opentivec"
	"github.com/yaklang/opentivec/adaptive"
	"github.com/yaklang/opentivec/middleware"
	"github.com/yaklang/opentivec/store/memory"
	"github.com/yaklang/opentivec/train"
)

// The rolling window holds one day, so a returning device is recognized by its issue time.
func TestLearnerCalibratesFromReturningDevicesPerNetwork(t *testing.T) {
	const ordinary, sameNetwork = 20, 300
	now := time.Date(2026, 12, 14, 6, 0, 0, 0, time.UTC)
	eng, err := opentivec.NewEngine(opentivec.Config{Secret: "calibration-secret", Store: memory.New(), Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	cfg := adaptive.Config{Now: func() time.Time { return now }}
	learner, err := adaptive.Attach(eng, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer learner.Close()
	srv := middleware.New(eng).ReportHandler()

	cookies := make(map[string]*http.Cookie)
	visit := func(device, ip string, overrides map[string]string) {
		t.Helper()
		req := httptest.NewRequest(http.MethodPost, middleware.DefaultReportPath, strings.NewReader(rawFingerJSON(device, overrides)))
		req.Header.Set("Content-Type", "application/json")
		req.RemoteAddr = ip + ":1234"
		if c := cookies[device]; c != nil {
			req.AddCookie(c)
		}
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("report returned %d", rec.Code)
		}
		if cs := rec.Result().Cookies(); len(cs) > 0 {
			cookies[device] = cs[0]
		}
	}
	visitAll := func() {
		t.Helper()
		for i := range ordinary {
			visit(fmt.Sprintf("ordinary-%d", i), fmt.Sprintf("198.18.%d.1", i), nil)
		}
		for i := range sameNetwork {
			visit(fmt.Sprintf("same-network-%d", i), "203.0.113.9", map[string]string{"gl": "0000abcd"})
		}
		if err := learner.Flush(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	calibrate := func() train.FeatureReport {
		events, _ := learner.ExportWindowEvents(now)
		_, reports := train.CalibrateFeatureWeights(train.BuildDataset(events, adaptive.DatasetOptionsForConfig(nil, cfg)), train.WeightConfig{})
		return reports["gl"]
	}

	visitAll()
	if got := calibrate(); got.Observations != 0 || got.Weight != got.Prior {
		t.Fatalf("first day changed the weight: %+v", got)
	}
	now = now.Add(25 * time.Hour)
	visitAll()
	got := calibrate()
	if want := ordinary + train.DefaultMaxObservationsPerNetwork; got.Observations != want {
		t.Errorf("observations = %d, want %d", got.Observations, want)
	}
	if got.Weight < 0.75*got.Prior {
		t.Errorf("weight = %.3f, want one network to have bounded influence on prior %.3f", got.Weight, got.Prior)
	}
	t.Logf("%+v", got)
}

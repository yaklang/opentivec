package opentivec_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/yaklang/opentivec"
	"github.com/yaklang/opentivec/store/memory"
)

// baselineStore holds one shared baseline record.
type baselineStore struct {
	opentivec.Store
	record  []byte
	failing bool
}

func (s *baselineStore) UpdateIdentityBaseline(_ context.Context, _, _ string, _ time.Duration, update func([]byte) []byte) error {
	if s.failing {
		return errors.New("baseline unavailable")
	}
	s.record = update(s.record)
	return nil
}

func TestIdentityDriftUsesLocalBaselineWhenSharedOneIsUnusable(t *testing.T) {
	for _, tc := range []struct {
		name  string
		spoil func(*baselineStore)
	}{
		{"store error", func(s *baselineStore) { s.failing = true }},
		{"unreadable record", func(s *baselineStore) { s.record = []byte("{") }},
		{"other version", func(s *baselineStore) { s.record = []byte(`{"v":0}`) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
			st := &baselineStore{Store: memory.New()}
			eng := newHardeningEngine(t, st, &now, nil)
			evaluate := func(platform string) opentivec.Decision {
				t.Helper()
				r := hardeningRequest("alice", nil)
				r.Header = http.Header{"X-Verified-User": {"alice"}, "Sec-Ch-Ua-Platform": {platform}}
				dec, err := eng.Evaluate(httptest.NewRecorder(), r)
				if err != nil {
					t.Fatal(err)
				}
				return dec
			}

			evaluate("macOS")
			if len(st.record) == 0 {
				t.Fatal("baseline not shared")
			}
			tc.spoil(st)
			if dec := evaluate("Windows"); !dec.Entity.DriftDetected || dec.Trust.VetoReason == "" {
				t.Fatalf("drift missed: entity=%+v trust=%+v", dec.Entity, dec.Trust)
			}
			if dec := evaluate("macOS"); dec.Entity.DriftDetected {
				t.Fatalf("original stack reported as drift: %+v", dec.Entity)
			}
		})
	}
}

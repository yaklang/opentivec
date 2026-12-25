package opentivec_test

import (
	"context"
	"errors"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/yaklang/opentivec"
	"github.com/yaklang/opentivec/store/memory"
)

// flaggedErrStore fails Flagged for one identifier kind.
type flaggedErrStore struct {
	opentivec.Store
	kind string
}

func (s *flaggedErrStore) Flagged(ctx context.Context, host, tenant string, id opentivec.Identifier, now time.Time) (bool, error) {
	if id.Kind == s.kind {
		return false, errors.New("Flagged unavailable")
	}
	return s.Store.Flagged(ctx, host, tenant, id, now)
}

func TestTrustWithheldWhenBanHistoryUnavailable(t *testing.T) {
	for _, kind := range []string{opentivec.KindSubject, opentivec.KindDevice} {
		t.Run(kind, func(t *testing.T) {
			now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
			st := &flaggedErrStore{Store: memory.New()}
			eng := newHardeningEngine(t, st, &now, nil)

			req := hardeningRequest("alice", nil)
			rec := httptest.NewRecorder()
			if _, _, _, _, err := eng.ProcessFingerReport(rec, req, "", reportFeatures(t, eng, req, "machine", nil)); err != nil {
				t.Fatal(err)
			}
			now = now.Add(24 * time.Hour)

			evaluate := func() opentivec.Decision {
				t.Helper()
				dec, err := eng.Evaluate(httptest.NewRecorder(), hardeningRequest("alice", deviceCookie(rec)))
				if err != nil {
					t.Fatal(err)
				}
				if !dec.Allowed {
					t.Fatalf("request denied: %+v", dec)
				}
				return dec
			}
			if dec := evaluate(); dec.Trust.Level == opentivec.TrustNone {
				t.Fatalf("clean visitor has no trust: %+v", dec.Trust)
			}
			st.kind = kind
			if dec := evaluate(); dec.Trust.Level != opentivec.TrustNone || dec.Trust.VetoReason != "recent_ban_history" {
				t.Fatalf("trust granted without ban history: %+v", dec.Trust)
			}
		})
	}
}

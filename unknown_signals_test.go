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

// deviceRiskErrStore fails DeviceRisk while failing is set.
type deviceRiskErrStore struct {
	*memory.Store
	failing bool
}

func (s *deviceRiskErrStore) DeviceRisk(ctx context.Context, owner, deviceDigest, tokenDigest string, now time.Time) (opentivec.DeviceRisk, error) {
	if s.failing {
		return opentivec.DeviceRisk{}, errors.New("DeviceRisk unavailable")
	}
	return s.Store.DeviceRisk(ctx, owner, deviceDigest, tokenDigest, now)
}

func TestTrustWithheldWhenDeviceSignalsUnavailable(t *testing.T) {
	now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	st := &deviceRiskErrStore{Store: memory.New()}
	eng := newHardeningEngine(t, st, &now, nil)

	req := hardeningRequest("alice", nil)
	rec := httptest.NewRecorder()
	if _, _, _, _, err := eng.ProcessFingerReport(rec, req, "", reportFeatures(t, eng, req, "machine", nil)); err != nil {
		t.Fatal(err)
	}
	now = now.Add(24 * time.Hour)

	evaluate := func(user string) opentivec.Decision {
		t.Helper()
		cookie := deviceCookie(rec)
		if user == "bob" {
			cookie = nil
		}
		dec, err := eng.Evaluate(httptest.NewRecorder(), hardeningRequest(user, cookie))
		if err != nil {
			t.Fatal(err)
		}
		if !dec.Allowed {
			t.Fatalf("request denied: %+v", dec)
		}
		return dec
	}
	if dec := evaluate("alice"); dec.Trust.Level == opentivec.TrustNone {
		t.Fatalf("clean visitor has no trust: %+v", dec.Trust)
	}
	st.failing = true
	if dec := evaluate("alice"); dec.Trust.Level != opentivec.TrustNone || dec.Trust.VetoReason != "signals_unknown" {
		t.Fatalf("trust granted without the device's signals: %+v", dec.Trust)
	}
	if dec := evaluate("bob"); dec.Trust.Level == opentivec.TrustNone {
		t.Fatalf("visitor without a device credential lost trust: %+v", dec.Trust)
	}
	st.failing = false
	if dec := evaluate("alice"); dec.Trust.Level == opentivec.TrustNone {
		t.Fatalf("trust did not return with the store: %+v", dec.Trust)
	}
}

// An IP ban on a shared egress makes the policy assess the entity on its own evidence.
func TestSharedEgressProtectionNeedsKnownDeviceSignals(t *testing.T) {
	const ip = "198.51.100.42"
	now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	st := &deviceRiskErrStore{Store: memory.New()}
	eng, err := opentivec.NewEngine(opentivec.Config{
		Secret:           "hardening-secret",
		Store:            st,
		SharedCIDRs:      []string{ip},
		ClientIPResolver: func(*http.Request) string { return ip },
		Now:              func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	req := hardeningRequest("", nil)
	rec := httptest.NewRecorder()
	if _, _, _, _, err := eng.ProcessFingerReport(rec, req, "", reportFeatures(t, eng, req, "machine", nil)); err != nil {
		t.Fatal(err)
	}
	now = now.Add(24 * time.Hour)
	ipID := opentivec.Identifier{
		Kind:   opentivec.KindIP,
		Digest: opentivec.IdentityDigest("hardening-secret", opentivec.KindIP, opentivec.ClientNetwork(ip)),
		TTLMs:  time.Hour.Milliseconds(),
	}
	if _, err := st.PutBan(t.Context(), opentivec.Ban{Host: hardeningHost, Source: "test"}, []opentivec.Identifier{ipID}, now); err != nil {
		t.Fatal(err)
	}

	for _, failing := range []bool{false, true} {
		st.failing = failing
		r := hardeningRequest("", deviceCookie(rec))
		dec, err := eng.Evaluate(httptest.NewRecorder(), r)
		if err != nil {
			t.Fatal(err)
		}
		if dec.Trust.VetoReason != "active_ban" {
			t.Fatalf("failing=%v: trust = %+v, want active_ban", failing, dec.Trust)
		}
		out := eng.EvaluateEgress(t.Context(), r, dec, opentivec.RiskSnapshot{}, "", opentivec.EgressIsolationPolicy{})
		if out.Protected == failing {
			t.Fatalf("failing=%v: egress decision = %+v", failing, out)
		}
	}
}

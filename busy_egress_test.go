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

const busyEgressTestIP = "192.0.2.1" // Remote address of httptest requests.

func busyEgressIPRef() opentivec.Identifier {
	return opentivec.Identifier{
		Kind:   opentivec.KindIP,
		Digest: opentivec.IdentityDigest("hardening-secret", opentivec.KindIP, opentivec.ClientNetwork(busyEgressTestIP)),
		Label:  busyEgressTestIP,
		TTLMs:  (6 * time.Hour).Milliseconds(),
	}
}

func markBusyEgress(t *testing.T, st opentivec.Store, now time.Time) {
	t.Helper()
	for _, device := range []string{"resident-1", "resident-2"} {
		if _, err := st.RecordEgressDevice(t.Context(), hardeningHost, busyEgressIPRef().Digest, device, 24*time.Hour, 2, now); err != nil {
			t.Fatal(err)
		}
	}
}

func issuedDeviceCookie(t *testing.T, deviceID string, issued time.Time) *http.Cookie {
	t.Helper()
	token, _ := opentivec.SealDeviceTokenClaims("hardening-secret", hardeningHost, opentivec.DeviceTokenClaims{
		DeviceID:  deviceID,
		IssuedAt:  issued,
		ExpiresAt: issued.Add(opentivec.DefaultDeviceLifetime),
	})
	return &http.Cookie{Name: opentivec.DefaultDeviceCookieName, Value: token}
}

type failingEgressStore struct {
	*memory.Store
	err error
}

func (s *failingEgressStore) IsBusyEgress(ctx context.Context, owner, ipDigest string, now time.Time) (bool, error) {
	if s.err != nil {
		return false, s.err
	}
	return s.Store.IsBusyEgress(ctx, owner, ipDigest, now)
}

func TestUnknownEgressStateSparesEstablishedDevices(t *testing.T) {
	now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	st := &failingEgressStore{Store: memory.New()}
	eng := newHardeningEngine(t, st, &now, nil)
	markBusyEgress(t, st, now)
	if _, err := st.PutBan(t.Context(), opentivec.Ban{Host: hardeningHost}, []opentivec.Identifier{busyEgressIPRef()}, now); err != nil {
		t.Fatal(err)
	}
	now = now.Add(time.Minute)
	established := issuedDeviceCookie(t, opentivec.NewDeviceID(), now.Add(-2*time.Hour))

	for _, lookupErr := range []error{nil, errors.New("lookup timed out")} {
		st.err = lookupErr
		dec, err := eng.Evaluate(httptest.NewRecorder(), hardeningRequest("", established))
		if err != nil {
			t.Fatal(err)
		}
		if !dec.Allowed || !dec.SharedNetwork || !dec.BusyEgress {
			t.Errorf("lookup error %v: established device: %+v", lookupErr, dec)
		}
		dec, err = eng.Evaluate(httptest.NewRecorder(), hardeningRequest("", nil))
		if err != nil {
			t.Fatal(err)
		}
		if dec.Allowed {
			t.Errorf("lookup error %v: new visitor was not blocked", lookupErr)
		}
	}
}

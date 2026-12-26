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

func TestSparingUsesStartOfIPBan(t *testing.T) {
	now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	st := memory.New()
	eng := newHardeningEngine(t, st, &now, nil)
	ctx := t.Context()
	bannedID := opentivec.NewDeviceID()
	banned := issuedDeviceCookie(t, bannedID, now)
	if _, err := eng.BanIdentifiers(ctx, opentivec.Ban{Host: hardeningHost}, []opentivec.Identifier{deviceRef(bannedID)}, false, false, 12*time.Hour); err != nil {
		t.Fatal(err)
	}

	now = now.Add(10 * time.Minute)
	before := issuedDeviceCookie(t, opentivec.NewDeviceID(), now)
	now = now.Add(2 * time.Hour)
	markBusyEgress(t, st, now)
	if _, err := eng.BanVisitor(ctx, hardeningRequest("", banned), "test", "abuse", 12*time.Hour); err != nil {
		t.Fatal(err)
	}
	now = now.Add(10 * time.Minute)
	after := issuedDeviceCookie(t, opentivec.NewDeviceID(), now)
	now = now.Add(2 * time.Hour)

	for name, tc := range map[string]struct {
		cookie *http.Cookie
		want   bool
	}{
		"issued before the IP ban": {before, true},
		"issued after the IP ban":  {after, false},
		"banned device":            {banned, false},
	} {
		dec, err := eng.Evaluate(httptest.NewRecorder(), hardeningRequest("", tc.cookie))
		if err != nil {
			t.Fatal(err)
		}
		if dec.Allowed != tc.want || !dec.BusyEgress {
			t.Errorf("%s: allowed=%t busy=%t, want allowed=%t", name, dec.Allowed, dec.BusyEgress, tc.want)
		}
	}
}

func TestBusyEgressStaysActiveWithShortWindow(t *testing.T) {
	for _, window := range []time.Duration{10 * time.Minute, time.Hour, 24 * time.Hour} {
		t.Run(window.String(), func(t *testing.T) {
			start := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
			now := start
			eng, err := opentivec.NewEngine(opentivec.Config{
				Secret:              "hardening-secret",
				Store:               memory.New(),
				BusyEgressThreshold: 2,
				BusyEgressWindow:    window,
				Now:                 func() time.Time { return now },
			})
			if err != nil {
				t.Fatal(err)
			}
			cookies := []*http.Cookie{
				issuedDeviceCookie(t, opentivec.NewDeviceID(), start.Add(-2*time.Hour)),
				issuedDeviceCookie(t, opentivec.NewDeviceID(), start.Add(-2*time.Hour)),
			}
			step := window / 5
			for ; now.Before(start.Add(3 * window)); now = now.Add(step) {
				for _, cookie := range cookies {
					dec, err := eng.Evaluate(httptest.NewRecorder(), hardeningRequest("", cookie))
					if err != nil {
						t.Fatal(err)
					}
					if now.After(start) && !dec.BusyEgress {
						t.Fatalf("address with two active devices is not a busy egress after %v", now.Sub(start))
					}
				}
			}
		})
	}
}

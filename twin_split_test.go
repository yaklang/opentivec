package opentivec_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/yaklang/opentivec"
	"github.com/yaklang/opentivec/store/memory"
)

func deviceRef(deviceID string) opentivec.Identifier {
	return opentivec.Identifier{
		Kind:   opentivec.KindDevice,
		Digest: opentivec.IdentityDigest("hardening-secret", opentivec.KindDevice, deviceID),
	}
}

// twinCredentials returns the original credential and a recovered one marked as its twin.
func twinCredentials(t *testing.T, eng *opentivec.Engine, now *time.Time) (original, twin *http.Cookie, originalID string) {
	t.Helper()
	r := hardeningRequest("alice", nil)
	feats := reportFeatures(t, eng, r, "machineA", nil)
	rec := httptest.NewRecorder()
	_, claims, _, _, err := eng.ProcessFingerReport(rec, r, "", feats)
	if err != nil {
		t.Fatal(err)
	}
	original = deviceCookie(rec)
	if _, err := eng.Evaluate(httptest.NewRecorder(), hardeningRequest("alice", original)); err != nil {
		t.Fatal(err)
	}

	*now = now.Add(10 * time.Minute)
	rec = httptest.NewRecorder()
	if _, _, source, _, err := eng.ProcessFingerReport(rec, r, "", feats); err != nil || source != opentivec.SourceRecover {
		t.Fatalf("recovery: source=%q err=%v", source, err)
	}
	twin = deviceCookie(rec)

	*now = now.Add(time.Minute)
	if _, err := eng.Evaluate(httptest.NewRecorder(), hardeningRequest("alice", original)); err != nil {
		t.Fatal(err)
	}
	return original, twin, claims.DeviceID
}

func TestTwinCredentialKeepsOneReplacementIdentity(t *testing.T) {
	now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	eng := newHardeningEngine(t, memory.New(), &now, nil)
	_, twin, originalID := twinCredentials(t, eng, &now)

	ids := make([]string, 8)
	var wg sync.WaitGroup
	for i := range ids {
		wg.Add(1)
		go func() {
			defer wg.Done()
			dec, err := eng.Evaluate(httptest.NewRecorder(), hardeningRequest("alice", twin))
			if err == nil && dec.TwinSplit {
				ids[i] = dec.DeviceID
			}
		}()
	}
	wg.Wait()
	if ids[0] == "" || ids[0] == originalID {
		t.Fatalf("replacement = %q, original = %q", ids[0], originalID)
	}
	for _, id := range ids {
		if id != ids[0] {
			t.Fatalf("one credential was split into several identities: %q", ids)
		}
	}
	_, claims, source := eng.EnsureDeviceClaims(httptest.NewRecorder(), hardeningRequest("", nil), twin.Value, nil)
	if source != opentivec.SourceTwinSplit || claims.DeviceID != ids[0] {
		t.Fatalf("restored credential: source=%q device=%q, want %q", source, claims.DeviceID, ids[0])
	}
}

func TestTwinCredentialFollowsReplacementBan(t *testing.T) {
	now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	eng := newHardeningEngine(t, memory.New(), &now, nil)
	_, twin, originalID := twinCredentials(t, eng, &now)
	ctx := context.Background()

	evaluate := func() opentivec.Decision {
		t.Helper()
		dec, err := eng.Evaluate(httptest.NewRecorder(), hardeningRequest("", twin))
		if err != nil {
			t.Fatal(err)
		}
		return dec
	}
	ban := func(deviceID string, ttl time.Duration) {
		t.Helper()
		if _, err := eng.BanIdentifiers(ctx, opentivec.Ban{Host: hardeningHost}, []opentivec.Identifier{deviceRef(deviceID)}, false, false, ttl); err != nil {
			t.Fatal(err)
		}
	}

	first := evaluate()
	if !first.Allowed || !first.TwinSplit {
		t.Fatalf("first split: %+v", first)
	}
	ban(first.DeviceID, 5*time.Hour)
	if dec := evaluate(); dec.Allowed || dec.DeviceID != first.DeviceID {
		t.Fatalf("replacement ban ignored: %+v", dec)
	}

	// A shorter ban on the original must not displace the replacement's own ban.
	ban(originalID, time.Hour)
	evaluate()
	now = now.Add(2 * time.Hour)
	if dec := evaluate(); dec.Allowed || dec.DeviceID != first.DeviceID {
		t.Fatalf("replacement ban ended early: %+v", dec)
	}
	now = now.Add(4 * time.Hour)
	if dec := evaluate(); !dec.Allowed || dec.DeviceID != first.DeviceID {
		t.Fatalf("replacement ban outlived its TTL: %+v", dec)
	}
}

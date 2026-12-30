package opentivec_test

import (
	"context"
	"errors"
	"fmt"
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

func TestBusyEgressActivatesAndRenewsUnderExistingIPBan(t *testing.T) {
	now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	st := memory.New()
	eng, err := opentivec.NewEngine(opentivec.Config{
		Secret:              "hardening-secret",
		Store:               st,
		BusyEgressThreshold: 2,
		BusyEgressWindow:    10 * time.Minute,
		BusyEgressDeviceAge: time.Hour,
		Now:                 func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}

	d1 := issuedDeviceCookie(t, opentivec.NewDeviceID(), now.Add(-2*time.Hour))
	d2 := issuedDeviceCookie(t, opentivec.NewDeviceID(), now.Add(-2*time.Hour))

	if _, err := st.PutBan(t.Context(), opentivec.Ban{Host: hardeningHost}, []opentivec.Identifier{busyEgressIPRef()}, now); err != nil {
		t.Fatal(err)
	}

	// Activate busy egress while the IP ban is already in effect.
	now = now.Add(time.Minute)
	dec1, err := eng.Evaluate(httptest.NewRecorder(), hardeningRequest("", d1))
	if err != nil {
		t.Fatal(err)
	}
	if dec1.Allowed || dec1.BusyEgress || len(dec1.Hits) != 1 {
		t.Fatalf("first established device before threshold: %+v", dec1)
	}
	dec2, err := eng.Evaluate(httptest.NewRecorder(), hardeningRequest("", d2))
	if err != nil {
		t.Fatal(err)
	}
	if !dec2.Allowed || !dec2.BusyEgress || !dec2.SharedNetwork || dec2.SharedReason != opentivec.SharedReasonBusyEgress || len(dec2.Hits) != 0 {
		t.Fatalf("second established device should activate busy egress and be spared: %+v", dec2)
	}
	dec1Retry, err := eng.Evaluate(httptest.NewRecorder(), hardeningRequest("", d1))
	if err != nil {
		t.Fatal(err)
	}
	if !dec1Retry.Allowed || !dec1Retry.BusyEgress || len(dec1Retry.Hits) != 0 {
		t.Fatalf("first established device should be spared once busy egress is active: %+v", dec1Retry)
	}

	// After the busy-egress window lapses during the same IP ban, established devices re-activate it.
	now = now.Add(15 * time.Minute)
	dec1After, err := eng.Evaluate(httptest.NewRecorder(), hardeningRequest("", d1))
	if err != nil {
		t.Fatal(err)
	}
	if dec1After.Allowed || dec1After.BusyEgress || len(dec1After.Hits) != 1 {
		t.Fatalf("first device after busy window expiry: %+v", dec1After)
	}
	dec2After, err := eng.Evaluate(httptest.NewRecorder(), hardeningRequest("", d2))
	if err != nil {
		t.Fatal(err)
	}
	if !dec2After.Allowed || !dec2After.BusyEgress || len(dec2After.Hits) != 0 {
		t.Fatalf("second device should re-activate busy egress after expiry: %+v", dec2After)
	}
	dec1AfterRetry, err := eng.Evaluate(httptest.NewRecorder(), hardeningRequest("", d1))
	if err != nil {
		t.Fatal(err)
	}
	if !dec1AfterRetry.Allowed || !dec1AfterRetry.BusyEgress || len(dec1AfterRetry.Hits) != 0 {
		t.Fatalf("first device should be spared after busy egress re-activates: %+v", dec1AfterRetry)
	}
}

func TestBusyEgressIgnoresIneligibleBlockedDevices(t *testing.T) {
	now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	st := memory.New()
	eng, err := opentivec.NewEngine(opentivec.Config{
		Secret:              "hardening-secret",
		Store:               st,
		BusyEgressThreshold: 2,
		BusyEgressWindow:    time.Hour,
		BusyEgressDeviceAge: time.Hour,
		Now:                 func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}

	bannedID := opentivec.NewDeviceID()
	bannedPre := issuedDeviceCookie(t, bannedID, now.Add(-2*time.Hour))
	youngPre1 := issuedDeviceCookie(t, opentivec.NewDeviceID(), now.Add(-10*time.Minute))
	youngPre2 := issuedDeviceCookie(t, opentivec.NewDeviceID(), now.Add(-10*time.Minute))
	okPre := issuedDeviceCookie(t, opentivec.NewDeviceID(), now.Add(-2*time.Hour))

	if _, err := st.PutBan(t.Context(), opentivec.Ban{Host: hardeningHost}, []opentivec.Identifier{busyEgressIPRef()}, now); err != nil {
		t.Fatal(err)
	}
	if _, err := eng.BanIdentifiers(t.Context(), opentivec.Ban{Host: hardeningHost}, []opentivec.Identifier{deviceRef(bannedID)}, false, false, 6*time.Hour); err != nil {
		t.Fatal(err)
	}

	// Young pre-ban devices must not count.
	now = now.Add(time.Minute)
	for _, c := range []*http.Cookie{youngPre1, youngPre2} {
		dec, err := eng.Evaluate(httptest.NewRecorder(), hardeningRequest("", c))
		if err != nil {
			t.Fatal(err)
		}
		if dec.Allowed || dec.BusyEgress {
			t.Fatalf("young device should not activate busy egress: %+v", dec)
		}
	}

	// Devices issued after the IP ban must not count even after aging past BusyEgressDeviceAge.
	postBan1 := issuedDeviceCookie(t, opentivec.NewDeviceID(), now)
	postBan2 := issuedDeviceCookie(t, opentivec.NewDeviceID(), now)
	now = now.Add(2 * time.Hour)
	for _, c := range []*http.Cookie{postBan1, postBan2} {
		dec, err := eng.Evaluate(httptest.NewRecorder(), hardeningRequest("", c))
		if err != nil {
			t.Fatal(err)
		}
		if dec.Allowed || dec.BusyEgress {
			t.Fatalf("post-ban device should not activate busy egress: %+v", dec)
		}
	}

	// A directly banned device must not combine with one clean established device to activate busy egress.
	for _, c := range []*http.Cookie{bannedPre, okPre} {
		dec, err := eng.Evaluate(httptest.NewRecorder(), hardeningRequest("", c))
		if err != nil {
			t.Fatal(err)
		}
		if dec.Allowed || dec.BusyEgress {
			t.Fatalf("directly banned device should not count toward busy egress: %+v", dec)
		}
	}
}

func TestBusyEgressKeepsCustomIdentifierMatch(t *testing.T) {
	now := time.Now()
	st := memory.New()
	markBusyEgress(t, st, now)
	eng, err := opentivec.NewEngine(opentivec.Config{
		Secret: "hardening-secret",
		Store:  st,
		Now:    func() time.Time { return now },
		IdentifierExtractors: []opentivec.IdentifierExtractor{
			func(*http.Request) []opentivec.Identifier {
				return []opentivec.Identifier{{Kind: "api_key", Digest: "key1"}}
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := eng.BanVisitor(t.Context(), hardeningRequest("", nil), "test", "abuse", time.Hour); err != nil {
		t.Fatal(err)
	}
	cookie := issuedDeviceCookie(t, opentivec.NewDeviceID(), now.Add(-2*time.Hour))
	dec, err := eng.Evaluate(httptest.NewRecorder(), hardeningRequest("", cookie))
	if err != nil {
		t.Fatal(err)
	}
	if !dec.BusyEgress || dec.Allowed || len(dec.Hits) != 1 || dec.Hits[0].MatchedKind != "api_key" {
		t.Errorf("busy=%t allowed=%t hits=%+v, want a custom identifier match", dec.BusyEgress, dec.Allowed, dec.Hits)
	}
}

func TestBusyEgressFingerprintDeduplicationOptIn(t *testing.T) {
	t.Run("default off preserves identical-image anonymous offices", func(t *testing.T) {
		now := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
		eng, err := opentivec.NewEngine(opentivec.Config{
			Secret:              "hardening-secret",
			Store:               memory.New(),
			BusyEgressThreshold: 3,
			BusyEgressDeviceAge: time.Hour,
			Now:                 func() time.Time { return now },
		})
		if err != nil {
			t.Fatal(err)
		}
		sameFeats := reportFeatures(t, eng, hardeningRequest("", nil), "identical-fleet", nil)
		var cookies []*http.Cookie
		for range 3 {
			rec := httptest.NewRecorder()
			if _, _, _, _, err := eng.ProcessFingerReport(rec, hardeningRequest("", nil), "", sameFeats); err != nil {
				t.Fatal(err)
			}
			cookies = append(cookies, deviceCookie(rec))
		}
		now = now.Add(2 * time.Hour)
		for _, c := range cookies {
			if _, err := eng.Evaluate(httptest.NewRecorder(), hardeningRequest("", c)); err != nil {
				t.Fatal(err)
			}
		}
		dec, err := eng.Evaluate(httptest.NewRecorder(), hardeningRequest("", cookies[0]))
		if err != nil || !dec.BusyEgress {
			t.Fatalf("with BusyEgressDeduplicateFingerprint=false, 3 identical-image devices should activate busy egress: %+v err=%v", dec, err)
		}
	})

	t.Run("opt-in collapses identical anonymous fingerprints while keeping distinct accounts separate", func(t *testing.T) {
		now := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
		eng, err := opentivec.NewEngine(opentivec.Config{
			Secret:                           "hardening-secret",
			Store:                            memory.New(),
			BusyEgressThreshold:              3,
			BusyEgressDeviceAge:              time.Hour,
			BusyEgressMinIntervals:           2,
			BusyEgressActivityInterval:       10 * time.Minute,
			BusyEgressDeduplicateFingerprint: true,
			SubjectResolver:                  func(r *http.Request) string { return r.Header.Get("X-Verified-User") },
			Now:                              func() time.Time { return now },
		})
		if err != nil {
			t.Fatal(err)
		}

		sameFeats := reportFeatures(t, eng, hardeningRequest("", nil), "cloned-host", nil)
		var cookies []*http.Cookie
		for range 5 {
			rec := httptest.NewRecorder()
			if _, _, _, _, err := eng.ProcessFingerReport(rec, hardeningRequest("", nil), "", sameFeats); err != nil {
				t.Fatal(err)
			}
			cookies = append(cookies, deviceCookie(rec))
		}
		// Two distinct intervals across 5 anonymous cookies sharing one fingerprint must still collapse to 1 slot.
		for _, offset := range []time.Duration{2 * time.Hour, 2*time.Hour + 15*time.Minute} {
			now = time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC).Add(offset)
			for _, c := range cookies {
				dec, err := eng.Evaluate(httptest.NewRecorder(), hardeningRequest("", c))
				if err != nil {
					t.Fatal(err)
				}
				if dec.BusyEgress {
					t.Fatalf("identical anonymous fingerprints should collapse and never activate busy egress: %+v", dec)
				}
			}
		}

		// Distinct verified corporate accounts on identical hardware still count as distinct slots across intervals.
		for _, offset := range []time.Duration{2*time.Hour + 30*time.Minute, 2*time.Hour + 45*time.Minute} {
			now = time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC).Add(offset)
			for i, user := range []string{"alice", "bob", "carol"} {
				if _, err := eng.Evaluate(httptest.NewRecorder(), hardeningRequest(user, cookies[i])); err != nil {
					t.Fatal(err)
				}
			}
		}
		dec, err := eng.Evaluate(httptest.NewRecorder(), hardeningRequest("alice", cookies[0]))
		if err != nil || !dec.BusyEgress {
			t.Fatalf("3 distinct verified accounts on identical office hardware should activate busy egress: %+v err=%v", dec, err)
		}
	})

	t.Run("requires DeviceRiskStore and EgressDeduplicationStore", func(t *testing.T) {
		bare := struct{ opentivec.Store }{memory.New()}
		if _, err := opentivec.NewEngine(opentivec.Config{
			Secret:                           "hardening-secret",
			Store:                            bare,
			BusyEgressDeduplicateFingerprint: true,
		}); err == nil {
			t.Fatal("expected error when Store does not implement DeviceRiskStore")
		}
		riskOnly := struct {
			opentivec.Store
			opentivec.DeviceRiskStore
		}{memory.New(), memory.New()}
		if _, err := opentivec.NewEngine(opentivec.Config{
			Secret:                           "hardening-secret",
			Store:                            riskOnly,
			BusyEgressDeduplicateFingerprint: true,
		}); err == nil {
			t.Fatal("expected error when Store does not implement EgressDeduplicationStore")
		}
	})

	t.Run("single cookie rotating low-weight features or subjects cannot inflate slot count", func(t *testing.T) {
		now := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
		eng, err := opentivec.NewEngine(opentivec.Config{
			Secret:                           "hardening-secret",
			Store:                            memory.New(),
			BusyEgressThreshold:              3,
			BusyEgressDeviceAge:              time.Hour,
			BusyEgressDeduplicateFingerprint: true,
			SubjectResolver:                  func(r *http.Request) string { return r.Header.Get("X-Verified-User") },
			Now:                              func() time.Time { return now },
		})
		if err != nil {
			t.Fatal(err)
		}

		// Issue one device cookie and age it past BusyEgressDeviceAge.
		rec := httptest.NewRecorder()
		req := hardeningRequest("", nil)
		if _, _, _, _, err := eng.ProcessFingerReport(rec, req, "", reportFeatures(t, eng, req, "single-host", nil)); err != nil {
			t.Fatal(err)
		}
		cookie := deviceCookie(rec)
		now = now.Add(2 * time.Hour)

		// Rotate low-weight "sa" feature 5 times (no churn): must stay 1 device / 1 slot.
		for i := range 5 {
			sa := string([]byte{'a' + byte(i), '0', '0', '0', '0', '0', '0', '1'})
			r := hardeningRequest("", cookie)
			if _, _, _, _, err := eng.ProcessFingerReport(httptest.NewRecorder(), r, "", reportFeatures(t, eng, r, "single-host", map[string]string{"sa": sa})); err != nil {
				t.Fatal(err)
			}
			dec, err := eng.Evaluate(httptest.NewRecorder(), hardeningRequest("", cookie))
			if err != nil || dec.BusyEgress {
				t.Fatalf("feature rotation #%d inflated busy egress: dec=%+v err=%v", i, dec, err)
			}
		}

		// Rotate 5 distinct verified subjects on the same single cookie: must still stay 1 device / 1 slot.
		for _, user := range []string{"u1", "u2", "u3", "u4", "u5"} {
			dec, err := eng.Evaluate(httptest.NewRecorder(), hardeningRequest(user, cookie))
			if err != nil || dec.BusyEgress {
				t.Fatalf("subject rotation (%s) on one cookie inflated busy egress: dec=%+v err=%v", user, dec, err)
			}
		}

		// Empty-fingerprint cookies cannot bypass deduplication.
		for range 5 {
			emptyCookie := issuedDeviceCookie(t, opentivec.NewDeviceID(), now.Add(-2*time.Hour))
			dec, err := eng.Evaluate(httptest.NewRecorder(), hardeningRequest("", emptyCookie))
			if err != nil || dec.BusyEgress {
				t.Fatalf("empty-fingerprint cookie bypassed dedup: dec=%+v err=%v", dec, err)
			}
		}
	})

	t.Run("flagged device negative cache does not suppress clean peer with identical fingerprint", func(t *testing.T) {
		now := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
		eng, err := opentivec.NewEngine(opentivec.Config{
			Secret:                           "hardening-secret",
			Store:                            memory.New(),
			BusyEgressThreshold:              2,
			BusyEgressDeviceAge:              time.Hour,
			BusyEgressDeduplicateFingerprint: true,
			Now:                              func() time.Time { return now },
		})
		if err != nil {
			t.Fatal(err)
		}
		sameFeats := reportFeatures(t, eng, hardeningRequest("", nil), "shared-img", nil)
		otherFeats := reportFeatures(t, eng, hardeningRequest("", nil), "distinct-machine-profile", map[string]string{"gl": "99998888"})
		reg := func(feats map[string]string) *http.Cookie {
			rec := httptest.NewRecorder()
			if _, _, _, _, err := eng.ProcessFingerReport(rec, hardeningRequest("", nil), "", feats); err != nil {
				t.Fatal(err)
			}
			return deviceCookie(rec)
		}
		flaggedA := reg(sameFeats)
		cleanB := reg(sameFeats)
		cleanC := reg(otherFeats)

		banReq := hardeningRequest("", flaggedA)
		banReq.RemoteAddr = ""
		if _, err := eng.BanVisitor(t.Context(), banReq, "test", "abuse", time.Minute); err != nil {
			t.Fatal(err)
		}
		now = now.Add(2 * time.Hour)

		// Flagged device A hits first (recording its own 1m flagged negative cache).
		if dec, err := eng.Evaluate(httptest.NewRecorder(), hardeningRequest("", flaggedA)); err != nil || dec.BusyEgress {
			t.Fatalf("flagged A should not activate busy egress: dec=%+v err=%v", dec, err)
		}
		// Clean peer B (same fingerprint as A) + clean peer C (distinct fingerprint) must still activate BusyEgress immediately.
		for _, c := range []*http.Cookie{cleanB, cleanC} {
			if _, err := eng.Evaluate(httptest.NewRecorder(), hardeningRequest("", c)); err != nil {
				t.Fatal(err)
			}
		}
		dec, err := eng.Evaluate(httptest.NewRecorder(), hardeningRequest("", cleanB))
		if err != nil || !dec.BusyEgress {
			t.Fatalf("clean peer B was suppressed by flagged device A's negative cache: dec=%+v err=%v", dec, err)
		}
	})
	// 200 cloned anonymous cookies sharing one fingerprint must not evict 8 distinct real devices
	// from the active deduplicated slot set.
	t.Run("clone flood cannot evict distinct real slots", func(t *testing.T) {
		now := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
		st := memory.New()
		eng, err := opentivec.NewEngine(opentivec.Config{
			Secret:                           "hardening-secret",
			Store:                            st,
			BusyEgressThreshold:              5,
			BusyEgressDeviceAge:              time.Hour,
			BusyEgressDeduplicateFingerprint: true,
			Now:                              func() time.Time { return now },
		})
		if err != nil {
			t.Fatal(err)
		}
		cloneFeats := reportFeatures(t, eng, hardeningRequest("", nil), "clone-fp", nil)
		clones := make([]*http.Cookie, 200)
		for i := range clones {
			rec := httptest.NewRecorder()
			if _, _, _, _, err := eng.ProcessFingerReport(rec, hardeningRequest("", nil), "", cloneFeats); err != nil {
				t.Fatal(err)
			}
			clones[i] = deviceCookie(rec)
		}
		reals := make([]*http.Cookie, 8)
		for i := range reals {
			rec := httptest.NewRecorder()
			feats := reportFeatures(t, eng, hardeningRequest("", nil), fmt.Sprintf("real-%d", i), map[string]string{"gl": fmt.Sprintf("%08x", 0x1000+i)})
			if _, _, _, _, err := eng.ProcessFingerReport(rec, hardeningRequest("", nil), "", feats); err != nil {
				t.Fatal(err)
			}
			reals[i] = deviceCookie(rec)
		}

		now = now.Add(2 * time.Hour)
		// First 3 real devices arrive, then 200 clones flood the same egress IP, then 2 more real devices arrive.
		for i := range 3 {
			now = now.Add(time.Second)
			if _, err := eng.Evaluate(httptest.NewRecorder(), hardeningRequest("", reals[i])); err != nil {
				t.Fatal(err)
			}
		}
		for i := range clones {
			now = now.Add(time.Second)
			if _, err := eng.Evaluate(httptest.NewRecorder(), hardeningRequest("", clones[i])); err != nil {
				t.Fatal(err)
			}
		}
		// 1 clone slot + 3 real slots = 4 < threshold 5 -> still not busy.
		stats, err := eng.EgressStats(t.Context(), hardeningRequest("", nil))
		if err != nil {
			t.Fatal(err)
		}
		if stats.ActiveDevices != 4 || stats.Busy {
			t.Fatalf("after 3 real + 200 clones: stats=%+v, want active=4 busy=false", stats)
		}
		// 4th distinct real device brings distinct active slots to 5 -> busy!
		now = now.Add(time.Second)
		dec, err := eng.Evaluate(httptest.NewRecorder(), hardeningRequest("", reals[3]))
		if err != nil {
			t.Fatal(err)
		}
		stats, err = eng.EgressStats(t.Context(), hardeningRequest("", nil))
		if err != nil {
			t.Fatal(err)
		}
		if !stats.Busy || stats.ActiveDevices != 5 {
			t.Fatalf("after 4th real device: stats=%+v dec.BusyEgress=%t, want active=5 busy=true", stats, dec.BusyEgress)
		}
	})
}

func TestBusyEgressIncompleteFingerprintStillChecksFlaggedAndSharedEgressTrust(t *testing.T) {
	// P1-1: incomplete_fingerprint veto in AssessTrust must not skip Flagged check for BusyEgress.
	t.Run("incomplete_fingerprint does not bypass 7d Flagged check", func(t *testing.T) {
		now := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
		eng, err := opentivec.NewEngine(opentivec.Config{
			Secret:              "hardening-secret",
			Store:               memory.New(),
			BusyEgressThreshold: 2,
			BusyEgressDeviceAge: time.Hour,
			Trust:               opentivec.TrustConfig{MaxFeatureMissingRate: 0.5},
			Now:                 func() time.Time { return now },
		})
		if err != nil {
			t.Fatal(err)
		}
		sparse := func(gl string) *http.Cookie {
			rec := httptest.NewRecorder()
			req := hardeningRequest("", nil)
			feats := eng.ParseFingerprint("gl:"+gl+",gp:22222222,gx:33333333,ft:44444444", req)
			if _, _, _, _, err := eng.ProcessFingerReport(rec, req, "", feats); err != nil {
				t.Fatal(err)
			}
			c := deviceCookie(rec)
			banReq := hardeningRequest("", c)
			banReq.RemoteAddr = ""
			if _, err := eng.BanVisitor(t.Context(), banReq, "test", "abuse", time.Minute); err != nil {
				t.Fatal(err)
			}
			return c
		}
		d1 := sparse("11111111")
		d2 := sparse("22222222")
		now = now.Add(8 * time.Hour)
		for _, c := range []*http.Cookie{d1, d2} {
			dec, err := eng.Evaluate(httptest.NewRecorder(), hardeningRequest("", c))
			if err != nil {
				t.Fatal(err)
			}
			if dec.Trust.VetoReason != "incomplete_fingerprint" {
				t.Fatalf("expected incomplete_fingerprint trust veto, got %+v", dec.Trust)
			}
			if dec.BusyEgress {
				t.Fatalf("flagged sparse device bypassed Flagged check and activated BusyEgress: %+v", dec)
			}
		}
	})

	// P1-3: shared-egress IP-only ban re-evaluation must preserve HasFingerprint and FeatureMissingRate.
	t.Run("shared egress IP-only re-evaluation preserves fingerprint trust constraints", func(t *testing.T) {
		now := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
		st := memory.New()
		eng, err := opentivec.NewEngine(opentivec.Config{
			Secret:      "hardening-secret",
			Store:       st,
			SharedCIDRs: []string{busyEgressTestIP + "/32"},
			Trust: opentivec.TrustConfig{
				RequireFingerprint:    true,
				MaxFeatureMissingRate: 0.5,
			},
			SubjectResolver: func(r *http.Request) string { return r.Header.Get("X-Verified-User") },
			Now:             func() time.Time { return now },
		})
		if err != nil {
			t.Fatal(err)
		}

		// Register one complete-fingerprint device and one sparse-fingerprint device.
		fullRec := httptest.NewRecorder()
		if _, _, _, _, err := eng.ProcessFingerReport(fullRec, hardeningRequest("", nil), "", reportFeatures(t, eng, hardeningRequest("", nil), "full-dev", nil)); err != nil {
			t.Fatal(err)
		}
		fullCookie := deviceCookie(fullRec)

		sparseRec := httptest.NewRecorder()
		sparseReq := hardeningRequest("", nil)
		sparseFeats := eng.ParseFingerprint("gl:11111111,gp:22222222,gx:33333333,ft:44444444", sparseReq)
		if _, _, _, _, err := eng.ProcessFingerReport(sparseRec, sparseReq, "", sparseFeats); err != nil {
			t.Fatal(err)
		}
		sparseCookie := deviceCookie(sparseRec)

		// Age both devices to established trust, then place an active collateral IP-only ban.
		now = now.Add(24 * time.Hour)
		if _, err := st.PutBan(t.Context(), opentivec.Ban{Host: hardeningHost}, []opentivec.Identifier{busyEgressIPRef()}, now); err != nil {
			t.Fatal(err)
		}
		now = now.Add(time.Minute)
		policy := opentivec.DefaultEgressIsolationPolicy()

		// Complete-fingerprint device must stay protected (ActionAllow), not downgraded to missing_fingerprint.
		decFull, err := eng.Evaluate(httptest.NewRecorder(), hardeningRequest("", fullCookie))
		if err != nil {
			t.Fatal(err)
		}
		if len(decFull.Hits) != 1 || decFull.Trust.VetoReason != "active_ban" {
			t.Fatalf("expected active IP ban hit for full device, got dec=%+v", decFull)
		}
		egFull := eng.EvaluateEgress(t.Context(), hardeningRequest("", fullCookie), decFull, opentivec.RiskSnapshot{}, "", policy)
		if egFull.Action != opentivec.ActionAllow || !egFull.Protected {
			t.Fatalf("complete-fingerprint device lost shared-egress protection: dec=%+v eg=%+v", decFull, egFull)
		}

		// Sparse-fingerprint device (even with a verified subject) must NOT be protected (ActionChallenge).
		decSparse, err := eng.Evaluate(httptest.NewRecorder(), hardeningRequest("alice", sparseCookie))
		if err != nil {
			t.Fatal(err)
		}
		if len(decSparse.Hits) != 1 || decSparse.Trust.VetoReason != "active_ban" {
			t.Fatalf("expected active IP ban hit for sparse device, got dec=%+v", decSparse)
		}
		egSparse := eng.EvaluateEgress(t.Context(), hardeningRequest("alice", sparseCookie), decSparse, opentivec.RiskSnapshot{}, "", policy)
		if egSparse.Action != opentivec.ActionChallenge || egSparse.Protected {
			t.Fatalf("sparse-fingerprint device bypassed incomplete_fingerprint under shared egress: dec=%+v eg=%+v", decSparse, egSparse)
		}
	})
}

func TestBusyEgressRejectsSparseChurnAndFlaggedSubjects(t *testing.T) {
	now := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	st := memory.New()
	eng, err := opentivec.NewEngine(opentivec.Config{
		Secret:                       "hardening-secret",
		Store:                        st,
		BusyEgressThreshold:          2,
		BusyEgressDeviceAge:          time.Hour,
		BusyEgressRequireFingerprint: true,
		ChurnLimit:                   1,
		SubjectResolver:              func(r *http.Request) string { return r.Header.Get("X-Verified-User") },
		Now:                          func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}

	register := func(seed string, overrides map[string]string) *http.Cookie {
		t.Helper()
		rec := httptest.NewRecorder()
		req := hardeningRequest("", nil)
		if _, _, _, _, err := eng.ProcessFingerReport(rec, req, "", reportFeatures(t, eng, req, seed, overrides)); err != nil {
			t.Fatal(err)
		}
		return deviceCookie(rec)
	}

	// Sparse fingerprint (only 4 features < MinCommon 10) must not qualify.
	sparseRec := httptest.NewRecorder()
	sparseReq := hardeningRequest("", nil)
	sparseFeats := eng.ParseFingerprint("gl:11111111,gp:22222222,gx:33333333,ft:44444444", sparseReq)
	if _, _, _, _, err := eng.ProcessFingerReport(sparseRec, sparseReq, "", sparseFeats); err != nil {
		t.Fatal(err)
	}
	sparseDev := deviceCookie(sparseRec)

	// Churning device must not qualify even without explicit veto signals.
	churnDev := register("churn-a", map[string]string{"gl": "10000001"})
	if _, _, _, _, err := eng.ProcessFingerReport(httptest.NewRecorder(), hardeningRequest("", churnDev), "", reportFeatures(t, eng, hardeningRequest("", churnDev), "churn-completely-different-seed", map[string]string{"gl": "99999999"})); err != nil {
		t.Fatal(err)
	}

	// Clean device carrying a recently banned subject must not qualify.
	flaggedSubDev := register("sub-dev", map[string]string{"gl": "10000002"})
	cleanDev1 := register("clean-one", map[string]string{"gl": "10000003"})
	cleanDev2 := register("clean-two-distinct", map[string]string{"gl": "10000004"})

	subReq := hardeningRequest("mallory", nil)
	subReq.RemoteAddr = ""
	if _, err := eng.BanVisitor(t.Context(), subReq, "test", "abuse", time.Minute); err != nil {
		t.Fatal(err)
	}

	now = now.Add(2 * time.Hour)
	for _, tc := range []struct {
		user   string
		cookie *http.Cookie
	}{
		{"", sparseDev},
		{"", churnDev},
		{"mallory", flaggedSubDev},
		{"", cleanDev1},
	} {
		if dec, err := eng.Evaluate(httptest.NewRecorder(), hardeningRequest(tc.user, tc.cookie)); err != nil || dec.BusyEgress {
			t.Fatalf("ineligible device (user=%q) activated busy egress: dec=%+v err=%v", tc.user, dec, err)
		}
	}

	// A second clean fingerprinted device completes the threshold.
	if _, err := eng.Evaluate(httptest.NewRecorder(), hardeningRequest("", cleanDev2)); err != nil {
		t.Fatal(err)
	}
	dec, err := eng.Evaluate(httptest.NewRecorder(), hardeningRequest("", cleanDev1))
	if err != nil || !dec.BusyEgress {
		t.Fatalf("two clean fingerprinted devices should activate busy egress: dec=%+v err=%v", dec, err)
	}
}

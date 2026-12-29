package redis_test

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/yaklang/opentivec"
	"github.com/yaklang/opentivec/store/redis"
)

// Browsers that report at once update the ban of the same flagged device, and each must end up with it.
func TestConcurrentSharedDevicesKeepSiteBan(t *testing.T) {
	for _, tagged := range []bool{false, true} {
		for _, full := range []bool{false, true} {
			for _, ownBan := range []bool{false, true} {
				t.Run(fmt.Sprintf("cluster_tags=%t/full=%t/own_ban=%t", tagged, full, ownBan), func(t *testing.T) {
					s, _ := newTestStore(t, redis.WithClusterHashTags(tagged), redis.WithTimeout(5*time.Second))
					testConcurrentSharedDevices(t, s, full, ownBan)
				})
			}
		}
	}
}

func testConcurrentSharedDevices(t *testing.T, s *redis.Store, full, ownBan bool) {
	const secret, host, browsers = "secret", "a.example.com", 20
	eng, err := opentivec.NewEngine(opentivec.Config{Secret: secret, Store: s, CookieDomains: []string{"example.com"}})
	if err != nil {
		t.Fatal(err)
	}
	report := func(token string) (device, source string, err error) {
		req := httptest.NewRequest(http.MethodGet, "https://"+host+"/", nil)
		if token != "" {
			req.AddCookie(&http.Cookie{Name: opentivec.DefaultDeviceCookieName, Value: token})
		}
		_, claims, source, _, err := eng.ProcessFingerReport(httptest.NewRecorder(), req, "", makeFeatures("machine"))
		return claims.DeviceID, source, err
	}
	identifier := func(device string) opentivec.Identifier {
		return opentivec.Identifier{Kind: opentivec.KindDevice, Digest: opentivec.IdentityDigest(secret, opentivec.KindDevice, device)}
	}
	ban := func(device string, ttl time.Duration) {
		t.Helper()
		if _, err := eng.BanIdentifiers(t.Context(), opentivec.Ban{Host: host}, []opentivec.Identifier{identifier(device)}, false, false, ttl); err != nil {
			t.Fatal(err)
		}
	}

	flagged, _, err := report("")
	if err != nil {
		t.Fatal(err)
	}
	ban(flagged, 2*time.Hour)
	for i := 0; full; i++ {
		_, source, err := report("")
		if err != nil || i > 20 {
			t.Fatalf("recovery slots never filled up: source=%q err=%v", source, err)
		}
		if source == opentivec.SourceRecoverDenied {
			break
		}
	}

	shared := make([]string, browsers)
	for i := range shared {
		shared[i] = opentivec.NewDeviceID()
		if ownBan && i%2 == 0 {
			ban(shared[i], 10*time.Minute)
		}
	}
	start := make(chan struct{})
	used := make([]string, browsers) // the device that each browser has on the site afterwards
	var wg sync.WaitGroup
	for i, device := range shared {
		token := opentivec.SealDeviceToken(secret, "example.com", device, time.Now().Add(time.Hour))
		wg.Go(func() {
			<-start
			got, source, err := report(token)
			switch {
			case err != nil:
				t.Errorf("browser %d: %v", i, err)
			case source == opentivec.SourceRecoverDenied:
				used[i] = device
			case source == opentivec.SourceRecover && got == flagged && !full:
				used[i] = flagged
			default:
				t.Errorf("browser %d: source=%q device=%q", i, source, got)
			}
		})
	}
	close(start)
	wg.Wait()

	for i, device := range used {
		hits, _, err := s.LookupBans(t.Context(), host, "", []opentivec.Identifier{identifier(device)}, time.Now())
		if err != nil || len(hits) != 1 || hits[0].Left < time.Hour {
			t.Errorf("browser %d (recovered=%t): bans=%+v err=%v, want the one of the flagged device", i, device == flagged, hits, err)
		}
	}
}

package opentivec_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/yaklang/opentivec"
	"github.com/yaklang/opentivec/store/memory"
)

func TestNormalizeJA4Stable(t *testing.T) {
	// Same Chrome TLS stack across two connections: JA4c (extension permutation) and ALPN (h2 vs h1) differ.
	a := opentivec.NormalizeJA4Stable("t13d1516h2_8daaf6152771_bab21b4130d5")
	b := opentivec.NormalizeJA4Stable("t13d1516h1_8daaf6152771_b79b8b93dec7")
	if a != b {
		t.Fatalf("expected same stable JA4 across ALPN/JA4c variation, got %q vs %q", a, b)
	}
	if a != "t13d1516**_8daaf6152771" {
		t.Fatalf("unexpected stable JA4 format: %q", a)
	}

	// Different cipher suite hash (JA4b) must remain distinct.
	c := opentivec.NormalizeJA4Stable("t13d181100_85036bcba153_d41ae481755e")
	if a == c {
		t.Fatalf("expected distinct stable JA4 for different TLS stack, got %q", c)
	}
}

func TestResolverSPASingleVisitorNoSplit(t *testing.T) {
	er := opentivec.NewEntityResolver(opentivec.ResolverConfig{})
	now := time.Date(2026, 12, 12, 2, 0, 0, 0, time.UTC)

	// 1. Page navigation (HTML, full Sec-CH-UA, zh-CN, br+zstd, h2, JA4c #1)
	r1 := httptest.NewRequest(http.MethodGet, "https://app.example.com/", nil)
	r1.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.6778.85 Safari/537.36")
	r1.Header.Set("Accept", "text/html,application/xhtml+xml")
	r1.Header.Set("Accept-Encoding", "gzip, deflate, br, zstd")
	r1.Header.Set("Accept-Language", "zh-CN,zh;q=0.9,en;q=0.8")
	r1.Header.Set("Sec-Fetch-Mode", "navigate")
	r1.Header.Set("Sec-Fetch-Dest", "document")
	r1.Header.Set("Sec-CH-UA-Platform", `"Windows"`)
	r1.Header.Set("Sec-CH-UA-Mobile", "?0")

	// 2. XHR POST (JSON, different Sec-Fetch, JA4c permuted)
	r2 := httptest.NewRequest(http.MethodPost, "https://app.example.com/api/save", nil)
	r2.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.6778.85 Safari/537.36")
	r2.Header.Set("Accept", "application/json")
	r2.Header.Set("Accept-Encoding", "gzip, deflate")
	r2.Header.Set("Accept-Language", "zh-CN,zh;q=0.9")
	r2.Header.Set("Sec-Fetch-Mode", "cors")
	r2.Header.Set("Sec-Fetch-Dest", "empty")

	// 3. Subresource / media request (omits Accept-Language and Sec-CH-UA, Accept-Encoding: identity, h1)
	r3 := httptest.NewRequest(http.MethodGet, "https://app.example.com/static/video.mp4", nil)
	r3.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.6778.108 Safari/537.36")
	r3.Header.Set("Accept-Encoding", "identity")

	p1 := opentivec.ExtractClientProfile(r1, "t13d1516h2_8daaf6152771_bab21b4130d5", "1:65536;2:0;4:6291456|15663105|0|m,a,s,p")
	p2 := opentivec.ExtractClientProfile(r2, "t13d1516h2_8daaf6152771_b79b8b93dec7", "1:65536;2:0;4:6291456|15663105|0|m,a,s,p")
	p3 := opentivec.ExtractClientProfile(r3, "t13d1516h1_8daaf6152771_000011112222", "")

	res1 := er.Resolve("app.example.com", "203.0.113.10", false, "", p1, now)
	res2 := er.Resolve("app.example.com", "203.0.113.10", false, "", p2, now.Add(2*time.Second))
	res3 := er.Resolve("app.example.com", "203.0.113.10", false, "", p3, now.Add(5*time.Second))

	if res1.EntityKey != res2.EntityKey || res1.EntityKey != res3.EntityKey {
		t.Fatalf("expected single entity across SPA navigate/XHR/subresource, got %q, %q, %q", res1.EntityKey, res2.EntityKey, res3.EntityKey)
	}
	if res1.Anchor != opentivec.AnchorSoftUnique || res1.Ambiguous {
		t.Fatalf("expected non-ambiguous soft_unique anchor, got anchor=%s ambiguous=%v", res1.Anchor, res1.Ambiguous)
	}
}

func TestResolverSharedNATDisambiguation(t *testing.T) {
	er := opentivec.NewEntityResolver(opentivec.ResolverConfig{})
	now := time.Date(2026, 12, 12, 2, 0, 0, 0, time.UTC)

	clients := []struct {
		name string
		ua   string
		lang string
		ja4  string
	}{
		{"win-chrome-zh", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36", "zh-CN,zh;q=0.9", "t13d1516h2_8daaf6152771_aaaaaaaaaaaa"},
		{"mac-chrome-en", "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36", "en-US,en;q=0.9", "t13d1516h2_8daaf6152771_bbbbbbbbbbbb"},
		{"win-firefox", "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:132.0) Gecko/20100101 Firefox/132.0", "zh-CN,zh;q=0.8", "t13d1715h2_5b57614c22b0_cccccccccccc"},
		{"android-chrome", "Mozilla/5.0 (Linux; Android 15; SM-S938B) AppleWebKit/537.36 Chrome/131.0.0.0 Mobile Safari/537.36", "zh-CN", "t13d1516h2_8daaf6152771_dddddddddddd"},
		{"powershell", "Mozilla/5.0 (Windows NT 10.0; Microsoft Windows 10.0.19044; zh-CN) PowerShell/7.6.4", "", "t12d210700_76e208dd3e22_eeeeeeeeeeee"},
		{"curl", "curl/8.7.1", "", "t13d3110h2_e8a523a41297_ffffffffffff"},
	}

	keys := make(map[string]string, len(clients))
	for _, c := range clients {
		r := httptest.NewRequest(http.MethodGet, "https://app.example.com/", nil)
		r.Header.Set("User-Agent", c.ua)
		if c.lang != "" {
			r.Header.Set("Accept-Language", c.lang)
		}
		p := opentivec.ExtractClientProfile(r, c.ja4, "")
		res := er.Resolve("app.example.com", "100.64.0.1", true, "", p, now)
		if res.Anchor != opentivec.AnchorSoftShared || !res.Ambiguous {
			t.Fatalf("%s: expected soft_shared + ambiguous=true behind NAT, got anchor=%s ambiguous=%v", c.name, res.Anchor, res.Ambiguous)
		}
		if prev, dup := keys[res.EntityKey]; dup {
			t.Fatalf("merge error behind shared NAT: %s merged with %s into %s", c.name, prev, res.EntityKey)
		}
		keys[res.EntityKey] = c.name
	}
}

func TestEngineIdentityDriftVetoesTrust(t *testing.T) {
	now := time.Date(2026, 12, 12, 2, 0, 0, 0, time.UTC)
	var signals []opentivec.Signal
	eng, err := opentivec.NewEngine(opentivec.Config{
		Secret:      "drift-test-secret",
		Store:       memory.New(),
		JA4Resolver: opentivec.JA4HeaderResolver("X-JA4"),
		SubjectResolver: func(r *http.Request) string {
			return r.Header.Get("X-User")
		},
		SignalHandler: func(_ context.Context, _ *http.Request, sig opentivec.Signal) {
			signals = append(signals, sig)
		},
		Now: func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}

	// Legitimate user on macOS Chrome establishes baseline.
	req1 := httptest.NewRequest(http.MethodGet, "https://app.example.com/dashboard", nil)
	req1.RemoteAddr = "198.51.100.5:44321"
	req1.Header.Set("X-User", "alice")
	req1.Header.Set("X-JA4", "t13d1516h2_8daaf6152771_111111111111")
	req1.Header.Set("User-Agent", "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36")
	req1.Header.Set("Accept-Language", "zh-CN,zh;q=0.9")

	dec1, err := eng.Evaluate(httptest.NewRecorder(), req1)
	if err != nil {
		t.Fatal(err)
	}
	if dec1.Entity.DriftDetected {
		t.Fatalf("unexpected drift on first request: %+v", dec1.Entity)
	}
	if dec1.Trust.Level == opentivec.TrustNone {
		t.Fatalf("expected positive trust for clean verified user, got %+v", dec1.Trust)
	}

	// Same user's XHR with JA4c permutation stays clean (no false drift).
	now = now.Add(3 * time.Second)
	req2 := httptest.NewRequest(http.MethodPost, "https://app.example.com/api/items", nil)
	req2.RemoteAddr = "198.51.100.5:44322"
	req2.Header.Set("X-User", "alice")
	req2.Header.Set("X-JA4", "t13d1516h2_8daaf6152771_999999999999")
	req2.Header.Set("User-Agent", "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36")

	dec2, err := eng.Evaluate(httptest.NewRecorder(), req2)
	if err != nil {
		t.Fatal(err)
	}
	if dec2.Entity.DriftDetected || dec2.Trust.Level == opentivec.TrustNone {
		t.Fatalf("expected clean XHR with JA4c variation, got drift=%v trust=%+v", dec2.Entity.DriftDetected, dec2.Trust)
	}

	// Attacker steals alice's credential and replays from curl on Linux with a different TLS stack.
	now = now.Add(10 * time.Second)
	req3 := httptest.NewRequest(http.MethodPost, "https://app.example.com/api/export", nil)
	req3.RemoteAddr = "198.51.100.99:55555"
	req3.Header.Set("X-User", "alice")
	req3.Header.Set("X-JA4", "t13d3110h2_e8a523a41297_aaaaaaaaaaaa")
	req3.Header.Set("User-Agent", "curl/8.7.1")

	dec3, err := eng.Evaluate(httptest.NewRecorder(), req3)
	if err != nil {
		t.Fatal(err)
	}
	if !dec3.Entity.DriftDetected {
		t.Fatalf("expected identity drift on stolen credential replay, got %+v", dec3.Entity)
	}
	if dec3.Trust.Level != opentivec.TrustNone {
		t.Fatalf("expected identity_drift to veto trust to TrustNone, got %+v", dec3.Trust)
	}
	foundSignal := false
	for _, s := range signals {
		if s.Name == opentivec.SignalIdentityDrift {
			foundSignal = true
			break
		}
	}
	if !foundSignal {
		t.Fatalf("expected SignalIdentityDrift callback, got %+v", signals)
	}
}

func TestResolverTracksNewStrongIdentitiesWhenFull(t *testing.T) {
	er := opentivec.NewEntityResolver(opentivec.ResolverConfig{MaxStrongProfiles: 2})
	now := time.Date(2026, 12, 12, 2, 0, 0, 0, time.UTC)
	resolve := func(id, os string) opentivec.ResolvedEntity {
		now = now.Add(time.Second)
		return er.Resolve("app", "", false, id, opentivec.ClientProfile{OSFamily: os}, now)
	}

	resolve("sub:a", "macos")
	resolve("sub:b", "macos")
	resolve("sub:a", "macos") // leaves sub:b as the least recently seen
	resolve("sub:c", "macos")
	for _, id := range []string{"sub:a", "sub:c"} {
		if res := resolve(id, "linux"); !res.DriftDetected {
			t.Errorf("%s: drift not detected, want its baseline tracked", id)
		}
	}
	if res := resolve("sub:b", "linux"); res.DriftDetected {
		t.Error("sub:b: drift detected, want its baseline evicted")
	}
}

func TestResolverKeepsSoftEntityStableWhenFull(t *testing.T) {
	er := opentivec.NewEntityResolver(opentivec.ResolverConfig{MaxBuckets: 2})
	now := time.Date(2026, 12, 12, 2, 0, 0, 0, time.UTC)
	resolve := func(ip string) string {
		now = now.Add(time.Second)
		return er.Resolve("app", ip, false, "", opentivec.ClientProfile{OSFamily: "macos"}, now).EntityKey
	}

	first := resolve("192.0.2.1")
	resolve("192.0.2.2")
	if got := resolve("192.0.2.1"); got != first {
		t.Fatalf("entity key changed from %s to %s", first, got)
	}
	added := resolve("192.0.2.3")
	if got := resolve("192.0.2.3"); got != added {
		t.Errorf("new address: entity key changed from %s to %s", added, got)
	}
	if got := resolve("192.0.2.1"); got != first {
		t.Errorf("recently seen address: entity key changed from %s to %s", first, got)
	}
}

func TestStrictDriftLanguageFallback(t *testing.T) {
	for _, tc := range []struct {
		base, next string
		want       bool
	}{
		{"zh,en", "zh", false},
		{"zh,en,it", "zh,it,en", false},
		{"zh-CN", "zh", false},
		{"zh-CN,zh;q=0.9,en;q=0.8", "zh", false},
		{"zh", "zh,it", true},
		{"zh,en", "en", true},
		{"zh", "ru", true},
	} {
		a, b := opentivec.ClientProfile{PrimaryLang: tc.base}, opentivec.ClientProfile{PrimaryLang: tc.next}
		for _, p := range [][2]opentivec.ClientProfile{{a, b}, {b, a}} {
			if got, reason := p[0].StrictDrift(p[1]); got != tc.want || got && reason != "drift_lang" {
				t.Errorf("%q to %q: drift = %t (%q), want %t", p[0].PrimaryLang, p[1].PrimaryLang, got, reason, tc.want)
			}
		}
	}
}

func TestEngineIdentityDriftChecksAllStrongIdentifiers(t *testing.T) {
	const (
		secret    = "drift-all-strong-ids"
		host      = "app.example.com"
		chromeJA4 = "t13d1516h2_8daaf6152771_111111111111"
		chromeUA  = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36"
		curlJA4   = "t13d3110h2_e8a523a41297_aaaaaaaaaaaa"
		curlUA    = "curl/8.7.1"
	)

	newReq := func(user, apiKey, ja4, ua string, cookie *http.Cookie) *http.Request {
		r := httptest.NewRequest(http.MethodGet, "https://"+host+"/", nil)
		r.RemoteAddr = "198.51.100.10:1234"
		if user != "" {
			r.Header.Set("X-User", user)
		}
		if apiKey != "" {
			r.Header.Set("X-API-Key", apiKey)
		}
		if ja4 != "" {
			r.Header.Set("X-JA4", ja4)
		}
		if ua != "" {
			r.Header.Set("User-Agent", ua)
		}
		if cookie != nil {
			r.AddCookie(cookie)
		}
		return r
	}

	newEng := func(now *time.Time, signals *[]opentivec.Signal) *opentivec.Engine {
		t.Helper()
		eng, err := opentivec.NewEngine(opentivec.Config{
			Secret:          secret,
			Store:           memory.New(),
			JA4Resolver:     opentivec.JA4HeaderResolver("X-JA4"),
			SubjectResolver: func(r *http.Request) string { return r.Header.Get("X-User") },
			IdentifierExtractors: []opentivec.IdentifierExtractor{
				func(r *http.Request) []opentivec.Identifier {
					if key := r.Header.Get("X-API-Key"); key != "" {
						return []opentivec.Identifier{{
							Kind:   "api_key",
							Digest: opentivec.IdentityDigest(secret, "api_key", key),
						}}
					}
					return nil
				},
			},
			SignalHandler: func(_ context.Context, _ *http.Request, sig opentivec.Signal) {
				if signals != nil {
					*signals = append(*signals, sig)
				}
			},
			Now: func() time.Time { return *now },
		})
		if err != nil {
			t.Fatal(err)
		}
		return eng
	}

	issueDeviceCookie := func(issued time.Time) *http.Cookie {
		tok, _ := opentivec.SealDeviceTokenClaims(secret, opentivec.SiteScope(host), opentivec.DeviceTokenClaims{
			DeviceID:  opentivec.NewDeviceID(),
			IssuedAt:  issued,
			ExpiresAt: issued.Add(24 * time.Hour),
		})
		return &http.Cookie{Name: opentivec.DefaultDeviceCookieName, Value: tok}
	}

	t.Run("secondary device drift detected alongside another subject", func(t *testing.T) {
		now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
		var signals []opentivec.Signal
		eng := newEng(&now, &signals)
		devCookie := issueDeviceCookie(now.Add(-2 * time.Hour))

		// Establish baseline on the device anonymously.
		dec1, err := eng.Evaluate(httptest.NewRecorder(), newReq("", "", chromeJA4, chromeUA, devCookie))
		if err != nil || dec1.Entity.DriftDetected {
			t.Fatalf("baseline request: drift=%t err=%v", dec1.Entity.DriftDetected, err)
		}

		// Present the same device with a different subject from a mismatched client stack.
		now = now.Add(time.Minute)
		dec2, err := eng.Evaluate(httptest.NewRecorder(), newReq("other-user", "", curlJA4, curlUA, devCookie))
		if err != nil {
			t.Fatal(err)
		}
		wantKey := "strong:" + opentivec.KindSubject + ":" + opentivec.IdentityDigest(secret, opentivec.KindSubject, "other-user")
		if dec2.Entity.EntityKey != wantKey {
			t.Fatalf("EntityKey = %q, want %q", dec2.Entity.EntityKey, wantKey)
		}
		if !dec2.Entity.DriftDetected || dec2.Entity.DriftReason != "drift_ja4" {
			t.Fatalf("expected device drift alongside subject, got entity=%+v", dec2.Entity)
		}
		if !slices.Contains(dec2.Signals, opentivec.SignalIdentityDrift) {
			t.Fatalf("expected SignalIdentityDrift in dec.Signals, got %v", dec2.Signals)
		}
		if dec2.Trust.Level != opentivec.TrustNone {
			t.Fatalf("expected TrustNone on identity drift, got %+v", dec2.Trust)
		}
		if !slices.ContainsFunc(signals, func(s opentivec.Signal) bool { return s.Name == opentivec.SignalIdentityDrift }) {
			t.Fatalf("expected SignalIdentityDrift callback, got %+v", signals)
		}
	})

	t.Run("logged-in request establishes baseline for device identifier", func(t *testing.T) {
		now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
		eng := newEng(&now, nil)
		devCookie := issueDeviceCookie(now.Add(-2 * time.Hour))

		// Authenticated request establishes baselines for both subject and device.
		dec1, err := eng.Evaluate(httptest.NewRecorder(), newReq("alice", "", chromeJA4, chromeUA, devCookie))
		if err != nil || dec1.Entity.DriftDetected {
			t.Fatalf("authenticated request: drift=%t err=%v", dec1.Entity.DriftDetected, err)
		}

		// Anonymous request carrying the device from a different stack must detect drift
		// without overwriting the device baseline.
		now = now.Add(time.Minute)
		dec2, err := eng.Evaluate(httptest.NewRecorder(), newReq("", "", curlJA4, curlUA, devCookie))
		if err != nil {
			t.Fatal(err)
		}
		if !dec2.Entity.DriftDetected || dec2.Trust.Level != opentivec.TrustNone {
			t.Fatalf("expected drift on mismatched anonymous device request, got entity=%+v trust=%+v", dec2.Entity, dec2.Trust)
		}

		// Original browser visiting anonymously stays clean.
		now = now.Add(time.Minute)
		dec3, err := eng.Evaluate(httptest.NewRecorder(), newReq("", "", chromeJA4, chromeUA, devCookie))
		if err != nil {
			t.Fatal(err)
		}
		if dec3.Entity.DriftDetected {
			t.Fatalf("original stack reported as drift after rejected mismatch: %+v", dec3.Entity)
		}
	})

	t.Run("custom strong identifier drift detected alongside subject", func(t *testing.T) {
		now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
		eng := newEng(&now, nil)

		dec1, err := eng.Evaluate(httptest.NewRecorder(), newReq("", "key-1", chromeJA4, chromeUA, nil))
		if err != nil || dec1.Entity.DriftDetected {
			t.Fatalf("baseline request: drift=%t err=%v", dec1.Entity.DriftDetected, err)
		}

		now = now.Add(time.Minute)
		dec2, err := eng.Evaluate(httptest.NewRecorder(), newReq("other-user", "key-1", curlJA4, curlUA, nil))
		if err != nil {
			t.Fatal(err)
		}
		if !strings.HasPrefix(dec2.Entity.EntityKey, "strong:"+opentivec.KindSubject+":") {
			t.Fatalf("unexpected EntityKey %q", dec2.Entity.EntityKey)
		}
		if !dec2.Entity.DriftDetected || dec2.Entity.DriftReason != "drift_ja4" || dec2.Trust.Level != opentivec.TrustNone {
			t.Fatalf("expected custom strong ID drift, got entity=%+v trust=%+v", dec2.Entity, dec2.Trust)
		}
	})
}

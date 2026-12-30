package opentivec_test

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/yaklang/opentivec"
	"github.com/yaklang/opentivec/store/memory"
)

// deviceBrowser stores cookies as browsers do: a host-only cookie and a parent domain cookie
// are separate even on the parent domain itself, which net/http/cookiejar does not model.
// A rewritten cookie keeps its position in the Cookie header (RFC 6265) or moves to the end.
type deviceBrowser struct {
	cookies       []*http.Cookie // Domain is "host" for a host-only cookie, ".domain" otherwise
	moveRewritten bool
}

func (b *deviceBrowser) store(host string, cookies []*http.Cookie) {
	for _, c := range cookies {
		if c.Domain == "" {
			c.Domain = host
		} else {
			c.Domain = "." + c.Domain
		}
		i := slices.IndexFunc(b.cookies, func(old *http.Cookie) bool { return old.Domain == c.Domain })
		if i >= 0 && !b.moveRewritten && c.MaxAge >= 0 {
			b.cookies[i] = c
			continue
		}
		if i >= 0 {
			b.cookies = slices.Delete(b.cookies, i, i+1)
		}
		if c.MaxAge >= 0 {
			b.cookies = append(b.cookies, c)
		}
	}
}

func (b *deviceBrowser) request(host string) *http.Request {
	req := httptest.NewRequest(http.MethodGet, "https://"+host+"/", nil)
	for _, c := range b.cookies {
		if c.Domain == host || strings.HasSuffix("."+host, c.Domain) && c.Domain[0] == '.' {
			req.AddCookie(c)
		}
	}
	return req
}

// Two sites issued a device each before CookieDomains was configured.
func TestCookieDomainMigrationKeepsEveryDeviceBan(t *testing.T) {
	const secret = "secret"
	hostB := "b.example.com"
	for _, hostA := range []string{"a.example.com", "example.com"} {
		for _, twins := range [][]string{nil, {hostA}, {hostB}, {hostA, hostB}} {
			for _, banned := range [][]string{{hostA}, {hostA, hostB}} {
				for _, visits := range [][]string{
					{hostA, hostB, hostA},
					{hostB, hostA, hostA},
					{hostA, hostB, hostA, hostB},
					{hostB, hostA, hostB, hostA},
				} {
					for _, move := range []bool{false, true} {
						name := fmt.Sprintf("a=%s/twins=%v/banned=%v/visits=%v/move=%t", hostA, twins, banned, visits, move)
						t.Run(name, func(t *testing.T) {
							now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
							st := memory.New()
							eng, err := opentivec.NewEngine(opentivec.Config{
								Secret: secret, Store: st, CookieDomains: []string{"example.com"},
								Now: func() time.Time { return now },
							})
							if err != nil {
								t.Fatal(err)
							}
							browser := deviceBrowser{moveRewritten: move}
							for _, host := range []string{hostA, hostB} {
								tok, claims := opentivec.SealDeviceTokenClaims(secret, host, opentivec.DeviceTokenClaims{
									DeviceID: opentivec.NewDeviceID(), IssuedAt: now.Add(-time.Hour), ExpiresAt: now.Add(24 * time.Hour),
								})
								browser.store(host, []*http.Cookie{{Name: opentivec.DefaultDeviceCookieName, Value: tok}})
								dev := opentivec.Identifier{Kind: opentivec.KindDevice, Digest: opentivec.IdentityDigest(secret, opentivec.KindDevice, claims.DeviceID)}
								if slices.Contains(twins, host) {
									owner := opentivec.Owner(host, "")
									if err := st.MarkRecovered(t.Context(), owner, dev.Digest, opentivec.TokenDigest(secret, claims.TokenID), claims.IssuedAt, claims.ExpiresAt); err != nil {
										t.Fatal(err)
									}
									// The original credential is still in use.
									if _, err := st.CheckTwin(t.Context(), owner, dev.Digest, "original", claims.IssuedAt.Add(-time.Hour), now); err != nil {
										t.Fatal(err)
									}
								}
								if slices.Contains(banned, host) {
									if _, err := eng.BanIdentifiers(t.Context(), opentivec.Ban{Host: host}, []opentivec.Identifier{dev}, false, false, 12*time.Hour); err != nil {
										t.Fatal(err)
									}
								}
							}

							devices, splits := map[string]string{}, map[string]int{}
							for i, host := range visits {
								now = now.Add(time.Minute)
								req := browser.request(host)
								req.RemoteAddr = fmt.Sprintf("203.0.%d.7:1234", i)
								rec := httptest.NewRecorder()
								dec, err := eng.Evaluate(rec, req)
								if err != nil {
									t.Fatal(err)
								}
								_, ensured := eng.EnsureDevice(rec, req, "", nil)
								browser.store(host, rec.Result().Cookies())

								if want := !slices.Contains(banned, host); dec.Allowed != want {
									t.Errorf("visit %d to %s: allowed = %t, want %t", i, host, dec.Allowed, want)
								}
								if first := devices[host]; ensured != dec.DeviceID || first != "" && first != ensured {
									t.Errorf("visit %d to %s: device changed: first=%q decision=%q ensured=%q", i, host, first, dec.DeviceID, ensured)
								}
								devices[host] = ensured
								if dec.TwinSplit {
									splits[host]++
								}
							}
							for _, host := range []string{hostA, hostB} {
								want := 0
								if slices.Contains(twins, host) {
									want = 1
								}
								if splits[host] != want {
									t.Errorf("%s: %d twin splits, want %d", host, splits[host], want)
								}
							}
						})
					}
				}
			}
		}
	}
}

// A device shared through the parent domain is new to a site until it reports there, so the site
// first looks for a flagged device of its own.
func TestSharedDeviceRecoversFlaggedDeviceOfSite(t *testing.T) {
	const secret, siteB = "hardening-secret", "b.example.com"
	for _, siteA := range []string{"a.example.com", "example.com"} {
		for _, tc := range []struct {
			name    string
			seed    string // machine that visits with the shared credential
			known   bool   // the shared device reported on site A before the ban
			restore bool   // the credential arrives as a local copy
			unban   bool
			recover bool
		}{
			{name: "cookie", seed: "machine", recover: true},
			{name: "local copy", seed: "machine", restore: true, recover: true},
			{name: "other machine", seed: "other"},
			{name: "known device", seed: "machine", known: true},
			{name: "no ban", seed: "machine", unban: true},
		} {
			t.Run(siteA+"/"+tc.name, func(t *testing.T) {
				now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
				eng, err := opentivec.NewEngine(opentivec.Config{
					Secret: secret, Store: memory.New(), CookieDomains: []string{"example.com"},
					Now: func() time.Time { return now },
				})
				if err != nil {
					t.Fatal(err)
				}
				report := func(b *deviceBrowser, host, seed, restore string) (string, string, string) {
					t.Helper()
					now = now.Add(time.Second)
					req := b.request(host)
					rec := httptest.NewRecorder()
					tok, claims, source, _, err := eng.ProcessFingerReport(rec, req, restore, reportFeatures(t, eng, req, seed, nil))
					if err != nil {
						t.Fatal(err)
					}
					b.store(host, rec.Result().Cookies())
					return tok, claims.DeviceID, source
				}
				evaluate := func(b *deviceBrowser, host string) opentivec.Decision {
					t.Helper()
					now = now.Add(time.Second)
					dec, err := eng.Evaluate(httptest.NewRecorder(), b.request(host))
					if err != nil {
						t.Fatal(err)
					}
					return dec
				}

				var first, second deviceBrowser
				_, deviceA, _ := report(&first, siteA, "machine", "")
				tokB, deviceB, source := report(&second, siteB, tc.seed, "")
				if source != opentivec.SourceFresh || deviceB == deviceA {
					t.Fatalf("report on %s: source=%q device=%q", siteB, source, deviceB)
				}
				if tc.known {
					report(&second, siteA, tc.seed, "")
				}
				if !tc.unban {
					dev := opentivec.Identifier{Kind: opentivec.KindDevice, Digest: opentivec.IdentityDigest(secret, opentivec.KindDevice, deviceA)}
					if _, err := eng.BanIdentifiers(t.Context(), opentivec.Ban{Host: siteA}, []opentivec.Identifier{dev}, false, false, time.Hour); err != nil {
						t.Fatal(err)
					}
				}

				restore := ""
				if tc.restore {
					second, restore = deviceBrowser{}, tokB
				}
				want := deviceB
				if tc.recover {
					want = deviceA
				}
				_, got, source := report(&second, siteA, tc.seed, restore)
				if got != want || (source == opentivec.SourceRecover) != tc.recover {
					t.Fatalf("report on %s: source=%q device=%q, want %q", siteA, source, got, want)
				}
				// Later reports keep the identity.
				if _, got, source := report(&second, siteA, tc.seed, ""); got != want || source != opentivec.SourceCookie {
					t.Fatalf("next report on %s: source=%q device=%q, want %q", siteA, source, got, want)
				}
				if dec := evaluate(&second, siteA); dec.DeviceID != want || dec.Allowed == tc.recover {
					t.Fatalf("%s: device=%q allowed=%t", siteA, dec.DeviceID, dec.Allowed)
				}
				if tc.restore {
					return
				}
				// The other subdomain still sees the shared device.
				if dec := evaluate(&second, siteB); dec.DeviceID != deviceB || !dec.Allowed {
					t.Fatalf("%s: device=%q allowed=%t, want %q", siteB, dec.DeviceID, dec.Allowed, deviceB)
				}
			})
		}
	}
}

// Without the lookups, a shared device that is new to a site cannot be told from a flagged one.
func TestSharedDeviceLookupErrorIssuesNoIdentity(t *testing.T) {
	for _, failing := range []string{"RecoverFingerprint", "Flagged"} {
		t.Run(failing, func(t *testing.T) {
			const secret, siteA = "hardening-secret", "a.example.com"
			now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
			st := &recoveryFailStore{Store: memory.New()}
			eng, err := opentivec.NewEngine(opentivec.Config{
				Secret: secret, Store: st, CookieDomains: []string{"example.com"},
				Now: func() time.Time { return now },
			})
			if err != nil {
				t.Fatal(err)
			}
			var first, second deviceBrowser
			req := first.request(siteA)
			feats := reportFeatures(t, eng, req, "machine", nil)
			if _, _, _, _, err := eng.ProcessFingerReport(httptest.NewRecorder(), req, "", feats); err != nil {
				t.Fatal(err)
			}
			tok := opentivec.SealDeviceToken(secret, "example.com", opentivec.NewDeviceID(), now.Add(time.Hour))
			second.store(siteA, []*http.Cookie{{Name: opentivec.DefaultDeviceCookieName, Value: tok, Domain: "example.com"}})

			st.failing = failing
			rec := httptest.NewRecorder()
			got, claims, source, _, err := eng.ProcessFingerReport(rec, second.request(siteA), "", feats)
			if err != nil || source != opentivec.SourceRecoverDenied || got != "" || claims.DeviceID != "" || len(rec.Result().Cookies()) != 0 {
				t.Fatalf("source=%q device=%q err=%v, want %q and no credential", source, claims.DeviceID, err, opentivec.SourceRecoverDenied)
			}
		})
	}
}

// sharedDeviceSite is a site with a flagged device and a browser of the same machine that holds
// a credential from another subdomain, issued a day earlier.
type sharedDeviceSite struct {
	t       *testing.T
	eng     *opentivec.Engine
	st      *recoveryFailStore
	now     time.Time
	browser deviceBrowser
	flagged string
	shared  string
}

const sharedSiteSecret, sharedSiteHost = "hardening-secret", "a.example.com"

func newSharedDeviceSite(t *testing.T) *sharedDeviceSite {
	t.Helper()
	s := &sharedDeviceSite{t: t, st: &recoveryFailStore{Store: memory.New()}, now: time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)}
	eng, err := opentivec.NewEngine(opentivec.Config{
		Secret: sharedSiteSecret, Store: s.st, CookieDomains: []string{"example.com"},
		Now: func() time.Time { return s.now },
	})
	if err != nil {
		t.Fatal(err)
	}
	s.eng = eng
	s.shared, _ = s.report(&s.browser, "b.example.com")
	s.now = s.now.Add(25 * time.Hour)
	s.flagged, _ = s.report(&deviceBrowser{}, sharedSiteHost)
	return s
}

func (s *sharedDeviceSite) report(b *deviceBrowser, host string) (device, source string) {
	s.t.Helper()
	s.now = s.now.Add(time.Second)
	req := b.request(host)
	rec := httptest.NewRecorder()
	_, claims, source, _, err := s.eng.ProcessFingerReport(rec, req, "", reportFeatures(s.t, s.eng, req, "machine", nil))
	if err != nil {
		s.t.Fatal(err)
	}
	b.store(host, rec.Result().Cookies())
	return claims.DeviceID, source
}

func (s *sharedDeviceSite) ban(device string, ttl time.Duration) {
	s.t.Helper()
	dev := opentivec.Identifier{Kind: opentivec.KindDevice, Digest: opentivec.IdentityDigest(sharedSiteSecret, opentivec.KindDevice, device)}
	if _, err := s.eng.BanIdentifiers(s.t.Context(), opentivec.Ban{Host: sharedSiteHost}, []opentivec.Identifier{dev}, false, false, ttl); err != nil {
		s.t.Fatal(err)
	}
}

func (s *sharedDeviceSite) evaluate(host string) opentivec.Decision {
	s.t.Helper()
	dec, err := s.eng.Evaluate(httptest.NewRecorder(), s.browser.request(host))
	if err != nil {
		s.t.Fatal(err)
	}
	return dec
}

// The age of a shared credential says nothing about a site that has not seen the device.
func TestSharedDeviceEarnsNoTrustBeforeFirstReport(t *testing.T) {
	s := newSharedDeviceSite(t)
	if dec := s.evaluate("b.example.com"); dec.Trust.Level != opentivec.TrustLow {
		t.Fatalf("issuing site: trust=%+v, want %q", dec.Trust, opentivec.TrustLow)
	}
	if dec := s.evaluate(sharedSiteHost); !dec.Allowed || dec.DeviceID != s.shared || dec.Trust.Level != opentivec.TrustNone {
		t.Fatalf("new site: allowed=%t device=%q trust=%+v, want %q without trust", dec.Allowed, dec.DeviceID, dec.Trust, s.shared)
	} else if in := opentivec.EgressInputFromDecision(dec, opentivec.RiskSnapshot{}, opentivec.EvidenceAmbiguous, s.now, nil); in.DeviceAge != 0 {
		t.Fatalf("new site: egress policy sees device age %s", in.DeviceAge)
	}
	// Nothing is flagged, so the report makes the shared device known to the site.
	if got, source := s.report(&s.browser, sharedSiteHost); got != s.shared || source != opentivec.SourceCookie {
		t.Fatalf("report: source=%q device=%q, want %q", source, got, s.shared)
	}
	if dec := s.evaluate(sharedSiteHost); dec.Trust.Level != opentivec.TrustLow {
		t.Fatalf("known site: trust=%+v, want %q", dec.Trust, opentivec.TrustLow)
	}
}

func TestSharedDeviceTakesOverBansWhenRecoveryIsFull(t *testing.T) {
	s := newSharedDeviceSite(t)
	s.ban(s.flagged, time.Hour)
	denied := false
	for range 20 {
		if _, source := s.report(&deviceBrowser{}, sharedSiteHost); source == opentivec.SourceRecoverDenied {
			denied = true
			break
		}
	}
	if !denied {
		t.Fatal("recovery slots never filled up")
	}
	if got, source := s.report(&s.browser, sharedSiteHost); got != "" || source != opentivec.SourceRecoverDenied {
		t.Fatalf("report: source=%q device=%q, want %q", source, got, opentivec.SourceRecoverDenied)
	}
	if dec := s.evaluate(sharedSiteHost); dec.Allowed || dec.DeviceID != s.shared {
		t.Fatalf("allowed=%t device=%q, want %q banned", dec.Allowed, dec.DeviceID, s.shared)
	}
	if dec := s.evaluate("b.example.com"); !dec.Allowed {
		t.Fatal("the ban reached another subdomain")
	}
	s.now = s.now.Add(time.Hour)
	if dec := s.evaluate(sharedSiteHost); !dec.Allowed {
		t.Fatal("the ban outlived the one of the flagged device")
	}
}

func TestSharedDeviceRecoversAfterLookupError(t *testing.T) {
	s := newSharedDeviceSite(t)
	s.ban(s.flagged, time.Hour)
	s.st.failing = "RecoverFingerprint"
	if _, source := s.report(&s.browser, sharedSiteHost); source != opentivec.SourceRecoverDenied {
		t.Fatalf("report during the outage: source=%q", source)
	}
	if dec := s.evaluate(sharedSiteHost); dec.Trust.Level != opentivec.TrustNone {
		t.Fatalf("trust=%+v, want none", dec.Trust)
	}
	s.st.failing = ""
	if got, source := s.report(&s.browser, sharedSiteHost); got != s.flagged || source != opentivec.SourceRecover {
		t.Fatalf("report after the outage: source=%q device=%q, want %q", source, got, s.flagged)
	}
	if dec := s.evaluate(sharedSiteHost); dec.Allowed {
		t.Fatal("the flagged device is allowed")
	}
}

// Bans of the shared device on the site neither stop the recovery nor get lost through it.
func TestSharedDeviceWithOwnBanRecoversFlaggedDevice(t *testing.T) {
	for _, tc := range []struct {
		name            string
		flagged, shared time.Duration
		wait            time.Duration // before the report
	}{
		{"expired shared ban", 2 * time.Hour, time.Minute, 2 * time.Minute},
		{"shorter shared ban", 2 * time.Hour, 10 * time.Minute, 0},
		{"longer shared ban", 10 * time.Minute, 2 * time.Hour, 0},
		{"expired flagged ban", time.Minute, 2 * time.Hour, 2 * time.Minute},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := newSharedDeviceSite(t)
			s.ban(s.flagged, tc.flagged)
			s.ban(s.shared, tc.shared)
			start := s.now
			s.now = s.now.Add(tc.wait)
			if got, source := s.report(&s.browser, sharedSiteHost); got != s.flagged || source != opentivec.SourceRecover {
				t.Fatalf("report: source=%q device=%q, want %q", source, got, s.flagged)
			}
			for _, step := range []struct {
				after   time.Duration
				allowed bool
			}{{tc.wait + time.Minute, false}, {time.Hour, false}, {2*time.Hour + time.Minute, true}} {
				s.now = start.Add(step.after)
				if dec := s.evaluate(sharedSiteHost); dec.Allowed != step.allowed || dec.DeviceID != s.flagged {
					t.Fatalf("after %s: allowed=%t device=%q, want allowed=%t device=%q", step.after, dec.Allowed, dec.DeviceID, step.allowed, s.flagged)
				}
			}
		})
	}
}

func TestNestedCookieDomainsAcceptParentDomainToken(t *testing.T) {
	const secret = "nested-domain-secret"

	t.Run("adding more specific subdomain preserves existing parent token", func(t *testing.T) {
		now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
		st := memory.New()
		oldEng, err := opentivec.NewEngine(opentivec.Config{
			Secret:        secret,
			Store:         st,
			CookieDomains: []string{"example.com"},
			Now:           func() time.Time { return now },
		})
		if err != nil {
			t.Fatal(err)
		}

		var browser deviceBrowser
		req1 := browser.request("app.example.com")
		rec1 := httptest.NewRecorder()
		feats := reportFeatures(t, oldEng, req1, "machine-a", nil)
		_, claims1, src1, _, err := oldEng.ProcessFingerReport(rec1, req1, "", feats)
		if err != nil || src1 != opentivec.SourceFresh {
			t.Fatalf("initial report: src=%q err=%v", src1, err)
		}
		browser.store("app.example.com", rec1.Result().Cookies())

		devID := opentivec.Identifier{Kind: opentivec.KindDevice, Digest: opentivec.IdentityDigest(secret, opentivec.KindDevice, claims1.DeviceID)}
		if _, err := oldEng.BanIdentifiers(t.Context(), opentivec.Ban{Host: "app.example.com"}, []opentivec.Identifier{devID}, false, false, time.Hour); err != nil {
			t.Fatal(err)
		}

		newEng, err := opentivec.NewEngine(opentivec.Config{
			Secret:        secret,
			Store:         st,
			CookieDomains: []string{"example.com", "app.example.com"},
			Now:           func() time.Time { return now },
		})
		if err != nil {
			t.Fatal(err)
		}

		now = now.Add(time.Minute)
		dec, err := newEng.Evaluate(httptest.NewRecorder(), browser.request("app.example.com"))
		if err != nil {
			t.Fatal(err)
		}
		if dec.DeviceID != claims1.DeviceID || dec.Allowed || len(dec.Hits) == 0 {
			t.Fatalf("Evaluate after adding subdomain: dev=%q allowed=%t hits=%d, want dev=%q banned", dec.DeviceID, dec.Allowed, len(dec.Hits), claims1.DeviceID)
		}

		rec2 := httptest.NewRecorder()
		_, claims2, src2, _, err := newEng.ProcessFingerReport(rec2, browser.request("app.example.com"), "", feats)
		if err != nil {
			t.Fatal(err)
		}
		if src2 != opentivec.SourceCookie || claims2.DeviceID != claims1.DeviceID || len(rec2.Result().Cookies()) != 0 {
			t.Fatalf("report after adding subdomain: src=%q dev=%q cookies=%d, want cookie %q with 0 new cookies", src2, claims2.DeviceID, len(rec2.Result().Cookies()), claims1.DeviceID)
		}
	})

	t.Run("static nested domains keep tenant ban across subdomains", func(t *testing.T) {
		now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
		st := memory.New()
		eng, err := opentivec.NewEngine(opentivec.Config{
			Secret:         secret,
			Store:          st,
			CookieDomains:  []string{"example.com", "app.example.com"},
			TenantResolver: func(*http.Request) string { return "tenant-1" },
			TenantScopeBan: true,
			Now:            func() time.Time { return now },
		})
		if err != nil {
			t.Fatal(err)
		}

		var browser deviceBrowser
		reqB := browser.request("b.example.com")
		recB := httptest.NewRecorder()
		_, claimsB, srcB, _, err := eng.ProcessFingerReport(recB, reqB, "", reportFeatures(t, eng, reqB, "machine-b", nil))
		if err != nil || srcB != opentivec.SourceFresh {
			t.Fatalf("report on b.example.com: src=%q err=%v", srcB, err)
		}
		browser.store("b.example.com", recB.Result().Cookies())

		devID := opentivec.Identifier{Kind: opentivec.KindDevice, Digest: opentivec.IdentityDigest(secret, opentivec.KindDevice, claimsB.DeviceID)}
		if _, err := eng.BanIdentifiers(t.Context(), opentivec.Ban{Host: "b.example.com", Tenant: "tenant-1", TenantScope: true}, []opentivec.Identifier{devID}, false, false, time.Hour); err != nil {
			t.Fatal(err)
		}

		for _, host := range []string{"app.example.com", "x.app.example.com"} {
			dec, err := eng.Evaluate(httptest.NewRecorder(), browser.request(host))
			if err != nil {
				t.Fatal(err)
			}
			if dec.DeviceID != claimsB.DeviceID || dec.Allowed || len(dec.Hits) == 0 {
				t.Fatalf("Evaluate on %s: dev=%q allowed=%t hits=%d, want dev=%q banned", host, dec.DeviceID, dec.Allowed, len(dec.Hits), claimsB.DeviceID)
			}
		}
	})

	t.Run("more specific scope wins regardless of cookie header order", func(t *testing.T) {
		now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
		eng, err := opentivec.NewEngine(opentivec.Config{
			Secret:        secret,
			Store:         memory.New(),
			CookieDomains: []string{"example.com", "app.example.com"},
			Now:           func() time.Time { return now },
		})
		if err != nil {
			t.Fatal(err)
		}
		exp := now.Add(time.Hour)
		devParent := opentivec.NewDeviceID()
		devSub := opentivec.NewDeviceID()
		devHost := opentivec.NewDeviceID()
		tokParent := opentivec.SealDeviceToken(secret, "example.com", devParent, exp)
		tokSub := opentivec.SealDeviceToken(secret, "app.example.com", devSub, exp)

		for _, host := range []string{"app.example.com", "x.app.example.com"} {
			hostScope := host
			if host == "app.example.com" {
				hostScope = "host-only:app.example.com"
			}
			tokHost := opentivec.SealDeviceToken(secret, hostScope, devHost, exp)

			for _, order := range [][]string{{tokParent, tokSub}, {tokSub, tokParent}} {
				req := httptest.NewRequest(http.MethodGet, "https://"+host+"/", nil)
				for _, tok := range order {
					req.AddCookie(&http.Cookie{Name: opentivec.DefaultDeviceCookieName, Value: tok})
				}
				dec, err := eng.Evaluate(httptest.NewRecorder(), req)
				if err != nil || dec.DeviceID != devSub {
					t.Fatalf("%s parent+sub: dev=%q err=%v, want %q", host, dec.DeviceID, err, devSub)
				}
			}

			for _, order := range [][]string{{tokParent, tokSub, tokHost}, {tokHost, tokSub, tokParent}} {
				req := httptest.NewRequest(http.MethodGet, "https://"+host+"/", nil)
				for _, tok := range order {
					req.AddCookie(&http.Cookie{Name: opentivec.DefaultDeviceCookieName, Value: tok})
				}
				dec, err := eng.Evaluate(httptest.NewRecorder(), req)
				if err != nil || dec.DeviceID != devHost {
					t.Fatalf("%s parent+sub+host: dev=%q err=%v, want %q", host, dec.DeviceID, err, devHost)
				}
			}
		}
	})

	t.Run("parent domain credential from sibling triggers shared device recovery on nested subdomain", func(t *testing.T) {
		now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
		eng, err := opentivec.NewEngine(opentivec.Config{
			Secret:        secret,
			Store:         memory.New(),
			CookieDomains: []string{"example.com", "app.example.com"},
			Now:           func() time.Time { return now },
		})
		if err != nil {
			t.Fatal(err)
		}
		report := func(b *deviceBrowser, host string) (string, string) {
			t.Helper()
			now = now.Add(time.Second)
			req := b.request(host)
			rec := httptest.NewRecorder()
			_, claims, src, _, err := eng.ProcessFingerReport(rec, req, "", reportFeatures(t, eng, req, "shared-machine", nil))
			if err != nil {
				t.Fatal(err)
			}
			b.store(host, rec.Result().Cookies())
			return claims.DeviceID, src
		}

		var first, second deviceBrowser
		devApp, _ := report(&first, "app.example.com")
		devB, srcB := report(&second, "b.example.com")
		if srcB != opentivec.SourceFresh || devB == devApp {
			t.Fatalf("report on b.example.com: src=%q dev=%q", srcB, devB)
		}
		now = now.Add(25 * time.Hour)
		banID := opentivec.Identifier{Kind: opentivec.KindDevice, Digest: opentivec.IdentityDigest(secret, opentivec.KindDevice, devApp)}
		if _, err := eng.BanIdentifiers(t.Context(), opentivec.Ban{Host: "app.example.com"}, []opentivec.Identifier{banID}, false, false, time.Hour); err != nil {
			t.Fatal(err)
		}

		if dec, err := eng.Evaluate(httptest.NewRecorder(), second.request("app.example.com")); err != nil || dec.DeviceID != devB || dec.Trust.Level != opentivec.TrustNone {
			t.Fatalf("pre-report Evaluate on app.example.com: dev=%q trust=%+v err=%v, want %q with TrustNone", dec.DeviceID, dec.Trust, err, devB)
		}
		got, src := report(&second, "app.example.com")
		if got != devApp || src != opentivec.SourceRecover {
			t.Fatalf("report on app.example.com: src=%q dev=%q, want recover %q", src, got, devApp)
		}
		if got2, src2 := report(&second, "app.example.com"); got2 != devApp || src2 != opentivec.SourceCookie {
			t.Fatalf("subsequent report on app.example.com: src=%q dev=%q, want cookie %q", src2, got2, devApp)
		}
		if dec, err := eng.Evaluate(httptest.NewRecorder(), second.request("app.example.com")); err != nil || dec.DeviceID != devApp || dec.Allowed {
			t.Fatalf("Evaluate on app.example.com after recovery: dev=%q allowed=%t err=%v", dec.DeviceID, dec.Allowed, err)
		}
		if dec, err := eng.Evaluate(httptest.NewRecorder(), second.request("b.example.com")); err != nil || dec.DeviceID != devB || !dec.Allowed {
			t.Fatalf("Evaluate on b.example.com after recovery: dev=%q allowed=%t err=%v", dec.DeviceID, dec.Allowed, err)
		}
	})
}

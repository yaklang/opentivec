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

package opentivec_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
	"time"

	"github.com/yaklang/opentivec"
	"github.com/yaklang/opentivec/store/memory"
)

func TestLiftedVisitorsAreLinkedAgain(t *testing.T) {
	for _, tc := range []struct {
		name       string
		hosts      []string
		sameEngine bool
		untilLift  time.Duration
		wait       time.Duration
	}{
		{"lift on the same engine", []string{"a.example"}, true, time.Second, time.Second},
		{"tenant lift across hosts", []string{"a.example", "b.example"}, true, time.Second, time.Second},
		{"lift on another engine", []string{"a.example"}, false, time.Second, time.Second},
		{"lift on another engine after its release mark", []string{"a.example"}, false, time.Second, 10 * time.Minute},
		{"lift on another engine in the same millisecond", []string{"a.example"}, false, 300 * time.Microsecond, time.Second},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			now := time.Date(2026, 12, 14, 12, 0, 0, 500_000, time.UTC)
			st := memory.New()
			newEngine := func() *opentivec.Engine {
				eng, err := opentivec.NewEngine(opentivec.Config{
					Secret:          "relink-secret",
					Store:           st,
					TenantScopeBan:  true,
					TenantResolver:  func(*http.Request) string { return "t1" },
					SubjectResolver: func(*http.Request) string { return "alice" },
					Now:             func() time.Time { return now },
				})
				if err != nil {
					t.Fatal(err)
				}
				return eng
			}
			serving := newEngine()
			lifting := serving
			if !tc.sameEngine {
				lifting = newEngine()
			}
			deviceID := opentivec.NewDeviceID()
			device := opentivec.Identifier{Kind: opentivec.KindDevice, Digest: opentivec.IdentityDigest("relink-secret", opentivec.KindDevice, deviceID)}
			request := func(host string) *http.Request {
				r := httptest.NewRequest(http.MethodGet, "http://"+host+"/", nil)
				r.AddCookie(&http.Cookie{
					Name:  opentivec.DefaultDeviceCookieName,
					Value: opentivec.SealDeviceToken("relink-secret", host, deviceID, now.Add(opentivec.DefaultDeviceLifetime)),
				})
				return r
			}
			visit := func() {
				t.Helper()
				for _, host := range tc.hosts {
					dec, err := serving.Evaluate(httptest.NewRecorder(), request(host))
					if err != nil || !dec.Allowed {
						t.Fatalf("visit %s: %+v err=%v", host, dec, err)
					}
				}
			}

			visit()
			now = now.Add(tc.untilLift)
			var entity string
			for _, host := range tc.hosts {
				var err error
				if entity, err = lifting.BanVisitor(ctx, request(host), "test", "", time.Hour); err != nil {
					t.Fatal(err)
				}
			}
			if err := lifting.LiftEntity(ctx, opentivec.TenantScope("t1"), entity); err != nil {
				t.Fatal(err)
			}
			now = now.Add(tc.wait)
			visit()

			for _, host := range tc.hosts {
				linked, err := st.Linked(ctx, opentivec.Owner(host, "t1"), []opentivec.Identifier{device}, nil, now)
				if err != nil {
					t.Fatal(err)
				}
				if !slices.ContainsFunc(linked, func(id opentivec.Identifier) bool { return id.Kind == opentivec.KindSubject }) {
					t.Errorf("%s: device is not linked to its subject again: %+v", host, linked)
				}
			}
		})
	}
}

func TestShortLivedLinksAreRenewedWhileVisitorIsActive(t *testing.T) {
	for _, ttl := range []time.Duration{5 * time.Minute, 10 * time.Minute, 15 * time.Minute} {
		t.Run(ttl.String(), func(t *testing.T) {
			const secret, host = "relink-secret", "a.example"
			now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
			st := memory.New()
			policy := opentivec.DefaultSpreadPolicy()
			policy.LinkRules = []opentivec.LinkRule{{From: opentivec.KindDevice, To: opentivec.KindSubject, TTL: ttl, BothWays: true}}
			eng, err := opentivec.NewEngine(opentivec.Config{
				Secret:          secret,
				Store:           st,
				SpreadPolicy:    &policy,
				SubjectResolver: func(*http.Request) string { return "alice" },
				Now:             func() time.Time { return now },
			})
			if err != nil {
				t.Fatal(err)
			}
			deviceID := opentivec.NewDeviceID()
			cookie := &http.Cookie{
				Name:  opentivec.DefaultDeviceCookieName,
				Value: opentivec.SealDeviceToken(secret, host, deviceID, now.Add(opentivec.DefaultDeviceLifetime)),
			}
			ends := []opentivec.Identifier{
				{Kind: opentivec.KindDevice, Digest: opentivec.IdentityDigest(secret, opentivec.KindDevice, deviceID)},
				{Kind: opentivec.KindSubject, Digest: opentivec.IdentityDigest(secret, opentivec.KindSubject, "alice")},
			}
			for minute := range 31 {
				if minute > 0 {
					for _, id := range ends {
						linked, err := st.Linked(t.Context(), opentivec.Owner(host, ""), []opentivec.Identifier{id}, nil, now)
						if err != nil {
							t.Fatal(err)
						}
						if len(linked) != 1 {
							t.Fatalf("minute %d: %s has links %+v, want one", minute, id.Kind, linked)
						}
					}
				}
				r := httptest.NewRequest(http.MethodGet, "http://"+host+"/", nil)
				r.AddCookie(cookie)
				if _, err := eng.Evaluate(httptest.NewRecorder(), r); err != nil {
					t.Fatal(err)
				}
				now = now.Add(time.Minute)
			}
		})
	}
}

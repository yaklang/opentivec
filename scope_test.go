package opentivec_test

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/yaklang/opentivec"
	"github.com/yaklang/opentivec/store/memory"
)

func TestSiteAndTenantScopesAreDistinct(t *testing.T) {
	for _, tc := range []struct{ host, tenant, want string }{
		{"App.Example.com:8080", "", "app.example.com:8080"},
		{"t", "", "t"},
		{"t.example:443", "", "t.example:443"},
		{"t:443", "", "site/t:443"},
		{" T:443 ", "", "site/t:443"},
		{"t:443", "443", "t:443"},
		{"app.example.com", "north", "t:north"},
	} {
		if got := opentivec.Owner(tc.host, tc.tenant); got != tc.want {
			t.Errorf("Owner(%q, %q) = %q, want %q", tc.host, tc.tenant, got, tc.want)
		}
		ban := opentivec.Ban{Host: tc.host, Tenant: tc.tenant, TenantScope: true}
		if got := ban.Scope(); got != tc.want {
			t.Errorf("%+v.Scope() = %q, want %q", ban, got, tc.want)
		}
	}
	if got := opentivec.SiteScope("T:443"); got != "t:443" {
		t.Errorf("SiteScope(%q) = %q, want %q", "T:443", got, "t:443")
	}
}

func TestIssuedDeviceTokenStaysValidOnShortHost(t *testing.T) {
	const secret = "0123456789abcdef0123456789abcdef"
	engine, err := opentivec.NewEngine(opentivec.Config{Secret: secret, Store: memory.New()})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	token, claims := opentivec.SealDeviceTokenClaims(secret, "t:443", opentivec.DeviceTokenClaims{
		DeviceID:  opentivec.NewDeviceID(),
		IssuedAt:  now.Add(-time.Hour),
		ExpiresAt: now.Add(time.Hour),
	})
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	r.Host = "t:443"
	_, got, source := engine.EnsureDeviceClaims(httptest.NewRecorder(), r, token, nil)
	if got.DeviceID != claims.DeviceID || source != opentivec.SourceRestore {
		t.Fatalf("device = %q source = %q, want %q from %q", got.DeviceID, source, claims.DeviceID, opentivec.SourceRestore)
	}
}

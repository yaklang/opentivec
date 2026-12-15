package opentivec_test

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/yaklang/opentivec"
	"github.com/yaklang/opentivec/fingerprint"
	"github.com/yaklang/opentivec/store/memory"
)

func TestSubjectTrustHistory(t *testing.T) {
	const secret = "subject-history-test"
	now := time.Unix(1_800_000_000, 0)
	subject, tenant := "Alice", ""
	e, err := opentivec.NewEngine(opentivec.Config{
		Secret: secret, Store: memory.New(), Now: func() time.Time { return now },
		SubjectResolver: func(*http.Request) string { return subject },
		TenantResolver:  func(*http.Request) string { return tenant },
	})
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodGet, "https://app.example.com:443/", nil)
	req.RemoteAddr = "" // Only the verified subject can trigger a history veto.
	ban := func() string {
		t.Helper()
		id, err := e.BanVisitor(t.Context(), req, "test", "test", time.Minute)
		if err != nil || id == "" {
			t.Fatalf("BanVisitor: id=%q err=%v", id, err)
		}
		return id
	}
	check := func(want string) {
		t.Helper()
		d, err := e.Evaluate(httptest.NewRecorder(), req)
		if err != nil {
			t.Fatal(err)
		}
		digest := opentivec.IdentityDigest(secret, opentivec.KindSubject, subject)
		if len(d.Identifiers) != 1 || d.Identifiers[0].Kind != opentivec.KindSubject ||
			d.Identifiers[0].Digest != digest || d.Identifiers[0].Label != digest[:8] {
			t.Fatalf("unexpected subject identifier: %+v", d.Identifiers)
		}
		blocked := want == "active_ban"
		if d.Allowed == blocked || (len(d.Hits) > 0) != blocked || d.Trust.VetoReason != want ||
			(want == "" && d.Trust.Level != opentivec.TrustMedium) ||
			(want != "" && (d.Trust.Level != opentivec.TrustNone || d.Trust.Score != 0)) {
			t.Errorf("host=%s tenant=%q subject=%q want veto %q, got allowed=%t hits=%d trust=%+v",
				req.Host, tenant, subject, want, d.Allowed, len(d.Hits), d.Trust)
		}
	}

	check("")
	ban()
	check("active_ban")
	now = now.Add(time.Minute)
	check("recent_ban_history")
	req.Host = "app.example.com:8443"
	check("")
	req.Host = "APP.EXAMPLE.COM:443"
	check("recent_ban_history")
	subject = "alice"
	check("")
	subject = "Alice"
	now = now.Add(7*24*time.Hour - time.Minute - time.Second)
	check("recent_ban_history")
	now = now.Add(time.Second)
	check("")

	tenant = "north"
	ban()
	now = now.Add(time.Minute)
	req.Host = "other.example.com"
	check("recent_ban_history")
	tenant = "south"
	check("")
	id := ban()
	if err := e.LiftEntity(t.Context(), opentivec.SiteScope(req.Host), id); err != nil {
		t.Fatal(err)
	}
	check("")
	tenant = "north"
	check("recent_ban_history")
}

func TestSubjectAccountRecovery(t *testing.T) {
	subject, tenant := "alice", "north"
	e, err := opentivec.NewEngine(opentivec.Config{
		Secret: "account-recovery-test", Store: memory.New(),
		SubjectResolver: func(*http.Request) string { return subject },
		TenantResolver:  func(*http.Request) string { return tenant },
	})
	if err != nil {
		t.Fatal(err)
	}
	fp := make(fingerprint.Features)
	for code := range fingerprint.Weights {
		fp[code] = code
	}
	req := httptest.NewRequest(http.MethodGet, "https://a.example.com/", nil)
	req.RemoteAddr = ""
	token, device := e.EnsureDevice(nil, req, "", nil)
	req.AddCookie(&http.Cookie{Name: opentivec.DefaultDeviceCookieName, Value: token})
	if _, err := e.RecordFingerprint(t.Context(), req, device, fp); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Evaluate(httptest.NewRecorder(), req); err != nil {
		t.Fatal(err)
	}

	// Without a cookie, restore token or IP, only the account link can match.
	other := httptest.NewRequest(http.MethodGet, "https://b.example.com/", nil)
	other.RemoteAddr = ""
	for _, tc := range []struct {
		subject, tenant string
		match           bool
	}{
		{"bob", "north", false},
		{"alice", "south", false},
		{"alice", "north", true},
	} {
		subject, tenant = tc.subject, tc.tenant
		_, got := e.EnsureDevice(nil, other, "", fp)
		if got == "" || (got == device) != tc.match {
			t.Errorf("subject=%q tenant=%q: expected recovery=%t", subject, tenant, tc.match)
		}
	}
}

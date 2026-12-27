package opentivec

import (
	"context"
	"fmt"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"slices"
	"testing"
	"time"

	"github.com/yaklang/opentivec/fingerprint"
	"github.com/yaklang/opentivec/telemetry"
)

type linkCall struct {
	owner    string
	a, b     Identifier
	ttl      time.Duration
	bothWays bool
}

type inheritCall struct {
	host, tenant string
	from, to     Identifier
}

type stubStore struct {
	hits       []Hit
	hitDigest  string // when set, hits apply only to lookups of this digest
	releasedMs int64
	lookupErr  error

	putBanCalls []struct {
		ban Ban
		ids []Identifier
	}
	putBanEntityID string

	linkedResult []Identifier
	lastSpreads  map[string][]string
	flagged      bool

	liftCalls []struct {
		scope, entityID string
	}
	listResult []BanRecord

	linkCalls    []linkCall
	inheritCalls []inheritCall

	churnResult        int
	storedFPs          int
	lastStoredNetwork  string
	lastStoreMatcher   fingerprint.Matcher
	lastRecoverMatcher fingerprint.Matcher

	recoverResult    RecoverMatch
	markErr          error
	markedRecovered  []string
	twinResult       bool
	busyEgress       bool
	egressCalls      int
	lastEgressDevice string
}

func (s *stubStore) PutBan(_ context.Context, ban Ban, ids []Identifier, _ time.Time) (string, error) {
	s.putBanCalls = append(s.putBanCalls, struct {
		ban Ban
		ids []Identifier
	}{ban: ban, ids: ids})
	if s.putBanEntityID != "" {
		return s.putBanEntityID, nil
	}
	return "ent-1", nil
}

func (s *stubStore) LookupBans(_ context.Context, _, _ string, ids []Identifier, _ time.Time) ([]Hit, int64, error) {
	if s.hitDigest != "" && !slices.ContainsFunc(ids, func(id Identifier) bool { return id.Digest == s.hitDigest }) {
		return nil, s.releasedMs, s.lookupErr
	}
	return s.hits, s.releasedMs, s.lookupErr
}

func (s *stubStore) Flagged(_ context.Context, _, _ string, _ Identifier, _ time.Time) (bool, error) {
	return s.flagged, nil
}

func (s *stubStore) InheritBan(_ context.Context, host, tenant string, from, to Identifier, _ time.Time) error {
	s.inheritCalls = append(s.inheritCalls, inheritCall{host: host, tenant: tenant, from: from, to: to})
	return nil
}

func (s *stubStore) LiftEntity(_ context.Context, scope, entityID string, _ time.Time) error {
	s.liftCalls = append(s.liftCalls, struct{ scope, entityID string }{scope: scope, entityID: entityID})
	return nil
}

func (s *stubStore) ListBans(_ context.Context, _ string, _ time.Time) ([]BanRecord, error) {
	return s.listResult, nil
}

func (s *stubStore) Link(_ context.Context, owner string, a, b Identifier, ttl time.Duration, bothWays bool, _ time.Time) error {
	s.linkCalls = append(s.linkCalls, linkCall{owner: owner, a: a, b: b, ttl: ttl, bothWays: bothWays})
	return nil
}

func (s *stubStore) Linked(_ context.Context, _ string, _ []Identifier, spreads map[string][]string, _ time.Time) ([]Identifier, error) {
	s.lastSpreads = spreads
	return s.linkedResult, nil
}

func (s *stubStore) StoreFingerprint(_ context.Context, _, _, _, _ string, _ fingerprint.Features, network string, matcher fingerprint.Matcher, _ time.Time) (int, error) {
	s.storedFPs++
	s.lastStoredNetwork = network
	s.lastStoreMatcher = matcher
	return s.churnResult, nil
}

func (s *stubStore) RecoverFingerprint(_ context.Context, _ string, _ fingerprint.Features, _ string, _ []string, matcher fingerprint.Matcher, _ time.Time) (RecoverMatch, error) {
	s.lastRecoverMatcher = matcher
	return s.recoverResult, nil
}

func (s *stubStore) MarkRecovered(_ context.Context, _, deviceDigest, tokenDigest string, _, _ time.Time) error {
	s.markedRecovered = append(s.markedRecovered, deviceDigest+":"+tokenDigest)
	return s.markErr
}

func (s *stubStore) CheckTwin(_ context.Context, _, _, _ string, _, _ time.Time) (bool, error) {
	return s.twinResult, nil
}

func (s *stubStore) RecordEgressDevice(_ context.Context, _, _, deviceDigest string, _ time.Duration, _ int, _ time.Time) (bool, error) {
	s.egressCalls++
	s.lastEgressDevice = deviceDigest
	return s.busyEgress, nil
}

func (s *stubStore) IsBusyEgress(_ context.Context, _, _ string, _ time.Time) (bool, error) {
	return s.busyEgress, nil
}

func TestNewEngineValidation(t *testing.T) {
	if _, err := NewEngine(Config{Secret: "s"}); err != ErrStoreUnavailable {
		t.Fatalf("expected ErrStoreUnavailable, got %v", err)
	}
	if _, err := NewEngine(Config{Store: &stubStore{}}); err == nil {
		t.Fatal("expected error when secret is empty")
	}
	eng, err := NewEngine(Config{Secret: "s", Store: &stubStore{}})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !eng.LocalCopyEnabled() {
		t.Fatal("expected LocalCopyEnabled default true")
	}
}

func TestEvaluateIdentifiersSharedNetworkAndObservations(t *testing.T) {
	now := time.Unix(1700000000, 0).UTC()
	st := &stubStore{}
	eng, err := NewEngine(Config{
		Secret:           "secret",
		Store:            st,
		SharedCIDRs:      []string{"198.51.100.0/24"},
		SubjectResolver:  func(r *http.Request) string { return r.Header.Get("X-Sub") },
		SessionResolver:  func(r *http.Request) string { return r.Header.Get("X-Sess") },
		ClientIPResolver: func(r *http.Request) string { return r.Header.Get("X-IP") },
		Now:              func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}

	devID := NewDeviceID()
	// Issued 2 hours ago so it counts as established.
	tok := SealDeviceToken("secret", "app.example.com", devID, now.Add(-2*time.Hour).Add(DefaultDeviceLifetime))

	req := httptest.NewRequest(http.MethodGet, "http://app.example.com/", nil)
	req.Header.Set("X-Sub", "alice")
	req.Header.Set("X-Sess", "sess-1")
	req.Header.Set("X-IP", "203.0.113.10")
	req.AddCookie(&http.Cookie{Name: DefaultDeviceCookieName, Value: tok})

	dec, err := eng.Evaluate(httptest.NewRecorder(), req)
	if err != nil {
		t.Fatal(err)
	}
	if !dec.Allowed || dec.SharedNetwork || dec.DeviceID != devID || dec.Subject != "alice" || dec.SessionID != "sess-1" {
		t.Fatalf("unexpected decision: %+v", dec)
	}
	if len(dec.Identifiers) != 4 || dec.Identifiers[0].Kind != KindSubject || dec.Identifiers[1].Kind != KindDevice ||
		dec.Identifiers[2].Kind != KindSession || dec.Identifiers[3].Kind != KindIP {
		t.Fatalf("unexpected identifier ordering: %+v", dec.Identifiers)
	}
	if len(st.linkCalls) != 2 {
		t.Fatalf("expected 2 link calls (device<->subject, device->ip), got %d", len(st.linkCalls))
	}
	if !st.linkCalls[0].bothWays || st.linkCalls[0].ttl != 30*24*time.Hour {
		t.Fatalf("unexpected subject link: %+v", st.linkCalls[0])
	}
	if st.linkCalls[1].bothWays || st.linkCalls[1].ttl != 7*24*time.Hour {
		t.Fatalf("unexpected ip link: %+v", st.linkCalls[1])
	}
	if st.egressCalls != 1 {
		t.Fatalf("expected 1 egress call, got %d", st.egressCalls)
	}

	// Second request within the hour should be deduped.
	if _, err := eng.Evaluate(httptest.NewRecorder(), req); err != nil {
		t.Fatal(err)
	}
	if len(st.linkCalls) != 2 || st.egressCalls != 1 {
		t.Fatalf("expected hourly dedup, got links=%d egress=%d", len(st.linkCalls), st.egressCalls)
	}

	// Advance past 1 hour: should record again.
	now = now.Add(61 * time.Minute)
	if _, err := eng.Evaluate(httptest.NewRecorder(), req); err != nil {
		t.Fatal(err)
	}
	if len(st.linkCalls) != 4 || st.egressCalls != 2 {
		t.Fatalf("expected fresh recording after 1h, got links=%d egress=%d", len(st.linkCalls), st.egressCalls)
	}

	// Shared network classifications: CGNAT, private, configured CIDR.
	cases := []struct {
		ip     string
		reason string
	}{
		{"100.64.1.2", SharedReasonCGNAT},
		{"10.0.0.5", SharedReasonPrivate},
		{"198.51.100.42", SharedReasonConfiguredCIDR},
	}
	for _, tc := range cases {
		r := httptest.NewRequest(http.MethodGet, "http://app.example.com/", nil)
		r.Header.Set("X-IP", tc.ip)
		d, err := eng.Evaluate(httptest.NewRecorder(), r)
		if err != nil {
			t.Fatal(err)
		}
		if !d.SharedNetwork || d.SharedReason != tc.reason {
			t.Errorf("ip=%s: got SharedNetwork=%v reason=%q, want true/%q", tc.ip, d.SharedNetwork, d.SharedReason, tc.reason)
		}
	}
}

func TestEvaluateTwinSplitOnBan(t *testing.T) {
	now := time.Unix(1700000000, 0).UTC()
	st := &stubStore{
		hits:       []Hit{{Entity: "ent-ban", Source: "waf", Left: time.Hour, Created: now.Add(-time.Minute), MatchedKind: KindDevice}},
		twinResult: true,
	}
	var split *telemetry.TwinSplitEvent
	var request *telemetry.DecisionEvent
	eng, err := NewEngine(Config{
		Secret: "secret",
		Store:  st,
		Now:    func() time.Time { return now },
		Telemetry: telemetry.SinkFunc(func(_ context.Context, ev telemetry.Event) {
			if ev.TwinSplit != nil {
				split = ev.TwinSplit
			}
			if ev.Decision != nil {
				request = ev.Decision
			}
		}),
	})
	if err != nil {
		t.Fatal(err)
	}

	oldDev := NewDeviceID()
	st.hitDigest = IdentityDigest("secret", KindDevice, oldDev)
	tok := SealDeviceToken("secret", "example.com", oldDev, now.Add(-10*time.Minute).Add(DefaultDeviceLifetime))
	req := httptest.NewRequest(http.MethodGet, "http://example.com/", nil)
	req.AddCookie(&http.Cookie{Name: DefaultDeviceCookieName, Value: tok})
	rec := httptest.NewRecorder()

	dec, err := eng.Evaluate(rec, req)
	if err != nil {
		t.Fatal(err)
	}
	if dec.Allowed {
		t.Fatal("expected request to be blocked")
	}
	if !dec.TwinSplit || dec.DeviceID == "" || dec.DeviceID == oldDev {
		t.Fatalf("expected twin split with new deviceID, got %+v", dec)
	}
	if split == nil || request == nil || request.DeviceDigest != split.OldDeviceDigest || request.TokenDigest != split.OldTokenDigest {
		t.Fatalf("request attributed to the replacement credential: split=%+v decision=%+v", split, request)
	}
	if len(st.inheritCalls) != 1 {
		t.Fatalf("expected 1 InheritBan call, got %d", len(st.inheritCalls))
	}
	if len(rec.Result().Cookies()) != 1 {
		t.Fatalf("expected new device cookie to be set, got %d", len(rec.Result().Cookies()))
	}
}

func TestDeviceCookieSecureDetection(t *testing.T) {
	yes, no := true, false
	for _, tc := range []struct {
		name   string
		proto  []string
		config *bool
		want   bool
	}{
		{"no header", nil, nil, false},
		{"http", []string{"http"}, nil, false},
		{"http list", []string{"http, http"}, nil, false},
		{"https", []string{"HTTPS"}, nil, true},
		{"https list", []string{"https,https"}, nil, true},
		{"https last in list (external http)", []string{"http, https"}, nil, false},
		{"https first in list", []string{"https, http"}, nil, true},
		{"https in second header (external http)", []string{"http", "https"}, nil, false},
		{"leading blank then https", []string{" ", " https "}, nil, true},
		{"other scheme", []string{"httpsx"}, nil, false},
		{"configured on", []string{"http"}, &yes, true},
		{"configured off", []string{"https"}, &no, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			eng, err := NewEngine(Config{Secret: "secret", Store: &stubStore{}, CookieSecure: tc.config})
			if err != nil {
				t.Fatal(err)
			}
			req := httptest.NewRequest(http.MethodGet, "http://app.example.com/", nil)
			req.Header["X-Forwarded-Proto"] = tc.proto
			rec := httptest.NewRecorder()
			eng.EnsureDevice(rec, req, "", nil)
			cookies := rec.Result().Cookies()
			if len(cookies) != 1 || cookies[0].Secure != tc.want {
				t.Fatalf("want one cookie with Secure=%t, got %+v", tc.want, cookies)
			}
		})
	}
}

func TestEvaluateBusyEgressSparing(t *testing.T) {
	now := time.Unix(1700000000, 0).UTC()
	banCreated := now.Add(-10 * time.Minute)
	st := &stubStore{
		busyEgress: true,
		hits:       []Hit{{Entity: "ent-ip", Source: "rate", Left: time.Hour, Created: banCreated, MatchedKind: KindIP}},
	}
	eng, err := NewEngine(Config{
		Secret:           "secret",
		Store:            st,
		ClientIPResolver: func(r *http.Request) string { return "203.0.113.50" },
		Now:              func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}

	// Established device issued 2h ago (before ban) -> spared!
	establishedID := NewDeviceID()
	establishedTok := SealDeviceToken("secret", "example.com", establishedID, now.Add(-2*time.Hour).Add(DefaultDeviceLifetime))
	req := httptest.NewRequest(http.MethodGet, "http://example.com/", nil)
	req.AddCookie(&http.Cookie{Name: DefaultDeviceCookieName, Value: establishedTok})
	dec, err := eng.Evaluate(httptest.NewRecorder(), req)
	if err != nil {
		t.Fatal(err)
	}
	if !dec.Allowed || !dec.BusyEgress {
		t.Fatalf("expected established device to be spared on busy egress, got %+v", dec)
	}

	// Fresh device issued 5m ago (under 1h age and after ban) -> blocked!
	freshID := NewDeviceID()
	freshTok := SealDeviceToken("secret", "example.com", freshID, now.Add(-5*time.Minute).Add(DefaultDeviceLifetime))
	reqFresh := httptest.NewRequest(http.MethodGet, "http://example.com/", nil)
	reqFresh.AddCookie(&http.Cookie{Name: DefaultDeviceCookieName, Value: freshTok})
	decFresh, err := eng.Evaluate(httptest.NewRecorder(), reqFresh)
	if err != nil {
		t.Fatal(err)
	}
	if decFresh.Allowed {
		t.Fatal("expected fresh device on busy egress to remain blocked")
	}

	// Established device matched by KindDevice (not IP-only) -> blocked!
	st.hits = []Hit{{Entity: "ent-dev", Source: "waf", Left: time.Hour, Created: banCreated, MatchedKind: KindDevice}}
	decDev, err := eng.Evaluate(httptest.NewRecorder(), req)
	if err != nil {
		t.Fatal(err)
	}
	if decDev.Allowed {
		t.Fatal("expected device-matched ban not to be spared")
	}
}

func TestBanVisitorAndBusyEgressKeepsIP(t *testing.T) {
	now := time.Unix(1700000000, 0).UTC()
	st := &stubStore{
		busyEgress:   true,
		linkedResult: []Identifier{{Kind: KindSubject, Digest: "linked-sub", Label: "linked-s"}},
	}
	eng, err := NewEngine(Config{
		Secret:           "secret",
		Store:            st,
		ClientIPResolver: func(r *http.Request) string { return "203.0.113.50" },
		Now:              func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}

	devID := NewDeviceID()
	tok := SealDeviceToken("secret", "example.com", devID, now.Add(DefaultDeviceLifetime))
	req := httptest.NewRequest(http.MethodPost, "http://example.com/login", nil)
	req.AddCookie(&http.Cookie{Name: DefaultDeviceCookieName, Value: tok})

	entID, err := eng.BanVisitor(context.Background(), req, "waf", "sqli", 2*time.Hour)
	if err != nil || entID != "ent-1" {
		t.Fatalf("BanVisitor failed: ent=%q err=%v", entID, err)
	}
	if len(st.putBanCalls) != 1 {
		t.Fatalf("expected 1 PutBan call, got %d", len(st.putBanCalls))
	}
	ids := st.putBanCalls[0].ids
	var sawDevice, sawIP, sawLinked bool
	for _, id := range ids {
		switch id.Kind {
		case KindDevice:
			sawDevice = true
			if id.TTLMs != (2 * time.Hour).Milliseconds() {
				t.Errorf("unexpected device TTLMs: %d", id.TTLMs)
			}
		case KindIP:
			sawIP = true
			if id.TTLMs != time.Hour.Milliseconds() {
				t.Errorf("expected IP half TTL (1h), got %dms", id.TTLMs)
			}
		case KindSubject:
			sawLinked = id.Linked
		}
	}
	if !sawDevice || !sawIP || !sawLinked {
		t.Fatalf("expected device, busy-egress IP, and linked subject in ban IDs: %+v", ids)
	}

	// Lift & List delegation
	if err := eng.LiftEntity(context.Background(), "example.com", "ent-1"); err != nil {
		t.Fatal(err)
	}
	if len(st.liftCalls) != 1 || st.liftCalls[0].entityID != "ent-1" {
		t.Fatalf("unexpected lift calls: %+v", st.liftCalls)
	}
	st.listResult = []BanRecord{{ID: "ent-1"}}
	list, err := eng.ListBans(context.Background(), "example.com")
	if err != nil || len(list) != 1 {
		t.Fatalf("unexpected ListBans result: %+v err=%v", list, err)
	}
}

func TestEnsureDevicePriorityAndRecovery(t *testing.T) {
	now := time.Unix(1700000000, 0).UTC()
	st := &stubStore{}
	eng, err := NewEngine(Config{
		Secret:           "secret",
		Store:            st,
		CookieDomains:    []string{"example.com"},
		ClientIPResolver: func(r *http.Request) string { return "203.0.113.10" },
		Now:              func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}

	// 1. Existing host-scoped cookie is reissued under newly configured parent domain.
	devID := NewDeviceID()
	hostTok := SealDeviceToken("secret", "app.example.com", devID, now.Add(DefaultDeviceLifetime))
	req := httptest.NewRequest(http.MethodPost, "https://app.example.com/otv/report", nil)
	req.Header.Set("X-Forwarded-Proto", "https")
	req.AddCookie(&http.Cookie{Name: DefaultDeviceCookieName, Value: hostTok})
	rec := httptest.NewRecorder()

	tok, gotID := eng.EnsureDevice(rec, req, "", nil)
	if gotID != devID || tok == hostTok {
		t.Fatalf("expected reissue under parent domain, got id=%q sameTok=%v", gotID, tok == hostTok)
	}
	cookies := rec.Result().Cookies()
	if len(cookies) != 2 || cookies[1].Domain != "example.com" || !cookies[1].Secure || !cookies[1].HttpOnly {
		t.Fatalf("unexpected reissued cookie: %+v", cookies)
	}
	// The host-only cookie is removed first, so that a client that stores both under one key
	// keeps the new one.
	if old := cookies[0]; old.Name != DefaultDeviceCookieName || old.Domain != "" || old.Path != "/" || old.MaxAge != -1 || !old.Secure {
		t.Fatalf("host-only cookie is not removed: %+v", old)
	}

	// 2. Restore token restores cookie when cookie is missing.
	reqRestore := httptest.NewRequest(http.MethodPost, "http://app.example.com/otv/report", nil)
	recRestore := httptest.NewRecorder()
	restoredTok, restoredID := eng.EnsureDevice(recRestore, reqRestore, tok, nil)
	if restoredID != devID || restoredTok != tok {
		t.Fatalf("expected restore token to be preserved, got id=%q tok=%q", restoredID, restoredTok)
	}

	// 3. Network-only fingerprint recovery requires Flagged=true.
	recoveredID := NewDeviceID()
	st.recoverResult = RecoverMatch{ID: recoveredID, Device: IdentityDigest("secret", KindDevice, recoveredID), Account: false}
	st.flagged = false
	feats := fingerprint.Features{"gl": "1111111111111111"}

	reqNoFlag := httptest.NewRequest(http.MethodPost, "http://app.example.com/otv/report", nil)
	_, idNoFlag := eng.EnsureDevice(httptest.NewRecorder(), reqNoFlag, "", feats)
	if idNoFlag == recoveredID || len(idNoFlag) != 64 {
		t.Fatalf("unflagged network-only match must not recover, got %q", idNoFlag)
	}

	st.flagged = true
	reqFlag := httptest.NewRequest(http.MethodPost, "http://app.example.com/otv/report", nil)
	_, idFlag := eng.EnsureDevice(httptest.NewRecorder(), reqFlag, "", feats)
	if idFlag != recoveredID {
		t.Fatalf("expected flagged network recovery to return %q, got %q", recoveredID, idFlag)
	}
	if len(st.markedRecovered) != 1 {
		t.Fatalf("expected MarkRecovered to be called, got %d", len(st.markedRecovered))
	}
}

func TestParentDomainCookieReplacesHostOnlyCookie(t *testing.T) {
	for _, twin := range []bool{false, true} {
		t.Run(fmt.Sprintf("twin=%t", twin), func(t *testing.T) {
			now := time.Now()
			eng, err := NewEngine(Config{
				Secret: "secret", Store: &stubStore{twinResult: twin}, CookieDomains: []string{"example.com"},
				Now: func() time.Time { return now },
			})
			if err != nil {
				t.Fatal(err)
			}
			jar, err := cookiejar.New(nil)
			if err != nil {
				t.Fatal(err)
			}
			site := &url.URL{Scheme: "https", Host: "app.example.com", Path: "/"}
			hostTok := SealDeviceToken("secret", site.Host, NewDeviceID(), now.Add(DefaultDeviceLifetime))
			jar.SetCookies(site, []*http.Cookie{{Name: DefaultDeviceCookieName, Value: hostTok, Path: "/"}})

			req := httptest.NewRequest(http.MethodPost, site.String(), nil)
			for _, c := range jar.Cookies(site) {
				req.AddCookie(c)
			}
			rec := httptest.NewRecorder()
			tok, _ := eng.EnsureDevice(rec, req, "", nil)
			jar.SetCookies(site, rec.Result().Cookies())

			if got := jar.Cookies(site); tok == "" || tok == hostTok || len(got) != 1 || got[0].Value != tok {
				t.Fatalf("browser cookies = %+v, want only the parent domain token %q", got, tok)
			}
		})
	}
}

func TestDeviceCookieMaxAgeNearExpiry(t *testing.T) {
	expires := time.Unix(1_800_000_000, 0)
	tok := SealDeviceToken("secret", "example.com", NewDeviceID(), expires)
	for _, tc := range []struct {
		now  time.Time
		want int
	}{
		{expires.Add(-time.Minute), 60},
		{expires.Add(-500 * time.Millisecond), 1},
		{expires, 1},
		{expires.Add(500 * time.Millisecond), 1},
	} {
		eng, err := NewEngine(Config{Secret: "secret", Store: &stubStore{}, Now: func() time.Time { return tc.now }})
		if err != nil {
			t.Fatal(err)
		}
		rec := httptest.NewRecorder()
		_, _, source := eng.EnsureDeviceClaims(rec, httptest.NewRequest(http.MethodPost, "https://example.com/otv/report", nil), tok, nil)
		cookies := rec.Result().Cookies()
		if source != SourceRestore || len(cookies) != 1 || cookies[0].Value != tok || cookies[0].MaxAge != tc.want {
			t.Errorf("%v from expiry: source=%q cookies=%+v, want Max-Age=%d", tc.now.Sub(expires), source, cookies, tc.want)
		}
	}
}

func TestRecoveryRegistrationFailureIssuesOnlyFreshCredential(t *testing.T) {
	for _, cause := range []error{ErrStoreUnavailable, ErrRecoveryCapacity} {
		st := &stubStore{markErr: cause, recoverResult: RecoverMatch{ID: NewDeviceID(), Account: true}}
		var events []telemetry.Event
		eng, err := NewEngine(Config{
			Secret: "secret", Store: st,
			Telemetry: telemetry.SinkFunc(func(_ context.Context, ev telemetry.Event) { events = append(events, ev) }),
		})
		if err != nil {
			t.Fatal(err)
		}
		req := httptest.NewRequest(http.MethodPost, "https://example.com/otv/report", nil)
		rec := httptest.NewRecorder()
		tok, claims, source, _, err := eng.ProcessFingerReport(rec, req, "", fingerprint.Features{"gl": "aaaaaaaaaaaaaaaa"})
		if err != nil || len(st.markedRecovered) != 1 || source != SourceFresh || claims.DeviceID == st.recoverResult.ID {
			t.Fatalf("%v: expected a fresh device, got source=%s err=%v", cause, source, err)
		}
		if cookies := rec.Result().Cookies(); len(cookies) != 1 || cookies[0].Value != tok || tok == "" {
			t.Fatalf("%v: wrong credential issued", cause)
		}
		if len(events) != 1 || events[0].Finger == nil || events[0].Finger.Probation || events[0].Finger.DeviceDigest != eng.deviceIdentifier(claims.DeviceID).Digest {
			t.Fatalf("%v: unexpected telemetry: %+v", cause, events)
		}
	}
}

func TestFingerTelemetryCarriesIssueTimeAndNetwork(t *testing.T) {
	now := time.Date(2026, 12, 14, 6, 0, 0, 0, time.UTC)
	issued := now
	var fingers []*telemetry.FingerEvent
	eng, err := NewEngine(Config{
		Secret: "secret", Store: &stubStore{}, Now: func() time.Time { return now },
		Telemetry: telemetry.SinkFunc(func(_ context.Context, ev telemetry.Event) { fingers = append(fingers, ev.Finger) }),
	})
	if err != nil {
		t.Fatal(err)
	}
	var cookie *http.Cookie
	for _, ip := range []string{"203.0.113.9", "203.0.113.10", "198.51.100.9"} {
		req := httptest.NewRequest(http.MethodPost, "https://example.com/otv/report", nil)
		req.RemoteAddr = ip + ":1234"
		if cookie != nil {
			req.AddCookie(cookie)
		}
		rec := httptest.NewRecorder()
		if _, _, _, _, err := eng.ProcessFingerReport(rec, req, "", fingerprint.Features{"gl": "aaaaaaaaaaaaaaaa"}); err != nil {
			t.Fatal(err)
		}
		if cookie == nil {
			cookie = rec.Result().Cookies()[0]
		}
		now = now.Add(48 * time.Hour)
	}
	if len(fingers) != 3 {
		t.Fatalf("got %d finger events, want 3", len(fingers))
	}
	for i, f := range fingers {
		if !f.FirstSeen.Equal(issued) {
			t.Errorf("event %d: first seen %v, want %v", i, f.FirstSeen, issued)
		}
	}
	a, b, c := fingers[0].NetworkDigest, fingers[1].NetworkDigest, fingers[2].NetworkDigest
	if a != IdentityDigest("secret", "network", "203.0.113.0") || b != a || c == a {
		t.Errorf("network digests = %q, %q, %q, want one per /24", a, b, c)
	}
}

func TestRecordFingerprintAndReportSignal(t *testing.T) {
	now := time.Unix(1700000000, 0).UTC()
	st := &stubStore{churnResult: 3}
	var signals []Signal
	eng, err := NewEngine(Config{
		Secret:           "secret",
		Store:            st,
		ChurnLimit:       3,
		ClientIPResolver: func(r *http.Request) string { return "203.0.113.10" },
		SignalHandler: func(_ context.Context, _ *http.Request, sig Signal) {
			signals = append(signals, sig)
		},
		Now: func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}

	req := httptest.NewRequest(http.MethodPost, "http://example.com/otv/report", nil)
	id := NewDeviceID()
	feats := fingerprint.Features{"gl": "aaaaaaaaaaaaaaaa"}
	if _, err := eng.RecordFingerprint(t.Context(), req, id, feats); err == nil || st.storedFPs != 0 {
		t.Fatal("a device ID without a credential must not update the baseline")
	}
	if _, err := eng.RecordFingerprintClaims(t.Context(), req, DeviceTokenClaims{DeviceID: id}, SourceCookie, feats); err == nil || st.storedFPs != 0 {
		t.Fatal("incomplete claims must not update the baseline")
	}
	req.AddCookie(&http.Cookie{Name: DefaultDeviceCookieName, Value: SealDeviceToken("secret", req.Host, id, now.Add(DefaultDeviceLifetime))})
	churn, err := eng.RecordFingerprint(t.Context(), req, id, feats)
	if err != nil || churn != 3 {
		t.Fatalf("RecordFingerprint got churn=%d err=%v", churn, err)
	}
	if st.lastStoredNetwork != "203.0.113.0" {
		t.Fatalf("expected recovery network 203.0.113.0, got %q", st.lastStoredNetwork)
	}
	if len(signals) != 1 || signals[0].Name != SignalFingerprintChurn || signals[0].Count != 3 {
		t.Fatalf("expected fingerprint_churn signal, got %+v", signals)
	}

	if !eng.ReportSignal(context.Background(), req, SignalCanvasNoise, map[string]string{"src": "2d"}) {
		t.Fatal("expected canvas_noise to be accepted")
	}
	if eng.ReportSignal(context.Background(), req, "unknown_action", nil) {
		t.Fatal("expected unknown_action to be rejected")
	}
	if len(signals) != 2 || signals[1].Name != SignalCanvasNoise {
		t.Fatalf("expected canvas_noise signal, got %+v", signals)
	}
}

func TestCustomIdentifierExtractorAndSpreadPolicy(t *testing.T) {
	now := time.Unix(1700000000, 0).UTC()
	ipDigest := IdentityDigest("secret", KindIP, "203.0.113.10")
	st := &stubStore{
		linkedResult: []Identifier{{Kind: KindIP, Digest: ipDigest, Label: "203.0.113.10"}},
	}

	policy := DefaultSpreadPolicy()
	policy.Edges["api_key"] = []string{KindIP}
	policy.LinkRules = append(policy.LinkRules, LinkRule{
		From:            "api_key",
		To:              KindIP,
		TTL:             24 * time.Hour,
		BothWays:        false,
		SkipIfSharedNet: true,
	})

	eng, err := NewEngine(Config{
		Secret:           "secret",
		Store:            st,
		ClientIPResolver: func(r *http.Request) string { return "203.0.113.10" },
		SpreadPolicy:     &policy,
		IdentifierExtractors: []IdentifierExtractor{
			func(r *http.Request) []Identifier {
				key := r.Header.Get("X-API-Key")
				if key == "" {
					return nil
				}
				d := IdentityDigest("secret", "api_key", key)
				return []Identifier{
					{Kind: "api_key", Digest: d},
					{Kind: "api_key", Digest: d}, // duplicate should be deduped
				}
			},
		},
		Now: func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}

	req := httptest.NewRequest(http.MethodGet, "http://api.example.com/v1/data", nil)
	req.Header.Set("X-API-Key", "sk-live-123")

	dec, err := eng.Evaluate(httptest.NewRecorder(), req)
	if err != nil {
		t.Fatal(err)
	}
	if !dec.Allowed {
		t.Fatalf("expected allowed, got %+v", dec)
	}
	if len(dec.Identifiers) != 2 || dec.Identifiers[0].Kind != "api_key" || dec.Identifiers[1].Kind != KindIP {
		t.Fatalf("expected [api_key, ip] ordered and deduped, got %+v", dec.Identifiers)
	}
	if dec.Identifiers[0].Label == "" {
		t.Fatal("expected default label for custom identifier")
	}
	if len(st.linkCalls) != 1 || st.linkCalls[0].a.Kind != "api_key" || st.linkCalls[0].b.Kind != KindIP || st.linkCalls[0].ttl != 24*time.Hour {
		t.Fatalf("expected api_key->ip link call, got %+v", st.linkCalls)
	}

	// Second call within dedup window does not re-link.
	if _, err := eng.Evaluate(httptest.NewRecorder(), req); err != nil {
		t.Fatal(err)
	}
	if len(st.linkCalls) != 1 {
		t.Fatalf("expected hourly dedup for custom link, got %d calls", len(st.linkCalls))
	}

	// Banning api_key passes custom spread edges to Store.Linked and bans linked IP.
	if _, err := eng.BanVisitor(context.Background(), req, "rate", "abuse", time.Hour); err != nil {
		t.Fatal(err)
	}
	if len(st.lastSpreads["api_key"]) != 1 || st.lastSpreads["api_key"][0] != KindIP {
		t.Fatalf("expected custom spread edges for api_key, got %+v", st.lastSpreads)
	}
	if len(st.putBanCalls) != 1 || len(st.putBanCalls[0].ids) != 2 {
		t.Fatalf("expected PutBan with api_key and ip, got %+v", st.putBanCalls)
	}
}

func TestEvaluateExemptFunc(t *testing.T) {
	now := time.Unix(1700000000, 0).UTC()
	st := &stubStore{
		hits: []Hit{{Entity: "ent-ban", Source: "waf", Left: time.Hour, Created: now.Add(-time.Minute), MatchedKind: KindIP}},
	}
	eng, err := NewEngine(Config{
		Secret: "secret",
		Store:  st,
		ExemptFunc: func(r *http.Request, d *Decision) string {
			if r.Header.Get("X-Internal-Audit") == "1" && len(d.Hits) > 0 {
				return "internal_audit"
			}
			return ""
		},
		Now: func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}

	req := httptest.NewRequest(http.MethodGet, "http://example.com/", nil)
	req.Header.Set("X-Internal-Audit", "1")
	dec, err := eng.Evaluate(httptest.NewRecorder(), req)
	if err != nil {
		t.Fatal(err)
	}
	if !dec.Allowed || !dec.Exempt || dec.ExemptReason != "internal_audit" || len(dec.Hits) != 1 {
		t.Fatalf("expected exempt decision preserving hits, got %+v", dec)
	}

	// Without exemption header, request remains blocked.
	reqBlocked := httptest.NewRequest(http.MethodGet, "http://example.com/", nil)
	decBlocked, err := eng.Evaluate(httptest.NewRecorder(), reqBlocked)
	if err != nil {
		t.Fatal(err)
	}
	if decBlocked.Allowed || decBlocked.Exempt || decBlocked.ExemptReason != "" {
		t.Fatalf("expected blocked non-exempt decision, got %+v", decBlocked)
	}
}

func TestCustomSharedNetworkClassifier(t *testing.T) {
	st := &stubStore{}
	eng, err := NewEngine(Config{
		Secret:           "secret",
		Store:            st,
		ClientIPResolver: func(r *http.Request) string { return "203.0.113.77" },
		SharedNetworkClassifiers: []SharedNetworkClassifier{
			func(r *http.Request, ip string) string {
				if r.Header.Get("X-Proxy-Tier") == "corporate" {
					return "corp_proxy"
				}
				return ""
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	req := httptest.NewRequest(http.MethodGet, "http://example.com/", nil)
	req.Header.Set("X-Proxy-Tier", "corporate")
	dec, err := eng.Evaluate(httptest.NewRecorder(), req)
	if err != nil {
		t.Fatal(err)
	}
	if !dec.SharedNetwork || dec.SharedReason != "corp_proxy" {
		t.Fatalf("expected custom shared network reason corp_proxy, got %+v", dec)
	}
}

func TestCustomFingerprintProfileAndParse(t *testing.T) {
	st := &stubStore{}
	customProfile := fingerprint.DefaultBrowserProfile().WithFeatures(map[string]int{"x1": 3})
	eng, err := NewEngine(Config{
		Secret:             "secret",
		Store:              st,
		FingerprintProfile: customProfile,
	})
	if err != nil {
		t.Fatal(err)
	}

	req := httptest.NewRequest(http.MethodPost, "http://example.com/otv/report", nil)
	feats := eng.ParseFingerprint("gl:a1b2c3d4,x1:deadbeef,unknown:11223344", req)
	if len(feats) != 2 || feats["gl"] == "" || feats["x1"] == "" {
		t.Fatalf("expected gl and x1 parsed by custom profile, got %v", feats)
	}

	if _, _, _, _, err := eng.ProcessFingerReport(httptest.NewRecorder(), req, "", feats); err != nil {
		t.Fatal(err)
	}
	gotProf, ok := st.lastStoreMatcher.(*fingerprint.Profile)
	if !ok || gotProf == nil || gotProf.Weights["x1"] != 3 {
		t.Fatalf("expected Engine to pass cloned custom FingerprintProfile as matcher to StoreFingerprint, got %T (%+v)", st.lastStoreMatcher, st.lastStoreMatcher)
	}
}

func TestCustomAllowedClientSignals(t *testing.T) {
	st := &stubStore{}
	var signals []Signal
	eng, err := NewEngine(Config{
		Secret: "secret",
		Store:  st,
		AllowedClientSignals: map[string]bool{
			"headless_probe": true,
		},
		SignalHandler: func(_ context.Context, _ *http.Request, sig Signal) {
			signals = append(signals, sig)
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	req := httptest.NewRequest(http.MethodPost, "http://example.com/otv/report", nil)
	if !eng.ReportSignal(context.Background(), req, "headless_probe", map[string]string{"v": "1"}) {
		t.Fatal("expected custom signal headless_probe to be accepted")
	}
	if !eng.ReportSignal(context.Background(), req, SignalCanvasNoise, nil) {
		t.Fatal("expected built-in signal canvas_noise to remain accepted")
	}
	if eng.ReportSignal(context.Background(), req, "unlisted_signal", nil) {
		t.Fatal("expected unlisted_signal to be rejected")
	}
	if len(signals) != 2 || signals[0].Name != "headless_probe" || signals[1].Name != SignalCanvasNoise {
		t.Fatalf("unexpected signals: %+v", signals)
	}
}

func TestEvaluateDetectionSignals(t *testing.T) {
	now := time.Unix(1700000000, 0).UTC()
	st := &stubStore{}
	var signals []Signal
	eng, err := NewEngine(Config{
		Secret:             "secret",
		Store:              st,
		ClientIPResolver:   func(r *http.Request) string { return "203.0.113.88" },
		JA4Resolver:        JA4HeaderResolver("X-JA4"),
		EnableCadenceCheck: true,
		SignalHandler: func(_ context.Context, _ *http.Request, sig Signal) {
			signals = append(signals, sig)
		},
		Now: func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}

	// 1. Header mismatch + TLS mismatch on a single request.
	req := httptest.NewRequest(http.MethodGet, "https://example.com/", nil)
	req.Header.Set("User-Agent", "Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0")
	req.Header.Set("Sec-CH-UA", `"Chromium";v="131"`)
	req.Header.Set("X-JA4", "t13d151600_8daaf6152771_e5627efa2ab1")

	dec, err := eng.Evaluate(httptest.NewRecorder(), req)
	if err != nil {
		t.Fatal(err)
	}
	if len(dec.Signals) != 2 || dec.Signals[0] != SignalHeaderMismatch || dec.Signals[1] != SignalTLSMismatch {
		t.Fatalf("expected [header_mismatch, tls_mismatch], got %v", dec.Signals)
	}
	if len(signals) != 2 || signals[0].Name != SignalHeaderMismatch || signals[1].Name != SignalTLSMismatch {
		t.Fatalf("expected SignalHandler to receive header_mismatch and tls_mismatch, got %+v", signals)
	}

	// 2. Robotic fixed-period cadence triggers bot_cadence on the 7th request (6 intervals).
	signals = nil
	cadenceReq := httptest.NewRequest(http.MethodGet, "https://example.com/api", nil)
	cadenceReq.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36")
	cadenceReq.Header.Set("X-JA4", "t13d1516h2_8daaf6152771_e5627efa2ab1")
	devID := NewDeviceID()
	tok := SealDeviceToken("secret", "example.com", devID, now.Add(DefaultDeviceLifetime))
	cadenceReq.AddCookie(&http.Cookie{Name: DefaultDeviceCookieName, Value: tok})

	var lastDec Decision
	for i := range 7 {
		now = time.Unix(1700001000, 0).UTC().Add(time.Duration(i) * time.Second)
		lastDec, err = eng.Evaluate(httptest.NewRecorder(), cadenceReq)
		if err != nil {
			t.Fatal(err)
		}
	}
	if len(lastDec.Signals) != 1 || lastDec.Signals[0] != SignalBotCadence {
		t.Fatalf("expected [bot_cadence] on 7th robotic request, got %v", lastDec.Signals)
	}
	if len(signals) != 1 || signals[0].Name != SignalBotCadence {
		t.Fatalf("expected SignalHandler to receive bot_cadence, got %+v", signals)
	}

	// 3. Disabling header checks suppresses header_mismatch.
	disable := false
	var disabledSignals []Signal
	engNoHeaders, err := NewEngine(Config{
		Secret:             "secret",
		Store:              st,
		EnableHeaderChecks: &disable,
		SignalHandler: func(_ context.Context, _ *http.Request, sig Signal) {
			disabledSignals = append(disabledSignals, sig)
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	decDisabled, err := engNoHeaders.Evaluate(httptest.NewRecorder(), req)
	if err != nil {
		t.Fatal(err)
	}
	if len(decDisabled.Signals) != 0 || len(disabledSignals) != 0 {
		t.Fatalf("expected no header_mismatch when disabled, got dec=%v handler=%+v", decDisabled.Signals, disabledSignals)
	}
}

func TestFingerprintMatcherColdStartSharesProfile(t *testing.T) {
	e, err := NewEngine(Config{Secret: "s", Store: &stubStore{}})
	if err != nil {
		t.Fatal(err)
	}
	snap := &ModelSnapshot{}
	if m := e.fpProfileMatcher(snap); m != fingerprint.Matcher(e.fpProfile) {
		t.Fatal("cold-start matcher must reuse the frozen profile")
	}
	if allocs := testing.AllocsPerRun(100, func() { _ = e.fpProfileMatcher(snap) }); allocs != 0 {
		t.Fatalf("fpProfileMatcher allocs = %v, want 0", allocs)
	}
}

func TestClientIPResolverPort(t *testing.T) {
	for _, tc := range []struct{ resolved, want string }{
		{"198.51.100.10:1111", "198.51.100.10"},
		{" [2001:db8::1]:443 ", "2001:db8::1"},
		{"198.51.100.10", "198.51.100.10"},
		{"2001:db8::1", "2001:db8::1"},
		{"visitor:42", "visitor:42"}, // Not an address.
		{"", ""},
	} {
		eng, err := NewEngine(Config{
			Secret: "secret", Store: &stubStore{},
			ClientIPResolver: func(*http.Request) string { return tc.resolved },
		})
		if err != nil {
			t.Fatal(err)
		}
		if got := eng.clientIP(httptest.NewRequest(http.MethodGet, "/", nil)); got != tc.want {
			t.Errorf("client IP for %q = %q, want %q", tc.resolved, got, tc.want)
		}
	}
}

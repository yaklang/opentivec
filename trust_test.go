package opentivec

import (
	"math"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/yaklang/opentivec/fingerprint"
)

func TestAssessTrustFailClosedNoStrongIdentity(t *testing.T) {
	// IP-only / weak-signal visitor with long clean history MUST still receive TrustNone.
	a := AssessTrust(TrustInput{
		CleanHistoryAge: 30 * 24 * time.Hour,
	}, TrustConfig{})
	if a.Level != TrustNone || a.Score != 0 || a.VetoReason != "no_strong_identity" {
		t.Fatalf("expected TrustNone for no strong identity, got %+v", a)
	}

	// Freshly issued device (< MinDeviceAge 6h) must receive TrustNone.
	b := AssessTrust(TrustInput{
		HasDeviceIdentity: true,
		DeviceAge:         30 * time.Minute,
	}, TrustConfig{})
	if b.Level != TrustNone || b.Score != 0 || b.VetoReason != "device_too_new" {
		t.Fatalf("expected TrustNone for new device, got %+v", b)
	}
}

func TestAssessTrustStrongIdentitiesAndVeto(t *testing.T) {
	// Verified subject alone -> TrustMedium (0.55).
	subOnly := AssessTrust(TrustInput{HasVerifiedSubject: true}, TrustConfig{})
	if subOnly.Level != TrustMedium || subOnly.Score < 0.50 || subOnly.Score >= 0.80 {
		t.Fatalf("expected TrustMedium for verified subject alone, got %+v", subOnly)
	}

	// Established device alone (24h) -> TrustLow (0.25~0.45).
	devOnly := AssessTrust(TrustInput{HasDeviceIdentity: true, DeviceAge: 24 * time.Hour}, TrustConfig{})
	if devOnly.Level != TrustLow || devOnly.Score <= 0 || devOnly.Score >= 0.50 {
		t.Fatalf("expected TrustLow for 24h device alone, got %+v", devOnly)
	}

	// Verified subject + established device -> TrustHigh (>= 0.80).
	both := AssessTrust(TrustInput{
		HasVerifiedSubject: true,
		HasDeviceIdentity:  true,
		DeviceAge:          24 * time.Hour,
		CleanHistoryAge:    72 * time.Hour,
	}, TrustConfig{})
	if both.Level != TrustHigh || both.Score < 0.80 {
		t.Fatalf("expected TrustHigh for verified subject + established device, got %+v", both)
	}

	// Any veto condition immediately zeroes out TrustHigh.
	vetoCases := []struct {
		name string
		in   TrustInput
		want string
	}{
		{"active_ban", TrustInput{HasVerifiedSubject: true, HasDeviceIdentity: true, DeviceAge: 48 * time.Hour, ActiveBan: true}, "active_ban"},
		{"flagged", TrustInput{HasVerifiedSubject: true, HasDeviceIdentity: true, DeviceAge: 48 * time.Hour, Flagged: true}, "recent_ban_history"},
		{"twin_split", TrustInput{HasVerifiedSubject: true, HasDeviceIdentity: true, DeviceAge: 48 * time.Hour, TwinSplit: true}, "twin_split"},
		{"tls_mismatch", TrustInput{HasVerifiedSubject: true, HasDeviceIdentity: true, DeviceAge: 48 * time.Hour, Signals: []string{SignalTLSMismatch}}, "signal:tls_mismatch"},
		{"worker_mismatch", TrustInput{HasVerifiedSubject: true, HasDeviceIdentity: true, DeviceAge: 48 * time.Hour, Signals: []string{SignalWorkerMismatch}}, "signal:worker_mismatch"},
	}
	for _, tc := range vetoCases {
		got := AssessTrust(tc.in, TrustConfig{})
		if got.Level != TrustNone || got.Score != 0 || got.VetoReason != tc.want {
			t.Fatalf("%s: expected TrustNone (%s), got %+v", tc.name, tc.want, got)
		}
	}
}

func TestResolveActionMatrix(t *testing.T) {
	high := TrustAssessment{Score: 0.92, Level: TrustHigh}
	med := TrustAssessment{Score: 0.60, Level: TrustMedium}
	low := TrustAssessment{Score: 0.35, Level: TrustLow}
	none := TrustAssessment{Score: 0, Level: TrustNone}

	// Certain evidence is ALWAYS blocked regardless of entity trust.
	for _, tr := range []TrustAssessment{high, med, low, none} {
		if got := ResolveAction(EvidenceCertain, tr); got != ActionBlock {
			t.Fatalf("EvidenceCertain with %s: got %s, want block", tr.Level, got)
		}
	}

	// Ambiguous evidence scales smoothly by entity trust.
	if got := ResolveAction(EvidenceAmbiguous, high); got != ActionMonitor {
		t.Fatalf("Ambiguous+High: got %s, want monitor", got)
	}
	if got := ResolveAction(EvidenceAmbiguous, med); got != ActionChallenge {
		t.Fatalf("Ambiguous+Medium: got %s, want challenge", got)
	}
	if got := ResolveAction(EvidenceAmbiguous, low); got != ActionBlock {
		t.Fatalf("Ambiguous+Low: got %s, want block", got)
	}
	if got := ResolveAction(EvidenceAmbiguous, none); got != ActionBlock {
		t.Fatalf("Ambiguous+None: got %s, want block", got)
	}

	// Weak evidence.
	if got := ResolveAction(EvidenceWeak, med); got != ActionMonitor {
		t.Fatalf("Weak+Medium: got %s, want monitor", got)
	}
	if got := ResolveAction(EvidenceWeak, none); got != ActionChallenge {
		t.Fatalf("Weak+None: got %s, want challenge", got)
	}
}

func TestEngineEvaluateFailClosedTrust(t *testing.T) {
	now := time.Date(2026, 12, 12, 1, 0, 0, 0, time.UTC)
	st := &stubStore{}
	eng, err := NewEngine(Config{
		Secret: "trust-engine-secret-0123456789abcdef",
		Store:  st,
		SubjectResolver: func(r *http.Request) string {
			return r.Header.Get("X-Verified-User")
		},
		Now: func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}

	// 1. Anonymous IP-only request -> TrustNone.
	reqAnon := httptest.NewRequest(http.MethodGet, "https://app.example.com/", nil)
	reqAnon.RemoteAddr = "198.51.100.10:12345"
	decAnon, err := eng.Evaluate(httptest.NewRecorder(), reqAnon)
	if err != nil {
		t.Fatalf("Evaluate anon: %v", err)
	}
	if decAnon.Trust.Level != TrustNone || decAnon.Trust.VetoReason != "no_strong_identity" {
		t.Fatalf("expected TrustNone for IP-only visitor, got %+v", decAnon.Trust)
	}

	// 2. Verified user + established 24h device cookie -> TrustHigh.
	devID := NewDeviceID()
	issuedAt := now.Add(-24 * time.Hour)
	tok := SealDeviceToken(eng.secret, "app.example.com", devID, issuedAt.Add(DefaultDeviceLifetime))
	reqTrusted := httptest.NewRequest(http.MethodGet, "https://app.example.com/", nil)
	reqTrusted.RemoteAddr = "198.51.100.11:12345"
	reqTrusted.Header.Set("X-Verified-User", "alice")
	reqTrusted.AddCookie(&http.Cookie{Name: DefaultDeviceCookieName, Value: tok})
	decTrusted, err := eng.Evaluate(httptest.NewRecorder(), reqTrusted)
	if err != nil {
		t.Fatalf("Evaluate trusted: %v", err)
	}
	if decTrusted.Trust.Level != TrustHigh {
		t.Fatalf("expected TrustHigh for verified user + 24h device, got %+v", decTrusted.Trust)
	}
	if got := ResolveAction(EvidenceAmbiguous, decTrusted.Trust); got != ActionMonitor {
		t.Fatalf("expected ActionMonitor for ambiguous hit on TrustHigh, got %s", got)
	}

	// 3. Same trusted user sending contradictory headers -> vetoed to TrustNone -> ActionBlock.
	reqSpoof := reqTrusted.Clone(reqTrusted.Context())
	reqSpoof.Header.Set("User-Agent", "Mozilla/5.0 (X11; Linux x86_64) Chrome/131.0.0.0 Safari/537.36")
	reqSpoof.Header.Set("Sec-CH-UA-Platform", `"Windows"`)
	decSpoof, err := eng.Evaluate(httptest.NewRecorder(), reqSpoof)
	if err != nil {
		t.Fatalf("Evaluate spoof: %v", err)
	}
	if decSpoof.Trust.Level != TrustNone || decSpoof.Trust.VetoReason != "signal:header_mismatch" {
		t.Fatalf("expected header_mismatch veto to TrustNone, got %+v", decSpoof.Trust)
	}
	if got := ResolveAction(EvidenceAmbiguous, decSpoof.Trust); got != ActionBlock {
		t.Fatalf("expected ActionBlock after veto, got %s", got)
	}
}

func TestTrustRequireFingerprintAndMissingRate(t *testing.T) {
	cfg := TrustConfig{
		RequireFingerprint:    true,
		MaxFeatureMissingRate: 0.5,
	}

	// Device cookie without stored fingerprint earns no device trust.
	noFP := AssessTrust(TrustInput{
		HasDeviceIdentity: true,
		DeviceAge:         48 * time.Hour,
		CleanHistoryAge:   48 * time.Hour,
	}, cfg)
	if noFP.Level != TrustNone || noFP.VetoReason != "missing_fingerprint" {
		t.Fatalf("noFP = %+v, want TrustNone (missing_fingerprint)", noFP)
	}

	// Verified subject + empty-fingerprint device retains subject trust (Medium) instead of inflating to High.
	subNoFP := AssessTrust(TrustInput{
		HasVerifiedSubject: true,
		HasDeviceIdentity:  true,
		DeviceAge:          72 * time.Hour,
		CleanHistoryAge:    72 * time.Hour,
	}, cfg)
	if subNoFP.Level != TrustMedium {
		t.Fatalf("subNoFP = %+v, want TrustMedium (no device inflation without fingerprint)", subNoFP)
	}

	// Sparse spoofed fingerprint exceeding MaxFeatureMissingRate vetoes trust outright.
	sparseFP := AssessTrust(TrustInput{
		HasVerifiedSubject: true,
		HasDeviceIdentity:  true,
		HasFingerprint:     true,
		FeatureMissingRate: 0.75,
		DeviceAge:          72 * time.Hour,
	}, cfg)
	if sparseFP.Level != TrustNone || sparseFP.VetoReason != "incomplete_fingerprint" {
		t.Fatalf("sparseFP = %+v, want TrustNone (incomplete_fingerprint)", sparseFP)
	}

	// Complete fingerprint earns full trust normally.
	fullFP := AssessTrust(TrustInput{
		HasVerifiedSubject: true,
		HasDeviceIdentity:  true,
		HasFingerprint:     true,
		FeatureMissingRate: 0.05,
		DeviceAge:          72 * time.Hour,
		CleanHistoryAge:    72 * time.Hour,
	}, cfg)
	if fullFP.Level != TrustHigh {
		t.Fatalf("fullFP = %+v, want TrustHigh", fullFP)
	}

	// NewEngine rejects Trust fingerprint requirements when Store lacks DeviceRiskStore.
	if _, err := NewEngine(Config{
		Secret: "secret",
		Store:  &stubStore{},
		Trust:  TrustConfig{RequireFingerprint: true},
	}); err == nil {
		t.Fatal("expected NewEngine error when Trust.RequireFingerprint is set without DeviceRiskStore")
	}
	// NewEngine rejects invalid MaxFeatureMissingRate values (NaN, Inf, < 0, > 1).
	for _, bad := range []float64{math.NaN(), math.Inf(1), math.Inf(-1), -0.1, 1.5, 50} {
		if _, err := NewEngine(Config{
			Secret: "secret",
			Store:  &stubStore{},
			Trust:  TrustConfig{MaxFeatureMissingRate: bad},
		}); err == nil {
			t.Fatalf("expected NewEngine error for MaxFeatureMissingRate=%v", bad)
		}
	}

	// Optional-only features (wg/sv) must not satisfy RequireFingerprint or bypass MaxFeatureMissingRate.
	optOnly := DeviceRisk{Features: []string{"sv", "wg"}}
	eng := &Engine{fpProfile: defaultBrowserProfileForTest()}
	if eng.hasRequiredFingerprint(optOnly) {
		t.Fatal("optional-only features should not count as a required fingerprint")
	}
	if !eng.hasRequiredFingerprint(DeviceRisk{Features: []string{"gl", "wg"}}) {
		t.Fatal("required profile feature should count as a fingerprint")
	}
}

func defaultBrowserProfileForTest() *fingerprint.Profile {
	return fingerprint.DefaultBrowserProfile()
}

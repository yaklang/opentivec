package infer

import (
	"math"
	"slices"
	"testing"
	"time"
)

func veteranFamiliarInput() TrustInput {
	ep := "POST /api/tickets/submit"
	return TrustInput{
		HasVerifiedSubject: true,
		HasDeviceIdentity:  true,
		DeviceAge:          20 * 24 * time.Hour,
		Endpoint:           ep,
		Baseline: TrustBaseline{
			ActiveDays:        18,
			StableRequests:    900,
			DriftFreeDuration: 18 * 24 * time.Hour,
			BehaviorStability: 0.92,
			KnownEndpoints:    6,
			TopEndpoints: map[string]EndpointFamiliarity{
				NormalizeEndpoint(ep): {
					Endpoint:          NormalizeEndpoint(ep),
					RequestCount:      120,
					ActiveDays:        10,
					ErrorRate:         0.01,
					BehaviorStability: 0.92,
				},
			},
		},
	}
}

func TestAssessTrustMatureEntitySmoothBurstTightening(t *testing.T) {
	base := veteranFamiliarInput()
	zero := AssessTrust(base)
	if zero.Tier != TrustTierHigh || zero.TrustScore < 0.85 {
		t.Fatalf("expected high trust for mature entity on familiar endpoint, got %+v", zero)
	}
	if zero.FamiliarityScore < 0.85 || zero.DeductionFactor < 0.85 {
		t.Fatalf("expected high familiarity and deduction factor, got %+v", zero)
	}
	for _, want := range []string{"verified_subject", "mature_device", "mature_baseline", "drift_free_history", "familiar_endpoint"} {
		if !slices.Contains(zero.Reasons, want) {
			t.Fatalf("expected reason %q in %v", want, zero.Reasons)
		}
	}

	// Verify there is no brittle cliff-drop to 0 at 3 distinct values in 10 minutes:
	// DeductionFactor must tighten smoothly and remain strongly positive for normal
	// consecutive submissions on a familiar endpoint.
	counts := []int{0, 1, 2, 3, 4, 5, 6, 8, 12, 20, 35}
	prev := 1.01
	var factors []float64
	for _, n := range counts {
		in := base
		in.RecentDistinctValues = n
		got := AssessTrust(in)
		if got.VetoReason != "" {
			t.Fatalf("count=%d unexpectedly vetoed: %+v", n, got)
		}
		if got.DeductionFactor > prev {
			t.Fatalf("DeductionFactor not monotonic at count=%d: %.3f > %.3f", n, got.DeductionFactor, prev)
		}
		prev = got.DeductionFactor
		factors = append(factors, got.DeductionFactor)
	}

	// At 3 and 4 distinct values, veteran on familiar endpoint stays well above zero
	// and has a smooth delta from count=2 -> count=3 -> count=4.
	f2, f3, f4, f35 := factors[2], factors[3], factors[4], factors[len(factors)-1]
	if f3 < 0.65 || f4 < 0.55 {
		t.Fatalf("expected smooth positive deduction at 3 and 4 distinct values, got f3=%.3f f4=%.3f", f3, f4)
	}
	if (f2-f3) > 0.20 || (f3-f4) > 0.20 {
		t.Fatalf("detected cliff drop around count 3: f2=%.3f f3=%.3f f4=%.3f", f2, f3, f4)
	}
	if f35 >= 0.15 {
		t.Fatalf("expected extreme burst (35) to tighten strongly, got %.3f", f35)
	}

	// Contrast with an established but new-ish device on an unfamiliar endpoint at count=3.
	newish := TrustInput{
		HasDeviceIdentity:    true,
		DeviceAge:            12 * time.Hour,
		Endpoint:             "POST /api/tickets/submit",
		RecentDistinctValues: 3,
	}
	gotNewish := AssessTrust(newish)
	if gotNewish.DeductionFactor >= 0.05 {
		t.Fatalf("expected unfamiliar low-baseline device at 3 distinct values to tighten near 0, got %+v", gotNewish)
	}
	if f3 <= gotNewish.DeductionFactor*10 {
		t.Fatalf("expected clear separation between veteran (%.3f) and unfamiliar newish device (%.3f)", f3, gotNewish.DeductionFactor)
	}
}

func TestAssessTrustNewDeviceAndWeakIdentityFailClosed(t *testing.T) {
	// IP-only / no strong identity fails closed even with rich baseline fields.
	noID := veteranFamiliarInput()
	noID.HasVerifiedSubject = false
	noID.HasDeviceIdentity = false
	resNoID := AssessTrust(noID)
	if resNoID.TrustScore != 0 || resNoID.Tier != TrustTierNone || resNoID.DeductionFactor != 0 || resNoID.VetoReason != "no_strong_identity" {
		t.Fatalf("expected fail-closed no_strong_identity, got %+v", resNoID)
	}

	// Fresh device (< 6h) without verified subject fails closed.
	fresh := veteranFamiliarInput()
	fresh.HasVerifiedSubject = false
	fresh.DeviceAge = 2 * time.Hour
	resFresh := AssessTrust(fresh)
	if resFresh.TrustScore != 0 || resFresh.Tier != TrustTierNone || resFresh.DeductionFactor != 0 || resFresh.VetoReason != "device_too_new" {
		t.Fatalf("expected fail-closed device_too_new, got %+v", resFresh)
	}

	// Established device alone (24h, no subject, no baseline) earns only TrustTierLow.
	devOnly := AssessTrust(TrustInput{
		HasDeviceIdentity: true,
		DeviceAge:         24 * time.Hour,
		Endpoint:          "GET /api/orders/42",
	})
	if devOnly.Tier != TrustTierLow || devOnly.TrustScore <= 0 || devOnly.TrustScore >= 0.45 {
		t.Fatalf("expected TrustTierLow for bare 24h device, got %+v", devOnly)
	}
	if !slices.Contains(devOnly.Reasons, "unfamiliar_endpoint") {
		t.Fatalf("expected unfamiliar_endpoint reason, got %v", devOnly.Reasons)
	}
}

func TestAssessTrustVerifiedSubjectNewVsMatureDevice(t *testing.T) {
	// Verified subject on a new device MUST fail closed to zero trust regardless of
	// account verification or historical baseline.
	for _, age := range []time.Duration{0, 30 * time.Minute, 5*time.Hour + 59*time.Minute} {
		in := veteranFamiliarInput()
		in.HasVerifiedSubject = true
		in.HasDeviceIdentity = true
		in.DeviceAge = age
		got := AssessTrust(in)
		if got.TrustScore != 0 || got.Tier != TrustTierNone || got.DeductionFactor != 0 || got.VetoReason != "device_too_new" {
			t.Fatalf("verified subject + new device (age=%v) must fail closed, got %+v", age, got)
		}
	}

	// Verified subject on an established device (>= MinDeviceAge) earns positive trust,
	// and a mature device on a familiar endpoint reaches TrustTierHigh.
	established := veteranFamiliarInput()
	established.DeviceAge = 6 * time.Hour
	gotEst := AssessTrust(established)
	if gotEst.VetoReason != "" || gotEst.TrustScore <= 0 || gotEst.DeductionFactor <= 0 {
		t.Fatalf("verified subject + 6h established device should earn positive trust, got %+v", gotEst)
	}

	mature := veteranFamiliarInput()
	mature.DeviceAge = 14 * 24 * time.Hour
	gotMature := AssessTrust(mature)
	if gotMature.Tier != TrustTierHigh || gotMature.TrustScore <= gotEst.TrustScore {
		t.Fatalf("expected mature device (%.3f, %s) > 6h device (%.3f, %s)",
			gotMature.TrustScore, gotMature.Tier, gotEst.TrustScore, gotEst.Tier)
	}
}

func TestAssessTrustDriftAndCrossLayerContradictionsFailClosed(t *testing.T) {
	cases := []struct {
		name     string
		mutate   func(*TrustInput)
		wantVeto string
	}{
		{"active_ban", func(in *TrustInput) { in.ActiveBan = true }, "active_ban"},
		{"flagged", func(in *TrustInput) { in.Flagged = true }, "recent_ban_history"},
		{"twin_split", func(in *TrustInput) { in.TwinSplit = true }, "twin_split"},
		{"fingerprint_drift_flag", func(in *TrustInput) { in.FingerprintDrift = true }, "fingerprint_drift"},
		{"cross_layer_flag", func(in *TrustInput) { in.CrossLayerContradiction = true }, "cross_layer_contradiction"},
		{"signal_fingerprint_churn", func(in *TrustInput) { in.Signals = []string{"fingerprint_churn"} }, "signal:fingerprint_churn"},
		{"signal_identity_drift", func(in *TrustInput) { in.Signals = []string{"identity_drift"} }, "signal:identity_drift"},
		{"signal_tls_mismatch", func(in *TrustInput) { in.Signals = []string{"tls_mismatch"} }, "signal:tls_mismatch"},
		{"signal_header_mismatch", func(in *TrustInput) { in.Signals = []string{"header_mismatch"} }, "signal:header_mismatch"},
		{"signal_worker_mismatch", func(in *TrustInput) { in.Signals = []string{"worker_mismatch"} }, "signal:worker_mismatch"},
		{"signal_proto_tamper", func(in *TrustInput) { in.Signals = []string{"proto_tamper"} }, "signal:proto_tamper"},
		{"signal_canvas_noise", func(in *TrustInput) { in.Signals = []string{"canvas_noise"} }, "signal:canvas_noise"},
		{"signal_gpu_os_mismatch", func(in *TrustInput) { in.Signals = []string{"gpu_os_mismatch"} }, "signal:gpu_os_mismatch"},
		{"signal_bot_cadence", func(in *TrustInput) { in.Signals = []string{"bot_cadence"} }, "signal:bot_cadence"},
		{"high_risk_score", func(in *TrustInput) { in.RiskScore = 0.80 }, "high_risk_score"},
	}

	for _, tc := range cases {
		in := veteranFamiliarInput()
		tc.mutate(&in)
		got := AssessTrust(in)
		if got.TrustScore != 0 || got.Tier != TrustTierNone || got.DeductionFactor != 0 || got.VetoReason != tc.wantVeto {
			t.Fatalf("%s: expected fail-closed veto=%q, got %+v", tc.name, tc.wantVeto, got)
		}
	}
}

func TestAssessTrustCrossEndpointProbingAttenuatesAndVetoes(t *testing.T) {
	in := veteranFamiliarInput()
	in.Endpoint = "GET /api/export/all-records" // unfamiliar endpoint

	cleanUnfam := AssessTrust(in)
	in.RecentUnfamiliarHits = 3
	in.RecentUniqueEndpoints = 14
	probing := AssessTrust(in)
	if probing.TrustScore >= cleanUnfam.TrustScore*0.5 {
		t.Fatalf("expected strong probing attenuation: probing=%.3f vs cleanUnfam=%.3f", probing.TrustScore, cleanUnfam.TrustScore)
	}
	if !slices.Contains(probing.Reasons, "unfamiliar_endpoint_probing") || !slices.Contains(probing.Reasons, "broad_endpoint_spread") {
		t.Fatalf("expected probing and spread reasons, got %v", probing.Reasons)
	}

	// >= 5 unfamiliar hits on an unfamiliar endpoint triggers hard fail-closed veto.
	in.RecentUnfamiliarHits = 5
	vetoed := AssessTrust(in)
	if vetoed.TrustScore != 0 || vetoed.Tier != TrustTierNone || vetoed.DeductionFactor != 0 || vetoed.VetoReason != "cross_endpoint_probing" {
		t.Fatalf("expected cross_endpoint_probing veto, got %+v", vetoed)
	}
}

func TestAssessTrustSensitivePathProtection(t *testing.T) {
	sensitiveEndpoints := []string{
		"/admin",
		"POST /api/v1/admin/users",
		"POST /login",
		"POST /api/auth/signin?next=/dashboard",
		"/oauth2/token",
		"/api/v1/reset-password",
		"POST /checkout/confirm",
		"/api/pay/callback",
		`GET /api/public/..\..\admin\settings`,
		"/api/v1/public/../../admin/roles",
	}
	for _, ep := range sensitiveEndpoints {
		in := veteranFamiliarInput()
		in.Endpoint = ep
		got := AssessTrust(in)
		if got.TrustScore != 0 || got.Tier != TrustTierNone || got.DeductionFactor != 0 || got.VetoReason != "sensitive_path" {
			t.Fatalf("sensitive endpoint %q must fail closed, got %+v", ep, got)
		}
	}

	// Explicit SensitivePath flag protects arbitrary custom paths.
	explicit := veteranFamiliarInput()
	explicit.SensitivePath = true
	gotExplicit := AssessTrust(explicit)
	if gotExplicit.VetoReason != "sensitive_path" || gotExplicit.DeductionFactor != 0 {
		t.Fatalf("explicit SensitivePath failed to veto: %+v", gotExplicit)
	}

	// Custom ExtraSensitivePrefixes protects deployment-specific routes.
	cfg := DefaultTrustConfig()
	cfg.ExtraSensitivePrefixes = []string{"/api/tickets"}
	gotCustom := AssessTrustWithConfig(veteranFamiliarInput(), cfg)
	if gotCustom.VetoReason != "sensitive_path" || gotCustom.DeductionFactor != 0 {
		t.Fatalf("custom sensitive prefix failed to veto: %+v", gotCustom)
	}

	// Non-sensitive lookalike segments must not false-positive.
	for _, benign := range []string{"/api/author/bio", "/api/payload/upload", "/api/v1/tickets/12345"} {
		if IsSensitiveEndpoint(benign) {
			t.Fatalf("benign endpoint %q falsely flagged as sensitive", benign)
		}
	}
}

func TestNormalizeEndpointAndNonFiniteResilience(t *testing.T) {
	tests := []struct {
		in   string
		want string
	}{
		{"POST /api/v1/tickets/12345?draft=1", "POST /api/v1/tickets/:id"},
		{"get /API/Orders/550e8400-e29b-41d4-a716-446655440000#top", "GET /api/orders/:id"},
		{"/api/items/abcdef0123456789abcdef01", "/api/items/:id"},
		{`/api/v2/a/../b\99`, "/api/v2/b/:id"},
		{"", ""},
	}
	for _, tc := range tests {
		if got := NormalizeEndpoint(tc.in); got != tc.want {
			t.Fatalf("NormalizeEndpoint(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}

	for _, bad := range []float64{math.NaN(), math.Inf(1), math.Inf(-1)} {
		in := veteranFamiliarInput()
		in.Baseline.BehaviorStability = bad
		in.EndpointFamiliarity = &EndpointFamiliarity{
			Endpoint:          "POST /api/tickets/submit",
			RequestCount:      100,
			ActiveDays:        10,
			BehaviorStability: bad,
			ErrorRate:         bad,
		}
		got := AssessTrust(in)
		if math.IsNaN(got.TrustScore) || math.IsInf(got.TrustScore, 0) || got.TrustScore < 0 || got.TrustScore > 1 {
			t.Fatalf("non-finite TrustScore for bad=%v: %+v", bad, got)
		}
		if math.IsNaN(got.DeductionFactor) || math.IsInf(got.DeductionFactor, 0) || got.DeductionFactor < 0 || got.DeductionFactor > 1 {
			t.Fatalf("non-finite DeductionFactor for bad=%v: %+v", bad, got)
		}
	}

	// NaN or +Inf RiskScore fails closed as high_risk_score.
	for _, badRisk := range []float64{math.NaN(), math.Inf(1)} {
		in := veteranFamiliarInput()
		in.RiskScore = badRisk
		got := AssessTrust(in)
		if got.VetoReason != "high_risk_score" || got.TrustScore != 0 || got.DeductionFactor != 0 {
			t.Fatalf("expected non-finite risk %v to fail closed, got %+v", badRisk, got)
		}
	}
}

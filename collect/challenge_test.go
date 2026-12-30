package collect

import (
	"testing"
	"time"
)

func TestReportVerifierLifecycleAndBindings(t *testing.T) {
	now := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	v := NewReportVerifier("verifier-secret", ReportVerifierOptions{
		BaseDifficulty: 8,
		MaxDifficulty:  12,
		Now:            func() time.Time { return now },
	})

	ctx := ReportContext{
		Owner:     "example.com",
		ClientIP:  "203.0.113.10",
		UserAgent: "Mozilla/5.0 Chrome/131.0.0.0",
		JA4:       "t13d1516h2_8daaf6152771_aaaaaaaaaaaa",
	}
	rawF := "gl:a1b2c3d4,gp:11223344"
	sigs := []ReportSignal{
		{Action: "webdriver"},
		{Action: "engine_mismatch", Detail: map[string]string{"engine": "v8", "claim": "firefox"}},
	}
	canon := CanonicalSignals(sigs)
	if canon != "webdriver\nengine_mismatch?claim=firefox&engine=v8" {
		t.Fatalf("unexpected canonical signals: %q", canon)
	}

	tok, diff := v.Issue(ctx)
	if tok == "" || diff != 8 {
		t.Fatalf("Issue = (%q, %d), want non-empty token with difficulty 8", tok, diff)
	}
	nonce := SolveReportChallenge(tok, rawF, canon, diff)

	// Tampered features or stripped signals must fail without consuming the challenge.
	if v.Verify(ctx, tok, nonce, "gl:ffffffff,gp:11223344", canon) {
		t.Fatal("tampered features accepted")
	}
	if v.Verify(ctx, tok, nonce, rawF, "") {
		t.Fatal("stripped signals accepted")
	}

	// Mismatched IP, UA, Owner, or JA4b must fail without consuming the challenge.
	badIP := ctx
	badIP.ClientIP = "203.0.113.99"
	if v.Verify(badIP, tok, nonce, rawF, canon) {
		t.Fatal("mismatched IP accepted")
	}
	badUA := ctx
	badUA.UserAgent = "curl/8.5.0"
	if v.Verify(badUA, tok, nonce, rawF, canon) {
		t.Fatal("mismatched UA accepted")
	}
	badOwner := ctx
	badOwner.Owner = "other.example.com"
	if v.Verify(badOwner, tok, nonce, rawF, canon) {
		t.Fatal("mismatched Owner accepted")
	}
	badJA4 := ctx
	badJA4.JA4 = "t13d1516h2_1711a4c0508c_aaaaaaaaaaaa"
	if v.Verify(badJA4, tok, nonce, rawF, canon) {
		t.Fatal("mismatched JA4 cipher hash accepted")
	}

	// Changing only JA4c (extension permutation) or ALPN stays valid via NormalizeJA4Stable.
	sameStableJA4 := ctx
	sameStableJA4.JA4 = "t13d1516h1_8daaf6152771_bbbbbbbbbbbb"
	if !v.Verify(sameStableJA4, tok, nonce, rawF, canon) {
		t.Fatal("valid proof with matching stable JA4 rejected")
	}

	// Replay of the same token must fail.
	if v.Verify(ctx, tok, nonce, rawF, canon) {
		t.Fatal("replayed challenge accepted")
	}
}

func TestReportVerifierExpiryAndEscalation(t *testing.T) {
	now := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	v := NewReportVerifier("verifier-secret", ReportVerifierOptions{
		TTL:                 30 * time.Second,
		BaseDifficulty:      8,
		MaxDifficulty:       11,
		EscalationThreshold: 2,
		RateWindow:          5 * time.Minute,
		Now:                 func() time.Time { return now },
	})
	ctx := ReportContext{Owner: "example.com", ClientIP: "198.51.100.5"}

	var diffs []int
	var lastTok string
	for range 10 {
		tok, d := v.Issue(ctx)
		lastTok = tok
		diffs = append(diffs, d)
	}
	want := []int{8, 8, 9, 9, 10, 10, 11, 11, 11, 11}
	for i := range want {
		if diffs[i] != want[i] {
			t.Fatalf("escalation diffs = %v, want %v", diffs, want)
		}
	}

	// Expired challenge must be rejected.
	nonce := SolveReportChallenge(lastTok, "gl:a1b2c3d4", "", diffs[len(diffs)-1])
	now = now.Add(31 * time.Second)
	if v.Verify(ctx, lastTok, nonce, "gl:a1b2c3d4", "") {
		t.Fatal("expired challenge accepted")
	}

	// After RateWindow elapses, difficulty resets to BaseDifficulty.
	now = now.Add(5 * time.Minute)
	_, resetDiff := v.Issue(ctx)
	if resetDiff != 8 {
		t.Fatalf("difficulty after rate window = %d, want 8", resetDiff)
	}
}

func TestReportVerifierZeroDifficultyStillEnforcesOneTimeBinding(t *testing.T) {
	v := NewReportVerifier("secret", ReportVerifierOptions{BaseDifficulty: -1})
	ctx := ReportContext{Owner: "example.com", ClientIP: "198.51.100.8", UserAgent: "UA"}
	tok, diff := v.Issue(ctx)
	if diff != 0 {
		t.Fatalf("difficulty = %d, want 0", diff)
	}
	if !v.Verify(ctx, tok, "", "gl:12345678", "") {
		t.Fatal("valid zero-difficulty challenge rejected")
	}
	if v.Verify(ctx, tok, "", "gl:12345678", "") {
		t.Fatal("zero-difficulty replay accepted")
	}
}

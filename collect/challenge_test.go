package collect

import (
	"testing"
	"time"
)

func TestReportVerifierLifecycleAndBindings(t *testing.T) {
	now := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	bindJA4 := true
	v := NewReportVerifier("verifier-secret", ReportVerifierOptions{
		BaseDifficulty: 8,
		MaxDifficulty:  12,
		BindJA4:        &bindJA4,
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

	// TLS 1.3 session resumption (extension count 1516->1517) and ALPN changes keep the same TCP cipher hash.
	resumedJA4 := ctx
	resumedJA4.JA4 = "t13d1517h1_8daaf6152771_bbbbbbbbbbbb"
	if !v.Verify(resumedJA4, tok, nonce, rawF, canon) {
		t.Fatal("valid proof with TLS session resumption JA4 rejected")
	}

	// Replay of the same token must fail.
	if v.Verify(ctx, tok, nonce, rawF, canon) {
		t.Fatal("replayed challenge accepted")
	}

	// Default verifier leaves BindJA4 off so TCP->QUIC/h3 migration never causes false rejections.
	vDefault := NewReportVerifier("verifier-secret", ReportVerifierOptions{
		BaseDifficulty: 8,
		Now:            func() time.Time { return now },
	})
	tokDef, diffDef := vDefault.Issue(ctx)
	nonceDef := SolveReportChallenge(tokDef, rawF, "", diffDef)
	quicCtx := ctx
	quicCtx.JA4 = "q13d0311h3_55b375c5d22e_cccccccccccc"
	if !vDefault.Verify(quicCtx, tokDef, nonceDef, rawF, "") {
		t.Fatal("default verifier unexpectedly rejected TCP->QUIC JA4 change")
	}
}

func TestReportVerifierStatelessIssueFloodAndFailClosedConsumedCap(t *testing.T) {
	now := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	v := NewReportVerifier("flood-secret", ReportVerifierOptions{
		BaseDifficulty:     8,
		MaxDifficulty:      32, // must be capped to maxChallengeDifficulty (20)
		MaxChallenges:      2,
		MaxChallengesPerIP: 2,
		Now:                func() time.Time { return now },
	})
	if v.maxDifficulty != maxChallengeDifficulty {
		t.Fatalf("maxDifficulty = %d, want capped %d", v.maxDifficulty, maxChallengeDifficulty)
	}

	victimCtx := ReportContext{Owner: "example.com", ClientIP: "198.51.100.1", UserAgent: "UA"}
	victimTok, victimDiff := v.Issue(victimCtx)
	victimNonce := SolveReportChallenge(victimTok, "gl:11111111", "", victimDiff)

	// Unauthenticated flood of Issue calls must never evict the victim's in-flight challenge.
	attackerCtx := ReportContext{Owner: "example.com", ClientIP: "203.0.113.99", UserAgent: "Bot"}
	for range 5000 {
		v.Issue(attackerCtx)
	}
	if !v.Verify(victimCtx, victimTok, victimNonce, "gl:11111111", "") {
		t.Fatal("victim challenge evicted by unverified Issue flood")
	}

	// Fill remaining consumed capacity (MaxChallenges = 2), then verify fail-closed without reopening replay.
	t2, d2 := v.Issue(victimCtx)
	n2 := SolveReportChallenge(t2, "gl:22222222", "", d2)
	if !v.Verify(victimCtx, t2, n2, "gl:22222222", "") {
		t.Fatal("second challenge failed before capacity")
	}
	t3, d3 := v.Issue(victimCtx)
	n3 := SolveReportChallenge(t3, "gl:33333333", "", d3)
	if st := v.VerifyStatus(victimCtx, t3, n3, "gl:33333333", ""); st != ChallengeCapacityExceeded {
		t.Fatalf("expected ChallengeCapacityExceeded when consumed map is full, got %v", st)
	}
	if v.Verify(victimCtx, victimTok, victimNonce, "gl:11111111", "") {
		t.Fatal("replay reopened while consumed map is full")
	}

	// Once earlier consumed entries expire, sweeping frees capacity for fresh challenges.
	now = now.Add(2 * time.Minute)
	t4, d4 := v.Issue(victimCtx)
	n4 := SolveReportChallenge(t4, "gl:44444444", "", d4)
	if !v.Verify(victimCtx, t4, n4, "gl:44444444", "") {
		t.Fatal("expected verification to recover after expired consumed entries are swept")
	}
}

func TestReportVerifierPerIPQuotaAndCreditCapIsolateFlooder(t *testing.T) {
	now := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	v := NewReportVerifier("quota-secret", ReportVerifierOptions{
		BaseDifficulty:      8,
		MaxDifficulty:       12,
		EscalationThreshold: 2,
		MaxRateCredits:      3,
		MaxChallenges:       64,
		MaxChallengesPerIP:  6,
		Now:                 func() time.Time { return now },
	})

	flooder := ReportContext{Owner: "example.com", ClientIP: "203.0.113.50", UserAgent: "Solver"}
	victim := ReportContext{Owner: "example.com", ClientIP: "198.51.100.88", UserAgent: "Chrome"}

	// First 3 solves credit back the counter (staying at base 8); after MaxRateCredits=3 is exhausted,
	// difficulty escalates; after MaxChallengesPerIP=6, the flooder is capped with ChallengeCapacityExceeded.
	var sawEscalation bool
	for i := range 6 {
		tok, diff := v.Issue(flooder)
		if diff > 8 {
			sawEscalation = true
		}
		nonce := SolveReportChallenge(tok, "gl:11111111", "", diff)
		if st := v.VerifyStatus(flooder, tok, nonce, "gl:11111111", ""); st != ChallengeOK {
			t.Fatalf("flooder solve %d failed before per-IP cap: status=%v", i, st)
		}
	}
	if !sawEscalation {
		t.Fatal("expected difficulty escalation once MaxRateCredits was exhausted")
	}
	tokOver, diffOver := v.Issue(flooder)
	nonceOver := SolveReportChallenge(tokOver, "gl:11111111", "", diffOver)
	if st := v.VerifyStatus(flooder, tokOver, nonceOver, "gl:11111111", ""); st != ChallengeCapacityExceeded {
		t.Fatalf("flooder beyond MaxChallengesPerIP: got %v, want ChallengeCapacityExceeded", st)
	}

	// Another IP remains completely unaffected at BaseDifficulty.
	vTok, vDiff := v.Issue(victim)
	if vDiff != 8 {
		t.Fatalf("victim difficulty = %d, want 8", vDiff)
	}
	vNonce := SolveReportChallenge(vTok, "gl:22222222", "", vDiff)
	if st := v.VerifyStatus(victim, vTok, vNonce, "gl:22222222", ""); st != ChallengeOK {
		t.Fatalf("victim blocked by flooder's per-IP cap: status=%v", st)
	}
}

func TestReportVerifierSharedNATVerifiedSolvesStayAtBaseDifficulty(t *testing.T) {
	now := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	v := NewReportVerifier("nat-secret", ReportVerifierOptions{
		BaseDifficulty:      8,
		MaxDifficulty:       16,
		EscalationThreshold: 3,
		Now:                 func() time.Time { return now },
	})
	natCtx := ReportContext{Owner: "example.com", ClientIP: "198.51.100.77", UserAgent: "Chrome"}
	for i := range 20 {
		tok, diff := v.Issue(natCtx)
		if diff != 8 {
			t.Fatalf("legitimate NAT request %d escalated to difficulty %d, want 8", i, diff)
		}
		nonce := SolveReportChallenge(tok, "gl:a1b2c3d4", "", diff)
		if !v.Verify(natCtx, tok, nonce, "gl:a1b2c3d4", "") {
			t.Fatalf("legitimate NAT request %d failed Verify", i)
		}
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

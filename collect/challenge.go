package collect

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"math/bits"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	defaultChallengeTTL                 = time.Minute
	defaultChallengeBaseDifficulty      = 12
	defaultChallengeMaxDifficulty       = 16
	maxChallengeDifficulty              = 20
	defaultChallengeEscalationThreshold = 3
	defaultChallengeRateWindow          = 10 * time.Minute
	defaultChallengeMaxRateCredits      = 64
	defaultMaxReportChallenges          = 200000
	defaultMaxReportChallengesPerIPCap  = 4096
	challengeClockSkew                  = 5 * time.Second
	maxChallengeNonceLen                = 64
)

// ChallengeStatus distinguishes verification success, invalid/replayed proofs, and capacity rejection.
type ChallengeStatus int

const (
	// ChallengeOK indicates the challenge and proof-of-work were valid and consumed.
	ChallengeOK ChallengeStatus = iota
	// ChallengeInvalid indicates an invalid, expired, mismatched, or replayed challenge/proof.
	ChallengeInvalid
	// ChallengeCapacityExceeded indicates the verifier's per-IP or global replay table is full
	// of unexpired entries and cannot accept additional verified challenges until old ones expire.
	ChallengeCapacityExceeded
)

// ReportContext binds a report challenge to the request's scope and client network/stack traits.
// Leaving a field empty omits that dimension from the binding.
type ReportContext struct {
	Owner     string
	ClientIP  string
	UserAgent string
	JA4       string
}

// ReportVerifierOptions configures ReportVerifier challenge lifetime, PoW difficulty scaling,
// bounded replay tracking, and request-context bindings.
type ReportVerifierOptions struct {
	// TTL is how long an issued challenge remains valid. Defaults to 1 minute.
	TTL time.Duration
	// BaseDifficulty is the minimum leading zero bits required in the SHA-256 proof.
	// Defaults to 12 (~4096 hashes; a few milliseconds in a browser).
	// Set to a negative value to disable PoW while keeping one-time context-bound challenges.
	BaseDifficulty int
	// MaxDifficulty caps adaptive difficulty escalation for repeated unsolved challenges from one IP.
	// Defaults to 16 and is capped at 20 to stay within collector.js's attempt budget.
	MaxDifficulty int
	// EscalationThreshold is how many unsolved challenges a single IP may accumulate within
	// RateWindow before difficulty starts escalating (+1 bit every 2 extra requests). Defaults to 3.
	// Verified challenges credit back the IP's counter up to MaxRateCredits per RateWindow so
	// normal shared NATs stay at BaseDifficulty without letting one IP solve indefinitely at base difficulty.
	EscalationThreshold int
	// MaxRateCredits caps how many successful verifications from one IP credit back its escalation
	// counter within a single RateWindow. Defaults to 64; set negative for unlimited credits.
	MaxRateCredits int
	// RateWindow is the sliding window for per-IP difficulty escalation. Defaults to 10 minutes.
	RateWindow time.Duration
	// MaxChallenges bounds total unexpired consumed challenge IDs kept for replay protection
	// per TTL per instance (a large distributed flood across many IPs can still reach this cap).
	// When full of unexpired IDs, Verify fails closed rather than evicting unexpired entries.
	// Defaults to 200000 (~3300 verified reports/sec at the default 1-minute TTL).
	MaxChallenges int
	// MaxChallengesPerIP bounds unexpired consumed challenge IDs held by any single ClientIP so
	// one IP cannot fill the global replay table and deny other IPs. Defaults to
	// min(4096, max(1, MaxChallenges/16)); set negative to disable the per-IP cap.
	MaxChallengesPerIP int
	// BindIP and BindUA control whether ClientIP and UserAgent are bound into the challenge
	// signature. Nil defaults to true.
	BindIP *bool
	BindUA *bool
	// BindJA4 binds the TLS cipher-suite fingerprint (JA4b on TCP, or normalized JA4 otherwise).
	// Nil defaults to false because TLS session resumption and HTTP/2->HTTP/3 migration can change
	// JA4 extension counts and transport markers between requests.
	BindJA4 *bool
	// Now provides the current time. Defaults to time.Now.
	Now func() time.Time
}

// ReportVerifier issues and verifies one-time, context-bound challenges with adaptive
// proof-of-work over the reported features and embedded anomaly signals.
//
// Challenge issuance is stateless (signed by secret), so unverified challenge floods cannot evict
// legitimate in-flight challenges. Replay tracking lives in process memory; multi-instance
// deployments sharing secret can issue and verify across instances, though sticky routing is
// recommended so one-time replay state stays local to the handling instance.
type ReportVerifier struct {
	secret              []byte
	ttl                 time.Duration
	baseDifficulty      int
	maxDifficulty       int
	escalationThreshold int
	maxRateCredits      int
	rateWindow          time.Duration
	maxChallenges       int
	maxChallengesPerIP  int
	bindIP              bool
	bindUA              bool
	bindJA4             bool
	now                 func() time.Time

	mu           sync.Mutex
	consumed     map[string]consumedChallengeEntry
	consumedByIP map[string]int
	lastSweep    time.Time
	rateActive   map[string]*ipRateEntry
	rateOld      map[string]*ipRateEntry
}

type consumedChallengeEntry struct {
	issuedAt time.Time
	ipKey    string
}

type ipRateEntry struct {
	windowStart time.Time
	count       int
	credits     int
}

// NewReportVerifier creates a ReportVerifier keyed with secret. When secret is empty, a random
// process-local key is generated.
func NewReportVerifier(secret string, opts ...ReportVerifierOptions) *ReportVerifier {
	var cfg ReportVerifierOptions
	if len(opts) > 0 {
		cfg = opts[0]
	}

	var key []byte
	if secret != "" {
		sum := sha256.Sum256([]byte("opentivec:report-verifier:" + secret))
		key = sum[:]
	} else {
		key = make([]byte, 32)
		_, _ = rand.Read(key)
	}

	ttl := cfg.TTL
	if ttl <= 0 {
		ttl = defaultChallengeTTL
	}
	baseDiff := cfg.BaseDifficulty
	if baseDiff == 0 {
		baseDiff = defaultChallengeBaseDifficulty
	} else if baseDiff < 0 {
		baseDiff = 0
	}
	maxDiff := cfg.MaxDifficulty
	if maxDiff <= 0 {
		maxDiff = defaultChallengeMaxDifficulty
	}
	if maxDiff > maxChallengeDifficulty {
		maxDiff = maxChallengeDifficulty
	}
	if baseDiff > maxDiff {
		baseDiff = maxDiff
	}
	escThresh := cfg.EscalationThreshold
	if escThresh <= 0 {
		escThresh = defaultChallengeEscalationThreshold
	}
	maxCredits := cfg.MaxRateCredits
	if maxCredits == 0 {
		maxCredits = defaultChallengeMaxRateCredits
	}
	rateWindow := cfg.RateWindow
	if rateWindow <= 0 {
		rateWindow = defaultChallengeRateWindow
	}
	maxCh := cfg.MaxChallenges
	if maxCh <= 0 {
		maxCh = defaultMaxReportChallenges
	}
	maxPerIP := cfg.MaxChallengesPerIP
	if maxPerIP == 0 {
		maxPerIP = min(defaultMaxReportChallengesPerIPCap, max(1, maxCh/16))
	} else if maxPerIP > maxCh {
		maxPerIP = maxCh
	}
	bindIP := cfg.BindIP == nil || *cfg.BindIP
	bindUA := cfg.BindUA == nil || *cfg.BindUA
	bindJA4 := cfg.BindJA4 != nil && *cfg.BindJA4
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}

	return &ReportVerifier{
		secret:              key,
		ttl:                 ttl,
		baseDifficulty:      baseDiff,
		maxDifficulty:       maxDiff,
		escalationThreshold: escThresh,
		maxRateCredits:      maxCredits,
		rateWindow:          rateWindow,
		maxChallenges:       maxCh,
		maxChallengesPerIP:  maxPerIP,
		bindIP:              bindIP,
		bindUA:              bindUA,
		bindJA4:             bindJA4,
		now:                 nowFn,
	}
}

// Issue creates a stateless, signed one-time challenge bound to ctx and returns (token, difficulty).
// Repeated unsolved requests from the same ClientIP within RateWindow escalate difficulty up to
// MaxDifficulty without writing to the replay map.
func (v *ReportVerifier) Issue(ctx ReportContext) (token string, difficulty int) {
	if v == nil {
		return "", 0
	}
	var rawID [16]byte
	_, _ = rand.Read(rawID[:])
	idHex := hex.EncodeToString(rawID[:])
	now := v.now()

	v.mu.Lock()
	difficulty = v.nextDifficultyLocked(ctx.ClientIP, now)
	v.mu.Unlock()

	payload := idHex + "." + strconv.FormatInt(now.UnixMilli(), 10) + "." + strconv.Itoa(difficulty)
	sig := v.signChallenge(payload, v.contextBinding(ctx))
	return payload + "." + sig, difficulty
}

// Verify validates that token was issued by v for ctx, has not expired or been consumed yet,
// and that nonce satisfies the PoW target over (token, rawFeatures, canonicalSignals).
// On success, the challenge ID is atomically recorded in the consumed set until TTL expiry and
// the client IP's escalation counter is credited back up to MaxRateCredits per RateWindow.
func (v *ReportVerifier) Verify(ctx ReportContext, token, nonce, rawFeatures, canonicalSignals string) bool {
	return v.VerifyStatus(ctx, token, nonce, rawFeatures, canonicalSignals) == ChallengeOK
}

// VerifyStatus performs the same validation as Verify while distinguishing invalid/replayed proofs
// (ChallengeInvalid) from per-IP or global replay-table saturation (ChallengeCapacityExceeded).
func (v *ReportVerifier) VerifyStatus(ctx ReportContext, token, nonce, rawFeatures, canonicalSignals string) ChallengeStatus {
	if v == nil || token == "" || len(nonce) > maxChallengeNonceLen {
		return ChallengeInvalid
	}
	idHex, issuedMs, difficulty, sig, ok := parseChallengeToken(token)
	if !ok {
		return ChallengeInvalid
	}
	now := v.now()
	issuedAt := time.UnixMilli(issuedMs)
	if now.Sub(issuedAt) > v.ttl || issuedAt.Sub(now) > challengeClockSkew {
		return ChallengeInvalid
	}
	payload := token[:len(token)-len(sig)-1]
	expectedSig := v.signChallenge(payload, v.contextBinding(ctx))
	if !hmac.Equal([]byte(sig), []byte(expectedSig)) {
		return ChallengeInvalid
	}
	if difficulty > 0 {
		if nonce == "" || !verifyProofOfWork(token, rawFeatures, canonicalSignals, nonce, difficulty) {
			return ChallengeInvalid
		}
	}

	ipKey := strings.TrimSpace(ctx.ClientIP)

	v.mu.Lock()
	defer v.mu.Unlock()
	// Re-read current time under the lock so a token cannot expire while waiting for the mutex
	// and slip past a concurrent sweep of expired consumed IDs.
	now = v.now()
	if now.Sub(issuedAt) > v.ttl || issuedAt.Sub(now) > challengeClockSkew {
		return ChallengeInvalid
	}
	if v.consumed == nil {
		v.consumed = make(map[string]consumedChallengeEntry)
		v.consumedByIP = make(map[string]int)
	}
	if _, replayed := v.consumed[idHex]; replayed {
		return ChallengeInvalid
	}

	atGlobalCap := len(v.consumed) >= v.maxChallenges
	atIPCap := v.maxChallengesPerIP > 0 && ipKey != "" && v.consumedByIP[ipKey] >= v.maxChallengesPerIP
	sweepInterval := min(v.ttl/4, time.Second)
	if sweepInterval <= 0 {
		sweepInterval = time.Millisecond
	}
	if v.lastSweep.IsZero() {
		v.lastSweep = now
	} else if now.Sub(v.lastSweep) >= v.ttl || ((atGlobalCap || atIPCap) && now.Sub(v.lastSweep) >= sweepInterval) {
		for k, entry := range v.consumed {
			if now.Sub(entry.issuedAt) > v.ttl {
				delete(v.consumed, k)
				if entry.ipKey != "" {
					if n := v.consumedByIP[entry.ipKey] - 1; n <= 0 {
						delete(v.consumedByIP, entry.ipKey)
					} else {
						v.consumedByIP[entry.ipKey] = n
					}
				}
			}
		}
		v.lastSweep = now
	}

	if len(v.consumed) >= v.maxChallenges {
		return ChallengeCapacityExceeded
	}
	if v.maxChallengesPerIP > 0 && ipKey != "" && v.consumedByIP[ipKey] >= v.maxChallengesPerIP {
		return ChallengeCapacityExceeded
	}
	v.consumed[idHex] = consumedChallengeEntry{issuedAt: issuedAt, ipKey: ipKey}
	if ipKey != "" {
		v.consumedByIP[ipKey]++
	}
	v.creditIPRateLocked(ipKey, now)
	return ChallengeOK
}

// SolveReportChallenge finds a hex nonce satisfying the SHA-256 leading-zero-bit difficulty
// over (token, rawFeatures, canonicalSignals). Intended for tests and Go clients.
func SolveReportChallenge(token, rawFeatures, canonicalSignals string, difficulty int) string {
	if difficulty <= 0 {
		return "0"
	}
	prefix := challengePoWPrefix(token, rawFeatures, canonicalSignals)
	var buf []byte
	for n := uint64(0); ; n++ {
		nonce := strconv.FormatUint(n, 16)
		buf = append(buf[:0], prefix...)
		buf = append(buf, nonce...)
		sum := sha256.Sum256(buf)
		if hasLeadingZeroBits(sum[:], difficulty) {
			return nonce
		}
	}
}

// CanonicalSignals produces the deterministic canonical representation of embedded signals
// covered by the challenge proof-of-work. Both Go and collector.js implement this exact format
// (detail keys must be ASCII so Go UTF-8 and JS UTF-16 sorting match):
//   - empty slice -> ""
//   - each signal -> "action" or "action?k1=v1&k2=v2" (detail keys sorted lexicographically)
//   - entries joined by "\n"
func CanonicalSignals(signals []ReportSignal) string {
	if len(signals) == 0 {
		return ""
	}
	var b strings.Builder
	for i, sig := range signals {
		if i > 0 {
			b.WriteByte('\n')
		}
		b.WriteString(sig.Action)
		if len(sig.Detail) == 0 {
			continue
		}
		keys := make([]string, 0, len(sig.Detail))
		for k := range sig.Detail {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		b.WriteByte('?')
		for j, k := range keys {
			if j > 0 {
				b.WriteByte('&')
			}
			b.WriteString(k)
			b.WriteByte('=')
			b.WriteString(sig.Detail[k])
		}
	}
	return b.String()
}

func (v *ReportVerifier) nextDifficultyLocked(clientIP string, now time.Time) int {
	if v.baseDifficulty <= 0 {
		return 0
	}
	ipKey := strings.TrimSpace(clientIP)
	if ipKey == "" {
		return v.baseDifficulty
	}
	if v.rateActive == nil || len(v.rateActive) >= v.maxChallenges {
		v.rateActive, v.rateOld = make(map[string]*ipRateEntry), v.rateActive
	}
	entry := v.rateActive[ipKey]
	if entry == nil {
		if old := v.rateOld[ipKey]; old != nil && now.Sub(old.windowStart) < v.rateWindow {
			entry = &ipRateEntry{windowStart: old.windowStart, count: old.count, credits: old.credits}
		} else {
			entry = &ipRateEntry{windowStart: now}
		}
		v.rateActive[ipKey] = entry
	}
	if now.Sub(entry.windowStart) >= v.rateWindow {
		entry.windowStart = now
		entry.count = 0
		entry.credits = 0
	}
	entry.count++
	if entry.count <= v.escalationThreshold {
		return v.baseDifficulty
	}
	extra := (entry.count - v.escalationThreshold + 1) / 2
	return min(v.baseDifficulty+extra, v.maxDifficulty)
}

func (v *ReportVerifier) creditIPRateLocked(ipKey string, now time.Time) {
	if ipKey == "" {
		return
	}
	credit := func(entry *ipRateEntry) {
		if entry == nil || now.Sub(entry.windowStart) >= v.rateWindow {
			return
		}
		if v.maxRateCredits > 0 && entry.credits >= v.maxRateCredits {
			return
		}
		if entry.count > 0 {
			entry.count--
			entry.credits++
		}
	}
	if entry := v.rateActive[ipKey]; entry != nil {
		credit(entry)
		return
	}
	credit(v.rateOld[ipKey])
}

func (v *ReportVerifier) contextBinding(ctx ReportContext) string {
	var b strings.Builder
	b.WriteString(strings.ToLower(strings.TrimSpace(ctx.Owner)))
	b.WriteByte(0)
	if v.bindIP {
		b.WriteString(strings.TrimSpace(ctx.ClientIP))
	}
	b.WriteByte(0)
	if v.bindUA {
		b.WriteString(strings.TrimSpace(ctx.UserAgent))
	}
	b.WriteByte(0)
	if v.bindJA4 {
		b.WriteString(ja4ChallengeBinding(ctx.JA4))
	}
	return b.String()
}

// ja4ChallengeBinding extracts the TLS cipher-suite hash ("t_<ja4b>") for TCP JA4 fingerprints so
// TLS 1.3 session resumption (which changes extension counts, e.g. 1516->1517) and ALPN changes do
// not break verification, falling back to NormalizeJA4Stable for non-TCP/unusual formats.
func ja4ChallengeBinding(ja4 string) string {
	ja4 = strings.ToLower(strings.TrimSpace(ja4))
	if ja4 == "" {
		return ""
	}
	parts := strings.Split(ja4, "_")
	if len(parts) >= 2 && len(parts[0]) >= 1 && parts[0][0] == 't' && len(parts[1]) == 12 {
		return "t_" + parts[1]
	}
	return NormalizeJA4Stable(ja4)
}

func (v *ReportVerifier) signChallenge(payload, binding string) string {
	mac := hmac.New(sha256.New, v.secret)
	_, _ = mac.Write([]byte(payload))
	_, _ = mac.Write([]byte{0})
	_, _ = mac.Write([]byte(binding))
	return hex.EncodeToString(mac.Sum(nil)[:16])
}

func parseChallengeToken(token string) (idHex string, issuedMs int64, difficulty int, sig string, ok bool) {
	parts := strings.Split(token, ".")
	if len(parts) != 4 || len(parts[0]) != 32 || len(parts[3]) != 32 {
		return "", 0, 0, "", false
	}
	if !isLowerHexStr(parts[0]) || !isLowerHexStr(parts[3]) {
		return "", 0, 0, "", false
	}
	issued, err1 := strconv.ParseInt(parts[1], 10, 64)
	diff, err2 := strconv.Atoi(parts[2])
	if err1 != nil || err2 != nil || diff < 0 || diff > maxChallengeDifficulty {
		return "", 0, 0, "", false
	}
	return parts[0], issued, diff, parts[3], true
}

func isLowerHexStr(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

func challengePoWPrefix(token, rawFeatures, canonicalSignals string) []byte {
	out := make([]byte, 0, len(token)+len(rawFeatures)+len(canonicalSignals)+4)
	out = append(out, token...)
	out = append(out, 0)
	out = append(out, rawFeatures...)
	out = append(out, 0)
	out = append(out, canonicalSignals...)
	out = append(out, 0)
	return out
}

func verifyProofOfWork(token, rawFeatures, canonicalSignals, nonce string, difficulty int) bool {
	if difficulty <= 0 {
		return true
	}
	buf := append(challengePoWPrefix(token, rawFeatures, canonicalSignals), nonce...)
	sum := sha256.Sum256(buf)
	return hasLeadingZeroBits(sum[:], difficulty)
}

func hasLeadingZeroBits(hash []byte, difficulty int) bool {
	fullBytes := difficulty / 8
	remBits := difficulty % 8
	if fullBytes > len(hash) {
		return false
	}
	for i := 0; i < fullBytes; i++ {
		if hash[i] != 0 {
			return false
		}
	}
	if remBits == 0 {
		return true
	}
	if fullBytes >= len(hash) {
		return false
	}
	return bits.LeadingZeros8(hash[fullBytes]) >= remBits
}

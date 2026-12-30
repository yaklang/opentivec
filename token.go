package opentivec

import (
	"cmp"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"slices"
	"strconv"
	"strings"
	"time"
)

const (
	// DefaultDeviceCookieName is the default HttpOnly cookie carrying the signed device token.
	DefaultDeviceCookieName = "otv_device"
	// DefaultDeviceLifetime is the default lifetime of a signed device token.
	DefaultDeviceLifetime = 30 * 24 * time.Hour

	deviceIDHexLen = 64 // 32 random bytes
	tokenIDHexLen  = 32 // 16 random bytes
)

// DeviceTokenClaims represents the verified identity and credential-instance metadata
// encoded inside a signed device token.
type DeviceTokenClaims struct {
	DeviceID  string
	TokenID   string
	IssuedAt  time.Time
	ExpiresAt time.Time
}

// NewDeviceID generates a fresh random 256-bit device ID encoded as 64 lowercase hex characters.
func NewDeviceID() string {
	buf := make([]byte, 32)
	_, _ = rand.Read(buf)
	return hex.EncodeToString(buf)
}

// NewTokenID generates a fresh random 128-bit credential-instance ID encoded as 32 lowercase hex characters.
func NewTokenID() string {
	buf := make([]byte, 16)
	_, _ = rand.Read(buf)
	return hex.EncodeToString(buf)
}

// TokenDigest computes a truncated 24-hex-char HMAC-SHA256 digest for a credential-instance TokenID.
func TokenDigest(secret, tokenID string) string {
	if tokenID == "" {
		return ""
	}
	return IdentityDigest(secret, "token", tokenID)
}

// SealDeviceTokenClaims signs a four-part device token ("deviceID.tokenID.issuedUnix.expiresUnix")
// bound to domain using HMAC-SHA256 and returns the encoded token along with the normalized claims.
// When claims.TokenID is empty, a fresh random TokenID is generated.
// When claims.IssuedAt is zero, it defaults to ExpiresAt minus DefaultDeviceLifetime.
func SealDeviceTokenClaims(secret, domain string, claims DeviceTokenClaims) (string, DeviceTokenClaims) {
	if secret == "" || !isLowerHex(claims.DeviceID, deviceIDHexLen) || claims.ExpiresAt.IsZero() {
		return "", DeviceTokenClaims{}
	}
	if claims.TokenID == "" {
		claims.TokenID = NewTokenID()
	} else if !isLowerHex(claims.TokenID, tokenIDHexLen) {
		return "", DeviceTokenClaims{}
	}
	if claims.IssuedAt.IsZero() {
		claims.IssuedAt = claims.ExpiresAt.Add(-DefaultDeviceLifetime)
	}
	claims.IssuedAt = time.Unix(claims.IssuedAt.Unix(), 0).UTC()
	claims.ExpiresAt = time.Unix(claims.ExpiresAt.Unix(), 0).UTC()

	payload := claims.DeviceID + "." +
		claims.TokenID + "." +
		strconv.FormatInt(claims.IssuedAt.Unix(), 10) + "." +
		strconv.FormatInt(claims.ExpiresAt.Unix(), 10)

	sig := signTokenPayload(secret, domain, payload)
	tok := base64.RawURLEncoding.EncodeToString([]byte(payload)) + "." +
		base64.RawURLEncoding.EncodeToString(sig)
	return tok, claims
}

// SealDeviceToken signs deviceID with expiresAt bound to domain using HMAC-SHA256,
// generating a unique credential-instance TokenID per call.
func SealDeviceToken(secret, domain, deviceID string, expiresAt time.Time) string {
	tok, _ := SealDeviceTokenClaims(secret, domain, DeviceTokenClaims{
		DeviceID:  deviceID,
		ExpiresAt: expiresAt,
	})
	return tok
}

// OpenDeviceTokenClaims verifies token for domain at now and returns its decoded DeviceTokenClaims.
// Supports both four-part tokens ("deviceID.tokenID.issuedUnix.expiresUnix") and legacy two-part
// tokens ("deviceID.expiresUnix", deriving a deterministic fallback TokenID and inferring IssuedAt
// from lifetime).
func OpenDeviceTokenClaims(secret, domain, token string, lifetime time.Duration, now time.Time) (DeviceTokenClaims, bool) {
	if secret == "" || token == "" {
		return DeviceTokenClaims{}, false
	}
	rawPayload, rawSig, ok := strings.Cut(token, ".")
	if !ok || strings.Contains(rawSig, ".") {
		return DeviceTokenClaims{}, false
	}
	payloadBytes, err := base64.RawURLEncoding.Strict().DecodeString(rawPayload)
	if err != nil {
		return DeviceTokenClaims{}, false
	}
	signature, err := base64.RawURLEncoding.Strict().DecodeString(rawSig)
	if err != nil {
		return DeviceTokenClaims{}, false
	}
	payload := string(payloadBytes)
	expectedSig := signTokenPayload(secret, domain, payload)
	if !hmac.Equal(signature, expectedSig) {
		return DeviceTokenClaims{}, false
	}

	parts := strings.Split(payload, ".")
	switch len(parts) {
	case 4:
		deviceID, tokenID, rawIssued, rawExpires := parts[0], parts[1], parts[2], parts[3]
		if !isLowerHex(deviceID, deviceIDHexLen) || !isLowerHex(tokenID, tokenIDHexLen) {
			return DeviceTokenClaims{}, false
		}
		issuedUnix, err1 := strconv.ParseInt(rawIssued, 10, 64)
		expiresUnix, err2 := strconv.ParseInt(rawExpires, 10, 64)
		if err1 != nil || err2 != nil || now.Unix() > expiresUnix {
			return DeviceTokenClaims{}, false
		}
		return DeviceTokenClaims{
			DeviceID:  deviceID,
			TokenID:   tokenID,
			IssuedAt:  time.Unix(issuedUnix, 0).UTC(),
			ExpiresAt: time.Unix(expiresUnix, 0).UTC(),
		}, true

	case 2:
		deviceID, rawExpires := parts[0], parts[1]
		if !isLowerHex(deviceID, deviceIDHexLen) {
			return DeviceTokenClaims{}, false
		}
		expiresUnix, err := strconv.ParseInt(rawExpires, 10, 64)
		if err != nil || now.Unix() > expiresUnix {
			return DeviceTokenClaims{}, false
		}
		if lifetime <= 0 {
			lifetime = DefaultDeviceLifetime
		}
		sigHash := sha256.Sum256(signature)
		expiresAt := time.Unix(expiresUnix, 0).UTC()
		return DeviceTokenClaims{
			DeviceID:  deviceID,
			TokenID:   hex.EncodeToString(sigHash[:16]),
			IssuedAt:  expiresAt.Add(-lifetime),
			ExpiresAt: expiresAt,
		}, true

	default:
		return DeviceTokenClaims{}, false
	}
}

// OpenDeviceToken verifies token for domain at now and returns the deviceID and issue time.
// Returns ("", zero) if invalid, tampered, domain-mismatched, or expired.
func OpenDeviceToken(secret, domain, token string, lifetime time.Duration, now time.Time) (string, time.Time) {
	claims, ok := OpenDeviceTokenClaims(secret, domain, token, lifetime, now)
	if !ok {
		return "", time.Time{}
	}
	return claims.DeviceID, claims.IssuedAt
}

// MatchCookieDomain returns the longest configured parent domain that host belongs to, or "".
func MatchCookieDomain(host string, domains []string) string {
	host = strings.ToLower(WithoutPort(host))
	best := ""
	for _, domain := range domains {
		domain = strings.Trim(strings.ToLower(domain), ".")
		if domain != "" && (host == domain || strings.HasSuffix(host, "."+domain)) && len(domain) > len(best) {
			best = domain
		}
	}
	return best
}

// matchingCookieDomains returns all distinct normalized configured parent domains that host
// belongs to, ordered from longest (most specific) to shortest.
func matchingCookieDomains(host string, domains []string) []string {
	if len(domains) == 0 {
		return nil
	}
	host = strings.ToLower(WithoutPort(host))
	var matched []string
	for _, domain := range domains {
		domain = strings.Trim(strings.ToLower(domain), ".")
		if domain != "" && (host == domain || strings.HasSuffix(host, "."+domain)) && !slices.Contains(matched, domain) {
			matched = append(matched, domain)
		}
	}
	slices.SortFunc(matched, func(a, b string) int {
		if c := cmp.Compare(len(b), len(a)); c != 0 {
			return c
		}
		return cmp.Compare(a, b)
	})
	return matched
}

func signTokenPayload(secret, domain, payload string) []byte {
	mac := hmac.New(sha256.New, []byte(secret))
	_, _ = mac.Write([]byte(strings.ToLower(domain)))
	_, _ = mac.Write([]byte{0})
	_, _ = mac.Write([]byte(payload))
	return mac.Sum(nil)
}

func isLowerHex(s string, wantLen int) bool {
	if len(s) != wantLen {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

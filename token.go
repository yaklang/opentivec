package opentivec

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"strconv"
	"strings"
	"time"
)

const (
	// DefaultDeviceCookieName is the default HttpOnly cookie carrying the signed device token.
	DefaultDeviceCookieName = "otv_device"
	// DefaultDeviceLifetime is the default lifetime of a signed device token.
	DefaultDeviceLifetime = 30 * 24 * time.Hour
	deviceIDHexLen        = 64 // 32 random bytes
)

// NewDeviceID generates a fresh random 256-bit device ID encoded as 64 lowercase hex characters.
func NewDeviceID() string {
	buf := make([]byte, 32)
	_, _ = rand.Read(buf)
	return hex.EncodeToString(buf)
}

// SealDeviceToken signs deviceID with expiresAt bound to domain using HMAC-SHA256.
func SealDeviceToken(secret, domain, deviceID string, expiresAt time.Time) string {
	if secret == "" || len(deviceID) != deviceIDHexLen {
		return ""
	}
	payload := deviceID + "." + strconv.FormatInt(expiresAt.Unix(), 10)
	mac := hmac.New(sha256.New, []byte(secret))
	_, _ = mac.Write([]byte(strings.ToLower(domain) + "\x00" + payload))
	return base64.RawURLEncoding.EncodeToString([]byte(payload)) + "." +
		base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

// OpenDeviceToken verifies token for domain at now and returns the deviceID and estimated issue time.
// Returns ("", zero) if invalid, tampered, domain-mismatched, or expired.
func OpenDeviceToken(secret, domain, token string, lifetime time.Duration, now time.Time) (string, time.Time) {
	if secret == "" || token == "" {
		return "", time.Time{}
	}
	rawPayload, rawSig, ok := strings.Cut(token, ".")
	if !ok || strings.Contains(rawSig, ".") {
		return "", time.Time{}
	}
	payloadBytes, err := base64.RawURLEncoding.DecodeString(rawPayload)
	if err != nil {
		return "", time.Time{}
	}
	signature, err := base64.RawURLEncoding.DecodeString(rawSig)
	if err != nil {
		return "", time.Time{}
	}
	payload := string(payloadBytes)
	deviceID, rawExpires, ok := strings.Cut(payload, ".")
	if !ok || len(deviceID) != deviceIDHexLen || strings.Contains(rawExpires, ".") {
		return "", time.Time{}
	}
	expiresAt, err := strconv.ParseInt(rawExpires, 10, 64)
	if err != nil || now.Unix() > expiresAt {
		return "", time.Time{}
	}
	mac := hmac.New(sha256.New, []byte(secret))
	_, _ = mac.Write([]byte(strings.ToLower(domain) + "\x00" + payload))
	if !hmac.Equal(signature, mac.Sum(nil)) {
		return "", time.Time{}
	}
	if lifetime <= 0 {
		lifetime = DefaultDeviceLifetime
	}
	return deviceID, time.Unix(expiresAt, 0).Add(-lifetime)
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

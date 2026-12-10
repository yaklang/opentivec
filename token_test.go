package opentivec

import (
	"strings"
	"testing"
	"time"
)

func TestNewDeviceID(t *testing.T) {
	id1 := NewDeviceID()
	id2 := NewDeviceID()
	if len(id1) != 64 || len(id2) != 64 {
		t.Fatalf("expected 64-char hex device IDs, got %d and %d", len(id1), len(id2))
	}
	if id1 == id2 {
		t.Fatalf("expected unique device IDs, got identical %q", id1)
	}
	for _, r := range id1 {
		if !strings.ContainsRune("0123456789abcdef", r) {
			t.Fatalf("unexpected non-hex char %q in %q", r, id1)
		}
	}
}

func TestSealAndOpenDeviceToken(t *testing.T) {
	secret := "test-secret-key"
	now := time.Unix(1700000000, 0).UTC()
	lifetime := 30 * 24 * time.Hour
	deviceID := NewDeviceID()

	tok := SealDeviceToken(secret, "Example.COM", deviceID, now.Add(lifetime))
	if tok == "" {
		t.Fatal("expected non-empty token")
	}

	gotID, issued := OpenDeviceToken(secret, "example.com", tok, lifetime, now.Add(time.Hour))
	if gotID != deviceID {
		t.Fatalf("deviceID mismatch: got %q, want %q", gotID, deviceID)
	}
	if !issued.Equal(now) {
		t.Fatalf("issued mismatch: got %v, want %v", issued, now)
	}

	// Wrong domain
	if id, _ := OpenDeviceToken(secret, "other.com", tok, lifetime, now); id != "" {
		t.Fatalf("expected empty ID on wrong domain, got %q", id)
	}

	// Wrong secret
	if id, _ := OpenDeviceToken("wrong-secret", "example.com", tok, lifetime, now); id != "" {
		t.Fatalf("expected empty ID on wrong secret, got %q", id)
	}

	// Expired token
	if id, _ := OpenDeviceToken(secret, "example.com", tok, lifetime, now.Add(lifetime+time.Second)); id != "" {
		t.Fatalf("expected empty ID on expired token, got %q", id)
	}

	// Tampered token
	tampered := tok[:len(tok)-1] + "A"
	if tampered == tok {
		tampered = tok[:len(tok)-1] + "B"
	}
	if id, _ := OpenDeviceToken(secret, "example.com", tampered, lifetime, now); id != "" {
		t.Fatalf("expected empty ID on tampered token, got %q", id)
	}

	// Invalid inputs to SealDeviceToken
	if SealDeviceToken("", "example.com", deviceID, now.Add(lifetime)) != "" {
		t.Fatal("expected empty token for empty secret")
	}
	if SealDeviceToken(secret, "example.com", "short", now.Add(lifetime)) != "" {
		t.Fatal("expected empty token for short deviceID")
	}
}

func TestMatchCookieDomain(t *testing.T) {
	domains := []string{"example.com", ".sub.example.com", "other.org"}
	tests := []struct {
		host string
		want string
	}{
		{"example.com", "example.com"},
		{"app.example.com:8443", "example.com"},
		{"a.sub.example.com", "sub.example.com"},
		{"sub.example.com", "sub.example.com"},
		{"notexample.com", ""},
		{"other.org:443", "other.org"},
		{"", ""},
	}
	for _, tc := range tests {
		if got := MatchCookieDomain(tc.host, domains); got != tc.want {
			t.Errorf("MatchCookieDomain(%q) = %q, want %q", tc.host, got, tc.want)
		}
	}
}

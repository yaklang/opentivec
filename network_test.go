package opentivec

import "testing"

func TestWithoutPort(t *testing.T) {
	tests := []struct {
		in, want string
	}{
		{"example.com:8080", "example.com"},
		{"example.com", "example.com"},
		{"[::1]:443", "::1"},
		{"[2001:db8::1]", "2001:db8::1"},
		{" 192.0.2.1:1234 ", "192.0.2.1"},
		{"", ""},
	}
	for _, tc := range tests {
		if got := WithoutPort(tc.in); got != tc.want {
			t.Errorf("WithoutPort(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestClientNetwork(t *testing.T) {
	tests := []struct {
		in, want string
	}{
		{"203.0.113.42", "203.0.113.42"},
		{"::ffff:203.0.113.42", "203.0.113.42"},
		{"2001:db8:abcd:0012:1234:5678:9abc:def0", "2001:db8:abcd:12::/64"},
		{"invalid", "invalid"},
	}
	for _, tc := range tests {
		if got := ClientNetwork(tc.in); got != tc.want {
			t.Errorf("ClientNetwork(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestRecoveryNetwork(t *testing.T) {
	tests := []struct {
		in, want string
	}{
		{"203.0.113.42", "203.0.113.0"},
		{"2001:db8:abcd:0012::1", "2001:db8:abcd::"},
		{"not-an-ip", ""},
	}
	for _, tc := range tests {
		if got := RecoveryNetwork(tc.in); got != tc.want {
			t.Errorf("RecoveryNetwork(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestIPClassificationsAndCIDRs(t *testing.T) {
	if !IsCGNAT("100.64.0.1") || !IsCGNAT("100.127.255.254") {
		t.Fatal("expected CGNAT addresses to match")
	}
	if IsCGNAT("100.128.0.1") || IsCGNAT("203.0.113.1") {
		t.Fatal("expected non-CGNAT addresses not to match")
	}

	for _, ip := range []string{"10.0.0.1", "172.16.5.1", "192.168.1.10", "127.0.0.1", "::1", "fc00::1", "fe80::1"} {
		if !IsPrivateIP(ip) {
			t.Errorf("expected %q to be private", ip)
		}
	}
	for _, ip := range []string{"203.0.113.1", "8.8.8.8", "2001:db8::1"} {
		if IsPrivateIP(ip) {
			t.Errorf("expected %q not to be private", ip)
		}
	}

	prefixes := ParseCIDRs([]string{"198.51.100.0/24", "203.0.113.7", "", "bad-cidr"})
	if len(prefixes) != 2 {
		t.Fatalf("expected 2 parsed prefixes, got %d", len(prefixes))
	}
	if !InPrefixes("198.51.100.99", prefixes) || !InPrefixes("203.0.113.7", prefixes) {
		t.Fatal("expected configured IPs to match prefixes")
	}
	if InPrefixes("203.0.113.8", prefixes) {
		t.Fatal("expected unmatched IP not to match prefixes")
	}
}

func TestClassifySharedIP(t *testing.T) {
	prefixes := ParseCIDRs([]string{"198.51.100.0/24"})
	tests := []struct {
		ip                string
		privateIndividual bool
		want              string
	}{
		{"", false, ""},
		{"100.64.10.5", false, SharedReasonCGNAT},
		{"10.0.1.20", false, SharedReasonPrivate},
		{"10.0.1.20", true, ""},
		{"198.51.100.42", true, SharedReasonConfiguredCIDR},
		{"203.0.113.9", false, ""},
	}
	for _, tc := range tests {
		if got := ClassifySharedIP(tc.ip, prefixes, tc.privateIndividual); got != tc.want {
			t.Errorf("ClassifySharedIP(%q, privateIndividual=%v) = %q, want %q", tc.ip, tc.privateIndividual, got, tc.want)
		}
	}
}

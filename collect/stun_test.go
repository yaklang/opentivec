package collect

import (
	"bytes"
	"crypto/hmac"
	"crypto/md5"
	"crypto/sha1"
	"encoding/binary"
	"net"
	"net/netip"
	"slices"
	"testing"
	"time"
)

func stunRequest() []byte {
	req := binary.BigEndian.AppendUint32([]byte{0, 1, 0, 0}, stunMagicCookie)
	return append(req, "abcdefghijkl"...)
}

func allocateRequest(user, realm, nonce, password string) []byte {
	tx := append(binary.BigEndian.AppendUint32(nil, stunMagicCookie), "1234567890ab"...)
	attrs := appendSTUNAttr(nil, stunAttrRequestedTransport, []byte{17, 0, 0, 0})
	if user != "" {
		attrs = appendSTUNAttr(attrs, stunAttrUsername, []byte(user))
	}
	if realm != "" {
		attrs = appendSTUNAttr(attrs, stunAttrRealm, []byte(realm))
	}
	if nonce != "" {
		attrs = appendSTUNAttr(attrs, stunAttrNonce, []byte(nonce))
	}
	msgLen := len(attrs)
	if password != "" {
		msgLen += 4 + stunIntegrityBytes
	}
	req := binary.BigEndian.AppendUint16(nil, stunAllocateRequest)
	req = binary.BigEndian.AppendUint16(req, uint16(msgLen))
	req = append(req, tx...)
	req = append(req, attrs...)
	if password != "" {
		key := md5.Sum([]byte(user + ":" + realm + ":" + password))
		mac := hmac.New(sha1.New, key[:])
		_, _ = mac.Write(req)
		req = appendSTUNAttr(req, stunAttrMessageIntegrity, mac.Sum(nil))
	}
	return req
}

func parseSTUNError(resp []byte) (code int, realm, nonce string, hasMI bool) {
	if len(resp) < stunHeaderBytes || binary.BigEndian.Uint16(resp) != stunAllocateError {
		return 0, "", "", false
	}
	pos := stunHeaderBytes
	for pos+4 <= len(resp) {
		typ := binary.BigEndian.Uint16(resp[pos : pos+2])
		l := int(binary.BigEndian.Uint16(resp[pos+2 : pos+4]))
		val := resp[pos+4 : pos+4+l]
		switch typ {
		case stunAttrErrorCode:
			if len(val) >= 4 {
				code = int(val[2])*100 + int(val[3])
			}
		case stunAttrRealm:
			realm = string(val)
		case stunAttrNonce:
			nonce = string(val)
		case stunAttrMessageIntegrity:
			hasMI = len(val) == stunIntegrityBytes
		}
		pos += 4 + ((l + 3) &^ 3)
	}
	return code, realm, nonce, hasMI
}

func TestServeSTUN(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- ServeSTUN(pc) }()

	client, err := net.Dial("udp", pc.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	_ = client.SetDeadline(time.Now().Add(5 * time.Second))
	_, _ = client.Write([]byte("not stun"))                     // ignored
	if _, err := client.Write(make([]byte, 1600)); err != nil { // must not end ServeSTUN on Windows
		t.Fatal(err)
	}
	_, _ = client.Write(stunRequest())
	buf := make([]byte, 100)
	n, err := client.Read(buf)
	if err != nil {
		t.Fatal(err)
	}
	want := client.LocalAddr().(*net.UDPAddr)
	if n != 32 || !bytes.Equal(buf[4:20], stunRequest()[4:]) || binary.BigEndian.Uint16(buf) != stunBindingSuccess ||
		int(binary.BigEndian.Uint16(buf[26:])^(stunMagicCookie>>16)) != want.Port || buf[28]^0x21 != 127 || buf[31]^0x42 != 1 {
		t.Fatalf("response % x to %v", buf[:n], want)
	}

	pc.Close()
	if err := <-done; err != nil {
		t.Fatalf("ServeSTUN after close: %v", err)
	}
}

func TestSTUNVerifierChallengeAndIsolation(t *testing.T) {
	now := time.Date(2026, 12, 30, 8, 0, 0, 0, time.UTC)
	v := NewSTUNVerifier("test-secret")
	v.now = func() time.Time { return now }

	victimIP := netip.MustParseAddrPort("198.51.100.10:50000")
	victimIPv6 := netip.MustParseAddrPort("[2001:db8::9]:50001")
	otherIP := netip.MustParseAddrPort("203.0.113.20:50002")

	// Plain binding requests still work on the same socket.
	if resp := v.handlePacket(stunRequest(), victimIP); resp == nil || binary.BigEndian.Uint16(resp) != stunBindingSuccess {
		t.Fatalf("plain binding failed: %x", resp)
	}

	// Allocate without RFC 8656 REQUESTED-TRANSPORT is silently dropped (curbs amplification).
	bareAlloc := append(binary.BigEndian.AppendUint32([]byte{0, 3, 0, 0}, stunMagicCookie), "1234567890ab"...)
	if resp := v.handlePacket(bareAlloc, victimIP); resp != nil {
		t.Fatalf("allocate without REQUESTED-TRANSPORT got response: %x", resp)
	}

	u, p := v.Issue("session-a")
	if u == "" || p == "" {
		t.Fatal("empty credentials")
	}

	// 1. Initial unauthenticated Allocate gets 401 with realm and IP-bound nonce.
	code, realm, nonce, _ := parseSTUNError(v.handlePacket(allocateRequest("", "", "", ""), victimIP))
	if code != 401 || realm != stunRealm || nonce == "" {
		t.Fatalf("initial allocate: code=%d realm=%q nonce=%q", code, realm, nonce)
	}

	// 2. Replaying victim's nonce from another IP fails with 401 and records nothing.
	code, _, _, _ = parseSTUNError(v.handlePacket(allocateRequest(u, realm, nonce, p), otherIP))
	if code != 401 {
		t.Fatalf("cross-IP nonce replay: code=%d, want 401", code)
	}

	// 3. Wrong password fails with 401 and records nothing.
	code, _, _, _ = parseSTUNError(v.handlePacket(allocateRequest(u, realm, nonce, "wrong-password"), victimIP))
	if code != 401 {
		t.Fatalf("wrong password: code=%d, want 401", code)
	}

	// 4. Valid Allocate from victimIP succeeds, records victimIP, and returns signed 403.
	code, _, _, hasMI := parseSTUNError(v.handlePacket(allocateRequest(u, realm, nonce, p), victimIP))
	if code != 403 || !hasMI {
		t.Fatalf("valid allocate: code=%d hasMI=%v", code, hasMI)
	}

	// 5. Dual-stack: IPv6 from same session also completes 401->403 and appends IPv6 address.
	_, _, nonce6, _ := parseSTUNError(v.handlePacket(allocateRequest("", "", "", ""), victimIPv6))
	code, _, _, hasMI = parseSTUNError(v.handlePacket(allocateRequest(u, realm, nonce6, p), victimIPv6))
	if code != 403 || !hasMI {
		t.Fatalf("valid ipv6 allocate: code=%d hasMI=%v", code, hasMI)
	}

	// 6. Another session cannot consume session-a's proof (and must not delete it).
	if got := v.Consume(u, "session-b"); len(got) != 0 {
		t.Fatalf("wrong binding consumed proof: %v", got)
	}

	// 7. Legitimate session consumes both verified addresses once; replay yields nothing.
	got := v.Consume(u, "session-a")
	if !slices.Equal(got, []string{"198.51.100.10", "2001:db8::9"}) {
		t.Fatalf("consumed = %v", got)
	}
	if replay := v.Consume(u, "session-a"); len(replay) != 0 {
		t.Fatalf("replayed proof returned %v", replay)
	}

	// 8. Stale nonce returns 438 Stale Nonce; expired challenge yields nothing.
	u2, p2 := v.Issue("session-c")
	_, _, oldNonce, _ := parseSTUNError(v.handlePacket(allocateRequest("", "", "", ""), victimIP))
	now = now.Add(2 * time.Minute)
	code, _, freshNonce, _ := parseSTUNError(v.handlePacket(allocateRequest(u2, realm, oldNonce, p2), victimIP))
	if code != 438 || freshNonce == "" || freshNonce == oldNonce {
		t.Fatalf("stale nonce: code=%d fresh=%q", code, freshNonce)
	}
	if got := v.Consume(u2, "session-c"); len(got) != 0 {
		t.Fatalf("expired challenge returned %v", got)
	}
}

func TestSTUNVerifierServeOverUDP(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	v := NewSTUNVerifier("udp-secret")
	done := make(chan error, 1)
	go func() { done <- v.Serve(pc) }()

	u, p := v.Issue("visit-1")
	client, err := net.Dial("udp", pc.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	_ = client.SetDeadline(time.Now().Add(5 * time.Second))

	_, _ = client.Write(allocateRequest("", "", "", ""))
	buf := make([]byte, 512)
	n, err := client.Read(buf)
	if err != nil {
		t.Fatal(err)
	}
	code, realm, nonce, _ := parseSTUNError(buf[:n])
	if code != 401 {
		t.Fatalf("step 1 code=%d", code)
	}
	_, _ = client.Write(allocateRequest(u, realm, nonce, p))
	n, err = client.Read(buf)
	if err != nil {
		t.Fatal(err)
	}
	code, _, _, hasMI := parseSTUNError(buf[:n])
	if code != 403 || !hasMI {
		t.Fatalf("step 2 code=%d hasMI=%v", code, hasMI)
	}
	if got := v.Consume(u, "visit-1"); !slices.Equal(got, []string{"127.0.0.1"}) {
		t.Fatalf("verified = %v", got)
	}

	pc.Close()
	if err := <-done; err != nil {
		t.Fatalf("Serve after close: %v", err)
	}
}

func TestSTUNResponse(t *testing.T) {
	req := stunRequest()
	from := netip.MustParseAddrPort("[2001:db8::1]:5000")
	resp := stunResponse(req, from)
	if len(resp) != 44 || resp[25] != 2 {
		t.Fatalf("IPv6 response % x", resp)
	}
	var ip [16]byte
	for i := range ip {
		ip[i] = resp[28+i] ^ req[4+i]
	}
	if netip.AddrFrom16(ip) != from.Addr() {
		t.Fatalf("mapped address %v", netip.AddrFrom16(ip))
	}

	response := bytes.Clone(req)
	response[0] = 1
	badLength := bytes.Clone(req)
	badLength[3] = 4
	unaligned := append(bytes.Clone(req), 0)
	unaligned[3] = 1
	badCookie := bytes.Clone(req)
	badCookie[4] = 0
	for name, b := range map[string][]byte{"empty": nil, "short": req[:19], "response": response, "length": badLength, "unaligned": unaligned, "cookie": badCookie} {
		if stunResponse(b, from) != nil {
			t.Errorf("%s: got a response", name)
		}
	}
}

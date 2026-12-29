package collect

import (
	"bytes"
	"encoding/binary"
	"net"
	"net/netip"
	"testing"
	"time"
)

func stunRequest() []byte {
	req := binary.BigEndian.AppendUint32([]byte{0, 1, 0, 0}, stunMagicCookie)
	return append(req, "abcdefghijkl"...)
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

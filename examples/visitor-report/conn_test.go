package main

import (
	"bytes"
	"crypto/tls"
	"slices"
	"testing"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
)

// The ClientHello from the JA4 specification's worked example, with GREASE values added.
func TestJA4MatchesSpecification(t *testing.T) {
	hello := &tls.ClientHelloInfo{
		SupportedVersions: []uint16{0x0a0a, 0x0304, 0x0303},
		SupportedProtos:   []string{"h2", "http/1.1"},
		CipherSuites: []uint16{0x2a2a, 0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8,
			0xc013, 0xc014, 0x009c, 0x009d, 0x002f, 0x0035},
		Extensions: []uint16{0x3a3a, 0x001b, 0x0000, 0x0033, 0x0010, 0x4469, 0x0017, 0x002d, 0x000d, 0x0005, 0x0023,
			0x0012, 0x002b, 0xff01, 0x000b, 0x000a, 0x0015},
		SignatureSchemes: []tls.SignatureScheme{0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601},
	}
	if got, want := ja4(hello), "t13d1516h2_8daaf6152771_e5627efa2ab1"; got != want {
		t.Fatalf("ja4 = %s, want %s", got, want)
	}
}

func TestParseSYN(t *testing.T) {
	windows := []byte{
		0x45, 0, 0, 52, 0, 0, 0x40, 0, 128, 6, 0, 0, 10, 0, 0, 2, 10, 0, 0, 1,
		0xc0, 0, 0x01, 0xbb, 0, 0, 0, 0, 0, 0, 0, 0, 0x80, 0x02, 0xfa, 0xf0, 0, 0, 0, 0,
		2, 4, 0x05, 0xb4, 1, 3, 3, 8, 1, 1, 4, 2,
	}
	m := parseSYN(windows)
	if m == nil || m.TTL != 128 || !m.DF || m.JA4T != "64240_2-1-3-1-1-4_1460_8" {
		t.Fatalf("parseSYN = %+v", m)
	}
	for size := range windows {
		parseSYN(windows[:size]) // must not panic on truncated packets
	}
	if parseSYN(nil) != nil {
		t.Fatal("an empty packet has no SYN")
	}
}

func TestH2Parser(t *testing.T) {
	var headers, wire bytes.Buffer
	enc := hpack.NewEncoder(&headers)
	framer := http2.NewFramer(&wire, nil)
	request := func(stream uint32, method, path string, names ...string) {
		headers.Reset()
		for _, f := range [][2]string{{":method", method}, {":authority", "x"}, {":scheme", "https"}, {":path", path}} {
			_ = enc.WriteField(hpack.HeaderField{Name: f[0], Value: f[1]})
		}
		for _, name := range names {
			_ = enc.WriteField(hpack.HeaderField{Name: name, Value: "x"})
		}
		_ = framer.WriteHeaders(http2.HeadersFrameParam{
			StreamID: stream, BlockFragment: headers.Bytes(), EndHeaders: true, PadLength: 3,
			Priority: http2.PriorityParam{Weight: 255, Exclusive: true},
		})
	}
	wire.WriteString(http2.ClientPreface)
	_ = framer.WriteSettings(http2.Setting{ID: 1, Val: 65536}, http2.Setting{ID: 4, Val: 6291456})
	_ = framer.WriteWindowUpdate(0, 15663105)
	// The page is not the first request here, as on a reload over a reused connection.
	request(1, "POST", "/visit/1", "content-length", "user-agent")
	_ = framer.WriteData(1, true, []byte("body"))
	request(3, "GET", "/?again", "user-agent", "accept")
	request(5, "GET", "/app.js", "accept", "user-agent")

	const fingerprint = "1:65536;4:6291456|15663105|0|m,a,s,p"
	order := []string{":method", ":authority", ":scheme", ":path", "user-agent", "accept"}
	for _, chunk := range []int{1, 7, wire.Len()} {
		var p h2Parser
		updates := 0
		for b := wire.Bytes(); len(b) > 0; b = b[min(chunk, len(b)):] {
			if p.feed(b[:min(chunk, len(b))]) {
				updates++
			}
		}
		if p.fingerprint != fingerprint || !slices.Equal(p.pageOrder, order) || updates == 0 {
			t.Errorf("chunks of %d: %q %v after %d updates", chunk, p.fingerprint, p.pageOrder, updates)
		}
	}
}

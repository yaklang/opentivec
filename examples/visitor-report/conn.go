package main

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/yaklang/opentivec/collect"
	"golang.org/x/crypto/acme"
	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
)

// connFacts is what one client connection revealed below HTTP.
type connFacts struct {
	tcp *net.TCPConn     // nil behind a gateway, whose connection says nothing about the client
	syn *collect.TCPMeta // nil when the platform does not keep SYN packets

	mu          sync.Mutex
	ja4         string
	h2          string
	headerOrder []string // of the latest page request on the connection
}

func (f *connFacts) snapshot() (ja4, h2 string, headerOrder []string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.ja4, f.h2, f.headerOrder
}

func (f *connFacts) rtt() time.Duration { return tcpRTT(f.tcp) }

type factsKey struct{}

func factsFrom(ctx context.Context) *connFacts {
	facts, _ := ctx.Value(factsKey{}).(*connFacts)
	if facts == nil {
		return &connFacts{}
	}
	return facts
}

type tracedConn struct {
	net.Conn
	facts  *connFacts
	client func() (net.Addr, error) // reads the gateway's PROXY header once; nil for direct connections
	closed func()
}

func (c *tracedConn) Close() error {
	c.closed()
	return c.Conn.Close()
}

func (c *tracedConn) Read(p []byte) (int, error) {
	if c.client != nil {
		if _, err := c.client(); err != nil {
			return 0, err
		}
	}
	return c.Conn.Read(p)
}

func (c *tracedConn) RemoteAddr() net.Addr {
	if c.client != nil {
		if addr, err := c.client(); err == nil {
			return addr
		}
	}
	return c.Conn.RemoteAddr()
}

// tracedListener collects connFacts. With a gateway it accepts connections from that address only,
// each starting with a PROXY protocol v1 header.
type tracedListener struct {
	net.Listener
	gateway netip.Addr
	open    atomic.Int64
}

// maxConns bounds memory. Connections beyond it are closed, because waiting would block everyone.
const maxConns = 1000

var idleTimeout = 2 * time.Minute

func (l *tracedListener) Accept() (net.Conn, error) {
	for {
		conn, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		if l.open.Load() >= maxConns {
			conn.Close()
			continue
		}
		tcp, _ := conn.(*net.TCPConn)
		if !l.gateway.IsValid() {
			return &tracedConn{Conn: conn, facts: &connFacts{tcp: tcp, syn: savedSYN(tcp)}, closed: l.track()}, nil
		}
		if peer, err := netip.ParseAddrPort(conn.RemoteAddr().String()); err != nil || peer.Addr().Unmap() != l.gateway {
			conn.Close()
			continue
		}
		return &tracedConn{Conn: conn, facts: &connFacts{}, closed: l.track(), client: sync.OnceValues(func() (net.Addr, error) { return readProxyHeader(conn) })}, nil
	}
}

func (l *tracedListener) track() (closed func()) {
	l.open.Add(1)
	return sync.OnceFunc(func() { l.open.Add(-1) })
}

// readProxyHeader reads "PROXY TCP4 client server clientPort serverPort" and nothing after it.
func readProxyHeader(conn net.Conn) (net.Addr, error) {
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	defer conn.SetReadDeadline(time.Time{})
	line := make([]byte, 0, 107) // the longest header
	for !bytes.HasSuffix(line, []byte("\r\n")) {
		if len(line) == cap(line) {
			return nil, errors.New("PROXY header too long")
		}
		if _, err := io.ReadFull(conn, line[len(line):len(line)+1]); err != nil {
			return nil, err
		}
		line = line[:len(line)+1]
	}
	fields := strings.Fields(string(line))
	if len(fields) != 6 || fields[0] != "PROXY" || fields[1] != "TCP4" && fields[1] != "TCP6" {
		return nil, fmt.Errorf("unexpected PROXY header %q", line)
	}
	client, err := netip.ParseAddrPort(net.JoinHostPort(fields[2], fields[4]))
	if err != nil {
		return nil, err
	}
	return net.TCPAddrFromAddrPort(client), nil
}

// serve runs handler over TLS on ln and attaches connFacts to every request context.
func serve(ln *tracedListener, certificate func(*tls.ClientHelloInfo) (*tls.Certificate, error), handler http.Handler) error {
	h2 := &http2.Server{
		MaxConcurrentStreams: 20, MaxUploadBufferPerConnection: maxProbeBytes, MaxUploadBufferPerStream: maxProbeBytes,
		IdleTimeout: idleTimeout, WriteByteTimeout: 30 * time.Second, // ServeConn does not take these from srv
	}
	srv := &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       idleTimeout,
		MaxHeaderBytes:    64 << 10,
		ErrorLog:          log.New(io.Discard, "", 0), // it names client addresses
		ConnContext: func(ctx context.Context, c net.Conn) context.Context {
			return context.WithValue(ctx, factsKey{}, c.(*tls.Conn).NetConn().(*tracedConn).facts)
		},
		TLSNextProto: map[string]func(*http.Server, *tls.Conn, http.Handler){
			"h2": func(srv *http.Server, c *tls.Conn, h http.Handler) {
				ctx := h.(interface{ BaseContext() context.Context }).BaseContext()
				h2.ServeConn(&h2Tap{Conn: c, facts: factsFrom(ctx)}, &http2.ServeConnOpts{Context: ctx, BaseConfig: srv, Handler: h})
			},
		},
	}
	return srv.Serve(tls.NewListener(ln, &tls.Config{
		GetCertificate: certificate,
		NextProtos:     []string{"h2", "http/1.1", acme.ALPNProto},
		GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			facts := hello.Conn.(*tracedConn).facts
			facts.mu.Lock()
			defer facts.mu.Unlock()
			facts.ja4 = ja4(hello)
			return nil, nil
		},
	}))
}

func isGREASE(v uint16) bool { return v&0x0f0f == 0x0a0a && v>>8 == v&0xff }

// ja4 computes the FoxIO JA4 fingerprint of a ClientHello received over TCP.
func ja4(hello *tls.ClientHelloInfo) string {
	version := uint16(0)
	for _, v := range hello.SupportedVersions {
		if !isGREASE(v) {
			version = max(version, v)
		}
	}
	versions := map[uint16]string{tls.VersionTLS13: "13", tls.VersionTLS12: "12", tls.VersionTLS11: "11", tls.VersionTLS10: "10"}

	var ciphers, extensions, algorithms []string
	for _, c := range hello.CipherSuites {
		if !isGREASE(c) {
			ciphers = append(ciphers, fmt.Sprintf("%04x", c))
		}
	}
	const serverName, alpnExt = 0x0000, 0x0010
	sni, count := "i", 0
	for _, e := range hello.Extensions {
		if isGREASE(e) {
			continue
		}
		count++
		switch e {
		case serverName:
			sni = "d"
		case alpnExt:
		default:
			extensions = append(extensions, fmt.Sprintf("%04x", e))
		}
	}
	for _, a := range hello.SignatureSchemes {
		if !isGREASE(uint16(a)) {
			algorithms = append(algorithms, fmt.Sprintf("%04x", uint16(a)))
		}
	}
	slices.Sort(ciphers)
	slices.Sort(extensions)

	alpn := "00"
	if len(hello.SupportedProtos) > 0 && hello.SupportedProtos[0] != "" {
		p := hello.SupportedProtos[0]
		alpn = p[:1] + p[len(p)-1:]
	}
	extended := strings.Join(extensions, ",")
	if len(algorithms) > 0 {
		extended += "_" + strings.Join(algorithms, ",")
	}
	return fmt.Sprintf("t%s%s%02d%02d%s_%s_%s", cmp.Or(versions[version], "00"), sni,
		min(len(ciphers), 99), min(count, 99), alpn, hash12(strings.Join(ciphers, ",")), hash12(extended))
}

func hash12(s string) string {
	if s == "" {
		return "000000000000"
	}
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:6])
}

// h2Tap reads along with the HTTP/2 server until the first request's headers have arrived.
type h2Tap struct {
	*tls.Conn
	parser h2Parser
	facts  *connFacts
}

func (t *h2Tap) Read(p []byte) (int, error) {
	n, err := t.Conn.Read(p)
	if t.parser.feed(p[:n]) {
		t.facts.mu.Lock()
		t.facts.h2, t.facts.headerOrder = t.parser.fingerprint, t.parser.pageOrder
		t.facts.mu.Unlock()
	}
	return n, err
}

const maxTap = 64 << 10

// h2Parser follows the client's half of an HTTP/2 connection.
type h2Parser struct {
	fingerprint string   // "SETTINGS|WINDOW_UPDATE|PRIORITY|pseudo-header order"
	pageOrder   []string // header order of the latest "GET /"; browsers reuse connections, so the first request may be another one

	buf                  []byte
	started, stopped     bool
	settings, priorities []string
	window               string
	hpack                *hpack.Decoder
}

// feed reports whether b completed a request header block. The parser stops at input it cannot follow.
func (p *h2Parser) feed(b []byte) (updated bool) {
	if p.stopped || len(b) == 0 {
		return false
	}
	p.buf = append(p.buf, b...)
	if !p.started {
		if len(p.buf) < len(http2.ClientPreface) {
			return false
		}
		p.buf = p.buf[len(http2.ClientPreface):]
		p.started, p.window, p.hpack = true, "00", hpack.NewDecoder(4096, nil)
	}
	for len(p.buf) >= 9 {
		size := int(p.buf[0])<<16 | int(p.buf[1])<<8 | int(p.buf[2])
		if size > maxTap {
			p.stop()
			break
		}
		if len(p.buf) < 9+size {
			break
		}
		kind, flags, stream := http2.FrameType(p.buf[3]), http2.Flags(p.buf[4]), binary.BigEndian.Uint32(p.buf[5:9])&^(1<<31)
		body := p.buf[9 : 9+size]
		p.buf = p.buf[9+size:]
		if kind == http2.FrameHeaders {
			if !p.headers(body, flags) {
				p.stop()
				break
			}
			updated = true
		} else if p.fingerprint == "" {
			if p.preamble(kind, flags, stream, body); len(p.settings)+len(p.priorities) > 100 {
				p.stop() // no browser sends that many
				break
			}
		}
	}
	return updated
}

func (p *h2Parser) stop() { p.stopped, p.buf = true, nil }

// preamble keeps what the client sends before its first request.
func (p *h2Parser) preamble(kind http2.FrameType, flags http2.Flags, stream uint32, body []byte) {
	switch {
	case kind == http2.FrameSettings && !flags.Has(http2.FlagSettingsAck):
		for ; len(body) >= 6; body = body[6:] {
			p.settings = append(p.settings, fmt.Sprintf("%d:%d", binary.BigEndian.Uint16(body), binary.BigEndian.Uint32(body[2:])))
		}
	case kind == http2.FrameWindowUpdate && stream == 0 && len(body) == 4:
		p.window = fmt.Sprint(binary.BigEndian.Uint32(body) &^ (1 << 31))
	case kind == http2.FramePriority && len(body) == 5:
		dep := binary.BigEndian.Uint32(body)
		p.priorities = append(p.priorities, fmt.Sprintf("%d:%d:%d:%d", stream, dep>>31, dep&^(1<<31), int(body[4])+1))
	}
}

func (p *h2Parser) headers(body []byte, flags http2.Flags) bool {
	padding := 0
	if flags.Has(http2.FlagHeadersPadded) && len(body) > 0 {
		padding, body = int(body[0]), body[1:]
	}
	if flags.Has(http2.FlagHeadersPriority) && len(body) >= 5 {
		body = body[5:]
	}
	if !flags.Has(http2.FlagHeadersEndHeaders) || padding > len(body) {
		return false
	}
	// Every block has to be decoded, later ones refer to the headers of earlier ones.
	fields, err := p.hpack.DecodeFull(body[:len(body)-padding])
	if err != nil {
		return false
	}
	var names, pseudo []string
	var method, path string
	for _, f := range fields {
		names = append(names, f.Name)
		if len(f.Name) > 1 && f.Name[0] == ':' {
			pseudo = append(pseudo, f.Name[1:2])
		}
		switch f.Name {
		case ":method":
			method = f.Value
		case ":path":
			path = f.Value
		}
	}
	if p.fingerprint == "" {
		priority := cmp.Or(strings.Join(p.priorities, ","), "0")
		p.fingerprint = strings.Join([]string{strings.Join(p.settings, ";"), p.window, priority, strings.Join(pseudo, ",")}, "|")
	}
	if path, _, _ = strings.Cut(path, "?"); method == "GET" && path == "/" {
		p.pageOrder = names
	}
	return true
}

// parseSYN reads the fingerprint fields of a raw IP packet that carries a TCP SYN.
func parseSYN(b []byte) *collect.TCPMeta {
	var m collect.TCPMeta
	switch {
	case len(b) >= 20 && b[0]>>4 == 4 && len(b) >= int(b[0]&15)*4:
		m.TTL, m.DF = int(b[8]), b[6]&0x40 != 0
		b = b[int(b[0]&15)*4:]
	case len(b) >= 40 && b[0]>>4 == 6:
		m.TTL = int(b[7])
		b = b[40:]
	default:
		return nil
	}
	if len(b) < 20 || len(b) < int(b[12]>>4)*4 || b[12]>>4 < 5 {
		return nil
	}
	m.WindowSize = int(binary.BigEndian.Uint16(b[14:]))
	options := b[20 : int(b[12]>>4)*4]
	names := map[byte]string{0: "eol", 1: "nop", 2: "mss", 3: "ws", 4: "sackok", 8: "ts"}
	var kinds []string
	for len(options) > 0 {
		kind, size := options[0], 1
		if kind > 1 {
			if len(options) < 2 || options[1] < 2 || int(options[1]) > len(options) {
				break
			}
			size = int(options[1])
		}
		if kind == 2 && size == 4 {
			m.MSS = int(binary.BigEndian.Uint16(options[2:]))
		}
		if kind == 3 && size == 3 {
			m.WindowScale = int(options[2])
		}
		kinds = append(kinds, fmt.Sprint(kind))
		m.Options = append(m.Options, cmp.Or(names[kind], fmt.Sprint(kind)))
		options = options[size:]
	}
	m.JA4T = fmt.Sprintf("%d_%s_%d_%d", m.WindowSize, strings.Join(kinds, "-"), m.MSS, m.WindowScale)
	return &m
}

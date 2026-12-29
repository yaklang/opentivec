package main

import (
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"
)

// start serves handler and returns a client whose connections begin with header.
func start(t *testing.T, gateway string, handler http.Handler, header string) (*http.Client, string) {
	t.Helper()
	cert, err := selfSigned("127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	inner, err := listen("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { inner.Close() })
	ln := &tracedListener{Listener: inner}
	if gateway != "" {
		ln.gateway = netip.MustParseAddr(gateway)
	}
	go serve(ln, func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return &cert, nil }, handler)
	client := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{
		TLSClientConfig:   &tls.Config{InsecureSkipVerify: true},
		ForceAttemptHTTP2: true,
		Dial: func(network, addr string) (net.Conn, error) {
			conn, err := net.Dial(network, addr)
			if err == nil {
				_, err = io.WriteString(conn, header)
			}
			return conn, err
		},
	}}
	return client, "https://" + inner.Addr().String()
}

func TestGatewayAndDirectConnection(t *testing.T) {
	s, err := newServer("secret", func(string) string { return "" })
	if err != nil {
		t.Fatal(err)
	}
	s.direct = "example.com:3478"
	open := func(header string) *visit {
		client, url := start(t, "127.0.0.1", s.routes(), header)
		resp, err := client.Get(url)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		if resp.ProtoMajor != 2 || !strings.Contains(resp.Header.Get("Content-Security-Policy"), "connect-src 'self' https://example.com:3478;") ||
			!strings.Contains(string(body), `data-stun="example.com:3478"`) {
			t.Errorf("HTTP/%d, headers %v", resp.ProtoMajor, resp.Header)
		}
		return s.find(regexp.MustCompile(`data-visit="(\w+)"`).FindStringSubmatch(string(body))[1])
	}
	direct, directURL := start(t, "", s.directRoutes(), "")
	report := func(v *visit) {
		resp, err := direct.Post(directURL+"/connection/"+v.id, "", nil)
		if err != nil || resp.StatusCode != http.StatusNoContent {
			t.Fatalf("direct connection: %v %v", resp, err)
		}
		resp.Body.Close()
	}

	elsewhere := open("PROXY TCP4 203.0.113.7 127.0.0.1 5000 443\r\n")
	if elsewhere.ip != "203.0.113.7" || elsewhere.obs.TCP != nil || elsewhere.rtt != 0 || !strings.HasPrefix(elsewhere.obs.JA4, "t13d") && !strings.HasPrefix(elsewhere.obs.JA4, "t13i") {
		t.Errorf("behind the gateway: ip %s, TCP %v, JA4 %s", elsewhere.ip, elsewhere.obs.TCP, elsewhere.obs.JA4)
	}
	if report(elsewhere); elsewhere.obs.TCP != nil {
		t.Error("took the handshake of another address")
	}
	local := open("PROXY TCP4 127.0.0.1 127.0.0.1 5000 443\r\n")
	if report(local); tcpKept(t) && local.obs.TCP == nil {
		t.Error("lost the direct handshake")
	}

	for name, test := range map[string][2]string{
		"no header":       {"127.0.0.1", ""},
		"malformed":       {"127.0.0.1", "PROXY UNKNOWN\r\n"},
		"endless":         {"127.0.0.1", strings.Repeat("x", 200)},
		"another gateway": {"192.0.2.1", "PROXY TCP4 203.0.113.7 127.0.0.1 5000 443\r\n"},
	} {
		client, url := start(t, test[0], s.routes(), test[1])
		if resp, err := client.Get(url); err == nil {
			resp.Body.Close()
			t.Errorf("%s: got %s", name, resp.Status)
		}
	}
}

func TestIdleConnectionsAreClosed(t *testing.T) {
	defer func(d time.Duration) { idleTimeout = d }(idleTimeout)
	idleTimeout = 100 * time.Millisecond
	client, url := start(t, "", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, r.RemoteAddr) }), "")
	get := func() string {
		resp, err := client.Get(url)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		if resp.ProtoMajor != 2 {
			t.Fatal(resp.Proto)
		}
		return string(body)
	}
	first := get()
	time.Sleep(time.Second)
	if get() == first {
		t.Error("an idle HTTP/2 connection stayed open")
	}
}

func TestEngineIsReplaced(t *testing.T) {
	s, err := newServer("secret", func(string) string { return "" })
	if err != nil {
		t.Fatal(err)
	}
	first := s.engine()
	s.uses = maxUses
	if second := s.engine(); second == first || s.engine() != second {
		t.Error("the engine must be replaced once after maxUses requests")
	}
}

func TestConnectionLimit(t *testing.T) {
	inner, err := listen("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer inner.Close()
	ln := &tracedListener{Listener: inner}
	accepted := make(chan net.Conn, 2)
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			accepted <- conn
		}
	}()
	dial := func() net.Conn {
		conn, err := net.Dial("tcp", inner.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
		return conn
	}
	ln.open.Store(maxConns - 1)
	defer dial().Close()
	last := <-accepted
	refused := dial()
	defer refused.Close()
	if _, err := refused.Read(make([]byte, 1)); err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
		t.Errorf("connection beyond the limit: %v", err)
	}
	last.Close()
	last.Close()
	if n := ln.open.Load(); n != maxConns-1 {
		t.Errorf("%d open connections after a double close", n)
	}
	defer dial().Close()
	(<-accepted).Close()
}

// tcpKept reports whether this platform keeps SYN packets.
func tcpKept(t *testing.T) bool {
	ln, err := listen("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	client, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	conn, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	return savedSYN(conn.(*net.TCPConn)) != nil
}

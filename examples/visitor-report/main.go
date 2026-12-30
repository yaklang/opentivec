// Command visitor-report serves a page that shows visitors what one visit reveals about them.
package main

import (
	"cmp"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"embed"
	"encoding/json"
	"flag"
	"html"
	"log"
	"maps"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/yaklang/opentivec"
	"github.com/yaklang/opentivec/collect"
	collectweb "github.com/yaklang/opentivec/collect/web"
	"github.com/yaklang/opentivec/fingerprint"
	"github.com/yaklang/opentivec/infer"
	"github.com/yaklang/opentivec/store/memory"
	"golang.org/x/crypto/acme"
	"golang.org/x/crypto/acme/autocert"
)

//go:embed page
var page embed.FS

// Limits on what a public server keeps in memory.
const (
	maxPerNetwork = 50 // visits, so that one client cannot push out all others
	maxVisits     = 500
	maxUses       = 20000 // requests per engine
	maxProbeBytes = 128 << 10
	maxAddresses  = 8  // STUN addresses per visit
	maxPeers      = 64 // linked peer device IDs per visit (matches opentivec.MaxMachineSightings)
)

// visit is everything one page load revealed. The server's mutex guards it.
type visit struct {
	id      string
	at      time.Time
	ip      string
	network string // see networkOf
	place   string
	obs     collect.RequestObservation
	tls     string
	rtt     time.Duration // of the TCP connection
	device  string        // current device identity, known before or after the browser's report
	issued  time.Time
	// credential is the ID of the signed credential that proves the identity.
	credential string
	marker     string // only this page knows it
	uri        string // of a visit that brought back a marker
	// carriedFrom lists the networks that brought back the marker, up to one more than maxSpread.
	carriedFrom  []string
	peers        []string // device identities that may be other browsers on this machine
	source       string   // how the device identity was obtained, one of opentivec.Source*
	features     fingerprint.Features
	sent         map[string]string // feature digests as the browser sent them
	values       map[string]string // raw feature values, for display only
	churn        int
	signals      []string
	details      []string  // what the browser added to each signal
	stun         []string  // public addresses that the STUN server saw
	fingered     bool      // features locked after the first finger report for this visit
	stunIssued   bool      // at most one STUN challenge per visit
	stunIssuedAt time.Time // when the STUN challenge was issued
	webrtcDone   bool      // true once the browser posted its webrtc report
	decision     opentivec.Decision
	probe        probe
}

type server struct {
	secret string
	direct string // "host:port" that visitors reach without the gateway, or ""
	geo    func(ip string) string
	html   string
	curl   string // the command that accepts this server's certificate
	stun   *collect.STUNVerifier

	mu      sync.Mutex
	visits  []*visit // oldest first
	current *opentivec.Engine
	uses    int // of current
}

func main() {
	addr := flag.String("addr", "127.0.0.1:18443", "HTTPS address; STUN uses the same UDP port unless -direct is set")
	domain := flag.String("domain", "", "public domain; gets a Let's Encrypt certificate for it, which needs port 443 of the domain to lead to -addr")
	certs := flag.String("certs", "certs", "directory for the certificates of -domain")
	acmeURL := flag.String("acme", acme.LetsEncryptURL, "ACME directory; use Let's Encrypt's staging directory while testing")
	gateway := flag.String("gateway", "", "IP address of a TCP gateway in front of -addr that sends PROXY protocol v1; other clients are refused")
	direct := flag.String("direct", "", "address that visitors of -domain reach without the gateway, for STUN and TCP handshakes")
	geoPath := flag.String("geo", "", "optional IP2Location BIN database for IP locations")
	flag.Parse()

	geo, err := openGeo(*geoPath)
	if err != nil {
		log.Fatalf("open %s: %v", *geoPath, err)
	}
	s, err := newServer(cmp.Or(os.Getenv("OTV_SECRET"), rand.Text()), geo)
	if err != nil {
		log.Fatal(err)
	}
	ln := &tracedListener{}
	if *gateway != "" {
		if ln.gateway, err = netip.ParseAddr(*gateway); err != nil {
			log.Fatal(err)
		}
	}
	if ln.Listener, err = listen(*addr); err != nil {
		log.Fatal(err)
	}

	var certificate func(*tls.ClientHelloInfo) (*tls.Certificate, error)
	if *domain != "" {
		m := &autocert.Manager{Prompt: autocert.AcceptTOS, HostPolicy: autocert.HostWhitelist(*domain), Cache: autocert.DirCache(*certs), Client: &acme.Client{DirectoryURL: *acmeURL}}
		certificate = func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
			cert, err := m.GetCertificate(hello)
			if err != nil && hello.ServerName == *domain {
				log.Printf("certificate: %v", err)
			}
			return cert, err
		}
		s.curl = "curl"
		log.Printf("open https://%s", *domain)
	} else {
		host, _, _ := net.SplitHostPort(*addr)
		cert, err := selfSigned(host)
		if err != nil {
			log.Fatal(err)
		}
		certificate = func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return &cert, nil }
		log.Printf("open https://%s (self-signed certificate)", *addr)
	}

	stunAddr := *addr
	if *direct != "" {
		_, port, err := net.SplitHostPort(*direct)
		if err != nil || *domain == "" {
			log.Fatalf("-direct needs host:port and -domain: %v", err)
		}
		directLn, err := listen(*direct)
		if err != nil {
			log.Fatal(err)
		}
		s.direct, stunAddr = net.JoinHostPort(*domain, port), *direct
		go func() { log.Fatal(serve(&tracedListener{Listener: directLn}, certificate, s.directRoutes())) }()
	}
	if pc, err := net.ListenPacket("udp", stunAddr); err != nil {
		log.Printf("STUN disabled: %v", err)
	} else {
		s.stun = collect.NewSTUNVerifier(s.secret)
		go func() { log.Printf("STUN stopped: %v", s.stun.Serve(pc)) }()
	}
	log.Fatal(serve(ln, certificate, s.routes()))
}

func newServer(secret string, geo func(string) string) (*server, error) {
	body, err := page.ReadFile("page/index.html")
	if err != nil {
		return nil, err
	}
	s := &server{secret: secret, geo: geo, html: string(body), curl: "curl -k"}
	s.current, err = newEngine(secret)
	return s, err
}

// engine returns the engine for one request. Its store keeps fingerprints for weeks, so a new engine
// replaces it after maxUses requests. Cookies stay valid because the secret stays the same.
func (s *server) engine() *opentivec.Engine {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.uses++; s.uses > maxUses {
		if e, err := newEngine(s.secret); err == nil {
			s.current, s.uses = e, 1
		}
	}
	return s.current
}

func newEngine(secret string) (*opentivec.Engine, error) {
	return opentivec.NewEngine(opentivec.Config{
		Secret:     secret,
		Store:      memory.New(),
		RiskScorer: infer.NewDefaultRiskScorer(),
		ClientIPResolver: func(r *http.Request) string {
			host, _, _ := net.SplitHostPort(r.RemoteAddr)
			return host
		},
		JA4Resolver: func(r *http.Request) string {
			ja4, _, _ := factsFrom(r.Context()).snapshot()
			return ja4
		},
		H2FingerprintResolver: func(r *http.Request) string {
			_, h2, _ := factsFrom(r.Context()).snapshot()
			return h2
		},
	})
}

func (s *server) routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", s.open)
	mux.HandleFunc("GET /app.js", asset("page/app.js", "text/javascript"))
	mux.HandleFunc("GET /style.css", asset("page/style.css", "text/css"))
	mux.HandleFunc("GET /collector.js", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
		_, _ = w.Write(collectweb.CollectorJS)
	})
	mux.HandleFunc("GET /ping", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })
	mux.HandleFunc("POST /collect/{visit}", s.collect)
	mux.HandleFunc("POST /visit/{visit}", s.report)
	mux.HandleFunc("GET /dossier/{visit}", s.showDossier)
	mux.HandleFunc("GET /with/{marker}", s.carry)
	mux.HandleFunc("POST /forget", func(w http.ResponseWriter, _ *http.Request) {
		http.SetCookie(w, &http.Cookie{Name: opentivec.DefaultDeviceCookieName, Path: "/", MaxAge: -1, Secure: true, HttpOnly: true})
		w.WriteHeader(http.StatusNoContent)
	})
	connect := "'self'"
	if s.direct != "" {
		connect += " https://" + s.direct
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Cache-Control", "no-store")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Content-Security-Policy", "default-src 'self'; connect-src "+connect+"; img-src data:; worker-src blob:; base-uri 'none'; frame-ancestors 'none'")
		// Ask Chromium for the details that its User-Agent no longer carries.
		h.Set("Accept-CH", "Sec-CH-UA-Platform-Version, Sec-CH-UA-Arch, Sec-CH-UA-Model")
		mux.ServeHTTP(w, r)
	})
}

// directRoutes serves connections that bypass the gateway. They carry the visitor's own TCP handshake.
func (s *server) directRoutes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /connection/{visit}", func(w http.ResponseWriter, r *http.Request) {
		v := s.find(r.PathValue("visit"))
		if v == nil {
			http.NotFound(w, r)
			return
		}
		facts := factsFrom(r.Context())
		host, _, _ := net.SplitHostPort(r.RemoteAddr)
		s.mu.Lock()
		if host == v.ip { // otherwise it took another route than the page
			v.obs.TCP, v.rtt = facts.syn, facts.rtt()
		}
		s.mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	})
	return mux
}

func asset(name, contentType string) http.HandlerFunc {
	body, err := page.ReadFile(name)
	if err != nil {
		panic(err)
	}
	return func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", contentType+"; charset=utf-8")
		_, _ = w.Write(body)
	}
}

// isPrefetch reports whether r is a speculative browser prefetch or prerender that should not be
// recorded as a real page visit.
func isPrefetch(r *http.Request) bool {
	for _, h := range []string{"Sec-Purpose", "Purpose", "X-Moz"} {
		v := strings.ToLower(r.Header.Get(h))
		if strings.Contains(v, "prefetch") || strings.Contains(v, "prerender") {
			return true
		}
	}
	return false
}

// open starts a visit with what the server alone can see.
func (s *server) open(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodHead {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		return
	}
	if isPrefetch(r) {
		// Return 503 (non-2xx with Cache-Control: no-store) so Chromium Speculation Rules
		// prefetch/prerender aborts and performs a normal GET / on real navigation. Returning
		// 204 would be treated as a valid 2xx prefetch response and prevent navigation.
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	decision, err := s.engine().Evaluate(w, r)
	if err != nil {
		http.Error(w, "evaluation failed", http.StatusInternalServerError)
		return
	}
	facts := factsFrom(r.Context())
	ja4, h2, order := facts.snapshot()
	v := &visit{
		rtt: facts.rtt(), // now, because the browser may close this connection before the report
		id:  newID(), marker: newID(), credential: s.credentialOf(r), at: time.Now(), ip: decision.ClientIP, place: s.geo(decision.ClientIP),
		obs:    collect.ObserveRequest(r, collect.WithJA4(ja4), collect.WithH2(h2), collect.WithTCP(facts.syn), collect.WithHeaderOrder(order)),
		device: decision.DeviceID, issued: decision.DeviceIssued, decision: decision,
	}
	if r.TLS != nil {
		v.tls = tls.VersionName(r.TLS.Version)
	}
	s.mu.Lock()
	s.remember(v)
	current, all := *v, s.snapshot()
	s.mu.Unlock()
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = strings.NewReplacer(
		"{{visit}}", v.id,
		"{{marker}}", v.marker,
		"{{curl}}", s.curl,
		"{{direct}}", s.direct,
		"{{stun}}", html.EscapeString(cmp.Or(s.direct, r.Host)),
		"{{noscript}}", renderNoscript(current, all),
	).WriteString(w, s.html)
}

// keepBelow forgets the oldest visit that matches when there are n already.
func (s *server) keepBelow(n int, match func(*visit) bool) {
	oldest, count := -1, 0
	for i, x := range s.visits {
		if match(x) {
			if count++; oldest < 0 {
				oldest = i
			}
		}
	}
	if count >= n {
		s.visits = slices.Delete(s.visits, oldest, oldest+1)
	}
}

func renderNoscript(v visit, all []visit) string {
	var b strings.Builder
	b.WriteString(`<p class="soft">当前未启用 JavaScript，以下仅展示服务端在这次连接中直接看到的信息。</p>`)
	b.WriteString(`<section class="dossier"><h2>你的档案</h2>`)
	for _, e := range buildDossier(v, all) {
		cls := ""
		switch e.Level {
		case "确定":
			cls = ` class="sure"`
		case "可能":
			cls = ` class="maybe"`
		}
		b.WriteString(`<div class="row"><div`)
		b.WriteString(cls)
		b.WriteString(`>`)
		b.WriteString(html.EscapeString(e.Level))
		b.WriteString(`</div><div><b>`)
		b.WriteString(html.EscapeString(e.Title))
		b.WriteString(`</b><div class="soft">`)
		b.WriteString(html.EscapeString(e.Text))
		b.WriteString(`</div></div></div>`)
	}
	b.WriteString(`</section><section><h2>服务端看到的连接</h2>`)
	writeRow := func(label, val string, mono bool) {
		if val == "" {
			return
		}
		b.WriteString(`<div class="row"><div>`)
		b.WriteString(html.EscapeString(label))
		b.WriteString(`</div><div`)
		if mono {
			b.WriteString(` class="mono"`)
		}
		b.WriteString(`>`)
		b.WriteString(html.EscapeString(val))
		b.WriteString(`</div></div>`)
	}
	place := cmp.Or(v.place, addressKind(v.ip))
	writeRow("客户端 IP", v.ip+"（"+place+"）", true)
	writeRow("协议", strings.TrimSpace(v.obs.HTTP.Proto+" / "+v.tls), true)
	writeRow("TLS 指纹 (JA4)", v.obs.JA4, true)
	writeRow("HTTP 指纹 (JA4H)", collect.ComputeJA4HFromMeta(v.obs.HTTP), true)
	writeRow("HTTP/2 指纹", v.obs.H2, true)
	writeRow("User-Agent", v.obs.HTTP.UserAgent, false)
	b.WriteString(`</section>`)
	return b.String()
}

func newID() string { return rand.Text() }

// remember adds a visit and forgets the oldest ones, first those from the same network. The caller
// holds the mutex.
func (s *server) remember(v *visit) {
	v.network = networkOf(v.ip)
	s.keepBelow(maxPerNetwork, func(x *visit) bool { return x.network == v.network })
	s.visits = append(s.visits, v)
	if len(s.visits) > maxVisits {
		s.visits = slices.Delete(s.visits, 0, len(s.visits)-maxVisits)
	}
}

// snapshot copies all visits, oldest first. The caller holds the mutex.
func (s *server) snapshot() []visit {
	out := make([]visit, len(s.visits))
	for i, v := range s.visits {
		out[i] = *v
	}
	return out
}

func (s *server) find(id string) *visit {
	s.mu.Lock()
	defer s.mu.Unlock()
	if i := slices.IndexFunc(s.visits, func(v *visit) bool { return v.id == id }); i >= 0 {
		return s.visits[i]
	}
	return nil
}

// collect accepts the reports of OpenTIVec's collector.js for one visit.
func (s *server) collect(w http.ResponseWriter, r *http.Request) {
	v := s.find(r.PathValue("visit"))
	if v == nil {
		http.NotFound(w, r)
		return
	}
	engine := s.engine()
	rep, status, err := collect.ParseReport(r, engine.FingerprintProfile(), engine.FingerprintScope(r), engine.AllowedSignals())
	if err != nil {
		http.Error(w, err.Error(), status)
		return
	}
	if rep.Type == collect.ReportTypeAbnormal {
		engine.ReportSignal(r.Context(), r, rep.Action, rep.Detail)
		s.mu.Lock()
		if rep.Action != "" && !slices.Contains(v.signals, rep.Action) {
			v.signals = append(slices.Clone(v.signals), rep.Action)
			v.details = append(slices.Clone(v.details), detailText(rep.Detail))
		}
		s.mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if rep.Type == collect.ReportTypeWebRTC {
		if s.stun == nil || rep.Proof == "" {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		addrs := s.stun.Consume(rep.Proof, v.id)
		var mismatch bool
		var peers []string
		for _, addr := range addrs {
			if engine.ReportWebRTCAddress(r.Context(), r, addr) {
				mismatch = true
			}
			if linked, err := engine.LinkMachines(r.Context(), r, addr, rep.Features); err != nil {
				log.Printf("link machine: %v", err)
			} else {
				for _, id := range linked {
					if !slices.Contains(peers, id) {
						peers = append(peers, id)
					}
				}
			}
		}
		s.mu.Lock()
		v.webrtcDone = true
		for _, linked := range peers {
			if !slices.Contains(v.peers, linked) && len(v.peers) < maxPeers {
				v.peers = append(slices.Clone(v.peers), linked) // copies of the visit share the slice
			}
		}
		for _, addr := range addrs {
			if len(v.stun) < maxAddresses && !slices.Contains(v.stun, addr) {
				v.stun = append(slices.Clone(v.stun), addr)
			}
		}
		if mismatch && !slices.Contains(v.signals, opentivec.SignalWebRTCMismatch) {
			v.signals = append(slices.Clone(v.signals), opentivec.SignalWebRTCMismatch)
			v.details = append(slices.Clone(v.details), "")
		}
		s.mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if rep.Type == collect.ReportTypeChallenge {
		writeJSON(w, map[string]string{})
		return
	}
	token, claims, source, churn, err := engine.ProcessFingerReport(w, r, rep.RestoreToken, rep.Features)
	for _, sig := range rep.Signals {
		engine.ReportSignalClaims(r.Context(), r, claims, sig.Action, sig.Detail)
	}
	if err != nil {
		s.mu.Lock()
		for _, sig := range rep.Signals {
			if sig.Action != "" && !slices.Contains(v.signals, sig.Action) {
				v.signals = append(slices.Clone(v.signals), sig.Action)
				v.details = append(slices.Clone(v.details), detailText(sig.Detail))
			}
		}
		s.mu.Unlock()
		http.Error(w, "fingerprint not stored", http.StatusInternalServerError)
		return
	}
	s.mu.Lock()
	v.credential = claims.TokenID
	v.device, v.issued, v.source, v.churn = claims.DeviceID, claims.IssuedAt, source, churn
	for _, sig := range rep.Signals {
		if sig.Action != "" && !slices.Contains(v.signals, sig.Action) {
			v.signals = append(slices.Clone(v.signals), sig.Action)
			v.details = append(slices.Clone(v.details), detailText(sig.Detail))
		}
	}
	if !v.fingered {
		v.fingered = true
		v.features, v.sent = rep.Features, sentDigests(rep.RawFeatures)
	}
	issueSTUN := s.stun != nil && !v.stunIssued
	if issueSTUN {
		v.stunIssued = true
		v.stunIssuedAt = time.Now()
	}
	s.mu.Unlock()
	resp := map[string]string{"d": token}
	if issueSTUN {
		if su, sp := s.stun.Issue(v.id); su != "" {
			resp["su"], resp["sp"] = su, sp
		}
	}
	writeJSON(w, resp)
}

func detailText(detail map[string]string) string {
	var out []string
	for _, key := range slices.Sorted(maps.Keys(detail)) {
		out = append(out, key+"="+detail[key])
	}
	return strings.Join(out, " · ")
}

func sentDigests(raw string) map[string]string {
	out := map[string]string{}
	for pair := range strings.SplitSeq(raw, ",") {
		if code, digest, ok := strings.Cut(pair, ":"); ok {
			out[code] = digest
		}
	}
	return out
}

// report merges the page's own observations into the visit and returns the report on it.
func (s *server) report(w http.ResponseWriter, r *http.Request) {
	v := s.find(r.PathValue("visit"))
	if v == nil {
		http.NotFound(w, r)
		return
	}
	var p probe
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxProbeBytes)).Decode(&p); err != nil {
		http.Error(w, "invalid report", http.StatusBadRequest)
		return
	}
	// By now the engine knows the signals that the browser reported after the page was opened.
	decision, err := s.engine().Evaluate(w, r)
	if err != nil {
		http.Error(w, "evaluation failed", http.StatusInternalServerError)
		return
	}
	s.mu.Lock()
	v.values = make(map[string]string, len(v.sent))
	for code, digest := range v.sent {
		v.values[code] = p.Hashed[digest]
	}
	p.Hashed = nil
	v.probe, v.decision = p, decision
	current, all := *v, s.snapshot()
	s.mu.Unlock()
	writeJSON(w, buildReport(current, all))
}

func writeJSON(w http.ResponseWriter, value any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_ = json.NewEncoder(w).Encode(value)
}

func selfSigned(host string) (tls.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: "opentivec visitor-report"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().AddDate(0, 3, 0),
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"localhost"},
		IPAddresses:  []net.IP{net.IPv4(127, 0, 0, 1), net.IPv6loopback},
	}
	if ip := net.ParseIP(host); ip != nil {
		template.IPAddresses = append(template.IPAddresses, ip)
	} else if host != "" {
		template.DNSNames = append(template.DNSNames, host)
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, err
}

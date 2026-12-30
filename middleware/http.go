package middleware

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"text/template"

	"github.com/yaklang/opentivec"
	"github.com/yaklang/opentivec/collect"
	collectweb "github.com/yaklang/opentivec/collect/web"
)

const (
	// DefaultScriptPath is the default URL path serving the collector JavaScript.
	DefaultScriptPath = "/otv/collector.js"
	// DefaultReportPath is the default URL path accepting fingerprint and signal reports.
	DefaultReportPath = "/otv/report"

	maxReportBytes = collect.MaxReportBytes
)

type decisionContextKey struct{}

// DecisionFromContext retrieves the opentivec.Decision attached by Handler.Middleware.
func DecisionFromContext(ctx context.Context) (opentivec.Decision, bool) {
	d, ok := ctx.Value(decisionContextKey{}).(opentivec.Decision)
	return d, ok
}

// Handler integrates an opentivec.Engine with standard net/http servers.
type Handler struct {
	Engine *opentivec.Engine
	// ScriptPath and ReportPath are literal URL paths starting with "/", without
	// http.ServeMux wildcards. They may contain spaces or percent-escapes, which are
	// interpreted per segment as in http.ServeMux patterns; write a literal % as %25.
	ScriptPath string
	ReportPath string
	// STUNServer is the "host:port" of a STUN server, such as one run by collect.ServeSTUN. When set,
	// the browser asks it for its public address and a web proxy that leaves out UDP shows up as
	// webrtc_mismatch. Empty by default: it reveals the visitor's address behind such a proxy to you.
	STUNServer string
	// STUNVerifier, when set together with STUNServer, verifies via a TURN-style 401 challenge served
	// by STUNVerifier.Serve that a browser holding the issued credential sent UDP traffic from the
	// recorded address. Client-supplied addresses without a verified proof are ignored. Challenge state
	// is kept in process memory, so HTTP reports and UDP STUN traffic must hit the same instance.
	STUNVerifier *collect.STUNVerifier
	// ReportVerifier, when set, requires every finger report to carry a valid one-time, context-bound
	// challenge and proof-of-work covering both the reported features and embedded anomaly signals.
	// Missing challenges receive HTTP 428 and invalid or expired proofs receive HTTP 403, both carrying
	// a fresh challenge so collector.js can retry at most once without issuing a device credential.
	ReportVerifier *collect.ReportVerifier
	// AllowedHosts optionally restricts which HTTP Host values (exact "host", "host:port", or
	// wildcard "*.example.com" / "*.example.com:8443") this handler serves. Requests with any other
	// Host receive HTTP 421 Misdirected Request across Middleware, ScriptHandler, and ReportHandler,
	// preventing untrusted Host headers from bypassing site-scoped bans. Exact hostnames also bound
	// owner namespaces; wildcard entries still admit arbitrary subdomains and should be paired with
	// TenantResolver when bounding owner cardinality.
	AllowedHosts []string
	OnBlock      func(w http.ResponseWriter, r *http.Request, d opentivec.Decision)
	// OnError observes errors returned by Engine.Evaluate, such as a store timeout.
	OnError func(r *http.Request, err error)
	// FailClosed rejects requests with HTTP 503 when Engine.Evaluate returns an error.
	// Defaults to false, which allows them.
	FailClosed bool
}

// New creates a Handler with default ScriptPath and ReportPath.
func New(engine *opentivec.Engine) *Handler {
	return &Handler{
		Engine:     engine,
		ScriptPath: DefaultScriptPath,
		ReportPath: DefaultReportPath,
	}
}

// Mount registers the collector script and report handlers on mux.
func (h *Handler) Mount(mux *http.ServeMux) {
	mux.HandleFunc(muxPattern(h.scriptPath()), h.ScriptHandler())
	mux.HandleFunc(muxPattern(h.reportPath()), h.ReportHandler())
}

// Middleware evaluates each incoming request, stores the Decision in r.Context(),
// and blocks disallowed requests via OnBlock (defaulting to HTTP 403 JSON).
func (h *Handler) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !h.hostAllowed(r.Host) {
			writeError(w, http.StatusMisdirectedRequest, "misdirected request")
			return
		}
		if h.servesCollector(r) {
			next.ServeHTTP(w, r)
			return
		}
		d, err := h.Engine.Evaluate(w, r)
		if err != nil {
			if h.OnError != nil {
				h.OnError(r, err)
			}
			if h.FailClosed {
				writeError(w, http.StatusServiceUnavailable, "service unavailable")
				return
			}
			d.Allowed = true
		}
		req := r.WithContext(context.WithValue(r.Context(), decisionContextKey{}, d))
		if !d.Allowed {
			if h.OnBlock != nil {
				h.OnBlock(w, req, d)
				return
			}
			writeError(w, http.StatusForbidden, "forbidden")
			return
		}
		next.ServeHTTP(w, req)
	})
}

// ScriptHandler serves the embedded collector.js with the configured ReportPath substituted.
func (h *Handler) ScriptHandler() http.HandlerFunc {
	challengeFlag := ""
	if h.ReportVerifier != nil {
		challengeFlag = "1"
	}
	body := bytes.ReplaceAll(collectweb.CollectorJS, []byte(collectweb.ReportEndpointPlaceholder), []byte(muxPattern(h.reportPath())))
	body = bytes.ReplaceAll(body, []byte(collectweb.STUNServerPlaceholder), []byte(template.JSEscapeString(h.STUNServer)))
	body = bytes.ReplaceAll(body, []byte(collectweb.ChallengeModePlaceholder), []byte(challengeFlag))
	return func(w http.ResponseWriter, r *http.Request) {
		if !h.hostAllowed(r.Host) {
			writeError(w, http.StatusMisdirectedRequest, "misdirected request")
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", "application/javascript; charset=utf-8")
		w.Header().Set("Cache-Control", "public, max-age=300")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.WriteHeader(http.StatusOK)
		if r.Method == http.MethodGet {
			_, _ = w.Write(body)
		}
	}
}

// ReportHandler processes JSON POST reports from the browser collector using collect.ParseReport:
//   - type "challenge": issues a one-time report challenge when ReportVerifier is configured
//   - type "finger": verifies any active report challenge, ensures device identity, records
//     fingerprint features and embedded anti-fingerprint signals, returns {"d": token},
//     {"d": ""} when local copies are disabled, or {} when no token was issued
//   - type "abnormal": validates and dispatches anti-fingerprint signal, returns 204
//   - type "webrtc": compares the browser's STUN address with its web address and links identities
//     that may be one machine, returns 204
func (h *Handler) ReportHandler() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !h.hostAllowed(r.Host) {
			writeError(w, http.StatusMisdirectedRequest, "misdirected request")
			return
		}
		rep, status, err := collect.ParseReport(
			r,
			h.Engine.FingerprintProfile(),
			h.Engine.FingerprintScope(r),
			h.Engine.AllowedSignals(),
		)
		if err != nil {
			w.WriteHeader(status)
			return
		}

		switch rep.Type {
		case collect.ReportTypeChallenge:
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			w.Header().Set("Cache-Control", "no-store")
			if h.ReportVerifier == nil {
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(`{}`))
				return
			}
			tok, diff := h.ReportVerifier.Issue(h.Engine.ReportContext(r))
			w.WriteHeader(http.StatusOK)
			_ = json.NewEncoder(w).Encode(map[string]any{"c": tok, "d": diff})

		case collect.ReportTypeFinger:
			if h.ReportVerifier != nil {
				ctx := h.Engine.ReportContext(r)
				if rep.Challenge == "" {
					tok, diff := h.ReportVerifier.Issue(ctx)
					w.Header().Set("Content-Type", "application/json; charset=utf-8")
					w.Header().Set("Cache-Control", "no-store")
					w.WriteHeader(http.StatusPreconditionRequired)
					_ = json.NewEncoder(w).Encode(map[string]any{"c": tok, "d": diff})
					return
				}
				switch h.ReportVerifier.VerifyStatus(ctx, rep.Challenge, rep.Nonce, rep.RawFeatures, collect.CanonicalSignals(rep.Signals)) {
				case collect.ChallengeOK:
				case collect.ChallengeCapacityExceeded:
					w.Header().Set("Cache-Control", "no-store")
					writeError(w, http.StatusServiceUnavailable, "report challenge capacity exceeded")
					return
				default:
					tok, diff := h.ReportVerifier.Issue(ctx)
					w.Header().Set("Content-Type", "application/json; charset=utf-8")
					w.Header().Set("Cache-Control", "no-store")
					w.WriteHeader(http.StatusForbidden)
					_ = json.NewEncoder(w).Encode(map[string]any{"error": "invalid report challenge", "c": tok, "d": diff})
					return
				}
			}

			token, claims, _, _, err := h.Engine.ProcessFingerReport(w, r, rep.RestoreToken, rep.Features)
			for _, sig := range rep.Signals {
				h.Engine.ReportSignalClaims(r.Context(), r, claims, sig.Action, sig.Detail)
			}
			if err != nil {
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			// An empty "d" clears the browser's copy, so omit it when no token was issued.
			resp := map[string]string{}
			if !h.Engine.LocalCopyEnabled() {
				resp["d"] = ""
			} else if token != "" {
				resp["d"] = token
			}
			if h.STUNVerifier != nil && h.STUNServer != "" {
				if binding := stunBinding(claims); binding != "" {
					if su, sp := h.STUNVerifier.Issue(binding); su != "" {
						resp["su"], resp["sp"] = su, sp
					}
				}
			}

			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			w.Header().Set("Cache-Control", "no-store")
			w.WriteHeader(http.StatusOK)
			_ = json.NewEncoder(w).Encode(resp)

		case collect.ReportTypeAbnormal:
			if !h.Engine.ReportSignal(r.Context(), r, rep.Action, rep.Detail) {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			w.WriteHeader(http.StatusNoContent)

		case collect.ReportTypeWebRTC:
			if h.STUNVerifier != nil {
				if rep.Proof != "" {
					if claims, ok := h.Engine.DeviceClaims(r); ok {
						for _, addr := range h.STUNVerifier.Consume(rep.Proof, stunBinding(claims)) {
							h.Engine.ReportWebRTCAddress(r.Context(), r, addr)
							_, _ = h.Engine.LinkMachine(r.Context(), r, addr, rep.Features)
						}
					}
				}
				w.WriteHeader(http.StatusNoContent)
				return
			}
			if rep.Address != "" {
				h.Engine.ReportWebRTCAddress(r.Context(), r, rep.Address)
				_, _ = h.Engine.LinkMachine(r.Context(), r, rep.Address, rep.Features)
			}
			w.WriteHeader(http.StatusNoContent)

		default:
			w.WriteHeader(http.StatusBadRequest)
		}
	}
}

// servesCollector reports whether r addresses one of the handlers registered by Mount.
// http.ServeMux splits the escaped path into segments, so an encoded slash routes differently
// even though the decoded path is equal.
func (h *Handler) servesCollector(r *http.Request) bool {
	path := r.URL.EscapedPath()
	return sameRoute(path, muxPattern(h.scriptPath())) || sameRoute(path, muxPattern(h.reportPath()))
}

// muxPattern escapes the blanks in path, which http.ServeMux would otherwise parse as the
// separator between a method and a path, and browsers would partly strip from a URL.
func muxPattern(path string) string {
	if !strings.HasPrefix(path, "/") {
		return path
	}
	return strings.NewReplacer(" ", "%20", "\t", "%09").Replace(path)
}

// sameRoute reports whether two paths have equal segments once each segment is unescaped.
func sameRoute(a, b string) bool {
	return slices.EqualFunc(strings.Split(a, "/"), strings.Split(b, "/"), func(x, y string) bool {
		return unescapeSegment(x) == unescapeSegment(y)
	})
}

// unescapeSegment keeps malformed escapes verbatim, as http.ServeMux does.
func unescapeSegment(s string) string {
	if u, err := url.PathUnescape(s); err == nil {
		return u
	}
	return s
}

func (h *Handler) scriptPath() string {
	if h.ScriptPath != "" {
		return h.ScriptPath
	}
	return DefaultScriptPath
}

func (h *Handler) reportPath() string {
	if h.ReportPath != "" {
		return h.ReportPath
	}
	return DefaultReportPath
}

func (h *Handler) hostAllowed(host string) bool {
	if len(h.AllowedHosts) == 0 {
		return true
	}
	reqHost := opentivec.SiteScope(host)
	if reqHost == "" {
		return false
	}
	rName, rPort := splitHostPortExact(reqHost)
	for _, raw := range h.AllowedHosts {
		pat := opentivec.SiteScope(raw)
		if pat == "" {
			continue
		}
		if reqHost == pat {
			return true
		}
		if strings.HasPrefix(pat, "*.") {
			pName, pPort := splitHostPortExact(pat)
			if rPort != pPort {
				continue
			}
			suffix := pName[1:] // ".example.com"
			if len(rName) > len(suffix) && strings.HasSuffix(rName, suffix) {
				return true
			}
		}
	}
	return false
}

func splitHostPortExact(host string) (name, port string) {
	if h, p, err := net.SplitHostPort(host); err == nil {
		return h, p
	}
	return strings.Trim(host, "[]"), ""
}

func stunBinding(claims opentivec.DeviceTokenClaims) string {
	if claims.TokenID != "" {
		return claims.TokenID
	}
	return claims.DeviceID
}

func writeError(w http.ResponseWriter, status int, message string) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_, _ = w.Write([]byte(`{"error":"` + message + `"}`))
}

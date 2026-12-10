package middleware

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"mime"
	"net/http"
	"strings"

	"github.com/yaklang/opentivec"
	"github.com/yaklang/opentivec/fingerprint"
	"github.com/yaklang/opentivec/web"
)

const (
	// DefaultScriptPath is the default URL path serving the collector JavaScript.
	DefaultScriptPath = "/otv/collector.js"
	// DefaultReportPath is the default URL path accepting fingerprint and signal reports.
	DefaultReportPath = "/otv/report"

	maxReportBytes = 16 << 10
)

type decisionContextKey struct{}

// DecisionFromContext retrieves the opentivec.Decision attached by Handler.Middleware.
func DecisionFromContext(ctx context.Context) (opentivec.Decision, bool) {
	d, ok := ctx.Value(decisionContextKey{}).(opentivec.Decision)
	return d, ok
}

// Handler integrates an opentivec.Engine with standard net/http servers.
type Handler struct {
	Engine     *opentivec.Engine
	ScriptPath string
	ReportPath string
	OnBlock    func(w http.ResponseWriter, r *http.Request, d opentivec.Decision)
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
	mux.HandleFunc(h.scriptPath(), h.ScriptHandler())
	mux.HandleFunc(h.reportPath(), h.ReportHandler())
}

// Middleware evaluates each incoming request, stores the Decision in r.Context(),
// and blocks disallowed requests via OnBlock (defaulting to HTTP 403 JSON).
func (h *Handler) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == h.scriptPath() || r.URL.Path == h.reportPath() {
			next.ServeHTTP(w, r)
			return
		}
		d, err := h.Engine.Evaluate(w, r)
		if err != nil {
			d.Allowed = true
		}
		req := r.WithContext(context.WithValue(r.Context(), decisionContextKey{}, d))
		if !d.Allowed {
			if h.OnBlock != nil {
				h.OnBlock(w, req, d)
				return
			}
			defaultBlock(w)
			return
		}
		next.ServeHTTP(w, req)
	})
}

// ScriptHandler serves the embedded collector.js with the configured ReportPath substituted.
func (h *Handler) ScriptHandler() http.HandlerFunc {
	body := bytes.ReplaceAll(web.CollectorJS, []byte(web.ReportEndpointPlaceholder), []byte(h.reportPath()))
	return func(w http.ResponseWriter, r *http.Request) {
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

type reportPayload struct {
	Type    string            `json:"type"`
	Data    map[string]string `json:"data"`
	F       string            `json:"f"`
	Restore string            `json:"restore"`
	Action  string            `json:"action"`
}

// ReportHandler processes JSON POST reports from the browser collector:
//   - type "finger": ensures device identity, records fingerprint features, returns {"d": token}
//   - type "abnormal": validates and dispatches anti-fingerprint signal, returns 204
func (h *Handler) ReportHandler() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		if !isJSONContentType(r.Header.Get("Content-Type")) {
			w.WriteHeader(http.StatusUnsupportedMediaType)
			return
		}

		body, err := io.ReadAll(io.LimitReader(r.Body, maxReportBytes+1))
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if len(body) > maxReportBytes {
			w.WriteHeader(http.StatusRequestEntityTooLarge)
			return
		}

		var payload reportPayload
		if err := json.Unmarshal(body, &payload); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}

		switch payload.Type {
		case "finger":
			rawFeatures := fieldOrData(payload.F, payload.Data, "f")
			restore := fieldOrData(payload.Restore, payload.Data, "restore")

			features := fingerprint.Parse(rawFeatures, h.Engine.FingerprintScope(r))
			token, deviceID := h.Engine.EnsureDevice(w, r, restore, features)
			if deviceID != "" && len(features) > 0 {
				_, _ = h.Engine.RecordFingerprint(r.Context(), r, deviceID, features)
			}
			if !h.Engine.LocalCopyEnabled() {
				token = ""
			}

			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			w.Header().Set("Cache-Control", "no-store")
			w.WriteHeader(http.StatusOK)
			_ = json.NewEncoder(w).Encode(map[string]string{"d": token})

		case "abnormal":
			action := fieldOrData(payload.Action, payload.Data, "action")
			var detail map[string]string
			if len(payload.Data) > 0 {
				detail = make(map[string]string, len(payload.Data))
				for k, v := range payload.Data {
					if k == "action" {
						continue
					}
					detail[k] = v
				}
				if len(detail) == 0 {
					detail = nil
				}
			}
			if !h.Engine.ReportSignal(r.Context(), r, action, detail) {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			w.WriteHeader(http.StatusNoContent)

		default:
			w.WriteHeader(http.StatusBadRequest)
		}
	}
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

func defaultBlock(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(http.StatusForbidden)
	_, _ = w.Write([]byte(`{"error":"forbidden"}`))
}

func isJSONContentType(ct string) bool {
	if ct == "" {
		return false
	}
	mediaType, _, err := mime.ParseMediaType(ct)
	if err != nil {
		return false
	}
	return strings.EqualFold(mediaType, "application/json")
}

func fieldOrData(top string, data map[string]string, key string) string {
	if v := data[key]; v != "" {
		return v
	}
	return top
}

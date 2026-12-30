package collect

import (
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"net/netip"
	"strings"

	"github.com/yaklang/opentivec/fingerprint"
)

const (
	// ReportTypeFinger identifies a browser fingerprint and token-restore report.
	ReportTypeFinger = "finger"
	// ReportTypeAbnormal identifies a client-side anti-fingerprint anomaly signal report.
	ReportTypeAbnormal = "abnormal"
	// ReportTypeWebRTC identifies the public address that a STUN server saw for the browser.
	ReportTypeWebRTC = "webrtc"
	// MaxReportBytes is the maximum allowed JSON request body size for browser reports.
	MaxReportBytes = 16 << 10
)

// DefaultAllowedSignals is the default set of browser-reported anomaly signal names.
var DefaultAllowedSignals = map[string]bool{
	"canvas_noise":        true,
	"env_mismatch":        true,
	"worker_mismatch":     true,
	"proto_tamper":        true,
	"webdriver":           true,
	"chrome_inconsistent": true,
	"gpu_os_mismatch":     true,
	"engine_mismatch":     true,
	"robotic_input":       true,
}

// Report represents a validated browser collector report payload.
type Report struct {
	Type         string               `json:"type"`
	RawFeatures  string               `json:"raw_features,omitempty"`
	Features     fingerprint.Features `json:"features,omitempty"`
	RestoreToken string               `json:"restore_token,omitempty"`
	Action       string               `json:"action,omitempty"`
	Detail       map[string]string    `json:"detail,omitempty"`
	Address      string               `json:"address,omitempty"`
	Proof        string               `json:"proof,omitempty"`
}

type wireReportPayload struct {
	Type    string            `json:"type"`
	Data    map[string]string `json:"data"`
	F       string            `json:"f"`
	Restore string            `json:"restore"`
	Action  string            `json:"action"`
}

// ParseReport validates and decodes an incoming POST /otv/report HTTP request independently
// of Engine or Store. On validation failure, it returns the appropriate HTTP status code
// (405, 415, 413, or 400) and a descriptive error.
func ParseReport(
	r *http.Request,
	profile *fingerprint.Profile,
	scope string,
	allowedSignals map[string]bool,
) (Report, int, error) {
	if r == nil {
		return Report{}, http.StatusBadRequest, errors.New("collect: nil request")
	}
	if r.Method != http.MethodPost {
		return Report{}, http.StatusMethodNotAllowed, errors.New("collect: method not allowed")
	}
	if !isJSONContentType(r.Header.Get("Content-Type")) {
		return Report{}, http.StatusUnsupportedMediaType, errors.New("collect: unsupported content type")
	}

	if r.Body == nil {
		return Report{}, http.StatusBadRequest, errors.New("collect: missing request body")
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, MaxReportBytes+1))
	if err != nil {
		return Report{}, http.StatusBadRequest, err
	}
	if len(body) > MaxReportBytes {
		return Report{}, http.StatusRequestEntityTooLarge, errors.New("collect: report payload too large")
	}

	var payload wireReportPayload
	if err := json.Unmarshal(body, &payload); err != nil {
		return Report{}, http.StatusBadRequest, err
	}

	switch payload.Type {
	case ReportTypeFinger:
		rawFeatures := fieldOrData(payload.F, payload.Data, "f")
		restore := fieldOrData(payload.Restore, payload.Data, "restore")
		if profile == nil {
			profile = fingerprint.DefaultBrowserProfile()
		}
		features := profile.Parse(rawFeatures, scope)
		return Report{
			Type:         ReportTypeFinger,
			RawFeatures:  rawFeatures,
			Features:     features,
			RestoreToken: restore,
		}, http.StatusOK, nil

	case ReportTypeAbnormal:
		action := fieldOrData(payload.Action, payload.Data, "action")
		allow := allowedSignals
		if len(allow) == 0 {
			allow = DefaultAllowedSignals
		}
		if !allow[action] {
			return Report{}, http.StatusBadRequest, errors.New("collect: disallowed signal action")
		}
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
		return Report{
			Type:   ReportTypeAbnormal,
			Action: action,
			Detail: detail,
		}, http.StatusNoContent, nil

	case ReportTypeWebRTC:
		proof := strings.TrimSpace(payload.Data["proof"])
		rawAddr := strings.TrimSpace(payload.Data["address"])
		if len(proof) > 128 || (proof == "" && rawAddr == "") {
			return Report{}, http.StatusBadRequest, errors.New("collect: invalid WebRTC report")
		}
		var normalized string
		if rawAddr != "" {
			addr, err := netip.ParseAddr(rawAddr)
			if err != nil || addr.Zone() != "" {
				return Report{}, http.StatusBadRequest, errors.New("collect: invalid WebRTC address")
			}
			normalized = addr.Unmap().String()
		}
		if profile == nil {
			profile = fingerprint.DefaultBrowserProfile()
		}
		return Report{
			Type:     ReportTypeWebRTC,
			Address:  normalized,
			Proof:    proof,
			Features: profile.Parse(payload.Data["f"], scope),
		}, http.StatusNoContent, nil

	default:
		return Report{}, http.StatusBadRequest, errors.New("collect: unknown report type")
	}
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

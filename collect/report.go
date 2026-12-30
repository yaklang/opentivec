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
	// ReportTypeChallenge requests a one-time report challenge when ReportVerifier is enabled.
	ReportTypeChallenge = "challenge"
	// MaxReportBytes is the maximum allowed JSON request body size for browser reports.
	MaxReportBytes = 16 << 10
	// maxEmbeddedSignals caps how many anti-fingerprint signals may be bundled inside one finger report.
	maxEmbeddedSignals = 32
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

// ReportSignal represents one validated anomaly signal bundled inside a finger report.
type ReportSignal struct {
	Action string            `json:"action"`
	Detail map[string]string `json:"detail,omitempty"`
}

// Report represents a validated browser collector report payload.
type Report struct {
	Type         string               `json:"type"`
	RawFeatures  string               `json:"raw_features,omitempty"`
	Features     fingerprint.Features `json:"features,omitempty"`
	RestoreToken string               `json:"restore_token,omitempty"`
	Signals      []ReportSignal       `json:"signals,omitempty"`
	Challenge    string               `json:"challenge,omitempty"`
	Nonce        string               `json:"nonce,omitempty"`
	Action       string               `json:"action,omitempty"`
	Detail       map[string]string    `json:"detail,omitempty"`
	Address      string               `json:"address,omitempty"`
	Proof        string               `json:"proof,omitempty"`
}

type wireReportPayload struct {
	Type    string            `json:"type"`
	Data    map[string]string `json:"data"`
	Signals []json.RawMessage `json:"signals"`
	F       string            `json:"f"`
	Restore string            `json:"restore"`
	Action  string            `json:"action"`
	C       string            `json:"c"`
	N       string            `json:"n"`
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
	case ReportTypeChallenge:
		return Report{Type: ReportTypeChallenge}, http.StatusOK, nil

	case ReportTypeFinger:
		rawFeatures := fieldOrData(payload.F, payload.Data, "f")
		restore := fieldOrData(payload.Restore, payload.Data, "restore")
		challenge := strings.TrimSpace(fieldOrData(payload.C, payload.Data, "c"))
		nonce := strings.TrimSpace(fieldOrData(payload.N, payload.Data, "n"))
		if len(challenge) > 128 || len(nonce) > maxChallengeNonceLen {
			return Report{}, http.StatusBadRequest, errors.New("collect: invalid challenge field")
		}
		allow := allowedSignals
		if len(allow) == 0 {
			allow = DefaultAllowedSignals
		}
		signals, err := parseEmbeddedSignals(payload.Signals, allow)
		if err != nil {
			return Report{}, http.StatusBadRequest, err
		}
		if profile == nil {
			profile = fingerprint.DefaultBrowserProfile()
		}
		features := profile.Parse(rawFeatures, scope)
		return Report{
			Type:         ReportTypeFinger,
			RawFeatures:  rawFeatures,
			Features:     features,
			RestoreToken: restore,
			Signals:      signals,
			Challenge:    challenge,
			Nonce:        nonce,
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

func parseEmbeddedSignals(raw []json.RawMessage, allow map[string]bool) ([]ReportSignal, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	if len(raw) > maxEmbeddedSignals {
		return nil, errors.New("collect: too many embedded signals")
	}
	out := make([]ReportSignal, 0, len(raw))
	for _, item := range raw {
		var action string
		var detail map[string]string
		if err := json.Unmarshal(item, &action); err == nil {
			action = strings.TrimSpace(action)
		} else {
			var obj map[string]string
			if err := json.Unmarshal(item, &obj); err != nil {
				return nil, errors.New("collect: invalid embedded signal")
			}
			action = strings.TrimSpace(obj["action"])
			if len(obj) > 1 {
				detail = make(map[string]string, len(obj)-1)
				for k, v := range obj {
					if k == "action" {
						continue
					}
					detail[k] = v
				}
				if len(detail) == 0 {
					detail = nil
				}
			}
		}
		if !allow[action] {
			return nil, errors.New("collect: disallowed embedded signal action")
		}
		out = append(out, ReportSignal{Action: action, Detail: detail})
	}
	return out, nil
}

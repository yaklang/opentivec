package collect

import (
	"net/http"
	"slices"
	"strings"
)

// HTTPMeta holds pure-data, JSON-serializable HTTP request metadata decoupled from net/http.
type HTTPMeta struct {
	Method                  string   `json:"method,omitempty"`
	Proto                   string   `json:"proto,omitempty"`
	ProtoMajor              int      `json:"proto_major,omitempty"`
	ProtoMinor              int      `json:"proto_minor,omitempty"`
	HeaderCount             int      `json:"header_count,omitempty"`
	UserAgent               string   `json:"user_agent,omitempty"`
	Accept                  string   `json:"accept,omitempty"`
	AcceptLanguage          string   `json:"accept_language,omitempty"`
	AcceptEncoding          string   `json:"accept_encoding,omitempty"`
	SecCHUA                 string   `json:"sec_ch_ua,omitempty"`
	SecCHUAPlatform         string   `json:"sec_ch_ua_platform,omitempty"`
	SecCHUAMobile           string   `json:"sec_ch_ua_mobile,omitempty"`
	SecFetchSite            string   `json:"sec_fetch_site,omitempty"`
	SecFetchMode            string   `json:"sec_fetch_mode,omitempty"`
	SecFetchDest            string   `json:"sec_fetch_dest,omitempty"`
	SecFetchUser            string   `json:"sec_fetch_user,omitempty"`
	XRequestedWith          string   `json:"x_requested_with,omitempty"`
	UpgradeInsecureRequests bool     `json:"upgrade_insecure_requests,omitempty"`
	HasCookie               bool     `json:"has_cookie,omitempty"`
	HasReferer              bool     `json:"has_referer,omitempty"`
	HasOrigin               bool     `json:"has_origin,omitempty"`
	HeaderNames             []string `json:"header_names,omitempty"`
	HeaderOrder             []string `json:"header_order,omitempty"`
}

// RequestObservation captures all server-side L4/TLS/L7 traits observed on a single request.
// It contains no *http.Request pointer and can be serialized for offline vector replay.
type RequestObservation struct {
	HTTP                 HTTPMeta `json:"http"`
	UA                   UATraits `json:"ua"`
	JA4                  string   `json:"ja4,omitempty"`
	H2                   string   `json:"h2,omitempty"`
	TCP                  *TCPMeta `json:"tcp,omitempty"`
	HeaderMismatch       bool     `json:"header_mismatch,omitempty"`
	HeaderMismatchReason string   `json:"header_mismatch_reason,omitempty"`
	TLSMismatch          bool     `json:"tls_mismatch,omitempty"`
	TLSMismatchReason    string   `json:"tls_mismatch_reason,omitempty"`
}

// IsEmpty reports whether the observation holds no request, transport, UA, or mismatch data.
func (o RequestObservation) IsEmpty() bool {
	return o.HTTP.Method == "" &&
		o.HTTP.Proto == "" &&
		o.HTTP.ProtoMajor == 0 &&
		o.HTTP.HeaderCount == 0 &&
		len(o.HTTP.HeaderNames) == 0 &&
		len(o.HTTP.HeaderOrder) == 0 &&
		o.HTTP.UserAgent == "" &&
		o.HTTP.Accept == "" &&
		o.HTTP.AcceptLanguage == "" &&
		o.HTTP.AcceptEncoding == "" &&
		o.HTTP.SecCHUA == "" &&
		o.HTTP.SecCHUAPlatform == "" &&
		o.HTTP.SecCHUAMobile == "" &&
		o.HTTP.SecFetchSite == "" &&
		o.HTTP.SecFetchMode == "" &&
		o.HTTP.SecFetchDest == "" &&
		o.HTTP.SecFetchUser == "" &&
		o.HTTP.XRequestedWith == "" &&
		!o.HTTP.UpgradeInsecureRequests &&
		!o.HTTP.HasCookie &&
		!o.HTTP.HasReferer &&
		!o.HTTP.HasOrigin &&
		o.UA.Raw == "" &&
		o.JA4 == "" &&
		o.H2 == "" &&
		(o.TCP == nil || !o.TCP.HasData()) &&
		!o.HeaderMismatch &&
		!o.TLSMismatch
}

// RequestOption attaches optional L4/TLS/header-order context during ObserveRequest.
type RequestOption func(*RequestObservation)

// WithJA4 attaches a JA4 TLS fingerprint to the observation.
func WithJA4(ja4 string) RequestOption {
	return func(o *RequestObservation) {
		o.JA4 = strings.TrimSpace(ja4)
	}
}

// WithH2 attaches an HTTP/2 transport fingerprint to the observation.
func WithH2(h2 string) RequestOption {
	return func(o *RequestObservation) {
		o.H2 = strings.TrimSpace(h2)
	}
}

// WithTCP attaches passive TCP/SYN metadata to the observation.
func WithTCP(tcp *TCPMeta) RequestOption {
	return func(o *RequestObservation) {
		if tcp != nil {
			cp := *tcp
			cp.Options = slices.Clone(tcp.Options)
			o.TCP = &cp
		}
	}
}

// WithHeaderOrder attaches the wire-order HTTP header names to the observation.
func WithHeaderOrder(order []string) RequestOption {
	return func(o *RequestObservation) {
		if len(order) > 0 {
			o.HTTP.HeaderOrder = slices.Clone(order)
		}
	}
}

// ObserveRequest extracts a pure-data RequestObservation from an incoming *http.Request
// and optional transport-layer options.
func ObserveRequest(r *http.Request, opts ...RequestOption) RequestObservation {
	var obs RequestObservation
	if r != nil {
		obs.HTTP = extractHTTPMeta(r, nil)
		obs.UA = ParseUA(obs.HTTP.UserAgent)
	}
	for _, opt := range opts {
		if opt != nil {
			opt(&obs)
		}
	}
	if obs.UA.Raw == "" && obs.HTTP.UserAgent != "" {
		obs.UA = ParseUA(obs.HTTP.UserAgent)
	}
	obs.HeaderMismatch, obs.HeaderMismatchReason = CheckHTTPMetaConsistency(obs.HTTP, obs.UA)
	if obs.JA4 != "" {
		obs.TLSMismatch, obs.TLSMismatchReason = CheckTLSMetaConsistency(obs.UA, obs.JA4)
	}
	return obs
}

func extractHTTPMeta(r *http.Request, headerOrder []string) HTTPMeta {
	if r == nil {
		return HTTPMeta{HeaderOrder: slices.Clone(headerOrder)}
	}
	names := make([]string, 0, len(r.Header))
	for k := range r.Header {
		names = append(names, k)
	}
	slices.Sort(names)

	m := HeaderMeta(r)
	m.HeaderNames = names
	m.HeaderOrder = slices.Clone(headerOrder)
	return m
}

// HeaderMeta extracts the HTTPMeta fields of r except HeaderNames and HeaderOrder.
// It performs no heap allocations; a nil request yields the zero HTTPMeta.
func HeaderMeta(r *http.Request) HTTPMeta {
	if r == nil {
		return HTTPMeta{}
	}
	return HTTPMeta{
		Method:                  r.Method,
		Proto:                   r.Proto,
		ProtoMajor:              r.ProtoMajor,
		ProtoMinor:              r.ProtoMinor,
		HeaderCount:             len(r.Header),
		UserAgent:               strings.TrimSpace(r.Header.Get("User-Agent")),
		Accept:                  r.Header.Get("Accept"),
		AcceptLanguage:          r.Header.Get("Accept-Language"),
		AcceptEncoding:          r.Header.Get("Accept-Encoding"),
		SecCHUA:                 r.Header.Get("Sec-Ch-Ua"),
		SecCHUAPlatform:         r.Header.Get("Sec-Ch-Ua-Platform"),
		SecCHUAMobile:           r.Header.Get("Sec-Ch-Ua-Mobile"),
		SecFetchSite:            r.Header.Get("Sec-Fetch-Site"),
		SecFetchMode:            r.Header.Get("Sec-Fetch-Mode"),
		SecFetchDest:            r.Header.Get("Sec-Fetch-Dest"),
		SecFetchUser:            r.Header.Get("Sec-Fetch-User"),
		XRequestedWith:          r.Header.Get("X-Requested-With"),
		UpgradeInsecureRequests: r.Header.Get("Upgrade-Insecure-Requests") != "",
		HasCookie:               r.Header.Get("Cookie") != "",
		HasReferer:              r.Header.Get("Referer") != "",
		HasOrigin:               r.Header.Get("Origin") != "",
	}
}

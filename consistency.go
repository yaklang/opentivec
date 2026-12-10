package opentivec

import (
	"net/http"
	"strings"
)

// CheckHTTPHeaderConsistency inspects cross-header contradictions on an incoming HTTP request.
// Missing headers never trigger a mismatch; only explicit contradictions between present headers do.
func CheckHTTPHeaderConsistency(r *http.Request) (mismatch bool, reason string) {
	if r == nil {
		return false, ""
	}

	ua := strings.TrimSpace(r.Header.Get("User-Agent"))
	uaLower := strings.ToLower(ua)

	// a) Non-Chromium browsers (Firefox / Safari) do not send Chromium Sec-CH-UA headers.
	if strings.TrimSpace(r.Header.Get("Sec-CH-UA")) != "" && uaLower != "" {
		if isFirefoxUA(uaLower) || isSafariUA(uaLower) {
			return true, "sec_ch_ua_for_non_chromium"
		}
	}

	// b) Sec-CH-UA-Platform contradicts the OS advertised in User-Agent.
	if platformRaw := strings.TrimSpace(r.Header.Get("Sec-CH-UA-Platform")); platformRaw != "" && uaLower != "" {
		platform := strings.ToLower(strings.Trim(platformRaw, `"'`))
		if platformContradictsUA(platform, uaLower) {
			return true, "sec_ch_ua_platform_mismatch"
		}
	}

	// c) Sec-Fetch-Mode: navigate cannot be paired with X-Requested-With: XMLHttpRequest.
	if strings.EqualFold(strings.TrimSpace(r.Header.Get("Sec-Fetch-Mode")), "navigate") &&
		strings.EqualFold(strings.TrimSpace(r.Header.Get("X-Requested-With")), "XMLHttpRequest") {
		return true, "navigate_with_xhr"
	}

	// d) Sec-Fetch-Site must be one of the 4 standard Fetch Metadata values when present.
	if fetchSite := strings.ToLower(strings.TrimSpace(r.Header.Get("Sec-Fetch-Site"))); fetchSite != "" {
		switch fetchSite {
		case "same-origin", "same-site", "cross-site", "none":
		default:
			return true, "invalid_sec_fetch_site"
		}
	}

	return false, ""
}

// CheckTLSConsistency compares a JA4 TLS fingerprint against the request's User-Agent.
// Returns (false, "") when ja4 is empty or the User-Agent does not claim a modern browser.
func CheckTLSConsistency(r *http.Request, ja4 string) (mismatch bool, reason string) {
	if r == nil {
		return false, ""
	}
	ja4 = strings.ToLower(strings.TrimSpace(ja4))
	if ja4 == "" {
		return false, ""
	}

	uaLower := strings.ToLower(strings.TrimSpace(r.Header.Get("User-Agent")))
	if uaLower == "" {
		return false, ""
	}

	isChrome := isChromeUA(uaLower)
	isEdge := isEdgeUA(uaLower)
	isFirefox := isFirefoxUA(uaLower)
	isSafari := isSafariUA(uaLower)

	if !isChrome && !isEdge && !isFirefox && !isSafari {
		return false, ""
	}

	// a) Legacy TLS / SSL version prefix (TLS 1.0, TLS 1.1, SSL 3.0) for a modern browser UA.
	if len(ja4) >= 3 {
		switch ja4[:3] {
		case "t10", "t11", "s30":
			return true, "legacy_tls_for_browser_ua"
		}
	}

	// b) Missing ALPN ("00" in chars 8..9 of the 10-char JA4a prefix) for modern Chrome/Firefox/Edge.
	if isChrome || isFirefox || isEdge {
		ja4a := ja4
		if idx := strings.IndexByte(ja4a, '_'); idx >= 0 {
			ja4a = ja4a[:idx]
		}
		if len(ja4a) >= 10 && ja4a[8:10] == "00" {
			return true, "missing_alpn_for_browser_ua"
		}
	}

	return false, ""
}

func isFirefoxUA(uaLower string) bool {
	return strings.Contains(uaLower, "firefox/") || strings.Contains(uaLower, "fxios/")
}

func isEdgeUA(uaLower string) bool {
	return strings.Contains(uaLower, "edg/") || strings.Contains(uaLower, "edge/") ||
		strings.Contains(uaLower, "edga/") || strings.Contains(uaLower, "edgios/")
}

func isChromeUA(uaLower string) bool {
	if isEdgeUA(uaLower) {
		return false
	}
	return strings.Contains(uaLower, "chrome/") || strings.Contains(uaLower, "chromium/") ||
		strings.Contains(uaLower, "crios/")
}

func isSafariUA(uaLower string) bool {
	if !strings.Contains(uaLower, "safari/") {
		return false
	}
	for _, token := range []string{
		"chrome/", "chromium/", "crios/", "headlesschrome/",
		"edg/", "edge/", "edga/", "edgios/",
		"firefox/", "fxios/",
		"opr/", "opera/", "samsungbrowser/", "ucbrowser/",
	} {
		if strings.Contains(uaLower, token) {
			return false
		}
	}
	return true
}

func platformContradictsUA(platform, uaLower string) bool {
	uaWindows := strings.Contains(uaLower, "windows")
	uaAndroid := strings.Contains(uaLower, "android")
	uaIOS := strings.Contains(uaLower, "iphone") || strings.Contains(uaLower, "ipad") || strings.Contains(uaLower, "ipod")
	uaMacOS := !uaIOS && (strings.Contains(uaLower, "macintosh") || strings.Contains(uaLower, "mac os x"))
	uaLinux := strings.Contains(uaLower, "linux") && !uaAndroid

	switch platform {
	case "windows":
		return !uaWindows && (uaLinux || uaMacOS || uaAndroid)
	case "macos":
		return !uaMacOS && (uaWindows || uaLinux || uaAndroid)
	case "linux":
		if uaAndroid {
			return false
		}
		return !uaLinux && (uaWindows || uaMacOS)
	case "android":
		return !uaAndroid && (uaWindows || uaMacOS)
	default:
		return false
	}
}

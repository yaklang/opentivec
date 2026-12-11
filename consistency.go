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
	fetchSite := strings.ToLower(strings.TrimSpace(r.Header.Get("Sec-Fetch-Site")))
	if fetchSite != "" {
		switch fetchSite {
		case "same-origin", "same-site", "cross-site", "none":
		default:
			return true, "invalid_sec_fetch_site"
		}
	}

	// e) Cross-era contradiction: Fetch Metadata (Sec-Fetch-*) did not exist before
	// Chrome 76 (2019), Firefox 90 (2021), and Safari 16.4 (2023). Legacy OS/browser UAs
	// paired with Sec-Fetch-* headers indicate randomized fake-UA bot pools.
	hasSecFetch := fetchSite != "" ||
		strings.TrimSpace(r.Header.Get("Sec-Fetch-Mode")) != "" ||
		strings.TrimSpace(r.Header.Get("Sec-Fetch-Dest")) != ""
	if hasSecFetch && uaLower != "" && isLegacyPreSecFetchUA(uaLower) {
		return true, "legacy_ua_with_sec_fetch"
	}

	return false, ""
}

func isLegacyPreSecFetchUA(uaLower string) bool {
	if strings.Contains(uaLower, "windows 98") ||
		strings.Contains(uaLower, "windows 95") ||
		strings.Contains(uaLower, "windows ce") ||
		strings.Contains(uaLower, "windows nt 5.") ||
		strings.Contains(uaLower, "ppc mac os x") ||
		strings.Contains(uaLower, "mac os x 10_5") ||
		strings.Contains(uaLower, "mac os x 10_6") ||
		strings.Contains(uaLower, "mac os x 10_7") ||
		strings.Contains(uaLower, "mac os x 10_8") ||
		strings.Contains(uaLower, "presto/") ||
		strings.Contains(uaLower, "msie ") {
		return true
	}
	if v, ok := extractMajorVersion(uaLower, "chrome/"); ok && v > 0 && v < 76 {
		return true
	}
	if v, ok := extractMajorVersion(uaLower, "firefox/"); ok && v > 0 && v < 90 {
		return true
	}
	if v, ok := extractMajorVersion(uaLower, "iphone os "); ok && v > 0 && v < 15 {
		return true
	}
	if !strings.Contains(uaLower, "chrome/") && strings.Contains(uaLower, "safari/") {
		if v, ok := extractMajorVersion(uaLower, "version/"); ok && v > 0 && v < 15 {
			return true
		}
	}
	return false
}

func extractMajorVersion(s, marker string) (int, bool) {
	idx := strings.Index(s, marker)
	if idx < 0 {
		return 0, false
	}
	rest := s[idx+len(marker):]
	val := 0
	digits := 0
	for i := 0; i < len(rest); i++ {
		c := rest[i]
		if c < '0' || c > '9' {
			break
		}
		val = val*10 + int(c-'0')
		digits++
		if digits > 4 {
			break
		}
	}
	return val, digits > 0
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

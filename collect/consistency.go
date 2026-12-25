package collect

import (
	"net/http"
	"strings"
	"unsafe"
)

// CheckHTTPHeaderConsistency inspects cross-header contradictions on an incoming HTTP request.
func CheckHTTPHeaderConsistency(r *http.Request) (mismatch bool, reason string) {
	if r == nil {
		return false, ""
	}
	meta := extractHTTPMeta(r, nil)
	return CheckHTTPMetaConsistency(meta, ParseUA(meta.UserAgent))
}

// CheckHTTPMetaConsistency inspects cross-header contradictions on pure HTTPMeta and UATraits.
func CheckHTTPMetaConsistency(h HTTPMeta, ua UATraits) (mismatch bool, reason string) {
	if strings.TrimSpace(h.SecCHUA) != "" && ua.Raw != "" {
		if ua.BrowserFirefox || ua.BrowserSafari {
			return true, "sec_ch_ua_for_non_chromium"
		}
	}

	// Only Chromium sends Client Hints, so a platform contradiction means something only when the
	// User-Agent claims Chromium. Apps that send a bare token such as "android" from an embedded
	// Chromium on a desktop are not browsers pretending to be another OS.
	if platformRaw := strings.TrimSpace(h.SecCHUAPlatform); platformRaw != "" && (ua.BrowserChrome || ua.BrowserEdge) {
		platform := strings.Trim(platformRaw, `"'`)
		if platformContradictsUATraits(platform, ua) {
			return true, "sec_ch_ua_platform_mismatch"
		}
	}

	if equalFoldASCII(strings.TrimSpace(h.SecFetchMode), "navigate") &&
		equalFoldASCII(strings.TrimSpace(h.XRequestedWith), "XMLHttpRequest") {
		return true, "navigate_with_xhr"
	}

	fetchSite := strings.TrimSpace(h.SecFetchSite)
	if fetchSite != "" {
		if !equalFoldASCII(fetchSite, "same-origin") &&
			!equalFoldASCII(fetchSite, "same-site") &&
			!equalFoldASCII(fetchSite, "cross-site") &&
			!equalFoldASCII(fetchSite, "none") {
			return true, "invalid_sec_fetch_site"
		}
	}

	hasSecFetch := fetchSite != "" ||
		strings.TrimSpace(h.SecFetchMode) != "" ||
		strings.TrimSpace(h.SecFetchDest) != ""
	if hasSecFetch && ua.Raw != "" {
		var buf [384]byte
		n := min(len(ua.Raw), len(buf))
		for i := 0; i < n; i++ {
			c := ua.Raw[i]
			if c >= 'A' && c <= 'Z' {
				c += 'a' - 'A'
			}
			buf[i] = c
		}
		lu := unsafe.String(&buf[0], n)
		if isLegacyPreSecFetchUALower(lu) && !isDualCoreShellUALower(lu) {
			return true, "legacy_ua_with_sec_fetch"
		}
	}

	return false, ""
}

// CheckTLSConsistency compares a JA4 TLS fingerprint against the request's User-Agent.
func CheckTLSConsistency(r *http.Request, ja4 string) (mismatch bool, reason string) {
	if r == nil {
		return false, ""
	}
	return CheckTLSMetaConsistency(ParseUA(r.Header.Get("User-Agent")), ja4)
}

// CheckTLSMetaConsistency compares a JA4 TLS fingerprint against parsed UATraits.
func CheckTLSMetaConsistency(ua UATraits, ja4 string) (mismatch bool, reason string) {
	ja4 = strings.TrimSpace(ja4)
	if ja4 == "" || ua.Raw == "" {
		return false, ""
	}
	if !ua.BrowserChrome && !ua.BrowserEdge && !ua.BrowserFirefox && !ua.BrowserSafari {
		return false, ""
	}

	if len(ja4) >= 3 {
		p := ja4[:3]
		if equalFoldASCII(p, "t10") || equalFoldASCII(p, "t11") || equalFoldASCII(p, "s30") {
			return true, "legacy_tls_for_browser_ua"
		}
	}

	if ua.BrowserChrome || ua.BrowserFirefox || ua.BrowserEdge {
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

func platformContradictsUATraits(platform string, ua UATraits) bool {
	switch {
	case equalFoldASCII(platform, "windows"):
		return !ua.OSWindows && (ua.OSLinux || ua.OSMacOS || ua.OSAndroid || ua.OSiOS)
	case equalFoldASCII(platform, "macos"):
		return !ua.OSMacOS && (ua.OSWindows || ua.OSLinux || ua.OSAndroid || ua.OSiOS)
	case equalFoldASCII(platform, "linux"):
		if ua.OSAndroid {
			return false
		}
		return !ua.OSLinux && (ua.OSWindows || ua.OSMacOS || ua.OSiOS)
	case equalFoldASCII(platform, "android"):
		return !ua.OSAndroid && (ua.OSWindows || ua.OSMacOS || ua.OSiOS)
	default:
		return false
	}
}

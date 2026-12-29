package collect

import (
	"net/http"
	"strconv"
	"strings"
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
	if (ua.BrowserChrome || ua.BrowserEdge) && mobileContradictsUATraits(strings.TrimSpace(h.SecCHUAMobile), ua) {
		return true, "sec_ch_ua_mobile_mismatch"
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
		strings.TrimSpace(h.SecFetchDest) != "" ||
		strings.TrimSpace(h.SecFetchUser) != ""
	if hasSecFetch && ua.Raw != "" {
		var buf [384]byte
		lu := lowerASCII(buf[:0], ua.Raw)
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

// What desktop Chromium has sent in every release from chromiumTLSSince to chromiumTLSUntil: the
// JA4 hash of its TLS cipher suites and its HTTP/2 connection window.
const (
	chromiumTLSSince = 93
	chromiumTLSUntil = 159
	chromiumCiphers  = "8daaf6152771"
	chromiumWindow   = "15663105"
)

// CheckTLSClient reports whether the TLS client behind ja4 is not the desktop Chrome or Edge that ua
// names. Usually something between the browser and the server decrypts the connection, such as
// antivirus software or a company proxy, or another program claims to be a browser. A company policy
// that removes cipher suites from the browser looks the same. h2 is the
// optional HTTP/2 fingerprint "SETTINGS|WINDOW_UPDATE|PRIORITY|pseudo-header order". Releases newer
// than the known ones may have new cipher suites, so for them h2 has to differ as well.
//
// It skips phones, where apps send a browser's User-Agent through their own network stack, and
// HTTP/3, which has cipher suites of its own, and Yandex Browser, which can add GOST ones.
func CheckTLSClient(ua UATraits, ja4, h2 string) (mismatch bool, reason string) {
	switch ua.BrowserFamily {
	case "chrome", "headlesschrome", "edge":
	default:
		return false, ""
	}
	if ua.IsMobile || ua.OSiOS || ua.OSAndroid || ua.IsGoodBot || ua.BrowserMajor < chromiumTLSSince {
		return false, ""
	}
	var buf [384]byte
	if lu := lowerASCII(buf[:0], ua.Raw); isDualCoreShellUALower(lu) || strings.Contains(lu, "yabrowser") {
		return false, ""
	}
	parts := strings.Split(strings.ToLower(strings.TrimSpace(ja4)), "_")
	if len(parts) != 3 || len(parts[0]) != 10 || parts[0][0] != 't' ||
		!isJA4Hash(parts[1]) || !isJA4Hash(parts[2]) || parts[1] == chromiumCiphers {
		return false, ""
	}
	if ua.BrowserMajor > chromiumTLSUntil {
		fields := strings.Split(strings.TrimSpace(h2), "|")
		if len(fields) != 4 || fields[1] == chromiumWindow {
			return false, ""
		}
		if _, err := strconv.ParseUint(fields[1], 10, 32); err != nil {
			return false, ""
		}
	}
	return true, "cipher_suites_not_chromium"
}

func isJA4Hash(s string) bool {
	return len(s) == 12 && strings.Trim(s, "0123456789abcdef") == ""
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
	case equalFoldASCII(platform, "ios"):
		return !ua.OSiOS && (ua.OSWindows || ua.OSMacOS || ua.OSLinux || ua.OSAndroid)
	case equalFoldASCII(platform, "chrome os"), equalFoldASCII(platform, "chromium os"):
		// ChromeOS User-Agents ("X11; CrOS x86_64 14541.0.0") also set OSLinux.
		return ua.OSWindows || ua.OSMacOS || ua.OSAndroid || ua.OSiOS ||
			(ua.OSLinux && !rawUAContainsLower(ua, "cros "))
	case equalFoldASCII(platform, "android"):
		// Android browsers showing the desktop site can send a Linux User-Agent with this hint.
		return !ua.OSAndroid && (ua.OSWindows || ua.OSMacOS || ua.OSiOS)
	default:
		return false
	}
}

// mobileContradictsUATraits skips Linux and Android User-Agents: an Android app can replace the
// User-Agent with a desktop or phone one while its WebView keeps sending the device's own hint.
func mobileContradictsUATraits(mobile string, ua UATraits) bool {
	switch mobile {
	case "?1":
		return !ua.IsMobile && (ua.OSWindows || ua.OSMacOS)
	case "?0":
		return rawUAContainsLower(ua, "iphone")
	default:
		return false
	}
}

// rawUAContainsLower matches lowercase token in the raw User-Agent, ignoring ASCII case like ParseUA.
func rawUAContainsLower(ua UATraits, token string) bool {
	var buf [384]byte
	return strings.Contains(lowerASCII(buf[:0], ua.Raw), token)
}

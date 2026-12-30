package collect

import (
	"net/http"
	"regexp"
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
	hasAnyCH := strings.TrimSpace(h.SecCHUA) != "" ||
		strings.TrimSpace(h.SecCHUAPlatform) != "" ||
		strings.TrimSpace(h.SecCHUAMobile) != ""
	if hasAnyCH && ua.Raw != "" {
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

	if secCHUA := strings.TrimSpace(h.SecCHUA); secCHUA != "" && (ua.BrowserChrome || ua.BrowserEdge) && !ua.IsGoodBot && !ua.OSAndroid {
		var buf [384]byte
		lu := lowerASCII(buf[:0], ua.Raw)
		if !isDualCoreShellUALower(lu) {
			if mismatchReason := checkSecCHUABrandAndVersion(secCHUA, ua, lu); mismatchReason != "" {
				return true, mismatchReason
			}
		}
	}

	fetchMode := strings.TrimSpace(h.SecFetchMode)
	if fetchMode != "" && !isValidSecFetchMode(fetchMode) {
		return true, "invalid_sec_fetch_mode"
	}

	if equalFoldASCII(fetchMode, "navigate") &&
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
		fetchMode != "" ||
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
	chromiumWindow   = 15663105
)

// ja4OverTCP captures the cipher suite hash.
var ja4OverTCP = regexp.MustCompile(`^t[0-9]{2}[di][0-9]{4}[0-9a-z]{2}_([0-9a-f]{12})_[0-9a-f]{12}$`)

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
	parts := ja4OverTCP.FindStringSubmatch(strings.ToLower(strings.TrimSpace(ja4)))
	if parts == nil || parts[1] == chromiumCiphers {
		return false, ""
	}
	if ua.BrowserMajor > chromiumTLSUntil {
		fields := strings.Split(strings.TrimSpace(h2), "|")
		if len(fields) != 4 {
			return false, ""
		}
		if window, err := strconv.ParseUint(fields[1], 10, 31); err != nil || window == chromiumWindow {
			return false, ""
		}
	}
	return true, "cipher_suites_not_chromium"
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

func isValidSecFetchMode(mode string) bool {
	return equalFoldASCII(mode, "cors") ||
		equalFoldASCII(mode, "navigate") ||
		equalFoldASCII(mode, "no-cors") ||
		equalFoldASCII(mode, "same-origin") ||
		equalFoldASCII(mode, "websocket") ||
		equalFoldASCII(mode, "nested-navigate")
}

// checkSecCHUABrandAndVersion detects Chromium brand and major-version contradictions between
// Sec-CH-UA and User-Agent (e.g. scripts bumping the UA Chrome version while leaving a stale
// hardcoded Sec-CH-UA header, or pairing an Edge UA with a Google Chrome Client Hint).
// Chromium/Google Chrome brands are compared against the UA's Chrome/Chromium major version and
// Microsoft Edge against Edg/EdgA/EdgIOS, so Chromium forks with their own version numbering
// (such as Opera's OPR/117 on Chromium 132) are not misclassified. Android WebView is skipped
// because host apps frequently override User-Agent with setUserAgentString while WebView keeps
// sending its real Client Hints.
func checkSecCHUABrandAndVersion(secCHUA string, ua UATraits, uaLower string) string {
	var chromeMajor, edgeMajor int
	for _, m := range []string{"chrome/", "chromium/", "crios/"} {
		if v, ok := extractMajorVerLower(uaLower, m); ok {
			chromeMajor = v
			break
		}
	}
	for _, m := range []string{"edg/", "edga/", "edgios/"} {
		if v, ok := extractMajorVerLower(uaLower, m); ok {
			edgeMajor = v
			break
		}
	}

	var (
		hasGoogleChrome bool
		hasEdgeBrand    bool
		chromeVersions  [4]int
		chromeCount     int
		edgeVersions    [4]int
		edgeCount       int
	)
	for entry := range strings.SplitSeq(secCHUA, ",") {
		brandPart, verPart, hasSemi := strings.Cut(entry, ";")
		brand := strings.Trim(strings.TrimSpace(brandPart), `"'`)
		if brand == "" {
			continue
		}
		if equalFoldASCII(brand, "Android WebView") {
			return ""
		}
		isGoogleChrome := equalFoldASCII(brand, "Google Chrome")
		isEdge := equalFoldASCII(brand, "Microsoft Edge")
		isChromium := equalFoldASCII(brand, "Chromium")
		if isGoogleChrome {
			hasGoogleChrome = true
		}
		if isEdge {
			hasEdgeBrand = true
		}
		if !hasSemi || (!isGoogleChrome && !isEdge && !isChromium) {
			continue
		}
		v, ok := parseSecCHUAVersion(verPart)
		if !ok || v <= 0 {
			continue
		}
		if isEdge {
			if edgeCount < len(edgeVersions) {
				edgeVersions[edgeCount] = v
				edgeCount++
			}
		} else if chromeCount < len(chromeVersions) {
			chromeVersions[chromeCount] = v
			chromeCount++
		}
	}

	if ua.BrowserEdge && hasGoogleChrome && !hasEdgeBrand {
		return "sec_ch_ua_brand_mismatch"
	}
	if ua.BrowserChrome && !ua.BrowserEdge && hasEdgeBrand && !hasGoogleChrome {
		return "sec_ch_ua_brand_mismatch"
	}
	if chromeMajor >= 90 && chromeCount > 0 {
		if !anyMajorWithin(chromeVersions[:chromeCount], chromeMajor, 2) {
			return "sec_ch_ua_version_mismatch"
		}
	}
	if edgeMajor >= 90 && edgeCount > 0 {
		if !anyMajorWithin(edgeVersions[:edgeCount], edgeMajor, 2) {
			return "sec_ch_ua_version_mismatch"
		}
	}
	return ""
}

func anyMajorWithin(versions []int, target, tol int) bool {
	for _, v := range versions {
		diff := v - target
		if diff < 0 {
			diff = -diff
		}
		if diff <= tol {
			return true
		}
	}
	return false
}

func parseSecCHUAVersion(params string) (int, bool) {
	for param := range strings.SplitSeq(params, ";") {
		k, v, ok := strings.Cut(param, "=")
		if !ok || !equalFoldASCII(strings.TrimSpace(k), "v") {
			continue
		}
		v = strings.Trim(strings.TrimSpace(v), `"'`)
		if dot := strings.IndexByte(v, '.'); dot >= 0 {
			v = v[:dot]
		}
		if v == "" {
			return 0, false
		}
		n, err := strconv.Atoi(v)
		if err != nil || n <= 0 {
			return 0, false
		}
		return n, true
	}
	return 0, false
}

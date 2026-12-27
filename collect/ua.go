package collect

import (
	"strconv"
	"strings"
	"unsafe"
)

// UATraits holds normalized browser, OS, and client-class traits parsed from a User-Agent string.
type UATraits struct {
	Raw           string `json:"raw,omitempty"`
	BrowserFamily string `json:"browser_family,omitempty"`
	BrowserMajor  int    `json:"browser_major,omitempty"`
	OSFamily      string `json:"os_family,omitempty"`
	OSMajor       string `json:"os_major,omitempty"`
	Mobile        int8   `json:"mobile,omitempty"` // 0 = unknown, 1 = desktop, 2 = mobile

	IsScanner      bool    `json:"is_scanner,omitempty"`
	IsGoodBot      bool    `json:"is_good_bot,omitempty"`
	IsHeadless     bool    `json:"is_headless,omitempty"`
	ScriptLibScore float32 `json:"script_lib_score,omitempty"`
	// NativeApp marks a native mobile app HTTP stack (OkHttp, CFNetwork, Alamofire, Dart).
	// Such clients count as mobile rather than as scripting libraries.
	NativeApp bool `json:"native_app,omitempty"`

	BrowserChrome  bool `json:"browser_chrome,omitempty"`
	BrowserFirefox bool `json:"browser_firefox,omitempty"`
	BrowserSafari  bool `json:"browser_safari,omitempty"`
	BrowserEdge    bool `json:"browser_edge,omitempty"`
	BrowserWebView bool `json:"browser_webview,omitempty"`

	OSWindows bool `json:"os_windows,omitempty"`
	OSMacOS   bool `json:"os_macos,omitempty"`
	OSLinux   bool `json:"os_linux,omitempty"`
	OSAndroid bool `json:"os_android,omitempty"`
	OSiOS     bool `json:"os_ios,omitempty"`
	IsMobile  bool `json:"is_mobile,omitempty"`
}

// ParseUA extracts normalized client family, OS, and bot/browser flags from ua.
func ParseUA(ua string) UATraits {
	t := ParseUAFlags(ua)
	if t.Raw == "" {
		return t
	}
	fullLower := strings.ToLower(t.Raw)
	t.BrowserFamily, t.BrowserMajor = parseBrowserFamilyVersion(fullLower)
	t.OSFamily, t.OSMajor, t.Mobile = parseOSFamily(fullLower)
	return t
}

// ParseUAFlags extracts the bot, browser, and OS flags of ua without family/version parsing.
// It performs no heap allocations for User-Agents of up to 384 bytes and one for longer ones, so
// hot paths such as vector extraction can call it per request.
func ParseUAFlags(ua string) UATraits {
	ua = strings.TrimSpace(ua)
	if ua == "" {
		return UATraits{}
	}

	var buf [384]byte
	lu := lowerASCII(buf[:0], ua)

	var t UATraits
	t.Raw = ua

	t.IsScanner = isScannerUALower(lu)
	t.IsHeadless = isHeadlessUALower(lu)
	t.IsGoodBot = !t.IsScanner && !t.IsHeadless && isGoodBotUALower(lu)
	programmatic := !t.IsScanner && !t.IsGoodBot && !t.IsHeadless
	t.NativeApp = programmatic && isNativeAppUALower(lu)
	switch {
	case !programmatic || t.NativeApp:
	case isScriptLibUALower(lu):
		t.ScriptLibScore = 1.0
	case isBareNonBrowserUALower(lu):
		t.ScriptLibScore = 0.65
	}

	t.BrowserEdge = isEdgeUALower(lu)
	t.BrowserFirefox = isFirefoxUALower(lu)
	t.BrowserChrome = !t.BrowserEdge && !t.IsHeadless && isChromeUALower(lu)
	t.BrowserSafari = !t.BrowserEdge && !t.BrowserFirefox && !t.BrowserChrome && !t.IsHeadless && isSafariUALower(lu)

	t.OSAndroid = strings.Contains(lu, "android")
	t.OSiOS = strings.Contains(lu, "iphone") || strings.Contains(lu, "ipad") || strings.Contains(lu, "ipod")
	t.OSWindows = strings.Contains(lu, "windows")
	t.OSMacOS = !t.OSiOS && (strings.Contains(lu, "macintosh") || strings.Contains(lu, "mac os x"))
	t.OSLinux = !t.OSAndroid && (strings.Contains(lu, "linux") || strings.Contains(lu, "x11;") ||
		strings.Contains(lu, "freebsd") || strings.Contains(lu, "openbsd") || strings.Contains(lu, "sunos"))

	// Desktop builds of WeChat, WeCom, DingTalk and Feishu embed Chromium with the same app
	// markers as their phone builds; only handheld in-app browsers count as WebViews.
	handheld := t.OSAndroid || t.OSiOS || isHarmonyHandheldUALower(lu)
	t.BrowserWebView = handheld && isWebViewUALower(lu)
	t.IsMobile = handheld || t.NativeApp || strings.Contains(lu, "mobile")
	return t
}

// lowerASCII returns s in ASCII lowercase, stored in buf if it fits. The result is valid only
// as long as buf is not modified.
func lowerASCII(buf []byte, s string) string {
	buf = append(buf[:0], s...)
	for i, c := range buf {
		if c >= 'A' && c <= 'Z' {
			buf[i] = c + ('a' - 'A')
		}
	}
	return unsafe.String(unsafe.SliceData(buf), len(buf))
}

func parseBrowserFamilyVersion(uaLower string) (string, int) {
	switch {
	case strings.Contains(uaLower, "windowspowershell/"):
		v, _ := extractMajorVerLower(uaLower, "windowspowershell/")
		return "windowspowershell", v
	case strings.Contains(uaLower, "powershell/"):
		v, _ := extractMajorVerLower(uaLower, "powershell/")
		return "powershell", v
	case strings.Contains(uaLower, "curl/"):
		v, _ := extractMajorVerLower(uaLower, "curl/")
		return "curl", v
	case strings.Contains(uaLower, "python-requests/"):
		v, _ := extractMajorVerLower(uaLower, "python-requests/")
		return "python-requests", v
	case strings.Contains(uaLower, "python-urllib"):
		return "python-urllib", 0
	case strings.Contains(uaLower, "go-http-client/"):
		v, _ := extractMajorVerLower(uaLower, "go-http-client/")
		return "go-http", v
	case strings.Contains(uaLower, "okhttp/"):
		v, _ := extractMajorVerLower(uaLower, "okhttp/")
		return "okhttp", v
	case strings.Contains(uaLower, "axios/"):
		v, _ := extractMajorVerLower(uaLower, "axios/")
		return "axios", v
	case strings.Contains(uaLower, "baiduspider"):
		return "baiduspider", 0
	case strings.Contains(uaLower, "googlebot") || strings.Contains(uaLower, "googleother"):
		return "googlebot", 0
	case strings.Contains(uaLower, "bingbot"):
		return "bingbot", 0
	case strings.Contains(uaLower, "headlesschrome/"):
		v, _ := extractMajorVerLower(uaLower, "headlesschrome/")
		return "headlesschrome", v
	case strings.Contains(uaLower, "edg/") || strings.Contains(uaLower, "edga/") || strings.Contains(uaLower, "edgios/"):
		for _, m := range []string{"edg/", "edga/", "edgios/"} {
			if v, ok := extractMajorVerLower(uaLower, m); ok {
				return "edge", v
			}
		}
		return "edge", 0
	case strings.Contains(uaLower, "opr/"):
		v, _ := extractMajorVerLower(uaLower, "opr/")
		return "opera", v
	case strings.Contains(uaLower, "micromessenger/"):
		v, _ := extractMajorVerLower(uaLower, "micromessenger/")
		return "wechat", v
	case strings.Contains(uaLower, "firefox/"):
		v, _ := extractMajorVerLower(uaLower, "firefox/")
		return "firefox", v
	case strings.Contains(uaLower, "fxios/"):
		v, _ := extractMajorVerLower(uaLower, "fxios/")
		return "firefox", v
	case strings.Contains(uaLower, "crios/"):
		v, _ := extractMajorVerLower(uaLower, "crios/")
		return "chrome", v
	case strings.Contains(uaLower, "chrome/"):
		v, _ := extractMajorVerLower(uaLower, "chrome/")
		return "chrome", v
	case strings.Contains(uaLower, "safari/"):
		v, _ := extractMajorVerLower(uaLower, "version/")
		return "safari", v
	}
	if tok := leadingProductToken(uaLower); tok != "" && tok != "mozilla" {
		v, _ := extractMajorVerLower(uaLower, tok+"/")
		return tok, v
	}
	return "", 0
}

func leadingProductToken(uaLower string) string {
	end := 0
	for end < len(uaLower) {
		c := uaLower[end]
		if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_' {
			end++
		} else {
			break
		}
	}
	if end < 2 || end > 32 {
		return ""
	}
	return uaLower[:end]
}

func parseOSFamily(uaLower string) (family, major string, mobile int8) {
	switch {
	case strings.Contains(uaLower, "android"):
		if v, ok := extractMajorVerLower(uaLower, "android "); ok && v > 0 {
			return "android", strconv.Itoa(v), 2
		}
		return "android", "", 2
	case strings.Contains(uaLower, "iphone") || strings.Contains(uaLower, "ipad") || strings.Contains(uaLower, "cpu os "):
		if v, ok := extractMajorVerLower(uaLower, "iphone os "); ok && v > 0 {
			return "ios", strconv.Itoa(v), 2
		}
		if v, ok := extractMajorVerLower(uaLower, "cpu os "); ok && v > 0 {
			return "ios", strconv.Itoa(v), 2
		}
		return "ios", "", 2
	case strings.Contains(uaLower, "windows nt "):
		if v, ok := extractMajorVerLower(uaLower, "windows nt "); ok && v > 0 {
			return "windows", strconv.Itoa(v), 1
		}
		return "windows", "", 1
	case strings.Contains(uaLower, "windows"):
		return "windows", "", 1
	case strings.Contains(uaLower, "mac os x") || strings.Contains(uaLower, "macintosh"):
		return "macos", "", 1
	case strings.Contains(uaLower, "cros "):
		return "chromeos", "", 1
	case strings.Contains(uaLower, "linux") || strings.Contains(uaLower, "x11"):
		return "linux", "", 1
	}
	return "", "", 0
}

func extractMajorVerLower(s, marker string) (int, bool) {
	idx := strings.Index(s, marker)
	if idx < 0 {
		return 0, false
	}
	rest := s[idx+len(marker):]
	val, digits := 0, 0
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

func isScannerUALower(lu string) bool {
	return strings.Contains(lu, "sqlmap") ||
		strings.Contains(lu, "nikto") ||
		strings.Contains(lu, "nuclei") ||
		strings.Contains(lu, "nmap") ||
		strings.Contains(lu, "masscan") ||
		strings.Contains(lu, "zgrab") ||
		strings.Contains(lu, "zmap") ||
		strings.Contains(lu, "acunetix") ||
		strings.Contains(lu, "awvs") ||
		strings.Contains(lu, "nessus") ||
		strings.Contains(lu, "openvas") ||
		strings.Contains(lu, "arachni") ||
		strings.Contains(lu, "w3af") ||
		strings.Contains(lu, "qualys") ||
		strings.Contains(lu, "appscan") ||
		strings.Contains(lu, "netsparker") ||
		strings.Contains(lu, "invicti") ||
		strings.Contains(lu, "zaproxy") ||
		strings.Contains(lu, "gobuster") ||
		strings.Contains(lu, "dirbuster") ||
		strings.Contains(lu, "dirb/") ||
		strings.Contains(lu, "feroxbuster") ||
		strings.Contains(lu, "ffuf") ||
		strings.Contains(lu, "wpscan") ||
		strings.Contains(lu, "wfuzz") ||
		strings.Contains(lu, "burp") ||
		strings.Contains(lu, "xray") ||
		strings.Contains(lu, "hydra") ||
		strings.Contains(lu, "metasploit") ||
		strings.Contains(lu, "censys") ||
		strings.Contains(lu, "shodan") ||
		strings.Contains(lu, "subfinder") ||
		strings.Contains(lu, "skipfish") ||
		strings.Contains(lu, "havij") ||
		strings.Contains(lu, "vega/") ||
		strings.Contains(lu, "paros") ||
		strings.Contains(lu, "webinspect") ||
		strings.Contains(lu, "pangolin") ||
		strings.Contains(lu, "l9explore") ||
		strings.Contains(lu, "leakix") ||
		strings.Contains(lu, "onyphe") ||
		strings.Contains(lu, "binaryedge") ||
		strings.Contains(lu, "banner detection") ||
		strings.Contains(lu, "link resolver") ||
		strings.Contains(lu, "pentest") ||
		strings.Contains(lu, "exploit") ||
		strings.Contains(lu, "fuzzer")
}

func isGoodBotUALower(lu string) bool {
	return strings.Contains(lu, "googlebot") ||
		strings.Contains(lu, "googleother") ||
		strings.Contains(lu, "bingbot") ||
		strings.Contains(lu, "baiduspider") ||
		strings.Contains(lu, "yandexbot") ||
		strings.Contains(lu, "duckduckbot") ||
		strings.Contains(lu, "applebot") ||
		strings.Contains(lu, "slurp") ||
		strings.Contains(lu, "facebookexternalhit") ||
		strings.Contains(lu, "twitterbot") ||
		strings.Contains(lu, "linkedinbot") ||
		strings.Contains(lu, "slackbot") ||
		strings.Contains(lu, "discordbot") ||
		strings.Contains(lu, "telegrambot") ||
		strings.Contains(lu, "uptimerobot") ||
		strings.Contains(lu, "pingdom") ||
		strings.Contains(lu, "datadog") ||
		strings.Contains(lu, "spider") ||
		strings.Contains(lu, "crawler") ||
		strings.Contains(lu, "archiver") ||
		hasBotNameLower(lu) ||
		strings.Contains(lu, "validator") ||
		strings.Contains(lu, "fetcher") ||
		strings.Contains(lu, "lighthouse") ||
		strings.Contains(lu, "rss") ||
		strings.Contains(lu, "indexer") ||
		strings.Contains(lu, "transcoder") ||
		strings.Contains(lu, "site audit") ||
		strings.Contains(lu, "probe") ||
		strings.Contains(lu, "-google")
}

// hasBotNameLower reports whether a name in lu ends in "bot" ("GPTBot/1.0", "examplebot").
// CUBOT is a phone brand that appears as the device model of ordinary Android browsers.
func hasBotNameLower(lu string) bool {
	end := 0
	for {
		i := strings.Index(lu[end:], "bot")
		if i < 0 {
			return false
		}
		start := end + i
		end = start + len("bot")
		if (end == len(lu) || strings.IndexByte("/;) ", lu[end]) >= 0) && !isCubotPrefixLower(lu[:start]) {
			return true
		}
	}
}

func isCubotPrefixLower(before string) bool {
	rest, ok := strings.CutSuffix(before, "cu")
	return ok && (rest == "" || rest[len(rest)-1] < 'a' || rest[len(rest)-1] > 'z')
}

func isHeadlessUALower(lu string) bool {
	return strings.Contains(lu, "headlesschrome") ||
		strings.Contains(lu, "phantomjs") ||
		strings.Contains(lu, "puppeteer") ||
		strings.Contains(lu, "playwright") ||
		strings.Contains(lu, "selenium") ||
		strings.Contains(lu, "webdriver") ||
		strings.Contains(lu, "cypress") ||
		strings.Contains(lu, "chromedriver") ||
		strings.Contains(lu, "geckodriver")
}

func isScriptLibUALower(lu string) bool {
	return strings.Contains(lu, "curl/") ||
		strings.Contains(lu, "libcurl") ||
		strings.Contains(lu, "wget/") ||
		strings.Contains(lu, "go-http-client") ||
		strings.Contains(lu, "python-requests") ||
		strings.Contains(lu, "python-urllib") ||
		strings.Contains(lu, "python/") ||
		strings.Contains(lu, "aiohttp") ||
		strings.Contains(lu, "httpx/") ||
		strings.Contains(lu, "axios/") ||
		strings.Contains(lu, "node-fetch") ||
		strings.Contains(lu, "undici") ||
		strings.Contains(lu, "java/") ||
		strings.Contains(lu, "java1.") ||
		strings.Contains(lu, "httpclient") ||
		strings.Contains(lu, "http-client") ||
		strings.Contains(lu, "http_client") ||
		strings.Contains(lu, "libwww-perl") ||
		strings.Contains(lu, "lwp-") ||
		strings.Contains(lu, "scrapy") ||
		strings.Contains(lu, "guzzle") ||
		strings.Contains(lu, "faraday") ||
		strings.Contains(lu, "reqwest") ||
		strings.Contains(lu, "resty") ||
		strings.Contains(lu, "got/") ||
		strings.Contains(lu, "php/") ||
		strings.Contains(lu, "ruby") ||
		strings.Contains(lu, "winhttp") ||
		strings.Contains(lu, "postmanruntime") ||
		strings.Contains(lu, "httpie") ||
		strings.Contains(lu, "buildkit/") ||
		strings.Contains(lu, "docker/") ||
		strings.Contains(lu, "git/") ||
		strings.Contains(lu, "urllib")
}

func isBareNonBrowserUALower(lu string) bool {
	if lu == "" {
		return false
	}
	if strings.Contains(lu, "mozilla/") ||
		strings.Contains(lu, "opera/") ||
		strings.Contains(lu, "applewebkit") ||
		strings.Contains(lu, "gecko/") ||
		strings.Contains(lu, "presto/") ||
		strings.Contains(lu, "trident/") ||
		strings.Contains(lu, "msie ") ||
		strings.Contains(lu, "chrome/") ||
		strings.Contains(lu, "firefox/") ||
		strings.Contains(lu, "safari/") ||
		strings.Contains(lu, "android") ||
		strings.Contains(lu, "iphone") ||
		strings.Contains(lu, "ipad") ||
		strings.Contains(lu, "dalvik/") ||
		strings.Contains(lu, "windows") ||
		strings.Contains(lu, "macintosh") ||
		strings.Contains(lu, "mac os x") ||
		strings.Contains(lu, "x11;") ||
		strings.Contains(lu, "amigaos") ||
		strings.Contains(lu, "beos") ||
		strings.Contains(lu, "os/2") ||
		strings.Contains(lu, "sunos") ||
		strings.Contains(lu, "freebsd") ||
		strings.Contains(lu, "lynx/") ||
		strings.Contains(lu, "links") ||
		strings.Contains(lu, "w3m/") ||
		strings.Contains(lu, "konqueror") {
		return false
	}
	return true
}

func isFirefoxUALower(lu string) bool {
	return strings.Contains(lu, "firefox/") || strings.Contains(lu, "fxios/")
}

func isEdgeUALower(lu string) bool {
	return strings.Contains(lu, "edg/") || strings.Contains(lu, "edge/") ||
		strings.Contains(lu, "edga/") || strings.Contains(lu, "edgios/")
}

func isChromeUALower(lu string) bool {
	if isEdgeUALower(lu) {
		return false
	}
	return strings.Contains(lu, "chrome/") || strings.Contains(lu, "chromium/") ||
		strings.Contains(lu, "crios/")
}

func isSafariUALower(lu string) bool {
	if !strings.Contains(lu, "safari/") {
		return false
	}
	if strings.Contains(lu, "chrome/") || strings.Contains(lu, "chromium/") ||
		strings.Contains(lu, "crios/") || strings.Contains(lu, "headlesschrome/") ||
		strings.Contains(lu, "edg/") || strings.Contains(lu, "edge/") ||
		strings.Contains(lu, "edga/") || strings.Contains(lu, "edgios/") ||
		strings.Contains(lu, "firefox/") || strings.Contains(lu, "fxios/") ||
		strings.Contains(lu, "opr/") || strings.Contains(lu, "opera/") ||
		strings.Contains(lu, "samsungbrowser/") || strings.Contains(lu, "ucbrowser/") {
		return false
	}
	return true
}

func isWebViewUALower(lu string) bool {
	return strings.Contains(lu, "; wv)") ||
		strings.Contains(lu, "webview") ||
		strings.Contains(lu, "micromessenger") ||
		strings.Contains(lu, "wxwork") ||
		strings.Contains(lu, "dingtalk") ||
		strings.Contains(lu, "lark/") ||
		strings.Contains(lu, "feishu") ||
		strings.Contains(lu, "alipayclient") ||
		strings.Contains(lu, " qq/") ||
		strings.Contains(lu, "aweme") ||
		strings.Contains(lu, "fban/") ||
		strings.Contains(lu, "fbav/") ||
		strings.Contains(lu, "instagram") ||
		strings.Contains(lu, "bytedancewebview")
}

// isHarmonyHandheldUALower matches HarmonyOS NEXT phones and tablets, whose ArkWeb User-Agent
// names neither Android nor iOS ("Mozilla/5.0 (Phone; OpenHarmony 5.0) ... ArkWeb/4.1.6.1 Mobile").
func isHarmonyHandheldUALower(lu string) bool {
	return strings.Contains(lu, "openharmony") &&
		(strings.Contains(lu, "(phone;") || strings.Contains(lu, "(tablet;"))
}

// isNativeAppUALower matches HTTP stacks that ship inside native mobile apps.
func isNativeAppUALower(lu string) bool {
	return strings.Contains(lu, "okhttp") ||
		strings.Contains(lu, "cfnetwork") ||
		strings.Contains(lu, "nsurlsession") ||
		strings.Contains(lu, "alamofire") ||
		strings.Contains(lu, "dart/") ||
		strings.Contains(lu, "dart:io")
}

// isDualCoreShellUALower matches Chinese dual-core browser shells. They freeze an old Chrome
// version in the User-Agent (e.g. "Chrome/49 ... MQQBrowser/5.8") while running a modern Chromium
// that sends Sec-Fetch-*, so their UA version says nothing about the engine.
func isDualCoreShellUALower(lu string) bool {
	return strings.Contains(lu, "qqbrowser") ||
		strings.Contains(lu, "metasr") ||
		strings.Contains(lu, "360se") ||
		strings.Contains(lu, "360ee") ||
		strings.Contains(lu, "lbbrowser") ||
		strings.Contains(lu, "2345explorer") ||
		strings.Contains(lu, "ucbrowser") ||
		strings.Contains(lu, "bidubrowser") ||
		strings.Contains(lu, "maxthon") ||
		strings.Contains(lu, "theworld")
}

func isLegacyPreSecFetchUALower(lu string) bool {
	if strings.Contains(lu, "windows 98") ||
		strings.Contains(lu, "windows 95") ||
		strings.Contains(lu, "windows ce") ||
		strings.Contains(lu, "windows nt 5.") ||
		strings.Contains(lu, "ppc mac os x") ||
		strings.Contains(lu, "mac os x 10_5") ||
		strings.Contains(lu, "mac os x 10_6") ||
		strings.Contains(lu, "mac os x 10_7") ||
		strings.Contains(lu, "mac os x 10_8") ||
		strings.Contains(lu, "presto/") ||
		strings.Contains(lu, "trident/") ||
		strings.Contains(lu, "msie ") {
		return true
	}
	if v, ok := extractMajorVerLower(lu, "chrome/"); ok && v > 0 && v < 76 {
		return true
	}
	if v, ok := extractMajorVerLower(lu, "firefox/"); ok && v > 0 && v < 90 {
		return true
	}
	if v, ok := extractMajorVerLower(lu, "iphone os "); ok && v > 0 && v < 15 {
		return true
	}
	if !strings.Contains(lu, "chrome/") && strings.Contains(lu, "safari/") {
		if v, ok := extractMajorVerLower(lu, "version/"); ok && v > 0 && v < 15 {
			return true
		}
	}
	return false
}

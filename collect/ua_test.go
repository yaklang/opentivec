package collect

import (
	"strings"
	"testing"
)

func TestParseUAFlagsClientClasses(t *testing.T) {
	const chromeWin = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"
	cases := []struct {
		name                             string
		ua                               string
		mobile, webview, native, bot, sc bool
		lib                              float32
	}{
		{name: "wecom desktop", ua: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/116.0.0.0 Safari/537.36 wxwork/4.1.20 MicroMessenger/7.0.1 Language/zh ColorScheme/Light"},
		{name: "wechat desktop", ua: "Mozilla/5.0 (Windows NT 10.0; WOW64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/81.0.4044.138 Safari/537.36 NetType/WIFI MicroMessenger/7.0.20.1781(0x6700143B) WindowsWechat(0x63090a13)"},
		{name: "feishu desktop", ua: chromeWin + " Lark/7.20.5 LarkLocale/zh_CN ChannelName/Feishu"},
		{name: "wechat android", ua: "Mozilla/5.0 (Linux; Android 13; V2227A Build/TP1A.220624.014; wv) AppleWebKit/537.36 (KHTML, like Gecko) Version/4.0 Chrome/116.0.0.0 Mobile Safari/537.36 MicroMessenger/8.0.47.2560", mobile: true, webview: true},
		{name: "dingtalk ios", ua: "Mozilla/5.0 (iPhone; CPU iPhone OS 17_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Mobile/15E148 AliApp(DingTalk/7.5.0) com.laiwang.DingTalk/31000000", mobile: true, webview: true},
		{name: "douyin ios", ua: "Mozilla/5.0 (iPhone; CPU iPhone OS 17_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Mobile/15E148 aweme_28.0.0 JsSdk/2.0", mobile: true, webview: true},
		{name: "harmony tablet", ua: "Mozilla/5.0 (Tablet; OpenHarmony 5.0) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/114.0.0.0 Safari/537.36 ArkWeb/4.1.6.1", mobile: true},
		{name: "harmony wechat", ua: "Mozilla/5.0 (Phone; OpenHarmony 5.0) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/114.0.0.0 Safari/537.36 ArkWeb/4.1.6.1 Mobile MicroMessenger/8.0.1.47", mobile: true, webview: true},
		{name: "okhttp", ua: "okhttp/4.12.0", mobile: true, native: true},
		{name: "cfnetwork", ua: "MyApp/3.2.1 CFNetwork/1474 Darwin/23.0.0", mobile: true, native: true},
		{name: "flutter", ua: "Dart/3.2 (dart:io)", mobile: true, native: true},
		{name: "curl", ua: "curl/8.7.1", lib: 1},
		{name: "java", ua: "Apache-HttpClient/4.5.13 (Java/1.8.0_292)", lib: 1},
		{name: "googlebot", ua: "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)", bot: true},
		{name: "adsbot", ua: "AdsBot-Google (+http://www.google.com/adsbot.html)", bot: true},
		{name: "crawler token ending in bot", ua: "Mozilla/5.0 (compatible; GPTBot/1.0)", bot: true},
		{name: "crawler token ending in cubot", ua: "Mozilla/5.0 (compatible; DocuBot/1.0)", bot: true},
		{name: "crawler token with bot before cubot", ua: "Mozilla/5.0 (compatible; BotcuBot/1.0)", bot: true},
		{name: "bare bot name", ua: "examplebot", bot: true},
		{name: "cubot phone", ua: "Mozilla/5.0 (Linux; Android 11; CUBOT X30) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Mobile Safari/537.36", mobile: true},
		{name: "cubot phone without model", ua: "Mozilla/5.0 (Linux; Android 11; CUBOT) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Mobile Safari/537.36", mobile: true},
		{name: "crawler on a cubot phone", ua: "Mozilla/5.0 (Linux; Android 11; CUBOT X30) Chrome/120.0.0.0 Mobile Safari/537.36 (compatible; GPTBot/1.0)", mobile: true, bot: true},
		{name: "link preview word is not a bot", ua: chromeWin + " LinkPreview"},
		{name: "monitor word is not a bot", ua: chromeWin + " PerfMonitor/1.0"},
		{name: "url in UA is not a bot", ua: chromeWin + " MyApp (+https://example.com)"},
		{name: "security agent is not a scanner", ua: chromeWin + " SecurityAgent/2.1"},
		{name: "sqlmap", ua: "sqlmap/1.8.4#stable (https://sqlmap.org)", sc: true},
		{name: "acunetix", ua: chromeWin + " Acunetix-Aspect-Queries", sc: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := ParseUAFlags(tc.ua)
			if got.IsMobile != tc.mobile || got.BrowserWebView != tc.webview || got.NativeApp != tc.native ||
				got.IsGoodBot != tc.bot || got.IsScanner != tc.sc || got.ScriptLibScore != tc.lib {
				t.Fatalf("got mobile=%v webview=%v native=%v bot=%v scanner=%v lib=%.2f, want %v %v %v %v %v %.2f",
					got.IsMobile, got.BrowserWebView, got.NativeApp, got.IsGoodBot, got.IsScanner, got.ScriptLibScore,
					tc.mobile, tc.webview, tc.native, tc.bot, tc.sc, tc.lib)
			}
		})
	}
}

func TestParseUABrowserFamilyOnIOS(t *testing.T) {
	const prefix = "Mozilla/5.0 (iPhone; CPU iPhone OS 17_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) "
	cases := []struct {
		name, ua, family string
		major            int
	}{
		{"firefox", prefix + "FxiOS/124.0 Mobile/15E148 Safari/605.1.15", "firefox", 124},
		{"chrome", prefix + "CriOS/131.0.0.0 Mobile/15E148 Safari/604.1", "chrome", 131},
		{"edge", prefix + "Version/17.0 EdgiOS/131.0.0.0 Mobile/15E148 Safari/605.1.15", "edge", 131},
		{"safari", prefix + "Version/17.5 Mobile/15E148 Safari/604.1", "safari", 17},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := ParseUA(tc.ua)
			if got.BrowserFamily != tc.family || got.BrowserMajor != tc.major {
				t.Fatalf("got %q/%d, want %q/%d", got.BrowserFamily, got.BrowserMajor, tc.family, tc.major)
			}
		})
	}
}

func TestLongUserAgentIsFullyInspected(t *testing.T) {
	pad := "Mozilla/5.0 (" + strings.Repeat("x", 400) + ") "

	got := ParseUA(pad + "HeadlessChrome/120.0 Safari/537.36")
	if !got.IsHeadless || got.BrowserChrome || got.BrowserFamily != "headlesschrome" {
		t.Errorf("headless: got %+v", got)
	}
	if got := ParseUAFlags(pad + "sqlmap/1.8"); !got.IsScanner {
		t.Errorf("scanner: got %+v", got)
	}
	if _, reason := CheckHTTPMetaConsistency(HTTPMeta{SecCHUA: `"Chromium";v="131"`}, ParseUA(pad+"Firefox/133.0")); reason != "sec_ch_ua_for_non_chromium" {
		t.Errorf("client hints: reason %q", reason)
	}
	if _, reason := CheckHTTPMetaConsistency(HTTPMeta{SecFetchMode: "cors"}, ParseUA(pad+"Trident/7.0")); reason != "legacy_ua_with_sec_fetch" {
		t.Errorf("legacy browser: reason %q", reason)
	}
	if _, reason := CheckTLSMetaConsistency(ParseUA(pad+"Chrome/120.0"), "t10d1516h2_8daaf6152771_e5627efa2ab1"); reason != "legacy_tls_for_browser_ua" {
		t.Errorf("legacy TLS: reason %q", reason)
	}
}

func TestParseUAFlagsAllocations(t *testing.T) {
	for size, want := range map[int]float64{384: 0, 385: 1} {
		ua := strings.Repeat("X", size)
		if got := testing.AllocsPerRun(100, func() { ParseUAFlags(ua) }); got != want {
			t.Errorf("%d bytes: %v allocations, want %v", size, got, want)
		}
	}
}

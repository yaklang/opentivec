package opentivec

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestCheckHTTPHeaderConsistency(t *testing.T) {
	const (
		chromeWinUA  = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
		chromeMacUA  = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
		chromeLinUA  = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
		chromeAndrUA = "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Mobile Safari/537.36"
		chromeIOSUA  = "Mozilla/5.0 (iPhone; CPU iPhone OS 17_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) CriOS/131.0.0.0 Mobile/15E148 Safari/604.1"
		edgeIOSUA    = "Mozilla/5.0 (iPad; CPU OS 17_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 EdgiOS/131.0.0.0 Mobile/15E148 Safari/605.1.15"
		chromeCrOSUA = "Mozilla/5.0 (X11; CrOS x86_64 14541.0.0) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
		androidTabUA = "Mozilla/5.0 (Linux; Android 14; SM-X710) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
		ie11UA       = "Mozilla/5.0 (Windows NT 10.0; WOW64; Trident/7.0; rv:11.0) like Gecko"
		firefoxUA    = "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:133.0) Gecko/20100101 Firefox/133.0"
		safariUA     = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Safari/605.1.15"
	)

	cases := []struct {
		name       string
		headers    map[string]string
		wantMatch  bool
		wantReason string
	}{
		{
			name:      "missing headers produce no false positive",
			headers:   map[string]string{},
			wantMatch: false,
		},
		{
			name: "valid chrome windows headers",
			headers: map[string]string{
				"User-Agent":         chromeWinUA,
				"Sec-CH-UA":          `"Chromium";v="131", "Google Chrome";v="131"`,
				"Sec-CH-UA-Platform": `"Windows"`,
				"Sec-Fetch-Mode":     "navigate",
				"Sec-Fetch-Site":     "same-origin",
			},
			wantMatch: false,
		},
		{
			name: "valid firefox without sec-ch-ua",
			headers: map[string]string{
				"User-Agent":     firefoxUA,
				"Sec-Fetch-Mode": "navigate",
				"Sec-Fetch-Site": "none",
			},
			wantMatch: false,
		},
		{
			name: "valid safari without sec-ch-ua",
			headers: map[string]string{
				"User-Agent":     safariUA,
				"Sec-Fetch-Site": "cross-site",
			},
			wantMatch: false,
		},
		{
			name: "android on linux does not trigger linux platform mismatch",
			headers: map[string]string{
				"User-Agent":         chromeAndrUA,
				"Sec-CH-UA":          `"Chromium";v="131"`,
				"Sec-CH-UA-Platform": `"Linux"`,
			},
			wantMatch: false,
		},
		{
			name: "sec-ch-ua sent with firefox UA",
			headers: map[string]string{
				"User-Agent": firefoxUA,
				"Sec-CH-UA":  `"Chromium";v="131"`,
			},
			wantMatch:  true,
			wantReason: "sec_ch_ua_for_non_chromium",
		},
		{
			name: "sec-ch-ua sent with safari UA",
			headers: map[string]string{
				"User-Agent": safariUA,
				"Sec-CH-UA":  `"Chromium";v="131"`,
			},
			wantMatch:  true,
			wantReason: "sec_ch_ua_for_non_chromium",
		},
		{
			name: "platform windows contradicts linux UA",
			headers: map[string]string{
				"User-Agent":         chromeLinUA,
				"Sec-CH-UA-Platform": `"Windows"`,
			},
			wantMatch:  true,
			wantReason: "sec_ch_ua_platform_mismatch",
		},
		{
			name: "platform macos contradicts windows UA",
			headers: map[string]string{
				"User-Agent":         chromeWinUA,
				"Sec-CH-UA-Platform": `"macOS"`,
			},
			wantMatch:  true,
			wantReason: "sec_ch_ua_platform_mismatch",
		},
		{
			name: "platform linux contradicts macos UA",
			headers: map[string]string{
				"User-Agent":         chromeMacUA,
				"Sec-CH-UA-Platform": `"Linux"`,
			},
			wantMatch:  true,
			wantReason: "sec_ch_ua_platform_mismatch",
		},
		{
			name: "platform windows contradicts chrome ios UA",
			headers: map[string]string{
				"User-Agent":         chromeIOSUA,
				"Sec-CH-UA-Platform": `"Windows"`,
			},
			wantMatch:  true,
			wantReason: "sec_ch_ua_platform_mismatch",
		},
		{
			name: "platform macos contradicts chrome ios UA",
			headers: map[string]string{
				"User-Agent":         chromeIOSUA,
				"Sec-CH-UA-Platform": `"macOS"`,
			},
			wantMatch:  true,
			wantReason: "sec_ch_ua_platform_mismatch",
		},
		{
			name: "platform linux contradicts chrome ios UA",
			headers: map[string]string{
				"User-Agent":         chromeIOSUA,
				"Sec-CH-UA-Platform": `"Linux"`,
			},
			wantMatch:  true,
			wantReason: "sec_ch_ua_platform_mismatch",
		},
		{
			name: "platform android contradicts chrome ios UA",
			headers: map[string]string{
				"User-Agent":         chromeIOSUA,
				"Sec-CH-UA-Platform": `"Android"`,
			},
			wantMatch:  true,
			wantReason: "sec_ch_ua_platform_mismatch",
		},
		{
			name: "platform windows contradicts edge ios UA",
			headers: map[string]string{
				"User-Agent":         edgeIOSUA,
				"Sec-CH-UA-Platform": `"Windows"`,
			},
			wantMatch:  true,
			wantReason: "sec_ch_ua_platform_mismatch",
		},
		{
			name: "platform ios agrees with chrome ios UA",
			headers: map[string]string{
				"User-Agent":         chromeIOSUA,
				"Sec-CH-UA-Platform": `"iOS"`,
			},
			wantMatch: false,
		},
		{
			name: "platform ios contradicts windows UA",
			headers: map[string]string{
				"User-Agent":         chromeWinUA,
				"Sec-CH-UA-Platform": `"iOS"`,
			},
			wantMatch:  true,
			wantReason: "sec_ch_ua_platform_mismatch",
		},
		{
			name: "platform ios contradicts macos UA",
			headers: map[string]string{
				"User-Agent":         chromeMacUA,
				"Sec-CH-UA-Platform": `"iOS"`,
			},
			wantMatch:  true,
			wantReason: "sec_ch_ua_platform_mismatch",
		},
		{
			name: "platform ios contradicts linux UA",
			headers: map[string]string{
				"User-Agent":         chromeLinUA,
				"Sec-CH-UA-Platform": `"iOS"`,
			},
			wantMatch:  true,
			wantReason: "sec_ch_ua_platform_mismatch",
		},
		{
			name: "platform ios contradicts android UA",
			headers: map[string]string{
				"User-Agent":         chromeAndrUA,
				"Sec-CH-UA-Platform": `"iOS"`,
			},
			wantMatch:  true,
			wantReason: "sec_ch_ua_platform_mismatch",
		},
		{
			name: "platform chrome os contradicts windows UA",
			headers: map[string]string{
				"User-Agent":         chromeWinUA,
				"Sec-CH-UA-Platform": `"Chrome OS"`,
			},
			wantMatch:  true,
			wantReason: "sec_ch_ua_platform_mismatch",
		},
		{
			name: "platform chrome os contradicts macos UA",
			headers: map[string]string{
				"User-Agent":         chromeMacUA,
				"Sec-CH-UA-Platform": `"Chrome OS"`,
			},
			wantMatch:  true,
			wantReason: "sec_ch_ua_platform_mismatch",
		},
		{
			name: "platform chrome os contradicts linux UA",
			headers: map[string]string{
				"User-Agent":         chromeLinUA,
				"Sec-CH-UA-Platform": `"Chrome OS"`,
			},
			wantMatch:  true,
			wantReason: "sec_ch_ua_platform_mismatch",
		},
		{
			name: "platform chrome os contradicts android UA",
			headers: map[string]string{
				"User-Agent":         chromeAndrUA,
				"Sec-CH-UA-Platform": `"Chrome OS"`,
			},
			wantMatch:  true,
			wantReason: "sec_ch_ua_platform_mismatch",
		},
		{
			name: "platform chrome os contradicts chrome ios UA",
			headers: map[string]string{
				"User-Agent":         chromeIOSUA,
				"Sec-CH-UA-Platform": `"Chrome OS"`,
			},
			wantMatch:  true,
			wantReason: "sec_ch_ua_platform_mismatch",
		},
		{
			name: "platform chromium os contradicts windows UA",
			headers: map[string]string{
				"User-Agent":         chromeWinUA,
				"Sec-CH-UA-Platform": `"Chromium OS"`,
			},
			wantMatch:  true,
			wantReason: "sec_ch_ua_platform_mismatch",
		},
		{
			name: "platform chrome os agrees with chrome os UA",
			headers: map[string]string{
				"User-Agent":         chromeCrOSUA,
				"Sec-CH-UA-Platform": `"Chrome OS"`,
			},
			wantMatch: false,
		},
		{
			name: "platform chromium os agrees with chrome os UA",
			headers: map[string]string{
				"User-Agent":         chromeCrOSUA,
				"Sec-CH-UA-Platform": `"Chromium OS"`,
			},
			wantMatch: false,
		},
		{
			name: "platform android with the linux UA of an android desktop site is clean",
			headers: map[string]string{
				"User-Agent":         chromeLinUA,
				"Sec-CH-UA-Platform": `"Android"`,
			},
			wantMatch: false,
		},
		{
			name: "mobile hint contradicts windows UA",
			headers: map[string]string{
				"User-Agent":       chromeWinUA,
				"Sec-CH-UA-Mobile": `?1`,
			},
			wantMatch:  true,
			wantReason: "sec_ch_ua_mobile_mismatch",
		},
		{
			name: "mobile hint contradicts macos UA",
			headers: map[string]string{
				"User-Agent":       chromeMacUA,
				"Sec-CH-UA-Mobile": `?1`,
			},
			wantMatch:  true,
			wantReason: "sec_ch_ua_mobile_mismatch",
		},
		{
			name: "desktop hint contradicts iphone UA",
			headers: map[string]string{
				"User-Agent":       chromeIOSUA,
				"Sec-CH-UA-Mobile": `?0`,
			},
			wantMatch:  true,
			wantReason: "sec_ch_ua_mobile_mismatch",
		},
		{
			name: "platform chrome os agrees with a lowercase chrome os UA",
			headers: map[string]string{
				"User-Agent":         strings.ToLower(chromeCrOSUA),
				"Sec-CH-UA-Platform": `"Chrome OS"`,
			},
			wantMatch: false,
		},
		{
			name: "platform chrome os agrees with an uppercase chrome os UA",
			headers: map[string]string{
				"User-Agent":         strings.ToUpper(chromeCrOSUA),
				"Sec-CH-UA-Platform": `"Chrome OS"`,
			},
			wantMatch: false,
		},
		{
			name: "platform chrome os contradicts a lowercase linux UA",
			headers: map[string]string{
				"User-Agent":         strings.ToLower(chromeLinUA),
				"Sec-CH-UA-Platform": `"Chrome OS"`,
			},
			wantMatch:  true,
			wantReason: "sec_ch_ua_platform_mismatch",
		},
		{
			name: "desktop hint contradicts a lowercase iphone UA",
			headers: map[string]string{
				"User-Agent":       strings.ToLower(chromeIOSUA),
				"Sec-CH-UA-Mobile": `?0`,
			},
			wantMatch:  true,
			wantReason: "sec_ch_ua_mobile_mismatch",
		},
		{
			name: "desktop hint contradicts an uppercase iphone UA",
			headers: map[string]string{
				"User-Agent":       strings.ToUpper(chromeIOSUA),
				"Sec-CH-UA-Mobile": `?0`,
			},
			wantMatch:  true,
			wantReason: "sec_ch_ua_mobile_mismatch",
		},
		{
			name: "desktop hint agrees with windows UA",
			headers: map[string]string{
				"User-Agent":       chromeWinUA,
				"Sec-CH-UA-Mobile": `?0`,
			},
			wantMatch: false,
		},
		{
			name: "mobile hint agrees with android UA",
			headers: map[string]string{
				"User-Agent":       chromeAndrUA,
				"Sec-CH-UA-Mobile": `?1`,
			},
			wantMatch: false,
		},
		{
			name: "desktop hint on an android tablet is clean",
			headers: map[string]string{
				"User-Agent":       androidTabUA,
				"Sec-CH-UA-Mobile": `?0`,
			},
			wantMatch: false,
		},
		{
			name: "mobile hint with the linux UA of an android desktop site is clean",
			headers: map[string]string{
				"User-Agent":       chromeLinUA,
				"Sec-CH-UA-Mobile": `?1`,
			},
			wantMatch: false,
		},
		{
			name: "desktop hint with a phone UA set by an android tablet app is clean",
			headers: map[string]string{
				"User-Agent":       chromeAndrUA,
				"Sec-CH-UA-Mobile": `?0`,
			},
			wantMatch: false,
		},
		{
			name: "mobile hint without a chromium UA is ignored",
			headers: map[string]string{
				"User-Agent":       ie11UA,
				"Sec-CH-UA-Mobile": `?1`,
			},
			wantMatch: false,
		},
		{
			name: "IE 11 UA cannot send Sec-Fetch-User",
			headers: map[string]string{
				"User-Agent":     ie11UA,
				"Sec-Fetch-User": `?1`,
			},
			wantMatch:  true,
			wantReason: "legacy_ua_with_sec_fetch",
		},
		{
			name: "navigate mode paired with XMLHttpRequest",
			headers: map[string]string{
				"User-Agent":       chromeWinUA,
				"Sec-Fetch-Mode":   "navigate",
				"X-Requested-With": "XMLHttpRequest",
			},
			wantMatch:  true,
			wantReason: "navigate_with_xhr",
		},
		{
			name: "legacy Windows 98 / Opera Presto UA cannot send Sec-Fetch",
			headers: map[string]string{
				"User-Agent":     "Opera/9.35 (Macintosh; PPC Mac OS X 10_6_4; en-US) Presto/2.13.188 Version/10.00",
				"Sec-Fetch-Site": "none",
				"Sec-Fetch-Mode": "navigate",
			},
			wantMatch:  true,
			wantReason: "legacy_ua_with_sec_fetch",
		},
		{
			name: "legacy Chrome 39 UA cannot send Sec-Fetch",
			headers: map[string]string{
				"User-Agent":     "Mozilla/5.0 (Windows NT 6.1) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/39.0.884.0 Safari/537.36",
				"Sec-Fetch-Site": "none",
			},
			wantMatch:  true,
			wantReason: "legacy_ua_with_sec_fetch",
		},
		{
			name: "IE 11 UA cannot send Sec-Fetch",
			headers: map[string]string{
				"User-Agent":     "Mozilla/5.0 (Windows NT 10.0; WOW64; Trident/7.0; rv:11.0) like Gecko",
				"Sec-Fetch-Site": "none",
				"Sec-Fetch-Mode": "navigate",
			},
			wantMatch:  true,
			wantReason: "legacy_ua_with_sec_fetch",
		},
		{
			name: "IE 11 UA without Sec-Fetch is clean",
			headers: map[string]string{
				"User-Agent": "Mozilla/5.0 (Windows NT 10.0; WOW64; Trident/7.0; rv:11.0) like Gecko",
			},
			wantMatch: false,
		},
		{
			name: "dual-core shell with a Trident UA and Sec-Fetch is clean",
			headers: map[string]string{
				"User-Agent":     "Mozilla/5.0 (Windows NT 10.0; WOW64; Trident/7.0; SE 2.X MetaSr 1.0; rv:11.0) like Gecko",
				"Sec-Fetch-Site": "none",
			},
			wantMatch: false,
		},
		{
			name: "bare app UA android with desktop platform hint is clean",
			headers: map[string]string{
				"User-Agent":         "android",
				"Sec-CH-UA":          `"Chromium";v="120"`,
				"Sec-CH-UA-Platform": `"Windows"`,
			},
			wantMatch: false,
		},
		{
			name: "dual-core shell freezing Chrome 49 with Sec-Fetch is clean",
			headers: map[string]string{
				"User-Agent":     "Mozilla/5.0 (Linux; U; Android 10; zh-cn; PCT-AL10 Build/HUAWEIPCT-AL10) AppleWebKit/537.36 (KHTML, like Gecko) Version/4.0 Chrome/49.0.2623.87 Mobile Safari/537.36 MQQBrowser/5.8",
				"Sec-Fetch-Site": "none",
				"Sec-Fetch-Mode": "navigate",
			},
			wantMatch: false,
		},
		{
			name: "dual-core shell freezing Chrome 58 with Sec-Fetch is clean",
			headers: map[string]string{
				"User-Agent":     "Mozilla/5.0 (Windows NT 10.0; WOW64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/58.0.3029.81 Safari/537.36 SE 2.X MetaSr 1.0",
				"Sec-Fetch-Site": "none",
			},
			wantMatch: false,
		},
		{
			name: "modern Chrome 131 with Sec-Fetch is clean",
			headers: map[string]string{
				"User-Agent":     chromeWinUA,
				"Sec-Fetch-Site": "none",
				"Sec-Fetch-Mode": "navigate",
			},
			wantMatch: false,
		},
		{
			name: "invalid sec-fetch-site value",
			headers: map[string]string{
				"User-Agent":     chromeWinUA,
				"Sec-Fetch-Site": "bogus-site",
			},
			wantMatch:  true,
			wantReason: "invalid_sec_fetch_site",
		},
		{
			name: "sec-ch-ua-platform sent with firefox UA",
			headers: map[string]string{
				"User-Agent":         firefoxUA,
				"Sec-CH-UA-Platform": `"Windows"`,
			},
			wantMatch:  true,
			wantReason: "sec_ch_ua_for_non_chromium",
		},
		{
			name: "sec-ch-ua-mobile sent with safari UA",
			headers: map[string]string{
				"User-Agent":       safariUA,
				"Sec-CH-UA-Mobile": `?0`,
			},
			wantMatch:  true,
			wantReason: "sec_ch_ua_for_non_chromium",
		},
		{
			name: "sec-ch-ua major version contradicts chrome UA",
			headers: map[string]string{
				"User-Agent": chromeWinUA,
				"Sec-CH-UA":  `"Chromium";v="110", "Google Chrome";v="110", "Not=A?Brand";v="99"`,
			},
			wantMatch:  true,
			wantReason: "sec_ch_ua_version_mismatch",
		},
		{
			name: "sec-ch-ua minor drift within 2 major versions is allowed",
			headers: map[string]string{
				"User-Agent": chromeWinUA,
				"Sec-CH-UA":  `"Chromium";v="130", "Google Chrome";v="130", "Not=A?Brand";v="99"`,
			},
			wantMatch: false,
		},
		{
			name: "edge brand in sec-ch-ua contradicts plain chrome UA",
			headers: map[string]string{
				"User-Agent": chromeWinUA,
				"Sec-CH-UA":  `"Chromium";v="131", "Microsoft Edge";v="131"`,
			},
			wantMatch:  true,
			wantReason: "sec_ch_ua_brand_mismatch",
		},
		{
			name: "google chrome brand in sec-ch-ua contradicts edge UA",
			headers: map[string]string{
				"User-Agent": chromeWinUA + " Edg/131.0.0.0",
				"Sec-CH-UA":  `"Chromium";v="131", "Google Chrome";v="131"`,
			},
			wantMatch:  true,
			wantReason: "sec_ch_ua_brand_mismatch",
		},
		{
			name: "valid edge sec-ch-ua matches edge UA",
			headers: map[string]string{
				"User-Agent": chromeWinUA + " Edg/131.0.0.0",
				"Sec-CH-UA":  `"Chromium";v="131", "Microsoft Edge";v="131"`,
			},
			wantMatch: false,
		},
		{
			name: "valid desktop opera sec-ch-ua matches chromium major despite lower OPR version",
			headers: map[string]string{
				"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/132.0.0.0 Safari/537.36 OPR/117.0.0.0",
				"Sec-CH-UA":  `"Not A(Brand";v="8", "Chromium";v="132", "Opera";v="117"`,
			},
			wantMatch: false,
		},
		{
			name: "stale chromium version in opera sec-ch-ua is still caught",
			headers: map[string]string{
				"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/132.0.0.0 Safari/537.36 OPR/117.0.0.0",
				"Sec-CH-UA":  `"Not A(Brand";v="8", "Chromium";v="110", "Opera";v="96"`,
			},
			wantMatch:  true,
			wantReason: "sec_ch_ua_version_mismatch",
		},
		{
			name: "android app with fixed old chrome UA and newer webview client hints is allowed",
			headers: map[string]string{
				"User-Agent": "Mozilla/5.0 (Linux; Android 10; Pixel 4) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/95.0.0.0 Mobile Safari/537.36",
				"Sec-CH-UA":  `"Android WebView";v="140", "Chromium";v="140", "Not?A_Brand";v="24"`,
			},
			wantMatch: false,
		},
		{
			name: "android webview spoofing desktop UA keeps real webview client hints without false positive",
			headers: map[string]string{
				"User-Agent": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/95.0.0.0 Safari/537.36",
				"Sec-CH-UA":  `"Android WebView";v="140", "Chromium";v="140", "Not?A_Brand";v="24"`,
			},
			wantMatch: false,
		},
		{
			name: "invalid sec-fetch-mode value",
			headers: map[string]string{
				"User-Agent":     chromeWinUA,
				"Sec-Fetch-Mode": "script-fetch",
			},
			wantMatch:  true,
			wantReason: "invalid_sec_fetch_mode",
		},
	}

	if mismatch, reason := CheckHTTPHeaderConsistency(nil); mismatch || reason != "" {
		t.Fatalf("nil request: got (%v, %q), want (false, \"\")", mismatch, reason)
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "https://example.com/", nil)
			for k, v := range tc.headers {
				req.Header.Set(k, v)
			}
			gotMatch, gotReason := CheckHTTPHeaderConsistency(req)
			if gotMatch != tc.wantMatch || gotReason != tc.wantReason {
				t.Fatalf("got (%v, %q), want (%v, %q)", gotMatch, gotReason, tc.wantMatch, tc.wantReason)
			}
		})
	}
}

func TestCheckTLSConsistency(t *testing.T) {
	const (
		chromeUA  = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
		firefoxUA = "Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0"
		edgeUA    = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36 Edg/131.0.0.0"
		safariUA  = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Safari/605.1.15"
		curlUA    = "curl/8.5.0"
	)

	cases := []struct {
		name       string
		ua         string
		ja4        string
		wantMatch  bool
		wantReason string
	}{
		{
			name:      "empty ja4",
			ua:        chromeUA,
			ja4:       "",
			wantMatch: false,
		},
		{
			name:      "modern tls13 h2 with chrome",
			ua:        chromeUA,
			ja4:       "t13d1516h2_8daaf6152771_e5627efa2ab1",
			wantMatch: false,
		},
		{
			name:      "legacy tls with curl UA is not flagged",
			ua:        curlUA,
			ja4:       "t10d151600_8daaf6152771_e5627efa2ab1",
			wantMatch: false,
		},
		{
			name:       "tls 1.0 with chrome UA",
			ua:         chromeUA,
			ja4:        "t10d1516h2_8daaf6152771_e5627efa2ab1",
			wantMatch:  true,
			wantReason: "legacy_tls_for_browser_ua",
		},
		{
			name:       "tls 1.1 with firefox UA",
			ua:         firefoxUA,
			ja4:        "t11d1516h2_8daaf6152771_e5627efa2ab1",
			wantMatch:  true,
			wantReason: "legacy_tls_for_browser_ua",
		},
		{
			name:       "ssl 3.0 with safari UA",
			ua:         safariUA,
			ja4:        "s30d1516h1_8daaf6152771_e5627efa2ab1",
			wantMatch:  true,
			wantReason: "legacy_tls_for_browser_ua",
		},
		{
			name:       "missing ALPN with chrome UA",
			ua:         chromeUA,
			ja4:        "t13d151600_8daaf6152771_e5627efa2ab1",
			wantMatch:  true,
			wantReason: "missing_alpn_for_browser_ua",
		},
		{
			name:       "missing ALPN with edge UA",
			ua:         edgeUA,
			ja4:        "t13d151600_8daaf6152771_e5627efa2ab1",
			wantMatch:  true,
			wantReason: "missing_alpn_for_browser_ua",
		},
		{
			name:      "missing ALPN with safari UA does not trigger chrome/firefox/edge rule",
			ua:        safariUA,
			ja4:       "t13d151600_8daaf6152771_e5627efa2ab1",
			wantMatch: false,
		},
	}

	if mismatch, reason := CheckTLSConsistency(nil, "t10d151600_a_b"); mismatch || reason != "" {
		t.Fatalf("nil request: got (%v, %q), want (false, \"\")", mismatch, reason)
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "https://example.com/", nil)
			if tc.ua != "" {
				req.Header.Set("User-Agent", tc.ua)
			}
			gotMatch, gotReason := CheckTLSConsistency(req, tc.ja4)
			if gotMatch != tc.wantMatch || gotReason != tc.wantReason {
				t.Fatalf("got (%v, %q), want (%v, %q)", gotMatch, gotReason, tc.wantMatch, tc.wantReason)
			}
		})
	}
}

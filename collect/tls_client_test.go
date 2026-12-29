package collect

import (
	"fmt"
	"testing"
)

func TestCheckTLSClient(t *testing.T) {
	const (
		windows     = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/%d.0.0.0 Safari/537.36"
		chromeH2    = "1:65536;2:0;4:6291456;6:262144|15663105|0|m,a,s,p"
		antivirus   = "t13d1613h2_1711a4c0508c_65df7edfe3b3" // recorded behind Kaspersky
		antivirusH2 = "4:33554432;1:65536;2:0;4:33554432;6:262144|33488897|0|m,a,s,p"
	)
	chrome := func(major int) string { return fmt.Sprintf(windows, major) }

	// Recorded from genuine browsers on Linux and, for 159, on macOS. Chrome and Edge 159 on Windows
	// have the same cipher suites.
	for major, ja4 := range map[int]string{
		93:  "t13i1515h2_8daaf6152771_e5627efa2ab1",
		110: "t13i1516h2_8daaf6152771_b1ff8ab2d16f",
		120: "t13i1515h2_8daaf6152771_02713d6af862",
		148: "t13i1516h2_8daaf6152771_dcad5a053991",
		159: "t13d1518h2_8daaf6152771_e2d80978ab2e",
	} {
		if mismatch, _ := CheckTLSClient(ParseUA(chrome(major)), ja4, chromeH2); mismatch {
			t.Errorf("genuine Chrome %d is a mismatch", major)
		}
	}

	for name, test := range map[string]struct {
		ua, ja4, h2 string
		want        bool
	}{
		"antivirus":                        {chrome(159), antivirus, antivirusH2, true},
		"antivirus, HTTP/2 unknown":        {chrome(159), antivirus, "", true},
		"Edge":                             {chrome(159) + " Edg/159.0.0.0", antivirus, antivirusH2, true},
		"headless":                         {"Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) HeadlessChrome/148.0.0.0 Safari/537.36", antivirus, "", true},
		"newer release, new ciphers":       {chrome(200), antivirus, chromeH2, false},
		"newer release, HTTP/2 unknown":    {chrome(200), antivirus, "", false},
		"newer release, no window sent":    {chrome(200), antivirus, "1:65536|00|0|m,a,s,p", true},
		"newer release, HTTP/2 dash":       {chrome(200), antivirus, "-", false},
		"newer release, HTTP/2 hash":       {chrome(200), antivirus, "52d84b11737d980aef856699f885ca86", false},
		"newer release, empty window":      {chrome(200), antivirus, "1:65536||0|m,a,s,p", false},
		"JA4 without hashes":               {chrome(159), "t13d1516h2_zzzzzzzzzzzz_", "", false},
		"newer release, zero-padded":       {chrome(200), antivirus, "1:65536|015663105|0|m,a,s,p", false},
		"newer release, impossible window": {chrome(200), antivirus, "1:65536|2147483648|0|m,a,s,p", false},
		"JA4 with a malformed head":        {chrome(159), "txxxxxxxxx_1711a4c0508c_65df7edfe3b3", "", false},
		"Yandex Browser":                   {chrome(140) + " YaBrowser/25.8.0.0", antivirus, antivirusH2, false},
		"newer release, both differ":       {chrome(200), antivirus, antivirusH2, true},
		"older release":                    {chrome(80), antivirus, antivirusH2, false},
		"HTTP/3":                           {chrome(159), "q13d0312h3_55b375c5d22e_06cda9e17597", "", false},
		"malformed":                        {chrome(159), "t13d1613h2", "", false},
		"no JA4":                           {chrome(159), "", antivirusH2, false},
		"dual-core shell":                  {chrome(109) + " QQBrowser/19.0", antivirus, antivirusH2, false},
		"app with a phone's User-Agent":    {"Mozilla/5.0 (Linux; Android 15; Pixel 9) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Mobile Safari/537.36", antivirus, "", false},
		"Chrome on iPhone uses WebKit":     {"Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) CriOS/159.0.0.0 Mobile/15E148 Safari/604.1", antivirus, "", false},
		"Firefox":                          {"Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:146.0) Gecko/20100101 Firefox/146.0", antivirus, antivirusH2, false},
		"search engine":                    {"Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; Googlebot/2.1; +http://www.google.com/bot.html) Chrome/159.0.0.0 Safari/537.36", antivirus, "", false},
		"uppercase JA4 from a CDN header":  {chrome(159), "T13D1516H2_8DAAF6152771_E5627EFA2AB1", "", false},
	} {
		if mismatch, reason := CheckTLSClient(ParseUA(test.ua), test.ja4, test.h2); mismatch != test.want || mismatch != (reason != "") {
			t.Errorf("%s: mismatch = %v, %q", name, mismatch, reason)
		}
	}
}

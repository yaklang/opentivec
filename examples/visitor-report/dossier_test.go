package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/yaklang/opentivec"
	"github.com/yaklang/opentivec/collect"
	"github.com/yaklang/opentivec/fingerprint"
)

// A browser that carried markers of two visitors must not tell one about the other.
func TestCarriedMarkersOfOthersStayPrivate(t *testing.T) {
	now := time.Now()
	a := visit{id: "a", at: now, credential: "a", marker: "AAAAAAAAAAAAAAAAAAAAAAAAAA"}
	b := visit{id: "b", at: now, credential: "b", marker: "BBBBBBBBBBBBBBBBBBBBBBBBBB"}
	first := visit{id: "1", at: now.Add(time.Minute), credential: "c", uri: "/with/" + a.marker}
	second := visit{id: "2", at: now.Add(2 * time.Minute), credential: "c", uri: "/with/" + b.marker}
	all := []visit{a, b, first, second}
	if got := buildDossier(a, all); len(got) != 3 || got[1].At != first.at.UnixMilli() {
		t.Errorf("got %+v", got)
	}
	for _, e := range buildDossier(first, all) {
		if e.At != 0 {
			t.Errorf("the carrier sees a time: %+v", e)
		}
	}
}

func TestFloodsDoNotPushOutOthers(t *testing.T) {
	s := &server{}
	s.remember(&visit{id: "somebody", ip: "198.51.100.1"})
	s.remember(&visit{id: "page", ip: "203.0.113.1", marker: "M", credential: "p"})
	for i := range 2 * maxVisits {
		if !s.addCarrier(&visit{id: fmt.Sprint("curl", i), ip: "203.0.113.2", uri: "/with/M"}, "M") {
			t.Fatal("the page is gone")
		}
	}
	if len(s.visits) != 2+maxCarriers {
		t.Errorf("%d visits", len(s.visits))
	}
	if got := buildDossier(*s.find("page"), s.snapshot()); got[1].Level != "可能" || len(got) != 2+maxCarriers {
		t.Errorf("one machine ran it often: %+v", got)
	}
	for i := range 2 * maxVisits {
		s.remember(&visit{id: fmt.Sprint("open", i), ip: fmt.Sprintf("2001:db8::%x", i)})
	}
	if s.find("somebody") == nil || s.find("page") == nil || len(s.visits) != 2+maxCarriers+maxPerNetwork {
		t.Errorf("%d visits", len(s.visits))
	}
	for i := range maxSpread {
		s.addCarrier(&visit{id: fmt.Sprint("friend", i), ip: fmt.Sprintf("192.0.2.%d", i), uri: "/with/M"}, "M")
	}
	if got := buildDossier(*s.find("page"), s.snapshot()); got[1].Level != "有共同点" || !strings.Contains(got[1].Text, "传开") {
		t.Errorf("a marker that spread: %+v", got)
	}
}

func TestTwoMarkersGiveOneReason(t *testing.T) {
	page := visit{id: "1", credential: "p", marker: "M"}
	spread := visit{id: "2", credential: "p", marker: "N", carriedFrom: []string{"a", "b", "c", "d"}}
	first, second := visit{id: "3", credential: "c", uri: "/with/M"}, visit{id: "4", credential: "c", uri: "/with/N"}
	got := buildDossier(page, []visit{page, spread, first, second})
	if len(got) != 3 || got[1].Level != "可能" || strings.Count(got[1].Text, "带回了") != 1 || strings.Contains(got[1].Text, "传开") {
		t.Errorf("got %+v", got)
	}
	if networkOf("::ffff:203.0.113.1") != networkOf("203.0.113.1") || networkOf("2001:db8::1") != networkOf("2001:db8::2") {
		t.Error("one network has two names")
	}
}

func BenchmarkDossier(b *testing.B) {
	s := &server{}
	for i := range maxVisits {
		x := &visit{id: fmt.Sprint("v", i), ip: fmt.Sprintf("192.0.2.%d", i/5), marker: fmt.Sprint("M", i), credential: fmt.Sprint(i)}
		if i%5 != 0 {
			x.marker, x.uri, x.credential = "", fmt.Sprint("/with/M", i/5*5), ""
		}
		s.remember(x)
	}
	all := s.snapshot()
	for b.Loop() {
		buildDossier(all[0], all)
	}
}

// curl on another machine brings back the marker of a page.
func TestMarkerLinksCurlToThePage(t *testing.T) {
	s, err := newServer("a-secret-that-is-long-enough-for-tests", func(string) string { return "" })
	if err != nil {
		t.Fatal(err)
	}
	client, url := start(t, "", s.routes(), "")
	get := func(path, agent string) (int, string) {
		t.Helper()
		req, _ := http.NewRequest("GET", url+path, nil)
		req.Header.Set("User-Agent", agent)
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(body)
	}
	attribute := func(page, name string) string {
		return regexp.MustCompile(name + `="([^"]+)"`).FindStringSubmatch(page)[1]
	}
	_, page := get("/", "Mozilla/5.0")
	_, other := get("/", "Mozilla/5.0")
	visit, marker := attribute(page, "data-visit"), attribute(page, "data-marker")

	if code, _ := get("/with/unknown", "curl/8.5.0"); code != http.StatusNotFound {
		t.Errorf("unknown marker: %d", code)
	}
	for range 3 { // running it again is no reason to doubt it
		if code, body := get("/with/"+marker, "curl/8.5.0 <b>"); code != http.StatusOK || strings.Contains(body, marker) {
			t.Fatalf("%d %s", code, body)
		}
	}
	dossierOf := func(visit string) []entry {
		_, body := get("/dossier/"+visit, "Mozilla/5.0")
		var out []entry
		if err := json.Unmarshal([]byte(body), &out); err != nil {
			t.Fatalf("%v: %s", err, body)
		}
		if strings.Contains(body, "127.0.0.1") || strings.Contains(body, marker) {
			t.Errorf("the dossier shows too much: %s", body)
		}
		return out
	}
	got := dossierOf(visit)
	if len(got) != 5 || got[1].Level != "可能" || got[1].Title != "curl/8.5.0" || got[1].At == 0 {
		t.Errorf("got %+v", got)
	}
	if got := dossierOf(attribute(other, "data-visit")); len(got) != 2 {
		t.Errorf("another visitor sees it too: %+v", got)
	}
}

func TestServerNetworkFallbackWithoutJS(t *testing.T) {
	now := time.Now()
	makeObs := func(ja4, h2, ua string) collect.RequestObservation {
		req, _ := http.NewRequest(http.MethodGet, "https://example.com/", nil)
		req.Proto, req.ProtoMajor, req.ProtoMinor = "HTTP/2.0", 2, 0
		req.Header.Set("User-Agent", ua)
		req.Header.Set("Accept", "text/html")
		req.Header.Set("Accept-Language", "zh-CN,zh;q=0.9")
		return collect.ObserveRequest(req, collect.WithJA4(ja4), collect.WithH2(h2))
	}
	const (
		ja4Chrome  = "t13d1516h2_8daaf6152771_e5627efa2ab1"
		ja4Firefox = "t13d1715h2_5b57614c22b0_5c2c66f702b0"
		h2Chrome   = "1:65536;2:0;4:6291456;6:262144|15663105|0|m,a,s,p"
		uaChrome   = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/145.0.0.0 Safari/537.36"
	)

	// 1. Previous visit ran JS (has features); second visit blocked collector.js (no features, no credential).
	v1 := visit{
		id: "v1", at: now, ip: "198.51.100.10", credential: "cred-1",
		obs:      makeObs(ja4Chrome, h2Chrome, uaChrome),
		features: fingerprint.Features{"gl": "aaaa1111", "tz": "bbbb2222"},
	}
	v2 := visit{
		id: "v2", at: now.Add(5 * time.Second), ip: "198.51.100.10",
		obs: makeObs(ja4Chrome, h2Chrome, uaChrome),
	}
	got := buildDossier(v2, []visit{v1, v2})
	if len(got) != 3 || got[1].Level != "有共同点" || got[1].Title != "一位连接特征很像的旧访客" {
		t.Fatalf("expected network fallback common entry, got %+v", got)
	}

	// 2. Two visits both without JS (IPv6 /64 same network) link as common.
	v6a := visit{id: "v6a", at: now, ip: "2001:db8:abcd:1::1", obs: makeObs(ja4Chrome, h2Chrome, uaChrome)}
	v6b := visit{id: "v6b", at: now.Add(time.Second), ip: "2001:db8:abcd:1::99", obs: makeObs(ja4Chrome, h2Chrome, uaChrome)}
	if got := buildDossier(v6b, []visit{v6a, v6b}); len(got) != 3 || got[1].Level != "有共同点" {
		t.Fatalf("IPv6 /64 without JS: got %+v", got)
	}

	// 3. Different TLS JA4 on same IP must not link.
	vDiffJA4 := visit{id: "v3", at: now.Add(10 * time.Second), ip: "198.51.100.10", obs: makeObs(ja4Firefox, h2Chrome, uaChrome)}
	if got := buildDossier(vDiffJA4, []visit{v1, vDiffJA4}); len(got) != 2 {
		t.Fatalf("different JA4 linked: %+v", got)
	}

	// 4. Both visits have distinct browser features (e.g., two different machines on one router): do not fall back.
	vOtherMachine := visit{
		id: "v4", at: now.Add(15 * time.Second), ip: "198.51.100.10", credential: "cred-2",
		obs:      makeObs(ja4Chrome, h2Chrome, uaChrome),
		features: fingerprint.Features{"gl": "cccc3333", "tz": "dddd4444"},
	}
	if got := buildDossier(vOtherMachine, []visit{v1, vOtherMachine}); len(got) != 2 {
		t.Fatalf("both sides had features yet fell back to network: %+v", got)
	}

	// 5. Shared network, CGNAT, and private IPs must not fall back.
	for name, bad := range map[string]visit{
		"shared":  {id: "s", at: now.Add(time.Second), ip: "198.51.100.10", obs: makeObs(ja4Chrome, h2Chrome, uaChrome), decision: opentivec.Decision{SharedNetwork: true}},
		"busy":    {id: "b", at: now.Add(time.Second), ip: "198.51.100.10", obs: makeObs(ja4Chrome, h2Chrome, uaChrome), decision: opentivec.Decision{BusyEgress: true}},
		"cgnat":   {id: "c", at: now.Add(time.Second), ip: "100.64.1.2", obs: makeObs(ja4Chrome, h2Chrome, uaChrome)},
		"private": {id: "p", at: now.Add(time.Second), ip: "192.168.1.2", obs: makeObs(ja4Chrome, h2Chrome, uaChrome)},
	} {
		prev := bad
		prev.id = "prev-" + name
		prev.at = now
		if got := buildDossier(bad, []visit{prev, bad}); len(got) != 2 {
			t.Errorf("%s linked unexpectedly: %+v", name, got)
		}
	}

	// 6. Noscript HTML renders the dossier and escapes untrusted UA.
	vXSS := v2
	vXSS.obs.HTTP.UserAgent = `<script>alert(1)</script>`
	htmlOut := renderNoscript(vXSS, []visit{v1, vXSS})
	if !strings.Contains(htmlOut, `class="dossier"`) || !strings.Contains(htmlOut, "一位连接特征很像的旧访客") {
		t.Fatalf("noscript missing dossier fallback: %s", htmlOut)
	}
	if strings.Contains(htmlOut, `<script>`) {
		t.Fatalf("noscript did not escape UA: %s", htmlOut)
	}
}

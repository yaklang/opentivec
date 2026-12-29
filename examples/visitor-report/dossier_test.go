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

package main

import (
	"encoding/json"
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

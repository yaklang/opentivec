package link

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"
)

var start = time.Date(2026, 12, 30, 6, 0, 0, 0, time.UTC)

func get(source, uri string, status int, after time.Duration) Request {
	return Request{Time: start.Add(after), Source: source, URI: uri, Status: status}
}

// crowd is ordinary traffic, so that rarity can be judged.
func crowd() []Request {
	var out []Request
	for i := range 300 {
		name := fmt.Sprintf("visitor-%d", i)
		at := time.Duration(i) * time.Minute
		out = append(out,
			get(name, "/", 200, at),
			get(name, "/api/search?q=shoes&page=1&size=20", 200, at+time.Second),
			get(name, "/favicon.png", 404, at+2*time.Second))
	}
	return out
}

func pair(r Report, a, b string) *Pair {
	for i := range r.Pairs {
		if r.Pairs[i].A == a && r.Pairs[i].B == b {
			return &r.Pairs[i]
		}
	}
	return nil
}

func kinds(p *Pair) []Kind {
	var out []Kind
	if p != nil {
		for _, e := range p.Evidence {
			out = append(out, e.Kind)
		}
	}
	return out
}

func TestCrowdIsNotConnected(t *testing.T) {
	if r := Analyze(crowd(), Options{}); len(r.Pairs) != 0 || r.Sources != 300 {
		t.Fatalf("got %+v", r)
	}
}

func TestRareTraitsAreOnlySomethingInCommon(t *testing.T) {
	for _, tt := range []struct {
		name string
		a, b string
		want []Kind
	}{
		{"misspelt parameter", "/api/search?q=1&szie=20", "/api/search?szie=5", []Kind{Parameter}},
		{"parameter order", "/api/search?size=1&q=a&page=2", "/api/search?size=9&q=b&page=1", []Kind{ParameterOrder}},
		{"payload", "/api/search?q=kei%27+or+7331%3D7331--", "/api/search?q=kei'%20or%207331=7331--", []Kind{Payload}},
		{"callback under a random name", "/api/search?q=http://a1.x.example.org/", "/api/search?q=http://b2.x.example.org/", []Kind{Callback}},
		{"shared public callback service", "/api/search?q=http://a1.oast.fun/", "/api/search?q=http://b2.oast.fun/", nil},
		{"registry suffix", "/api/search?q=http://one.com.cn/", "/api/search?q=http://two.com.cn/", nil},
		{"metadata address", "/api/search?q=http://169.254.169.254/", "/api/search?q=http://169.254.169.254/x", nil},
		{"advertising parameter", "/?gclid=1", "/?gclid=2", nil},
		{"normal parameter of a rare page", "/rare?order=1", "/rare?order=2", nil},
		{"credentials", "/api/search?password=it's-secret", "/api/search?password=it's-secret", []Kind{Parameter}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			r := Analyze(append(crowd(), get("a", tt.a, 200, 0), get("b", tt.b, 200, 48*time.Hour)), Options{})
			p := pair(r, "a", "b")
			if got := kinds(p); !slices.Equal(got, tt.want) {
				t.Fatalf("got %v, want %v", got, tt.want)
			}
			if p != nil && (p.Relation != Common || p.Evidence[0].Sources != 2) {
				t.Fatalf("got %+v", p)
			}
			if p != nil && strings.Contains(fmt.Sprint(p.Evidence), "it's-secret") {
				t.Fatal("a password was printed")
			}
		})
	}
}

// A class using one unpublished script shares several rare things at once.
func TestSharedScriptStaysSomethingInCommon(t *testing.T) {
	labPaths := []string{"/lab-1.zip", "/lab-2.zip", "/lab-3.zip", "/lab-4.zip", "http://site.example/lab-5.zip"}
	logs := crowd()
	for _, name := range []string{"student-1", "student-2"} {
		r := get(name, "/api/search?q=lab'--7331&szie=1", 200, 0)
		r.Header = map[string]string{"X-Lab-Run": "1"}
		logs = append(logs, r)
		for _, path := range labPaths {
			logs = append(logs, get(name, path, 404, time.Second))
		}
	}
	p := pair(Analyze(logs, Options{}), "student-1", "student-2")
	if got := kinds(p); !slices.Equal(got, []Kind{Payload, Parameter, HeaderName, MissingPath}) {
		t.Fatalf("got %v", got)
	}
	if p.Relation != Common || !p.Overlap {
		t.Fatalf("got %+v", p)
	}
	if e := p.Evidence[3]; e.Count != 5 {
		t.Fatalf("the paths of one wordlist must be one piece of evidence: %+v", e)
	}
	r := Analyze(logs, Options{Public: []string{"/lab-1.zip", "x-lab-run", "szie", "lab'--7331"}})
	if len(r.Pairs) != 0 {
		t.Fatalf("public content, or a few dead links, are evidence: %+v", r.Pairs)
	}
}

func TestFewSourcesCannotShowRarity(t *testing.T) {
	r := Analyze([]Request{get("a", "/?tokne=1", 200, 0), get("b", "/?tokne=1", 200, 0)}, Options{})
	if len(r.Pairs) != 0 || !strings.Contains(strings.Join(r.Notes, "\n"), "only 2 sources") {
		t.Fatalf("got %+v", r)
	}
}

func TestMarker(t *testing.T) {
	const marker = "AKIAKEI4QZ7PLMN2XW9T"
	opts := Options{Markers: map[string]string{marker: "browser", "1042": "browser"}}
	body := get("curl", "/login", 200, time.Hour)
	body.Body = `{"user":"x","access":"` + marker + `"}`
	header := get("curl", "/login", 200, time.Hour)
	header.Header = map[string]string{"Authorization": "Bearer " + marker}
	for name, r := range map[string]Request{
		"query": get("curl", "/login?k="+marker, 200, time.Hour), "body": body, "header": header,
	} {
		p := pair(Analyze([]Request{get("browser", "/", 200, 0), r}, opts), "browser", "curl")
		if p == nil || p.Relation != Likely || p.Evidence[0].Kind != Marker {
			t.Errorf("%s: got %+v", name, p)
		}
	}
	if r := Analyze([]Request{get("browser", "/", 200, 0), get("curl", "/item?id=1042", 200, 0)}, opts); len(r.Pairs) != 0 {
		t.Errorf("a guessable marker counts: %+v", r.Pairs)
	}

	logs := []Request{get("browser", "/", 200, 0)}
	for i := range 6 {
		logs = append(logs, get(fmt.Sprintf("reader-%d", i), "/?k="+marker, 200, 0))
	}
	for _, p := range Analyze(logs, opts).Pairs {
		if p.Relation != Common {
			t.Fatalf("a marker that spread still links: %+v", p)
		}
	}
}

func TestRelay(t *testing.T) {
	var words []string
	for i := range 230 {
		words = append(words, fmt.Sprintf("/w%d.bak", i*7919%1000))
	}
	scan := func(source string, from, to int, after time.Duration, status int) []Request {
		var out []Request
		for i := from; i < to; i++ {
			out = append(out, get(source, words[i], status, after+time.Duration(i-from)*time.Second))
		}
		return out
	}
	const stop = 91 // not where an even split of 230 words would start
	blockedAt := func(at int) []Request {
		return append(scan("a", 0, at, 0, 404), scan("a", at, at+4, 3*time.Minute, 403)...)
	}
	for _, tt := range []struct {
		name string
		logs []Request
		opts Options
		want bool
	}{
		{"goes on where it was blocked", append(blockedAt(stop), scan("b", stop, 120, 5*time.Minute, 404)...), Options{Orders: [][]string{words}}, true},
		{"goes on after the refusals", append(blockedAt(stop), scan("b", stop+4, 120, 5*time.Minute, 404)...), Options{Orders: [][]string{words}}, true},
		{"order known from another source", slices.Concat(scan("c", 0, 230, -48*time.Hour, 404), blockedAt(stop), scan("b", stop, 120, 5*time.Minute, 404)), Options{}, true},
		{"order unknown", append(blockedAt(stop), scan("b", stop, 120, 5*time.Minute, 404)...), Options{}, false},
		{"starts over", append(blockedAt(stop), scan("b", 0, 120, 5*time.Minute, 404)...), Options{Orders: [][]string{words}}, false},
		{"starts elsewhere", append(blockedAt(stop), scan("b", 141, 180, 5*time.Minute, 404)...), Options{Orders: [][]string{words}}, false},
		{"shard of a split scan", append(blockedAt(100), scan("b", 100, 150, 5*time.Minute, 404)...), Options{Orders: [][]string{words}}, false},
		{"much later", append(blockedAt(stop), scan("b", stop, 120, 5*time.Hour, 404)...), Options{Orders: [][]string{words}}, false},
		{"before the block", append(blockedAt(stop), scan("b", stop, 120, 0, 404)...), Options{Orders: [][]string{words}}, false},
		{"never blocked", append(scan("a", 0, stop, 0, 404), scan("b", stop, 120, 5*time.Minute, 404)...), Options{Orders: [][]string{words}}, false},
		{"ordinary pages", slices.Concat(scan("a", 0, stop, 0, 200), scan("a", stop, stop+4, 3*time.Minute, 403), scan("b", stop, 120, 5*time.Minute, 200)), Options{Orders: [][]string{words}}, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			p := pair(Analyze(tt.logs, tt.opts), "a", "b")
			if got := p != nil && p.Relation == Likely; got != tt.want {
				t.Fatalf("got %+v, want linked %v", p, tt.want)
			}
		})
	}
}

func TestBodyParametersKeepOrder(t *testing.T) {
	got := bodyParameters(`{"b": 1, "a": {"x": "y"}, "c": "it's"}`)
	want := []parameter{{"b", ""}, {"a", ""}, {"c", "it's"}}
	if !slices.Equal(got, want) {
		t.Fatalf("got %v", got)
	}
	if got := bodyParameters("b=1&a=%27"); !slices.Equal(got, []parameter{{"b", "1"}, {"a", "'"}}) {
		t.Fatalf("got %v", got)
	}
	for _, body := range []string{"{", `{"a"`, `{"a":`, "[1]", "\x00\xff", "<a b='c'/>"} {
		bodyParameters(body) // must not panic
	}
}

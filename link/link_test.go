package link

import (
	"fmt"
	"net/url"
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
		{"short own domain", "/api/search?q=http://a1.c2.io/", "/api/search?q=http://b2.c2.io/", []Kind{Callback}},
		{"shared hosting", "/api/search?q=http://alice.github.io/", "/api/search?q=http://bob.github.io/", nil},
		{"shared cloud", "/api/search?q=http://a.s3.eu-west-1.amazonaws.com/", "/api/search?q=http://b.s3.eu-west-1.amazonaws.com/", nil},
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

// A marker that spread must not hide one that did not, whichever comes first.
func TestSpreadMarkerDoesNotHideAnother(t *testing.T) {
	const one, two = "AKIAKEI4QZ7PLMN2XW9T", "ZKIAKEI4QZ7PLMN2XW9T"
	for _, private := range []string{one, two} {
		logs := []Request{get("a", "/", 200, 0), get("b", "/?x="+one+"&y="+two, 200, 0)}
		for _, name := range []string{"c", "d", "e"} {
			other := one
			if private == one {
				other = two
			}
			logs = append(logs, get(name, "/?y="+other, 200, 0))
		}
		r := Analyze(logs, Options{Markers: map[string]string{one: "a", two: "a"}})
		if p := pair(r, "a", "b"); p == nil || p.Relation != Likely || p.Evidence[0].Examples[0] != private {
			t.Fatalf("got %+v", p)
		}
		if p := pair(r, "c", "d"); p == nil || p.Relation != Common {
			t.Fatalf("two finders of one marker: got %+v", p)
		}
	}
}

// Blocked visitors are refused pages everybody else can open.
func TestRefusedPagesAreNotMissing(t *testing.T) {
	logs := crowd()
	for i := range 6 {
		path := fmt.Sprintf("/page-%d", i)
		logs = append(logs, get("a", path, 403, 0), get("b", path, 403, 0), get("visitor-1", path, 200, 0))
	}
	if p := pair(Analyze(logs, Options{}), "a", "b"); p != nil {
		t.Fatalf("got %+v", p)
	}
}

func TestOverlapNeedsActivityAtTheSameTime(t *testing.T) {
	at := func(hours ...int) (out []time.Time) {
		for _, h := range hours {
			out = append(out, start.Add(time.Duration(h)*time.Hour), start.Add(time.Duration(h)*time.Hour+2*time.Minute))
		}
		return out
	}
	if interleaved(at(0, 24), at(12)) {
		t.Error("a visit between two visits is not at the same time")
	}
	if !interleaved(at(0, 24), []time.Time{start.Add(24*time.Hour + time.Minute)}) {
		t.Error("missed a visit during another")
	}
}

// Hostile input must stay cheap.
func TestLongInputs(t *testing.T) {
	var params strings.Builder
	for i := range 50000 {
		fmt.Fprintf(&params, "&p%d=http://h%d.x.example.org/", i, i)
	}
	began := time.Now()
	logs := crowd()
	for _, name := range []string{"a", "b"} {
		logs = append(logs, get(name, "/?q=http://"+strings.Repeat("a.", 500000)+"org", 200, 0), get(name, "/?"+params.String(), 200, 0))
	}
	const marker = "prefix-1234567890123456"
	logs = append(logs, get("c", "/?q="+strings.Repeat("1234567890123456-", 60000), 200, 0))
	if p := pair(Analyze(logs, Options{Markers: map[string]string{marker: "a"}}), "a", "b"); p == nil {
		t.Fatal("not connected")
	}
	var words []string
	for i := range 230 {
		words = append(words, fmt.Sprintf("/w%d", i))
	}
	logs = nil
	for i := range 3000 {
		name := fmt.Sprintf("bot-%d", i)
		for k := 91; k < 98; k++ {
			logs = append(logs, get(name, words[k], 404, time.Duration(i)*100*time.Millisecond))
		}
		logs = append(logs, get(name, words[98], 429, time.Duration(i)*100*time.Millisecond))
	}
	Analyze(logs, Options{Orders: [][]string{words}})
	if d := time.Since(began); d > 20*time.Second {
		t.Fatalf("took %v", d)
	}
}

func TestRelay(t *testing.T) {
	var words []string
	for i := range 230 {
		words = append(words, fmt.Sprintf("/w%d.bak", i*7919%1000))
	}
	const (
		stop   = 91 // not where an even split of 230 words would start
		second = time.Second
		minute = time.Minute
	)
	list := func(source string, status int, after time.Duration, positions ...int) []Request {
		var out []Request
		for i, p := range positions {
			out = append(out, get(source, words[p], status, after+time.Duration(i)*second))
		}
		return out
	}
	scan := func(source string, from, to int, after time.Duration, status int) []Request {
		var positions []int
		for i := from; i < to; i++ {
			positions = append(positions, i)
		}
		return list(source, status, after, positions...)
	}
	a := slices.Concat(scan("a", 0, stop, 0, 404), scan("a", stop, stop+4, 2*minute, 429))
	b := scan("b", stop, 120, 5*minute, 404)
	var everybody []Request
	for i := range 5 {
		everybody = append(everybody, scan(fmt.Sprintf("visitor-%d", i), 0, 230, -time.Hour, 200)...)
	}
	onlyForbidden := slices.Concat(scan("a", 0, stop, 0, 404), scan("a", stop, stop+4, 2*minute, 403))

	for _, tt := range []struct {
		name string
		logs []Request
		want bool
	}{
		{"goes on where it was blocked", slices.Concat(a, b), true},
		{"goes on after the refusals", slices.Concat(a, scan("b", stop+4, 120, 5*minute, 404)), true},
		{"skips a step", slices.Concat(a, scan("b", stop+5, 120, 5*minute, 404)), true},
		{"several threads", slices.Concat(a, list("b", 404, 5*minute, 92, 91, 94, 93, 95, 96)), true},
		{"opens the front page first", slices.Concat(a, []Request{get("b", "/", 200, 4*minute), get("b", "/favicon.ico", 404, 4*minute)}, b), true},
		{"the blocked source browses later", slices.Concat(a, b, []Request{get("a", "/", 200, 2*time.Hour)}), true},
		{"meets one earlier path twice later", slices.Concat(a, b, list("b", 404, 24*time.Hour, 3), []Request{get("b", "/", 200, 25*time.Hour)}, list("b", 404, 26*time.Hour, 3)), true},
		{"retries until limited", slices.Concat(scan("a", 0, stop, 0, 404), list("a", 429, 2*minute, stop), list("a", 503, 3*minute, stop), b), true},
		{"403 where others get 404", slices.Concat(onlyForbidden, b), true},

		{"403 for everybody", slices.Concat(onlyForbidden, scan("c", stop, stop+4, 0, 403), scan("b", stop+4, 120, 5*minute, 404)), false},
		{"pages that exist", slices.Concat(everybody, a, b), false},
		{"refused as well", slices.Concat(a, scan("b", stop, 120, 5*minute, 429)), false},
		{"starts over", slices.Concat(a, scan("b", 0, 120, 5*minute, 404)), false},
		{"scans the earlier part afterwards", slices.Concat(a, b, scan("b", 20, 30, 10*minute, 429)), false},
		{"starts elsewhere", slices.Concat(a, scan("b", 141, 180, 5*minute, 404)), false},
		{"starts near a stray refusal", slices.Concat(a, list("a", 429, 3*minute, 145), scan("b", 143, 180, 5*minute, 404)), false},
		{"every third path", slices.Concat(a, list("b", 404, 5*minute, 91, 94, 97, 100, 103, 106)), false},
		{"shard of a split scan", slices.Concat(scan("a", 0, 100, 0, 404), list("a", 429, 2*minute, 100), scan("b", 100, 150, 5*minute, 404)), false},
		{"shard, with a shifted scan in the logs", slices.Concat(
			[]Request{get("c", "/favicon.ico", 404, -2*time.Hour)}, scan("c", 10, 230, -time.Hour, 404),
			scan("a", 0, 100, 0, 404), list("a", 429, 2*minute, 100), scan("b", 100, 150, 5*minute, 404)), false},
		{"much later", slices.Concat(a, scan("b", stop, 120, 5*time.Hour, 404)), false},
		{"before the block", slices.Concat(a, scan("b", stop, 120, 0, 404)), false},
		{"the first scan still runs", slices.Concat(a, scan("a", stop+4, stop+8, 6*minute, 429), b), false},
		{"refused a day after the scan", slices.Concat(scan("a", 0, stop, -24*time.Hour, 404), list("a", 429, 2*minute, stop), b), false},
		{"never blocked", slices.Concat(scan("a", 0, stop, 0, 404), b), false},
		{"many start at one point", slices.Concat(a, b, scan("c", stop, 120, 5*minute, 404), scan("d", stop, 120, 6*minute, 404)), false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			p := pair(Analyze(tt.logs, Options{Orders: [][]string{words}}), "a", "b")
			if got := p != nil && p.Relation == Likely; got != tt.want {
				t.Fatalf("got %+v, want linked %v", p, tt.want)
			}
		})
	}
	if r := Analyze(slices.Concat(a, b), Options{}); len(r.Pairs) != 0 {
		t.Fatalf("linked without a wordlist: %+v", r.Pairs)
	}
}

func TestSignedTokensAsMarkers(t *testing.T) {
	const header = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9."
	markers := map[string]string{header + "eyJ1IjoxfQ.aB3-dE6_gH9": "a", header + "eyJ1IjoyfQ.xY1-zW2_vU3": "c", header + "eyJ1IjozfQ.pQ4-rS5_tU6": "d"}
	for value, owner := range markers {
		r := Analyze([]Request{get(owner, "/", 200, 0), get("b", "/?t="+url.QueryEscape(value), 200, 0)}, Options{Markers: markers})
		if len(r.Pairs) != 1 || r.Pairs[0].Relation != Likely {
			t.Fatalf("%s: got %+v", owner, r.Pairs)
		}
	}
	var all []string
	for value := range markers {
		all = append(all, value)
	}
	all = all[:1]
	owner := markers[all[0]]
	second := "AKIAKEI4QZ7PLMN2XW9T"
	r := Analyze([]Request{get(owner, "/", 200, 0), get("b", "/?t="+all[0]+"&k="+second, 200, 0)},
		Options{Markers: map[string]string{all[0]: owner, second: owner}})
	if len(r.Pairs) != 1 || r.Pairs[0].Evidence[0].Count != 2 {
		t.Fatalf("two markers: got %+v", r.Pairs)
	}
}

func TestSecretsStayOutOfReports(t *testing.T) {
	const secret = "My$ecret'2026"
	for _, uri := range []string{
		"/api/search?pw=" + secret, "/api/search?user_pw=" + secret, "/api/search?credentials=admin:" + secret, "/api/search?PHPSESSID=" + secret,
		"/api/search?q=mutation{login(user:\"a\",password:\"" + secret + "\")}", "/api/search?q=https://admin:" + secret + "@site.example/",
		"/api/search?password=abc&" + secret,
	} {
		logs := append(crowd(), get("a", uri, 200, 0), get("b", uri, 200, 0))
		if r := Analyze(logs, Options{}); strings.Contains(fmt.Sprintf("%+v", r), secret) {
			t.Errorf("%s: printed in %+v", uri, r.Pairs)
		}
	}
	p := pair(Analyze(append(crowd(), get("a", "/?keyword=1'--7331", 200, 0), get("b", "/?keyword=1'--7331", 200, 0)), Options{}), "a", "b")
	if !slices.Contains(kinds(p), Payload) {
		t.Errorf("keyword is not a secret: got %+v", p)
	}
}

func TestBodyParametersKeepOrder(t *testing.T) {
	got := bodyParameters(`{"b": 1, "a": {"x": "y"}, "c": "it's"}`)
	want := []parameter{{name: "b"}, {name: "a"}, {name: "c", value: "it's"}}
	if !slices.Equal(got, want) {
		t.Fatalf("got %v", got)
	}
	if got := bodyParameters("b=1&a=%27"); !slices.Equal(got, []parameter{{name: "b", value: "1"}, {name: "a", value: "'"}}) {
		t.Fatalf("got %v", got)
	}
	for _, body := range []string{"{", `{"a"`, `{"a":`, "[1]", "\x00\xff", "<a b='c'/>"} {
		bodyParameters(body) // must not panic
	}
}

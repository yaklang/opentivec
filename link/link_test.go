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
	for i := range 10000 {
		fmt.Fprintf(&params, "&p%d=http://h%d.x.example.org/", i, i)
	}
	began := time.Now()
	logs := crowd()
	for _, name := range []string{"a", "b"} {
		logs = append(logs, get(name, "/?q=http://"+strings.Repeat("a.", 200000)+"org", 200, 0), get(name, "/?"+params.String(), 200, 0))
	}
	const marker = "prefix-1234567890123456"
	logs = append(logs, get("c", "/?q="+strings.Repeat("1234567890123456-", 20000), 200, 0))
	if p := pair(Analyze(logs, Options{Markers: map[string]string{marker: "a"}}), "a", "b"); p == nil {
		t.Fatal("not connected")
	}
	if d := time.Since(began); d > 20*time.Second {
		t.Fatalf("took %v", d)
	}
}

// Markers of several owners must not mix, and the choice must not change between runs.
func TestMarkersOfSeveralOwners(t *testing.T) {
	const one, two = "AKIAKEI4QZ7PLMN2XW9T", "BKIAKEI4QZ7PLMN2XW9T"
	both := []Request{get("a", "/?k="+two, 200, 0), get("b", "/?k="+one, 200, 0)}
	spread := []Request{get("a", "/?k="+two, 200, 0), get("b", "/?k="+one+"&l="+two, 200, 0), get("d", "/?k="+one, 200, 0), get("e", "/?k="+one, 200, 0)}
	for range 50 {
		p := pair(Analyze(both, Options{Markers: map[string]string{one: "a", two: "b"}}), "a", "b")
		if p == nil || p.Relation != Likely || !strings.HasPrefix(p.Evidence[0].Text, "b sent a marker this site had issued to a") {
			t.Fatalf("got %+v", p)
		}
		p = pair(Analyze(spread, Options{Markers: map[string]string{one: "a", two: "c"}}), "a", "b")
		if p == nil || p.Relation != Common || p.Evidence[0].Count != 1 || !strings.Contains(p.Evidence[0].Text, "issued to a") || p.Evidence[0].Examples[0] != one {
			t.Fatalf("got %+v", p)
		}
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

func TestRefererEvidenceAndNoiseSuppression(t *testing.T) {
	// 1. Rare private external referer connects as Common and strips path/query secrets.
	logs := crowd()
	a := get("a", "/", 200, 0)
	a.Referer = "https://lab-portal.cs-north.example/private?token=supersecret"
	b := get("b", "/data", 200, 24*time.Hour)
	b.Referer = "https://lab-portal.cs-north.example/other"
	p := pair(Analyze(append(logs, a, b), Options{}), "a", "b")
	if got := kinds(p); !slices.Equal(got, []Kind{Referer}) || p.Relation != Common {
		t.Fatalf("private referer: got %+v", p)
	}
	if strings.Contains(fmt.Sprint(p.Evidence), "supersecret") || p.Evidence[0].Examples[0] != "lab-portal.cs-north.example" {
		t.Fatalf("referer evidence leaked query or wrong host: %+v", p.Evidence)
	}

	// 2. Public platforms (search engines, regional Google/Yahoo, AI chat, HN, GitHub, shorteners) never connect.
	for _, ref := range []string{
		"https://www.google.com/",
		"https://www.google.co.in/search?q=x",
		"https://www.google.com.br/",
		"https://m.baidu.com/s?wd=test",
		"https://search.yahoo.co.jp/search",
		"https://search.naver.com/search.naver",
		"https://chatgpt.com/",
		"https://news.ycombinator.com/item?id=1",
		"https://github.com/org/repo",
		"https://t.co/abc",
		"http://192.168.1.5/internal",
	} {
		x, y := get("x", "/", 200, 0), get("y", "/", 200, time.Hour)
		x.Referer, y.Referer = ref, ref
		if p := pair(Analyze(append(crowd(), x, y), Options{}), "x", "y"); p != nil {
			t.Errorf("public/private-ip referer %q connected: %+v", ref, p)
		}
	}

	// 3. Site's own referer across subdomains is suppressed automatically when its base domain is common,
	// even if SiteHosts was omitted.
	ownLogs := crowd()
	for i := range 5 {
		r := get(fmt.Sprintf("visitor-%d", i), "/", 200, time.Duration(i)*time.Second)
		r.Referer = "https://www.my-site.example/"
		ownLogs = append(ownLogs, r)
	}
	u1, u2 := get("u1", "/a", 200, 0), get("u2", "/b", 200, time.Hour)
	u1.Referer, u2.Referer = "https://docs.my-site.example/page", "https://docs.my-site.example/other"
	if p := pair(Analyze(append(ownLogs, u1, u2), Options{}), "u1", "u2"); p != nil {
		t.Errorf("own-site subdomain referer connected: %+v", p)
	}

	// 4. Shared hosting tenant host (github.io) links same tenant, not different tenants.
	t1, t2, t3 := get("t1", "/", 200, 0), get("t2", "/", 200, time.Hour), get("t3", "/", 200, 2*time.Hour)
	t1.Referer = "https://alice.github.io/notes"
	t2.Referer = "https://alice.github.io/other"
	t3.Referer = "https://bob.github.io/notes"
	r := Analyze(append(crowd(), t1, t2, t3), Options{})
	if pair(r, "t1", "t2") == nil || pair(r, "t1", "t3") != nil {
		t.Fatalf("shared hosting referers: pairs=%+v", r.Pairs)
	}

	// 5. Marker hidden in Referer still links as Likely.
	const marker = "AKIAKEI4QZ7PLMN2XW9T"
	m := get("b", "/", 200, time.Hour)
	m.Referer = "https://notes.example/?k=" + marker
	if p := pair(Analyze([]Request{get("a", "/", 200, 0), m}, Options{Markers: map[string]string{marker: "a"}}), "a", "b"); p == nil || p.Relation != Likely {
		t.Fatalf("marker in referer missed: %+v", p)
	}
}

func TestRareServedPathsHabits(t *testing.T) {
	// 1. Cross-directory rare served watchlist (4+ paths across >=2 top-level dirs) connects as Common.
	watch := []string{"/dns/2017.csv.gz", "/honeypot/kippo.log.gz", "/malware/index.txt", "/bgp/rib.bz2"}
	logs := crowd()
	for _, who := range []string{"a", "b"} {
		for i, path := range watch {
			logs = append(logs, get(who, path, 200, time.Duration(i)*time.Second))
		}
	}
	p := pair(Analyze(logs, Options{}), "a", "b")
	if got := kinds(p); !slices.Equal(got, []Kind{RarePath}) || p.Relation != Common || p.Evidence[0].Count != 4 {
		t.Fatalf("cross-dir watchlist: got %+v", p)
	}

	// 2. Single-directory mirror (even many files under one top-level dir, nested subdirs included) does not connect.
	mirror := []string{"/logs/2016/a.gz", "/logs/2017/b.gz", "/logs/2018/c.gz", "/logs/2019/d.gz", "/logs/2020/e.gz"}
	mirrorLogs := crowd()
	for _, who := range []string{"a", "b"} {
		for i, path := range mirror {
			mirrorLogs = append(mirrorLogs, get(who, path, 200, time.Duration(i)*time.Second))
		}
	}
	if p := pair(Analyze(mirrorLogs, Options{}), "a", "b"); p != nil {
		t.Fatalf("single-dir mirror connected: %+v", p)
	}

	// 3. Short tutorial (only 3 files across 3 dirs) stays below threshold.
	tutLogs := crowd()
	for _, who := range []string{"a", "b"} {
		for i, path := range watch[:3] {
			tutLogs = append(tutLogs, get(who, path, 200, time.Duration(i)*time.Second))
		}
	}
	if p := pair(Analyze(tutLogs, Options{}), "a", "b"); p != nil {
		t.Fatalf("short 3-file tutorial connected: %+v", p)
	}

	// 4. Site-wide crawlers (crawler vs visitor, and crawler vs crawler) do not connect.
	crawlLogs := slices.Clone(logs)
	for i := range 80 {
		crawlLogs = append(crawlLogs, get("a", fmt.Sprintf("/catalog/item-%d", i), 200, time.Duration(i)*time.Second))
	}
	if p := pair(Analyze(crawlLogs, Options{}), "a", "b"); p != nil {
		t.Fatalf("site-wide crawler connected with visitor: %+v", p)
	}
	twoCrawlers := crowd()
	for _, who := range []string{"c1", "c2"} {
		for i := range 80 {
			twoCrawlers = append(twoCrawlers, get(who, fmt.Sprintf("/dir%d/longtail-%d", i%5, i), 200, time.Duration(i)*time.Second))
		}
	}
	if p := pair(Analyze(twoCrawlers, Options{}), "c1", "c2"); p != nil {
		t.Fatalf("two site-wide crawlers connected: %+v", p)
	}

	// 5. One rare article plus its static subresources (.css, .png) must not connect two readers.
	article := []string{"/post/rare-article", "/static/rare-article.css", "/img/rare-1.png", "/img/rare-2.png"}
	artLogs := crowd()
	for _, who := range []string{"r1", "r2"} {
		for i, path := range article {
			artLogs = append(artLogs, get(who, path, 200, time.Duration(i)*time.Second))
		}
	}
	if p := pair(Analyze(artLogs, Options{}), "r1", "r2"); p != nil {
		t.Fatalf("article subresources connected unrelated readers: %+v", p)
	}

	// 6. High-entropy tokens (hex, JWT, UUID, base64url with '-', Django prefix-<hex32>, nanoid) are masked in Examples.
	const (
		hexTok    = "a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6"
		jwtTok    = "eyJhbGciOiJIUzI1NiJ9.eyJ1IjoxfQ.aB3dE6gH9jK2mN5p"
		uuidTok   = "3f2b8c1e-9d4a-4b12-8a7c-1234567890ab"
		b64urlTok = "Ab9Cd3Ef7Gh1-Ij5Kl8Mn2_Op4Qr6St0"
		djangoTok = "c5x2k9-a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6"
		nanoTok   = "V1StGXR8_Z5jdHi6B-myT"
	)
	tokPaths := []string{
		"/reset/" + hexTok,
		"/invite/" + jwtTok,
		"/share/" + uuidTok,
		"/magic/" + b64urlTok,
		"/pw/" + djangoTok,
		"/doc/" + nanoTok,
	}
	tokLogs := crowd()
	for _, who := range []string{"ta", "tb"} {
		for i, path := range tokPaths {
			tokLogs = append(tokLogs, get(who, path, 200, time.Duration(i)*time.Second))
		}
	}
	pt := pair(Analyze(tokLogs, Options{}), "ta", "tb")
	if pt == nil {
		t.Fatal("expected rare token paths to connect")
	}
	rendered := fmt.Sprint(pt.Evidence)
	for _, secret := range []string{hexTok, jwtTok, uuidTok, b64urlTok, djangoTok, nanoTok} {
		if strings.Contains(rendered, secret) {
			t.Errorf("token %q leaked into report examples: %s", secret, rendered)
		}
		if got := redactPathTokens("/p/" + secret); got != "/p/[redacted]" {
			t.Errorf("redactPathTokens(%q) = %q, want /p/[redacted]", secret, got)
		}
	}
	for _, plain := range []string{"/posts/my-2026-annual-security-report-v2", "/self.logs/access.log.2026-12-08.gz"} {
		if got := redactPathTokens(plain); got != plain {
			t.Errorf("plain path masked: %q -> %q", plain, got)
		}
	}

	// 7. Loading many static JS/CSS assets must not push an ordinary browser over maxFocusedPaths.
	assetLogs := slices.Clone(logs)
	for _, who := range []string{"a", "b"} {
		for i := range 60 {
			assetLogs = append(assetLogs, get(who, fmt.Sprintf("/assets/chunk-%d.js", i), 200, time.Duration(i)*time.Millisecond))
		}
	}
	if p := pair(Analyze(assetLogs, Options{}), "a", "b"); p == nil {
		t.Fatal("static assets pushed focused visitors over maxFocusedPaths")
	}
}

package link

import (
	"cmp"
	"fmt"
	"slices"
	"strings"
	"time"
)

// Request is one logged request.
type Request struct {
	Time time.Time `json:"time"`
	// Source is whatever the caller already treats as one visitor, such as a
	// device ID or an IP address. Traits of everybody behind it are combined.
	Source string `json:"source"`
	// Method is the HTTP request method (for example "GET" or "HEAD"), if logged.
	Method string `json:"method,omitempty"`
	// URI is the request target exactly as received, including the query.
	URI string `json:"uri"`
	// Status is the response status, or 0 when it was not logged.
	Status int `json:"status,omitempty"`
	// Blocked reports that a security product refused the request.
	Blocked bool `json:"blocked,omitempty"`
	// Referer is the Referer header value, if logged. A "Referer" entry in Header is also used.
	Referer string `json:"referer,omitempty"`
	// Header holds request headers, and Body the request body. Both are optional.
	Header map[string]string `json:"header,omitempty"`
	Body   string            `json:"body,omitempty"`
}

// Relation says how strongly two sources are connected.
type Relation string

const (
	// Common means the sources share something rare on this site. People who
	// read the same tutorial or share a tool can do so too.
	Common Relation = "common"
	// Likely means one source brought back a marker issued to the other. It
	// speaks for one task or crew, not for one person.
	Likely Relation = "likely_linked"
)

// Kind names a type of evidence.
type Kind string

const (
	Marker         Kind = "marker"
	Callback       Kind = "callback"
	Referer        Kind = "referer"
	Payload        Kind = "payload"
	Parameter      Kind = "parameter"
	ParameterOrder Kind = "parameter_order"
	HeaderName     Kind = "header_name"
	MissingPath    Kind = "missing_path"
	RarePath       Kind = "rare_path"
)

// kindOrder lists kinds from most to least telling; it fixes the output order.
var kindOrder = []Kind{Marker, Callback, Referer, Payload, Parameter, ParameterOrder, HeaderName, MissingPath, RarePath}

// Evidence is one kind of thing two sources have in common. However many values
// match, a kind is reported once: a single script can carry all of them.
type Evidence struct {
	Kind Kind `json:"kind"`
	// Count is the number of shared values, and Examples the rarest of them.
	Count    int      `json:"count"`
	Examples []string `json:"examples"`
	// Sources is how many sources on this site have the first example.
	Sources int    `json:"sources"`
	Text    string `json:"text"`

	// strong evidence makes the relation Likely.
	strong bool
}

// Pair is two connected sources and the reasons.
type Pair struct {
	A        string     `json:"a"`
	B        string     `json:"b"`
	Relation Relation   `json:"relation"`
	Evidence []Evidence `json:"evidence"`
	// Overlap reports that both were active at the same time, which speaks
	// against one person but not against one crew. Requests that merely carry the
	// same timestamp do not count, since their order is unknown.
	Overlap bool `json:"overlap"`
}

// Report is the result of Analyze. Sources that are not in Pairs are not proven
// unrelated: there was not enough evidence to connect them.
type Report struct {
	Requests int    `json:"requests"`
	Sources  int    `json:"sources"`
	Pairs    []Pair `json:"pairs"`
	// Notes lists what could not be judged and why.
	Notes []string `json:"notes,omitempty"`
}

// Options tunes Analyze. The zero value is ready to use.
type Options struct {
	// MaxSources is the largest number of sources that may have a value for it
	// to count as rare. Default 3.
	MaxSources int
	// MinSources is how many sources the logs need before rarity means
	// anything. Below it only markers are reported. Default 200.
	MinSources int
	// Markers maps an unguessable value this site issued to the source it was
	// issued to. Use values that visitors have no reason to pass on: not links
	// people share, and not sequential IDs. Values under 16 letters and digits
	// are ignored.
	Markers map[string]string
	// Public lists paths, parameter names, header names, payloads and hosts from
	// public tools and wordlists. They are never evidence.
	Public []string
	// SiteHosts lists this site's own hosts, which are never callbacks.
	SiteHosts []string
}

const (
	maxExamples = 3
	// minMissingPaths is how many missing paths two sources must share. A few are
	// dead links and names every scanner tries; a wordlist shows in numbers.
	minMissingPaths = 5
	// minRarePaths and minRareDirs bound shared rare served paths so that a short
	// tutorial or a single-directory mirror does not connect unrelated visitors.
	minRarePaths = 4
	minRareDirs  = 2
	// maxFocusedPaths excludes broad crawlers (more than 50 distinct non-asset
	// content paths) from RarePath matching.
	maxFocusedPaths = 50
)

type trait struct {
	kind  Kind
	value string
}

type source struct {
	name   string
	times  []time.Time
	traits map[trait]bool
	// paths holds every requested path, and whether the site ever served it.
	paths map[string]bool
	// contentPaths counts distinct non-subresource served paths (for RarePath focus checks).
	contentPaths int
}

type pairKey struct{ a, b string }

// Analyze connects the sources in requests. The input order does not matter.
func Analyze(requests []Request, opts Options) Report {
	opts.MaxSources = cmp.Or(opts.MaxSources, 3)
	opts.MinSources = cmp.Or(opts.MinSources, 200)

	requests = slices.Clone(requests)
	slices.SortStableFunc(requests, func(a, b Request) int { return a.Time.Compare(b.Time) })

	x := newExtractor(opts)
	sources := map[string]*source{}
	var hasStatus, hasHeader, hasBody bool
	for _, r := range requests {
		s := sources[r.Source]
		if s == nil {
			s = &source{name: r.Source, traits: map[trait]bool{}, paths: map[string]bool{}}
			sources[r.Source] = s
		}
		s.times = append(s.times, r.Time)
		x.add(s, r)
		hasStatus = hasStatus || r.Status != 0 || r.Blocked
		hasHeader = hasHeader || len(r.Header) > 0
		hasBody = hasBody || r.Body != ""
	}

	report := Report{Requests: len(requests), Sources: len(sources), Pairs: []Pair{}}
	if !hasStatus {
		report.Notes = append(report.Notes, "no response status: private wordlists were not checked")
	}
	if !hasHeader {
		report.Notes = append(report.Notes, "no request headers: header names, and markers and callbacks in headers, were not checked")
	}
	if !hasBody {
		report.Notes = append(report.Notes, "no request bodies: only the request target was checked for parameters and payloads")
	}

	found := map[pairKey]map[Kind]Evidence{}
	add := func(a, b string, e Evidence) {
		if a > b {
			a, b = b, a
		}
		key := pairKey{a, b}
		if found[key] == nil {
			found[key] = map[Kind]Evidence{}
		}
		if old, ok := found[key][e.Kind]; !ok || e.strong && !old.strong {
			found[key][e.Kind] = e
		}
	}

	x.linkMarkers(sources, opts.MaxSources, add)
	if len(sources) < opts.MinSources {
		report.Notes = append(report.Notes, fmt.Sprintf(
			"only %d sources, %d needed: what is rare on this site cannot be judged, so only markers were checked",
			len(sources), opts.MinSources))
	} else {
		linkRare(sources, opts.MaxSources, add)
	}

	for key, kinds := range found {
		a, b := sources[key.a], sources[key.b]
		p := Pair{A: key.a, B: key.b, Relation: Common, Overlap: interleaved(a.times, b.times) || interleaved(b.times, a.times)}
		for _, kind := range kindOrder {
			e, ok := kinds[kind]
			if !ok {
				continue
			}
			p.Evidence = append(p.Evidence, e)
			if e.strong {
				p.Relation = Likely
			}
		}
		report.Pairs = append(report.Pairs, p)
	}
	slices.SortFunc(report.Pairs, func(a, b Pair) int {
		if a.Relation != b.Relation {
			if a.Relation == Likely {
				return -1
			}
			return 1
		}
		return cmp.Or(
			cmp.Compare(len(b.Evidence), len(a.Evidence)),
			cmp.Compare(a.A, b.A),
			cmp.Compare(a.B, b.B),
		)
	})
	return report
}

// linkRare connects sources through values that few sources have.
func linkRare(sources map[string]*source, maxSources int, add func(a, b string, e Evidence)) {
	holders := map[trait][]string{}
	visitors := map[string]int{}
	served := map[string]bool{}
	for name, s := range sources {
		for t := range s.traits {
			holders[t] = append(holders[t], name)
		}
		for path, ok := range s.paths {
			visitors[path]++
			served[path] = served[path] || ok
		}
	}

	shared := map[pairKey]map[Kind][]string{}
	for t, names := range holders {
		if len(names) < 2 || len(names) > maxSources {
			continue
		}
		// Somebody who is blocked is refused pages that exist.
		if t.kind == MissingPath && (served[t.value] || visitors[t.value] > maxSources) {
			continue
		}
		if t.kind == RarePath && visitors[t.value] > maxSources {
			continue
		}
		if t.kind == Referer && len(holders[trait{refererDomain, refererBaseDomain(t.value)}]) > maxSources {
			continue
		}
		if t.kind == Parameter || t.kind == ParameterOrder {
			// On a page hardly anybody opens, its normal parameters are rare too.
			path, rest, _ := strings.Cut(t.value, "?")
			if visitors[path] <= maxSources {
				continue
			}
			if t.kind == Parameter && len(holders[trait{parameterName, rest}]) > maxSources {
				continue
			}
			// An odd parameter makes every order with it odd; count that once.
			if t.kind == ParameterOrder && len(holders[trait{parameterSet, path + "?" + sortedNames(rest)}]) <= maxSources {
				continue
			}
		}
		if t.kind == parameterName || t.kind == parameterSet || t.kind == refererDomain {
			continue
		}
		slices.Sort(names)
		for i, a := range names {
			for _, b := range names[i+1:] {
				key := pairKey{a, b}
				if shared[key] == nil {
					shared[key] = map[Kind][]string{}
				}
				shared[key][t.kind] = append(shared[key][t.kind], t.value)
			}
		}
	}

	for key, kinds := range shared {
		for kind, values := range kinds {
			if kind == MissingPath && len(values) < minMissingPaths {
				continue
			}
			if kind == RarePath && !qualifiesRarePaths(values, sources[key.a], sources[key.b]) {
				continue
			}
			if kind == Callback {
				values = longestHosts(values)
			}
			slices.SortFunc(values, func(a, b string) int {
				return cmp.Or(
					cmp.Compare(len(holders[trait{kind, a}]), len(holders[trait{kind, b}])),
					cmp.Compare(a, b),
				)
			})
			e := Evidence{Kind: kind, Count: len(values), Sources: len(holders[trait{kind, values[0]}])}
			for _, v := range values[:min(len(values), maxExamples)] {
				if kind == RarePath || kind == MissingPath {
					v = redactPathTokens(v)
				}
				e.Examples = append(e.Examples, clip(v))
			}
			e.Text = fmt.Sprintf("%s %q; %d of %d sources on this site did", phrase[kind], e.Examples[0], e.Sources, len(sources))
			if e.Count > 1 {
				e.Text += fmt.Sprintf("; %d such values shared", e.Count)
			}
			add(key.a, key.b, e)
		}
	}
}

// interleaved reports whether b was active in the middle of a's activity.
func interleaved(a, b []time.Time) bool {
	const pause = 10 * time.Minute
	i := 0
	for _, at := range b {
		for i < len(a) && !a[i].After(at) {
			i++
		}
		if i > 0 && i < len(a) && a[i].Sub(a[i-1]) <= pause {
			return true
		}
	}
	return false
}

var phrase = map[Kind]string{
	Callback:       "both pointed requests at the outside host",
	Referer:        "both arrived from the outside site",
	Payload:        "both sent the payload",
	Parameter:      "both used the parameter",
	ParameterOrder: "both wrote the parameters in the order",
	HeaderName:     "both sent the header",
	MissingPath:    "both asked for the missing path",
	RarePath:       "both fetched the rare path",
}

func qualifiesRarePaths(values []string, a, b *source) bool {
	if len(values) < minRarePaths {
		return false
	}
	if a.contentPaths > maxFocusedPaths || b.contentPaths > maxFocusedPaths {
		return false
	}
	dirs := map[string]bool{}
	for _, p := range values {
		dirs[topDir(p)] = true
		if len(dirs) >= minRareDirs {
			return true
		}
	}
	return false
}

// topDir returns the top-level directory segment of a URL path (for example "/dns" for
// "/dns/a.gz", or "/" for "/index.html") so recursive mirrors of one subtree count as one area.
func topDir(path string) string {
	trimmed := strings.TrimLeft(path, "/")
	head, _, hasSlash := strings.Cut(trimmed, "/")
	if !hasSlash || head == "" {
		return "/"
	}
	return "/" + head
}

func clip(s string) string {
	const limit = 120
	if r := []rune(s); len(r) > limit {
		return string(r[:limit]) + "…"
	}
	return s
}

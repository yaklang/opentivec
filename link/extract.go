package link

import (
	"encoding/json"
	"fmt"
	"maps"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strings"
)

// These kinds only support the rarity checks of Parameter and ParameterOrder.
const (
	parameterName Kind = "parameter_name"
	parameterSet  Kind = "parameter_set"
)

const (
	minMarkerLength  = 16
	minPayloadLength = 6
	maxHostLength    = 253
)

var (
	hostInURL = regexp.MustCompile(`(?i)[a-z][a-z0-9+.-]*://(?:[^/\s"'<>@?#]*@)?([a-z0-9._-]+)`)
	word      = regexp.MustCompile(`[A-Za-z0-9]+`)
)

// commonParameters are added to links by advertising and analytics products.
var commonParameters = []string{"gclid", "fbclid", "msclkid", "yclid", "ttclid", "dclid", "igshid", "mc_cid", "mc_eid", "_ga", "_gl", "spm"}

// callbackServices are public services: the name in front of them identifies a
// user, the service itself does not.
var callbackServices = []string{
	"oast.fun", "oast.live", "oast.me", "oast.online", "oast.pro", "oast.site", "interact.sh",
	"oastify.com", "burpcollaborator.net", "dnslog.cn", "ceye.io", "webhook.site", "requestbin.net",
	"ngrok.io", "ngrok.app", "ngrok-free.app", "trycloudflare.com",
}

type parameter struct{ name, value string }

type extractor struct {
	public    map[string]bool
	siteHosts []string
	markers   map[string]string          // normalized marker to the issued value
	issued    map[string]string          // issued value to source
	replayed  map[string]map[string]bool // issued value to sources that sent it
}

func newExtractor(opts Options) *extractor {
	x := &extractor{
		public:   map[string]bool{},
		markers:  map[string]string{},
		issued:   opts.Markers,
		replayed: map[string]map[string]bool{},
	}
	for _, list := range [][]string{opts.Public, commonParameters, callbackServices} {
		for _, v := range list {
			x.public[strings.ToLower(v)] = true
		}
	}
	for _, h := range opts.SiteHosts {
		x.siteHosts = append(x.siteHosts, strings.ToLower(h))
	}
	for value := range opts.Markers {
		if key := longestWord(value); len(key) >= minMarkerLength {
			x.markers[key] = value
		}
	}
	return x
}

func (x *extractor) add(s *source, r Request) {
	path, query, _ := strings.Cut(r.URI, "?")
	// Requests in proxy form name the site itself in front of the path.
	if _, rest, ok := strings.Cut(path, "://"); ok && !strings.HasPrefix(path, "/") {
		_, rest, _ = strings.Cut(rest, "/")
		path = "/" + rest
	}
	s.paths[path] = s.paths[path] || r.Status >= 200 && r.Status < 400
	missing := r.Blocked || r.Status == 404 || r.Status == 403
	if missing {
		x.keep(s, MissingPath, path)
	}
	s.visit(path, r, missing)

	x.parameters(s, path, formParameters(query))
	x.parameters(s, path, bodyParameters(r.Body))

	texts := []string{r.URI, r.Body}
	for name, value := range r.Header {
		x.keep(s, HeaderName, strings.ToLower(name))
		texts = append(texts, value)
		// Browsers put the addresses of ordinary pages in these.
		if !slices.Contains([]string{"referer", "origin", "user-agent", "host"}, strings.ToLower(name)) {
			x.callbacks(s, value)
		}
	}
	if len(x.markers) == 0 {
		return
	}
	for _, text := range texts {
		for _, w := range word.FindAllString(text, -1) {
			if value, ok := x.markers[w]; ok && (strings.Contains(text, value) || strings.Contains(unescape(text), value)) {
				if x.replayed[value] == nil {
					x.replayed[value] = map[string]bool{}
				}
				x.replayed[value][s.name] = true
			}
		}
	}
}

func (x *extractor) keep(s *source, kind Kind, value string) {
	if value != "" && !x.public[strings.ToLower(value)] {
		s.traits[trait{kind, value}] = true
	}
}

func (x *extractor) parameters(s *source, path string, params []parameter) {
	var names []string
	seen := map[string]bool{}
	for _, p := range params {
		if p.name == "" {
			continue
		}
		if !seen[p.name] {
			seen[p.name] = true
			names = append(names, p.name)
		}
		if lower := strings.ToLower(p.name); !x.public[lower] && !strings.HasPrefix(lower, "utm_") {
			s.traits[trait{Parameter, path + "?" + p.name}] = true
			s.traits[trait{parameterName, p.name}] = true
		}
		if secretName(p.name) {
			continue
		}
		x.callbacks(s, p.value)
		if len(p.value) >= minPayloadLength && strings.ContainsAny(p.value, "<>'\"`;|$(){}\\") {
			x.keep(s, Payload, p.value)
		}
	}
	if len(names) >= 3 {
		order := strings.Join(names, "&")
		s.traits[trait{ParameterOrder, path + "?" + order}] = true
		s.traits[trait{parameterSet, path + "?" + sortedNames(order)}] = true
	}
}

// callbacks keeps every outside host in text, together with the domains above it,
// because the first label is often random.
func (x *extractor) callbacks(s *source, text string) {
	for _, m := range hostInURL.FindAllStringSubmatch(text, -1) {
		host := strings.Trim(strings.ToLower(m[1]), ".")
		if ip, err := netip.ParseAddr(host); err == nil {
			if ip.IsGlobalUnicast() && !ip.IsPrivate() {
				x.keep(s, Callback, host)
			}
			continue
		}
		if len(host) > maxHostLength || x.ownHost(host) {
			continue
		}
		labels := strings.Split(host, ".")
		for i := 0; i+2 <= len(labels); i++ {
			// Two labels such as com.cn or co.uk are a registry, not somebody's domain.
			if i+2 == len(labels) && len(labels[i]) <= 3 && len(labels[i+1]) == 2 {
				continue
			}
			x.keep(s, Callback, strings.Join(labels[i:], "."))
		}
	}
}

func (x *extractor) ownHost(host string) bool {
	return slices.ContainsFunc(x.siteHosts, func(own string) bool {
		return host == own || strings.HasSuffix(host, "."+own)
	})
}

// linkMarkers connects everybody who holds the same marker. Only a marker that
// came back from few sources is strong, and only towards its owner: the others
// may have found it in the same place.
func (x *extractor) linkMarkers(sources map[string]*source, maxSources int, add func(a, b string, e Evidence)) {
	for _, value := range slices.Sorted(maps.Keys(x.replayed)) {
		by := x.replayed[value]
		owner := x.issued[value]
		var others []string
		for name := range by {
			if name != owner {
				others = append(others, name)
			}
		}
		slices.Sort(others)
		if len(others) > 10*maxSources {
			continue
		}
		for i, b := range others {
			if sources[owner] != nil {
				add(owner, b, Evidence{
					Kind: Marker, Count: 1, Examples: []string{clip(value)}, Sources: len(others) + 1,
					Text:   fmt.Sprintf("%s sent a marker this site had issued to %s; sources other than the owner that sent it: %d", b, owner, len(others)),
					strong: len(others)+1 <= maxSources,
				})
			}
			for _, c := range others[i+1:] {
				add(b, c, Evidence{
					Kind: Marker, Count: 1, Examples: []string{clip(value)}, Sources: len(others) + 1,
					Text: fmt.Sprintf("both sent a marker this site had issued to %s; sources other than the owner that sent it: %d", owner, len(others)),
				})
			}
		}
	}
}

// formParameters keeps the order and spelling that url.ParseQuery loses.
func formParameters(query string) []parameter {
	var out []parameter
	for _, part := range strings.Split(query, "&") {
		name, value, _ := strings.Cut(part, "=")
		if name != "" {
			out = append(out, parameter{unescape(name), unescape(value)})
		}
	}
	return out
}

func bodyParameters(body string) []parameter {
	body = strings.TrimSpace(body)
	if !strings.HasPrefix(body, "{") {
		if strings.ContainsAny(body, "\r\n<") || !strings.Contains(body, "=") {
			return nil
		}
		return formParameters(body)
	}
	dec := json.NewDecoder(strings.NewReader(body))
	if _, err := dec.Token(); err != nil {
		return nil
	}
	var out []parameter
	for dec.More() {
		name, err := dec.Token()
		if err != nil {
			return out
		}
		var value json.RawMessage
		if err := dec.Decode(&value); err != nil {
			return out
		}
		p := parameter{name: name.(string)}
		_ = json.Unmarshal(value, &p.value) // only strings can be payloads
		out = append(out, p)
	}
	return out
}

func unescape(s string) string {
	if v, err := url.QueryUnescape(s); err == nil {
		return v
	}
	return s
}

func secretName(name string) bool {
	name = strings.ToLower(name)
	return slices.ContainsFunc([]string{"pass", "pwd", "secret", "token", "key", "auth", "session", "cookie"},
		func(part string) bool { return strings.Contains(name, part) })
}

func sortedNames(order string) string {
	names := strings.Split(order, "&")
	slices.Sort(names)
	return strings.Join(names, "&")
}

func longestWord(s string) string {
	var longest string
	for _, w := range word.FindAllString(s, -1) {
		if len(w) > len(longest) {
			longest = w
		}
	}
	return longest
}

// longestHosts drops a domain when a name below it is shared as well.
func longestHosts(hosts []string) []string {
	parents := map[string]bool{}
	for _, h := range hosts {
		for _, parent, ok := strings.Cut(h, "."); ok; _, parent, ok = strings.Cut(parent, ".") {
			parents[parent] = true
		}
	}
	return slices.DeleteFunc(slices.Clone(hosts), func(h string) bool { return parents[h] })
}

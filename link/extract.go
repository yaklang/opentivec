package link

import (
	"cmp"
	"encoding/json"
	"fmt"
	"maps"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strings"
)

// These kinds only support the rarity checks of Parameter, ParameterOrder and Referer.
const (
	parameterName Kind = "parameter_name"
	parameterSet  Kind = "parameter_set"
	refererDomain Kind = "referer_domain"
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
	"github.io", "gitlab.io", "vercel.app", "netlify.app", "pages.dev", "workers.dev", "herokuapp.com",
	"web.app", "firebaseapp.com", "onrender.com", "cloudfront.net", "azurewebsites.net", "blogspot.com",
	"cn.com", "uk.com", "us.com", "eu.org",
}

// wholeHosts name customers at varying depth, so only the full host tells anything.
var wholeHosts = []string{".amazonaws.com", ".aliyuncs.com", ".myqcloud.com", ".windows.net", ".googleapis.com"}

// registries are second-level labels under country domains that anybody can
// register names under.
var registries = []string{"com", "net", "org", "gov", "edu", "mil", "ac", "co", "or", "ne", "go"}

// commonReferers are public search engines, social networks, link shorteners and
// large developer/news sites that send unrelated visitors to the same pages.
var commonReferers = []string{
	"bing.com", "baidu.com", "duckduckgo.com", "yahoo.com", "yandex.ru", "yandex.com",
	"sogou.com", "so.com", "ecosia.org", "search.brave.com", "kagi.com", "naver.com", "daum.net",
	"chatgpt.com", "openai.com", "claude.ai", "perplexity.ai",
	"t.co", "twitter.com", "x.com", "facebook.com", "instagram.com", "linkedin.com",
	"reddit.com", "news.ycombinator.com", "youtube.com", "youtu.be", "wikipedia.org",
	"github.com", "gitlab.com", "bitbucket.org", "stackoverflow.com", "medium.com",
	"substack.com", "dev.to", "lobste.rs", "producthunt.com", "discord.com", "t.me",
	"quora.com", "pinterest.com", "tiktok.com", "threads.net", "bsky.app", "mastodon.social",
	"zhihu.com", "weibo.com", "bilibili.com", "csdn.net", "juejin.cn", "cnblogs.com",
	"v2ex.com", "jianshu.com", "qq.com", "douban.com",
	"bit.ly", "tinyurl.com", "ow.ly", "buff.ly", "linktr.ee",
}

// subresourceExtensions are page assets fetched automatically by browsers when loading a page.
var subresourceExtensions = []string{
	".css", ".js", ".mjs", ".map",
	".png", ".jpg", ".jpeg", ".gif", ".webp", ".svg", ".ico", ".avif", ".bmp",
	".woff", ".woff2", ".ttf", ".otf", ".eot",
	".mp4", ".webm", ".mp3", ".ogg", ".wav", ".vtt", ".wasm", ".webmanifest", ".m3u8",
}

var (
	secretName = regexp.MustCompile(`(?i)pass|pwd|secret|token|sess|cookie|cred|authoriz|api_?key|(?:^|[_-])(?:pw|key|auth|sid|pin|otp)$`)
	// secretInText finds a secret written inside a larger value, such as a query
	// or an address with a login.
	secretInText = regexp.MustCompile(`(?i)(?:pass|pwd|secret|token|sess|cookie|cred|api_?key)[a-z_]*["'\\]*\s*[:=]|://[^/\s@]*:[^/\s@]*@`)
)

type parameter struct {
	name, value string
	// bare means the name stood without "=".
	bare bool
}

type extractor struct {
	public    map[string]bool
	siteHosts []string
	markers   map[string][]string        // a word of the marker to the issued values
	issued    map[string]string          // issued value to source
	replayed  map[string]map[string]bool // issued value to sources that sent it
}

func newExtractor(opts Options) *extractor {
	x := &extractor{
		public:   map[string]bool{},
		markers:  indexMarkers(opts.Markers),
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
	} else if (r.Status == 200 || r.Status == 206) && isReadMethod(r.Method) && !isSubresource(path) {
		before := s.traits[trait{RarePath, path}]
		x.keep(s, RarePath, path)
		if !before && s.traits[trait{RarePath, path}] {
			s.contentPaths++
		}
	}

	x.parameters(s, path, formParameters(query))
	x.parameters(s, path, bodyParameters(r.Body))

	texts := []string{r.URI, r.Body}
	referer := r.Referer
	for name, value := range r.Header {
		lower := strings.ToLower(name)
		x.keep(s, HeaderName, lower)
		texts = append(texts, value)
		if lower == "referer" && referer == "" {
			referer = value
		}
		// Browsers put the addresses of ordinary pages in these.
		if !slices.Contains([]string{"referer", "origin", "user-agent", "host"}, lower) {
			x.callbacks(s, value)
		}
	}
	if referer != "" {
		if r.Referer != "" {
			texts = append(texts, referer)
		}
		x.referer(s, referer)
	}
	if len(x.markers) == 0 {
		return
	}
	for _, text := range texts {
		x.findMarkers(s, text)
		if plain := unescape(text); plain != text {
			x.findMarkers(s, plain)
		}
	}
}

func (x *extractor) findMarkers(s *source, text string) {
	seen := map[string]bool{}
	for _, w := range word.FindAllString(text, -1) {
		values := x.markers[w]
		if len(values) == 0 || seen[w] {
			continue
		}
		seen[w] = true
		for _, value := range values {
			if !x.replayed[value][s.name] && strings.Contains(text, value) {
				if x.replayed[value] == nil {
					x.replayed[value] = map[string]bool{}
				}
				x.replayed[value][s.name] = true
			}
		}
	}
}

// indexMarkers files every marker under its least common word: signed tokens
// share their header, so the longest word may be the same for all of them.
func indexMarkers(markers map[string]string) map[string][]string {
	count := map[string]int{}
	for value := range markers {
		for _, w := range word.FindAllString(value, -1) {
			count[w]++
		}
	}
	index := map[string][]string{}
	for value := range markers {
		var key, longest string
		for _, w := range word.FindAllString(value, -1) {
			if len(w) > len(longest) {
				longest = w
			}
			if key == "" || count[w] < count[key] || count[w] == count[key] && len(w) > len(key) {
				key = w
			}
		}
		if len(longest) >= minMarkerLength {
			index[key] = append(index[key], value)
		}
	}
	return index
}

func (x *extractor) keep(s *source, kind Kind, value string) {
	if value != "" && !x.public[strings.ToLower(value)] {
		s.traits[trait{kind, value}] = true
	}
}

func (x *extractor) parameters(s *source, path string, params []parameter) {
	var names []string
	seen := map[string]bool{}
	allPublic, afterSecret := true, false
	for _, p := range params {
		if p.name == "" {
			continue
		}
		// An unescaped & cuts a password in two and makes the rest look like a name.
		if p.bare && afterSecret {
			continue
		}
		afterSecret = secretName.MatchString(p.name)
		if !seen[p.name] {
			seen[p.name] = true
			names = append(names, p.name)
		}
		if lower := strings.ToLower(p.name); !x.public[lower] && !strings.HasPrefix(lower, "utm_") {
			allPublic = false
			s.traits[trait{Parameter, path + "?" + p.name}] = true
			s.traits[trait{parameterName, p.name}] = true
		}
		if afterSecret {
			continue
		}
		x.callbacks(s, p.value)
		if len(p.value) >= minPayloadLength && strings.ContainsAny(p.value, "<>'\"`;|$(){}\\") && !secretInText.MatchString(p.value) {
			x.keep(s, Payload, p.value)
		}
	}
	if len(names) >= 3 && !allPublic {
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
		if slices.ContainsFunc(wholeHosts, func(h string) bool { return strings.HasSuffix(host, h) }) {
			x.keep(s, Callback, host)
			continue
		}
		labels := strings.Split(host, ".")
		for i := 0; i+2 <= len(labels); i++ {
			// com.cn or co.uk is nobody's own domain.
			if i+2 == len(labels) && len(labels[i+1]) == 2 && slices.Contains(registries, labels[i]) {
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

func (x *extractor) referer(s *source, raw string) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") {
		return
	}
	host := strings.Trim(strings.ToLower(u.Hostname()), ".")
	if host == "" || len(host) > maxHostLength || x.ownHost(host) {
		return
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		if ip.IsGlobalUnicast() && !ip.IsPrivate() && !x.public[host] {
			s.traits[trait{Referer, host}] = true
			s.traits[trait{refererDomain, host}] = true
		}
		return
	}
	if !strings.Contains(host, ".") || isCommonReferer(host) {
		return
	}
	base := refererBaseDomain(host)
	if x.public[host] || x.public[base] {
		return
	}
	s.traits[trait{Referer, host}] = true
	s.traits[trait{refererDomain, base}] = true
}

func isCommonReferer(host string) bool {
	if slices.ContainsFunc(commonReferers, func(pub string) bool {
		return host == pub || strings.HasSuffix(host, "."+pub)
	}) {
		return true
	}
	// Match regional search/portal domains such as google.co.in, google.com.br, search.yahoo.co.jp.
	base := refererBaseDomain(host)
	brand, _, ok := strings.Cut(base, ".")
	return ok && slices.Contains([]string{"google", "yahoo", "bing", "yandex", "amazon"}, brand)
}

func isReadMethod(method string) bool {
	if method == "" {
		return true
	}
	m := strings.ToUpper(method)
	return m == "GET" || m == "HEAD"
}

func isSubresource(path string) bool {
	lower := strings.ToLower(path)
	return slices.ContainsFunc(subresourceExtensions, func(ext string) bool {
		return strings.HasSuffix(lower, ext)
	})
}

// redactPathTokens masks path segments that look like JWTs or high-entropy bearer/reset tokens so
// live URLs are not printed verbatim in reports.
func redactPathTokens(path string) string {
	parts := strings.Split(path, "/")
	changed := false
	for i, seg := range parts {
		if looksLikeTokenSegment(seg) {
			parts[i] = "[redacted]"
			changed = true
		}
	}
	if !changed {
		return path
	}
	return strings.Join(parts, "/")
}

var uuidSegment = regexp.MustCompile(`(?i)^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

func looksLikeTokenSegment(seg string) bool {
	if len(seg) < 20 {
		return false
	}
	if strings.HasPrefix(seg, "eyJ") && strings.Count(seg, ".") == 2 {
		return true
	}
	if uuidSegment.MatchString(seg) {
		return true
	}
	// Ordinary filenames with extensions (e.g. access.log.2026-12-08.gz) are not bearer tokens.
	if strings.Contains(seg, ".") {
		return false
	}
	// Check individual '-'/'_' sub-segments (catches Django-style prefix-<hex32> tokens).
	for _, part := range strings.FieldsFunc(seg, func(r rune) bool { return r == '-' || r == '_' }) {
		if len(part) >= 20 && isDenseToken(part, false) {
			return true
		}
	}
	// Check whole segment stripped of '-'/'_' (catches base64url and 21-char nanoid without matching lowercase slugs).
	stripped := strings.NewReplacer("-", "", "_", "").Replace(seg)
	return len(stripped) >= 16 && isDenseToken(stripped, true)
}

func isDenseToken(s string, requireMixedCase bool) bool {
	var digits, upper, lower, hexChars, other int
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= '0' && c <= '9':
			digits++
			hexChars++
		case c >= 'a' && c <= 'f':
			lower++
			hexChars++
		case c >= 'A' && c <= 'F':
			upper++
			hexChars++
		case c >= 'a' && c <= 'z':
			lower++
		case c >= 'A' && c <= 'Z':
			upper++
		default:
			other++
		}
	}
	if other > 0 || digits == 0 || (upper+lower) == 0 {
		return false
	}
	if hexChars == len(s) && len(s) >= 24 {
		return true
	}
	if requireMixedCase {
		return upper > 0 && lower > 0 && digits > 0
	}
	return digits >= 4
}

// refererBaseDomain collapses ordinary subdomains (such as www.site.example and m.site.example)
// onto their registrable domain so a site's own referers or a popular external site are judged
// together, while shared hosting suffixes keep the tenant host intact.
func refererBaseDomain(host string) string {
	if _, err := netip.ParseAddr(host); err == nil {
		return host
	}
	if slices.ContainsFunc(wholeHosts, func(h string) bool { return strings.HasSuffix(host, h) }) {
		return host
	}
	if slices.ContainsFunc(callbackServices, func(svc string) bool {
		return host == svc || strings.HasSuffix(host, "."+svc)
	}) {
		return host
	}
	labels := strings.Split(host, ".")
	if len(labels) <= 2 {
		return host
	}
	if len(labels) >= 3 && len(labels[len(labels)-1]) == 2 && slices.Contains(registries, labels[len(labels)-2]) {
		return strings.Join(labels[len(labels)-3:], ".")
	}
	return strings.Join(labels[len(labels)-2:], ".")
}

// linkMarkers connects everybody who holds the same marker. Only a marker that
// came back from few sources is strong, and only towards its owner: the others
// may have found it in the same place.
func (x *extractor) linkMarkers(sources map[string]*source, maxSources int, add func(a, b string, e Evidence)) {
	type link struct {
		a, b, owner string
		strong      bool
	}
	found := map[link][]string{}
	senders := map[string]int{}
	for value, by := range x.replayed {
		owner := x.issued[value]
		var others []string
		for name := range by {
			if name != owner {
				others = append(others, name)
			}
		}
		senders[value] = len(others)
		if len(others) > 10*maxSources {
			continue
		}
		slices.Sort(others)
		for i, b := range others {
			if sources[owner] != nil {
				l := link{owner, b, owner, len(others) < maxSources}
				found[l] = append(found[l], value)
			}
			for _, c := range others[i+1:] {
				l := link{b, c, owner, false}
				found[l] = append(found[l], value)
			}
		}
	}
	// A pair can share markers of several owners; add keeps the first one.
	links := slices.SortedFunc(maps.Keys(found), func(a, b link) int {
		if a.strong != b.strong {
			if a.strong {
				return -1
			}
			return 1
		}
		return cmp.Or(cmp.Compare(len(found[b]), len(found[a])), cmp.Compare(a.owner, b.owner), cmp.Compare(a.a, b.a), cmp.Compare(a.b, b.b))
	})
	for _, l := range links {
		values := found[l]
		slices.SortFunc(values, func(a, b string) int {
			return cmp.Or(cmp.Compare(senders[a], senders[b]), cmp.Compare(a, b))
		})
		n := senders[values[0]]
		e := Evidence{Kind: Marker, Count: len(values), Sources: n, strong: l.strong}
		for _, v := range values[:min(len(values), maxExamples)] {
			e.Examples = append(e.Examples, clip(v))
		}
		if l.owner == l.a {
			e.Sources++
			e.Text = fmt.Sprintf("%s sent a marker this site had issued to %s; sources other than the owner that sent it: %d", l.b, l.owner, n)
		} else {
			e.Text = fmt.Sprintf("both sent a marker this site had issued to %s; sources other than the owner that sent it: %d", l.owner, n)
		}
		add(l.a, l.b, e)
	}
}

// formParameters keeps the order and spelling that url.ParseQuery loses.
func formParameters(query string) []parameter {
	var out []parameter
	for _, part := range strings.Split(query, "&") {
		name, value, _ := strings.Cut(part, "=")
		if name != "" {
			out = append(out, parameter{unescape(name), unescape(value), !strings.Contains(part, "=")})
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

func sortedNames(order string) string {
	names := strings.Split(order, "&")
	slices.Sort(names)
	return strings.Join(names, "&")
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

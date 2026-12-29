package main

import (
	"cmp"
	"fmt"
	"io"
	"net"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/yaklang/opentivec"
	"github.com/yaklang/opentivec/collect"
	"github.com/yaklang/opentivec/dossier"
	"github.com/yaklang/opentivec/link"
)

const (
	maxRelated = 8
	// maxCarriers is how many visits may bring back one marker before it says
	// little: a visitor may well run the command a few times.
	maxCarriers = 10
)

// entry is one line of the dossier. It goes to the visitor, so it must not tell
// anything about a visit that may be somebody else's.
type entry struct {
	Level string `json:"level"`
	Title string `json:"title"`
	Text  string `json:"text"`
	// At is when it happened, in Unix milliseconds. The page shows it in the visitor's time zone.
	At int64 `json:"at,omitempty"`
}

const (
	kindMachine     = "machine"
	kindFingerprint = "fingerprint"
)

func (v visit) entry() dossier.Visit {
	return dossier.Visit{ID: v.id, Time: v.at, Credential: v.credential, Device: v.device}
}

// credentialOf returns the ID of the signed credential in the request, or "".
func (s *server) credentialOf(r *http.Request) string {
	cookie, err := r.Cookie(opentivec.DefaultDeviceCookieName)
	if err != nil {
		return ""
	}
	claims, _ := opentivec.OpenDeviceTokenClaims(s.secret, opentivec.SiteScope(r.Host), cookie.Value, opentivec.DefaultDeviceLifetime, time.Now())
	return claims.TokenID
}

// carry records a visit that brings back the marker of a page, usually from curl.
func (s *server) carry(w http.ResponseWriter, r *http.Request) {
	marker := r.PathValue("marker")
	facts := factsFrom(r.Context())
	ja4, h2, order := facts.snapshot()
	ip, _, _ := net.SplitHostPort(r.RemoteAddr)
	v := &visit{
		id: newID(), at: time.Now(), ip: ip, uri: r.URL.Path, credential: s.credentialOf(r),
		obs: collect.ObserveRequest(r, collect.WithJA4(ja4), collect.WithH2(h2), collect.WithTCP(facts.syn), collect.WithHeaderOrder(order)),
	}
	s.mu.Lock()
	known := slices.ContainsFunc(s.visits, func(v *visit) bool { return v.marker != "" && v.marker == marker })
	if known {
		s.remember(v)
	}
	s.mu.Unlock()
	if !known {
		http.Error(w, "没有这个标记，可能已经过期。刷新网页拿一条新的。", http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	_, _ = io.WriteString(w, "标记收到了。回到网页，档案里会多出这次访问。\n")
}

// showDossier lets an open page notice visits that came after it.
func (s *server) showDossier(w http.ResponseWriter, r *http.Request) {
	v := s.find(r.PathValue("visit"))
	if v == nil {
		http.NotFound(w, r)
		return
	}
	s.mu.Lock()
	current, all := *v, s.snapshot()
	s.mu.Unlock()
	writeJSON(w, buildDossier(current, all))
}

func buildDossier(v visit, all []visit) []entry {
	visits := make([]dossier.Visit, len(all))
	key := v.entry().Key()
	// Visits that brought back a marker of this visitor.
	carriers := map[string]visit{}
	own := map[string]bool{}
	for _, x := range all {
		if x.marker != "" && x.entry().Key() == key {
			own["/with/"+x.marker] = true
		}
	}
	byDevice := map[string]string{}
	for i, x := range all {
		visits[i] = x.entry()
		if own[x.uri] {
			carriers[x.id] = x
		}
		if x.device != "" && x.credential != "" {
			byDevice[x.device] = x.credential
		}
	}
	ties := markerTies(all)
	for _, x := range all {
		for _, peer := range x.peers {
			ties = append(ties, dossier.Tie{A: x.entry().Key(), B: byDevice[peer], Reason: dossier.Reason{Level: dossier.Possible, Kind: kindMachine}})
		}
	}
	best := closest(v, all)
	if best != nil && best.alike {
		ties = append(ties, dossier.Tie{A: key, B: best.visit.entry().Key(), Reason: dossier.Reason{Level: dossier.Common, Kind: kindFingerprint}})
	}

	d := dossier.Open(key, visits, ties)
	out := []entry{certain(v, d.Visits)}
	for _, r := range d.Related[:min(len(d.Related), maxRelated)] {
		out = append(out, related(v, r, carriers, best))
	}
	if n := len(d.Related) - maxRelated; n > 0 {
		out = append(out, entry{Level: "有共同点", Title: fmt.Sprintf("另有 %d 位访客", n), Text: "关联太多，不逐个列出。"})
	}
	unknown := entry{Level: "不确定", Title: "没有发现别的来访和你有关", Text: "换了机器、网络和浏览器，又没带任何旧东西的话，这里认不出来。"}
	switch {
	case len(d.Related) > 0:
		unknown.Title, unknown.Text = "是不是同一个人", "上面除了“确定”，都只说明有关联。没有证据说明是同一个人。"
	case len(v.stun) == 0:
		unknown.Title = "有没有用别的浏览器来过"
		unknown.Text = "浏览器没有给出 UDP 出口（STUN）：可能禁用了 WebRTC，或者走代理时不用 UDP。这样换了浏览器就认不出。"
	}
	return append(out, unknown)
}

func certain(v visit, own []dossier.Visit) entry {
	if v.credential == "" {
		return entry{Level: "确定", Title: "只有这一次", Text: "浏览器还没有凭据，没法和别的来访对上。"}
	}
	n := slices.IndexFunc(own, func(x dossier.Visit) bool { return x.ID == v.id })
	if n <= 0 {
		return entry{Level: "确定", Title: "这个浏览器第 1 次来", Text: "已经给它发了签名凭据，下次凭这个认。"}
	}
	text := "带着同一张签名凭据。上一次是 " + ago(v.at.Sub(own[n-1].Time))
	if n > 1 {
		text += "，第一次是 " + ago(v.at.Sub(own[0].Time))
	}
	return entry{Level: "确定", Title: fmt.Sprintf("这个浏览器第 %d 次来", n+1), Text: text + "。"}
}

func related(v visit, r dossier.Related, carriers map[string]visit, best *match) entry {
	out := entry{Level: "有共同点"}
	if r.Level == dossier.Possible {
		out.Level = "可能"
	}
	var texts []string
	for _, reason := range r.Reasons {
		title, text := "", ""
		switch reason.Kind {
		case string(link.Marker):
			title, text, out.At = carried(v, r.Visits, carriers)
		case kindMachine:
			title = "同一台机器上的另一个浏览器，或者清过 Cookie 的这一个"
			text = "UDP 出口、系统平台、时区和屏幕都一致。同一网络里配置相同的两台机器也会这样。"
		case dossier.Recovered:
			title = "丢过凭据的这个浏览器"
			text = "设备编号是靠指纹找回的，不能排除是配置相同的另一台机器。"
		case kindFingerprint:
			title = "一位指纹很像的旧访客"
			text = fmt.Sprintf("%d 项特征可比，%d 项相同，加权相似度 %.0f%%。型号和配置相同的机器也会这样。", best.common, best.equal, best.share*100)
		}
		out.Title = cmp.Or(out.Title, title)
		if text != "" {
			texts = append(texts, text)
		}
	}
	out.Text = strings.Join(texts, "")
	return out
}

// carried describes the latest visit that brought back a marker of v. The marker
// is the visitor's own, so that visit may be described.
func carried(v visit, visits []dossier.Visit, carriers map[string]visit) (title, text string, at int64) {
	for _, x := range slices.Backward(visits) {
		c, ok := carriers[x.ID]
		if !ok {
			continue
		}
		client := cmp.Or(before(c.obs.HTTP.UserAgent, " "), "没有表明身份的客户端")
		if name := []rune(client); len(name) > 40 {
			client = string(name[:40]) + "…"
		}
		from := "网络出口和你不同。"
		if c.ip == v.ip {
			from = "网络出口和你相同。"
		}
		return client, "带回了只发给你的标记。" + from + "可能是你，也可能是拿到这条命令的人。", c.at.UnixMilli()
	}
	return "和你带来过同一个标记的访客", "标记是发给你或对方的，或者你们都从别处拿到了它。", 0
}

// markerTies finds who brought back a marker that was issued to somebody else.
func markerTies(all []visit) []dossier.Tie {
	var requests []link.Request
	markers := map[string]string{}
	carriers := false
	for _, x := range all {
		if x.marker != "" {
			markers[x.marker] = x.entry().Key()
		}
		carriers = carriers || x.uri != ""
		requests = append(requests, link.Request{Time: x.at, Source: x.entry().Key(), URI: cmp.Or(x.uri, "/")})
	}
	if !carriers {
		return nil
	}
	// Rare values are left out: they would tell one visitor what another one sent.
	return dossier.Ties(link.Analyze(requests, link.Options{Markers: markers, MaxSources: maxCarriers, MinSources: len(all) + 1}))
}

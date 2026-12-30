package main

import (
	"cmp"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/yaklang/opentivec"
	"github.com/yaklang/opentivec/collect"
	"github.com/yaklang/opentivec/dossier"
	"github.com/yaklang/opentivec/fingerprint"
)

const (
	maxRelated = 8
	// maxCarriers is how many visits with one marker are kept.
	maxCarriers = 5
	// maxSpread is how many networks may bring back a marker before it says
	// little: somebody passed it on.
	maxSpread = 3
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
	kindMarker      = "marker"
	kindFingerprint = "fingerprint"
	kindNetwork     = "network"
	kindNetBuild    = "net_build"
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
	known := s.addCarrier(v, marker)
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

// addCarrier remembers v, which brought back marker, and reports whether the marker is known. The
// caller holds the mutex. The latest visits replace earlier ones with the same marker, so repeating
// the command does not push out other visitors.
func (s *server) addCarrier(v *visit, marker string) bool {
	i := slices.IndexFunc(s.visits, func(x *visit) bool { return x.marker != "" && x.marker == marker })
	if i < 0 {
		return false
	}
	page := s.visits[i]
	if network := networkOf(v.ip); len(page.carriedFrom) <= maxSpread && !slices.Contains(page.carriedFrom, network) {
		page.carriedFrom = append(slices.Clone(page.carriedFrom), network) // copies share the slice
	}
	s.keepBelow(maxCarriers, func(x *visit) bool { return x.uri == v.uri })
	s.remember(v)
	return true
}

// networkOf returns the address, or the /64 of an IPv6 address, which one machine changes at will.
func networkOf(ip string) string {
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return ip
	}
	if addr = addr.Unmap(); addr.Is4() {
		return addr.String()
	}
	prefix, _ := addr.Prefix(64)
	return prefix.String()
}

func shareExit(a, b visit) bool {
	return slices.ContainsFunc(a.stun, func(x string) bool {
		return slices.ContainsFunc(b.stun, func(y string) bool { return networkOf(x) == networkOf(y) })
	})
}

// buildDossier compares v with all visits, which are sorted by time and include v.
func buildDossier(v visit, all []visit) []entry {
	entries, _, _ := dossierWithLinkedCount(v, all)
	return entries
}

// dossierWithLinkedCount builds the dossier for v, returns how many page visits before v belong to
// visitors linked as the same machine or a recovered identity, and returns the best earlier
// no-STUN sameNetworkBuilds match (if any) so report comparison and sidebar similarity stay aligned.
// Marker carriers are excluded from linkedPast so clicking someone's /with/<marker> link does not
// disclose their browsing count.
func dossierWithLinkedCount(v visit, all []visit) ([]entry, int, *visit) {
	key := v.entry().Key()
	visits := make([]dossier.Visit, len(all))
	var own, others []visit
	for i, x := range all {
		visits[i] = x.entry()
		if visits[i].Key() == key {
			own = append(own, x)
		} else {
			others = append(others, x)
		}
	}
	var ties []dossier.Tie
	tie := func(other visit, level dossier.Level, kind, text string) {
		ties = append(ties, dossier.Tie{A: key, B: other.entry().Key(), Reason: dossier.Reason{Level: level, Kind: kind, Text: text}})
	}
	carriers := map[string]visit{} // visits that brought back a marker of this visitor
	machineRank := map[string]int{}
	machineText := map[string]string{}
	machinePeer := map[string]visit{}
	for _, a := range own {
		for _, b := range others {
			// The device identity alone may be shared after a recovery by fingerprint.
			if (slices.Contains(a.peers, b.device) || slices.Contains(b.peers, a.device)) && shareExit(a, b) {
				otherKey := b.entry().Key()
				rank, text := machineMatchBasis(a, b)
				if prev, ok := machineRank[otherKey]; !ok || rank < prev {
					machineRank[otherKey] = rank
					machineText[otherKey] = text
					machinePeer[otherKey] = b
				}
			}
			page, carrier := a, b
			if a.uri != "" {
				page, carrier = b, a
			}
			if page.marker == "" || carrier.uri != "/with/"+page.marker {
				continue
			}
			level := dossier.Possible
			if len(page.carriedFrom) > maxSpread {
				level = dossier.Common
			}
			tie(b, level, kindMarker, "")
			if a.uri == "" {
				carriers[b.id] = b
			}
		}
	}
	for otherKey, peer := range machinePeer {
		tie(peer, dossier.Possible, kindMachine, machineText[otherKey])
	}
	vIdx := max(0, slices.IndexFunc(all, func(x visit) bool { return x.id == v.id }))
	past := all[:vIdx]
	best := closest(v, past)
	if best != nil && best.alike {
		tie(best.visit, dossier.Common, kindFingerprint, "")
	}
	skipNetBuild := make(map[string]bool, len(machinePeer))
	for otherKey := range machinePeer {
		skipNetBuild[otherKey] = true
	}
	netBuildHits := sameNetworkBuilds(v, past, all, skipNetBuild, time.Now())
	var bestNetBuild *visit
	bestNetRank := 99
	for _, hit := range netBuildHits {
		tie(hit.visit, dossier.Possible, kindNetBuild, hit.text)
		if bestNetBuild == nil || hit.rank < bestNetRank {
			h := hit.visit
			bestNetBuild = &h
			bestNetRank = hit.rank
		}
	}
	if netMatch := sameNetworkClient(v, past); netMatch != nil {
		tie(*netMatch, dossier.Common, kindNetwork, "")
	}

	d := dossier.Open(key, visits, ties)
	pastPageIDs := make(map[string]bool, len(past))
	for _, p := range past {
		if p.uri == "" {
			pastPageIDs[p.id] = true
		}
	}
	linkedPast := 0
	for _, r := range d.Related {
		if r.Level != dossier.Possible {
			continue
		}
		if !slices.ContainsFunc(r.Reasons, func(x dossier.Reason) bool {
			return x.Kind == kindMachine || x.Kind == dossier.Recovered || x.Kind == kindNetBuild
		}) {
			continue
		}
		for _, rv := range r.Visits {
			if pastPageIDs[rv.ID] {
				linkedPast++
			}
		}
	}

	out := []entry{certain(v, own)}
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
	return append(out, unknown), linkedPast, bestNetBuild
}

func certain(v visit, own []visit) entry {
	if v.credential == "" {
		return entry{Level: "确定", Title: "只有这一次", Text: "浏览器还没有凭据，没法和别的来访对上。"}
	}
	seen, last := sameDevice(v, own[:max(0, slices.IndexFunc(own, func(x visit) bool { return x.id == v.id }))])
	if seen == 0 {
		return entry{Level: "确定", Title: "这个浏览器第 1 次来", Text: "已经给它发了签名凭据，下次凭这个认。"}
	}
	return entry{Level: "确定", Title: fmt.Sprintf("这个浏览器第 %d 次来", seen+1), Text: "带着同一张签名凭据。上一次是 " + ago(v.at.Sub(last.at)) + "。"}
}

func related(v visit, r dossier.Related, carriers map[string]visit, best *match) entry {
	out := entry{Level: "有共同点"}
	if r.Level == dossier.Possible {
		out.Level = "可能"
	}
	var texts []string
	for i, reason := range r.Reasons {
		// Two markers can give the same reason at different levels. The higher one comes first.
		if slices.ContainsFunc(r.Reasons[:i], func(x dossier.Reason) bool { return x.Kind == reason.Kind }) {
			continue
		}
		title, text := "", ""
		switch reason.Kind {
		case kindMarker:
			title, text, out.At = carried(v, r.Visits, carriers)
			if reason.Level == dossier.Common {
				text += "不过它已经从好几个网络带回来过，多半是传开了。"
			}
		case kindMachine:
			title = "同一台机器上的另一个浏览器，或者清过 Cookie 的这一个"
			text = cmp.Or(reason.Text, "UDP 出口、系统平台、时区和屏幕都一致。同一网络里配置相同的两台机器也会这样。")
		case dossier.Recovered:
			title = "丢过凭据的这个浏览器"
			text = "设备编号是靠指纹找回的，不能排除是配置相同的另一台机器。"
		case kindFingerprint:
			title = "一位指纹很像的旧访客"
			text = fmt.Sprintf("%d 项特征可比，%d 项相同，加权相似度 %.0f%%。型号和配置相同的机器也会这样。", best.common, best.equal, best.share*100)
		case kindNetwork:
			title = "一位连接特征很像的旧访客"
			text = "网络出口、TLS 握手和 HTTP 协议指纹都一致，即使未运行页面脚本也能看出。同一网络里使用同类客户端的人也会这样。"
		case kindNetBuild:
			title = "同一台机器上的另一个浏览器，或者清过 Cookie 的这一个"
			text = cmp.Or(reason.Text, "网页出口 IP、系统平台、时区、核心硬件和渲染指纹一致（未拿到完整 UDP 出口，仅靠网页 IP 与硬件特征看出）。同一网络里型号和配置相同的两台机器也会这样。")
		}
		out.Title = cmp.Or(out.Title, title)
		if text != "" {
			texts = append(texts, text)
		}
	}
	out.Text = strings.Join(texts, "")
	return out
}

func sameScreen(a, b fingerprint.Features) bool {
	return a["sc"] != "" && a["sc"] == b["sc"] && a["pr"] != "" && a["pr"] == b["pr"]
}

// machineMatchBasis classifies how a and b matched on the same machine, returning a priority rank
// (lower is preferred when a visitor has multiple visits) and an honest explanation string.
func machineMatchBasis(a, b visit) (int, string) {
	if fingerprint.SameMachine(a.features, b.features, fingerprint.DefaultBrowserProfile()) {
		return 0, "UDP 出口、系统平台、时区和屏幕都一致。同一网络里配置相同的两台机器也会这样。"
	}
	if fingerprint.SameMachineBuild(a.features, b.features) {
		if sameScreen(a.features, b.features) {
			return 0, "UDP 出口、系统平台、时区、屏幕和核心硬件都一致（同内核不同浏览器或版本也会这样）。同一网络里配置相同的两台机器也会这样。"
		}
		return 1, "UDP 出口、系统平台、时区、核心硬件和渲染指纹一致（即使换了屏幕或用同内核的不同浏览器也会这样）。同一网络里型号和配置相同的两台机器也会这样。"
	}
	if fingerprint.SameHardware(a.features, b.features) {
		if cvA, cvB := a.features["cv"], b.features["cv"]; cvA != "" && cvB != "" && cvA != cvB {
			return 1, "UDP 出口和核心硬件、音频指纹一致（Canvas 随屏幕缩放变化），即使改了时区、语言或屏幕也能看出。同一网络里型号和配置相同的两台机器也会这样。"
		}
		return 1, "UDP 出口和核心硬件、渲染指纹全部一致，即使改了时区、语言或屏幕也能看出。同一网络里型号和配置相同的两台机器也会这样。"
	}
	// Fallback when features were omitted or earlier visits matched under another view of the device.
	return 2, "UDP 出口一致，之前的比对认为可能是同一台机器。同一网络里配置相同的两台机器也会这样。"
}

type netBuildMatch struct {
	visit visit
	rank  int
	text  string
}

func hasExit(v visit, netKey string) bool {
	return slices.ContainsFunc(v.stun, func(s string) bool { return networkOf(s) == netKey })
}

const stunSettleGrace = 5 * time.Second

func stunPending(v visit, now time.Time) bool {
	if !v.stunIssued || v.webrtcDone || len(v.stun) > 0 {
		return false
	}
	if v.stunIssuedAt.IsZero() {
		return true
	}
	return now.Sub(v.stunIssuedAt) < stunSettleGrace
}

func observedTCPOS(v visit) string {
	if v.obs.TCP == nil {
		return ""
	}
	_, _, _, _, guess := collect.InferTCPOS(*v.obs.TCP)
	return guess
}

func tcpOSListContradicts(a, b []string) bool {
	for _, x := range a {
		for _, y := range b {
			if x != y {
				return true
			}
		}
	}
	return false
}

func netBuildCandidate(v, p visit, netKey string) (int, string, bool) {
	if p.uri != "" || len(p.features) == 0 || p.sameCredential(v) {
		return 0, "", false
	}
	if len(v.stun) > 0 && len(p.stun) > 0 {
		return 0, "", false
	}
	if p.decision.SharedNetwork || p.decision.BusyEgress || !isIndividualPublic(p.ip) || webrtcMismatch(p) || tcpMismatch(p) {
		return 0, "", false
	}
	if networkOf(p.ip) != netKey {
		return 0, "", false
	}
	if len(p.stun) > 0 && !hasExit(p, netKey) {
		return 0, "", false
	}
	if fingerprint.Same(v.features, p.features) {
		return 0, "网页出口 IP 和设备指纹高度一致（未拿到完整 UDP 出口，仅靠网页 IP 与设备特征看出）。同一网络里配置相同的两台机器也会这样。", true
	}
	if fingerprint.SameMachineBuild(v.features, p.features) {
		if sameScreen(v.features, p.features) {
			return 0, "网页出口 IP、系统平台、时区、屏幕和核心硬件一致（未拿到完整 UDP 出口，仅靠网页 IP 与硬件特征看出）。同一网络里配置相同的两台机器也会这样。", true
		}
		return 1, "网页出口 IP、系统平台、时区、核心硬件和渲染指纹一致（即使换了屏幕或用同内核的不同浏览器也会这样；未拿到完整 UDP 出口，仅靠网页 IP 与硬件特征看出）。同一网络里型号和配置相同的两台机器也会这样。", true
	}
	if fingerprint.SameHardware(v.features, p.features) {
		if cvA, cvB := v.features["cv"], p.features["cv"]; cvA != "" && cvB != "" && cvA != cvB {
			return 1, "网页出口 IP 和核心硬件、音频指纹一致（Canvas 随屏幕缩放变化，未拿到完整 UDP 出口，仅靠网页 IP 与硬件特征看出）。同一网络里型号和配置相同的两台机器也会这样。", true
		}
		return 1, "网页出口 IP 和核心硬件、渲染指纹全部一致（即使改了时区、语言或屏幕也能看出；未拿到完整 UDP 出口，仅靠网页 IP 与硬件特征看出）。同一网络里型号和配置相同的两台机器也会这样。", true
	}
	return 0, "", false
}

// sameNetworkBuilds finds earlier browser identities (from past) on the same individual public IP
// that match v by Same, SameMachineBuild, or SameHardware when at least one side lacks a STUN exit.
// Guards aggregate across all visits on that network (including later visits) so pre-STUN, non-busy,
// or SYN-less visits cannot bypass proxy, BusyEgress, or TCP OS checks. Credential-less (incognito)
// visits collapse into at most one match so repeated cookie-less loads do not inflate related rows.
func sameNetworkBuilds(v visit, past, all []visit, skipKeys map[string]bool, now time.Time) []netBuildMatch {
	if v.uri != "" || len(v.features) == 0 || !isIndividualPublic(v.ip) || v.decision.SharedNetwork || v.decision.BusyEgress || webrtcMismatch(v) || tcpMismatch(v) {
		return nil
	}
	if stunPending(v, now) {
		return nil
	}
	netKey := networkOf(v.ip)
	vHasSTUN := len(v.stun) > 0
	if vHasSTUN && !hasExit(v, netKey) {
		return nil
	}
	var vTCPOS []string
	if os := observedTCPOS(v); os != "" {
		vTCPOS = append(vTCPOS, os)
	}
	key := v.entry().Key()
	otherHasSTUN := map[string]bool{}
	otherDisqualified := map[string]bool{}
	otherTCPOS := map[string][]string{}
	for _, p := range all {
		if p.uri != "" || networkOf(p.ip) != netKey {
			continue
		}
		pk := p.entry().Key()
		if pk == key || p.sameCredential(v) {
			if p.decision.SharedNetwork || p.decision.BusyEgress || webrtcMismatch(p) || tcpMismatch(p) {
				return nil
			}
			if len(p.stun) > 0 {
				vHasSTUN = true
				if !hasExit(p, netKey) {
					return nil
				}
			}
			if os := observedTCPOS(p); os != "" && !slices.Contains(vTCPOS, os) {
				vTCPOS = append(vTCPOS, os)
			}
			continue
		}
		if p.decision.SharedNetwork || p.decision.BusyEgress || webrtcMismatch(p) || tcpMismatch(p) {
			otherDisqualified[pk] = true
		}
		if len(p.stun) > 0 {
			otherHasSTUN[pk] = true
			if !hasExit(p, netKey) {
				otherDisqualified[pk] = true
			}
		}
		if os := observedTCPOS(p); os != "" && !slices.Contains(otherTCPOS[pk], os) {
			otherTCPOS[pk] = append(otherTCPOS[pk], os)
		}
	}
	byKey := map[string]netBuildMatch{}
	var order []string
	var bestAnon *netBuildMatch
	for _, p := range slices.Backward(past) {
		otherKey := p.entry().Key()
		if otherKey == key || p.sameCredential(v) || skipKeys[otherKey] {
			continue
		}
		if stunPending(p, now) || otherDisqualified[otherKey] || (vHasSTUN && otherHasSTUN[otherKey]) {
			continue
		}
		if tcpOSListContradicts(vTCPOS, otherTCPOS[otherKey]) {
			continue
		}
		rank, text, ok := netBuildCandidate(v, p, netKey)
		if !ok {
			continue
		}
		if p.credential == "" {
			if bestAnon == nil || rank < bestAnon.rank {
				bestAnon = &netBuildMatch{visit: p, rank: rank, text: text}
			}
			continue
		}
		if prev, exists := byKey[otherKey]; !exists {
			if len(order) >= maxRelated {
				continue
			}
			order = append(order, otherKey)
			byKey[otherKey] = netBuildMatch{visit: p, rank: rank, text: text}
		} else if rank < prev.rank {
			byKey[otherKey] = netBuildMatch{visit: p, rank: rank, text: text}
		}
	}
	out := make([]netBuildMatch, 0, len(order)+1)
	for _, k := range order {
		out = append(out, byKey[k])
	}
	if bestAnon != nil && len(out) < maxRelated {
		out = append(out, *bestAnon)
	}
	return out
}

// sameNetworkClient falls back to server-observed transport and HTTP fingerprints when at least one
// side lacks browser features (for example when JavaScript or collector.js is blocked). Only
// non-shared public networks are compared, and only the latest matching visit is returned.
func sameNetworkClient(v visit, past []visit) *visit {
	if !isIndividualPublic(v.ip) || v.decision.SharedNetwork || v.decision.BusyEgress || v.obs.JA4 == "" {
		return nil
	}
	ja4h := collect.ComputeJA4HFromMeta(v.obs.HTTP)
	if ja4h == "" {
		return nil
	}
	netKey := networkOf(v.ip)
	key := v.entry().Key()
	for _, p := range slices.Backward(past) {
		if p.uri != "" || p.entry().Key() == key || p.sameCredential(v) {
			continue
		}
		if len(v.features) > 0 && len(p.features) > 0 {
			continue
		}
		if p.decision.SharedNetwork || p.decision.BusyEgress || !isIndividualPublic(p.ip) {
			continue
		}
		if networkOf(p.ip) != netKey || p.obs.JA4 != v.obs.JA4 {
			continue
		}
		if collect.ComputeJA4HFromMeta(p.obs.HTTP) != ja4h {
			continue
		}
		if v.obs.H2 != "" || p.obs.H2 != "" {
			if v.obs.H2 != p.obs.H2 {
				continue
			}
		} else if p.obs.HTTP.ProtoMajor != v.obs.HTTP.ProtoMajor || !sameClientStack(v.obs, p.obs) {
			continue
		}
		hit := p
		return &hit
	}
	return nil
}

func isIndividualPublic(ip string) bool {
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return false
	}
	addr = addr.Unmap()
	return addr.IsGlobalUnicast() && opentivec.ClassifySharedIP(addr.String(), nil, false) == ""
}

func sameClientStack(a, b collect.RequestObservation) bool {
	if a.UA.BrowserFamily != "" || b.UA.BrowserFamily != "" {
		return a.UA.BrowserFamily == b.UA.BrowserFamily && a.UA.BrowserMajor == b.UA.BrowserMajor
	}
	return a.HTTP.UserAgent != "" && a.HTTP.UserAgent == b.HTTP.UserAgent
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
	return "发出标记的那张网页", "你带来的标记是发给它的。", 0
}

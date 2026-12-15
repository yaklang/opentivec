package adaptive

import (
	"cmp"
	"container/list"
	"slices"
	"strings"
	"time"

	"github.com/yaklang/opentivec/train"
)

// Overlapping observation lifetimes within retention merge dynamically without
// fixed epoch Truncate boundaries, including out-of-order events bridging two
// previously disjoint intervals of the same canonical strong-ID tuple.
type identityLinkNode struct {
	tuple    string
	orderSeq uint64
	link     riskEntLink
}

// identityLinkTable maintains bounded, deduplicated strong-identifier co-occurrence edges
// strictly for Union-Find entity resolution, with O(1) LRU/FIFO eviction, clean TTL removal
// free of stale ring slots, and exact eviction-order Checkpoint round-tripping.
type identityLinkTable struct {
	limit     int
	nextSeq   uint64
	order     *list.List
	byTuple   map[string][]*list.Element
	retention time.Duration
	losses    train.RiskLinkLosses
}

func linkLossTableSize(limit int) int {
	target := max(256, 4*limit)
	n := 256
	for n < target {
		n <<= 1
	}
	return n
}

func newIdentityLinkTable(limit int, retention time.Duration) *identityLinkTable {
	return &identityLinkTable{
		limit:     limit,
		order:     list.New(),
		byTuple:   make(map[string][]*list.Element),
		retention: retention,
	}
}

func extractCanonicalStrongLink(owner, deviceDigest string, refs []telDigestRef, ts time.Time) (string, riskEntLink, bool) {
	var strong []telDigestRef
	addUnique := func(kind, digest string) {
		if kind == "" || digest == "" || kind == "ip" {
			return
		}
		for _, s := range strong {
			if s.Kind == kind && s.Digest == digest {
				return
			}
		}
		strong = append(strong, telDigestRef{Kind: kind, Digest: digest})
	}
	if deviceDigest != "" {
		addUnique("device", deviceDigest)
	}
	for _, r := range refs {
		addUnique(r.Kind, r.Digest)
	}
	if len(strong) < 2 {
		return "", riskEntLink{}, false
	}
	slices.SortFunc(strong, func(a, b telDigestRef) int {
		if c := cmp.Compare(a.Kind, b.Kind); c != 0 {
			return c
		}
		return cmp.Compare(a.Digest, b.Digest)
	})
	var b strings.Builder
	b.WriteString(owner)
	for _, s := range strong {
		b.WriteByte(0)
		b.WriteString(s.Kind)
		b.WriteByte(':')
		b.WriteString(s.Digest)
	}
	return b.String(), riskEntLink{
		Owner:       owner,
		Time:        ts,
		Identifiers: strong,
	}, true
}

func (t *identityLinkTable) removeElemFromTuple(tuple string, target *list.Element) {
	elems := t.byTuple[tuple]
	kept := elems[:0]
	for _, e := range elems {
		if e != target {
			kept = append(kept, e)
		}
	}
	clear(elems[len(kept):])
	if len(kept) == 0 {
		delete(t.byTuple, tuple)
	} else {
		t.byTuple[tuple] = kept
	}
}

func (t *identityLinkTable) sortTupleElems(tuple string) {
	elems := t.byTuple[tuple]
	if len(elems) <= 1 {
		return
	}
	slices.SortFunc(elems, func(a, b *list.Element) int {
		na := a.Value.(*identityLinkNode)
		nb := b.Value.(*identityLinkNode)
		return na.link.Time.Compare(nb.link.Time)
	})
}

func (t *identityLinkTable) observe(owner, deviceDigest string, refs []telDigestRef, ts time.Time) {
	if t.limit <= 0 {
		return
	}
	tuple, link, ok := extractCanonicalStrongLink(owner, deviceDigest, refs, ts)
	if !ok {
		return
	}
	t.put(tuple, link, ts)
}

func (t *identityLinkTable) put(tuple string, link riskEntLink, last time.Time) {
	start := link.Time
	end := last
	if end.Before(start) {
		end = start
	}
	elems := t.byTuple[tuple]
	var matched []*list.Element
	for _, e := range elems {
		node := e.Value.(*identityLinkNode)
		nStart := node.link.Time
		nEnd := cmp.Or(node.link.LastSeen, nStart)
		if !end.Before(nStart.Add(-t.retention)) && !start.After(nEnd.Add(t.retention)) {
			matched = append(matched, e)
		}
	}
	if len(matched) > 0 {
		survivor := matched[0]
		survNode := survivor.Value.(*identityLinkNode)
		minStart := start
		maxEnd := end
		for _, e := range matched {
			node := e.Value.(*identityLinkNode)
			if node.orderSeq > survNode.orderSeq {
				survivor = e
				survNode = node
			}
			if node.link.Time.Before(minStart) {
				minStart = node.link.Time
			}
			nEnd := cmp.Or(node.link.LastSeen, node.link.Time)
			if nEnd.After(maxEnd) {
				maxEnd = nEnd
			}
		}
		prevSurvEnd := cmp.Or(survNode.link.LastSeen, survNode.link.Time)
		survNode.link.Time = minStart
		survNode.link.LastSeen = maxEnd
		for _, e := range matched {
			if e == survivor {
				continue
			}
			t.order.Remove(e)
			t.removeElemFromTuple(tuple, e)
		}
		if !end.Before(prevSurvEnd) {
			t.nextSeq++
			survNode.orderSeq = t.nextSeq
			t.order.MoveToBack(survivor)
		}
		t.sortTupleElems(tuple)
		return
	}

	t.evictOneIfFull()
	link.Time = start
	link.LastSeen = end
	t.nextSeq++
	elem := t.order.PushBack(&identityLinkNode{
		tuple:    tuple,
		orderSeq: t.nextSeq,
		link:     link,
	})
	t.byTuple[tuple] = append(t.byTuple[tuple], elem)
	t.sortTupleElems(tuple)
}

func (t *identityLinkTable) evictOneIfFull() {
	for t.order.Len() >= t.limit {
		front := t.order.Front()
		if front == nil {
			break
		}
		old := front.Value.(*identityLinkNode)
		if t.losses == nil {
			t.losses = make(train.RiskLinkLosses, linkLossTableSize(t.limit))
		}
		last := cmp.Or(old.link.LastSeen, old.link.Time)
		t.losses.Record(old.link, last.Add(t.retention))
		t.order.Remove(front)
		t.removeElemFromTuple(old.tuple, front)
	}
}

func (t *identityLinkTable) compact(now time.Time) {
	if now.IsZero() {
		return
	}
	t.compactBefore(now.Add(-t.retention))
	if len(t.losses) > 0 {
		t.losses.CompactBefore(now)
		if !t.losses.HasActive() {
			t.losses = nil
		}
	}
}

func (t *identityLinkTable) compactBefore(cutoff time.Time) {
	if cutoff.IsZero() || t.order.Len() == 0 {
		return
	}
	for e := t.order.Front(); e != nil; {
		next := e.Next()
		node := e.Value.(*identityLinkNode)
		last := cmp.Or(node.link.LastSeen, node.link.Time)
		if !last.IsZero() && last.Before(cutoff) {
			t.order.Remove(e)
			t.removeElemFromTuple(node.tuple, e)
		}
		e = next
	}
}

func (t *identityLinkTable) exportLosses() train.RiskLinkLosses {
	return t.losses.Resize(len(t.losses))
}

func (t *identityLinkTable) restoreLosses(losses train.RiskLinkLosses) {
	if !losses.HasActive() {
		t.losses = nil
		return
	}
	t.losses = losses.Resize(linkLossTableSize(t.limit))
}

func (t *identityLinkTable) exportActive(now time.Time) []riskEntLink {
	if t.order.Len() == 0 {
		return nil
	}
	out := make([]riskEntLink, 0, t.order.Len())
	for e := t.order.Front(); e != nil; e = e.Next() {
		node := e.Value.(*identityLinkNode)
		if !now.IsZero() && !node.link.Time.IsZero() && node.link.Time.After(now) {
			continue
		}
		link := node.link
		if !now.IsZero() && link.LastSeen.After(now) {
			link.LastSeen = now
		}
		link.Identifiers = slices.Clone(link.Identifiers)
		out = append(out, link)
	}
	return out
}

func (t *identityLinkTable) snapshot() []riskEntLink {
	return t.exportActive(time.Time{})
}

// restore reconstructs the exact doubly-linked eviction queue order from links (or legacyEvents).
func (t *identityLinkTable) restore(links []riskEntLink, legacyEvents []telEvent) {
	t.order.Init()
	t.nextSeq = 0
	clear(t.byTuple)
	if t.limit <= 0 {
		return
	}
	if len(links) > 0 {
		for _, l := range links {
			key, cleanLink, ok := extractCanonicalStrongLink(l.Owner, "", l.Identifiers, l.Time)
			if !ok {
				continue
			}
			t.put(key, cleanLink, cmp.Or(l.LastSeen, l.Time))
		}
		return
	}
	for _, ev := range legacyEvents {
		if ev.Decision != nil {
			t.observe(ev.Owner, ev.Decision.DeviceDigest, ev.Decision.Identifiers, ev.Time)
		}
	}
}

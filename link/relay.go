package link

import (
	"fmt"
	"maps"
	"slices"
	"time"
)

const (
	// relayRun is how many consecutive scan steps must match on each side.
	relayRun = 5
	// relayGap is how many steps a scan may skip or repeat around the break.
	relayGap = 2
	// blockedRun is how many refusals in a row count as being blocked when the
	// logs only have a status: single paths are often forbidden for everybody.
	blockedRun = 3
)

// step is the first request of a source for a path.
type step struct {
	path             string
	at               time.Time
	missing, refused bool
	// blocked reports that a security product said so, not only the status.
	blocked bool
}

func (s *source) visit(path string, r Request, missing bool) {
	refused := r.Blocked || r.Status == 403 || r.Status == 429
	if n := len(s.steps); n > 0 && s.steps[n-1].path == path {
		s.steps[n-1].refused = refused
		s.steps[n-1].blocked = r.Blocked || r.Status == 429
		return
	}
	s.steps = append(s.steps, step{path, r.Time, missing, refused, r.Blocked || r.Status == 429})
}

// breakPoint returns the index of the first step of the refusals that end the
// visit, or -1 when the source was not blocked at the end.
func (s *source) breakPoint() int {
	k := len(s.steps)
	blocked := false
	for k > 0 && s.steps[k-1].refused {
		k--
		blocked = blocked || s.steps[k].blocked
	}
	if n := len(s.steps) - k; n == 0 || !blocked && n < blockedRun {
		return -1
	}
	return k
}

// scanStart returns the index at which the source starts scanning, or -1. Only
// pages the site served, such as the front page, may come before it.
func (s *source) scanStart() int {
	i := 0
	for i < len(s.steps) && !s.steps[i].missing && !s.steps[i].refused {
		i++
	}
	if len(s.steps)-i < relayRun || !scanning(s.steps[i:i+relayRun]) {
		return -1
	}
	return i
}

type order struct {
	owner string
	at    map[string]int
	size  int
}

// linkRelays connects a scan that was blocked with the source that continued it.
// The order of the scan must be known from elsewhere; otherwise there is no
// telling a continuation from an unrelated scan of other paths.
func linkRelays(sources map[string]*source, opts Options, add func(a, b string, e Evidence)) {
	var blocked, starts []*source
	for _, name := range slices.Sorted(maps.Keys(sources)) {
		s := sources[name]
		if k := s.breakPoint(); k >= relayRun && scanning(s.steps[k-relayRun:k]) {
			blocked = append(blocked, s)
		}
		if s.scanStart() >= 0 {
			starts = append(starts, s)
		}
	}
	if len(blocked) == 0 || len(starts) == 0 {
		return
	}

	// Orders by the paths a continuation may start with.
	orders := map[string][]*order{}
	wanted := map[string]bool{}
	for _, s := range starts {
		wanted[s.steps[s.scanStart()].path] = true
	}
	addOrder := func(owner string, paths []string) {
		o := newOrder(owner, paths)
		for path := range o.at {
			if wanted[path] {
				orders[path] = append(orders[path], o)
			}
		}
	}
	for _, paths := range opts.Orders {
		addOrder("", paths)
	}
	for _, s := range starts {
		steps := s.steps[s.scanStart():]
		if len(steps) < 2*relayRun {
			continue
		}
		paths := make([]string, len(steps))
		for i, st := range steps {
			paths[i] = st.path
		}
		addOrder(s.name, paths)
	}

	for _, a := range blocked {
		k := a.breakPoint()
		for _, b := range starts {
			i := b.scanStart()
			// Measured from the last refusal: a scan that still runs was not continued.
			pause := b.steps[i].at.Sub(a.last)
			if a == b || pause < 0 || pause > opts.RelayWindow {
				continue
			}
			for _, o := range orders[b.steps[i].path] {
				if o.owner == a.name || o.owner == b.name || !o.continues(a.steps, k, b.steps[i:i+relayRun]) {
					continue
				}
				if repeats(b, a.steps[:k-relayGap]) {
					break
				}
				add(a.name, b.name, Evidence{
					Kind: Relay, Count: relayRun, Sources: 2, strong: true,
					Examples: []string{clip(a.steps[k].path), clip(b.steps[i].path)},
					Text: fmt.Sprintf("%s was blocked from %q on and stopped; %s later %s went on from %q in the same scan order without repeating the earlier part",
						a.name, clip(a.steps[k].path), pause.Round(time.Second), b.name, clip(b.steps[i].path)),
				})
				break
			}
		}
	}
}

// scanning reports whether nearly all steps hit nothing, unlike a visitor whose
// browser loads the pages and files of the site in a natural order.
func scanning(steps []step) bool {
	hits := 0
	for _, s := range steps {
		if !s.missing && !s.refused {
			hits++
		}
	}
	return hits <= 1
}

// repeats reports whether b also scanned the earlier part. One path in common
// may be a coincidence.
func repeats(b *source, earlier []step) bool {
	paths := map[string]bool{}
	for _, s := range earlier {
		if s.missing {
			paths[s.path] = true
		}
	}
	n := 0
	for _, s := range b.steps {
		if s.missing && paths[s.path] {
			n++
		}
	}
	return n > 1
}

func newOrder(owner string, paths []string) *order {
	o := &order{owner: owner, at: make(map[string]int, len(paths)), size: len(paths)}
	for i, p := range paths {
		if _, ok := o.at[p]; !ok {
			o.at[p] = i
		}
	}
	return o
}

// continues reports whether a ran up to step k and b went on from there.
func (o *order) continues(a []step, k int, b []step) bool {
	if !o.follows(a[k-relayRun:k+1]) || !o.follows(b) {
		return false
	}
	stop := o.at[a[k].path]
	end := stop
	for _, s := range a[k+1:] {
		at, ok := o.at[s.path]
		if !ok || at <= end || at > end+1+relayGap {
			break
		}
		end = at
	}
	start := o.at[b[0].path]
	return start >= stop-relayGap && start <= end+1 && !o.shardBoundary(start)
}

// follows reports whether steps appear in the order one after another. Few may
// be skipped in total: a scan that takes every third path is one of several
// that share the work.
func (o *order) follows(steps []step) bool {
	first, previous := 0, 0
	for i, s := range steps {
		at, ok := o.at[s.path]
		if !ok || i > 0 && at <= previous {
			return false
		}
		if i == 0 {
			first = at
		}
		previous = at
	}
	return previous-first <= len(steps)-1+relayGap
}

// shardBoundary reports whether a scan split over several machines would start
// here anyway, block or no block.
func (o *order) shardBoundary(at int) bool {
	if at%50 == 0 || at%64 == 0 {
		return true
	}
	for n := 2; n <= 10; n++ {
		for i := 1; i < n; i++ {
			if at == o.size*i/n || at == (o.size*i+n-1)/n {
				return true
			}
		}
	}
	return false
}

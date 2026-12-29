package link

import (
	"fmt"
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
	for _, s := range sources {
		if len(s.steps) < relayRun {
			continue
		}
		if k := s.breakPoint(); k >= relayRun && scanning(s.steps[k-relayRun:k]) {
			blocked = append(blocked, s)
		}
		if scanning(s.steps[:relayRun]) {
			starts = append(starts, s)
		}
	}
	if len(blocked) == 0 || len(starts) == 0 {
		return
	}

	var orders []order
	for _, paths := range opts.Orders {
		orders = append(orders, newOrder("", paths))
	}
	for _, s := range sources {
		if len(s.steps) >= 2*relayRun {
			paths := make([]string, len(s.steps))
			for i, st := range s.steps {
				paths[i] = st.path
			}
			orders = append(orders, newOrder(s.name, paths))
		}
	}

	for _, a := range blocked {
		k := a.breakPoint()
		for _, b := range starts {
			pause := b.first.Sub(a.steps[k].at)
			if a == b || pause < 0 || pause > opts.RelayWindow || repeats(b, a.steps[:k-relayGap]) {
				continue
			}
			for _, o := range orders {
				if o.owner == a.name || o.owner == b.name || !o.continues(a.steps, k, b.steps[:relayRun]) {
					continue
				}
				add(a.name, b.name, Evidence{
					Kind: Relay, Count: relayRun, Sources: 2,
					Examples: []string{clip(a.steps[k].path), clip(b.steps[0].path)},
					Text: fmt.Sprintf("%s was blocked at %q; %s later %s went on from %q in the same scan order without repeating the earlier part",
						a.name, clip(a.steps[k].path), pause.Round(time.Second), b.name, clip(b.steps[0].path)),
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

// repeats reports whether b also asked for the missing paths in earlier.
func repeats(b *source, earlier []step) bool {
	return slices.ContainsFunc(earlier, func(s step) bool { return s.missing && b.paths[s.path] })
}

func newOrder(owner string, paths []string) order {
	o := order{owner: owner, at: make(map[string]int, len(paths)), size: len(paths)}
	for i, p := range paths {
		if _, ok := o.at[p]; !ok {
			o.at[p] = i
		}
	}
	return o
}

// continues reports whether a ran up to step k and b went on from there.
func (o order) continues(a []step, k int, b []step) bool {
	stop, ok := o.follows(a[k-relayRun : k+1])
	if !ok {
		return false
	}
	end := stop
	if last, ok := o.at[a[len(a)-1].path]; ok && last > end {
		end = last
	}
	start, known := o.at[b[0].path]
	if _, ok := o.follows(b); !ok || !known {
		return false
	}
	return start >= stop-relayGap && start <= end+1 && !o.shardBoundary(start)
}

// follows reports whether steps appear in the order one after another, and the
// position of the last one.
func (o order) follows(steps []step) (int, bool) {
	previous := -1
	for i, s := range steps {
		at, ok := o.at[s.path]
		if !ok || i > 0 && (at <= previous || at > previous+1+relayGap) {
			return 0, false
		}
		previous = at
	}
	return previous, true
}

// shardBoundary reports whether a scan split over several machines would start
// here anyway, block or no block.
func (o order) shardBoundary(at int) bool {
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

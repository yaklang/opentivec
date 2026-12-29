package link

import (
	"fmt"
	"maps"
	"slices"
	"time"
)

const (
	// relayRun is how many scan steps must match on each side of the break.
	relayRun = 5
	// relayGap is how many steps may be skipped, repeated or swapped there.
	relayGap = 2
	// relayStray is how many unrelated hits on the wordlist, such as
	// /favicon.ico, may come before a continuation.
	relayStray = 2
	// forbiddenRun is how many 403 in a row count as being blocked. Fewer may
	// just be paths the server protects.
	forbiddenRun = 3
)

// step is one request in a source's visit.
type step struct {
	path   string
	at     time.Time
	status int
	// refused reports a limit or a security product, not a protected path.
	refused bool
}

// scanStep is one or more requests in a row for the same wordlist position.
type scanStep struct {
	at          int
	first, last time.Time
	refused     bool
	forbidden   bool
}

// scanBreak is where a source was refused and gave up.
type scanBreak struct {
	source    string
	stop, end int
	at        time.Time
}

// scanStart is where a source began to scan.
type scanStart struct {
	source string
	at     int
	time   time.Time
	// second is the second lowest position the source ever asked for.
	second int
}

// linkRelays connects a scan that was blocked with the source that continued it.
// The scan order must be supplied: an order learned from other visitors shifts
// with every extra or missing path, and then ordinary split scans look like
// continuations.
func linkRelays(sources map[string]*source, opts Options, add func(a, b string, e Evidence)) {
	served, absent := map[string]bool{}, map[string]bool{}
	for _, s := range sources {
		for path, ok := range s.paths {
			served[path] = served[path] || ok
		}
		for _, st := range s.steps {
			absent[st.path] = absent[st.path] || st.status == 404
		}
	}
	names := slices.Sorted(maps.Keys(sources))
	for _, paths := range opts.Orders {
		at := make(map[string]int, len(paths))
		for i, p := range paths {
			if _, ok := at[p]; !ok {
				at[p] = i
			}
		}
		var breaks []scanBreak
		var starts []scanStart
		for _, name := range names {
			steps := project(sources[name].steps, at, served, absent)
			if b, ok := findBreak(steps); ok {
				b.source = name
				breaks = append(breaks, b)
			}
			if s, ok := findStart(steps); ok && !shardBoundary(s.at, len(paths)) {
				s.source = name
				starts = append(starts, s)
			}
		}
		slices.SortStableFunc(starts, func(a, b scanStart) int { return a.time.Compare(b.time) })

		type relay struct {
			from scanBreak
			to   scanStart
		}
		var relays []relay
		into := map[string]int{}
		for _, b := range breaks {
			i, _ := slices.BinarySearchFunc(starts, b.at, func(s scanStart, t time.Time) int { return s.time.Compare(t) })
			var next []relay
			for ; i < len(starts) && starts[i].time.Sub(b.at) <= opts.RelayWindow; i++ {
				s := starts[i]
				if s.source != b.source && s.at >= b.stop-relayGap && s.at <= b.end+1+relayGap && s.second >= b.stop-relayGap {
					next = append(next, relay{b, s})
				}
				if len(next) >= opts.MaxSources {
					break
				}
			}
			// When many go on from one point, the point explains it, not the block.
			if len(next) >= opts.MaxSources {
				continue
			}
			for _, r := range next {
				into[r.to.source]++
			}
			relays = append(relays, next...)
		}
		for _, r := range relays {
			if into[r.to.source] >= opts.MaxSources {
				continue
			}
			from, to := paths[r.from.stop], paths[r.to.at]
			add(r.from.source, r.to.source, Evidence{
				Kind: Relay, Count: 1, Sources: 2, strong: true,
				Examples: []string{clip(from), clip(to)},
				Text: fmt.Sprintf("%s was blocked from %q on and stopped; %s later %s went on from %q in the same wordlist without repeating the earlier part",
					r.from.source, clip(from), r.to.time.Sub(r.from.at).Round(time.Second), r.to.source, clip(to)),
			})
		}
	}
}

// project keeps the steps that are on the wordlist and that the site never
// served to anybody, so that ordinary browsing cannot look like a scan.
func project(steps []step, at map[string]int, served, absent map[string]bool) []scanStep {
	var out []scanStep
	for _, s := range steps {
		i, ok := at[s.path]
		if !ok || served[s.path] {
			continue
		}
		// A path that is 403 for everybody is protected and says nothing about
		// this visitor.
		forbidden := s.status == 403 && absent[s.path]
		if n := len(out); n > 0 && out[n-1].at == i {
			out[n-1].last, out[n-1].refused, out[n-1].forbidden = s.at, s.refused, forbidden
			continue
		}
		out = append(out, scanStep{i, s.at, s.at, s.refused, forbidden})
	}
	return out
}

func findBreak(steps []scanStep) (scanBreak, bool) {
	k, refused := len(steps), false
	for k > 0 && (steps[k-1].refused || steps[k-1].forbidden) {
		k--
		refused = refused || steps[k].refused
	}
	n := len(steps) - k
	if n == 0 || !refused && n < forbiddenRun || k < relayRun {
		return scanBreak{}, false
	}
	if _, ok := run(steps[k-relayRun : k+1]); !ok {
		return scanBreak{}, false
	}
	b := scanBreak{stop: steps[k].at, end: steps[k].at, at: steps[len(steps)-1].last}
	for _, s := range steps[k+1:] {
		if s.at > b.end+1+relayGap || s.at < b.stop-relayGap {
			break
		}
		b.end = max(b.end, s.at)
	}
	return b, true
}

func findStart(steps []scanStep) (scanStart, bool) {
	for i := 0; i <= relayStray && i+relayRun <= len(steps); i++ {
		first, ok := run(steps[i : i+relayRun])
		if !ok {
			continue
		}
		through := 0
		for _, s := range steps[i : i+relayRun] {
			if !s.refused && !s.forbidden {
				through++
			}
		}
		// Whoever is refused as well did not get around the block.
		if through <= relayRun/2 {
			return scanStart{}, false
		}
		positions := make([]int, 0, len(steps))
		for _, s := range steps {
			positions = append(positions, s.at)
		}
		slices.Sort(positions)
		positions = slices.Compact(positions)
		return scanStart{at: first, time: steps[i].first, second: positions[1]}, true
	}
	return scanStart{}, false
}

// run reports whether steps are neighbours on the wordlist, in roughly rising
// order and without a long pause, and returns the lowest position. Scanners with
// several threads swap neighbours. A scan of every third path is one of several
// that share the work, not a run.
func run(steps []scanStep) (int, bool) {
	const pause = 10 * time.Minute
	low, high := steps[0].at, steps[0].at
	for i, s := range steps {
		if i > 0 && (s.at < steps[i-1].at-relayGap || s.first.Sub(steps[i-1].last) > pause) {
			return 0, false
		}
		for _, earlier := range steps[:i] {
			if earlier.at == s.at {
				return 0, false
			}
		}
		low, high = min(low, s.at), max(high, s.at)
	}
	return low, steps[len(steps)-1].at > steps[0].at && high-low <= len(steps)-1+relayGap
}

// shardBoundary reports whether a scan split over several machines would start
// here anyway, block or no block.
func shardBoundary(at, size int) bool {
	if at%50 == 0 || at%64 == 0 {
		return true
	}
	for n := 2; n <= 10; n++ {
		for i := 1; i < n; i++ {
			if at == size*i/n || at == (size*i+n-1)/n {
				return true
			}
		}
	}
	return false
}

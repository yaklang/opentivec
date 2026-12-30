package adaptive

import (
	"cmp"
	"hash/fnv"
	"slices"
	"time"
)

// eventRing is an O(1) bounded circular buffer of immutable telemetry.Event values.
type eventRing struct {
	buf   []telEvent
	head  int
	count int
	limit int
}

func newEventRing(limit int) eventRing {
	if limit < 0 {
		limit = 0
	}
	return eventRing{limit: limit}
}

func (r *eventRing) push(ev telEvent) {
	if r.limit <= 0 {
		return
	}
	if r.count < len(r.buf) {
		idx := (r.head + r.count) % len(r.buf)
		r.buf[idx] = ev
		r.count++
		return
	}
	if len(r.buf) < r.limit {
		r.buf = append(r.buf, ev)
		r.count = len(r.buf)
		return
	}
	r.buf[r.head] = ev
	r.head = (r.head + 1) % r.limit
}

func (r *eventRing) len() int {
	return r.count
}

func (r *eventRing) forEach(fn func(telEvent)) {
	if r.count == 0 || len(r.buf) == 0 {
		return
	}
	n := len(r.buf)
	for i := 0; i < r.count; i++ {
		fn(r.buf[(r.head+i)%n])
	}
}

func (r *eventRing) compactBefore(cutoff time.Time) {
	if cutoff.IsZero() || r.count == 0 || len(r.buf) == 0 {
		return
	}
	if r.head == 0 {
		hasExpired := false
		for i := 0; i < r.count; i++ {
			if !r.buf[i].Time.IsZero() && r.buf[i].Time.Before(cutoff) {
				hasExpired = true
				break
			}
		}
		if !hasExpired {
			return
		}
	}
	kept := make([]telEvent, 0, r.count)
	r.forEach(func(ev telEvent) {
		if !ev.Time.IsZero() && ev.Time.Before(cutoff) {
			return
		}
		kept = append(kept, ev)
	})
	clear(r.buf)
	copy(r.buf, kept)
	r.head = 0
	r.count = len(kept)
}

func (r *eventRing) exportCloned() []telEvent {
	if r.count == 0 {
		return nil
	}
	out := make([]telEvent, 0, r.count)
	r.forEach(func(ev telEvent) {
		out = append(out, cloneEventImmutable(ev))
	})
	return out
}

type keyedEventItem struct {
	key string
	ev  telEvent
}

// keyedEventRing stores immutable events together with their precomputed EventKey so trigger
// correlation never recomputes SHA/canonical EventKeys on candidate scans.
type keyedEventRing struct {
	buf   []keyedEventItem
	head  int
	count int
	limit int
}

func newKeyedEventRing(limit int) keyedEventRing {
	if limit < 0 {
		limit = 0
	}
	return keyedEventRing{limit: limit}
}

func (r *keyedEventRing) push(key string, ev telEvent) (evicted keyedEventItem) {
	if r.limit <= 0 {
		return keyedEventItem{key: key, ev: ev}
	}
	item := keyedEventItem{key: key, ev: ev}
	if r.count < len(r.buf) {
		idx := (r.head + r.count) % len(r.buf)
		r.buf[idx] = item
		r.count++
		return
	}
	if len(r.buf) < r.limit {
		r.buf = append(r.buf, item)
		r.count = len(r.buf)
		return
	}
	evicted = r.buf[r.head]
	r.buf[r.head] = item
	r.head = (r.head + 1) % r.limit
	return evicted
}

func (r *keyedEventRing) forEach(fn func(key string, ev telEvent)) {
	if r.count == 0 || len(r.buf) == 0 {
		return
	}
	n := len(r.buf)
	for i := 0; i < r.count; i++ {
		it := r.buf[(r.head+i)%n]
		fn(it.key, it.ev)
	}
}

func (r *keyedEventRing) forEachReverse(fn func(key string, ev telEvent)) {
	if r.count == 0 || len(r.buf) == 0 {
		return
	}
	n := len(r.buf)
	for i := r.count - 1; i >= 0; i-- {
		it := r.buf[(r.head+i)%n]
		fn(it.key, it.ev)
	}
}

func (r *keyedEventRing) compactBefore(cutoff time.Time, onRemove func(key string, ev telEvent)) {
	if cutoff.IsZero() || r.count == 0 || len(r.buf) == 0 {
		return
	}
	if r.head == 0 {
		hasExpired := false
		for i := 0; i < r.count; i++ {
			if !r.buf[i].ev.Time.IsZero() && r.buf[i].ev.Time.Before(cutoff) {
				hasExpired = true
				break
			}
		}
		if !hasExpired {
			return
		}
	}
	kept := make([]keyedEventItem, 0, r.count)
	r.forEach(func(key string, ev telEvent) {
		if !ev.Time.IsZero() && ev.Time.Before(cutoff) {
			if onRemove != nil {
				onRemove(key, ev)
			}
			return
		}
		kept = append(kept, keyedEventItem{key: key, ev: ev})
	})
	clear(r.buf)
	copy(r.buf, kept)
	r.head = 0
	r.count = len(kept)
}

func (r *keyedEventRing) exportCloned() []telEvent {
	if r.count == 0 {
		return nil
	}
	out := make([]telEvent, 0, r.count)
	r.forEach(func(_ string, ev telEvent) {
		out = append(out, cloneEventImmutable(ev))
	})
	return out
}

// dedupEventRing is an arrival-order-invariant min-heap retaining the top-recent unique
// overflow trigger candidates by canonical (Time, EventKey).
type dedupEventRing struct {
	limit      int
	items      []keyedEventItem
	indexByKey map[string]int
}

func newDedupEventRing(limit int) dedupEventRing {
	if limit < 0 {
		limit = 0
	}
	return dedupEventRing{limit: limit}
}

func (r *dedupEventRing) swap(i, j int) {
	r.items[i], r.items[j] = r.items[j], r.items[i]
	r.indexByKey[r.items[i].key] = i
	r.indexByKey[r.items[j].key] = j
}

func (r *dedupEventRing) siftUp(idx int) {
	for idx > 0 {
		parent := (idx - 1) / 2
		if compareCandidateCanonical(r.items[idx].ev, r.items[idx].key, r.items[parent].ev, r.items[parent].key) >= 0 {
			break
		}
		r.swap(idx, parent)
		idx = parent
	}
}

func (r *dedupEventRing) siftDown(idx int) {
	n := len(r.items)
	for {
		left := 2*idx + 1
		if left >= n {
			break
		}
		smallest := left
		right := left + 1
		if right < n && compareCandidateCanonical(r.items[right].ev, r.items[right].key, r.items[left].ev, r.items[left].key) < 0 {
			smallest = right
		}
		if compareCandidateCanonical(r.items[smallest].ev, r.items[smallest].key, r.items[idx].ev, r.items[idx].key) >= 0 {
			break
		}
		r.swap(idx, smallest)
		idx = smallest
	}
}

func (r *dedupEventRing) contains(key string) bool {
	if len(r.indexByKey) == 0 {
		return false
	}
	_, ok := r.indexByKey[key]
	return ok
}

func (r *dedupEventRing) push(key string, ev telEvent) (inserted bool, evicted keyedEventItem, hasEvicted bool) {
	if r.limit <= 0 || key == "" {
		return false, keyedEventItem{}, false
	}
	if r.indexByKey == nil {
		r.indexByKey = make(map[string]int)
	}
	if _, dup := r.indexByKey[key]; dup {
		return false, keyedEventItem{}, false
	}
	if len(r.items) < r.limit {
		idx := len(r.items)
		r.items = append(r.items, keyedEventItem{key: key, ev: ev})
		r.indexByKey[key] = idx
		r.siftUp(idx)
		return true, keyedEventItem{}, false
	}
	oldest := r.items[0]
	if compareCandidateCanonical(ev, key, oldest.ev, oldest.key) <= 0 {
		return false, keyedEventItem{}, false
	}
	delete(r.indexByKey, oldest.key)
	r.items[0] = keyedEventItem{key: key, ev: ev}
	r.indexByKey[key] = 0
	r.siftDown(0)
	return true, oldest, true
}

func (r *dedupEventRing) forEach(fn func(key string, ev telEvent)) {
	for _, it := range r.items {
		fn(it.key, it.ev)
	}
}

func (r *dedupEventRing) compactBefore(cutoff time.Time, onRemove func(key string, ev telEvent)) {
	if cutoff.IsZero() || len(r.items) == 0 {
		return
	}
	for len(r.items) > 0 && !r.items[0].ev.Time.IsZero() && r.items[0].ev.Time.Before(cutoff) {
		oldest := r.items[0]
		delete(r.indexByKey, oldest.key)
		lastIdx := len(r.items) - 1
		if lastIdx > 0 {
			r.items[0] = r.items[lastIdx]
			r.indexByKey[r.items[0].key] = 0
			r.items[lastIdx] = keyedEventItem{}
			r.items = r.items[:lastIdx]
			r.siftDown(0)
		} else {
			r.items[0] = keyedEventItem{}
			r.items = r.items[:0]
		}
		if onRemove != nil {
			onRemove(oldest.key, oldest.ev)
		}
	}
}

func (r *dedupEventRing) exportCloned() []telEvent {
	if len(r.items) == 0 {
		return nil
	}
	ordered := slices.Clone(r.items)
	slices.SortFunc(ordered, func(a, b keyedEventItem) int {
		return compareCandidateCanonical(a.ev, a.key, b.ev, b.key)
	})
	out := make([]telEvent, len(ordered))
	for i, it := range ordered {
		out[i] = cloneEventImmutable(it.ev)
	}
	return out
}

type reservoirItem struct {
	ev        telEvent
	key       string
	entityKey string
	ordinal   int
	hash      uint64
}

func compareReservoirPriority(a, b reservoirItem) int {
	if c := cmp.Compare(a.ordinal, b.ordinal); c != 0 {
		return c
	}
	if c := cmp.Compare(a.hash, b.hash); c != 0 {
		return c
	}
	if c := a.ev.Time.Compare(b.ev.Time); c != 0 {
		return c
	}
	return cmp.Compare(a.key, b.key)
}

func itemIsWorse(a, b reservoirItem) bool {
	return compareReservoirPriority(a, b) > 0
}

// decisionBucket is a bounded entity-stratified reservoir for one fixed time slice.
type decisionBucket struct {
	id           int64
	limit        int
	items        []reservoirItem
	heap         []int
	posInHeap    []int
	entityCounts map[string]int
}

func newDecisionBucket(id int64, limit int) *decisionBucket {
	return &decisionBucket{
		id:           id,
		limit:        limit,
		entityCounts: make(map[string]int),
	}
}

func (b *decisionBucket) add(ev telEvent, key, entityKey string, h uint64) (added bool, evicted reservoirItem, hasEvicted bool) {
	if b.limit <= 0 {
		return false, reservoirItem{}, false
	}
	ord := b.entityCounts[entityKey] + 1
	cand := reservoirItem{
		ev:        ev,
		key:       key,
		entityKey: entityKey,
		ordinal:   ord,
		hash:      h,
	}
	if len(b.items) < b.limit {
		slot := len(b.items)
		b.items = append(b.items, cand)
		b.heap = append(b.heap, slot)
		b.posInHeap = append(b.posInHeap, slot)
		b.entityCounts[entityKey] = ord
		b.siftUp(slot)
		return true, reservoirItem{}, false
	}
	worstSlot := b.heap[0]
	worst := b.items[worstSlot]
	if !itemIsWorse(worst, cand) {
		return false, reservoirItem{}, false
	}
	oldEnt := worst.entityKey
	if c := b.entityCounts[oldEnt] - 1; c <= 0 {
		delete(b.entityCounts, oldEnt)
	} else {
		b.entityCounts[oldEnt] = c
	}
	b.entityCounts[entityKey] = ord
	b.items[worstSlot] = cand
	b.siftDown(0)
	return true, worst, true
}

func (b *decisionBucket) restoreItems(entries []ReservoirEntrySnapshot, admit func(telEvent) bool, onInsert func(string, telEvent)) {
	b.items = make([]reservoirItem, 0, len(entries))
	b.heap = make([]int, 0, len(entries))
	b.posInHeap = make([]int, 0, len(entries))
	b.entityCounts = make(map[string]int)
	for _, e := range entries {
		if !admit(e.Event) {
			continue
		}
		k := e.eventKey()
		slot := len(b.items)
		b.items = append(b.items, reservoirItem{
			ev:        cloneEventImmutable(e.Event),
			key:       k,
			entityKey: e.EntityKey,
			ordinal:   e.Ordinal,
			hash:      e.Hash,
		})
		b.heap = append(b.heap, slot)
		b.posInHeap = append(b.posInHeap, slot)
		if e.Ordinal > b.entityCounts[e.EntityKey] {
			b.entityCounts[e.EntityKey] = e.Ordinal
		}
		b.siftUp(slot)
		if onInsert != nil {
			onInsert(k, e.Event)
		}
	}
}

func (b *decisionBucket) swapHeap(i, j int) {
	si, sj := b.heap[i], b.heap[j]
	b.heap[i], b.heap[j] = sj, si
	b.posInHeap[si] = j
	b.posInHeap[sj] = i
}

func (b *decisionBucket) siftUp(heapIdx int) {
	for heapIdx > 0 {
		parent := (heapIdx - 1) / 2
		if !itemIsWorse(b.items[b.heap[heapIdx]], b.items[b.heap[parent]]) {
			break
		}
		b.swapHeap(heapIdx, parent)
		heapIdx = parent
	}
}

func (b *decisionBucket) siftDown(heapIdx int) {
	n := len(b.heap)
	for {
		left := 2*heapIdx + 1
		if left >= n {
			break
		}
		best := left
		right := left + 1
		if right < n && itemIsWorse(b.items[b.heap[right]], b.items[b.heap[left]]) {
			best = right
		}
		if !itemIsWorse(b.items[b.heap[best]], b.items[b.heap[heapIdx]]) {
			break
		}
		b.swapHeap(heapIdx, best)
		heapIdx = best
	}
}

type decisionReservoir struct {
	sliceWidth       time.Duration
	maxActiveBuckets int
	bucketCap        int
	buckets          map[int64]*decisionBucket
}

func newDecisionReservoir(totalSpan time.Duration, totalCap int) *decisionReservoir {
	if totalCap <= 0 {
		totalCap = defaultMaxDecisionEvents
	}
	if totalSpan <= 0 {
		totalSpan = defaultQuarantineWindow + defaultTrainWindow
	}
	numSlices := min(defaultDecisionBuckets, max(4, totalCap/8))
	if totalCap < 8 {
		numSlices = max(1, totalCap)
	}
	sliceWidth := max(time.Second, totalSpan/time.Duration(numSlices))
	bucketCap := max(1, (totalCap+numSlices-1)/numSlices)
	return &decisionReservoir{
		sliceWidth:       sliceWidth,
		maxActiveBuckets: numSlices + 2,
		bucketCap:        bucketCap,
		buckets:          make(map[int64]*decisionBucket),
	}
}

func (r *decisionReservoir) bucketID(ts time.Time) int64 {
	if ts.IsZero() {
		return 0
	}
	return ts.UnixNano() / int64(r.sliceWidth)
}

// A bucket ID only has meaning at the width that produced it. Preserve the
// original slot order and ordinals whenever they fit the current layout.
func (r *decisionReservoir) restoreBuckets(saved []DecisionBucketSnapshot, admit func(telEvent) bool, retain func(string, telEvent)) (rebinned bool) {
	seen := make(map[int64]bool, len(saved))
	rebinned = len(saved) > r.maxActiveBuckets || slices.ContainsFunc(saved, func(b DecisionBucketSnapshot) bool {
		duplicate := seen[b.ID]
		seen[b.ID] = true
		return duplicate || len(b.Items) > r.bucketCap || slices.ContainsFunc(b.Items, func(it ReservoirEntrySnapshot) bool {
			return r.bucketID(it.Event.Time) != b.ID
		})
	})
	if !rebinned {
		for _, bs := range saved {
			b := newDecisionBucket(bs.ID, r.bucketCap)
			b.restoreItems(bs.Items, admit, retain)
			r.buckets[bs.ID] = b
		}
		return false
	}

	// Replay through the regular sampler, including its per-entity budget.
	// Only final survivors hold a reference after the resize.
	for _, bs := range saved {
		for _, item := range bs.Items {
			if admit(item.Event) {
				r.add(cloneEventImmutable(item.Event), item.eventKey(), nil)
			}
		}
	}
	for _, b := range r.buckets {
		for _, it := range b.items {
			retain(it.key, it.ev)
		}
	}
	return true
}

func (r *decisionReservoir) add(ev telEvent, key string, onEvict func(key string, ev telEvent)) (added bool) {
	bID := r.bucketID(ev.Time)
	b, ok := r.buckets[bID]
	if !ok {
		if len(r.buckets) >= r.maxActiveBuckets {
			var minID int64
			first := true
			for id := range r.buckets {
				if first || id < minID {
					minID = id
					first = false
				}
			}
			if !first && bID < minID {
				return false
			}
			if oldB := r.buckets[minID]; oldB != nil && onEvict != nil {
				for _, it := range oldB.items {
					onEvict(it.key, it.ev)
				}
			}
			delete(r.buckets, minID)
		}
		b = newDecisionBucket(bID, r.bucketCap)
		r.buckets[bID] = b
	}
	h := fnv.New64a()
	_, _ = h.Write([]byte(key))
	added, evicted, hasEvicted := b.add(ev, key, riskEntityKeyForDecision(ev), h.Sum64())
	if hasEvicted && onEvict != nil {
		onEvict(evicted.key, evicted.ev)
	}
	return added
}

// forEachInTimeRange visits resident decisions in [start, end] across only overlapping time buckets,
// enabling late-arriving BanEvents to bind trigger candidates even after short-term ring compaction.
func (r *decisionReservoir) forEachInTimeRange(start, end time.Time, fn func(key string, ev telEvent)) {
	if len(r.buckets) == 0 || end.Before(start) {
		return
	}
	if start.IsZero() || end.IsZero() {
		for _, b := range r.buckets {
			for _, it := range b.items {
				fn(it.key, it.ev)
			}
		}
		return
	}
	minID := r.bucketID(start)
	maxID := r.bucketID(end)
	for id := minID; id <= maxID; id++ {
		b := r.buckets[id]
		if b == nil {
			continue
		}
		for _, it := range b.items {
			if !it.ev.Time.Before(start) && !it.ev.Time.After(end) {
				fn(it.key, it.ev)
			}
		}
	}
}

func (r *decisionReservoir) compactBefore(cutoff time.Time, onRemove func(key string, ev telEvent)) {
	if cutoff.IsZero() || len(r.buckets) == 0 {
		return
	}
	minKeepID := r.bucketID(cutoff)
	for id, b := range r.buckets {
		if id < minKeepID {
			if onRemove != nil {
				for _, it := range b.items {
					onRemove(it.key, it.ev)
				}
			}
			delete(r.buckets, id)
			continue
		}
		if id == minKeepID {
			var survivors []reservoirItem
			hasExpired := false
			for _, it := range b.items {
				if !it.ev.Time.IsZero() && it.ev.Time.Before(cutoff) {
					hasExpired = true
					if onRemove != nil {
						onRemove(it.key, it.ev)
					}
					continue
				}
				survivors = append(survivors, it)
			}
			if hasExpired {
				if len(survivors) == 0 {
					delete(r.buckets, id)
				} else {
					slices.SortFunc(survivors, compareReservoirPriority)
					nb := newDecisionBucket(id, r.bucketCap)
					for _, sit := range survivors {
						added, evicted, hasEvicted := nb.add(sit.ev, sit.key, sit.entityKey, sit.hash)
						if !added && onRemove != nil {
							onRemove(sit.key, sit.ev)
						} else if hasEvicted && onRemove != nil {
							onRemove(evicted.key, evicted.ev)
						}
					}
					r.buckets[id] = nb
				}
			}
		}
	}
}

func (r *decisionReservoir) exportSorted(cutoff, now time.Time) []telEvent {
	if len(r.buckets) == 0 {
		return nil
	}
	ids := make([]int64, 0, len(r.buckets))
	total := 0
	for id, b := range r.buckets {
		ids = append(ids, id)
		total += len(b.items)
	}
	slices.Sort(ids)
	out := make([]telEvent, 0, total)
	for _, id := range ids {
		b := r.buckets[id]
		ordered := slices.Clone(b.items)
		slices.SortFunc(ordered, compareReservoirPriority)
		for _, it := range ordered {
			ev := it.ev
			if !cutoff.IsZero() && !ev.Time.IsZero() && ev.Time.Before(cutoff) {
				continue
			}
			if !now.IsZero() && ev.Time.After(now) {
				continue
			}
			out = append(out, cloneEventImmutable(ev))
		}
	}
	return out
}

func (r *decisionReservoir) exportBuckets() []DecisionBucketSnapshot {
	if len(r.buckets) == 0 {
		return nil
	}
	ids := make([]int64, 0, len(r.buckets))
	for id := range r.buckets {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	out := make([]DecisionBucketSnapshot, 0, len(ids))
	for _, id := range ids {
		b := r.buckets[id]
		items := make([]ReservoirEntrySnapshot, len(b.items))
		for i, it := range b.items {
			items[i] = ReservoirEntrySnapshot{
				Event:     cloneEventImmutable(it.ev),
				Key:       it.key,
				EntityKey: it.entityKey,
				Ordinal:   it.ordinal,
				Hash:      it.hash,
			}
		}
		out = append(out, DecisionBucketSnapshot{ID: id, Items: items})
	}
	return out
}

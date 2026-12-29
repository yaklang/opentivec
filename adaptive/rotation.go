package adaptive

import (
	"encoding/binary"
	"hash/fnv"
	"time"

	"github.com/yaklang/opentivec/telemetry"
)

const (
	maxRotationRecords = 1 << 18
	rotationRecordSize = 16
)

// rotationHistory remembers which decisions left the window, for bans that
// have not arrived yet. A ban copies what it needs on arrival, so the history
// only has to outlast delivery delay rather than the ban itself.
//
// It is a ring in release order, shared by all owners. Overwriting a record
// moves forgotten forward instead of blurring the remaining records.
type rotationHistory struct {
	records   []rotationRecord
	head      int
	count     int
	forgotten time.Time // Decisions up to here may be missing from records.
	cutoff    time.Time // Decisions before here can no longer matter.
}

type rotationRecord struct {
	key uint64
	at  int64
}

type rotationSnapshot struct {
	Forgotten time.Time `json:"forgotten,omitzero"`
	Records   []byte    `json:"records,omitempty"` // Big-endian key and Unix nanoseconds.
}

func rotationKey(key string) uint64 {
	h := fnv.New64a()
	h.Write([]byte(key))
	return h.Sum64()
}

func (h *rotationHistory) record(ev telemetry.Event) {
	if ev.Decision == nil || ev.Time.IsZero() || ev.Time.Before(h.cutoff) {
		return
	}
	for _, r := range decisionTriggerRefs(ev.Decision) {
		if r.Kind != "" && r.Digest != "" {
			h.push(rotationRecord{rotationKey(ev.Owner + "\x00" + r.Kind + "\x00" + r.Digest), ev.Time.UnixNano()})
		}
	}
}

func (h *rotationHistory) push(rec rotationRecord) {
	if h.count == len(h.records) {
		if h.count == maxRotationRecords {
			h.forget(h.records[h.head].at)
			h.records[h.head] = rec
			h.head = (h.head + 1) % len(h.records)
			return
		}
		grown := make([]rotationRecord, min(max(1024, 2*h.count), maxRotationRecords))
		n := copy(grown, h.records[h.head:])
		copy(grown[n:], h.records[:h.head])
		h.records, h.head = grown, 0
	}
	h.records[(h.head+h.count)%len(h.records)] = rec
	h.count++
}

func (h *rotationHistory) forget(at int64) {
	if t := time.Unix(0, at).UTC(); t.After(h.forgotten) {
		h.forgotten = t
	}
}

// annotate stores the latest rotated decision that entry could have selected.
// Only that one matters: a resident candidate is ambiguous exactly when a
// missing one is at least as recent.
func (h *rotationHistory) annotate(entry *RiskFeedbackEntry, window time.Duration) {
	keys := banTriggerIndexKeys(entry.Event)
	if len(keys) == 0 || entry.Event.Time.IsZero() {
		return
	}
	end := entry.Event.Time
	start := end.Add(-window)
	if !h.forgotten.Before(start) {
		at := h.forgotten
		if at.After(end) {
			at = end
		}
		entry.recordMissing(keys[0], at)
	}
	hashes := make([]uint64, len(keys))
	for i, k := range keys {
		hashes[i] = rotationKey(k)
	}
	first, last := start.UnixNano(), end.UnixNano()
	tail := min(h.head+h.count, len(h.records))
	for _, part := range [][]rotationRecord{h.records[h.head:tail], h.records[:h.head+h.count-tail]} {
		for _, rec := range part {
			if rec.at < first || rec.at > last {
				continue
			}
			for i, hash := range hashes {
				if rec.key == hash {
					entry.recordMissing(keys[i], time.Unix(0, rec.at).UTC())
				}
			}
		}
	}
}

func (h *rotationHistory) compactBefore(cutoff time.Time) {
	h.cutoff = cutoff
	if h.forgotten.Before(cutoff) {
		h.forgotten = time.Time{}
	}
	limit := cutoff.UnixNano()
	for h.count > 0 && h.records[h.head].at < limit {
		h.head = (h.head + 1) % len(h.records)
		h.count--
	}
	if h.count == 0 {
		h.records, h.head = nil, 0
	}
}

func (h *rotationHistory) snapshot() *rotationSnapshot {
	out := &rotationSnapshot{Forgotten: h.forgotten, Records: make([]byte, 0, h.count*rotationRecordSize)}
	for i := range h.count {
		rec := h.records[(h.head+i)%len(h.records)]
		out.Records = binary.BigEndian.AppendUint64(out.Records, rec.key)
		out.Records = binary.BigEndian.AppendUint64(out.Records, uint64(rec.at))
	}
	return out
}

// restore also accepts the per-key intervals of older checkpoints. They cannot
// be turned back into records, so treat everything they cover as forgotten.
func (h *rotationHistory) restore(snap *rotationSnapshot, legacy map[string][]telTimeRange) {
	*h = rotationHistory{}
	if snap == nil {
		for _, spans := range legacy {
			for _, span := range spans {
				if span.End.After(h.forgotten) {
					h.forgotten = span.End
				}
			}
		}
		return
	}
	h.forgotten = snap.Forgotten
	for data := snap.Records; len(data) >= rotationRecordSize; data = data[rotationRecordSize:] {
		h.push(rotationRecord{binary.BigEndian.Uint64(data), int64(binary.BigEndian.Uint64(data[8:]))})
	}
}

// Older checkpoints looked up rotation intervals for each ban at export time.
func (e *RiskFeedbackEntry) recordLegacyMissing(legacy map[string][]telTimeRange, window time.Duration) {
	if len(legacy) == 0 {
		return
	}
	end := e.Event.Time
	for _, k := range banTriggerIndexKeys(e.Event) {
		for _, span := range legacy[k] {
			at := span.End
			if at.After(end) {
				at = end
			}
			if !span.Start.After(end) && !at.Before(end.Add(-window)) {
				e.recordMissing(k, at)
			}
		}
	}
}

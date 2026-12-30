package train

import (
	"cmp"
	"slices"
	"time"

	"github.com/yaklang/opentivec/fingerprint"
	"github.com/yaklang/opentivec/infer"
)

// EvalMetrics summarizes pairwise matching accuracy on positive and hard-negative samples.
// PositiveRecall, HardNegativeFPR and BalancedAccuracy weigh samples by PairSample.Weight,
// while the Correct and Total fields count them.
type EvalMetrics struct {
	PositiveRecall      float64 `json:"positive_recall"`
	HardNegativeFPR     float64 `json:"hard_negative_fpr"`
	HardNegativeCorrect int     `json:"hard_negative_correct"`
	HardNegativeTotal   int     `json:"hard_negative_total"`
	PositiveCorrect     int     `json:"positive_correct"`
	PositiveTotal       int     `json:"positive_total"`
	BalancedAccuracy    float64 `json:"balanced_accuracy"`
}

// GateVerdict records whether a learned pairwise matcher passed offline safety admission
// compared against the calibrated profile-rule baseline.
type GateVerdict struct {
	Admitted  bool        `json:"admitted"`
	Reason    string      `json:"reason"`
	Candidate EvalMetrics `json:"candidate"`
	Baseline  EvalMetrics `json:"baseline"`
}

// EvaluateMatcher computes positive recall and hard-negative false-positive rate for m on ds.
func EvaluateMatcher(ds *Dataset, m fingerprint.Matcher) EvalMetrics {
	var out EvalMetrics
	if ds == nil || m == nil {
		return out
	}
	var recalledWeight, positiveWeight, correctWeight, totalWeight float64
	for _, s := range ds.Samples {
		switch s.Kind {
		case PairWeakPositive:
			w := positiveOr(s.Weight, 1.0)
			out.PositiveTotal++
			positiveWeight += w
			if m.Same(s.A, s.B) {
				out.PositiveCorrect++
				recalledWeight += w
			}
		case PairHardNegative:
			w := positiveOr(s.Weight, 1.0)
			out.HardNegativeTotal++
			totalWeight += w
			if !m.Same(s.A, s.B) {
				out.HardNegativeCorrect++
				correctWeight += w
			}
		}
	}
	if out.PositiveTotal > 0 {
		out.PositiveRecall = recalledWeight / positiveWeight
	}
	var tnr float64
	if out.HardNegativeTotal > 0 {
		tnr = correctWeight / totalWeight
		out.HardNegativeFPR = 1.0 - tnr
	}
	if out.PositiveTotal > 0 && out.HardNegativeTotal > 0 {
		out.BalancedAccuracy = 0.5 * (out.PositiveRecall + tnr)
	} else if out.PositiveTotal > 0 {
		out.BalancedAccuracy = out.PositiveRecall
	}
	return out
}

// sufficientPositives reports whether the weak positives of ds weigh at least minPositives, so
// repeated observations of one device count only up to its weight cap.
func sufficientPositives(ds *Dataset, minPositives int) bool {
	var total float64
	for _, s := range ds.Samples {
		if s.Kind == PairWeakPositive {
			total += positiveOr(s.Weight, 1.0)
		}
	}
	return total+1e-9 >= float64(minPositives)
}

// HardNegativeDevices counts independent hard-negative evidence: the size of a set of
// original records in which no recovered device, candidate fingerprint, or current
// fingerprint of an owner appears twice. Repeating any one of them cannot inflate the
// count, and the count is always backed by records that exist in the dataset.
//
// Records are considered in the order they were confirmed and the set only ever grows, so
// evidence confirmed later never lowers the count. Finding the largest such set is NP-hard;
// the search per record is bounded, so on large, heavily overlapping data the count may be
// conservative.
func (ds *Dataset) HardNegativeDevices() int {
	if ds == nil {
		return 0
	}
	type record struct {
		at   time.Time
		keys [3]string
	}
	var records []record
	for _, s := range ds.Samples {
		if s.Kind != PairHardNegative {
			continue
		}
		// A sample without features is only identified by its device.
		r := record{at: s.confirmed}
		if r.at.IsZero() {
			r.at = s.Time
		}
		for i, id := range [3]string{s.DeviceDigest, featuresFingerprint(s.A), featuresFingerprint(s.B)} {
			if id == "" {
				id = "device:" + s.DeviceDigest
			}
			r.keys[i] = string(rune('0'+i)) + s.Owner + "\x00" + id
		}
		records = append(records, r)
	}
	slices.SortFunc(records, func(a, b record) int {
		return cmp.Or(a.at.Compare(b.at), slices.Compare(a.keys[:], b.keys[:]))
	})

	set := disjointSet{ids: make(map[string]int)}
	seen := make(map[[3]string]struct{}, len(records))
	for _, r := range records {
		if _, dup := seen[r.keys]; dup {
			continue
		}
		seen[r.keys] = struct{}{}
		set.add(r.keys)
	}
	return set.size
}

// maxDisjointSearchSteps bounds the records examined while making room for one new record.
const maxDisjointSearchSteps = 1 << 14

// disjointSet incrementally selects records that share no key.
type disjointSet struct {
	ids     map[string]int
	records [][3]int // key ids of every record added so far
	byKey   [][]int  // key id -> records using it
	holder  []int    // key id -> selected record using it, or -1
	size    int

	// State of the exchange being searched.
	added   []bool // records selected by the exchange
	skipped []bool // records already ruled out on the current branch
	evicted []int  // previously selected records displaced by the exchange
	limit   int    // maximum len(evicted)
	limited bool   // whether limit cut off a branch
	steps   int
}

// add offers a record, selecting it when that enlarges the set, possibly by exchanging
// n selected records for n+1 others. Smaller exchanges are tried first.
func (d *disjointSet) add(keys [3]string) {
	var rec [3]int
	r := len(d.records)
	for i, key := range keys {
		id, ok := d.ids[key]
		if !ok {
			id = len(d.ids)
			d.ids[key] = id
			d.byKey = append(d.byKey, nil)
			d.holder = append(d.holder, -1)
		}
		rec[i] = id
		d.byKey[id] = append(d.byKey[id], r)
	}
	d.records = append(d.records, rec)
	d.added = append(d.added, false)
	d.skipped = append(d.skipped, false)

	d.steps = maxDisjointSearchSteps
	for d.limit = 0; d.steps > 0; d.limit++ {
		d.limited = false
		if d.exchange(r, 1) {
			d.size++
			clear(d.added)
			d.evicted = d.evicted[:0]
			return
		}
		if !d.limited {
			return
		}
	}
}

// exchange selects r as the n-th added record, displacing conflicting ones, and continues
// until more records were added than evicted. It restores the set when it fails.
func (d *disjointSet) exchange(r, n int) bool {
	base := len(d.evicted)
	for _, k := range d.records[r] {
		if m := d.holder[k]; m >= 0 {
			d.hold(m, -1)
			d.evicted = append(d.evicted, m)
		}
	}
	d.hold(r, r)
	d.added[r] = true
	if n > len(d.evicted) {
		return true
	}
	if len(d.evicted) > d.limit {
		d.limited = true
	} else if d.refill(n) {
		return true
	}
	d.added[r] = false
	d.hold(r, -1)
	for _, m := range d.evicted[base:] {
		d.hold(m, m)
	}
	d.evicted = d.evicted[:base]
	return false
}

// refill tries every record that could reuse a key freed by the evicted ones.
func (d *disjointSet) refill(n int) bool {
	var tried []int
	defer func() {
		for _, r := range tried {
			d.skipped[r] = false
		}
	}()
	for _, m := range d.evicted {
		for _, k := range d.records[m] {
			if d.holder[k] >= 0 {
				continue
			}
			for _, r := range d.byKey[k] {
				if d.steps <= 0 {
					return false
				}
				d.steps--
				if d.skipped[r] || d.blocked(r) {
					continue
				}
				if d.exchange(r, n+1) {
					return true
				}
				d.skipped[r] = true
				tried = append(tried, r)
			}
		}
	}
	return false
}

// blocked reports whether r shares a key with a record added by the current exchange.
func (d *disjointSet) blocked(r int) bool {
	for _, k := range d.records[r] {
		if m := d.holder[k]; m >= 0 && d.added[m] {
			return true
		}
	}
	return false
}

func (d *disjointSet) hold(r, by int) {
	for _, k := range d.records[r] {
		d.holder[k] = by
	}
}

// EvaluateMatcherGate compares a learned candidate matcher against the calibrated profile-threshold
// baseline and rejects learned parameters when evidence is sparse or regresses on hard negatives.
// minPositives is the total PairSample.Weight of weak positives, which is their number unless
// weights are capped. minHardNegatives is the number of distinct devices with hard negatives.
func EvaluateMatcherGate(
	ds *Dataset,
	candidate *infer.Matcher,
	baseline *infer.Matcher,
	minPositives int,
	minHardNegatives int,
	minPositiveRecall float64,
) GateVerdict {
	baseMetrics := EvaluateMatcher(ds, baseline)
	candMetrics := baseMetrics
	if candidate != nil {
		candMetrics = EvaluateMatcher(ds, candidate)
	}

	if ds == nil || !sufficientPositives(ds, minPositives) {
		return GateVerdict{
			Admitted:  false,
			Reason:    "insufficient_positives",
			Candidate: candMetrics,
			Baseline:  baseMetrics,
		}
	}
	if ds.HardNegativeDevices() < minHardNegatives {
		return GateVerdict{
			Admitted:  false,
			Reason:    "insufficient_hard_negatives",
			Candidate: candMetrics,
			Baseline:  baseMetrics,
		}
	}
	if candidate == nil {
		return GateVerdict{
			Admitted:  false,
			Reason:    "candidate_unavailable",
			Candidate: candMetrics,
			Baseline:  baseMetrics,
		}
	}
	if candMetrics.HardNegativeFPR > baseMetrics.HardNegativeFPR+1e-9 {
		return GateVerdict{
			Admitted:  false,
			Reason:    "hard_negative_fpr_regression",
			Candidate: candMetrics,
			Baseline:  baseMetrics,
		}
	}
	if candMetrics.PositiveRecall+1e-9 < minPositiveRecall {
		return GateVerdict{
			Admitted:  false,
			Reason:    "positive_recall_below_floor",
			Candidate: candMetrics,
			Baseline:  baseMetrics,
		}
	}
	if candMetrics.BalancedAccuracy+1e-9 < baseMetrics.BalancedAccuracy {
		return GateVerdict{
			Admitted:  false,
			Reason:    "balanced_accuracy_regression",
			Candidate: candMetrics,
			Baseline:  baseMetrics,
		}
	}
	return GateVerdict{
		Admitted:  true,
		Reason:    "admitted",
		Candidate: candMetrics,
		Baseline:  baseMetrics,
	}
}

// EvaluateMatcherIncumbentGate evaluates candidate against the currently serving online incumbent
// on an entity-disjoint holdout validation Dataset. When validation samples are sparse or
// candidate regresses on hard-negative FPR, positive recall floor, or balanced accuracy,
// it rejects publication so the serving incumbent remains active.
func EvaluateMatcherIncumbentGate(
	valDS *Dataset,
	candidate *infer.Matcher,
	incumbent *infer.Matcher,
	minValPositives int,
	minValHardNegatives int,
	minPositiveRecall float64,
) GateVerdict {
	if minValPositives <= 0 {
		minValPositives = 4
	}
	if minValHardNegatives <= 0 {
		minValHardNegatives = 2
	}
	if !(minPositiveRecall > 0 && minPositiveRecall <= 1) {
		minPositiveRecall = defaultMinPositiveRecall
	}
	return EvaluateMatcherGate(valDS, candidate, incumbent, minValPositives, minValHardNegatives, minPositiveRecall)
}

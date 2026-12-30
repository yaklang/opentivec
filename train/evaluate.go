package train

import (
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

type hardNegTriple struct {
	old  int
	cand int
	curr int
}

// HardNegativeDevices counts independent hard-negative evidence, bounding each recovered
// device, candidate fingerprint, and current fingerprint to at most one so repeated
// recoveries of one device or fingerprint do not inflate evidence while overlapping
// records do not reduce already independent evidence.
func (ds *Dataset) HardNegativeDevices() int {
	if ds == nil {
		return 0
	}
	oldIDs := make(map[string]int)
	candIDs := make(map[string]int)
	currIDs := make(map[string]int)
	intern := func(m map[string]int, key string) int {
		if id, ok := m[key]; ok {
			return id
		}
		id := len(m)
		m[key] = id
		return id
	}

	seen := make(map[hardNegTriple]struct{})
	var triples []hardNegTriple
	for _, s := range ds.Samples {
		if s.Kind != PairHardNegative {
			continue
		}
		candFP := featuresFingerprint(s.A)
		if candFP == "" {
			candFP = "dev:" + s.DeviceDigest
		}
		currFP := featuresFingerprint(s.B)
		if currFP == "" {
			currFP = "dev:" + s.DeviceDigest
		}
		t := hardNegTriple{
			old:  intern(oldIDs, s.Owner+"\x00"+s.DeviceDigest),
			cand: intern(candIDs, s.Owner+"\x00"+candFP),
			curr: intern(currIDs, s.Owner+"\x00"+currFP),
		}
		if _, dup := seen[t]; dup {
			continue
		}
		seen[t] = struct{}{}
		triples = append(triples, t)
	}
	if len(triples) == 0 {
		return 0
	}

	nOld, nCand, nCurr := len(oldIDs), len(candIDs), len(currIDs)
	parent := make([]int, nOld+nCand+nCurr)
	for i := range parent {
		parent[i] = i
	}
	find := func(x int) int {
		for parent[x] != x {
			parent[x] = parent[parent[x]]
			x = parent[x]
		}
		return x
	}
	union := func(a, b int) {
		ra, rb := find(a), find(b)
		if ra != rb {
			parent[ra] = rb
		}
	}
	for _, t := range triples {
		o := t.old
		c := nOld + t.cand
		u := nOld + nCand + t.curr
		union(o, c)
		union(o, u)
	}

	comps := make(map[int][]hardNegTriple)
	for _, t := range triples {
		root := find(t.old)
		comps[root] = append(comps[root], t)
	}

	total := 0
	for _, comp := range comps {
		total += countComponentHardNegatives(comp)
	}
	return total
}

func countComponentHardNegatives(comp []hardNegTriple) int {
	if len(comp) == 0 {
		return 0
	}
	if len(comp) == 1 {
		return 1
	}
	oldMap := make(map[int]int)
	candMap := make(map[int]int)
	currMap := make(map[int]int)
	remap := func(m map[int]int, id int) int {
		if v, ok := m[id]; ok {
			return v
		}
		v := len(m)
		m[id] = v
		return v
	}
	local := make([]hardNegTriple, len(comp))
	for i, t := range comp {
		local[i] = hardNegTriple{
			old:  remap(oldMap, t.old),
			cand: remap(candMap, t.cand),
			curr: remap(currMap, t.curr),
		}
	}
	nOld, nCand, nCurr := len(oldMap), len(candMap), len(currMap)
	if nOld == 1 || nCand == 1 || nCurr == 1 {
		return 1
	}
	// Each layered network bounds every node in all three key sets to capacity 1;
	// taking the minimum across all three middle layers stays monotone and order-independent.
	best := layeredUnitMaxFlow(nOld, nCand, nCurr, local, func(t hardNegTriple) (int, int, int) {
		return t.old, t.cand, t.curr
	})
	if best > 1 {
		if f := layeredUnitMaxFlow(nCand, nOld, nCurr, local, func(t hardNegTriple) (int, int, int) {
			return t.cand, t.old, t.curr
		}); f < best {
			best = f
		}
	}
	if best > 1 {
		if f := layeredUnitMaxFlow(nOld, nCurr, nCand, local, func(t hardNegTriple) (int, int, int) {
			return t.old, t.curr, t.cand
		}); f < best {
			best = f
		}
	}
	return best
}

type flowEdge struct {
	to  int
	rev int
	cap int
}

// layeredUnitMaxFlow computes maximum vertex-disjoint A -> B -> C paths in a
// unit-capacity network (src -> A -> B_in -> B_out -> C -> snk) using Dinic's algorithm.
func layeredUnitMaxFlow(nA, nB, nC int, triples []hardNegTriple, project func(hardNegTriple) (int, int, int)) int {
	src := 0
	aOff := 1
	bInOff := aOff + nA
	bOutOff := bInOff + nB
	cOff := bOutOff + nB
	snk := cOff + nC
	nNodes := snk + 1

	adj := make([][]flowEdge, nNodes)
	addEdge := func(u, v int) {
		adj[u] = append(adj[u], flowEdge{to: v, rev: len(adj[v]), cap: 1})
		adj[v] = append(adj[v], flowEdge{to: u, rev: len(adj[u]) - 1, cap: 0})
	}
	for a := range nA {
		addEdge(src, aOff+a)
	}
	for b := range nB {
		addEdge(bInOff+b, bOutOff+b)
	}
	for c := range nC {
		addEdge(cOff+c, snk)
	}

	type edgePair struct{ u, v int }
	seenAB := make(map[edgePair]struct{}, len(triples))
	seenBC := make(map[edgePair]struct{}, len(triples))
	for _, t := range triples {
		a, b, c := project(t)
		ab := edgePair{a, b}
		if _, ok := seenAB[ab]; !ok {
			seenAB[ab] = struct{}{}
			addEdge(aOff+a, bInOff+b)
		}
		bc := edgePair{b, c}
		if _, ok := seenBC[bc]; !ok {
			seenBC[bc] = struct{}{}
			addEdge(bOutOff+b, cOff+c)
		}
	}

	level := make([]int, nNodes)
	queue := make([]int, 0, nNodes)
	bfs := func() bool {
		for i := range level {
			level[i] = -1
		}
		level[src] = 0
		queue = append(queue[:0], src)
		for head := 0; head < len(queue); head++ {
			u := queue[head]
			for _, e := range adj[u] {
				if e.cap > 0 && level[e.to] < 0 {
					level[e.to] = level[u] + 1
					queue = append(queue, e.to)
				}
			}
		}
		return level[snk] >= 0
	}

	iter := make([]int, nNodes)
	var dfs func(int) int
	dfs = func(u int) int {
		if u == snk {
			return 1
		}
		for ; iter[u] < len(adj[u]); iter[u]++ {
			e := &adj[u][iter[u]]
			if e.cap > 0 && level[e.to] == level[u]+1 {
				if dfs(e.to) > 0 {
					e.cap--
					adj[e.to][e.rev].cap++
					return 1
				}
			}
		}
		return 0
	}

	flow := 0
	for bfs() {
		clear(iter)
		for dfs(src) > 0 {
			flow++
		}
	}
	return flow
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

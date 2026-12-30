package train

import (
	"cmp"
	"slices"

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

type rawHardNegTriple struct {
	old  string
	cand string
	curr string
}

type hardNegTriple struct {
	old  int
	cand int
	curr int
}

// HardNegativeDevices counts independent hard-negative evidence by finding mutually
// disjoint hard-negative records across recovered device, candidate fingerprint, and
// current fingerprint within each owner. Repeated recoveries of one device or
// fingerprint cannot inflate the count, and adding overlapping records does not
// reduce already independent evidence.
func (ds *Dataset) HardNegativeDevices() int {
	if ds == nil {
		return 0
	}

	seen := make(map[rawHardNegTriple]struct{})
	var raw []rawHardNegTriple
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
		rt := rawHardNegTriple{
			old:  s.Owner + "\x00" + s.DeviceDigest,
			cand: s.Owner + "\x00" + candFP,
			curr: s.Owner + "\x00" + currFP,
		}
		if _, dup := seen[rt]; dup {
			continue
		}
		seen[rt] = struct{}{}
		raw = append(raw, rt)
	}
	if len(raw) == 0 {
		return 0
	}
	if len(raw) == 1 {
		return 1
	}

	// Sort raw triples so ID assignment and component processing are independent of sample order.
	slices.SortFunc(raw, func(a, b rawHardNegTriple) int {
		if c := cmp.Compare(a.old, b.old); c != 0 {
			return c
		}
		if c := cmp.Compare(a.cand, b.cand); c != 0 {
			return c
		}
		return cmp.Compare(a.curr, b.curr)
	})

	oldIDs := make(map[string]int, len(raw))
	candIDs := make(map[string]int, len(raw))
	currIDs := make(map[string]int, len(raw))
	intern := func(m map[string]int, key string) int {
		if id, ok := m[key]; ok {
			return id
		}
		id := len(m)
		m[key] = id
		return id
	}

	triples := make([]hardNegTriple, len(raw))
	for i, rt := range raw {
		triples[i] = hardNegTriple{
			old:  intern(oldIDs, rt.old),
			cand: intern(candIDs, rt.cand),
			curr: intern(currIDs, rt.curr),
		}
	}
	return splitAndCountHardNegatives(triples, len(oldIDs), len(candIDs), len(currIDs))
}

func splitAndCountHardNegatives(triples []hardNegTriple, nOld, nCand, nCurr int) int {
	if len(triples) == 0 {
		return 0
	}
	if len(triples) == 1 {
		return 1
	}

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
	var roots []int
	for _, t := range triples {
		root := find(t.old)
		if _, exists := comps[root]; !exists {
			roots = append(roots, root)
		}
		comps[root] = append(comps[root], t)
	}

	total := 0
	for _, root := range roots {
		total += countComponentHardNegatives(comps[root])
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

	byOld := make([][]int, nOld)
	byCand := make([][]int, nCand)
	byCurr := make([][]int, nCurr)
	degOld := make([]int, nOld)
	degCand := make([]int, nCand)
	degCurr := make([]int, nCurr)
	alive := make([]bool, len(local))
	for i, t := range local {
		byOld[t.old] = append(byOld[t.old], i)
		byCand[t.cand] = append(byCand[t.cand], i)
		byCurr[t.curr] = append(byCurr[t.curr], i)
		degOld[t.old]++
		degCand[t.cand]++
		degCurr[t.curr]++
		alive[i] = true
	}

	removeTriple := func(i int) {
		if !alive[i] {
			return
		}
		alive[i] = false
		t := local[i]
		degOld[t.old]--
		degCand[t.cand]--
		degCurr[t.curr]--
	}

	// Lossless kernelization:
	// 1. A triple with at least two degree-1 coordinates conflicts only on its third coordinate,
	//    so selecting it is always part of an optimal 3D matching.
	// 2. If a triple has one degree-1 coordinate and another triple shares its other two
	//    coordinates, the first triple's conflict set is a subset of the second's, so the
	//    second triple can be discarded without changing the maximum matching size.
	forced := 0
	for {
		changed := false
		for i, t := range local {
			if !alive[i] {
				continue
			}
			d1 := 0
			if degOld[t.old] == 1 {
				d1++
			}
			if degCand[t.cand] == 1 {
				d1++
			}
			if degCurr[t.curr] == 1 {
				d1++
			}
			if d1 >= 2 {
				forced++
				changed = true
				for _, j := range byOld[t.old] {
					removeTriple(j)
				}
				for _, j := range byCand[t.cand] {
					removeTriple(j)
				}
				for _, j := range byCurr[t.curr] {
					removeTriple(j)
				}
			}
		}
		if changed {
			continue
		}
		for i, t := range local {
			if !alive[i] {
				continue
			}
			switch {
			case degOld[t.old] == 1:
				list := byCand[t.cand]
				if len(byCurr[t.curr]) < len(list) {
					list = byCurr[t.curr]
				}
				for _, j := range list {
					if j != i && alive[j] && local[j].cand == t.cand && local[j].curr == t.curr {
						removeTriple(j)
						changed = true
					}
				}
			case degCand[t.cand] == 1:
				list := byOld[t.old]
				if len(byCurr[t.curr]) < len(list) {
					list = byCurr[t.curr]
				}
				for _, j := range list {
					if j != i && alive[j] && local[j].old == t.old && local[j].curr == t.curr {
						removeTriple(j)
						changed = true
					}
				}
			case degCurr[t.curr] == 1:
				list := byOld[t.old]
				if len(byCand[t.cand]) < len(list) {
					list = byCand[t.cand]
				}
				for _, j := range list {
					if j != i && alive[j] && local[j].old == t.old && local[j].cand == t.cand {
						removeTriple(j)
						changed = true
					}
				}
			}
		}
		if !changed {
			break
		}
	}

	var rem []hardNegTriple
	for i, t := range local {
		if alive[i] {
			rem = append(rem, t)
		}
	}
	if len(rem) == 0 {
		return forced
	}
	if len(rem) < len(local) {
		return forced + splitAndCountHardNegatives(rem, nOld, nCand, nCurr)
	}
	return forced + solveReducedHardNegComponent(local, nOld, nCand, nCurr, degOld, degCand, degCurr)
}

func solveReducedHardNegComponent(local []hardNegTriple, nOld, nCand, nCurr int, degOld, degCand, degCurr []int) int {
	// Layered unit-capacity max flows across all three middle layers provide a tight
	// upper bound on the true 3-dimensional matching size of original triples.
	ub := layeredUnitMaxFlow(nOld, nCand, nCurr, local, func(t hardNegTriple) (int, int, int) {
		return t.old, t.cand, t.curr
	})
	if ub > 1 {
		if f := layeredUnitMaxFlow(nCand, nOld, nCurr, local, func(t hardNegTriple) (int, int, int) {
			return t.cand, t.old, t.curr
		}); f < ub {
			ub = f
		}
	}
	if ub > 1 {
		if f := layeredUnitMaxFlow(nOld, nCurr, nCand, local, func(t hardNegTriple) (int, int, int) {
			return t.old, t.curr, t.cand
		}); f < ub {
			ub = f
		}
	}
	if ub <= 1 {
		return ub
	}

	// Build a deterministic initial valid matching (lower bound) using least-constraining triples first.
	order := make([]int, len(local))
	for i := range order {
		order[i] = i
	}
	slices.SortFunc(order, func(i, j int) int {
		ti, tj := local[i], local[j]
		si := degOld[ti.old] + degCand[ti.cand] + degCurr[ti.curr]
		sj := degOld[tj.old] + degCand[tj.cand] + degCurr[tj.curr]
		if c := cmp.Compare(si, sj); c != 0 {
			return c
		}
		return cmp.Compare(i, j)
	})
	usedOld := make([]bool, nOld)
	usedCand := make([]bool, nCand)
	usedCurr := make([]bool, nCurr)
	best := 0
	for _, idx := range order {
		t := local[idx]
		if usedOld[t.old] || usedCand[t.cand] || usedCurr[t.curr] {
			continue
		}
		usedOld[t.old] = true
		usedCand[t.cand] = true
		usedCurr[t.curr] = true
		best++
	}
	if best >= ub {
		return best
	}

	// Branch over the smallest dimension to find a verified maximum set of disjoint original triples.
	var nA, nB, nC int
	var degB, degC []int
	var project func(hardNegTriple) (int, int, int)
	switch {
	case nOld <= nCand && nOld <= nCurr:
		nA, nB, nC = nOld, nCand, nCurr
		degB, degC = degCand, degCurr
		project = func(t hardNegTriple) (int, int, int) { return t.old, t.cand, t.curr }
	case nCand <= nOld && nCand <= nCurr:
		nA, nB, nC = nCand, nOld, nCurr
		degB, degC = degOld, degCurr
		project = func(t hardNegTriple) (int, int, int) { return t.cand, t.old, t.curr }
	default:
		nA, nB, nC = nCurr, nOld, nCand
		degB, degC = degOld, degCand
		project = func(t hardNegTriple) (int, int, int) { return t.curr, t.old, t.cand }
	}

	type pairBC struct{ b, c int }
	adjA := make([][]pairBC, nA)
	for _, t := range local {
		a, b, c := project(t)
		adjA[a] = append(adjA[a], pairBC{b: b, c: c})
	}
	for a := range nA {
		slices.SortFunc(adjA[a], func(x, y pairBC) int {
			if c := cmp.Compare(degB[x.b]+degC[x.c], degB[y.b]+degC[y.c]); c != 0 {
				return c
			}
			if c := cmp.Compare(x.b, y.b); c != 0 {
				return c
			}
			return cmp.Compare(x.c, y.c)
		})
	}

	const maxHardNegBranchSteps = 200_000
	steps := 0
	usedA := make([]bool, nA)
	usedB := make([]bool, nB)
	usedC := make([]bool, nC)
	seenB := make([]int, nB)
	seenC := make([]int, nC)
	remDegB := make([]int, nB)
	remDegC := make([]int, nC)
	availCount := make([]int, nA)
	onlyB := make([]int, nA)
	onlyC := make([]int, nA)
	gen := 0

	var dfs func(cur int)
	dfs = func(cur int) {
		if cur > best {
			best = cur
		}
		if best >= ub || steps >= maxHardNegBranchSteps {
			return
		}
		steps++

		gen++
		remA, remB, remC := 0, 0, 0
		bestA, minDeg := -1, len(local)+1
		for a := range nA {
			if usedA[a] {
				availCount[a] = 0
				continue
			}
			avail := 0
			for _, e := range adjA[a] {
				if usedB[e.b] || usedC[e.c] {
					continue
				}
				if avail == 0 {
					onlyB[a] = e.b
					onlyC[a] = e.c
				}
				avail++
				if seenB[e.b] != gen {
					seenB[e.b] = gen
					remDegB[e.b] = 1
					remB++
				} else {
					remDegB[e.b]++
				}
				if seenC[e.c] != gen {
					seenC[e.c] = gen
					remDegC[e.c] = 1
					remC++
				} else {
					remDegC[e.c]++
				}
			}
			availCount[a] = avail
			if avail > 0 {
				remA++
				if avail < minDeg {
					minDeg = avail
					bestA = a
				}
			}
		}
		if remA == 0 || cur+min(remA, remB, remC) <= best {
			return
		}

		mustTake := false
		if minDeg == 1 {
			for a := range nA {
				if availCount[a] == 1 && (remDegB[onlyB[a]] == 1 || remDegC[onlyC[a]] == 1) {
					bestA = a
					mustTake = true
					break
				}
			}
		}

		usedA[bestA] = true
		for _, e := range adjA[bestA] {
			if usedB[e.b] || usedC[e.c] {
				continue
			}
			usedB[e.b] = true
			usedC[e.c] = true
			dfs(cur + 1)
			usedB[e.b] = false
			usedC[e.c] = false
			if best >= ub || steps >= maxHardNegBranchSteps {
				break
			}
		}
		if !mustTake && best < ub && steps < maxHardNegBranchSteps && cur+min(remA-1, remB, remC) > best {
			dfs(cur)
		}
		usedA[bestA] = false
	}

	dfs(0)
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

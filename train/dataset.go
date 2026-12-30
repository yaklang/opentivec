package train

import (
	"cmp"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"hash/fnv"
	"io"
	"maps"
	"os"
	"slices"
	"time"

	"github.com/yaklang/opentivec/fingerprint"
	"github.com/yaklang/opentivec/infer"
	"github.com/yaklang/opentivec/telemetry"
)

// PairKind classifies the supervision source and evidence grade of a pairwise sample.
type PairKind string

const (
	// PairWeakPositive marks consecutive non-churned observations on an unsplit non-probation credential.
	PairWeakPositive PairKind = "weak_positive"
	// PairHardNegative marks a uniquely linked recover -> twin_split mismatch (Candidate, Current).
	PairHardNegative PairKind = "hard_negative"
	// PairWeakNegative marks an optional low-weight cross-device sampled pair.
	PairWeakNegative PairKind = "weak_negative"
)

const defaultProbationTTL = 7 * 24 * time.Hour

// Shared defaults for the offline CLI and rolling learner. The dataset
// builders still support uncapped analysis when the caller sets no limits.
const (
	DefaultValidationRatio                    = 0.25
	DefaultSplitSeed                   uint64 = 0x4f54565f5631
	DefaultMaxObservationsPerDevice           = 2
	DefaultMaxObservationsPerNetwork          = 8
	DefaultMinDeviceAge                       = 24 * time.Hour
	DefaultMaxEntityWeight                    = 4.0
	DefaultMaxEntityHardNegativeWeight        = 1.0
)

// PairSample represents one labeled pairwise fingerprint comparison for training or evaluation.
type PairSample struct {
	Owner        string
	DeviceDigest string
	// PeerDeviceDigest identifies B for same-owner cross-device weak negatives.
	PeerDeviceDigest string
	Kind             PairKind
	Label            float64
	Weight           float64
	A                fingerprint.Features
	B                fingerprint.Features
	Time             time.Time
	// uncalibrated marks positive pairs that must not enter stability estimation.
	uncalibrated bool
	network      string
	// confirmed is when a hard negative was established, or zero if only Time is known.
	confirmed time.Time
}

// Trajectory groups chronological fingerprint observations for a single (Owner, DeviceDigest, TokenDigest).
type Trajectory struct {
	Owner        string
	DeviceDigest string
	TokenDigest  string
	Recovered    bool
	RecoverTime  time.Time
	Split        bool
	Observations []telemetry.FingerEvent
	ObsTimes     []time.Time
}

// DatasetOptions configures dataset pairing, probation isolation, and anti-poisoning caps.
type DatasetOptions struct {
	// Profile defines active features, churn thresholds, and stable feature weights.
	// Defaults to fingerprint.DefaultBrowserProfile().
	Profile *fingerprint.Profile
	// ProbationTTL is the recovery probation duration used when historical FingerEvents
	// omit explicit Probation booleans after a RecoverEvent. Defaults to 7 days.
	ProbationTTL time.Duration
	// MaxObservationsPerDevice caps how many observations per (Owner, DeviceDigest) enter
	// fleet distinctiveness (Shannon entropy) estimation, and how many StabilityPairs it
	// contributes to same-device stability estimation. 0 means unlimited.
	MaxObservationsPerDevice int
	// MinDeviceAge limits feature-weight calibration to observations made at least this long
	// after the device was first seen. Both sides of a stability pair must qualify. Matcher
	// samples are not affected. 0 means no limit.
	MinDeviceAge time.Duration
	// MaxObservationsPerNetwork applies the limits of MaxObservationsPerDevice to each
	// NetworkDigest. Observations without a digest are not limited. 0 means unlimited.
	MaxObservationsPerNetwork int
	// MaxEntityPositiveWeight caps the total PairWeakPositive sample weight contributed
	// by a single (Owner, DeviceDigest). 0 means unlimited.
	MaxEntityPositiveWeight float64
	// MaxEntityHardNegativeWeight caps the total PairHardNegative sample weight contributed
	// by a single (Owner, DeviceDigest) or by a repeated candidate or current fingerprint
	// within an owner. 0 means unlimited.
	MaxEntityHardNegativeWeight float64
	// ReadOnlyFeatures indicates input Event feature maps are already immutable and need not be cloned.
	ReadOnlyFeatures bool
	// MaxWeakNegatives optionally samples up to N low-weight pairs of devices within the same owner.
	// Defaults to 0 (disabled).
	MaxWeakNegatives int
	// WeakNegativeWeight sets the sample weight for weak negative pairs when enabled.
	// Defaults to 0.25.
	WeakNegativeWeight float64
}

// Dataset holds grouped credential trajectories, feature observations, and graded pairwise samples.
type Dataset struct {
	Trajectories      []Trajectory
	Observations      []fingerprint.Features
	StabilityPairs    [][2]fingerprint.Features
	Samples           []PairSample
	HardNegatives     int
	WeakPositives     int
	WeakNegatives     int
	UnlabeledRecovers int
	AmbiguousRecovers int
	Deduplicated      int
	calibration       calibrationPolicy
	probationTTL      time.Duration
}

// calibrationPolicy decides which observations and stability pairs calibrate feature weights.
type calibrationPolicy struct {
	minAge        time.Duration
	maxPerDevice  int
	maxPerNetwork int
	firstSeen     map[string]time.Time // by owner and device
}

func (p *calibrationPolicy) seen(device string, times ...time.Time) {
	for _, t := range times {
		if first, ok := p.firstSeen[device]; !t.IsZero() && (!ok || t.Before(first)) {
			p.firstSeen[device] = t
		}
	}
}

// mature reports whether an observation at t is old enough to count.
func (p *calibrationPolicy) mature(device string, t time.Time) bool {
	if p.minAge <= 0 {
		return true
	}
	first, ok := p.firstSeen[device]
	return ok && !t.IsZero() && t.Sub(first) >= p.minAge
}

// calibrationQuota counts what each device and network has contributed.
type calibrationQuota struct {
	policy            *calibrationPolicy
	devices, networks map[string]int
}

func (p *calibrationPolicy) quota() calibrationQuota {
	return calibrationQuota{policy: p, devices: make(map[string]int), networks: make(map[string]int)}
}

func (q calibrationQuota) take(device, network string) bool {
	if q.policy.maxPerDevice > 0 && q.devices[device] >= q.policy.maxPerDevice {
		return false
	}
	if network != "" && q.policy.maxPerNetwork > 0 && q.networks[network] >= q.policy.maxPerNetwork {
		return false
	}
	q.devices[device]++
	q.networks[network]++
	return true
}

type credKey struct {
	owner  string
	device string
	token  string
}

type recoverRecord struct {
	ev    telemetry.Event
	count int
	split bool
	at    time.Time // latest of the recovery and its first split
}

// LoadDataset reads line-delimited JSON telemetry events from path and constructs an offline Dataset.
func LoadDataset(path string, opts DatasetOptions) (*Dataset, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return ReadDataset(f, opts)
}

// ReadDataset streams line-delimited JSON telemetry events from r and constructs an offline Dataset.
func ReadDataset(r io.Reader, opts DatasetOptions) (*Dataset, error) {
	events, err := telemetry.ReadJSONL(r)
	if err != nil {
		return nil, err
	}
	return BuildDataset(events, opts), nil
}

// CanonicalizeEvents deduplicates replayed events by telemetry.EventKey and sorts them
// deterministically by (Time, EventKind, EventKey) so offline and online dataset builders
// are invariant to arrival order and at-least-once duplicate delivery.
func CanonicalizeEvents(events []telemetry.Event) ([]telemetry.Event, int) {
	if len(events) == 0 {
		return nil, 0
	}
	type keyedEvent struct {
		ev  telemetry.Event
		key string
	}
	seen := make(map[string]struct{}, len(events))
	unique := make([]keyedEvent, 0, len(events))
	dups := 0
	for _, ev := range events {
		k := telemetry.EventKey(ev)
		if _, exists := seen[k]; exists {
			dups++
			continue
		}
		seen[k] = struct{}{}
		unique = append(unique, keyedEvent{ev: ev, key: k})
	}
	slices.SortFunc(unique, func(a, b keyedEvent) int {
		if c := a.ev.Time.Compare(b.ev.Time); c != 0 {
			return c
		}
		if c := cmp.Compare(eventKindSortRank(a.ev.Kind), eventKindSortRank(b.ev.Kind)); c != 0 {
			return c
		}
		return cmp.Compare(a.key, b.key)
	})
	out := make([]telemetry.Event, len(unique))
	for i, ke := range unique {
		out[i] = ke.ev
	}
	return out, dups
}

func eventKindSortRank(kind telemetry.EventKind) int {
	switch kind {
	case telemetry.KindRecover:
		return 0
	case telemetry.KindFinger:
		return 1
	case telemetry.KindTwinSplit:
		return 2
	case telemetry.KindDecision:
		return 3
	case telemetry.KindBan:
		return 4
	case telemetry.KindLift:
		return 5
	default:
		return 6
	}
}

func cloneFeaturesOpt(f fingerprint.Features, readOnly bool) fingerprint.Features {
	if readOnly || f == nil {
		return f
	}
	return maps.Clone(f)
}

// BuildDataset pairs telemetry events by (Owner, DeviceDigest, TokenDigest) independent of
// arrival order, deduplicates replayed events, turns uniquely linked twin_split recoveries into
// hard negatives, excludes active probation observations from positive/stability sequences,
// and enforces optional per-device distinctiveness and sample-weight caps.
func BuildDataset(events []telemetry.Event, opts DatasetOptions) *Dataset {
	prof := infer.NormalizeProfile(opts.Profile)
	probTTL := opts.ProbationTTL
	if probTTL <= 0 {
		probTTL = defaultProbationTTL
	}
	weakWeight := positiveOr(opts.WeakNegativeWeight, 0.25)

	ordered, dups := CanonicalizeEvents(events)
	ds := &Dataset{
		Deduplicated: dups,
		calibration: calibrationPolicy{
			minAge:        opts.MinDeviceAge,
			maxPerDevice:  opts.MaxObservationsPerDevice,
			maxPerNetwork: opts.MaxObservationsPerNetwork,
			firstSeen:     make(map[string]time.Time),
		},
		probationTTL: probTTL,
	}
	trajIndex := make(map[credKey]int)
	recovers := make(map[credKey]*recoverRecord)
	splitDevices := make(map[string]bool)

	ensureTraj := func(k credKey) *Trajectory {
		if idx, ok := trajIndex[k]; ok {
			return &ds.Trajectories[idx]
		}
		ds.Trajectories = append(ds.Trajectories, Trajectory{
			Owner:        k.owner,
			DeviceDigest: k.device,
			TokenDigest:  k.token,
		})
		idx := len(ds.Trajectories) - 1
		trajIndex[k] = idx
		return &ds.Trajectories[idx]
	}

	// Pass 1: Index recover events, twin_split outcomes, and finger trajectories.
	for _, ev := range ordered {
		switch ev.Kind {
		case telemetry.KindRecover:
			if ev.Recover == nil || ev.Recover.DeviceDigest == "" {
				continue
			}
			k := credKey{
				owner:  ev.Owner,
				device: ev.Recover.DeviceDigest,
				token:  ev.Recover.TokenDigest,
			}
			ds.calibration.seen(k.owner+"\x00"+k.device, ev.Time)
			tr := ensureTraj(k)
			tr.Recovered = true
			if tr.RecoverTime.IsZero() || (!ev.Time.IsZero() && ev.Time.Before(tr.RecoverTime)) {
				tr.RecoverTime = ev.Time
			}
			if rec, exists := recovers[k]; exists {
				rec.count++
			} else {
				recovers[k] = &recoverRecord{ev: ev, count: 1, split: tr.Split, at: ev.Time}
			}

		case telemetry.KindTwinSplit:
			if ev.TwinSplit == nil || ev.TwinSplit.OldDeviceDigest == "" {
				continue
			}
			splitDevices[ev.Owner+"\x00"+ev.TwinSplit.OldDeviceDigest] = true
			k := credKey{
				owner:  ev.Owner,
				device: ev.TwinSplit.OldDeviceDigest,
				token:  ev.TwinSplit.OldTokenDigest,
			}
			tr := ensureTraj(k)
			tr.Split = true

			if k.token == "" {
				// Legacy token without TokenDigest cannot uniquely link to a specific recovery instance.
				if rec, ok := recovers[k]; ok {
					rec.split = true
					rec.count++
				}
				continue
			}
			if rec, ok := recovers[k]; ok && !rec.split {
				rec.split = true
				rec.at = ev.Time // events are in time order
			}

		case telemetry.KindFinger:
			if ev.Finger == nil || ev.Finger.DeviceDigest == "" || len(ev.Finger.Features) == 0 {
				continue
			}
			k := credKey{
				owner:  ev.Owner,
				device: ev.Finger.DeviceDigest,
				token:  ev.Finger.TokenDigest,
			}
			ds.calibration.seen(k.owner+"\x00"+k.device, ev.Time, ev.Finger.FirstSeen)
			tr := ensureTraj(k)
			if ev.Finger.Source == "recover" {
				tr.Recovered = true
				if tr.RecoverTime.IsZero() || (!ev.Time.IsZero() && ev.Time.Before(tr.RecoverTime)) {
					tr.RecoverTime = ev.Time
				}
			}
			cp := *ev.Finger
			cp.Features = cloneFeaturesOpt(ev.Finger.Features, opts.ReadOnlyFeatures)
			tr.Observations = append(tr.Observations, cp)
			tr.ObsTimes = append(tr.ObsTimes, ev.Time)
		}
	}

	// Sort trajectory order deterministically so trajectory/sample ordering never depends on first-seen arrival.
	slices.SortFunc(ds.Trajectories, func(a, b Trajectory) int {
		return compareCredKeys(
			credKey{owner: a.Owner, device: a.DeviceDigest, token: a.TokenDigest},
			credKey{owner: b.Owner, device: b.DeviceDigest, token: b.TokenDigest},
		)
	})
	clear(trajIndex)
	for i := range ds.Trajectories {
		t := &ds.Trajectories[i]
		trajIndex[credKey{owner: t.Owner, device: t.DeviceDigest, token: t.TokenDigest}] = i
	}

	// Pass 2: Resolve recovery outcomes into hard negatives, unlabeled recoveries, or ambiguous exclusions.
	recKeys := make([]credKey, 0, len(recovers))
	for k := range recovers {
		recKeys = append(recKeys, k)
	}
	slices.SortFunc(recKeys, compareCredKeys)
	negIndicesByDevice := make(map[string][]int)
	negIndicesByCandidate := make(map[string][]int)
	negIndicesByCurrent := make(map[string][]int)

	for _, k := range recKeys {
		rec := recovers[k]
		if idx, ok := trajIndex[k]; ok && ds.Trajectories[idx].Split {
			rec.split = true
		}
		if k.token == "" || rec.count != 1 {
			ds.AmbiguousRecovers += rec.count
			continue
		}
		rPayload := rec.ev.Recover
		if rPayload.View != "" || len(rPayload.Candidate) == 0 || len(rPayload.Current) == 0 {
			ds.AmbiguousRecovers++
			continue
		}
		if rec.split {
			sampleIdx := len(ds.Samples)
			devKey := k.owner + "\x00" + k.device
			negIndicesByDevice[devKey] = append(negIndicesByDevice[devKey], sampleIdx)
			if fp := featuresFingerprint(rPayload.Candidate); fp != "" {
				candKey := k.owner + "\x00" + fp
				negIndicesByCandidate[candKey] = append(negIndicesByCandidate[candKey], sampleIdx)
			}
			if fp := featuresFingerprint(rPayload.Current); fp != "" {
				currKey := k.owner + "\x00" + fp
				negIndicesByCurrent[currKey] = append(negIndicesByCurrent[currKey], sampleIdx)
			}
			ds.Samples = append(ds.Samples, PairSample{
				Owner:        k.owner,
				DeviceDigest: k.device,
				Kind:         PairHardNegative,
				Label:        0.0,
				Weight:       1.0,
				A:            cloneFeaturesOpt(rPayload.Candidate, opts.ReadOnlyFeatures),
				B:            cloneFeaturesOpt(rPayload.Current, opts.ReadOnlyFeatures),
				Time:         rec.ev.Time,
				confirmed:    rec.at,
			})
			ds.HardNegatives++
		} else {
			ds.UnlabeledRecovers++
		}
	}

	// Pass 3: Extract fleet observations and clean same-credential stability / weak-positive pairs.
	var anchorReps []Trajectory
	obsQuota := ds.calibration.quota()
	pairQuota := ds.calibration.quota()
	posIndicesByDevice := make(map[string][]int)

	for i := range ds.Trajectories {
		tr := &ds.Trajectories[i]
		if len(tr.Observations) == 0 {
			continue
		}
		devKey := tr.Owner + "\x00" + tr.DeviceDigest
		// Legacy tokenless trajectories on a device that suffered a split are excluded from clean positives.
		if tr.TokenDigest == "" && splitDevices[devKey] {
			continue
		}
		if tr.Split {
			continue
		}

		// Filter out active probation observations (either self-describing Probation=true,
		// Source=="recover", or within ProbationTTL of a RecoverEvent on this credential).
		var cleanObs []telemetry.FingerEvent
		var cleanTimes []time.Time
		for j, obs := range tr.Observations {
			obsTime := tr.ObsTimes[j]
			inProbation := obs.Probation || obs.Source == "recover"
			if !inProbation && tr.Recovered {
				if tr.RecoverTime.IsZero() || obsTime.IsZero() || obsTime.Sub(tr.RecoverTime) < probTTL {
					inProbation = true
				}
			}
			if inProbation {
				continue
			}
			cleanObs = append(cleanObs, obs)
			cleanTimes = append(cleanTimes, obsTime)
		}
		if len(cleanObs) == 0 {
			continue
		}

		for j, obs := range cleanObs {
			if ds.calibration.mature(devKey, cleanTimes[j]) && obsQuota.take(devKey, obs.NetworkDigest) {
				ds.Observations = append(ds.Observations, obs.Features)
			}
		}

		rep := *tr
		rep.Observations = cleanObs
		rep.ObsTimes = cleanTimes
		anchorReps = append(anchorReps, rep)

		for j := 1; j < len(cleanObs); j++ {
			prev := cleanObs[j-1].Features
			curr := cleanObs[j].Features
			if prof.Churned(prev, curr) {
				continue
			}
			_, _, _, common := extractProfileOverlap(prof, prev, curr)
			if common < prof.MinCommon {
				continue
			}
			network := cleanObs[j].NetworkDigest
			calibrated := ds.calibration.mature(devKey, cleanTimes[j-1]) && ds.calibration.mature(devKey, cleanTimes[j])
			if calibrated && pairQuota.take(devKey, network) {
				ds.StabilityPairs = append(ds.StabilityPairs, [2]fingerprint.Features{prev, curr})
			}
			sampleIdx := len(ds.Samples)
			ds.Samples = append(ds.Samples, PairSample{
				Owner:        tr.Owner,
				DeviceDigest: tr.DeviceDigest,
				Kind:         PairWeakPositive,
				Label:        1.0,
				Weight:       1.0,
				A:            prev,
				B:            curr,
				Time:         cleanTimes[j],
				uncalibrated: !calibrated,
				network:      network,
			})
			posIndicesByDevice[devKey] = append(posIndicesByDevice[devKey], sampleIdx)
			ds.WeakPositives++
		}
	}

	// Optional anti-poisoning caps on total sample weight per device and per repeated fingerprint.
	capEntityWeight(ds.Samples, posIndicesByDevice, opts.MaxEntityPositiveWeight)
	capEntityWeight(ds.Samples, negIndicesByDevice, opts.MaxEntityHardNegativeWeight)
	capEntityWeight(ds.Samples, negIndicesByCandidate, opts.MaxEntityHardNegativeWeight)
	capEntityWeight(ds.Samples, negIndicesByCurrent, opts.MaxEntityHardNegativeWeight)

	// Pass 4: Optional deterministic cross-device weak negative sampling when configured.
	if opts.MaxWeakNegatives > 0 && len(anchorReps) >= 2 {
		for i, a := range anchorReps {
			if ds.WeakNegatives >= opts.MaxWeakNegatives {
				break
			}
			for _, b := range anchorReps[i+1:] {
				// Trajectories are sorted by owner. Different owners use different digest scopes.
				if b.Owner != a.Owner || ds.WeakNegatives >= opts.MaxWeakNegatives {
					break
				}
				if a.DeviceDigest == b.DeviceDigest {
					continue
				}
				fa := a.Observations[0].Features
				fb := b.Observations[0].Features
				stableEq, _, _, common := extractProfileOverlap(prof, fa, fb)
				if common < prof.MinCommon || stableEq >= prof.MinStableEqual {
					continue
				}
				ds.Samples = append(ds.Samples, PairSample{
					Owner:            a.Owner,
					DeviceDigest:     a.DeviceDigest,
					PeerDeviceDigest: b.DeviceDigest,
					Kind:             PairWeakNegative,
					Label:            0.0,
					Weight:           weakWeight,
					A:                fa,
					B:                fb,
					Time:             a.ObsTimes[0],
				})
				ds.WeakNegatives++
			}
		}
	}

	return ds
}

// featuresFingerprint returns a deterministic digest of the non-empty entries in f, or "" if none.
func featuresFingerprint(f fingerprint.Features) string {
	if len(f) == 0 {
		return ""
	}
	codes := make([]string, 0, len(f))
	for code, val := range f {
		if val != "" {
			codes = append(codes, code)
		}
	}
	if len(codes) == 0 {
		return ""
	}
	slices.Sort(codes)
	h := sha256.New()
	var lenBuf [8]byte
	for _, code := range codes {
		val := f[code]
		binary.LittleEndian.PutUint64(lenBuf[:], uint64(len(code)))
		_, _ = h.Write(lenBuf[:])
		_, _ = h.Write([]byte(code))
		binary.LittleEndian.PutUint64(lenBuf[:], uint64(len(val)))
		_, _ = h.Write(lenBuf[:])
		_, _ = h.Write([]byte(val))
	}
	var sum [sha256.Size]byte
	h.Sum(sum[:0])
	return hex.EncodeToString(sum[:16])
}

// capEntityWeight scales down each device's samples whose total weight exceeds limit.
func capEntityWeight(samples []PairSample, indicesByDevice map[string][]int, limit float64) {
	if limit <= 0 {
		return
	}
	for _, idxs := range indicesByDevice {
		var total float64
		for _, idx := range idxs {
			total += samples[idx].Weight
		}
		if total > limit {
			scale := limit / total
			for _, idx := range idxs {
				samples[idx].Weight *= scale
			}
		}
	}
}

func entityHoldoutSelected(entityKey string, valRatio float64, seed uint64) bool {
	if valRatio <= 0 {
		return false
	}
	if valRatio >= 1 {
		return true
	}
	h := fnv.New64a()
	var sb [8]byte
	for i := range 8 {
		sb[i] = byte(seed >> (8 * i))
	}
	_, _ = h.Write(sb[:])
	_, _ = h.Write([]byte(entityKey))
	bucket := h.Sum64() % 10000
	return float64(bucket)/10000.0 < valRatio
}

// SplitDatasetByEntity deterministically partitions ds into entity-disjoint train and validation
// Datasets by hashing (Owner, DeviceDigest). All trajectories, observations, stability pairs,
// and recovery/twin_split samples of a device stay strictly on one side of the split.
// Weak negatives with endpoints on different sides cannot be used in either set.
func SplitDatasetByEntity(ds *Dataset, valRatio float64, seed uint64) (trainDS, valDS *Dataset) {
	trainDS = &Dataset{}
	valDS = &Dataset{}
	if ds == nil {
		return trainDS, valDS
	}
	probTTL := ds.probationTTL
	if probTTL <= 0 {
		probTTL = defaultProbationTTL
	}
	trainDS.Deduplicated = ds.Deduplicated
	trainDS.calibration = ds.calibration
	trainDS.probationTTL = probTTL
	valDS.calibration = ds.calibration
	valDS.probationTTL = probTTL

	isValDevice := func(owner, device string) bool {
		return entityHoldoutSelected("matcher:"+owner+"\x00"+device, valRatio, seed)
	}

	trainObsQuota := ds.calibration.quota()
	valObsQuota := ds.calibration.quota()
	splitDevices := make(map[string]bool)
	for _, tr := range ds.Trajectories {
		if tr.Split {
			splitDevices[tr.Owner+"\x00"+tr.DeviceDigest] = true
		}
	}

	for _, tr := range ds.Trajectories {
		valSide := isValDevice(tr.Owner, tr.DeviceDigest)
		dst := trainDS
		obsQuota := trainObsQuota
		if valSide {
			dst = valDS
			obsQuota = valObsQuota
		}
		dst.Trajectories = append(dst.Trajectories, tr)
		devKey := tr.Owner + "\x00" + tr.DeviceDigest
		if tr.Split || (tr.TokenDigest == "" && splitDevices[devKey]) {
			continue
		}
		for j, obs := range tr.Observations {
			var obsTime time.Time
			if j < len(tr.ObsTimes) {
				obsTime = tr.ObsTimes[j]
			}
			inProb := obs.Probation || obs.Source == "recover"
			if !inProb && tr.Recovered {
				if tr.RecoverTime.IsZero() || obsTime.IsZero() || obsTime.Sub(tr.RecoverTime) < probTTL {
					inProb = true
				}
			}
			if inProb {
				continue
			}
			if ds.calibration.mature(devKey, obsTime) && obsQuota.take(devKey, obs.NetworkDigest) {
				dst.Observations = append(dst.Observations, obs.Features)
			}
		}
	}

	trainPairQuota := ds.calibration.quota()
	valPairQuota := ds.calibration.quota()
	for _, s := range ds.Samples {
		valSide := isValDevice(s.Owner, s.DeviceDigest)
		if s.Kind == PairWeakNegative && (s.PeerDeviceDigest == "" || valSide != isValDevice(s.Owner, s.PeerDeviceDigest)) {
			continue
		}
		dst := trainDS
		pairQuota := trainPairQuota
		if valSide {
			dst = valDS
			pairQuota = valPairQuota
		}
		dst.Samples = append(dst.Samples, s)
		switch s.Kind {
		case PairHardNegative:
			dst.HardNegatives++
		case PairWeakPositive:
			dst.WeakPositives++
			devKey := s.Owner + "\x00" + s.DeviceDigest
			if !s.uncalibrated && pairQuota.take(devKey, s.network) {
				dst.StabilityPairs = append(dst.StabilityPairs, [2]fingerprint.Features{s.A, s.B})
			}
		case PairWeakNegative:
			dst.WeakNegatives++
		}
	}
	return trainDS, valDS
}

func compareCredKeys(a, b credKey) int {
	if a.owner != b.owner {
		if a.owner < b.owner {
			return -1
		}
		return 1
	}
	if a.device != b.device {
		if a.device < b.device {
			return -1
		}
		return 1
	}
	if a.token < b.token {
		return -1
	}
	if a.token > b.token {
		return 1
	}
	return 0
}

func extractProfileOverlap(prof *fingerprint.Profile, a, b fingerprint.Features) (stableEq, stableMis, nonStableEq, common int) {
	for code, va := range a {
		vb, ok := b[code]
		if !ok || va == "" || vb == "" {
			continue
		}
		w := prof.Weights[code]
		if w <= 0 {
			continue
		}
		common++
		if w >= prof.StableWeight {
			if va == vb {
				stableEq++
			} else {
				stableMis++
			}
		} else if va == vb {
			nonStableEq++
		}
	}
	return
}

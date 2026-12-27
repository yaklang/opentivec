package fingerprint

import (
	"math"
	"sync"
)

const defaultMaxDistinctPerFeature = 4096

// EntropyMatcher augments a Profile with unsupervised Inverse Document Frequency (IDF)
// weighting over observed device fingerprints. Common fleet-wide values (e.g. identical
// CPU/RAM/OS/timezone across enterprise-imaged PCs) automatically receive lower weight,
// while rare discriminative traits (fonts, audio, canvas, GPU details) dominate matching.
type EntropyMatcher struct {
	base                  *Profile
	maxDistinctPerFeature int

	mu    sync.RWMutex
	total uint64
	freq  map[string]map[string]uint64
}

var _ Matcher = (*EntropyMatcher)(nil)

// NewEntropyMatcher creates a concurrency-safe IDF-weighted fingerprint matcher.
// If base is nil, DefaultBrowserProfile() is used.
func NewEntropyMatcher(base *Profile) *EntropyMatcher {
	return &EntropyMatcher{
		base:                  base.normalized(),
		maxDistinctPerFeature: defaultMaxDistinctPerFeature,
		freq:                  make(map[string]map[string]uint64, len(Weights)),
	}
}

// Observe records a device's feature map into the population frequency table.
// A map without any weighted, non-empty feature is ignored.
func (m *EntropyMatcher) Observe(f Features) {
	if len(f) == 0 {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()

	usable := false
	for code, digest := range f {
		if m.base.Weights[code] <= 0 || digest == "" {
			continue
		}
		usable = true
		bucket, ok := m.freq[code]
		if !ok {
			bucket = make(map[string]uint64, 64)
			m.freq[code] = bucket
		}
		if _, exists := bucket[digest]; exists {
			bucket[digest]++
		} else if len(bucket) < m.maxDistinctPerFeature {
			bucket[digest] = 1
		}
	}
	if usable {
		m.total++
	}
}

// IDF returns the smoothed inverse document frequency weight >= 1.0 for (code, digest).
func (m *EntropyMatcher) IDF(code, digest string) float64 {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.idfLocked(code, digest)
}

func (m *EntropyMatcher) idfLocked(code, digest string) float64 {
	if m.total == 0 {
		return 1.0
	}
	var df uint64
	if bucket, ok := m.freq[code]; ok {
		df = bucket[digest]
	}
	return math.Log(float64(m.total+1)/float64(df+1)) + 1.0
}

// Similarity computes the IDF-weighted similarity between two feature maps,
// along with stableEqual, stableMismatch, and common feature counts. An empty digest counts
// as a missing feature.
func (m *EntropyMatcher) Similarity(a, b Features) (share float64, stableEqual, stableMismatch, common int) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	var totalW, equalW float64
	for code, digestA := range a {
		digestB := b[code]
		if digestA == "" || digestB == "" {
			continue
		}
		baseW := m.base.Weights[code]
		if baseW <= 0 {
			continue
		}
		common++
		if digestA == digestB {
			w := float64(baseW) * m.idfLocked(code, digestA)
			totalW += w
			equalW += w
			if baseW >= m.base.StableWeight {
				stableEqual++
			}
		} else {
			// Use the average IDF of the two conflicting values so rare conflicts carry full penalty.
			w := float64(baseW) * 0.5 * (m.idfLocked(code, digestA) + m.idfLocked(code, digestB))
			totalW += w
			if baseW >= m.base.StableWeight {
				stableMismatch++
			}
		}
	}
	if totalW == 0 {
		return 0, 0, 0, 0
	}
	return equalW / totalW, stableEqual, stableMismatch, common
}

// Same reports whether two fingerprints belong to the same machine using IDF-weighted
// similarity and hard stable-feature conflict veto.
func (m *EntropyMatcher) Same(a, b Features) bool {
	share, stableEqual, stableMismatch, common := m.Similarity(a, b)
	if share < m.base.SameThreshold || stableEqual < m.base.MinStableEqual || common < m.base.MinCommon {
		return false
	}
	if m.base.MaxStableMismatch > 0 && stableMismatch >= m.base.MaxStableMismatch {
		return false
	}
	return true
}

// Churned reports whether prev -> next indicates anti-fingerprint randomization.
func (m *EntropyMatcher) Churned(prev, next Features) bool {
	share, _, _, common := m.Similarity(prev, next)
	return common >= m.base.MinCommon && share < m.base.ChurnThreshold
}

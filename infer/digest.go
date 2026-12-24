package infer

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"math"
	"slices"
)

func canonicalFloat64Bits(v float64) uint64 {
	if v == 0 {
		return 0
	}
	return math.Float64bits(v)
}

func canonicalFloat32Bits(v float32) uint32 {
	if v == 0 {
		return 0
	}
	return math.Float32bits(v)
}

func writeHashStr(w interface{ Write([]byte) (int, error) }, s string) {
	var lenBuf [4]byte
	binary.BigEndian.PutUint32(lenBuf[:], uint32(len(s)))
	_, _ = w.Write(lenBuf[:])
	_, _ = w.Write([]byte(s))
}

func writeHashInt64(w interface{ Write([]byte) (int, error) }, v int64) {
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], uint64(v))
	_, _ = w.Write(buf[:])
}

func writeHashFloat64(w interface{ Write([]byte) (int, error) }, v float64) {
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], canonicalFloat64Bits(v))
	_, _ = w.Write(buf[:])
}

func writeHashFloat32(w interface{ Write([]byte) (int, error) }, v float32) {
	var buf [4]byte
	binary.BigEndian.PutUint32(buf[:], canonicalFloat32Bits(v))
	_, _ = w.Write(buf[:])
}

func writeHashBool(w interface{ Write([]byte) (int, error) }, b bool) {
	if b {
		_, _ = w.Write([]byte{1})
	} else {
		_, _ = w.Write([]byte{0})
	}
}

func computeMatcherDigest(m *Matcher) string {
	if m == nil {
		return ""
	}
	h := sha256.New()
	writeHashStr(h, "matcher:"+MatcherFeatureSpaceV1)
	writeHashInt64(h, int64(m.profile.FeatureHexChars))
	writeHashInt64(h, int64(m.profile.StableWeight))
	writeHashInt64(h, int64(m.profile.MinStableEqual))
	maxMis := m.profile.MaxStableMismatch
	if maxMis < 0 {
		maxMis = 0
	}
	writeHashInt64(h, int64(maxMis))
	writeHashInt64(h, int64(m.profile.MinCommon))
	writeHashFloat64(h, m.profile.SameThreshold)
	writeHashFloat64(h, m.profile.ChurnThreshold)

	baseKeys := make([]string, 0, len(m.profile.Weights))
	for k := range m.profile.Weights {
		baseKeys = append(baseKeys, k)
	}
	slices.Sort(baseKeys)
	writeHashInt64(h, int64(len(baseKeys)))
	for _, k := range baseKeys {
		writeHashStr(h, k)
		writeHashInt64(h, int64(m.profile.Weights[k]))
	}

	fwKeys := make([]string, 0, len(m.featureWeights))
	for k := range m.featureWeights {
		fwKeys = append(fwKeys, k)
	}
	slices.Sort(fwKeys)
	writeHashInt64(h, int64(len(fwKeys)))
	for _, k := range fwKeys {
		writeHashStr(h, k)
		writeHashFloat64(h, m.featureWeights[k])
	}

	for i := range MatcherDim {
		writeHashFloat64(h, m.weights[i])
	}
	writeHashFloat64(h, m.bias)
	writeHashFloat64(h, m.threshold)
	writeHashFloat64(h, m.churnThreshold)
	writeHashBool(h, m.learned)
	return hex.EncodeToString(h.Sum(nil))
}

func computeRiskDigest(r *RiskScorer) string {
	if r == nil {
		return ""
	}
	fs := r.FeatureSpace()
	h := sha256.New()
	writeHashStr(h, "risk:"+fs)
	weights := heuristicRiskWeights
	behavior := heuristicRiskBehaviorWeights
	bias := heuristicRiskBias
	if r.learned {
		weights = r.weights
		behavior = r.behaviorWeights
		bias = r.bias
	}
	for i := range RiskDim {
		writeHashFloat64(h, weights[i])
	}
	if fs == RiskFeatureSpaceV2 {
		for i := range RiskBehaviorDim {
			writeHashFloat64(h, behavior[i])
		}
	}
	writeHashFloat64(h, bias)
	writeHashBool(h, r.learned)
	return hex.EncodeToString(h.Sum(nil))
}

func computeClassifierDigest(c *Classifier) string {
	if c == nil {
		return ""
	}
	h := sha256.New()
	writeHashStr(h, "classifier:"+ClassifierFeatureSpaceV1)
	for k := range ClassifierNumClasses {
		writeHashStr(h, string(c.labels[k]))
		writeHashFloat32(h, c.bias[k])
		for d := range len(c.weights[k]) {
			writeHashFloat32(h, c.weights[k][d])
		}
	}
	writeHashBool(h, c.learned)
	return hex.EncodeToString(h.Sum(nil))
}

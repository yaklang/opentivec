// Package fingerprint parses and compares 24-feature browser fingerprints with weighted tolerance.
// Only digests are stored: the browser hashes each feature to 8 hex characters, and the server
// re-hashes each digest with the tenant/site scope so stored digests mean nothing outside it.
package fingerprint

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
)

// Weights of the 24 browser features by stability on one machine:
//   - 3: hardware and system (GPU, WebGL params/precision, fonts, CPU, memory, platform, Math, codecs)
//   - 2: settings or updates (canvas, audio, timezone, timezone offset, Intl, voices, vendor)
//   - 1: monitor or window (screen, available area, color depth, pixel ratio, touch, pointer, languages, storage quota)
var Weights = map[string]int{
	"gl": 3, "gp": 3, "gx": 3, "ft": 3, "hc": 3, "dm": 3, "pf": 3, "mp": 3, "mc": 3,
	"cv": 2, "au": 2, "tz": 2, "to": 2, "it": 2, "vo": 2, "sr": 2,
	"sc": 1, "sa": 1, "cd": 1, "pr": 1, "tp": 1, "pt": 1, "lg": 1, "sq": 1,
}

const (
	// SameThreshold is the weighted share of equal features for "the same machine".
	// 0.82 tolerates moving a laptop to an external monitor with scaling and browser language change
	// (screen, avail, pixel ratio, language, Intl, canvas: 8/49 -> 0.837), while different hardware
	// (CPU, GPU, params, platform: 12/49 -> 0.755) remains a distinct machine.
	SameThreshold   = 0.82
	MinStableEqual  = 3   // at least this many weight-3 features equal
	MinCommon       = 10  // compared over at least this many features
	ChurnThreshold  = 0.5 // similarity below this counts as a major fingerprint churn
	FeatureHexChars = 8
)

// Features maps a 2-letter feature code to its scoped digest.
type Features map[string]string

// Parse reads the browser's "code:digest,code:digest" payload, keeping known features with valid
// 8-char hex digests, each re-hashed with scope.
func Parse(raw, scope string) Features {
	out := Features{}
	for _, item := range strings.Split(raw, ",") {
		code, digest, ok := strings.Cut(item, ":")
		if !ok || Weights[code] == 0 || len(digest) != FeatureHexChars {
			continue
		}
		if _, err := hex.DecodeString(digest); err != nil {
			continue
		}
		sum := sha256.Sum256([]byte(scope + "\x00" + code + "\x00" + digest))
		out[code] = hex.EncodeToString(sum[:])[:16]
	}
	return out
}

// Similarity returns the weighted share of equal common features, how many weight-3 features matched,
// and the total number of common features compared.
func Similarity(a, b Features) (share float64, stableEqual, common int) {
	total, equal := 0, 0
	for code, digest := range a {
		other, ok := b[code]
		if !ok {
			continue
		}
		weight := Weights[code]
		common++
		total += weight
		if digest == other {
			equal += weight
			if weight == 3 {
				stableEqual++
			}
		}
	}
	if total == 0 {
		return 0, 0, 0
	}
	return float64(equal) / float64(total), stableEqual, common
}

// Same reports whether two fingerprints belong to the same machine.
func Same(a, b Features) bool {
	share, stable, common := Similarity(a, b)
	return share >= SameThreshold && stable >= MinStableEqual && common >= MinCommon
}

// Churned reports whether the change from prev to next indicates anti-fingerprint randomization.
func Churned(prev, next Features) bool {
	share, _, common := Similarity(prev, next)
	return common >= MinCommon && share < ChurnThreshold
}

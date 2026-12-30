// Package fingerprint parses and compares weighted device/client fingerprints with tolerance.
// Only digests are stored: clients hash each feature to fixed-length hex digests, and the server
// re-hashes each digest with the tenant/site scope so stored digests mean nothing outside it.
package fingerprint

import (
	"crypto/sha256"
	"encoding"
	"encoding/hex"
	"maps"
	"slices"
	"strings"
)

// Weights of the default 26 browser features by stability on one machine:
//   - 3: hardware and system (GPU, WebGL params/precision, fonts, CPU, memory, platform, Math, codecs)
//   - 2: settings or updates (canvas, audio, timezone, timezone offset, Intl, voices, vendor,
//     WebGPU adapter, system version and device model)
//   - 1: monitor or window (screen, available area, color depth, pixel ratio, touch, pointer, languages, storage quota)
var Weights = map[string]int{
	"gl": 3, "gp": 3, "gx": 3, "ft": 3, "hc": 3, "dm": 3, "pf": 3, "mp": 3, "mc": 3,
	"cv": 2, "au": 2, "tz": 2, "to": 2, "it": 2, "vo": 2, "sr": 2, "wg": 2, "sv": 2,
	"sc": 1, "sa": 1, "cd": 1, "pr": 1, "tp": 1, "pt": 1, "lg": 1, "sq": 1,
}

// Optional holds the default features that many genuine browsers do not offer. A missing one says
// nothing about the visitor, so missing-feature rates and EVec128 leave them out.
var Optional = map[string]bool{"wg": true, "sv": true}

const (
	// SameThreshold is the weighted share of equal features for "the same machine".
	SameThreshold     = 0.82
	MinStableEqual    = 3   // at least this many stable features equal
	MaxStableMismatch = 2   // reject merge when >= this many stable features explicitly contradict
	MinCommon         = 10  // compared over at least this many features
	ChurnThreshold    = 0.5 // similarity below this counts as a major fingerprint churn
	FeatureHexChars   = 8
	StableWeight      = 3

	// BeyondDoubtThreshold, BeyondDoubtMinStableEqual, and BeyondDoubtMinCommon govern
	// high-confidence matching when no shared network or account corroborates the device.
	BeyondDoubtThreshold      = 0.90
	BeyondDoubtMinStableEqual = 8
	BeyondDoubtMinCommon      = 20
)

// Features maps a feature code to its scoped digest.
type Features map[string]string

// Matcher compares two feature maps to determine identity equivalence and churn.
// Custom implementations can replace or extend the default weighted matcher.
type Matcher interface {
	Same(a, b Features) bool
	Churned(prev, next Features) bool
}

// Profile defines a configurable feature set, stability weights, and matching thresholds.
// Use DefaultBrowserProfile() for the built-in 26-feature web profile, or construct a custom
// Profile for mobile apps, mini-programs, or TLS/HTTP2 fingerprints.
type Profile struct {
	Weights           map[string]int
	SameThreshold     float64
	StableWeight      int
	MinStableEqual    int
	MaxStableMismatch int // when > 0, reject Same() if >= this many stable features differ; 0 defaults to MaxStableMismatch, < 0 disables the veto
	MinCommon         int
	ChurnThreshold    float64
	FeatureHexChars   int
}

// DefaultBrowserProfile returns a copy of the built-in 26-feature browser fingerprint profile.
func DefaultBrowserProfile() *Profile {
	return &Profile{
		Weights:           maps.Clone(Weights),
		SameThreshold:     SameThreshold,
		StableWeight:      StableWeight,
		MinStableEqual:    MinStableEqual,
		MaxStableMismatch: MaxStableMismatch,
		MinCommon:         MinCommon,
		ChurnThreshold:    ChurnThreshold,
		FeatureHexChars:   FeatureHexChars,
	}
}

// WithFeatures returns a cloned Profile with extra feature weights merged in.
func (p *Profile) WithFeatures(extra map[string]int) *Profile {
	base := p.normalized()
	out := *base
	out.Weights = maps.Clone(base.Weights)
	for k, v := range extra {
		if v > 0 {
			out.Weights[k] = v
		}
	}
	return &out
}

func (p *Profile) normalized() *Profile {
	if p == nil {
		return DefaultBrowserProfile()
	}
	out := *p
	if len(out.Weights) == 0 {
		out.Weights = Weights
	}
	if out.SameThreshold <= 0 {
		out.SameThreshold = SameThreshold
	}
	if out.StableWeight <= 0 {
		out.StableWeight = StableWeight
	}
	if out.MinStableEqual <= 0 {
		out.MinStableEqual = MinStableEqual
	}
	if out.MaxStableMismatch == 0 {
		out.MaxStableMismatch = MaxStableMismatch
	} else if out.MaxStableMismatch < 0 {
		out.MaxStableMismatch = -1
	}
	if out.MinCommon <= 0 {
		out.MinCommon = MinCommon
	}
	if out.ChurnThreshold <= 0 {
		out.ChurnThreshold = ChurnThreshold
	}
	if out.FeatureHexChars <= 0 {
		out.FeatureHexChars = FeatureHexChars
	}
	return &out
}

// Parse reads a "code:digest,code:digest" payload using the profile's feature whitelist and
// digest length, re-hashing each valid digest with scope.
func (p *Profile) Parse(raw, scope string) Features {
	cfg := p.normalized()
	out := Features{}
	var buf []byte
	for item := range strings.SplitSeq(raw, ",") {
		code, digest, ok := strings.Cut(item, ":")
		if !ok || cfg.Weights[code] <= 0 || len(digest) != cfg.FeatureHexChars {
			continue
		}
		var err error
		buf, err = hex.AppendDecode(buf[:0], []byte(digest))
		if err == nil {
			out[code] = digest // Last valid value wins.
		}
	}

	// Reuse the hash state after a long scope without changing the scoped digest.
	h := sha256.New()
	var prefix []byte
	if len(out) > 1 && len(scope) >= sha256.BlockSize {
		h.Write([]byte(scope))
		prefix, _ = h.(encoding.BinaryMarshaler).MarshalBinary()
	}
	for code, digest := range out {
		var sum [sha256.Size]byte
		if prefix != nil && h.(encoding.BinaryUnmarshaler).UnmarshalBinary(prefix) == nil {
			h.Write([]byte("\x00" + code + "\x00" + digest))
			h.Sum(sum[:0])
		} else {
			sum = sha256.Sum256([]byte(scope + "\x00" + code + "\x00" + digest))
		}
		out[code] = hex.EncodeToString(sum[:8])
	}
	return out
}

// Similarity returns the weighted share of equal common features, how many stable features matched,
// and the total number of common features compared. An empty digest counts as a missing feature.
func (p *Profile) Similarity(a, b Features) (share float64, stableEqual, common int) {
	cfg := p.normalized()
	total, equal := 0, 0
	for code, digest := range a {
		other := b[code]
		if digest == "" || other == "" {
			continue
		}
		weight := cfg.Weights[code]
		if weight <= 0 {
			continue
		}
		common++
		total += weight
		if digest == other {
			equal += weight
			if weight >= cfg.StableWeight {
				stableEqual++
			}
		}
	}
	if total == 0 {
		return 0, 0, 0
	}
	return float64(equal) / float64(total), stableEqual, common
}

// Same reports whether two fingerprints belong to the same machine under this profile.
func (p *Profile) Same(a, b Features) bool {
	cfg := p.normalized()
	share, stable, common := cfg.Similarity(a, b)
	if share < cfg.SameThreshold || stable < cfg.MinStableEqual || common < cfg.MinCommon {
		return false
	}
	if cfg.MaxStableMismatch > 0 && cfg.StableMismatches(a, b) >= cfg.MaxStableMismatch {
		return false
	}
	return true
}

// SameBeyondDoubt reports whether two fingerprints belong to the same machine with
// nothing else to go by (no shared network or account): at least 20 common features,
// at least 8 equal stable features, zero stable mismatches, and at least 90% equal by weight.
func (p *Profile) SameBeyondDoubt(a, b Features) bool {
	cfg := p.normalized()
	share, stable, common := cfg.Similarity(a, b)
	return common >= BeyondDoubtMinCommon &&
		stable >= BeyondDoubtMinStableEqual &&
		share >= BeyondDoubtThreshold &&
		cfg.StableMismatches(a, b) == 0
}

// StableMismatches counts how many common high-stability features (weight >= StableWeight)
// have explicitly different digests between a and b.
func (p *Profile) StableMismatches(a, b Features) int {
	cfg := p.normalized()
	mismatches := 0
	for code, digest := range a {
		other := b[code]
		if digest == "" || other == "" {
			continue
		}
		if cfg.Weights[code] >= cfg.StableWeight && digest != other {
			mismatches++
		}
	}
	return mismatches
}

// Churned reports whether the change from prev to next indicates anti-fingerprint randomization.
func (p *Profile) Churned(prev, next Features) bool {
	cfg := p.normalized()
	share, _, common := cfg.Similarity(prev, next)
	return common >= cfg.MinCommon && share < cfg.ChurnThreshold
}

var defaultProfile = DefaultBrowserProfile()

// Parse parses a feature payload using DefaultBrowserProfile.
func Parse(raw, scope string) Features { return defaultProfile.Parse(raw, scope) }

// Similarity compares two feature maps using DefaultBrowserProfile.
func Similarity(a, b Features) (share float64, stableEqual, common int) {
	return defaultProfile.Similarity(a, b)
}

// Same reports whether two fingerprints match under DefaultBrowserProfile.
func Same(a, b Features) bool { return defaultProfile.Same(a, b) }

// SameBeyondDoubt reports whether two fingerprints match beyond doubt under DefaultBrowserProfile.
func SameBeyondDoubt(a, b Features) bool { return defaultProfile.SameBeyondDoubt(a, b) }

// Churned reports whether a fingerprint change counts as churn under DefaultBrowserProfile.
func Churned(prev, next Features) bool { return defaultProfile.Churned(prev, next) }

// Digest computes a deterministic 16-hex-char digest over all non-empty features in f,
// or "" when f has no populated features.
func Digest(f Features) string {
	if len(f) == 0 {
		return ""
	}
	keys := make([]string, 0, len(f))
	for k, v := range f {
		if v != "" {
			keys = append(keys, k)
		}
	}
	if len(keys) == 0 {
		return ""
	}
	slices.Sort(keys)
	h := sha256.New()
	for _, k := range keys {
		_, _ = h.Write([]byte(k))
		_, _ = h.Write([]byte{0})
		_, _ = h.Write([]byte(f[k]))
		_, _ = h.Write([]byte{'\n'})
	}
	var sum [sha256.Size]byte
	h.Sum(sum[:0])
	return hex.EncodeToString(sum[:8])
}

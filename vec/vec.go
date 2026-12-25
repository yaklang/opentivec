package vec

import "math"

const (
	// Dim64 is the Tier-1 server-side zero-JS vector length.
	Dim64 = 64
	// Dim128 is the full Matryoshka entity vector length (EVec64 ⊂ EVec128).
	Dim128 = 128

	invSqrt8 = float32(0.35355339059327373) // 1 / sqrt(8)
)

// EVec64 is the Tier-1 (server-side, zero-JS) 64-dimensional visitor entity vector.
// Stored as a fixed-size value type to keep hot-path operations zero-allocation.
type EVec64 [Dim64]float32

// EVec128 is the full 128-dimensional Matryoshka visitor entity vector (EVec64 ⊂ EVec128).
// Indices 0..63 are bit-identical to EVec64; indices 64..127 encode Tier-2 browser,
// anti-fingerprint, behavioral, and graph context.
type EVec128 [Dim128]float32

// To64 extracts the exact Tier-1 64-dimensional prefix of v.
func (v EVec128) To64() EVec64 {
	var out EVec64
	copy(out[:], v[:Dim64])
	return out
}

// Upgrade128 embeds v as the exact Tier-1 prefix of an EVec128 with a zero Tier-2 block.
func (v EVec64) Upgrade128() EVec128 {
	var out EVec128
	copy(out[:Dim64], v[:])
	return out
}

// TierUnit64 L2-normalizes a Tier-1 vector. An all-zero vector remains all-zero.
func TierUnit64(v EVec64) EVec64 {
	NormalizeSliceL2(v[:])
	return v
}

// TierUnit128 independently L2-normalizes each 64-dim tier of v.
// Any all-zero tier remains all-zero so ActiveCosine can distinguish inactive tiers.
func TierUnit128(v EVec128) EVec128 {
	NormalizeSliceL2(v[:Dim64])
	NormalizeSliceL2(v[Dim64:])
	return v
}

// Cosine64 computes the cosine similarity between two 64-dim vectors.
// Returns 0 if either vector has zero L2 norm.
func Cosine64(a, b EVec64) float32 {
	cos, ok := sliceCosine(a[:], b[:])
	if !ok {
		return 0
	}
	return cos
}

// ActiveCosine computes cosine similarity over only the 64-dim tiers where BOTH a and b
// have non-zero energy. This eliminates the 1/sqrt(2) norm dilution that would occur
// when comparing a 64d-only (Tier-1) vector against a full 128d (Tier-1 + Tier-2) vector.
func ActiveCosine(a, b EVec128) float32 {
	cos1, ok1 := sliceCosine(a[:Dim64], b[:Dim64])
	cos2, ok2 := sliceCosine(a[Dim64:], b[Dim64:])
	switch {
	case ok1 && ok2:
		return 0.5 * (cos1 + cos2)
	case ok1:
		return cos1
	case ok2:
		return cos2
	default:
		return 0
	}
}

func sliceCosine(a, b []float32) (float32, bool) {
	var dot, normA, normB float64
	for i := range a {
		ai := float64(a[i])
		bi := float64(b[i])
		dot += ai * bi
		normA += ai * ai
		normB += bi * bi
	}
	if normA == 0 || normB == 0 {
		return 0, false
	}
	return float32(dot / math.Sqrt(normA*normB)), true
}

// NormalizeSliceL2 L2-normalizes s in place. An all-zero slice is left unchanged.
func NormalizeSliceL2(s []float32) {
	var sum float64
	for _, x := range s {
		xf := float64(x)
		sum += xf * xf
	}
	if sum == 0 {
		return
	}
	// The reciprocal of a subnormal norm does not fit in float32.
	inv := 1.0 / math.Sqrt(sum)
	for i := range s {
		s[i] = float32(float64(s[i]) * inv)
	}
}

// SplitMix64 is the bijective 64-bit SplitMix64 mixing function used for deterministic
// signed feature hashing.
func SplitMix64(x uint64) uint64 {
	x += 0x9e3779b97f4a7c15
	x = (x ^ (x >> 30)) * 0xbf58476d1ce4e5b9
	x = (x ^ (x >> 27)) * 0x94d049bb133111eb
	return x ^ (x >> 31)
}

// hashStringMix mixes an ASCII/UTF-8 string into an FNV-1a accumulator without allocating.
func hashStringMix(h uint64, s string) uint64 {
	const prime64 = 1099511628211
	for i := 0; i < len(s); i++ {
		h ^= uint64(s[i])
		h *= prime64
	}
	return h
}

// hashStringLowerMix mixes an ASCII-lowercased string into an FNV-1a accumulator without allocating.
func hashStringLowerMix(h uint64, s string) uint64 {
	const prime64 = 1099511628211
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		h ^= uint64(c)
		h *= prime64
	}
	return h
}

// HashSignedFeature projects a (key, val) feature into dst using SplitMix64 signed hashing.
// Bucket selection uses the lower bits and sign (+1/-1) uses the top bit of the mixed hash.
func HashSignedFeature(dst []float32, seed uint64, key, val string, weight float32) {
	if len(dst) == 0 || weight == 0 {
		return
	}
	const offset64 = 14695981039346656037
	h := offset64 ^ seed
	h = hashStringMix(h, key)
	h = (h ^ 0xff) * 1099511628211
	h = hashStringMix(h, val)
	mixed := SplitMix64(h)

	idx := int(mixed % uint64(len(dst)))
	if (mixed >> 63) == 0 {
		dst[idx] += weight
	} else {
		dst[idx] -= weight
	}
}

// HashSignedFeatureLower is like HashSignedFeature but ASCII-lowercases key and val without allocating.
func HashSignedFeatureLower(dst []float32, seed uint64, key, val string, weight float32) {
	if len(dst) == 0 || weight == 0 {
		return
	}
	const offset64 = 14695981039346656037
	h := offset64 ^ seed
	h = hashStringLowerMix(h, key)
	h = (h ^ 0xff) * 1099511628211
	h = hashStringLowerMix(h, val)
	mixed := SplitMix64(h)

	idx := int(mixed % uint64(len(dst)))
	if (mixed >> 63) == 0 {
		dst[idx] += weight
	} else {
		dst[idx] -= weight
	}
}

// WalshHadamard8 computes the orthonormal 8-point Walsh-Hadamard transform (scaled by 1/sqrt(8)).
func WalshHadamard8(v [8]float32) [8]float32 {
	// Stage 1: stride 1
	for i := 0; i < 8; i += 2 {
		a, b := v[i], v[i+1]
		v[i] = a + b
		v[i+1] = a - b
	}
	// Stage 2: stride 2
	for i := 0; i < 8; i += 4 {
		a0, b0 := v[i], v[i+2]
		a1, b1 := v[i+1], v[i+3]
		v[i] = a0 + b0
		v[i+2] = a0 - b0
		v[i+1] = a1 + b1
		v[i+3] = a1 - b1
	}
	// Stage 3: stride 4
	for i := 0; i < 4; i++ {
		a, b := v[i], v[i+4]
		v[i] = (a + b) * invSqrt8
		v[i+4] = (a - b) * invSqrt8
	}
	return v
}

func clamp01(v float32) float32 {
	if v < 0 {
		return 0
	}
	if v > 1 {
		return 1
	}
	return v
}

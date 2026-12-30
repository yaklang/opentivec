// Package infer provides immutable, lock-free model inference runtimes for OpenTIVec.
package infer

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"math"
	"os"
	"slices"

	"github.com/yaklang/opentivec/fingerprint"
)

// CurrentMatcherModelVersion is the schema version for MatcherModel JSON files.
const CurrentMatcherModelVersion = 1

// MatcherFeatureSpaceV1 identifies the 6-dimensional pairwise fingerprint feature layout.
const MatcherFeatureSpaceV1 = "pair6.v1"

// MatcherDim is the dimensionality of the pairwise entity feature vector.
const MatcherDim = 6

const (
	defaultThreshold      = 0.5
	defaultChurnThreshold = 0.25
)

// MatcherModel is the self-contained, JSON-serializable artifact for read-only
// fingerprint similarity and churn inference.
type MatcherModel struct {
	Version      int    `json:"version"`
	FeatureSpace string `json:"feature_space,omitempty"`

	Profile        fingerprint.Profile `json:"profile"`
	FeatureWeights map[string]float64  `json:"feature_weights,omitempty"`

	Weights        [MatcherDim]float64 `json:"weights"`
	Bias           float64             `json:"bias"`
	Threshold      float64             `json:"threshold"`
	ChurnThreshold float64             `json:"churn_threshold"`
	Learned        bool                `json:"learned"`
}

// UnmarshalJSON decodes a model and requires exactly MatcherDim weights.
// Models that are not learned may omit them.
func (m *MatcherModel) UnmarshalJSON(data []byte) error {
	if string(data) == "null" {
		return nil
	}
	type fields MatcherModel
	var out MatcherModel
	// encoding/json silently pads or truncates arrays, so decode a slice.
	wire := struct {
		*fields
		Weights []float64 `json:"weights"`
	}{fields: (*fields)(&out)}
	if err := json.Unmarshal(data, &wire); err != nil {
		return err
	}
	if out.Learned || wire.Weights != nil {
		if len(wire.Weights) != MatcherDim {
			return fmt.Errorf("infer: matcher model requires %d weights (got %d)", MatcherDim, len(wire.Weights))
		}
		out.Weights = [MatcherDim]float64(wire.Weights)
	}
	*m = out
	return nil
}

// Matcher is an immutable, lock-free fingerprint.Matcher executing a loaded MatcherModel.
type Matcher struct {
	profile        fingerprint.Profile
	sortedCodes    []string
	featureWeights map[string]float64
	totalFeatures  float64
	weights        [MatcherDim]float64
	bias           float64
	threshold      float64
	churnThreshold float64
	learned        bool
	digest         string
}

var _ fingerprint.Matcher = (*Matcher)(nil)

// NewMatcher validates and compiles a MatcherModel into an immutable Matcher.
func NewMatcher(model MatcherModel) (*Matcher, error) {
	if model.Version != 0 && model.Version != CurrentMatcherModelVersion {
		return nil, fmt.Errorf("infer: unsupported matcher model version %d", model.Version)
	}
	if model.FeatureSpace != "" && model.FeatureSpace != MatcherFeatureSpaceV1 {
		return nil, fmt.Errorf("infer: unsupported matcher feature space %q (want %q)", model.FeatureSpace, MatcherFeatureSpaceV1)
	}
	prof := *NormalizeProfile(&model.Profile)
	if len(prof.Weights) == 0 {
		return nil, errors.New("infer: matcher profile has no active features")
	}

	var fw map[string]float64
	if len(model.FeatureWeights) > 0 {
		fw = make(map[string]float64, len(model.FeatureWeights))
		for code, w := range model.FeatureWeights {
			if prof.Weights[code] > 0 && w > 0 && !math.IsNaN(w) && !math.IsInf(w, 0) {
				fw[code] = w
			}
		}
	}

	for i, w := range model.Weights {
		if math.IsNaN(w) || math.IsInf(w, 0) {
			return nil, fmt.Errorf("infer: invalid weight at index %d", i)
		}
	}
	if math.IsNaN(model.Bias) || math.IsInf(model.Bias, 0) {
		return nil, errors.New("infer: invalid bias")
	}

	threshold := model.Threshold
	if !(threshold > 0 && threshold < 1) {
		threshold = defaultThreshold
	}
	churnThreshold := model.ChurnThreshold
	if !(churnThreshold > 0 && churnThreshold < 1) {
		churnThreshold = defaultChurnThreshold
	}

	totalFeat := float64(len(prof.Weights))
	if totalFeat < 1 {
		totalFeat = 1
	}

	m := &Matcher{
		profile:        prof,
		sortedCodes:    SortedProfileCodes(&prof),
		featureWeights: fw,
		totalFeatures:  totalFeat,
		weights:        model.Weights,
		bias:           model.Bias,
		threshold:      threshold,
		churnThreshold: churnThreshold,
		learned:        model.Learned,
	}
	m.digest = computeMatcherDigest(m)
	return m, nil
}

// ParseMatcher deserializes a JSON MatcherModel payload into an immutable Matcher.
func ParseMatcher(data []byte) (*Matcher, error) {
	var model MatcherModel
	if err := json.Unmarshal(data, &model); err != nil {
		return nil, err
	}
	return NewMatcher(model)
}

// LoadMatcher reads a JSON MatcherModel file from path and compiles an immutable Matcher.
func LoadMatcher(path string) (*Matcher, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return ParseMatcher(raw)
}

// SaveMatcher writes model as formatted JSON to path.
func SaveMatcher(path string, model MatcherModel) error {
	if model.Version == 0 {
		model.Version = CurrentMatcherModelVersion
	}
	if model.FeatureSpace == "" {
		model.FeatureSpace = MatcherFeatureSpaceV1
	}
	raw, err := json.MarshalIndent(model, "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	return os.WriteFile(path, raw, 0o644)
}

// Profile returns a defensive copy of the matcher's authoritative fingerprint.Profile.
func (m *Matcher) Profile() *fingerprint.Profile {
	p := m.profile
	p.Weights = maps.Clone(m.profile.Weights)
	return &p
}

// Learned reports whether pairwise learned logistic classification is enabled.
// When false, Matcher applies Profile thresholds over calibrated FeatureWeights.
func (m *Matcher) Learned() bool {
	if m == nil {
		return false
	}
	return m.learned
}

// Digest returns the deterministic SHA-256 hex digest of the matcher's normalized parameters.
func (m *Matcher) Digest() string {
	if m == nil {
		return ""
	}
	return m.digest
}

// Model exports a serializable copy of the compiled MatcherModel.
func (m *Matcher) Model() MatcherModel {
	p := m.profile
	p.Weights = maps.Clone(m.profile.Weights)
	return MatcherModel{
		Version:        CurrentMatcherModelVersion,
		FeatureSpace:   MatcherFeatureSpaceV1,
		Profile:        p,
		FeatureWeights: maps.Clone(m.featureWeights),
		Weights:        m.weights,
		Bias:           m.bias,
		Threshold:      m.threshold,
		ChurnThreshold: m.churnThreshold,
		Learned:        m.learned,
	}
}

// MarshalJSON serializes the Matcher as a MatcherModel JSON payload.
func (m *Matcher) MarshalJSON() ([]byte, error) {
	return json.Marshal(m.Model())
}

// Probability returns the pairwise same-device score in [0, 1] and whether learned
// classification parameters are active. When Learned is false, it returns the
// calibrated weighted similarity share.
func (m *Matcher) Probability(a, b fingerprint.Features) (float64, bool) {
	x, _, _, common := ExtractPairFeaturesOrdered(&m.profile, m.sortedCodes, m.featureWeights, m.totalFeatures, a, b)
	if common == 0 {
		return 0, m.learned
	}
	if !m.learned {
		return x[0], false
	}
	return sigmoid(m.linear(x)), true
}

// Same reports whether fingerprints a and b belong to the same device.
// Enforces hard safety floors (common >= MinCommon and stableEqual > 0) and uses
// calibrated profile rules when Learned is false.
func (m *Matcher) Same(a, b fingerprint.Features) bool {
	x, stableEqual, stableMismatch, common := ExtractPairFeaturesOrdered(&m.profile, m.sortedCodes, m.featureWeights, m.totalFeatures, a, b)
	if common < m.profile.MinCommon || stableEqual == 0 {
		return false
	}
	if m.profile.MaxStableMismatch > 0 && stableMismatch >= m.profile.MaxStableMismatch {
		return false
	}
	if !m.learned {
		return x[0] >= m.profile.SameThreshold && stableEqual >= m.profile.MinStableEqual
	}
	return sigmoid(m.linear(x)) >= m.threshold
}

// Churned reports whether the transition from prev to next indicates anti-fingerprint randomization.
func (m *Matcher) Churned(prev, next fingerprint.Features) bool {
	x, _, _, common := ExtractPairFeaturesOrdered(&m.profile, m.sortedCodes, m.featureWeights, m.totalFeatures, prev, next)
	if common < m.profile.MinCommon {
		return false
	}
	if !m.learned {
		return x[0] < m.profile.ChurnThreshold
	}
	return sigmoid(m.linear(x)) < m.churnThreshold && x[0] < m.profile.ChurnThreshold
}

func (m *Matcher) linear(x [MatcherDim]float64) float64 {
	z := m.bias
	for i := range MatcherDim {
		z += m.weights[i] * x[i]
	}
	return z
}

// ExtractPairFeatures computes the 6-dimensional pairwise feature vector with zero heap allocations:
//   - x[0]: weighted similarity share (0..1) using featureWeights when present
//   - x[1]: stable-feature match ratio (0..1)
//   - x[2]: non-stable-feature match ratio (0..1)
//   - x[3]: common-feature coverage (min(1, common / totalFeatures))
//   - x[4]: stable-feature mismatch ratio (stableMismatch / max(1, stableCommon))
//   - x[5]: min-common saturation (min(1, common / MinCommon))
//
// SortedProfileCodes returns the active feature codes of prof sorted lexicographically.
func SortedProfileCodes(prof *fingerprint.Profile) []string {
	if prof == nil || len(prof.Weights) == 0 {
		return nil
	}
	codes := make([]string, 0, len(prof.Weights))
	for code, w := range prof.Weights {
		if w > 0 {
			codes = append(codes, code)
		}
	}
	slices.Sort(codes)
	return codes
}

func ExtractPairFeatures(
	prof *fingerprint.Profile,
	featureWeights map[string]float64,
	totalFeatures float64,
	a, b fingerprint.Features,
) (x [MatcherDim]float64, stableEqual, stableMismatch, common int) {
	return ExtractPairFeaturesOrdered(prof, nil, featureWeights, totalFeatures, a, b)
}

// ExtractPairFeaturesOrdered computes the 6-dimensional pairwise feature vector in deterministic
// sortedCodes order with zero heap allocations when sortedCodes is precomputed. An empty digest
// counts as a missing feature.
func ExtractPairFeaturesOrdered(
	prof *fingerprint.Profile,
	sortedCodes []string,
	featureWeights map[string]float64,
	totalFeatures float64,
	a, b fingerprint.Features,
) (x [MatcherDim]float64, stableEqual, stableMismatch, common int) {
	if len(a) == 0 || len(b) == 0 || prof == nil {
		return x, 0, 0, 0
	}

	var (
		totalWeight     float64
		equalWeight     float64
		stableCommon    int
		nonStableCommon int
		nonStableEqual  int
	)

	accumulate := func(code, digestA string) {
		digestB := b[code]
		if digestA == "" || digestB == "" {
			return
		}
		baseW := prof.Weights[code]
		if baseW <= 0 {
			return
		}
		w := float64(baseW)
		if featureWeights != nil {
			if fw, exists := featureWeights[code]; exists && fw > 0 && !math.IsInf(fw, 1) {
				w = fw
			}
		}

		common++
		totalWeight += w
		isStable := baseW >= prof.StableWeight
		if isStable {
			stableCommon++
		} else {
			nonStableCommon++
		}

		if digestA == digestB {
			equalWeight += w
			if isStable {
				stableEqual++
			} else {
				nonStableEqual++
			}
		} else if isStable {
			stableMismatch++
		}
	}

	if len(sortedCodes) > 0 {
		for _, code := range sortedCodes {
			if digestA, ok := a[code]; ok {
				accumulate(code, digestA)
			}
		}
	} else {
		for code, digestA := range a {
			accumulate(code, digestA)
		}
	}

	if totalWeight > 0 {
		x[0] = equalWeight / totalWeight
	}
	if stableCommon > 0 {
		x[1] = float64(stableEqual) / float64(stableCommon)
		x[4] = float64(stableMismatch) / float64(stableCommon)
	}
	if nonStableCommon > 0 {
		x[2] = float64(nonStableEqual) / float64(nonStableCommon)
	}
	if totalFeatures > 0 {
		x[3] = min(1.0, float64(common)/totalFeatures)
	}
	if prof.MinCommon > 0 {
		x[5] = min(1.0, float64(common)/float64(prof.MinCommon))
	}
	return x, stableEqual, stableMismatch, common
}

// CompatibleProfiles reports whether two Profiles are parse-compatible (defining the exact
// same active feature codes and FeatureHexChars digest length).
func CompatibleProfiles(a, b *fingerprint.Profile) bool {
	if a == nil || b == nil {
		return a == b
	}
	na := NormalizeProfile(a)
	nb := NormalizeProfile(b)
	if na.FeatureHexChars != nb.FeatureHexChars || len(na.Weights) != len(nb.Weights) {
		return false
	}
	for code, wa := range na.Weights {
		if nb.Weights[code] <= 0 || wa <= 0 {
			return false
		}
	}
	return true
}

// SameBaseProfile reports whether two Profiles have identical normalized inference semantics
// (feature codes, FeatureHexChars, integer base Weights, StableWeight, MinStableEqual,
// MaxStableMismatch, MinCommon, SameThreshold, and ChurnThreshold). Online hot-swapping
// freezes the base Profile so feature coordinates and hard safety floors cannot silently drift.
func SameBaseProfile(a, b *fingerprint.Profile) bool {
	if a == nil || b == nil {
		return a == b
	}
	na := NormalizeProfile(a)
	nb := NormalizeProfile(b)
	maxMisA := max(0, na.MaxStableMismatch)
	maxMisB := max(0, nb.MaxStableMismatch)
	if na.FeatureHexChars != nb.FeatureHexChars ||
		na.StableWeight != nb.StableWeight ||
		na.MinStableEqual != nb.MinStableEqual ||
		maxMisA != maxMisB ||
		na.MinCommon != nb.MinCommon ||
		math.Abs(na.SameThreshold-nb.SameThreshold) > 1e-12 ||
		math.Abs(na.ChurnThreshold-nb.ChurnThreshold) > 1e-12 ||
		len(na.Weights) != len(nb.Weights) {
		return false
	}
	for code, wa := range na.Weights {
		if nb.Weights[code] != wa {
			return false
		}
	}
	return true
}

// NormalizeProfile returns an independent profile with inactive weights removed
// and missing settings filled from the default browser profile. Nil selects defaults.
func NormalizeProfile(p *fingerprint.Profile) *fingerprint.Profile {
	def := fingerprint.DefaultBrowserProfile()
	if p == nil {
		return def
	}
	out := *p
	if len(out.Weights) == 0 {
		out.Weights = def.Weights
	} else {
		clean := make(map[string]int, len(out.Weights))
		for k, v := range out.Weights {
			if v > 0 {
				clean[k] = v
			}
		}
		out.Weights = clean
	}
	if !(out.SameThreshold > 0) || math.IsInf(out.SameThreshold, 1) {
		out.SameThreshold = def.SameThreshold
	}
	if out.StableWeight <= 0 {
		out.StableWeight = def.StableWeight
	}
	if out.MinStableEqual <= 0 {
		out.MinStableEqual = def.MinStableEqual
	}
	if out.MaxStableMismatch == 0 {
		out.MaxStableMismatch = def.MaxStableMismatch
	} else if out.MaxStableMismatch < 0 {
		out.MaxStableMismatch = -1
	}
	if out.MinCommon <= 0 {
		out.MinCommon = def.MinCommon
	}
	if !(out.ChurnThreshold > 0) || math.IsInf(out.ChurnThreshold, 1) {
		out.ChurnThreshold = def.ChurnThreshold
	}
	if out.FeatureHexChars <= 0 {
		out.FeatureHexChars = def.FeatureHexChars
	}
	return &out
}

func sigmoid(z float64) float64 {
	if z >= 0 {
		ez := math.Exp(-z)
		return 1.0 / (1.0 + ez)
	}
	ez := math.Exp(z)
	return ez / (1.0 + ez)
}

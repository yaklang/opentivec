package ledger

import (
	"math"
	"time"
)

// PolicyParams parameterizes entity risk decay, freeze windows, learning rates,
// sliding quotas, and hysteresis hold thresholds.
// Its zero value is safe: Normalized fills every unset parameter with production
// defaults while keeping net-residual accumulation enabled (DisableNetResidual=false).
type PolicyParams struct {
	HalfLifeLowRisk    time.Duration
	HalfLifeHighRisk   time.Duration
	RiskHighSplit      float64
	FreezeWindow       time.Duration
	FreezeMinRiskScore float64
	MaxRisk            float64

	AlphaLowTrust      float64
	AlphaHighTrust     float64
	AlphaTrustSplit    float64
	DisableNetResidual bool
	NetResidualMin     float64

	RiskKeyWindow time.Duration
	MaxRiskKeys   int
	ProfileTTL    time.Duration

	ShapeQuota24hCap       int
	ShapeQuota24hTTL       time.Duration
	ScopedValueQuota10mCap int
	ScopedValueQuota10mTTL time.Duration
	SlowLedger24hCap       int
	SlowLedger7dCap        int
	SlowLedger7dTTL        time.Duration
	SlowLedgerMinRiskScore float64
	MaxQuotaMembers        int

	HoldEntryThresholds [3]float64
	HoldExitThresholds  [3]float64
	HoldCooldown        time.Duration
}

// DefaultPolicyParams returns the standard production parameters.
func DefaultPolicyParams() PolicyParams {
	return PolicyParams{
		HalfLifeLowRisk:        1800 * time.Second,
		HalfLifeHighRisk:       21600 * time.Second,
		RiskHighSplit:          60.0,
		FreezeWindow:           3600 * time.Second,
		FreezeMinRiskScore:     30.0,
		MaxRisk:                100.0,
		AlphaLowTrust:          0.8,
		AlphaHighTrust:         0.5,
		AlphaTrustSplit:        30.0,
		DisableNetResidual:     false,
		NetResidualMin:         20.0,
		RiskKeyWindow:          DefaultRiskKeyWindow,
		MaxRiskKeys:            DefaultMaxRiskKeys,
		ProfileTTL:             DefaultProfileTTL,
		ShapeQuota24hCap:       3,
		ShapeQuota24hTTL:       24 * time.Hour,
		ScopedValueQuota10mCap: 3,
		ScopedValueQuota10mTTL: 10 * time.Minute,
		SlowLedger24hCap:       5,
		SlowLedger7dCap:        15,
		SlowLedger7dTTL:        7 * 24 * time.Hour,
		SlowLedgerMinRiskScore: 35.0,
		MaxQuotaMembers:        64,
		HoldEntryThresholds:    [3]float64{50, 70, 85},
		HoldExitThresholds:     [3]float64{45, 65, 80},
		HoldCooldown:           600 * time.Second,
	}
}

// Normalized returns a copy of p with any zero or non-finite parameters filled from defaults.
func (p PolicyParams) Normalized() PolicyParams {
	def := DefaultPolicyParams()
	p.HalfLifeLowRisk = posDur(p.HalfLifeLowRisk, def.HalfLifeLowRisk)
	p.HalfLifeHighRisk = posDur(p.HalfLifeHighRisk, def.HalfLifeHighRisk)
	p.RiskHighSplit = posFloat(p.RiskHighSplit, def.RiskHighSplit)
	p.FreezeWindow = posDur(p.FreezeWindow, def.FreezeWindow)
	p.FreezeMinRiskScore = posFloat(p.FreezeMinRiskScore, def.FreezeMinRiskScore)
	p.MaxRisk = alignMaxRisk(posFloat(p.MaxRisk, def.MaxRisk))

	p.AlphaLowTrust = posFloat(p.AlphaLowTrust, def.AlphaLowTrust)
	p.AlphaHighTrust = posFloat(p.AlphaHighTrust, def.AlphaHighTrust)
	p.AlphaTrustSplit = posFloat(p.AlphaTrustSplit, def.AlphaTrustSplit)
	p.NetResidualMin = posFloat(p.NetResidualMin, def.NetResidualMin)

	p.RiskKeyWindow = posDur(p.RiskKeyWindow, def.RiskKeyWindow)
	p.MaxRiskKeys = posInt(p.MaxRiskKeys, def.MaxRiskKeys)
	p.ProfileTTL = posDur(p.ProfileTTL, def.ProfileTTL)

	p.ShapeQuota24hCap = posInt(p.ShapeQuota24hCap, def.ShapeQuota24hCap)
	p.ShapeQuota24hTTL = posDur(p.ShapeQuota24hTTL, def.ShapeQuota24hTTL)
	p.ScopedValueQuota10mCap = posInt(p.ScopedValueQuota10mCap, def.ScopedValueQuota10mCap)
	p.ScopedValueQuota10mTTL = posDur(p.ScopedValueQuota10mTTL, def.ScopedValueQuota10mTTL)
	p.SlowLedger24hCap = posInt(p.SlowLedger24hCap, def.SlowLedger24hCap)
	p.SlowLedger7dCap = posInt(p.SlowLedger7dCap, def.SlowLedger7dCap)
	p.SlowLedger7dTTL = posDur(p.SlowLedger7dTTL, def.SlowLedger7dTTL)
	p.SlowLedgerMinRiskScore = posFloat(p.SlowLedgerMinRiskScore, def.SlowLedgerMinRiskScore)
	p.MaxQuotaMembers = posInt(p.MaxQuotaMembers, def.MaxQuotaMembers)

	if p.HoldEntryThresholds == ([3]float64{}) {
		p.HoldEntryThresholds = def.HoldEntryThresholds
	}
	if p.HoldExitThresholds == ([3]float64{}) {
		p.HoldExitThresholds = def.HoldExitThresholds
	}
	p.HoldCooldown = posDur(p.HoldCooldown, def.HoldCooldown)
	return p
}

// ValidateFinite reports whether all configured floating-point policy values are finite.
func (p PolicyParams) ValidateFinite() bool {
	vals := []float64{
		p.RiskHighSplit, p.FreezeMinRiskScore, p.MaxRisk,
		p.AlphaLowTrust, p.AlphaHighTrust, p.AlphaTrustSplit,
		p.NetResidualMin, p.SlowLedgerMinRiskScore,
		p.HoldEntryThresholds[0], p.HoldEntryThresholds[1], p.HoldEntryThresholds[2],
		p.HoldExitThresholds[0], p.HoldExitThresholds[1], p.HoldExitThresholds[2],
	}
	for _, v := range vals {
		if !IsFinite(v) {
			return false
		}
	}
	return true
}

// IsFinite reports whether v is neither NaN nor infinite.
func IsFinite(v float64) bool {
	return !math.IsNaN(v) && !math.IsInf(v, 0)
}

// CeilSeconds rounds a positive duration up to whole seconds (minimum 1s),
// preventing sub-second durations (e.g. 500ms) from truncating to 0.
func CeilSeconds(d time.Duration) int64 {
	if d <= 0 {
		return 0
	}
	sec := int64(d / time.Second)
	if d%time.Second != 0 {
		sec++
	}
	return max(sec, 1)
}

func posDur(v, def time.Duration) time.Duration {
	if v <= 0 {
		return def
	}
	return v
}

func posInt(v, def int) int {
	if v <= 0 {
		return def
	}
	return v
}

func posFloat(v, def float64) float64 {
	if v <= 0 || !IsFinite(v) {
		return def
	}
	return v
}

// alignMaxRisk truncates MaxRisk to 2 decimal places (minimum 0.01) so that rounded
// risk values capped at MaxRisk always satisfy ValidProfileFieldsForPolicy.
func alignMaxRisk(v float64) float64 {
	aligned := math.Floor(v*100+1e-9) / 100
	if aligned < 0.01 {
		return 0.01
	}
	return aligned
}

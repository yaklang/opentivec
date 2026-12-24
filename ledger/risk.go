package ledger

import (
	"math"
	"time"
)

// RiskUpdateResult holds the pure risk evolution outcome for one entity observation.
type RiskUpdateResult struct {
	DecayedRisk    float64
	NewRisk        float64
	NetRisk        float64
	NetResidual    float64
	Alpha          float64
	NewFreezeUntil int64
	Accumulated    bool
	Deduplicated   bool
	NextRiskKeys   string
	NewRiskHits    int
	NewRiskTS      int64
}

// EvaluateRiskUpdate applies dual-half-life lazy decay, 24h shape deduplication,
// dual-rate net residual accumulation, and freeze-window extension without mutating profile.
// Its mathematical semantics match store/redis ledger_commit.lua.
func EvaluateRiskUpdate(profile *Profile, ev EvidenceSignal, trustScore, deduction float64, now time.Time, params PolicyParams) RiskUpdateResult {
	cfg := params.Normalized()
	if now.IsZero() {
		now = time.Now().UTC()
	}
	nowSec := now.UTC().Unix()
	if !IsFinite(trustScore) {
		trustScore = 0
	}
	if !IsFinite(deduction) {
		deduction = 0
	}

	var prevR float64
	var prevTS, prevFZ int64
	var prevHits int
	var prevKeys string
	if profile != nil {
		prevR = clampRisk(profile.Risk, cfg.MaxRisk)
		prevTS = profile.RiskTS
		prevFZ = profile.RiskFreezeUntil
		prevHits = profile.RiskHits
		prevKeys = profile.RiskKeys
	}

	decayed := decayedRiskRaw(prevR, prevTS, prevFZ, nowSec, cfg)
	alpha := selectAlpha(trustScore, cfg)
	residual := computeResidual(ev.RiskScore, deduction, cfg)

	newR := decayed
	newFZ := prevFZ
	accumulated := false
	deduplicated := false
	nextKeys := prevKeys

	switch {
	case ev.HardBlock:
		newR = cfg.MaxRisk
		accumulated = true
		newFZ = extendFreeze(prevFZ, nowSec, cfg.FreezeWindow)
	case ev.AccumulateRisk && IsFinite(ev.RiskScore) && ev.RiskScore > 0:
		candKeys, repeat := profile.NextRiskKeys(now, ev.RiskDedupKey, cfg.MaxRiskKeys, cfg.RiskKeyWindow)
		if repeat {
			deduplicated = true
		} else if residual >= cfg.NetResidualMin {
			newR = math.Min(cfg.MaxRisk, decayed+alpha*residual)
			accumulated = true
			if ev.RiskScore >= cfg.FreezeMinRiskScore {
				newFZ = extendFreeze(prevFZ, nowSec, cfg.FreezeWindow)
			}
			if ev.RiskDedupKey != "" {
				nextKeys = candKeys
			}
		}
	}

	newRRounded := round2(newR)
	newHits, newTS := prevHits, prevTS
	if accumulated {
		newHits = prevHits + 1
		newTS = nowSec
	}
	return RiskUpdateResult{
		DecayedRisk:    round2(decayed),
		NewRisk:        newRRounded,
		NetRisk:        round2(newRRounded - deduction),
		NetResidual:    round2(residual),
		Alpha:          alpha,
		NewFreezeUntil: newFZ,
		Accumulated:    accumulated,
		Deduplicated:   deduplicated,
		NextRiskKeys:   nextKeys,
		NewRiskHits:    newHits,
		NewRiskTS:      newTS,
	}
}

func decayedRiskRaw(prevR float64, prevTS, prevFZ, nowSec int64, cfg PolicyParams) float64 {
	prevR = clampRisk(prevR, cfg.MaxRisk)
	if prevR <= 0 {
		return 0
	}
	startTS := max(prevTS, prevFZ)
	if startTS <= 0 || nowSec <= startTS {
		return prevR
	}
	dt := float64(nowSec - startTS)
	hl := cfg.HalfLifeLowRisk.Seconds()
	if prevR >= cfg.RiskHighSplit {
		hl = cfg.HalfLifeHighRisk.Seconds()
	}
	if hl <= 0 {
		return prevR
	}
	return prevR * math.Pow(2, -dt/hl)
}

func selectAlpha(trustScore float64, cfg PolicyParams) float64 {
	if trustScore < cfg.AlphaTrustSplit {
		return cfg.AlphaLowTrust
	}
	return cfg.AlphaHighTrust
}

func computeResidual(riskScore, deduction float64, cfg PolicyParams) float64 {
	if riskScore <= 0 || !IsFinite(riskScore) {
		return 0
	}
	if cfg.DisableNetResidual {
		return riskScore
	}
	return math.Max(0, riskScore-deduction)
}

func extendFreeze(prevFZ, nowSec int64, window time.Duration) int64 {
	winSec := CeilSeconds(window)
	if winSec <= 0 {
		return prevFZ
	}
	cand := nowSec + winSec
	if cand > prevFZ {
		return cand
	}
	return prevFZ
}

func clampRisk(v, maxRisk float64) float64 {
	if v <= 0 || !IsFinite(v) {
		return 0
	}
	if v > maxRisk {
		return maxRisk
	}
	return v
}

func round2(v float64) float64 {
	return math.Round(v*100) / 100
}

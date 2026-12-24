package ledger

import (
	"math"
	"strconv"
	"time"
)

// HoldState tracks an entity's site-scoped hysteresis action level (0..3).
type HoldState struct {
	Level int
	Since int64
	Below int64
	Last  int64
}

// ParseHoldState decodes a Redis hold hash ("level", "since", "below", "last") and
// reports whether the persisted fields satisfy state invariants.
// Absent fields default to 0; present fields must be canonical non-negative base-10 integers
// (empty strings and fractional strings like "0.0" are rejected, matching ledger_commit.lua).
func ParseHoldState(fields map[string]string) (HoldState, bool) {
	if len(fields) == 0 {
		return HoldState{}, true
	}
	level, ok1 := parseHoldField(fields, "level")
	since, ok2 := parseHoldField(fields, "since")
	below, ok3 := parseHoldField(fields, "below")
	last, ok4 := parseHoldField(fields, "last")
	if !ok1 || !ok2 || !ok3 || !ok4 {
		return HoldState{}, false
	}
	s := HoldState{
		Level: int(level),
		Since: since,
		Below: below,
		Last:  last,
	}
	if !s.valid() {
		return HoldState{}, false
	}
	return s, true
}

func (s HoldState) valid() bool {
	if s.Level < 0 || s.Level > 3 || s.Since < 0 || s.Below < 0 || s.Last < 0 {
		return false
	}
	if s.Level > 0 && (s.Since <= 0 || s.Since > s.Last || s.Below > s.Last) {
		return false
	}
	return true
}

// AdvanceHysteresisHold transitions a hysteresis hold state given netRisk (on the 0..100 scale)
// at now using params.HoldEntryThresholds, params.HoldExitThresholds, and params.HoldCooldown.
// Returns (zero, false) if netRisk is non-finite or the prior state is malformed or has Last > now.
// Its logic matches store/redis ledger_commit.lua.
func AdvanceHysteresisHold(state HoldState, netRisk float64, now time.Time, params PolicyParams) (HoldState, bool) {
	if !IsFinite(netRisk) {
		return HoldState{}, false
	}
	cfg := params.Normalized()
	nowSec := now.UTC().Unix()
	if !state.valid() || state.Last > nowSec {
		return HoldState{}, false
	}

	net := toHundredths(netRisk)
	entry := [3]int64{
		toHundredths(cfg.HoldEntryThresholds[0]),
		toHundredths(cfg.HoldEntryThresholds[1]),
		toHundredths(cfg.HoldEntryThresholds[2]),
	}
	exit := [3]int64{
		toHundredths(cfg.HoldExitThresholds[0]),
		toHundredths(cfg.HoldExitThresholds[1]),
		toHundredths(cfg.HoldExitThresholds[2]),
	}
	cooldownSec := CeilSeconds(cfg.HoldCooldown)

	wanted := 0
	for j := range 3 {
		if net >= entry[j] {
			wanted = j + 1
		}
	}

	level, since, below := state.Level, state.Since, state.Below
	switch {
	case wanted > level:
		level, since, below = wanted, nowSec, 0
	case level > 0 && net < exit[level-1]:
		if below == 0 {
			below = nowSec
		}
		if nowSec-below >= cooldownSec {
			level, since, below = level-1, nowSec, 0
		}
	default:
		below = 0
	}

	if level == 0 {
		return HoldState{}, true
	}
	return HoldState{
		Level: level,
		Since: since,
		Below: below,
		Last:  nowSec,
	}, true
}

func parseHoldField(fields map[string]string, key string) (int64, bool) {
	raw, exists := fields[key]
	if !exists {
		return 0, true
	}
	if raw == "0" {
		return 0, true
	}
	if raw == "" || raw[0] < '1' || raw[0] > '9' {
		return 0, false
	}
	for i := 1; i < len(raw); i++ {
		if raw[i] < '0' || raw[i] > '9' {
			return 0, false
		}
	}
	n, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || n < 0 {
		return 0, false
	}
	return n, true
}

func toHundredths(v float64) int64 {
	return int64(math.Round(v * 100))
}

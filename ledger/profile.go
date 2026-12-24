// Package ledger implements a generic, dependency-free entity reputation and risk ledger.
// It provides persisted profile decoding/validation, dual-half-life lazy risk decay with
// freeze windows and shape deduplication, sliding quota snapshots, and hysteresis hold
// state transitions whose semantics match store/redis Lua scripts.
package ledger

import (
	"math/bits"
	"slices"
	"strconv"
	"strings"
	"time"
)

const (
	// ProfileVersion is the schema version stored in the "v" profile field.
	ProfileVersion = 1
	// DefaultProfileTTL is the default sliding TTL for persisted entity profiles.
	DefaultProfileTTL = 14 * 24 * time.Hour
	// DefaultRiskKeyWindow is the default deduplication window for repeated risk shapes.
	DefaultRiskKeyWindow = 24 * time.Hour
	// DefaultMaxRiskKeys bounds the number of deduplication keys retained per window.
	DefaultMaxRiskKeys = 8
	// DefaultZeroedCooldown is the default cooldown window after a hard risk reset.
	DefaultZeroedCooldown = 7 * 24 * time.Hour

	daysBitmapMask = 0x3FFF
	maxBitmapDays  = 14
)

// Profile represents a persisted entity reputation and risk hash.
// Field names match the Redis hash layout: v, first_day, last_day, days_bm, ok_cnt,
// day_ok, vouched, chal_at, zeroed_at, risk, risk_ts, risk_fz, risk_hits, risk_keys,
// ja4, ua_fam, asn_type, scored_until, updated_at.
type Profile struct {
	Version         int
	FirstDay        int64
	LastDay         int64
	DaysBitmap      uint16
	OKCount         int
	DayOK           int
	Vouched         bool
	ChalAt          int64
	ZeroedAt        int64
	Risk            float64
	RiskTS          int64
	RiskFreezeUntil int64
	RiskHits        int
	RiskKeys        string
	JA4s            []string
	UAFamilies      []string
	ASNTypes        []string
	ScoredUntil     int64
	UpdatedAt       int64
}

// ParseProfile decodes a Redis HGETALL field map into a Profile. Returns nil if empty.
func ParseProfile(fields map[string]string) *Profile {
	if len(fields) == 0 {
		return nil
	}
	p := &Profile{
		Vouched: fields["vouched"] == "1",
	}
	p.Version, _ = strconv.Atoi(fields["v"])
	p.FirstDay, _ = strconv.ParseInt(fields["first_day"], 10, 64)
	p.LastDay, _ = strconv.ParseInt(fields["last_day"], 10, 64)
	if bm, err := strconv.ParseUint(fields["days_bm"], 10, 16); err == nil {
		p.DaysBitmap = uint16(bm) & daysBitmapMask
	}
	p.OKCount, _ = strconv.Atoi(fields["ok_cnt"])
	p.DayOK, _ = strconv.Atoi(fields["day_ok"])
	p.ChalAt, _ = strconv.ParseInt(fields["chal_at"], 10, 64)
	p.ZeroedAt, _ = strconv.ParseInt(fields["zeroed_at"], 10, 64)
	p.Risk, _ = strconv.ParseFloat(fields["risk"], 64)
	p.RiskTS, _ = strconv.ParseInt(fields["risk_ts"], 10, 64)
	p.RiskFreezeUntil, _ = strconv.ParseInt(fields["risk_fz"], 10, 64)
	p.RiskHits, _ = strconv.Atoi(fields["risk_hits"])
	p.RiskKeys = fields["risk_keys"]
	p.JA4s = splitCSV(fields["ja4"])
	p.UAFamilies = splitCSV(fields["ua_fam"])
	p.ASNTypes = splitCSV(fields["asn_type"])
	p.ScoredUntil, _ = strconv.ParseInt(fields["scored_until"], 10, 64)
	p.UpdatedAt, _ = strconv.ParseInt(fields["updated_at"], 10, 64)
	return p
}

// MarshalFields encodes a Profile into its Redis hash field map. Returns nil if p is nil.
//
// Zero-value semantics: "v" is always emitted (defaulting to "1"); zero-valued optional
// integer, slice, and boolean fields (e.g. Vouched=false, DayOK=0, empty RiskKeys) are
// omitted so sparse hashes remain compatible with partial writers. "risk" is emitted
// whenever Risk > 0, RiskTS > 0, or RiskHits > 0 (non-finite or negative risk is clamped to 0).
func (p *Profile) MarshalFields() map[string]string {
	if p == nil {
		return nil
	}
	out := make(map[string]string, 19)
	ver := p.Version
	if ver <= 0 {
		ver = ProfileVersion
	}
	out["v"] = strconv.Itoa(ver)
	setInt64(out, "first_day", p.FirstDay)
	setInt64(out, "last_day", p.LastDay)
	if bm := p.DaysBitmap & daysBitmapMask; bm > 0 {
		out["days_bm"] = strconv.FormatUint(uint64(bm), 10)
	}
	setInt64(out, "ok_cnt", int64(p.OKCount))
	setInt64(out, "day_ok", int64(p.DayOK))
	if p.Vouched {
		out["vouched"] = "1"
	}
	setInt64(out, "chal_at", p.ChalAt)
	setInt64(out, "zeroed_at", p.ZeroedAt)
	if p.Risk > 0 || p.RiskTS > 0 || p.RiskHits > 0 {
		r := p.Risk
		if r < 0 || !IsFinite(r) {
			r = 0
		}
		out["risk"] = strconv.FormatFloat(r, 'f', 2, 64)
	}
	setInt64(out, "risk_ts", p.RiskTS)
	setInt64(out, "risk_fz", p.RiskFreezeUntil)
	setInt64(out, "risk_hits", int64(p.RiskHits))
	if p.RiskKeys != "" {
		out["risk_keys"] = p.RiskKeys
	}
	setCSV(out, "ja4", p.JA4s)
	setCSV(out, "ua_fam", p.UAFamilies)
	setCSV(out, "asn_type", p.ASNTypes)
	setInt64(out, "scored_until", p.ScoredUntil)
	setInt64(out, "updated_at", p.UpdatedAt)
	return out
}

// ValidProfileFields rejects malformed persisted field values under the default MaxRisk (100).
// Absent fields are permitted because risk, challenge, and profile writers update subsets independently.
func ValidProfileFields(fields map[string]string) bool {
	return ValidProfileFieldsForPolicy(fields, DefaultPolicyParams())
}

// ValidProfileFieldsForPolicy validates persisted profile hash fields using params.Normalized().MaxRisk
// as the upper bound for the "risk" field.
func ValidProfileFieldsForPolicy(fields map[string]string, params PolicyParams) bool {
	maxRisk := params.Normalized().MaxRisk
	for k, v := range fields {
		switch k {
		case "first_day", "last_day", "ok_cnt", "day_ok", "chal_at", "zeroed_at",
			"risk_ts", "risk_fz", "risk_hits", "days_bm", "scored_until", "updated_at":
			n, err := strconv.ParseInt(v, 10, 64)
			if err != nil || n < 0 || (k == "days_bm" && n > daysBitmapMask) {
				return false
			}
		case "risk":
			n, err := strconv.ParseFloat(v, 64)
			if err != nil || !IsFinite(n) || n < 0 || n > maxRisk {
				return false
			}
		case "v":
			if v != strconv.Itoa(ProfileVersion) {
				return false
			}
		}
	}
	return true
}

// ActiveDays returns the number of distinct UTC calendar days with clean activity
// within the trailing 14-day window ending at now.
func (p *Profile) ActiveDays(now time.Time) int {
	if p == nil || p.LastDay <= 0 || p.DaysBitmap == 0 {
		return 0
	}
	nowDay := now.UTC().Unix() / 86400
	gap := nowDay - p.LastDay
	if gap >= maxBitmapDays {
		return 0
	}
	bm := p.DaysBitmap & daysBitmapMask
	if gap > 0 {
		bm = (bm << uint(gap)) & daysBitmapMask
	}
	return bits.OnesCount16(bm)
}

// ZeroedWithin reports whether a hard risk reset occurred within d before now.
func (p *Profile) ZeroedWithin(now time.Time, d time.Duration) bool {
	if p == nil || p.ZeroedAt <= 0 || d <= 0 {
		return false
	}
	return p.ZeroedAt >= now.Add(-d).Unix()
}

// DecayedRisk computes the lazily decayed risk score at now using dual half-lives
// starting from max(RiskTS, RiskFreezeUntil), rounded to two decimal places.
func (p *Profile) DecayedRisk(now time.Time, params PolicyParams) float64 {
	if p == nil {
		return 0
	}
	cfg := params.Normalized()
	return round2(decayedRiskRaw(p.Risk, p.RiskTS, p.RiskFreezeUntil, now.UTC().Unix(), cfg))
}

// NextRiskKeys reports whether dedupKey is already recorded in the active risk_keys window
// and returns the updated risk_keys string when dedupKey is newly appended.
func (p *Profile) NextRiskKeys(now time.Time, dedupKey string, maxKeys int, window time.Duration) (next string, repeat bool) {
	if dedupKey == "" {
		return "", false
	}
	if maxKeys <= 0 {
		maxKeys = DefaultMaxRiskKeys
	}
	if window <= 0 {
		window = DefaultRiskKeyWindow
	}
	var stored string
	if p != nil {
		stored = p.RiskKeys
	}
	nowSec := now.UTC().Unix()
	winSec := CeilSeconds(window)
	startRaw, list, _ := strings.Cut(stored, ":")
	start, err := strconv.ParseInt(startRaw, 10, 64)
	if err != nil || start > nowSec || (winSec > 0 && nowSec-start >= winSec) {
		start, list = nowSec, ""
	}
	keys := splitCSV(list)
	if slices.Contains(keys, dedupKey) {
		return stored, true
	}
	keys = append(keys, dedupKey)
	if len(keys) > maxKeys {
		keys = keys[len(keys)-maxKeys:]
	}
	return strconv.FormatInt(start, 10) + ":" + strings.Join(keys, ","), false
}

func setInt64(dst map[string]string, key string, v int64) {
	if v > 0 {
		dst[key] = strconv.FormatInt(v, 10)
	}
}

func setCSV(dst map[string]string, key string, items []string) {
	if len(items) == 0 {
		return
	}
	cleaned := make([]string, 0, len(items))
	for _, s := range items {
		if t := strings.TrimSpace(s); t != "" {
			cleaned = append(cleaned, t)
		}
	}
	if len(cleaned) > 0 {
		dst[key] = strings.Join(cleaned, ",")
	}
}

func splitCSV(raw string) []string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, s := range parts {
		if t := strings.TrimSpace(s); t != "" {
			out = append(out, t)
		}
	}
	return out
}

package ledger

import "strings"

// EvidenceLevel orders normalized detection strength from E0 (benign/weak) to E3 (certain).
type EvidenceLevel int

const (
	LevelE0 EvidenceLevel = iota
	LevelE1
	LevelE2
	LevelE3
)

// String returns the canonical E0..E3 label.
func (l EvidenceLevel) String() string {
	switch l {
	case LevelE0:
		return "E0"
	case LevelE1:
		return "E1"
	case LevelE2:
		return "E2"
	case LevelE3:
		return "E3"
	default:
		return "E0"
	}
}

// ShapeValueDigest pairs a redacted shape key with a keyed value digest (no raw payload).
type ShapeValueDigest struct {
	Shape  string
	Digest string
}

// EvidenceSignal carries domain-agnostic detection evidence into the risk ledger.
type EvidenceSignal struct {
	RequestScore       float64
	RiskScore          float64
	Level              EvidenceLevel
	HardBlock          bool
	AccumulateRisk     bool
	RiskDedupKey       string
	ShapeKeys          []string
	ScopedValueDigests []ShapeValueDigest
	SlowLedger         bool
	SlowDedupMember    string
}

// QuotaSnapshot holds per-entity sliding-window counters read from storage.
type QuotaSnapshot struct {
	ShapeFields     map[string]string
	Shapes24h       int
	ScopedValues10m map[string]map[string]struct{}
	Slow24h         int
	Slow7d          int
	SlowMembers     map[string]bool
}

// QuotaUpdate describes sliding-window quota and slow-ledger writes for one observation.
type QuotaUpdate struct {
	ShapeKeys          []string
	ScopedValueDigests []ShapeValueDigest
	RecordSlow         bool
	SlowDedupMember    string
}

// QuotaUpdateFromSignal constructs a QuotaUpdate from an EvidenceSignal.
func QuotaUpdateFromSignal(sig EvidenceSignal) QuotaUpdate {
	return QuotaUpdate{
		ShapeKeys:          sig.ShapeKeys,
		ScopedValueDigests: sig.ScopedValueDigests,
		RecordSlow:         sig.SlowLedger,
		SlowDedupMember:    sig.SlowDedupMember,
	}
}

// HasWrites reports whether the update records any quota or slow-ledger entry.
func (u QuotaUpdate) HasWrites() bool {
	return len(u.ShapeKeys) > 0 || len(u.ScopedValueDigests) > 0 || u.RecordSlow
}

// CleanQuotaToken trims, replaces commas, and bounds a quota member token to 96 bytes.
func CleanQuotaToken(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	s = strings.ReplaceAll(s, ",", "_")
	if len(s) > 96 {
		s = s[:96]
	}
	return s
}

// SanitizeQuotaCSV cleans and joins quota items as comma-separated tokens.
func SanitizeQuotaCSV(items []string) string {
	if len(items) == 0 {
		return ""
	}
	out := make([]string, 0, len(items))
	for _, s := range items {
		if cleaned := CleanQuotaToken(s); cleaned != "" {
			out = append(out, cleaned)
		}
	}
	return strings.Join(out, ",")
}

// ParseScopedValues10m decodes "shape|digest" hash keys into shape -> digest set.
func ParseScopedValues10m(raw map[string]string) map[string]map[string]struct{} {
	if len(raw) == 0 {
		return nil
	}
	out := make(map[string]map[string]struct{})
	for k := range raw {
		idx := strings.LastIndexByte(k, '|')
		if idx <= 0 || idx >= len(k)-1 {
			continue
		}
		shape := k[:idx]
		digest := k[idx+1:]
		set := out[shape]
		if set == nil {
			set = make(map[string]struct{})
			out[shape] = set
		}
		set[digest] = struct{}{}
	}
	return out
}

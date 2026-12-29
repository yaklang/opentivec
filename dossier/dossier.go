// Package dossier puts everything known about a visitor on one page: which visits
// are certainly theirs, which others may be, and why.
//
// It only arranges evidence that other packages found, so it works with or without
// the engine. It never merges identities: only visits proven by one credential are
// the same visitor, and hints do not add up along a chain.
package dossier

import (
	"cmp"
	"slices"
	"time"

	"github.com/yaklang/opentivec/link"
)

// Level says how far a relation can be trusted.
type Level string

const (
	// Possible means that evidence points at this visitor in particular, such as
	// the same machine by its hardware and address, or a marker brought back.
	Possible Level = "possible"
	// Common means that both share something which others can share as well.
	Common Level = "common"
)

// Visit is one appearance of a visitor.
type Visit struct {
	ID   string // unique
	Time time.Time
	// Credential identifies the signed credential the visitor presented, for
	// example DeviceTokenClaims.TokenID. Empty means the visit proves nothing.
	Credential string
	// Device is the device identity. Recovery by fingerprint gives an earlier
	// device identity to a new credential, which makes them possibly the same.
	Device string
}

// Key is what a Tie refers to: the credential, or the visit when it has none. It
// is empty when the visit has neither.
func (v Visit) Key() string {
	switch {
	case v.Credential != "":
		return "credential:" + v.Credential
	case v.ID != "":
		return "visit:" + v.ID
	}
	return ""
}

// Reason is why two visitors are related.
type Reason struct {
	Level Level
	Kind  string
	// Text explains it. It may quote either visitor's requests.
	Text string
}

// Recovered is the Kind of the relation between credentials of one device identity.
const Recovered = "recovered"

// Tie relates the visitors behind two keys, see Visit.Key.
type Tie struct {
	A, B string
	Reason
}

// Related is another visitor with a direct relation.
type Related struct {
	Level   Level // the highest among Reasons
	Visits  []Visit
	Reasons []Reason
}

// Dossier is what is known about one visitor.
type Dossier struct {
	// Visits are certainly this visitor's, oldest first.
	Visits []Visit
	// Related lists possible relations first, and the latest first among equals.
	Related []Related
}

// Open returns the dossier of the visitor behind key, or an empty one when no
// visit has that key. Ties to unknown keys and visits without a key are ignored.
func Open(key string, visits []Visit, ties []Tie) Dossier {
	byKey := map[string][]Visit{}
	devices := map[string]bool{}
	for _, v := range visits {
		if v.Key() == "" {
			continue
		}
		byKey[v.Key()] = append(byKey[v.Key()], v)
		if v.Key() == key && v.Device != "" {
			devices[v.Device] = true
		}
	}
	var d Dossier
	if len(byKey[key]) == 0 {
		return d
	}
	oldestFirst := func(a, b Visit) int { return a.Time.Compare(b.Time) }
	for _, group := range byKey {
		slices.SortStableFunc(group, oldestFirst)
	}
	d.Visits = byKey[key]

	reasons := map[string][]Reason{}
	add := func(other string, r Reason) {
		if other != key && len(byKey[other]) > 0 && !slices.Contains(reasons[other], r) {
			reasons[other] = append(reasons[other], r)
		}
	}
	for other, group := range byKey {
		if slices.ContainsFunc(group, func(v Visit) bool { return devices[v.Device] }) {
			add(other, Reason{Possible, Recovered, "the same device identity, recovered by its fingerprint"})
		}
	}
	for _, t := range ties {
		switch key {
		case t.A:
			add(t.B, t.Reason)
		case t.B:
			add(t.A, t.Reason)
		}
	}
	for other, rs := range reasons {
		slices.SortStableFunc(rs, func(a, b Reason) int { return cmp.Compare(rank(a.Level), rank(b.Level)) })
		d.Related = append(d.Related, Related{Level: rs[0].Level, Visits: byKey[other], Reasons: rs})
	}
	slices.SortFunc(d.Related, func(a, b Related) int {
		return cmp.Or(
			cmp.Compare(rank(a.Level), rank(b.Level)),
			b.Visits[len(b.Visits)-1].Time.Compare(a.Visits[len(a.Visits)-1].Time),
			cmp.Compare(a.Visits[0].Key(), b.Visits[0].Key()),
		)
	})
	return d
}

func rank(l Level) int {
	if l == Possible {
		return 0
	}
	return 1
}

// Ties turns the result of link.Analyze into ties. The sources given to it have to
// be keys, see Visit.Key.
func Ties(r link.Report) []Tie {
	var out []Tie
	for _, p := range r.Pairs {
		for _, e := range p.Evidence {
			level := Common
			// The marker makes the link likely, the rest only accompanies it.
			if p.Relation == link.Likely && e.Kind == link.Marker {
				level = Possible
			}
			out = append(out, Tie{p.A, p.B, Reason{level, string(e.Kind), e.Text}})
		}
	}
	return out
}

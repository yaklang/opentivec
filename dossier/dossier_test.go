package dossier

import (
	"testing"
	"time"

	"github.com/yaklang/opentivec/link"
)

func at(minutes int) time.Time {
	return time.Date(2026, 12, 30, 6, minutes, 0, 0, time.UTC)
}

func TestOpen(t *testing.T) {
	visits := []Visit{
		{ID: "3", Time: at(3), Credential: "mine", Device: "d1"},
		{ID: "1", Time: at(1), Credential: "mine", Device: "d1"},
		{ID: "2", Time: at(2), Credential: "recovered", Device: "d1"},
		{ID: "4", Time: at(4), Credential: "browser2", Device: "d2"},
		{ID: "curl", Time: at(5)},
		{ID: "stranger", Time: at(6)},
	}
	const mine, browser2, curl = "credential:mine", "credential:browser2", "visit:curl"
	ties := []Tie{
		{browser2, mine, Reason{Common, "fingerprint", "alike"}},
		{mine, browser2, Reason{Possible, "machine", "same machine"}},
		{mine, browser2, Reason{Possible, "machine", "same machine"}},
		{browser2, curl, Reason{Possible, "marker", "marker"}},
		{mine, "gone", Reason{Possible, "marker", "marker"}},
		{mine, mine, Reason{Possible, "marker", "marker"}},
	}
	d := Open(mine, visits, ties)
	if len(d.Visits) != 2 || d.Visits[0].ID != "1" || d.Visits[1].ID != "3" {
		t.Fatalf("visits = %+v", d.Visits)
	}
	// The curl visit is related to browser2 only, and visits without a device are not alike.
	if len(d.Related) != 2 {
		t.Fatalf("related = %+v", d.Related)
	}
	if r := d.Related[0]; r.Visits[0].ID != "4" || r.Level != Possible || len(r.Reasons) != 2 || r.Reasons[0].Kind != "machine" {
		t.Errorf("first = %+v", r)
	}
	if r := d.Related[1]; r.Visits[0].ID != "2" || r.Level != Possible || r.Reasons[0].Kind != Recovered {
		t.Errorf("second = %+v", r)
	}
	if d := Open(curl, visits, ties); len(d.Visits) != 1 || len(d.Related) != 1 {
		t.Errorf("curl = %+v", d)
	}
	if d := Open("unknown", visits, ties); d.Visits != nil || d.Related != nil {
		t.Errorf("unknown = %+v", d)
	}
}

func TestUnprovenVisitsStayApart(t *testing.T) {
	visits := []Visit{{Time: at(1)}, {Time: at(2)}, {ID: "abc", Time: at(3)}, {ID: "x", Time: at(4), Credential: "abc"}}
	if d := Open("", visits, nil); len(d.Visits) != 0 {
		t.Errorf("visits without a key: %+v", d)
	}
	for _, v := range visits[2:] {
		if d := Open(v.Key(), visits, nil); len(d.Visits) != 1 || len(d.Related) != 0 {
			t.Errorf("%s: %+v", v.Key(), d)
		}
	}
}

func TestTies(t *testing.T) {
	const marker = "AKIAKEI4QZ7PLMN2XW9T"
	browser, curl := Visit{ID: "browser", Time: at(1)}, Visit{ID: "curl", Time: at(2)}
	r := link.Analyze([]link.Request{
		{Time: at(1), Source: browser.Key(), URI: "/"}, {Time: at(2), Source: curl.Key(), URI: "/?k=" + marker},
	}, link.Options{Markers: map[string]string{marker: browser.Key()}})
	d := Open(browser.Key(), []Visit{browser, curl}, Ties(r))
	if len(d.Related) != 1 || d.Related[0].Level != Possible || d.Related[0].Reasons[0].Kind != string(link.Marker) {
		t.Errorf("got %+v", d)
	}
}

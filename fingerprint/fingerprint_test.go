package fingerprint

import (
	"fmt"
	"strings"
	"testing"
)

func fullRaw(seed byte, overrides map[string]string) string {
	var parts []string
	for code := range Weights {
		d := fmt.Sprintf("%08x", uint32(seed)*2654435761^uint32(code[0])<<8^uint32(code[1]))
		if v, ok := overrides[code]; ok {
			d = v
		}
		parts = append(parts, code+":"+d)
	}
	return strings.Join(parts, ",")
}

func TestParseAndScopeIsolation(t *testing.T) {
	raw := "gl:01234567,hc:89abcdef,bad:01234567,ft:short,pf:zzzzzzzz"
	a := Parse(raw, "tenant-a")
	b := Parse(raw, "tenant-b")
	if len(a) != 2 {
		t.Fatalf("expected 2 valid features, got %d (%v)", len(a), a)
	}
	if a["gl"] == b["gl"] {
		t.Fatalf("expected different digests across scopes")
	}
}

func TestSameToleratesMonitorAndLanguageDrift(t *testing.T) {
	base := Parse(fullRaw(1, nil), "t:1")
	drifted := Parse(fullRaw(1, map[string]string{
		"sc": "ffffffff", "sa": "ffffffff", "pr": "ffffffff",
		"lg": "ffffffff", "it": "ffffffff", "cv": "ffffffff",
	}), "t:1")
	share, stable, common := Similarity(base, drifted)
	if !Same(base, drifted) {
		t.Fatalf("expected Same=true for monitor+lang drift, got share=%.3f stable=%d common=%d", share, stable, common)
	}
}

func TestSameRejectsDifferentHardware(t *testing.T) {
	base := Parse(fullRaw(1, nil), "t:1")
	otherHW := Parse(fullRaw(1, map[string]string{
		"hc": "ffffffff", "gl": "ffffffff", "gp": "ffffffff", "pf": "ffffffff",
	}), "t:1")
	share, stable, common := Similarity(base, otherHW)
	if Same(base, otherHW) {
		t.Fatalf("expected Same=false for different hardware, got share=%.3f stable=%d common=%d", share, stable, common)
	}
}

func TestChurned(t *testing.T) {
	a := Parse(fullRaw(1, nil), "t:1")
	b := Parse(fullRaw(2, nil), "t:1")
	if !Churned(a, b) {
		t.Fatalf("expected completely different fingerprints to be flagged as churn")
	}
	if Churned(a, a) {
		t.Fatalf("identical fingerprints must not be flagged as churn")
	}
}

func TestProfileWithFeatures(t *testing.T) {
	base := DefaultBrowserProfile()
	ext := base.WithFeatures(map[string]int{
		"x1": 3,
		"x2": 2,
		"x0": 0, // non-positive weight ignored
	})

	raw := fullRaw(1, nil) + ",x1:a1b2c3d4,x2:11223344,x0:deadbeef"
	baseFeats := base.Parse(raw, "scope-1")
	extFeats := ext.Parse(raw, "scope-1")

	if _, ok := baseFeats["x1"]; ok {
		t.Fatal("DefaultBrowserProfile must not be mutated by WithFeatures")
	}
	if extFeats["x1"] == "" || extFeats["x2"] == "" {
		t.Fatalf("expected extra features x1 and x2 to be parsed, got %v", extFeats)
	}
	if _, ok := extFeats["x0"]; ok {
		t.Fatal("expected non-positive weight feature x0 to be ignored")
	}

	drifted := ext.Parse(fullRaw(1, map[string]string{
		"sc": "ffffffff", "sa": "ffffffff", "lg": "ffffffff",
	})+",x1:a1b2c3d4,x2:11223344", "scope-1")
	if !ext.Same(extFeats, drifted) {
		t.Fatal("expected extended profile to match drifted fingerprint with same custom features")
	}
}

func TestCustomNonBrowserProfile(t *testing.T) {
	mobileTLS := &Profile{
		Weights: map[string]int{
			"ja4":  3,
			"os":   3,
			"mod":  3,
			"alpn": 2,
			"appv": 1,
		},
		SameThreshold:   0.80,
		StableWeight:    3,
		MinStableEqual:  2,
		MinCommon:       4,
		ChurnThreshold:  0.50,
		FeatureHexChars: 8,
	}

	rawA := "ja4:11111111,os:22222222,mod:33333333,alpn:44444444,appv:55555555,gl:99999999"
	rawSame := "ja4:11111111,os:22222222,mod:33333333,alpn:44444444,appv:aaaaaaaa"
	rawDiff := "ja4:aaaaaaaa,os:bbbbbbbb,mod:cccccccc,alpn:dddddddd,appv:eeeeeeee"

	a := mobileTLS.Parse(rawA, "tenant-mobile")
	if len(a) != 5 {
		t.Fatalf("expected 5 mobile features (browser gl ignored), got %d (%v)", len(a), a)
	}
	if _, ok := a["gl"]; ok {
		t.Fatal("unexpected browser feature gl in custom profile")
	}

	same := mobileTLS.Parse(rawSame, "tenant-mobile")
	if !mobileTLS.Same(a, same) {
		t.Fatal("expected same mobile device after app version update")
	}
	if mobileTLS.Churned(a, same) {
		t.Fatal("minor app version update must not be flagged as churn")
	}

	diff := mobileTLS.Parse(rawDiff, "tenant-mobile")
	if mobileTLS.Same(a, diff) {
		t.Fatal("expected different mobile device not to match")
	}
	if !mobileTLS.Churned(a, diff) {
		t.Fatal("expected completely different mobile fingerprint to be flagged as churn")
	}
}

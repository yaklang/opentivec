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

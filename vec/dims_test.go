package vec

import (
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"testing"
)

func TestDimensionSpecsIntegrity(t *testing.T) {
	specs := AllDimSpecs()
	if len(specs) != Dim128 {
		t.Fatalf("AllDimSpecs len = %d, want %d", len(specs), Dim128)
	}

	seen := make(map[string]int, Dim128)
	counts := map[Interpretability]int{}
	for i, s := range specs {
		if s.Index != i {
			t.Fatalf("spec[%d].Index = %d, want %d", i, s.Index, i)
		}
		if s.Name == "" {
			t.Fatalf("spec[%d] has empty name", i)
		}
		if prev, dup := seen[s.Name]; dup {
			t.Fatalf("duplicate dimension name %q at %d and %d", s.Name, prev, i)
		}
		seen[s.Name] = i

		wantTier := 1
		if i >= Dim64 {
			wantTier = 2
		}
		if s.Tier != wantTier {
			t.Fatalf("spec[%d] (%s) Tier = %d, want %d", i, s.Name, s.Tier, wantTier)
		}
		switch s.Interp {
		case Whitebox, Greybox, Opaque:
			counts[s.Interp]++
		default:
			t.Fatalf("spec[%d] (%s) invalid Interp %q", i, s.Name, s.Interp)
		}
		if s.Summary == "" {
			t.Fatalf("spec[%d] (%s) has empty Summary", i, s.Name)
		}
	}

	if counts[Whitebox] != 72 || counts[Greybox] != 16 || counts[Opaque] != 40 {
		t.Fatalf("unexpected interpretability counts: %+v (want whitebox=72, greybox=16, opaque=40)", counts)
	}
}

func TestDimensionDocSync(t *testing.T) {
	docPath := filepath.Join("..", "docs", "DIMENSIONS.md")
	data, err := os.ReadFile(docPath)
	if err != nil {
		t.Fatalf("read %s: %v", docPath, err)
	}

	// Matches markdown table rows: | `index` | `name` | `interp` | description |
	rowRe := regexp.MustCompile(`(?m)^\|\s*` + "`" + `(\d+)` + "`" + `\s*\|\s*` + "`" + `([a-z0-9_]+)` + "`" + `\s*\|\s*` + "`" + `(whitebox|greybox|opaque)` + "`" + `\s*\|`)
	matches := rowRe.FindAllStringSubmatch(string(data), -1)

	specs := AllDimSpecs()
	if len(matches) != len(specs) {
		t.Fatalf("DIMENSIONS.md has %d dimension rows, want %d", len(matches), len(specs))
	}

	parsed := make(map[int]struct {
		name   string
		interp Interpretability
	}, len(matches))

	for _, m := range matches {
		idx, err := strconv.Atoi(m[1])
		if err != nil {
			t.Fatalf("invalid index %q: %v", m[1], err)
		}
		if _, dup := parsed[idx]; dup {
			t.Fatalf("duplicate index %d in DIMENSIONS.md", idx)
		}
		parsed[idx] = struct {
			name   string
			interp Interpretability
		}{name: m[2], interp: Interpretability(m[3])}
	}

	for _, s := range specs {
		row, ok := parsed[s.Index]
		if !ok {
			t.Fatalf("dimension %d (%s) missing from DIMENSIONS.md", s.Index, s.Name)
		}
		if row.name != s.Name {
			t.Fatalf("dim %d name mismatch: doc=%q code=%q", s.Index, row.name, s.Name)
		}
		if row.interp != s.Interp {
			t.Fatalf("dim %d (%s) interp mismatch: doc=%q code=%q", s.Index, s.Name, row.interp, s.Interp)
		}
	}
}

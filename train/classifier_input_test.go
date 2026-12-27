package train_test

import (
	"strings"
	"testing"

	"github.com/yaklang/opentivec/train"
	"github.com/yaklang/opentivec/vec"
)

func TestClassifierRecordRequiresObservationOrExactVector(t *testing.T) {
	const label = `{"label":"scanner"`
	vector := func(n int) string {
		return label + `,"vector":[` + strings.Repeat("0,", n-1) + "1]}"
	}
	for _, line := range []string{label + "}", vector(vec.Dim128 - 1), vector(vec.Dim128 + 1)} {
		if _, err := train.ReadClassifierSamples(strings.NewReader(line)); err == nil {
			t.Errorf("invalid training record accepted: %s", line)
		}
	}
	got, err := train.ReadClassifierSamples(strings.NewReader(vector(vec.Dim128)))
	if err != nil || len(got) != 1 || got[0].Vector[vec.Dim128-1] != 1 {
		t.Fatalf("valid vector could not be read: %v %v", got, err)
	}
}

func TestClassifierRecordAcceptsPartialObservation(t *testing.T) {
	for _, obs := range []string{
		`{"http":{"accept_language":"en"}}`,
		`{"http":{"has_cookie":true}}`,
		`{"header_mismatch":true}`,
	} {
		got, err := train.ReadClassifierSamples(strings.NewReader(`{"label":"scanner","observation":` + obs + `}`))
		if err != nil || len(got) != 1 || got[0].Vector == (vec.EVec128{}) {
			t.Errorf("observation %s could not be read: %v %v", obs, got, err)
		}
	}
}

func TestClassifierRecordFixedCadence(t *testing.T) {
	for _, cadence := range []string{"", `,"cadence_cv":0`} {
		line := `{"label":"headless","observation":{"http":{"has_cookie":true}},"signals":["bot_cadence"]` + cadence + `}`
		got, err := train.ReadClassifierSamples(strings.NewReader(line))
		if err != nil || len(got) != 1 || got[0].Vector[vec.DimBehaviorCadenceCVInv] != 1 {
			t.Errorf("fixed cadence not extracted from %s: %v", line, err)
		}
	}
}

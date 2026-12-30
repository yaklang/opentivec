package fingerprint_test

import (
	"fmt"
	"testing"

	"github.com/yaklang/opentivec/fingerprint"
)

func makeEnterprisePC(id int, distinctFonts, distinctAudio, distinctCanvas, distinctGPU bool) fingerprint.Features {
	f := fingerprint.Features{
		// 9 stable (weight 3)
		"gl": "common_gl_000001", "gp": "common_gp_000001", "gx": "common_gx_000001",
		"ft": "common_ft_000001", "hc": "common_hc_000001", "dm": "common_dm_000001",
		"pf": "common_pf_000001", "mp": "common_mp_000001", "mc": "common_mc_000001",
		// 7 medium (weight 2)
		"cv": "common_cv_000001", "au": "common_au_000001", "tz": "common_tz_000001",
		"to": "common_to_000001", "it": "common_it_000001", "vo": "common_vo_000001",
		"sr": "common_sr_000001",
		// 8 light (weight 1)
		"sc": "common_sc_000001", "sa": "common_sa_000001", "cd": "common_cd_000001",
		"pr": "common_pr_000001", "tp": "common_tp_000001", "pt": "common_pt_000001",
		"lg": "common_lg_000001", "sq": "common_sq_000001",
	}
	if distinctFonts {
		f["ft"] = fmt.Sprintf("uniq_ft_%08d", id)
	}
	if distinctAudio {
		f["au"] = fmt.Sprintf("uniq_au_%08d", id)
	}
	if distinctCanvas {
		f["cv"] = fmt.Sprintf("uniq_cv_%08d", id)
	}
	if distinctGPU {
		f["gl"] = fmt.Sprintf("uniq_gl_%08d", id)
	}
	return f
}

func TestProfileMaxStableMismatchRejectsEnterpriseTwins(t *testing.T) {
	// Two corporate PCs with 22/24 identical features (raw share = 43/49 = 0.878 >= 0.82),
	// but 2 hardware/stable features (gl + ft) explicitly contradict.
	pc1 := makeEnterprisePC(1, true, false, false, true)
	pc2 := makeEnterprisePC(2, true, false, false, true)

	// With MaxStableMismatch disabled (< 0), they merge based on weighted share alone.
	disabled := fingerprint.DefaultBrowserProfile()
	disabled.MaxStableMismatch = -1
	if !disabled.Same(pc1, pc2) {
		t.Fatalf("expected profile with negative MaxStableMismatch to disable stable mismatch veto")
	}

	// Zero / omitted MaxStableMismatch defaults to fingerprint.MaxStableMismatch (2).
	for _, tc := range []struct {
		name string
		prof *fingerprint.Profile
	}{
		{"zero_profile", &fingerprint.Profile{}},
		{"custom_threshold_only", &fingerprint.Profile{SameThreshold: 0.82}},
		{"explicit_zero", &fingerprint.Profile{MaxStableMismatch: 0}},
		{"with_features", (&fingerprint.Profile{}).WithFeatures(map[string]int{"x1": 1})},
	} {
		if tc.prof.Same(pc1, pc2) {
			t.Fatalf("%s: expected omitted/zero MaxStableMismatch to default to %d and reject 2 stable mismatches", tc.name, fingerprint.MaxStableMismatch)
		}
		if fingerprint.NewEntropyMatcher(tc.prof).Same(pc1, pc2) {
			t.Fatalf("%s: expected EntropyMatcher to enforce default MaxStableMismatch=%d", tc.name, fingerprint.MaxStableMismatch)
		}
	}

	// DefaultBrowserProfile with MaxStableMismatch=2 rejects the false merge.
	if fingerprint.Same(pc1, pc2) {
		t.Fatalf("expected DefaultBrowserProfile to reject merge when 2 stable features contradict")
	}

	// Single stable feature change (e.g. GPU driver update) on the same PC still matches.
	pc1DriverUpdate := makeEnterprisePC(1, true, false, false, false)
	pc1DriverUpdate["gl"] = "updated_driver_gl"
	if !fingerprint.Same(pc1, pc1DriverUpdate) {
		t.Fatalf("expected single stable feature update on same PC to remain Same")
	}
}

func TestEntropyMatcherSeparatesIdenticalImageFleet(t *testing.T) {
	m := fingerprint.NewEntropyMatcher(nil)
	// Simulate 100 corporate PCs sharing identical OS/CPU/RAM/screen/timezone,
	// differing only in rare per-user traits (fonts + audio + canvas).
	fleet := make([]fingerprint.Features, 100)
	for i := range fleet {
		fleet[i] = makeEnterprisePC(i, true, true, true, false)
		m.Observe(fleet[i])
	}

	// Fixed-weight Profile without IDF merges PC #0 and PC #1 (21/24 identical, weighted 42/49 = 0.857 >= 0.82, only 1 stable mismatch).
	if !fingerprint.Same(fleet[0], fleet[1]) {
		t.Fatalf("expected fixed-weight Profile to falsely merge identical-image PCs differing only in ft+au+cv")
	}

	// IDF-weighted EntropyMatcher down-weights the fleet-common traits and amplifies the rare ft+au+cv conflicts.
	if m.Same(fleet[0], fleet[1]) {
		share, se, sm, c := m.Similarity(fleet[0], fleet[1])
		t.Fatalf("expected EntropyMatcher to separate identical-image PCs, got share=%.3f stableEq=%d stableMis=%d common=%d", share, se, sm, c)
	}

	// Same PC changing only monitor resolution/available area (sc/sa) still matches with high IDF score.
	pc0Docked := makeEnterprisePC(0, true, true, true, false)
	pc0Docked["sc"] = "external_4k_monitor"
	pc0Docked["sa"] = "external_4k_avail"
	if !m.Same(fleet[0], pc0Docked) {
		share, se, sm, c := m.Similarity(fleet[0], pc0Docked)
		t.Fatalf("expected same PC with external monitor to remain Same, got share=%.3f stableEq=%d stableMis=%d common=%d", share, se, sm, c)
	}
}

func TestEntropyMatcherObserveIgnoresMapsWithoutUsableFeatures(t *testing.T) {
	m := fingerprint.NewEntropyMatcher(nil)
	m.Observe(fingerprint.Features{"gl": "a"})
	m.Observe(fingerprint.Features{"gl": "b", "ft": "", "unknown": "x"})
	want := m.IDF("gl", "a")

	for _, f := range []fingerprint.Features{
		nil,
		{"gl": ""},
		{"unknown": "x"},
		{"gl": "", "unknown": "x"},
	} {
		m.Observe(f)
		if got := m.IDF("gl", "a"); got != want {
			t.Fatalf("IDF after observing %v = %v, want %v", f, got, want)
		}
	}

	m.Observe(fingerprint.Features{"ft": "c"})
	if got := m.IDF("gl", "a"); got <= want {
		t.Fatalf("IDF after a usable observation = %v, want more than %v", got, want)
	}
}

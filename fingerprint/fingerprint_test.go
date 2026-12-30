package fingerprint

import (
	"crypto/sha256"
	"fmt"
	"maps"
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

func TestParseRepeatedFeatures(t *testing.T) {
	scope := strings.Repeat("tenant", 31)
	const unique = "gl:89ABCDEF,hc:12345678"
	const repeated = "gl:01234567," + unique + ",gl:invalid!"
	want := Features{}
	for code, digest := range map[string]string{"gl": "89ABCDEF", "hc": "12345678"} {
		sum := sha256.Sum256([]byte(scope + "\x00" + code + "\x00" + digest))
		want[code] = fmt.Sprintf("%x", sum[:8])
	}
	if got := Parse(repeated, scope); !maps.Equal(got, want) {
		t.Fatalf("got %v, want the last valid digest for each code: %v", got, want)
	}

	allocs := func(raw string) float64 {
		return testing.AllocsPerRun(10, func() { Parse(raw, scope) })
	}
	if got, base := allocs(repeated), allocs(unique); got > base {
		t.Errorf("repeated features took %.0f allocations, unique features took %.0f", got, base)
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

func dropFeatures(src Features, codes ...string) Features {
	out := make(Features, len(src))
	for k, v := range src {
		out[k] = v
	}
	for _, c := range codes {
		delete(out, c)
	}
	return out
}

func TestSameBeyondDoubtBoundaries(t *testing.T) {
	base := Parse(fullRaw(1, nil), "t:1")

	if !SameBeyondDoubt(base, base) {
		t.Fatal("identical 26-feature fingerprint must match beyond doubt")
	}
	if SameBeyondDoubt(nil, base) || SameBeyondDoubt(Features{}, Features{}) {
		t.Fatal("empty fingerprints must not match beyond doubt")
	}

	// Monitor/window resize changes 3 weight-1 features (share = 50/53 ~= 0.943 >= 0.90, 9 stable equal, 0 mismatch).
	monitorDrift := Parse(fullRaw(1, map[string]string{
		"sc": "ffffffff", "sa": "ffffffff", "pr": "ffffffff",
	}), "t:1")
	if !SameBeyondDoubt(base, monitorDrift) {
		t.Fatal("window resize / monitor move must still match beyond doubt")
	}

	// Missing 1 stable feature leaves 8/9 stable equal and 25 common -> still passes.
	missingOneStable := dropFeatures(base, "mc")
	if !SameBeyondDoubt(base, missingOneStable) {
		t.Fatal("8 equal stable features and 25 common must match beyond doubt")
	}

	// Missing 2 stable features leaves 7/9 stable equal (< 8) -> rejected.
	missingTwoStable := dropFeatures(base, "mc", "mp")
	if SameBeyondDoubt(base, missingTwoStable) {
		t.Fatal("fewer than 8 stable features equal must be rejected")
	}

	// Single stable mismatch (gl differs: 8 stable equal, 26 common, share=50/53>=0.90, 1 stable mismatch) -> rejected.
	oneStableMismatch := Parse(fullRaw(1, map[string]string{"gl": "ffffffff"}), "t:1")
	if SameBeyondDoubt(base, oneStableMismatch) {
		t.Fatal("any stable feature contradiction must fail SameBeyondDoubt")
	}

	// Exactly 20 common features (drop both optional and 4 weight-1 features) -> passes.
	twentyCommon := dropFeatures(base, "wg", "sv", "sc", "sa", "cd", "pr")
	if !SameBeyondDoubt(base, twentyCommon) {
		t.Fatal("20 common features with 9 equal stable must match beyond doubt")
	}

	// 19 common features (drop both optional and 5 weight-1 features) -> rejected.
	nineteenCommon := dropFeatures(base, "wg", "sv", "sc", "sa", "cd", "pr", "tp")
	if SameBeyondDoubt(base, nineteenCommon) {
		t.Fatal("19 common features (< 20) must be rejected")
	}

	// Weighted share below 0.90 (3 weight-2 features changed -> 47/53 ~= 0.887): Same=true, SameBeyondDoubt=false.
	belowNinety := Parse(fullRaw(1, map[string]string{
		"cv": "ffffffff", "au": "ffffffff", "tz": "ffffffff",
	}), "t:1")
	if !Same(base, belowNinety) {
		t.Fatal("expected Same=true at 47/53 weighted share")
	}
	if SameBeyondDoubt(base, belowNinety) {
		t.Fatal("weighted share below 0.90 must fail SameBeyondDoubt")
	}
}

func TestEmptyDigestsCountAsMissing(t *testing.T) {
	a := Features{"gl": "", "gp": "", "gx": "x", "ft": "same", "cv": "a", "au": ""}
	b := Features{"gl": "", "gp": "x", "gx": "", "ft": "same", "cv": "b", "tz": ""}
	const wantShare = 3.0 / 5

	if share, stable, common := Similarity(a, b); share != wantShare || stable != 1 || common != 2 {
		t.Errorf("Profile.Similarity = %v, %d, %d", share, stable, common)
	}
	if n := DefaultBrowserProfile().StableMismatches(a, b); n != 0 {
		t.Errorf("StableMismatches = %d, want 0", n)
	}
	share, stable, mismatch, common := NewEntropyMatcher(nil).Similarity(a, b)
	if share != wantShare || stable != 1 || mismatch != 0 || common != 2 {
		t.Errorf("EntropyMatcher.Similarity = %v, %d, %d, %d", share, stable, mismatch, common)
	}
}

// Records from before wg and sv only compare the other 24 features. Two agreeing optional features
// allow one more unit of differing weight.
func TestOptionalFeaturesMoveTheMargin(t *testing.T) {
	base := Parse(fullRaw(1, nil), "t:1")
	drift := func(codes ...string) Features {
		changed := map[string]string{}
		for _, code := range codes {
			changed[code] = "ffffffff"
		}
		return Parse(fullRaw(1, changed), "t:1")
	}
	nine := drift("gl", "cv", "au", "sc", "sa")
	if !Same(base, nine) || Same(dropFeatures(base, "wg", "sv"), nine) {
		t.Error("want differing weight 9 accepted out of 53 and rejected out of 49")
	}
	if Same(base, drift("gl", "gp")) {
		t.Error("two contradicting stable features must still be rejected")
	}
}

func TestSameHardware(t *testing.T) {
	base := Parse(fullRaw(1, nil), "t:1")
	override := func(src Features, changes map[string]string) Features {
		out := maps.Clone(src)
		for k, v := range changes {
			out[k] = v
		}
		return out
	}

	// Changing all soft locale/display/storage settings (including Canvas raster shift under DPR/locale change)
	// drops Same below 0.82 but still matches SameHardware when au and all hardware features agree.
	softDrift := override(base, map[string]string{
		"tz": "1111111111111111", "to": "2222222222222222", "it": "3333333333333333",
		"vo": "4444444444444444", "sc": "5555555555555555", "sa": "6666666666666666",
		"pr": "7777777777777777", "lg": "8888888888888888", "sq": "9999999999999999",
		"cv": "aaaaaaaaaaaaaaaa",
	})
	if Same(base, softDrift) {
		t.Fatal("expected broad soft drift to drop below SameThreshold")
	}
	if !SameHardware(base, softDrift) {
		t.Fatal("expected SameHardware=true when hardware and audio match under DPR/locale Canvas shift")
	}

	// Canvas shift under DPR/locale change must still be rejected if au is missing.
	if SameHardware(dropFeatures(base, "au"), dropFeatures(softDrift, "au")) {
		t.Fatal("Canvas contradiction without matching au must reject SameHardware")
	}

	// Firefox-like browser without dm, wg, sv (8 stable features + cv/au) also matches after soft drift.
	ffBase := dropFeatures(base, "dm", "wg", "sv")
	ffDrift := dropFeatures(softDrift, "dm", "wg", "sv")
	if !SameHardware(ffBase, ffDrift) {
		t.Fatal("expected Firefox-like hardware set to match SameHardware")
	}

	// Canvas shift when only language changed (pr unchanged) must be rejected; only pr change allows cv drift.
	langOnlyCVDrift := override(base, map[string]string{"lg": "8888888888888888", "cv": "aaaaaaaaaaaaaaaa"})
	if SameHardware(base, langOnlyCVDrift) {
		t.Fatal("Canvas contradiction with unchanged pr must reject SameHardware even if lg changed")
	}

	// Any single contradiction in hardware, rendering (when pr unchanged), input (tp/pt), vendor, or optional wg/sv must fail.
	for _, code := range []string{"gl", "gp", "gx", "ft", "hc", "dm", "pf", "mp", "mc", "cv", "au", "sr", "wg", "sv", "tp", "pt"} {
		diff := override(base, map[string]string{code: "deadbeefdeadbeef"})
		if SameHardware(base, diff) {
			t.Errorf("contradiction in %q must reject SameHardware", code)
		}
	}

	// SameMachine strictly respects caller's Matcher (never bypassed by SameHardware).
	strict := DefaultBrowserProfile()
	strict.SameThreshold = 0.99
	if SameMachine(base, override(base, map[string]string{"vo": "4444444444444444", "sq": "9999999999999999"}), strict) {
		t.Fatal("SameMachine must respect caller's custom Matcher threshold")
	}

	// Sparse fingerprints (< 7 stable features or missing both cv and au) must fail.
	sparse := dropFeatures(base, "gl", "gp", "gx")
	if SameHardware(sparse, sparse) {
		t.Error("fewer than 7 stable features must reject SameHardware")
	}
	noRender := dropFeatures(base, "cv", "au")
	if SameHardware(noRender, noRender) {
		t.Error("missing both cv and au must reject SameHardware")
	}
}

func TestSameMachineBuild(t *testing.T) {
	override := func(src, changes Features) Features {
		out := make(Features, len(src)+len(changes))
		for k, v := range src {
			out[k] = v
		}
		for k, v := range changes {
			out[k] = v
		}
		return out
	}
	chrome := Features{
		"gl": "gl1", "gp": "gp1", "gx": "gx1", "ft": "ft1", "hc": "hc24", "dm": "dm32",
		"pf": "win32", "mp": "mp1", "mc": "mc1", "cv": "cv1", "au": "au1", "tz": "tz1",
		"to": "to1", "it": "it1", "vo": "vo_google", "sr": "blink", "wg": "wg1", "sv": "sv1",
		"sc": "2560x1440", "sa": "2560x1392", "cd": "24", "pr": "1.5", "tp": "10", "pt": "101",
		"lg": "en_zh", "sq": "33",
	}
	// Real-world embedded Chromium shell (e.g. WeChat XWeb Chr144 vs Chrome 159):
	// dm cap 8 vs 32, V8 Math.expm1 1-ULP shift on mp (2 stable mismatches -> Same=false even with wg),
	// plus different audio stack, cloud voices, Intl/languages, and storage quota.
	wechat := dropFeatures(override(chrome, map[string]string{
		"dm": "dm8", "mp": "mp_v8_144", "au": "au_wechat", "vo": "vo_ms", "it": "it_zh", "lg": "zh", "sq": "40",
	}), "sv")
	if Same(chrome, wechat) {
		t.Fatal("precondition: Chrome 159 vs WeChat Chr144 (dm+mp mismatch) should fail Same")
	}
	if !SameMachineBuild(chrome, wechat) {
		t.Fatal("expected SameMachineBuild=true for same-PC Chrome 159 and WeChat Chr144")
	}

	// Another PC on the same NAT with the same screen/OS/tz but different GPU, CPU, fonts, or OS version (sv) must be rejected.
	for _, diff := range []map[string]string{
		{"gl": "gl_other"},
		{"hc": "hc8"},
		{"ft": "ft_other"},
		{"gx": "gx_other"},
		{"sr": "gecko"},
		{"tp": "0"},
		{"pt": "100"},
		{"wg": "wg_other"},
		{"sv": "win10_other"},
		{"tz": "tz_other"},
		{"pf": "mac"},
	} {
		if SameMachineBuild(chrome, override(wechat, diff)) {
			t.Errorf("SameMachineBuild must reject contradiction %v", diff)
		}
	}

	// Dual-monitor / cross-scale shell match (real laptop case: WeChat on built-in 1707x1067 @ 1.5x
	// vs Chrome on external 2560x1440 @ 1.0x, with matching 6 hardware features + Canvas).
	chromeExt := override(chrome, map[string]string{
		"sc": "2560x1440", "sa": "2560x1392", "pr": "1", "dm": "dm16",
	})
	wechatLaptop := override(wechat, map[string]string{
		"sc": "1707x1067", "sa": "1707x1019", "pr": "1.5",
	})
	if Same(chromeExt, wechatLaptop) || SameHardware(chromeExt, wechatLaptop) {
		t.Fatal("precondition: dual-screen Chrome vs WeChat should miss Same and SameHardware")
	}
	if !SameMachineBuild(chromeExt, wechatLaptop) || !SameMachineBuild(wechatLaptop, chromeExt) {
		t.Fatal("expected symmetric SameMachineBuild=true for dual-screen Chrome and WeChat with matching hardware + Canvas")
	}

	// Cross-screen SameMachineBuild must enforce stricter checks:
	// - gp or mc contradiction rejected,
	// - fewer than 6 equal hardware features rejected,
	// - cv contradiction without matching au (or without pr change) rejected,
	// - missing cv without matching au rejected.
	if SameMachineBuild(chromeExt, override(wechatLaptop, map[string]string{"gp": "gp_other"})) {
		t.Error("cross-screen SameMachineBuild must reject gp contradiction")
	}
	if SameMachineBuild(chromeExt, override(wechatLaptop, map[string]string{"mc": "mc_other"})) {
		t.Error("cross-screen SameMachineBuild must reject mc contradiction")
	}
	if SameMachineBuild(chromeExt, dropFeatures(wechatLaptop, "gp")) {
		t.Error("cross-screen SameMachineBuild must require at least 6 equal hardware features")
	}
	if SameMachineBuild(chromeExt, override(wechatLaptop, map[string]string{"cv": "cv_other"})) {
		t.Error("cross-screen SameMachineBuild must reject cv contradiction when au also differs")
	}
	if SameMachineBuild(chromeExt, dropFeatures(wechatLaptop, "cv")) {
		t.Error("cross-screen SameMachineBuild must reject missing cv when au differs")
	}
	// If pr changed AND au explicitly matches, cv shift is tolerated (consistent with SameHardware).
	if !SameMachineBuild(chromeExt, override(wechatLaptop, map[string]string{"cv": "cv_dpr", "au": "au1"})) {
		t.Error("cross-screen SameMachineBuild should tolerate cv shift when pr changed and au matches")
	}
	// Missing sc or pr must be rejected in cross-screen SameMachineBuild too.
	if SameMachineBuild(chromeExt, dropFeatures(wechatLaptop, "sc")) {
		t.Error("cross-screen SameMachineBuild must reject missing sc")
	}
	if SameMachineBuild(chromeExt, dropFeatures(wechatLaptop, "pr")) {
		t.Error("cross-screen SameMachineBuild must reject missing pr")
	}
	// If pr did NOT change (only sc changed), cv contradiction must be rejected even when au matches.
	if SameMachineBuild(chromeExt, override(wechatLaptop, map[string]string{"pr": "1", "cv": "cv_other", "au": "au1"})) {
		t.Error("cross-screen SameMachineBuild must reject cv contradiction when pr did not change")
	}

	// Missing all engine/driver agreement (cv/au/gp/mc all differ) must be rejected.
	noDriverAgree := override(wechat, map[string]string{"cv": "cv_x", "au": "au_x", "gp": "gp_x", "mc": "mc_x"})
	if SameMachineBuild(chrome, noDriverAgree) {
		t.Fatal("SameMachineBuild must require at least one equal driver/engine feature")
	}
}

func TestDigestDeterministicAndDistinct(t *testing.T) {
	if Digest(nil) != "" || Digest(Features{}) != "" || Digest(Features{"gl": ""}) != "" {
		t.Fatal("empty features should produce empty digest")
	}
	a := Features{"gl": "11111111", "gp": "22222222"}
	b := Features{"gp": "22222222", "gl": "11111111", "empty": ""}
	c := Features{"gl": "11111111", "gp": "33333333"}
	da, db, dc := Digest(a), Digest(b), Digest(c)
	if len(da) != 16 || da != db {
		t.Fatalf("Digest determinism failed: da=%q db=%q", da, db)
	}
	if da == dc {
		t.Fatalf("Digest collision for distinct features: %q", da)
	}
}

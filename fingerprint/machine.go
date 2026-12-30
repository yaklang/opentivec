package fingerprint

// machineCodes are features that every browser on a machine reads alike: platform, time zone, screen
// size and pixel ratio. Two others look alike but are not. The available screen area ("sa") follows the
// Dock, which can change its size when the second browser opens. Firefox may round the number of touch
// points ("tp") to 0, 1 or 5 and derive the available area from the screen size to hide the real values.
var machineCodes = [...]string{"pf", "tz", "sc", "pr"}

// Hardware-core feature groups for SameHardware: unaffected by timezone, locale, display resolution,
// scale, or private-mode storage quota changes within the same browser engine.
var (
	hardwareStableCodes   = [...]string{"gl", "gp", "gx", "ft", "hc", "dm", "pf", "mp", "mc"}
	hardwareOptionalCodes = [...]string{"wg", "sv", "tp", "pt"}
)

const minHardwareStableEqual = 7

// SameHardware reports whether a and b come from the same browser engine on matching hardware and
// audio/rendering stacks, even when soft settings (time zone, language, screen size, scale, storage
// quota) changed. It requires:
//   - equal browser vendor ("sr") and platform ("pf"),
//   - at least 7 equal stable hardware features with zero contradictions,
//   - zero contradictions on optional hardware/system/input features ("wg", "sv", "tp", "pt") and
//     audio stack ("au"),
//   - at least one equal rendering feature ("cv" or "au"), tolerating a "cv" change only when pixel
//     ratio ("pr") changed (which alters 2D Canvas anti-aliasing) and "au" explicitly agrees.
//
// Two mobile devices with the same chip/OS/audio/rendering digests but different physical screen
// sizes cannot be distinguished from hashed features alone, so use this only as a hint alongside
// a verified network exit or at "common" confidence.
func SameHardware(a, b Features) bool {
	if a["sr"] == "" || a["sr"] != b["sr"] || a["pf"] == "" || a["pf"] != b["pf"] {
		return false
	}
	stableEqual := 0
	for _, code := range hardwareStableCodes {
		va, vb := a[code], b[code]
		if va == "" || vb == "" {
			continue
		}
		if va != vb {
			return false
		}
		stableEqual++
	}
	if stableEqual < minHardwareStableEqual {
		return false
	}
	for _, code := range hardwareOptionalCodes {
		va, vb := a[code], b[code]
		if va != "" && vb != "" && va != vb {
			return false
		}
	}
	auA, auB := a["au"], b["au"]
	if auA != "" && auB != "" && auA != auB {
		return false
	}
	auEqual := auA != "" && auA == auB

	cvA, cvB := a["cv"], b["cv"]
	cvEqual := cvA != "" && cvA == cvB
	if cvA != "" && cvB != "" && !cvEqual {
		// Changing display scale (DPR) changes 2D Canvas anti-aliasing in Chromium; allow cv to
		// drift in that case only when the audio stack still explicitly matches.
		scaleChanged := a["pr"] != "" && b["pr"] != "" && a["pr"] != b["pr"]
		if !scaleChanged || !auEqual {
			return false
		}
	}
	return cvEqual || auEqual
}

// SameMachineBuild reports whether a and b come from two different builds or browser shells of the
// same engine family (same "sr", for example desktop Chrome and an embedded Chromium shell such as
// WeChat or Edge) on the same computer. Both share platform, time zone and core OS/hardware
// fingerprints, while browser-build features such as deviceMemory caps ("dm": 8 vs 32 across
// Chromium releases), JS math library precision ("mp": e.g. 1-ULP V8 expm1 change across Chromium
// versions), audio stack ("au"), cloud speech voices ("vo"), Intl/languages ("it", "lg"), and
// storage quota ("sq") can differ enough to fall below SameThreshold or hit MaxStableMismatch.
//
// It requires:
//   - equal non-empty platform ("pf"), time zone ("tz"), browser vendor ("sr") and GPU ("gl"),
//   - zero contradictions on core OS/hardware/display features ("gx", "ft", "hc", "wg",
//     "sv", "to", "cd", "tp", "pt").
//
// When both browsers share the same screen ("sc") and pixel ratio ("pr"), it requires at least
// 5 equal hardware features among {"gl", "gx", "ft", "hc", "mp", "gp", "mc"} and at least 1 equal
// engine/driver feature among {"cv", "au", "gp", "mc"}.
//
// When they are on different monitors or scales (e.g. a laptop built-in screen and an external
// monitor), it tightens the check: zero contradictions on "gp" and "mc" as well, at least 6 equal
// hardware features among those 7, and an explicit rendering anchor ("cv" equal, or "au" equal when
// "cv" is missing or shifted alongside a "pr" change).
func SameMachineBuild(a, b Features) bool {
	if a["pf"] == "" || a["pf"] != b["pf"] || a["tz"] == "" || a["tz"] != b["tz"] {
		return false
	}
	if a["sr"] == "" || a["sr"] != b["sr"] || a["gl"] == "" || a["gl"] != b["gl"] {
		return false
	}
	for _, code := range [...]string{"gx", "ft", "hc", "wg", "sv", "to", "cd", "tp", "pt"} {
		if va, vb := a[code], b[code]; va != "" && vb != "" && va != vb {
			return false
		}
	}
	hwEqual := 0
	for _, code := range [...]string{"gl", "gx", "ft", "hc", "mp", "gp", "mc"} {
		if va := a[code]; va != "" && va == b[code] {
			hwEqual++
		}
	}
	sameScreen := a["sc"] != "" && a["sc"] == b["sc"] && a["pr"] != "" && a["pr"] == b["pr"]
	if sameScreen {
		if hwEqual < 5 {
			return false
		}
		for _, code := range [...]string{"cv", "au", "gp", "mc"} {
			if va := a[code]; va != "" && va == b[code] {
				return true
			}
		}
		return false
	}
	// Cross-monitor / cross-scale shell match: both sides must still report screen and scale,
	// with tighter hardware agreement and an explicit rendering anchor.
	if a["sc"] == "" || b["sc"] == "" || a["pr"] == "" || b["pr"] == "" {
		return false
	}
	for _, code := range [...]string{"gp", "mc"} {
		if va, vb := a[code], b[code]; va != "" && vb != "" && va != vb {
			return false
		}
	}
	if hwEqual < 6 {
		return false
	}
	cvA, cvB := a["cv"], b["cv"]
	cvEqual := cvA != "" && cvA == cvB
	auEqual := a["au"] != "" && a["au"] == b["au"]
	if cvA != "" && cvB != "" && !cvEqual {
		scaleChanged := a["pr"] != "" && b["pr"] != "" && a["pr"] != b["pr"]
		return scaleChanged && auEqual
	}
	return cvEqual || auEqual
}

// SameMachine reports whether a and b may come from different browsers on one machine. Browsers with
// different engines share few features, so Same rejects them. SameMachine instead requires every
// feature that does not depend on the browser to agree, and m.Same as well when both have the same
// "sr" (browser vendor and engine build). Many machines agree on these features: use it only for
// visitors that something else, such as their verified UDP exit, already connects.
func SameMachine(a, b Features, m Matcher) bool {
	for _, code := range machineCodes {
		if a[code] == "" || a[code] != b[code] {
			return false
		}
	}
	if a["sr"] == "" || b["sr"] == "" {
		return false
	}
	return a["sr"] != b["sr"] || m.Same(a, b)
}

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
	hardwareOptionalCodes = [...]string{"wg", "sv"}
)

const minHardwareStableEqual = 7

// SameHardware reports whether a and b come from the same browser engine on matching hardware and
// audio/rendering stacks, even when soft settings (time zone, language, screen size, scale, storage
// quota) changed. It requires:
//   - equal browser vendor ("sr") and platform ("pf"),
//   - at least 7 equal stable hardware features with zero contradictions,
//   - zero contradictions on optional hardware/system features ("wg", "sv") and audio stack ("au"),
//   - at least one equal rendering feature ("cv" or "au"), tolerating a "cv" change only when pixel
//     ratio ("pr") or language ("lg") changed (which alters 2D Canvas text rasterization) and "au"
//     explicitly agrees.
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
		// Changing display scale or locale changes 2D Canvas anti-aliasing in Chromium; allow cv to
		// drift in that case only when the audio stack still explicitly matches.
		rasterChanged := (a["pr"] != "" && b["pr"] != "" && a["pr"] != b["pr"]) ||
			(a["lg"] != "" && b["lg"] != "" && a["lg"] != b["lg"])
		if !rasterChanged || !auEqual {
			return false
		}
	}
	return cvEqual || auEqual
}

func sameMachineEnv(a, b Features) bool {
	for _, code := range machineCodes {
		if a[code] == "" || a[code] != b[code] {
			return false
		}
	}
	return true
}

// SameMachine reports whether a and b may come from browsers on one machine.
//
// Different browser engines ("sr" differs) share few fingerprint features, so they must agree on all
// machine-wide environment traits (platform, time zone, screen size and pixel ratio). The same
// browser engine ("sr" equal) matches either when its core hardware and rendering stack agrees
// strictly (SameHardware, tolerating time zone, language, or monitor/window changes), or when the
// environment traits agree and m.Same accepts both. Many machines can agree on these features: use
// it only for visitors that something else, such as their verified UDP exit, already connects.
func SameMachine(a, b Features, m Matcher) bool {
	if a["sr"] == "" || b["sr"] == "" || a["pf"] == "" || a["pf"] != b["pf"] {
		return false
	}
	if a["sr"] == b["sr"] {
		if SameHardware(a, b) {
			return true
		}
		return sameMachineEnv(a, b) && m.Same(a, b)
	}
	return sameMachineEnv(a, b)
}

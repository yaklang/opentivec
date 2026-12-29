package fingerprint

// machineCodes are features that every browser on a machine reads alike: platform, time zone, screen
// size, pixel ratio and touch points. The available screen area ("sa") is not one of them: it follows
// the Dock or taskbar, which can change its size when the second browser opens.
var machineCodes = [...]string{"pf", "tz", "sc", "pr", "tp"}

// SameMachine reports whether a and b may come from different browsers on one machine. Browsers with
// different engines share few features, so Same rejects them. SameMachine instead requires every
// feature that does not depend on the browser to agree, and Same as well when both have the same
// "sr" (browser vendor and engine build). Many machines agree on these features: use it only for visitors that something
// else, such as their network address, already connects.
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

package vec

import (
	"math"
	"net/http"
	"strings"
	"time"

	"github.com/yaklang/opentivec/fingerprint"
)

const (
	seedHeaderOrder   uint64 = 0x517cc1b727220a95
	seedTransportL7   uint64 = 0x2545f4914f6cdd1d
	seedBrowserSketch uint64 = 0x9e3779b97f4a7c15
)

// Input bundles optional server-side (Tier 1) and browser/identity/graph (Tier 2) signals
// for extracting EVec64 or EVec128 visitor entity vectors.
type Input struct {
	Request               *http.Request
	HeaderOrder           []string
	JA4                   string
	TCP                   *TCPMeta
	Features              fingerprint.Features
	Signals               []string
	ChurnCount            int
	CadenceCV             float64
	DeviceAge             time.Duration
	HasDeviceCookie       bool
	RestoredFromLocalCopy bool
	HasVerifiedSubject    bool
	SharedNetwork         bool
	BusyEgress            bool
	TwinSplit             bool
	LinkedAccounts        int
	LinkedIPs             int
	PriorBans             int
	Flagged               bool
	BrowserTimezone       string
	BrowserLang           string
}

// Extract64 extracts the Tier-1 (server-side, zero-JS) 64-dimensional entity vector.
func Extract64(in Input) EVec64 {
	var v EVec64

	var ua string
	if in.Request != nil {
		ua = strings.TrimSpace(in.Request.Header.Get("User-Agent"))
	}

	// --- Group 1A [0..15]: UA & client family ---
	if ua != "" {
		v[DimHasUA] = 1
		fillUAFeatures(&v, ua)
	}

	// --- Group 1B [16..27]: HTTP/JA4H/Locale ---
	if in.Request != nil {
		fillHTTPFeatures(&v, in.Request)
	}

	// --- Group 1C [28..39]: Passive TCP/JA4T & TLS/JA4 & cross-layer ---
	var tcpGuess string
	if in.TCP != nil && in.TCP.hasData() {
		v[DimHasTCPCtx] = 1
		win, linux, macOS, ttlDist, guess := InferTCPOS(*in.TCP)
		v[DimTCPOSWindows] = win
		v[DimTCPOSLinux] = linux
		v[DimTCPOSMacOSiOS] = macOS
		v[DimTCPTTLDistance] = ttlDist
		tcpGuess = guess
	}

	ja4 := strings.TrimSpace(in.JA4)
	if ja4 != "" {
		v[DimHasTLSCtx] = 1
		fillJA4Features(&v, ja4)
	}

	if hasSignal(in.Signals, "header_mismatch") || checkHTTPHeaderMismatch(in.Request, ua) {
		v[DimCrossLayerHeaderMismatch] = 1
	}
	if hasSignal(in.Signals, "tls_mismatch") ||
		checkTLSMismatch(ua, ja4) ||
		checkTCPOSMismatch(&v, tcpGuess) {
		v[DimCrossLayerTLSTCPMismatch] = 1
	}

	// --- Group 1D [40..47]: HTTP header-order Walsh-Hadamard spectrum ---
	fillHTTPOrderWH(&v, in.Request, in.HeaderOrder)

	// --- Group 1E [48..63]: L4/TLS/L7 SplitMix64 signed feature hash sketch ---
	fillTransportL7Sketch(&v, in, ua, ja4)

	return v
}

// Extract128 extracts the full 128-dimensional Matryoshka entity vector.
// Prefix identity is strictly guaranteed: Extract128(in).To64() == Extract64(in) bit-for-bit.
// When no Tier-2 context is present, indices 64..127 remain all-zero.
func Extract128(in Input) EVec128 {
	v64 := Extract64(in)
	out := v64.Upgrade128()

	if !hasTier2Context(in) {
		return out
	}

	// --- Group 2A [64..79]: Browser & identity context ---
	hasBrowser := len(in.Features) > 0 || in.BrowserTimezone != "" || in.BrowserLang != ""
	if hasBrowser {
		out[DimHasBrowserCtx] = 1
		fillBrowserCoverage(&out, in.Features)
	}

	lang := in.BrowserLang
	if lang == "" && in.Request != nil {
		lang = in.Request.Header.Get("Accept-Language")
	}
	if in.BrowserTimezone != "" && lang != "" && isLocaleTZMismatch(lang, in.BrowserTimezone) {
		out[DimFPLocaleTZMismatch] = 1
	}

	if in.HasDeviceCookie {
		out[DimHasDeviceCookie] = 1
	}
	if in.DeviceAge > 0 {
		ageHours := in.DeviceAge.Hours()
		out[DimDeviceAgeNorm] = clamp01(float32(math.Log1p(ageHours) / math.Log1p(24*30)))
	}
	if in.RestoredFromLocalCopy {
		out[DimHasLocalCopyRestore] = 1
	}
	if in.HasVerifiedSubject {
		out[DimHasVerifiedSubject] = 1
	}
	if in.SharedNetwork {
		out[DimIsSharedNetwork] = 1
	}
	if in.BusyEgress {
		out[DimIsBusyEgress] = 1
	}
	if in.TwinSplit {
		out[DimIsTwinSplit] = 1
	}

	// --- Group 2B [80..95]: Deep Anti-FP & behavior/graph risk primitives ---
	for _, sig := range in.Signals {
		switch sig {
		case "canvas_noise":
			out[DimAntiFPCanvasNoise] = 1
		case "env_mismatch":
			out[DimAntiFPEnvMismatch] = 1
		case "worker_mismatch":
			out[DimAntiFPWorkerMismatch] = 1
		case "proto_tamper":
			out[DimAntiFPProtoTamper] = 1
		case "fingerprint_churn":
			out[DimAntiFPFingerprintChurn] = 1
		case "webdriver":
			out[DimAntiFPWebDriver] = 1
		case "chrome_inconsistent":
			out[DimAntiFPChromeInconsistent] = 1
		case "gpu_os_mismatch":
			out[DimAntiFPGPUOSMismatch] = 1
		case "bot_cadence":
			out[DimBehaviorBotCadence] = 1
		}
	}
	if in.ChurnCount > 0 {
		churnNorm := clamp01(float32(in.ChurnCount) / 3.0)
		if churnNorm > out[DimAntiFPFingerprintChurn] {
			out[DimAntiFPFingerprintChurn] = churnNorm
		}
	}
	if in.CadenceCV > 0 {
		out[DimBehaviorCadenceCVInv] = clamp01(float32(1.0 / (1.0 + in.CadenceCV*4.0)))
	}
	if in.LinkedAccounts > 0 {
		out[DimGraphLinkedAccountsNorm] = clamp01(float32(in.LinkedAccounts) / 5.0)
	}
	if in.LinkedIPs > 0 {
		out[DimGraphLinkedIPsNorm] = clamp01(float32(in.LinkedIPs) / 10.0)
	}
	if in.PriorBans > 0 {
		out[DimHistoryPriorBansNorm] = clamp01(float32(in.PriorBans) / 3.0)
	}
	if in.Flagged {
		out[DimHistoryIsFlagged] = 1
	}
	if in.BusyEgress && !in.HasDeviceCookie && in.DeviceAge == 0 {
		out[DimNewIDOnBusyEgress] = 1
	}

	// Composite anti-FP severity over dims 80..87 (saturates cleanly at 3+ triggered signals).
	antiSum := out[DimAntiFPCanvasNoise] +
		out[DimAntiFPEnvMismatch] +
		out[DimAntiFPWorkerMismatch] +
		out[DimAntiFPProtoTamper] +
		out[DimAntiFPFingerprintChurn] +
		out[DimAntiFPWebDriver] +
		out[DimAntiFPChromeInconsistent] +
		out[DimAntiFPGPUOSMismatch]
	out[DimAntiFPCompositeSeverity] = clamp01(antiSum / 3.0)

	// --- Group 2C [96..103] & Group 2D [104..127] ---
	if len(in.Features) > 0 {
		fillFPPatternWH(&out, in.Features)
		fillBrowserFPSketch(&out, in.Features)
	}

	return out
}

func hasTier2Context(in Input) bool {
	return len(in.Features) > 0 ||
		len(in.Signals) > 0 ||
		in.ChurnCount > 0 ||
		in.CadenceCV > 0 ||
		in.DeviceAge > 0 ||
		in.HasDeviceCookie ||
		in.RestoredFromLocalCopy ||
		in.HasVerifiedSubject ||
		in.SharedNetwork ||
		in.BusyEgress ||
		in.TwinSplit ||
		in.LinkedAccounts > 0 ||
		in.LinkedIPs > 0 ||
		in.PriorBans > 0 ||
		in.Flagged ||
		in.BrowserTimezone != "" ||
		in.BrowserLang != ""
}

func fillUAFeatures(v *EVec64, ua string) {
	isScanner := isScannerUA(ua)
	isHeadless := isHeadlessUA(ua)
	isGoodBot := !isScanner && !isHeadless && isGoodBotUA(ua)
	isScript := !isScanner && !isGoodBot && !isHeadless && isScriptLibUA(ua)

	if isScanner {
		v[DimUAIsScanner] = 1
	}
	if isGoodBot {
		v[DimUAIsGoodBot] = 1
	}
	if isHeadless {
		v[DimUAIsHeadless] = 1
	}
	if isScript {
		v[DimUAIsScriptLib] = 1
	} else if !isScanner && !isGoodBot && !isHeadless && isBareNonBrowserUA(ua) {
		// Bare "name/version" UAs without Mozilla/Opera, browser engine, or mobile/desktop OS
		// tokens are programmatic HTTP clients rather than human browsers.
		v[DimUAIsScriptLib] = 0.65
	}

	isEdge := isEdgeUA(ua)
	isFirefox := isFirefoxUA(ua)
	isChrome := !isEdge && !isHeadless && isChromeUA(ua)
	isSafari := !isEdge && !isFirefox && !isChrome && !isHeadless && isSafariUA(ua)
	isWebView := isWebViewUA(ua)

	if isChrome {
		v[DimUABrowserChrome] = 1
	}
	if isFirefox {
		v[DimUABrowserFirefox] = 1
	}
	if isSafari {
		v[DimUABrowserSafari] = 1
	}
	if isEdge {
		v[DimUABrowserEdge] = 1
	}
	if isWebView {
		v[DimUABrowserWebView] = 1
	}

	isAndroid := containsFoldASCII(ua, "android")
	isIOS := containsFoldASCII(ua, "iphone") || containsFoldASCII(ua, "ipad") || containsFoldASCII(ua, "ipod")
	isWindows := containsFoldASCII(ua, "windows")
	isMacOS := !isIOS && (containsFoldASCII(ua, "macintosh") || containsFoldASCII(ua, "mac os x"))
	isLinux := !isAndroid && containsFoldASCII(ua, "linux")

	if isWindows {
		v[DimUAOSWindows] = 1
	}
	if isMacOS {
		v[DimUAOSMacOS] = 1
	}
	if isLinux {
		v[DimUAOSLinux] = 1
	}
	if isAndroid {
		v[DimUAOSAndroid] = 1
	}
	if isIOS {
		v[DimUAOSiOS] = 1
	}
	if isAndroid || isIOS || isWebView || containsFoldASCII(ua, "mobile") {
		v[DimUAIsMobile] = 1
	}
}

func fillHTTPFeatures(v *EVec64, r *http.Request) {
	switch {
	case r.ProtoMajor >= 3:
		v[DimHTTPProtoVersion] = 1.0
	case r.ProtoMajor == 2:
		v[DimHTTPProtoVersion] = 0.85
	case r.ProtoMajor == 1 && r.ProtoMinor == 0:
		v[DimHTTPProtoVersion] = 0.25
	default:
		v[DimHTTPProtoVersion] = 0.5
	}

	v[DimHeaderCountNorm] = clamp01(float32(len(r.Header)) / 20.0)

	al := r.Header.Get("Accept-Language")
	if al != "" {
		v[DimHasAcceptLang] = 1
		count := 1
		for i := 0; i < len(al); i++ {
			if al[i] == ',' {
				count++
			}
		}
		v[DimAcceptLangCount] = clamp01(float32(count) / 5.0)
		if containsFoldASCII(al, ";q=") || containsFoldASCII(al, "; q=") {
			v[DimAcceptLangQQuality] = 1
		}
	}

	ae := r.Header.Get("Accept-Encoding")
	if hasEncodingToken(ae, "br") {
		v[DimHasAcceptEncodingBr] = 1
	}

	hasSecFetch := r.Header.Get("Sec-Fetch-Site") != "" ||
		r.Header.Get("Sec-Fetch-Mode") != "" ||
		r.Header.Get("Sec-Fetch-Dest") != "" ||
		r.Header.Get("Sec-Fetch-User") != ""
	if hasSecFetch {
		v[DimHasSecFetch] = 1
	}

	hasSecCHUA := r.Header.Get("Sec-Ch-Ua") != ""
	if hasSecCHUA {
		v[DimHasSecCHUA] = 1
	}
	if r.Header.Get("Cookie") != "" {
		v[DimHasCookie] = 1
	}
	if r.Header.Get("Referer") != "" {
		v[DimHasReferer] = 1
	}
	if r.Header.Get("Origin") != "" {
		v[DimHasOrigin] = 1
	}

	// Browser header completeness score in [0, 1].
	var comp float32
	if v[DimHasUA] > 0 {
		comp += 0.15
	}
	if r.Header.Get("Accept") != "" {
		comp += 0.15
	}
	if al != "" {
		comp += 0.20
	}
	if ae != "" {
		comp += 0.15
	}
	if hasSecFetch {
		comp += 0.20
	}
	if hasSecCHUA || v[DimHasAcceptEncodingBr] > 0 || r.Header.Get("Upgrade-Insecure-Requests") != "" {
		comp += 0.15
	}
	v[DimHeaderBrowserCompleteness] = clamp01(comp)
}

func fillJA4Features(v *EVec64, ja4 string) {
	if len(ja4) >= 3 {
		switch {
		case equalFoldASCII(ja4[:3], "t13") || equalFoldASCII(ja4[:3], "q13"):
			v[DimTLSVersionScore] = 1.0
		case equalFoldASCII(ja4[:3], "t12"):
			v[DimTLSVersionScore] = 0.7
		case equalFoldASCII(ja4[:3], "t11"):
			v[DimTLSVersionScore] = 0.3
		case equalFoldASCII(ja4[:3], "t10") || equalFoldASCII(ja4[:3], "s30"):
			v[DimTLSVersionScore] = 0.1
		}
	}

	ja4a := ja4
	if idx := strings.IndexByte(ja4a, '_'); idx >= 0 {
		ja4a = ja4a[:idx]
	}
	if len(ja4a) >= 10 {
		ciphers := parsePositiveInt(ja4a[4:6])
		exts := parsePositiveInt(ja4a[6:8])
		v[DimTLSCipherCountNorm] = clamp01(float32(ciphers) / 20.0)
		v[DimTLSExtCountNorm] = clamp01(float32(exts) / 20.0)

		alpn := ja4a[8:10]
		switch {
		case equalFoldASCII(alpn, "h2") || equalFoldASCII(alpn, "h3"):
			v[DimTLSALPNH2H3] = 1.0
		case equalFoldASCII(alpn, "h1"):
			v[DimTLSALPNH2H3] = 0.5
		}
	}
}

func fillHTTPOrderWH(v *EVec64, r *http.Request, order []string) {
	var bins [8]float32
	if len(order) > 0 {
		denom := float32(len(order))
		for i, name := range order {
			h := SplitMix64(hashStringLowerMix(14695981039346656037^seedHeaderOrder, name))
			weight := 1.0 - float32(i)/denom
			bins[h&7] += weight
		}
	} else if r != nil && len(r.Header) > 0 {
		for name := range r.Header {
			h := SplitMix64(hashStringLowerMix(14695981039346656037^seedHeaderOrder, name))
			bins[h&7] += 1.0
		}
	} else {
		return
	}

	wh := WalshHadamard8(bins)
	NormalizeSliceL2(wh[:])
	copy(v[DimHTTPOrderWH0:DimHTTPOrderWH7+1], wh[:])
}

func fillTransportL7Sketch(v *EVec64, in Input, ua, ja4 string) {
	dst := v[DimTransportL7Sketch0 : DimTransportL7Sketch15+1]
	if ua != "" {
		HashSignedFeatureLower(dst, seedTransportL7, "ua", ua, 1.0)
	}
	if in.Request != nil {
		if in.Request.Method != "" {
			HashSignedFeatureLower(dst, seedTransportL7, "m", in.Request.Method, 0.5)
		}
		if in.Request.Proto != "" {
			HashSignedFeatureLower(dst, seedTransportL7, "p", in.Request.Proto, 0.5)
		}
		for k := range in.Request.Header {
			HashSignedFeatureLower(dst, seedTransportL7, "h", k, 0.4)
		}
		if al := in.Request.Header.Get("Accept-Language"); al != "" {
			HashSignedFeatureLower(dst, seedTransportL7, "al", al, 0.6)
		}
	}
	if ja4 != "" {
		HashSignedFeatureLower(dst, seedTransportL7, "ja4", ja4, 1.5)
	}
	if in.TCP != nil && in.TCP.hasData() {
		if in.TCP.JA4T != "" {
			HashSignedFeatureLower(dst, seedTransportL7, "ja4t", in.TCP.JA4T, 1.2)
		}
		for _, opt := range in.TCP.Options {
			HashSignedFeatureLower(dst, seedTransportL7, "topt", opt, 0.4)
		}
	}
	NormalizeSliceL2(dst)
}

func fillBrowserCoverage(out *EVec128, feats fingerprint.Features) {
	var present, stablePresent int
	for code, w := range fingerprint.Weights {
		if feats[code] != "" {
			present++
			if w >= fingerprint.StableWeight {
				stablePresent++
			}
		}
	}
	out[DimFPCoverageRatio] = clamp01(float32(present) / 24.0)
	out[DimFPStableCoverage] = clamp01(float32(stablePresent) / 9.0)

	// Missingness indicators over semantic feature groups.
	missGfx := 0
	for _, c := range [4]string{"gl", "gp", "gx", "cv"} {
		if feats[c] == "" {
			missGfx++
		}
	}
	out[DimFPMissingGraphics] = float32(missGfx) / 4.0

	if feats["au"] == "" {
		out[DimFPMissingAudio] = 1
	}
	if feats["ft"] == "" {
		out[DimFPMissingFonts] = 1
	}

	missHW := 0
	for _, c := range [3]string{"hc", "dm", "pf"} {
		if feats[c] == "" {
			missHW++
		}
	}
	out[DimFPMissingHardware] = float32(missHW) / 3.0

	missIntl := 0
	for _, c := range [3]string{"tz", "to", "it"} {
		if feats[c] == "" {
			missIntl++
		}
	}
	out[DimFPMissingIntlTZ] = float32(missIntl) / 3.0
}

func fillFPPatternWH(out *EVec128, feats fingerprint.Features) {
	// 8 semantic feature buckets covering all 24 default browser features.
	var bins [8]float32
	for code, val := range feats {
		if val == "" {
			continue
		}
		w := float32(fingerprint.Weights[code])
		if w <= 0 {
			w = 1
		}
		switch code {
		case "gl", "gp", "gx":
			bins[0] += w
		case "cv", "au":
			bins[1] += w
		case "ft", "vo":
			bins[2] += w
		case "hc", "dm", "pf":
			bins[3] += w
		case "mp", "mc":
			bins[4] += w
		case "tz", "to", "it":
			bins[5] += w
		case "sc", "sa", "cd", "pr":
			bins[6] += w
		default: // tp, pt, lg, sq, sr
			bins[7] += w
		}
	}
	wh := WalshHadamard8(bins)
	NormalizeSliceL2(wh[:])
	copy(out[DimFPPatternWH0:DimFPPatternWH7+1], wh[:])
}

func fillBrowserFPSketch(out *EVec128, feats fingerprint.Features) {
	dst := out[DimBrowserFPSketch0 : DimBrowserFPSketch23+1]
	for code, digest := range feats {
		if digest == "" {
			continue
		}
		w := float32(fingerprint.Weights[code])
		if w <= 0 {
			w = 1
		}
		HashSignedFeature(dst, seedBrowserSketch, code, digest, w)
	}
	NormalizeSliceL2(dst)
}

func checkHTTPHeaderMismatch(r *http.Request, ua string) bool {
	if r == nil {
		return false
	}
	if r.Header.Get("Sec-Ch-Ua") != "" && ua != "" {
		if isFirefoxUA(ua) || isSafariUA(ua) {
			return true
		}
	}
	if platformRaw := strings.TrimSpace(r.Header.Get("Sec-Ch-Ua-Platform")); platformRaw != "" && ua != "" {
		platform := strings.Trim(platformRaw, `"'`)
		if platformContradictsUA(platform, ua) {
			return true
		}
	}
	if equalFoldASCII(strings.TrimSpace(r.Header.Get("Sec-Fetch-Mode")), "navigate") &&
		equalFoldASCII(strings.TrimSpace(r.Header.Get("X-Requested-With")), "XMLHttpRequest") {
		return true
	}
	if fetchSite := strings.TrimSpace(r.Header.Get("Sec-Fetch-Site")); fetchSite != "" {
		if !equalFoldASCII(fetchSite, "same-origin") &&
			!equalFoldASCII(fetchSite, "same-site") &&
			!equalFoldASCII(fetchSite, "cross-site") &&
			!equalFoldASCII(fetchSite, "none") {
			return true
		}
	}
	return false
}

func checkTLSMismatch(ua, ja4 string) bool {
	if ua == "" || ja4 == "" {
		return false
	}
	isChrome := isChromeUA(ua)
	isEdge := isEdgeUA(ua)
	isFirefox := isFirefoxUA(ua)
	isSafari := isSafariUA(ua)
	if !isChrome && !isEdge && !isFirefox && !isSafari {
		return false
	}
	if len(ja4) >= 3 {
		p := ja4[:3]
		if equalFoldASCII(p, "t10") || equalFoldASCII(p, "t11") || equalFoldASCII(p, "s30") {
			return true
		}
	}
	if isChrome || isFirefox || isEdge {
		ja4a := ja4
		if idx := strings.IndexByte(ja4a, '_'); idx >= 0 {
			ja4a = ja4a[:idx]
		}
		if len(ja4a) >= 10 && ja4a[8:10] == "00" {
			return true
		}
	}
	return false
}

func checkTCPOSMismatch(v *EVec64, tcpGuess string) bool {
	if tcpGuess == "" {
		return false
	}
	uaWin := v[DimUAOSWindows] > 0
	uaMac := v[DimUAOSMacOS] > 0 || v[DimUAOSiOS] > 0
	uaLinux := v[DimUAOSLinux] > 0 || v[DimUAOSAndroid] > 0
	switch tcpGuess {
	case "windows":
		return !uaWin && (uaMac || uaLinux)
	case "linux":
		return !uaLinux && (uaWin || uaMac)
	case "macos":
		return !uaMac && (uaWin || uaLinux)
	default:
		return false
	}
}

func platformContradictsUA(platform, ua string) bool {
	uaWindows := containsFoldASCII(ua, "windows")
	uaAndroid := containsFoldASCII(ua, "android")
	uaIOS := containsFoldASCII(ua, "iphone") || containsFoldASCII(ua, "ipad") || containsFoldASCII(ua, "ipod")
	uaMacOS := !uaIOS && (containsFoldASCII(ua, "macintosh") || containsFoldASCII(ua, "mac os x"))
	uaLinux := containsFoldASCII(ua, "linux") && !uaAndroid

	switch {
	case equalFoldASCII(platform, "windows"):
		return !uaWindows && (uaLinux || uaMacOS || uaAndroid)
	case equalFoldASCII(platform, "macos"):
		return !uaMacOS && (uaWindows || uaLinux || uaAndroid)
	case equalFoldASCII(platform, "linux"):
		if uaAndroid {
			return false
		}
		return !uaLinux && (uaWindows || uaMacOS)
	case equalFoldASCII(platform, "android"):
		return !uaAndroid && (uaWindows || uaMacOS)
	default:
		return false
	}
}

func isLocaleTZMismatch(lang, tz string) bool {
	tz = strings.TrimSpace(tz)
	// Extract primary language tag before ',' or ';'.
	end := len(lang)
	for i := 0; i < len(lang); i++ {
		if lang[i] == ',' || lang[i] == ';' {
			end = i
			break
		}
	}
	primary := strings.TrimSpace(lang[:end])
	if primary == "" || tz == "" {
		return false
	}
	switch {
	case hasPrefixFoldASCII(primary, "zh") || hasPrefixFoldASCII(primary, "ja") || hasPrefixFoldASCII(primary, "ko"):
		return hasPrefixFoldASCII(tz, "America/") || hasPrefixFoldASCII(tz, "Europe/") || hasPrefixFoldASCII(tz, "Africa/")
	case hasPrefixFoldASCII(primary, "ru"):
		return hasPrefixFoldASCII(tz, "America/") || hasPrefixFoldASCII(tz, "Australia/")
	case equalFoldASCII(primary, "en-us"):
		return hasPrefixFoldASCII(tz, "Asia/Shanghai") || hasPrefixFoldASCII(tz, "Asia/Chongqing") || hasPrefixFoldASCII(tz, "Europe/Moscow")
	default:
		return false
	}
}

func hasSignal(signals []string, target string) bool {
	for _, s := range signals {
		if s == target {
			return true
		}
	}
	return false
}

// --- Zero-allocation ASCII case-insensitive UA & header helpers ---

func isScannerUA(ua string) bool {
	return containsFoldASCII(ua, "sqlmap") ||
		containsFoldASCII(ua, "nikto") ||
		containsFoldASCII(ua, "nuclei") ||
		containsFoldASCII(ua, "nmap") ||
		containsFoldASCII(ua, "masscan") ||
		containsFoldASCII(ua, "zgrab") ||
		containsFoldASCII(ua, "zmap") ||
		containsFoldASCII(ua, "acunetix") ||
		containsFoldASCII(ua, "awvs") ||
		containsFoldASCII(ua, "nessus") ||
		containsFoldASCII(ua, "openvas") ||
		containsFoldASCII(ua, "arachni") ||
		containsFoldASCII(ua, "w3af") ||
		containsFoldASCII(ua, "qualys") ||
		containsFoldASCII(ua, "appscan") ||
		containsFoldASCII(ua, "netsparker") ||
		containsFoldASCII(ua, "zaproxy") ||
		containsFoldASCII(ua, "gobuster") ||
		containsFoldASCII(ua, "dirbuster") ||
		containsFoldASCII(ua, "feroxbuster") ||
		containsFoldASCII(ua, "ffuf") ||
		containsFoldASCII(ua, "wpscan") ||
		containsFoldASCII(ua, "wfuzz") ||
		containsFoldASCII(ua, "burp") ||
		containsFoldASCII(ua, "xray") ||
		containsFoldASCII(ua, "hydra") ||
		containsFoldASCII(ua, "metasploit") ||
		containsFoldASCII(ua, "censys") ||
		containsFoldASCII(ua, "shodan") ||
		containsFoldASCII(ua, "subfinder") ||
		containsFoldASCII(ua, "skipfish") ||
		containsFoldASCII(ua, "havij") ||
		containsFoldASCII(ua, "banner detection") ||
		containsFoldASCII(ua, "scanner") ||
		containsFoldASCII(ua, "pentest") ||
		containsFoldASCII(ua, "exploit") ||
		containsFoldASCII(ua, "fuzzer") ||
		containsFoldASCII(ua, "security")
}

func isGoodBotUA(ua string) bool {
	return containsFoldASCII(ua, "googlebot") ||
		containsFoldASCII(ua, "bingbot") ||
		containsFoldASCII(ua, "baiduspider") ||
		containsFoldASCII(ua, "yandexbot") ||
		containsFoldASCII(ua, "duckduckbot") ||
		containsFoldASCII(ua, "applebot") ||
		containsFoldASCII(ua, "slurp") ||
		containsFoldASCII(ua, "facebookexternalhit") ||
		containsFoldASCII(ua, "twitterbot") ||
		containsFoldASCII(ua, "linkedinbot") ||
		containsFoldASCII(ua, "slackbot") ||
		containsFoldASCII(ua, "discordbot") ||
		containsFoldASCII(ua, "telegrambot") ||
		containsFoldASCII(ua, "uptimerobot") ||
		containsFoldASCII(ua, "pingdom") ||
		containsFoldASCII(ua, "datadog") ||
		containsFoldASCII(ua, "spider") ||
		containsFoldASCII(ua, "crawler") ||
		containsFoldASCII(ua, "archiver") ||
		containsFoldASCII(ua, "bot/") ||
		containsFoldASCII(ua, "bot;") ||
		containsFoldASCII(ua, "bot)") ||
		containsFoldASCII(ua, "bot ") ||
		hasSuffixFoldASCII(ua, "bot") ||
		containsFoldASCII(ua, "+http://") ||
		containsFoldASCII(ua, "+https://") ||
		containsFoldASCII(ua, "monitor") ||
		containsFoldASCII(ua, "checker") ||
		containsFoldASCII(ua, "validator") ||
		containsFoldASCII(ua, "fetcher") ||
		containsFoldASCII(ua, "lighthouse") ||
		containsFoldASCII(ua, "feed") ||
		containsFoldASCII(ua, "rss") ||
		containsFoldASCII(ua, "preview") ||
		containsFoldASCII(ua, "scraper") ||
		containsFoldASCII(ua, "indexer") ||
		containsFoldASCII(ua, "probe") ||
		containsFoldASCII(ua, "exporter")
}

func isHeadlessUA(ua string) bool {
	return containsFoldASCII(ua, "headlesschrome") ||
		containsFoldASCII(ua, "phantomjs") ||
		containsFoldASCII(ua, "puppeteer") ||
		containsFoldASCII(ua, "playwright") ||
		containsFoldASCII(ua, "selenium") ||
		containsFoldASCII(ua, "webdriver") ||
		containsFoldASCII(ua, "cypress") ||
		containsFoldASCII(ua, "chromedriver") ||
		containsFoldASCII(ua, "geckodriver")
}

func isScriptLibUA(ua string) bool {
	return containsFoldASCII(ua, "curl/") ||
		containsFoldASCII(ua, "libcurl") ||
		containsFoldASCII(ua, "wget/") ||
		containsFoldASCII(ua, "go-http-client") ||
		containsFoldASCII(ua, "python-requests") ||
		containsFoldASCII(ua, "python-urllib") ||
		containsFoldASCII(ua, "python/") ||
		containsFoldASCII(ua, "aiohttp") ||
		containsFoldASCII(ua, "httpx/") ||
		containsFoldASCII(ua, "axios/") ||
		containsFoldASCII(ua, "node-fetch") ||
		containsFoldASCII(ua, "undici") ||
		containsFoldASCII(ua, "okhttp") ||
		containsFoldASCII(ua, "java/") ||
		containsFoldASCII(ua, "java1.") ||
		containsFoldASCII(ua, "httpclient") ||
		containsFoldASCII(ua, "http-client") ||
		containsFoldASCII(ua, "http_client") ||
		containsFoldASCII(ua, "libwww-perl") ||
		containsFoldASCII(ua, "lwp-") ||
		containsFoldASCII(ua, "scrapy") ||
		containsFoldASCII(ua, "guzzle") ||
		containsFoldASCII(ua, "faraday") ||
		containsFoldASCII(ua, "reqwest") ||
		containsFoldASCII(ua, "resty") ||
		containsFoldASCII(ua, "got/") ||
		containsFoldASCII(ua, "php/") ||
		containsFoldASCII(ua, "ruby") ||
		containsFoldASCII(ua, "dart/") ||
		containsFoldASCII(ua, "winhttp") ||
		containsFoldASCII(ua, "cfnetwork") ||
		containsFoldASCII(ua, "nsurlsession") ||
		containsFoldASCII(ua, "postmanruntime") ||
		containsFoldASCII(ua, "httpie") ||
		containsFoldASCII(ua, "buildkit/") ||
		containsFoldASCII(ua, "docker/") ||
		containsFoldASCII(ua, "git/") ||
		containsFoldASCII(ua, "urllib")
}

func isBareNonBrowserUA(ua string) bool {
	if ua == "" {
		return false
	}
	if containsFoldASCII(ua, "mozilla/") ||
		containsFoldASCII(ua, "opera/") ||
		containsFoldASCII(ua, "applewebkit") ||
		containsFoldASCII(ua, "gecko/") ||
		containsFoldASCII(ua, "presto/") ||
		containsFoldASCII(ua, "trident/") ||
		containsFoldASCII(ua, "msie ") ||
		containsFoldASCII(ua, "chrome/") ||
		containsFoldASCII(ua, "firefox/") ||
		containsFoldASCII(ua, "safari/") ||
		containsFoldASCII(ua, "android") ||
		containsFoldASCII(ua, "iphone") ||
		containsFoldASCII(ua, "ipad") ||
		containsFoldASCII(ua, "dalvik/") ||
		containsFoldASCII(ua, "windows") ||
		containsFoldASCII(ua, "macintosh") ||
		containsFoldASCII(ua, "mac os x") ||
		containsFoldASCII(ua, "x11;") {
		return false
	}
	return true
}

func hasSuffixFoldASCII(s, suffix string) bool {
	if len(s) < len(suffix) {
		return false
	}
	return equalFoldASCII(s[len(s)-len(suffix):], suffix)
}

func isFirefoxUA(ua string) bool {
	return containsFoldASCII(ua, "firefox/") || containsFoldASCII(ua, "fxios/")
}

func isEdgeUA(ua string) bool {
	return containsFoldASCII(ua, "edg/") || containsFoldASCII(ua, "edge/") ||
		containsFoldASCII(ua, "edga/") || containsFoldASCII(ua, "edgios/")
}

func isChromeUA(ua string) bool {
	if isEdgeUA(ua) {
		return false
	}
	return containsFoldASCII(ua, "chrome/") || containsFoldASCII(ua, "chromium/") ||
		containsFoldASCII(ua, "crios/")
}

func isSafariUA(ua string) bool {
	if !containsFoldASCII(ua, "safari/") {
		return false
	}
	if containsFoldASCII(ua, "chrome/") || containsFoldASCII(ua, "chromium/") ||
		containsFoldASCII(ua, "crios/") || containsFoldASCII(ua, "headlesschrome/") ||
		containsFoldASCII(ua, "edg/") || containsFoldASCII(ua, "edge/") ||
		containsFoldASCII(ua, "edga/") || containsFoldASCII(ua, "edgios/") ||
		containsFoldASCII(ua, "firefox/") || containsFoldASCII(ua, "fxios/") ||
		containsFoldASCII(ua, "opr/") || containsFoldASCII(ua, "opera/") ||
		containsFoldASCII(ua, "samsungbrowser/") || containsFoldASCII(ua, "ucbrowser/") {
		return false
	}
	return true
}

func isWebViewUA(ua string) bool {
	return containsFoldASCII(ua, "; wv)") ||
		containsFoldASCII(ua, "webview") ||
		containsFoldASCII(ua, "micromessenger") ||
		containsFoldASCII(ua, "fban/") ||
		containsFoldASCII(ua, "fbav/") ||
		containsFoldASCII(ua, "instagram") ||
		containsFoldASCII(ua, "bytedancewebview")
}

func hasEncodingToken(ae, token string) bool {
	start := 0
	for i := 0; i <= len(ae); i++ {
		if i == len(ae) || ae[i] == ',' {
			part := strings.TrimSpace(ae[start:i])
			if semi := strings.IndexByte(part, ';'); semi >= 0 {
				part = strings.TrimSpace(part[:semi])
			}
			if equalFoldASCII(part, token) {
				return true
			}
			start = i + 1
		}
	}
	return false
}

func toLowerASCII(c byte) byte {
	if c >= 'A' && c <= 'Z' {
		return c + ('a' - 'A')
	}
	return c
}

func equalFoldASCII(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := 0; i < len(a); i++ {
		if toLowerASCII(a[i]) != toLowerASCII(b[i]) {
			return false
		}
	}
	return true
}

func hasPrefixFoldASCII(s, prefix string) bool {
	if len(s) < len(prefix) {
		return false
	}
	return equalFoldASCII(s[:len(prefix)], prefix)
}

// containsFoldASCII reports whether s contains substr (which must be lowercase ASCII)
// using case-insensitive ASCII matching without heap allocations.
func containsFoldASCII(s, lowerSubstr string) bool {
	n := len(lowerSubstr)
	if n == 0 {
		return true
	}
	if len(s) < n {
		return false
	}
	first := lowerSubstr[0]
	limit := len(s) - n
	for i := 0; i <= limit; i++ {
		if toLowerASCII(s[i]) != first {
			continue
		}
		match := true
		for j := 1; j < n; j++ {
			if toLowerASCII(s[i+j]) != lowerSubstr[j] {
				match = false
				break
			}
		}
		if match {
			return true
		}
	}
	return false
}

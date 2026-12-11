package vec

import (
	"math"
	"net/http"
	"strings"
	"time"
	"unsafe"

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
	// Stack-allocated single-pass ASCII lowercase copy for SIMD strings.Contains with 0 heap allocs.
	var buf [384]byte
	n := len(ua)
	if n > len(buf) {
		n = len(buf)
	}
	for i := 0; i < n; i++ {
		c := ua[i]
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		buf[i] = c
	}
	lu := unsafe.String(&buf[0], n)

	isScanner := isScannerUALower(lu)
	isHeadless := isHeadlessUALower(lu)
	isGoodBot := !isScanner && !isHeadless && isGoodBotUALower(lu)
	isScript := !isScanner && !isGoodBot && !isHeadless && isScriptLibUALower(lu)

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
	} else if !isScanner && !isGoodBot && !isHeadless && isBareNonBrowserUALower(lu) {
		// Bare "name/version" UAs without Mozilla/Opera, browser engine, or OS tokens
		// are programmatic HTTP clients rather than human browsers.
		v[DimUAIsScriptLib] = 0.65
	}

	isEdge := isEdgeUALower(lu)
	isFirefox := isFirefoxUALower(lu)
	isChrome := !isEdge && !isHeadless && isChromeUALower(lu)
	isSafari := !isEdge && !isFirefox && !isChrome && !isHeadless && isSafariUALower(lu)
	isWebView := isWebViewUALower(lu)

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

	isAndroid := strings.Contains(lu, "android")
	isIOS := strings.Contains(lu, "iphone") || strings.Contains(lu, "ipad") || strings.Contains(lu, "ipod")
	isWindows := strings.Contains(lu, "windows")
	isMacOS := !isIOS && (strings.Contains(lu, "macintosh") || strings.Contains(lu, "mac os x"))
	isLinux := !isAndroid && (strings.Contains(lu, "linux") || strings.Contains(lu, "x11;") ||
		strings.Contains(lu, "freebsd") || strings.Contains(lu, "openbsd") || strings.Contains(lu, "sunos"))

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
	if isAndroid || isIOS || isWebView || strings.Contains(lu, "mobile") {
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
	var tmp [16]float32
	dst := tmp[:]
	if ua != "" {
		HashSignedFeatureLower(dst, seedTransportL7, "ua", ua, 0.6)
		// Zero-allocation tokenization of UA product/platform tokens (skipping pure numeric versions)
		// so related versions and families cluster cleanly in the opaque JL subspace.
		start := -1
		for i := 0; i <= len(ua); i++ {
			isSep := i == len(ua)
			if !isSep {
				c := ua[i]
				isSep = c == ' ' || c == '/' || c == ';' || c == '(' || c == ')' || c == ',' || c == '\t'
			}
			if isSep {
				if start >= 0 && i-start >= 2 {
					tok := ua[start:i]
					if hasASCIILetter(tok) {
						HashSignedFeatureLower(dst, seedTransportL7, "uat", tok, 0.8)
					}
				}
				start = -1
			} else if start < 0 {
				start = i
			}
		}
	}
	if in.Request != nil {
		if in.Request.Method != "" {
			HashSignedFeatureLower(dst, seedTransportL7, "m", in.Request.Method, 0.5)
		}
		if in.Request.Proto != "" {
			HashSignedFeatureLower(dst, seedTransportL7, "p", in.Request.Proto, 0.5)
		}
		// Accumulate map-iterated header hashes in int32 fixed-point (scaled by 1000) for
		// bit-exact order-independent determinism across Go map iterations with zero allocs.
		var hAcc [16]int32
		for k := range in.Request.Header {
			var one [16]float32
			HashSignedFeatureLower(one[:], seedTransportL7, "h", k, 400)
			for i := 0; i < 16; i++ {
				hAcc[i] += int32(one[i])
			}
		}
		for i := 0; i < 16; i++ {
			if hAcc[i] != 0 {
				dst[i] += float32(hAcc[i]) * 0.001
			}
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
	copy(v[DimTransportL7Sketch0:DimTransportL7Sketch15+1], dst)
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
		var buf [384]byte
		n := min(len(ua), len(buf))
		for i := 0; i < n; i++ {
			c := ua[i]
			if c >= 'A' && c <= 'Z' {
				c += 'a' - 'A'
			}
			buf[i] = c
		}
		lu := unsafe.String(&buf[0], n)
		if isFirefoxUALower(lu) || isSafariUALower(lu) {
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
	hasSecFetch := r.Header.Get("Sec-Fetch-Site") != "" ||
		r.Header.Get("Sec-Fetch-Mode") != "" ||
		r.Header.Get("Sec-Fetch-Dest") != ""
	if hasSecFetch && ua != "" {
		var buf [384]byte
		n := min(len(ua), len(buf))
		for i := 0; i < n; i++ {
			c := ua[i]
			if c >= 'A' && c <= 'Z' {
				c += 'a' - 'A'
			}
			buf[i] = c
		}
		if isLegacyPreSecFetchUALower(unsafe.String(&buf[0], n)) {
			return true
		}
	}
	return false
}

func isLegacyPreSecFetchUALower(lu string) bool {
	if strings.Contains(lu, "windows 98") ||
		strings.Contains(lu, "windows 95") ||
		strings.Contains(lu, "windows ce") ||
		strings.Contains(lu, "windows nt 5.") ||
		strings.Contains(lu, "ppc mac os x") ||
		strings.Contains(lu, "mac os x 10_5") ||
		strings.Contains(lu, "mac os x 10_6") ||
		strings.Contains(lu, "mac os x 10_7") ||
		strings.Contains(lu, "mac os x 10_8") ||
		strings.Contains(lu, "presto/") ||
		strings.Contains(lu, "msie ") {
		return true
	}
	if v, ok := extractMajorVerLower(lu, "chrome/"); ok && v > 0 && v < 76 {
		return true
	}
	if v, ok := extractMajorVerLower(lu, "firefox/"); ok && v > 0 && v < 90 {
		return true
	}
	if v, ok := extractMajorVerLower(lu, "iphone os "); ok && v > 0 && v < 15 {
		return true
	}
	if !strings.Contains(lu, "chrome/") && strings.Contains(lu, "safari/") {
		if v, ok := extractMajorVerLower(lu, "version/"); ok && v > 0 && v < 15 {
			return true
		}
	}
	return false
}

func extractMajorVerLower(s, marker string) (int, bool) {
	idx := strings.Index(s, marker)
	if idx < 0 {
		return 0, false
	}
	rest := s[idx+len(marker):]
	val, digits := 0, 0
	for i := 0; i < len(rest); i++ {
		c := rest[i]
		if c < '0' || c > '9' {
			break
		}
		val = val*10 + int(c-'0')
		digits++
		if digits > 4 {
			break
		}
	}
	return val, digits > 0
}

func checkTLSMismatch(ua, ja4 string) bool {
	if ua == "" || ja4 == "" {
		return false
	}
	var buf [384]byte
	n := min(len(ua), len(buf))
	for i := 0; i < n; i++ {
		c := ua[i]
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		buf[i] = c
	}
	lu := unsafe.String(&buf[0], n)
	isChrome := isChromeUALower(lu)
	isEdge := isEdgeUALower(lu)
	isFirefox := isFirefoxUALower(lu)
	isSafari := isSafariUALower(lu)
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

// --- Zero-allocation SIMD-friendly lowercase UA helpers ---

func hasASCIILetter(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') {
			return true
		}
	}
	return false
}

func isScannerUALower(lu string) bool {
	return strings.Contains(lu, "sqlmap") ||
		strings.Contains(lu, "nikto") ||
		strings.Contains(lu, "nuclei") ||
		strings.Contains(lu, "nmap") ||
		strings.Contains(lu, "masscan") ||
		strings.Contains(lu, "zgrab") ||
		strings.Contains(lu, "zmap") ||
		strings.Contains(lu, "acunetix") ||
		strings.Contains(lu, "awvs") ||
		strings.Contains(lu, "wvs") ||
		strings.Contains(lu, "nessus") ||
		strings.Contains(lu, "openvas") ||
		strings.Contains(lu, "arachni") ||
		strings.Contains(lu, "w3af") ||
		strings.Contains(lu, "qualys") ||
		strings.Contains(lu, "appscan") ||
		strings.Contains(lu, "netsparker") ||
		strings.Contains(lu, "invicti") ||
		strings.Contains(lu, "zaproxy") ||
		strings.Contains(lu, "gobuster") ||
		strings.Contains(lu, "dirbuster") ||
		strings.Contains(lu, "dirb/") ||
		strings.Contains(lu, "feroxbuster") ||
		strings.Contains(lu, "ffuf") ||
		strings.Contains(lu, "wpscan") ||
		strings.Contains(lu, "wfuzz") ||
		strings.Contains(lu, "burp") ||
		strings.Contains(lu, "xray") ||
		strings.Contains(lu, "hydra") ||
		strings.Contains(lu, "metasploit") ||
		strings.Contains(lu, "censys") ||
		strings.Contains(lu, "shodan") ||
		strings.Contains(lu, "subfinder") ||
		strings.Contains(lu, "skipfish") ||
		strings.Contains(lu, "havij") ||
		strings.Contains(lu, "vega/") ||
		strings.Contains(lu, "paros") ||
		strings.Contains(lu, "webinspect") ||
		strings.Contains(lu, "pangolin") ||
		strings.Contains(lu, "l9explore") ||
		strings.Contains(lu, "leakix") ||
		strings.Contains(lu, "onyphe") ||
		strings.Contains(lu, "binaryedge") ||
		strings.Contains(lu, "banner detection") ||
		strings.Contains(lu, "link resolver") ||
		strings.Contains(lu, "scanner") ||
		strings.Contains(lu, "pentest") ||
		strings.Contains(lu, "exploit") ||
		strings.Contains(lu, "fuzzer") ||
		strings.Contains(lu, "security")
}

func isGoodBotUALower(lu string) bool {
	if strings.Contains(lu, "googlebot") ||
		strings.Contains(lu, "googleother") ||
		strings.Contains(lu, "bingbot") ||
		strings.Contains(lu, "baiduspider") ||
		strings.Contains(lu, "yandexbot") ||
		strings.Contains(lu, "duckduckbot") ||
		strings.Contains(lu, "applebot") ||
		strings.Contains(lu, "slurp") ||
		strings.Contains(lu, "facebookexternalhit") ||
		strings.Contains(lu, "twitterbot") ||
		strings.Contains(lu, "linkedinbot") ||
		strings.Contains(lu, "slackbot") ||
		strings.Contains(lu, "discordbot") ||
		strings.Contains(lu, "telegrambot") ||
		strings.Contains(lu, "uptimerobot") ||
		strings.Contains(lu, "pingdom") ||
		strings.Contains(lu, "datadog") ||
		strings.Contains(lu, "spider") ||
		strings.Contains(lu, "crawler") ||
		strings.Contains(lu, "archiver") ||
		strings.Contains(lu, "bot/") ||
		strings.Contains(lu, "bot;") ||
		strings.Contains(lu, "bot)") ||
		strings.Contains(lu, "bot ") ||
		strings.HasSuffix(lu, "bot") ||
		strings.Contains(lu, "+http://") ||
		strings.Contains(lu, "+https://") ||
		strings.Contains(lu, "http://") ||
		strings.Contains(lu, "https://") ||
		strings.Contains(lu, "monitor") ||
		strings.Contains(lu, "checker") ||
		strings.Contains(lu, "validator") ||
		strings.Contains(lu, "fetcher") ||
		strings.Contains(lu, "lighthouse") ||
		strings.Contains(lu, "feed") ||
		strings.Contains(lu, "rss") ||
		strings.Contains(lu, "preview") ||
		strings.Contains(lu, "scraper") ||
		strings.Contains(lu, "indexer") ||
		strings.Contains(lu, "transcoder") ||
		strings.Contains(lu, "site audit") ||
		strings.Contains(lu, "probe") ||
		strings.Contains(lu, "exporter") {
		return true
	}
	// "Mozilla/5.0 (compatible; ...)" without MSIE/Trident is overwhelmingly a bot/crawler.
	if strings.Contains(lu, "compatible;") && !strings.Contains(lu, "msie ") && !strings.Contains(lu, "trident/") {
		return true
	}
	return false
}

func isHeadlessUALower(lu string) bool {
	return strings.Contains(lu, "headlesschrome") ||
		strings.Contains(lu, "phantomjs") ||
		strings.Contains(lu, "puppeteer") ||
		strings.Contains(lu, "playwright") ||
		strings.Contains(lu, "selenium") ||
		strings.Contains(lu, "webdriver") ||
		strings.Contains(lu, "cypress") ||
		strings.Contains(lu, "chromedriver") ||
		strings.Contains(lu, "geckodriver")
}

func isScriptLibUALower(lu string) bool {
	return strings.Contains(lu, "curl/") ||
		strings.Contains(lu, "libcurl") ||
		strings.Contains(lu, "wget/") ||
		strings.Contains(lu, "go-http-client") ||
		strings.Contains(lu, "python-requests") ||
		strings.Contains(lu, "python-urllib") ||
		strings.Contains(lu, "python/") ||
		strings.Contains(lu, "aiohttp") ||
		strings.Contains(lu, "httpx/") ||
		strings.Contains(lu, "axios/") ||
		strings.Contains(lu, "node-fetch") ||
		strings.Contains(lu, "undici") ||
		strings.Contains(lu, "okhttp") ||
		strings.Contains(lu, "java/") ||
		strings.Contains(lu, "java1.") ||
		strings.Contains(lu, "httpclient") ||
		strings.Contains(lu, "http-client") ||
		strings.Contains(lu, "http_client") ||
		strings.Contains(lu, "libwww-perl") ||
		strings.Contains(lu, "lwp-") ||
		strings.Contains(lu, "scrapy") ||
		strings.Contains(lu, "guzzle") ||
		strings.Contains(lu, "faraday") ||
		strings.Contains(lu, "reqwest") ||
		strings.Contains(lu, "resty") ||
		strings.Contains(lu, "got/") ||
		strings.Contains(lu, "php/") ||
		strings.Contains(lu, "ruby") ||
		strings.Contains(lu, "dart/") ||
		strings.Contains(lu, "winhttp") ||
		strings.Contains(lu, "cfnetwork") ||
		strings.Contains(lu, "nsurlsession") ||
		strings.Contains(lu, "postmanruntime") ||
		strings.Contains(lu, "httpie") ||
		strings.Contains(lu, "buildkit/") ||
		strings.Contains(lu, "docker/") ||
		strings.Contains(lu, "git/") ||
		strings.Contains(lu, "urllib")
}

func isBareNonBrowserUALower(lu string) bool {
	if lu == "" {
		return false
	}
	if strings.Contains(lu, "mozilla/") ||
		strings.Contains(lu, "opera/") ||
		strings.Contains(lu, "applewebkit") ||
		strings.Contains(lu, "gecko/") ||
		strings.Contains(lu, "presto/") ||
		strings.Contains(lu, "trident/") ||
		strings.Contains(lu, "msie ") ||
		strings.Contains(lu, "chrome/") ||
		strings.Contains(lu, "firefox/") ||
		strings.Contains(lu, "safari/") ||
		strings.Contains(lu, "android") ||
		strings.Contains(lu, "iphone") ||
		strings.Contains(lu, "ipad") ||
		strings.Contains(lu, "dalvik/") ||
		strings.Contains(lu, "windows") ||
		strings.Contains(lu, "macintosh") ||
		strings.Contains(lu, "mac os x") ||
		strings.Contains(lu, "x11;") ||
		strings.Contains(lu, "amigaos") ||
		strings.Contains(lu, "beos") ||
		strings.Contains(lu, "os/2") ||
		strings.Contains(lu, "sunos") ||
		strings.Contains(lu, "freebsd") ||
		strings.Contains(lu, "lynx/") ||
		strings.Contains(lu, "links") ||
		strings.Contains(lu, "w3m/") ||
		strings.Contains(lu, "konqueror") {
		return false
	}
	return true
}

func isFirefoxUALower(lu string) bool {
	return strings.Contains(lu, "firefox/") || strings.Contains(lu, "fxios/")
}

func isEdgeUALower(lu string) bool {
	return strings.Contains(lu, "edg/") || strings.Contains(lu, "edge/") ||
		strings.Contains(lu, "edga/") || strings.Contains(lu, "edgios/")
}

func isChromeUALower(lu string) bool {
	if isEdgeUALower(lu) {
		return false
	}
	return strings.Contains(lu, "chrome/") || strings.Contains(lu, "chromium/") ||
		strings.Contains(lu, "crios/")
}

func isSafariUALower(lu string) bool {
	if !strings.Contains(lu, "safari/") {
		return false
	}
	if strings.Contains(lu, "chrome/") || strings.Contains(lu, "chromium/") ||
		strings.Contains(lu, "crios/") || strings.Contains(lu, "headlesschrome/") ||
		strings.Contains(lu, "edg/") || strings.Contains(lu, "edge/") ||
		strings.Contains(lu, "edga/") || strings.Contains(lu, "edgios/") ||
		strings.Contains(lu, "firefox/") || strings.Contains(lu, "fxios/") ||
		strings.Contains(lu, "opr/") || strings.Contains(lu, "opera/") ||
		strings.Contains(lu, "samsungbrowser/") || strings.Contains(lu, "ucbrowser/") {
		return false
	}
	return true
}

func isWebViewUALower(lu string) bool {
	return strings.Contains(lu, "; wv)") ||
		strings.Contains(lu, "webview") ||
		strings.Contains(lu, "micromessenger") ||
		strings.Contains(lu, "fban/") ||
		strings.Contains(lu, "fbav/") ||
		strings.Contains(lu, "instagram") ||
		strings.Contains(lu, "bytedancewebview")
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

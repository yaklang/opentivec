package vec

import (
	"math"
	"net/http"
	"strings"
	"time"

	"github.com/yaklang/opentivec/collect"
	"github.com/yaklang/opentivec/fingerprint"
)

const (
	seedHeaderOrder   uint64 = 0x517cc1b727220a95
	seedTransportL7   uint64 = 0x2545f4914f6cdd1d
	seedBrowserSketch uint64 = 0x9e3779b97f4a7c15
)

// Input bundles pure-data request Observation (Tier 1) and browser/identity/graph (Tier 2) signals
// for extracting EVec64 or EVec128 visitor entity vectors.
//
// When Observation is populated, Extract64 and Extract128 operate completely without *http.Request.
// Request remains supported as a zero-allocation fallback for live HTTP callers.
type Input struct {
	Observation           collect.RequestObservation
	Request               *http.Request
	HeaderOrder           []string
	JA4                   string
	TCP                   *TCPMeta
	Features              fingerprint.Features
	Signals               []string
	ChurnCount            int
	CadenceCV             float64 // 0 is a fixed period with the bot_cadence signal, otherwise no cadence data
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

	hasObsHTTP := hasHTTPMeta(in.Observation.HTTP)
	meta := in.Observation.HTTP
	if !hasObsHTTP {
		meta = collect.HeaderMeta(in.Request)
	}
	// Header order alone does not replace the metadata of Request.
	hasHTTP := hasObsHTTP || in.Request != nil || len(in.Observation.HTTP.HeaderOrder) > 0

	var ua string
	switch {
	case in.Observation.UA.Raw != "":
		ua = strings.TrimSpace(in.Observation.UA.Raw)
	case in.Observation.HTTP.UserAgent != "":
		ua = strings.TrimSpace(in.Observation.HTTP.UserAgent)
	default:
		ua = meta.UserAgent
	}
	traits := collect.ParseUAFlags(ua)

	// --- Group 1A [0..15]: UA & client family ---
	if ua != "" {
		v[DimHasUA] = 1
		fillUAFeatures(&v, traits)
	}

	// --- Group 1B [16..27]: HTTP/JA4H/Locale ---
	if hasHTTP {
		fillHTTPFeatures(&v, meta)
	}

	// --- Group 1C [28..39]: Passive TCP/JA4T & TLS/JA4 & cross-layer ---
	tcp := in.TCP
	if tcp == nil {
		tcp = in.Observation.TCP
	}
	var tcpGuess string
	if tcp != nil && tcp.HasData() {
		v[DimHasTCPCtx] = 1
		win, linux, macOS, ttlDist, guess := InferTCPOS(*tcp)
		v[DimTCPOSWindows] = win
		v[DimTCPOSLinux] = linux
		v[DimTCPOSMacOSiOS] = macOS
		v[DimTCPTTLDistance] = ttlDist
		tcpGuess = guess
	}

	ja4 := strings.TrimSpace(in.JA4)
	if ja4 == "" {
		ja4 = strings.TrimSpace(in.Observation.JA4)
	}
	if ja4 != "" {
		v[DimHasTLSCtx] = 1
		fillJA4Features(&v, ja4)
	}

	hdrMismatch, _ := collect.CheckHTTPMetaConsistency(meta, traits)
	if hdrMismatch || in.Observation.HeaderMismatch || hasSignal(in.Signals, "header_mismatch") {
		v[DimCrossLayerHeaderMismatch] = 1
	}
	tlsMismatch, _ := collect.CheckTLSMetaConsistency(traits, ja4)
	if tlsMismatch ||
		in.Observation.TLSMismatch ||
		hasSignal(in.Signals, "tls_mismatch") ||
		checkTCPOSMismatch(&v, tcpGuess) {
		v[DimCrossLayerTLSTCPMismatch] = 1
	}

	// --- Group 1D [40..47]: HTTP header-order Walsh-Hadamard spectrum ---
	order := in.HeaderOrder
	if len(order) == 0 {
		order = in.Observation.HTTP.HeaderOrder
	}
	fillHTTPOrderWH(&v, in.Request, in.Observation.HTTP.HeaderNames, order)

	// --- Group 1E [48..63]: L4/TLS/L7 SplitMix64 signed feature hash sketch ---
	fillTransportL7Sketch(&v, in, meta, hasObsHTTP, tcp, ua, ja4)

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
	hasBrowser := hasRequiredFeatures(in.Features) || in.BrowserTimezone != "" || in.BrowserLang != ""
	if hasBrowser {
		out[DimHasBrowserCtx] = 1
		fillBrowserCoverage(&out, in.Features)
	}

	lang := in.BrowserLang
	if lang == "" {
		lang = in.Observation.HTTP.AcceptLanguage
	}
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
		case "env_mismatch", "engine_mismatch":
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
	if in.CadenceCV > 0 || (in.CadenceCV == 0 && out[DimBehaviorBotCadence] == 1) {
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

// hasRequiredFeatures reports whether feats has more than optional features. Those depend on the
// browser, and saved classifiers were trained on vectors without them.
func hasRequiredFeatures(feats fingerprint.Features) bool {
	for code := range feats {
		if !fingerprint.Optional[code] {
			return true
		}
	}
	return false
}

func hasTier2Context(in Input) bool {
	return hasRequiredFeatures(in.Features) ||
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

func fillUAFeatures(v *EVec64, t collect.UATraits) {
	v[DimUAIsScanner] = flag(t.IsScanner)
	v[DimUAIsGoodBot] = flag(t.IsGoodBot)
	v[DimUAIsHeadless] = flag(t.IsHeadless)
	// Bare "name/version" UAs score 0.65: programmatic clients rather than human browsers.
	v[DimUAIsScriptLib] = t.ScriptLibScore
	v[DimUABrowserChrome] = flag(t.BrowserChrome)
	v[DimUABrowserFirefox] = flag(t.BrowserFirefox)
	v[DimUABrowserSafari] = flag(t.BrowserSafari)
	v[DimUABrowserEdge] = flag(t.BrowserEdge)
	v[DimUABrowserWebView] = flag(t.BrowserWebView)
	v[DimUAOSWindows] = flag(t.OSWindows)
	v[DimUAOSMacOS] = flag(t.OSMacOS)
	v[DimUAOSLinux] = flag(t.OSLinux)
	v[DimUAOSAndroid] = flag(t.OSAndroid)
	v[DimUAOSiOS] = flag(t.OSiOS)
	v[DimUAIsMobile] = flag(t.IsMobile)
}

func flag(b bool) float32 {
	if b {
		return 1
	}
	return 0
}

func hasHTTPMeta(m collect.HTTPMeta) bool {
	return m.Method != "" ||
		m.Proto != "" ||
		m.ProtoMajor > 0 ||
		m.HeaderCount > 0 ||
		len(m.HeaderNames) > 0 ||
		m.UserAgent != "" ||
		m.Accept != "" ||
		m.AcceptLanguage != "" ||
		m.AcceptEncoding != "" ||
		m.SecCHUA != "" ||
		m.SecCHUAPlatform != "" ||
		m.SecCHUAMobile != "" ||
		m.SecFetchSite != "" ||
		m.SecFetchMode != "" ||
		m.SecFetchDest != "" ||
		m.SecFetchUser != "" ||
		m.XRequestedWith != "" ||
		m.UpgradeInsecureRequests ||
		m.HasCookie ||
		m.HasReferer ||
		m.HasOrigin
}

func fillHTTPFeatures(v *EVec64, m collect.HTTPMeta) {
	switch {
	case m.ProtoMajor >= 3:
		v[DimHTTPProtoVersion] = 1.0
	case m.ProtoMajor == 2:
		v[DimHTTPProtoVersion] = 0.85
	case m.ProtoMajor == 1 && m.ProtoMinor == 0:
		v[DimHTTPProtoVersion] = 0.25
	default:
		v[DimHTTPProtoVersion] = 0.5
	}

	hdrCount := m.HeaderCount
	if hdrCount == 0 {
		hdrCount = len(m.HeaderNames)
	}
	v[DimHeaderCountNorm] = clamp01(float32(hdrCount) / 20.0)

	al := m.AcceptLanguage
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

	ae := m.AcceptEncoding
	if hasEncodingToken(ae, "br") {
		v[DimHasAcceptEncodingBr] = 1
	}

	hasSecFetch := m.SecFetchSite != "" ||
		m.SecFetchMode != "" ||
		m.SecFetchDest != "" ||
		m.SecFetchUser != ""
	if hasSecFetch {
		v[DimHasSecFetch] = 1
	}

	hasSecCHUA := m.SecCHUA != ""
	if hasSecCHUA {
		v[DimHasSecCHUA] = 1
	}
	if m.HasCookie {
		v[DimHasCookie] = 1
	}
	if m.HasReferer {
		v[DimHasReferer] = 1
	}
	if m.HasOrigin {
		v[DimHasOrigin] = 1
	}

	var comp float32
	if v[DimHasUA] > 0 {
		comp += 0.15
	}
	if m.Accept != "" {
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
	if hasSecCHUA || v[DimHasAcceptEncodingBr] > 0 || m.UpgradeInsecureRequests {
		comp += 0.15
	}
	v[DimHeaderBrowserCompleteness] = clamp01(comp)
}

func parsePositiveInt(s string) int {
	if len(s) == 0 {
		return 0
	}
	n := 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c < '0' || c > '9' {
			return 0
		}
		n = n*10 + int(c-'0')
	}
	return n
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

func fillHTTPOrderWH(v *EVec64, r *http.Request, headerNames, order []string) {
	var bins [8]float32
	if len(order) > 0 {
		denom := float32(len(order))
		for i, name := range order {
			h := SplitMix64(hashStringLowerMix(14695981039346656037^seedHeaderOrder, name))
			weight := 1.0 - float32(i)/denom
			bins[h&7] += weight
		}
	} else if len(headerNames) > 0 {
		for _, name := range headerNames {
			h := SplitMix64(hashStringLowerMix(14695981039346656037^seedHeaderOrder, name))
			bins[h&7] += 1.0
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

func fillTransportL7Sketch(v *EVec64, in Input, m collect.HTTPMeta, hasObsHTTP bool, tcp *TCPMeta, ua, ja4 string) {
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
	if hasObsHTTP || in.Request != nil {
		if m.Method != "" {
			HashSignedFeatureLower(dst, seedTransportL7, "m", m.Method, 0.5)
		}
		if m.Proto != "" {
			HashSignedFeatureLower(dst, seedTransportL7, "p", m.Proto, 0.5)
		}
		// Accumulate header hashes in int32 fixed-point (scaled by 1000) for bit-exact
		// order-independent determinism across Go map iterations with zero allocs.
		var hAcc [16]int32
		if hasObsHTTP {
			for _, k := range m.HeaderNames {
				accumulateHeaderHash(&hAcc, k)
			}
		} else {
			for k := range in.Request.Header {
				accumulateHeaderHash(&hAcc, k)
			}
		}
		for i := 0; i < 16; i++ {
			if hAcc[i] != 0 {
				dst[i] += float32(hAcc[i]) * 0.001
			}
		}
		if m.AcceptLanguage != "" {
			HashSignedFeatureLower(dst, seedTransportL7, "al", m.AcceptLanguage, 0.6)
		}
	}
	if ja4 != "" {
		HashSignedFeatureLower(dst, seedTransportL7, "ja4", ja4, 1.5)
	}
	if tcp != nil && tcp.HasData() {
		if tcp.JA4T != "" {
			HashSignedFeatureLower(dst, seedTransportL7, "ja4t", tcp.JA4T, 1.2)
		}
		for _, opt := range tcp.Options {
			HashSignedFeatureLower(dst, seedTransportL7, "topt", opt, 0.4)
		}
	}
	NormalizeSliceL2(dst)
	copy(v[DimTransportL7Sketch0:DimTransportL7Sketch15+1], dst)
}

func accumulateHeaderHash(acc *[16]int32, name string) {
	var one [16]float32
	HashSignedFeatureLower(one[:], seedTransportL7, "h", name, 400)
	for i := 0; i < 16; i++ {
		acc[i] += int32(one[i])
	}
}

func fillBrowserCoverage(out *EVec128, feats fingerprint.Features) {
	var present, stablePresent int
	for code, w := range fingerprint.Weights {
		if feats[code] != "" && !fingerprint.Optional[code] {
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
	// 8 semantic feature buckets covering the 24 default browser features that are not optional.
	var bins [8]float32
	for code, val := range feats {
		if val == "" || fingerprint.Optional[code] {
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
		if digest == "" || fingerprint.Optional[code] {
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

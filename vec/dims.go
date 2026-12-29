package vec

// Interpretability classifies how directly a vector dimension can be inspected by humans.
type Interpretability string

const (
	// Whitebox dimensions have a direct, human-readable semantic definition.
	Whitebox Interpretability = "whitebox"
	// Greybox dimensions are structured spectral/orthogonal projections of known signals.
	Greybox Interpretability = "greybox"
	// Opaque dimensions are high-dimensional signed feature-hash sketches.
	Opaque Interpretability = "opaque"
)

// Dimension indices for EVec64 (Tier 1, 0..63) and EVec128 (Tier 2, 64..127).
const (
	// Group 1A [0..15]: UA & client family (whitebox)
	DimHasUA            = 0
	DimUABrowserChrome  = 1
	DimUABrowserFirefox = 2
	DimUABrowserSafari  = 3
	DimUABrowserEdge    = 4
	DimUABrowserWebView = 5
	DimUAOSWindows      = 6
	DimUAOSMacOS        = 7
	DimUAOSLinux        = 8
	DimUAOSAndroid      = 9
	DimUAOSiOS          = 10
	DimUAIsMobile       = 11
	DimUAIsGoodBot      = 12
	DimUAIsHeadless     = 13
	DimUAIsScriptLib    = 14
	DimUAIsScanner      = 15

	// Group 1B [16..27]: HTTP/JA4H/Locale (whitebox)
	DimHTTPProtoVersion          = 16
	DimHeaderCountNorm           = 17
	DimHasAcceptLang             = 18
	DimAcceptLangCount           = 19
	DimAcceptLangQQuality        = 20
	DimHasAcceptEncodingBr       = 21
	DimHasSecFetch               = 22
	DimHasSecCHUA                = 23
	DimHasCookie                 = 24
	DimHasReferer                = 25
	DimHasOrigin                 = 26
	DimHeaderBrowserCompleteness = 27

	// Group 1C [28..39]: Passive TCP/JA4T & TLS/JA4 & cross-layer (whitebox)
	DimHasTCPCtx                = 28
	DimTCPOSWindows             = 29
	DimTCPOSLinux               = 30
	DimTCPOSMacOSiOS            = 31
	DimTCPTTLDistance           = 32
	DimHasTLSCtx                = 33
	DimTLSVersionScore          = 34
	DimTLSALPNH2H3              = 35
	DimTLSCipherCountNorm       = 36
	DimTLSExtCountNorm          = 37
	DimCrossLayerHeaderMismatch = 38
	DimCrossLayerTLSTCPMismatch = 39

	// Group 1D [40..47]: HTTP header-order Walsh-Hadamard spectrum (greybox)
	DimHTTPOrderWH0 = 40
	DimHTTPOrderWH1 = 41
	DimHTTPOrderWH2 = 42
	DimHTTPOrderWH3 = 43
	DimHTTPOrderWH4 = 44
	DimHTTPOrderWH5 = 45
	DimHTTPOrderWH6 = 46
	DimHTTPOrderWH7 = 47

	// Group 1E [48..63]: L4/TLS/L7 SplitMix64 signed feature hash sketch (opaque)
	DimTransportL7Sketch0  = 48
	DimTransportL7Sketch15 = 63

	// Group 2A [64..79]: Browser & identity context (whitebox)
	DimHasBrowserCtx       = 64
	DimFPCoverageRatio     = 65
	DimFPStableCoverage    = 66
	DimFPMissingGraphics   = 67
	DimFPMissingAudio      = 68
	DimFPMissingFonts      = 69
	DimFPMissingHardware   = 70
	DimFPMissingIntlTZ     = 71
	DimFPLocaleTZMismatch  = 72
	DimHasDeviceCookie     = 73
	DimDeviceAgeNorm       = 74
	DimHasLocalCopyRestore = 75
	DimHasVerifiedSubject  = 76
	DimIsSharedNetwork     = 77
	DimIsBusyEgress        = 78
	DimIsTwinSplit         = 79

	// Group 2B [80..95]: Deep Anti-FP & behavior/graph risk primitives (whitebox)
	DimAntiFPCanvasNoise        = 80
	DimAntiFPEnvMismatch        = 81
	DimAntiFPWorkerMismatch     = 82
	DimAntiFPProtoTamper        = 83
	DimAntiFPFingerprintChurn   = 84
	DimAntiFPWebDriver          = 85
	DimAntiFPChromeInconsistent = 86
	DimAntiFPGPUOSMismatch      = 87
	DimBehaviorBotCadence       = 88
	DimBehaviorCadenceCVInv     = 89
	DimGraphLinkedAccountsNorm  = 90
	DimGraphLinkedIPsNorm       = 91
	DimHistoryPriorBansNorm     = 92
	DimHistoryIsFlagged         = 93
	DimNewIDOnBusyEgress        = 94
	DimAntiFPCompositeSeverity  = 95

	// Group 2C [96..103]: Browser feature missingness/stability Walsh-Hadamard spectrum (greybox)
	DimFPPatternWH0 = 96
	DimFPPatternWH7 = 103

	// Group 2D [104..127]: Browser 24-feature SplitMix64 signed feature hash sketch (opaque)
	DimBrowserFPSketch0  = 104
	DimBrowserFPSketch23 = 127
)

// DimSpec describes a single dimension in the 128-dim Matryoshka visitor entity vector.
type DimSpec struct {
	Index   int
	Name    string
	Tier    int
	Group   string
	Interp  Interpretability
	Summary string
}

var allDimSpecs = [Dim128]DimSpec{
	// Tier 1 — Group 1A [0..15]: UA & client family (16d whitebox)
	{Index: 0, Name: "has_ua", Tier: 1, Group: "1A", Interp: Whitebox, Summary: "1 if non-empty User-Agent header is present"},
	{Index: 1, Name: "ua_browser_chrome", Tier: 1, Group: "1A", Interp: Whitebox, Summary: "1 if User-Agent indicates Chrome/Chromium (excluding Edge/Headless)"},
	{Index: 2, Name: "ua_browser_firefox", Tier: 1, Group: "1A", Interp: Whitebox, Summary: "1 if User-Agent indicates Firefox"},
	{Index: 3, Name: "ua_browser_safari", Tier: 1, Group: "1A", Interp: Whitebox, Summary: "1 if User-Agent indicates Safari"},
	{Index: 4, Name: "ua_browser_edge", Tier: 1, Group: "1A", Interp: Whitebox, Summary: "1 if User-Agent indicates Microsoft Edge"},
	{Index: 5, Name: "ua_browser_webview", Tier: 1, Group: "1A", Interp: Whitebox, Summary: "1 if User-Agent indicates an in-app mobile WebView"},
	{Index: 6, Name: "ua_os_windows", Tier: 1, Group: "1A", Interp: Whitebox, Summary: "1 if User-Agent indicates Windows"},
	{Index: 7, Name: "ua_os_macos", Tier: 1, Group: "1A", Interp: Whitebox, Summary: "1 if User-Agent indicates macOS"},
	{Index: 8, Name: "ua_os_linux", Tier: 1, Group: "1A", Interp: Whitebox, Summary: "1 if User-Agent indicates desktop Linux"},
	{Index: 9, Name: "ua_os_android", Tier: 1, Group: "1A", Interp: Whitebox, Summary: "1 if User-Agent indicates Android"},
	{Index: 10, Name: "ua_os_ios", Tier: 1, Group: "1A", Interp: Whitebox, Summary: "1 if User-Agent indicates iOS/iPadOS"},
	{Index: 11, Name: "ua_is_mobile", Tier: 1, Group: "1A", Interp: Whitebox, Summary: "1 if User-Agent indicates a mobile/tablet device or a native mobile app HTTP stack"},
	{Index: 12, Name: "ua_is_good_bot", Tier: 1, Group: "1A", Interp: Whitebox, Summary: "1 if User-Agent matches a known legitimate crawler or monitor"},
	{Index: 13, Name: "ua_is_headless", Tier: 1, Group: "1A", Interp: Whitebox, Summary: "1 if User-Agent indicates a headless browser or automation driver"},
	{Index: 14, Name: "ua_is_script_lib", Tier: 1, Group: "1A", Interp: Whitebox, Summary: "1 if User-Agent indicates a scripting/HTTP library (curl, Go, Python, etc.)"},
	{Index: 15, Name: "ua_is_scanner", Tier: 1, Group: "1A", Interp: Whitebox, Summary: "1 if User-Agent indicates a security scanner or exploit tool"},

	// Tier 1 — Group 1B [16..27]: HTTP/JA4H/Locale (12d whitebox)
	{Index: 16, Name: "http_proto_version", Tier: 1, Group: "1B", Interp: Whitebox, Summary: "Normalized HTTP version score (HTTP/1.0=0.25, 1.1=0.5, 2=0.85, 3=1.0)"},
	{Index: 17, Name: "header_count_norm", Tier: 1, Group: "1B", Interp: Whitebox, Summary: "HTTP header count normalized by 20, clamped to [0,1]"},
	{Index: 18, Name: "has_accept_lang", Tier: 1, Group: "1B", Interp: Whitebox, Summary: "1 if Accept-Language header is present"},
	{Index: 19, Name: "accept_lang_count", Tier: 1, Group: "1B", Interp: Whitebox, Summary: "Accept-Language entry count normalized by 5, clamped to [0,1]"},
	{Index: 20, Name: "accept_lang_q_quality", Tier: 1, Group: "1B", Interp: Whitebox, Summary: "1 if Accept-Language includes explicit q= quality weights"},
	{Index: 21, Name: "has_accept_encoding_br", Tier: 1, Group: "1B", Interp: Whitebox, Summary: "1 if Accept-Encoding advertises Brotli (br) support"},
	{Index: 22, Name: "has_sec_fetch", Tier: 1, Group: "1B", Interp: Whitebox, Summary: "1 if any Sec-Fetch-* header is present"},
	{Index: 23, Name: "has_sec_ch_ua", Tier: 1, Group: "1B", Interp: Whitebox, Summary: "1 if Sec-CH-UA client hint header is present"},
	{Index: 24, Name: "has_cookie", Tier: 1, Group: "1B", Interp: Whitebox, Summary: "1 if Cookie header is present"},
	{Index: 25, Name: "has_referer", Tier: 1, Group: "1B", Interp: Whitebox, Summary: "1 if Referer header is present"},
	{Index: 26, Name: "has_origin", Tier: 1, Group: "1B", Interp: Whitebox, Summary: "1 if Origin header is present"},
	{Index: 27, Name: "header_browser_completeness", Tier: 1, Group: "1B", Interp: Whitebox, Summary: "Composite score [0,1] of standard browser HTTP header presence"},

	// Tier 1 — Group 1C [28..39]: Passive TCP/JA4T & TLS/JA4 & cross-layer (12d whitebox)
	{Index: 28, Name: "has_tcp_ctx", Tier: 1, Group: "1C", Interp: Whitebox, Summary: "1 if passive TCP/SYN metadata is available"},
	{Index: 29, Name: "tcp_os_windows", Tier: 1, Group: "1C", Interp: Whitebox, Summary: "Passive TCP/SYN likelihood score for Windows stack"},
	{Index: 30, Name: "tcp_os_linux", Tier: 1, Group: "1C", Interp: Whitebox, Summary: "Passive TCP/SYN likelihood score for Linux stack"},
	{Index: 31, Name: "tcp_os_macos_ios", Tier: 1, Group: "1C", Interp: Whitebox, Summary: "Passive TCP/SYN likelihood score for macOS/iOS Darwin stack"},
	{Index: 32, Name: "tcp_ttl_distance", Tier: 1, Group: "1C", Interp: Whitebox, Summary: "Estimated hop count from initial TTL normalized by 32"},
	{Index: 33, Name: "has_tls_ctx", Tier: 1, Group: "1C", Interp: Whitebox, Summary: "1 if JA4 TLS fingerprint is available"},
	{Index: 34, Name: "tls_version_score", Tier: 1, Group: "1C", Interp: Whitebox, Summary: "Normalized TLS version score from JA4 prefix (TLS 1.3=1.0, 1.2=0.7, legacy<=0.3)"},
	{Index: 35, Name: "tls_alpn_h2_h3", Tier: 1, Group: "1C", Interp: Whitebox, Summary: "ALPN score from JA4 (h2/h3=1.0, h1=0.5, none=0.0)"},
	{Index: 36, Name: "tls_cipher_count_norm", Tier: 1, Group: "1C", Interp: Whitebox, Summary: "TLS cipher suite count from JA4 normalized by 20"},
	{Index: 37, Name: "tls_ext_count_norm", Tier: 1, Group: "1C", Interp: Whitebox, Summary: "TLS extension count from JA4 normalized by 20"},
	{Index: 38, Name: "cross_layer_header_mismatch", Tier: 1, Group: "1C", Interp: Whitebox, Summary: "1 if HTTP headers contradict each other or the User-Agent"},
	{Index: 39, Name: "cross_layer_tls_tcp_mismatch", Tier: 1, Group: "1C", Interp: Whitebox, Summary: "1 if TLS/JA4 or passive TCP OS contradicts the User-Agent"},

	// Tier 1 — Group 1D [40..47]: HTTP header-order Walsh-Hadamard spectrum (8d greybox)
	{Index: 40, Name: "http_order_wh_0", Tier: 1, Group: "1D", Interp: Greybox, Summary: "8-point Walsh-Hadamard component 0 of HTTP header order profile"},
	{Index: 41, Name: "http_order_wh_1", Tier: 1, Group: "1D", Interp: Greybox, Summary: "8-point Walsh-Hadamard component 1 of HTTP header order profile"},
	{Index: 42, Name: "http_order_wh_2", Tier: 1, Group: "1D", Interp: Greybox, Summary: "8-point Walsh-Hadamard component 2 of HTTP header order profile"},
	{Index: 43, Name: "http_order_wh_3", Tier: 1, Group: "1D", Interp: Greybox, Summary: "8-point Walsh-Hadamard component 3 of HTTP header order profile"},
	{Index: 44, Name: "http_order_wh_4", Tier: 1, Group: "1D", Interp: Greybox, Summary: "8-point Walsh-Hadamard component 4 of HTTP header order profile"},
	{Index: 45, Name: "http_order_wh_5", Tier: 1, Group: "1D", Interp: Greybox, Summary: "8-point Walsh-Hadamard component 5 of HTTP header order profile"},
	{Index: 46, Name: "http_order_wh_6", Tier: 1, Group: "1D", Interp: Greybox, Summary: "8-point Walsh-Hadamard component 6 of HTTP header order profile"},
	{Index: 47, Name: "http_order_wh_7", Tier: 1, Group: "1D", Interp: Greybox, Summary: "8-point Walsh-Hadamard component 7 of HTTP header order profile"},

	// Tier 1 — Group 1E [48..63]: L4/TLS/L7 SplitMix64 signed feature hash sketch (16d opaque)
	{Index: 48, Name: "transport_l7_sketch_0", Tier: 1, Group: "1E", Interp: Opaque, Summary: "L2-normalized SplitMix64 signed L4/TLS/L7 feature sketch bucket 0"},
	{Index: 49, Name: "transport_l7_sketch_1", Tier: 1, Group: "1E", Interp: Opaque, Summary: "L2-normalized SplitMix64 signed L4/TLS/L7 feature sketch bucket 1"},
	{Index: 50, Name: "transport_l7_sketch_2", Tier: 1, Group: "1E", Interp: Opaque, Summary: "L2-normalized SplitMix64 signed L4/TLS/L7 feature sketch bucket 2"},
	{Index: 51, Name: "transport_l7_sketch_3", Tier: 1, Group: "1E", Interp: Opaque, Summary: "L2-normalized SplitMix64 signed L4/TLS/L7 feature sketch bucket 3"},
	{Index: 52, Name: "transport_l7_sketch_4", Tier: 1, Group: "1E", Interp: Opaque, Summary: "L2-normalized SplitMix64 signed L4/TLS/L7 feature sketch bucket 4"},
	{Index: 53, Name: "transport_l7_sketch_5", Tier: 1, Group: "1E", Interp: Opaque, Summary: "L2-normalized SplitMix64 signed L4/TLS/L7 feature sketch bucket 5"},
	{Index: 54, Name: "transport_l7_sketch_6", Tier: 1, Group: "1E", Interp: Opaque, Summary: "L2-normalized SplitMix64 signed L4/TLS/L7 feature sketch bucket 6"},
	{Index: 55, Name: "transport_l7_sketch_7", Tier: 1, Group: "1E", Interp: Opaque, Summary: "L2-normalized SplitMix64 signed L4/TLS/L7 feature sketch bucket 7"},
	{Index: 56, Name: "transport_l7_sketch_8", Tier: 1, Group: "1E", Interp: Opaque, Summary: "L2-normalized SplitMix64 signed L4/TLS/L7 feature sketch bucket 8"},
	{Index: 57, Name: "transport_l7_sketch_9", Tier: 1, Group: "1E", Interp: Opaque, Summary: "L2-normalized SplitMix64 signed L4/TLS/L7 feature sketch bucket 9"},
	{Index: 58, Name: "transport_l7_sketch_10", Tier: 1, Group: "1E", Interp: Opaque, Summary: "L2-normalized SplitMix64 signed L4/TLS/L7 feature sketch bucket 10"},
	{Index: 59, Name: "transport_l7_sketch_11", Tier: 1, Group: "1E", Interp: Opaque, Summary: "L2-normalized SplitMix64 signed L4/TLS/L7 feature sketch bucket 11"},
	{Index: 60, Name: "transport_l7_sketch_12", Tier: 1, Group: "1E", Interp: Opaque, Summary: "L2-normalized SplitMix64 signed L4/TLS/L7 feature sketch bucket 12"},
	{Index: 61, Name: "transport_l7_sketch_13", Tier: 1, Group: "1E", Interp: Opaque, Summary: "L2-normalized SplitMix64 signed L4/TLS/L7 feature sketch bucket 13"},
	{Index: 62, Name: "transport_l7_sketch_14", Tier: 1, Group: "1E", Interp: Opaque, Summary: "L2-normalized SplitMix64 signed L4/TLS/L7 feature sketch bucket 14"},
	{Index: 63, Name: "transport_l7_sketch_15", Tier: 1, Group: "1E", Interp: Opaque, Summary: "L2-normalized SplitMix64 signed L4/TLS/L7 feature sketch bucket 15"},

	// Tier 2 — Group 2A [64..79]: Browser & identity context (16d whitebox)
	{Index: 64, Name: "has_browser_ctx", Tier: 2, Group: "2A", Interp: Whitebox, Summary: "1 if browser fingerprint or locale/timezone context is present"},
	{Index: 65, Name: "fp_coverage_ratio", Tier: 2, Group: "2A", Interp: Whitebox, Summary: "Fraction of the 24 non-optional browser fingerprint features present"},
	{Index: 66, Name: "fp_stable_coverage", Tier: 2, Group: "2A", Interp: Whitebox, Summary: "Fraction of the 9 weight-3 hardware/system features present"},
	{Index: 67, Name: "fp_missing_graphics", Tier: 2, Group: "2A", Interp: Whitebox, Summary: "Fraction of graphics features (gl, gp, gx, cv) missing when browser context exists"},
	{Index: 68, Name: "fp_missing_audio", Tier: 2, Group: "2A", Interp: Whitebox, Summary: "1 if audio feature (au) is missing when browser context exists"},
	{Index: 69, Name: "fp_missing_fonts", Tier: 2, Group: "2A", Interp: Whitebox, Summary: "1 if fonts feature (ft) is missing when browser context exists"},
	{Index: 70, Name: "fp_missing_hardware", Tier: 2, Group: "2A", Interp: Whitebox, Summary: "Fraction of hardware features (hc, dm, pf) missing when browser context exists"},
	{Index: 71, Name: "fp_missing_intl_tz", Tier: 2, Group: "2A", Interp: Whitebox, Summary: "Fraction of Intl/timezone features (tz, to, it) missing when browser context exists"},
	{Index: 72, Name: "fp_locale_tz_mismatch", Tier: 2, Group: "2A", Interp: Whitebox, Summary: "1 if browser timezone geographically contradicts advertised locale"},
	{Index: 73, Name: "has_device_cookie", Tier: 2, Group: "2A", Interp: Whitebox, Summary: "1 if a persistent device identity cookie was presented"},
	{Index: 74, Name: "device_age_norm", Tier: 2, Group: "2A", Interp: Whitebox, Summary: "Log-scaled device cookie age normalized against 30 days"},
	{Index: 75, Name: "has_local_copy_restore", Tier: 2, Group: "2A", Interp: Whitebox, Summary: "1 if device identity was restored from local storage/IndexedDB copy"},
	{Index: 76, Name: "has_verified_subject", Tier: 2, Group: "2A", Interp: Whitebox, Summary: "1 if request carries a verified authenticated account subject"},
	{Index: 77, Name: "is_shared_network", Tier: 2, Group: "2A", Interp: Whitebox, Summary: "1 if client IP is classified as a shared egress/CGNAT network"},
	{Index: 78, Name: "is_busy_egress", Tier: 2, Group: "2A", Interp: Whitebox, Summary: "1 if client IP is currently flagged as a busy egress"},
	{Index: 79, Name: "is_twin_split", Tier: 2, Group: "2A", Interp: Whitebox, Summary: "1 if device cookie was cloned/split across distinct browser fingerprints"},

	// Tier 2 — Group 2B [80..95]: Deep Anti-FP & behavior/graph risk primitives (16d whitebox)
	{Index: 80, Name: "antifp_canvas_noise", Tier: 2, Group: "2B", Interp: Whitebox, Summary: "1 if canvas randomization/noise injection was detected"},
	{Index: 81, Name: "antifp_env_mismatch", Tier: 2, Group: "2B", Interp: Whitebox, Summary: "1 if JS runtime environment properties or the JS engine contradict the User-Agent"},
	{Index: 82, Name: "antifp_worker_mismatch", Tier: 2, Group: "2B", Interp: Whitebox, Summary: "1 if Web Worker properties contradict the main window"},
	{Index: 83, Name: "antifp_proto_tamper", Tier: 2, Group: "2B", Interp: Whitebox, Summary: "1 if native browser API prototypes appear tampered or proxied"},
	{Index: 84, Name: "antifp_fingerprint_churn", Tier: 2, Group: "2B", Interp: Whitebox, Summary: "Normalized fingerprint churn intensity from signal or churn count"},
	{Index: 85, Name: "antifp_webdriver", Tier: 2, Group: "2B", Interp: Whitebox, Summary: "1 if navigator.webdriver is set or pointer/key input looks automated"},
	{Index: 86, Name: "antifp_chrome_inconsistent", Tier: 2, Group: "2B", Interp: Whitebox, Summary: "1 if Chromium runtime object consistency check failed"},
	{Index: 87, Name: "antifp_gpu_os_mismatch", Tier: 2, Group: "2B", Interp: Whitebox, Summary: "1 if WebGL GPU renderer contradicts the advertised OS"},
	{Index: 88, Name: "behavior_bot_cadence", Tier: 2, Group: "2B", Interp: Whitebox, Summary: "1 if automated/periodic request cadence signal is present"},
	{Index: 89, Name: "behavior_cadence_cv_inv", Tier: 2, Group: "2B", Interp: Whitebox, Summary: "Inverse cadence coefficient of variation (higher = more mechanical timing)"},
	{Index: 90, Name: "graph_linked_accounts_norm", Tier: 2, Group: "2B", Interp: Whitebox, Summary: "Co-occurring linked account count normalized by 5"},
	{Index: 91, Name: "graph_linked_ips_norm", Tier: 2, Group: "2B", Interp: Whitebox, Summary: "Co-occurring linked IP count normalized by 10"},
	{Index: 92, Name: "history_prior_bans_norm", Tier: 2, Group: "2B", Interp: Whitebox, Summary: "Prior ban count normalized by 3"},
	{Index: 93, Name: "history_is_flagged", Tier: 2, Group: "2B", Interp: Whitebox, Summary: "1 if entity has an active risk flag"},
	{Index: 94, Name: "new_id_on_busy_egress", Tier: 2, Group: "2B", Interp: Whitebox, Summary: "1 if a brand-new identity arrived on a busy shared egress"},
	{Index: 95, Name: "antifp_composite_severity", Tier: 2, Group: "2B", Interp: Whitebox, Summary: "Composite anti-fingerprint anomaly severity score in [0,1]"},

	// Tier 2 — Group 2C [96..103]: Browser feature missingness/stability Walsh-Hadamard spectrum (8d greybox)
	{Index: 96, Name: "fp_pattern_wh_0", Tier: 2, Group: "2C", Interp: Greybox, Summary: "8-point Walsh-Hadamard component 0 of browser feature presence/stability"},
	{Index: 97, Name: "fp_pattern_wh_1", Tier: 2, Group: "2C", Interp: Greybox, Summary: "8-point Walsh-Hadamard component 1 of browser feature presence/stability"},
	{Index: 98, Name: "fp_pattern_wh_2", Tier: 2, Group: "2C", Interp: Greybox, Summary: "8-point Walsh-Hadamard component 2 of browser feature presence/stability"},
	{Index: 99, Name: "fp_pattern_wh_3", Tier: 2, Group: "2C", Interp: Greybox, Summary: "8-point Walsh-Hadamard component 3 of browser feature presence/stability"},
	{Index: 100, Name: "fp_pattern_wh_4", Tier: 2, Group: "2C", Interp: Greybox, Summary: "8-point Walsh-Hadamard component 4 of browser feature presence/stability"},
	{Index: 101, Name: "fp_pattern_wh_5", Tier: 2, Group: "2C", Interp: Greybox, Summary: "8-point Walsh-Hadamard component 5 of browser feature presence/stability"},
	{Index: 102, Name: "fp_pattern_wh_6", Tier: 2, Group: "2C", Interp: Greybox, Summary: "8-point Walsh-Hadamard component 6 of browser feature presence/stability"},
	{Index: 103, Name: "fp_pattern_wh_7", Tier: 2, Group: "2C", Interp: Greybox, Summary: "8-point Walsh-Hadamard component 7 of browser feature presence/stability"},

	// Tier 2 — Group 2D [104..127]: Browser 24-feature SplitMix64 signed feature hash sketch (24d opaque)
	{Index: 104, Name: "browser_fp_sketch_0", Tier: 2, Group: "2D", Interp: Opaque, Summary: "L2-normalized SplitMix64 signed browser feature sketch bucket 0"},
	{Index: 105, Name: "browser_fp_sketch_1", Tier: 2, Group: "2D", Interp: Opaque, Summary: "L2-normalized SplitMix64 signed browser feature sketch bucket 1"},
	{Index: 106, Name: "browser_fp_sketch_2", Tier: 2, Group: "2D", Interp: Opaque, Summary: "L2-normalized SplitMix64 signed browser feature sketch bucket 2"},
	{Index: 107, Name: "browser_fp_sketch_3", Tier: 2, Group: "2D", Interp: Opaque, Summary: "L2-normalized SplitMix64 signed browser feature sketch bucket 3"},
	{Index: 108, Name: "browser_fp_sketch_4", Tier: 2, Group: "2D", Interp: Opaque, Summary: "L2-normalized SplitMix64 signed browser feature sketch bucket 4"},
	{Index: 109, Name: "browser_fp_sketch_5", Tier: 2, Group: "2D", Interp: Opaque, Summary: "L2-normalized SplitMix64 signed browser feature sketch bucket 5"},
	{Index: 110, Name: "browser_fp_sketch_6", Tier: 2, Group: "2D", Interp: Opaque, Summary: "L2-normalized SplitMix64 signed browser feature sketch bucket 6"},
	{Index: 111, Name: "browser_fp_sketch_7", Tier: 2, Group: "2D", Interp: Opaque, Summary: "L2-normalized SplitMix64 signed browser feature sketch bucket 7"},
	{Index: 112, Name: "browser_fp_sketch_8", Tier: 2, Group: "2D", Interp: Opaque, Summary: "L2-normalized SplitMix64 signed browser feature sketch bucket 8"},
	{Index: 113, Name: "browser_fp_sketch_9", Tier: 2, Group: "2D", Interp: Opaque, Summary: "L2-normalized SplitMix64 signed browser feature sketch bucket 9"},
	{Index: 114, Name: "browser_fp_sketch_10", Tier: 2, Group: "2D", Interp: Opaque, Summary: "L2-normalized SplitMix64 signed browser feature sketch bucket 10"},
	{Index: 115, Name: "browser_fp_sketch_11", Tier: 2, Group: "2D", Interp: Opaque, Summary: "L2-normalized SplitMix64 signed browser feature sketch bucket 11"},
	{Index: 116, Name: "browser_fp_sketch_12", Tier: 2, Group: "2D", Interp: Opaque, Summary: "L2-normalized SplitMix64 signed browser feature sketch bucket 12"},
	{Index: 117, Name: "browser_fp_sketch_13", Tier: 2, Group: "2D", Interp: Opaque, Summary: "L2-normalized SplitMix64 signed browser feature sketch bucket 13"},
	{Index: 118, Name: "browser_fp_sketch_14", Tier: 2, Group: "2D", Interp: Opaque, Summary: "L2-normalized SplitMix64 signed browser feature sketch bucket 14"},
	{Index: 119, Name: "browser_fp_sketch_15", Tier: 2, Group: "2D", Interp: Opaque, Summary: "L2-normalized SplitMix64 signed browser feature sketch bucket 15"},
	{Index: 120, Name: "browser_fp_sketch_16", Tier: 2, Group: "2D", Interp: Opaque, Summary: "L2-normalized SplitMix64 signed browser feature sketch bucket 16"},
	{Index: 121, Name: "browser_fp_sketch_17", Tier: 2, Group: "2D", Interp: Opaque, Summary: "L2-normalized SplitMix64 signed browser feature sketch bucket 17"},
	{Index: 122, Name: "browser_fp_sketch_18", Tier: 2, Group: "2D", Interp: Opaque, Summary: "L2-normalized SplitMix64 signed browser feature sketch bucket 18"},
	{Index: 123, Name: "browser_fp_sketch_19", Tier: 2, Group: "2D", Interp: Opaque, Summary: "L2-normalized SplitMix64 signed browser feature sketch bucket 19"},
	{Index: 124, Name: "browser_fp_sketch_20", Tier: 2, Group: "2D", Interp: Opaque, Summary: "L2-normalized SplitMix64 signed browser feature sketch bucket 20"},
	{Index: 125, Name: "browser_fp_sketch_21", Tier: 2, Group: "2D", Interp: Opaque, Summary: "L2-normalized SplitMix64 signed browser feature sketch bucket 21"},
	{Index: 126, Name: "browser_fp_sketch_22", Tier: 2, Group: "2D", Interp: Opaque, Summary: "L2-normalized SplitMix64 signed browser feature sketch bucket 22"},
	{Index: 127, Name: "browser_fp_sketch_23", Tier: 2, Group: "2D", Interp: Opaque, Summary: "L2-normalized SplitMix64 signed browser feature sketch bucket 23"},
}

// AllDimSpecs returns a copy of all 128 dimension specifications in index order (0..127).
func AllDimSpecs() []DimSpec {
	out := make([]DimSpec, Dim128)
	copy(out, allDimSpecs[:])
	return out
}

# Entity Vector Dimensions (`EVec64 ⊂ EVec128`)

`opentivec/vec` encodes every visitor observation into a fixed-size, pure-Go, zero-CGO Matryoshka vector:

- **Tier 1 (`EVec64`, indices `0..63`)**: Server-side, zero-JS signals available on the first HTTP request (User-Agent, HTTP/JA4H headers, passive TCP/JA4T, TLS/JA4, cross-layer consistency, HTTP header-order Walsh-Hadamard spectrum, and L4/TLS/L7 signed feature sketch).
- **Tier 2 (`EVec128`, indices `64..127`)**: Browser fingerprint coverage & stability, identity/network context, deep anti-fingerprint & behavioral/graph risk primitives, browser feature Walsh-Hadamard spectrum, and 24-feature signed sketch.

## Mathematical Guarantees

1. **Strict Prefix Identity**: `Extract128(in).To64() == Extract64(in)` bit-for-bit.
2. **Tier-Local L2 Scaling**: `TierUnit128` normalizes `[0..63]` and `[64..127]` independently. An all-zero tier remains all-zero.
3. **Active-Subspace Cosine**: `ActiveCosine(a, b)` averages cosine similarity only across 64-dim tiers where **both** vectors have non-zero energy, eliminating `1/sqrt(2)` norm dilution when comparing 64d-only requests against 128d browser vectors.
4. **Deterministic Spectral & Hash Projections**:
   - Greybox groups (`1D`, `2C`) apply an orthonormal 8-point Walsh-Hadamard transform (`1/sqrt(8)` scaling) + L2 normalization.
   - Opaque groups (`1E`, `2D`) apply SplitMix64 signed feature hashing + unit L2 normalization.

## Interpretability Breakdown

| Tier | Whitebox | Greybox | Opaque | Total |
| --- | ---: | ---: | ---: | ---: |
| Tier 1 (`EVec64`, `0..63`) | 40 (62.50%) | 8 (12.50%) | 16 (25.00%) | 64 |
| Tier 2 (`EVec128`, `64..127`) | 32 (50.00%) | 8 (12.50%) | 24 (37.50%) | 64 |
| **Total (`0..127`)** | **72 (56.25%)** | **16 (12.50%)** | **40 (31.25%)** | **128** |

## Complete Dimension Table

> Single Source of Truth: `vec/dims_test.go` (`TestDimensionDocSync`) verifies that every row below matches `AllDimSpecs()` in index, name, and interpretability.

### Tier 1 — `EVec64` (`0..63`, Server-Side Zero-JS)

#### Group 1A (`0..15`): UA & Client Family

| Index | Name | Interp | Description |
| --- | --- | --- | --- |
| `0` | `has_ua` | `whitebox` | 1 if non-empty User-Agent header is present |
| `1` | `ua_browser_chrome` | `whitebox` | 1 if User-Agent indicates Chrome/Chromium (excluding Edge/Headless) |
| `2` | `ua_browser_firefox` | `whitebox` | 1 if User-Agent indicates Firefox |
| `3` | `ua_browser_safari` | `whitebox` | 1 if User-Agent indicates Safari |
| `4` | `ua_browser_edge` | `whitebox` | 1 if User-Agent indicates Microsoft Edge |
| `5` | `ua_browser_webview` | `whitebox` | 1 if User-Agent indicates an in-app mobile WebView |
| `6` | `ua_os_windows` | `whitebox` | 1 if User-Agent indicates Windows |
| `7` | `ua_os_macos` | `whitebox` | 1 if User-Agent indicates macOS |
| `8` | `ua_os_linux` | `whitebox` | 1 if User-Agent indicates desktop Linux |
| `9` | `ua_os_android` | `whitebox` | 1 if User-Agent indicates Android |
| `10` | `ua_os_ios` | `whitebox` | 1 if User-Agent indicates iOS/iPadOS |
| `11` | `ua_is_mobile` | `whitebox` | 1 if User-Agent indicates a mobile/tablet device or a native mobile app HTTP stack |
| `12` | `ua_is_good_bot` | `whitebox` | 1 if User-Agent matches a known legitimate crawler or monitor |
| `13` | `ua_is_headless` | `whitebox` | 1 if User-Agent indicates a headless browser or automation driver |
| `14` | `ua_is_script_lib` | `whitebox` | 1 if User-Agent indicates a scripting/HTTP library (curl, Go, Python, etc.) |
| `15` | `ua_is_scanner` | `whitebox` | 1 if User-Agent indicates a security scanner or exploit tool |

#### Group 1B (`16..27`): HTTP / JA4H / Locale

| Index | Name | Interp | Description |
| --- | --- | --- | --- |
| `16` | `http_proto_version` | `whitebox` | Normalized HTTP version score (HTTP/1.0=0.25, 1.1=0.5, 2=0.85, 3=1.0) |
| `17` | `header_count_norm` | `whitebox` | HTTP header count normalized by 20, clamped to [0,1] |
| `18` | `has_accept_lang` | `whitebox` | 1 if Accept-Language header is present |
| `19` | `accept_lang_count` | `whitebox` | Accept-Language entry count normalized by 5, clamped to [0,1] |
| `20` | `accept_lang_q_quality` | `whitebox` | 1 if Accept-Language includes explicit q= quality weights |
| `21` | `has_accept_encoding_br` | `whitebox` | 1 if Accept-Encoding advertises Brotli (br) support |
| `22` | `has_sec_fetch` | `whitebox` | 1 if any Sec-Fetch-* header is present |
| `23` | `has_sec_ch_ua` | `whitebox` | 1 if Sec-CH-UA client hint header is present |
| `24` | `has_cookie` | `whitebox` | 1 if Cookie header is present |
| `25` | `has_referer` | `whitebox` | 1 if Referer header is present |
| `26` | `has_origin` | `whitebox` | 1 if Origin header is present |
| `27` | `header_browser_completeness` | `whitebox` | Composite score [0,1] of standard browser HTTP header presence |

#### Group 1C (`28..39`): Passive TCP/JA4T, TLS/JA4 & Cross-Layer Consistency

| Index | Name | Interp | Description |
| --- | --- | --- | --- |
| `28` | `has_tcp_ctx` | `whitebox` | 1 if passive TCP/SYN metadata is available |
| `29` | `tcp_os_windows` | `whitebox` | Passive TCP/SYN likelihood score for Windows stack |
| `30` | `tcp_os_linux` | `whitebox` | Passive TCP/SYN likelihood score for Linux stack |
| `31` | `tcp_os_macos_ios` | `whitebox` | Passive TCP/SYN likelihood score for macOS/iOS Darwin stack |
| `32` | `tcp_ttl_distance` | `whitebox` | Estimated hop count from initial TTL normalized by 32 |
| `33` | `has_tls_ctx` | `whitebox` | 1 if JA4 TLS fingerprint is available |
| `34` | `tls_version_score` | `whitebox` | Normalized TLS version score from JA4 prefix (TLS 1.3=1.0, 1.2=0.7, legacy<=0.3) |
| `35` | `tls_alpn_h2_h3` | `whitebox` | ALPN score from JA4 (h2/h3=1.0, h1=0.5, none=0.0) |
| `36` | `tls_cipher_count_norm` | `whitebox` | TLS cipher suite count from JA4 normalized by 20 |
| `37` | `tls_ext_count_norm` | `whitebox` | TLS extension count from JA4 normalized by 20 |
| `38` | `cross_layer_header_mismatch` | `whitebox` | 1 if HTTP headers contradict each other or the User-Agent |
| `39` | `cross_layer_tls_tcp_mismatch` | `whitebox` | 1 if TLS/JA4 or passive TCP OS contradicts the User-Agent |

#### Group 1D (`40..47`): HTTP Header-Order Walsh-Hadamard Spectrum

| Index | Name | Interp | Description |
| --- | --- | --- | --- |
| `40` | `http_order_wh_0` | `greybox` | 8-point Walsh-Hadamard component 0 of HTTP header order profile |
| `41` | `http_order_wh_1` | `greybox` | 8-point Walsh-Hadamard component 1 of HTTP header order profile |
| `42` | `http_order_wh_2` | `greybox` | 8-point Walsh-Hadamard component 2 of HTTP header order profile |
| `43` | `http_order_wh_3` | `greybox` | 8-point Walsh-Hadamard component 3 of HTTP header order profile |
| `44` | `http_order_wh_4` | `greybox` | 8-point Walsh-Hadamard component 4 of HTTP header order profile |
| `45` | `http_order_wh_5` | `greybox` | 8-point Walsh-Hadamard component 5 of HTTP header order profile |
| `46` | `http_order_wh_6` | `greybox` | 8-point Walsh-Hadamard component 6 of HTTP header order profile |
| `47` | `http_order_wh_7` | `greybox` | 8-point Walsh-Hadamard component 7 of HTTP header order profile |

#### Group 1E (`48..63`): L4/TLS/L7 Signed Feature Hash Sketch

| Index | Name | Interp | Description |
| --- | --- | --- | --- |
| `48` | `transport_l7_sketch_0` | `opaque` | L2-normalized SplitMix64 signed L4/TLS/L7 feature sketch bucket 0 |
| `49` | `transport_l7_sketch_1` | `opaque` | L2-normalized SplitMix64 signed L4/TLS/L7 feature sketch bucket 1 |
| `50` | `transport_l7_sketch_2` | `opaque` | L2-normalized SplitMix64 signed L4/TLS/L7 feature sketch bucket 2 |
| `51` | `transport_l7_sketch_3` | `opaque` | L2-normalized SplitMix64 signed L4/TLS/L7 feature sketch bucket 3 |
| `52` | `transport_l7_sketch_4` | `opaque` | L2-normalized SplitMix64 signed L4/TLS/L7 feature sketch bucket 4 |
| `53` | `transport_l7_sketch_5` | `opaque` | L2-normalized SplitMix64 signed L4/TLS/L7 feature sketch bucket 5 |
| `54` | `transport_l7_sketch_6` | `opaque` | L2-normalized SplitMix64 signed L4/TLS/L7 feature sketch bucket 6 |
| `55` | `transport_l7_sketch_7` | `opaque` | L2-normalized SplitMix64 signed L4/TLS/L7 feature sketch bucket 7 |
| `56` | `transport_l7_sketch_8` | `opaque` | L2-normalized SplitMix64 signed L4/TLS/L7 feature sketch bucket 8 |
| `57` | `transport_l7_sketch_9` | `opaque` | L2-normalized SplitMix64 signed L4/TLS/L7 feature sketch bucket 9 |
| `58` | `transport_l7_sketch_10` | `opaque` | L2-normalized SplitMix64 signed L4/TLS/L7 feature sketch bucket 10 |
| `59` | `transport_l7_sketch_11` | `opaque` | L2-normalized SplitMix64 signed L4/TLS/L7 feature sketch bucket 11 |
| `60` | `transport_l7_sketch_12` | `opaque` | L2-normalized SplitMix64 signed L4/TLS/L7 feature sketch bucket 12 |
| `61` | `transport_l7_sketch_13` | `opaque` | L2-normalized SplitMix64 signed L4/TLS/L7 feature sketch bucket 13 |
| `62` | `transport_l7_sketch_14` | `opaque` | L2-normalized SplitMix64 signed L4/TLS/L7 feature sketch bucket 14 |
| `63` | `transport_l7_sketch_15` | `opaque` | L2-normalized SplitMix64 signed L4/TLS/L7 feature sketch bucket 15 |

### Tier 2 — `EVec128` (`64..127`, Browser Fingerprint + Anti-FP + Behavior/Graph)

#### Group 2A (`64..79`): Browser & Identity Context

| Index | Name | Interp | Description |
| --- | --- | --- | --- |
| `64` | `has_browser_ctx` | `whitebox` | 1 if browser fingerprint or locale/timezone context is present |
| `65` | `fp_coverage_ratio` | `whitebox` | Fraction of the 24 non-optional browser fingerprint features present |
| `66` | `fp_stable_coverage` | `whitebox` | Fraction of the 9 weight-3 hardware/system features present |
| `67` | `fp_missing_graphics` | `whitebox` | Fraction of graphics features (gl, gp, gx, cv) missing when browser context exists |
| `68` | `fp_missing_audio` | `whitebox` | 1 if audio feature (au) is missing when browser context exists |
| `69` | `fp_missing_fonts` | `whitebox` | 1 if fonts feature (ft) is missing when browser context exists |
| `70` | `fp_missing_hardware` | `whitebox` | Fraction of hardware features (hc, dm, pf) missing when browser context exists |
| `71` | `fp_missing_intl_tz` | `whitebox` | Fraction of Intl/timezone features (tz, to, it) missing when browser context exists |
| `72` | `fp_locale_tz_mismatch` | `whitebox` | 1 if browser timezone geographically contradicts advertised locale |
| `73` | `has_device_cookie` | `whitebox` | 1 if a persistent device identity cookie was presented |
| `74` | `device_age_norm` | `whitebox` | Log-scaled device cookie age normalized against 30 days |
| `75` | `has_local_copy_restore` | `whitebox` | 1 if device identity was restored from local storage/IndexedDB copy |
| `76` | `has_verified_subject` | `whitebox` | 1 if request carries a verified authenticated account subject |
| `77` | `is_shared_network` | `whitebox` | 1 if client IP is classified as a shared egress/CGNAT network |
| `78` | `is_busy_egress` | `whitebox` | 1 if client IP is currently flagged as a busy egress |
| `79` | `is_twin_split` | `whitebox` | 1 if device cookie was cloned/split across distinct browser fingerprints |

#### Group 2B (`80..95`): Deep Anti-FP & Behavior/Graph Risk Primitives

| Index | Name | Interp | Description |
| --- | --- | --- | --- |
| `80` | `antifp_canvas_noise` | `whitebox` | 1 if canvas randomization/noise injection was detected |
| `81` | `antifp_env_mismatch` | `whitebox` | 1 if JS runtime environment properties or the JS engine contradict the User-Agent |
| `82` | `antifp_worker_mismatch` | `whitebox` | 1 if Web Worker properties contradict the main window |
| `83` | `antifp_proto_tamper` | `whitebox` | 1 if native browser API prototypes appear tampered or proxied |
| `84` | `antifp_fingerprint_churn` | `whitebox` | Normalized fingerprint churn intensity from signal or churn count |
| `85` | `antifp_webdriver` | `whitebox` | 1 if navigator.webdriver is set or pointer/key input looks automated |
| `86` | `antifp_chrome_inconsistent` | `whitebox` | 1 if Chromium runtime object consistency check failed |
| `87` | `antifp_gpu_os_mismatch` | `whitebox` | 1 if WebGL GPU renderer contradicts the advertised OS |
| `88` | `behavior_bot_cadence` | `whitebox` | 1 if automated/periodic request cadence signal is present |
| `89` | `behavior_cadence_cv_inv` | `whitebox` | Inverse cadence coefficient of variation (higher = more mechanical timing) |
| `90` | `graph_linked_accounts_norm` | `whitebox` | Co-occurring linked account count normalized by 5 |
| `91` | `graph_linked_ips_norm` | `whitebox` | Co-occurring linked IP count normalized by 10 |
| `92` | `history_prior_bans_norm` | `whitebox` | Prior ban count normalized by 3 |
| `93` | `history_is_flagged` | `whitebox` | 1 if entity has an active risk flag |
| `94` | `new_id_on_busy_egress` | `whitebox` | 1 if a brand-new identity arrived on a busy shared egress |
| `95` | `antifp_composite_severity` | `whitebox` | Composite anti-fingerprint anomaly severity score in [0,1] |

#### Group 2C (`96..103`): Browser Feature Pattern Walsh-Hadamard Spectrum

| Index | Name | Interp | Description |
| --- | --- | --- | --- |
| `96` | `fp_pattern_wh_0` | `greybox` | 8-point Walsh-Hadamard component 0 of browser feature presence/stability |
| `97` | `fp_pattern_wh_1` | `greybox` | 8-point Walsh-Hadamard component 1 of browser feature presence/stability |
| `98` | `fp_pattern_wh_2` | `greybox` | 8-point Walsh-Hadamard component 2 of browser feature presence/stability |
| `99` | `fp_pattern_wh_3` | `greybox` | 8-point Walsh-Hadamard component 3 of browser feature presence/stability |
| `100` | `fp_pattern_wh_4` | `greybox` | 8-point Walsh-Hadamard component 4 of browser feature presence/stability |
| `101` | `fp_pattern_wh_5` | `greybox` | 8-point Walsh-Hadamard component 5 of browser feature presence/stability |
| `102` | `fp_pattern_wh_6` | `greybox` | 8-point Walsh-Hadamard component 6 of browser feature presence/stability |
| `103` | `fp_pattern_wh_7` | `greybox` | 8-point Walsh-Hadamard component 7 of browser feature presence/stability |

#### Group 2D (`104..127`): Browser 24-Feature Signed Feature Hash Sketch

| Index | Name | Interp | Description |
| --- | --- | --- | --- |
| `104` | `browser_fp_sketch_0` | `opaque` | L2-normalized SplitMix64 signed browser feature sketch bucket 0 |
| `105` | `browser_fp_sketch_1` | `opaque` | L2-normalized SplitMix64 signed browser feature sketch bucket 1 |
| `106` | `browser_fp_sketch_2` | `opaque` | L2-normalized SplitMix64 signed browser feature sketch bucket 2 |
| `107` | `browser_fp_sketch_3` | `opaque` | L2-normalized SplitMix64 signed browser feature sketch bucket 3 |
| `108` | `browser_fp_sketch_4` | `opaque` | L2-normalized SplitMix64 signed browser feature sketch bucket 4 |
| `109` | `browser_fp_sketch_5` | `opaque` | L2-normalized SplitMix64 signed browser feature sketch bucket 5 |
| `110` | `browser_fp_sketch_6` | `opaque` | L2-normalized SplitMix64 signed browser feature sketch bucket 6 |
| `111` | `browser_fp_sketch_7` | `opaque` | L2-normalized SplitMix64 signed browser feature sketch bucket 7 |
| `112` | `browser_fp_sketch_8` | `opaque` | L2-normalized SplitMix64 signed browser feature sketch bucket 8 |
| `113` | `browser_fp_sketch_9` | `opaque` | L2-normalized SplitMix64 signed browser feature sketch bucket 9 |
| `114` | `browser_fp_sketch_10` | `opaque` | L2-normalized SplitMix64 signed browser feature sketch bucket 10 |
| `115` | `browser_fp_sketch_11` | `opaque` | L2-normalized SplitMix64 signed browser feature sketch bucket 11 |
| `116` | `browser_fp_sketch_12` | `opaque` | L2-normalized SplitMix64 signed browser feature sketch bucket 12 |
| `117` | `browser_fp_sketch_13` | `opaque` | L2-normalized SplitMix64 signed browser feature sketch bucket 13 |
| `118` | `browser_fp_sketch_14` | `opaque` | L2-normalized SplitMix64 signed browser feature sketch bucket 14 |
| `119` | `browser_fp_sketch_15` | `opaque` | L2-normalized SplitMix64 signed browser feature sketch bucket 15 |
| `120` | `browser_fp_sketch_16` | `opaque` | L2-normalized SplitMix64 signed browser feature sketch bucket 16 |
| `121` | `browser_fp_sketch_17` | `opaque` | L2-normalized SplitMix64 signed browser feature sketch bucket 17 |
| `122` | `browser_fp_sketch_18` | `opaque` | L2-normalized SplitMix64 signed browser feature sketch bucket 18 |
| `123` | `browser_fp_sketch_19` | `opaque` | L2-normalized SplitMix64 signed browser feature sketch bucket 19 |
| `124` | `browser_fp_sketch_20` | `opaque` | L2-normalized SplitMix64 signed browser feature sketch bucket 20 |
| `125` | `browser_fp_sketch_21` | `opaque` | L2-normalized SplitMix64 signed browser feature sketch bucket 21 |
| `126` | `browser_fp_sketch_22` | `opaque` | L2-normalized SplitMix64 signed browser feature sketch bucket 22 |
| `127` | `browser_fp_sketch_23` | `opaque` | L2-normalized SplitMix64 signed browser feature sketch bucket 23 |

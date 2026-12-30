# OpenTIVec

**OpenTIVec** is a Go library and browser SDK for multi-dimensional visitor entity identification, resilient banning, and shared-network protection.

Instead of relying solely on IP addresses (which break under NAT/CGNAT and are trivial to rotate) or fragile browser cookies (which vanish on clear), OpenTIVec binds **verified accounts, signed device tokens, sessions, IPs, and 26-feature weighted browser fingerprints** into a unified entity graph.

## Key Capabilities

- **Multi-Dimensional Entity Identification**: Tracks visitors across four identifier tiers ordered by strength (`subject` > `device` > `session` > `ip`).
- **Weighted 26-Feature Fingerprint Tolerance**: Computes per-feature SHA-256 digests (`gl`, `gp`, `gx`, `ft`, `hc`, `dm`, `pf`, `mp`, `mc`, `cv`, `au`, `tz`, `to`, `it`, `vo`, `sr`, `wg`, `sv`, `sc`, `sa`, `cd`, `pr`, `tp`, `pt`, `lg`, `sq`) with stability weights (`3` hardware, `2` environment/settings, `1` display/window). A `0.82` similarity threshold tolerates external monitors, DPI scaling, and language changes while distinguishing different hardware.
- **Multi-Storage Device Persistence**: Issues HMAC-SHA256 signed `HttpOnly` device cookies (`otv_device`) backed by `localStorage` (`_otv_k`) and `IndexedDB` (`_otv_s`) copies so cleared cookies are restored seamlessly.
- **Twin-Device Splitting**: Handles identical OS/VM images on the same network safely. If a twin recovers a banned device's ID and the original browser later reappears with its older token, OpenTIVec splits the twin into a fresh device ID that still inherits the remaining ban TTL—preventing both false merges and replay-based ban evasion.
- **Busy-Egress & Shared-Network Protection**: Automatically detects shared networks (CGNAT, RFC1918, configured CIDRs, and busy egress IPs hosting multiple established devices). Protects established benign devices behind shared NAT while still constraining new/unverified identities.
- **Co-Occurrence Ban Spreading**: Links co-occurring identifiers (e.g., device ↔ account, device ↔ non-shared IP) so banning an entity automatically covers its associated identifiers, with automatic half-TTL scaling for IPs paired with stronger identifiers.
- **Multi-Layer Anti-Fingerprint & Behavioral Risk Signals**: Advisory detection across browser, HTTP, TLS, and timing layers—`canvas_noise`, `env_mismatch`, `worker_mismatch` (Web Worker cross-thread drift), `proto_tamper` (non-native API hooks), `webdriver` (`navigator.webdriver`), `chrome_inconsistent` (desktop Chrome UA without `window.chrome`), `gpu_os_mismatch` (WebGL renderer vs. OS contradiction), `engine_mismatch` (JavaScript engine or version vs. UA), `robotic_input` (pointer and key input that hands do not produce), `webrtc_mismatch` (web traffic and UDP leave through different networks, opt-in), `header_mismatch` (UA vs. Client Hints/headers), `tls_mismatch` (outdated TLS or missing ALPN vs. UA), `tls_client_mismatch` (the TLS client is not the Chrome or Edge that the UA names), `bot_cadence` (fixed-period robotic polling), and 24h `fingerprint_churn`—never auto-banning on its own.
- **Training data** uses scoped fingerprint hashes and digested identifiers. Keep free-form reasons and custom identifiers free of personal data. The operational store separately retains the device IDs needed for recovery.

## Installation

```bash
# Zero-dependency core module (engine, collect, collect/web, vec, infer, train, adaptive,
# telemetry, fingerprint, middleware, store/memory). The browser SDK now lives in
# collect/web (with web/ kept as a deprecated compatibility shim).
go get github.com/yaklang/opentivec

# Optional Redis backend (separate nested module so core users do not pull go-redis)
go get github.com/yaklang/opentivec/store/redis
```

## Quick Start (`net/http`)

### In-Memory Store (`store/memory`)

```go
package main

import (
	"log"
	"net/http"
	"time"

	"github.com/yaklang/opentivec"
	"github.com/yaklang/opentivec/middleware"
	"github.com/yaklang/opentivec/store/memory"
)

func main() {
	engine, err := opentivec.NewEngine(opentivec.Config{
		Secret: "replace-with-a-32-byte-random-secret",
		Store:  memory.New(),
		SubjectResolver: func(r *http.Request) string {
			// Return verified user ID from your auth middleware, or "" if anonymous.
			return r.Header.Get("X-Verified-User")
		},
	})
	if err != nil {
		log.Fatal(err)
	}

	otv := middleware.New(engine)

	mux := http.NewServeMux()
	otv.Mount(mux) // Registers GET /otv/collector.js and POST /otv/report

	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte(`<!doctype html><script src="/otv/collector.js"></script><h1>OK</h1>`))
	})

	// Example: ban the current visitor entity for 1 hour.
	mux.HandleFunc("/admin/ban-me", func(w http.ResponseWriter, r *http.Request) {
		entityID, err := engine.BanVisitor(r.Context(), r, "admin", "manual-ban", time.Hour)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		_, _ = w.Write([]byte("banned entity: " + entityID))
	})

	log.Fatal(http.ListenAndServe(":8080", otv.Middleware(mux)))
}
```

### Evaluation errors and hardening

`Handler.Middleware` allows a request when `Engine.Evaluate` returns an error, for example after a store timeout. Set `OnError` to log or count these errors. Set `FailClosed` to reject the affected requests with HTTP 503 instead:

```go
otv.OnError = func(r *http.Request, err error) { log.Printf("opentivec: %v", err) }
otv.FailClosed = true
otv.AllowedHosts = []string{"example.com", "*.app.example.com"} // 421 Misdirected Request otherwise
otv.ReportVerifier = collect.NewReportVerifier(secret)          // one-time context-bound PoW on /otv/report
```

- **Report challenges & bundled anti-fingerprint probes**: `collector.js` bundles static anti-fingerprint probes (`canvas_noise`, `env_mismatch`, `worker_mismatch`, `proto_tamper`, `webdriver`, `chrome_inconsistent`, `gpu_os_mismatch`, `engine_mismatch`) directly into the `finger` report so they do not depend on a separate `type:"abnormal"` request and attach atomically to the issued credential via `Engine.ReportSignalClaims`. Setting `Handler.ReportVerifier` requires each `finger` report to solve a statelessly issued, one-time, context-bound (owner, client IP, User-Agent, and opt-in JA4 cipher hash) adaptive proof-of-work covering both `f` and the bundled `signals`; it prevents post-solve tampering and replay and raises submission cost, though like any client-side telemetry it cannot prove an untrusted client ran the probes honestly. `AllowedHosts` rejects untrusted `Host` headers with HTTP 421 (exact hostnames also bound owner namespaces; wildcard patterns should be paired with `TenantResolver` when bounding owner cardinality).

### Redis Store (`store/redis`)

For multi-instance production deployments, swap `memory.New()` with the Redis backend:

```go
import (
	"github.com/redis/go-redis/v9"
	redisstore "github.com/yaklang/opentivec/store/redis"
)

rdb := redis.NewClient(&redis.Options{Addr: "127.0.0.1:6379"})
store := redisstore.New(rdb)
```

The Redis module requires Go 1.26. Credential registration and twin detection use a single-key Lua script. Allow `EVALSHA` and `EVAL` for the application's Redis account. New per-credential records use `dev:probation:` keys. Old device-only `dev:rec:` records expire under their existing TTL and do not carry over. Upgrade the engine and store together.

The Redis store also shares the client stack baselines behind `identity_drift` under `ident:base:` keys, so every instance judges an account or device by the same baseline, including after a restart. They expire after `Config.Resolver.Window` (default 30 minutes) without requests. With a store that does not implement `IdentityBaselineStore`, or while Redis cannot serve a baseline, each engine uses the baselines in its own memory.

## Architecture & Security Model

### Identifier Hierarchy & Ban Lifecycle

| Tier | Kind | Role |
|---|---|---|
| 1 | `subject` | Verified account ID (strongest; recovered across networks) |
| 2 | `device` | HMAC-signed `otv_device` cookie + multi-storage copy + 26-feature fingerprint recovery |
| 3 | `session` | Application or page session identifier |
| 4 | `ip` | Client IP (omitted on shared networks unless busy-egress or linked; half TTL when paired with stronger IDs) |

### 26-Feature Weighted Fingerprint

| Weight | Features | Purpose |
|---|---|---|
| **3** (Hardware / OS) | `gl`, `gp`, `gx`, `ft`, `hc`, `dm`, `pf`, `mp`, `mc` | GPU vendor/renderer, WebGL params & shader precision, fonts, CPU cores, memory, platform, Math quirks, media codecs |
| **2** (Settings / Runtime) | `cv`, `au`, `tz`, `to`, `it`, `vo`, `sr`, `wg`, `sv` | Canvas, OfflineAudioContext, timezone & DST offsets, Intl formatting, speech voices, vendor/productSub, WebGPU adapter, system major version & device model |
| **1** (Display / Window) | `sc`, `sa`, `cd`, `pr`, `tp`, `pt`, `lg`, `sq` | Screen size, available area, color depth, pixel ratio, touch points, pointer media queries, languages, storage quota |

- **Same-machine match**: weighted similarity `>= 0.82`, at least `3` matching weight-3 features, at least `10` common features, and fewer than `2` contradicting weight-3 features (`MaxStableMismatch = 2`). An omitted or zero `MaxStableMismatch` in custom or serialized profiles defaults to `2`; set a negative value (for example `-1`) to disable the stable-feature conflict veto.
- **Optional features**: many genuine browsers lack `wg` and `sv` (`fingerprint.Optional`), so they do not affect the missing-feature rate, and `EVec128` leaves them out to keep saved classifiers valid. Do not reuse these two codes for custom probes. Starting WebGPU can take seconds, so a page sends the adapter that an earlier page cached in `localStorage` (`_otv_g`). After its reports, a page without a cached answer from the last week asks for a new one. The cache is removed when local copies are disabled.
- **Upgrading from 24 features**: stored fingerprints stay comparable. An engine that loads a matcher trained on the 24-feature profile through `Config.Matcher` keeps that profile and ignores the new features. A learner checkpoint restores with its own profile unless `BaseProfile` says otherwise. `UpdateMatcher` rejects a matcher whose base profile differs from the engine's, so retrain it or set `Config.FingerprintProfile` to a profile without `wg` and `sv`.
- **Network recovery scope**: `/24` IPv4 (or `/48` IPv6) fingerprint recovery only serves **banned** devices and requires a unique candidate within the 7-day window. `Config.PreferBannedRecovery` changes the latter, see [Credential recovery](#credential-recovery).
- **Host-page isolation**: `collect/web/collector.js` wraps every probe and callback in `try/catch`, never mutates host globals or prototypes, and never inserts visible DOM nodes.
- **Multi-layer advisory signals**: Combines client-side deep probes (`canvas_noise`, `env_mismatch`, `worker_mismatch`, `proto_tamper`, `webdriver`, `chrome_inconsistent`, `gpu_os_mismatch`, `engine_mismatch`, `robotic_input`) with server-side cross-layer checks (`header_mismatch`, `tls_mismatch`, `tls_client_mismatch`, `bot_cadence`, `fingerprint_churn`). Signals surface on `Decision.Signals` and `SignalHandler` without triggering automatic bans. Client-side probes arrive on their own `/otv/report` request, so the engine remembers them per device credential for 24 hours (with fingerprint churn and the stored fingerprint's missing-feature rate) when the Store implements `DeviceRiskStore`, as `store/memory` and `store/redis` do. Later decisions on that credential carry them into `Decision.Signals` and trust vetoes; `canvas_noise`, `env_mismatch`, `worker_mismatch` and `proto_tamper` also feed risk scoring, while `webdriver`, `chrome_inconsistent`, `gpu_os_mismatch`, `engine_mismatch`, `robotic_input`, `webrtc_mismatch` and `tls_client_mismatch` have no risk dimension.

### Credential recovery

Use `Engine.ProcessFingerReport` to issue or restore a credential and record the observation in one operation. `RecordFingerprint` requires a matching signed cookie on the incoming request. For separate steps use `EnsureDeviceClaims` and pass its claims and source to `RecordFingerprintClaims`. Custom stores must accept the credential digest and both issue and expiry times in `MarkRecovered`.

An uncontested recovery can update the confirmed fingerprint after seven days. A confirmed conflict stays isolated until the signed credential expires. If registration fails or all 16 credential slots for that device are occupied, the client receives a fresh identity. The engine emits a recovery event only after the store accepts registration.

If several devices on the visitor's network match its fingerprint, recovery is ambiguous and the visitor gets a fresh identity. Set `Config.PreferBannedRecovery` to recover the banned one of them instead, or the one that reported last if several are banned. It stays ambiguous if a match belongs to the visitor's account. This setting is off by default and is **not suitable for shared egresses or identical-image offices**, because anyone who shares a `/24` or `/48` network and a fingerprint with a banned device, such as a user of an identical company computer, is taken for that device after clearing their cookies. It needs a store that implements `BannedRecoveryStore`, as both built-in stores do. `Store.RecoverFingerprint` itself does not change. Applications that call a store directly can use `RecoverBannedFingerprint`.

Set `Config.BannedViews` (needs `FingerprintViewStore`, implemented by both built-in stores) to preserve a single immutable pre-ban baseline anchor (`dev:fpv` in Redis, sharing the device's cluster hash slot with `dev:fp` and digest-bound timestamp metadata `dev:fpm`) when an actively banned device overwrites its fingerprint under a non-probation credential. Only a baseline whose recorded write timestamp strictly predates the active ban and whose content digest matches `dev:fpm` can become an anchor; devices with no prior baseline, post-ban reports, pre-upgrade baselines lacking metadata, or baselines overwritten by an older binary record an empty marker instead so post-ban reports cannot poison the anchor. Anchor validity is checked live against the device's ban pointer, unexpired entity, site-level lift mark (`ban:lifted:{site}:{entity}` in Redis — gateways that write `ban:lifted` markers filter `LookupBans` hits on that site separately), and any configured `ExternalBanChecker` (`WithExternalBanChecker`, e.g. for upper-layer scored-entity ban stores; external ban renewals sync TTL on the next fingerprint report). Storage TTL tracks the active ban's remaining lifetime and rebinds/extends automatically on ban renewal, entity merge/takeover, or secondary active scope bans only while an existing binding remains live — dead or lifted anchors never resurrect on re-ban. Lifting a tenant ban on one site invalidates the anchor on that site immediately while keeping it valid on other sites. Anchor recoveries carry `View: "anchor"` in `RecoverEvent` telemetry and are excluded from offline hard-negative training pairs. Ordinary `Evaluate` requests incur zero extra Redis commands or round-trips.

Set `Config.ReportRecoveryAmbiguity` (enabled automatically with `Config.BannedViews`, needs `FingerprintViewStore`) to emit an advisory `recovery_ambiguous` signal to `SignalHandler` whenever fingerprint recovery matches multiple distinct devices including at least one flagged or actively banned device and declines to merge identities. The signal carries only bounded counts (`matched_candidates`, `flagged_candidates`, `truncated`), is expected in identical-image offices, and is strictly for logging/observability (it never adds score, vetoes trust, or triggers automatic bans).

To harden shared-NAT detection against idle cookie farms on dedicated IPs, `Engine` excludes devices carrying adversarial trust-veto signals, active fingerprint churn, unknown signal state, or recent ban history (including devices aged between `BusyEgressDeviceAge` and `TrustConfig.MinDeviceAge`, or vetoed before checking `Flagged`) from activating `BusyEgress`. Set `Config.BusyEgressMinIntervals >= 2` (with optional `Config.BusyEgressActivityInterval`, needs `EgressActivityStore`, default off) to require each device to show activity across multiple distinct time intervals within `BusyEgressWindow` before counting toward `BusyEgressThreshold` (separating raw seen devices from active devices via `Engine.EgressStats`; because buckets align to fixed intervals, `min=2` only guarantees crossing one bucket boundary, so set `>= 3` to require at least one full interval of elapsed activity), set `Config.BusyEgressRequireFingerprint` (needs `DeviceRiskStore`, default off) to require a stored baseline fingerprint with at least `MinCommon` required profile features and at most 50% missing required features (custom profiles with fewer than 10 required features should lower `Profile.MinCommon` accordingly), and optionally set `Config.BusyEgressDeduplicateFingerprint` (needs `DeviceRiskStore` and `EgressDeduplicationStore`, default off; not suitable for identical-image anonymous offices or homogeneous mobile fleets) to collapse anonymous cookies sharing an identical stored fingerprint into one egress slot while preserving per-device identity tracking (so one device rotating features or accounts cannot inflate counts) and keeping distinct verified subjects separate. Similarly, set `Config.Trust.RequireFingerprint` (needs `DeviceRiskStore`, default off) to prevent empty or optional-only device cookies from earning device-age trust, and optionally pair it with `Config.Trust.MaxFeatureMissingRate` in `(0, 1]` to reject sparse fingerprints once required features are present. `BusyEgress` continues to spare established pre-ban devices from collateral IP-only bans on shared egresses while never exempting device- or account-level bans.

With `CookieDomains`, subdomains share a device token while each host keeps its own bans and fingerprints, unless `TenantResolver` returns a common tenant. When a shared device reports its fingerprint to a host that has none for it, the engine first runs the same recovery as for a visitor without a token. If that finds a flagged device of the host, the host uses the recovered identity in a host-only cookie and the parent domain cookie stays unchanged. The recovered identity also takes over active bans of the shared device on that host. If the recovery cannot be registered, the shared device takes over the active bans of the flagged device there instead. Until a shared device has a fingerprint on a host, `Decision.DeviceIssued` is zero there and its age earns no trust, so call `ProcessFingerReport` on each host that relies on device trust. This needs a store that implements `DeviceRiskStore`, as both built-in stores do.

## Extensibility

OpenTIVec exposes extension hooks for custom identifiers, ban-spreading rules, non-browser fingerprint profiles, exemptions, and browser probes:

```go
policy := opentivec.DefaultSpreadPolicy()
policy.Edges["api_key"] = []string{opentivec.KindIP}
policy.LinkRules = append(policy.LinkRules, opentivec.LinkRule{
	From:            "api_key",
	To:              opentivec.KindIP,
	TTL:             24 * time.Hour,
	SkipIfSharedNet: true,
})

profile := fingerprint.DefaultBrowserProfile().WithFeatures(map[string]int{
	"x1": 3, // custom high-stability browser probe
})

engine, _ := opentivec.NewEngine(opentivec.Config{
	Secret:             secret,
	Store:              store,
	FingerprintProfile: profile,
	SpreadPolicy:       &policy,
	IdentifierExtractors: []opentivec.IdentifierExtractor{
		func(r *http.Request) []opentivec.Identifier {
			key := r.Header.Get("X-API-Key")
			if key == "" {
				return nil
			}
			d := opentivec.IdentityDigest(secret, "api_key", key)
			return []opentivec.Identifier{{Kind: "api_key", Digest: d, Label: d[:8]}}
		},
	},
	ExemptFunc: func(r *http.Request, d *opentivec.Decision) string {
		if r.Header.Get("X-Verified-Crawler") == "1" {
			return "verified_crawler" // Decision.Allowed=true, Decision.Hits preserved for audit
		}
		return ""
	},
})
```

### Decrypted connections

With `Config.JA4Resolver` set, `tls_client_mismatch` tells that the cipher suites are not those of the desktop Chrome or Edge that the User-Agent names. Usually antivirus software or a company proxy decrypts the visitor's traffic, or another program claims to be a browser. A company policy that removes cipher suites looks the same. Ordinary users cause it, so this signal does not veto trust. It relies on cipher suites that Chromium has kept from version 93 to 159. For newer versions it also needs `Config.H2FingerprintResolver` and an HTTP/2 window that is not Chromium's. The JA4 has to come from the visitor's own connection: behind a CDN, use the one that the CDN reports.

### Automated input and proxied visitors

`collector.js` watches mouse and keyboard events for input that hands do not produce: three clicks in a row at new places without moving there, or two stretches of straight movement in equal steps. Keys released within 2 ms add to one click and one stretch or two of either, but prove nothing alone, because barcode scanners type like that. Evidence more than ten seconds apart does not add up. It reports `robotic_input` with these counts at most once per page. Positions and keys never leave the page, and touch input and events created by scripts are ignored. Voice control, remote desktops and other tools that move the pointer for a person can look the same. The signal therefore only withholds trust, it does not change the visitor class, and you should not block on it alone.

`webrtc_mismatch` needs a STUN server, because only UDP traffic shows the address that a web-only proxy hides. Run the built-in one and tell the handler its public address:

```go
pc, err := net.ListenPacket("udp", ":3478")
if err != nil {
	log.Fatal(err)
}
stun := collect.NewSTUNVerifier(secret)
go func() { log.Printf("STUN stopped: %v", stun.Serve(pc)) }()

otv.STUNServer = "example.com:3478"
otv.STUNVerifier = stun // optional: proves the UDP exit belongs to this session via a TURN 401 challenge (no relay)
```

The engine compares networks (/24 for IPv4, /48 for IPv6), and only global unicast addresses of the same IP version that are not private, carrier-grade NAT or in `Config.SharedCIDRs`. Behind a reverse proxy or CDN, set `Config.ClientIPResolver`, or its own address is compared and visitors seem to use a proxy. Set `STUNServer` before `Mount`. Split-tunnel VPNs and carriers with several egress networks cause a mismatch too, so this signal does not veto trust. The address comes from the browser, which can send any value: treat it as a hint and never ban the `webrtc_ip` in the signal detail, or a visitor can get someone else banned. It reveals the visitor's address behind such a proxy to you; check your privacy obligations before enabling it.

The same STUN server helps to notice a visitor who switches browsers or clears storage. Each browser gets its own device identity, because two browser engines on one computer share few fingerprint features. `Engine.LinkMachine` (and `Engine.LinkMachines`) looks for other identities that reported the same STUN address (/64 for IPv6) within seven days and satisfy `fingerprint.SameMachine` (platform, time zone, screen size and pixel ratio, plus `Matcher.Same` when both share the same browser vendor `sr`). When the engine uses the unmodified default 26-feature browser profile without a learned model matcher, `LinkMachines` also checks `fingerprint.SameMachineBuild` (same engine family and core hardware/rendering across distinct browser shells or builds such as Chrome and WeChat/Edge, including across a laptop screen and an external monitor) and `fingerprint.SameHardware` (core hardware, input `tp`/`pt` and audio stack across time zone, language, monitor or scale changes), without disturbing standard `SameMachine` matches or bypassing custom `FingerprintProfile` / `Matcher` policies. Note that two mobile devices of the same chip family with different screen sizes can share those hashed hardware digests. This also works when only one of the browsers uses a web proxy. The handler calls it for every STUN report when the Store implements `MachineStore`, as `store/memory` and `store/redis` do, and passes a match to `SignalHandler` as `possible_same_machine` with the other identity in `Detail["device_id"]`:

```go
SignalHandler: func(ctx context.Context, r *http.Request, s opentivec.Signal) {
	if s.Name == opentivec.SignalPossibleSameMachine {
		log.Printf("%s and %s may be one machine", s.DeviceID, s.Detail["device_id"])
		return // not an anomaly
	}
	// ...
}
```

It never merges identities, spreads bans, changes trust or risk, or appears in `Decision.Signals`. Two equal computers behind one router look the same, and without `STUNVerifier` a visitor can self-report any address. Setting `STUNVerifier` verifies that a browser holding the one-time credential sent UDP traffic from that address (without allocating relay ports), blocking blind address claims from other networks, though a third-party site that induces a victim's browser to use its credential could still obtain a match. Do not ban on it, and be careful before showing the result to visitors. `STUNVerifier` keeps challenge state in process memory, so multi-instance deployments must route a session's HTTP report and UDP STUN traffic to the same instance. Shared, private, busy and carrier-grade NAT addresses are skipped, and so are addresses with 64 or more identities. An account that signs in from both browsers is the reliable link.

`ListenPacket("udp", ":3478")` listens on every interface, and `ServeSTUN` answers anyone. Like every UDP service it can be made to answer a forged sender: plain `ServeSTUN` sends at most 44 bytes per request of at least 20, while `STUNVerifier.Serve` requires a valid `REQUESTED-TRANSPORT` attribute (at least 28 bytes) and replies with an 80-byte 401 challenge. Rate-limit the port in your firewall if that matters to you.

To register custom browser probes before loading `/otv/collector.js`, assign sync or async functions to `window.__otv_probes` (each return value is SHA-256 hashed to 8 hex chars and isolated in `try/catch`):

```html
<script>
  window.__otv_probes = {
    x1: () => navigator.webdriver ? "1" : "0",
  };
</script>
<script src="/otv/collector.js"></script>
```

## Visitor Entity Vectors (`vec`) & Type Classification

The `vec` subpackage (`github.com/yaklang/opentivec/vec`) encodes every visitor observation into a fixed-layout **128-dimensional Matryoshka entity vector** (`EVec64 ⊂ EVec128`), where the leading 64 dimensions (`EVec64`) capture compact cross-layer identity, transport, and risk features for fast indexing and similarity search, and the full 128 dimensions (`EVec128`) add fine-grained behavioral, fingerprint-stability, and anti-detection coordinates. See [docs/DIMENSIONS.md](docs/DIMENSIONS.md) for the complete dimension-by-dimension specification.

Built on top of the vector representation, `TypeClassifier` categorizes visitors into **7 classes**:

| Class | Description |
|---|---|
| `human_browser` | Standard interactive desktop browser with consistent TLS, HTTP, and JS signals |
| `mobile_client` | Mobile browser or native mobile client with mobile-consistent touch/platform signals |
| `good_bot` | Verified or benign crawler / search indexer |
| `headless` | Automated browser runtime (e.g., Playwright/Puppeteer/CDP, `webdriver`, missing browser internals) |
| `script_client` | Non-browser HTTP client or script (e.g., `curl`, Python/Go HTTP libraries, missing JS telemetry) |
| `scanner` | Automated vulnerability scanner or aggressive reconnaissance traffic |
| `anti_detect` | Fingerprint-spoofing or anti-detect browser exhibiting cross-layer contradictions (e.g., `proto_tamper`, `engine_mismatch`, `worker_mismatch`, `gpu_os_mismatch`, `canvas_noise`) |

## Collection, Read-Only Inference, Offline Training & Online Continuous Learning

OpenTIVec cleanly separates online recognition from model training while supporting both **offline batch training** (`train`, `cmd/otv-train`) and **online continuous learning** (`adaptive`) over a single shared training core:

- **`collect` & `collect/web`**: Pure-data request observation (`ObserveRequest`) and browser report parsing (`ParseReport`) decoupled from `Engine` and `Store`, enabling `vec.Extract64` and `vec.Extract128` to run offline without `*http.Request`.
- **`telemetry`**: Privacy-preserving JSONL event contract (`finger`, `recover`, `twin_split`, `decision`, `ban`, `lift`, `feedback`) with self-describing probation metadata (`FingerEvent.Probation`), device issue time and network digest (`FingerEvent.FirstSeen`, `FingerEvent.NetworkDigest`), deterministic replay keys (`EventKey`), fan-out (`MultiSink`), and a non-blocking two-lane `ChannelSink` that prioritizes feedback over observations and tracks `[Start, End]` drop intervals.
- **`infer` & `Engine` Atomic Model Lifecycle**: Immutable, lock-free model runtimes (`Matcher`, `RiskScorer`, `Classifier`) with canonical parameter `Digest()`, strict feature-space checks (`pair6.v1`, `risk13.v1`, `evec128.v1`), and single-operation snapshot consistency on `Engine` (`Models`, `UpdateMatcher`, `UpdateRiskScorer`, `UpdateClassifier`, and digest-blocklisted `RollbackModels` with frozen base-profile checks via `infer.SameBaseProfile`).
- **`train` & `cmd/otv-train`**: Arrival-order-invariant and replay-deduplicated dataset builders (`BuildDataset`, `BuildRiskDataset`), feature stability/entropy calibration with per-device anti-poisoning caps, conservative ban/lift risk labeling, prior-anchored Softmax classifier training, entity-disjoint holdout splits (`SplitDatasetByEntity`, `SplitRiskDatasetByEntity`), and baseline/incumbent admission gates.
- **`adaptive` (Online Continuous Learning)** runs rolling-window training via `adaptive.Attach` in process or `adaptive.New` over external streams. The default recovery window is 7 days, the risk trigger window is 5 minutes and clean decisions mature after 24 hours. With complete evidence, continuous training and `SaveCheckpoint` / `LoadCheckpoint` recovery use the same samples as offline replay. `adaptive.BuildRiskDataset` and `otv-train risk` include external `feedback` events in risk samples like the learner does, while `train.BuildRiskDataset` uses only decisions, bans and lifts. When evidence is lost, ambiguous triggers and affected entity groups are excluded before the holdout split.

Rolling training uses **checkpoint v2**. It stores tenant-scoped loss evidence, active namespace history and the reservoir state. For v1 installations, start a new learner from the serving artifacts and replay retained telemetry. A v1 checkpoint lacks the tenant attribution required for safe recovery. With v2, changing `MaxDecisionEvents` reassigns samples by event time when the bucket layout changes.

The browser SDK now lives in `github.com/yaklang/opentivec/collect/web`. The HTTP paths remain `/otv/collector.js` and `/otv/report`. Replace the old mutable `adaptive` model callbacks with `adaptive.Attach` for in-process learning or a telemetry sink for external training.

**Restrict incoming hosts at the gateway.** Accept only configured hosts and ports before requests reach OpenTIVec. When `Config.TenantResolver` is unset or returns an empty string, the learner uses the lowercased HTTP `Host` as the owner, including any explicit port. Site-scoped bans also use the host, even for known tenants. Resolve tenant IDs from trusted routing or account data.

A site host that starts with `t:` (the host `t` with an explicit port) is stored under `site/t:<port>`, separate from the scope `t:<tenant>` of a tenant. Pass `Owner(host, "")` or `Ban.Scope()` as the site scope to `ListBans`, `LiftEntity` and the Redis key helpers. Bans, fingerprints and other state recorded for such a host by earlier versions are no longer read and expire under their existing TTL. Tenant scopes, all other hosts and issued device tokens are unchanged.

Risk training tracks up to 65,536 active owner and ban-scope namespaces per learner. Unrestricted host values can exhaust these slots and prevent new tenants from contributing training data. Loss budgets are independent per namespace, so memory usage grows with active tenant count. Monitor `Stats().UntrackedRiskEvents` for saturation.

A model with both its cold prior and current incumbent blocked pauses training with `no_unblocked_anchor`. Serving and training of the other model continue independently.

### Four Supported Deployment Modes

| Mode | Configuration | Behavior |
|---|---|---|
| **Cold Start** | `NewEngine(cfg)` without model files or `adaptive` | Heuristic profile thresholds + default upward-only risk/prior rules |
| **Offline Only** | Load `infer` JSON artifacts produced by `otv-train` | Zero runtime learning overhead; periodic hot-swap via `UpdateMatcher` / `UpdateRiskScorer` / `UpdateClassifier` |
| **Online Continuous** | `adaptive.Attach(engine, cfg)` from cold start | Live rolling-window `Matcher` and `RiskScorer` evolution gated on entity-disjoint holdouts |
| **Hybrid (Baseline + Online)** | Load offline `infer` baselines + `adaptive.Attach(engine, cfg)` | Offline training provides global baseline anchors; online learning adapts continuously to live environment drift |

```bash
# Train read-only model artifacts offline from JSONL logs / labeled datasets
go run ./cmd/otv-train matcher    --events events.jsonl     --out matcher.json
go run ./cmd/otv-train risk       --events events.jsonl     --out risk.json
go run ./cmd/otv-train classifier --data   labeled.jsonl    --out classifier.json
```

The matcher and risk commands reserve 25% of entities by deterministic hashing, using the same default split and per-entity contribution limits as online training. If the holdout lacks sufficient evidence or the candidate fails evaluation, the saved artifact uses calibrated matching rules or the risk prior. Inspect `learned`, `gate_reason` and the validation counts in the command output. For the matcher, `weak_positives` and `hard_negatives` count sample pairs, while `hard_negative_devices` and `validation_hard_negative_devices` count distinct devices, which is what `--min-hard-negatives` and the holdout check require. Positive evidence is checked by total sample weight, which can be lower than the number of pairs. Classifier records require a label and either a request observation or exactly 128 vector values.

Both `otv-train matcher` and `adaptive` calibrate feature weights only from observations made at least 24 hours after the device was first seen, with at most 2 observations per device and 8 per client network (/24 for IPv4, /48 for IPv6). Until enough devices return, weights stay at or near the profile's values. Events recorded without `first_seen` use the device's earliest event in the input, and events without `network_digest` have no network limit. When calling `train.BuildDataset` directly, set `MinDeviceAge` and `MaxObservationsPerNetwork` in `DatasetOptions` to apply the same rule.

## Offline Linking (`link`, `cmd/otv-link`)

Fingerprints follow a browser or a machine. `link` instead looks for habits and belongings that people take along when they change machine, browser and IP, and it covers `curl` and scripts as well as browsers. It reads request logs and needs neither the engine nor the browser SDK.

```bash
go run ./cmd/otv-link --log access.log --site-hosts example.com            # nginx / Apache combined format
go run ./cmd/otv-link --log requests.jsonl --format jsonl --markers m.json # link.Request per line: also headers and bodies
```

| Result | Basis |
| --- | --- |
| likely linked (`likely_linked`) | One source sent an unguessable marker this site had issued to the other (needs `--markers`). |
| something in common (`common`) | Both have something few sources on this site have: a callback host, rare external referer site, payload, odd parameter name or order, header name, at least five missing paths, or at least four rare served paths across multiple top-level directories. |

Every result states its reasons, and for rare values how many sources have them. There are no probabilities, because no labelled data exists to calibrate them. Neither result means "one person": a crew, or a class with the same script, looks alike. Do not ban or merge identities on it. Rarity needs logs with at least 200 sources, and paths and payloads of public tools should be listed with `--public`. Values that look like passwords or tokens are left out where they can be recognised, but reports quote the logs, so protect them like the logs.

## Visitor Dossier (`dossier`)

`dossier.Open` arranges what is known about one visitor on one page: the visits that are certainly theirs, the visitors who may be related, and the reason for each relation. It is plain data in and out and does not need the engine.

| Level | Meaning |
| --- | --- |
| Certain (`Dossier.Visits`) | The same signed credential. An identity recovered by its fingerprint does not count. |
| `possible` | Evidence that points at this visitor, such as `Engine.LinkMachine`, a recovered identity, or a marker brought back (`dossier.Ties` converts the results of `link`). |
| `common` | Something shared that others can share as well. |

Only direct relations are listed. If A may be B and B may be C, that says nothing about A and C, and identities are never merged. `examples/visitor-report` shows a dossier, including a `curl` command that links another machine to the page.

## Testing

```bash
# Go unit & race tests
go test -race ./...
(cd store/redis && go test -race ./...)

# Browser collector Node unit tests (zero npm dependencies)
node --test collect/web/collector_test.mjs

# Start the test server in a separate terminal, then run the Chromium tests with Playwright.
(cd examples/e2e-server && OTV_BUSY_DEVICE_AGE=1s go run .)
OTV_BASE_URL=http://127.0.0.1:18080 node e2e/browser_test.mjs
```

## License

Licensed under the [Apache License, Version 2.0](LICENSE).

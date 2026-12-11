# OpenTIVec

**OpenTIVec** is a Go library and browser SDK for multi-dimensional visitor entity identification, resilient banning, and shared-network protection.

Instead of relying solely on IP addresses (which break under NAT/CGNAT and are trivial to rotate) or fragile browser cookies (which vanish on clear), OpenTIVec binds **verified accounts, signed device tokens, sessions, IPs, and 24-feature weighted browser fingerprints** into a unified entity graph.

## Key Capabilities

- **Multi-Dimensional Entity Identification**: Tracks visitors across four identifier tiers ordered by strength (`subject` > `device` > `session` > `ip`).
- **Weighted 24-Feature Fingerprint Tolerance**: Computes per-feature SHA-256 digests (`gl`, `gp`, `gx`, `ft`, `hc`, `dm`, `pf`, `mp`, `mc`, `cv`, `au`, `tz`, `to`, `it`, `vo`, `sr`, `sc`, `sa`, `cd`, `pr`, `tp`, `pt`, `lg`, `sq`) with stability weights (`3` hardware, `2` environment/settings, `1` display/window). A `0.82` similarity threshold tolerates external monitors, DPI scaling, and language changes while distinguishing different hardware.
- **Multi-Storage Device Persistence**: Issues HMAC-SHA256 signed `HttpOnly` device cookies (`otv_device`) backed by `localStorage` (`_otv_k`) and `IndexedDB` (`_otv_s`) copies so cleared cookies are restored seamlessly.
- **Twin-Device Splitting**: Handles identical OS/VM images on the same network safely. If a twin recovers a banned device's ID and the original browser later reappears with its older token, OpenTIVec splits the twin into a fresh device ID that still inherits the remaining ban TTL—preventing both false merges and replay-based ban evasion.
- **Busy-Egress & Shared-Network Protection**: Automatically detects shared networks (CGNAT, RFC1918, configured CIDRs, and busy egress IPs hosting multiple established devices). Protects established benign devices behind shared NAT while still constraining new/unverified identities.
- **Co-Occurrence Ban Spreading**: Links co-occurring identifiers (e.g., device ↔ account, device ↔ non-shared IP) so banning an entity automatically covers its associated identifiers, with automatic half-TTL scaling for IPs paired with stronger identifiers.
- **Multi-Layer Anti-Fingerprint & Behavioral Risk Signals**: Advisory detection across browser, HTTP, TLS, and timing layers—`canvas_noise`, `env_mismatch`, `worker_mismatch` (Web Worker cross-thread drift), `proto_tamper` (non-native API hooks), `webdriver` (`navigator.webdriver`), `chrome_inconsistent` (desktop Chrome UA without `window.chrome`), `gpu_os_mismatch` (WebGL renderer vs. OS contradiction), `header_mismatch` (UA vs. Client Hints/headers), `tls_mismatch` (UA vs. JA4 TLS fingerprint), `bot_cadence` (fixed-period robotic polling), and 24h `fingerprint_churn`—never auto-banning on its own.
- **Privacy by Design**: Raw fingerprints and identifiers never hit storage. The browser hashes each feature to 8 hex chars, and the server re-hashes features with tenant/site scope and stores truncated HMAC-SHA256 identity digests.

## Installation

```bash
# Zero-dependency core module (engine, vec, adaptive, fingerprint, middleware, store/memory, web)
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

## Architecture & Security Model

### Identifier Hierarchy & Ban Lifecycle

| Tier | Kind | Role |
|---|---|---|
| 1 | `subject` | Verified account ID (strongest; recovered across networks) |
| 2 | `device` | HMAC-signed `otv_device` cookie + multi-storage copy + 24-feature fingerprint recovery |
| 3 | `session` | Application or page session identifier |
| 4 | `ip` | Client IP (omitted on shared networks unless busy-egress or linked; half TTL when paired with stronger IDs) |

### 24-Feature Weighted Fingerprint

| Weight | Features | Purpose |
|---|---|---|
| **3** (Hardware / OS) | `gl`, `gp`, `gx`, `ft`, `hc`, `dm`, `pf`, `mp`, `mc` | GPU vendor/renderer, WebGL params & shader precision, fonts, CPU cores, memory, platform, Math quirks, media codecs |
| **2** (Settings / Runtime) | `cv`, `au`, `tz`, `to`, `it`, `vo`, `sr` | Canvas, OfflineAudioContext, timezone & DST offsets, Intl formatting, speech voices, vendor/productSub |
| **1** (Display / Window) | `sc`, `sa`, `cd`, `pr`, `tp`, `pt`, `lg`, `sq` | Screen size, available area, color depth, pixel ratio, touch points, pointer media queries, languages, storage quota |

- **Same-machine match**: weighted similarity `>= 0.82`, at least `3` matching weight-3 features, and at least `10` common features.
- **Network recovery scope**: `/24` IPv4 (or `/48` IPv6) fingerprint recovery only serves **banned** devices and requires a unique candidate within the 7-day window.
- **Host-page isolation**: `web/collector.js` wraps every probe and callback in `try/catch`, never mutates host globals or prototypes, and never inserts visible DOM nodes.
- **Multi-layer advisory signals**: Combines client-side deep probes (`canvas_noise`, `env_mismatch`, `worker_mismatch`, `proto_tamper`, `webdriver`, `chrome_inconsistent`, `gpu_os_mismatch`) with server-side cross-layer checks (`header_mismatch`, `tls_mismatch`, `bot_cadence`, `fingerprint_churn`). Signals surface on `Decision.Signals` and `SignalHandler` without triggering automatic bans.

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
| `headless_browser` | Automated browser runtime (e.g., Playwright/Puppeteer/CDP, `webdriver`, missing browser internals) |
| `script_client` | Non-browser HTTP client or script (e.g., `curl`, Python/Go HTTP libraries, missing JS telemetry) |
| `scanner` | Automated vulnerability scanner or aggressive reconnaissance traffic |
| `anti_detect` | Fingerprint-spoofing or anti-detect browser exhibiting cross-layer contradictions (e.g., `proto_tamper`, `worker_mismatch`, `gpu_os_mismatch`, `canvas_noise`) |

## Adaptive Online Learning

The optional `adaptive` subpackage (`github.com/yaklang/opentivec/adaptive`) provides pure-Go, zero-dependency online machine learning that attaches to `opentivec.Config` in one line:

- **`FeatureTracker`**: Unsupervised online weighting combining per-feature stability (EMA match rate across consecutive observations of the same device) with distinctiveness (normalized Shannon entropy over a bounded frequency sketch), automatically down-weighting homogeneous fleet features (e.g., identical corporate GPU/platform images) while blending smoothly from prior profile weights.
- **`EntityMatcher`**: Online L2-regularized Logistic Regression pairwise classifier implementing `fingerprint.Matcher`. Falls back to the base `fingerprint.Profile` until cold-start thresholds are met, and always enforces hard safety floors (`common >= MinCommon` and `stableEqual > 0`).
- **`RiskScorer`**: Advisory, upward-only online Logistic Regression risk classifier over 8 normalized entity signals (churn, canvas noise, env mismatch, missing features, linked accounts/IPs, busy-IP new identity, prior bans), with accelerated false-positive correction on `OnLift`.
- **`Model`**: Unified facade with bounded per-device caching, one-line `Attach(&cfg)` hook chaining (preserving existing callbacks), and JSON snapshot persistence (`MarshalJSON` / `UnmarshalJSON`).

```go
import (
	"github.com/yaklang/opentivec"
	"github.com/yaklang/opentivec/adaptive"
)

model := adaptive.NewModel(nil)
cfg := opentivec.Config{
	Secret: secret,
	Store:  store,
}
model.Attach(&cfg) // wires FingerprintMatcher and chains OnFingerprint/OnTwinSplit/OnBan/OnLift

engine, _ := opentivec.NewEngine(cfg)
```

## Testing

```bash
# Go unit tests
go test ./...

# Browser collector Node unit tests (zero npm dependencies)
node --test web/collector_test.mjs

# Real Chromium E2E tests (requires Playwright + running test server)
OTV_BASE_URL=http://127.0.0.1:18080 node e2e/browser_test.mjs
```

## License

Licensed under the [Apache License, Version 2.0](LICENSE).

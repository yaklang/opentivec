// Real Chromium E2E suite for OpenTIVec.
//
// Usage:
//   OTV_BASE_URL=http://127.0.0.1:18080 node e2e/browser_test.mjs
//
// Expected Go test server endpoints at OTV_BASE_URL:
//   GET  /                 -> HTML page loading <script src="/otv/collector.js"></script> (403 when banned)
//   GET  /otv/collector.js -> Collector script with __OTV_REPORT_ENDPOINT__ substituted
//   POST /otv/report       -> Accepts {"type":"finger"|"abnormal",...}, returns {"d":"<token>"} & sets otv_device cookie
//   POST /admin/ban        -> JSON {"device_id","ip","host","reason","ttl_seconds"} -> JSON {"entity_id"}
//   POST /admin/lift       -> JSON {"entity_id","host"} -> 200 OK

import assert from "node:assert/strict";
import { createRequire } from "node:module";
const { chromium } = createRequire(import.meta.url)("playwright");

const BASE_URL = (process.env.OTV_BASE_URL || "http://127.0.0.1:18080").replace(/\/+$/, "");
const ORIGIN = new URL(BASE_URL).origin;
const HOST = new URL(BASE_URL).host;

const UA = {
  Win32:
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
  MacIntel:
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
  "Linux x86_64":
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
};

const BASE_PROFILE = {
  hc: 8,
  dm: 8,
  platform: "Linux x86_64",
  gl: {
    vendor: "Google Inc. (Intel)",
    renderer: "ANGLE (Intel, Mesa Intel(R) UHD Graphics 620, OpenGL 4.6)",
    maxTexture: 16384,
  },
  viewport: { width: 1366, height: 768 },
  screen: { width: 1920, height: 1080 },
  dpr: 1,
  locale: "zh-CN",
  timezone: "Asia/Shanghai",
  variant: 0,
};

// Distinct hardware profile differing across weight-3 features (CPU, memory, platform, GPU, fonts, codecs, Math).
function hardwareProfile(n, extra = {}) {
  return {
    ...BASE_PROFILE,
    hc: 2 + 2 * n,
    dm: [2, 4, 8, 16, 32][n % 5],
    platform: n % 2 ? "Win32" : "Linux x86_64",
    gl: {
      vendor: `Vendor ${n}`,
      renderer: `ANGLE (Model ${n} GPU, Direct3D11 vs_5_0 ps_5_0)`,
      maxTexture: 4096 * (1 + (n % 4)),
    },
    variant: n,
    ...extra,
  };
}

function initScript(profile) {
  return `(() => {
    const p = ${JSON.stringify(profile)};
    const def = (obj, key, value) => {
      try { Object.defineProperty(obj, key, { get: () => value, configurable: true }); } catch (_) {}
    };
    def(Navigator.prototype, "webdriver", false);
    if (p.hc) def(Navigator.prototype, "hardwareConcurrency", p.hc);
    if (p.dm) def(Navigator.prototype, "deviceMemory", p.dm);
    if (p.platform) def(Navigator.prototype, "platform", p.platform);
    if (p.gl) {
      for (const proto of [window.WebGLRenderingContext, window.WebGL2RenderingContext]
        .filter(Boolean)
        .map((c) => c.prototype)) {
        const original = proto.getParameter;
        proto.getParameter = function (name) {
          if (name === 37445) return p.gl.vendor;
          if (name === 37446) return p.gl.renderer;
          if (name === 3379 && p.gl.maxTexture) return p.gl.maxTexture;
          return original.call(this, name);
        };
      }
    }
    if (p.variant) {
      const measure = CanvasRenderingContext2D.prototype.measureText;
      CanvasRenderingContext2D.prototype.measureText = function (text) {
        const m = measure.call(this, text);
        const font = (this.font.match(/"([^"]+)"/) || [])[1];
        if (font && font.length % 5 === p.variant % 5) return { width: m.width + 1.5 };
        return m;
      };
      const canPlay = HTMLMediaElement.prototype.canPlayType;
      HTMLMediaElement.prototype.canPlayType = function (type) {
        return type.length % 3 === p.variant % 3 ? "probably" : canPlay.call(this, type);
      };
      const cbrt = Math.cbrt;
      Math.cbrt = function (x) { return cbrt(x) + p.variant * 1e-13; };
    }
  })();`;
}

function deviceIdOf(token) {
  if (!token) return "";
  try {
    const payload = Buffer.from(token.split(".")[0], "base64url").toString("utf8");
    return payload.split(".")[0] || "";
  } catch (_) {
    return "";
  }
}

async function createMachine(browser, profile) {
  const context = await browser.newContext({
    viewport: profile.viewport,
    screen: profile.screen,
    deviceScaleFactor: profile.dpr,
    locale: profile.locale,
    timezoneId: profile.timezone,
    userAgent: profile.ua || UA[profile.platform] || UA["Linux x86_64"],
  });
  await context.addInitScript(initScript(profile));
  return { context, profile };
}

async function cookieToken(machine) {
  const cookies = await machine.context.cookies(ORIGIN);
  const found = cookies.find((c) => c.name === "otv_device");
  return found ? found.value : "";
}

async function readClientStorage(page) {
  return page.evaluate(async () => {
    let local = "";
    try {
      local = localStorage.getItem("_otv_k") || "";
    } catch (_) {}
    const idb = await new Promise((resolve) => {
      try {
        const open = indexedDB.open("_otv_s", 1);
        open.onupgradeneeded = () => {
          if (!open.result.objectStoreNames.contains("k")) open.result.createObjectStore("k");
        };
        open.onerror = () => resolve("");
        open.onsuccess = () => {
          try {
            const tx = open.result.transaction("k", "readonly");
            const req = tx.objectStore("k").get("d");
            tx.oncomplete = () => {
              open.result.close();
              resolve(typeof req.result === "string" ? req.result : "");
            };
            tx.onerror = tx.onabort = () => {
              open.result.close();
              resolve("");
            };
          } catch (_) {
            open.result.close();
            resolve("");
          }
        };
      } catch (_) {
        resolve("");
      }
      setTimeout(() => resolve(""), 1500);
    });
    return { local, idb };
  });
}

// Visits "/" with X-Forwarded-For set to ip (plus optional extra headers), waits for /otv/report to complete, and returns device & storage state.
async function visit(machine, ip, extraHeaders = {}) {
  await machine.context.setExtraHTTPHeaders({ "X-Forwarded-For": ip, ...extraHeaders });
  const page = await machine.context.newPage();
  let restoreSent = false;
  let features = [];
  let featureMap = {};

  page.on("request", (req) => {
    if (!req.url().includes("/otv/report") || req.method() !== "POST") return;
    try {
      const body = JSON.parse(req.postData() || "{}");
      if (body.type === "finger") {
        restoreSent = Boolean(body.data && body.data.restore);
        const items = ((body.data && body.data.f) || "").split(",").filter(Boolean);
        features = items.map((item) => item.split(":")[0]);
        for (const item of items) {
          const [k, v] = item.split(":");
          if (k && v) featureMap[k] = v;
        }
      }
    } catch (_) {}
  });

  const reportDone = page
    .waitForResponse(
      (res) =>
        res.url().includes("/otv/report") &&
        (res.request().postData() || "").includes('"type":"finger"'),
      { timeout: 10000 }
    )
    .catch(() => null);

  const response = await page.goto(`${BASE_URL}/`, { waitUntil: "load" });
  const reportRes = await reportDone;
  // Wait briefly for collector.js to finish writing localStorage + IndexedDB after the response.
  await page.waitForTimeout(300);

  const storage = await readClientStorage(page);
  await page.close();

  const token = await cookieToken(machine);
  return {
    status: response ? response.status() : 0,
    headers: response ? response.headers() : {},
    reportStatus: reportRes ? reportRes.status() : 0,
    token,
    deviceId: deviceIdOf(token),
    restoreSent,
    features,
    featureMap,
    storage,
  };
}

// Lightweight probe to check allow/block status without waiting for collector execution.
async function probe(machine, ip, extraHeaders = {}) {
  await machine.context.setExtraHTTPHeaders({ "X-Forwarded-For": ip, ...extraHeaders });
  const page = await machine.context.newPage();
  const response = await page.goto(`${BASE_URL}/`, { waitUntil: "commit" });
  const status = response ? response.status() : 0;
  const headers = response ? response.headers() : {};
  await page.close();
  const token = await cookieToken(machine);
  return { status, headers, blocked: status === 403, token, deviceId: deviceIdOf(token) };
}

async function adminBan({ deviceId, apiKey, ip, reason = "e2e-test", ttlSeconds = 3600, busyEgress = false }) {
  const res = await fetch(`${BASE_URL}/admin/ban`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      device_id: deviceId,
      api_key: apiKey,
      ip,
      host: HOST,
      reason,
      ttl_seconds: ttlSeconds,
      busy_egress: busyEgress,
    }),
  });
  assert.equal(res.ok, true, `/admin/ban failed with status ${res.status}`);
  const body = await res.json();
  return body.entity_id || body.id || "";
}

async function adminSignals() {
  const res = await fetch(`${BASE_URL}/admin/signals`);
  assert.equal(res.ok, true, `/admin/signals failed with status ${res.status}`);
  return res.json();
}

async function adminAdaptive() {
  const res = await fetch(`${BASE_URL}/admin/adaptive`);
  assert.equal(res.ok, true, `/admin/adaptive failed with status ${res.status}`);
  return res.json();
}

async function adminLift(entityId) {
  const res = await fetch(`${BASE_URL}/admin/lift`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ entity_id: entityId, host: HOST }),
  });
  assert.equal(res.ok, true, `/admin/lift failed with status ${res.status}`);
}

const results = [];
async function runCase(name, fn) {
  try {
    await fn();
    results.push({ name, pass: true });
    console.log(`PASS  ${name}`);
  } catch (err) {
    results.push({ name, pass: false, error: err });
    console.error(`FAIL  ${name}\n      ${err && err.stack ? err.stack : err}`);
  }
}

async function main() {
  const browser = await chromium.launch({
    args: [
      `--unsafely-treat-insecure-origin-as-secure=${ORIGIN}`,
      "--enable-unsafe-swiftshader",
    ],
  });

  try {
    // 1. Device issuance + multi-storage persistence
    await runCase("1. Device issuance and multi-storage persistence", async () => {
      const m = await createMachine(browser, hardwareProfile(1));
      try {
        const first = await visit(m, "198.51.100.10");
        assert.equal(first.status, 200);
        assert.ok(first.deviceId.length === 64, "expected 64-hex device ID");
        assert.ok(first.features.length >= 10, "expected >= 10 reported features");
        assert.equal(first.storage.local, first.token, "localStorage _otv_k should match cookie token");
        assert.equal(first.storage.idb, first.token, "IndexedDB _otv_s should match cookie token");

        const second = await visit(m, "198.51.100.10");
        assert.equal(second.deviceId, first.deviceId, "revisit should keep the same device ID");
      } finally {
        await m.context.close();
      }
    });

    // 2. Cookie cleared -> restored from localStorage and from IndexedDB
    await runCase("2. Cookie cleared restores same device ID from localStorage and IndexedDB", async () => {
      const m = await createMachine(browser, hardwareProfile(2));
      try {
        const base = await visit(m, "198.51.100.20");
        assert.ok(base.deviceId);

        // 2a: Clear cookie only -> restore from localStorage
        await m.context.clearCookies();
        const fromLocal = await visit(m, "198.51.100.20");
        assert.equal(fromLocal.restoreSent, true, "expected restore token from localStorage");
        assert.equal(fromLocal.deviceId, base.deviceId, "device ID should be restored from localStorage");

        // 2b: Clear cookie + localStorage -> restore from IndexedDB
        await m.context.clearCookies();
        const page = await m.context.newPage();
        await page.goto(`${BASE_URL}/`, { waitUntil: "commit" });
        await page.evaluate(() => localStorage.removeItem("_otv_k"));
        await page.close();

        const fromIDB = await visit(m, "198.51.100.20");
        assert.equal(fromIDB.restoreSent, true, "expected restore token from IndexedDB");
        assert.equal(fromIDB.deviceId, base.deviceId, "device ID should be restored from IndexedDB");
      } finally {
        await m.context.close();
      }
    });

    // 3. Banned device clears ALL storage -> recovered via 24-feature fingerprint on same /24 -> still blocked
    let bannedNetDeviceId = "";
    await runCase("3. Banned device clears all storage and is recovered via fingerprint on same /24", async () => {
      const profile = hardwareProfile(3);
      const m = await createMachine(browser, profile);
      const original = await visit(m, "198.51.101.10");
      assert.ok(original.deviceId);
      bannedNetDeviceId = original.deviceId;
      await adminBan({ deviceId: original.deviceId, ip: "198.51.101.10", reason: "e2e-case3" });
      await m.context.close();

      // Fresh browser context = all storage cleared, same hardware on same /24
      const fresh = await createMachine(browser, profile);
      try {
        const recovered = await visit(fresh, "198.51.101.77");
        assert.equal(recovered.restoreSent, false, "fresh context should have no local restore token");
        assert.equal(recovered.deviceId, original.deviceId, "should recover banned device ID via fingerprint");

        const check = await probe(fresh, "198.51.101.77");
        assert.equal(check.blocked, true, "recovered banned device must be blocked (403)");
      } finally {
        await fresh.context.close();
      }
    });

    // 4. Different hardware on same /24 -> NOT mis-recovered -> allowed
    await runCase("4. Different hardware on same /24 is not mis-recovered and stays allowed", async () => {
      const other = await createMachine(browser, hardwareProfile(4));
      try {
        const res = await visit(other, "198.51.101.88");
        assert.equal(res.status, 200);
        assert.ok(res.deviceId);
        assert.notEqual(res.deviceId, bannedNetDeviceId, "different hardware must not inherit banned device ID");

        const check = await probe(other, "198.51.101.88");
        assert.equal(check.blocked, false, "different hardware on same /24 must remain allowed");
      } finally {
        await other.context.close();
      }
    });

    // 5. Monitor/DPR/language drift -> still recognized as same machine
    await runCase("5. Monitor, DPR, and language drift still recognizes same machine", async () => {
      const baseProfile = hardwareProfile(5);
      const m = await createMachine(browser, baseProfile);
      const original = await visit(m, "198.51.102.10");
      assert.ok(original.deviceId);
      await adminBan({ deviceId: original.deviceId, ip: "198.51.102.10", reason: "e2e-case5" });
      await m.context.close();

      // Changing screen, avail, DPR, and locale drifts 6-8/49 weight (similarity ~0.84-0.88 >= 0.82).
      const driftedProfile = {
        ...baseProfile,
        viewport: { width: 1280, height: 720 },
        screen: { width: 2560, height: 1440 },
        dpr: 1.5,
        locale: "en-US",
      };
      const drifted = await createMachine(browser, driftedProfile);
      try {
        const res = await visit(drifted, "198.51.102.20");
        assert.equal(res.deviceId, original.deviceId, "drifted monitor/DPR/locale should still match same machine");
        const check = await probe(drifted, "198.51.102.20");
        assert.equal(check.blocked, true, "drifted banned machine should remain blocked");
      } finally {
        await drifted.context.close();
      }
    });

    // 6. Twin split: same-image machine recovers banned ID, original replays older token -> split inherits ban
    await runCase("6. Twin split issues new ID inheriting remaining ban and separates on lift", async () => {
      const profile = hardwareProfile(6);
      const original = await createMachine(browser, profile);
      const twin = await createMachine(browser, profile);
      try {
        const origVisit = await visit(original, "198.51.103.10");
        assert.ok(origVisit.deviceId);
        const entityId = await adminBan({
          deviceId: origVisit.deviceId,
          ip: "198.51.103.10",
          reason: "e2e-case6-twin",
        });
        assert.ok(entityId, "expected entity_id from /admin/ban");

        // Wait past the 1-second token timestamp boundary so twin recovery gets a strictly newer issue time.
        await new Promise((r) => setTimeout(r, 1100));

        // Twin (same image, no storage) recovers the banned device ID on the same /24.
        const twinVisit = await visit(twin, "198.51.103.11");
        assert.equal(twinVisit.deviceId, origVisit.deviceId, "twin should initially recover banned device ID");
        const twinBefore = await probe(twin, "198.51.103.11");
        assert.equal(twinBefore.blocked, true, "twin should be blocked before split");

        // Original browser shows up again with its older token -> triggers twin detection.
        const origReplay = await probe(original, "198.51.103.10");
        assert.equal(origReplay.blocked, true, "original browser should stay blocked");

        // Twin visits again -> split into a brand-new device ID that inherits remaining ban.
        const twinSplit = await probe(twin, "198.51.103.11");
        assert.equal(twinSplit.blocked, true, "twin must remain blocked during split");
        assert.ok(twinSplit.deviceId, "twin should receive a new device ID");
        assert.notEqual(twinSplit.deviceId, origVisit.deviceId, "twin split must issue a distinct device ID");

        const twinAfterSplit = await probe(twin, "198.51.103.11");
        assert.equal(twinAfterSplit.blocked, true, "twin's new device ID must inherit remaining ban");

        // After lifting the ban, both machines are allowed with independent device IDs.
        await adminLift(entityId);
        const twinFree = await probe(twin, "198.51.103.11");
        const origFree = await probe(original, "198.51.103.12");
        assert.equal(twinFree.blocked, false, "twin should be allowed after lift");
        assert.equal(origFree.blocked, false, "original should be allowed after lift");
        assert.notEqual(twinFree.deviceId, origFree.deviceId, "devices must remain distinct after lift");
      } finally {
        await original.context.close();
        await twin.context.close();
      }
    });

    // 7. Browser custom probes (window.__otv_probes) + custom server fingerprint.Profile
    await runCase("7. Custom browser probe (window.__otv_probes) is hashed, isolated, and accepted", async () => {
      const profile = hardwareProfile(7);
      const machine = await createMachine(browser, profile);
      await machine.context.addInitScript(() => {
        window.__otv_probes = {
          xp: async () => "custom-hardware-token-42",
          bad: () => {
            throw new Error("probe failure must be isolated");
          },
        };
      });
      try {
        const res = await visit(machine, "198.51.104.10");
        assert.equal(res.status, 200);
        assert.equal(res.reportStatus, 200);
        assert.ok(res.featureMap.xp, "expected custom probe 'xp' in reported features");
        assert.match(res.featureMap.xp, /^[0-9a-f]{8}$/, "custom probe digest must be 8 hex chars");
        assert.equal(res.featureMap.bad, undefined, "failing custom probe must be omitted");
        assert.ok(res.features.length >= 21, `expected built-in + custom features, got ${res.features.length}`);
      } finally {
        await machine.context.close();
      }
    });

    // 8. Custom identifier (api_key) + custom SpreadPolicy (api_key <-> device)
    await runCase("8. Custom identifier (api_key) spreads ban to co-occurring device across IPs", async () => {
      const machine = await createMachine(browser, hardwareProfile(8));
      try {
        // First visit issues device cookie; second visit links api_key <-> device.
        const first = await visit(machine, "198.51.105.10", { "X-API-Key": "sk-e2e-alpha" });
        assert.equal(first.status, 200);
        assert.ok(first.deviceId);
        const linked = await probe(machine, "198.51.105.10", { "X-API-Key": "sk-e2e-alpha" });
        assert.equal(linked.blocked, false);

        // Ban ONLY the api_key (no device_id, no IP).
        const entityId = await adminBan({
          apiKey: "sk-e2e-alpha",
          reason: "e2e-case8-apikey",
        });
        assert.ok(entityId, "expected entity_id from /admin/ban");

        // Same device without X-API-Key and on a different IP must still be blocked via spread.
        const afterSpread = await probe(machine, "198.51.106.99");
        assert.equal(afterSpread.blocked, true, "ban on api_key must spread to linked device");

        await adminLift(entityId);
        const afterLift = await probe(machine, "198.51.106.99");
        assert.equal(afterLift.blocked, false, "device should be allowed after lifting api_key ban");
      } finally {
        await machine.context.close();
      }
    });

    // 9. ExemptFunc allows banned visitor while preserving audit hits
    await runCase("9. ExemptFunc allows banned visitor while preserving Decision.Hits for audit", async () => {
      const machine = await createMachine(browser, hardwareProfile(9));
      try {
        const first = await visit(machine, "198.51.107.10");
        assert.ok(first.deviceId);
        const entityId = await adminBan({
          deviceId: first.deviceId,
          reason: "e2e-case9-exempt",
        });

        const blocked = await probe(machine, "198.51.107.10");
        assert.equal(blocked.blocked, true, "banned visitor without exempt token must be blocked");

        const exempted = await probe(machine, "198.51.107.10", { "X-Exempt-Token": "internal-qa" });
        assert.equal(exempted.status, 200, "exempt visitor should be allowed");
        assert.equal(exempted.headers["x-otv-exempt"], "internal-qa", "expected exempt reason header");
        assert.equal(exempted.headers["x-otv-hits"], "1", "expected audit hit count to be preserved");

        // Removing exempt header restores block.
        const blockedAgain = await probe(machine, "198.51.107.10");
        assert.equal(blockedAgain.blocked, true, "removing exempt token must restore block");

        await adminLift(entityId);
      } finally {
        await machine.context.close();
      }
    });

    // 10. Anti-fingerprint anomaly signals (canvas_noise & env_mismatch) reported by real browser
    await runCase("10. Browser reports canvas_noise and env_mismatch abnormal signals to SignalHandler", async () => {
      // Windows UA with Linux platform triggers env_mismatch; noisy toDataURL triggers canvas_noise.
      const context = await browser.newContext({
        userAgent: UA.Win32,
        viewport: BASE_PROFILE.viewport,
        locale: "zh-CN",
        timezoneId: "Asia/Shanghai",
      });
      await context.addInitScript(() => {
        Object.defineProperty(Navigator.prototype, "webdriver", { get: () => false, configurable: true });
        Object.defineProperty(Navigator.prototype, "platform", { get: () => "Linux x86_64", configurable: true });
        let calls = 0;
        const orig = HTMLCanvasElement.prototype.toDataURL;
        HTMLCanvasElement.prototype.toDataURL = function (...args) {
          calls++;
          return orig.apply(this, args) + `#noise-${calls}`;
        };
      });
      const machine = { context };
      try {
        const res = await visit(machine, "198.51.108.10");
        assert.equal(res.status, 200);
        const sigs = await adminSignals();
        const names = new Set(sigs.filter((s) => s.IP === "198.51.108.10").map((s) => s.Name));
        assert.ok(names.has("canvas_noise"), `expected canvas_noise signal, got ${[...names]}`);
        assert.ok(names.has("env_mismatch"), `expected env_mismatch signal, got ${[...names]}`);
      } finally {
        await context.close();
      }
    });

    // 11. Busy egress: 5 established devices flag office NAT; IP ban spares old devices but blocks new identities
    await runCase("11. Busy egress spares established devices while blocking new identities on the same IP", async () => {
      const officeIP = "198.51.109.1";
      const established = [];
      for (let i = 0; i < 5; i++) {
        established.push(await createMachine(browser, hardwareProfile(20 + i)));
      }
      const attacker = await createMachine(browser, hardwareProfile(30));
      const newcomer = await createMachine(browser, hardwareProfile(31));
      try {
        // Issue device cookies to 5 distinct office machines.
        for (const m of established) {
          const r = await visit(m, officeIP);
          assert.equal(r.status, 200);
          assert.ok(r.deviceId);
        }
        // Wait past OTV_BUSY_DEVICE_AGE (configured as 1s in E2E) so they count as established devices.
        await new Promise((r) => setTimeout(r, 1200));
        for (const m of established) {
          const r = await probe(m, officeIP);
          assert.equal(r.blocked, false);
        }
        // Verify busy_egress flag is active.
        const checkBusy = await probe(established[0], officeIP);
        assert.equal(checkBusy.headers["x-otv-busy-egress"], "1", "expected IP to be flagged as busy_egress");

        // Attacker on the same office IP gets banned (device + IP with busyEgress=true).
        const attVisit = await visit(attacker, officeIP);
        assert.ok(attVisit.deviceId);
        const entityId = await adminBan({
          deviceId: attVisit.deviceId,
          ip: officeIP,
          reason: "e2e-case11-busy-egress",
          busyEgress: true,
        });

        // Attacker is blocked; newcomer (no cookie / fresh identity) on the same IP is blocked;
        // established office colleague (cookie issued before ban & older than BusyEgressDeviceAge) is spared!
        const attAfter = await probe(attacker, officeIP);
        assert.equal(attAfter.blocked, true, "banned attacker must be blocked");

        const newcomerAfter = await probe(newcomer, officeIP);
        assert.equal(newcomerAfter.blocked, true, "new identity on busy egress must be blocked by IP ban");

        const colleagueAfter = await probe(established[0], officeIP);
        assert.equal(colleagueAfter.blocked, false, "established device on busy egress must be spared");

        await adminLift(entityId);
      } finally {
        for (const m of [...established, attacker, newcomer]) {
          await m.context.close();
        }
      }
    });

    // 12. Adaptive online learning: verify live observations, weight calibration, and risk separation
    await runCase("12. Adaptive online model ingests browser observations and separates risk scores", async () => {
      const state = await adminAdaptive();
      assert.ok(state.weights && Object.keys(state.weights).length >= 24, "expected calibrated weights for all features");
      assert.ok(state.snapshot && state.snapshot.tracker && state.snapshot.tracker.features, "expected serialized tracker snapshot");
      assert.ok(state.snapshot.tracker.features.gl && state.snapshot.tracker.features.gl.total > 0, "expected tracker to have ingested real browser 'gl' samples");
      assert.ok(state.snapshot.tracker.features.xp && state.snapshot.tracker.features.xp.total > 0, "expected tracker to have ingested custom 'xp' probe sample");
      assert.ok(state.snapshot.matcher && state.snapshot.matcher.positives >= 0, "expected matcher state in snapshot");
      assert.ok(
        state.malicious_risk > state.benign_risk + 0.3,
        `expected malicious_risk (${state.malicious_risk}) >> benign_risk (${state.benign_risk})`
      );
    });

    // 13. Browser deep probes: main-thread Navigator.prototype.platform spoof without hooking Web Worker
    await runCase("13. Main-thread platform spoof triggers both worker_mismatch and proto_tamper", async () => {
      const ip = "198.51.110.10";
      const context = await browser.newContext({
        userAgent: UA["Linux x86_64"],
        viewport: BASE_PROFILE.viewport,
        locale: "zh-CN",
        timezoneId: "Asia/Shanghai",
      });
      await context.addInitScript(() => {
        Object.defineProperty(Navigator.prototype, "platform", {
          get: () => "Win32",
          configurable: true,
        });
      });
      const machine = { context };
      try {
        const res = await visit(machine, ip);
        assert.equal(res.status, 200);

        let names = new Set();
        for (let attempt = 0; attempt < 10; attempt++) {
          const sigs = await adminSignals();
          names = new Set(sigs.filter((s) => s.IP === ip).map((s) => s.Name));
          if (names.has("worker_mismatch") && names.has("proto_tamper")) break;
          await new Promise((r) => setTimeout(r, 150));
        }
        assert.ok(names.has("worker_mismatch"), `expected worker_mismatch signal, got ${[...names]}`);
        assert.ok(names.has("proto_tamper"), `expected proto_tamper signal, got ${[...names]}`);
      } finally {
        await context.close();
      }
    });

    // 14. Cross-layer HTTP/TLS contradictions: header_mismatch + tls_mismatch
    await runCase("14. Cross-layer HTTP header and JA4 TLS contradictions emit header_mismatch and tls_mismatch", async () => {
      const ip = "198.51.111.10";
      const res = await fetch(`${BASE_URL}/`, {
        headers: {
          "X-Forwarded-For": ip,
          "User-Agent": UA["Linux x86_64"],
          "Sec-CH-UA-Platform": '"Windows"',
          "X-JA4": "t10d151600_aabbccddeeff_112233445566",
        },
      });
      assert.equal(res.status, 200);
      const hdrSignals = new Set((res.headers.get("x-otv-signals") || "").split(",").filter(Boolean));
      assert.ok(hdrSignals.has("header_mismatch"), `expected header_mismatch in X-OTV-Signals, got ${[...hdrSignals]}`);
      assert.ok(hdrSignals.has("tls_mismatch"), `expected tls_mismatch in X-OTV-Signals, got ${[...hdrSignals]}`);

      const sigs = await adminSignals();
      const names = new Set(sigs.filter((s) => s.IP === ip).map((s) => s.Name));
      assert.ok(names.has("header_mismatch"), `expected header_mismatch in /admin/signals, got ${[...names]}`);
      assert.ok(names.has("tls_mismatch"), `expected tls_mismatch in /admin/signals, got ${[...names]}`);
    });

    // 15. Fixed-period robotic polling emits bot_cadence
    await runCase("15. Fixed-period robotic polling triggers bot_cadence signal", async () => {
      const ip = "198.51.112.10";
      let sawHeaderCadence = false;
      const t0 = performance.now();
      for (let i = 0; i < 8; i++) {
        if (i > 0) {
          const wait = t0 + i * 120 - performance.now();
          if (wait > 0) await new Promise((r) => setTimeout(r, wait));
        }
        const res = await fetch(`${BASE_URL}/`, {
          headers: {
            "X-Forwarded-For": ip,
            "User-Agent": UA["Linux x86_64"],
          },
        });
        assert.equal(res.status, 200);
        const hdrSignals = (res.headers.get("x-otv-signals") || "").split(",").filter(Boolean);
        if (hdrSignals.includes("bot_cadence")) sawHeaderCadence = true;
      }
      const sigs = await adminSignals();
      const names = new Set(sigs.filter((s) => s.IP === ip).map((s) => s.Name));
      assert.ok(sawHeaderCadence, "expected X-OTV-Signals header to include bot_cadence");
      assert.ok(names.has("bot_cadence"), `expected bot_cadence in /admin/signals, got ${[...names]}`);
    });
  } finally {
    await browser.close();
  }

  const failed = results.filter((r) => !r.pass);
  console.log(`\nTotal: ${results.length}, Passed: ${results.length - failed.length}, Failed: ${failed.length}`);
  if (failed.length > 0) process.exit(1);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});

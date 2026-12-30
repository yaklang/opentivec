import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import vm from "node:vm";
import crypto from "node:crypto";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const COLLECTOR_PATH = path.join(__dirname, "collector.js");
const FINGERPRINT_GO_PATH = path.join(__dirname, "..", "..", "fingerprint", "fingerprint.go");

const source = fs.readFileSync(COLLECTOR_PATH, "utf8");

const EXPECTED_FEATURES = [
  "gl", "gp", "gx", "ft", "hc", "dm", "pf", "mp", "mc",
  "cv", "au", "tz", "to", "it", "vo", "sr", "wg", "sv",
  "sc", "sa", "cd", "pr", "tp", "pt", "lg", "sq",
];

// The mock browser offers these two only on request, as Firefox and Safari lack them.
const DEFAULT_FEATURES = EXPECTED_FEATURES.filter((code) => code !== "wg" && code !== "sv");

const mockUserAgentData = {
  async getHighEntropyValues() {
    return { platform: "Windows", platformVersion: "19.0.0", architecture: "x86", bitness: "64", model: "" };
  },
};

// Grants an exclusive lock in request order, as Web Locks do.
function mockLocks() {
  let last = Promise.resolve();
  return {
    request(_name, _options, work) {
      const held = last.then(work);
      last = held.catch(() => {});
      return held;
    },
  };
}

function createMockEnv(opts = {}) {
  const posts = [];
  const localMap = opts.localMap || new Map(Object.entries(opts.initialLocalStorage || {}));
  const idbStores = opts.idbStores || new Map();
  if (opts.initialIDB && !opts.idbStores) {
    idbStores.set("k", new Map(Object.entries(opts.initialIDB)));
  }

  let canvasDrawCount = 0;
  const mockCanvasContext2d = {
    textBaseline: "",
    fillStyle: "",
    font: "",
    fillRect() {},
    fillText() {},
    measureText(text) {
      // Distinguish fonts so ft produces a non-empty digest.
      return { width: this.font.includes("Arial") ? text.length * 10.5 : text.length * 9 };
    },
  };

  const mockWebGL = {
    MAX_TEXTURE_SIZE: 3379,
    MAX_RENDERBUFFER_SIZE: 34024,
    MAX_VERTEX_ATTRIBS: 34921,
    MAX_VARYING_VECTORS: 36348,
    MAX_VERTEX_UNIFORM_VECTORS: 36347,
    MAX_FRAGMENT_UNIFORM_VECTORS: 36349,
    VERTEX_SHADER: 35633,
    FRAGMENT_SHADER: 35632,
    HIGH_FLOAT: 36338,
    MEDIUM_FLOAT: 36337,
    HIGH_INT: 36341,
    getExtension(name) {
      if (name === "WEBGL_debug_renderer_info") {
        return { UNMASKED_VENDOR_WEBGL: 37445, UNMASKED_RENDERER_WEBGL: 37446 };
      }
      return null;
    },
    getParameter(p) {
      if (p === 37445) return opts.webglVendor ?? "Google Inc. (Intel)";
      if (p === 37446) return opts.webglRenderer ?? "ANGLE (Intel, UHD 620)";
      return p;
    },
    getSupportedExtensions() {
      return ["OES_texture_float", "WEBGL_debug_renderer_info"];
    },
    getShaderPrecisionFormat() {
      return { rangeMin: 127, rangeMax: 127, precision: 23 };
    },
  };

  const document = {
    readyState: "complete",
    currentScript: opts.scriptEndpoint ? { dataset: { endpoint: opts.scriptEndpoint } } : null,
    addEventListener() {},
    createElement(tag) {
      if (tag === "canvas") {
        return {
          width: 0,
          height: 0,
          getContext(type) {
            if (type === "2d") return mockCanvasContext2d;
            if (type === "webgl" || type === "experimental-webgl") return mockWebGL;
            return null;
          },
          toDataURL() {
            canvasDrawCount += 1;
            if (opts.canvasNoise) return `data:image/png;base64,noisy-${canvasDrawCount}`;
            return "data:image/png;base64,stable-canvas";
          },
        };
      }
      if (tag === "video") {
        return {
          canPlayType(t) {
            return t.includes("avc1") ? "probably" : "maybe";
          },
        };
      }
      return {};
    },
  };

  const localStorage = opts.throwStorage
    ? {
        getItem() { throw new Error("blocked"); },
        setItem() { throw new Error("blocked"); },
        removeItem() { throw new Error("blocked"); },
      }
    : {
        getItem(k) { return localMap.has(k) ? localMap.get(k) : null; },
        setItem(k, v) { localMap.set(k, String(v)); },
        removeItem(k) { localMap.delete(k); },
      };

  const indexedDB = opts.throwStorage
    ? { open() { throw new Error("idb blocked"); } }
    : {
        open(name) {
          assert.equal(name, "_otv_s");
          const req = {
            result: {
              objectStoreNames: { contains: (s) => idbStores.has(s) },
              createObjectStore(s) { idbStores.set(s, new Map()); },
              transaction(storeName) {
                const storeMap = idbStores.get(storeName) || new Map();
                idbStores.set(storeName, storeMap);
                const tx = {
                  oncomplete: null,
                  onerror: null,
                  onabort: null,
                  objectStore() {
                    return {
                      get(key) {
                        return request(storeMap.get(key));
                      },
                      put(val, key) {
                        storeMap.set(key, val);
                        return request(key);
                      },
                      delete(key) {
                        storeMap.delete(key);
                        return request(undefined);
                      },
                    };
                  },
                };
                // The transaction completes once every request has been handled.
                let pending = 0;
                const request = (result) => {
                  const r = { result, onsuccess: null };
                  pending += 1;
                  queueMicrotask(() => {
                    if (r.onsuccess) r.onsuccess();
                    pending -= 1;
                    if (!pending && tx.oncomplete) tx.oncomplete();
                  });
                  return r;
                };
                return tx;
              },
              close() {},
            },
            onupgradeneeded: null,
            onsuccess: null,
            onerror: null,
          };
          queueMicrotask(() => {
            if (!idbStores.has("k") && req.onupgradeneeded) req.onupgradeneeded();
            if (req.onsuccess) req.onsuccess();
          });
          return req;
        },
      };

  const fetch = async (url, init) => {
    if (opts.throwFetch) throw new Error("network down");
    const body = JSON.parse(init.body);
    posts.push({ url, method: init.method, body });
    if (typeof opts.onFetch === "function") {
      return opts.onFetch(url, body, init);
    }
    if (body.type === "finger" && opts.fingerResponse !== undefined) {
      return {
        ok: true,
        status: 200,
        async json() {
          return opts.fingerResponse;
        },
      };
    }
    if (opts.responseToken !== undefined) {
      return {
        ok: true,
        status: 200,
        async json() {
          return { d: opts.responseToken };
        },
      };
    }
    return { ok: true, status: 200, async json() { return {}; } };
  };

  class MockOfflineAudioContext {
    createOscillator() {
      return { type: "", frequency: { value: 0 }, connect() {}, start() {} };
    }
    createDynamicsCompressor() {
      return { connect() {} };
    }
    async startRendering() {
      return {
        getChannelData() {
          const arr = new Float32Array(4410);
          arr.fill(0.25);
          return arr;
        },
      };
    }
  }

  const navigator = {
    userAgent: opts.userAgent || "Mozilla/5.0 (X11; Linux x86_64) Chrome/131.0.0.0",
    platform: opts.platform || "Linux x86_64",
    vendor: "Google Inc.",
    productSub: "20030107",
    hardwareConcurrency: opts.hardwareConcurrency ?? 8,
    deviceMemory: 8,
    maxTouchPoints: opts.maxTouchPoints ?? 0,
    language: opts.language || "en-US",
    languages: ["en-US", "en"],
    webdriver: opts.webdriver ?? false,
    storage: {
      async estimate() {
        return { quota: 1024 * 1024 * 1024 };
      },
    },
  };

  if (!opts.omitLocks) navigator.locks = mockLocks();

  const screen = { width: 1920, height: 1080, availWidth: 1920, availHeight: 1040, colorDepth: 24 };
  const speechSynthesis = { getVoices: () => [{ name: "English" }] };
  const matchMedia = (q) => ({ matches: q === "(pointer: fine)" });

  const sandbox = {
    console,
    setTimeout,
    clearTimeout,
    Promise,
    Intl,
    Math,
    Date,
    performance,
    AbortController,
    Object,
    Array,
    Uint8Array,
    String,
    TextEncoder,
    crypto: {
      subtle: {
        async digest(algo, data) {
          assert.equal(algo, "SHA-256");
          return crypto.createHash("sha256").update(Buffer.from(data)).digest();
        },
      },
    },
    document,
    navigator,
    screen,
    speechSynthesis,
    matchMedia,
    localStorage,
    indexedDB,
    fetch,
    devicePixelRatio: 1,
    OfflineAudioContext: MockOfflineAudioContext,
  };
  if (!opts.omitChrome) {
    sandbox.chrome = opts.chrome !== undefined ? opts.chrome : {};
  }
  const workerState = { terminated: false, revoked: false };
  if (opts.workerResult !== undefined || opts.workerThrow) {
    sandbox.Blob = class MockBlob {
      constructor(parts, init) {
        this.parts = parts;
        this.type = init && init.type;
      }
    };
    sandbox.URL = {
      createObjectURL() {
        return "blob:otv-test";
      },
      revokeObjectURL() {
        workerState.revoked = true;
      },
    };
    sandbox.Worker = class MockWorker {
      constructor() {
        if (opts.workerThrow) throw new Error("CSP blocked blob: worker");
        queueMicrotask(() => {
          if (this.onmessage) this.onmessage({ data: opts.workerResult });
        });
      }
      terminate() {
        workerState.terminated = true;
      }
    };
  }
  if (opts.globals) {
    Object.assign(sandbox, opts.globals);
  }
  if (opts.customProbes !== undefined) {
    sandbox.__otv_probes = opts.customProbes;
  }
  sandbox.window = sandbox;

  return { sandbox, posts, localMap, idbStores, workerState };
}

async function runCollector(code, opts = {}) {
  return runInEnv(code, createMockEnv(opts));
}

async function runInEnv(code, env) {
  const ctx = vm.createContext(env.sandbox);
  new vm.Script(code, { filename: "collector.js" }).runInContext(ctx);
  // Allow async microtasks & timers to finish.
  await new Promise((r) => setTimeout(r, 80));
  return env;
}

test("collector.js has valid JavaScript syntax", () => {
  assert.doesNotThrow(() => new vm.Script(source, { filename: "collector.js" }));
});

test("collector.js contains all 26 feature codes matching fingerprint.Weights", () => {
  const fpGo = fs.readFileSync(FINGERPRINT_GO_PATH, "utf8");
  const goCodes = [...fpGo.matchAll(/"([a-z]{2})":\s*[123]/g)].map((m) => m[1]);
  assert.deepEqual([...goCodes].sort(), [...EXPECTED_FEATURES].sort());

  for (const code of EXPECTED_FEATURES) {
    const pattern = new RegExp(`\\b${code}\\s*:|probes\\.${code}\\s*=`);
    assert.match(source, pattern, `missing feature probe for "${code}"`);
  }
});

test("collector.js has no unrelated probe leftovers", () => {
  const forbidden = [
    /hackerbar/i,
    /jsrpc/i,
    /cdp_runtime/i,
    /hacker_ext/i,
    /input_shape/i,
    /synthetic_input/i,
  ];
  for (const re of forbidden) {
    assert.doesNotMatch(source, re, `unexpected leftover matching ${re}`);
  }
});

test("collector.js includes required placeholder, branding, storage keys, and signals", () => {
  assert.ok(source.includes("__OTV_REPORT_ENDPOINT__"), "missing report endpoint placeholder");
  assert.ok(source.includes("OpenTIVec 2026"), "missing OpenTIVec canvas text");
  assert.ok(source.includes("_otv_k"), "missing localStorage key _otv_k");
  assert.ok(source.includes("_otv_s"), "missing IndexedDB name _otv_s");
  assert.ok(source.includes("canvas_noise"), "missing canvas_noise check");
  assert.ok(source.includes("env_mismatch"), "missing env_mismatch check");
  assert.ok(source.includes("worker_mismatch"), "missing worker_mismatch check");
  assert.ok(source.includes("proto_tamper"), "missing proto_tamper check");
  assert.ok(source.includes("webdriver"), "missing webdriver check");
  assert.ok(source.includes("chrome_inconsistent"), "missing chrome_inconsistent check");
  assert.ok(source.includes("gpu_os_mismatch"), "missing gpu_os_mismatch check");
});

test("collector.js reports 8-hex-char digests of all features and persists returned token", async () => {
  const substituted = source.replace("__OTV_REPORT_ENDPOINT__", "/custom/report");
  const env = createMockEnv({
    responseToken: "tok_abc123",
    initialLocalStorage: { _otv_g: JSON.stringify([Date.now(), "nvidia|lovelace"]) },
  });
  env.sandbox.navigator.userAgentData = mockUserAgentData;
  await runInEnv(substituted, env);

  assert.equal(env.posts.length, 1);
  const req = env.posts[0];
  assert.equal(req.url, "/custom/report");
  assert.equal(req.method, "POST");
  assert.equal(req.body.type, "finger");
  assert.equal(req.body.data.restore, undefined);

  const pairs = req.body.data.f.split(",");
  const seen = new Set();
  for (const pair of pairs) {
    const [code, digest] = pair.split(":");
    assert.match(digest, /^[0-9a-f]{8}$/, `invalid digest for ${code}: ${digest}`);
    seen.add(code);
  }
  assert.deepEqual([...seen].sort(), [...EXPECTED_FEATURES].sort());

  assert.equal(env.localMap.get("_otv_k"), "tok_abc123");
  assert.equal(env.idbStores.get("k").get("d"), "tok_abc123");
});

test("collector.js falls back to data-endpoint or /otv/report when placeholder is unsubstituted", async () => {
  const envDefault = await runCollector(source);
  assert.equal(envDefault.posts[0].url, "/otv/report");

  const envDataset = await runCollector(source, { scriptEndpoint: "/api/otv" });
  assert.equal(envDataset.posts[0].url, "/api/otv");
});

test("collector.js sends restore token from localStorage or IndexedDB and clears on empty token", async () => {
  const envLocal = await runCollector(source, {
    initialLocalStorage: { _otv_k: "saved_local_token" },
    responseToken: "",
  });
  assert.equal(envLocal.posts[0].body.data.restore, "saved_local_token");
  assert.equal(envLocal.localMap.has("_otv_k"), false);
  assert.equal(envLocal.idbStores.get("k").has("d"), false);

  const envIDB = await runCollector(source, {
    initialIDB: { d: "saved_idb_token" },
    responseToken: "refreshed_token",
  });
  assert.equal(envIDB.posts[0].body.data.restore, "saved_idb_token");
  assert.equal(envIDB.localMap.get("_otv_k"), "refreshed_token");
  assert.equal(envIDB.idbStores.get("k").get("d"), "refreshed_token");
});

test("collector.js keeps the stored copy when the response has no token field", async () => {
  const env = await runCollector(source, {
    initialLocalStorage: { _otv_k: "saved_token" },
    initialIDB: { d: "saved_token" },
  });
  assert.equal(env.localMap.get("_otv_k"), "saved_token");
  assert.equal(env.idbStores.get("k").get("d"), "saved_token");
});

test("collector.js restores the latest token after a failed localStorage write", async () => {
  const env = createMockEnv({
    initialLocalStorage: { _otv_k: "old_token" },
    initialIDB: { d: "old_token" },
    responseToken: "new_token",
  });
  failLocalWrites(env);
  await runInEnv(source, env);
  await runInEnv(source, env);
  assert.deepEqual(env.posts.map((p) => p.body.data.restore), ["old_token", "new_token"]);
});

// Runs the collector twice at once; the first run's IndexedDB write lands after the second's.
async function runOverlapping(env, tokens, delays = [30, 0]) {
  const responses = [...tokens];
  env.sandbox.fetch = async () => {
    const d = responses.shift();
    return { ok: true, json: async () => ({ d }) };
  };
  // Browsers round the clock, so both runs may see the same time.
  env.sandbox.performance = { timeOrigin: Date.now(), now: () => 5 };
  const { indexedDB } = env.sandbox;
  env.sandbox.indexedDB = {
    open(...args) {
      const proxy = {};
      setTimeout(() => {
        const req = indexedDB.open(...args);
        proxy.result = req.result;
        req.onupgradeneeded = () => proxy.onupgradeneeded();
        req.onsuccess = () => proxy.onsuccess();
      }, delays.shift());
      return proxy;
    },
  };
  await Promise.all([runInEnv(source, env), runInEnv(source, env)]);
  assert.equal(delays.length, 0);
}

function failLocalWrites(env) {
  env.sandbox.localStorage.setItem = () => {
    throw new Error("quota exceeded");
  };
}

test("collector.js keeps both copies equal when overlapping runs finish out of order", async () => {
  const env = createMockEnv({ initialLocalStorage: { _otv_k: "old_token" } });
  await runOverlapping(env, ["first_token", "second_token"]);
  assert.equal(env.localMap.get("_otv_k"), "second_token");
  assert.equal(env.idbStores.get("k").get("d"), "second_token");
});

test("collector.js does not bring back a copy cleared by an overlapping run", async () => {
  const env = createMockEnv({ initialLocalStorage: { _otv_k: "old_token" } });
  await runOverlapping(env, ["first_token", ""]);
  assert.equal(env.localMap.has("_otv_k"), false);
  assert.equal(env.idbStores.get("k").has("d"), false);
});

test("collector.js keeps a token stored after an overlapping run cleared the copy", async () => {
  const env = createMockEnv({ initialLocalStorage: { _otv_k: "old_token" } });
  await runOverlapping(env, ["", "second_token"]);
  assert.equal(env.localMap.get("_otv_k"), "second_token");
  assert.equal(env.idbStores.get("k").get("d"), "second_token");
});

test("collector.js keeps the newer token of overlapping runs when localStorage is not writable", async () => {
  const env = createMockEnv({ initialLocalStorage: { _otv_k: "old_token" } });
  failLocalWrites(env);
  await runOverlapping(env, ["first_token", "second_token"]);
  assert.equal(env.localMap.has("_otv_k"), false);
  assert.equal(env.idbStores.get("k").get("d"), "second_token");
});

test("collector.js keeps an unchanged localStorage copy when rewriting it fails", async () => {
  const env = createMockEnv({
    initialLocalStorage: { _otv_k: "same_token" },
    responseToken: "same_token",
  });
  failLocalWrites(env);
  env.sandbox.indexedDB = undefined;
  await runInEnv(source, env);
  assert.equal(env.localMap.get("_otv_k"), "same_token");
});

for (const next of ["new_token", ""]) {
  test(`collector.js replaces a copy stored by a tab whose clock runs ahead with "${next}"`, async () => {
    const env = createMockEnv({ responseToken: "old_token" });
    env.sandbox.performance = { timeOrigin: Date.now() + 200, now: () => performance.now() - start };
    const start = performance.now();
    await runInEnv(source, env);

    env.sandbox.performance = { timeOrigin: Date.now(), now: env.sandbox.performance.now };
    env.sandbox.fetch = async () => ({ ok: true, json: async () => ({ d: next }) });
    const { indexedDB } = env.sandbox;
    env.sandbox.indexedDB = {
      open(...args) {
        const proxy = {};
        setTimeout(() => {
          const req = indexedDB.open(...args);
          proxy.result = req.result;
          req.onsuccess = () => proxy.onsuccess();
        }, 40);
        return proxy;
      },
    };
    await runInEnv(source, env);
    assert.equal(env.localMap.get("_otv_k") || "", next);
    assert.equal(env.idbStores.get("k").get("d") || "", next);
  });
}

test("collector.js stores both copies when performance is missing", async () => {
  const env = createMockEnv({ responseToken: "new_token" });
  delete env.sandbox.performance;
  await runInEnv(source, env);
  assert.equal(env.localMap.get("_otv_k"), "new_token");
  assert.equal(env.idbStores.get("k").get("d"), "new_token");
});

for (const tokens of [["first_token", "second_token"], ["first_token", ""], ["", "second_token"]]) {
  test(`collector.js keeps both copies equal without Web Locks: ${JSON.stringify(tokens)}`, async () => {
    const env = createMockEnv({ initialLocalStorage: { _otv_k: "old_token" }, omitLocks: true });
    await runOverlapping(env, tokens);
    assert.equal(env.localMap.get("_otv_k") || "", tokens[1]);
    assert.equal(env.idbStores.get("k").get("d") || "", tokens[1]);
  });
}

test("collector.js still stores both copies when the lock is never granted", async () => {
  const env = createMockEnv({ responseToken: "new_token" });
  env.sandbox.navigator.locks = {
    request: (_name, { signal }) =>
      new Promise((_, reject) => signal.addEventListener("abort", () => reject(signal.reason))),
  };
  env.sandbox.setTimeout = (fn, ms) => setTimeout(fn, ms / 100);
  await runInEnv(source, env);
  assert.equal(env.localMap.get("_otv_k"), "new_token");
  assert.equal(env.idbStores.get("k").get("d"), "new_token");
});

// The first run's IndexedDB opens only after its (shortened) timeout released the lock.
for (const tokens of [["first_token", "second_token"], ["", "second_token"]]) {
  test(`collector.js keeps the newer token when an older write is late: ${JSON.stringify(tokens)}`, async () => {
    const env = createMockEnv({ initialLocalStorage: { _otv_k: "old_token" } });
    failLocalWrites(env);
    env.sandbox.setTimeout = (fn, ms) => setTimeout(fn, ms / 50);
    await runOverlapping(env, tokens, [50, 0]);
    assert.equal(env.localMap.has("_otv_k"), false);
    assert.equal(env.idbStores.get("k").get("d"), "second_token");
  });
}

test("collector.js completes a late IndexedDB write from localStorage", async () => {
  const env = createMockEnv({ initialLocalStorage: { _otv_k: "old_token" } });
  env.sandbox.setTimeout = (fn, ms) => setTimeout(fn, ms / 50);
  await runOverlapping(env, ["first_token", "second_token"], [0, 50]);
  assert.equal(env.localMap.get("_otv_k"), "second_token");
  assert.equal(env.idbStores.get("k").get("d"), "second_token");
});

for (const tokens of [["first_token", "second_token"], ["first_token", ""], ["", "second_token"]]) {
  test(`collector.js keeps the newer IndexedDB copy without Web Locks when localStorage is not writable: ${JSON.stringify(tokens)}`, async () => {
    const env = createMockEnv({ initialLocalStorage: { _otv_k: "old_token" }, omitLocks: true });
    failLocalWrites(env);
    await runOverlapping(env, tokens, [30, 0]);
    assert.equal(env.localMap.has("_otv_k"), false);
    assert.equal(env.idbStores.get("k").get("d") || "", tokens[1]);
  });
}

async function runCrossTabOverlapping(tokens, delays, opts = {}) {
  const localMap = new Map([["_otv_k", "old_token"]]);
  const idbStores = new Map();
  const env1 = createMockEnv({ localMap, idbStores, omitLocks: true });
  const env2 = createMockEnv({ localMap, idbStores, omitLocks: true });
  failLocalWrites(env1);
  failLocalWrites(env2);
  if (opts.fixedDateMs !== undefined) {
    const fixedMs = opts.fixedDateMs;
    class FixedDate extends Date {
      static now() {
        return fixedMs;
      }
    }
    env1.sandbox.Date = FixedDate;
    env2.sandbox.Date = FixedDate;
  }
  if (opts.fixedPerformance !== undefined) {
    env1.sandbox.performance = opts.fixedPerformance;
    env2.sandbox.performance = opts.fixedPerformance;
  }
  const wrapOpen = (env, delay) => {
    const { indexedDB } = env.sandbox;
    env.sandbox.indexedDB = {
      open(...args) {
        const proxy = {};
        setTimeout(() => {
          const req = indexedDB.open(...args);
          proxy.result = req.result;
          req.onupgradeneeded = () => proxy.onupgradeneeded();
          req.onsuccess = () => proxy.onsuccess();
        }, delay);
        return proxy;
      },
    };
  };
  env1.sandbox.fetch = async () => ({ ok: true, json: async () => ({ d: tokens[0] }) });
  env2.sandbox.fetch = async () => ({ ok: true, json: async () => ({ d: tokens[1] }) });
  wrapOpen(env1, delays[0]);
  wrapOpen(env2, delays[1]);
  await Promise.all([runInEnv(source, env1), runInEnv(source, env2)]);
  return { localMap, idbStores };
}

for (const delays of [[30, 0], [0, 15]]) {
  for (const tokens of [["first_token", "second_token"], ["first_token", ""], ["", "second_token"]]) {
    test(`collector.js keeps the newer IndexedDB copy across tabs without Web Locks when localStorage is not writable (${delays.join("/")}ms): ${JSON.stringify(tokens)}`, async () => {
      const { localMap, idbStores } = await runCrossTabOverlapping(tokens, delays);
      assert.equal(localMap.has("_otv_k"), false);
      assert.equal(idbStores.get("k").get("d") || "", tokens[1]);
    });

    test(`collector.js keeps the newer IndexedDB copy across tabs in the same Date.now millisecond (${delays.join("/")}ms): ${JSON.stringify(tokens)}`, async () => {
      const fixedDateMs = Date.now();
      const { localMap, idbStores } = await runCrossTabOverlapping(tokens, delays, { fixedDateMs });
      assert.equal(localMap.has("_otv_k"), false);
      assert.equal(idbStores.get("k").get("d") || "", tokens[1]);
    });
  }
}

for (const tokens of [["first_token", "second_token"], ["first_token", ""], ["", "second_token"]]) {
  test(`collector.js keeps the newer IndexedDB copy across tabs on normal completion when clocks are coarsened equally: ${JSON.stringify(tokens)}`, async () => {
    const fixedDateMs = Date.now();
    const { localMap, idbStores } = await runCrossTabOverlapping(tokens, [0, 15], {
      fixedDateMs,
      fixedPerformance: { timeOrigin: fixedDateMs, now: () => 5 },
    });
    assert.equal(localMap.has("_otv_k"), false);
    assert.equal(idbStores.get("k").get("d") || "", tokens[1]);
  });
}

for (const tokens of [["first_token", "second_token"], ["first_token", ""], ["", "second_token"]]) {
  test(`collector.js keeps the newer IndexedDB copy after lock timeout when localStorage is not writable: ${JSON.stringify(tokens)}`, async () => {
    const env = createMockEnv({ initialLocalStorage: { _otv_k: "old_token" } });
    failLocalWrites(env);
    env.sandbox.navigator.locks = {
      request: (_name, { signal }) =>
        new Promise((_, reject) => signal.addEventListener("abort", () => reject(signal.reason))),
    };
    env.sandbox.setTimeout = (fn, ms) => setTimeout(fn, ms === 2000 ? 10 : ms);
    await runOverlapping(env, tokens, [30, 0]);
    assert.equal(env.localMap.has("_otv_k"), false);
    assert.equal(env.idbStores.get("k").get("d") || "", tokens[1]);
  });
}

test("collector.js reports canvas_noise and env_mismatch bundled inside finger report", async () => {
  const env = await runCollector(source, {
    canvasNoise: true,
    userAgent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0.0.0",
    platform: "Linux x86_64",
  });
  const finger = env.posts.find((p) => p.body.type === "finger");
  const sigNames = (finger.body.signals || []).map((s) => (typeof s === "string" ? s : s.action)).sort();
  assert.deepEqual(sigNames, ["canvas_noise", "env_mismatch"]);
  assert.deepEqual(env.posts.filter((p) => p.body.type === "abnormal"), []);
});

test("collector.js isolates storage and network errors without throwing", async () => {
  await assert.doesNotReject(async () => {
    await runCollector(source, { throwStorage: true, throwFetch: true });
  });
});

test("collector.js collects window.__otv_probes, hashes to 8 hex chars, and isolates errors", async () => {
  const expectedSync = crypto.createHash("sha256").update("sync-val").digest("hex").slice(0, 8);
  const expectedAsync = crypto.createHash("sha256").update("async-val").digest("hex").slice(0, 8);

  const env = await runCollector(source, {
    customProbes: {
      x1: () => "sync-val",
      x2: async () => "async-val",
      x3: () => {
        throw new Error("custom probe boom");
      },
      x4: async () => {
        throw new Error("async probe boom");
      },
      x5: "not-a-function",
      x6: () => "",
      gl: () => "should-not-override-builtin",
    },
  });

  assert.equal(env.posts.length, 1);
  const map = new Map(env.posts[0].body.data.f.split(",").map((pair) => pair.split(":")));
  assert.equal(map.get("x1"), expectedSync);
  assert.equal(map.get("x2"), expectedAsync);
  assert.equal(map.has("x3"), false);
  assert.equal(map.has("x4"), false);
  assert.equal(map.has("x5"), false);
  assert.equal(map.has("x6"), false);
  assert.notEqual(
    map.get("gl"),
    crypto.createHash("sha256").update("should-not-override-builtin").digest("hex").slice(0, 8)
  );
  for (const code of DEFAULT_FEATURES) {
    assert.match(map.get(code), /^[0-9a-f]{8}$/, `missing built-in feature ${code}`);
  }
});

const pending = () => new Promise(() => {});
for (const [code, hang] of [
  ["au", (sandbox) => { sandbox.OfflineAudioContext.prototype.startRendering = pending; }],
  ["sq", (sandbox) => { sandbox.navigator.storage.estimate = pending; }],
  ["x1", (sandbox) => { sandbox.__otv_probes = { x1: pending, x2: () => "value" }; }],
]) {
  test(`collector.js reports the other features when ${code} never settles`, async () => {
    const env = createMockEnv({ customProbes: { x2: () => "value" }, webdriver: true });
    hang(env.sandbox);
    env.sandbox.setTimeout = (fn, ms) => setTimeout(fn, ms / 100);
    await runInEnv(source, env);
    assert.deepEqual(env.posts.map((p) => p.body.type), ["finger"]);
    assert.deepEqual(env.posts[0].body.signals, ["webdriver"]);
    const codes = env.posts[0].body.data.f.split(",").map((pair) => pair.split(":")[0]);
    assert.deepEqual(codes.sort(), [...DEFAULT_FEATURES, "x2"].filter((c) => c !== code).sort());
  });
}

const fingerSignals = (env) => {
  const finger = env.posts.find((p) => p.body.type === "finger");
  return (finger && finger.body.signals) || [];
};
const fingerSignalNames = (env) => fingerSignals(env).map((s) => (typeof s === "string" ? s : s.action));

test("collector.js reports proto_tamper when native APIs are replaced, and stays silent when native", async () => {
  const nativeFn = (() => {}).bind();

  const makeNativeGlobals = () => {
    function HTMLCanvasElement() {}
    HTMLCanvasElement.prototype.toDataURL = nativeFn;
    function CanvasRenderingContext2D() {}
    CanvasRenderingContext2D.prototype.measureText = nativeFn;
    function Navigator() {}
    Object.defineProperty(Navigator.prototype, "platform", { get: nativeFn, configurable: true });
    Object.defineProperty(Navigator.prototype, "hardwareConcurrency", { get: nativeFn, configurable: true });
    return { HTMLCanvasElement, CanvasRenderingContext2D, Navigator };
  };

  // Native functions -> no proto_tamper
  const cleanEnv = await runCollector(source, { globals: makeNativeGlobals() });
  assert.deepEqual(fingerSignalNames(cleanEnv), []);

  // Replaced HTMLCanvasElement.prototype.toDataURL -> proto_tamper
  const canvasTamperGlobals = makeNativeGlobals();
  canvasTamperGlobals.HTMLCanvasElement.prototype.toDataURL = function spoofed() {
    return "";
  };
  const canvasEnv = await runCollector(source, { globals: canvasTamperGlobals });
  assert.deepEqual(fingerSignalNames(canvasEnv), ["proto_tamper"]);

  // Replaced Navigator.prototype.platform getter -> proto_tamper
  const navTamperGlobals = makeNativeGlobals();
  Object.defineProperty(navTamperGlobals.Navigator.prototype, "platform", {
    get: () => "Win32",
    configurable: true,
  });
  const navEnv = await runCollector(source, { globals: navTamperGlobals });
  assert.deepEqual(fingerSignalNames(navEnv), ["proto_tamper"]);
});

test("collector.js reports worker_mismatch on cross-thread drift and silently skips CSP errors", async () => {
  const mainTZ = Intl.DateTimeFormat().resolvedOptions().timeZone;

  // Matching worker -> no worker_mismatch, still cleans up worker & object URL
  const matchEnv = await runCollector(source, {
    workerResult: {
      platform: "Linux x86_64",
      hardwareConcurrency: 8,
      language: "en-US",
      timeZone: mainTZ,
    },
  });
  assert.deepEqual(fingerSignalNames(matchEnv), []);
  assert.equal(matchEnv.workerState.terminated, true);
  assert.equal(matchEnv.workerState.revoked, true);

  // Mismatched platform -> worker_mismatch
  const platformEnv = await runCollector(source, {
    platform: "Win32",
    userAgent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0.0.0",
    workerResult: {
      platform: "Linux x86_64",
      hardwareConcurrency: 8,
      language: "en-US",
      timeZone: mainTZ,
    },
  });
  assert.deepEqual(fingerSignalNames(platformEnv), ["worker_mismatch"]);

  // Mismatched hardwareConcurrency -> worker_mismatch
  const hcEnv = await runCollector(source, {
    hardwareConcurrency: 4,
    workerResult: {
      platform: "Linux x86_64",
      hardwareConcurrency: 16,
      language: "en-US",
      timeZone: mainTZ,
    },
  });
  assert.deepEqual(fingerSignalNames(hcEnv), ["worker_mismatch"]);

  // Mismatched timeZone -> worker_mismatch
  const tzEnv = await runCollector(source, {
    workerResult: {
      platform: "Linux x86_64",
      hardwareConcurrency: 8,
      language: "en-US",
      timeZone: mainTZ === "UTC" ? "America/New_York" : "UTC",
    },
  });
  assert.deepEqual(fingerSignalNames(tzEnv), ["worker_mismatch"]);

  // Strict CSP throws when creating blob: Worker -> silently skipped, zero false positives
  const cspEnv = await runCollector(source, { workerThrow: true });
  assert.deepEqual(fingerSignalNames(cspEnv), []);
  assert.equal(cspEnv.workerState.revoked, true);
});

test("collector.js reports webdriver when navigator.webdriver is true and stays silent otherwise", async () => {
  const botEnv = await runCollector(source, { webdriver: true });
  assert.deepEqual(fingerSignalNames(botEnv), ["webdriver"]);

  const cleanEnv = await runCollector(source, { webdriver: false });
  assert.deepEqual(fingerSignalNames(cleanEnv), []);
});

test("collector.js reports chrome_inconsistent on desktop Chrome UA without window.chrome", async () => {
  // Desktop Chrome UA without window.chrome -> chrome_inconsistent
  const missingChromeEnv = await runCollector(source, {
    userAgent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36",
    platform: "Win32",
    omitChrome: true,
  });
  assert.deepEqual(fingerSignalNames(missingChromeEnv), ["chrome_inconsistent"]);

  // Desktop Chrome UA with window.chrome -> silent
  const normalChromeEnv = await runCollector(source, {
    userAgent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36",
    platform: "Win32",
  });
  assert.deepEqual(fingerSignalNames(normalChromeEnv), []);

  // Excluded non-desktop-Chrome UAs without window.chrome -> silent
  const exemptUAs = [
    {
      userAgent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0.0.0 Safari/537.36 Edg/131.0.0.0",
      platform: "Win32",
    },
    {
      userAgent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0.0.0 Safari/537.36 OPR/114.0.0.0",
      platform: "Win32",
    },
    {
      userAgent: "Mozilla/5.0 (Linux; Android 14; Pixel 8) Chrome/131.0.0.0 Mobile Safari/537.36",
      platform: "Linux armv8l",
      maxTouchPoints: 5,
    },
    {
      userAgent: "Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) CriOS/131.0.0.0 Mobile/15E148",
      platform: "iPhone",
      maxTouchPoints: 5,
    },
    {
      userAgent: "Mozilla/5.0 (X11; Linux x86_64; rv:131.0) Gecko/20100101 Firefox/131.0",
      platform: "Linux x86_64",
    },
  ];
  for (const cfg of exemptUAs) {
    const env = await runCollector(source, { ...cfg, omitChrome: true });
    assert.deepEqual(
      fingerSignalNames(env).filter((a) => a === "chrome_inconsistent"),
      [],
      `unexpected chrome_inconsistent for UA: ${cfg.userAgent}`
    );
  }
});

test("collector.js reports gpu_os_mismatch on contradictory OS and WebGL renderer and stays silent when consistent", async () => {
  // macOS claiming Direct3D / D3D11 -> gpu_os_mismatch
  const macD3D = await runCollector(source, {
    userAgent: "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) Chrome/131.0.0.0",
    platform: "MacIntel",
    webglRenderer: "ANGLE (Intel, Intel(R) UHD Graphics Direct3D11 vs_5_0 ps_5_0)",
  });
  assert.deepEqual(fingerSignalNames(macD3D), ["gpu_os_mismatch"]);

  // Windows claiming Apple M / Apple GPU -> gpu_os_mismatch
  const winApple = await runCollector(source, {
    userAgent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0.0.0",
    platform: "Win32",
    webglRenderer: "ANGLE (Apple, Apple M2 Pro, OpenGL 4.1)",
  });
  assert.deepEqual(fingerSignalNames(winApple), ["gpu_os_mismatch"]);

  const winAppleGPU = await runCollector(source, {
    userAgent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0.0.0",
    platform: "Win32",
    webglRenderer: "Apple GPU",
  });
  assert.deepEqual(fingerSignalNames(winAppleGPU), ["gpu_os_mismatch"]);

  // Consistent macOS + Apple M2 -> silent
  const macConsistent = await runCollector(source, {
    userAgent: "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) Chrome/131.0.0.0",
    platform: "MacIntel",
    webglRenderer: "ANGLE (Apple, Apple M2, OpenGL 4.1)",
  });
  assert.deepEqual(fingerSignalNames(macConsistent), []);

  // Consistent Windows + Direct3D11 -> silent
  const winConsistent = await runCollector(source, {
    userAgent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0.0.0",
    platform: "Win32",
    webglRenderer: "ANGLE (NVIDIA, NVIDIA GeForce RTX 4090 Direct3D11 vs_5_0 ps_5_0)",
  });
  assert.deepEqual(fingerSignalNames(winConsistent), []);
});

const hash8 = (text) => crypto.createHash("sha256").update(text).digest("hex").slice(0, 8);
const featuresOf = (post) => Object.fromEntries(post.body.data.f.split(",").map((pair) => pair.split(":")));
const abnormal = (env) => env.posts.filter((p) => p.body.type === "abnormal").map((p) => p.body.data);

test("collector.js reads the system version and skips an overridden User-Agent", async () => {
  const env = createMockEnv();
  env.sandbox.navigator.userAgentData = mockUserAgentData;
  await runInEnv(source, env);
  assert.equal(featuresOf(env.posts[0]).sv, hash8("Windows|19|x86|64|"));

  const overridden = createMockEnv();
  overridden.sandbox.navigator.userAgentData = {
    async getHighEntropyValues() {
      return { platform: "Windows", platformVersion: "", architecture: "", bitness: "", model: "" };
    },
  };
  await runInEnv(source, overridden);
  assert.equal(featuresOf(overridden.posts[0]).sv, undefined);
});

function withWebGPU(opts = {}) {
  const env = createMockEnv({ responseToken: "tok", ...opts });
  env.adapterRequests = 0;
  env.sandbox.navigator.gpu = {
    async requestAdapter() {
      env.adapterRequests++;
      return {
        info: { vendor: "nvidia", architecture: "lovelace" },
        limits: {
          maxTextureDimension2D: 1,
          maxBufferSize: 2,
          maxStorageBufferBindingSize: 3,
          maxComputeWorkgroupStorageSize: 4,
        },
      };
    },
  };
  return env;
}

test("collector.js caches the WebGPU adapter for the next page and asks again after a week", async () => {
  const want = hash8("nvidia|lovelace|1|2|3|4");
  const env = withWebGPU();
  await runInEnv(source, env);
  assert.equal(env.posts.length, 1, "the page must not report twice");
  assert.equal(featuresOf(env.posts[0]).wg, undefined);

  await runInEnv(source, env);
  assert.equal(env.posts.length, 2);
  assert.equal(featuresOf(env.posts[1]).wg, want);
  assert.equal(env.adapterRequests, 1);

  const stale = withWebGPU({
    initialLocalStorage: { _otv_g: JSON.stringify([Date.now() - 8 * 24 * 3600 * 1000, "old"]) },
  });
  await runInEnv(source, stale);
  assert.equal(stale.adapterRequests, 1);
  assert.equal(JSON.parse(stale.localMap.get("_otv_g"))[1], "nvidia|lovelace|1|2|3|4");
});

test("collector.js drops a late WebGPU answer when another page took over", async () => {
  const env = withWebGPU();
  const { requestAdapter } = env.sandbox.navigator.gpu;
  const newer = JSON.stringify([Date.now(), "newer"]);
  env.sandbox.navigator.gpu.requestAdapter = async () => {
    env.localMap.set("_otv_g", newer);
    return requestAdapter();
  };
  await runInEnv(source, env);
  assert.equal(env.localMap.get("_otv_g"), newer);
});

test("collector.js does not start WebGPU when it cannot cache the answer", async () => {
  // The server disabled local copies.
  const disabled = withWebGPU({ responseToken: "", initialLocalStorage: { _otv_g: JSON.stringify([0, "old"]) } });
  await runInEnv(source, disabled);
  assert.equal(disabled.adapterRequests, 0);
  assert.equal(disabled.localMap.has("_otv_g"), false);

  const blocked = withWebGPU({ throwStorage: true });
  await runInEnv(source, blocked);
  assert.equal(blocked.adapterRequests, 0);
});

// Node runs V8, so a Chromium User-Agent is honest here.
test("collector.js reports engine_mismatch when the engine contradicts the User-Agent", async () => {
  const chrome = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36";
  const cases = [
    { userAgent: chrome, want: [] },
    {
      userAgent: "Mozilla/5.0 (X11; Linux x86_64; rv:131.0) Gecko/20100101 Firefox/131.0",
      want: [{ action: "engine_mismatch", claim: "firefox", engine: "v8" }],
    },
    {
      userAgent: "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 Safari/605.1.15",
      platform: "MacIntel",
      want: [{ action: "engine_mismatch", claim: "safari", engine: "v8" }],
    },
    // Chrome for iOS may use either engine, and old Edge had its own.
    {
      userAgent: "Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) CriOS/131.0.0.0 Mobile/15E148 Safari/604.1",
      platform: "iPhone",
      maxTouchPoints: 5,
      want: [],
    },
    { userAgent: `${chrome} Edge/18.19041`, want: [] },
    // An older engine under a newer User-Agent.
    {
      userAgent: chrome,
      before: "delete Set.prototype.union;",
      want: [{ action: "engine_mismatch", claim: "chromium 131", missing: "Set.prototype.union" }],
    },
    { userAgent: chrome.replace("131", "121"), before: "delete Set.prototype.union;", want: [] },
    // Frameworks replace whole built-ins and leave out newer methods.
    { userAgent: chrome, before: "globalThis.Set = class Set {};", want: [] },
    { userAgent: chrome, before: "globalThis.Promise = class extends Promise {}; Promise.try = undefined;", want: [] },
    // The page changed the stack format, so the engine is not certain.
    { userAgent: "Mozilla/5.0 (X11; Linux x86_64; rv:131.0) Gecko/20100101 Firefox/131.0", before: "Error.stackTraceLimit = 0;", want: [] },
  ];
  for (const { want, before = "", ...opts } of cases) {
    const env = await runCollector(before + source, { ...opts, omitChrome: false });
    assert.deepEqual(fingerSignals(env), want, `${opts.userAgent} ${before}`);
  }
});

function inputEnv() {
  const handlers = {};
  const env = createMockEnv({ globals: { addEventListener: (type, fn) => (handlers[type] = fn) } });
  let clock = 1000;
  const send = (type, props) => handlers[type]({ isTrusted: true, pointerType: "mouse", timeStamp: clock, ...props });
  env.wait = (ms) => (clock += ms);
  env.move = (x, y, props) => send("pointermove", { clientX: x, clientY: y, ...props });
  env.click = (x, y, props) => send("pointerdown", { clientX: x, clientY: y, ...props });
  env.jump = (x, y, props) => {
    env.move(x, y, props);
    env.click(x, y, props);
    clock += 500;
  };
  env.glide = (from) => {
    for (let i = 0; i < 13; i++) env.move(from + Math.floor(i * 14.3), Math.floor(i * 9.7));
  };
  env.type = (text, held, props) => {
    for (const key of text) {
      send("keydown", { key, code: `Key${key}`, ...props });
      clock += held;
      send("keyup", { key, code: `Key${key}` });
      clock += 100;
    }
  };
  env.settled = async () => {
    await new Promise((r) => setTimeout(r, 20));
    return abnormal(env).filter((d) => d.action === "robotic_input");
  };
  return env;
}

const PLACES = [[10, 10], [200, 50], [400, 300], [100, 500], [300, 100]];

test("collector.js reports robotic_input once for input that hands do not produce", async () => {
  const jumping = inputEnv();
  await runInEnv(source, jumping);
  for (const [x, y] of PLACES) jumping.jump(x, y);
  assert.deepEqual(await jumping.settled(), [
    { action: "robotic_input", clicks_without_movement: "3", uniform_movements: "0", instant_keys: "0" },
  ]);

  const gliding = inputEnv();
  await runInEnv(source, gliding);
  gliding.glide(0);
  gliding.wait(3000);
  gliding.glide(500);
  assert.equal((await gliding.settled())[0].uniform_movements, "2");

  // User name, password, button.
  const login = inputEnv();
  await runInEnv(source, login);
  login.jump(10, 10);
  login.type("username", 0.4);
  login.jump(10, 90);
  login.type("password", 0.4);
  login.jump(10, 170);
  assert.deepEqual(await login.settled(), [
    { action: "robotic_input", clicks_without_movement: "2", uniform_movements: "0", instant_keys: "16" },
  ]);
});

test("collector.js accepts ordinary and assisted input", async () => {
  const cases = {
    "moves before clicks": (e) => {
      for (const [x, y] of PLACES) {
        for (const d of [9, 5, 2, 0]) e.move(x - d * d, y - d);
        e.click(x, y);
      }
    },
    "ordinary clicks between jumps": (e) => {
      for (const [x, y] of PLACES) {
        e.jump(x, y);
        for (let d = 1; d <= 5; d++) e.move(x + d, y);
        e.click(x + 5, y);
      }
    },
    "jumps far apart in time": (e) => {
      for (const [x, y] of PLACES) {
        e.jump(x, y);
        e.wait(11000);
      }
    },
    "clicks nearby between jumps": (e) => {
      for (const x of [0, 100, 105, 200, 205, 300, 305, 400]) e.jump(x, 10);
    },
    "a pause within a glide": (e) => {
      for (let i = 0; i < 26; i++) {
        if (i === 12) e.wait(60000);
        e.move(i * 10, i * 5);
        e.wait(30);
      }
    },
    "glides far apart in time": (e) => {
      for (let i = 0; i < 4; i++) {
        e.glide(i * 100);
        e.wait(11000);
      }
    },
    "repeated clicks in place": (e) => {
      for (let i = 0; i < 9; i++) e.click(50, 50);
    },
    "accelerating movement": (e) => {
      for (let i = 0; i < 60; i++) e.move(Math.round(i * i * 0.6), Math.round(i * i * 0.4));
    },
    "keyboard-driven pointer": (e) => {
      for (let i = 0; i < 40; i++) e.move(i * 10, 100);
      for (let i = 0; i < 40; i++) e.move(400 + i * 10, 100 + i * 10);
    },
    "barcode scanner after one jump": (e) => {
      e.jump(10, 10);
      e.jump(300, 90);
      e.type("0123456789", 1);
    },
    "human typing between jumps": (e) => {
      for (const [x, y] of PLACES.slice(0, 3)) {
        e.jump(x, y);
        e.type("username", 80);
      }
    },
    "input method composition": (e) => {
      for (const [x, y] of PLACES.slice(0, 3)) e.jump(x, y);
      e.type("username", 1, { isComposing: true });
    },
    "coarse clock": (e) => {
      for (const [x, y] of PLACES.slice(0, 3)) e.jump(x, y);
      e.type("username", 0);
    },
    touch: (e) => {
      for (const [x, y] of PLACES) e.jump(x, y, { pointerType: "touch" });
    },
    "events made by the page": (e) => {
      for (const [x, y] of PLACES) e.jump(x, y, { isTrusted: false });
    },
  };
  for (const [name, act] of Object.entries(cases)) {
    const env = inputEnv();
    await runInEnv(source, env);
    act(env);
    assert.deepEqual(await env.settled(), [], name);
  }
});

test("collector.js reports the STUN address only when a STUN server is configured", async () => {
  const servers = [];
  class MockPeer {
    constructor(config) {
      servers.push(config.iceServers[0].urls);
    }
    createDataChannel() {}
    async createOffer() {
      return {};
    }
    async setLocalDescription() {
      this.onicecandidate({ candidate: { type: "host", address: "abc.local" } });
      this.onicecandidate({ candidate: { type: "srflx", address: "198.51.100.7" } });
      this.onicecandidate({ candidate: null });
    }
    close() {}
  }
  const webrtc = (env) => env.posts.filter((p) => p.body.type === "webrtc").map((p) => p.body.data);
  const globals = { RTCPeerConnection: MockPeer };

  assert.deepEqual(webrtc(await runCollector(source, { globals })), []);
  assert.deepEqual(webrtc(await runCollector(source.replace("__OTV_STUN_SERVER__", ""), { globals })), []);
  assert.equal(servers.length, 0);

  const configured = await runCollector(source.replace("__OTV_STUN_SERVER__", "example.com:3478"), { globals });
  const { f } = configured.posts.find((p) => p.body.type === "finger").body.data;
  assert.ok(f);
  assert.deepEqual(webrtc(configured), [{ address: "198.51.100.7", f }]);
  assert.deepEqual(servers, ["stun:example.com:3478"]);

  const turnConfigs = [];
  class TurnPeer {
    constructor(config) {
      const s = config.iceServers[0];
      turnConfigs.push({ urls: s.urls, username: s.username, credential: s.credential });
    }
    createDataChannel() {}
    async createOffer() {
      return {};
    }
    async setLocalDescription() {
      this.onicecandidate({ candidate: null });
    }
    close() {}
  }
  const verified = await runCollector(source.replace("__OTV_STUN_SERVER__", "example.com:3478"), {
    globals: { RTCPeerConnection: TurnPeer },
    fingerResponse: { d: "tok-1", su: "u-proof-1", sp: "p-secret-1" },
  });
  const { f: vf } = verified.posts.find((p) => p.body.type === "finger").body.data;
  assert.deepEqual(turnConfigs, [{ urls: "turn:example.com:3478?transport=udp", username: "u-proof-1", credential: "p-secret-1" }]);
  assert.deepEqual(webrtc(verified), [{ proof: "u-proof-1", f: vf }]);
});

test("collector.js finishes webrtcProof promptly after receiving a 403 error from STUNVerifier", async () => {
  let closed = false;
  class Turn403Peer {
    createDataChannel() {}
    async createOffer() {
      return {};
    }
    async setLocalDescription() {
      // Simulate a host with extra slow virtual interfaces that never fire candidate=null
      // quickly, while STUNVerifier immediately replies 403 Forbidden after verifying the proof.
      setTimeout(() => {
        if (this.onicecandidateerror) this.onicecandidateerror({ errorCode: 701 });
        if (this.onicecandidateerror) this.onicecandidateerror({ errorCode: 403 });
      }, 10);
    }
    close() {
      closed = true;
    }
  }
  const t0 = Date.now();
  const env = await runCollector(source.replace("__OTV_STUN_SERVER__", "example.com:3478"), {
    globals: { RTCPeerConnection: Turn403Peer },
    fingerResponse: { d: "tok-403", su: "u-403", sp: "p-403" },
  });
  // Before the 500ms dual-stack settle window finishes, the peer stays open so a slower
  // second address family can still complete its 403 challenge.
  assert.equal(closed, false);
  await new Promise((r) => setTimeout(r, 600));
  const elapsed = Date.now() - t0;
  const posts = env.posts.filter((p) => p.body.type === "webrtc").map((p) => p.body.data);
  assert.equal(posts.length, 1);
  assert.equal(posts[0].proof, "u-403");
  assert.equal(closed, true);
  assert.ok(elapsed < 1800, `expected webrtcProof to settle promptly after 403, took ${elapsed}ms`);
});

test("collector.js solves PoW challenges covering features and embedded signals without using subtle.digest", async () => {
  const challengeToken = "0123456789abcdef0123456789abcdef.1800000000.10.fedcba9876543210fedcba9876543210";
  const difficulty = 10;
  const verifyPoW = (token, rawF, signals, nonce, bits) => {
    const canon = (signals || [])
      .map((s) => {
        if (typeof s === "string") return s;
        const ks = Object.keys(s).filter((k) => k !== "action").sort();
        return ks.length ? `${s.action}?${ks.map((k) => `${k}=${s[k]}`).join("&")}` : s.action;
      })
      .join("\n");
    const sum = crypto.createHash("sha256").update(`${token}\x00${rawF}\x00${canon}\x00${nonce}`).digest();
    const full = bits >> 3;
    const rem = bits & 7;
    for (let i = 0; i < full; i++) assert.equal(sum[i], 0);
    if (rem > 0) assert.equal(sum[full] >>> (8 - rem), 0);
  };

  // Mode 1: Proactive challenge via __OTV_CHALLENGE__="1"
  const envProactive = createMockEnv({
    webdriver: true,
    userAgent: "Mozilla/5.0 (X11; Linux x86_64; rv:131.0) Gecko/20100101 Firefox/131.0",
    onFetch: async (_url, body) => {
      if (body.type === "challenge") {
        return { ok: true, status: 200, async json() { return { c: challengeToken, d: difficulty }; } };
      }
      return { ok: true, status: 200, async json() { return { d: "tok-proactive" }; } };
    },
  });
  let subtleCalls = 0;
  const origDigest = envProactive.sandbox.crypto.subtle.digest;
  envProactive.sandbox.crypto.subtle.digest = async (...args) => {
    subtleCalls++;
    return origDigest(...args);
  };
  await runInEnv(source.replace("__OTV_CHALLENGE__", "1"), envProactive);
  assert.deepEqual(envProactive.posts.map((p) => p.body.type), ["challenge", "finger"]);
  const fingerBody = envProactive.posts[1].body;
  assert.equal(fingerBody.data.c, challengeToken);
  assert.ok(fingerBody.data.n, "expected non-empty PoW nonce");
  assert.equal(fingerBody.signals.length, 2);
  verifyPoW(challengeToken, fingerBody.data.f, fingerBody.signals, fingerBody.data.n, difficulty);
  assert.ok(subtleCalls < 40, `PoW must not call crypto.subtle.digest (called ${subtleCalls} times)`);
  assert.equal(envProactive.localMap.get("_otv_k"), "tok-proactive");

  // Mode 2: Automatic 428 challenge negotiation when placeholder is not enabled
  let fingerAttempts = 0;
  const env428 = createMockEnv({
    onFetch: async (_url, body) => {
      if (body.type === "finger") {
        fingerAttempts++;
        if (!body.data.c) {
          return { ok: false, status: 428, async json() { return { c: challengeToken, d: difficulty }; } };
        }
        return { ok: true, status: 200, async json() { return { d: "tok-428" }; } };
      }
      return { ok: true, status: 200, async json() { return {}; } };
    },
  });
  await runInEnv(source, env428);
  assert.equal(fingerAttempts, 2);
  const retried = env428.posts[1].body;
  assert.equal(retried.data.c, challengeToken);
  verifyPoW(challengeToken, retried.data.f, retried.signals, retried.data.n, difficulty);
  assert.equal(env428.localMap.get("_otv_k"), "tok-428");

  // Mode 3: 403 with a fresh challenge retries once and succeeds; plain 403 without "c" does not retry
  const freshToken = "abcdef0123456789abcdef0123456789.1800000001.10.0123456789abcdef0123456789abcdef";
  let attempts403 = 0;
  const env403Retry = createMockEnv({
    onFetch: async (_url, body) => {
      if (body.type === "challenge") {
        return { ok: true, status: 200, async json() { return { c: challengeToken, d: difficulty }; } };
      }
      if (body.type === "finger") {
        attempts403++;
        if (attempts403 === 1) {
          return { ok: false, status: 403, async json() { return { error: "invalid report challenge", c: freshToken, d: difficulty }; } };
        }
        return { ok: true, status: 200, async json() { return { d: "tok-403-recovered" }; } };
      }
      return { ok: true, status: 200, async json() { return {}; } };
    },
  });
  await runInEnv(source.replace("__OTV_CHALLENGE__", "1"), env403Retry);
  assert.equal(attempts403, 2);
  const recovered = env403Retry.posts[2].body;
  assert.equal(recovered.data.c, freshToken);
  verifyPoW(freshToken, recovered.data.f, recovered.signals, recovered.data.n, difficulty);
  assert.equal(env403Retry.localMap.get("_otv_k"), "tok-403-recovered");

  let plain403Attempts = 0;
  const envPlain403 = createMockEnv({
    onFetch: async (_url, body) => {
      if (body.type === "finger") {
        plain403Attempts++;
        return { ok: false, status: 403, async json() { return { error: "forbidden" }; } };
      }
      return { ok: true, status: 200, async json() { return {}; } };
    },
  });
  await runInEnv(source, envPlain403);
  assert.equal(plain403Attempts, 1);

  // Mode 4: Incremental SHA-256 prefix boundary check (tail lengths spanning 55/56/63/64 bytes)
  for (const padLen of [0, 1, 7, 52, 55, 56, 62, 63, 64, 65, 119, 127]) {
    const tok = "a".repeat(padLen) + ".1800000000.8.bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    const envPad = createMockEnv({
      onFetch: async (_url, body) => {
        if (body.type === "challenge") {
          return { ok: true, status: 200, async json() { return { c: tok, d: 8 }; } };
        }
        return { ok: true, status: 200, async json() { return { d: "tok-pad" }; } };
      },
    });
    await runInEnv(source.replace("__OTV_CHALLENGE__", "1"), envPad);
    const fb = envPad.posts[1].body;
    verifyPoW(tok, fb.data.f, fb.signals, fb.data.n, 8);
  }
});

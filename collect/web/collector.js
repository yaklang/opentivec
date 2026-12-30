(() => {
  "use strict";

  if (
    typeof Promise !== "function" ||
    typeof fetch !== "function" ||
    typeof TextEncoder !== "function" ||
    !window.crypto ||
    !window.crypto.subtle ||
    typeof Intl !== "object" ||
    typeof Object.entries !== "function"
  ) {
    return;
  }

  // Host-page isolation: every callback is wrapped so collector failures never surface to window.onerror,
  // and no host globals, prototypes, or visible DOM nodes are ever modified.
  const guard = (fn) =>
    function (...args) {
      try {
        return fn.apply(this, args);
      } catch (_) {
        return undefined;
      }
    };

  const listen = (target, type, fn, options) => {
    try {
      target.addEventListener(type, guard(fn), options);
    } catch (_) {}
  };

  try {
    const PLACEHOLDER = "__OTV_REPORT_ENDPOINT__";
    const scriptEndpoint =
      (document.currentScript &&
        document.currentScript.dataset &&
        document.currentScript.dataset.endpoint) ||
      "";
    const endpoint =
      PLACEHOLDER !== "__OTV_" + "REPORT_ENDPOINT__"
        ? PLACEHOLDER
        : scriptEndpoint || "/otv/report";
    const STUN_PLACEHOLDER = "__OTV_STUN_SERVER__";
    const stunServer =
      STUN_PLACEHOLDER !== "__OTV_" + "STUN_SERVER__"
        ? STUN_PLACEHOLDER
        : (document.currentScript &&
            document.currentScript.dataset &&
            document.currentScript.dataset.stun) ||
          "";
    const CHALLENGE_PLACEHOLDER = "__OTV_CHALLENGE__";
    const challengeEnabled =
      (CHALLENGE_PLACEHOLDER !== "__OTV_" + "CHALLENGE__"
        ? CHALLENGE_PLACEHOLDER
        : (document.currentScript &&
            document.currentScript.dataset &&
            document.currentScript.dataset.challenge) ||
          "") === "1";

    const encoder = new TextEncoder();

    // Pure-JS incremental SHA-256 for PoW solving: pre-compresses all full 64-byte blocks of the
    // fixed prefix once so each nonce attempt hashes only 1-2 blocks with zero per-attempt heap
    // allocations and never touches crypto.subtle.digest.
    const SHA256_K = new Int32Array([
      0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
      0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
      0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
      0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
      0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
      0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
      0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
      0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
    ]);
    const SHA256_IV = new Int32Array([
      0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
      0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
    ]);
    const HEX_BYTES = [48, 49, 50, 51, 52, 53, 54, 55, 56, 57, 97, 98, 99, 100, 101, 102];
    const sha256W = new Int32Array(64);

    function compressSHA256Block(state, buf, off) {
      for (let i = 0; i < 16; i++) {
        const j = off + i * 4;
        sha256W[i] = (buf[j] << 24) | (buf[j + 1] << 16) | (buf[j + 2] << 8) | buf[j + 3];
      }
      for (let i = 16; i < 64; i++) {
        const w15 = sha256W[i - 15];
        const w2 = sha256W[i - 2];
        const s0 = ((w15 >>> 7) | (w15 << 25)) ^ ((w15 >>> 18) | (w15 << 14)) ^ (w15 >>> 3);
        const s1 = ((w2 >>> 17) | (w2 << 15)) ^ ((w2 >>> 19) | (w2 << 13)) ^ (w2 >>> 10);
        sha256W[i] = (sha256W[i - 16] + s0 + sha256W[i - 7] + s1) | 0;
      }
      let a = state[0], b = state[1], c = state[2], d = state[3];
      let e = state[4], f = state[5], g = state[6], h = state[7];
      for (let i = 0; i < 64; i++) {
        const S1 = ((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7));
        const ch = (e & f) ^ (~e & g);
        const t1 = (h + S1 + ch + SHA256_K[i] + sha256W[i]) | 0;
        const S0 = ((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10));
        const maj = (a & b) ^ (a & c) ^ (b & c);
        const t2 = (S0 + maj) | 0;
        h = g; g = f; f = e; e = (d + t1) | 0;
        d = c; c = b; b = a; a = (t1 + t2) | 0;
      }
      state[0] = (state[0] + a) | 0; state[1] = (state[1] + b) | 0;
      state[2] = (state[2] + c) | 0; state[3] = (state[3] + d) | 0;
      state[4] = (state[4] + e) | 0; state[5] = (state[5] + f) | 0;
      state[6] = (state[6] + g) | 0; state[7] = (state[7] + h) | 0;
    }

    function hasZeroBitsWords(state, bits) {
      const full = bits >> 5;
      const rem = bits & 31;
      for (let i = 0; i < full; i++) {
        if (state[i] !== 0) return false;
      }
      return rem === 0 || (state[full] >>> (32 - rem)) === 0;
    }

    // Matches collect.CanonicalSignals in Go byte-for-byte so challenge proofs cover embedded signals.
    function canonicalSignals(signals) {
      if (!signals || !signals.length) return "";
      return signals
        .map((sig) => {
          if (typeof sig === "string") return sig;
          const action = String(sig.action || "");
          const keys = Object.keys(sig).filter((k) => k !== "action").sort();
          if (!keys.length) return action;
          return action + "?" + keys.map((k) => `${k}=${sig[k]}`).join("&");
        })
        .join("\n");
    }

    async function solveChallenge(token, rawFeatures, signals, difficulty) {
      if (!token) return "";
      if (!difficulty || difficulty <= 0) return "0";
      if (difficulty > 20) return "";
      const prefix = encoder.encode(`${token}\x00${rawFeatures || ""}\x00${canonicalSignals(signals)}\x00`);
      const fullBytes = prefix.length & ~63;
      const tailLen = prefix.length - fullBytes;
      const baseState = new Int32Array(SHA256_IV);
      for (let off = 0; off < fullBytes; off += 64) {
        compressSHA256Block(baseState, prefix, off);
      }
      const tailBuf = new Uint8Array(128);
      if (tailLen > 0) tailBuf.set(prefix.subarray(fullBytes), 0);
      const workState = new Int32Array(8);
      const maxAttempts = Math.min(1 << 24, Math.max(1 << 16, 1 << Math.min(difficulty + 4, 24)));
      const nowMs = () =>
        typeof performance === "object" && performance && typeof performance.now === "function"
          ? performance.now()
          : Date.now();
      let sliceStart = nowMs();

      for (let n = 0; n < maxAttempts; n++) {
        let nonceLen = 0;
        if (n === 0) {
          tailBuf[tailLen] = 48;
          nonceLen = 1;
        } else {
          let v = n;
          while (v > 0) {
            tailBuf[tailLen + nonceLen++] = HEX_BYTES[v & 15];
            v >>>= 4;
          }
          for (let l = tailLen, r = tailLen + nonceLen - 1; l < r; l++, r--) {
            const tmp = tailBuf[l];
            tailBuf[l] = tailBuf[r];
            tailBuf[r] = tmp;
          }
        }
        const remLen = tailLen + nonceLen;
        const paddedLen = ((remLen + 9 + 63) >> 6) << 6;
        tailBuf[remLen] = 0x80;
        tailBuf.fill(0, remLen + 1, paddedLen - 8);
        const bitLen = (prefix.length + nonceLen) * 8;
        const hi = Math.floor(bitLen / 0x100000000);
        const lo = bitLen >>> 0;
        tailBuf[paddedLen - 8] = (hi >>> 24) & 0xff;
        tailBuf[paddedLen - 7] = (hi >>> 16) & 0xff;
        tailBuf[paddedLen - 6] = (hi >>> 8) & 0xff;
        tailBuf[paddedLen - 5] = hi & 0xff;
        tailBuf[paddedLen - 4] = (lo >>> 24) & 0xff;
        tailBuf[paddedLen - 3] = (lo >>> 16) & 0xff;
        tailBuf[paddedLen - 2] = (lo >>> 8) & 0xff;
        tailBuf[paddedLen - 1] = lo & 0xff;

        workState.set(baseState);
        compressSHA256Block(workState, tailBuf, 0);
        if (paddedLen === 128) compressSHA256Block(workState, tailBuf, 64);
        if (hasZeroBitsWords(workState, difficulty)) return n.toString(16);

        if ((n & 255) === 255 && nowMs() - sliceStart >= 12) {
          await new Promise((resolve) => setTimeout(resolve, 0));
          sliceStart = nowMs();
        }
      }
      return "";
    }

    async function digest(value) {
      const bytes = await crypto.subtle.digest("SHA-256", encoder.encode(String(value)));
      return Array.from(new Uint8Array(bytes), (item) => (item + 256).toString(16).slice(1)).join("");
    }

    // Resolves to undefined when a probe has not settled in time, so it cannot hold up the report.
    function settle(probe) {
      return Promise.race([probe, new Promise((resolve) => setTimeout(resolve, 2000))]);
    }

    async function canvasFingerprint() {
      const canvas = document.createElement("canvas");
      canvas.width = 240;
      canvas.height = 60;
      const context = canvas.getContext("2d");
      if (!context) return "";
      context.textBaseline = "alphabetic";
      context.fillStyle = "#17324d";
      context.fillRect(2, 2, 236, 56);
      context.font = "17px Arial";
      context.fillStyle = "#f2b134";
      context.fillText("OpenTIVec 2026", 8, 34);
      return digest(canvas.toDataURL());
    }

    async function audioFingerprint() {
      const Audio = window.OfflineAudioContext || window.webkitOfflineAudioContext;
      if (!Audio) return "";
      try {
        const context = new Audio(1, 4410, 44100);
        const oscillator = context.createOscillator();
        const compressor = context.createDynamicsCompressor();
        oscillator.type = "triangle";
        oscillator.frequency.value = 10000;
        oscillator.connect(compressor);
        compressor.connect(context.destination);
        oscillator.start(0);
        const buffer = await settle(context.startRendering());
        if (!buffer) return "";
        return digest(Array.from(buffer.getChannelData(0).slice(4000, 4096)).join(","));
      } catch (_) {
        return "";
      }
    }

    const FONTS = [
      "Arial", "Arial Black", "Calibri", "Cambria", "Comic Sans MS", "Consolas", "Courier New",
      "Georgia", "Helvetica", "Impact", "Lucida Console", "Microsoft YaHei", "Microsoft JhengHei",
      "MS Gothic", "PingFang SC", "Hiragino Sans GB", "SimSun", "SimHei", "KaiTi", "FangSong",
      "Noto Sans CJK SC", "Source Han Sans SC", "WenQuanYi Micro Hei", "Segoe UI", "Tahoma",
      "Times New Roman", "Trebuchet MS", "Verdana", "Ubuntu", "DejaVu Sans", "Liberation Sans",
      "Roboto", "Menlo", "Monaco", "Optima", "Palatino", "Garamond", "Futura", "Gill Sans",
      "Candara",
    ];

    function fontsAvailable() {
      const context = document.createElement("canvas").getContext("2d");
      if (!context) return "";
      const width = (font) => {
        context.font = `48px ${font}`;
        return context.measureText("mmmmmmmmmmlli中文字体").width;
      };
      const base = {
        monospace: width("monospace"),
        serif: width("serif"),
        "sans-serif": width("sans-serif"),
      };
      return FONTS.filter((font) =>
        Object.keys(base).some((fallback) => width(`"${font}", ${fallback}`) !== base[fallback])
      ).join(",");
    }

    function webglDetails() {
      const canvas = document.createElement("canvas");
      const gl = canvas.getContext("webgl") || canvas.getContext("experimental-webgl");
      if (!gl) return {};
      const info = gl.getExtension("WEBGL_debug_renderer_info");
      const params = [
        gl.MAX_TEXTURE_SIZE,
        gl.MAX_RENDERBUFFER_SIZE,
        gl.MAX_VERTEX_ATTRIBS,
        gl.MAX_VARYING_VECTORS,
        gl.MAX_VERTEX_UNIFORM_VECTORS,
        gl.MAX_FRAGMENT_UNIFORM_VECTORS,
      ]
        .map((p) => gl.getParameter(p))
        .join(",");
      const precision = ["VERTEX_SHADER", "FRAGMENT_SHADER"]
        .map((shader) =>
          ["HIGH_FLOAT", "MEDIUM_FLOAT", "HIGH_INT"]
            .map((type) => {
              const p = gl.getShaderPrecisionFormat(gl[shader], gl[type]);
              return p ? `${p.rangeMin}.${p.rangeMax}.${p.precision}` : "";
            })
            .join("/")
        )
        .join("|");
      return {
        renderer: info
          ? `${gl.getParameter(info.UNMASKED_VENDOR_WEBGL)}|${gl.getParameter(info.UNMASKED_RENDERER_WEBGL)}`
          : "",
        params: params + "|" + (gl.getSupportedExtensions() || []).slice().sort().join(","),
        precision,
      };
    }

    // Starting the GPU for this can take seconds, so a page sends what an earlier page cached and
    // refreshWebGPU asks at most once a week, after the page's reports.
    const WEBGPU_KEY = "_otv_g";
    const WEBGPU_MAX_AGE = 7 * 24 * 3600 * 1000;

    function cachedWebGPU() {
      try {
        const [at, value] = JSON.parse(localStorage.getItem(WEBGPU_KEY));
        return { value: String(value), fresh: Math.abs(Date.now() - at) < WEBGPU_MAX_AGE };
      } catch (_) {
        return { value: "", fresh: false };
      }
    }

    async function refreshWebGPU() {
      const old = cachedWebGPU();
      if (old.fresh || !navigator.gpu) return;
      // Keeps other pages from asking too. Expires after a minute in case this page closes first.
      const retryAt = Date.now() - WEBGPU_MAX_AGE + 60000;
      const claim = JSON.stringify([retryAt, old.value, Math.random()]);
      localStorage.setItem(WEBGPU_KEY, claim);
      const value = await webgpuAdapter();
      // A page that took over, or a server that disabled local copies, has changed the entry since.
      if (localStorage.getItem(WEBGPU_KEY) === claim) {
        localStorage.setItem(WEBGPU_KEY, JSON.stringify([Date.now(), value]));
      }
    }

    async function webgpuAdapter() {
      const adapter = await navigator.gpu.requestAdapter();
      if (!adapter) return "";
      const info = adapter.info || {};
      const limits = adapter.limits || {};
      return [
        info.vendor,
        info.architecture,
        limits.maxTextureDimension2D,
        limits.maxBufferSize,
        limits.maxStorageBufferBindingSize,
        limits.maxComputeWorkgroupStorageSize,
      ].join("|");
    }

    // The major version only, so that monthly system updates keep the digest.
    async function systemVersion() {
      const data = navigator.userAgentData;
      if (!data || !data.getHighEntropyValues) return "";
      const v = await settle(
        data.getHighEntropyValues(["platformVersion", "architecture", "bitness", "model"])
      );
      if (!v) return "";
      const major = String(v.platformVersion || "").split(".")[0];
      // Browsers with an overridden User-Agent return the platform alone.
      if (!major && !v.architecture && !v.model) return "";
      return [v.platform, major, v.architecture, v.bitness, v.model].join("|");
    }

    // 26 per-feature digests (8 hex chars each) matching fingerprint.Weights:
    //   weight 3: gl, gp, gx, ft, hc, dm, pf, mp, mc
    //   weight 2: cv, au, tz, to, it, vo, sr, wg, sv
    //   weight 1: sc, sa, cd, pr, tp, pt, lg, sq
    async function featureDigests(canvas, audio, details, system) {
      details = details || {};

      const probes = {
        gl: () => details.renderer,
        gp: () => details.params,
        gx: () => details.precision,
        ft: fontsAvailable,
        hc: () => navigator.hardwareConcurrency,
        dm: () => navigator.deviceMemory,
        pf: () => navigator.platform,
        mp: () =>
          [
            Math.tan(-1e300),
            Math.sinh(1),
            Math.acosh(1e300),
            Math.expm1(1),
            Math.cbrt(Math.PI),
            Math.log1p(10),
          ].join(","),
        mc: () => {
          const video = document.createElement("video");
          return [
            'video/mp4; codecs="avc1.42E01E"',
            'video/webm; codecs="vp9"',
            'video/mp4; codecs="hev1"',
            'video/webm; codecs="av01.0.05M.08"',
            'audio/ogg; codecs="opus"',
            'audio/mp4; codecs="mp4a.40.2"',
            "audio/flac",
          ]
            .map((t) => video.canPlayType(t))
            .join(",");
        },
        cv: () => canvas,
        au: () => audio,
        tz: () => Intl.DateTimeFormat().resolvedOptions().timeZone,
        to: () =>
          new Date(2026, 0, 1).getTimezoneOffset() +
          "/" +
          new Date(2026, 6, 1).getTimezoneOffset(),
        it: () =>
          `${new Intl.NumberFormat().format(1234567.891)}|${new Intl.DateTimeFormat().format(0)}`,
        vo: () =>
          window.speechSynthesis
            ? speechSynthesis
                .getVoices()
                .map((v) => v.name)
                .sort()
                .join(",")
            : "",
        sr: () => `${navigator.vendor}|${navigator.productSub}`,
        wg: () => cachedWebGPU().value,
        sv: () => system,
        sc: () => `${screen.width}x${screen.height}`,
        sa: () => `${screen.availWidth}x${screen.availHeight}`,
        cd: () => screen.colorDepth,
        pr: () => window.devicePixelRatio,
        tp: () => navigator.maxTouchPoints,
        pt: () =>
          ["(pointer: fine)", "(pointer: coarse)", "(hover: hover)"]
            .map((q) => (window.matchMedia && matchMedia(q).matches ? 1 : 0))
            .join(""),
        lg: () => (navigator.languages || []).join(","),
      };

      try {
        const estimate =
          navigator.storage && navigator.storage.estimate
            ? await settle(navigator.storage.estimate())
            : null;
        if (estimate && estimate.quota) {
          probes.sq = () => Math.round(Math.log2(estimate.quota));
        }
      } catch (_) {}

      const out = [];
      for (const [code, probe] of Object.entries(probes)) {
        try {
          const value = probe();
          if (value === undefined || value === null || value === "") continue;
          out.push(`${code}:${(await digest(String(value))).slice(0, 8)}`);
        } catch (_) {}
      }
      try {
        const customProbes = window.__otv_probes;
        if (customProbes && typeof customProbes === "object") {
          for (const [code, probe] of Object.entries(customProbes)) {
            if (
              !code ||
              code.includes(":") ||
              code.includes(",") ||
              typeof probe !== "function" ||
              Object.prototype.hasOwnProperty.call(probes, code)
            ) {
              continue;
            }
            try {
              const value = await settle(probe());
              if (value === undefined || value === null || value === "") continue;
              out.push(`${code}:${(await digest(String(value))).slice(0, 8)}`);
            } catch (_) {}
          }
        }
      } catch (_) {}
      return out.join(",");
    }

    function protoTampered() {
      const fnToString = Function.prototype.toString;
      const isTampered = (fn) => {
        if (typeof fn !== "function") return false;
        try {
          return !fnToString.call(fn).includes("[native code]");
        } catch (_) {
          return true;
        }
      };
      const checks = [
        () =>
          typeof HTMLCanvasElement !== "undefined" &&
          HTMLCanvasElement &&
          HTMLCanvasElement.prototype &&
          HTMLCanvasElement.prototype.toDataURL,
        () =>
          typeof CanvasRenderingContext2D !== "undefined" &&
          CanvasRenderingContext2D &&
          CanvasRenderingContext2D.prototype &&
          CanvasRenderingContext2D.prototype.measureText,
        () => {
          if (typeof Navigator === "undefined" || !Navigator || !Navigator.prototype) return null;
          const desc = Object.getOwnPropertyDescriptor(Navigator.prototype, "platform");
          return desc && desc.get;
        },
        () => {
          if (typeof Navigator === "undefined" || !Navigator || !Navigator.prototype) return null;
          const desc = Object.getOwnPropertyDescriptor(Navigator.prototype, "hardwareConcurrency");
          return desc && desc.get;
        },
      ];
      for (const getFn of checks) {
        try {
          if (isTampered(getFn())) return true;
        } catch (_) {}
      }
      return false;
    }

    function workerMismatch() {
      return new Promise((resolve) => {
        if (
          typeof Worker !== "function" ||
          typeof Blob !== "function" ||
          (typeof URL !== "function" && typeof URL !== "object") ||
          !URL ||
          typeof URL.createObjectURL !== "function"
        ) {
          resolve(false);
          return;
        }
        let settled = false;
        let worker = null;
        let url = "";
        let timer = null;
        const done = (mismatch) => {
          if (settled) return;
          settled = true;
          if (timer) clearTimeout(timer);
          try {
            if (worker) worker.terminate();
          } catch (_) {}
          try {
            if (url && typeof URL.revokeObjectURL === "function") URL.revokeObjectURL(url);
          } catch (_) {}
          resolve(Boolean(mismatch));
        };
        try {
          const code =
            "try{self.postMessage({" +
            'platform:navigator.platform||"",' +
            "hardwareConcurrency:navigator.hardwareConcurrency||0," +
            'language:navigator.language||"",' +
            'timeZone:(typeof Intl==="object"&&Intl.DateTimeFormat)?(Intl.DateTimeFormat().resolvedOptions().timeZone||""):""' +
            "});}catch(_){self.postMessage(null);}";
          const blob = new Blob([code], { type: "application/javascript" });
          url = URL.createObjectURL(blob);
          worker = new Worker(url);
          timer = setTimeout(() => done(false), 1500);
          worker.onmessage = guard((ev) => {
            const w = ev && ev.data;
            if (!w || typeof w !== "object") {
              done(false);
              return;
            }
            const mainPlatform = navigator.platform || "";
            const mainHC = navigator.hardwareConcurrency || 0;
            const mainLang = navigator.language || "";
            let mainTZ = "";
            try {
              mainTZ = Intl.DateTimeFormat().resolvedOptions().timeZone || "";
            } catch (_) {}
            const diff =
              (w.platform && mainPlatform && String(w.platform) !== String(mainPlatform)) ||
              (w.hardwareConcurrency && mainHC && Number(w.hardwareConcurrency) !== Number(mainHC)) ||
              (w.language && mainLang && String(w.language) !== String(mainLang)) ||
              (w.timeZone && mainTZ && String(w.timeZone) !== String(mainTZ));
            done(diff);
          });
          worker.onerror = () => done(false);
        } catch (_) {
          done(false);
        }
      });
    }

    // Compares the JavaScript engine with the browser that the User-Agent claims. Returns the
    // contradiction, or null when there is none or the engine cannot be told for sure.
    function engineMismatch() {
      const ua = navigator.userAgent || "";
      const chromium = (/(?:Chrome|Chromium)\/(\d+)/.exec(ua) || [])[1];
      const firefox = (/ Firefox\/(\d+)/.exec(ua) || [])[1];
      const safari = /Macintosh|iPhone|iPad/.test(ua) && /Version\/[\d.]+.* Safari\//.test(ua);
      if (/Edge\/|Trident\//.test(ua) || !(chromium || firefox || safari)) return null;

      // Only V8 prints native functions on one line and starts stack frames with "at".
      const oneLine = !Function.prototype.toString.call(Math.max).includes("\n");
      const stack = String(new Error("x").stack || "");
      const atFrames = /\n\s+at /.test(stack);
      if (oneLine !== atFrames) return null; // the page may have changed the stack format
      const claim = chromium ? "chromium" : firefox ? "firefox" : "safari";
      if (oneLine !== Boolean(chromium)) return { claim, engine: oneLine ? "v8" : "other" };

      // Language features cannot be switched off, so a release that shipped one always has it.
      // Pages may replace whole built-ins, as zone.js does with Promise, and those prove nothing.
      const isNative = (fn) => Function.prototype.toString.call(fn).includes("[native code]");
      const shipped = [
        ["Array.prototype.toSorted", Array, () => Array.prototype.toSorted, 110, 115],
        ["Object.groupBy", Object, () => Object.groupBy, 117, 119],
        ["Set.prototype.union", Set, () => Set.prototype.union, 122, 127],
        ["RegExp.escape", RegExp, () => RegExp.escape, 136, 134],
      ];
      for (const [name, owner, read, inChromium, inFirefox] of shipped) {
        const since = chromium ? inChromium : firefox ? inFirefox : Infinity;
        if (Number(chromium || firefox) >= since && isNative(owner) && typeof read() !== "function") {
          return { claim: `${claim} ${chromium || firefox}`, missing: name };
        }
      }
      return null;
    }

    // Watches for pointer and key input that hands do not produce, and calls report once with counts.
    // Positions and keys stay in this function. Touch input and events made by scripts are ignored.
    function watchInput(report) {
      const WINDOW = 13;
      const LIMIT_MS = 10000; // evidence further apart than this does not add up
      let points = []; // the latest mouse positions and their times
      let uniform = 0; // stretches of straight movement in equal steps
      let moves = 0; // since the last click
      let click = null;
      let jumps = 0; // clicks in a row at a new place without moving there
      let instant = 0; // key presses in a row that lasted at most 2 ms
      let lastAt = 0; // time of the latest evidence
      let reported = false;
      const down = new Map();

      const evidence = (e) => {
        if (e.timeStamp - lastAt > LIMIT_MS) jumps = uniform = instant = 0;
        lastAt = e.timeStamp;
      };

      const check = () => {
        if (reported) return;
        // Barcode scanners type instantly too, so keys only add to other evidence.
        if (jumps >= 3 || uniform >= 2 || (instant >= 8 && jumps + uniform >= 2)) {
          reported = true;
          report({
            clicks_without_movement: String(jumps),
            uniform_movements: String(uniform),
            instant_keys: String(instant),
          });
        }
      };

      const isUniform = () => {
        const steps = WINDOW - 1;
        const [x, y, startedAt] = points[0];
        if (points[steps][2] - startedAt > LIMIT_MS) return false;
        const dx = (points[steps][0] - x) / steps;
        const dy = (points[steps][1] - y) / steps;
        // Keyboard-driven pointers move uniformly along the axes and diagonals.
        const slant = Math.min(Math.abs(dx), Math.abs(dy), Math.abs(Math.abs(dx) - Math.abs(dy)));
        return (
          Math.hypot(dx, dy) >= 8 &&
          slant >= 1 &&
          points.every(([px, py], i) => Math.abs(px - x - dx * i) <= 1 && Math.abs(py - y - dy * i) <= 1)
        );
      };

      const watch = (type, fn) =>
        listen(window, type, (e) => !reported && e.isTrusted && fn(e), { passive: true, capture: true });

      watch("pointermove", (e) => {
        if (e.pointerType !== "mouse") return;
        const last = points[points.length - 1];
        // Browsers repeat the position after layout changes.
        if (last && last[0] === e.clientX && last[1] === e.clientY) return;
        moves++;
        points.push([e.clientX, e.clientY, e.timeStamp]);
        if (points.length > WINDOW) points.shift();
        if (points.length === WINDOW && isUniform()) {
          evidence(e);
          uniform++;
          points = [];
          check();
        }
      });
      watch("pointerdown", (e) => {
        if (e.pointerType !== "mouse") return;
        if (moves <= 1 && click && Math.hypot(e.clientX - click[0], e.clientY - click[1]) > 30) {
          evidence(e);
          jumps++;
        } else {
          jumps = 0;
        }
        click = [e.clientX, e.clientY];
        moves = 0;
        check();
      });
      watch("keydown", (e) => {
        if (!e.repeat && !e.isComposing && e.code && e.key && e.key.length === 1) down.set(e.code, e.timeStamp);
      });
      watch("keyup", (e) => {
        if (!down.has(e.code)) return;
        const held = e.timeStamp - down.get(e.code);
        down.delete(e.code);
        // Exactly 0 comes from a coarse clock.
        if (held > 0 && held <= 2) {
          evidence(e);
          instant++;
        } else {
          instant = 0;
        }
        check();
      });
    }

    // Proves this browser's UDP exit to the server's STUNVerifier via a TURN 401 challenge.
    async function webrtcProof(username, password) {
      if (!stunServer || !username || !password || typeof RTCPeerConnection !== "function") return false;
      const peer = new RTCPeerConnection({
        iceServers: [{ urls: `turn:${stunServer}?transport=udp`, username, credential: password }],
      });
      let doneTimer = null;
      let maxTimer = null;
      try {
        peer.createDataChannel("");
        await new Promise((resolve) => {
          let settled = false;
          const finish = () => {
            if (settled) return;
            settled = true;
            if (doneTimer) clearTimeout(doneTimer);
            if (maxTimer) clearTimeout(maxTimer);
            resolve();
          };
          maxTimer = setTimeout(finish, 2500);
          peer.onicecandidate = guard(({ candidate }) => {
            if (!candidate) finish();
          });
          peer.onicegatheringstatechange = guard(() => {
            if (peer.iceGatheringState === "complete") finish();
          });
          // STUNVerifier answers a verified Allocate with 403 Forbidden; give dual-stack or
          // secondary sockets a 500ms window to finish instead of waiting on unrelated interfaces.
          peer.onicecandidateerror = guard((ev) => {
            if (ev && ev.errorCode === 403 && !doneTimer) {
              doneTimer = setTimeout(finish, 500);
            }
          });
          peer
            .createOffer()
            .then((offer) => peer.setLocalDescription(offer))
            .catch(finish);
        });
      } finally {
        if (doneTimer) clearTimeout(doneTimer);
        if (maxTimer) clearTimeout(maxTimer);
        peer.close();
      }
      return true;
    }

    // Asks the STUN server for the public addresses of this browser's UDP traffic.
    async function webrtcAddresses() {
      if (!stunServer || typeof RTCPeerConnection !== "function") return [];
      const found = new Set();
      const peer = new RTCPeerConnection({ iceServers: [{ urls: `stun:${stunServer}` }] });
      try {
        peer.createDataChannel("");
        await settle(
          new Promise((resolve, reject) => {
            peer.onicecandidate = guard(({ candidate }) => {
              if (!candidate) resolve();
              else if (candidate.type === "srflx" && candidate.address) found.add(candidate.address);
            });
            peer
              .createOffer()
              .then((offer) => peer.setLocalDescription(offer))
              .catch(reject);
          })
        );
      } finally {
        peer.close();
      }
      return [...found];
    }

    // Anti-fingerprint anomaly signals (advisory only):
    //   canvas_noise: two identical canvas draws produce different digests
    //   env_mismatch: User-Agent contradicts navigator.platform or touch capability
    //   proto_tamper: native browser APIs replaced with non-native JS functions
    //   worker_mismatch: Web Worker navigator/timezone contradicts main thread
    //   webdriver: navigator.webdriver is explicitly true
    //   chrome_inconsistent: desktop Chrome UA without window.chrome
    //   gpu_os_mismatch: WebGL renderer contradicts OS claimed by UA/platform
    //   engine_mismatch: the JavaScript engine is not the browser or version that the UA claims
    // watchInput reports robotic_input. The server derives webrtc_mismatch from webrtcAddresses.
    async function antiFingerprintSignals(renderer, firstCanvas) {
      const signals = [];
      const workerPromise = workerMismatch().catch(() => false);
      try {
        const a = firstCanvas !== undefined ? firstCanvas : await canvasFingerprint();
        const b = await canvasFingerprint();
        if (a && b && a !== b) signals.push("canvas_noise");
      } catch (_) {}
      try {
        const ua = navigator.userAgent || "";
        const platform = navigator.platform || "";
        const contradicts =
          (/Windows NT/.test(ua) && !/^Win/.test(platform)) ||
          (/Macintosh/.test(ua) && !/^Mac/.test(platform)) ||
          (/Android|iPhone|iPad/.test(ua) && navigator.maxTouchPoints === 0);
        if (contradicts) signals.push("env_mismatch");
      } catch (_) {}
      try {
        if (protoTampered()) signals.push("proto_tamper");
      } catch (_) {}
      try {
        if (navigator.webdriver === true) signals.push("webdriver");
      } catch (_) {}
      try {
        const ua = navigator.userAgent || "";
        const isDesktopChrome =
          ua.includes("Chrome/") && !/Edg\/|OPR\/|Android|Mobile|CriOS/.test(ua);
        if (isDesktopChrome && typeof window.chrome === "undefined") {
          signals.push("chrome_inconsistent");
        }
      } catch (_) {}
      try {
        const glRenderer = String(renderer || "");
        if (glRenderer) {
          const ua = navigator.userAgent || "";
          const platform = navigator.platform || "";
          const isMac = ua.includes("Macintosh") || platform.includes("MacIntel");
          const isWin = ua.includes("Windows") || platform.includes("Win32");
          const hasD3D = glRenderer.includes("Direct3D") || glRenderer.includes("D3D11");
          const hasAppleGPU = glRenderer.includes("Apple GPU") || glRenderer.includes("Apple M");
          if ((isMac && hasD3D) || (isWin && hasAppleGPU)) {
            signals.push("gpu_os_mismatch");
          }
        }
      } catch (_) {}
      try {
        const contradiction = engineMismatch();
        if (contradiction) signals.push({ action: "engine_mismatch", ...contradiction });
      } catch (_) {}
      try {
        if (await workerPromise) signals.push("worker_mismatch");
      } catch (_) {}
      return signals;
    }

    async function post(payload) {
      try {
        return await fetch(endpoint, {
          method: "POST",
          credentials: "same-origin",
          cache: "no-store",
          keepalive: true,
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(payload),
        });
      } catch (_) {
        return null;
      }
    }

    // Multi-storage local copy (localStorage + IndexedDB) for restoring a cleared device cookie.
    const COPY_KEY = "_otv_k";
    const IDB_NAME = "_otv_s";
    const IDB_STORE = "k";
    const IDB_RECORD_KEY = "d";
    const IDB_META_KEY = "m";
    const WRITE_STATE_KEY = typeof Symbol === "function" ? Symbol.for("_otv_w") : "__otv_w";

    function writeState() {
      try {
        const host = typeof window !== "undefined" && window ? window : globalThis;
        if (!host[WRITE_STATE_KEY]) {
          host[WRITE_STATE_KEY] = { id: Math.random().toString(36).slice(2), seq: 0 };
        }
        return host[WRITE_STATE_KEY];
      } catch (_) {
        return { id: Math.random().toString(36).slice(2), seq: 0 };
      }
    }

    function writeTime() {
      try {
        if (
          typeof performance !== "undefined" &&
          performance &&
          typeof performance.timeOrigin === "number" &&
          typeof performance.now === "function"
        ) {
          const t = performance.timeOrigin + performance.now();
          if (Number.isFinite(t)) return t;
        }
      } catch (_) {}
      return Date.now();
    }

    function idb(mode, work) {
      return new Promise((resolve) => {
        let settled = false;
        const done = (val) => {
          if (settled) return;
          settled = true;
          resolve(val);
        };
        try {
          if (typeof indexedDB === "undefined" || !indexedDB) {
            done("");
            return;
          }
          const open = indexedDB.open(IDB_NAME, 1);
          open.onupgradeneeded = guard(() => {
            if (!open.result.objectStoreNames.contains(IDB_STORE)) {
              open.result.createObjectStore(IDB_STORE);
            }
          });
          open.onerror = () => done("");
          open.onsuccess = guard(() => {
            const db = open.result;
            const tx = db.transaction(IDB_STORE, mode);
            const request = work(tx.objectStore(IDB_STORE), settled);
            if (!request) {
              try {
                db.close();
              } catch (_) {}
              done("");
              return;
            }
            tx.oncomplete = () => {
              try {
                db.close();
              } catch (_) {}
              done(request && typeof request.result === "string" ? request.result : "");
            };
            tx.onerror = tx.onabort = () => {
              try {
                db.close();
              } catch (_) {}
              done("");
            };
          });
        } catch (_) {
          done("");
        }
        setTimeout(() => done(""), 1000);
      });
    }

    function readLocal() {
      try {
        return localStorage.getItem(COPY_KEY) || "";
      } catch (_) {
        return "";
      }
    }

    async function readCopy() {
      return readLocal() || idb("readonly", (store) => store.get(IDB_RECORD_KEY));
    }

    async function storeCopy(token, state, write, locked) {
      if (locked || state.seq === write.s) {
        try {
          if (token) localStorage.setItem(COPY_KEY, token);
          else localStorage.removeItem(COPY_KEY);
        } catch (_) {
          // An older token left here would be read before the new IndexedDB copy.
          try {
            if (readLocal() !== token) localStorage.removeItem(COPY_KEY);
          } catch (_) {}
        }
      }
      const stored = readLocal() === token;
      await idb("readwrite", (store, late) => {
        // Without a lock, an overlapping run may have changed localStorage since.
        const latest = stored ? readLocal() : token;
        // After the timeout the lock is released, so only a token still in localStorage is current.
        if (late && !(stored && latest)) return undefined;
        const apply = () => {
          if (latest) store.put(latest, IDB_RECORD_KEY);
          else store.delete(IDB_RECORD_KEY);
          return store.put(write, IDB_META_KEY);
        };
        if (locked && !late) {
          return apply();
        }
        if (state.seq !== write.s) return undefined;
        if (stored && latest) {
          return apply();
        }
        const last = store.get(IDB_META_KEY);
        last.onsuccess = guard(() => {
          if (state.seq !== write.s) return;
          const prev = last.result;
          if (prev && typeof prev === "object") {
            if (prev.w === write.w && prev.s > write.s) return;
            if (prev.w !== write.w && typeof prev.t === "number" && prev.t > write.t && prev.t <= writeTime()) {
              return;
            }
          }
          apply();
        });
        return last;
      });
    }

    async function writeCopy(token) {
      const state = writeState();
      const write = { t: writeTime(), w: state.id, s: ++state.seq };
      try {
        // Overlapping runs, in this tab or another, update both copies one at a time.
        const wait = new AbortController();
        const timer = setTimeout(() => wait.abort(), 2000);
        try {
          await navigator.locks.request(COPY_KEY, { signal: wait.signal }, () => {
            clearTimeout(timer);
            return storeCopy(token, state, write, true);
          });
        } finally {
          clearTimeout(timer);
        }
      } catch (_) {
        // Web Locks are unavailable, or the lock was not granted in time.
        await storeCopy(token, state, write, false);
      }
    }

    let ready;
    const credential = new Promise((resolve) => (ready = resolve));

    async function requestChallenge() {
      const res = await post({ type: "challenge" });
      if (!res || !res.ok) return null;
      try {
        const body = await res.json();
        if (body && typeof body.c === "string" && body.c) {
          return { c: body.c, d: Number(body.d) || 0 };
        }
      } catch (_) {}
      return null;
    }

    async function collect() {
      const challengePromise = challengeEnabled ? requestChallenge().catch(() => null) : Promise.resolve(null);
      const [canvas, audio, restore, system] = await Promise.all([
        canvasFingerprint().catch(() => ""),
        audioFingerprint().catch(() => ""),
        readCopy().catch(() => ""),
        systemVersion().catch(() => ""),
      ]);

      let details = {};
      try {
        details = webglDetails();
      } catch (_) {}

      const [features, signals, initialChallenge] = await Promise.all([
        featureDigests(canvas, audio, details, system).catch(() => ""),
        antiFingerprintSignals(details.renderer, canvas).catch(() => []),
        challengePromise,
      ]);

      const buildFingerPayload = async (ch) => {
        const data = {};
        if (features) data.f = features;
        if (restore) data.restore = restore;
        if (ch && ch.c) {
          const nonce = await solveChallenge(ch.c, features, signals, ch.d);
          if (nonce) {
            data.c = ch.c;
            data.n = nonce;
          }
        }
        const payload = { type: "finger", data };
        if (signals.length) payload.signals = signals;
        return payload;
      };

      let answer = await post(await buildFingerPayload(initialChallenge));
      if (answer && (answer.status === 428 || answer.status === 403)) {
        try {
          const chBody = await answer.json();
          if (chBody && typeof chBody.c === "string" && chBody.c) {
            answer = await post(await buildFingerPayload({ c: chBody.c, d: Number(chBody.d) || 0 }));
          }
        } catch (_) {}
      }

      let mayStore = false; // the server allows data in this browser's storage
      let stunUser = "";
      let stunPass = "";
      try {
        const body = answer && answer.ok ? await answer.json() : null;
        if (body && typeof body.d === "string") {
          mayStore = body.d !== "";
          if (!mayStore) {
            try {
              localStorage.removeItem(WEBGPU_KEY);
            } catch (_) {}
          }
          await writeCopy(body.d);
        }
        if (body && typeof body.su === "string" && typeof body.sp === "string") {
          stunUser = body.su;
          stunPass = body.sp;
        }
      } catch (_) {}

      // From here on the browser has a device credential that signals can be tied to.
      ready();

      try {
        if (stunUser && stunPass && stunServer) {
          if (await webrtcProof(stunUser, stunPass)) {
            await post({ type: "webrtc", data: features ? { proof: stunUser, f: features } : { proof: stunUser } });
          }
        } else {
          for (const address of await webrtcAddresses()) {
            await post({ type: "webrtc", data: features ? { address, f: features } : { address } });
          }
        }
      } catch (_) {}

      try {
        if (mayStore) await refreshWebGPU();
      } catch (_) {}
    }

    const run = () => {
      collect().catch(() => {});
    };

    watchInput(async (counts) => {
      await credential;
      await post({ type: "abnormal", data: { action: "robotic_input", ...counts } });
    });

    if (document.readyState === "loading") {
      listen(document, "DOMContentLoaded", run, { once: true });
    } else {
      run();
    }
  } catch (_) {}
})();

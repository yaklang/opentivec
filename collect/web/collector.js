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

    const encoder = new TextEncoder();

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

    // 24 per-feature digests (8 hex chars each) matching fingerprint.Weights:
    //   weight 3: gl, gp, gx, ft, hc, dm, pf, mp, mc
    //   weight 2: cv, au, tz, to, it, vo, sr
    //   weight 1: sc, sa, cd, pr, tp, pt, lg, sq
    async function featureDigests(canvas, audio, details) {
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

    // Anti-fingerprint anomaly signals (advisory only):
    //   canvas_noise: two identical canvas draws produce different digests
    //   env_mismatch: User-Agent contradicts navigator.platform or touch capability
    //   proto_tamper: native browser APIs replaced with non-native JS functions
    //   worker_mismatch: Web Worker navigator/timezone contradicts main thread
    //   webdriver: navigator.webdriver is explicitly true
    //   chrome_inconsistent: desktop Chrome UA without window.chrome
    //   gpu_os_mismatch: WebGL renderer contradicts OS claimed by UA/platform
    async function antiFingerprintSignals(renderer) {
      const signals = [];
      const workerPromise = workerMismatch().catch(() => false);
      try {
        const [a, b] = await Promise.all([canvasFingerprint(), canvasFingerprint()]);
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

    async function storeCopy(token) {
      try {
        if (token) localStorage.setItem(COPY_KEY, token);
        else localStorage.removeItem(COPY_KEY);
      } catch (_) {
        // An older token left here would be read before the new IndexedDB copy.
        try {
          if (readLocal() !== token) localStorage.removeItem(COPY_KEY);
        } catch (_) {}
      }
      const stored = readLocal() === token;
      await idb("readwrite", (store, late) => {
        // Without a lock, an overlapping run may have changed localStorage since.
        const latest = stored ? readLocal() : token;
        // After the timeout the lock is released, so only a token still in localStorage is current.
        if (late && !(stored && latest)) return undefined;
        return latest ? store.put(latest, IDB_RECORD_KEY) : store.delete(IDB_RECORD_KEY);
      });
    }

    async function writeCopy(token) {
      try {
        // Overlapping runs, in this tab or another, update both copies one at a time.
        const wait = new AbortController();
        setTimeout(() => wait.abort(), 2000);
        await navigator.locks.request(COPY_KEY, { signal: wait.signal }, () => storeCopy(token));
      } catch (_) {
        // Web Locks are unavailable, or the lock was not granted in time.
        await storeCopy(token);
      }
    }

    async function collect() {
      const [canvas, audio, restore] = await Promise.all([
        canvasFingerprint().catch(() => ""),
        audioFingerprint().catch(() => ""),
        readCopy().catch(() => ""),
      ]);

      let details = {};
      try {
        details = webglDetails();
      } catch (_) {}

      let features = "";
      try {
        features = await featureDigests(canvas, audio, details);
      } catch (_) {}

      const data = {};
      if (features) data.f = features;
      if (restore) data.restore = restore;

      const answer = await post({ type: "finger", data });
      try {
        const body = answer && answer.ok ? await answer.json() : null;
        if (body && typeof body.d === "string") {
          await writeCopy(body.d);
        }
      } catch (_) {}

      let signals = [];
      try {
        signals = await antiFingerprintSignals(details.renderer);
      } catch (_) {}
      for (const action of signals) {
        await post({ type: "abnormal", data: { action } });
      }
    }

    const run = () => {
      collect().catch(() => {});
    };

    if (document.readyState === "loading") {
      listen(document, "DOMContentLoaded", run, { once: true });
    } else {
      run();
    }
  } catch (_) {}
})();

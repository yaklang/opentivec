(() => {
  "use strict";

  const { visit, direct, marker, curl } = document.currentScript.dataset;
  const RECORD_SECONDS = 10;
  const $ = (id) => document.getElementById(id);
  const attempt = async (fn, fallback) => {
    try {
      return (await fn()) ?? fallback;
    } catch (_) {
      return fallback;
    }
  };
  const within = (ms, promise) => Promise.race([promise, new Promise((resolve) => setTimeout(resolve, ms))]);

  // ---- What collector.js hashes. It only sends digests, so note the text behind each one. ----

  const hashed = new Map();
  const digest = crypto.subtle.digest.bind(crypto.subtle);
  crypto.subtle.digest = async (algorithm, data) => {
    const result = await digest(algorithm, data);
    const hex = Array.from(new Uint8Array(result), (b) => b.toString(16).padStart(2, "0")).join("");
    hashed.set(hex.slice(0, 8), new TextDecoder().decode(data));
    return result;
  };
  // Drawings stay here: the report needs their digest only.
  const hashedText = () => Object.fromEntries([...hashed].filter(([, text]) => !text.startsWith("data:") && text.length < 32768));

  // Browsers load these lazily and answer the first question late or with nothing, so ask before the collector does.
  attempt(() => speechSynthesis.getVoices());
  attempt(() => navigator.storage.estimate());

  // ---- What else the browser tells any script that asks ----

  async function ping() {
    let best = Infinity;
    for (let i = 0; i < 6; i++) {
      const start = performance.now();
      await fetch("/ping");
      best = Math.min(best, performance.now() - start);
    }
    return best;
  }

  async function media() {
    const devices = await navigator.mediaDevices.enumerateDevices();
    return ["audioinput", "audiooutput", "videoinput"].map((kind) => devices.filter((d) => d.kind === kind).length);
  }

  async function readBrowser() {
    const [system, devices, pingMs] = await Promise.all([
      attempt(() => navigator.userAgentData.getHighEntropyValues(["platformVersion", "architecture", "bitness", "model"]), {}),
      attempt(media, [0, 0, 0]),
      attempt(ping, 0),
      // A gateway hides the TCP handshake, so make one connection around it. The port may be blocked.
      attempt(() => direct && within(1500, fetch(`https://${direct}/connection/${visit}`, { method: "POST", mode: "no-cors" }))),
    ]);
    return {
      system: Object.fromEntries(["platform", "platformVersion", "architecture", "bitness", "model"].map((k) => [k, system[k] || ""])),
      webdriver: navigator.webdriver === true,
      media: devices, pingMs,
    };
  }

  // ---- What the visitor does. Keys are counted and timed, never identified. ----

  const started = performance.now();
  const behavior = { moves: 0, clicks: 0, touches: 0, keys: 0, scrolls: 0, synthetic: 0 };
  const presses = [];
  const track = svg("svg", { class: "track", viewBox: "0 0 1000 300", preserveAspectRatio: "none", role: "img", "aria-label": "指针轨迹，红点是按下的位置" });
  const line = track.appendChild(svg("path", {}));
  const dots = track.appendChild(svg("path", { class: "press" }));
  let path = "";
  let dotPath = "";
  let stopped = false;
  let pointerDown = 0;
  const keysDown = new Map();

  const at = (e) => `${((e.clientX / innerWidth) * 1000).toFixed(1)} ${((e.clientY / innerHeight) * 300).toFixed(1)}`;
  const watch = (type, fn) =>
    addEventListener(type, (e) => {
      if (stopped) return;
      if (!e.isTrusted) behavior.synthetic++;
      fn(e);
    }, { passive: true, capture: true });

  watch("pointermove", (e) => {
    behavior.moves++;
    path += `${path ? "L" : "M"}${at(e)}`;
    line.setAttribute("d", path);
  });
  watch("pointerdown", (e) => {
    behavior[e.pointerType === "touch" ? "touches" : "clicks"]++;
    pointerDown = e.timeStamp;
    dotPath += `M${at(e)}h.01`;
    dots.setAttribute("d", dotPath);
  });
  watch("pointerup", (e) => presses.push(e.timeStamp - pointerDown));
  watch("keydown", (e) => {
    if (e.repeat) return;
    behavior.keys++;
    keysDown.set(e.code, e.timeStamp);
  });
  watch("keyup", (e) => {
    if (keysDown.has(e.code)) presses.push(e.timeStamp - keysDown.get(e.code));
    keysDown.delete(e.code);
  });
  watch("wheel", () => behavior.scrolls++);

  function behaviorNow() {
    const sorted = [...presses].sort((a, b) => a - b);
    return { ...behavior, seconds: Math.min(RECORD_SECONDS, Math.round((performance.now() - started) / 1000)), pressMs: sorted[sorted.length >> 1] || 0 };
  }

  // ---- Rendering. Everything goes through textContent because visitors control the values. ----

  function el(tag, className, ...children) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    node.append(...children);
    return node;
  }

  function svg(tag, attributes) {
    const node = document.createElementNS("http://www.w3.org/2000/svg", tag);
    for (const [name, value] of Object.entries(attributes)) node.setAttribute(name, value);
    return node;
  }

  function renderBlock({ rows, note }) {
    const list = rows.map((r) => {
      const value = el("div", "", el("div", r.mono ? "mono" : "", r.value));
      if (r.desc) value.append(el("div", "soft", r.desc));
      return el("div", "row", el("div", "", r.label), value);
    });
    if (note) list.at(-1).lastChild.append(el("div", "note", note));
    return el("div", "", ...list);
  }

  // A fingerprint with one ridge per feature. The 16 hex digits of a digest set the 16 gaps of its ridge,
  // so equal features give equal ridges.
  function drawPrint(features, digestOf, className) {
    const node = svg("svg", { class: `print ${className}`, viewBox: "0 0 250 300", role: "img", "aria-label": "由 26 项特征画成的指纹" });
    const point = (radius, angle) => {
      const r = radius * (1 + 0.045 * Math.sin(2 * angle + 0.6) + 0.03 * Math.sin(3 * angle + 2));
      return `${(125 + r * 0.8 * Math.cos(angle)).toFixed(1)} ${(150 - (138 - radius) * 0.14 + r * Math.sin(angle)).toFixed(1)}`;
    };
    features.forEach((f, i) => {
      const hex = digestOf(f);
      const radius = 6 + i * 5.2;
      const sector = Math.PI / 8;
      let d = "";
      let pen = false;
      for (let s = 0; s < 16; s++) {
        const gap = hex ? parseInt(hex[s] ?? "0", 16) / 15 : 0.8;
        const skip = gap < 0.4 ? 0 : gap * 0.6;
        if (skip) pen = false;
        for (let step = 0; step <= 6; step++) {
          const angle = i * 2.4 + (s + skip + (1 - skip) * (step / 6)) * sector;
          d += `${pen ? "L" : "M"}${point(radius, angle)}`;
          pen = true;
        }
      }
      const path = svg("path", { d, class: hex ? f.state : "missing", "stroke-width": 1.1 + f.weight * 0.75, "data-code": f.code });
      path.style.setProperty("--i", i);
      node.append(path);
    });
    return node;
  }

  const ridgeHint = $("ridge").textContent;

  function focusRidge(f) {
    const print = $("print").firstChild;
    print.classList.toggle("focus", Boolean(f));
    for (const path of print.children) path.classList.toggle("on", path.dataset.code === f?.code);
    $("ridge").textContent = f ? `${f.name}：${clip(f.value || "没有读到", 60)}` : ridgeHint;
  }

  const clip = (text, length) => (text.length > length ? `${text.slice(0, length)}…` : text);

  // Another visitor's digests stay hidden, but equal ones are known.
  const earlierDigest = (f) => (!f.previous.hidden ? f.previous.digest : f.state === "same" ? f.digest : "");
  const isSomebodyElse = (features) => features.some((f) => f.previous.hidden);

  function simPct(sim) {
    const thr = Math.round((sim.threshold || 0.82) * 100);
    const pct = Math.round(sim.score * 100);
    if (!sim.meetsScore && pct >= thr) return Math.floor(sim.score * 100);
    return pct;
  }

  function renderSimilarity(sim) {
    const thr = Math.round((sim.threshold || 0.82) * 100);
    const hasScore = typeof sim.score === "number" && sim.detail;
    if (sim.target === "machine" && !hasScore) {
      const head = el("div", "sim-head", el("span", "", sim.label), el("span", "note", "环境关联"));
      return el("div", "sim-box", head, el("div", "soft", "跨浏览器静态指纹差异大，本次靠 UDP 出口与系统环境关联"));
    }
    if (sim.target === "net_build" && !hasScore) {
      const head = el("div", "sim-head", el("span", "", sim.label), el("span", "note", "硬件关联"));
      return el("div", "sim-box", head, el("div", "soft", "跨浏览器静态指纹差异大，未拿到完整 UDP 出口，本次靠公网出口与核心硬件关联"));
    }
    const pct = hasScore ? simPct(sim) : 0;
    const strong = hasScore && (sim.meetsScore || sim.hardwareCore || sim.target === "self");
    const fill = el("div", strong ? "sim-fill on" : "sim-fill");
    fill.style.width = `${Math.max(0, Math.min(100, pct))}%`;
    const mark = el("i", "sim-mark");
    mark.style.left = `${thr}%`;
    mark.title = `关联阈值 ${thr}%`;
    const bar = el("div", "sim-bar", fill, mark);
    const head = el("div", "sim-head", el("span", "", sim.label), el("b", "mono", hasScore ? `${pct}%` : "—"));
    const body = el("div", "sim-box", head, bar);
    if (!hasScore) {
      body.append(el("div", "soft", `未达到 ${thr}% 加权阈值或核心硬件一致条件，按独立设备处理`));
    } else {
      const d = sim.detail;
      body.append(el("div", "soft", `${d.equal}/${d.common} 项相同 · 权重 ${d.weightEqual}/${d.weightTotal}`));
      if (d.tiers?.length === 3) {
        const [[hEq, hAll], [mEq, mAll], [lEq, lAll]] = d.tiers;
        body.append(el("div", "soft sim-tiers", `硬件 ${hEq}/${hAll} · 渲染 ${mEq}/${mAll} · 设置 ${lEq}/${lAll}`));
      }
      if (sim.target === "machine") {
        body.append(el("div", "note", "跨浏览器靠 UDP 出口与系统环境关联"));
      } else if (sim.target === "net_build") {
        body.append(el("div", "note", "未拿到完整 UDP 出口，靠公网出口与核心硬件关联"));
      } else if (sim.hardwareCore && !sim.meetsScore) {
        body.append(el("div", "note", "核心硬件与音频一致"));
      }
    }
    return body;
  }

  function renderPrint(report) {
    const print = drawPrint(report.features, (f) => f.digest, $("print").firstChild ? "" : "fresh");
    const byCode = Object.fromEntries(report.features.map((f) => [f.code, f]));
    print.onpointerover = (e) => focusRidge(byCode[e.target.dataset?.code]);
    print.onpointerleave = () => focusRidge();
    $("print").replaceChildren(print);
    const sim = report.similarity;
    const prev = $("previous");
    prev.hidden = !report.compared && !sim;
    prev.classList.toggle("solo", !report.compared);
    if (!report.compared && !sim) return;
    const children = [];
    if (report.compared) {
      children.push(drawPrint(report.features.map((f) => ({ ...f, digest: earlierDigest(f), state: "" })), (f) => f.digest, "small"));
    }
    if (sim) {
      const box = renderSimilarity(sim);
      if (sim.target === "self" && report.compared) box.append(el("div", "soft", report.compared));
      children.push(box);
    } else if (report.compared) {
      const same = report.features.filter((f) => f.state === "same").length;
      children.push(el("div", "", el("div", "", `${isSomebodyElse(report.features) ? "旧访客的" : "上次留下的"}，${same} 圈相同`), el("div", "soft", report.compared)));
    }
    prev.replaceChildren(...children);
  }

  function renderWave(samples) {
    const values = samples.split(",").map(Number);
    const top = Math.max(...values.map(Math.abs)) || 1;
    const node = svg("svg", { class: "wave", viewBox: `0 0 ${values.length - 1} 40`, preserveAspectRatio: "none", role: "img", "aria-label": "声音波形" });
    node.append(svg("path", { d: values.map((v, i) => `${i ? "L" : "M"}${i} ${(20 - (v / top) * 18).toFixed(2)}`).join("") }));
    return node;
  }

  function renderValue(f, peerOther) {
    const text = f.value || (f.digest ? "页面没有记下原文" : "没有读到");
    const value = el("div", f.value ? "mono" : "soft", clip(text, 200));
    const out = el("div", "", value);
    if (text.length > 200) {
      const more = el("button", "more", `全部 ${text.length} 字`);
      more.type = "button";
      more.onclick = () => (value.textContent = text, more.remove());
      out.append(more);
    }
    // The values of these two are digests themselves. Show what was drawn and what was synthesized.
    const source = hashed.get(f.value.slice(0, 8));
    if (f.code === "cv" && source?.startsWith("data:image/")) {
      const image = el("img");
      image.src = source;
      image.alt = "采集脚本画的 Canvas 图";
      out.prepend(image);
    }
    if (f.code === "au" && source) out.prepend(renderWave(source));
    if (f.note) out.append(el("div", "note", f.note));
    if (f.state === "changed") out.append(el("div", "was", f.previous.hidden ? (peerOther ? "和关联到的另一浏览器不同" : "和那位旧访客不同") : `上次：${clip(f.previous.value || "没有读到", 200)}`));
    return out;
  }

  function renderFeatures(features, sim) {
    const present = features.filter((f) => f.digest).length;
    const changed = features.filter((f) => f.state === "changed").length;
    const compared = features.some((f) => f.state);
    const peerOther = Boolean(sim && (sim.target === "machine" || sim.target === "net_build"));
    const aligned = compared && sim && (sim.target === "self" || sim.target === "alike" || peerOther) && typeof sim.score === "number" && sim.detail;
    const simNote = aligned ? `，加权相似度 ${simPct(sim)}%（权重 ${sim.detail.weightEqual}/${sim.detail.weightTotal}）` : "";
    const targetName = !isSomebodyElse(features) ? "上次" : peerOther ? "关联到的另一浏览器" : "那位旧访客";
    const groups = [[3, "最可靠"], [2, "较可靠"], [1, "容易变"]];
    return el("section", "",
      el("h2", "", "26 项特征"),
      el("p", "soft", `读到 ${present} 项${compared ? `，和${targetName}比${changed ? `有 ${changed} 项不同` : "没有不同"}` : ""}${simNote}。左边是名字，中间是浏览器给的原始值，右边是用来比对的摘要。`),
      ...groups.flatMap(([weight, name]) => [
        el("h3", "", `${name}（权重 ${weight}）`),
        ...features.filter((f) => f.weight === weight).map((f) => {
          const row = el("div", `row feature ${f.state}`, el("div", "", f.name), renderValue(f, peerOther), el("div", "mono", f.digest));
          row.onpointerenter = () => focusRidge(f);
          row.onpointerleave = () => focusRidge();
          return row;
        }),
      ]));
  }

  function renderScores(scores) {
    return [
      el("h3", "", "像哪一类访客"),
      el("div", "scores", ...scores.flatMap((s, i) => {
        const bar = el("div", i ? "" : "top");
        bar.style.width = `${s.value * 100}%`;
        return [el("span", "", s.name), bar, el("span", "mono", `${(s.value * 100).toFixed(1)}%`)];
      })),
    ];
  }

  function renderVector(vector) {
    const hint = "上半是服务端看到的 64 维，下半是浏览器补充的 64 维；颜色越实数值越大，橙色为负。指上去看含义";
    const caption = el("p", "soft", hint);
    caption.id = "dimension";
    const cells = vector.map((d, i) => {
      const cell = el("i");
      const strength = Math.round(Math.min(1, Math.abs(d.value)) * 100);
      cell.style.background = `color-mix(in srgb, var(${d.value < 0 ? "--alert" : "--accent"}) ${strength}%, transparent)`;
      cell.onmouseenter = () => (caption.textContent = `${i} · ${d.name} = ${d.value.toFixed(2)} · ${d.summary}`);
      return cell;
    });
    const grid = el("div", "vector", ...cells);
    grid.onmouseleave = () => (caption.textContent = hint);
    return [el("h3", "", "128 维访客向量"), caption, grid];
  }

  function renderFindings(findings) {
    return el("section", "",
      el("h2", "", "对不上的地方"),
      ...(findings.length
        ? findings.map((f) => el("div", "finding", el("span", f.level === "低" ? "level low" : "level", f.level), el("b", "", f.title), el("span", "mono soft", f.code), el("div", "", f.text), f.detail ? el("div", "mono soft", f.detail) : ""))
        : [el("p", "", "没有。浏览器、协议和网络的说法一致。")]));
  }

  function renderDossier(entries) {
    const command = `${curl} ${location.origin}/with/${marker}`;
    const copy = el("button", "", "复制命令");
    copy.type = "button";
    copy.onclick = async () => {
      const copied = await navigator.clipboard.writeText(command).then(() => true, () => false);
      copy.textContent = copied ? "已复制" : "浏览器不允许复制";
    };
    return el("section", "dossier",
      el("h2", "", "你的档案"),
      ...entries.map((e) => el("div", "row", el("div", LEVELS[e.level] || "", e.level), el("div", "", el("b", "", e.title + (e.at ? `，${new Date(e.at).toLocaleTimeString()}` : "")), el("div", "soft", e.text)))),
      el("h3", "", "换台机器试试"),
      el("p", "soft", "这条命令带着只发给你的标记。在任何一台机器上运行，换 IP、不用浏览器也行，几秒后上面会多出那次访问。"),
      el("p", "command", el("code", "mono", command), copy));
  }

  const LEVELS = { 确定: "sure", 可能: "maybe" };
  const drawDossier = (entries) => draw(0, entries, () => renderDossier(entries));

  // Visits that come after this one can belong to it as well.
  async function watchDossier() {
    for (let i = 0; i < 200; i++) {
      await new Promise((resolve) => setTimeout(resolve, 3000));
      if (document.hidden) continue;
      const answer = await attempt(() => fetch(`/dossier/${visit}`));
      if (answer?.status === 404) return;
      if (answer?.ok) drawDossier(await answer.json());
    }
  }

  const drawn = [];
  let prompt = "";

  // Leaves unchanged parts alone, the visitor may be selecting text.
  function draw(i, inputs, build) {
    const key = JSON.stringify(inputs);
    if (drawn[i]?.key === key) return;
    const node = build();
    if (drawn[i]) drawn[i].node.replaceWith(node);
    else $("report").append(node);
    drawn[i] = { key, node };
  }

  function render(report) {
    $("headline").textContent = report.headline;
    $("conclusion").textContent = report.conclusion;
    $("identity").replaceChildren(...report.identity.map(renderBlock));
    drawDossier(report.dossier);
    draw(1, report.findings, () => renderFindings(report.findings));
    draw(2, [report.features, report.similarity, report.compared], () => {
      renderPrint(report);
      return renderFeatures(report.features, report.similarity);
    });
    const extras = {
      2: () => (stopped && !path && !dotPath ? [] : [track]),
      3: () => [...renderScores(report.scores), ...renderVector(report.vector)],
    };
    report.sections.forEach((s, i) => {
      const inputs = [s, i === 2 && stopped, i === 3 && [report.scores, report.vector]];
      draw(i + 3, inputs, () => el("section", "", el("h2", "", s.title), ...s.blocks.map(renderBlock), ...(extras[i]?.() || [])));
    });
    prompt = report.prompt;
  }

  // ---- Flow ----

  function status(text, done) {
    $("recording-text").textContent = text;
    $("recording").classList.toggle("done", Boolean(done));
    $("stop").hidden = Boolean(done);
  }

  async function run() {
    $("stop").onclick = () => (stopped = true);
    const browser = await readBrowser();
    const update = async () => {
      const answer = await fetch(`/visit/${visit}`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ ...browser, hashed: hashedText(), behavior: behaviorNow() }),
      });
      if (!answer.ok) throw new Error(answer.status === 404 ? "这次访问的记录已经过期，请刷新页面" : `服务端返回 ${answer.status}`);
      render(await answer.json());
    };
    for (let tick = 0; ; tick++) {
      const left = Math.ceil(RECORD_SECONDS - (performance.now() - started) / 1000);
      if (left <= 0) stopped = true;
      if (stopped || tick % 4 === 0) await update();
      if (stopped) break;
      status(`正在记录你的操作，还剩 ${left} 秒。动动鼠标试试`);
      await new Promise((resolve) => setTimeout(resolve, 500));
    }
    status("记录完毕", true);
    await watchDossier();
  }

  $("copy").onclick = async (e) => {
    const button = e.currentTarget;
    const copied = await navigator.clipboard.writeText(prompt).then(() => true, () => false);
    button.textContent = copied ? "已复制" : "浏览器不允许复制";
  };

  $("forget").onclick = async () => {
    await fetch("/forget", { method: "POST" });
    for (const key of ["_otv_k", "_otv_g"]) localStorage.removeItem(key);
    await within(1000, new Promise((resolve) => {
      const request = indexedDB.deleteDatabase("_otv_s");
      request.onsuccess = request.onerror = request.onblocked = resolve;
    }));
    location.reload();
  };

  run().catch((error) => status(`没能生成报告：${error.message}`, true));
})();

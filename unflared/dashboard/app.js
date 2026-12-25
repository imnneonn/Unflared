/* Unflared dashboard */
"use strict";

const $ = (id) => document.getElementById(id);
const esc = (s) => String(s ?? "").replace(/[&<>"']/g,
  (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));

/* ------------------------------------------------------------------ state */
let ws = null;
let scanning = false;
let wantCancel = false;
let currentDomain = null;
let currentSummary = null;
let lastScoreShown = 0;

const graph = {
  center: null,
  nodes: [],          // {host, source, state, ips, chain, flash, angle}
  byHost: new Map(),
  cap: 140,
  overflow: 0,
};

const batch = {
  rows: new Map(),    // domain -> {domain, state, score, verdict, findings, progress}
  order: [],
  results: [],        // finished summaries
  total: 0,
  done: 0,
};

/* --------------------------------------------------------------- websocket */
function connect() {
  ws = new WebSocket(`${location.protocol === "https:" ? "wss" : "ws"}://${location.host}/ws`);
  ws.onmessage = (m) => {
    let ev; try { ev = JSON.parse(m.data); } catch { return; }
    handleEvent(ev);
  };
  ws.onclose = () => setTimeout(connect, 1500);
  ws.onerror = () => ws.close();
}

function send(obj) {
  if (ws && ws.readyState === 1) ws.send(JSON.stringify(obj));
}

function handleEvent(ev) {
  const d = ev.domain;
  switch (ev.type) {
    case "stage":     onStage(ev, d); break;
    case "candidate": addCandidate(ev.host, ev.source); break;
    case "wildcard":  onWildcard(ev, d); break;
    case "dns":       onDns(ev, d); break;
    case "probe":     onProbe(ev, d); break;
    case "finding":   onFinding(ev, d); break;
    case "score":     onScore(ev, d); break;
    case "done":      onDone(ev, d); break;
    case "batch":     onBatch(ev); break;
    case "error":     onError(ev, d); break;
    case "cancelled":
      wantCancel = false;
      setStatus("scan cancelled"); setButtons(false); scanning = false; break;
    case "stream-end":
      if (wantCancel) setStatus("scan cancelled");
      wantCancel = false; setButtons(false); scanning = false; break;
  }
}

/* ------------------------------------------------------------ tabs & misc */
document.querySelectorAll("nav .tab").forEach((b) => b.addEventListener("click", () => {
  document.querySelectorAll("nav .tab").forEach((x) => x.classList.remove("active"));
  document.querySelectorAll(".tabpane").forEach((x) => x.classList.remove("active"));
  b.classList.add("active");
  const pane = { single: "tab-single", batch: "tab-batch", ops: "tab-ops" }[b.dataset.tab];
  $(pane).classList.add("active");
  if (b.dataset.tab === "ops") loadOps();
}));

function setStatus(text, highlight = false) {
  const el = $("status-line");
  if (highlight) el.innerHTML = `<span class="hl">${esc(text)}</span>`;
  else el.textContent = text;
}
function setButtons(running) {
  $("scan-btn").disabled = running;
  $("batch-start").disabled = running;
  $("cancel-btn").hidden = !running;
  $("batch-cancel").hidden = !running;
  if (running) { $("cancel-btn").disabled = false; $("batch-cancel").disabled = false; }
}

function requestCancel() {
  if (wantCancel || !scanning) return;
  wantCancel = true;
  setStatus("cancelling...");
  $("cancel-btn").disabled = true;
  $("batch-cancel").disabled = true;
  send({ op: "cancel" });
}

/* ------------------------------------------------------------ graph (2d) */
const gcanvas = $("graph"), gctx = gcanvas.getContext("2d");
let sweepAngle = 0, lastFrame = performance.now();

function dprCanvas(cv) {
  const dpr = window.devicePixelRatio || 1;
  const w = cv.width, h = cv.height;
  if (cv._dpr !== dpr) {
    cv.width = w * dpr; cv.height = h * dpr;
    cv._dpr = dpr;
    // keep CSS size identical
    cv.style.width = w + "px"; cv.style.height = h + "px";
  }
  const ctx = cv.getContext("2d");
  ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
  return ctx;
}

function graphAdd(host, source) {
  if (graph.byHost.has(host)) return;
  if (graph.nodes.length >= graph.cap) { graph.overflow++; return; }
  const n = { host, source, state: "pending", ips: [], flash: 0,
              angle: Math.random() * Math.PI * 2, radius: 0 };
  graph.nodes.push(n); graph.byHost.set(host, n);
}

const STATE_COLORS = {
  pending: "#454b6e", cf: "#34d399", exposed: "#f43f5e",
  wild: "#fbbf24", none: "#565d7e", partial: "#fb923c", cdn: "#fb923c",
};

function layoutGraph() {
  const n = graph.nodes.length;
  if (!n) return;
  if (graph.clusterMode) {
    // group nodes into angular sectors per discovery source
    const groups = new Map();
    for (const node of graph.nodes) {
      const s = node.source || "other";
      if (!groups.has(s)) groups.set(s, []);
      groups.get(s).push(node);
    }
    const keys = [...groups.keys()];
    let a0 = -Math.PI / 2;
    for (const k of keys) {
      const members = groups.get(k);
      const span = (members.length / n) * Math.PI * 2;
      let idx = 0, ring = 0, ringCount = 6;
      while (idx < members.length) {
        const count = Math.min(ringCount, members.length - idx);
        const rad = 70 + ring * 52;
        for (let i = 0; i < count; i++) {
          const node = members[idx + i];
          node.angle = a0 + span * ((i + 0.5) / count);
          node.radius = rad;
        }
        idx += count; ring++; ringCount = Math.ceil(ringCount * 1.5);
      }
      a0 += span;
    }
    return;
  }
  let idx = 0, ring = 0, ringCount = 8;
  while (idx < n) {
    const count = Math.min(ringCount, n - idx);
    const rad = 70 + ring * 52;
    for (let i = 0; i < count; i++) {
      const node = graph.nodes[idx + i];
      // deterministic-ish spread: golden angle offset per ring
      node.angle = (i / count) * Math.PI * 2 + ring * 0.55;
      node.radius = rad;
    }
    idx += count; ring++; ringCount = Math.ceil(ringCount * 1.5);
  }
}

function drawGraph(ts) {
  const dt = (ts - lastFrame) / 1000; lastFrame = ts;
  sweepAngle = (sweepAngle + dt * 1.1) % (Math.PI * 2);
  const ctx = dprCanvas(gcanvas);
  const W = 640, H = 480, cx = W / 2, cy = H / 2;

  ctx.clearRect(0, 0, W, H);
  // background grid rings
  ctx.strokeStyle = "rgba(141,146,176,.15)";
  for (let r = 70; r <= Math.max(W, H); r += 52) {
    ctx.beginPath(); ctx.arc(cx, cy, r, 0, Math.PI * 2); ctx.stroke();
  }

  // radar sweep
  const grad = ctx.createLinearGradient(cx, cy, cx + Math.cos(sweepAngle) * W, cy + Math.sin(sweepAngle) * H);
  grad.addColorStop(0, "rgba(167,139,250,.34)");
  grad.addColorStop(1, "rgba(167,139,250,0)");
  ctx.strokeStyle = grad; ctx.lineWidth = 2;
  ctx.beginPath(); ctx.moveTo(cx, cy);
  ctx.lineTo(cx + Math.cos(sweepAngle) * (W + H), cy + Math.sin(sweepAngle) * (W + H));
  ctx.stroke(); ctx.lineWidth = 1;

  // edges + nodes
  for (const n of graph.nodes) {
    const x = cx + Math.cos(n.angle) * n.radius;
    const y = cy + Math.sin(n.angle) * n.radius * 0.92;
    n._x = x; n._y = y;
    ctx.strokeStyle = "rgba(141,146,176,.24)";
    ctx.beginPath(); ctx.moveTo(cx, cy); ctx.lineTo(x, y); ctx.stroke();
  }
  for (const n of graph.nodes) {
    const age = (ts - n.flash) / 1000;
    const col = STATE_COLORS[n.state] || STATE_COLORS.pending;
    const r = n.state === "exposed" ? 6 : 4.5;
    if (age < 0.8) {                    // flash ring when the node is checked
      ctx.strokeStyle = col; ctx.globalAlpha = 1 - age / 0.8;
      ctx.beginPath(); ctx.arc(n._x, n._y, r + 4 + age * 14, 0, Math.PI * 2); ctx.stroke();
      ctx.globalAlpha = 1;
    }
    ctx.fillStyle = col;
    if (n.state === "exposed" || n.state === "cf") {
      ctx.shadowColor = col; ctx.shadowBlur = 8;
    }
    ctx.beginPath(); ctx.arc(n._x, n._y, r, 0, Math.PI * 2); ctx.fill();
    ctx.shadowBlur = 0;
  }

  // center node = the domain
  ctx.fillStyle = "#a78bfa";
  ctx.shadowColor = "#a78bfa"; ctx.shadowBlur = 14;
  ctx.beginPath(); ctx.arc(cx, cy, 8, 0, Math.PI * 2); ctx.fill();
  ctx.shadowBlur = 0;
  ctx.fillStyle = "#f0edff"; ctx.font = '600 12.5px "Inter", "Segoe UI", system-ui, sans-serif'; ctx.textAlign = "center";
  ctx.fillText(currentDomain || "domain", cx, cy + 22);

  if (graph.overflow > 0) {
    ctx.fillStyle = "#8d92b0"; ctx.font = '11px "Inter", "Segoe UI", system-ui, sans-serif';
    ctx.fillText(`+${graph.overflow} more checked`, cx, H - 10);
  }
  requestAnimationFrame(drawGraph);
}
requestAnimationFrame(drawGraph);

function addCandidate(host, source) {
  graphAdd(host, source); layoutGraph();
}

function nodeFor(host) {
  return graph.byHost.get(host);
}

/* ------------------------------------------------------------ gauge (2d) */
const gaugeCanvas = $("gauge");
let gaugeTarget = 0, gaugeValue = 0, gaugeBand = "clear";

function bandColor(v) {
  if (v < 25) return { r: 45, g: 212, b: 191 };
  if (v < 60) return { r: 251, g: 191, b: 36 };
  return { r: 244, g: 63, b: 94 };
}
function lerpColor(a, b, t) {
  return { r: a.r + (b.r - a.r) * t, g: a.g + (b.g - a.g) * t, b: a.b + (b.b - a.b) * t };
}

function drawGauge() {
  gaugeValue += (gaugeTarget - gaugeValue) * 0.06;
  if (Math.abs(gaugeTarget - gaugeValue) < 0.05) gaugeValue = gaugeTarget;
  const ctx = dprCanvas(gaugeCanvas);
  const W = 340, H = 260, cx = W / 2, cy = H / 2 + 24, R = 108;
  ctx.clearRect(0, 0, W, H);

  const a0 = Math.PI * 0.78, a1 = Math.PI * 2.22;
  // track
  ctx.lineWidth = 16; ctx.lineCap = "round";
  ctx.strokeStyle = "#221c3d";
  ctx.beginPath(); ctx.arc(cx, cy, R, a0, a1); ctx.stroke();

  // filled arc up to gaugeValue with teal->amber->rose gradient
  const frac = gaugeValue / 100;
  if (frac > 0.001) {
    const grad = ctx.createLinearGradient(0, 0, W, H);
    grad.addColorStop(0, "#2dd4bf"); grad.addColorStop(0.5, "#fbbf24"); grad.addColorStop(1, "#f43f5e");
    ctx.strokeStyle = grad;
    ctx.beginPath(); ctx.arc(cx, cy, R, a0, a0 + (a1 - a0) * frac); ctx.stroke();
    // moving head dot
    const ha = a0 + (a1 - a0) * frac;
    const c = bandColor(gaugeValue);
    ctx.fillStyle = `rgb(${c.r | 0},${c.g | 0},${c.b | 0})`;
    ctx.shadowColor = ctx.fillStyle; ctx.shadowBlur = 14;
    ctx.beginPath(); ctx.arc(cx + Math.cos(ha) * R, cy + Math.sin(ha) * R, 7, 0, Math.PI * 2); ctx.fill();
    ctx.shadowBlur = 0;
  }
  // ticks
  ctx.lineWidth = 1; ctx.strokeStyle = "#353052"; ctx.lineCap = "butt";
  for (let i = 0; i <= 10; i++) {
    const a = a0 + (a1 - a0) * (i / 10);
    ctx.beginPath();
    ctx.moveTo(cx + Math.cos(a) * (R + 12), cy + Math.sin(a) * (R + 12));
    ctx.lineTo(cx + Math.cos(a) * (R + 18), cy + Math.sin(a) * (R + 18));
    ctx.stroke();
  }
  // big number
  const c = bandColor(gaugeValue);
  ctx.fillStyle = `rgb(${c.r | 0},${c.g | 0},${c.b | 0})`;
  ctx.font = '750 46px "Inter", "Segoe UI", system-ui, sans-serif'; ctx.textAlign = "center";
  ctx.fillText(String(Math.round(gaugeValue)), cx, cy + 8);
  ctx.fillStyle = "#8d92b0"; ctx.font = '600 10.5px "Inter", "Segoe UI", system-ui, sans-serif';
  ctx.fillText("EXPOSURE / 100", cx, cy + 28);
  requestAnimationFrame(drawGauge);
}
requestAnimationFrame(drawGauge);

/* ------------------------------------------------------------------ map */
let map = null, mapMarkers = [];
function ensureMap() {
  if (map || typeof L === "undefined") return;
  map = L.map("map", { worldCopyJump: true }).setView([20, 0], 2);
  L.tileLayer("https://server.arcgisonline.com/ArcGIS/rest/services/Canvas/World_Dark_Gray_Base/MapServer/tile/{z}/{y}/{x}", {
    attribution: "Esri Dark Gray Canvas", maxZoom: 16,
  }).addTo(map);
}
function mapPlot(lat, lon, label) {
  if (!map || lat == null || lon == null) return;
  const icon = L.divIcon({ className: "expose-marker",
    html: '<div class="pin"></div>', iconSize: [14, 14], iconAnchor: [7, 7] });
  const m = L.marker([lat, lon], { icon }).addTo(map)
    .bindPopup(label);
  mapMarkers.push(m);
  const bounds = L.latLngBounds(mapMarkers.map((mm) => mm.getLatLng()));
  map.fitBounds(bounds.pad(0.35));
}
function mapReset() {
  mapMarkers.forEach((m) => map.removeLayer(m));
  mapMarkers = [];
}

/* -------------------------------------------------------------- findings */
function renderFindings(container, findings, hostinfoMap) {
  container.innerHTML = "";
  if (!findings || !findings.length) {
    container.innerHTML = '<div class="empty">No exposed origins found - everything answered from behind Cloudflare or another CDN.</div>';
    return;
  }
  const order = { confirmed: 0, likely: 1, weak: 2, proxied: 3 };
  [...findings].sort((a, b) => order[a.verdict] - order[b.verdict] || b.confidence - a.confidence)
    .forEach((f) => {
      const hi = (hostinfoMap && hostinfoMap[f.ip]) || f.hostinfo || {};
      const loc = [hi.city, hi.country].filter(Boolean).join(", ");
      const hints = Object.entries(f.header_hints || {}).map(([k, v]) => `${k}: ${v}`).join(" · ");
      const idb = f.internetdb || {};
      const div = document.createElement("div");
      div.className = `finding ${f.verdict}` + (f.suppressed ? " suppressed" : "");
      const key = `${(f.host || "").toLowerCase()}|${f.ip || ""}|${f.method || ""}`;
      div.innerHTML = `
        <div class="head">
          <span class="verdict-badge ${f.verdict}">${esc(f.verdict)}</span>
          ${f.kind === "takeover" ? '<span class="takeover-badge">takeover</span>' : ""}
          ${f.origin_ca ? '<span class="origca-badge">origin CA</span>' : ""}
          ${(f.ip || "").includes(":") ? '<span class="v6-badge">IPv6</span>' : ""}
          <span class="host">${esc(f.host)}</span>
          <span class="ip">${esc(f.ip)}</span>
          <span class="dim">conf ${esc(f.confidence)}</span>
          ${f.new ? '<span class="new-badge">new</span>' : ""}
          ${f.historical ? '<span class="hist-badge">historical DNS</span>' : ""}
          ${f.shodan_hit ? '<span class="shodan-badge">Shodan</span>' : ""}
          ${f.suppressed ? `<span class="triage-badge">${esc(f.triage || "suppressed")}</span>` : ""}
        </div>
        ${f.chain && f.chain.length > 1 ? `<div class="chain">${f.chain.map(esc).join(" &rarr; ")}</div>` : ""}
        <div class="detail">${esc(f.detail)}</div>
        <div class="meta">
          ${hi.org ? `<span>${esc(hi.org)}${hi.asn ? " " + esc(hi.asn) : ""}${loc ? " &middot; " + esc(loc) : ""}</span>` : ""}
          ${f.cdn ? `<span>behind ${esc(f.cdn)}</span>` : ""}
          ${f.method ? `<span>signal: ${esc(f.method)}</span>` : ""}
          ${f.ports_open && f.ports_open.length ? `<span>open ports: ${esc(f.ports_open.join(", "))}</span>` : ""}
          ${f.jarm_match === true ? `<span>JARM match</span>` : ""}
          ${f.ja4s_match === true ? `<span>JA4S match</span>` : ""}
          ${f.cert_match === true ? `<span>TLS cert identical</span>` : ""}
          ${f.cert_san_match === true ? `<span>cert names domain</span>` : ""}
          ${f.favicon_match === true ? `<span>favicon match</span>` : ""}
          ${f.http_fp_match === true ? `<span>HTTP fingerprint match</span>` : ""}
        </div>
        ${f.cert_sans && f.cert_sans.length ? `<div class="sans">cert SANs: ${f.cert_sans.map(esc).join(", ")}</div>` : ""}
        ${hints ? `<div class="hints">${esc(hints)}</div>` : ""}
        ${f.banners && Object.keys(f.banners).length ? `<div class="hints">banners: ${esc(Object.entries(f.banners).map(([p, b]) => p + ": " + b).join(" · "))}</div>` : ""}
        ${idb.vulns && idb.vulns.length ? `<div class="vulns">Shodan vulns: ${esc(idb.vulns.join(", "))}</div>` : ""}
        ${f.screenshot ? `<img class="shot" src="/api/shots/${encodeURIComponent(f.screenshot)}" alt="what ${esc(f.ip)} is serving">` : ""}
        <div class="triage-btns" data-key="${esc(key)}">
          <span class="dim">triage:</span>
          <button data-state="fp" class="${f.triage === "fp" ? "on" : ""}">false positive</button>
          <button data-state="accepted" class="${f.triage === "accepted" ? "on" : ""}">accepted</button>
          <button data-state="fixed" class="${f.triage === "fixed" ? "on" : ""}">fixed</button>
          ${f.triage ? '<button data-state="">clear</button>' : ""}
        </div>
      `;
      container.appendChild(div);
    });
}

/* ------------------------------------------------------------- handlers */
function onStage(ev, d) {
  if (wantCancel) return;
  if (d && (!currentDomain || currentDomain !== d)) {
    if (scanning && graph.center && currentDomain && currentDomain !== d) resetSingle(d);
  }
  if (ev.stage === "start" && d) {
    resetSingle(d); setStatus(ev.message); return;
  }
  setStatus(ev.message || "");
  const row = d && batch.rows.get(d);
  if (row) {
    row.progress = Math.max(row.progress || 0, stageProgress(ev.stage));
    renderBatchRow(row);
  }
}
function stageProgress(stage) {
  return { start: 5, baseline: 12, "baseline-ok": 20, discover: 35,
           candidates: 45, resolve: 65, verify: 88, done: 100 }[stage] || 0;
}

function resetSingle(domain) {
  currentDomain = domain;
  currentSummary = null;
  graph.center = domain;
  graph.nodes = []; graph.byHost = new Map(); graph.overflow = 0;
  graphAdd(domain, "seed"); layoutGraph();
  gaugeTarget = 0; gaugeValue = 0; gaugeBand = "clear";
  $("score-verdict").textContent = "—";
  $("score-verdict").className = "verdict";
  $("score-meta").textContent = "";
  $("findings").innerHTML = '<div class="empty">Checking...</div>';
  $("new-badge").classList.add("hidden");
  $("wildcard-panel").hidden = true;
  $("spf-panel").hidden = true;
  mapReset(); if (map) map.setView([20, 0], 2);
}

function onWildcard(ev, d) {
  if (ev.wildcard) {
    $("wildcard-panel").hidden = false;
    $("wildcard-detail").textContent =
      `*.${d} resolves to ${ev.ips.join(", ")} - every candidate under this zone ` +
      `resolves by default, so candidates matching these IPs are filtered and ` +
      `their findings are confidence-reduced.`;
    for (const n of graph.nodes) n.state = n.state === "pending" ? "pending" : n.state;
    const row = batch.rows.get(d); if (row) { row.wildcard = true; renderBatchRow(row); }
  }
}

function onDns(ev, d) {
  const n = nodeFor(ev.host);
  if (n) {
    n.ips = ev.ips;
    if (ev.error && !ev.ips.length) n.state = "none";
    else if (ev.cloudflare) n.state = "cf";
    else if (ev.cdn) n.state = "cdn";
    else if (ev.partial_cf) n.state = "partial";
    else if (ev.ips.length) n.state = "pending"; // stays pending until verified
    n.flash = performance.now();
  }
  const row = batch.rows.get(d);
  if (row) row.progress = Math.max(row.progress || 0, stageProgress("resolve"));
}

function onProbe(ev, d) {
  const row = batch.rows.get(d);
  if (row) {
    row.progress = Math.max(row.progress || 0, 70);
    if (batch.detailDomain === d && !wantCancel) setStatus(`${d}: ${ev.message}`);
  }
}

function onFinding(ev, d) {
  const f = ev.finding;
  const n = nodeFor(f.host);
  if (n) {
    n.state = f.verdict === "proxied" ? "cdn"
      : (f.verdict === "confirmed" || f.verdict === "likely") ? "exposed" : "wild";
    n.flash = performance.now();
  }
  // live accumulate into currentSummary so the findings panel streams in
  if (!currentSummary) currentSummary = { findings: [], hostinfo: {} };
  if (currentDomain === d || !d) {
    currentSummary.findings.push(f);
    if (ev.finding.hostinfo) currentSummary.hostinfo[f.ip] = ev.finding.hostinfo;
    renderFindings($("findings"), currentSummary.findings, currentSummary.hostinfo);
    if (f.new) $("new-badge").classList.remove("hidden");
  }
  // map: plot exposed origins the moment they're confirmed (not other-CDN nodes)
  const hi = (currentSummary && currentSummary.hostinfo[f.ip]) || ev.finding.hostinfo;
  if (hi && hi.lat != null && f.verdict !== "proxied") {
    ensureMap();
    mapPlot(hi.lat, hi.lon, `<b>${esc(f.host)}</b><br>${esc(f.ip)}<br>${esc(hi.org || "")}`);
  }
}

function onScore(ev, d) {
  gaugeTarget = ev.score;
  gaugeBand = ev.band;
  $("score-verdict").textContent = ev.verdict;
  $("score-verdict").className = `verdict ${ev.verdict}`;
  lastScoreShown = ev.score;
  const row = batch.rows.get(d);
  if (row) { row.score = ev.score; row.verdict = ev.verdict; renderBatchRow(row); }
}

function onDone(ev, d) {
  wantCancel = false;
  const s = ev.summary;
  currentSummary = s;
  renderFindings($("findings"), s.findings, s.hostinfo);
  $("cf-source").textContent = `cloudflare ranges: ${s.cf_range_source || "bundled snapshot"}`;
  $("new-badge").classList.toggle("hidden", !s.findings.some((f) => f.new));
  const meta = [];
  meta.push(`${s.candidates_checked} hostnames, ${s.ips_verified} IPs verified, ${s.proxied_addresses} behind CF`);
  if (s.other_cdn_addresses) meta.push(`${s.other_cdn_addresses} behind other CDNs`);
  if (s.passive_records) meta.push(`${s.passive_records} passive-DNS records`);
  if (s.shodan_enabled) meta.push(`Shodan: ${(s.shodan_ips || []).length} IPs`);
  if (s.favicon_hash != null) meta.push(`favicon ${s.favicon_hash}`);
  if ((s.takeovers || []).length) meta.push(`${s.takeovers.length} dangling CNAME(s)`);
  if (s.ipv6_candidates) meta.push(`${s.ipv6_candidates} IPv6`);
  if (s.mined_hosts) meta.push(`${s.mined_hosts} mined hosts`);
  if (s.suppressed_count) meta.push(`${s.suppressed_count} suppressed`);
  if (s.previous_score != null) meta.push(`previous: ${s.previous_score}`);
  meta.push(`${s.duration_s}s`);
  if (s.deep && !s.screenshot_support) meta.push("deep: no wkhtmltoimage installed");
  $("score-meta").textContent = meta.join(" · ");
  if (s.spf_records && s.spf_records.length) {
    $("spf-panel").hidden = false;
    $("spf-detail").textContent = s.spf_records.join("\n") +
      (s.spf_ips && s.spf_ips.length ? `\nauthorized IPs: ${s.spf_ips.join(", ")}` : "");
  }
  ensureMap();
  for (const f of s.findings) {
    const hi = s.hostinfo[f.ip];
    if (hi && hi.lat != null && f.verdict !== "proxied") mapPlot(hi.lat, hi.lon, `<b>${esc(f.host)}</b><br>${esc(f.ip)}<br>${esc(hi.org || "")}`);
  }
  gaugeTarget = s.score ?? 0;
  lastScoreShown = s.score ?? 0;
  setStatus(`${s.verdict} — score ${s.score}/100 (${s.duration_s}s)`);

  const row = batch.rows.get(d);
  if (row) {
    Object.assign(row, {
      state: s.verdict, score: s.score, verdict: s.verdict,
      findings: s.findings, summary: s, progress: 100,
    });
    renderBatchRow(row);
  }
  setTriageDomain(s.domain);
  if ($("tab-ops").classList.contains("active")) loadOps();
}

function onError(ev, d) {
  if (wantCancel) return;
  setStatus(`error: ${ev.message}`);
  if (d) {
    const row = batch.rows.get(d);
    if (row) { row.state = "error"; row.error = ev.message; renderBatchRow(row); }
  }
}

function onBatch(ev) {
  if (ev.state === "started") {
    batch.rows.set(ev.domain, { domain: ev.domain, state: "running", progress: 0 });
    if (!batch.order.includes(ev.domain)) batch.order.push(ev.domain);
    renderBatchTable();
    batch.detailDomain = batch.detailDomain || ev.domain;
  } else if (ev.state === "finished") {
    const row = batch.rows.get(ev.domain);
    if (row) { row.state = ev.verdict; row.score = ev.score; row.verdict = ev.verdict; row.progress = 100; }
    renderBatchRow(row);
  } else if (ev.state === "cancelled") {
    const row = batch.rows.get(ev.domain);
    if (row) { row.state = "cancelled"; row.error = "cancelled"; renderBatchRow(row); }
  }
}

/* -------------------------------------------------------------- single UI */
$("scan-btn").addEventListener("click", () => {
  const domain = $("domain").value.trim();
  if (!domain) return;
  startScan([domain], $("deep").checked);
});
$("domain").addEventListener("keydown", (e) => {
  if (e.key === "Enter") $("scan-btn").click();
});
$("cancel-btn").addEventListener("click", requestCancel);

function startScan(domains, deep) {
  if (scanning) return;
  scanning = true; wantCancel = false;
  batch.rows.clear(); batch.order = []; batch.results = []; batch.total = domains.length; batch.done = 0;
  $("batch-rows").innerHTML = "";
  $("batch-csv").disabled = true;
  resetSingle(domains[0]);
  setButtons(true);
  const key = ($("shodan-key").value || "").trim();
  const okey = ($("otx-key").value || "").trim();
  send({ op: "scan", domains, deep, shodan_key: key || undefined, otx_key: okey || undefined });
}

/* --------------------------------------------------------------- batch UI */
$("batch-file").addEventListener("change", async (e) => {
  const f = e.target.files[0];
  if (!f) return;
  const text = await f.text();
  const cur = $("batch-input").value.trim();
  $("batch-input").value = cur ? cur + "\n" + text : text;
  e.target.value = "";
});
$("batch-start").addEventListener("click", () => {
  const lines = $("batch-input").value;
  const domains = parseBatch(lines);
  if (!domains.length) { $("batch-status").textContent = "no domains to scan"; return; }
  startScan(domains, $("batch-deep").checked);
});
$("batch-cancel").addEventListener("click", requestCancel);

function parseBatch(text) {
  const out = [], seen = new Set();
  for (let line of text.split("\n")) {
    line = line.split("#")[0].trim().toLowerCase();
    if (!line) continue;
    let d = line.split("/")[0].split("?")[0];
    if (d.startsWith("www.")) d = d.slice(4);
    if (!d.includes(".") || !/^[a-z0-9.-]+$/.test(d) || seen.has(d)) continue;
    seen.add(d); out.push(d);
  }
  return out;
}

const chipClass = {
  clear: "status-clear", exposed: "status-exposed", suspicious: "status-suspicious",
  error: "status-error", running: "status-running", queued: "status-queued",
  cancelled: "status-cancelled",
};

function renderBatchTable() {
  const tb = $("batch-rows");
  tb.innerHTML = "";
  for (const d of batch.order) {
    const row = batch.rows.get(d) || { domain: d, state: "queued", progress: 0 };
    tb.appendChild(batchRowEl(row));
  }
}

function batchRowEl(row) {
  const tr = document.createElement("tr");
  tr.dataset.domain = row.domain;
  if (batch.detailDomain === row.domain) tr.classList.add("expanded");
  const state = row.state || "queued";
  const findingsN = row.findings ? row.findings.length : (row.state === "running" ? "…" : "–");
  tr.innerHTML = `
    <td>${esc(row.domain)}</td>
    <td><span class="status-chip ${chipClass[state] || "status-queued"}">${esc(state)}</span></td>
    <td class="score-cell ${state}">${row.score ?? "–"}</td>
    <td>${findingsN}</td>
    <td><div class="progbar"><i style="width:${row.progress || 0}%"></i></div></td>`;
  tr.addEventListener("click", () => expandBatchRow(row.domain, tr));
  return tr;
}

function renderBatchRow(row) {
  if (!row) return;
  const tr = $("batch-rows").querySelector(`tr[data-domain="${CSS.escape(row.domain)}"]`);
  if (!tr) { renderBatchTable(); return; }
  tr.replaceWith(batchRowEl(row));
  if (batch.detailDomain === row.domain && row.summary) {
    renderBatchDetail(row.domain);
  }
  if (["clear", "exposed", "suspicious", "error"].includes(row.state)) batch.done++;
  if (batch.done >= batch.total) {
    $("batch-csv").disabled = batch.results.length === 0 && batch.rows.size === 0;
    $("batch-csv").disabled = false;
  }
}

function expandBatchRow(domain, tr) {
  if (batch.detailDomain === domain) { collapseBatchDetail(); return; }
  document.querySelectorAll("#batch-rows tr.expanded").forEach((x) => x.classList.remove("expanded"));
  batch.detailDomain = domain;
  if (tr) tr.classList.add("expanded");
  renderBatchDetail(domain);
}
function collapseBatchDetail() {
  batch.detailDomain = null;
  document.querySelectorAll("#batch-rows tr.expanded").forEach((x) => x.classList.remove("expanded"));
  $("batch-detail-panel").classList.add("hidden");
}

function renderBatchDetail(domain) {
  const row = batch.rows.get(domain);
  const panel = $("batch-detail-panel");
  panel.classList.remove("hidden");
  $("batch-detail-title").textContent = `detail — ${domain}`;
  const el = $("batch-detail");
  if (!row) { el.innerHTML = '<div class="empty">queued</div>'; return; }
  if (row.error && !row.summary) {
    el.innerHTML = `<div class="empty">error: ${esc(row.error)}</div>`; return;
  }
  if (!row.summary) {
    el.innerHTML = `<div class="empty">running… ${row.progress || 0}%</div>`; return;
  }
  const s = row.summary;
  const changes = (s.changes || []).map((c) => `<div class="dim">${esc(c)}</div>`).join("");
  el.innerHTML = `
    <div class="dim" style="margin-bottom:8px">
      score ${s.score}/100 · ${s.verdict} · ${s.candidates_checked} hostnames checked ·
      ${s.proxied_addresses} addresses behind Cloudflare · ${s.ips_verified} IPs verified
      ${s.wildcard ? " · <span style='color:var(--yellow)'>wildcard DNS active</span>" : ""}
    </div>
    ${changes ? `<div style="margin-bottom:8px">${changes}</div>` : ""}
  `;
  const fc = document.createElement("div"); fc.className = "findings";
  el.appendChild(fc);
  renderFindings(fc, s.findings, s.hostinfo);
}

/* -------------------------------------------------------------- CSV export */
$("batch-csv").addEventListener("click", () => {
  const rows = [["domain", "verdict", "score", "wildcard", "timestamp",
                 "hostname", "ip", "cname_chain", "confidence", "method",
                 "hosting_org", "asn", "country", "city", "lat", "lon",
                 "ports_open", "jarm_match", "cert_san_match", "favicon_match",
                 "cdn", "shodan_hit", "historical", "new"]];
  for (const d of batch.order) {
    const row = batch.rows.get(d);
    const s = row && row.summary;
    if (!s) continue;
    if (!s.findings.length) {
      rows.push([s.domain, s.verdict, s.score, s.wildcard ? "yes" : "no",
                 s.timestamp, "", "", "", "", "", "", "", "", "", "", "", "", "", "", "", "", "", "", ""]);
      continue;
    }
    for (const f of s.findings) {
      const hi = (s.hostinfo && s.hostinfo[f.ip]) || {};
      rows.push([
        s.domain, f.verdict, s.score, s.wildcard ? "yes" : "no", s.timestamp,
        f.host, f.ip, (f.chain || []).join(" -> "), f.confidence, f.method,
        hi.org || "", hi.asn || "", hi.country || "", hi.city || "",
        hi.lat ?? "", hi.lon ?? "",
        (f.ports_open || []).join(" "), f.jarm_match === true ? "yes" : "",
        f.cert_san_match === true ? "yes" : "", f.favicon_match === true ? "yes" : "",
        f.cdn || "", f.shodan_hit ? "yes" : "", f.historical ? "yes" : "", f.new ? "yes" : "no",
      ]);
    }
  }
  const csv = rows.map((r) => r.map((v) => {
    v = String(v ?? "");
    return /[",\n]/.test(v) ? `"${v.replace(/"/g, '""')}"` : v;
  }).join(",")).join("\n");
  const a = document.createElement("a");
  a.href = URL.createObjectURL(new Blob([csv], { type: "text/csv" }));
  a.download = `unflared-v2-${new Date().toISOString().slice(0, 19).replace("T", "_")}.csv`;
  a.click();
});

/* ---------------------------------------------------- v2.5 graph toolbar */
graph.clusterMode = false;
$("cluster-toggle").addEventListener("click", () => {
  graph.clusterMode = !graph.clusterMode;
  $("cluster-toggle").classList.toggle("on", graph.clusterMode);
  layoutGraph();
});
$("graph-png").addEventListener("click", () => {
  const a = document.createElement("a");
  a.href = gcanvas.toDataURL("image/png");
  a.download = `unflared-graph-${currentDomain || "scan"}.png`;
  a.click();
});
$("report-html").addEventListener("click", () => {
  if (currentDomain) window.open(`/api/report/${currentDomain}?format=html`);
});
$("report-md").addEventListener("click", () => {
  if (currentDomain) window.open(`/api/report/${currentDomain}?format=md`);
});

/* ------------------------------------------------------- v2.5 node drawer */
gcanvas.addEventListener("click", (e) => {
  const rect = gcanvas.getBoundingClientRect();
  const x = (e.clientX - rect.left) * (640 / rect.width);
  const y = (e.clientY - rect.top) * (480 / rect.height);
  let best = null, bd = 16;
  for (const n of graph.nodes) {
    const d = Math.hypot((n._x || 0) - x, (n._y || 0) - y);
    if (d < bd) { bd = d; best = n; }
  }
  if (best) openDrawer(best); else closeDrawer();
});
function openDrawer(n) {
  $("drawer-title").textContent = n.host;
  const fs = (currentSummary && currentSummary.findings || [])
    .filter((f) => f.host === n.host);
  $("drawer-body").innerHTML = `
    <div class="dim">source: ${esc(n.source || "?")} · state: ${esc(n.state)}</div>
    <div class="drawer-ips">${(n.ips || []).map(esc).join("<br>") || "no addresses"}</div>
    ${n.chain && n.chain.length > 1 ? `<div class="chain">${n.chain.map(esc).join(" &rarr; ")}</div>` : ""}
    ${fs.length ? fs.map((f) => `
      <div class="finding ${f.verdict}${f.suppressed ? " suppressed" : ""}">
        <div class="head"><span class="verdict-badge ${f.verdict}">${esc(f.verdict)}</span>
        <span class="ip">${esc(f.ip)}</span><span class="dim">conf ${esc(f.confidence)}</span></div>
        <div class="detail">${esc(f.detail)}</div>
      </div>`).join("") : '<div class="empty">no findings for this host</div>'}
  `;
  $("node-drawer").classList.remove("hidden");
}
function closeDrawer() { $("node-drawer").classList.add("hidden"); }
$("drawer-close").addEventListener("click", closeDrawer);

/* --------------------------------------------------------- v2.5 triage UI */
let triageDomain = null;
function setTriageDomain(d) {
  triageDomain = d;
  $("triage-domain").textContent = d || "no domain loaded";
  loadTriage();
}
async function loadTriage() {
  if (!triageDomain) return;
  const t = await (await fetch(`/api/triage/${triageDomain}`)).json();
  $("allow-list").innerHTML = (t.allow_ips || []).map((v) =>
    `<span class="allow-chip">ip ${esc(v)}<button data-unallow="ip" data-value="${esc(v)}">✕</button></span>`).join("") +
    (t.allow_hosts || []).map((v) =>
    `<span class="allow-chip">host ${esc(v)}<button data-unallow="host" data-value="${esc(v)}">✕</button></span>`).join("") ||
    '<span class="dim">nothing allowlisted</span>';
  const marks = Object.entries(t.marks || {});
  $("mark-list").innerHTML = marks.length ? marks.map(([k, m]) =>
    `<span class="allow-chip mark">${esc(m.state)}: ${esc(k.split("|")[0])}
     <button data-unmark="${esc(k)}">✕</button></span>`).join("") : "";
}
async function refreshSuppression() {
  if (!triageDomain || !currentSummary) return;
  const t = await (await fetch(`/api/triage/${triageDomain}`)).json();
  for (const f of currentSummary.findings || []) {
    const k = `${(f.host || "").toLowerCase()}|${f.ip || ""}|${f.method || ""}`;
    const mark = (t.marks || {})[k];
    f.triage = mark ? mark.state
      : ((t.allow_ips || []).includes((f.ip || "").toLowerCase()) ||
         (t.allow_hosts || []).includes((f.host || "").toLowerCase())) ? "accepted" : null;
    f.suppressed = !!f.triage;
  }
  renderFindings($("findings"), currentSummary.findings, currentSummary.hostinfo);
  const r = await (await fetch(`/api/rescore/${triageDomain}`)).json();
  gaugeTarget = r.score;
  $("score-verdict").textContent = r.verdict;
  $("score-verdict").className = `verdict ${r.verdict}`;
  loadTriage();
}
document.addEventListener("click", async (e) => {
  const tb = e.target.closest(".triage-btns button");
  if (tb && triageDomain) {
    await fetch(`/api/triage/${triageDomain}`, {
      method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ op: "mark", key: tb.parentElement.dataset.key,
                             state: tb.dataset.state || null }) });
    await refreshSuppression();
    return;
  }
  const ua = e.target.closest("[data-unallow]");
  if (ua && triageDomain) {
    await fetch(`/api/triage/${triageDomain}`, {
      method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ op: "allow", kind: ua.dataset.unallow,
                             value: ua.dataset.value, add: false }) });
    await refreshSuppression(); loadTriage();
    return;
  }
  const um = e.target.closest("[data-unmark]");
  if (um && triageDomain) {
    await fetch(`/api/triage/${triageDomain}`, {
      method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ op: "mark", key: um.dataset.unmark, state: null }) });
    await refreshSuppression(); loadTriage();
  }
});
$("allow-add").addEventListener("click", async () => {
  const v = $("allow-value").value.trim();
  if (!v || !triageDomain) return;
  await fetch(`/api/triage/${triageDomain}`, {
    method: "POST", headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ op: "allow", kind: $("allow-kind").value, value: v, add: true }) });
  $("allow-value").value = "";
  await refreshSuppression(); loadTriage();
});

/* ------------------------------------------------------------ v2.5 ops tab */
async function loadOps() {
  const [scheds, alerts, saved] = await Promise.all([
    fetch("/api/schedules").then((r) => r.json()),
    fetch("/api/alerts").then((r) => r.json()),
    fetch("/api/scans").then((r) => r.json()),
  ]);
  $("sched-list").innerHTML = scheds.length ? scheds.map((s) => `
    <div class="sched-row">
      <div><b>${esc(s.name)}</b> <span class="dim">${esc(s.domains.join(", "))}</span></div>
      <div class="dim">${esc(s.mode)} ${esc(s.mode === "every" ? s.every_s + "s" : s.at)}
        ${s.deep ? "· deep" : ""} ${s.webhook ? "· webhook" : ""}
        · next ${new Date(s.next_run * 1000).toLocaleString()}
        ${s.last_score != null ? "· last " + s.last_score : ""}</div>
      <div class="sched-ops">
        <button data-srun="${esc(s.id)}">run now</button>
        <button data-sdel="${esc(s.id)}" class="danger">delete</button>
      </div>
    </div>`).join("") : '<div class="empty">No schedules. Add one below - the dashboard server runs them.</div>';
  $("alert-log").innerHTML = alerts.length ? alerts.map((a) => `
    <div class="alert-row ${a.delivered ? "" : "failed"}">
      <span class="dim">${esc(a.ts)}</span> <b>${esc(a.domain)}</b>
      <span class="dim">score ${a.score}</span>
      <span class="badge-deliv">${a.delivered ? "delivered" : "delivery failed"}</span>
      <pre>${esc(a.text)}</pre>
    </div>`).join("") : '<div class="empty">No alerts yet.</div>';
  $("saved-scans").innerHTML = saved.length ? saved.map((s) => `
    <div class="saved-row" data-saved="${esc(s.domain)}">
      <b>${esc(s.domain)}</b>
      <span class="status-chip status-${esc(s.verdict)}">${esc(s.verdict)}</span>
      <span class="score-cell ${esc(s.verdict)}">${s.score ?? "-"}</span>
      <span class="dim">${esc(s.timestamp || "")} · ${s.n_findings} findings</span>
    </div>`).join("") : '<div class="empty">No history yet.</div>';
}
$("sched-add").addEventListener("click", async () => {
  const domains = $("sched-domains").value.split(",").map((s) => s.trim()).filter(Boolean);
  if (!domains.length) return;
  await fetch("/api/schedules", {
    method: "POST", headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      name: $("sched-name").value.trim(), domains,
      mode: $("sched-mode").value, value: $("sched-value").value.trim() || "24h",
      deep: $("sched-deep").checked, webhook: $("sched-webhook").value.trim() }) });
  $("sched-domains").value = ""; $("sched-webhook").value = "";
  loadOps();
});
document.addEventListener("click", async (e) => {
  const run = e.target.closest("[data-srun]");
  if (run) {
    await fetch(`/api/schedules/${run.dataset.srun}/run`, { method: "POST" });
    run.textContent = "running…";
    setTimeout(loadOps, 4000);
    return;
  }
  const del = e.target.closest("[data-sdel]");
  if (del) {
    await fetch(`/api/schedules/${del.dataset.sdel}`, { method: "DELETE" });
    loadOps();
    return;
  }
  const saved = e.target.closest("[data-saved]");
  if (saved) { loadSaved(saved.dataset.saved); return; }
  const chip = e.target.closest("[data-tl]");
  if (chip) { toggleTimelineSel(+chip.dataset.tl); }
});

/* saved-scan browser + timeline diff */
let tlEntries = [], tlSel = [];
async function loadSaved(domain) {
  const h = await (await fetch(`/api/history/${domain}`)).json();
  const s = h.summary;
  if (!s) return;
  document.querySelector('nav .tab[data-tab="single"]').click();
  resetSingle(domain);
  currentSummary = s;
  for (const f of s.findings || []) {
    addCandidate(f.host, f.kind === "takeover" ? "takeover" : (f.method || "finding"));
    const n = nodeFor(f.host);
    if (n) {
      n.state = f.verdict === "proxied" ? "cdn"
        : (f.verdict === "confirmed" || f.verdict === "likely") ? "exposed" : "wild";
      n.ips = [f.ip];
    }
  }
  renderFindings($("findings"), s.findings, s.hostinfo);
  gaugeTarget = s.score ?? 0;
  $("score-verdict").textContent = s.verdict;
  $("score-verdict").className = `verdict ${s.verdict}`;
  $("score-meta").textContent =
    `saved scan ${s.timestamp} · ${s.candidates_checked} hostnames · ${s.ips_verified} IPs verified`;
  setStatus(`loaded saved scan: ${domain} (${s.timestamp})`);
  setTriageDomain(domain);
  loadTimeline(domain);
}
async function loadTimeline(domain) {
  tlEntries = await (await fetch(`/api/timeline/${domain}`)).json();
  tlSel = [];
  $("tl-domain").textContent = domain;
  renderTimeline();
}
function renderTimeline() {
  $("timeline").innerHTML = tlEntries.length ? tlEntries.map((t, i) => `
    <button class="tl-chip ${tlSel.includes(i) ? "on" : ""} verdict-${esc(t.verdict)}"
            data-tl="${i}" title="${esc(t.timestamp)}">
      ${esc((t.timestamp || "").slice(5, 16).replace("T", " "))} · ${t.score ?? "-"}
    </button>`).join("") : '<div class="empty">no timeline yet</div>';
  renderTlDiff();
}
function toggleTimelineSel(i) {
  if (tlSel.includes(i)) tlSel = tlSel.filter((x) => x !== i);
  else { tlSel.push(i); if (tlSel.length > 2) tlSel.shift(); }
  renderTimeline();
}
function renderTlDiff() {
  const el = $("tl-diff");
  if (tlSel.length !== 2) {
    el.innerHTML = '<div class="dim">select two points to diff them</div>';
    return;
  }
  const [a, b] = tlSel.slice().sort((x, y) => x - y).map((i) => tlEntries[i]);
  const ka = new Map((a.findings || []).map((f) => [`${f.host}|${f.ip}`, f]));
  const kb = new Map((b.findings || []).map((f) => [`${f.host}|${f.ip}`, f]));
  const lines = [];
  for (const [k, f] of kb) if (!ka.has(k))
    lines.push(`<div class="diff-add">+ ${esc(f.host)} (${esc(f.ip)}) ${esc(f.verdict)}</div>`);
  for (const [k, f] of ka) if (!kb.has(k))
    lines.push(`<div class="diff-del">- ${esc(f.host)} (${esc(f.ip)}) resolved</div>`);
  for (const [k, f] of kb) if (ka.has(k) && ka.get(k).verdict !== f.verdict)
    lines.push(`<div class="diff-chg">~ ${esc(f.host)}: ${esc(ka.get(k).verdict)} → ${esc(f.verdict)}</div>`);
  el.innerHTML = `<div class="dim">${esc(a.timestamp)} → ${esc(b.timestamp)} ·
    score ${a.score} → ${b.score}</div>` +
    (lines.join("") || '<div class="dim">no finding changes</div>');
}

/* ------------------------------------------------------------------- boot */
setInterval(() => {
  if ($("tab-ops").classList.contains("active")) loadOps();
}, 15000);
fetch("/api/deep-support").then((r) => r.json()).then((d) => {
  $("deep-support").textContent = (d.wkhtmltoimage
    ? "wkhtmltoimage: available"
    : "wkhtmltoimage: not installed (screenshots disabled)")
    + (d.shodan_key ? " · Shodan key: set" : " · Shodan key: none")
    + (d.otx_key ? " · OTX key: set" : " · OTX key: none");
  const notes = [];
  if (d.shodan_key) notes.push("Shodan key loaded from env");
  if (d.otx_key) notes.push("OTX key loaded from env");
  if (notes.length) $("shodan-status").textContent = notes.join(" · ");
}).catch(() => {});
fetch("/api/history/x").catch(() => {});
connect();

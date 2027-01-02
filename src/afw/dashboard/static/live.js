"use strict";
// AFW live console: topology, case file, launch dock, replay, presenter mode.
// Reads only the authenticated controller API (same role rules as the rest of the page) and
// shares the helpers of app.js ($, esc, fmt, api, BAND, ROLE, act, toast, confirmDialog ...).
// Nothing here is invented: every packet is an observed request, every score an assessment, every
// ladder rung a recorded policy transition. The one non-live source is REPLAY, which re-plays
// the controller's own recorded history for one source and is labelled as such everywhere.

// ------------------------------------------------------------------ the lab, as drawn
// Positions are the dashboard's own layout; the nodes, zones, addresses and links are the lab's
// (config/lab.yaml, lab/gns3/topology.yaml, docs/GNS3_TOPOLOGY.md). Every cross-zone path meets at
// FW01, so every zone hangs off it. The six zone switches are drawn as small dots.
const ZONES = [
  { id: "ATTACK", cidr: "10.77.10.0/24", name: "Attack network", label: "Attackers", box: [10, 90, 240, 170] },
  { id: "USERS", cidr: "10.77.20.0/24", name: "User network", label: "Users", box: [10, 370, 240, 170] },
  { id: "MGMT", cidr: "10.77.50.0/24", name: "Management", box: [264, 10, 428, 122] },
  { id: "DMZ", cidr: "10.77.30.0/24", name: "DMZ", box: [760, 15, 230, 170] },
  { id: "APP", cidr: "10.77.40.0/24", name: "Application", box: [760, 222, 230, 170] },
  { id: "DB", cidr: "10.77.60.0/24", name: "Database", box: [760, 430, 230, 170] },
];
const NODES = {
  ATK01: { x: 130, y: 166, zone: "ATTACK", role: "attacker's machine", ip: "10.77.10.10" },
  USR01: { x: 130, y: 446, zone: "USERS", role: "normal users", ip: "10.77.20.10" },
  CTRL01: { x: 375, y: 80, w: 196, zone: "MGMT", role: "AI controller", ip: "10.77.50.10", core: true },
  DESK01: { x: 581, y: 80, w: 196, zone: "MGMT", role: "operator's desktop", ip: "10.77.50.20" },
  FW01: { x: 478, y: 310, w: 220, h: 92, role: "firewall and sensor", ip: "all traffic crosses it", core: true },
  WAF01: { x: 875, y: 98, zone: "DMZ", role: "web firewall", ip: "10.77.30.10" },
  APP01: { x: 875, y: 310, zone: "APP", role: "car rental website", ip: "10.77.40.10" },
  DB01: { x: 875, y: 506, zone: "DB", role: "database", ip: "10.77.60.10" },
};
const SWITCHES = {
  "SW-ATTACK": { x: 300, y: 220, zone: "ATTACK", nodes: ["ATK01"] },
  "SW-USERS": { x: 300, y: 400, zone: "USERS", nodes: ["USR01"] },
  "SW-MGMT": { x: 478, y: 170, zone: "MGMT", nodes: ["CTRL01", "DESK01"] },
  "SW-DMZ": { x: 736, y: 98, zone: "DMZ", nodes: ["WAF01"] },
  "SW-APP": { x: 736, y: 310, zone: "APP", nodes: ["APP01"] },
  "SW-DB": { x: 736, y: 506, zone: "DB", nodes: ["DB01"] },
};
const ZONE_NODE = { ATTACK: "ATK01", USERS: "USR01" };
const SW_OF = Object.fromEntries(Object.entries(SWITCHES).map(([k, v]) => [v.zone, k]));
const zoneOf = (ip) => ({ 10: "ATTACK", 20: "USERS", 30: "DMZ", 40: "APP", 50: "MGMT", 60: "DB" }[String(ip).split(".")[2]] || null);
const pos = (id) => NODES[id] || SWITCHES[id];
const BAND_RANK = { none: 0, low: 1, elevated: 2, high: 3, critical: 4 };
const bandColor = (b) => (BAND[b] || BAND.none)[0];
const SVGNS = "http://www.w3.org/2000/svg";
const REDUCED = window.matchMedia && matchMedia("(prefers-reduced-motion: reduce)").matches;
const POLICY_STAGE = { watch: "watch", rate_limit: "rate", login_control: "rate", source_block: "block", waf_deny: "block" };

// ------------------------------------------------------------------ state
const L = {
  visible: false, sel: null, pinned: false, mode: "live", // live | replay
  d: { overview: null, policies: [], events: [], assessments: [], health: null, shadow: null, challenger: null, cfg: null, demo: null },
  paused: false, err: null, seenEv: new Set(), seenIds: new Set(), seeded: false, pkts: [], linkHot: {}, pktNote: "",
  explain: new Map(), peaks: new Map(), lastAttacker: null, dev: null, R: null, sec: "response", lastKey: "", demoBg: new Set(), announced: "",
};
const $$ = (s, r = document) => [...r.querySelectorAll(s)];
const el = (name, attrs = {}, parent) => { const e = document.createElementNS(SVGNS, name); for (const [k, v] of Object.entries(attrs)) e.setAttribute(k, v); if (parent) parent.appendChild(e); return e; };
const T = (iso) => new Date(iso).getTime();

// ------------------------------------------------------------------ topology skeleton (built once)
const topo = $("#topo");
const G = {};
function buildTopology() {
  const defs = el("defs", {}, topo);
  G.zones = el("g", {}, topo); G.links = el("g", {}, topo); G.nodes = el("g", {}, topo); G.chips = el("g", {}, topo); G.fx = el("g", {}, topo); G.pkts = el("g", {}, topo);
  for (const z of ZONES) {
    const [x, y, w, h] = z.box;
    el("rect", { class: "z-box", x, y, width: w, height: h, rx: 12 }, G.zones);
    const t = el("text", { class: "z-label", x: x + 12, y: y + 23 }, G.zones); t.textContent = z.label || z.name;
    const c = el("text", { class: "z-cidr", x: x + w - 12, y: y + 23, "text-anchor": "end" }, G.zones); c.textContent = z.cidr;
  }
  G.linkEl = {};
  const link = (a, b) => { const A = pos(a), B = pos(b); G.linkEl[[a, b].sort().join("|")] = el("line", { class: "lnk", x1: A.x, y1: A.y, x2: B.x, y2: B.y }, G.links); };
  for (const [sw, s] of Object.entries(SWITCHES)) { link(sw, "FW01"); s.nodes.forEach((n) => link(n, sw)); }
  for (const [sw, s] of Object.entries(SWITCHES)) {
    el("title", {}, el("circle", { class: "sw", cx: s.x, cy: s.y, r: 7, "data-sw": sw }, G.links)).textContent = `${sw}, network switch`;
  }
  G.nodeEl = {};
  for (const [id, n] of Object.entries(NODES)) {
    const w = n.w || 204, h = n.h || 82;
    const g = el("g", { class: "node" + (n.core ? " core" : ""), id: `node-${id}` }, G.nodes);
    el("rect", { class: "pulse", x: n.x - w / 2, y: n.y - h / 2, width: w, height: h, rx: 9 }, g);
    el("rect", { class: "pulse p2", x: n.x - w / 2, y: n.y - h / 2, width: w, height: h, rx: 9 }, g);
    el("rect", { class: "n-card", x: n.x - w / 2, y: n.y - h / 2, width: w, height: h, rx: 9 }, g);
    const a = el("text", { class: "n-name", x: n.x, y: n.y - 13, "text-anchor": "middle" }, g); a.textContent = id;
    const b = el("text", { class: "n-role", x: n.x, y: n.y + 8, "text-anchor": "middle" }, g); b.textContent = n.role;
    const c = el("text", { class: "n-ip", x: n.x, y: n.y + 28, "text-anchor": "middle" }, g); c.textContent = n.ip;
    G.nodeEl[id] = g;
  }
  G.fwBadge = el("g", {}, G.nodes); G.wafBadge = el("g", {}, G.nodes);
}
buildTopology();

// ------------------------------------------------------------------ data model helpers
const asOf = () => (L.R ? L.R.clock : Infinity);
const protectedIp = (ip) => (typeof isProtected === "function" && isProtected(ip));
function polTarget(p) { return p.intent && p.intent.target && p.intent.target.source_ip; }
function polView(p) {
  const lim = asOf();
  const hist = (p.history || []).filter((h) => T(h.at) <= lim);
  const states = hist.map((h) => h.to_state);
  return { hist, states, last: states[states.length - 1] || "proposed", applied: states.includes("enforced") || states.includes("applied_unverified"), created: T(p.created_at) <= lim };
}
function assessmentsFor(ip) {
  const lim = asOf();
  return L.d.assessments.filter((a) => a.source_ip === ip && T(a.assessed_at) <= lim && (!L.R || T(a.assessed_at) >= L.R.t0)).sort((a, b) => T(a.assessed_at) - T(b.assessed_at));
}
function policiesFor(ip) {
  return L.d.policies.filter((p) => polTarget(p) === ip && polView(p).created && (!L.R || T(p.created_at) >= L.R.t0)).sort((a, b) => T(a.created_at) - T(b.created_at));
}
// Sources to draw: live = the controller's live table; replay = the one replayed source, as of the clock.
function currentSources() {
  if (L.R) {
    const as = assessmentsFor(L.R.ip); const a = as[as.length - 1];
    return a ? [{ source_ip: L.R.ip, risk: a.score, band: a.band, categories: a.corroborating_categories, requests: null }] : [];
  }
  const o = L.d.overview; if (!o) return [];
  return o.live_sources.filter((s) => !protectedIp(s.source_ip)).map((s) => ({ source_ip: s.source_ip, risk: s.risk, band: s.band, categories: s.categories, requests: s.requests, assessment_id: s.assessment_id }));
}
const srcInfo = (ip) => currentSources().find((s) => s.source_ip === ip) || (() => {
  const as = assessmentsFor(ip), a = as[as.length - 1];
  return a ? { source_ip: ip, risk: a.score, band: a.band, categories: a.corroborating_categories, requests: null, stale: true } : { source_ip: ip, risk: 0, band: "none", categories: [], stale: true };
})();

// ------------------------------------------------------------------ which source, and which window
const watchLine = () => ((L.d.cfg && L.d.cfg.risk) || {}).watch ?? 25;
// The highest recorded window of a source's latest episode (5 min) that reached the watch line.
function peakFor(ip) {
  const seen = assessmentsFor(ip).filter((a) => a.score >= watchLine());
  const cached = !L.R && L.peaks.get(ip);
  if (cached) seen.push(cached);
  if (!seen.length) return null;
  const last = Math.max(...seen.map((a) => T(a.assessed_at)));
  const peak = seen.filter((a) => last - T(a.assessed_at) <= 300000).reduce((x, y) => (y.score > x.score ? y : x));
  if (!L.R) L.peaks.set(ip, peak);
  return peak;
}
// The last source that reached the watch line, attack zone first: after a run it stays on screen.
function lastAttacker() {
  const hits = L.d.assessments.filter((a) => a.score >= watchLine() && !protectedIp(a.source_ip));
  const attack = hits.filter((a) => zoneOf(a.source_ip) === "ATTACK");
  const best = (attack.length ? attack : hits).reduce((x, y) => (!x || T(y.assessed_at) > T(x.assessed_at) ? y : x), null);
  if (best && (zoneOf(best.source_ip) === "ATTACK" || !L.lastAttacker || zoneOf(L.lastAttacker) !== "ATTACK")) L.lastAttacker = best.source_ip;
  return L.lastAttacker;
}
function selectSource() {
  const srcs = currentSources().slice().sort((a, b) => b.risk - a.risk);
  const last = L.R ? null : lastAttacker();
  if (L.sel && L.pinned) return;
  const hot = srcs.find((s) => s.risk >= watchLine());
  L.sel = (hot && hot.source_ip) || last || (srcs[0] && srcs[0].source_ip) || L.sel;
}
// What the screen says about a source: its current window while it is live, otherwise its recorded peak.
function viewOf(ip) {
  const s = srcInfo(ip), as = assessmentsFor(ip), latest = as[as.length - 1], peak = peakFor(ip);
  if (s.stale && !L.R && peak) return { s, a: peak, score: peak.score, band: peak.band, peak, atPeak: true };
  // a live window that scored nothing is not stored: then there is no evidence to show for it
  const a = s.assessment_id ? as.find((x) => x.assessment_id === s.assessment_id) || (latest && latest.score === s.risk ? latest : null) : latest;
  return { s, a: a || null, score: s.risk, band: s.band, peak, atPeak: false };
}

// ------------------------------------------------------------------ rendering: topology
// What a device holds now. Nothing held shows nothing: a row of zeros only hides the one that matters.
const heldText = (reachable, ...held) => (!reachable ? "not answering" : held.filter(([n]) => n).map(([n, w]) => `${n} ${w}`).join(", "));
function renderTopology() {
  const srcs = currentSources();
  const byZone = {};
  for (const s of srcs) (byZone[zoneOf(s.source_ip)] ||= []).push(s);
  for (const k of Object.keys(byZone)) byZone[k].sort((a, b) => b.risk - a.risk);
  const rules = (L.d.cfg && L.d.cfg.risk) || {};
  const watch = rules.watch ?? 25;
  // node states
  for (const [id, g] of Object.entries(G.nodeEl)) {
    const z = NODES[id].zone;
    const list = byZone[z] || [];
    const top = list[0];
    let cls = "node" + (NODES[id].core ? " core" : "");
    if ((id === "ATK01" || id === "USR01") && top) {
      const rank = BAND_RANK[top.band] ?? 0;
      if (rank >= 3) cls += " threat"; else if (rank >= 2 || id === "ATK01") cls += " watch";
      g.style.setProperty("--pulse-c", rank >= 3 ? "var(--critical)" : "var(--warning)");
      g.style.setProperty("--pulse-dur", `${Math.max(0.55, 2.1 - top.risk / 55).toFixed(2)}s`);
    }
    const h = L.d.health, fw = h && (h.backends || []).find((b) => b.backend === "opnsense"), waf = h && (h.backends || []).find((b) => b.backend === "waf");
    if (id === "FW01" && fw && (fw.blocked_sources || []).length) cls += " shield";
    if (id === "WAF01" && waf && (Object.keys(waf.rate_limited || {}).length || (waf.waf_denied_sources || []).length)) cls += " shield";
    g.setAttribute("class", cls);
  }
  // enforcement read-back badges (from the devices, via /api/health)
  const badge = (g, x, y, txt) => {
    g.replaceChildren();
    if (!txt) return;
    const w = txt.length * 7.6 + 20;
    el("rect", { class: "badge-bg", x: x - w / 2, y: y - 14, width: w, height: 23, rx: 11 }, g);
    const t = el("text", { class: "badge-t", x, y: y + 2, "text-anchor": "middle" }, g); t.textContent = txt;
  };
  const h = L.d.health;
  const fwb = h && (h.backends || []).find((b) => b.backend === "opnsense"), wb = h && (h.backends || []).find((b) => b.backend === "waf");
  badge(G.fwBadge, NODES.FW01.x, NODES.FW01.y + 66, fwb ? heldText(fwb.reachable, [(fwb.blocked_sources || []).length, "blocked"]) : "");
  badge(G.wafBadge, NODES.WAF01.x, NODES.WAF01.y + 62, wb ? heldText(wb.reachable, [(wb.waf_denied_sources || []).length, "blocked"], [Object.keys(wb.rate_limited || {}).length, "slowed down"]) : "");
  // source chips under ATK01 / USR01
  G.chips.replaceChildren();
  for (const [zone, nodeId] of Object.entries(ZONE_NODE)) {
    const n = NODES[nodeId], list = byZone[zone] || [];
    list.slice(0, 2).forEach((s, i) => {
      const x = n.x - 102, y = n.y + 45 + i * 24;
      const g = el("g", { class: "chip-g" + (s.source_ip === L.sel ? " sel" : ""), tabindex: 0, role: "button", "aria-label": `${s.source_ip}, risk ${fmt(s.risk, 0)}. Select to see why.` }, G.chips);
      el("rect", { class: "cbg", x, y, width: 204, height: 21, rx: 4 }, g);
      const t = el("text", { x: x + 8, y: y + 15 }, g); t.textContent = s.source_ip;
      el("rect", { class: "bar-bg", x: x + 116, y: y + 7, width: 54, height: 7, rx: 1 }, g);
      el("rect", { x: x + 116, y: y + 7, width: Math.max(1, 54 * Math.min(100, s.risk) / 100), height: 7, rx: 1, style: `fill:${bandColor(s.band)}` }, g);
      const sc = el("text", { x: x + 197, y: y + 15, "text-anchor": "end" }, g); sc.textContent = fmt(s.risk, 0);
      const pick = () => { L.sel = s.source_ip; L.pinned = true; renderAll(); };
      g.addEventListener("click", pick); g.addEventListener("keydown", (e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); pick(); } });
    });
    if (list.length > 2) { const t = el("text", { x: n.x, y: n.y + 45 + 2 * 24 + 15, "text-anchor": "middle", class: "z-note" }, G.chips); t.textContent = `and ${list.length - 2} more`; }
    if (!list.length && nodeId === "ATK01") { const t = el("text", { x: n.x, y: n.y + 64, "text-anchor": "middle", class: "z-note" }, G.chips); t.textContent = "quiet"; }
  }
  topo.setAttribute("aria-label", `Network map. ${srcs.length} active address${srcs.length === 1 ? "" : "es"}. ${L.sel ? `Selected ${L.sel}, risk ${fmt(srcInfo(L.sel).risk, 0)}.` : ""}`);
  const badgeEl = $("#stage-badge");
  badgeEl.innerHTML = L.R
    ? `<span class="state replay">REPLAY of recorded history, ${L.R.speed}x speed</span><span>${esc(L.R.ip)} · ${tShort(new Date(L.R.clock).toISOString())}</span>`
    : `<span class="state ${L.err ? "" : "live"}">${L.err ? "No data" : "Live"}</span><span>${`Each dot is a real request${L.pktNote ? ` (${esc(L.pktNote)})` : ""}. Select a machine to look inside.`}</span>`;
}

// ------------------------------------------------------------------ packets
function pathFor(zone, reached, blocked) {
  const node = ZONE_NODE[zone]; if (!node) return null;
  const ids = [node, SW_OF[zone], "FW01", "SW-DMZ", "WAF01"];
  if (reached && !blocked) ids.push("SW-DMZ", "FW01", "SW-APP", "APP01");
  return { ids, end: blocked ? "waf" : reached ? "app" : "waf" };
}
function idsPath(zone) { const node = ZONE_NODE[zone]; return node ? { ids: [node, SW_OF[zone], "FW01"], end: "fw" } : null; }
function spawn(path, color, delayMs, opts = {}) {
  if (!path || L.pkts.length > 90) return;
  const pts = path.ids.map((id) => pos(id)), seg = [0];
  for (let i = 1; i < pts.length; i++) seg.push(seg[i - 1] + Math.hypot(pts[i].x - pts[i - 1].x, pts[i].y - pts[i - 1].y));
  const c = el("circle", { class: "pkt", r: opts.big ? 6 : 4.6, style: `fill:${color};opacity:0` }, G.pkts);
  L.pkts.push({ ids: path.ids, pts, seg, total: seg[seg.length - 1], t0: performance.now() + delayMs, speed: opts.slow ? 190 : 340, c, end: path.end, color, hot: opts.hot });
}
function burst(x, y, color) {
  if (REDUCED) return;
  const c = el("circle", { class: "fx-ring", cx: x, cy: y, r: 8, style: `stroke:${color}` }, G.fx);
  c.style.transformBox = "fill-box"; c.style.transformOrigin = "center";
  const a = c.animate([{ transform: "scale(1)", opacity: 0.9 }, { transform: "scale(3.4)", opacity: 0 }], { duration: 750, easing: "ease-out" });
  a.onfinish = () => c.remove();
}
let raf = 0;
function frame(now) {
  raf = 0;
  if (!L.visible || document.hidden) return;
  for (const k of Object.keys(L.linkHot)) if (now - L.linkHot[k] > 1300) { G.linkEl[k] && G.linkEl[k].classList.remove("hot"); delete L.linkHot[k]; }
  const spd = L.R ? Math.min(L.R.speed, 4) : 1;
  L.pkts = L.pkts.filter((p) => {
    const d = ((now - p.t0) / 1000) * p.speed * spd;
    if (d < 0) return true;
    if (d >= p.total) { p.c.remove(); const last = pos(p.ids[p.ids.length - 1]); if (p.end === "waf" && p.hot) burst(last.x, last.y, "var(--critical)"); else if (p.end === "fw" || p.end === "waf") burst(last.x, last.y, p.color); return false; }
    let i = 1; while (p.seg[i] < d) i++;
    const f = (d - p.seg[i - 1]) / (p.seg[i] - p.seg[i - 1] || 1), a = p.pts[i - 1], b = p.pts[i];
    p.c.setAttribute("cx", a.x + (b.x - a.x) * f); p.c.setAttribute("cy", a.y + (b.y - a.y) * f); p.c.style.opacity = "1";
    const key = [p.ids[i - 1], p.ids[i]].sort().join("|");
    if (G.linkEl[key] && !L.linkHot[key]) G.linkEl[key].classList.add("hot");
    if (G.linkEl[key]) L.linkHot[key] = now;
    return true;
  });
  if (L.pkts.length || Object.keys(L.linkHot).length || L.R) raf = requestAnimationFrame(frame);
}
const kick = () => { if (!raf && L.visible) raf = requestAnimationFrame(frame); };

// Turn newly observed requests into packets (spread over the poll interval, at most 14 per tick).
function emitPackets(events, replay) {
  const fresh = events.filter((e) => !L.seenEv.has(e.event_id));
  fresh.forEach((e) => L.seenEv.add(e.event_id));
  if (L.seenEv.size > 6000) L.seenEv = new Set([...L.seenEv].slice(-3000));
  if (!L.seeded && !replay) return; // first load only seeds the set: no flood of old requests
  const use = fresh.filter((e) => !protectedIp(e.client_ip));
  const cap = replay ? 10 : 14;
  const step = Math.max(1, Math.ceil(use.length / cap));
  const picked = use.filter((_, i) => i % step === 0);
  L.pktNote = use.length > picked.length ? `showing ${picked.length} of ${use.length} new requests` : "";
  picked.forEach((e, i) => {
    const zone = zoneOf(e.client_ip), s = srcInfo(e.client_ip);
    const hot = (BAND_RANK[s.band] ?? 0) >= 2 || e.waf_blocked;
    const color = e.waf_blocked ? "var(--critical)" : bandColor(s.band === "none" ? "low" : s.band);
    spawn(pathFor(zone, e.reached_backend, e.waf_blocked), s.band === "none" || s.band === "low" ? "var(--series-1)" : color, (i * (replay ? 600 : 1300)) / Math.max(1, picked.length), { hot: e.waf_blocked });
  });
  kick();
}
function emitIdsOnly(assessments) {
  for (const a of assessments) {
    if (L.seenIds.has(a.assessment_id)) continue;
    L.seenIds.add(a.assessment_id);
    if (!L.seeded || a.view !== "ids_only" || protectedIp(a.source_ip)) continue;
    spawn(idsPath(zoneOf(a.source_ip)), "var(--warning)", Math.random() * 600, { slow: true });
  }
  kick();
}

// ------------------------------------------------------------------ rendering: case file
function ladderFor(ip) {
  const ps = policiesFor(ip);
  const pick = (stage) => ps.filter((p) => POLICY_STAGE[p.intent.kind] === stage);
  const rung = (key, title, list) => {
    if (!list.length) return { key, title, cls: "off", status: "not needed so far" };
    // most meaningful policy of the stage: applied first, then newest
    const ranked = [...list].sort((a, b) => (polView(b).applied - polView(a).applied) || (T(b.created_at) - T(a.created_at)));
    const p = ranked[0], v = polView(p);
    const when = tShort(p.created_at);
    const word = kindWord(p.intent.kind), kind = word === title ? "" : `${esc(word)}: `;
    if (v.last === "rejected") { const note = (p.validation_notes || [])[0] || (v.hist.find((h) => h.to_state === "rejected") || {}).note || "refused"; return { key, title, cls: "refused", status: `Refused by the safety check (${esc(note)}), ${when}`, p }; }
    if (key === "watch") return { key, title, cls: v.applied ? "on" : "proposal", status: `${!v.applied ? esc(stateWord(v.last)) : ["expired", "rolled_back"].includes(v.last) ? "was watched, traffic not touched" : "being watched, traffic not touched"}, ${when}`, p };
    if (!v.applied) return { key, title, cls: "proposal", status: `${kind}proposed but not applied${p.mode_at_creation === "monitor" && p.intent.origin === "ai" ? ", because Monitor mode only records" : ""}, ${when}`, p };
    const gone = ["expiring", "expired", "rolled_back"].includes(v.last);
    return { key, title, cls: gone ? "done" : "on", status: `${kind}${esc(stateWord(v.last))}, ${when}, ${esc(decidedBy(p.intent.origin))}`, p };
  };
  const rungs = [rung("watch", "Watch", pick("watch")), rung("rate", "Slow down", pick("rate")), rung("block", "Block", pick("block"))];
  const enforcedP = ps.filter((p) => polView(p).applied && POLICY_STAGE[p.intent.kind] !== "watch");
  const vp = enforcedP.find((p) => (p.verification || {}).readback === true || Object.keys(p.verification || {}).length) || null;
  const ver = vp
    ? { key: "verified", title: "Confirmed on the device", cls: (vp.verification || {}).readback === true ? "on" : "proposal", status: `${esc(kindWord(vp.intent.kind))}: ${verificationFacts(vp.verification, vp.intent.kind).map(esc).join(", ")}`, p: vp }
    : { key: "verified", title: "Confirmed on the device", cls: "off", status: "nothing was applied, so nothing to confirm" };
  const lifted = (p) => ["expired", "rolled_back"].includes(polView(p).last);
  const exp = enforcedP.every(lifted) ? enforcedP[enforcedP.length - 1] : null;
  const expRung = exp
    ? { key: "expired", title: polView(exp).last === "rolled_back" ? "Removed early" : "Ended", cls: "done", status: `${esc(kindWord(exp.intent.kind))} ${polView(exp).last === "rolled_back" ? "taken off before its time ran out" : "ended by itself"}, ${tShort(polView(exp).last === "rolled_back" ? polView(exp).hist.at(-1).at : exp.expires_at || exp.updated_at)}` }
    : { key: "expired", title: "Ends", cls: "off", status: enforcedP.length ? `by itself${inForceUntil(ip) ? " at " + tShort(new Date(inForceUntil(ip)).toISOString()) : ""}` : "every restriction ends by itself" };
  return [...rungs, ver, expRung];
}
// Risk history: uPlot (vendored, MIT, see static/vendor/VENDOR.md). Numbers only; no strings are interpolated.
function riskChartHtml(series) {
  if (series.length < 2) return `<div class="empty">The risk over time appears here after a few checks.</div>`;
  return `<div id="riskchart" class="riskchart" role="img" aria-label="Risk score over the last ${Math.min(series.length, 48)} checks"></div>`;
}
let riskPlot = null;
function drawRiskChart(series, rules) {
  const el = $("#riskchart");
  if (riskPlot) { riskPlot.destroy(); riskPlot = null; }
  if (!el || typeof uPlot === "undefined") return;
  const pts = series.slice(-48);
  const css = getComputedStyle(document.documentElement);
  const ink = css.getPropertyValue("--text-primary").trim() || "#000";
  const axis = css.getPropertyValue("--axis").trim() || "#999";
  const mut = css.getPropertyValue("--muted").trim() || "#666";
  const lines = [rules.watch, rules.rate_limit, rules.block].filter((v) => v != null);
  riskPlot = new uPlot({
    width: el.clientWidth || 300, height: 132, pxAlign: false,
    legend: { show: false }, cursor: { show: false }, select: { show: false },
    scales: { x: { time: true }, y: { range: [0, 100] } },
    axes: [{ size: 20, stroke: mut, font: "10px system-ui", grid: { show: false }, ticks: { show: false }, space: 90, values: (u, s) => s.map((x) => new Date(x * 1000).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", ...(s.at(-1) - s[0] < 300 ? { second: "2-digit" } : {}) })) }, { size: 28, stroke: mut, font: "10px system-ui", grid: { show: false }, ticks: { show: false }, splits: () => lines }],
    series: [{}, { stroke: ink, width: 1.8, points: { show: false } }],
    hooks: { draw: [(u) => {
      const c = u.ctx; c.save(); c.strokeStyle = axis; c.setLineDash([4, 4]); c.lineWidth = 1;
      for (const v of lines) { const y = Math.round(u.valToPos(v, "y", true)) + 0.5; c.beginPath(); c.moveTo(u.bbox.left, y); c.lineTo(u.bbox.left + u.bbox.width, y); c.stroke(); }
      c.restore();
    }] },
  }, [pts.map((a) => T(a.assessed_at) / 1000), pts.map((a) => Math.min(100, a.score))], el);
}
function driverRows(a) {
  const dets = (a && a.detections) || [];
  if (!dets.length) return `<div class="empty">The AI saw nothing unusual in this check.</div>`;
  return dets.map((d) => {
    const cs = (d.contributions || []).slice().sort((x, y) => y.score_delta - x.score_delta).slice(0, 5);
    const mx = Math.max(0.0001, ...cs.map((c) => c.score_delta));
    return `<div class="ev"><b>${esc(DETECTOR_WORDS[d.detector] || plain(d.detector))} model</b>: score ${fmt(d.score, 1)}, unusual from ${fmt(d.threshold, 1)}${d.benign_percentile != null ? `. Higher than ${fmt(d.benign_percentile, 0)}% of normal checks` : ""}
      ${cs.map((c) => `<div class="drv"><span>${esc(sentence((FEATURE_WORDS[c.feature] || [plain(c.feature)])[0]))}</span><span class="bar" title="How much this adds to the score"><i style="width:${(100 * c.score_delta / mx).toFixed(0)}%"></i></span><span class="d">${esc(featureText(c.feature, c.value))}, normally ${esc(featureText(c.feature, c.baseline_median))}. Adds ${fmt(c.score_delta, 1)} to the score</span></div>`).join("")}</div>`;
  }).join("");
}
async function loadExplain(p) {
  if (!p) return null;
  const key = `${p.policy_id}:${p.updated_at}`;
  if (L.explain.has(key)) return L.explain.get(key);
  L.explain.set(key, null);
  try { L.explain.set(key, await api(`/api/policies/${p.policy_id}/explain`)); renderCase(); } catch (_) { /* leave null */ }
  return null;
}
function verdictFor(ip, lad) {
  const target = (lad.find((r) => r.key === "block" && r.p) || lad.find((r) => r.key === "rate" && r.p) || lad.find((r) => r.key === "watch" && r.p) || {}).p;
  if (!target) return { html: `<div class="empty">Nothing has been decided for this address yet.</div>`, p: null };
  const v = polView(target), x = L.explain.get(`${target.policy_id}:${target.updated_at}`);
  const notes = (target.validation_notes || []).filter(Boolean);
  let cls, head;
  if (v.last === "rejected") { cls = "no"; head = `refused: ${esc(notes[0] || "see the log")}.`; }
  else if (v.applied && (target.intent.reason_codes || []).includes("interim_until_approved")) { cls = "ok"; head = "applied for a short time by the AI. This address came back, so a longer block is waiting for your approval; rejecting it ends this one too."; }
  else if (v.applied) { cls = "ok"; head = `passed and was applied${target.approved_by ? `, approved by ${esc(target.approved_by)}` : ""}.`; }
  else if (target.mode_at_creation === "monitor" && target.intent.origin === "ai") { cls = "hold"; head = "passed, but was not applied: Monitor mode only records what the AI would do."; }
  else { cls = "hold"; head = `passed, and is ${esc(stateWord(v.last))}.`; }
  const rs = (target.intent.reason_codes || []).map(esc).join(", ");
  const legit = x && x.legitimate_traffic;
  return { p: target, html: `<div class="verdict ${cls}"><b>${esc(kindWord(target.intent.kind))}</b>: ${head}${notes.length > 1 ? ` ${notes.slice(1).map(esc).join("; ")}` : ""}${rs ? `<br><span class="muted">Recorded reasons: ${rs}</span>` : ""}${legit && legit.other_sources_success_ratio != null ? `<br><span class="muted">Everyone else meanwhile: ${fmt(100 * legit.other_sources_success_ratio, 1)}% of ${legit.other_sources_requests_2min} requests succeeded</span>` : ""}</div>` };
}
function learnedPanel(ip, a) {
  const sh = L.d.shadow, ch = L.d.challenger;
  if (!sh || !sh.status) return `<div class="empty">Background learning is switched off.</div>`;
  const st = sh.status, c = st.challenger || {};
  const row = (sh.recent_shadow || []).find((r) => r.source_ip === ip);
  const learned = (sh.recent_learned || []).find((r) => r.source_ip === ip);
  const ex = Object.entries(st.excluded || {}).sort((x, y) => y[1] - x[1]).slice(0, 3).map(([k, v]) => `${esc(plain(k))} (${v})`).join(", ");
  const ev = ch && ch.evaluations && ch.evaluations[0];
  const fails = ev ? ev.checks.filter((k) => !k.passed).map((k) => k.name) : [];
  return `<dl class="kv">
    <dt>Current model</dt><dd>${row ? `${row.champion_anomalous ? "unusual" : "normal"} (score ${fmt(row.champion_score, 2)})` : "has not judged this address yet"}</dd>
    <dt>Learning model</dt><dd>${row ? `${row.challenger_anomalous ? "unusual" : "normal"} (score ${fmt(row.challenger_score, 2)}${row.challenger_warm ? "" : ", too little training yet"})` : "–"}</dd>
    <dt>Learned from this address</dt><dd>${learned ? "yes" : "no. Anything that looks like an attack is left out"}</dd>
    <dt>Learned so far</dt><dd>${big(c.n_learned)} checks. It only observes and restricts nobody</dd>
    <dt>Left out most often</dt><dd>${ex || "nothing"}</dd>
    <dt>May it take over?</dt><dd>${ev ? (ev.passed ? "It passed the tests. An administrator decides" : `No. It failed ${fails.length} of ${ev.checks.length} tests`) : "Not tested yet"}</dd></dl>`;
}
const featureText = (k, v) => (FEATURE_WORDS[k] || [k, (x) => fmt(x, 2)])[1](v);
// ---- under the score: the evidence points against the thresholds, and how this source differs from normal
const pct = (v) => `${fmt(100 * v, 0)}%`;
const FEATURE_WORDS = {
  req_rate: ["requests per second", (v) => fmt(v, 1)], route_count: ["different pages used", (v) => fmt(v, 0)], route_entropy: ["spread across pages", (v) => `${fmt(v, 1)} bits`],
  unknown_route_frac: ["requests to unknown pages", pct], novel_method_frac: ["unusual request methods", pct], write_frac: ["requests that change data", pct],
  client_err_frac: ["requests refused (4xx)", pct], server_err_frac: ["server errors (5xx)", pct], login_rate: ["login tries per minute", (v) => fmt(v, 1)],
  auth_fail_frac: ["failed logins", pct], distinct_usernames: ["account names tried", (v) => fmt(v, 0)], req_bytes_p95: ["large request size", (v) => `${fmt(v, 0)} bytes`],
  interarrival_cv: ["irregularity of timing", (v) => fmt(v, 2)],
};
const SESSION_WORDS = {
  surprise: "the order of pages", pace: "how fast it clicks", volume: "how many requests", breadth: "how many different pages", repetition: "the same kind of page over and over",
  failures: "how many requests are refused", failed_logins: "failed logins", failed_accounts: "how many accounts it tries", regularity: "timing as even as a machine's",
};
const sessionFact = (o) => {
  const odd = Object.keys(SESSION_WORDS).filter((k) => o[k] > 1).sort((a, b) => o[b] - o[a]).map((k) => SESSION_WORDS[k]);
  return `scores ${fmt(o.score, 1)}, the line is at ${fmt(o.threshold, 1)}.${odd.length ? ` Most unusual: ${odd.join(", ")}` : ""}`;
};
const EV_WORDS = {
  behavior_ml: ["Unlike normal users (machine learning)", (o) => o.score != null && `score ${fmt(o.score, 1)}, unusual from ${fmt(o.threshold, 1)}`],
  behavior_stat: ["Unlike normal users", (o) => o.score != null && `score ${fmt(o.score, 1)}, unusual from ${fmt(o.threshold, 1)}`],
  session: ["Visit unlike any user's", (o) => o.score != null && sessionFact(o)],
  waf: ["Attack patterns seen by the web firewall", (o) => o.blocked != null && `${fmt(o.blocked, 0)} request${o.blocked === 1 ? "" : "s"} blocked`],
  auth: ["Failing logins", (o) => (o.failures_open != null ? `${fmt(o.failures_open, 0)} failed logins without success` : o.failures != null && `${fmt(o.failures, 0)} failed logins`)],
  ids: ["Network sensor alerts", (o) => o.alerts != null && `${fmt(o.alerts, 0)} alert${o.alerts === 1 ? "" : "s"}`],
  history: ["Restricted or high-risk before", (o) => o.enforcements != null && `${fmt(o.enforcements, 0)} earlier restriction(s), ${fmt(o.high_risk_windows, 0)} high-risk check(s)`],
};
function evidenceHtml(a, score, rules) {
  const by = new Map();
  for (const e of (a && a.evidence) || []) {
    if (!(e.points > 0)) continue;
    const g = by.get(e.category) || { cat: e.category, points: 0, top: e };
    g.points += e.points; if (e.points > g.top.points) g.top = e;
    by.set(e.category, g);
  }
  const groups = [...by.values()].sort((x, y) => y.points - x.points);
  const total = groups.reduce((n, g) => n + g.points, 0);
  const scale = total > score && total > 0 ? score / total : 1; // categories are capped: the bar never exceeds the score
  const name = (g) => (EV_WORDS[g.cat] || [g.cat])[0];
  const fact = (g) => (EV_WORDS[g.cat] && EV_WORDS[g.cat][1](g.top.observed || {})) || g.top.detail;
  const cls = (g) => `ev-${EV_WORDS[g.cat] ? g.cat : "other"}`;
  const mark = (v, n) => (v != null ? `<span class="tick" style="left:${Number(v)}%"><span>${n} ${esc(v)}</span></span>` : "");
  const segs = groups.map((g) => `<i class="eseg ${cls(g)}" style="width:${(g.points * scale).toFixed(1)}%" title="${esc(name(g))}: ${fmt(g.points, 0)} points"></i>`).join("");
  const rows = groups.map((g) => `<li><i class="${cls(g)}"></i><b>+${fmt(g.points, 0)}</b><span>${esc(name(g))}: <em>${esc(fact(g))}</em></span></li>`).join("");
  const dets = ((a && a.detections) || []).filter((d) => d.is_anomalous);
  const seen = new Set();
  const drivers = dets.flatMap((d) => d.contributions || []).filter((c) => c.score_delta > 0).sort((x, y) => y.score_delta - x.score_delta)
    .filter((c) => !seen.has(c.feature) && seen.add(c.feature)).slice(0, 3);
  const driverRow = (c) => { const [label, f] = FEATURE_WORDS[c.feature] || [c.feature, (v) => fmt(v, 2)]; return `<tr><td>${esc(label)}</td><td><b>${esc(f(c.value))}</b></td><td>${esc(f(c.baseline_median))}</td></tr>`; };
  return `<div class="evbar">
    <div class="meter" role="img" aria-label="Risk ${fmt(score, 0)} of 100, made of ${groups.map((g) => `${esc(name(g))} ${fmt(g.points, 0)}`).join(", ") || "no evidence"}">${segs}${mark(rules.watch, "watch")}${mark(rules.rate_limit, "slow down")}${mark(rules.block, "block")}</div>
    ${rows ? `<ul class="evlist">${rows}</ul>` : `<p class="evnone">Nothing points to an attack.</p>`}
    ${scale < 1 && total - score >= 0.5 ? `<p class="evnone">One kind of evidence can only count so much: ${fmt(total, 0)} points count as ${fmt(score, 0)}.</p>` : ""}
    ${drivers.length ? `<table class="drivers"><thead><tr><th>Biggest differences</th><th>This address</th><th>Normal</th></tr></thead><tbody>${drivers.map(driverRow).join("")}</tbody></table>` : ""}
  </div>`;
}
const SECS = [["response", "Response"], ["why", "Why"], ["evidence", "Safety check"], ["learned", "Learning"]];
function renderCase() {
  const host = $("#case");
  if (L.dev) { renderDevice(host); return; }
  if (L.err && !L.d.overview) { host.innerHTML = `<div class="empty">${esc(L.err)}</div>`; return; }
  selectSource();
  if (!L.sel) {
    host.innerHTML = `<div class="case-head"><div><div class="case-ip calm">Nobody to look at</div><div class="case-meta">When somebody uses the website, their risk score and the reasons appear here.</div></div><div class="score">0<small>risk</small></div></div>${evidenceHtml(null, 0, (L.d.cfg && L.d.cfg.risk) || {})}`;
    return;
  }
  const ip = L.sel, view = viewOf(ip), s = view.s, as = assessmentsFor(ip), a = view.a;
  const rules = (L.d.cfg && L.d.cfg.risk) || {};
  const lad = ladderFor(ip), ver = verdictFor(ip, lad);
  if (ver.p) loadExplain(ver.p);
  const zone = zoneOf(ip), isBg = L.demoBg.has(ip);
  const cats = a ? a.corroborating_categories : s.categories || [], disc = a ? a.discounted_categories || [] : [];
  const mode = L.d.overview ? L.d.overview.mode : "";
  const can = canOperate() && !L.R;
  const act = (kind, label) => `<button type="button" data-restrict="${kind}">${label}</button>`;
  const body = {
    response: `<div class="ladder">${lad.map((r, i) => `<div class="rung ${r.cls}"><span class="pin" aria-hidden="true">${i + 1}</span><div><div class="r-t">${esc(r.title)}</div><div class="r-s">${r.status}</div></div></div>`).join("")}</div>
      ${mode === "monitor" && can ? `<p class="hint">In Monitor mode the AI only records what it would do. You can still act yourself:</p>` : ""}
      ${can ? `<div class="act-row" >${act("rate_limit:moderate", "Slow down for 5 min")}${act("waf_deny", "Block from website")}${act("source_block", "Block from network")}</div>` : ""}`,
    why: `${a ? a.evidence.map((e) => `<div class="ev"><b>${esc((EV_WORDS[e.category] || [plain(e.category)])[0])}</b>, +${fmt(e.points, 0)} points<details class="more"><summary>Recorded detail</summary><span class="muted">${esc(e.detail)}</span></details></div>`).join("") || `<div class="empty">No evidence was recorded.</div>` : `<div class="empty">Not checked yet.</div>`}
      <h3>What differed from normal</h3>${driverRows(a)}`,
    evidence: `<div>${cats.map((c) => `<span class="cat">${esc(sentence(CATEGORY_WORDS[c] || plain(c)))}</span>`).join("") || `<span class="muted">none</span>`}${disc.map((c) => `<span class="cat off" title="Not counted: it repeats another kind of evidence">${esc(sentence(CATEGORY_WORDS[c] || plain(c)))}</span>`).join("")}</div>
      <p class="hint">${cats.length} independent kind${cats.length === 1 ? "" : "s"} of evidence. A block needs two.${disc.length ? " The crossed-out kind repeats another one, so it is not counted." : ""}</p>
      <h3>Result of the safety check</h3>${ver.html}`,
    learned: learnedPanel(ip, a),
  };
  host.innerHTML = `
    <div class="case-head">
      <div><div class="case-ip">${esc(ip)}</div>
        <div class="case-meta">${esc((ZONES.find((z) => z.id === zone) || { name: "Unknown network" }).name)}${isBg ? ", a normal user in this test" : ""}${s.stale ? ", not active now" : ""}${L.R ? ", REPLAY" : ""}</div></div>
      <div class="score" style="color:${bandColor(view.band)}">${fmt(view.score, 0)}<small>${view.band === "none" ? "no risk seen" : esc((BAND[view.band] || BAND.none)[1]) + " risk"}${view.atPeak ? " at its peak" : ""}</small></div></div>
    <div>${evidenceHtml(a, view.score, rules)}
      ${riskChartHtml(as)}</div>
    <div class="subtabs" role="tablist" aria-label="More about this address">${SECS.map(([k, l], i) => `<button type="button" role="tab" id="sec-${k}" aria-selected="${k === L.sec}" aria-controls="sec-panel" tabindex="${k === L.sec ? 0 : -1}" data-sec="${k}" title="Key ${i + 1}">${l}</button>`).join("")}</div>
    <div id="sec-panel" role="tabpanel" aria-labelledby="sec-${L.sec}" class="sect">${body[L.sec]}</div>`;
  drawRiskChart(as, rules);
  $$("[data-sec]", host).forEach((b) => b.addEventListener("click", () => { L.sec = b.dataset.sec; renderCase(); const nb = $(`#sec-${L.sec}`); if (nb) nb.focus(); }));
  $$("[data-restrict]", host).forEach((b) => b.addEventListener("click", () => restrict(ip, b.dataset.restrict)));
}
async function restrict(ip, kindStr) {
  const [kind, prof] = kindStr.split(":");
  const body = { kind, target: { type: "source", source_ip: ip }, duration_s: 300, reason: "operator action from the live console", ...(prof ? { rate_profile: prof } : {}) };
  let sim;
  try { sim = await api("/api/policies/simulate", { method: "POST", body: JSON.stringify(body) }); } catch (er) { toast(cleanError(er), true); return; }
  if (!sim.valid) { toast("The safety check refused it: " + sim.errors.join("; "), true); return; }
  const ok = await confirmDialog({ title: `${kindWord(kind)}?`, body: `<p><b class="mono">${esc(ip)}</b> for 5 minutes. The safety check passed. It is applied as soon as you confirm, checked on the device, and ends by itself.</p>${(sim.notes || []).map((n) => `<p class="hint">${esc(n)}</p>`).join("")}`, confirmLabel: "Apply now", danger: true });
  if (ok) { await act("/api/policies", body, (r) => `${kindWord(kind)}: ${stateWord(r.state)}`); poll(); }
}


// ------------------------------------------------------------------ story: plain words, milestones, key figures
// Every sentence is a template filled with recorded facts; nothing is generated or guessed.
const CAT_WORDS = { waf: "sending known attack patterns", auth: "failing logins over and over", ids: "setting off the network sensor", behavior_ml: "behaving unlike normal users", behavior_stat: "behaving unlike normal users", history: "having been restricted before", network_novelty: "showing unfamiliar network behaviour" };
const STAGES = [["detect", "Noticed", "the risk score went up"], ["explain", "Explained", "reasons recorded"], ["decide", "Decided", "slow down or block"], ["enforce", "Applied", "on the firewall"], ["verify", "Confirmed", "checked on the device"], ["expire", "Ended", "by itself"]];
// The restriction still in force for a source that lifts last, or null.
function inForceUntil(ip) {
  const until = policiesFor(ip).filter((p) => POLICY_STAGE[p.intent.kind] !== "watch" && p.expires_at && polView(p).applied && !["expired", "rolled_back", "failed"].includes(polView(p).last)).map((p) => T(p.expires_at));
  return until.length ? Math.max(...until) : null;
}
const nowOnScreen = () => (L.R ? L.R.clock : Date.now());
function liftsIn(until) {
  const s = Math.ceil((until - nowOnScreen()) / 1000);
  return s > 0 ? `lifts in ${Math.floor(s / 60)}:${String(s % 60).padStart(2, "0")}` : "lifting now";
}
function stageState(ip) {
  const lad = ladderFor(ip), peak = peakFor(ip);
  const r = (k) => lad.find((x) => x.key === k) || {};
  const decided = ["rate", "block"].some((k) => r(k).p), enforced = ["rate", "block"].some((k) => ["on", "done"].includes(r(k).cls));
  // an AI decision is made from an assessment, so it proves detection even if that window has scrolled out
  const detected = !!peak || policiesFor(ip).some((p) => p.intent.origin === "ai");
  const done = {
    detect: detected, explain: detected && (!peak || peak.evidence.length > 0), decide: detected && decided, enforce: detected && enforced,
    verify: detected && r("verified").cls === "on", expire: detected && r("expired").cls === "done",
  };
  let current = null;
  for (const [k] of STAGES) if (!done[k]) { current = k; break; }
  // Who decided and how it ended are recorded facts: an operator's block is never called the AI's, nor an early removal an expiry.
  const acted = ["block", "rate"].map((k) => r(k)).filter((x) => x.p), top = acted.find((x) => ["on", "done"].includes(x.cls)) || acted[0];
  const words = {};
  if (done.decide && top.p.intent.origin !== "ai") words.decide = ["Decided", `${top.key === "block" ? "block" : "slow down"}, ${decidedBy(top.p.intent.origin)}`];
  if (done.expire && r("expired").title === "Removed early") words.expire = ["Removed early", "before its time ran out"];
  return { done, current, words, until: detected ? inForceUntil(ip) : null };
}
function narrate(ip) {
  const view = viewOf(ip), s = view.s, a = view.a, zone = zoneOf(ip), lad = ladderFor(ip), watch = watchLine();
  const who = `<b>${esc(ip)}</b> (${zone === "ATTACK" ? "attack network" : zone === "USERS" ? "user network" : esc(zone || "unknown network")})`;
  const evs = L.d.events.filter((e) => e.client_ip === ip), blocked = evs.filter((e) => e.waf_blocked).length;
  const seen = evs.length ? ` The web firewall stopped ${blocked} of its last ${evs.length} requests.` : "";
  const bandWord = { none: "nothing to worry about", low: "low", elevated: "elevated", high: "high", critical: "critical" }[view.band] || view.band;
  const rungs = ["block", "rate"].map((k) => lad.find((x) => x.key === k && x.p)).filter(Boolean);
  const top = rungs.find((x) => x.cls === "on") || rungs.find((x) => x.cls === "done") || rungs[0];
  const rl = ((L.d.cfg && L.d.cfg.risk) || {}).rate_limit ?? 45;
  let resp = view.score >= rl ? "Nothing has been decided yet." : view.score >= watch ? "It is being watched." : "Nothing needs to be done.";
  if (top) {
    const was = top.key === "block" ? "blocked" : "slowed down";
    const verified = lad.find((x) => x.key === "verified").cls === "on";
    resp = top.cls === "on" ? `It is <b>${was}</b> now${verified ? ", confirmed on the device" : ""}.`
      : top.cls === "done" ? `It was <b>${was}</b>, and that has ${polView(top.p).last === "rolled_back" ? "been lifted" : "ended by itself"}.`
      : top.cls === "refused" ? `The safety check <b>did not allow</b> it to be ${was}.`
      : `The AI wanted it ${was}, but ${(L.d.overview && L.d.overview.mode) === "monitor" ? "Monitor mode only records" : "that has not been applied yet"}.`;
  }
  const risk = `<b>${fmt(view.score, 0)} of 100</b> (${esc(bandWord)})`;
  const cats = (a ? a.corroborating_categories : s.categories) || [];
  const why = cats.map((c) => CAT_WORDS[c] || esc(c)).join(", and ") || "acting suspiciously";
  if (view.atPeak) return `${who} is not active now. Earlier it was ${why}, with a risk of ${risk}.${seen} ${resp}`;
  if (view.score < watch) {
    const before = view.peak ? ` Earlier it reached ${fmt(view.peak.score, 0)}.` : "";
    return `${who} looks normal${view.peak ? " now" : ""}. Its risk is ${risk}.${before}${seen} ${resp}`;
  }
  return `${who} is ${why}. Its risk is ${risk}.${seen} ${resp}`;
}
function renderStory() {
  const host = $("#story"); if (!host) return;
  const srcs = currentSources(), sel = L.sel;
  const ev = L.d.events.filter((e) => !protectedIp(e.client_ip));
  const attack = ev.filter((e) => zoneOf(e.client_ip) === "ATTACK"), users = ev.filter((e) => zoneOf(e.client_ip) === "USERS");
  const okUsers = users.filter((e) => e.status < 400 || e.status === 401).length;
  const usersHeld = L.d.policies.some((p) => p.intent.kind !== "watch" && ["enforced", "applied_unverified"].includes(p.state) && zoneOf(polTarget(p)) === "USERS");
  const usersNote = !users.length ? "no user is active" : usersHeld ? "a user address is restricted" : okUsers === users.length ? "nobody is affected" : `${users.length - okUsers} refused or failed`;
  const kpi = (k, v, n) => `<div class="kpi" title="${esc(n)}"><span class="k">${esc(k)}</span><span class="v">${esc(v)}</span><span class="n">${esc(n)}</span></div>`;
  const kpis = L.R ? "" : `<div class="kpis">
    ${kpi("Requests from attackers", attack.length, `of the last ${ev.length} requests`)}
    ${kpi("Stopped at once", attack.filter((e) => e.waf_blocked).length, "by the web firewall")}
    ${kpi("Normal users served", users.length ? `${okUsers} of ${users.length}` : "–", usersNote)}
    ${kpi("Active addresses", srcs.length, `${srcs.filter((x) => (BAND_RANK[x.band] ?? 0) >= 2).length} suspicious`)}</div>`;
  let line, strip = "";
  if (sel && (srcs.some((x) => x.source_ip === sel) || L.R || L.pinned || sel === L.lastAttacker)) {
    const st = stageState(sel);
    line = narrate(sel);
    strip = `<ol class="stages" aria-label="Response progress for ${esc(sel)}">${STAGES.map(([k, t0, d0], i) => {
      const [t, d] = st.words[k] || [t0, d0];
      const held = k === "expire" && st.until && !st.done[k];
      const cls = st.done[k] ? "done" : held ? "held" : st.current === k ? "now" : "";
      return `<li class="${cls}" title="${esc(d)}"><span class="n">${i + 1}</span><span class="t">${esc(t)}${held ? ` <span class="lifts" data-until="${Number(st.until)}">${liftsIn(st.until)}</span>` : ""}</span><span class="d">${esc(d)}</span></li>`;
    }).join("")}</ol>`;
  } else {
    const calm = srcs.length;
    line = calm ? `All quiet. ${calm} address${calm === 1 ? " is" : "es are"} active and nobody looks suspicious.` : "All quiet. Nobody is using the website right now.";
  }
  host.innerHTML = `<div class="say" role="status"><p>${line}</p></div>${strip}${kpis}`;
}
setInterval(() => { if (L.visible && !L.paused) $$("#story [data-until]").forEach((x) => { x.textContent = liftsIn(Number(x.dataset.until)); }); }, 1000);
const HELP_HTML = `
    <h3>What this is</h3>
    <p>A firewall with an AI beside it. It watches everybody who uses a website, gives each address a risk score, and can slow down or block the ones that behave like attackers. The network here is a real lab, and every figure on the screen is measured.</p>
    <h3>The risk score</h3>
    <p>From 0 to 100, added up from separate kinds of evidence. It is not a probability. The higher it gets, the stronger the answer: first the address is watched, then slowed down, then blocked. A block always needs two independent kinds of evidence, and every restriction ends by itself.</p>
    <h3>The three modes</h3>
    <dl class="kv">${Object.values(MODE_WORDS).map(([n, d]) => `<dt><b>${n}</b></dt><dd>${d}</dd>`).join("")}</dl>
    <h3>The map</h3>
    <p>Traffic from the attack network and the user network passes the firewall (FW01), then the web firewall (WAF01), and only then reaches the website (APP01). The AI runs on CTRL01. Every moving dot is a real request. Select any machine to look inside.</p>
    <h3>Words used here</h3>
    <dl class="kv"><dt><b>Address</b></dt><dd>One computer on the network, such as 10.77.20.15.</dd><dt><b>Web firewall</b></dt><dd>Checks every website request for known attacks. Also called a WAF.</dd><dt><b>Network sensor</b></dt><dd>Looks for suspicious connections. Also called an IDS.</dd><dt><b>Check</b></dt><dd>Every 5 seconds the AI looks at what an address did in its last 30 seconds.</dd><dt><b>Replay</b></dt><dd>Recorded history, always labelled REPLAY.</dd></dl>
    <details class="more"><summary>Keyboard shortcuts on the live view</summary><dl class="kv"><dt>P</dt><dd>Presenter view</dd><dt>Space</dt><dd>Pause</dd><dt>R</dt><dd>Replay the last attack</dd><dt>F</dt><dd>Follow the highest risk</dd><dt>[ and ]</dt><dd>Previous and next address</dd><dt>1 to 4</dt><dd>Sections beside the map</dd><dt>H</dt><dd>This help</dd></dl></details>`;
function openHelp() { openDialog("How this works", HELP_HTML, "wide"); }
$("#help-btn").addEventListener("click", openHelp);

// ------------------------------------------------------------------ feed
function renderFeed() {
  const rules = (L.d.cfg && L.d.cfg.risk) || {}, lim = asOf(), out = [];
  const keepIp = (ip) => !protectedIp(ip);
  for (const a of L.d.assessments) if (a.score >= (rules.rate_limit ?? 45) && keepIp(a.source_ip) && T(a.assessed_at) <= lim && (!L.R || (a.source_ip === L.R.ip && T(a.assessed_at) >= L.R.t0))) out.push({ t: T(a.assessed_at), cls: "k-risk", html: `<b>${esc(a.source_ip)}</b> risk ${fmt(a.score, 0)} (${esc(categoryWords(a.corroborating_categories) || "no clear reason")})` });
  for (const p of L.d.policies) {
    const ip = polTarget(p); if (!ip || protectedIp(ip) || (L.R && ip !== L.R.ip)) continue;
    const kind = p.intent.kind;
    for (const h of p.history || []) {
      if (T(h.at) > lim || h.to_state === "validated" || h.to_state === "applying" || h.to_state === "applied_unverified" || h.to_state === "expiring") continue;
      if (kind === "watch" && ip !== L.sel) continue;
      out.push({ t: T(h.at), cls: h.to_state === "rejected" || h.to_state === "failed" ? "k-bad" : "k-pol", html: `<b>${esc(ip)}</b> ${esc(kindWord(kind))}: ${esc(stateWord(h.to_state))}` });
    }
  }
  out.sort((a, b) => b.t - a.t);
  $("#feed").innerHTML = out.slice(0, 14).map((e) => `<li class="${e.cls}"><time>${tShort(new Date(e.t).toISOString())}</time><span>${e.html}</span></li>`).join("") || `<li><time></time><span class="empty">Nothing suspicious has happened yet.</span></li>`;
}

// ------------------------------------------------------------------ dock: data source + launcher
function openLauncher() {
  const ov = document.createElement("div"), from = $("[data-launcher]"); ov.className = "overlay";
  ov.innerHTML = `<div class="dialog atk-dialog" role="dialog" aria-modal="true" aria-label="Launch an attack"><h2>Launch an attack</h2>
    <p class="sub">It is real, but it stays inside the lab. One at a time.</p>
    <div class="dlg-body">${demoCards(DEMO_CFG.scenarios, "data-demo", false)}</div>
    <div class="dlg-actions"><button type="button" data-no>Close</button></div></div>`;
  const close = () => { ov.remove(); document.removeEventListener("keydown", onKey); if (from && from.isConnected) from.focus(); };
  const onKey = (e) => { if (e.key === "Escape") close(); };
  ov.addEventListener("click", (e) => { if (e.target === ov) close(); });
  ov.querySelector("[data-no]").addEventListener("click", close);
  $$("[data-demo]", ov).forEach((b) => b.addEventListener("click", async () => { close(); await demoStart(b.dataset.demo); pollDemo(); }));
  document.addEventListener("keydown", onKey); document.body.appendChild(ov); $("[data-demo]", ov).focus();
}
let dockKey = "";
function renderDock() {
  const dm = L.d.demo, cfg = typeof DEMO_CFG !== "undefined" ? DEMO_CFG : null;
  const st = dm ? dm.state : "idle", live = typeof DEMO_LIVE !== "undefined" && DEMO_LIVE.has(st);
  const admin = ROLE === "admin";
  const launch = cfg && cfg.enabled && admin
    ? live ? `<button type="button" class="danger" data-demo-abort>Stop the attack</button>` : `<button type="button" class="primary" data-launcher aria-haspopup="dialog">Launch an attack</button>`
    : cfg && !cfg.enabled ? `<span class="muted">Test attacks are switched off.</span>` : admin ? "" : `<button type="button" class="primary" data-need-token title="Launching an attack needs an admin token">Sign in as administrator to launch an attack</button>`;
  const html = `${L.R ? "" : launch}
    <button type="button" class="${L.R ? "primary" : ""}" data-src="${L.R ? "live" : "replay"}" title="${L.R ? "" : "Shows the recorded history of the most serious recent attack"}">${L.R ? "Back to live" : "Replay last attack"}</button>
    ${L.R ? `<span class="seg" role="group" aria-label="Replay speed">${[1, 4, 10].map((x) => `<button type="button" class="${L.R.speed === x ? "on" : ""}" aria-pressed="${L.R.speed === x}" data-speed="${x}">${x}x</button>`).join("")}</span>` : ""}
    <button type="button" data-pause aria-pressed="${L.paused}" title="Freeze the screen (Space)">${L.paused ? "Continue" : "Pause"}</button>
    <span class="runstate">${dm && st !== "idle" ? `${live ? "Running now" : "Last attack"}: ${dm.scenario ? esc(demoName(dm.scenario)) : ""}${dm.scenario ? ", " : ""}${esc((DEMO_LABEL[st] || st).toLowerCase())}` : ""}</span>`;
  if (html === dockKey) return;
  dockKey = html; const d = $("#dock"); d.innerHTML = html;
  const nt = $("[data-need-token]", d); if (nt) nt.addEventListener("click", switchToken);
  const pb = $("[data-pause]", d); if (pb) pb.addEventListener("click", togglePause);
  $$("[data-src]", d).forEach((b) => b.addEventListener("click", () => (b.dataset.src === "replay" ? startReplay() : stopReplay())));
  $$("[data-speed]", d).forEach((b) => b.addEventListener("click", () => { if (L.R) { L.R.speed = Number(b.dataset.speed); dockKey = ""; renderDock(); } }));
  const lb = $("[data-launcher]", d); if (lb) lb.addEventListener("click", openLauncher);
  const ab = $("[data-demo-abort]", d); if (ab) ab.addEventListener("click", async () => { await demoAbort(); pollDemo(); });
}

// ------------------------------------------------------------------ replay (recorded history, labelled)
async function startReplay(forceIp) {
  let as;
  try { as = await api("/api/assessments?limit=1000"); } catch (e) { toast(cleanError(e), true); return; }
  const best = {};
  for (const a of as) if (!protectedIp(a.source_ip) && zoneOf(a.source_ip) === "ATTACK") { const b = (best[a.source_ip] ||= { ip: a.source_ip, peak: 0, n: 0 }); b.peak = Math.max(b.peak, a.score); b.n++; }
  // The richest recorded story first: peak risk, plus a bonus for every kind of response it drew.
  const kinds = (ip) => new Set(L.d.policies.filter((p) => polTarget(p) === ip).map((p) => POLICY_STAGE[p.intent.kind])).size;
  const top = forceIp ? { ip: forceIp } : Object.values(best).sort((x, y) => (y.peak + 12 * kinds(y.ip)) - (x.peak + 12 * kinds(x.ip)) || y.n - x.n)[0];
  if (!top) { toast("No recorded attack-zone source in the controller's history to replay.", true); return; }
  const ip = top.ip;
  let ev = [], ass = [];
  try { [ev, ass] = await Promise.all([api(`/api/events?source=${ip}&limit=1000`), api(`/api/assessments?source=${ip}&limit=1000`)]); } catch (e) { toast(cleanError(e), true); return; }
  if (!L.d.policies.length) { try { L.d.policies = await api("/api/policies?limit=120"); } catch (_) { /* optional */ } }
  const pol = L.d.policies.filter((p) => polTarget(p) === ip);
  const times = [...ev.map((e) => T(e.observed_at)), ...ass.map((a) => T(a.assessed_at)), ...pol.flatMap((p) => (p.history || []).map((h) => T(h.at)))].filter(Number.isFinite).sort((a, b) => a - b);
  if (!times.length) { toast("Nothing recorded for that source.", true); return; }
  // One source can appear in many runs: replay only the episode (gap < 5 min) around its peak risk.
  const peakT = T((ass.slice().sort((a, b) => b.score - a.score)[0] || { assessed_at: new Date(times[times.length - 1]).toISOString() }).assessed_at);
  let lo = times.findIndex((t) => t >= peakT - 1), hi = lo;
  if (lo < 0) lo = hi = times.length - 1;
  while (lo > 0 && times[lo] - times[lo - 1] < 300000) lo--;
  while (hi < times.length - 1 && times[hi + 1] - times[hi] < 300000) hi++;
  const t0 = times[lo] - 1500, t1 = times[hi] + 4000;
  ev = ev.filter((e) => T(e.observed_at) >= t0 && T(e.observed_at) <= t1);
  L.R = { ip, t0, t1, clock: t0, speed: 4, wall: performance.now(), events: ev, last: t0, keys: times.filter((t) => t >= t0 && t <= t1) };
  L.d.assessments = [...L.d.assessments.filter((a) => a.source_ip !== ip), ...ass];
  L.sel = ip; L.pinned = true; L.peaks.delete(ip); L.pkts.forEach((p) => p.c.remove()); L.pkts = []; dockKey = "";
  replayStep(); renderAll();
}
function togglePause() { L.paused = !L.paused; if (!L.paused) { dockKey = ""; poll(); } else { dockKey = ""; renderDock(); } }
function stopReplay() { L.R = null; L.pkts.forEach((p) => p.c.remove()); L.pkts = []; L.pinned = false; dockKey = ""; poll(); renderAll(); }
let replayTimer = 0;
function replayStep() {
  clearTimeout(replayTimer);
  if (!L.R) return;
  const now = performance.now(), R = L.R;
  R.clock = Math.min(R.t1, R.t0 + (now - R.wall) * R.speed);
  // Skip dead air: when nothing was recorded for the next 20 s, jump to just before the next record.
  const nxt = R.keys.find((t) => t > R.clock);
  if (nxt && nxt - R.clock > 20000 && !L.pkts.length) { R.clock = nxt - 2000; R.wall = now - (R.clock - R.t0) / R.speed; }
  const fresh = R.events.filter((e) => T(e.observed_at) > R.last && T(e.observed_at) <= R.clock);
  const freshIds = assessmentsFor(R.ip).filter((a) => a.view === "ids_only" && T(a.assessed_at) > R.last && T(a.assessed_at) <= R.clock);
  R.last = R.clock;
  freshIds.forEach(() => spawn(idsPath(zoneOf(R.ip)), "var(--warning)", Math.random() * 500, { slow: true }));
  emitPackets(fresh, true);
  renderAll();
  if (R.clock >= R.t1) { R.wall = now; R.clock = R.t0; R.last = R.t0; L.seenEv.clear(); }
  replayTimer = setTimeout(replayStep, 400);
}

// ------------------------------------------------------------------ polling
async function poll() {
  if (L.R || !L.visible || L.paused || document.hidden) return;
  try {
    const [overview_, policies, events, assessments] = await Promise.all([api("/api/overview"), api("/api/policies?limit=120"), api("/api/events?limit=120"), api("/api/assessments?limit=300")]);
    L.err = null; L.d.overview = overview_; L.d.policies = policies; L.d.events = events; L.d.assessments = assessments;
    emitPackets(events, false); emitIdsOnly(assessments);
    L.seeded = true;
  } catch (e) { L.err = /^401/.test(e.message) ? "You are signed out." : cleanError(e); }
  renderAll();
}
async function pollSlow() {
  if (!L.visible || document.hidden) return;
  const get = async (k, p) => { try { L.d[k] = await api(p); } catch (_) { /* keep last */ } };
  await Promise.all([get("health", "/api/health"), get("shadow", "/api/learning/shadow?limit=200"), get("challenger", "/api/learning/challenger"), L.d.cfg ? 0 : get("cfg", "/api/config")]);
  if (typeof loadProtected === "function" && !PROTECTED.length) loadProtected();
  renderAll();
}
async function pollDemo() {
  if (!L.visible || document.hidden) return;
  try { L.d.demo = await api("/api/demo/status"); (L.d.demo.benign || []).forEach((ip) => L.demoBg.add(ip)); if (ROLE === "admin" && !DEMO_CFG) DEMO_CFG = await api("/api/demo/config"); } catch (_) { /* viewer or demo disabled */ }
  renderDock();
}
function announce() {
  const top = currentSources().slice().sort((a, b) => b.risk - a.risk)[0];
  if (!top) return;
  const msg = `Highest risk source ${top.source_ip}, ${fmt(top.risk, 0)}, ${top.band}.`;
  if (msg !== L.announced && (BAND_RANK[top.band] ?? 0) >= 2) { L.announced = msg; $("#announce").textContent = msg; }
}
function renderAll() {
  if (!L.visible) return;
  const sb = $("#status"); if (sb) sb.hidden = !!L.R;
  selectSource();
  renderTopology(); renderCase(); renderStory(); renderFeed(); renderDock(); announce();
  setHtml($("#legend"), `<span><i style="background:var(--series-1)"></i>Normal request</span><span><i style="background:var(--warning)"></i>Suspicious</span><span><i style="background:var(--serious)"></i>High risk</span><span><i style="background:var(--critical)"></i>Stopped by the web firewall</span>`);
}

// ------------------------------------------------------------------ tab visibility, timers
let timers = [];
function setVisible(v) {
  L.visible = v;
  timers.forEach(clearInterval); timers = [];
  if (v) { poll(); pollSlow(); pollDemo(); timers = [setInterval(poll, 1500), setInterval(pollSlow, 6000), setInterval(pollDemo, 3000)]; kick(); if (L.R) replayStep(); }
}
document.addEventListener("afw:tab", (e) => setVisible(e.detail === "live"));
document.addEventListener("visibilitychange", () => { if (!document.hidden) { kick(); if (L.visible) { poll(); pollSlow(); pollDemo(); } } });
setVisible(location.hash.slice(1) === "live" || !location.hash.slice(1) && (() => { try { return (localStorage.getItem("afw_tab") || "live") === "live"; } catch (_) { return true; } })());

// ------------------------------------------------------------------ theme + presenter mode
function applyTheme(t) { document.documentElement.setAttribute("data-theme", t); $("#theme-btn").textContent = t === "dark" ? "Light theme" : "Dark theme"; }
let userTheme = "light"; // light enterprise theme by default; dark is an explicit, remembered choice
try { userTheme = localStorage.getItem("afw_theme") || "light"; } catch (_) { /* default */ }
applyTheme(userTheme);
$("#theme-btn").addEventListener("click", () => { userTheme = userTheme === "dark" ? "light" : "dark"; applyTheme(userTheme); try { localStorage.setItem("afw_theme", userTheme); } catch (_) { /* ignore */ } });
function setPresenter(on) {
  document.documentElement.classList.toggle("presenter", on);
  $("#presenter-btn").setAttribute("aria-pressed", on);
  $("#presenter-btn").textContent = on ? "Exit presenter view" : "Presenter view";
  if (on) showTab("live");
  try { if (on && !document.fullscreenElement && document.documentElement.requestFullscreen) document.documentElement.requestFullscreen().catch(() => {}); else if (!on && document.fullscreenElement) document.exitFullscreen().catch(() => {}); } catch (_) { /* optional */ }
}
$("#presenter-btn").addEventListener("click", () => setPresenter(!document.documentElement.classList.contains("presenter")));
document.addEventListener("keydown", (e) => {
  if (e.ctrlKey || e.metaKey || e.altKey || /^(INPUT|SELECT|TEXTAREA)$/.test((e.target || {}).tagName || "") || document.querySelector(".overlay") || document.documentElement.dataset.gate) return;
  const k = e.key.toLowerCase();
  // Space and Enter belong to the focused control; only the page itself treats Space as pause.
  if ((k === " " || k === "enter") && e.target.closest && e.target.closest("button, a, summary, [role=button]")) return;
  if (k === "p") setPresenter(!document.documentElement.classList.contains("presenter"));
  else if (k === "escape" && L.dev) closeDevice();
  else if (k === "escape" && document.documentElement.classList.contains("presenter")) setPresenter(false);
  else if (k >= "1" && k <= "4") { L.sec = SECS[Number(k) - 1][0]; renderCase(); }
  else if (k === " ") { e.preventDefault(); togglePause(); }
  else if (k === "h" || k === "?") openHelp();
  else if (k === "f") { L.pinned = false; renderAll(); }
  else if (k === "r") { L.R ? stopReplay() : startReplay(); }
  else if (k === "[" || k === "]") {
    const list = currentSources().slice().sort((a, b) => b.risk - a.risk); if (!list.length) return;
    const i = Math.max(0, list.findIndex((s) => s.source_ip === L.sel)); L.sel = list[(i + (k === "]" ? 1 : list.length - 1)) % list.length].source_ip; L.pinned = true; renderAll();
  }
});

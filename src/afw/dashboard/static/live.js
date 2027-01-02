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
  { id: "ATTACK", cidr: "10.77.10.0/24", box: [30, 110, 250, 170] },
  { id: "USERS", cidr: "10.77.20.0/24", box: [30, 410, 250, 170] },
  { id: "MGMT", cidr: "10.77.50.0/24", box: [300, 20, 400, 115] },
  { id: "DMZ", cidr: "10.77.30.0/24", box: [790, 30, 250, 170] },
  { id: "APP", cidr: "10.77.40.0/24", box: [790, 260, 250, 170] },
  { id: "DB", cidr: "10.77.60.0/24", box: [790, 490, 250, 170] },
];
const NODES = {
  ATK01: { x: 150, y: 190, zone: "ATTACK", role: "attacker host", ip: "10.77.10.10" },
  USR01: { x: 150, y: 490, zone: "USERS", role: "legitimate users", ip: "10.77.20.10" },
  CTRL01: { x: 400, y: 78, zone: "MGMT", role: "AI controller", ip: "10.77.50.10", core: true },
  DESK01: { x: 600, y: 78, zone: "MGMT", role: "operator desktop", ip: "10.77.50.20" },
  FW01: { x: 500, y: 345, w: 160, h: 74, role: "OPNsense: pf + Suricata", ip: ".1 in every zone", core: true },
  WAF01: { x: 915, y: 112, zone: "DMZ", role: "OWASP CRS WAF", ip: "10.77.30.10" },
  APP01: { x: 915, y: 345, zone: "APP", role: "rental web app", ip: "10.77.40.10" },
  DB01: { x: 915, y: 575, zone: "DB", role: "PostgreSQL", ip: "10.77.60.10" },
};
const SWITCHES = {
  "SW-ATTACK": { x: 312, y: 238, zone: "ATTACK", nodes: ["ATK01"] },
  "SW-USERS": { x: 312, y: 452, zone: "USERS", nodes: ["USR01"] },
  "SW-MGMT": { x: 500, y: 170, zone: "MGMT", nodes: ["CTRL01", "DESK01"] },
  "SW-DMZ": { x: 735, y: 112, zone: "DMZ", nodes: ["WAF01"] },
  "SW-APP": { x: 735, y: 345, zone: "APP", nodes: ["APP01"] },
  "SW-DB": { x: 735, y: 575, zone: "DB", nodes: ["DB01"] },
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
    const t = el("text", { class: "z-label", x: x + 12, y: y + 20 }, G.zones); t.textContent = z.id;
    const c = el("text", { class: "z-cidr", x: x + w - 12, y: y + 20, "text-anchor": "end" }, G.zones); c.textContent = z.cidr;
  }
  G.linkEl = {};
  const link = (a, b) => { const A = pos(a), B = pos(b); G.linkEl[[a, b].sort().join("|")] = el("line", { class: "lnk", x1: A.x, y1: A.y, x2: B.x, y2: B.y }, G.links); };
  for (const [sw, s] of Object.entries(SWITCHES)) { link(sw, "FW01"); s.nodes.forEach((n) => link(n, sw)); }
  for (const [sw, s] of Object.entries(SWITCHES)) {
    el("circle", { class: "sw", cx: s.x, cy: s.y, r: 6 }, G.links);
    const t = el("text", { class: "sw-t", x: s.x, y: s.y - 11, "text-anchor": "middle" }, G.links); t.textContent = sw;
  }
  G.nodeEl = {};
  for (const [id, n] of Object.entries(NODES)) {
    const w = n.w || 138, h = n.h || 58;
    const g = el("g", { class: "node" + (n.core ? " core" : ""), id: `node-${id}` }, G.nodes);
    el("rect", { class: "pulse", x: n.x - w / 2, y: n.y - h / 2, width: w, height: h, rx: 9 }, g);
    el("rect", { class: "pulse p2", x: n.x - w / 2, y: n.y - h / 2, width: w, height: h, rx: 9 }, g);
    el("rect", { class: "n-card", x: n.x - w / 2, y: n.y - h / 2, width: w, height: h, rx: 9 }, g);
    const a = el("text", { class: "n-name", x: n.x, y: n.y - 6, "text-anchor": "middle" }, g); a.textContent = id;
    const b = el("text", { class: "n-role", x: n.x, y: n.y + 9, "text-anchor": "middle" }, g); b.textContent = n.role;
    const c = el("text", { class: "n-ip", x: n.x, y: n.y + 23, "text-anchor": "middle" }, g); c.textContent = n.ip;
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
    const w = txt.length * 6.4 + 16;
    el("rect", { class: "badge-bg", x: x - w / 2, y: y - 11, width: w, height: 18, rx: 9 }, g);
    const t = el("text", { class: "badge-t", x, y: y + 2, "text-anchor": "middle" }, g); t.textContent = txt;
  };
  const h = L.d.health;
  const fwb = h && (h.backends || []).find((b) => b.backend === "opnsense"), wb = h && (h.backends || []).find((b) => b.backend === "waf");
  badge(G.fwBadge, NODES.FW01.x, NODES.FW01.y + 56, fwb ? (fwb.reachable ? `pf blocks: ${(fwb.blocked_sources || []).length}` : "UNREACHABLE") : "");
  badge(G.wafBadge, NODES.WAF01.x, NODES.WAF01.y + 50, wb ? (wb.reachable ? `deny ${(wb.waf_denied_sources || []).length} / limit ${Object.keys(wb.rate_limited || {}).length}` : "UNREACHABLE") : "");
  // source chips under ATK01 / USR01
  G.chips.replaceChildren();
  for (const [zone, nodeId] of Object.entries(ZONE_NODE)) {
    const n = NODES[nodeId], list = byZone[zone] || [];
    list.slice(0, 2).forEach((s, i) => {
      const x = n.x - 100, y = n.y + 46 + i * 22;
      const g = el("g", { class: "chip-g" + (s.source_ip === L.sel ? " sel" : ""), tabindex: 0, role: "button", "aria-label": `Source ${s.source_ip}, risk ${fmt(s.risk, 0)}, ${s.band}. Select to inspect.` }, G.chips);
      el("rect", { class: "cbg", x, y, width: 200, height: 18, rx: 4 }, g);
      const t = el("text", { x: x + 7, y: y + 13 }, g); t.textContent = s.source_ip;
      el("rect", { class: "bar-bg", x: x + 108, y: y + 6, width: 56, height: 6, rx: 1 }, g);
      el("rect", { x: x + 108, y: y + 6, width: Math.max(1, 56 * Math.min(100, s.risk) / 100), height: 6, rx: 1, style: `fill:${bandColor(s.band)}` }, g);
      const sc = el("text", { x: x + 193, y: y + 13, "text-anchor": "end" }, g); sc.textContent = fmt(s.risk, 0);
      const pick = () => { L.sel = s.source_ip; L.pinned = true; renderAll(); };
      g.addEventListener("click", pick); g.addEventListener("keydown", (e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); pick(); } });
    });
    if (list.length > 2) { const t = el("text", { x: n.x, y: n.y + 46 + 2 * 22 + 11, "text-anchor": "middle", style: "font:10.5px var(--font-ui);fill:var(--muted)" }, G.chips); t.textContent = `+${list.length - 2} more sources`; }
    if (!list.length && nodeId === "ATK01") { const t = el("text", { x: n.x, y: n.y + 56, "text-anchor": "middle", style: "font:10.5px var(--font-ui);fill:var(--muted)" }, G.chips); t.textContent = "no active attack-zone source"; }
  }
  topo.setAttribute("aria-label", `Network topology. ${srcs.length} active source${srcs.length === 1 ? "" : "s"}. ${L.sel ? `Selected ${L.sel}, risk ${fmt(srcInfo(L.sel).risk, 0)}.` : ""}`);
  const badgeEl = $("#stage-badge");
  badgeEl.innerHTML = L.R
    ? `<span class="state replay">Replay · recorded history · ${L.R.speed}x</span><span>${esc(L.R.ip)} · ${tShort(new Date(L.R.clock).toISOString())}</span>`
    : `<span class="state ${L.err ? "" : "live"}">${L.err ? "No data" : "Live"}</span><span>${L.pktNote ? esc(L.pktNote) : "packets = requests the controller observed"}</span>`;
}

// ------------------------------------------------------------------ packets
function pathFor(zone, reached, blocked) {
  const node = ZONE_NODE[zone]; if (!node) return null;
  const ids = [node, SW_OF[zone], "FW01", "SW-DMZ", "WAF01"];
  if (reached && !blocked) ids.push("FW01", "SW-APP", "APP01");
  return { ids, end: blocked ? "waf" : reached ? "app" : "waf" };
}
function idsPath(zone) { const node = ZONE_NODE[zone]; return node ? { ids: [node, SW_OF[zone], "FW01"], end: "fw" } : null; }
function spawn(path, color, delayMs, opts = {}) {
  if (!path || L.pkts.length > 90) return;
  const pts = path.ids.map((id) => pos(id)), seg = [0];
  for (let i = 1; i < pts.length; i++) seg.push(seg[i - 1] + Math.hypot(pts[i].x - pts[i - 1].x, pts[i].y - pts[i - 1].y));
  const c = el("circle", { class: "pkt", r: opts.big ? 4.6 : 3.4, style: `fill:${color};opacity:0` }, G.pkts);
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
    if (!list.length) return { key, title, cls: "off", status: "not reached" };
    // most meaningful policy of the stage: applied first, then newest
    const ranked = [...list].sort((a, b) => (polView(b).applied - polView(a).applied) || (T(b.created_at) - T(a.created_at)));
    const p = ranked[0], v = polView(p);
    const when = tShort(p.created_at);
    const kind = esc(kindWord(p.intent.kind) + (p.intent.rate_profile ? ` (${p.intent.rate_profile})` : ""));
    if (v.last === "rejected") { const note = (p.validation_notes || [])[0] || (v.hist.find((h) => h.to_state === "rejected") || {}).note || "refused"; return { key, title, cls: "refused", status: `${kind}: refused by the validator (${esc(note)}) · ${when}`, p }; }
    if (key === "watch") return { key, title, cls: v.applied ? "on" : "proposal", status: `${!v.applied ? esc(stateWord(v.last)) : ["expired", "rolled_back"].includes(v.last) ? "was watched, no effect on traffic" : "being watched, no effect on traffic"} · ${when}`, p };
    if (!v.applied) return { key, title, cls: "proposal", status: `${kind}: proposed, never applied${p.mode_at_creation === "monitor" && p.intent.origin === "ai" ? " (monitor mode records the AI's proposal only)" : ""} · ${when}`, p };
    const gone = ["expiring", "expired", "rolled_back"].includes(v.last);
    return { key, title, cls: gone ? "done" : "on", status: `${kind}: ${esc(stateWord(v.last))} · ${when} · ${p.intent.origin === "ai" ? "decided by the AI" : "set by an operator"}`, p };
  };
  const rungs = [rung("watch", "Watch", pick("watch")), rung("rate", "Rate limit", pick("rate")), rung("block", "Block", pick("block"))];
  const enforcedP = ps.filter((p) => polView(p).applied && POLICY_STAGE[p.intent.kind] !== "watch");
  const vp = enforcedP.find((p) => (p.verification || {}).readback === true || Object.keys(p.verification || {}).length) || null;
  const ver = vp
    ? { key: "verified", title: "Verified on the device", cls: (vp.verification || {}).readback === true ? "on" : "proposal", status: `${esc(kindWord(vp.intent.kind))}: ${verificationFacts(vp.verification, vp.intent.kind).map(esc).join(", ")}`, p: vp }
    : { key: "verified", title: "Verified on the device", cls: "off", status: "no enforced restriction to verify" };
  const lifted = (p) => ["expired", "rolled_back"].includes(polView(p).last);
  const exp = enforcedP.every(lifted) ? enforcedP[enforcedP.length - 1] : null;
  const expRung = exp
    ? { key: "expired", title: polView(exp).last === "rolled_back" ? "Removed early" : "Expired", cls: "done", status: `${esc(kindWord(exp.intent.kind))} ${polView(exp).last === "rolled_back" ? "taken off before its time ran out" : "ended by itself"} · ${tShort(polView(exp).last === "rolled_back" ? polView(exp).hist.at(-1).at : exp.expires_at || exp.updated_at)}` }
    : { key: "expired", title: "Expired", cls: "off", status: enforcedP.length ? `scheduled${inForceUntil(ip) ? " for " + tShort(new Date(inForceUntil(ip)).toISOString()) : ""}` : "restrictions always expire on their own" };
  return [...rungs, ver, expRung];
}
// Risk history: uPlot (vendored, MIT, see static/vendor/VENDOR.md). Numbers only; no strings are interpolated.
function riskChartHtml(series) {
  if (series.length < 2) return `<div class="empty">Risk history appears as windows are assessed.</div>`;
  return `<div id="riskchart" class="riskchart" role="img" aria-label="Risk score over the last ${Math.min(series.length, 48)} windows"></div>`;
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
  if (!dets.length) return `<div class="empty">No detector flagged this window.</div>`;
  return dets.map((d) => {
    const cs = (d.contributions || []).slice().sort((x, y) => y.score_delta - x.score_delta).slice(0, 5);
    const mx = Math.max(0.0001, ...cs.map((c) => c.score_delta));
    return `<div class="ev"><b>${esc(d.detector.replaceAll("_", " "))}</b> scored ${fmt(d.score, 2)} against threshold ${fmt(d.threshold, 2)}${d.benign_percentile != null ? ` (above ${fmt(d.benign_percentile, 0)}% of benign windows)` : ""}
      ${cs.map((c) => `<div class="drv"><span class="mono">${esc(c.feature)}</span><span class="bar" title="score change when this feature is replaced by its benign median"><i style="width:${(100 * c.score_delta / mx).toFixed(0)}%"></i></span><span class="d">${fmt(c.value, 2)} vs benign median ${fmt(c.baseline_median, 2)} · z ${fmt(c.robust_z, 1)} · removing it lowers the score by ${fmt(c.score_delta, 2)}</span></div>`).join("")}</div>`;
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
  if (!target) return { html: `<div class="empty">No policy decision for this source yet.</div>`, p: null };
  const v = polView(target), x = L.explain.get(`${target.policy_id}:${target.updated_at}`);
  const notes = (target.validation_notes || []).filter(Boolean);
  let cls, head;
  if (v.last === "rejected") { cls = "no"; head = `Refused by the safety validator: ${esc(notes[0] || "see history")}.`; }
  else if (v.applied && (target.intent.reason_codes || []).includes("interim_until_approved")) { cls = "ok"; head = "Applied for a short time by the AI. This address came back, so a longer block is waiting for your approval; rejecting it ends this one too."; }
  else if (v.applied) { cls = "ok"; head = `Allowed by the validator and applied${target.approved_by ? `, approved by ${esc(target.approved_by)}` : ""}.`; }
  else if (target.mode_at_creation === "monitor" && target.intent.origin === "ai") { cls = "hold"; head = "Allowed by the validator but held back: monitor mode records the AI's proposal without applying it."; }
  else { cls = "hold"; head = `Validated, state ${esc(v.last)}.`; }
  const rs = (target.intent.reason_codes || []).map(esc).join(", ");
  const legit = x && x.legitimate_traffic;
  return { p: target, html: `<div class="verdict ${cls}"><b>${esc(kindWord(target.intent.kind))}</b> · ${head}${notes.length > 1 ? ` ${notes.slice(1).map(esc).join("; ")}` : ""}${rs ? `<br><span class="muted">reason codes: ${rs}</span>` : ""}${legit && legit.other_sources_success_ratio != null ? `<br><span class="muted">other users during enforcement: ${fmt(100 * legit.other_sources_success_ratio, 1)}% of ${legit.other_sources_requests_2min} requests succeeded</span>` : ""}</div>` };
}
function learnedPanel(ip, a) {
  const sh = L.d.shadow, ch = L.d.challenger;
  if (!sh || !sh.status) return `<div class="empty">Online learning is disabled or not loaded.</div>`;
  const st = sh.status, c = st.challenger || {};
  const row = (sh.recent_shadow || []).find((r) => r.source_ip === ip);
  const learned = (sh.recent_learned || []).find((r) => r.source_ip === ip);
  const ex = Object.entries(st.excluded || {}).sort((x, y) => y[1] - x[1]).slice(0, 3).map(([k, v]) => `${esc(k)} ${v}`).join(", ");
  const ev = ch && ch.evaluations && ch.evaluations[0];
  const fails = ev ? ev.checks.filter((k) => !k.passed).map((k) => k.name) : [];
  return `<dl class="kv">
    <dt>champion on this source</dt><dd>${row ? `${fmt(row.champion_score, 3)} (${row.champion_anomalous ? "anomalous" : "normal"})` : "no shadow score for this source yet"}</dd>
    <dt>challenger on this source</dt><dd>${row ? `${fmt(row.challenger_score, 3)} (${row.challenger_anomalous ? "anomalous" : "normal"}${row.challenger_warm ? "" : ", still cold"})` : "–"}</dd>
    <dt>learned from it</dt><dd>${learned ? `yes, window fingerprint ${esc(learned.fingerprint.slice(0, 12))}` : "no: it is not in the learned set (attack-like or uncorroborated windows are excluded)"}</dd>
    <dt>challenger</dt><dd>${c.n_learned ?? 0} windows learned${c.warm ? ", warm" : ", cold"}; shadow only, never influences enforcement</dd>
    <dt>eligibility, top exclusions</dt><dd>${ex || "none"}</dd>
    <dt>promotion gate</dt><dd>${ev ? (ev.passed ? "passed, frozen, waiting for a human admin" : `refused${fails.length ? ` (${fails.map(esc).join(", ")})` : ""}`) : "no evaluation yet"}; no model promoted</dd></dl>`;
}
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
  behavior_ml: ["Unlike normal users (machine learning)", (o) => o.score != null && `anomaly score ${fmt(o.score, 2)}, flagged from ${fmt(o.threshold, 2)}`],
  behavior_stat: ["Unlike normal users (statistics)", (o) => o.score != null && `deviation score ${fmt(o.score, 2)}, flagged from ${fmt(o.threshold, 2)}`],
  session: ["Session unlike any user's", (o) => o.score != null && sessionFact(o)],
  waf: ["Web firewall rules tripped", (o) => o.blocked != null && `${fmt(o.blocked, 0)} request${o.blocked === 1 ? "" : "s"} blocked in this window`],
  auth: ["Failing logins", (o) => (o.failures_open != null ? `${fmt(o.failures_open, 0)} failed logins without success` : o.failures != null && `${fmt(o.failures, 0)} failed logins`)],
  ids: ["Network intrusion sensor alerts", (o) => o.alerts != null && `${fmt(o.alerts, 0)} alert${o.alerts === 1 ? "" : "s"}`],
  history: ["Restricted or high-risk before", (o) => o.enforcements != null && `${fmt(o.enforcements, 0)} earlier restriction(s), ${fmt(o.high_risk_windows, 0)} high-risk window(s)`],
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
    <div class="meter" role="img" aria-label="Risk ${fmt(score, 0)} of 100, made of ${groups.map((g) => `${esc(name(g))} ${fmt(g.points, 0)}`).join(", ") || "no evidence"}">${segs}${mark(rules.watch, "watch")}${mark(rules.rate_limit, "rate limit")}${mark(rules.block, "block")}</div>
    ${rows ? `<ul class="evlist">${rows}</ul>` : `<p class="evnone">No evidence points to show for this window.</p>`}
    ${scale < 1 && total - score >= 0.5 ? `<p class="evnone">Each kind of evidence is capped: ${fmt(total, 0)} raw points count as ${fmt(score, 0)}.</p>` : ""}
    ${drivers.length ? `<table class="drivers"><thead><tr><th>Biggest differences</th><th>This source</th><th>Normal</th></tr></thead><tbody>${drivers.map(driverRow).join("")}</tbody></table>` : `<p class="evnone">No behaviour check flagged a difference from normal in this window.</p>`}
  </div>`;
}
const SECS = [["response", "Response"], ["why", "Why flagged"], ["evidence", "Safety check"], ["learned", "AI learning"]];
function renderCase() {
  const host = $("#case");
  if (L.dev) { renderDevice(host); return; }
  if (L.err && !L.d.overview) { host.innerHTML = `<div class="empty">${esc(L.err)}</div>`; return; }
  selectSource();
  if (!L.sel) {
    host.innerHTML = `<div class="case-head"><div><div class="case-ip">No active source</div><div class="case-meta">Nothing is attacking right now. Launch a demo attack above${ROLE === "admin" ? "" : " (needs an admin token)"}, or replay the most recent recorded one.</div></div><div class="score">0<small>risk</small></div></div>${evidenceHtml(null, 0, (L.d.cfg && L.d.cfg.risk) || {})}`;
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
      ${mode === "monitor" ? `<p class="hint">Mode is <b>monitor</b>: the AI's own rate limits and blocks are recorded as proposals and never applied. Restrictions you apply yourself are enforced and verified.</p>` : ""}
      ${can ? `<div class="act-row" style="margin-top:.5rem">${act("rate_limit:moderate", "Rate-limit 5 min")}${act("waf_deny", "Deny at WAF 5 min")}${act("source_block", "Block at FW01 5 min")}</div>` : ""}`,
    why: `${a ? a.evidence.map((e) => `<div class="ev"><b>${esc(e.category)}</b> · ${esc(e.code)} · +${fmt(e.points, 1)}<br><span class="muted secondary">${esc(e.detail)}</span></div>`).join("") || `<div class="empty">No evidence recorded.</div>` : `<div class="empty">No assessment yet.</div>`}
      <h3>Feature drivers (occlusion attribution)</h3>${driverRows(a)}`,
    evidence: `<div>${cats.map((c) => `<span class="cat">${esc(c)}</span>`).join("") || `<span class="muted">none</span>`}${disc.map((c) => `<span class="cat off" title="discounted: not independent of another category">${esc(c)}</span>`).join("")}</div>
      <p class="hint">${cats.length} independent categor${cats.length === 1 ? "y" : "ies"}. A block needs two (ADR-039); struck-through categories were discounted as not independent.</p>
      <h3>Validator</h3>${ver.html}`,
    learned: learnedPanel(ip, a),
  };
  host.innerHTML = `
    <div class="case-head">
      <div><div class="case-ip">${esc(ip)}</div>
        <div class="case-meta">${esc(zone || "?")} zone${zone && ZONE_NODE[zone] ? ` · via ${ZONE_NODE[zone]}` : ""}${isBg ? ` · ${badge("var(--good)", "demo background traffic (benign)")}` : ""}${L.R ? " · REPLAY" : ""}${s.stale ? " · not sending traffic now" : ""}</div></div>
      <div class="score" style="color:${bandColor(view.band)}">${fmt(view.score, 0)}<small>${view.band === "none" ? "below watch" : esc((BAND[view.band] || BAND.none)[1]) + " risk"}${view.atPeak ? " · peak" : ""}</small></div></div>
    <div>${evidenceHtml(a, view.score, rules)}
      ${riskChartHtml(as)}</div>
    <div class="subtabs" role="tablist" aria-label="Case file sections">${SECS.map(([k, l], i) => `<button type="button" role="tab" id="sec-${k}" aria-selected="${k === L.sec}" aria-controls="sec-panel" tabindex="${k === L.sec ? 0 : -1}" data-sec="${k}">${i + 1} ${l}</button>`).join("")}</div>
    <div id="sec-panel" role="tabpanel" aria-labelledby="sec-${L.sec}" class="sect">${body[L.sec]}</div>`;
  drawRiskChart(as, rules);
  $$("[data-sec]", host).forEach((b) => b.addEventListener("click", () => { L.sec = b.dataset.sec; renderCase(); const nb = $(`#sec-${L.sec}`); if (nb) nb.focus(); }));
  $$("[data-restrict]", host).forEach((b) => b.addEventListener("click", () => restrict(ip, b.dataset.restrict)));
}
async function restrict(ip, kindStr) {
  const [kind, prof] = kindStr.split(":");
  const body = { kind, target: { type: "source", source_ip: ip }, duration_s: 300, reason: "operator action from the live console", ...(prof ? { rate_profile: prof } : {}) };
  let sim;
  try { sim = await api("/api/policies/simulate", { method: "POST", body: JSON.stringify(body) }); } catch (er) { toast(er.message.replace(/^\d+ /, ""), true); return; }
  if (!sim.valid) { toast("Refused by the validator: " + sim.errors.join("; "), true); return; }
  const ok = await confirmDialog({ title: `${kind.replace("_", " ")} ${ip} for 5 min?`, body: `<p>The validator accepts this. It is applied now, read back from the device, and removed automatically after 5 minutes.</p>${(sim.notes || []).map((n) => `<p class="hint">${esc(n)}</p>`).join("")}`, confirmLabel: "Apply", danger: true });
  if (ok) { await act("/api/policies", body, (r) => `Policy ${r.state}`); poll(); }
}


// ------------------------------------------------------------------ story: plain words, milestones, key figures
// Every sentence is a template filled with recorded facts; nothing is generated or guessed.
const CAT_WORDS = { waf: "tripping web-application-firewall rules", auth: "failing logins over and over", ids: "being flagged by the network intrusion sensor", behavior_ml: "behaving unlike normal users", behavior_stat: "behaving unlike normal users (statistical check)", history: "having been restricted before", network_novelty: "showing unfamiliar network behaviour" };
const STAGES = [["detect", "Detected", "a risk score crossed the watch line"], ["explain", "Explained", "evidence and feature drivers recorded"], ["decide", "Decided", "the AI proposed a rate limit or block"], ["enforce", "Enforced", "a restriction was applied on the device"], ["verify", "Verified", "the device was read back and probed"], ["expire", "Expired", "the restriction lifted by itself"]];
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
  if (done.decide && top.p.intent.origin !== "ai") words.decide = ["Decided", `an operator asked for a ${top.key === "block" ? "block" : "rate limit"}`];
  if (done.expire && r("expired").title === "Removed early") words.expire = ["Removed early", "taken off before its time ran out"];
  return { done, current, words, until: detected ? inForceUntil(ip) : null };
}
function narrate(ip) {
  const view = viewOf(ip), s = view.s, a = view.a, zone = zoneOf(ip), lad = ladderFor(ip), watch = watchLine();
  const who = `<b>${esc(ip)}</b> (${zone === "ATTACK" ? "the attack network" : zone === "USERS" ? "the users network" : esc(zone || "unknown network")})`;
  const evs = L.d.events.filter((e) => e.client_ip === ip), blocked = evs.filter((e) => e.waf_blocked).length;
  const seen = evs.length ? ` Of its last ${evs.length} observed requests, ${blocked} ${blocked === 1 ? "was" : "were"} stopped by the WAF.` : "";
  const bandWord = { none: "below the watch line", low: "low", elevated: "elevated", high: "high", critical: "critical" }[view.band] || view.band;
  const rungs = ["block", "rate"].map((k) => lad.find((x) => x.key === k && x.p)).filter(Boolean);
  const top = rungs.find((x) => x.cls === "on") || rungs.find((x) => x.cls === "done") || rungs[0];
  const rl = ((L.d.cfg && L.d.cfg.risk) || {}).rate_limit ?? 45;
  let resp = view.score >= rl ? "No restriction has been proposed for it yet." : view.score >= watch ? "It is below the rate-limit line, so no restriction is needed." : "No restriction is needed.";
  if (top) {
    const what = top.key === "block" ? "block" : "rate limit";
    const verified = lad.find((x) => x.key === "verified").cls === "on";
    resp = top.cls === "on" ? `A ${what} is <b>in force</b>${verified ? " and has been verified on the device" : ""}.`
      : top.cls === "done" ? `A ${what} was applied and has <b>${polView(top.p).last === "rolled_back" ? "been lifted" : "expired"}</b>.`
      : top.cls === "refused" ? `The safety validator <b>refused</b> a ${what}.`
      : `The AI proposed a ${what}, but ${(L.d.overview && L.d.overview.mode) === "monitor" ? "monitor mode records proposals without applying them" : "it has not been applied yet"}.`;
  }
  const risk = `<b>${fmt(view.score, 0)} of 100</b> (${esc(bandWord)})`;
  const cats = (a ? a.corroborating_categories : s.categories) || [];
  const why = cats.map((c) => CAT_WORDS[c] || esc(c)).join(", and ") || "acting suspiciously";
  if (view.atPeak) return `${who} is not sending traffic now. At its peak it was ${why}, with risk ${risk}.${seen} ${resp}`;
  if (view.score < watch) {
    const before = view.peak ? ` Earlier it reached ${fmt(view.peak.score, 0)}.` : "";
    return `${who} looks normal${view.peak ? " now" : ""}. Risk is ${risk}.${before}${seen} ${resp}`;
  }
  return `${who} is ${why}. Risk is ${risk}.${seen} ${resp}`;
}
function renderStory() {
  const host = $("#story"); if (!host) return;
  const srcs = currentSources(), sel = L.sel;
  const ev = L.d.events.filter((e) => !protectedIp(e.client_ip));
  const attack = ev.filter((e) => zoneOf(e.client_ip) === "ATTACK"), users = ev.filter((e) => zoneOf(e.client_ip) === "USERS");
  const okUsers = users.filter((e) => e.status < 400 || e.status === 401).length;
  const usersHeld = L.d.policies.some((p) => p.intent.kind !== "watch" && ["enforced", "applied_unverified"].includes(p.state) && zoneOf(polTarget(p)) === "USERS");
  const usersNote = !users.length ? "no user traffic in window" : usersHeld ? "a user address is restricted" : okUsers === users.length ? "legitimate traffic unaffected" : `${users.length - okUsers} refused or failed`;
  const kpi = (k, v, n) => `<div class="kpi"><span class="k">${esc(k)}</span><span class="v">${esc(v)}</span><span class="n">${esc(n)}</span></div>`;
  const kpis = L.R ? "" : `<div class="kpis">
    ${kpi("Attack-zone requests", attack.length, "latest 120 observed overall")}
    ${kpi("Stopped by WAF", attack.filter((e) => e.waf_blocked).length, "never reached the app")}
    ${kpi("User requests served", users.length ? `${okUsers} of ${users.length}` : "–", usersNote)}
    ${kpi("Sources in view", srcs.length, `${srcs.filter((x) => (BAND_RANK[x.band] ?? 0) >= 2).length} suspicious`)}
    ${kpi("Enforcing", L.d.overview ? L.d.overview.mode : "–", L.d.overview && L.d.overview.mode === "monitor" ? "AI proposes, humans apply" : "AI decisions are applied")}</div>`;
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
    line = calm ? `All quiet: ${calm} source${calm === 1 ? " is" : "s are"} active and none look suspicious. Launch a demo attack above to watch the system react.` : "All quiet: no traffic from any client right now. Launch a demo attack above, or press R to replay a recorded one.";
  }
  host.innerHTML = `<div class="say" role="status"><span class="lbl">In plain words</span><p>${line}</p></div>${strip}${kpis}`;
}
setInterval(() => { if (L.visible && !L.paused) $$("#story [data-until]").forEach((x) => { x.textContent = liftsIn(Number(x.dataset.until)); }); }, 1000);
function renderHelp() {
  return `<div class="dialog mcp-dialog" role="dialog" aria-modal="true" aria-label="How to read this screen"><h3>How to read this screen</h3><div class="dlg-body">
    <p><b>The map</b> is the real lab. Traffic from the <b>attack</b> and <b>users</b> networks all passes through the firewall <b>FW01</b>, then the web-application firewall <b>WAF01</b>, then the app <b>APP01</b> and database <b>DB01</b>. <b>CTRL01</b> is the AI controller that watches and decides.</p>
    <p><b>Each moving dot</b> is a real request the system observed. Blue is normal. Amber is suspicious. Red was blocked by the WAF. A dot that stops at FW01 was only seen by the network sensor.</p>
    <p><b>The number</b> is a risk score from 0 to 100 built from independent evidence. It is not a probability. At the watch line the system watches, at the rate-limit line it slows the source, at the block line it cuts it off. A block needs two independent kinds of evidence.</p>
    <p><b>The six steps</b> show how far the response has got: detected, explained, decided, enforced, verified on the device, expired by itself. Every restriction expires.</p>
    <p><b>Honest labels:</b> REPLAY means recorded history. In monitor mode the AI's own restrictions are shown as proposals and are not applied.</p>
    <p class="hint">Keys: P presenter, Space pause, R replay, F follow top risk, [ ] switch source, 1-4 case sections, H this help.</p></div>
    <div class="dlg-actions"><button type="button" data-no class="primary">Got it</button></div></div>`;
}
function openHelp() {
  const ov = document.createElement("div"); ov.className = "overlay"; ov.innerHTML = renderHelp();
  const close = () => { ov.remove(); document.removeEventListener("keydown", onKey); };
  const onKey = (e) => { if (e.key === "Escape") close(); };
  ov.addEventListener("click", (e) => { if (e.target === ov) close(); });
  ov.querySelector("[data-no]").addEventListener("click", close);
  document.addEventListener("keydown", onKey); document.body.appendChild(ov); ov.querySelector("[data-no]").focus();
}

// ------------------------------------------------------------------ feed
function renderFeed() {
  const rules = (L.d.cfg && L.d.cfg.risk) || {}, lim = asOf(), out = [];
  const keepIp = (ip) => !protectedIp(ip);
  for (const a of L.d.assessments) if (a.score >= (rules.rate_limit ?? 45) && keepIp(a.source_ip) && T(a.assessed_at) <= lim && (!L.R || (a.source_ip === L.R.ip && T(a.assessed_at) >= L.R.t0))) out.push({ t: T(a.assessed_at), cls: "k-risk", html: `<b>${esc(a.source_ip)}</b> risk ${fmt(a.score, 0)} ${esc(a.band)} (${esc(categoryWords(a.corroborating_categories) || "no independent evidence")})` });
  for (const p of L.d.policies) {
    const ip = polTarget(p); if (!ip || protectedIp(ip) || (L.R && ip !== L.R.ip)) continue;
    const kind = p.intent.kind;
    for (const h of p.history || []) {
      if (T(h.at) > lim || h.to_state === "validated" || h.to_state === "applying" || h.to_state === "applied_unverified" || h.to_state === "expiring") continue;
      if (kind === "watch" && ip !== L.sel) continue;
      out.push({ t: T(h.at), cls: h.to_state === "rejected" || h.to_state === "failed" ? "k-bad" : "k-pol", html: `<b>${esc(kindWord(kind))}</b> on ${esc(ip)}: ${esc(stateWord(h.to_state))}${h.note ? ` (${esc(h.note)})` : ""}` });
    }
  }
  out.sort((a, b) => b.t - a.t);
  $("#feed").innerHTML = out.slice(0, 14).map((e) => `<li class="${e.cls}"><time>${tShort(new Date(e.t).toISOString())}</time><span>${e.html}</span></li>`).join("") || `<li><time></time><span class="empty">Nothing above the rate-limit threshold yet.</span></li>`;
}

// ------------------------------------------------------------------ dock: data source + launcher
function openLauncher() {
  const ov = document.createElement("div"), from = $("[data-launcher]"); ov.className = "overlay";
  ov.innerHTML = `<div class="dialog atk-dialog" role="dialog" aria-modal="true" aria-label="Launch an attack"><h3>Launch an attack</h3>
    <p class="hint">Real tools run on ATK01 against this lab only. One attack at a time.</p>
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
  const html = `<span class="lbl">Source</span>
    <span class="src-mode segs"><button type="button" class="seg${L.R ? "" : " on"}" data-src="live" aria-pressed="${!L.R}">Live</button><button type="button" class="seg${L.R ? " on" : ""}" data-src="replay" aria-pressed="${!!L.R}" title="Re-play the controller's recorded history of the highest-risk recent source (labelled REPLAY)">Replay last attack</button></span>
    ${L.R ? `<span class="segs">${[1, 4, 10].map((x) => `<button type="button" class="seg${L.R.speed === x ? " on" : ""}" data-speed="${x}">${x}x</button>`).join("")}</span>` : ""}
    <span class="segs"><button type="button" class="seg${L.paused ? " on" : ""}" data-pause aria-pressed="${L.paused}" title="Freeze the screen (Space)">${L.paused ? "Paused" : "Pause"}</button><button type="button" class="seg" data-help title="How to read this screen (H)">How to read this</button></span>
    <span class="spacer"></span>
    ${cfg && cfg.enabled && admin ? `<button type="button" class="primary" data-launcher aria-haspopup="dialog" ${live ? "disabled" : ""}>Launch an attack</button>${live ? `<button type="button" class="danger" data-demo-abort>Abort</button>` : ""}`
      : `${cfg && !cfg.enabled ? `<span class="muted">disabled in this lab's config</span>` : admin ? `<span class="muted">loading</span>` : `<span class="warn-text" title="Launching an attack needs an admin token">View only (${esc(ROLE)} token)</span> <button type="button" class="primary" data-need-token>Enter admin token</button>`}`}
    <span class="runstate">${dm && st !== "idle" ? `${live ? "" : "Last attack run: "}${esc(st)}${dm.scenario ? ` · ${esc(demoName(dm.scenario))}` : ""}` : ""}</span>`;
  if (html === dockKey) return;
  dockKey = html; const d = $("#dock"); d.innerHTML = html;
  const nt = $("[data-need-token]", d); if (nt) nt.addEventListener("click", () => { const f = $("#token-form"); f.hidden = false; $("#token-input").focus(); });
  const pb = $("[data-pause]", d); if (pb) pb.addEventListener("click", togglePause);
  const hb = $("[data-help]", d); if (hb) hb.addEventListener("click", openHelp);
  $$("[data-src]", d).forEach((b) => b.addEventListener("click", () => (b.dataset.src === "replay" ? startReplay() : stopReplay())));
  $$("[data-speed]", d).forEach((b) => b.addEventListener("click", () => { if (L.R) { L.R.speed = Number(b.dataset.speed); dockKey = ""; renderDock(); } }));
  const lb = $("[data-launcher]", d); if (lb) lb.addEventListener("click", openLauncher);
  const ab = $("[data-demo-abort]", d); if (ab) ab.addEventListener("click", async () => { await demoAbort(); pollDemo(); });
}

// ------------------------------------------------------------------ replay (recorded history, labelled)
async function startReplay(forceIp) {
  let as;
  try { as = await api("/api/assessments?limit=1000"); } catch (e) { toast(e.message.replace(/^\d+ /, ""), true); return; }
  const best = {};
  for (const a of as) if (!protectedIp(a.source_ip) && zoneOf(a.source_ip) === "ATTACK") { const b = (best[a.source_ip] ||= { ip: a.source_ip, peak: 0, n: 0 }); b.peak = Math.max(b.peak, a.score); b.n++; }
  // The richest recorded story first: peak risk, plus a bonus for every kind of response it drew.
  const kinds = (ip) => new Set(L.d.policies.filter((p) => polTarget(p) === ip).map((p) => POLICY_STAGE[p.intent.kind])).size;
  const top = forceIp ? { ip: forceIp } : Object.values(best).sort((x, y) => (y.peak + 12 * kinds(y.ip)) - (x.peak + 12 * kinds(x.ip)) || y.n - x.n)[0];
  if (!top) { toast("No recorded attack-zone source in the controller's history to replay.", true); return; }
  const ip = top.ip;
  let ev = [], ass = [];
  try { [ev, ass] = await Promise.all([api(`/api/events?source=${ip}&limit=1000`), api(`/api/assessments?source=${ip}&limit=1000`)]); } catch (e) { toast(e.message.replace(/^\d+ /, ""), true); return; }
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
  } catch (e) { L.err = /^401/.test(e.message) ? "Enter an API token (viewer is enough) to watch live." : e.message.replace(/^\d+ /, ""); }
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
  $("#legend").innerHTML = `<span><i style="background:var(--series-1)"></i>request, low risk</span><span><i style="background:var(--warning)"></i>elevated / IDS-only</span><span><i style="background:var(--serious)"></i>high</span><span><i style="background:var(--critical)"></i>critical or WAF-blocked</span><span><i class="sq" style="background:var(--accent)"></i>enforcement read back from device</span><span class="legend-extra">Keys: P presenter · Space pause · H help · [ ] source · F follow top risk · 1-4 sections · R replay</span>`;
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
function applyTheme(t) { document.documentElement.setAttribute("data-theme", t); }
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
  if (e.ctrlKey || e.metaKey || e.altKey || /^(INPUT|SELECT|TEXTAREA)$/.test((e.target || {}).tagName || "") || document.querySelector(".overlay")) return;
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

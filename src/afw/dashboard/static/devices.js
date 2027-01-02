"use strict";
// AFW device panel: click a device on the live topology to see what it is, what the controller
// knows about it, how to reach its own GUI, and to PROVE what it can and cannot reach.
// Everything shown is read from the controller API; the access checks are real TCP connects made
// by the USR01 probe agent to targets named in the controller's allow-list (ADR-036). Nothing is
// simulated here, and a check that could not run says "unavailable", never "blocked".

// The lab's own web pages. The port numbers are the same on both ways in (docs/REMOTE_ACCESS.md):
// the SSH tunnel answers on this computer (localhost), and the host's address-locked listeners answer
// on its Tailscale address. So a link follows the address this page was opened on. The dashboard
// stores no device credential and does not proxy a device: each page opens in its own tab.
const DIRECT = /^100\.\d+\.\d+\.\d+$/.test(location.hostname); // Tailscale's address range
const PAGES = {
  gns3: { label: "GNS3 topology", scheme: "http", port: 13080, path: "/", note: "the lab's real network map: start, stop and open each machine's console (GNS3 login)" },
  fw01: { label: "OPNsense firewall", scheme: "https", port: 18443, path: "/", note: "FW01's own pages (log in with your OPNsense account)" },
  usr01: { label: "USR01 desktop", scheme: "http", port: 16901, path: "/vnc.html?autoconnect=1&resize=scale", note: "a legitimate user's computer; what you browse there is recorded as normal traffic" },
  desk01: { label: "DESK01 desktop", scheme: "http", port: 16902, path: "/vnc.html?autoconnect=1&resize=scale", note: "the operator's computer in the management zone (locked with its password)" },
  rental: { label: "Protected rental site", scheme: "https", port: 18444, path: "/", note: "through USR01 and the WAF, as a customer sees it; your clicks are recorded as USR01's traffic" },
};
const pageHref = (p) => `${p.scheme}://${DIRECT ? location.hostname : "localhost"}:${p.port}${p.path}`;
const DEVICE_PAGES = { FW01: ["fw01"], USR01: ["usr01"], DESK01: ["desk01"], WAF01: ["rental"] };
const pageRow = (p) => `<div class="lnk-row"><a class="btnlink" href="${esc(pageHref(p))}" target="_blank" rel="noopener noreferrer">${esc(p.label)}</a><span class="muted">${esc(p.note)}</span></div>`;
function renderPages() { const el = $("#labpages"); if (el) el.innerHTML = Object.values(PAGES).map(pageRow).join(""); }

const DEV_BLURB = {
  FW01: "The only router between zones. Every path in the lab crosses it, and it holds the block lists (pf tables) the controller writes.",
  WAF01: "Terminates HTTPS for the app, applies the OWASP rules, and holds the rate-limit and deny lists.",
  APP01: "The rental web app. It is only reachable through the WAF.",
  DB01: "PostgreSQL. Only the app may reach it.",
  CTRL01: "This controller: ingests telemetry, scores risk, and writes restrictions to FW01 and WAF01.",
  DESK01: "The operator desktop on the management network.",
  USR01: "Legitimate users, and the origin of the access checks on this page.",
  ATK01: "The attacker host. Demo attacks are launched from here.",
};
const GEO_COUNTRIES = [["CN", "China"], ["RU", "Russia"]];

const D = { res: {}, targets: null, geo: null, busy: false, lastHtml: "", note: "", g: null, diag: null, term: {}, tsel: {}, tbusy: false, tnote: "" };

const devInfo = (id) => (NODES[id] ? { ...NODES[id], id, kind: "device" } : SWITCHES[id] ? { ...SWITCHES[id], id, kind: "switch", ip: "layer-2 switch", role: "zone switch" } : null);
const isGeoPolicy = (p) => p.intent && p.intent.kind === "geo_block";
const liveState = (p) => !["expired", "rejected", "rolled_back", "failed"].includes(p.state);

function openDevice(id) {
  L.dev = id; D.lastHtml = ""; D.note = "";
  $$(".node").forEach((g) => g.classList.toggle("picked", g.id === `node-${id}`));
  loadDevData(); renderCase();
  $("#case").scrollTop = 0;
  const h = $("#case h2"); if (h) h.focus({ preventScroll: true });
}
function closeDevice() {
  L.dev = null; D.lastHtml = "";
  $$(".node").forEach((g) => g.classList.remove("picked"));
  renderCase();
}
async function loadDevData() {
  try { D.geo = await api("/api/geo/status"); } catch (_) { /* optional */ }
  if (!D.targets) { try { D.targets = await api("/api/access/targets"); } catch (_) { /* optional */ } }
  if (!D.diag) { try { D.diag = await api("/api/diag/commands"); } catch (_) { /* optional */ } }
  if (L.dev) renderCase();
}

// ---- the expected answer, derived from the controller's own policies, to compare with a probe
function expectedFor(t) {
  // "blocked" only once the controller has read the rule back (state enforced). While FW01 is
  // still pulling or removing its list the honest expectation is "pending", not a mismatch.
  let want = "connected";
  for (const p of L.d.policies) {
    if (!isGeoPolicy(p) || !liveState(p)) continue;
    const tg = p.intent.target || {};
    if (tg.simulated !== false || !["outbound", "both"].includes(tg.direction) || tg.country_code !== t.country) continue;
    if (p.state === "enforced") return "blocked";
    want = "pending";
  }
  return want;
}
async function runCheck(kind, name, dev = L.dev) {
  D.busy = true; D.note = ""; renderCase();
  try {
    const q = `?device=${encodeURIComponent(dev)}`;
    const r = kind === "waf" ? await api(`/api/access/waf${q}`, { method: "POST" }) : await api(`/api/access/egress/${encodeURIComponent(name)}${q}`, { method: "POST" });
    D.res[`${dev}:${kind === "waf" ? "waf" : name}`] = r;
  } catch (e) { D.note = e.message.replace(/^\d+ /, ""); }
  D.busy = false; renderCase();
}
async function runAll(dev = L.dev) {
  const names = ["waf", ...((D.targets && D.targets.targets) || []).map((t) => t.name)];
  for (const n of names) { await runCheck(n === "waf" ? "waf" : "egress", n, dev); }
}
const hasProbe = (id) => !!(D.targets && D.targets.devices && D.targets.devices[id]);

// ---- panel sections
function activityFor(id) {
  const h = L.d.health, be = (n) => ((h && h.backends) || []).find((b) => b.backend === n) || {};
  const rows = [];
  if (id === "FW01") {
    const b = be("opnsense");
    rows.push(["Reachable by the controller", b.reachable === undefined ? "unknown" : b.reachable ? "yes" : "no"]);
    rows.push(["Sources blocked (pf table)", String((b.blocked_sources || []).length)]);
    rows.push(["Countries blocked inbound", (b.geo_inbound || []).join(", ") || "none"]);
    rows.push(["Countries blocked outbound", (b.geo_outbound || []).join(", ") || "none"]);
  } else if (id === "WAF01") {
    const b = be("waf");
    rows.push(["Reachable by the controller", b.reachable === undefined ? "unknown" : b.reachable ? "yes" : "no"]);
    rows.push(["Sources denied", String((b.waf_denied_sources || []).length)]);
    rows.push(["Sources rate-limited", String(Object.keys(b.rate_limited || {}).length)]);
    rows.push(["Rule revision", String(b.revision ?? "unknown")]);
    const ev = L.d.events.filter((e) => e.waf_blocked).length;
    rows.push(["Blocked in the last " + L.d.events.length + " observed requests", String(ev)]);
  } else if (id === "APP01") {
    const ev = L.d.events;
    rows.push(["Requests that reached the app", String(ev.filter((e) => e.reached_backend).length) + " of " + ev.length]);
  } else if (id === "CTRL01" && h) {
    rows.push(["Mode / strategy", `${h.mode} / ${h.strategy}`]);
    rows.push(["Last reconcile", tShort(h.last_reconcile)]);
    rows.push(["Telemetry", h.telemetry_degraded ? "degraded" : "healthy"]);
  } else if (id === "USR01" || id === "ATK01") {
    const z = id === "USR01" ? "USERS" : "ATTACK";
    const src = (L.d.assessments || []).filter((a) => zoneOf(a.source_ip) === z);
    const ips = [...new Set(src.map((a) => a.source_ip))];
    rows.push([`Sources seen in the ${z} zone`, String(ips.length)]);
    const top = src.slice().sort((a, b) => b.score - a.score)[0];
    if (top) rows.push(["Highest recent risk", `${fmt(top.score, 0)} (${top.source_ip})`]);
  } else {
    rows.push(["Telemetry from this device", "none: the controller does not receive events from it"]);
  }
  return rows;
}
function policiesTouching(id) {
  const kinds = id === "FW01" ? ["source_block", "geo_block"] : id === "WAF01" ? ["waf_deny", "rate_limit", "login_control"] : [];
  // The recent list is cut at 120, so a long block could fall off it: the overview's list of what is
  // active has no such limit. The recent list adds what is being removed, and the history.
  const active = (L.d.overview && L.d.overview.active_policies) || [], ids = new Set(active.map((p) => p.policy_id));
  return [...active, ...L.d.policies.filter((p) => !ids.has(p.policy_id))].filter((p) => kinds.includes(p.intent.kind));
}
// On the device now, as opposed to proposed, refused or already removed.
const HELD = ["applying", "applied_unverified", "enforced", "expiring", "rollback_pending", "unknown"];
function policyList(id) {
  const all = policiesTouching(id), held = all.filter((p) => HELD.includes(p.state));
  const past = all.filter((p) => !HELD.includes(p.state)).slice(0, 5);
  const failed = past.some((p) => p.state === "failed");
  const row = (p) => `<div class="ev"><b>${esc(kindWord(p.intent.kind))}</b> ${esc((p.intent.target || {}).source_ip || (p.intent.target || {}).country_code || "")} · ${esc(stateWord(p.state))} · ${p.intent.origin === "ai" ? "decided by the AI" : "set by an operator"} · ${tShort(p.created_at)}</div>`;
  if (!all.length) return "";
  return `<div class="sect"><h3>Restrictions held here now</h3>${held.map(row).join("") || `<div class="empty">None.</div>`}</div>
    ${past.length ? `<div class="sect"><h3>Earlier: removed, refused${failed ? ", failed" : ""} or only proposed</h3>${past.map(row).join("")}</div>` : ""}`;
}
const resTag = (r, exp) => {
  if (!r) return `<span class="muted">not run</span>`;
  const cls = r.result === "connected" ? "ok" : r.result === "blocked" ? "no" : "hold";
  const word = r.result === "connected" ? "CONNECTED" : r.result === "blocked" ? "BLOCKED" : "UNAVAILABLE";
  const cmp = r.result === "unavailable" ? "" : exp === "pending" ? ` <span class="muted">policy still being applied or removed on FW01 (it pulls every ~15 s); re-check shortly</span>` : exp === r.result ? ` <span class="match">matches policy</span>` : ` <span class="mismatch">differs from policy (${esc(exp)} expected)</span>`;
  return `<span class="res ${cls}">${word}</span> <span class="muted">${tShort(r.at)}</span>${cmp}`;
};
function matrixHtml() {
  const t = D.targets;
  if (!t || !t.available) return `<div class="empty">Live probes are not configured on this controller.</div>`;
  const admin = ROLE === "admin", dev = L.dev, R = (k) => D.res[`${dev}:${k}`];
  const rows = [`<tr><td><b>WAF01</b> HTTPS <span class="muted">(the protected app)</span></td><td class="mono">10.77.30.10:443</td><td>intended: allowed</td><td>${resTag(R("waf"), "connected")}</td><td>${admin ? `<button class="ghost" data-chk="waf" ${D.busy ? "disabled" : ""}>Check</button>` : ""}</td></tr>`];
  for (const x of t.targets) {
    const exp = expectedFor(x);
    rows.push(`<tr><td><b>Internet</b> ${esc(x.name)} <span class="cc">${esc(x.country || "?")}</span></td><td class="mono">${esc(x.address)}:${esc(x.port)}</td><td>${exp === "blocked" ? "blocked (policy enforced, read back)" : exp === "pending" ? "policy changing on FW01…" : "no restriction in force"}</td><td>${resTag(R(x.name), exp)}</td><td>${admin ? `<button class="ghost" data-chk="${esc(x.name)}" ${D.busy ? "disabled" : ""}>Check</button>` : ""}</td></tr>`);
  }
  return `<div class="tbl-wrap"><table class="matrix"><thead><tr><th>From ${esc(dev)} to</th><th>Address</th><th>Policy says</th><th>Real probe</th><th></th></tr></thead><tbody>${rows.join("")}</tbody></table></div>
    ${admin ? `<div class="act-row"><button class="primary" data-chk-all ${D.busy ? "disabled" : ""}>${D.busy ? "Checking…" : "Run all checks"}</button></div>` : `<p class="hint">Running a check needs an admin token.</p>`}
    ${D.note ? `<p class="hint" role="alert">${esc(D.note)}</p>` : ""}
    <p class="hint">Each row is one real TCP connect made from ${esc(dev)} (${esc(t.devices[dev])}) by its probe agent, to a target named in the controller's fixed list. Nothing here is simulated. UNAVAILABLE means the probe could not run: that is never reported as blocked.</p>`;
}
function geoHtml() {
  const geoPol = L.d.policies.filter(isGeoPolicy).slice(0, 5);
  const enf = (D.geo && D.geo.enforcement) || {};
  const cell = (d) => (enf[d] ? `${(enf[d].countries || []).join(", ") || "none"} · ${enf[d].networks} networks` : "unknown");
  const admin = ROLE === "admin";
  const pol = geoPol.map((p) => {
    const tg = p.intent.target || {}, v = p.verification || {};
    const ver = Object.entries(v).map(([k, x]) => `${esc(k)}=${esc(x)}`).join(", ");
    const revoke = admin && liveState(p) ? ` <button class="ghost" data-revoke="${esc(p.policy_id)}">Revoke</button>` : "";
    return `<div class="ev"><b>${esc(tg.country_code)}</b> ${esc(tg.direction)} · ${esc(p.state)} · by <b>${esc(p.intent.origin)}</b> (${esc(p.intent.requested_by)}) · ${tShort(p.created_at)}${tg.simulated === false ? "" : " · SIMULATED lab mapping"}${revoke}<br><span class="muted">${ver || "no verification recorded yet"}</span></div>`;
  }).join("") || `<div class="empty">No country policy yet.</div>`;
  const form = admin ? `<div class="act-row"><label class="inl">Country <select id="geo-cc">${GEO_COUNTRIES.map(([c, n]) => `<option value="${c}">${esc(n)} (${c})</option>`).join("")}</select></label>
      <label class="inl">Direction <select id="geo-dir"><option value="outbound">outbound (provable from USR01)</option><option value="inbound">inbound (read-back only)</option></select></label>
      <button class="primary" data-geo-block>Block country for 10 min</button></div>` : "";
  return `<dl class="kv"><dt>FW01 table AFW_GEO_OUT (read back)</dt><dd>${esc(cell("outbound"))}</dd><dt>FW01 table AFW_GEO_IN (read back)</dt><dd>${esc(cell("inbound"))}</dd>
    <dt>GeoIP database</dt><dd>${D.geo && D.geo.loaded ? `DB-IP ${esc(D.geo.release)}${D.geo.stale ? " (stale)" : ""}` : "not loaded"}</dd></dl>
    ${pol}${form}
    <p class="hint">Outbound blocks are proven by a real connect that fails while a control target connects. Inbound blocks can only be verified by reading FW01's table back: no real traffic from a foreign country reaches this lab, so the dashboard never claims inbound traffic was stopped.</p>`;
}
async function geoBlock() {
  const cc = $("#geo-cc").value, dir = $("#geo-dir").value;
  const body = { kind: "geo_block", target: { type: "country", country_code: cc, direction: dir, simulated: false }, duration_s: 600, reason: "operator country block from the device panel" };
  let sim;
  try { sim = await api("/api/policies/simulate", { method: "POST", body: JSON.stringify(body) }); } catch (er) { toast(er.message.replace(/^\d+ /, ""), true); return; }
  if (!sim.valid) { toast("Refused by the validator: " + sim.errors.join("; "), true); return; }
  let n = "";
  try { const pv = await api(`/api/geo/preview/${cc}?direction=${dir}`); n = `<p><b>${esc(pv.networks)}</b> networks (${esc(pv.addresses)} addresses) from DB-IP ${esc(pv.database.release)} will be written to FW01.</p>`; } catch (_) { /* optional */ }
  const ok = await confirmDialog({ title: `Block ${cc} ${dir} for 10 min?`, body: `${n}<p>The validator accepts this. FW01's table is read back${dir === "outbound" ? ", then USR01 tries a real connection into the country" : ""}. It is removed automatically after 10 minutes, or revoke it here.</p>`, confirmLabel: "Apply", danger: true });
  if (ok) { await act("/api/policies", body, (r) => `Country policy ${r.state}`); poll(); loadDevData(); }
}


// ---- guided demo: block a country, read it back, show the probe failing, revoke, show it working
const GUIDE_STEPS = [
  ["before", "Before: every target is reachable", "Real connects from the device to WAF01, Cloudflare (AU), Google (US) and Alibaba DNS (CN)."],
  ["block", "Block China outbound on FW01", "The validator checks the request; the controller writes the country's networks to FW01."],
  ["readback", "FW01 table read back", "The controller reads FW01's table back and probes it before it calls the policy enforced."],
  ["blocked", "The China probe fails", "The same connect to the China target is now refused, while the control targets still connect."],
  ["revoke", "Revoke the block", "The controller removes the networks from FW01 and confirms by reading the table back."],
  ["after", "After: China is reachable again", "The same connect to the China target succeeds."],
];
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const geoPolicyById = (id) => L.d.policies.find((p) => p.policy_id === id);
async function waitFor(fn, ms, what) {
  const t0 = Date.now();
  while (Date.now() - t0 < ms) { await pollNow(); const v = fn(); if (v) return v; await sleep(1500); }
  throw new Error(`timed out waiting for ${what}`);
}
async function pollNow() { try { L.d.policies = await api("/api/policies?limit=120"); L.d.health = await api("/api/health"); D.geo = await api("/api/geo/status"); } catch (_) { /* next poll */ } }
const cnState = (dev) => { const r = D.res[`${dev}:alidns-cn`], c = D.res[`${dev}:cloudflare-dns`]; return `${r ? r.result : "?"} (control ${c ? c.result : "?"})`; };
// keep what the probes said at one point of the run, so before and after can be read side by side
function snap(phase, dev) {
  D.g.proof[phase] = Object.fromEntries(Object.entries(D.res).filter(([k]) => k.startsWith(`${dev}:`)).map(([k, r]) => [k.slice(dev.length + 1), r.result]));
}
function proofHtml(g) {
  const names = Object.keys(g.proof.before || {});
  if (!names.length) return "";
  const cell = (phase, n) => { const r = (g.proof[phase] || {})[n]; return r ? `<span class="res ${r === "connected" ? "ok" : r === "blocked" ? "no" : "hold"}">${esc(r.toUpperCase())}</span>` : `<span class="muted">–</span>`; };
  return `<div class="tbl-wrap"><table class="matrix proof"><thead><tr><th>Target</th><th>Before</th><th>While blocked</th><th>After</th></tr></thead><tbody>${names.map((n) => `<tr><td><b>${esc(n === "waf" ? "WAF01" : n)}</b></td>${["before", "during", "after"].map((p) => `<td>${cell(p, n)}</td>`).join("")}</tr>`).join("")}</tbody></table></div>`;
}
function gset(i, state, note) {
  D.g.steps[i] = { state, note, at: new Date().toISOString() }; D.lastHtml = ""; renderCase();
  const cur = $(".gs.run") || $$(".gs.done").pop(); if (cur && cur.scrollIntoView) cur.scrollIntoView({ block: "nearest", behavior: REDUCED ? "auto" : "smooth" });
}
async function guidedDemo() {
  const dev = L.dev;
  if (D.g && D.g.running) return;
  const ok = await confirmDialog({ title: "Run the guided China demo?", body: `<p>It will block China <b>outbound</b> on FW01 for up to 10 minutes, prove it with real connects from ${esc(dev)}, then revoke it and prove it works again. The validator still decides, and the block is always revoked at the end, even if a step fails.</p>`, confirmLabel: "Run the demo", danger: true });
  if (!ok) return;
  D.g = { running: true, dev, steps: GUIDE_STEPS.map(() => ({ state: "wait" })), proof: {}, pid: null, err: null };
  let pid = null;
  try {
    gset(0, "run"); await runAll(dev); snap("before", dev); gset(0, "done", `China ${cnState(dev)}`);
    gset(1, "run");
    const body = { kind: "geo_block", target: { type: "country", country_code: "CN", direction: "outbound", simulated: false }, duration_s: 600, reason: "guided demo from the device panel" };
    const sim = await api("/api/policies/simulate", { method: "POST", body: JSON.stringify(body) });
    if (!sim.valid) throw new Error("refused by the validator: " + sim.errors.join("; "));
    const pol = await api("/api/policies", { method: "POST", body: JSON.stringify(body) });
    pid = pol.policy_id; D.g.pid = pid;
    gset(1, "done", `policy ${pid.slice(-6)} requested, state ${pol.state}`);
    gset(2, "run");
    const enf = await waitFor(() => { const p = geoPolicyById(pid); return p && p.state === "enforced" ? p : (p && ["failed", "rejected"].includes(p.state) ? (() => { throw new Error(`policy ${p.state}`); })() : null); }, 120000, "FW01 read-back");
    const enfo = (D.geo && D.geo.enforcement && D.geo.enforcement.outbound) || {};
    gset(2, "done", `AFW_GEO_OUT on FW01 = ${(enfo.countries || []).join(", ") || "?"}, ${enfo.networks ?? "?"} networks; ${(enf.verification || {}).traffic_outbound || "read back"}`);
    gset(3, "run"); await runAll(dev); snap("during", dev);
    const blocked = D.res[`${dev}:alidns-cn`] && D.res[`${dev}:alidns-cn`].result === "blocked";
    gset(3, blocked ? "done" : "fail", `China ${cnState(dev)}`);
    if (!blocked) throw new Error("the China probe was not blocked");
  } catch (e) { D.g.err = e.message; }
  // always revoke what this run created
  if (pid) {
    gset(4, "run");
    try {
      await api(`/api/policies/${pid}/revoke`, { method: "POST", body: JSON.stringify({ reason: "guided demo finished" }) });
      await waitFor(() => { const p = geoPolicyById(pid); return p && p.state === "rolled_back"; }, 120000, "removal read-back");
      gset(4, "done", "removed from FW01, read back empty");
      gset(5, "run"); await runAll(dev); snap("after", dev);
      const back = D.res[`${dev}:alidns-cn`] && D.res[`${dev}:alidns-cn`].result === "connected";
      gset(5, back ? "done" : "fail", `China ${cnState(dev)}`);
    } catch (e) { D.g.err = D.g.err || e.message; gset(4, "fail", e.message); }
  }
  D.g.running = false; D.lastHtml = ""; renderCase();
  const proof = $(".guide .proof"); if (proof) proof.scrollIntoView({ block: "nearest", behavior: REDUCED ? "auto" : "smooth" });
}
function guideHtml() {
  const g = D.g;
  if (!g) return "";
  const icon = { wait: "", run: "running", done: "done", fail: "failed" };
  return `<div class="guide" role="status" aria-live="polite"><div class="guide-h">Guided demo ${g.running ? "running" : g.err ? "stopped: " + esc(g.err) : "complete"} <span class="muted">from ${esc(g.dev)}</span></div>
    <ol>${GUIDE_STEPS.map(([k, t, d], i) => { const st = g.steps[i] || { state: "wait" }; return `<li class="gs ${st.state}"><span class="gn">${i + 1}</span><div><b>${esc(t)}</b> <span class="gstate">${icon[st.state]}</span><div class="muted">${esc(st.note || d)}</div></div></li>`; }).join("")}</ol>${proofHtml(g)}</div>`;
}

// ---- diagnostics: a terminal-style VIEW of a fixed, read-only command set (no input, no shell)
const CMD_WORDS = { ping: "ping", tcp: "port check", traceroute: "path", curl_head: "HTTP headers", table_readback: "read back tables" };
async function runDiag(dev, command, target) {
  D.tbusy = true; D.tnote = ""; D.lastHtml = ""; renderCase();
  try {
    const body = { device: dev, command, ...(target ? { target } : {}) };
    const r = await api("/api/diag/run", { method: "POST", body: JSON.stringify(body) });
    (D.term[dev] = D.term[dev] || []).unshift(r); D.term[dev] = D.term[dev].slice(0, 6);
  } catch (e) { D.tnote = e.message.replace(/^\d+ /, "").replace(/^\{"detail":"?/, "").replace(/"?\}$/, ""); }
  D.tbusy = false; D.lastHtml = ""; renderCase();
}
function diagHtml(id) {
  const dg = D.diag;
  if (!dg) return "";
  const cmds = dg.devices && dg.devices[id];
  if (!dg.enabled) return `<div class="sect"><h3>Diagnostics</h3><div class="empty">Diagnostics are disabled in the controller config.</div></div>`;
  if (!cmds) return `<div class="sect"><h3>Diagnostics</h3><div class="empty">No diagnostics for this device: it has no probe agent and the controller holds no table of it.</div></div>`;
  const admin = ROLE === "admin", sel = D.tsel[id] || {}, cur = sel.cmd || cmds[0], needT = cur !== "table_readback", tg = sel.target || (dg.targets[0] || {}).name;
  const out = (D.term[id] || []).map((r) => `<div class="term-run"><div class="term-cmd"><span class="ps">$</span> ${esc(r.shown)}</div><div class="term-out">${esc(r.output)}</div><div class="term-meta">exit ${esc(r.exit)} · ${esc(r.ms)} ms · ${tShort(r.at)}</div></div>`).join("");
  return `<div class="sect"><h3>Diagnostics (read-only, fixed commands)</h3>
    <div class="seg" role="group" aria-label="Command">${cmds.map((c) => `<button type="button" class="${c === cur ? "on" : ""}" aria-pressed="${c === cur}" data-dcmd="${esc(c)}">${esc(CMD_WORDS[c] || c)}</button>`).join("")}</div>
    ${needT ? `<label class="inl">Target <select id="dtarget">${dg.targets.map((t) => `<option value="${esc(t.name)}" ${t.name === tg ? "selected" : ""}>${esc(t.name)} (${esc(t.address)}:${esc(t.port)})</option>`).join("")}</select></label>` : ""}
    ${admin ? `<button class="primary" data-drun ${D.tbusy ? "disabled" : ""}>${D.tbusy ? "Running…" : "Run"}</button>` : `<p class="hint">Running a diagnostic needs an admin token.</p>`}
    ${D.tnote ? `<p class="hint" role="alert">${esc(D.tnote)}</p>` : ""}
    <div class="term" role="log" aria-label="Diagnostic output" tabindex="0">${out || `<div class="term-empty">Choose a command and press Run. Output appears here.</div>`}</div>
    <p class="hint">There is no shell and no free-form input: the command and the target are picked from lists fixed on the server, the host runs it through its own token-protected probe agent (which keeps its own copy of the target list), and every run is audited, rate-limited and time-limited. Table read-back runs nothing on the device: it shows what the controller read back from it.</p></div>`;
}

function renderDevice(host) {
  const id = L.dev, d = devInfo(id);
  if (!d) { closeDevice(); return; }
  const links = [...(DEVICE_PAGES[id] || []), "gns3"].map((k) => PAGES[k]);
  const act1 = activityFor(id);
  const showAccess = hasProbe(id);
  const sw = d.kind === "switch" ? `<p>Layer-2 switch for the ${esc(d.zone)} zone. Attached: ${d.nodes.map(esc).join(", ")}. All traffic leaving the zone goes to FW01.</p>` : `<p>${esc(DEV_BLURB[id] || "")}</p>`;
  const html = `
    <div class="case-head"><div><h2 class="case-ip" tabindex="-1">${esc(id)}</h2><div class="case-meta">${esc(d.role)} · ${esc(d.ip)}${d.zone ? ` · ${esc(d.zone)} zone` : " · every zone"}</div></div>
      <button class="ghost" data-dev-close>Back to case file</button></div>
    ${sw}
    ${showAccess && ROLE === "admin" ? `<div class="act-row"><button class="primary" data-guide ${D.g && D.g.running ? "disabled" : ""}>Guided demo: block China and prove it</button></div>` : ""}
    ${guideHtml()}
    ${showAccess ? `<div class="sect"><h3>Access check: what can this device really reach?</h3>${matrixHtml()}</div><div class="sect"><h3>Country policy and proof</h3>${geoHtml()}</div>` : ""}
    <div class="sect"><h3>What the controller knows</h3><dl class="kv">${act1.map(([k, v]) => `<dt>${esc(k)}</dt><dd>${esc(v)}</dd>`).join("")}</dl></div>
    ${policyList(id)}
    <div class="sect"><h3>Open its own interface</h3>${links.map(pageRow).join("")}
      <p class="hint">Opens in its own tab${DIRECT ? "" : " through your SSH tunnel"}. The dashboard stores no device password and does not proxy the device, so a stolen dashboard token cannot become device access. There is deliberately no shell in the browser: use Diagnostics and the access checks below.</p></div>
    ${diagHtml(id)}
    ${showAccess ? "" : `<div class="sect"><h3>Access check</h3><div class="empty">No probe agent on this device, so nothing can be measured from it and nothing is shown. Live checks run from ${Object.keys((D.targets && D.targets.devices) || {}).map(esc).join(" and ") || "a device with a probe agent"}.</div></div>`}`;
  if (html === D.lastHtml) return;
  D.lastHtml = html;
  const focusId = document.activeElement && document.activeElement.dataset ? Object.keys(document.activeElement.dataset)[0] : null;
  host.innerHTML = html;
  $$("[data-dev-close]", host).forEach((b) => b.addEventListener("click", closeDevice));
  $$("[data-chk]", host).forEach((b) => b.addEventListener("click", () => runCheck(b.dataset.chk === "waf" ? "waf" : "egress", b.dataset.chk)));
  $$("[data-chk-all]", host).forEach((b) => b.addEventListener("click", () => runAll()));
  $$("[data-dcmd]", host).forEach((b) => b.addEventListener("click", () => { D.tsel[id] = { ...(D.tsel[id] || {}), cmd: b.dataset.dcmd }; D.lastHtml = ""; renderCase(); }));
  $$("#dtarget", host).forEach((x) => x.addEventListener("change", () => { D.tsel[id] = { ...(D.tsel[id] || {}), target: x.value }; D.lastHtml = ""; }));
  $$("[data-drun]", host).forEach((b) => b.addEventListener("click", () => { const sl = D.tsel[id] || {}, cmd = sl.cmd || (D.diag.devices[id] || [])[0], t = $("#dtarget") ? $("#dtarget").value : null; runDiag(id, cmd, cmd === "table_readback" ? null : t); }));
  $$("[data-guide]", host).forEach((b) => b.addEventListener("click", guidedDemo));
  $$("[data-geo-block]", host).forEach((b) => b.addEventListener("click", geoBlock));
  $$("[data-revoke]", host).forEach((b) => b.addEventListener("click", async () => { if (await confirmDialog({ title: "Revoke this country policy?", body: "<p>The block is removed from FW01 and the removal is read back.</p>", confirmLabel: "Revoke", danger: true })) { await act(`/api/policies/${b.dataset.revoke}/revoke`, { reason: "operator revoke from the device panel" }, (r) => `Policy ${r.state}`); poll(); loadDevData(); } }));
  if (focusId) { const k = $(`[data-${focusId}]`, host); if (k && k.focus) k.focus(); }
}

// ---- wire the topology: every device and switch is a button
renderPages();
(function wire() {
  const mk = (id, g) => {
    g.setAttribute("role", "button"); g.setAttribute("tabindex", "0"); g.setAttribute("aria-label", `${id}: open device panel`);
    g.addEventListener("click", () => openDevice(id));
    g.addEventListener("keydown", (e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); openDevice(id); } });
  };
  for (const [id, g] of Object.entries(G.nodeEl)) mk(id, g);
  for (const sw of $$("#topo .sw")) {
    const t = sw.nextElementSibling; const id = t && t.textContent;
    if (id && SWITCHES[id]) { sw.style.cursor = "pointer"; sw.setAttribute("role", "button"); sw.setAttribute("tabindex", "0"); sw.setAttribute("aria-label", `${id}: open device panel`); sw.addEventListener("click", () => openDevice(id)); sw.addEventListener("keydown", (e) => { if (e.key === "Enter") openDevice(id); }); }
  }
  setInterval(() => { if (L.dev && L.visible) loadDevData(); }, 6000);
})();

"use strict";
// AFW device panel: click a device on the live topology to see what it is, what the controller
// knows about it, how to reach its own GUI, and to PROVE what it can and cannot reach.
// Everything shown is read from the controller API; the access checks are real TCP connects made
// by the USR01 probe agent to targets named in the controller's allow-list (ADR-036). Nothing is
// simulated here, and a check that could not run says "unavailable", never "blocked".

// How a human reaches each device's own interface. These are the SSH-tunnel ports of the lab's
// documented access setup (docs/DEPLOYMENT.md); the dashboard stores no credential and does not
// proxy them: the device UIs open in their own tab, on the operator's own tunnel.
const ACCESS_LINKS = {
  FW01: [{ label: "OPNsense web GUI", href: "https://localhost:18443/", note: "tunnel 18443 to FW01:443 (log in with your own OPNsense account)" }],
  USR01: [{ label: "Desktop (noVNC)", href: "http://localhost:16901/vnc.html", note: "tunnel 16901, a graphical desktop on the lab host" }],
  DESK01: [{ label: "Desktop (noVNC)", href: "http://localhost:16901/vnc.html", note: "tunnel 16901 (the lab's shared desktop session)" }],
  WAF01: [{ label: "Protected app via USR01", href: "https://localhost:18444/", note: "tunnel 18444: the WAF and app as a user sees them" }],
  APP01: [{ label: "GNS3 web UI (node console)", href: "http://localhost:13080/", note: "tunnel 13080: open the node's console there" }],
  DB01: [{ label: "GNS3 web UI (node console)", href: "http://localhost:13080/", note: "tunnel 13080: open the node's console there" }],
  ATK01: [{ label: "GNS3 web UI (node console)", href: "http://localhost:13080/", note: "tunnel 13080" }],
  CTRL01: [{ label: "This dashboard", href: "/", note: "you are already on the controller" }],
};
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

const D = { res: {}, targets: null, geo: null, busy: false, lastHtml: "", note: "" };

const devInfo = (id) => (NODES[id] ? { ...NODES[id], id, kind: "device" } : SWITCHES[id] ? { ...SWITCHES[id], id, kind: "switch", ip: "layer-2 switch", role: "zone switch" } : null);
const isGeoPolicy = (p) => p.intent && p.intent.kind === "geo_block";
const liveState = (p) => !["expired", "rejected", "rolled_back", "failed"].includes(p.state);

function openDevice(id) {
  L.dev = id; D.lastHtml = ""; D.note = "";
  $$(".node").forEach((g) => g.classList.toggle("picked", g.id === `node-${id}`));
  loadDevData(); renderCase();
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
async function runCheck(kind, name) {
  D.busy = true; D.note = ""; renderCase();
  try {
    const r = kind === "waf" ? await api("/api/access/waf", { method: "POST" }) : await api(`/api/access/egress/${encodeURIComponent(name)}`, { method: "POST" });
    D.res[kind === "waf" ? "waf" : name] = r;
  } catch (e) { D.note = e.message.replace(/^\d+ /, ""); }
  D.busy = false; renderCase();
}
async function runAll() {
  const names = ["waf", ...((D.targets && D.targets.targets) || []).map((t) => t.name)];
  for (const n of names) { await runCheck(n === "waf" ? "waf" : "egress", n); }
}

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
  const kinds = id === "FW01" ? ["source_block", "geo_block"] : id === "WAF01" ? ["waf_deny", "rate_limit", "watch"] : [];
  return L.d.policies.filter((p) => kinds.includes(p.intent.kind)).slice(0, 8);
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
  const admin = ROLE === "admin";
  const rows = [`<tr><td><b>WAF01</b> HTTPS <span class="muted">(the protected app)</span></td><td class="mono">10.77.30.10:443</td><td>intended: allowed</td><td>${resTag(D.res.waf, "connected")}</td><td>${admin ? `<button class="ghost" data-chk="waf" ${D.busy ? "disabled" : ""}>Check</button>` : ""}</td></tr>`];
  for (const x of t.targets) {
    const exp = expectedFor(x);
    rows.push(`<tr><td><b>Internet</b> ${esc(x.name)} <span class="cc">${esc(x.country || "?")}</span></td><td class="mono">${esc(x.address)}:${esc(x.port)}</td><td>${exp === "blocked" ? "blocked (policy enforced, read back)" : exp === "pending" ? "policy changing on FW01…" : "no restriction in force"}</td><td>${resTag(D.res[x.name], exp)}</td><td>${admin ? `<button class="ghost" data-chk="${esc(x.name)}" ${D.busy ? "disabled" : ""}>Check</button>` : ""}</td></tr>`);
  }
  return `<div class="tbl-wrap"><table class="matrix"><thead><tr><th>From USR01 to</th><th>Address</th><th>Policy says</th><th>Real probe</th><th></th></tr></thead><tbody>${rows.join("")}</tbody></table></div>
    ${admin ? `<div class="act-row"><button class="primary" data-chk-all ${D.busy ? "disabled" : ""}>${D.busy ? "Checking…" : "Run all checks"}</button></div>` : `<p class="hint">Running a check needs an admin token.</p>`}
    ${D.note ? `<p class="hint" role="alert">${esc(D.note)}</p>` : ""}
    <p class="hint">Each row is one real TCP connect made from USR01 (${esc(t.source)}) by its probe agent, to a target named in the controller's fixed list. Nothing here is simulated. UNAVAILABLE means the probe could not run: that is never reported as blocked.</p>`;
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

function renderDevice(host) {
  const id = L.dev, d = devInfo(id);
  if (!d) { closeDevice(); return; }
  const links = ACCESS_LINKS[id] || [];
  const pols = policiesTouching(id);
  const act1 = activityFor(id);
  const showAccess = id === "USR01";
  const sw = d.kind === "switch" ? `<p>Layer-2 switch for the ${esc(d.zone)} zone. Attached: ${d.nodes.map(esc).join(", ")}. All traffic leaving the zone goes to FW01.</p>` : `<p>${esc(DEV_BLURB[id] || "")}</p>`;
  const html = `
    <div class="case-head"><div><h2 class="case-ip" tabindex="-1">${esc(id)}</h2><div class="case-meta">${esc(d.role)} · ${esc(d.ip)}${d.zone ? ` · ${esc(d.zone)} zone` : " · every zone"}</div></div>
      <button class="ghost" data-dev-close>Back to case file</button></div>
    ${sw}
    <div class="sect"><h3>What the controller knows</h3><dl class="kv">${act1.map(([k, v]) => `<dt>${esc(k)}</dt><dd>${esc(v)}</dd>`).join("")}</dl></div>
    ${pols.length ? `<div class="sect"><h3>Restrictions held here</h3>${pols.map((p) => `<div class="ev"><b>${esc(p.intent.kind)}</b> ${esc((p.intent.target || {}).source_ip || (p.intent.target || {}).country_code || "")} · ${esc(p.state)} · by ${esc(p.intent.origin)} · ${tShort(p.created_at)}</div>`).join("")}</div>` : ""}
    <div class="sect"><h3>Open its own interface</h3>${links.map((l) => `<div class="lnk-row"><a class="btnlink" href="${esc(l.href)}" target="_blank" rel="noopener noreferrer">${esc(l.label)}</a><span class="muted">${esc(l.note)}</span></div>`).join("") || `<div class="empty">No graphical interface.</div>`}
      <p class="hint">Opens in its own tab through your SSH tunnel. The dashboard stores no device password and does not proxy the device, so a stolen dashboard token cannot become device access. There is deliberately no shell in the browser: see the access checks below.</p></div>
    ${showAccess ? `<div class="sect"><h3>Access check: what can this device really reach?</h3>${matrixHtml()}</div><div class="sect"><h3>Country policy and proof</h3>${geoHtml()}</div>` : `<div class="sect"><h3>Access check</h3><p class="hint">Live probes run from USR01, which hosts the probe agent. Select USR01 to check reachability and country blocks.</p></div>`}`;
  if (html === D.lastHtml) return;
  D.lastHtml = html;
  const focusId = document.activeElement && document.activeElement.dataset ? Object.keys(document.activeElement.dataset)[0] : null;
  host.innerHTML = html;
  $$("[data-dev-close]", host).forEach((b) => b.addEventListener("click", closeDevice));
  $$("[data-chk]", host).forEach((b) => b.addEventListener("click", () => runCheck(b.dataset.chk === "waf" ? "waf" : "egress", b.dataset.chk)));
  $$("[data-chk-all]", host).forEach((b) => b.addEventListener("click", runAll));
  $$("[data-geo-block]", host).forEach((b) => b.addEventListener("click", geoBlock));
  $$("[data-revoke]", host).forEach((b) => b.addEventListener("click", async () => { if (await confirmDialog({ title: "Revoke this country policy?", body: "<p>The block is removed from FW01 and the removal is read back.</p>", confirmLabel: "Revoke", danger: true })) { await act(`/api/policies/${b.dataset.revoke}/revoke`, { reason: "operator revoke from the device panel" }, (r) => `Policy ${r.state}`); poll(); loadDevData(); } }));
  if (focusId) { const k = $(`[data-${focusId}]`, host); if (k && k.focus) k.focus(); }
}

// ---- wire the topology: every device and switch is a button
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

"use strict";
// AFW dashboard — reads only the authenticated controller API. No fixtures.
// Every value rendered is escaped: attacker-controlled strings (paths, signatures)
// reach this page through telemetry.

const $ = (s) => document.querySelector(s);
const esc = (v) => String(v ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
// Trailing zeros are trimmed only after a decimal point ("1.50" -> "1.5"); never from an integer ("100").
const fmt = (n, d = 2) => {
  if (n === null || n === undefined || Number.isNaN(n)) return "–";
  const s = Number(n).toFixed(d);
  return s.includes(".") ? s.replace(/\.?0+$/, "") || "0" : s;
};
// A time alone means "today": anything older carries its date, so old events never look current.
const tShort = (iso) => {
  if (!iso) return "–";
  const d = new Date(iso), now = new Date(), t = d.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" }).replace(/\s/g, "\u00a0");
  if (d.toDateString() === now.toDateString()) return t;
  return `${d.toLocaleDateString([], { day: "numeric", month: "short", ...(d.getFullYear() === now.getFullYear() ? {} : { year: "numeric" }) })}, ${t}`;
};
// {"a": 2, "b": 1} as "a 2, b 1", and an empty object as a word instead of "{}".
const counts = (o) => Object.entries(o || {}).map(([k, v]) => `${k} ${typeof v === "object" ? JSON.stringify(v) : v}`).join(", ") || "none";

let TOKEN = "";
try { TOKEN = localStorage.getItem("afw_token") || ""; } catch (_) { /* storage blocked */ }
let selected = null;
let overview = null;
let allDecisions = false;
const OPEN_STATES = ["pending_approval", "applying", "applied_unverified", "enforced", "expiring", "rollback_pending", "unknown"];

// ------------------------------------------------------------ signing in
// Until somebody is signed in and the controller has answered once, the page shows one panel and nothing
// else: no empty cards, no figures that are not there yet. "" means the pages are showing.
function setGate(state, message = "") {
  const words = {
    signin: ["Sign in", "Watch the firewall and its AI at work."],
    switch: ["Use a different token", `You are signed in as ${ROLE_WORDS[ROLE] || "nobody"}. That stays until the new token is accepted.`],
    connecting: ["Connecting", "Reaching the firewall controller."],
    offline: ["No connection to the firewall", "The controller does not answer. This page keeps trying and opens by itself."],
  }[state];
  document.documentElement.dataset.gate = state;
  if (!words) return;
  const form = state === "signin" || state === "switch";
  $("#gate-title").textContent = words[0]; $("#gate-text").textContent = words[1];
  $("#token-form").hidden = !form; $("#token-cancel").hidden = state !== "switch";
  tokenError(message);
  if (form) { $("#token-input").value = ""; $("#token-input").focus(); }
  document.title = `${words[0]} · AI Adaptive Firewall`;
}
function tokenError(message) {
  $("#token-error").textContent = message;
  $("#token-input").setAttribute("aria-invalid", message ? "true" : "false");
}
const switchToken = () => { $("#account").open = false; setGate("switch"); };
// The new token replaces the old one only once the controller has accepted it.
async function signIn(e) {
  e.preventDefault();
  const token = $("#token-input").value.trim(), button = $("#token-submit");
  if (!token) { tokenError("Paste your token first."); $("#token-input").focus(); return; }
  // A hidden character from a chat or a document cannot even be sent.
  if (!/^[\x21-\x7e]+$/.test(token)) { tokenError("That is not a token: it has a space or a special character in it. Copy it again."); $("#token-input").select(); return; }
  button.disabled = true; tokenError("");
  let problem = "";
  try {
    const r = await fetch("/api/whoami", { headers: { Authorization: `Bearer ${token}` } });
    if (r.status === 401) problem = "That token was not accepted. Check that you copied all of it.";
    else if (r.status === 429) problem = `Too many attempts. Try again in ${parseInt(r.headers.get("Retry-After"), 10) || 30} seconds.`;
    else if (!r.ok) problem = `The controller answered with an error (${r.status}). Try again in a moment.`;
  } catch (_) { problem = "The firewall controller does not answer. Check your connection and try again."; }
  button.disabled = false;
  if (problem) { tokenError(problem); $("#token-input").select(); return; }
  // A fresh start: nothing one role could see stays on the page of the next.
  try { localStorage.setItem("afw_token", token); } catch (_) { TOKEN = token; authBlocked = false; retryAt = 0; setGate("connecting"); loadRole().then(() => { refresh(); slow(true); }); return; }
  location.reload();
}
function signOut() {
  try { localStorage.removeItem("afw_token"); } catch (_) { /* storage blocked: the reload forgets it */ }
  location.reload();
}
$("#token-form").addEventListener("submit", signIn);
$("#token-cancel").addEventListener("click", () => setGate(overview ? "" : "connecting"));
$("#token-btn").addEventListener("click", switchToken);
$("#signout-btn").addEventListener("click", signOut);
document.addEventListener("click", (e) => { const m = $("#account"); if (m.open && (!m.contains(e.target) || e.target.closest("button"))) m.open = false; });
document.addEventListener("keydown", (e) => { const m = $("#account"); if (e.key === "Escape" && m.open) { m.open = false; $("#account-name").focus(); } });

// Stop calling the API while the token is missing or rejected, and honour 429 Retry-After. The
// server locks a client out after 10 failed authentications per minute; a page that keeps polling
// with no or a bad token would trip that on its own and then block the correct token too.
let authBlocked = !TOKEN;
let retryAt = 0;

async function api(path, opts = {}) {
  if (authBlocked) throw new Error("401 You are signed out.");
  if (Date.now() < retryAt) throw new Error("429 Too many requests. The page continues by itself.");
  const r = await fetch(path, { ...opts, headers: { Authorization: `Bearer ${TOKEN}`, "Content-Type": "application/json", ...(opts.headers || {}) } });
  if (r.status === 401) { authBlocked = true; setGate("signin", "Your token is no longer accepted. Sign in with a new one."); }
  if (r.status === 429) retryAt = Date.now() + 1000 * (parseInt(r.headers.get("Retry-After"), 10) || 30);
  if (!r.ok) throw new Error(`${r.status} ${await r.text()}`);
  return r.json();
}
// "409 {"detail":"…"}" as the sentence inside it.
function cleanError(e) {
  const s = String(e.message || e).replace(/^\d+ /, "");
  try { const d = JSON.parse(s).detail; return typeof d === "string" ? d : s; } catch (_) { return /failed to fetch|networkerror|load failed/i.test(s) ? "The firewall controller does not answer." : s; }
}
// One row per key, newest first, with the item that scored highest.
function groupBy(items, key, score) {
  const by = new Map();
  for (const x of items) { const k = key(x), g = by.get(k); if (!g) by.set(k, { key: k, items: [x], top: x }); else { g.items.push(x); if (score(x) > score(g.top)) g.top = x; } }
  return [...by.values()];
}

// ------------------------------------------------------------ status mapping
const BAND = {
  none: ["var(--good)", "none"], low: ["var(--neutral)", "low"], elevated: ["var(--warning)", "elevated"],
  high: ["var(--serious)", "high"], critical: ["var(--critical)", "critical"],
};
const STATE = {
  enforced: "var(--good)", applied_unverified: "var(--warning)", applying: "var(--warning)", unknown: "var(--serious)",
  failed: "var(--critical)", rejected: "var(--critical)", pending_approval: "var(--warning)", validated: "var(--neutral)",
  expired: "var(--neutral)", expiring: "var(--neutral)", rolled_back: "var(--neutral)", rollback_pending: "var(--warning)",
};
// Redraw only what changed, and leave an opened section open.
const DRAWN = new WeakMap();
function setHtml(el, html) {
  if (DRAWN.get(el) === html) return;
  const open = new Set([...el.querySelectorAll("details[open] > summary")].map((s) => s.textContent));
  DRAWN.set(el, html); el.innerHTML = html;
  el.querySelectorAll("details > summary").forEach((s) => { if (open.has(s.textContent)) s.parentElement.open = true; });
}
const badge = (color, label) => `<span class="badge"><i style="background:${color}"></i>${esc(label)}</span>`;

// ------------------------------------------------------------ tooltip
const tip = $("#tooltip");
function showTip(e, html) { tip.innerHTML = html; tip.hidden = false; moveTip(e); }
function moveTip(e) { tip.style.left = `${Math.min(e.clientX + 14, innerWidth - 310)}px`; tip.style.top = `${e.clientY + 14}px`; }
function hideTip() { tip.hidden = true; }

// ------------------------------------------------------------ line chart
function lineChart(el, points, { key, label, yMax, refs = [], unit = "" }) {
  const W = 640, H = 200, L = 40, R = 10, T = 10, B = 24;
  if (!points.length) { el.innerHTML = `<div class="empty">Nothing has been measured yet.</div>`; return; }
  const xs = points.map((p) => new Date(p.t).getTime());
  const x0 = xs[0], x1 = Math.max(xs[xs.length - 1], x0 + 1);
  const ys = points.map((p) => Number(p[key]) || 0);
  const top = yMax ?? Math.max(2, Math.ceil((Math.max(...ys) * 1.15) / 2) * 2); // even, so the middle tick is a whole number
  const X = (t) => L + ((t - x0) / (x1 - x0)) * (W - L - R);
  const Y = (v) => T + (1 - v / top) * (H - T - B);
  const ticks = refs.length ? [0, ...refs.map((r) => r.v), top] : [0, top / 2, top];
  let svg = `<svg viewBox="0 0 ${W} ${H}" role="img" aria-label="${esc(label)}">`;
  for (const v of ticks) svg += `<line x1="${L}" x2="${W - R}" y1="${Y(v)}" y2="${Y(v)}" stroke="var(--grid)" stroke-width="1"/><text x="${L - 6}" y="${Y(v) + 4}" text-anchor="end">${fmt(v, 0)}</text>`;
  for (const r of refs) svg += `<line x1="${L}" x2="${W - R}" y1="${Y(r.v)}" y2="${Y(r.v)}" stroke="var(--muted)" stroke-dasharray="4 4" stroke-width="1"/><text x="${W - R}" y="${Y(r.v) - 4}" text-anchor="end">${esc(r.label)}</text>`;
  svg += `<line x1="${L}" x2="${W - R}" y1="${Y(0)}" y2="${Y(0)}" stroke="var(--axis)"/>`;
  svg += `<text x="${L}" y="${H - 6}">${tShort(points[0].t)}</text><text x="${W - R}" y="${H - 6}" text-anchor="end">${tShort(points[points.length - 1].t)}</text>`;
  const d = points.map((p, i) => `${i ? "L" : "M"}${X(xs[i]).toFixed(1)},${Y(ys[i]).toFixed(1)}`).join("");
  svg += `<path d="${d}" fill="none" stroke="var(--series-1)" stroke-width="2" stroke-linejoin="round"/>`;
  svg += `<line class="xh" x1="0" x2="0" y1="${T}" y2="${H - B}" stroke="var(--axis)" visibility="hidden"/><circle class="xd" r="4" fill="var(--series-1)" stroke="var(--surface-1)" stroke-width="2" visibility="hidden"/>`;
  svg += `<rect x="${L}" y="${T}" width="${W - L - R}" height="${H - T - B}" fill="transparent"/></svg>`;
  el.innerHTML = svg;
  const s = el.querySelector("svg"), xh = s.querySelector(".xh"), xd = s.querySelector(".xd");
  s.addEventListener("mousemove", (e) => {
    const box = s.getBoundingClientRect();
    const t = x0 + ((((e.clientX - box.left) / box.width) * W - L) / (W - L - R)) * (x1 - x0);
    let i = 0; for (let k = 1; k < xs.length; k++) if (Math.abs(xs[k] - t) < Math.abs(xs[i] - t)) i = k;
    xh.setAttribute("x1", X(xs[i])); xh.setAttribute("x2", X(xs[i])); xh.setAttribute("visibility", "visible");
    xd.setAttribute("cx", X(xs[i])); xd.setAttribute("cy", Y(ys[i])); xd.setAttribute("visibility", "visible");
    showTip(e, `<b>${tShort(points[i].t)}</b><br>${esc(label)}: ${fmt(ys[i], 1)}${unit}<br>Active addresses: ${esc(points[i].sources)}`);
  });
  s.addEventListener("mouseleave", () => { xh.setAttribute("visibility", "hidden"); xd.setAttribute("visibility", "hidden"); hideTip(); });
}

// ------------------------------------------------------------ baseline vs current
async function renderBaseline() {
  const box = $("#detail"), el = $("#baseline");
  box.hidden = !selected;
  if (!selected) return;
  const ip = selected;
  let data;
  try { data = await api(`/api/sources/${ip}`); } catch (e) { el.innerHTML = `<div class="empty">${esc(cleanError(e))}</div>`; return; }
  if (ip !== selected) return; // another address was chosen meanwhile
  $("#detail-title").textContent = `${ip} compared with normal users`;
  const last = data.series[data.series.length - 1], feats = Object.keys(data.baseline);
  if (!last || !feats.length) { el.innerHTML = `<div class="empty">There is nothing recent to compare for this address.</div>`; return; }
  const rowH = 28, L = 190, W = 760, R = 90;
  let svg = `<svg viewBox="0 0 ${W} ${feats.length * rowH + 10}" role="img" aria-label="${esc(ip)} compared with normal users">`;
  const rows = [];
  feats.forEach((f, i) => {
    const b = data.baseline[f], v = Number(last[f]), [label, show] = FEATURE_WORDS[f] || [plain(f), (x) => fmt(x, 2)];
    const tr = (x) => (b.log_scale ? Math.log1p(Math.max(0, x)) : x);
    const lo = Math.min(tr(b.q01), tr(v)), hi = Math.max(tr(b.q99) * 1.25, tr(v) * 1.05, lo + 1e-6);
    const X = (x) => L + ((tr(x) - lo) / (hi - lo)) * (W - L - R), y = 8 + i * rowH, out = v > b.q99 || v < b.q01;
    svg += `<text x="${L - 10}" y="${y + 13}" text-anchor="end" style="fill:var(--text-secondary)">${esc(sentence(label))}</text>
      <rect x="${X(b.q05)}" y="${y + 4}" width="${Math.max(2, X(b.q99) - X(b.q05))}" height="10" rx="2" fill="var(--band)"/>
      <line x1="${X(b.median)}" x2="${X(b.median)}" y1="${y + 1}" y2="${y + 17}" stroke="var(--text-secondary)" stroke-width="2"/>
      <circle cx="${X(v)}" cy="${y + 9}" r="5" fill="${out ? "var(--critical)" : "var(--series-1)"}" stroke="var(--surface-1)" stroke-width="2"/>
      <text x="${W - R + 10}" y="${y + 13}" style="fill:${out ? "var(--critical)" : "var(--text-primary)"}">${esc(show(v))}</text>
      <rect class="hit" data-i="${i}" x="0" y="${y}" width="${W}" height="${rowH}" fill="transparent"/>`;
    rows.push(`<b>${esc(sentence(label))}</b><br>This address: ${esc(show(v))}<br>Typical: ${esc(show(b.median))}, normal range ${esc(show(b.q05))} to ${esc(show(b.q99))}${out ? "<br><b>Outside the normal range</b>" : ""}`);
  });
  el.innerHTML = svg + "</svg>";
  el.querySelectorAll(".hit").forEach((r) => { r.addEventListener("mousemove", (e) => showTip(e, rows[Number(r.dataset.i)])); r.addEventListener("mouseleave", hideTip); });
}

// ------------------------------------------------------------ renderers
function renderTiles(o) {
  const n = o.live_sources.length, hot = o.live_sources.filter((s) => s.risk >= 45).length, held = o.active_policies.filter((p) => p.intent.kind !== "watch").length;
  const tiles = [
    ["Mode", MODE_WORDS[o.mode] ? MODE_WORDS[o.mode][0] : o.mode, MODE_WORDS[o.mode] ? MODE_WORDS[o.mode][1] : ""],
    ["Active addresses", n, !n ? "nobody is using the website now" : hot ? `${hot} suspicious` : "none suspicious"],
    ["Restricted now", held, held ? "slowed down or blocked" : "nobody is slowed down or blocked"],
    ["Waiting for you", o.pending_approval, o.pending_approval ? "decisions to approve under Protection" : "no decision to approve"],
  ];
  setHtml($("#tiles"), tiles.map(([l, v, t]) => `<div class="tile"><div class="label">${esc(l)}</div><div class="value">${esc(v)}</div><div class="note">${esc(t)}</div></div>`).join(""));
  setHtml($("#chips"), `<span class="chip${o.mode === "monitor" ? "" : " warn"}">${esc(MODE_WORDS[o.mode] ? MODE_WORDS[o.mode][0] : o.mode)} mode</span>${o.telemetry_degraded ? `<span class="chip warn">Sensors need attention</span>` : ""}`);
}

function renderSources(o) {
  const tb = $("#sources tbody");
  if (!o.live_sources.length) { setHtml(tb, `<tr><td colspan="4" class="empty">Nobody has used the website in the last two minutes.</td></tr>`); $("#detail").hidden = true; return; }
  setHtml(tb, o.live_sources.map((s) => {
    const [c, l] = BAND[s.band] || BAND.none;
    return `<tr data-ip="${esc(s.source_ip)}" class="pick${s.source_ip === selected ? " sel" : ""}"><td><button type="button" class="link mono" aria-expanded="${s.source_ip === selected}">${esc(s.source_ip)}</button>${isProtected(s.source_ip) ? ` <span class="muted">lab equipment</span>` : ""}</td><td>${badge(c, `${fmt(s.risk, 0)} ${l}`)}</td><td>${esc(sentence(categoryWords(s.categories)) || "Nothing unusual")}</td><td class="num">${esc(s.requests)}</td></tr>`;
  }).join(""));
  tb.onclick = (e) => { const tr = e.target.closest("tr[data-ip]"); if (!tr) return; selected = tr.dataset.ip === selected ? null : tr.dataset.ip; renderSources(overview); renderBaseline(); };
}

async function renderPolicies() {
  let ps;
  try { ps = await api("/api/policies?limit=60"); } catch (_) { return; }
  const tb = $("#policies tbody");
  if (!ps.length) { setHtml(tb, `<tr><td colspan="8" class="empty">No decision has been made yet.</td></tr>`); return; }
  // Anything still open comes first: it is what a person may have to act on.
  const open = ps.filter((p) => OPEN_STATES.includes(p.state)), rest = ps.filter((p) => !OPEN_STATES.includes(p.state));
  const list = [...open, ...rest].slice(0, Math.max(open.length, allDecisions ? 60 : 10));
  setHtml(tb, list.map((p) => {
    const facts = verificationFacts(p.verification, p.intent.kind), bad = facts.some((f) => /\bNOT\b/.test(f));
    const check = !facts.length ? "–" : bad ? badge("var(--critical)", "No") : (p.verification || {}).readback === true ? badge("var(--good)", "Yes") : badge("var(--warning)", "Partly");
    const temp = (p.intent.reason_codes || []).includes("interim_until_approved") ? `<br><span class="muted">until you decide on the longer block</span>` : "";
    const can = canOperate(), id = esc(p.policy_id);
    return `<tr><td>${tShort(p.updated_at)}</td><td>${esc(kindWord(p.intent.kind))}${temp}</td><td>${targetCell(p.intent.target)}</td><td>${badge(STATE[p.state] || "var(--neutral)", sentence(stateWord(p.state)))}</td><td>${esc(originWord(p.intent.origin))}</td><td title="${esc(facts.join(", "))}">${check}</td><td>${p.expires_at ? tShort(p.expires_at) : "–"}</td>
      <td class="acts">${can && p.state === "pending_approval" ? `<button type="button" class="primary" data-act="approve" data-id="${id}">Approve</button> <button type="button" data-act="reject" data-id="${id}">Reject</button> ` : ""}${can && ["enforced", "applied_unverified", "applying"].includes(p.state) ? `<button type="button" data-act="revoke" data-id="${id}">End now</button> ` : ""}<button type="button" data-explain="${id}">Why?</button></td></tr>`;
  }).join(""));
  setHtml($("#policies-more"), rest.length + open.length > 10 ? `<button type="button" class="ghost" data-all>${allDecisions ? "Show fewer" : `Show the last ${ps.length}`}</button>` : "");
  $("#policies-more").onclick = (e) => { if (e.target.closest("[data-all]")) { allDecisions = !allDecisions; renderPolicies(); } };
  tb.onclick = (e) => { const x = e.target.closest("[data-explain]"), a = e.target.closest("[data-act]"); if (x) explain(x.dataset.explain); else if (a) policyAction(a.dataset.id, a.dataset.act); };
}

function explainHtml(x) {
  const r = x.response, en = x.enforcement, w = x.what_happened, lg = x.legitimate_traffic || {}, min = r.duration_s ? `${fmt(r.duration_s / 60, 1)} min` : "no fixed time";
  const facts = verificationFacts(en.verification, r.kind), users = lg.other_sources_requests_2min;
  const why = (x.why_suspicious || []).map((e) => `<li>${esc(CATEGORY_TITLES[e.category] || sentence(plain(e.category)))} <span class="muted">+${fmt(e.points, 0)} points</span></li>`).join("");
  const diffs = (x.contributing_features || []).flatMap((d) => d.contributions || []).map((c) => { const [l, f] = FEATURE_WORDS[c.feature] || [plain(c.feature), (v) => fmt(v, 2)]; return `<tr><td>${esc(sentence(l))}</td><td><b>${esc(f(c.value))}</b></td><td>${esc(f(c.baseline_median))}</td></tr>`; }).join("");
  const notes = (r.validation_notes || []).map((n) => `<p class="hint">${esc(noteWord(n))}</p>`).join("");
  return `<h3>What was decided</h3><p>${esc(kindWord(r.kind))} on <b class="mono">${esc(targetWord(r.target))}</b> for ${esc(min)}, ${esc(decidedBy(r.origin))} in ${esc(r.mode_at_creation)} mode${r.approved_by ? `, approved by ${esc(r.approved_by)}` : ""}. ${en.state === "expired" ? "It has ended." : `State: ${esc(stateWord(en.state))}.`}</p>${notes}
    <h3>Why</h3>${w ? `<p>The risk score was <b>${fmt(w.risk_score, 0)} of 100</b>.</p>` : `<p>It was requested directly, so there is no AI assessment behind it.</p>`}${why ? `<ul class="why">${why}</ul>` : ""}
    ${diffs ? `<table class="drivers"><thead><tr><th>Biggest differences</th><th>This address</th><th>Normal</th></tr></thead><tbody>${diffs}</tbody></table>` : ""}
    <h3>Was it checked?</h3>${facts.length ? `<ul class="why">${facts.map((f) => `<li>${esc(sentence(f))}</li>`).join("")}</ul>` : `<p>It was never applied, so there was nothing to check.</p>`}
    ${users ? `<p>Other addresses in the two minutes around it: ${esc(users)} requests, ${share(lg.other_sources_success_ratio)} succeeded.</p>` : ""}
    <details class="more"><summary>Full record</summary><pre class="mcp-code">${esc(JSON.stringify(x, null, 2))}</pre></details>`;
}
async function explain(id) {
  let x;
  try { x = await api(`/api/policies/${id}/explain`); } catch (e) { toast(cleanError(e), true); return; }
  openDialog("Why this decision?", explainHtml(x), "wide");
}

function renderTelemetry(o) {
  const t = o.telemetry, sensors = Object.entries(t.sensors || {});
  const rows = sensors.map(([role, s]) => `<tr><td>${esc(SENSOR_WORDS[role] || plain(role))}</td><td>${badge(s.stale ? "var(--critical)" : s.heartbeat_age_s === null ? "var(--warning)" : "var(--good)", s.stale ? "Silent" : s.heartbeat_age_s === null ? "Waiting for its first report" : "Reporting")}</td><td class="num">${s.heartbeat_age_s === null ? "–" : `${fmt(s.heartbeat_age_s, 0)} s ago`}</td></tr>`).join("");
  const last = Object.entries(t.age_s || {}).filter(([k]) => !k.startsWith("heartbeat:")).map(([k, v]) => `<dt>Last ${esc(plain(k))} event</dt><dd>${fmt(v, 0)} s ago${EVENT_DRIVEN.includes(k) ? " (only sent when something happens)" : ""}</dd>`).join("");
  const sums = Object.entries(t.counts || {}).sort().map(([k, v]) => `<dt>${esc(plain(k))}</dt><dd>${esc(v)}</dd>`).join(""), r = o.resources || {};
  setHtml($("#telemetry"), `${rows ? `<table><thead><tr><th>Sensor</th><th>State</th><th class="num">Last report</th></tr></thead><tbody>${rows}</tbody></table>` : `<div class="empty">No sensor has reported yet.</div>`}
    <details class="more"><summary>Technical details</summary><dl class="kv">${last}<dt>Controller memory</dt><dd>${fmt(r.controller_rss_mb, 0)} MB used, ${esc(r.system_mem_available_mb)} MB free</dd><dt>Time per check</dt><dd>${fmt(r.tick_ms_p50, 1)} ms</dd></dl><h3>Messages since the controller started</h3><dl class="kv">${sums}</dl></details>`);
}

const kvList = (o) => `<dl class="kv">${Object.entries(o).map(([k, v]) => `<dt>${esc(k)}</dt><dd class="mono">${esc(typeof v === "object" && v !== null ? JSON.stringify(v) : v ?? "–")}</dd>`).join("")}</dl>`;
const checks = (cs) => cs.map((c) => `<span class="check">${c.passed ? "pass" : "FAIL"} ${esc(c.name)}${c.value !== null && c.value !== undefined ? ` = ${fmt(c.value, 4)}` : ""}${c.limit !== null && c.limit !== undefined ? ` (limit ${fmt(c.limit, 4)})` : ""}${c.detail ? ` — ${esc(c.detail)}` : ""}</span>`).join("<br>");

async function renderSessions() {
  let d;
  try { d = await api("/api/sessions?limit=20"); } catch (e) { loadFailed("#sessions", e); return; }
  const state = {
    observing: badge("var(--good)", "Observing only: nobody is restricted for it"),
    acting: badge("var(--warning)", "Acting: it may slow an address down, never block it"),
    off: badge("var(--muted)", "Off: no model is installed"),
  }[d.state] || badge("var(--critical)", `Switched off by an error: ${d.state}`);
  const rows = d.sightings.map((s) => `<tr><td class="mono">${esc(s.source_ip)}</td><td>${tShort(s.last_seen)}</td><td class="num">${fmt(s.score, 1)}</td>
    <td>${esc(sentence(s.drivers.map((k) => SESSION_WORDS[k] || k).join(", ")))}${s.repeats_other_evidence ? ` <span class="muted">(already counted as refused requests or failed logins)</span>` : ""}</td></tr>`).join("");
  setHtml($("#sessions"), `<p>${state}</p>${rows
    ? `<div class="table-wrap short"><table><thead><tr><th>Address</th><th>Last seen</th><th class="num">Highest score</th><th>Most unusual</th></tr></thead><tbody>${rows}</tbody></table></div>${d.threshold ? `<p class="sub after">Listed from a score of ${fmt(d.threshold, 1)}, since the controller started.</p>` : ""}`
    : `<div class="empty">No visit has looked unlike a user's since the controller started.</div>`}`);
}

async function renderIdsOnly() {
  let as;
  try { as = await api("/api/assessments?limit=400"); } catch (_) { return; }
  const ids = groupBy(as.filter((a) => a.view === "ids_only"), (a) => a.source_ip, (a) => a.score);
  setHtml($("#ids-only"), ids.length ? `<table><thead><tr><th>Address</th><th>Last seen</th><th class="num">Alerts</th><th>Highest risk</th></tr></thead><tbody>${ids.slice(0, 8).map((g) => { const [c, l] = BAND[g.top.band] || BAND.none; return `<tr><td class="mono">${esc(g.key)}</td><td>${tShort(g.items[0].assessed_at)}</td><td class="num">${g.items.length}</td><td>${badge(c, `${fmt(g.top.score, 0)} ${l}`)}</td></tr>`; }).join("")}</tbody></table>` : `<div class="empty">No network alert in the recent history.</div>`);
}

function renderGeo(o) {
  const g = o.geoip;
  if (!g) return;
  const e = g.enforcement || {}, list = (d) => (d && d.countries.length ? `${d.countries.join(", ")} (${d.networks} networks)` : "None");
  const row = (k, v) => `<dt>${esc(k)}</dt><dd>${esc(v)}</dd>`;
  setHtml($("#geo"), `${e.enabled ? `<dl class="kv">${row("Blocked from coming in", list(e.inbound))}${row("Blocked from being reached", list(e.outbound))}</dl>` : `<div class="empty">Not available: country rules are only simulated on this installation.</div>`}
    ${!g.loaded ? `<div class="empty">The country list is not loaded: ${esc(g.reason || "unknown reason")}.</div>` : g.stale ? `<p>${badge("var(--critical)", "The country list is out of date. Install a newer release.")}</p>` : ""}
    ${g.loaded ? `<details class="more"><summary>Technical details</summary><dl class="kv">${row("Country list", `${g.release}, ${g.age_days} days old, ${g.ranges} ranges`)}${row("Checksum", g.sha256)}${row("License", g.license)}${e.enabled ? row("Firewall tables", [e.inbound, e.outbound].filter(Boolean).map((d) => d.alias).join(", ")) : ""}</dl><p class="sub after">An outgoing block is proven with a real connection that fails. An incoming block is only read back from the firewall, because no real foreign traffic reaches this lab.</p></details>` : ""}`);
}

async function renderAudit() {
  let a;
  try { a = await api("/api/audit?limit=40"); } catch (_) { return; }
  setHtml($("#audit tbody"), a.map((r) => `<tr title="${esc(r.action)} ${esc(r.subject)}"><td>${tShort(r.at)}</td><td>${esc(ACTOR_WORDS[r.actor] || plain(r.actor))}</td><td>${esc(auditWords(r))}</td></tr>`).join("") || `<tr><td colspan="3" class="empty">Nothing has been recorded yet.</td></tr>`);
}

async function renderNetwork() {
  let n;
  try { n = await api("/api/network?limit=200"); } catch (_) { return; }
  const d = n.detector || {}, w = n.windows || {}, ev = n.events || {};
  const groups = groupBy((n.recent || []).filter((v) => v.unfamiliar || v.strong), (v) => v.source_ip, (v) => v.score);
  const rows = groups.slice(0, 8).map((g) => `<tr><td class="mono">${esc(g.key)}</td><td>${tShort(g.items[0].window_end)}</td><td class="num">${g.items.length}</td><td>${badge(g.items.some((v) => v.strong) ? "var(--serious)" : "var(--warning)", g.items.some((v) => v.strong) ? "Very unusual" : "Unfamiliar")}</td><td>${esc(sentence((g.top.reasons || []).slice(0, 2).map(networkReason).join("; "))) || "–"}</td></tr>`).join("");
  setHtml($("#network"), `${rows ? `<div class="table-wrap"><table><thead><tr><th>Address</th><th>Last seen</th><th class="num">Times noticed</th><th>How unusual</th><th>Strongest reason</th></tr></thead><tbody>${rows}</tbody></table></div>` : `<div class="empty">Nothing unfamiliar in the recent history.</div>`}
    ${d.calibration_error ? `<p>${badge("var(--critical)", `This check has a problem: ${d.calibration_error}`)}</p>` : ""}
    <details class="more"><summary>Technical details</summary><dl class="kv">
      <dt>Used for decisions</dt><dd>No (${esc(n.mode || "–")})</dd>
      <dt>Learned normal from</dt><dd>${d.calibrated_on ? `${esc(d.calibrated_on)} checks of ordinary traffic` : "fixed limits only"}</dd>
      <dt>Tested on</dt><dd>6 recorded scan and SSH-guessing runs, replayed offline: the attacker was flagged in all 6</dd>
      <dt>Since the controller started</dt><dd>${esc(ev.net_unfamiliar || 0)} unfamiliar, ${esc(ev.net_strong || 0)} very unusual</dd>
      <dt>Checks too late or dropped</dt><dd>${esc(w.too_late ?? 0)} / ${esc(w.dropped ?? 0)}</dd></dl></details>`);
  const blocks = groupBy(n.protected_blocked || [], (b) => `${b.src_ip} ${b.dst_ip} ${b.dst_port} ${b.proto}`, () => 0);
  setHtml($("#netblocks"), blocks.length
    ? `<div class="table-wrap"><table><thead><tr><th>From</th><th>Tried to reach</th><th class="num">Attempts</th><th>What it is</th></tr></thead><tbody>${blocks.slice(0, 12).map(({ top: b, items }) => `<tr><td class="mono">${esc(b.src_ip)}</td><td class="mono">${esc(b.dst_ip)}:${esc(b.dst_port ?? "")} ${esc(b.proto)}</td><td class="num">${items.length}</td><td>${esc(sentence(b.source_reason))}</td></tr>`).join("")}</tbody></table></div>`
    : `<p>${badge("var(--good)", "None seen, as it should be")}</p>`);
}

async function renderAuthCtl() {
  let h;
  try { h = await api("/api/health"); } catch (_) { return; }
  const be = (n) => (h.backends || []).find((b) => b.backend === n) || {}, waf = be("waf");
  const words = { login_throttle: "logins slowed down", login_deny: "logins refused" };
  const text = (v) => { const s = typeof v === "object" ? JSON.stringify(v) : String(v); return words[s] || plain(s); };
  const logins = Object.entries(waf.login_controls || {});
  setHtml($("#authctl"), `${logins.length
    ? `<table><thead><tr><th>Address</th><th>State</th></tr></thead><tbody>${logins.map(([k, v]) => `<tr><td class="mono">${esc(k)}</td><td>${badge("var(--warning)", sentence(text(v)))}</td></tr>`).join("")}</tbody></table>`
    : `<p>${badge("var(--good)", waf.reachable === false ? "Unknown: the web firewall does not answer" : "Nobody's logins are limited now")}</p>`}
    <p class="sub after">When three or more accounts share one address, for example an office, the AI cannot block it alone. A person must approve.</p>`);
}

async function refresh() {
  if (document.hidden || authBlocked) return;
  try {
    overview = await api("/api/overview");
  } catch (e) {
    if (authBlocked || document.documentElement.dataset.gate === "switch") return;
    if (!overview) { setGate("offline"); return; } // nothing to show yet
    const limited = /^429/.test(e.message);
    drawStatus({ level: "bad", title: limited ? "Paused for a moment" : "No connection to the firewall", sub: limited ? "Too many requests were sent from this address. The page continues by itself." : "The figures below are the last ones received. The page keeps trying.", problems: [] });
    return;
  }
  if (["connecting", "offline"].includes(document.documentElement.dataset.gate)) { setGate(""); statusReady = false; if (ROLE === "none") loadRole().then(() => slow(true)); }
  renderTiles(overview);
  lineChart($("#risk-chart"), overview.timeline, { key: "max_risk", label: "Highest risk", yMax: 100, refs: [{ v: 45, label: "slowed down" }, { v: 65, label: "blocked" }] });
  lineChart($("#req-chart"), overview.timeline, { key: "requests", label: "Requests" });
  renderControls();
  renderSources(overview);
  renderTelemetry(overview);
  renderGeo(overview);
  renderNetSummary();
  if (!statusReady || ++statusTick % 3 === 0) { statusReady = true; renderStatus(); }
}

// The devices' own state (/api/health) and the latest decisions.
async function renderFirewall() {
  let h, pol = [];
  try { h = await api("/api/health"); } catch (_) { return; }
  try { pol = await api("/api/policies?limit=5"); } catch (_) { /* optional */ }
  const be = (n) => (h.backends || []).find((b) => b.backend === n) || {}, fw = be("opnsense"), waf = be("waf");
  const n = (x) => (x ? (Array.isArray(x) ? x.length : Object.keys(x).length) : 0);
  const geo = [...new Set([...(fw.geo_inbound || []), ...(fw.geo_outbound || [])])];
  const does = (...parts) => parts.filter(Boolean).join(", ") || "Not restricting anyone";
  const row = (name, what, b, doing) => `<tr><td><b>${esc(name)}</b><br><span class="muted">${esc(what)}</span></td><td>${badge(b.reachable ? "var(--good)" : "var(--critical)", b.reachable ? "Working" : "Not answering")}</td><td>${esc(b.reachable ? sentence(doing) : b.error || "unknown")}</td></tr>`;
  setHtml($("#fw-live"), `<table><thead><tr><th>Device</th><th>State</th><th>Right now</th></tr></thead><tbody>
    ${row("Firewall", "FW01, controls every path in the network", fw, does(n(fw.blocked_sources) && `blocking ${n(fw.blocked_sources)} address${n(fw.blocked_sources) > 1 ? "es" : ""}`, geo.length && `blocking ${geo.join(", ")}`))}
    ${row("Web firewall", "WAF01, checks every website request", waf, does(n(waf.waf_denied_sources) && `blocking ${n(waf.waf_denied_sources)}`, n(waf.rate_limited) && `slowing down ${n(waf.rate_limited)}`, n(waf.login_controls) && `limiting logins for ${n(waf.login_controls)}`))}
  </tbody></table>`);
  const rows = (Array.isArray(pol) ? pol : []).map((p) => `<tr><td>${tShort(p.updated_at)}</td><td>${esc(kindWord(p.intent.kind))}</td><td>${targetCell(p.intent.target)}</td><td>${badge(STATE[p.state] || "var(--neutral)", sentence(stateWord(p.state)))}</td></tr>`).join("");
  setHtml($("#latest"), rows ? `<div class="table-wrap"><table><thead><tr><th>Time</th><th>Action</th><th>Applies to</th><th>State</th></tr></thead><tbody>${rows}</tbody></table></div>` : `<div class="empty">No decision has been made yet.</div>`);
}

const NAV = [["Watch", [["live", "Live view"], ["overview", "Overview"], ["threats", "Threats"]]], ["Control", [["firewall", "Protection"], ["demo", "Test attacks"]]], ["Look deeper", [["network", "Network"], ["learning", "AI learning"], ["system", "System"]]]];
const TABS = NAV.flatMap(([, tabs]) => tabs);
// Plain stroke icons (no emoji, no icon font, nothing fetched): 20x20 viewBox.
const ICONS = {
  live: '<circle cx="10" cy="10" r="2.2"/><path d="M5.2 5.2a6.8 6.8 0 0 0 0 9.6M14.8 5.2a6.8 6.8 0 0 1 0 9.6"/>',
  overview: '<rect x="3" y="3" width="6" height="6" rx="1"/><rect x="11" y="3" width="6" height="6" rx="1"/><rect x="3" y="11" width="6" height="6" rx="1"/><rect x="11" y="11" width="6" height="6" rx="1"/>',
  threats: '<path d="M10 2.5 17 5v5c0 4-3 6.6-7 7.5C6 16.600 3 14 3 10V5z"/><path d="M10 7v4M10 13.200v.1"/>',
  network: '<circle cx="10" cy="4.500" r="2"/><circle cx="4.500" cy="15" r="2"/><circle cx="15.500" cy="15" r="2"/><path d="M10 6.500v3.500M10 10l-4.500 3.200M10 10l4.500 3.200"/>',
  firewall: '<rect x="3" y="4" width="14" height="12" rx="1.500"/><path d="M3 8.500h14M3 12.200h14M8 4v4.500M12.500 8.500v3.700M8 12.200V16"/>',
  learning: '<path d="M3 15.500 7.500 10l3 3L17 5"/><path d="M13 5h4v4"/>',
  system: '<path d="M2.500 10h3.200l2-5 3 10 2-5h4.800"/>',
  demo: '<path d="M6 3.500 16 10 6 16.500z"/>',
};
function showTab(name) {
  if (!TABS.some(([k]) => k === name)) name = "live";
  document.querySelectorAll(".tab").forEach((t) => { t.hidden = t.dataset.tab !== name; });
  document.querySelectorAll("#nav a").forEach((l) => { const on = l.dataset.tab === name; l.classList.toggle("on", on); if (on) { l.setAttribute("aria-current", "page"); if (innerWidth <= 900) l.scrollIntoView({ block: "nearest", inline: "center" }); } else l.removeAttribute("aria-current"); });
  document.dispatchEvent(new CustomEvent("afw:tab", { detail: name }));
  try { localStorage.setItem("afw_tab", name); } catch (_) { /* ignore */ }
  if (location.hash !== "#" + name) history.replaceState(null, "", "#" + name);
}
function buildNav() {
  $("#nav").innerHTML = NAV.map(([h, tabs]) => `<div class="nav-h">${h}</div>` + tabs.map(([k, l]) => `<a href="#${k}" data-tab="${k}"><svg viewBox="0 0 20 20" aria-hidden="true">${ICONS[k] || ""}</svg><span>${esc(l)}</span></a>`).join("")).join("");
  $("#nav").addEventListener("click", (e) => { const a = e.target.closest("a[data-tab]"); if (a) { e.preventDefault(); showTab(a.dataset.tab); } });
  let t = location.hash.slice(1);
  if (!t) { try { t = localStorage.getItem("afw_tab") || ""; } catch (_) { /* ignore */ } }
  showTab(t || "live");
}
buildNav();
window.addEventListener("hashchange", () => showTab(location.hash.slice(1)));

// ------------------------------------------------------------ toast + confirm dialog
function toast(msg, bad) {
  const t = document.createElement("div");
  t.className = "toast" + (bad ? " bad" : "");
  t.textContent = msg;
  document.body.appendChild(t);
  setTimeout(() => t.remove(), bad ? 7000 : 3500);
}
function confirmDialog({ title, body, confirmLabel, danger }) {
  return new Promise((resolve) => {
    const ov = document.createElement("div");
    ov.className = "overlay";
    ov.innerHTML = `<div class="dialog" role="dialog" aria-modal="true" aria-label="${esc(title)}"><h2>${esc(title)}</h2><div class="dlg-body">${body}</div>
      <div class="dlg-actions"><button type="button" data-no>Cancel</button><button type="button" data-yes class="${danger ? "danger" : "primary"}">${esc(confirmLabel || "Confirm")}</button></div></div>`;
    const done = (v) => { ov.remove(); document.removeEventListener("keydown", onKey); resolve(v); };
    const onKey = (e) => { if (e.key === "Escape") done(false); };
    ov.addEventListener("click", (e) => { if (e.target === ov) done(false); });
    ov.querySelector("[data-no]").addEventListener("click", () => done(false));
    ov.querySelector("[data-yes]").addEventListener("click", () => done(true));
    document.addEventListener("keydown", onKey);
    document.body.appendChild(ov);
    ov.querySelector("[data-no]").focus();
  });
}

// A dialog that only shows something. Returns the function that closes it.
function openDialog(title, body, cls = "") {
  const ov = document.createElement("div"), from = document.activeElement;
  ov.className = "overlay";
  ov.innerHTML = `<div class="dialog ${cls}" role="dialog" aria-modal="true" aria-label="${esc(title)}"><h2>${esc(title)}</h2><div class="dlg-body">${body}</div><div class="dlg-actions"><button type="button" data-no>Close</button></div></div>`;
  const close = () => { ov.remove(); document.removeEventListener("keydown", onKey); if (from && from.isConnected) from.focus(); };
  const onKey = (e) => { if (e.key === "Escape") close(); };
  ov.addEventListener("click", (e) => { if (e.target === ov) close(); });
  ov.querySelector("[data-no]").addEventListener("click", close);
  document.addEventListener("keydown", onKey); document.body.appendChild(ov); ov.querySelector("[data-no]").focus({ preventScroll: true });
  return close;
}

// ------------------------------------------------------------ connect an AI agent (MCP)
// Builds a copy-paste MCP client config. It never embeds a token value: the
// generated command points at a token *file path* on the lab host, which the
// MCP server (started over ssh) reads there -- no secret ever appears on this page.
// Whatever client connects still goes through the same role-checked, validated,
// audited API as this dashboard; nothing here is a separate or wider channel.
const MCP_ROLE_FILES = {
  operator: { file: "mcp.token", note: "It can slow down, block, approve, reject and end restrictions. It cannot change the mode." },
  admin: { file: "admin.token", note: "It can also change the mode. In Auto mode the current model finds many new users unusual, so never leave it in Auto unattended." },
};
function mcpSnippet(role, target) {
  const home = "/home/" + (target.split("@")[0] || "gns3");
  const tokenFile = `${home}/.config/afw/api/${MCP_ROLE_FILES[role].file}`;
  const remote = `cd ~/uot/ai-adaptive-firewall && AFW_API_URL=https://10.77.50.10:8080 AFW_API_CA=${home}/.config/afw/pki/lab-ca.pem AFW_MCP_TOKEN_FILE=${tokenFile} uv run afw-mcp`;
  const cli = `claude mcp add afw -- ssh ${target} ${JSON.stringify(remote)}`;
  const json = JSON.stringify({ mcpServers: { afw: { command: "ssh", args: [target, remote] } } }, null, 2);
  return { cli, json };
}
function openMcpConnect() {
  const ov = document.createElement("div");
  ov.className = "overlay";
  ov.innerHTML = `<div class="dialog wide" role="dialog" aria-modal="true" aria-label="Connect an AI assistant">
    <h2>Connect an AI assistant</h2>
    <div class="dlg-body">
      <p>An assistant such as Claude can watch and control this firewall in plain language, through MCP. Everything it does passes the same safety check and is written to the same log as your own actions.</p>
      <div class="stack">
        <label>What may it do?<select id="mcp-role"><option value="operator">Restrict addresses (recommended)</option><option value="admin">Restrict addresses and change the mode</option></select></label>
        <label>Lab server<input id="mcp-ssh" type="text" value="gns3@100.103.204.8" spellcheck="false"></label>
      </div>
      <p class="hint" id="mcp-warn"></p>
      <h3>For Claude Code</h3>
      <p class="hint">Run this once in a terminal.</p>
      <pre class="mcp-code" id="mcp-cli"></pre>
      <button type="button" data-copy="mcp-cli">Copy command</button>
      <details class="more"><summary>For Claude Desktop and other assistants</summary>
        <p class="hint">Add this to the assistant's MCP settings file.</p>
        <pre class="mcp-code" id="mcp-json"></pre>
        <button type="button" data-copy="mcp-json">Copy settings</button></details>
      <p class="hint">No token is shown here. The command only names the file on the lab server that holds it.</p>
    </div>
    <div class="dlg-actions"><button type="button" data-no>Close</button></div>
  </div>`;
  const rebuild = () => {
    const role = ov.querySelector("#mcp-role").value;
    const target = ov.querySelector("#mcp-ssh").value.trim() || "gns3@100.103.204.8";
    const { cli, json } = mcpSnippet(role, target);
    ov.querySelector("#mcp-cli").textContent = cli;
    ov.querySelector("#mcp-json").textContent = json;
    ov.querySelector("#mcp-warn").textContent = role === "admin" ? MCP_ROLE_FILES.admin.note : MCP_ROLE_FILES.operator.note;
    ov.querySelector("#mcp-warn").classList.toggle("warn-text", role === "admin");
  };
  ov.querySelector("#mcp-role").addEventListener("change", rebuild);
  ov.querySelector("#mcp-ssh").addEventListener("input", rebuild);
  ov.querySelectorAll("[data-copy]").forEach((b) => b.addEventListener("click", async () => {
    try { await navigator.clipboard.writeText(ov.querySelector("#" + b.dataset.copy).textContent); toast("Copied"); }
    catch (_) { toast("Could not copy. Select the text and copy it yourself.", true); }
  }));
  const close = () => { ov.remove(); document.removeEventListener("keydown", onKey); };
  const onKey = (e) => { if (e.key === "Escape") close(); };
  ov.addEventListener("click", (e) => { if (e.target === ov) close(); });
  ov.querySelector("[data-no]").addEventListener("click", close);
  document.addEventListener("keydown", onKey);
  document.body.appendChild(ov);
  rebuild();
}
$("#mcp-btn").addEventListener("click", openMcpConnect);

// ------------------------------------------------------------ role and controls
let ROLE = "none";
let statusReady = false, statusTick = 0;
async function loadRole() {
  try { ROLE = (await api("/api/whoami")).role; } catch (_) { ROLE = "none"; }
  $("#account-name").textContent = ROLE_WORDS[ROLE] || "Account";
  $("#account-note").textContent = { viewer: "You can look at everything, but not change it.", operator: "You can restrict addresses and approve decisions.", admin: "You can change everything, including the mode, and launch test attacks." }[ROLE] || "";
}
const canOperate = () => ROLE === "operator" || ROLE === "admin";

async function act(path, body, okMsg) {
  try {
    const r = await api(path, { method: "POST", body: JSON.stringify(body || {}) });
    toast(okMsg(r));
    refresh(); slow();
    return r;
  } catch (e) { toast(cleanError(e), true); return null; }
}

async function renderControls() {
  const el = $("#controls");
  if (!el) return;
  const mode = overview ? overview.mode : "", admin = ROLE === "admin";
  // Redrawing would empty the form somebody is filling in, so it happens only when something changed.
  const key = `${ROLE}|${mode}`;
  if (el.dataset.k === key) return;
  el.dataset.k = key;
  const cards = Object.entries(MODE_WORDS).map(([m, [name, says]]) => `<button type="button" class="choice${m === mode ? " on" : ""}" data-mode="${m}" aria-pressed="${m === mode}" ${admin ? "" : "disabled"}><b>${name}</b><span>${says}</span></button>`).join("");
  el.innerHTML = `<div class="grid2">
    <article class="card"><h2>How much may the AI do?</h2><div class="choices">${cards}</div>${admin ? "" : `<p class="hint">Only an administrator can change this. <button type="button" class="link" data-switch>Use an admin token</button></p>`}</article>
    <article class="card"><h2>Restrict an address yourself</h2>${canOperate() ? `<form id="block-form" class="stack">
        <label>Address<input id="blk-ip" placeholder="10.77.20.15" inputmode="decimal" required pattern="^\\d{1,3}(\\.\\d{1,3}){3}$" title="An address such as 10.77.20.15"></label>
        <label>What to do<select id="blk-kind"><option value="rate_limit:moderate">Slow it down</option><option value="rate_limit:strict">Slow it down a lot</option><option value="waf_deny">Block it from the website</option><option value="source_block">Block it from the whole network</option></select></label>
        <label>For how long<select id="blk-min"><option value="120">2 minutes</option><option value="300">5 minutes</option><option value="900">15 minutes</option><option value="3600">1 hour</option></select></label>
        <label>Reason (optional)<input id="blk-why" maxlength="120"></label>
        <button type="submit" class="primary">Check it first</button>
      </form><p class="hint">You see the result of the safety check before anything is applied. It works in every mode and ends by itself. The lab's own machines are always refused.</p>` : `<p>You are signed in to look only. Changing something needs an operator or admin token.</p><button type="button" data-switch>Use a different token</button>`}</article>
  </div>`;
  el.querySelectorAll("[data-mode]").forEach((b) => b.addEventListener("click", () => changeMode(b.dataset.mode)));
  el.querySelectorAll("[data-switch]").forEach((b) => b.addEventListener("click", switchToken));
  if ($("#block-form")) $("#block-form").addEventListener("submit", blockFlow);
}

async function changeMode(m) {
  if (!overview || m === overview.mode) return;
  const warn = m === "auto"
    ? `<p><b>The AI will slow down and block addresses without asking you.</b> Each restriction is checked, limited in time and can be ended by you.</p><p>${esc(AUTO_WARNING)}</p>`
    : m === "assisted" ? `<p>Every restriction will wait for your approval before it is applied.</p>` : `<p>The AI will only record what it would have done. Restrictions you apply yourself still work.</p>`;
  if (!(await confirmDialog({ title: `Switch to ${MODE_WORDS[m][0]} mode?`, body: warn, confirmLabel: `Switch to ${MODE_WORDS[m][0]}`, danger: m === "auto" }))) return;
  await act("/api/mode", { mode: m }, () => `${MODE_WORDS[m][0]} mode is on`);
}

async function blockFlow(e) {
  e.preventDefault();
  const ip = $("#blk-ip").value.trim(), dur = Number($("#blk-min").value), why = $("#blk-why").value.trim() || "operator block from dashboard";
  const [kind, prof] = $("#blk-kind").value.split(":"), what = $("#blk-kind").selectedOptions[0].textContent, time = $("#blk-min").selectedOptions[0].textContent;
  const body = { kind, target: { type: "source", source_ip: ip }, duration_s: dur, reason: why, ...(prof ? { rate_profile: prof } : {}) };
  let sim;
  try { sim = await api("/api/policies/simulate", { method: "POST", body: JSON.stringify(body) }); } catch (er) { toast(cleanError(er), true); return; }
  if (!sim.valid) { toast("The safety check refused it: " + sim.errors.join("; "), true); return; }
  const ok = await confirmDialog({
    title: `${what}?`,
    body: `<p><b class="mono">${esc(ip)}</b> for ${esc(time)}. The safety check passed. It is applied as soon as you confirm, also in Monitor mode.</p>${(sim.notes || []).map((n) => `<p class="hint">${esc(noteWord(n))}</p>`).join("")}`,
    confirmLabel: "Apply now", danger: true,
  });
  if (ok) await act("/api/policies", body, (r) => `${kindWord(kind)}: ${stateWord(r.state)}`);
}

async function policyAction(id, verb) {
  const [title, text, label] = { approve: ["Apply this restriction?", "It is applied on the device, checked, and ends by itself.", "Approve"], reject: ["Reject this restriction?", "It will not be applied.", "Reject"], revoke: ["End this restriction now?", "It is removed from the device, and the removal is checked.", "End now"] }[verb];
  if (!(await confirmDialog({ title, body: `<p>${text}</p>`, confirmLabel: label }))) return;
  await act(`/api/policies/${id}/${verb}`, verb === "approve" ? {} : { reason: `${verb} from dashboard` }, (r) => `Decision: ${stateWord(r.state)}`);
}

// Protected addresses (lab infrastructure, probes) are tagged, and never counted as a threat.
let PROTECTED = [];
const ip4 = (s) => s.split(".").reduce((n, p) => n * 256 + Number(p), 0);
const isProtected = (ip) => PROTECTED.some(([base, bits]) => { const m = bits === 0 ? 0 : (0xffffffff << (32 - bits)) >>> 0; return ((ip4(ip) & m) >>> 0) === ((base & m) >>> 0); });
async function loadProtected() {
  try { PROTECTED = (await api("/api/config")).safety.protected.map((p) => { const [n, b] = p.network.split("/"); return [ip4(n), Number(b ?? 32)]; }); } catch (_) { /* keep */ }
}

// ------------------------------------------------------------ status banner
// Amber means "a person should look". A single weak signal is not that: ordinary users raise some every
// hour (up to 23 unusual windows in two minutes, more than some attackers), and a banner that is always
// amber is not read. It turns amber when the AI wanted to act, when the WAF, login or intrusion evidence
// put a source on the watch list, or when the session detector, which flagged 0 of 100 users, saw somebody.
function computeStatus(o, h, dets, pols = [], sessions = null) {
  const bad = [], warn = [], good = [];
  const be = (n) => (h.backends || []).find((b) => b.backend === n) || {};
  if (!be("opnsense").reachable) bad.push("The firewall (FW01) does not answer"); else good.push("firewall working");
  if (!be("waf").reachable) bad.push("The web firewall (WAF01) does not answer"); else good.push("web firewall working");
  if (h.model_error) bad.push("The AI model has a problem: " + h.model_error);
  if (h.session_detector && !["off", "observing", "acting"].includes(h.session_detector)) bad.push("The visit check has a problem: " + h.session_detector);
  const stale = Object.entries((o.telemetry || {}).sensors || {}).filter(([, v]) => v.stale).map(([k]) => k);
  if (stale.length) bad.push(`No report from: ${stale.map((k) => SENSOR_WORDS[k] || k).join(", ")}`); else {
    const waiting = Object.entries((o.telemetry || {}).sensors || {}).filter(([, v]) => v.heartbeat_age_s === null).map(([k]) => k);
    if (waiting.length) warn.push(`Waiting for the first report from: ${waiting.map((k) => SENSOR_WORDS[k] || k).join(", ")}`); else good.push("all sensors reporting");
  }
  if (o.telemetry_degraded && !stale.length) warn.push("Some sensor data is missing, so the AI does not act on its own");
  const hot = (o.live_sources || []).filter((s) => s.risk >= 45);
  hot.forEach((s) => warn.push(`${s.source_ip || s.source} looks suspicious (risk ${fmt(s.risk, 0)} of 100)`));
  const recent = (dets || []).filter((d) => !isProtected(d.source_ip)).filter((d) => Date.now() - new Date(d.window_end).getTime() < 15 * 60 * 1000);
  const lately = (iso) => Date.now() - new Date(iso).getTime() < 15 * 60 * 1000, addresses = (k) => `${k} address${k > 1 ? "es" : ""}`;
  const judged = sessions && ["observing", "acting"].includes(sessions.state);
  const strange = judged ? sessions.sightings.filter((s) => lately(s.last_seen) && !isProtected(s.source_ip)) : [];
  if (strange.length) warn.push(`${addresses(strange.length)} behaved unlike any user: ${strange.slice(0, 3).map((s) => s.source_ip).join(", ")}`);
  const watchedFor = new Set((pols || []).filter((p) => p.intent.kind === "watch" && lately(p.created_at) && !(p.intent.reason_codes || []).includes("anomaly_only_observe")).map((p) => p.intent.target.source_ip));
  if (watchedFor.size) warn.push(`${addresses(watchedFor.size)} watched after an alert: ${[...watchedFor].slice(0, 3).join(", ")}`);
  // Without a working session detector nothing else tells a scraper from a user, so every unusual window counts.
  if (recent.length) (judged ? good : warn).push(`${recent.length} unusual check${recent.length > 1 ? "s" : ""} in the last 15 minutes, listed under Threats`);
  const acted = new Set((pols || []).filter((p) => p.intent.origin === "ai" && p.intent.kind !== "watch" && lately(p.created_at)).map((p) => p.intent.target.source_ip || p.intent.kind));
  if (acted.size) warn.push(`The AI decided to restrict ${addresses(acted.size)} in the last 15 minutes`);
  if (o.pending_approval) warn.push(`${o.pending_approval} decision${o.pending_approval > 1 ? "s" : ""} waiting for your approval`);
  const held = o.active_policies.filter((p) => p.intent.kind !== "watch").length, watched = o.active_policies.length - held;
  if (held) good.push(`${held} active restriction${held > 1 ? "s" : ""}`);
  if (watched) good.push(`${addresses(watched)} on the watch list`);
  good.push(o.mode === "monitor" ? "monitor mode: the AI only records" : `${o.mode} mode`);
  const level = bad.length ? "bad" : hot.length ? "alert" : warn.length ? "warn" : "ok";
  const title = { bad: "The system needs attention", alert: "Possible attack", warn: "Worth a look", ok: "All clear" }[level];
  const sub = { bad: "Something is not working, so an attack could be missed.", alert: "An address is behaving like an attacker. Open Threats.", warn: "No attack is going on, but something happened recently.", ok: "Everything is working and nobody needs your attention." }[level];
  return { level, title, sub, problems: [...bad, ...warn], items: [...bad, ...warn].concat(level === "ok" || !bad.length ? good : []) };
}
function drawStatus(s) {
  const el = $("#status");
  el.className = "status " + s.level;
  el.querySelector(".status-title").textContent = s.title;
  el.querySelector(".status-sub").textContent = s.sub;
  setHtml($("#status-reasons"), s.problems.map((i) => `<li>${esc(i)}</li>`).join(""));
  document.title = (s.level === "ok" ? "" : "(!) ") + "AI Adaptive Firewall";
}
async function renderStatus() {
  if (!overview) return;
  if (!PROTECTED.length) await loadProtected();
  let h = {}, dets = [];
  try { h = await api("/api/health"); } catch (_) { /* keep empty */ }
  try { dets = await api("/api/detections?limit=30&anomalous=true"); } catch (_) { /* optional */ }
  let pols = [];
  try { pols = await api("/api/policies?limit=60"); } catch (_) { /* optional */ }
  let sessions = null;
  try { sessions = await api("/api/sessions?limit=20"); } catch (_) { /* treated as not working */ }
  drawStatus(computeStatus(overview, h, dets, pols, sessions));
}

// ------------------------------------------------------------ threats + network + config
async function renderDetections() {
  if (!PROTECTED.length) await loadProtected();
  let ds;
  try { ds = await api("/api/detections?limit=200&anomalous=true"); } catch (_) { return; }
  const groups = groupBy(ds, (d) => d.source_ip, (d) => d.score / (d.threshold || 1));
  setHtml($("#detections tbody"), groups.slice(0, 12).map((g) => {
    const what = [...(g.top.contributions || [])].sort((a, b) => b.score_delta - a.score_delta).slice(0, 3).map((c) => (FEATURE_WORDS[c.feature] || [plain(c.feature)])[0]).join(", ");
    return `<tr><td class="mono">${esc(g.key)}${isProtected(g.key) ? ` <span class="muted">lab equipment</span>` : ""}</td><td>${tShort(g.items[0].window_end)}</td><td class="num">${g.items.length}</td><td class="num">${fmt(g.top.score, 1)}</td><td>${esc(sentence(what)) || "–"}</td></tr>`;
  }).join("") || `<tr><td colspan="5" class="empty">Nobody has behaved unusually. The checks are running.</td></tr>`);
  const line = ds.length && Math.min(...ds.map((d) => d.threshold));
  $("#detections-note").textContent = ds.length ? `Counted over the last ${ds.length} unusual checks. Each address is checked every 5 seconds, and a score counts as unusual from ${fmt(line, 1)}.` : "";
}
function renderNetSummary() {
  const c = ((overview || {}).telemetry || {}).counts || {};
  const box = (k, v, n) => `<div class="tile"><div class="label">${esc(k)}</div><div class="value">${esc(Number(v ?? 0).toLocaleString("en-US"))}</div><div class="note">${esc(n)}</div></div>`;
  setHtml($("#netsummary"), `<div class="tiles">
    ${box("Connections", c.net_flow, "since the controller started")}
    ${box("Name lookups", c.net_dns, "website names asked for (DNS)")}
    ${box("Encrypted connections", c.net_tls, "contents stay private (TLS)")}
    ${box("Dropped by the firewall", (c.pf_block_client || 0) + (c.pf_block_protected || 0), "attempts that are not allowed")}
  </div>`);
}
async function renderConfig() {
  let x;
  try { x = await api("/api/config"); } catch (_) { return; }
  const row = (k, v) => `<dt>${esc(k)}</dt><dd>${esc(v)}</dd>`, r = x.risk, s = x.safety, mins = (v) => (v % 60 ? `${v} seconds` : `${v / 60} minute${v === 60 ? "" : "s"}`);
  $("#risk-note").textContent = `The most suspicious address at each moment, from 0 to 100. From ${r.rate_limit} it may be slowed down, from ${r.block} it may be blocked.`;
  setHtml($("#config"), `<div class="grid2"><dl class="kv">
      ${row("Watched from", `risk ${r.watch} of 100`)}${row("May be slowed down from", `risk ${r.rate_limit}`)}${row("May be blocked from", `risk ${r.block}, with two independent kinds of evidence`)}
      ${row("Longest block by the AI", mins(s.max_auto_duration_s))}${row("Actions per minute by the AI", `at most ${s.max_auto_actions_per_minute}`)}${row("Restrictions at the same time", `at most ${s.max_active_policies}`)}</dl>
    <div><h3>Never blocked</h3><dl class="kv">${s.protected.map((p) => `<dt class="mono">${esc(p.network)}</dt><dd>${esc(sentence(p.reason))}</dd>`).join("")}</dl></div></div>
    <details class="more"><summary>Technical details</summary><dl class="kv">${row("Longer block when it comes back, from", `risk ${r.escalate}`)}${row("First block lasts", mins(r.base_block_s))}${row("Shortest restriction", mins(s.min_duration_s))}${row("Longest restriction by a person", mins(s.max_duration_s))}${row("Earlier behaviour is half forgotten after", mins(r.history_half_life_s))}${row("The AI may apply alone", s.auto_kinds.map(kindWord).join(", "))}${row("Each check looks at", `the last ${x.window.length_s} seconds, every ${x.window.hop_s} seconds, from ${x.window.min_requests} requests`)}${x.services.map((v) => row("Protected website", `${v.address}:${v.port}`)).join("")}${row("Set in", "config/lab.yaml")}</dl></details>`);
}


// ------------------------------------------------------------ demo attack (ADR-046)
// Admin-only. The dashboard only ever starts/polls/aborts; the host-side forced-command
// script (scripts/demo_control.sh) is the one place the actual attack tooling runs.
// One entry per scenario; the Live tab's launcher and the Demo panel both read it. "expect" says what
// a live run really showed (docs/engineering/DEMO_ATTACKS.md), so change it only with a new measurement.
const DEMO_GROUPS = [["inject", "Break into the website"], ["login", "Guess passwords"], ["unknown", "Behave oddly"], ["recon", "Look for a way in"]];
const DEMO_SCENARIOS = {
  "web-sqli-probe": { group: "inject", name: "SQL injection", does: "Tries to read the database through the car search.", expect: "The web firewall and the AI both notice." },
  "web-xss-probe": { group: "inject", name: "Cross-site scripting", does: "Hides a script in the search box.", expect: "The web firewall and the AI both notice." },
  "web-path-traversal": { group: "inject", name: "Server file theft", does: "Asks the server for its private files.", expect: "The web firewall and the AI both notice." },
  "web-command-injection": { group: "inject", name: "Command injection", does: "Tries to run commands on the server.", expect: "The web firewall and the AI both notice." },
  "web-bruteforce-login": { group: "login", name: "Password guessing", does: "One address, three accounts, many passwords.", expect: "Only its logins are slowed down." },
  "web-credential-spraying": { group: "login", name: "Password spraying", does: "Two common passwords on twelve accounts.", expect: "Many accounts failing from one address stands out." },
  "web-distributed-guessing": { group: "login", name: "Distributed guessing", does: "One account, eight addresses, four tries each.", expect: "No address looks bad alone. Together they do." },
  "net-portscan": { group: "recon", name: "Port scan", does: "Looks for open services on the network.", expect: "The firewall drops it and the sensor reports it." },
  "net-ssh-guessing": { group: "recon", name: "SSH guessing", does: "Tries passwords for remote access.", expect: "The firewall drops it before it reaches a server." },
  "web-content-discovery": { group: "recon", name: "Hidden-page search", does: "Guesses the names of hidden pages.", expect: "Many unknown pages stand out." },
  "web-catalog-scraping": { group: "unknown", name: "Catalogue scraping", does: "Copies every car using only valid requests.", expect: "Noticed as unusual and watched, not blocked." },
};
const demoName = (id) => (DEMO_SCENARIOS[id] || { name: id }).name;
function demoCards(ids, attr, disabled) {
  const known = DEMO_GROUPS.map(([g, title]) => [title, ids.filter((s) => (DEMO_SCENARIOS[s] || {}).group === g)]);
  const other = ids.filter((s) => !DEMO_SCENARIOS[s]);
  return `<div class="atk-groups">${[...known, ["Other", other]].filter(([, list]) => list.length).map(([title, list]) => `<section class="atk-group n${Math.min(list.length, 4)}"><h3>${esc(title)}</h3><div class="atk-cards">${list.map((s) => {
    const d = DEMO_SCENARIOS[s] || { name: s, does: "", expect: "" };
    return `<button type="button" class="atk-card" ${attr}="${esc(s)}" ${disabled ? "disabled" : ""}><b>${esc(d.name)}</b><span>${esc(d.does)}</span><span class="exp">${esc(d.expect)}</span></button>`;
  }).join("")}</div></section>`).join("")}</div>`;
}
const DEMO_LABEL = { idle: "Idle", starting: "Starting", running: "Running", capturing: "Saving the recording", done: "Finished", aborted: "Stopped early", error: "Failed" };
const DEMO_LIVE = new Set(["starting", "running", "capturing"]);
let DEMO_CFG = null;
async function renderDemo() {
  const el = $("#demo");
  if (!el) return;
  const say = (html) => setHtml(el, `<div class="empty">${html}</div>`);
  if (ROLE !== "admin") { say(`Launching an attack needs an admin token. <button type="button" data-switch>Use a different token</button>`); el.onclick = (e) => { if (e.target.closest("[data-switch]")) switchToken(); }; return; }
  let st;
  try { if (!DEMO_CFG) DEMO_CFG = await api("/api/demo/config"); if (DEMO_CFG.enabled) st = await api("/api/demo/status"); } catch (e) { say(esc(cleanError(e))); return; }
  if (!DEMO_CFG.enabled) { say("Test attacks are switched off in this lab's configuration."); return; }
  const live = DEMO_LIVE.has(st.state), run = `${esc(DEMO_LABEL[st.state] || st.state)}${st.scenario ? `: ${esc(demoName(st.scenario))}` : ""}${st.error ? `. ${esc(st.error)}` : ""}`;
  setHtml(el, `${st.state === "idle" ? "" : `<p class="runline">${live ? badge("var(--warning)", "Running now") : `<span class="muted">Last run</span>`} <b>${run}</b>${live ? ` <button type="button" class="danger" data-stop>Stop the attack</button>` : ""}</p>`}${demoCards(DEMO_CFG.scenarios || [], "data-demo-start", live)}`);
  el.onclick = (e) => { const b = e.target.closest("[data-demo-start]"); if (b && !b.disabled) demoStart(b.dataset.demoStart); else if (e.target.closest("[data-stop]")) demoAbort(); };
}
async function demoStart(scenario) {
  const label = demoName(scenario);
  if (!(await confirmDialog({
    title: `Launch ${label}?`,
    body: `<p>Real attack traffic goes from the lab's attacker machine to the lab's own website, while normal users keep browsing. Nothing leaves the lab. You can stop it at any time.</p>`,
    confirmLabel: "Launch", danger: true,
  }))) return;
  if (await act(`/api/demo/start/${encodeURIComponent(scenario)}`, {}, () => `${label} is starting`)) showTab("live");
  renderDemo();
}
async function demoAbort() {
  if (!(await confirmDialog({ title: "Stop the attack?", body: "<p>The attack tool is stopped and the attacker machine is restarted.</p>", confirmLabel: "Stop it", danger: true }))) return;
  await act("/api/demo/abort", {}, () => "The attack is being stopped");
  renderDemo();
}

// The Live tab polls for itself (live.js). The other tabs' renderers only fill hidden panels there,
// so while Live is showing, or the browser tab is hidden, run only what the status banner needs.
const liveShowing = () => { const t = document.querySelector('.tab[data-tab="live"]'); return !!t && !t.hidden; };
async function slow(force) {
  if (document.hidden) return;
  if (liveShowing() && !force) { renderStatus(); return; }
  renderStatus(); renderDetections(); renderConfig(); renderControls(); renderFirewall(); renderPolicies(); renderLearning(); renderResults(); renderSessions(); renderIdsOnly(); renderNetwork(); renderAuthCtl(); renderExperiments(); renderAudit(); renderDemo(); if (selected) renderBaseline(); }

setGate(TOKEN ? "connecting" : "signin");
loadRole().then(() => { refresh(); slow(); });
setInterval(refresh, 2000);
setInterval(slow, 6000);
// switching away from Live fills the other panels at once instead of waiting for the next tick
document.addEventListener("afw:tab", (e) => { if (e.detail !== "live") { refresh(); slow(true); } });
document.addEventListener("visibilitychange", () => { if (!document.hidden) { refresh(); slow(); } });

"use strict";
// Operating-mode control for the live demo. It only calls the existing POST /api/mode, which
// still goes through the controller's rules; nothing here widens what "auto" may do. The default
// stays monitor, and the page asks you to go back to monitor when a demo run ends.

const MODES = [
  ["monitor", "Monitor", "The AI watches and records. It changes nothing on its own. Restrictions you apply yourself are still enforced and verified."],
  ["assisted", "Assisted", "The AI proposes restrictions and waits. Nothing is applied until an admin approves it."],
  ["auto", "Auto", "The AI applies bounded, reversible, expiring actions itself and verifies them on the device."],
];
const MS = { promptedRun: null, watchedRun: null, busy: false };
const curMode = () => (L.d.health && L.d.health.mode) || (L.d.overview && L.d.overview.mode) || null;

function autoBounds() {
  const s = (L.d.cfg && L.d.cfg.safety) || {};
  const kinds = (s.auto_kinds || []).filter((k) => k !== "watch").map((k) => k.replaceAll("_", " "));
  return `Only ${kinds.join(", ") || "the validator's automatic kinds"}; each lasts at most ${s.max_auto_duration_s ?? 300} s and expires on its own; at most ${s.max_auto_actions_per_minute ?? 10} per minute; suspended while telemetry is degraded; protected networks are never touched.`;
}
async function setMode(m) {
  if (MS.busy) return;
  const cur = curMode();
  if (m === cur) return;
  if (m === "auto") {
    const ok = await confirmDialog({ title: "Let the AI act on its own?", body: `<p>In <b>auto</b> mode the AI applies bounded, reversible, expiring actions itself and verifies them on the device.</p><p class="hint">${esc(autoBounds())}</p><p>You can revoke any action, and the page will ask you to return to monitor when the demo ends.</p>`, confirmLabel: "Switch to auto", danger: true });
    if (!ok) return;
  }
  MS.busy = true; renderModeBar();
  try {
    await api("/api/mode", { method: "POST", body: JSON.stringify({ mode: m }) });
    toast(`Mode is now ${m}`);
    L.d.health = await api("/api/health");
    L.d.overview = await api("/api/overview");
  } catch (e) { toast(e.message.replace(/^\d+ /, "").replace(/^\{"detail":"?/, "").replace(/"?\}$/, ""), true); }
  MS.busy = false; renderModeBar();
}
function renderModeBar() {
  const host = $("#modebar");
  if (!host) return;
  const mode = curMode();
  if (!mode) { host.innerHTML = ""; return; }
  const admin = ROLE === "admin";
  const def = MODES.find((x) => x[0] === mode) || [mode, mode, ""];
  const away = mode !== "monitor";
  const html = `<div class="mode-now ${away ? "away" : ""}"><span class="mode-label">Operating mode</span><b class="mode-name">${esc(def[1])}</b><span class="mode-says">${esc(def[2])}</span></div>
    <div class="seg" role="group" aria-label="Operating mode">${MODES.map(([k, l]) => `<button type="button" class="${k === mode ? "on" : ""}" aria-pressed="${k === mode}" data-mode="${k}" ${admin && !MS.busy ? "" : "disabled"}>${esc(l)}</button>`).join("")}</div>
    ${admin ? "" : `<span class="hint">Changing the mode needs an admin token.</span>`}
    ${mode === "auto" ? `<div class="mode-bounds">${esc(autoBounds())}</div>` : ""}
    ${away && admin ? `<button type="button" class="ghost back" data-mode="monitor" ${MS.busy ? "disabled" : ""}>Back to monitor</button>` : ""}`;
  if (host.dataset.k === html) return;
  host.dataset.k = html; host.innerHTML = html;
  $$("[data-mode]", host).forEach((b) => b.addEventListener("click", () => setMode(b.dataset.mode)));
}
// When a demo run ends while the AI is not in monitor, ask once per run whether to go back.
async function modeWatch() {
  const d = L.d.demo, mode = curMode();
  if (!d || ROLE !== "admin" || !mode || mode === "monitor" || document.querySelector(".overlay")) return;
  // Only a run this page saw start counts; an old finished run must not trigger the prompt.
  if (DEMO_LIVE.has(d.state) && d.run_id) MS.watchedRun = d.run_id;
  const finished = !DEMO_LIVE.has(d.state) && d.state !== "idle";
  if (finished && d.run_id && MS.watchedRun === d.run_id && MS.promptedRun !== d.run_id) {
    MS.promptedRun = d.run_id;
    const ok = await confirmDialog({ title: "The demo run has ended. Switch back to monitor?", body: `<p>The controller is still in <b>${esc(mode)}</b> mode. Monitor is the safe default: the AI records its decisions and changes nothing on its own.</p>`, confirmLabel: "Back to monitor", danger: false });
    if (ok) await setMode("monitor");
  }
}
// Re-render from the data the Live tab already polls (health, overview, config, demo status): no extra requests.
setInterval(() => { if (L.visible) { renderModeBar(); modeWatch(); } }, 1500);

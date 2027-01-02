"use strict";
// Operating-mode control for the live demo. It only calls the existing POST /api/mode, which
// still goes through the controller's rules; nothing here widens what "auto" may do. The default
// stays monitor, and the page asks you to go back to monitor when a demo run ends.

const MODES = Object.entries(MODE_WORDS).map(([k, [name, says]]) => [k, name, says]);
const MS = { promptedRun: null, watchedRun: null, busy: false };
const curMode = () => (L.d.health && L.d.health.mode) || (L.d.overview && L.d.overview.mode) || null;

function autoBounds() {
  const s = (L.d.cfg && L.d.cfg.safety) || {};
  const kinds = (s.auto_kinds || []).filter((k) => k !== "watch").map((k) => kindWord(k).toLowerCase());
  return `It may only ${kinds.join(", ") || "do what the safety check allows"}. A block ends by itself after at most ${Math.round((s.max_auto_duration_s ?? 300) / 60)} minutes, with at most ${s.max_auto_actions_per_minute ?? 10} actions a minute. It stops acting if a sensor goes silent, and the lab's own machines are never touched.`;
}
async function setMode(m) {
  if (MS.busy) return;
  const cur = curMode();
  if (m === cur) return;
  if (m === "auto") {
    const ok = await confirmDialog({ title: "Let the AI act on its own?", body: `<p>In <b>Auto</b> mode the AI slows down or blocks attackers without asking, and checks the result on the device.</p><p>${esc(autoBounds())}</p><p>${esc(AUTO_WARNING)}</p><p>You can end any restriction yourself. After a test attack the page asks whether to go back to Monitor.</p>`, confirmLabel: "Switch to Auto", danger: true });
    if (!ok) return;
  }
  MS.busy = true; renderModeBar();
  try {
    await api("/api/mode", { method: "POST", body: JSON.stringify({ mode: m }) });
    toast(`Mode is now ${m}`);
    L.d.health = await api("/api/health");
    L.d.overview = await api("/api/overview");
  } catch (e) { toast(cleanError(e), true); }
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
  const html = `<div class="seg" role="group" aria-label="Operating mode">${MODES.map(([k, l]) => `<button type="button" class="${k === mode ? "on" : ""}" aria-pressed="${k === mode}" data-mode="${k}" ${admin && !MS.busy ? "" : "disabled"}>${esc(l)}</button>`).join("")}</div>
    <div class="mode-now ${away ? "away" : ""}"><b class="mode-name">${esc(def[1])} mode</b> <span class="mode-says">${esc(def[2])}</span></div>
    ${admin ? "" : `<span class="hint">Only an administrator can change it.</span>`}
    ${away && admin ? `<button type="button" class="ghost back" data-mode="monitor" ${MS.busy ? "disabled" : ""}>Back to Monitor</button>` : ""}`;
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
    const ok = await confirmDialog({ title: "The attack is over. Switch back to Monitor?", body: `<p>The AI is still in <b>${esc((MODE_WORDS[mode] || [mode])[0])}</b> mode. Monitor is the safe default: it only records and changes nothing on its own.</p>`, confirmLabel: "Back to Monitor", danger: false });
    if (ok) await setMode("monitor");
  }
}
// Re-render from the data the Live tab already polls (health, overview, config, demo status): no extra requests.
setInterval(() => { if (L.visible) { renderModeBar(); modeWatch(); } }, 1500);

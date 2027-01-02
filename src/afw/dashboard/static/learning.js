"use strict";
// The AI learning tab: which model decides, what learns beside it, and why nothing has replaced it.
// Everything here is read from the controller or from static/results.json, which is generated from
// committed evidence (scripts/build_dashboard_results.py); no figure is written in this file.
const mark = (ok, yes = "Pass", no = "Fail") => `<span class="mark ${ok ? "ok" : "no"}">${ok ? yes : no}</span>`;
const big = (n) => Number(n ?? 0).toLocaleString("en-US");
const tile = (k, v, n) => `<div class="kpi"><span class="k">${esc(k)}</span><span class="v">${esc(v)}</span><span class="n">${esc(n)}</span></div>`;
const share = (x, d = 1) => (x === null || x === undefined ? "–" : `${fmt(100 * x, d)}%`);
const failedChecks = (e) => (e ? e.checks.filter((c) => !c.passed) : []);
const loadFailed = (id, e) => setHtml($(id), `<div class="empty">Could not be loaded: ${esc(e.message)}</div>`);

async function renderLearning() {
  const ids = ["#decides", "#models", "#adaptation", "#shadow", "#challenger"];
  const [o, models, profiles, adapt, shadow, gate] = await Promise.all(
    ["/api/overview", "/api/models", "/api/profiles", "/api/adaptation", "/api/learning/shadow?limit=200", "/api/learning/challenger"]
      .map((p) => api(p).catch((e) => e)));
  const show = (id, needs, draw) => { const bad = needs.find((x) => x instanceof Error); if (bad) loadFailed(id, bad); else setHtml($(id), draw()); };
  show(ids[0], [o, models, shadow, gate], () => decidesHtml(o, models, shadow, gate));
  show(ids[1], [models, profiles], () => modelsHtml(models, profiles));
  show(ids[2], [adapt], () => adaptationHtml(adapt));
  show(ids[3], [shadow], () => shadowHtml(shadow));
  show(ids[4], [gate], () => gateHtml(gate));
}

// A model that passed waits for an administrator only until somebody has promoted it.
const waiting = (e, gate) => e.passed && !gate.history.some((h) => h.model_id === e.candidate_model_id && e.candidate_model_id);
function decidesHtml(o, models, shadow, gate) {
  const active = models.filter((m) => m.status === "active"), m = o.strategy === "static" ? null : active.find((x) => x.detector === (o.strategy === "ml" ? "isolation_forest" : "robust_stats"));
  const st = shadow.status, last = gate.evaluations[0], failed = failedChecks(last);
  const promoted = gate.history.some((h) => h.status === "passed");
  const trial = gate.probation, tested = !last ? "not tested yet" : !last.passed ? `last test failed ${failed.length} of ${last.checks.length} checks` : waiting(last, gate) ? "last test passed; an administrator decides" : "last test passed";
  return `<div class="kpis">
    ${tile("Deciding now", STRATEGY_WORDS[o.strategy] || plain(o.strategy), m ? `profile v${m.profile_version}, together with the WAF, login and intrusion evidence` : o.strategy === "static" ? "no model: the WAF, login and intrusion evidence only" : "no trained model is loaded")}
    ${tile("False alarms in validation", m ? share(m.validation_metrics.fpr) : "–", m ? `of ${m.validation_metrics.n_benign} windows of ordinary traffic` : "nothing to measure")}
    ${tile("Learning in the background", st && st.challenger ? `${big(st.challenger.n_learned)} windows` : "off", "it never restricts anyone")}
    ${tile("New model promoted", trial ? "on trial" : promoted ? "yes" : "none", trial ? "it goes back by itself if it misbehaves" : tested)}</div>`;
}

function modelsHtml(ms, ps) {
  const detectors = Object.keys(DETECTOR_WORDS).filter((d) => ms.some((m) => m.detector === d));
  const state = { trusted: ["var(--good)", "in use"], candidate: ["var(--warning)", "not qualified"], retired: ["var(--neutral)", "retired"] };
  const rows = [...ps].sort((a, b) => b.version - a.version).map((p) => {
    const [c, w] = state[p.status] || ["var(--neutral)", p.status];
    const cells = detectors.map((d) => { const m = ms.find((x) => x.detector === d && x.profile_version === p.version); return `<td class="num">${m ? share(m.validation_metrics.fpr) : "–"}</td>`; }).join("");
    return `<tr><td><b>v${esc(p.version)}</b></td><td>${badge(c, w)}</td><td class="num">${big(p.provenance.n_windows)}</td><td class="num">${esc(p.provenance.n_sources)}</td>${cells}</tr>`;
  }).join("");
  if (!rows) return `<div class="empty">No profile has been trained.</div>`;
  const cost = ms.slice(0, 12).map((m) => `<tr><td>${esc(DETECTOR_WORDS[m.detector] || plain(m.detector))}</td><td>v${esc(m.profile_version)}</td><td>${esc(m.status)}</td><td class="num">${fmt(m.validation_metrics.mean_latency_us / 1000, 2)} ms</td><td class="num">${m.validation_metrics.model_bytes ? `${fmt(m.validation_metrics.model_bytes / 1024, 0)} KiB` : "–"}</td></tr>`).join("");
  return `<div class="table-wrap"><table><thead><tr><th>Profile</th><th>State</th><th class="num">Trained on windows</th><th class="num">From users</th>${detectors.map((d) => `<th class="num">${esc(DETECTOR_WORDS[d])} false alarms</th>`).join("")}</tr></thead><tbody>${rows}</tbody></table></div>
    <p class="sub after">A low figure here is only the first step. “Not qualified” means the profile did not pass the later tests on unseen users, so it is kept for the record and decides nothing.</p>
    <details class="more"><summary>Speed and size of each model</summary><div class="table-wrap"><table><thead><tr><th>Model</th><th>Profile</th><th>State</th><th class="num">Time per decision</th><th class="num">Size</th></tr></thead><tbody>${cost}</tbody></table></div></details>`;
}

// The same finding repeated every ten minutes is one finding, seen several times.
const shifted = (d) => Object.keys(d.details || {}).filter((k) => k.startsWith("shift_")).map((k) => k.slice(6)).sort();
function groupDrift(reports) {
  const out = [];
  for (const d of reports) {
    const key = JSON.stringify([d.signals, d.assessment, shifted(d), d.details.new_endpoints, d.details.concentrated_new_routes]), g = out.find((x) => x.key === key);
    if (g) { g.n += 1; g.first = d.detected_at; g.sources = Math.max(g.sources, d.distinct_sources); } else out.push({ key, d, n: 1, first: d.detected_at, last: d.detected_at, sources: d.distinct_sources });
  }
  return out;
}
function adaptationHtml(a) {
  const mon = a.monitor, pages = (x) => String(x || "").split(",").map((s) => s.trim()).filter(Boolean).join(", ");
  const rows = groupDrift(a.drift_reports).slice(0, 5).map((g) => {
    const d = g.d, what = d.signals.map((s) => SIGNAL_WORDS[s] || plain(s)).join(", "), more = shifted(d).map((k) => WARNING_SIGNS[k] || plain(k)).join(", ");
    const many = pages(d.details.new_endpoints), few = pages(d.details.concentrated_new_routes);
    const by = !g.sources ? "not known" : d.assessment === "population" ? "many users" : d.assessment === "concentrated" ? "a few sources" : esc(plain(d.assessment));
    return `<tr><td>${esc(what)}${more ? `<br><span class="sub">${esc(more)}</span>` : ""}</td><td><span class="mono">${esc(many || (few ? "" : "–"))}</span>${few ? `${many ? "<br>" : ""}<span class="sub">only a few sources:</span> <span class="mono">${esc(few)}</span>` : ""}</td><td>${by}</td><td class="num">${g.sources ? esc(g.sources) : "–"}</td><td class="num">${esc(g.n)}</td><td>${tShort(g.last)}</td></tr>`;
  }).join("");
  const none = !mon ? "No trusted profile is loaded, so nothing is compared." : mon.accepted_windows > 0 ? "No change found in the traffic compared so far." : "Nothing has been compared yet.";
  return `${rows ? `<div class="table-wrap"><table><thead><tr><th>What changed</th><th>Pages</th><th>Caused by</th><th class="num">Sources</th><th class="num">Times seen</th><th>Last seen</th></tr></thead><tbody>${rows}</tbody></table></div>` : `<div class="empty">${none}</div>`}
    ${mon ? `<p class="sub after">Since the controller started: ${esc(mon.accepted_windows)} windows compared, ${esc(Object.values(mon.rejected || {}).reduce((s, n) => s + n, 0))} left out because their source was not trusted.</p>` : rows ? `<p class="sub after">${none}</p>` : ""}`;
}

function shadowHtml(sh) {
  const st = sh.status, ag = sh.agreement;
  if (!st) return `<div class="empty">Background learning is switched off.</div>`;
  const parts = ag ? [["both normal", ag.both_normal, "a"], ["only the current model raises an alarm", ag.champion_only_anomalous, "b"], ["only the learning model raises an alarm", ag.challenger_only_anomalous, "c"], ["both raise an alarm", ag.both_anomalous, "d"]] : [];
  const total = parts.reduce((s, p) => s + p[1], 0);
  const split = total ? `<div class="split" aria-hidden="true">${parts.filter((p) => p[1]).map(([, n, c]) => `<i class="s-${c}" style="flex-grow:${Number(n)}"></i>`).join("")}</div>
    <ul class="split-key">${parts.map(([w, n, c]) => `<li><i class="s-${c}"></i><b>${esc(n)}</b> ${esc(w)}</li>`).join("")}</ul>` : `<div class="empty">No window has been judged by both models yet.</div>`;
  const learned = sh.recent_learned.slice(0, 6).map((w) => `<tr><td>${tShort(w.learned_at)}</td><td class="mono">${esc(w.source_ip)}</td><td class="num">${fmt(w.champion_score, 2)}</td><td class="mono">${esc(w.fingerprint.slice(0, 12))}</td></tr>`).join("");
  const ck = st.last_checkpoint;
  return `<p class="lead">Last ${total || "–"} windows judged by both half-space-trees models</p>${split}
    <p class="sub after">Neither of these two models decides anything today. The comparison uses the current model's alarm line.</p>
    <dl class="kv"><dt>Learned so far</dt><dd>${big((st.challenger || {}).n_learned)} windows</dd><dt>Last saved</dt><dd>${ck ? `${tShort(ck.created_at)} (number ${esc(ck.seq)})` : "not yet"}</dd><dt>Held back for checking</dt><dd>${esc(st.quarantine)}</dd><dt>Not learned from</dt><dd>${esc(Object.entries(st.excluded || {}).map(([k, n]) => `${n} ${plain(k)}`).join(", ") || "none since the controller started")}</dd></dl>
    ${learned ? `<details class="more"><summary>The last windows it learned from</summary><div class="table-wrap"><table><thead><tr><th>Learned</th><th>Source</th><th class="num">Score</th><th>Fingerprint</th></tr></thead><tbody>${learned}</tbody></table></div></details>` : ""}`;
}

function gateHtml(c) {
  const evs = c.evaluations.slice(0, 4), last = evs[0], p = c.probation;
  const probation = p ? `<p class="lead">On trial: ${esc(p.model_id)} until ${tShort(p.until)} · ${esc(p.anomalous)} of ${esc(p.windows)} windows raised an alarm</p>` : "";
  if (!last) return `${probation}<div class="empty">No model has been tested for promotion yet.</div>`;
  const names = [...new Set(evs.flatMap((e) => e.checks.map((x) => x.name)))];
  const cell = (e, n) => { const x = e.checks.find((y) => y.name === n); return x ? `<td>${mark(x.passed)}</td>` : `<td class="muted">not asked</td>`; };
  const failed = failedChecks(last);
  // "Not measured" and "measured and worse" are different answers, and only the second one is a No.
  const why = failed.map((x) => {
    const noData = x.value === null || x.value === undefined || /fewer than/.test(x.detail || ""), sign = WARNING_SIGNS[String(x.detail || "").split(":").pop().trim()];
    const answer = noData ? "Not shown: there was not enough data to measure it" : x.name === "sensitive_invariance" && sign ? `No: when only <b>${esc(sign)}</b> go up, the new model raises an alarm less often than the current one` : "No";
    return `<li><b>${esc(CHECK_WORDS[x.name] || plain(x.name))}</b> ${answer}.</li>`;
  }).join("");
  const raw = evs.map((e) => `<h3>${tShort(e.evaluated_at)}</h3>${checks(e.checks)}`).join("");
  const hist = c.history.map((h) => `<li>${esc(h.model_id)}: ${esc(plain(h.status))}${h.reason ? ` (${esc(h.reason)})` : ""}</li>`).join("");
  return `${probation}${last.passed ? `<p class="lead">${waiting(last, c) ? "The last test passed. The model waits for an administrator." : "The last test passed, and an administrator promoted the model."}</p>` : `<p class="lead">Refused. The current model stays.</p><ul class="why">${why}</ul>`}
    <div class="table-wrap"><table class="gate"><thead><tr><th>Question</th>${evs.map((e, i) => `<th>${i ? "" : "Latest · "}${tShort(e.evaluated_at)}</th>`).join("")}</tr></thead><tbody>
      ${names.map((n) => `<tr><th scope="row">${esc(CHECK_WORDS[n] || plain(n))}</th>${evs.map((e) => cell(e, n)).join("")}</tr>`).join("")}
      <tr><th scope="row">Windows learned at the time</th>${evs.map((e) => `<td>${big(e.n_learned)}</td>`).join("")}</tr></tbody></table></div>
    ${hist ? `<h3>Promotions</h3><ul class="why">${hist}</ul>` : ""}
    <details class="more"><summary>Measured values and limits</summary>${raw}</details>`;
}

async function renderExperiments() {
  let ex;
  try { ex = await api("/api/experiments"); } catch (e) { loadFailed("#experiments", e); return; }
  // Made-up data used to try the page is never shown as a result.
  const real = ex.filter((r) => !/synthetic/i.test(`${r.scenario} ${(r.datasets || []).join(" ")}`)), hidden = ex.length - real.length;
  const cols = [["strategy", "Method"], ["scenario", "Traffic"], ["precision", "Precision"], ["recall", "Attacks caught"], ["fpr", "False alarms"], ["benign_sources_restricted", "Users restricted"], ["attack_sources_blocked", "Attackers blocked"], ["median_first_attack_to_block_s", "Seconds to block"]]
    .filter(([k]) => ["strategy", "scenario", "fpr", "benign_sources_restricted"].includes(k) || real.some((r) => r[k]));
  const val = (r, k) => (typeof r[k] === "number" ? (["fpr", "recall", "precision"].includes(k) ? share(r[k]) : fmt(r[k], 1)) : esc(k === "strategy" ? STRATEGY_WORDS[(/\((\w+)\)/.exec(r[k]) || [])[1]] || r[k] : k === "scenario" ? (/\((.+)\)/.exec(r[k]) || [0, r[k]])[1] : r[k] ?? "–"));
  const trained = real.length && real.every((r) => /purpose train/.test(r.notes || ""));
  setHtml($("#experiments"), (real.length ? `<div class="table-wrap"><table><thead><tr>${cols.map(([k, l]) => `<th class="${["strategy", "scenario"].includes(k) ? "" : "num"}">${l}</th>`).join("")}</tr></thead><tbody>${real.slice(0, 60).map((r) => `<tr title="${esc(r.notes || "")}">${cols.map(([k]) => `<td class="${typeof r[k] === "number" ? "num" : ""}">${val(r, k)}</td>`).join("")}</tr>`).join("")}</tbody></table></div>` : `<div class="empty">No recorded traffic has been replayed yet.</div>`)
    + (trained ? `<p class="sub after">This recording holds ordinary users only and was also used for training, so it shows that nobody was restricted, not how well attacks are caught.</p>` : "")
    + (hidden ? `<p class="sub after">${hidden} run${hidden === 1 ? "" : "s"} on made-up data, used to test this page, ${hidden === 1 ? "is" : "are"} not shown.</p>` : ""));
}

let resultsDrawn = false;
async function renderResults() {
  if (resultsDrawn) return;
  let r;
  try { const q = await fetch("/static/results.json"); if (!q.ok) throw new Error(`${q.status}`); r = await q.json(); } catch (e) { loadFailed("#results", e); return; }
  const secs = (x) => (x === null ? "–" : `${fmt(x, 0)} s`);
  const rows = r.attacks.map((a) => `<tr><td>${esc(ATTACK_WORDS[a.type] || plain(a.type))}</td><td class="num">${esc(a.sources)}</td><td>${a.judged ? mark(a.recognised === a.judged, "Yes", "No") : `<span class="muted">too few requests to judge</span>`}</td><td class="num">${secs(a.median_seconds)}</td><td>${a.alone_judged ? (a.alone_recognised === a.alone_judged ? `yes, ${secs(a.alone_median_seconds)}` : "no") : `<span class="muted">cannot be judged</span>`}</td></tr>`).join("");
  $("#results").innerHTML = `<div class="kpis">
      ${tile("Ordinary users flagged", `${r.users.flagged} of ${r.users.total}`, `the true rate is at most ${share(r.users.upper_bound_95)} (95% interval)`)}
      ${tile("Attackers recognised", `${r.attackers.recognised} of ${r.attackers.judged}`, `of the sources that send enough to judge; ${r.attackers.sources - r.attackers.judged} more send too little`)}
      ${tile("Typical time to recognise", secs(r.attackers.median_seconds), "after the attack starts")}</div>
    <div class="table-wrap"><table><thead><tr><th>Attack</th><th class="num">Sources</th><th>Recognised</th><th class="num">After</th><th>Without the WAF's help</th></tr></thead><tbody>${rows}</tbody></table></div>
    <p class="sub after">${big(r.requests)} requests by the users on ${esc(r.date)}, scored once against a target fixed beforehand. The users were scripted, not real people. Whether this model may restrict anyone is shown under “Sessions unlike any user's”. Source: <code>${esc(r.evidence)}</code></p>`;
  resultsDrawn = true;
}

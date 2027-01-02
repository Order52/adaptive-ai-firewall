"use strict";
// The chat (ADR-059). The controller's local AI looks things up and prepares actions; it cannot
// carry one out. Only a click here (or a typed "yes") does, with the same request a button would
// send and this person's own token. What a card says comes from the checked action, never from the
// AI's own words, so what you confirm is what happens.
const CHAT = { open: false, busy: null, state: "", log: [] }; // log: {role, text} or {role: "card", p, state, note}
const CHAT_TRY = ["What is happening right now?", "Block China for 10 minutes", "Why was the last address restricted?", "Launch the SQL injection test"];
const CHAT_YES = /^(yes|y|yes please|ok|okay|sure|confirm|do it|go ahead|نعم|اي|موافق)[.! ]*$/i;
const CHAT_NO = /^(no|n|cancel|stop|don'?t|لا|الغاء|إلغاء)[.! ]*$/i;
const CHAT_MAX = 1000; // characters in one message, as the controller allows

const minutesWord = (s) => (s % 3600 === 0 ? `${s / 3600} hour${s === 3600 ? "" : "s"}` : s % 60 ? `${s} seconds` : `${s / 60} minute${s === 60 ? "" : "s"}`);
const chatTime = (iso) => new Date(iso).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" });

const chatWhat = (i) => `${kindWord(i.kind)}${i.rate_profile === "strict" ? " a lot" : ""}: ${targetWord(i.target)}`;
// The action as a title, one line of detail, and the label of the button that does it.
function chatAction(p) {
  const i = p.policy && p.policy.intent, what = i ? chatWhat(i) : "";
  const proposed = i && i.duration_s ? `${what}, for ${minutesWord(i.duration_s)}` : what;
  switch (p.kind) {
    case "policy": return { title: chatWhat(p.body), detail: `For ${minutesWord(p.body.duration_s)}. It ends by itself.`, label: p.body.kind === "rate_limit" ? "Slow it down" : "Block it", danger: true };
    case "revoke": return { title: "End this restriction", detail: what, label: "End it now" };
    case "approve": return { title: "Approve what the AI proposed", detail: proposed, label: "Approve", danger: true };
    case "reject": return { title: "Reject what the AI proposed", detail: proposed, label: "Reject" };
    case "mode": return { title: `Switch to ${MODE_WORDS[p.value][0]} mode`, detail: `${MODE_WORDS[p.value][1]}${p.value === "auto" ? ` ${AUTO_WARNING}` : ""}`, label: `Switch to ${MODE_WORDS[p.value][0]}`, danger: p.value === "auto" };
    case "attack": return { title: `Launch a test attack: ${demoName(p.value)}`, detail: "From the lab's attacker machine to the lab's own website. Nothing leaves the lab.", label: "Launch", danger: true };
    default: return { title: "Stop the test attack", detail: "The attack tool is stopped and the attacker machine is restarted.", label: "Stop it", danger: true };
  }
}
const chatPath = (p) => ({ policy: "/api/policies", mode: "/api/mode", attack: `/api/demo/start/${encodeURIComponent(p.value)}`, stop_attack: "/api/demo/abort" }[p.kind] || `/api/policies/${encodeURIComponent(p.policy.policy_id)}/${p.kind}`);

// Why the same restriction cannot be asked for again now.
const chatStanding = (q) => (["rollback_pending", "expiring"].includes(q.state) ? "The same restriction is just being removed. Ask again in a minute." : `This is already in force${q.expires_at ? ` until ${chatTime(q.expires_at)}` : ""}.`);
const CHAT_UNDERWAY = ["applying", "applied_unverified", "rollback_pending", "expiring"];
// What happened, in one sentence. "good" only when the controller says so.
function chatOutcome(p, r) {
  if (p.kind === "mode") return ["good", `${MODE_WORDS[r.mode][0]} mode is on.`];
  if (r.state === "error") return ["bad", `Not done. ${sentence(r.error || "The attacker machine did not answer")}.`];
  if (p.kind === "attack") return ["good", "The attack is starting. Watch it on the live page."];
  if (p.kind === "stop_attack") return ["good", "The attack is being stopped."];
  if (p.kind === "reject") return ["good", "Rejected. It will not be applied."];
  const tone = r.state === "enforced" || (p.kind === "revoke" && r.state === "rolled_back") ? "good" : ["rejected", "failed", "unknown"].includes(r.state) ? "bad" : "done";
  const facts = p.kind === "revoke" ? [] : verificationFacts(r.verification, r.intent.kind);
  const until = r.state === "enforced" && r.expires_at ? ` It ends at ${chatTime(r.expires_at)}.` : "";
  const why = r.state === "rejected" ? (r.validation_notes || []).map(sentence).join(" ") : "";
  const v = r.verification || {};
  // A block of incoming traffic stays "not verified" for good: no traffic from that country reaches the lab.
  if (r.state === "applied_unverified" && v.readback === true && v.traffic_inbound) {
    return ["good", `In force. It ends at ${chatTime(r.expires_at)}. Checked: ${verificationFacts(Object.fromEntries(Object.entries(v).filter(([k]) => k !== "traffic")), r.intent.kind).join(", ")}.`];
  }
  if (p.kind === "policy" && r.intent.duration_s && r.intent.duration_s !== p.body.duration_s) return ["bad", `Nothing was changed. ${chatStanding(r)}`];
  if (["rollback_pending", "expiring"].includes(r.state)) {
    // Asked again while the same restriction is still being lifted: the controller answers with that one.
    return p.kind === "revoke" ? ["done", "Being removed. The firewall is still confirming it."] : ["bad", `Nothing was changed. ${chatStanding(r)}`];
  }
  if (["applying", "applied_unverified"].includes(r.state)) return ["done", "Applied. The firewall is still confirming it, which can take a minute."];
  return [tone, `${sentence(stateWord(r.state))}.${until}${facts.length ? ` Checked: ${facts.join(", ")}.` : ""}${why ? ` ${why}` : ""}`];
}

function chatCard(m, n) {
  const a = chatAction(m.p), list = (xs) => xs.map((x) => `<p class="chat-note">${esc(noteWord(x))}</p>`).join("");
  let end = "";
  if (!m.p.allowed) end = `<p class="chat-result bad">Your token may not do this. It needs an ${esc(ROLE_WORDS[m.p.needs].toLowerCase())} token.</p>`;
  else if (!m.p.valid && m.p.kind === "policy" && m.p.policy) end = `<p class="chat-result bad">${esc(chatStanding(m.p.policy))}</p>${CHAT_UNDERWAY.slice(2).includes(m.p.policy.state) ? "" : list(m.p.problems)}`;
  else if (!m.p.valid) end = `<p class="chat-result bad">The safety check refuses this.</p>${list(m.p.problems)}`;
  else if (m.state === "open") end = `<div class="chat-acts"><button type="button" class="${a.danger ? "danger" : "primary"}" data-chat-yes="${n}">${esc(a.label)}</button><button type="button" data-chat-no="${n}">Cancel</button></div>`;
  else if (m.state === "doing") end = `<p class="chat-result">Applying and checking it…</p>`;
  else {
    const [head, checked] = m.note.split(" Checked: ");
    end = `<p class="chat-result ${m.state}">${esc(head)}</p>${checked ? `<p class="chat-note">Checked: ${esc(checked)}</p>` : ""}`;
  }
  return `<div class="chat-card" role="group" aria-label="${esc(a.title)}"><h3>${esc(a.title)}</h3><p>${esc(a.detail)}</p>${m.state === "open" ? list(m.p.notes) : ""}${end}</div>`;
}

function renderChat() {
  const log = $("#chat-log"), off = CHAT.state !== "ready";
  const empty = `<div class="chat-empty"><p>Ask what is going on, or say what you want done. You see every change before it happens, and nothing is done until you confirm.</p>${CHAT_TRY.map((t) => `<button type="button" data-chat-try="${esc(t)}">${esc(t)}</button>`).join("")}</div>`;
  const away = { checking: "Looking for the assistant…", off: "The assistant is not set up on this controller.", down: "The assistant is not running. Everything else on this page still works." }[CHAT.state];
  const lines = CHAT.log.map((m, n) => (m.role === "card" ? chatCard(m, n) : `<p class="chat-msg ${m.role}${m.bad ? " bad" : ""}" dir="auto"><span class="sr-only">${m.role === "user" ? "You: " : "Assistant: "}</span>${esc(m.text)}</p>`)).join("");
  log.innerHTML = (off && !CHAT.log.length ? "" : lines || empty)
    + (away ? `<div class="chat-away"><p>${away}</p>${CHAT.state === "down" ? `<button type="button" data-chat-retry>Try again</button>` : ""}</div>` : "")
    + (CHAT.busy ? `<div class="chat-wait"><span class="dots" aria-hidden="true"></span>Thinking <button type="button" class="link" data-chat-stop>Stop</button></div>` : "");
  log.scrollTop = log.scrollHeight;
  // The log is redrawn as a whole; a screen reader hears only what is new.
  const last = CHAT.log[CHAT.log.length - 1], news = CHAT.busy ? "Thinking" : !last || last.role === "user" ? "" : last.role === "card" ? `${chatAction(last.p).title}. ${last.state === "open" ? "Waiting for you to confirm." : last.note || "Refused."}` : last.text;
  if ($("#chat-news").textContent !== news) $("#chat-news").textContent = news;
  $("#chat-text").disabled = off;
  $("#chat-send").disabled = off || !!CHAT.busy || chatActing();
}

async function chatCheck() {
  CHAT.state = "checking"; renderChat();
  try { const s = await api("/api/assistant"); CHAT.state = s.ready ? "ready" : s.configured ? "down" : "off"; } catch (_) { CHAT.state = "down"; }
  renderChat();
  if (CHAT.open && CHAT.state === "ready") $("#chat-text").focus({ preventScroll: true });
}

function setChat(open) {
  CHAT.open = open;
  $("#chat").hidden = !open;
  $("#chat-btn").setAttribute("aria-expanded", open);
  document.documentElement.classList.toggle("chat-open", open);
  if (open) chatCheck(); else $("#chat-btn").focus();
}

// What the AI gets to read of this conversation: the latest turns, and what became of each card.
function chatHistory() {
  const became = { good: "done", done: "done", bad: "failed", no: "not_confirmed", refused: "refused" };
  const turns = CHAT.log.filter((m, n) => {
    // "End all restrictions" makes several cards from one action.
    const before = CHAT.log[n - 1];
    return !m.bad && !m.local && !(m.role === "card" && before.role === "card" && JSON.stringify(before.p.call) === JSON.stringify(m.p.call));
  }).map((m) => (m.role === "card" ? { role: "assistant", card: { ...m.p.call, outcome: became[m.state] } } : { role: m.role, content: m.text.slice(0, CHAT_MAX) })).slice(-11);
  while (turns.length && turns[0].role !== "user") turns.shift();
  return turns;
}

async function chatDo(n) {
  const m = CHAT.log[n];
  if (!m || m.state !== "open") return;
  m.state = "doing"; renderChat();
  try {
    const r = await api(chatPath(m.p), { method: "POST", body: JSON.stringify(m.p.body) });
    [m.state, m.note] = chatOutcome(m.p, r);
    refresh(); slow();
    if (r.policy_id && m.state === "done") chatFollow(m, r.policy_id);
  } catch (e) { m.state = "bad"; m.note = `Not done. ${sentence(cleanError(e))}`; }
  renderChat();
}
// The firewall fetches a country list itself, so its confirmation comes later. The card waits for it.
async function chatFollow(m, id) {
  for (let i = 0; i < 36; i += 1) {
    await new Promise((r) => setTimeout(r, 5000));
    let r;
    try { r = await api(`/api/policies/${encodeURIComponent(id)}`); } catch (_) { continue; }
    const [state, note] = chatOutcome(m.p, r);
    if (state === "done" && CHAT_UNDERWAY.includes(r.state)) continue;
    [m.state, m.note] = [state, note];
    return renderChat();
  }
  m.note = "Sent, but the firewall has not confirmed it yet. The Protection page shows its state."; renderChat();
}
function chatDrop(n) { const m = CHAT.log[n]; if (m && m.state === "open") { m.state = "no"; m.note = "Cancelled. Nothing was changed."; } }
const chatActing = () => CHAT.log.some((m) => m.state === "doing"); // what became of it is not known yet
const chatOpenCards = () => CHAT.log.flatMap((m, n) => (m.role === "card" && m.state === "open" ? [n] : []));

async function chatSay(text) {
  text = text.trim();
  if (!text || CHAT.busy || chatActing() || CHAT.state !== "ready") return;
  const open = chatOpenCards();
  // Yes and no are decided here. The AI never sees them.
  CHAT.log.push({ role: "user", text, local: open.length > 0 && (CHAT_YES.test(text) || CHAT_NO.test(text)) });
  if (open.length && CHAT_YES.test(text)) {
    if (open.length === 1) return void (await chatDo(open[0]));
    // One of several cards can be a misunderstanding, so a single word does not confirm them all.
    CHAT.log.push({ role: "assistant", local: true, text: `${open.length} cards are waiting. Confirm each one with its own button.` });
    return renderChat();
  }
  open.forEach(chatDrop); // a new request replaces what was still waiting, so "yes" is never ambiguous
  if (open.length && CHAT_NO.test(text)) { renderChat(); return; }
  const mine = new AbortController();
  CHAT.busy = mine; renderChat();
  try {
    const r = await api("/api/assistant", { method: "POST", signal: mine.signal, body: JSON.stringify({ messages: chatHistory() }) });
    if (r.text) CHAT.log.push({ role: "assistant", text: r.text });
    for (const p of r.proposals) CHAT.log.push({ role: "card", p, state: p.allowed && p.valid ? "open" : "refused", note: "" });
    if ((r.missed || []).length) CHAT.log.push({ role: "assistant", bad: true, text: `Part of this was not prepared: ${r.missed.join("; ")}.` });
  } catch (e) {
    CHAT.log.push({ role: "assistant", bad: true, text: mine.signal.aborted ? "Stopped. Nothing was changed." : sentence(cleanError(e)) });
  }
  CHAT.busy = null; renderChat();
  const first = $("[data-chat-yes]", $("#chat-log"));
  if (CHAT.open && !first) $("#chat-text").focus({ preventScroll: true });
}

function chatSend() { const t = $("#chat-text"), text = t.value; if (CHAT.busy || chatActing() || !text.trim()) return; t.value = ""; chatSay(text); }

$("#chat-btn").addEventListener("click", () => setChat(!CHAT.open));
$("#chat-close").addEventListener("click", () => setChat(false));
$("#chat-form").addEventListener("submit", (e) => { e.preventDefault(); chatSend(); });
$("#chat-text").addEventListener("keydown", (e) => { if (e.key === "Enter" && !e.shiftKey && !e.isComposing) { e.preventDefault(); chatSend(); } });
$("#chat").addEventListener("keydown", (e) => { if (e.key === "Escape") { e.stopPropagation(); setChat(false); } });
$("#chat-log").addEventListener("click", (e) => {
  const b = e.target.closest("button"), d = b && b.dataset;
  if (!b) return;
  if (d.chatTry) chatSay(d.chatTry);
  else if (d.chatYes) { chatDo(Number(d.chatYes)); $("#chat-text").focus({ preventScroll: true }); }
  else if (d.chatNo) { chatDrop(Number(d.chatNo)); renderChat(); $("#chat-text").focus({ preventScroll: true }); }
  else if ("chatRetry" in d) chatCheck();
  else if ("chatStop" in d && CHAT.busy) CHAT.busy.abort();
});

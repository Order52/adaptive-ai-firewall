"use strict";
// One place for the words an operator reads. The controller's identifiers stay as they are in the
// API, the audit log and the tooltips; anything without a name here is shown unchanged, never hidden.
const KIND_WORDS = { watch: "Watch", rate_limit: "Slow down", login_control: "Limit logins", source_block: "Block from network", waf_deny: "Block from website", http_contract: "Page rule", geo_block: "Block country" };
const STATE_WORDS = { proposed: "proposed", validated: "passed the safety check", rejected: "refused by the safety check", pending_approval: "waiting for approval", applying: "being applied", applied_unverified: "applied, not yet verified", enforced: "in force", failed: "failed", unknown: "state unknown", expiring: "being removed", expired: "ended", rollback_pending: "being removed", rolled_back: "removed early", superseded: "replaced" };
const MODE_WORDS = { monitor: ["Monitor", "The AI watches and records. It changes nothing on its own."], assisted: ["Assisted", "The AI proposes a restriction and waits for your approval."], auto: ["Auto", "The AI slows down or blocks attackers itself, for a few minutes at a time."] };
const ROLE_WORDS = { viewer: "Viewer", operator: "Operator", admin: "Administrator" };
const SENSOR_WORDS = { app: "Website", waf: "Web firewall", ids: "Network sensor" };
const plain = (s) => String(s ?? "").replaceAll("_", " ");
const sentence = (s) => String(s ?? "").charAt(0).toUpperCase() + String(s ?? "").slice(1);
const kindWord = (k) => KIND_WORDS[k] || plain(k);
const stateWord = (s) => STATE_WORDS[s] || plain(s);

// Who decided. An AI agent working through MCP is neither this AI nor a person.
const ORIGIN_WORDS = { ai: "AI", operator: "Operator", mcp: "AI assistant" };
const originWord = (o) => ORIGIN_WORDS[o] || plain(o);
// Share of checks a trained model found unusual for users it had never seen (RESULTS.md section 3c,
// 16 new users). The figure stored with a model comes from the traffic its limit was set on.
const NEW_USER_ALARMS = { "robust_stats 2": 0.3687, "isolation_forest 2": 0.8434 };
const AUTO_WARNING = "It can be wrong about real people: it finds many checks unusual when it has never seen the user before. A block always needs two independent kinds of evidence.";
const decidedBy = (o) => (o === "ai" ? "decided by the AI" : o === "mcp" ? "set by an AI assistant (MCP)" : o === "operator" ? "set by an operator" : `set by ${plain(o)}`);

// What the controller checked on the device after applying a restriction. Returns plain sentences (unescaped).
function verificationFacts(v, kind) {
  const out = [], byWaf = ["rate_limit", "login_control", "waf_deny", "http_contract"].includes(kind);
  for (const [k, x] of Object.entries(v || {})) {
    if (k === "readback") out.push(x === true ? "the rule is on the device" : "the rule is NOT on the device");
    else if (k === "traffic" && byWaf && x === "blocked") out.push("the web firewall's own test passed"); // the helper tests the rule itself
    else if (k === "traffic") out.push({ blocked: "test traffic was blocked", "NOT blocked": "test traffic was NOT blocked", unverified: "traffic not tested", waf_helper_selftest: "the web firewall's own test passed", "n/a": "traffic is not touched", "blocked (outbound egress probe)": "test traffic was blocked", "read-back only": "traffic not tested" }[x] || `traffic: ${x}`);
    else if (k === "traffic_inbound" && /^n\/a/.test(x)) out.push("incoming traffic not tested, because no foreign traffic reaches this lab");
    else if (k === "traffic_outbound") {
      const m = /^blocked: (.+); control (.+) connected$/.exec(x);
      out.push(m ? `a test connection to ${m[1]} was blocked while one to ${m[2]} still worked` : `outgoing test: ${x}`);
    }
    else if (k === "states_killed" && Number(x) < 0) out.push("open connections could NOT be cut");
    else if (k === "states_killed") out.push(`${x} open connection${Number(x) === 1 ? "" : "s"} cut`);
    else if (k === "probed_sources") out.push(Number(x) ? `tested from ${x} address${Number(x) === 1 ? "" : "es"}` : "no address could be tested");
    else if (k === "legitimate_ok") out.push(x === true ? "ordinary users still served" : x === false ? "ordinary users NOT served" : "ordinary users not checked");
    else if (k === "restored_at") out.push("restored after a restart");
    else out.push(`${plain(k)}: ${x}`);
  }
  return out;
}

const CATEGORY_WORDS = { waf: "web attack patterns", auth: "failed logins", ids: "intrusion sensor", behavior_ml: "unusual behaviour", behavior_stat: "unusual behaviour", history: "restricted before", network_novelty: "unfamiliar network behaviour" };
const CATEGORY_TITLES = { waf: "The web firewall recognised attack patterns", auth: "Logins kept failing", ids: "The network sensor raised an alert", behavior_ml: "It behaved unlike normal users (machine learning)", behavior_stat: "It behaved unlike normal users (statistics)", history: "It was restricted or high-risk before", network_novelty: "Its network traffic was unfamiliar", session: "Its visit was unlike any user's" };
const categoryWords = (cs) => [...new Set((cs || []).map((c) => CATEGORY_WORDS[c] || plain(c)))].join(", ");
const EVIDENCE_WORDS = { suricata_alert: "intrusion sensor alert", prior_activity: "restricted or high-risk before" };
const evidenceWord = (c) => EVIDENCE_WORDS[c] || plain(c);
// "median_duration_s_300=86.55 (unfamiliar at 2.58)" as a sentence; any other text stays as it is.
const NET_WORDS = { flows: "connections", failed: "failed connections", dst_hosts: "different destinations", sweep_hosts: "addresses tried", dst_ports: "different ports", max_ports_per_host: "ports tried on one host", udp_flows: "UDP connections", icmp_flows: "pings", ssh_flows: "SSH attempts", dns_queries: "name lookups", dns_nxdomain: "lookups of names that do not exist", dns_names: "different names looked up", bytes_out_log: "data sent (log scale)", median_duration_s: "typical connection length in seconds" };
function networkReason(s) {
  const m = /^(\w+?)_(\d+)=([\d.]+) \((\w+) at ([\d.]+)\)$/.exec(s);
  return m ? `${NET_WORDS[m[1]] || plain(m[1])}: ${fmt(Number(m[3]), 1)}, ${m[4]} from ${fmt(Number(m[5]), 1)} (${Number(m[2]) / 60} min)` : s;
}
// Each kind of message the controller counts; the ones that only arrive when something happens are not "late".
const EVENT_DRIVEN = ["ids", "waf_audit"];
const DETECTOR_WORDS = { robust_stats: "Statistical", isolation_forest: "Isolation forest", half_space_trees: "Half-space trees" };
const STRATEGY_WORDS = { static: "Fixed rules", statistical: "Statistical model", ml: "Machine learning" };
// The promotion gate's checks, as the question each one asks.
const CHECK_WORDS = {
  min_learning: "Has it learned from enough traffic?",
  holdout_not_learned: "Is the test traffic new to it?",
  ledger_clean: "Did it learn only from clean sources?",
  holdout_size: "Is the test large enough?",
  benign_fpr_not_worse: "Are its false alarms no worse than the current model's?",
  attack_recall_regression: "Does it still catch known attacks?",
  sensitive_invariance: "Does it still react to every warning sign?",
};
const WARNING_SIGNS = { auth_fail_frac: "failed logins", client_err_frac: "refused requests", server_err_frac: "server errors", req_rate: "request rate", login_rate: "login rate", distinct_usernames: "different usernames", unknown_route_frac: "unknown pages", novel_method_frac: "unusual methods", write_frac: "changes", route_count: "pages visited", route_entropy: "spread of pages", req_bytes_p95: "request size", interarrival_cv: "timing" };
const SIGNAL_WORDS = { new_endpoint: "new page", feature_shift: "different pattern", app_version_change: "new app version", fp_rate_rise: "more reported false alarms" };
const ATTACK_WORDS = { sql_injection: "SQL injection", xss: "Cross-site scripting", path_traversal: "File theft (path traversal)", command_injection: "Command injection", content_discovery: "Hidden-page search", credential_bruteforce: "Password guessing", credential_spraying: "Password spraying", credential_bruteforce_distributed: "Password guessing from many addresses", scraping: "Scraping" };
// What a decision applies to, in one short text.
function targetWord(t) {
  if (!t) return "–";
  if (t.source_ip || t.route) return t.source_ip || t.route;
  let name = t.country_code;
  try { name = new Intl.DisplayNames(["en"], { type: "region" }).of(t.country_code); } catch (_) { /* keep the code */ }
  return `${name}, ${{ inbound: "incoming", outbound: "outgoing", both: "both ways" }[t.direction] || t.direction}${t.simulated ? " (SIMULATED)" : ""}`;
}
// A note of the safety check, for somebody who has not read its code. Unknown notes stay as they are.
function noteWord(n) {
  const geo = /^REAL geography: (\d+) networks of \w\w \((.+)\)$/.exec(n);
  if (geo) return `${Number(geo[1]).toLocaleString("en")} networks belong to it, by the list ${geo[2]}.`;
  if (/^inbound: verified by table read-back only/i.test(n)) return "Incoming: no traffic from there reaches this lab, so only the rule on the firewall can be checked.";
  if (/^outbound: client zones/i.test(n)) return "Outgoing: covers the user and attacker networks, not the servers.";
  return sentence(n);
}
const targetCell = (t) => (t && t.source_ip ? `<span class="mono">${esc(t.source_ip)}</span>` : esc(targetWord(t)));
// The activity log in words; the exact action name stays in the row's tooltip.
const ACTOR_WORDS = { controller: "Controller", expiry: "Timer", reconciler: "Controller", admin: "Administrator", operator: "Operator", mcp: "AI assistant", auto: "AI", validator: "Safety check" };
function auditWords(r) {
  const d = r.detail || {}, step = /^policy\.\w+->(\w+)$/.exec(r.action), on = d.target ? ` on ${targetWord(d.target)}` : "";
  if (step) return `${kindWord(d.kind || "decision")}${on}: ${stateWord(step[1])}`;
  if (r.action === "policy.submitted") return `${kindWord(d.kind || "decision")}${on}: requested, ${stateWord(d.state)}`;
  if (r.action === "policy.rollback requested") return `${kindWord(d.kind || "decision")}${on}: asked to end`;
  if (r.action === "mode.set") return `Mode changed to ${r.subject}`;
  if (r.action === "access.waf") return `Website access test from ${r.subject}: ${d.blocked ? "blocked" : "reached"}`;
  if (r.action.startsWith("access.")) return `Connection test to ${r.subject}: ${d.connected ? "connected" : "no connection"}`;
  return sentence(`${plain(r.action).replaceAll(".", " ")}${r.subject ? ` (${r.subject})` : ""}`);
}

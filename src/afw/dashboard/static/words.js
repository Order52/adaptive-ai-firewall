"use strict";
// One place for the words an operator reads. The controller's identifiers stay as they are in the
// API, the audit log and the tooltips; anything without a name here is shown unchanged, never hidden.
const KIND_WORDS = { watch: "Watch", rate_limit: "Rate limit", login_control: "Login limit", source_block: "Firewall block", waf_deny: "WAF block", http_contract: "Route rule", geo_block: "Country block" };
const STATE_WORDS = { proposed: "proposed", validated: "passed the safety check", rejected: "refused by the safety check", pending_approval: "waiting for approval", applying: "being applied", applied_unverified: "applied, not yet verified", enforced: "in force", failed: "failed", unknown: "state unknown", expiring: "being removed", expired: "expired", rollback_pending: "being removed", rolled_back: "removed early", superseded: "replaced" };
const plain = (s) => String(s ?? "").replaceAll("_", " ");
const kindWord = (k) => KIND_WORDS[k] || plain(k);
const stateWord = (s) => STATE_WORDS[s] || plain(s);

// Who decided. An AI agent working through MCP is neither this AI nor a person.
const ORIGIN_WORDS = { ai: "AI", operator: "Operator", mcp: "AI agent (MCP)" };
const originWord = (o) => ORIGIN_WORDS[o] || plain(o);
const decidedBy = (o) => (o === "ai" ? "decided by the AI" : o === "mcp" ? "set through an AI agent (MCP)" : o === "operator" ? "set by an operator" : `set by ${plain(o)}`);

// What the controller checked on the device after applying a restriction. Returns plain sentences (unescaped).
function verificationFacts(v, kind) {
  const out = [], byWaf = ["rate_limit", "login_control", "waf_deny", "http_contract"].includes(kind);
  for (const [k, x] of Object.entries(v || {})) {
    if (k === "readback") out.push(x === true ? "rule read back from the device" : "rule NOT found on the device");
    else if (k === "traffic" && byWaf && x === "blocked") out.push("WAF self-test passed"); // the helper tests the rule itself
    else if (k === "traffic") out.push({ blocked: "test traffic was blocked", "NOT blocked": "test traffic was NOT blocked", unverified: "traffic not tested", waf_helper_selftest: "WAF self-test passed", "n/a": "no effect on traffic" }[x] || `traffic: ${x}`);
    else if (k === "states_killed" && Number(x) < 0) out.push("open connections could NOT be cut");
    else if (k === "states_killed") out.push(`${x} open connection${Number(x) === 1 ? "" : "s"} cut`);
    else if (k === "probed_sources") out.push(Number(x) ? `tested from ${x} address${Number(x) === 1 ? "" : "es"}` : "no address could be tested");
    else if (k === "legitimate_ok") out.push(x === true ? "ordinary users still served" : x === false ? "ordinary users NOT served" : "ordinary users not checked");
    else if (k === "restored_at") out.push("restored after a restart");
    else out.push(`${plain(k)}: ${x}`);
  }
  return out;
}

const CATEGORY_WORDS = { waf: "web attack rules", auth: "failed logins", ids: "intrusion sensor", behavior_ml: "unusual behaviour", behavior_stat: "unusual behaviour", history: "restricted before", network_novelty: "unfamiliar network behaviour" };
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

# Demo attack payloads

Short, fixed lists of textbook probe strings for the dashboard demo (`scripts/demo_attack.sh`, ADR-046/054), sent by
`ffuf` from ATK01 to this lab's own WAF01 and nowhere else.

They only *ask a question* ("does this input get interpreted?"): the scripts pop an alert, the paths are
world-readable files, the commands are `id`, `whoami` or a short `sleep`. Nothing writes, deletes, downloads or opens a
connection, so a WAF failure would leak nothing worse than a username. Keep it that way when adding lines.

`params.txt` holds the query parameters each payload is tried in; `city` is the one the application really reads.

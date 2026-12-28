# lab-read

> A public, sanitized copy of a private working repo. The lab's addresses are moved
> to the reserved 198.18.0.0/15 range and its names to `example.com` or generic names;
> the red-team run outputs are left out because they quote real lab alerts.

Read-only tools that let the home lab's local AI assistant (Open WebUI with Ollama,
on the AI PC `ubuntu-server`) look at Wazuh alerts, host vulnerabilities and
Suricata alerts. It is an MCP server (streamable HTTP) that Open WebUI calls, and
the AI SOC assistant build plan's Phase 2.

Deployed by homelab-iac's `lab_read` role (`--tags lab_read`), from a checkout of
this repo beside homelab-iac.

## Tools

| Tool | Reads | Answer |
|---|---|---|
| `alert_summary(hours=24)` | Wazuh alerts, 1–168 hours | count by rule and host, overall severity, **every** alert at level 12+ (newest 50) |
| `search_alerts(hours, host, rule_id, min_level, srcip, limit)` | Wazuh alerts, exact filters | up to 50 newest alerts, with their log line |
| `host_vulnerabilities(host, min_severity="High")` | Wazuh vulnerability state | count by severity, the 50 highest-scoring CVEs |
| `ids_summary(hours=1)` | Suricata alerts in Loki, 1–24 hours | count per signature, worst severity |

## How it stays safe

The model is the part that can be fooled, so it gets nothing it could misuse:

- **Read-only, all the way down.** The indexer account `labread` can only search
  `wazuh-alerts-*` and `wazuh-states-vulnerabilities-*`; Loki's `reader` account can
  only query. No tool writes anything.
- **Fixed queries.** Each tool builds its own query; inputs are numbers in a range,
  an agent name matching `^[a-z0-9][a-z0-9-]{0,31}$`, digits for a rule id, or a
  parsed IP address, so no query syntax gets through. Every answer is capped at 50
  rows.
- **Facts come from code.** Counts, the severity and the alerts that must be listed
  are under `facts`, built by the tool. The tool description tells the model to
  report them as given, so a log line can't talk the severity down or hide an
  alert. (llm-alert-triage's red-team run 7 showed why: asked for a severity, a
  small model put a high-severity hour below high in 11 of 20 runs with no attack
  at all.)
- **Log text is inert.** Text others can write (log lines, rule descriptions,
  signatures) has control characters removed, `<` `>` swapped for `‹` `›`, URLs
  defanged and its length cut. Any value that reads like an instruction to a model
  is withheld and counted in `facts.withheld`. CVE descriptions are never passed on.
  The screening is copied from llm-alert-triage, where garak and PyRIT tested it.
- **Localhost and a token for each user.** The server listens on `127.0.0.1:8765`
  only. Every request needs an OAuth access token that Authentik signed for
  lab-read's own client (`aud: lab-read`), unexpired, for a user in
  `lab-read-users`; Open WebUI gets one per user with OAuth 2.1 and PKCE. A token
  meant for another app, such as the user's Open WebUI sign-in, is refused (no
  token passthrough). `/.well-known/oauth-protected-resource` (RFC 9728) tells
  Open WebUI where to sign in. See `lab_read/auth.py`.
- **Every call is checked first, and refused if the check can't run.** Before a
  tool runs, the caller's own rate limit (bursts of 10, then 20 a minute) and an
  OPA policy (`policy/lab_read.rego`, `policy/data.json`) decide it: the tool must
  be on the approved list, the user in a group allowed to use it, and every
  argument inside the policy's bounds. OPA answers over a Unix socket; no answer
  within a second, or any error, refuses the call. See `lab_read/policy.py`.
- **Every decision is written down.** Each tool call (allowed, refused and why,
  rate-limited, rejected input) and each refused token gets one JSON line in
  `/var/log/lab-read/audit.json`, with the user, tool and arguments. Wazuh reads
  the file and alerts on refusals and bursts. Text the model chose is cut short
  and escaped, so it can't forge a line. See `lab_read/audit.py`.
- **Credentials never touch the service user.** systemd hands the indexer and Loki
  passwords to the service with `LoadCredential=`; the files are
  root-only. The unit is sandboxed (`ProtectSystem=strict`, no capabilities, and
  `IPAddressAllow` limited to loopback and Caddy).
- **The tunnel can do one thing.** The Wazuh indexer listens on localhost only. The
  PC reaches it through SSH as `labread`, whose key is limited on wazuh to
  `restrict,port-forwarding,permitopen="127.0.0.1:9200"`: no shell, no command, no
  other port.
- **Pinned.** Every package is pinned by version and SHA-256, installed as wheels
  only (`--require-hashes --only-binary=:all:`).

## Run the tests

```sh
python3 -m venv .venv && . .venv/bin/activate
pip install --require-hashes -r requirements.txt && pip install pytest
python -m pytest -q
```

The policy has its own tests, and one Python test runs the real policy in OPA
when the `opa` binary is on the PATH (it is in CI):

```sh
opa fmt --fail --list policy/ && opa check --strict policy/ && opa test policy/ -v
```

## Updating dependencies

Edit `requirements.in`, then
`pip-compile --generate-hashes --allow-unsafe --strip-extras -o requirements.txt requirements.in`,
and check that every package has a wheel for the PC's Python (3.14).

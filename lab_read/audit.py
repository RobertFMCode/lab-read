"""Project 11, step 5: one JSON line for every decision lab-read makes.

Every tool call (allowed or not) and every refused token gets a line in
/var/log/lab-read/audit.json. The Wazuh agent on the PC sends the file to the
manager, where rules 100550-100559 (homelab-iac, lab_read_rules.xml) record
each line and alert on refusals and bursts.

Everything is under one "lab_read" key so the rules match these fields and
nothing else's. Text the model chose (arguments, and reasons that quote them)
is cut to a fixed length; json.dumps escapes newlines and quotes, so a value
can't break a line or forge another one.

A write that fails is reported on stderr (the journal) and the call goes on:
the policy and rate limit, not the log, are what refuse calls.
"""
import datetime
import json
import os
import sys
import threading

PATH = os.environ.get("LABREAD_AUDIT_LOG", "/var/log/lab-read/audit.json")
TEXT_MAX = 64      # a model-chosen argument value
REASON_MAX = 200   # a reason, which can quote such a value
_lock = threading.Lock()


def _cap(value, most):
    if isinstance(value, bool) or value is None or isinstance(value, (int, float)):
        return value
    text = str(value)
    return text if len(text) <= most else text[:most] + "…"


def _write(record, path=None):
    line = json.dumps({"timestamp": datetime.datetime.now(datetime.timezone.utc)
                       .isoformat(timespec="milliseconds"), "lab_read": record},
                      ensure_ascii=False, sort_keys=True)
    try:
        with _lock, open(path or PATH, "a", encoding="utf-8") as f:
            f.write(line + "\n")
    except OSError as e:
        print(f"lab-read audit: could not write {path or PATH}: {e}", file=sys.stderr)


def call(user, tool, args, decision, reason="", outcome=None, ms=None, path=None):
    """A tool call. decision: allowed, rejected_input, refused_policy,
    rate_limited, policy_unavailable or no_user; outcome (allowed only): ok or error."""
    user = user or {}
    record = {"event": "call", "decision": decision, "tool": _cap(tool, TEXT_MAX),
              "user": _cap(user.get("name", ""), TEXT_MAX), "sub": _cap(user.get("sub", ""), TEXT_MAX),
              "args": {_cap(k, TEXT_MAX): _cap(v, TEXT_MAX) for k, v in (args or {}).items()}}
    if reason:
        record["reason"] = _cap(reason, REASON_MAX)
    if outcome:
        record["outcome"] = outcome
    if ms is not None:
        record["ms"] = round(ms, 1)
    _write(record, path)


def token(reason, path=None):
    """A request turned away by auth.TokenAuth. No bearer header at all is what
    Open WebUI sends first in every sign-in, so it is told apart from a token
    that was sent and failed."""
    decision = "token_missing" if reason == "no bearer token" else "token_refused"
    _write({"event": "token", "decision": decision, "reason": _cap(reason, REASON_MAX)}, path)

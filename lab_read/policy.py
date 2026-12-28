"""Project 11, step 4: every tool call is checked before it runs.

1. A per-user rate limit (token bucket), kept here because OPA keeps no state
   between calls: bursts of up to BURST calls, refilled at RATE_PER_MIN a minute.
2. The OPA policy in policy/ (lab_read.rego, data.json), asked over a Unix
   socket: which tools, for which groups, with which argument bounds.

Both fail closed: no user, no answer from OPA, a timeout or a malformed reply
all refuse the call. A refusal is a Refused with the reasons, which the server
hands back to the model as a plain tool error.
"""
import http.client
import json
import os
import socket
import threading
import time

SOCKET = os.environ.get("LABREAD_OPA_SOCKET", "/run/lab-read-opa/opa.sock")
DECISION_PATH = "/v1/data/lab_read/authz/decision"
TIMEOUT = float(os.environ.get("LABREAD_OPA_TIMEOUT", "1"))
BURST = int(os.environ.get("LABREAD_RATE_BURST", "10"))
RATE_PER_MIN = float(os.environ.get("LABREAD_RATE_PER_MIN", "20"))


class Refused(Exception):
    """A call the policy or the rate limit turned down; str() is the reason and
    kind says which check (for the audit log): no_user, rate_limited,
    policy_unavailable or refused_policy."""

    def __init__(self, reason, kind="refused_policy"):
        super().__init__(reason)
        self.kind = kind


class _UnixHTTPConnection(http.client.HTTPConnection):
    def __init__(self, path, timeout):
        super().__init__("localhost", timeout=timeout)
        self.path = path

    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(self.timeout)
        self.sock.connect(self.path)


def opa_post(body, path=SOCKET, timeout=TIMEOUT):
    """POST the decision query to OPA over its socket; the parsed JSON reply."""
    conn = _UnixHTTPConnection(path, timeout)
    try:
        conn.request("POST", DECISION_PATH, body=json.dumps(body),
                     headers={"Content-Type": "application/json"})
        resp = conn.getresponse()
        data = resp.read()
        if resp.status != 200:
            raise OSError(f"OPA answered HTTP {resp.status}")
        return json.loads(data)
    finally:
        conn.close()


def decide(user, tool, args, post=opa_post):
    """Raise Refused unless OPA allows this call. Any failure refuses."""
    try:
        reply = post({"input": {"user": user, "tool": tool, "args": args}})
        result = reply["result"]
        allow, reasons = result["allow"], result.get("reasons", [])
    except Exception as e:  # no OPA, timeout, bad JSON, no result: fail closed
        raise Refused(f"policy check unavailable ({type(e).__name__}); call refused",
                      "policy_unavailable") from None
    if allow is not True:
        raise Refused("; ".join(reasons) or "refused by policy")


class RateLimit:
    """A token bucket per user (by token subject)."""

    def __init__(self, burst=BURST, per_min=RATE_PER_MIN, clock=time.monotonic):
        self.burst, self.rate, self.clock = burst, per_min / 60.0, clock
        self.buckets, self.lock = {}, threading.Lock()

    def take(self, sub):
        with self.lock:
            now = self.clock()
            tokens, last = self.buckets.get(sub, (float(self.burst), now))
            tokens = min(float(self.burst), tokens + (now - last) * self.rate)
            if tokens < 1:
                self.buckets[sub] = (tokens, now)
                wait = (1 - tokens) / self.rate
                raise Refused(f"rate limited: at most {self.burst} calls at once and "
                              f"{RATE_PER_MIN:g} a minute; try again in {wait:.0f} s",
                              "rate_limited")
            self.buckets[sub] = (tokens - 1, now)


LIMIT = RateLimit()


def check(user, tool, args, limit=LIMIT, post=opa_post):
    """The whole gate: who is calling, then the rate limit, then the policy."""
    if not user or not user.get("sub"):
        raise Refused("no signed-in user on this call", "no_user")
    limit.take(user["sub"])
    decide(user, tool, args, post=post)

"""Project 11, step 5: one audit line per decision."""
import asyncio
import json
from types import SimpleNamespace

import pytest
from mcp.server.mcpserver.exceptions import ToolError

from lab_read import audit, auth, policy, server
from tests.test_auth import keys, token

USER = {"sub": "u1", "name": "admin", "groups": ["lab-read-users"]}


def lines(path):
    return [json.loads(l) for l in path.read_text().splitlines()] if path.exists() else []


def ctx(user=USER):
    req = SimpleNamespace(scope={"state": {"user": user}} if user else {})
    return SimpleNamespace(request_context=SimpleNamespace(request=req))


def test_call_line_fields(audit_log):
    audit.call(USER, "ids_summary", {"hours": 2}, "allowed", outcome="ok", ms=3.14159)
    [rec] = lines(audit_log)
    assert rec["timestamp"].endswith("+00:00")
    assert rec["lab_read"] == {"event": "call", "decision": "allowed", "tool": "ids_summary",
                               "user": "admin", "sub": "u1", "args": {"hours": 2},
                               "outcome": "ok", "ms": 3.1}


def test_model_text_is_capped_and_cannot_forge_lines(audit_log):
    evil = 'x"}\n{"lab_read": {"decision": "allowed"}}' + "A" * 500
    audit.call(USER, "search_alerts", {"host": evil}, "refused_policy", reason="host=" + evil)
    text = audit_log.read_text()
    assert text.count("\n") == 1  # one line, whatever the value held
    [rec] = lines(audit_log)
    assert len(rec["lab_read"]["args"]["host"]) == audit.TEXT_MAX + 1
    assert len(rec["lab_read"]["reason"]) == audit.REASON_MAX + 1
    assert rec["lab_read"]["decision"] == "refused_policy"


def test_token_missing_told_apart_from_refused(audit_log):
    audit.token("no bearer token")
    audit.token("issued for another audience")
    assert [r["lab_read"]["decision"] for r in lines(audit_log)] == ["token_missing", "token_refused"]
    assert all(r["lab_read"]["event"] == "token" for r in lines(audit_log))


def test_write_failure_does_not_stop_the_call(capsys):
    audit.call(USER, "ids_summary", {}, "allowed", path="/nonexistent/dir/audit.json")
    assert "could not write" in capsys.readouterr().err


# One line per call on every path through the gate

@pytest.mark.parametrize("kind", ["no_user", "rate_limited", "policy_unavailable", "refused_policy"])
def test_each_refusal_kind_logged(audit_log, monkeypatch, kind):
    def refuse(user, name, args):
        raise policy.Refused("because", kind)
    monkeypatch.setattr(policy, "check", refuse)
    with pytest.raises(ToolError):
        server.checked(ctx(), "ids_summary", {"hours": 1}, lambda h: h, 1)
    [rec] = lines(audit_log)
    assert rec["lab_read"]["decision"] == kind and rec["lab_read"]["reason"] == "because"


def test_allowed_ok_error_and_rejected(audit_log, monkeypatch):
    monkeypatch.setattr(policy, "check", lambda user, name, args: None)
    server.checked(ctx(), "ids_summary", {"hours": 1}, lambda h: {"ok": h}, 1)
    def bad(h):
        raise ValueError("hours must be 1 to 24")
    with pytest.raises(ToolError):
        server.checked(ctx(), "ids_summary", {"hours": 99}, bad, 99)
    def down(h):
        raise ConnectionError("indexer down")
    with pytest.raises(ConnectionError):
        server.checked(ctx(), "ids_summary", {"hours": 1}, down, 1)
    recs = [r["lab_read"] for r in lines(audit_log)]
    assert [(r["decision"], r.get("outcome")) for r in recs] == [
        ("allowed", "ok"), ("rejected_input", None), ("allowed", "error")]
    assert recs[1]["reason"] == "hours must be 1 to 24" and recs[2]["reason"] == "ConnectionError"
    assert all(r["user"] == "admin" and "ms" in r for r in recs)


def test_real_gate_kinds(audit_log, monkeypatch):
    """The real policy.check, with OPA answered by a stub: the kinds come out right."""
    limit = policy.RateLimit(burst=1, per_min=1)
    monkeypatch.setattr(policy, "LIMIT", limit)
    real = policy.check
    monkeypatch.setattr(policy, "check", lambda u, n, a: real(u, n, a, limit=limit,
                        post=lambda b: {"result": {"allow": True}}))
    server.checked(ctx(), "ids_summary", {"hours": 1}, lambda h: h, 1)
    with pytest.raises(ToolError):
        server.checked(ctx(), "ids_summary", {"hours": 1}, lambda h: h, 1)
    with pytest.raises(ToolError):
        server.checked(ctx(None), "ids_summary", {"hours": 1}, lambda h: h, 1)
    assert [r["lab_read"]["decision"] for r in lines(audit_log)] == ["allowed", "rate_limited", "no_user"]


# Refused tokens, through the real middleware

def test_refused_tokens_logged(audit_log):
    async def app(scope, receive, send):
        raise AssertionError("must not be reached")
    mw = auth.TokenAuth(app, keys=keys(), on_refused=audit.token)
    async def receive():
        return {"type": "http.request", "body": b""}
    async def send(msg):
        pass
    for headers in ([], [(b"authorization", b"Bearer " + token(aud="open-webui").encode())]):
        asyncio.run(mw({"type": "http", "method": "POST", "path": "/mcp", "headers": headers},
                       receive, send))
    recs = [r["lab_read"] for r in lines(audit_log)]
    assert recs == [{"event": "token", "decision": "token_missing", "reason": "no bearer token"},
                    {"event": "token", "decision": "token_refused",
                     "reason": "issued for another audience"}]


def test_server_wires_the_audit_into_auth():
    assert server.app().on_refused is audit.token

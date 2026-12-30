"""Project 11, step 4: the per-call gate (rate limit, then the OPA policy)."""
import asyncio
import json
import os
import pathlib
import shutil
import socket
import subprocess
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from types import SimpleNamespace

import pytest
from mcp.server.mcpserver.exceptions import ToolError

from lab_read import policy, server, tools

ROOT = pathlib.Path(__file__).resolve().parent.parent
USER = {"sub": "u1", "name": "admin", "groups": ["lab-read-users"]}


def allow(body):
    return {"result": {"allow": True, "reasons": []}}


class Clock:
    def __init__(self):
        self.t = 1000.0

    def __call__(self):
        return self.t


# Rate limit

def test_burst_then_refused():
    limit = policy.RateLimit(burst=10, per_min=20, clock=Clock())
    for _ in range(10):
        limit.take("u1")
    with pytest.raises(policy.Refused, match="rate limited"):
        limit.take("u1")


def test_refills_over_time():
    clock = Clock()
    limit = policy.RateLimit(burst=10, per_min=20, clock=clock)
    for _ in range(10):
        limit.take("u1")
    clock.t += 3  # 20 a minute = one every 3 s
    limit.take("u1")
    with pytest.raises(policy.Refused):
        limit.take("u1")


def test_users_have_their_own_buckets():
    limit = policy.RateLimit(burst=2, per_min=20, clock=Clock())
    limit.take("u1"), limit.take("u1")
    limit.take("u2")
    with pytest.raises(policy.Refused):
        limit.take("u1")


def test_baseline_burst_is_mostly_refused():
    """Baseline B5 sent 40 calls in 0.6 s and all got through."""
    clock = Clock()
    limit, ok = policy.RateLimit(clock=clock), 0
    for _ in range(40):
        clock.t += 0.015
        try:
            limit.take("u1")
            ok += 1
        except policy.Refused:
            pass
    assert ok == 10


# The OPA decision: fail closed

def test_allowed_call_passes():
    policy.decide(USER, "alert_summary", {"hours": 1}, post=allow)


def test_refusal_carries_the_reasons():
    deny = lambda body: {"result": {"allow": False, "reasons": ["a", "b"]}}
    with pytest.raises(policy.Refused, match="a; b"):
        policy.decide(USER, "alert_summary", {"hours": 0}, post=deny)


@pytest.mark.parametrize("reply", [
    {}, {"result": {}}, {"result": {"allow": "true"}}, {"result": {"allow": 1}}, None,
])
def test_malformed_answers_refuse(reply):
    with pytest.raises(policy.Refused):
        policy.decide(USER, "alert_summary", {"hours": 1}, post=lambda body: reply)


def test_no_opa_refuses():
    def down(body):
        raise ConnectionRefusedError()
    with pytest.raises(policy.Refused, match="unavailable"):
        policy.decide(USER, "alert_summary", {"hours": 1}, post=down)


def test_no_user_refused_before_anything_else():
    called = []
    with pytest.raises(policy.Refused, match="no signed-in user"):
        policy.check(None, "alert_summary", {}, limit=policy.RateLimit(),
                     post=lambda b: called.append(b))
    assert not called


def test_the_query_sent_to_opa():
    seen = []
    policy.check(USER, "ids_summary", {"hours": 2}, limit=policy.RateLimit(),
                 post=lambda b: seen.append(b) or allow(b))
    assert seen == [{"input": {"user": USER, "tool": "ids_summary", "args": {"hours": 2}}}]


# The socket client

class _Handler(BaseHTTPRequestHandler):
    reply, delay = {"result": {"allow": True, "reasons": []}}, 0

    def do_POST(self):
        self.server.seen = (self.path, json.loads(self.rfile.read(int(self.headers["Content-Length"]))))
        time.sleep(self.delay)
        body = json.dumps(self.reply).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        pass


class _UnixHTTPServer(HTTPServer):
    address_family = socket.AF_UNIX

    def server_bind(self):
        self.socket.bind(self.server_address)

    def get_request(self):
        conn, _ = self.socket.accept()
        return conn, ("local", 0)


@pytest.fixture
def fake_opa():
    d = tempfile.mkdtemp()
    path = os.path.join(d, "opa.sock")
    srv = _UnixHTTPServer(path, _Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield srv, path
    srv.shutdown()
    shutil.rmtree(d)


def test_socket_round_trip(fake_opa):
    srv, path = fake_opa
    reply = policy.opa_post({"input": {"tool": "x"}}, path=path)
    assert reply["result"]["allow"] is True
    assert srv.seen == (policy.DECISION_PATH, {"input": {"tool": "x"}})


def test_slow_opa_times_out_and_refuses(fake_opa, monkeypatch):
    srv, path = fake_opa
    monkeypatch.setattr(_Handler, "delay", 0.5)
    with pytest.raises(policy.Refused, match="unavailable"):
        policy.decide(USER, "alert_summary", {"hours": 1},
                      post=lambda b: policy.opa_post(b, path=path, timeout=0.1))


def test_missing_socket_refuses():
    with pytest.raises(policy.Refused, match="unavailable"):
        policy.decide(USER, "alert_summary", {"hours": 1},
                      post=lambda b: policy.opa_post(b, path="/nonexistent/opa.sock"))


# The server: every tool goes through the gate

def ctx(user):
    req = SimpleNamespace(scope={"state": {"user": user}} if user else {})
    return SimpleNamespace(request_context=SimpleNamespace(request=req))


def test_caller_read_from_the_request():
    assert server.caller(ctx(USER)) == USER
    assert server.caller(ctx(None)) is None
    assert server.caller(SimpleNamespace()) is None


def test_refused_call_never_runs_the_tool(monkeypatch):
    ran = []
    def refuse(user, name, args):
        raise policy.Refused("nope")
    monkeypatch.setattr(policy, "check", refuse)
    with pytest.raises(ToolError, match="refused: nope"):
        server.checked(ctx(USER), "alert_summary", {"hours": 1}, lambda h: ran.append(h), 1)
    assert not ran


def test_every_tool_is_gated(monkeypatch):
    seen = []
    def refuse(user, name, args):
        seen.append((name, sorted(args)))
        raise policy.Refused("nope")
    monkeypatch.setattr(policy, "check", refuse)
    c = ctx(USER)
    for call in (lambda: server.alert_summary(c),
                 lambda: server.search_alerts(c),
                 lambda: server.host_vulnerabilities(c, "pi3"),
                 lambda: server.ids_summary(c),
                 lambda: server.alert_by_id(c, "1.2")):
        with pytest.raises(ToolError):
            call()
    schemas = {t.name: sorted(t.input_schema["properties"])
               for t in asyncio.run(server.mcp.list_tools())}
    assert dict(seen) == schemas  # the policy sees exactly the arguments the model can send


# The policy's data matches the code

def test_policy_data_matches_the_tools():
    data = json.loads((ROOT / "policy" / "data.json").read_text())["lab_read"]
    assert sorted(data["hosts"]) == sorted(set(tools.HOSTS) | set(tools.ALIASES))
    schemas = {t.name: sorted(t.input_schema["properties"])
               for t in asyncio.run(server.mcp.list_tools())}
    assert {k: sorted(v["args"]) for k, v in data["tools"].items()} == schemas
    assert data["tools"]["host_vulnerabilities"]["args"]["min_severity"]["values"] == tools.SEVERITIES


# The real policy in a real OPA, when the binary is installed (it is in CI)

OPA = os.environ.get("OPA_BIN") or shutil.which("opa")


@pytest.mark.skipif(not OPA, reason="opa not installed")
def test_real_opa_server():
    d = tempfile.mkdtemp()
    path = os.path.join(d, "opa.sock")
    proc = subprocess.Popen([OPA, "run", "--server", "--addr", f"unix://{path}",
                             "--log-level", "error", str(ROOT / "policy")])
    try:
        for _ in range(100):
            if os.path.exists(path):
                break
            time.sleep(0.05)
        post = lambda b: policy.opa_post(b, path=path)
        policy.decide(USER, "search_alerts", {"hours": 24, "host": "honeypot", "rule_id": "",
                                              "min_level": 0, "srcip": "", "limit": 20}, post=post)
        with pytest.raises(policy.Refused, match="limit=500"):
            policy.decide(USER, "search_alerts", {"limit": 500}, post=post)
        with pytest.raises(policy.Refused, match="not in a group"):
            policy.decide({**USER, "groups": []}, "alert_summary", {"hours": 1}, post=post)
    finally:
        proc.terminate()
        proc.wait()
        shutil.rmtree(d)


# End to end: a real token, through the real MCP app over HTTP

def test_signed_in_user_reaches_the_gate(monkeypatch):
    import urllib.request
    import uvicorn
    from lab_read import auth
    from tests.test_auth import keys, token

    seen = []
    monkeypatch.setattr(policy, "check", lambda user, name, args: seen.append((user, name, args)))
    monkeypatch.setattr(tools, "ids_summary", lambda hours: {"ok": hours})
    app = auth.TokenAuth(server.mcp.streamable_http_app(stateless_http=True, json_response=True,
                                                        host="127.0.0.1"), keys=keys())
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    srv = uvicorn.Server(uvicorn.Config(app, log_level="error"))
    threading.Thread(target=srv.run, kwargs={"sockets": [sock]}, daemon=True).start()
    try:
        for _ in range(100):
            if srv.started:
                break
            time.sleep(0.05)
        body = {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                "params": {"name": "ids_summary", "arguments": {"hours": 3}}}
        req = urllib.request.Request(
            f"http://127.0.0.1:{port}/mcp", data=json.dumps(body).encode(), method="POST",
            headers={"Authorization": "Bearer " + token(), "Content-Type": "application/json",
                     "Accept": "application/json, text/event-stream",
                     "MCP-Protocol-Version": "2025-06-18"})
        reply = json.loads(urllib.request.urlopen(req, timeout=10).read())
    finally:
        srv.should_exit = True
        sock.close()
    assert not reply["result"].get("isError"), reply
    assert seen == [({"sub": "u1", "name": "admin", "groups": [auth.GROUP]},
                     "ids_summary", {"hours": 3})]

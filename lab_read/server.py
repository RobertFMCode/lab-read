"""MCP server (streamable HTTP) for Open WebUI, on localhost only.

Every request needs an OAuth access token Authentik issued for lab-read, for a
user in lab-read-users (auth.py), so neither another process on the PC nor a
token meant for another app can use the tools. Every tool call then passes the
per-user rate limit and the OPA policy (policy.py) before it runs, and every
decision, refused tokens included, gets a line in the audit log (audit.py).
"""
import os
import time

import uvicorn
from mcp.server.mcpserver import Context, MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from mcp.types import ToolAnnotations

from . import audit, auth, policy, tools

HOST = "127.0.0.1"
PORT = int(os.environ.get("LABREAD_PORT", "8765"))
READ_ONLY = ToolAnnotations(readOnlyHint=True, destructiveHint=False,
                            idempotentHint=True, openWorldHint=False)

mcp = MCPServer(
    "lab-read",
    instructions=("Read-only tools for the home lab's Wazuh alerts, vulnerabilities and "
                  "Suricata alerts. " + tools.NOTE),
)


def caller(ctx):
    """The signed-in user auth.TokenAuth put on this HTTP request, or None."""
    try:
        return ctx.request_context.request.scope.get("state", {}).get("user")
    except (AttributeError, ValueError):
        return None


def checked(ctx, name, args, fn, *call_args):
    """Gate a tool call (rate limit, then policy), then run it. A refusal or a
    rejected input goes back to the model as a plain reason. Each call gets one
    audit line, whatever happens to it."""
    user, start = caller(ctx), time.monotonic()
    ms = lambda: (time.monotonic() - start) * 1000
    try:
        policy.check(user, name, args)
    except policy.Refused as e:
        audit.call(user, name, args, e.kind, reason=str(e), ms=ms())
        raise ToolError(f"refused: {e}") from None
    try:
        result = fn(*call_args)
    except ValueError as e:
        audit.call(user, name, args, "rejected_input", reason=str(e), ms=ms())
        raise ToolError(f"rejected input: {e}") from None
    except Exception as e:
        audit.call(user, name, args, "allowed", reason=type(e).__name__, outcome="error", ms=ms())
        raise
    audit.call(user, name, args, "allowed", outcome="ok", ms=ms())
    return result


@mcp.tool(annotations=READ_ONLY)
def alert_summary(ctx: Context, hours: int = 24) -> dict:
    """Summarize Wazuh alerts from the last `hours` (1-168): counts by rule and host,
    the overall severity, and every alert at level 12 or higher."""
    return checked(ctx, "alert_summary", {"hours": hours}, tools.alert_summary, hours)


@mcp.tool(annotations=READ_ONLY)
def search_alerts(ctx: Context, hours: int = 24, host: str = "", rule_id: str = "",
                  min_level: int = 0, srcip: str = "", limit: int = 20) -> dict:
    """List the newest Wazuh alerts (up to 50) matching exact filters: host (agent
    name; "honeypot" means canary), rule_id, min_level (0-15), srcip, within the
    last `hours` (1-168). alert_summary's facts.lab_hosts says what each host is, each alert's src_is
    where its source address sits, and facts.reading_rule how to read both."""
    args = {"hours": hours, "host": host, "rule_id": rule_id, "min_level": min_level,
            "srcip": srcip, "limit": limit}
    return checked(ctx, "search_alerts", args, tools.search_alerts, hours, host or None,
                   rule_id or None, min_level, srcip or None, limit)


@mcp.tool(annotations=READ_ONLY)
def alert_by_id(ctx: Context, alert_id: str) -> dict:
    """One Wazuh alert from the last 24 hours by its alert id. Only the SOAR's
    triage account may use this; for anyone else it is refused."""
    return checked(ctx, "alert_by_id", {"alert_id": alert_id}, tools.alert_by_id, alert_id)


@mcp.tool(annotations=READ_ONLY)
def host_vulnerabilities(ctx: Context, host: str, min_severity: str = "High") -> dict:
    """Open CVEs on one lab host (agent name): counts by severity and the 50
    highest-scoring at or above min_severity (Low, Medium, High, Critical)."""
    return checked(ctx, "host_vulnerabilities", {"host": host, "min_severity": min_severity},
                   tools.host_vulnerabilities, host, min_severity)


@mcp.tool(annotations=READ_ONLY)
def ids_summary(ctx: Context, hours: int = 1) -> dict:
    """Summarize Suricata IDS alerts from the last `hours` (1-24): count per
    signature and the worst severity."""
    return checked(ctx, "ids_summary", {"hours": hours}, tools.ids_summary, hours)


def app():
    return auth.TokenAuth(mcp.streamable_http_app(stateless_http=True, json_response=True,
                                                  host=HOST), on_refused=audit.token)


def main():
    uvicorn.run(app(), host=HOST, port=PORT, log_level="info", proxy_headers=False,
                server_header=False)


if __name__ == "__main__":
    main()

"""Tiny client for agents: check before a tool runs, scan what it returns."""

import json
import urllib.request

URL = "http://127.0.0.1:8114"


class Blocked(PermissionError):
    """Raised when the firewall refuses a tool call."""



def _post(path, body):
    req = urllib.request.Request(
        URL + path, json.dumps(body).encode(), {"content-type": "application/json"}
    )
    return json.loads(urllib.request.urlopen(req, timeout=5).read())


def guard(tool, args, agent="agent"):
    """Check an outbound tool call against the policy; raise Blocked if it is refused."""
    ev = _post("/api/guard", {"tool": tool, "args": args, "agent": agent})
    if ev["decision"] != "allow":
        raise Blocked(f"{ev['decision']}: {'; '.join(ev['reasons'])}")
    return ev


def inspect(tool, content, agent="agent"):
    """Scan content returned by a tool and return it with secrets and PII redacted."""
    ev = _post("/api/inspect", {"tool": tool, "content": content, "agent": agent})
    return (
        content
        if ev["decision"] != "quarantine"
        else f"[Bulkhead quarantined output from {tool}: {ev['reasons'][0]}]"
    )

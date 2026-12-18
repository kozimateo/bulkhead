"""Tiny client for agents: check before a tool runs, scan what it returns."""
import json
import urllib.request

URL = "http://127.0.0.1:8114"


class Blocked(PermissionError): pass


def _post(path, body):
    req = urllib.request.Request(URL + path, json.dumps(body).encode(), {"content-type": "application/json"})
    return json.loads(urllib.request.urlopen(req, timeout=5).read())


def guard(tool, args, agent="agent"):
    ev = _post("/api/guard", dict(tool=tool, args=args, agent=agent))
    if ev["decision"] != "allow": raise Blocked(f"{ev['decision']}: {'; '.join(ev['reasons'])}")
    return ev


def inspect(tool, content, agent="agent"):
    ev = _post("/api/inspect", dict(tool=tool, content=content, agent=agent))
    return content if ev["decision"] != "quarantine" else f"[Bulkhead quarantined output from {tool}: {ev['reasons'][0]}]"

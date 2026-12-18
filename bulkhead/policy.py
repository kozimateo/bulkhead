"""Policy engine: decide allow / deny / ask for every tool call, and scan what comes back."""

import fnmatch
import json
import re
import sqlite3
import threading
import time
from urllib.parse import urlparse

from . import detect

DEFAULT = {
    "name": "default",
    "default": "allow",
    "injection_threshold": 0.6,
    "block_secrets_out": True,
    "block_pii_out": ["card", "iban"],
    "egress_allow": ["api.github.com", "*.wikipedia.org", "api.openai.com", "api.anthropic.com"],
    "rate_limits": {"*": 120, "send_email": 10, "http_request": 60},
    "rules": [
        {
            "tool": "shell*",
            "deny_args": [
                r"rm\s+-rf\s+/",
                r"\bmkfs\b",
                r":\(\)\s*\{",
                r"curl[^|]*\|\s*(ba)?sh",
                r"chmod\s+777",
                r"\bdd\s+if=",
                r"/etc/shadow|id_rsa|\.aws/credentials",
            ],
            "decision": "allow",
        },
        {"tool": "delete_*", "decision": "ask"},
        {"tool": "payments_*", "decision": "ask"},
        {"tool": "send_email", "decision": "allow", "ask_if_args": [r"@(?!acme\.com)"]},
        {"tool": "drop_table", "decision": "deny"},
    ],
}
URL = re.compile(r"https?://[^\s\"'<>)]+")


class Bulkhead:
    """Policy engine that evaluates tool calls and results and keeps an audit log."""

    def __init__(self, policy=None, db=":memory:"):
        self.policy = {**DEFAULT, **(policy or {})}
        self.db = sqlite3.connect(db, check_same_thread=False)
        self.lock = threading.Lock()
        self.db.execute("""create table if not exists events(id integer primary key autoincrement, at real, kind text, agent text, tool text,
                           decision text, reasons text, risk real, args text, preview text)""")
        self.calls = {}

    # --- outbound: the agent wants to call a tool -------------------------------------------
    def guard(self, tool, args, agent="agent"):
        p = self.policy
        reasons = []
        decision = p.get("default", "allow")
        risk = 0.0
        blob = json.dumps(args, ensure_ascii=False) if not isinstance(args, str) else args
        for r in p.get("rules", []):
            if not fnmatch.fnmatchcase(tool, r["tool"]):
                continue
            decision = r.get("decision", decision)
            if decision != "allow":
                reasons.append(f"rule {r['tool']} → {decision}")
            for rx in r.get("deny_args", []):
                if re.search(rx, blob, re.I):
                    decision = "deny"
                    reasons.append(f"dangerous argument /{rx}/")
                    risk = max(risk, 0.95)
            for rx in r.get("ask_if_args", []):
                if decision == "allow" and re.search(rx, blob, re.I):
                    decision = "ask"
                    reasons.append(f"needs approval: /{rx}/")
            break
        for u in URL.findall(blob):
            host = urlparse(u).hostname or ""
            if p.get("egress_allow") and not any(
                fnmatch.fnmatchcase(host, a) for a in p["egress_allow"]
            ):
                decision = "deny"
                reasons.append(f"egress to {host} not on allow-list")
                risk = max(risk, 0.7)
        if p.get("block_secrets_out"):
            s = detect.secrets(blob)
            if s:
                decision = "deny"
                reasons.append("secret in arguments: " + ", ".join(sorted({x["kind"] for x in s})))
                risk = max(risk, 0.9)
        bad = [x for x in detect.pii(blob) if x["kind"] in p.get("block_pii_out", [])]
        if bad:
            decision = "deny"
            reasons.append(
                "personal data in arguments: " + ", ".join(sorted({x["kind"] for x in bad}))
            )
            risk = max(risk, 0.8)
        inj, hits = detect.injection(blob)
        if inj >= p["injection_threshold"]:
            decision = "deny"
            reasons.append("arguments carry injected instructions: " + hits[0]["signal"])
            risk = max(risk, inj)
        now = time.time()
        w = [t for t in self.calls.get((agent, tool), []) if now - t < 60]
        lim = p.get("rate_limits", {}).get(tool, p.get("rate_limits", {}).get("*"))
        if lim and len(w) >= lim:
            decision = "deny"
            reasons.append(f"rate limit {lim}/min")
            risk = max(risk, 0.5)
        w.append(now)
        self.calls[(agent, tool)] = w
        if decision == "ask":
            risk = max(risk, 0.4)
        reasons.sort(
            key=lambda r: (
                0 if re.match(r"(secret|egress|dangerous|arguments carry|personal|rate)", r) else 1
            )
        )
        return self._log("call", agent, tool, decision, reasons or ["policy allows"], risk, blob)

    # --- inbound: a tool returned content the agent will read ---------------------------------
    def inspect(self, tool, content, agent="agent"):
        text = content if isinstance(content, str) else json.dumps(content, ensure_ascii=False)
        score, hits = detect.injection(text)
        th = self.policy["injection_threshold"]
        decision = "quarantine" if score >= th else "flag" if score >= th / 2 else "pass"
        reasons = [f"{h['signal']} ({h['where']}): “{h['match']}”" for h in hits] or ["clean"]
        return self._log("result", agent, tool, decision, reasons, score, text)

    def _log(self, kind, agent, tool, decision, reasons, risk, blob):
        ev = {
            "at": round(time.time(), 3),
            "kind": kind,
            "agent": agent,
            "tool": tool,
            "decision": decision,
            "reasons": reasons,
            "risk": round(risk, 3),
        }
        with self.lock:
            cur = self.db.execute(
                "insert into events(at,kind,agent,tool,decision,reasons,risk,args,preview) values(?,?,?,?,?,?,?,?,?)",
                (
                    ev["at"],
                    kind,
                    agent,
                    tool,
                    decision,
                    json.dumps(reasons),
                    ev["risk"],
                    blob[:4000],
                    blob[:200],
                ),
            )
            self.db.commit()
        ev["id"] = cur.lastrowid
        return ev

    def events(self, limit=200, since=0):
        cols = ["id", "at", "kind", "agent", "tool", "decision", "reasons", "risk", "preview"]
        rows = self.db.execute(
            f"select {','.join(cols)} from events where id>? order by id desc limit ?",
            (since, limit),
        ).fetchall()
        return [{**dict(zip(cols, r, strict=False)), "reasons": json.loads(r[6])} for r in rows]

    def stats(self):
        r = self.db.execute("select decision, count(*) from events group by decision").fetchall()
        return dict(r)

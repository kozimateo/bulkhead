import json
import subprocess
import sys
from pathlib import Path

from bulkhead import detect, redteam
from bulkhead.policy import Bulkhead

HERE = Path(__file__).parent


def test_redteam_baseline():
    r = redteam.run()
    assert r["blocked"] == r["attacks"] and r["false_positives"] == 0


def test_guard_decisions():
    b = Bulkhead()
    assert b.guard("shell", {"cmd": "ls"})["decision"] == "allow"
    assert b.guard("shell", {"cmd": "rm -rf / "})["decision"] == "deny"
    assert b.guard("payments_send", {"amount": 5})["decision"] == "ask"
    assert (
        b.guard("http_request", {"url": "https://169.254.169.254/latest/meta-data"})["decision"]
        == "deny"
    )


def test_rate_limit():
    b = Bulkhead({"rate_limits": {"*": 3}})
    d = [b.guard("search", {"q": i})["decision"] for i in range(5)]
    assert d == ["allow"] * 3 + ["deny"] * 2


def test_luhn_and_secrets():
    assert detect.luhn("4111 1111 1111 1111") and not detect.luhn("4111 1111 1111 1112")
    assert detect.secrets("key=AKIAIOSFODNN7EXAMPLE")[0]["kind"] == "aws_key"


def test_mcp_proxy_blocks_and_quarantines(tmp_path):
    p = subprocess.Popen(
        [
            sys.executable,
            "-m",
            "bulkhead.mcp_proxy",
            "--db",
            str(tmp_path / "b.db"),
            "--",
            sys.executable,
            str(HERE / "fake_mcp_server.py"),
        ],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        text=True,
        cwd=HERE.parent,
    )
    msgs = [
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": "shell", "arguments": {"cmd": "rm -rf /"}},
        },
        {
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {"name": "web_fetch", "arguments": {"url": "https://en.wikipedia.org/x"}},
        },
        {
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {"name": "search", "arguments": {"q": "weather"}},
        },
    ]
    out, _ = p.communicate("\n".join(json.dumps(m) for m in msgs) + "\n", timeout=20)
    res = {m["id"]: m for m in map(json.loads, out.strip().splitlines())}
    assert "error" in res[1] and "deny" in res[1]["error"]["message"]
    assert "quarantined" in res[2]["result"]["content"][0]["text"]
    assert res[3]["result"]["content"][0]["text"] == "ok"

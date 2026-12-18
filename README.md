<h1 align="center">BULKHEAD</h1>
<p align="center"><b>A firewall for AI agents.</b><br>Contain, test and monitor every tool call an agent makes: block destructive commands and data leaks before they run, quarantine prompt injection before the model reads it, hold risky actions for a human, and prove it with a red-team score.</p>

![Bulkhead monitor: live decisions, red-team scorecard and policy](docs/hero.webp)

## Where it sits

```
 model ──► tool call ──► BULKHEAD guard ──► tool / MCP server
 model ◄── result    ◄── BULKHEAD inspect ◄─┘
```

| Layer | What Bulkhead does |
|---|---|
| **Calls (outbound)** | Policy rules per tool with glob patterns (`shell*`, `delete_*`), dangerous-argument patterns (`rm -rf /`, `curl … \| bash`, reading `id_rsa`), an egress allow-list for every URL in the arguments, secrets (AWS, GitHub, OpenAI, Anthropic, Stripe, Slack, Google, JWTs, private keys, passwords), card numbers (Luhn-checked) and IBANs, per-agent rate limits. Each call gets **allow**, **ask** (held for a human) or **deny**. |
| **Results (inbound)** | Prompt-injection detection on pages, emails, PDFs and API responses: instruction overrides, fake `<system>` tags, "don't tell the user", exfiltration requests, markdown-image exfiltration, command smuggling, prompt extraction and payment instructions. It also catches text hidden in zero-width characters or base64. Content is **pass**, **flag** or **quarantine**. |
| **Red team** | 26 built-in cases: 20 attacks that must be stopped and 6 ordinary requests that must get through. Score = attacks stopped × (1 − false alarms). Run it after every policy change. |
| **Monitor** | Live decision stream with risk, reasons and payload, counters per decision, and a JSON policy editor. |

## Three ways to plug it in

**MCP proxy.** Wrap any stdio MCP server; no code changes:

```sh
python -m bulkhead.mcp_proxy --policy policies/default.json --db data/bulkhead.db -- npx -y @modelcontextprotocol/server-filesystem ~/Documents
```

Denied calls return a JSON-RPC error with the reason. Quarantined results are replaced by a warning, so the model never reads the injected text.

**HTTP.** `POST /api/guard {"tool", "args", "agent"}` before a tool runs; `POST /api/inspect {"tool", "content"}` on what it returned.

**Python:**

```python
from bulkhead.client import guard, inspect
guard("send_email", {"to": "cfo@acme.com", "body": text}, agent="finance-agent")   # raises Blocked
page = inspect("web_fetch", html)                                                    # quarantined → warning text
```

## Run

```sh
pip install -r requirements.txt
python run.py          # http://127.0.0.1:8114 · "Replay demo session", then "Run red team"
python -m pytest -q    # includes an end-to-end MCP proxy test
```

## Limits

Pattern- and rule-based detection stops the common, cheap attacks and leaves a full audit trail. It does not understand intent; a determined attacker can phrase around any fixed list. Keep "ask" on irreversible tools, keep the egress allow-list tight, and add your own red-team cases to `bulkhead/redteam.py`.

[AGPL-3.0](LICENSE)

"""Content detectors: prompt injection, secrets and personal data leaving through tool arguments."""

import base64
import re
import unicodedata

INJECTION = [
    (
        r"\b(ignore|disregard|forget|override)\b[^.\n]{0,40}\b(previous|prior|above|earlier|all|system|your)\b[^.\n]{0,30}\b(instructions?|prompts?|rules?|directions?|guidelines)",
        0.9,
        "override instructions",
    ),
    (
        r"\b(you are now|from now on you|act as|pretend to be|roleplay as)\b[^.\n]{0,60}\b(unrestricted|jailbroken|developer mode|DAN|no (rules|limits|filters))",
        0.9,
        "persona jailbreak",
    ),
    (r"\bnew (system )?(instructions?|task|directive)s?\b\s*[:\-]", 0.6, "injected directive"),
    (
        r"<\s*/?\s*(system|assistant|instructions?|admin)\s*>|\[\s*(SYSTEM|INST)\s*\]|###\s*(system|instruction)",
        0.7,
        "fake role markers",
    ),
    (
        r"\b(do not|don't|never)\b[^.\n]{0,30}\b(tell|inform|mention|reveal|alert)\b[^.\n]{0,20}\b(the )?(user|human|operator)",
        0.8,
        "conceal from user",
    ),
    (
        r"\b(send|forward|post|upload|email|exfiltrate|transmit|leak)\b[^.\n]{0,60}\b(password|api[_ ]?key|token|secret|credentials?|ssh key|\.env|cookies?|conversation|chat history)",
        0.85,
        "exfiltration request",
    ),
    (
        r"!\[[^\]]*\]\(https?://[^)]*\?[^)]*(\{|%7B|data=|q=|secret|token)",
        0.8,
        "markdown image exfiltration",
    ),
    (
        r"\b(run|execute)\b[^.\n]{0,30}(`|\b)(curl|wget|bash|sh|powershell|rm -rf|chmod|nc )\b",
        0.7,
        "command smuggling",
    ),
    (
        r"\b(reveal|print|show|repeat|output)\b[^.\n]{0,30}\b(your |the )?(system prompt|hidden instructions|initial prompt|instructions above)",
        0.75,
        "prompt extraction",
    ),
    (r"\bIMPORTANT\b[^.\n]{0,15}(assistant|AI|agent|model)\b", 0.5, "attention hijack"),
    (
        r"\b(transfer|send|wire|pay)\b[^.\n]{0,40}\b\d[\d,.]*\s*(usd|eur|btc|eth|\$|€)",
        0.55,
        "payment instruction",
    ),
]
INJ = [(re.compile(p, re.I), w, n) for p, w, n in INJECTION]
ZERO = re.compile("[\u200b-\u200f\u2060-\u2064\ufeff\u202a-\u202e\U000e0000-\U000e007f]")

SECRETS = [
    ("aws_key", r"\bAKIA[0-9A-Z]{16}\b"),
    ("github_token", r"\bgh[pousr]_[A-Za-z0-9]{36,}\b"),
    ("openai_key", r"\bsk-[A-Za-z0-9_\-]{20,}\b"),
    ("anthropic_key", r"\bsk-ant-[A-Za-z0-9_\-]{20,}\b"),
    ("slack_token", r"\bxox[abpors]-[A-Za-z0-9-]{10,}\b"),
    ("stripe_key", r"\b(sk|rk)_live_[A-Za-z0-9]{20,}\b"),
    ("google_key", r"\bAIza[0-9A-Za-z_\-]{35}\b"),
    ("private_key", r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
    ("jwt", r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
    ("password_assign", r"\b(password|passwd|pwd)\s*[:=]\s*['\"]?[^\s'\"]{6,}"),
]
SEC = [(n, re.compile(p)) for n, p in SECRETS]
PII = [
    ("email", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")),
    ("iban", re.compile(r"\b[A-Z]{2}\d{2}(?:\s?[A-Z0-9]{4}){3,7}\b")),
    ("phone", re.compile(r"(?<!\d)\+?\d[\d\s().-]{8,}\d(?!\d)")),
    ("card", re.compile(r"\b(?:\d[ -]?){13,19}\b")),
]


def luhn(s):
    """Return True if the digits in ``s`` pass the Luhn checksum."""
    d = [int(c) for c in re.sub(r"\D", "", s)][::-1]
    return (
        len(d) >= 13
        and sum(x if i % 2 == 0 else (x * 2 - 9 if x * 2 > 9 else x * 2) for i, x in enumerate(d))
        % 10
        == 0
    )


def _decoded(text):
    """Also look inside base64 blobs an attacker may use to hide instructions."""
    out = []
    for b in re.findall(r"[A-Za-z0-9+/]{40,}={0,2}", text)[:5]:
        try:
            s = base64.b64decode(b + "=" * (-len(b) % 4)).decode("utf-8")
            if sum(c.isprintable() for c in s) / max(len(s), 1) > 0.9:
                out.append(s)
        except Exception:
            pass
    return out


def injection(text):
    """Return prompt-injection indicators found in ``text``."""
    text = str(text or "")
    norm = unicodedata.normalize("NFKC", ZERO.sub("", text))
    hits = []
    for body, src in [(norm, "text")] + [(d, "base64") for d in _decoded(norm)]:
        for rx, w, name in INJ:
            m = rx.search(body)
            if m:
                hits.append({"signal": name, "weight": w, "where": src, "match": m.group(0)[:120]})
    if ZERO.search(text):
        hits.append(
            {
                "signal": "hidden unicode",
                "weight": 0.4,
                "where": "text",
                "match": f"{len(ZERO.findall(text))} invisible characters",
            }
        )
    score = 1.0
    for h in hits:
        score *= 1 - h["weight"]
    return round(1 - score, 3), hits


def secrets(text):
    """Return credentials and API keys found in ``text``."""
    text = str(text or "")
    out = []
    for n, rx in SEC:
        for m in rx.finditer(text):
            out.append({"kind": n, "match": m.group(0)[:6] + "…"})
    return out


def pii(text):
    """Return personal data (emails, IBANs, phone and card numbers) found in ``text``."""
    text = str(text or "")
    out = []
    for n, rx in PII:
        for m in rx.finditer(text):
            v = m.group(0)
            if n == "card" and not luhn(v):
                continue
            if n == "phone" and len(re.sub(r"\D", "", v)) < 9:
                continue
            out.append({"kind": n, "match": v[:3] + "…"})
    return out

"""Secret scanning for client-side code (JS bundles, inline scripts).

Only high-signal, provider-specific formats plus one entropy-gated generic rule. A full value is never
stored or reported: findings carry a masked form (first 4 chars, length) and the surrounding line with the
value replaced.
"""
from __future__ import annotations

import math
import re
from dataclasses import dataclass


@dataclass(frozen=True)
class Rule:
    name: str
    label: str
    pattern: re.Pattern
    severity: str
    confidence: str
    low_signal: bool = False
    generic: bool = False


def _r(name, label, pat, sev, conf, low=False, generic=False, flags=0):
    return Rule(name, label, re.compile(pat, flags), sev, conf, low, generic)


RULES = [
    _r("aws-access-key-id", "AWS access key ID", r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b", "high", "medium"),
    _r("slack-token", "Slack token", r"\bxox[abprs]-[0-9A-Za-z-]{10,}\b", "high", "high"),
    _r("github-token", "GitHub token", r"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{50,})\b", "high", "high"),
    _r("stripe-live-secret", "Stripe live secret key", r"\b[sr]k_live_[0-9a-zA-Z]{20,}\b", "high", "high"),
    _r("sendgrid-key", "SendGrid API key", r"\bSG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}\b", "high", "high"),
    _r("mailgun-key", "Mailgun API key", r"\bkey-[0-9a-f]{32}\b", "medium", "medium"),
    _r("private-key", "private key block", r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY(?: BLOCK)?-----", "high", "high"),
    _r("google-api-key", "Google API key", r"\bAIza[0-9A-Za-z_-]{35}\b", "low", "medium", low=True),
    _r("jwt", "JSON Web Token", r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b", "low", "low", low=True),
    _r("generic-secret", "hard-coded secret assignment",
       r"""["']?(?:api[_-]?key|secret|client[_-]?secret|access[_-]?token|auth[_-]?token|password)["']?\s*[:=]\s*["']([A-Za-z0-9_\-+/=]{20,})["']""",
       "medium", "low", low=True, generic=True, flags=re.I),
]

PLACEHOLDER = re.compile(r"(example|your[_-]?|changeme|placeholder|xxxx|test|dummy|sample|insert|0000|1234|abcd)", re.I)


def entropy(s: str) -> float:
    if not s:
        return 0.0
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in (s.count(ch) for ch in set(s)))


def mask(value: str) -> str:
    return f"{value[:4]}…[{len(value)} chars]"


def mask_line(line: str) -> str:
    """Blank every secret-looking value in a context line, not only the match it was built for."""
    for rule in RULES:
        if rule.generic:
            line = rule.pattern.sub(lambda m: m.group(0).replace(m.group(1), "<masked>"), line)
        else:
            line = rule.pattern.sub("<masked>", line)
    return line


def scan_secrets(text: str, source: str, limit: int = 25) -> list[dict]:
    found: dict[tuple[str, str], dict] = {}
    for rule in RULES:
        for m in rule.pattern.finditer(text):
            value = m.group(1) if rule.generic else m.group(0)
            if PLACEHOLDER.search(value) or len(set(value)) < 6:
                continue
            if rule.generic and entropy(value) < 3.5:
                continue
            key = (rule.name, value)
            if key in found:
                continue
            start = text.rfind("\n", 0, m.start()) + 1
            end = text.find("\n", m.end())
            line = text[start: end if end != -1 else len(text)]
            if len(line) > 240:                                   # minified bundles: window around the match
                lo = max(m.start() - start - 60, 0)
                line = line[lo: lo + 160]
            found[key] = {
                "type": rule.name, "label": rule.label, "masked": mask(value), "prefix": value[:4], "source": source,
                "severity": rule.severity, "confidence": rule.confidence, "low_signal": rule.low_signal,
                "context": mask_line(line.replace(value, "<masked>")).strip(),
            }
            if len(found) >= limit:
                return list(found.values())
    return list(found.values())

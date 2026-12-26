"""Webhook alerting: POSTs a small JSON summary to the researcher's OWN notification endpoint
when a run finds new leads. This deliberately does NOT go through ScopeGate or ScopedClient -
the destination is the researcher's own tooling (Slack/Discord/a ticketing webhook, their own
HTTP endpoint), not an in-scope target, so the hard-scope invariant that governs every request
to the program's assets does not apply to it. The payload is the same summary-level information
the report itself contains (titles, categories, severities, masked evidence counts) - never raw
secret values, which are never stored in full to begin with.
"""
from __future__ import annotations

import json
import urllib.error
import urllib.request

from .models import SEVERITIES


class WebhookError(RuntimeError):
    pass


def send_webhook(url: str, payload: dict, *, timeout: float = 8.0) -> None:
    data = json.dumps(payload, default=str).encode("utf-8")
    req = urllib.request.Request(url, data=data, method="POST",
                                 headers={"Content-Type": "application/json", "User-Agent": "bug-bounty-platform-webhook/1.0"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            if resp.status >= 300:
                raise WebhookError(f"webhook endpoint returned HTTP {resp.status}")
    except urllib.error.HTTPError as e:
        raise WebhookError(f"webhook endpoint returned HTTP {e.code}") from None
    except urllib.error.URLError as e:
        raise WebhookError(f"could not reach webhook endpoint: {e.reason}") from None


def build_payload(program: str, run_id: int | None, groups: list[dict], report_path: str | None) -> dict:
    new = [g for g in groups if g.get("is_new")]
    return {
        "program": program, "run_id": run_id, "new_findings": len(new),
        "by_severity": {s: sum(1 for g in new if g["severity"] == s) for s in reversed(SEVERITIES) if
                       sum(1 for g in new if g["severity"] == s)},
        "findings": [{"title": g["title"], "category": g["category"], "severity": g["severity"], "score": g["score"],
                     "group_id": g["group_id"], "affected": g["affected"][:5]} for g in new[:50]],
        "report": report_path,
    }

"""Part 5 - triage, deduplication and reporting.

Findings are deduplicated twice:
  * finding_id  = category + host + detail      (same issue re-detected on later runs -> one row, status kept)
  * group_id    = category + detail             (same issue on many hosts -> one report entry, many affected assets)
Everything exported is a lead for manual verification.
"""
from __future__ import annotations

import json
from collections import defaultdict

from .models import SEVERITIES, cvss_like_score, sev_rank
from .scope import Policy
from .store import SUPPRESSED_STATUSES, Store
from .util import utcnow

VERIFY_NOTES = {
    "cors": "Confirm the endpoint returns sensitive, user-specific data when requested with a logged-in victim's session, "
            "and that a credentialed cross-origin read actually succeeds in a browser. Reflected origins on public data are not reportable.",
    "exposure.env": "Values are redacted in this report. Confirm manually that the keys are real and sensitive. Do not use any "
                    "credential you find; stop and report.",
    "exposure.git": "Confirm repository contents are retrievable and what they contain. Do not mirror the repository; the minimum "
                    "needed to prove exposure is enough.",
    "exposure": "Confirm the content is real, sensitive and not intentionally public.",
    "headers": "Programs commonly list missing headers as non-qualifying. Report only with a demonstrated, concrete impact.",
    "cookies": "Confirm the cookie carries authentication state. Missing flags on analytics or preference cookies are not an issue.",
    "tls": "Cross-check with an independent scanner (testssl.sh, SSL Labs) before reporting.",
    "content": "A discovered path only proves it exists. Open it, check what it exposes without authentication, and avoid any action on it.",
    "secrets": "Do not use or test the credential against the provider. Confirm it is a real secret and not a public identifier "
               "(e.g. a referrer-restricted Maps key), then report the exposure. The full value was never stored here.",
    "takeover": "Check the provider's current claim rules (can-i-take-over-xyz); many now block claiming. Do not register or "
                "claim the resource unless the program explicitly permits it. DNS records plus the provider's unclaimed page are the usual proof.",
    "transport": "Confirm in a browser and check whether HSTS or a CDN rule covers this host.",
    "crawl.form-post": "Never submitted by this platform. Open the form in a browser and judge by hand whether the action "
                       "it performs is worth testing, and only with data you're authorized to use.",
    "crawl.source-map": "Confirm the map is reachable without authentication and actually resolves original source, then "
                        "check whether any recovered secret is live before reporting it; the full value was never stored here.",
    "crawl": "This was observed by a headless browser rendering the page, not inferred. Confirm manually before reporting.",
    "redirect.open": "Confirm the redirect target is used unvalidated and think through actual impact (phishing landing page, "
                     "OAuth/token leakage via Referer, SSRF chaining). Many programs rate a bare open redirect as low/informational.",
    "csrf.no-token-field": "Absence of a token field is not proof of a missing protection - check response headers/cookies for "
                           "SameSite, and confirm the request actually succeeds cross-site before reporting.",
    "cloud.bucket-reference": "A reference alone proves nothing. If in scope, confirm the bucket is actually readable/listable "
                              "without credentials; if not in scope, this is context for the program, not a finding on its own.",
    "cloud.bucket-exposed": "Confirm the listing is current and the bucket is owned by this program, then check what the listed "
                            "objects actually expose before reporting; do not download or modify objects beyond what's needed to prove it.",
    "cve.known-version": "A version string is not proof a CVE applies. Confirm the exact patch level, build configuration and that "
                         "the vulnerable code path is actually reachable before reporting anything.",
    "authbypass.header": "A status change is a lead, not proof. Confirm the bypassed response actually discloses the protected "
                         "content (not just a different error/default page) before reporting.",
    "authbypass.profile-diff": "Byte-identical responses can mean the content is simply public. Confirm the data is supposed to be "
                               "user-specific and that no authorization check was skipped, not just that the bytes matched.",
    "authbypass": "Confirm manually with the program's own test accounts before reporting; a header or profile diff is a starting point, not a result.",
}


def verify_note(category: str) -> str:
    best = max((k for k in VERIFY_NOTES if category == k or category.startswith(k + ".") or category.startswith(k)),
               key=len, default=None)
    return VERIFY_NOTES.get(best, "Verify manually and check the program's rules before submitting.")


def build_groups(store: Store, *, include_suppressed: bool = False, min_severity: str = "info",
                 run_id: int | None = None) -> list[dict]:
    rows = store.findings(min_severity=min_severity,
                          exclude_statuses=() if include_suppressed else SUPPRESSED_STATUSES)
    buckets: dict[str, list[dict]] = defaultdict(list)
    for f in rows:
        buckets[f["group_id"]].append(f)
    groups = []
    for gid, items in buckets.items():
        items.sort(key=lambda f: (-sev_rank(f["severity"]), f["host"]))
        rep = items[0]
        statuses = {f["status"] for f in items}
        low_signal = all(f["low_signal"] for f in items)
        groups.append({
            "group_id": gid, "category": rep["category"], "title": rep["title"], "severity": rep["severity"],
            "confidence": rep["confidence"], "low_signal": low_signal,
            "score": cvss_like_score(rep["severity"], rep["confidence"], low_signal),
            "status": statuses.pop() if len(statuses) == 1 else "new",
            "affected": sorted({f["asset"] for f in items}), "finding_ids": [f["finding_id"] for f in items],
            "detail": rep["detail"], "reproduction": rep["reproduction"], "evidence_ids": rep["evidence_ids"],
            "first_seen": min(f["first_seen"] for f in items),
            "is_new": any(run_id is not None and f["first_run"] == run_id for f in items),
            "seen_runs": max(f["seen_count"] for f in items), "verify": verify_note(rep["category"]),
        })
    groups.sort(key=lambda g: (-g["score"], g["low_signal"], g["category"]))
    return groups


def submission_draft(g: dict) -> str:
    """A HackerOne-style single-finding report draft: a starting point the researcher edits
    and reviews before submitting - never generated to be sent as-is."""
    steps = "\n".join(f"{i}. {r}" for i, r in enumerate(g["reproduction"], 1)) if g["reproduction"] else \
        "1. (fill in - no automated reproduction command was captured for this lead)"
    affected = "\n".join(f"- {a}" for a in g["affected"][:15])
    return "\n".join([
        f"## Title", "", f"{g['title']} ({g['category']})", "",
        "## Summary", "", g["detail"], "",
        "## Severity (reporter estimate, NOT a submission)", "",
        f"{g['severity'].title()} / confidence {g['confidence']} / convenience score {g['score']}/10 "
        "- re-score using the program's own CVSS calculator or rubric before submitting.", "",
        "## Affected asset(s)", "", affected, "",
        "## Steps To Reproduce", "", steps, "",
        "## Impact", "", "(fill in: what a real attacker gains, and why it matters for this program - "
        "do not submit with this placeholder left in place)", "",
        "## Supporting material", "", f"Evidence IDs: {', '.join(str(e) for e in g['evidence_ids'][:5]) or '(none captured)'}", "",
        "---", f"_Draft generated by bug-bounty-platform. {g['verify']}_",
    ])


def _evidence_blocks(store: Store, ids: list[int], limit: int = 2) -> list[dict]:
    return [{"id": e["id"], "check": e["check_name"], "url": e["url"], "request": e["request_text"],
             "status": e["status"], "response_head": e["response_head"], "body": e["body_snippet"]}
            for e in store.get_evidence(ids[:limit])]


def summary(store: Store, groups: list[dict]) -> dict:
    by_sev = {s: sum(1 for g in groups if g["severity"] == s) for s in reversed(SEVERITIES)}
    return {"groups": len(groups), "findings": sum(len(g["finding_ids"]) for g in groups), "by_severity": by_sev,
            "priority": sum(1 for g in groups if not g["low_signal"] or sev_rank(g["severity"]) >= 2),
            "assets": store.counts(), "traffic": store.audit_counts()}


def render_json(store: Store, policy: Policy, groups: list[dict]) -> str:
    out = []
    for g in groups:
        item = {k: g[k] for k in ("group_id", "category", "title", "severity", "confidence", "score", "low_signal",
                                  "status", "affected", "detail", "reproduction", "verify", "first_seen", "is_new")}
        item["finding_ids"] = g["finding_ids"]
        item["evidence"] = _evidence_blocks(store, g["evidence_ids"])
        if not g["low_signal"] or sev_rank(g["severity"]) >= 2:
            item["submission_draft"] = submission_draft(g)
        out.append(item)
    return json.dumps({"program": policy.program, "generated": utcnow(), "disclaimer": "Automated leads; verify manually.",
                       "summary": summary(store, groups), "findings": out}, indent=2)


def _fence(text: str) -> str:
    return "````\n" + (text or "").rstrip() + "\n````"


def render_markdown(store: Store, policy: Policy, groups: list[dict]) -> str:
    s = summary(store, groups)
    lines = [f"# Bug bounty leads: {policy.program}", "",
             f"Generated {utcnow()} | {s['groups']} issue groups from {s['findings']} findings", "",
             "> **Everything below is an automated lead, not a confirmed vulnerability.** Verify each item manually, "
             "check the program's list of non-qualifying issues, and never access data beyond what is needed to prove impact.",
             "", "## Summary", "", "| Severity | Groups |", "|---|---|"]
    lines += [f"| {sev} | {n} |" for sev, n in s["by_severity"].items() if n]
    priority = [g for g in groups if not g["low_signal"] or sev_rank(g["severity"]) >= 2]
    low = [g for g in groups if g not in priority]

    lines += ["", f"## Priority leads ({len(priority)})", ""]
    if not priority:
        lines.append("_None this run._")
    for i, g in enumerate(priority, 1):
        new = " **[NEW]**" if g["is_new"] else ""
        lines += [f"### {i}. [{g['severity'].upper()}] {g['title']}{new}", "",
                  f"- **Group:** `{g['group_id']}`  |  **Category:** `{g['category']}`  |  **Confidence:** {g['confidence']}  "
                  f"|  **Score:** {g['score']}/10  |  **Status:** {g['status']}",
                  f"- **Affected ({len(g['affected'])}):** " + ", ".join(f"`{a}`" for a in g["affected"][:15])
                  + (f" ... +{len(g['affected']) - 15} more" if len(g["affected"]) > 15 else ""),
                  "", g["detail"], "", f"**Verify manually:** {g['verify']}", ""]
        if g["reproduction"]:
            lines += ["**Reproduction**", "", _fence("\n".join(g["reproduction"])), ""]
        for ev in _evidence_blocks(store, g["evidence_ids"]):
            lines += [f"**Evidence #{ev['id']}** ({ev['check']})", "", _fence(ev["request"]), "",
                      _fence(ev["response_head"] + ("\n\n" + ev["body"] if ev["body"] else "")), ""]
        lines += ["<details><summary>Submission draft</summary>", "", _fence(submission_draft(g)), "</details>", ""]

    lines += ["", f"## Low-signal and informational ({len(low)})", "",
              "Commonly non-qualifying. Listed for completeness and to chain with other findings.", ""]
    if low:
        lines += ["| Severity | Issue | Affected | Group |", "|---|---|---|---|"]
        lines += [f"| {g['severity']} | {g['title']} | {len(g['affected'])} | `{g['group_id']}` |" for g in low]
    else:
        lines.append("_None._")

    a, t = s["assets"], s["traffic"]
    lines += ["", "## Coverage", "",
              f"- Hosts: {a.get('host', 0)}, live services: {a.get('live_services', 0)}, historical URLs: {a.get('url', 0)}, endpoints: {a.get('endpoint', 0)}",
              f"- Requests sent: {t.get('request', 0)}, TLS probes: {t.get('tls_probe', 0)}",
              f"- Blocked by scope policy: {t.get('denied', 0)} requests, {t.get('denied_ip', 0)} resolved addresses, "
              f"{t.get('blocked_redirect', 0)} redirects", "",
              "Mark leads once reviewed: `bug-bounty mark POLICY <group-or-finding-id> false_positive|duplicate|submitted|resolved`.", ""]
    return "\n".join(lines)

"""Informational, offline CVE/EOL correlation.

Deliberately NOT an exploit engine: this makes no network request, confirms nothing, and never
generates a payload. It only flags that a fingerprinted "product/version" STRING falls below a
small, curated table of known-bad baselines, so a human knows which vendor advisory to go read
and confirm by hand (exact patch level and build configuration decide whether a CVE really
applies - a version-string match alone never does). The table is kept deliberately small and
well-known; turning this into a comprehensive NVD mirror would recreate exactly the nuclei-style
"CVE in, exploit out" engine this platform's design declines to build.
"""
from __future__ import annotations

import re
from dataclasses import dataclass

VERSION_RE = re.compile(r"(\d+(?:\.\d+){1,3})")


def _v(s: str) -> tuple[int, ...]:
    return tuple(int(p) for p in s.split("."))


def _lt(a: tuple[int, ...], b: tuple[int, ...]) -> bool:
    n = max(len(a), len(b))
    return (a + (0,) * n)[:n] < (b + (0,) * n)[:n]


@dataclass(frozen=True)
class Entry:
    product: re.Pattern
    below: str          # exclusive upper bound: flagged if the detected version sorts below this
    cve: str
    note: str
    severity: str = "medium"


TABLE = [
    Entry(re.compile(r"\bnginx\b", re.I), "1.21.0", "CVE-2021-23017",
         "nginx resolver off-by-one write (only reachable if the DNS resolver directive is enabled).", "high"),
    Entry(re.compile(r"\bapache httpd\b", re.I), "2.4.50", "CVE-2021-41773 / CVE-2021-42013",
         "Apache HTTP Server path traversal / RCE, configuration-dependent (cgi-alias must be enabled for RCE).", "critical"),
    Entry(re.compile(r"\bphp\b", re.I), "7.4.0", "end-of-life",
         "PHP versions before 7.4 are end-of-life and receive no security patches from php.net.", "medium"),
    Entry(re.compile(r"\bphp\b", re.I), "8.1.0", "CVE-2021-21703",
         "PHP-FPM local privilege escalation; depends on pool/environment configuration.", "medium"),
    Entry(re.compile(r"\bopenssh\b", re.I), "8.5", "CVE-2021-28041", "OpenSSH ssh-agent double-free.", "medium"),
    Entry(re.compile(r"\bexpress\b", re.I), "4.17.3", "CVE-2022-24999",
         "Express (via qs) prototype pollution through query-string parsing.", "medium"),
    Entry(re.compile(r"\bwordpress\b", re.I), "5.8.3", "multiple (see wordpress.org/news/category/security)",
         "WordPress core releases before 5.8.3 fix several reported issues; installed plugins/themes matter at least as much.", "medium"),
    Entry(re.compile(r"\bdrupal\b", re.I), "9.2.10", "contrib-dependent (see drupal.org/security)",
         "Drupal core/contrib security advisories apply below this baseline; confirm against the specific advisory.", "medium"),
    Entry(re.compile(r"\biis\b", re.I), "10.0", "end-of-life Windows Server release",
         "IIS versions below 10 ship with Windows Server releases that are themselves end-of-life.", "low"),
    Entry(re.compile(r"\btomcat\b", re.I), "9.0.62", "CVE-2022-23181",
         "Tomcat local privilege escalation via insecure CATALINA_HOME permissions (install-dependent).", "medium"),
]


def correlate(tech: list[str]) -> list[dict]:
    out, seen = [], set()
    for t in tech:
        m = VERSION_RE.search(t)
        if not m:
            continue
        try:
            vt = _v(m.group(1))
        except ValueError:
            continue
        for e in TABLE:
            if not e.product.search(t) or not _lt(vt, _v(e.below)):
                continue
            key = (t, e.cve)
            if key in seen:
                continue
            seen.add(key)
            out.append({"tech": t, "version": m.group(1), "cve": e.cve, "note": e.note, "severity": e.severity})
    return out

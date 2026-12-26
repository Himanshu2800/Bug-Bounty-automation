"""Turn a program's published scope (pasted text, CSV, or a platform's JSON export) into policy YAML
in_scope/out_of_scope lists. This never fetches anything itself: give it a file, or pipe a page's text in,
since platform scope pages usually require login and this tool does not automate that.

Recognises:
  * HackerOne structured_scopes JSON export (asset_identifier, eligible_for_submission, asset_type)
  * Bugcrowd CSV/JSON export (target, in_scope columns) and its plain "Target | Type | In Scope" tables
  * Intigriti JSON export (domains[].endpoint, tiers)
  * A plain text/Markdown scope table or list: lines or table rows naming a domain/URL/CIDR, with an
    "out of scope" / "excluded" section or column treated as such.
"""
from __future__ import annotations

import csv
import io
import json
import re
from dataclasses import dataclass, field

from .scope import PolicyError, parse_rule

HOST_RE = re.compile(r"^(?:\*\.)?[A-Za-z0-9][A-Za-z0-9.-]*\.[A-Za-z]{2,}(?::\d+)?(?:/\S*)?$")
CIDR_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}/\d{1,2}$")
URL_RE = re.compile(r"^https?://\S+$", re.I)
OOS_HEADING = re.compile(r"out[\s-]*of[\s-]*scope|excluded|not\s+in\s+scope", re.I)
NEGATED_PREFIX = re.compile(r"^\s*[-x✗]\s*")


@dataclass
class ImportResult:
    program: str
    in_scope: list[str] = field(default_factory=list)
    out_of_scope: list[str] = field(default_factory=list)
    skipped: list[str] = field(default_factory=list)       # lines/rows that looked like scope but didn't validate
    ignored_types: set = field(default_factory=set)        # asset types we deliberately don't import (mobile, *, etc.)


def _clean(token: str) -> str:
    return token.strip().strip("`\"'").rstrip(",;").strip()


def _classify(candidate: str, result: ImportResult, *, out_of_scope: bool, source: str) -> None:
    """Validates the candidate as the kind of rule it would actually become (an allow rule is held to the
    stricter wildcard-breadth check; a deny rule is not), so a too-broad entry is skipped rather than silently
    turned into the opposite kind of rule from what the source intended."""
    c = _clean(candidate)
    if not c or c in ("*", "**"):
        return
    try:
        parse_rule(c, deny=out_of_scope)
        (result.out_of_scope if out_of_scope else result.in_scope).append(c)
    except PolicyError:
        result.skipped.append(f"{source}: {candidate!r}")


# --- platform JSON exports -------------------------------------------------------------------------

def _is_mobile_or_other(asset_type: str) -> bool:
    return bool(re.search(r"android|ios|mobile|executable|hardware|other|source\s*code|physical|smart"
                         r"|google.?play|apple.?store|app.?id|testflight|smart.?contract|ai.?model|\bdevice\b",
                         asset_type, re.I))


def _from_hackerone(doc: dict, result: ImportResult) -> bool:
    scopes = doc.get("structured_scopes") or (doc.get("data") or {}).get("structured_scopes") if isinstance(doc, dict) else None
    if scopes is None and isinstance(doc, list):
        scopes = doc
    if not isinstance(scopes, list) or not scopes:
        return False
    for row in scopes:
        if not isinstance(row, dict) or "asset_identifier" not in row:
            return False
        atype = str(row.get("asset_type", ""))
        if _is_mobile_or_other(atype):
            result.ignored_types.add(atype)
            continue
        eligible = row.get("eligible_for_submission", row.get("eligible_for_bounty", True))
        _classify(row["asset_identifier"], result, out_of_scope=not eligible, source="hackerone")
    return True


def _from_intigriti(doc: dict, result: ImportResult) -> bool:
    domains = doc.get("domains") if isinstance(doc, dict) else None
    if not isinstance(domains, list) or not domains:
        return False
    for row in domains:
        if not isinstance(row, dict) or "endpoint" not in row:
            return False
        tier = str(row.get("tier", row.get("type", "")))
        if _is_mobile_or_other(tier):
            result.ignored_types.add(tier)
            continue
        oos = str(row.get("tier", "")).lower() in ("out of scope", "oos") or row.get("outOfScope") is True
        _classify(row["endpoint"], result, out_of_scope=oos, source="intigriti")
    return True


def _from_bugcrowd(doc, result: ImportResult) -> bool:
    rows = doc.get("targets") if isinstance(doc, dict) else doc
    if not isinstance(rows, list) or not rows:
        return False
    for row in rows:
        if not isinstance(row, dict):
            return False
        target = row.get("target") or row.get("name") or row.get("uri")
        if target is None:
            return False
        atype = str(row.get("type", row.get("category", "")))
        if _is_mobile_or_other(atype):
            result.ignored_types.add(atype)
            continue
        in_scope = row.get("in_scope", True)
        _classify(target, result, out_of_scope=not in_scope, source="bugcrowd")
    return True


_JSON_IMPORTERS = (_from_hackerone, _from_intigriti, _from_bugcrowd)


def _try_json(text: str, result: ImportResult) -> bool:
    try:
        doc = json.loads(text)
    except ValueError:
        return False
    return any(fn(doc, result) for fn in _JSON_IMPORTERS)


# --- CSV ---------------------------------------------------------------------------------------

def _try_csv(text: str, result: ImportResult) -> bool:
    sniff = text[:4096]
    if "," not in sniff and "\t" not in sniff:
        return False
    try:
        dialect = csv.Sniffer().sniff(sniff, delimiters=",\t;")
    except csv.Error:
        dialect = csv.excel
    rows = list(csv.reader(io.StringIO(text), dialect))
    if len(rows) < 2:
        return False
    header = [h.strip().lower() for h in rows[0]]
    target_col = next((i for i, h in enumerate(header) if h in ("target", "asset", "domain", "scope", "uri", "url")), None)
    if target_col is None:
        return False
    type_col = next((i for i, h in enumerate(header) if h in ("type", "category", "asset_type")), None)
    scope_col = next((i for i, h in enumerate(header) if h in ("in_scope", "in scope", "scope", "eligible")), None)
    found = False
    for row in rows[1:]:
        if target_col >= len(row) or not row[target_col].strip():
            continue
        if type_col is not None and type_col < len(row) and _is_mobile_or_other(row[type_col]):
            result.ignored_types.add(row[type_col])
            continue
        oos = False
        if scope_col is not None and scope_col < len(row):
            oos = row[scope_col].strip().lower() in ("no", "false", "0", "out of scope", "oos", "n")
        _classify(row[target_col], result, out_of_scope=oos, source="csv")
        found = True
    return found


# --- plain text / Markdown tables and lists -----------------------------------------------------

_ROW_RE = re.compile(r"\|?\s*([^|]+?)\s*(?:\|\s*([^|]*?)\s*)?(?:\|\s*([^|]*?)\s*)?\|?\s*$")


def _try_text(text: str, result: ImportResult) -> None:
    out_mode = False
    for line in text.splitlines():
        line = line.strip()
        if not line or set(line) <= {"-", "|", " ", ":"}:
            continue
        if OOS_HEADING.search(line) and len(line) < 60:
            out_mode = True
            continue
        if re.match(r"^#{1,6}\s", line) and not OOS_HEADING.search(line):
            out_mode = False                                 # a new, differently-named heading ends the OOS section
        cells = [c.strip() for c in line.split("|")] if "|" in line else [line]
        cells = [c for c in cells if c]
        candidate = None
        row_oos = out_mode
        for c in cells:
            c2 = NEGATED_PREFIX.sub("", c)
            if c2.lower() in ("yes", "y", "true", "no", "n", "false", "in scope", "out of scope"):
                row_oos = row_oos or c2.lower() in ("no", "n", "false", "out of scope")
                continue
            if HOST_RE.match(c2) or CIDR_RE.match(c2) or URL_RE.match(c2):
                candidate = c2
        if candidate is None:
            m = re.search(r"(\*?\.?[A-Za-z0-9][\w.-]*\.[A-Za-z]{2,}(?:/\S*)?|\d{1,3}(?:\.\d{1,3}){3}/\d{1,2}|https?://\S+)", line)
            if m:
                candidate = m.group(1)
        if candidate:
            _classify(candidate, result, out_of_scope=row_oos, source="text")


def parse_scope_text(text: str, program: str = "Imported program") -> ImportResult:
    result = ImportResult(program=program)
    if not _try_json(text, result) and not _try_csv(text, result):
        _try_text(text, result)
    seen_in, seen_out = set(), set()
    result.in_scope = [x for x in result.in_scope if not (x in seen_in or seen_in.add(x))]
    result.out_of_scope = [x for x in result.out_of_scope if not (x in seen_out or seen_out.add(x))]
    result.in_scope = [x for x in result.in_scope if x not in result.out_of_scope]
    return result


def to_policy_yaml(result: ImportResult, *, headers: dict | None = None) -> str:
    lines = [f"program: {result.program}", "", "in_scope:"]
    lines += [f"  - \"{x}\"" if "*" in x else f"  - {x}" for x in result.in_scope] or ["  []"]
    lines += ["", "out_of_scope:"]
    lines += [f"  - \"{x}\"" if "*" in x else f"  - {x}" for x in result.out_of_scope] or ["  []"]
    lines += ["", "rate_limit:", "  requests_per_second: 2", "  per_host_requests_per_second: 1", "",
             "headers:", f"  X-Bug-Bounty: {(headers or {}).get('handle', 'your-handle')}"]
    return "\n".join(lines) + "\n"

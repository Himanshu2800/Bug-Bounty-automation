"""SQLite state store: assets, change tracking, evidence, findings, audit log.

Stage hashes implement "only inspect what is new or changed": a service is pending for a
stage when the probe signature it last processed differs from its current probe signature.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import sqlite3
import threading
from pathlib import Path

from .models import Finding, sev_rank
from .util import utcnow
from .database import DatabaseConnection

SUPPRESSED_STATUSES = ("false_positive", "duplicate", "accepted_risk", "submitted", "resolved")
STATUSES = ("new", "triaged") + SUPPRESSED_STATUSES

_SCHEMA = """
CREATE TABLE IF NOT EXISTS runs(id INTEGER PRIMARY KEY, program TEXT, policy_digest TEXT, started TEXT, finished TEXT, summary TEXT);
CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY, ts TEXT, run_id INTEGER, event TEXT, method TEXT, url TEXT, ip TEXT, status TEXT, reason TEXT);
CREATE TABLE IF NOT EXISTS assets(
  id INTEGER PRIMARY KEY, kind TEXT NOT NULL, value TEXT NOT NULL, host TEXT,
  first_seen TEXT, last_seen TEXT, first_run INTEGER, last_run INTEGER,
  sources TEXT DEFAULT '[]', live INTEGER DEFAULT 0,
  probe_json TEXT, probe_hash TEXT, fp_json TEXT, fp_hash TEXT, chk_hash TEXT,
  risk_score REAL DEFAULT 0, tags TEXT DEFAULT '[]',
  UNIQUE(kind, value));
CREATE INDEX IF NOT EXISTS idx_assets_host ON assets(host);
CREATE TABLE IF NOT EXISTS events(id INTEGER PRIMARY KEY, ts TEXT, run_id INTEGER, asset_id INTEGER, event TEXT, detail TEXT);
CREATE TABLE IF NOT EXISTS evidence(id INTEGER PRIMARY KEY, ts TEXT, run_id INTEGER, check_name TEXT, url TEXT, method TEXT,
  request_text TEXT, status INTEGER, response_head TEXT, body_snippet TEXT);
CREATE TABLE IF NOT EXISTS findings(
  finding_id TEXT PRIMARY KEY, group_id TEXT, category TEXT, title TEXT, severity TEXT, confidence TEXT,
  host TEXT, asset TEXT, detail TEXT, key_detail TEXT, evidence_ids TEXT, reproduction TEXT, low_signal INTEGER, extra TEXT,
  status TEXT DEFAULT 'new', note TEXT, first_seen TEXT, last_seen TEXT, first_run INTEGER, last_run INTEGER,
  seen_count INTEGER DEFAULT 1);
CREATE INDEX IF NOT EXISTS idx_findings_group ON findings(group_id);
"""


def _loads(s, default):
    try:
        return json.loads(s) if s else default
    except (TypeError, ValueError):
        return default


class Store:
    def __init__(self, path: str | Path):
        self.path = str(path)
        database_url = os.environ.get("BB_DATABASE_URL") or os.environ.get("DATABASE_URL")
        if self.path != ":memory:":
            Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        schema = "bb_program_default"
        path_parts = Path(self.path).parts
        if "programs" in path_parts:
            index = path_parts.index("programs")
            if index + 1 < len(path_parts):
                program_slug = path_parts[index + 1]
                safe_slug = re.sub(r"[^a-zA-Z0-9_]", "_", program_slug)[:40] or "program"
                suffix = hashlib.sha256(program_slug.encode("utf-8")).hexdigest()[:8]
                namespace = "guest" if "guest" in path_parts[:index] else ""
                schema = f"bbp_{namespace}_{safe_slug}_{suffix}" if namespace else f"bbp_{safe_slug}_{suffix}"
        self._db = DatabaseConnection(database_url or self.path, schema=schema)
        self._db.row_factory = sqlite3.Row
        self._lock = threading.RLock()
        with self._lock:
            if not self._db.is_postgres and self.path != ":memory:":
                self._db.execute("PRAGMA journal_mode=WAL")
            self._db.executescript(_SCHEMA)
            self._db.commit()

    def close(self) -> None:
        with self._lock:
            self._db.close()

    def _x(self, sql: str, params=()):
        with self._lock:
            cur = self._db.execute(sql, params)
            self._db.commit()
            return cur

    def _q(self, sql: str, params=()):
        with self._lock:
            return self._db.execute(sql, params).fetchall()

    # -- runs / audit ----------------------------------------------------------

    def start_run(self, program: str, digest: str) -> int:
        return self._x("INSERT INTO runs(program, policy_digest, started) VALUES (?,?,?)",
                       (program, digest, utcnow())).lastrowid

    def finish_run(self, run_id: int, summary: dict) -> None:
        self._x("UPDATE runs SET finished=?, summary=? WHERE id=?", (utcnow(), json.dumps(summary), run_id))

    def last_run_id(self) -> int | None:
        r = self._q("SELECT MAX(id) AS m FROM runs")
        return r[0]["m"] if r and r[0]["m"] is not None else None

    def audit(self, event: dict, run_id: int | None = None) -> None:
        self._x("INSERT INTO audit(ts, run_id, event, method, url, ip, status, reason) VALUES (?,?,?,?,?,?,?,?)",
                (utcnow(), run_id, event.get("event"), event.get("method"), event.get("url"), event.get("ip"),
                 None if event.get("status") is None else str(event.get("status")), event.get("reason")))

    def audit_counts(self) -> dict:
        return {r["event"]: r["c"] for r in self._q("SELECT event, COUNT(*) c FROM audit GROUP BY event")}

    def audit_tail(self, n: int = 50) -> list[dict]:
        return [dict(r) for r in self._q("SELECT * FROM audit ORDER BY id DESC LIMIT ?", (n,))][::-1]

    # -- assets ----------------------------------------------------------------

    def _event(self, run_id, asset_id, event, detail="") -> None:
        self._x("INSERT INTO events(ts, run_id, asset_id, event, detail) VALUES (?,?,?,?,?)",
                (utcnow(), run_id, asset_id, event, detail))

    def upsert_asset(self, kind: str, value: str, source: str, run_id: int, host: str | None = None):
        """Returns (asset_id, is_new)."""
        with self._lock:
            row = self._db.execute("SELECT id, sources FROM assets WHERE kind=? AND value=?", (kind, value)).fetchone()
            now = utcnow()
            if row:
                sources = _loads(row["sources"], [])
                if source and source not in sources:
                    sources.append(source)
                self._db.execute("UPDATE assets SET last_seen=?, last_run=?, sources=? WHERE id=?",
                                 (now, run_id, json.dumps(sources), row["id"]))
                self._db.commit()
                return row["id"], False
            cur = self._db.execute(
                "INSERT INTO assets(kind, value, host, first_seen, last_seen, first_run, last_run, sources) VALUES (?,?,?,?,?,?,?,?)",
                (kind, value, host, now, now, run_id, run_id, json.dumps([source] if source else [])))
            self._db.commit()
            aid = cur.lastrowid
        self._event(run_id, aid, "discovered", f"{kind} via {source}")
        return aid, True

    def get_asset(self, kind: str, value: str) -> dict | None:
        rows = self._q("SELECT * FROM assets WHERE kind=? AND value=?", (kind, value))
        return self._asset(rows[0]) if rows else None

    @staticmethod
    def _asset(row) -> dict:
        d = dict(row)
        d["sources"] = _loads(d.get("sources"), [])
        d["tags"] = _loads(d.get("tags"), [])
        d["probe"] = _loads(d.pop("probe_json", None), None)
        d["fingerprint"] = _loads(d.pop("fp_json", None), None)
        return d

    def assets(self, kind: str | None = None, live: bool | None = None) -> list[dict]:
        sql, params = "SELECT * FROM assets WHERE 1=1", []
        if kind:
            sql += " AND kind=?"
            params.append(kind)
        if live is not None:
            sql += " AND live=?"
            params.append(1 if live else 0)
        return [self._asset(r) for r in self._q(sql + " ORDER BY value", params)]

    def urls_for_host(self, host: str) -> list[str]:
        return [r["value"] for r in self._q("SELECT value FROM assets WHERE kind='url' AND host=?", (host,))]

    def record_probe(self, value: str, host: str, probe: dict, signature: str, run_id: int) -> dict:
        """Store a live probe result. Returns {'new','changed','reappeared'}."""
        aid, is_new = self.upsert_asset("service", value, "probe", run_id, host=host)
        row = self._q("SELECT live, probe_hash FROM assets WHERE id=?", (aid,))[0]
        changed = (not is_new) and row["probe_hash"] != signature
        reappeared = (not is_new) and not row["live"]
        self._x("UPDATE assets SET live=1, probe_json=?, probe_hash=?, last_seen=?, last_run=? WHERE id=?",
                (json.dumps(probe), signature, utcnow(), run_id, aid))
        if changed:
            self._event(run_id, aid, "changed", f"status={probe.get('status')} title={probe.get('title')!r}")
        if reappeared:
            self._event(run_id, aid, "reappeared")
        return {"new": is_new, "changed": changed, "reappeared": reappeared}

    def mark_dead(self, value: str, run_id: int) -> bool:
        rows = self._q("SELECT id, live FROM assets WHERE kind='service' AND value=?", (value,))
        if rows and rows[0]["live"]:
            self._x("UPDATE assets SET live=0 WHERE id=?", (rows[0]["id"],))
            self._event(run_id, rows[0]["id"], "went_dark")
            return True
        return False

    def pending_services(self, stage: str) -> list[dict]:
        col = {"fingerprint": "fp_hash", "checks": "chk_hash"}[stage]
        rows = self._q(f"SELECT * FROM assets WHERE kind='service' AND live=1 AND COALESCE({col}, '') <> COALESCE(probe_hash, '') ORDER BY value")
        return [self._asset(r) for r in rows]

    def save_fingerprint(self, value: str, fp: dict, tags: list[str], risk: float) -> None:
        self._x("UPDATE assets SET fp_json=?, fp_hash=probe_hash, tags=?, risk_score=? WHERE kind='service' AND value=?",
                (json.dumps(fp), json.dumps(tags), risk, value))

    def mark_checked(self, value: str) -> None:
        self._x("UPDATE assets SET chk_hash=probe_hash WHERE kind='service' AND value=?", (value,))

    def events(self, run_id: int | None = None) -> list[dict]:
        if run_id is None:
            return [dict(r) for r in self._q("SELECT e.*, a.value FROM events e LEFT JOIN assets a ON a.id=e.asset_id ORDER BY e.id")]
        return [dict(r) for r in self._q(
            "SELECT e.*, a.value FROM events e LEFT JOIN assets a ON a.id=e.asset_id WHERE e.run_id=? ORDER BY e.id", (run_id,))]

    # -- evidence --------------------------------------------------------------

    def add_evidence(self, run_id: int, check: str, url: str, method: str, request_text: str, status: int | None,
                     response_head: str, body_snippet: str) -> int:
        return self._x(
            "INSERT INTO evidence(ts, run_id, check_name, url, method, request_text, status, response_head, body_snippet) VALUES (?,?,?,?,?,?,?,?,?)",
            (utcnow(), run_id, check, url, method, request_text, status, response_head, body_snippet)).lastrowid

    def get_evidence(self, ids: list[int]) -> list[dict]:
        if not ids:
            return []
        q = ",".join("?" * len(ids))
        return [dict(r) for r in self._q(f"SELECT * FROM evidence WHERE id IN ({q}) ORDER BY id", list(ids))]

    # -- findings --------------------------------------------------------------

    def upsert_finding(self, f: Finding, run_id: int) -> bool:
        """Insert or refresh. Returns True when the finding is new. Triage status survives re-detection."""
        now = utcnow()
        with self._lock:
            row = self._db.execute("SELECT severity FROM findings WHERE finding_id=?", (f.finding_id,)).fetchone()
            if row:
                self._db.execute(
                    "UPDATE findings SET last_seen=?, last_run=?, seen_count=seen_count+1, evidence_ids=?, detail=?, "
                    "reproduction=?, severity=?, confidence=?, asset=?, extra=? WHERE finding_id=?",
                    (now, run_id, json.dumps(f.evidence_ids), f.detail, json.dumps(f.reproduction),
                     f.severity, f.confidence, f.asset, json.dumps(f.extra), f.finding_id))
                self._db.commit()
                return False
            self._db.execute(
                "INSERT INTO findings(finding_id, group_id, category, title, severity, confidence, host, asset, detail, key_detail, "
                "evidence_ids, reproduction, low_signal, extra, status, first_seen, last_seen, first_run, last_run) "
                "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (f.finding_id, f.group_id, f.category, f.title, f.severity, f.confidence, f.host, f.asset, f.detail,
                 f.key_detail, json.dumps(f.evidence_ids), json.dumps(f.reproduction), int(f.low_signal),
                 json.dumps(f.extra), "new", now, now, run_id, run_id))
            self._db.commit()
            return True

    @staticmethod
    def _finding(row) -> dict:
        d = dict(row)
        d["evidence_ids"] = _loads(d.get("evidence_ids"), [])
        d["reproduction"] = _loads(d.get("reproduction"), [])
        d["extra"] = _loads(d.get("extra"), {})
        d["low_signal"] = bool(d.get("low_signal"))
        return d

    def findings(self, statuses: tuple[str, ...] | None = None, min_severity: str = "info",
                 exclude_statuses: tuple[str, ...] = ()) -> list[dict]:
        out = [self._finding(r) for r in self._q("SELECT * FROM findings ORDER BY first_seen")]
        if statuses:
            out = [f for f in out if f["status"] in statuses]
        if exclude_statuses:
            out = [f for f in out if f["status"] not in exclude_statuses]
        floor = sev_rank(min_severity)
        out = [f for f in out if sev_rank(f["severity"]) >= floor]
        out.sort(key=lambda f: (-sev_rank(f["severity"]), f["category"], f["host"]))
        return out

    def set_status(self, id_prefix: str, status: str, note: str = "") -> int:
        if status not in STATUSES:
            raise ValueError(f"status must be one of {STATUSES}")
        p = id_prefix.strip().lower() + "%"
        return self._x("UPDATE findings SET status=?, note=? WHERE finding_id LIKE ? OR group_id LIKE ?",
                       (status, note, p, p)).rowcount

    def counts(self) -> dict:
        d: dict = {}
        for r in self._q("SELECT kind, COUNT(*) c, SUM(live) l FROM assets GROUP BY kind"):
            d[r["kind"]] = r["c"]
            if r["kind"] == "service":
                d["live_services"] = r["l"] or 0
        d["findings"] = {r["status"]: r["c"] for r in self._q("SELECT status, COUNT(*) c FROM findings GROUP BY status")}
        return d

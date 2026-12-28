"""Core application service wrapping the existing read-only bug_bounty modules.

Platform metadata (programs, scans, scan_events, reports) lives in <data_dir>/platform.sqlite.
Per-program recon state stays in <data_dir>/programs/<slug>/work/bug_bounty.sqlite so existing
CLI / legacy UI workdirs remain directly compatible.
"""
from __future__ import annotations

import copy
import json
import os
import re
import sqlite3
import threading
import uuid
from pathlib import Path
from typing import Any, Callable

from bug_bounty.checks import CHECKS
from bug_bounty.discovery import PASSIVE_SOURCES
from bug_bounty.models import SEVERITIES, sev_rank
from bug_bounty.pdf_export import PdfExportError, available as pdf_available
from bug_bounty.pipeline import STAGES, Pipeline
from bug_bounty.scope import Policy, PolicyError, ScopeGate
from bug_bounty.store import STATUSES, SUPPRESSED_STATUSES, Store
from bug_bounty.triage import build_groups, submission_draft
from bug_bounty.util import utcnow
from bug_bounty.database import DatabaseConnection

_SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,79}$")
_ID_PREFIX_RE = re.compile(r"^[a-f0-9]{4,64}$")
_FORBIDDEN_API_POLICY_KEYS = frozenset({"content_wordlist", "brute_wordlist", "proxy"})
_TERMINAL_SCAN_STATUSES = frozenset({"completed", "failed", "cancelled"})

ScanDispatcher = Callable[[str], str | None]

_PLATFORM_SCHEMA = """
CREATE TABLE IF NOT EXISTS programs (
  slug TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  policy_json TEXT NOT NULL,
  policy_digest TEXT NOT NULL,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS scans (
  scan_id TEXT PRIMARY KEY,
  program_slug TEXT NOT NULL,
  engine_run_id INTEGER,
  worker_task_id TEXT,
  status TEXT NOT NULL,
  stages_json TEXT NOT NULL,
  passive_json TEXT NOT NULL,
  checks_json TEXT,
  force INTEGER NOT NULL DEFAULT 0,
  report_format TEXT NOT NULL DEFAULT 'md',
  current_stage TEXT,
  stats_json TEXT,
  error TEXT,
  cancel_requested INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL,
  started_at TEXT,
  finished_at TEXT,
  created_by TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_scans_program ON scans(program_slug);
CREATE TABLE IF NOT EXISTS scan_events (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts TEXT NOT NULL,
  scan_id TEXT NOT NULL,
  program_slug TEXT NOT NULL,
  event TEXT NOT NULL,
  stage TEXT,
  message TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_scan_events_scan ON scan_events(scan_id, id);
CREATE TABLE IF NOT EXISTS reports (
  report_id TEXT PRIMARY KEY,
  program_slug TEXT NOT NULL,
  scan_id TEXT,
  format TEXT NOT NULL,
  filename TEXT NOT NULL,
  path TEXT NOT NULL,
  min_severity TEXT NOT NULL,
  include_suppressed INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL,
  created_by TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_reports_program ON reports(program_slug);
CREATE TABLE IF NOT EXISTS report_artifacts (
  report_id TEXT PRIMARY KEY,
  content BLOB NOT NULL
);
"""


class ApiError(Exception):
    def __init__(self, status_code: int, message: str):
        super().__init__(message)
        self.status_code = status_code
        self.message = message


def _redact_policy(raw: dict[str, Any]) -> dict[str, Any]:
    out = copy.deepcopy(raw)
    auth_blocks = out.get("auth")
    if isinstance(auth_blocks, list):
        for blk in auth_blocks:
            if isinstance(blk, dict) and isinstance(blk.get("headers"), dict):
                blk["headers"] = {k: "<redacted>" for k in blk["headers"]}
    return out


def _validate_policy_dict(raw: dict[str, Any]) -> Policy:
    if not isinstance(raw, dict):
        raise PolicyError("policy must be a JSON object")
    blocked = sorted(set(raw) & _FORBIDDEN_API_POLICY_KEYS)
    if blocked:
        raise PolicyError(
            f"policy key(s) not allowed via API (local file paths / arbitrary proxy): {', '.join(blocked)}"
        )
    return Policy.from_dict(raw, base_dir=None)


def _validate_slug(slug: str) -> str:
    clean = slug.strip().lower()
    if not _SLUG_RE.match(clean):
        raise ApiError(400, "slug must match ^[a-z0-9][a-z0-9-]{0,79}$")
    return clean


def _loads(raw: str | None, default: Any) -> Any:
    if not raw:
        return default
    try:
        return json.loads(raw)
    except (TypeError, ValueError):
        return default


class PlatformService:
    """Thread-safe SaaS application service backed by platform.sqlite + per-program Store.

    Scans can run via an in-process thread (default, Phase 2) or be dispatched to a persistent
    Celery + Redis worker (Phase 3) using the exact same `run_scan_job(scan_id)` execution path.
    """

    def __init__(
        self,
        data_dir: str | Path,
        *,
        queue_backend: str = "thread",
        dispatcher: ScanDispatcher | None = None,
        database_schema: str = "bb_platform",
    ):
        self.data_dir = Path(data_dir)
        self.data_dir.mkdir(parents=True, exist_ok=True)
        (self.data_dir / "programs").mkdir(parents=True, exist_ok=True)
        self.queue_backend = queue_backend
        self._dispatcher = dispatcher
        self._db_path = self.data_dir / "platform.sqlite"
        self._lock = threading.RLock()
        database_url = os.environ.get("BB_DATABASE_URL") or os.environ.get("DATABASE_URL")
        self._db = DatabaseConnection(database_url or str(self._db_path), schema=database_schema)
        self._db.row_factory = sqlite3.Row
        with self._lock:
            if not self._db.is_postgres:
                self._db.execute("PRAGMA journal_mode=WAL")
            self._db.executescript(_PLATFORM_SCHEMA)
            # Upgrade older local SQLite deployments transparently.
            if self._db.is_postgres:
                cols = {
                    r["name"] for r in self._db.execute(
                        "SELECT column_name AS name FROM information_schema.columns "
                        "WHERE table_schema=current_schema() AND table_name='scans'"
                    ).fetchall()
                }
            else:
                cols = {r["name"] for r in self._db.execute("PRAGMA table_info(scans)").fetchall()}
            if "worker_task_id" not in cols:
                self._db.execute("ALTER TABLE scans ADD COLUMN worker_task_id TEXT")
            self._db.commit()
        self._cancel_events: dict[str, threading.Event] = {}

    def close(self) -> None:
        with self._lock:
            self._db.close()

    def _x(self, sql: str, params: tuple[Any, ...] = ()):
        with self._lock:
            cur = self._db.execute(sql, params)
            self._db.commit()
            return cur

    def _q(self, sql: str, params: tuple[Any, ...] = ()) -> list[sqlite3.Row]:
        with self._lock:
            return self._db.execute(sql, params).fetchall()

    def _program_dir(self, slug: str) -> Path:
        slug = _validate_slug(slug)
        return self.data_dir / "programs" / slug

    def _program_workdir(self, slug: str) -> Path:
        return self._program_dir(slug) / "work"

    def _open_store(self, slug: str) -> Store:
        return Store(self._program_workdir(slug) / "bug_bounty.sqlite")

    def _active_scan_id(self, slug: str) -> str | None:
        rows = self._q(
            "SELECT scan_id FROM scans WHERE program_slug=? AND status IN ('queued','running') "
            "ORDER BY created_at DESC LIMIT 1",
            (slug,),
        )
        return str(rows[0]["scan_id"]) if rows else None

    def _load_program_policy(self, slug: str) -> tuple[dict[str, Any], Policy]:
        slug = _validate_slug(slug)
        rows = self._q("SELECT * FROM programs WHERE slug=?", (slug,))
        if not rows:
            raise ApiError(404, f"program {slug!r} not found")
        row = dict(rows[0])
        raw = _loads(row["policy_json"], {})
        try:
            policy = _validate_policy_dict(raw)
        except PolicyError as exc:
            raise ApiError(400, f"stored policy is invalid: {exc}") from None
        return row, policy

    def _emit_event(self, scan_id: str, slug: str, event: str, message: str, stage: str | None = None) -> int:
        cur = self._x(
            "INSERT INTO scan_events(ts, scan_id, program_slug, event, stage, message) VALUES (?,?,?,?,?,?)",
            (utcnow(), scan_id, slug, event, stage, str(message)[:2000]),
        )
        return int(cur.lastrowid)

    def _is_cancel_requested(self, scan_id: str, cancel_event: threading.Event | None = None) -> bool:
        if cancel_event is not None and cancel_event.is_set():
            return True
        rows = self._q("SELECT cancel_requested FROM scans WHERE scan_id=?", (scan_id,))
        return bool(rows and rows[0]["cancel_requested"])

    def _serialize_program(self, row: dict[str, Any], policy: Policy) -> dict[str, Any]:
        store = self._open_store(row["slug"])
        try:
            counts = store.counts()
            last_run = store.last_run_id()
        finally:
            store.close()
        return {
            "slug": row["slug"],
            "name": row["name"],
            "policy_digest": row["policy_digest"],
            "in_scope": [r.raw for r in policy.in_scope],
            "out_of_scope": [r.raw for r in policy.out_of_scope],
            "policy": _redact_policy(_loads(row["policy_json"], {})),
            "counts": counts,
            "last_run": last_run,
            "active_scan_id": self._active_scan_id(row["slug"]),
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
        }

    def _serialize_scan(self, row: sqlite3.Row | dict[str, Any]) -> dict[str, Any]:
        d = dict(row)
        return {
            "scan_id": d["scan_id"],
            "program": d["program_slug"],
            "engine_run_id": d["engine_run_id"],
            "worker_task_id": d.get("worker_task_id"),
            "status": d["status"],
            "stages": _loads(d["stages_json"], []),
            "passive": _loads(d["passive_json"], []),
            "checks": _loads(d["checks_json"], None),
            "force": bool(d["force"]),
            "format": d["report_format"],
            "current_stage": d["current_stage"],
            "stats": _loads(d["stats_json"], None),
            "error": d["error"],
            "cancel_requested": bool(d["cancel_requested"]),
            "created_at": d["created_at"],
            "started_at": d["started_at"],
            "finished_at": d["finished_at"],
            "created_by": d["created_by"],
        }

    # -- meta / dashboard ------------------------------------------------------------------

    def meta(self) -> dict[str, Any]:
        return {
            "stages": list(STAGES),
            "passive_sources": sorted(PASSIVE_SOURCES),
            "checks": sorted(CHECKS),
            "statuses": list(STATUSES),
            "suppressed_statuses": list(SUPPRESSED_STATUSES),
            "severities": list(SEVERITIES),
            "pdf_available": pdf_available(),
            "queue_backend": self.queue_backend,
        }

    def dashboard(self, program: str | None = None) -> dict[str, Any]:
        if program:
            row, _ = self._load_program_policy(program)
            slugs = [row["slug"]]
        else:
            slugs = [r["slug"] for r in self._q("SELECT slug FROM programs ORDER BY slug")]

        total_hosts = 0
        total_services = 0
        total_endpoints = 0
        total_urls = 0
        by_severity = {s: 0 for s in reversed(SEVERITIES)}
        finding_groups = 0
        open_findings = 0
        requests_sent = 0

        for slug in slugs:
            store = self._open_store(slug)
            try:
                counts = store.counts()
                total_hosts += counts.get("host", 0)
                total_services += counts.get("live_services", 0)
                total_endpoints += counts.get("endpoint", 0)
                total_urls += counts.get("url", 0)
                traffic = store.audit_counts()
                requests_sent += traffic.get("request", 0)
                groups = build_groups(store, include_suppressed=False)
                finding_groups += len(groups)
                for g in groups:
                    if g["severity"] in by_severity:
                        by_severity[g["severity"]] += 1
                    open_findings += len(g["finding_ids"])
            finally:
                store.close()

        active_scans = self.list_scans(program=program, status="running", limit=100)
        queued_scans = self.list_scans(program=program, status="queued", limit=100)
        recent_scans = self.list_scans(program=program, limit=10)
        return {
            "program_count": len(slugs),
            "hosts": total_hosts,
            "live_services": total_services,
            "endpoints": total_endpoints,
            "urls": total_urls,
            "requests_sent": requests_sent,
            "finding_groups": finding_groups,
            "open_findings": open_findings,
            "by_severity": by_severity,
            "active_scans": len(active_scans) + len(queued_scans),
            "recent_scans": recent_scans,
        }

    # -- programs --------------------------------------------------------------------------

    def list_programs(self) -> list[dict[str, Any]]:
        out = []
        for row in self._q("SELECT * FROM programs ORDER BY slug"):
            d = dict(row)
            policy = _validate_policy_dict(_loads(d["policy_json"], {}))
            out.append(self._serialize_program(d, policy))
        return out

    def get_program(self, slug: str) -> dict[str, Any]:
        row, policy = self._load_program_policy(slug)
        return self._serialize_program(row, policy)

    def create_program(self, policy_dict: dict[str, Any], *, slug: str | None = None) -> dict[str, Any]:
        try:
            policy = _validate_policy_dict(policy_dict)
        except PolicyError as exc:
            raise ApiError(400, str(exc)) from None
        resolved_slug = _validate_slug(slug or policy.slug)
        if self._q("SELECT slug FROM programs WHERE slug=?", (resolved_slug,)):
            raise ApiError(409, f"program {resolved_slug!r} already exists")
        now = utcnow()
        self._program_workdir(resolved_slug).mkdir(parents=True, exist_ok=True)
        self._x(
            "INSERT INTO programs(slug, name, policy_json, policy_digest, created_at, updated_at) VALUES (?,?,?,?,?,?)",
            (resolved_slug, policy.program, json.dumps(policy_dict), policy.digest, now, now),
        )
        return self.get_program(resolved_slug)

    def update_program(self, slug: str, policy_dict: dict[str, Any]) -> dict[str, Any]:
        slug = _validate_slug(slug)
        if not self._q("SELECT slug FROM programs WHERE slug=?", (slug,)):
            raise ApiError(404, f"program {slug!r} not found")
        if self._active_scan_id(slug):
            raise ApiError(409, "cannot update program policy while a scan is active")
        try:
            policy = _validate_policy_dict(policy_dict)
        except PolicyError as exc:
            raise ApiError(400, str(exc)) from None
        self._x(
            "UPDATE programs SET name=?, policy_json=?, policy_digest=?, updated_at=? WHERE slug=?",
            (policy.program, json.dumps(policy_dict), policy.digest, utcnow(), slug),
        )
        return self.get_program(slug)

    def delete_program(self, slug: str) -> None:
        slug = _validate_slug(slug)
        if not self._q("SELECT slug FROM programs WHERE slug=?", (slug,)):
            raise ApiError(404, f"program {slug!r} not found")
        if self._active_scan_id(slug):
            raise ApiError(409, "cannot delete program while a scan is active")
        self._x("DELETE FROM programs WHERE slug=?", (slug,))

    def scope_check(self, slug: str, targets: list[str]) -> dict[str, Any]:
        _, policy = self._load_program_policy(slug)
        gate = ScopeGate(policy)
        results = []
        for target in targets:
            decision = gate.check(target)
            results.append({
                "target": target,
                "allowed": decision.allowed,
                "reason": decision.reason,
                "rule": decision.rule,
            })
        return {"program": slug, "results": results}

    # -- scans & SSE events ----------------------------------------------------------------

    def list_scans(self, *, program: str | None = None, status: str | None = None, limit: int = 50) -> list[dict[str, Any]]:
        limit = max(1, min(limit, 200))
        sql = "SELECT * FROM scans WHERE 1=1"
        params: list[Any] = []
        if program:
            sql += " AND program_slug=?"
            params.append(_validate_slug(program))
        if status:
            sql += " AND status=?"
            params.append(status)
        sql += " ORDER BY created_at DESC LIMIT ?"
        params.append(limit)
        return [self._serialize_scan(r) for r in self._q(sql, tuple(params))]

    def get_scan(self, scan_id: str) -> dict[str, Any]:
        rows = self._q("SELECT * FROM scans WHERE scan_id=?", (scan_id,))
        if not rows:
            raise ApiError(404, f"scan {scan_id!r} not found")
        return self._serialize_scan(rows[0])

    def _default_thread_dispatch(self, scan_id: str) -> str:
        cancel_event = threading.Event()
        with self._lock:
            self._cancel_events[scan_id] = cancel_event
        thread = threading.Thread(
            target=self.run_scan_job,
            args=(scan_id,),
            kwargs={"cancel_event": cancel_event},
            daemon=True,
        )
        thread.start()
        return f"thread:{scan_id}"

    def create_scan(
        self,
        *,
        program: str,
        stages: list[str] | None,
        passive: list[str],
        checks: list[str] | None,
        force: bool,
        fmt: str,
        created_by: str,
    ) -> dict[str, Any]:
        row, policy = self._load_program_policy(program)
        slug = row["slug"]

        requested_stages = stages if stages is not None else list(STAGES)
        if not requested_stages:
            raise ApiError(400, "select at least one stage")
        invalid_stages = sorted(set(requested_stages) - set(STAGES))
        if invalid_stages:
            raise ApiError(400, f"unsupported stage(s): {', '.join(invalid_stages)}")
        ordered_stages = [s for s in STAGES if s in set(requested_stages)]

        if "none" in passive:
            if len(passive) != 1:
                raise ApiError(400, "choose 'none' or one or more passive sources")
            resolved_passive: list[str] = []
        else:
            invalid_passive = sorted(set(passive) - set(PASSIVE_SOURCES))
            if invalid_passive:
                raise ApiError(400, f"unsupported passive source(s): {', '.join(invalid_passive)}")
            resolved_passive = list(dict.fromkeys(passive))

        resolved_checks: list[str] | None = None
        if checks is not None:
            invalid_checks = sorted(set(checks) - set(CHECKS))
            if invalid_checks:
                raise ApiError(400, f"unsupported check(s): {', '.join(invalid_checks)}")
            resolved_checks = list(dict.fromkeys(checks))

        with self._lock:
            if self._active_scan_id(slug):
                raise ApiError(409, f"a scan is already active for program {slug!r}")
            scan_id = uuid.uuid4().hex[:16]
            self._x(
                "INSERT INTO scans(scan_id, program_slug, status, stages_json, passive_json, checks_json, "
                "force, report_format, created_at, created_by) VALUES (?,?,?,?,?,?,?,?,?,?)",
                (
                    scan_id,
                    slug,
                    "queued",
                    json.dumps(ordered_stages),
                    json.dumps(resolved_passive),
                    json.dumps(resolved_checks) if resolved_checks is not None else None,
                    int(force),
                    fmt,
                    utcnow(),
                    created_by,
                ),
            )
            self._emit_event(scan_id, slug, "queued", f"Scan queued for {policy.program}: {', '.join(ordered_stages)}")

        if self.queue_backend == "inline":
            task_id = f"inline:{scan_id}"
            self._x("UPDATE scans SET worker_task_id=? WHERE scan_id=?", (task_id, scan_id))
            self.run_scan_job(scan_id)
            return self.get_scan(scan_id)

        dispatch = self._dispatcher or self._default_thread_dispatch
        try:
            task_id = dispatch(scan_id)
        except Exception as exc:
            err = f"failed to enqueue scan: {exc}"
            self._x(
                "UPDATE scans SET status='failed', error=?, finished_at=? WHERE scan_id=?",
                (err, utcnow(), scan_id),
            )
            self._emit_event(scan_id, slug, "failed", err)
            self._emit_event(scan_id, slug, "finished", "Scan finished with status 'failed'")
            raise ApiError(503, err) from None

        if task_id:
            self._x("UPDATE scans SET worker_task_id=? WHERE scan_id=?", (task_id, scan_id))
        return self.get_scan(scan_id)

    def cancel_scan(self, scan_id: str) -> dict[str, Any]:
        scan = self.get_scan(scan_id)
        if scan["status"] in _TERMINAL_SCAN_STATUSES:
            raise ApiError(409, f"scan is already {scan['status']}")
        self._x("UPDATE scans SET cancel_requested=1 WHERE scan_id=?", (scan_id,))
        ev = self._cancel_events.get(scan_id)
        if ev is not None:
            ev.set()
        self._emit_event(
            scan_id,
            scan["program"],
            "cancel_requested",
            "Cancellation requested; active stage will stop before the next stage begins",
            stage=scan["current_stage"],
        )
        return self.get_scan(scan_id)

    def run_scan_job(self, scan_id: str, *, cancel_event: threading.Event | None = None) -> dict[str, Any]:
        """Execute a queued scan record from platform.sqlite. Safe to run in thread or Celery worker."""
        scan = self.get_scan(scan_id)
        if scan["status"] in _TERMINAL_SCAN_STATUSES:
            return scan

        slug = scan["program"]
        stages: list[str] = scan["stages"]
        passive: list[str] = scan["passive"]
        checks: list[str] | None = scan["checks"]
        force: bool = scan["force"]
        fmt: str = scan["format"]

        _, policy = self._load_program_policy(slug)
        workdir = self._program_workdir(slug)
        pipe: Pipeline | None = None
        final_status = "completed"
        error_text: str | None = None
        stats: dict[str, Any] = {}
        try:
            if self._is_cancel_requested(scan_id, cancel_event):
                final_status = "cancelled"
                self._emit_event(scan_id, slug, "cancelled", "Scan cancelled before starting")
            else:
                self._x("UPDATE scans SET status='running', started_at=? WHERE scan_id=?", (utcnow(), scan_id))
                self._emit_event(scan_id, slug, "started", "Scan worker started")

                def log_fn(msg: str) -> None:
                    self._emit_event(scan_id, slug, "log", msg)

                pipe = Pipeline(policy, workdir, log=log_fn)
                pipe.run_id = pipe.store.start_run(policy.program, policy.digest)
                pipe.run_dir = workdir / "runs" / f"{pipe.run_id:04d}"
                pipe.run_dir.mkdir(parents=True, exist_ok=True)
                pipe.stats = {"run_id": pipe.run_id, "stages": stages, "started": utcnow()}
                self._x("UPDATE scans SET engine_run_id=? WHERE scan_id=?", (pipe.run_id, scan_id))

                upstream: list[dict[str, Any]] = []
                for stage in stages:
                    if self._is_cancel_requested(scan_id, cancel_event):
                        final_status = "cancelled"
                        self._emit_event(scan_id, slug, "cancelled", f"Scan cancelled before stage '{stage}'", stage=stage)
                        break
                    self._x("UPDATE scans SET current_stage=? WHERE scan_id=?", (stage, scan_id))
                    self._emit_event(scan_id, slug, "stage_started", f"Starting stage '{stage}'", stage=stage)
                    if stage == "discover":
                        upstream = pipe.stage_discover(passive=passive, seeds=None)
                    elif stage == "takeover":
                        pipe.stage_takeover()
                    elif stage == "fingerprint":
                        upstream = pipe.stage_fingerprint(upstream, force)
                    elif stage == "checks":
                        pipe.stage_checks(upstream, force, tuple(checks) if checks is not None else None)
                    elif stage == "crawl":
                        pipe.stage_crawl()
                    elif stage == "report":
                        try:
                            report_path, _ = pipe.make_report(fmt)
                            pipe.stats["report"] = str(report_path)
                        except PdfExportError as exc:
                            pipe.log(f"report: {exc}; falling back to markdown")
                            report_path, _ = pipe.make_report("md")
                            pipe.stats["report"] = str(report_path)
                            pipe.stats["report_error"] = str(exc)
                    self._emit_event(scan_id, slug, "stage_finished", f"Finished stage '{stage}'", stage=stage)

                pipe.stats["client"] = dict(pipe.client.stats)
                pipe.stats["counts"] = pipe.store.counts()
                pipe.store.finish_run(pipe.run_id, pipe.stats)
                stats = pipe.stats
        except Exception as exc:
            final_status = "failed"
            error_text = str(exc)
            self._emit_event(scan_id, slug, "failed", f"Scan failed: {exc}")
            if pipe is not None and pipe.run_id is not None:
                pipe.stats["error"] = error_text
                pipe.stats["client"] = dict(pipe.client.stats)
                pipe.stats["counts"] = pipe.store.counts()
                pipe.store.finish_run(pipe.run_id, pipe.stats)
                stats = pipe.stats
        finally:
            if pipe is not None:
                pipe.close()
            self._x(
                "UPDATE scans SET status=?, current_stage=NULL, stats_json=?, error=?, finished_at=? WHERE scan_id=?",
                (final_status, json.dumps(stats, default=str), error_text, utcnow(), scan_id),
            )
            self._emit_event(scan_id, slug, "finished", f"Scan finished with status '{final_status}'")
            with self._lock:
                self._cancel_events.pop(scan_id, None)
        return self.get_scan(scan_id)

    def scan_events(self, *, scan_id: str | None = None, after_id: int = 0, limit: int = 200) -> list[dict[str, Any]]:
        limit = max(1, min(limit, 500))
        if scan_id:
            rows = self._q(
                "SELECT * FROM scan_events WHERE scan_id=? AND id>? ORDER BY id ASC LIMIT ?",
                (scan_id, after_id, limit),
            )
        else:
            rows = self._q(
                "SELECT * FROM scan_events WHERE id>? ORDER BY id ASC LIMIT ?",
                (after_id, limit),
            )
        return [dict(r) for r in rows]

    # -- assets / findings / evidence / audit ----------------------------------------------

    def list_assets(
        self,
        *,
        program: str | None = None,
        kind: str | None = None,
        live: bool | None = None,
        q: str | None = None,
        limit: int = 200,
        offset: int = 0,
    ) -> dict[str, Any]:
        limit = max(1, min(limit, 1000))
        offset = max(0, offset)
        if program:
            self._load_program_policy(program)
            slugs = [_validate_slug(program)]
        else:
            slugs = [r["slug"] for r in self._q("SELECT slug FROM programs ORDER BY slug")]
        needle = (q or "").strip().lower()
        items: list[dict[str, Any]] = []
        for slug in slugs:
            store = self._open_store(slug)
            try:
                for asset in store.assets(kind=kind, live=live):
                    asset["program"] = slug
                    if needle:
                        haystack = f"{asset.get('value', '')} {asset.get('host', '')} {' '.join(asset.get('tags', []))}".lower()
                        if needle not in haystack:
                            continue
                    items.append(asset)
            finally:
                store.close()
        total = len(items)
        return {"total": total, "limit": limit, "offset": offset, "items": items[offset:offset + limit]}

    def list_findings(
        self,
        *,
        program: str | None = None,
        severity: str | None = None,
        status: str | None = None,
        q: str | None = None,
        include_suppressed: bool = True,
    ) -> list[dict[str, Any]]:
        if severity and severity not in SEVERITIES:
            raise ApiError(400, f"severity must be one of {SEVERITIES}")
        if status and status not in STATUSES:
            raise ApiError(400, f"status must be one of {STATUSES}")
        if program:
            self._load_program_policy(program)
            slugs = [_validate_slug(program)]
        else:
            slugs = [r["slug"] for r in self._q("SELECT slug FROM programs ORDER BY slug")]
        needle = (q or "").strip().lower()
        floor = sev_rank(severity) if severity else 0
        out: list[dict[str, Any]] = []
        for slug in slugs:
            store = self._open_store(slug)
            try:
                last_run = store.last_run_id()
                for g in build_groups(store, include_suppressed=include_suppressed, run_id=last_run):
                    if sev_rank(g["severity"]) < floor:
                        continue
                    if status and g["status"] != status:
                        continue
                    if needle:
                        haystack = f"{g['title']} {g['category']} {g['detail']} {' '.join(g['affected'])}".lower()
                        if needle not in haystack:
                            continue
                    item = dict(g)
                    item["program"] = slug
                    out.append(item)
            finally:
                store.close()
        out.sort(key=lambda g: (-float(g["score"]), g["category"], g["program"]))
        return out

    def get_finding_detail(self, target_id: str, *, program: str | None = None) -> dict[str, Any]:
        needle = target_id.strip().lower()
        if not needle:
            raise ApiError(400, "finding id is invalid")
        if program:
            self._load_program_policy(program)
            slugs = [_validate_slug(program)]
        else:
            slugs = [r["slug"] for r in self._q("SELECT slug FROM programs ORDER BY slug")]
        matches: list[dict[str, Any]] = []
        for slug in slugs:
            store = self._open_store(slug)
            try:
                last_run = store.last_run_id()
                for g in build_groups(store, include_suppressed=True, run_id=last_run):
                    if g["group_id"].lower() == needle or needle in [fid.lower() for fid in g["finding_ids"]]:
                        detail = dict(g)
                        detail["program"] = slug
                        detail["evidence"] = store.get_evidence(g["evidence_ids"])
                        detail["submission_draft"] = submission_draft(g)
                        matches.append(detail)
            finally:
                store.close()
        if not matches:
            raise ApiError(404, f"finding {target_id!r} not found")
        if len(matches) > 1 and not program:
            raise ApiError(409, f"finding id {target_id!r} matches multiple programs; pass ?program=")
        return matches[0]

    def update_finding_status(
        self,
        target_id: str,
        *,
        status: str,
        note: str = "",
        program: str | None = None,
    ) -> dict[str, Any]:
        if status not in STATUSES:
            raise ApiError(400, f"status must be one of {STATUSES}")
        clean_id = target_id.strip().lower()
        if not _ID_PREFIX_RE.match(clean_id):
            raise ApiError(400, "finding id prefix must be 4-64 lowercase hex characters")
        if program:
            self._load_program_policy(program)
            slugs = [_validate_slug(program)]
        else:
            slugs = [r["slug"] for r in self._q("SELECT slug FROM programs ORDER BY slug")]
        matched_programs = []
        for slug in slugs:
            store = self._open_store(slug)
            try:
                prefix = clean_id + "%"
                count = store._q(
                    "SELECT COUNT(*) AS c FROM findings WHERE finding_id LIKE ? OR group_id LIKE ?",
                    (prefix, prefix),
                )[0]["c"]
                if count:
                    matched_programs.append(slug)
            finally:
                store.close()
        if not matched_programs:
            raise ApiError(404, f"finding {target_id!r} not found")
        if len(matched_programs) > 1 and not program:
            raise ApiError(409, f"finding id {target_id!r} matches multiple programs; pass program")
        slug = matched_programs[0]
        store = self._open_store(slug)
        try:
            updated = store.set_status(clean_id, status, note)
        finally:
            store.close()
        return {"program": slug, "updated": updated, "status": status}

    def get_evidence(self, program: str, evidence_id: int) -> dict[str, Any]:
        self._load_program_policy(program)
        store = self._open_store(program)
        try:
            rows = store.get_evidence([evidence_id])
        finally:
            store.close()
        if not rows:
            raise ApiError(404, f"evidence {evidence_id} not found for program {program!r}")
        item = dict(rows[0])
        item["program"] = _validate_slug(program)
        return item

    def audit_tail(self, program: str, tail: int = 50) -> dict[str, Any]:
        self._load_program_policy(program)
        tail = max(1, min(tail, 500))
        store = self._open_store(program)
        try:
            events = store.audit_tail(tail)
            counts = store.audit_counts()
        finally:
            store.close()
        return {"program": _validate_slug(program), "counts": counts, "events": events}

    # -- reports ---------------------------------------------------------------------------

    def list_reports(self, *, program: str | None = None, limit: int = 50) -> list[dict[str, Any]]:
        limit = max(1, min(limit, 200))
        if program:
            rows = self._q(
                "SELECT * FROM reports WHERE program_slug=? ORDER BY created_at DESC LIMIT ?",
                (_validate_slug(program), limit),
            )
        else:
            rows = self._q("SELECT * FROM reports ORDER BY created_at DESC LIMIT ?", (limit,))
        out = []
        for r in rows:
            d = dict(r)
            d["program"] = d.pop("program_slug")
            d["include_suppressed"] = bool(d["include_suppressed"])
            out.append(d)
        return out

    def create_report(
        self,
        *,
        program: str,
        fmt: str,
        include_suppressed: bool,
        min_severity: str,
        created_by: str,
    ) -> dict[str, Any]:
        row, policy = self._load_program_policy(program)
        slug = row["slug"]
        if self._active_scan_id(slug):
            raise ApiError(409, "wait for the active scan to finish before generating a report")
        if fmt == "pdf" and not pdf_available():
            raise ApiError(503, "PDF export requires pandoc or wkhtmltopdf installed on the API server")

        report_id = uuid.uuid4().hex[:16]
        reports_dir = self._program_workdir(slug) / "reports"
        reports_dir.mkdir(parents=True, exist_ok=True)
        out_path = reports_dir / f"report-{report_id}.{fmt}"
        pipe = Pipeline(policy, self._program_workdir(slug))
        try:
            path, _ = pipe.make_report(
                fmt,
                include_suppressed=include_suppressed,
                min_severity=min_severity,
                out_path=out_path,
            )
        except PdfExportError as exc:
            raise ApiError(503, str(exc)) from None
        finally:
            pipe.close()

        rel_path = str(path.resolve().relative_to(self.data_dir.resolve()))
        now = utcnow()
        self._x(
            "INSERT INTO reports(report_id, program_slug, format, filename, path, min_severity, "
            "include_suppressed, created_at, created_by) VALUES (?,?,?,?,?,?,?,?,?)",
            (report_id, slug, fmt, path.name, rel_path, min_severity, int(include_suppressed), now, created_by),
        )
        self._x(
            "INSERT INTO report_artifacts(report_id, content) VALUES (?,?)",
            (report_id, path.read_bytes()),
        )
        return {
            "report_id": report_id,
            "program": slug,
            "format": fmt,
            "filename": path.name,
            "min_severity": min_severity,
            "include_suppressed": include_suppressed,
            "created_at": now,
            "created_by": created_by,
        }

    def get_report_content(self, report_id: str) -> tuple[bytes, str, str]:
        rows = self._q(
            "SELECT r.filename, r.format, a.content FROM reports r "
            "LEFT JOIN report_artifacts a ON a.report_id=r.report_id WHERE r.report_id=?",
            (report_id,),
        )
        if not rows:
            raise ApiError(404, f"report {report_id!r} not found")
        row = dict(rows[0])
        media_type = {
            "json": "application/json",
            "md": "text/markdown; charset=utf-8",
            "pdf": "application/pdf",
        }.get(row["format"], "application/octet-stream")
        if row["content"] is not None:
            return bytes(row["content"]), row["filename"], media_type
        path, filename, media_type = self.get_report_file(report_id)
        return path.read_bytes(), filename, media_type

    def get_report_file(self, report_id: str) -> tuple[Path, str, str]:
        rows = self._q("SELECT * FROM reports WHERE report_id=?", (report_id,))
        if not rows:
            raise ApiError(404, f"report {report_id!r} not found")
        row = dict(rows[0])
        base = self.data_dir.resolve()
        candidate = (base / row["path"]).resolve()
        if not candidate.is_relative_to(base) or not candidate.is_file():
            raise ApiError(404, "report file is missing")
        media_type = {
            "json": "application/json",
            "md": "text/markdown; charset=utf-8",
            "pdf": "application/pdf",
        }.get(row["format"], "application/octet-stream")
        return candidate, row["filename"], media_type

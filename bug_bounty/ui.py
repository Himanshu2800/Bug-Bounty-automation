"""Loopback-only browser UI for running and triaging a bug-bounty policy."""
from __future__ import annotations

import json
import secrets
import threading
import webbrowser
from collections import deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit

from .checks import CHECKS
from .discovery import PASSIVE_SOURCES
from .pipeline import STAGES, Pipeline
from .scope import Policy
from .store import STATUSES, Store
from .triage import build_groups
from .util import utcnow


class UIState:
    def __init__(self, policy: Policy, workdir: str | Path):
        self.policy = policy
        self.workdir = Path(workdir)
        self.lock = threading.RLock()
        self.job = {
            "running": False, "started": None, "finished": None,
            "stats": None, "error": None, "logs": [],
        }

    def _log(self, message: str) -> None:
        with self.lock:
            self.job["logs"] = (self.job["logs"] + [str(message)])[-100:]

    def snapshot(self) -> dict:
        with self.lock:
            job = dict(self.job)
        store = Store(self.workdir / "bug_bounty.sqlite")
        try:
            counts = store.counts()
            traffic = store.audit_counts()
            last_run = store.last_run_id()
        finally:
            store.close()
        return {
            "program": self.policy.program,
            "in_scope": [r.raw for r in self.policy.in_scope],
            "out_of_scope": [r.raw for r in self.policy.out_of_scope],
            "counts": counts,
            "traffic": traffic,
            "last_run": last_run,
            "job": job,
        }

    def findings(self, include_suppressed: bool = True) -> list[dict]:
        store = Store(self.workdir / "bug_bounty.sqlite")
        try:
            groups = build_groups(store, include_suppressed=include_suppressed)
            keep = ("group_id", "category", "title", "severity", "confidence", "score", "low_signal",
                    "status", "affected", "detail", "reproduction", "verify", "first_seen", "is_new",
                    "finding_ids", "evidence_ids")
            return [{k: g[k] for k in keep} for g in groups]
        finally:
            store.close()

    def start_run(self, options: dict) -> dict:
        if not isinstance(options, dict):
            raise ValueError("run options must be an object")
        requested_stages = options.get("stages", list(STAGES))
        if not isinstance(requested_stages, list) or not requested_stages:
            raise ValueError("select at least one run stage")
        if any(not isinstance(s, str) or s not in STAGES for s in requested_stages):
            raise ValueError("one or more stages are not supported")
        stages = tuple(s for s in STAGES if s in set(requested_stages))

        requested_passive = options.get("passive", ["crtsh", "wayback"])
        if not isinstance(requested_passive, list) or any(not isinstance(s, str) for s in requested_passive):
            raise ValueError("passive sources must be a list")
        if "none" in requested_passive:
            if len(requested_passive) != 1:
                raise ValueError("choose 'none' or one or more passive sources")
            passive = ()
        else:
            unknown = set(requested_passive) - set(PASSIVE_SOURCES)
            if unknown:
                raise ValueError(f"unsupported passive source(s): {', '.join(sorted(unknown))}")
            passive = tuple(dict.fromkeys(requested_passive))

        force = options.get("force", False)
        if not isinstance(force, bool):
            raise ValueError("force must be true or false")
        checks = options.get("checks")
        if checks is not None:
            if not isinstance(checks, list) or any(not isinstance(c, str) for c in checks):
                raise ValueError("checks must be a list")
            unknown = set(checks) - set(CHECKS)
            if unknown:
                raise ValueError(f"unsupported check(s): {', '.join(sorted(unknown))}")
            checks = tuple(dict.fromkeys(checks))

        with self.lock:
            if self.job["running"]:
                raise RuntimeError("a run is already in progress")
            self.job = {"running": True, "started": utcnow(), "finished": None,
                        "stats": None, "error": None, "logs": ["Run queued"]}
        thread = threading.Thread(target=self._run, args=(stages, passive, force, checks), daemon=True)
        thread.start()
        return {"running": True, "stages": stages, "passive": passive, "force": force}

    def _run(self, stages: tuple[str, ...], passive: tuple[str, ...], force: bool,
             checks: tuple[str, ...] | None) -> None:
        pipe = None
        try:
            pipe = Pipeline(self.policy, self.workdir, log=self._log)
            stats = pipe.run(stages, force=force, passive=passive, checks=checks, fmt="md")
            with self.lock:
                self.job.update(running=False, finished=utcnow(), stats=stats)
            self._log("Run finished")
        except Exception as e:
            with self.lock:
                self.job.update(running=False, finished=utcnow(), error=str(e))
            self._log(f"Run failed: {e}")
        finally:
            if pipe is not None:
                pipe.close()

    def mark(self, finding_id: str, status: str, note: str = "") -> int:
        if not isinstance(finding_id, str) or not finding_id.strip() or len(finding_id) > 128:
            raise ValueError("finding id is invalid")
        if status not in STATUSES:
            raise ValueError("status is not supported")
        if not isinstance(note, str) or len(note) > 2000:
            raise ValueError("note must be 2000 characters or fewer")
        store = Store(self.workdir / "bug_bounty.sqlite")
        try:
            return store.set_status(finding_id, status, note)
        finally:
            store.close()

    def report(self, fmt: str) -> tuple[str, str]:
        if fmt not in ("md", "json"):
            raise ValueError("report format must be md or json")
        with self.lock:
            if self.job["running"]:
                raise RuntimeError("wait for the current run to finish before creating a report")
        pipe = Pipeline(self.policy, self.workdir)
        try:
            path, content = pipe.make_report(fmt)
            return path.name, content
        finally:
            pipe.close()


def _handler(state: UIState, token: str, html: str):
    class Handler(BaseHTTPRequestHandler):
        server_version = "bug-bounty-ui"

        def log_message(self, _format, *args):
            return

        def _send(self, status: int, body: bytes, content_type: str) -> None:
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Content-Security-Policy",
                             "default-src 'self'; connect-src 'self'; img-src 'self' data:; "
                             "style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; "
                             "object-src 'none'; base-uri 'none'; frame-ancestors 'none'")
            self.end_headers()
            self.wfile.write(body)

        def _json(self, status: int, data: dict) -> None:
            self._send(status, json.dumps(data, default=str).encode("utf-8"), "application/json; charset=utf-8")

        def _host_ok(self) -> bool:
            expected = f"127.0.0.1:{self.server.server_port}".lower()
            return self.headers.get("Host", "").lower() == expected

        def _mutation_ok(self) -> bool:
            origin = f"http://127.0.0.1:{self.server.server_port}"
            supplied = self.headers.get("X-BUG_BOUNTY-Token", "")
            return self.headers.get("Origin") == origin and secrets.compare_digest(supplied, token)

        def _read_json(self) -> dict:
            if self.headers.get_content_type() != "application/json":
                raise ValueError("send application/json")
            try:
                size = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                raise ValueError("invalid content length") from None
            if size < 0 or size > 65536:
                raise ValueError("request body is too large")
            data = json.loads(self.rfile.read(size).decode("utf-8"))
            if not isinstance(data, dict):
                raise ValueError("request body must be a JSON object")
            return data

        def do_GET(self):
            if not self._host_ok():
                self._json(403, {"error": "host is not allowed"})
                return
            path = urlsplit(self.path).path
            if path == "/":
                self._send(200, html.encode("utf-8"), "text/html; charset=utf-8")
            elif path == "/api/config":
                self._json(200, {"program": state.policy.program, "stages": STAGES,
                                 "passive_sources": sorted(PASSIVE_SOURCES), "checks": sorted(CHECKS),
                                 "statuses": STATUSES, "in_scope": [r.raw for r in state.policy.in_scope],
                                 "out_of_scope": [r.raw for r in state.policy.out_of_scope]})
            elif path == "/api/status":
                self._json(200, state.snapshot())
            elif path == "/api/findings":
                self._json(200, {"findings": state.findings()})
            else:
                self._json(404, {"error": "not found"})

        def do_POST(self):
            if not self._host_ok() or not self._mutation_ok():
                self._json(403, {"error": "request origin or UI token is invalid"})
                return
            try:
                data = self._read_json()
                path = urlsplit(self.path).path
                if path == "/api/run":
                    result = state.start_run(data)
                    self._json(202, result)
                elif path == "/api/mark":
                    changed = state.mark(data.get("id"), data.get("status"), data.get("note", ""))
                    self._json(200 if changed else 404, {"updated": changed})
                elif path == "/api/report":
                    filename, content = state.report(data.get("format", "md"))
                    self._json(200, {"filename": filename, "content": content})
                else:
                    self._json(404, {"error": "not found"})
            except RuntimeError as e:
                self._json(409, {"error": str(e)})
            except (ValueError, json.JSONDecodeError, UnicodeDecodeError) as e:
                self._json(400, {"error": str(e)})
            except Exception as e:
                self._json(500, {"error": str(e)})

    return Handler


def serve_ui(policy: Policy, workdir: str | Path, *, port: int = 8765, open_browser: bool = True) -> None:
    """Serve the local UI on loopback until Ctrl-C."""
    if not 0 <= port <= 65535:
        raise ValueError("port must be between 0 and 65535")
    template = Path(__file__).with_name("ui.html").read_text(encoding="utf-8")
    token = secrets.token_urlsafe(32)
    html = template.replace("__BUG_BOUNTY_UI_TOKEN__", json.dumps(token))
    state = UIState(policy, workdir)
    server = ThreadingHTTPServer(("127.0.0.1", port), _handler(state, token, html))
    server.daemon_threads = True
    url = f"http://127.0.0.1:{server.server_port}/"
    print(f"bug-bounty UI for {policy.program}: {url} (Ctrl-C to stop)")
    if open_browser:
        webbrowser.open(url)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("bug-bounty UI stopped")
    finally:
        server.server_close()

"""Tests for Phase 3 Celery + Redis worker integration."""
from __future__ import annotations

import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

pytest.importorskip("celery")
pytest.importorskip("fastapi")
pytest.importorskip("httpx")
from fastapi.testclient import TestClient  # noqa: E402

from services.api.config import Settings  # noqa: E402
from services.api.main import create_app  # noqa: E402
from services.api.service import PlatformService  # noqa: E402
from services.worker.celery_app import celery_app  # noqa: E402
from services.worker.tasks import run_scan_task  # noqa: E402

AUTH = {"Authorization": "Bearer worker-test-key"}


def test_celery_app_uses_safe_json_serialization_and_late_acks():
    assert celery_app.conf.task_serializer == "json"
    assert celery_app.conf.result_serializer == "json"
    assert celery_app.conf.accept_content == ["json"]
    assert celery_app.conf.task_acks_late is True
    assert celery_app.conf.worker_prefetch_multiplier == 1


def test_enqueue_failure_marks_scan_failed_and_unlocks_program(tmp_path):
    def broken_dispatch(_scan_id: str) -> str:
        raise ConnectionError("redis unreachable")

    settings = Settings(data_dir=tmp_path / "data", api_key="worker-test-key", queue_backend="celery", cookie_secure=False)
    app = create_app(settings, dispatcher=broken_dispatch)
    with TestClient(app) as client:
        assert client.post(
            "/api/v1/programs",
            json={"policy": {"program": "Acme", "in_scope": ["example.com"]}},
            headers=AUTH,
        ).status_code == 201

        r = client.post(
            "/api/v1/scans",
            json={"program": "acme", "stages": ["discover"], "passive": ["none"]},
            headers=AUTH,
        )
        assert r.status_code == 503

        scans = client.get("/api/v1/scans?program=acme", headers=AUTH).json()["scans"]
        assert len(scans) == 1
        assert scans[0]["status"] == "failed"
        assert "redis unreachable" in scans[0]["error"]

        # Program is unlocked (active_scan_id cleared)
        prog = client.get("/api/v1/programs/acme", headers=AUTH).json()
        assert prog["active_scan_id"] is None


def test_cross_process_cancel_flag_prevents_execution(tmp_path, monkeypatch):
    data_dir = tmp_path / "data"
    monkeypatch.setenv("BB_DATA_DIR", str(data_dir))
    svc = PlatformService(data_dir, queue_backend="celery", dispatcher=lambda sid: f"broker:{sid}")
    try:
        svc.create_program({"program": "Cancel Test", "in_scope": ["example.com"]})
        scan = svc.create_scan(
            program="cancel-test",
            stages=["discover", "checks"],
            passive=["none"],
            checks=None,
            force=False,
            fmt="md",
            created_by="tester",
        )
        assert scan["worker_task_id"] == f"broker:{scan['scan_id']}"
        assert scan["status"] == "queued"

        # Simulate API requesting cancel before worker picks up job
        svc.cancel_scan(scan["scan_id"])

        # Worker executes task and respects cancel_requested persisted in SQLite
        result = run_scan_task.apply(args=[scan["scan_id"]]).get()
        assert result["status"] == "cancelled"
        events = [e["event"] for e in svc.scan_events(scan_id=scan["scan_id"])]
        assert "cancelled" in events
        assert "finished" in events
    finally:
        svc.close()


class _Target(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        return

    def do_GET(self):
        body = b"<title>Worker Demo</title>"
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)


def test_celery_task_executes_scan_end_to_end(tmp_path, monkeypatch):
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _Target)
    port = srv.server_address[1]
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    data_dir = tmp_path / "data"
    monkeypatch.setenv("BB_DATA_DIR", str(data_dir))
    svc = PlatformService(data_dir, queue_backend="celery", dispatcher=lambda sid: f"task:{sid}")
    try:
        svc.create_program({
            "program": "Worker Local",
            "in_scope": [f"127.0.0.1:{port}"],
            "allowed_ports": [port],
            "probe_ports": [port],
            "rate_limit": {"requests_per_second": 100, "per_host_requests_per_second": 100},
            "checks": ["headers"],
        })
        scan = svc.create_scan(
            program="worker-local",
            stages=["discover", "checks", "report"],
            passive=["none"],
            checks=["headers"],
            force=False,
            fmt="json",
            created_by="tester",
        )
        result = run_scan_task.apply(args=[scan["scan_id"]]).get()
        assert result["status"] == "completed", result
        assert result["stats"]["counts"]["live_services"] == 1
        assert svc.get_scan(scan["scan_id"])["status"] == "completed"
    finally:
        svc.close()
        srv.shutdown()
        srv.server_close()

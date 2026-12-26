"""Tests for the Phase 2 FastAPI service (services/api)."""
from __future__ import annotations

import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

fastapi = pytest.importorskip("fastapi")
pytest.importorskip("httpx")
from fastapi.testclient import TestClient  # noqa: E402

from bug_bounty.models import Finding  # noqa: E402
from services.api.config import Settings  # noqa: E402
from services.api.main import create_app  # noqa: E402


API_KEY = "test-api-key-123456"
ADMIN_USER = "alice"
ADMIN_PASS = "super-secret-password"
SESSION_SECRET = "signing-secret-for-tests-only"


def _make_client(tmp_path, **overrides) -> TestClient:
    defaults = {
        "data_dir": tmp_path / "api-data",
        "api_key": API_KEY,
        "admin_username": ADMIN_USER,
        "admin_password": ADMIN_PASS,
        "session_secret": SESSION_SECRET,
        "cookie_secure": False,
    }
    defaults.update(overrides)
    app = create_app(Settings(**defaults))
    return TestClient(app)


AUTH_HEADERS = {"Authorization": f"Bearer {API_KEY}"}


def test_health_public_and_unconfigured_auth_fails_closed(tmp_path):
    with _make_client(tmp_path, api_key="", admin_password="", session_secret="") as client:
        r = client.get("/api/v1/health")
        assert r.status_code == 200
        assert r.json() == {"status": "ok", "auth_configured": False, "queue_backend": "thread"}
        assert client.get("/api/v1/dashboard").status_code == 503
        assert client.post("/api/v1/auth/login", json={"username": "a", "password": "b"}).status_code == 503


def test_auth_cookie_and_bearer_flows(tmp_path):
    with _make_client(tmp_path) as client:
        assert client.get("/api/v1/meta").status_code == 401
        assert client.get("/api/v1/meta", headers={"Authorization": "Bearer wrong"}).status_code == 401

        # Bearer key works
        r = client.get("/api/v1/auth/me", headers=AUTH_HEADERS)
        assert r.status_code == 200
        assert r.json()["method"] == "api_key"

        # Bad password fails
        bad = client.post("/api/v1/auth/login", json={"username": ADMIN_USER, "password": "nope"})
        assert bad.status_code == 401

        # Valid cookie login works
        ok = client.post("/api/v1/auth/login", json={"username": ADMIN_USER, "password": ADMIN_PASS})
        assert ok.status_code == 200
        assert ok.json()["user"] == ADMIN_USER
        me = client.get("/api/v1/auth/me")
        assert me.status_code == 200
        assert me.json() == {"user": ADMIN_USER, "method": "session"}

        # Logout clears cookie
        client.post("/api/v1/auth/logout")
        assert client.get("/api/v1/auth/me").status_code == 401


def test_program_validation_redaction_and_scope_check(tmp_path, monkeypatch):
    monkeypatch.setenv("BB_TEST_TOKEN", "never-leak-this")
    with _make_client(tmp_path) as client:
        # Reject forbidden local-file / proxy policy keys
        for bad_extra in ({"content_wordlist": "/etc/passwd"}, {"brute_wordlist": "words.txt"}, {"proxy": "http://127.0.0.1:8080"}):
            policy = {"program": "Bad", "in_scope": ["example.com"], **bad_extra}
            r = client.post("/api/v1/programs", json={"policy": policy}, headers=AUTH_HEADERS)
            assert r.status_code == 400

        # Reject invalid slug traversal
        r = client.post(
            "/api/v1/programs",
            json={"slug": "../escape", "policy": {"program": "Acme", "in_scope": ["example.com"]}},
            headers=AUTH_HEADERS,
        )
        assert r.status_code == 400

        # Valid program with auth header env var: returned policy MUST redact secret value
        policy = {
            "program": "Acme Corp",
            "in_scope": ["example.com", "*.example.com"],
            "out_of_scope": ["admin.example.com"],
            "auth": [{"hosts": ["api.example.com"], "headers": {"Authorization": "Bearer ${BB_TEST_TOKEN}"}}],
        }
        created = client.post("/api/v1/programs", json={"policy": policy}, headers=AUTH_HEADERS)
        assert created.status_code == 201
        data = created.json()
        assert data["slug"] == "acme-corp"
        assert "never-leak-this" not in str(data)
        assert data["policy"]["auth"][0]["headers"]["Authorization"] == "<redacted>"

        # Scope check
        sc = client.post(
            "/api/v1/programs/acme-corp/scope-check",
            json={"targets": ["https://www.example.com/", "admin.example.com"]},
            headers=AUTH_HEADERS,
        )
        assert sc.status_code == 200
        results = {item["target"]: item["allowed"] for item in sc.json()["results"]}
        assert results == {"https://www.example.com/": True, "admin.example.com": False}

        # Duplicate slug -> 409
        dup = client.post("/api/v1/programs", json={"policy": policy}, headers=AUTH_HEADERS)
        assert dup.status_code == 409

        # Delete program
        assert client.delete("/api/v1/programs/acme-corp", headers=AUTH_HEADERS).status_code == 204
        assert client.get("/api/v1/programs/acme-corp", headers=AUTH_HEADERS).status_code == 404


def test_dashboard_findings_evidence_triage_audit_and_reports(tmp_path):
    with _make_client(tmp_path) as client:
        policy = {"program": "Demo", "in_scope": ["example.com"]}
        assert client.post("/api/v1/programs", json={"policy": policy}, headers=AUTH_HEADERS).status_code == 201

        # Seed store directly
        service = client.app.state.service
        store = service._open_store("demo")
        run_id = store.start_run("Demo", "abc123")
        store.record_probe("https://example.com/", "example.com", {"status": 200, "title": "Home"}, "sig1", run_id)
        store.upsert_asset("host", "example.com", "seed", run_id, host="example.com")
        store.audit({"event": "request", "method": "GET", "url": "https://example.com/", "status": 200}, run_id=run_id)
        ev_id = store.add_evidence(
            run_id, "cors", "https://example.com/api", "GET", "GET /api HTTP/1.1", 200, "HTTP/1.1 200 OK", "{}"
        )
        f = Finding(
            category="cors.reflected-origin",
            title="Reflected Origin header",
            severity="high",
            confidence="medium",
            host="example.com",
            asset="https://example.com/",
            detail="Origin reflected",
            key_detail="origin",
            evidence_ids=[ev_id],
            reproduction=["curl -s https://example.com/api"],
        )
        store.upsert_finding(f, run_id)
        store.finish_run(run_id, {"ok": True})
        store.close()

        # Dashboard
        dash = client.get("/api/v1/dashboard", headers=AUTH_HEADERS).json()
        assert dash["program_count"] == 1
        assert dash["hosts"] == 1
        assert dash["live_services"] == 1
        assert dash["finding_groups"] == 1
        assert dash["by_severity"]["high"] == 1

        # Assets
        assets = client.get("/api/v1/assets?program=demo&kind=service&live=true", headers=AUTH_HEADERS).json()
        assert assets["total"] == 1
        assert assets["items"][0]["value"] == "https://example.com/"

        # Findings list & full detail with evidence + submission_draft
        findings = client.get("/api/v1/findings?severity=high&q=reflected", headers=AUTH_HEADERS).json()["findings"]
        assert len(findings) == 1
        gid = findings[0]["group_id"]
        detail = client.get(f"/api/v1/findings/{gid}", headers=AUTH_HEADERS).json()
        assert detail["evidence"][0]["id"] == ev_id
        assert "submission_draft" in detail and "Reflected Origin header" in detail["submission_draft"]

        # Reject wildcard LIKE prefix injection
        assert client.patch("/api/v1/findings/%%%%", json={"status": "false_positive"}, headers=AUTH_HEADERS).status_code == 400

        # Triage status update
        upd = client.patch(
            f"/api/v1/findings/{gid}",
            json={"status": "triaged", "note": "confirmed lead"},
            headers=AUTH_HEADERS,
        )
        assert upd.status_code == 200
        assert upd.json()["updated"] == 1

        # Evidence & audit endpoints
        ev = client.get(f"/api/v1/evidence/demo/{ev_id}", headers=AUTH_HEADERS)
        assert ev.status_code == 200
        assert ev.json()["check_name"] == "cors"
        audit = client.get("/api/v1/audit?program=demo&tail=10", headers=AUTH_HEADERS).json()
        assert audit["counts"]["request"] == 1

        # Report generation & download
        rep = client.post(
            "/api/v1/reports",
            json={"program": "demo", "format": "json", "include_suppressed": False, "min_severity": "low"},
            headers=AUTH_HEADERS,
        )
        assert rep.status_code == 201
        rid = rep.json()["report_id"]
        assert len(client.get("/api/v1/reports?program=demo", headers=AUTH_HEADERS).json()["reports"]) == 1
        dl = client.get(f"/api/v1/reports/{rid}/download", headers=AUTH_HEADERS)
        assert dl.status_code == 200
        assert "Reflected Origin header" in dl.text


class _LocalTarget(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        return

    def do_GET(self):
        body = b"<title>API Demo</title>"
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)


def test_scan_lifecycle_and_sse_events(tmp_path):
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _LocalTarget)
    port = srv.server_address[1]
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    try:
        with _make_client(tmp_path) as client:
            policy = {
                "program": "Local Scan",
                "in_scope": [f"127.0.0.1:{port}"],
                "allowed_ports": [port],
                "probe_ports": [port],
                "rate_limit": {"requests_per_second": 100, "per_host_requests_per_second": 100},
                "checks": ["headers"],
            }
            assert client.post("/api/v1/programs", json={"policy": policy}, headers=AUTH_HEADERS).status_code == 201

            created = client.post(
                "/api/v1/scans",
                json={"program": "local-scan", "stages": ["discover", "checks", "report"], "passive": ["none"], "format": "json"},
                headers=AUTH_HEADERS,
            )
            assert created.status_code == 202
            scan_id = created.json()["scan_id"]

            # Poll briefly until background scan completes
            deadline = time.time() + 10
            state = None
            while time.time() < deadline:
                state = client.get(f"/api/v1/scans/{scan_id}", headers=AUTH_HEADERS).json()
                if state["status"] in ("completed", "failed", "cancelled"):
                    break
                time.sleep(0.05)

            assert state is not None
            assert state["status"] == "completed", state
            assert state["stats"]["counts"]["live_services"] == 1

            # Cancelling a finished scan returns 409
            assert client.post(f"/api/v1/scans/{scan_id}/cancel", headers=AUTH_HEADERS).status_code == 409

            # SSE backlog returns structured events
            ev_resp = client.get(f"/api/v1/events?scan_id={scan_id}&follow=false", headers=AUTH_HEADERS)
            assert ev_resp.status_code == 200
            assert "text/event-stream" in ev_resp.headers["content-type"]
            assert "event: queued" in ev_resp.text
            assert "event: stage_started" in ev_resp.text
            assert "event: finished" in ev_resp.text
    finally:
        srv.shutdown()
        srv.server_close()

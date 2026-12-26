"""Tests for Phase 6 production readiness: readiness probe, metrics, rate limits, request ID, and backup."""
from __future__ import annotations

import json
import os
import time
from pathlib import Path

import pytest

pytest.importorskip("fastapi")
pytest.importorskip("httpx")
from fastapi.testclient import TestClient  # noqa: E402

from bug_bounty.store import Store  # noqa: E402
from services.api.backup import backup_data_dir  # noqa: E402
from services.api.config import Settings  # noqa: E402
from services.api.main import create_app  # noqa: E402

AUTH = {"Authorization": "Bearer ops-key"}


def _client(tmp_path, **overrides) -> TestClient:
    cfg = {
        "data_dir": tmp_path / "data",
        "api_key": "ops-key",
        "cookie_secure": False,
        "rate_limit_per_minute": 120,
        "metrics_public": False,
    }
    cfg.update(overrides)
    return TestClient(create_app(Settings(**cfg)))


def test_readiness_request_id_and_authenticated_prometheus_metrics(tmp_path):
    with _client(tmp_path) as client:
        r = client.get("/api/v1/ready", headers={"X-Request-ID": "trace-abc-123"})
        assert r.status_code == 200
        assert r.headers["X-Request-ID"] == "trace-abc-123"
        assert r.json()["ready"] is True
        assert r.json()["checks"]["database"] == "ok"

        # Metrics fail closed by default
        assert client.get("/api/v1/metrics").status_code == 401
        m = client.get("/api/v1/metrics", headers=AUTH)
        assert m.status_code == 200
        assert "bb_http_requests_total" in m.text
        assert "bb_http_request_duration_ms_count" in m.text


def test_rate_limiter_enforces_429_but_exempts_health_and_ready(tmp_path):
    with _client(tmp_path, rate_limit_per_minute=2) as client:
        assert client.get("/api/v1/meta", headers=AUTH).status_code == 200
        assert client.get("/api/v1/meta", headers=AUTH).status_code == 200
        assert client.get("/api/v1/meta", headers=AUTH).status_code == 429

        # Health & readiness stay reachable even when rate-limited
        assert client.get("/api/v1/health").status_code == 200
        assert client.get("/api/v1/ready").status_code == 200


def test_wal_safe_backup_and_retention_pruning(tmp_path):
    data_dir = tmp_path / "data"
    out_dir = tmp_path / "backups"
    work_db = data_dir / "programs" / "demo" / "work" / "bug_bounty.sqlite"
    store = Store(work_db)
    run_id = store.start_run("Demo", "dig1")
    store.upsert_asset("host", "example.com", "seed", run_id, host="example.com")
    store.close()

    # Create an expired backup directory
    old_dir = out_dir / "backup-20200101T000000Z"
    old_dir.mkdir(parents=True)
    old_ts = time.time() - (30 * 86400)
    os.utime(old_dir, (old_ts, old_ts))

    result = backup_data_dir(data_dir, out_dir, retain_days=14)
    assert result["file_count"] == 1
    assert result["pruned"] == 1
    assert not old_dir.exists()

    snap = Path(result["snapshot"])
    manifest = json.loads((snap / "manifest.json").read_text(encoding="utf-8"))
    assert len(manifest["files"]) == 1
    assert len(manifest["files"][0]["sha256"]) == 64

    # Verify restored SQLite copy is readable
    restored = Store(snap / manifest["files"][0]["path"])
    assert len(restored.assets("host")) == 1
    restored.close()

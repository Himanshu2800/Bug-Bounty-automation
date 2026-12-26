"""Tests for Phase 5 SQLAlchemy multi-tenant schema, RBAC, SQLite migration, and artifact storage."""
from __future__ import annotations

import os

import pytest

pytest.importorskip("sqlalchemy")

from bug_bounty.models import Finding  # noqa: E402
from bug_bounty.store import Store  # noqa: E402
from services.api.database.migrate_sqlite import migrate_store_to_db  # noqa: E402
from services.api.database.models import Base, Evidence, FindingGroupRecord  # noqa: E402
from services.api.database.repository import TenantRepository  # noqa: E402
from services.api.database.security import AuthorizationError, hash_password, require_role, verify_password  # noqa: E402
from services.api.database.session import build_engine, make_session_factory  # noqa: E402
from services.api.storage import LocalArtifactStorage  # noqa: E402


@pytest.fixture
def db_session(tmp_path):
    url = os.environ.get("BB_TEST_DATABASE_URL") or f"sqlite:///{tmp_path / 'test_saas.sqlite'}"
    engine = build_engine(url)
    Base.metadata.drop_all(engine)
    Base.metadata.create_all(engine)
    factory = make_session_factory(engine)
    with factory() as session:
        yield session
    engine.dispose()


def test_password_hashing_and_rbac():
    encoded = hash_password("correct-horse-battery-staple")
    assert encoded.startswith("scrypt$")
    assert verify_password("correct-horse-battery-staple", encoded)
    assert not verify_password("wrong", encoded)

    require_role("owner", "admin")
    require_role("analyst", "analyst")
    with pytest.raises(AuthorizationError):
        require_role("viewer", "analyst")
    with pytest.raises(AuthorizationError):
        require_role(None, "viewer")


def test_workspace_isolation_api_keys_and_quotas(db_session):
    repo = TenantRepository(db_session)
    u1 = repo.create_user("owner1@example.com", "pass-123456")
    u2 = repo.create_user("owner2@example.com", "pass-123456")
    ws_a = repo.create_workspace("alpha", "Alpha Team", owner_user_id=u1.id, max_programs=1)
    ws_b = repo.create_workspace("beta", "Beta Team", owner_user_id=u2.id)

    assert repo.member_role(ws_a.id, u1.id) == "owner"
    assert repo.member_role(ws_a.id, u2.id) is None

    # API key stores only SHA-256 hash, never plaintext
    key_row, plaintext = repo.create_api_key(ws_a.id, "ci-key", role="analyst")
    assert plaintext not in key_row.key_hash
    resolved = repo.resolve_api_key(plaintext)
    assert resolved is not None and resolved.workspace_id == ws_a.id
    assert repo.resolve_api_key("bb_live_invalid") is None

    # Program creation + quota + viewer RBAC rejection
    with pytest.raises(AuthorizationError):
        repo.create_program(ws_a.id, {"program": "No", "in_scope": ["example.com"]}, actor_role="viewer")

    p_a = repo.create_program(ws_a.id, {"program": "Alpha App", "in_scope": ["alpha.example.com"]}, actor_role="admin")
    p_b = repo.create_program(ws_b.id, {"program": "Beta App", "in_scope": ["beta.example.com"]}, actor_role="admin")

    with pytest.raises(ValueError, match="quota"):
        repo.create_program(ws_a.id, {"program": "Second", "in_scope": ["two.example.com"]}, actor_role="admin")

    # Cross-workspace isolation
    assert [p.id for p in repo.list_programs(ws_a.id)] == [p_a.id]
    assert repo.get_program(ws_a.id, p_b.slug) is None


def test_sqlite_migration_adapter_preserves_ids_status_and_is_idempotent(tmp_path, db_session):
    sqlite_path = tmp_path / "legacy.sqlite"
    store = Store(sqlite_path)
    run_id = store.start_run("Legacy Corp", "digest123")
    store.upsert_asset("host", "app.example.com", "seed", run_id, host="app.example.com")
    store.record_probe("https://app.example.com/", "app.example.com", {"status": 200, "title": "App"}, "sig1", run_id)
    ev_id = store.add_evidence(
        run_id, "cors", "https://app.example.com/api", "GET", "GET /api HTTP/1.1", 200, "HTTP/1.1 200 OK", "{}"
    )
    f = Finding(
        category="cors.reflected-origin",
        title="Reflected Origin",
        severity="high",
        confidence="high",
        host="app.example.com",
        asset="https://app.example.com/",
        detail="Origin reflected",
        key_detail="origin",
        evidence_ids=[ev_id],
    )
    store.upsert_finding(f, run_id)
    store.set_status(f.finding_id, "triaged", "verified manually")
    store.audit({"event": "request", "method": "GET", "url": "https://app.example.com/", "status": 200}, run_id=run_id)
    store.finish_run(run_id, {"ok": True})
    store.close()

    policy = {"program": "Legacy Corp", "in_scope": ["example.com", "*.example.com"], "out_of_scope": ["admin.example.com"]}
    first = migrate_store_to_db(sqlite_path, db_session, workspace_slug="legacy-ws", policy_dict=policy)
    assert first == {"assets": 2, "evidence": 1, "findings": 1, "groups": 1, "audit": 1}

    # Verify exact finding_id, group_id, status, note preserved
    repo = TenantRepository(db_session)
    ws_id = repo.list_programs(db_session.query(Evidence).first().workspace_id)[0].workspace_id
    migrated = repo.list_findings(ws_id)
    assert len(migrated) == 1
    assert migrated[0].finding_id == f.finding_id
    assert migrated[0].group_id == f.group_id
    assert migrated[0].status == "triaged"
    assert migrated[0].note == "verified manually"

    # Cross-workspace isolation on findings
    other_ws = repo.create_workspace("other", "Other")
    assert repo.list_findings(other_ws.id) == []
    assert repo.update_finding_status(other_ws.id, f.finding_id, "false_positive", actor_role="owner") is None

    # Idempotent re-run creates zero duplicates
    second = migrate_store_to_db(sqlite_path, db_session, workspace_slug="legacy-ws", policy_dict=policy)
    assert second == {"assets": 0, "evidence": 0, "findings": 0, "groups": 0, "audit": 0}
    assert db_session.query(FindingGroupRecord).count() == 1


def test_local_artifact_storage_and_traversal_block(tmp_path):
    storage = LocalArtifactStorage(tmp_path / "artifacts")
    key = storage.put_bytes("ws1/report-001.json", b'{"ok":true}', content_type="application/json")
    assert key == "ws1/report-001.json"
    assert storage.get_bytes(key) == b'{"ok":true}'

    with pytest.raises(ValueError):
        storage.put_bytes("../escape.txt", b"bad")
    with pytest.raises(ValueError):
        storage.get_bytes("/etc/passwd")

    storage.delete(key)
    with pytest.raises(FileNotFoundError):
        storage.get_bytes(key)

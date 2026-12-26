"""Idempotent SQLite -> PostgreSQL/SQLAlchemy migration adapter.

Preserves existing finding_id, group_id, triage statuses, notes, assets, evidence, and audit logs.
Usage:
    python -m services.api.database.migrate_sqlite \
      --sqlite bug-bounty-work/example/bug_bounty.sqlite \
      --database-url postgresql+psycopg://... \
      --workspace acme \
      --program "Acme Corp" \
      --in-scope example.com
"""
from __future__ import annotations

import argparse
import json
import uuid
from pathlib import Path

from sqlalchemy import select
from sqlalchemy.orm import Session

from bug_bounty.models import cvss_like_score
from bug_bounty.scope import Policy
from bug_bounty.store import Store

from .models import (
    Asset,
    AuditEvent,
    Evidence,
    FindingGroupRecord,
    FindingRecord,
    Program,
    ScopeRule,
    Workspace,
)
from .session import build_engine, make_session_factory


def migrate_store_to_db(
    sqlite_path: str | Path,
    session: Session,
    *,
    workspace_slug: str,
    workspace_name: str | None = None,
    policy_dict: dict,
) -> dict[str, int]:
    """Import one legacy bug_bounty.sqlite Store into a workspace/program idempotently."""
    policy = Policy.from_dict(policy_dict, base_dir=None)
    store = Store(sqlite_path)
    counts = {"assets": 0, "evidence": 0, "findings": 0, "groups": 0, "audit": 0}
    try:
        ws = session.execute(select(Workspace).where(Workspace.slug == workspace_slug)).scalar_one_or_none()
        if ws is None:
            ws = Workspace(id=str(uuid.uuid4()), slug=workspace_slug, name=workspace_name or workspace_slug)
            session.add(ws)
            session.flush()

        prog = session.execute(
            select(Program).where(Program.workspace_id == ws.id, Program.slug == policy.slug)
        ).scalar_one_or_none()
        if prog is None:
            prog = Program(
                id=str(uuid.uuid4()),
                workspace_id=ws.id,
                slug=policy.slug,
                name=policy.program,
                policy_json=json.dumps(policy_dict),
                policy_digest=policy.digest,
            )
            session.add(prog)
            session.flush()
            for r in policy.in_scope:
                session.add(
                    ScopeRule(id=str(uuid.uuid4()), workspace_id=ws.id, program_id=prog.id, rule_type="in_scope", raw_rule=r.raw)
                )
            for r in policy.out_of_scope:
                session.add(
                    ScopeRule(id=str(uuid.uuid4()), workspace_id=ws.id, program_id=prog.id, rule_type="out_of_scope", raw_rule=r.raw)
                )

        # 1. Assets
        for a in store.assets():
            existing = session.execute(
                select(Asset).where(Asset.program_id == prog.id, Asset.kind == a["kind"], Asset.value == a["value"])
            ).scalar_one_or_none()
            if existing is None:
                session.add(
                    Asset(
                        id=str(uuid.uuid4()),
                        workspace_id=ws.id,
                        program_id=prog.id,
                        kind=a["kind"],
                        value=a["value"],
                        host=a.get("host"),
                        live=bool(a.get("live")),
                        sources_json=json.dumps(a.get("sources") or []),
                        tags_json=json.dumps(a.get("tags") or []),
                        risk_score=float(a.get("risk_score") or 0.0),
                        probe_json=json.dumps(a["probe"]) if a.get("probe") is not None else None,
                        probe_hash=a.get("probe_hash"),
                        fp_json=json.dumps(a["fingerprint"]) if a.get("fingerprint") is not None else None,
                        fp_hash=a.get("fp_hash"),
                        chk_hash=a.get("chk_hash"),
                        first_seen=a.get("first_seen"),
                        last_seen=a.get("last_seen"),
                    )
                )
                counts["assets"] += 1
            else:
                existing.live = bool(a.get("live"))
                existing.last_seen = a.get("last_seen")
                existing.risk_score = float(a.get("risk_score") or 0.0)

        # 2. Evidence
        for row in store._q("SELECT * FROM evidence ORDER BY id"):
            ev = dict(row)
            existing = session.execute(
                select(Evidence).where(Evidence.program_id == prog.id, Evidence.legacy_id == ev["id"])
            ).scalar_one_or_none()
            if existing is None:
                session.add(
                    Evidence(
                        id=str(uuid.uuid4()),
                        workspace_id=ws.id,
                        program_id=prog.id,
                        legacy_id=ev["id"],
                        run_id=ev.get("run_id"),
                        check_name=ev.get("check_name") or "",
                        url=ev.get("url") or "",
                        method=ev.get("method") or "GET",
                        request_text=ev.get("request_text") or "",
                        status=ev.get("status"),
                        response_head=ev.get("response_head") or "",
                        body_snippet=ev.get("body_snippet") or "",
                        ts=ev.get("ts"),
                    )
                )
                counts["evidence"] += 1

        # 3. Findings (preserving exact finding_id, group_id, status, and note)
        grouped: dict[str, list[dict]] = {}
        for f in store.findings():
            grouped.setdefault(f["group_id"], []).append(f)
            existing = session.execute(
                select(FindingRecord).where(
                    FindingRecord.program_id == prog.id,
                    FindingRecord.finding_id == f["finding_id"],
                )
            ).scalar_one_or_none()
            if existing is None:
                session.add(
                    FindingRecord(
                        id=str(uuid.uuid4()),
                        workspace_id=ws.id,
                        program_id=prog.id,
                        finding_id=f["finding_id"],
                        group_id=f["group_id"],
                        category=f["category"],
                        title=f["title"],
                        severity=f["severity"],
                        confidence=f["confidence"],
                        host=f["host"],
                        asset=f["asset"],
                        detail=f["detail"],
                        key_detail=f.get("key_detail") or "",
                        evidence_ids_json=json.dumps(f.get("evidence_ids") or []),
                        reproduction_json=json.dumps(f.get("reproduction") or []),
                        low_signal=bool(f.get("low_signal")),
                        extra_json=json.dumps(f.get("extra") or {}),
                        status=f.get("status") or "new",
                        note=f.get("note"),
                        first_seen=f.get("first_seen"),
                        last_seen=f.get("last_seen"),
                        seen_count=int(f.get("seen_count") or 1),
                    )
                )
                counts["findings"] += 1
            else:
                existing.status = f.get("status") or existing.status
                existing.note = f.get("note") if f.get("note") is not None else existing.note
                existing.last_seen = f.get("last_seen")
                existing.seen_count = int(f.get("seen_count") or existing.seen_count)

        # 4. Finding groups
        for gid, members in grouped.items():
            lead = members[0]
            existing_grp = session.execute(
                select(FindingGroupRecord).where(
                    FindingGroupRecord.program_id == prog.id,
                    FindingGroupRecord.group_id == gid,
                )
            ).scalar_one_or_none()
            score = cvss_like_score(lead["severity"], lead["confidence"], bool(lead.get("low_signal")))
            if existing_grp is None:
                session.add(
                    FindingGroupRecord(
                        id=str(uuid.uuid4()),
                        workspace_id=ws.id,
                        program_id=prog.id,
                        group_id=gid,
                        category=lead["category"],
                        title=lead["title"],
                        severity=lead["severity"],
                        confidence=lead["confidence"],
                        score=score,
                        low_signal=bool(lead.get("low_signal")),
                        status=lead.get("status") or "new",
                        affected_count=len(members),
                        first_seen=lead.get("first_seen"),
                        last_seen=lead.get("last_seen"),
                    )
                )
                counts["groups"] += 1
            else:
                existing_grp.affected_count = len(members)
                existing_grp.status = lead.get("status") or existing_grp.status

        # 5. Audit events (append-only only if program had none yet to keep re-runs idempotent)
        has_audit = session.execute(
            select(AuditEvent.id).where(AuditEvent.program_id == prog.id).limit(1)
        ).first()
        if not has_audit:
            for row in store._q("SELECT * FROM audit ORDER BY id"):
                a = dict(row)
                session.add(
                    AuditEvent(
                        id=str(uuid.uuid4()),
                        workspace_id=ws.id,
                        program_id=prog.id,
                        run_id=a.get("run_id"),
                        event=a.get("event") or "",
                        method=a.get("method"),
                        url=a.get("url"),
                        ip=a.get("ip"),
                        status=a.get("status"),
                        reason=a.get("reason"),
                        ts=a.get("ts"),
                    )
                )
                counts["audit"] += 1

        session.commit()
    finally:
        store.close()
    return counts


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Migrate legacy bug_bounty.sqlite into PostgreSQL/SQLAlchemy.")
    parser.add_argument("--sqlite", required=True, help="Path to bug_bounty.sqlite")
    parser.add_argument("--database-url", help="Target SQLAlchemy URL (defaults to BB_DATABASE_URL)")
    parser.add_argument("--workspace", required=True, help="Target workspace slug")
    parser.add_argument("--program", required=True, help="Program name")
    parser.add_argument("--in-scope", action="append", required=True, help="In-scope rule (repeatable)")
    parser.add_argument("--out-of-scope", action="append", default=[], help="Out-of-scope rule (repeatable)")
    args = parser.parse_args(argv)

    engine = build_engine(args.database_url)
    factory = make_session_factory(engine)
    with factory() as session:
        counts = migrate_store_to_db(
            args.sqlite,
            session,
            workspace_slug=args.workspace,
            policy_dict={
                "program": args.program,
                "in_scope": args.in_scope,
                "out_of_scope": args.out_of_scope,
            },
        )
    print(json.dumps(counts, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

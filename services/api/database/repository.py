"""Tenant-isolated repository functions: every query is scoped by workspace_id."""
from __future__ import annotations

import json
import uuid

from sqlalchemy import select
from sqlalchemy.orm import Session

from bug_bounty.scope import Policy

from .models import ApiKey, FindingRecord, Program, ScopeRule, User, Workspace, WorkspaceMember
from .security import generate_api_key, hash_api_key, hash_password, require_role


class TenantRepository:
    def __init__(self, session: Session):
        self.session = session

    def create_user(self, email: str, password: str) -> User:
        user = User(id=str(uuid.uuid4()), email=email.strip().lower(), password_hash=hash_password(password))
        self.session.add(user)
        self.session.commit()
        return user

    def create_workspace(
        self,
        slug: str,
        name: str,
        *,
        owner_user_id: str | None = None,
        max_concurrent_scans: int = 2,
        max_programs: int = 20,
    ) -> Workspace:
        ws = Workspace(
            id=str(uuid.uuid4()),
            slug=slug.strip().lower(),
            name=name.strip(),
            max_concurrent_scans=max_concurrent_scans,
            max_programs=max_programs,
        )
        self.session.add(ws)
        self.session.flush()
        if owner_user_id:
            self.session.add(
                WorkspaceMember(id=str(uuid.uuid4()), workspace_id=ws.id, user_id=owner_user_id, role="owner")
            )
        self.session.commit()
        return ws

    def add_member(self, workspace_id: str, user_id: str, role: str) -> WorkspaceMember:
        member = WorkspaceMember(id=str(uuid.uuid4()), workspace_id=workspace_id, user_id=user_id, role=role)
        self.session.add(member)
        self.session.commit()
        return member

    def member_role(self, workspace_id: str, user_id: str) -> str | None:
        stmt = select(WorkspaceMember.role).where(
            WorkspaceMember.workspace_id == workspace_id,
            WorkspaceMember.user_id == user_id,
        )
        return self.session.execute(stmt).scalar_one_or_none()

    def create_api_key(self, workspace_id: str, name: str, role: str = "analyst") -> tuple[ApiKey, str]:
        plaintext, prefix, digest = generate_api_key()
        row = ApiKey(
            id=str(uuid.uuid4()),
            workspace_id=workspace_id,
            name=name.strip(),
            key_prefix=prefix,
            key_hash=digest,
            role=role,
        )
        self.session.add(row)
        self.session.commit()
        return row, plaintext

    def resolve_api_key(self, plaintext: str) -> ApiKey | None:
        digest = hash_api_key(plaintext)
        stmt = select(ApiKey).where(ApiKey.key_hash == digest, ApiKey.revoked_at.is_(None))
        return self.session.execute(stmt).scalar_one_or_none()

    def create_program(self, workspace_id: str, policy_dict: dict, *, actor_role: str = "admin") -> Program:
        require_role(actor_role, "admin")
        policy = Policy.from_dict(policy_dict, base_dir=None)
        ws = self.session.get(Workspace, workspace_id)
        if ws is None:
            raise ValueError("workspace not found")
        existing_count = len(self.list_programs(workspace_id))
        if existing_count >= ws.max_programs:
            raise ValueError(f"workspace program quota reached ({ws.max_programs})")
        prog = Program(
            id=str(uuid.uuid4()),
            workspace_id=workspace_id,
            slug=policy.slug,
            name=policy.program,
            policy_json=json.dumps(policy_dict),
            policy_digest=policy.digest,
        )
        self.session.add(prog)
        self.session.flush()
        for rule in policy.in_scope:
            self.session.add(
                ScopeRule(id=str(uuid.uuid4()), workspace_id=workspace_id, program_id=prog.id, rule_type="in_scope", raw_rule=rule.raw)
            )
        for rule in policy.out_of_scope:
            self.session.add(
                ScopeRule(id=str(uuid.uuid4()), workspace_id=workspace_id, program_id=prog.id, rule_type="out_of_scope", raw_rule=rule.raw)
            )
        self.session.commit()
        return prog

    def list_programs(self, workspace_id: str) -> list[Program]:
        stmt = select(Program).where(Program.workspace_id == workspace_id).order_by(Program.slug)
        return list(self.session.execute(stmt).scalars().all())

    def get_program(self, workspace_id: str, slug: str) -> Program | None:
        stmt = select(Program).where(Program.workspace_id == workspace_id, Program.slug == slug)
        return self.session.execute(stmt).scalar_one_or_none()

    def list_findings(self, workspace_id: str, *, program_id: str | None = None) -> list[FindingRecord]:
        stmt = select(FindingRecord).where(FindingRecord.workspace_id == workspace_id)
        if program_id:
            stmt = stmt.where(FindingRecord.program_id == program_id)
        stmt = stmt.order_by(FindingRecord.category, FindingRecord.host)
        return list(self.session.execute(stmt).scalars().all())

    def update_finding_status(
        self,
        workspace_id: str,
        finding_id: str,
        status: str,
        note: str = "",
        *,
        actor_role: str = "analyst",
    ) -> FindingRecord | None:
        require_role(actor_role, "analyst")
        stmt = select(FindingRecord).where(
            FindingRecord.workspace_id == workspace_id,
            FindingRecord.finding_id == finding_id,
        )
        row = self.session.execute(stmt).scalar_one_or_none()
        if row is None:
            return None
        row.status = status
        row.note = note
        self.session.commit()
        return row

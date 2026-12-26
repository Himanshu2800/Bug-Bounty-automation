"""Pydantic request/response schemas for the v1 REST API."""
from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, Field


class LoginRequest(BaseModel):
    username: str = Field(..., min_length=1, max_length=128)
    password: str = Field(..., min_length=1, max_length=512)


class ProgramCreateRequest(BaseModel):
    slug: str | None = Field(default=None, max_length=80)
    policy: dict[str, Any]


class ProgramUpdateRequest(BaseModel):
    policy: dict[str, Any]


class ScopeCheckRequest(BaseModel):
    targets: list[str] = Field(..., min_length=1, max_length=200)


class ScanCreateRequest(BaseModel):
    program: str = Field(..., min_length=1, max_length=80)
    stages: list[str] | None = None
    passive: list[str] = Field(default_factory=lambda: ["crtsh", "wayback"])
    checks: list[str] | None = None
    force: bool = False
    format: Literal["md", "json", "pdf"] = "md"


class FindingUpdateRequest(BaseModel):
    status: str = Field(..., min_length=1, max_length=32)
    note: str = Field(default="", max_length=2000)
    program: str | None = Field(default=None, max_length=80)


class ReportCreateRequest(BaseModel):
    program: str = Field(..., min_length=1, max_length=80)
    format: Literal["md", "json", "pdf"] = "md"
    include_suppressed: bool = False
    min_severity: Literal["info", "low", "medium", "high", "critical"] = "info"

"""FastAPI application factory and REST v1 routes."""
from __future__ import annotations

import asyncio
import json
from contextlib import asynccontextmanager
from typing import AsyncIterator

from fastapi import Depends, FastAPI, HTTPException, Query, Request, Response, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse, StreamingResponse

from .auth import Principal, create_session_token, require_auth, verify_password_login
from .config import Settings
from .schemas import (
    FindingUpdateRequest,
    LoginRequest,
    ProgramCreateRequest,
    ProgramUpdateRequest,
    ReportCreateRequest,
    ScanCreateRequest,
    ScopeCheckRequest,
)
from .service import ApiError, PlatformService, ScanDispatcher

_TERMINAL_EVENTS = {"finished"}


def _build_dispatcher(cfg: Settings) -> ScanDispatcher | None:
    if cfg.queue_backend != "celery":
        return None

    def _enqueue(scan_id: str) -> str:
        from services.worker.tasks import enqueue_scan

        return enqueue_scan(scan_id)

    return _enqueue


def create_app(settings: Settings | None = None, *, dispatcher: ScanDispatcher | None = None) -> FastAPI:
    cfg = settings or Settings.from_env()
    resolved_dispatcher = dispatcher if dispatcher is not None else _build_dispatcher(cfg)
    service = PlatformService(cfg.data_dir, queue_backend=cfg.queue_backend, dispatcher=resolved_dispatcher)

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        try:
            yield
        finally:
            service.close()

    app = FastAPI(
        title="Bug Bounty Platform API",
        version="0.3.0",
        description="Read-only, scope-enforcing reconnaissance and triage API.",
        lifespan=lifespan,
    )
    app.state.settings = cfg
    app.state.service = service

    if cfg.cors_origins:
        app.add_middleware(
            CORSMiddleware,
            allow_origins=list(cfg.cors_origins),
            allow_credentials=True,
            allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
            allow_headers=["Authorization", "Content-Type"],
        )

    @app.middleware("http")
    async def security_headers(request: Request, call_next):
        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        if request.url.path.startswith("/api/"):
            response.headers["Cache-Control"] = "no-store"
        return response

    @app.exception_handler(ApiError)
    async def api_error_handler(_request: Request, exc: ApiError):
        return JSONResponse(status_code=exc.status_code, content={"detail": exc.message})

    # -- public health ---------------------------------------------------------------------

    @app.get("/api/v1/health")
    def health() -> dict:
        return {"status": "ok", "auth_configured": cfg.auth_configured, "queue_backend": cfg.queue_backend}

    # -- auth ------------------------------------------------------------------------------

    @app.post("/api/v1/auth/login")
    def login(body: LoginRequest, response: Response) -> dict:
        if not verify_password_login(cfg, body.username, body.password):
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="invalid credentials")
        token, exp = create_session_token(cfg, body.username)
        response.set_cookie(
            key=cfg.cookie_name,
            value=token,
            max_age=cfg.session_ttl_seconds,
            httponly=True,
            secure=cfg.cookie_secure,
            samesite="lax",
            path="/",
        )
        return {"user": body.username, "expires_at": exp}

    @app.post("/api/v1/auth/logout")
    def logout(response: Response) -> dict:
        response.delete_cookie(key=cfg.cookie_name, path="/", samesite="lax", secure=cfg.cookie_secure)
        return {"logged_out": True}

    @app.get("/api/v1/auth/me")
    def auth_me(principal: Principal = Depends(require_auth)) -> dict:
        return {"user": principal.subject, "method": principal.method}

    # -- meta / dashboard ------------------------------------------------------------------

    @app.get("/api/v1/meta")
    def meta(_principal: Principal = Depends(require_auth)) -> dict:
        return service.meta()

    @app.get("/api/v1/dashboard")
    def dashboard(
        program: str | None = Query(default=None),
        _principal: Principal = Depends(require_auth),
    ) -> dict:
        return service.dashboard(program=program)

    # -- programs --------------------------------------------------------------------------

    @app.get("/api/v1/programs")
    def list_programs(_principal: Principal = Depends(require_auth)) -> dict:
        return {"programs": service.list_programs()}

    @app.post("/api/v1/programs", status_code=status.HTTP_201_CREATED)
    def create_program(body: ProgramCreateRequest, _principal: Principal = Depends(require_auth)) -> dict:
        return service.create_program(body.policy, slug=body.slug)

    @app.get("/api/v1/programs/{slug}")
    def get_program(slug: str, _principal: Principal = Depends(require_auth)) -> dict:
        return service.get_program(slug)

    @app.put("/api/v1/programs/{slug}")
    def update_program(slug: str, body: ProgramUpdateRequest, _principal: Principal = Depends(require_auth)) -> dict:
        return service.update_program(slug, body.policy)

    @app.delete("/api/v1/programs/{slug}", status_code=status.HTTP_204_NO_CONTENT)
    def delete_program(slug: str, _principal: Principal = Depends(require_auth)) -> Response:
        service.delete_program(slug)
        return Response(status_code=status.HTTP_204_NO_CONTENT)

    @app.post("/api/v1/programs/{slug}/scope-check")
    def scope_check(slug: str, body: ScopeCheckRequest, _principal: Principal = Depends(require_auth)) -> dict:
        return service.scope_check(slug, body.targets)

    # -- scans -----------------------------------------------------------------------------

    @app.get("/api/v1/scans")
    def list_scans(
        program: str | None = Query(default=None),
        scan_status: str | None = Query(default=None, alias="status"),
        limit: int = Query(default=50, ge=1, le=200),
        _principal: Principal = Depends(require_auth),
    ) -> dict:
        return {"scans": service.list_scans(program=program, status=scan_status, limit=limit)}

    @app.post("/api/v1/scans", status_code=status.HTTP_202_ACCEPTED)
    def create_scan(body: ScanCreateRequest, principal: Principal = Depends(require_auth)) -> dict:
        return service.create_scan(
            program=body.program,
            stages=body.stages,
            passive=body.passive,
            checks=body.checks,
            force=body.force,
            fmt=body.format,
            created_by=principal.subject,
        )

    @app.get("/api/v1/scans/{scan_id}")
    def get_scan(scan_id: str, _principal: Principal = Depends(require_auth)) -> dict:
        return service.get_scan(scan_id)

    @app.post("/api/v1/scans/{scan_id}/cancel")
    def cancel_scan(scan_id: str, _principal: Principal = Depends(require_auth)) -> dict:
        return service.cancel_scan(scan_id)

    # -- assets / findings / evidence / audit ----------------------------------------------

    @app.get("/api/v1/assets")
    def list_assets(
        program: str | None = Query(default=None),
        kind: str | None = Query(default=None),
        live: bool | None = Query(default=None),
        q: str | None = Query(default=None),
        limit: int = Query(default=200, ge=1, le=1000),
        offset: int = Query(default=0, ge=0),
        _principal: Principal = Depends(require_auth),
    ) -> dict:
        return service.list_assets(program=program, kind=kind, live=live, q=q, limit=limit, offset=offset)

    @app.get("/api/v1/findings")
    def list_findings(
        program: str | None = Query(default=None),
        severity: str | None = Query(default=None),
        finding_status: str | None = Query(default=None, alias="status"),
        q: str | None = Query(default=None),
        include_suppressed: bool = Query(default=True),
        _principal: Principal = Depends(require_auth),
    ) -> dict:
        items = service.list_findings(
            program=program,
            severity=severity,
            status=finding_status,
            q=q,
            include_suppressed=include_suppressed,
        )
        return {"findings": items}

    @app.get("/api/v1/findings/{finding_id}")
    def get_finding(
        finding_id: str,
        program: str | None = Query(default=None),
        _principal: Principal = Depends(require_auth),
    ) -> dict:
        return service.get_finding_detail(finding_id, program=program)

    @app.patch("/api/v1/findings/{finding_id}")
    def update_finding(
        finding_id: str,
        body: FindingUpdateRequest,
        _principal: Principal = Depends(require_auth),
    ) -> dict:
        return service.update_finding_status(
            finding_id,
            status=body.status,
            note=body.note,
            program=body.program,
        )

    @app.get("/api/v1/evidence/{program}/{evidence_id}")
    def get_evidence(program: str, evidence_id: int, _principal: Principal = Depends(require_auth)) -> dict:
        return service.get_evidence(program, evidence_id)

    @app.get("/api/v1/audit")
    def audit_tail(
        program: str = Query(...),
        tail: int = Query(default=50, ge=1, le=500),
        _principal: Principal = Depends(require_auth),
    ) -> dict:
        return service.audit_tail(program, tail=tail)

    # -- reports ---------------------------------------------------------------------------

    @app.get("/api/v1/reports")
    def list_reports(
        program: str | None = Query(default=None),
        limit: int = Query(default=50, ge=1, le=200),
        _principal: Principal = Depends(require_auth),
    ) -> dict:
        return {"reports": service.list_reports(program=program, limit=limit)}

    @app.post("/api/v1/reports", status_code=status.HTTP_201_CREATED)
    def create_report(body: ReportCreateRequest, principal: Principal = Depends(require_auth)) -> dict:
        return service.create_report(
            program=body.program,
            fmt=body.format,
            include_suppressed=body.include_suppressed,
            min_severity=body.min_severity,
            created_by=principal.subject,
        )

    @app.get("/api/v1/reports/{report_id}/download")
    def download_report(report_id: str, _principal: Principal = Depends(require_auth)):
        path, filename, media_type = service.get_report_file(report_id)
        return FileResponse(path=path, filename=filename, media_type=media_type)

    # -- server-sent events ----------------------------------------------------------------

    @app.get("/api/v1/events")
    async def events(
        request: Request,
        scan_id: str | None = Query(default=None),
        after_id: int = Query(default=0, ge=0),
        follow: bool = Query(default=False),
        _principal: Principal = Depends(require_auth),
    ):
        async def stream() -> AsyncIterator[str]:
            cursor = after_id
            while True:
                batch = service.scan_events(scan_id=scan_id, after_id=cursor, limit=200)
                done = False
                for ev in batch:
                    cursor = int(ev["id"])
                    yield f"id: {cursor}\nevent: {ev['event']}\ndata: {json.dumps(ev)}\n\n"
                    if scan_id and ev["event"] in _TERMINAL_EVENTS:
                        done = True
                if not follow or done or await request.is_disconnected():
                    break
                await asyncio.sleep(0.5)

        return StreamingResponse(
            stream(),
            media_type="text/event-stream",
            headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
        )

    return app

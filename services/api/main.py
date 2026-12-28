"""FastAPI application factory and REST v1 routes."""
from __future__ import annotations

import asyncio
import json
import time
import uuid
from contextlib import asynccontextmanager
from typing import AsyncIterator

from fastapi import Depends, FastAPI, HTTPException, Query, Request, Response, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, PlainTextResponse, StreamingResponse

from bug_bounty.models import Finding

from .auth import Principal, create_session_token, require_admin, require_auth, verify_password_login
from .config import Settings
from .observability import MetricsRegistry, SlidingWindowRateLimiter, configure_json_logger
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
_RATE_LIMIT_EXEMPT = frozenset({"/api/v1/health", "/api/v1/ready"})


def _seed_guest_workspace(guest_service: PlatformService) -> None:
    """Create safe synthetic data in the isolated guest database schema."""
    slug = "demo-program"
    if not guest_service._q("SELECT slug FROM programs WHERE slug=?", (slug,)):
        policy = {
            "program": "Sample Responsible Disclosure Program",
            "in_scope": ["portal.demo.example", "*.demo.example"],
            "out_of_scope": [],
        }
        try:
            guest_service.create_program(policy, slug=slug)
        except ApiError as exc:
            if exc.status_code != 409:
                raise

    store = guest_service._open_store(slug)
    try:
        if store.last_run_id() is not None:
            return
        _, policy = guest_service._load_program_policy(slug)
        run_id = store.start_run(policy.program, policy.digest)
        host = "portal.demo.example"
        store.upsert_asset("host", host, "synthetic demo data", run_id, host=host)
        store.upsert_asset("url", "https://portal.demo.example/", "synthetic demo data", run_id, host=host)
        store.upsert_asset("endpoint", "https://portal.demo.example/login", "synthetic demo data", run_id, host=host)
        store.record_probe(
            "https://portal.demo.example",
            host,
            {"status": 200, "title": "Demo portal", "server": "synthetic sample"},
            "demo-seed-v1",
            run_id,
        )
        finding = Finding(
            category="demo.review",
            title="Sample review item",
            severity="info",
            confidence="high",
            host=host,
            asset="https://portal.demo.example/login",
            detail="Synthetic demo record only. No request was sent and no vulnerability is claimed.",
            key_detail="sample-review-item",
            reproduction=["This is isolated sample data; no network request was made."],
            low_signal=True,
            extra={"demo_only": True},
        )
        try:
            store.upsert_finding(finding, run_id)
        except Exception:
            if not store._q("SELECT finding_id FROM findings WHERE finding_id=?", (finding.finding_id,)):
                raise
        store.finish_run(run_id, {"demo_only": True, "network_requests": 0})
    finally:
        store.close()


def _build_dispatcher(cfg: Settings) -> ScanDispatcher | None:
    if cfg.queue_backend != "celery":
        return None

    def _enqueue(scan_id: str) -> str:
        from services.worker.tasks import enqueue_scan

        return enqueue_scan(scan_id)

    return _enqueue


def _check_redis(url: str) -> tuple[bool, str]:
    try:
        import redis

        client = redis.from_url(url, socket_connect_timeout=1.5, socket_timeout=1.5)
        try:
            client.ping()
        finally:
            client.close()
        return True, "ok"
    except Exception as exc:
        return False, str(exc)


def create_app(settings: Settings | None = None, *, dispatcher: ScanDispatcher | None = None) -> FastAPI:
    cfg = settings or Settings.from_env()
    resolved_dispatcher = dispatcher if dispatcher is not None else _build_dispatcher(cfg)
    service = PlatformService(cfg.data_dir, queue_backend=cfg.queue_backend, dispatcher=resolved_dispatcher)
    guest_service = PlatformService(
        cfg.data_dir / "guest",
        queue_backend="inline",
        database_schema="bb_platform_guest",
    )
    _seed_guest_workspace(guest_service)
    logger = configure_json_logger()
    metrics = MetricsRegistry()
    limiter = SlidingWindowRateLimiter(limit=cfg.rate_limit_per_minute, window_seconds=60.0)

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        try:
            yield
        finally:
            guest_service.close()
            service.close()

    app = FastAPI(
        title="Bug Bounty Platform API",
        version="0.6.0",
        description="Read-only, scope-enforcing reconnaissance and triage API.",
        lifespan=lifespan,
    )
    app.state.settings = cfg
    app.state.service = service
    app.state.guest_service = guest_service
    app.state.metrics = metrics

    def workspace_for(principal: Principal) -> PlatformService:
        return guest_service if principal.role == "guest" else service

    if cfg.cors_origins:
        app.add_middleware(
            CORSMiddleware,
            allow_origins=list(cfg.cors_origins),
            allow_credentials=True,
            allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
            allow_headers=["Authorization", "Content-Type", "X-Request-ID"],
        )

    @app.middleware("http")
    async def observability_and_security(request: Request, call_next):
        req_id = request.headers.get("X-Request-ID", "")[:64] or uuid.uuid4().hex[:16]
        path = request.url.path
        started = time.perf_counter()

        if path not in _RATE_LIMIT_EXEMPT:
            client_key = request.client.host if request.client else "unknown"
            if not limiter.allow(client_key):
                response = JSONResponse(status_code=429, content={"detail": "rate limit exceeded"})
                response.headers["X-Request-ID"] = req_id
                metrics.observe_request(request.method, path, 429, (time.perf_counter() - started) * 1000.0)
                return response

        response = await call_next(request)
        duration_ms = (time.perf_counter() - started) * 1000.0
        response.headers["X-Request-ID"] = req_id
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        if path.startswith("/api/"):
            response.headers["Cache-Control"] = "no-store"

        route = request.scope.get("route")
        metric_path = getattr(route, "path", path)
        metrics.observe_request(request.method, metric_path, response.status_code, duration_ms)
        logger.info(
            "http_request",
            extra={
                "structured": {
                    "request_id": req_id,
                    "method": request.method,
                    "path": metric_path,
                    "status": response.status_code,
                    "duration_ms": round(duration_ms, 2),
                }
            },
        )
        return response

    @app.exception_handler(ApiError)
    async def api_error_handler(_request: Request, exc: ApiError):
        return JSONResponse(status_code=exc.status_code, content={"detail": exc.message})

    # -- public health / readiness / metrics -----------------------------------------------

    @app.get("/api/v1/health")
    def health() -> dict:
        return {"status": "ok", "auth_configured": cfg.auth_configured, "queue_backend": cfg.queue_backend}

    @app.get("/api/v1/ready")
    def ready(response: Response) -> dict:
        checks: dict[str, str] = {}
        ok = True
        try:
            service._q("SELECT 1")
            checks["database"] = "ok"
        except Exception as exc:
            ok = False
            checks["database"] = f"error: {exc}"
        if cfg.queue_backend == "celery" and dispatcher is None:
            redis_ok, redis_msg = _check_redis(cfg.resolved_broker_url)
            checks["redis"] = redis_msg if redis_ok else f"error: {redis_msg}"
            ok = ok and redis_ok
        else:
            checks["queue"] = "ok"
        if not ok:
            response.status_code = status.HTTP_503_SERVICE_UNAVAILABLE
        return {"ready": ok, "checks": checks}

    @app.get("/api/v1/metrics", response_class=PlainTextResponse)
    def prometheus_metrics(request: Request) -> PlainTextResponse:
        if not cfg.metrics_public:
            # Metrics contain application-wide activity, so guest sessions cannot read them.
            require_admin(request, cfg)
        return PlainTextResponse(metrics.render_prometheus(), media_type="text/plain; version=0.0.4; charset=utf-8")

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
        return {"user": body.username, "role": "admin", "expires_at": exp}

    @app.post("/api/v1/auth/guest")
    def guest_login(response: Response) -> dict:
        token, exp = create_session_token(cfg, "guest", role="guest")
        response.set_cookie(
            key=cfg.cookie_name,
            value=token,
            max_age=cfg.session_ttl_seconds,
            httponly=True,
            secure=cfg.cookie_secure,
            samesite="lax",
            path="/",
        )
        return {"user": "guest", "role": "guest", "workspace": "demo", "expires_at": exp}

    @app.post("/api/v1/auth/logout")
    def logout(response: Response) -> dict:
        response.delete_cookie(key=cfg.cookie_name, path="/", samesite="lax", secure=cfg.cookie_secure)
        return {"logged_out": True}

    @app.get("/api/v1/auth/me")
    def auth_me(principal: Principal = Depends(require_auth)) -> dict:
        return {"user": principal.subject, "method": principal.method, "role": principal.role, "workspace": "demo" if principal.role == "guest" else "main"}

    # -- meta / dashboard ------------------------------------------------------------------

    @app.get("/api/v1/meta")
    def meta(principal: Principal = Depends(require_auth)) -> dict:
        return workspace_for(principal).meta()

    @app.get("/api/v1/dashboard")
    def dashboard(
        program: str | None = Query(default=None),
        principal: Principal = Depends(require_auth),
    ) -> dict:
        return workspace_for(principal).dashboard(program=program)

    # -- programs --------------------------------------------------------------------------

    @app.get("/api/v1/programs")
    def list_programs(principal: Principal = Depends(require_auth)) -> dict:
        return {"programs": workspace_for(principal).list_programs()}

    @app.post("/api/v1/programs", status_code=status.HTTP_201_CREATED)
    def create_program(body: ProgramCreateRequest, _principal: Principal = Depends(require_admin)) -> dict:
        return service.create_program(body.policy, slug=body.slug)

    @app.get("/api/v1/programs/{slug}")
    def get_program(slug: str, principal: Principal = Depends(require_auth)) -> dict:
        return workspace_for(principal).get_program(slug)

    @app.put("/api/v1/programs/{slug}")
    def update_program(slug: str, body: ProgramUpdateRequest, _principal: Principal = Depends(require_admin)) -> dict:
        return service.update_program(slug, body.policy)

    @app.delete("/api/v1/programs/{slug}", status_code=status.HTTP_204_NO_CONTENT)
    def delete_program(slug: str, _principal: Principal = Depends(require_admin)) -> Response:
        service.delete_program(slug)
        return Response(status_code=status.HTTP_204_NO_CONTENT)

    @app.post("/api/v1/programs/{slug}/scope-check")
    def scope_check(slug: str, body: ScopeCheckRequest, principal: Principal = Depends(require_auth)) -> dict:
        return workspace_for(principal).scope_check(slug, body.targets)

    # -- scans -----------------------------------------------------------------------------

    @app.get("/api/v1/scans")
    def list_scans(
        program: str | None = Query(default=None),
        scan_status: str | None = Query(default=None, alias="status"),
        limit: int = Query(default=50, ge=1, le=200),
        principal: Principal = Depends(require_auth),
    ) -> dict:
        return {"scans": workspace_for(principal).list_scans(program=program, status=scan_status, limit=limit)}

    @app.post("/api/v1/scans", status_code=status.HTTP_202_ACCEPTED)
    def create_scan(body: ScanCreateRequest, principal: Principal = Depends(require_admin)) -> dict:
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
    def get_scan(scan_id: str, principal: Principal = Depends(require_auth)) -> dict:
        return workspace_for(principal).get_scan(scan_id)

    @app.post("/api/v1/scans/{scan_id}/cancel")
    def cancel_scan(scan_id: str, _principal: Principal = Depends(require_admin)) -> dict:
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
        principal: Principal = Depends(require_auth),
    ) -> dict:
        return workspace_for(principal).list_assets(program=program, kind=kind, live=live, q=q, limit=limit, offset=offset)

    @app.get("/api/v1/findings")
    def list_findings(
        program: str | None = Query(default=None),
        severity: str | None = Query(default=None),
        finding_status: str | None = Query(default=None, alias="status"),
        q: str | None = Query(default=None),
        include_suppressed: bool = Query(default=True),
        principal: Principal = Depends(require_auth),
    ) -> dict:
        items = workspace_for(principal).list_findings(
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
        principal: Principal = Depends(require_auth),
    ) -> dict:
        return workspace_for(principal).get_finding_detail(finding_id, program=program)

    @app.patch("/api/v1/findings/{finding_id}")
    def update_finding(
        finding_id: str,
        body: FindingUpdateRequest,
        _principal: Principal = Depends(require_admin),
    ) -> dict:
        return service.update_finding_status(
            finding_id,
            status=body.status,
            note=body.note,
            program=body.program,
        )

    @app.get("/api/v1/evidence/{program}/{evidence_id}")
    def get_evidence(program: str, evidence_id: int, principal: Principal = Depends(require_auth)) -> dict:
        return workspace_for(principal).get_evidence(program, evidence_id)

    @app.get("/api/v1/audit")
    def audit_tail(
        program: str = Query(...),
        tail: int = Query(default=50, ge=1, le=500),
        principal: Principal = Depends(require_auth),
    ) -> dict:
        return workspace_for(principal).audit_tail(program, tail=tail)

    # -- reports ---------------------------------------------------------------------------

    @app.get("/api/v1/reports")
    def list_reports(
        program: str | None = Query(default=None),
        limit: int = Query(default=50, ge=1, le=200),
        principal: Principal = Depends(require_auth),
    ) -> dict:
        return {"reports": workspace_for(principal).list_reports(program=program, limit=limit)}

    @app.post("/api/v1/reports", status_code=status.HTTP_201_CREATED)
    def create_report(body: ReportCreateRequest, principal: Principal = Depends(require_admin)) -> dict:
        return service.create_report(
            program=body.program,
            fmt=body.format,
            include_suppressed=body.include_suppressed,
            min_severity=body.min_severity,
            created_by=principal.subject,
        )

    @app.get("/api/v1/reports/{report_id}/download")
    def download_report(report_id: str, principal: Principal = Depends(require_auth)):
        content, filename, media_type = workspace_for(principal).get_report_content(report_id)
        return Response(
            content=content,
            media_type=media_type,
            headers={"Content-Disposition": f'attachment; filename="{filename}"'},
        )

    # -- server-sent events ----------------------------------------------------------------

    @app.get("/api/v1/events")
    async def events(
        request: Request,
        scan_id: str | None = Query(default=None),
        after_id: int = Query(default=0, ge=0),
        follow: bool = Query(default=False),
        principal: Principal = Depends(require_auth),
    ):
        workspace = workspace_for(principal)

        async def stream() -> AsyncIterator[str]:
            cursor = after_id
            while True:
                batch = workspace.scan_events(scan_id=scan_id, after_id=cursor, limit=200)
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


# Vercel Services uses this ASGI application for the Python backend.
app = create_app()

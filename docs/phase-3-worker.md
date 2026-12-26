# Phase 3 — Redis + Celery Background Worker (`services/worker`)

Moves `Pipeline` execution out of API request-process threads into persistent Celery workers
backed by Redis, while sharing the exact same `PlatformService.run_scan_job(scan_id)` code path.

## Safety Guarantees

- **JSON-only broker protocol:** `task_serializer`, `result_serializer`, and `accept_content` are locked to `json` (never `pickle`).
- **No raw targets in queue messages:** `bug_bounty.run_scan` accepts only a server-persisted `scan_id`; the worker loads the validated `Policy` from `platform.sqlite` and reads `BB_DATA_DIR` strictly from its own environment.
- **Reliable execution:** `task_acks_late=True` and `worker_prefetch_multiplier=1` prevent workers from hoarding or silently dropping long-running scans on crash.
- **Time limits:** `BB_TASK_SOFT_TIME_LIMIT` (default `3300s`) and `BB_TASK_TIME_LIMIT` (default `3600s`).
- **Cross-process cancellation:** `POST /api/v1/scans/{id}/cancel` persists `cancel_requested=1`; the worker stops cooperatively before starting the next stage.
- **Fail-clean enqueue:** if Redis is unreachable, `POST /api/v1/scans` marks the scan `failed`, unlocks the program, and returns `503`.

## Running the SaaS Backend Stack Locally

```bash
export BB_API_KEY="$(python -c 'import secrets; print(secrets.token_urlsafe(32))')"
export BB_ADMIN_PASSWORD='change-me-strong-password'
export BB_SESSION_SECRET="$(python -c 'import secrets; print(secrets.token_urlsafe(32))')"
export BB_COOKIE_SECURE=false

docker compose -f docker-compose.saas.yml up --build -d
curl -fsS http://127.0.0.1:8000/api/v1/health
```

Notice `api` binds only to `127.0.0.1:8000` in Compose; place Caddy/TLS or your platform ingress in front of it.

## Note on Shared Storage (Phase 3 → Phase 5)

In Phase 3, `api` and `worker` share the `bb_api_data` volume (`/data/api`) so both access
`platform.sqlite` and per-program SQLite stores on one host. For multi-host scaling (e.g. separate
Render/Railway web & worker instances), Phase 5 migrates persistence to managed PostgreSQL and
object storage (S3-compatible).

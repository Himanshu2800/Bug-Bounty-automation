# Phase 6 — Production Readiness & Operations

Completes the 6-phase evolution roadmap for **Bug Bounty Platform**.

## Full Roadmap Summary

| Phase | Deliverable | Location |
|---|---|---|
| Phase 1 | Lean Docker + Caddy HTTPS + Basic Auth baseline, repo cleanup, CI | `Dockerfile`, `docker-compose.yml`, `docker/Caddyfile`, `docs/phase-1-deploy.md` |
| Phase 2 | Authenticated FastAPI REST v1 backend wrapping `bug_bounty/` | `services/api/`, `Dockerfile.api`, `docs/phase-2-api.md` |
| Phase 3 | Redis + Celery background workers + cross-process cancellation | `services/worker/`, `Dockerfile.worker`, `docker-compose.saas.yml`, `docs/phase-3-worker.md` |
| Phase 4 | Next.js + React + TypeScript + Tailwind dark SOC UI | `apps/web/`, `Dockerfile.web`, `docs/phase-4-web.md` |
| Phase 5 | PostgreSQL multi-tenant schema, Alembic, RBAC, SQLite migration, S3 storage | `services/api/database/`, `migrations/`, `services/api/storage.py`, `docs/phase-5-database.md` |
| Phase 6 | Observability, readiness, rate limiting, WAL-safe backup CLI, prod Compose | `services/api/observability.py`, `services/api/backup.py`, `docker-compose.prod.yml` |

## Observability & Reliability Controls

- **Structured JSON logging:** emits `request_id`, `method`, `path` (route template), `status`, and `duration_ms` — never logs credentials or headers.
- **`X-Request-ID` propagation:** echoes caller-supplied request IDs (capped at 64 chars) or generates a random ID.
- **Health vs Readiness:**
  - `GET /api/v1/health` — liveness probe (public, rate-limit exempt)
  - `GET /api/v1/ready` — verifies DB connectivity (and Redis when Celery is active; returns `503` when degraded)
- **Prometheus metrics:** `GET /api/v1/metrics` exports request counts and latency counters (`text/plain; version=0.0.4`). Protected by auth unless `BB_METRICS_PUBLIC=true` is explicitly set.
- **Rate limiting:** per-client sliding window via `BB_API_RATE_LIMIT_PER_MINUTE` (default `120`; `0` disables).

## Backups & Retention

```bash
# Run daily via cron / systemd timer
python -m services.api.backup --data-dir /data/api --out-dir /backups --retain-days 14
```

Produces timestamped snapshots with SHA-256 manifests using SQLite's online `backup()` API (WAL-safe) and prunes expired snapshots.
For PostgreSQL backups in production, run scheduled `pg_dump --format=custom` to encrypted object storage and test restores monthly.

## Production Deployment Checklist

- [ ] Put TLS termination (Caddy / Cloudflare / load balancer) in front of `web` (`:3000`) and `api` (`:8000`); keep `postgres` and `redis` on the `internal` network only.
- [ ] Generate strong unique values for `POSTGRES_PASSWORD`, `BB_ADMIN_PASSWORD`, `BB_SESSION_SECRET`, and `BB_API_KEY`.
- [ ] Keep `BB_COOKIE_SECURE=true` and `BB_METRICS_PUBLIC=false`.
- [ ] Validate `docker compose -f docker-compose.prod.yml config` before deploying.
- [ ] Run `alembic upgrade head` prior to starting new API/worker revisions.
- [ ] Schedule daily database backups + retention pruning and test a full restore.

## Retiring Legacy `bug_bounty/ui.py`

`bug_bounty/ui.py` and `ui.html` remain intact during transition. Retire them only after confirming:
1. All active programs are migrated (`migrate_sqlite.py`) and verified in `apps/web/`.
2. Operators authenticate exclusively via `apps/web/` + FastAPI (`BB_COOKIE_SECURE=true`).
3. Scheduled scans execute through Celery workers with backups and alerting verified.

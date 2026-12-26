# Phase 2 — FastAPI Backend (`services/api`)

Wraps the existing read-only `bug_bounty/` engine behind an authenticated REST v1 API
without modifying `bug_bounty/` or breaking `bug-bounty ui`.

## Local Development

```bash
pip install -e ".[dev,api]"

export BB_DATA_DIR=./bug-bounty-api-data
export BB_ADMIN_USERNAME=admin
export BB_ADMIN_PASSWORD='change-me-strong-password'
export BB_SESSION_SECRET="$(python -c 'import secrets; print(secrets.token_urlsafe(32))')"
export BB_COOKIE_SECURE=false          # localhost HTTP only; keep true behind HTTPS
# Optional machine-to-machine key:
export BB_API_KEY="$(python -c 'import secrets; print(secrets.token_urlsafe(32))')"

uvicorn services.api.main:create_app --factory --reload --port 8000
```

Interactive OpenAPI docs are available at `http://127.0.0.1:8000/docs`.

## Environment Variables

| Variable | Default | Purpose |
|---|---|---|
| `BB_DATA_DIR` | `bug-bounty-api-data` | Stores `platform.sqlite` and per-program `programs/<slug>/work/bug_bounty.sqlite` |
| `BB_API_KEY` | `""` | Optional Bearer token for API/CLI clients |
| `BB_ADMIN_USERNAME` | `admin` | Username for `/api/v1/auth/login` |
| `BB_ADMIN_PASSWORD` | `""` | Password for `/api/v1/auth/login` |
| `BB_SESSION_SECRET` | `""` | HMAC-SHA256 secret signing session cookies |
| `BB_SESSION_TTL_SECONDS` | `86400` | Session cookie lifetime |
| `BB_COOKIE_SECURE` | `true` | Set `false` only on local HTTP |
| `BB_CORS_ORIGINS` | `""` | Comma-separated allowed origins (e.g. `https://app.example.com`) |

The API **fails closed**: if neither `BB_API_KEY` nor `BB_ADMIN_PASSWORD` + `BB_SESSION_SECRET` is set,
all private endpoints return `503` while `/api/v1/health` continues returning `200`.

## Security Guardrails

- Policies submitted via the API are validated through `bug_bounty.scope.Policy.from_dict()` (`base_dir=None`).
- `content_wordlist`, `brute_wordlist`, and `proxy` keys are rejected on API-submitted policies to prevent local file reads or arbitrary proxy destinations.
- `auth[*].headers` values are redacted to `<redacted>` in all API responses.
- Finding ID prefix updates require `^[a-f0-9]{4,64}$` to prevent SQL `LIKE` wildcard mass updates.
- Report downloads verify resolved paths stay inside `BB_DATA_DIR`.

## Endpoints (v1)

- `GET /api/v1/health` (public)
- `POST /api/v1/auth/login`, `POST /api/v1/auth/logout`, `GET /api/v1/auth/me`
- `GET /api/v1/meta`, `GET /api/v1/dashboard`
- `GET/POST /api/v1/programs`, `GET/PUT/DELETE /api/v1/programs/{slug}`, `POST /api/v1/programs/{slug}/scope-check`
- `GET/POST /api/v1/scans`, `GET /api/v1/scans/{scan_id}`, `POST /api/v1/scans/{scan_id}/cancel`
- `GET /api/v1/assets`
- `GET /api/v1/findings`, `GET /api/v1/findings/{id}`, `PATCH /api/v1/findings/{id}`
- `GET /api/v1/evidence/{program}/{evidence_id}`
- `GET /api/v1/audit?program=<slug>&tail=50`
- `GET/POST /api/v1/reports`, `GET /api/v1/reports/{report_id}/download`
- `GET /api/v1/events?scan_id=<id>&after_id=0&follow=true` (Server-Sent Events)

## Deployment (Render / Railway)

Build with `Dockerfile.api`, mount a persistent disk at `/data/api`, and configure the environment
variables above (keeping `BB_COOKIE_SECURE=true` behind platform TLS).

## Known Phase 2 Limitations (Addressed in Phases 3–5)

- Scans execute in an in-process background thread; cancellation stops cooperatively between stages.
- Move scan execution to Redis + worker (Phase 3) and migrate `platform.sqlite` + per-program stores to PostgreSQL with workspace isolation (Phase 5).

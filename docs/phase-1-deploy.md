# Phase 1 Deployment — Existing Dashboard (Docker Compose + Caddy)

This deploys the existing loopback-only `bug-bounty ui` dashboard privately behind
Caddy HTTPS + Basic Auth without weakening `bug_bounty/ui.py`.

## Why Caddy shares `app`'s network namespace

`bug_bounty/ui.py`:
- Binds strictly to `127.0.0.1:8765`
- Rejects any `Host` header other than `127.0.0.1:8765`
- Has no built-in authentication on `GET` routes
- Requires `Origin: http://127.0.0.1:8765` plus `X-BUG_BOUNTY-Token` on `POST` routes

Caddy runs with `network_mode: "service:app"` so it can reach `127.0.0.1:8765`
directly while enforcing TLS, Basic Auth, and real external `Origin` validation
**before** rewriting `Host` and `Origin` to loopback.

## Prerequisites

- A Linux VPS with Docker + Docker Compose v2
- DNS `A`/`AAAA` record pointing `DASHBOARD_DOMAIN` to the VPS
- Inbound firewall open only on `80/tcp`, `443/tcp`, `443/udp` (and SSH)

## Setup & Deploy

```bash
cp .env.example .env
cp config/policy.example.yaml config/policy.yaml

# Generate a bcrypt password hash for Basic Auth
docker run --rm caddy:2-alpine caddy hash-password --plaintext 'CHANGE_ME'
# Paste the resulting hash into .env wrapped in single quotes.

# Edit config/policy.yaml to match your authorized program scope, then validate:
docker compose build
docker compose run --rm app bug-bounty scope-check /config/policy.yaml https://example.com

# Start app + Caddy
docker compose up -d
docker compose ps
docker compose logs --tail=50 app caddy
```

## Optional Image Extras

The default build is the lean core image (`INSTALL_CRAWL=false`, `INSTALL_PDF=false`).
To enable Playwright/Chromium crawling or `pandoc`/`wkhtmltopdf` PDF export (CLI only;
the legacy UI exports `md` and `json`):

```bash
INSTALL_CRAWL=true INSTALL_PDF=true docker compose build
```

Consider raising `mem_limit` to `2g`–`4g` when `INSTALL_CRAWL=true`.

## Smoke Tests

```bash
curl -fsS https://bounty.example.com/healthz
curl -i  https://bounty.example.com/api/status                  # expect 401
curl -fsS -u admin:'CHANGE_ME' https://bounty.example.com/api/config
```

## SQLite Backups (WAL-Safe)

`/data/work` stores `bug_bounty.sqlite` in WAL mode alongside `runs/` and `reports/`.
Back up using SQLite's online backup API rather than copying only the `.sqlite` file:

```bash
docker compose exec app python -c \
  "import sqlite3; s=sqlite3.connect('/data/work/bug_bounty.sqlite'); d=sqlite3.connect('/tmp/backup.sqlite'); s.backup(d); d.close(); s.close()"
docker compose cp app:/tmp/backup.sqlite ./backup-$(date +%F).sqlite
```

## Known Phase 1 Constraints (Addressed in Phases 2–5)

- Single policy per container; editing `config/policy.yaml` requires `docker compose restart app`.
- Scan job state and recent logs (last 100 lines) are in-memory inside `UIState`; restarting `app` cancels active runs.
- Legacy UI does not expose `/api/assets`, `/api/runs`, `/api/audit`, evidence snippets, or PDF export.
- Do not deploy `bug-bounty ui` directly to Render/Railway; wait for Phase 2 (FastAPI) and Phase 3 (Redis + worker).

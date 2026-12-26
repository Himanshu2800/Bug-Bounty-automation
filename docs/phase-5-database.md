# Phase 5 — PostgreSQL Multi-Tenant Schema, Migrations & Object Storage

Adds the PostgreSQL/SQLAlchemy 2.0 foundation, Alembic migrations, workspace RBAC,
hashed API keys, an idempotent SQLite → PostgreSQL migration adapter, and S3-compatible
artifact storage — without disturbing existing CLI/SQLite workflows.

## Install

```bash
pip install -e ".[api,worker,db,storage]"
```

## Run Alembic Migrations

```bash
export BB_DATABASE_URL="postgresql+psycopg://postgres:postgres@localhost:5432/bug_bounty"
alembic upgrade head
```

## Migrate Existing SQLite Data (Preserving Finding IDs & Triage)

```bash
python -m services.api.database.migrate_sqlite \
  --sqlite bug-bounty-work/example/bug_bounty.sqlite \
  --database-url "$BB_DATABASE_URL" \
  --workspace my-team \
  --program "Example Corp" \
  --in-scope example.com \
  --in-scope "*.example.com" \
  --out-of-scope admin.example.com
```

Re-running is idempotent: `finding_id`, `group_id`, triage `status`, and `note` are preserved
without duplicating rows.

## Object Storage Configuration

| Variable | Default | Purpose |
|---|---|---|
| `BB_STORAGE_BACKEND` | `local` | `local` or `s3` |
| `BB_S3_BUCKET` | `""` | Bucket name (AWS S3, Cloudflare R2, MinIO, etc.) |
| `BB_S3_ENDPOINT_URL` | `""` | Optional custom S3 endpoint |
| `BB_S3_REGION` | `""` | Optional region |
| `BB_S3_PREFIX` | `artifacts/` | Key prefix inside bucket |

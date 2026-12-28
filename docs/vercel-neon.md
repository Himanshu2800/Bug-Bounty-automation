# Vercel and Neon deployment

The root `vercel.json` routes the web app to the Next.js service and `/api/*` to FastAPI. The backend reads Neon’s Vercel-provided `DATABASE_URL`; it creates a platform schema and an isolated schema for each program. Report contents are stored in PostgreSQL because Vercel’s local filesystem is temporary.

The Vercel project needs the Neon integration enabled for both Preview and Production. Login uses encrypted Vercel variables `BB_ADMIN_PASSWORD` and `BB_SESSION_SECRET`; the username defaults to `admin`.

Scans use the `inline` dispatcher on Vercel, so the scan request runs inside the API function and returns after the scan finishes. This keeps scan state durable in PostgreSQL without a separate worker or queue service. Long scans can reach the configured function timeout; a durable background queue is a separate deployment requirement.

Passwordless guest sign-in creates a read-only session backed by a separate demo schema. The guest workspace contains only synthetic `.example` data and is isolated from admin programs, findings, evidence, and reports.

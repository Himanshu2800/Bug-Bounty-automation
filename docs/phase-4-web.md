# Phase 4 — Next.js Dark SOC Frontend (`apps/web`)

Modern React + TypeScript + Tailwind CSS frontend consuming the FastAPI REST v1 backend (`services/api/`).
Zero mock data — every screen reads and mutates real backend state.

## Pages Implemented

- `/login` — `HttpOnly` session cookie sign-in (`POST /api/v1/auth/login`)
- `/overview` — surface metrics, open severity distribution bars, recent scans
- `/programs` — list/create/delete scope policies + live `scope-check` evaluator
- `/assets` — search and filter hosts, live services, endpoints, and URLs
- `/scans` — launch scans (stages, passive sources, force, format), history, cooperative cancel, live **SSE event stream**
- `/findings` & `/findings/[id]` — filter leads, review manual verification notes, reproduction commands, HTTP evidence, submission draft, and update triage status/notes
- `/reports` — generate and download Markdown / JSON / PDF reports
- `/settings` — current session info and backend capabilities (`/api/v1/meta`)

## Local Development

Start the FastAPI backend on port `8000` (see `docs/phase-2-api.md`), then:

```bash
cd apps/web
npm install
API_INTERNAL_URL=http://127.0.0.1:8000 npm run dev
```

Open `http://127.0.0.1:3000`. Requests to `/api/v1/*` are proxied via `next.config.mjs` rewrites to
`API_INTERNAL_URL`, keeping `HttpOnly` session cookies same-origin with no CORS friction.

## Vercel Deployment

1. Set the Vercel project **Root Directory** to `apps/web`.
2. Set `API_INTERNAL_URL` to your deployed FastAPI base URL (e.g. `https://api.example.com`) so Next.js proxies `/api/v1/*` cleanly, or set `NEXT_PUBLIC_API_BASE_URL` for direct calls (with `BB_CORS_ORIGINS` configured on the API).
3. Keep `BB_COOKIE_SECURE=true` on the FastAPI server behind HTTPS.

# bug-bounty-platform

A modular, scope-enforcing, **read-only** bug bounty recon and triage pipeline. Standard library plus PyYAML and
dnspython; a few optional extras (below) unlock specific stages. Everything it produces is a *lead for manual
verification*, never a confirmed vulnerability, and nothing in it ever submits a form, sends a payload, or writes to
a target.

```
policy.yaml ──► [1 Scope gate] ──► every request, every hop, every resolved IP, every browser tab
                     │
   [2 Discovery] ─► takeover ─► [3 Fingerprint] ─► [4 Safe checks] ─► [Crawl, opt-in] ─► [5 Triage & report]
   passive sources   CNAME /     tech / auth /      headers, cookies,   headless render,   dedup, group, score,
   + OSINT APIs +    providers   endpoints / secrets CORS, exposure,     forms, source maps  submission drafts,
   DNS brute-force                                   TLS, redirects,                         Markdown / JSON / PDF,
   + live probes                                     CVE/EOL, ...                            dashboard, webhooks
        └────────────────────── SQLite state + JSONL hand-off between every stage ──────────────────────┘
```

## Quick start

```bash
pip install -e .                    # core: PyYAML + dnspython
pip install -e ".[crawl]"           # + Playwright, for the opt-in headless-browser crawl stage
playwright install chromium         # one-time, only if you installed the crawl extra

bug-bounty init --out policy.yaml          # edit it to match the program's scope page
# ...or turn a pasted/exported scope page straight into a policy:
bug-bounty import-scope scope.txt --out policy.yaml --program "Example Corp"

bug-bounty scope-check policy.yaml https://www.example.com/ admin.example.com 203.0.113.9
bug-bounty run policy.yaml --dry-run       # passive collection only, prints what WOULD be probed
bug-bounty run policy.yaml                 # all stages, report in bug-bounty-work/<program>/reports/
bug-bounty findings policy.yaml
bug-bounty mark policy.yaml <group-or-finding-id> false_positive --note "intentional"
bug-bounty report policy.yaml --format json --out leads.json
bug-bounty report policy.yaml --format pdf --out leads.pdf    # needs pandoc or wkhtmltopdf on PATH
bug-bounty dashboard policy.yaml           # bug-bounty-work/<program>/dashboard.html - one static file, no server
bug-bounty ui policy.yaml                  # local browser UI for runs, findings, triage and report export
bug-bounty run policy.yaml --webhook https://your-own-endpoint/hook   # notify yourself about new leads
bug-bounty watch policy.yaml --interval 3600   # simple foreground loop; use cron/systemd for real scheduling

python -m pytest                    # 230+ tests: offline fakes, local-socket/TLS servers, and a real headless browser
```

## What the scope gate enforces (Part 1)

| Rule | Behaviour |
|---|---|
| Fail closed | Unknown keys (typos), empty `in_scope`, malformed or over-broad wildcard rules (`*`, `*.com`) abort the run |
| Deny beats allow | `out_of_scope` always wins |
| Rule types | exact host, `*.wildcard` (any depth, not the apex), CIDR/IP, `scheme://host:port/path*` |
| Path safety | paths are percent-decoded (twice), `..`/`//` collapsed, matched case-insensitively before allow *and* deny checks |
| Parser confusion | userinfo, backslashes, whitespace, control characters rejected; requests are built from the parsed target, never the raw string |
| Redirects | every hop re-validated; an out-of-scope hop is not followed and is logged as `blocked_redirect` |
| DNS | resolved IPs are checked: excluded ranges rejected; private/loopback/link-local/metadata space rejected unless a CIDR rule names it |
| DNS rebinding | the connection is pinned to the IP that was validated - **except** when `proxy` is set (the proxy resolves/connects itself; a deliberate, documented trade-off) |
| Read-only | only GET/HEAD/OPTIONS (and TLS handshakes); `POST` etc. are a policy error, enforced in the HTTP client *and independently* in the crawl stage's browser-route handler |
| Credentials | `Authorization`/`Cookie` are refused in global `headers` (the crawler would spray them at every discovered host). Use host-bound `auth` blocks instead (below). Per-call credentials are stripped on cross-origin redirects and never return once a chain has left its origin |
| TLS | verification is on; `tls_insecure_fallback` is opt-in and drops credentials on the retry |
| Rate limits | one global + per-host limiter shared by every stage; `retry` controls backoff on 429/502/503/504 (below) |
| Audit | every request, denial, blocked redirect, TLS probe and crawl-blocked attempt is written to SQLite (`bug-bounty audit`) |

Passive sources (crt.sh, web.archive.org, and the OSINT APIs below) are third-party lookups that never touch the
target. Their results are filtered through the gate before anything is stored.

## Stages and hand-off (Parts 2-5)

Stages exchange normalised JSON records, written one-per-line to `runs/<n>/01_discover.jsonl`, `02_takeover.jsonl`,
`03_fingerprint.jsonl`, `04_checks.jsonl`, `05_crawl.jsonl`. Run any subset: `bug-bounty run policy.yaml --stages fingerprint,checks`.

* **Discovery**: policy seeds + passive sources + `--seeds file` -> scope filter -> live probes on `probe_ports`.
  Passive sources: `crtsh`, `wayback` (default), plus opt-in `virustotal`, `securitytrails`, `shodan`, `censys` (each
  needs its own API key as an environment variable - `BUG_BOUNTY_VT_API_KEY`, `BUG_BOUNTY_SECURITYTRAILS_API_KEY`,
  `BUG_BOUNTY_SHODAN_API_KEY`, `BUG_BOUNTY_CENSYS_API_KEY`) and `bruteforce` (DNS-only subdomain brute force against a built-in
  ~150-word list or a custom `brute_wordlist`; never sends an HTTP request itself, only resolves names). Path-restricted
  programs are probed at their allowed prefix (e.g. `/v1/`). Single-IP rules are seeded; CIDR ranges only expand if you
  set `expand_cidr_limit`. `probe_ports: extended` also probes 3000, 5000, 8000, 8008, 8080, 8081, 8443, 8888, 9000,
  9090 and allows those ports for every in-scope host, so only use it if the program's scope covers them.
* **Scope import** (`bug-bounty import-scope`): turns a pasted/exported HackerOne, Bugcrowd or Intigriti JSON export, a CSV, or
  plain scope-page text/Markdown into a ready-to-edit policy file. Non-web asset types (mobile apps, hardware,
  executables, ...) are listed separately and never turned into scope rules. **Always review the result** - an importer
  can misread a program's scope page, and an empty `in_scope` is refused by the policy loader either way.
* **Takeover**: for every in-scope host, follows the CNAME chain (needs `dnspython`). Reports a dangling target (NXDOMAIN)
  or a provider's "unclaimed resource" page (about 25 providers: GitHub Pages, Heroku, S3, Azure, Shopify, Fastly, ...).
  The host itself is only fetched through the scope gate. Nothing is ever registered or claimed.
* **Change tracking**: each service has a probe signature (status, final URL, title, server, content type, cookie names).
  Fingerprinting and checks run only for new or changed services; `--force` reprocesses all. Services that just redirect
  http -> https are covered by their https twin.
* **Fingerprint**: tech stack (with version, where the banner has one), auth boundary (401/403, login forms, SSO
  redirects), client-side endpoints from HTML and a capped number of JS files, OpenAPI/GraphQL/OIDC discovery,
  historical-URL hints, risk tags and a priority score. The same JS is scanned for secrets (AWS, Slack, GitHub, Stripe
  live, SendGrid, private keys, Google keys, JWTs, and entropy-gated generic assignments). Full values are never
  stored: findings carry a masked form such as `AKIA…[20 chars]`.
* **Checks** (`checks:` in the policy or `--checks`): on by default - `headers`, `cookies`, `cors`, `exposure`, `tls`,
  `redirect`, `secrets`, `openredirect`, `csrf`, `cloud`, `cve`. Opt-in (many requests or needs setup) - `content`,
  `authbypass`. Exposure checks validate content signatures (an SPA returning `index.html` for `/.env` is not a
  finding), never follow redirects, and redact secret values before anything is stored. Budget: roughly 20-40 requests
  per service by default.
  - `openredirect`: replaces redirect-looking query parameters (`url`, `next`, `return`, `redirect_uri`, ...) found in
    historical URLs with a fixed, non-resolving probe URL (`https://bug-bounty-redirect-probe.invalid/ok`, same technique as
    the CORS probe-origin check) and checks whether the server reflects it unchanged into `Location`. The probe
    domain never resolves, so nothing is ever actually requested outside scope even if a redirect were followed
    (it isn't - `follow=False`).
  - `csrf`: passive only - inspects already-fetched HTML for `<form method=post>` elements with no hidden field that
    looks like a CSRF token and no CSRF `<meta>` tag. Never submits anything; absence of a token field is a lead, not
    proof (SameSite cookies, a double-submit cookie, or an Origin check can cover a form with no visible field).
  - `cloud`: scans fetched HTML/JS (and recovered secrets context) for AWS S3 / GCS / Azure Blob storage URL patterns.
    If the bucket's own host is in the policy's `in_scope`, it is fetched (GET only) and checked for a public object
    listing. If it isn't in scope, the reference is reported without being fetched - add it to `in_scope` to probe it
    directly, since this platform never requests a host the policy doesn't cover.
  - `cve`: a small, curated, **offline** table matching fingerprinted `product/version` strings (e.g. `nginx/1.18.0`)
    against well-known advisories or end-of-life baselines. Zero network requests. Deliberately NOT a vulnerability
    database or exploit generator - a version string match is a prompt to go read the real advisory, never a
    confirmed finding.
  - `authbypass` (opt-in, `--checks ...,authbypass`): two GET-only techniques. (1) For paths that return 401/403, retry
    with common reverse-proxy/ACL-bypass headers (`X-Forwarded-For: 127.0.0.1`, `X-Original-URL`, ...) and flag a
    status change. (2) If the policy defines `auth` profiles, diff an anonymous request against an authenticated one
    to the same URL; a byte-identical 200 is a lead for a possible missing authorization check (classic IDOR shape),
    never proof - it can just as easily mean the content is public.
* **Content discovery** (`checks: [content]`): GET-only wordlist probing (built-in ~130 paths, or `content_wordlist: file`).
  Two random-path baselines absorb soft-404s, SPA catch-alls and redirect-to-login. Paths that look state-changing
  (`logout`, `delete`, `reset`, `revoke`, ...) are never requested, even from a custom list. Capped by
  `content_max_requests` (default 150) and stops early if the host stops answering.
* **Crawl** (opt-in, `crawl: {enabled: true}` - needs Playwright 1.48 or newer): a headless-Chromium render of each
  host's front page, for the links/forms/API calls that only show up after JavaScript runs. Browser HTTP requests
  (navigation, `fetch`, images, scripts and source maps) are fulfilled through `ScopedClient`, so they use the same
  scope checks, DNS/IP validation, TLS verification, rate limits and audit log as the other stages. Requests outside
  scope and all methods except GET/HEAD/OPTIONS are aborted. Service workers are disabled and WebSockets are closed
  without connecting, since their frames could carry state-changing messages. Chromium's sandbox stays enabled.
  Forms are discovered, never submitted: a GET form's resolved action+query URL is queued like any other link; a
  POST (or any other method) form is recorded - action URL and field names only - and never requested. Screenshots
  are saved as PNG files under the run directory. `crawl.max_pages`, `crawl.max_depth`, `crawl.same_host_only` and
  `crawl.screenshots` tune it; newly discovered in-scope hosts/URLs feed the *next* run's discovery stage.
* **Triage**: findings dedupe per host across runs (triage status survives re-detection) and group across hosts, so the
  same missing-header set on 40 subdomains is one entry with 40 affected assets. Each group gets a deterministic
  0.0-10.0 "convenience score" (severity + confidence + low-signal, **not** real CVSS - re-score with the program's
  own calculator before submitting) and, for anything above low-signal-info, a ready-to-edit HackerOne-style
  submission draft (summary, steps to reproduce, an explicit `(fill in)` impact placeholder, evidence IDs). Low-signal
  issues go to an appendix.

## Read-only safety guarantees

* **HTTP client**: only GET, HEAD and OPTIONS are permitted. POST, PUT, PATCH and DELETE are rejected by policy before
  request construction or network access.
* **Crawler browser**: the browser route independently blocks methods outside GET, HEAD and OPTIONS. Page JavaScript
  cannot send a write-method XHR/fetch or submit a form; WebSockets are closed without connecting.
* **Checks**: checks observe response headers, cookies, CORS behavior, exposed files, JavaScript secrets, redirects,
  version strings and response differences. They do not fuzz parameters or send exploit payloads. The open-redirect
  check is the exception to purely passive observation: it places one fixed, non-resolving marker in an existing
  redirect-like query parameter with a GET request, then does not follow the response.
* **Forms**: forms are recorded but never submitted. A GET form can be visited using only the default field values
  already present on the page; the crawler does not guess, fill or mutate values.
* **Takeover and cloud-bucket checks**: these read DNS records and fetch pages only through the scope gate. They never
  register, claim or write to a resource.

The platform controls the methods it sends, but a target can attach side effects to a GET endpoint. Review the
program's rules and avoid known stateful paths when configuring a run.

## Authenticated testing

Credentials are bound to hosts, never global, and always read from the environment:

```yaml
auth:
  - hosts: ["api.example.com", "*.app.example.com"]
    headers:
      Authorization: "Bearer ${BUG_BOUNTY_API_TOKEN}"
      X-Api-Key: "${BUG_BOUNTY_API_KEY}"
```

They are attached only to requests for those hosts, only over https (`allow_http: true` overrides), dropped on any hop
to another host, dropped on the opt-in insecure-TLS retry, redacted from evidence by header name, and shown in
reproduction commands as `<your-credential>`. Use a dedicated test account: responses to authenticated requests are
stored as evidence snippets (up to ~1.2 KB each). Two or more `auth` blocks for the same host double as "profiles" for
the opt-in `authbypass` cross-profile diff check above.

## Resilience & transport

```yaml
retry:
  max_retries: 2          # default; 0 disables retries
  backoff_base: 1.0
  backoff_max: 20.0
  respect_retry_after: true
  retry_statuses: [429, 502, 503, 504]

proxy: "http://127.0.0.1:8080"     # route every request through an upstream proxy (CONNECT for https)
dns_servers: ["10.0.0.53"]         # use specific resolvers instead of the system resolver (needs dnspython)
```

Setting `proxy` is a deliberate trade-off: the proxy does its own DNS resolution and connection, so the
anti-DNS-rebinding IP pinning this platform otherwise always applies does not cover proxied requests. Scope checks
(host/path/port rules) still apply in full either way.

## Reporting & ops

* **Formats**: `--format md` (default), `json`, or `pdf` (needs `pandoc` or `wkhtmltopdf` on `PATH`; falls back to
  Markdown with a logged warning if neither is available rather than failing the whole run).
* **Dashboard** (`bug-bounty dashboard policy.yaml`): one static, self-contained HTML file - no server, no external JS/CSS/CDN
  - with severity counts, a sortable/filterable findings table, and NEW badges. Safe to open straight from disk or
  drop in a shared folder.
* **Browser UI** (`bug-bounty ui policy.yaml`): a local interface for starting policy-scoped runs, viewing scope and run
  activity, searching and triaging findings, and downloading Markdown or JSON reports. It binds only to `127.0.0.1`,
  requires a per-session token for run/triage/report actions, and loads no external resources. Stop it with Ctrl-C.
* **Webhooks** (`--webhook URL` on `run` or `watch`): POSTs a small JSON summary (counts by severity, up to 50 new
  finding titles/categories/scores, the report path) to **your own** notification endpoint when a run has new
  findings. This never goes through the scope gate - the destination is your tooling (Slack/Discord/a ticket queue),
  not the target - and it never fires when a run found nothing new.
* **`bug-bounty watch policy.yaml --interval 3600`**: a simple foreground loop around `bug-bounty run`, mainly for a quick local
  trial. It is not a scheduler or a daemon - for anything that needs to keep running unattended, use cron, systemd, or
  your platform's own scheduled-task mechanism to call `bug-bounty run` directly.

## Known limits

* Not a vulnerability scanner: no payloads, no fuzzing of parameters, and no write methods (POST/PUT/PATCH/DELETE)
  anywhere, including the crawl stage. The crawler blocks other methods and WebSockets, but a target can still attach
  side effects to a GET endpoint. Review the program's rules and avoid stateful paths when setting up a policy.
  Allowed methods are fixed to GET/HEAD/OPTIONS.
* **Deliberately not built**, and out of scope for this project regardless of how a future request is framed:
  request smuggling / cache poisoning testing (both can corrupt real users' in-flight traffic on shared infrastructure,
  not just the tester's own); general login-flow, form-submission or CSRF-token-consuming automation (would require
  POST to arbitrary target endpoints, breaking the read-only invariant above); a "CVE in, exploit out" template engine
  (the `cve` check above is intentionally a small, informational, offline correlation table instead); and
  dangling-A-record/NS subdomain-takeover detection (unreliable without actively maintained cloud IP-range data; the
  CNAME-based `takeover` stage covers the well-understood, low-false-positive version of this).
* Port probing is HTTP(S) on listed ports only; there is no raw port scan or service detection.
* The legacy-TLS probe is best effort (depends on the local OpenSSL build); confirm with testssl.sh or SSL Labs.
* Secret scanning only sees the first `max_body_bytes` (512 KB) of each of `max_js_files` (8) scripts; minified
  bundles beyond that are not covered outside of the crawl stage's source-map recovery.
* Takeover signatures age: providers change their unclaimed pages and many now block claiming. Treat every hit as a lead.
* `openredirect`, `cloud`, `cve` and `authbypass` are all heuristic, low-precision-by-design leads, not findings -
  see each check's note above and the report's "Verify manually" line before ever submitting one.
* The crawler only supports Playwright 1.48 or newer because that version provides browser-context WebSocket
  routing. `same_host_only` (default on) keeps one crawl from wandering across every in-scope host in one pass.
* The CVSS-ish score is a convenience sort key, not a real CVSS vector - it has no attack-vector/complexity/scope
  sub-metrics and should never be quoted to a program as-is.
* The platform is only as correct as your policy. Re-read the program's rules, including which issue classes and
  automated-testing rates they allow, and set `rate_limit` and `headers` accordingly.

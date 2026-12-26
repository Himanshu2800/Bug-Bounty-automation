"""Command line interface: `bug-bounty` or `python -m bug-bounty`."""
from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

from .dashboard import render_dashboard
from .pdf_export import PdfExportError
from .pipeline import STAGES, Pipeline
from .scope_import import parse_scope_text, to_policy_yaml
from .scope import PolicyError, ScopeGate, load_policy
from .store import STATUSES, Store
from .checks import CHECKS
from .triage import build_groups
from .ui import serve_ui
from .webhook import WebhookError, build_payload, send_webhook

EXAMPLE_POLICY = """\
# bug-bounty scope policy. Copy the program's scope page into this file.
# Fail-closed: unknown keys, an empty in_scope list, or a bad rule stop the run.
program: Example Program

in_scope:
  - example.com                          # exact host
  - "*.example.com"                      # any subdomain depth (not the apex; list it separately)
  - "https://api.partner.io/v1/*"        # URL path restriction (probed at /v1/ only)
  - 203.0.113.0/24                       # CIDR range

# Out-of-scope rules ALWAYS win over in-scope rules.
out_of_scope:
  - admin.example.com
  - "*.internal.example.com"
  - "https://www.example.com/logout*"
  - 203.0.113.200/29

rate_limit:
  requests_per_second: 2                 # global ceiling
  per_host_requests_per_second: 1        # per hostname
  max_concurrency: 4

# Sent with every request. Check the program's rules for a required header/user agent.
headers:
  X-Bug-Bounty: your-handle
user_agent: "bug-bounty-platform/1.0 (authorized security research; contact: you@example.com)"

# Optional: credentials for YOUR test account, bound to the hosts that need them (sent over https only).
# Read secrets from the environment; never paste tokens into this file.
# auth:
#   - hosts: ["api.example.com"]
#     headers:
#       Authorization: "Bearer ${BUG_BOUNTY_API_TOKEN}"

# Optional tuning (defaults shown)
# allowed_ports: [80, 443]               # add e.g. 8080, 8443 only if the program lists them
# probe_ports: [80, 443]                 # or "extended": 3000 5000 8000 8008 8080 8081 8443 8888 9000 9090 (also allows them)
# follow_redirects: true                 # every hop is re-checked against scope
# block_private_ips: true                # refuse hosts that resolve to private/link-local/metadata space
# tls_insecure_fallback: false           # retry unverified on cert errors (drops credentials). Off by default.
# checks: [headers, cookies, cors, exposure, tls, redirect, secrets, openredirect, csrf, cloud, cve]
#   # add "content" for GET-only path discovery, "authbypass" for header/profile-diff probing (both opt-in: many requests)
# content_wordlist: words.txt            # one path per line; destructive-looking paths are never requested
# content_max_requests: 150
# max_js_files: 8
# max_historical_urls: 5000
# expand_cidr_limit: 0                   # probe every host of a CIDR rule up to this many addresses (0 = only single-IP rules)

# Optional: DNS-only subdomain brute force (bare labels, one per line; no HTTP requests of its own)
# brute_wordlist: subdomains.txt         # falls back to a built-in ~150-word list if unset; enable via --passive bruteforce

# Optional: retry/backoff on 429/502/503/504 (defaults shown)
# retry:
#   max_retries: 2
#   backoff_base: 1.0
#   backoff_max: 20.0
#   respect_retry_after: true
#   retry_statuses: [429, 502, 503, 504]

# Optional: route every request through an upstream proxy (CONNECT for https). NOTE: disables
# anti-DNS-rebinding IP pinning for proxied requests - the proxy resolves/connects itself.
# proxy: "http://127.0.0.1:8080"

# Optional: use specific DNS servers instead of the system resolver (needs dnspython)
# dns_servers: ["10.0.0.53"]

# Optional: opt-in headless-browser crawl (needs `pip install -e ".[crawl]"` + `playwright install chromium`)
# crawl:
#   enabled: true
#   max_pages: 20
#   max_depth: 2
#   screenshots: true
#   same_host_only: true
"""


def _load(args):
    policy = load_policy(args.policy)
    workdir = Path(args.workdir) if getattr(args, "workdir", None) else Path("bug-bounty-work") / policy.slug
    return policy, workdir


def cmd_import_scope(args) -> int:
    out = Path(args.out)
    if out.exists() and not args.force:
        print(f"{out} exists (use --force to overwrite)", file=sys.stderr)
        return 2
    text = Path(args.source).read_text(encoding="utf-8", errors="replace") if args.source != "-" else sys.stdin.read()
    result = parse_scope_text(text, program=args.program or "Imported program")
    if not result.in_scope and not result.out_of_scope:
        print("could not find anything that looked like scope rules in that input", file=sys.stderr)
        if result.skipped:
            print(f"({len(result.skipped)} lines looked close but did not parse as a rule; see --show-skipped)", file=sys.stderr)
        return 1
    out.write_text(to_policy_yaml(result), encoding="utf-8")
    print(f"wrote {out}: {len(result.in_scope)} in-scope, {len(result.out_of_scope)} out-of-scope rules", file=sys.stderr)
    if result.ignored_types:
        print(f"ignored non-web asset types (not imported): {', '.join(sorted(result.ignored_types))}", file=sys.stderr)
    if result.skipped and args.show_skipped:
        print("skipped (looked like scope but did not parse):", file=sys.stderr)
        for s in result.skipped[:50]:
            print(f"  {s}", file=sys.stderr)
    print(f"review {out} before use: an importer can misread a program's scope page.", file=sys.stderr)
    return 0


def cmd_init(args) -> int:
    out = Path(args.out)
    if out.exists() and not args.force:
        print(f"{out} exists (use --force to overwrite)", file=sys.stderr)
        return 2
    out.write_text(EXAMPLE_POLICY, encoding="utf-8")
    print(f"wrote {out}. Edit it to match the program's scope, then: bug-bounty scope-check {out} <targets...>")
    return 0


def cmd_scope_check(args) -> int:
    policy = load_policy(args.policy)
    gate = ScopeGate(policy)
    bad = 0
    for t in args.targets:
        d = gate.check(t)
        bad += not d.allowed
        print(f"{'ALLOW' if d.allowed else 'DENY ':5}  {t}  ({d.reason})")
    return 1 if bad else 0


def cmd_run(args) -> int:
    policy, workdir = _load(args)
    stages = STAGES if args.stages == "all" else tuple(s.strip() for s in args.stages.split(","))
    for s in stages:
        if s not in STAGES:
            print(f"unknown stage {s!r}; choose from {STAGES}", file=sys.stderr)
            return 2
    passive = [] if args.passive == "none" else [p.strip() for p in args.passive.split(",")]
    checks = tuple(c.strip() for c in args.checks.split(",")) if args.checks else None
    if checks and not set(checks) <= set(CHECKS):
        print(f"unknown check(s); choose from {sorted(CHECKS)}", file=sys.stderr)
        return 2
    pipe = Pipeline(policy, workdir, threads=args.threads)
    try:
        if args.dry_run:
            res = pipe.dry_run(passive=passive, seeds=args.seeds)
            print(json.dumps(res["stats"], indent=2))
            print(f"\n{len(res['would_probe'])} service URLs would be probed:")
            print("\n".join(res["would_probe"][:200]))
            return 0
        print(f"[bug-bounty] program={policy.program!r}: only test assets you are authorised to test.", file=sys.stderr)
        stats = pipe.run(stages, force=args.force, seeds=args.seeds, passive=passive, checks=checks, fmt=args.format)
        print(json.dumps({k: stats[k] for k in stats if k not in ("started",)}, indent=2, default=str))
        if args.webhook:
            _notify(args.webhook, policy, pipe, stats)
        return 0
    finally:
        pipe.close()


def _notify(url: str, policy, pipe: Pipeline, stats: dict) -> None:
    groups = build_groups(pipe.store, run_id=pipe.run_id)
    payload = build_payload(policy.program, pipe.run_id, groups, stats.get("report"))
    if payload["new_findings"] == 0:
        return
    try:
        send_webhook(url, payload)
        print(f"[bug-bounty] webhook notified: {payload['new_findings']} new finding(s)", file=sys.stderr)
    except WebhookError as e:
        print(f"[bug-bounty] webhook delivery failed (run itself succeeded): {e}", file=sys.stderr)


def cmd_report(args) -> int:
    policy, workdir = _load(args)
    pipe = Pipeline(policy, workdir)
    try:
        path, text = pipe.make_report(args.format, include_suppressed=args.all, min_severity=args.min_severity,
                                      out_path=args.out)
        print(f"wrote {path}", file=sys.stderr)
        if not args.out and args.format != "pdf":
            print(text)
        return 0
    except PdfExportError as e:
        print(f"could not write a PDF: {e}", file=sys.stderr)
        return 2
    finally:
        pipe.close()


def cmd_findings(args) -> int:
    policy, workdir = _load(args)
    store = Store(workdir / "bug_bounty.sqlite")
    rows = store.findings(statuses=(args.status,) if args.status else None)
    for f in rows:
        print(f"{f['finding_id']}  grp={f['group_id']}  [{f['severity']:<6}] {f['status']:<14} {f['category']:<34} {f['host']}  {f['title']}")
    print(f"{len(rows)} findings", file=sys.stderr)
    store.close()
    return 0


def cmd_mark(args) -> int:
    policy, workdir = _load(args)
    store = Store(workdir / "bug_bounty.sqlite")
    n = store.set_status(args.id, args.status, args.note or "")
    store.close()
    print(f"updated {n} finding(s)")
    return 0 if n else 1


def cmd_audit(args) -> int:
    policy, workdir = _load(args)
    store = Store(workdir / "bug_bounty.sqlite")
    for r in store.audit_tail(args.tail):
        print(f"{r['ts']} {r['event']:<16} {r['method'] or '':<5} {r['url'] or ''} {r['ip'] or ''} {r['status'] or ''} {r['reason'] or ''}")
    store.close()
    return 0


def cmd_status(args) -> int:
    policy, workdir = _load(args)
    store = Store(workdir / "bug_bounty.sqlite")
    print(json.dumps({"program": policy.program, "counts": store.counts(), "traffic": store.audit_counts(),
                      "last_run": store.last_run_id()}, indent=2))
    store.close()
    return 0


def cmd_dashboard(args) -> int:
    policy, workdir = _load(args)
    store = Store(workdir / "bug_bounty.sqlite")
    run_id = store.last_run_id() if args.last_run_only else None
    html_text = render_dashboard(store, policy.program, run_id=run_id)
    out = Path(args.out) if args.out else workdir / "dashboard.html"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(html_text, encoding="utf-8")
    store.close()
    print(f"wrote {out}", file=sys.stderr)
    return 0


def cmd_ui(args) -> int:
    policy, workdir = _load(args)
    serve_ui(policy, workdir, port=args.port, open_browser=not args.no_browser)
    return 0


def cmd_watch(args) -> int:
    """Not a scheduler: a simple foreground loop for a quick local test. For anything that needs
    to keep running unattended, use cron/systemd/a scheduled task and `bug-bounty run` directly instead."""
    policy, workdir = _load(args)
    passive = [] if args.passive == "none" else [p.strip() for p in args.passive.split(",")]
    n = 0
    try:
        while True:
            n += 1
            pipe = Pipeline(policy, workdir, threads=args.threads)
            try:
                print(f"[bug-bounty watch] run {n} starting", file=sys.stderr)
                stats = pipe.run(STAGES, seeds=args.seeds, passive=passive, fmt="md")
                print(f"[bug-bounty watch] run {n}: {stats.get('checks', {}).get('new_findings', 0)} new findings this run", file=sys.stderr)
                if args.webhook:
                    _notify(args.webhook, policy, pipe, stats)
            finally:
                pipe.close()
            if args.once:
                return 0
            print(f"[bug-bounty watch] sleeping {args.interval}s (Ctrl-C to stop)", file=sys.stderr)
            time.sleep(args.interval)
    except KeyboardInterrupt:
        print(f"[bug-bounty watch] stopped after {n} run(s)", file=sys.stderr)
        return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="bug-bounty", description="Scope-enforcing, read-only bug bounty recon and triage platform.")
    sub = p.add_subparsers(dest="cmd", required=True)

    def with_policy(sp, workdir=True):
        sp.add_argument("policy", help="policy file (.yaml/.yml/.json)")
        if workdir:
            sp.add_argument("--workdir", help="state directory (default: bug-bounty-work/<program>)")
        return sp

    sp = sub.add_parser("import-scope", help="turn a pasted/exported scope table into a policy file (review the result)")
    sp.add_argument("source", help="file with the program's scope text/CSV/JSON, or '-' for stdin")
    sp.add_argument("--out", default="policy.yaml")
    sp.add_argument("--program", help="program name (default: 'Imported program')")
    sp.add_argument("--force", action="store_true")
    sp.add_argument("--show-skipped", action="store_true", help="list lines that looked like scope but didn't parse")
    sp.set_defaults(fn=cmd_import_scope)

    sp = sub.add_parser("init", help="write an example policy file")
    sp.add_argument("--out", default="policy.yaml")
    sp.add_argument("--force", action="store_true")
    sp.set_defaults(fn=cmd_init)

    sp = with_policy(sub.add_parser("scope-check", help="test hosts/URLs/IPs against the policy"), workdir=False)
    sp.add_argument("targets", nargs="+")
    sp.set_defaults(fn=cmd_scope_check)

    sp = with_policy(sub.add_parser("run", help="run pipeline stages"))
    sp.add_argument("--stages", default="all", help=f"comma list of {','.join(STAGES)} (default all)")
    sp.add_argument("--passive", default="crtsh,wayback", help="passive sources, comma list or 'none'")
    sp.add_argument("--seeds", help="file with extra hosts/URLs (one per line); scope-filtered")
    sp.add_argument("--checks", help=f"limit checks: {','.join(CHECKS)}")
    sp.add_argument("--force", action="store_true", help="reprocess unchanged services too")
    sp.add_argument("--threads", type=int)
    sp.add_argument("--format", choices=["md", "json", "pdf"], default="md")
    sp.add_argument("--dry-run", action="store_true", help="passive collection only; print what would be probed")
    sp.add_argument("--webhook", help="POST a JSON summary of new findings to this URL (your own endpoint, not the target)")
    sp.set_defaults(fn=cmd_run)

    sp = with_policy(sub.add_parser("report", help="(re)generate the report from stored findings"))
    sp.add_argument("--format", choices=["md", "json", "pdf"], default="md")
    sp.add_argument("--out")
    sp.add_argument("--all", action="store_true", help="include suppressed (false positive/submitted/...) findings")
    sp.add_argument("--min-severity", default="info", choices=["info", "low", "medium", "high", "critical"])
    sp.set_defaults(fn=cmd_report)

    sp = with_policy(sub.add_parser("findings", help="list findings"))
    sp.add_argument("--status", choices=STATUSES)
    sp.set_defaults(fn=cmd_findings)

    sp = with_policy(sub.add_parser("mark", help="set triage status by finding id or group id (prefix ok)"))
    sp.add_argument("id")
    sp.add_argument("status", choices=STATUSES)
    sp.add_argument("--note")
    sp.set_defaults(fn=cmd_mark)

    sp = with_policy(sub.add_parser("audit", help="show the request/denial audit log"))
    sp.add_argument("--tail", type=int, default=50)
    sp.set_defaults(fn=cmd_audit)

    sp = with_policy(sub.add_parser("status", help="asset and finding counts"))
    sp.set_defaults(fn=cmd_status)

    sp = with_policy(sub.add_parser("dashboard", help="write a static, self-contained HTML dashboard"))
    sp.add_argument("--out", help="output path (default: <workdir>/dashboard.html)")
    sp.add_argument("--last-run-only", action="store_true", help="only badge findings from the most recent run as NEW")
    sp.set_defaults(fn=cmd_dashboard)

    sp = with_policy(sub.add_parser("ui", help="open the local browser interface for this policy"))
    sp.add_argument("--port", type=int, default=8765, help="loopback HTTP port (default: 8765; use 0 for an available port)")
    sp.add_argument("--no-browser", action="store_true", help="print the local URL without opening a browser")
    sp.set_defaults(fn=cmd_ui)

    sp = with_policy(sub.add_parser("watch", help="simple foreground loop: run repeatedly on an interval "
                                                  "(use cron/systemd for real scheduling)"))
    sp.add_argument("--interval", type=int, default=3600, help="seconds between runs (default 3600)")
    sp.add_argument("--passive", default="crtsh,wayback", help="passive sources, comma list or 'none'")
    sp.add_argument("--seeds", help="file with extra hosts/URLs (one per line); scope-filtered")
    sp.add_argument("--threads", type=int)
    sp.add_argument("--webhook", help="POST a JSON summary of new findings to this URL after each run")
    sp.add_argument("--once", action="store_true", help="run a single iteration and exit (mainly for testing)")
    sp.set_defaults(fn=cmd_watch)
    return p


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return args.fn(args)
    except PolicyError as e:
        print(f"policy error: {e}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        print("interrupted", file=sys.stderr)
        return 130

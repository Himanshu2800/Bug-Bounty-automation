"""Stage orchestration.

Stages exchange normalised JSON records (one JSON object per line, written to
<workdir>/runs/<run>/<stage>.jsonl) so any stage can be paused, replayed, or swapped out.
State lives in SQLite; a stage only works on services whose probe signature is new or changed
since that stage last processed them (or everything with force=True).
"""
from __future__ import annotations

import ipaddress
import json
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Callable, Iterable
from urllib.parse import urlsplit

from .checks import CheckContext, run_checks
from .client import RateLimiter, ScopedClient
from .crawl import Crawler, pages_to_findings, supported as crawl_supported
from .discovery import PASSIVE_SOURCES, Discovery, FileSource
from .fingerprint import fingerprint_service
from .pdf_export import PdfExportError
from .scope import Policy, ScopeGate
from .store import Store
from .takeover import analyze_host, supported as takeover_supported
from .transport import RequestError
from .triage import build_groups, render_json, render_markdown
from .util import DEFAULT_PORT, utcnow

STAGES = ("discover", "takeover", "fingerprint", "checks", "crawl", "report")


def asset_to_rec(asset: dict) -> dict:
    p = urlsplit(asset["value"])
    return {"kind": "service", "url": asset["value"], "host": asset["host"], "scheme": p.scheme,
            "port": p.port or DEFAULT_PORT[p.scheme], "probe": asset["probe"], "fingerprint": asset["fingerprint"]}


def redundant_http(rec: dict) -> bool:
    """An http:// service that just redirects to https on the same host adds nothing the https service doesn't cover."""
    final = (rec.get("probe") or {}).get("final_url") or ""
    return rec["scheme"] == "http" and final.startswith("https://") and urlsplit(final).hostname == rec["host"]


class Pipeline:
    def __init__(self, policy: Policy, workdir: str | Path, *, transport=None, resolver=None,
                 fetcher: Callable[[str], bytes] | None = None, log: Callable[[str], None] | None = None,
                 limiter: RateLimiter | None = None, threads: int | None = None):
        self.policy = policy
        self.workdir = Path(workdir)
        self.workdir.mkdir(parents=True, exist_ok=True)
        self.store = Store(self.workdir / "bug_bounty.sqlite")
        self.gate = ScopeGate(policy)
        self.run_id: int | None = None
        self.log = log or (lambda m: print(m, file=sys.stderr))
        self.fetcher = fetcher
        self.threads = threads or policy.max_concurrency
        self.client = ScopedClient(policy, gate=self.gate, transport=transport, resolver=resolver, limiter=limiter,
                                   audit=lambda ev: self.store.audit(ev, run_id=self.run_id))
        self.run_dir: Path | None = None

    # -- helpers ------------------------------------------------------------------------

    def _write(self, name: str, records: Iterable[dict]) -> list[dict]:
        recs = list(records)
        assert self.run_dir is not None
        with open(self.run_dir / f"{name}.jsonl", "w", encoding="utf-8") as fh:
            for r in recs:
                fh.write(json.dumps(r, default=str) + "\n")
        return recs

    def _inputs(self, stage: str, upstream: list[dict], force: bool) -> list[dict]:
        """Records this stage must process: pending in the store (or all live with force), using fresh upstream data when available."""
        by_url = {r["url"]: r for r in upstream}
        wanted = self.store.assets("service", live=True) if force else self.store.pending_services(stage)
        return [by_url.get(a["value"]) or asset_to_rec(a) for a in wanted]

    def _sources(self, names: Iterable[str], seeds: str | None):
        out = []
        for n in names:
            if n in ("", "none"):
                continue
            if n not in PASSIVE_SOURCES:
                raise ValueError(f"unknown passive source {n!r}; choose from {sorted(PASSIVE_SOURCES)} or 'none'")
            if n == "bruteforce":
                out.append(PASSIVE_SOURCES[n](resolver=self.client.resolver, words=self.policy.brute_wordlist or None))
            else:
                out.append(PASSIVE_SOURCES[n]())
        if seeds:
            out.append(FileSource(seeds))
        return out

    # -- stages -------------------------------------------------------------------------

    def stage_discover(self, *, passive: Iterable[str], seeds: str | None) -> list[dict]:
        d = Discovery(self.policy, self.gate, self.client, self.store, self.run_id, sources=self._sources(passive, None),
                      fetcher=self.fetcher, log=self.log, threads=self.threads)
        extra = Path(seeds).read_text(encoding="utf-8", errors="replace").splitlines() if seeds else []
        extra = [l.strip() for l in extra if l.strip() and not l.startswith("#")]
        d.collect(extra)
        recs = self._write("01_discover", d.probe())
        self.stats["discover"] = {k: v for k, v in d.stats.items() if k != "dropped_samples"}
        self.stats["dropped_samples"] = d.stats["dropped_samples"]
        return recs

    def stage_takeover(self) -> list[dict]:
        resolver = self.client.resolver
        if not takeover_supported(resolver):
            self.log("takeover: skipped (CNAME lookups need dnspython: pip install dnspython)")
            self.stats["takeover"] = {"skipped": "dnspython not installed"}
            return self._write("02_takeover", [])
        hosts = []
        for a in self.store.assets("host"):
            try:
                ipaddress.ip_address(a["value"])
            except ValueError:
                if self.gate.check_host(a["value"]).allowed:
                    hosts.append(a["value"])

        def work(host):
            try:
                return host, analyze_host(host, self.client, self.gate, self.store, self.run_id)
            except RequestError as e:
                return host, e

        out, errors, new = [], 0, 0
        with ThreadPoolExecutor(max_workers=self.threads) as pool:
            for host, res in pool.map(work, hosts):
                if isinstance(res, Exception):
                    errors += 1
                    continue
                for f in res:
                    is_new = self.store.upsert_finding(f, self.run_id)
                    new += is_new
                    out.append({"kind": "finding", **f.to_dict(), "new": is_new})
        self.log(f"takeover: {len(hosts)} hosts, {len(out)} findings, {errors} DNS errors")
        self.stats["takeover"] = {"hosts": len(hosts), "findings": len(out), "new_findings": new, "dns_errors": errors}
        return self._write("02_takeover", out)

    def stage_fingerprint(self, upstream: list[dict], force: bool) -> list[dict]:
        todo, skipped = [], 0
        for rec in self._inputs("fingerprint", upstream, force):
            if redundant_http(rec):
                self.store.save_fingerprint(rec["url"], {"skipped": "redirects to https", "tags": ["redirects-to-https"]},
                                            ["redirects-to-https"], 0.0)
                skipped += 1
            else:
                todo.append(rec)
        self.log(f"fingerprint: {len(todo)} services to process ({skipped} http->https redirects skipped)")
        hist = {r["host"]: self.store.urls_for_host(r["host"]) for r in todo}

        def work(rec):
            return rec, fingerprint_service(rec, self.client, self.gate, self.policy, hist[rec["host"]])

        out = []
        with ThreadPoolExecutor(max_workers=self.threads) as pool:
            for rec, fp in pool.map(work, todo):
                self.store.save_fingerprint(rec["url"], fp, fp["tags"], fp["risk_score"])
                for ep in fp["endpoints"]:
                    self.store.upsert_asset("endpoint", ep["url"], f"fp:{ep['source']}", self.run_id,
                                            host=urlsplit(ep["url"]).hostname)
                out.append({**rec, "fingerprint": fp})
        self.stats["fingerprint"] = {"processed": len(out), "skipped_redirects": skipped}
        return self._write("03_fingerprint", out)

    def stage_checks(self, upstream: list[dict], force: bool, names: tuple[str, ...] | None) -> list[dict]:
        todo, skipped = [], 0
        for rec in self._inputs("checks", upstream, force):
            if redundant_http(rec):
                self.store.mark_checked(rec["url"])
                skipped += 1
            else:
                todo.append(rec)
        self.log(f"checks: {len(todo)} services to process ({skipped} http->https redirects skipped)")

        def work(rec):
            ctx = CheckContext(self.client, self.store, self.run_id, self.policy, rec)
            return rec, run_checks(ctx, names or self.policy.enabled_checks)

        out, new = [], 0
        with ThreadPoolExecutor(max_workers=self.threads) as pool:
            for rec, findings in pool.map(work, todo):
                for f in findings:
                    is_new = self.store.upsert_finding(f, self.run_id)
                    new += is_new
                    out.append({"kind": "finding", **f.to_dict(), "new": is_new})
                self.store.mark_checked(rec["url"])
        self.stats["checks"] = {"processed": len(todo), "skipped_redirects": skipped, "findings": len(out), "new_findings": new}
        return self._write("04_checks", out)

    def stage_crawl(self) -> list[dict]:
        if not self.policy.crawl_enabled:
            self.log("crawl: skipped (set crawl.enabled: true in the policy to opt in)")
            self.stats["crawl"] = {"skipped": "crawl.enabled is false"}
            return self._write("05_crawl", [])
        if not crawl_supported():
            self.log("crawl: skipped (needs the playwright package: pip install playwright && playwright install chromium)")
            self.stats["crawl"] = {"skipped": "playwright not installed"}
            return self._write("05_crawl", [])

        by_host: dict[str, tuple[tuple, str]] = {}
        for a in self.store.assets("service", live=True):
            p = urlsplit(a["value"])
            key = (p.scheme != "https", p.port or (443 if p.scheme == "https" else 80))
            cur = by_host.get(a["host"])
            if cur is None or key < cur[0]:
                by_host[a["host"]] = (key, a["value"])

        d = Discovery(self.policy, self.gate, self.client, self.store, self.run_id, sources=[], fetcher=self.fetcher,
                     log=self.log, threads=self.threads)
        out: list[dict] = []
        new_findings = 0
        host_stats = []
        for host, (_, start_url) in by_host.items():
            crawler = Crawler(self.policy, self.gate, self.run_dir, max_pages=self.policy.crawl_max_pages,
                              max_depth=self.policy.crawl_max_depth, screenshots=self.policy.crawl_screenshots,
                              same_host_only=self.policy.crawl_same_host_only,
                              audit=lambda ev: self.store.audit(ev, run_id=self.run_id), log=self.log,
                              client=self.client)
            try:
                pages = crawler.crawl(start_url)
            except Exception as e:                                 # a crashed browser must not take the run down with it
                self.log(f"crawl: {host} failed: {e}")
                continue
            for cp in pages:
                d.ingest_url(cp.url, "crawl")                       # feeds the next run's discover stage
                out.append({"kind": "page", "host": host, "url": cp.url, "title": cp.title, "status": cp.status,
                           "screenshot": cp.screenshot, "get_forms": cp.get_forms, "post_forms": cp.post_forms,
                           "source_maps": cp.source_maps})
            for f in pages_to_findings(host, start_url, pages):
                is_new = self.store.upsert_finding(f, self.run_id)
                new_findings += is_new
                out.append({"kind": "finding", **f.to_dict(), "new": is_new})
            host_stats.append({"host": host, "pages": len(pages), **crawler.stats})
        self.log(f"crawl: {len(by_host)} hosts, {sum(h['pages'] for h in host_stats)} pages, {new_findings} new findings")
        self.stats["crawl"] = {"hosts": host_stats, "new_findings": new_findings}
        return self._write("05_crawl", out)

    def make_report(self, fmt: str = "md", *, include_suppressed: bool = False, min_severity: str = "info",
                    out_path: str | Path | None = None) -> tuple[Path, str]:
        groups = build_groups(self.store, include_suppressed=include_suppressed, min_severity=min_severity,
                              run_id=self.run_id or self.store.last_run_id())
        md_text = render_markdown(self.store, self.policy, groups)
        text = render_json(self.store, self.policy, groups) if fmt == "json" else md_text
        ext = {"json": "json", "pdf": "pdf"}.get(fmt, "md")
        if out_path is None:
            rd = self.workdir / "reports"
            rd.mkdir(exist_ok=True)
            out_path = rd / f"report-{(self.run_id or self.store.last_run_id() or 0):04d}.{ext}"
        out_path = Path(out_path)
        if fmt == "pdf":
            from .pdf_export import render_pdf
            render_pdf(md_text, out_path, title=f"Bug bounty leads: {self.policy.program}")
            return out_path, md_text
        out_path.write_text(text, encoding="utf-8")
        return out_path, text

    # -- driver --------------------------------------------------------------------------

    def run(self, stages: Iterable[str] = STAGES, *, force: bool = False, seeds: str | None = None,
            passive: Iterable[str] = ("crtsh", "wayback"), checks: tuple[str, ...] | None = None,
            fmt: str = "md") -> dict:
        stages = [s for s in STAGES if s in set(stages)]
        self.run_id = self.store.start_run(self.policy.program, self.policy.digest)
        self.run_dir = self.workdir / "runs" / f"{self.run_id:04d}"
        self.run_dir.mkdir(parents=True, exist_ok=True)
        self.stats: dict = {"run_id": self.run_id, "stages": stages, "started": utcnow()}
        upstream: list[dict] = []
        report_path = None
        try:
            if "discover" in stages:
                upstream = self.stage_discover(passive=passive, seeds=seeds)
            if "takeover" in stages:
                self.stage_takeover()
            if "fingerprint" in stages:
                upstream = self.stage_fingerprint(upstream, force)
            if "checks" in stages:
                self.stage_checks(upstream, force, checks)
            if "crawl" in stages:
                self.stage_crawl()
            if "report" in stages:
                try:
                    report_path, _ = self.make_report(fmt)
                    self.stats["report"] = str(report_path)
                except PdfExportError as e:
                    self.log(f"report: {e}; falling back to markdown")
                    report_path, _ = self.make_report("md")
                    self.stats["report"] = str(report_path)
                    self.stats["report_error"] = str(e)
        finally:
            self.stats["client"] = dict(self.client.stats)
            self.stats["counts"] = self.store.counts()
            self.store.finish_run(self.run_id, self.stats)
        return self.stats

    def dry_run(self, *, passive: Iterable[str], seeds: str | None) -> dict:
        """Collect candidates and show what *would* be probed. Sends nothing to any target."""
        mem = Store(":memory:")
        d = Discovery(self.policy, self.gate, self.client, mem, 0, sources=self._sources(passive, None),
                      fetcher=self.fetcher, log=self.log, threads=1)
        extra = Path(seeds).read_text(encoding="utf-8", errors="replace").splitlines() if seeds else []
        d.collect([l.strip() for l in extra if l.strip() and not l.startswith("#")])
        plan = [f"{s}://{h}:{p}{path}" for h, s, p, path in d.targets()]
        res = {"stats": {k: v for k, v in d.stats.items()}, "would_probe": plan}
        mem.close()
        return res

    def close(self) -> None:
        self.store.close()

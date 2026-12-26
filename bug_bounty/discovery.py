"""Part 2 - asset discovery & enumeration.

Passive sources (certificate transparency, web archive, seed files) are third-party data
lookups; they never touch the target. Every candidate they return is filtered through the
scope gate before it is stored, and every live probe goes through ScopedClient.
"""
from __future__ import annotations

import json
import os
import time
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Callable, Iterable, Iterator

from .client import ScopedClient
from .scope import Policy, ScopeGate, ScopeViolation, parse_target
from .store import Store
from .transport import RequestError, TlsVerifyError
from .util import decode_body, extract_title, normalize_host, service_url, sha256, url_key

HTTPS_PORTS = {443, 8443, 9443}


class SourceError(Exception):
    pass


class PassiveFetcher:
    """Plain HTTPS GET for third-party data sources (not subject to target scope). API keys are sent only to
    the fixed vendor endpoint each source class hard-codes, never to a target host."""

    def __init__(self, timeout: float = 45.0, retries: int = 2):
        self.timeout, self.retries = timeout, retries

    def __call__(self, url: str, headers: dict | None = None) -> bytes:
        last: Exception | None = None
        hdrs = {"User-Agent": "bug-bounty-platform/1.0 (passive recon)", **(headers or {})}
        for attempt in range(self.retries + 1):
            try:
                req = urllib.request.Request(url, headers=hdrs)
                with urllib.request.urlopen(req, timeout=self.timeout) as r:  # noqa: S310 - fixed https endpoints
                    return r.read(64 * 1024 * 1024)
            except urllib.error.HTTPError as e:
                if e.code in (401, 403):
                    raise SourceError(f"{url}: HTTP {e.code} (check the API key)") from None
                last = e
            except (urllib.error.URLError, OSError, TimeoutError) as e:
                last = e
            time.sleep(1.5 * (attempt + 1))
        raise SourceError(f"{url}: {last}")


class CrtShSource:
    name = "crtsh"

    def fetch(self, roots: list[str], fetch: Callable) -> Iterator[tuple[str, str]]:
        for root in roots:
            raw = fetch(f"https://crt.sh/?q=%25.{urllib.parse.quote(root)}&output=json")
            try:
                rows = json.loads(raw)
            except ValueError:
                raise SourceError(f"crt.sh returned non-JSON for {root}") from None
            for row in rows:
                for name in str(row.get("name_value", "")).splitlines():
                    name = name.strip().lower()
                    if name and "*" not in name and " " not in name:
                        yield "host", name


class WaybackSource:
    name = "wayback"

    def __init__(self, limit: int = 5000):
        self.limit = limit

    def fetch(self, roots: list[str], fetch: Callable) -> Iterator[tuple[str, str]]:
        for root in roots:
            raw = fetch("https://web.archive.org/cdx/search/cdx?" + urllib.parse.urlencode({
                "url": root, "matchType": "domain", "output": "json", "fl": "original",
                "collapse": "urlkey", "limit": self.limit}))
            try:
                rows = json.loads(raw) if raw.strip() else []
            except ValueError:
                raise SourceError(f"web.archive.org returned non-JSON for {root}") from None
            for row in rows:
                if row and row[0] != "original":
                    yield "url", row[0]


class FileSource:
    """One hostname or URL per line (e.g. output from other recon tools you ran yourself)."""
    name = "file"

    def __init__(self, path: str | Path):
        self.path = Path(path)

    def fetch(self, roots, fetch) -> Iterator[tuple[str, str]]:
        for line in self.path.read_text(encoding="utf-8", errors="replace").splitlines():
            line = line.strip()
            if line and not line.startswith("#"):
                yield ("url" if "://" in line else "host"), line


class ApiKeySource:
    """Base for API-key-gated OSINT sources. Reads the key from an environment variable so it never sits in
    the policy file. Silently contributes nothing (and tells the user once) when the key is not set."""
    name = "apikey-base"
    env_var = ""
    base_url = ""

    def __init__(self):
        self.key = os.environ.get(self.env_var, "").strip()

    def fetch(self, roots, fetch):
        if not self.key:
            raise SourceError(f"{self.env_var} is not set; skipping {self.name}")
        yield from self._fetch(roots, fetch)

    def _fetch(self, roots, fetch):
        raise NotImplementedError


class VirusTotalSource(ApiKeySource):
    name, env_var = "virustotal", "BUG_BOUNTY_VT_API_KEY"

    def _fetch(self, roots, fetch):
        for root in roots:
            cursor, pages = None, 0
            while pages < 10:
                url = f"https://www.virustotal.com/api/v3/domains/{urllib.parse.quote(root)}/subdomains?limit=40"
                if cursor:
                    url += f"&cursor={urllib.parse.quote(cursor)}"
                raw = fetch(url, headers={"x-apikey": self.key})
                try:
                    doc = json.loads(raw)
                except ValueError:
                    raise SourceError(f"VirusTotal returned non-JSON for {root}") from None
                for row in doc.get("data", []):
                    host = row.get("id")
                    if host:
                        yield "host", host
                cursor = (doc.get("meta", {}).get("cursor"))
                pages += 1
                if not cursor:
                    break


class SecurityTrailsSource(ApiKeySource):
    name, env_var = "securitytrails", "BUG_BOUNTY_SECURITYTRAILS_API_KEY"

    def _fetch(self, roots, fetch):
        for root in roots:
            raw = fetch(f"https://api.securitytrails.com/v1/domain/{urllib.parse.quote(root)}/subdomains",
                       headers={"APIKEY": self.key})
            try:
                doc = json.loads(raw)
            except ValueError:
                raise SourceError(f"SecurityTrails returned non-JSON for {root}") from None
            for sub in doc.get("subdomains", []):
                yield "host", f"{sub}.{root}"


class ShodanSource(ApiKeySource):
    name, env_var = "shodan", "BUG_BOUNTY_SHODAN_API_KEY"

    def _fetch(self, roots, fetch):
        for root in roots:
            raw = fetch(f"https://api.shodan.io/dns/domain/{urllib.parse.quote(root)}?key={urllib.parse.quote(self.key)}")
            try:
                doc = json.loads(raw)
            except ValueError:
                raise SourceError(f"Shodan returned non-JSON for {root}") from None
            for sub in doc.get("subdomains", []):
                yield "host", f"{sub}.{root}" if sub else root
            for d in doc.get("data", []):
                port, host = d.get("port"), d.get("subdomain")
                if host:
                    yield "url", f"https://{host}.{root}:{port}/" if port not in (None, 443, 80) else f"https://{host}.{root}/"


class CensysSource(ApiKeySource):
    """Censys Platform API (bearer token) - certificate search for names under each root."""
    name, env_var = "censys", "BUG_BOUNTY_CENSYS_API_KEY"

    def _fetch(self, roots, fetch):
        for root in roots:
            raw = fetch("https://search.censys.io/api/v2/certs/search?" +
                       urllib.parse.urlencode({"q": f"names: {root}", "per_page": 100}),
                       headers={"Authorization": f"Bearer {self.key}"})
            try:
                doc = json.loads(raw)
            except ValueError:
                raise SourceError(f"Censys returned non-JSON for {root}") from None
            for hit in doc.get("result", {}).get("hits", []):
                for name in hit.get("names", []):
                    yield "host", name


class DnsBruteSource:
    """Active (but read-only: DNS only, never HTTP) brute force of a small built-in or custom subdomain wordlist
    against each wildcard root. Uses the client's own resolver, so it honours custom nameservers."""
    name = "bruteforce"
    DEFAULT_WORDS = ("www", "api", "app", "dev", "staging", "stage", "test", "uat", "qa", "demo", "beta", "admin",
                     "portal", "internal", "intranet", "vpn", "mail", "webmail", "autodiscover", "ftp", "sftp",
                     "git", "gitlab", "jenkins", "ci", "cd", "jira", "confluence", "wiki", "docs", "support",
                     "help", "status", "monitor", "grafana", "kibana", "prometheus", "metrics", "logs", "db",
                     "database", "mysql", "redis", "cache", "static", "cdn", "assets", "media", "images", "img",
                     "upload", "download", "files", "s3", "storage", "backup", "old", "new", "legacy", "v1", "v2",
                     "v3", "api-v1", "api-v2", "graphql", "ws", "websocket", "socket", "mq", "queue", "worker",
                     "cron", "job", "jobs", "auth", "login", "sso", "oauth", "accounts", "id", "idp", "secure",
                     "payments", "pay", "billing", "shop", "store", "cart", "checkout", "blog", "news", "forum",
                     "community", "mobile", "m", "touch", "web", "www2", "origin", "edge", "proxy", "gateway",
                     "lb", "node", "node1", "node2", "server", "srv", "host", "sandbox", "preview", "canary",
                     "experimental", "labs", "lab", "research", "tools", "tool", "builder", "deploy", "release",
                     "prod", "production", "preprod", "pre-prod", "training", "demo2", "partner", "partners",
                     "client", "clients", "customer", "customers", "vendor", "crm", "erp", "hr", "finance")

    def __init__(self, resolver=None, words: tuple[str, ...] | None = None, concurrency: int = 20):
        self.resolver, self.words, self.concurrency = resolver, tuple(words or self.DEFAULT_WORDS), concurrency

    def fetch(self, roots, fetch):
        if self.resolver is None or not hasattr(self.resolver, "resolves"):
            raise SourceError("brute-force subdomain enumeration needs a DNS resolver (dnspython); skipping")
        from concurrent.futures import ThreadPoolExecutor
        for root in roots:
            candidates = [f"{w}.{root}" for w in self.words]
            with ThreadPoolExecutor(max_workers=self.concurrency) as pool:
                for host, exists in zip(candidates, pool.map(self._safe_resolves, candidates)):
                    if exists:
                        yield "host", host

    def _safe_resolves(self, host: str) -> bool:
        try:
            return self.resolver.resolves(host)
        except Exception:
            return False


PASSIVE_SOURCES = {"crtsh": CrtShSource, "wayback": WaybackSource, "virustotal": VirusTotalSource,
                   "securitytrails": SecurityTrailsSource, "shodan": ShodanSource, "censys": CensysSource,
                   "bruteforce": DnsBruteSource}


# --- probe records -------------------------------------------------------------

def build_probe(resp, url: str) -> dict:
    text = decode_body(resp.body[:32768])
    return {
        "url": url, "final_url": resp.url, "status": resp.status, "title": extract_title(text),
        "server": resp.header("server") or "", "content_type": resp.content_type,
        "content_length": len(resp.body), "body_sha256": sha256(resp.body), "ip": resp.ip,
        "headers": [list(h) for h in resp.headers], "body": text,
        "redirects": [{"url": h.url, "status": h.status, "location": h.location} for h in resp.history],
        "redirect_blocked": resp.redirect_blocked, "tls_verified": resp.tls_verified,
        "elapsed": round(resp.elapsed, 3), "tls_error": None,
    }


def probe_signature(p: dict) -> str:
    """Stable fingerprint of a service's observable state; volatile headers/body are excluded."""
    headers = p.get("headers") or []
    cookies = sorted({v.split("=", 1)[0].strip().lower() for k, v in headers if k.lower() == "set-cookie"})
    powered = next((v for k, v in headers if k.lower() == "x-powered-by"), "")
    return sha256(json.dumps([p.get("status"), p.get("final_url"), p.get("title"), p.get("server"),
                              p.get("content_type"), powered, cookies, p.get("tls_error")]))


class Discovery:
    def __init__(self, policy: Policy, gate: ScopeGate, client: ScopedClient, store: Store, run_id: int, *,
                 sources: Iterable = (), fetcher: Callable[[str], bytes] | None = None,
                 log: Callable[[str], None] = lambda m: None, threads: int | None = None):
        self.policy, self.gate, self.client, self.store, self.run_id = policy, gate, client, store, run_id
        self.sources = list(sources)
        self.fetcher = fetcher or PassiveFetcher()
        self.log = log
        self.threads = threads or policy.max_concurrency
        self.stats = {"candidates": 0, "hosts_new": 0, "urls_new": 0, "dropped_out_of_scope": 0, "invalid": 0,
                      "source_errors": [], "dropped_samples": []}

    # -- ingestion ---------------------------------------------------------------

    def _drop(self, value: str) -> None:
        self.stats["dropped_out_of_scope"] += 1
        if len(self.stats["dropped_samples"]) < 20:
            self.stats["dropped_samples"].append(value)

    def ingest_host(self, raw: str, source: str) -> str | None:
        host = normalize_host(raw.strip().lstrip("*.")) if raw else ""
        if not host or "*" in host or "/" in host:
            self.stats["invalid"] += 1
            return None
        d = self.gate.check_host(host)
        if not d.allowed:
            self._drop(host)
            return None
        _, is_new = self.store.upsert_asset("host", host, source, self.run_id, host=host)
        self.stats["hosts_new"] += is_new
        return host

    def ingest_url(self, raw: str, source: str) -> None:
        try:
            t = parse_target(raw)
        except ScopeViolation:
            self.stats["invalid"] += 1
            return
        if t.scheme is None or not self.gate.check_url(raw).allowed:
            self._drop(raw)
            return
        if self.stats["urls_new"] >= self.policy.max_historical_urls:
            return
        self.ingest_host(t.host, source)
        _, is_new = self.store.upsert_asset("url", url_key(raw), source, self.run_id, host=t.host)
        self.stats["urls_new"] += is_new

    def collect(self, extra_seeds: Iterable[str] = ()) -> dict:
        for h in self.policy.seed_hosts():
            self.ingest_host(h, "policy")
        for line in extra_seeds:
            self.stats["candidates"] += 1
            (self.ingest_url if "://" in line else self.ingest_host)(line, "seed")
        roots = self.policy.wildcard_roots()
        for src in self.sources:
            try:
                n = 0
                for kind, value in src.fetch(roots, self.fetcher):
                    n += 1
                    self.stats["candidates"] += 1
                    (self.ingest_url if kind == "url" else self.ingest_host)(value, src.name)
                self.log(f"source {src.name}: {n} candidates")
            except SourceError as e:
                self.stats["source_errors"].append(f"{src.name}: {e}")
                self.log(f"source {src.name} failed: {e}")
        self.client._audit("discovery_summary", reason=json.dumps(
            {k: v for k, v in self.stats.items() if k != "dropped_samples"}))
        return self.stats

    # -- live probing ----------------------------------------------------------------

    def targets(self) -> list[tuple[str, str, int, str]]:
        out = []
        for row in self.store.assets("host"):
            host = row["value"]
            if not self.gate.check_host(host).allowed:
                continue                      # policy changed since it was stored
            for port in self.policy.probe_ports:
                scheme = "https" if port in HTTPS_PORTS else "http"
                paths = self.gate.probe_paths(host, scheme, port)
                if paths:                     # path-restricted programs get probed at their allowed prefix
                    out.append((host, scheme, port, paths[0]))
                else:
                    self.stats.setdefault("unprobeable", []).append(service_url(scheme, host, port))
        return out

    def _probe_one(self, host: str, scheme: str, port: int, path: str):
        url = service_url(scheme, host, port)[:-1] + path
        try:
            return "live", url, self.client.get(url)
        except ScopeViolation as e:
            return "denied", url, e.reason
        except TlsVerifyError as e:
            return "tls_error", url, str(e)
        except RequestError as e:
            return "dead", url, str(e)

    def probe(self) -> Iterator[dict]:
        jobs = self.targets()
        counts = {"live": 0, "dead": 0, "denied": 0, "tls_error": 0}
        self.log(f"probing {len(jobs)} host/port combinations")
        with ThreadPoolExecutor(max_workers=self.threads) as pool:
            for (host, scheme, port, _path), (state, url, payload) in zip(jobs, pool.map(lambda j: self._probe_one(*j), jobs)):
                counts[state] += 1
                if state in ("dead", "denied"):
                    self.store.mark_dead(url, self.run_id)
                    continue
                if state == "live":
                    probe = build_probe(payload, url)
                else:
                    probe = {"url": url, "final_url": url, "status": 0, "title": "", "server": "", "content_type": "",
                             "content_length": 0, "body_sha256": "", "ip": "", "headers": [], "body": "",
                             "redirects": [], "redirect_blocked": None, "tls_verified": False, "elapsed": 0,
                             "tls_error": payload}
                flags = self.store.record_probe(url, host, probe, probe_signature(probe), self.run_id)
                yield {"kind": "service", "url": url, "host": host, "scheme": scheme, "port": port,
                       "probe": probe, **flags}
        self.stats["probe"] = counts
        self.log(f"probe results: {counts}")

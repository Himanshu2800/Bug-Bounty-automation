"""Scope-gated headless-browser crawling (Playwright), opt-in.

Why a browser at all: the fingerprinter and checks only ever see what a plain HTTP client gets
back. Modern front ends render their real navigation, forms and API calls in JavaScript, so a
plain GET of "/" often shows nothing. A headless browser renders the page for real and lets us
see the links, forms and requests it actually makes.

The safety story has to hold up even though the browser's own networking stack is nothing our
ScopedClient touches - Playwright makes its requests directly, not through bug_bounty.transport. So
every single request the browser makes - navigation, an XHR, a fetch(), an image, a script,
a beacon, anything - is intercepted by a context-wide route handler *before* it leaves the
process:

  1. Anything that isn't GET/HEAD/OPTIONS is aborted, unconditionally. A page's own JavaScript
     cannot make this platform send a POST, even to an in-scope host. This is the same
     read-only invariant ScopedClient enforces, applied at a second, independent choke point.
  2. Anything GET/HEAD/OPTIONS is re-checked against the exact same ScopeGate used everywhere
     else, and aborted if it isn't in scope.

This is intentionally redundant with ScopeGate's other callers: the browser is a second, less
trusted execution environment (arbitrary third-party JavaScript runs in it), so it gets its own
enforcement rather than relying on the crawler's own link-following logic being bug-free.

Forms are discovered, never submitted. A GET form's resolved action+query URL is treated like
any other discovered link (queued and, if followed, reached only via a plain page.goto - a GET
navigation through the same gated route handler, nothing the form's own JS can intercept). A
form with any other method is recorded - action URL and field names only - and never navigated
to or otherwise requested.

One more deliberate restriction: this module never uses Playwright's APIRequestContext
(`page.request` / `context.request`). That client is a separate HTTP stack that does NOT pass
through `context.route()` - using it here would silently create an ungated request path. Any
request this module needs to inspect (e.g. fetching a JS source map) is issued with the page's
own `fetch()`, run inside the page via `page.evaluate`, so it is a real page-originated request
and goes through the route handler like everything else.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urljoin, urlsplit

from .client import ScopedClient
from .models import Finding
from .scope import Policy, ScopeGate
from .secrets_scan import scan_secrets
from .transport import RequestError
from .util import redact_secrets, snippet

READ_SAFE = {"GET", "HEAD", "OPTIONS"}
REQUEST_HEADERS = {
    "accept", "accept-language", "access-control-request-headers", "access-control-request-method",
    "cookie", "origin", "referer",
}
HOP_BY_HOP_HEADERS = {
    "connection", "content-length", "keep-alive", "proxy-authenticate", "proxy-authorization",
    "te", "trailer", "transfer-encoding", "upgrade",
}
SOURCE_MAP_RE = re.compile(r"//[#@]\s*sourceMappingURL=(\S+)\s*$", re.M)
_SAFE_NAME = re.compile(r"[^A-Za-z0-9_.-]+")

_FORMS_JS = """
() => Array.from(document.forms).map(f => ({
  action: f.getAttribute('action') || '',
  method: (f.getAttribute('method') || 'get').toLowerCase(),
  fields: Array.from(f.elements)
    .map(el => ({name: el.name,
                 value: (el.type === 'password' || el.type === 'file') ? '' : (el.value || '')}))
    .filter(x => x.name),
}))
"""
_LINKS_JS = "() => Array.from(document.querySelectorAll('a[href]')).map(a => a.getAttribute('href'))"
_FETCH_JS = """
async (u) => {
  try { const r = await fetch(u, {credentials: 'omit'}); return r.ok ? await r.text() : null; }
  catch (e) { return null; }
}
"""


def supported() -> bool:
    try:
        import playwright.sync_api  # noqa: F401
    except ImportError:
        return False
    return True


@dataclass
class CrawlPage:
    url: str
    title: str = ""
    status: int | None = None
    screenshot: str | None = None
    get_forms: list[dict] = field(default_factory=list)
    post_forms: list[dict] = field(default_factory=list)
    source_maps: list[dict] = field(default_factory=list)


def _query(fields: list[dict]) -> str:
    from urllib.parse import urlencode
    return urlencode([(f["name"], f.get("value") or "") for f in fields])


class Crawler:
    """One crawl of one host. Create a fresh instance per host (and per run)."""

    def __init__(self, policy: Policy, gate: ScopeGate, run_dir: Path, *, max_pages: int = 20, max_depth: int = 2,
                screenshots: bool = True, same_host_only: bool = True, audit=None, log=None,
                client: ScopedClient | None = None):
        self.policy, self.gate, self.run_dir = policy, gate, run_dir
        self.max_pages, self.max_depth = max(1, max_pages), max(0, max_depth)
        self.screenshots, self.same_host_only = screenshots, same_host_only
        self.audit = audit or (lambda ev: None)
        self.log = log or (lambda m: None)
        self.client = client or ScopedClient(policy, gate=gate, audit=self.audit)
        self.stats = {"pages": 0, "blocked_requests": 0, "blocked_websockets": 0,
                      "get_forms": 0, "post_forms": 0, "source_maps": 0}

    # -- the one and only gate between the browser and the network ------------------------

    def _route(self, route, request) -> None:
        method = request.method.upper()
        if method not in READ_SAFE:
            self.stats["blocked_requests"] += 1
            self.audit({"event": "crawl_blocked", "method": method, "url": request.url, "reason": "not a read-only method"})
            route.abort()
            return
        d = self.gate.check_url(request.url)
        if not d.allowed:
            self.stats["blocked_requests"] += 1
            self.audit({"event": "crawl_blocked", "method": method, "url": request.url, "reason": d.reason})
            route.abort()
            return
        # Keep browser HTTP traffic on the same path as every other request: scoped,
        # DNS-validated and IP-pinned by ScopedClient, with TLS verification and audit.
        try:
            browser_headers = request.all_headers()
            headers = {k: v for k, v in browser_headers.items() if k.lower() in REQUEST_HEADERS}
            response = self.client.request(method, request.url, headers=headers, follow_redirects=False)
        except RequestError as e:
            self.log(f"crawl: scoped request failed for {request.url}: {e}")
            route.abort()
            return
        except Exception as e:  # never fall back to Playwright's direct network stack
            self.log(f"crawl: request blocked for {request.url}: {e}")
            self.stats["blocked_requests"] += 1
            route.abort()
            return

        response_headers: dict[str, str] = {}
        for name, value in response.headers:
            key = name.lower()
            if key in HOP_BY_HOP_HEADERS:
                continue
            if key == "set-cookie":
                # Set-Cookie cannot be comma-joined; retain the first value in the
                # mapping accepted by Playwright's fulfill API.
                response_headers.setdefault(key, value)
            elif key in response_headers:
                response_headers[key] += ", " + value
            else:
                response_headers[key] = value
        route.fulfill(status=response.status, headers=response_headers, body=response.body)

    def _block_websocket(self, ws) -> None:
        # WebSocket frames can carry state-changing messages after an HTTP upgrade.
        self.stats["blocked_requests"] += 1
        self.stats["blocked_websockets"] += 1
        self.audit({"event": "crawl_blocked", "method": "WEBSOCKET", "reason": "websocket traffic is disabled"})
        ws.close(code=1008, reason="read-only crawler")

    # -- one page --------------------------------------------------------------------------

    def _screenshot(self, page, cp: CrawlPage) -> None:
        if not self.screenshots:
            return
        shots = self.run_dir / "screenshots"
        shots.mkdir(parents=True, exist_ok=True)
        name = _SAFE_NAME.sub("_", cp.url)[:120] + ".png"
        path = shots / name
        try:
            page.screenshot(path=str(path), timeout=5000)
            cp.screenshot = str(Path("screenshots") / name)
        except Exception as e:                                     # pragma: no cover - best effort only
            self.log(f"crawl: screenshot failed for {cp.url}: {e}")

    def _forms(self, page, cp: CrawlPage) -> list[str]:
        follow: list[str] = []
        try:
            forms = page.evaluate(_FORMS_JS)
        except Exception:
            return follow
        for f in forms:
            action = urljoin(page.url, f.get("action") or page.url)
            fields = f.get("fields") or []
            if not self.gate.check_url(action).allowed:
                continue
            if (f.get("method") or "get") == "get":
                sep = "&" if urlsplit(action).query else "?"
                target = action + (sep + _query(fields) if fields else "")
                cp.get_forms.append({"action": action, "fields": [x["name"] for x in fields], "target": target})
                follow.append(target)
            else:
                cp.post_forms.append({"action": action, "method": f.get("method", "post").upper(),
                                      "fields": [x["name"] for x in fields]})
        self.stats["get_forms"] += len(cp.get_forms)
        self.stats["post_forms"] += len(cp.post_forms)
        return follow

    def _links(self, page) -> list[str]:
        try:
            hrefs = page.evaluate(_LINKS_JS)
        except Exception:
            return []
        out = []
        for h in hrefs or ():
            if not h or h.startswith(("javascript:", "mailto:", "tel:", "#")):
                continue
            try:
                u = urljoin(page.url, h)
            except ValueError:
                continue
            if urlsplit(u).scheme in ("http", "https"):
                out.append(u)
        return out

    def _source_maps(self, page, cp: CrawlPage) -> None:
        for resp in getattr(page, "_bug_bounty_js_responses", []):
            try:
                body = resp.text()
            except Exception:
                continue
            m = SOURCE_MAP_RE.search(body)
            if not m or m.group(1).startswith("data:"):
                continue
            map_url = urljoin(resp.url, m.group(1))
            if not self.gate.check_url(map_url).allowed:
                continue
            try:
                raw = page.evaluate(_FETCH_JS, map_url)
            except Exception:
                raw = None
            if not raw:
                continue
            entry = {"js": resp.url, "map": map_url}
            try:
                import json as _json
                doc = _json.loads(raw)
                sources = doc.get("sources") or []
                entry["sources"] = sources[:50]
                blob = "\n".join(doc.get("sourcesContent") or []) if isinstance(doc.get("sourcesContent"), list) else ""
                if blob:
                    found = scan_secrets(blob, f"sourcemap:{map_url}", limit=10)
                    if found:
                        entry["secrets"] = [{"type": f["type"], "masked": f["masked"], "low_signal": f["low_signal"]}
                                            for f in found]
            except ValueError:
                pass
            cp.source_maps.append(entry)
            self.stats["source_maps"] += 1

    # -- the crawl ---------------------------------------------------------------------------

    def crawl(self, start_url: str) -> list[CrawlPage]:
        if not self.gate.check_url(start_url).allowed:
            return []
        from playwright.sync_api import Error as PwError
        from playwright.sync_api import sync_playwright

        start_host = urlsplit(start_url).hostname
        seen: set[str] = set()
        queue: list[tuple[str, int]] = [(start_url, 0)]
        pages: list[CrawlPage] = []

        with sync_playwright() as pw:
            browser = pw.chromium.launch()
            try:
                ctx = browser.new_context(user_agent=self.policy.user_agent, service_workers="block")
                if not hasattr(ctx, "route_web_socket"):
                    raise RuntimeError("crawl requires Playwright 1.48 or newer")
                ctx.route_web_socket("**/*", self._block_websocket)
                ctx.route("**/*", self._route)
                ctx.set_default_timeout(self.policy.timeout * 1000)
                page = ctx.new_page()
                js_responses: list = []
                page.on("response", lambda r: js_responses.append(r) if "javascript" in (r.headers.get("content-type") or "") else None)
                while queue and len(pages) < self.max_pages:
                    url, depth = queue.pop(0)
                    key = url.split("#", 1)[0]
                    if key in seen or not self.gate.check_url(url).allowed:
                        continue
                    seen.add(key)
                    js_responses.clear()
                    try:
                        resp = page.goto(url, wait_until="load")
                    except PwError as e:
                        self.log(f"crawl: {url} failed: {e}")
                        continue
                    cp = CrawlPage(url=page.url, title=_safe_title(page), status=resp.status if resp else None)
                    self._screenshot(page, cp)
                    page._bug_bounty_js_responses = list(js_responses)
                    self._source_maps(page, cp)
                    follow = self._forms(page, cp)
                    if depth < self.max_depth:
                        for link in self._links(page) + follow:
                            lh = urlsplit(link).hostname
                            if self.same_host_only and lh != start_host:
                                continue
                            lk = link.split("#", 1)[0]
                            if lk not in seen and self.gate.check_url(link).allowed:
                                queue.append((link, depth + 1))
                    pages.append(cp)
                    self.stats["pages"] += 1
            finally:
                browser.close()
        return pages


def pages_to_findings(host: str, asset: str, pages: list[CrawlPage]) -> list[Finding]:
    """Informational leads only: a form or source map existing is not a vulnerability. Nothing
    here was submitted or fetched beyond the single, read-only request needed to see it."""
    findings: list[Finding] = []
    seen_forms: set[str] = set()
    seen_maps: set[str] = set()
    for cp in pages:
        for f in cp.post_forms:
            if f["action"] in seen_forms:
                continue
            seen_forms.add(f["action"])
            fields = ", ".join(f["fields"]) or "(no named fields)"
            findings.append(Finding(
                category="crawl.form-post", title="POST form discovered", severity="info", confidence="high",
                host=host, asset=asset, low_signal=True,
                detail=f"A {f['method']} form on {cp.url} submits to {f['action']}. Fields: {fields}. "
                       "Never auto-submitted; review by hand for state-changing actions worth testing manually.",
                key_detail=f["action"], reproduction=[f"open {cp.url} and inspect the form submitting to {f['action']}"],
                extra={"page": cp.url, "fields": f["fields"]}))
        for sm in cp.source_maps:
            if sm["map"] in seen_maps:
                continue
            seen_maps.add(sm["map"])
            secrets = sm.get("secrets") or []
            sev = "medium" if secrets else "low"
            detail = f"{sm['js']} references a source map at {sm['map']}, exposing {len(sm.get('sources', []))} original source path(s)."
            if secrets:
                detail += f" The recovered source also matched {len(secrets)} possible secret(s) (masked, unverified)."
            findings.append(Finding(
                category="crawl.source-map", title="Exposed JavaScript source map", severity=sev,
                confidence="medium" if secrets else "low", host=host, asset=asset, low_signal=not secrets,
                detail=detail, key_detail=sm["map"], reproduction=[f"curl -s {sm['map']}"],
                extra={"sources": sm.get("sources", []), "secrets": secrets}))
    return findings


def _safe_title(page) -> str:
    try:
        return snippet(redact_secrets(page.title() or ""), 200)
    except Exception:
        return ""

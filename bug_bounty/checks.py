"""Part 4 - validation & safe checks.

Every check is read-only (GET/HEAD/OPTIONS, or a TLS handshake), rate limited and scope gated
by ScopedClient. Checks log raw request/response pairs as evidence and emit *leads* for a human
to verify - nothing is exploited.
"""
from __future__ import annotations

import re
import secrets
import ssl
import time
from typing import Callable
from urllib.parse import parse_qsl, urlencode, urljoin, urlsplit, urlunsplit

from .client import Response, ScopedClient
from .cve_correlate import correlate as correlate_cve
from .models import Finding
from .scope import Policy, ScopeViolation
from .store import Store
from .transport import RequestError, TlsVerifyError
from .util import extract_title, curl_command, redact_env, redact_json_values, redact_secrets, service_url, snippet

CORS_PROBE_ORIGIN = "https://bug-bounty-cors-probe.invalid"
SESSION_NAME = re.compile(r"(sess|sid|auth|token|jwt|login|remember)", re.I)
CSRF_NAME = re.compile(r"(csrf|xsrf)", re.I)


class CheckContext:
    def __init__(self, client: ScopedClient, store: Store, run_id: int, policy: Policy, rec: dict):
        self.client, self.store, self.run_id, self.policy, self.rec = client, store, run_id, policy, rec
        self.url: str = rec["url"]
        self.host: str = rec["host"]
        self.scheme: str = rec["scheme"]
        self.port: int = rec["port"]
        self.probe: dict = rec["probe"]
        self.fingerprint: dict = rec.get("fingerprint") or {}
        self._baseline: tuple[Response | None, int | None] | None = None

    # -- helpers ---------------------------------------------------------------------

    def repro_headers(self, extra: dict | None = None) -> dict:
        h = {k: v for k, v in self.policy.headers.items() if k.lower() not in self.policy.secret_header_names}
        h.update(extra or {})
        for name in self.policy.auth_headers(self.host, self.scheme):    # show where a credential goes, never its value
            h[name] = "<your-credential>"
        return h

    def record(self, check: str, resp: Response, method: str = "GET", body_text: str | None = None) -> int:
        if body_text is None:
            body_text = "<binary>" if b"\x00" in resp.body[:512] else redact_secrets(snippet(resp.text, 1200))
        return self.store.add_evidence(self.run_id, check, resp.url, method, resp.request_text, resp.status,
                                       redact_secrets(resp.header_block()), body_text)

    def fetch(self, check: str, target: str, *, method: str = "GET", headers: dict | None = None,
              follow: bool | None = None, body_redactor: Callable[[str], str] | None = None, record: bool = True):
        url = urljoin(self.url, target)
        try:
            resp = self.client.request(method, url, headers=headers, follow_redirects=follow)
        except (ScopeViolation, RequestError):
            return None, None
        if not record:
            return resp, None
        text = snippet(resp.text, 1200)
        text = body_redactor(text) if body_redactor else text
        return resp, self.record(check, resp, method, redact_secrets(text))

    @property
    def baseline(self) -> tuple[Response | None, int | None]:
        if self._baseline is None:
            self._baseline = self.fetch("baseline", self.url)
        return self._baseline

    def finding(self, category: str, title: str, severity: str, confidence: str, detail: str, key_detail: str,
                evidence: list[int | None], repro: list[str], low_signal: bool = False, extra: dict | None = None) -> Finding:
        return Finding(category=category, title=title, severity=severity, confidence=confidence, host=self.host,
                       asset=self.url, detail=detail, key_detail=key_detail,
                       evidence_ids=[e for e in evidence if e], reproduction=repro, low_signal=low_signal,
                       extra=extra or {})


# --- 1. security headers & banners -----------------------------------------------------

def check_headers(ctx: CheckContext) -> list[Finding]:
    resp, ev = ctx.baseline
    if resp is None or resp.status >= 500:
        return []
    out: list[Finding] = []
    https = resp.url.startswith("https://")
    html = resp.content_type in ("text/html", "application/xhtml+xml")
    csp = resp.header("content-security-policy") or ""
    missing: list[str] = []
    sts = resp.header("strict-transport-security")
    if https and not sts:
        missing.append("strict-transport-security")
    if (resp.header("x-content-type-options") or "").lower() != "nosniff":
        missing.append("x-content-type-options")
    if html:
        if not resp.header("x-frame-options") and "frame-ancestors" not in csp.lower():
            missing.append("clickjacking-protection")
        if not csp:
            missing.append("content-security-policy")
        if not resp.header("referrer-policy"):
            missing.append("referrer-policy")
    repro = [curl_command("GET", resp.url, ctx.repro_headers())]
    if missing:
        out.append(ctx.finding(
            "headers.missing", "Missing security headers: " + ", ".join(sorted(missing)), "info", "high",
            f"The response for {resp.url} lacks: {', '.join(sorted(missing))}. Most programs treat this as informational; "
            "report only if you can show concrete impact (e.g. working clickjacking on a sensitive action).",
            ",".join(sorted(missing)), [ev], repro, low_signal=True))
    if sts:
        m = re.search(r"max-age=(\d+)", sts, re.I)
        if m and int(m.group(1)) < 15552000:
            out.append(ctx.finding("headers.weak-hsts", f"HSTS max-age is short ({m.group(1)}s)", "info", "high",
                                   f"Strict-Transport-Security: {sts}", f"max-age<{15552000}", [ev], repro, low_signal=True))
    if csp and html:
        weak = [t for t in ("'unsafe-inline'", "'unsafe-eval'") if t in csp] + (["wildcard source"] if re.search(r"(?:script|default)-src[^;]*\s\*(?:\s|;|$)", csp) else [])
        if weak:
            out.append(ctx.finding("headers.weak-csp", "Content-Security-Policy allows " + ", ".join(weak), "info", "medium",
                                   f"CSP: {snippet(csp, 300)}", ",".join(weak), [ev], repro, low_signal=True))
    disclosed = []
    for h in ("server", "x-powered-by", "x-aspnet-version", "x-aspnetmvc-version"):
        v = resp.header(h)
        if v and re.search(r"\d+\.\d+", v):
            disclosed.append(f"{h}: {v}")
    if disclosed:
        out.append(ctx.finding("headers.version-disclosure", "Software version disclosed in headers", "info", "high",
                               "; ".join(disclosed), "|".join(sorted(disclosed)), [ev], repro, low_signal=True))
    return out


# --- 2. cookie flags -------------------------------------------------------------------

def parse_set_cookie(value: str) -> tuple[str, dict]:
    parts = [p.strip() for p in value.split(";")]
    name = parts[0].split("=", 1)[0].strip()
    attrs = {}
    for p in parts[1:]:
        k, _, v = p.partition("=")
        attrs[k.strip().lower()] = v.strip() or True
    return name, attrs


def check_cookies(ctx: CheckContext) -> list[Finding]:
    resp, ev = ctx.baseline
    if resp is None:
        return []
    https = resp.url.startswith("https://")
    out = []
    for raw in resp.headers_all("set-cookie"):
        name, attrs = parse_set_cookie(raw)
        issues = []
        if https and "secure" not in attrs:
            issues.append("missing Secure")
        if "httponly" not in attrs and not CSRF_NAME.search(name):
            issues.append("missing HttpOnly")
        samesite = str(attrs.get("samesite", "")).lower()
        if not samesite:
            issues.append("missing SameSite")
        elif samesite == "none" and "secure" not in attrs:
            issues.append("SameSite=None without Secure")
        if not issues:
            continue
        sessionish = bool(SESSION_NAME.search(name))
        important = sessionish and any(i in issues for i in ("missing Secure", "missing HttpOnly"))
        out.append(ctx.finding(
            "cookies.flags", f"Cookie '{name}': {', '.join(issues)}", "low" if important else "info", "high",
            f"Set-Cookie for '{name}' on {resp.url}: {', '.join(issues)}."
            + (" Name suggests a session/auth cookie; verify that it really carries authentication state." if sessionish else ""),
            f"{name}|{','.join(sorted(issues))}", [ev], [curl_command("GET", resp.url, ctx.repro_headers())],
            low_signal=not important))
    return out


# --- 3. CORS ----------------------------------------------------------------------------

def _cors_urls(ctx: CheckContext) -> list[str]:
    urls = [ctx.url]
    for ep in ctx.fingerprint.get("endpoints", []):
        u = ep["url"] if isinstance(ep, dict) else ep
        if re.search(r"/(?:api|graphql|rest|v[0-9]+)(?:/|$)", urlsplit(u).path) and "{" not in u and u not in urls:
            urls.append(u)
        if len(urls) >= 3:
            break
    return urls


def check_cors(ctx: CheckContext) -> list[Finding]:
    out = []
    host_for_variant = ctx.host
    variants = [("arbitrary", CORS_PROBE_ORIGIN), ("suffix", f"https://{host_for_variant}.bug-bounty-cors-probe.invalid"),
                ("null", "null")]
    for url in _cors_urls(ctx):
        path = urlsplit(url).path or "/"
        for variant, origin in variants:
            resp, ev = ctx.fetch("cors", url, headers={"Origin": origin})
            if resp is None or resp.status >= 500:
                break
            acao = resp.header("access-control-allow-origin")
            creds = (resp.header("access-control-allow-credentials") or "").strip().lower() == "true"
            if acao != origin:
                continue
            kind = {"arbitrary": "reflects arbitrary origins", "suffix": "accepts attacker-controlled suffix of its own hostname",
                    "null": "trusts the 'null' origin"}[variant]
            cat = {"arbitrary": "cors.reflected-origin", "suffix": "cors.origin-validation-bypass", "null": "cors.null-origin"}[variant]
            sev = "medium" if creds else "low"
            out.append(ctx.finding(
                cat + ("-credentials" if creds else ""), f"CORS: {path} {kind}" + (" with credentials" if creds else ""),
                sev, "medium" if creds else "low",
                f"Request with 'Origin: {origin}' returned Access-Control-Allow-Origin: {acao}"
                f"{' and Access-Control-Allow-Credentials: true' if creds else ''}. Only exploitable if this endpoint returns "
                "sensitive, user-specific data when called with a victim's session; unauthenticated public data is not a finding.",
                f"{path}|{variant}|{int(creds)}", [ev],
                [curl_command("GET", url, ctx.repro_headers({"Origin": origin}))], low_signal=not creds))
            break                                   # first reflecting variant is enough for this endpoint
    return out


# --- 4. exposed metadata ---------------------------------------------------------------------

ENV_RE = re.compile(r"^\s*(?:export\s+)?[A-Z][A-Z0-9_]{2,}\s*=\s*\S+", re.M)


def _json(text: str):
    import json
    try:
        return json.loads(text)
    except ValueError:
        return None


EXPOSURES = [
    # path, category, title, severity, confidence, validator(text, resp) -> bool, redactor
    ("/.git/HEAD", "exposure.git", "Exposed .git directory", "high", "high",
     lambda t, r: t.startswith("ref: refs/") or re.fullmatch(r"[0-9a-f]{40}\s*", t) is not None, None),
    ("/.git/config", "exposure.git", "Exposed .git directory", "high", "high",
     lambda t, r: "[core]" in t and "repositoryformatversion" in t, redact_env),
    ("/.env", "exposure.env", "Exposed environment file (.env)", "high", "high",
     lambda t, r: len(ENV_RE.findall(t)) >= 2 and "<html" not in t.lower(), redact_env),
    ("/.svn/entries", "exposure.svn", "Exposed .svn directory", "medium", "medium",
     lambda t, r: bool(re.match(r"^\d+\s*\n", t)) or "svn:" in t, None),
    ("/.DS_Store", "exposure.ds-store", "Exposed .DS_Store file", "low", "high",
     lambda t, r: "Bud1" in t[:16] or r.body[:8] == b"\x00\x00\x00\x01Bud1", None),
    ("/.htpasswd", "exposure.htpasswd", "Exposed .htpasswd", "high", "medium",
     lambda t, r: bool(re.search(r"^[\w.@-]+:(?:\$apr1\$|\$2[aby]\$|\{SHA\}|[A-Za-z0-9./]{13})", t, re.M)), redact_env),
    ("/server-status", "exposure.server-status", "Apache server-status exposed", "low", "high",
     lambda t, r: "Apache Server Status" in t, None),
    ("/server-info", "exposure.server-info", "Apache server-info exposed", "medium", "high",
     lambda t, r: "Apache Server Information" in t, None),
    ("/phpinfo.php", "exposure.phpinfo", "phpinfo() page exposed", "low", "high",
     lambda t, r: "PHP Version" in t and "phpinfo()" in t or "<title>phpinfo()" in t, None),
    ("/actuator/env", "exposure.actuator-env", "Spring Boot Actuator /env exposed", "high", "high",
     lambda t, r: isinstance(_json(t), dict) and "propertySources" in _json(t), redact_json_values),
    ("/actuator", "exposure.actuator", "Spring Boot Actuator endpoints exposed", "low", "medium",
     lambda t, r: isinstance(_json(t), dict) and "_links" in _json(t) and any("actuator" in str(v) for v in _json(t)["_links"].values()), None),
    ("/console", "exposure.werkzeug-console", "Werkzeug debug console reachable", "high", "medium",
     lambda t, r: "Werkzeug" in t and "console" in t.lower() and "debugger" in t.lower(), None),
    ("/elmah.axd", "exposure.elmah", "ELMAH error log exposed", "medium", "high",
     lambda t, r: "Error Log for" in t, None),
    ("/trace.axd", "exposure.trace-axd", "ASP.NET trace.axd exposed", "medium", "high",
     lambda t, r: "Application Trace" in t, None),
    ("/crossdomain.xml", "exposure.crossdomain-wildcard", "Flash crossdomain.xml allows any domain", "low", "high",
     lambda t, r: bool(re.search(r"allow-access-from[^>]+domain=[\"']\*[\"']", t)), None),
    ("/wp-config.php.bak", "exposure.wp-config-backup", "WordPress config backup exposed", "high", "high",
     lambda t, r: "DB_PASSWORD" in t or "DB_NAME" in t, redact_secrets),
    ("/wp-config.php~", "exposure.wp-config-backup", "WordPress config backup exposed", "high", "high",
     lambda t, r: "DB_PASSWORD" in t or "DB_NAME" in t, redact_secrets),
]


def check_exposure(ctx: CheckContext) -> list[Finding]:
    out: list[Finding] = []
    resp0, ev0 = ctx.baseline
    if resp0 is not None and resp0.status == 200 and resp0.content_type == "text/html":
        if re.search(r"<title>\s*Index of /", resp0.text, re.I):
            out.append(ctx.finding("exposure.directory-listing", "Directory listing enabled at /", "low", "high",
                                   "The root path serves an auto-generated directory index.", "/", [ev0],
                                   [curl_command("GET", resp0.url, ctx.repro_headers())], low_signal=True))
    seen_categories: set[str] = set()
    for path, category, title, sev, conf, validator, redactor in EXPOSURES:
        if category in seen_categories:
            continue
        resp, ev = ctx.fetch("exposure", path, follow=False, body_redactor=redactor)
        if resp is None or resp.status != 200 or not resp.body:
            continue
        if not validator(resp.text, resp):
            continue
        seen_categories.add(category)
        out.append(ctx.finding(
            category, title, sev, conf,
            f"GET {path} returned 200 with content matching the expected signature. Secret values are redacted in the "
            "stored evidence. Confirm manually what is exposed and whether it is sensitive before reporting.",
            path, [ev], [curl_command("GET", resp.url, ctx.repro_headers())],
            low_signal=sev == "low"))
    return out


# --- 5. TLS -----------------------------------------------------------------------------

def check_tls(ctx: CheckContext) -> list[Finding]:
    if ctx.scheme != "https":
        return []
    out = []
    host, port = ctx.host, ctx.port

    def evidence(text: str) -> int:
        return ctx.store.add_evidence(ctx.run_id, "tls", f"{host}:{port}", "TLS",
                                      f"TLS ClientHello to {host}:{port} (SNI={host})", None, text, "")

    repro = [f"openssl s_client -connect {host}:{port} -servername {host} </dev/null"]
    try:
        info = ctx.client.tls_probe(host, port)
    except (ScopeViolation, RequestError):
        return []
    if not info.ok:
        if info.verify_message:
            msg = info.verify_message.lower()
            kind = "expired" if "expired" in msg else "self-signed" if "self" in msg else \
                "hostname-mismatch" if "hostname" in msg or "match" in msg else "untrusted"
            out.append(ctx.finding(
                f"tls.cert-{kind}", f"TLS certificate problem on {host}:{port}: {info.verify_message}",
                "low", "high", f"Certificate verification failed: {info.error}", f"{port}|{kind}",
                [evidence(f"verification failed: {info.verify_message}")], repro, low_signal=kind in ("self-signed", "untrusted")))
        return out
    ev = evidence(f"negotiated {info.version}, cipher {info.cipher}, issuer {info.issuer}, "
                  f"not_after {time.strftime('%Y-%m-%d', time.gmtime(info.not_after_ts)) if info.not_after_ts else 'n/a'}")
    if info.not_after_ts:
        days = (info.not_after_ts - time.time()) / 86400
        if days < 14:
            out.append(ctx.finding("tls.cert-expiring", f"TLS certificate on {host}:{port} expires in {max(int(days), 0)} days",
                                   "low", "high", "Certificate validity ends very soon.", f"{port}", [ev], repro, low_signal=True))
    if info.version in ("TLSv1", "TLSv1.1"):
        out.append(ctx.finding("tls.legacy-negotiated", f"{host}:{port} negotiated {info.version}", "medium", "high",
                               "A default client negotiated a deprecated protocol.", f"{port}|{info.version}", [ev], repro))
    else:
        try:
            legacy = ctx.client.tls_probe(host, port, verify=False, min_version=ssl.TLSVersion.TLSv1,
                                          max_version=ssl.TLSVersion.TLSv1_1, legacy=True)
        except (ScopeViolation, RequestError):
            legacy = None
        if legacy is not None and legacy.ok and legacy.version in ("TLSv1", "TLSv1.1"):
            out.append(ctx.finding(
                "tls.legacy-protocol-supported", f"{host}:{port} accepts {legacy.version}", "low", "medium",
                "The server completed a handshake restricted to TLS 1.0/1.1. Verify with an independent scanner before reporting.",
                f"{port}|legacy", [ev, evidence(f"legacy-only handshake succeeded: {legacy.version}")], repro, low_signal=True))
    return out


# --- 6. HTTP -> HTTPS ------------------------------------------------------------------------

def check_https_redirect(ctx: CheckContext) -> list[Finding]:
    if ctx.scheme != "https" or ctx.port != 443:
        return []
    sibling = ctx.store.get_asset("service", service_url("http", ctx.host, 80))
    if not sibling or not sibling["live"] or not sibling["probe"]:
        return []
    p = sibling["probe"]
    if p["status"] == 200 and p["final_url"].startswith("http://") and p.get("content_type", "").startswith("text/html"):
        return [ctx.finding("transport.no-https-redirect", "HTTP version serves content without redirecting to HTTPS",
                            "info", "high", f"http://{ctx.host}/ responded 200 and did not redirect to HTTPS.",
                            "http-200", [], [curl_command("GET", f"http://{ctx.host}/", ctx.repro_headers())], low_signal=True)]
    return []


# --- 7. secrets found in client-side code (scanned during fingerprinting) -----------------------

def check_secrets(ctx: CheckContext) -> list[Finding]:
    out = []
    for sec in ctx.fingerprint.get("secrets", []):
        ev = ctx.store.add_evidence(ctx.run_id, "secrets", sec["source"], "GET", "(client-side file scanned for secrets)",
                                    200, f"match: {sec['label']} {sec['masked']}", sec["context"])
        path = urlsplit(sec["source"]).path or "/"
        out.append(ctx.finding(
            f"secrets.{sec['type']}", f"Possible {sec['label']} in client-side code: {path}", sec["severity"],
            sec["confidence"],
            f"{sec['label']} ({sec['masked']}) found in {sec['source']}. The full value is not stored. Do not test or use it "
            "against the provider; confirm it is not an intentionally public identifier and report the exposure.",
            f"{sec['type']}|{path}|{sec['masked']}", [ev],
            [f"curl -sS {sec['source']} | grep -n -F '{sec['prefix']}'"], low_signal=sec["low_signal"],
            extra={"masked": sec["masked"]}))
    return out


# --- 8. opt-in content discovery (GET only, soft-404 aware) --------------------------------------

COMMON_PATHS = [
    "/admin", "/administrator", "/admin/login", "/login", "/signin", "/dashboard", "/console", "/manage", "/management",
    "/panel", "/cpanel", "/user", "/users", "/account", "/profile", "/register", "/signup", "/forgot-password",
    "/oauth/authorize", "/auth", "/sso", "/saml", "/api", "/api/v1", "/api/v2", "/api/v3", "/v1", "/v2", "/rest",
    "/graphql", "/graphiql", "/swagger", "/swagger-ui", "/swagger-ui.html", "/api-docs", "/docs", "/redoc", "/health",
    "/healthz", "/status", "/metrics", "/actuator/health", "/actuator/metrics", "/debug", "/test", "/testing", "/staging",
    "/dev", "/beta", "/demo", "/old", "/new", "/backup", "/backups", "/bak", "/tmp", "/temp", "/uploads", "/upload",
    "/files", "/file", "/download", "/downloads", "/static", "/assets", "/media", "/images", "/public", "/private",
    "/internal", "/config", "/config.json", "/configuration", "/settings", "/setup", "/install", "/installer",
    "/phpmyadmin", "/pma", "/adminer.php", "/mysql", "/db", "/database", "/sql", "/dump.sql", "/wp-admin", "/wp-login.php",
    "/wp-json", "/xmlrpc.php", "/wp-content/uploads", "/.well-known/security.txt", "/robots.txt", "/sitemap.xml",
    "/.htaccess", "/web.config", "/cgi-bin/", "/includes", "/inc", "/lib", "/vendor", "/node_modules", "/src", "/app",
    "/logs", "/log", "/error.log", "/access.log", "/server", "/tools", "/jenkins", "/grafana", "/kibana", "/solr",
    "/jmx-console", "/manager/html", "/portal", "/webmail", "/mail", "/cms", "/blog", "/shop", "/store", "/cart",
]
UNSAFE_PATH = re.compile(r"logout|log-out|signout|sign-out|delete|remove|destroy|reset|unsubscribe|revoke|purge|"
                         r"shutdown|restart|clear|drop|disable|deactivate|cancel", re.I)
SENSITIVE_PATH = re.compile(r"admin|backup|bak|dump|\.sql|debug|config|console|phpmyadmin|adminer|actuator|swagger|"
                            r"internal|private|manage|upload|log|setup|install|jenkins|manager", re.I)
HIT_STATUSES = (200, 204, 401, 403)


def _same_page(a, b) -> bool:
    if a.status != b.status:
        return False
    if 300 <= a.status < 400:
        return (a.header("location") or "") == (b.header("location") or "")
    if a.body == b.body:
        return True
    la, lb = len(a.body), len(b.body)
    return abs(la - lb) <= max(64, int(0.05 * max(la, lb))) and extract_title(a.text) == extract_title(b.text)


def check_content(ctx: CheckContext) -> list[Finding]:
    words = [w for w in (ctx.policy.content_paths or COMMON_PATHS) if not UNSAFE_PATH.search(w)]
    words = words[: ctx.policy.content_max_requests]
    token = secrets.token_hex(6)
    baselines = []
    for probe_path in (f"/bug-bounty-{token}", f"/bug-bounty-{token}/"):
        resp, _ = ctx.fetch("content", probe_path, follow=False, record=False)
        if resp is not None:
            baselines.append(resp)
    if not baselines:
        return []
    out: list[Finding] = []
    misses = 0
    for w in words:
        resp, _ = ctx.fetch("content", w, follow=False, record=False)
        if resp is None:
            misses += 1
            if misses >= 10:                       # host stopped answering; do not keep hammering it
                break
            continue
        if any(_same_page(resp, b) for b in baselines):
            continue
        loc = resp.header("location") or ""
        dir_redirect = (300 <= resp.status < 400 and urlsplit(urljoin(resp.url, loc)).path == w.rstrip("/") + "/"
                        and urlsplit(urljoin(resp.url, loc)).netloc == urlsplit(resp.url).netloc)
        if resp.status not in HIT_STATUSES and not dir_redirect:
            continue
        ev = ctx.record("content", resp)
        sensitive = bool(SENSITIVE_PATH.search(w))
        kind = {401: "requires authentication", 403: "exists but is forbidden"}.get(resp.status, "is reachable")
        if dir_redirect:
            kind = "exists (directory redirect)"
        out.append(ctx.finding(
            "content.discovered", f"Discovered path {w} ({resp.status}) {kind}", "low" if sensitive and resp.status == 200 else "info",
            "medium", f"GET {w} returned {resp.status}, which differs from the site's response to random paths. "
            "Review manually: this only shows the path exists.", f"{w}|{resp.status}", [ev],
            [curl_command("GET", resp.url, ctx.repro_headers())], low_signal=not (sensitive and resp.status == 200)))
        if len(out) >= 20:
            break
    return out


# --- 8. open redirect (GET-only, probe-origin technique) ----------------------------------

REDIRECT_PROBE = "https://bug-bounty-redirect-probe.invalid/ok"
REDIRECT_PARAM = re.compile(r"^(?:url|u|uri|redirect|redirect_uri|redirect_url|redirecturl|return|returnurl|"
                            r"return_url|returnto|return_to|next|dest|destination|continue|target|out|redir|"
                            r"forward|to|callback|rurl|goto|link|ref)$", re.I)


def check_open_redirect(ctx: CheckContext) -> list[Finding]:
    out: list[Finding] = []
    seen: set[tuple[str, str]] = set()
    for u in ctx.store.urls_for_host(ctx.host):
        p = urlsplit(u)
        if not p.query or not ctx.client.gate.check_url(u).allowed:
            continue
        qs = parse_qsl(p.query, keep_blank_values=True)
        params = [k for k, v in qs if REDIRECT_PARAM.match(k)]
        for param in params:
            key = (p.path, param)
            if key in seen or len(seen) >= 15:
                continue
            seen.add(key)
            newq = urlencode([(k, REDIRECT_PROBE if k == param else v) for k, v in qs])
            probe_url = urlunsplit((p.scheme, p.netloc, p.path, newq, ""))
            resp, ev = ctx.fetch("openredirect", probe_url, follow=False)
            if resp is None or not (300 <= resp.status < 400):
                continue
            loc = resp.header("location") or ""
            if "bug-bounty-redirect-probe.invalid" not in loc:
                continue
            out.append(ctx.finding(
                "redirect.open", f"Open redirect via {param!r} parameter on {p.path}", "low", "medium",
                f"Setting {param!r} to an attacker-controlled absolute URL on {p.path} produced a {resp.status} redirect "
                f"to it unchanged (Location: {snippet(loc, 200)}). Useful mainly as a phishing/SSRF-chaining primitive; "
                "many programs treat a bare open redirect as low severity on its own.",
                f"{p.path}|{param}", [ev], [curl_command("GET", probe_url, ctx.repro_headers())], low_signal=True))
    return out


# --- 9. CSRF token presence (passive form inspection, no submission) ----------------------

FORM_RE = re.compile(r"<form\b[^>]*>(.*?)</form>", re.I | re.S)
FORM_METHOD_RE = re.compile(r'\bmethod\s*=\s*["\']?(\w+)', re.I)
FORM_ACTION_RE = re.compile(r'\baction\s*=\s*["\']([^"\']*)', re.I)
INPUT_NAME_RE = re.compile(r'<input\b[^>]*\bname\s*=\s*["\']([^"\']+)["\']', re.I)
META_CSRF_RE = re.compile(r'<meta\b[^>]*\bname\s*=\s*["\'](?:csrf-token|csrf_token|_token|xsrf-token)["\']', re.I)


def check_csrf(ctx: CheckContext) -> list[Finding]:
    resp, ev = ctx.baseline
    if resp is None or resp.content_type not in ("text/html", "application/xhtml+xml"):
        return []
    body = resp.text
    has_meta = bool(META_CSRF_RE.search(body))
    out: list[Finding] = []
    seen: set[str] = set()
    for m in FORM_RE.finditer(body):
        whole, inner = m.group(0), m.group(1)
        mm = FORM_METHOD_RE.search(whole)
        if (mm.group(1).lower() if mm else "get") != "post":
            continue
        names = INPUT_NAME_RE.findall(inner)
        if has_meta or any(CSRF_NAME.search(n) for n in names):
            continue
        am = FORM_ACTION_RE.search(whole)
        action = urljoin(resp.url, am.group(1)) if am and am.group(1) else resp.url
        if action in seen:
            continue
        seen.add(action)
        out.append(ctx.finding(
            "csrf.no-token-field", "POST form has no visible CSRF-token field", "info", "low",
            f"The POST form on {resp.url} submitting to {action} has no hidden field matching a CSRF-token naming "
            "pattern and the page has no csrf meta tag. Many frameworks protect via SameSite cookies, a double-submit "
            "cookie, or an Origin/Referer check instead - this alone is not proof the endpoint is vulnerable.",
            action, [ev], [f"view-source on {resp.url} and inspect the form submitting to {action}"], low_signal=True))
    return out


# --- 10. cloud storage bucket references (GET-only, never leaves scope) -------------------

CLOUD_BUCKET_RE = re.compile(
    r"https?://(?:"
    r"(?P<s3_vhost>[a-z0-9][a-z0-9.\-]{1,61}[a-z0-9])\.s3(?:[.\-][a-z0-9\-]+)?\.amazonaws\.com"
    r"|s3(?:[.\-][a-z0-9\-]+)?\.amazonaws\.com/(?P<s3_path>[a-z0-9][a-z0-9.\-]{1,61}[a-z0-9])"
    r"|(?P<gcs>[a-z0-9][a-z0-9_.\-]{1,61}[a-z0-9])\.storage\.googleapis\.com"
    r"|storage\.googleapis\.com/(?P<gcs_path>[a-z0-9][a-z0-9_.\-]{1,61}[a-z0-9])"
    r"|(?P<azure_acct>[a-z0-9]{3,24})\.blob\.core\.windows\.net(?:/(?P<azure_container>[a-z0-9][a-z0-9\-]{1,61}[a-z0-9]))?"
    r")", re.I)
BUCKET_LISTING_SIG = re.compile(r"<ListBucketResult|<EnumerationResults|\"kind\"\s*:\s*\"storage#objects\"", re.I)


def _bucket_targets(ctx: CheckContext) -> list[str]:
    resp, _ = ctx.baseline
    bodies = [resp.text] if resp is not None else []
    for sec in ctx.fingerprint.get("secrets", []):
        bodies.append(sec.get("context", ""))
    urls: list[str] = []
    for body in bodies:
        for m in CLOUD_BUCKET_RE.finditer(body or ""):
            urls.append(m.group(0))
    return list(dict.fromkeys(urls))[:10]


def check_cloud_exposure(ctx: CheckContext) -> list[Finding]:
    out: list[Finding] = []
    for bucket_url in _bucket_targets(ctx):
        d = ctx.client.gate.check_url(bucket_url)
        if not d.allowed:
            out.append(ctx.finding(
                "cloud.bucket-reference", "Cloud storage bucket referenced (outside policy scope)", "info", "low",
                f"{ctx.url} references {bucket_url}, but its host is not in this policy's in_scope list, so it was not "
                "requested. Add it to in_scope to probe directly, or check manually for public listing/read access.",
                bucket_url, [], [], low_signal=True))
            continue
        resp, ev = ctx.fetch("cloud", bucket_url, follow=False)
        if resp is None:
            continue
        listable = resp.status == 200 and bool(BUCKET_LISTING_SIG.search(resp.text))
        out.append(ctx.finding(
            "cloud.bucket-exposed" if listable else "cloud.bucket-reference",
            f"Cloud storage bucket {'publicly lists objects' if listable else 'referenced'}: {bucket_url}",
            "medium" if listable else "info", "high" if listable else "low",
            f"{bucket_url} responded {resp.status}" + (" with a public object listing." if listable else "."),
            bucket_url, [ev], [curl_command("GET", bucket_url, ctx.repro_headers())], low_signal=not listable))
    return out


# --- 11. informational CVE/EOL correlation (no network request at all) --------------------

def check_cve(ctx: CheckContext) -> list[Finding]:
    out = []
    for hit in correlate_cve(ctx.fingerprint.get("tech", [])):
        out.append(ctx.finding(
            "cve.known-version", f"{hit['tech']} matches a known advisory baseline ({hit['cve']})", hit["severity"],
            "low", f"Fingerprinting detected {hit['tech']} from response headers/body. {hit['note']} This is a "
            "version-STRING match only; confirm the exact patch level and configuration before reporting anything.",
            f"{hit['tech']}|{hit['cve']}", [], ["re-check the Server/X-Powered-By header or generator meta tag"],
            low_signal=True))
    return out


# --- 12. opt-in: auth-bypass header probing + cross-profile diffing (GET-only) ------------

BYPASS_HEADERS = [
    {"X-Forwarded-For": "127.0.0.1"}, {"X-Forwarded-For": "localhost"}, {"X-Real-IP": "127.0.0.1"},
    {"X-Originating-IP": "127.0.0.1"}, {"X-Remote-IP": "127.0.0.1"}, {"X-Client-IP": "127.0.0.1"},
    {"X-Custom-IP-Authorization": "127.0.0.1"}, {"X-Original-URL": "/"}, {"X-Rewrite-URL": "/"},
    {"X-Forwarded-Host": "localhost"},
]


def _sensitive_paths(ctx: CheckContext) -> list[str]:
    paths = []
    for ep in ctx.fingerprint.get("endpoints", []):
        u = ep["url"] if isinstance(ep, dict) else ep
        if SENSITIVE_PATH.search(urlsplit(u).path) and "{" not in u:
            paths.append(u)
    return list(dict.fromkeys(paths))[:8]


def check_auth_bypass(ctx: CheckContext) -> list[Finding]:
    out: list[Finding] = []
    for url in _sensitive_paths(ctx):
        base, bev = ctx.fetch("authbypass", url, follow=False)
        if base is None or base.status not in (401, 403):
            continue
        for hdrs in BYPASS_HEADERS:
            resp, ev = ctx.fetch("authbypass", url, headers=hdrs, follow=False)
            if resp is None or resp.status == base.status:
                continue
            if resp.status in (200, 204) or (300 <= resp.status < 400 and resp.status != base.status):
                hname = next(iter(hdrs))
                out.append(ctx.finding(
                    "authbypass.header", f"Status changes from {base.status} to {resp.status} with {hname} header",
                    "medium", "low",
                    f"{url} returns {base.status} normally but {resp.status} when sent with {hname}: {hdrs[hname]!r}. "
                    "This is a common reverse-proxy/ACL-bypass pattern, but needs manual confirmation that the "
                    f"response actually discloses protected content (not just a different error page).",
                    f"{urlsplit(url).path}|{hname}", [bev, ev],
                    [curl_command("GET", url, ctx.repro_headers(hdrs))], low_signal=False))
                break               # one confirmed-different header per path is enough signal
    if len(ctx.policy.auth) >= 1:
        applicable = [a for a in ctx.policy.auth if a.applies(ctx.host, ctx.scheme)]
        if applicable:
            anon, aev = ctx.fetch("authbypass", ctx.url, follow=False)
            if anon is not None and anon.status not in (401, 403):
                for i, prof in enumerate(applicable):
                    resp, ev = ctx.fetch("authbypass", ctx.url, headers=dict(prof.headers), follow=False)
                    if resp is None:
                        continue
                    if anon.status == resp.status and anon.body == resp.body and resp.status == 200:
                        out.append(ctx.finding(
                            "authbypass.profile-diff", f"{ctx.url} returns identical content with and without profile {i} credentials",
                            "low", "low",
                            "An authenticated request and an anonymous request to the same URL returned byte-identical "
                            "200 responses. Could mean the endpoint is simply public, or that per-user authorization "
                            "isn't enforced here - check by hand whether the content is supposed to be user-specific "
                            "(classic IDOR shape); this is not proof either way.",
                            f"{urlsplit(ctx.url).path}|profile{i}", [aev, ev], [], low_signal=True))
    return out


CHECKS: dict[str, Callable[[CheckContext], list[Finding]]] = {
    "headers": check_headers, "cookies": check_cookies, "cors": check_cors, "exposure": check_exposure,
    "tls": check_tls, "redirect": check_https_redirect, "secrets": check_secrets, "content": check_content,
    "openredirect": check_open_redirect, "csrf": check_csrf, "cloud": check_cloud_exposure, "cve": check_cve,
    "authbypass": check_auth_bypass,
}

DEFAULT_CHECKS = tuple(n for n in CHECKS if n not in ("content", "authbypass"))   # many-request checks are opt-in

HTTP_CHECKS = {"headers", "cookies", "cors", "exposure", "content", "openredirect", "csrf", "cloud", "authbypass"}


def run_checks(ctx: CheckContext, names: tuple[str, ...] | None = None) -> list[Finding]:
    findings: list[Finding] = []
    for name, fn in CHECKS.items():
        if (names and name not in names) or (not names and name not in DEFAULT_CHECKS):
            continue
        if ctx.probe.get("status", 0) == 0 and name in HTTP_CHECKS:
            continue                                   # TLS-only service: nothing to read over HTTP
        try:
            findings.extend(fn(ctx))
        except (ScopeViolation, RequestError, TlsVerifyError):
            continue
    return findings

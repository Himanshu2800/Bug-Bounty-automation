"""Part 3 - fingerprinting & surface mapping.

Turns a live service's probe into: technology stack, authentication boundary, client-side
endpoints, API schemas, risk tags and a priority score used to order manual review.
All extra requests go through ScopedClient and are capped by policy.
"""
from __future__ import annotations

import json
import re
from typing import Iterable
from urllib.parse import urljoin, urlsplit

from .client import ScopedClient
from .scope import Policy, ScopeGate, ScopeViolation
from .secrets_scan import scan_secrets
from .transport import RequestError

# --- technology signatures -------------------------------------------------------

HEADER_VALUE_SIGS = [
    ("server", r"nginx(?:/([\d.]+))?", "nginx"), ("server", r"apache(?:/([\d.]+))?", "Apache httpd"),
    ("server", r"microsoft-iis(?:/([\d.]+))?", "IIS"), ("server", r"cloudflare", "Cloudflare"),
    ("server", r"openresty", "OpenResty"), ("server", r"gunicorn", "gunicorn"), ("server", r"envoy", "Envoy"),
    ("server", r"caddy", "Caddy"), ("server", r"jetty", "Jetty"), ("server", r"(?:apache-)?coyote", "Tomcat"),
    ("server", r"kestrel", "Kestrel (ASP.NET Core)"), ("server", r"awselb", "AWS ELB"), ("server", r"amazons3", "Amazon S3"),
    ("server", r"^(?:gws|gse)$", "Google frontend"), ("server", r"werkzeug", "Werkzeug"), ("server", r"cowboy", "Cowboy (Erlang)"),
    ("x-powered-by", r"php(?:/([\d.]+))?", "PHP"), ("x-powered-by", r"express", "Express"),
    ("x-powered-by", r"asp\.net", "ASP.NET"), ("x-powered-by", r"next\.js", "Next.js"),
    ("x-powered-by", r"servlet|jsp", "Java servlet"), ("x-generator", r"drupal", "Drupal"),
    ("x-generator", r"wordpress", "WordPress"),
]
HEADER_PRESENT_SIGS = {
    "cf-ray": "Cloudflare", "x-amz-cf-id": "CloudFront", "x-amz-request-id": "AWS", "x-vercel-id": "Vercel",
    "x-served-by": "Fastly", "x-github-request-id": "GitHub Pages", "x-jenkins": "Jenkins",
    "x-drupal-cache": "Drupal", "x-shopify-stage": "Shopify", "x-azure-ref": "Azure Front Door",
    "x-envoy-upstream-service-time": "Envoy", "x-kong-proxy-latency": "Kong", "x-aspnet-version": "ASP.NET",
    "x-akamai-transformed": "Akamai", "x-runtime": "Ruby on Rails",
}
COOKIE_SIGS = {
    "phpsessid": "PHP", "jsessionid": "Java servlet", "asp.net_sessionid": "ASP.NET", "laravel_session": "Laravel",
    "connect.sid": "Express", "csrftoken": "Django", "wordpress_logged_in": "WordPress", "ci_session": "CodeIgniter",
    "_grafana_session": "Grafana", "grafana_session": "Grafana", "xsrf-token": "Angular/Laravel",
}
BODY_SIGS = [
    (r"/wp-content/|/wp-includes/|wp-json", "WordPress"), (r"/_next/static|__NEXT_DATA__", "Next.js"),
    (r"/_nuxt/|__NUXT__", "Nuxt"), (r"ng-version=", "Angular"), (r"data-reactroot|react-dom", "React"),
    (r"<meta[^>]+generator[^>]+wordpress", "WordPress"), (r"<meta[^>]+generator[^>]+drupal", "Drupal"), (r"<meta[^>]+generator[^>]+joomla", "Joomla"),
    (r"swagger-ui", "Swagger UI"), (r"graphiql|graphql-playground", "GraphQL IDE"),
    (r"phpmyadmin", "phpMyAdmin"), (r"<title>[^<]*grafana", "Grafana"), (r"<title>[^<]*kibana", "Kibana"),
    (r"<title>[^<]*(?:dashboard \[jenkins\]|sign in \[jenkins\])", "Jenkins"), (r"<title>[^<]*gitlab", "GitLab"),
    (r"<title>[^<]*sonarqube", "SonarQube"), (r"<title>[^<]*(?:nexus repository|artifactory)", "Artifact repository"),
    (r"<title>[^<]*keycloak|/auth/realms/", "Keycloak"), (r"<title>[^<]*argo cd", "Argo CD"),
    (r"<title>[^<]*rabbitmq", "RabbitMQ Management"), (r"apache tomcat", "Tomcat"),
    (r"<title>[^<]*(?:jira|confluence)", "Atlassian"), (r"<title>[^<]*prometheus", "Prometheus"),
    (r"welcome to nginx!", "nginx default page"), (r"apache2 (?:ubuntu|debian) default page", "Apache default page"),
    (r"<meta[^>]+generator[^>]+content=[\"']([^\"']{2,40})", None),
]
DEVOPS_TOOLS = {"Jenkins", "Grafana", "Kibana", "phpMyAdmin", "GitLab", "SonarQube", "Artifact repository", "Argo CD",
                "RabbitMQ Management", "Tomcat", "Atlassian", "Prometheus", "Keycloak"}
CMS = {"WordPress", "Drupal", "Joomla"}

ADMIN_RE = re.compile(r"(^|[/._\-])(admin|administrator|wp-admin|backoffice|cpanel|manage|management|console|controlpanel|panel)([/._\-?]|$)", re.I)
NONPROD_LABELS = {"dev", "develop", "stage", "staging", "stg", "test", "testing", "uat", "qa", "sandbox", "preprod",
                  "pre-prod", "beta", "internal", "demo", "canary"}
PASSWORD_INPUT = re.compile(r"<input[^>]+type=[\"']?password", re.I)
FILE_INPUT = re.compile(r"<input[^>]+type=[\"']?file", re.I)
SCRIPT_SRC = re.compile(r"<script[^>]+src=[\"']([^\"'>\s]+)[\"']", re.I)
STATIC_EXT = re.compile(r"\.(?:png|jpe?g|gif|svg|ico|css|woff2?|ttf|eot|map|mp4|webp|pdf)(?:\?|$)", re.I)

ENDPOINT_PATTERNS = [
    re.compile(r"""["'`](/(?:api|rest|graphql|gql|oauth2?|auth|internal|admin|private|v[0-9]+)(?:/[A-Za-z0-9_\-./{}:~%@+$]*)?(?:\?[A-Za-z0-9_\-./{}:~%=&@+$]*)?)["'`]"""),
    re.compile(r"""\b(?:fetch|axios(?:\.(?:get|post|put|delete|patch|request))?|\$\.(?:get|post|ajax|getJSON)|http\.(?:get|post|put|delete))\(\s*["'`]([^"'`\s]{2,200})["'`]"""),
    re.compile(r"""["'`](https?://[A-Za-z0-9_.\-]+(?::\d+)?(?:/[A-Za-z0-9_\-./{}:~%@+?=&$]*)?)["'`]"""),
]

SCHEMA_PATHS = [
    "/openapi.json", "/swagger.json", "/v2/api-docs", "/v3/api-docs", "/api-docs", "/swagger/v1/swagger.json",
    "/graphql?query=%7B__typename%7D", "/.well-known/openid-configuration",
]

WEIGHTS = {
    "admin-panel": 30, "devops-tool": 25, "file-upload": 20, "graphql": 15, "non-prod": 15, "login": 10,
    "rest-api": 10, "openapi-exposed": 10, "cms": 10, "auth:basic": 10, "sourcemap": 5, "auth:oidc": 5,
    "auth:ntlm": 10, "default-page": -5,
}
HISTORY_PATTERNS = {
    "hist:admin": re.compile(r"/(?:admin|administrator|wp-admin|manage|console)(?:/|\?|$)", re.I),
    "hist:upload": re.compile(r"upload|import|attach", re.I),
    "hist:api": re.compile(r"/(?:api|graphql|rest|v[0-9]+)/", re.I),
    "hist:config": re.compile(r"\.(?:env|bak|old|sql|zip|tar|gz|config|ini|log)(?:\?|$)|/\.git/|/backup", re.I),
    "hist:debug": re.compile(r"debug|phpinfo|trace|actuator|swagger", re.I),
}


# --- detection helpers ---------------------------------------------------------------

def detect_tech(headers: list, body: str, cookies: Iterable[str]) -> list[str]:
    found: dict[str, str] = {}
    hmap: dict[str, list[str]] = {}
    for k, v in headers:
        hmap.setdefault(k.lower(), []).append(v)
    for hname, pat, label in HEADER_VALUE_SIGS:
        for val in hmap.get(hname, []):
            m = re.search(pat, val, re.I)
            if m:
                found[label] = f"{label}/{m.group(1)}" if m.lastindex and m.group(1) else label
    for hname, label in HEADER_PRESENT_SIGS.items():
        if hname in hmap:
            found.setdefault(label, label)
    for c in cookies:
        label = COOKIE_SIGS.get(c.lower())
        if label:
            found.setdefault(label, label)
    for pat, label in BODY_SIGS:
        m = re.search(pat, body, re.I)
        if m:
            name = label or f"generator: {m.group(1)}"
            found.setdefault(name, name)
    return sorted(found.values(), key=str.lower)


def detect_auth(probe: dict) -> list[str]:
    tags: list[str] = []
    headers = probe.get("headers") or []
    for k, v in headers:
        if k.lower() == "www-authenticate":
            scheme = (v.split() or [""])[0].lower()
            tags.append({"basic": "auth:basic", "bearer": "auth:bearer", "negotiate": "auth:ntlm",
                         "ntlm": "auth:ntlm", "digest": "auth:digest"}.get(scheme, f"auth:{scheme}"))
    status = probe.get("status", 0)
    if status == 401:
        tags.append("auth:required")
    elif status == 403:
        tags.append("auth:forbidden")
    final = urlsplit(probe.get("final_url") or "")
    if probe.get("redirects") and re.search(r"login|signin|sign-in|sso|oauth|authorize|saml|auth\.|accounts\.|/auth",
                                           f"{final.hostname}{final.path}", re.I):
        tags.append("auth:redirect-to-login")
    body = probe.get("body") or ""
    if PASSWORD_INPUT.search(body):
        tags.append("auth:login-form")
    if "SAMLRequest" in body or "samlresponse" in body.lower():
        tags.append("auth:saml")
    return sorted(set(tags))


class _EndpointCollector:
    def __init__(self, base: str, gate: ScopeGate, limit: int = 200):
        self.base, self.gate, self.limit = base, gate, limit
        self.urls: dict[str, str] = {}
        self.external: set[str] = set()

    def feed(self, text: str, source: str) -> None:
        for pat in ENDPOINT_PATTERNS:
            for m in pat.finditer(text):
                raw = m.group(1).rstrip(".,;)")
                if STATIC_EXT.search(raw) or len(raw) < 2:
                    continue
                url = urljoin(self.base, raw) if not raw.startswith(("http://", "https://")) else raw
                dec = self.gate.check_url(url)
                if dec.allowed:
                    if len(self.urls) < self.limit:
                        self.urls.setdefault(url, source)
                elif raw.startswith(("http://", "https://")) and dec.target is not None:
                    self.external.add(dec.target.host)


def _origin(url: str) -> str:
    p = urlsplit(url)
    return f"{p.scheme}://{p.netloc}"


def _classify_history(urls: list[str]) -> list[str]:
    return sorted(tag for tag, pat in HISTORY_PATTERNS.items() if any(pat.search(u) for u in urls))


def _json_or_none(text: str):
    t = text.lstrip()
    if not t or t[0] not in "{[":
        return None
    try:
        return json.loads(t)
    except ValueError:
        return None


# --- main entry ------------------------------------------------------------------

def fingerprint_service(rec: dict, client: ScopedClient, gate: ScopeGate, policy: Policy,
                        hist_urls: Iterable[str] = ()) -> dict:
    probe = rec["probe"]
    host, url = rec["host"], rec["url"]
    out = {"tech": [], "tags": [], "auth": [], "endpoints": [], "api_schemas": [], "external_hosts": [],
           "secrets": [], "requests": 0, "reasons": []}
    tags: set[str] = set()

    if probe.get("tls_error"):
        tags.add("tls-error")
        out["tags"] = sorted(tags)
        out.update(risk_score=0.0, risk="low")
        return out

    headers, body = probe.get("headers") or [], probe.get("body") or ""
    cookies = [v.split("=", 1)[0].strip() for k, v in headers if k.lower() == "set-cookie"]
    out["tech"] = detect_tech(headers, body, cookies)
    out["auth"] = detect_auth(probe)
    tags.update(out["auth"])

    # ---- client-side endpoints --------------------------------------------------------
    base = probe.get("final_url") or url
    collector = _EndpointCollector(base, gate)
    collector.feed(body, "html")
    out["secrets"].extend(scan_secrets(body, base))
    fetched = 0
    for src in dict.fromkeys(SCRIPT_SRC.findall(body)):
        if fetched >= policy.max_js_files:
            break
        js_url = urljoin(base, src)
        if not gate.check_url(js_url).allowed:
            if js_url.startswith(("http://", "https://")):
                t = gate.check_url(js_url).target
                if t is not None:
                    collector.external.add(t.host)
            continue
        try:
            r = client.get(js_url)
        except (ScopeViolation, RequestError):
            continue
        fetched += 1
        out["requests"] += 1
        if r.status == 200:
            text = r.text
            collector.feed(text, f"js:{urlsplit(js_url).path}")
            out["secrets"].extend(scan_secrets(text, js_url))
            if "sourceMappingURL=" in text[-600:]:
                tags.add("sourcemap")

    # ---- API schema probes ------------------------------------------------------------
    origin = _origin(url)
    for path in SCHEMA_PATHS:
        target = origin + path
        if not gate.check_url(target).allowed:
            continue
        try:
            r = client.get(target)
        except (ScopeViolation, RequestError):
            continue
        out["requests"] += 1
        if r.status != 200:
            continue
        doc = _json_or_none(r.text)
        if not isinstance(doc, dict):
            continue
        if ("openapi" in doc or "swagger" in doc) and isinstance(doc.get("paths"), dict):
            paths = list(doc["paths"])
            out["api_schemas"].append({"type": "openapi", "url": target, "version": str(doc.get("openapi") or doc.get("swagger")),
                                       "title": (doc.get("info") or {}).get("title", ""), "path_count": len(paths),
                                       "sample_paths": paths[:25]})
            tags.update({"openapi-exposed", "rest-api"})
            for p in paths[:100]:
                u = urljoin(origin + "/", str(p).lstrip("/"))
                if gate.check_url(u).allowed:
                    collector.urls.setdefault(u, "openapi")
        elif isinstance(doc.get("data"), dict) and "__typename" in doc["data"]:
            out["api_schemas"].append({"type": "graphql", "url": target.split("?")[0]})
            tags.add("graphql")
        elif "issuer" in doc and "authorization_endpoint" in doc:
            out["api_schemas"].append({"type": "oidc", "url": target, "issuer": doc.get("issuer")})
            tags.add("auth:oidc")

    # ---- tags ---------------------------------------------------------------------------
    final = urlsplit(base)
    title = probe.get("title") or ""
    if ADMIN_RE.search(f"{final.path} {title}") or ADMIN_RE.search("." + host.split(".")[0] + "."):
        tags.add("admin-panel")
    if any(t in DEVOPS_TOOLS for t in out["tech"]):
        tags.add("devops-tool")
    if any(t in CMS for t in out["tech"]):
        tags.add("cms")
    if any(t.endswith("default page") for t in out["tech"]):
        tags.add("default-page")
    if "auth:login-form" in tags:
        tags.add("login")
    if FILE_INPUT.search(body):
        tags.add("file-upload")
    if "GraphQL IDE" in out["tech"]:
        tags.add("graphql")
    if (probe.get("content_type") or "").startswith("application/json") or any(
            re.search(r"/(?:api|rest|v[0-9]+)(?:/|$)", urlsplit(u).path) for u in collector.urls):
        tags.add("rest-api")
    if set(host.split(".")) & NONPROD_LABELS:
        tags.add("non-prod")
    hist = _classify_history(list(hist_urls))
    tags.update(hist)

    score = 0.0
    reasons = []
    for t in sorted(tags):
        w = WEIGHTS.get(t, 5 if t.startswith("hist:") else 0)
        if w:
            score += w
            reasons.append(f"{t} ({w:+d})")
    score = max(score, 0.0)
    out["endpoints"] = [{"url": u, "source": s} for u, s in collector.urls.items()]
    out["external_hosts"] = sorted(collector.external)
    out["tags"] = sorted(tags)
    out["risk_score"] = score
    out["risk"] = "high" if score >= 40 else "medium" if score >= 20 else "low"
    out["reasons"] = reasons
    return out

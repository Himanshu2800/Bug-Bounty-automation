import json

import pytest

from bug_bounty.discovery import build_probe
from bug_bounty.fingerprint import detect_auth, detect_tech, fingerprint_service
from bug_bounty.scope import ScopeGate


def rec_for(client, url, host="example.com"):
    resp = client.get(url)
    scheme = url.split(":")[0]
    return {"kind": "service", "url": url, "host": host, "scheme": scheme, "port": 443 if scheme == "https" else 80,
            "probe": build_probe(resp, url)}


HOME = """<html><head><title>Acme Store</title>
<meta name="generator" content="WordPress 6.4">
<script src="/static/app.js"></script><script src="https://cdn.thirdparty.io/lib.js"></script></head>
<body><form action="/upload" method="post"><input type="file" name="f"></form></body></html>"""

APP_JS = """
fetch("/api/v1/users"); axios.get('/internal/stats');
const u = "https://api.example.com/v2/items"; const ext = "https://tracker.evil.com/collect";
const img = "/static/logo.png";
//# sourceMappingURL=app.js.map
"""


def test_full_fingerprint(policy, client, transport):
    transport.add("https://example.com/", headers={"Server": "nginx/1.18.0", "Content-Type": "text/html"}, body=HOME)
    transport.add("https://example.com/static/app.js", headers={"Content-Type": "application/javascript"}, body=APP_JS)
    transport.add("https://example.com/openapi.json", headers={"Content-Type": "application/json"},
                  body=json.dumps({"openapi": "3.0.1", "info": {"title": "Acme API"}, "paths": {"/users": {}, "/orders/{id}": {}}}))
    transport.add("https://example.com/graphql?query=%7B__typename%7D", headers={"Content-Type": "application/json"},
                  body='{"data":{"__typename":"Query"}}')
    fp = fingerprint_service(rec_for(client, "https://example.com/"), client, ScopeGate(policy), policy)
    urls = {e["url"] for e in fp["endpoints"]}
    assert {"https://example.com/api/v1/users", "https://example.com/internal/stats", "https://api.example.com/v2/items",
            "https://example.com/users"} <= urls
    assert not any("logo.png" in u for u in urls)
    assert set(fp["external_hosts"]) >= {"tracker.evil.com", "cdn.thirdparty.io"}
    assert {"WordPress", "nginx/1.18.0"} <= set(fp["tech"])
    assert {"rest-api", "cms", "file-upload", "sourcemap", "openapi-exposed", "graphql"} <= set(fp["tags"])
    assert {s["type"] for s in fp["api_schemas"]} == {"openapi", "graphql"}
    assert fp["risk"] == "high" and fp["risk_score"] >= 40
    # never touched an out-of-scope host
    assert all("evil.com" not in u and "thirdparty" not in u for u in transport.urls())


def test_admin_login_and_nonprod_tags(policy, client, transport):
    transport.add("https://staging.example.com/", 302, {"Location": "https://staging.example.com/admin/login"})
    transport.add("https://staging.example.com/admin/login", headers={"Content-Type": "text/html"},
                  body="<title>Admin Login</title><input type='password' name='p'>")
    fp = fingerprint_service(rec_for(client, "https://staging.example.com/", "staging.example.com"), client,
                             ScopeGate(policy), policy)
    assert {"admin-panel", "login", "non-prod", "auth:login-form", "auth:redirect-to-login"} <= set(fp["tags"])


def test_history_adds_tags_and_scores(policy, client, transport):
    transport.add("https://example.com/", headers={"Content-Type": "text/html"}, body="<title>x</title>")
    base = fingerprint_service(rec_for(client, "https://example.com/"), client, ScopeGate(policy), policy)
    hist = ["https://example.com/admin/?id=", "https://example.com/backup.zip?", "https://example.com/api/v1/x?"]
    more = fingerprint_service(rec_for(client, "https://example.com/"), client, ScopeGate(policy), policy, hist)
    assert {"hist:admin", "hist:config", "hist:api"} <= set(more["tags"])
    assert more["risk_score"] > base["risk_score"]


def test_spa_catch_all_is_not_an_api_schema(policy, client, transport):
    spa = "<html><title>App</title><div id=root></div></html>"
    transport.add("https://example.com/", headers={"Content-Type": "text/html"}, body=spa)
    for p in ["/openapi.json", "/swagger.json", "/graphql?query=%7B__typename%7D", "/.well-known/openid-configuration"]:
        transport.add("https://example.com" + p, headers={"Content-Type": "text/html"}, body=spa)
    fp = fingerprint_service(rec_for(client, "https://example.com/"), client, ScopeGate(policy), policy)
    assert fp["api_schemas"] == []


def test_path_restricted_service_skips_out_of_scope_schema_paths(policy, client, transport):
    transport.add("https://api.partner.io/v1/", headers={"Content-Type": "application/json"}, body="{}")
    rec = rec_for(client, "https://api.partner.io/v1/", "api.partner.io")
    before = len(transport.calls)
    fingerprint_service(rec, client, ScopeGate(policy), policy)
    assert len(transport.calls) == before                         # /openapi.json etc. are outside /v1/*


def test_js_fetch_budget(client, transport):
    from conftest import make_policy
    pol = make_policy(max_js_files=2)
    from bug_bounty.client import RateLimiter, ScopedClient
    c = ScopedClient(pol, transport=transport, resolver=client.resolver, limiter=RateLimiter(1000, 1000))
    scripts = "".join(f'<script src="/s{i}.js"></script>' for i in range(6))
    transport.add("https://example.com/", headers={"Content-Type": "text/html"}, body=scripts)
    fingerprint_service(rec_for(c, "https://example.com/"), c, ScopeGate(pol), pol)
    assert sum(1 for u in transport.urls() if u.endswith(".js")) == 2


def test_tech_and_auth_helpers():
    tech = detect_tech([("Server", "Apache/2.4.41 (Ubuntu)"), ("X-Powered-By", "PHP/7.4.3"), ("CF-RAY", "abc")],
                       "<title>Dashboard [Jenkins]</title>", ["PHPSESSID"])
    assert {"Apache httpd/2.4.41", "PHP/7.4.3", "Cloudflare", "Jenkins"} <= set(tech)
    assert "auth:basic" in detect_auth({"status": 401, "headers": [["WWW-Authenticate", 'Basic realm="x"']], "body": ""})
    assert "auth:required" in detect_auth({"status": 401, "headers": [], "body": ""})

import time

import pytest

from bug_bounty.checks import CheckContext, parse_set_cookie, run_checks
from bug_bounty.discovery import build_probe
from bug_bounty.store import Store
from bug_bounty.transport import TlsInfo

HTML = {"Content-Type": "text/html"}


@pytest.fixture
def store():
    s = Store(":memory:")
    yield s
    s.close()


def ctx_for(client, policy, store, url="https://example.com/", host="example.com", fingerprint=None):
    resp = client.get(url)
    scheme = url.split(":")[0]
    rec = {"url": url, "host": host, "scheme": scheme, "port": 443 if scheme == "https" else 80,
           "probe": build_probe(resp, url), "fingerprint": fingerprint or {}}
    return CheckContext(client, store, 1, policy, rec)


def cats(findings):
    return {f.category for f in findings}


def test_missing_headers_and_cookies(client, policy, store, transport):
    transport.add("https://example.com/", headers=[("Content-Type", "text/html"), ("Server", "nginx/1.18.0"),
                  ("Set-Cookie", "PHPSESSID=abc123; Path=/"), ("Set-Cookie", "theme=dark; Secure; HttpOnly; SameSite=Lax")],
                  body="<title>x</title>")
    f = run_checks(ctx_for(client, policy, store), ("headers", "cookies"))
    by = {x.category: x for x in f}
    assert "strict-transport-security" in by["headers.missing"].title and by["headers.missing"].low_signal
    assert "headers.version-disclosure" in by
    cookie = [x for x in f if x.category == "cookies.flags"]
    assert len(cookie) == 1 and "PHPSESSID" in cookie[0].title and cookie[0].severity == "low" and not cookie[0].low_signal
    ev = store.get_evidence(cookie[0].evidence_ids)[0]
    assert "abc123" not in ev["response_head"] and "Set-Cookie: PHPSESSID=<redacted>" in ev["response_head"]


def test_good_headers_produce_no_findings(client, policy, store, transport):
    transport.add("https://example.com/", headers=[
        ("Content-Type", "text/html"), ("Strict-Transport-Security", "max-age=31536000; includeSubDomains"),
        ("X-Content-Type-Options", "nosniff"), ("X-Frame-Options", "DENY"),
        ("Content-Security-Policy", "default-src 'self'"), ("Referrer-Policy", "no-referrer")], body="ok")
    assert run_checks(ctx_for(client, policy, store), ("headers", "cookies")) == []


def test_cors_reflection_with_credentials(client, policy, store, transport):
    def route(method, url, headers):
        from bug_bounty.transport import RawResponse
        o = headers.get("Origin")
        h = [("Content-Type", "application/json")]
        if o:
            h += [("Access-Control-Allow-Origin", o), ("Access-Control-Allow-Credentials", "true")]
        return RawResponse(200, "OK", h, b"{}")
    transport.add("https://example.com/", headers=HTML, body="x")
    transport.add_fn("https://example.com/api/me", route)
    ctx = ctx_for(client, policy, store, fingerprint={"endpoints": [{"url": "https://example.com/api/me", "source": "js"}]})
    f = [x for x in run_checks(ctx, ("cors",))]
    assert len(f) == 1 and f[0].category == "cors.reflected-origin-credentials" and f[0].severity == "medium"
    assert not f[0].low_signal and "Origin: https://bug-bounty-cors-probe.invalid" in f[0].reproduction[0]


def test_cors_no_reflection_no_finding(client, policy, store, transport):
    transport.add("https://example.com/", headers=[("Content-Type", "text/html"), ("Access-Control-Allow-Origin", "https://app.example.com")], body="x")
    assert run_checks(ctx_for(client, policy, store), ("cors",)) == []


def test_cors_wildcard_origin_alone_is_not_flagged(client, policy, store, transport):
    transport.add("https://example.com/", headers=[("Content-Type", "text/html"), ("Access-Control-Allow-Origin", "*")], body="x")
    assert run_checks(ctx_for(client, policy, store), ("cors",)) == []


def test_exposure_detects_git_and_env_with_redaction(client, policy, store, transport):
    transport.add("https://example.com/", headers=HTML, body="<title>x</title>")
    transport.add("https://example.com/.git/HEAD", headers={"Content-Type": "text/plain"}, body="ref: refs/heads/main\n")
    transport.add("https://example.com/.env", headers={"Content-Type": "text/plain"},
                  body="DB_HOST=db.internal\nDB_PASSWORD=SuperSecret123\nAPP_KEY=base64:abcdef\n")
    f = run_checks(ctx_for(client, policy, store), ("exposure",))
    assert cats(f) == {"exposure.git", "exposure.env"}
    env = next(x for x in f if x.category == "exposure.env")
    assert env.severity == "high"
    body = store.get_evidence(env.evidence_ids)[0]["body_snippet"]
    assert "SuperSecret123" not in body and "db.internal" not in body and "DB_PASSWORD=<redacted>" in body


def test_exposure_ignores_spa_catch_all(client, policy, store, transport):
    spa = "<html><title>App</title><script src=/a.js></script></html>"
    transport.add("https://example.com/", headers=HTML, body=spa)
    for path in ["/.git/HEAD", "/.env", "/server-status", "/phpinfo.php", "/actuator/env", "/console", "/.DS_Store"]:
        transport.add("https://example.com" + path, headers=HTML, body=spa)
    assert run_checks(ctx_for(client, policy, store), ("exposure",)) == []


def test_exposure_does_not_follow_redirects_to_login(client, policy, store, transport):
    transport.add("https://example.com/", headers=HTML, body="x")
    transport.add("https://example.com/.env", 302, {"Location": "https://example.com/login"})
    transport.add("https://example.com/login", headers=HTML, body="DB_A=1\nDB_B=2\n")
    assert run_checks(ctx_for(client, policy, store), ("exposure",)) == []


def test_actuator_env_and_directory_listing(client, policy, store, transport):
    transport.add("https://example.com/", headers=HTML, body="<title>Index of /</title><pre>a</pre>")
    transport.add("https://example.com/actuator/env", headers={"Content-Type": "application/json"},
                  body='{"propertySources":[{"name":"x","properties":{"db.password":{"value":"hunter2hunter2"}}}]}')
    f = run_checks(ctx_for(client, policy, store), ("exposure",))
    assert cats(f) == {"exposure.directory-listing", "exposure.actuator-env"}
    ev = store.get_evidence(next(x for x in f if x.category == "exposure.actuator-env").evidence_ids)[0]
    assert "hunter2hunter2" not in ev["body_snippet"]


def test_tls_checks(client, policy, store, transport):
    transport.add("https://example.com/", headers=HTML, body="x")
    transport.tls["example.com"] = TlsInfo(ok=False, verified=False, error="certificate has expired",
                                           verify_message="certificate has expired")
    f = run_checks(ctx_for(client, policy, store), ("tls",))
    assert cats(f) == {"tls.cert-expired"}

    soon = TlsInfo(ok=True, verified=True, version="TLSv1.2", cipher="X", not_after_ts=time.time() + 5 * 86400, issuer="CN=CA")

    def legacy_ok(verify=True, min_version=None, max_version=None, legacy=False):
        return TlsInfo(ok=True, verified=False, version="TLSv1") if legacy else soon
    transport.tls["example.com"] = legacy_ok
    f = run_checks(ctx_for(client, policy, store), ("tls",))
    assert cats(f) == {"tls.cert-expiring", "tls.legacy-protocol-supported"}
    assert all(x.evidence_ids for x in f)


def test_tls_clean(client, policy, store, transport):
    transport.add("https://example.com/", headers=HTML, body="x")
    transport.tls["example.com"] = lambda **k: (TlsInfo(ok=False, verified=False, error="handshake failure")
                                                if k.get("legacy") else
                                                TlsInfo(ok=True, verified=True, version="TLSv1.3", not_after_ts=time.time() + 90 * 86400))
    assert run_checks(ctx_for(client, policy, store), ("tls",)) == []


def test_https_redirect_check(client, policy, store, transport):
    transport.add("https://example.com/", headers=HTML, body="x")
    transport.add("http://example.com/", headers=HTML, body="plain http site")
    probe = build_probe(client.get("http://example.com/"), "http://example.com/")
    store.record_probe("http://example.com/", "example.com", probe, "sig", 1)
    f = run_checks(ctx_for(client, policy, store), ("redirect",))
    assert cats(f) == {"transport.no-https-redirect"}


def test_tls_only_service_skips_http_checks(client, policy, store, transport):
    transport.add("https://example.com/", headers=HTML, body="x")
    ctx = ctx_for(client, policy, store)
    ctx.probe["status"] = 0
    before = len(transport.calls)
    run_checks(ctx, ("headers", "cookies", "cors", "exposure"))
    assert len(transport.calls) == before


def test_findings_have_stable_ids_and_groups(client, policy, store, transport):
    transport.add("https://example.com/", headers=HTML, body="x")
    transport.add("https://www.example.com/", headers=HTML, body="x")
    a = run_checks(ctx_for(client, policy, store), ("headers",))[0]
    b = run_checks(ctx_for(client, policy, store, "https://www.example.com/", "www.example.com"), ("headers",))[0]
    assert a.finding_id != b.finding_id and a.group_id == b.group_id


def test_parse_set_cookie():
    assert parse_set_cookie("sid=1; Path=/; Secure; HttpOnly; SameSite=Lax") == (
        "sid", {"path": "/", "secure": True, "httponly": True, "samesite": "Lax"})

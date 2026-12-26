import pytest

from bug_bounty.checks import CheckContext, run_checks
from bug_bounty.discovery import build_probe
from bug_bounty.scope import Policy
from bug_bounty.store import Store
from bug_bounty.transport import RawResponse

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


# -- open redirect -----------------------------------------------------------------------

def test_open_redirect_detects_reflected_param(client, policy, store, transport):
    transport.add("https://example.com/", headers=HTML, body="home")
    store.upsert_asset("url", "https://example.com/redir?url=", "test", 1, host="example.com")

    def route(method, full, headers):
        import urllib.parse as up
        query = full.split("?", 1)[1] if "?" in full else ""
        params = dict(up.parse_qsl(query))
        return RawResponse(302, "Found", [("Location", up.unquote(params.get("url", "")))], b"")
    transport.add_fn("https://example.com/redir", route)

    ctx = ctx_for(client, policy, store)
    f = run_checks(ctx, ("openredirect",))
    assert len(f) == 1 and f[0].category == "redirect.open"
    assert "bug-bounty-redirect-probe.invalid" in f[0].detail
    assert f[0].low_signal and f[0].severity == "low"


def test_open_redirect_no_finding_when_not_reflected(client, policy, store, transport):
    transport.add("https://example.com/", headers=HTML, body="home")
    store.upsert_asset("url", "https://example.com/redir?url=", "test", 1, host="example.com")
    transport.add("https://example.com/redir", status=302, headers=[("Location", "https://example.com/home")])
    ctx = ctx_for(client, policy, store)
    assert run_checks(ctx, ("openredirect",)) == []


def test_open_redirect_ignores_non_redirect_params(client, policy, store, transport):
    transport.add("https://example.com/", headers=HTML, body="home")
    store.upsert_asset("url", "https://example.com/page?id=", "test", 1, host="example.com")
    ctx = ctx_for(client, policy, store)
    assert run_checks(ctx, ("openredirect",)) == []


# -- CSRF token presence -------------------------------------------------------------------

def test_csrf_flags_post_form_without_token(client, policy, store, transport):
    transport.add("https://example.com/", headers=HTML,
                  body='<title>x</title><form action="/login" method="post">'
                       '<input name="user"><input name="pass" type="password"></form>')
    f = run_checks(ctx_for(client, policy, store), ("csrf",))
    assert len(f) == 1 and f[0].category == "csrf.no-token-field"
    assert f[0].key_detail == "https://example.com/login" and f[0].low_signal


def test_csrf_no_finding_with_token_field(client, policy, store, transport):
    transport.add("https://example.com/", headers=HTML,
                  body='<title>x</title><form action="/login" method="post">'
                       '<input type="hidden" name="csrf_token" value="abc">'
                       '<input name="user"></form>')
    assert run_checks(ctx_for(client, policy, store), ("csrf",)) == []


def test_csrf_no_finding_with_meta_tag(client, policy, store, transport):
    transport.add("https://example.com/", headers=HTML,
                  body='<meta name="csrf-token" content="xyz"><form action="/login" method="post">'
                       '<input name="user"></form>')
    assert run_checks(ctx_for(client, policy, store), ("csrf",)) == []


def test_csrf_ignores_get_forms(client, policy, store, transport):
    transport.add("https://example.com/", headers=HTML,
                  body='<form action="/search" method="get"><input name="q"></form>')
    assert run_checks(ctx_for(client, policy, store), ("csrf",)) == []


# -- cloud storage bucket references --------------------------------------------------------

def test_cloud_bucket_out_of_scope_reference_only(client, policy, store, transport):
    transport.add("https://example.com/", headers=HTML,
                  body='<script>var url="https://leaky-assets.s3.amazonaws.com/x.js"</script>')
    f = run_checks(ctx_for(client, policy, store), ("cloud",))
    assert len(f) == 1 and f[0].category == "cloud.bucket-reference" and f[0].low_signal
    assert "not requested" in f[0].detail


def test_cloud_bucket_in_scope_listing_detected(client, store, transport, resolver, audit_log):
    from bug_bounty.client import RateLimiter, ScopedClient
    pol = Policy.from_dict({
        "program": "p", "in_scope": ["example.com", "leaky-assets.s3.amazonaws.com"],
        "rate_limit": {"requests_per_second": 1000, "per_host_requests_per_second": 1000},
        "headers": {"X-Bug-Bounty": "x"},
    })
    cl = ScopedClient(pol, transport=transport, resolver=resolver, audit=audit_log.append, limiter=RateLimiter(1000, 1000))
    transport.add("https://example.com/", headers=HTML,
                  body='<script>var url="https://leaky-assets.s3.amazonaws.com/x.js"</script>')
    transport.add("https://leaky-assets.s3.amazonaws.com/", status=200, headers={"Content-Type": "application/xml"},
                  body="<ListBucketResult><Name>leaky-assets</Name></ListBucketResult>")
    f = run_checks(ctx_for(cl, pol, store), ("cloud",))
    assert len(f) == 1 and f[0].category == "cloud.bucket-exposed" and f[0].severity == "medium" and not f[0].low_signal


# -- CVE / EOL correlation (no network) ------------------------------------------------------

def test_cve_known_version_match(client, policy, store):
    ctx = ctx_for(client, policy, store, fingerprint={"tech": ["nginx/1.18.0", "PHP/8.2.1"]})
    f = run_checks(ctx, ("cve",))
    cs = cats(f)
    assert "cve.known-version" in cs
    nginx_f = next(x for x in f if "nginx" in x.key_detail)
    assert nginx_f.severity == "high" and "CVE-2021-23017" in nginx_f.title
    assert not any("PHP/8.2.1" in x.key_detail for x in f)        # patched version: no match


def test_cve_no_match_for_current_versions(client, policy, store):
    ctx = ctx_for(client, policy, store, fingerprint={"tech": ["nginx/1.25.3", "Apache httpd/2.4.58"]})
    assert run_checks(ctx, ("cve",)) == []


# -- auth-bypass header probing (opt-in) ------------------------------------------------------

def test_auth_bypass_header_flips_status(client, policy, store, transport):
    transport.add("https://example.com/", headers=HTML, body="home")

    def route(method, full, headers):
        if headers.get("X-Forwarded-For") == "127.0.0.1":
            return RawResponse(200, "OK", [("Content-Type", "text/html")], b"secret admin panel")
        return RawResponse(403, "Forbidden", [("Content-Type", "text/html")], b"forbidden")
    transport.add_fn("https://example.com/admin", route)
    ctx = ctx_for(client, policy, store, fingerprint={"endpoints": [{"url": "https://example.com/admin", "source": "hist"}]})
    f = run_checks(ctx, ("authbypass",))
    hits = [x for x in f if x.category == "authbypass.header"]
    assert len(hits) == 1 and "X-Forwarded-For" in hits[0].title
    assert hits[0].severity == "medium"


def test_auth_bypass_no_finding_when_still_forbidden(client, policy, store, transport):
    transport.add("https://example.com/", headers=HTML, body="home")
    transport.add("https://example.com/admin", status=403, headers=HTML, body="nope")
    ctx = ctx_for(client, policy, store, fingerprint={"endpoints": [{"url": "https://example.com/admin", "source": "hist"}]})
    assert [x for x in run_checks(ctx, ("authbypass",)) if x.category == "authbypass.header"] == []


def test_auth_bypass_profile_diff(monkeypatch, store, transport, resolver, audit_log):
    from bug_bounty.client import RateLimiter, ScopedClient
    monkeypatch.setenv("BUG_BOUNTY_TEST_TOKEN", "s3cr3t-token-value")
    pol = Policy.from_dict({
        "program": "p", "in_scope": ["example.com"],
        "rate_limit": {"requests_per_second": 1000, "per_host_requests_per_second": 1000},
        "headers": {"X-Bug-Bounty": "x"},
        "auth": [{"hosts": ["example.com"], "headers": {"Authorization": "Bearer ${BUG_BOUNTY_TEST_TOKEN}"}}],
    })
    cl = ScopedClient(pol, transport=transport, resolver=resolver, audit=audit_log.append, limiter=RateLimiter(1000, 1000))
    transport.add("https://example.com/", headers=HTML, body="same-for-everyone")
    f = run_checks(ctx_for(cl, pol, store), ("authbypass",))
    diff = [x for x in f if x.category == "authbypass.profile-diff"]
    assert len(diff) == 1 and diff[0].low_signal
    assert "s3cr3t-token-value" not in diff[0].detail

import pytest

from bug_bounty.client import RateLimiter, ScopedClient
from bug_bounty.scope import ScopeViolation
from bug_bounty.testing import FakeResolver, FakeTransport
from bug_bounty.transport import RawResponse, RequestError, TlsVerifyError
from conftest import PUBLIC_IP, make_policy


def test_basic_get_applies_policy_headers_and_audits(client, transport, audit_log):
    transport.add("https://example.com/", body="<title>Hi</title>", headers={"Content-Type": "text/html"})
    r = client.get("https://example.com/", headers={"Authorization": "Bearer secret-token"})
    assert r.status == 200 and "Hi" in r.text
    sent = transport.calls[0]["headers"]
    assert sent["X-Bug-Bounty"] == "researcher" and "bug-bounty-platform" in sent["User-Agent"]
    assert "Authorization: <redacted>" in r.request_text          # secrets never land in evidence
    assert audit_log[-1]["event"] == "request"


def test_out_of_scope_url_never_reaches_transport(client, transport, audit_log):
    for url in ["https://evil.com/", "https://admin.example.com/", "https://www.example.com/logout"]:
        with pytest.raises(ScopeViolation):
            client.get(url)
    assert transport.calls == []
    assert [e["event"] for e in audit_log] == ["denied"] * 3


def test_write_methods_refused(client, transport):
    with pytest.raises(ScopeViolation):
        client.request("POST", "https://example.com/")
    with pytest.raises(ScopeViolation):
        client.request("DELETE", "https://example.com/")
    assert transport.calls == []


def test_request_header_injection_refused(client):
    with pytest.raises(ScopeViolation):
        client.get("https://example.com/", headers={"X-A": "1\r\nHost: evil.com"})
    with pytest.raises(ScopeViolation):
        client.get("https://example.com/", headers={"Host": "evil.com"})


def test_dns_to_private_ip_is_blocked(policy, transport, audit_log):
    c = ScopedClient(policy, transport=transport, resolver=FakeResolver({"example.com": ["127.0.0.1"]}),
                     audit=audit_log.append, limiter=RateLimiter(1000, 1000))
    with pytest.raises(ScopeViolation):
        c.get("https://example.com/")
    assert transport.calls == []
    assert any(e["event"] == "denied_ip" for e in audit_log)


def test_dns_to_excluded_range_blocked_but_good_ip_used(policy, transport):
    r = FakeResolver({"example.com": ["203.0.113.201", "203.0.113.5"]})
    c = ScopedClient(policy, transport=transport, resolver=r, limiter=RateLimiter(1000, 1000))
    transport.add("https://example.com/", body="ok")
    c.get("https://example.com/")
    assert transport.calls[0]["ip"] == "203.0.113.5"             # connection pinned to the validated IP


def test_redirect_in_scope_is_followed_and_revalidated(client, transport):
    transport.add("https://example.com/", 301, {"Location": "https://www.example.com/home"})
    transport.add("https://www.example.com/home", body="home")
    r = client.get("https://example.com/")
    assert r.status == 200 and r.url == "https://www.example.com/home"
    assert [h.status for h in r.history] == [301]


def test_redirect_out_of_scope_is_not_followed(client, transport, audit_log):
    transport.add("https://example.com/", 302, {"Location": "https://evil.com/phish"})
    r = client.get("https://example.com/")
    assert r.status == 302 and r.redirect_blocked == "https://evil.com/phish"
    assert transport.urls() == ["https://example.com/"]
    assert any(e["event"] == "blocked_redirect" for e in audit_log)


def test_redirect_to_denied_path_is_not_followed(client, transport):
    transport.add("https://example.com/", 302, {"Location": "https://www.example.com/logout"})
    r = client.get("https://example.com/")
    assert r.redirect_blocked == "https://www.example.com/logout"
    assert len(transport.calls) == 1


def test_redirect_to_host_resolving_private_is_blocked_at_hop(policy, transport):
    res = FakeResolver({"example.com": [PUBLIC_IP], "sneaky.example.com": ["169.254.169.254"]})
    c = ScopedClient(policy, transport=transport, resolver=res, limiter=RateLimiter(1000, 1000))
    transport.add("https://example.com/", 302, {"Location": "https://sneaky.example.com/latest/meta-data"})
    r = c.get("https://example.com/")
    assert r.redirect_blocked == "https://sneaky.example.com/latest/meta-data"
    assert len(transport.calls) == 1


def test_sensitive_headers_stripped_on_cross_origin_hop(client, transport):
    transport.add("https://example.com/", 302, {"Location": "https://api2.example.com/"})
    transport.add("https://api2.example.com/", body="x")
    client.get("https://example.com/", headers={"Cookie": "a=b", "Authorization": "Bearer secret-token"})
    first, second = transport.calls
    assert first["headers"]["Authorization"] == "Bearer secret-token" and first["headers"]["Cookie"] == "a=b"
    assert "Authorization" not in second["headers"] and "Cookie" not in second["headers"]
    assert second["headers"]["X-Bug-Bounty"] == "researcher"      # non-secret policy headers stay


def test_redirect_loop_capped(client, transport):
    transport.add("https://example.com/", 302, {"Location": "https://example.com/"})
    r = client.get("https://example.com/")
    assert r.redirect_blocked and len(transport.calls) == client.policy.max_redirects + 1


def test_follow_redirects_off(client, transport):
    transport.add("https://example.com/", 301, {"Location": "https://www.example.com/"})
    r = client.get("https://example.com/", follow_redirects=False)
    assert r.status == 301 and len(transport.calls) == 1


def test_tls_failure_not_bypassed_by_default(client, transport):
    transport.add_fn("https://example.com/", lambda *a: (_ for _ in ()).throw(TlsVerifyError("bad cert", "expired")))
    with pytest.raises(TlsVerifyError):
        client.get("https://example.com/")
    assert len(transport.calls) == 1


def test_tls_insecure_fallback_is_opt_in_and_drops_credentials(transport, resolver):
    c = ScopedClient(make_policy(tls_insecure_fallback=True), transport=transport, resolver=resolver,
                     limiter=RateLimiter(1000, 1000))

    def route(method, url, headers):
        if not hasattr(route, "n"):
            route.n = 1
            raise TlsVerifyError("bad cert", "self signed")
        return RawResponse(200, "OK", [], b"ok")
    transport.add_fn("https://example.com/", route)
    r = c.get("https://example.com/", headers={"Authorization": "Bearer secret-token"})
    assert r.status == 200 and r.tls_verified is False
    assert transport.calls[1]["verify"] is False and "Authorization" not in transport.calls[1]["headers"]


def test_network_error_wrapped(client, transport):
    transport.fail_hosts["example.com"] = RequestError("connection refused")
    with pytest.raises(RequestError):
        client.get("https://example.com/")


def test_dns_failure_is_request_error(policy, transport):
    c = ScopedClient(policy, transport=transport, resolver=FakeResolver({}), limiter=RateLimiter(1000, 1000))
    with pytest.raises(RequestError):
        c.get("https://nx.example.com/")


def test_tls_probe_goes_through_gate(client, transport):
    assert client.tls_probe("example.com").version == "TLSv1.3"
    with pytest.raises(ScopeViolation):
        client.tls_probe("evil.com")
    with pytest.raises(ScopeViolation):
        client.tls_probe("admin.example.com")


def test_rate_limiter_spacing():
    now = [0.0]
    sleeps = []

    def sleep(s):
        sleeps.append(round(s, 3))
        now[0] += s
    rl = RateLimiter(2.0, 1.0, clock=lambda: now[0], sleep=sleep)
    rl.wait("a")                  # immediate
    rl.wait("a")                  # per-host spacing = 1s
    rl.wait("b")                  # global spacing 0.5s after a's second slot
    assert sleeps == [1.0, 0.5]


def test_ip_literal_in_scope_checked(client, transport):
    transport.add("http://203.0.113.5/", body="hi")
    assert client.get("http://203.0.113.5/").status == 200
    with pytest.raises(ScopeViolation):
        client.get("http://203.0.113.201/")

import time

import pytest

from bug_bounty.client import RateLimiter, Resolver, ScopedClient
from bug_bounty.scope import PolicyError
from bug_bounty.testing import FakeResolver, FakeTransport
from bug_bounty.transport import RawResponse, RequestError
from conftest import PUBLIC_IP, make_policy

HTML = {"Content-Type": "text/html"}


def manual_clock():
    now = [0.0]
    sleeps = []

    def sleep(s):
        sleeps.append(round(s, 2))
        now[0] += s
    return sleep, sleeps


# --- retry / backoff -----------------------------------------------------------------------

def test_retries_on_503_then_succeeds():
    pol = make_policy(retry={"max_retries": 3, "backoff_base": 1.0, "backoff_max": 10})
    t = FakeTransport()
    calls = {"n": 0}

    def route(method, url, headers):
        calls["n"] += 1
        if calls["n"] < 3:
            return RawResponse(503, "Service Unavailable", [], b"busy")
        return RawResponse(200, "OK", [("Content-Type", "text/html")], b"ok")
    t.add_fn("https://example.com/", route)
    sleep, sleeps = manual_clock()
    c = ScopedClient(pol, transport=t, resolver=FakeResolver(default_ip=PUBLIC_IP), limiter=RateLimiter(1000, 1000), sleep=sleep)
    r = c.get("https://example.com/")
    assert r.status == 200 and calls["n"] == 3 and sleeps == [1.0, 2.0]       # exponential backoff


def test_gives_up_after_max_retries_and_returns_last_response():
    pol = make_policy(retry={"max_retries": 2})
    t = FakeTransport()
    t.add("https://example.com/", 503, body="down")
    sleep, sleeps = manual_clock()
    c = ScopedClient(pol, transport=t, resolver=FakeResolver(default_ip=PUBLIC_IP), limiter=RateLimiter(1000, 1000), sleep=sleep)
    r = c.get("https://example.com/")
    assert r.status == 503 and len(t.calls) == 3 and len(sleeps) == 2         # initial try + 2 retries


def test_retry_after_header_respected_and_capped():
    pol = make_policy(retry={"max_retries": 1, "backoff_max": 5})
    t = FakeTransport()

    def route(method, url, headers):
        if not hasattr(route, "hit"):
            route.hit = True
            return RawResponse(429, "Too Many Requests", [("Retry-After", "30")], b"")
        return RawResponse(200, "OK", [], b"ok")
    t.add_fn("https://example.com/", route)
    sleep, sleeps = manual_clock()
    c = ScopedClient(pol, transport=t, resolver=FakeResolver(default_ip=PUBLIC_IP), limiter=RateLimiter(1000, 1000), sleep=sleep)
    assert c.get("https://example.com/").status == 200 and sleeps == [5.0]    # 30s capped to backoff_max


def test_non_retryable_status_not_retried():
    pol = make_policy(retry={"max_retries": 3})
    t = FakeTransport()
    t.add("https://example.com/", 404, body="nope")
    sleep, sleeps = manual_clock()
    c = ScopedClient(pol, transport=t, resolver=FakeResolver(default_ip=PUBLIC_IP), limiter=RateLimiter(1000, 1000), sleep=sleep)
    assert c.get("https://example.com/").status == 404 and sleeps == [] and len(t.calls) == 1


def test_retry_statuses_customizable_and_bad_config_rejected():
    pol = make_policy(retry={"retry_statuses": [500]})
    assert 500 in pol.retry_statuses and 503 not in pol.retry_statuses
    with pytest.raises(PolicyError):
        make_policy(retry={"max_retries": -1})
    with pytest.raises(PolicyError):
        make_policy(retry={"bogus": 1})


# --- proxy -----------------------------------------------------------------------------------

def test_proxy_skips_dns_and_ip_pinning():
    pol = make_policy(proxy="http://127.0.0.1:8080")
    t = FakeTransport()
    t.add("https://example.com/", body="ok")
    res = FakeResolver(default_ip=PUBLIC_IP)
    c = ScopedClient(pol, transport=t, resolver=res, limiter=RateLimiter(1000, 1000))
    r = c.get("https://example.com/")
    assert r.status == 200 and res.calls == []                              # we never resolved it ourselves
    assert t.calls[0]["proxy"] == ("127.0.0.1", 8080)


def test_proxy_still_scope_gated():
    pol = make_policy(proxy="http://127.0.0.1:8080")
    t = FakeTransport()
    c = ScopedClient(pol, transport=t, resolver=FakeResolver(default_ip=PUBLIC_IP), limiter=RateLimiter(1000, 1000))
    from bug_bounty.scope import ScopeViolation
    with pytest.raises(ScopeViolation):
        c.get("https://evil.com/")
    assert t.calls == []


@pytest.mark.parametrize("bad", ["https://127.0.0.1:8080", "http://user:pass@127.0.0.1:8080", "not-a-url"])
def test_bad_proxy_url_rejected(bad):
    with pytest.raises(PolicyError):
        make_policy(proxy=bad)


# --- custom DNS servers --------------------------------------------------------------------

def test_dns_servers_validated():
    p = make_policy(dns_servers=["1.1.1.1", "8.8.8.8"])
    assert p.dns_servers == ("1.1.1.1", "8.8.8.8")
    with pytest.raises(PolicyError):
        make_policy(dns_servers=["not-an-ip"])


def test_resolver_uses_custom_nameservers(monkeypatch):
    calls = []

    class FakeAnswer:
        def __init__(self, addr):
            self.addr = addr

        def __str__(self):
            return self.addr

    class FakeDnsResolver:
        def __init__(self, configure=True):
            self.nameservers = []

        def resolve(self, host, rtype, lifetime=5.0):
            calls.append((host, rtype, tuple(self.nameservers)))
            if rtype == "A":
                return [FakeAnswer("10.9.8.7")]
            raise NoAnswer()

    class NoAnswer(Exception):
        pass

    import sys
    import types
    dns_mod = types.ModuleType("dns")
    resolver_mod = types.ModuleType("dns.resolver")
    exception_mod = types.ModuleType("dns.exception")
    resolver_mod.Resolver = FakeDnsResolver
    resolver_mod.NoAnswer = NoAnswer
    resolver_mod.NXDOMAIN = type("NXDOMAIN", (Exception,), {})

    class DNSException(Exception):
        pass
    exception_mod.DNSException = DNSException
    dns_mod.resolver = resolver_mod
    dns_mod.exception = exception_mod
    monkeypatch.setitem(sys.modules, "dns", dns_mod)
    monkeypatch.setitem(sys.modules, "dns.resolver", resolver_mod)
    monkeypatch.setitem(sys.modules, "dns.exception", exception_mod)

    r = Resolver(nameservers=("9.9.9.9",))
    assert r.resolve("example.com") == ["10.9.8.7"]
    assert calls[0] == ("example.com", "A", ("9.9.9.9",))


def test_resolver_without_dnspython_raises_clear_error_when_dns_servers_set(monkeypatch):
    import builtins
    real_import = builtins.__import__

    def blocked(name, *a, **kw):
        if name == "dns.resolver" or name.startswith("dns"):
            raise ImportError("no dns module")
        return real_import(name, *a, **kw)
    monkeypatch.setattr(builtins, "__import__", blocked)
    with pytest.raises(RequestError, match="dnspython"):
        Resolver(nameservers=("1.1.1.1",))

import json

import pytest

from bug_bounty.client import RateLimiter, ScopedClient
from bug_bounty.discovery import (CensysSource, Discovery, DnsBruteSource, SecurityTrailsSource, ShodanSource,
                           SourceError, VirusTotalSource)
from bug_bounty.scope import ScopeGate
from bug_bounty.store import Store
from bug_bounty.testing import FakeResolver
from conftest import PUBLIC_IP, make_policy


@pytest.fixture
def store():
    s = Store(":memory:")
    yield s
    s.close()


def make_discovery(policy, fetcher, sources, store):
    client = ScopedClient(policy, resolver=FakeResolver(default_ip=PUBLIC_IP), limiter=RateLimiter(1000, 1000))
    return Discovery(policy, ScopeGate(policy), client, store, 1, sources=sources, fetcher=fetcher, threads=2)


# --- API-key sources -------------------------------------------------------------------------

def test_virustotal_paginates_and_needs_key(policy, store, monkeypatch):
    monkeypatch.delenv("BUG_BOUNTY_VT_API_KEY", raising=False)
    d = make_discovery(policy, lambda u, headers=None: b"[]", [VirusTotalSource()], store)
    stats = d.collect()
    assert stats["source_errors"] and "BUG_BOUNTY_VT_API_KEY" in stats["source_errors"][0]

    monkeypatch.setenv("BUG_BOUNTY_VT_API_KEY", "vt-secret-key")
    seen_keys = []

    def fetcher(url, headers=None):
        seen_keys.append(headers.get("x-apikey"))
        if "cursor=next" in url:
            return json.dumps({"data": [{"id": "page2.example.com"}], "meta": {}}).encode()
        return json.dumps({"data": [{"id": "api.example.com"}], "meta": {"cursor": "next"}}).encode()
    d2 = make_discovery(policy, fetcher, [VirusTotalSource()], store)
    d2.collect()
    hosts = {a["value"] for a in store.assets("host")}
    assert {"api.example.com", "page2.example.com"} <= hosts
    assert seen_keys == ["vt-secret-key", "vt-secret-key"]


def test_securitytrails_and_shodan_and_censys(policy, store, monkeypatch):
    monkeypatch.setenv("BUG_BOUNTY_SECURITYTRAILS_API_KEY", "st-key")
    monkeypatch.setenv("BUG_BOUNTY_SHODAN_API_KEY", "shodan-key")
    monkeypatch.setenv("BUG_BOUNTY_CENSYS_API_KEY", "censys-key")

    def st_fetch(url, headers=None):
        assert headers["APIKEY"] == "st-key"
        return json.dumps({"subdomains": ["api", "www"]}).encode()
    d = make_discovery(policy, st_fetch, [SecurityTrailsSource()], store)
    d.collect()
    assert {"api.example.com", "www.example.com"} <= {a["value"] for a in store.assets("host")}

    def shodan_fetch(url, headers=None):
        assert "key=shodan-key" in url
        return json.dumps({"subdomains": ["vpn"], "data": [{"subdomain": "vpn", "port": 8443}]}).encode()
    store2 = Store(":memory:")
    wide_policy = make_policy(allowed_ports=[80, 443, 8443])
    d2 = make_discovery(wide_policy, shodan_fetch, [ShodanSource()], store2)
    d2.collect()
    assert "https://vpn.example.com:8443/" in {a["value"] for a in store2.assets("url")}

    def censys_fetch(url, headers=None):
        assert headers["Authorization"] == "Bearer censys-key"
        return json.dumps({"result": {"hits": [{"names": ["cert.example.com", "*.example.com"]}]}}).encode()
    store3 = Store(":memory:")
    d3 = make_discovery(policy, censys_fetch, [CensysSource()], store3)
    d3.collect()
    assert "cert.example.com" in {a["value"] for a in store3.assets("host")}


def test_api_source_errors_dont_leak_the_key(policy, store, monkeypatch):
    monkeypatch.setenv("BUG_BOUNTY_VT_API_KEY", "super-secret-vt-key")

    def fetcher(url, headers=None):
        raise SourceError("401 Unauthorized")
    d = make_discovery(policy, fetcher, [VirusTotalSource()], store)
    stats = d.collect()
    assert "super-secret-vt-key" not in json.dumps(stats)


# --- DNS brute force -------------------------------------------------------------------------

def test_bruteforce_only_yields_names_that_resolve(policy, store):
    # "admin.example.com" is deliberately NOT used here: the default policy fixture lists it
    # in out_of_scope, so it would be dropped at ingestion regardless of DNS resolution.
    res = FakeResolver(default_ip=PUBLIC_IP, nxdomain={"www.example.com", "app.example.com"})
    client = ScopedClient(policy, resolver=res, limiter=RateLimiter(1000, 1000))
    src = DnsBruteSource(resolver=res, words=("www", "app", "api", "portal"))
    d = Discovery(policy, ScopeGate(policy), client, store, 1, sources=[src], fetcher=lambda u, headers=None: b"[]", threads=2)
    d.collect()
    hosts = {a["value"] for a in store.assets("host")}
    assert "api.example.com" in hosts and "portal.example.com" in hosts
    assert "www.example.com" not in hosts and "app.example.com" not in hosts


def test_bruteforce_needs_a_real_resolver(policy, store):
    class NoResolves:
        def resolve(self, host):
            return [PUBLIC_IP]
    client = ScopedClient(policy, resolver=NoResolves(), limiter=RateLimiter(1000, 1000))
    d = Discovery(policy, ScopeGate(policy), client, store, 1, sources=[DnsBruteSource(resolver=NoResolves())],
                 fetcher=lambda u, headers=None: b"[]", threads=1)
    stats = d.collect()
    assert stats["source_errors"] and "resolver" in stats["source_errors"][0]


def test_bruteforce_custom_wordlist_from_policy(tmp_path, store):
    wl = tmp_path / "words.txt"
    wl.write_text("mail\nvpn\n# comment\nAPI\n")
    from bug_bounty.scope import Policy
    pol = Policy.from_dict({"program": "p", "in_scope": ["example.com", "*.example.com"], "brute_wordlist": "words.txt"},
                           base_dir=tmp_path)
    assert pol.brute_wordlist == ("mail", "vpn", "api")
    res = FakeResolver(default_ip=PUBLIC_IP, nxdomain={"mail.example.com", "vpn.example.com"})
    client = ScopedClient(pol, resolver=res, limiter=RateLimiter(1000, 1000))
    src = DnsBruteSource(resolver=res, words=pol.brute_wordlist)
    d = Discovery(pol, ScopeGate(pol), client, store, 1, sources=[src], fetcher=lambda u, headers=None: b"[]", threads=2)
    d.collect()
    assert {a["value"] for a in store.assets("host")} & {"mail.example.com", "vpn.example.com"} == set()
    assert "api.example.com" in {a["value"] for a in store.assets("host")}


def test_bruteforce_never_sends_http_only_dns(policy, store):
    res = FakeResolver(default_ip=PUBLIC_IP)
    calls = []
    real = res.resolves
    res.resolves = lambda n: (calls.append(n) or real(n))
    client = ScopedClient(policy, resolver=res, limiter=RateLimiter(1000, 1000))
    src = DnsBruteSource(resolver=res, words=("www", "api"))
    d = Discovery(policy, ScopeGate(policy), client, store, 1, sources=[src], fetcher=lambda u, headers=None: b"[]", threads=2)
    d.collect()
    assert set(calls) == {"www.example.com", "api.example.com"}

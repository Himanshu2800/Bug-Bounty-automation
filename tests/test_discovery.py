import json

import pytest

from bug_bounty.client import RateLimiter, ScopedClient
from bug_bounty.discovery import (CrtShSource, Discovery, FileSource, SourceError, WaybackSource, build_probe,
                           probe_signature)
from bug_bounty.scope import ScopeGate
from bug_bounty.store import Store
from bug_bounty.testing import FakeResolver
from bug_bounty.transport import RequestError
from conftest import make_policy


def simple():
    """Policy without the path-restricted partner rule, so probe counts are easy to reason about."""
    return make_policy(in_scope=["example.com", "*.example.com"])


def crt_payload(*names):
    return json.dumps([{"name_value": "\n".join(names)}]).encode()


def wayback_payload(*urls):
    return json.dumps([["original"]] + [[u] for u in urls]).encode()


@pytest.fixture
def store():
    s = Store(":memory:")
    yield s
    s.close()


def make_discovery(policy, client, store, fetcher, sources, run_id=1):
    return Discovery(policy, ScopeGate(policy), client, store, run_id, sources=sources, fetcher=fetcher, threads=2)


def test_passive_results_are_scope_filtered(policy, client, store):
    def fetcher(url):
        if "crt.sh" in url:
            return crt_payload("www.example.com", "api.example.com", "admin.example.com",
                               "a.internal.example.com", "*.example.com", "evil.com", "example.com.evil.com")
        return wayback_payload("https://www.example.com/a?id=1&x=2", "https://www.example.com/a?x=9&id=8",
                               "https://www.example.com/logout", "https://evil.com/x", "ftp://example.com/")
    d = make_discovery(policy, client, store, fetcher, [CrtShSource(), WaybackSource()])
    stats = d.collect()
    hosts = {a["value"] for a in store.assets("host")}
    assert hosts == {"example.com", "www.example.com", "api.example.com", "api.partner.io"}   # partner host is seeded by policy
    urls = [a["value"] for a in store.assets("url")]
    assert urls == ["https://www.example.com/a?id=&x="]          # deduped by param names; logout dropped
    assert stats["dropped_out_of_scope"] >= 5 and "admin.example.com" in stats["dropped_samples"]


def test_source_failure_does_not_abort(policy, client, store):
    def fetcher(url):
        if "crt.sh" in url:
            raise SourceError("boom")
        return wayback_payload("https://www.example.com/p")
    d = make_discovery(policy, client, store, fetcher, [CrtShSource(), WaybackSource()])
    stats = d.collect()
    assert stats["source_errors"] and "www.example.com" in {a["value"] for a in store.assets("host")}


def test_file_seeds(policy, client, store, tmp_path):
    f = tmp_path / "seeds.txt"
    f.write_text("# comment\nstaging.example.com\nhttps://www.example.com/x?y=1\nevil.org\n")
    d = make_discovery(policy, client, store, lambda u: b"[]", [FileSource(f)])
    d.collect()
    hosts = {a["value"] for a in store.assets("host")}
    assert {"staging.example.com", "www.example.com"} <= hosts and "evil.org" not in hosts


def test_historical_url_cap(client, store):
    policy = make_policy(max_historical_urls=2)
    d = make_discovery(policy, client, store, lambda u: wayback_payload(*[f"https://www.example.com/p{i}" for i in range(10)]),
                       [WaybackSource()])
    d.collect()
    assert len(store.assets("url")) == 2


def test_probe_and_change_tracking(transport, resolver, store):
    policy = simple()
    client = ScopedClient(policy, transport=transport, resolver=resolver, limiter=RateLimiter(1000, 1000))
    transport.add("https://example.com/", headers={"Server": "nginx", "Content-Type": "text/html"}, body="<title>Home</title>")
    transport.add("http://example.com/", 301, {"Location": "https://example.com/"})
    d = make_discovery(policy, client, store, lambda u: b"[]", [])
    d.collect()
    recs = list(d.probe())
    by_url = {r["url"]: r for r in recs}
    assert set(by_url) == {"https://example.com/", "http://example.com/"} and all(r["new"] for r in recs)
    assert by_url["https://example.com/"]["probe"]["title"] == "Home"
    assert by_url["http://example.com/"]["probe"]["final_url"] == "https://example.com/"

    # second run, nothing changed
    d2 = make_discovery(policy, client, store, lambda u: b"[]", [], run_id=2)
    d2.collect()
    recs2 = list(d2.probe())
    assert not any(r["new"] or r["changed"] for r in recs2)

    # page changes
    transport.add("https://example.com/", headers={"Server": "nginx", "Content-Type": "text/html"}, body="<title>Admin Login</title>")
    d3 = make_discovery(policy, client, store, lambda u: b"[]", [], run_id=3)
    d3.collect()
    recs3 = {r["url"]: r for r in d3.probe()}
    # the http service redirects to the https page, so both observe the change
    assert recs3["https://example.com/"]["changed"] and recs3["http://example.com/"]["changed"]
    assert [e["event"] for e in store.events(3)] == ["changed", "changed"]


def test_dead_and_denied_hosts_not_stored_as_live(transport, store):
    policy = simple()
    res = FakeResolver({"example.com": ["93.184.216.34"], "www.example.com": ["10.0.0.5"], "api.example.com": ["93.184.216.35"]})
    client = ScopedClient(policy, transport=transport, resolver=res, limiter=RateLimiter(1000, 1000))
    transport.add("https://example.com/", body="ok")
    transport.fail_hosts["api.example.com"] = RequestError("refused")
    d = make_discovery(policy, client, store, lambda u: b"[]", [])
    d.collect(extra_seeds=["www.example.com", "api.example.com"])
    list(d.probe())
    live = [a["value"] for a in store.assets("service", live=True)]
    assert live == ["http://example.com/", "https://example.com/"]    # a 404 is still a live service
    assert d.stats["probe"]["denied"] == 2          # www.* resolves to RFC1918
    assert "https://api.example.com/" not in live
    assert all(c["ip"] != "10.0.0.5" for c in transport.calls)       # never connected to the private IP


def test_went_dark_and_reappeared(transport, resolver, store):
    policy = simple()
    client = ScopedClient(policy, transport=transport, resolver=resolver, limiter=RateLimiter(1000, 1000))
    transport.add("https://example.com/", body="ok")
    d = make_discovery(policy, client, store, lambda u: b"[]", [], run_id=1)
    d.collect()
    list(d.probe())
    transport.fail_hosts["example.com"] = RequestError("down")
    d2 = make_discovery(policy, client, store, lambda u: b"[]", [], run_id=2)
    d2.collect()
    list(d2.probe())
    assert store.get_asset("service", "https://example.com/")["live"] == 0
    del transport.fail_hosts["example.com"]
    d3 = make_discovery(policy, client, store, lambda u: b"[]", [], run_id=3)
    d3.collect()
    recs = list(d3.probe())
    assert [r["reappeared"] for r in recs if r["url"] == "https://example.com/"] == [True]


def test_pending_tracks_stage_hashes(transport, resolver, store):
    policy = simple()
    client = ScopedClient(policy, transport=transport, resolver=resolver, limiter=RateLimiter(1000, 1000))
    transport.add("https://example.com/", body="ok")
    d = make_discovery(policy, client, store, lambda u: b"[]", [])
    d.collect()
    list(d.probe())
    both = ["http://example.com/", "https://example.com/"]
    assert [a["value"] for a in store.pending_services("fingerprint")] == both
    for v in both:
        store.save_fingerprint(v, {"tech": []}, [], 0)
    assert store.pending_services("fingerprint") == []
    assert [a["value"] for a in store.pending_services("checks")] == both
    for v in both:
        store.mark_checked(v)
    assert store.pending_services("checks") == []


def test_signature_ignores_volatile_headers(client, transport):
    transport.add("https://example.com/", headers=[("Server", "x"), ("Date", "now"), ("Set-Cookie", "sid=1; Path=/")], body="<title>T</title>1")
    a = build_probe(client.get("https://example.com/"), "https://example.com/")
    transport.add("https://example.com/", headers=[("Server", "x"), ("Date", "later"), ("Set-Cookie", "sid=2; Path=/")], body="<title>T</title>2")
    b = build_probe(client.get("https://example.com/"), "https://example.com/")
    assert probe_signature(a) == probe_signature(b)


def test_path_restricted_program_is_probed_at_allowed_prefix(policy, transport, store):
    res = FakeResolver({"api.partner.io": ["93.184.216.40"]})
    client = ScopedClient(policy, transport=transport, resolver=res, limiter=RateLimiter(1000, 1000))
    transport.add("https://api.partner.io/v1/", body="{}", headers={"Content-Type": "application/json"})
    d = make_discovery(policy, client, store, lambda u: b"[]", [])
    d.collect()
    recs = list(d.probe())
    assert [r["url"] for r in recs if r["host"] == "api.partner.io"] == ["https://api.partner.io/v1/"]
    assert "https://api.partner.io/" not in transport.urls()            # root is out of scope; never requested
    assert {r["url"] for r in recs} >= {"https://api.partner.io/v1/"}

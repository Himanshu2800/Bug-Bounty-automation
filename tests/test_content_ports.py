import pytest

from bug_bounty.checks import COMMON_PATHS, CheckContext, run_checks
from bug_bounty.client import RateLimiter, ScopedClient
from bug_bounty.discovery import Discovery, build_probe
from bug_bounty.scope import Policy, PolicyError, ScopeGate, load_policy
from bug_bounty.store import Store
from bug_bounty.testing import FakeResolver, FakeTransport
from conftest import PUBLIC_IP, make_policy

HTML = {"Content-Type": "text/html"}


def ctx_for(policy, transport, url="https://example.com/"):
    c = ScopedClient(policy, transport=transport, resolver=FakeResolver(default_ip=PUBLIC_IP), limiter=RateLimiter(1000, 1000))
    rec = {"url": url, "host": "example.com", "scheme": "https", "port": 443,
           "probe": build_probe(c.get(url), url), "fingerprint": {}}
    return CheckContext(c, Store(":memory:"), 1, policy, rec)


def site():
    t = FakeTransport()
    t.add("https://example.com/", headers=HTML, body="<title>Home</title>")
    return t


def test_discovers_real_paths_and_ignores_404s():
    t = site()
    t.add("https://example.com/admin", headers=HTML, body="<title>Admin Console</title>" + "x" * 300)
    t.add("https://example.com/backup", 403, headers=HTML, body="forbidden")
    t.add("https://example.com/api", headers={"Content-Type": "application/json"}, body='{"v":1}')
    t.add("https://example.com/docs", 301, {"Location": "https://example.com/docs/"})
    f = run_checks(ctx_for(make_policy(), t), ("content",))
    got = {x.key_detail for x in f}
    assert got == {"/admin|200", "/backup|403", "/api|200", "/docs|301"}
    admin = next(x for x in f if x.key_detail == "/admin|200")
    assert admin.severity == "low" and not admin.low_signal
    assert next(x for x in f if x.key_detail == "/api|200").low_signal
    assert next(x for x in f if x.key_detail == "/docs|301").title.endswith("exists (directory redirect)")
    assert all(x.evidence_ids and x.reproduction[0].startswith("curl") for x in f)


def test_spa_catch_all_and_login_redirect_produce_nothing():
    from bug_bounty.transport import RawResponse
    spa = "<html><title>App</title><div id=root></div></html>"

    class CatchAll(FakeTransport):                                  # a real SPA answers 200 index.html for every path
        def request(self, method, scheme, host, port, ip, target, headers, timeout, max_body, verify=True, proxy=None):
            return RawResponse(200, "OK", [("Content-Type", "text/html")], spa.encode())
    assert run_checks(ctx_for(make_policy(), CatchAll()), ("content",)) == []

    # every unknown path redirects to /login: same Location as the random-path baseline

    class Redirecting(FakeTransport):
        def request(self, method, scheme, host, port, ip, target, headers, timeout, max_body, verify=True, proxy=None):
            if target == "/":
                return RawResponse(200, "OK", [("Content-Type", "text/html")], b"<title>Home</title>")
            return RawResponse(302, "Found", [("Location", "https://example.com/login")], b"")
    assert run_checks(ctx_for(make_policy(), Redirecting()), ("content",)) == []


def test_destructive_looking_paths_never_requested_even_from_wordlist(tmp_path):
    wl = tmp_path / "words.txt"
    wl.write_text("admin\n/logout\n/account/delete\n/reset-password\n/api/users/revoke\n# comment\n/status\n")
    pol_file = tmp_path / "p.json"
    pol_file.write_text('{"program":"p","in_scope":["example.com"],"content_wordlist":"words.txt"}')
    pol = load_policy(pol_file)
    assert pol.content_paths == ("/admin", "/logout", "/account/delete", "/reset-password", "/api/users/revoke", "/status")
    t = site()
    run_checks(ctx_for(pol, t), ("content",))
    paths = {u.split("example.com")[1] for u in t.urls()}
    assert {"/admin", "/status"} <= paths
    assert not any(k in p for p in paths for k in ("logout", "delete", "reset", "revoke"))


def test_request_cap_and_opt_in():
    t = site()
    ctx = ctx_for(make_policy(content_max_requests=10), t)
    before = len(t.calls)
    run_checks(ctx, ("content",))
    assert len(t.calls) - before == 2 + 10                         # two baselines + capped wordlist
    t2 = site()
    ctx2 = ctx_for(make_policy(), t2)
    before = len(t2.calls)
    run_checks(ctx2)                                               # default check set: no content discovery
    assert not any("/bug-bounty-" in u or "/phpmyadmin" in u for u in t2.urls())


def test_stops_when_host_stops_answering():
    from bug_bounty.transport import RequestError

    class Dying(FakeTransport):
        n = 0

        def request(self, method, scheme, host, port, ip, target, headers, timeout, max_body, verify=True, proxy=None):
            Dying.n += 1
            if Dying.n > 6:
                raise RequestError("reset")
            return super().request(method, scheme, host, port, ip, target, headers, timeout, max_body, verify, proxy)
    t = Dying()
    t.add("https://example.com/", headers=HTML, body="x")
    run_checks(ctx_for(make_policy(), t), ("content",))
    assert Dying.n <= 6 + 10 + 1


@pytest.mark.parametrize("bad", ["../etc/passwd", "/a b", "/x\\y"])
def test_bad_wordlist_entries_rejected(tmp_path, bad):
    (tmp_path / "w.txt").write_text(bad + "\n")
    with pytest.raises(PolicyError):
        Policy.from_dict({"program": "p", "in_scope": ["example.com"], "content_wordlist": "w.txt"}, base_dir=tmp_path)
    with pytest.raises(PolicyError):
        Policy.from_dict({"program": "p", "in_scope": ["example.com"], "content_wordlist": "missing.txt"}, base_dir=tmp_path)


# --- extended ports ----------------------------------------------------------------------------

def test_extended_ports_alias_expands_and_allows():
    p = make_policy(in_scope=["example.com"], probe_ports="extended")
    assert {8080, 8443, 3000} <= set(p.probe_ports) and set(p.probe_ports) <= set(p.allowed_ports)
    g = ScopeGate(p)
    assert g.check_url("http://example.com:8080/").allowed and not g.check_url("http://example.com:22/").allowed
    assert not ScopeGate(make_policy(in_scope=["example.com"])).check_url("http://example.com:8080/").allowed   # off by default
    with pytest.raises(PolicyError):
        make_policy(probe_ports="everything")


def test_discovery_probes_extended_ports_with_right_scheme():
    p = make_policy(in_scope=["example.com"], probe_ports="extended", out_of_scope=[])
    t = FakeTransport()
    t.add("http://example.com:8080/", headers=HTML, body="<title>alt</title>")
    t.add("https://example.com:8443/", headers=HTML, body="<title>alt-tls</title>")
    c = ScopedClient(p, transport=t, resolver=FakeResolver(default_ip=PUBLIC_IP), limiter=RateLimiter(1000, 1000))
    st = Store(":memory:")
    d = Discovery(p, ScopeGate(p), c, st, 1, sources=[], fetcher=lambda u: b"[]", threads=2)
    d.collect()
    urls = {r["url"] for r in d.probe()}
    assert {"http://example.com:8080/", "https://example.com:8443/", "https://example.com/", "http://example.com/"} <= urls
    assert "https://example.com:8080/" not in t.urls()

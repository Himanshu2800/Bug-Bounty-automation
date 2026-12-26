import json

import pytest

from bug_bounty.checks import CheckContext, run_checks
from bug_bounty.client import RateLimiter, ScopedClient
from bug_bounty.discovery import build_probe
from bug_bounty.pipeline import Pipeline
from bug_bounty.scope import Policy, PolicyError
from bug_bounty.store import Store
from bug_bounty.testing import FakeResolver, FakeTransport
from conftest import PUBLIC_IP, make_policy

TOKEN = "tok_live_9f8e7d6c5b4a39281706"
APIKEY = "key_5a4b3c2d1e0f9a8b7c6d"
AUTH = [{"hosts": ["api.example.com"], "headers": {"Authorization": "Bearer ${BUG_BOUNTY_TOKEN}", "X-Api-Key": "${BUG_BOUNTY_KEY}"}}]


@pytest.fixture(autouse=True)
def env(monkeypatch):
    monkeypatch.setenv("BUG_BOUNTY_TOKEN", TOKEN)
    monkeypatch.setenv("BUG_BOUNTY_KEY", APIKEY)


def mk(**over):
    pol = make_policy(in_scope=["example.com", "*.example.com"], auth=AUTH, **over)
    t = FakeTransport()
    c = ScopedClient(pol, transport=t, resolver=FakeResolver(default_ip=PUBLIC_IP), limiter=RateLimiter(1000, 1000))
    return pol, t, c


def test_credentials_only_reach_the_named_host():
    _, t, c = mk()
    t.add("https://api.example.com/", body="x")
    t.add("https://www.example.com/", body="x")
    c.get("https://api.example.com/")
    c.get("https://www.example.com/")
    api, www = t.calls
    assert api["headers"]["Authorization"] == f"Bearer {TOKEN}" and api["headers"]["X-Api-Key"] == APIKEY
    assert "Authorization" not in www["headers"] and "X-Api-Key" not in www["headers"]


def test_never_sent_over_cleartext_http_unless_allowed():
    _, t, c = mk()
    t.add("http://api.example.com/", body="x")
    c.get("http://api.example.com/")
    assert "Authorization" not in t.calls[0]["headers"]
    pol = make_policy(in_scope=["example.com", "*.example.com"], auth=[{**AUTH[0], "allow_http": True}])
    t2 = FakeTransport().add("http://api.example.com/", body="x")
    c2 = ScopedClient(pol, transport=t2, resolver=FakeResolver(default_ip=PUBLIC_IP), limiter=RateLimiter(1000, 1000))
    c2.get("http://api.example.com/")
    assert t2.calls[0]["headers"]["Authorization"] == f"Bearer {TOKEN}"


def test_redirect_to_other_host_drops_credentials_and_back_restores():
    _, t, c = mk()
    t.add("https://api.example.com/", 302, {"Location": "https://www.example.com/x"})
    t.add("https://www.example.com/x", 302, {"Location": "https://api.example.com/y"})
    t.add("https://api.example.com/y", body="ok")
    c.get("https://api.example.com/", headers={"Cookie": "per-call=1"})
    a, b, d = t.calls
    assert "Authorization" in a["headers"] and a["headers"]["Cookie"] == "per-call=1"
    assert "Authorization" not in b["headers"] and "X-Api-Key" not in b["headers"] and "Cookie" not in b["headers"]
    assert d["headers"]["Authorization"] == f"Bearer {TOKEN}" and "Cookie" not in d["headers"]


def test_custom_credential_headers_redacted_in_evidence_and_repr():
    pol, t, c = mk()
    t.add("https://api.example.com/", body="x")
    r = c.get("https://api.example.com/")
    assert APIKEY not in r.request_text and TOKEN not in r.request_text
    assert "X-Api-Key: <redacted>" in r.request_text
    assert TOKEN not in repr(pol) and APIKEY not in repr(pol) and TOKEN not in json.dumps(pol.raw)


def test_insecure_fallback_drops_host_credentials():
    from bug_bounty.transport import RawResponse, TlsVerifyError
    pol = make_policy(in_scope=["example.com", "*.example.com"], auth=AUTH, tls_insecure_fallback=True)
    t = FakeTransport()
    state = {"n": 0}

    def route(method, url, headers):
        state["n"] += 1
        if state["n"] == 1:
            raise TlsVerifyError("bad", "self signed")
        return RawResponse(200, "OK", [], b"ok")
    t.add_fn("https://api.example.com/", route)
    c = ScopedClient(pol, transport=t, resolver=FakeResolver(default_ip=PUBLIC_IP), limiter=RateLimiter(1000, 1000))
    r = c.get("https://api.example.com/")
    assert r.tls_verified is False and t.calls[0]["headers"]["Authorization"]
    assert "Authorization" not in t.calls[1]["headers"] and "X-Api-Key" not in t.calls[1]["headers"]


def test_repro_commands_show_placeholder_not_value():
    pol, t, c = mk()
    t.add("https://api.example.com/", headers={"Content-Type": "text/html"}, body="<title>x</title>")
    resp = c.get("https://api.example.com/")
    rec = {"url": "https://api.example.com/", "host": "api.example.com", "scheme": "https", "port": 443,
           "probe": build_probe(resp, "https://api.example.com/")}
    f = run_checks(CheckContext(c, Store(":memory:"), 1, pol, rec), ("headers",))
    cmd = f[0].reproduction[0]
    assert "<your-credential>" in cmd and TOKEN not in cmd and APIKEY not in cmd


def test_full_run_leaves_no_credential_anywhere_on_disk(tmp_path):
    pol = make_policy(in_scope=["example.com", "*.example.com"], auth=AUTH)
    t = FakeTransport()
    t.add("https://api.example.com/", headers={"Content-Type": "text/html"}, body="<title>API</title>")
    p = Pipeline(pol, tmp_path, transport=t, resolver=FakeResolver(default_ip=PUBLIC_IP), fetcher=lambda u: b"[]",
                 log=lambda m: None, limiter=RateLimiter(1000, 1000))
    seeds = tmp_path / "s.txt"
    seeds.write_text("api.example.com\n")
    p.run(passive=[], seeds=str(seeds))
    p.close()
    assert any(c["headers"].get("Authorization") for c in t.calls)            # the credential was used...
    blob = b"".join(f.read_bytes() for f in tmp_path.rglob("*") if f.is_file())
    assert TOKEN.encode() not in blob and APIKEY.encode() not in blob          # ...and never persisted


def test_missing_env_var_and_bad_blocks_rejected(monkeypatch):
    monkeypatch.delenv("BUG_BOUNTY_TOKEN")
    with pytest.raises(PolicyError, match="BUG_BOUNTY_TOKEN"):
        make_policy(auth=AUTH)
    bad = [{"hosts": ["10.0.0.0/8"], "headers": {"A": "b"}}, {"hosts": ["a.example.com/x"], "headers": {"A": "b"}},
           {"hosts": [], "headers": {"A": "b"}}, {"hosts": ["a.example.com"], "headers": {}},
           {"hosts": ["a.example.com"], "headers": {"Host": "evil"}}, {"hosts": ["a.example.com"], "headers": {"A": "b"}, "x": 1}]
    monkeypatch.setenv("BUG_BOUNTY_TOKEN", "x")
    for blk in bad:
        with pytest.raises(PolicyError):
            make_policy(auth=[blk])

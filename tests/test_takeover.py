import pytest

from bug_bounty.client import RateLimiter, ScopedClient
from bug_bounty.pipeline import Pipeline
from bug_bounty.scope import ScopeGate
from bug_bounty.store import Store
from bug_bounty.takeover import analyze_host, provider_for
from bug_bounty.testing import FakeResolver, FakeTransport
from conftest import PUBLIC_IP, make_policy

GH = "There isn't a GitHub Pages site here."


def setup(cnames, nx=()):
    policy = make_policy(in_scope=["example.com", "*.example.com"], out_of_scope=["admin.example.com"])
    t = FakeTransport()
    r = FakeResolver(default_ip=PUBLIC_IP, cnames=cnames, nxdomain=nx)
    c = ScopedClient(policy, transport=t, resolver=r, limiter=RateLimiter(1000, 1000))
    return policy, t, c, Store(":memory:")


def run(host, c, store):
    return analyze_host(host, c, ScopeGate(c.policy), store, 1)


def test_dangling_cname_to_claimable_provider():
    _, t, c, st = setup({"blog.example.com": ["old-blog.github.io"]}, nx={"old-blog.github.io"})
    [f] = run("blog.example.com", c, st)
    assert f.category == "takeover.dangling-cname" and f.severity == "high" and f.confidence == "medium"
    assert "GitHub Pages" in f.title and t.calls == []                    # no HTTP needed for a dangling target
    assert "NXDOMAIN" in st.get_evidence(f.evidence_ids)[0]["body_snippet"]


def test_dangling_cname_unknown_provider_is_low_confidence():
    _, _, c, st = setup({"a.example.com": ["gone.internal-corp.net"]}, nx={"gone.internal-corp.net"})
    [f] = run("a.example.com", c, st)
    assert f.severity == "medium" and f.confidence == "low"


def test_unclaimed_page_detected_via_scoped_request():
    _, t, c, st = setup({"docs.example.com": ["acme.github.io"]})
    t.add("https://docs.example.com/", 404, headers={"Content-Type": "text/html"}, body=f"<html>{GH}</html>")
    [f] = run("docs.example.com", c, st)
    assert f.category == "takeover.unclaimed-service" and f.confidence == "high" and len(f.evidence_ids) == 2
    assert t.urls() == ["https://docs.example.com/"]


def test_claimed_service_not_flagged():
    _, t, c, st = setup({"docs.example.com": ["acme.github.io"]})
    t.add("https://docs.example.com/", body="<title>Acme docs</title>")
    t.add("http://docs.example.com/", body="<title>Acme docs</title>")
    assert run("docs.example.com", c, st) == []


def test_no_cname_and_s3_signature():
    _, t, c, st = setup({"files.example.com": ["bucket.s3.amazonaws.com"]})
    assert run("www.example.com", c, st) == []
    t.add("https://files.example.com/", 404, body="<Error><Code>NoSuchBucket</Code></Error>")
    [f] = run("files.example.com", c, st)
    assert "Amazon S3" in f.title


def test_provider_matching_prefers_final_target():
    assert provider_for(["x.cdn.example.net", "foo.herokuapp.com"]).name == "Heroku"
    assert provider_for(["something.else.io"]) is None


def test_stage_runs_only_in_scope_hosts_and_dedups(tmp_path):
    import json
    policy = make_policy(in_scope=["example.com", "*.example.com"], out_of_scope=["admin.example.com"])
    t = FakeTransport()
    res = FakeResolver(default_ip=PUBLIC_IP, cnames={"blog.example.com": ["old.github.io"], "admin.example.com": ["x.github.io"]},
                       nxdomain={"old.github.io", "x.github.io"})
    seeds = tmp_path / "seeds.txt"
    seeds.write_text("blog.example.com\nadmin.example.com\n")
    p = Pipeline(policy, tmp_path / "w", transport=t, resolver=res, fetcher=lambda u: b"[]", log=lambda m: None,
                 limiter=RateLimiter(1000, 1000), threads=2)
    s1 = p.run(stages=["discover", "takeover"], passive=[], seeds=str(seeds))
    assert s1["takeover"]["findings"] == 1 and s1["takeover"]["new_findings"] == 1       # admin.* is out of scope
    s2 = p.run(stages=["takeover"])
    assert s2["takeover"]["findings"] == 1 and s2["takeover"]["new_findings"] == 0       # re-detected, not duplicated
    assert [f["category"] for f in p.store.findings()] == ["takeover.dangling-cname"]
    p.close()


def test_stage_skips_cleanly_without_cname_support(tmp_path):
    class NoCname:
        def resolve(self, host):
            return [PUBLIC_IP]
    p = Pipeline(make_policy(in_scope=["example.com"]), tmp_path / "w", transport=FakeTransport(), resolver=NoCname(),
                 fetcher=lambda u: b"[]", log=lambda m: None, limiter=RateLimiter(1000, 1000))
    s = p.run(stages=["discover", "takeover"], passive=[])
    assert "skipped" in s["takeover"]
    p.close()

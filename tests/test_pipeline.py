import json

import pytest

from bug_bounty.client import RateLimiter
from bug_bounty.cli import main as cli_main
from bug_bounty.pipeline import Pipeline
from bug_bounty.testing import FakeResolver, FakeTransport
from bug_bounty.transport import RawResponse
from conftest import PUBLIC_IP, make_policy

HTML = {"Content-Type": "text/html"}


def crt(*names):
    return json.dumps([{"name_value": "\n".join(names)}]).encode()


def fetcher(url):
    if "crt.sh" in url:
        return crt("example.com", "www.example.com", "admin.example.com", "x.internal.example.com", "evil.com")
    return json.dumps([["original"], ["https://example.com/admin/?id=1"], ["https://evil.com/x"]]).encode()


def cors_route(method, url, headers):
    o = headers.get("Origin")
    h = [("Content-Type", "application/json")]
    if o:
        h += [("Access-Control-Allow-Origin", o), ("Access-Control-Allow-Credentials", "true")]
    return RawResponse(200, "OK", h, b'{"user":"me"}')


def build_site(title="Home") -> FakeTransport:
    t = FakeTransport()
    t.add("https://example.com/", headers=[("Content-Type", "text/html"), ("Server", "nginx/1.18.0"),
                                           ("Set-Cookie", "PHPSESSID=abc123; Path=/")],
          body=f'<title>{title}</title><script src="/app.js"></script>')
    t.add("http://example.com/", 301, {"Location": "https://example.com/"})
    t.add("https://example.com/app.js", headers={"Content-Type": "application/javascript"}, body='fetch("/api/me")')
    t.add_fn("https://example.com/api/me", cors_route)
    t.add("https://example.com/.git/HEAD", headers={"Content-Type": "text/plain"}, body="ref: refs/heads/main\n")
    t.add("https://www.example.com/", headers=HTML, body="<title>WWW</title>")
    t.add("http://www.example.com/", 301, {"Location": "https://www.example.com/"})
    for bad in ["https://admin.example.com/", "https://evil.com/", "https://x.internal.example.com/"]:
        t.add(bad, body="SHOULD NEVER BE REQUESTED")
    return t


def make_pipe(tmp_path, transport, **kw):
    policy = kw.pop("policy", None) or make_policy(in_scope=["example.com", "*.example.com"],
                                                   out_of_scope=["admin.example.com", "*.internal.example.com"])
    return Pipeline(policy, tmp_path, transport=transport, resolver=FakeResolver(default_ip=PUBLIC_IP),
                    fetcher=fetcher, log=lambda m: None, limiter=RateLimiter(1000, 1000), threads=2)


def test_end_to_end_run(tmp_path):
    t = build_site()
    p = make_pipe(tmp_path, t)
    stats = p.run()
    # scope: out-of-scope hosts never requested
    assert not any(h in u for u in t.urls() for h in ("admin.example.com", "evil.com", "internal.example.com"))
    assert stats["discover"]["dropped_out_of_scope"] >= 3
    assert set(stats["counts"]["findings"]) == {"new"}

    groups = {f["category"]: f for f in p.store.findings()}
    assert {"headers.missing", "cookies.flags", "exposure.git", "cors.reflected-origin-credentials",
            "headers.version-disclosure"} <= set(groups)

    # dedup: same missing-header set on example.com and www.example.com -> one group, two affected assets
    from bug_bounty.triage import build_groups
    gs = build_groups(p.store)
    hdr = next(g for g in gs if g["category"] == "headers.missing")
    assert hdr["affected"] == ["https://example.com/", "https://www.example.com/"] and len(hdr["finding_ids"]) == 2

    # report
    report = (tmp_path / "reports" / f"report-{stats['run_id']:04d}.md").read_text()
    assert "automated lead" in report and "Exposed .git directory" in report and "cors" in report.lower()
    assert "abc123" not in report                         # cookie value redacted
    assert "secret-token" not in report                   # Authorization never lands in evidence
    assert "hist:admin" in json.dumps(p.store.get_asset("service", "https://example.com/")["tags"])
    # stage handoff files exist
    run_dir = tmp_path / "runs" / f"{stats['run_id']:04d}"
    assert all((run_dir / f"{n}.jsonl").exists() for n in ("01_discover", "02_takeover", "03_fingerprint", "04_checks"))
    p.close()


def test_second_run_only_probes_and_changes_are_reprocessed(tmp_path):
    t = build_site()
    p = make_pipe(tmp_path, t)
    p.run()
    t.calls.clear()
    s2 = p.run()
    assert s2["fingerprint"]["processed"] == 0 and s2["checks"]["processed"] == 0
    assert s2["checks"]["new_findings"] == 0
    assert all(u.endswith("/") and u.count("/") == 3 for u in t.urls("GET"))        # only root probes, nothing deeper

    # the page changes -> only affected services are inspected again
    t.calls.clear()
    t.routes.update(build_site(title="Admin Login Portal").routes)
    s3 = p.run()
    assert s3["fingerprint"]["processed"] == 1          # https page changed; its http twin is a skipped redirect
    assert any(u.endswith("/.git/HEAD") for u in t.urls())
    assert not any("www.example.com/.git" in u for u in t.urls())
    assert s3["checks"]["new_findings"] == 0            # same issues re-detected, not duplicated
    assert p.store.findings()[0]["seen_count"] >= 2
    p.close()


def test_force_reprocesses_everything(tmp_path):
    p = make_pipe(tmp_path, build_site())
    p.run()
    s = p.run(force=True)
    assert s["fingerprint"]["processed"] == 2 and s["checks"]["processed"] == 2
    assert s["fingerprint"]["skipped_redirects"] == 2
    p.close()


def test_triage_status_survives_and_suppresses(tmp_path):
    p = make_pipe(tmp_path, build_site())
    p.run()
    git = next(f for f in p.store.findings() if f["category"] == "exposure.git")
    assert p.store.set_status(git["group_id"], "false_positive", "intentional") == 1
    s = p.run(force=True)
    assert s["checks"]["new_findings"] == 0
    assert next(f for f in p.store.findings() if f["category"] == "exposure.git")["status"] == "false_positive"
    _, md = p.make_report("md")
    assert "Exposed .git directory" not in md
    _, md_all = p.make_report("md", include_suppressed=True)
    assert "Exposed .git directory" in md_all
    p.close()


def test_json_report_shape(tmp_path):
    p = make_pipe(tmp_path, build_site())
    p.run()
    path, text = p.make_report("json")
    data = json.loads(text)
    assert data["program"] == "Example Program" and data["findings"] and data["summary"]["groups"] == len(data["findings"])
    f = next(x for x in data["findings"] if x["category"] == "cors.reflected-origin-credentials")
    assert f["verify"] and f["reproduction"][0].startswith("curl") and f["evidence"] and not f["low_signal"]
    p.close()


def test_stages_can_run_separately_and_resume_from_store(tmp_path):
    t = build_site()
    p = make_pipe(tmp_path, t)
    p.run(stages=["discover"])
    assert p.store.findings() == []
    p.run(stages=["fingerprint"])
    assert p.store.get_asset("service", "https://example.com/")["fingerprint"]["tags"]
    p.run(stages=["checks", "report"])                 # inputs come from the store, endpoints from stored fingerprint
    assert any(f["category"] == "cors.reflected-origin-credentials" for f in p.store.findings())
    p.close()


def test_no_request_ever_leaves_scope_in_audit_log(tmp_path):
    t = build_site()
    p = make_pipe(tmp_path, t)
    p.run()
    sent = [r["url"] for r in p.store.audit_tail(10000) if r["event"] == "request"]
    assert sent and all("evil.com" not in u and "admin.example.com" not in u for u in sent)
    p.close()


def test_dry_run_sends_nothing(tmp_path):
    t = build_site()
    p = make_pipe(tmp_path, t)
    res = p.dry_run(passive=["crtsh"], seeds=None)
    assert t.calls == [] and "https://www.example.com:443/" in res["would_probe"]
    p.close()


def test_checks_filter_from_policy(tmp_path):
    t = build_site()
    p = make_pipe(tmp_path, t, policy=make_policy(in_scope=["example.com", "*.example.com"], checks=["headers"]))
    p.run()
    assert {f["category"] for f in p.store.findings()} <= {"headers.missing", "headers.version-disclosure",
                                                           "headers.weak-csp", "headers.weak-hsts"}
    p.close()


# --- CLI ----------------------------------------------------------------------------------

def test_cli_init_scope_check_and_dry_run(tmp_path, capsys):
    pol = tmp_path / "policy.yaml"
    assert cli_main(["init", "--out", str(pol)]) == 0
    assert cli_main(["init", "--out", str(pol)]) == 2                     # refuses to overwrite
    assert cli_main(["scope-check", str(pol), "https://www.example.com/", "admin.example.com"]) == 1
    out = capsys.readouterr().out
    assert "ALLOW  https://www.example.com/" in out and "DENY   admin.example.com" in out and "out-of-scope" in out
    assert cli_main(["scope-check", str(pol), "app.example.com", "203.0.113.5"]) == 0
    assert cli_main(["run", str(pol), "--workdir", str(tmp_path / "w"), "--passive", "none", "--dry-run"]) == 0
    assert "service URLs would be probed" in capsys.readouterr().out


def test_cli_bad_policy_fails_closed(tmp_path, capsys):
    bad = tmp_path / "bad.yaml"
    bad.write_text("program: x\nin_scope: []\n")
    assert cli_main(["status", str(bad)]) == 2
    assert "policy error" in capsys.readouterr().err
    bad.write_text("program: x\nin_scope: [example.com]\nout_of_scoep: [a.example.com]\n")
    assert cli_main(["status", str(bad)]) == 2


def test_cli_mark_and_findings(tmp_path, capsys):
    pol = tmp_path / "policy.yaml"
    cli_main(["init", "--out", str(pol)])
    work = tmp_path / "w"
    p = Pipeline(__import__("bug_bounty.scope", fromlist=["load_policy"]).load_policy(pol), work, transport=build_site(),
                 resolver=FakeResolver(default_ip=PUBLIC_IP), fetcher=fetcher, log=lambda m: None,
                 limiter=RateLimiter(1000, 1000))
    p.run(passive=["crtsh"])
    p.close()
    capsys.readouterr()
    assert cli_main(["findings", str(pol), "--workdir", str(work)]) == 0
    listing = capsys.readouterr().out
    assert "exposure.git" in listing
    gid = next(l for l in listing.splitlines() if "exposure.git" in l).split("grp=")[1].split()[0]
    assert cli_main(["mark", str(pol), gid, "submitted", "--workdir", str(work)]) == 0
    assert cli_main(["findings", str(pol), "--workdir", str(work), "--status", "submitted"]) == 0
    assert "exposure.git" in capsys.readouterr().out
    assert cli_main(["mark", str(pol), "deadbeef", "submitted", "--workdir", str(work)]) == 1

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from bug_bounty.cli import main
from bug_bounty.dashboard import render_dashboard
from bug_bounty.models import Finding
from bug_bounty.pipeline import Pipeline
from bug_bounty.scope import Policy
from bug_bounty.webhook import WebhookError, build_payload, send_webhook


def _pipeline_with_findings(tmp_path):
    pol = Policy.from_dict({"program": "Demo", "in_scope": ["example.com"],
                           "rate_limit": {"requests_per_second": 1000, "per_host_requests_per_second": 1000}})
    pl = Pipeline(pol, tmp_path / "work")
    pl.run_id = pl.store.start_run(pol.program, pol.digest)
    pl.store.upsert_finding(Finding(category="headers.missing", title="Missing security headers", severity="low",
                                    confidence="high", host="example.com", asset="https://example.com/",
                                    detail="d", key_detail="k1"), pl.run_id)
    pl.store.upsert_finding(Finding(category="secrets.aws-access-key-id", title="Possible AWS key", severity="high",
                                    confidence="medium", host="example.com", asset="https://example.com/app.js",
                                    detail="d", key_detail="k2"), pl.run_id)
    return pl


# -- dashboard --------------------------------------------------------------------------

def test_render_dashboard_includes_findings_and_is_self_contained(tmp_path):
    pl = _pipeline_with_findings(tmp_path)
    html = render_dashboard(pl.store, pl.policy.program, run_id=pl.run_id)
    assert "Missing security headers" in html and "Possible AWS key" in html
    assert "<html" in html and "</html>" in html
    assert "cdn." not in html and "<script src=" not in html and "<link " not in html   # no external resource loads
    assert "NEW" in html  # both findings are from the current run
    pl.close()


def test_dashboard_handles_no_findings(tmp_path):
    pol = Policy.from_dict({"program": "Empty", "in_scope": ["example.com"]})
    pl = Pipeline(pol, tmp_path / "work")
    html = render_dashboard(pl.store, pol.program)
    assert "No findings yet" in html
    pl.close()


def test_cli_dashboard_writes_file(tmp_path):
    pl = _pipeline_with_findings(tmp_path)
    pl.close()
    pol_file = tmp_path / "policy.yaml"
    pol_file.write_text("program: Demo\nin_scope: [example.com]\n")
    out = tmp_path / "dash.html"
    rc = main(["dashboard", str(pol_file), "--workdir", str(tmp_path / "work"), "--out", str(out)])
    assert rc == 0 and out.exists()
    assert "Missing security headers" in out.read_text(encoding="utf-8")


# -- webhook ------------------------------------------------------------------------------

class Catcher(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        self.server.received.append(json.loads(self.rfile.read(length)))
        self.send_response(self.server.reply_status)
        self.send_header("Content-Length", "0")
        self.end_headers()


@pytest.fixture
def catcher():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), Catcher)
    srv.received = []
    srv.reply_status = 200
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield srv
    srv.shutdown()


def test_build_payload_only_includes_new_findings(tmp_path):
    pl = _pipeline_with_findings(tmp_path)
    from bug_bounty.triage import build_groups
    groups = build_groups(pl.store, run_id=pl.run_id)
    payload = build_payload(pl.policy.program, pl.run_id, groups, "reports/report-0001.md")
    assert payload["new_findings"] == 2
    assert payload["by_severity"].get("high") == 1 and payload["by_severity"].get("low") == 1
    titles = {f["title"] for f in payload["findings"]}
    assert {"Missing security headers", "Possible AWS key"} <= titles

    groups_not_new = build_groups(pl.store, run_id=99999)
    payload2 = build_payload(pl.policy.program, 99999, groups_not_new, None)
    assert payload2["new_findings"] == 0 and payload2["findings"] == []
    pl.close()


def test_send_webhook_posts_json(catcher):
    url = f"http://127.0.0.1:{catcher.server_address[1]}/hook"
    send_webhook(url, {"program": "Demo", "new_findings": 1})
    assert catcher.received == [{"program": "Demo", "new_findings": 1}]


def test_send_webhook_raises_on_http_error(catcher):
    catcher.reply_status = 500
    url = f"http://127.0.0.1:{catcher.server_address[1]}/hook"
    with pytest.raises(WebhookError):
        send_webhook(url, {"x": 1})


def test_send_webhook_raises_when_unreachable():
    with pytest.raises(WebhookError, match="could not reach"):
        send_webhook("http://127.0.0.1:1/nope", {"x": 1}, timeout=1.0)


def test_cli_run_sends_webhook_on_new_findings(tmp_path, catcher, capsys):
    pol = tmp_path / "policy.yaml"
    pol.write_text("program: Demo2\nin_scope: [\"127.0.0.1:1\"]\nprobe_ports: [1]\nallowed_ports: [1]\n")
    work = tmp_path / "w"
    url = f"http://127.0.0.1:{catcher.server_address[1]}/hook"
    # nothing will actually be reachable at 127.0.0.1:1, so there will be 0 new findings and the
    # webhook must NOT fire (no point notifying about a run that found nothing new).
    rc = main(["run", str(pol), "--workdir", str(work), "--passive", "none", "--webhook", url])
    assert rc == 0
    assert catcher.received == []


# -- watch (smoke test only: --once, no sleep loop) ----------------------------------------

def test_cli_watch_once(tmp_path):
    pol = tmp_path / "policy.yaml"
    pol.write_text("program: Demo3\nin_scope: [example.com]\n")
    work = tmp_path / "w"
    rc = main(["watch", str(pol), "--workdir", str(work), "--passive", "none", "--once"])
    assert rc == 0
    assert (work / "bug_bounty.sqlite").exists()

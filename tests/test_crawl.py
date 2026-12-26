"""Real headless Chromium against a real local HTTP server: the only way to honestly prove the
browser can't be made to leave scope or submit anything, since Playwright's networking never
goes through our ScopedClient - route interception is the whole safety story for this module.
"""
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

from bug_bounty.crawl import Crawler, pages_to_findings, supported
from bug_bounty.pipeline import Pipeline
from bug_bounty.scope import Policy, ScopeGate

pytestmark = pytest.mark.skipif(not supported(), reason="playwright not installed")


class InScope(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    other_port = None

    def log_message(self, *a):
        pass

    def reply(self, status, body, ctype="text/html"):
        b = body.encode()
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(b)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(b)

    def do_GET(self):
        self.server.gets.append(self.path)
        p = self.path.split("?")[0]
        if p == "/":
            self.reply(200, f"""<title>Home</title>
<a href="/about">about</a>
<img src="http://127.0.0.1:{self.other_port}/pixel.png">
<script src="/app.js"></script>
<form action="/search" method="get"><input name="q"></form>
<form action="/login" method="post"><input name="user"><input name="pass" type="password"></form>
<script>fetch('/beacon', {{method: 'POST'}}).catch(()=>{{}})</script>""")
        elif p == "/about":
            self.reply(200, "<title>About</title><a href='/'>home</a>")
        elif p == "/app.js":
            self.reply(200, 'console.log("hi");\n//# sourceMappingURL=app.js.map', "application/javascript")
        elif p == "/app.js.map":
            self.reply(200, json.dumps({"sources": ["webpack:///src/secret.js"],
                                       "sourcesContent": ["const AWS_KEY = 'AKIAQ7W9E8R6T5Y4U3I2';"]}),
                       "application/json")
        elif p == "/search":
            self.reply(200, "<title>Search</title>results")
        else:
            self.reply(404, "<title>404</title>not found")

    def do_POST(self):
        self.server.posts.append(self.path)
        self.reply(200, "ok")


class OutOfScope(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):
        pass

    def do_GET(self):
        self.server.gets.append(self.path)
        b = b"SHOULD NEVER BE FETCHED"
        self.send_response(200)
        self.send_header("Content-Type", "image/png")
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)


def _serve(handler_cls):
    srv = ThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
    srv.gets, srv.posts = [], []
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


@pytest.fixture
def sites():
    other = _serve(OutOfScope)
    InScope.other_port = other.server_address[1]
    home = _serve(InScope)
    yield home, other
    home.shutdown()
    other.shutdown()


def make_policy(port):
    return Policy.from_dict({
        "program": "Local Demo", "in_scope": [f"127.0.0.1:{port}"],
        "allowed_ports": [port], "probe_ports": [port],
        "rate_limit": {"requests_per_second": 100, "per_host_requests_per_second": 100},
        "headers": {"X-Bug-Bounty": "test"},
        "crawl": {"enabled": True, "max_pages": 10, "max_depth": 2, "screenshots": True},
    })


def test_crawler_blocks_cross_origin_and_never_submits_forms(sites, tmp_path):
    home, other = sites
    port = home.server_address[1]
    policy = make_policy(port)
    gate = ScopeGate(policy)
    audit_log = []
    crawler = Crawler(policy, gate, tmp_path, max_pages=10, max_depth=2, screenshots=True,
                      audit=audit_log.append)
    pages = crawler.crawl(f"http://127.0.0.1:{port}/")

    # the cross-origin <img> load and the in-page POST beacon were both real network attempts
    # the browser made on its own, independent of our link-following logic - both must be aborted.
    assert other.gets == []                                     # pixel never reached the out-of-scope server
    assert home.posts == []                                     # /beacon (and /login, never even attempted) never hit
    assert crawler.stats["blocked_requests"] >= 2
    assert any(e["reason"] == "not a read-only method" for e in audit_log)
    assert any("127.0.0.1" in e["url"] and str(other.server_address[1]) in e["url"] for e in audit_log)

    visited = {p.url.split("?")[0] for p in pages}
    assert f"http://127.0.0.1:{port}/" in visited and f"http://127.0.0.1:{port}/about" in visited
    assert f"http://127.0.0.1:{port}/search" in visited          # GET form was followed as a plain navigation
    assert "/login" not in " ".join(home.gets)                   # POST form action was never requested at all

    home_page = next(p for p in pages if p.url.rstrip("/") == f"http://127.0.0.1:{port}")
    assert home_page.get_forms and home_page.get_forms[0]["action"].endswith("/search")
    assert home_page.post_forms and home_page.post_forms[0]["fields"] == ["user", "pass"]
    assert home_page.source_maps and home_page.source_maps[0]["map"].endswith("app.js.map")
    assert home_page.source_maps[0]["secrets"][0]["type"] == "aws-access-key-id"
    assert "AKIAQ7W9E8R6T5Y4U3I2" not in json.dumps([p.source_maps for p in pages])   # masked, never stored raw
    assert home_page.screenshot and (tmp_path / home_page.screenshot).exists()

    findings = pages_to_findings("127.0.0.1", f"http://127.0.0.1:{port}/", pages)
    cats = {f.category for f in findings}
    assert cats == {"crawl.form-post", "crawl.source-map"}
    sm = next(f for f in findings if f.category == "crawl.source-map")
    assert sm.severity == "medium" and not sm.low_signal
    assert "AKIAQ7W9E8R6T5Y4U3I2" not in sm.detail and "AKIAQ7W9E8R6T5Y4U3I2" not in json.dumps(sm.extra)


def test_pipeline_crawl_skips_by_default(tmp_path):
    policy = Policy.from_dict({"program": "p", "in_scope": ["example.com"]})
    assert policy.crawl_enabled is False
    pl = Pipeline(policy, tmp_path / "work")
    pl.run_id = pl.store.start_run(policy.program, policy.digest)
    pl.run_dir = tmp_path / "work" / "runs" / "0001"
    pl.run_dir.mkdir(parents=True)
    pl.stats = {}
    recs = pl.stage_crawl()
    assert recs == [] and pl.stats["crawl"]["skipped"] == "crawl.enabled is false"
    pl.close()


def test_pipeline_crawl_stage_end_to_end(sites, tmp_path):
    home, other = sites
    port = home.server_address[1]
    policy = make_policy(port)
    pl = Pipeline(policy, tmp_path / "work")
    stats = pl.run(stages=("discover", "fingerprint", "crawl", "report"), passive=("none",))
    assert stats["crawl"]["new_findings"] >= 2
    cats = {f["category"] for f in pl.store.findings()}
    assert {"crawl.form-post", "crawl.source-map"} <= cats
    assert other.gets == []
    pl.close()

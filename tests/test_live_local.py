"""The real CLI, real sockets, a local demo target: the closest thing to a field run that needs no internet."""
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from bug_bounty.cli import main


class Demo(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):
        pass

    def reply(self, status, body, ctype="text/html", extra=()):
        b = body.encode()
        self.send_response(status)
        for k, v in [("Content-Type", ctype), ("Content-Length", str(len(b))), ("Connection", "close"), *extra]:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(b)

    def do_GET(self):
        self.server.paths.append(self.path)
        p = self.path.split("?")[0]
        if p == "/":
            self.reply(200, '<title>Demo Shop</title><script src="/app.js"></script>',
                       extra=[("Server", "nginx/1.18.0"), ("Set-Cookie", "sessionid=zzz999; Path=/")])
        elif p == "/app.js":
            self.reply(200, 'var k="AKIAZ7QXKLMNPRSTUVWX";fetch("/api/me");\n//# sourceMappingURL=app.js.map', "application/javascript")
        elif p == "/admin":
            self.reply(200, "<title>Admin Console</title>" + "x" * 300)
        elif p == "/api/me":
            o = self.headers.get("Origin")
            self.reply(200, '{"user":"demo"}', "application/json",
                       [("Access-Control-Allow-Origin", o), ("Access-Control-Allow-Credentials", "true")] if o else [])
        elif p == "/.git/HEAD":
            self.reply(200, "ref: refs/heads/main\n", "text/plain")
        elif p == "/.env":
            self.reply(200, "DB_HOST=10.1.1.1\nDB_PASSWORD=Sup3rS3cret!\nAPP_KEY=abcdef123\n", "text/plain")
        elif p == "/openapi.json":
            self.reply(200, json.dumps({"openapi": "3.0.0", "info": {"title": "Demo"}, "paths": {"/orders": {}}}),
                       "application/json")
        else:
            self.reply(404, "<title>404</title>not found")


@pytest.fixture
def demo():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), Demo)
    srv.paths = []
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield srv
    srv.shutdown()


def test_cli_run_against_local_target(demo, tmp_path, capsys):
    port = demo.server_address[1]
    pol = tmp_path / "policy.yaml"
    pol.write_text(f"""program: Local Demo
in_scope: ["127.0.0.1:{port}"]
allowed_ports: [{port}]
probe_ports: [{port}]
rate_limit: {{requests_per_second: 100, per_host_requests_per_second: 100}}
headers: {{X-Bug-Bounty: test}}
checks: [headers, cookies, cors, exposure, secrets, content]
""")
    work = tmp_path / "w"
    assert main(["run", str(pol), "--workdir", str(work), "--passive", "none", "--format", "json"]) == 0
    report = json.loads(next((work / "reports").glob("*.json")).read_text())
    cats = {f["category"] for f in report["findings"]}
    assert {"exposure.env", "exposure.git", "cors.reflected-origin-credentials", "cookies.flags",
            "headers.missing", "headers.version-disclosure", "secrets.aws-access-key-id", "content.discovered"} <= cats
    raw = json.dumps(report)
    assert "Sup3rS3cret" not in raw and "zzz999" not in raw           # secrets redacted from evidence
    assert "AKIAZ7QXKLMNPRSTUVWX" not in raw                          # JS secret reported masked only
    assert not any(k in p for p in demo.paths for k in ("logout", "delete", "reset"))
    assert all(p.startswith("/") for p in demo.paths)                  # only same-host paths were requested

    capsys.readouterr()
    assert main(["status", str(pol), "--workdir", str(work)]) == 0
    status = json.loads(capsys.readouterr().out)
    assert status["counts"]["live_services"] == 1 and status["traffic"]["request"] > 10

    # second run: nothing changed, nothing re-inspected, no duplicate findings
    demo.paths.clear()
    assert main(["run", str(pol), "--workdir", str(work), "--passive", "none"]) == 0
    assert demo.paths == ["/"]                                         # one probe request, that's all

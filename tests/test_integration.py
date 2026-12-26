"""Real sockets against local servers: exercises HttpTransport, IP pinning, redirects, caps and TLS."""
import json
import shutil
import ssl
import subprocess
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from bug_bounty.client import RateLimiter, ScopedClient
from bug_bounty.scope import Policy, ScopeViolation
from bug_bounty.transport import RequestError, TlsVerifyError


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):
        pass

    def _send(self, status, body=b"", headers=()):
        self.send_response(status)
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def do_GET(self):
        srv = self.server
        srv.hits.append((self.command, self.path))
        srv.last_headers = {k.lower(): v for k, v in self.headers.items()}
        port = srv.server_address[1]
        scheme = "https" if srv.tls else "http"
        if self.path == "/redir":
            self._send(302, headers=[("Location", f"{scheme}://127.0.0.1:{port}/final")])
        elif self.path == "/out":
            self._send(302, headers=[("Location", "http://evil.com/")])
        elif self.path == "/echo":
            self._send(200, json.dumps(srv.last_headers).encode(), [("Content-Type", "application/json")])
        elif self.path == "/big":
            self._send(200, b"A" * (2 * 1024 * 1024), [("Content-Type", "text/plain")])
        elif self.path == "/slow":
            time.sleep(1.5)
            self._send(200, b"late")
        elif self.path == "/cookies":
            self._send(200, b"ok", [("Set-Cookie", "a=1"), ("Set-Cookie", "b=2; Secure")])
        else:
            self._send(200, b"hello", [("Content-Type", "text/html")])

    do_HEAD = do_GET
    do_OPTIONS = do_GET
    do_POST = do_GET
    do_DELETE = do_GET


class QuietServer(ThreadingHTTPServer):
    def handle_error(self, request, client_address):      # clients that time out mid-response are expected here
        pass


def start_server(tls_files=None):
    srv = QuietServer(("127.0.0.1", 0), Handler)
    srv.hits, srv.last_headers, srv.tls = [], {}, bool(tls_files)
    if tls_files:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(*tls_files)
        srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


def make_client(port, **over):
    cfg = {"program": "local", "in_scope": [f"127.0.0.1:{port}", f"localhost:{port}"],
           "rate_limit": {"requests_per_second": 1000, "per_host_requests_per_second": 1000},
           "headers": {"X-Bug-Bounty": "me"}, "timeout": 5}
    cfg.update(over)
    return ScopedClient(Policy.from_dict(cfg), limiter=RateLimiter(1000, 1000))


@pytest.fixture
def server():
    srv = start_server()
    yield srv
    srv.shutdown()


def test_real_get_headers_and_body(server):
    port = server.server_address[1]
    c = make_client(port)
    r = c.get(f"http://127.0.0.1:{port}/echo")
    seen = r.text and json.loads(r.text)
    assert r.status == 200 and seen["x-bug-bounty"] == "me" and seen["host"] == f"127.0.0.1:{port}"
    assert seen["user-agent"].startswith("bug-bounty-platform")
    assert c.get(f"http://127.0.0.1:{port}/cookies").headers_all("set-cookie") == ["a=1", "b=2; Secure"]


def test_hostname_request_is_pinned_to_validated_ip(server):
    port = server.server_address[1]
    c = make_client(port)
    r = c.get(f"http://localhost:{port}/echo")
    assert r.ip == "127.0.0.1" and json.loads(r.text)["host"] == f"localhost:{port}"


def test_writes_never_reach_the_server(server):
    port = server.server_address[1]
    c = make_client(port)
    for m in ("POST", "DELETE", "PUT", "PATCH"):
        with pytest.raises(ScopeViolation):
            c.request(m, f"http://127.0.0.1:{port}/")
    assert server.hits == []
    assert c.head(f"http://127.0.0.1:{port}/").status == 200 and server.hits[-1][0] == "HEAD"


def test_redirects_real(server):
    port = server.server_address[1]
    c = make_client(port)
    r = c.get(f"http://127.0.0.1:{port}/redir")
    assert r.url.endswith("/final") and r.history[0].status == 302
    r = c.get(f"http://127.0.0.1:{port}/out")
    assert r.status == 302 and r.redirect_blocked == "http://evil.com/"
    assert [p for _, p in server.hits].count("/out") == 1


def test_body_cap(server):
    port = server.server_address[1]
    c = make_client(port, max_body_bytes=1024)
    r = c.get(f"http://127.0.0.1:{port}/big")
    assert len(r.body) == 1024 and r.truncated


def test_timeout_and_refused():
    srv = start_server()
    port = srv.server_address[1]
    c = make_client(port, timeout=0.5)
    with pytest.raises(RequestError):
        c.get(f"http://127.0.0.1:{port}/slow")
    srv.shutdown()
    srv.server_close()
    with pytest.raises(RequestError):
        make_client(port).get(f"http://127.0.0.1:{port}/")


def test_loopback_blocked_unless_explicitly_in_scope(server):
    port = server.server_address[1]
    # hostname rule only: localhost resolves to 127.0.0.1, which the policy never named -> refused
    c = make_client(port, in_scope=[f"localhost:{port}"])
    with pytest.raises(ScopeViolation):
        c.get(f"http://localhost:{port}/")
    assert server.hits == []


# --- TLS ---------------------------------------------------------------------------------

@pytest.fixture
def tls_server(tmp_path):
    if not shutil.which("openssl"):
        pytest.skip("openssl not available")
    key, crt = tmp_path / "k.pem", tmp_path / "c.pem"
    subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes",
                    "-keyout", str(key), "-out", str(crt), "-days", "1", "-subj", "/CN=localhost"],
                   check=True, capture_output=True)
    srv = start_server((str(crt), str(key)))
    yield srv
    srv.shutdown()


def test_tls_verification_failure_is_not_bypassed_by_default(tls_server):
    port = tls_server.server_address[1]
    c = make_client(port)
    with pytest.raises(TlsVerifyError):
        c.get(f"https://127.0.0.1:{port}/")
    assert tls_server.hits == []


def test_tls_probe_reports_verification_and_protocol(tls_server):
    port = tls_server.server_address[1]
    c = make_client(port)
    bad = c.tls_probe("127.0.0.1", port)
    assert not bad.ok and "self" in (bad.verify_message or "").lower()
    ok = c.tls_probe("127.0.0.1", port, verify=False)
    assert ok.ok and ok.version in ("TLSv1.2", "TLSv1.3") and ok.cert_sha256


def test_insecure_fallback_is_opt_in_and_strips_credentials(tls_server):
    port = tls_server.server_address[1]
    c = make_client(port, tls_insecure_fallback=True)
    r = c.get(f"https://127.0.0.1:{port}/echo", headers={"Authorization": "Bearer s3cret"})
    assert r.status == 200 and r.tls_verified is False
    seen = json.loads(r.text)
    assert "authorization" not in seen and seen["x-bug-bounty"] == "me"

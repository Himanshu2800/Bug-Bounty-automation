"""In-memory transport and resolver so the whole pipeline can run offline (tests, demos)."""
from __future__ import annotations

import time
from urllib.parse import urlsplit

from .transport import RawResponse, RequestError, TlsInfo, TlsVerifyError


class FakeResolver:
    def __init__(self, mapping: dict | None = None, default_ip: str | None = None, cnames: dict | None = None,
                 nxdomain: set | None = None):
        self.cnames = {k.lower(): list(v) for k, v in (cnames or {}).items()}
        self.nxdomain = {n.lower() for n in (nxdomain or ())}
        self.mapping = {k.lower(): list(v) if not isinstance(v, str) else [v] for k, v in (mapping or {}).items()}
        self.default_ip = default_ip
        self.calls: list[str] = []

    def cname_chain(self, host: str):
        return self.cnames.get(host.lower(), [])

    def resolves(self, name: str) -> bool:
        return name.lower() not in self.nxdomain

    def resolve(self, host: str) -> list[str]:
        self.calls.append(host)
        if host.lower() in self.mapping:
            return self.mapping[host.lower()]
        if self.default_ip:
            return [self.default_ip]
        raise RequestError(f"DNS resolution failed for {host}")


def _key(scheme: str, host: str, port, target: str) -> str:
    default = {"http": 80, "https": 443}[scheme]
    hp = host if port in (None, default) else f"{host}:{port}"
    return f"{scheme}://{hp}{target}"


class FakeTransport:
    NOT_FOUND = (404, "Not Found", [("Content-Type", "text/html")], b"<html><title>404 Not Found</title>nothing here</html>")

    def __init__(self):
        self.routes: dict = {}
        self.calls: list[dict] = []
        self.tls: dict = {}
        self.fail_hosts: dict[str, Exception] = {}
        self.default_tls = TlsInfo(ok=True, verified=True, version="TLSv1.3", cipher="TLS_AES_256_GCM_SHA384",
                                   not_after_ts=time.time() + 90 * 86400, subject="CN=example", issuer="CN=Fake CA")

    def add(self, url: str, status: int = 200, headers: dict | list | None = None, body="", reason: str = "OK"):
        p = urlsplit(url)
        key = _key(p.scheme, p.hostname, p.port, (p.path or "/") + (f"?{p.query}" if p.query else ""))
        if isinstance(headers, dict):
            hl = list(headers.items())
        else:
            hl = list(headers or [])
        if isinstance(body, str):
            body = body.encode()
        self.routes[key] = (status, reason, hl, body)
        return self

    def add_fn(self, url: str, fn):
        p = urlsplit(url)
        self.routes[_key(p.scheme, p.hostname, p.port, (p.path or "/") + (f"?{p.query}" if p.query else ""))] = fn
        return self

    def request(self, method, scheme, host, port, ip, target, headers, timeout, max_body, verify=True, proxy=None) -> RawResponse:
        full = _key(scheme, host, port, target)
        self.calls.append({"method": method, "url": full, "ip": ip, "headers": dict(headers), "verify": verify, "proxy": proxy})
        if host in self.fail_hosts:
            raise self.fail_hosts[host]
        route = self.routes.get(full)
        if route is None and "?" in target:
            route = self.routes.get(_key(scheme, host, port, target.split("?", 1)[0]))
        if callable(route):
            route = route(method, full, headers)
        if route is None:
            route = self.NOT_FOUND
        if isinstance(route, RawResponse):
            return route
        status, reason, hl, body = route
        return RawResponse(status=status, reason=reason, headers=list(hl),
                           body=b"" if method == "HEAD" else body[:max_body])

    def tls_handshake(self, host, port, ip, timeout, *, verify=True, min_version=None, max_version=None, legacy=False):
        self.calls.append({"method": "TLS", "url": f"{host}:{port}", "ip": ip, "legacy": legacy,
                           "min": min_version, "max": max_version})
        entry = self.tls.get(host, self.default_tls)
        return entry(verify=verify, min_version=min_version, max_version=max_version, legacy=legacy) if callable(entry) else entry

    def urls(self, method: str | None = None) -> list[str]:
        return [c["url"] for c in self.calls if method is None or c["method"] == method]

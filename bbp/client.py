"""The scoped HTTP client. Every request in the platform goes through ScopedClient.

Per request (and per redirect hop) it:
  1. checks the method against the read-only policy,
  2. checks the URL against the scope gate,
  3. resolves DNS and checks every resolved IP (out-of-scope ranges, private/metadata space),
  4. waits for the global + per-host rate limiter,
  5. connects to the *validated* IP, with policy headers applied,
  6. writes an audit record.
"""
from __future__ import annotations

import re
import socket
import threading
import time
from dataclasses import dataclass, field
from typing import Callable
from urllib.parse import urljoin

from .scope import FORBIDDEN_HEADERS, Policy, ScopeGate, ScopeViolation, Target
from .transport import HttpTransport, RawResponse, RequestError, TlsInfo, TlsVerifyError

_HEADER_NAME_RE = re.compile(r"^[A-Za-z0-9-]+$")
REDIRECT_CODES = (301, 302, 303, 307, 308)


class Resolver:
    def __init__(self, nameservers: tuple[str, ...] = ()):
        self.nameservers = tuple(nameservers)
        if self.nameservers:
            try:
                import dns.resolver
            except ImportError:
                raise RequestError("dns_servers is set but dnspython is not installed (pip install dnspython)") from None
            self._r = dns.resolver.Resolver(configure=False)
            self._r.nameservers = list(self.nameservers)
        else:
            self._r = None

    def resolve(self, host: str) -> list[str]:
        if self._r is not None:
            return self._resolve_custom(host)
        try:
            infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
        except socket.gaierror as e:
            raise RequestError(f"DNS resolution failed for {host}: {e}") from None
        out: list[str] = []
        for _fam, _t, _p, _c, sa in infos:
            ip = sa[0].split("%")[0]
            if ip not in out:
                out.append(ip)
        return out

    def _resolve_custom(self, host: str) -> list[str]:
        import dns.exception
        import dns.resolver
        out: list[str] = []
        errors = []
        for rtype in ("A", "AAAA"):
            try:
                out += [str(r) for r in self._r.resolve(host, rtype, lifetime=5.0)]
            except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN):
                continue
            except dns.exception.DNSException as e:
                errors.append(str(e))
        if not out:
            raise RequestError(f"DNS resolution failed for {host} via {list(self.nameservers)}: {'; '.join(errors) or 'no records'}")
        return out

    def cname_chain(self, host: str) -> list[str] | None:
        if self._r is None:
            try:
                import dns.exception
                import dns.resolver
            except ImportError:
                return None
        import dns.exception
        import dns.resolver
        chain, name, resolver = [], host, self._r or dns.resolver.get_default_resolver()
        for _ in range(8):
            try:
                ans = (self._r.resolve(name, "CNAME", lifetime=5.0) if self._r else
                      dns.resolver.resolve(name, "CNAME", lifetime=5.0))
            except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN):
                break
            except (dns.exception.DNSException, OSError) as e:
                raise RequestError(f"CNAME lookup failed for {name}: {e}") from None
            name = str(ans[0].target).rstrip(".").lower()
            chain.append(name)
        return chain

    def resolves(self, name: str) -> bool:
        import dns.exception
        import dns.resolver
        try:
            (self._r.resolve(name, "A", lifetime=5.0) if self._r else dns.resolver.resolve(name, "A", lifetime=5.0))
            return True
        except dns.resolver.NXDOMAIN:
            return False
        except dns.resolver.NoAnswer:
            return True
        except (dns.exception.DNSException, OSError) as e:
            raise RequestError(f"lookup failed for {name}: {e}") from None


class RateLimiter:
    """Global + per-host minimum spacing. Thread safe; clock/sleep injectable for tests."""

    def __init__(self, rps: float, per_host_rps: float, clock=time.monotonic, sleep=time.sleep):
        self._gi, self._hi = 1.0 / rps, 1.0 / per_host_rps
        self._gnext, self._hnext = 0.0, {}
        self._lock = threading.Lock()
        self._clock, self._sleep = clock, sleep

    def wait(self, host: str) -> None:
        with self._lock:
            now = self._clock()
            start = max(now, self._gnext, self._hnext.get(host, 0.0))
            self._gnext, self._hnext[host] = start + self._gi, start + self._hi
        if start > now:
            self._sleep(start - now)


@dataclass
class Hop:
    url: str
    status: int
    location: str | None
    ip: str


@dataclass
class Response:
    url: str
    status: int
    reason: str
    headers: list
    body: bytes
    ip: str
    elapsed: float
    request_text: str
    history: list = field(default_factory=list)
    redirect_blocked: str | None = None      # next hop that scope refused, if any
    truncated: bool = False
    tls_verified: bool = True

    def header(self, name: str) -> str | None:
        n = name.lower()
        for k, v in self.headers:
            if k.lower() == n:
                return v
        return None

    def headers_all(self, name: str) -> list[str]:
        n = name.lower()
        return [v for k, v in self.headers if k.lower() == n]

    @property
    def content_type(self) -> str:
        return (self.header("content-type") or "").split(";")[0].strip().lower()

    @property
    def text(self) -> str:
        return self.body.decode("utf-8", "replace")

    def header_block(self) -> str:
        lines = [f"HTTP/1.1 {self.status} {self.reason}"] + [f"{k}: {v}" for k, v in self.headers]
        return "\r\n".join(lines)


class ScopedClient:
    def __init__(self, policy: Policy, *, gate: ScopeGate | None = None, transport=None, resolver=None,
                 limiter: RateLimiter | None = None, audit: Callable[[dict], None] | None = None,
                 dns_ttl: float = 60.0, sleep: Callable[[float], None] = time.sleep):
        self.policy = policy
        self.gate = gate or ScopeGate(policy)
        self.transport = transport or HttpTransport()
        self.resolver = resolver or Resolver(policy.dns_servers)
        self._sleep = sleep
        self.limiter = limiter or RateLimiter(policy.requests_per_second, policy.per_host_rps)
        self._audit_cb = audit
        self._dns: dict[str, tuple[float, list[str]]] = {}
        self._dns_ttl = dns_ttl
        self._lock = threading.Lock()
        self.stats = {"requests": 0, "denied": 0, "errors": 0}

    # -- plumbing --------------------------------------------------------------

    def _audit(self, event: str, **kw) -> None:
        if event.startswith("denied") or event == "blocked_redirect":
            with self._lock:
                self.stats["denied"] += 1
        if self._audit_cb:
            self._audit_cb({"event": event, **kw})

    def _resolve(self, host: str) -> list[str]:
        now = time.monotonic()
        with self._lock:
            hit = self._dns.get(host)
            if hit and hit[0] > now:
                return hit[1]
        ips = self.resolver.resolve(host)
        with self._lock:
            self._dns[host] = (now + self._dns_ttl, ips)
        return ips

    def _admit(self, method: str, url: str) -> tuple[Target, list[str]]:
        d = self.gate.check_url(url)
        if not d.allowed:
            self._audit("denied", method=method, url=url, reason=d.reason)
            raise ScopeViolation(url, d.reason)
        t = d.target
        assert t is not None
        if self.policy.proxy is not None:
            # The upstream proxy resolves and connects itself; DNS-rebinding pinning does not apply here, which
            # is the deliberate trade-off of routing through a local intercepting proxy (Burp/ZAP) you control.
            return t, ["(proxy)"]
        ips = [str(t.ip)] if t.ip is not None else self._resolve(t.host)
        good: list[str] = []
        for ip in ips:
            dd = self.gate.check_ip(ip)
            if dd.allowed:
                good.append(ip)
            else:
                self._audit("denied_ip", method=method, url=url, ip=ip, reason=dd.reason)
        if not good:
            raise ScopeViolation(url, "every resolved address was rejected by scope policy")
        return t, good

    def _clean_extra(self, extra: dict | None) -> dict:
        out = {}
        for k, v in (extra or {}).items():
            if not _HEADER_NAME_RE.match(k) or k.lower() in FORBIDDEN_HEADERS:
                raise ScopeViolation(k, "request header not allowed")
            if re.search(r"[\r\n\x00]", str(v)):
                raise ScopeViolation(k, "illegal characters in header value")
            out[k] = str(v)
        return out

    def _headers(self, extra: dict, strip_sensitive: bool, host: str, scheme: str | None) -> dict:
        secret = self.policy.secret_header_names
        h = {"User-Agent": self.policy.user_agent, "Accept": "*/*", "Accept-Encoding": "identity",
             "Connection": "close"}
        h.update(self.policy.headers)
        h.update(extra)
        if strip_sensitive:                      # per-call credentials never follow a redirect to another origin
            h = {k: v for k, v in h.items() if k.lower() not in secret}
        h.update(self.policy.auth_headers(host, scheme))   # host-bound credentials: only for hosts they name
        return h

    def _render_request(self, method: str, t: Target, headers: dict) -> str:
        host = f"[{t.host}]" if ":" in t.host else t.host
        if t.port and t.port != {"http": 80, "https": 443}.get(t.scheme or ""):
            host += f":{t.port}"
        lines = [f"{method} {t.path_and_query} HTTP/1.1", f"Host: {host}"]
        for k, v in headers.items():
            if k.lower() in ("connection", "accept-encoding"):
                continue
            lines.append(f"{k}: {'<redacted>' if k.lower() in self.policy.secret_header_names else v}")
        return "\r\n".join(lines)

    # -- public API ------------------------------------------------------------

    def _retry_delay(self, raw: RawResponse, attempt: int) -> float:
        if self.policy.respect_retry_after:
            ra = next((v for k, v in raw.headers if k.lower() == "retry-after"), None)
            if ra:
                try:
                    return min(float(ra), self.policy.backoff_max)
                except ValueError:
                    pass                                    # an HTTP-date form; fall through to exponential backoff
        return min(self.policy.backoff_base * (2 ** attempt), self.policy.backoff_max)

    def _send_with_retries(self, method: str, t: Target, ips: list[str], hdrs: dict):
        attempt = 0
        while True:
            raw, used_ip, verified, elapsed = self._send(method, t, ips, hdrs)
            if raw.status not in self.policy.retry_statuses or attempt >= self.policy.max_retries:
                return raw, used_ip, verified, elapsed
            delay = self._retry_delay(raw, attempt)
            self._audit("retry", method=method, url=t.raw, status=raw.status,
                       reason=f"attempt {attempt + 1}/{self.policy.max_retries}, waiting {delay:.1f}s")
            self._sleep(delay)
            attempt += 1

    def request(self, method: str, url: str, *, headers: dict | None = None,
                follow_redirects: bool | None = None, max_body: int | None = None) -> Response:
        method = method.upper()
        if method not in self.policy.allowed_methods:
            self._audit("denied", method=method, url=url, reason="method not allowed by policy")
            raise ScopeViolation(url, f"method {method} not allowed (platform is read-only)")
        follow = self.policy.follow_redirects if follow_redirects is None else follow_redirects
        extra = self._clean_extra(headers)
        max_body = max_body or self.policy.max_body_bytes
        history: list[Hop] = []
        current, origin0, last, left_origin = url, None, None, False

        for hop in range(self.policy.max_redirects + 1):
            try:
                t, ips = self._admit(method, current)
            except ScopeViolation as e:
                if last is None:
                    raise
                last.redirect_blocked = current
                self._audit("blocked_redirect", method=method, url=current, reason=e.reason)
                return last
            origin = (t.scheme, t.host, t.effective_port)
            origin0 = origin0 or origin
            left_origin = left_origin or origin != origin0       # once a chain leaves its origin, per-call secrets never return
            hdrs = self._headers(extra, left_origin, t.host, t.scheme)
            req_text = self._render_request(method, t, hdrs)
            raw, used_ip, verified, elapsed = self._send_with_retries(method, t, ips, hdrs)
            resp = Response(url=current, status=raw.status, reason=raw.reason, headers=raw.headers,
                            body=raw.body, ip=used_ip, elapsed=elapsed, request_text=req_text,
                            history=list(history), truncated=raw.truncated, tls_verified=verified)
            loc = resp.header("location")
            history.append(Hop(current, raw.status, loc, used_ip))
            resp.history = history[:-1]
            last = resp
            if follow and raw.status in REDIRECT_CODES and loc:
                nxt = urljoin(current, loc)
                if hop >= self.policy.max_redirects:
                    resp.redirect_blocked = nxt
                    self._audit("blocked_redirect", method=method, url=nxt, reason="too many redirects")
                    return resp
                dec = self.gate.check_url(nxt)
                if not dec.allowed:
                    resp.redirect_blocked = nxt
                    self._audit("blocked_redirect", method=method, url=nxt, reason=dec.reason)
                    return resp
                current = nxt
                continue
            return resp
        return last  # pragma: no cover - loop always returns

    def _send(self, method: str, t: Target, ips: list[str], hdrs: dict):
        verify, last_err = True, None
        for ip in ips[:3]:
            self.limiter.wait(t.host)
            started = time.monotonic()
            try:
                raw: RawResponse = self.transport.request(
                    method, t.scheme, t.host, t.effective_port, ip, t.path_and_query, hdrs,
                    self.policy.timeout, self.policy.max_body_bytes, verify=verify, proxy=self.policy.proxy)
            except TlsVerifyError as e:
                if not self.policy.tls_insecure_fallback:
                    self._audit("error", method=method, url=t.raw, ip=ip, reason=str(e))
                    self.stats["errors"] += 1
                    raise
                # Opt-in only: retry unverified, without any credentials.
                verify, last_err = False, e
                hdrs = {k: v for k, v in hdrs.items() if k.lower() not in self.policy.secret_header_names}
                self.limiter.wait(t.host)
                try:
                    raw = self.transport.request(method, t.scheme, t.host, t.effective_port, ip,
                                                 t.path_and_query, hdrs, self.policy.timeout,
                                                 self.policy.max_body_bytes, verify=False, proxy=self.policy.proxy)
                except RequestError as e2:
                    last_err = e2
                    continue
            except RequestError as e:
                last_err = e
                continue
            elapsed = time.monotonic() - started
            with self._lock:
                self.stats["requests"] += 1
            self._audit("request", method=method, url=t.raw, ip=ip, status=raw.status, verified=verify)
            return raw, ip, verify, elapsed
        self.stats["errors"] += 1
        self._audit("error", method=method, url=t.raw, reason=str(last_err))
        raise last_err or RequestError("no usable address")

    def get(self, url: str, **kw) -> Response:
        return self.request("GET", url, **kw)

    def head(self, url: str, **kw) -> Response:
        return self.request("HEAD", url, **kw)

    def tls_probe(self, host: str, port: int = 443, *, verify: bool = True, min_version=None,
                  max_version=None, legacy: bool = False) -> TlsInfo:
        """TLS handshake only (no HTTP). Passes through the same gate, DNS check and rate limiter."""
        t, ips = self._admit("TLS", f"https://{host}:{port}/")
        self.limiter.wait(t.host)
        info = self.transport.tls_handshake(t.host, port, ips[0], self.policy.timeout, verify=verify,
                                            min_version=min_version, max_version=max_version, legacy=legacy)
        self._audit("tls_probe", url=f"{host}:{port}", ip=ips[0], status=info.version or info.error)
        return info

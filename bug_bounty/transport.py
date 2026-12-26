"""Raw network layer. Only ScopedClient should ever call this.

Connections are pinned to an IP the scope gate already approved, so DNS cannot
change between "validated" and "connected" (DNS rebinding / TOCTOU).
"""
from __future__ import annotations

import hashlib
import http.client
import socket
import ssl
from dataclasses import dataclass, field


class RequestError(Exception):
    """Network-level failure (DNS, connect, timeout, protocol)."""


class TlsVerifyError(RequestError):
    """Certificate verification failed."""

    def __init__(self, message: str, verify_message: str | None = None):
        super().__init__(message)
        self.verify_message = verify_message


@dataclass
class RawResponse:
    status: int
    reason: str
    headers: list                      # list[tuple[str, str]], one entry per header line
    body: bytes
    http_version: str = "HTTP/1.1"
    truncated: bool = False


@dataclass
class TlsInfo:
    ok: bool
    verified: bool
    version: str | None = None
    cipher: str | None = None
    not_after_ts: float | None = None
    subject: str | None = None
    issuer: str | None = None
    san: list = field(default_factory=list)
    cert_sha256: str | None = None
    error: str | None = None
    verify_message: str | None = None


def _name(rdns) -> str:
    try:
        return ", ".join("=".join(kv) for rdn in rdns for kv in rdn)
    except (TypeError, ValueError):
        return ""


class HttpTransport:
    def _pin(self, conn: http.client.HTTPConnection, ip: str) -> None:
        def create(address, timeout=socket._GLOBAL_DEFAULT_TIMEOUT, source_address=None):
            return socket.create_connection((ip, address[1]), timeout, source_address)
        conn._create_connection = create  # type: ignore[attr-defined]

    def request(self, method: str, scheme: str, host: str, port: int, ip: str, target: str,
                headers: dict, timeout: float, max_body: int, verify: bool = True,
                proxy: tuple[str, int] | None = None) -> RawResponse:
        if proxy is not None:
            return self._request_via_proxy(method, scheme, host, port, proxy, target, headers, timeout, max_body, verify)
        if scheme == "https":
            ctx = ssl.create_default_context()
            if not verify:
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
            conn: http.client.HTTPConnection = http.client.HTTPSConnection(host, port, timeout=timeout, context=ctx)
        else:
            conn = http.client.HTTPConnection(host, port, timeout=timeout)
        self._pin(conn, ip)
        try:
            conn.request(method, target, headers=headers)
            resp = conn.getresponse()
            body = b"" if method == "HEAD" else resp.read(max_body + 1)
            truncated = len(body) > max_body
            return RawResponse(
                status=resp.status, reason=resp.reason or "", headers=list(resp.getheaders()),
                body=body[:max_body], http_version="HTTP/1.1" if resp.version == 11 else "HTTP/1.0",
                truncated=truncated,
            )
        except ssl.SSLCertVerificationError as e:
            raise TlsVerifyError(f"TLS verification failed: {e.verify_message or e}", e.verify_message) from None
        except (OSError, http.client.HTTPException, ssl.SSLError, ValueError) as e:
            raise RequestError(f"{type(e).__name__}: {e}") from None
        finally:
            conn.close()

    def _request_via_proxy(self, method, scheme, host, port, proxy, target, headers, timeout, max_body, verify):
        """Route through an upstream HTTP proxy (e.g. Burp/ZAP). The proxy does its own DNS; we no longer pin an
        IP here, which is the deliberate trade-off of opting into a local intercepting proxy."""
        proxy_host, proxy_port = proxy
        url = f"{scheme}://{host}{'' if port == {'http': 80, 'https': 443}[scheme] else ':' + str(port)}{target}"
        try:
            if scheme == "https":
                ctx = ssl.create_default_context()
                if not verify:
                    ctx.check_hostname = False
                    ctx.verify_mode = ssl.CERT_NONE
                conn = http.client.HTTPSConnection(proxy_host, proxy_port, timeout=timeout, context=ctx)
                conn.set_tunnel(host, port)
                conn.request(method, target, headers=headers)
            else:
                conn = http.client.HTTPConnection(proxy_host, proxy_port, timeout=timeout)
                conn.request(method, url, headers=headers)
            resp = conn.getresponse()
            body = b"" if method == "HEAD" else resp.read(max_body + 1)
            truncated = len(body) > max_body
            return RawResponse(status=resp.status, reason=resp.reason or "", headers=list(resp.getheaders()),
                               body=body[:max_body], truncated=truncated)
        except ssl.SSLCertVerificationError as e:
            raise TlsVerifyError(f"TLS verification failed: {e.verify_message or e}", e.verify_message) from None
        except (OSError, http.client.HTTPException, ssl.SSLError, ValueError) as e:
            raise RequestError(f"{type(e).__name__}: {e} (via proxy {proxy_host}:{proxy_port})") from None
        finally:
            conn.close()

    def tls_handshake(self, host: str, port: int, ip: str, timeout: float, *, verify: bool = True,
                      min_version=None, max_version=None, legacy: bool = False) -> TlsInfo:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        if verify:
            ctx.load_default_certs()
            ctx.verify_mode = ssl.CERT_REQUIRED
            ctx.check_hostname = True
        else:
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        if legacy:
            try:
                ctx.set_ciphers("ALL:@SECLEVEL=0")
            except ssl.SSLError:
                pass
        try:
            if min_version is not None:
                ctx.minimum_version = min_version
            if max_version is not None:
                ctx.maximum_version = max_version
        except (ValueError, ssl.SSLError) as e:
            return TlsInfo(ok=False, verified=False, error=f"client cannot negotiate that protocol: {e}")
        sock = None
        try:
            sock = socket.create_connection((ip, port), timeout)
            with ctx.wrap_socket(sock, server_hostname=host) as s:
                cert = s.getpeercert() if verify else {}
                der = s.getpeercert(binary_form=True)
                info = TlsInfo(ok=True, verified=verify, version=s.version(),
                               cipher=(s.cipher() or (None,))[0])
                if der:
                    info.cert_sha256 = hashlib.sha256(der).hexdigest()
                if cert:
                    info.subject, info.issuer = _name(cert.get("subject")), _name(cert.get("issuer"))
                    info.san = [v for k, v in cert.get("subjectAltName", ()) if k == "DNS"]
                    if cert.get("notAfter"):
                        info.not_after_ts = ssl.cert_time_to_seconds(cert["notAfter"])
                return info
        except ssl.SSLCertVerificationError as e:
            return TlsInfo(ok=False, verified=False, error=str(e), verify_message=e.verify_message)
        except (ssl.SSLError, OSError) as e:
            return TlsInfo(ok=False, verified=False, error=f"{type(e).__name__}: {e}")
        finally:
            if sock is not None:
                sock.close()

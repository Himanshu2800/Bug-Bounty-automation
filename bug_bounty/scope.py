"""Part 1 - scope policy parsing and enforcement.

Design rules:
  * Fail closed. Unknown policy keys, malformed rules or an empty allowlist are errors.
  * Out-of-scope rules always beat in-scope rules.
  * Requests are built from the *parsed* target, never from the raw string, so a
    parser differential cannot send traffic somewhere the gate did not approve.
  * Every hop (redirects included) and every resolved IP is re-validated by the
    client; see client.py.
"""
from __future__ import annotations

import fnmatch
import hashlib
import ipaddress
import json
import os
import posixpath
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import unquote, urlsplit

from .util import DEFAULT_PORT

READ_ONLY_METHODS = ("GET", "HEAD", "OPTIONS")
FORBIDDEN_HEADERS = {"host", "connection", "content-length", "transfer-encoding", "te", "upgrade"}
SENSITIVE_HEADERS = {"authorization", "cookie", "proxy-authorization"}

_BAD_CHARS = re.compile(r"[\s\x00-\x1f\x7f\\]")
_HOST_RE = re.compile(r"^(?=.{1,253}$)([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?)(\.[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?)*$")
_GLOB_HOST_RE = re.compile(r"^[a-z0-9_.*?-]+$")
_HEADER_NAME_RE = re.compile(r"^[A-Za-z0-9-]+$")


class PolicyError(ValueError):
    """The policy is invalid; the platform refuses to run rather than guess."""


class ScopeViolation(Exception):
    def __init__(self, target: str, reason: str):
        super().__init__(f"{reason}: {target}")
        self.target = target
        self.reason = reason


# --- targets -----------------------------------------------------------------

@dataclass(frozen=True)
class Target:
    raw: str
    scheme: str | None
    host: str
    port: int | None          # explicit port, as written
    path: str | None          # None when the target was a bare host
    query: str
    ip: Any = None            # ipaddress object when host is an IP literal

    @property
    def effective_port(self) -> int | None:
        return self.port or DEFAULT_PORT.get(self.scheme or "")

    @property
    def path_and_query(self) -> str:
        p = self.path or "/"
        return f"{p}?{self.query}" if self.query else p


def _unmap(addr):
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped:
        return addr.ipv4_mapped
    return addr


def canon_path(path: str | None) -> str:
    """Decode (twice, to catch double encoding) and normalise ./.. and //."""
    p = path or "/"
    for _ in range(2):
        if "%" in p:
            p = unquote(p)
    p = re.sub(r"/{2,}", "/", p)
    trailing = p.endswith("/")
    n = posixpath.normpath(p)
    if n in (".", ""):
        n = "/"
    if not n.startswith("/"):
        n = "/" + n
    if trailing and n != "/":
        n += "/"
    return n


def parse_target(raw: str) -> Target:
    if not isinstance(raw, str) or not raw.strip():
        raise ScopeViolation(repr(raw), "empty target")
    raw = raw.strip()
    if _BAD_CHARS.search(raw):
        raise ScopeViolation(raw, "illegal character in target")
    has_scheme = "://" in raw
    parts = urlsplit(raw if has_scheme else "//" + raw)
    scheme = parts.scheme.lower() or None
    if scheme and scheme not in ("http", "https"):
        raise ScopeViolation(raw, f"unsupported scheme {scheme!r}")
    if parts.username is not None or parts.password is not None:
        raise ScopeViolation(raw, "credentials in URL are not allowed")
    try:
        host, port = parts.hostname, parts.port
    except ValueError:
        raise ScopeViolation(raw, "malformed host or port") from None
    if not host:
        raise ScopeViolation(raw, "no host")
    host = host.rstrip(".").lower()
    ip = None
    try:
        ip = _unmap(ipaddress.ip_address(host))
        host = str(ip)
    except ValueError:
        try:
            host = host.encode("idna").decode("ascii")
        except UnicodeError:
            raise ScopeViolation(raw, "invalid hostname") from None
        if not _HOST_RE.match(host):
            raise ScopeViolation(raw, "invalid hostname")
    if port is not None and not (0 < port < 65536):
        raise ScopeViolation(raw, "invalid port")
    path = parts.path if (has_scheme or parts.path) else None
    if has_scheme and not path:
        path = "/"
    return Target(raw=raw, scheme=scheme, host=host, port=port, path=path, query=parts.query, ip=ip)


# --- rules -------------------------------------------------------------------

@dataclass(frozen=True)
class Rule:
    raw: str
    kind: str                       # domain | glob | cidr
    host: str = ""
    network: Any = None
    scheme: str | None = None
    port: int | None = None
    path: str | None = None         # lower-case glob


def parse_rule(raw: str, *, deny: bool = False) -> Rule:
    if not isinstance(raw, str) or not raw.strip():
        raise PolicyError(f"empty scope rule: {raw!r}")
    s = raw.strip()
    if _BAD_CHARS.search(s):
        raise PolicyError(f"illegal character in scope rule: {raw!r}")
    try:
        return Rule(raw=s, kind="cidr", network=ipaddress.ip_network(s, strict=False))
    except ValueError:
        pass
    scheme, rest = None, s
    if "://" in s:
        scheme, rest = s.split("://", 1)
        scheme = scheme.lower()
        if scheme not in ("http", "https"):
            raise PolicyError(f"unsupported scheme in rule: {raw!r}")
    hostport, sep, path = rest.partition("/")
    path = ("/" + path).lower() if sep else None
    if path and path.endswith("/"):
        path += "*"
    if "@" in hostport or hostport.startswith("["):
        raise PolicyError(f"unsupported rule (userinfo/IPv6 literal; use CIDR): {raw!r}")
    host, port = hostport, None
    if ":" in hostport:
        host, _, p = hostport.rpartition(":")
        if not p.isdigit() or not (0 < int(p) < 65536):
            raise PolicyError(f"bad port in rule: {raw!r}")
        port = int(p)
    host = host.lower().rstrip(".")
    if not host:
        raise PolicyError(f"no host in rule: {raw!r}")
    try:
        net = ipaddress.ip_network(host, strict=False)
        return Rule(raw=s, kind="cidr", network=net, scheme=scheme, port=port, path=path)
    except ValueError:
        pass
    if "*" in host or "?" in host:
        if not _GLOB_HOST_RE.match(host):
            raise PolicyError(f"bad wildcard in rule: {raw!r}")
        if not deny:
            literal_suffix = host.rsplit("*", 1)[-1].rsplit("?", 1)[-1]
            if literal_suffix.count(".") < 2:
                raise PolicyError(f"wildcard too broad (need at least two literal labels): {raw!r}")
        return Rule(raw=s, kind="glob", host=host, scheme=scheme, port=port, path=path)
    try:
        host = host.encode("idna").decode("ascii")
    except UnicodeError:
        raise PolicyError(f"invalid hostname in rule: {raw!r}") from None
    if not _HOST_RE.match(host):
        raise PolicyError(f"invalid hostname in rule: {raw!r}")
    return Rule(raw=s, kind="domain", host=host, scheme=scheme, port=port, path=path)


def _rule_matches(rule: Rule, t: Target, *, deny: bool, allowed_ports: frozenset[int]) -> bool:
    if rule.kind == "cidr":
        if t.ip is None or t.ip not in rule.network:
            return False
    else:
        if t.ip is not None:
            return False
        if rule.kind == "domain" and t.host != rule.host:
            return False
        if rule.kind == "glob" and not fnmatch.fnmatchcase(t.host, rule.host):
            return False
    if rule.scheme and t.scheme and rule.scheme != t.scheme:
        return False
    ep = t.effective_port if t.scheme else t.port
    if ep is not None:
        if rule.port is not None:
            if ep != rule.port:
                return False
        elif not deny and ep not in allowed_ports:
            return False
    if rule.path is not None:
        if t.path is None:                      # host-only check
            return not deny                     # allow: host is partly in scope; deny: not a host-wide deny
        raw_l, canon_l = t.path.lower(), canon_path(t.path).lower()
        if deny:
            return fnmatch.fnmatchcase(raw_l, rule.path) or fnmatch.fnmatchcase(canon_l, rule.path)
        return fnmatch.fnmatchcase(canon_l, rule.path)
    return True


@dataclass(frozen=True)
class Decision:
    allowed: bool
    reason: str
    rule: str | None = None
    target: Target | None = None


# --- policy ------------------------------------------------------------------

_KNOWN_KEYS = {
    "program", "in_scope", "out_of_scope", "rate_limit", "headers", "user_agent", "allowed_methods",
    "follow_redirects", "max_redirects", "timeout", "max_body_bytes", "allowed_ports", "probe_ports",
    "block_private_ips", "tls_insecure_fallback", "checks", "max_js_files", "max_historical_urls", "notes",
    "expand_cidr_limit", "auth", "content_wordlist", "content_max_requests", "proxy", "dns_servers", "retry", "brute_wordlist",
    "crawl",
}
_KNOWN_RETRY_KEYS = {"max_retries", "backoff_base", "backoff_max", "respect_retry_after", "retry_statuses"}
_KNOWN_CRAWL_KEYS = {"enabled", "max_pages", "max_depth", "screenshots", "same_host_only"}
EXTENDED_WEB_PORTS = (80, 443, 3000, 5000, 8000, 8008, 8080, 8081, 8443, 8888, 9000, 9090)
_KNOWN_RATE_KEYS = {"requests_per_second", "per_host_requests_per_second", "max_concurrency"}


@dataclass(frozen=True)
class AuthRule:
    """Credentials bound to specific hosts. Attached only to requests for those hosts, only over https unless allowed."""
    hosts: tuple[Rule, ...]
    headers: dict = field(repr=False)
    allow_http: bool = False

    def applies(self, host: str, scheme: str | None) -> bool:
        if scheme != "https" and not self.allow_http:
            return False
        return any((r.kind == "domain" and host == r.host) or (r.kind == "glob" and fnmatch.fnmatchcase(host, r.host))
                   for r in self.hosts)


_ENV_REF = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}")


def _expand_env(value: str, where: str) -> str:
    def repl(m):
        name = m.group(1)
        if name not in os.environ:
            raise PolicyError(f"environment variable {name} is not set (used by {where})")
        return os.environ[name]
    return _ENV_REF.sub(repl, value)


def _parse_auth(items, in_rules: tuple[Rule, ...]) -> tuple[AuthRule, ...]:
    if not items:
        return ()
    if not isinstance(items, list):
        raise PolicyError("auth must be a list of blocks")
    out = []
    for i, blk in enumerate(items, 1):
        where = f"auth block {i}"
        if not isinstance(blk, dict) or set(blk) - {"hosts", "headers", "allow_http"}:
            raise PolicyError(f"{where}: allowed keys are hosts, headers, allow_http")
        hosts = blk.get("hosts") or []
        headers = blk.get("headers") or {}
        if not hosts or not headers or not isinstance(hosts, list) or not isinstance(headers, dict):
            raise PolicyError(f"{where}: needs a non-empty hosts list and headers mapping")
        rules = []
        for h in hosts:
            r = parse_rule(str(h))
            if r.kind == "cidr" or r.path or r.port or r.scheme:
                raise PolicyError(f"{where}: hosts must be plain hostnames or wildcards, got {h!r}")
            rules.append(r)
        clean = {}
        for k, v in headers.items():
            if not _HEADER_NAME_RE.match(str(k)) or str(k).lower() in FORBIDDEN_HEADERS:
                raise PolicyError(f"{where}: header not allowed: {k!r}")
            val = _expand_env(str(v), f"{where}, header {k}")
            if re.search(r"[\r\n\x00]", val):
                raise PolicyError(f"{where}: illegal characters in header value for {k!r}")
            clean[str(k)] = val
        out.append(AuthRule(hosts=tuple(rules), headers=clean, allow_http=bool(blk.get("allow_http", False))))
    return tuple(out)


_WORD_BAD = re.compile(r"[\s\x00-\x1f\x7f\\]|\.\./")


def _load_wordlist(value, base_dir) -> tuple[str, ...]:
    if not value:
        return ()
    path = Path(str(value))
    if not path.is_absolute() and base_dir is not None:
        path = Path(base_dir) / path
    try:
        if path.stat().st_size > 1_000_000:
            raise PolicyError(f"content_wordlist too large (>1 MB): {path}")
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError as e:
        raise PolicyError(f"cannot read content_wordlist {path}: {e}") from None
    words: list[str] = []
    for line in lines:
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if _WORD_BAD.search(line):
            raise PolicyError(f"content_wordlist entry not allowed: {line!r}")
        words.append(line if line.startswith("/") else "/" + line)
    if len(words) > 5000:
        raise PolicyError("content_wordlist has more than 5000 entries")
    return tuple(dict.fromkeys(words))


def _parse_proxy(value) -> tuple[str, int] | None:
    if not value:
        return None
    p = urlsplit(str(value))
    if p.scheme != "http" or not p.hostname or p.username or p.password:
        raise PolicyError("proxy must be an http://host:port URL with no scheme other than http and no credentials")
    return (p.hostname, p.port or 80)


def _parse_dns_servers(value) -> tuple[str, ...]:
    if not value:
        return ()
    if not isinstance(value, list):
        raise PolicyError("dns_servers must be a list of IP addresses")
    out = []
    for v in value:
        try:
            out.append(str(ipaddress.ip_address(str(v))))
        except ValueError:
            raise PolicyError(f"dns_servers entry is not an IP address: {v!r}") from None
    return tuple(out)


def _parse_retry(value) -> dict:
    cfg = value or {}
    if not isinstance(cfg, dict):
        raise PolicyError("retry must be a mapping")
    bad = set(cfg) - _KNOWN_RETRY_KEYS
    if bad:
        raise PolicyError(f"unknown retry keys: {sorted(bad)}")
    statuses = cfg.get("retry_statuses")
    out = {"max_retries": int(cfg.get("max_retries", 2)), "backoff_base": float(cfg.get("backoff_base", 1.0)),
          "backoff_max": float(cfg.get("backoff_max", 20.0)), "respect_retry_after": bool(cfg.get("respect_retry_after", True))}
    if out["max_retries"] < 0 or out["backoff_base"] <= 0 or out["backoff_max"] <= 0:
        raise PolicyError("retry.max_retries/backoff_base/backoff_max must be positive (max_retries may be 0)")
    if statuses is not None:
        out["retry_statuses"] = frozenset(int(s) for s in statuses)
    return out


_BARE_WORD_BAD = re.compile(r"[\s\x00-\x1f\x7f./\\]")


def _load_bare_wordlist(value, base_dir) -> tuple[str, ...]:
    """Like _load_wordlist but for plain labels (subdomain brute force), not URL paths: no leading slash, no dots."""
    if not value:
        return ()
    path = Path(str(value))
    if not path.is_absolute() and base_dir is not None:
        path = Path(base_dir) / path
    try:
        if path.stat().st_size > 1_000_000:
            raise PolicyError(f"brute_wordlist too large (>1 MB): {path}")
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError as e:
        raise PolicyError(f"cannot read brute_wordlist {path}: {e}") from None
    words = []
    for line in lines:
        line = line.strip().lower()
        if not line or line.startswith("#"):
            continue
        if _BARE_WORD_BAD.search(line):
            raise PolicyError(f"brute_wordlist entry not allowed: {line!r}")
        words.append(line)
    if len(words) > 20000:
        raise PolicyError("brute_wordlist has more than 20000 entries")
    return tuple(dict.fromkeys(words))


def _parse_crawl(value) -> dict:
    cfg = value or {}
    if not isinstance(cfg, dict):
        raise PolicyError("crawl must be a mapping")
    bad = set(cfg) - _KNOWN_CRAWL_KEYS
    if bad:
        raise PolicyError(f"unknown crawl keys: {sorted(bad)}")
    max_pages = int(cfg.get("max_pages", 20))
    max_depth = int(cfg.get("max_depth", 2))
    if max_pages < 1 or max_depth < 0:
        raise PolicyError("crawl.max_pages must be >= 1 and crawl.max_depth must be >= 0")
    return {"crawl_enabled": bool(cfg.get("enabled", False)), "crawl_max_pages": max_pages, "crawl_max_depth": max_depth,
           "crawl_screenshots": bool(cfg.get("screenshots", True)), "crawl_same_host_only": bool(cfg.get("same_host_only", True))}


@dataclass(frozen=True)
class Policy:
    program: str
    in_scope: tuple[Rule, ...]
    out_of_scope: tuple[Rule, ...]
    requests_per_second: float = 2.0
    per_host_rps: float = 1.0
    max_concurrency: int = 4
    headers: dict = field(default_factory=dict)
    user_agent: str = "bug-bounty-platform/1.0 (authorized security research)"
    allowed_methods: tuple[str, ...] = READ_ONLY_METHODS
    follow_redirects: bool = True
    max_redirects: int = 5
    timeout: float = 10.0
    max_body_bytes: int = 512 * 1024
    allowed_ports: frozenset = frozenset({80, 443})
    probe_ports: tuple[int, ...] = (80, 443)
    block_private_ips: bool = True
    tls_insecure_fallback: bool = False
    enabled_checks: tuple[str, ...] | None = None
    max_js_files: int = 8
    max_historical_urls: int = 5000
    expand_cidr_limit: int = 0
    auth: tuple[AuthRule, ...] = ()
    content_paths: tuple[str, ...] = ()
    brute_wordlist: tuple[str, ...] = ()
    content_max_requests: int = 150
    proxy: tuple[str, int] | None = None
    dns_servers: tuple[str, ...] = ()
    max_retries: int = 2
    backoff_base: float = 1.0
    backoff_max: float = 20.0
    respect_retry_after: bool = True
    retry_statuses: frozenset = frozenset({429, 502, 503, 504})
    crawl_enabled: bool = False
    crawl_max_pages: int = 20
    crawl_max_depth: int = 2
    crawl_screenshots: bool = True
    crawl_same_host_only: bool = True
    notes: str = ""
    raw: dict = field(default_factory=dict, compare=False)

    @staticmethod
    def from_dict(d: dict, base_dir: str | Path | None = None) -> "Policy":
        if not isinstance(d, dict):
            raise PolicyError("policy must be a mapping")
        unknown = set(d) - _KNOWN_KEYS
        if unknown:
            raise PolicyError(f"unknown policy keys (typo would silently change scope): {sorted(unknown)}")
        program = str(d.get("program") or "").strip()
        if not program:
            raise PolicyError("'program' is required")
        in_raw, out_raw = d.get("in_scope") or [], d.get("out_of_scope") or []
        if not isinstance(in_raw, list) or not isinstance(out_raw, list):
            raise PolicyError("in_scope and out_of_scope must be lists")
        if not in_raw:
            raise PolicyError("in_scope is empty: refusing to run with no allowlist")
        in_rules = tuple(parse_rule(r) for r in in_raw)
        out_rules = tuple(parse_rule(r, deny=True) for r in out_raw)

        rate = d.get("rate_limit") or {}
        bad = set(rate) - _KNOWN_RATE_KEYS
        if bad:
            raise PolicyError(f"unknown rate_limit keys: {sorted(bad)}")
        rps = float(rate.get("requests_per_second", 2.0))
        hrps = float(rate.get("per_host_requests_per_second", min(1.0, rps)))
        conc = int(rate.get("max_concurrency", 4))
        if rps <= 0 or hrps <= 0 or conc < 1:
            raise PolicyError("rate limits must be positive")

        headers = d.get("headers") or {}
        if not isinstance(headers, dict):
            raise PolicyError("headers must be a mapping")
        for k, v in headers.items():
            if not _HEADER_NAME_RE.match(str(k)) or str(k).lower() in FORBIDDEN_HEADERS:
                raise PolicyError(f"header not allowed: {k!r}")
            if re.search(r"[\r\n\x00]", str(v)):
                raise PolicyError(f"illegal characters in header value for {k!r}")
            if str(k).lower() in SENSITIVE_HEADERS:
                raise PolicyError(f"{k!r} in the global headers would be sent to every in-scope host the crawler discovers; "
                                  "this platform runs unauthenticated")
        ua = str(d.get("user_agent") or "")
        if re.search(r"[\r\n\x00]", ua):
            raise PolicyError("illegal characters in user_agent")
        headers = {str(k): str(v) for k, v in headers.items()}

        methods = tuple(str(m).upper() for m in (d.get("allowed_methods") or READ_ONLY_METHODS))
        if not set(methods) <= set(READ_ONLY_METHODS):
            raise PolicyError(f"this platform is read-only; allowed_methods must be a subset of {READ_ONLY_METHODS}")

        ports = frozenset(int(p) for p in (d.get("allowed_ports") or (80, 443)))
        raw_probe = d.get("probe_ports") or (80, 443)
        if isinstance(raw_probe, str):
            if raw_probe.lower() not in ("extended", "web"):
                raise PolicyError("probe_ports must be a list of ports or 'extended'")
            raw_probe = EXTENDED_WEB_PORTS                 # opting in also allows those ports for every in-scope host
            ports = ports | frozenset(EXTENDED_WEB_PORTS)
        probe = tuple(int(p) for p in raw_probe)
        if not set(probe) <= set(ports):
            raise PolicyError("probe_ports must be a subset of allowed_ports")

        checks = d.get("checks")
        return Policy(
            program=program, in_scope=in_rules, out_of_scope=out_rules,
            requests_per_second=rps, per_host_rps=hrps, max_concurrency=conc, headers=headers,
            user_agent=str(d.get("user_agent") or Policy.user_agent),
            allowed_methods=methods,
            follow_redirects=bool(d.get("follow_redirects", True)),
            max_redirects=int(d.get("max_redirects", 5)),
            timeout=float(d.get("timeout", 10)),
            max_body_bytes=int(d.get("max_body_bytes", 512 * 1024)),
            allowed_ports=ports, probe_ports=probe,
            block_private_ips=bool(d.get("block_private_ips", True)),
            tls_insecure_fallback=bool(d.get("tls_insecure_fallback", False)),
            enabled_checks=tuple(checks) if checks else None,
            max_js_files=int(d.get("max_js_files", 8)),
            max_historical_urls=int(d.get("max_historical_urls", 5000)),
            expand_cidr_limit=max(int(d.get("expand_cidr_limit", 0)), 0),
            auth=_parse_auth(d.get("auth"), in_rules),
            content_paths=_load_wordlist(d.get("content_wordlist"), base_dir),
            brute_wordlist=_load_bare_wordlist(d.get("brute_wordlist"), base_dir),
            content_max_requests=max(int(d.get("content_max_requests", 150)), 1),
            proxy=_parse_proxy(d.get("proxy")),
            dns_servers=_parse_dns_servers(d.get("dns_servers")),
            **_parse_retry(d.get("retry")),
            **_parse_crawl(d.get("crawl")),
            notes=str(d.get("notes") or ""),
            raw=d,
        )

    @property
    def secret_header_names(self) -> frozenset:
        """Lower-case header names whose values must never reach logs, evidence or reports."""
        names = set(SENSITIVE_HEADERS)
        for a in self.auth:
            names |= {k.lower() for k in a.headers}
        return frozenset(names)

    def auth_headers(self, host: str, scheme: str | None) -> dict:
        out: dict = {}
        for a in self.auth:
            if a.applies(host, scheme):
                out.update(a.headers)
        return out

    @property
    def slug(self) -> str:
        return re.sub(r"[^a-z0-9]+", "-", self.program.lower()).strip("-") or "program"

    @property
    def digest(self) -> str:
        return hashlib.sha256(json.dumps(self.raw, sort_keys=True, default=str).encode()).hexdigest()[:16]

    def wildcard_roots(self) -> list[str]:
        """Base domains of `*.example.com` style rules: where subdomain enumeration is allowed."""
        roots: list[str] = []
        for r in self.in_scope:
            if r.kind == "glob" and r.host.startswith("*.") and not re.search(r"[*?]", r.host[2:]):
                if r.host[2:] not in roots:
                    roots.append(r.host[2:])
        return roots

    def seed_hosts(self) -> list[str]:
        """Hostnames/IPs named by the policy; always probed. CIDR ranges are only expanded when
        `expand_cidr_limit` allows it (single-address rules are always seeded)."""
        hosts = [r.host for r in self.in_scope if r.kind == "domain"]
        hosts += [r for r in self.wildcard_roots()]
        for r in self.in_scope:
            if r.kind != "cidr":
                continue
            n = r.network.num_addresses
            if n == 1:
                hosts.append(str(r.network.network_address))
            elif 1 < n <= self.expand_cidr_limit:          # sweeping a range is opt-in
                hosts += [str(ip) for ip in r.network.hosts()]
        return list(dict.fromkeys(hosts))


def load_policy(path: str | Path) -> Policy:
    p = Path(path)
    try:
        text = p.read_text(encoding="utf-8")
    except OSError as e:
        raise PolicyError(f"cannot read policy {p}: {e}") from None
    if p.suffix.lower() in (".yaml", ".yml"):
        try:
            import yaml
        except ImportError:
            raise PolicyError("PyYAML is required for YAML policies (pip install pyyaml), or use a .json policy") from None
        try:
            data = yaml.safe_load(text)
        except yaml.YAMLError as e:
            raise PolicyError(f"invalid YAML: {e}") from None
    else:
        try:
            data = json.loads(text)
        except json.JSONDecodeError as e:
            raise PolicyError(f"invalid JSON: {e}") from None
    return Policy.from_dict(data, base_dir=p.parent)


# --- the gate ----------------------------------------------------------------

class ScopeGate:
    """The single chokepoint. Nothing talks to a target without passing through here."""

    def __init__(self, policy: Policy):
        self.policy = policy

    def _evaluate(self, t: Target) -> Decision:
        for rule in self.policy.out_of_scope:
            if _rule_matches(rule, t, deny=True, allowed_ports=self.policy.allowed_ports):
                return Decision(False, f"matches out-of-scope rule '{rule.raw}'", rule.raw, t)
        for rule in self.policy.in_scope:
            if _rule_matches(rule, t, deny=False, allowed_ports=self.policy.allowed_ports):
                return Decision(True, f"matches in-scope rule '{rule.raw}'", rule.raw, t)
        return Decision(False, "no in-scope rule matches", None, t)

    def check(self, target: str) -> Decision:
        """Host, host:port, IP or full URL. A bare host is admitted if any in-scope rule covers it."""
        try:
            t = parse_target(target)
        except ScopeViolation as e:
            return Decision(False, e.reason)
        return self._evaluate(t)

    def check_host(self, host: str) -> Decision:
        return self.check(host)

    def check_url(self, url: str) -> Decision:
        try:
            t = parse_target(url)
        except ScopeViolation as e:
            return Decision(False, e.reason)
        if t.scheme is None:
            return Decision(False, "URL needs an http(s) scheme", None, t)
        return self._evaluate(t)

    def check_ip(self, ip) -> Decision:
        try:
            addr = _unmap(ipaddress.ip_address(str(ip).split("%")[0]))
        except ValueError:
            return Decision(False, f"not an IP address: {ip}")
        for rule in self.policy.out_of_scope:
            if rule.kind == "cidr" and addr in rule.network:
                return Decision(False, f"{addr} is in out-of-scope range '{rule.raw}'", rule.raw)
        explicit = next((r for r in self.policy.in_scope if r.kind == "cidr" and addr in r.network), None)
        if self.policy.block_private_ips and not explicit:
            if (not addr.is_global) or addr.is_multicast or addr.is_unspecified or addr.is_reserved:
                return Decision(False, f"{addr} is a non-public address not named by an in-scope range")
        return Decision(True, "ip allowed", explicit.raw if explicit else None)

    def probe_paths(self, host: str, scheme: str, port: int) -> list[str]:
        """Paths that may be requested on this service: '/' when allowed, plus the literal prefix of any
        path-restricted in-scope rule for the host (e.g. '/v1/' for 'https://api.x.io/v1/*')."""
        try:
            t = parse_target(host)
        except ScopeViolation:
            return []
        cands = ["/"]
        for rule in self.policy.in_scope:
            if rule.path and _rule_matches(rule, t, deny=False, allowed_ports=self.policy.allowed_ports):
                prefix = re.split(r"[*?\[]", rule.path, maxsplit=1)[0]
                if prefix and prefix not in cands:
                    cands.append(prefix)
        base = f"{scheme}://{host}" + ("" if port == DEFAULT_PORT.get(scheme) else f":{port}")
        return [p for p in cands if self.check_url(base + p).allowed]

    def require_url(self, url: str) -> Target:
        d = self.check_url(url)
        if not d.allowed:
            raise ScopeViolation(url, d.reason)
        return d.target  # type: ignore[return-value]

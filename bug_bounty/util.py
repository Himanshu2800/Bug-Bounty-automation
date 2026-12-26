"""Small shared helpers: hashing, URL normalisation, redaction, curl rendering."""
from __future__ import annotations

import datetime as dt
import hashlib
import html
import re
import shlex
from urllib.parse import parse_qsl, urlsplit, urlunsplit

DEFAULT_PORT = {"http": 80, "https": 443}


def utcnow() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def sha256(data) -> str:
    if isinstance(data, str):
        data = data.encode("utf-8", "replace")
    return hashlib.sha256(data).hexdigest()


def sha1(text: str) -> str:
    return hashlib.sha1(text.encode("utf-8", "replace")).hexdigest()


def normalize_host(host: str) -> str:
    host = host.strip().rstrip(".").lower()
    try:
        return host.encode("idna").decode("ascii")
    except UnicodeError:
        return host


def _netloc(host: str, scheme: str, port: int | None) -> str:
    out = f"[{host}]" if ":" in host else host
    if port and port != DEFAULT_PORT.get(scheme):
        out += f":{port}"
    return out


def service_url(scheme: str, host: str, port: int | None = None) -> str:
    return f"{scheme}://{_netloc(host, scheme, port)}/"


def normalize_url(url: str) -> str:
    p = urlsplit(url.strip())
    scheme = p.scheme.lower()
    host = normalize_host(p.hostname or "")
    return urlunsplit((scheme, _netloc(host, scheme, p.port), p.path or "/", p.query, ""))


def url_key(url: str) -> str:
    """Dedup form of a URL: query parameter *names* only, sorted."""
    p = urlsplit(normalize_url(url))
    names = sorted({k for k, _ in parse_qsl(p.query, keep_blank_values=True)})
    return urlunsplit((p.scheme, p.netloc, p.path, "&".join(f"{n}=" for n in names), ""))


_TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.I | re.S)


def extract_title(text: str) -> str:
    m = _TITLE_RE.search(text or "")
    if not m:
        return ""
    return re.sub(r"\s+", " ", html.unescape(m.group(1))).strip()[:200]


def decode_body(body: bytes) -> str:
    return body.decode("utf-8", "replace")


# --- redaction ---------------------------------------------------------------

_SECRET_PATTERNS = [
    (re.compile(r"AKIA[0-9A-Z]{16}"), "AKIA<redacted>"),
    (re.compile(r"eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{4,}"), "<jwt redacted>"),
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(?:-----END [A-Z ]*PRIVATE KEY-----|$)", re.S),
     "<private key redacted>"),
    (re.compile(r"(?i)\b(password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key)(\"?\s*[:=]\s*\"?)([^\s\"',;&]{4,})"),
     r"\1\2<redacted>"),
    (re.compile(r"(?i)(bearer\s+)[A-Za-z0-9._~+/=-]{8,}"), r"\1<redacted>"),
    (re.compile(r"(://)[^/\s:@]+:[^/\s@]+@"), r"\1<redacted>@"),          # credentials embedded in URLs
]
_ENV_LINE = re.compile(r"^(\s*(?:export\s+)?[A-Za-z_][A-Za-z0-9_.]*\s*=)(.*)$", re.M)
_SETCOOKIE = re.compile(r"(?im)^(set-cookie:\s*[^=\r\n;]+=)[^;\r\n]*")


def redact_secrets(text: str) -> str:
    for pat, repl in _SECRET_PATTERNS:
        text = pat.sub(repl, text)
    return _SETCOOKIE.sub(r"\1<redacted>", text)


_JSON_VALUE = re.compile(r'("value"\s*:\s*)"[^"]*"')


def redact_json_values(text: str) -> str:
    """Blank every "value": "..." (Spring actuator style property dumps)."""
    return _JSON_VALUE.sub(r'\1"<redacted>"', text)


def redact_env(text: str) -> str:
    """Keep variable names of an exposed env file, drop every value."""
    return _ENV_LINE.sub(lambda m: f"{m.group(1)}<redacted>", text)


def snippet(text: str, limit: int = 800) -> str:
    text = text.replace("\x00", "")
    return text if len(text) <= limit else text[:limit] + f"\n... [{len(text) - limit} more chars truncated]"


def curl_command(method: str, url: str, headers: dict[str, str] | None = None) -> str:
    parts = ["curl", "-sS", "-i"]
    if method == "HEAD":
        parts = ["curl", "-sS", "-I"]
    elif method != "GET":
        parts += ["-X", method]
    for k, v in (headers or {}).items():
        parts += ["-H", f"{k}: {v}"]
    parts.append(url)
    return " ".join(shlex.quote(p) for p in parts)

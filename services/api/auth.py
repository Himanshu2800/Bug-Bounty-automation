"""Fail-closed authentication using HMAC-signed session cookies or Bearer API key."""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import time
from dataclasses import dataclass

from fastapi import Depends, HTTPException, Request, status

from .config import Settings


@dataclass(frozen=True)
class Principal:
    subject: str
    method: str  # "api_key" | "session"
    role: str = "admin"  # "admin" | "guest"


def _b64e(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64d(text: str) -> bytes:
    padding = "=" * (-len(text) % 4)
    return base64.urlsafe_b64decode(text + padding)


def create_session_token(settings: Settings, username: str, *, role: str = "admin") -> tuple[str, int]:
    """Create a signed expiring session token (payload.sig)."""
    if not settings.session_secret:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="session authentication is not configured (set BB_ADMIN_PASSWORD and BB_SESSION_SECRET)",
        )
    exp = int(time.time()) + settings.session_ttl_seconds
    payload = {"sub": username, "role": role, "exp": exp, "nonce": secrets.token_hex(8)}
    encoded = _b64e(json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8"))
    sig = hmac.new(settings.session_secret.encode("utf-8"), encoded.encode("ascii"), hashlib.sha256).digest()
    return f"{encoded}.{_b64e(sig)}", exp


def verify_session_token(settings: Settings, token: str) -> Principal | None:
    if not settings.session_secret or "." not in token:
        return None
    parts = token.split(".")
    if len(parts) != 2:
        return None
    encoded, supplied_sig = parts
    expected_sig = _b64e(
        hmac.new(settings.session_secret.encode("utf-8"), encoded.encode("ascii"), hashlib.sha256).digest()
    )
    if not secrets.compare_digest(supplied_sig, expected_sig):
        return None
    try:
        payload = json.loads(_b64d(encoded).decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        return None
    if not isinstance(payload, dict):
        return None
    exp = payload.get("exp")
    sub = payload.get("sub")
    role = payload.get("role", "admin")
    if (
        not isinstance(exp, int)
        or exp < int(time.time())
        or not isinstance(sub, str)
        or not sub
        or role not in ("admin", "guest")
    ):
        return None
    if role == "guest" and not settings.guest_password:
        return None
    if role == "admin" and not settings.admin_password:
        return None
    return Principal(subject=sub, method="session", role=role)


def password_login_role(settings: Settings, username: str, password: str) -> str | None:
    configured = (
        (settings.admin_username, settings.admin_password, "admin"),
        (settings.guest_username, settings.guest_password, "guest"),
    )
    if not settings.session_secret or not any(secret for _, secret, _ in configured):
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="password login is not configured (set an admin or guest password and BB_SESSION_SECRET)",
        )

    supplied_user = hashlib.sha256(username.encode("utf-8")).digest()
    supplied_password = hashlib.sha256(password.encode("utf-8")).digest()
    matched_role = None
    for configured_user, configured_password, role in configured:
        user_ok = secrets.compare_digest(supplied_user, hashlib.sha256(configured_user.encode("utf-8")).digest())
        password_ok = secrets.compare_digest(
            supplied_password,
            hashlib.sha256(configured_password.encode("utf-8")).digest(),
        )
        if configured_password and user_ok and password_ok:
            matched_role = role
    return matched_role


def verify_password_login(settings: Settings, username: str, password: str) -> bool:
    return password_login_role(settings, username, password) is not None

def get_settings(request: Request) -> Settings:
    return request.app.state.settings


def require_auth(request: Request, settings: Settings = Depends(get_settings)) -> Principal:
    if not settings.auth_configured:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="authentication is not configured (set BB_API_KEY or BB_ADMIN_PASSWORD + BB_SESSION_SECRET)",
        )

    auth_header = request.headers.get("Authorization", "")
    if auth_header.startswith("Bearer "):
        token = auth_header[7:].strip()
        if settings.api_key and secrets.compare_digest(token, settings.api_key):
            return Principal(subject="api-key", method="api_key", role="admin")
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="invalid bearer token")

    cookie = request.cookies.get(settings.cookie_name)
    if cookie:
        principal = verify_session_token(settings, cookie)
        if principal is not None:
            return principal
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="invalid or expired session")

    raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="authentication required")

def require_admin(request: Request, settings: Settings = Depends(get_settings)) -> Principal:
    principal = require_auth(request, settings)
    if principal.role != "admin":
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="guest access is read-only")
    return principal

"""Password hashing (scrypt), hashed API keys, and workspace RBAC checks."""
from __future__ import annotations

import hashlib
import secrets

ROLE_RANK: dict[str, int] = {
    "viewer": 1,
    "analyst": 2,
    "admin": 3,
    "owner": 4,
}


class AuthorizationError(PermissionError):
    """Raised when a caller lacks the required workspace role."""


def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    digest = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=2**14, r=8, p=1)
    return f"scrypt${salt.hex()}${digest.hex()}"


def verify_password(password: str, encoded: str) -> bool:
    try:
        scheme, salt_hex, expected_hex = encoded.split("$", 2)
    except ValueError:
        return False
    if scheme != "scrypt":
        return False
    salt = bytes.fromhex(salt_hex)
    expected = bytes.fromhex(expected_hex)
    actual = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=2**14, r=8, p=1)
    return secrets.compare_digest(actual, expected)


def generate_api_key(prefix: str = "bb_live") -> tuple[str, str, str]:
    """Return (plaintext_key, key_prefix, sha256_hash). Only store prefix and hash."""
    secret = secrets.token_urlsafe(32)
    plaintext = f"{prefix}_{secret}"
    key_prefix = plaintext[:14]
    return plaintext, key_prefix, hash_api_key(plaintext)


def hash_api_key(plaintext: str) -> str:
    return hashlib.sha256(plaintext.encode("utf-8")).hexdigest()


def require_role(actual_role: str | None, minimum_role: str) -> None:
    if minimum_role not in ROLE_RANK:
        raise ValueError(f"unknown role: {minimum_role!r}")
    if actual_role is None or ROLE_RANK.get(actual_role, 0) < ROLE_RANK[minimum_role]:
        raise AuthorizationError(f"requires workspace role '{minimum_role}' or higher")

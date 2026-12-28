"""Environment-based configuration for the FastAPI service."""
from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path


def _split_csv(value: str) -> tuple[str, ...]:
    return tuple(item.strip() for item in value.split(",") if item.strip())


def _parse_bool(value: str | None, default: bool) -> bool:
    if value is None or value == "":
        return default
    return value.strip().lower() in ("1", "true", "yes", "on")


@dataclass(frozen=True)
class Settings:
    data_dir: Path = Path("bug-bounty-api-data")
    api_key: str = ""
    admin_username: str = "admin"
    admin_password: str = ""
    guest_username: str = "guest"
    guest_password: str = ""
    session_secret: str = ""
    session_ttl_seconds: int = 86400
    cookie_name: str = "bb_session"
    cookie_secure: bool = True
    cors_origins: tuple[str, ...] = field(default_factory=tuple)
    queue_backend: str = "thread"  # "thread" | "celery"
    redis_url: str = "redis://127.0.0.1:6379/0"
    celery_broker_url: str = ""
    celery_result_backend: str = ""
    rate_limit_per_minute: int = 120
    metrics_public: bool = False

    @property
    def auth_configured(self) -> bool:
        return bool(
            self.api_key
            or (self.admin_password and self.session_secret)
            or (self.guest_password and self.session_secret)
        )

    @property
    def resolved_broker_url(self) -> str:
        return self.celery_broker_url or self.redis_url

    @property
    def resolved_result_backend(self) -> str:
        return self.celery_result_backend or self.redis_url

    @classmethod
    def from_env(cls) -> "Settings":
        is_vercel = os.environ.get("VERCEL") == "1"
        default_backend = "inline" if is_vercel else "thread"
        backend = os.environ.get("BB_QUEUE_BACKEND", default_backend).strip().lower()
        if backend not in ("thread", "celery", "inline"):
            backend = default_backend
        return cls(
            data_dir=Path(os.environ.get(
                "BB_DATA_DIR",
                "/tmp/bug-bounty-api-data" if is_vercel else "bug-bounty-api-data",
            )),
            api_key=os.environ.get("BB_API_KEY", ""),
            admin_username=os.environ.get("BB_ADMIN_USERNAME", "admin"),
            admin_password=os.environ.get("BB_ADMIN_PASSWORD", ""),
            guest_username=os.environ.get("BB_GUEST_USERNAME", "guest"),
            guest_password=os.environ.get("BB_GUEST_PASSWORD", ""),
            session_secret=os.environ.get("BB_SESSION_SECRET", ""),
            session_ttl_seconds=max(60, int(os.environ.get("BB_SESSION_TTL_SECONDS", "86400"))),
            cookie_name=os.environ.get("BB_COOKIE_NAME", "bb_session"),
            cookie_secure=_parse_bool(os.environ.get("BB_COOKIE_SECURE"), default=True),
            cors_origins=_split_csv(os.environ.get("BB_CORS_ORIGINS", "")),
            queue_backend=backend,
            redis_url=os.environ.get("BB_REDIS_URL", "redis://127.0.0.1:6379/0"),
            celery_broker_url=os.environ.get("BB_CELERY_BROKER_URL", ""),
            celery_result_backend=os.environ.get("BB_CELERY_RESULT_BACKEND", ""),
            rate_limit_per_minute=max(0, int(os.environ.get("BB_API_RATE_LIMIT_PER_MINUTE", "120"))),
            metrics_public=_parse_bool(os.environ.get("BB_METRICS_PUBLIC"), default=False),
        )

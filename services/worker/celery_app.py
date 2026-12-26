"""Celery application configuration with JSON-only serialization and safe ack defaults."""
from __future__ import annotations

import os

from celery import Celery


def _redis_url() -> str:
    return os.environ.get("BB_REDIS_URL", "redis://127.0.0.1:6379/0")


def create_celery_app(
    *,
    broker_url: str | None = None,
    result_backend: str | None = None,
) -> Celery:
    broker = broker_url or os.environ.get("BB_CELERY_BROKER_URL") or _redis_url()
    backend = result_backend or os.environ.get("BB_CELERY_RESULT_BACKEND") or _redis_url()
    app = Celery("bug_bounty_worker", broker=broker, backend=backend, include=["services.worker.tasks"])
    app.conf.update(
        # JSON only: never accept pickle payloads from the queue
        task_serializer="json",
        result_serializer="json",
        accept_content=["json"],
        task_acks_late=True,
        worker_prefetch_multiplier=1,
        task_track_started=True,
        task_soft_time_limit=int(os.environ.get("BB_TASK_SOFT_TIME_LIMIT", "3300")),
        task_time_limit=int(os.environ.get("BB_TASK_TIME_LIMIT", "3600")),
        broker_connection_retry_on_startup=True,
        timezone="UTC",
        enable_utc=True,
    )
    return app


celery_app = create_celery_app()

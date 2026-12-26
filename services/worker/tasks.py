"""Celery task definitions for read-only bug bounty pipeline execution.

Tasks only accept a server-persisted `scan_id` — never raw target URLs or policy objects.
The worker loads the validated policy and scan configuration from platform.sqlite.
"""
from __future__ import annotations

import os

from services.api.service import PlatformService

from .celery_app import celery_app


@celery_app.task(name="bug_bounty.run_scan", bind=True)
def run_scan_task(self, scan_id: str) -> dict:
    resolved_dir = os.environ.get("BB_DATA_DIR", "bug-bounty-api-data")
    service = PlatformService(resolved_dir, queue_backend="celery")
    try:
        return service.run_scan_job(scan_id)
    finally:
        service.close()


def enqueue_scan(scan_id: str) -> str:
    """Enqueue a scan job on Celery/Redis and return the broker task id."""
    async_result = run_scan_task.delay(scan_id)
    return str(async_result.id)

"""Production observability and rate-limiting helpers (zero external dependencies)."""
from __future__ import annotations

import json
import logging
import threading
import time
from collections import defaultdict, deque


class JsonLogFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        payload = {
            "ts": self.formatTime(record, "%Y-%m-%dT%H:%M:%SZ"),
            "level": record.levelname,
            "logger": record.name,
            "message": record.getMessage(),
        }
        extra = getattr(record, "structured", None)
        if isinstance(extra, dict):
            payload.update(extra)
        return json.dumps(payload, default=str)


def configure_json_logger(name: str = "bug_bounty.api") -> logging.Logger:
    logger = logging.getLogger(name)
    if not logger.handlers:
        handler = logging.StreamHandler()
        handler.setFormatter(JsonLogFormatter())
        logger.addHandler(handler)
        logger.setLevel(logging.INFO)
        logger.propagate = False
    return logger


class MetricsRegistry:
    """Thread-safe minimal Prometheus text exposition registry."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._requests_total: dict[tuple[str, str, str], int] = defaultdict(int)
        self._duration_ms_sum = 0.0
        self._duration_ms_count = 0

    def observe_request(self, method: str, path: str, status_code: int, duration_ms: float) -> None:
        status_cls = f"{status_code // 100}xx"
        with self._lock:
            self._requests_total[(method, path, status_cls)] += 1
            self._duration_ms_sum += max(0.0, duration_ms)
            self._duration_ms_count += 1

    def render_prometheus(self) -> str:
        lines = [
            "# HELP bb_http_requests_total Total HTTP requests handled by the API.",
            "# TYPE bb_http_requests_total counter",
        ]
        with self._lock:
            for (method, path, status_cls), count in sorted(self._requests_total.items()):
                esc_path = path.replace("\\", "\\\\").replace('"', '\\"')
                lines.append(
                    f'bb_http_requests_total{{method="{method}",path="{esc_path}",status_class="{status_cls}"}} {count}'
                )
            lines.extend([
                "# HELP bb_http_request_duration_ms_sum Total HTTP request duration in milliseconds.",
                "# TYPE bb_http_request_duration_ms_sum counter",
                f"bb_http_request_duration_ms_sum {self._duration_ms_sum:.3f}",
                "# HELP bb_http_request_duration_ms_count Total timed HTTP requests.",
                "# TYPE bb_http_request_duration_ms_count counter",
                f"bb_http_request_duration_ms_count {self._duration_ms_count}",
            ])
        return "\n".join(lines) + "\n"


class SlidingWindowRateLimiter:
    """Simple per-client sliding-window limiter (default 120 req/60s)."""

    def __init__(self, limit: int = 120, window_seconds: float = 60.0):
        self.limit = limit
        self.window_seconds = window_seconds
        self._lock = threading.Lock()
        self._hits: dict[str, deque[float]] = defaultdict(deque)

    def allow(self, key: str) -> bool:
        if self.limit <= 0:
            return True
        now = time.monotonic()
        cutoff = now - self.window_seconds
        with self._lock:
            bucket = self._hits[key]
            while bucket and bucket[0] <= cutoff:
                bucket.popleft()
            if len(bucket) >= self.limit:
                return False
            bucket.append(now)
            return True

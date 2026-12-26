"""Pluggable object storage adapter (local disk or S3-compatible: AWS S3, R2, MinIO)."""
from __future__ import annotations

import os
from pathlib import Path, PurePosixPath
from typing import Protocol


class ArtifactStorage(Protocol):
    def put_bytes(self, key: str, data: bytes, *, content_type: str = "application/octet-stream") -> str: ...
    def get_bytes(self, key: str) -> bytes: ...
    def delete(self, key: str) -> None: ...


def _sanitize_key(key: str) -> str:
    raw = key.replace("\\", "/")
    if not raw or raw.startswith("/"):
        raise ValueError(f"invalid storage key: {key!r}")
    parsed = PurePosixPath(raw)
    if ".." in parsed.parts or str(parsed) in ("", "."):
        raise ValueError(f"invalid storage key: {key!r}")
    return str(parsed)


class LocalArtifactStorage:
    def __init__(self, base_dir: str | Path):
        self.base_dir = Path(base_dir).resolve()
        self.base_dir.mkdir(parents=True, exist_ok=True)

    def _resolve(self, key: str) -> Path:
        clean = _sanitize_key(key)
        candidate = (self.base_dir / clean).resolve()
        if not candidate.is_relative_to(self.base_dir):
            raise ValueError(f"storage key escapes base directory: {key!r}")
        return candidate

    def put_bytes(self, key: str, data: bytes, *, content_type: str = "application/octet-stream") -> str:
        clean = _sanitize_key(key)
        path = self._resolve(clean)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        return clean

    def get_bytes(self, key: str) -> bytes:
        path = self._resolve(key)
        if not path.is_file():
            raise FileNotFoundError(key)
        return path.read_bytes()

    def delete(self, key: str) -> None:
        self._resolve(key).unlink(missing_ok=True)


class S3ArtifactStorage:
    """S3-compatible object storage (requires optional extra `.[storage]` / boto3)."""

    def __init__(
        self,
        bucket: str,
        *,
        prefix: str = "artifacts/",
        endpoint_url: str | None = None,
        region_name: str | None = None,
    ):
        import boto3  # lazy import so core/API installs stay lean

        self.bucket = bucket
        self.prefix = prefix.strip("/") + "/" if prefix.strip("/") else ""
        self._client = boto3.client("s3", endpoint_url=endpoint_url or None, region_name=region_name or None)

    def _full_key(self, key: str) -> str:
        return f"{self.prefix}{_sanitize_key(key)}"

    def put_bytes(self, key: str, data: bytes, *, content_type: str = "application/octet-stream") -> str:
        clean = _sanitize_key(key)
        self._client.put_object(Bucket=self.bucket, Key=self._full_key(clean), Body=data, ContentType=content_type)
        return clean

    def get_bytes(self, key: str) -> bytes:
        obj = self._client.get_object(Bucket=self.bucket, Key=self._full_key(key))
        return obj["Body"].read()

    def delete(self, key: str) -> None:
        self._client.delete_object(Bucket=self.bucket, Key=self._full_key(key))


def build_storage(local_dir: str | Path = "bug-bounty-api-data/artifacts") -> ArtifactStorage:
    backend = os.environ.get("BB_STORAGE_BACKEND", "local").strip().lower()
    if backend == "s3":
        bucket = os.environ.get("BB_S3_BUCKET", "").strip()
        if not bucket:
            raise ValueError("BB_S3_BUCKET is required when BB_STORAGE_BACKEND=s3")
        return S3ArtifactStorage(
            bucket=bucket,
            prefix=os.environ.get("BB_S3_PREFIX", "artifacts/"),
            endpoint_url=os.environ.get("BB_S3_ENDPOINT_URL") or None,
            region_name=os.environ.get("BB_S3_REGION") or None,
        )
    return LocalArtifactStorage(local_dir)

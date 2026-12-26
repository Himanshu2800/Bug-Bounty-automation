"""WAL-safe online SQLite backup and retention pruning CLI.

Usage:
    python -m services.api.backup --data-dir /data/api --out-dir /backups --retain-days 14
"""
from __future__ import annotations

import argparse
import hashlib
import json
import shutil
import sqlite3
import time
from datetime import datetime, timezone
from pathlib import Path


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _sqlite_backup(src_path: Path, dst_path: Path) -> None:
    dst_path.parent.mkdir(parents=True, exist_ok=True)
    src = sqlite3.connect(str(src_path))
    dst = sqlite3.connect(str(dst_path))
    try:
        src.backup(dst)
    finally:
        dst.close()
        src.close()


def backup_data_dir(data_dir: str | Path, out_dir: str | Path, *, retain_days: int = 14) -> dict:
    src_root = Path(data_dir).resolve()
    out_root = Path(out_dir).resolve()
    out_root.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    snap_dir = out_root / f"backup-{stamp}"
    snap_dir.mkdir(parents=True, exist_ok=True)

    files: list[dict] = []
    for candidate in sorted(src_root.rglob("*.sqlite")):
        rel = candidate.relative_to(src_root)
        target = snap_dir / rel
        _sqlite_backup(candidate, target)
        files.append({"path": str(rel).replace("\\", "/"), "size": target.stat().st_size, "sha256": _sha256(target)})

    manifest = {"created_at": stamp, "source": str(src_root), "files": files}
    (snap_dir / "manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")

    pruned = 0
    if retain_days >= 0:
        cutoff = time.time() - (retain_days * 86400)
        for entry in out_root.iterdir():
            if entry.is_dir() and entry.name.startswith("backup-") and entry != snap_dir:
                if entry.stat().st_mtime < cutoff:
                    shutil.rmtree(entry)
                    pruned += 1

    return {"snapshot": str(snap_dir), "file_count": len(files), "pruned": pruned, "files": files}


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Create a WAL-safe backup of platform SQLite databases.")
    parser.add_argument("--data-dir", required=True)
    parser.add_argument("--out-dir", required=True)
    parser.add_argument("--retain-days", type=int, default=14)
    args = parser.parse_args(argv)
    result = backup_data_dir(args.data_dir, args.out_dir, retain_days=args.retain_days)
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

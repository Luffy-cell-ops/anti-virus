from __future__ import annotations

import os
import shutil
from pathlib import Path
import psutil
from humanfriendly import format_size


def summarize_disk_usage() -> dict:
    usage = shutil.disk_usage("/")
    return {
        "total": format_size(usage.total),
        "used": format_size(usage.used),
        "free": format_size(usage.free),
        "percent": round(usage.used / usage.total * 100, 2),
    }


def _safe_remove(path: Path, counters: dict):
    try:
        if path.is_file() or path.is_symlink():
            size = path.stat().st_size
            path.unlink(missing_ok=True)
            counters["files_removed"] += 1
            counters["bytes_freed"] += size
        elif path.is_dir():
            for child in path.rglob("*"):
                if child.is_file():
                    size = child.stat().st_size
                    child.unlink(missing_ok=True)
                    counters["files_removed"] += 1
                    counters["bytes_freed"] += size
            shutil.rmtree(path, ignore_errors=True)
            counters["dirs_removed"] += 1
    except Exception:
        counters["errors"] += 1


def clean_temp_and_cache() -> dict:
    candidates = [
        Path("/tmp"),
        Path.home() / ".cache",
        Path.home() / "Downloads" / "__temp__",
    ]
    counters = {"files_removed": 0, "dirs_removed": 0, "bytes_freed": 0, "errors": 0}
    for p in candidates:
        if p.exists():
            _safe_remove(p, counters)
    counters["human_bytes_freed"] = format_size(counters["bytes_freed"]) 
    return counters


from __future__ import annotations

import psutil
from typing import List, Dict, Tuple


def list_processes() -> List[Dict]:
    processes = []
    for proc in psutil.process_iter(attrs=["pid", "name", "username", "cpu_percent", "memory_info"]):
        info = proc.info
        mem = getattr(info.get("memory_info"), "rss", 0)
        processes.append({
            "pid": info.get("pid"),
            "name": info.get("name"),
            "user": info.get("username"),
            "cpu": info.get("cpu_percent"),
            "rss": mem,
        })
    processes.sort(key=lambda p: (p["cpu"] or 0), reverse=True)
    return processes


def terminate_process(pid: int) -> Tuple[bool, str | None]:
    try:
        proc = psutil.Process(pid)
        proc.terminate()
        return True, None
    except Exception as e:
        return False, str(e)


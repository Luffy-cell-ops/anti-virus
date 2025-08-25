from __future__ import annotations

from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler, FileSystemEvent
from collections import deque
from threading import Lock
from typing import List, Dict
from pathlib import Path
import time


class _EventHandler(FileSystemEventHandler):
    def __init__(self, buffer: deque, lock: Lock):
        super().__init__()
        self.buffer = buffer
        self.lock = lock

    def on_any_event(self, event: FileSystemEvent):
        record = {
            "type": event.event_type,
            "src_path": str(event.src_path),
            "is_directory": bool(getattr(event, "is_directory", False)),
            "timestamp": time.time(),
        }
        with self.lock:
            self.buffer.appendleft(record)
            while len(self.buffer) > 1000:
                self.buffer.pop()


class SecurityMonitor:
    def __init__(self):
        self._observer: Observer | None = None
        self._events: deque = deque()
        self._lock = Lock()
        self.is_running: bool = False
        self._path: str | None = None

    def start(self, path: str):
        if self.is_running:
            return
        directory = Path(path)
        directory.mkdir(parents=True, exist_ok=True)
        handler = _EventHandler(self._events, self._lock)
        self._observer = Observer()
        self._observer.schedule(handler, str(directory), recursive=True)
        self._observer.start()
        self.is_running = True
        self._path = str(directory)

    def stop(self):
        if self._observer is not None:
            self._observer.stop()
            self._observer.join(timeout=5)
            self._observer = None
        self.is_running = False
        self._path = None

    def get_events(self, limit: int = 100) -> List[Dict]:
        with self._lock:
            return list(list(self._events)[0:limit])


security_monitor = SecurityMonitor()


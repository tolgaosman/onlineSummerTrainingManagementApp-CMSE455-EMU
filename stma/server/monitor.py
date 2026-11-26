"""Health and traffic statistics shown on the Sysadmin dashboard."""

from __future__ import annotations

import os
import threading
import time
from collections import defaultdict
from typing import Any, Dict

try:
    import psutil
except ImportError:          # psutil is optional - the dashboard degrades gracefully
    psutil = None


class Monitor:
    COUNTERS = ("connections_total", "logins_ok", "logins_failed", "registrations",
                "messages_relayed", "documents_stored", "documents_fetched",
                "sessions_established", "key_rotations", "security_violations",
                "bytes_in", "bytes_out")

    def __init__(self):
        self.started_at = time.time()
        self._lock = threading.Lock()
        self.counters: Dict[str, int] = defaultdict(int)
        self._process = psutil.Process(os.getpid()) if psutil else None
        if self._process:
            self._process.cpu_percent(None)          # prime the measurement

    def inc(self, name: str, amount: int = 1) -> None:
        with self._lock:
            self.counters[name] += amount

    def snapshot(self) -> Dict[str, Any]:
        with self._lock:
            data = {name: self.counters.get(name, 0) for name in self.COUNTERS}
        data["uptime"] = time.time() - self.started_at
        data["started_at"] = self.started_at
        if psutil:
            data["cpu_system"] = psutil.cpu_percent(None)
            data["mem_system"] = psutil.virtual_memory().percent
            data["cpu_process"] = self._process.cpu_percent(None)
            data["mem_process_mb"] = self._process.memory_info().rss / (1024 * 1024)
            data["threads"] = self._process.num_threads()
        else:
            data.update(cpu_system=None, mem_system=None, cpu_process=None,
                        mem_process_mb=None, threads=threading.active_count())
        return data

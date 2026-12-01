"""Temporary block after repeated failed logins.

Failures are counted per (account, source address): somebody guessing a
password blocks only their own computer, not the owner of the account. The
block expires by itself; locking an account for good is a Sysadmin decision.
"""

from __future__ import annotations

import threading
import time
from typing import Callable, Dict, Optional, Tuple

from ..common import config


class LoginThrottle:
    def __init__(self, max_failures: int = config.MAX_FAILED_LOGINS,
                 block_seconds: int = config.LOCKOUT_SECONDS,
                 clock: Callable[[], float] = time.monotonic):
        self.max_failures = max_failures
        self.block_seconds = block_seconds
        self._clock = clock
        self._lock = threading.Lock()
        # (username, ip) -> (attempts, blocked_until or 0)
        self._state: Dict[Tuple[str, str], Tuple[int, float]] = {}

    def attempt(self, username: str, ip: str) -> Tuple[float, int]:
        """Count a login attempt BEFORE the password is checked, so that parallel
        guesses cannot slip through. Returns (seconds still blocked, attempts);
        the attempt may proceed only if the first value is 0."""
        key = (username, ip)
        with self._lock:
            now = self._clock()
            count, until = self._state.get(key, (0, 0.0))
            if until:
                if now < until:
                    return until - now, count
                count = 0                                   # the block has expired
            count += 1
            until = now + self.block_seconds if count >= self.max_failures else 0.0
            self._state[key] = (count, until)
            return 0.0, count

    def clear(self, username: str, ip: Optional[str] = None) -> None:
        """Forget the attempts of an account (from one address, or from all)."""
        with self._lock:
            for key in [k for k in self._state if k[0] == username and ip in (None, k[1])]:
                del self._state[key]

    def is_blocked(self, username: str) -> bool:
        with self._lock:
            now = self._clock()
            return any(k[0] == username and now < until
                       for k, (_, until) in self._state.items())

"""Tamper-evident (hash-chained) audit log.

Each entry stores   hash_i = SHA-256(hash_{i-1} || canonical(entry_i)).
Deleting, inserting or editing any row breaks the chain, which the
Sysadmin can check with "Verify log integrity" in the admin console.
Log entries contain only metadata - never message or document content.
"""

from __future__ import annotations

import hashlib
import threading
import time
from typing import Any, Callable, Dict, List, Optional

from ..common.crypto_utils import canonical_json
from .database import Database

GENESIS_HASH = "0" * 64


def _entry_hash(prev_hash: str, ts: float, event: str, username: Optional[str],
                ip: Optional[str], details: str) -> str:
    body = canonical_json({"ts": ts, "event": event, "username": username or "",
                           "ip": ip or "", "details": details})
    return hashlib.sha256(prev_hash.encode("ascii") + body).hexdigest()


class AuditLog:
    def __init__(self, db: Database, echo: Optional[Callable[[str], None]] = print):
        self.db = db
        self.echo = echo
        self._lock = threading.Lock()

    def log(self, event: str, username: Optional[str] = None, ip: Optional[str] = None,
            details: str = "") -> None:
        with self._lock:
            last = self.db.query_one("SELECT hash FROM audit_log ORDER BY id DESC LIMIT 1")
            prev_hash = last["hash"] if last else GENESIS_HASH
            ts = time.time()
            h = _entry_hash(prev_hash, ts, event, username, ip, details)
            self.db.execute("INSERT INTO audit_log (ts, event, username, ip, details, prev_hash, "
                            "hash) VALUES (?,?,?,?,?,?,?)",
                            (ts, event, username, ip, details, prev_hash, h))
        if self.echo:
            stamp = time.strftime("%H:%M:%S", time.localtime(ts))
            self.echo(f"[{stamp}] {event:<22} user={username or '-':<12} ip={ip or '-':<15} {details}")

    def entries(self, since_id: int = 0, limit: int = 500) -> List[Dict[str, Any]]:
        return self.db.query("SELECT * FROM audit_log WHERE id > ? ORDER BY id LIMIT ?",
                             (since_id, limit))

    def verify_chain(self) -> Dict[str, Any]:
        """Recompute the whole chain. Returns {'ok': bool, 'checked': n, 'broken_at': id}."""
        prev = GENESIS_HASH
        rows = self.db.query("SELECT * FROM audit_log ORDER BY id")
        for row in rows:
            expected = _entry_hash(prev, row["ts"], row["event"], row["username"], row["ip"],
                                   row["details"] or "")
            if row["prev_hash"] != prev or row["hash"] != expected:
                return {"ok": False, "checked": len(rows), "broken_at": row["id"]}
            prev = row["hash"]
        return {"ok": True, "checked": len(rows), "broken_at": None}

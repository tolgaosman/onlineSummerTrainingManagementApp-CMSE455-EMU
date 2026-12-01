"""Tamper-evident (keyed, hash-chained) audit log.

Each entry stores   hash_i = HMAC-SHA256(K_audit, hash_{i-1} || canonical(entry_i)).

* K_audit is kept in a file next to the server keys, not in the database, so
  somebody who can only write to the database cannot recompute the chain.
* The newest hash is also written to a second file (the chain "head"). Each
  new entry is chained to that head, so deleting the newest rows is detected,
  even after further entries have been added.

Somebody who can also read and write the server's key files is outside what
this log can detect. Log entries contain only metadata - never message or
document content.
"""

from __future__ import annotations

import os
import threading
import time
from typing import Any, Callable, Dict, List, Optional

from ..common.crypto_utils import canonical_json, hmac_sha256, random_bytes
from .database import Database

GENESIS_HASH = "0" * 64


class AuditLog:
    def __init__(self, db: Database, echo: Optional[Callable[[str], None]] = print):
        self.db = db
        self.echo = echo
        self._lock = threading.Lock()
        key_dir = db.path.parent / "keys"
        key_dir.mkdir(parents=True, exist_ok=True)
        key_file = key_dir / "audit.key"
        if not key_file.exists():
            key_file.write_bytes(random_bytes(32))
        self._key = key_file.read_bytes()
        self._head_file = key_dir / "audit.head"
        self._recover_head()

    def _entry_hash(self, prev_hash: str, ts: float, event: str, username: Optional[str],
                    ip: Optional[str], details: str) -> str:
        body = canonical_json({"ts": ts, "event": event, "username": username or "",
                               "ip": ip or "", "details": details})
        return hmac_sha256(self._key, prev_hash.encode("utf-8") + body).hex()

    def _row_hash(self, prev_hash: str, row: Dict[str, Any]) -> str:
        return self._entry_hash(prev_hash, row["ts"], row["event"], row["username"], row["ip"],
                                row["details"] or "")

    def _read_head(self) -> str:
        # read from disk every time: "--create-admin" may log from a second process
        if not self._head_file.exists():
            return GENESIS_HASH
        return self._head_file.read_text("utf-8").strip()

    def _write_head(self, value: str) -> None:
        tmp = self._head_file.with_name("audit.head.tmp")
        tmp.write_text(value, "utf-8")
        os.replace(tmp, self._head_file)

    def _recover_head(self) -> None:
        """The server may have stopped between storing an entry and updating the head."""
        head = self._read_head()
        last = self.db.query_one("SELECT * FROM audit_log ORDER BY id DESC LIMIT 1")
        if last and last["prev_hash"] == head and last["hash"] == self._row_hash(head, last):
            self._write_head(last["hash"])

    def log(self, event: str, username: Optional[str] = None, ip: Optional[str] = None,
            details: str = "") -> None:
        with self._lock:
            prev_hash = self._read_head()
            ts = time.time()
            h = self._entry_hash(prev_hash, ts, event, username, ip, details)
            self.db.execute("INSERT INTO audit_log (ts, event, username, ip, details, prev_hash, "
                            "hash) VALUES (?,?,?,?,?,?,?)",
                            (ts, event, username, ip, details, prev_hash, h))
            self._write_head(h)
        if self.echo:
            stamp = time.strftime("%H:%M:%S", time.localtime(ts))
            self.echo(f"[{stamp}] {event:<22} user={username or '-':<12} ip={ip or '-':<15} {details}")

    def entries(self, since_id: int = 0, limit: int = 500) -> List[Dict[str, Any]]:
        return self.db.query("SELECT * FROM audit_log WHERE id > ? ORDER BY id LIMIT ?",
                             (since_id, limit))

    def verify_chain(self) -> Dict[str, Any]:
        """Recompute the whole chain. Returns {'ok': bool, 'checked': n, 'broken_at': id};
        if the newest entries are missing, broken_at is the first id after the last row."""
        with self._lock:                                    # no appends while checking
            rows = self.db.query("SELECT * FROM audit_log ORDER BY id")
            head = self._read_head()
        prev = GENESIS_HASH
        for row in rows:
            if row["prev_hash"] != prev or row["hash"] != self._row_hash(prev, row):
                return {"ok": False, "checked": len(rows), "broken_at": row["id"]}
            prev = row["hash"]
        if prev != head:
            return {"ok": False, "checked": len(rows),
                    "broken_at": rows[-1]["id"] + 1 if rows else 1}
        return {"ok": True, "checked": len(rows), "broken_at": None}

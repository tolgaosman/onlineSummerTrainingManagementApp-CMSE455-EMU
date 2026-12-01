"""SQLite data-access layer of the STMA server.

The database only ever contains:
  * salted PBKDF2 password hashes (never passwords),
  * PUBLIC keys of the users (private keys never leave the client machines),
  * RSA-wrapped DES session keys (unreadable without a client's private key),
  * DES-encrypted chat messages and metadata of DES-encrypted documents,
  * a hash-chained audit log.
"""

from __future__ import annotations

import sqlite3
import threading
import time
from pathlib import Path
from typing import Any, Dict, List, Optional

SCHEMA = """
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS users (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    username        TEXT    NOT NULL UNIQUE,
    role            TEXT    NOT NULL CHECK (role IN ('student','evaluator','sysadmin')),
    pwd_hash        BLOB    NOT NULL,
    salt            BLOB    NOT NULL,
    iterations      INTEGER NOT NULL,
    locked          INTEGER NOT NULL DEFAULT 0,
    approved        INTEGER NOT NULL DEFAULT 1,
    failed_attempts INTEGER NOT NULL DEFAULT 0,
    created_at      REAL    NOT NULL,
    last_login      REAL
);

CREATE TABLE IF NOT EXISTS public_keys (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id     INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    version     INTEGER NOT NULL,
    enc_pem     TEXT    NOT NULL,
    sig_pem     TEXT    NOT NULL,
    enc_fp      TEXT    NOT NULL,
    sig_fp      TEXT    NOT NULL,
    created_at  REAL    NOT NULL,
    registered_at REAL  NOT NULL,
    expires_at  REAL,
    status      TEXT    NOT NULL DEFAULT 'active' CHECK (status IN ('active','expired')),
    record_sig  TEXT    NOT NULL,
    UNIQUE (user_id, version)
);

CREATE TABLE IF NOT EXISTS chat_sessions (
    id                TEXT    PRIMARY KEY,
    initiator_id      INTEGER NOT NULL REFERENCES users(id),
    responder_id      INTEGER NOT NULL REFERENCES users(id),
    wrapped_initiator TEXT    NOT NULL,
    wrapped_responder TEXT    NOT NULL,
    ver_initiator     INTEGER NOT NULL,
    ver_responder     INTEGER NOT NULL,
    signature         TEXT    NOT NULL,
    sig_ver           INTEGER NOT NULL,
    created_at        REAL    NOT NULL,
    active            INTEGER NOT NULL DEFAULT 1
);

CREATE TABLE IF NOT EXISTS messages (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id  TEXT    NOT NULL REFERENCES chat_sessions(id),
    sender_id   INTEGER NOT NULL REFERENCES users(id),
    receiver_id INTEGER NOT NULL REFERENCES users(id),
    iv          BLOB    NOT NULL,
    ciphertext  BLOB    NOT NULL,
    ts          REAL    NOT NULL,
    delivered   INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS documents (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    uuid         TEXT    NOT NULL UNIQUE,
    session_id   TEXT    NOT NULL REFERENCES chat_sessions(id),
    sender_id    INTEGER NOT NULL REFERENCES users(id),
    receiver_id  INTEGER NOT NULL REFERENCES users(id),
    doc_type     TEXT    NOT NULL,
    storage_path TEXT    NOT NULL,
    iv           BLOB    NOT NULL,
    size         INTEGER NOT NULL,
    ct_sha256    TEXT    NOT NULL,
    ts           REAL    NOT NULL,
    delivered    INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS audit_log (
    id        INTEGER PRIMARY KEY AUTOINCREMENT,
    ts        REAL NOT NULL,
    event     TEXT NOT NULL,
    username  TEXT,
    ip        TEXT,
    details   TEXT,
    prev_hash TEXT NOT NULL,
    hash      TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_msg_session ON messages(session_id);
CREATE INDEX IF NOT EXISTS idx_doc_session ON documents(session_id);
CREATE INDEX IF NOT EXISTS idx_keys_user   ON public_keys(user_id);
"""


class Database:
    """Thread-safe wrapper around a single SQLite connection."""

    def __init__(self, path: Path):
        self.path = Path(path)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(str(self.path), check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA journal_mode=WAL")
        self._conn.executescript(SCHEMA)
        self._conn.commit()

    # ------------------------------------------------------------------ utils
    def execute(self, sql: str, params: tuple = ()) -> sqlite3.Cursor:
        with self._lock:
            cur = self._conn.execute(sql, params)
            self._conn.commit()
            return cur

    def query(self, sql: str, params: tuple = ()) -> List[Dict[str, Any]]:
        with self._lock:
            return [dict(r) for r in self._conn.execute(sql, params).fetchall()]

    def query_one(self, sql: str, params: tuple = ()) -> Optional[Dict[str, Any]]:
        rows = self.query(sql, params)
        return rows[0] if rows else None

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    # ------------------------------------------------------------------ users
    def create_user(self, username: str, role: str, pwd_hash: bytes, salt: bytes,
                    iterations: int, approved: bool = True) -> int:
        cur = self.execute(
            "INSERT INTO users (username, role, pwd_hash, salt, iterations, approved, "
            "created_at) VALUES (?,?,?,?,?,?,?)",
            (username, role, pwd_hash, salt, iterations, int(approved), time.time()))
        return cur.lastrowid

    def get_user(self, username: str) -> Optional[Dict[str, Any]]:
        return self.query_one("SELECT * FROM users WHERE username = ?", (username,))

    def get_user_by_id(self, user_id: int) -> Optional[Dict[str, Any]]:
        return self.query_one("SELECT * FROM users WHERE id = ?", (user_id,))

    def list_users(self, role: Optional[str] = None) -> List[Dict[str, Any]]:
        if role:
            return self.query("SELECT * FROM users WHERE role = ? ORDER BY username", (role,))
        return self.query("SELECT * FROM users ORDER BY role, username")

    def record_login_failure(self, user_id: int, max_failures: int) -> int:
        with self._lock:
            self.execute("UPDATE users SET failed_attempts = failed_attempts + 1 WHERE id = ?",
                         (user_id,))
            row = self.get_user_by_id(user_id)
            if row["failed_attempts"] >= max_failures:
                self.execute("UPDATE users SET locked = 1 WHERE id = ?", (user_id,))
            return row["failed_attempts"]

    def record_login_success(self, user_id: int) -> None:
        self.execute("UPDATE users SET failed_attempts = 0, last_login = ? WHERE id = ?",
                     (time.time(), user_id))

    def set_locked(self, user_id: int, locked: bool) -> None:
        self.execute("UPDATE users SET locked = ?, failed_attempts = 0 WHERE id = ?",
                     (1 if locked else 0, user_id))

    def set_approved(self, user_id: int) -> None:
        self.execute("UPDATE users SET approved = 1 WHERE id = ?", (user_id,))

    # ------------------------------------------------------------ public keys
    def add_public_key(self, user_id: int, version: int, enc_pem: str, sig_pem: str,
                       enc_fp: str, sig_fp: str, created_at: float, record_sig: str) -> None:
        with self._lock:
            now = time.time()
            self.execute("UPDATE public_keys SET status='expired', expires_at=? "
                         "WHERE user_id=? AND status='active'", (now, user_id))
            self.execute(
                "INSERT INTO public_keys (user_id, version, enc_pem, sig_pem, enc_fp, sig_fp, "
                "created_at, registered_at, record_sig) VALUES (?,?,?,?,?,?,?,?,?)",
                (user_id, version, enc_pem, sig_pem, enc_fp, sig_fp, created_at, now, record_sig))

    def current_key(self, user_id: int) -> Optional[Dict[str, Any]]:
        return self.query_one("SELECT * FROM public_keys WHERE user_id=? "
                              "ORDER BY version DESC LIMIT 1", (user_id,))

    def all_keys(self, user_id: int) -> List[Dict[str, Any]]:
        return self.query("SELECT * FROM public_keys WHERE user_id=? ORDER BY version",
                          (user_id,))

    def all_keys_overview(self) -> List[Dict[str, Any]]:
        return self.query(
            "SELECT u.username, u.role, k.version, k.enc_fp, k.sig_fp, k.created_at, "
            "k.expires_at, k.status FROM public_keys k JOIN users u ON u.id = k.user_id "
            "ORDER BY u.username, k.version DESC")

    # --------------------------------------------------------------- sessions
    def add_session(self, session_id: str, initiator_id: int, responder_id: int,
                    wrapped_initiator: str, wrapped_responder: str, ver_initiator: int,
                    ver_responder: int, signature: str, sig_ver: int, created_at: float) -> None:
        with self._lock:
            self.execute("UPDATE chat_sessions SET active = 0 WHERE active = 1 AND "
                         "((initiator_id=? AND responder_id=?) OR (initiator_id=? AND responder_id=?))",
                         (initiator_id, responder_id, responder_id, initiator_id))
            self.execute(
                "INSERT INTO chat_sessions (id, initiator_id, responder_id, wrapped_initiator, "
                "wrapped_responder, ver_initiator, ver_responder, signature, sig_ver, created_at) "
                "VALUES (?,?,?,?,?,?,?,?,?,?)",
                (session_id, initiator_id, responder_id, wrapped_initiator, wrapped_responder,
                 ver_initiator, ver_responder, signature, sig_ver, created_at))

    def get_session(self, session_id: str) -> Optional[Dict[str, Any]]:
        return self.query_one("SELECT * FROM chat_sessions WHERE id = ?", (session_id,))

    def sessions_between(self, a: int, b: int) -> List[Dict[str, Any]]:
        return self.query(
            "SELECT * FROM chat_sessions WHERE (initiator_id=? AND responder_id=?) OR "
            "(initiator_id=? AND responder_id=?) ORDER BY created_at", (a, b, b, a))

    def deactivate_sessions_of(self, user_id: int) -> None:
        self.execute("UPDATE chat_sessions SET active = 0 WHERE initiator_id=? OR responder_id=?",
                     (user_id, user_id))

    # --------------------------------------------------------------- messages
    def add_message(self, session_id: str, sender_id: int, receiver_id: int, iv: bytes,
                    ct: bytes) -> int:
        cur = self.execute("INSERT INTO messages (session_id, sender_id, receiver_id, iv, "
                           "ciphertext, ts) VALUES (?,?,?,?,?,?)",
                           (session_id, sender_id, receiver_id, iv, ct, time.time()))
        return cur.lastrowid

    def messages_between(self, a: int, b: int) -> List[Dict[str, Any]]:
        return self.query(
            "SELECT * FROM messages WHERE (sender_id=? AND receiver_id=?) OR "
            "(sender_id=? AND receiver_id=?) ORDER BY id", (a, b, b, a))

    def set_message_delivered(self, message_id: int) -> None:
        self.execute("UPDATE messages SET delivered=1 WHERE id=?", (message_id,))

    def messages_overview(self, limit: int = 200) -> List[Dict[str, Any]]:
        return self.query(
            "SELECT m.id, m.session_id, s.username AS sender, r.username AS receiver, "
            "m.ciphertext, m.ts, m.delivered FROM messages m JOIN users s ON s.id = m.sender_id "
            "JOIN users r ON r.id = m.receiver_id ORDER BY m.id DESC LIMIT ?", (limit,))

    def mark_delivered(self, receiver_id: int, sender_id: int) -> None:
        self.execute("UPDATE messages SET delivered=1 WHERE receiver_id=? AND sender_id=?",
                     (receiver_id, sender_id))
        self.execute("UPDATE documents SET delivered=1 WHERE receiver_id=? AND sender_id=?",
                     (receiver_id, sender_id))

    def unread_counts(self, receiver_id: int) -> Dict[int, int]:
        rows = self.query(
            "SELECT sender_id, COUNT(*) AS n FROM ("
            " SELECT sender_id FROM messages WHERE receiver_id=? AND delivered=0"
            " UNION ALL SELECT sender_id FROM documents WHERE receiver_id=? AND delivered=0)"
            " GROUP BY sender_id", (receiver_id, receiver_id))
        return {r["sender_id"]: r["n"] for r in rows}

    # -------------------------------------------------------------- documents
    def add_document(self, uuid: str, session_id: str, sender_id: int, receiver_id: int,
                     doc_type: str, storage_path: str, iv: bytes, size: int,
                     ct_sha256: str) -> int:
        cur = self.execute(
            "INSERT INTO documents (uuid, session_id, sender_id, receiver_id, doc_type, "
            "storage_path, iv, size, ct_sha256, ts) VALUES (?,?,?,?,?,?,?,?,?,?)",
            (uuid, session_id, sender_id, receiver_id, doc_type, storage_path, iv, size,
             ct_sha256, time.time()))
        return cur.lastrowid

    def get_document(self, doc_id: int) -> Optional[Dict[str, Any]]:
        return self.query_one("SELECT * FROM documents WHERE id = ?", (doc_id,))

    def documents_between(self, a: int, b: int) -> List[Dict[str, Any]]:
        return self.query(
            "SELECT * FROM documents WHERE (sender_id=? AND receiver_id=?) OR "
            "(sender_id=? AND receiver_id=?) ORDER BY id", (a, b, b, a))

    def documents_overview(self) -> List[Dict[str, Any]]:
        return self.query(
            "SELECT d.id, d.uuid, s.username AS sender, r.username AS receiver, d.doc_type, "
            "d.size, d.ct_sha256, d.ts, d.delivered, d.storage_path FROM documents d "
            "JOIN users s ON s.id = d.sender_id JOIN users r ON r.id = d.receiver_id "
            "ORDER BY d.id DESC")

    # ------------------------------------------------------------- statistics
    def counts(self) -> Dict[str, int]:
        out = {}
        for table in ("users", "public_keys", "chat_sessions", "messages", "documents",
                      "audit_log"):
            out[table] = self.query_one(f"SELECT COUNT(*) AS n FROM {table}")["n"]
        return out

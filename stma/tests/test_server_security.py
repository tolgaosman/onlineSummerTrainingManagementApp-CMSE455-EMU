"""Tests of the server's own protections: audit log and login throttling."""

import pytest

from stma.server.audit import GENESIS_HASH, AuditLog
from stma.server.database import Database
from stma.server.throttle import LoginThrottle


@pytest.fixture
def audit(tmp_path):
    db = Database(tmp_path / "stma.db")
    log = AuditLog(db, echo=None)
    for i in range(5):
        log.log("EVENT", "alice", "10.0.0.2", f"entry {i}")
    assert log.verify_chain()["ok"]
    yield log
    db.close()


def test_audit_detects_deleted_newest_entries(audit):
    audit.db.execute("DELETE FROM audit_log WHERE id > 3")
    assert audit.verify_chain() == {"ok": False, "checked": 3, "broken_at": 4}
    # logging (even after a restart) must not repair the gap
    restarted = AuditLog(audit.db, echo=None)
    restarted.log("SERVER_STARTED")
    result = restarted.verify_chain()
    assert not result["ok"] and result["broken_at"] == 6


def test_audit_chain_cannot_be_recomputed_without_the_key(audit):
    import hashlib

    from stma.common.crypto_utils import canonical_json
    prev = GENESIS_HASH
    for row in audit.db.query("SELECT * FROM audit_log ORDER BY id"):
        body = canonical_json({"ts": row["ts"], "event": row["event"], "username": "mallory",
                               "ip": row["ip"], "details": row["details"]})
        forged = hashlib.sha256(prev.encode() + body).hexdigest()
        audit.db.execute("UPDATE audit_log SET username='mallory', prev_hash=?, hash=? "
                         "WHERE id=?", (prev, forged, row["id"]))
        prev = forged
    assert audit.verify_chain()["broken_at"] == 1


def test_audit_recovers_from_an_interrupted_write(audit):
    head_file = audit.db.path.parent / "keys" / "audit.head"
    fourth = audit.db.query_one("SELECT hash FROM audit_log WHERE id=4")["hash"]
    head_file.write_text(fourth, "utf-8")      # entry 5 stored, head not yet updated
    assert AuditLog(audit.db, echo=None).verify_chain()["ok"]


def test_login_block_is_per_address_and_expires():
    now = [1000.0]
    throttle = LoginThrottle(max_failures=3, block_seconds=60, clock=lambda: now[0])
    for n in (1, 2, 3):
        assert throttle.attempt("alice", "10.0.0.66") == (0.0, n)
    assert throttle.attempt("alice", "10.0.0.66")[0] == 60
    # the owner of the account, on another computer, is not affected
    assert throttle.attempt("alice", "10.0.0.2") == (0.0, 1)
    now[0] += 61
    assert not throttle.is_blocked("alice")
    assert throttle.attempt("alice", "10.0.0.66") == (0.0, 1)
    for _ in range(2):
        throttle.attempt("alice", "10.0.0.66")
    throttle.clear("alice")                     # Sysadmin "Unlock account"
    assert not throttle.is_blocked("alice")

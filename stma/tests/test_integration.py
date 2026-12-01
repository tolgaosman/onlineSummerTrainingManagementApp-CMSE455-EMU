"""End-to-end tests: a real server and two clients (each with its own data
folder, simulating two different computers) talking over TCP."""

import queue
import sqlite3
import time

import pytest

from stma.client.connection import Connection, RemoteError
from stma.client.core import ClientCore
from stma.common import config
from stma.server.server import STMAServer

REPORT = b"%PDF-1.4\nSUMMER TRAINING REPORT - Confidential internship results\n" * 50
EVALUATION = b"EVALUATION REPORT: student performance = EXCELLENT, grade = A\n" * 20
CHAT = "Hello professor, my report is ready"


@pytest.fixture(scope="module")
def env(tmp_path_factory):
    root = tmp_path_factory.mktemp("stma")
    server = STMAServer("127.0.0.1", 0, root / "server", echo=None)
    server.create_sysadmin("admin", "AdminPass123")
    server.start()

    def make_client(name):
        events = queue.Queue()
        core = ClientCore("127.0.0.1", server.port, root / f"pc_{name}",
                          on_event=lambda n, d: events.put((n, d)), auto_rotate=False)
        core.connect()
        return core, events

    student, s_events = make_client("student")
    evaluator, e_events = make_client("evaluator")
    student.register("alice", "StudentPass1", "student")
    evaluator.register("drsmith", "EvaluatorPass1", "evaluator")
    server.db.set_approved(server.db.get_user("drsmith")["id"])
    student.login("alice", "StudentPass1")
    evaluator.login("drsmith", "EvaluatorPass1")
    yield {"server": server, "root": root, "student": student, "evaluator": evaluator,
           "s_events": s_events, "e_events": e_events}
    student.close()
    evaluator.close()
    server.stop()


def wait_event(q, name, timeout=15):
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            n, d = q.get(timeout=deadline - time.time())
        except queue.Empty:
            break
        if n == name:
            return d
    raise AssertionError(f"event {name} not received")


def test_peers_see_each_other(env):
    peers = env["student"].list_peers()
    assert [p["username"] for p in peers] == ["drsmith"]
    assert peers[0]["online"] is True


def test_slow_fingerprint_confirmation(env, monkeypatch):
    monkeypatch.setattr(config, "SOCKET_TIMEOUT", 1)     # the server gives up after 1 s
    asked = []

    def slow_user(host_port, fingerprint, first_time):
        asked.append(fingerprint)
        time.sleep(2.5)
        return True

    conn = Connection("127.0.0.1", env["server"].port, env["root"] / "slow_known.json",
                      slow_user)
    conn.connect()
    assert conn.request("PING", timeout=10)["pong"]
    assert len(asked) == 1                               # not asked again on the retry
    conn.close()


def test_chat_message_end_to_end(env):
    env["student"].send_message("drsmith", CHAT)
    data = wait_event(env["e_events"], "MESSAGE")
    msg = data["message"]
    assert msg["text"] == CHAT and msg["verified"], msg["status"]
    assert msg["sender"] == "alice"


def test_document_exchange_and_signature(env):
    meta = env["student"].send_document("drsmith", "alice_report.pdf", REPORT)
    data = wait_event(env["e_events"], "DOCUMENT")
    assert data["document"]["id"] == meta["id"]
    doc = env["evaluator"].fetch_document(meta["id"])
    assert doc["verified"], doc["status"]
    assert doc["data"] == REPORT and doc["filename"] == "alice_report.pdf"

    meta2 = env["evaluator"].send_document("alice", "evaluation.txt",
                                           EVALUATION)
    doc2 = env["student"].fetch_document(meta2["id"])
    assert doc2["verified"] and doc2["data"] == EVALUATION


def test_server_stores_only_ciphertext(env):
    server_dir = env["root"] / "server"
    db_bytes = (server_dir / "stma.db").read_bytes()
    wal = server_dir / "stma.db-wal"
    if wal.exists():
        db_bytes += wal.read_bytes()
    stored = b"".join(p.read_bytes() for p in (server_dir / "storage").glob("*.bin"))
    assert stored, "documents must be stored"
    for secret in (CHAT.encode(), b"SUMMER TRAINING REPORT", b"EVALUATION REPORT",
                   b"alice_report.pdf", b"StudentPass1"):
        assert secret not in db_bytes and secret not in stored


def test_role_enforcement(env):
    # a student may not upload an evaluation report (server-side check)
    s = env["student"]
    sess = s._ensure_session("drsmith")
    with pytest.raises(RemoteError, match="may only upload"):
        s.conn.request("SEND_DOCUMENT", session_id=sess.session_id,
                       doc_type="evaluation_report", iv="AAAAAAAAAAA=", ct="AAAAAAAAAAA=")
    with pytest.raises(RemoteError, match="sysadmin"):
        s.conn.request("ADMIN_STATS")


def test_key_rotation_keeps_history_readable(env):
    s, e = env["student"], env["evaluator"]
    old = s.key_version
    new = s.rotate_keys("test")
    assert new == old + 1
    wait_event(env["e_events"], "KEYS_ROTATED")
    # communication continues with a brand-new DES session key
    s.send_message("drsmith", "after rotation")
    msg = wait_event(env["e_events"], "MESSAGE")["message"]
    assert msg["text"] == "after rotation" and msg["verified"], msg["status"]
    # the evaluator rotates too, then re-reads the complete history
    e.rotate_keys("test")
    hist = e.history("alice")
    texts = [m["text"] for m in hist["messages"]]
    assert CHAT in texts and "after rotation" in texts
    assert all(m["verified"] for m in hist["messages"]), [m["status"] for m in hist["messages"]]
    # the old document (session key wrapped with old RSA keys) is still verifiable
    doc = e.fetch_document(hist["documents"][0]["id"])
    assert doc["verified"] and doc["data"] == REPORT


def test_forged_rotation_rejected(env):
    from stma.common.crypto_utils import generate_rsa_keypair, public_pem
    from stma.common.e2e import key_record, sign_key_record
    s = env["student"]
    attacker = generate_rsa_keypair()
    rec = key_record("alice", s.key_version + 1, public_pem(attacker),
                     public_pem(generate_rsa_keypair()), time.time())
    with pytest.raises(RemoteError, match="INVALID"):
        s.conn.request("ROTATE_KEYS", record=rec, record_sig=sign_key_record(attacker, rec))


def test_tampered_storage_detected(env):
    meta = env["student"].send_document("drsmith", "v2.pdf", REPORT)
    server = env["server"]
    row = server.db.get_document(meta["id"])
    path = server.storage_dir / row["storage_path"]
    data = bytearray(path.read_bytes())
    data[100] ^= 0xFF
    path.write_bytes(bytes(data))
    with pytest.raises(RemoteError, match="modified"):
        env["evaluator"].fetch_document(meta["id"])


def test_sysadmin_monitoring_without_content(env):
    server = env["server"]
    admin = Connection("127.0.0.1", server.port, env["root"] / "admin_known.json")
    admin.connect()
    admin.request("LOGIN", username="admin", password="AdminPass123")
    stats = admin.request("ADMIN_STATS")
    assert stats["stats"]["messages_relayed"] >= 2
    assert {o["username"] for o in stats["online"]} >= {"alice", "drsmith", "admin"}
    storage = admin.request("ADMIN_STORAGE")
    assert storage["documents"] and "ct_preview" in storage["documents"][0]
    assert admin.request("ADMIN_VERIFY_LOG")["intact"]
    admin.close()


def test_bruteforce_lockout(env):
    server = env["server"]
    c = Connection("127.0.0.1", server.port, env["root"] / "attacker_known.json")
    c.connect()
    for _ in range(5):
        with pytest.raises(RemoteError, match="invalid"):
            c.request("LOGIN", username="drsmith", password="guess-guess")
    with pytest.raises(RemoteError, match="too many failed logins"):
        c.request("LOGIN", username="drsmith", password="EvaluatorPass1")
    assert not server.db.get_user("drsmith")["locked"]     # only this address is blocked
    admin = Connection("127.0.0.1", server.port, env["root"] / "admin_known.json")
    admin.connect()
    admin.request("LOGIN", username="admin", password="AdminPass123")
    admin.request("ADMIN_LOCK", username="drsmith", locked=False)
    assert not server.throttle.is_blocked("drsmith")
    admin.close()
    c.close()


def test_evaluator_needs_sysadmin_approval(env):
    server, student = env["server"], env["student"]
    pending = ClientCore("127.0.0.1", server.port, env["root"] / "pc_pending", auto_rotate=False)
    pending.connect()
    assert pending.register("impostor", "ImpostorPass1", "evaluator") is False
    with pytest.raises(RemoteError, match="approval"):
        pending.login("impostor", "ImpostorPass1")
    assert "impostor" not in [p["username"] for p in student.list_peers()]
    with pytest.raises(RemoteError, match="unknown peer"):
        student.conn.request("GET_SESSIONS", peer="impostor")
    with pytest.raises(RemoteError, match="sysadmin"):
        student.conn.request("ADMIN_APPROVE", username="impostor")
    admin = Connection("127.0.0.1", server.port, env["root"] / "admin_known.json")
    admin.connect()
    admin.request("LOGIN", username="admin", password="AdminPass123")
    admin.request("ADMIN_APPROVE", username="impostor")
    pending.login("impostor", "ImpostorPass1")
    assert "impostor" in [p["username"] for p in student.list_peers()]
    admin.close()
    pending.close()


def test_sysadmin_user_actions(env):
    server = env["server"]
    admin = Connection("127.0.0.1", server.port, env["root"] / "admin_known.json")
    admin.connect()
    admin.request("LOGIN", username="admin", password="AdminPass123")
    events = queue.Queue()
    core = ClientCore("127.0.0.1", server.port, env["root"] / "pc_target",
                      on_event=lambda n, d: events.put((n, d)), auto_rotate=False)
    core.connect()
    core.register("carol", "StudentPass3", "student")
    core.login("carol", "StudentPass3")

    admin.request("ADMIN_FORCE_ROTATE", username="carol")
    wait_event(events, "KEYS_ROTATED_SELF")
    assert core.key_version == 2
    admin.request("ADMIN_KICK", username="carol")
    wait_event(events, "DISCONNECTED")

    admin.request("ADMIN_LOCK", username="carol", locked=True)
    c = Connection("127.0.0.1", server.port, env["root"] / "pc_target_known.json")
    c.connect()
    with pytest.raises(RemoteError, match="locked"):
        c.request("LOGIN", username="carol", password="StudentPass3")
    admin.request("ADMIN_LOCK", username="carol", locked=False)
    assert c.request("LOGIN", username="carol", password="StudentPass3")["role"] == "student"
    with pytest.raises(RemoteError, match="your own account"):
        admin.request("ADMIN_LOCK", username="admin")
    c.close()

    version = admin.request("ADMIN_ROTATE_SERVER_KEY", timeout=60)["version"]
    again = Connection("127.0.0.1", server.port, env["root"] / "pc_target_known.json")
    again.connect()                       # old key is pinned; accepted through the key chain
    assert again.server_key_version == version == 2
    again.close()
    admin.close()


def test_audit_log_tamper_evident(env):
    server = env["server"]
    assert server.audit.verify_chain()["ok"]
    con = sqlite3.connect(str(server.db.path))
    con.execute("UPDATE audit_log SET details='nothing happened' WHERE id=3")
    con.commit()
    con.close()
    result = server.audit.verify_chain()
    assert not result["ok"] and result["broken_at"] == 3
    # the Sysadmin console must receive the finding as a result, not as a failed request
    admin = Connection("127.0.0.1", server.port, env["root"] / "admin_known.json")
    admin.connect()
    admin.request("LOGIN", username="admin", password="AdminPass123")
    reply = admin.request("ADMIN_VERIFY_LOG")
    assert reply["intact"] is False and reply["broken_at"] == 3
    admin.close()

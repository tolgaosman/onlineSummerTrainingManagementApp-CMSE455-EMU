"""STMA server.

* Accepts TCP connections from Student/Evaluator clients and the Sysadmin
  console (one thread per connection).
* Runs the secure transport handshake (RSA-OAEP wrapped DES + HMAC keys).
* Authenticates users (PBKDF2 password hashes, temporary block after failed logins).
* Keeps new Evaluator accounts disabled until a Sysadmin approves them.
* Acts as public-key directory (versioned, rotation-chain verified keys).
* Stores and relays END-TO-END encrypted chat messages and documents -
  it never receives any DES session key in plaintext.
* Forces periodic RSA key rotation (server key and client keys).
* Writes a keyed, hash-chained audit log and exposes monitoring data to Sysadmins.
"""

from __future__ import annotations

import re
import socket
import threading
import time
import traceback
import uuid
from pathlib import Path
from typing import Any, Callable, Dict, Optional

from Crypto.PublicKey import RSA

from ..common import config
from ..common.crypto_utils import (CryptoError, b64d, b64e, fingerprint, hash_password,
                                   random_bytes, rsa_unwrap, sha256_hex, verify,
                                   verify_password)
from ..common.e2e import session_statement, verify_key_record
from ..common.protocol import (ConnectionClosed, ProtocolError, SecureChannel,
                               derive_transport_keys, recv_plain, send_plain)
from .audit import AuditLog
from .database import Database
from .monitor import Monitor
from .server_keys import ServerKeyManager
from .throttle import LoginThrottle

_USERNAME_RE = re.compile(config.USERNAME_PATTERN)
_UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")


class RequestError(Exception):
    """A request was rejected; the message is sent back to the client."""


def _opposite_role(role: str) -> str:
    return config.ROLE_EVALUATOR if role == config.ROLE_STUDENT else config.ROLE_STUDENT


def _check_public_key(pem: str) -> None:
    try:
        key = RSA.import_key(pem)
    except (ValueError, TypeError):
        raise RequestError("invalid RSA public key")
    if key.has_private():
        raise RequestError("a PRIVATE key was sent - refusing it")
    if key.size_in_bits() < 2048:
        raise RequestError("RSA keys must be at least 2048 bits")


# ==========================================================================
# Per-connection handler
# ==========================================================================
class ClientHandler(threading.Thread):
    PRE_AUTH = {"REGISTER", "LOGIN", "PING"}

    def __init__(self, server: "STMAServer", sock: socket.socket, addr):
        super().__init__(daemon=True, name=f"client-{addr[0]}:{addr[1]}")
        self.server = server
        self.sock = sock
        self.ip = addr[0]
        self.channel: Optional[SecureChannel] = None
        self.user: Optional[Dict[str, Any]] = None
        self.connected_at = time.time()
        self._closed = False

    # ------------------------------------------------------------ properties
    @property
    def username(self) -> Optional[str]:
        return self.user["username"] if self.user else None

    @property
    def role(self) -> Optional[str]:
        return self.user["role"] if self.user else None

    # -------------------------------------------------------------- plumbing
    def push(self, event: str, **data) -> None:
        if self.channel and not self._closed:
            try:
                self.channel.send({"event": event, **data})
            except OSError:
                self.close()

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        if self.channel:
            self.channel.close()
        else:
            try:
                self.sock.close()
            except OSError:
                pass

    def _handshake(self) -> None:
        self.sock.settimeout(config.SOCKET_TIMEOUT)
        hello = recv_plain(self.sock)
        if hello.get("type") != "HELLO" or hello.get("version") != config.PROTOCOL_VERSION:
            raise ProtocolError("bad HELLO")
        client_nonce = b64d(hello["client_nonce"])
        server_nonce = random_bytes(16)
        keys = self.server.keys
        send_plain(self.sock, {"type": "SERVER_HELLO", "server_nonce": b64e(server_nonce),
                               "key_version": keys.version, "pem": keys.public_pem,
                               "fingerprint": keys.fingerprint, "chain": keys.chain})
        kx = recv_plain(self.sock)
        if kx.get("type") != "KEY_EXCHANGE":
            raise ProtocolError("expected KEY_EXCHANGE")
        master = rsa_unwrap(keys.private_key, b64d(kx["wrapped"]))
        des_key, mac_key = derive_transport_keys(master, client_nonce, server_nonce)
        self.channel = SecureChannel(self.sock, des_key, mac_key, is_client=False)
        self.channel.send({"type": "HANDSHAKE_OK", "server_time": time.time()})
        self.sock.settimeout(None)

    def run(self) -> None:
        srv = self.server
        srv.monitor.inc("connections_total")
        try:
            self._handshake()
            while not self._closed:
                msg = self.channel.recv()
                self._dispatch(msg)
        except (ConnectionClosed, ConnectionResetError, ConnectionAbortedError, OSError):
            pass
        except (ProtocolError, CryptoError, KeyError, ValueError) as exc:
            srv.monitor.inc("security_violations")
            srv.audit.log("PROTOCOL_VIOLATION", self.username, self.ip, str(exc)[:200])
        except Exception:                                     # pragma: no cover
            traceback.print_exc()
        finally:
            if self.channel:
                srv.monitor.inc("bytes_in", self.channel.bytes_received)
                srv.monitor.inc("bytes_out", self.channel.bytes_sent)
            self.close()
            srv.unregister(self)

    def _dispatch(self, msg: Dict[str, Any]) -> None:
        mtype = msg.get("type", "")
        rid = msg.get("rid")
        handler: Optional[Callable] = getattr(self, f"h_{mtype.lower()}", None)
        try:
            if handler is None:
                raise RequestError(f"unknown request type '{mtype}'")
            if self.user is None and mtype not in self.PRE_AUTH:
                raise RequestError("authentication required")
            if mtype.startswith("ADMIN_") and self.role != config.ROLE_SYSADMIN:
                self.server.monitor.inc("security_violations")
                self.server.audit.log("ACCESS_DENIED", self.username, self.ip, mtype)
                raise RequestError("sysadmin privileges required")
            result = handler(msg) or {}
            self.channel.send({"rid": rid, "ok": True, **result})
        except RequestError as exc:
            self.channel.send({"rid": rid, "ok": False, "error": str(exc)})

    def _client_only(self) -> None:
        if self.role not in config.CLIENT_ROLES:
            raise RequestError("only Student/Evaluator clients may do this")

    def _peer(self, username: str) -> Dict[str, Any]:
        peer = self.server.db.get_user(str(username))
        if not peer or not peer["approved"] or peer["role"] != _opposite_role(self.role):
            raise RequestError("unknown peer (students talk to evaluators and vice versa)")
        return peer

    def _my_session(self, session_id: str) -> Dict[str, Any]:
        s = self.server.db.get_session(str(session_id))
        if not s or self.user["id"] not in (s["initiator_id"], s["responder_id"]):
            raise RequestError("unknown session")
        return s

    def _session_view(self, s: Dict[str, Any]) -> Dict[str, Any]:
        db = self.server.db
        return {"session_id": s["id"],
                "initiator": db.get_user_by_id(s["initiator_id"])["username"],
                "responder": db.get_user_by_id(s["responder_id"])["username"],
                "wrapped_initiator": s["wrapped_initiator"],
                "wrapped_responder": s["wrapped_responder"],
                "ver_initiator": s["ver_initiator"], "ver_responder": s["ver_responder"],
                "signature": s["signature"], "sig_ver": s["sig_ver"],
                "created_at": s["created_at"], "active": bool(s["active"])}

    def _validate_key_record(self, record: Dict[str, Any], record_sig: str,
                             expected_version: int, signer_pem: Optional[str]) -> None:
        if not isinstance(record, dict) or record.get("username") != self._pending_username:
            raise RequestError("key record does not belong to this user")
        if int(record.get("version", -1)) != expected_version:
            raise RequestError(f"key version must be {expected_version}")
        _check_public_key(record["enc_pem"])
        _check_public_key(record["sig_pem"])
        if record["enc_pem"] == record["sig_pem"]:
            raise RequestError("encryption and signing keys must differ")
        signer = signer_pem or record["sig_pem"]       # v1 is self-signed
        if not verify_key_record(signer, record, record_sig):
            self.server.monitor.inc("security_violations")
            raise RequestError("key record signature is INVALID")

    # ===================================================== pre-auth requests
    def h_ping(self, msg):
        return {"pong": time.time()}

    def h_register(self, msg):
        srv = self.server
        username = str(msg["username"]).strip()
        password = str(msg["password"])
        role = msg["role"]
        if not _USERNAME_RE.match(username):
            raise RequestError("username: 3-32 characters, letters/digits/._-")
        if len(password) < config.MIN_PASSWORD_LENGTH:
            raise RequestError(f"password must be at least {config.MIN_PASSWORD_LENGTH} characters")
        if role not in config.CLIENT_ROLES:
            raise RequestError("role must be student or evaluator")
        if srv.db.get_user(username):
            raise RequestError("username already exists")
        self._pending_username = username
        self._validate_key_record(msg["record"], msg["record_sig"], 1, None)
        pwd_hash, salt, iterations = hash_password(password)
        record = msg["record"]
        # anybody can reach the server, so the Sysadmin must vouch for an Evaluator
        approved = role != config.ROLE_EVALUATOR
        uid = srv.db.create_user(username, role, pwd_hash, salt, iterations, approved)
        srv.db.add_public_key(uid, 1, record["enc_pem"], record["sig_pem"],
                              fingerprint(record["enc_pem"]), fingerprint(record["sig_pem"]),
                              record["created_at"], msg["record_sig"])
        srv.monitor.inc("registrations")
        srv.audit.log("REGISTER", username, self.ip,
                      f"role={role} key_v1 enc={fingerprint(record['enc_pem'])[:19]}"
                      f"{'' if approved else ' awaiting approval'}")
        return {"username": username, "role": role, "approved": approved}

    def h_login(self, msg):
        srv = self.server
        username = str(msg["username"]).strip()
        password = str(msg["password"])
        user = srv.db.get_user(username)
        if not user:
            hash_password(password)                     # equalise timing
            srv.monitor.inc("logins_failed")
            srv.audit.log("LOGIN_FAILED", username, self.ip, "unknown user")
            raise RequestError("invalid username or password")
        if user["locked"]:
            srv.audit.log("LOGIN_BLOCKED", username, self.ip, "account locked")
            raise RequestError("account is locked - contact the Sysadmin")
        wait, attempts = srv.throttle.attempt(username, self.ip)
        if wait:
            srv.audit.log("LOGIN_BLOCKED", username, self.ip,
                          f"too many failed logins, {int(wait) + 1} s left")
            raise RequestError(f"too many failed logins from this computer - "
                               f"try again in {int(wait) + 1} seconds")
        if not verify_password(password, user["pwd_hash"], user["salt"], user["iterations"]):
            n = srv.db.record_login_failure(user["id"])
            srv.monitor.inc("logins_failed")
            srv.audit.log("LOGIN_FAILED", username, self.ip, f"bad password ({n})")
            if attempts >= srv.throttle.max_failures:
                srv.monitor.inc("security_violations")
                srv.audit.log("LOGIN_THROTTLED", username, self.ip,
                              f"{attempts} failed logins, address blocked for "
                              f"{srv.throttle.block_seconds} s")
            raise RequestError("invalid username or password")
        srv.throttle.clear(username, self.ip)
        if not user["approved"]:                        # checked only after the password
            srv.audit.log("LOGIN_BLOCKED", username, self.ip, "awaiting Sysadmin approval")
            raise RequestError("account is waiting for Sysadmin approval")
        srv.db.record_login_success(user["id"])
        self.user = srv.db.get_user(username)
        srv.register(self)
        srv.monitor.inc("logins_ok")
        srv.audit.log("LOGIN", username, self.ip, f"role={user['role']}")
        result = {"username": username, "role": user["role"], "server_time": time.time(),
                  "rotation_interval": config.KEY_ROTATION_INTERVAL,
                  "max_key_age": config.MAX_KEY_AGE}
        if user["role"] in config.CLIENT_ROLES:
            key = srv.db.current_key(user["id"])
            age = time.time() - key["registered_at"]
            result["key"] = {"version": key["version"], "registered_at": key["registered_at"],
                             "age": age, "must_rotate": age >= config.MAX_KEY_AGE,
                             "enc_fp": key["enc_fp"], "sig_fp": key["sig_fp"]}
            srv.broadcast_presence(self, True)
        return result

    # ===================================================== client requests
    def h_logout(self, msg):
        threading.Timer(0.2, self.close).start()
        return {}

    def h_list_peers(self, msg):
        self._client_only()
        db = self.server.db
        unread = db.unread_counts(self.user["id"])
        peers = []
        for u in db.list_users(_opposite_role(self.role)):
            if not u["approved"]:
                continue
            key = db.current_key(u["id"])
            peers.append({"username": u["username"], "role": u["role"],
                          "online": self.server.is_online(u["username"]),
                          "unread": unread.get(u["id"], 0),
                          "key_version": key["version"] if key else None,
                          "enc_fp": key["enc_fp"] if key else None,
                          "sig_fp": key["sig_fp"] if key else None})
        return {"peers": peers}

    def h_get_keys(self, msg):
        self._client_only()
        db = self.server.db
        user = db.get_user(str(msg["username"]))
        if not user or user["role"] not in config.CLIENT_ROLES:
            raise RequestError("unknown user")
        keys = [{"version": k["version"], "enc_pem": k["enc_pem"], "sig_pem": k["sig_pem"],
                 "created_at": k["created_at"], "registered_at": k["registered_at"],
                 "expires_at": k["expires_at"], "status": k["status"],
                 "record_sig": k["record_sig"]} for k in db.all_keys(user["id"])]
        return {"username": user["username"], "role": user["role"], "keys": keys}

    def h_rotate_keys(self, msg):
        self._client_only()
        srv = self.server
        current = srv.db.current_key(self.user["id"])
        self._pending_username = self.username
        # new key record must be signed with the CURRENT signing key (rotation chain)
        self._validate_key_record(msg["record"], msg["record_sig"], current["version"] + 1,
                                  current["sig_pem"])
        record = msg["record"]
        srv.db.add_public_key(self.user["id"], record["version"], record["enc_pem"],
                              record["sig_pem"], fingerprint(record["enc_pem"]),
                              fingerprint(record["sig_pem"]), record["created_at"],
                              msg["record_sig"])
        srv.db.deactivate_sessions_of(self.user["id"])
        srv.monitor.inc("key_rotations")
        srv.audit.log("KEY_ROTATED", self.username, self.ip,
                      f"v{current['version']} -> v{record['version']} "
                      f"enc={fingerprint(record['enc_pem'])[:19]}")
        srv.broadcast_to_peers(self, "KEYS_ROTATED", username=self.username,
                               version=record["version"])
        return {"version": record["version"]}

    def h_open_session(self, msg):
        self._client_only()
        srv = self.server
        peer = self._peer(msg["peer"])
        session_id = str(msg["session_id"])
        if not _UUID_RE.match(session_id) or srv.db.get_session(session_id):
            raise RequestError("invalid session id")
        my_key = srv.db.current_key(self.user["id"])
        peer_key = srv.db.current_key(peer["id"])
        if int(msg["ver_self"]) != my_key["version"] or int(msg["sig_ver"]) != my_key["version"]:
            raise RequestError("session must use your CURRENT key version")
        if int(msg["ver_peer"]) != peer_key["version"]:
            raise RequestError("peer has rotated keys - fetch the new public key")
        statement = session_statement(session_id, self.username, peer["username"],
                                      float(msg["created_at"]), msg["wrapped_self"],
                                      msg["wrapped_peer"], my_key["version"],
                                      peer_key["version"])
        if not verify(my_key["sig_pem"], statement, b64d(msg["signature"])):
            srv.monitor.inc("security_violations")
            raise RequestError("session key signature is INVALID")
        srv.db.add_session(session_id, self.user["id"], peer["id"], msg["wrapped_self"],
                           msg["wrapped_peer"], my_key["version"], peer_key["version"],
                           msg["signature"], my_key["version"], float(msg["created_at"]))
        srv.monitor.inc("sessions_established")
        srv.audit.log("SESSION_ESTABLISHED", self.username, self.ip,
                      f"with={peer['username']} id={session_id[:8]} "
                      f"rsa_v{my_key['version']}/v{peer_key['version']}")
        view = self._session_view(srv.db.get_session(session_id))
        srv.push_to(peer["username"], "SESSION_KEY", session=view)
        return {"session": view}

    def h_get_sessions(self, msg):
        self._client_only()
        peer = self._peer(msg["peer"])
        rows = self.server.db.sessions_between(self.user["id"], peer["id"])
        return {"sessions": [self._session_view(s) for s in rows]}

    def h_send_message(self, msg):
        self._client_only()
        srv = self.server
        s = self._my_session(msg["session_id"])
        if not s["active"]:
            raise RequestError("session expired (keys rotated) - establish a new session key")
        receiver_id = s["responder_id"] if s["initiator_id"] == self.user["id"] else s["initiator_id"]
        receiver = srv.db.get_user_by_id(receiver_id)
        iv, ct = b64d(msg["iv"]), b64d(msg["ct"])
        if len(iv) != 8 or len(ct) % 8 or len(ct) > 64 * 1024:
            raise RequestError("malformed ciphertext")
        mid = srv.db.add_message(s["id"], self.user["id"], receiver_id, iv, ct)
        srv.monitor.inc("messages_relayed")
        ct_hex = ct.hex()
        ct_prev = f"{ct_hex[:16]}...{ct_hex[-16:]}" if len(ct_hex) > 36 else ct_hex
        srv.audit.log("MESSAGE_RELAYED", self.username, self.ip,
                      f"to={receiver['username']} id={mid} ct_bytes={len(ct)} "
                      f"iv={iv.hex()} ct={ct_prev}")
        ts = srv.db.query_one("SELECT ts FROM messages WHERE id=?", (mid,))["ts"]
        event = {"id": mid, "session_id": s["id"], "sender": self.username,
                 "receiver": receiver["username"], "iv": msg["iv"], "ct": msg["ct"], "ts": ts}
        if srv.push_to(receiver["username"], "MESSAGE", message=event):
            srv.db.set_message_delivered(mid)
        return {"message": event}

    def h_send_document(self, msg):
        self._client_only()
        srv = self.server
        doc_type = msg["doc_type"]
        if doc_type != config.ALLOWED_DOC_TYPE[self.role]:
            srv.monitor.inc("security_violations")
            srv.audit.log("ACCESS_DENIED", self.username, self.ip, f"doc_type={doc_type}")
            raise RequestError(f"a {self.role} may only upload a "
                               f"{config.DOC_TYPE_LABEL[config.ALLOWED_DOC_TYPE[self.role]]}")
        s = self._my_session(msg["session_id"])
        if not s["active"]:
            raise RequestError("session expired (keys rotated) - establish a new session key")
        iv, ct = b64d(msg["iv"]), b64d(msg["ct"])
        if len(iv) != 8 or len(ct) % 8 or len(ct) > config.MAX_DOCUMENT_SIZE + 4096:
            raise RequestError("malformed or too large ciphertext")
        receiver_id = s["responder_id"] if s["initiator_id"] == self.user["id"] else s["initiator_id"]
        receiver = srv.db.get_user_by_id(receiver_id)
        doc_uuid = str(uuid.uuid4())
        path = srv.storage_dir / f"{doc_uuid}.bin"
        path.write_bytes(ct)                       # stored DES-encrypted, exactly as received
        ct_hash = sha256_hex(ct)
        did = srv.db.add_document(doc_uuid, s["id"], self.user["id"], receiver_id, doc_type,
                                  path.name, iv, len(ct), ct_hash)
        srv.monitor.inc("documents_stored")
        ct_hex = ct.hex()
        ct_prev = f"{ct_hex[:16]}...{ct_hex[-16:]}" if len(ct_hex) > 36 else ct_hex
        srv.audit.log("DOCUMENT_STORED", self.username, self.ip,
                      f"to={receiver['username']} id={did} type={doc_type} "
                      f"ct_bytes={len(ct)} iv={iv.hex()} ct={ct_prev} ct_sha256={ct_hash[:16]}")
        row = srv.db.get_document(did)
        meta = {"id": did, "session_id": s["id"], "sender": self.username,
                "receiver": receiver["username"], "doc_type": doc_type, "size": len(ct),
                "ts": row["ts"]}
        srv.push_to(receiver["username"], "DOCUMENT", document=meta)
        return {"document": meta}

    def h_fetch_document(self, msg):
        self._client_only()
        srv = self.server
        d = srv.db.get_document(int(msg["doc_id"]))
        if not d or self.user["id"] not in (d["sender_id"], d["receiver_id"]):
            raise RequestError("unknown document")
        ct = (srv.storage_dir / d["storage_path"]).read_bytes()
        if sha256_hex(ct) != d["ct_sha256"]:
            srv.monitor.inc("security_violations")
            srv.audit.log("STORAGE_TAMPERED", self.username, self.ip, f"document id={d['id']}")
            raise RequestError("stored ciphertext was modified on the server!")
        if d["receiver_id"] == self.user["id"]:
            srv.db.execute("UPDATE documents SET delivered=1 WHERE id=?", (d["id"],))
        srv.monitor.inc("documents_fetched")
        srv.audit.log("DOCUMENT_FETCHED", self.username, self.ip, f"id={d['id']}")
        return {"document": {
            "id": d["id"], "session_id": d["session_id"], "doc_type": d["doc_type"],
            "sender": srv.db.get_user_by_id(d["sender_id"])["username"],
            "receiver": srv.db.get_user_by_id(d["receiver_id"])["username"],
            "ts": d["ts"], "iv": b64e(d["iv"]), "ct": b64e(ct)}}

    def h_history(self, msg):
        self._client_only()
        db = self.server.db
        peer = self._peer(msg["peer"])
        me = self.user["id"]
        names = {me: self.username, peer["id"]: peer["username"]}
        sessions = [self._session_view(s) for s in db.sessions_between(me, peer["id"])]
        messages = [{"id": m["id"], "session_id": m["session_id"], "sender": names[m["sender_id"]],
                     "receiver": names[m["receiver_id"]], "iv": b64e(m["iv"]),
                     "ct": b64e(m["ciphertext"]), "ts": m["ts"]}
                    for m in db.messages_between(me, peer["id"])]
        documents = [{"id": d["id"], "session_id": d["session_id"], "sender": names[d["sender_id"]],
                      "receiver": names[d["receiver_id"]], "doc_type": d["doc_type"],
                      "size": d["size"], "ts": d["ts"]}
                     for d in db.documents_between(me, peer["id"])]
        db.mark_delivered(me, peer["id"])
        return {"sessions": sessions, "messages": messages, "documents": documents}

    # ===================================================== sysadmin requests
    def h_admin_stats(self, msg):
        srv = self.server
        return {"stats": srv.monitor.snapshot(), "db": srv.db.counts(),
                "server_key": {"version": srv.keys.version, "fingerprint": srv.keys.fingerprint,
                               "created_at": srv.keys.created_at,
                               "rotation_interval": config.SERVER_KEY_ROTATION_INTERVAL},
                "config": {"client_rotation_interval": config.KEY_ROTATION_INTERVAL,
                           "max_key_age": config.MAX_KEY_AGE, "port": srv.port},
                "online": srv.online_view()}

    def h_admin_users(self, msg):
        db = self.server.db
        out = []
        for u in db.list_users():
            key = db.current_key(u["id"])
            out.append({"username": u["username"], "role": u["role"], "locked": bool(u["locked"]),
                        "approved": bool(u["approved"]),
                        "blocked": self.server.throttle.is_blocked(u["username"]),
                        "failed_attempts": u["failed_attempts"], "created_at": u["created_at"],
                        "last_login": u["last_login"], "online": self.server.is_online(u["username"]),
                        "key_version": key["version"] if key else None,
                        "key_age": (time.time() - key["registered_at"]) if key else None})
        return {"users": out}

    def h_admin_logs(self, msg):
        return {"entries": self.server.audit.entries(int(msg.get("since_id", 0)))}

    def h_admin_verify_log(self, msg):
        result = self.server.audit.verify_chain()
        self.server.audit.log("AUDIT_VERIFIED", self.username, self.ip,
                              f"ok={result['ok']} entries={result['checked']}")
        # not "ok": in a reply that field says whether the REQUEST succeeded
        return {"intact": result["ok"], "checked": result["checked"],
                "broken_at": result["broken_at"]}

    def h_admin_keys(self, msg):
        srv = self.server
        server_chain = [{"version": e["version"], "fingerprint": fingerprint(e["pem"]),
                         "created_at": e["created_at"], "signed_by_previous": bool(e["prev_sig"])}
                        for e in srv.keys.chain]
        return {"user_keys": srv.db.all_keys_overview(), "server_keys": server_chain}

    def h_admin_storage(self, msg):
        srv = self.server
        docs = []
        for d in srv.db.documents_overview():
            path = srv.storage_dir / d.pop("storage_path")
            head = path.read_bytes()[:48] if path.exists() else b""
            d["ct_preview"] = head.hex(" ")
            docs.append(d)
        messages = []
        for m in srv.db.messages_overview():
            ct = m.pop("ciphertext")
            m["ct_bytes"] = len(ct)
            m["ct_preview"] = ct[:32].hex(" ")
            messages.append(m)
        return {"documents": docs, "messages": messages}

    # (must not be called `_target`: threading.Thread owns that attribute)
    def _target_user(self, msg) -> Dict[str, Any]:
        user = self.server.db.get_user(str(msg["username"]))
        if not user:
            raise RequestError("unknown user")
        if user["username"] == self.username:
            raise RequestError("you cannot do this to your own account")
        return user

    def h_admin_lock(self, msg):
        user = self._target_user(msg)
        locked = bool(msg.get("locked", True))
        self.server.db.set_locked(user["id"], locked)
        if not locked:
            self.server.throttle.clear(user["username"])
        self.server.audit.log("ACCOUNT_LOCKED" if locked else "ACCOUNT_UNLOCKED",
                              user["username"], self.ip, f"by sysadmin {self.username}")
        if locked:
            self.server.kick(user["username"], "account locked by Sysadmin")
        return {}

    def h_admin_approve(self, msg):
        user = self._target_user(msg)
        if user["approved"]:
            raise RequestError("account is already approved")
        self.server.db.set_approved(user["id"])
        self.server.audit.log("ACCOUNT_APPROVED", user["username"], self.ip,
                              f"by sysadmin {self.username}")
        # online clients refresh their contact list on a presence event
        self.server.broadcast_to_peers(self, "PRESENCE", username=user["username"], online=False)
        return {}

    def h_admin_kick(self, msg):
        user = self._target_user(msg)
        if not self.server.kick(user["username"], "disconnected by Sysadmin"):
            raise RequestError("user is not online")
        self.server.audit.log("USER_KICKED", user["username"], self.ip, f"by {self.username}")
        return {}

    def h_admin_force_rotate(self, msg):
        user = self._target_user(msg)
        if user["role"] not in config.CLIENT_ROLES:
            raise RequestError("only client keys can be rotated")
        if not self.server.push_to(user["username"], "FORCE_ROTATE", reason="requested by Sysadmin"):
            raise RequestError("user is not online - rotation will be forced at next login")
        self.server.audit.log("FORCE_ROTATE", user["username"], self.ip, f"by {self.username}")
        return {}

    def h_admin_rotate_server_key(self, msg):
        version = self.server.rotate_server_key(f"manual by {self.username}")
        return {"version": version}


# ==========================================================================
# Server
# ==========================================================================
class STMAServer:
    def __init__(self, host: str = config.SERVER_BIND_HOST, port: int = config.SERVER_PORT,
                 data_dir: Optional[Path] = None, echo: Optional[Callable[[str], None]] = print):
        self.data_dir = Path(data_dir) if data_dir else config.server_dir()
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.storage_dir = self.data_dir / "storage"
        self.storage_dir.mkdir(exist_ok=True)
        self.db = Database(self.data_dir / "stma.db")
        self.audit = AuditLog(self.db, echo)
        self.monitor = Monitor()
        self.throttle = LoginThrottle()
        self.keys = ServerKeyManager(self.data_dir / "keys")
        self.host, self.port = host, port
        self._online: Dict[str, ClientHandler] = {}
        self._handlers: set = set()
        self._lock = threading.RLock()
        self._stop = threading.Event()
        self._sock: Optional[socket.socket] = None

    # --------------------------------------------------------------- admin
    def create_sysadmin(self, username: str, password: str) -> None:
        if self.db.get_user(username):
            raise ValueError("user already exists")
        if len(password) < config.MIN_PASSWORD_LENGTH:
            raise ValueError(f"password must be at least {config.MIN_PASSWORD_LENGTH} characters")
        pwd_hash, salt, iterations = hash_password(password)
        self.db.create_user(username, config.ROLE_SYSADMIN, pwd_hash, salt, iterations)
        self.audit.log("SYSADMIN_CREATED", username, "local", "")

    def has_sysadmin(self) -> bool:
        return bool(self.db.list_users(config.ROLE_SYSADMIN))

    # ----------------------------------------------------------- lifecycle
    def start(self) -> None:
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind((self.host, self.port))
        self.port = self._sock.getsockname()[1]
        self._sock.listen(50)
        threading.Thread(target=self._accept_loop, daemon=True, name="accept").start()
        threading.Thread(target=self._maintenance_loop, daemon=True, name="maintenance").start()
        self.audit.log("SERVER_STARTED", None, f"{self.host}:{self.port}",
                       f"server_key_v{self.keys.version} fp={self.keys.fingerprint}")

    def stop(self) -> None:
        self._stop.set()
        if self._sock:
            self._sock.close()
        with self._lock:
            handlers = list(self._handlers)
        for h in handlers:
            h.close()
        self.audit.log("SERVER_STOPPED")

    def _accept_loop(self) -> None:
        while not self._stop.is_set():
            try:
                sock, addr = self._sock.accept()
            except OSError:
                break
            handler = ClientHandler(self, sock, addr)
            with self._lock:
                self._handlers.add(handler)
            handler.start()

    def _maintenance_loop(self) -> None:
        """Periodic tasks: server key rotation and enforcing client key age."""
        while not self._stop.wait(10):
            try:
                if self.keys.needs_rotation():
                    self.rotate_server_key("periodic")
                with self._lock:
                    online = list(self._online.values())
                for h in online:
                    if h.role in config.CLIENT_ROLES:
                        key = self.db.current_key(h.user["id"])
                        if key and time.time() - key["registered_at"] >= config.MAX_KEY_AGE:
                            h.push("FORCE_ROTATE", reason="key exceeded maximum age")
            except Exception:                                 # pragma: no cover
                traceback.print_exc()

    def rotate_server_key(self, reason: str) -> int:
        old = self.keys.version
        version = self.keys.rotate()
        self.monitor.inc("key_rotations")
        self.audit.log("SERVER_KEY_ROTATED", None, None,
                       f"v{old} -> v{version} ({reason}) fp={self.keys.fingerprint}")
        return version

    # ------------------------------------------------------ online registry
    def register(self, handler: ClientHandler) -> None:
        with self._lock:
            old = self._online.get(handler.username)
            self._online[handler.username] = handler
        if old and old is not handler:
            old.push("KICKED", reason="logged in from another location")
            old.close()

    def unregister(self, handler: ClientHandler) -> None:
        with self._lock:
            self._handlers.discard(handler)
            if handler.username and self._online.get(handler.username) is handler:
                del self._online[handler.username]
            else:
                return
        self.audit.log("DISCONNECTED", handler.username, handler.ip, "")
        if handler.role in config.CLIENT_ROLES:
            self.broadcast_presence(handler, False)

    def is_online(self, username: str) -> bool:
        with self._lock:
            return username in self._online

    def online_view(self):
        with self._lock:
            handlers = list(self._online.values())
        return [{"username": h.username, "role": h.role, "ip": h.ip,
                 "connected_at": h.connected_at,
                 "bytes_in": h.channel.bytes_received if h.channel else 0,
                 "bytes_out": h.channel.bytes_sent if h.channel else 0} for h in handlers]

    def push_to(self, username: str, event: str, **data) -> bool:
        with self._lock:
            h = self._online.get(username)
        if not h:
            return False
        h.push(event, **data)
        return True

    def broadcast_to_peers(self, source: ClientHandler, event: str, **data) -> None:
        with self._lock:
            targets = [h for h in self._online.values()
                       if h.role in config.CLIENT_ROLES and h is not source]
        for h in targets:
            h.push(event, **data)

    def broadcast_presence(self, source: ClientHandler, online: bool) -> None:
        self.broadcast_to_peers(source, "PRESENCE", username=source.username, online=online)

    def kick(self, username: str, reason: str) -> bool:
        with self._lock:
            h = self._online.get(username)
        if not h:
            return False
        h.push("KICKED", reason=reason)
        threading.Timer(0.3, h.close).start()
        return True

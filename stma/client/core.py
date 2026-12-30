"""Headless STMA client logic (no GUI).

The Tkinter GUI (gui.py) and the automated integration tests both use this
class. All end-to-end cryptography happens here, on the client computer:

* key generation and periodic RSA key rotation (signed rotation chain),
* verification of peers' public keys (trust-on-first-use + chain check),
* DES session-key generation, RSA-OAEP wrapping and signing,
* sign-then-encrypt of chat messages and documents,
* decryption and signature verification of received items.
"""

from __future__ import annotations

import json
import queue
import threading
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

from ..common import config
from ..common.crypto_utils import (CryptoError, b64d, b64e, fingerprint, generate_des_key,
                                   generate_rsa_keypair, public_pem, rsa_unwrap, rsa_wrap,
                                   sha256_hex, sign, verify)
from ..common.e2e import (key_record, open_document, open_message, seal_document, seal_message,
                          session_statement, sign_key_record, verify_inner, verify_key_record)
from .connection import Connection, RemoteError, TrustCallback
from .keystore import KeyStore, KeyStoreError


class SecurityAlert(Exception):
    """A cryptographic check failed (invalid signature, key mismatch...)."""


def _preview(value, n: int = 12) -> str:
    """Short 'first..last characters' preview of a long value, for the live
    demo (hex bytes, base64 blobs or text) - never the full secret."""
    if isinstance(value, (bytes, bytearray)):
        value = value.hex()
    text = str(value)
    if len(text) <= 2 * n:
        return text
    return f"{text[:n]}...{text[-n:]}"


@dataclass
class PeerKey:
    version: int
    enc_pem: str
    sig_pem: str
    registered_at: float
    expires_at: Optional[float]
    status: str


@dataclass
class ActiveSession:
    session_id: str
    peer: str
    key: bytes
    my_version: int
    peer_version: int
    created_local: float = field(default_factory=time.time)


class ClientCore:
    def __init__(self, host: str, port: int = config.SERVER_PORT,
                 data_dir: Optional[Path] = None,
                 trust_callback: Optional[TrustCallback] = None,
                 on_event: Optional[Callable[[str, Dict[str, Any]], None]] = None,
                 on_security: Optional[Callable[[str], None]] = None,
                 auto_rotate: bool = True):
        self.base_dir = Path(data_dir) if data_dir else config.client_dir()
        self.base_dir.mkdir(parents=True, exist_ok=True)
        self.on_event = on_event or (lambda name, data: None)
        self.on_security = on_security or (lambda text: None)
        self.auto_rotate = auto_rotate
        self.conn = Connection(host, port, self.base_dir / "known_servers.json", trust_callback,
                               on_event=self._enqueue_event, on_disconnect=self._disconnected,
                               on_info=self._sec)
        self.username: Optional[str] = None
        self.role: Optional[str] = None
        self.keystore: Optional[KeyStore] = None
        self.rotation_interval = config.KEY_ROTATION_INTERVAL
        self._key_born_local = time.time()
        self._lock = threading.RLock()
        self._peer_keys: Dict[str, Dict[int, PeerKey]] = {}
        self._session_keys: Dict[str, bytes] = {}       # session_id -> DES key
        self._active: Dict[str, ActiveSession] = {}     # peer -> active session
        self._events: "queue.Queue" = queue.Queue()
        self._stop = threading.Event()
        self.security_log: List[Tuple[float, str]] = []
        threading.Thread(target=self._event_worker, daemon=True, name="events").start()

    # ================================================================ helpers
    def _sec(self, text: str) -> None:
        self.security_log.append((time.time(), text))
        self.on_security(text)

    @property
    def user_dir(self) -> Path:
        return self.base_dir / self.username

    @property
    def key_version(self) -> int:
        return self.keystore.current_version

    def my_keys(self, version: Optional[int] = None):
        return self.keystore.load(version or self.key_version)

    def my_fingerprints(self) -> Dict[str, str]:
        enc, sig = self.my_keys()
        return {"enc": fingerprint(public_pem(enc)), "sig": fingerprint(public_pem(sig))}

    def seconds_to_rotation(self) -> float:
        return max(0.0, self.rotation_interval - (time.time() - self._key_born_local))

    @property
    def doc_type(self) -> str:
        return config.ALLOWED_DOC_TYPE[self.role]

    # ============================================================ connection
    def connect(self) -> None:
        self.conn.connect()
        self._sec(f"Secure channel established with server (server RSA key "
                  f"v{self.conn.server_key_version}, fp {self.conn.server_fingerprint}); "
                  f"transport = DES-CBC + HMAC-SHA256")

    def _disconnected(self, reason: str) -> None:
        self._stop.set()
        self._events.put(("DISCONNECTED", {"reason": reason}))

    def close(self) -> None:
        self._stop.set()
        if self.conn.connected:
            try:
                self.conn.request("LOGOUT", timeout=3)
            except RemoteError:
                pass
        self.conn.close()

    # ============================================================ accounts
    def register(self, username: str, password: str, role: str) -> bool:
        """Create an account. Returns False if it still needs Sysadmin approval."""
        self._sec("Generating RSA-2048 encryption + signing key pairs (version 1)...")
        enc, sig = generate_rsa_keypair(), generate_rsa_keypair()
        record = key_record(username, 1, public_pem(enc), public_pem(sig), time.time())
        record_sig = sign_key_record(sig, record)          # self-signed: proof of possession
        reply = self.conn.request("REGISTER", username=username, password=password, role=role,
                                  record=record, record_sig=record_sig, timeout=60)
        store = KeyStore(self.base_dir / username, password)
        store.write_version(1, enc, sig)
        store.set_current(1)
        self._sec(f"[{username}] RSA KEYS v1 created at {time.strftime('%H:%M:%S')} ({role}): "
                  f"enc fp={fingerprint(record['enc_pem'])} "
                  f"sig fp={fingerprint(record['sig_pem'])}; "
                  f"private keys saved encrypted in {store.dir}")
        if not reply["approved"]:
            self._sec("The account is waiting for Sysadmin approval")
        return reply["approved"]

    def login(self, username: str, password: str) -> Dict[str, Any]:
        reply = self.conn.request("LOGIN", username=username, password=password, timeout=60)
        if reply["role"] not in config.CLIENT_ROLES:
            self.conn.close()
            raise RemoteError("Sysadmin accounts must use the Sysadmin console")
        self.username, self.role = reply["username"], reply["role"]
        self.rotation_interval = reply["rotation_interval"]
        store = KeyStore(self.base_dir / username, password)
        if not store.exists():
            raise KeyStoreError("This account's private keys are not on this computer. "
                                "Log in on the computer where you registered.")
        server_version = reply["key"]["version"]
        if store.has_version(server_version) and store.current_version < server_version:
            store.set_current(server_version)         # finish an interrupted rotation
        if store.current_version != server_version:
            raise KeyStoreError(f"Local key version v{store.current_version} does not match "
                                f"server v{server_version}")
        store.verify_password()
        self.keystore = store
        self._key_born_local = time.time() - reply["key"]["age"]
        self._sec(f"Logged in as {username} ({self.role}); RSA key v{server_version} "
                  f"age {int(reply['key']['age'])}s, rotation every {self.rotation_interval}s")
        if reply["key"]["must_rotate"]:
            self._sec("Server reports the RSA key is too old - rotating now")
            self.rotate_keys("maximum key age exceeded")
        if self.auto_rotate:
            threading.Thread(target=self._rotation_loop, daemon=True, name="rotation").start()
        return reply

    # ========================================================= key rotation
    def _rotation_loop(self) -> None:
        while not self._stop.wait(2):
            if self.seconds_to_rotation() <= 0:
                try:
                    self.rotate_keys("periodic rotation")
                except Exception as exc:                       # keep the loop alive
                    self._sec(f"Key rotation failed: {exc}")
                    self._key_born_local = time.time() - self.rotation_interval + 30

    def rotate_keys(self, reason: str = "manual") -> int:
        with self._lock:
            old_version = self.key_version
            new_version = old_version + 1
            old_enc, old_sig = self.my_keys(old_version)
            now = time.strftime('%H:%M:%S')
            self._sec(f"[{self.username}] KEY ROTATION ({reason}) at {now}: "
                      f"old v{old_version} enc fp={fingerprint(public_pem(old_enc))} "
                      f"sig fp={fingerprint(public_pem(old_sig))} -> generating v{new_version}...")
            enc, sig = generate_rsa_keypair(), generate_rsa_keypair()
            record = key_record(self.username, new_version, public_pem(enc), public_pem(sig),
                                time.time())
            # the new public keys are signed with the OLD signing key -> rotation chain
            record_sig = sign_key_record(old_sig, record)
            self.keystore.write_version(new_version, enc, sig)
            self.conn.request("ROTATE_KEYS", record=record, record_sig=record_sig, timeout=60)
            self.keystore.set_current(new_version)
            self._key_born_local = time.time()
            self._active.clear()                 # new DES session keys will be negotiated
            self._sec(f"[{self.username}] KEY ROTATION complete at {time.strftime('%H:%M:%S')}: "
                      f"v{old_version} -> v{new_version} new enc fp="
                      f"{fingerprint(record['enc_pem'])} new sig fp="
                      f"{fingerprint(record['sig_pem'])} (new keys signed by OLD sig key, chain "
                      f"sig={_preview(record_sig)}); old chat sessions closed")
        self.on_event("KEYS_ROTATED_SELF", {"version": new_version})
        return new_version

    # ===================================================== peer key directory
    def _trusted_file(self) -> Path:
        return self.user_dir / "trusted_peers.json"

    def peer_keys(self, peer: str, refresh: bool = False) -> Dict[int, PeerKey]:
        """Fetch and VERIFY all public-key versions of a peer.

        * v1 must be self-signed and its fingerprint is pinned on first use.
        * every v(n+1) must be signed by the signing key of v(n).
        """
        with self._lock:
            if not refresh and peer in self._peer_keys:
                return self._peer_keys[peer]
        reply = self.conn.request("GET_KEYS", username=peer)
        keys = reply["keys"]
        if not keys or keys[0]["version"] != 1:
            raise SecurityAlert(f"key directory for {peer} is incomplete")
        result: Dict[int, PeerKey] = {}
        prev_sig_pem = None
        for k in keys:
            record = key_record(peer, k["version"], k["enc_pem"], k["sig_pem"], k["created_at"])
            signer = prev_sig_pem or k["sig_pem"]
            if not verify_key_record(signer, record, k["record_sig"]):
                raise SecurityAlert(f"{peer}: key v{k['version']} has an INVALID rotation signature")
            prev_sig_pem = k["sig_pem"]
            result[k["version"]] = PeerKey(k["version"], k["enc_pem"], k["sig_pem"],
                                           k["registered_at"], k["expires_at"], k["status"])
        # trust on first use: pin the fingerprints we have seen
        trusted = json.loads(self._trusted_file().read_text("utf-8")) \
            if self._trusted_file().exists() else {}
        pinned = trusted.get(peer, {})
        for ver, fp in pinned.items():
            key = result.get(int(ver))
            if key is None or fingerprint(key.sig_pem) != fp:
                raise SecurityAlert(f"PUBLIC KEY OF {peer} CHANGED (v{ver}) - possible "
                                    f"man-in-the-middle attack! Communication blocked.")
        new = [v for v in result if str(v) not in pinned]
        if new:
            for v in new:
                pinned[str(v)] = fingerprint(result[v].sig_pem)
            trusted[peer] = pinned
            self._trusted_file().write_text(json.dumps(trusted, indent=2), "utf-8")
            self._sec(f"Verified key chain of {peer} v1..v{max(result)} "
                      f"(current sig fp {pinned[str(max(result))]})")
        with self._lock:
            self._peer_keys[peer] = result
        return result

    def _peer_key(self, peer: str, version: int) -> PeerKey:
        keys = self.peer_keys(peer)
        if version not in keys:
            keys = self.peer_keys(peer, refresh=True)
        if version not in keys:
            raise SecurityAlert(f"{peer} has no key version {version}")
        return keys[version]

    # ============================================================ sessions
    def _ensure_session(self, peer: str) -> ActiveSession:
        with self._lock:
            s = self._active.get(peer)
            if s and time.time() - s.created_local < config.SESSION_KEY_LIFETIME \
                    and s.my_version == self.key_version:
                return s
            for attempt in (1, 2):
                keys = self.peer_keys(peer, refresh=attempt == 2 or s is None)
                peer_key = keys[max(keys)]
                my_enc, my_sig = self.my_keys()
                des_key = generate_des_key()
                session_id = str(uuid.uuid4())
                created = time.time()
                wrapped_self = b64e(rsa_wrap(public_pem(my_enc), des_key))
                wrapped_peer = b64e(rsa_wrap(peer_key.enc_pem, des_key))
                statement = session_statement(session_id, self.username, peer, created,
                                              wrapped_self, wrapped_peer, self.key_version,
                                              peer_key.version)
                try:
                    self.conn.request("OPEN_SESSION", peer=peer, session_id=session_id,
                                      wrapped_self=wrapped_self, wrapped_peer=wrapped_peer,
                                      ver_self=self.key_version, ver_peer=peer_key.version,
                                      sig_ver=self.key_version, created_at=created,
                                      signature=b64e(sign(my_sig, statement)))
                except RemoteError as exc:
                    if attempt == 1 and "rotated" in str(exc):
                        continue                     # peer rotated meanwhile -> refetch keys
                    raise
                s = ActiveSession(session_id, peer, des_key, self.key_version, peer_key.version)
                self._active[peer] = s
                self._session_keys[session_id] = des_key
                self._sec(f"[{self.username}] SESSION KEY created for {peer} "
                          f"(session {session_id[:8]}) at {time.strftime('%H:%M:%S')}: "
                          f"DES key(hex)={_preview(des_key)} | "
                          f"RSA-OAEP(for {peer} v{peer_key.version})={_preview(wrapped_peer)} | "
                          f"RSA-OAEP(for self v{self.key_version})={_preview(wrapped_self)} | "
                          f"signed RSA-PSS with own v{self.key_version} signing key")
                return s
        raise RemoteError("could not establish a session")

    def _session_key(self, view: Dict[str, Any]) -> bytes:
        """Unwrap (and authenticate) the DES key of a session described by the server."""
        sid = view["session_id"]
        with self._lock:
            if sid in self._session_keys:
                return self._session_keys[sid]
        if view["initiator"] == self.username:
            my_ver, wrapped = view["ver_initiator"], view["wrapped_initiator"]
        elif view["responder"] == self.username:
            my_ver, wrapped = view["ver_responder"], view["wrapped_responder"]
        else:
            raise SecurityAlert("session does not belong to me")
        initiator = view["initiator"]
        if initiator == self.username:
            sig_pem = public_pem(self.my_keys(view["sig_ver"])[1])
        else:
            sig_pem = self._peer_key(initiator, view["sig_ver"]).sig_pem
        statement = session_statement(sid, view["initiator"], view["responder"],
                                      view["created_at"], view["wrapped_initiator"],
                                      view["wrapped_responder"], view["ver_initiator"],
                                      view["ver_responder"])
        if not verify(sig_pem, statement, b64d(view["signature"])):
            raise SecurityAlert(f"session key from {initiator} has an INVALID signature")
        enc_priv, _ = self.my_keys(my_ver)
        try:
            key = rsa_unwrap(enc_priv, b64d(wrapped))
        except CryptoError:
            raise SecurityAlert("cannot unwrap session key")
        self._sec(f"[{self.username}] SESSION KEY recovered from {initiator} "
                  f"(session {sid[:8]}) at {time.strftime('%H:%M:%S')}: "
                  f"RSA-OAEP(wrapped)={_preview(wrapped)} -> DES key(hex)={_preview(key)} "
                  f"(must match the sender's DES key)")
        with self._lock:
            self._session_keys[sid] = key
        return key

    # ===================================================== verification
    def _check_signed(self, inner: Dict[str, Any], signature: bytes, sig_ver: int,
                      expected: Dict[str, Any], server_ts: float) -> Tuple[bool, str]:
        for k in ("sender", "receiver", "session_id"):
            if inner.get(k) != expected[k]:
                return False, f"{k} mismatch - message was re-routed or forged"
        sender = inner["sender"]
        try:
            if sender == self.username:
                sig_pem = public_pem(self.my_keys(sig_ver)[1])
                valid_from, valid_to = None, None
            else:
                pk = self._peer_key(sender, sig_ver)
                sig_pem, valid_from, valid_to = pk.sig_pem, pk.registered_at, pk.expires_at
        except (SecurityAlert, KeyStoreError, RemoteError) as exc:
            return False, str(exc)
        if valid_from and server_ts < valid_from - config.CLOCK_SKEW:
            return False, f"signed with key v{sig_ver} before it existed"
        if valid_to and server_ts > valid_to + config.CLOCK_SKEW:
            return False, f"signed with EXPIRED key v{sig_ver}"
        sig_fp = fingerprint(sig_pem)
        if not verify_inner(sig_pem, inner, signature):
            return False, (f"INVALID digital signature - sig={_preview(b64e(signature))} "
                           f"checked with {sender} key v{sig_ver} fp={sig_fp}")
        return True, (f"signature OK (RSA-PSS SHA-256) sig={_preview(b64e(signature))} "
                     f"verified with {sender} key v{sig_ver} fp={sig_fp}")

    def _decrypt_message(self, m: Dict[str, Any], sessions: Dict[str, Dict]) -> Dict[str, Any]:
        item = {"id": m["id"], "sender": m["sender"], "receiver": m["receiver"], "ts": m["ts"],
                "text": None, "verified": False, "status": ""}
        try:
            key = self._session_key(sessions[m["session_id"]])
            inner, signature, sig_ver = open_message(key, b64d(m["iv"]), b64d(m["ct"]))
            item["text"] = inner.get("text", "")
            item["verified"], item["status"] = self._check_signed(inner, signature, sig_ver, m,
                                                                  m["ts"])
            self._sec(f"[{self.username}] CHAT received from {m['sender']} at "
                      f"{time.strftime('%H:%M:%S')}: IV(hex)={_preview(m['iv'])} "
                      f"ct(hex)={_preview(m['ct'])} -> plaintext={_preview(item['text'], 20)} "
                      f"| {item['status']}")
        except (CryptoError, SecurityAlert, KeyStoreError, KeyError, ValueError) as exc:
            item["status"] = f"cannot decrypt: {exc}"
        return item

    # ============================================================ actions
    def list_peers(self) -> List[Dict[str, Any]]:
        return self.conn.request("LIST_PEERS")["peers"]

    def send_message(self, peer: str, text: str) -> Dict[str, Any]:
        for attempt in (1, 2):
            s = self._ensure_session(peer)
            _, my_sig = self.my_keys()
            iv, ct = seal_message(s.key, my_sig, self.key_version, self.username, peer,
                                  s.session_id, text)
            try:
                reply = self.conn.request("SEND_MESSAGE", session_id=s.session_id,
                                          iv=b64e(iv), ct=b64e(ct))
                self._sec(f"[{self.username}] CHAT sent to {peer} at "
                          f"{time.strftime('%H:%M:%S')}: plaintext={_preview(text, 20)} "
                          f"-> DES-CBC IV(hex)={_preview(iv)} ct(hex)={_preview(ct)} "
                          f"signed RSA-PSS v{self.key_version}")
                return {**reply["message"], "text": text, "verified": True,
                        "status": "signed & DES-encrypted"}
            except RemoteError as exc:
                if attempt == 1 and "session expired" in str(exc):
                    with self._lock:
                        self._active.pop(peer, None)
                    continue
                raise
        raise RemoteError("message not sent")

    def send_document(self, peer: str, filename: str, data: bytes) -> Dict[str, Any]:
        if len(data) > config.MAX_DOCUMENT_SIZE:
            raise ValueError(f"document larger than {config.MAX_DOCUMENT_SIZE // (1024*1024)} MB")
        for attempt in (1, 2):
            s = self._ensure_session(peer)
            _, my_sig = self.my_keys()
            iv, ct, inner = seal_document(s.key, my_sig, self.key_version, self.username, peer,
                                          s.session_id, self.doc_type, filename, data)
            try:
                reply = self.conn.request("SEND_DOCUMENT", session_id=s.session_id,
                                          doc_type=self.doc_type, iv=b64e(iv), ct=b64e(ct),
                                          timeout=120)
                self._sec(f"[{self.username}] DOCUMENT '{filename}' sent to {peer} at "
                          f"{time.strftime('%H:%M:%S')}: plaintext(hex)={_preview(data)} "
                          f"({len(data)} B, SHA-256={_preview(inner['sha256'])}) "
                          f"-> DES-CBC IV(hex)={_preview(iv)} ct(hex)={_preview(ct)} "
                          f"({len(ct)} B) signed RSA-PSS v{self.key_version}")
                return reply["document"]
            except RemoteError as exc:
                if attempt == 1 and "session expired" in str(exc):
                    with self._lock:
                        self._active.pop(peer, None)
                    continue
                raise
        raise RemoteError("document not sent")

    def history(self, peer: str) -> Dict[str, Any]:
        reply = self.conn.request("HISTORY", peer=peer, timeout=60)
        sessions = {s["session_id"]: s for s in reply["sessions"]}
        messages = [self._decrypt_message(m, sessions) for m in reply["messages"]]
        return {"messages": messages, "documents": reply["documents"]}

    def fetch_document(self, doc_id: int) -> Dict[str, Any]:
        d = self.conn.request("FETCH_DOCUMENT", doc_id=doc_id, timeout=120)["document"]
        peer = d["sender"] if d["sender"] != self.username else d["receiver"]
        sessions = {s["session_id"]: s for s in
                    self.conn.request("GET_SESSIONS", peer=peer)["sessions"]}
        result = {"id": d["id"], "sender": d["sender"], "receiver": d["receiver"],
                  "doc_type": d["doc_type"], "ts": d["ts"], "filename": None, "data": None,
                  "verified": False, "status": ""}
        try:
            key = self._session_key(sessions[d["session_id"]])
            inner, data, signature, sig_ver = open_document(key, b64d(d["iv"]), b64d(d["ct"]))
            result["filename"] = inner.get("filename")
            result["data"] = data
            result["sha256"] = inner.get("sha256")
            if sha256_hex(data) != inner.get("sha256") or len(data) != inner.get("size"):
                result["status"] = "document content was MODIFIED (hash mismatch)"
            elif inner.get("doc_type") != d["doc_type"]:
                result["status"] = "document type mismatch"
            else:
                result["verified"], result["status"] = self._check_signed(
                    inner, signature, sig_ver, d, d["ts"])
        except (CryptoError, SecurityAlert, KeyStoreError, KeyError, ValueError) as exc:
            result["status"] = f"cannot decrypt: {exc}"
        data_preview = _preview(result["data"]) if result["data"] is not None else "-"
        self._sec(f"[{self.username}] DOCUMENT #{d['id']} from {d['sender']} opened at "
                  f"{time.strftime('%H:%M:%S')}: DES-decrypted plaintext(hex)={data_preview} "
                  f"SHA-256={_preview(result.get('sha256') or '-')} -> "
                  f"{'VERIFIED' if result['verified'] else 'REJECTED'} - {result['status']}")
        return result

    # ============================================================ events
    def _enqueue_event(self, name: str, data: Dict[str, Any]) -> None:
        # Never block the receiver thread: requests made while handling an
        # event need the receiver thread to read their responses.
        self._events.put((name, data))

    def _event_worker(self) -> None:
        while True:
            name, data = self._events.get()
            try:
                self._handle_event(name, data)
            except Exception as exc:                            # report, keep running
                self._sec(f"Error while handling {name}: {exc}")
            if name == "DISCONNECTED":
                return

    def _handle_event(self, name: str, data: Dict[str, Any]) -> None:
        if name == "MESSAGE":
            m = data["message"]
            view = {s["session_id"]: s for s in
                    self.conn.request("GET_SESSIONS", peer=m["sender"])["sessions"]}
            data = {"message": self._decrypt_message(m, view), "peer": m["sender"]}
        elif name == "SESSION_KEY":
            view = data["session"]
            try:
                self._session_key(view)
                self._sec(f"Received DES session key from {view['initiator']} "
                          f"(session {view['session_id'][:8]}) - signature verified, "
                          f"unwrapped with my RSA key v{view['ver_responder']}")
                with self._lock:
                    self._active.pop(view["initiator"], None)
            except SecurityAlert as exc:
                self._sec(f"REJECTED session key: {exc}")
        elif name == "KEYS_ROTATED":
            with self._lock:
                self._peer_keys.pop(data["username"], None)
                self._active.pop(data["username"], None)
            self._sec(f"{data['username']} rotated RSA keys to v{data['version']}")
        elif name == "FORCE_ROTATE":
            self._sec(f"Server requested key rotation: {data.get('reason')}")
            self.rotate_keys(data.get("reason", "forced"))
        elif name == "KICKED":
            self._sec(f"Disconnected by server: {data.get('reason')}")
        self.on_event(name, data)

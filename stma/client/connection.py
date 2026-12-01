"""Client side of the STMA transport protocol (used by the client GUI,
the headless ClientCore used in tests, and the Sysadmin console)."""

from __future__ import annotations

import itertools
import json
import queue
import socket
import threading
from pathlib import Path
from typing import Any, Callable, Dict, Optional

from ..common import config
from ..common.crypto_utils import (b64d, b64e, canonical_json, fingerprint, random_bytes,
                                   rsa_wrap, verify)
from ..common.protocol import (ConnectionClosed, ProtocolError, SecureChannel,
                               derive_transport_keys, recv_plain, send_plain)


class RemoteError(Exception):
    """The server rejected a request."""


class ServerTrustError(Exception):
    """The server's public key could not be trusted (possible MITM)."""


# trust_callback(host_port, fingerprint, first_time: bool) -> bool
TrustCallback = Callable[[str, str, bool], bool]


def verify_server_chain(chain) -> bool:
    """Every server key after v1 must be signed by its predecessor."""
    for prev, cur in zip(chain, chain[1:]):
        body = canonical_json({k: cur[k] for k in ("version", "pem", "created_at")})
        if not cur.get("prev_sig") or not verify(prev["pem"], body, b64d(cur["prev_sig"])):
            return False
    return True


class Connection:
    def __init__(self, host: str, port: int, known_servers: Path,
                 trust_callback: Optional[TrustCallback] = None,
                 on_event: Optional[Callable[[str, Dict[str, Any]], None]] = None,
                 on_disconnect: Optional[Callable[[str], None]] = None,
                 on_info: Optional[Callable[[str], None]] = None):
        self.host, self.port = host, int(port)
        self.known_servers = Path(known_servers)
        self.trust_callback = trust_callback or (lambda hp, fp, first: first)
        self.on_event = on_event or (lambda name, data: None)
        self.on_disconnect = on_disconnect or (lambda reason: None)
        self.on_info = on_info or (lambda text: None)
        self.channel: Optional[SecureChannel] = None
        self.server_fingerprint = ""
        self.server_key_version = 0
        self._rids = itertools.count(1)
        self._pending: Dict[int, "queue.Queue"] = {}
        self._pending_lock = threading.Lock()
        self._closed = False
        self._asked_user = False

    # ------------------------------------------------------------ handshake
    def _load_known(self) -> Dict[str, Any]:
        if self.known_servers.exists():
            return json.loads(self.known_servers.read_text("utf-8"))
        return {}

    def _check_server_key(self, hello: Dict[str, Any]) -> None:
        hp = f"{self.host}:{self.port}"
        chain = hello["chain"]
        if not chain or chain[-1]["pem"] != hello["pem"] or not verify_server_chain(chain):
            raise ServerTrustError("server key chain is invalid")
        fp = fingerprint(hello["pem"])
        known = self._load_known()
        pinned = known.get(hp)
        if pinned is None:
            self._asked_user = True
            if not self.trust_callback(hp, fp, True):
                raise ServerTrustError("server key not trusted by user")
        elif pinned["pem"] != hello["pem"]:
            pinned_versions = [e for e in chain if e["pem"] == pinned["pem"]]
            if pinned_versions:
                self.on_info(f"Server key rotated v{pinned_versions[0]['version']} -> "
                             f"v{hello['key_version']} (rotation chain verified)")
            else:
                self._asked_user = True
                if not self.trust_callback(hp, fp, False):
                    raise ServerTrustError("SERVER KEY CHANGED and is not signed by the pinned "
                                           "key - possible man-in-the-middle attack")
        known[hp] = {"pem": hello["pem"], "version": hello["key_version"], "fingerprint": fp}
        self.known_servers.parent.mkdir(parents=True, exist_ok=True)
        self.known_servers.write_text(json.dumps(known, indent=2), "utf-8")
        self.server_fingerprint = fp
        self.server_key_version = hello["key_version"]

    def connect(self, timeout: float = 10) -> None:
        self._asked_user = False
        try:
            self._handshake(timeout)
        except (ConnectionClosed, OSError):
            if not self._asked_user:
                raise
            # The server only waits SOCKET_TIMEOUT for the key exchange, and comparing a
            # fingerprint can take longer. The accepted key is pinned now, so connecting
            # again asks nothing.
            self._handshake(timeout)
        threading.Thread(target=self._receiver, daemon=True, name="receiver").start()

    def _handshake(self, timeout: float) -> None:
        sock = socket.create_connection((self.host, self.port), timeout=timeout)
        try:
            client_nonce = random_bytes(16)
            send_plain(sock, {"type": "HELLO", "version": config.PROTOCOL_VERSION,
                              "client_nonce": b64e(client_nonce)})
            hello = recv_plain(sock)
            if hello.get("type") != "SERVER_HELLO":
                raise ProtocolError("expected SERVER_HELLO")
            self._check_server_key(hello)
            master = random_bytes(40)
            send_plain(sock, {"type": "KEY_EXCHANGE",
                              "wrapped": b64e(rsa_wrap(hello["pem"], master))})
            des_key, mac_key = derive_transport_keys(master, client_nonce,
                                                     b64d(hello["server_nonce"]))
            self.channel = SecureChannel(sock, des_key, mac_key, is_client=True)
            ok = self.channel.recv()          # proves the server owns the private key
            if ok.get("type") != "HANDSHAKE_OK":
                raise ProtocolError("handshake failed")
            sock.settimeout(None)
        except Exception:
            sock.close()
            raise

    # -------------------------------------------------------------- receive
    def _receiver(self) -> None:
        reason = "connection closed"
        try:
            while True:
                msg = self.channel.recv()
                if "rid" in msg and msg["rid"] is not None:
                    with self._pending_lock:
                        q = self._pending.pop(msg["rid"], None)
                    if q:
                        q.put(msg)
                elif "event" in msg:
                    self.on_event(msg["event"], msg)
        except ProtocolError as exc:
            reason = f"security error: {exc}"
        except (ConnectionClosed, OSError):
            pass
        finally:
            self._closed = True
            with self._pending_lock:
                for q in self._pending.values():
                    q.put({"ok": False, "error": "disconnected"})
                self._pending.clear()
            self.on_disconnect(reason)

    # -------------------------------------------------------------- request
    def request(self, rtype: str, timeout: float = config.SOCKET_TIMEOUT, **fields) -> Dict[str, Any]:
        if self._closed or not self.channel:
            raise RemoteError("not connected")
        rid = next(self._rids)
        q: "queue.Queue" = queue.Queue(maxsize=1)
        with self._pending_lock:
            self._pending[rid] = q
        self.channel.send({"type": rtype, "rid": rid, **fields})
        try:
            reply = q.get(timeout=timeout)
        except queue.Empty:
            with self._pending_lock:
                self._pending.pop(rid, None)
            raise RemoteError(f"{rtype}: server did not answer in time")
        if not reply.get("ok"):
            raise RemoteError(reply.get("error", "request failed"))
        return reply

    @property
    def connected(self) -> bool:
        return bool(self.channel) and not self._closed

    def close(self) -> None:
        if self.channel and not self._closed:
            self._closed = True
            self.channel.close()

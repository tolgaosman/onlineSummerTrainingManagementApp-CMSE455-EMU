"""Network protocol of STMA.

Layer 1 - framing:   every frame is ``[4-byte big-endian length][payload]``.
Layer 2 - handshake: the client receives the server's RSA public key
                     (pinned on first use), generates a random master
                     secret, wraps it with RSA-OAEP and sends it back.
                     Both sides derive a DES transport key and an
                     HMAC-SHA256 key from the master secret and two nonces.
Layer 3 - secure channel: every application message (JSON) is DES-CBC
                     encrypted, carries a direction byte and a sequence
                     number and is authenticated with HMAC-SHA256
                     (encrypt-then-MAC). Replayed, re-ordered, reflected or
                     modified frames are rejected.

Application payloads that belong to users (chat text, documents) are
additionally end-to-end encrypted with the per-chat DES session key, so
the server only ever relays ciphertext.
"""

from __future__ import annotations

import json
import socket
import struct
import threading
from typing import Any, Dict

from . import config
from .crypto_utils import (CryptoError, _set_odd_parity, b64d, b64e, constant_time_equal,
                           des_decrypt, des_encrypt, hmac_sha256)

DIR_CLIENT_TO_SERVER = 1
DIR_SERVER_TO_CLIENT = 2
_HEADER = struct.Struct(">BQ8s32s")          # direction, seq, iv, mac


class ProtocolError(Exception):
    """Malformed frame, failed MAC, replay or unexpected message."""


class ConnectionClosed(Exception):
    pass


# --------------------------------------------------------------------------
# Layer 1: length-prefixed frames
# --------------------------------------------------------------------------
def _recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(min(n - len(buf), 1 << 20))
        if not chunk:
            raise ConnectionClosed("peer closed the connection")
        buf.extend(chunk)
    return bytes(buf)


def send_frame(sock: socket.socket, payload: bytes) -> None:
    if len(payload) > config.MAX_FRAME_SIZE:
        raise ProtocolError("frame too large")
    sock.sendall(struct.pack(">I", len(payload)) + payload)


def recv_frame(sock: socket.socket) -> bytes:
    (length,) = struct.unpack(">I", _recv_exact(sock, 4))
    if length > config.MAX_FRAME_SIZE:
        raise ProtocolError("frame too large")
    return _recv_exact(sock, length)


def send_plain(sock: socket.socket, obj: Dict[str, Any]) -> None:
    """Only used for the two unauthenticated handshake messages."""
    send_frame(sock, json.dumps(obj).encode("utf-8"))


def recv_plain(sock: socket.socket) -> Dict[str, Any]:
    try:
        return json.loads(recv_frame(sock).decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ProtocolError("malformed handshake frame") from exc


# --------------------------------------------------------------------------
# Layer 2: key derivation
# --------------------------------------------------------------------------
def derive_transport_keys(master: bytes, client_nonce: bytes, server_nonce: bytes):
    """Derive (des_key, mac_key) for one connection from the master secret."""
    context = client_nonce + server_nonce
    des_key = _set_odd_parity(hmac_sha256(master, b"STMA-DES" + context)[:config.DES_KEY_SIZE])
    mac_key = hmac_sha256(master, b"STMA-MAC" + context)
    return des_key, mac_key


# --------------------------------------------------------------------------
# Layer 3: secure channel
# --------------------------------------------------------------------------
class SecureChannel:
    """Encrypt-then-MAC channel with replay protection over a TCP socket."""

    def __init__(self, sock: socket.socket, des_key: bytes, mac_key: bytes, is_client: bool):
        self.sock = sock
        self._des_key = des_key
        self._mac_key = mac_key
        self._send_dir = DIR_CLIENT_TO_SERVER if is_client else DIR_SERVER_TO_CLIENT
        self._recv_dir = DIR_SERVER_TO_CLIENT if is_client else DIR_CLIENT_TO_SERVER
        self._send_seq = 0
        self._recv_seq = 0
        self._send_lock = threading.Lock()
        self.bytes_sent = 0
        self.bytes_received = 0

    def send(self, obj: Dict[str, Any]) -> None:
        plaintext = json.dumps(obj, separators=(",", ":")).encode("utf-8")
        with self._send_lock:
            iv, ct = des_encrypt(self._des_key, plaintext)
            seq = self._send_seq
            self._send_seq += 1
            mac = hmac_sha256(self._mac_key, struct.pack(">BQ", self._send_dir, seq) + iv + ct)
            frame = _HEADER.pack(self._send_dir, seq, iv, mac) + ct
            send_frame(self.sock, frame)
            self.bytes_sent += len(frame) + 4

    def recv(self) -> Dict[str, Any]:
        frame = recv_frame(self.sock)
        self.bytes_received += len(frame) + 4
        if len(frame) < _HEADER.size + config.DES_BLOCK_SIZE:
            raise ProtocolError("frame too short")
        direction, seq, iv, mac = _HEADER.unpack_from(frame)
        ct = frame[_HEADER.size:]
        expected = hmac_sha256(self._mac_key, struct.pack(">BQ", direction, seq) + iv + ct)
        if not constant_time_equal(mac, expected):
            raise ProtocolError("HMAC verification failed - frame was modified")
        if direction != self._recv_dir:
            raise ProtocolError("reflected frame rejected")
        if seq != self._recv_seq:
            raise ProtocolError(f"replayed or re-ordered frame (seq {seq}, expected {self._recv_seq})")
        self._recv_seq += 1
        try:
            return json.loads(des_decrypt(self._des_key, iv, ct).decode("utf-8"))
        except (CryptoError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ProtocolError("cannot decrypt frame") from exc

    def close(self) -> None:
        try:
            self.sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        self.sock.close()


__all__ = [
    "ProtocolError", "ConnectionClosed", "SecureChannel", "send_frame", "recv_frame",
    "send_plain", "recv_plain", "derive_transport_keys", "b64e", "b64d",
]

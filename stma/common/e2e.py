"""End-to-end security envelopes (shared by client and server).

Sign-then-encrypt construction used for every chat message and document::

    inner     = {sender, receiver, session_id, timestamp, ... , sha256(file)}
    signature = RSA-PSS-SHA256(sender_signing_private_key, canonical(inner))
    package   = canonical({"h": inner, "sig": signature, "sig_ver": key_version}) [+ file bytes]
    (iv, ct)  = DES-CBC(session_key, package)

The server stores and relays only (iv, ct). It never knows the DES session
key, therefore neither the Sysadmin nor an attacker who steals the database
can read or undetectably modify the content.
"""

from __future__ import annotations

import json
import struct
import time
from typing import Any, Dict, Tuple

from Crypto.PublicKey import RSA

from .crypto_utils import (CryptoError, b64d, b64e, canonical_json, des_decrypt,
                           des_encrypt, sha256_hex, sign, verify)


# --------------------------------------------------------------------------
# Public-key records and the rotation chain
# --------------------------------------------------------------------------
def key_record(username: str, version: int, enc_pem: str, sig_pem: str,
               created_at: float) -> Dict[str, Any]:
    return {"username": username, "version": int(version), "enc_pem": enc_pem,
            "sig_pem": sig_pem, "created_at": float(created_at)}


def sign_key_record(sig_priv: RSA.RsaKey, record: Dict[str, Any]) -> str:
    """Version 1 is self-signed (proof of possession); version n+1 is signed
    with the signing key of version n (rotation chain)."""
    return b64e(sign(sig_priv, canonical_json(record)))


def verify_key_record(sig_pub_pem: str, record: Dict[str, Any], signature_b64: str) -> bool:
    try:
        return verify(sig_pub_pem, canonical_json(record), b64d(signature_b64))
    except (ValueError, TypeError):
        return False


# --------------------------------------------------------------------------
# Session-key establishment statement
# --------------------------------------------------------------------------
def session_statement(session_id: str, initiator: str, responder: str, created_at: float,
                      wrapped_initiator: str, wrapped_responder: str,
                      ver_initiator: int, ver_responder: int) -> bytes:
    """Bytes signed by the initiator so the responder can be sure the DES
    session key really comes from the initiator (not from the server)."""
    return canonical_json({
        "session_id": session_id, "initiator": initiator, "responder": responder,
        "created_at": float(created_at),
        "wk_initiator_sha256": sha256_hex(b64d(wrapped_initiator)),
        "wk_responder_sha256": sha256_hex(b64d(wrapped_responder)),
        "ver_initiator": int(ver_initiator), "ver_responder": int(ver_responder),
    })


# --------------------------------------------------------------------------
# Chat messages
# --------------------------------------------------------------------------
def seal_message(session_key: bytes, sig_priv: RSA.RsaKey, sig_ver: int, sender: str,
                 receiver: str, session_id: str, text: str) -> Tuple[bytes, bytes]:
    inner = {"kind": "chat", "sender": sender, "receiver": receiver,
             "session_id": session_id, "ts": time.time(), "text": text}
    signature = sign(sig_priv, canonical_json(inner))
    package = canonical_json({"h": inner, "sig": b64e(signature), "sig_ver": sig_ver})
    return des_encrypt(session_key, package)


def open_message(session_key: bytes, iv: bytes, ct: bytes):
    """Decrypt a chat message. Returns (inner, signature, sig_ver)."""
    package = json.loads(des_decrypt(session_key, iv, ct).decode("utf-8"))
    return package["h"], b64d(package["sig"]), int(package["sig_ver"])


# --------------------------------------------------------------------------
# Documents (training report / evaluation report)
# --------------------------------------------------------------------------
def seal_document(session_key: bytes, sig_priv: RSA.RsaKey, sig_ver: int, sender: str,
                  receiver: str, session_id: str, doc_type: str, filename: str,
                  data: bytes) -> Tuple[bytes, bytes, Dict[str, Any]]:
    inner = {"kind": "document", "sender": sender, "receiver": receiver,
             "session_id": session_id, "ts": time.time(), "doc_type": doc_type,
             "filename": filename, "size": len(data), "sha256": sha256_hex(data)}
    signature = sign(sig_priv, canonical_json(inner))
    header = canonical_json({"h": inner, "sig": b64e(signature), "sig_ver": sig_ver})
    package = struct.pack(">I", len(header)) + header + data
    iv, ct = des_encrypt(session_key, package)
    return iv, ct, inner


def open_document(session_key: bytes, iv: bytes, ct: bytes):
    """Decrypt a document package. Returns (inner, data, signature, sig_ver)."""
    package = des_decrypt(session_key, iv, ct)
    if len(package) < 4:
        raise CryptoError("document package too short")
    (hlen,) = struct.unpack(">I", package[:4])
    header = json.loads(package[4:4 + hlen].decode("utf-8"))
    data = package[4 + hlen:]
    return header["h"], data, b64d(header["sig"]), int(header["sig_ver"])


def verify_inner(sig_pub_pem: str, inner: Dict[str, Any], signature: bytes) -> bool:
    return verify(sig_pub_pem, canonical_json(inner), signature)

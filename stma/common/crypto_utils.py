"""Cryptographic primitives used by every STMA component.

All primitives come from the PyCryptodome library:

* DES (FIPS 46-3) in CBC mode with a random IV and PKCS#7 padding is used
  for confidentiality of chat messages, documents and the transport layer.
* RSA-2048 with OAEP (SHA-256) is used to exchange (wrap) DES session keys.
* RSA-2048 with PSS (SHA-256) is used for digital signatures.
* HMAC-SHA256 protects the integrity of transport frames.
* PBKDF2-HMAC-SHA256 with a random salt is used to store passwords.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
from typing import Any, Tuple

from Crypto.Cipher import DES, PKCS1_OAEP
from Crypto.Hash import SHA256
from Crypto.Protocol.KDF import PBKDF2
from Crypto.PublicKey import RSA
from Crypto.Random import get_random_bytes
from Crypto.Signature import pss
from Crypto.Util.Padding import pad, unpad

from . import config


class CryptoError(Exception):
    """Raised when decryption, unwrapping or verification fails."""


# --------------------------------------------------------------------------
# Encoding helpers
# --------------------------------------------------------------------------
def b64e(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def b64d(text: str) -> bytes:
    return base64.b64decode(text.encode("ascii"), validate=True)


def canonical_json(obj: Any) -> bytes:
    """Deterministic JSON serialisation - the exact bytes that get signed."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False).encode("utf-8")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def random_bytes(n: int) -> bytes:
    return get_random_bytes(n)


# --------------------------------------------------------------------------
# DES - symmetric encryption
# --------------------------------------------------------------------------
def _set_odd_parity(key: bytes) -> bytes:
    """DES keys carry one parity bit per byte (FIPS 46-3). Set odd parity."""
    out = bytearray()
    for b in key:
        b &= 0xFE
        out.append(b | (0 if bin(b).count("1") % 2 else 1))
    return bytes(out)


def generate_des_key() -> bytes:
    """Return a fresh random 64-bit DES key (56 effective key bits)."""
    return _set_odd_parity(get_random_bytes(config.DES_KEY_SIZE))


def des_encrypt(key: bytes, plaintext: bytes) -> Tuple[bytes, bytes]:
    """DES-CBC encrypt. Returns (iv, ciphertext). A new IV is used every time."""
    if len(key) != config.DES_KEY_SIZE:
        raise ValueError("DES key must be 8 bytes")
    iv = get_random_bytes(config.DES_BLOCK_SIZE)
    cipher = DES.new(key, DES.MODE_CBC, iv=iv)
    return iv, cipher.encrypt(pad(plaintext, config.DES_BLOCK_SIZE))


def des_decrypt(key: bytes, iv: bytes, ciphertext: bytes) -> bytes:
    """DES-CBC decrypt and remove PKCS#7 padding."""
    try:
        cipher = DES.new(key, DES.MODE_CBC, iv=iv)
        return unpad(cipher.decrypt(ciphertext), config.DES_BLOCK_SIZE)
    except (ValueError, KeyError) as exc:
        raise CryptoError("DES decryption failed (wrong key or corrupted data)") from exc


# --------------------------------------------------------------------------
# RSA - key generation, key wrapping (OAEP) and signatures (PSS)
# --------------------------------------------------------------------------
def generate_rsa_keypair(bits: int | None = None) -> RSA.RsaKey:
    return RSA.generate(bits or config.RSA_KEY_BITS)


def public_pem(key: RSA.RsaKey) -> str:
    return key.publickey().export_key(format="PEM").decode("ascii")


def private_pem(key: RSA.RsaKey, passphrase: str | None = None) -> bytes:
    """Export a private key as PKCS#8. With a passphrase the key is protected
    with scrypt + AES-128-CBC (PyCryptodome 'scryptAndAES128-CBC')."""
    if passphrase:
        return key.export_key(format="PEM", pkcs=8, passphrase=passphrase,
                              protection="scryptAndAES128-CBC")
    return key.export_key(format="PEM", pkcs=8)


def load_key(pem: str | bytes, passphrase: str | None = None) -> RSA.RsaKey:
    try:
        return RSA.import_key(pem, passphrase=passphrase)
    except (ValueError, IndexError, TypeError) as exc:
        raise CryptoError("Cannot load RSA key (wrong passphrase or corrupted file)") from exc


def fingerprint(pub_pem: str) -> str:
    """Human-readable SHA-256 fingerprint of a public key (first 16 bytes)."""
    der = RSA.import_key(pub_pem).publickey().export_key(format="DER")
    digest = hashlib.sha256(der).hexdigest().upper()[:32]
    return ":".join(digest[i:i + 4] for i in range(0, len(digest), 4))


def rsa_wrap(pub: RSA.RsaKey | str, secret: bytes) -> bytes:
    """Encrypt a short secret (a DES key) with RSA-OAEP / SHA-256."""
    if isinstance(pub, str):
        pub = RSA.import_key(pub)
    return PKCS1_OAEP.new(pub, hashAlgo=SHA256).encrypt(secret)


def rsa_unwrap(priv: RSA.RsaKey, wrapped: bytes) -> bytes:
    try:
        return PKCS1_OAEP.new(priv, hashAlgo=SHA256).decrypt(wrapped)
    except ValueError as exc:
        raise CryptoError("RSA-OAEP unwrap failed") from exc


def sign(priv: RSA.RsaKey, data: bytes) -> bytes:
    """RSA-PSS signature over SHA-256(data)."""
    return pss.new(priv).sign(SHA256.new(data))


def verify(pub: RSA.RsaKey | str, data: bytes, signature: bytes) -> bool:
    if isinstance(pub, str):
        pub = RSA.import_key(pub)
    try:
        pss.new(pub).verify(SHA256.new(data), signature)
        return True
    except (ValueError, TypeError):
        return False


# --------------------------------------------------------------------------
# HMAC and password hashing
# --------------------------------------------------------------------------
def hmac_sha256(key: bytes, data: bytes) -> bytes:
    return hmac.new(key, data, hashlib.sha256).digest()


def constant_time_equal(a: bytes, b: bytes) -> bool:
    return hmac.compare_digest(a, b)


def hash_password(password: str, salt: bytes | None = None,
                  iterations: int | None = None) -> Tuple[bytes, bytes, int]:
    """PBKDF2-HMAC-SHA256. Returns (hash, salt, iterations)."""
    salt = salt or get_random_bytes(config.PBKDF2_SALT_SIZE)
    iterations = iterations or config.PBKDF2_ITERATIONS
    digest = PBKDF2(password.encode("utf-8"), salt, dkLen=32, count=iterations,
                    hmac_hash_module=SHA256)
    return digest, salt, iterations


def verify_password(password: str, stored_hash: bytes, salt: bytes, iterations: int) -> bool:
    digest, _, _ = hash_password(password, salt, iterations)
    return constant_time_equal(digest, stored_hash)

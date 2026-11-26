"""Local, password-protected store of a client's RSA PRIVATE keys.

Layout (one folder per user and computer)::

    client/<username>/keys/meta.json          {"current_version": n, ...}
    client/<username>/keys/v<n>_enc.pem       RSA-OAEP key pair (PKCS#8, encrypted)
    client/<username>/keys/v<n>_sig.pem       RSA-PSS signing key pair (PKCS#8, encrypted)

Private keys are encrypted with the user's password (scrypt + AES-128-CBC,
PKCS#8). Older versions are kept (configurable) so the user can still open
archived documents whose DES session key was wrapped with an older key.
"""

from __future__ import annotations

import json
import threading
import time
from pathlib import Path
from typing import Dict, Tuple

from Crypto.PublicKey import RSA

from ..common.crypto_utils import CryptoError, load_key, private_pem


class KeyStoreError(Exception):
    pass


class KeyStore:
    def __init__(self, user_dir: Path, password: str):
        self.dir = Path(user_dir) / "keys"
        self._password = password
        self._cache: Dict[int, Tuple[RSA.RsaKey, RSA.RsaKey]] = {}
        self._lock = threading.Lock()

    @property
    def meta_file(self) -> Path:
        return self.dir / "meta.json"

    def exists(self) -> bool:
        return self.meta_file.exists()

    def _meta(self) -> Dict:
        if not self.exists():
            raise KeyStoreError("no key store for this user on this computer")
        return json.loads(self.meta_file.read_text("utf-8"))

    @property
    def current_version(self) -> int:
        return int(self._meta()["current_version"])

    def has_version(self, version: int) -> bool:
        return (self.dir / f"v{version}_enc.pem").exists()

    def write_version(self, version: int, enc_key: RSA.RsaKey, sig_key: RSA.RsaKey) -> None:
        """Persist a new key pair (encrypted with the password). Does not make it current."""
        self.dir.mkdir(parents=True, exist_ok=True)
        (self.dir / f"v{version}_enc.pem").write_bytes(private_pem(enc_key, self._password))
        (self.dir / f"v{version}_sig.pem").write_bytes(private_pem(sig_key, self._password))
        with self._lock:
            self._cache[version] = (enc_key, sig_key)

    def set_current(self, version: int) -> None:
        meta = {"current_version": version, "updated_at": time.time()}
        if self.exists():
            meta = {**self._meta(), **meta}
        self.dir.mkdir(parents=True, exist_ok=True)
        self.meta_file.write_text(json.dumps(meta, indent=2), "utf-8")

    def load(self, version: int) -> Tuple[RSA.RsaKey, RSA.RsaKey]:
        """Return (encryption_private_key, signing_private_key) of a version."""
        with self._lock:
            if version in self._cache:
                return self._cache[version]
        try:
            enc = load_key((self.dir / f"v{version}_enc.pem").read_bytes(), self._password)
            sig = load_key((self.dir / f"v{version}_sig.pem").read_bytes(), self._password)
        except FileNotFoundError:
            raise KeyStoreError(f"private key version {version} is not on this computer")
        except CryptoError:
            raise KeyStoreError("cannot decrypt the key store (wrong password?)")
        with self._lock:
            self._cache[version] = (enc, sig)
        return enc, sig

    def verify_password(self) -> None:
        self.load(self.current_version)

    def destroy_version(self, version: int) -> None:
        """Securely forget an old private key (forward secrecy for old sessions)."""
        for kind in ("enc", "sig"):
            path = self.dir / f"v{version}_{kind}.pem"
            if path.exists():
                path.write_bytes(b"\x00" * path.stat().st_size)
                path.unlink()
        with self._lock:
            self._cache.pop(version, None)

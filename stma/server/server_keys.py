"""The STMA server's own RSA key pair (used only for the transport handshake).

The key is rotated periodically. Every new key is signed with the previous
key and the whole chain is sent to clients during the handshake, so a client
that pinned an older server key can verify the rotation and continue to
trust the server (instead of falling for a man-in-the-middle key).
"""

from __future__ import annotations

import json
import os
import threading
import time
from pathlib import Path
from typing import Any, Dict, List

from Crypto.PublicKey import RSA

from ..common import config
from ..common.crypto_utils import (b64e, canonical_json, fingerprint, generate_rsa_keypair,
                                   load_key, private_pem, public_pem, sign)


class ServerKeyManager:
    def __init__(self, key_dir: Path):
        self.key_dir = Path(key_dir)
        self.key_dir.mkdir(parents=True, exist_ok=True)
        self._passphrase = os.environ.get("STMA_SERVER_KEY_PASS") or None
        self._lock = threading.Lock()
        self._chain_file = self.key_dir / "chain.json"
        self.chain: List[Dict[str, Any]] = []
        self._private: RSA.RsaKey | None = None
        self._load_or_create()

    # ------------------------------------------------------------------ state
    def _load_or_create(self) -> None:
        if self._chain_file.exists():
            self.chain = json.loads(self._chain_file.read_text("utf-8"))
            current = self.chain[-1]
            pem = (self.key_dir / f"server_v{current['version']}.pem").read_bytes()
            self._private = load_key(pem, self._passphrase)
        else:
            self._create_version(1, previous=None)

    def _create_version(self, version: int, previous: RSA.RsaKey | None) -> None:
        key = generate_rsa_keypair()
        entry = {"version": version, "pem": public_pem(key), "created_at": time.time()}
        entry["prev_sig"] = b64e(sign(previous, canonical_json(
            {k: entry[k] for k in ("version", "pem", "created_at")}))) if previous else ""
        (self.key_dir / f"server_v{version}.pem").write_bytes(private_pem(key, self._passphrase))
        self.chain.append(entry)
        self._chain_file.write_text(json.dumps(self.chain, indent=2), "utf-8")
        self._private = key

    # ---------------------------------------------------------------- access
    @property
    def private_key(self) -> RSA.RsaKey:
        with self._lock:
            return self._private

    @property
    def version(self) -> int:
        return self.chain[-1]["version"]

    @property
    def public_pem(self) -> str:
        return self.chain[-1]["pem"]

    @property
    def fingerprint(self) -> str:
        return fingerprint(self.public_pem)

    @property
    def created_at(self) -> float:
        return self.chain[-1]["created_at"]

    def needs_rotation(self) -> bool:
        return time.time() - self.created_at >= config.SERVER_KEY_ROTATION_INTERVAL

    def rotate(self) -> int:
        with self._lock:
            self._create_version(self.version + 1, previous=self._private)
            return self.version

"""Central configuration of STMA.

Every value can be overridden with an environment variable so that the
same code/executables can be used for demonstrations (short rotation
intervals) and for "production-like" settings (long intervals).
"""

import os
import sys
from pathlib import Path


def _env_int(name: str, default: int) -> int:
    try:
        return int(os.environ.get(name, default))
    except ValueError:
        return default


# --------------------------------------------------------------------------
# Network
# --------------------------------------------------------------------------
SERVER_BIND_HOST = os.environ.get("STMA_BIND_HOST", "0.0.0.0")
SERVER_PORT = _env_int("STMA_PORT", 5050)
PROTOCOL_VERSION = 1
MAX_FRAME_SIZE = 40 * 1024 * 1024          # 40 MB per network frame
MAX_DOCUMENT_SIZE = 20 * 1024 * 1024       # 20 MB per uploaded document
SOCKET_TIMEOUT = 30                        # seconds for blocking requests

# --------------------------------------------------------------------------
# Cryptography
# --------------------------------------------------------------------------
RSA_KEY_BITS = _env_int("STMA_RSA_BITS", 2048)
DES_KEY_SIZE = 8                           # 64 bit key (56 effective bits)
DES_BLOCK_SIZE = 8
HMAC_KEY_SIZE = 32
PBKDF2_ITERATIONS = _env_int("STMA_PBKDF2_ITERATIONS", 200_000)
PBKDF2_SALT_SIZE = 16

# Client RSA key rotation (seconds). Default 5 minutes for demonstrations;
# a real deployment would use e.g. 30 days.
KEY_ROTATION_INTERVAL = _env_int("STMA_ROTATION_INTERVAL", 300)
# The server refuses to accept a login with keys older than this and
# forces the client to rotate immediately.
MAX_KEY_AGE = _env_int("STMA_MAX_KEY_AGE", KEY_ROTATION_INTERVAL * 2)
# The server's own transport RSA key rotation interval.
SERVER_KEY_ROTATION_INTERVAL = _env_int("STMA_SERVER_ROTATION_INTERVAL", 3600)
# A chat session (DES session key) is re-keyed after this many seconds.
SESSION_KEY_LIFETIME = _env_int("STMA_SESSION_LIFETIME", 1800)
# Allowed clock skew when checking signature timestamps against key validity.
CLOCK_SKEW = 120

# --------------------------------------------------------------------------
# Authentication policy
# --------------------------------------------------------------------------
# After this many wrong passwords the source address is blocked for that account.
MAX_FAILED_LOGINS = 5
LOCKOUT_SECONDS = _env_int("STMA_LOCKOUT_SECONDS", 300)
MIN_PASSWORD_LENGTH = 8
USERNAME_PATTERN = r"^[A-Za-z0-9_.\-]{3,32}$"

ROLE_STUDENT = "student"
ROLE_EVALUATOR = "evaluator"
ROLE_SYSADMIN = "sysadmin"
CLIENT_ROLES = (ROLE_STUDENT, ROLE_EVALUATOR)

DOC_TRAINING_REPORT = "training_report"
DOC_EVALUATION_REPORT = "evaluation_report"
# Which document type each client role is allowed to send
ALLOWED_DOC_TYPE = {
    ROLE_STUDENT: DOC_TRAINING_REPORT,
    ROLE_EVALUATOR: DOC_EVALUATION_REPORT,
}
DOC_TYPE_LABEL = {
    DOC_TRAINING_REPORT: "Summer Training Report",
    DOC_EVALUATION_REPORT: "Evaluation Report",
}


# --------------------------------------------------------------------------
# File-system locations
# --------------------------------------------------------------------------
def data_root() -> Path:
    """Root folder for all persistent data (DB, storage, key stores)."""
    env = os.environ.get("STMA_DATA_DIR")
    if env:
        root = Path(env)
    elif getattr(sys, "frozen", False):          # PyInstaller executable
        root = Path(sys.executable).resolve().parent / "stma_data"
    else:
        root = Path(__file__).resolve().parents[2] / "stma_data"
    root.mkdir(parents=True, exist_ok=True)
    return root


def server_dir() -> Path:
    p = data_root() / "server"
    p.mkdir(parents=True, exist_ok=True)
    return p


def client_dir() -> Path:
    p = data_root() / "client"
    p.mkdir(parents=True, exist_ok=True)
    return p

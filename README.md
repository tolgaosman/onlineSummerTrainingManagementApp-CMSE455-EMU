# STMA – Online Summer Training Management Application

CMPE455 / CMSE456 Term Project (Fall 2026-2027), Eastern Mediterranean University.

STMA is a secure client/server application in which **Students** and **Evaluators**, working on
separate computers, chat and exchange **Summer Training Reports** and **Evaluation Reports**.
A **Sysadmin** monitors the server.

| Requirement | How STMA does it |
|---|---|
| Documents are DES-encrypted | DES-CBC with a random IV and PKCS#7 padding, end-to-end between the two clients |
| Documents are stored DES-encrypted | The server writes the ciphertext unchanged to `storage/<uuid>.bin` and never has the key |
| Digital signatures | RSA-2048 PSS / SHA-256 over every message and document (sign-then-encrypt) |
| Session key exchanged with RSA | Each chat session gets a new DES key, wrapped with RSA-OAEP (SHA-256) for both parties and signed by the initiator |
| RSA keys are updated periodically | Client keys rotate automatically (default every 5 min for the demo). Each new key is signed by the previous one. The server also forces rotation and rotates its own key. |
| At least two computers | TCP client/server. The server listens on `0.0.0.0:5050` and clients connect by IP address |
| Sysadmin monitors the server | Sysadmin console shows health, traffic, users, keys, the audit log and the encrypted storage, but no content |

Additional protections:
- An encrypted and authenticated transport channel (DES + HMAC-SHA256 + sequence numbers, so replayed or modified frames are rejected).
- Server key pinning (TOFU).
- New Evaluator accounts stay disabled until the Sysadmin approves them.
- Passwords stored as PBKDF2 hashes. After 5 failed logins that computer is blocked for the account for 5 minutes; the Sysadmin can lock accounts permanently.
- Private keys on each client are encrypted with the user's password.
- A tamper-evident audit log (HMAC hash chain with the key kept outside the database).
- Integrity checks on the stored files.

## Project layout

```
stma/common/   config, crypto_utils (DES/RSA/PSS/HMAC/PBKDF2), protocol (secure channel), e2e (envelopes)
stma/server/   server (TCP + request handlers), database (SQLite), audit, server_keys, monitor
stma/client/   core (headless client logic), connection, keystore, gui (Tkinter), ui_common
stma/admin/    admin_console (Tkinter Sysadmin dashboard)
stma/tests/    pytest unit + integration tests
report/        STMA_Report.docx, diagrams, screenshots, generator scripts
launchers/     entry points for PyInstaller
```

## Installation

Requires Python 3.10+ (tested with 3.12) on Windows, Linux or macOS.

```
pip install -r requirements.txt        # or just: pip install pycryptodome psutil
```

Ready-made Windows executables are built with `build_exe.bat` and go into `dist/`:
`STMA_Server.exe`, `STMA_Client.exe` and `STMA_Sysadmin.exe`. They don't need Python installed.

## Running on two (or more) computers

1. **Server computer (PC-1)**
   ```
   python -m stma.server            (or run_server.bat / STMA_Server.exe)
   ```
   - On first start it asks you to create a Sysadmin account.
   - It prints its IP port and RSA key fingerprint.
   - Find the computer's IP address with `ipconfig`.
   - Allow TCP port 5050 in Windows Defender Firewall. When Windows asks, click "Allow access", or run:
     `netsh advfirewall firewall add rule name="STMA" dir=in action=allow protocol=TCP localport=5050`
2. **Client computers (PC-2, PC-3 …)**: run `python -m stma.client` (or `run_client.bat` / `STMA_Client.exe`).
   - Enter the server's IP address.
   - Click **Register new account…** and choose Student or Evaluator.
   - Compare the fingerprint shown with the one on the server console, then log in.
   - An Evaluator can log in only after the Sysadmin approves the account (**Users** tab → **Approve account**).
3. **Sysadmin**: run `python -m stma.admin` (or `STMA_Sysadmin.exe`) on the server or any other computer, and log in with the Sysadmin account.

Typical workflow:
1. The student selects an evaluator, chats, and clicks **Upload Summer Training Report…**.
2. The evaluator selects the document and clicks **Download · Decrypt · Verify signature · Save…**.
3. The evaluator then uploads the **Evaluation Report**.

A user's private keys are stored on the computer where they registered (`stma_data/client/<user>/keys`), so log in from that computer.

### Configuration (environment variables)

| Variable | Default | Meaning |
|---|---|---|
| `STMA_PORT` | 5050 | server port |
| `STMA_ROTATION_INTERVAL` | 300 | client RSA key rotation period (s) |
| `STMA_MAX_KEY_AGE` | 2 × interval | server forces rotation after this age |
| `STMA_SERVER_ROTATION_INTERVAL` | 3600 | server RSA key rotation period (s) |
| `STMA_SESSION_LIFETIME` | 1800 | DES session key lifetime (s) |
| `STMA_DATA_DIR` | `./stma_data` | folder for DB, storage and key stores |
| `STMA_LOCKOUT_SECONDS` | 300 | how long a computer is blocked after 5 failed logins |
| `STMA_SERVER_KEY_PASS` | – | optional passphrase protecting the server's private key |

## Tests

```
python -m pytest stma/tests -v
```

There are 37 tests in four groups:
- **Cryptographic primitives**: DES, RSA-OAEP, RSA-PSS, PBKDF2.
- **Secure channel**: tampering, replay, reflection and wrong-key attacks are all rejected.
- **End-to-end integration**: a real server with two clients that use separate data folders, to simulate two computers. These tests check:
  - chat and documents arrive with valid signatures;
  - the database and storage contain no plaintext;
  - role enforcement and Evaluator approval;
  - Sysadmin actions (approve, lock, disconnect, forced rotation);
  - history stays readable after key rotation;
  - forged key rotations are rejected;
  - tampered storage is detected;
  - Sysadmin monitoring works;
  - repeated failed logins are blocked.
- **Server protections**: edited, deleted or re-computed audit entries are detected; the login block is per computer and expires.

## Report

- `report/STMA_Report.docx`: the term-project report.
- `report/cover.json`: team members, lecturer and lab assistants shown on the cover.
- `report/screenshots/two_pc/`: screenshots of the test on separate computers (`1_server.png`, `2_student.png`, `3_evaluator.png`, `4_connections.png`).
- `python report/tools/make_screenshots.py`: re-runs a full demo and captures the screenshots.
- `python report/tools/make_diagrams.py`: redraws the diagrams.
- `python report/tools/build_report.py`: rebuilds the report.
- `powershell -ExecutionPolicy Bypass -File report/tools/finalize_report.ps1`: updates the outline in Word and exports the PDF.
- `python report/tools/make_submission.py`: packs the submission zip into `submission/`.

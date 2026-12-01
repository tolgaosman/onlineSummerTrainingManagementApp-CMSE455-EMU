"""Draws the diagrams used in the STMA report (PNG, 200 dpi).

The canvases are 8 inches wide, close to their printed width, so that the text
stays readable on paper. One canvas unit is 0.1 inch.
"""

from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
from matplotlib.patches import FancyArrowPatch, FancyBboxPatch  # noqa: E402

OUT = Path(__file__).resolve().parents[1] / "diagrams"
OUT.mkdir(parents=True, exist_ok=True)
NAVY, LIGHT, GREEN, ORANGE, GREY, RED = "#1f4e8c", "#e3ecf8", "#1a7f37", "#e07b00", "#6b7280", "#c62828"
PURPLE, INK = "#7b1fa2", "#1d2433"
plt.rcParams["font.family"] = "DejaVu Sans"


def canvas(w, h):
    fig, ax = plt.subplots(figsize=(w, h))
    fig.subplots_adjust(0, 0, 1, 1)
    ax.set_xlim(0, w * 10)
    ax.set_ylim(0, h * 10)
    ax.axis("off")
    return fig, ax


def rect(ax, x, y, w, h, fc, ec, lw=1.4, ls="-", z=1):
    ax.add_patch(FancyBboxPatch((x, y), w, h, boxstyle="round,pad=0.02,rounding_size=0.8",
                                fc=fc, ec=ec, lw=lw, ls=ls, zorder=z))


def box(ax, x, y, w, h, title, lines=(), fc=LIGHT, ec=NAVY, title_color=NAVY, size=9):
    rect(ax, x, y, w, h, fc, ec)
    ax.text(x + w / 2, y + h - 1.2, title, ha="center", va="top", fontsize=size + 0.5,
            weight="bold", color=title_color)
    for i, ln in enumerate(lines):
        ax.text(x + w / 2, y + h - 4.3 - i * 2.4, ln, ha="center", va="top", fontsize=size - 0.5,
                color=INK)


def arrow(ax, x1, y1, x2, y2, text="", color=NAVY, ls="-", size=8.5, offset=0.5, both=False):
    ax.add_patch(FancyArrowPatch((x1, y1), (x2, y2), arrowstyle="<|-|>" if both else "-|>",
                                 mutation_scale=11, color=color, lw=1.3, ls=ls,
                                 shrinkA=0, shrinkB=0))
    if text:
        ax.text((x1 + x2) / 2, (y1 + y2) / 2 + offset, text, ha="center", va="bottom",
                fontsize=size, color=color)


def save(fig, name):
    fig.savefig(OUT / name, dpi=200, facecolor="white")
    plt.close(fig)
    print("saved", OUT / name)


# --------------------------------------------------------------------------
def architecture():
    fig, ax = canvas(8, 8.4)
    for x, title, lines in (
            (1, "Computer 2 – Student", ["Tkinter GUI + ClientCore", "private RSA keys stay here",
                                         "signs, encrypts, verifies"]),
            (43, "Computer 3 – Evaluator", ["Tkinter GUI + ClientCore",
                                            "private RSA keys stay here",
                                            "decrypts, verifies, signs"])):
        box(ax, x, 69, 36, 13, title, lines)
    rect(ax, 1, 9, 57, 50, "#f8fafc", GREY, ls="--")
    ax.text(29.5, 57.5, "Computer 1 – STMA Server", ha="center", va="top", fontsize=9.5,
            weight="bold", color=GREY)
    box(ax, 4, 39, 51, 13, "STMA Server process  (TCP port 5050)",
        ["one thread per connection · secure handshake",
         "login · public-key directory · relay", "key-rotation enforcement · monitoring"])
    box(ax, 4, 22, 24, 12, "SQLite database", ["users, keys, sessions,", "messages,",
                                               "audit log"],
        fc="#fff7e6", ec=ORANGE, title_color=ORANGE)
    box(ax, 31, 22, 24, 12, "Document storage", ["storage/<uuid>.bin", "DES ciphertext only",
                                                 "SHA-256 integrity"],
        fc="#fff7e6", ec=ORANGE, title_color=ORANGE)
    box(ax, 4, 11.5, 51, 7, "Key files", ["server RSA key chain · audit-log key and head"],
        fc="#eef7ee", ec=GREEN, title_color=GREEN)
    arrow(ax, 16, 39, 16, 34, both=True)
    arrow(ax, 43, 39, 43, 34, both=True)
    box(ax, 63, 33, 16, 22, "Sysadmin", ["console on", "computer 1 or", "any other", "",
                                         "sees metadata", "and ciphertext", "only"],
        fc="#f3e8ff", ec=PURPLE, title_color=PURPLE)
    arrow(ax, 55, 45.5, 63, 45.5, color=PURPLE, both=True)
    arrow(ax, 11, 69, 13, 52, both=True)
    arrow(ax, 61, 69, 45, 52, both=True)
    ax.text(10, 62.5, "TCP/IP", fontsize=8.5, color=NAVY, ha="right")
    ax.text(55.5, 62.5, "TCP/IP", fontsize=8.5, color=NAVY, ha="left")
    arrow(ax, 37, 75.5, 43, 75.5, color=GREEN, ls="--", both=True)
    ax.text(40, 66, "end-to-end\nDES", fontsize=8.5, color=GREEN, ha="center", va="center")
    ax.text(40, 5.5, "Every connection: RSA-OAEP key exchange, then DES-CBC + HMAC-SHA256",
            ha="center", fontsize=8.5, color=NAVY)
    ax.text(40, 2.2, "User content is also end-to-end encrypted: only the two clients hold the key",
            ha="center", fontsize=8.5, color=GREEN, weight="bold")
    save(fig, "architecture.png")


# --------------------------------------------------------------------------
def er_diagram():
    fig, ax = canvas(8, 10)
    left, right, width = 2, 44, 34
    tables = {
        "public_keys": (left, 65.4, ["PK id", "FK user_id → users", "version", "enc_pem",
                                     "sig_pem", "enc_fp / sig_fp", "created_at",
                                     "registered_at", "expires_at", "status", "record_sig"]),
        "users": (left, 29, ["PK id", "username (unique)", "role", "pwd_hash (PBKDF2)", "salt",
                             "iterations", "approved", "locked", "failed_attempts",
                             "created_at", "last_login"]),
        "audit_log": (left, 0.5, ["PK id", "ts", "event", "username", "ip", "details",
                                  "prev_hash", "hash = HMAC(K, prev‖entry)"]),
        "messages": (right, 70.4, ["PK id", "FK session_id → chat_sessions",
                                   "FK sender_id → users", "FK receiver_id → users", "iv",
                                   "ciphertext (DES)", "ts", "delivered"]),
        "chat_sessions": (right, 36.4, ["PK id (UUID)", "FK initiator_id → users",
                                        "FK responder_id → users",
                                        "wrapped_initiator (RSA-OAEP)",
                                        "wrapped_responder (RSA-OAEP)",
                                        "ver_initiator / ver_responder", "signature (RSA-PSS)",
                                        "sig_ver", "created_at", "active"]),
        "documents": (right, 0.5, ["PK id", "uuid", "FK session_id → chat_sessions",
                                   "FK sender_id / receiver_id", "doc_type",
                                   "storage_path (.bin)", "iv", "size", "ct_sha256", "ts",
                                   "delivered"]),
    }
    for name, (x, y, cols) in tables.items():
        h = 4.6 + 2.3 * len(cols)
        rect(ax, x, y, width, h, "white", NAVY)
        rect(ax, x, y + h - 3.6, width, 3.6, NAVY, NAVY)
        ax.text(x + width / 2, y + h - 1.8, name, ha="center", va="center", color="white",
                weight="bold", fontsize=9.5)
        for i, c in enumerate(cols):
            color = ORANGE if c.startswith("PK") else GREEN if c.startswith("FK") else INK
            ax.text(x + 1.2, y + h - 5.4 - i * 2.3, c, fontsize=8.5, va="center", color=color)

    def relation(x1, y1, x2, y2, label, dx, dy):
        arrow(ax, x1, y1, x2, y2)
        ax.text((x1 + x2) / 2 + dx, (y1 + y2) / 2 + dy, label, fontsize=8, color=NAVY,
                ha="center", va="center")

    relation(19, 58.9, 19, 65.4, "1 : N", 4, 0)               # users -> public_keys
    relation(36, 48, 44, 48, "1 : N", 0, 1.5)                 # users -> chat_sessions
    relation(61, 64, 61, 70.4, "1 : N", 4, 0)                 # chat_sessions -> messages
    relation(61, 36.4, 61, 30.4, "1 : N", 4, 0)               # chat_sessions -> documents
    ax.text(40, 98.2, "STMA server database (SQLite)", ha="center", fontsize=10.5,
            weight="bold", color=NAVY)
    save(fig, "er_diagram.png")


# --------------------------------------------------------------------------
def sequence(name, title, actors, steps):
    def note_height(text):
        return 2.4 * len(text.split("\n")) + 1.4

    def message_height(text):
        return 2.3 * len(text.split("\n")) + 2.6

    need = 14 + sum(note_height(s[2]) + 1.6 if s[0] == "note" else message_height(s[2])
                    for s in steps) + 2
    fig, ax = canvas(8, need / 10)
    top = need - 5.5
    first, last = (17, 63) if len(actors) == 2 else (14, 66)
    xs = {a: first + i * ((last - first) / (len(actors) - 1)) for i, a in enumerate(actors)}
    for a, x in xs.items():
        rect(ax, x - 10, top - 4, 20, 4.5, NAVY, NAVY)
        ax.text(x, top - 1.8, a, ha="center", va="center", color="white", weight="bold",
                fontsize=9)
        ax.plot([x, x], [1, top - 4], color=GREY, lw=1, ls="--", zorder=0)
    ax.text(40, top + 3, title, ha="center", fontsize=10.5, weight="bold", color=NAVY)
    y = top - 6
    for step in steps:
        if step[0] == "note":
            _, actor, text = step
            lines = text.split("\n")
            height = note_height(text)
            width = max(len(ln) for ln in lines) * 0.72 + 2.5
            x0 = min(max(xs[actor] - width / 2, 0.6), 79.4 - width)
            rect(ax, x0, y - height, width, height, "#fff7e6", ORANGE, lw=1, z=2)
            for i, ln in enumerate(lines):
                ax.text(x0 + 1.2, y - 0.8 - i * 2.4, ln, ha="left", va="top", fontsize=8.5,
                        zorder=3)
            y -= height + 1.6
        else:
            a, b, text, color = step
            line_y = y - 2.3 * len(text.split("\n")) - 0.8
            arrow(ax, xs[a], line_y, xs[b], line_y, text, color=color, size=8.5, offset=0.4)
            y -= message_height(text)
    save(fig, name)


def document_sequence():
    S, V, E = "Student", "STMA Server", "Evaluator"
    sequence("sequence_document.png", "Document submission, signing and verification",
             [S, V, E], [
                 ("note", S, "1. h = SHA-256(file)\n"
                             "2. σ = PSS_Sign(SK_sig, {sender, receiver,\n"
                             "    session, ts, doc_type, filename, size, h})"),
                 (S, V, "GET_KEYS(evaluator)", NAVY),
                 ("note", S, "3. verify the key chain, check the pin\n"
                             "4. K = new random DES session key\n"
                             "5. W_E = OAEP(PK_enc_E, K)\n"
                             "    W_S = OAEP(PK_enc_S, K)\n"
                             "6. sign the session statement"),
                 (S, V, "OPEN_SESSION\n(W_S, W_E, signature)", NAVY),
                 (V, E, "SESSION_KEY\nverify, unwrap K", GREEN),
                 ("note", S, "7. (iv, C) = DES-CBC(K, header ‖ file)"),
                 (S, V, "SEND_DOCUMENT\n(iv, C)", NAVY),
                 ("note", V, "check the role (student)\n"
                             "store C in storage/<uuid>.bin\n"
                             "save SHA-256(C), write audit log"),
                 (V, E, "DOCUMENT\n(metadata only)", GREEN),
                 (E, V, "FETCH_DOCUMENT(id)", NAVY),
                 (V, E, "iv, C (after\nintegrity check)", GREEN),
                 ("note", E, "8. K = OAEP_Decrypt(SK_enc_E, W_E)\n"
                             "9. header, file = DES-decrypt(K, iv, C)\n"
                             "10. check SHA-256(file), names, session\n"
                             "11. PSS_Verify(PK_sig_S, header, σ)\n"
                             "→ only then save the report"),
             ])


def handshake_sequence():
    C, V = "Client", "Server"
    sequence("sequence_handshake.png", "Secure transport handshake and login",
             [C, V], [
                 (C, V, "HELLO(version, client_nonce Nc)", NAVY),
                 (V, C, "SERVER_HELLO(server_nonce Ns,\nPK_server v_n, key chain v1..v_n)", GREEN),
                 ("note", C, "verify: each key signed by previous\n"
                             "pinned key (TOFU) is in the chain\n"
                             "otherwise warn: possible MITM"),
                 ("note", C, "M = 40 random bytes\n"
                             "K_des = HMAC(M, 'STMA-DES'‖Nc‖Ns)[0:8]\n"
                             "K_mac = HMAC(M, 'STMA-MAC'‖Nc‖Ns)"),
                 (C, V, "KEY_EXCHANGE(RSA-OAEP(PK_server, M))", NAVY),
                 ("note", V, "M = OAEP_Decrypt(SK_server)\n"
                             "derive the same K_des, K_mac"),
                 (V, C, "HANDSHAKE_OK (first encrypted frame)", GREEN),
                 (C, V, "LOGIN(username, password), encrypted", NAVY),
                 ("note", V, "PBKDF2-HMAC-SHA256, compare\n"
                             "5 failures → address blocked"),
                 (V, C, "OK, role, key age, must_rotate", GREEN),
             ])


def rotation_diagram():
    fig, ax = canvas(8, 4.4)
    ax.text(40, 42, "RSA key rotation chain of one user", ha="center", fontsize=10.5,
            weight="bold", color=NAVY)
    for i, v in enumerate((1, 2, 3)):
        x = 1 + i * 28
        box(ax, x, 20, 22, 18, f"Key version v{v}",
            [f"PK_enc v{v} (OAEP)", f"PK_sig v{v} (PSS)",
             "status: expired" if v < 3 else "status: active", "record signed by",
             "itself" if v == 1 else f"SK_sig v{v - 1}"], fc=LIGHT if v == 3 else "#f1f5f9")
        if i:
            arrow(ax, x - 6, 29, x, 29, "signs", color=GREEN, size=8)
    for y, text in ((15.5, "Every ROTATION_INTERVAL the client creates new key pairs, signs them "
                           "with the"),
                    (12.5, "OLD signing key and sends ROTATE_KEYS. The server verifies, expires "
                           "the old"),
                    (9.5, "version, closes the DES sessions and notifies peers.")):
        ax.text(40, y, text, ha="center", fontsize=8.5)
    ax.text(40, 4.5, "Peers verify the whole chain, starting from the v1 key pinned at first "
                     "contact.", ha="center", fontsize=8.5, color=GREEN, weight="bold")
    save(fig, "key_rotation.png")


def envelope_diagram():
    fig, ax = canvas(8, 3.2)
    layers = [(0.5, 1, 79, 30, "TCP frame:  length ‖ …", "#f1f5f9", GREY),
              (3, 3, 74, 23, "Transport layer:  dir ‖ seq ‖ IV ‖ HMAC ‖ DES-CBC(K_transport, "
                             "request)", "#eef2ff", NAVY),
              (6, 5, 68, 15.5, "End-to-end layer:  IV ‖ DES-CBC(K_session, package)",
               "#ecfdf5", GREEN),
              (9, 6.5, 62, 8.5, "package = {header, RSA-PSS signature, key version} ‖ file",
               "#fff7e6", ORANGE)]
    for x, y, w, h, t, fc, ec in layers:
        rect(ax, x, y, w, h, fc, ec)
        ax.text(x + 1.5, y + h - 1.4, t, fontsize=8.5, color=ec, weight="bold", va="top")
    ax.text(40, 9, "the server can route it but cannot open it", ha="center", fontsize=8.5,
            color=INK)
    save(fig, "envelope.png")


if __name__ == "__main__":
    architecture()
    er_diagram()
    document_sequence()
    handshake_sequence()
    rotation_diagram()
    envelope_diagram()

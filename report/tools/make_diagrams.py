"""Draws the diagrams used in the STMA report (PNG, 200 dpi)."""

from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
from matplotlib.patches import FancyArrowPatch, FancyBboxPatch  # noqa: E402

OUT = Path(__file__).resolve().parents[1] / "diagrams"
OUT.mkdir(parents=True, exist_ok=True)
NAVY, LIGHT, GREEN, ORANGE, GREY, RED = "#1f4e8c", "#e3ecf8", "#1a7f37", "#e07b00", "#6b7280", "#c62828"
plt.rcParams["font.family"] = "DejaVu Sans"


def canvas(w, h):
    fig, ax = plt.subplots(figsize=(w, h))
    ax.set_xlim(0, w * 10)
    ax.set_ylim(0, h * 10)
    ax.axis("off")
    return fig, ax


def box(ax, x, y, w, h, title, lines=(), fc=LIGHT, ec=NAVY, title_color=NAVY, size=9, lw=1.5):
    ax.add_patch(FancyBboxPatch((x, y), w, h, boxstyle="round,pad=0.02,rounding_size=1.2",
                                fc=fc, ec=ec, lw=lw))
    ax.text(x + w / 2, y + h - 2.2, title, ha="center", va="top", fontsize=size + 1,
            weight="bold", color=title_color)
    for i, ln in enumerate(lines):
        ax.text(x + w / 2, y + h - 6.5 - i * 3.3, ln, ha="center", va="top", fontsize=size - 1,
                color="#1d2433")


def arrow(ax, x1, y1, x2, y2, text="", color=NAVY, style="-|>", ls="-", size=8, offset=1.4,
          both=False):
    ax.add_patch(FancyArrowPatch((x1, y1), (x2, y2), arrowstyle="<|-|>" if both else style,
                                 mutation_scale=12, color=color, lw=1.4, ls=ls))
    if text:
        ax.text((x1 + x2) / 2, (y1 + y2) / 2 + offset, text, ha="center", va="bottom",
                fontsize=size, color=color)


def save(fig, name):
    fig.savefig(OUT / name, dpi=200, bbox_inches="tight", facecolor="white")
    plt.close(fig)
    print("saved", OUT / name)


# --------------------------------------------------------------------------
def architecture():
    fig, ax = canvas(13, 8)
    # server computer
    ax.add_patch(FancyBboxPatch((40, 22), 50, 52, boxstyle="round,pad=0.02,rounding_size=2",
                                fc="#f8fafc", ec=GREY, lw=1.2, ls="--"))
    ax.text(65, 72, "Computer 1 – STMA Server (Windows, Python 3.12)", ha="center", fontsize=9,
            weight="bold", color=GREY)
    box(ax, 44, 52, 42, 17, "STMA Server process  (TCP 0.0.0.0:5050)",
        ["thread per connection · secure handshake", "authentication · key directory · relay",
         "key-rotation enforcement · monitoring"])
    box(ax, 44, 34, 20, 15, "SQLite DB", ["users, public_keys,", "chat_sessions, messages,",
                                          "documents, audit_log"], fc="#fff7e6", ec=ORANGE,
        title_color=ORANGE)
    box(ax, 66, 34, 20, 15, "Encrypted storage", ["storage/<uuid>.bin", "DES ciphertext only",
                                                  "SHA-256 integrity"], fc="#fff7e6", ec=ORANGE,
        title_color=ORANGE)
    box(ax, 44, 24, 42, 8, "Server RSA key chain (v1 → v2 → …)", [], fc="#eef7ee", ec=GREEN,
        title_color=GREEN)
    arrow(ax, 54, 52, 54, 49.5, both=True)
    arrow(ax, 76, 52, 76, 49.5, both=True)
    # clients
    box(ax, 2, 50, 30, 22, "Computer 2 – Student client", ["Tkinter GUI + ClientCore",
                                                          "RSA enc + sig key pairs (local,",
                                                          "password-encrypted keystore)",
                                                          "DES encrypt / RSA-PSS sign"])
    box(ax, 2, 20, 30, 22, "Computer 3 – Evaluator client", ["Tkinter GUI + ClientCore",
                                                            "RSA enc + sig key pairs (local)",
                                                            "DES decrypt / verify signature",
                                                            "uploads Evaluation Report"])
    box(ax, 98, 36, 30, 22, "Sysadmin console", ["(server PC or Computer 4)",
                                                 "health · traffic · users", "keys · audit log",
                                                 "ciphertext only – no content"],
        fc="#f3e8ff", ec="#7b1fa2", title_color="#7b1fa2")
    arrow(ax, 32, 61, 44, 61, "TCP/IP LAN", both=True)
    arrow(ax, 32, 31, 44, 56, "TCP/IP LAN", both=True, offset=-4)
    arrow(ax, 98, 50, 86, 60, "TCP/IP", both=True, color="#7b1fa2")
    ax.text(65, 13, "Every TCP connection: RSA-OAEP key exchange → DES-CBC + HMAC-SHA256 secure "
                    "channel (sequence numbers)", ha="center", fontsize=8.5, color=NAVY)
    ax.text(65, 8, "Inside it, user content is END-TO-END encrypted: DES session key known only "
                   "to Student and Evaluator", ha="center", fontsize=8.5, color=GREEN,
            weight="bold")
    arrow(ax, 17, 50, 17, 42, color=GREEN, ls="--", both=True)
    ax.text(18.5, 46, "end-to-end DES\n(relayed by server)", fontsize=7.5, color=GREEN,
            va="center")
    save(fig, "architecture.png")


# --------------------------------------------------------------------------
def er_diagram():
    fig, ax = canvas(13, 10)
    tables = {
        "users": (2, 50, ["PK id", "username (unique)", "role", "pwd_hash (PBKDF2)", "salt",
                          "iterations", "approved", "locked", "failed_attempts",
                          "created_at", "last_login"]),
        "public_keys": (2, 1, ["PK id", "FK user_id → users", "version", "enc_pem", "sig_pem",
                               "enc_fp / sig_fp", "created_at", "registered_at", "expires_at",
                               "status", "record_sig"]),
        "chat_sessions": (46, 50, ["PK id (UUID)", "FK initiator_id → users",
                                   "FK responder_id → users", "wrapped_initiator (RSA-OAEP)",
                                   "wrapped_responder (RSA-OAEP)", "ver_initiator / ver_responder",
                                   "signature (RSA-PSS)", "sig_ver", "created_at", "active"]),
        "messages": (46, 4, ["PK id", "FK session_id → chat_sessions", "FK sender_id → users",
                             "FK receiver_id → users", "iv", "ciphertext (DES)", "ts",
                             "delivered"]),
        "documents": (90, 46, ["PK id", "uuid", "FK session_id → chat_sessions",
                               "FK sender_id / receiver_id", "doc_type", "storage_path (.bin)",
                               "iv", "size", "ct_sha256", "ts", "delivered"]),
        "audit_log": (90, 4, ["PK id", "ts", "event", "username", "ip", "details",
                              "prev_hash", "hash = SHA256(prev_hash‖entry)"]),
    }
    for name, (x, y, cols) in tables.items():
        h = 6 + 3.4 * len(cols)
        ax.add_patch(FancyBboxPatch((x, y), 36, h, boxstyle="round,pad=0.01,rounding_size=0.8",
                                    fc="white", ec=NAVY, lw=1.4))
        ax.add_patch(FancyBboxPatch((x, y + h - 5), 36, 5, boxstyle="round,pad=0.01,rounding_size=0.8",
                                    fc=NAVY, ec=NAVY))
        ax.text(x + 18, y + h - 2.5, name, ha="center", va="center", color="white",
                weight="bold", fontsize=10)
        for i, c in enumerate(cols):
            color = ORANGE if c.startswith("PK") else GREEN if c.startswith("FK") else "#1d2433"
            ax.text(x + 1.5, y + h - 8 - i * 3.4, c, fontsize=7.5, va="center", color=color)
    arrow(ax, 20, 50, 20, 45.5)
    ax.text(21.5, 47.5, "1 : N", fontsize=8, color=NAVY, va="center")
    arrow(ax, 38, 70, 46, 70)
    ax.text(42, 72, "1 : N\n(2 FKs)", fontsize=7.5, color=NAVY, ha="center")
    arrow(ax, 64, 50, 64, 37.5)
    ax.text(65.5, 44, "1 : N", fontsize=8, color=NAVY, va="center")
    arrow(ax, 82, 66, 90, 66)
    ax.text(86, 67.5, "1 : N", fontsize=8, color=NAVY, ha="center")
    ax.text(65, 96, "STMA server database (SQLite) – only public keys, wrapped keys, ciphertext "
                    "and hashes are stored", ha="center", fontsize=10, weight="bold", color=NAVY)
    save(fig, "er_diagram.png")


# --------------------------------------------------------------------------
def sequence(name, title, actors, steps, height=None):
    def note_h(text):
        return 3.2 * len(text.split("\n")) + 1.5
    need = 16 + sum(note_h(st[2]) + 2.5 if st[0] == "note" else 6.5 for st in steps) + 4
    height = need / 10
    fig, ax = canvas(13, height)
    top = height * 10 - 6
    xs = {a: 14 + i * (102 / (len(actors) - 1)) for i, a in enumerate(actors)}
    for a, x in xs.items():
        ax.add_patch(FancyBboxPatch((x - 11, top - 5), 22, 6, boxstyle="round,pad=0.02",
                                    fc=NAVY, ec=NAVY))
        ax.text(x, top - 2, a, ha="center", va="center", color="white", weight="bold",
                fontsize=9)
        ax.plot([x, x], [2, top - 5], color=GREY, lw=1, ls="--", zorder=0)
    ax.text(65, top + 3, title, ha="center", fontsize=11, weight="bold", color=NAVY)
    y = top - 10
    for st in steps:
        if st[0] == "note":
            _, actor, text = st
            lines = text.split("\n")
            hh = note_h(text)
            w = max(len(ln) for ln in lines) * 0.68 + 4
            x0 = min(max(xs[actor] - w / 2, 1), 129 - w)
            ax.add_patch(FancyBboxPatch((x0, y - hh + 1.5), w, hh, boxstyle="round,pad=0.3",
                                        fc="#fff7e6", ec=ORANGE, lw=1, zorder=2))
            for i, ln in enumerate(lines):
                ax.text(x0 + 2, y - i * 3.2, ln, ha="left", va="top", fontsize=7.3, zorder=3)
            y -= hh + 2.5
        else:
            a, b, text, color = st
            arrow(ax, xs[a], y, xs[b], y, text, color=color, size=7.6, offset=0.6)
            y -= 6.5
    save(fig, name)


def document_sequence():
    S, V, E = "Student client", "STMA Server", "Evaluator client"
    sequence("sequence_document.png", "Document submission, signing and verification",
             [S, V, E], [
                 ("note", S, "1. load report  →  h = SHA-256(file)\n"
                             "2. σ = RSA-PSS-sign(SK_sig_student, {sender, receiver,\n"
                             "    session, ts, doc_type, filename, size, h})"),
                 (S, V, "GET_KEYS(evaluator)  (verify v1 self-sig + rotation chain, TOFU pin)",
                  NAVY),
                 ("note", S, "3. K = random DES key (new session)\n"
                             "4. W_E = RSA-OAEP(PK_enc_eval, K), W_S = RSA-OAEP(PK_enc_stud, K)\n"
                             "5. sign session statement with SK_sig_student"),
                 (S, V, "OPEN_SESSION(W_S, W_E, versions, signature)", NAVY),
                 (V, E, "SESSION_KEY event (W_E) → verify signature, unwrap K", GREEN),
                 ("note", S, "6. (iv, C) = DES-CBC(K, header‖σ‖file)"),
                 (S, V, "SEND_DOCUMENT(session, doc_type, iv, C)", NAVY),
                 ("note", V, "role check (student → training report)\n"
                             "store C as storage/<uuid>.bin, SHA-256(C) in DB\n"
                             "audit: DOCUMENT_STORED (no content)"),
                 (V, E, "DOCUMENT event (metadata only)", GREEN),
                 (E, V, "FETCH_DOCUMENT(id)", NAVY),
                 (V, E, "iv, C   (after SHA-256 storage integrity check)", GREEN),
                 ("note", E, "7. K = RSA-OAEP-decrypt(SK_enc_eval, W_E)\n"
                             "8. header‖σ‖file = DES-decrypt(K, iv, C)\n"
                             "9. check SHA-256(file) = h, sender/receiver/session\n"
                             "10. RSA-PSS-verify(PK_sig_student v_n, header, σ)\n"
                             "     → VERIFIED → save decrypted report"),
             ], height=12)


def handshake_sequence():
    C, V = "Client", "Server"
    sequence("sequence_handshake.png", "Secure transport handshake (every TCP connection)",
             [C, V], [
                 (C, V, "HELLO(version, client_nonce Nc)", NAVY),
                 (V, C, "SERVER_HELLO(server_nonce Ns, PK_server v_n, key chain v1..v_n)", GREEN),
                 ("note", C, "verify chain: each key signed by previous\n"
                             "pinned key (TOFU) must be in the chain\n"
                             "else warn: possible MITM"),
                 ("note", C, "M = 40 random bytes\n"
                             "K_des = HMAC(M, 'DES'‖Nc‖Ns)[0:8]\n"
                             "K_mac = HMAC(M, 'MAC'‖Nc‖Ns)"),
                 (C, V, "KEY_EXCHANGE(RSA-OAEP(PK_server, M))", NAVY),
                 ("note", V, "M = RSA-OAEP-decrypt(SK_server)\n"
                             "derive the same K_des, K_mac"),
                 (V, C, "[HANDSHAKE_OK]  – first encrypted + MACed frame", GREEN),
                 (C, V, "[LOGIN(username, password)]  dir|seq|iv|HMAC|DES(json)", NAVY),
                 ("note", V, "PBKDF2-HMAC-SHA256(password, salt, 200 000)\n"
                             "constant-time compare · 5 failures → lock"),
                 (V, C, "[OK, role, key age, must_rotate]", GREEN),
             ], height=9)


def rotation_diagram():
    fig, ax = canvas(13, 5.5)
    ax.text(65, 52, "RSA key rotation chain of one user (client keys) – the same idea is used "
                    "for the server key", ha="center", fontsize=10, weight="bold", color=NAVY)
    for i, v in enumerate((1, 2, 3)):
        x = 4 + i * 42
        box(ax, x, 18, 34, 26, f"Key version v{v}",
            [f"PK_enc v{v}  (RSA-OAEP)", f"PK_sig v{v}  (RSA-PSS)", "created_at, registered_at",
             "expires_at (when v%d arrives)" % (v + 1) if v < 3 else "status: active",
             "record_sig = Sign(SK_sig v%d, record)" % (v - 1) if v > 1 else
             "record_sig = self-signed"], fc=LIGHT if v == 3 else "#f1f5f9")
        if i:
            arrow(ax, x - 8, 31, x, 31, "signs", color=GREEN)
    ax.text(65, 12, "Rotation: every ROTATION_INTERVAL the client generates new key pairs, signs "
                    "the new public keys with the OLD signing key", ha="center", fontsize=8.5)
    ax.text(65, 8, "and sends ROTATE_KEYS. The server verifies the chain, expires the old version, "
                   "closes active DES sessions and notifies peers.", ha="center", fontsize=8.5)
    ax.text(65, 3.5, "Peers verify the whole chain from the pinned v1 – the server cannot "
                     "substitute a key without breaking a signature.", ha="center", fontsize=8.5,
            color=GREEN, weight="bold")
    save(fig, "key_rotation.png")


def envelope_diagram():
    fig, ax = canvas(13, 5)
    layers = [(2, 4, 126, 40, "TCP frame  [length]", "#f1f5f9", GREY),
              (6, 7, 118, 30, "Transport layer: dir ‖ seq ‖ IV ‖ HMAC-SHA256 ‖ DES-CBC(K_transport, JSON request)",
               "#eef2ff", NAVY),
              (10, 10, 110, 19, "End-to-end layer: IV ‖ DES-CBC(K_session, package)  – server cannot open",
               "#ecfdf5", GREEN),
              (14, 12.5, 102, 9, "package = {header, RSA-PSS signature σ, key version} ‖ document bytes",
               "#fff7e6", ORANGE)]
    for x, y, w, h, t, fc, ec in layers:
        ax.add_patch(FancyBboxPatch((x, y), w, h, boxstyle="round,pad=0.01,rounding_size=1",
                                    fc=fc, ec=ec, lw=1.5))
        ax.text(x + 2, y + h - 2.5, t, fontsize=8.5, color=ec, weight="bold", va="top")
    save(fig, "envelope.png")


if __name__ == "__main__":
    architecture()
    er_diagram()
    document_sequence()
    handshake_sequence()
    rotation_diagram()
    envelope_diagram()

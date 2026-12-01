"""Tkinter GUI of the STMA client (Student / Evaluator)."""

from __future__ import annotations

import time
import tkinter as tk
from pathlib import Path
from tkinter import filedialog, messagebox, ttk
from typing import Any, Dict, Optional

from ..common import config
from .connection import RemoteError
from .core import ClientCore
from .ui_common import (ACCENT, BAD, FONT, FONT_BOLD, MONO, MUTED, OK, PANEL, TEXT, WARN,
                        UiDispatcher, apply_theme, enable_dpi_awareness, fmt_bytes, fmt_duration,
                        fmt_time,
                        labeled_entry, load_settings, make_trust_callback, save_settings)

ROLE_LABEL = {config.ROLE_STUDENT: "Student", config.ROLE_EVALUATOR: "Evaluator"}


# ==========================================================================
# Login / registration
# ==========================================================================
class LoginFrame(ttk.Frame):
    def __init__(self, app: "ClientApp"):
        super().__init__(app.root, padding=30)
        self.app = app
        s = load_settings("client")
        self.host = tk.StringVar(value=s.get("host", "127.0.0.1"))
        self.port = tk.StringVar(value=str(s.get("port", config.SERVER_PORT)))
        self.username = tk.StringVar(value=s.get("username", ""))
        self.password = tk.StringVar()
        self.status = tk.StringVar()

        card = ttk.Frame(self, style="Panel.TFrame", padding=28)
        card.place(relx=0.5, rely=0.5, anchor="center")
        ttk.Label(card, text="STMA", style="Title.TLabel", background=PANEL,
                  font=("Segoe UI", 22, "bold")).grid(row=0, column=0, columnspan=2)
        ttk.Label(card, text="Online Summer Training Management Application",
                  style="Panel.TLabel", foreground=MUTED).grid(row=1, column=0, columnspan=2,
                                                               pady=(0, 18))
        labeled_entry(card, "Server IP address", 2, self.host)
        labeled_entry(card, "Port", 3, self.port)
        ttk.Separator(card).grid(row=4, column=0, columnspan=2, sticky="ew", pady=10)
        user_entry = labeled_entry(card, "Username", 5, self.username)
        pwd = labeled_entry(card, "Password", 6, self.password, show="•")
        pwd.bind("<Return>", lambda e: self.login())
        buttons = ttk.Frame(card, style="Panel.TFrame")
        buttons.grid(row=7, column=0, columnspan=2, pady=(16, 4), sticky="ew")
        self.login_btn = ttk.Button(buttons, text="Log in", style="Accent.TButton",
                                    command=self.login)
        self.login_btn.pack(side="left", expand=True, fill="x", padx=(0, 6))
        self.reg_btn = ttk.Button(buttons, text="Register new account…", command=self.register)
        self.reg_btn.pack(side="left", expand=True, fill="x")
        ttk.Label(card, textvariable=self.status, style="Panel.TLabel", foreground=MUTED,
                  wraplength=360).grid(row=8, column=0, columnspan=2, pady=(8, 0))
        ttk.Label(card, text="🔒 DES-encrypted · RSA key exchange · RSA-PSS signatures",
                  style="Panel.TLabel", foreground=OK).grid(row=9, column=0, columnspan=2,
                                                           pady=(10, 0))
        (pwd if self.username.get() else user_entry).focus_set()

    def _busy(self, busy: bool, text: str = "") -> None:
        state = "disabled" if busy else "normal"
        self.login_btn.configure(state=state)
        self.reg_btn.configure(state=state)
        self.status.set(text)

    def _server(self):
        """Read the Tk variables on the main thread (Tk is not thread-safe)."""
        return self.host.get().strip(), int(self.port.get())

    def _new_core(self, host: str, port: int) -> ClientCore:
        return ClientCore(host, port,
                          trust_callback=make_trust_callback(self.app.ui),
                          on_event=lambda n, d: self.app.ui.call(self.app.on_event, n, d),
                          on_security=lambda t: self.app.ui.call(self.app.on_security, t))

    def _remember(self) -> None:
        save_settings("client", {"host": self.host.get().strip(), "port": int(self.port.get()),
                                 "username": self.username.get().strip()})

    def login(self) -> None:
        username, password = self.username.get().strip(), self.password.get()
        if not username or not password:
            self.status.set("Enter username and password.")
            return
        try:
            host, port = self._server()
        except ValueError:
            self.status.set("Port must be a number.")
            return
        self._busy(True, "Connecting and verifying server identity…")
        self.app.security_buffer.clear()

        def work():
            core = self._new_core(host, port)
            core.connect()
            try:
                core.login(username, password)
            except Exception:
                core.close()
                raise
            return core

        def done(core):
            self._remember()
            self.app.show_main(core)

        def fail(exc):
            self._busy(False, "")
            messagebox.showerror("Login failed", str(exc), parent=self.app.root)
        self.app.ui.run(work, done, fail)

    def register(self) -> None:
        RegisterDialog(self)


class RegisterDialog(tk.Toplevel):
    def __init__(self, login: LoginFrame):
        super().__init__(login.app.root)
        self.login = login
        self.title("Register - STMA")
        self.configure(bg=PANEL)
        self.resizable(False, False)
        self.transient(login.app.root)
        self.grab_set()
        self.username = tk.StringVar(value=login.username.get())
        self.pwd1, self.pwd2 = tk.StringVar(), tk.StringVar()
        self.role = tk.StringVar(value=config.ROLE_STUDENT)
        f = ttk.Frame(self, style="Panel.TFrame", padding=22)
        f.pack(fill="both", expand=True)
        ttk.Label(f, text="Create account", style="Title.TLabel",
                  background=PANEL).grid(row=0, column=0, columnspan=2, pady=(0, 12), sticky="w")
        labeled_entry(f, "Username", 1, self.username)
        labeled_entry(f, "Password (min 8)", 2, self.pwd1, show="•")
        labeled_entry(f, "Repeat password", 3, self.pwd2, show="•")
        ttk.Label(f, text="Role", style="Panel.TLabel").grid(row=4, column=0, sticky="w", pady=6)
        roles = ttk.Frame(f, style="Panel.TFrame")
        roles.grid(row=4, column=1, sticky="w")
        for value, text in ((config.ROLE_STUDENT, "Student"), (config.ROLE_EVALUATOR, "Evaluator")):
            tk.Radiobutton(roles, text=text, value=value, variable=self.role, bg=PANEL,
                           font=FONT, activebackground=PANEL).pack(side="left", padx=(0, 12))
        ttk.Label(f, text="Two RSA-2048 key pairs (encryption + signature) are generated on\n"
                          "this computer. Private keys never leave it and are stored\n"
                          "encrypted with your password.",
                  style="Panel.TLabel", foreground=MUTED).grid(row=5, column=0, columnspan=2,
                                                               pady=10, sticky="w")
        self.btn = ttk.Button(f, text="Generate keys & register", style="Accent.TButton",
                              command=self.submit)
        self.btn.grid(row=6, column=0, columnspan=2, sticky="ew")

    def submit(self) -> None:
        username, pwd = self.username.get().strip(), self.pwd1.get()
        if pwd != self.pwd2.get():
            messagebox.showerror("Register", "Passwords do not match.", parent=self)
            return
        if len(pwd) < config.MIN_PASSWORD_LENGTH:
            messagebox.showerror("Register", "Password must be at least 8 characters.", parent=self)
            return
        try:
            host, port = self.login._server()
        except ValueError:
            messagebox.showerror("Register", "Port must be a number.", parent=self)
            return
        self.btn.configure(state="disabled", text="Generating RSA keys…")
        role = self.role.get()
        app = self.login.app

        def work():
            core = self.login._new_core(host, port)
            core.connect()
            try:
                return core.register(username, pwd, role)
            finally:
                core.close()

        def done(approved):
            next_step = "You can now log in." if approved else \
                "You can log in after the Sysadmin approves the account."
            messagebox.showinfo("Register", f"Account '{username}' created as "
                                f"{ROLE_LABEL[role]}. {next_step}", parent=app.root)
            self.login.username.set(username)
            self.login.password.set(pwd)
            self.destroy()

        def fail(exc):
            self.btn.configure(state="normal", text="Generate keys & register")
            messagebox.showerror("Register failed", str(exc), parent=self)
        app.ui.run(work, done, fail)


# ==========================================================================
# Main window
# ==========================================================================
class MainFrame(ttk.Frame):
    def __init__(self, app: "ClientApp", core: ClientCore):
        super().__init__(app.root)
        self.app, self.core, self.ui = app, core, app.ui
        self.peer: Optional[str] = None
        self.peers: Dict[str, Dict[str, Any]] = {}
        self.docs: Dict[int, Dict[str, Any]] = {}
        self.n_messages = self.n_verified = 0
        self._build()
        self.refresh_peers()
        self._tick()

    # ------------------------------------------------------------- layout
    def _build(self) -> None:
        core = self.core
        header = ttk.Frame(self, style="Header.TFrame", padding=(14, 8))
        header.pack(fill="x")
        ttk.Label(header, text=f"STMA  ·  {core.username}  ({ROLE_LABEL[core.role]})",
                  style="Header.TLabel", font=("Segoe UI", 12, "bold")).pack(side="left")
        ttk.Button(header, text="Log out", command=self.logout).pack(side="right")
        ttk.Button(header, text="Rotate RSA keys now", command=self.rotate).pack(side="right",
                                                                                  padx=8)
        self.key_label = ttk.Label(header, style="HeaderMuted.TLabel")
        self.key_label.pack(side="right", padx=12)

        body = ttk.PanedWindow(self, orient="horizontal")
        body.pack(fill="both", expand=True, padx=8, pady=8)

        # -- peers
        left = ttk.Frame(body, style="Panel.TFrame", padding=8)
        other = "Evaluators" if core.role == config.ROLE_STUDENT else "Students"
        ttk.Label(left, text=other, style="Panel.TLabel", font=FONT_BOLD).pack(anchor="w")
        self.peer_tree = ttk.Treeview(left, columns=("status", "unread"), show="tree headings",
                                      selectmode="browse", height=18)
        self.peer_tree.heading("#0", text="Name")
        self.peer_tree.heading("status", text="Status")
        self.peer_tree.heading("unread", text="New")
        self.peer_tree.column("#0", width=100)
        self.peer_tree.column("status", width=68, anchor="center")
        self.peer_tree.column("unread", width=36, anchor="center")
        self.peer_tree.tag_configure("online", foreground=OK)
        self.peer_tree.tag_configure("offline", foreground=MUTED)
        self.peer_tree.pack(fill="both", expand=True, pady=6)
        self.peer_tree.bind("<<TreeviewSelect>>", self._on_peer_select)
        ttk.Button(left, text="Refresh", command=self.refresh_peers).pack(fill="x")
        body.add(left, weight=1)

        # -- chat
        center = ttk.Frame(body, style="Panel.TFrame", padding=8)
        self.chat_title = ttk.Label(center, text="Select a contact to start a secure chat",
                                    style="Panel.TLabel", font=FONT_BOLD)
        self.chat_title.pack(anchor="w")
        self.chat_sub = ttk.Label(center, text="", style="Panel.TLabel", foreground=MUTED)
        self.chat_sub.pack(anchor="w", fill="x")
        self.chat_sub.bind("<Configure>",
                           lambda e: e.widget.configure(wraplength=e.width))
        text_frame = ttk.Frame(center, style="Panel.TFrame")
        text_frame.pack(fill="both", expand=True, pady=6)
        self.chat = tk.Text(text_frame, wrap="word", state="disabled", bg="#fbfcfe", fg=TEXT,
                            font=FONT, relief="flat", padx=10, pady=8, height=20, width=30)
        sb = ttk.Scrollbar(text_frame, command=self.chat.yview)
        self.chat.configure(yscrollcommand=sb.set)
        sb.pack(side="right", fill="y")
        self.chat.pack(fill="both", expand=True)
        self.chat.tag_configure("me", foreground=ACCENT, font=FONT_BOLD)
        self.chat.tag_configure("them", foreground="#7b1fa2", font=FONT_BOLD)
        self.chat.tag_configure("meta", foreground=MUTED, font=("Segoe UI", 8))
        self.chat.tag_configure("ok", foreground=OK, font=("Segoe UI", 8))
        self.chat.tag_configure("bad", foreground=BAD, font=("Segoe UI", 8, "bold"))
        self.chat.tag_configure("system", foreground=WARN, font=("Segoe UI", 9, "italic"),
                                justify="center")
        entry_row = ttk.Frame(center, style="Panel.TFrame")
        entry_row.pack(fill="x")
        self.msg_var = tk.StringVar()
        self.msg_entry = ttk.Entry(entry_row, textvariable=self.msg_var)
        self.msg_entry.pack(side="left", fill="x", expand=True, padx=(0, 6))
        self.msg_entry.bind("<Return>", lambda e: self.send_message())
        self.send_btn = ttk.Button(entry_row, text="Send 🔒", style="Accent.TButton",
                                   command=self.send_message)
        self.send_btn.pack(side="left")
        body.add(center, weight=3)

        # -- right notebook: documents / security log / keys
        right = ttk.Notebook(body)
        docs = ttk.Frame(right, style="Panel.TFrame", padding=8)
        up_text = "Upload Summer Training Report…" if core.role == config.ROLE_STUDENT \
            else "Upload Evaluation Report…"
        self.upload_btn = ttk.Button(docs, text=up_text, style="Accent.TButton",
                                     command=self.upload)
        self.upload_btn.pack(fill="x")
        self.doc_tree = ttk.Treeview(docs, columns=("type", "from", "date", "status"),
                                     show="headings", selectmode="browse", height=12)
        for col, text, width in (("type", "Document", 140), ("from", "From", 66),
                                 ("date", "Date", 122), ("status", "Status", 74)):
            self.doc_tree.heading(col, text=text)
            self.doc_tree.column(col, width=width)
        self.doc_tree.tag_configure("verified", foreground=OK)
        self.doc_tree.tag_configure("invalid", foreground=BAD)
        self.doc_tree.pack(fill="both", expand=True, pady=6)
        self.doc_tree.bind("<Double-1>", lambda e: self.download())
        ttk.Button(docs, text="Download · Decrypt · Verify signature · Save…",
                   command=self.download).pack(fill="x")
        self.doc_info = tk.Text(docs, height=7, width=40, wrap="word", font=MONO, bg="#fbfcfe",
                                relief="flat", state="disabled")
        self.doc_info.pack(fill="x", pady=(6, 0))
        right.add(docs, text="Documents")

        seclog = ttk.Frame(right, style="Panel.TFrame", padding=8)
        self.sec_text = tk.Text(seclog, width=40, wrap="word", font=MONO, bg="#0f172a", fg="#d1fae5",
                                relief="flat", state="disabled")
        self.sec_text.pack(fill="both", expand=True)
        right.add(seclog, text="Security log")

        keys = ttk.Frame(right, style="Panel.TFrame", padding=8)
        self.keys_text = tk.Text(keys, wrap="word", font=MONO, bg="#fbfcfe", relief="flat",
                                 state="disabled")
        self.keys_text.pack(fill="both", expand=True)
        right.add(keys, text="Keys")
        body.add(right, weight=2)

        for t, line in self.app.security_buffer:
            self.add_security(line, t)
        self.update_keys_tab()
        self._set_chat_enabled(False)

    # ------------------------------------------------------------- helpers
    def _set_chat_enabled(self, on: bool) -> None:
        state = "normal" if on else "disabled"
        self.msg_entry.configure(state=state)
        self.send_btn.configure(state=state)
        self.upload_btn.configure(state=state)

    def _append(self, *parts) -> None:
        self.chat.configure(state="normal")
        for text, tag in parts:
            self.chat.insert("end", text, tag)
        self.chat.configure(state="disabled")
        self.chat.see("end")

    def update_summary(self) -> None:
        """The line under the chat title: what has been received and verified."""
        self.chat_sub.configure(
            text=f"🔒 End-to-end DES encryption · {self.n_verified}/{self.n_messages} "
                 f"messages signature-verified · {len(self.docs)} documents")

    def add_chat(self, m: Dict[str, Any]) -> None:
        self.n_messages += 1
        self.n_verified += bool(m["verified"])
        self.update_summary()
        mine = m["sender"] == self.core.username
        self._append((f"{'You' if mine else m['sender']}  ", "me" if mine else "them"),
                     (fmt_time(m["ts"]) + "\n", "meta"))
        if m.get("text") is None:
            self._append((f"⚠ {m['status']}\n\n", "bad"))
            return
        self._append((m["text"] + "\n", None))
        if m["verified"]:
            self._append((f"✔ {m['status']}\n\n", "ok"))
        else:
            self._append((f"✖ {m['status']}\n\n", "bad"))

    def add_system(self, text: str) -> None:
        self._append((f"— {text} —\n\n", "system"))

    def add_security(self, line: str, t: Optional[float] = None) -> None:
        self.sec_text.configure(state="normal")
        self.sec_text.insert("end", f"[{fmt_time(t or time.time(), False)}] {line}\n")
        self.sec_text.configure(state="disabled")
        self.sec_text.see("end")

    def _set_text(self, widget: tk.Text, text: str) -> None:
        widget.configure(state="normal")
        widget.delete("1.0", "end")
        widget.insert("end", text)
        widget.configure(state="disabled")

    def update_keys_tab(self) -> None:
        core = self.core
        try:
            fps = core.my_fingerprints()
        except Exception:
            return
        lines = [f"MY KEYS ({core.username})",
                 f"  RSA key version : v{core.key_version}",
                 f"  Encryption  fp  : {fps['enc']}",
                 f"  Signature   fp  : {fps['sig']}",
                 f"  Rotation period : {core.rotation_interval} s",
                 f"  Key store       : {core.keystore.dir}",
                 "", "SERVER",
                 f"  {core.conn.host}:{core.conn.port}  key v{core.conn.server_key_version}",
                 f"  fp {core.conn.server_fingerprint}", ""]
        if self.peer and self.peer in self.peers:
            p = self.peers[self.peer]
            lines += [f"PEER {self.peer}", f"  current key v{p.get('key_version')}",
                      f"  Encryption  fp  : {p.get('enc_fp')}",
                      f"  Signature   fp  : {p.get('sig_fp')}"]
        lines += ["", "ALGORITHMS",
                  "  Content    : DES-CBC (random IV, PKCS#7)",
                  "  Key exch.  : RSA-2048 OAEP / SHA-256",
                  "  Signatures : RSA-2048 PSS / SHA-256",
                  "  Transport  : DES-CBC + HMAC-SHA256 + seq. numbers",
                  "  Passwords  : PBKDF2-HMAC-SHA256 (server)"]
        self._set_text(self.keys_text, "\n".join(lines))

    def _tick(self) -> None:
        if not self.winfo_exists():
            return
        try:
            self.key_label.configure(
                text=f"🔑 RSA key v{self.core.key_version}  ·  next rotation in "
                     f"{fmt_duration(self.core.seconds_to_rotation())}")
        except Exception:
            pass
        self.after(1000, self._tick)

    # ------------------------------------------------------------- peers
    def refresh_peers(self) -> None:
        def done(peers):
            self.peers = {p["username"]: p for p in peers}
            sel = self.peer
            self.peer_tree.delete(*self.peer_tree.get_children())
            for p in peers:
                self.peer_tree.insert("", "end", iid=p["username"], text=p["username"],
                                      values=("● online" if p["online"] else "○ offline",
                                              p["unread"] or ""),
                                      tags=("online" if p["online"] else "offline",))
            if sel and sel in self.peers:
                self.peer_tree.selection_set(sel)
        self.ui.run(self.core.list_peers, done)

    def _set_unread(self, peer: str, delta: int) -> None:
        if self.peer_tree.exists(peer):
            vals = list(self.peer_tree.item(peer, "values"))
            n = (int(vals[1]) if vals[1] else 0) + delta
            vals[1] = n or ""
            self.peer_tree.item(peer, values=vals)

    def _on_peer_select(self, _event=None) -> None:
        sel = self.peer_tree.selection()
        if not sel or sel[0] == self.peer:
            return
        self.open_chat(sel[0])

    def open_chat(self, peer: str) -> None:
        self.peer = peer
        self.chat_title.configure(text=f"Secure chat with {peer}")
        self.chat_sub.configure(text="Loading and decrypting history…")
        self._set_text(self.chat, "")
        self.doc_tree.delete(*self.doc_tree.get_children())
        self.docs.clear()
        self.n_messages = self.n_verified = 0

        def done(hist):
            if self.peer != peer:
                return
            for m in hist["messages"]:
                self.add_chat(m)
            for d in hist["documents"]:
                self.add_document(d)
            self.update_summary()
            if peer in self.peers:
                self.peer_tree.set(peer, "unread", "")
            self._set_chat_enabled(True)
            self.update_keys_tab()
            self.msg_entry.focus_set()
        self.ui.run(lambda: self.core.history(peer), done)

    # ------------------------------------------------------------- actions
    def send_message(self) -> None:
        text = self.msg_var.get().strip()
        if not text or not self.peer:
            return
        self.msg_var.set("")
        peer = self.peer
        self.ui.run(lambda: self.core.send_message(peer, text),
                    lambda m: self.add_chat(m) if self.peer == peer else None)

    def add_document(self, d: Dict[str, Any]) -> None:
        self.docs[d["id"]] = d
        status = d.get("ui_status", "encrypted")
        tag = {"verified": "verified", "INVALID": "invalid"}.get(status, "")
        self.doc_tree.insert("", "end", iid=str(d["id"]), tags=(tag,),
                             values=(config.DOC_TYPE_LABEL.get(d["doc_type"], d["doc_type"]),
                                     "You" if d["sender"] == self.core.username else d["sender"],
                                     fmt_time(d["ts"]), status))
        self.update_summary()

    def upload(self) -> None:
        if not self.peer:
            return
        path = filedialog.askopenfilename(
            parent=self.app.root, title=f"Choose {config.DOC_TYPE_LABEL[self.core.doc_type]}",
            filetypes=[("Documents", "*.pdf *.docx *.doc *.txt *.odt"), ("All files", "*.*")])
        if not path:
            return
        data = Path(path).read_bytes()
        peer = self.peer
        self.add_system(f"Signing & encrypting {Path(path).name} ({fmt_bytes(len(data))})…")

        def done(meta):
            if self.peer == peer:
                self.add_document({**meta, "ui_status": "sent"})
                self.add_system(f"{config.DOC_TYPE_LABEL[meta['doc_type']]} sent to {peer} "
                                f"(stored DES-encrypted on the server, {fmt_bytes(meta['size'])})")
        self.ui.run(lambda: self.core.send_document(peer, Path(path).name, data), done)

    def download(self) -> None:
        sel = self.doc_tree.selection()
        if not sel:
            messagebox.showinfo("Documents", "Select a document first.", parent=self.app.root)
            return
        doc_id = int(sel[0])

        def done(res):
            ok = res["verified"]
            self.doc_tree.set(sel[0], "status", "verified" if ok else "INVALID")
            self.doc_tree.item(sel[0], tags=("verified" if ok else "invalid",))
            info = [f"Document #{res['id']}  {config.DOC_TYPE_LABEL.get(res['doc_type'])}",
                    f"File      : {res['filename']}",
                    f"From / To : {res['sender']} -> {res['receiver']}",
                    f"SHA-256   : {res.get('sha256') or '-'}",
                    f"Signature : {'VALID' if ok else 'INVALID'} - {res['status']}"]
            self._set_text(self.doc_info, "\n".join(info))
            if not ok:
                messagebox.showerror("Verification FAILED",
                                     f"The document was NOT accepted:\n\n{res['status']}",
                                     parent=self.app.root)
                return
            target = filedialog.asksaveasfilename(parent=self.app.root,
                                                  initialfile=res["filename"],
                                                  title="Save decrypted document")
            if target:
                Path(target).write_bytes(res["data"])
                self.add_system(f"Decrypted & verified '{res['filename']}' saved")
        self.ui.run(lambda: self.core.fetch_document(doc_id), done)

    def rotate(self) -> None:
        self.ui.run(lambda: self.core.rotate_keys("manual (user request)"),
                    lambda v: self.add_system(f"Your RSA keys were rotated to v{v}"))

    def logout(self) -> None:
        self.app.logout()

    # ------------------------------------------------------------- events
    def on_event(self, name: str, data: Dict[str, Any]) -> None:
        if name == "MESSAGE":
            peer = data["peer"]
            if peer == self.peer:
                self.add_chat(data["message"])
            else:
                self._set_unread(peer, 1)
        elif name == "DOCUMENT":
            d = data["document"]
            if d["sender"] == self.peer:
                self.add_document(d)
                self.add_system(f"{d['sender']} sent a "
                                f"{config.DOC_TYPE_LABEL.get(d['doc_type'])} - select it and "
                                f"click Download to verify")
            else:
                self._set_unread(d["sender"], 1)
        elif name == "PRESENCE":
            self.refresh_peers()
        elif name == "KEYS_ROTATED":
            if data["username"] == self.peer:
                self.add_system(f"{self.peer} rotated RSA keys (v{data['version']}); "
                                f"a new DES session key will be used")
            self.refresh_peers()
            self.after(500, self.update_keys_tab)
        elif name == "KEYS_ROTATED_SELF":
            self.update_keys_tab()
            if self.peer:
                self.add_system(f"Your RSA keys rotated to v{data['version']}")


# ==========================================================================
# Application
# ==========================================================================
class ClientApp:
    def __init__(self):
        enable_dpi_awareness()
        self.root = tk.Tk()
        self.root.title("STMA - Secure Summer Training Client")
        self.root.geometry("1280x760")
        self.root.minsize(1000, 600)
        apply_theme(self.root)
        self.ui = UiDispatcher(self.root)
        self.frame: Optional[ttk.Frame] = None
        self.core: Optional[ClientCore] = None
        self.security_buffer = []
        self.root.protocol("WM_DELETE_WINDOW", self.quit)
        self.show_login()

    def _swap(self, frame: ttk.Frame) -> None:
        if self.frame:
            self.frame.destroy()
        self.frame = frame
        frame.pack(fill="both", expand=True)

    def show_login(self) -> None:
        self.core = None
        self.root.title("STMA - Secure Summer Training Client")
        self._swap(LoginFrame(self))

    def show_main(self, core: ClientCore) -> None:
        self.core = core
        self.root.title(f"STMA - {core.username} ({ROLE_LABEL[core.role]})")
        self._swap(MainFrame(self, core))

    def on_security(self, text: str) -> None:
        self.security_buffer.append((time.time(), text))
        if isinstance(self.frame, MainFrame):
            self.frame.add_security(text)

    def on_event(self, name: str, data: Dict[str, Any]) -> None:
        if name in ("KICKED", "DISCONNECTED"):
            if self.core is None:
                return
            reason = data.get("reason", "")
            self.core = None
            messagebox.showwarning("Disconnected", f"Connection to the server ended.\n{reason}",
                                   parent=self.root)
            self.show_login()
            return
        if isinstance(self.frame, MainFrame):
            self.frame.on_event(name, data)

    def logout(self) -> None:
        core, self.core = self.core, None
        if core:
            self.ui.run(core.close)
        self.show_login()

    def quit(self) -> None:
        if self.core:
            try:
                self.core.close()
            except (RemoteError, OSError):
                pass
        self.root.destroy()

    def run(self) -> None:
        self.root.mainloop()


def main() -> None:
    ClientApp().run()


if __name__ == "__main__":
    main()

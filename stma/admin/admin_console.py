"""STMA Sysadmin console - monitors the STMA server.

The Sysadmin sees health, traffic, users, keys, the audit log and the
*encrypted* storage. No DES session key is ever stored on the server, so the
console can show only ciphertext - it cannot read chats or documents.
"""

from __future__ import annotations

import time
import tkinter as tk
from collections import deque
from tkinter import messagebox, ttk
from typing import Any, Dict, Optional

from ..client.connection import Connection, RemoteError
from ..client.ui_common import (ACCENT, BAD, MONO, MUTED, OK, PANEL, WARN, UiDispatcher,
                                apply_theme, enable_dpi_awareness, fmt_bytes, fmt_duration,
                                fmt_time, labeled_entry, load_settings, make_trust_callback,
                                save_settings)
from ..common import config

SECURITY_EVENTS = {"LOGIN_FAILED", "ACCOUNT_LOCKED", "LOGIN_BLOCKED", "PROTOCOL_VIOLATION",
                   "ACCESS_DENIED", "STORAGE_TAMPERED", "USER_KICKED", "LOGIN_THROTTLED"}
KEY_EVENTS = {"KEY_ROTATED", "SERVER_KEY_ROTATED", "FORCE_ROTATE", "SESSION_ESTABLISHED"}


def make_tree(parent, columns, height=12):
    frame = ttk.Frame(parent, style="Panel.TFrame")
    tree = ttk.Treeview(frame, columns=[c[0] for c in columns], show="headings", height=height)
    for cid, text, width in columns:
        tree.heading(cid, text=text)
        tree.column(cid, width=width, anchor="w")
    sb = ttk.Scrollbar(frame, command=tree.yview)
    tree.configure(yscrollcommand=sb.set)
    sb.pack(side="right", fill="y")
    tree.pack(fill="both", expand=True)
    return frame, tree


class LoginFrame(ttk.Frame):
    def __init__(self, app: "AdminApp"):
        super().__init__(app.root, padding=30)
        self.app = app
        s = load_settings("admin")
        self.host = tk.StringVar(value=s.get("host", "127.0.0.1"))
        self.port = tk.StringVar(value=str(s.get("port", config.SERVER_PORT)))
        self.username = tk.StringVar(value=s.get("username", "admin"))
        self.password = tk.StringVar()
        card = ttk.Frame(self, style="Panel.TFrame", padding=28)
        card.place(relx=0.5, rely=0.5, anchor="center")
        ttk.Label(card, text="STMA Sysadmin Console", style="Title.TLabel",
                  background=PANEL).grid(row=0, column=0, columnspan=2, pady=(0, 16))
        labeled_entry(card, "Server IP address", 1, self.host)
        labeled_entry(card, "Port", 2, self.port)
        labeled_entry(card, "Sysadmin user", 3, self.username)
        pwd = labeled_entry(card, "Password", 4, self.password, show="•")
        pwd.bind("<Return>", lambda e: self.login())
        pwd.focus_set()
        self.btn = ttk.Button(card, text="Connect", style="Accent.TButton", command=self.login)
        self.btn.grid(row=5, column=0, columnspan=2, sticky="ew", pady=(14, 0))

    def login(self) -> None:
        try:
            host, port = self.host.get().strip(), int(self.port.get())
        except ValueError:
            messagebox.showerror("Login failed", "Port must be a number.", parent=self.app.root)
            return
        self.btn.configure(state="disabled")
        user, pwd = self.username.get().strip(), self.password.get()

        def work():
            conn = Connection(host, port, config.data_root() / "admin_known_servers.json",
                              make_trust_callback(self.app.ui),
                              on_disconnect=lambda r: self.app.ui.call(self.app.disconnected, r))
            conn.connect()
            reply = conn.request("LOGIN", username=user, password=pwd, timeout=60)
            if reply["role"] != config.ROLE_SYSADMIN:
                conn.close()
                raise RemoteError("this account is not a Sysadmin")
            return conn

        def done(conn):
            save_settings("admin", {"host": host, "port": port, "username": user})
            self.app.show_dashboard(conn, user)

        def fail(exc):
            self.btn.configure(state="normal")
            messagebox.showerror("Login failed", str(exc), parent=self.app.root)
        self.app.ui.run(work, done, fail)


class Dashboard(ttk.Frame):
    def __init__(self, app: "AdminApp", conn: Connection, username: str):
        super().__init__(app.root)
        self.app, self.conn, self.ui, self.username = app, conn, app.ui, username
        self.last_log_id = 0
        self.cpu_hist: deque = deque(maxlen=90)
        self.mem_hist: deque = deque(maxlen=90)
        self._build()
        self.poll_stats()
        self.poll_logs()
        self.refresh_users()

    # ------------------------------------------------------------- layout
    def _build(self) -> None:
        header = ttk.Frame(self, style="Header.TFrame", padding=(14, 8))
        header.pack(fill="x")
        ttk.Label(header, text=f"STMA Sysadmin Console  ·  {self.username}@{self.conn.host}:"
                               f"{self.conn.port}", style="Header.TLabel",
                  font=("Segoe UI", 12, "bold")).pack(side="left")
        ttk.Button(header, text="Disconnect", command=self.app.logout).pack(side="right")
        self.status = ttk.Label(header, style="HeaderMuted.TLabel")
        self.status.pack(side="right", padx=12)

        nb = ttk.Notebook(self)
        nb.pack(fill="both", expand=True, padx=8, pady=8)
        self.nb = nb
        nb.add(self._overview_tab(nb), text="Overview")
        nb.add(self._connections_tab(nb), text="Connections")
        nb.add(self._users_tab(nb), text="Users")
        nb.add(self._keys_tab(nb), text="Keys")
        nb.add(self._storage_tab(nb), text="Encrypted storage")
        nb.add(self._log_tab(nb), text="Audit log")
        nb.bind("<<NotebookTabChanged>>", self._tab_changed)

    def _overview_tab(self, nb):
        tab = ttk.Frame(nb, style="Panel.TFrame", padding=12)
        grid = ttk.Frame(tab, style="Panel.TFrame")
        grid.pack(fill="x")
        self.cards: Dict[str, ttk.Label] = {}
        cards = [("uptime", "Uptime"), ("online", "Online clients"), ("cpu", "CPU (system)"),
                 ("mem", "RAM (system)"), ("proc", "Server process"),
                 ("messages_relayed", "Messages relayed"), ("documents_stored", "Documents stored"),
                 ("sessions_established", "DES sessions"), ("logins", "Logins OK / failed"),
                 ("key_rotations", "RSA key rotations"), ("security_violations", "Security alerts"),
                 ("traffic", "Traffic in / out")]
        for i, (key, name) in enumerate(cards):
            card = ttk.Frame(grid, style="Card.TFrame", padding=10)
            card.grid(row=i // 4, column=i % 4, sticky="nsew", padx=5, pady=5)
            ttk.Label(card, text=name, style="CardName.TLabel").pack(anchor="w")
            lbl = ttk.Label(card, text="-", style="CardValue.TLabel")
            lbl.pack(anchor="w")
            self.cards[key] = lbl
        for c in range(4):
            grid.columnconfigure(c, weight=1)
        ttk.Label(tab, text="CPU (blue) and RAM (orange) usage of the server computer - last 3 min",
                  style="Panel.TLabel", foreground=MUTED).pack(anchor="w", pady=(12, 2))
        self.chart = tk.Canvas(tab, height=170, bg="#fbfcfe", highlightthickness=1,
                               highlightbackground="#d7dde8")
        self.chart.pack(fill="x")
        self.server_info = ttk.Label(tab, style="Panel.TLabel", font=MONO, justify="left")
        self.server_info.pack(anchor="w", pady=(12, 0))
        return tab

    def _connections_tab(self, nb):
        tab = ttk.Frame(nb, style="Panel.TFrame", padding=12)
        frame, self.conn_tree = make_tree(tab, [("user", "User", 140), ("role", "Role", 100),
                                                ("ip", "IP address", 140),
                                                ("since", "Connected since", 170),
                                                ("in", "Bytes in", 100), ("out", "Bytes out", 100)])
        frame.pack(fill="both", expand=True)
        return tab

    def _users_tab(self, nb):
        tab = ttk.Frame(nb, style="Panel.TFrame", padding=12)
        bar = ttk.Frame(tab, style="Panel.TFrame")
        bar.pack(fill="x", pady=(0, 8))
        for text, cmd in (("Refresh", self.refresh_users), ("Approve account", self.approve),
                          ("Lock account", lambda: self.lock(True)),
                          ("Unlock account", lambda: self.lock(False)), ("Disconnect user", self.kick),
                          ("Force RSA key rotation", self.force_rotate)):
            ttk.Button(bar, text=text, command=cmd).pack(side="left", padx=(0, 6))
        frame, self.user_tree = make_tree(tab, [
            ("user", "User", 130), ("role", "Role", 90), ("online", "Online", 70),
            ("approved", "Approved", 90), ("locked", "Locked", 70),
            ("failed", "Failed logins", 100),
            ("kv", "RSA key ver.", 100), ("age", "Key age", 90),
            ("created", "Registered", 160), ("last", "Last login", 160)])
        self.user_tree.tag_configure("locked", foreground=BAD)
        self.user_tree.tag_configure("online", foreground=OK)
        self.user_tree.tag_configure("pending", foreground=WARN)
        frame.pack(fill="both", expand=True)
        return tab

    def _keys_tab(self, nb):
        tab = ttk.Frame(nb, style="Panel.TFrame", padding=12)
        bar = ttk.Frame(tab, style="Panel.TFrame")
        bar.pack(fill="x", pady=(0, 8))
        ttk.Button(bar, text="Refresh", command=self.refresh_keys).pack(side="left")
        ttk.Button(bar, text="Rotate SERVER RSA key now",
                   command=self.rotate_server_key).pack(side="left", padx=6)
        ttk.Label(tab, text="Server transport keys (each new key is signed by the previous one)",
                  style="Panel.TLabel", font=("Segoe UI", 10, "bold")).pack(anchor="w")
        f1, self.server_key_tree = make_tree(tab, [("v", "Version", 80),
                                                   ("fp", "Fingerprint (SHA-256)", 420),
                                                   ("created", "Created", 170),
                                                   ("chain", "Rotation chain", 160)], height=4)
        f1.pack(fill="x", pady=(2, 10))
        ttk.Label(tab, text="Client public keys (private keys exist only on client computers)",
                  style="Panel.TLabel", font=("Segoe UI", 10, "bold")).pack(anchor="w")
        f2, self.key_tree = make_tree(tab, [("user", "User", 110), ("role", "Role", 80),
                                            ("v", "Ver.", 50), ("enc", "Encryption key fp", 300),
                                            ("sig", "Signing key fp", 300),
                                            ("created", "Created", 150),
                                            ("expired", "Expired", 150), ("status", "Status", 70)])
        self.key_tree.tag_configure("active", foreground=OK)
        self.key_tree.tag_configure("expired", foreground=MUTED)
        f2.pack(fill="both", expand=True, pady=(2, 0))
        return tab

    def _storage_tab(self, nb):
        tab = ttk.Frame(nb, style="Panel.TFrame", padding=12)
        bar = ttk.Frame(tab, style="Panel.TFrame")
        bar.pack(fill="x", pady=(0, 6))
        ttk.Button(bar, text="Refresh", command=self.refresh_storage).pack(side="left")
        ttk.Label(bar, text="  The server holds only DES ciphertext. Session keys are RSA-wrapped "
                            "for the clients - the Sysadmin cannot decrypt anything.",
                  style="Panel.TLabel", foreground=WARN).pack(side="left")
        ttk.Label(tab, text="Stored documents", style="Panel.TLabel",
                  font=("Segoe UI", 10, "bold")).pack(anchor="w")
        f1, self.doc_tree = make_tree(tab, [
            ("id", "ID", 40), ("from", "From", 90), ("to", "To", 90), ("type", "Type", 165),
            ("size", "Ciphertext", 80), ("time", "Uploaded", 150),
            ("hash", "Ciphertext SHA-256", 150), ("ct", "Ciphertext (first bytes, hex)", 380)],
            height=8)
        f1.pack(fill="both", expand=True, pady=(2, 10))
        ttk.Label(tab, text="Stored chat messages", style="Panel.TLabel",
                  font=("Segoe UI", 10, "bold")).pack(anchor="w")
        f2, self.msg_tree = make_tree(tab, [
            ("id", "ID", 40), ("from", "From", 90), ("to", "To", 90), ("size", "Ciphertext", 80),
            ("time", "Time", 150), ("delivered", "Delivered", 80),
            ("ct", "Ciphertext (first bytes, hex)", 520)], height=8)
        f2.pack(fill="both", expand=True, pady=(2, 0))
        return tab

    def _log_tab(self, nb):
        tab = ttk.Frame(nb, style="Panel.TFrame", padding=12)
        bar = ttk.Frame(tab, style="Panel.TFrame")
        bar.pack(fill="x", pady=(0, 6))
        ttk.Button(bar, text="Verify log integrity (hash chain)",
                   command=self.verify_log).pack(side="left")
        self.log_result = ttk.Label(bar, text="", style="Panel.TLabel")
        self.log_result.pack(side="left", padx=10)
        frame, self.log_tree = make_tree(tab, [("id", "#", 50), ("time", "Time", 150),
                                               ("event", "Event", 170), ("user", "User", 110),
                                               ("ip", "IP", 120), ("details", "Details", 560)],
                                         height=20)
        self.log_tree.tag_configure("security", foreground=BAD)
        self.log_tree.tag_configure("key", foreground=ACCENT)
        frame.pack(fill="both", expand=True)
        return tab

    # ------------------------------------------------------------- polling
    def _req(self, rtype: str, on_done, **fields) -> None:
        if not self.conn.connected:
            return
        self.ui.run(lambda: self.conn.request(rtype, **fields), on_done,
                    lambda exc: self.status.configure(text=f"⚠ {exc}"))

    def poll_stats(self) -> None:
        if not self.winfo_exists():
            return
        self._req("ADMIN_STATS", self._show_stats)
        self.after(2000, self.poll_stats)

    def poll_logs(self) -> None:
        if not self.winfo_exists():
            return
        self._req("ADMIN_LOGS", self._show_logs, since_id=self.last_log_id)
        self.after(2000, self.poll_logs)

    def _tab_changed(self, _e=None) -> None:
        name = self.nb.tab(self.nb.select(), "text")
        {"Users": self.refresh_users, "Keys": self.refresh_keys,
         "Encrypted storage": self.refresh_storage}.get(name, lambda: None)()

    def _show_stats(self, r: Dict[str, Any]) -> None:
        if not self.winfo_exists():
            return
        s, db, sk = r["stats"], r["db"], r["server_key"]
        clients = [o for o in r["online"] if o["role"] != config.ROLE_SYSADMIN]
        c = self.cards
        c["uptime"].configure(text=fmt_duration(s["uptime"]))
        c["online"].configure(text=str(len(clients)))
        c["cpu"].configure(text=f"{s['cpu_system']:.0f} %" if s["cpu_system"] is not None else "-")
        c["mem"].configure(text=f"{s['mem_system']:.0f} %" if s["mem_system"] is not None else "-")
        c["proc"].configure(text=f"{s['mem_process_mb']:.0f} MB · {s['threads']} thr"
                            if s["mem_process_mb"] else f"{s['threads']} threads")
        c["messages_relayed"].configure(text=f"{s['messages_relayed']}  (db {db['messages']})")
        c["documents_stored"].configure(text=f"{s['documents_stored']}  (db {db['documents']})")
        c["sessions_established"].configure(text=f"{s['sessions_established']}  "
                                                 f"(db {db['chat_sessions']})")
        c["logins"].configure(text=f"{s['logins_ok']} / {s['logins_failed']}")
        c["key_rotations"].configure(text=str(s["key_rotations"]))
        c["security_violations"].configure(text=str(s["security_violations"]),
                                           foreground=BAD if s["security_violations"] else ACCENT)
        live_in = sum(o["bytes_in"] for o in r["online"])
        live_out = sum(o["bytes_out"] for o in r["online"])
        c["traffic"].configure(text=f"{fmt_bytes(s['bytes_in'] + live_in)} / "
                                    f"{fmt_bytes(s['bytes_out'] + live_out)}")
        cfg = r["config"]
        self.server_info.configure(text=(
            f"Server RSA key  v{sk['version']}  fp {sk['fingerprint']}\n"
            f"                created {fmt_time(sk['created_at'])}, rotates every "
            f"{sk['rotation_interval']} s\n"
            f"Client RSA keys rotate every {cfg['client_rotation_interval']} s "
            f"(forced after {cfg['max_key_age']} s)\n"
            f"Database: {db['users']} users, {db['public_keys']} public keys, "
            f"{db['audit_log']} audit entries"))
        self.status.configure(text=f"● connected · updated {fmt_time(time.time(), False)}")
        if s["cpu_system"] is not None:
            self.cpu_hist.append(s["cpu_system"])
            self.mem_hist.append(s["mem_system"])
            self._draw_chart()
        # connections tab
        self.conn_tree.delete(*self.conn_tree.get_children())
        for o in r["online"]:
            self.conn_tree.insert("", "end", values=(o["username"], o["role"], o["ip"],
                                                     fmt_time(o["connected_at"]),
                                                     fmt_bytes(o["bytes_in"]),
                                                     fmt_bytes(o["bytes_out"])))

    def _draw_chart(self) -> None:
        cv = self.chart
        cv.delete("all")
        w, h = max(cv.winfo_width(), 200), int(cv["height"])
        for pct in (25, 50, 75):
            y = h - pct / 100 * (h - 10) - 5
            cv.create_line(0, y, w, y, fill="#e5e9f0")
            cv.create_text(4, y - 7, text=f"{pct}%", anchor="w", fill=MUTED, font=("Segoe UI", 7))
        for hist, color in ((self.cpu_hist, ACCENT), (self.mem_hist, "#e07b00")):
            if len(hist) < 2:
                continue
            step = w / (hist.maxlen - 1)
            pts = []
            for i, v in enumerate(hist):
                pts += [i * step, h - v / 100 * (h - 10) - 5]
            cv.create_line(*pts, fill=color, width=2, smooth=True)

    def _show_logs(self, r: Dict[str, Any]) -> None:
        if not self.winfo_exists():
            return
        for e in r["entries"]:
            tag = "security" if e["event"] in SECURITY_EVENTS else \
                "key" if e["event"] in KEY_EVENTS else ""
            self.log_tree.insert("", "end", values=(e["id"], fmt_time(e["ts"]), e["event"],
                                                    e["username"] or "", e["ip"] or "",
                                                    e["details"] or ""), tags=(tag,))
            self.last_log_id = max(self.last_log_id, e["id"])
        if r["entries"]:
            self.log_tree.yview_moveto(1.0)

    # ------------------------------------------------------------- tabs
    def refresh_users(self) -> None:
        def done(r):
            self.user_tree.delete(*self.user_tree.get_children())
            for u in r["users"]:
                tag = "locked" if u["locked"] else "pending" if not u["approved"] \
                    else "online" if u["online"] else ""
                self.user_tree.insert("", "end", iid=u["username"], tags=(tag,), values=(
                    u["username"], u["role"], "yes" if u["online"] else "no",
                    "yes" if u["approved"] else "PENDING",
                    "LOCKED" if u["locked"] else "temporary" if u["blocked"] else "no",
                    u["failed_attempts"],
                    f"v{u['key_version']}" if u["key_version"] else "-",
                    fmt_duration(u["key_age"]), fmt_time(u["created_at"]),
                    fmt_time(u["last_login"])))
        self._req("ADMIN_USERS", done)

    def refresh_keys(self) -> None:
        def done(r):
            self.server_key_tree.delete(*self.server_key_tree.get_children())
            for k in reversed(r["server_keys"]):
                self.server_key_tree.insert("", "end", values=(
                    f"v{k['version']}", k["fingerprint"], fmt_time(k["created_at"]),
                    "signed by v%d ✔" % (k["version"] - 1) if k["signed_by_previous"]
                    else "root (v1)"))
            self.key_tree.delete(*self.key_tree.get_children())
            for k in r["user_keys"]:
                self.key_tree.insert("", "end", tags=(k["status"],), values=(
                    k["username"], k["role"], f"v{k['version']}", k["enc_fp"], k["sig_fp"],
                    fmt_time(k["created_at"]), fmt_time(k["expires_at"]), k["status"]))
        self._req("ADMIN_KEYS", done)

    def refresh_storage(self) -> None:
        def done(r):
            self.doc_tree.delete(*self.doc_tree.get_children())
            for d in r["documents"]:
                self.doc_tree.insert("", "end", values=(
                    d["id"], d["sender"], d["receiver"],
                    config.DOC_TYPE_LABEL.get(d["doc_type"], d["doc_type"]), fmt_bytes(d["size"]),
                    fmt_time(d["ts"]), d["ct_sha256"][:16] + "…", d["ct_preview"]))
            self.msg_tree.delete(*self.msg_tree.get_children())
            for m in r["messages"]:
                self.msg_tree.insert("", "end", values=(
                    m["id"], m["sender"], m["receiver"], fmt_bytes(m["ct_bytes"]),
                    fmt_time(m["ts"]), "yes" if m["delivered"] else "no", m["ct_preview"]))
        self._req("ADMIN_STORAGE", done)

    # ------------------------------------------------------------- actions
    def _selected_user(self) -> Optional[str]:
        sel = self.user_tree.selection()
        if not sel:
            messagebox.showinfo("Users", "Select a user first.", parent=self.app.root)
            return None
        return sel[0]

    def _action(self, rtype: str, ok_text: str, **fields) -> None:
        self.ui.run(lambda: self.conn.request(rtype, **fields),
                    lambda r: (messagebox.showinfo("STMA", ok_text, parent=self.app.root),
                               self.refresh_users()),
                    lambda exc: messagebox.showerror("STMA", str(exc), parent=self.app.root))

    def lock(self, locked: bool) -> None:
        user = self._selected_user()
        if user:
            self._action("ADMIN_LOCK", f"{user} {'locked' if locked else 'unlocked'}.",
                         username=user, locked=locked)

    def approve(self) -> None:
        user = self._selected_user()
        if user:
            self._action("ADMIN_APPROVE", f"{user} approved.", username=user)

    def kick(self) -> None:
        user = self._selected_user()
        if user:
            self._action("ADMIN_KICK", f"{user} disconnected.", username=user)

    def force_rotate(self) -> None:
        user = self._selected_user()
        if user:
            self._action("ADMIN_FORCE_ROTATE", f"{user} was told to rotate its RSA keys.",
                         username=user)

    def rotate_server_key(self) -> None:
        if messagebox.askyesno("Rotate server key", "Generate a new server RSA key now?\n"
                               "Existing connections stay open; new connections use the new "
                               "key (signed by the old one).", parent=self.app.root):
            self.ui.run(lambda: self.conn.request("ADMIN_ROTATE_SERVER_KEY", timeout=60),
                        lambda r: (self.refresh_keys(), messagebox.showinfo(
                            "STMA", f"Server key rotated to v{r['version']}",
                            parent=self.app.root)))

    def verify_log(self) -> None:
        def done(r):
            if r["intact"]:
                self.log_result.configure(text=f"✔ hash chain intact ({r['checked']} entries)",
                                          foreground=OK)
            else:
                self.log_result.configure(text=f"✖ LOG TAMPERED at entry #{r['broken_at']}",
                                          foreground=BAD)
        self._req("ADMIN_VERIFY_LOG", done)


class AdminApp:
    def __init__(self):
        enable_dpi_awareness()
        self.root = tk.Tk()
        self.root.title("STMA Sysadmin Console")
        self.root.geometry("1300x780")
        apply_theme(self.root)
        self.ui = UiDispatcher(self.root)
        self.frame = None
        self.conn: Optional[Connection] = None
        self.root.protocol("WM_DELETE_WINDOW", self.quit)
        self.show_login()

    def _swap(self, frame) -> None:
        if self.frame:
            self.frame.destroy()
        self.frame = frame
        frame.pack(fill="both", expand=True)

    def show_login(self) -> None:
        self._swap(LoginFrame(self))

    def show_dashboard(self, conn: Connection, username: str) -> None:
        self.conn = conn
        self._swap(Dashboard(self, conn, username))

    def disconnected(self, reason: str) -> None:
        if self.conn is None:
            return
        self.conn = None
        messagebox.showwarning("Disconnected", f"Connection to the server ended.\n{reason}",
                               parent=self.root)
        self.show_login()

    def logout(self) -> None:
        conn, self.conn = self.conn, None
        if conn:
            conn.close()
        self.show_login()

    def quit(self) -> None:
        if self.conn:
            self.conn.close()
        self.root.destroy()

    def run(self) -> None:
        self.root.mainloop()


def main() -> None:
    AdminApp().run()


if __name__ == "__main__":
    main()

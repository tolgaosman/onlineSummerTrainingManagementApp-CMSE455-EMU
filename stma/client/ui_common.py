"""Shared Tkinter helpers for the client GUI and the Sysadmin console."""

from __future__ import annotations

import json
import queue
import threading
import time
import tkinter as tk
from tkinter import messagebox, ttk
from typing import Any, Callable, Optional

from ..common import config

# ---------------------------------------------------------------- palette
BG = "#f4f6fa"
PANEL = "#ffffff"
ACCENT = "#1f4e8c"          # EMU-like navy
ACCENT_LIGHT = "#e3ecf8"
TEXT = "#1d2433"
MUTED = "#6b7280"
OK = "#1a7f37"
BAD = "#c62828"
WARN = "#b26a00"
MONO = ("Consolas", 9)
FONT = ("Segoe UI", 10)
FONT_BOLD = ("Segoe UI", 10, "bold")
FONT_TITLE = ("Segoe UI", 14, "bold")


def enable_dpi_awareness() -> None:
    """Sharp rendering on high-DPI Windows displays (call before tk.Tk())."""
    try:
        import ctypes
        ctypes.windll.shcore.SetProcessDpiAwareness(1)
    except (AttributeError, OSError, ImportError):
        pass


def apply_theme(root: tk.Tk) -> ttk.Style:
    root.configure(bg=BG)
    style = ttk.Style(root)
    style.theme_use("clam")
    style.configure(".", font=FONT, background=BG, foreground=TEXT)
    style.configure("TFrame", background=BG)
    style.configure("Panel.TFrame", background=PANEL)
    style.configure("TLabel", background=BG)
    style.configure("Panel.TLabel", background=PANEL)
    style.configure("Muted.TLabel", foreground=MUTED)
    style.configure("Title.TLabel", font=FONT_TITLE, foreground=ACCENT)
    style.configure("Header.TFrame", background=ACCENT)
    style.configure("Header.TLabel", background=ACCENT, foreground="white", font=FONT_BOLD)
    style.configure("HeaderMuted.TLabel", background=ACCENT, foreground="#c9d6ea")
    style.configure("TButton", padding=(10, 5))
    style.configure("Accent.TButton", background=ACCENT, foreground="white")
    style.map("Accent.TButton", background=[("active", "#2b63ad"), ("disabled", "#9aa9bf")])
    style.configure("Treeview", rowheight=24, fieldbackground=PANEL, background=PANEL)
    style.configure("Treeview.Heading", font=FONT_BOLD, background=ACCENT_LIGHT)
    style.configure("TNotebook.Tab", padding=(12, 5))
    style.configure("Card.TFrame", background=PANEL, relief="solid", borderwidth=1)
    style.configure("CardValue.TLabel", background=PANEL, font=("Segoe UI", 16, "bold"),
                    foreground=ACCENT)
    style.configure("CardName.TLabel", background=PANEL, foreground=MUTED)
    return style


# ---------------------------------------------------------------- formats
def fmt_time(ts: Optional[float], with_date: bool = True) -> str:
    if not ts:
        return "-"
    return time.strftime("%Y-%m-%d %H:%M:%S" if with_date else "%H:%M:%S", time.localtime(ts))


def fmt_bytes(n: Optional[float]) -> str:
    if n is None:
        return "-"
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024:
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024
    return f"{n:.1f} TB"


def fmt_duration(seconds: Optional[float]) -> str:
    if seconds is None:
        return "-"
    seconds = int(seconds)
    h, rem = divmod(seconds, 3600)
    m, s = divmod(rem, 60)
    return f"{h}:{m:02d}:{s:02d}" if h else f"{m:02d}:{s:02d}"


# ------------------------------------------------------ background runner
class UiDispatcher:
    """Runs blocking work in threads and delivers results on the Tk thread."""

    def __init__(self, root: tk.Tk):
        self.root = root
        self.q: "queue.Queue" = queue.Queue()
        self._poll()

    def _poll(self) -> None:
        try:
            while True:
                fn, args = self.q.get_nowait()
                try:
                    fn(*args)
                except Exception as exc:                           # pragma: no cover
                    print("UI callback error:", exc)
        except queue.Empty:
            pass
        self.root.after(60, self._poll)

    def call(self, fn: Callable, *args) -> None:
        """Thread-safe: schedule fn(*args) on the Tk main thread."""
        self.q.put((fn, args))

    def run(self, work: Callable[[], Any], on_done: Callable[[Any], None] = lambda r: None,
            on_error: Optional[Callable[[Exception], None]] = None) -> None:
        def target():
            try:
                result = work()
            except Exception as exc:
                self.call(on_error or self._default_error, exc)
            else:
                self.call(on_done, result)
        threading.Thread(target=target, daemon=True).start()

    def ask_sync(self, fn: Callable[[], Any]) -> Any:
        """From a worker thread: run fn on the Tk thread and wait for its result."""
        done = threading.Event()
        box = {}

        def wrapper():
            box["r"] = fn()
            done.set()
        self.call(wrapper)
        done.wait()
        return box.get("r")

    def _default_error(self, exc: Exception) -> None:
        messagebox.showerror("STMA", str(exc), parent=self.root)


def make_trust_callback(ui: UiDispatcher):
    def trust(host_port: str, fp: str, first_time: bool) -> bool:
        if first_time:
            text = (f"First connection to server {host_port}.\n\n"
                    f"Server RSA key fingerprint:\n{fp}\n\n"
                    "Compare it with the fingerprint printed on the server console.\n"
                    "Trust this server?")
            return ui.ask_sync(lambda: messagebox.askyesno("Verify server identity", text,
                                                           parent=ui.root))
        text = (f"WARNING: the RSA key of {host_port} CHANGED and the new key is NOT signed by "
                f"the key you trusted before.\n\nNew fingerprint:\n{fp}\n\nThis may be a "
                "man-in-the-middle attack. Trust the new key anyway?")
        return ui.ask_sync(lambda: messagebox.askyesno("SECURITY WARNING", text, icon="warning",
                                                       parent=ui.root))
    return trust


# ------------------------------------------------------ remembered settings
def load_settings(name: str) -> dict:
    path = config.data_root() / f"{name}_settings.json"
    if path.exists():
        try:
            return json.loads(path.read_text("utf-8"))
        except (OSError, ValueError):
            pass
    return {}


def save_settings(name: str, data: dict) -> None:
    (config.data_root() / f"{name}_settings.json").write_text(json.dumps(data, indent=2), "utf-8")


def labeled_entry(parent, label: str, row: int, var: tk.StringVar, show: str = "",
                  width: int = 28) -> ttk.Entry:
    ttk.Label(parent, text=label, style="Panel.TLabel").grid(row=row, column=0, sticky="w",
                                                             pady=4, padx=(0, 10))
    entry = ttk.Entry(parent, textvariable=var, show=show, width=width)
    entry.grid(row=row, column=1, sticky="ew", pady=4)
    return entry

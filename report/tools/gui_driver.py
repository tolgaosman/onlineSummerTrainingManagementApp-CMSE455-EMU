"""Drives the real STMA GUIs automatically and captures screenshots for the report.

usage:
  python report/tools/gui_driver.py client   <username> <password> <peer> <out_prefix>
  python report/tools/gui_driver.py security <evaluator> <password> <student> <out_prefix>
  python report/tools/gui_driver.py admin    <username> <password> -      <out_prefix>

"security" and "admin" attack the demo server on purpose (wrong passwords, edited
stored files and audit rows), so they only run against STMA_DATA_DIR demo data.
"""

import ctypes
import ctypes.wintypes
import os
import sqlite3
import sys
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

try:
    ctypes.windll.shcore.SetProcessDpiAwareness(1)
except Exception:
    pass

from PIL import ImageGrab  # noqa: E402

# small windows keep the text readable once the picture is printed on a page
CLIENT_SIZE = (1160, 700)
ADMIN_SIZE = (1280, 720)


def demo_server_dir() -> Path:
    path = Path(os.environ.get("STMA_DATA_DIR", ""))
    if path.name != "demo_data":
        raise SystemExit("refusing to run: STMA_DATA_DIR is not the report's demo_data folder")
    return path / "server"


def capture(root):
    x, y = root.winfo_rootx(), root.winfo_rooty()
    w, h = root.winfo_width(), root.winfo_height()
    return (x, y, x + w, y + h)


def grab(root, path, size):
    from PIL import ImageStat
    for _attempt in range(5):
        front(root, size)
        root.update()
        time.sleep(0.4)
        root.update()
        img = ImageGrab.grab(bbox=capture(root), all_screens=True)
        if ImageStat.Stat(img.convert("L")).mean[0] > 40:     # not a black/failed capture
            break
        pump(root, 1.0)
    img.save(path)
    print("saved", path)


def with_dialog(root, title, path, action):
    """Run `action`, which ends in a message box called `title`; photograph the
    window together with that box, then close the box."""
    user32 = ctypes.windll.user32
    bbox = capture(root)
    done = threading.Event()

    def watch():
        end = time.time() + 40
        while time.time() < end:
            hwnd = user32.FindWindowW(None, title)
            if hwnd and user32.IsWindowVisible(hwnd):
                time.sleep(0.5)
                # centre the box over the window so the picture shows it completely
                r = ctypes.wintypes.RECT()
                user32.GetWindowRect(hwnd, ctypes.byref(r))
                x = (bbox[0] + bbox[2] - (r.right - r.left)) // 2 + 60
                y = (bbox[1] + bbox[3] - (r.bottom - r.top)) // 2 + 40
                user32.SetWindowPos(hwnd, 0, x, y, 0, 0, 0x0001 | 0x0004)   # keep size, order
                time.sleep(0.7)
                ImageGrab.grab(bbox=bbox, all_screens=True).save(path)
                print("saved", path)
                done.set()
                user32.PostMessageW(hwnd, 0x0010, 0, 0)          # WM_CLOSE
                return
            time.sleep(0.2)

    threading.Thread(target=watch, daemon=True).start()
    action()
    wait_for(root, done.is_set, 45)
    pump(root, 0.8)


def pump(root, seconds):
    end = time.time() + seconds
    while time.time() < end:
        root.update()
        time.sleep(0.03)


def wait_for(root, cond, timeout=30):
    end = time.time() + timeout
    while time.time() < end:
        root.update()
        if cond():
            return True
        time.sleep(0.05)
    raise SystemExit("timeout waiting for GUI state")


def front(root, size):
    root.state("normal")
    root.geometry(f"{size[0]}x{size[1]}+20+20")
    root.lift()
    root.attributes("-topmost", True)
    root.focus_force()
    root.update()


def login_client(user, pwd, peer):
    from stma.client import gui
    app = gui.ClientApp()
    front(app.root, CLIENT_SIZE)
    lf = app.frame
    lf.username.set(user)
    lf.password.set(pwd)
    return gui, app, lf


def open_chat(gui, app, peer):
    wait_for(app.root, lambda: isinstance(app.frame, gui.MainFrame))
    mf = app.frame
    pump(app.root, 1.5)
    mf.peer_tree.selection_set(peer)
    wait_for(app.root, lambda: mf.chat_sub.cget("text").startswith("🔒"))
    pump(app.root, 1)
    return mf


def run_client(user, pwd, peer, out):
    gui, app, lf = login_client(user, pwd, peer)
    grab(app.root, f"{out}_login.png", CLIENT_SIZE)
    lf.login()
    mf = open_chat(gui, app, peer)
    grab(app.root, f"{out}_chat.png", CLIENT_SIZE)
    # press the real Download button; the "save as" dialog is answered with Cancel
    gui.filedialog.asksaveasfilename = lambda **kwargs: ""
    received = [d for d in mf.docs.values() if d["sender"] == peer]
    if received:
        did = str(received[0]["id"])
        mf.doc_tree.selection_set(did)
        mf.download()
        wait_for(app.root, lambda: mf.doc_tree.set(did, "status") == "verified")
        pump(app.root, 0.8)
        grab(app.root, f"{out}_document.png", CLIENT_SIZE)
    nb = mf.sec_text.master.master
    nb.select(1)
    pump(app.root, 0.6)
    grab(app.root, f"{out}_securitylog.png", CLIENT_SIZE)
    mf.core.rotate_keys("demonstration")
    pump(app.root, 2)
    nb.select(2)
    pump(app.root, 0.6)
    grab(app.root, f"{out}_keys.png", CLIENT_SIZE)
    app.quit()


def run_security(evaluator, pwd, student, out):
    from stma.client.connection import Connection, RemoteError
    server_dir = demo_server_dir()
    gui, app, lf = login_client("", "", None)
    pump(app.root, 0.5)

    # 1. a stranger registers as an Evaluator ...
    lf.register()
    pump(app.root, 0.5)
    dialog = [w for w in app.root.winfo_children() if isinstance(w, gui.RegisterDialog)][0]
    dialog.geometry(f"+{app.root.winfo_rootx() + 40}+{app.root.winfo_rooty() + 120}")
    dialog.username.set("newprof")
    dialog.pwd1.set("NewProfPass1")
    dialog.pwd2.set("NewProfPass1")
    dialog.role.set("evaluator")
    pump(app.root, 0.5)
    with_dialog(app.root, "Register", f"{out}_register_pending.png", dialog.submit)
    # 2. ... and cannot log in before the Sysadmin approves
    lf.password.set("NewProfPass1")
    with_dialog(app.root, "Login failed", f"{out}_login_pending.png", lf.login)

    # 3. password guessing against another account, then even the right password is refused
    conn = Connection("127.0.0.1", int(os.environ["STMA_PORT"]),
                      server_dir.parent / "attacker_known.json")
    conn.connect()
    for n in range(5):
        try:
            conn.request("LOGIN", username="drlee", password=f"guess-number-{n}")
        except RemoteError:
            pass
    conn.close()
    lf.username.set("drlee")
    lf.password.set("EvaluatorPass2")
    with_dialog(app.root, "Login failed", f"{out}_login_blocked.png", lf.login)

    # 4. somebody with access to the server changes a stored document
    db = sqlite3.connect(server_dir / "stma.db")
    doc_id, name = db.execute("SELECT id, storage_path FROM documents WHERE "
                              "doc_type='training_report' ORDER BY id LIMIT 1").fetchone()
    db.close()
    stored = server_dir / "storage" / name
    original = stored.read_bytes()
    damaged = bytearray(original)
    damaged[100] ^= 0xFF
    stored.write_bytes(bytes(damaged))
    try:
        lf.username.set(evaluator)
        lf.password.set(pwd)
        lf.login()
        mf = open_chat(gui, app, student)
        mf.doc_tree.selection_set(str(doc_id))
        with_dialog(app.root, "STMA", f"{out}_tampered_document.png", mf.download)
    finally:
        stored.write_bytes(original)
    app.quit()


def run_admin(user, pwd, out):
    from stma.admin import admin_console as ac
    server_dir = demo_server_dir()
    app = ac.AdminApp()
    front(app.root, ADMIN_SIZE)
    lf = app.frame
    lf.username.set(user)
    lf.password.set(pwd)
    grab(app.root, f"{out}_login.png", ADMIN_SIZE)
    lf.login()
    wait_for(app.root, lambda: isinstance(app.frame, ac.Dashboard))
    dash = app.frame
    dash.conn.request("ADMIN_ROTATE_SERVER_KEY", timeout=60)   # so the key chain has v1 -> v2
    pump(app.root, 9)
    for idx, name in enumerate(["overview", "connections", "users", "keys", "storage", "audit"]):
        dash.nb.select(idx)
        pump(app.root, 2.2)
        if name == "audit":
            dash.verify_log()
            pump(app.root, 1.5)
        grab(app.root, f"{out}_{name}.png", ADMIN_SIZE)

    dash.nb.select(2)
    pump(app.root, 2)
    dash.user_tree.selection_set("newprof")
    with_dialog(app.root, "STMA", f"{out}_approve.png", dash.approve)

    # somebody edits the audit log directly in the database
    db = sqlite3.connect(server_dir / "stma.db")
    db.execute("UPDATE audit_log SET details='nothing happened' WHERE id = (SELECT id FROM "
               "audit_log WHERE event='LOGIN_FAILED' ORDER BY id LIMIT 1)")
    db.commit()
    db.close()
    dash.nb.select(5)
    pump(app.root, 1)
    dash.verify_log()
    wait_for(app.root, lambda: "TAMPERED" in dash.log_result.cget("text"))
    pump(app.root, 0.8)
    grab(app.root, f"{out}_audit_tampered.png", ADMIN_SIZE)
    app.quit()


if __name__ == "__main__":
    mode, user, pwd, peer, out = sys.argv[1:6]
    if mode == "client":
        run_client(user, pwd, peer, out)
    elif mode == "security":
        run_security(user, pwd, peer, out)
    else:
        run_admin(user, pwd, out)

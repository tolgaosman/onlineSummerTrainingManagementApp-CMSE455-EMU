"""Drives the real STMA GUIs automatically and captures screenshots for the report.

usage:
  python report/tools/gui_driver.py client <username> <password> <peer> <out_prefix>
  python report/tools/gui_driver.py admin  <username> <password> -      <out_prefix>
"""

import ctypes
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

try:
    ctypes.windll.shcore.SetProcessDpiAwareness(1)
except Exception:
    pass

from PIL import ImageGrab  # noqa: E402


def grab(root, path):
    from PIL import ImageStat
    for _attempt in range(5):
        front(root)
        root.update()
        time.sleep(0.4)
        root.update()
        x, y = root.winfo_rootx(), root.winfo_rooty()
        w, h = root.winfo_width(), root.winfo_height()
        img = ImageGrab.grab(bbox=(x, y, x + w, y + h), all_screens=True)
        if ImageStat.Stat(img.convert("L")).mean[0] > 40:     # not a black/failed capture
            break
        pump(root, 1.0)
    img.save(path)
    print("saved", path)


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


def front(root):
    root.state("normal")
    root.geometry("1360x800+20+20")
    root.lift()
    root.attributes("-topmost", True)
    root.focus_force()
    root.update()


def run_client(user, pwd, peer, out):
    from stma.client import gui
    app = gui.ClientApp()
    front(app.root)
    lf = app.frame
    lf.username.set(user)
    lf.password.set(pwd)
    grab(app.root, f"{out}_login.png")
    lf.login()
    wait_for(app.root, lambda: isinstance(app.frame, gui.MainFrame))
    mf = app.frame
    pump(app.root, 1.5)
    mf.peer_tree.selection_set(peer)
    wait_for(app.root, lambda: mf.chat_sub.cget("text").startswith("🔒"))
    pump(app.root, 1)
    grab(app.root, f"{out}_chat.png")
    # download + verify the first document received from the peer (no save dialog)
    received = [d for d in mf.docs.values() if d["sender"] == peer]
    if received:
        did = received[0]["id"]
        res = mf.core.fetch_document(did)
        mf.doc_tree.selection_set(str(did))
        mf.doc_tree.set(str(did), "status", "verified" if res["verified"] else "INVALID")
        mf.doc_tree.item(str(did), tags=("verified" if res["verified"] else "invalid",))
        mf._set_text(mf.doc_info, "\n".join([
            f"Document #{res['id']}  {res['doc_type']}", f"File      : {res['filename']}",
            f"From / To : {res['sender']} -> {res['receiver']}",
            f"SHA-256   : {res.get('sha256')}",
            f"Signature : {'VALID' if res['verified'] else 'INVALID'} - {res['status']}"]))
        pump(app.root, 0.8)
        grab(app.root, f"{out}_document.png")
    nb = mf.sec_text.master.master
    nb.select(1)
    pump(app.root, 0.6)
    grab(app.root, f"{out}_securitylog.png")
    mf.core.rotate_keys("demonstration")
    pump(app.root, 2)
    nb.select(2)
    pump(app.root, 0.6)
    grab(app.root, f"{out}_keys.png")
    app.quit()


def run_admin(user, pwd, out):
    from stma.admin import admin_console as ac
    app = ac.AdminApp()
    front(app.root)
    lf = app.frame
    lf.username.set(user)
    lf.password.set(pwd)
    grab(app.root, f"{out}_login.png")
    lf.login()
    wait_for(app.root, lambda: isinstance(app.frame, ac.Dashboard))
    dash = app.frame
    pump(app.root, 9)
    for idx, name in enumerate(["overview", "connections", "users", "keys", "storage", "audit"]):
        dash.nb.select(idx)
        pump(app.root, 2.2)
        if name == "audit":
            dash.verify_log()
            pump(app.root, 1.5)
        grab(app.root, f"{out}_{name}.png")
    app.quit()


if __name__ == "__main__":
    mode, user, pwd, peer, out = sys.argv[1:6]
    if mode == "client":
        run_client(user, pwd, peer, out)
    else:
        run_admin(user, pwd, out)

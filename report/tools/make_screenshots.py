"""Runs a complete STMA demonstration on this computer and captures screenshots
of the real GUIs, the server console and the test-suite for the report.

    python report/tools/make_screenshots.py
"""

import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
OUT = ROOT / "report" / "screenshots"
DATA = ROOT / "report" / "demo_data"
PY = sys.executable

os.environ["STMA_DATA_DIR"] = str(DATA)
os.environ["STMA_ROTATION_INTERVAL"] = "900"
os.environ["STMA_PORT"] = "5077"
sys.path.insert(0, str(ROOT))

from PIL import Image, ImageDraw, ImageFont  # noqa: E402


def render_text(text, path, title):
    font = ImageFont.truetype("C:/Windows/Fonts/consola.ttf", 15)
    lines = [title, "─" * min(110, len(title) + 10)] + text.rstrip().splitlines()
    lines = [ln[:150] for ln in lines]
    width = max(900, int(max(font.getlength(ln) for ln in lines)) + 40)
    height = 20 * len(lines) + 40
    img = Image.new("RGB", (width, height), "#0c1222")
    d = ImageDraw.Draw(img)
    for i, ln in enumerate(lines):
        color = "#93c5fd" if i < 2 else ("#fca5a5" if any(w in ln for w in (
            "FAILED", "LOCKED", "VIOLATION", "DENIED", "TAMPER")) else "#d1fae5")
        d.text((20, 20 + 20 * i), ln, font=font, fill=color)
    img.save(path)
    print("saved", path)


def make_pdf(path, title, body):
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    fig = plt.figure(figsize=(8.27, 11.69))
    fig.text(0.1, 0.9, title, fontsize=18, weight="bold")
    fig.text(0.1, 0.85, body, fontsize=11, va="top", wrap=True)
    fig.savefig(path)
    plt.close(fig)


def main():
    if DATA.exists():
        shutil.rmtree(DATA)
    OUT.mkdir(parents=True, exist_ok=True)
    env = dict(os.environ)
    subprocess.run([PY, "-m", "stma.server", "--create-admin", "admin", "--admin-password",
                    "AdminPass123"], cwd=ROOT, env=env, check=True)
    log_file = open(DATA / "server_console.txt", "w", encoding="utf-8")
    server = subprocess.Popen([PY, "-u", "-m", "stma.server"], cwd=ROOT, env=env,
                              stdout=log_file, stderr=subprocess.STDOUT)
    time.sleep(2.5)
    try:
        seed()
        start_up = (DATA / "server_console.txt").read_text("utf-8")
        drv = str(ROOT / "report" / "tools" / "gui_driver.py")
        peer = online("alice", "StudentPass1")          # keep the other side online
        subprocess.run([PY, drv, "client", "drsmith", "EvaluatorPass1", "alice",
                        str(OUT / "evaluator")], cwd=ROOT, env=env, check=True)
        peer.close()
        peer = online("drsmith", "EvaluatorPass1")
        subprocess.run([PY, drv, "client", "alice", "StudentPass1", "drsmith",
                        str(OUT / "student")], cwd=ROOT, env=env, check=True)
        peer.close()
        subprocess.run([PY, drv, "security", "drsmith", "EvaluatorPass1", "alice",
                        str(OUT / "sec")], cwd=ROOT, env=env, check=True)
        peer = online("drsmith", "EvaluatorPass1")
        others = [online("alice", "StudentPass1"), online("bob", "StudentPass2")]
        subprocess.run([PY, drv, "admin", "admin", "AdminPass123", "-", str(OUT / "admin")],
                       cwd=ROOT, env=env, check=True)
        for c in [peer] + others:
            c.close()
    finally:
        server.terminate()
        server.wait(10)
        log_file.close()
    render_text(start_up, OUT / "server_console.png",
                "STMA server console (python -m stma.server)")
    tests = subprocess.run([PY, "-m", "pytest", "stma/tests", "-v", "-p", "no:cacheprovider"],
                           cwd=ROOT, capture_output=True, text=True,
                           env={k: v for k, v in env.items() if k != "STMA_DATA_DIR"})
    out = tests.stdout.replace(str(ROOT), ".")
    (OUT / "pytest_output.txt").write_text(out, "utf-8")
    keep = [ln for ln in out.splitlines() if "::" in ln or "passed" in ln or "failed" in ln]
    render_text("\n".join(keep), OUT / "pytest.png", "python -m pytest stma/tests -v")


def online(user, pwd):
    from stma.client.core import ClientCore
    core = ClientCore("127.0.0.1", int(os.environ["STMA_PORT"]), auto_rotate=False)
    core.connect()
    core.login(user, pwd)
    return core


def seed():
    from stma.client.core import ClientCore
    from stma.client.connection import Connection, RemoteError
    port = int(os.environ["STMA_PORT"])
    alice = ClientCore("127.0.0.1", port, auto_rotate=False)
    alice.connect()
    alice.register("alice", "StudentPass1", "student")
    alice.login("alice", "StudentPass1")
    bob = ClientCore("127.0.0.1", port, auto_rotate=False)
    bob.connect()
    bob.register("bob", "StudentPass2", "student")
    smith = ClientCore("127.0.0.1", port, auto_rotate=False)
    smith.connect()
    smith.register("drsmith", "EvaluatorPass1", "evaluator")
    sysadmin = Connection("127.0.0.1", port, DATA / "seed_known_servers.json")
    sysadmin.connect()
    sysadmin.request("LOGIN", username="admin", password="AdminPass123")
    sysadmin.request("ADMIN_APPROVE", username="drsmith")     # drlee stays pending
    sysadmin.close()
    smith.login("drsmith", "EvaluatorPass1")
    lee = ClientCore("127.0.0.1", port, auto_rotate=False)
    lee.connect()
    lee.register("drlee", "EvaluatorPass2", "evaluator")
    time.sleep(0.5)

    alice.send_message("drsmith", "Good morning Dr. Smith, I have completed my summer "
                                  "training at ABC Software Ltd.")
    time.sleep(0.4)
    smith.send_message("alice", "Good morning Alice. Please upload your Summer Training "
                                "Report through STMA.")
    time.sleep(0.4)
    tmp = DATA / "tmp"
    tmp.mkdir(exist_ok=True)
    make_pdf(tmp / "Alice_Summer_Training_Report.pdf", "Summer Training Report",
             "Student: Alice\nCompany: ABC Software Ltd.\nPeriod: 01.07.2026 - 15.08.2026\n\n"
             "1. Company overview\n2. Work performed\n3. Conclusion")
    alice.send_document("drsmith", "Alice_Summer_Training_Report.pdf",
                        (tmp / "Alice_Summer_Training_Report.pdf").read_bytes())
    alice.send_message("drsmith", "I have uploaded my report. It is digitally signed.")
    time.sleep(0.4)
    alice.rotate_keys("demonstration of periodic rotation")
    time.sleep(0.4)
    smith.send_message("alice", "Thank you, the signature is valid. I will evaluate it "
                                "this week.")
    make_pdf(tmp / "Evaluation_Report_Alice.pdf", "Summer Training Evaluation Report",
             "Student: Alice\nEvaluator: Dr. Smith\n\nResult: SATISFACTORY\nGrade: A\n\n"
             "The report is complete and well structured.")
    smith.send_document("alice", "Evaluation_Report_Alice.pdf",
                        (tmp / "Evaluation_Report_Alice.pdf").read_bytes())
    time.sleep(0.3)
    smith.send_message("alice", "Your evaluation report has been uploaded. Congratulations!")
    time.sleep(0.3)
    # some security events for the audit log
    c = Connection("127.0.0.1", port, DATA / "attacker_known.json")
    c.connect()
    for pwd in ("123456", "password", "alice2026"):
        try:
            c.request("LOGIN", username="alice", password=pwd)
        except RemoteError:
            pass
    try:
        c.request("LOGIN", username="mallory", password="whatever1")
    except RemoteError:
        pass
    c.close()
    try:                                   # a student trying a Sysadmin function
        alice.conn.request("ADMIN_STATS")
    except RemoteError:
        pass
    # pin the server key for the Sysadmin console (otherwise it asks on first connect)
    a = Connection("127.0.0.1", port, DATA / "admin_known_servers.json")
    a.connect()
    a.close()
    for core in (alice, bob, smith, lee):
        core.close()
    time.sleep(0.5)


if __name__ == "__main__":
    main()

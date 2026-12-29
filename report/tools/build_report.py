"""Builds STMA_CMSE456_REPORT_20450216_TOLGAOSMANFALAY.docx (in the project folder) (the CMPE455/CMSE456 term-project report).

    python report/tools/build_report.py
    powershell -ExecutionPolicy Bypass -File report/tools/finalize_report.ps1   (outline + PDF)

Hand-made content is read from files, so that rebuilding never loses it:
  report/cover.json               names shown on the cover page
  report/screenshots/two_pc/*.png screenshots of the test on separate computers
Never type these into the .docx itself.
"""

import ast
import json
import re
import textwrap
from pathlib import Path

from docx import Document
from docx.enum.section import WD_ORIENT, WD_SECTION
from docx.enum.table import WD_TABLE_ALIGNMENT
from docx.enum.text import WD_ALIGN_PARAGRAPH, WD_BREAK
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.shared import Cm, Pt, RGBColor

ROOT = Path(__file__).resolve().parents[2]
REPORT = ROOT / "report"
DIAG = REPORT / "diagrams"
SHOTS = REPORT / "screenshots"
OUT = ROOT / "STMA_CMSE456_REPORT_20450216_TOLGAOSMANFALAY.docx"
COVER = REPORT / "cover.json"
TWO_PC = SHOTS / "two_pc"
TWO_PC_SHOTS = [
    ("1_server.png", "computer 1 – server console and `ipconfig` showing its IP address"),
    ("2_student.png", "computer 2 – Student client connected to the server IP, chat + upload"),
    ("3_evaluator.png", "Evaluator client (another computer than the Student) verifying the "
                        "report"),
    ("4_connections.png", "Sysadmin console – Connections tab showing two different client IP "
                          "addresses"),
]

NAVY = RGBColor(0x1F, 0x4E, 0x8C)
GREY = RGBColor(0x55, 0x5F, 0x6D)
RED = RGBColor(0xC6, 0x28, 0x28)
BODY_FONT = "Calibri"
CODE_FONT = "Consolas"

APPENDICES = [
    ("Source Code of the Common Modules", [
        "stma/__init__.py", "stma/common/config.py", "stma/common/crypto_utils.py",
        "stma/common/protocol.py", "stma/common/e2e.py"]),
    ("Source Code of the STMA Server", [
        "stma/server/__main__.py", "stma/server/server.py", "stma/server/database.py",
        "stma/server/audit.py", "stma/server/throttle.py", "stma/server/server_keys.py",
        "stma/server/monitor.py"]),
    ("Source Code of the STMA Client", [
        "stma/client/__main__.py", "stma/client/connection.py", "stma/client/keystore.py",
        "stma/client/core.py", "stma/client/ui_common.py", "stma/client/gui.py"]),
    ("Source Code of the Sysadmin Console", [
        "stma/admin/__main__.py", "stma/admin/admin_console.py"]),
    ("Source Code of the Tests", [
        "stma/tests/conftest.py", "stma/tests/test_crypto.py", "stma/tests/test_protocol.py",
        "stma/tests/test_server_security.py", "stma/tests/test_integration.py"]),
]

doc = Document()
fig_no = [0]
tab_no = [0]
listing_no = [0]


# ==========================================================================
# helpers
# ==========================================================================
def set_cell_shading(cell, hex_fill):
    tc_pr = cell._tc.get_or_add_tcPr()
    shd = OxmlElement("w:shd")
    shd.set(qn("w:val"), "clear")
    shd.set(qn("w:color"), "auto")
    shd.set(qn("w:fill"), hex_fill)
    tc_pr.append(shd)


def para_shading(p, hex_fill):
    p_pr = p._p.get_or_add_pPr()
    shd = OxmlElement("w:shd")
    shd.set(qn("w:val"), "clear")
    shd.set(qn("w:color"), "auto")
    shd.set(qn("w:fill"), hex_fill)
    p_pr.append(shd)


def add_field(run, instr):
    fld_begin = OxmlElement("w:fldChar")
    fld_begin.set(qn("w:fldCharType"), "begin")
    instr_el = OxmlElement("w:instrText")
    instr_el.set(qn("xml:space"), "preserve")
    instr_el.text = instr
    fld_sep = OxmlElement("w:fldChar")
    fld_sep.set(qn("w:fldCharType"), "separate")
    txt = OxmlElement("w:t")
    txt.text = "Right-click and choose 'Update field' to build the outline."
    fld_end = OxmlElement("w:fldChar")
    fld_end.set(qn("w:fldCharType"), "end")
    for el in (fld_begin, instr_el, fld_sep, txt, fld_end):
        run._r.append(el)


def rich(p, text, size=None, color=None):
    """Add text with **bold** and `code` markup to a paragraph."""
    for part in re.split(r"(\*\*[^*]+\*\*|`[^`]+`|\*[^*\s][^*]*\*)", text):
        if not part:
            continue
        if part.startswith("**"):
            r = p.add_run(part[2:-2])
            r.bold = True
        elif part.startswith("*") and part.endswith("*") and len(part) > 2:
            r = p.add_run(part[1:-1])
            r.italic = True
        elif part.startswith("`"):
            r = p.add_run(part[1:-1])
            r.font.name = CODE_FONT
            r.font.size = Pt(9.5)
        else:
            r = p.add_run(part)
        if size:
            r.font.size = Pt(size)
        if color:
            r.font.color.rgb = color
    return p


def P(text="", align=None, size=None, space_after=6, color=None):
    p = doc.add_paragraph()
    rich(p, text, size, color)
    p.paragraph_format.space_after = Pt(space_after)
    if align == "center":
        p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    elif align == "justify":
        p.alignment = WD_ALIGN_PARAGRAPH.JUSTIFY
    return p


def J(text):
    return P(text, align="justify")


def H(text, level=1):
    return doc.add_heading(text, level=level)


def bullets(items, style="List Bullet"):
    for it in items:
        p = doc.add_paragraph(style=style)
        rich(p, it)
        p.paragraph_format.space_after = Pt(2)


def numbered(items):
    """Numbered list that always restarts at 1 (hanging indent)."""
    for i, it in enumerate(items, 1):
        p = doc.add_paragraph()
        rich(p, f"{i}.\t{it}")
        pf = p.paragraph_format
        pf.left_indent = Cm(0.9)
        pf.first_line_indent = Cm(-0.6)
        pf.tab_stops.add_tab_stop(Cm(0.9))
        pf.space_after = Pt(2)


def table(headers, rows, widths=None, font_size=9, header_fill="1F4E8C", caption=None):
    if caption:
        tab_no[0] += 1
        cp = doc.add_paragraph()
        r = cp.add_run(f"Table {tab_no[0]}. {caption}")
        r.bold = True
        r.font.size = Pt(9.5)
        r.font.color.rgb = NAVY
        cp.paragraph_format.space_after = Pt(3)
        cp.paragraph_format.keep_with_next = True
    t = doc.add_table(rows=1, cols=len(headers))
    t.style = "Table Grid"
    t.alignment = WD_TABLE_ALIGNMENT.CENTER
    for i, h in enumerate(headers):
        c = t.rows[0].cells[i]
        c.text = ""
        run = c.paragraphs[0].add_run(h)
        run.bold = True
        run.font.size = Pt(font_size)
        run.font.color.rgb = RGBColor(0xFF, 0xFF, 0xFF)
        set_cell_shading(c, header_fill)
    for ri, row in enumerate(rows):
        cells = t.add_row().cells
        for i, val in enumerate(row):
            cells[i].text = ""
            rich(cells[i].paragraphs[0], str(val), size=font_size)
            if ri % 2:
                set_cell_shading(cells[i], "EEF3FA")
    if widths:
        for row in t.rows:
            for i, w in enumerate(widths):
                row.cells[i].width = Cm(w)
    for row in t.rows:                           # a row is never cut by a page break
        row._tr.get_or_add_trPr().append(OxmlElement("w:cantSplit"))
    t.rows[0]._tr.get_or_add_trPr().append(OxmlElement("w:tblHeader"))   # repeat header
    # short tables stay on one page; long ones at least start with a few rows
    for row in (t.rows[:-1] if len(rows) <= 16 else t.rows[:4]):
        for cell in row.cells:
            cell.paragraphs[0].paragraph_format.keep_with_next = True
    doc.add_paragraph().paragraph_format.space_after = Pt(2)
    return t


def figure(path, caption, width_cm=16):
    if not Path(path).exists():
        placeholder(f"Missing image {path}")
        return
    p = doc.add_paragraph()
    p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    p.paragraph_format.keep_with_next = True
    p.add_run().add_picture(str(path), width=Cm(width_cm))
    fig_no[0] += 1
    cp = doc.add_paragraph()
    cp.alignment = WD_ALIGN_PARAGRAPH.CENTER
    r = cp.add_run(f"Figure {fig_no[0]}. {caption}")
    r.italic = True
    r.font.size = Pt(9.5)
    r.font.color.rgb = GREY
    cp.paragraph_format.space_after = Pt(10)


def placeholder(text):
    p = doc.add_paragraph()
    p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    r = p.add_run(f"[ {text} ]")
    r.bold = True
    r.font.color.rgb = RED
    para_shading(p, "FFF4E5")
    p.paragraph_format.space_before = Pt(6)
    p.paragraph_format.space_after = Pt(10)


def test_results():
    """(file, test, result) rows of the captured pytest run."""
    path = SHOTS / "pytest_output.txt"
    out = path.read_text("utf-8") if path.exists() else ""
    return re.findall(r"^stma/tests/(\w+)\.py::(\w+) (PASSED|FAILED)", out, re.M)


def code_block(text, size=8.5, fill="F4F6FA"):
    p = doc.add_paragraph()
    para_shading(p, fill)
    p.paragraph_format.space_after = Pt(8)
    p.paragraph_format.left_indent = Cm(0.3)
    lines = text.rstrip("\n").split("\n")
    for i, ln in enumerate(lines):
        r = p.add_run(ln)
        r.font.name = CODE_FONT
        r._r.get_or_add_rPr().get_or_add_rFonts().set(qn("w:eastAsia"), CODE_FONT)
        r.font.size = Pt(size)
        if i < len(lines) - 1:
            r.add_break()
    return p


def appendix_of(path):
    for number, (_, files) in enumerate(APPENDICES, 1):
        if path in files:
            return number
    raise ValueError(f"{path} is not listed in an appendix")


def check_names(path, names):
    """The report must not mention code that does not exist."""
    source = (ROOT / path).read_text("utf-8")
    for name in names:
        if not re.search(rf"(def|class) {name}\b|^\s*{name}\b", source, re.M):
            raise ValueError(f"{name} not found in {path}")


def code_ref(*items):
    """'Source code' line that points into the appendices: (path, [names])."""
    parts = []
    for path, names in items:
        check_names(path, names)
        text = f"Appendix {appendix_of(path)}, `{path}`"
        if names:
            text += " (" + ", ".join(f"`{n}`" for n in names) + ")"
        parts.append(text)
    p = P("**Source code:** " + "; ".join(parts) + ".", size=9.5, color=GREY)
    return p


def excerpt(path, qualname, caption):
    """Show one function or method, taken from the real source file."""
    source = (ROOT / path).read_text("utf-8")
    node = ast.parse(source)
    for part in qualname.split("."):
        node = next(n for n in node.body
                    if isinstance(n, (ast.FunctionDef, ast.ClassDef)) and n.name == part)
    lines = source.split("\n")
    first = min([node.lineno] + [d.lineno for d in node.decorator_list])
    listing_no[0] += 1
    cp = doc.add_paragraph()
    r = cp.add_run(f"Listing {listing_no[0]}. {caption} (Appendix {appendix_of(path)}, "
                   f"{path}, {qualname})")
    r.bold = True
    r.font.size = Pt(9.5)
    r.font.color.rgb = NAVY
    cp.paragraph_format.space_after = Pt(3)
    cp.paragraph_format.keep_with_next = True
    code_block(textwrap.dedent("\n".join(lines[first - 1:node.end_lineno])), size=7.8)


def new_section(landscape):
    section = doc.add_section(WD_SECTION.NEW_PAGE)
    short, long_ = Cm(21.0), Cm(29.7)
    section.orientation = WD_ORIENT.LANDSCAPE if landscape else WD_ORIENT.PORTRAIT
    section.page_width, section.page_height = (long_, short) if landscape else (short, long_)
    section.different_first_page_header_footer = False


def two_pc_done():
    return all((TWO_PC / name).exists() for name, _ in TWO_PC_SHOTS)


def page_break():
    doc.add_paragraph().add_run().add_break(WD_BREAK.PAGE)


# ==========================================================================
# document styles
# ==========================================================================
def setup_styles():
    st = doc.styles["Normal"]
    st.font.name = BODY_FONT
    st.font.size = Pt(11)
    st.element.rPr.rFonts.set(qn("w:eastAsia"), BODY_FONT)
    for lvl, size, before in ((1, 16, 18), (2, 13, 12), (3, 11.5, 10)):
        hs = doc.styles[f"Heading {lvl}"]
        hs.font.name = BODY_FONT
        hs.font.size = Pt(size)
        hs.font.bold = True
        hs.font.color.rgb = NAVY
        rfonts = hs.element.rPr.rFonts
        for attr in ("w:ascii", "w:hAnsi", "w:eastAsia", "w:cs"):
            rfonts.set(qn(attr), BODY_FONT)
        for attr in ("w:asciiTheme", "w:hAnsiTheme", "w:eastAsiaTheme", "w:cstheme"):
            if rfonts.get(qn(attr)) is not None:
                del rfonts.attrib[qn(attr)]
        hs.paragraph_format.space_before = Pt(before)
        hs.paragraph_format.space_after = Pt(6)
        hs.paragraph_format.keep_with_next = True
    sec = doc.sections[0]
    sec.page_height, sec.page_width = Cm(29.7), Cm(21.0)
    sec.left_margin = sec.right_margin = Cm(2.3)
    sec.top_margin = sec.bottom_margin = Cm(2.2)


def setup_header_footer(section):
    section.different_first_page_header_footer = True
    hp = section.header.paragraphs[0]
    hp.text = ""
    r = hp.add_run("CMSE456 Term Project – Online Summer Training Management Application")
    r.font.size = Pt(8.5)
    r.font.color.rgb = GREY
    fp = section.footer.paragraphs[0]
    fp.alignment = WD_ALIGN_PARAGRAPH.CENTER
    r = fp.add_run()
    r.font.size = Pt(9)
    add_field(r, "PAGE")
    # replace the placeholder text inside the PAGE field
    for t in r._r.iter(qn("w:t")):
        t.text = "1"


# ==========================================================================
# content
# ==========================================================================
def cover():
    for _ in range(2):
        P("")
    P("**EASTERN MEDITERRANEAN UNIVERSITY**", "center", 18, color=NAVY)
    P("Faculty of Engineering", "center", 13)
    P("Department of Computer Engineering", "center", 13)
    P("Software Engineering Program", "center", 13, space_after=30)
    P("**CMSE456**", "center", 14)
    P("Fall Semester 2026 – 2027", "center", 12, space_after=40)
    P("**TERM PROJECT REPORT**", "center", 16, color=GREY)
    P("**Online Summer Training Management Application (STMA)**", "center", 20, color=NAVY)
    P("Secure chat and document exchange with DES encryption, RSA key exchange, "
      "periodic RSA key rotation and digital signatures", "center", 11.5, space_after=50)
    t = doc.add_table(rows=0, cols=2)
    t.alignment = WD_TABLE_ALIGNMENT.CENTER
    info = json.loads(COVER.read_text("utf-8-sig"))
    team = [m.strip() or "[Name SURNAME – Student No]" for m in info["team"]]
    rows = [("Prepared by" if len(team) == 1 else "Team members", "\n".join(team)),
            ("Lecturer", info["lecturer"].strip() or "[Lecturer name]"),
            ("Lab assistants", info["lab_assistants"].strip() or "[Lab assistant name(s)]"),
            ("Submission date", "21 December 2026"),
            ("City, Country", "Nicosia, North Cyprus")]
    for k, v in rows:
        cells = t.add_row().cells
        cells[0].width, cells[1].width = Cm(4.5), Cm(9)
        r = cells[0].paragraphs[0].add_run(k)
        r.bold = True
        r.font.color.rgb = NAVY
        lines = v.split("\n")
        for i, ln in enumerate(lines):
            rr = cells[1].paragraphs[0].add_run(ln)
            rr.font.color.rgb = RED if ln.startswith("[") else RGBColor(0, 0, 0)
            if i < len(lines) - 1:
                rr.add_break()
    page_break()


def outline():
    P("**Outline**", size=16, color=NAVY, space_after=10)
    p = doc.add_paragraph()
    add_field(p.add_run(), 'TOC \\o "1-2" \\h \\z \\u')
    page_break()


def s_problem():
    H("1. Problem Definition", 1)
    J("This term project asks for an online **Summer Training Management Application (STMA)** that "
      "runs across at least two separate computers. The system has two main actors: the **Sysadmin**, "
      "who monitors the server, and the **Client**, which is split into two sub-roles: **Students** "
      "and **Evaluators**. Students and Evaluators use the application from different machines to "
      "chat and exchange their official training documents.")
    J("Every document exchanged through the system (specifically, a Summer Training Report sent by "
      "a student and an Evaluation Report sent back by an evaluator) has to be encrypted with **DES** "
      "and digitally signed before leaving the sender's machine. On the server side, those files must "
      "stay DES-encrypted in storage. To share the DES session key safely, the clients use **RSA** "
      "encryption, and the RSA key pairs themselves must be updated periodically.")
    J("Putting those requirements together, the system needs to hold up in four main areas:")
    bullets(["**Confidentiality:** Chat messages, training reports, and grade sheets should only be "
             "readable by the student and evaluator involved. Neither someone sniffing the local "
             "network, nor an attacker who copies the server's database, nor even the Sysadmin "
             "should be able to read the plaintext.",
             "**Integrity and authenticity:** When a user receives a message or document, they "
             "should be able to verify who actually sent it and know that nothing was modified on "
             "the way. For instance, a student must not be able to forge an evaluation report, and "
             "an evaluator cannot later deny having uploaded one.",
             "**Key management:** DES session keys must never be sent in the clear, and RSA keys "
             "need to rotate on a regular schedule in a way that other users can verify.",
             "**Server monitoring and accountability:** The Sysadmin needs a clear view of server "
             "health, active connections, users, and security events, backed by an audit log that "
             "reveals tampering."])


def s_description():
    H("2. STMA Detailed Description", 1)
    H("2.1 Overview", 2)
    J("STMA is a desktop client/server application built in Python. A central **STMA server** "
      "(running on computer 1) handles user authentication, keeps a directory of public keys, "
      "routes encrypted messages, and stores encrypted files. **Student** and **Evaluator** users "
      "run the Tkinter client on their own computers (computers 2 and 3), where all end-to-end "
      "encryption, decryption, and signature checks happen locally. The **Sysadmin console** is a "
      "separate desktop tool that can run either on the server machine or from another computer on "
      "the same network.")
    J("The main idea behind the design is simple: *the server is never trusted with user content*. "
      "Before any chat message or report leaves a client, it is signed by the sender and encrypted "
      "under a DES session key shared only between that student and evaluator. Because the server "
      "only ever sees RSA-wrapped copies of the session key and ciphertext payloads, neither the "
      "Sysadmin nor anyone who gets hold of the server's disk can read what users send.")
    H("2.2 Actors and use cases", 2)
    table(["Actor", "Use cases"], [
        ["Student (Client)", "Register an account (which generates local RSA key pairs), log in, "
         "check which evaluators are online, chat securely, **upload a Summer Training Report**, "
         "download and verify the Evaluation Report, rotate their own RSA keys, and inspect key "
         "fingerprints and the local security log."],
        ["Evaluator (Client)", "Register and wait for Sysadmin approval, log in, see students, "
         "chat and send feedback, download and **verify the signature of a student's training "
         "report**, **upload the Evaluation Report**, and rotate keys."],
        ["Sysadmin", "Log in to the admin console, monitor uptime, CPU/RAM usage, live connections, "
         "and traffic, inspect user accounts, failed login counts, and key ages, **approve new "
         "Evaluator accounts**, lock or unlock accounts, kick active users, force client key "
         "rotation, rotate the server key, inspect encrypted storage metadata (ciphertext only), "
         "and verify the hash-chained audit log."],
    ], widths=[3.5, 13], caption="Actors and their use cases")
    H("2.3 Document workflow", 2)
    numbered(["Once the internship is over, the student opens STMA, picks their evaluator from the "
              "contact list, and starts a chat.",
              "To submit the report, the student clicks **Upload Summer Training Report…** and "
              "chooses the file. Locally, the client hashes the file with SHA-256, signs the "
              "document header using RSA-PSS, encrypts the header and file together with the "
              "current DES session key, and uploads only the ciphertext.",
              "The server verifies that the uploader actually has the Student role, saves the raw "
              "ciphertext to `storage/<uuid>.bin`, writes the metadata row to SQLite, and pushes a "
              "notification to the evaluator.",
              "On the evaluator's side, clicking **Download · Decrypt · Verify signature · Save…** "
              "fetches the ciphertext, unwraps the DES session key with the evaluator's private "
              "RSA key, decrypts the package, and checks both the SHA-256 file hash and the "
              "RSA-PSS signature against the exact version of the student's public key that was "
              "active at the time. Only if everything checks out does the app allow saving the file.",
              "After reviewing the submission and giving feedback in chat, the evaluator uploads "
              "the **Evaluation Report**, and the student decrypts and verifies it through the same "
              "steps."])
    H("2.4 Security goals and threat model", 2)
    J("Rather than assuming the network or even the server host is completely safe, the threat "
      "model treats the LAN, the server machine, and other registered users as potential "
      "adversaries. The defenses summarized in Table 2 follow standard hybrid-encryption, digital "
      "signature, and key-management practices [8], [10].")
    table(["Threat", "Countermeasure in STMA"], [
        ["Eavesdropping on the LAN", "Every connection runs inside a DES-CBC + HMAC-SHA256 "
         "transport channel, and user messages/files are encrypted end-to-end with DES on top of "
         "that."],
        ["Stolen server database or curious Sysadmin", "The server only stores ciphertext, "
         "RSA-wrapped session keys, public keys, and PBKDF2 password hashes, never plaintext or "
         "private keys."],
        ["Tampering with documents (in transit or on disk)", "RSA-PSS signature covers the "
         "document's SHA-256 hash; HMAC protects every network frame; the server also checks the "
         "SHA-256 of stored ciphertext files."],
        ["Forged evaluation report or repudiation", "Signatures are created with the sender's "
         "private signing key, which never leaves their machine."],
        ["Replay, reordering, or reflection of frames", "Each transport frame binds a strict "
         "sequence number and a direction byte inside the HMAC."],
        ["Man-in-the-middle using a fake server key", "Clients pin the server's public key on "
         "first use (TOFU) and only accept newer keys if they are signed by the previous server "
         "key."],
        ["Server swapping a user's public key", "Key v1 is pinned on first contact, and every "
         "subsequent version v(n+1) must be signed by v(n). Clients verify the full chain, though "
         "a swap on the very first contact still has to be caught by comparing fingerprints."],
        ["Compromised RSA key", "Periodic rotation limits how long any single key pair can sign "
         "new items or wrap new sessions. Old private keys are kept (encrypted) so history stays "
         "readable, which means rotation cannot protect old items if someone steals both the "
         "keystore and the user's password."],
        ["Password guessing / brute force", "Passwords are stored with salted PBKDF2-HMAC-SHA256. "
         "After 5 wrong guesses, that client's IP is blocked for that account for 5 minutes, and "
         "login failures return generic errors."],
        ["Locking out another user on purpose", "Temporary blocks apply per source IP address, so "
         "the real account owner can still sign in from their own machine. Permanent locks can "
         "only be set by the Sysadmin."],
        ["Attacker registering as an Evaluator", "New Evaluator accounts start in a pending state: "
         "they cannot log in and do not appear to students until the Sysadmin approves them."],
        ["Privilege escalation", "The server checks roles on every request, so a student cannot "
         "call admin endpoints or upload an evaluation report."],
        ["Audit log tampering", "Audit rows form an HMAC hash chain whose secret key and latest "
         "hash live outside the database. Someone who only modifies SQLite rows cannot edit, "
         "delete, or rebuild the chain without being caught."],
    ], widths=[5.5, 11], caption="Threats and countermeasures")


def s_tools():
    H("3. Tools and Security Methods Used", 1)
    H("3.1 Programming and development tools", 2)
    table(["Category", "Tool", "Use in STMA"], [
        ["Programming language", "Python 3.12 [13]", "All components (server, clients, console, tests)"],
        ["Cryptographic library", "PyCryptodome 3.x [12]", "DES, RSA, OAEP, PSS, SHA-256, PBKDF2, "
         "scrypt-protected PKCS#8, random numbers"],
        ["GUI toolkit", "Tkinter / ttk", "Client and Sysadmin desktop applications"],
        ["Database management system", "SQLite 3 (Python sqlite3, WAL mode) [14]", "Users, keys, "
         "sessions, messages, document metadata, audit log"],
        ["Communication", "TCP sockets (socket module)", "Client/server communication over the LAN"],
        ["Synchronization", "threading (Thread, Lock, RLock, Event), queue.Queue",
         "Thread-per-connection server, thread-safe DB access, request/response matching"],
        ["Monitoring", "psutil [16]", "CPU, memory and thread statistics for the Sysadmin"],
        ["Testing", "pytest", f"{len(test_results())} unit and integration tests"],
        ["Packaging", "PyInstaller 6 [15]", "Stand-alone STMA_Server.exe, STMA_Client.exe, "
         "STMA_Sysadmin.exe"],
        ["Documentation", "Microsoft Word, matplotlib", "Term project report and architecture diagrams"],
        ["IDE / VCS", "Visual Studio Code, Git / GitHub", "Development and version control"],
    ], widths=[3.6, 4.4, 8.5], caption="Development tools")
    J("I chose not to use a web server or HTTP framework here. Writing a lightweight TCP server "
      "directly on Python's `socket` module gave me full control over the custom handshake, frame "
      "layout, MAC checks, and sequence numbers. It also keeps deployment simple, since you can run "
      "the app on any Windows machine with Python or just launch the packaged `.exe` files.")
    H("3.2 Encryption algorithms", 2)
    J("The assignment specifically calls for **DES (Data Encryption Standard, FIPS 46-3 [1])** as "
      "the symmetric cipher. DES is a 16-round Feistel block cipher with a 64-bit block size and "
      "a 64-bit key (56 effective key bits plus 8 parity bits). In STMA, DES runs in **CBC mode** "
      "with **PKCS#7 padding** and a fresh random 64-bit IV for every encryption call. Keys come "
      "from a cryptographically secure RNG and have their odd parity bits set. DES shows up in "
      "two layers: an end-to-end layer (a DES session key shared by a student and an evaluator) "
      "and a transport layer (a separate per-connection DES key between a client and the server).")
    J("For asymmetric cryptography, STMA uses 2048-bit **RSA (PKCS#1 v2.2, RFC 8017 [3])** in "
      "two distinct roles: **RSA-OAEP with SHA-256** to wrap DES keys, and **RSA-PSS with "
      "SHA-256** to sign messages, documents, and key-rotation records. Every user generates two "
      "separate RSA key pairs (one for encryption, one for signing) so that the same key is never "
      "reused across both schemes.")
    H("3.3 Hash functions, MAC and key derivation", 2)
    bullets(["**SHA-256 (FIPS 180-4 [4]):** Used for document digests, public-key fingerprints, "
             "ciphertext storage integrity checks, and as the underlying hash inside OAEP, PSS, "
             "and HMAC.",
             "**HMAC-SHA256 (RFC 2104 [5]):** Authenticates every transport frame in an "
             "encrypt-then-MAC setup, derives the transport keys during the handshake, and links "
             "entries in the audit log.",
             "**PBKDF2-HMAC-SHA256 (RFC 8018 [6]):** Hashes user passwords with a random 16-byte "
             "salt and 200,000 iterations, checked with constant-time comparison. OWASP currently "
             "recommends an even higher iteration count [11], which can be tuned via "
             "`STMA_PBKDF2_ITERATIONS`.",
             "**scrypt [7] + AES-128-CBC (PKCS#8):** Encrypts each user's local private keys on "
             "disk using their account password."])
    code_ref(("stma/common/crypto_utils.py", ["hash_password", "private_pem", "hmac_sha256"]))
    H("3.4 Distributed-system organisation and communication", 2)
    J("STMA uses a standard client/server architecture over TCP. The server listens on port 5050 "
      "(configurable) and spawns one worker thread for each incoming connection. All protocol "
      "messages are JSON objects wrapped in length-prefixed frames. Each client request carries a "
      "unique request ID (`rid`) so the client can match incoming responses cleanly. Besides "
      "normal request/response traffic, the server can also push real-time events (such as new chat "
      "messages, uploaded documents, session keys, key rotations, presence updates, forced "
      "rotations, or disconnects) to connected clients. On the client, a dedicated receiver thread "
      "dispatches replies to waiting callers and forwards push events to an event-worker thread, "
      "keeping the Tkinter UI responsive.")
    H("3.5 Security and synchronisation tools", 2)
    bullets(["A custom transport handshake with server key pinning and signed key-chain checks.",
             "End-to-end sign-then-encrypt envelopes for both chat messages and uploaded files.",
             "A versioned public-key directory where every rotation is signed by the previous key.",
             "Per-IP login throttling, Sysadmin account locking, server-side role checks, strict "
             "input validation, and frame/file size caps.",
             "A keyed hash-chained audit log plus SHA-256 checks on stored ciphertext files.",
             "Standard Python concurrency primitives: `threading.RLock` around SQLite and shared "
             "caches, per-channel send locks, `threading.Event` for clean shutdown, and "
             "`queue.Queue` to pass results safely back to Tkinter's main thread."])
    H("3.6 Note on the strength of DES", 2)
    J("DES is used because it is explicitly required by the project specification. In practice, "
      "its 56-bit key is far too small for modern security: brute-force attacks became feasible "
      "back in 1998, NIST formally withdrew FIPS 46-3 in 2005 [1], and even Triple DES has since "
      "been restricted [2], [9]. To keep the exposure as small as possible within the assignment "
      "rules, STMA generates a fresh random DES key for every chat session and every TCP "
      "connection, re-keys whenever RSA keys rotate or `SESSION_KEY_LIFETIME` expires, and never "
      "relies on DES for integrity (that is handled by RSA-PSS and HMAC-SHA256). Since all DES "
      "calls are isolated inside `crypto_utils.des_encrypt` and `des_decrypt`, switching to "
      "AES-256-GCM for a real deployment would only require editing that one module.")


def s_implementation():
    H("4. Implementation of STMA in Python / Windows", 1)
    J("I developed and tested STMA using **Python 3.12 on Windows 11 Pro** [13]. Although the "
      "codebase relies on cross-platform libraries, it has only been tested on Windows so far.")
    H("4.1 Package structure", 2)
    J("The entire codebase lives inside one Python package, `stma`, divided into four "
      "sub-packages as summarized in Table 4. Full source listings appear in Appendices 1–5.")
    table(["Package / module (Appendix)", "Responsibility"], [
        [f"`{m}` (A{a})", d] for m, a, d in [
            ("stma/common/config.py", 1, "All parameters (port, key sizes, rotation intervals, "
             "limits); overridable with environment variables"),
            ("stma/common/crypto_utils.py", 1, "DES-CBC, RSA key generation, OAEP wrap/unwrap, "
             "PSS sign/verify, fingerprints, HMAC, PBKDF2"),
            ("stma/common/protocol.py", 1, "Framing, transport-key derivation, `SecureChannel`"),
            ("stma/common/e2e.py", 1, "Key records, session statements, sign-then-encrypt "
             "envelopes"),
            ("stma/server/server.py", 2, "`STMAServer` and `ClientHandler`: handshake, request "
             "handlers, push events, maintenance thread"),
            ("stma/server/database.py", 2, "SQLite schema and data-access methods"),
            ("stma/server/audit.py", 2, "Keyed, hash-chained audit log"),
            ("stma/server/throttle.py", 2, "Temporary block after failed logins"),
            ("stma/server/server_keys.py", 2, "Server RSA key chain and rotation"),
            ("stma/server/monitor.py", 2, "Counters and psutil statistics"),
            ("stma/client/connection.py", 3, "Client side of handshake, request/response, "
             "events"),
            ("stma/client/keystore.py", 3, "Password-protected local private-key store"),
            ("stma/client/core.py", 3, "`ClientCore`: registration, login, rotation, key "
             "directory, sessions, messages, documents"),
            ("stma/client/gui.py", 3, "Tkinter client (login, register, chat, documents, logs)"),
            ("stma/admin/admin_console.py", 4, "Tkinter Sysadmin dashboard"),
        ]] + [["`stma/tests/*` (A5)", "pytest unit and integration tests"]],
        widths=[6.3, 10.2], caption="Source code structure")

    H("4.2 Processes and threads", 2)
    J("The server, the client, and the Sysadmin console run as three independent Windows processes. "
      "Anything that can block (socket I/O, RSA key generation, or PBKDF2 hashing) is pushed off "
      "into background threads (Table 5) so that one slow client or heavy calculation does not "
      "freeze the rest of the application.")
    table(["Process", "Threads", "Synchronisation"], [
        ["Server", "main; accept loop; maintenance loop (every 10 s); one `ClientHandler` thread "
         "per connection", "`RLock` for the database and the online list, one send lock per "
         "channel, `Event` for shutdown"],
        ["Client", "Tk main thread; receiver; event worker; rotation timer; short-lived "
         "workers for GUI actions", "`queue.Queue` per pending request and for events; "
         "`RLock` for key and session caches"],
        ["Sysadmin console", "Tk main thread; receiver; short-lived workers", "results returned "
         "to Tk through `UiDispatcher`"],
    ], widths=[3, 7, 6.5], caption="Processes and threads")
    J("One important detail on the client side is that the receiver thread must never block on "
      "application logic. Handling a push event often requires sending a follow-up request to the "
      "server (for example, fetching a peer's updated public keys), and only the receiver thread "
      "can read that reply off the socket. To avoid deadlocks, incoming events are dropped into a "
      "queue and handled by a separate event-worker thread. Similarly, because Tkinter widgets can "
      "only be touched from the main thread, background workers hand their results to "
      "`UiDispatcher`, which drains a queue using Tkinter's `after` timer.")
    excerpt("stma/client/ui_common.py", "UiDispatcher.run",
            "Running blocking work outside the Tk main thread")
    code_ref(("stma/server/server.py", ["start", "_accept_loop", "_maintenance_loop"]),
             ("stma/client/connection.py", ["_receiver", "request"]),
             ("stma/client/core.py", ["_event_worker", "_rotation_loop"]))

    H("4.3 Network communication with sockets", 2)
    J("Networking is built directly on Python's `socket` module. Because TCP is a raw byte stream "
      "with no built-in message boundaries, every frame is prefixed with a 4-byte big-endian "
      "length header, and `_recv_exact` loops until it has read that exact number of bytes. Any "
      "frame claiming to be larger than `MAX_FRAME_SIZE` is rejected immediately before allocating "
      "memory.")
    excerpt("stma/common/protocol.py", "_recv_exact", "Reading an exact number of bytes")
    excerpt("stma/common/protocol.py", "recv_frame", "Reading one length-prefixed frame")

    H("4.4 Using the cryptographic library", 2)
    J("All PyCryptodome [12] calls are kept inside `crypto_utils.py` so the rest of the codebase "
      "never constructs cipher objects directly. The three excerpts below show how STMA handles "
      "DES-CBC encryption, RSA-OAEP key wrapping, and RSA-PSS signing.")
    excerpt("stma/common/crypto_utils.py", "des_encrypt", "DES-CBC encryption with a new IV")
    excerpt("stma/common/crypto_utils.py", "rsa_wrap", "Wrapping a DES key with RSA-OAEP")
    excerpt("stma/common/crypto_utils.py", "sign", "RSA-PSS signature")

    H("4.5 Windows-specific points", 2)
    bullets(["**Standalone executables:** `build_exe.bat` runs PyInstaller [15] to package "
             "`STMA_Server.exe` (console) alongside `STMA_Client.exe` and `STMA_Sysadmin.exe` "
             "(windowed), so target machines do not need Python installed.",
             "**Launch scripts:** The `.bat` helper scripts start the GUIs with `pythonw` to avoid "
             "leaving an extra command prompt open behind the window.",
             "**High-DPI scaling:** Both GUIs call `SetProcessDpiAwareness` via `ctypes` at startup "
             "so fonts stay crisp on scaled Windows displays.",
             "**Data directory:** Persistent files go into `stma_data` next to the executable (or "
             "in the project root when running from source), unless overridden by `STMA_DATA_DIR`. "
             "The server stores `server/stma.db`, `server/storage/`, and `server/keys/`; each "
             "client stores its keys under `client/<username>/keys/`.",
             "**Firewall:** Windows Defender Firewall on the server machine must allow inbound TCP "
             "traffic on port 5050 (covered in Section 12.2).",
             "**System metrics and storage:** Server CPU, RAM, and thread statistics come from "
             "`psutil` [16], while database access uses Python's built-in `sqlite3` module [14]."])
    excerpt("stma/common/config.py", "data_root", "Locating the data folder, also in an .exe")
    code_ref(("stma/client/ui_common.py", ["enable_dpi_awareness"]),
             ("stma/server/monitor.py", ["Monitor"]))


def s_architecture():
    H("5. System Architecture (at least two computers)", 1)
    J("Figure 1 outlines how the system is deployed across separate machines. Computer 1 hosts the "
      "STMA server along with its SQLite database and encrypted document storage. Computers 2 and "
      "3 run the Student and Evaluator clients, while the Sysadmin console can run either on "
      "computer 1 or on a separate machine. All nodes talk over a regular TCP/IP network (LAN, "
      "Wi-Fi, or a virtual network between VMs). Clients only need to know computer 1's IP address, "
      "and TCP port 5050 needs to be open in the server's firewall.")
    figure(DIAG / "architecture.png", "STMA deployment on separate computers", 15.5)
    H("5.1 Protocol layers", 2)
    J("Every request moves through three nested security layers, shown in Figure 2. On the "
      "outside, the **transport layer** encrypts and authenticates all traffic between a client "
      "and the server. Inside that sits the **end-to-end layer**, which protects chat text and "
      "uploaded files between two clients so the server can forward them without being able to "
      "read them. At the innermost layer, the **signed package** holds the RSA-PSS signature and "
      "the version of the signing key that produced it.")
    figure(DIAG / "envelope.png", "Nesting of the security layers", 16)
    code_ref(("stma/common/protocol.py", ["SecureChannel"]),
             ("stma/common/e2e.py", ["seal_message", "seal_document"]))
    H("5.2 Secure transport handshake", 2)
    J("Whenever a client opens a TCP connection, it starts with the handshake in Figure 3. First, "
      "the client checks the server's public key against its local pin file (`known_servers.json`) "
      "and verifies the signed server key chain. Once the key is trusted, the client generates a "
      "random 40-byte master secret, wraps it with RSA-OAEP, and sends it to the server. Both "
      "sides then derive the session's DES transport key and HMAC key from that master secret and "
      "the two handshake nonces. Receiving a valid encrypted `HANDSHAKE_OK` frame proves the "
      "server holds the matching private key. On the server side, the handshake socket times out "
      "after 30 seconds; if a user takes longer than that to inspect the fingerprint on first "
      "contact, the client simply reconnects right away using the key it just pinned.")
    figure(DIAG / "sequence_handshake.png", "Transport handshake and login", 14.5)
    code_ref(("stma/client/connection.py", ["connect", "_check_server_key", "verify_server_chain"]),
             ("stma/server/server.py", ["_handshake"]),
             ("stma/common/protocol.py", ["derive_transport_keys"]))
    H("5.3 Request and event types", 2)
    table(["Direction", "Types"], [
        ["Client → Server (before login)", "`REGISTER`, `LOGIN`, `PING`"],
        ["Client → Server (Student/Evaluator)", "`LIST_PEERS`, `GET_KEYS`, `ROTATE_KEYS`, "
         "`OPEN_SESSION`, `GET_SESSIONS`, `SEND_MESSAGE`, `SEND_DOCUMENT`, `FETCH_DOCUMENT`, "
         "`HISTORY`, `LOGOUT`"],
        ["Client → Server (Sysadmin)", "`ADMIN_STATS`, `ADMIN_USERS`, `ADMIN_LOGS`, "
         "`ADMIN_VERIFY_LOG`, `ADMIN_KEYS`, `ADMIN_STORAGE`, `ADMIN_APPROVE`, `ADMIN_LOCK`, "
         "`ADMIN_KICK`, "
         "`ADMIN_FORCE_ROTATE`, `ADMIN_ROTATE_SERVER_KEY`"],
        ["Server → Client (push events)", "`SESSION_KEY`, `MESSAGE`, `DOCUMENT`, "
         "`KEYS_ROTATED`, `PRESENCE`, `FORCE_ROTATE`, `KICKED`"],
    ], widths=[5, 11.5], caption="Protocol messages")
    code_ref(("stma/server/server.py", ["_dispatch", "h_open_session", "h_send_document"]))


def s_database():
    H("6. Database Structure", 1)
    J("Server state is stored in a single SQLite database (`stma.db`) running in WAL journal mode "
      "with foreign-key constraints turned on [14]. Figure 4 shows the table layout and "
      "relationships. Rather than stuffing large binary blobs into SQLite, uploaded documents are "
      "written straight to disk under `storage/` as the exact DES ciphertext received from the "
      "client, while the `documents` table tracks the file path, IV, byte size, and ciphertext "
      "SHA-256 hash.")
    figure(DIAG / "er_diagram.png", "Entity-relationship diagram of the STMA database", 15)
    table(["Table", "Purpose", "Security-relevant columns"], [
        ["users", "Accounts of students, evaluators and sysadmins", "pwd_hash + salt + "
         "iterations (PBKDF2), approved, locked, failed_attempts"],
        ["public_keys", "Versioned public keys of each client", "enc_pem, sig_pem, record_sig "
         "(rotation chain), registered_at / expires_at, status"],
        ["chat_sessions", "DES session keys between two users", "wrapped_initiator / "
         "wrapped_responder (RSA-OAEP), signature (RSA-PSS), key versions, active"],
        ["messages", "Encrypted chat messages", "iv, ciphertext (DES-CBC); delivered flag"],
        ["documents", "Metadata of encrypted documents", "storage_path, iv, size, ct_sha256, "
         "doc_type, delivered"],
        ["audit_log", "Tamper-evident event log", "prev_hash, hash = HMAC-SHA256(K_audit, prev_hash ‖ entry)"],
    ], widths=[2.8, 5.2, 8.5], caption="Database tables")
    J("Because private keys and raw DES session keys never leave the client machines, none of "
      "them ever end up in `stma.db`. To double-check this in code, the integration test "
      "`test_server_stores_only_ciphertext` scans both the SQLite file and the `storage/` folder "
      "after a full exchange and confirms that no message text, document body, original filename, "
      "or password appears anywhere on disk.")
    code_ref(("stma/server/database.py", ["Database", "add_session", "add_document"]),
             ("stma/tests/test_integration.py", ["test_server_stores_only_ciphertext"]))


def s_actors():
    H("7. Implementation of the Actors: Sysadmin and Client", 1)
    H("7.1 Client (Student and Evaluator)", 2)
    J("Students and Evaluators run the exact same client executable; the role picked during "
      "registration determines what actions are allowed, and the server enforces those limits on "
      "every request. The Tkinter interface (`gui.py`) stays thin on purpose and delegates all "
      "networking and crypto to the headless `ClientCore` class (`core.py`). Inside the main "
      "window, users see a contact list showing only the opposite role (along with online "
      "indicators and unread counts), a chat pane that prints a ✔/✖ signature status under each "
      "message, a **Documents** tab for uploading and verifying reports, a **Security log** tab "
      "listing cryptographic events as they happen, and a **Keys** tab showing local and peer "
      "fingerprints. The top bar also displays the current RSA key version and a live countdown "
      "to the next automatic rotation.")
    table(["Capability", "Student", "Evaluator", "Sysadmin"], [
        ["Chat with the opposite role", "✔", "✔", "–"],
        ["Upload Summer Training Report", "✔", "✖ (rejected by server)", "–"],
        ["Upload Evaluation Report", "✖ (rejected by server)", "✔", "–"],
        ["Decrypt / verify received documents", "✔", "✔", "✖ (no keys)"],
        ["Rotate own RSA keys", "✔", "✔", "–"],
        ["Monitoring, users, audit log, storage", "✖", "✖", "✔"],
        ["Approve Evaluator accounts", "✖", "✖", "✔"],
        ["Lock / kick users, force rotation", "✖", "✖", "✔"],
    ], widths=[6.5, 3.3, 3.3, 3.4], caption="Permission matrix (enforced by the server)")
    code_ref(("stma/client/gui.py", ["LoginFrame", "RegisterDialog", "MainFrame"]),
             ("stma/client/core.py", ["register", "login", "send_document", "fetch_document"]))
    H("7.2 Sysadmin", 2)
    J("The Sysadmin account has to be created directly on the server computer (either through the "
      "first-run prompt or via `--create-admin`). Nobody can register as a Sysadmin over the "
      "network, and the regular client refuses Sysadmin logins. The admin console "
      "(`admin_console.py`) polls the server every two seconds and organizes its views into six "
      "tabs: **Overview** (uptime, online count, CPU/RAM metrics and live chart, message/document "
      "totals, sessions, logins, rotations, security alerts, and network bytes), **Connections**, "
      "**Users** (approve, lock, unlock, kick, or force an RSA key rotation), **Keys** (the "
      "server's own key chain plus every client's key history), **Encrypted storage** (file sizes, "
      "SHA-256 hashes, and the opening bytes of ciphertext only), and **Audit log** (colour-coded "
      "events with a *Verify log integrity* check). Even with full admin access, the Sysadmin "
      "cannot read any user chat or document.")
    J("Since anyone on the network can send a `REGISTER` request, new **Evaluator** accounts "
      "start in a *pending* state. Until the Sysadmin selects the account under **Users** and "
      "clicks **Approve account**, the evaluator cannot log in, students do not see them, and no "
      "chat session can be opened with them. Student accounts, on the other hand, become active "
      "right away.")
    code_ref(("stma/admin/admin_console.py", ["Dashboard", "approve", "verify_log"]),
             ("stma/server/server.py", ["h_admin_stats", "h_admin_approve", "h_admin_lock"]))


def s_datastructures():
    H("8. Data Structures for the Secure Implementation", 1)
    H("8.1 Transport frame (SecureChannel)", 2)
    code_block("+--------+-------+-------+-------+-------------------+----------------------+\n"
               "| length |  dir  |  seq  |  IV   | HMAC-SHA256 (32B) | C = DES-CBC(K, JSON) |\n"
               "|  4 B   |  1 B  |  8 B  |  8 B  | over dir|seq|IV|C | multiple of 8 bytes  |\n"
               "+--------+-------+-------+-------+-------------------+----------------------+")
    J("Each `SecureChannel` instance holds `des_key`, `mac_key`, separate send and receive "
      "sequence numbers, the expected direction byte, and a lock to serialize outgoing writes.")
    code_ref(("stma/common/protocol.py", ["SecureChannel", "send", "recv"]))
    H("8.2 Public-key record (key directory)", 2)
    code_block('record = {"username": "alice", "version": 3,\n'
               '          "enc_pem": "-----BEGIN PUBLIC KEY----- ...",   # RSA-OAEP key\n'
               '          "sig_pem": "-----BEGIN PUBLIC KEY----- ...",   # RSA-PSS key\n'
               '          "created_at": 1795700000.0}\n'
               'record_sig = RSA-PSS(SK_sig[version-1], canonical_json(record))   # v1: self-signed')
    code_ref(("stma/common/e2e.py", ["key_record", "sign_key_record", "verify_key_record"]))
    H("8.3 Session statement and session row", 2)
    code_block('statement = canonical_json({"session_id": UUID, "initiator": "alice",\n'
               '    "responder": "drsmith", "created_at": t,\n'
               '    "wk_initiator_sha256": SHA256(W_A), "wk_responder_sha256": SHA256(W_B),\n'
               '    "ver_initiator": 3, "ver_responder": 2})\n'
               'signature = RSA-PSS(SK_sig_alice_v3, statement)\n'
               'W_A = RSA-OAEP(PK_enc_alice_v3, K)     W_B = RSA-OAEP(PK_enc_drsmith_v2, K)')
    code_ref(("stma/common/e2e.py", ["session_statement"]),
             ("stma/server/database.py", ["add_session"]))
    H("8.4 Signed message and document packages", 2)
    code_block('inner   = {"kind": "chat", "sender", "receiver", "session_id", "ts", "text"}\n'
               'inner   = {"kind": "document", "sender", "receiver", "session_id", "ts",\n'
               '           "doc_type", "filename", "size", "sha256"}\n'
               'package = canonical_json({"h": inner, "sig": RSA-PSS(SK_sig, inner), "sig_ver": v})\n'
               'document package = len(header) [4 B] | header | file bytes\n'
               '(iv, C) = DES-CBC(K_session, package)          -> only (iv, C) reaches the server')
    code_ref(("stma/common/e2e.py", ["seal_message", "open_message", "seal_document",
                                     "open_document"]))
    H("8.5 Client-side structures", 2)
    table(["Structure", "Content"], [
        ["`KeyStore` (keys/meta.json, v<n>_enc.pem, v<n>_sig.pem)", "Private keys of every "
         "version, PKCS#8 encrypted with scrypt + AES-128-CBC; current version"],
        ["`PeerKey` (dataclass)", "version, enc_pem, sig_pem, registered_at, expires_at, status "
         "– verified public keys of a peer"],
        ["`ActiveSession` (dataclass)", "session_id, peer, DES key, own and peer key versions, "
         "creation time"],
        ["`_session_keys` dict", "session_id → unwrapped DES key (cache, memory only)"],
        ["`known_servers.json`", "Pinned server public key per host:port (TOFU)"],
        ["`trusted_peers.json`", "Pinned fingerprints of every verified key version of each peer"],
        ["`_pending` dict of `queue.Queue`", "Request id → waiting caller (request/response "
         "matching)"],
    ], widths=[6.5, 10], caption="Client data structures")
    code_ref(("stma/client/keystore.py", ["KeyStore"]),
             ("stma/client/core.py", ["PeerKey", "ActiveSession"]))
    H("8.6 Server-side structures", 2)
    table(["Structure", "Content"], [
        ["`_online` dict", "username → `ClientHandler` (thread, channel, user row, IP)"],
        ["`ServerKeyManager.chain`", "List of {version, pem, created_at, prev_sig}; private keys "
         "in `keys/server_v<n>.pem`"],
        ["`Monitor.counters`", "connections, logins ok/failed, messages, documents, sessions, "
         "rotations, security violations, bytes in/out"],
        ["`LoginThrottle._state`", "(username, address) → (attempts, blocked until); memory "
         "only"],
        ["Audit entry", "ts, event, username, ip, details, prev_hash, hash"],
        ["`keys/audit.key`, `keys/audit.head`", "HMAC key of the audit chain and its newest "
         "hash, kept outside the database"],
    ], widths=[5, 11.5], caption="Server data structures")
    code_ref(("stma/server/server.py", ["STMAServer", "register", "push_to"]),
             ("stma/server/throttle.py", ["LoginThrottle"]),
             ("stma/server/server_keys.py", ["ServerKeyManager"]),
             ("stma/server/audit.py", ["AuditLog"]))


def s_algorithms():
    H("9. Algorithms for the Secure Implementation", 1)
    H("9.1 Registration and login", 2)
    code_block("REGISTER (client):\n"
               "  (SKenc, PKenc) <- RSA_Generate(2048);  (SKsig, PKsig) <- RSA_Generate(2048)\n"
               "  rec <- {username, version=1, PKenc, PKsig, created_at}\n"
               "  send REGISTER(username, password, role, rec, PSS_Sign(SKsig, rec))\n"
               "  on OK: store SKenc, SKsig encrypted with password (scrypt+AES)  -> keystore v1\n"
               "REGISTER (server):\n"
               "  validate username/password/role; key size >= 2048; PKenc != PKsig\n"
               "  require PSS_Verify(rec.PKsig, rec, sig)          # proof of possession\n"
               "  (h, salt) <- PBKDF2_SHA256(password, random salt, 200000); store user + key v1\n"
               "  approved <- (role != evaluator)      # the Sysadmin approves evaluators\n"
               "LOGIN (server):\n"
               "  if user unknown: compute dummy PBKDF2 (timing); fail with generic message\n"
               "  if locked (by the Sysadmin): refuse\n"
               "  attempts[user, address] += 1;  if this address is blocked: refuse\n"
               "  if not ConstantTimeEqual(PBKDF2(password, salt), h):\n"
               "       failed += 1; if attempts >= 5: block address for LOCKOUT_SECONDS; fail\n"
               "  attempts[user, address] <- 0                # correct password\n"
               "  if not approved: refuse              # told only after a correct password\n"
               "  failed <- 0; return role, key version, key age, must_rotate = age >= MAX_KEY_AGE")
    code_ref(("stma/client/core.py", ["register", "login"]),
             ("stma/server/server.py", ["h_register", "h_login"]),
             ("stma/server/throttle.py", ["attempt", "clear"]))
    H("9.2 DES session-key establishment", 2)
    code_block("ENSURE_SESSION(peer):\n"
               "  if active session with peer, younger than SESSION_KEY_LIFETIME and created with my\n"
               "     current key version: return it\n"
               "  keys <- VERIFY_KEY_CHAIN(GET_KEYS(peer)); P <- keys[latest]\n"
               "  K <- random 8 bytes with odd parity                     # DES key\n"
               "  W_self <- OAEP_Encrypt(my PKenc, K); W_peer <- OAEP_Encrypt(P.PKenc, K)\n"
               "  sigma <- PSS_Sign(my SKsig, statement(id, me, peer, t, W_self, W_peer, versions))\n"
               "  send OPEN_SESSION; server checks versions are current and verifies sigma,\n"
               "  stores the row, deactivates older sessions of the pair, pushes SESSION_KEY to peer\n"
               "RECEIVE SESSION_KEY (peer):\n"
               "  verify sigma with the initiator's PKsig of version sig_ver;  K <- OAEP_Decrypt(SKenc, W)")
    code_ref(("stma/client/core.py", ["_ensure_session", "_session_key"]),
             ("stma/server/server.py", ["h_open_session"]))
    H("9.3 Sending and receiving a document", 2)
    figure(DIAG / "sequence_document.png", "Document submission, signing and verification", 14)
    code_block("SEND_DOCUMENT(peer, file):\n"
               "  S <- ENSURE_SESSION(peer)\n"
               "  inner <- {sender, receiver, S.id, ts, doc_type, filename, size, SHA256(file)}\n"
               "  pkg <- len(hdr) | hdr={inner, PSS_Sign(SKsig, inner), key version} | file\n"
               "  (iv, C) <- DES_CBC_Encrypt(S.K, pkg);  send SEND_DOCUMENT(S.id, doc_type, iv, C)\n"
               "  if server says 'session expired' (a key was rotated): drop S and retry once\n"
               "RECEIVE_DOCUMENT(id):\n"
               "  (iv, C) <- FETCH_DOCUMENT(id)     # server first checks SHA256(C) = stored hash\n"
               "  K <- unwrap session key (my private key of the version used)\n"
               "  hdr, sigma, v, file <- DES_CBC_Decrypt(K, iv, C)\n"
               "  check SHA256(file) = hdr.sha256 and size; sender/receiver/session match server data\n"
               "  check key v of sender was valid at the server timestamp (registered <= ts <= expired)\n"
               "  accept only if PSS_Verify(PKsig_sender[v], hdr, sigma)")
    code_ref(("stma/client/core.py", ["send_document", "fetch_document", "_check_signed"]),
             ("stma/server/server.py", ["h_send_document", "h_fetch_document"]))
    H("9.4 Periodic RSA key rotation", 2)
    J("Following NIST key-management guidelines [8], each RSA key pair is only used for a "
      "bounded cryptoperiod before being replaced by a newly signed version.")
    figure(DIAG / "key_rotation.png", "RSA key rotation chain", 16)
    code_block("CLIENT rotation thread (every 2 s):\n"
               "  if now - key_birth >= ROTATION_INTERVAL  or  server pushes FORCE_ROTATE:\n"
               "     generate new (SKenc', PKenc'), (SKsig', PKsig'); v' <- v + 1\n"
               "     rec <- {username, v', PKenc', PKsig', created_at}\n"
               "     sig <- PSS_Sign(SKsig[v], rec)              # signed with the OLD signing key\n"
               "     keystore.write(v'); send ROTATE_KEYS(rec, sig); keystore.current <- v'\n"
               "     forget active sessions (new DES keys will be negotiated)\n"
               "SERVER on ROTATE_KEYS:\n"
               "  require rec.version = current + 1 and PSS_Verify(PKsig[current], rec, sig)\n"
               "  store v', set expires_at of v, deactivate the user's sessions, push KEYS_ROTATED\n"
               "SERVER maintenance thread (every 10 s):\n"
               "  rotate own key after SERVER_KEY_ROTATION_INTERVAL (new key signed by old key)\n"
               "  push FORCE_ROTATE to any online client whose key is older than MAX_KEY_AGE\n"
               "VERIFY_KEY_CHAIN(peer, keys):\n"
               "  require keys[1] self-signed; for n >= 2 require PSS_Verify(keys[n-1].PKsig, rec_n, sig_n)\n"
               "  compare every version's fingerprint with trusted_peers.json (pin on first use)")
    code_ref(("stma/client/core.py", ["rotate_keys", "peer_keys"]),
             ("stma/server/server.py", ["h_rotate_keys", "_maintenance_loop"]),
             ("stma/server/server_keys.py", ["rotate"]))
    H("9.5 Audit-log hash chain", 2)
    code_block("LOG(event): prev <- head file (64 zeros for an empty log)\n"
               "            h <- HMAC_SHA256(K_audit, prev || canonical_json(ts, event, user, ip, details))\n"
               "            store row(prev, h);  head file <- h\n"
               "VERIFY:     recompute every h in order; first mismatch = tampered entry id\n"
               "            last h must equal the head file, otherwise newest entries were deleted")
    J("Both the HMAC key and the latest chain head are stored as separate files on the server "
      "rather than inside SQLite. As a result, someone who only gets write access to the database "
      "cannot forge a valid chain or silently delete recent rows. Of course, an attacker who has "
      "full control over the server's filesystem as well falls outside this protection.")
    code_ref(("stma/server/audit.py", ["log", "verify_chain", "_recover_head"]))


def s_code(stats):
    H("10. Description of the Code Developed", 1)
    J("Overall, the project comes to roughly {total} lines of Python across {files} modules. The "
      "full, commented source code is included at the end of this report: Appendix 1 covers the "
      "common modules, Appendix 2 the server, Appendix 3 the client, Appendix 4 the Sysadmin "
      "console, and Appendix 5 the test suite. Below is a walkthrough of the main pieces in each "
      "part.".format(**stats))

    H("10.1 Common modules", 2)
    J("`config.py` holds all tunable settings, `crypto_utils.py` wraps PyCryptodome, and `e2e.py` "
      "builds the signed message and document packages using `canonical_json` so both sides always "
      "sign the exact same byte sequence. The encrypted transport lives in `protocol.py`. Inside "
      "`SecureChannel.recv`, the order of checks is deliberate: it validates the HMAC **before** "
      "decrypting or parsing anything, then checks the direction byte (to stop reflection) and "
      "sequence number (to stop replays), and only then decrypts the payload.")
    excerpt("stma/common/protocol.py", "SecureChannel.recv", "Receiving a protected frame")

    H("10.2 Server", 2)
    J("`STMAServer` listens for incoming sockets and tracks online users, spawning a "
      "`ClientHandler` thread for each connection. After finishing the handshake, the handler "
      "loops over incoming requests and routes them via `_dispatch` (for example, `SEND_MESSAGE` "
      "maps directly to `h_send_message`). Putting the dispatch in one place makes authorization "
      "harder to miss: only `REGISTER`, `LOGIN`, and `PING` are allowed before login, and any "
      "`ADMIN_` request requires the Sysadmin role. Expected rejections raise `RequestError`, "
      "whereas malformed frames or crypto errors drop the socket immediately and log a protocol "
      "violation. Each handler also verifies that the caller actually belongs to the session or "
      "document being accessed.")
    excerpt("stma/server/server.py", "ClientHandler._dispatch",
            "Request dispatch and authorisation")

    H("10.3 Client", 2)
    J("All client behavior lives inside `ClientCore` with zero GUI dependencies, which allowed "
      "both the desktop app and the automated tests to share the exact same "
      "code path. `Connection` manages the socket and matches replies to pending requests, while "
      "`KeyStore` keeps the password-encrypted private keys on disk. Whenever a chat message or "
      "document comes in, `_check_signed` verifies that the sender, receiver, and session match "
      "what the server reported, that the sender's signing key was valid at the server's "
      "timestamp, and that the RSA-PSS signature itself holds.")
    excerpt("stma/client/core.py", "ClientCore._check_signed", "Verifying a received item")

    H("10.4 Sysadmin console", 2)
    J("Rather than reading SQLite or server files directly, the Sysadmin console connects over "
      "the same encrypted TCP protocol as any other client, logs in with Sysadmin credentials, "
      "and issues `ADMIN_` requests. Background worker threads poll for fresh metrics and new "
      "audit entries every two seconds.")
    excerpt("stma/admin/admin_console.py", "Dashboard._req", "One asynchronous admin request")
    excerpt("stma/admin/admin_console.py", "Dashboard.poll_stats", "Periodic monitoring")

    H("10.5 Summary of modules", 2)
    table(["Module (Appendix)", "Lines", "Main classes / functions"], [
        [f"`{m}` ({a})", str(stats['lines'].get(m, '')), d] for m, a, d in [
            ("stma/common/crypto_utils.py", "A1", "`generate_des_key`, `des_encrypt`, "
             "`des_decrypt`, `generate_rsa_keypair`, `rsa_wrap`, `rsa_unwrap`, `sign`, `verify`, "
             "`fingerprint`, `hash_password`, `verify_password`"),
            ("stma/common/protocol.py", "A1", "`send_frame`, `recv_frame`, "
             "`derive_transport_keys`, class `SecureChannel` (`send`, `recv`)"),
            ("stma/common/e2e.py", "A1", "`key_record`, `sign_key_record`, `verify_key_record`, "
             "`session_statement`, `seal_message`, `open_message`, `seal_document`, "
             "`open_document`, `verify_inner`"),
            ("stma/server/server.py", "A2", "`STMAServer` (start, accept loop, maintenance loop, "
             "online registry, push/kick); `ClientHandler` (`_handshake`, `_dispatch`, one "
             "`h_<request>` method per request type)"),
            ("stma/server/database.py", "A2", "class `Database` – schema and all SQL access"),
            ("stma/server/audit.py", "A2", "class `AuditLog` (`log`, `entries`, `verify_chain`)"),
            ("stma/server/throttle.py", "A2", "class `LoginThrottle` (`attempt`, `clear`, "
             "`is_blocked`)"),
            ("stma/server/server_keys.py", "A2", "class `ServerKeyManager` (load, rotate, chain)"),
            ("stma/client/connection.py", "A3", "class `Connection` (handshake, server pinning, "
             "`request`, receiver thread), `verify_server_chain`"),
            ("stma/client/keystore.py", "A3", "class `KeyStore` (write, load, set_current, "
             "destroy_version)"),
            ("stma/client/core.py", "A3", "class `ClientCore` (`register`, `login`, "
             "`rotate_keys`, `peer_keys`, `_ensure_session`, `_session_key`, `_check_signed`, "
             "`send_message`, `send_document`, `history`, `fetch_document`, event handling)"),
            ("stma/client/gui.py", "A3", "`LoginFrame`, `RegisterDialog`, `MainFrame`, "
             "`ClientApp`"),
            ("stma/admin/admin_console.py", "A4", "`LoginFrame`, `Dashboard`, `AdminApp`"),
            ("stma/tests/*.py", "A5", f"{len(test_results())} pytest test functions"),
        ]], widths=[5.6, 1.4, 9.5], caption="Main modules and their code", font_size=8.5)
    J("A few implementation choices helped keep the codebase manageable. First, keeping all "
      "cryptography inside `common/` and `client/core.py`, completely separate from the Tkinter files, "
      "meant I could run automated tests against the full client logic without spinning up GUI "
      "windows. Second, because Tkinter is single-threaded, all blocking socket calls run in "
      "background threads and pass their results back through `UiDispatcher` (a queue polled with "
      "`after`). Finally, whenever a security check fails, the app surfaces a specific error "
      "(such as *INVALID digital signature*, *signed with EXPIRED key*, or *stored ciphertext was "
      "modified on the server!*) and records the event in the security or audit log.")


def s_tests():
    H("11. Tests and Results", 1)
    J("I tested the application at four levels: unit tests for the cryptographic primitives, "
      "channel tests simulating active network attacks, server-security tests covering the audit "
      "log and login throttling, and full end-to-end integration tests that spin up a real server "
      "with two clients using **separate data folders** over TCP to mimic separate machines. On "
      "top of the automated suite, I also ran a complete GUI walkthrough and tested the packaged "
      "executables across two physical laptops.")
    H("11.1 Automated tests", 2)
    results = test_results()
    descr = {
        "test_des_roundtrip_and_random_iv": "DES encrypt/decrypt; same plaintext gives different ciphertext",
        "test_des_key_has_odd_parity": "Generated DES keys have correct parity bits",
        "test_des_matches_reference_implementation": "CBC + PKCS#7 output matches raw DES",
        "test_des_wrong_key_fails": "Decryption with a wrong key is rejected",
        "test_rsa_oaep_wrap_unwrap": "DES key wrapped with RSA-OAEP; other key cannot unwrap",
        "test_rsa_pss_signature": "Signature valid; changed data or other key rejected",
        "test_private_key_export_is_password_protected": "Private key file encrypted; wrong password fails",
        "test_fingerprint_stable": "Fingerprints are stable and distinct",
        "test_password_hashing": "PBKDF2 hashing is salted and verifies correctly",
        "test_message_sign_then_encrypt": "Chat envelope hides text; edited text fails verification",
        "test_document_tamper_detection": "A flipped ciphertext bit is exposed by the signed "
                                          "SHA-256",
        "test_key_record_rotation_chain": "Rotation signature verifies only with the old key",
        "test_roundtrip": "Secure channel delivers messages in order",
        "test_payload_is_encrypted_on_the_wire": "Password not visible in captured frame",
        "test_modified_frame_rejected": "Tampered frame → HMAC failure",
        "test_replay_rejected": "Replayed frame rejected",
        "test_reflection_rejected": "Frame reflected back to its sender rejected",
        "test_wrong_key_rejected": "Frame under another key rejected",
        "test_oversized_frame_rejected": "1 GB length prefix rejected (DoS protection)",
        "test_peers_see_each_other": "Student sees the online evaluator",
        "test_slow_fingerprint_confirmation": "A user who confirms the fingerprint slowly is "
                                              "still connected, without a second question",
        "test_chat_message_end_to_end": "Message arrives decrypted with valid signature",
        "test_document_exchange_and_signature": "Training and evaluation reports exchanged and verified",
        "test_server_stores_only_ciphertext": "DB and storage contain no plaintext, file name or password",
        "test_role_enforcement": "Student cannot upload evaluation report or call admin functions",
        "test_key_rotation_keeps_history_readable": "After both sides rotate, chat continues and old items verify",
        "test_forged_rotation_rejected": "Key rotation signed by attacker key rejected",
        "test_tampered_storage_detected": "Modified stored ciphertext detected by server",
        "test_sysadmin_monitoring_without_content": "Sysadmin statistics, storage view and log verification",
        "test_bruteforce_lockout": "Source address blocked after 5 wrong passwords; Sysadmin "
                                   "can unblock",
        "test_evaluator_needs_sysadmin_approval": "Pending evaluator cannot log in or be contacted; "
                                                  "only the Sysadmin can approve",
        "test_sysadmin_user_actions": "Force rotation, disconnect, lock, unlock and server key "
                                      "rotation work",
        "test_audit_log_tamper_evident": "Edited audit row detected and reported to the "
                                         "Sysadmin",
        "test_audit_detects_deleted_newest_entries": "Deleting the newest audit rows is detected",
        "test_audit_chain_cannot_be_recomputed_without_the_key": "A chain recomputed without the "
                                                                 "key is rejected",
        "test_audit_recovers_from_an_interrupted_write": "Normal restart after an interrupted "
                                                         "write is not reported",
        "test_login_block_is_per_address_and_expires": "Login block affects only the guessing "
                                                       "address and expires",
    }
    rows = [[i + 1, f"{f}", descr.get(t, t), r] for i, (f, t, r) in enumerate(results)]
    table(["#", "File", "Test – what is checked", "Result"], rows, widths=[0.8, 3.2, 10.7, 1.8],
          font_size=8, caption="Automated test results (python -m pytest stma/tests -v)")
    figure(SHOTS / "pytest_terminal.png", f"Output of the automated test-suite: "
           f"{sum(r == 'PASSED' for _, _, r in results)} tests passed (PowerShell window)", 17)
    H("11.2 Demonstration scenario", 2)
    J("To capture the full UI workflow cleanly, I ran the real server and desktop GUIs on one "
      "machine with each account's keys kept in a dedicated demo data directory. "
      "In the walkthrough, two students (`alice`, `bob`) and two evaluators "
      "(`drsmith`, `drlee`) register; the Sysadmin approves `drsmith` while leaving `drlee` "
      "pending; `alice` and `drsmith` exchange chat messages; `alice` uploads her Summer Training "
      "Report and rotates her RSA keys; `drsmith` replies and uploads an Evaluation Report; and "
      "finally an attacker triggers failed logins while a student tries to invoke a Sysadmin "
      "command. The captured screens appear in landscape on the following pages.")
    new_section(landscape=True)

    def shot(name, caption):
        figure(SHOTS / f"{name}.png", caption, 23.5 if name.startswith("admin") else 22.5)

    figure(SHOTS / "server_console_real.png", "Server console (PowerShell): Sysadmin account created, "
           "server started and its key fingerprint shown", 20)
    shot("student_login", "Client login window")
    shot("evaluator_document", "Evaluator: Summer Training Report downloaded, decrypted and "
                               "verified (signature VALID, SHA-256 shown)")
    shot("student_chat", "Student: chat history decrypted, every message signature-verified")
    shot("student_document", "Student: Evaluation Report decrypted and verified")
    shot("student_securitylog", "Student: security log of cryptographic events")
    shot("student_keys", "Student: Keys tab after a manual RSA key rotation")
    shot("admin_overview", "Sysadmin console – server health and traffic")
    shot("admin_connections", "Sysadmin console – connected clients and their addresses")
    shot("admin_users", "Sysadmin console – pending and approved accounts, a temporary login "
                        "block, key versions and ages")
    shot("admin_keys", "Sysadmin console – server key v2 signed by v1, and client key versions")
    shot("admin_storage", "Sysadmin console – the storage contains only DES ciphertext")
    shot("admin_audit", "Sysadmin console – audit log with successful chain verification")

    page_break()
    H("11.3 Security scenarios in the running application", 2)
    J("During the same walkthrough, I intentionally triggered the error and attack cases below "
      "to confirm how the GUI and server respond.")
    figure(SHOTS / "sec_register_pending.png",
           "A new Evaluator account has to wait for approval", 20)
    shot("sec_login_pending", "Login is refused while the account is pending")
    shot("sec_login_blocked", "After five wrong passwords even the correct one is refused from "
                              "that computer")
    shot("sec_tampered_document", "A stored document was changed on the server: the download is "
                                  "refused")
    shot("admin_approve", "The Sysadmin approves the new Evaluator account")
    shot("admin_audit_tampered", "An audit row was edited in the database: verification reports "
                                 "the entry")

    page_break()
    H("11.4 Test on two separate computers", 2)
    done = two_pc_done()
    # never claim the test was run unless its screenshots are there
    if done:
        J("I ran the multi-computer test using the compiled `.exe` files across two physical "
          "machines. **Computer 1** hosted the server, the Evaluator client (`drsmith`), and the "
          "Sysadmin console, while **computer 2** ran only the Student client (`tolgosman`) and "
          "connected over computer 1's Wi-Fi hotspot (server at `192.168.137.1`, student at "
          "`192.168.137.219`). From computer 2, the student registered, sent a chat message, and "
          "uploaded a 6.1 MB Summer Training Report. Back on computer 1, the evaluator replied, "
          "downloaded the report, verified that its signature was valid, and saved the decrypted "
          "file, and its SHA-256 hash matched the signed digest. Both clients also rotated their RSA "
          "keys during the session. Note that the two laptops' system clocks were an hour apart, "
          "which is why the timestamps differ slightly between the screenshots.")
        J("Running the app on real hardware actually caught two client bugs. First, if the user "
          "took more than 30 seconds to compare the server fingerprint on first connection, the "
          "server timed out the handshake socket and dropped the connection. Second, the summary "
          "line under the chat header was not refreshing its message and document counts. I fixed "
          "both issues afterwards and verified the fixes locally with a new automated test and a "
          "live GUI run. Because I only had brief access to the second laptop, I could not retake "
          "the two-computer screenshots, so the images below are from just before those two fixes "
          "and still show the stale counter in the Student and Evaluator windows.")
    else:
        J("Test set-up (screenshots to be added): the server runs on computer 1 and the clients "
          "run on separate computers on the same network (at least computer 2; the Evaluator can "
          "use computer 1 or a third machine), pointing the login window at the server's IP "
          "address with port 5050 open in Windows Firewall.")
    for (name, caption), width in zip(TWO_PC_SHOTS, (24, 21, 22, 22)):
        if (TWO_PC / name).exists():
            figure(TWO_PC / name, caption[0].upper() + caption[1:], width)
        else:
            placeholder(f"INSERT SCREENSHOT {name}: {caption}")
    new_section(landscape=False)
    H("11.5 Security test summary", 2)
    table(["Attack / misuse", "Expected", "Observed", "Checked by"], [
        ["Look for the password in a captured frame", "Only ciphertext", "✔ not found",
         "unit test"],
        ["Modify a frame", "Rejected", "✔ HMAC verification failed", "unit test"],
        ["Replay a frame", "Rejected", "✔ sequence number", "unit test"],
        ["Modify a stored document file", "Download refused", "✔ storage integrity error",
         "test, 11.3"],
        ["Change a signed document", "Detected", "✔ hash mismatch", "unit test"],
        ["Forge a key rotation", "Rejected", "✔ invalid key record signature", "test"],
        ["Student uploads evaluation report", "Rejected", "✔ ACCESS_DENIED in audit log",
         "test"],
        ["Student calls admin function", "Rejected", "✔ sysadmin privileges required", "test"],
        ["Unapproved evaluator logs in", "Rejected", "✔ waiting for approval", "test, 11.3"],
        ["Password guessing", "Address blocked", "✔ blocked after 5 attempts", "test, 11.3"],
        ["Owner logs in while a stranger is blocked", "Allowed", "✔ other address unaffected",
         "unit test"],
        ["Edit an audit row", "Detected", "✔ reported at the edited entry", "test, 11.3"],
        ["Delete the newest audit rows", "Detected", "✔ chain head does not match", "unit test"],
        ["Recompute the audit chain in the database", "Detected", "✔ key not in database",
         "unit test"],
        ["Sysadmin reads documents", "Impossible", "✔ only ciphertext available", "test"],
    ], widths=[5.4, 3.2, 5.4, 2.5], caption="Security tests", font_size=8.5)
    code_ref(("stma/tests/test_protocol.py", []), ("stma/tests/test_integration.py", []),
             ("stma/tests/test_server_security.py", []))


def s_install():
    H("12. Installation and Usage Instructions", 1)
    H("12.1 Requirements", 2)
    bullets(["Windows 10 or Windows 11 on each computer, connected to the same local network.",
             "Either the standalone executables in `dist/` (no Python needed) or Python 3.10+ "
             "with `pip install pycryptodome psutil` (or simply run `install.bat`)."])
    H("12.2 Server computer", 2)
    numbered(["Launch `STMA_Server.exe` (or run `run_server.bat` / `python -m stma.server`).",
              "On the very first start, enter a username and password for the Sysadmin account.",
              "Check the machine's IP address with `ipconfig` and note the server key fingerprint "
              "printed in the console.",
              "Allow incoming TCP port 5050 in Windows Defender Firewall (either click *Allow "
              "access* when Windows prompts, or run "
              "`netsh advfirewall firewall add rule name=\"STMA\" dir=in action=allow "
              "protocol=TCP localport=5050`)."])
    H("12.3 Client computers", 2)
    numbered(["Launch `STMA_Client.exe` (or run `run_client.bat` / `python -m stma.client`).",
              "Type in the server's IP address and port, then click **Register new account…**. "
              "Pick either Student or Evaluator and set a password of at least 8 characters. When "
              "prompted, check that the server fingerprint matches the one on the server console "
              "before accepting it. If you registered as an Evaluator, wait for the Sysadmin to "
              "approve the account in the **Users** tab.",
              "Sign in, select a contact on the left, and start chatting. Students submit their "
              "report with **Upload Summer Training Report…**; evaluators select the incoming file "
              "and click **Download · Decrypt · Verify signature · Save…**, then upload the "
              "**Evaluation Report**.",
              "RSA keys rotate automatically when the header countdown hits zero, or anytime via "
              "**Rotate RSA keys now**. Because private keys stay on the computer where you "
              "registered, always log in from that same machine."])
    H("12.4 Sysadmin", 2)
    J("Launch `STMA_Sysadmin.exe` (or `python -m stma.admin`), enter the server IP address, and "
      "sign in with the Sysadmin account. From the dashboard tabs you can watch live health and "
      "traffic, manage accounts under **Users** (approve, lock, unlock, kick, or force key "
      "rotation), and check log integrity with **Verify log integrity** under **Audit log**.")
    H("12.5 Configuration", 2)
    table(["Environment variable", "Default", "Meaning"], [
        ["STMA_PORT", "5050", "Server TCP port"],
        ["STMA_ROTATION_INTERVAL", "300 s", "Client RSA key rotation period (demo value)"],
        ["STMA_MAX_KEY_AGE", "600 s", "Server forces rotation after this age"],
        ["STMA_SERVER_ROTATION_INTERVAL", "3600 s", "Server RSA key rotation period"],
        ["STMA_SESSION_LIFETIME", "1800 s", "Maximum lifetime of a DES session key"],
        ["STMA_DATA_DIR", "./stma_data", "Folder for database, storage and key stores"],
        ["STMA_LOCKOUT_SECONDS", "300 s", "Block after 5 failed logins from one computer"],
        ["STMA_SERVER_KEY_PASS", "–", "Optional passphrase for the server private key"],
    ], widths=[5.5, 2.5, 8.5], caption="Configuration parameters")
    J("To run the automated test suite, execute `python -m pytest stma/tests -v`. If you need to "
      "rebuild the Windows executables, install PyInstaller (`pip install pyinstaller`) and run "
      "`build_exe.bat`.")


def s_conclusion():
    H("13. Conclusion", 1)
    done = two_pc_done()
    J(("STMA meets all of the goals set out in the term project: Students and Evaluators on "
       "separate computers can chat and exchange" if done else
       "STMA implements the security goals of the term project and is built to run across "
       "separate computers (so far verified using separate data folders on one machine; see "
       "Section 11.4): Students and Evaluators can chat and exchange") +
      " Summer Training Reports and Evaluation Reports that are **DES-encrypted, digitally "
      "signed, and stored DES-encrypted** on the server. Each chat session's **DES key is "
      "exchanged using RSA-OAEP**, and both client and server **RSA keys rotate periodically** "
      "through a signed chain that peers can verify. Meanwhile, the Sysadmin can monitor server "
      "health, traffic, accounts, key versions, and a tamper-evident audit log without ever "
      "having access to plaintext messages or files.")
    J("Alongside the core requirements, I added a few practical defenses that a networked tool "
      "like this needs: an authenticated transport channel with replay protection, server and "
      "peer key pinning, salted PBKDF2 password hashing with per-IP throttling, password-encrypted "
      "local keystores, server-side role enforcement, and an automated suite of "
      f"{len(test_results())} tests covering both normal flows and active-attack cases.")
    H("Limitations and possible improvements", 2)
    J("Like any term project, STMA has several trade-offs that would need attention before real "
      "deployment:")
    bullets(["**DES cipher strength:** DES was required by the assignment, so it is kept here "
             "intentionally. In production, it should be swapped for AES-256-GCM, which is "
             "isolated to `crypto_utils.py`.",
             "**Initial key trust:** Right now, first contact relies on Trust On First Use (TOFU) "
             "with manual fingerprint checks. A university deployment could replace that with "
             "certificates issued by an internal CA.",
             "**Metadata visibility:** While the server never sees message text or document "
             "contents, it still knows who talks to whom, when messages are sent, and how large "
             "the files are.",
             "**Archived history vs. forward secrecy:** Old private keys remain in the encrypted "
             "keystore so users can still open past reports. Calling `KeyStore.destroy_version` "
             "would give stronger forward secrecy, at the cost of losing access to older files.",
             "**Single-machine keystores:** Private keys live only on the computer where a user "
             "registered; adding an encrypted key-export/import flow would let someone move "
             "between machines.",
             "**Full server compromise:** The audit log catches database-only tampering, but "
             "cannot stop an attacker who also controls the server's key files. Shipping the "
             "latest chain head to a second host would close that gap.",
             "**Password hashing and distributed guessing:** Login throttling is tracked per IP "
             "address, so a distributed guessing attack would still need broader rate limiting, "
             "and the PBKDF2 iteration count should be raised for production use [11]."])


def s_references():
    H("References", 1)
    refs = [
        "NIST, FIPS PUB 46-3, *Data Encryption Standard (DES)*, 1999 (withdrawn 2005).",
        "NIST, SP 800-67 Rev. 2, *Recommendation for the Triple Data Encryption Algorithm (TDEA) "
        "Block Cipher*, 2017.",
        "K. Moriarty, B. Kaliski, J. Jonsson, A. Rusch, RFC 8017, *PKCS #1: RSA Cryptography "
        "Specifications Version 2.2*, IETF, 2016.",
        "NIST, FIPS PUB 180-4, *Secure Hash Standard (SHS)*, 2015.",
        "H. Krawczyk, M. Bellare, R. Canetti, RFC 2104, *HMAC: Keyed-Hashing for Message "
        "Authentication*, IETF, 1997.",
        "K. Moriarty, B. Kaliski, A. Rusch, RFC 8018, *PKCS #5: Password-Based Cryptography "
        "Specification Version 2.1*, IETF, 2017.",
        "C. Percival, S. Josefsson, RFC 7914, *The scrypt Password-Based Key Derivation "
        "Function*, IETF, 2016.",
        "NIST, SP 800-57 Part 1 Rev. 5, *Recommendation for Key Management*, 2020.",
        "NIST, SP 800-131A Rev. 2, *Transitioning the Use of Cryptographic Algorithms and Key "
        "Lengths*, 2019.",
        "W. Stallings, *Cryptography and Network Security: Principles and Practice*, 8th ed., "
        "Pearson, 2020.",
        "OWASP, *Password Storage Cheat Sheet*, https://cheatsheetseries.owasp.org",
        "PyCryptodome documentation, https://www.pycryptodome.org",
        "Python 3.12 documentation (socket, threading, sqlite3, tkinter), https://docs.python.org/3/",
        "SQLite documentation, https://www.sqlite.org/docs.html",
        "PyInstaller documentation, https://pyinstaller.org",
        "psutil documentation, https://psutil.readthedocs.io",
    ]
    for i, r in enumerate(refs, 1):
        p = P(f"[{i}] {r}", space_after=3)
        p.paragraph_format.left_indent = Cm(0.8)
        p.paragraph_format.first_line_indent = Cm(-0.8)


def appendices():
    for number, (title, files) in enumerate(APPENDICES, 1):
        page_break()
        H(f"Appendix {number}. {title}", 1)
        for f in files:
            H(f, 3)
            code_block((ROOT / f).read_text("utf-8"), size=7.5, fill="F7F8FB")


def main():
    setup_styles()
    lines = {}
    files = 0
    for p in (ROOT / "stma").rglob("*.py"):
        n = len(p.read_text("utf-8").splitlines())
        lines[p.relative_to(ROOT).as_posix()] = n
        files += 1 if n else 0
    stats = {"total": f"{sum(lines.values()):,}".replace(",", " "), "files": files,
             "lines": lines}
    lines["stma/tests/*.py"] = sum(v for k, v in lines.items() if k.startswith("stma/tests/"))

    cover()
    setup_header_footer(doc.sections[0])
    outline()
    s_problem()
    s_description()
    s_tools()
    s_implementation()
    s_architecture()
    s_database()
    s_actors()
    s_datastructures()
    s_algorithms()
    s_code(stats)
    s_tests()
    s_install()
    s_conclusion()
    s_references()
    body = "\n".join(e.text or "" for e in doc.element.body.iter(qn("w:t")))
    cited = {int(n) for n in re.findall(r"\[(\d{1,2})\]", body.split("\nReferences\n")[0])}
    listed = set(range(1, 17))
    if listed - cited:
        raise ValueError(f"references never cited in the text: {sorted(listed - cited)}")
    missing = [f for f in (ROOT / "stma").rglob("*.py")
               if f.stat().st_size and f.name != "__init__.py"
               and not any(f.relative_to(ROOT).as_posix() in files for _, files in APPENDICES)]
    if missing:
        raise ValueError(f"source files missing from the appendices: {missing}")
    appendices()
    doc.save(OUT)
    print("saved", OUT)


if __name__ == "__main__":
    main()

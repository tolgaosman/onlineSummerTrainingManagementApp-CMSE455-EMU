"""Builds report/STMA_Report.docx (the CMPE455/CMSE456 term-project report).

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
OUT = REPORT / "STMA_Report.docx"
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
    J("The task is to develop an on-line **Summer Training Management Application (STMA)** that "
      "runs on **at least two separate computers** and lets its clients – **Students** and "
      "**Evaluators** – chat with each other and exchange files. STMA has two actors: the "
      "**Sysadmin**, who is responsible for monitoring the STMA server, and the **Client**, who "
      "is either a Student or an Evaluator.")
    J("Clients communicate using **DES-encrypted and digitally signed documents** – a student "
      "sends a Summer Training Report, an evaluator sends an Evaluation Report – and these "
      "documents are **stored DES-encrypted**. The **DES session secret key is exchanged using RSA "
      "encryption**, and the **RSA keys are periodically updated**.")
    J("The application must therefore guarantee:")
    bullets(["**Confidentiality** – reports, grades and chat messages can be read only by the "
             "student and the evaluator involved; not by an eavesdropper on the network, not by "
             "someone who steals the server database and not by the Sysadmin.",
             "**Integrity and authenticity** – a receiver can prove who wrote a document and that "
             "it was not altered (e.g. a student cannot forge an evaluation report, an evaluator "
             "cannot deny having sent one).",
             "**Secure key management** – DES keys never travel in clear; RSA key pairs are "
             "rotated periodically and every rotation can be verified.",
             "**Availability and accountability** – the Sysadmin can monitor health, traffic, "
             "users and security events of the server through a tamper-evident audit log."])


def s_description():
    H("2. STMA Detailed Description", 1)
    H("2.1 Overview", 2)
    J("STMA is a client/server system written in Python. A central **STMA server** (computer 1) "
      "authenticates users, publishes their public keys, relays messages and stores encrypted "
      "documents. **Student** and **Evaluator** clients (computers 2 and 3) are Tkinter desktop "
      "applications that perform all end-to-end cryptography locally. A **Sysadmin console** can "
      "run on the server computer or on any other computer of the network.")
    J("The design principle is *the server is not trusted with content*: every chat message and "
      "document is signed by the sender and encrypted with a DES session key that is known only to "
      "the two clients. The server receives the session key only in RSA-wrapped form, so it – and "
      "therefore the Sysadmin or anybody who steals the database – sees nothing but ciphertext.")
    H("2.2 Actors and use cases", 2)
    table(["Actor", "Use cases"], [
        ["Student (Client)", "Register (generates RSA key pairs) · log in · see evaluators and "
         "their online status · chat securely · **upload a Summer Training Report** · download, "
         "decrypt and verify the Evaluation Report · rotate own RSA keys · view security log and "
         "key fingerprints"],
        ["Evaluator (Client)", "Register · wait for Sysadmin approval · log in · see students · chat securely and give "
         "feedback · download, decrypt and **verify the signature of a training report** · "
         "**upload the Evaluation Report** · rotate keys"],
        ["Sysadmin", "Log in to the console · monitor uptime, CPU/RAM, connections and traffic · "
         "view users, failed logins, key versions and key ages · **approve new Evaluator "
         "accounts** · lock/unlock accounts · "
         "disconnect users · force a client key rotation · rotate the server key · browse the "
         "encrypted storage (ciphertext only) · read and verify the hash-chained audit log"],
    ], widths=[3.5, 13], caption="Actors and their use cases")
    H("2.3 Document workflow", 2)
    numbered(["The student finishes the internship, opens STMA, selects the evaluator and chats.",
              "The student clicks **Upload Summer Training Report…** and selects the file. The "
              "client computes SHA-256 of the file, signs a header with RSA-PSS, encrypts the "
              "package with the DES session key and sends the ciphertext.",
              "The server checks the role (only students may upload training reports), stores the "
              "ciphertext in `storage/<uuid>.bin`, records metadata and notifies the evaluator.",
              "The evaluator clicks **Download · Decrypt · Verify signature · Save…**. The client "
              "unwraps the session key with its RSA private key, decrypts the package, checks the "
              "SHA-256 hash and the RSA-PSS signature against the student's public key of the "
              "correct version, and only then lets the evaluator save the decrypted report.",
              "The evaluator reviews the report, gives feedback in the chat and uploads the "
              "**Evaluation Report**, which the student verifies in the same way."])
    H("2.4 Security goals and threat model", 2)
    J("The server computer, the network and other users are all treated as possible attackers. "
      "The countermeasures below follow standard practice for hybrid encryption, signatures and "
      "key management [8], [10].")
    table(["Threat", "Countermeasure in STMA"], [
        ["Eavesdropping on the LAN", "All traffic inside a DES-CBC + HMAC-SHA256 channel; user "
         "content additionally end-to-end DES-encrypted"],
        ["Stolen server database / curious Sysadmin", "Server stores only ciphertext, RSA-wrapped "
         "session keys, public keys and PBKDF2 password hashes"],
        ["Modification of documents (in transit or in storage)", "RSA-PSS signature over the "
         "SHA-256 of the document; HMAC on every frame; SHA-256 of stored ciphertext"],
        ["Forged evaluation report / repudiation", "Signature made with the sender's private "
         "signing key, which never leaves the sender's computer"],
        ["Replay / re-ordering / reflection of frames", "Sequence numbers and direction byte "
         "inside the HMAC"],
        ["Man-in-the-middle with a fake server key", "Server key pinned on first use; later keys "
         "accepted only if signed by the previous key (key chain)"],
        ["Server substitutes a user's public key", "Key v1 pinned on first use, v(n+1) must be "
         "signed by v(n); clients verify the whole chain. A substitution at the very first "
         "contact can only be found by comparing fingerprints"],
        ["Stolen RSA key", "Periodic rotation limits how long a key can sign or receive new "
         "session keys. Old private keys are kept (encrypted) to read the history, so rotation "
         "does not protect archived items if the whole key store and password are stolen"],
        ["Password guessing", "PBKDF2-HMAC-SHA256 with salt; after 5 failures the guessing "
         "computer is blocked for that account for 5 minutes; generic error messages"],
        ["Blocking another user on purpose", "The block is per source address, so the owner can "
         "still log in from their own computer; permanent locks are set only by the Sysadmin"],
        ["Impostor registering as an Evaluator", "A new Evaluator account cannot log in and is "
         "invisible to students until the Sysadmin approves it"],
        ["Privilege abuse", "Server-side role checks (students cannot call Sysadmin functions or "
         "upload evaluation reports)"],
        ["Log tampering", "HMAC hash chain whose key and newest hash are kept outside the "
         "database: edited, deleted or re-computed entries are detected by somebody who can only "
         "write to the database"],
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
        ["Documentation", "python-docx, matplotlib, Pillow", "Report, diagrams and automated "
         "screenshots"],
        ["IDE / VCS", "Visual Studio Code, Git / GitHub", "Development and version control"],
    ], widths=[3.6, 4.4, 8.5], caption="Development tools")
    J("A web server was not needed: STMA uses its own lightweight TCP server, which allows full "
      "control of the security protocol (handshake, framing, MAC, sequence numbers) and keeps the "
      "project easy to deploy on any computer with Python or with the provided executables.")
    H("3.2 Encryption algorithms", 2)
    J("**DES (Data Encryption Standard, FIPS 46-3 [1])** is the symmetric cipher required by the "
      "task. DES is a 16-round Feistel cipher with a 64-bit block and a 64-bit key (56 effective "
      "bits + 8 parity bits). STMA uses DES in **CBC mode** with a fresh random 64-bit IV for "
      "every encryption and **PKCS#7 padding**. Keys are generated by a cryptographically secure "
      "random generator and set to odd parity. DES is used in two places: the end-to-end layer "
      "(DES session key shared by student and evaluator) and the transport layer "
      "(per-connection DES key shared by a client and the server).")
    J("**RSA (PKCS#1 v2.2, RFC 8017 [3])** with 2048-bit moduli is used in two schemes: "
      "**RSA-OAEP with SHA-256** to encrypt (wrap) DES keys, and **RSA-PSS with SHA-256** for "
      "digital signatures. Each user owns **two separate key pairs** (encryption and signing), "
      "which is good practice because the two schemes should not share a key.")
    H("3.3 Hash functions, MAC and key derivation", 2)
    bullets(["**SHA-256 (FIPS 180-4 [4])** – document digests, key fingerprints, storage "
             "integrity, inside PSS/OAEP and HMAC.",
             "**HMAC-SHA256 (RFC 2104 [5])** – integrity and authenticity of every transport "
             "frame (encrypt-then-MAC), derivation of the transport keys and the audit-log "
             "chain.",
             "**PBKDF2-HMAC-SHA256 (RFC 8018 [6])** – password storage with a 16-byte random "
             "salt and 200 000 iterations; constant-time comparison. Current OWASP advice is a "
             "higher iteration count [11]; it can be raised with `STMA_PBKDF2_ITERATIONS`.",
             "**scrypt [7] + AES-128-CBC (PKCS#8)** – encryption of private keys at rest on the "
             "client computers, protected by the user's password."])
    code_ref(("stma/common/crypto_utils.py", ["hash_password", "private_pem", "hmac_sha256"]))
    H("3.4 Distributed-system organisation and communication", 2)
    J("STMA follows the client/server model. The server accepts TCP connections on port 5050 "
      "(configurable) and starts one thread per connection. Messages are JSON objects carried in "
      "length-prefixed frames. Every client request contains a request identifier (`rid`) and "
      "gets exactly one response; the server can also **push events** (new message, new "
      "document, session key, key rotation, presence, forced rotation, disconnect) to online "
      "clients. On the client side a receiver thread matches responses to waiting requests and "
      "hands events to an event-worker thread, so the GUI never blocks.")
    H("3.5 Security and synchronisation tools", 2)
    bullets(["Secure transport handshake with server key pinning and key-chain verification.",
             "End-to-end sign-then-encrypt envelopes for messages and documents.",
             "Key directory with versioned public keys and signed rotation chain.",
             "Temporary blocking after failed logins, Sysadmin account lock, role-based "
             "authorisation, input validation and size limits.",
             "Keyed hash-chained audit log; SHA-256 integrity check of stored ciphertext.",
             "`threading.RLock` around the SQLite connection, per-channel send locks, "
             "`threading.Event` for clean shutdown, `queue.Queue` for cross-thread hand-over to "
             "the Tkinter main loop."])
    H("3.6 Note on the strength of DES", 2)
    J("DES is required by the assignment and is implemented exactly. However, its 56-bit key is "
      "too short for modern use: exhaustive key search has been practical since 1998, and NIST "
      "withdrew FIPS 46-3 in 2005 [1] and has since restricted even Triple DES [2], [9]. "
      "STMA limits the impact by using a **new random DES key per "
      "chat session and per connection**, by re-keying after every RSA rotation and after "
      "`SESSION_KEY_LIFETIME`, and by protecting integrity with RSA-PSS and HMAC-SHA256 instead "
      "of relying on DES. Because all DES calls are isolated in `crypto_utils.des_encrypt/"
      "des_decrypt`, replacing DES with AES-256-GCM in a production system would be a "
      "one-module change.")


def s_implementation():
    H("4. Implementation of STMA in Python / Windows", 1)
    J("STMA was developed and tested with **Python 3.12 on Windows 11 Pro** [13]. It uses "
      "cross-platform modules, but it has not been tested on Linux or macOS.")
    H("4.1 Package structure", 2)
    J("The source code is one Python package `stma` with four sub-packages (Table 4). The full "
      "listings are in Appendices 1–5.")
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
    J("The three programs are separate Windows processes. Blocking work (network input, key "
      "generation, password hashing) is spread over threads (Table 5) so that one slow client "
      "or one long calculation does not stop the others.")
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
    J("The receiver thread of a client must never wait: handling an event may need a new request "
      "to the server, whose answer only the receiver can read. Events are therefore put into a "
      "queue and processed by a second thread. Tkinter may be used only from its main thread, so "
      "worker threads hand their results to `UiDispatcher`, which polls a queue with `after`.")
    excerpt("stma/client/ui_common.py", "UiDispatcher.run",
            "Running blocking work outside the Tk main thread")
    code_ref(("stma/server/server.py", ["start", "_accept_loop", "_maintenance_loop"]),
             ("stma/client/connection.py", ["_receiver", "request"]),
             ("stma/client/core.py", ["_event_worker", "_rotation_loop"]))

    H("4.3 Network communication with sockets", 2)
    J("The standard `socket` module is used directly. TCP delivers a stream of bytes without "
      "message boundaries, so every frame starts with its length, and the receiver reads "
      "exactly that many bytes. Frames larger than `MAX_FRAME_SIZE` are refused before any "
      "memory is reserved.")
    excerpt("stma/common/protocol.py", "_recv_exact", "Reading an exact number of bytes")
    excerpt("stma/common/protocol.py", "recv_frame", "Reading one length-prefixed frame")

    H("4.4 Using the cryptographic library", 2)
    J("All calls to PyCryptodome [12] are collected in `crypto_utils.py`; the rest of the "
      "program never touches a cipher object directly. The listings show the DES encryption "
      "used for all content, the RSA-OAEP wrapping of a DES key and the RSA-PSS signature.")
    excerpt("stma/common/crypto_utils.py", "des_encrypt", "DES-CBC encryption with a new IV")
    excerpt("stma/common/crypto_utils.py", "rsa_wrap", "Wrapping a DES key with RSA-OAEP")
    excerpt("stma/common/crypto_utils.py", "sign", "RSA-PSS signature")

    H("4.5 Windows-specific points", 2)
    bullets(["**Executables** – PyInstaller [15] builds `STMA_Server.exe` (console), "
             "`STMA_Client.exe` and `STMA_Sysadmin.exe` (windowed) with `build_exe.bat`; they "
             "need no Python installation.",
             "**Start scripts** – the `.bat` files start the GUIs with `pythonw`, which opens no "
             "console window.",
             "**Display scaling** – the GUIs call `SetProcessDpiAwareness` through `ctypes` so "
             "that text stays sharp on high-DPI screens.",
             "**Data folder** – `stma_data` is created next to the executable (or in the project "
             "folder); `STMA_DATA_DIR` changes it. It holds `server/stma.db`, `server/storage/` "
             "and `server/keys/` on the server and `client/<username>/keys/` on a client.",
             "**Firewall** – Windows Defender Firewall must allow incoming TCP port 5050 on the "
             "server computer (section 12.2).",
             "**Health data** – CPU, memory and thread counts come from `psutil` [16]; database "
             "access uses the built-in `sqlite3` module [14]."])
    excerpt("stma/common/config.py", "data_root", "Locating the data folder, also in an .exe")
    code_ref(("stma/client/ui_common.py", ["enable_dpi_awareness"]),
             ("stma/server/monitor.py", ["Monitor"]))


def s_architecture():
    H("5. System Architecture (at least two computers)", 1)
    J("Figure 1 shows the deployment. Computer 1 runs the STMA server with its SQLite database "
      "and encrypted file storage. Computers 2 and 3 run the Student and Evaluator clients. The "
      "Sysadmin console runs on computer 1 or on a fourth computer. All computers communicate "
      "over a TCP/IP network (LAN, Wi-Fi or a virtual network between virtual machines). The "
      "clients only need the IP address of computer 1; port 5050 has to be allowed in the "
      "server's firewall.")
    figure(DIAG / "architecture.png", "STMA deployment on separate computers", 15.5)
    H("5.1 Protocol layers", 2)
    J("A request travels through three nested layers (Figure 2). The **transport layer** protects "
      "the whole conversation between one client and the server. The **end-to-end layer** "
      "protects user content between the two clients; the server can route it but cannot open "
      "it. Inside, the **signed package** carries the RSA-PSS signature and the key version used.")
    figure(DIAG / "envelope.png", "Nesting of the security layers", 16)
    code_ref(("stma/common/protocol.py", ["SecureChannel"]),
             ("stma/common/e2e.py", ["seal_message", "seal_document"]))
    H("5.2 Secure transport handshake", 2)
    J("Every TCP connection starts with the handshake of Figure 3. The client verifies the "
      "server key against its pinned copy (`known_servers.json`) and the signed key chain, sends "
      "a random 40-byte master secret encrypted with RSA-OAEP, and both sides derive the DES "
      "transport key and HMAC key from it and the two nonces. The first encrypted frame "
      "(`HANDSHAKE_OK`) proves that the server owns the private key. The server waits 30 s "
      "for the key exchange; if the user needs longer to compare the fingerprint, the client "
      "connects a second time with the key it has just pinned.")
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
    J("The server uses one SQLite database (`stma.db`, WAL journal mode, foreign keys enabled). "
      "Figure 4 shows the entity-relationship diagram [14]. Document contents are not stored in the "
      "database but as files in `storage/` – each file is exactly the DES ciphertext received "
      "from the client; the database keeps its IV, size and SHA-256.")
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
    J("The server never receives a private user key or a plaintext DES session key, so none "
      "can be stored. The integration test `test_server_stores_only_ciphertext` searches the "
      "database and the storage folder and finds no message text, document content, file name or "
      "password.")
    code_ref(("stma/server/database.py", ["Database", "add_session", "add_document"]),
             ("stma/tests/test_integration.py", ["test_server_stores_only_ciphertext"]))


def s_actors():
    H("7. Implementation of the Actors: Sysadmin and Client", 1)
    H("7.1 Client (Student and Evaluator)", 2)
    J("Both client roles use the same program; the role chosen at registration decides what the "
      "user may do, and the server enforces it. The GUI (`gui.py`) is a thin layer over the "
      "headless `ClientCore` (`core.py`), which performs all cryptographic operations. The main "
      "window has a contact list (only users of the opposite role, with online status and unread "
      "counters), the secure chat with a ✔/✖ verification line under every message, a "
      "**Documents** tab (upload, download-decrypt-verify-save), a **Security log** tab showing "
      "every cryptographic event, and a **Keys** tab showing fingerprints and algorithms. The "
      "header shows the current RSA key version and a countdown to the next automatic rotation.")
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
    J("The Sysadmin account is created on the server computer (on first start or with "
      "`--create-admin`). Sysadmins cannot register through the client and the client refuses "
      "Sysadmin logins. The console (`admin_console.py`) polls the server every two seconds and "
      "has six tabs: **Overview** (uptime, online clients, CPU, RAM, messages, documents, "
      "sessions, logins, rotations, security alerts, traffic and a live CPU/RAM chart), "
      "**Connections**, **Users** (approve, lock, unlock, disconnect, force RSA rotation), "
      "**Keys** "
      "(server key chain and all client key versions), **Encrypted storage** (stored documents "
      "and messages shown only as size, SHA-256 and the first bytes of ciphertext) and **Audit "
      "log** (colour-coded security and key events, and *Verify log integrity*). By design, "
      "the Sysadmin monitors the server but cannot read user content.")
    J("Because anybody who can reach the server may send `REGISTER`, an account created with "
      "the **Evaluator** role stays *pending*: it cannot log in, students do not see it and no "
      "session can be opened with it until the Sysadmin selects it in the **Users** tab and "
      "clicks **Approve account**. Student accounts are usable immediately.")
    code_ref(("stma/admin/admin_console.py", ["Dashboard", "approve", "verify_log"]),
             ("stma/server/server.py", ["h_admin_stats", "h_admin_approve", "h_admin_lock"]))


def s_datastructures():
    H("8. Data Structures for the Secure Implementation", 1)
    H("8.1 Transport frame (SecureChannel)", 2)
    code_block("+--------+-------+-------+-------+-------------------+----------------------+\n"
               "| length |  dir  |  seq  |  IV   | HMAC-SHA256 (32B) | C = DES-CBC(K, JSON) |\n"
               "|  4 B   |  1 B  |  8 B  |  8 B  | over dir|seq|IV|C | multiple of 8 bytes  |\n"
               "+--------+-------+-------+-------+-------------------+----------------------+")
    J("Each `SecureChannel` object keeps `des_key`, `mac_key`, separate send and receive sequence "
      "counters, the expected direction and a send lock.")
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
    J("Each key pair is used only for a limited cryptoperiod, as recommended in key management "
      "guidance [8].")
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
    J("The key and the head are files on the server, not database rows. Somebody who can only "
      "write to the database can therefore neither recompute the chain nor remove entries "
      "unnoticed. Somebody who controls the server's files as well is outside this protection.")
    code_ref(("stma/server/audit.py", ["log", "verify_chain", "_recover_head"]))


def s_code(stats):
    H("10. Description of the Code Developed", 1)
    J("The project contains about {total} lines of Python in {files} modules. The complete, "
      "commented source code is given in the appendices: Appendix 1 – common modules, Appendix 2 "
      "– server, Appendix 3 – client, Appendix 4 – Sysadmin console, Appendix 5 – tests. This "
      "section explains the central parts of each component.".format(**stats))

    H("10.1 Common modules", 2)
    J("`config.py` collects every parameter. `crypto_utils.py` wraps the library. `e2e.py` "
      "builds the signed packages, and both sides use `canonical_json` so that the signed bytes "
      "are identical on every computer. `protocol.py` implements the secure channel. In "
      "`SecureChannel.recv` the order of the checks matters: the HMAC is verified **before** "
      "anything is decrypted or interpreted, then the direction (against reflection) and the "
      "sequence number (against replay), and only then is the frame decrypted.")
    excerpt("stma/common/protocol.py", "SecureChannel.recv", "Receiving a protected frame")

    H("10.2 Server", 2)
    J("`STMAServer` accepts connections and keeps the list of online users. Each connection is a "
      "`ClientHandler` thread that performs the handshake and then reads requests. A request of "
      "type `SEND_MESSAGE` is handled by the method `h_send_message`; `_dispatch` finds it by "
      "name and applies the two general rules in one place: nothing except registration, login "
      "and ping before authentication, and `ADMIN_` requests only for a Sysadmin. A refused "
      "request raises `RequestError`; malformed data closes the connection and is recorded as a "
      "protocol violation. Every handler checks that the user takes part in the session or "
      "document concerned.")
    excerpt("stma/server/server.py", "ClientHandler._dispatch",
            "Request dispatch and authorisation")

    H("10.3 Client", 2)
    J("`ClientCore` contains the complete client logic without any window, so the GUI, the tests "
      "and the screenshot script use the same code. `Connection` matches replies to requests, "
      "`KeyStore` keeps the private keys encrypted on disk. A received message or document is "
      "accepted only after `_check_signed` confirms that it was addressed as the server claims, "
      "that the signing key version was valid at that time and that the signature is correct.")
    excerpt("stma/client/core.py", "ClientCore._check_signed", "Verifying a received item")

    H("10.4 Sysadmin console", 2)
    J("The console is an ordinary client of the server: it logs in with a Sysadmin account and "
      "uses the `ADMIN_` requests, so it has no direct access to the database or to the files. "
      "It asks for statistics and new log entries every two seconds in worker threads.")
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
    J("**Separation of concerns.** All cryptography is in `common/` and `client/core.py`; the "
      "GUIs contain no cryptographic code, which made it possible to test the complete client "
      "logic automatically without a GUI. **Thread safety.** Tkinter is single-threaded, so all "
      "network work runs in background threads and results are delivered to the GUI through "
      "`UiDispatcher` (a queue polled with `after`). **Error handling.** Every failed check "
      "produces a clear message (e.g. *INVALID digital signature*, *signed with EXPIRED key*, "
      "*stored ciphertext was modified on the server!*) and is written to the security or audit "
      "log.")


def s_tests():
    H("11. Tests and Results", 1)
    J("Testing was done on four levels: automated unit tests of the cryptographic building "
      "blocks, of the secure channel against active attacks and of the server's own protections "
      "(audit log, login throttling), and automated end-to-end integration tests that start a real server and two clients with **separate "
      "data folders** (each simulating a separate computer) communicating over TCP. In addition, "
      "the GUIs were exercised in a full demonstration scenario whose screenshots are shown "
      "below.")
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
    figure(SHOTS / "pytest.png", f"Output of the automated test-suite: "
           f"{sum(r == 'PASSED' for _, _, r in results)} tests passed", 16)
    H("11.2 Demonstration scenario", 2)
    J("The scenario was run with the real server process and the real GUIs on one computer, each "
      "user's keys in the demonstration data folder (screenshots were taken automatically by "
      "`report/tools/make_screenshots.py`): two students (alice, bob) and two evaluators "
      "(drsmith, drlee) register; the Sysadmin approves drsmith while drlee stays pending; "
      "alice and drsmith chat; alice uploads her Summer Training Report; alice's RSA keys are "
      "rotated; drsmith replies and uploads an Evaluation Report; an attacker tries four wrong "
      "logins and a student tries to call a Sysadmin function. The pictures follow on the next "
      "pages (landscape).")
    new_section(landscape=True)

    def shot(name, caption):
        figure(SHOTS / f"{name}.png", caption, 23.5 if name.startswith("admin") else 22.5)

    figure(SHOTS / "server_console.png", "Server console: start-up, fingerprint and audit events",
           20)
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
    J("The following situations were provoked on purpose in the same demonstration.")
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
        J("The test was run with the executables on two physical computers. **Computer 1** ran "
          "the server, the Evaluator client (drsmith) and the Sysadmin console; **computer 2** "
          "ran only the Student client (tolgosman) and was connected to computer 1 over its "
          "Wi-Fi hotspot (server address 192.168.137.1, student address 192.168.137.219). The "
          "student registered on computer 2, sent a chat message and uploaded a 6.1 MB document "
          "as the Summer Training Report. On computer 1 the evaluator replied, downloaded the "
          "document, saw a valid signature and saved the decrypted file; its SHA-256 equals the "
          "signed value. Both clients rotated their RSA keys during the test. (The clocks of "
          "the two computers were set one hour apart, so times differ between the pictures.)")
        J("**Faults found and fixed.** The test showed two faults in the client: the first "
          "connection was dropped because confirming the server fingerprint took longer than "
          "the server waited, and the line under the chat title did not update its count of "
          "messages and documents. Both were corrected afterwards and checked on one computer "
          "(a new automated test and a run of the real GUI). The screenshots could not be "
          "taken again, because access to the second computer was difficult and limited in "
          "time: the pictures below come from the version before the correction, so the old "
          "counter is still visible in the Student and Evaluator windows.")
    else:
        J("Test set-up (screenshots to be added): the server on computer 1 and the clients on "
          "separate computers of the same network (at least computer 2; the Evaluator may use "
          "computer 1 or a third one), using the server's IP address in the login window and "
          "port 5050 opened in the Windows firewall.")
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
    bullets(["Windows 10/11 on every computer, all connected to the same network.",
             "Either the executables from `dist/` (no Python needed) or Python 3.10+ with "
             "`pip install pycryptodome psutil` (`install.bat`)."])
    H("12.2 Server computer", 2)
    numbered(["Run `STMA_Server.exe` (or `run_server.bat`, or `python -m stma.server`).",
              "On the first start enter a Sysadmin user name and password.",
              "Note the IP address (`ipconfig`) and the printed server key fingerprint.",
              "Allow TCP port 5050 in Windows Defender Firewall (click *Allow access* or run "
              "`netsh advfirewall firewall add rule name=\"STMA\" dir=in action=allow "
              "protocol=TCP localport=5050`)."])
    H("12.3 Client computers", 2)
    numbered(["Run `STMA_Client.exe` (or `run_client.bat`, or `python -m stma.client`).",
              "Enter the server IP address and port; click **Register new account…**, choose "
              "Student or Evaluator and a password (min. 8 characters). Compare the server "
              "fingerprint with the one shown on the server console and accept it. An Evaluator "
              "account must then be approved by the Sysadmin (**Users** tab).",
              "Log in, select a contact and chat. Students click **Upload Summer Training "
              "Report…**; evaluators select the received document and click **Download · Decrypt "
              "· Verify signature · Save…**, then upload the **Evaluation Report**.",
              "Keys rotate automatically (header countdown); **Rotate RSA keys now** rotates "
              "immediately. A user must log in on the computer where they registered (the private "
              "keys are stored there)."])
    H("12.4 Sysadmin", 2)
    J("Run `STMA_Sysadmin.exe` (or `python -m stma.admin`), enter the server IP and the Sysadmin "
      "credentials. Use the tabs to monitor the server; select a user in **Users** to "
      "approve, lock, "
      "unlock, disconnect or force an RSA key rotation; click **Verify log integrity** in **Audit "
      "log**.")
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
    J("To run the automated tests: `python -m pytest stma/tests -v`. To rebuild the executables: "
      "`build_exe.bat` (requires `pip install pyinstaller`).")


def s_conclusion():
    H("13. Conclusion", 1)
    done = two_pc_done()
    J(("STMA fulfils the requirements of the term project: Students and Evaluators on separate "
       "computers chat and exchange" if done else
       "STMA implements the security requirements of the term project and is designed for "
       "separate computers (so far verified with separate data folders on one computer, see "
       "section 11.4): Students and Evaluators chat and exchange") +
      " Summer Training and Evaluation Reports that are **DES-encrypted, digitally signed and "
      "stored DES-encrypted**; the **DES session keys are exchanged with RSA (OAEP)**; and "
      "**RSA keys are rotated periodically** with a verifiable signature chain, both for clients "
      "and for the server. The Sysadmin can monitor the server's health, traffic, users, keys "
      "and a tamper-evident audit log without being able to read any user content.")
    J("Beyond the minimum requirements the system adds a protected transport channel with "
      "replay protection, server and peer key pinning, salted PBKDF2 password storage with "
      "login throttling, encrypted private keys at rest, role enforcement on the server and an "
      f"automated test-suite of {len(test_results())} tests, including active-attack "
      "scenarios.")
    J("**Limitations and future work.** (1) DES was mandated by the task; a production version "
      "should use AES-256-GCM, which only requires changing `crypto_utils`. (2) Trust on first "
      "use could be replaced by certificates issued by a university CA. (3) The server still "
      "sees metadata (who talks to whom, sizes, times). (4) Old private keys are kept so that "
      "archived documents remain readable; destroying them (`KeyStore.destroy_version`) would "
      "give stronger forward secrecy at the cost of losing access to old documents. (5) Private "
      "keys are bound to one computer; an encrypted key-export feature would allow using several "
      "computers. (6) The audit log does not protect against somebody who controls the server's "
      "key files; sending the newest hash to a second machine would. (7) Password guessing from "
      "many addresses is only slowed per address, and the PBKDF2 iteration count should be "
      "raised for production use [11].")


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

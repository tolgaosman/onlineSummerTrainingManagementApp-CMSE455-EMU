"""Packs sources, report, design material and executables into the archive that
is submitted via Teams.

    python report/tools/make_submission.py

Build the report and the executables first. The script lists what is still
missing, so that an unfinished archive is not submitted by accident.
"""

import json
import sys
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
OUT = ROOT / "submission" / "STMA_TermProject_CMPE455_CMSE456.zip"

PATTERNS = [
    "README.md", "requirements.txt", "*.bat",
    "stma/**/*.py", "launchers/*.py",
    "report/cover.json", "report/tools/*.py", "report/tools/*.ps1",
    "report/diagrams/*.png", "report/screenshots/**/*.png", "report/screenshots/*.txt",
    "report/STMA_Report.docx", "report/STMA_Report.pdf",
    "dist/STMA_Client.exe", "dist/STMA_Server.exe", "dist/STMA_Sysadmin.exe",
]


def unfinished():
    info = json.loads((ROOT / "report" / "cover.json").read_text("utf-8-sig"))
    problems = []
    if not all(m.strip() for m in info["team"]):
        problems.append("cover.json: team members are empty")
    problems += [f"cover.json: {key} is empty" for key in ("lecturer", "lab_assistants")
                 if not info[key].strip()]
    for name in ("1_server", "2_student", "3_evaluator", "4_connections"):
        if not (ROOT / "report" / "screenshots" / "two_pc" / f"{name}.png").exists():
            problems.append(f"screenshot missing: report/screenshots/two_pc/{name}.png")
    return problems


def main() -> None:
    files = []
    for pattern in PATTERNS:
        found = sorted(p for p in ROOT.glob(pattern) if p.is_file())
        if not found and "*" not in pattern:
            sys.exit(f"Error: {pattern} does not exist")
        files += found
    OUT.parent.mkdir(exist_ok=True)
    with zipfile.ZipFile(OUT, "w", zipfile.ZIP_DEFLATED) as z:
        for path in files:
            z.write(path, "STMA/" + path.relative_to(ROOT).as_posix())
    print(f"saved {OUT} ({len(files)} files, {OUT.stat().st_size / 1e6:.1f} MB)")
    problems = unfinished()
    if problems:
        print("NOT READY FOR SUBMISSION:")
        for p in problems:
            print("  -", p)


if __name__ == "__main__":
    main()

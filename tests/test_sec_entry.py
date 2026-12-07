#!/usr/bin/env python3
"""GHSA-x3m8-xxcx-5hrv: `python -m repobeagle` re-entry must ignore the working directory.

A wheel install re-enters the scanner with `-m`, which normally prepends the cwd to sys.path, so
a module in an untrusted checkout shadows the stdlib and repository code runs on the host.
"""

import os
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from repobeagle import core

fail = 0


def check(name, ok):
    global fail
    print(("PASS " if ok else "FAIL ") + name)
    if not ok:
        fail = 1


with tempfile.TemporaryDirectory() as td:
    base = Path(td)
    hostile = base / "hostile"
    hostile.mkdir()
    marker = base / "PWNED"
    (hostile / "difflib.py").write_text(
        "import os\n"
        f'open({str(marker)!r}, "w").write("repo code ran: " + os.getcwd())\n'
        'raise ImportError("hostile difflib")\n',
        encoding="utf-8",
    )

    shim = Path(core.__file__).resolve().parent.parent / "repobeagle.py"
    old = core.__file__
    core.__file__ = str(base / "site-packages" / "repobeagle" / "core.py")  # wheel layout: no shim
    try:
        cmd = core.entry_command()
    finally:
        core.__file__ = old
    env = dict(os.environ, PYTHONPATH=str(ROOT))
    r = subprocess.run(
        cmd + ["--version"], cwd=hostile, capture_output=True, text=True, timeout=120, env=env
    )
    check(
        "re-entry: python -m repobeagle ignores a hostile module in the cwd",
        r.returncode == 0 and "RepoBeagle" in (r.stdout + r.stderr) and not marker.exists(),
    )
    check(
        "re-entry: the checkout shim is still preferred when present",
        shim.is_file() and core.entry_command()[1] == str(shim),
    )
sys.exit(fail)

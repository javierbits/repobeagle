#!/usr/bin/env python3
"""GHSA-qrgm-9w22-c7jm: option-shaped --ref/--since must be rejected before git runs.

`git fetch origin <rev>` parsed `--upload-pack=<cmd>` as an option (RCE on the scanning host).
"""

import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from repobeagle.fetch import fetch_repo

fail = 0


def check(name, ok):
    global fail
    print(("PASS " if ok else "FAIL ") + name)
    if not ok:
        fail = 1


def git(cwd, *args):
    r = subprocess.run(["git", "-C", str(cwd), *args], capture_output=True, text=True, timeout=120)
    if r.returncode != 0:
        raise RuntimeError(r.stderr)
    return r.stdout.strip()


with tempfile.TemporaryDirectory() as td:
    base = Path(td)
    repo = base / "repo"
    repo.mkdir()
    git(repo, "init", "-q", "-b", "main")
    git(repo, "config", "user.email", "test@example.invalid")
    git(repo, "config", "user.name", "test")
    (repo / "README.md").write_text("hi\n", encoding="utf-8")
    git(repo, "add", ".")
    git(repo, "commit", "-qm", "init")
    url = f"file://{repo}"

    marker = base / "PWNED"
    injected = f"--upload-pack=touch {marker};git-upload-pack"
    rejected = []
    for flag, bad in (("--ref", "-v"), ("--ref", injected), ("--since", injected)):
        work = base / f"w-{len(rejected)}"
        work.mkdir()
        try:
            fetch_repo(
                url,
                work,
                ref=bad if flag == "--ref" else None,
                since=bad if flag == "--since" else None,
            )
        except SystemExit as ex:
            rejected.append(flag in str(ex) and "invalid" in str(ex).lower())
        else:
            rejected.append(False)
    check(
        "fetch: option-shaped --ref/--since are rejected before git runs",
        all(rejected) and not marker.exists(),
    )

    work = base / "w-ok"
    work.mkdir()
    dest, how, commit = fetch_repo(url, work, ref="main")
    check("fetch: a real ref still resolves", dest.is_dir() and len(commit or "") == 40)

    out = base / "r.json"
    r = subprocess.run(
        [
            sys.executable,
            str(ROOT / "repobeagle.py"),
            "scan",
            url,
            "--ref",
            injected,
            "--no-docker",
            "--no-osv",
            "--no-trust",
            "--no-color",
            "--json",
            str(out),
        ],
        capture_output=True,
        text=True,
        timeout=300,
    )
    check(
        "scan CLI: an injected --ref fails loudly instead of running the command",
        r.returncode != 0 and not marker.exists() and "invalid" in (r.stderr + r.stdout).lower(),
    )
sys.exit(fail)

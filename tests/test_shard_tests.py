#!/usr/bin/env python3
"""Shard selection: weighted balance, determinism, manifest coverage and CLI validation."""

import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))
import shard_tests as st

fail = 0


def check(name, ok, detail=""):
    global fail
    print(("PASS " if ok else "FAIL ") + name + (f" — {detail}" if detail and not ok else ""))
    if not ok:
        fail = 1


def test_assign_shards():
    tests = ["a.py", "b.py", "c.py", "d.py"]
    weights = {"a.py": 10.0, "b.py": 6.0, "c.py": 4.0, "d.py": 1.0}
    shards = st.assign_shards(tests, weights, 2)
    check("weighted shards balance heavy tests", [len(s) for s in shards] == [2, 2], repr(shards))
    check("shard assignment is deterministic", shards == st.assign_shards(tests, weights, 2))
    check(
        "each shard runs its longest test first",
        st.assign_shards(tests[::-1], weights, 2) == [["a.py", "d.py"], ["b.py", "c.py"]],
    )
    loaded = st.assign_shards(tests, weights, 2, first_shard_load=20.0)
    check(
        "work outside the manifest counts against shard 1",
        loaded == [["d.py"], ["a.py", "b.py", "c.py"]],
        repr(loaded),
    )
    check("every test appears once", sorted(t for s in shards for t in s) == sorted(tests))
    check(
        "unlisted tests default to one second",
        st.assign_shards(tests, {}, 2)
        == [
            ["a.py", "c.py"],
            ["b.py", "d.py"],
        ],
    )
    try:
        st.parse_shard("3/2")
    except ValueError:
        check("invalid shard ratio is rejected", True)
    else:
        check("invalid shard ratio is rejected", False)


def test_invalid_weights():
    """Malformed, non-finite, negative or missing weights raise."""
    with tempfile.TemporaryDirectory() as td:
        path = Path(td) / "weights.txt"
        for bad in ("nan", "inf", "-1", "abc", "1 2"):
            path.write_text(f"a.py {bad}\n", encoding="utf-8")
            try:
                st.read_weights(path)
            except ValueError:
                check(f"weight {bad!r} is rejected", True)
            else:
                check(f"weight {bad!r} is rejected", False)
        try:
            st.read_weights(Path(td) / "missing.txt")
        except OSError:
            check("a missing weights file is rejected", True)
        else:
            check("a missing weights file is rejected", False)


def test_repository_files():
    """The committed manifest and weights agree and four shards cover every test once."""
    tests = st.read_manifest(ROOT / "tests" / "test_manifest.txt")
    weights = st.read_weights(ROOT / "tests" / "shard_weights.txt")
    stale = sorted(set(weights) - set(tests))
    check("every weight names a manifest test", not stale, repr(stale))
    selected = []
    for k in range(1, 5):
        proc = subprocess.run(
            [
                sys.executable,
                "tools/shard_tests.py",
                "--manifest",
                "tests/test_manifest.txt",
                "--weights",
                "tests/shard_weights.txt",
                "--first-shard-load",
                "32",
                "--shard",
                f"{k}/4",
            ],
            cwd=ROOT,
            capture_output=True,
            text=True,
            timeout=30,
        )
        check(f"repository shard {k}/4 is selected", proc.returncode == 0, proc.stderr)
        selected += proc.stdout.splitlines()
    check("repository shards run every test exactly once", sorted(selected) == sorted(tests))


def test_cli():
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        manifest = root / "manifest.txt"
        weights = root / "weights.txt"
        manifest.write_text("a.py\nb.py\nc.py\n", encoding="utf-8")
        weights.write_text("a.py 2\nb.py 1\nc.py 1\n", encoding="utf-8")
        outputs = []
        for shard in ("1/2", "2/2"):
            proc = subprocess.run(
                [
                    sys.executable,
                    "tools/shard_tests.py",
                    "--manifest",
                    str(manifest),
                    "--weights",
                    str(weights),
                    "--shard",
                    shard,
                ],
                cwd=ROOT,
                capture_output=True,
                text=True,
                timeout=30,
            )
            check(f"CLI accepts shard {shard}", proc.returncode == 0, proc.stderr)
            outputs.append(proc.stdout.splitlines())
        combined = [test for out in outputs for test in out]
        check(
            "CLI shards cover the manifest exactly once",
            sorted(combined) == ["a.py", "b.py", "c.py"],
            repr(combined),
        )
        bad = subprocess.run(
            [
                sys.executable,
                "tools/shard_tests.py",
                "--manifest",
                str(manifest),
                "--shard",
                "3/2",
            ],
            cwd=ROOT,
            capture_output=True,
            text=True,
            timeout=30,
        )
        check("CLI rejects an out-of-range shard", bad.returncode == 2, bad.stderr)


if __name__ == "__main__":
    test_assign_shards()
    test_invalid_weights()
    test_repository_files()
    test_cli()
    print("shard tests passed" if not fail else "shard tests FAILED")
    sys.exit(fail)

#!/usr/bin/env python3
"""T00: baseline observations reproduced and deterministic fake transports behave."""

import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))
from safety_fakes import (
    FakeClock,
    FakeCredentials,
    FakeGit,
    FakeRangeServer,
    FakeTransport,
    FakeWorker,
    RecordingRunner,
)

fail = 0


def check(name, ok, detail=""):
    global fail
    print(("PASS " if ok else "FAIL ") + name + (f" — {detail}" if detail and not ok else ""))
    if not ok:
        fail = 1


def scan(fixture):
    with tempfile.TemporaryDirectory() as td:
        out = Path(td) / "r.json"
        r = subprocess.run(
            [
                sys.executable,
                "repobeagle.py",
                "scan",
                fixture,
                "--no-docker",
                "--no-osv",
                "--no-trust",
                "--no-cache",
                "--no-color",
                "--json",
                str(out),
            ],
            cwd=ROOT,
            capture_output=True,
            text=True,
            timeout=600,
            env=dict(
                os.environ, XDG_CACHE_HOME=str(Path(td) / "cache"), BEAGLE_NO_UPDATE_CHECK="1"
            ),
        )
        return json.loads(out.read_text()) if out.exists() else {}, r


# Baseline observations reproduced: completed pass can lack relevant inspection.
d, _ = scan("tests/fixtures/control-oversize-only")
check(
    "oversize-only fixture: GREEN complete with zero files scanned",
    d.get("verdict") == "GREEN"
    and d["meta"]["complete"] is True
    and d["meta"]["coverage"]["files_scanned"] == 0,
)
d, _ = scan("tests/fixtures/control-binary-only")
check(
    "binary-only fixture: YELLOW complete with zero files scanned",
    d.get("verdict") == "YELLOW"
    and d["meta"]["complete"] is True
    and d["meta"]["coverage"]["files_scanned"] == 0,
)
check(
    "GGUF evidence eligibility is zero on a firmware-only tree",
    d["meta"]["checks"]["gguf-chat-template-command"]["applicable"] == 0
    and d["meta"]["checks"]["gguf-chat-template-command"]["evaluated"] is False,
)

# Deterministic fakes: clock, transport, git, range, credentials, worker, runner.
clock = FakeClock()
check(
    "fake clock advances deterministically",
    clock.advance(5) == clock.time() and clock.iso().endswith("Z"),
)

tr = FakeTransport({"https://example.test/a": b"abc"}, allow={"example.test"})
resp = tr.request("https://example.test/a")
check(
    "fake transport serves allowed host and records request",
    resp.read() == b"abc" and len(tr.requests) == 1,
)
try:
    tr.request("https://denied.test/x")
    check("fake transport denies unknown host", False)
except PermissionError:
    check("fake transport denies unknown host", True)

git = FakeGit({"main": "a" * 40}, {"a" * 40: {"README.md": b"hi"}})
check("fake git resolves immutably", git.resolve("https://example.test/r", "main") == "a" * 40)

rs = FakeRangeServer({"model.bin": b"0123456789"})
r = rs.fetch("https://example.test/model.bin", {"Range": "bytes=2-5"})
check(
    "fake range server honours ranges and counts body bytes",
    r.status == 206 and r.body == b"2345" and rs.body_bytes == 4,
)
rs2 = FakeRangeServer({"model.bin": b"0123456789"}, ignore_ranges=True)
r2 = rs2.fetch("https://example.test/model.bin", {"Range": "bytes=2-5"})
check("fake range server can simulate ignored ranges", r2.status == 200 and len(r2.body) == 10)

creds = FakeCredentials({"huggingface.co": "tok"})
check(
    "fake credentials are host and scheme scoped",
    creds.for_host("huggingface.co", "https") == "tok"
    and creds.for_host("huggingface.co", "http") is None,
)

w = FakeWorker({"ok": True})
check(
    "fake worker records calls",
    w.run("gguf", "x", {"max_bytes": 1}) == {"ok": True} and len(w.calls) == 1,
)
try:
    FakeWorker(raises=TimeoutError("timeout")).run("gguf", "x", {})
    check("fake worker can simulate timeout", False)
except TimeoutError:
    check("fake worker can simulate timeout", True)

runner = RecordingRunner()
runner(["echo", "hi"], returncode=7)
check("recording runner captures argv without launching", runner.launches == [["echo", "hi"]])

sys.exit(fail)

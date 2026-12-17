#!/usr/bin/env python3
"""T09: restricted parser workers — allowlist, isolation argv, malformed/crash/timeout/oversize."""

import json
import subprocess
import sys
import tempfile
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
import repobeagle.workers as w

fail = 0


def check(name, ok, detail=""):
    global fail
    print(("PASS " if ok else "FAIL ") + name + (f" — {detail}" if detail and not ok else ""))
    if not ok:
        fail = 1


def proc(rc=0, stdout=b"", stderr=b""):
    return SimpleNamespace(returncode=rc, stdout=stdout, stderr=stderr)


def valid_output(parser_id="generic-structure"):
    return json.dumps(
        {
            "protocol_version": w.PROTOCOL_VERSION,
            "parser_id": parser_id,
            "parser_version": "1",
            "ok": True,
            "output": {"hello": "world"},
        }
    ).encode()


with tempfile.TemporaryDirectory() as td:
    p = Path(td) / "sample.bin"
    p.write_bytes(b"GGUF" + b"\x00" * 64)

    # Allowlist rejects unknown parser ids
    r = w.run_parser("run-anything", p, mode="lightweight")
    check("unknown parser rejected", not r.ok and r.error_code == "parser_not_allowlisted")

    # Lightweight path for low-risk stdlib parser
    r = w.run_parser("generic-structure", p, mode="lightweight")
    check("lightweight stdlib parser works", r.ok and "classification" in r.output)
    check("lightweight result is marked non-isolated", r.isolated is False)

    # High-risk parser cannot silently fall back to lightweight
    r = w.run_parser("hdf5-meta", p, mode="lightweight")
    check(
        "high-risk parser refuses lightweight fallback",
        not r.ok and r.error_code == "sandbox_unavailable",
    )

    # Hardened isolation argv and no fallback when runtime unavailable
    orig_avail = w._docker_available
    w._docker_available = lambda: False
    try:
        r = w.run_parser("generic-structure", p, mode="hardened")
        check(
            "hardened without runtime returns scoped gap",
            not r.ok and r.error_code == "sandbox_unavailable",
        )
    finally:
        w._docker_available = orig_avail

    captured = {}

    def runner(argv, **kwargs):
        captured["argv"] = argv
        captured["kwargs"] = kwargs
        return proc(0, valid_output())

    r = w.run_parser(
        "generic-structure", p, mode="hardened", image="worker:test", docker_runner=runner
    )
    check("hardened valid result accepted", r.ok and r.isolated and r.output == {"hello": "world"})
    argv = captured["argv"]
    joined = " ".join(argv)
    check(
        "hardened argv enforces isolation flags",
        "--network none" in joined
        and "--read-only" in joined
        and "--user 65534:65534" in joined
        and "--cap-drop ALL" in joined
        and "--security-opt no-new-privileges" in joined
        and "--pids-limit" in joined
        and "--memory" in joined
        and "/tmp:rw,noexec,nosuid,size=64m" in joined
        and ":/input/target:ro" in joined,
        joined,
    )
    check(
        "hardened env is minimal and has no inherited secrets",
        set(captured["kwargs"]["env"]) <= set(w.MINIMAL_ENV),
    )

    # Timeout
    def timeout_runner(argv, **kwargs):
        raise subprocess.TimeoutExpired(argv, kwargs.get("timeout"))

    r = w.run_parser("generic-structure", p, mode="hardened", docker_runner=timeout_runner)
    check("worker timeout becomes typed gap", not r.ok and r.error_code == "worker_timeout")

    # Malformed output
    r = w.run_parser(
        "generic-structure", p, mode="hardened", docker_runner=lambda a, **k: proc(0, b"{not json")
    )
    check("malformed output rejected", not r.ok and r.error_code == "malformed_output")
    bad_proto = json.loads(valid_output())
    bad_proto["protocol_version"] = 99
    r = w.run_parser(
        "generic-structure",
        p,
        mode="hardened",
        docker_runner=lambda a, **k: proc(0, json.dumps(bad_proto).encode()),
    )
    check("protocol mismatch rejected", not r.ok and r.error_code == "protocol_mismatch")
    wrong_parser = json.loads(valid_output())
    wrong_parser["parser_id"] = "onnx-graph"
    r = w.run_parser(
        "generic-structure",
        p,
        mode="hardened",
        docker_runner=lambda a, **k: proc(0, json.dumps(wrong_parser).encode()),
    )
    check("wrong parser id rejected", not r.ok and r.error_code == "malformed_output")

    # Crash and missing image
    r = w.run_parser(
        "generic-structure", p, mode="hardened", docker_runner=lambda a, **k: proc(1, b"", b"boom")
    )
    check("worker crash becomes typed gap", not r.ok and r.error_code == "worker_crash")
    r = w.run_parser(
        "generic-structure",
        p,
        mode="hardened",
        docker_runner=lambda a, **k: proc(125, b"", b"Unable to find image worker:test"),
    )
    check("missing image becomes typed gap", not r.ok and r.error_code == "worker_image_missing")

    # Oversized result
    huge = json.dumps(
        {
            "protocol_version": w.PROTOCOL_VERSION,
            "parser_id": "generic-structure",
            "ok": True,
            "output": {"x": "y" * (w.WORKER_RESULT_MAX_BYTES + 10)},
        }
    ).encode()
    r = w.run_parser(
        "generic-structure", p, mode="hardened", docker_runner=lambda a, **k: proc(0, huge)
    )
    check("oversized result rejected", not r.ok and r.error_code == "oversized_result")

    # Interrupt propagates and leaves no partial state
    def interrupt_runner(argv, **kwargs):
        raise KeyboardInterrupt()

    try:
        w.run_parser("generic-structure", p, mode="hardened", docker_runner=interrupt_runner)
        check("interrupt propagates", False)
    except KeyboardInterrupt:
        check("interrupt propagates", True)

    # Symlink input rejected
    link = Path(td) / "link.bin"
    link.symlink_to(p)
    r = w.run_parser("generic-structure", link, mode="lightweight")
    check("symlink input rejected", not r.ok and r.error_code == "invalid_input")

    # Worker entry point process protocol
    req = json.dumps(
        {
            "protocol_version": w.PROTOCOL_VERSION,
            "parser_id": "generic-structure",
            "input": str(p),
            "options": {"max_bytes": 64},
        }
    )
    cp = subprocess.run(
        [sys.executable, "-m", "repobeagle.worker_entry", req],
        cwd=ROOT,
        capture_output=True,
        text=True,
        timeout=60,
    )
    out = json.loads(cp.stdout) if cp.stdout else {}
    check(
        "worker entry returns validated JSON",
        cp.returncode == 0 and out.get("protocol_version") == 1 and out.get("ok") is True,
        cp.stderr,
    )
    cp = subprocess.run(
        [sys.executable, "-m", "repobeagle.worker_entry", "{bad"],
        cwd=ROOT,
        capture_output=True,
        text=True,
        timeout=60,
    )
    bad = json.loads(cp.stdout) if cp.stdout else {}
    check(
        "worker entry rejects malformed request",
        cp.returncode == 2 and bad.get("error_code") == "malformed_request",
    )

sys.exit(fail)

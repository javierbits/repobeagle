#!/usr/bin/env python3
"""Guard tests: assessment mapping, tokens, pin/verify, loop guard, log, strict, tty."""

from __future__ import annotations

import contextlib
import io
import json
import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from repobeagle import shim_contracts as C
from repobeagle import shim_guard as G

fail = 0
COMMIT = "a" * 40
COMMIT2 = "b" * 40


def check(name, ok, detail=""):
    global fail
    print(("PASS " if ok else "FAIL ") + name + (f" — {detail}" if detail and not ok else ""))
    if not ok:
        fail = 1


def capture(fn):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        rc = fn()
    return rc, out.getvalue(), err.getvalue()


def report_decision(outcome, *, codes=(), next_step="", digest="", findings=None, verdict="GREEN"):
    return {
        "verdict": verdict,
        "decision": {
            "action": "open",
            "outcome": outcome,
            "reason_codes": list(codes),
            "next_step": next_step,
            "subject_digest": digest,
        },
        "findings": findings or [],
        "meta": {"safety": {"decisions": {}}},
    }


def write_json_arg(args, doc):
    if "--json" in args:
        Path(args[args.index("--json") + 1]).write_text(json.dumps(doc), encoding="utf-8")


class State:
    def __init__(self, td: Path):
        self.td = td
        self.home = td / "home"
        self.state = td / "state"
        self.home.mkdir(parents=True, exist_ok=True)
        self.state.mkdir(parents=True, exist_ok=True)
        self.env = {
            "HOME": str(self.home),
            "BEAGLE_STATE_HOME": str(self.state),
        }

    def __enter__(self):
        self._old = {k: os.environ.get(k) for k in self.env}
        for k, v in self.env.items():
            os.environ[k] = v
        for k in ("BEAGLE_APPROVE", "BEAGLE_SHIM_STRICT", "CI"):
            self._old.setdefault(k, os.environ.get(k))
            os.environ.pop(k, None)
        return self

    def __exit__(self, *exc):
        for k, v in self._old.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v


def check_argv(tool, *args, real="/bin/true", pid="1", tty=False, strict=False, key=""):
    argv = ["check", tool, "--real", real, "--pid", pid]
    if key:
        argv += ["--key", key]
    if tty:
        argv.append("--tty")
    if strict:
        argv.append("--strict")
    argv += ["--", *args]
    return argv


with tempfile.TemporaryDirectory() as raw:
    td = Path(raw)

    # --- classifier pass-through: proceed, no subprocess -------------------------
    with State(td / "s1") as st:
        called = []

        def fake_run(args, timeout):
            called.append(args)
            raise AssertionError("must not run for pass-through")

        with patch.object(G, "_run_repobeagle", fake_run):
            rc, out, err = capture(lambda: G.shim_main(check_argv("git", "status", pid="11")))
        check(
            "pass-through prints proceed",
            rc == 0 and out.strip() == "proceed",
            repr((rc, out, err)),
        )
        check("pass-through runs nothing", not called, repr(called))

    # --- git clone: ALLOW -> verify token + pending; BLOCK -> hold 2 --------------
    with State(td / "s2") as st:

        def fake_git_allow(args, timeout):
            write_json_arg(args, report_decision("ALLOW", digest="d" * 64))
            return subprocess.CompletedProcess(args, 0, "", "")

        with (
            patch.object(G, "_resolve_git", lambda origin, ref=None: COMMIT),
            patch.object(G, "_run_repobeagle", fake_git_allow),
        ):
            rc, out, err = capture(
                lambda: G.shim_main(
                    check_argv("git", "clone", "https://github.com/a/b.git", "dest", pid="21")
                )
            )
        tok = out.strip()
        check(
            "clone ALLOW emits verify token",
            rc == 0 and tok.startswith("verify\t") and len(tok.split("\t", 1)[1]) == 16,
            repr((rc, tok, err)),
        )
        pending_files = list(C.pending_dir().rglob("*.json"))
        check("clone pending record written", len(pending_files) == 1, repr(pending_files))

        def fake_git_block(args, timeout):
            write_json_arg(
                args,
                report_decision(
                    "BLOCK",
                    codes=("CRITICAL_FINDING",),
                    next_step="Remove the install hook.",
                    digest="e" * 64,
                    findings=[
                        {
                            "severity": "critical",
                            "rule": "npm-install-script",
                            "file": "package.json",
                            "line": 8,
                        }
                    ],
                    verdict="RED",
                ),
            )
            return subprocess.CompletedProcess(args, 2, "", "")

        with (
            patch.object(G, "_resolve_git", lambda origin, ref=None: COMMIT),
            patch.object(G, "_run_repobeagle", fake_git_block),
        ):
            rc, out, err = capture(
                lambda: G.shim_main(
                    check_argv("git", "clone", "https://github.com/a/b.git", "dest", pid="22")
                )
            )
        check(
            "clone BLOCK emits hold 2",
            rc == 0 and out.strip() == "hold\t2",
            repr((rc, out, err)),
        )
        check(
            "BLOCK notice names HELD and reason",
            "HELD BLOCK" in err and "npm-install-script" in err,
            err,
        )
        log_text = C.log_path().read_text(encoding="utf-8")
        entry = json.loads(log_text.splitlines()[-1])
        check(
            "BLOCK logged locally with outcome and digest",
            entry.get("outcome") == "BLOCK" and entry.get("digest") == "e" * 64,
            repr(entry),
        )
        mode = C.log_path().stat().st_mode & 0o777
        check("log file is 0600", mode == 0o600, oct(mode))

        # Resolve failure -> ERROR -> fail open; strict -> hold 3 or 4.
        def bad_resolve(origin, ref=None):
            raise RuntimeError("no such repository")

        with patch.object(G, "_resolve_git", bad_resolve):
            rc, out, err = capture(
                lambda: G.shim_main(
                    check_argv("git", "clone", "https://github.com/a/b.git", pid="23")
                )
            )
            check(
                "unresolvable origin fails open",
                rc == 0 and out.strip() == "proceed" and err.strip() != "",
                repr((rc, out, err)),
            )
            rc, out, err = capture(
                lambda: G.shim_main(
                    check_argv("git", "clone", "https://github.com/a/b.git", pid="24", strict=True)
                )
            )
            check(
                "strict holds unresolvable origin as 4",
                rc == 0 and out.strip() == "hold\t4",
                repr((rc, out, err)),
            )

        # Timeout -> ERROR.
        def slow(args, timeout):
            raise G._Timeout("timed out")

        with (
            patch.object(G, "_resolve_git", lambda origin, ref=None: COMMIT),
            patch.object(G, "_run_repobeagle", slow),
        ):
            rc, out, err = capture(
                lambda: G.shim_main(check_argv("git", "clone", "https://x/y.git", pid="25"))
            )
        check(
            "timeout fails open with warning",
            out.strip() == "proceed" and "timed out" in err,
            repr((out, err)),
        )

        # Missing report JSON -> ERROR.
        def no_json(args, timeout):
            return subprocess.CompletedProcess(args, 0, "", "")

        with (
            patch.object(G, "_resolve_git", lambda origin, ref=None: COMMIT),
            patch.object(G, "_run_repobeagle", no_json),
        ):
            rc, out, err = capture(
                lambda: G.shim_main(check_argv("git", "clone", "https://x/y.git", pid="26"))
            )
        check(
            "missing report fails open",
            out.strip() == "proceed" and err.strip() != "",
            repr((out, err)),
        )

    # --- loop guard: BEAGLE_SHIM_SEEN keys on real path + cwd + argv hash --------
    with State(td / "s3") as st:
        key = "/usr/bin/git#111:222"
        os.environ["BEAGLE_SHIM_SEEN"] = key + ";"
        try:
            rc, out, err = capture(
                lambda: G.shim_main(
                    check_argv(
                        "git",
                        "clone",
                        "https://x/y.git",
                        real="/usr/bin/git",
                        pid="77",
                        key=key,
                    )
                )
            )
        finally:
            os.environ.pop("BEAGLE_SHIM_SEEN", None)
        check(
            "loop guard emits skip for a seen real+cwd+argv key",
            rc == 0 and out.strip() == "skip\t/usr/bin/git",
            repr((rc, out, err)),
        )
        os.environ["BEAGLE_SHIM_SEEN"] = "/usr/bin/other-git#111:222;"
        try:
            with (
                patch.object(G, "_resolve_git", lambda origin, ref=None: COMMIT),
                patch.object(
                    G,
                    "_run_repobeagle",
                    lambda args, timeout: (
                        write_json_arg(args, report_decision("ALLOW", digest="9" * 64)),
                        subprocess.CompletedProcess(args, 0, "", ""),
                    )[1],
                ),
            ):
                rc, out, err = capture(
                    lambda: G.shim_main(
                        check_argv(
                            "git",
                            "clone",
                            "https://x/y.git",
                            real="/usr/bin/git",
                            pid="77",
                            key=key,
                        )
                    )
                )
        finally:
            os.environ.pop("BEAGLE_SHIM_SEEN", None)
        check(
            "loop guard does not skip a different real path",
            out.strip().startswith("verify\t"),
            repr((rc, out, err)),
        )
        # Same real path and cwd with different arguments is not skipped.
        os.environ["BEAGLE_SHIM_SEEN"] = "/usr/bin/git#111:999;"
        try:
            with (
                patch.object(G, "_resolve_git", lambda origin, ref=None: COMMIT),
                patch.object(
                    G,
                    "_run_repobeagle",
                    lambda args, timeout: (
                        write_json_arg(args, report_decision("ALLOW", digest="9" * 64)),
                        subprocess.CompletedProcess(args, 0, "", ""),
                    )[1],
                ),
            ):
                rc, out, err = capture(
                    lambda: G.shim_main(
                        check_argv(
                            "git",
                            "clone",
                            "https://x/y.git",
                            real="/usr/bin/git",
                            pid="77",
                            key=key,
                        )
                    )
                )
        finally:
            os.environ.pop("BEAGLE_SHIM_SEEN", None)
        check(
            "loop guard allows the same real path with different arguments",
            out.strip().startswith("verify\t"),
            repr((rc, out, err)),
        )
        # Same args in a different working directory are not skipped.
        os.environ["BEAGLE_SHIM_SEEN"] = "/usr/bin/git#111:222;"
        try:
            with (
                patch.object(G, "_resolve_git", lambda origin, ref=None: COMMIT),
                patch.object(
                    G,
                    "_run_repobeagle",
                    lambda args, timeout: (
                        write_json_arg(args, report_decision("ALLOW", digest="9" * 64)),
                        subprocess.CompletedProcess(args, 0, "", ""),
                    )[1],
                ),
            ):
                rc, out, err = capture(
                    lambda: G.shim_main(
                        check_argv(
                            "git",
                            "clone",
                            "https://x/y.git",
                            real="/usr/bin/git",
                            pid="77",
                            key="/usr/bin/git#333:222",
                        )
                    )
                )
        finally:
            os.environ.pop("BEAGLE_SHIM_SEEN", None)
        check(
            "loop guard allows the same real+args in a different directory",
            out.strip().startswith("verify\t"),
            repr((rc, out, err)),
        )
        # Re-entry cap: 32 entries for the same real+cwd triggers a skip.
        os.environ["BEAGLE_SHIM_SEEN"] = "".join(f"/usr/bin/git#111:{i};" for i in range(32))
        try:
            rc, out, err = capture(
                lambda: G.shim_main(
                    check_argv(
                        "git",
                        "clone",
                        "https://x/y.git",
                        real="/usr/bin/git",
                        pid="77",
                        key="/usr/bin/git#111:999",
                    )
                )
            )
        finally:
            os.environ.pop("BEAGLE_SHIM_SEEN", None)
        check(
            "loop guard caps re-entries for one real+cwd",
            rc == 0 and out.strip() == "skip\t/usr/bin/git",
            repr((rc, out, err)),
        )

    # --- package: pin rewrite, strict INSUFFICIENT, approve ----------------------
    with State(td / "s4") as st:

        def fake_get(args, timeout):
            if args[:1] == ["get"]:
                doc = {
                    "schema": "get-result",
                    "state": "verified",
                    "identity": {"resolved_revision": "cowsay@1.6.0"},
                    "result": {"blobs": []},
                    "decisions": {
                        "execute": {
                            "outcome": "REVIEW",
                            "reason_codes": ["WARN"],
                            "next_step": "Review the package.",
                            "subject_digest": "1" * 64,
                        }
                    },
                    "decision": {"outcome": "ALLOW"},
                    "requested_action": "download",
                }
                write_json_arg(args, doc)
                return subprocess.CompletedProcess(args, 0, "", "")
            doc = report_decision(
                "REVIEW",
                digest="1" * 64,
                findings=[
                    {"severity": "medium", "rule": "obfuscated", "file": "index.js", "line": 3}
                ],
                verdict="YELLOW",
            )
            write_json_arg(args, doc)
            return subprocess.CompletedProcess(args, 1, "", "")

        def fake_stage(doc, ecosystem, tmp):
            p = tmp / "artifact.tgz"
            p.write_bytes(b"x")
            return p

        with (
            patch.object(G, "_run_repobeagle", fake_get),
            patch.object(G, "_stage_archive", fake_stage),
        ):
            rc, out, err = capture(lambda: G.shim_main(check_argv("npx", "-y", "cowsay", pid="31")))
        tok = out.strip()
        check(
            "npx REVIEW in non-tty run-now holds 1",
            rc == 0 and tok == "hold\t1" and "HELD REVIEW" in err,
            repr((rc, tok, err)),
        )
        check("REVIEW hold suggests BEAGLE_APPROVE", "BEAGLE_APPROVE=" in err, err)

        with (
            patch.object(G, "_run_repobeagle", fake_get),
            patch.object(G, "_stage_archive", fake_stage),
        ):
            os.environ["BEAGLE_APPROVE"] = "1" * 64
            try:
                rc, out, err = capture(
                    lambda: G.shim_main(check_argv("npx", "-y", "cowsay", pid="32"))
                )
            finally:
                os.environ.pop("BEAGLE_APPROVE", None)
        tok = out.strip()
        check(
            "BEAGLE_APPROVE releases REVIEW and pins argv",
            rc == 0 and tok.startswith("pin\t") and "cowsay@1.6.0" in tok,
            repr((rc, tok, err)),
        )
        parsed = C.parse_token(tok)
        check(
            "pin token carries shell-quoted argv",
            parsed is not None and parsed.kind == "pin" and "cowsay@1.6.0" in parsed.arg,
            repr(tok),
        )

        # TTY ask: declined -> hold 1; accepted -> proceed/pin.
        with (
            patch.object(G, "_run_repobeagle", fake_get),
            patch.object(G, "_stage_archive", fake_stage),
            patch.object(G, "_ask_tty", lambda notice: False),
        ):
            rc, out, err = capture(
                lambda: G.shim_main(check_argv("npx", "-y", "cowsay", pid="33", tty=True))
            )
        check(
            "TTY decline holds 1",
            out.strip() == "hold\t1" and "HELD REVIEW" in err,
            repr((out, err)),
        )

        with (
            patch.object(G, "_run_repobeagle", fake_get),
            patch.object(G, "_stage_archive", fake_stage),
            patch.object(G, "_ask_tty", lambda notice: True),
        ):
            rc, out, err = capture(
                lambda: G.shim_main(check_argv("npx", "-y", "cowsay", pid="34", tty=True))
            )
        check("TTY accept proceeds and pins", out.strip().startswith("pin\t"), repr((out, err)))

        # INSUFFICIENT: proceeds with NOT VERIFIED; strict holds 3.
        def fake_insufficient(args, timeout):
            if args[:1] == ["get"]:
                doc = {
                    "state": "verified",
                    "identity": {"resolved_revision": "left-pad@1.3.0"},
                    "result": {"blobs": []},
                    "decisions": {
                        "install": {
                            "outcome": "INSUFFICIENT",
                            "reason_codes": ["MISSING"],
                            "next_step": "Install tools.",
                        }
                    },
                }
                write_json_arg(args, doc)
                return subprocess.CompletedProcess(args, 3, "", "")
            write_json_arg(args, report_decision("INSUFFICIENT", digest="2" * 64))
            return subprocess.CompletedProcess(args, 3, "", "")

        with (
            patch.object(G, "_run_repobeagle", fake_insufficient),
            patch.object(G, "_stage_archive", fake_stage),
        ):
            rc, out, err = capture(
                lambda: G.shim_main(check_argv("npm", "install", "left-pad", pid="35"))
            )
        check(
            "install INSUFFICIENT proceeds without pinning (preflight only)",
            out.strip() == "proceed" and "NOT VERIFIED" in err,
            repr((out, err)),
        )
        with (
            patch.object(G, "_run_repobeagle", fake_insufficient),
            patch.object(G, "_stage_archive", fake_stage),
        ):
            rc, out, err = capture(
                lambda: G.shim_main(check_argv("npm", "install", "left-pad", pid="36", strict=True))
            )
        check("strict holds INSUFFICIENT as 3", out.strip() == "hold\t3", repr((out, err)))

        # No staged bytes: ALLOW is downgraded to INSUFFICIENT.
        def fake_get_allow(args, timeout):
            if args[:1] == ["get"]:
                doc = {
                    "state": "verified",
                    "identity": {"resolved_revision": "left-pad@1.3.0"},
                    "result": {"blobs": []},
                    "decisions": {"install": {"outcome": "ALLOW", "subject_digest": "3" * 64}},
                }
                write_json_arg(args, doc)
                return subprocess.CompletedProcess(args, 0, "", "")
            write_json_arg(args, report_decision("ALLOW", digest="3" * 64))
            return subprocess.CompletedProcess(args, 0, "", "")

        with (
            patch.object(G, "_run_repobeagle", fake_get_allow),
            patch.object(G, "_stage_archive", lambda doc, eco, tmp: None),
        ):
            rc, out, err = capture(
                lambda: G.shim_main(check_argv("pip", "install", "requests", pid="37"))
            )
        check(
            "missing staged bytes downgrades ALLOW to NOT VERIFIED",
            "NOT VERIFIED" in err and "staged bytes unavailable" in err,
            repr((out, err)),
        )

    # --- verify: clone HEAD match/mismatch/missing, model movement --------------
    with State(td / "s5") as st:
        repo = td / "clone"
        env = dict(os.environ, GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1")
        subprocess.run(
            ["git", "init", "-q", "-b", "main", str(repo)], check=True, env=env, capture_output=True
        )
        (repo / "a.txt").write_text("a\n", encoding="utf-8")
        subprocess.run(
            ["git", "-C", str(repo), "add", "-A"], check=True, env=env, capture_output=True
        )
        subprocess.run(
            [
                "git",
                "-C",
                str(repo),
                "-c",
                "user.email=t@e",
                "-c",
                "user.name=t",
                "-c",
                "commit.gpgsign=false",
                "commit",
                "-qm",
                "init",
            ],
            check=True,
            env=env,
            capture_output=True,
        )
        head = subprocess.run(
            ["git", "-C", str(repo), "rev-parse", "HEAD"],
            check=True,
            env=env,
            capture_output=True,
            text=True,
        ).stdout.strip()
        ident = G._write_pending(
            {"kind": "clone", "origin": "https://x/y.git", "commit": head, "dest": str(repo)}
        )
        rc, out, err = capture(lambda: G.shim_main(["verify", ident]))
        check("clone verify matches HEAD silently", rc == 0 and err == "", repr((rc, err)))
        check(
            "pending record removed after verify", not (C.pending_dir() / f"{ident}.json").exists()
        )
        rc, out, err = capture(lambda: G.shim_main(["verify", ident]))
        check("verify unknown id exits 3", rc == 3, repr(rc))

        ident = G._write_pending(
            {"kind": "clone", "origin": "https://x/y.git", "commit": COMMIT2, "dest": str(repo)}
        )
        rc, out, err = capture(lambda: G.shim_main(["verify", ident]))
        check("clone verify mismatch exits 2", rc == 2 and "does not match" in err, repr((rc, err)))

        ident = G._write_pending(
            {
                "kind": "clone",
                "origin": "https://x/y.git",
                "commit": head,
                "dest": str(td / "missing"),
            }
        )
        rc, out, err = capture(lambda: G.shim_main(["verify", ident]))
        check("clone verify missing checkout exits 3", rc == 3, repr((rc, err)))

        ident = G._write_pending(
            {
                "kind": "model",
                "target": "https://huggingface.co/a/b",
                "revision": "main",
                "commit": COMMIT,
            }
        )
        with patch.object(G, "_resolve_git", lambda target, ref=None: COMMIT2):
            rc, out, err = capture(lambda: G.shim_main(["verify", ident]))
        check("model movement reports and exits 0", rc == 0 and "moved" in err, repr((rc, err)))
        ident = G._write_pending(
            {
                "kind": "model",
                "target": "https://huggingface.co/a/b",
                "revision": None,
                "commit": COMMIT,
            }
        )

        def unavailable(target, ref=None):
            raise RuntimeError("offline")

        with patch.object(G, "_resolve_git", unavailable):
            rc, out, err = capture(lambda: G.shim_main(["verify", ident]))
        check("model verify unavailable exits 3", rc == 3, repr((rc, err)))

    # --- multi-package: worst result, per-package isolation, combined digest -----
    with State(td / "s6") as st:

        def multi_engine(outcomes):
            """Return a fake _run_repobeagle that maps package order to outcomes."""
            counter = {"get": 0, "scan": 0}

            def fake(args, timeout):
                if args[:1] == ["get"]:
                    idx = counter["get"]
                    counter["get"] += 1
                    outcome = outcomes[idx]
                    if outcome == "GET_ERROR":
                        raise G._EngineError("get exploded")
                    doc = {
                        "state": "verified",
                        "identity": {"resolved_revision": f"pkg{idx}@1.0.{idx}"},
                        "result": {"blobs": []},
                        "decisions": {
                            "install": {
                                "outcome": "ALLOW" if outcome != "GET_BLOCK" else "BLOCK",
                                "subject_digest": f"{idx}" * 64,
                            }
                        },
                    }
                    write_json_arg(args, doc)
                    return subprocess.CompletedProcess(args, 0, "", "")
                idx = counter["scan"]
                counter["scan"] += 1
                outcome = outcomes[idx] if idx < len(outcomes) else "ALLOW"
                if outcome in ("GET_ERROR", "GET_BLOCK"):
                    outcome = "ALLOW"
                write_json_arg(
                    args,
                    report_decision(outcome, digest=f"{idx}" * 64),
                )
                return subprocess.CompletedProcess(args, 0, "", "")

            return fake

        def fake_stage(doc, ecosystem, tmp):
            p = tmp / "artifact.tgz"
            p.write_bytes(b"x")
            return p

        with (
            patch.object(G, "_run_repobeagle", multi_engine(["ALLOW", "BLOCK"])),
            patch.object(G, "_stage_archive", fake_stage),
        ):
            req = C.Request(
                tool="npm",
                argv=("npm", "install", "good", "bad"),
                cwd=str(td),
                kind="fetch",
                action="install",
                subject="npm:good",
                manager="npm",
                run_now=True,
                meta={
                    "assessable": True,
                    "ecosystem": "npm",
                    "package_spec": "good",
                    "package": "good",
                    "packages": [
                        {"spec": "good", "name": "good", "version": "1.0.0"},
                        {"spec": "bad", "name": "bad", "version": "1.0.1"},
                    ],
                },
            )
            res = G.assess(req)
        check(
            "multi-package ALLOW + BLOCK -> BLOCK",
            res.outcome == C.BLOCK,
            repr(res),
        )

        with (
            patch.object(G, "_run_repobeagle", multi_engine(["REVIEW", "INSUFFICIENT"])),
            patch.object(G, "_stage_archive", fake_stage),
        ):
            req2 = C.Request(
                tool="npx",
                argv=("npx", "-y", "a", "b"),
                cwd=str(td),
                kind="fetch",
                action="execute",
                subject="npm:a",
                manager="npx",
                run_now=True,
                meta={
                    "assessable": True,
                    "ecosystem": "npm",
                    "package_spec": "a",
                    "package": "a",
                    "packages": [
                        {"spec": "a", "name": "a", "version": "1.0.0"},
                        {"spec": "b", "name": "b", "version": "1.0.0"},
                    ],
                },
            )
            res2 = G.assess(req2)
        check(
            "run-now REVIEW + INSUFFICIENT stays REVIEW (holds 1)",
            res2.outcome == C.REVIEW,
            repr(res2),
        )

        with (
            patch.object(G, "_run_repobeagle", multi_engine(["GET_ERROR", "GET_BLOCK"])),
            patch.object(G, "_stage_archive", fake_stage),
        ):
            res3 = G.assess(req)
        check(
            "get error + BLOCK -> BLOCK (block is never weakened)",
            res3.outcome == C.BLOCK,
            repr(res3),
        )

        with (
            patch.object(G, "_run_repobeagle", multi_engine(["REVIEW", "REVIEW"])),
            patch.object(G, "_stage_archive", fake_stage),
        ):
            res4 = G.assess(req2)
        expected_digest = G._digest(
            "pkgset", *sorted([f"a|REVIEW|{'0' * 64}", f"b|REVIEW|{'1' * 64}"])
        )
        check(
            "two REVIEW packages use a combined digest including specs and outcomes",
            res4.outcome == C.REVIEW
            and res4.subject_digest != "0" * 64
            and res4.subject_digest == expected_digest,
            repr((res4.subject_digest, expected_digest)),
        )
        with (
            patch.object(G, "_run_repobeagle", multi_engine(["REVIEW", "INSUFFICIENT"])),
            patch.object(G, "_stage_archive", fake_stage),
        ):
            res5 = G.assess(req2, strict=True)
        check(
            "strict mode ranks INSUFFICIENT above REVIEW so approval cannot release it",
            res5.outcome == C.INSUFFICIENT,
            repr(res5),
        )

        # A shared deadline stops later packages instead of running without a limit.
        def slow_engine(args, timeout):
            time.sleep(0.45)
            write_json_arg(args, report_decision("ALLOW", digest="7" * 64))
            return subprocess.CompletedProcess(args, 0, "", "")

        many = C.Request(
            tool="npm",
            argv=("npm", "install", "a", "b", "c", "d", "e"),
            cwd=str(td),
            kind="fetch",
            action="install",
            subject="npm:a",
            manager="npm",
            run_now=True,
            meta={
                "assessable": True,
                "ecosystem": "npm",
                "package_spec": "a",
                "package": "a",
                "packages": [
                    {"spec": s, "name": s, "version": "1.0.0"} for s in ("a", "b", "c", "d", "e")
                ],
            },
        )
        started = time.monotonic()
        with (
            patch.object(G, "_run_repobeagle", slow_engine),
            patch.object(G, "_stage_archive", fake_stage),
        ):
            res6 = G.assess(many, budget=1.0)
        elapsed = time.monotonic() - started
        check(
            "a shared deadline bounds the whole multi-package assessment",
            elapsed < 2.0 and res6.outcome != C.ALLOW,
            f"elapsed={elapsed:.2f} outcome={res6.outcome}",
        )

    # --- unknown subcommand ------------------------------------------------------
    rc, out, err = capture(lambda: G.shim_main(["bogus"]))
    check("unknown _shim subcommand exits 2", rc == 2 and "unknown" in err, repr((rc, err)))

    # --- classifier exception becomes an unassessed request ----------------------
    import repobeagle.shim_classify as SC

    with State(td / "s7") as st:
        with patch.object(SC, "classify", side_effect=RuntimeError("boom")):
            rc, out, err = capture(
                lambda: G.shim_main(check_argv("npm", "install", "x", real="/usr/bin/npm", pid="9"))
            )
            check(
                "classifier exception is unassessed (default proceeds)",
                out.strip() == "proceed",
                repr((rc, out, err)),
            )
            rc, out, err = capture(
                lambda: G.shim_main(
                    check_argv("npm", "install", "x", real="/usr/bin/npm", pid="9", strict=True)
                )
            )
            check(
                "classifier exception is unassessed (strict holds)",
                out.strip().startswith("hold\t"),
                repr((rc, out, err)),
            )

print("shim guard tests " + ("FAILED" if fail else "passed"))
sys.exit(fail)

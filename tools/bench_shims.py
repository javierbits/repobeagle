#!/usr/bin/env python3
"""Offline benchmark for the `repobeagle _shim check` protocol.

Measures cold (first) and warm (median of the rest) latency for:

- pass-through: `git status` (no trigger word; classify and exit)
- gated: a local bare `file://` Git clone (resolve, scan, dispose)

No network is used: the origin is a temporary bare repository built from a one-file
commit, and BEAGLE_OFFLINE/BEAGLE_NO_INDEX are set. Prints one JSON object.
"""

from __future__ import annotations

import json
import os
import shutil
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
REAL_GIT = shutil.which("git") or "/usr/bin/git"
PASS_ITERATIONS = 5
GATED_ITERATIONS = 3


def _env(home: Path, state: Path) -> dict[str, str]:
    env = dict(os.environ)
    for key in ("CI", "BEAGLE_APPROVE", "BEAGLE_SHIM_STRICT"):
        env.pop(key, None)
    env["HOME"] = str(home)
    env["BEAGLE_STATE_HOME"] = str(state)
    env["XDG_CONFIG_HOME"] = str(home / ".config")
    env["XDG_CACHE_HOME"] = str(home / ".cache")
    env["XDG_STATE_HOME"] = str(home / ".local" / "state")
    env["BEAGLE_NO_UPDATE_CHECK"] = "1"
    env["BEAGLE_OFFLINE"] = "1"
    env["BEAGLE_NO_INDEX"] = "1"
    env["GIT_CONFIG_GLOBAL"] = os.devnull
    env["GIT_CONFIG_NOSYSTEM"] = "1"
    return env


def _make_bare_repo(td: Path) -> Path:
    work = td / "work"
    work.mkdir()
    (work / "README.md").write_text("hello\n", encoding="utf-8")
    git = [
        REAL_GIT,
        "-c",
        "core.hooksPath=/dev/null",
        "-c",
        "commit.gpgsign=false",
        "-c",
        "user.email=test@example.com",
        "-c",
        "user.name=test",
    ]
    genv = dict(os.environ, GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1")
    for args in (
        ["init", "-q", "-b", "main", str(work)],
        ["-C", str(work), "add", "-A"],
        ["-C", str(work), "commit", "-qm", "init"],
    ):
        subprocess.run([*git, *args], check=True, env=genv, capture_output=True, timeout=60)
    bare = td / "clean.git"
    subprocess.run(
        [*git, "clone", "-q", "--bare", str(work), str(bare)],
        check=True,
        env=genv,
        capture_output=True,
        timeout=60,
    )
    return bare


def _run_check(
    tool_args: list[str], env: dict[str, str], cwd: Path, pid: int
) -> tuple[float, str, int]:
    cmd = [
        sys.executable,
        str(ROOT / "repobeagle.py"),
        "_shim",
        "check",
        "git",
        "--real",
        REAL_GIT,
        "--pid",
        str(pid),
        "--",
        *tool_args,
    ]
    start = time.perf_counter()
    proc = subprocess.run(
        cmd,
        cwd=str(cwd),
        env=env,
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )
    elapsed_ms = (time.perf_counter() - start) * 1000.0
    token = proc.stdout.strip().splitlines()[-1] if proc.stdout.strip() else ""
    return elapsed_ms, token, proc.returncode


def _summarize(samples: list[float]) -> dict[str, float]:
    warm = samples[1:] if len(samples) > 1 else samples
    return {
        "cold_ms": round(samples[0], 2),
        "warm_ms": round(statistics.median(warm), 2),
        "min_ms": round(min(samples), 2),
        "max_ms": round(max(samples), 2),
        "samples_ms": [round(s, 2) for s in samples],
    }


def main() -> int:
    result: dict[str, object] = {
        "schema": "repobeagle-shim-benchmark",
        "schema_version": 1,
        "iterations": {"pass_through": PASS_ITERATIONS, "gated": GATED_ITERATIONS},
    }
    with tempfile.TemporaryDirectory() as raw:
        td = Path(raw)
        home = td / "home"
        state = td / "state"
        home.mkdir()
        env = _env(home, state)
        on = subprocess.run(
            [
                sys.executable,
                str(ROOT / "repobeagle.py"),
                "on",
                "--no-shell",
                "--no-hooks",
                "--json",
            ],
            cwd=str(ROOT),
            env=env,
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
        if on.returncode != 0:
            result["error"] = f"on failed rc={on.returncode}: {on.stderr[-300:]}"
            print(json.dumps(result, sort_keys=True))
            return 1
        bare = _make_bare_repo(td)
        url = bare.resolve().as_uri()

        pass_samples: list[float] = []
        pass_token = ""
        for i in range(PASS_ITERATIONS):
            elapsed, pass_token, rc = _run_check(["status"], env, td, 300000 + i)
            if rc != 0 or pass_token != "proceed":
                result["error"] = f"pass-through check returned rc={rc} token={pass_token!r}"
                print(json.dumps(result, sort_keys=True))
                return 1
            pass_samples.append(elapsed)

        gated_samples: list[float] = []
        gated_token = ""
        for i in range(GATED_ITERATIONS):
            elapsed, gated_token, rc = _run_check(
                ["clone", url, str(td / f"dest-{i}")], env, td, 400000 + i
            )
            if rc != 0 or not (gated_token == "proceed" or gated_token.startswith("verify\t")):
                result["error"] = f"gated check returned rc={rc} token={gated_token!r}"
                print(json.dumps(result, sort_keys=True))
                return 1
            gated_samples.append(elapsed)

        pass_doc = _summarize(pass_samples)
        gated_doc = _summarize(gated_samples)
        result.update(
            {
                "pass_through_ms": pass_doc["warm_ms"],
                "pass_through_cold_ms": pass_doc["cold_ms"],
                "pass_through_warm_ms": pass_doc["warm_ms"],
                "pass_through_samples_ms": pass_doc["samples_ms"],
                "pass_through_token": pass_token,
                "gated_ms": gated_doc["warm_ms"],
                "gated_cold_ms": gated_doc["cold_ms"],
                "gated_warm_ms": gated_doc["warm_ms"],
                "gated_samples_ms": gated_doc["samples_ms"],
                "gated_token": gated_token,
                "total_ms": round(sum(pass_samples) + sum(gated_samples), 2),
            }
        )
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())

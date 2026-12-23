"""Opt-in persistent scanner worker.

The parent process only parses bounded JSON requests and forks one isolated child per
scan. Children inherit already-imported modules (fast startup) but every request runs in
its own process copy: policy files, environment overrides and module globals are read
fresh and cannot leak between requests. Each child runs the normal ``scan`` command
(including cache, digest, policy and safety checks) and returns its JSON report.

This is never started implicitly. Invoke it explicitly with ``repobeagle scan-worker``.
"""

from __future__ import annotations

import json
import os
import signal
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

MAX_REQUEST_BYTES = 64 * 1024
MAX_RESPONSE_TEXT = 64 * 1024
FORBIDDEN_ARGS = (
    "--json",
    "--html",
    "--sbom",
    "--progress",
    "--keep",
    "--release-assets",
)
# Only non-privileged operational overrides may cross the worker request boundary.
# Policy, credentials, endpoints, state roots, images and judge settings stay
# controlled by the parent environment/CLI and are never request-overridable.
ALLOWED_ENV_KEYS = frozenset(
    {
        "BEAGLE_NO_UPDATE_CHECK",
        "BEAGLE_FAST",
        "BEAGLE_SECRETS",
        "BEAGLE_JOBS",
        "BEAGLE_MEMORY",
        "BEAGLE_TRACE_TIMEOUT",
        "BEAGLE_FILE_SECONDS",
        "BEAGLE_MODEL_HEADERS",
        "BEAGLE_MODEL_HEADER_MAX_FILES",
        "BEAGLE_MODEL_HEADER_MAX_BYTES",
        "BEAGLE_GGUF_HEADERS",
        "BEAGLE_GGUF_MAX_BYTES",
        "BEAGLE_GGUF_MAX_FILES",
        "BEAGLE_ARCHIVE_MAX_ENTRIES",
        "BEAGLE_ARCHIVE_MAX_ENTRY_BYTES",
        "BEAGLE_ARCHIVE_MAX_TOTAL_BYTES",
        "BEAGLE_AI_TRIAGE_MAX",
        "BEAGLE_DB_MAX_AGE_DAYS",
        "BEAGLE_DB_TIMEOUT",
    }
)


class RequestError(ValueError):
    """Invalid worker request."""


def _validate_request(raw: Any) -> dict[str, Any]:
    if not isinstance(raw, dict):
        raise RequestError("request must be a JSON object")
    req_id = raw.get("id")
    if req_id is not None and (isinstance(req_id, bool) or not isinstance(req_id, (str, int))):
        raise RequestError("id must be a string or integer")
    target = raw.get("target")
    if not isinstance(target, str) or not target.strip():
        raise RequestError("target is required")
    target = target.strip()
    if len(target) > 4096 or any(ord(ch) < 32 or ord(ch) == 127 for ch in target):
        raise RequestError("target is too long or contains control characters")
    if target.startswith("-"):
        raise RequestError("target must not look like an option")
    args = raw.get("args", [])
    if not isinstance(args, list) or len(args) > 64:
        raise RequestError("args must be a list of at most 64 strings")
    clean_args: list[str] = []
    for item in args:
        if not isinstance(item, str) or len(item) > 4096:
            raise RequestError("each arg must be a string up to 4096 characters")
        if any(ord(ch) < 32 or ord(ch) == 127 for ch in item):
            raise RequestError("args must not contain control characters")
        name = item.split("=", 1)[0]
        if item == "--" or name in FORBIDDEN_ARGS:
            raise RequestError(f"arg {name!r} is not allowed in scan-worker requests")
        if name.startswith("--") and any(flag.startswith(name) for flag in FORBIDDEN_ARGS):
            raise RequestError(
                f"abbreviated output flag {name!r} is not allowed in scan-worker requests"
            )
        clean_args.append(item)
    env = raw.get("env", {})
    if not isinstance(env, dict) or len(env) > 32:
        raise RequestError("env must be an object of at most 32 string values")
    clean_env: dict[str, str] = {}
    for key, value in env.items():
        if not isinstance(key, str) or key not in ALLOWED_ENV_KEYS:
            raise RequestError(
                "env key is not in the scan-worker allowlist (BEAGLE_NO_UPDATE_CHECK, "
                "BEAGLE_FAST, BEAGLE_SECRETS, BEAGLE_JOBS, ...)"
            )
        if not isinstance(value, str) or len(value) > 8192 or "\x00" in value:
            raise RequestError("env values must be strings up to 8192 characters")
        clean_env[key] = value
    timeout = raw.get("timeout_seconds", 1800)
    if isinstance(timeout, bool) or not isinstance(timeout, (int, float)):
        raise RequestError("timeout_seconds must be a number")
    if not 1 <= float(timeout) <= 1800:
        raise RequestError("timeout_seconds must be between 1 and 1800")
    return {
        "id": req_id,
        "target": target,
        "args": clean_args,
        "env": clean_env,
        "timeout_seconds": float(timeout),
    }


def _tail(path: Path, limit: int = MAX_RESPONSE_TEXT) -> str:
    try:
        data = path.read_bytes()
    except OSError:
        return ""
    return data[-limit:].decode("utf-8", errors="replace")


def run_request(req: dict[str, Any]) -> dict[str, Any]:
    """Execute one validated request in a forked child and return its result."""
    if not hasattr(os, "fork"):
        return {"id": req.get("id"), "ok": False, "error": "scan-worker needs fork()"}
    work = Path(tempfile.mkdtemp(prefix="repobeagle-worker-"))
    report_path = work / "report.json"
    stdout_path = work / "stdout.txt"
    stderr_path = work / "stderr.txt"
    argv = [
        "repobeagle",
        "scan",
        req["target"],
        *req["args"],
        "--json",
        str(report_path),
        "--no-color",
        "--no-index",
    ]
    t0 = time.monotonic()
    pid = os.fork()
    if pid == 0:  # child: isolated copy of the warm parent
        try:
            os.setsid()
            with open(stdout_path, "wb") as out_fh, open(stderr_path, "wb") as err_fh:
                os.dup2(out_fh.fileno(), 1)
                os.dup2(err_fh.fileno(), 2)
            for key, value in req["env"].items():
                os.environ[key] = value
            os.environ.setdefault("BEAGLE_NO_UPDATE_CHECK", "1")
            sys.argv = argv
            from . import cli as cli_mod

            rc = cli_mod.main()
            try:
                sys.stdout.flush()
                sys.stderr.flush()
            except Exception:
                pass
            os._exit(int(rc or 0))
        except BaseException as ex:  # pragma: no cover - defensive child boundary
            try:
                sys.stderr.write(f"scan-worker child failed: {type(ex).__name__}: {ex}\n")
                sys.stderr.flush()
            except Exception:
                pass
            os._exit(120)
    timed_out = False
    status: int | None = None
    deadline = time.monotonic() + req["timeout_seconds"]
    while True:
        done, status = os.waitpid(pid, os.WNOHANG)
        if done:
            break
        if time.monotonic() > deadline:
            timed_out = True
            try:
                os.killpg(pid, signal.SIGKILL)
            except OSError:
                try:
                    os.kill(pid, signal.SIGKILL)
                except OSError:
                    pass
            try:
                os.waitpid(pid, 0)
            except ChildProcessError:
                pass
            break
        time.sleep(0.01)
    seconds = round(time.monotonic() - t0, 3)
    report: Any = None
    try:
        if report_path.is_file() and report_path.stat().st_size <= 32 * 1024 * 1024:
            report = json.loads(report_path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        report = None
    rc = 124 if timed_out else (os.waitstatus_to_exitcode(status) if status is not None else -1)
    result: dict[str, Any] = {
        "id": req.get("id"),
        "ok": (not timed_out) and rc in (0, 1, 2, 3) and isinstance(report, dict),
        "exit_code": rc,
        "timed_out": timed_out,
        "seconds": seconds,
        "report": report,
        "stdout": _tail(stdout_path),
        "stderr": _tail(stderr_path),
    }
    try:
        for p in (report_path, stdout_path, stderr_path):
            p.unlink(missing_ok=True)
        work.rmdir()
    except OSError:
        pass
    return result


def cmd_scan_worker(a: Any) -> int:
    """Read newline-delimited JSON requests on stdin and write one response per line."""
    max_requests = int(getattr(a, "max_requests", 0) or 0)
    if max_requests < 0:
        print("scan-worker: --max-requests must be non-negative", file=sys.stderr)
        return 2
    count = 0
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        if len(line.encode("utf-8")) > MAX_REQUEST_BYTES:
            resp: dict[str, Any] = {"id": None, "ok": False, "error": "request exceeds 64 KiB"}
        else:
            try:
                raw = json.loads(line)
                req = _validate_request(raw)
                resp = run_request(req)
            except (ValueError, RequestError) as ex:
                resp = {"id": None, "ok": False, "error": str(ex)}
        sys.stdout.write(json.dumps(resp, sort_keys=True) + "\n")
        sys.stdout.flush()
        count += 1
        if max_requests and count >= max_requests:
            break
    return 0

"""Restricted parser workers and validated result protocol (T09).

Parsers are allowlisted by identifier. Fetchers never run inside a worker and workers
never fetch: inputs are read-only handles, results are bounded strict JSON validated
against the protocol version. Hardened mode uses a non-root, read-only, network-none,
no-new-privileges container with a private scratch and minimal environment; when it is
requested and unavailable there is no silent fallback. A documented lightweight path
exists only for low-risk stdlib checks.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .budgets import Budget, BudgetExceeded, Cancelled
from .contracts import ContractError, canonical_json, strict_loads

PROTOCOL_VERSION = 1
WORKER_RESULT_MAX_BYTES = 8 * 1024 * 1024
WORKER_TIMEOUT_DEFAULT = 30.0
WORKER_IMAGE_DEFAULT = os.environ.get(
    "BEAGLE_WORKER_IMAGE", "ghcr.io/javierbits/repobeagle-worker:latest"
)
MINIMAL_ENV = {
    "PATH": "/usr/bin:/bin",
    "PYTHONPATH": "",
    "PYTHONNOUSERSITE": "1",
    "PYTHONDONTWRITEBYTECODE": "1",
    "HOME": "/tmp",
    "LANG": "C.UTF-8",
    "LC_ALL": "C.UTF-8",
}


@dataclass
class ParserSpec:
    parser_id: str
    version: str
    risk: str  # "low" (stdlib, lightweight allowed) or "native"/"high" (isolated only)
    description: str
    loader: str  # "module:function"
    native_dependency: str | None = None


# Fixed allowlist. Adding a parser requires a code change and review, never a target file.
ALLOWLIST: dict[str, ParserSpec] = {
    "generic-structure": ParserSpec(
        "generic-structure",
        "1",
        "low",
        "Classify a bounded file head",
        "repobeagle.workers:_parser_generic",
    ),
    "gguf-header": ParserSpec(
        "gguf-header", "1", "low", "Parse bounded GGUF header", "repobeagle.workers:_parser_gguf"
    ),
    "safetensors-header": ParserSpec(
        "safetensors-header",
        "1",
        "low",
        "Parse bounded safetensors header",
        "repobeagle.workers:_parser_safetensors",
    ),
    "pickle-static": ParserSpec(
        "pickle-static",
        "1",
        "low",
        "Statically inspect pickle/PyTorch without loading",
        "repobeagle.serialization:inspect_path",
    ),
    "onnx-graph": ParserSpec(
        "onnx-graph",
        "1",
        "low",
        "Bounded ONNX graph inspection",
        "repobeagle.onnx_inspect:inspect_path",
    ),
    "archive-list": ParserSpec(
        "archive-list",
        "1",
        "low",
        "List archive members without extracting",
        "repobeagle.workers:_parser_archive",
    ),
    "native-headers": ParserSpec(
        "native-headers",
        "1",
        "low",
        "Static native binary/WASM headers",
        "repobeagle.artifacts:inspect_native",
    ),
    "hdf5-meta": ParserSpec(
        "hdf5-meta",
        "1",
        "high",
        "Bounded HDF5 metadata",
        "repobeagle.hdf5_inspect:inspect_path",
        "h5py-restricted",
    ),
    "keras-inspect": ParserSpec(
        "keras-inspect",
        "1",
        "low",
        "Keras ZIP config/weights inspection",
        "repobeagle.keras_inspect:inspect_path",
    ),
    "savedmodel-inspect": ParserSpec(
        "savedmodel-inspect",
        "1",
        "low",
        "SavedModel static metadata inspection",
        "repobeagle.savedmodel:inspect_path",
    ),
}


def _resolve_loader(spec: str) -> Callable[..., Any]:
    import importlib

    module_name, _, func_name = spec.partition(":")
    mod = importlib.import_module(module_name)
    fn = getattr(mod, func_name)
    if not callable(fn):
        raise TypeError(f"{spec} is not callable")
    return fn


def _parser_generic(path: str, options: Mapping[str, Any]) -> dict[str, Any]:
    from .inventory import bounded_read, classify_path

    head = bounded_read(path, min(int(options.get("max_bytes", 4096)), 1024 * 1024))
    cls = classify_path(Path(path).name, head)
    return {"classification": cls, "bytes_examined": len(head)}


def _parser_gguf(path: str, options: Mapping[str, Any]) -> dict[str, Any]:
    from .modelmeta import GGUF_MAX_BYTES, parse_header

    limit = min(int(options.get("max_bytes", GGUF_MAX_BYTES)), GGUF_MAX_BYTES)
    with open(path, "rb") as fh:
        buf = fh.read(limit)
    info, consumed, complete, error = parse_header(buf, limit)
    return {
        "info": _json_safe(info),
        "consumed": consumed,
        "complete": complete,
        "error": error,
        "bytes_examined": len(buf),
    }


def _json_safe(value: Any) -> Any:
    """Make a parser result safe for strict JSON and UTF-8 output."""
    import math

    if isinstance(value, float):
        if math.isnan(value):
            return "NaN"
        if math.isinf(value):
            return "Infinity" if value > 0 else "-Infinity"
        return value
    if isinstance(value, dict):
        return {_json_safe(str(k)): _json_safe(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_json_safe(v) for v in value]
    if isinstance(value, str):
        return value.encode("utf-8", "replace").decode("utf-8")
    return value


def _parser_safetensors(path: str, options: Mapping[str, Any]) -> dict[str, Any]:
    from .modelmeta import GGUF_MAX_BYTES, parse_safetensors

    limit = min(int(options.get("max_bytes", GGUF_MAX_BYTES)), GGUF_MAX_BYTES)
    with open(path, "rb") as fh:
        head = fh.read(8)
        n = int.from_bytes(head, "little") if len(head) == 8 else 0
        buf = head + fh.read(min(n, limit))
    diagnostics: dict[str, Any] = {
        "duplicates": [],
        "nonstandard": [],
        "starts_with_brace": True,
    }
    header, consumed, complete, error = parse_safetensors(buf, limit, diagnostics)
    return {
        "header": _json_safe(header),
        "consumed": consumed,
        "complete": complete,
        "error": error,
        "diagnostics": _json_safe(diagnostics),
        "bytes_examined": len(buf),
    }


def _parser_archive(path: str, options: Mapping[str, Any]) -> dict[str, Any]:
    from .workers import _list_archive_members

    limit = min(int(options.get("max_entries", 5000)), 100_000)
    return {"members": _list_archive_members(path, limit=limit)}


def _list_archive_members(path: str, limit: int = 5000) -> list[dict[str, Any]]:
    import tarfile
    import zipfile

    out: list[dict[str, Any]] = []
    p = Path(path)
    try:
        if zipfile.is_zipfile(p):
            with zipfile.ZipFile(p) as z:
                for info in z.infolist()[:limit]:
                    out.append(
                        {
                            "name": info.filename,
                            "size": info.file_size,
                            "type": "dir" if info.is_dir() else "file",
                            "encrypted": bool(info.flag_bits & 1),
                        }
                    )
            return out
        if tarfile.is_tarfile(p):
            with tarfile.open(p, mode="r:*") as tf:
                for m in tf.getmembers()[:limit]:
                    out.append(
                        {
                            "name": m.name,
                            "size": m.size,
                            "type": "dir"
                            if m.isdir()
                            else "symlink"
                            if (m.issym() or m.islnk())
                            else "special"
                            if not m.isfile()
                            else "file",
                            "encrypted": False,
                        }
                    )
            return out
    except Exception as ex:
        return [{"name": "", "error": f"{type(ex).__name__}: {ex}"}]
    return out


def register_parser(parser_id: str, spec: ParserSpec) -> None:
    """Register an allowlisted parser from first-party code (tests/extensions)."""
    if not parser_id or not spec.parser_id:
        raise ValueError("parser id required")
    ALLOWLIST[parser_id] = spec


@dataclass
class WorkerResult:
    parser_id: str
    parser_version: str = ""
    ok: bool = False
    output: dict[str, Any] = field(default_factory=dict)
    error_code: str = ""
    error: str = ""
    gap: dict[str, Any] | None = None
    duration_ms: int = 0
    isolated: bool = False
    protocol_version: int = PROTOCOL_VERSION

    def to_dict(self) -> dict[str, Any]:
        return {
            "protocol_version": self.protocol_version,
            "parser_id": self.parser_id,
            "parser_version": self.parser_version,
            "ok": self.ok,
            "output": self.output,
            "error_code": self.error_code,
            "error": self.error,
            "gap": self.gap,
            "duration_ms": self.duration_ms,
            "isolated": self.isolated,
        }


def validate_worker_output(raw: str | bytes, parser_id: str) -> WorkerResult:
    """Validate one bounded worker JSON response against the protocol."""
    if isinstance(raw, bytes):
        if len(raw) > WORKER_RESULT_MAX_BYTES:
            return _gap_result(parser_id, "oversized_result", "worker result exceeds limit")
        try:
            text = raw.decode("utf-8", errors="strict")
        except UnicodeDecodeError:
            return _gap_result(parser_id, "malformed_output", "worker result is not UTF-8")
    else:
        text = raw
        if len(text.encode("utf-8", errors="replace")) > WORKER_RESULT_MAX_BYTES:
            return _gap_result(parser_id, "oversized_result", "worker result exceeds limit")
    try:
        doc = strict_loads(text)
    except ContractError as ex:
        return _gap_result(parser_id, "malformed_output", str(ex))
    if not isinstance(doc, dict):
        return _gap_result(parser_id, "malformed_output", "worker result must be an object")
    if doc.get("protocol_version") != PROTOCOL_VERSION:
        return _gap_result(parser_id, "protocol_mismatch", "unsupported worker protocol version")
    if doc.get("parser_id") != parser_id:
        return _gap_result(parser_id, "malformed_output", "worker returned a different parser id")
    ok = doc.get("ok")
    if not isinstance(ok, bool):
        return _gap_result(parser_id, "malformed_output", "ok must be boolean")
    output = doc.get("output")
    if output is None:
        output = {}
    if not isinstance(output, dict):
        return _gap_result(parser_id, "malformed_output", "output must be an object")
    # Bound nesting and size of the validated result.
    try:
        encoded = canonical_json(output).encode()
    except (ContractError, UnicodeEncodeError) as ex:
        return _gap_result(parser_id, "malformed_output", str(ex))
    if len(encoded) > WORKER_RESULT_MAX_BYTES:
        return _gap_result(parser_id, "oversized_result", "worker output exceeds limit")
    return WorkerResult(
        parser_id=parser_id,
        parser_version=str(doc.get("parser_version") or ""),
        ok=ok,
        output=output,
        error_code=str(doc.get("error_code") or ("" if ok else "worker_error")),
        error=str(doc.get("error") or "")[:500],
        gap=doc["gap"] if isinstance(doc.get("gap"), dict) else None,
        duration_ms=int(doc.get("duration_ms") or 0),
        isolated=bool(doc.get("isolated", False)),
    )


def _gap_result(parser_id: str, code: str, reason: str, *, isolated: bool = False) -> WorkerResult:
    return WorkerResult(
        parser_id=parser_id,
        ok=False,
        error_code=code,
        error=reason[:500],
        gap={"code": code, "parser": parser_id, "reason": reason[:500]},
        isolated=isolated,
    )


def _docker_available() -> bool:
    return shutil.which("docker") is not None


def _hardened_argv(
    parser_id: str,
    input_path: Path,
    *,
    image: str,
    memory_mb: int = 512,
    pids: int = 64,
    timeout: float = WORKER_TIMEOUT_DEFAULT,
    options: Mapping[str, Any] | None = None,
) -> list[str]:
    """Container argv: non-root, read-only root and input, no network, no new privileges."""
    request = {
        "protocol_version": PROTOCOL_VERSION,
        "parser_id": parser_id,
        "input": "/input/target",
        "options": dict(options or {}),
    }
    return [
        "docker",
        "run",
        "--rm",
        "--network",
        "none",
        "--read-only",
        "--user",
        "65534:65534",
        "--cap-drop",
        "ALL",
        "--security-opt",
        "no-new-privileges",
        "--pids-limit",
        str(pids),
        "--memory",
        f"{memory_mb}m",
        "--cpus",
        "1",
        "--tmpfs",
        "/tmp:rw,noexec,nosuid,size=64m",
        "-v",
        f"{input_path}:/input/target:ro",
        "--entrypoint",
        "python3",
        image,
        "-m",
        "repobeagle.worker_entry",
        json.dumps(request, sort_keys=True),
    ]


def _run_hardened(
    parser_id: str,
    input_path: Path,
    spec: ParserSpec,
    *,
    image: str,
    timeout: float,
    options: Mapping[str, Any] | None,
    budget: Budget | None,
    docker_runner: Callable[..., Any] | None = None,
) -> WorkerResult:
    if docker_runner is None and not _docker_available():
        return _gap_result(
            parser_id,
            "sandbox_unavailable",
            "hardened isolation requested but docker is unavailable; no fallback permitted",
            isolated=True,
        )
    argv = _hardened_argv(parser_id, input_path, image=image, timeout=timeout, options=options)
    runner = docker_runner or subprocess.run
    t0 = time.monotonic()
    try:
        proc = runner(
            argv,
            capture_output=True,
            timeout=timeout,
            env=dict(MINIMAL_ENV),
            check=False,
        )
    except subprocess.TimeoutExpired:
        return _gap_result(
            parser_id, "worker_timeout", f"worker exceeded {timeout}s", isolated=True
        )
    except KeyboardInterrupt:
        raise
    except FileNotFoundError as ex:
        return _gap_result(parser_id, "sandbox_unavailable", str(ex), isolated=True)
    except Exception as ex:
        return _gap_result(parser_id, "worker_crash", f"{type(ex).__name__}: {ex}", isolated=True)
    duration = int((time.monotonic() - t0) * 1000)
    if budget is not None:
        budget.count("parser_calls", 1)
    rc = getattr(proc, "returncode", None)
    stdout = getattr(proc, "stdout", b"") or b""
    stderr = getattr(proc, "stderr", b"") or b""
    if isinstance(stdout, str):
        stdout = stdout.encode("utf-8", "replace")
    if isinstance(stderr, str):
        stderr = stderr.encode("utf-8", "replace")
    if rc != 0:
        if (
            rc == 125
            or b"unable to find image" in stderr.lower()
            or b"no such image" in stderr.lower()
        ):
            return _gap_result(
                parser_id,
                "worker_image_missing",
                stderr[-300:].decode("utf-8", "replace"),
                isolated=True,
            )
        if rc == 137 or rc == 124:
            return _gap_result(
                parser_id, "worker_timeout", stderr[-300:].decode("utf-8", "replace"), isolated=True
            )
        return _gap_result(
            parser_id,
            "worker_crash",
            f"worker exited {rc}: " + stderr[-300:].decode("utf-8", "replace"),
            isolated=True,
        )
    if len(stdout) > WORKER_RESULT_MAX_BYTES:
        return _gap_result(
            parser_id, "oversized_result", "worker stdout exceeds result limit", isolated=True
        )
    res = validate_worker_output(stdout, parser_id)
    res.isolated = True
    res.duration_ms = res.duration_ms or duration
    return res


def run_parser(
    parser_id: str,
    input_path: str | Path,
    *,
    budget: Budget | None = None,
    options: Mapping[str, Any] | None = None,
    mode: str = "auto",
    image: str = WORKER_IMAGE_DEFAULT,
    timeout: float = WORKER_TIMEOUT_DEFAULT,
    docker_runner: Callable[..., Any] | None = None,
) -> WorkerResult:
    """Run one allowlisted parser in isolated or documented lightweight mode.

    mode: "hardened" (no fallback), "lightweight" (low-risk stdlib only), "auto"
    (hardened for high-risk parsers; lightweight for low-risk stdlib parsers).
    """
    spec = ALLOWLIST.get(parser_id)
    if spec is None:
        return _gap_result(parser_id, "parser_not_allowlisted", f"unknown parser {parser_id!r}")
    p = Path(input_path)
    try:
        p.lstat()
        if p.is_symlink() or not p.is_file():
            return _gap_result(parser_id, "invalid_input", "input must be a regular non-link file")
    except OSError as ex:
        return _gap_result(parser_id, "input_unavailable", str(ex))
    if mode not in ("auto", "hardened", "lightweight"):
        return _gap_result(parser_id, "invalid_mode", f"unknown mode {mode!r}")
    if mode == "auto":
        mode = "lightweight" if spec.risk == "low" else "hardened"
    if mode == "lightweight" and spec.risk != "low":
        return _gap_result(
            parser_id,
            "sandbox_unavailable",
            f"parser {parser_id} requires isolated execution; lightweight fallback refused",
        )
    if budget is not None:
        try:
            budget.check_deadline()
        except (BudgetExceeded, Cancelled) as ex:
            return _gap_result(parser_id, "budget_exhausted", str(ex))
        budget.count("parser_calls", 1)
    if mode == "hardened":
        return _run_hardened(
            parser_id,
            p,
            spec,
            image=image,
            timeout=timeout,
            options=options,
            budget=budget,
            docker_runner=docker_runner,
        )
    # Lightweight documented path: low-risk stdlib parser, no network/exec authority.
    t0 = time.monotonic()
    try:
        fn = _resolve_loader(spec.loader)
        out = fn(str(p), dict(options or {}))
        if budget is not None:
            budget.check_deadline()
    except (TimeoutError, subprocess.TimeoutExpired):
        return _gap_result(parser_id, "worker_timeout", f"parser exceeded {timeout}s")
    except (BudgetExceeded, Cancelled) as ex:
        return _gap_result(parser_id, "budget_exhausted", str(ex))
    except Exception as ex:
        return _gap_result(parser_id, "worker_crash", f"{type(ex).__name__}: {ex}")
    if not isinstance(out, dict):
        return _gap_result(parser_id, "malformed_output", "parser output must be an object")
    try:
        encoded = canonical_json(out).encode()
    except (ContractError, UnicodeEncodeError) as ex:
        return _gap_result(parser_id, "malformed_output", str(ex))
    if len(encoded) > WORKER_RESULT_MAX_BYTES:
        return _gap_result(parser_id, "oversized_result", "parser output exceeds limit")
    return WorkerResult(
        parser_id=parser_id,
        parser_version=spec.version,
        ok=True,
        output=out,
        duration_ms=int((time.monotonic() - t0) * 1000),
        isolated=False,
    )


def run_request(request: Mapping[str, Any]) -> dict[str, Any]:
    """Entry point used by the isolated worker process (reads one JSON request)."""
    if request.get("protocol_version") != PROTOCOL_VERSION:
        return _gap_result(
            str(request.get("parser_id") or ""), "protocol_mismatch", "bad protocol"
        ).to_dict()
    parser_id = str(request.get("parser_id") or "")
    spec = ALLOWLIST.get(parser_id)
    if spec is None:
        return _gap_result(parser_id, "parser_not_allowlisted", "unknown parser").to_dict()
    input_path = str(request.get("input") or "")
    options = request["options"] if isinstance(request.get("options"), dict) else {}
    try:
        fn = _resolve_loader(spec.loader)
        out = fn(input_path, options)
        if not isinstance(out, dict):
            raise TypeError("parser output must be an object")
        res = WorkerResult(
            parser_id=parser_id,
            parser_version=spec.version,
            ok=True,
            output=out,
            isolated=True,
        )
    except Exception as ex:
        res = _gap_result(parser_id, "worker_crash", f"{type(ex).__name__}: {ex}", isolated=True)
    return res.to_dict()

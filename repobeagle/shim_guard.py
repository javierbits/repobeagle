"""Assess shimmed commands, dispose the decision and emit one protocol token.

`assess()` runs RepoBeagle's own `scan`/`get` as subprocesses (never executing target
code) and maps their JSON decisions to an `Assessment`. `shim_main()` is the `_shim`
entry point: it parses the check/verify protocol, applies the frozen disposition
table, rewrites the token for pinning or post-execution verification, logs non-ALLOW
decisions locally (redacted, capped) and prints exactly one token line on stdout.

Fail-open on engine error or timeout with a warning; `--strict` / BEAGLE_SHIM_STRICT=1
turns INSUFFICIENT into hold 3 and engine errors into hold 4. BLOCK always holds 2.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from collections.abc import Mapping
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit, urlunsplit

from . import shim_contracts as C
from .core import entry_command

PENDING_TTL_SECONDS = 3600.0
_ARCHIVE_SUFFIX = {"npm": ".tgz", "pypi": ".zip", "cargo": ".tar.gz"}
_OUTCOME_RANK = {C.ALLOW: 0, C.REVIEW: 1, C.INSUFFICIENT: 2, C.BLOCK: 3}
_COMMIT_RE = re.compile(r"^[0-9a-fA-F]{40}$")
_SCP_USER = re.compile(r"^[^/@\s]+@([^/:\s]+:.*)$")


class _Timeout(RuntimeError):
    pass


class _EngineError(RuntimeError):
    pass


# --- subprocess helpers ---------------------------------------------------------
def _sub_env() -> dict[str, str]:
    env = dict(os.environ)
    manifest = C.load_manifest()
    shim_dir = manifest.shim_dir if manifest and manifest.shim_dir else str(C.shim_bin_dir())
    C.strip_path_from(env, shim_dir)
    env.setdefault("BEAGLE_NO_UPDATE_CHECK", "1")
    return env


def _run_repobeagle(args: list[str], timeout: float) -> subprocess.CompletedProcess:
    """Run the RepoBeagle CLI as a child process; tests patch this helper."""
    cmd = entry_command() + list(args)
    try:
        return subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=max(1.0, float(timeout)),
            env=_sub_env(),
            stdin=subprocess.DEVNULL,
        )
    except subprocess.TimeoutExpired as ex:
        raise _Timeout(f"RepoBeagle timed out after {timeout:.0f}s") from ex
    except OSError as ex:
        raise _EngineError(f"could not run RepoBeagle: {ex}") from ex


def _resolve_git(origin: str, ref: str | None = None) -> str:
    """Resolve an exact branch/tag ref (or HEAD) to an immutable commit.

    Exact names only: `main` never matches `feature/main`. An annotated tag resolves
    to its peeled commit (`^{}`). Tests patch this helper.
    """
    from .sources import SourceError, validate_git_origin

    validate_git_origin(origin)
    if ref and _COMMIT_RE.fullmatch(ref):
        return ref.lower()
    env = _sub_env()
    env.update(
        {
            "GIT_TERMINAL_PROMPT": "0",
            "GIT_ASKPASS": "/bin/false",
            "SSH_ASKPASS": "/bin/false",
            "GIT_CONFIG_NOSYSTEM": "1",
        }
    )

    def ls_remote() -> dict[str, str]:
        try:
            proc = subprocess.run(
                ["git", "ls-remote", origin],
                capture_output=True,
                text=True,
                timeout=50,
                env=env,
                stdin=subprocess.DEVNULL,
            )
        except subprocess.TimeoutExpired as ex:
            raise _Timeout("git ls-remote timed out") from ex
        except OSError as ex:
            raise SourceError("resolve_failed", str(ex)) from ex
        if proc.returncode != 0:
            detail = (proc.stderr or proc.stdout or "").strip().splitlines()
            raise SourceError(
                "resolve_failed", detail[-1][:200] if detail else "git ls-remote failed"
            )
        rows: dict[str, str] = {}
        for line in proc.stdout.splitlines():
            parts = line.split()
            if len(parts) == 2:
                rows[parts[1]] = parts[0].lower()
        return rows

    rows = ls_remote()
    if not ref:
        commit = rows.get("HEAD") or ""
        if _COMMIT_RE.fullmatch(commit):
            return commit
        raise SourceError("unresolved_commit", f"no HEAD for {origin}")
    candidates = [f"refs/heads/{ref}", f"refs/tags/{ref}"]
    if ref.startswith("refs/"):
        candidates.insert(0, ref)
    for name in candidates:
        peeled = rows.get(name + "^{}")
        if peeled and _COMMIT_RE.fullmatch(peeled):
            return peeled
        value = rows.get(name)
        if value and _COMMIT_RE.fullmatch(value):
            return value
    raise SourceError("unresolved_commit", f"no exact branch or tag {ref!r} in {origin}")


def _read_json(path: Path) -> dict[str, Any]:
    try:
        doc = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as ex:
        raise _EngineError(f"could not read report JSON: {ex}") from ex
    if not isinstance(doc, dict):
        raise _EngineError("report JSON is not an object")
    return doc


def _redact_subject(subject: str) -> str:
    """Strip credentials, query strings and fragments from a logged subject."""
    text = str(subject or "")
    try:
        if "://" in text:
            parts = urlsplit(text)
            host = parts.hostname or ""
            if parts.port:
                host = f"{host}:{parts.port}"
            return urlunsplit((parts.scheme, host, parts.path, "", ""))
        match = _SCP_USER.match(text)
        if match:
            return match.group(1)
    except ValueError:
        pass
    return text


# --- assessment -----------------------------------------------------------------
def assess(
    request: C.Request,
    *,
    budget: float = C.DEFAULT_BUDGET_SECONDS,
    strict: bool | None = None,
) -> C.Assessment:
    """Assess one classified Request without executing target code."""
    if strict is None:
        strict = C.strict_enabled(C.load_manifest())
    if request.is_pass:
        return C.Assessment(outcome=C.ALLOW, tool=request.tool, subject=request.subject)
    if request.meta.get("assessable") is False:
        return C.Assessment(
            outcome=C.INSUFFICIENT,
            reason=f"Not assessed: {request.meta.get('reason') or 'unsupported invocation'}",
            next_step="Inspect the target manually or run `repobeagle scan <target> --consumer`.",
            reason_codes=("NOT_ASSESSED",),
            binding=C.BINDING_UNBOUND,
            tool=request.tool,
            subject=request.subject,
            action=request.action,
        )
    previous = None
    try:
        previous = signal.signal(signal.SIGALRM, _on_alarm)
        signal.setitimer(signal.ITIMER_REAL, max(1.0, float(budget)))
    except (ValueError, OSError, AttributeError):
        previous = None
    try:
        if request.manager == "git":
            return _assess_git(request, budget)
        if _is_model(request):
            return _assess_model(request, budget)
        if _is_skills(request):
            return _assess_skills(request, budget)
        return _assess_package(request, budget, strict=bool(strict))
    except _Timeout as ex:
        return _error_assessment(request, str(ex))
    except _EngineError as ex:
        return _error_assessment(request, str(ex))
    except Exception as ex:
        return _error_assessment(request, f"{type(ex).__name__}: {ex}")
    finally:
        try:
            signal.setitimer(signal.ITIMER_REAL, 0)
            if previous is not None:
                signal.signal(signal.SIGALRM, previous)
        except (ValueError, OSError, AttributeError):
            pass


def _on_alarm(_signum, _frame):
    raise _Timeout("assessment exceeded its time budget")


def _error_assessment(request: C.Request, reason: str) -> C.Assessment:
    return C.Assessment(
        outcome=C.ERROR,
        reason=reason,
        next_step="Proceeding unguarded; re-run with `--strict` to hold on engine errors.",
        reason_codes=("GUARD_ERROR",),
        binding=C.BINDING_UNBOUND,
        tool=request.tool,
        subject=request.subject,
        action=request.action,
    )


def _is_model(request: C.Request) -> bool:
    return request.manager in (
        "hf",
        "huggingface-cli",
        "modelscope",
        "ms",
        "ms-hub",
        "modelscope-hub",
        "openface",
    )


def _is_skills(request: C.Request) -> bool:
    if request.meta.get("kind") == "skills":
        return True
    return request.manager in (
        "skills",
        "add-skill",
        "npx skills",
        "bunx skills",
        "npm skills",
        "pnpm skills",
        "yarn skills",
    )


def _scan_budget(budget: float) -> str:
    return str(max(1, int(budget - 5)))


def _scan_args(target: str, action: str, out: Path, budget: float, extra: list[str] | None = None):
    args = ["scan", target]
    if extra:
        args += extra
    args += [
        "--consumer",
        "--action",
        action,
        "--json",
        str(out),
        "--no-color",
        "--no-index",
        "--max-seconds",
        _scan_budget(budget),
    ]
    return args


def _decision_from_report(doc: dict[str, Any], action: str) -> dict[str, Any]:
    raw_meta = doc.get("meta")
    meta: dict[str, Any] = raw_meta if isinstance(raw_meta, dict) else {}
    raw_safety = meta.get("safety")
    safety: dict[str, Any] = raw_safety if isinstance(raw_safety, dict) else {}
    raw_decisions = safety.get("decisions")
    decisions: dict[str, Any] = raw_decisions if isinstance(raw_decisions, dict) else {}
    dec = decisions.get(action)
    if isinstance(dec, dict) and dec:
        return dec
    top = doc.get("decision")
    if isinstance(top, dict) and top:
        return top
    return {}


def _outcome(dec: Mapping[str, Any], doc: Mapping[str, Any]) -> str:
    value = str(dec.get("outcome") or "").upper()
    if value in C.OUTCOMES:
        return value
    verdict = str(doc.get("verdict") or "").upper()
    if verdict == "RED":
        return C.BLOCK
    if verdict == "YELLOW":
        return C.REVIEW
    return C.INSUFFICIENT


def _reason_from_report(doc: dict[str, Any], dec: Mapping[str, Any]) -> str:
    raw_findings = doc.get("findings")
    findings: list[Any] = raw_findings if isinstance(raw_findings, list) else []
    picked: list[str] = []
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    for f in sorted(findings, key=lambda x: order.get(str(x.get("severity")), 9)):
        if not isinstance(f, dict):
            continue
        if str(f.get("severity")) not in ("critical", "high", "medium"):
            continue
        rule = f.get("rule") or str(f.get("title") or "?").split(":")[0]
        where = f.get("file") or "?"
        line = f.get("line")
        picked.append(f"{f.get('severity')} {rule} at {where}" + (f":{line}" if line else ""))
        if len(picked) >= 3:
            break
    if picked:
        return "; ".join(picked)
    step = str(dec.get("next_step") or "").strip()
    if step:
        return step
    codes = [str(c) for c in (dec.get("reason_codes") or [])]
    return ", ".join(codes) if codes else "no decisive finding"


def _from_decision(
    doc: dict[str, Any],
    dec: Mapping[str, Any],
    *,
    request: C.Request,
    action: str,
    binding: str,
    fallback_digest: str = "",
) -> C.Assessment:
    outcome = _outcome(dec, doc)
    codes = tuple(str(c) for c in (dec.get("reason_codes") or []))
    next_step = str(dec.get("next_step") or "")
    digest = str(dec.get("subject_digest") or fallback_digest or "")
    reason = _reason_from_report(doc, dec) if outcome != C.ALLOW else ""
    return C.Assessment(
        outcome=outcome,
        reason=reason,
        next_step=next_step,
        reason_codes=codes,
        subject_digest=digest,
        binding=binding if outcome == C.ALLOW else C.BINDING_PREFLIGHT,
        tool=request.tool,
        subject=request.subject,
        action=action,
    )


def _digest(*parts: str) -> str:
    h = hashlib.sha256()
    for part in parts:
        h.update(str(part).encode("utf-8"))
        h.update(b"\0")
    return h.hexdigest()


def _with_details(result: C.Assessment, extra: Mapping[str, Any]) -> C.Assessment:
    details = dict(result.details)
    details.update(extra)
    return C.Assessment(
        outcome=result.outcome,
        reason=result.reason,
        next_step=result.next_step,
        reason_codes=result.reason_codes,
        subject_digest=result.subject_digest,
        binding=result.binding,
        tool=result.tool,
        subject=result.subject,
        action=result.action,
        details=details,
    )


# --- git clone ------------------------------------------------------------------
def _assess_git(request: C.Request, budget: float) -> C.Assessment:
    origin = str(request.meta.get("origin") or request.subject)
    safe_origin = _redact_subject(origin)
    ref = str(request.meta.get("ref") or "") or None
    try:
        commit = _resolve_git(origin, ref)
    except _Timeout:
        raise
    except Exception as ex:
        return _error_assessment(request, f"could not resolve {safe_origin}: {ex}")
    with tempfile.TemporaryDirectory(prefix="beagle-shim-") as td:
        out = Path(td) / "report.json"
        args = _scan_args(origin, "open", out, budget, extra=["--ref", commit])
        _run_repobeagle(args, timeout=budget)
        doc = _read_json(out)
    dec = _decision_from_report(doc, "open")
    if not dec:
        return _error_assessment(request, "scan returned no decision")
    fallback = _digest("git", safe_origin, commit)
    result = _from_decision(
        doc, dec, request=request, action="open", binding=C.BINDING_HEAD, fallback_digest=fallback
    )
    details: dict[str, Any] = {"commit": commit, "origin": safe_origin}
    if result.outcome != C.BLOCK:
        dest = _clone_dest(origin, request)
        verify_id = _write_pending({"kind": "clone", "commit": commit, "dest": str(dest)})
        details["verify_id"] = verify_id
    return _with_details(result, details)


def _clone_dest(origin: str, request: C.Request) -> Path:
    meta = request.meta
    base = Path(str(meta.get("cwd") or request.cwd or os.getcwd())).expanduser()
    dest = str(meta.get("dir") or "")
    bare = bool(meta.get("bare"))
    if dest:
        path = Path(dest).expanduser()
        return path if path.is_absolute() else base / path
    tail = origin.rstrip("/").rsplit("/", 1)[-1].rsplit(":", 1)[-1]
    if tail.endswith(".git"):
        tail = tail[:-4]
    name = tail or "repository"
    return base / (name + ".git" if bare else name)


# --- packages (runners and installs) --------------------------------------------
def _package_items(meta: Mapping[str, Any]) -> list[dict[str, Any]]:
    raw = meta.get("packages")
    if isinstance(raw, list) and raw:
        return [dict(item) for item in raw if isinstance(item, Mapping)]
    return [
        {
            "spec": meta.get("package_spec"),
            "name": meta.get("package"),
            "version": meta.get("version"),
            "pin_style": meta.get("pin_style"),
            "pin_index": meta.get("pin_index"),
            "pin_prefix": meta.get("pin_prefix"),
            "pin_name": meta.get("pin_name"),
            "pin_crate": meta.get("pin_crate"),
            "has_version": meta.get("has_version"),
        }
    ]


def _assess_package(request: C.Request, budget: float, *, strict: bool = False) -> C.Assessment:
    meta = request.meta
    ecosystem = str(meta.get("ecosystem") or "npm")
    items = _package_items(meta)
    if not items or any(not item.get("spec") or not item.get("name") for item in items):
        return _error_assessment(request, "classifier produced no package spec")
    action = "install" if request.action == "install" else "execute"
    pinnable = (request.action == "execute" or request.manager == "cargo") and len(items) == 1
    results: list[tuple[dict[str, Any], C.Assessment]] = []
    resolved_revisions: list[str] = []
    pin_argv: list[str] | None = None
    notes: list[str] = []
    deadline = time.monotonic() + max(1.0, float(budget))
    with tempfile.TemporaryDirectory(prefix="beagle-shim-") as root:
        for idx, item in enumerate(items):
            remaining = deadline - time.monotonic()
            if remaining <= 0.5:
                one = _error_assessment(request, "assessment exceeded its time budget")
                results.append((item, one))
                continue
            sub = Path(root) / f"pkg{idx}"
            sub.mkdir()
            try:
                signal.setitimer(signal.ITIMER_REAL, max(1.0, remaining))
            except (ValueError, OSError, AttributeError):
                pass
            try:
                one, resolved, pin, note = _assess_one_package(
                    request, item, ecosystem, action, remaining, pinnable, sub
                )
            except _Timeout as ex:
                one = _error_assessment(request, str(ex))
                resolved, pin, note = "", None, ""
            except Exception as ex:
                one = _error_assessment(request, f"{item.get('spec')}: {type(ex).__name__}: {ex}")
                resolved, pin, note = "", None, ""
            results.append((item, one))
            if resolved:
                resolved_revisions.append(resolved)
            if pin and pin_argv is None:
                pin_argv = pin
            if note:
                notes.append(f"{item.get('spec')}: {note}")
    chosen = _worst(results, request.run_now, strict=strict)
    binding = C.BINDING_PINNED if pin_argv else C.BINDING_PREFLIGHT
    reasons: list[str] = []
    codes: list[str] = []
    for item, result in results:
        if result.outcome != C.ALLOW and result.reason:
            reasons.append(f"{item.get('spec')}: {result.reason}")
        for code in result.reason_codes:
            if code not in codes:
                codes.append(code)
    if len(results) == 1:
        digest = chosen.subject_digest
    else:
        parts = sorted(
            f"{item.get('spec')}|{result.outcome}|{result.subject_digest}"
            for item, result in results
        )
        digest = _digest("pkgset", *parts) if parts else ""
    final = C.Assessment(
        outcome=chosen.outcome,
        reason="; ".join(dict.fromkeys(reasons)) or chosen.reason,
        next_step=chosen.next_step,
        reason_codes=tuple(codes),
        subject_digest=digest or _digest("pkg", ecosystem, *resolved_revisions),
        binding=binding if chosen.outcome == C.ALLOW else C.BINDING_PREFLIGHT,
        tool=chosen.tool,
        subject=chosen.subject,
        action=chosen.action,
        details={**dict(chosen.details), "transitive_bound": False},
    )
    details: dict[str, Any] = {
        "resolved_revisions": resolved_revisions,
        "binding": binding,
        "transitive_bound": False,
        "assessed_count": len(items),
        "package_outcomes": [
            {
                "spec": item.get("spec"),
                "outcome": result.outcome,
                "digest": result.subject_digest,
            }
            for item, result in results
        ],
    }
    if pin_argv:
        details["pin_argv"] = pin_argv
    if notes:
        details["notes"] = notes
    return _with_details(final, details)


def _worst(
    results: list[tuple[dict[str, Any], C.Assessment]],
    run_now: bool,
    *,
    strict: bool = False,
) -> C.Assessment:
    """Pick the strictest outcome: never let another package weaken a hold."""
    outcomes = [(item, result) for item, result in results]

    def pick(outcome: str) -> C.Assessment | None:
        return next((r for _, r in outcomes if r.outcome == outcome), None)

    block = pick(C.BLOCK)
    if block is not None:
        return block
    if strict:
        insufficient = pick(C.INSUFFICIENT)
        if insufficient is not None:
            return insufficient
        error = pick(C.ERROR)
        if error is not None:
            return error
    if run_now:
        review = pick(C.REVIEW)
        if review is not None:
            return review
    insufficient = pick(C.INSUFFICIENT)
    if insufficient is not None:
        return insufficient
    error = pick(C.ERROR)
    if error is not None:
        return error
    review = pick(C.REVIEW)
    if review is not None:
        return review
    return outcomes[0][1]


def _assess_one_package(
    request: C.Request,
    item: Mapping[str, Any],
    ecosystem: str,
    action: str,
    budget: float,
    pinnable: bool,
    td: Path,
) -> tuple[C.Assessment, str, list[str] | None, str]:
    spec = str(item.get("spec") or "")
    uri = f"{ecosystem}:{spec}"
    get_out = td / "get.json"
    proc = _run_repobeagle(["get", uri, "--json", str(get_out), "--no-color"], timeout=budget)
    if not get_out.is_file():
        if proc.returncode == 3:
            return (
                C.Assessment(
                    outcome=C.INSUFFICIENT,
                    reason=f"could not resolve {uri}: {(proc.stderr or '').strip()[-200:]}",
                    next_step="Resolve the package version explicitly and retry.",
                    reason_codes=("UNRESOLVED",),
                    binding=C.BINDING_UNBOUND,
                    tool=request.tool,
                    subject=request.subject,
                    action=action,
                ),
                "",
                None,
                "",
            )
        raise _EngineError(
            f"get produced no result (exit {proc.returncode}): {(proc.stderr or '').strip()[-200:]}"
        )
    get_doc = _read_json(get_out)
    raw_decisions = get_doc.get("decisions")
    decisions: dict[str, Any] = raw_decisions if isinstance(raw_decisions, dict) else {}
    get_dec = decisions.get(action) or decisions.get("download") or get_doc.get("decision") or {}
    if not isinstance(get_dec, dict):
        get_dec = {}
    resolved = str((get_doc.get("identity") or {}).get("resolved_revision") or "")
    # get supplies identity and integrity only; the scan decides the content verdict.
    # A BLOCK from get (integrity or prohibited capability) is preserved.
    scan_doc: dict[str, Any] = {}
    note = ""
    archive = _stage_archive(get_doc, ecosystem, td)
    if archive is None:
        note = "staged bytes unavailable"
    else:
        scan_out = td / "scan.json"
        scan_proc = _run_repobeagle(
            _scan_args(str(archive), action, scan_out, budget), timeout=budget
        )
        if scan_out.is_file():
            scan_doc = _read_json(scan_out)
        else:
            note = (
                f"scan produced no report (exit {scan_proc.returncode}): "
                f"{(scan_proc.stderr or '').strip()[-160:]}"
            )
    get_outcome = _outcome(get_dec, {})
    scan_dec = _decision_from_report(scan_doc, action) if scan_doc else {}
    if get_outcome == C.BLOCK:
        dec = dict(get_dec)
        doc = get_doc
    elif scan_dec:
        dec = dict(scan_dec)
        doc = scan_doc
    else:
        dec = dict(get_dec)
        doc = get_doc
    pin_argv = _pin_argv(request, item, resolved) if pinnable else None
    binding = C.BINDING_PINNED if pin_argv else C.BINDING_PREFLIGHT
    result = _from_decision(
        doc,
        dec,
        request=request,
        action=action,
        binding=binding,
        fallback_digest=_digest("pkg", ecosystem, resolved or spec),
    )
    if note and result.outcome == C.ALLOW:
        result = C.Assessment(
            outcome=C.INSUFFICIENT,
            reason=f"{note}; package evidence is incomplete",
            next_step="Re-run `repobeagle get` and scan the staged artifact.",
            reason_codes=("BYTES_UNAVAILABLE",),
            subject_digest=result.subject_digest,
            binding=C.BINDING_PREFLIGHT,
            tool=request.tool,
            subject=request.subject,
            action=action,
        )
    return result, resolved, pin_argv, note


def _pin_argv(request: C.Request, item: Mapping[str, Any], resolved: str) -> list[str] | None:
    style = str(item.get("pin_style") or "")
    argv = list(request.argv)
    if not style:
        return None
    if style == "cargo_version":
        crate = str(item.get("pin_crate") or item.get("name") or "")
        version = _resolved_version(resolved, "cargo")
        if not crate or not version or item.get("has_version"):
            return None
        pinned = argv + ["--version", version]
        return pinned if pinned != argv else None
    idx = item.get("pin_index")
    if not isinstance(idx, int) or not (0 <= idx < len(argv)):
        return None
    name = str(item.get("pin_name") or item.get("name") or "")
    version = _resolved_version(resolved, style)
    if not name or not version:
        return None
    if style == "npm":
        pinned_spec = f"{name}@{version}"
    elif style == "pypi":
        pinned_spec = f"{name}=={version}"
    else:
        return None
    prefix = str(item.get("pin_prefix") or "")
    pinned = list(argv)
    pinned[idx] = prefix + pinned_spec
    return pinned if pinned != argv else None


def _resolved_version(resolved: str, style: str) -> str:
    text = str(resolved or "").strip()
    if not text:
        return ""
    if style == "pypi":
        if "==" in text:
            return text.split("==", 1)[1].strip()
        return ""
    if "@" in text:
        return text.rsplit("@", 1)[1].strip()
    return ""


def _archive_suffix(ecosystem: str, manifest_path: str) -> str:
    low = str(manifest_path or "").lower()
    if low.endswith((".tar.gz", ".tgz")):
        return ".tar.gz"
    if low.endswith((".zip", ".whl")):
        return ".zip"
    return _ARCHIVE_SUFFIX.get(ecosystem, ".zip")


def _stage_archive(get_doc: Mapping[str, Any], ecosystem: str, td: Path) -> Path | None:
    raw_result = get_doc.get("result")
    result: dict[str, Any] = raw_result if isinstance(raw_result, dict) else {}
    raw_blobs = result.get("blobs")
    blobs: list[Any] = raw_blobs if isinstance(raw_blobs, list) else []
    if not blobs:
        return None
    blob = next((b for b in blobs if isinstance(b, dict) and b.get("digest")), None)
    if blob is None:
        return None
    digest = str(blob.get("digest") or "")
    try:
        from .store import Store

        source = Store().blob_path(digest)
        if not source.is_file():
            return None
        suffix = _archive_suffix(ecosystem, str(blob.get("path_in_manifest") or ""))
        dest = td / f"artifact{suffix}"
        shutil.copyfile(source, dest)
        return dest
    except Exception:
        return None


# --- models ---------------------------------------------------------------------
def _assess_model(request: C.Request, budget: float) -> C.Assessment:
    meta = request.meta
    target = str(meta.get("target") or request.subject)
    revision = str(meta.get("revision") or "") or None
    immutable = bool(revision and _COMMIT_RE.fullmatch(revision))
    pre_commit = revision.lower() if immutable and revision else ""
    if not pre_commit:
        try:
            pre_commit = _resolve_git(target, revision)
        except _Timeout:
            raise
        except Exception:
            pre_commit = ""
    with tempfile.TemporaryDirectory(prefix="beagle-shim-") as td:
        out = Path(td) / "report.json"
        extra = ["--ref", revision] if revision else []
        _run_repobeagle(_scan_args(target, "download", out, budget, extra=extra), timeout=budget)
        doc = _read_json(out)
    dec = _decision_from_report(doc, "download")
    if not dec:
        return _error_assessment(request, "scan returned no decision")
    fallback = _digest("model", _redact_subject(target), revision or "")
    result = _from_decision(
        doc,
        dec,
        request=request,
        action="download",
        binding=C.BINDING_PREFLIGHT,
        fallback_digest=fallback,
    )
    details: dict[str, Any] = {
        "repo_id": meta.get("repo_id"),
        "revision": revision or "",
        "commit": pre_commit,
    }
    if pre_commit and not immutable and result.outcome != C.BLOCK:
        verify_id = _write_pending(
            {
                "kind": "model",
                "target": _redact_subject(target),
                "revision": revision,
                "commit": pre_commit,
            }
        )
        details["verify_id"] = verify_id
    return _with_details(result, details)


# --- skills ---------------------------------------------------------------------
def _assess_skills(request: C.Request, budget: float) -> C.Assessment:
    meta = request.meta
    source = str(meta.get("source") or request.subject)
    ref = str(meta.get("ref") or "")
    selectors = meta.get("skill_selectors")
    if not isinstance(selectors, list):
        selectors = [meta.get("skill_selector")] if meta.get("skill_selector") else []
    extra: list[str] = []
    if ref:
        extra += ["--ref", ref]
    for sel in selectors:
        if sel:
            extra += ["--skill-selector", str(sel)]
    with tempfile.TemporaryDirectory(prefix="beagle-shim-") as td:
        out = Path(td) / "report.json"
        _run_repobeagle(_scan_args(source, "install", out, budget, extra=extra), timeout=budget)
        doc = _read_json(out)
    dec = _decision_from_report(doc, "install")
    if not dec:
        return _error_assessment(request, "scan returned no decision")
    fallback = _digest("skills", source, ref, *[str(s) for s in selectors])
    result = _from_decision(
        doc,
        dec,
        request=request,
        action="install",
        binding=C.BINDING_PREFLIGHT,
        fallback_digest=fallback,
    )
    return _with_details(
        result, {"skill_selectors": [str(s) for s in selectors], "preflight_only": True}
    )


# --- pending records, log -------------------------------------------------------
def _write_pending(record: Mapping[str, Any]) -> str:
    ident = secrets.token_hex(8)
    path = C.pending_dir() / f"{ident}.json"
    try:
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        data = dict(record)
        data["created_at"] = time.time()
        path.write_text(json.dumps(data, sort_keys=True) + "\n", encoding="utf-8")
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass
    except OSError:
        pass
    return ident


def _read_pending(ident: str) -> dict[str, Any] | None:
    if not ident or any(ch not in "0123456789abcdef" for ch in ident):
        return None
    path = C.pending_dir() / f"{ident}.json"
    try:
        doc = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if not isinstance(doc, dict):
        return None
    if time.time() - float(doc.get("created_at") or 0) > PENDING_TTL_SECONDS:
        _drop_pending(ident)
        return None
    return doc


def _drop_pending(ident: str) -> None:
    if not ident or any(ch not in "0123456789abcdef" for ch in ident):
        return
    try:
        (C.pending_dir() / f"{ident}.json").unlink()
    except OSError:
        pass


def _log_decision(
    request: C.Request, assessment: C.Assessment, disposition: C.Disposition, token: C.Token
) -> None:
    if not disposition.log:
        return
    path = C.log_path()
    token_summary = token.kind if token.kind != C.HOLD else f"{C.HOLD}:{token.arg}"
    entry = {
        "ts": time.time(),
        "tool": request.tool,
        "subject": _redact_subject(request.subject),
        "digest": assessment.subject_digest,
        "outcome": assessment.outcome,
        "binding": assessment.binding,
        "reason_codes": sorted(set(assessment.reason_codes)),
        "token": token_summary,
    }
    try:
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        with path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(entry, sort_keys=True) + "\n")
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass
        if path.stat().st_size > C.LOG_MAX_BYTES:
            lines = path.read_text(encoding="utf-8").splitlines()
            kept = lines[-C.LOG_KEEP_LINES :]
            tmp = path.with_name(f".{path.name}.{os.getpid()}.tmp")
            tmp.write_text("\n".join(kept) + "\n", encoding="utf-8")
            try:
                os.chmod(tmp, 0o600)
            except OSError:
                pass
            os.replace(tmp, path)
    except OSError:
        pass


# --- _shim entry point ----------------------------------------------------------
def shim_main(argv: list[str]) -> int:
    if not argv:
        print("repobeagle: _shim requires check or verify", file=sys.stderr)
        return 2
    sub, rest = argv[0], argv[1:]
    if sub == "check":
        return _shim_check(rest)
    if sub == "verify":
        return _shim_verify(rest)
    print(f"repobeagle: unknown _shim subcommand {sub!r}", file=sys.stderr)
    return 2


def _parse_check_args(args: list[str]) -> tuple[str, dict[str, Any], list[str]]:
    tool = ""
    opts: dict[str, Any] = {"real": "", "pid": "", "tty": False, "strict": False}
    tool_args: list[str] = []
    i = 0
    while i < len(args):
        tok = args[i]
        if tok == "--":
            tool_args = args[i + 1 :]
            break
        if tok in ("--real", "--pid") and i + 1 < len(args):
            opts[tok[2:]] = args[i + 1]
            i += 2
            continue
        if tok == "--tty":
            opts["tty"] = True
            i += 1
            continue
        if tok == "--strict":
            opts["strict"] = True
            i += 1
            continue
        if tok.startswith("--real="):
            opts["real"] = tok.split("=", 1)[1]
            i += 1
            continue
        if tok.startswith("--pid="):
            opts["pid"] = tok.split("=", 1)[1]
            i += 1
            continue
        if tok == "--key" and i + 1 < len(args):
            opts["key"] = args[i + 1]
            i += 2
            continue
        if tok.startswith("--key="):
            opts["key"] = tok.split("=", 1)[1]
            i += 1
            continue
        if not tool and not tok.startswith("-"):
            tool = tok
            i += 1
            continue
        i += 1
    return tool, opts, tool_args


def _shim_check(args: list[str]) -> int:
    tool, opts, tool_args = _parse_check_args(args)
    if not tool:
        print("repobeagle: _shim check requires a tool name", file=sys.stderr)
        return 2
    full_argv = [tool, *tool_args]
    real = str(opts.get("real") or "")
    key = str(opts.get("key") or "")
    seen = [entry for entry in str(os.environ.get(C.ENV_SEEN) or "").split(";") if entry]
    if real and key:
        if key in seen:
            print(C.make_token(C.SKIP, real).line())
            return 0
        real_part, _, rest = key.partition("#")
        pwdh = rest.partition(":")[0]
        prefix = f"{real_part}#{pwdh}:"
        if sum(1 for entry in seen if entry.startswith(prefix)) >= 32:
            print(C.make_token(C.SKIP, real).line())
            return 0
    manifest = C.load_manifest()
    strict = bool(opts.get("strict")) or C.strict_enabled(manifest)
    from .shim_classify import classify

    try:
        request = classify(tool, full_argv, cwd=os.getcwd(), env=os.environ)
    except Exception as ex:
        from .shim_contracts import Request

        request = Request(
            tool=tool,
            argv=tuple(full_argv),
            cwd=os.getcwd(),
            kind="fetch",
            action="install",
            manager=tool,
            run_now=True,
            meta={"assessable": False, "reason": f"classifier error: {type(ex).__name__}"},
        )
    if request.is_pass:
        print(C.PROCEED)
        return 0
    assessment = assess(request, budget=C.DEFAULT_BUDGET_SECONDS, strict=strict)
    approve = C.env_approve_matches(assessment)
    disposition = C.dispose(
        assessment,
        strict=strict,
        tty=bool(opts.get("tty")),
        run_now=request.run_now,
        approve=approve,
    )
    token = disposition.token
    if disposition.ask:
        if _ask_tty(disposition.notice):
            token = C.make_token(C.PROCEED)
        else:
            hold = C.make_token(C.HOLD, str(disposition.ask_hold))
            print(_ask_declined_notice(assessment, disposition), file=sys.stderr)
            _log_decision(request, assessment, disposition, hold)
            print(hold.line())
            return 0
    elif disposition.notice:
        print(disposition.notice, file=sys.stderr)
    if token.kind == C.PROCEED:
        pin = assessment.details.get("pin_argv")
        if isinstance(pin, (list, tuple)) and list(pin) != full_argv:
            try:
                token = C.argv_token(list(pin))
            except ValueError:
                token = C.make_token(C.PROCEED)
        elif assessment.details.get("verify_id"):
            token = C.make_token(C.VERIFY, str(assessment.details["verify_id"]))
    _log_decision(request, assessment, disposition, token)
    print(token.line())
    return 0


def _ask_declined_notice(assessment: C.Assessment, disposition: C.Disposition) -> str:
    label = "INSUFFICIENT" if disposition.ask_hold == C.EXIT_INSUFFICIENT else "REVIEW"
    lines = [f"repobeagle: HELD {label}", f"  {assessment.reason or 'review declined'}"]
    if assessment.subject_digest:
        lines.append(f"  Approve this exact artifact: {C.ENV_APPROVE}={assessment.subject_digest}")
    lines.append(f"  Binding: {assessment.binding}. Transitive dependencies are not covered.")
    return "\n".join(lines)


def _ask_tty(notice: str) -> bool:
    """Prompt on /dev/tty using separate read and write handles; tests patch this."""
    try:
        with open("/dev/tty", "w", encoding="utf-8", errors="replace") as out:
            out.write(notice)
            out.flush()
        with open("/dev/tty", encoding="utf-8", errors="replace") as inp:
            answer = inp.readline()
    except OSError:
        return False
    return answer.strip().lower() in ("y", "yes")


def _shim_verify(args: list[str]) -> int:
    if not args:
        print("repobeagle: _shim verify requires an id", file=sys.stderr)
        return 2
    ident = args[0]
    record = _read_pending(ident)
    if record is None:
        print("repobeagle: verification record is missing or expired", file=sys.stderr)
        return 3
    try:
        kind = str(record.get("kind") or "")
        if kind == "clone":
            return _verify_clone(record)
        if kind == "model":
            return _verify_model(record)
        return 0
    finally:
        _drop_pending(ident)


def _verify_clone(record: Mapping[str, Any]) -> int:
    dest = str(record.get("dest") or "")
    commit = str(record.get("commit") or "")
    if not dest or not commit:
        print("repobeagle: clone verification record is incomplete", file=sys.stderr)
        return 3
    env = dict(os.environ, GIT_TERMINAL_PROMPT="0", GIT_CONFIG_NOSYSTEM="1")
    try:
        proc = subprocess.run(
            ["git", "-C", dest, "rev-parse", "HEAD"],
            capture_output=True,
            text=True,
            timeout=30,
            env=env,
            stdin=subprocess.DEVNULL,
        )
    except (OSError, subprocess.TimeoutExpired) as ex:
        print(f"repobeagle: could not verify checkout HEAD: {ex}", file=sys.stderr)
        return 3
    head = (proc.stdout or "").strip().lower()
    if proc.returncode != 0 or not head:
        print(
            "repobeagle: could not verify checkout HEAD; do not assume it matches the scan",
            file=sys.stderr,
        )
        return 3
    if head != commit.lower():
        print(
            f"repobeagle: checkout HEAD {head} does not match the scanned commit {commit};"
            " do not use this checkout",
            file=sys.stderr,
        )
        return 2
    return 0


def _verify_model(record: Mapping[str, Any]) -> int:
    target = str(record.get("target") or "")
    revision = record.get("revision") or None
    expected = str(record.get("commit") or "")
    if not target or not expected:
        return 3
    try:
        current = _resolve_git(target, revision)
    except _Timeout:
        print(f"repobeagle: could not re-resolve {target}: timed out", file=sys.stderr)
        return 3
    except Exception as ex:
        print(f"repobeagle: could not re-resolve {target}: {ex}", file=sys.stderr)
        return 3
    if current != expected:
        print(
            f"repobeagle: {target} moved from {expected[:12]} to {current[:12]} after the scan;"
            " the download may not match the scanned revision",
            file=sys.stderr,
        )
        return 0
    return 0

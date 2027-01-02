"""Build safety facts and report blocks from a scan (T02/T03/T04/T05).

Keeps the CLI integration small: turns scanner results, coverage and policy context
into the typed `facts` mapping consumed by the pure decision engine and into the
`meta.safety` report block verified by the contracts reader.
"""

from __future__ import annotations

import os
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from .contracts import (
    ACTION_SET,
    ACTIONS,
    SCHEMA_VERSION,
    Coverage,
    Decision,
    Request,
    digest_of,
)
from .decisions import decide_all_actions
from .policy_context import PolicyContext

DEPENDENCY_FILES = frozenset(
    {
        "package.json",
        "package-lock.json",
        "pnpm-lock.yaml",
        "yarn.lock",
        "requirements.txt",
        "pyproject.toml",
        "poetry.lock",
        "uv.lock",
        "Pipfile",
        "Pipfile.lock",
        "Cargo.toml",
        "Cargo.lock",
        "go.mod",
        "go.sum",
        "Gemfile",
        "Gemfile.lock",
        "composer.json",
        "composer.lock",
    }
)

ENTRY_NAMES = frozenset(
    {
        "package.json",
        "pyproject.toml",
        "setup.py",
        "setup.cfg",
        "cargo.toml",
        "go.mod",
        "makefile",
        "dockerfile",
        "main.py",
        "app.py",
        "cli.py",
        "__main__.py",
        "index.js",
        "main.js",
        "server.js",
    }
)

MODEL_PARSERS = {
    ".gguf": "gguf-header",
    ".safetensors": "safetensors-header",
    ".onnx": "onnx-graph",
    ".h5": "hdf5",
    ".keras": "keras",
    ".pt": "pickle",
    ".pth": "pickle",
    ".ckpt": "pickle",
    ".pb": "savedmodel",
    ".plan": "tensorrt",
    ".engine": "tensorrt",
}


def coverage_contract(cov: Mapping[str, Any] | None) -> dict[str, Any]:
    """Convert scanner coverage counters into the versioned Coverage contract."""
    cov = cov if isinstance(cov, Mapping) else {}
    dims = cov["dimensions"] if isinstance(cov.get("dimensions"), Mapping) else {}
    c = Coverage(
        bytes_inspected=int(cov.get("bytes_scanned") or 0),
        bytes_eligible=int(cov.get("bytes_total") or 0),
        ranges=[{"start": 0, "end": int(cov.get("bytes_scanned") or 0)}]
        if cov.get("bytes_scanned")
        else [],
        unknown_totals=[],
    )
    for dim in Coverage.DIMENSIONS:
        raw = dims.get(dim)
        if isinstance(raw, Mapping):
            vals = {k: max(0, int(raw.get(k, 0) or 0)) for k in Coverage.COUNTERS}
            if (
                sum(vals[k] for k in ("inspected", "partial", "skipped", "failed"))
                > vals["eligible"]
            ):
                vals["eligible"] = sum(
                    vals[k] for k in ("inspected", "partial", "skipped", "failed")
                )
            setattr(c, dim, vals)
    return c.to_dict()


def _finding_counts(findings: list[dict[str, Any]], key: str) -> dict[str, int]:
    out: dict[str, int] = {}
    for f in findings:
        if f.get(key) in ("critical", "high", "medium", "low", "info"):
            out[f[key]] = out.get(f[key], 0) + 1
    return out


def _check(status: str, reason: str = "", evidence_ids: list[str] | None = None) -> dict[str, Any]:
    return {"status": status, "reason": reason, "evidence_ids": list(evidence_ids or [])}


def _tool_check(events: Mapping[str, Any], tool: str) -> tuple[str, str]:
    checks = events.get("checks") if isinstance(events, Mapping) else None
    if not isinstance(checks, Mapping):
        return "missing", "inspection events unavailable"
    row = checks.get(tool)
    if not isinstance(row, Mapping):
        return "missing", f"{tool} did not run"
    status = str(row.get("status") or "missing")
    if status == "not_applicable":
        return "not_applicable", "no applicable files"
    if status == "complete":
        return "complete", ""
    if status == "unavailable":
        return "missing", f"{tool} unavailable"
    if status == "partial":
        return "partial", f"{tool} partially completed"
    if status == "failed":
        return "failed", f"{tool} failed"
    if status == "timed_out":
        return "partial", f"{tool} timed out"
    return "missing", f"{tool} status {status}"


def _model_files(src: Path | None) -> list[Path]:
    if src is None or not Path(src).is_dir():
        return []
    from .core import iter_files
    from .modelmeta import WEIGHT_EXT

    return [p for p in iter_files(src) if p.suffix.lower() in WEIGHT_EXT]


def _inspect_model_headers(files: list[Path]) -> tuple[str, str, list[str]]:
    """Static header parse of local model containers. Returns (status, reason, formats)."""
    if not files:
        return "not_applicable", "no model files", []
    formats: list[str] = []
    for p in files:
        ext = p.suffix.lower()
        formats.append(ext)
        try:
            if ext == ".safetensors":
                from .modelmeta import read_safetensors

                header, info = read_safetensors(p)
                if header is None:
                    return "failed", f"{p.name}: safetensors header unreadable", formats
                if not info.get("complete"):
                    return "partial", f"{p.name}: safetensors header incomplete", formats
            elif ext == ".gguf":
                from .modelmeta import read_header

                metadata, info = read_header(p)
                if metadata is None and info.get("error"):
                    return "failed", f"{p.name}: gguf header unreadable", formats
                if not info.get("complete"):
                    return "partial", f"{p.name}: gguf header incomplete", formats
            else:
                return (
                    "partial",
                    f"{p.name}: {MODEL_PARSERS.get(ext, 'unknown')} parser unavailable",
                    formats,
                )
        except Exception as ex:
            return "failed", f"{p.name}: {type(ex).__name__}", formats
    return "complete", "", formats


def _entry_point_present(src: Path | None, cov: Mapping[str, Any]) -> tuple[bool, str]:
    if int(cov.get("files_scanned") or 0) <= 0:
        return False, "no text/code file was inspected"
    if src is None or not Path(src).is_dir():
        return False, "snapshot not available for entry-point check"
    from .core import CODE_EXT, iter_files, read_text

    for p in iter_files(src):
        name = p.name.lower()
        if name in ENTRY_NAMES:
            return True, ""
        if p.suffix.lower() in CODE_EXT:
            text = read_text(p)
            if text is not None:
                first = text.splitlines()[0] if text.splitlines() else ""
                if first.startswith("#!") or p.stat().st_mode & 0o111:
                    return True, ""
                return True, ""  # an inspected source file is a candidate entry surface
    return False, "no inspected code or executable entry point"


def _runtime_declared(src: Path | None) -> tuple[bool, str]:
    if src is None or not Path(src).is_dir():
        return False, "snapshot not available"
    from .core import iter_files

    langs = {
        ".py": "python",
        ".js": "node",
        ".ts": "node",
        ".sh": "shell",
        ".rs": "rust",
        ".go": "go",
    }
    for p in iter_files(src):
        if p.suffix.lower() in langs:
            return True, langs[p.suffix.lower()]
    return False, "no declared interpreter or runtime"


def build_scan_facts(
    *,
    src: str | Path | None,
    target: str,
    action: str,
    findings: list[dict[str, Any]],
    suppressed: list[dict[str, Any]],
    coverage: Mapping[str, Any] | None,
    res: Mapping[str, Any] | None,
    meta: Mapping[str, Any] | None,
    policy_ctx: PolicyContext,
    commit: str | None = None,
    archive_summary: Mapping[str, Any] | None = None,
    metadata_only: bool = False,
    fast: bool = False,
    privacy_only: bool = False,
    no_privacy: bool = False,
    since: str | None = None,
    loader: str | None = None,
    platform: Mapping[str, Any] | None = None,
    selected_paths: list[str] | None = None,
    subject_digest: str | None = None,
    unresolved: list[dict[str, Any]] | None = None,
    identity_mismatch: bool = False,
    integrity_status: str | None = None,
) -> dict[str, Any]:
    """Assemble the pure-decision facts for a scan result."""
    src_path = Path(src) if src else None
    res = res or {}
    meta = meta or {}
    cov = dict(coverage or {})
    events = res["evidence_events"] if isinstance(res.get("evidence_events"), Mapping) else {}
    tools = res["tools"] if isinstance(res.get("tools"), Mapping) else meta.get("tools") or {}
    complete = bool(res.get("complete", meta.get("complete", True)))
    if not metadata_only and meta.get("complete") is False:
        complete = False
    files_total = int(cov.get("files_total") or 0)
    dims = cov["dimensions"] if isinstance(cov.get("dimensions"), Mapping) else {}

    def dim_inspected(dim: str) -> int:
        d = dims.get(dim)
        if isinstance(d, Mapping):
            return int(d.get("inspected") or 0) + int(d.get("partial") or 0)
        return 0

    # Dependency manifests present?
    dep_files: list[str] = []
    if src_path is not None and src_path.is_dir():
        from .core import iter_files

        for p in iter_files(src_path):
            if p.name in DEPENDENCY_FILES:
                dep_files.append(str(p.relative_to(src_path)))
    has_deps = bool(dep_files)
    osv_tool = tools.get("osv-scanner") if isinstance(tools, Mapping) else None
    osv_status = "missing"
    if isinstance(osv_tool, Mapping):
        osv_status = str(
            osv_tool.get("status") or ("completed" if osv_tool.get("ok") else "failed")
        )
    elif meta.get("offline_vulnerabilities"):
        db = meta.get("osv_db") or {}
        if isinstance(db, Mapping) and db.get("ecosystems") and not db.get("stale"):
            osv_status = "completed"
    if not has_deps:
        dep_status = "complete"
    elif osv_status == "completed":
        dep_status = "complete"
    else:
        dep_status = "missing"

    # External static scanners: applicable unavailable tools hold static checks.
    scanner_states = {
        name: _tool_check(events, name) for name in ("gitleaks", "semgrep", "guarddog", "bandit")
    }
    static_ok = True
    static_reason = ""
    for name, (status, reason) in scanner_states.items():
        if status in ("missing", "partial", "failed"):
            static_ok = False
            static_reason = reason or f"{name} {status}"
            break
    agent_state = tools.get("agent-checks") if isinstance(tools, Mapping) else None
    agent_ok = not isinstance(agent_state, Mapping) or bool(agent_state.get("ok", True))
    if not agent_ok:
        static_ok = False
        static_reason = "agent checks incomplete"

    # Model inspection
    model_files = _model_files(src_path)
    model_status, model_reason, model_formats = _inspect_model_headers(model_files)
    model_payload = dims["payload"] if isinstance(dims.get("payload"), Mapping) else {}
    payload_complete = bool(
        isinstance(model_payload, Mapping)
        and model_payload.get("eligible", 0) > 0
        and model_payload.get("inspected", 0) == model_payload.get("eligible")
    )

    # Entry point / runtime
    entry_ok, entry_reason = _entry_point_present(src_path, cov)
    runtime_ok, runtime_info = _runtime_declared(src_path)

    # Snapshot identity/digest
    subject_digest = subject_digest or (
        "git-sha1:" + str(commit)
        if commit and len(str(commit)) in (40, 64)
        else digest_of(
            {
                "target": target,
                "commit": commit,
                "coverage": cov,
                "files": files_total,
            }
        )
    )
    snapshot_verified = (
        complete and files_total > 0 and int(cov.get("skipped", {}).get("unreadable", 0) or 0) == 0
    )
    if metadata_only:
        snapshot_verified = False

    # Archive facts
    arch = dict(archive_summary or {})
    arch_format = arch.get("format")
    arch_ok = bool(arch_format) and not arch.get("encrypted")
    arch_truncated = bool(arch.get("truncated"))

    # Scope
    scope_mode = "full"
    if metadata_only:
        scope_mode = "metadata"
    elif fast:
        scope_mode = "fast"
    elif privacy_only:
        scope_mode = "privacy-only"
    elif since:
        scope_mode = "changed"
    elif no_privacy:
        scope_mode = "privacy-excluded"

    # Policy host check for URL targets
    host_ok = True
    if isinstance(target, str) and "://" in target:
        host = target.split("://", 1)[1].split("/", 1)[0].split("@")[-1].split(":")[0]
        host_ok = policy_ctx.host_allowed(host)

    checks: dict[str, dict[str, Any]] = {
        "inventory": _check(
            "complete"
            if files_total > 0 and int(cov.get("skipped", {}).get("unreadable", 0) or 0) == 0
            else "missing",
            "" if files_total > 0 else "empty inventory",
        ),
        "identity": _check(
            "complete" if not identity_mismatch and subject_digest else "missing",
            "identity mismatch" if identity_mismatch else "",
        ),
        "origin-transfer-policy": _check(
            "complete" if host_ok else "missing",
            "" if host_ok else "host denied by trusted policy",
        ),
        "safe-staging": _check(
            "complete" if not metadata_only else "missing", "metadata-only triage"
        ),
        "resource-budget": _check(
            "complete" if complete else "partial", "" if complete else "budget/deadline exhausted"
        ),
        "bounded-selection": _check(
            "complete" if not arch_truncated else "partial",
            "" if not arch_truncated else "selection truncated at a limit",
        ),
        "container-supported": _check(
            "complete" if arch_ok else "missing",
            ""
            if arch_ok
            else ("encrypted container" if arch.get("encrypted") else "no supported container"),
        ),
        "member-inventory": _check(
            "complete" if arch_ok and not arch_truncated else ("partial" if arch_ok else "missing"),
            ""
            if arch_ok and not arch_truncated
            else ("member budget reached" if arch_ok else "no container inventory"),
        ),
        "extract-plan": _check(
            "complete" if arch_ok and not arch_truncated else "missing",
            "" if arch_ok and not arch_truncated else "bounded extraction plan unavailable",
        ),
        "verified-snapshot": _check(
            "complete" if snapshot_verified else "missing",
            "" if snapshot_verified else "snapshot not fully verified",
        ),
        "editor-surface": _check(
            "complete"
            if agent_ok and not metadata_only
            else ("partial" if agent_ok else "missing"),
            ""
            if agent_ok and not metadata_only
            else "editor/workspace surface not fully inspected",
        ),
        "dependency-closure": _check(
            dep_status, "" if dep_status == "complete" else "dependency advisory evidence missing"
        ),
        "bytes-verified": _check(
            "complete" if snapshot_verified and integrity_status != "mismatch" else "missing",
            "integrity mismatch" if integrity_status == "mismatch" else "bytes not fully verified",
        ),
        "hooks-resolved": _check(
            "complete" if agent_ok else "partial", "" if agent_ok else "hook checks incomplete"
        ),
        "static-scanners": _check(
            "complete" if static_ok else "missing",
            "" if static_ok else static_reason,
        ),
        "static-checks": _check(
            "complete" if static_ok else "missing",
            "" if static_ok else static_reason,
        ),
        "offline-consumption": _check(
            "complete" if complete else "missing",
            "" if complete else "offline consumption binding unavailable",
        ),
        "loader-config": _check(
            "complete" if loader else "missing",
            "" if loader else "loader not named",
        ),
        "model-assets": _check(
            "complete"
            if model_files and payload_complete
            else ("missing" if not model_files else "partial"),
            ""
            if model_files and payload_complete
            else ("no model assets selected" if not model_files else "payload not fully verified"),
        ),
        "digest-reconciliation": _check(
            "complete" if model_files and payload_complete and not identity_mismatch else "missing",
            ""
            if model_files and payload_complete and not identity_mismatch
            else "expected digest reconciliation incomplete",
        ),
        "structural-inspection": _check(
            model_status if model_files else "missing",
            model_reason if model_files else "no model assets selected",
        ),
        "external-data-resolved": _check(
            "complete" if not unresolved else "missing",
            "" if not unresolved else "unresolved external reference",
        ),
        "entry-point": _check("complete" if entry_ok else "missing", entry_reason),
        "runtime-identity": _check(
            "complete" if runtime_ok else "missing", "" if runtime_ok else runtime_info
        ),
        "constrained-handoff": _check(
            "complete" if complete and snapshot_verified else "missing",
            "" if complete and snapshot_verified else "constrained handoff unavailable",
        ),
        "capabilities": _check(
            "complete"
            if isinstance(res.get("capabilities"), Mapping)
            or isinstance(meta.get("capabilities"), Mapping)
            else "missing",
            ""
            if isinstance(res.get("capabilities"), Mapping)
            or isinstance(meta.get("capabilities"), Mapping)
            else "capability map unavailable",
        ),
        "isolation-opt-in": _check("missing", "isolated observation was not requested"),
        "sandbox-available": _check("missing", "no approved sandbox selected"),
        "pinned-environment": _check("missing", "no pinned observation environment"),
        "bounded-inputs": _check("missing", "no isolated input plan"),
        "network-policy": _check("missing", "no isolated network policy"),
        "disposable-state": _check("missing", "no disposable observation state"),
    }
    if action == "inspect-isolated" or action not in ACTION_SET:
        pass

    facts: dict[str, Any] = {
        "checks": checks,
        "findings": list(findings) + list(suppressed),
        "identity": {"verified": not identity_mismatch, "mismatch": identity_mismatch},
        "integrity": {
            "status": integrity_status
            or (
                "mismatch"
                if identity_mismatch
                else ("complete" if snapshot_verified else "pending")
            )
        },
        "profile": meta.get("profile") or "balanced",
        "coverage": coverage_contract(cov),
        "scope": {"mode": scope_mode, "partial": scope_mode not in ("full", "privacy-excluded")},
        "complete": complete,
        "unresolved": list(unresolved or []),
        "unsupported_format": bool(model_files) and model_status == "partial" and action == "load",
        "capabilities": _capabilities_list(res.get("capabilities") or meta.get("capabilities")),
        "required_environment": {
            "target_platform": dict(platform or {}),
            "selected_paths": list(selected_paths or []),
        },
        "subject_digest": subject_digest,
        "model_formats": model_formats,
        "dependency_manifests": dep_files,
        "scanner_states": {k: {"status": v[0], "reason": v[1]} for k, v in scanner_states.items()},
    }
    return facts


def _capabilities_list(caps: Any) -> list[str]:
    if not isinstance(caps, Mapping):
        return []
    out = []
    for section in ("network", "filesystem", "processes", "environment", "storage"):
        for e in caps.get(section) or []:
            if isinstance(e, Mapping) and not e.get("doc") and not e.get("test"):
                out.append(f"{section}:{e.get('value')}")
    return sorted(set(out))


def make_request(
    *,
    target: str,
    action: str,
    policy_ctx: PolicyContext,
    ref: str | None = None,
    paths: list[str] | None = None,
    loader: str | None = None,
    runner: str | None = None,
    platform: Mapping[str, Any] | None = None,
    metadata_only: bool = False,
    scheme: str | None = None,
) -> dict[str, Any]:
    scheme = scheme or ("local" if os.path.exists(target) else "git")
    origin = target
    platform = dict(platform or {})
    req = Request(
        scheme=scheme,
        origin=origin,
        target_id=target,
        ref=ref,
        paths=list(paths or []),
        action=action if action in ACTION_SET else "execute",
        loader=loader,
        runner=runner,
        target_os=platform.get("os"),
        arch=platform.get("arch"),
        abi=platform.get("abi"),
        network="denied" if metadata_only else "restricted",
        policy_id=policy_ctx.policy_id,
        budget={},
        report_mode="consumer" if policy_ctx.consumer else "legacy",
    )
    return req.to_dict()


def build_safety_block(
    *,
    src: str | Path | None = None,
    target: str,
    action: str,
    findings: list[dict[str, Any]],
    suppressed: list[dict[str, Any]],
    coverage: Mapping[str, Any] | None,
    res: Mapping[str, Any] | None,
    meta: Mapping[str, Any] | None,
    policy_ctx: PolicyContext,
    commit: str | None = None,
    archive_summary: Mapping[str, Any] | None = None,
    metadata_only: bool = False,
    fast: bool = False,
    privacy_only: bool = False,
    no_privacy: bool = False,
    since: str | None = None,
    loader: str | None = None,
    platform: Mapping[str, Any] | None = None,
    selected_paths: list[str] | None = None,
    subject_digest: str | None = None,
    unresolved: list[dict[str, Any]] | None = None,
    identity_mismatch: bool = False,
    integrity_status: str | None = None,
    risk: str = "GREEN",
    annotations: Mapping[str, Any] | None = None,
    clock: float | None = None,
) -> tuple[dict[str, Any], dict[str, Decision], dict[str, Any]]:
    """Return (meta.safety block, decisions by action, facts)."""
    facts = build_scan_facts(
        src=src,
        target=target,
        action=action,
        findings=findings,
        suppressed=suppressed,
        coverage=coverage,
        res=res,
        meta=meta,
        policy_ctx=policy_ctx,
        commit=commit,
        archive_summary=archive_summary,
        metadata_only=metadata_only,
        fast=fast,
        privacy_only=privacy_only,
        no_privacy=no_privacy,
        since=since,
        loader=loader,
        platform=platform,
        selected_paths=selected_paths,
        subject_digest=subject_digest,
        unresolved=unresolved,
        identity_mismatch=identity_mismatch,
        integrity_status=integrity_status,
    )
    decisions = decide_all_actions({"digest": facts["subject_digest"]}, facts, policy_ctx, clock)
    requested = decisions.get(action) or decisions["execute"]
    exceptions = []
    for f in list(suppressed):
        sup = f.get("suppression") if isinstance(f, Mapping) else None
        if isinstance(sup, Mapping) and sup.get("source") in ("trusted-policy", "policy"):
            exceptions.append(dict(sup))
    safety = {
        "schema": "report-safety",
        "schema_version": 1,
        "request": make_request(
            target=target,
            action=action,
            policy_ctx=policy_ctx,
            ref=(meta or {}).get("ref"),
            paths=selected_paths,
            loader=loader,
            platform=platform,
            metadata_only=metadata_only,
        ),
        "requested_action": requested.action,
        "identity": {
            "target": target,
            "ref": (meta or {}).get("ref"),
            "commit": commit,
            "subject_digest": facts["subject_digest"],
        },
        "coverage": coverage_contract(coverage),
        "tools": {
            k: {"status": v.get("status"), "version": v.get("version")}
            for k, v in ((res or {}).get("tools") or (meta or {}).get("tools") or {}).items()
            if isinstance(v, Mapping)
        },
        "policy": policy_ctx.to_dict(),
        "decisions": {a: d.to_dict() for a, d in sorted(decisions.items())},
        "actions": sorted(decisions),
        "exceptions": exceptions,
        "enforcement": policy_ctx.enforcement,
        "risk": risk,
        "truncated_inputs": False,
    }
    if annotations is not None:
        safety["maintainer_annotations"] = dict(annotations)
    return safety, decisions, facts


def attach_safety_to_report(
    report: dict[str, Any],
    *,
    safety: dict[str, Any],
    decisions: Mapping[str, Decision],
    requested_action: str,
    consumer: bool,
    facts: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Attach meta.safety and, in consumer mode, schema v2 action decision fields."""
    meta = report.setdefault("meta", {})
    meta["safety"] = safety
    meta["evidence_events"] = None  # filled by caller when available
    meta["facts_summary"] = {
        "checks": {
            k: {"status": v.get("status"), "reason": v.get("reason")}
            for k, v in ((facts or {}).get("checks") or {}).items()
        }
        if facts
        else {}
    }
    requested = decisions.get(requested_action) or decisions["execute"]
    if consumer:
        report["schema"] = "report"
        report["schema_version"] = SCHEMA_VERSION
        report["action"] = requested.action
        report["decision"] = requested.to_dict()
        report["decisions"] = {a: d.to_dict() for a, d in sorted(decisions.items())}
        report["risk"] = report.get("verdict")
    return report


def decision_text_lines(decisions: Mapping[str, Decision], requested: str) -> list[str]:
    """Human-readable per-action lines with outcome, reason codes and next step."""
    lines = []
    for action in ACTIONS:
        d = decisions.get(action)
        if d is None:
            continue
        mark = "*" if action == requested else " "
        codes = ", ".join(d.reason_codes) if d.reason_codes else "-"
        lines.append(f" {mark} {action:<16} {d.outcome:<12} {codes}")
        if action == requested and d.next_step:
            lines.append(f"     next: {d.next_step}")
    return lines


def decision_table(
    decisions: Mapping[str, Decision],
    labels: Mapping[str, str] | None = None,
    notes: Mapping[str, str] | None = None,
) -> list[dict[str, Any]]:
    """Stable text/JSON-consistent table: label, outcome, reason codes, next step."""
    labels = labels or {}
    notes = notes or {}
    rows: list[dict[str, Any]] = []
    for action in ACTIONS:
        d = decisions.get(action)
        if d is None:
            continue
        label = labels.get(action, action)
        codes = ", ".join(d.reason_codes) if d.reason_codes else "-"
        line = f"{label:<26} {d.outcome:<12} {codes}"
        if notes.get(action):
            line += f"  ({notes[action]})"
        rows.append(
            {
                "action": action,
                "label": label,
                "outcome": d.outcome,
                "reason_codes": list(d.reason_codes),
                "next_step": d.next_step,
                "line": line,
            }
        )
    return rows


def render_decision_table(rows: list[dict[str, Any]]) -> str:
    out = []
    for row in rows:
        out.append(row["line"])
        if row.get("next_step"):
            out.append(f"{'':<26} next: {row['next_step']}")
    return "\n".join(out)

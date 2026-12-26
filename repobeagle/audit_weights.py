"""`repobeagle audit --weights` / `--all-local`: discover and inspect local model weights.

Discovery covers Hugging Face cache snapshots, Ollama manifests/blobs, LM Studio and
llama.cpp cache trees and explicit `--weights-root` files or directories. Observations are
mirrored into the local inventory (unless `--no-state`) and vanished weight locators under
scanned roots are marked missing. `--verify-source` is the only online path.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
import tempfile
import time
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from . import model_sources, observations, weight_trust
from .local_inventory import LocalInventory
from .rules.version import RULESET_VERSION
from .weight_roots import (
    DEFAULT_MAX_WEIGHT_BYTES,
    DEFAULT_MAX_WEIGHT_FILES,
    discover_weight_roots,
)

SCHEMA = "repobeagle-weight-audit"
SCHEMA_VERSION = 1
MAX_DISCOVERY_DEPTH = 8
MAX_DISCOVERY_ENTRIES = 50000

# Module-level override so tests can inject a fake publisher provider.
HFProvider: Any = None

_GGUF_SPLIT_RE = re.compile(r"^.+-\d{5}-of-\d{5}\.gguf$", re.IGNORECASE)


def _rank(verdict: str) -> int:
    return {"GREEN": 0, "YELLOW": 1, "RED": 2}.get(verdict, 0)


def _recompute(
    result: Mapping[str, Any],
    gaps: list[dict[str, Any]],
    findings: list[dict[str, Any]],
    *,
    extra_reasons: list[str] | tuple[str, ...] = (),
) -> dict[str, Any]:
    out = dict(result)
    out["gaps"] = sorted(gaps, key=lambda g: json.dumps(g, sort_keys=True, default=str))
    out["findings"] = sorted(findings, key=lambda f: json.dumps(f, sort_keys=True, default=str))
    codes = {str(g.get("code") or "") for g in out["gaps"] if g.get("code")}
    reasons = set(result.get("reasons") or []) | codes | set(extra_reasons)
    for f in out["findings"]:
        code = str(f.get("code") or f.get("rule") or "")
        if code:
            reasons.add(code)
    out["reasons"] = sorted(r for r in reasons if r)
    severe = any(str(f.get("severity")) in ("high", "critical") for f in out["findings"])
    incomplete = any(c not in weight_trust._REVIEW_GAP_CODES for c in codes)
    out["complete"] = not incomplete
    if severe:
        out["verdict"], out["outcome"] = "RED", "BLOCK"
    elif incomplete:
        out["verdict"], out["outcome"] = "YELLOW", "INSUFFICIENT"
    elif (
        out.get("custom_code")
        or "opaque_format" in reasons
        or any(c in weight_trust._REVIEW_GAP_CODES for c in codes)
        or any(str(f.get("severity")) == "medium" for f in out["findings"])
    ):
        out["verdict"], out["outcome"] = "YELLOW", "REVIEW"
    return out


def _git_sha1(path: Path) -> str:
    size = path.stat().st_size
    hasher = hashlib.sha1()
    hasher.update(f"blob {size}\0".encode("ascii"))
    with open(path, "rb") as fh:
        while True:
            chunk = fh.read(1024 * 1024)
            if not chunk:
                break
            hasher.update(chunk)
    return hasher.hexdigest()


def _verify_publisher(
    result: Mapping[str, Any], *, inv: LocalInventory | None, now: float
) -> dict[str, Any]:
    raw_claims = result.get("claims")
    claims: Mapping[str, Any] = raw_claims if isinstance(raw_claims, Mapping) else {}
    repo = str(claims.get("repo") or "")
    commit = str(claims.get("commit") or "")
    if not repo or not commit:
        return dict(result)
    gaps = list(result.get("gaps") or [])
    findings = list(result.get("findings") or [])
    try:
        ref = model_sources.parse_model_uri(f"hf://{repo}", revision=commit)
        cls = HFProvider if HFProvider is not None else model_sources.HFProvider
        provider = cls()
        snapshot = provider.resolve(ref)
    except Exception as ex:
        gaps.append(
            {
                "code": "publisher_unresolved",
                "reason": f"{type(ex).__name__}: {ex}"[:300],
            }
        )
        return _recompute(result, gaps, findings, extra_reasons=["publisher_unresolved"])
    resolved_commit = str(getattr(snapshot, "commit", "") or "")
    if resolved_commit and resolved_commit != commit:
        findings.append(
            {
                "code": "publisher_commit_mismatch",
                "rule": "publisher-commit-mismatch",
                "severity": "critical",
                "detail": f"resolved commit {resolved_commit} does not match claimed {commit}",
                "path": "",
            }
        )
        return _recompute(result, gaps, findings)
    provider_files = {
        str(getattr(f, "path", "")): f for f in (getattr(snapshot, "files", None) or [])
    }
    locator = Path(str(result.get("locator") or ""))
    base = locator.parent if locator.is_file() else locator
    if not base.is_dir():
        base = locator.parent
    # Member paths are relative to the target; publisher paths are relative to the snapshot
    # root. Prefix with the target's path inside the snapshot so a subdirectory target
    # (e.g. snapshots/<sha>/transformer) is compared against the right publisher paths.
    prefix = ""
    model_dir, _, layout_commit = weight_trust._hf_layout(locator)
    if model_dir is not None and layout_commit:
        snap_dir = model_dir / "snapshots" / layout_commit
        try:
            # Do not resolve: a weight file inside a snapshot is a symlink into blobs/, and
            # resolving would escape the snapshot path we need for the relative prefix.
            rel_target = locator.relative_to(snap_dir)
        except ValueError:
            try:
                rel_target = locator.resolve().relative_to(snap_dir.resolve())
            except (OSError, ValueError):
                rel_target = Path()
        if rel_target.parts:
            rel_prefix = rel_target if locator.is_dir() else rel_target.parent
            if rel_prefix.parts and rel_prefix.as_posix() != ".":
                prefix = rel_prefix.as_posix()
    mismatch: list[dict[str, Any]] = []
    unverified: list[dict[str, Any]] = []
    for member in result.get("files") or []:
        rel = str(member.get("path") or "")
        if not rel:
            continue
        parts = rel.split("/")
        role = str(member.get("role") or "")
        if role not in ("weights", "code") and (".cache" in parts or rel.endswith(".metadata")):
            continue
        lookup = f"{prefix}/{rel}" if prefix else rel
        pf = provider_files.get(lookup)
        if pf is None:
            if role in ("weights", "code"):
                mismatch.append({"path": rel, "reason": "not listed by publisher"})
            else:
                unverified.append({"code": "publisher_unlisted", "path": rel})
            continue
        expected = str(getattr(pf, "digest", "") or "")
        if expected.startswith("sha256:"):
            actual = str(member.get("digest") or "")
            if expected.lower() != actual.lower():
                mismatch.append({"path": rel, "expected": expected, "actual": actual})
                continue
            expected_size = getattr(pf, "size", None)
            if expected_size is not None and int(expected_size) != int(member.get("size") or 0):
                mismatch.append(
                    {
                        "path": rel,
                        "expected_size": int(expected_size),
                        "actual_size": int(member.get("size") or 0),
                    }
                )
                continue
        elif expected.startswith("git-sha1:"):
            local_path = base / rel
            if local_path.is_symlink():
                local_path = Path(os.path.realpath(local_path))
            try:
                actual_sha = _git_sha1(local_path)
            except OSError as ex:
                unverified.append(
                    {"code": "publisher_unreadable", "path": rel, "reason": str(ex)[:200]}
                )
                continue
            actual_digest = "git-sha1:" + actual_sha
            if actual_digest != expected.lower():
                mismatch.append({"path": rel, "expected": expected, "actual": actual_digest})
                continue
        else:
            unverified.append({"code": "publisher_unverified", "path": rel})
            continue
    if mismatch:
        detail = "; ".join(
            f"{m['path']}: {m.get('reason') or 'digest differs'}" for m in mismatch[:10]
        )
        findings.append(
            {
                "code": "publisher_mismatch",
                "rule": "publisher-mismatch",
                "severity": "critical",
                "detail": detail,
                "path": str(mismatch[0]["path"]),
            }
        )
        if inv is not None:
            try:
                observations.record_digest_evidence(
                    inv,
                    digest=str(result.get("digest") or ""),
                    basis="publisher_match",
                    outcome="BLOCK",
                    source="huggingface",
                    revision=commit,
                    coverage="header",
                    evidence_digest=str(result.get("digest") or ""),
                    now=now,
                )
            except Exception:
                pass
        return _recompute(result, gaps, findings)
    if unverified:
        gaps.extend(unverified)
        return _recompute(result, gaps, findings)
    if str(result.get("verdict")) == "RED":
        return _recompute(
            result,
            gaps,
            findings,
            extra_reasons=[],
        )
    if inv is not None:
        try:
            observations.record_digest_evidence(
                inv,
                digest=str(result.get("digest") or ""),
                basis="publisher_match",
                outcome="ALLOW",
                source="huggingface",
                revision=commit,
                coverage="header",
                evidence_digest=str(result.get("digest") or ""),
                now=now,
            )
        except Exception:
            pass
    out = _recompute(result, gaps, findings, extra_reasons=["publisher_match"])
    return out


def _apply_digest_blocks(
    result: Mapping[str, Any],
    *,
    inv: LocalInventory | None,
    now: float,
) -> dict[str, Any]:
    """RED/BLOCK when the set digest or any member digest is revoked or blocked."""
    if inv is None:
        return dict(result)
    digests: list[str] = []
    own = str(result.get("digest") or "")
    if own:
        digests.append(own)
    for member in result.get("files") or []:
        digest = str(member.get("digest") or "")
        if digest and digest not in digests:
            digests.append(digest)
    revoked: list[str] = []
    blocked: list[str] = []
    for digest in digests:
        try:
            active = observations.active_digest_evidence(inv, digest, now=now)
        except Exception:
            active = []
        for ev in active:
            if str(ev.get("outcome") or "") != "BLOCK":
                continue
            if str(ev.get("basis") or "") == "revocation":
                revoked.append(digest)
            else:
                blocked.append(digest)
    # Active digest evidence only: an earlier BLOCK observation row is not evidence, so an
    # expired revocation or a stale finding cannot keep a digest blocked on every rerun.
    if not revoked and not blocked:
        return dict(result)
    reasons = set(result.get("reasons") or [])
    extra: list[str] = []
    findings = list(result.get("findings") or [])
    if revoked:
        if "revoked" not in reasons:
            extra.append("revoked")
        reasons.add("revoked")
        findings.append(
            {
                "code": "revoked",
                "rule": "revoked",
                "severity": "critical",
                "detail": f"revoked digest(s): {', '.join(sorted(set(revoked))[:5])}",
                "path": "",
            }
        )
    if blocked:
        if "digest_blocked" not in reasons:
            extra.append("digest_blocked")
        reasons.add("digest_blocked")
        findings.append(
            {
                "code": "digest_blocked",
                "rule": "digest-blocked",
                "severity": "critical",
                "detail": f"blocked digest(s): {', '.join(sorted(set(blocked))[:5])}",
                "path": "",
            }
        )
    out = _recompute(result, list(result.get("gaps") or []), findings, extra_reasons=extra)
    out["reasons"] = sorted(set(out.get("reasons") or []) | reasons)
    out["verdict"], out["outcome"] = "RED", "BLOCK"
    return out


def _hf_snapshot_dirs(root_path: Path) -> list[Path]:
    snapshots: list[Path] = []
    if root_path.name.startswith("models--") and (root_path / "snapshots").is_dir():
        model_dirs = [root_path]
    else:
        try:
            model_dirs = sorted(
                p for p in root_path.iterdir() if p.is_dir() and p.name.startswith("models--")
            )
        except OSError:
            model_dirs = []
    for model_dir in model_dirs:
        snap_root = model_dir / "snapshots"
        if not snap_root.is_dir():
            continue
        try:
            entries = sorted(snap_root.iterdir(), key=lambda p: p.name)
        except OSError:
            continue
        for entry in entries:
            if entry.is_dir() and not entry.is_symlink():
                snapshots.append(entry)
    # A root that is itself a snapshot directory.
    parts = root_path.parts
    if "snapshots" in parts:
        idx = len(parts) - 1 - parts[::-1].index("snapshots")
        if idx >= 2 and idx + 1 == len(parts) - 1:
            if parts[idx - 1].startswith("models--"):
                snapshots.append(root_path)
    return sorted(set(snapshots))


def _is_weight_name(name: str, path: Path) -> bool:
    if weight_trust._format_for_name(name) is not None:
        return True
    if Path(name).suffix == "":
        return weight_trust._sniff_format(path) is not None
    return False


_SIDECAR_NAMES = frozenset(
    {
        "config.json",
        "tokenizer_config.json",
        "tokenizer.json",
        "chat_template.jinja",
        "chat_template.json",
        "chat_templates.json",
        "preprocessor_config.json",
        "processor_config.json",
        "generation_config.json",
        "model_manifest.json",
    }
)


def _is_model_sidecar(name: str) -> bool:
    lower = name.lower()
    return (
        lower in _SIDECAR_NAMES
        or lower.endswith(".safetensors.index.json")
        or lower.endswith((".jinja", ".j2"))
        or lower.endswith(".py")
    )


def _discover_generic(
    root_path: Path,
    root_real: str,
    notes: list[str],
    problems: list[str] | None = None,
    *,
    excluded: list[str] | None = None,
) -> list[dict[str, Any]]:
    targets: list[dict[str, Any]] = []
    visited: set[str] = set()
    counter = [0]
    excluded_real = [os.path.realpath(p) for p in (excluded or [])]

    def problem(message: str) -> None:
        notes.append(message)
        if problems is not None:
            problems.append(message)

    def is_excluded(path: Path | str) -> bool:
        real = os.path.realpath(str(path))
        for ex in excluded_real:
            if real == ex or real.startswith(ex.rstrip(os.sep) + os.sep):
                return True
        return False

    # A subdirectory of an HF snapshot holds symlinks into blobs/ inside the same model cache
    # directory; contain those links by the model cache root, not the snapshot subdirectory.
    contain_real = root_real
    hf_model_dir, _, _ = weight_trust._hf_layout(root_path)
    if hf_model_dir is not None:
        contain_real = os.path.realpath(hf_model_dir)

    def under_root(path: str) -> bool:
        try:
            if os.path.commonpath([os.path.realpath(path), contain_real]) == contain_real:
                return True
        except ValueError:
            pass
        return weight_trust._hf_shared_allowed(path, contain_real)

    def walk(directory: Path, depth: int) -> None:
        if depth > MAX_DISCOVERY_DEPTH:
            problem(f"discovery depth limit reached at {directory}")
            return
        real = os.path.realpath(directory)
        if real in visited or is_excluded(directory):
            return
        visited.add(real)
        try:
            entries = sorted(os.scandir(directory), key=lambda e: e.name)
        except OSError as ex:
            problem(f"unreadable directory {directory}: {type(ex).__name__}: {ex}")
            return
        weight_files: list[Path] = []
        other_files: list[Path] = []
        raw_subdirs: list[Path] = []
        subdirs: list[Path] = []
        for entry in entries:
            counter[0] += 1
            if counter[0] > MAX_DISCOVERY_ENTRIES:
                problem("weight discovery entry limit reached")
                return
            if entry.name == ".git":
                continue
            try:
                if entry.is_symlink():
                    real_entry = os.path.realpath(entry.path)
                    if not under_root(entry.path):
                        problem(f"skipping symlink outside root: {entry.path}")
                        continue
                    if entry.is_dir(follow_symlinks=True):
                        raw_subdirs.append(Path(entry.path))
                        if not is_excluded(entry.path):
                            subdirs.append(Path(entry.path))
                    elif entry.is_file(follow_symlinks=True):
                        if _is_weight_name(entry.name, Path(real_entry)):
                            weight_files.append(Path(entry.path))
                        else:
                            other_files.append(Path(entry.path))
                    continue
                if entry.is_dir(follow_symlinks=False):
                    raw_subdirs.append(Path(entry.path))
                    if not is_excluded(entry.path):
                        subdirs.append(Path(entry.path))
                elif entry.is_file(follow_symlinks=False):
                    if _is_weight_name(entry.name, Path(entry.path)):
                        weight_files.append(Path(entry.path))
                    else:
                        other_files.append(Path(entry.path))
            except OSError as ex:
                problem(f"unreadable entry {entry.path}: {type(ex).__name__}: {ex}")
        if weight_files:
            is_root = os.path.abspath(directory) == os.path.abspath(root_path)
            shard_group = len(weight_files) > 1 and all(
                _GGUF_SPLIT_RE.match(p.name) for p in weight_files
            )
            # Model sidecars beside the weights (config, tokenizer, chat template, shard index
            # or custom code) mean this is one model directory, even when a .cache/ folder
            # (hf download --local-dir) sits beside them.
            has_sidecar = any(_is_model_sidecar(p.name) for p in other_files)
            if is_root and not shard_group and not has_sidecar and (raw_subdirs or not other_files):
                for wf in sorted(weight_files, key=lambda p: str(p)):
                    targets.append({"kind": "file", "locator": os.path.abspath(str(wf))})
                for sub in sorted(subdirs, key=lambda p: str(p)):
                    walk(sub, depth + 1)
            else:
                targets.append({"kind": "dir", "locator": os.path.abspath(str(directory))})
            return
        for sub in sorted(subdirs, key=lambda p: str(p)):
            walk(sub, depth + 1)

    walk(root_path, 0)
    return targets


def _ollama_blob_path(blobs_dir: Path, digest: str) -> Path | None:
    text = str(digest or "").strip()
    if text.startswith("sha256:"):
        name = "sha256-" + text.split(":", 1)[1]
    elif text.startswith("sha256-"):
        name = text
    else:
        return None
    if "/" in name or "\\" in name or ".." in name:
        return None
    return blobs_dir / name


def _discover_ollama(
    root_path: Path, notes: list[str], problems: list[str] | None = None
) -> list[dict[str, Any]]:
    manifests_dir = root_path / "manifests"
    blobs_dir = root_path / "blobs"
    if not manifests_dir.is_dir():
        return []

    def problem(message: str) -> None:
        notes.append(message)
        if problems is not None:
            problems.append(message)

    manifest_files: list[Path] = []

    def _walk_error(ex: OSError) -> None:
        problem(f"unreadable ollama manifests directory: {type(ex).__name__}: {ex}")

    for dirpath, dirnames, filenames in os.walk(manifests_dir, onerror=_walk_error):
        dirnames.sort()
        for name in sorted(filenames):
            manifest_files.append(Path(dirpath) / name)
    manifest_files.sort(key=lambda p: str(p))
    targets: list[dict[str, Any]] = []
    for manifest in manifest_files:
        try:
            if manifest.is_symlink() or not manifest.is_file():
                continue
            raw = manifest.read_bytes()[: 2 * 1024 * 1024]
            doc = json.loads(raw.decode("utf-8"))
        except (OSError, ValueError, UnicodeDecodeError) as ex:
            problem(f"unreadable ollama manifest {manifest}: {type(ex).__name__}: {ex}")
            continue
        layers = doc.get("layers") if isinstance(doc, Mapping) else None
        if not isinstance(layers, list):
            problem(f"invalid ollama manifest {manifest}: no layers")
            continue
        paths: list[str] = []
        missing: list[dict[str, Any]] = []
        expectations: list[list[str]] = []
        template_paths: list[str] = []
        for layer in layers:
            if not isinstance(layer, Mapping):
                continue
            digest = str(layer.get("digest") or "").strip()
            blob = _ollama_blob_path(blobs_dir, digest)
            if blob is None:
                continue
            if blob.is_file():
                paths.append(str(blob))
                if digest.startswith("sha256:"):
                    expectations.append([str(blob), digest.lower()])
                media = str(layer.get("mediaType") or "").lower()
                if any(k in media for k in ("template", "system", "params", "messages", "prompt")):
                    template_paths.append(str(blob))
            else:
                missing.append({"code": "missing_blob", "path": str(blob), "digest": digest})
        try:
            model_name = manifest.relative_to(manifests_dir).as_posix()
        except ValueError:
            model_name = manifest.name
        targets.append(
            {
                "kind": "group",
                "locator": os.path.abspath(str(manifest)),
                "paths": sorted(set(paths)),
                "claims": {"model": model_name},
                "extra_gaps": missing,
                "blob_expectations": expectations,
                "template_paths": sorted(set(template_paths)),
            }
        )
    return targets


def _discover_targets(
    root: Mapping[str, Any],
    max_files: int,
    notes: list[str],
    problems: list[str] | None = None,
) -> list[dict[str, Any]]:
    root_path = Path(root["path"])
    root_real = os.path.realpath(root_path)
    if not root_path.exists():
        return []
    if root_path.is_file():
        return [{"kind": "file", "locator": os.path.abspath(str(root_path))}]
    kind = root.get("kind")
    targets: list[dict[str, Any]] = []
    excluded: list[str] = []
    if kind in ("hf", "user"):
        snapshots = _hf_snapshot_dirs(root_path)
        if snapshots:
            for snap in snapshots:
                targets.append({"kind": "dir", "locator": os.path.abspath(str(snap))})
                model_dir, _, _ = weight_trust._hf_layout(snap)
                if model_dir is not None:
                    excluded.append(str(model_dir))
                    shared_blobs = model_dir.parent / "blobs"
                    if (
                        not shared_blobs.is_symlink()
                        and (shared_blobs / ".huggingface-shared-blobs").is_file()
                    ):
                        # Shared Xet blobs are inspected through each snapshot's links.
                        excluded.append(str(shared_blobs))
            if any(
                os.path.abspath(str(snap)) == os.path.abspath(str(root_path)) for snap in snapshots
            ):
                return targets
    if kind == "ollama" or (root_path / "manifests").is_dir():
        ollama_targets = _discover_ollama(root_path, notes, problems)
        if ollama_targets:
            targets.extend(ollama_targets)
            excluded.extend([str(root_path / "manifests"), str(root_path / "blobs")])
    if targets:
        generic = _discover_generic(root_path, root_real, notes, problems, excluded=excluded)
        excluded_real = [os.path.realpath(p) for p in excluded]
        for target in generic:
            locator_real = os.path.realpath(str(target["locator"]))
            if any(
                locator_real == ex or locator_real.startswith(ex.rstrip(os.sep) + os.sep)
                for ex in excluded_real
            ):
                continue
            targets.append(target)
        seen: set[str] = set()
        deduped: list[dict[str, Any]] = []
        for target in targets:
            locator = str(target["locator"])
            if locator in seen:
                continue
            seen.add(locator)
            deduped.append(target)
        return deduped
    return _discover_generic(root_path, root_real, notes, problems)


def _under_root(locator: str, root: str) -> bool:
    if locator == root:
        return True
    return locator.startswith(root.rstrip(os.sep) + os.sep)


def _doc_observation(
    result: Mapping[str, Any],
    root: Mapping[str, Any],
    target: Mapping[str, Any],
    recorded: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    return {
        "locator": result.get("locator"),
        "root": root["path"],
        "root_kind": root["kind"],
        "digest": result.get("digest"),
        "digest_kind": result.get("digest_kind"),
        "format": result.get("format"),
        "verdict": result.get("verdict"),
        "outcome": result.get("outcome"),
        "complete": bool(result.get("complete")),
        "change_state": (recorded or {}).get("change_state"),
        "previous_digest": (recorded or {}).get("previous_digest"),
        "previous_verdict": (recorded or {}).get("previous_verdict"),
        "reasons": list(result.get("reasons") or []),
        "gaps": list(result.get("gaps") or []),
        "findings": list(result.get("findings") or []),
        "custom_code": list(result.get("custom_code") or []),
        "claims": dict(result.get("claims") or {}),
        "coverage": dict(result.get("coverage") or {}),
        "files": [
            {
                "path": f.get("path"),
                "digest": f.get("digest"),
                "size": f.get("size"),
                "role": f.get("role"),
            }
            for f in result.get("files") or []
        ],
    }


def run_audit_weights(
    a: Any, *, inventory: LocalInventory | None = None, now: float | None = None
) -> dict[str, Any]:
    notes: list[str] = []
    weights_roots = list(getattr(a, "weights_root", None) or [])
    no_default = bool(getattr(a, "no_default_roots", False))
    roots = discover_weight_roots(weights_roots, no_default_roots=no_default, notes=notes)
    discovery_incomplete = bool(notes)
    max_files_raw = getattr(a, "max_weight_files", None)
    max_files = int(max_files_raw) if max_files_raw else DEFAULT_MAX_WEIGHT_FILES
    max_bytes_raw = getattr(a, "max_weight_bytes", None)
    max_bytes = int(max_bytes_raw) if max_bytes_raw else DEFAULT_MAX_WEIGHT_BYTES
    verify_source = bool(getattr(a, "verify_source", False))
    no_state = bool(getattr(a, "no_state", False))
    db = getattr(a, "db", None)
    timestamp = time.time() if now is None else float(now)

    inv = inventory
    inventory_failed = False
    if no_state:
        inv = None
    elif inv is None:
        try:
            inv = LocalInventory(db) if db else LocalInventory()
        except Exception as ex:
            notes.append(f"inventory unavailable: {type(ex).__name__}: {ex}")
            inventory_failed = True
            inv = None

    observations_out: list[dict[str, Any]] = []
    observed_locators: set[str] = set()
    markable_roots: list[str] = []
    roots_sorted = sorted(roots, key=lambda r: (str(r.get("kind")), str(r.get("path"))))
    root_incomplete = False
    for root in roots_sorted:
        root_problems: list[str] = []
        try:
            targets = _discover_targets(root, max_files, notes, root_problems)
        except Exception as ex:
            notes.append(f"discovery failed for {root['path']}: {type(ex).__name__}: {ex}")
            root_incomplete = True
            continue
        root_failed = bool(root_problems)
        if root_failed:
            root_incomplete = True
        for target in sorted(targets, key=lambda t: str(t.get("locator"))):
            locator = str(target["locator"])
            reuse_members: list[dict[str, Any]] = []
            if inv is not None:
                try:
                    prev = observations.get_observation(inv, "weight", locator)
                    if prev is not None:
                        reuse_members = observations.observation_members(inv, int(prev["id"]))
                except Exception as ex:
                    notes.append(f"inventory read failed: {type(ex).__name__}: {ex}")
                    inventory_failed = True
                    inv = None
                    reuse_members = []
            try:
                if target["kind"] == "group":
                    result = weight_trust.inspect_weight_group(
                        target.get("paths") or [],
                        locator=locator,
                        root=root["path"],
                        root_kind=str(root["kind"]),
                        max_files=max_files,
                        max_bytes=max_bytes,
                        reuse_members=reuse_members,
                        allow_stat_cache=bool(reuse_members),
                        now=timestamp,
                    )
                else:
                    result = weight_trust.inspect_weight_target(
                        locator,
                        max_files=max_files,
                        max_bytes=max_bytes,
                        reuse_members=reuse_members,
                        allow_stat_cache=bool(reuse_members),
                        now=timestamp,
                    )
            except Exception as ex:
                notes.append(f"inspection failed for {locator}: {type(ex).__name__}: {ex}")
                root_failed = True
                root_incomplete = True
                continue
            extra_gaps = list(target.get("extra_gaps") or [])
            expectations = target.get("blob_expectations") or []
            if expectations:
                members_by_path = {str(m.get("path") or ""): m for m in result.get("files") or []}
                for blob_path, expected_digest in expectations:
                    try:
                        rel = os.path.relpath(str(blob_path), str(root["path"])).replace(
                            os.sep, "/"
                        )
                    except ValueError:
                        rel = Path(str(blob_path)).name
                    member = members_by_path.get(rel)
                    if member is None:
                        continue
                    actual_digest = str(member.get("digest") or "")
                    if actual_digest.lower() != str(expected_digest).lower():
                        extra_gaps.append(
                            {
                                "code": "blob_digest_mismatch",
                                "path": rel,
                                "expected": expected_digest,
                                "actual": actual_digest,
                            }
                        )
            template_paths = list(target.get("template_paths") or [])
            if extra_gaps or template_paths:
                gaps = list(result.get("gaps") or []) + extra_gaps
                findings = list(result.get("findings") or [])
                for tp in template_paths:
                    blob_path = Path(tp)
                    try:
                        raw = blob_path.read_bytes()[: 4 * 1024 * 1024]
                    except OSError as ex:
                        gaps.append(
                            {
                                "code": "template_unreadable",
                                "path": blob_path.name,
                                "reason": f"{type(ex).__name__}: {ex}"[:200],
                            }
                        )
                        continue
                    text = raw.decode("utf-8", "replace")
                    try:
                        from .rules import agent as agent_rules

                        rule_raw: list[dict[str, Any]] = []
                        logical = Path(blob_path.name) / "template.jinja"
                        agent_rules.check_chat_template(Path("."), logical, text, rule_raw)
                        findings.extend(weight_trust._map_rule_findings(rule_raw, str(logical)))
                    except Exception as ex:
                        gaps.append(
                            {
                                "code": "template_check_failed",
                                "path": blob_path.name,
                                "reason": f"{type(ex).__name__}: {ex}"[:200],
                            }
                        )
                result = _recompute(result, gaps, findings)
            claims = dict(result.get("claims") or {})
            claims["root_kind"] = str(root["kind"])
            for key, value in (target.get("claims") or {}).items():
                claims[key] = value
            result["claims"] = claims
            result = _apply_digest_blocks(result, inv=inv, now=timestamp)
            if verify_source and claims.get("repo") and claims.get("commit"):
                result = _verify_publisher(result, inv=inv, now=timestamp)
            if (
                result.get("verdict") == "GREEN"
                and result.get("outcome") == "ALLOW"
                and "publisher_match" not in (result.get("reasons") or [])
            ):
                result = dict(result)
                result["verdict"] = "YELLOW"
                result["outcome"] = "INSUFFICIENT"
                result["reasons"] = sorted(
                    set(result.get("reasons") or []) | {"no_trusted_evidence"}
                )
            recorded: dict[str, Any] | None = None
            if inv is not None:
                try:
                    recorded = observations.record_observation(
                        inv,
                        kind="weight",
                        locator=locator,
                        root=str(root["path"]),
                        root_kind=str(root["kind"]),
                        digest=str(result.get("digest") or ""),
                        digest_kind=str(result.get("digest_kind") or ""),
                        verdict=str(result.get("verdict") or "YELLOW"),
                        outcome=str(result.get("outcome") or "INSUFFICIENT"),
                        complete=bool(result.get("complete")),
                        reasons=result.get("reasons") or [],
                        claims=result.get("claims") or {},
                        coverage=result.get("coverage") or {},
                        ruleset_version=RULESET_VERSION,
                        members=result.get("files") or [],
                        artifact_id=None,
                        inspected_at=timestamp,
                        now=timestamp,
                    )
                except Exception as ex:
                    notes.append(f"inventory write failed: {type(ex).__name__}: {ex}")
                    inventory_failed = True
                    inv = None
            observed_locators.add(locator)
            observations_out.append(_doc_observation(result, root, target, recorded))
        if not root_failed:
            markable_roots.append(str(root["path"]))

    if inv is not None:
        scanned_roots = markable_roots
        try:
            existing = observations.list_observations(inv, kind="weight")
            for obs in existing:
                locator = str(obs.get("locator") or "")
                if locator in observed_locators:
                    continue
                if str(obs.get("change_state") or "") == "missing":
                    continue
                if not any(
                    obs.get("root") == rp or _under_root(locator, rp) for rp in scanned_roots
                ):
                    continue
                observations.mark_missing(inv, kind="weight", locator=locator)
        except Exception as ex:
            notes.append(f"inventory mark_missing failed: {type(ex).__name__}: {ex}")
            inventory_failed = True

    observations_out.sort(
        key=lambda o: (str(o.get("root_kind") or ""), str(o.get("locator") or ""))
    )
    verdict = "GREEN"
    for obs in observations_out:
        if _rank(str(obs.get("verdict") or "YELLOW")) > _rank(verdict):
            verdict = str(obs["verdict"])
    if (inventory_failed or discovery_incomplete or root_incomplete) and _rank(verdict) < _rank(
        "YELLOW"
    ):
        verdict = "YELLOW"

    counts: dict[str, int] = {
        "total": len(observations_out),
        "GREEN": 0,
        "YELLOW": 0,
        "RED": 0,
        "ALLOW": 0,
        "REVIEW": 0,
        "BLOCK": 0,
        "INSUFFICIENT": 0,
    }
    for obs in observations_out:
        v = str(obs.get("verdict") or "")
        o = str(obs.get("outcome") or "")
        if v in counts:
            counts[v] += 1
        if o in counts:
            counts[o] += 1

    roots_doc = [
        {
            "kind": r["kind"],
            "path": r["path"],
            "explicit": bool(r.get("explicit")),
        }
        for r in roots_sorted
    ]
    return {
        "schema": SCHEMA,
        "schema_version": SCHEMA_VERSION,
        "verdict": verdict,
        "counts": counts,
        "roots": roots_doc,
        "observations": observations_out,
        "notes": list(notes),
    }


def _write_json(path: str | Path, doc: Mapping[str, Any]) -> None:
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp = target.with_name(f".{target.name}.tmp.{os.getpid()}")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(doc, fh, indent=2, sort_keys=True)
            fh.write("\n")
        os.replace(tmp, target)
    except Exception:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def cmd_audit_weights(a: Any) -> int:
    doc = run_audit_weights(a)
    json_path = getattr(a, "json", None)
    if json_path:
        try:
            _write_json(json_path, doc)
        except Exception as ex:
            print(f"audit: cannot write {json_path}: {ex}", file=sys.stderr)
            return 1
    for obs in doc["observations"]:
        reasons = obs.get("reasons") or []
        suffix = f" [{', '.join(str(r) for r in reasons)}]" if reasons else ""
        print(f"{obs['verdict']} {obs['outcome']} {obs['locator']}{suffix}")
    for note in doc["notes"]:
        print(f"note: {note}", file=sys.stderr)
    counts = doc["counts"]
    print(
        f"weights: {counts['total']} checked — {counts['GREEN']} GREEN, "
        f"{counts['YELLOW']} YELLOW, {counts['RED']} RED ({doc['verdict']})"
    )
    return {"GREEN": 0, "YELLOW": 1, "RED": 2}.get(str(doc["verdict"]), 1)


def cmd_audit_all_local(a: Any) -> int:
    from . import audit, audit_skills

    args = argparse.Namespace(**vars(a))
    args.skills = True
    args.installed = True
    args.track = True
    args.weights = True
    json_path = getattr(a, "json", None)
    docs: dict[str, Any] = {"skills": None, "packages": None, "weights": None}
    exits: list[int] = []

    def run_sub(key: str, fn: Any) -> int:
        sub_args = argparse.Namespace(**vars(args))
        if not json_path:
            sub_args.json = None
            return int(fn(sub_args))
        with tempfile.TemporaryDirectory() as td:
            sub_json = os.path.join(td, f"{key}.json")
            sub_args.json = sub_json
            rc = int(fn(sub_args))
            target = Path(sub_json)
            if target.is_file():
                try:
                    docs[key] = json.loads(target.read_text(encoding="utf-8"))
                except (OSError, ValueError):
                    docs[key] = None
            return rc

    exits.append(run_sub("skills", audit_skills.cmd_audit_skills))
    exits.append(run_sub("packages", audit.cmd_audit))
    exits.append(run_sub("weights", cmd_audit_weights))
    rc = max(exits) if exits else 0
    if json_path:
        verdict = {2: "RED", 1: "YELLOW"}.get(rc, "GREEN")
        combined = {
            "schema": "repobeagle-all-local",
            "schema_version": 1,
            "verdict": verdict,
            "weights": docs.get("weights"),
            "skills": docs.get("skills"),
            "packages": docs.get("packages"),
        }
        try:
            _write_json(json_path, combined)
        except Exception as ex:
            print(f"audit: cannot write {json_path}: {ex}", file=sys.stderr)
            return max(rc, 1)
    return rc


__all__ = [
    "cmd_audit_all_local",
    "cmd_audit_weights",
    "run_audit_weights",
]

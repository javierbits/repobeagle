"""Immutable acquisition, quarantine and reconciliation (T10).

State machine: requested -> resolved -> preflight -> staged -> verified -> assessed
-> released, with terminal held / refused / cancelled / failed. Interrupted transfers
never become consumable. Resume works only against the same immutable identity with
validated ranges and a final full-file hash. Authorization is re-verified at handoff.
"""

from __future__ import annotations

import hashlib
import os
import secrets
import tarfile
import urllib.parse
import zlib
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .budgets import Budget, BudgetExceeded, Cancelled
from .contracts import (
    ACTION_SET,
    Manifest,
    ManifestEntry,
    UnresolvedReference,
    acquired_content_digest,
    resolve_selected_paths,
    selection_issues,
)
from .git_content import blob_hashes, reconciled_archive, verify_archive
from .inventory import Snapshot, take_snapshot
from .store import IntegrityError, Store, StoreError
from .transport import Response, TransportError

STATES = (
    "requested",
    "resolved",
    "preflight",
    "staged",
    "verified",
    "assessed",
    "released",
    "held",
    "refused",
    "cancelled",
    "failed",
)
TERMINAL_STATES = frozenset({"released", "held", "refused", "cancelled", "failed"})
TRANSITIONS: dict[str, set[str]] = {
    "requested": {"resolved", "refused", "failed", "cancelled"},
    "resolved": {"preflight", "held", "refused", "failed", "cancelled"},
    "preflight": {"staged", "held", "refused", "failed", "cancelled"},
    "staged": {"verified", "held", "failed", "cancelled"},
    "verified": {"assessed", "held", "failed", "cancelled"},
    "assessed": {"released", "held", "failed", "cancelled"},
    "released": set(),
    "held": set(),
    "refused": set(),
    "cancelled": set(),
    "failed": set(),
}


class AcquireError(RuntimeError):
    def __init__(self, code: str, message: str, *, gap: dict[str, Any] | None = None):
        self.code = code
        self.gap = gap or {"code": code, "reason": message}
        super().__init__(message)


@dataclass
class AcquireRequest:
    scheme: str
    origin: str
    target_id: str
    repo_type: str = ""
    ref: str | None = None
    paths: list[str] = field(default_factory=list)
    action: str = "download"
    loader: str | None = None
    platform: dict[str, Any] = field(default_factory=dict)
    max_bytes: int | None = None
    dry_run: bool = False
    offline: bool = False
    job_id: str | None = None
    selection: dict[str, Any] = field(default_factory=dict)
    budget_overrides: dict[str, int] = field(default_factory=dict)
    policy: Any = None
    retrieval_mode: str = "direct"
    acquisition_action: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "scheme": self.scheme,
            "origin": self.origin,
            "target_id": self.target_id,
            "repo_type": self.repo_type,
            "ref": self.ref,
            "paths": sorted(self.paths),
            "action": self.action,
            "loader": self.loader,
            "platform": self.platform,
            "max_bytes": self.max_bytes,
            "dry_run": self.dry_run,
            "offline": self.offline,
            "selection": self.selection,
            "retrieval_mode": self.retrieval_mode,
            "acquisition_action": self.acquisition_action,
        }


@dataclass
class AcquireResult:
    state: str
    job_id: str
    manifest: dict[str, Any]
    manifest_digest: str
    blobs: list[dict[str, Any]] = field(default_factory=list)
    estimate: dict[str, Any] = field(default_factory=dict)
    gaps: list[dict[str, Any]] = field(default_factory=list)
    provisional_receipt: dict[str, Any] = field(default_factory=dict)
    snapshot_dir: str | None = None
    would_transfer: list[dict[str, Any]] = field(default_factory=list)
    events: list[dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "state": self.state,
            "job_id": self.job_id,
            "manifest": self.manifest,
            "manifest_digest": self.manifest_digest,
            "blobs": self.blobs,
            "estimate": self.estimate,
            "gaps": self.gaps,
            "provisional_receipt": self.provisional_receipt,
            "snapshot_dir": self.snapshot_dir,
            "would_transfer": self.would_transfer,
            "events": self.events,
        }


class Job:
    def __init__(
        self, store: Store, job_id: str | None = None, *, clock: Callable[[], float] | None = None
    ):
        self.store = store
        self.job_id = job_id or secrets.token_hex(8)
        self.clock = clock or store.clock
        self.state = "requested"
        self.events: list[dict[str, Any]] = []
        self.transition("requested", reason="created")

    def transition(self, state: str, **data: Any) -> None:
        if state not in STATES:
            raise AcquireError("invalid_state", f"unknown acquisition state {state!r}")
        if state != self.state and state not in TRANSITIONS.get(self.state, set()):
            raise AcquireError("invalid_transition", f"cannot transition {self.state} -> {state}")
        self.state = state
        event = {"state": state, "job_id": self.job_id, "at": self.clock(), **data}
        self.events.append(event)
        try:
            self.store.journal(self.job_id, event)
        except StoreError:
            pass

    @property
    def terminal(self) -> bool:
        return self.state in TERMINAL_STATES


def _selected(
    manifest: Manifest, paths: list[str], selection: Mapping[str, Any] | None = None
) -> list[ManifestEntry]:
    entries = sorted(manifest.entries, key=lambda e: e.path)
    sel = selection or {}
    include = [str(p) for p in paths] + [str(p) for p in (sel.get("include") or [])]
    exclude = [str(p) for p in (sel.get("exclude") or [])]
    chosen = set(resolve_selected_paths([e.path for e in entries], include, exclude))
    return [e for e in entries if e.path in chosen]


def preflight(
    manifest: Manifest,
    request: AcquireRequest,
    budget: Budget | None = None,
) -> dict[str, Any]:
    """Bounded preflight: estimate selected count, total size and preflight bytes."""
    entries = _selected(manifest, request.paths, request.selection)
    unknown_sizes = [e.path for e in entries if e.size is None]
    known_total = sum(int(e.size or 0) for e in entries)
    preflight_files = entries[:8]
    preflight_bytes = sum(min(int(e.size or 0), 32 * 1024 * 1024) for e in preflight_files)
    if request.max_bytes is not None and known_total > request.max_bytes:
        raise AcquireError(
            "BUDGET_EXHAUSTED",
            f"selected {known_total} bytes exceeds max-bytes {request.max_bytes}",
        )
    if budget is not None:
        if len(entries) > budget.remaining("entry_count"):
            raise AcquireError("BUDGET_EXHAUSTED", "selected entries exceed entry budget")
        if known_total > budget.remaining("transferred_bytes"):
            raise AcquireError("BUDGET_EXHAUSTED", "selected bytes exceed transfer budget")
    return {
        "selected_count": len(entries),
        "selected_paths": [e.path for e in entries],
        "total_bytes": known_total if not unknown_sizes else None,
        "known_bytes": known_total,
        "unknown_size_count": len(unknown_sizes),
        "preflight_files": [e.path for e in preflight_files],
        "preflight_bytes": preflight_bytes,
        "max_bytes": request.max_bytes,
        "remaining_transfer_bytes": budget.remaining("transferred_bytes") if budget else None,
    }


def manifest_from_snapshot(
    snapshot: Snapshot,
    *,
    origin: str,
    target_id: str,
    resolved_revision: str,
    resolver: str = "local-snapshot",
    resolver_version: str = "1",
    platform: Mapping[str, Any] | None = None,
    selection: Mapping[str, Any] | None = None,
) -> Manifest:
    entries = []
    for e in sorted(snapshot.entries, key=lambda x: x["path"]):
        etype = e.get("type", "file")
        if etype != "file":
            entries.append(
                ManifestEntry(
                    path=e["path"],
                    type="symlink"
                    if etype == "symlink"
                    else "dir"
                    if etype == "dir"
                    else "special",
                    role="link" if etype == "symlink" else etype,
                    size=e.get("size"),
                    mode=e.get("mode"),
                    digest=None,
                    source="local",
                    verification_scope="none",
                    origin=origin,
                    object_ref=None,
                )
            )
            continue
        entries.append(
            ManifestEntry(
                path=e["path"],
                type="file",
                role="content",
                size=e.get("size"),
                mode=e.get("mode"),
                digest=e.get("digest"),
                digest_algorithm="sha256",
                source="local",
                verification_scope="full" if e.get("digest") else "none",
                origin=origin,
                object_ref=None,
            )
        )
    unresolved = []
    for e in snapshot.entries:
        for g in e.get("gaps") or []:
            if g.get("code") in ("sparse_unmaterialized", "unreadable", "budget_exhausted"):
                unresolved.append(
                    UnresolvedReference(
                        reference=e["path"],
                        reason=str(g.get("code")),
                        affected_actions=["download", "extract", "load", "execute"],
                    )
                )
    return Manifest(
        origin=origin,
        target_id=target_id,
        resolved_revision=resolved_revision,
        resolver=resolver,
        resolver_version=resolver_version,
        platform=dict(platform or {}),
        selection=dict(selection or {}),
        entries=entries,
        dependencies=[],
        unresolved=unresolved,
    )


def _entry_url(entry: ManifestEntry, manifest: Manifest) -> str:
    if entry.object_ref and entry.object_ref.startswith(("https://", "http://")):
        return entry.object_ref
    base = (entry.origin or manifest.origin or "").rstrip("/")
    if not base.startswith(("https://", "http://")):
        raise AcquireError(
            "REFERENCE_UNRESOLVED", f"no fetchable URL for manifest entry {entry.path!r}"
        )
    return base + "/" + entry.path.lstrip("/")


def _validate_manifest_path(path: str) -> None:
    if not path or path.startswith("/") or "\\" in path or ".." in path.split("/"):
        raise AcquireError("invalid_path", f"unsafe manifest path {path!r}")


def _response_from(transport: Any, url: str, **kwargs) -> Response:
    if hasattr(transport, "fetch"):
        return transport.fetch(url, **kwargs)
    if hasattr(transport, "request"):
        headers = dict(kwargs.get("headers") or {})
        br = kwargs.get("byte_range")
        if br is not None:
            headers["Range"] = f"bytes={br[0]}-{br[1]}"
        spec = transport.request(url, headers, kwargs.get("timeout", 30))
        if hasattr(spec, "read"):
            body = spec.read()
        elif hasattr(spec, "body"):
            body = bytes(spec.body)
        else:
            body = bytes(spec)
        status = int(getattr(spec, "status", 200))
        headers_out = dict(getattr(spec, "headers", {}) or {})
        cr = None
        if status == 206:
            from .transport import parse_content_range

            cr = parse_content_range(headers_out.get("Content-Range", ""))
        return Response(
            status=status,
            headers=headers_out,
            body=body,
            url=url,
            bytes_received=len(body),
            range_ignored=status == 200 and br is not None and br[0] == 0,
            content_range=cr,
        )
    raise AcquireError("transport_unavailable", "transport has no fetch method")


def _partial_path(store: Store, job_id: str, entry_path: str) -> Path:
    d = store.staging / f"job-{job_id}"
    d.mkdir(parents=True, exist_ok=True, mode=0o700)
    safe = hashlib.sha256(entry_path.encode()).hexdigest()[:24]
    return d / safe


def _hash_existing(path: Path, algorithm: str = "sha256") -> tuple[str, int]:
    h = hashlib.new(algorithm)
    size = 0
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
            size += len(chunk)
    return f"{algorithm}:{h.hexdigest()}", size


def stage_manifest(
    manifest: Manifest,
    transport: Any,
    store: Store,
    request: AcquireRequest,
    *,
    budget: Budget | None = None,
    job_id: str | None = None,
    resume: bool = False,
    clock: Callable[[], float] | None = None,
) -> AcquireResult:
    """Stage, verify and reconcile a manifest against immutable storage."""
    job = Job(store, job_id or request.job_id, clock=clock)
    manifest_doc = manifest.to_dict()
    manifest_digest = manifest.digest()
    job.transition(
        "resolved",
        origin=manifest.origin,
        resolved_revision=manifest.resolved_revision,
        manifest_digest=manifest_digest,
    )
    try:
        estimate = preflight(manifest, request, budget)
    except AcquireError as ex:
        job.transition("refused", code=ex.code, reason=str(ex))
        return AcquireResult(
            state="refused",
            job_id=job.job_id,
            manifest=manifest_doc,
            manifest_digest=manifest_digest,
            gaps=[ex.gap],
            events=job.events,
        )
    job.transition("preflight", estimate=estimate)
    selected = _selected(manifest, request.paths, request.selection)
    for e in selected:
        _validate_manifest_path(e.path)
    sel = request.selection if isinstance(request.selection, Mapping) else {}
    issues = selection_issues(
        [e.path for e in manifest.entries],
        request.paths,
        sel.get("include") or [],
        sel.get("exclude") or [],
    )
    if issues:
        first = issues[0]
        code = first["code"]
        reason = f"requested selection not fulfilled: {first['pattern']!r}"
        job.transition("failed", code=code, reason=reason)
        return AcquireResult(
            state="failed",
            job_id=job.job_id,
            manifest=manifest_doc,
            manifest_digest=manifest_digest,
            estimate=estimate,
            gaps=[{"code": code, "reason": reason, "pattern": first["pattern"], "issues": issues}],
            events=job.events,
        )
    would = [
        {
            "path": e.path,
            "size": e.size,
            "digest": e.digest,
            "verification_scope": e.verification_scope,
        }
        for e in selected
    ]
    if request.dry_run:
        return AcquireResult(
            state="preflight",
            job_id=job.job_id,
            manifest=manifest_doc,
            manifest_digest=manifest_digest,
            estimate=estimate,
            would_transfer=would,
            events=job.events,
        )
    if request.offline:
        job.transition("held", code="OFFLINE", reason="acquisition requested offline")
        return AcquireResult(
            state="held",
            job_id=job.job_id,
            manifest=manifest_doc,
            manifest_digest=manifest_digest,
            estimate=estimate,
            gaps=[{"code": "OFFLINE", "reason": "payload transfer disabled offline"}],
            events=job.events,
        )
    blobs: list[dict[str, Any]] = []
    gaps: list[dict[str, Any]] = []
    staged_files: list[tuple[ManifestEntry, Path]] = []
    try:
        for entry in selected:
            if budget is not None:
                budget.check_deadline()
            url = _entry_url(entry, manifest)
            expected_digest = entry.digest if entry.verification_scope == "full" else None
            algo = (
                entry.digest_algorithm
                if entry.digest_algorithm in ("sha256", "sha512")
                else (
                    entry.digest.split(":", 1)[0]
                    if entry.digest and ":" in entry.digest
                    else "sha256"
                )
            )
            if algo not in ("sha256", "sha512"):
                algo = "sha256"
            expected_size = entry.size
            part = _partial_path(store, job.job_id, entry.path)
            start = 0
            if resume and part.exists() and part.stat().st_size > 0:
                start = part.stat().st_size
            if resume and start > 0:
                # Resume only against the same immutable identity: validate ranges and rehash.
                if expected_size is not None and start > expected_size:
                    raise AcquireError("STALE_EVIDENCE", "partial file exceeds expected size")
                if start == expected_size and entry.digest_algorithm == "git-sha1":
                    with part.open("rb") as stream:
                        oid, raw = blob_hashes(stream, start)
                    if oid != expected_digest:
                        raise AcquireError("INTEGRITY_MISMATCH", "resumed Git blob mismatch")
                    rec = store.publish_staged_file(
                        part,
                        expected_digest=raw,
                        expected_size=start,
                        algorithm="sha256",
                        staging_dir=part.parent,
                    )
                    blobs.append(
                        {
                            **rec.to_dict(),
                            "path_in_manifest": entry.path,
                            "expected_digest": oid,
                            "observed_digest": oid,
                        }
                    )
                    staged_files.append((entry, store.blob_path(rec.blob_id)))
                    continue
                if expected_size is not None and start == expected_size:
                    observed, size = _hash_existing(part, algo)
                    if expected_digest and observed != expected_digest:
                        raise IntegrityError("resumed partial digest mismatch")
                    rec = store.publish_staged_file(
                        part,
                        expected_digest=expected_digest,
                        expected_size=expected_size,
                        algorithm=algo,
                        staging_dir=part.parent,
                    )
                    blobs.append({**rec.to_dict(), "path_in_manifest": entry.path})
                    staged_files.append((entry, store.blob_path(rec.blob_id)))
                    continue
                end = (expected_size - 1) if expected_size is not None else start + 1024 * 1024 - 1
                resp = _response_from(
                    transport,
                    url,
                    byte_range=(start, end),
                    max_bytes=(end - start + 1) + 1,
                    expected_total=expected_size,
                    headers={},
                )
                if resp.status == 206:
                    if resp.content_range and resp.content_range[0] != start:
                        raise AcquireError("STALE_EVIDENCE", "range start mismatch on resume")
                    mode = "ab"
                elif resp.status == 200:
                    # Server ignored range: restart over persisted bytes.
                    mode = "wb"
                    start = 0
                else:
                    raise AcquireError("range_mismatch", f"unexpected status {resp.status}")
            else:
                resp = _response_from(
                    transport,
                    url,
                    byte_range=(0, (expected_size - 1))
                    if expected_size is not None and expected_size > 0
                    else None,
                    max_bytes=(
                        expected_size
                        if expected_size is not None
                        else (request.max_bytes or 512 * 1024 * 1024)
                    ),
                    expected_total=expected_size,
                    headers={},
                )
                mode = "wb"
                start = 0
            if budget is not None:
                budget.charge_failed_attempt("transferred_bytes", 0) if False else None
                try:
                    budget.charge("transferred_bytes", resp.bytes_received, entry.path)
                except BudgetExceeded as ex:
                    raise AcquireError("BUDGET_EXHAUSTED", str(ex)) from ex
            with open(part, mode) as fh:
                fh.write(resp.body)
                fh.flush()
                try:
                    os.fsync(fh.fileno())
                except OSError:
                    pass
            os.chmod(part, 0o600)
            # Final full-file hash over persisted bytes.
            git_oid = None
            if entry.digest_algorithm == "git-sha1" and expected_digest:
                size = part.stat().st_size
                with part.open("rb") as stream:
                    git_oid, observed = blob_hashes(stream, size)
                if git_oid != expected_digest:
                    raise AcquireError("INTEGRITY_MISMATCH", "Git blob identity mismatch")
                expected_digest = observed
            else:
                observed, size = _hash_existing(part, algo)
            if manifest.resolver == "git" and manifest.selection.get("provider_archive_supported"):
                try:
                    tree = verify_archive(
                        part,
                        manifest.target_id,
                        manifest.resolved_revision,
                        transport,
                        min(request.max_bytes or 256 << 20, 256 << 20),
                    )
                except (
                    ValueError,
                    KeyError,
                    TypeError,
                    AttributeError,
                    OSError,
                    EOFError,
                    TransportError,
                    tarfile.TarError,
                    zlib.error,
                    OverflowError,
                ) as ex:
                    raise AcquireError(
                        "INTEGRITY_MISMATCH", "Git archive could not be reconciled"
                    ) from ex
                if _hash_existing(part, algo)[0] != observed:
                    raise AcquireError("INTEGRITY_MISMATCH", "archive changed during verification")
                entry.digest = expected_digest = observed
                entry.size = size
                entry.verification_scope = "full"
                manifest.selection.update(content_verification="github-tree", tree_oid=tree)
                manifest_doc, manifest_digest = manifest.to_dict(), manifest.digest()
            if expected_size is not None and size != expected_size:
                raise AcquireError(
                    "INTEGRITY_MISMATCH",
                    f"{entry.path}: size {size} != expected {expected_size}",
                )
            if expected_digest is not None and observed != expected_digest:
                raise AcquireError(
                    "INTEGRITY_MISMATCH",
                    f"{entry.path}: digest {observed} != expected {expected_digest}",
                )
            if expected_digest is None:
                gaps.append(
                    {
                        "code": "observed_only",
                        "path": entry.path,
                        "reason": "no independent expected digest; hash recorded as observed",
                        "observed_digest": observed,
                    }
                )
            rec = store.publish_staged_file(
                part,
                expected_digest=expected_digest,
                expected_size=expected_size,
                algorithm=algo,
                staging_dir=part.parent,
            )
            blobs.append({**rec.to_dict(), "path_in_manifest": entry.path})
            if git_oid:
                blobs[-1].update(expected_digest=git_oid, observed_digest=git_oid)
            staged_files.append((entry, store.blob_path(rec.blob_id)))
        # Reconcile expected and actual paths/types/sizes/digests/extras.
        expected_paths = [e.path for e in selected]
        actual_paths = [b["path_in_manifest"] for b in blobs]
        missing = sorted(set(expected_paths) - set(actual_paths))
        extras = sorted(set(actual_paths) - set(expected_paths))
        if missing or extras:
            raise AcquireError(
                "RECONCILIATION_FAILED",
                f"missing={missing[:3]} extras={extras[:3]}",
            )
    except AcquireError as ex:
        terminal = (
            "held"
            if ex.code in ("INTEGRITY_MISMATCH", "STALE_EVIDENCE", "BUDGET_EXHAUSTED", "OFFLINE")
            else "failed"
        )
        job.transition(terminal, code=ex.code, reason=str(ex))
        return AcquireResult(
            state=terminal,
            job_id=job.job_id,
            manifest=manifest_doc,
            manifest_digest=manifest_digest,
            blobs=blobs,
            estimate=estimate,
            gaps=gaps + [ex.gap],
            events=job.events,
        )
    except (IntegrityError, TransportError, StoreError) as ex:
        code = getattr(ex, "code", "integrity_mismatch")
        job.transition(
            "held"
            if code in ("integrity_mismatch", "object_changed", "range_ignored")
            else "failed",
            code=code,
            reason=str(ex),
        )
        return AcquireResult(
            state=job.state,
            job_id=job.job_id,
            manifest=manifest_doc,
            manifest_digest=manifest_digest,
            blobs=blobs,
            estimate=estimate,
            gaps=gaps + [{"code": code, "reason": str(ex)}],
            events=job.events,
        )
    except (BudgetExceeded, Cancelled) as ex:
        job.transition("held", code="BUDGET_EXHAUSTED", reason=str(ex))
        return AcquireResult(
            state="held",
            job_id=job.job_id,
            manifest=manifest_doc,
            manifest_digest=manifest_digest,
            blobs=blobs,
            estimate=estimate,
            gaps=gaps + [{"code": "BUDGET_EXHAUSTED", "reason": str(ex)}],
            events=job.events,
        )
    observed_only = any(g.get("code") == "observed_only" for g in gaps)
    job.transition("staged", blobs=len(blobs), gaps=len(gaps))
    if observed_only:
        job.transition(
            "held",
            code="observed_only",
            reason="no independent expected digest; content not verified against a trusted identity",
        )
        artifact_digest = acquired_content_digest(blobs)
        return AcquireResult(
            state="staged",
            job_id=job.job_id,
            manifest=manifest_doc,
            manifest_digest=manifest_digest,
            blobs=blobs,
            estimate=estimate,
            gaps=gaps,
            events=job.events,
        )
    job.transition("verified", verified=sum(1 for b in blobs if b.get("verified")))
    artifact_digest = acquired_content_digest(blobs)
    provisional = {
        "schema": "receipt-provisional",
        "schema_version": 1,
        "origin": manifest.origin,
        "resolved_revision": manifest.resolved_revision,
        "manifest_digest": manifest_digest,
        "artifact_digest": artifact_digest,
        "action": request.action,
        "state": "verified",
        "blobs": [
            {"path": b["path_in_manifest"], "digest": b["digest"], "verified": b["verified"]}
            for b in blobs
        ],
    }
    return AcquireResult(
        state="verified",
        job_id=job.job_id,
        manifest=manifest_doc,
        manifest_digest=manifest_digest,
        blobs=blobs,
        estimate=estimate,
        gaps=gaps,
        provisional_receipt=provisional,
        events=job.events,
    )


def acquire_local(
    source: str | Path,
    store: Store,
    request: AcquireRequest | None = None,
    *,
    budget: Budget | None = None,
    job_id: str | None = None,
) -> AcquireResult:
    """Snapshot a local input once, enumerate and store its blobs in quarantine."""
    source = Path(source)
    request = request or AcquireRequest(scheme="local", origin=str(source), target_id=str(source))
    job = Job(store, job_id or request.job_id)
    if not source.exists():
        job.transition("refused", code="REFERENCE_UNRESOLVED", reason="local source missing")
        return AcquireResult(
            state="refused",
            job_id=job.job_id,
            manifest={},
            manifest_digest="",
            gaps=[{"code": "REFERENCE_UNRESOLVED", "reason": f"missing {source}"}],
            events=job.events,
        )
    staging = store.staging / f"snapshot-{job.job_id}"
    try:
        snap = take_snapshot(source, staging, budget=budget)
    except Exception as ex:
        job.transition("failed", code="snapshot_failed", reason=str(ex))
        return AcquireResult(
            state="failed",
            job_id=job.job_id,
            manifest={},
            manifest_digest="",
            gaps=[{"code": "snapshot_failed", "reason": str(ex)}],
            events=job.events,
        )
    manifest = manifest_from_snapshot(
        snap,
        origin=source.resolve().as_uri(),
        target_id=request.target_id,
        resolved_revision="snapshot:" + snap.digest,
        platform=request.platform,
        selection=request.selection,
    )
    manifest_digest = manifest.digest()
    job.transition(
        "resolved",
        origin=manifest.origin,
        resolved_revision=manifest.resolved_revision,
        manifest_digest=manifest_digest,
    )
    estimate = preflight(manifest, request, budget)
    job.transition("preflight", estimate=estimate)
    sel = request.selection if isinstance(request.selection, Mapping) else {}
    issues = selection_issues(
        [e.path for e in manifest.entries],
        request.paths,
        sel.get("include") or [],
        sel.get("exclude") or [],
    )
    if issues:
        first = issues[0]
        code = first["code"]
        reason = f"requested selection not fulfilled: {first['pattern']!r}"
        job.transition("failed", code=code, reason=reason)
        return AcquireResult(
            state="failed",
            job_id=job.job_id,
            manifest=manifest.to_dict(),
            manifest_digest=manifest_digest,
            estimate=estimate,
            snapshot_dir=str(staging),
            gaps=[{"code": code, "reason": reason, "pattern": first["pattern"], "issues": issues}],
            events=job.events,
        )
    if request.dry_run:
        return AcquireResult(
            state="preflight",
            job_id=job.job_id,
            manifest=manifest.to_dict(),
            manifest_digest=manifest_digest,
            estimate=estimate,
            snapshot_dir=str(staging),
            would_transfer=[
                {"path": e.path, "size": e.size, "digest": e.digest}
                for e in _selected(manifest, request.paths, request.selection)
            ],
            events=job.events,
        )
    blobs = []
    selected = _selected(manifest, request.paths, request.selection)
    try:
        for e in selected:
            if e.type != "file":
                continue
            blob_path = staging / e.path
            rec = store.publish_staged_file(
                blob_path,
                expected_digest=e.digest,
                expected_size=e.size,
                staging_dir=blob_path.parent,
            )
            blobs.append({**rec.to_dict(), "path_in_manifest": e.path})
    except Exception as ex:
        job.transition("held", code=getattr(ex, "code", "integrity_mismatch"), reason=str(ex))
        return AcquireResult(
            state="held",
            job_id=job.job_id,
            manifest=manifest.to_dict(),
            manifest_digest=manifest_digest,
            blobs=blobs,
            estimate=estimate,
            gaps=[{"code": getattr(ex, "code", "integrity_mismatch"), "reason": str(ex)}],
            snapshot_dir=str(staging),
            events=job.events,
        )
    job.transition("staged", blobs=len(blobs))
    job.transition("verified", verified=len(blobs))
    artifact_digest = acquired_content_digest(blobs)
    return AcquireResult(
        state="verified",
        job_id=job.job_id,
        manifest=manifest.to_dict(),
        manifest_digest=manifest_digest,
        blobs=blobs,
        estimate=estimate,
        snapshot_dir=str(staging),
        provisional_receipt={
            "schema": "receipt-provisional",
            "schema_version": 1,
            "origin": manifest.origin,
            "resolved_revision": manifest.resolved_revision,
            "manifest_digest": manifest_digest,
            "artifact_digest": artifact_digest,
            "action": request.action,
            "state": "verified",
            "blobs": [
                {"path": b["path_in_manifest"], "digest": b["digest"], "verified": b["verified"]}
                for b in blobs
            ],
        },
        events=job.events,
    )


_HISTORICAL_RESOLVERS = {
    "hf",
    "huggingface",
    "modelscope",
    "openface",
    "npm",
    "pypi",
    "cargo",
    "oci",
    "git",
}


def _canonical_content_digest(value: Any, algorithm: str = "") -> str:
    if not isinstance(value, str) or ":" not in value:
        return ""
    algo, _, hexpart = value.partition(":")
    if algo not in ("sha256", "sha512"):
        return ""
    if algorithm and algorithm != algo:
        return ""
    need = 64 if algo == "sha256" else 128
    if len(hexpart) != need or any(c not in "0123456789abcdefABCDEF" for c in hexpart):
        return ""
    return value


def _validate_historical_staged_evidence(
    manifest: Manifest,
    result: AcquireResult,
) -> tuple[dict[str, Mapping[str, Any]], str]:
    """Validate historical stored acquisition evidence before rehashing current bytes."""
    entries = sorted(manifest.entries, key=lambda e: e.path)
    entry_paths = [e.path for e in entries]
    if not entries or len(set(entry_paths)) != len(entry_paths):
        raise AcquireError(
            "PROVENANCE_MISMATCH", "stored manifest has missing or duplicate entry paths"
        )
    stored_manifest_digest = result.manifest_digest
    if not isinstance(stored_manifest_digest, str) or not stored_manifest_digest:
        raise AcquireError("PROVENANCE_MISMATCH", "stored result is missing manifest_digest")
    recomputed_manifest_digest = manifest.digest()
    if stored_manifest_digest != recomputed_manifest_digest:
        raise AcquireError(
            "PROVENANCE_MISMATCH",
            "stored manifest_digest does not match the stored manifest",
        )
    resolver = str(manifest.resolver or "").lower()
    if resolver == "git" and not reconciled_archive(manifest):
        raise AcquireError("PROVENANCE_MISMATCH", "missing pinned GitHub archive evidence")
    if resolver not in _HISTORICAL_RESOLVERS:
        raise AcquireError(
            "PROVENANCE_MISMATCH", f"stored manifest resolver {resolver!r} is unsupported"
        )
    origin_value = str(manifest.origin or "")
    try:
        origin_host = (urllib.parse.urlsplit(origin_value).hostname or "").lower()
    except ValueError as ex:
        raise AcquireError("PROVENANCE_MISMATCH", "stored manifest origin URL is malformed") from ex
    if not origin_host or not str(manifest.target_id or ""):
        raise AcquireError(
            "PROVENANCE_MISMATCH", "stored manifest origin or target identity is missing"
        )
    if resolver in ("hf", "huggingface", "openface"):
        if origin_host != "huggingface.co":
            raise AcquireError(
                "PROVENANCE_MISMATCH", "stored manifest resolver does not match origin provider"
            )
    elif resolver == "modelscope":
        if origin_host not in (
            "modelscope.ai",
            "www.modelscope.ai",
            "modelscope.cn",
            "www.modelscope.cn",
        ):
            raise AcquireError(
                "PROVENANCE_MISMATCH", "stored manifest resolver does not match origin provider"
            )
    if resolver in ("hf", "huggingface", "modelscope", "openface"):
        platform = manifest.platform if isinstance(manifest.platform, Mapping) else {}
        repo_type = str(platform.get("repo_type") or "")
        if repo_type not in ("model", "dataset", "space"):
            raise AcquireError("PROVENANCE_MISMATCH", "stored manifest repository type is invalid")
    raw_gaps = result.gaps
    if not isinstance(raw_gaps, list):
        raise AcquireError("PROVENANCE_MISMATCH", "stored acquisition gaps are malformed")
    for gap in raw_gaps:
        if not isinstance(gap, Mapping):
            raise AcquireError("PROVENANCE_MISMATCH", "stored acquisition gap record is malformed")
    if raw_gaps:
        gap_codes = [str(g.get("code") or "") for g in raw_gaps]
        selection_codes = {
            "REQUESTED_FILE_MISSING",
            "REQUESTED_SELECTION_INCOMPLETE",
            "SELECTION_PATTERN_UNMATCHED",
            "SELECTION_CONFLICT",
        }
        for gap_code in gap_codes:
            if gap_code in selection_codes:
                first_gap = next(g for g in raw_gaps if str(g.get("code") or "") == gap_code)
                raise AcquireError(
                    gap_code,
                    f"stored acquisition has unresolved selection gap: {gap_code}",
                    gap=dict(first_gap),
                )
        if any(
            code in ("observed_only", "INTEGRITY_MISMATCH", "STALE_EVIDENCE", "integrity_mismatch")
            for code in gap_codes
        ):
            raise AcquireError(
                "INTEGRITY_MISMATCH",
                f"stored acquisition has unresolved historical integrity gap: {', '.join(gap_codes[:3])}",
            )
        raise AcquireError(
            "PROVENANCE_MISMATCH",
            f"stored acquisition has unresolved historical gaps: {', '.join(gap_codes[:3])}",
        )
    if not isinstance(result.events, list) or not all(
        isinstance(e, Mapping) for e in result.events
    ):
        raise AcquireError("PROVENANCE_MISMATCH", "stored acquisition events are malformed")
    if not isinstance(result.would_transfer, list) or not all(
        isinstance(w, Mapping) for w in result.would_transfer
    ):
        raise AcquireError("PROVENANCE_MISMATCH", "stored would-transfer evidence is malformed")
    if not isinstance(result.estimate, Mapping):
        raise AcquireError("PROVENANCE_MISMATCH", "stored preflight estimate evidence is malformed")
    if not isinstance(manifest.selection, Mapping):
        raise AcquireError("PROVENANCE_MISMATCH", "stored manifest selection is malformed")
    raw_include = manifest.selection.get("include", [])
    raw_exclude = manifest.selection.get("exclude", [])
    if not isinstance(raw_include, list) or not all(isinstance(x, str) for x in raw_include):
        raise AcquireError("PROVENANCE_MISMATCH", "stored manifest selection include is malformed")
    if not isinstance(raw_exclude, list) or not all(isinstance(x, str) for x in raw_exclude):
        raise AcquireError("PROVENANCE_MISMATCH", "stored manifest selection exclude is malformed")
    issues = selection_issues(entry_paths, raw_include, raw_include, raw_exclude)
    if issues:
        first = issues[0]
        raise AcquireError(
            first["code"],
            f"stored selection is incomplete: {first['pattern']!r}",
            gap={
                "code": first["code"],
                "reason": f"stored selection is incomplete: {first['pattern']!r}",
                "pattern": first["pattern"],
                "issues": issues,
            },
        )
    allowed = set(resolve_selected_paths(entry_paths, raw_include, raw_exclude))
    if set(entry_paths) != allowed:
        raise AcquireError(
            "SELECTION_CONFLICT", "stored manifest entries conflict with stored selection"
        )
    raw_blobs = result.blobs
    if not isinstance(raw_blobs, list) or not raw_blobs:
        raise AcquireError("PROVENANCE_MISMATCH", "stored result has no historical blob inventory")
    recorded: dict[str, Mapping[str, Any]] = {}
    for stored_blob in raw_blobs:
        if not isinstance(stored_blob, Mapping):
            raise AcquireError("PROVENANCE_MISMATCH", "stored blob record is malformed")
        path = stored_blob.get("path_in_manifest")
        if not isinstance(path, str) or not path or path in recorded:
            raise AcquireError(
                "PROVENANCE_MISMATCH", f"ambiguous or missing stored blob path {path!r}"
            )
        recorded[path] = stored_blob
    if set(recorded) != set(entry_paths):
        raise AcquireError(
            "PROVENANCE_MISMATCH", "stored blob inventory does not match manifest entries"
        )
    for entry in entries:
        blob = recorded[entry.path]
        expected = entry.digest or ""
        algo = entry.digest_algorithm or ""
        if not expected or entry.verification_scope != "full":
            raise AcquireError(
                "PROVENANCE_MISMATCH", f"{entry.path}: missing independent expected digest"
            )
        if ":" not in expected:
            expected = f"{algo}:{expected}"
        git = algo == "git-sha1"
        canonical = (
            _canonical_content_digest(blob.get("digest"), "sha256")
            if git
            else _canonical_content_digest(expected, algo)
        )
        if git and (
            not expected.startswith("git-sha1:")
            or len(expected) != 49
            or any(c not in "0123456789abcdef" for c in expected[9:])
        ):
            raise AcquireError("PROVENANCE_MISMATCH", "invalid Git blob id")
        if not canonical:
            raise AcquireError("PROVENANCE_MISMATCH", f"{entry.path}: unsupported expected digest")
        if blob.get("verified") is not True:
            raise AcquireError(
                "PROVENANCE_MISMATCH", f"{entry.path}: stored blob is not marked verified"
            )
        if blob.get("digest") != canonical:
            raise AcquireError(
                "PROVENANCE_MISMATCH", f"{entry.path}: stored blob digest differs from manifest"
            )
        if blob.get("expected_digest") != expected:
            raise AcquireError(
                "PROVENANCE_MISMATCH", f"{entry.path}: stored expected digest differs from manifest"
            )
        if blob.get("observed_digest") != expected:
            raise AcquireError(
                "PROVENANCE_MISMATCH", f"{entry.path}: stored observed digest differs from manifest"
            )
        blob_id = blob.get("blob_id")
        if not isinstance(blob_id, str) or not _canonical_content_digest(blob_id):
            raise AcquireError(
                "PROVENANCE_MISMATCH", f"{entry.path}: stored blob identifier is missing or invalid"
            )
        if blob_id != canonical:
            raise AcquireError(
                "PROVENANCE_MISMATCH", f"{entry.path}: stored blob identifier differs from digest"
            )
        size = blob.get("size")
        if entry.size is not None:
            if not isinstance(size, int) or isinstance(size, bool) or size != entry.size:
                raise AcquireError(
                    "PROVENANCE_MISMATCH", f"{entry.path}: stored blob size differs from manifest"
                )
        elif not isinstance(size, int) or isinstance(size, bool) or size < 0:
            raise AcquireError("PROVENANCE_MISMATCH", f"{entry.path}: stored blob size is invalid")
    provisional = result.provisional_receipt
    if not isinstance(provisional, Mapping) or not provisional:
        raise AcquireError(
            "PROVENANCE_MISMATCH", "stored result is missing provisional receipt evidence"
        )
    if provisional.get("schema") != "receipt-provisional" or provisional.get("schema_version") != 1:
        raise AcquireError("PROVENANCE_MISMATCH", "stored provisional receipt schema is invalid")
    if provisional.get("state") != "verified":
        raise AcquireError(
            "PROVENANCE_MISMATCH", "stored provisional receipt state is not verified"
        )
    if provisional.get("origin") != manifest.origin:
        raise AcquireError(
            "PROVENANCE_MISMATCH", "stored provisional receipt origin differs from manifest"
        )
    if provisional.get("resolved_revision") != manifest.resolved_revision:
        raise AcquireError(
            "PROVENANCE_MISMATCH", "stored provisional receipt revision differs from manifest"
        )
    if provisional.get("manifest_digest") != recomputed_manifest_digest:
        raise AcquireError(
            "PROVENANCE_MISMATCH",
            "stored provisional receipt manifest digest differs from manifest",
        )
    action = provisional.get("action")
    if not isinstance(action, str) or action not in ACTION_SET:
        raise AcquireError(
            "PROVENANCE_MISMATCH", "stored provisional acquisition action is invalid"
        )
    expected_artifact_digest = acquired_content_digest([recorded[p] for p in sorted(recorded)])
    if provisional.get("artifact_digest") != expected_artifact_digest:
        raise AcquireError(
            "PROVENANCE_MISMATCH", "stored provisional artifact digest contradicts blob inventory"
        )
    pblobs = provisional.get("blobs")
    if not isinstance(pblobs, list):
        raise AcquireError("PROVENANCE_MISMATCH", "stored provisional blob inventory is missing")
    got_pblobs = []
    for pb in pblobs:
        if not isinstance(pb, Mapping):
            raise AcquireError("PROVENANCE_MISMATCH", "stored provisional blob record is malformed")
        if (
            not isinstance(pb.get("path"), str)
            or not isinstance(pb.get("digest"), str)
            or not isinstance(pb.get("verified"), bool)
        ):
            raise AcquireError(
                "PROVENANCE_MISMATCH", "stored provisional blob record is incomplete"
            )
        got_pblobs.append((pb.get("path"), pb.get("digest"), pb.get("verified")))
    want_pblobs = [
        (blob.get("path_in_manifest"), blob.get("digest"), blob.get("verified"))
        for blob in recorded.values()
    ]
    if sorted(got_pblobs, key=lambda x: str(x[0])) != sorted(want_pblobs, key=lambda x: str(x[0])):
        raise AcquireError(
            "PROVENANCE_MISMATCH", "stored provisional blobs contradict stored blob inventory"
        )
    return recorded, action


def reverify_staged_result(
    manifest: Manifest, result: AcquireResult, store: Store
) -> AcquireResult:
    """Validate historical provenance and rehash every required stored blob.

    Historical verification metadata never establishes present integrity. Contradictory
    stored evidence is preserved as an explicit provenance failure; filesystem failures
    become structured unavailable-verification failures.
    """
    if result.state != "verified":
        return result
    _validate_historical_staged_evidence(manifest, result)
    entries = sorted(manifest.entries, key=lambda e: e.path)
    stored = {b["path_in_manifest"]: b["digest"] for b in result.blobs}
    fresh: list[dict[str, Any]] = []
    for entry in entries:
        expected = entry.digest or ""
        algo = entry.digest_algorithm or ""
        if ":" not in expected:
            expected = f"{algo}:{expected}"
        try:
            rec = store.verify_blob(stored[entry.path])
            if algo == "git-sha1":
                with store.blob_path(rec.blob_id).open("rb") as stream:
                    if blob_hashes(stream, rec.size) != (expected, rec.digest):
                        raise IntegrityError("Git blob mismatch")
        except (IntegrityError, ValueError) as ex:
            raise AcquireError(
                "INTEGRITY_MISMATCH",
                f"{entry.path}: stored bytes failed re-verification: {ex}",
            ) from ex
        except StoreError as ex:
            if getattr(ex, "code", "") == "storage_unavailable":
                raise AcquireError(
                    "STORAGE_UNAVAILABLE",
                    f"{entry.path}: stored bytes cannot be verified: {ex}",
                ) from ex
            raise AcquireError(
                "INTEGRITY_MISMATCH",
                f"{entry.path}: stored bytes failed re-verification: {ex}",
            ) from ex
        except OSError as ex:
            raise AcquireError(
                "STORAGE_UNAVAILABLE",
                f"{entry.path}: stored bytes cannot be verified: {ex}",
            ) from ex
        if entry.size is not None and rec.size != entry.size:
            raise AcquireError(
                "INTEGRITY_MISMATCH",
                f"{entry.path}: stored size {rec.size} != expected {entry.size}",
            )
        fresh.append(
            {
                "blob_id": rec.blob_id,
                "digest": rec.digest,
                "size": rec.size,
                "expected_digest": expected,
                "verified": True,
                "observed_digest": expected,
                "path": rec.path,
                "mode": rec.mode,
                "path_in_manifest": entry.path,
            }
        )
    result.blobs = fresh
    return result


def promote(
    result: AcquireResult,
    decision: Any,
    destination: str | Path,
    store: Store,
    *,
    executable: bool = False,
) -> list[str]:
    """Promote verified blobs after re-checking authorization, identity and unchanged bytes."""
    if isinstance(decision, Mapping):
        outcome = decision.get("outcome")
        action = decision.get("action")
        subject_digest = decision.get("subject_digest")
    else:
        outcome = getattr(decision, "outcome", None)
        action = getattr(decision, "action", None)
        subject_digest = getattr(decision, "subject_digest", None)
    if outcome != "ALLOW":
        raise AcquireError("held", f"promotion refused: decision outcome is {outcome!r}")
    if action == "download":
        raise AcquireError("held", "ALLOW for download only authorizes quarantine, never promotion")
    if action not in ACTION_SET:
        raise AcquireError("held", f"decision action {action!r} cannot authorize promotion")
    if result.state != "verified":
        raise AcquireError("held", f"acquisition state {result.state!r} is not verified")
    if (
        subject_digest
        and subject_digest != result.manifest_digest
        and subject_digest != (result.provisional_receipt or {}).get("artifact_digest")
    ):
        raise AcquireError(
            "IDENTITY_MISMATCH", "decision subject digest does not match acquisition"
        )
    dest = Path(destination)
    targets = []
    for b in result.blobs:
        rel = b.get("path_in_manifest") or b.get("blob_id")
        if not isinstance(rel, str):
            raise AcquireError("invalid_path", "missing staged file path")
        _validate_manifest_path(rel)
        target = dest / rel
        if target.exists() or target.is_symlink():
            raise AcquireError("destination_exists", f"destination already exists: {target}")
        targets.append((b, target))
    # Re-verify every blob immediately before release.
    for b, _ in targets:
        store.verify_blob(b["digest"])
    promoted = []
    for b, target in targets:
        store.promote(b["digest"], target, executable=executable)
        promoted.append(str(target))
    return promoted

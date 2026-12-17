"""Git, release asset and local snapshot sources with separate identities (T18).

Source commit, release tag, registry version, distribution digest and provenance are
kept as separate identities. Git refs resolve once to an immutable commit; a moved
branch/tag never silently re-resolves a pinned manifest. Release asset selection is
bounded and validated against the immutable release payload.
"""

from __future__ import annotations

import fnmatch
import os
import re
import subprocess
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .acquire import manifest_from_snapshot
from .budgets import Budget
from .contracts import Manifest, ManifestEntry, UnresolvedReference
from .fetch import check_rev
from .inventory import take_snapshot

COMMIT_RE = re.compile(r"^[0-9a-f]{40}([0-9a-f]{24})?$")
SLUG_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
SAFE_ASSET_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+-]{0,199}$")


class SourceError(RuntimeError):
    def __init__(self, code: str, message: str):
        self.code = code
        super().__init__(message)


@dataclass
class ArtifactIdentity:
    source_commit: str | None = None
    release_tag: str | None = None
    registry_version: str | None = None
    distribution_digest: str | None = None
    provenance: str | None = None
    source_origin: str | None = None
    package_identity: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "source_commit": self.source_commit,
            "release_tag": self.release_tag,
            "registry_version": self.registry_version,
            "distribution_digest": self.distribution_digest,
            "provenance": self.provenance,
            "source_origin": self.source_origin,
            "package_identity": self.package_identity,
        }


@dataclass
class GitResolution:
    origin: str
    requested_ref: str | None
    commit: str
    resolver: str = "git"

    def to_dict(self) -> dict[str, Any]:
        return {
            "origin": self.origin,
            "requested_ref": self.requested_ref,
            "commit": self.commit,
            "resolver": self.resolver,
        }


def validate_git_origin(origin: str) -> str:
    if not isinstance(origin, str) or not origin:
        raise SourceError("invalid_origin", "empty git origin")
    if origin.startswith("git@"):
        host, _, path = origin[4:].partition(":")
        if not host or not path or "/" not in path:
            raise SourceError("invalid_origin", f"invalid scp git origin {origin!r}")
        return origin
    if "://" not in origin:
        raise SourceError("invalid_origin", f"unsupported git origin {origin!r}")
    scheme = origin.split("://", 1)[0].lower()
    if scheme not in ("https", "http", "ssh", "file"):
        raise SourceError("unsupported_scheme", f"git scheme {scheme!r} is not supported")
    if scheme == "http":
        # plain http is allowed only for explicit file/local test endpoints
        raise SourceError("tls_required", "plain http git origins are refused")
    return origin


def _git_ls_remote(origin: str, ref: str | None) -> str:
    validate_git_origin(origin)
    if ref is not None:
        check_rev(ref, "--ref")
    env = dict(
        os.environ,
        GIT_TERMINAL_PROMPT="0",
        GIT_LFS_SKIP_SMUDGE="1",
        GIT_CONFIG_NOSYSTEM="1",
        GIT_ASKPASS="/bin/false",
        SSH_ASKPASS="/bin/false",
    )
    cmd = [
        "git",
        "-c",
        "core.hooksPath=/dev/null",
        "ls-remote",
        origin,
        ref or "HEAD",
    ]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=60, env=env, check=False)
    except (OSError, subprocess.TimeoutExpired) as ex:
        raise SourceError("git_unavailable", f"git ls-remote failed: {ex}") from ex
    if proc.returncode != 0:
        raise SourceError("git_resolve_failed", (proc.stderr or proc.stdout or "git failed")[-300:])
    for line in proc.stdout.splitlines():
        parts = line.split()
        if parts and COMMIT_RE.fullmatch(parts[0].lower()):
            return parts[0].lower()
    raise SourceError("git_resolve_failed", f"no immutable commit for {origin}@{ref or 'HEAD'}")


def resolve_git_source(
    origin: str,
    ref: str | None = None,
    *,
    resolver: Callable[[str, str | None], str] | None = None,
) -> GitResolution:
    """Resolve a Git ref once to an immutable commit id (never a moving ref)."""
    validate_git_origin(origin)
    if ref is not None:
        check_rev(ref, "--ref")
    fn = resolver or _git_ls_remote
    commit = str(fn(origin, ref) or "").strip().lower()
    if not COMMIT_RE.fullmatch(commit):
        raise SourceError(
            "unresolved_commit", f"resolver returned no immutable commit for {origin}@{ref}"
        )
    return GitResolution(origin=origin, requested_ref=ref, commit=commit)


def detect_ref_move(
    pinned: GitResolution, resolver: Callable[[str, str | None], str]
) -> dict[str, Any]:
    """Check whether the requested ref now resolves elsewhere; a pinned commit never changes."""
    current = resolve_git_source(pinned.origin, pinned.requested_ref, resolver=resolver)
    return {
        "moved": current.commit != pinned.commit,
        "pinned_commit": pinned.commit,
        "current_commit": current.commit,
        "requested_ref": pinned.requested_ref,
    }


def manifest_from_git_resolution(
    resolution: GitResolution,
    *,
    target_id: str,
    entries: list[ManifestEntry] | None = None,
    platform: Mapping[str, Any] | None = None,
) -> Manifest:
    return Manifest(
        origin=resolution.origin,
        target_id=target_id,
        requested_ref=resolution.requested_ref,
        requested_identity=None,
        resolved_revision=resolution.commit,
        resolver="git",
        resolver_version="1",
        platform=dict(platform or {}),
        selection={},
        entries=list(entries or []),
        dependencies=[],
        unresolved=[],
    )


def resolve_local_source(
    path: str | Path,
    dest: str | Path,
    *,
    target_id: str | None = None,
    budget: Budget | None = None,
) -> tuple[Manifest, dict[str, Any]]:
    """Snapshot a local source once and return its immutable manifest."""
    p = Path(path)
    snap = take_snapshot(p, dest, budget=budget)
    manifest = manifest_from_snapshot(
        snap,
        origin=p.resolve().as_uri(),
        target_id=target_id or str(p),
        resolved_revision="snapshot:" + snap.digest,
        resolver="local-snapshot",
    )
    return manifest, {"snapshot": snap.to_dict()}


def resolve_release_assets(
    slug: str,
    *,
    tag: str = "latest",
    transport: Any,
    budget: Budget | None = None,
    select: list[str] | None = None,
    platform: Mapping[str, Any] | None = None,
    api_base: str = "https://api.github.com",
) -> Manifest:
    """Resolve a GitHub release tag and its assets into an immutable manifest."""
    if not SLUG_RE.fullmatch(str(slug or "")):
        raise SourceError("invalid_slug", f"invalid GitHub slug {slug!r}")
    tag_path = "latest" if tag in (None, "", "latest") else f"tags/{tag}"
    url = f"{api_base.rstrip('/')}/repos/{slug}/releases/{tag_path}"
    try:
        if hasattr(transport, "fetch_json"):
            doc = transport.fetch_json(url, max_bytes=8 * 1024 * 1024)
        else:
            spec = transport.request(url, {"Accept": "application/vnd.github+json"}, 30)
            body = spec.read() if hasattr(spec, "read") else bytes(getattr(spec, "body", b""))
            import json as _json

            doc = _json.loads(body.decode("utf-8"))
    except Exception as ex:
        raise SourceError(
            "release_unresolved", f"cannot resolve release {slug}@{tag}: {ex}"
        ) from ex
    if not isinstance(doc, Mapping):
        raise SourceError("release_invalid", "release response is not an object")
    resolved_tag = str(doc.get("tag_name") or "").strip()
    if not resolved_tag:
        raise SourceError("release_invalid", "release has no tag_name")
    target_commitish = str(doc.get("target_commitish") or "").strip()
    commit = target_commitish.lower() if COMMIT_RE.fullmatch(target_commitish.lower()) else None
    assets = doc.get("assets")
    if not isinstance(assets, list):
        raise SourceError("release_invalid", "release assets must be a list")
    entries: list[ManifestEntry] = []
    seen: set[str] = set()
    unresolved: list[UnresolvedReference] = []
    for a in assets:
        if not isinstance(a, Mapping):
            continue
        name = str(a.get("name") or "")
        if not SAFE_ASSET_RE.fullmatch(name):
            unresolved.append(
                UnresolvedReference(
                    reference=name or "?",
                    reason="unsafe release asset name",
                    affected_actions=["download", "extract", "open"],
                )
            )
            continue
        if name in seen:
            unresolved.append(
                UnresolvedReference(
                    reference=name,
                    reason="duplicate release asset name",
                    affected_actions=["download", "extract"],
                )
            )
            continue
        if select and not any(fnmatch.fnmatchcase(name, pat) or name == pat for pat in select):
            continue
        seen.add(name)
        url_a = str(a.get("browser_download_url") or "")
        if not url_a.startswith("https://"):
            unresolved.append(
                UnresolvedReference(
                    reference=name,
                    reason="release asset URL is not https",
                    affected_actions=["download", "extract"],
                )
            )
            continue
        size = a.get("size") if isinstance(a.get("size"), int) else None
        digest_raw = str(a.get("digest") or "")
        digest = digest_raw if digest_raw.startswith(("sha256:", "sha512:")) else None
        if digest_raw and not digest:
            unresolved.append(
                UnresolvedReference(
                    reference=name,
                    reason="unsupported release asset digest format",
                    affected_actions=["download"],
                )
            )
        entries.append(
            ManifestEntry(
                path=name,
                type="file",
                role="release-asset",
                size=size,
                mode=0o644,
                digest=digest,
                digest_algorithm=(digest.split(":", 1)[0] if digest else "none"),
                source="release-asset",
                verification_scope="full" if digest else "none",
                origin=f"https://github.com/{slug}",
                object_ref=url_a,
            )
        )
    return Manifest(
        origin=f"https://github.com/{slug}",
        target_id=slug,
        requested_ref=tag,
        requested_identity=resolved_tag,
        resolved_revision=commit or ("tag:" + resolved_tag),
        resolver="github-release",
        resolver_version="1",
        platform=dict(platform or {}),
        selection={"tag": resolved_tag, "include": sorted(select or [])},
        entries=sorted(entries, key=lambda e: e.path),
        dependencies=[],
        unresolved=unresolved,
    )


def detect_release_drift(old: Manifest, new: Manifest) -> dict[str, Any]:
    """Compare two release manifests: tag move, added/removed assets, digest/size drift."""
    old_tag = old.selection.get("tag") if isinstance(old.selection, Mapping) else None
    new_tag = new.selection.get("tag") if isinstance(new.selection, Mapping) else None
    old_entries = {e.path: e for e in old.entries}
    new_entries = {e.path: e for e in new.entries}
    added = sorted(set(new_entries) - set(old_entries))
    removed = sorted(set(old_entries) - set(new_entries))
    changed = []
    for p in sorted(set(old_entries) & set(new_entries)):
        a, b = old_entries[p], new_entries[p]
        if a.digest != b.digest or a.size != b.size or a.object_ref != b.object_ref:
            changed.append(
                {
                    "path": p,
                    "old_digest": a.digest,
                    "new_digest": b.digest,
                    "old_size": a.size,
                    "new_size": b.size,
                }
            )
    return {
        "tag_moved": old_tag != new_tag,
        "old_tag": old_tag,
        "new_tag": new_tag,
        "added": added,
        "removed": removed,
        "changed": changed,
        "drift": bool(old_tag != new_tag or added or removed or changed),
    }


def compare_source_to_distribution(
    source: ArtifactIdentity, distribution: ArtifactIdentity
) -> dict[str, Any]:
    """Check whether a published distribution can be bound to its claimed source."""
    disagreements = []
    if (
        source.source_commit
        and distribution.source_commit
        and source.source_commit != distribution.source_commit
    ):
        disagreements.append(
            {
                "field": "source_commit",
                "source": source.source_commit,
                "distribution": distribution.source_commit,
            }
        )
    if (
        source.release_tag
        and distribution.release_tag
        and source.release_tag != distribution.release_tag
    ):
        disagreements.append(
            {
                "field": "release_tag",
                "source": source.release_tag,
                "distribution": distribution.release_tag,
            }
        )
    if (
        source.distribution_digest
        and distribution.distribution_digest
        and source.distribution_digest != distribution.distribution_digest
    ):
        disagreements.append(
            {
                "field": "distribution_digest",
                "source": source.distribution_digest,
                "distribution": distribution.distribution_digest,
            }
        )
    return {
        "agreement": not disagreements,
        "disagreements": disagreements,
        "source": source.to_dict(),
        "distribution": distribution.to_dict(),
    }

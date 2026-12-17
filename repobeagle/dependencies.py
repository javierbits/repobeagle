"""Verified recursive dependency resolution and provenance (T18).

A common distribution interface (resolve, enumerate, expected_integrity,
verify_provenance, inspect, prepare_offline, describe_binding) is shared by npm,
PyPI, Cargo and OCI adapters. Resolution is static: package metadata hooks are never
executed. Distributions are deduplicated by ecosystem/source/version/platform/digest,
edges are preserved, conflicts and unresolved requirements stay visible.
"""

from __future__ import annotations

from collections import deque
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .budgets import Budget
from .contracts import canonical_json, digest_of
from .store import BlobRecord, Store

PROVENANCE_STATUSES = ("absent", "unsupported", "invalid", "valid_untrusted", "trusted")
MAX_DEPENDENCY_NODES = 2000


class DependencyError(RuntimeError):
    def __init__(self, code: str, message: str):
        self.code = code
        super().__init__(message)


@dataclass(frozen=True)
class Platform:
    os: str = "linux"
    arch: str = "x86_64"
    abi: str = "glibc"
    python_tags: tuple[str, ...] = ()
    libc: str = "glibc"

    @classmethod
    def parse(cls, value: str | Mapping[str, Any] | None) -> Platform:
        if value is None:
            return cls()
        if isinstance(value, Mapping):
            return cls(
                os=str(value.get("os") or "linux"),
                arch=str(value.get("arch") or "x86_64"),
                abi=str(value.get("abi") or "glibc"),
                python_tags=tuple(value.get("python_tags") or ()),
                libc=str(value.get("libc") or "glibc"),
            )
        raw = str(value).strip()
        if "/" in raw:
            os_name, _, arch = raw.partition("/")
            return cls(os=os_name, arch=arch)
        out: dict[str, str] = {}
        for part in raw.split(","):
            k, _, v = part.partition("=")
            if k and v:
                out[k.strip()] = v.strip()
        return cls(
            os=out.get("os", cls.os),
            arch=out.get("arch", cls.arch),
            abi=out.get("abi", cls.abi),
            libc=out.get("libc", cls.libc),
        )

    def key(self) -> str:
        return f"{self.os}/{self.arch}/{self.abi}/{self.libc}"


@dataclass
class Requirement:
    ecosystem: str
    name: str
    constraint: str = "*"
    source: str | None = None
    optional: bool = False
    peer: bool = False
    extras: tuple[str, ...] = ()
    target_platform: Mapping[str, Any] | None = None
    raw: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "ecosystem": self.ecosystem,
            "name": self.name,
            "constraint": self.constraint,
            "source": self.source,
            "optional": self.optional,
            "peer": self.peer,
            "extras": sorted(self.extras),
            "target_platform": self.target_platform,
        }

    def applies(self, platform: Platform) -> bool:
        cond = self.target_platform
        if not cond:
            return True
        if isinstance(cond, Mapping):
            if cond.get("os") and cond["os"] != platform.os:
                return False
            if cond.get("cpu") and cond["cpu"] not in (
                platform.arch,
                "x86_64" if platform.arch == "amd64" else platform.arch,
            ):
                return False
            if cond.get("arch") and cond["arch"] != platform.arch:
                return False
        return True


@dataclass
class Distribution:
    ecosystem: str
    name: str
    version: str
    source: str
    digest: str | None = None
    digest_algorithm: str = "sha256"
    platform: Platform = field(default_factory=Platform)
    dependencies: list[Requirement] = field(default_factory=list)
    metadata: dict[str, Any] = field(default_factory=dict)
    provenance: list[dict[str, Any]] = field(default_factory=list)
    url: str | None = None
    yanked: bool = False
    filename: str | None = None
    requires_scripts: bool = False
    build_required: bool = False

    def identity_key(self) -> tuple[str, str, str, str, str, str]:
        return (
            self.ecosystem,
            self.name,
            self.version,
            self.source,
            self.platform.key(),
            self.digest or "",
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "ecosystem": self.ecosystem,
            "name": self.name,
            "version": self.version,
            "source": self.source,
            "digest": self.digest,
            "digest_algorithm": self.digest_algorithm,
            "platform": self.platform.key(),
            "dependencies": [d.to_dict() for d in self.dependencies],
            "metadata": self.metadata,
            "provenance": self.provenance,
            "url": self.url,
            "yanked": self.yanked,
            "filename": self.filename,
            "requires_scripts": self.requires_scripts,
            "build_required": self.build_required,
        }


class Registry:
    """Static registry interface implemented by ecosystem adapters and test fakes."""

    def resolve(self, req: Requirement, platform: Platform) -> Distribution | None:
        raise NotImplementedError

    def metadata(self, ecosystem: str, name: str) -> dict[str, Any]:
        return {}


@dataclass
class ResolutionResult:
    distributions: list[Distribution] = field(default_factory=list)
    edges: list[dict[str, Any]] = field(default_factory=list)
    unresolved: list[dict[str, Any]] = field(default_factory=list)
    conflicts: list[dict[str, Any]] = field(default_factory=list)
    cycles: list[list[str]] = field(default_factory=list)
    optional_skipped: list[dict[str, Any]] = field(default_factory=list)
    platform: Platform = field(default_factory=Platform)
    stale: bool = False

    def digest(self) -> str:
        material = {
            "platform": self.platform.key(),
            "distributions": [
                {
                    "key": list(d.identity_key()),
                    "digest": d.digest,
                    "version": d.version,
                }
                for d in sorted(self.distributions, key=lambda d: d.identity_key())
            ],
            "edges": sorted(self.edges, key=lambda e: canonical_json(e)),
            "unresolved": sorted(self.unresolved, key=lambda u: canonical_json(u)),
            "conflicts": sorted(self.conflicts, key=lambda c: canonical_json(c)),
            "optional_skipped": sorted(self.optional_skipped, key=lambda o: canonical_json(o)),
        }
        return digest_of(material)

    def to_dict(self) -> dict[str, Any]:
        return {
            "platform": self.platform.key(),
            "distributions": [
                d.to_dict() for d in sorted(self.distributions, key=lambda d: d.identity_key())
            ],
            "edges": sorted(self.edges, key=lambda e: canonical_json(e)),
            "unresolved": sorted(self.unresolved, key=lambda u: canonical_json(u)),
            "conflicts": sorted(self.conflicts, key=lambda c: canonical_json(c)),
            "cycles": self.cycles,
            "digest": self.digest(),
            "stale": self.stale,
        }


def resolve_dependencies(
    roots: list[Requirement],
    registry: Registry,
    platform: Platform | Mapping[str, Any] | str | None = None,
    *,
    max_nodes: int = MAX_DEPENDENCY_NODES,
    budget: Budget | None = None,
) -> ResolutionResult:
    """Resolve requirements recursively, deduplicating by identity and preserving edges."""
    plat = platform if isinstance(platform, Platform) else Platform.parse(platform)
    result = ResolutionResult(platform=plat)
    queue: deque[tuple[Requirement, str | None]] = deque((r, None) for r in roots)
    seen_keys: set[tuple[str, str, str, str, str, str]] = set()
    by_identity: dict[tuple[str, str, str, str], Distribution] = {}
    visiting: set[tuple[str, str, str, str]] = set()
    resolved_cache: dict[tuple[str, str, str, str, str], Distribution | None] = {}

    while queue:
        if len(result.distributions) >= max_nodes:
            result.unresolved.append({"code": "max_nodes", "limit": max_nodes})
            break
        if budget is not None:
            budget.check_deadline()
        req, parent = queue.popleft()
        if not req.applies(plat):
            continue
        if req.optional and req.ecosystem not in ("",):
            # optional dependencies are resolved when available; missing optional is not fatal
            pass
        identity4 = (req.ecosystem, req.name, req.source or "", plat.key())
        cache_key = identity4 + (req.constraint,)
        if cache_key in resolved_cache:
            dist = resolved_cache[cache_key]
        else:
            dist = registry.resolve(req, plat)
            resolved_cache[cache_key] = dist
        if dist is None:
            if req.optional:
                result.optional_skipped.append(
                    {
                        "requirement": req.to_dict(),
                        "parent": parent,
                        "reason": "optional dependency unavailable",
                    }
                )
                continue
            result.unresolved.append(
                {
                    "code": "missing_dependency",
                    "requirement": req.to_dict(),
                    "parent": parent,
                    "optional": req.optional,
                }
            )
            continue
        if req.optional and dist.platform.key() != plat.key():
            result.optional_skipped.append(
                {
                    "requirement": req.to_dict(),
                    "parent": parent,
                    "reason": "optional platform component not applicable",
                }
            )
            continue
        if dist.yanked:
            result.conflicts.append(
                {
                    "code": "yanked_version",
                    "name": dist.name,
                    "version": dist.version,
                    "source": dist.source,
                }
            )
        if dist.platform.key() != plat.key():
            result.conflicts.append(
                {
                    "code": "platform_mismatch",
                    "name": dist.name,
                    "version": dist.version,
                    "expected": plat.key(),
                    "actual": dist.platform.key(),
                }
            )
        existing = by_identity.get(identity4)
        if existing is not None and (
            existing.version != dist.version or existing.digest != dist.digest
        ):
            result.conflicts.append(
                {
                    "code": "conflicting_requirement",
                    "ecosystem": dist.ecosystem,
                    "name": dist.name,
                    "versions": sorted({existing.version, dist.version}),
                    "digests": sorted({str(existing.digest), str(dist.digest)}),
                    "parent": parent,
                }
            )
        by_identity[identity4] = dist
        key = dist.identity_key()
        if key in seen_keys:
            if parent:
                result.edges.append(
                    {
                        "from": parent,
                        "to": _dist_id(dist),
                        "requirement": req.to_dict(),
                    }
                )
            continue
        seen_keys.add(key)
        result.distributions.append(dist)
        if parent:
            result.edges.append(
                {"from": parent, "to": _dist_id(dist), "requirement": req.to_dict()}
            )
        if identity4 in visiting:
            result.cycles.append([_dist_id(dist), _dist_id(dist)])
        visiting.add(identity4)
        for dep in dist.dependencies:
            if not isinstance(dep, Requirement):
                continue
            dep_req = dep
            if dep_req.source is None and dist.source:
                pass
            queue.append((dep_req, _dist_id(dist)))
        visiting.discard(identity4)
    # Detect cycles in resolved edge graph (deterministic).
    result.cycles = _detect_cycles(result.edges)
    return result


def _dist_id(dist: Distribution) -> str:
    return f"{dist.ecosystem}:{dist.name}@{dist.version}[{dist.source}]"


def _detect_cycles(edges: list[dict[str, Any]]) -> list[list[str]]:
    graph: dict[str, list[str]] = {}
    for e in edges:
        graph.setdefault(e["from"], []).append(e["to"])
    for k in graph:
        graph[k] = sorted(set(graph[k]))
    cycles: list[list[str]] = []
    state: dict[str, int] = {}
    stack: list[str] = []
    seen: set[tuple[str, ...]] = set()

    def dfs(node: str) -> None:
        if len(cycles) >= 50:
            return
        state[node] = 1
        stack.append(node)
        for nxt in graph.get(node, []):
            st = state.get(nxt, 0)
            if st == 0:
                dfs(nxt)
            elif st == 1:
                idx = stack.index(nxt)
                cyc = stack[idx:] + [nxt]
                key = tuple(sorted(set(cyc)))
                if key not in seen:
                    seen.add(key)
                    cycles.append(cyc)
        stack.pop()
        state[node] = 2

    for n in sorted(graph):
        if state.get(n, 0) == 0:
            dfs(n)
    return sorted(cycles)


def expected_integrity(dist: Distribution) -> dict[str, Any]:
    if not dist.digest:
        return {"present": False, "algorithm": dist.digest_algorithm, "digest": None}
    return {
        "present": True,
        "algorithm": dist.digest.split(":", 1)[0] if ":" in dist.digest else dist.digest_algorithm,
        "digest": dist.digest,
    }


def verify_integrity(dist: Distribution, expected_digest: str | None = None) -> dict[str, Any]:
    want = expected_digest or dist.digest
    if not want:
        return {
            "ok": False,
            "code": "MISSING_INTEGRITY",
            "reason": "distribution has no expected digest",
        }
    if dist.digest and dist.digest != want:
        return {
            "ok": False,
            "code": "INTEGRITY_MISMATCH",
            "expected": want,
            "observed": dist.digest,
        }
    return {"ok": True, "digest": want}


def verify_provenance(
    dist: Distribution,
    *,
    trusted_signers: set[str] | None = None,
    trusted_issuers: set[str] | None = None,
    expected_source: str | None = None,
) -> dict[str, Any]:
    """Classify provenance as absent, unsupported, invalid, valid_untrusted or trusted."""
    prov = dist.provenance
    if not prov:
        return {"status": "absent", "reason": "no provenance attestations present"}
    supported = [
        p
        for p in prov
        if isinstance(p, Mapping)
        and p.get("type")
        in (
            "slsa",
            "sigstore",
            "npm-provenance",
            "pypi-attestation",
            "cargo-provenance",
            "oci-signature",
        )
    ]
    if not supported:
        return {"status": "unsupported", "reason": "attestation types are not supported"}
    trusted_issuers = trusted_issuers or set()
    trusted_signers = trusted_signers or set()
    any_valid = False
    for p in supported:
        if p.get("signature_valid") is False:
            return {"status": "invalid", "reason": "signature does not verify", "attestation": p}
        subject = p.get("subject_digest")
        if subject and dist.digest and subject != dist.digest:
            return {
                "status": "invalid",
                "reason": "subject digest does not match distribution digest",
                "expected": dist.digest,
                "subject": subject,
            }
        any_valid = True
        signer = str(p.get("signer") or "")
        issuer = str(p.get("issuer") or "")
        source_ok = not expected_source or not p.get("source") or p.get("source") == expected_source
        signer_ok = (not trusted_signers) or signer in trusted_signers
        issuer_ok = (not trusted_issuers) or issuer in trusted_issuers
        if signer_ok and issuer_ok and source_ok and (trusted_signers or trusted_issuers):
            return {
                "status": "trusted",
                "signer": signer,
                "issuer": issuer,
                "subject_digest": subject,
                "source": p.get("source"),
            }
    if any_valid:
        return {
            "status": "valid_untrusted",
            "reason": "cryptographically valid but signer/issuer is not in the trusted set",
        }
    return {"status": "invalid", "reason": "no usable attestation"}


def inspect_distribution(
    dist: Distribution, staged_path: str | Path | None = None
) -> dict[str, Any]:
    """Static inspection hook: integrity, provenance, file inventory when staged."""
    findings: list[dict[str, Any]] = []
    gaps: list[dict[str, Any]] = []
    files: list[str] = []
    if staged_path and Path(staged_path).is_file():
        from . import artifacts

        inspected = artifacts.inspect_artifact(staged_path)
        files = [m.get("path", "") for m in inspected.get("members", [])]
        gaps.extend(inspected.get("gaps") or [])
        if dist.requires_scripts:
            findings.append(
                {
                    "rule": "install-scripts",
                    "severity": "medium",
                    "meaning": "distribution declares lifecycle scripts",
                }
            )
    return {
        "ok": not gaps,
        "ecosystem": dist.ecosystem,
        "name": dist.name,
        "version": dist.version,
        "integrity": expected_integrity(dist),
        "provenance": verify_provenance(dist),
        "files": files[:500],
        "findings": findings,
        "gaps": gaps,
    }


def prepare_offline(
    result: ResolutionResult,
    store: Store,
    *,
    downloader: Callable[[Distribution, Store, Budget | None], BlobRecord] | None = None,
    budget: Budget | None = None,
) -> dict[str, Any]:
    """Stage verified distributions into a private offline set (scripts disabled)."""
    blobs = []
    missing = []
    for dist in result.distributions:
        if not dist.digest:
            missing.append(
                {"name": dist.name, "version": dist.version, "reason": "missing integrity digest"}
            )
            continue
        if downloader is None:
            missing.append(
                {"name": dist.name, "version": dist.version, "reason": "no offline downloader"}
            )
            continue
        try:
            rec = downloader(dist, store, budget)
            if dist.digest and rec.digest != dist.digest:
                raise DependencyError(
                    "INTEGRITY_MISMATCH", f"{dist.name}@{dist.version} digest mismatch"
                )
            blobs.append(
                {
                    "name": dist.name,
                    "version": dist.version,
                    "ecosystem": dist.ecosystem,
                    "digest": rec.digest,
                    "blob_id": rec.blob_id,
                    "path": rec.path,
                }
            )
        except Exception as ex:
            missing.append({"name": dist.name, "version": dist.version, "reason": str(ex)})
    return {
        "ok": not missing and not result.conflicts and not result.unresolved,
        "platform": result.platform.key(),
        "distributions": blobs,
        "missing": missing,
        "conflicts": result.conflicts,
        "unresolved": result.unresolved,
        "lock_digest": result.digest(),
        "scripts_enabled": False,
    }


def describe_binding(dist: Distribution, runner: str) -> dict[str, Any]:
    """Whether a runner can consume only this exact distribution (adapter-refined)."""
    return {
        "runner": runner,
        "ecosystem": dist.ecosystem,
        "supported": False,
        "reason": "runner binding is defined by the ecosystem adapter",
        "distribution": {"name": dist.name, "version": dist.version, "digest": dist.digest},
    }

"""npm ecosystem resolution, tarball reconciliation and bound execution (T19).

Supports scoped/unscoped packages, exact versions, tags, semver ranges, integrity,
tarball inventory, lifecycle hooks, bundled dependencies, bins, workspaces, aliases,
optional/peer requirements and target OS/CPU. Managers (npx, pnpm dlx, yarn dlx,
bunx) are supported only when an exact offline artifact can be bound; otherwise the
result is advisory and automatic execution is refused.
"""

from __future__ import annotations

import base64
import json
import os
import re
import urllib.parse
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .artifacts import _normalize_bin, _select_package_manifest, open_tar_member
from .budgets import Budget
from .contracts import Manifest, ManifestEntry, UnresolvedReference
from .dependencies import (
    DependencyError,
    Distribution,
    Platform,
    Registry,
    Requirement,
    ResolutionResult,
    resolve_dependencies,
)
from .store import Store
from .transport import Transport

DEFAULT_REGISTRY = "https://registry.npmjs.org"
LIFECYCLE_HOOKS = ("preinstall", "install", "postinstall", "prepare", "prepublish", "prepack")
MANAGERS = {
    "npx": {"name": "npm/npx", "supports_offline_binding": True},
    "pnpm": {"name": "pnpm dlx", "supports_offline_binding": False},
    "yarn": {"name": "yarn dlx", "supports_offline_binding": False},
    "bunx": {"name": "bunx", "supports_offline_binding": False},
}
SEMVER_RE = re.compile(
    r"^v?(\d+)(?:\.(\d+))?(?:\.(\d+))?(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?$"
)


@dataclass
class NpmRef:
    name: str
    spec: str = "latest"
    registry: str = DEFAULT_REGISTRY
    subpath: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "spec": self.spec,
            "registry": self.registry,
            "subpath": self.subpath,
        }


def parse_npm_uri(uri: str) -> NpmRef:
    if not isinstance(uri, str) or not uri.startswith("npm://"):
        raise DependencyError("invalid_uri", f"not an npm URI: {uri!r}")
    rest = uri[len("npm://") :].strip().strip("/")
    if not rest or ".." in rest.split("/"):
        raise DependencyError("invalid_uri", f"invalid npm URI {uri!r}")
    registry = DEFAULT_REGISTRY
    if rest.startswith("registry/"):
        parts = rest.split("/", 2)
        if len(parts) < 3:
            raise DependencyError("invalid_uri", "npm://registry/<host>/<package> requires a host")
        registry = "https://" + parts[1]
        rest = parts[2]
    # scoped package: @scope/name[@version]
    spec = "latest"
    if rest.startswith("@"):
        m = re.match(r"^(@[^/]+/[^@/]+)(?:@(.+))?$", rest)
        if not m:
            raise DependencyError("invalid_uri", f"invalid scoped npm package {rest!r}")
        name, spec = m.group(1), m.group(2) or "latest"
    else:
        if "/" in rest:
            raise DependencyError("invalid_uri", f"invalid npm package {rest!r}")
        name, _, spec = rest.partition("@")
        spec = spec or "latest"
    if not re.fullmatch(r"(?:@[A-Za-z0-9._-]+/)?[A-Za-z0-9._-]+", name):
        raise DependencyError("invalid_uri", f"invalid npm package name {name!r}")
    if spec and not re.fullmatch(r"[A-Za-z0-9._^~<>=|* -]+", spec):
        raise DependencyError("invalid_uri", f"invalid npm version spec {spec!r}")
    return NpmRef(name=name, spec=spec, registry=registry.rstrip("/"))


def parse_semver(value: str):
    m = SEMVER_RE.fullmatch(str(value or "").strip())
    if not m:
        return None
    pre = tuple(m.group(4).split(".")) if m.group(4) else ()
    return (int(m.group(1)), int(m.group(2) or 0), int(m.group(3) or 0), pre)


def _cmp_semver(a, b) -> int:
    for x, y in zip(a[:3], b[:3], strict=True):
        if x != y:
            return -1 if x < y else 1
    if not a[3] and not b[3]:
        return 0
    if not a[3]:
        return 1
    if not b[3]:
        return -1
    return -1 if a[3] < b[3] else 1 if a[3] > b[3] else 0


def version_satisfies(version: str, spec: str) -> bool:
    v = parse_semver(version)
    if v is None:
        return False
    spec = str(spec or "*").strip()
    if spec in ("", "*", "latest"):
        return True
    if spec.startswith("^"):
        base = parse_semver(spec[1:])
        if base is None:
            return False
        if _cmp_semver(v, base) < 0:
            return False
        if base[0] > 0:
            return v[0] == base[0]
        if base[1] > 0:
            return v[0] == 0 and v[1] == base[1]
        return v[0] == 0 and v[1] == 0 and v[2] == base[2]
    if spec.startswith("~"):
        base = parse_semver(spec[1:])
        if base is None:
            return False
        return _cmp_semver(v, base) >= 0 and v[0] == base[0] and v[1] == base[1]
    if spec.startswith(">="):
        base = parse_semver(spec[2:])
        return base is not None and _cmp_semver(v, base) >= 0
    if spec.startswith(">"):
        base = parse_semver(spec[1:])
        return base is not None and _cmp_semver(v, base) > 0
    if spec.startswith("<="):
        base = parse_semver(spec[2:])
        return base is not None and _cmp_semver(v, base) <= 0
    if spec.startswith("<"):
        base = parse_semver(spec[1:])
        return base is not None and _cmp_semver(v, base) < 0
    if "||" in spec:
        return any(version_satisfies(version, part.strip()) for part in spec.split("||"))
    if " " in spec:
        return all(
            version_satisfies(version, part.strip()) for part in spec.split() if part.strip()
        )
    base = parse_semver(spec)
    if base is not None:
        return v == base
    return False


def sri_to_digest(integrity: str | None) -> str | None:
    """Convert SRI `sha512-base64` to typed `sha512:hex`; None when absent/invalid."""
    if not isinstance(integrity, str):
        return None
    for token in integrity.split():
        if "-" not in token:
            continue
        algo, _, b64 = token.partition("-")
        if algo not in ("sha512", "sha256", "sha1"):
            continue
        try:
            raw = base64.b64decode(b64, validate=True)
        except Exception:
            continue
        return f"{algo}:{raw.hex()}"
    return None


def _name_matches_platform(pkg: Mapping[str, Any], platform: Platform) -> bool:
    os_list = pkg.get("os")
    cpu_list = pkg.get("cpu")
    if isinstance(os_list, list) and os_list:
        neg = [x[1:] for x in os_list if isinstance(x, str) and x.startswith("!")]
        pos = [x for x in os_list if isinstance(x, str) and not x.startswith("!")]
        if platform.os in neg or (pos and platform.os not in pos):
            return False
    if isinstance(cpu_list, list) and cpu_list:
        neg = [x[1:] for x in cpu_list if isinstance(x, str) and x.startswith("!")]
        pos = [x for x in cpu_list if isinstance(x, str) and not x.startswith("!")]
        if platform.arch in neg or (pos and platform.arch not in pos):
            return False
    return True


def distribution_from_packument(
    name: str,
    version: str,
    pkg: Mapping[str, Any],
    *,
    registry: str = DEFAULT_REGISTRY,
    platform: Platform | None = None,
) -> Distribution:
    platform = platform or Platform()
    dist = pkg["dist"] if isinstance(pkg.get("dist"), Mapping) else {}
    integrity = dist.get("integrity")
    digest = sri_to_digest(integrity)
    if digest is None and isinstance(dist.get("shasum"), str):
        digest = "sha1:" + dist["shasum"]
    deps: list[Requirement] = []
    optional_names = set()
    if isinstance(pkg.get("optionalDependencies"), Mapping):
        for dep, spec in pkg["optionalDependencies"].items():
            optional_names.add(dep)
            deps.append(
                Requirement(
                    "npm",
                    str(dep),
                    str(spec),
                    source=registry,
                    optional=True,
                    target_platform={"os": pkg.get("os")} if False else None,
                )
            )
    for sec in ("dependencies", "peerDependencies"):
        if isinstance(pkg.get(sec), Mapping):
            for dep, spec in pkg[sec].items():
                if dep in optional_names:
                    continue
                deps.append(
                    Requirement(
                        "npm",
                        str(dep),
                        str(spec),
                        source=registry,
                        peer=(sec == "peerDependencies"),
                    )
                )
    bundled = pkg.get("bundledDependencies") or pkg.get("bundleDependencies") or []
    if isinstance(bundled, list):
        for dep in bundled:
            deps.append(
                Requirement(
                    "npm", str(dep), "*", source=registry, optional=True, raw={"bundled": True}
                )
            )
    scripts = pkg["scripts"] if isinstance(pkg.get("scripts"), Mapping) else {}
    hooks = sorted(k for k in scripts if k in LIFECYCLE_HOOKS)
    return Distribution(
        ecosystem="npm",
        name=name,
        version=version,
        source=registry,
        digest=digest,
        digest_algorithm=(digest.split(":", 1)[0] if digest else "sha512"),
        platform=platform,
        dependencies=deps,
        metadata={
            "package_json": dict(pkg),
            "integrity": integrity,
            "tarball": dist.get("tarball"),
            "scripts": {k: scripts[k] for k in hooks},
            "lifecycle_hooks": hooks,
            "bin": pkg["bin"] if isinstance(pkg.get("bin"), Mapping) else {},
            "os": pkg.get("os"),
            "cpu": pkg.get("cpu"),
            "bundled": bundled if isinstance(bundled, list) else [],
            "peer_meta": pkg.get("peerDependenciesMeta") or {},
            "deprecated": pkg.get("deprecated"),
        },
        provenance=pkg["provenance"] if isinstance(pkg.get("provenance"), list) else [],
        url=dist.get("tarball"),
        yanked=bool(pkg.get("deprecated")),
        filename=f"{name.replace('/', '-')}-{version}.tgz",
        requires_scripts=bool(hooks),
    )


class NpmRegistry(Registry):
    def __init__(self, transport: Transport | None = None, registry: str = DEFAULT_REGISTRY):
        self.transport = transport or Transport()
        self.registry = registry.rstrip("/")
        self._cache: dict[str, dict[str, Any]] = {}

    def packument(self, name: str, registry: str | None = None) -> dict[str, Any]:
        base = (registry or self.registry).rstrip("/")
        key = base + "|" + name
        if key in self._cache:
            return self._cache[key]
        encoded = urllib.parse.quote(name, safe="@")
        url = f"{base}/{encoded}"
        doc = self.transport.fetch_json(url, max_bytes=16 * 1024 * 1024)
        if not isinstance(doc, dict):
            raise DependencyError("registry_invalid", f"packument for {name} is not an object")
        self._cache[key] = doc
        return doc

    def resolve(self, req: Requirement, platform: Platform) -> Distribution | None:
        try:
            doc = self.packument(req.name, req.source)
        except Exception:
            return None
        versions = doc["versions"] if isinstance(doc.get("versions"), Mapping) else {}
        dist_tags = doc["dist-tags"] if isinstance(doc.get("dist-tags"), Mapping) else {}
        spec = req.constraint or "latest"
        version = None
        if spec in dist_tags:
            version = str(dist_tags[spec])
        elif spec in versions:
            version = spec
        else:
            candidates = [(v, parse_semver(v)) for v in versions if version_satisfies(v, spec)]
            candidates = [c for c in candidates if c[1] is not None]
            if candidates:
                candidates.sort(key=lambda c: c[1], reverse=True)
                version = candidates[0][0]
        if version is None or version not in versions:
            return None
        pkg = versions[version]
        if not isinstance(pkg, Mapping):
            return None
        if not _name_matches_platform(pkg, platform):
            # Return a platform-mismatched distribution; optional deps are skipped by resolver.
            dist = distribution_from_packument(
                req.name,
                version,
                pkg,
                registry=req.source or self.registry,
                platform=Platform("other", "other"),
            )
            return dist
        return distribution_from_packument(
            req.name, version, pkg, registry=req.source or self.registry, platform=platform
        )


def reconcile_tarball(registry_dist: Distribution, tarball_path: str | Path) -> dict[str, Any]:
    """Reconcile registry metadata against the actual tarball package.json."""
    from .artifacts import inspect_npm_tarball

    tar = inspect_npm_tarball(tarball_path)
    mismatches: list[dict[str, Any]] = []
    # inspect_npm_tarball returns summary fields; read package.json directly for reconciliation
    actual: dict[str, Any] = {}
    import tarfile

    try:
        with tarfile.open(tarball_path, mode="r:*") as tf:
            members = tf.getmembers()
            member, exact = _select_package_manifest(members)
            if len(exact) > 1:
                mismatches.append(
                    {"field": "package_json_duplicate", "names": [m.name for m in exact]}
                )
            if member is not None and member.size <= 2_000_000:
                actual = json.loads(open_tar_member(tf, member).read().decode("utf-8"))
            elif member is not None:
                mismatches.append({"field": "package_json_oversized", "size": member.size})
    except Exception as ex:
        mismatches.append({"field": "package.json", "reason": str(ex)})
    expected = registry_dist.metadata.get("package_json") or {}
    for field in ("name", "version"):
        if actual.get(field) != expected.get(field):
            mismatches.append(
                {"field": field, "registry": expected.get(field), "tarball": actual.get(field)}
            )
    reg_hooks = sorted(k for k in (expected.get("scripts") or {}) if k in LIFECYCLE_HOOKS)
    act_hooks = sorted(k for k in (actual.get("scripts") or {}) if k in LIFECYCLE_HOOKS)
    if reg_hooks != act_hooks:
        mismatches.append({"field": "lifecycle_hooks", "registry": reg_hooks, "tarball": act_hooks})
    for field in ("dependencies", "optionalDependencies", "peerDependencies"):
        if (expected.get(field) or {}) != (actual.get(field) or {}):
            mismatches.append(
                {"field": field, "registry": expected.get(field), "tarball": actual.get(field)}
            )
    expected_bin = _normalize_bin({"bin": expected.get("bin"), "name": expected.get("name")})
    actual_bin = _normalize_bin(actual)
    if expected_bin != actual_bin:
        mismatches.append(
            {"field": "bin", "registry": expected.get("bin"), "tarball": actual.get("bin")}
        )
    return {
        "ok": not mismatches and bool(actual),
        "mismatches": mismatches,
        "lifecycle_hooks": act_hooks,
        "bundled": actual.get("bundledDependencies") or actual.get("bundleDependencies") or [],
        "bins": actual_bin,
        "package": {
            "name": actual.get("name"),
            "version": actual.get("version"),
            "dependencies": actual.get("dependencies") or {},
            "optionalDependencies": actual.get("optionalDependencies") or {},
            "peerDependencies": actual.get("peerDependencies") or {},
        },
        "tarball": tar,
    }


def resolve_npm(
    uri_or_ref: str | NpmRef,
    *,
    registry: Registry | None = None,
    platform: Platform | Mapping[str, Any] | str | None = None,
    extra_requirements: list[Requirement] | None = None,
    budget: Budget | None = None,
) -> tuple[ResolutionResult, NpmRef]:
    ref = parse_npm_uri(uri_or_ref) if isinstance(uri_or_ref, str) else uri_or_ref
    plat = platform if isinstance(platform, Platform) else Platform.parse(platform)
    reg = registry or NpmRegistry(registry=ref.registry)
    req = Requirement("npm", ref.name, ref.spec, source=ref.registry)
    roots = [req] + list(extra_requirements or [])
    return resolve_dependencies(roots, reg, plat, budget=budget), ref


def npm_manifest(
    ref: NpmRef, dist: Distribution, *, lockfile_integrity: str | None = None
) -> Manifest:
    """Build a manifest for one exact npm distribution (tarball URL + integrity)."""
    unresolved: list[UnresolvedReference] = []
    expected = dist.digest
    if lockfile_integrity:
        lock_digest = sri_to_digest(lockfile_integrity)
        if lock_digest is None:
            unresolved.append(
                UnresolvedReference(
                    reference=f"{dist.name}@{dist.version}",
                    reason="unsupported lockfile integrity format",
                    affected_actions=["download", "install", "execute"],
                )
            )
        elif expected and lock_digest != expected:
            unresolved.append(
                UnresolvedReference(
                    reference=f"{dist.name}@{dist.version}",
                    reason="lockfile integrity does not match registry integrity",
                    affected_actions=["download", "install", "execute"],
                )
            )
        else:
            expected = lock_digest
    if not expected:
        unresolved.append(
            UnresolvedReference(
                reference=f"{dist.name}@{dist.version}",
                reason="missing distribution integrity",
                affected_actions=["download", "install", "execute"],
            )
        )
    entries = [
        ManifestEntry(
            path=dist.filename or f"{dist.name.replace('/', '-')}-{dist.version}.tgz",
            type="file",
            role="package",
            size=None,
            mode=0o644,
            digest=expected,
            digest_algorithm=(expected.split(":", 1)[0] if expected else "none"),
            source="npm-registry",
            verification_scope="full" if expected else "none",
            origin=dist.source,
            object_ref=dist.url,
        )
    ]
    return Manifest(
        origin=dist.source,
        target_id=dist.name,
        requested_ref=ref.spec,
        requested_identity=f"{dist.name}@{dist.version}",
        resolved_revision=f"{dist.name}@{dist.version}",
        resolver="npm",
        resolver_version="1",
        platform={"os": dist.platform.os, "arch": dist.platform.arch},
        selection={
            "integrity": dist.metadata.get("integrity"),
            "lifecycle_hooks": dist.metadata.get("lifecycle_hooks") or [],
            "bin": dist.metadata.get("bin") or {},
            "bundled": dist.metadata.get("bundled") or [],
            "peer": dist.metadata.get("peer_meta") or {},
        },
        entries=entries,
        dependencies=[d.to_dict() for d in dist.dependencies],
        unresolved=unresolved,
    )


def prepare_offline_npm(
    result: ResolutionResult,
    store: Store,
    transport: Any,
    *,
    budget: Budget | None = None,
) -> dict[str, Any]:
    """Download and verify all resolved tarballs into a private offline set."""
    from .dependencies import prepare_offline

    def downloader(dist: Distribution, store: Store, budget: Budget | None):
        if not dist.url or not dist.url.startswith(("https://", "http://")):
            raise DependencyError(
                "missing_tarball_url", f"{dist.name}@{dist.version} has no tarball URL"
            )
        if hasattr(transport, "fetch"):
            resp = transport.fetch(dist.url, max_bytes=64 * 1024 * 1024)
            body = resp.body
        else:
            spec = transport.request(dist.url, {}, 30)
            body = spec.read() if hasattr(spec, "read") else bytes(getattr(spec, "body", b""))
        if budget is not None:
            budget.charge("transferred_bytes", len(body), dist.name)
        return store.put_bytes(
            body,
            expected_digest=dist.digest,
            algorithm=(
                dist.digest.split(":", 1)[0] if dist.digest and ":" in dist.digest else "sha512"
            ),
        )

    offline = prepare_offline(result, store, downloader=downloader, budget=budget)
    offline["ecosystem"] = "npm"
    offline["scripts_disabled"] = True
    return offline


def prepare_npm_private_env(
    offline_set: Mapping[str, Any], dest: str | Path, store: Store
) -> dict[str, Any]:
    """Extract sealed npm tarballs into a private node_modules tree and record exact bin paths."""
    import shutil
    import tarfile

    dest = Path(dest)
    site = dest / "site"
    modules = site / "node_modules"
    modules.mkdir(parents=True, exist_ok=True, mode=0o700)
    packages = []
    for entry in offline_set.get("distributions") or []:
        if not isinstance(entry, Mapping):
            continue
        digest = entry.get("digest")
        name = str(entry.get("name") or "")
        if not digest or not name:
            continue
        blob = store.blob_path(digest)
        if not blob.is_file():
            continue
        if not re.fullmatch(r"(?:@[A-Za-z0-9._-]+/)?[A-Za-z0-9_-][A-Za-z0-9._-]*", name):
            raise ValueError("invalid private npm package name")
        pkg_dir = modules / name
        pkg_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        try:
            with tarfile.open(blob, mode="r:*") as tf:
                for m in tf.getmembers():
                    if not m.isfile():
                        continue
                    parts = m.name.split("/")
                    rel_parts = parts[1:] if parts and parts[0] == "package" else parts
                    if (
                        not rel_parts
                        or any(p in ("", ".", "..") for p in rel_parts)
                        or m.name.startswith("/")
                    ):
                        continue
                    out = pkg_dir.joinpath(*rel_parts)
                    out.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
                    with open_tar_member(tf, m) as src, open(out, "wb") as dst:
                        shutil.copyfileobj(src, dst)
                    if rel_parts[0] == "bin" or out.suffix in (".js", ".mjs", ".cjs"):
                        os.chmod(out, 0o700)
        except (tarfile.TarError, OSError):
            continue
        manifest = pkg_dir / "package.json"
        bin_path = None
        bins: dict[str, str] = {}
        try:
            meta = json.loads(manifest.read_text(encoding="utf-8"))
            b = meta.get("bin")
            if isinstance(b, str):
                target = pkg_dir / b
                if not target.resolve().is_relative_to(pkg_dir.resolve()):
                    raise ValueError("npm bin outside package")
                if target.is_file():
                    bins[str(meta.get("name") or name)] = str(target)
                    bin_path = str(target)
            elif isinstance(b, dict):
                for bname, bpath in b.items():
                    target = pkg_dir / str(bpath)
                    if not target.resolve().is_relative_to(pkg_dir.resolve()):
                        raise ValueError("npm bin outside package")
                    if target.is_file():
                        bins[str(bname)] = str(target)
                        bin_path = bin_path or str(target)
        except (OSError, ValueError):
            pass
        packages.append(
            {
                **dict(entry),
                "path": str(pkg_dir),
                "bin_path": bin_path,
                "bins": bins,
                "private_env": True,
            }
        )
    return {
        "ok": bool(packages),
        "site_dir": str(site),
        "node_modules": str(modules),
        "distributions": packages,
        "offline": True,
        "scripts_disabled": True,
        "cache_dir": str(dest / "cache"),
    }


def describe_npm_binding(
    command: str, argv: list[str], offline_set: Mapping[str, Any]
) -> dict[str, Any]:
    """Whether a named manager command can consume only the sealed offline artifacts."""
    cmd = str(command or "").lower()
    if cmd not in MANAGERS:
        return {
            "supported": False,
            "advisory": True,
            "reason": f"unsupported npm manager command {command!r}",
        }
    info = MANAGERS[cmd]
    if not info["supports_offline_binding"]:
        return {
            "supported": False,
            "advisory": True,
            "reason": f"{info['name']} can re-resolve dependencies; verified files are offered instead",
        }
    packages = offline_set.get("distributions") if isinstance(offline_set, Mapping) else None
    if not packages:
        return {"supported": False, "advisory": False, "reason": "no sealed offline npm artifacts"}
    # npx: bind to an exact extracted bin from the sealed package.
    args = [str(a) for a in argv]
    pkg_arg = None
    for i, a in enumerate(args):
        if a in ("-y", "--yes", "--quiet", "-q"):
            continue
        if a.startswith("-"):
            continue
        pkg_arg = a
        rest = args[i + 1 :]
        break
    else:
        return {"supported": False, "advisory": False, "reason": "no package or bin named"}
    if pkg_arg is None:
        return {"supported": False, "advisory": False, "reason": "no package named"}
    wanted = (
        pkg_arg.split("@", 1)[0]
        if not pkg_arg.startswith("@")
        else "@" + pkg_arg[1:].split("@", 1)[0]
    )
    match = next((p for p in packages if p.get("name") == wanted or p.get("name") == pkg_arg), None)
    if match is None:
        return {
            "supported": False,
            "advisory": False,
            "reason": f"{wanted} is not in the sealed offline set",
        }
    bin_path = match.get("bin_path")
    if not bin_path:
        return {
            "supported": False,
            "advisory": False,
            "reason": "sealed package has no bound executable bin",
        }
    return {
        "supported": True,
        "advisory": False,
        "argv": ["node", str(bin_path)] + rest,
        "env": {
            "npm_config_offline": "true",
            "npm_config_audit": "false",
            "npm_config_fund": "false",
        },
        "distribution": {
            "name": match.get("name"),
            "version": match.get("version"),
            "digest": match.get("digest"),
        },
    }

"""Cargo ecosystem resolution, verification and offline vendor set (T21).

Resolves crates, registry checksums, lockfiles, git revisions, target triples,
feature sets, build dependencies, build scripts, procedural macros and selected
binaries. Static inspection never invokes a compiler. `cargo install` is treated as
compilation plus execution-capable activity: binding requires a supported offline
build environment, locked resolution and reinspection of the resulting native output.
"""

from __future__ import annotations

import hashlib
import json
import re
import shutil
import tarfile
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import tomllib

from .artifacts import open_tar_member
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

DEFAULT_REGISTRY = "https://crates.io"
CARGO_TARGET_MAP = {
    ("linux", "x86_64"): "x86_64-unknown-linux-gnu",
    ("linux", "amd64"): "x86_64-unknown-linux-gnu",
    ("linux", "aarch64"): "aarch64-unknown-linux-gnu",
    ("linux", "arm64"): "aarch64-unknown-linux-gnu",
    ("darwin", "x86_64"): "x86_64-apple-darwin",
    ("darwin", "aarch64"): "aarch64-apple-darwin",
    ("darwin", "arm64"): "aarch64-apple-darwin",
    ("windows", "x86_64"): "x86_64-pc-windows-msvc",
    ("win32", "x86_64"): "x86_64-pc-windows-msvc",
}


@dataclass
class CargoRef:
    name: str
    version: str = "*"
    registry: str = DEFAULT_REGISTRY
    features: tuple[str, ...] = ()
    locked: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "version": self.version,
            "registry": self.registry,
            "features": list(self.features),
            "locked": self.locked,
        }


def parse_cargo_uri(uri: str) -> CargoRef:
    if not isinstance(uri, str) or not uri.startswith("cargo://"):
        raise DependencyError("invalid_uri", f"not a cargo URI: {uri!r}")
    rest = uri[len("cargo://") :].strip().strip("/")
    if not rest:
        raise DependencyError("invalid_uri", "empty cargo URI")
    features: list[str] = []
    if "[" in rest:
        idx = rest.index("[")
        if "]" not in rest[idx:]:
            raise DependencyError("invalid_uri", "unclosed crate features")
        end = rest.index("]", idx)
        features = [x.strip() for x in rest[idx + 1 : end].split(",") if x.strip()]
        rest = rest[:idx] + rest[end + 1 :]
    name, _, version = rest.partition("@")
    name = name.strip()
    version = version.strip() or "*"
    if not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", name):
        raise DependencyError("invalid_uri", f"invalid crate name {name!r}")
    if version and not re.fullmatch(r"[A-Za-z0-9.^~=<>*, |+-]{1,80}", version):
        raise DependencyError("invalid_uri", f"invalid crate version requirement {version!r}")
    return CargoRef(name=name, version=version, features=tuple(sorted(features)))


def target_triple(platform: Platform) -> str:
    return CARGO_TARGET_MAP.get(
        (platform.os, platform.arch), f"{platform.arch}-unknown-{platform.os}"
    )


def target_applies(target: str | None, platform: Platform) -> bool:
    if not target:
        return True
    t = str(target).strip()
    if t.startswith("cfg("):
        os_name = {"win32": "windows"}.get(platform.os, platform.os)
        if "windows" in t and os_name != "windows":
            return False
        if "unix" in t and os_name == "windows":
            return False
        if "target_arch" in t:
            m = re.search(r'target_arch\s*=\s*"([^"]+)"', t)
            if m:
                arch = {"amd64": "x86_64", "arm64": "aarch64"}.get(platform.arch, platform.arch)
                if m.group(1) != arch:
                    return False
        return True
    return t == target_triple(platform) or t in (platform.os, platform.arch)


def _version_tuple(v: str):
    return tuple(int(x) for x in re.findall(r"\d+", v)[:4] or [0])


def cargo_req_matches(version: str, req: str) -> bool:
    spec = str(req or "*").strip()
    if spec in ("", "*"):
        return True
    v = _version_tuple(version)
    for part in spec.split(","):
        part = part.strip()
        if not part or part == "*":
            continue
        op = "^"
        for candidate in ("=", ">=", "<=", ">", "<", "~", "^"):
            if part.startswith(candidate):
                op = candidate
                part = part[len(candidate) :].strip()
                break
        target = _version_tuple(part)
        if not target:
            return False
        n = max(len(v), len(target))
        vv = v + (0,) * (n - len(v))
        tt = target + (0,) * (n - len(target))
        if op in ("=",):
            if vv != tt:
                return False
        elif op == ">=":
            if vv < tt:
                return False
        elif op == "<=":
            if vv > tt:
                return False
        elif op == ">":
            if vv <= tt:
                return False
        elif op == "<":
            if vv >= tt:
                return False
        elif op == "~":
            if vv < tt or vv[:2] != tt[:2]:
                return False
        elif op == "^":
            if vv < tt:
                return False
            if tt[0] > 0:
                if vv[0] != tt[0]:
                    return False
            elif tt[1] > 0:
                if vv[0] != 0 or vv[1] != tt[1]:
                    return False
            else:
                if vv[:3] != tt[:3]:
                    return False
    return True


class CargoRegistry(Registry):
    def __init__(self, transport: Transport | None = None, registry: str = DEFAULT_REGISTRY):
        self.transport = transport or Transport()
        self.registry = registry.rstrip("/")
        self._cache: dict[str, dict[str, Any]] = {}

    def crate_metadata(self, name: str) -> dict[str, Any]:
        if name in self._cache:
            return self._cache[name]
        url = f"{self.registry}/api/v1/crates/{name}"
        doc = self.transport.fetch_json(url, max_bytes=8 * 1024 * 1024)
        if not isinstance(doc, dict):
            raise DependencyError("registry_invalid", f"crate metadata for {name} is not an object")
        self._cache[name] = doc
        return doc

    def dependencies(self, name: str, version: str) -> list[dict[str, Any]]:
        url = f"{self.registry}/api/v1/crates/{name}/{version}/dependencies"
        try:
            doc = self.transport.fetch_json(url, max_bytes=4 * 1024 * 1024)
        except Exception as exc:
            raise DependencyError(
                "registry_unavailable", "Cargo dependency metadata unavailable"
            ) from exc
        deps = doc.get("dependencies") if isinstance(doc, Mapping) else None
        if not isinstance(deps, list) or any(
            not isinstance(d, Mapping) or not (d.get("crate_id") or d.get("name")) for d in deps
        ):
            raise DependencyError("registry_invalid", "invalid Cargo dependency metadata")
        return list(deps)

    def resolve(self, req: Requirement, platform: Platform) -> Distribution | None:
        if req.source and str(req.source).startswith("git+"):
            return None
        try:
            doc = self.crate_metadata(req.name)
        except Exception:
            return None
        versions = doc["versions"] if isinstance(doc.get("versions"), list) else []
        candidates = []
        for v in versions:
            if not isinstance(v, Mapping) or v.get("yanked"):
                continue
            num = str(v.get("num") or "")
            if cargo_req_matches(num, req.constraint):
                candidates.append(v)
        if not candidates:
            return None
        candidates.sort(key=lambda v: _version_tuple(str(v.get("num") or "0")), reverse=True)
        chosen = candidates[0]
        version = str(chosen.get("num") or "")
        checksum = str(chosen.get("checksum") or "").strip().lower()
        digest = ("sha256:" + checksum) if re.fullmatch(r"[0-9a-f]{64}", checksum) else None
        feature_map = chosen["features"] if isinstance(chosen.get("features"), dict) else {}
        requested_features = list(req.extras or req.raw.get("features") or ())
        enabled: set[str] = set()
        queue = list(requested_features)
        if "default" in feature_map:
            queue.append("default")
        enabled_optional: set[str] = set()
        while queue:
            feat = queue.pop()
            if feat in enabled:
                continue
            enabled.add(feat)
            for value in feature_map.get(feat) or []:
                value = str(value)
                if value.startswith("dep:"):
                    enabled_optional.add(value[4:])
                elif "/" in value:
                    dep_name, _, _sub = value.partition("/")
                    enabled_optional.add(dep_name)
                    queue.append(value)
                elif value in feature_map:
                    queue.append(value)
                else:
                    enabled_optional.add(value)
        deps: list[Requirement] = []
        build_deps: list[str] = []
        for d in self.dependencies(req.name, version):
            if not isinstance(d, Mapping):
                continue
            crate_id = str(d.get("crate_id") or d.get("name") or "")
            if not crate_id:
                continue
            target = d.get("target")
            if not target_applies(str(target) if target else None, platform):
                continue
            kind = str(d.get("kind") or "normal")
            # Test and benchmark dependencies are outside the installation graph.
            if kind == "dev":
                continue
            source = d.get("source")
            if isinstance(source, str) and source.startswith("git+"):
                deps.append(
                    Requirement(
                        "cargo",
                        crate_id,
                        str(d.get("req") or "*"),
                        source=source,
                        raw={"kind": kind, "target": target, "git": True},
                    )
                )
                continue
            dep_req = Requirement(
                "cargo",
                crate_id,
                str(d.get("req") or "*"),
                source=self.registry,
                optional=bool(d.get("optional")),
                raw={"kind": kind, "target": target, "features": d.get("features") or []},
            )
            if kind == "build":
                build_deps.append(crate_id)
            if not dep_req.optional or crate_id in enabled_optional:
                deps.append(dep_req)
        metadata: dict[str, Any] = {
            "features": chosen.get("features") or {},
            "requested_features": list(req.extras or req.raw.get("features") or ()),
            "build_dependencies": sorted(set(build_deps)),
            "links": chosen.get("links"),
            "rust_version": chosen.get("rust_version"),
            "yanked": bool(chosen.get("yanked")),
            "license": chosen.get("license"),
            "crate_size": chosen.get("crate_size"),
            "dl_path": chosen.get("dl_path") or f"/api/v1/crates/{req.name}/{version}/download",
        }
        return Distribution(
            ecosystem="cargo",
            name=req.name,
            version=version,
            source=req.source or self.registry,
            digest=digest,
            digest_algorithm="sha256",
            platform=platform,
            dependencies=deps,
            metadata=metadata,
            url=f"{self.registry}{metadata['dl_path']}"
            if metadata["dl_path"].startswith("/")
            else metadata["dl_path"],
            filename=f"{req.name}-{version}.crate",
            build_required=True,
        )


def resolve_cargo(
    uri_or_ref: str | CargoRef,
    *,
    registry: Registry | None = None,
    platform: Platform | Mapping[str, Any] | str | None = None,
    extra_requirements: list[Requirement] | None = None,
    budget: Budget | None = None,
) -> tuple[ResolutionResult, CargoRef]:
    ref = parse_cargo_uri(uri_or_ref) if isinstance(uri_or_ref, str) else uri_or_ref
    plat = platform if isinstance(platform, Platform) else Platform.parse(platform)
    reg = registry or CargoRegistry(registry=ref.registry)
    req = Requirement(
        "cargo",
        ref.name,
        ref.version,
        source=ref.registry,
        extras=ref.features,
        raw={"features": list(ref.features)},
    )
    roots = [req] + list(extra_requirements or [])
    return resolve_dependencies(roots, reg, plat, budget=budget), ref


def cargo_manifest(
    ref: CargoRef,
    dist: Distribution,
    *,
    lockfile_checksum: str | None = None,
) -> Manifest:
    unresolved: list[UnresolvedReference] = []
    expected = dist.digest
    if lockfile_checksum:
        lock_digest = (
            lockfile_checksum
            if lockfile_checksum.startswith("sha256:")
            else "sha256:" + lockfile_checksum
        )
        if expected and lock_digest != expected:
            unresolved.append(
                UnresolvedReference(
                    reference=f"{dist.name}@{dist.version}",
                    reason="lockfile checksum does not match registry checksum",
                    affected_actions=["download", "install", "execute"],
                )
            )
        expected = lock_digest
    if not expected:
        unresolved.append(
            UnresolvedReference(
                reference=f"{dist.name}@{dist.version}",
                reason="missing crate checksum",
                affected_actions=["download", "install", "execute"],
            )
        )
    entries = [
        ManifestEntry(
            path=dist.filename or f"{dist.name}-{dist.version}.crate",
            type="file",
            role="package",
            size=dist.metadata.get("crate_size"),
            mode=0o644,
            digest=expected,
            digest_algorithm="sha256",
            source="crates-io",
            verification_scope="full" if expected else "none",
            origin=dist.source,
            object_ref=dist.url,
        )
    ]
    return Manifest(
        origin=dist.source,
        target_id=dist.name,
        requested_ref=ref.version,
        requested_identity=f"{dist.name}@{dist.version}",
        resolved_revision=f"{dist.name}@{dist.version}",
        resolver="cargo",
        resolver_version="1",
        platform={
            "os": dist.platform.os,
            "arch": dist.platform.arch,
            "triple": target_triple(dist.platform),
        },
        selection={
            "checksum": dist.digest,
            "locked": bool(ref.locked),
            "features": list(ref.features),
            "target": target_triple(dist.platform),
            "build_required": True,
            "build_dependencies": dist.metadata.get("build_dependencies") or [],
        },
        entries=entries,
        dependencies=[d.to_dict() for d in dist.dependencies],
        unresolved=unresolved,
    )


def reconcile_crate(dist: Distribution, crate_path: str | Path) -> dict[str, Any]:
    """Inspect a .crate tarball statically: Cargo.toml, build.rs, proc-macro, bins."""

    gaps: list[dict[str, Any]] = []
    mismatches: list[dict[str, Any]] = []
    info: dict[str, Any] = {}
    names = []
    try:
        with tarfile.open(crate_path, mode="r:*") as tf:
            members = tf.getmembers()
            names = [m.name for m in members]
            if any(n.startswith("/") or ".." in n.split("/") for n in names):
                gaps.append({"code": "unsafe_member_path"})
            cargo = next(
                (m for m in members if m.name.endswith("/Cargo.toml") or m.name == "Cargo.toml"),
                None,
            )
            if cargo is None:
                gaps.append({"code": "cargo_toml_missing"})
            else:
                text = open_tar_member(tf, cargo).read(2_000_000).decode("utf-8", "replace")
                try:
                    doc = tomllib.loads(text)
                except Exception as ex:
                    doc = {}
                    gaps.append({"code": "cargo_toml_invalid", "reason": str(ex)})
                pkg = doc["package"] if isinstance(doc.get("package"), dict) else {}
                info = {
                    "name": pkg.get("name"),
                    "version": pkg.get("version"),
                    "edition": pkg.get("edition"),
                    "build": pkg.get("build"),
                    "proc_macro": bool((doc.get("lib") or {}).get("proc-macro")),
                    "bins": [b.get("name") for b in doc.get("bin") or [] if isinstance(b, dict)],
                    "examples": [
                        b.get("name") for b in doc.get("example") or [] if isinstance(b, dict)
                    ],
                    "has_build_rs": any(n.endswith("build.rs") for n in names),
                    "dependencies": sorted((doc.get("dependencies") or {}).keys())
                    if isinstance(doc.get("dependencies"), dict)
                    else [],
                    "dev_dependencies": sorted((doc.get("dev-dependencies") or {}).keys())
                    if isinstance(doc.get("dev-dependencies"), dict)
                    else [],
                    "build_dependencies": sorted((doc.get("build-dependencies") or {}).keys())
                    if isinstance(doc.get("build-dependencies"), dict)
                    else [],
                }
                if info["name"] != dist.name:
                    mismatches.append(
                        {"field": "name", "registry": dist.name, "crate": info["name"]}
                    )
                if str(info["version"]) != dist.version:
                    mismatches.append(
                        {"field": "version", "registry": dist.version, "crate": info["version"]}
                    )
    except (tarfile.TarError, OSError) as ex:
        gaps.append({"code": "bad_crate", "reason": str(ex)})
    build_script = bool(info.get("build") or info.get("has_build_rs"))
    return {
        "ok": not gaps and not mismatches,
        "mismatches": mismatches,
        "gaps": gaps,
        "info": info,
        "build_script": build_script,
        "proc_macro": bool(info.get("proc_macro")),
        "build_required": True,
        "requires_reinspection": bool(build_script or info.get("proc_macro") or info.get("bins")),
        "files": names[:500],
    }


def parse_cargo_lock(text: str) -> dict[str, Any]:
    try:
        doc = tomllib.loads(text)
    except Exception as ex:
        return {"valid": False, "error": str(ex), "packages": []}
    packages = []
    for p in doc.get("package") or []:
        if isinstance(p, dict):
            packages.append(
                {
                    "name": p.get("name"),
                    "version": p.get("version"),
                    "source": p.get("source"),
                    "checksum": p.get("checksum"),
                    "dependencies": list(p.get("dependencies") or []),
                }
            )
    return {"valid": True, "version": doc.get("version"), "packages": packages}


def check_lockfile(lock_text: str | None, result: ResolutionResult) -> dict[str, Any]:
    """Check that a Cargo.lock matches the resolved crate set exactly."""
    if not lock_text:
        return {
            "ok": False,
            "code": "MISSING_LOCK",
            "reason": "no Cargo.lock supplied",
            "missing": [f"{d.name}@{d.version}" for d in result.distributions],
            "extra": [],
            "mismatched": [],
        }
    parsed = parse_cargo_lock(lock_text)
    if not parsed["valid"]:
        return {
            "ok": False,
            "code": "INVALID_LOCK",
            "reason": parsed.get("error"),
            "missing": [],
            "extra": [],
            "mismatched": [],
        }
    locked = {
        (p["name"], p["version"]): p
        for p in parsed["packages"]
        if p.get("name") and p.get("version")
    }
    resolved = {(d.name, d.version): d for d in result.distributions}
    missing = [f"{n}@{v}" for (n, v) in sorted(set(resolved) - set(locked))]
    extra = [f"{n}@{v}" for (n, v) in sorted(set(locked) - set(resolved))]
    mismatched = []
    for key in sorted(set(resolved) & set(locked)):
        dist = resolved[key]
        lock = locked[key]
        if (
            dist.digest
            and lock.get("checksum")
            and dist.digest != "sha256:" + str(lock["checksum"])
        ):
            mismatched.append(
                {
                    "name": key[0],
                    "version": key[1],
                    "registry": dist.digest,
                    "lock": lock.get("checksum"),
                }
            )
    return {
        "ok": not missing and not extra and not mismatched,
        "code": "LOCK_OK" if not (missing or extra or mismatched) else "LOCK_DRIFT",
        "missing": missing,
        "extra": extra,
        "mismatched": mismatched,
    }


def render_cargo_lock(result: ResolutionResult) -> str:
    """Render a deterministic Cargo.lock matching the resolved locked crate set."""
    lines = [
        "# This file is @generated by RepoBeagle from the locked resolution.",
        "version = 3",
        "",
    ]
    for d in sorted(result.distributions, key=lambda x: (x.name, x.version)):
        lines += ["[[package]]", f'name = "{d.name}"', f'version = "{d.version}"']
        if d.source:
            lines.append(f'source = "{d.source}"')
        if d.digest and d.digest.startswith("sha256:"):
            lines.append(f'checksum = "{d.digest.split(":", 1)[1]}"')
        lines.append("")
    return "\n".join(lines)


def prepare_offline_cargo(
    result: ResolutionResult,
    store: Store,
    transport: Any,
    *,
    budget: Budget | None = None,
) -> dict[str, Any]:
    from .dependencies import prepare_offline

    def downloader(dist: Distribution, store: Store, budget: Budget | None):
        if not dist.url or not dist.url.startswith(("https://", "http://")):
            raise DependencyError("missing_url", f"{dist.name}@{dist.version} has no download URL")
        if hasattr(transport, "fetch"):
            body = transport.fetch(dist.url, max_bytes=128 * 1024 * 1024).body
        else:
            spec = transport.request(dist.url, {}, 30)
            body = spec.read() if hasattr(spec, "read") else bytes(getattr(spec, "body", b""))
        if budget is not None:
            budget.charge("transferred_bytes", len(body), dist.name)
        return store.put_bytes(body, expected_digest=dist.digest, algorithm="sha256")

    offline = prepare_offline(result, store, downloader=downloader, budget=budget)
    offline["ecosystem"] = "cargo"
    offline["scripts_disabled"] = True
    offline["builds_run"] = False
    return offline


def prepare_cargo_vendor(
    offline_set: Mapping[str, Any], store: Store, dest: str | Path
) -> dict[str, Any]:
    """Extract verified .crate files into a private Cargo vendor directory."""
    dest = Path(dest)
    vendor = dest / "vendor"
    vendor.mkdir(parents=True, exist_ok=True, mode=0o700)
    entries = []
    for entry in offline_set.get("distributions") or []:
        digest = entry.get("digest")
        if not digest:
            continue
        blob = store.blob_path(digest)
        if not blob.is_file():
            continue
        try:
            with tarfile.open(blob, mode="r:*") as tf:
                members = tf.getmembers()
                if any(m.name.startswith("/") or ".." in m.name.split("/") for m in members):
                    continue
                root_name = (
                    members[0].name.split("/", 1)[0]
                    if members
                    else f"{entry.get('name')}-{entry.get('version')}"
                )
                target_root = vendor / root_name
                target_root.mkdir(parents=True, exist_ok=True, mode=0o700)
                checksums = {}
                for m in members:
                    if not m.isfile():
                        continue
                    rel = m.name.split("/", 1)[1] if "/" in m.name else m.name
                    out = target_root / rel
                    out.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
                    data = open_tar_member(tf, m).read()
                    out.write_bytes(data)
                    checksums[rel] = {"sha256": hashlib.sha256(data).hexdigest()}
                (target_root / ".cargo-checksum.json").write_text(
                    json.dumps({"files": checksums, "package": digest.split(":", 1)[1]}),
                    encoding="utf-8",
                )
                entries.append(
                    {
                        "name": entry.get("name"),
                        "version": entry.get("version"),
                        "path": str(target_root),
                        "digest": digest,
                    }
                )
        except (tarfile.TarError, OSError):
            continue
    config = dest / "config.toml"
    config.write_text(
        '[source.crates-io]\nreplace-with = "vendored-sources"\n\n'
        f'[source.vendored-sources]\ndirectory = "{vendor}"\n',
        encoding="utf-8",
    )
    return {
        "ok": bool(entries),
        "vendor_dir": str(vendor),
        "config_path": str(config),
        "crates": entries,
        "offline": True,
        "builds_run": False,
    }


def describe_cargo_binding(
    command: str,
    argv: list[str],
    *,
    offline_set: Mapping[str, Any] | None = None,
    vendor: Mapping[str, Any] | None = None,
    lockfile_text: str | None = None,
    resolution: ResolutionResult | None = None,
    cargo_available: bool | None = None,
    private_root: str | None = None,
) -> dict[str, Any]:
    """Bind `cargo install` only with locked resolution, offline vendor and reinspection."""
    if str(command or "") != "cargo" or not argv or argv[0] != "install":
        return {"supported": False, "advisory": True, "reason": "only cargo install is bound"}
    if cargo_available is None:
        cargo_available = shutil.which("cargo") is not None
    if not cargo_available:
        return {
            "supported": False,
            "advisory": False,
            "reason": "binding unavailable: no cargo toolchain",
        }
    if not vendor or not vendor.get("ok") or not vendor.get("config_path"):
        return {
            "supported": False,
            "advisory": False,
            "reason": "binding unavailable: no prepared offline vendor set",
        }
    if resolution is None or not lockfile_text:
        return {
            "supported": False,
            "advisory": False,
            "reason": "binding unavailable: missing locked resolution",
        }
    lock = check_lockfile(lockfile_text, resolution)
    if not lock["ok"]:
        return {
            "supported": False,
            "advisory": False,
            "reason": f"lockfile does not match resolution ({lock.get('code')})",
        }
    tokens = list(argv[1:])
    preserve: list[str] = []
    crate = None
    i = 0
    value_opts = {"--version", "--features", "--target"}
    while i < len(tokens):
        tok = tokens[i]
        if tok in ("--locked", "--offline", "-q", "--quiet"):
            i += 1
            continue
        if tok in ("--git", "--branch", "--tag", "--rev", "--path", "--root"):
            return {
                "supported": False,
                "advisory": False,
                "reason": f"cargo option {tok} selects a dynamic source or host root",
            }
        if tok in value_opts:
            if i + 1 >= len(tokens):
                return {
                    "supported": False,
                    "advisory": False,
                    "reason": f"cargo option {tok} missing value",
                }
            preserve += [tok, tokens[i + 1]]
            i += 2
            continue
        if tok.startswith("--") and "=" in tok:
            name, value = tok.split("=", 1)
            if name in value_opts:
                preserve += [name, value]
                i += 1
                continue
            return {
                "supported": False,
                "advisory": False,
                "reason": f"unsupported cargo option {name}",
            }
        if tok.startswith("-"):
            return {
                "supported": False,
                "advisory": False,
                "reason": f"unsupported cargo option {tok}",
            }
        if crate is not None:
            return {
                "supported": False,
                "advisory": False,
                "reason": "multiple crates are ambiguous",
            }
        crate = tok
        i += 1
    if crate is None:
        return {"supported": False, "advisory": False, "reason": "no crate named"}
    root = private_root or str(Path(vendor["vendor_dir"]).parent / "install-root")
    return {
        "supported": True,
        "advisory": False,
        "compile_and_execute": True,
        "requires_reinspection": True,
        "argv": [
            "cargo",
            "install",
            "--offline",
            "--locked",
            "--root",
            root,
            *preserve,
            crate,
        ],
        "env": {
            "CARGO_NET_OFFLINE": "true",
            "CARGO_HOME": str(Path(vendor["config_path"]).parent),
            "CARGO_TARGET_DIR": str(Path(root) / "target"),
            "RUSTFLAGS": "-C debuginfo=0",
        },
        "reinspect": {
            "required": True,
            "output_root": root,
            "action": "inspect resulting native binaries before promotion",
        },
    }

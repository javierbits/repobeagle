"""PyPI ecosystem resolution, wheel selection, markers, integrity and binding (T20).

Normalized names, exact versions, environment markers, extras, Python tags, OS/ABI
wheel selection, index hashes, wheel RECORD/metadata consistency, entry points and
installed startup components. Attestations are verified separately from index hashes.
Build systems (sdists) are distinct artifacts; builds are never run during inspection.
"""

from __future__ import annotations

import re
import urllib.parse
import zipfile
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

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

DEFAULT_INDEX = "https://pypi.org"
NORMALIZE_RE = re.compile(r"[-_.]+")
MARKER_VARS = {
    "python_version",
    "python_full_version",
    "sys_platform",
    "platform_machine",
    "platform_system",
    "os_name",
    "implementation_name",
    "extra",
}
MARKER_TOKEN_RE = re.compile(
    r"""\s*(?:(?P<op>==|!=|<=|>=|<|>|~=|===)|(?P<lparen>\()|(?P<rparen>\))|(?P<str>'[^']*'|"[^"]*")|(?P<name>[A-Za-z_][A-Za-z0-9_]*)|(?P<number>\d+(?:\.\d+)*)|(?P<other>\S))"""
)


def normalize_name(name: str) -> str:
    return NORMALIZE_RE.sub("-", str(name or "").strip()).lower()


@dataclass
class PyPIRef:
    name: str
    normalized: str
    version: str | None = None
    extras: tuple[str, ...] = ()
    index: str = DEFAULT_INDEX

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "normalized": self.normalized,
            "version": self.version,
            "extras": list(self.extras),
            "index": self.index,
        }


def parse_pypi_uri(uri: str) -> PyPIRef:
    if not isinstance(uri, str) or not uri.startswith("pypi://"):
        raise DependencyError("invalid_uri", f"not a PyPI URI: {uri!r}")
    rest = uri[len("pypi://") :].strip().strip("/")
    index = DEFAULT_INDEX
    if rest.startswith("index/"):
        parts = rest.split("/", 2)
        if len(parts) < 3:
            raise DependencyError("invalid_uri", "pypi://index/<host>/<package> requires a host")
        index = "https://" + parts[1]
        rest = parts[2]
    extras: tuple[str, ...] = ()
    if "[" in rest:
        idx = rest.index("[")
        if "]" not in rest[idx:]:
            raise DependencyError("invalid_uri", f"unclosed extras in {uri!r}")
        end = rest.index("]", idx)
        extras = tuple(
            sorted({x.strip().lower() for x in rest[idx + 1 : end].split(",") if x.strip()})
        )
        rest = rest[:idx] + rest[end + 1 :]
    version = None
    for sep in ("==", "@"):
        if sep in rest:
            rest, _, version = rest.partition(sep)
            version = version.strip() or None
            break
    name = rest.strip()
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,199}", name):
        raise DependencyError("invalid_uri", f"invalid PyPI package name {name!r}")
    if version and not re.fullmatch(r"[A-Za-z0-9._+!-]{1,80}", version):
        raise DependencyError("invalid_uri", f"invalid PyPI version {version!r}")
    return PyPIRef(
        name=name,
        normalized=normalize_name(name),
        version=version,
        extras=extras,
        index=index.rstrip("/"),
    )


def _default_env(platform: Platform) -> dict[str, str]:
    py = platform.python_tags[0] if platform.python_tags else "3.11"
    m = re.match(r"(\d+)\.(\d+)", py)
    short = f"{m.group(1)}.{m.group(2)}" if m else "3.11"
    full = f"{short}.0"
    arch = platform.arch
    machine = {"amd64": "x86_64", "x86_64": "x86_64", "arm64": "aarch64", "aarch64": "aarch64"}.get(
        arch, arch
    )
    sys_platform = {
        "linux": "linux",
        "darwin": "darwin",
        "macos": "darwin",
        "win32": "win32",
        "windows": "win32",
    }.get(platform.os, platform.os)
    return {
        "python_version": short,
        "python_full_version": full,
        "sys_platform": sys_platform,
        "platform_machine": machine,
        "platform_system": {"linux": "Linux", "darwin": "Darwin", "win32": "Windows"}.get(
            sys_platform, platform.os.title()
        ),
        "os_name": "nt" if sys_platform == "win32" else "posix",
        "implementation_name": "cpython",
        "extra": "",
    }


def _version_tuple(v: str):
    parts = re.findall(r"\d+", str(v))
    return tuple(int(x) for x in parts[:4]) if parts else (0,)


def _compare_versions(a: str, b: str) -> int:
    ta, tb = _version_tuple(a), _version_tuple(b)
    n = max(len(ta), len(tb))
    ta = ta + (0,) * (n - len(ta))
    tb = tb + (0,) * (n - len(tb))
    return -1 if ta < tb else 1 if ta > tb else 0


def evaluate_marker(marker: str, env: Mapping[str, str]) -> bool:
    """Evaluate a PEP 508 environment marker expression (bounded, no eval)."""
    if not marker or not marker.strip():
        return True
    tokens = []
    pos = 0
    while pos < len(marker):
        m = MARKER_TOKEN_RE.match(marker, pos)
        if not m:
            break
        pos = m.end()
        if m.group("op"):
            tokens.append(("op", m.group("op")))
        elif m.group("lparen"):
            tokens.append(("lparen", "("))
        elif m.group("rparen"):
            tokens.append(("rparen", ")"))
        elif m.group("str"):
            tokens.append(("str", m.group("str")[1:-1]))
        elif m.group("name"):
            word = m.group("name")
            if word in ("and", "or", "not", "in"):
                tokens.append(("logic", word))
            elif word in MARKER_VARS:
                tokens.append(("var", word))
            else:
                tokens.append(("str", word))
        elif m.group("number"):
            tokens.append(("str", m.group("number")))
        else:
            tokens.append(("other", m.group("other")))
    idx = 0

    def peek():
        return tokens[idx] if idx < len(tokens) else (None, None)

    def take():
        nonlocal idx
        tok = tokens[idx]
        idx += 1
        return tok

    def value():
        kind, val = take()
        if kind == "var":
            return env.get(val, "")
        return val

    def comparison():
        kind, val = peek()
        if kind == "lparen":
            take()
            r = expr_or()
            if peek()[0] == "rparen":
                take()
            return r
        if kind == "logic" and val == "not":
            take()
            return not comparison()
        left = value()
        kind, op = peek()
        if (
            kind == "logic"
            and op == "not"
            and idx + 1 < len(tokens)
            and tokens[idx + 1] == ("logic", "in")
        ):
            take()
            take()
            right = value()
            return left not in right.split(",")
        if kind == "logic" and op == "in":
            take()
            right = value()
            return left in right.split(",")
        if kind == "op":
            take()
            right = value()
            if op in ("==", "==="):
                if re.fullmatch(r"\d+(\.\d+)*", left) and re.fullmatch(r"\d+(\.\d+)*", right):
                    return _version_tuple(left)[: len(_version_tuple(right))] == _version_tuple(
                        right
                    )
                return left == right
            if op == "!=":
                return left != right
            if op in ("<", "<=", ">", ">="):
                c = _compare_versions(left, right)
                return {"<": c < 0, "<=": c <= 0, ">": c > 0, ">=": c >= 0}[op]
            if op == "~=":
                return (
                    _compare_versions(left, right) >= 0
                    and _version_tuple(left)[:1] == _version_tuple(right)[:1]
                )
            return False
        return True

    def expr_and():
        r = comparison()
        while peek() == ("logic", "and"):
            take()
            r = comparison() and r
        return r

    def expr_or():
        r = expr_and()
        while peek() == ("logic", "or"):
            take()
            r = expr_and() or r
        return r

    try:
        return bool(expr_or())
    except Exception:
        return False


def parse_requires_dist(
    spec: str, env: Mapping[str, str], extras: tuple[str, ...]
) -> Requirement | None:
    raw = str(spec or "").strip()
    if not raw:
        return None
    req_part, _, marker = raw.partition(";")
    if marker:
        envs = [dict(env, extra=e) for e in (extras or ("",))]
        if not any(evaluate_marker(marker, e) for e in envs):
            return None
    m = re.match(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[([^\]]+)\])?\s*(.*)$", req_part.strip())
    if not m:
        return None
    name = m.group(1)
    req_extras = tuple(
        sorted(x.strip().lower() for x in (m.group(2) or "").split(",") if x.strip())
    )
    constraint = m.group(3).strip() or "*"
    return Requirement(
        "pypi",
        normalize_name(name),
        constraint,
        extras=req_extras,
        raw={"name": name, "spec": spec, "marker": marker},
    )


def version_matches(version: str, constraint: str) -> bool:
    spec = str(constraint or "*").strip()
    if spec in ("", "*"):
        return True
    for clause in spec.split(","):
        clause = clause.strip()
        if not clause:
            continue
        m = re.match(r"^(===|==|!=|<=|>=|~=|<|>)\s*(.+)$", clause)
        if not m:
            if clause == version:
                continue
            return False
        op, target = m.group(1), m.group(2).strip()
        if op in ("==", "==="):
            if "*" in target:
                prefix = target.split("*")[0]
                if not version.startswith(prefix):
                    return False
            elif _compare_versions(version, target) != 0:
                return False
        elif op == "!=":
            if _compare_versions(version, target) == 0:
                return False
        elif op in ("<", "<=", ">", ">="):
            c = _compare_versions(version, target)
            if not {"<": c < 0, "<=": c <= 0, ">": c > 0, ">=": c >= 0}[op]:
                return False
        elif op == "~=":
            parts = _version_tuple(target)
            if (
                _compare_versions(version, target) < 0
                or _version_tuple(version)[: max(1, len(parts) - 1)]
                != parts[: max(1, len(parts) - 1)]
            ):
                return False
    return True


def parse_wheel_filename(filename: str) -> dict[str, Any] | None:
    if not filename.endswith(".whl"):
        return None
    stem = filename[:-4]
    parts = stem.split("-")
    if len(parts) < 5:
        return None
    build = None
    if len(parts) >= 6 and parts[-4].isdigit():
        build = parts[-4]
        version = parts[-5]
        dist = "-".join(parts[:-5])
    else:
        version = parts[-4]
        dist = "-".join(parts[:-4])
    py_tags, abi_tags, plat_tags = parts[-3], parts[-2], parts[-1]
    return {
        "distribution": dist,
        "version": version,
        "build": build,
        "python_tags": py_tags.split("."),
        "abi_tags": abi_tags.split("."),
        "platform_tags": plat_tags.split("."),
    }


def wheel_compatible(filename: str, platform: Platform) -> bool:
    parsed = parse_wheel_filename(filename)
    if parsed is None:
        return False
    py_ver = platform.python_tags[0] if platform.python_tags else "3.11"
    m = re.match(r"(\d+)\.(\d+)", py_ver)
    major, minor = (m.group(1), m.group(2)) if m else ("3", "11")
    py_ok = False
    for tag in parsed["python_tags"]:
        if tag in (f"py{major}", f"py{major}{minor}", f"cp{major}{minor}", "py3"):
            py_ok = True
        elif (
            tag.startswith("cp")
            and tag[2:].isdigit()
            and int(tag[2:]) <= int(major + minor)
            and len(tag) == 4
        ):
            py_ok = True
    if not py_ok:
        return False
    abi_ok = any(
        a in ("none", "abi3", f"cp{major}{minor}") or a.startswith("cp3")
        for a in parsed["abi_tags"]
    )
    if not abi_ok:
        return False
    machine = {"amd64": "x86_64", "x86_64": "x86_64", "arm64": "aarch64", "aarch64": "aarch64"}.get(
        platform.arch, platform.arch
    )
    arch_variants = {
        platform.arch,
        machine,
        "amd64" if machine == "x86_64" else machine,
        "arm64" if machine == "aarch64" else machine,
    }
    os_tag = {
        "linux": "linux",
        "darwin": "macosx",
        "macos": "macosx",
        "win32": "win",
        "windows": "win",
    }.get(platform.os, platform.os)
    plat_ok = False
    for tag in parsed["platform_tags"]:
        if tag == "any":
            plat_ok = True
        elif (
            os_tag == "linux"
            and (tag.startswith("manylinux") or tag.startswith("linux_"))
            and any(v in tag for v in arch_variants)
        ):
            plat_ok = True
        elif (
            os_tag == "macosx" and tag.startswith("macosx") and any(v in tag for v in arch_variants)
        ):
            plat_ok = True
        elif os_tag == "win" and tag.startswith("win") and any(v in tag for v in arch_variants):
            plat_ok = True
    return plat_ok


@dataclass
class PyPIFile:
    filename: str
    packagetype: str
    url: str
    sha256: str | None
    size: int | None
    requires_python: str | None
    yanked: bool
    attestations: list[dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "filename": self.filename,
            "packagetype": self.packagetype,
            "url": self.url,
            "sha256": self.sha256,
            "size": self.size,
            "requires_python": self.requires_python,
            "yanked": self.yanked,
            "attestations": self.attestations,
        }


class PyPIRegistry(Registry):
    def __init__(self, transport: Transport | None = None, index: str = DEFAULT_INDEX):
        self.transport = transport or Transport()
        self.index = index.rstrip("/")
        self._cache: dict[tuple[str, str | None], dict[str, Any]] = {}

    def project(
        self, name: str, version: str | None = None, index: str | None = None
    ) -> dict[str, Any]:
        base = (index or self.index).rstrip("/")
        norm = normalize_name(name)
        key = (base + "|" + norm, version)
        if key in self._cache:
            return self._cache[key]
        path = (
            f"/pypi/{urllib.parse.quote(norm)}/json"
            if not version
            else f"/pypi/{urllib.parse.quote(norm)}/{urllib.parse.quote(version)}/json"
        )
        doc = self.transport.fetch_json(base + path, max_bytes=16 * 1024 * 1024)
        if not isinstance(doc, dict):
            raise DependencyError("registry_invalid", f"PyPI metadata for {name} is not an object")
        self._cache[key] = doc
        return doc

    def _choose_file(
        self, files: list[PyPIFile], platform: Platform, python_version: str
    ) -> PyPIFile | None:
        wheels = []
        for f in files:
            if f.yanked:
                continue
            if f.requires_python and not _requires_python_ok(f.requires_python, platform):
                continue
            if f.packagetype == "bdist_wheel" and wheel_compatible(f.filename, platform):
                wheels.append(f)
        if wheels:
            # Prefer verified wheels (hash present), then platform-specific over any.
            wheels.sort(
                key=lambda f: (
                    0 if f.sha256 else 1,
                    1 if "any" in f.filename else 0,
                    f.filename,
                )
            )
            return wheels[0]
        sdists = [f for f in files if f.packagetype == "sdist" and not f.yanked]
        sdists.sort(key=lambda f: (0 if f.sha256 else 1, f.filename))
        return sdists[0] if sdists else None

    def resolve(self, req: Requirement, platform: Platform) -> Distribution | None:
        try:
            doc = self.project(req.name, None, req.source)
        except Exception:
            return None
        info = doc["info"] if isinstance(doc.get("info"), Mapping) else {}
        versions = doc["releases"] if isinstance(doc.get("releases"), Mapping) else {}
        constraint = req.constraint or "*"
        version = None
        if constraint and constraint != "*":
            candidates = [v for v in versions if version_matches(v, constraint)]
            if candidates:
                candidates.sort(key=_version_tuple, reverse=True)
                version = candidates[0]
        else:
            version = str(info.get("version") or "")
            if version not in versions and versions:
                version = sorted(versions, key=_version_tuple, reverse=True)[0]
        if not version or version not in versions:
            return None
        version_doc = versions[version]
        if not isinstance(version_doc, list):
            return None
        files = []
        for f in version_doc:
            if not isinstance(f, Mapping):
                continue
            digests = f["digests"] if isinstance(f.get("digests"), Mapping) else {}
            sha256 = digests.get("sha256") or f.get("sha256")
            files.append(
                PyPIFile(
                    filename=str(f.get("filename") or ""),
                    packagetype=str(f.get("packagetype") or ""),
                    url=str(f.get("url") or ""),
                    sha256=("sha256:" + str(sha256))
                    if sha256 and not str(sha256).startswith("sha256:")
                    else sha256,
                    size=f["size"] if isinstance(f.get("size"), int) else None,
                    requires_python=f.get("requires_python"),
                    yanked=bool(f.get("yanked")),
                    attestations=list(f.get("attestations") or []),
                )
            )
        chosen = self._choose_file(files, platform, info.get("requires_python") or "")
        if chosen is None:
            return None
        env = _default_env(platform)
        deps = []
        for spec in info.get("requires_dist") or []:
            r = parse_requires_dist(str(spec), env, req.extras)
            if r is not None:
                deps.append(r)
        py_ok = True
        if info.get("requires_python"):
            py_ok = _requires_python_ok(str(info["requires_python"]), platform)
        return Distribution(
            ecosystem="pypi",
            name=normalize_name(info.get("name") or req.name),
            version=str(version),
            source=req.source or self.index,
            digest=chosen.sha256,
            digest_algorithm="sha256",
            platform=platform,
            dependencies=deps,
            metadata={
                "info": {
                    "name": info.get("name"),
                    "version": version,
                    "requires_dist": info.get("requires_dist") or [],
                    "requires_python": info.get("requires_python"),
                    "summary": info.get("summary"),
                },
                "file": chosen.to_dict(),
                "packagetype": chosen.packagetype,
                "filename": chosen.filename,
                "requires_python_ok": py_ok,
                "attestations": chosen.attestations,
                "extras": list(req.extras),
            },
            provenance=chosen.attestations,
            url=chosen.url,
            yanked=chosen.yanked,
            filename=chosen.filename,
            build_required=chosen.packagetype == "sdist",
        )


def _requires_python_ok(spec: str, platform: Platform) -> bool:
    py = platform.python_tags[0] if platform.python_tags else "3.11"
    version = py[2:] if py.startswith("cp") else py if re.match(r"\d+\.\d+", py) else "3.11"
    return version_matches(version, spec)


def resolve_pypi(
    uri_or_ref: str | PyPIRef,
    *,
    registry: Registry | None = None,
    platform: Platform | Mapping[str, Any] | str | None = None,
    extra_requirements: list[Requirement] | None = None,
    budget: Budget | None = None,
) -> tuple[ResolutionResult, PyPIRef]:
    ref = parse_pypi_uri(uri_or_ref) if isinstance(uri_or_ref, str) else uri_or_ref
    plat = platform if isinstance(platform, Platform) else Platform.parse(platform)
    reg = registry or PyPIRegistry(index=ref.index)
    req = Requirement(
        "pypi", ref.normalized, ref.version or "*", source=ref.index, extras=ref.extras
    )
    roots = [req] + list(extra_requirements or [])
    return resolve_dependencies(roots, reg, plat, budget=budget), ref


def pypi_manifest(ref: PyPIRef, dist: Distribution) -> Manifest:
    unresolved: list[UnresolvedReference] = []
    if not dist.digest:
        unresolved.append(
            UnresolvedReference(
                reference=f"{dist.name}=={dist.version}",
                reason="missing distribution hash",
                affected_actions=["download", "install", "execute"],
            )
        )
    if dist.build_required:
        unresolved.append(
            UnresolvedReference(
                reference=f"{dist.name}=={dist.version}",
                reason="sdist requires an isolated build; build dependencies must be resolved separately",
                affected_actions=["install", "execute"],
            )
        )
    if dist.metadata.get("requires_python_ok") is False:
        unresolved.append(
            UnresolvedReference(
                reference=f"{dist.name}=={dist.version}",
                reason="requires-python does not match target interpreter",
                affected_actions=["install", "execute"],
            )
        )
    entries = [
        ManifestEntry(
            path=dist.filename or f"{dist.name}-{dist.version}.whl",
            type="file",
            role="package",
            size=(dist.metadata.get("file") or {}).get("size"),
            mode=0o644,
            digest=dist.digest,
            digest_algorithm="sha256",
            source="pypi-index",
            verification_scope="full" if dist.digest else "none",
            origin=dist.source,
            object_ref=dist.url,
        )
    ]
    return Manifest(
        origin=dist.source,
        target_id=dist.name,
        requested_ref=ref.version or "latest",
        requested_identity=f"{dist.name}=={dist.version}",
        resolved_revision=f"{dist.name}=={dist.version}",
        resolver="pypi",
        resolver_version="1",
        platform={"os": dist.platform.os, "arch": dist.platform.arch},
        selection={
            "packagetype": dist.metadata.get("packagetype"),
            "filename": dist.filename,
            "extras": list(ref.extras),
            "attestations": len(dist.metadata.get("attestations") or []),
            "build_required": dist.build_required,
            "requires_python": (dist.metadata.get("info") or {}).get("requires_python"),
        },
        entries=entries,
        dependencies=[d.to_dict() for d in dist.dependencies],
        unresolved=unresolved,
    )


def reconcile_wheel(dist: Distribution, wheel_path: str | Path) -> dict[str, Any]:
    """Reconcile wheel METADATA/entry points/RECORD against the resolved distribution."""
    from .artifacts import inspect_wheel

    inspected = inspect_wheel(wheel_path)
    mismatches: list[dict[str, Any]] = []
    meta = inspected.get("metadata") or {}
    if normalize_name(meta.get("Name") or "") != dist.name:
        mismatches.append({"field": "name", "registry": dist.name, "wheel": meta.get("Name")})
    if str(meta.get("Version") or "") != str(dist.version):
        mismatches.append(
            {"field": "version", "registry": dist.version, "wheel": meta.get("Version")}
        )
    if inspected.get("record_mismatches"):
        mismatches.append({"field": "RECORD", "mismatched_members": inspected["record_mismatches"]})
    if inspected.get("gaps"):
        mismatches.append({"field": "wheel_gaps", "gaps": inspected["gaps"]})
    return {
        "ok": not mismatches,
        "mismatches": mismatches,
        "metadata": meta,
        "requires": inspected.get("requires") or [],
        "entry_points": inspected.get("entry_points") or {},
        "wheel": inspected,
    }


def prepare_offline_pypi(
    result: ResolutionResult,
    store: Store,
    transport: Any,
    *,
    budget: Budget | None = None,
) -> dict[str, Any]:
    from .dependencies import prepare_offline

    def downloader(dist: Distribution, store: Store, budget: Budget | None):
        if not dist.url or not dist.url.startswith(("https://", "http://")):
            raise DependencyError("missing_url", f"{dist.name}=={dist.version} has no file URL")
        if hasattr(transport, "fetch"):
            body = transport.fetch(dist.url, max_bytes=256 * 1024 * 1024).body
        else:
            spec = transport.request(dist.url, {}, 30)
            body = spec.read() if hasattr(spec, "read") else bytes(getattr(spec, "body", b""))
        if budget is not None:
            budget.charge("transferred_bytes", len(body), dist.name)
        return store.put_bytes(body, expected_digest=dist.digest, algorithm="sha256")

    offline = prepare_offline(result, store, downloader=downloader, budget=budget)
    offline["ecosystem"] = "pypi"
    offline["scripts_disabled"] = True
    offline["builds_run"] = False
    return offline


def prepare_pypi_private_env(
    offline_set: Mapping[str, Any], dest: str | Path, store: Store
) -> dict[str, Any]:
    """Extract sealed wheels into a private site directory and record console entry points."""
    import shutil

    dest = Path(dest)
    dest.mkdir(parents=True, exist_ok=True, mode=0o700)
    site = dest / "site"
    site.mkdir(parents=True, exist_ok=True, mode=0o700)
    bins = {}
    for entry in offline_set.get("distributions") or []:
        digest = entry.get("digest")
        if not digest:
            continue
        blob = store.blob_path(digest)
        if not blob.is_file():
            continue
        try:
            with zipfile.ZipFile(blob) as z:
                for info in z.infolist():
                    if info.filename.endswith("/"):
                        continue
                    if info.filename.startswith("/") or ".." in info.filename.split("/"):
                        continue
                    target = site / info.filename
                    target.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
                    with z.open(info) as src, open(target, "wb") as out:
                        shutil.copyfileobj(src, out)
                ep = next(
                    (n for n in z.namelist() if n.endswith(".dist-info/entry_points.txt")), None
                )
                if ep:
                    section = None
                    for line in z.read(ep).decode("utf-8", "replace").splitlines():
                        line = line.strip()
                        if line.startswith("[") and line.endswith("]"):
                            section = line[1:-1]
                        elif "=" in line and section == "console_scripts":
                            name, _, entry_target = line.partition("=")
                            mod, _, fn = entry_target.strip().partition(":")
                            if (
                                not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]*", name.strip())
                                or not re.fullmatch(r"[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*", mod)
                                or not re.fullmatch(r"[A-Za-z_]\w*", fn)
                            ):
                                raise ValueError("unsupported console entry point")
                            binpath = dest / "bin" / name.strip()
                            binpath.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
                            binpath.write_text(
                                f"#!{__import__('sys').executable}\nimport sys\nfrom {mod} import {fn}\nsys.exit({fn}())\n",
                                encoding="utf-8",
                            )
                            bins[name.strip()] = str(binpath)
        except zipfile.BadZipFile:
            continue
    return {
        "ok": bool(bins or site.exists()),
        "site_dir": str(site),
        "bins": bins,
        "distributions": list(offline_set.get("distributions") or []),
        "offline": True,
    }


def describe_pypi_binding(
    command: str, argv: list[str], private_env: Mapping[str, Any]
) -> dict[str, Any]:
    """Bind pipx run / uvx to a prepared private environment of exact offline artifacts."""
    cmd = str(command or "").lower()
    if cmd not in ("pipx", "uvx"):
        return {
            "supported": False,
            "advisory": True,
            "reason": f"unsupported PyPI runner {command!r}",
        }
    args = [str(a) for a in argv]
    if cmd == "pipx":
        if not args or args[0] != "run":
            return {"supported": False, "advisory": False, "reason": "only pipx run is bound"}
        rest = args[1:]
    else:
        rest = args
    pkg = None
    for i, a in enumerate(rest):
        if a.startswith("-"):
            continue
        pkg = a
        user_args = rest[i + 1 :]
        break
    else:
        return {"supported": False, "advisory": False, "reason": "no package named"}
    base = pkg.split("[", 1)[0]
    base = base.split("==", 1)[0].split("@", 1)[0]
    norm = normalize_name(base)
    bins = private_env.get("bins") if isinstance(private_env, Mapping) else None
    if not isinstance(bins, Mapping) or not bins:
        return {
            "supported": False,
            "advisory": False,
            "reason": "binding unavailable: no prepared private environment",
        }
    match = None
    for name, path in bins.items():
        if normalize_name(name) == norm or normalize_name(name) == normalize_name(pkg):
            match = path
            break
    if match is None and len(bins) == 1:
        match = next(iter(bins.values()))
    if match is None:
        return {
            "supported": False,
            "advisory": False,
            "reason": f"{norm} is not in the prepared private environment",
        }
    env = {
        "PYTHONPATH": str(private_env.get("site_dir") or ""),
        "PIP_NO_INDEX": "1",
        "UV_OFFLINE": "1",
    }
    return {
        "supported": True,
        "advisory": False,
        "argv": [__import__("sys").executable, match] + user_args,
        "env": env,
        "distribution": {"package": norm},
    }

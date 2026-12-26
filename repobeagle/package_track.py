"""Stateful tracking of installed package trees (`audit --installed --track`).

Each package is hashed deterministically (``digest_kind="package-tree"``) and mirrored
into the local inventory as a ``kind="package"`` observation. A local package digest is
an identity record, not a safety verdict: every package observation is recorded as
YELLOW / INSUFFICIENT. A different digest for the same ecosystem:name@version is
reported as ``changed_same_version``.

Ecosystems:
- npm: hash the package directory from the audit record's ``source``.
- pip: locate ``*.dist-info`` under the sysconfig purelib/platlib directories (or
  injected ``a.pip_site_dirs``) and hash the files listed in ``RECORD``.
- cargo: hash ``dirname(manifest_path)``, excluding ``target/`` and ``.git/``.

``__pycache__`` directories and ``*.pyc`` files are always skipped and recorded in
``coverage``.
"""

from __future__ import annotations

import csv
import hashlib
import os
import re
import stat
import sysconfig
from pathlib import Path
from typing import Any

DIGEST_KIND = "package-tree"
EXCLUDED_DIR_NAMES = ("__pycache__",)
EXCLUDED_SUFFIXES = (".pyc",)


def _ruleset_version() -> str:
    try:
        from .rules.version import RULESET_VERSION

        return str(RULESET_VERSION)
    except Exception:
        return ""


def _stat_dict(st: os.stat_result) -> dict[str, int]:
    return {
        "dev": int(st.st_dev),
        "ino": int(st.st_ino),
        "size": int(st.st_size),
        "mtime_ns": int(st.st_mtime_ns),
        "ctime_ns": int(st.st_ctime_ns),
    }


def _coverage(excluded_dirs: list[str], counts: dict[str, int]) -> dict[str, Any]:
    return {
        "skipped_dirs": sorted(set(EXCLUDED_DIR_NAMES) | set(excluded_dirs)),
        "skipped_patterns": ["*" + suffix for suffix in EXCLUDED_SUFFIXES],
        "excluded": {
            "dirs": int(counts.get("dirs", 0)),
            "pyc": int(counts.get("pyc", 0)),
        },
    }


def _hash_file(path: Path, *, tree: Any = None, rel: str = "") -> tuple[str, int, os.stat_result]:
    """Hash one regular file (no symlink following); returns (hex, size, lstat).

    When ``tree`` is given, the tree digest is streamed alongside the per-file hash.
    """
    before = os.lstat(path)
    expected = int(before.st_size)
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(path, flags)
    try:
        fst = os.fstat(fd)
        if not stat.S_ISREG(fst.st_mode):
            raise OSError("not a regular file")
        if tree is not None:
            tree.update(os.fsencode(rel) + b"\0" + str(expected).encode() + b"\0")
        h = hashlib.sha256()
        size = 0
        while True:
            chunk = os.read(fd, 1024 * 1024)
            if not chunk:
                break
            size += len(chunk)
            h.update(chunk)
            if tree is not None:
                tree.update(chunk)
        if size != expected:
            raise OSError("changed while hashing")
        if tree is not None:
            tree.update(b"\0")
        return h.hexdigest(), size, before
    finally:
        os.close(fd)


def _hash_tree(
    base: Path,
    *,
    excluded_dirs: tuple[str, ...] = (),
) -> dict[str, Any]:
    """Hash a directory tree deterministically (regular files and symlink targets)."""
    excluded = set(EXCLUDED_DIR_NAMES) | set(excluded_dirs)
    counts = {"dirs": 0, "pyc": 0}
    reasons: list[str] = []
    found: list[tuple[str, str, Path]] = []
    stack = [base]
    while stack:
        directory = stack.pop()
        try:
            with os.scandir(directory) as it:
                entries = sorted(it, key=lambda e: e.name)
        except OSError:
            try:
                rel = directory.relative_to(base).as_posix()
            except ValueError:
                rel = "."
            reasons.append(f"unreadable_dir:{rel}")
            continue
        for entry in entries:
            rel = Path(entry.path).relative_to(base).as_posix()
            try:
                if entry.is_symlink():
                    found.append(("link", rel, Path(entry.path)))
                    continue
                if entry.is_dir(follow_symlinks=False):
                    if entry.name in excluded:
                        counts["dirs"] += 1
                        continue
                    stack.append(Path(entry.path))
                    continue
                if not entry.is_file(follow_symlinks=False):
                    continue
                if entry.name.endswith(EXCLUDED_SUFFIXES):
                    counts["pyc"] += 1
                    continue
                found.append(("file", rel, Path(entry.path)))
            except OSError:
                reasons.append(f"unreadable:{rel}")
    found.sort(key=lambda item: item[1])
    h = hashlib.sha256()
    members: list[dict[str, Any]] = []
    for kind, rel, path in found:
        try:
            if kind == "link":
                try:
                    target = os.readlink(path)
                except OSError:
                    target = ""
                st = os.lstat(path)
                h.update(os.fsencode(rel) + b"\0link\0" + os.fsencode(target) + b"\0")
                members.append(
                    {
                        "path": rel,
                        "role": "link",
                        "digest": "",
                        "size": int(st.st_size),
                        "stat": _stat_dict(st),
                    }
                )
                continue
            file_hex, size, st = _hash_file(path, tree=h, rel=rel)
            members.append(
                {
                    "path": rel,
                    "role": "file",
                    "digest": "sha256:" + file_hex,
                    "size": int(size),
                    "stat": _stat_dict(st),
                }
            )
        except OSError:
            reasons.append(f"unreadable:{rel}")
    return {
        "digest": "sha256:" + h.hexdigest(),
        "members": members,
        "reasons": reasons,
        "coverage": _coverage(list(excluded_dirs), counts),
    }


def _normalize_name(value: str) -> str:
    return re.sub(r"[-_.]+", "_", str(value or "").strip()).lower()


def _dist_info_identity(dist_info: Path) -> tuple[str, str]:
    name = ""
    version = ""
    meta = dist_info / "METADATA"
    try:
        with meta.open("r", encoding="utf-8", errors="replace") as fh:
            for i, line in enumerate(fh):
                if i > 200:
                    break
                if not line.strip():
                    break
                if line.lower().startswith("name:"):
                    name = line.split(":", 1)[1].strip()
                elif line.lower().startswith("version:"):
                    version = line.split(":", 1)[1].strip()
    except OSError:
        pass
    return name, version


def _pip_site_dirs(a: Any) -> list[Path]:
    injected = getattr(a, "pip_site_dirs", None)
    if injected is not None:
        raw_dirs = list(injected)
    else:
        try:
            paths = sysconfig.get_paths()
        except Exception:
            paths = {}
        raw_dirs = [paths.get("purelib"), paths.get("platlib")]
    out: list[Path] = []
    seen: set[str] = set()
    for raw in raw_dirs:
        if not raw:
            continue
        p = Path(raw)
        key = str(p)
        if key not in seen:
            seen.add(key)
            out.append(p)
    return out


def _find_dist_info(name: str, version: str, site_dirs: list[Path]) -> tuple[Path, Path] | None:
    wanted_name = _normalize_name(name)
    wanted_version = str(version or "").strip()
    fallback: tuple[Path, Path] | None = None
    for site in site_dirs:
        if not site.is_dir():
            continue
        try:
            candidates = sorted(site.glob("*.dist-info"), key=lambda p: p.name)
        except OSError:
            continue
        for candidate in candidates:
            if not candidate.is_dir():
                continue
            meta_name, meta_version = _dist_info_identity(candidate)
            if meta_name and meta_version:
                if (
                    _normalize_name(meta_name) == wanted_name
                    and str(meta_version).strip() == wanted_version
                ):
                    return site, candidate
                continue
            stem = candidate.name[: -len(".dist-info")]
            if stem.lower() == f"{wanted_name}-{wanted_version}".lower():
                fallback = fallback or (site, candidate)
    return fallback


PIP_WALK_MAX_ENTRIES = 20000


def _pip_coverage(counts: dict[str, int], unlisted: list[str]) -> dict[str, Any]:
    coverage = _coverage([], counts)
    coverage["outside_root"] = int(counts.get("outside_root", 0))
    coverage["unlisted_files"] = sorted(unlisted)
    return coverage


def _hash_pip_record(site: Path, dist_info: Path) -> dict[str, Any]:
    record = dist_info / "RECORD"
    if not record.is_file():
        return {
            "digest": "",
            "members": [],
            "reasons": ["missing_record"],
            "coverage": _pip_coverage({"dirs": 0, "pyc": 0}, []),
        }
    try:
        raw = record.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return {
            "digest": "",
            "members": [],
            "reasons": ["unreadable_record"],
            "coverage": _pip_coverage({"dirs": 0, "pyc": 0}, []),
        }
    counts = {"dirs": 0, "pyc": 0, "outside_root": 0}
    reasons: list[str] = []
    rows: list[str] = []
    seen: set[str] = set()
    try:
        for row in csv.reader(raw.splitlines()):
            if not row or not row[0].strip():
                continue
            rel = row[0].strip()
            if rel in seen:
                continue
            seen.add(rel)
            rows.append(rel)
    except csv.Error:
        reasons.append("invalid_record")
    rows.sort()
    site_resolved = site.resolve()
    entries: list[tuple[str, Path]] = []
    listed: set[str] = set()
    top_dirs: set[str] = set()
    dist_info_name = dist_info.name
    for rel in rows:
        parts = Path(rel).parts
        if any(part in EXCLUDED_DIR_NAMES for part in parts) or rel.endswith(EXCLUDED_SUFFIXES):
            counts["pyc"] += 1
            continue
        target = Path(rel) if os.path.isabs(rel) else site / rel
        try:
            resolved = target.resolve()
            if os.path.commonpath([str(site_resolved), str(resolved)]) != str(site_resolved):
                # Console scripts and shared data live outside the site root.
                counts["outside_root"] += 1
                continue
        except (OSError, ValueError):
            counts["outside_root"] += 1
            continue
        try:
            st = os.lstat(target)
        except OSError:
            reasons.append(f"missing_file:{rel}")
            continue
        if not (stat.S_ISLNK(st.st_mode) or stat.S_ISREG(st.st_mode)):
            continue
        try:
            member_path = Path(os.path.relpath(target, site)).as_posix()
        except ValueError:
            counts["outside_root"] += 1
            continue
        if member_path in listed:
            continue
        listed.add(member_path)
        entries.append((member_path, target))
        member_parts = Path(member_path).parts
        if len(member_parts) > 1 and member_parts[0] != dist_info_name:
            top_dirs.add(member_parts[0])
    unlisted: list[str] = []
    for top in sorted(top_dirs):
        top_path = site / top
        try:
            top_stat = os.lstat(top_path)
        except OSError:
            continue
        if stat.S_ISLNK(top_stat.st_mode) or not stat.S_ISDIR(top_stat.st_mode):
            continue
        stack = [top_path]
        walked = 0
        while stack:
            directory = stack.pop()
            try:
                with os.scandir(directory) as it:
                    children = sorted(it, key=lambda e: e.name)
            except OSError:
                rel_dir = Path(directory).relative_to(site).as_posix()
                reasons.append(f"unreadable_dir:{rel_dir}")
                continue
            for entry in children:
                walked += 1
                if walked > PIP_WALK_MAX_ENTRIES:
                    reasons.append("unlisted_walk_cap")
                    stack = []
                    break
                rel_path = Path(entry.path).relative_to(site).as_posix()
                try:
                    if entry.is_symlink():
                        if rel_path not in listed:
                            listed.add(rel_path)
                            entries.append((rel_path, Path(entry.path)))
                            unlisted.append(rel_path)
                        continue
                    if entry.is_dir(follow_symlinks=False):
                        if entry.name in EXCLUDED_DIR_NAMES:
                            counts["dirs"] += 1
                            continue
                        stack.append(Path(entry.path))
                        continue
                    if not entry.is_file(follow_symlinks=False):
                        continue
                    if entry.name.endswith(EXCLUDED_SUFFIXES):
                        counts["pyc"] += 1
                        continue
                    if rel_path in listed:
                        continue
                    listed.add(rel_path)
                    entries.append((rel_path, Path(entry.path)))
                    unlisted.append(rel_path)
                except OSError:
                    reasons.append(f"unreadable:{rel_path}")
    entries.sort(key=lambda item: item[0])
    h = hashlib.sha256()
    members: list[dict[str, Any]] = []
    for member_path, target in entries:
        try:
            st = os.lstat(target)
            if stat.S_ISLNK(st.st_mode):
                try:
                    link_target = os.readlink(target)
                except OSError:
                    link_target = ""
                h.update(os.fsencode(member_path) + b"\0link\0" + os.fsencode(link_target) + b"\0")
                members.append(
                    {
                        "path": member_path,
                        "role": "link",
                        "digest": "",
                        "size": int(st.st_size),
                        "stat": _stat_dict(st),
                    }
                )
                continue
            if not stat.S_ISREG(st.st_mode):
                continue
            file_hex, size, st = _hash_file(target, tree=h, rel=member_path)
            members.append(
                {
                    "path": member_path,
                    "role": "file",
                    "digest": "sha256:" + file_hex,
                    "size": int(size),
                    "stat": _stat_dict(st),
                }
            )
        except OSError:
            reasons.append(f"unreadable:{member_path}")
    return {
        "digest": "sha256:" + h.hexdigest(),
        "members": members,
        "reasons": reasons,
        "coverage": _pip_coverage(counts, unlisted),
    }


def _package_digest(a: Any, pkg: dict[str, Any]) -> dict[str, Any]:
    ecosystem = str(pkg.get("ecosystem") or "")
    name = str(pkg.get("name") or "")
    version = str(pkg.get("version") or "")
    if ecosystem == "npm":
        raw_source = str(pkg.get("source") or "")
        base = Path(raw_source) if raw_source else None
        if base is None or not base.is_dir():
            return {
                "root": str(base) if base is not None else "",
                "digest": "",
                "members": [],
                "reasons": ["missing_path"],
                "coverage": _coverage([], {"dirs": 0, "pyc": 0}),
            }
        res = _hash_tree(base)
        res["root"] = str(base)
        return res
    if ecosystem == "cargo":
        raw_manifest = str(pkg.get("manifest_path") or "")
        base = Path(raw_manifest).parent if raw_manifest else None
        if base is None or not raw_manifest or not base.is_dir():
            return {
                "root": str(base) if base is not None and raw_manifest else "",
                "digest": "",
                "members": [],
                "reasons": ["missing_path"],
                "coverage": _coverage(["target", ".git"], {"dirs": 0, "pyc": 0}),
            }
        res = _hash_tree(base, excluded_dirs=("target", ".git"))
        res["root"] = str(base)
        return res
    if ecosystem == "pip":
        site_dirs = _pip_site_dirs(a)
        found = _find_dist_info(name, version, site_dirs)
        if found is None:
            return {
                "root": "",
                "digest": "",
                "members": [],
                "reasons": ["missing_dist_info"],
                "coverage": _coverage([], {"dirs": 0, "pyc": 0}),
            }
        site, dist_info = found
        res = _hash_pip_record(site, dist_info)
        res["root"] = str(site)
        return res
    return {
        "root": "",
        "digest": "",
        "members": [],
        "reasons": ["unsupported_ecosystem"],
        "coverage": _coverage([], {"dirs": 0, "pyc": 0}),
    }


def track_installed_packages(
    a: Any,
    *,
    inventory: Any = None,
    now: float | None = None,
) -> dict[str, Any]:
    """Digest installed packages and record package observations.

    Deterministic for identical inputs; returns
    ``{"packages": [...], "incomplete": n, "notes": [...], "count": n}``.
    """
    from . import audit as audit_mod

    packages, notes = audit_mod.collect(a, lambda _eco, _name: None)
    inv = inventory
    if inv is None and not getattr(a, "no_state", False):
        try:
            from .local_inventory import LocalInventory

            inv = LocalInventory(getattr(a, "db", None) or None)
        except Exception as ex:
            notes.append(
                "package-track: inventory unavailable "
                f"({type(ex).__name__}); observations not recorded"
            )
            inv = None
    if inv is not None:
        try:
            from .observations import get_observation, record_observation
        except Exception as ex:  # pragma: no cover - import failure is a note only
            notes.append(f"package-track: observations unavailable ({type(ex).__name__})")
            inv = None
    ruleset = _ruleset_version()
    results: list[dict[str, Any]] = []
    for pkg in packages:
        ecosystem = str(pkg.get("ecosystem") or "")
        name = str(pkg.get("name") or "")
        version = str(pkg.get("version") or "")
        locator = f"{ecosystem}:{name}@{version}"
        computed = _package_digest(a, pkg)
        digest = str(computed.get("digest") or "")
        reasons = list(dict.fromkeys(str(r) for r in computed.get("reasons") or []))
        complete = bool(digest) and not reasons
        claims = {"ecosystem": ecosystem, "name": name, "version": version}
        coverage = dict(computed.get("coverage") or {})
        coverage["ecosystem"] = ecosystem
        members = list(computed.get("members") or [])
        recorded = False
        if inv is not None:
            try:
                prev = get_observation(inv, "package", locator)
                if (
                    prev
                    and prev.get("digest")
                    and digest
                    and str(prev.get("digest")) != digest
                    and str((prev.get("claims") or {}).get("version") or version) == str(version)
                    and "changed_same_version" not in reasons
                ):
                    reasons.append("changed_same_version")
                record_observation(
                    inv,
                    kind="package",
                    locator=locator,
                    root=str(computed.get("root") or ""),
                    root_kind=ecosystem,
                    digest=digest,
                    digest_kind=DIGEST_KIND,
                    verdict="YELLOW",
                    outcome="INSUFFICIENT",
                    complete=complete,
                    reasons=reasons,
                    claims=claims,
                    coverage=coverage,
                    ruleset_version=ruleset,
                    members=members,
                    inspected_at=now,
                    now=now,
                )
                recorded = True
            except Exception as ex:
                notes.append(
                    f"package-track: inventory write failed ({type(ex).__name__}); "
                    "remaining observations not recorded"
                )
                inv = None
        results.append(
            {
                "ecosystem": ecosystem,
                "name": name,
                "version": version,
                "locator": locator,
                "root": str(computed.get("root") or ""),
                "digest": digest,
                "digest_kind": DIGEST_KIND,
                "verdict": "YELLOW",
                "outcome": "INSUFFICIENT",
                "complete": complete,
                "reasons": reasons,
                "coverage": coverage,
                "members": members,
                "recorded": recorded,
            }
        )
    incomplete = sum(1 for r in results if not r["complete"])
    return {
        "packages": results,
        "incomplete": incomplete,
        "notes": notes,
        "count": len(results),
    }


def rehash_package_tree(observation: dict[str, Any]) -> str:
    """Recompute a package observation's tree digest (used by `recheck --rehash-observations`)."""
    root = str(observation.get("root") or "")
    claims = observation.get("claims") or {}
    ecosystem = str(claims.get("ecosystem") or observation.get("root_kind") or "")
    coverage = observation.get("coverage") or {}
    if not root or not Path(root).is_dir():
        return ""
    base = Path(root)
    if ecosystem == "pip":
        dist_info = None
        for candidate in sorted(base.glob("*.dist-info"), key=lambda p: p.name):
            if not candidate.is_dir():
                continue
            meta_name, meta_version = _dist_info_identity(candidate)
            if (
                _normalize_name(meta_name) == _normalize_name(str(claims.get("name") or ""))
                and str(meta_version).strip() == str(claims.get("version") or "").strip()
            ):
                dist_info = candidate
                break
        if dist_info is None:
            return ""
        return str(_hash_pip_record(base, dist_info).get("digest") or "")
    excluded_dirs = tuple(
        d for d in (coverage.get("skipped_dirs") or []) if d not in EXCLUDED_DIR_NAMES
    )
    return str(_hash_tree(base, excluded_dirs=excluded_dirs).get("digest") or "")

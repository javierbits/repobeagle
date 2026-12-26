"""Universal artifact inspection and recursive extraction (T16).

One adapter registry covers archives, JARs/wheels/sdists/npm tarballs/crates, native
binaries (ELF/PE/Mach-O/WASM), Git LFS pointers and submodules. Extraction happens
only into a fresh private staging root with canonical path validation, conflict
detection, shared budgets and explicit gaps. Unsupported, encrypted or skipped
members are never counted as inspected.
"""

from __future__ import annotations

import base64
import csv
import hashlib
import os
import re
import stat
import struct
import tarfile
import tempfile
import unicodedata
import zipfile
import zlib
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .budgets import Budget, BudgetExceeded
from .contracts import ContractError, strict_loads
from .inventory import classify_path

MAX_DEPTH = 4
MAX_MEMBER_BYTES = 64 * 1024 * 1024
MAX_TOTAL_BYTES = 512 * 1024 * 1024
MAX_ENTRIES = 5000
NATIVE_MAX_BYTES = 64 * 1024 * 1024

ARCHIVE_MAGIC: tuple[tuple[bytes, str], ...] = (
    (b"PK\x03\x04", "zip"),
    (b"PK\x05\x06", "zip"),
    (b"\x1f\x8b", "gzip"),
    (b"\xfd7zXZ\x00", "xz"),
    (b"BZh", "bz2"),
    (b"\x28\xb5\x2f\xfd", "zstd"),
    (b"7z\xbc\xaf\x27\x1c", "7z"),
    (b"Rar!", "rar"),
)

NATIVE_MAGIC: tuple[tuple[bytes, str], ...] = (
    (b"\x7fELF", "elf"),
    (b"MZ", "pe"),
    (b"\xcf\xfa\xed\xfe", "macho"),
    (b"\xce\xfa\xed\xfe", "macho"),
    (b"\xfe\xed\xfa\xcf", "macho"),
    (b"\xfe\xed\xfa\xce", "macho"),
    (b"\xca\xfe\xba\xbe", "macho-fat"),
    (b"\x00asm", "wasm"),
)


class ArtifactError(RuntimeError):
    def __init__(self, code: str, message: str):
        self.code = code
        super().__init__(message)


@dataclass
class Adapter:
    name: str
    formats: tuple[str, ...]
    inspect: Callable[..., dict[str, Any]]
    extract: Callable[..., dict[str, Any]] | None = None


ADAPTERS: dict[str, Adapter] = {}


def register_adapter(adapter: Adapter) -> None:
    for fmt in adapter.formats:
        ADAPTERS[fmt] = adapter


def adapter_for(fmt: str) -> Adapter | None:
    return ADAPTERS.get(fmt)


def detect_format(path: str | Path, head: bytes = b"") -> str | None:
    name = str(path).lower()
    if not head:
        try:
            with open(path, "rb") as fh:
                head = fh.read(4096)
        except OSError:
            head = b""
    if name.endswith((".tar.gz", ".tgz", ".tar.xz", ".tar.bz2")):
        return "npm-tarball" if name.endswith(".tgz") else "tar"
    for magic, fmt in ARCHIVE_MAGIC:
        if head.startswith(magic):
            if fmt == "zip":
                if name.endswith(".jar"):
                    return "jar"
                if name.endswith(".whl"):
                    return "wheel"
                if name.endswith(".keras"):
                    return "keras"
            return fmt
    if len(head) > 262 and head[257:262] == b"ustar":
        if name.endswith(".crate"):
            return "crate"
        if name.endswith((".tgz", ".tar.gz")) and (
            "package/package.json" in name or name.endswith(".tgz")
        ):
            return "npm-tarball" if name.endswith(".tgz") else "tar"
        return "tar"
    for magic, fmt in NATIVE_MAGIC:
        if head.startswith(magic):
            if fmt == "macho" and name.endswith(".class"):
                return "java-class"
            return fmt
    if head.startswith(b"PK\x03\x04"):
        if name.endswith(".jar"):
            return "jar"
        if name.endswith(".whl"):
            return "wheel"
        return "zip"
    if head.startswith(b"\x1f\x8b"):
        if name.endswith(".tgz"):
            return "npm-tarball" if name.endswith(".tgz") else "tar"
        return "gzip"
    if head.startswith(b"\xfd7zXZ\x00"):
        return "xz"
    if head.startswith(b"BZh"):
        return "bz2"
    if head.startswith(b"version https://git-lfs.github.com/spec/v1"):
        return "lfs-pointer"
    if name.endswith(".tar"):
        return "tar"
    if name.endswith(".zip"):
        return "zip"
    if name.endswith(".whl"):
        return "wheel"
    if name.endswith(".jar"):
        return "jar"
    return None


def _canonical_member_path(name: str) -> tuple[Path | None, str]:
    """Return (relative Path or None, reason)."""
    raw = str(name).replace("\\", "/")
    if not raw or raw.startswith("/") or re.match(r"^[A-Za-z]:/", raw):
        return None, "absolute or '..' path"
    parts = [p for p in raw.split("/") if p not in ("", ".")]
    if not parts or any(p == ".." for p in parts):
        return None, "absolute or '..' path"
    return Path(*parts), ""


def _check_conflicts(
    names: list[str], directories: set[str] | None = None
) -> tuple[dict[str, str], list[dict[str, Any]]]:
    """Detect duplicates, casefold/NFC collisions and file/dir conflicts."""
    gaps: list[dict[str, Any]] = []
    seen_exact: set[str] = set()
    seen_fold: dict[str, str] = {}
    seen_nfc: dict[str, str] = {}
    files: set[str] = set()
    dirs: set[str] = set()
    bad: dict[str, str] = {}
    for name in names:
        if name in seen_exact:
            gaps.append({"code": "duplicate_member", "name": name})
            bad[name] = "duplicate"
            continue
        seen_exact.add(name)
        fold = name.casefold()
        nfc = unicodedata.normalize("NFC", name)
        if fold in seen_fold and seen_fold[fold] != name:
            gaps.append(
                {"code": "normalized_name_collision", "name": name, "other": seen_fold[fold]}
            )
            bad[name] = "collision"
        if nfc in seen_nfc and seen_nfc[nfc] != name:
            gaps.append({"code": "unicode_name_collision", "name": name, "other": seen_nfc[nfc]})
            bad[name] = "collision"
        seen_fold[fold] = name
        seen_nfc[nfc] = name
    # file/directory conflicts
    for name in seen_exact:
        if name.endswith("/") or (directories and name in directories):
            dirs.add(name.rstrip("/"))
        else:
            files.add(name)
    for f in files:
        parts = f.split("/")
        for i in range(1, len(parts)):
            prefix = "/".join(parts[:i])
            if prefix in files:
                gaps.append({"code": "file_directory_conflict", "name": f, "prefix": prefix})
                bad[f] = "conflict"
    return bad, gaps


def _private_dest(dest: Path) -> Path:
    dest.mkdir(parents=True, exist_ok=True, mode=0o700)
    try:
        os.chmod(dest, 0o700)
    except OSError:
        pass
    return dest


def open_tar_member(tf: tarfile.TarFile, member: tarfile.TarInfo):
    stream = tf.extractfile(member)
    if stream is None:
        raise tarfile.ReadError("archive member has no file data")
    return stream


def _copy_member(
    reader,
    out_path: Path,
    remaining_entry: int,
    remaining_total: int,
    budget: Budget | None,
    logical: str,
):
    out_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    written = 0
    with open(out_path, "xb") as out:
        while True:
            if budget is not None:
                budget.check_deadline()
            chunk = reader.read(256 * 1024)
            if not chunk:
                break
            if written + len(chunk) > remaining_entry:
                chunk = chunk[: remaining_entry - written]
                out.write(chunk)
                written += len(chunk)
                if budget is not None:
                    budget.count("bytes_written", len(chunk))
                return written, False
            if written + len(chunk) > remaining_total:
                chunk = chunk[: remaining_total - written]
                out.write(chunk)
                written += len(chunk)
                if budget is not None:
                    budget.count("bytes_written", len(chunk))
                return written, False
            out.write(chunk)
            written += len(chunk)
            if budget is not None:
                budget.count("bytes_written", len(chunk))
        out.flush()
    return written, True


def extract_archive(
    archive: str | Path,
    dest: str | Path,
    *,
    budget: Budget | None = None,
    max_depth: int = MAX_DEPTH,
    depth: int = 1,
    parent_path: str = "",
    approved_origins: set[str] | None = None,
) -> dict[str, Any]:
    """Extract one archive recursively into a private root under shared budgets."""
    archive = Path(archive)
    dest = _private_dest(Path(dest))
    try:
        with open(archive, "rb") as fh:
            head = fh.read(4096)
    except OSError as ex:
        return {
            "archive": archive.name,
            "format": None,
            "entries": 0,
            "extracted": 0,
            "bytes": 0,
            "truncated": False,
            "skipped": [{"name": archive.name, "reason": f"unreadable: {ex}"}],
            "gaps": [{"code": "unreadable", "reason": str(ex)}],
            "nested": [],
            "unmaterialized": [],
        }
    fmt = detect_format(archive, head)
    prefix = f"{parent_path}!/" if parent_path else ""
    result: dict[str, Any] = {
        "archive": archive.name,
        "format": fmt,
        "encrypted": False,
        "entries": 0,
        "extracted": 0,
        "bytes": 0,
        "truncated": False,
        "skipped": [],
        "skipped_truncated": False,
        "skill_dirs_hint": [],
        "gaps": [],
        "nested": [],
        "unmaterialized": [],
        "members": [],
    }
    if fmt in ("zstd", "7z", "rar"):
        result["gaps"].append({"code": "unsupported_compression", "format": fmt})
        result["unmaterialized"].append(
            {"path": prefix + archive.name, "reason": f"{fmt} unsupported"}
        )
        return result
    if fmt not in (
        "zip",
        "jar",
        "wheel",
        "keras",
        "tar",
        "crate",
        "npm-tarball",
        "gzip",
        "xz",
        "bz2",
    ):
        result["gaps"].append({"code": "unsupported_archive", "format": fmt})
        return result
    # Multi-volume detection
    low = str(archive).lower()
    if re.search(r"\.(z\d{2}|part\d+\.rar|r\d{2})$", low):
        result["gaps"].append({"code": "multi_volume_unsupported"})
        return result
    remaining_total = budget.remaining("expanded_bytes") if budget is not None else MAX_TOTAL_BYTES
    entry_limit = (
        budget.limits.get("archive_entry_bytes", MAX_MEMBER_BYTES) if budget else MAX_MEMBER_BYTES
    )
    if depth > max_depth:
        result["gaps"].append({"code": "nesting_depth_limit", "depth": depth})
        return result

    def skip(name, reason):
        norm = _normalize_member_name(name)
        if norm.rsplit("/", 1)[-1].lower() == "skill.md":
            parent = norm.rsplit("/", 1)[0] if "/" in norm else ""
            hint = _normalize_member_name(prefix + parent).strip("/")
            if hint not in result["skill_dirs_hint"]:
                result["skill_dirs_hint"].append(hint)
        if len(result["skipped"]) < 50:
            result["skipped"].append({"name": prefix + name, "reason": reason})
        else:
            result["skipped_truncated"] = True

    if fmt in ("zip", "jar", "wheel", "keras"):
        try:
            z = zipfile.ZipFile(archive)
        except (zipfile.BadZipFile, OSError) as ex:
            result["gaps"].append({"code": "bad_zip", "reason": str(ex)})
            return result
        with z:
            infos = z.infolist()
            result["entries"] = len(infos)
            if any(i.flag_bits & 1 for i in infos):
                result["encrypted"] = True
                result["extracted"] = 0
                result["gaps"].append({"code": "encrypted_archive"})
                return result
            names = [i.filename for i in infos]
            bad, conflict_gaps = _check_conflicts(names)
            result["gaps"].extend(conflict_gaps)
            for info in infos:
                name = info.filename
                logical = prefix + name
                if info.flag_bits & 1:
                    skip(name, "encrypted member")
                    result["gaps"].append({"code": "encrypted_member", "name": logical})
                    result["unmaterialized"].append({"path": logical, "reason": "encrypted"})
                    continue
                if name in bad:
                    skip(name, f"name {bad[name]}")
                    result["unmaterialized"].append({"path": logical, "reason": bad[name]})
                    continue
                relp, reason = _canonical_member_path(name.rstrip("/") if info.is_dir() else name)
                if relp is None:
                    skip(name, reason)
                    result["gaps"].append(
                        {"code": "unsafe_member_path", "name": logical, "reason": reason}
                    )
                    result["unmaterialized"].append({"path": logical, "reason": reason})
                    continue
                mode = info.external_attr >> 16
                if stat.S_ISLNK(mode):
                    skip(name, "symlink (recorded, not created)")
                    result["gaps"].append({"code": "link_member", "name": logical})
                    result["unmaterialized"].append({"path": logical, "reason": "symlink"})
                    continue
                if info.is_dir():
                    (dest / relp).mkdir(parents=True, exist_ok=True, mode=0o700)
                    result["members"].append({"path": logical, "type": "dir", "size": 0})
                    continue
                if budget is not None:
                    try:
                        budget.charge("entry_count", 1, logical)
                    except BudgetExceeded:
                        result["truncated"] = True
                        skip(name, "entry budget reached")
                        result["unmaterialized"].append({"path": logical, "reason": "entry budget"})
                        continue
                if info.file_size > entry_limit:
                    skip(name, f"entry larger than {entry_limit} bytes")
                    result["gaps"].append(
                        {"code": "member_too_large", "name": logical, "size": info.file_size}
                    )
                    result["unmaterialized"].append({"path": logical, "reason": "entry size limit"})
                    continue
                remaining_total = (
                    budget.remaining("expanded_bytes")
                    if budget is not None
                    else MAX_TOTAL_BYTES - result["bytes"]
                )
                if remaining_total <= 0:
                    result["truncated"] = True
                    skip(name, "expanded byte budget reached")
                    result["unmaterialized"].append(
                        {"path": logical, "reason": "expanded byte budget"}
                    )
                    continue
                out_path = dest / relp
                out_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
                try:
                    with z.open(info) as src:
                        written, complete = _copy_member(
                            src,
                            out_path,
                            min(entry_limit, info.file_size),
                            remaining_total,
                            budget,
                            logical,
                        )
                except Exception as ex:
                    skip(name, f"unreadable: {ex}")
                    result["gaps"].append(
                        {"code": "member_unreadable", "name": logical, "reason": str(ex)}
                    )
                    continue
                result["bytes"] += written
                if budget is not None:
                    budget.charge("expanded_bytes", written, logical)
                result["extracted"] += 1
                if not complete:
                    result["truncated"] = True
                    skip(name, "entry truncated at the byte budget")
                result["members"].append(
                    {
                        "path": logical,
                        "type": "file",
                        "size": written,
                        "complete": complete,
                        "local": str(out_path),
                    }
                )
                _maybe_recurse(
                    out_path, logical, result, budget, max_depth, depth, approved_origins
                )
    else:
        # tar / tar.gz / tgz / crate / single compression
        if fmt in ("gzip", "xz", "bz2"):
            out_name = re.sub(r"\.(gz|xz|bz2)$", "", archive.name)
            import bz2
            import gzip
            import lzma

            opener: Any = {"gzip": gzip.open, "xz": lzma.open, "bz2": bz2.open}[fmt]
            result["entries"] = 1
            if budget is not None:
                try:
                    budget.charge("entry_count", 1, prefix + out_name)
                except BudgetExceeded:
                    result["truncated"] = True
                    skip(out_name, "entry budget reached")
                    return result
            try:
                with opener(archive, "rb") as src:
                    written, complete = _copy_member(
                        src,
                        dest / out_name,
                        entry_limit,
                        budget.remaining("expanded_bytes") if budget else MAX_TOTAL_BYTES,
                        budget,
                        prefix + out_name,
                    )
                result["bytes"] += written
                if budget is not None:
                    budget.charge("expanded_bytes", written, prefix + out_name)
                result["extracted"] += 1
                if not complete:
                    result["truncated"] = True
                result["members"].append(
                    {
                        "path": prefix + out_name,
                        "type": "file",
                        "size": written,
                        "complete": complete,
                    }
                )
                _maybe_recurse(
                    dest / out_name,
                    prefix + out_name,
                    result,
                    budget,
                    max_depth,
                    depth,
                    approved_origins,
                )
            except (OSError, EOFError, zlib.error, lzma.LZMAError) as ex:
                result["gaps"].append({"code": "compressed_stream_error", "reason": str(ex)})
            return result
        try:
            tf = tarfile.open(archive, mode="r:*")
        except (tarfile.TarError, OSError) as ex:
            result["gaps"].append({"code": "bad_tar", "reason": str(ex)})
            return result
        with tf:
            try:
                members = tf.getmembers()
            except (tarfile.TarError, OSError, EOFError) as ex:
                result["gaps"].append({"code": "bad_tar", "reason": str(ex)})
                return result
            result["entries"] = len(members)
            names = [m.name for m in members]
            bad, conflict_gaps = _check_conflicts(names, {m.name for m in members if m.isdir()})
            result["gaps"].extend(conflict_gaps)
            for m in members:
                name = m.name
                logical = prefix + name
                if name in bad:
                    skip(name, f"name {bad[name]}")
                    result["unmaterialized"].append({"path": logical, "reason": bad[name]})
                    continue
                if m.issym() or m.islnk():
                    skip(name, "symlink/hardlink (recorded, not created)")
                    result["gaps"].append({"code": "link_member", "name": logical})
                    result["unmaterialized"].append({"path": logical, "reason": "link"})
                    continue
                relp, reason = _canonical_member_path(name.rstrip("/") if m.isdir() else name)
                if relp is None:
                    skip(name, reason)
                    result["gaps"].append(
                        {"code": "unsafe_member_path", "name": logical, "reason": reason}
                    )
                    result["unmaterialized"].append({"path": logical, "reason": reason})
                    continue
                if m.isdir():
                    (dest / relp).mkdir(parents=True, exist_ok=True, mode=0o700)
                    result["members"].append({"path": logical, "type": "dir", "size": 0})
                    continue
                if not m.isfile():
                    skip(name, "special file (not extracted)")
                    result["gaps"].append({"code": "special_member", "name": logical})
                    result["unmaterialized"].append({"path": logical, "reason": "special file"})
                    continue
                if budget is not None:
                    try:
                        budget.charge("entry_count", 1, logical)
                    except BudgetExceeded:
                        result["truncated"] = True
                        skip(name, "entry budget reached")
                        result["unmaterialized"].append({"path": logical, "reason": "entry budget"})
                        continue
                if m.size > entry_limit:
                    skip(name, f"entry larger than {entry_limit} bytes")
                    result["gaps"].append(
                        {"code": "member_too_large", "name": logical, "size": m.size}
                    )
                    result["unmaterialized"].append({"path": logical, "reason": "entry size limit"})
                    continue
                remaining_total = (
                    budget.remaining("expanded_bytes")
                    if budget is not None
                    else MAX_TOTAL_BYTES - result["bytes"]
                )
                if remaining_total <= 0:
                    result["truncated"] = True
                    skip(name, "expanded byte budget reached")
                    result["unmaterialized"].append(
                        {"path": logical, "reason": "expanded byte budget"}
                    )
                    continue
                try:
                    tar_src = tf.extractfile(m)
                except (tarfile.TarError, OSError, EOFError) as ex:
                    skip(name, f"unreadable member: {ex}")
                    result["gaps"].append(
                        {"code": "unreadable", "name": logical, "reason": str(ex)}
                    )
                    result["unmaterialized"].append({"path": logical, "reason": "unreadable"})
                    continue
                if tar_src is None:
                    skip(name, "unreadable member")
                    continue
                out_path = dest / relp
                out_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
                try:
                    with tar_src:
                        written, complete = _copy_member(
                            tar_src,
                            out_path,
                            min(entry_limit, m.size),
                            remaining_total,
                            budget,
                            logical,
                        )
                except (OSError, EOFError, tarfile.TarError) as ex:
                    skip(name, f"unreadable member: {ex}")
                    result["gaps"].append(
                        {"code": "unreadable", "name": logical, "reason": str(ex)}
                    )
                    result["unmaterialized"].append({"path": logical, "reason": "unreadable"})
                    continue
                result["bytes"] += written
                if budget is not None:
                    budget.charge("expanded_bytes", written, logical)
                result["extracted"] += 1
                if not complete:
                    result["truncated"] = True
                    skip(name, "entry truncated at the byte budget")
                result["members"].append(
                    {
                        "path": logical,
                        "type": "file",
                        "size": written,
                        "complete": complete,
                        "local": str(out_path),
                    }
                )
                _maybe_recurse(
                    out_path, logical, result, budget, max_depth, depth, approved_origins
                )
    return result


def _normalize_member_name(name: str) -> str:
    """Normalize a member path for skill matching (backslashes, drive prefix, leading / or ./)."""
    n = str(name).replace("\\", "/")
    if len(n) >= 2 and n[1] == ":":
        n = n[2:]
    while n.startswith("/") or n.startswith("./"):
        n = n[1:] if n.startswith("/") else n[2:]
    return n


def archive_skill_summary(result: dict[str, Any]) -> dict[str, Any]:
    """Compact, recursion-aware skill/truncation summary for an extraction result.

    Never returns raw member lists: only the directories that contain a SKILL.md, the
    merged skipped list (bounded), and truncation flags across nested archives.
    """
    skill_dirs: set[str] = set()
    skipped: list[dict[str, Any]] = []
    truncated = False
    skipped_truncated = False
    encrypted = False

    def walk(res: dict[str, Any]) -> None:
        nonlocal truncated, skipped_truncated, encrypted
        truncated = truncated or bool(res.get("truncated"))
        skipped_truncated = skipped_truncated or bool(res.get("skipped_truncated"))
        encrypted = encrypted or bool(res.get("encrypted"))
        for item in res.get("skipped") or []:
            if len(skipped) < 50:
                skipped.append(item)
            else:
                skipped_truncated = True
        for item in list(res.get("members") or []) + list(res.get("skipped") or []):
            name = _normalize_member_name(item.get("path") or item.get("name") or "")
            if Path(name).name in ("SKILL.md", "skill.md"):
                skill_dirs.add(str(Path(name).parent))
        for hint in res.get("skill_dirs_hint") or []:
            skill_dirs.add(_normalize_member_name(hint))
        for sub in res.get("nested") or []:
            walk(sub)

    walk(result)
    return {
        "skill_dirs": sorted(skill_dirs),
        "skipped": skipped,
        "truncated": truncated,
        "skipped_truncated": skipped_truncated,
        "encrypted": encrypted,
    }


def _maybe_recurse(
    out_path: Path, logical: str, result: dict, budget, max_depth, depth, approved_origins
):
    try:
        with open(out_path, "rb") as fh:
            head = fh.read(4096)
    except OSError:
        return
    sub_fmt = detect_format(out_path.name, head)
    if sub_fmt not in ("zip", "jar", "wheel", "tar", "crate", "npm-tarball", "gzip", "xz", "bz2"):
        return
    if depth >= max_depth:
        result["gaps"].append({"code": "nesting_depth_limit", "path": logical, "depth": depth})
        return
    nested_dir = out_path.parent / (out_path.name + ".extracted")
    if nested_dir.exists() or nested_dir.is_symlink():
        result["gaps"].append(
            {
                "code": "nested_destination_collision",
                "path": logical,
                "reason": "nested extraction destination exists",
            }
        )
        result["unmaterialized"].append(
            {"path": logical, "reason": "nested extraction destination exists"}
        )
        return
    nested = extract_archive(
        out_path,
        nested_dir,
        budget=budget,
        max_depth=max_depth,
        depth=depth + 1,
        parent_path=logical,
        approved_origins=approved_origins,
    )
    result["nested"].append(nested)
    result["gaps"].extend(nested.get("gaps") or [])
    result["unmaterialized"].extend(nested.get("unmaterialized") or [])


# ---------------------------------------------------------------------------
# Native binary and WASM static inspection
# ---------------------------------------------------------------------------
ELF_MACHINES = {
    3: "x86",
    40: "arm",
    62: "x86_64",
    183: "aarch64",
    243: "riscv",
    8: "mips",
}
PE_MACHINES = {0x14C: "x86", 0x8664: "x86_64", 0x1C0: "arm", 0xAA64: "arm64"}
MACHO_CPUS = {
    7: "x86",
    0x01000007: "x86_64",
    12: "arm",
    0x0100000C: "arm64",
    0x0200000C: "arm64_32",
}


def _cstr(buf: bytes, off: int, limit: int = 4096) -> str:
    if off < 0 or off >= len(buf):
        return ""
    end = buf.find(b"\x00", off, min(len(buf), off + limit))
    if end < 0:
        end = min(len(buf), off + limit)
    return buf[off:end].decode("utf-8", "replace")


def _inspect_elf(data: bytes) -> dict[str, Any]:
    gaps: list[dict[str, Any]] = []
    out: dict[str, Any] = {
        "format": "elf",
        "inspection_depth": "headers+imports",
        "imports": [],
        "libraries": [],
        "interpreter": None,
        "signatures": {"present": False, "details": []},
        "gaps": gaps,
    }
    if len(data) < 52 or data[:4] != b"\x7fELF":
        gaps.append({"code": "elf_truncated"})
        return out
    cls = data[4]
    endian = "<" if data[5] == 1 else ">"
    out["bits"] = 64 if cls == 2 else 32
    out["endian"] = "little" if data[5] == 1 else "big"
    try:
        if cls == 2:
            if len(data) < 64:
                raise ValueError("truncated ELF64 header")
            (
                e_type,
                e_machine,
                _ver,
                e_entry,
                e_phoff,
                e_shoff,
                _flags,
                _ehsize,
                e_phentsize,
                e_phnum,
                e_shentsize,
                e_shnum,
                _e_shstrndx,
            ) = struct.unpack_from(endian + "HHIQQQIHHHHHH", data, 16)
        else:
            (
                e_type,
                e_machine,
                _ver,
                e_entry,
                e_phoff,
                e_shoff,
                _flags,
                _ehsize,
                e_phentsize,
                e_phnum,
                e_shentsize,
                e_shnum,
                _e_shstrndx,
            ) = struct.unpack_from(endian + "HHIIIIIHHHHHH", data, 16)
        out["arch"] = ELF_MACHINES.get(e_machine, f"machine_{e_machine}")
        out["type"] = {1: "relocatable", 2: "executable", 3: "shared", 4: "core"}.get(
            e_type, str(e_type)
        )
        out["entry"] = e_entry
        # Program headers: PT_INTERP and PT_NOTE signature presence
        for i in range(min(e_phnum, 256)):
            off = e_phoff + i * e_phentsize
            if off + e_phentsize > len(data):
                break
            if cls == 2:
                p_type, _p_flags, p_offset, _vaddr, _paddr, p_filesz = struct.unpack_from(
                    endian + "IIQQQQ", data, off
                )
            else:
                p_type, p_offset, _vaddr, _paddr, p_filesz = struct.unpack_from(
                    endian + "IIIII", data, off
                )
            if p_type == 3:  # PT_INTERP
                out["interpreter"] = _cstr(data, p_offset, min(p_filesz, 4096))
            elif p_type == 4:  # PT_NOTE
                out["signatures"]["present"] = True
                out["signatures"]["details"].append("elf-note")
        # Section headers: .dynstr/.dynamic/.dynsym for NEEDED libs and imports
        sections = []
        for i in range(min(e_shnum, 512)):
            off = e_shoff + i * e_shentsize
            if off + e_shentsize > len(data):
                break
            if cls == 2:
                (
                    _sh_name,
                    sh_type,
                    _flags,
                    _addr,
                    sh_offset,
                    sh_size,
                    sh_link,
                    _info,
                    _align,
                    sh_entsize,
                ) = struct.unpack_from(endian + "IIQQQQIIQQ", data, off)
            else:
                (
                    _sh_name,
                    sh_type,
                    _flags,
                    _addr,
                    sh_offset,
                    sh_size,
                    sh_link,
                    _info,
                    _align,
                    sh_entsize,
                ) = struct.unpack_from(endian + "IIIIIIIIII", data, off)
            sections.append(
                {
                    "type": sh_type,
                    "offset": sh_offset,
                    "size": sh_size,
                    "link": sh_link,
                    "entsize": sh_entsize,
                }
            )
        for sec in sections:
            if sec["type"] == 6 and 0 <= sec["link"] < len(sections):  # SHT_DYNAMIC
                strsec = sections[sec["link"]]
                if strsec["offset"] + strsec["size"] > len(data):
                    continue
                step = 16 if cls == 2 else 8
                fmt = endian + ("qQ" if cls == 2 else "iI")
                for pos in range(sec["offset"], min(len(data), sec["offset"] + sec["size"]), step):
                    if pos + step > len(data):
                        break
                    tag, val = struct.unpack_from(fmt, data, pos)
                    if tag == 0:
                        break
                    if tag == 1:  # DT_NEEDED
                        lib = _cstr(data, strsec["offset"] + val)
                        if lib:
                            out["libraries"].append(lib)
            elif (
                sec["type"] == 11 and sec["entsize"] and 0 <= sec["link"] < len(sections)
            ):  # SHT_DYNSYM
                strsec = sections[sec["link"]]
                for pos in range(
                    sec["offset"], min(len(data), sec["offset"] + sec["size"]), sec["entsize"]
                ):
                    if pos + 24 > len(data):
                        break
                    st_name = struct.unpack_from(endian + "I", data, pos)[0]
                    st_shndx = struct.unpack_from(endian + "H", data, pos + 6)[0]
                    if st_shndx == 0 and st_name:
                        sym = _cstr(data, strsec["offset"] + st_name)
                        if sym and len(out["imports"]) < 2000:
                            out["imports"].append(sym)
    except (struct.error, ValueError) as ex:
        gaps.append({"code": "elf_parse_error", "reason": str(ex)})
    out["libraries"] = sorted(set(out["libraries"]))
    out["imports"] = sorted(set(out["imports"]))[:2000]
    out["ok"] = not gaps
    return out


def _inspect_pe(data: bytes) -> dict[str, Any]:
    gaps: list[dict[str, Any]] = []
    out: dict[str, Any] = {
        "format": "pe",
        "inspection_depth": "headers+imports",
        "imports": [],
        "libraries": [],
        "signatures": {"present": False, "details": []},
        "gaps": gaps,
    }
    try:
        if len(data) < 64 or data[:2] != b"MZ":
            raise ValueError("truncated DOS header")
        e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
        if e_lfanew + 24 > len(data) or data[e_lfanew : e_lfanew + 4] != b"PE\x00\x00":
            raise ValueError("PE signature missing")
        machine, nsec, _ts, _sym, _nsym, opt_size, chars = struct.unpack_from(
            "<HHIIIHH", data, e_lfanew + 4
        )
        out["arch"] = PE_MACHINES.get(machine, f"machine_{machine}")
        out["type"] = "dll" if chars & 0x2000 else "executable"
        opt_off = e_lfanew + 24
        if opt_size < 2 or opt_off + 2 > len(data):
            raise ValueError("optional header missing")
        magic = struct.unpack_from("<H", data, opt_off)[0]
        out["bits"] = 64 if magic == 0x20B else 32
        if magic not in (0x10B, 0x20B):
            raise ValueError("unknown optional header magic")
        if magic == 0x20B:
            entry = struct.unpack_from("<I", data, opt_off + 16)[0]
            num_rva_off = opt_off + 108
            dirs_off = opt_off + 112
        else:
            entry = struct.unpack_from("<I", data, opt_off + 16)[0]
            num_rva_off = opt_off + 92
            dirs_off = opt_off + 96
        out["entry"] = entry
        num_dirs = (
            struct.unpack_from("<I", data, num_rva_off)[0] if num_rva_off + 4 <= len(data) else 0
        )
        dirs = []
        for i in range(min(num_dirs, 16)):
            if dirs_off + i * 8 + 8 > len(data):
                break
            rva, size = struct.unpack_from("<II", data, dirs_off + i * 8)
            dirs.append((rva, size))
        if len(dirs) > 4 and dirs[4][1] > 0:
            out["signatures"] = {
                "present": True,
                "details": ["pe-certificate-table"],
                "size": dirs[4][1],
            }
        # Sections
        sec_off = opt_off + opt_size
        sections = []
        for i in range(min(nsec, 96)):
            off = sec_off + i * 40
            if off + 40 > len(data):
                break
            name = data[off : off + 8].rstrip(b"\x00").decode("ascii", "replace")
            vsize, vaddr, raw_size, raw_ptr = struct.unpack_from("<IIII", data, off + 8)
            sections.append(
                {"name": name, "vaddr": vaddr, "vsize": vsize, "raw": raw_ptr, "raw_size": raw_size}
            )

        def rva_to_off(rva: int) -> int | None:
            for s in sections:
                if s["vaddr"] <= rva < s["vaddr"] + max(s["vsize"], s["raw_size"]):
                    return s["raw"] + (rva - s["vaddr"])
            return None

        if len(dirs) > 1 and dirs[1][0]:
            imp_off = rva_to_off(dirs[1][0])
            if imp_off is not None:
                for _ in range(256):
                    if imp_off + 20 > len(data):
                        break
                    ilt, _ts, _fc, name_rva, iat = struct.unpack_from("<IIIII", data, imp_off)
                    if not (ilt or name_rva or iat):
                        break
                    noff = rva_to_off(name_rva)
                    if noff is not None:
                        dll = _cstr(data, noff, 256)
                        if dll:
                            out["libraries"].append(dll)
                    imp_off += 20
        out["libraries"] = sorted(set(out["libraries"]))
        out["sections"] = [s["name"] for s in sections]
    except (struct.error, ValueError) as ex:
        gaps.append({"code": "pe_parse_error", "reason": str(ex)})
    out["ok"] = not gaps
    return out


def _inspect_macho(data: bytes) -> dict[str, Any]:
    gaps: list[dict[str, Any]] = []
    out: dict[str, Any] = {
        "format": "macho",
        "inspection_depth": "headers+imports",
        "imports": [],
        "libraries": [],
        "signatures": {"present": False, "details": []},
        "gaps": gaps,
    }
    try:
        magic = data[:4]
        if magic == b"\xca\xfe\xba\xbe" and len(data) >= 8:
            nfat = struct.unpack_from(">I", data, 4)[0]
            out["format"] = "macho-fat"
            out["slices"] = min(nfat, 16)
            return {"ok": True, **out}
        endian = "<" if magic in (b"\xce\xfa\xed\xfe", b"\xcf\xfa\xed\xfe") else ">"
        is64 = magic in (b"\xcf\xfa\xed\xfe", b"\xfe\xed\xfa\xcf")
        if magic not in (
            b"\xce\xfa\xed\xfe",
            b"\xcf\xfa\xed\xfe",
            b"\xfe\xed\xfa\xce",
            b"\xfe\xed\xfa\xcf",
        ):
            raise ValueError("bad Mach-O magic")
        if is64:
            cputype, _sub, filetype, ncmds, _sizeofcmds, _flags, _res = struct.unpack_from(
                endian + "IIIIIII", data, 4
            )
            off = 32
        else:
            cputype, _sub, filetype, ncmds, _sizeofcmds, _flags = struct.unpack_from(
                endian + "IIIIII", data, 4
            )
            off = 28
        out["bits"] = 64 if is64 else 32
        out["endian"] = "little" if endian == "<" else "big"
        out["arch"] = MACHO_CPUS.get(cputype, f"cpu_{cputype}")
        out["type"] = {1: "object", 2: "executable", 6: "dylib", 8: "bundle"}.get(
            filetype, str(filetype)
        )
        for _ in range(min(ncmds, 4096)):
            if off + 8 > len(data):
                break
            cmd, cmdsize = struct.unpack_from(endian + "II", data, off)
            if cmdsize < 8 or off + cmdsize > len(data):
                break
            if cmd in (0xC, 0x18, 0x1F, 0x20):  # dylib load commands
                name_off = struct.unpack_from(endian + "I", data, off + 8)[0]
                if name_off < cmdsize:
                    lib = _cstr(data, off + name_off, cmdsize - name_off)
                    if lib:
                        out["libraries"].append(lib)
            elif cmd == 0x1D:  # LC_CODE_SIGNATURE
                out["signatures"] = {"present": True, "details": ["macho-code-signature"]}
            elif cmd == 0x80000028 and cmdsize >= 24:  # LC_MAIN
                out["entry"] = struct.unpack_from(endian + "Q", data, off + 8)[0]
            off += cmdsize
        out["libraries"] = sorted(set(out["libraries"]))
    except (struct.error, ValueError) as ex:
        gaps.append({"code": "macho_parse_error", "reason": str(ex)})
    out["ok"] = not gaps
    return out


def _inspect_wasm(data: bytes) -> dict[str, Any]:
    gaps: list[dict[str, Any]] = []
    out: dict[str, Any] = {
        "format": "wasm",
        "inspection_depth": "sections+imports",
        "imports": [],
        "exports": [],
        "libraries": [],
        "signatures": {"present": False, "details": []},
        "gaps": gaps,
    }
    if len(data) < 8 or data[:4] != b"\x00asm":
        gaps.append({"code": "wasm_truncated"})
        return out
    version = struct.unpack_from("<I", data, 4)[0]
    out["version"] = version
    if version != 1:
        gaps.append({"code": "wasm_version_unsupported", "version": version})
    off = 8

    def leb(off):
        result = shift = 0
        while True:
            if off >= len(data):
                raise ValueError("truncated LEB128")
            b = data[off]
            off += 1
            result |= (b & 0x7F) << shift
            if not (b & 0x80):
                return result, off
            shift += 7
            if shift > 35:
                raise ValueError("LEB128 too long")

    try:
        while off < len(data):
            sec_id = data[off]
            off += 1
            size, off = leb(off)
            end = off + size
            if end > len(data):
                raise ValueError("section exceeds file")
            if sec_id == 2:  # import section
                p = off
                count, p = leb(p)
                for _ in range(min(count, 10000)):
                    n, p = leb(p)
                    mod = data[p : p + n].decode("utf-8", "replace")
                    p += n
                    n, p = leb(p)
                    name = data[p : p + n].decode("utf-8", "replace")
                    p += n
                    kind = data[p]
                    p += 1
                    if kind == 0:  # func type index
                        _, p = leb(p)
                    elif kind == 1:  # table
                        p += 1
                        flags = data[p]
                        p += 1
                        _, p = leb(p)
                        if flags & 1:
                            _, p = leb(p)
                    elif kind == 2:  # memory
                        flags = data[p]
                        p += 1
                        _, p = leb(p)
                        if flags & 1:
                            _, p = leb(p)
                    elif kind == 3:  # global
                        p += 2
                    out["imports"].append(f"{mod}.{name}")
            elif sec_id == 7:  # export section
                p = off
                count, p = leb(p)
                for _ in range(min(count, 10000)):
                    n, p = leb(p)
                    name = data[p : p + n].decode("utf-8", "replace")
                    p += n
                    kind = data[p]
                    p += 1
                    _, p = leb(p)
                    out["exports"].append({"name": name, "kind": kind})
            elif sec_id == 8:  # start section
                p = off
                start, p = leb(p)
                out["entry"] = start
            off = end
    except (ValueError, IndexError) as ex:
        gaps.append({"code": "wasm_parse_error", "reason": str(ex)})
    out["imports"] = sorted(set(out["imports"]))
    out["ok"] = not gaps
    return out


def inspect_native(path: str | Path, options: Mapping[str, Any] | None = None) -> dict[str, Any]:
    """Static native/WASM inspection: headers, imports, architecture, signatures, startup metadata."""
    p = Path(path)
    try:
        p.lstat()
        if p.is_symlink() or not p.is_file():
            return {"ok": False, "gaps": [{"code": "not_a_regular_file"}]}
        limit = int((options or {}).get("max_bytes", NATIVE_MAX_BYTES))
        with open(p, "rb") as fh:
            data = fh.read(limit)
    except OSError as ex:
        return {"ok": False, "gaps": [{"code": "unreadable", "reason": str(ex)}]}
    fmt = detect_format(p, data[:16])
    if fmt == "elf":
        return _inspect_elf(data)
    if fmt == "pe":
        return _inspect_pe(data)
    if fmt in ("macho", "macho-fat"):
        return _inspect_macho(data)
    if fmt == "wasm":
        return _inspect_wasm(data)
    if fmt == "java-class":
        if len(data) >= 8 and data[:4] == b"\xca\xfe\xba\xbe":
            minor, major = struct.unpack_from(">HH", data, 4)
            return {
                "ok": major <= 65,
                "format": "java-class",
                "inspection_depth": "class-header",
                "class_major": major,
                "class_minor": minor,
                "supported_bytecode": major <= 65,
                "gaps": [] if major <= 65 else [{"code": "unsupported_bytecode", "major": major}],
            }
        return {"ok": False, "format": "java-class", "gaps": [{"code": "bad_class_magic"}]}
    return {"ok": False, "gaps": [{"code": "unsupported_native_format"}]}


# ---------------------------------------------------------------------------
# Ecosystem archive adapters
# ---------------------------------------------------------------------------
def inspect_jar(path: str | Path, *, budget: Budget | None = None) -> dict[str, Any]:
    gaps: list[dict[str, Any]] = []
    p = Path(path)
    out: dict[str, Any] = {
        "ok": True,
        "format": "jar",
        "inspection_depth": "zip+manifest+classes",
        "manifest": {},
        "entry_points": {},
        "classes": [],
        "dependencies": [],
        "class_versions": {},
        "gaps": gaps,
    }
    try:
        if not zipfile.is_zipfile(p):
            return {"ok": False, "format": "jar", "gaps": [{"code": "not_a_jar"}]}
        with zipfile.ZipFile(p) as z:
            infos = z.infolist()
            if len(infos) > MAX_ENTRIES:
                gaps.append({"code": "member_limit", "limit": MAX_ENTRIES})
            if any(i.filename.startswith("/") or ".." in i.filename.split("/") for i in infos):
                gaps.append({"code": "unsafe_member_path"})
            manifest_text = ""
            for info in infos:
                name = info.filename
                if name.upper() == "META-INF/MANIFEST.MF":
                    if info.file_size <= 1_000_000:
                        manifest_text = z.read(info).decode("utf-8", "replace")
                    else:
                        gaps.append({"code": "manifest_too_large"})
                elif name.endswith(".class"):
                    if len(out["classes"]) < 20_000:
                        out["classes"].append(name)
                    try:
                        head = z.open(info).read(8)
                        if head[:4] == b"\xca\xfe\xba\xbe" and len(head) == 8:
                            major = struct.unpack_from(">H", head, 6)[0]
                            out["class_versions"][str(major)] = (
                                out["class_versions"].get(str(major), 0) + 1
                            )
                    except Exception:
                        gaps.append({"code": "class_unreadable", "name": name})
            for line in manifest_text.splitlines():
                if ": " in line:
                    k, _, v = line.partition(": ")
                    out["manifest"][k.strip()] = v.strip()
            for key in ("Main-Class", "Premain-Class", "Agent-Class"):
                if key in out["manifest"]:
                    out["entry_points"][key] = out["manifest"][key]
            cp = out["manifest"].get("Class-Path", "")
            out["dependencies"] = [x.strip() for x in cp.split() if x.strip()]
            if any(int(v) > 65 for v in out["class_versions"]):
                gaps.append(
                    {"code": "unsupported_bytecode", "versions": sorted(out["class_versions"])}
                )
            if not out["classes"]:
                gaps.append({"code": "jar_no_classes"})
    except (zipfile.BadZipFile, OSError) as ex:
        return {"ok": False, "format": "jar", "gaps": [{"code": "not_a_jar", "reason": str(ex)}]}
    out["ok"] = not gaps
    return out


def inspect_wheel(path: str | Path) -> dict[str, Any]:
    gaps: list[dict[str, Any]] = []
    out: dict[str, Any] = {
        "ok": True,
        "format": "wheel",
        "inspection_depth": "zip+metadata+record",
        "metadata": {},
        "requires": [],
        "entry_points": {},
        "record_mismatches": [],
        "record_missing": [],
        "record_unlisted": [],
        "record_unsupported_digests": [],
        "gaps": gaps,
    }
    try:
        if not zipfile.is_zipfile(path):
            return {"ok": False, "format": "wheel", "gaps": [{"code": "not_a_wheel"}]}
        with zipfile.ZipFile(path) as z:
            names = z.namelist()
            if any(n.startswith("/") or ".." in n.split("/") for n in names):
                gaps.append({"code": "unsafe_member_path"})
            meta_name = next((n for n in names if n.endswith(".dist-info/METADATA")), None)
            record_name = next((n for n in names if n.endswith(".dist-info/RECORD")), None)
            ep_name = next((n for n in names if n.endswith(".dist-info/entry_points.txt")), None)
            if meta_name:
                text = z.read(meta_name).decode("utf-8", "replace")
                for line in text.splitlines():
                    if line.startswith("Requires-Dist:"):
                        out["requires"].append(line.split(":", 1)[1].strip())
                    if ": " in line:
                        k, _, v = line.partition(": ")
                        out["metadata"][k.strip()] = v.strip()
            else:
                gaps.append({"code": "wheel_metadata_missing"})
            if ep_name:
                section = None
                for line in z.read(ep_name).decode("utf-8", "replace").splitlines():
                    line = line.strip()
                    if line.startswith("[") and line.endswith("]"):
                        section = line[1:-1]
                    elif "=" in line and section:
                        k, _, v = line.partition("=")
                        out["entry_points"].setdefault(section, {})[k.strip()] = v.strip()
            if record_name:
                recorded = set()
                for row in csv.reader(z.read(record_name).decode("utf-8", "replace").splitlines()):
                    if not row:
                        continue
                    member = row[0]
                    recorded.add(member)
                    digest = row[1] if len(row) > 1 else ""
                    if not digest:
                        continue
                    alg, sep, want = digest.partition("=")
                    if not sep:
                        out["record_unsupported_digests"].append(f"{member}:{digest}")
                        continue
                    try:
                        h = hashlib.new(alg)
                    except (ValueError, TypeError):
                        out["record_unsupported_digests"].append(f"{member}:{alg}")
                        continue
                    try:
                        h.update(z.read(member))
                        got = base64.urlsafe_b64encode(h.digest()).rstrip(b"=").decode()
                    except Exception:
                        out["record_missing"].append(member)
                        continue
                    if got != want:
                        out["record_mismatches"].append(member)
                if out["record_mismatches"]:
                    gaps.append(
                        {
                            "code": "wheel_record_mismatch",
                            "members": out["record_mismatches"][:20],
                        }
                    )
                if out["record_missing"]:
                    gaps.append(
                        {
                            "code": "wheel_record_missing_member",
                            "members": out["record_missing"][:20],
                        }
                    )
                if out["record_unsupported_digests"]:
                    gaps.append(
                        {
                            "code": "wheel_record_unverified",
                            "entries": out["record_unsupported_digests"][:20],
                        }
                    )
                exempt = {record_name}
                for n in names:
                    if n.endswith("/RECORD.jws") or n.endswith("/RECORD.p7s"):
                        exempt.add(n)
                out["record_unlisted"] = sorted(
                    n
                    for n in names
                    if not n.endswith("/") and n not in recorded and n not in exempt
                )
            else:
                gaps.append({"code": "wheel_record_missing"})
    except (zipfile.BadZipFile, OSError) as ex:
        return {
            "ok": False,
            "format": "wheel",
            "gaps": [{"code": "not_a_wheel", "reason": str(ex)}],
        }
    out["ok"] = not gaps
    return out


def _select_package_manifest(members):
    """Canonical package-root manifest; ignores nested package.json and reports duplicates."""
    exact = [m for m in members if m.name in ("package/package.json", "package.json")]
    if not exact:
        return None, []
    canonical = [m for m in exact if m.name == "package/package.json"]
    pool = canonical or exact
    return pool[-1], exact


def _normalize_bin(doc) -> dict[str, str]:
    raw = doc.get("bin") if isinstance(doc, Mapping) else None
    if isinstance(raw, Mapping):
        return {str(k): str(v) for k, v in raw.items()}
    if isinstance(raw, str) and raw.strip():
        name = str(doc.get("name") or "").strip()
        if "/" in name:
            name = name.rsplit("/", 1)[-1]
        return {name or "bin": raw}
    return {}


def inspect_npm_tarball(path: str | Path) -> dict[str, Any]:
    gaps: list[dict[str, Any]] = []
    out: dict[str, Any] = {
        "ok": True,
        "format": "npm-tarball",
        "inspection_depth": "tar+package.json",
        "package": {},
        "lifecycle_hooks": [],
        "bins": {},
        "gaps": gaps,
    }
    try:
        with tarfile.open(path, mode="r:*") as tf:
            members = tf.getmembers()
            if len(members) > MAX_ENTRIES:
                gaps.append({"code": "member_limit"})
            for m in members:
                if m.name.startswith("/") or ".." in m.name.split("/"):
                    gaps.append({"code": "unsafe_member_path", "name": m.name})
            pj, exact = _select_package_manifest(members)
            if len(exact) > 1:
                gaps.append({"code": "package_json_duplicate", "names": [m.name for m in exact]})
            if pj is None:
                gaps.append({"code": "package_json_missing"})
            elif pj.size > 2_000_000:
                gaps.append({"code": "package_json_oversized", "size": pj.size})
            else:
                doc = strict_loads(open_tar_member(tf, pj).read())
                if not isinstance(doc, dict):
                    gaps.append({"code": "package_json_invalid"})
                else:
                    out["package"] = {
                        "name": doc.get("name"),
                        "version": doc.get("version"),
                        "dependencies": doc.get("dependencies") or {},
                        "optionalDependencies": doc.get("optionalDependencies") or {},
                        "bundledDependencies": doc.get("bundledDependencies")
                        or doc.get("bundleDependencies")
                        or [],
                    }
                    scripts = doc.get("scripts") or {}
                    if isinstance(scripts, dict):
                        out["lifecycle_hooks"] = sorted(
                            k
                            for k in scripts
                            if k
                            in (
                                "preinstall",
                                "install",
                                "postinstall",
                                "prepare",
                                "prepublish",
                                "prepublishOnly",
                            )
                        )
                    out["bins"] = _normalize_bin(doc)
    except (tarfile.TarError, OSError, ContractError) as ex:
        return {
            "ok": False,
            "format": "npm-tarball",
            "gaps": [{"code": "bad_npm_tarball", "reason": str(ex)}],
        }
    out["ok"] = not gaps
    return out


def inspect_crate(path: str | Path) -> dict[str, Any]:
    gaps: list[dict[str, Any]] = []
    out: dict[str, Any] = {
        "ok": True,
        "format": "crate",
        "inspection_depth": "tar+Cargo.toml",
        "package": {},
        "build_script": False,
        "proc_macro": False,
        "gaps": gaps,
    }
    try:
        with tarfile.open(path, mode="r:*") as tf:
            names = [m.name for m in tf.getmembers()]
            if any(n.startswith("/") or ".." in n.split("/") for n in names):
                gaps.append({"code": "unsafe_member_path"})
            cargo = next(
                (
                    m
                    for m in tf.getmembers()
                    if m.name.endswith("/Cargo.toml") or m.name == "Cargo.toml"
                ),
                None,
            )
            if cargo is None:
                gaps.append({"code": "cargo_toml_missing"})
            else:
                text = open_tar_member(tf, cargo).read(1_000_000).decode("utf-8", "replace")
                for key in ("name", "version", "edition"):
                    m = re.search(rf'(?m)^{key}\s*=\s*"([^"]+)"', text)
                    if m:
                        out["package"][key] = m.group(1)
                out["build_script"] = ("build = " in text and "build.rs" in text) or any(
                    n.endswith("build.rs") for n in names
                )
                out["proc_macro"] = bool(re.search(r"(?m)^\s*proc-macro\s*=\s*true", text))
    except (tarfile.TarError, OSError) as ex:
        return {"ok": False, "format": "crate", "gaps": [{"code": "bad_crate", "reason": str(ex)}]}
    out["ok"] = not gaps
    return out


def inspect_gitmodules(
    root: str | Path,
    *,
    approved_origins: set[str] | None = None,
    max_depth: int = 2,
    depth: int = 0,
) -> dict[str, Any]:
    """Resolve .gitmodules entries without recursive fetching unless origins are approved."""
    root = Path(root)
    out: dict[str, Any] = {"submodules": [], "unmaterialized": [], "gaps": [], "fetched": 0}
    gm = root / ".gitmodules"
    if not gm.is_file():
        return out
    try:
        text = gm.read_text(encoding="utf-8", errors="replace")
    except OSError as ex:
        out["gaps"].append({"code": "gitmodules_unreadable", "reason": str(ex)})
        return out
    entries: list[dict[str, str]] = []
    cur: dict[str, str] = {}
    for line in text.splitlines():
        line = line.strip()
        if line.startswith("[submodule"):
            if cur:
                entries.append(cur)
            cur = {}
        elif "=" in line:
            k, _, v = line.partition("=")
            cur[k.strip()] = v.strip()
    if cur:
        entries.append(cur)
    for e in entries:
        path = e.get("path", "")
        url = e.get("url", "")
        if not path or path.startswith("/") or ".." in path.split("/"):
            out["gaps"].append({"code": "invalid_submodule_path", "path": path})
            continue
        host = ""
        if "://" in url:
            host = url.split("://", 1)[1].split("/", 1)[0].split("@")[-1]
        elif url.startswith("git@"):
            host = url[4:].split(":", 1)[0]
        approved = approved_origins is not None and any(
            host == o or host.endswith("." + o) or url.startswith(o) for o in approved_origins
        )
        dirpath = root / path
        record = {
            "path": path,
            "url": url,
            "branch": e.get("branch"),
            "approved_origin": approved,
            "present": dirpath.is_dir(),
        }
        if not dirpath.is_dir():
            record["status"] = "absent"
            out["unmaterialized"].append({"path": path, "url": url, "reason": "submodule absent"})
        elif not approved:
            record["status"] = "unmaterialized"
            out["unmaterialized"].append(
                {"path": path, "url": url, "reason": "recursive fetching not approved by policy"}
            )
        elif depth >= max_depth:
            record["status"] = "depth_limit"
            out["unmaterialized"].append(
                {"path": path, "url": url, "reason": "submodule depth limit"}
            )
        else:
            record["status"] = "local"
            out["fetched"] += 1
            nested = inspect_gitmodules(
                dirpath, approved_origins=approved_origins, max_depth=max_depth, depth=depth + 1
            )
            record["nested"] = nested.get("submodules", [])
            out["gaps"].extend(nested.get("gaps", []))
            out["unmaterialized"].extend(nested.get("unmaterialized", []))
        out["submodules"].append(record)
    return out


def inspect_lfs_pointers(root: str | Path) -> list[dict[str, Any]]:
    from .modelmeta import lfs_pointer

    root = Path(root)
    out = []
    for p in sorted(root.rglob("*")):
        if not p.is_file() or p.is_symlink():
            continue
        try:
            if p.stat().st_size > 2048:
                continue
            with open(p, "rb") as fh:
                ptr = lfs_pointer(fh.read(1024))
        except OSError:
            continue
        if ptr:
            oid, size = ptr
            out.append(
                {
                    "path": str(p.relative_to(root)),
                    "oid": oid,
                    "size": size,
                    "status": "pointer_only",
                    "unmaterialized": True,
                }
            )
    return out


def inspect_artifact(path: str | Path, *, budget: Budget | None = None) -> dict[str, Any]:
    """Dispatch an artifact to its adapter, extracting archives only into private staging."""
    p = Path(path)
    try:
        with open(p, "rb") as fh:
            head = fh.read(4096)
    except OSError as ex:
        return {"ok": False, "path": str(p), "gaps": [{"code": "unreadable", "reason": str(ex)}]}
    fmt = detect_format(p, head)
    if fmt in ("jar",):
        return inspect_jar(p, budget=budget)
    if fmt == "wheel":
        return inspect_wheel(p)
    if fmt == "npm-tarball":
        return inspect_npm_tarball(p)
    if fmt == "crate":
        return inspect_crate(p)
    if fmt in ("elf", "pe", "macho", "macho-fat", "wasm", "java-class"):
        return inspect_native(p)
    if fmt == "lfs-pointer":
        from .modelmeta import lfs_pointer

        ptr = lfs_pointer(head)
        return {
            "ok": True,
            "format": "lfs-pointer",
            "inspection_depth": "pointer",
            "oid": ptr[0] if ptr else None,
            "size": ptr[1] if ptr else None,
            "unmaterialized": True,
        }
    if fmt in ("zip", "tar", "gzip", "xz", "bz2", "zstd", "7z", "rar", "keras"):
        tmp = Path(tempfile.mkdtemp(prefix="repobeagle-artifact-"))
        try:
            os.chmod(tmp, 0o700)
            res = extract_archive(p, tmp / "x", budget=budget)
            members = []
            for m in res.get("members", []):
                local = m.get("local")
                if local and Path(local).is_file():
                    try:
                        with open(local, "rb") as fh:
                            mhead = fh.read(4096)
                        cls = classify_path(m["path"], mhead)
                        members.append({**m, "classification": cls})
                    except OSError:
                        pass
            return {
                "ok": not res.get("gaps") and not res.get("truncated"),
                "format": fmt,
                "inspection_depth": "recursive-extraction",
                "extraction": res,
                "members": members,
                "unmaterialized": res.get("unmaterialized", []),
                "gaps": res.get("gaps", []),
            }
        finally:
            import shutil

            shutil.rmtree(tmp, ignore_errors=True)
    return {
        "ok": False,
        "format": fmt,
        "inspection_depth": "signature",
        "gaps": [{"code": "unsupported_artifact", "format": fmt}],
    }


register_adapter(
    Adapter(
        "archive",
        ("zip", "tar", "gzip", "xz", "bz2", "jar", "wheel", "keras"),
        inspect_artifact,
        extract_archive,
    )
)
register_adapter(
    Adapter("native", ("elf", "pe", "macho", "macho-fat", "wasm", "java-class"), inspect_native)
)
register_adapter(Adapter("npm", ("npm-tarball",), inspect_npm_tarball))
register_adapter(Adapter("crate", ("crate",), inspect_crate))
register_adapter(Adapter("wheel", ("wheel",), inspect_wheel))
register_adapter(Adapter("jar", ("jar",), inspect_jar))

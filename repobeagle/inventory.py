"""Shared immutable inventory, snapshots and bounded readers (T08).

A local input is snapshotted once into a private directory while hashing; source
changes during the copy are rejected (with a bounded retry). Links and special files
are recorded, never followed. Classification uses names, signatures, shebangs and
structure, records conflicting interpretations, and leaves unsupported formats
explicit instead of guessing. Every known item is counted once per logical location.
"""

from __future__ import annotations

import hashlib
import os
import stat
import unicodedata
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .budgets import Budget, BudgetExceeded, Cancelled
from .contracts import (
    ContractError,
    InventoryItem,
    canonical_json,
    check_schema,
    digest_of,
    strict_loads,
)

SPARSE_HUGE_BYTES = 64 * 1024 * 1024
COPY_CHUNK = 1024 * 1024
READ_LIMIT = 64 * 1024 * 1024

MAGIC_FORMATS: tuple[tuple[bytes, str], ...] = (
    (b"PK\x03\x04", "zip"),
    (b"PK\x05\x06", "zip"),
    (b"\x1f\x8b", "gzip"),
    (b"\xfd7zXZ\x00", "xz"),
    (b"BZh", "bz2"),
    (b"\x7fELF", "elf"),
    (b"MZ", "pe"),
    (b"\xcf\xfa\xed\xfe", "macho"),
    (b"\xce\xfa\xed\xfe", "macho"),
    (b"\xfe\xed\xfa\xcf", "macho"),
    (b"\xfe\xed\xfa\xce", "macho"),
    (b"\xca\xfe\xba\xbe", "macho-fat"),
    (b"\x00asm", "wasm"),
    (b"GGUF", "gguf"),
    (b"\x89HDF\r\n\x1a\n", "hdf5"),
    (b"\x80\x02", "pickle"),
    (b"\x80\x03", "pickle"),
    (b"\x80\x04", "pickle"),
    (b"\x80\x05", "pickle"),
    (b"SQLite format 3\x00", "sqlite"),
    (b"%PDF-", "pdf"),
)

EXT_FORMATS: dict[str, str] = {
    ".py": "python",
    ".pyw": "python",
    ".js": "javascript",
    ".mjs": "javascript",
    ".cjs": "javascript",
    ".jsx": "javascript",
    ".ts": "typescript",
    ".tsx": "typescript",
    ".json": "json",
    ".yml": "yaml",
    ".yaml": "yaml",
    ".toml": "toml",
    ".md": "markdown",
    ".txt": "text",
    ".sh": "shell",
    ".bash": "shell",
    ".zsh": "shell",
    ".ps1": "powershell",
    ".rb": "ruby",
    ".php": "php",
    ".go": "go",
    ".rs": "rust",
    ".c": "c",
    ".h": "c",
    ".cc": "cpp",
    ".cpp": "cpp",
    ".cxx": "cpp",
    ".hpp": "cpp",
    ".hh": "cpp",
    ".cu": "cpp",
    ".cuh": "cpp",
    ".blood": "blood",
    ".zig": "zig",
    ".lua": "lua",
    ".luau": "lua",
    ".java": "java",
    ".class": "java-class",
    ".jar": "jar",
    ".whl": "wheel",
    ".zip": "zip",
    ".tar": "tar",
    ".tgz": "tar",
    ".tar.gz": "tar",
    ".gz": "gzip",
    ".xz": "xz",
    ".bz2": "bz2",
    ".zst": "zstd",
    ".7z": "7z",
    ".rar": "rar",
    ".gguf": "gguf",
    ".safetensors": "safetensors",
    ".onnx": "onnx",
    ".pt": "pytorch",
    ".pth": "pytorch",
    ".ckpt": "pytorch",
    ".bin": "binary",
    ".h5": "hdf5",
    ".hdf5": "hdf5",
    ".keras": "keras",
    ".pb": "savedmodel",
    ".tflite": "tflite",
    ".mlmodel": "coreml",
    ".engine": "tensorrt",
    ".plan": "tensorrt",
    ".so": "elf",
    ".dylib": "macho",
    ".dll": "pe",
    ".exe": "pe",
    ".wasm": "wasm",
    ".html": "html",
    ".htm": "html",
    ".png": "image",
    ".jpg": "image",
    ".jpeg": "image",
    ".gif": "image",
    ".svg": "image",
    ".webp": "image",
    ".ico": "image",
    ".css": "css",
    ".xml": "xml",
    ".csv": "csv",
    ".sql": "sql",
}

INTERPRETERS: dict[str, str] = {
    ".py": "python",
    ".pyw": "python",
    ".js": "node",
    ".mjs": "node",
    ".cjs": "node",
    ".ts": "node",
    ".sh": "sh",
    ".bash": "bash",
    ".zsh": "zsh",
    ".rb": "ruby",
    ".php": "php",
    ".pl": "perl",
    ".lua": "lua",
    ".luau": "lua",
    ".ps1": "powershell",
}

WEIGHT_FORMATS = frozenset(
    {
        "gguf",
        "safetensors",
        "onnx",
        "pytorch",
        "hdf5",
        "keras",
        "savedmodel",
        "tensorrt",
        "tflite",
        "coreml",
    }
)
ARCHIVE_FORMATS = frozenset(
    {"zip", "tar", "gzip", "xz", "bz2", "jar", "wheel", "zstd", "7z", "rar"}
)
NATIVE_FORMATS = frozenset({"elf", "pe", "macho", "macho-fat", "wasm"})
TEXT_FORMATS = frozenset(
    {
        "python",
        "javascript",
        "typescript",
        "json",
        "yaml",
        "toml",
        "markdown",
        "text",
        "shell",
        "powershell",
        "ruby",
        "php",
        "go",
        "rust",
        "c",
        "cpp",
        "blood",
        "zig",
        "lua",
        "java",
        "html",
        "css",
        "xml",
        "csv",
        "sql",
    }
)


class UnstableSource(RuntimeError):
    """The source changed while it was being snapshotted."""


class SnapshotError(RuntimeError):
    """A snapshot could not be taken safely."""


@dataclass
class Snapshot:
    root: str
    source: str
    entries: list[dict[str, Any]] = field(default_factory=list)
    digest: str = ""
    skipped_dirs: list[str] = field(default_factory=list)
    schema: str = "snapshot"
    schema_version: int = 1

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema": self.schema,
            "schema_version": self.schema_version,
            "source": self.source,
            "entries": sorted(self.entries, key=lambda e: e["path"]),
            "digest": self.digest,
            "skipped_dirs": sorted(self.skipped_dirs),
        }

    def sealed_digest(self) -> str:
        material = {
            "schema": self.schema,
            "schema_version": self.schema_version,
            "entries": [
                {k: v for k, v in e.items() if k != "source"}
                for e in sorted(self.entries, key=lambda e: e["path"])
            ],
        }
        return digest_of(material)


def _materialized_ranges(path: Path, size: int) -> list[dict[str, int]]:
    """Data ranges of a sparse file using SEEK_DATA/SEEK_HOLE when available."""
    ranges: list[dict[str, int]] = []
    try:
        fd = os.open(str(path), os.O_RDONLY)
    except OSError:
        return ranges
    try:
        if not hasattr(os, "SEEK_DATA") or not hasattr(os, "SEEK_HOLE"):
            return ranges
        pos = 0
        while pos < size:
            try:
                data = os.lseek(fd, pos, os.SEEK_DATA)
            except OSError:
                break
            if data >= size:
                break
            try:
                hole = os.lseek(fd, data, os.SEEK_HOLE)
            except OSError:
                hole = size
            hole = min(hole, size)
            if hole > data:
                ranges.append({"start": data, "end": hole})
            pos = hole if hole > pos else pos + 1
    finally:
        os.close(fd)
    return ranges


def _is_sparse(st: os.stat_result, ranges: list[dict[str, int]]) -> bool:
    if ranges:
        data_bytes = sum(r["end"] - r["start"] for r in ranges)
        if data_bytes < st.st_size:
            return True
    return bool(st.st_blocks * 512 + 4096 < st.st_size)


def take_snapshot(
    source: str | Path,
    dest: str | Path,
    *,
    budget: Budget | None = None,
    max_retries: int = 1,
    skip_dirs: set[str] | None = None,
) -> Snapshot:
    """Copy a local tree once into a private destination while hashing it.

    Returns an immutable Snapshot manifest. Links are recorded and never followed;
    special files are recorded without opening. Sparse files larger than
    SPARSE_HUGE_BYTES keep only their materialized ranges and are not claimed fully
    hashed.
    """
    source = Path(source)
    dest = Path(dest)
    if not source.is_dir():
        raise SnapshotError(f"source is not a directory: {source}")
    if dest.exists() and any(dest.iterdir()):
        raise SnapshotError(f"snapshot destination is not empty: {dest}")
    dest.mkdir(parents=True, exist_ok=True, mode=0o700)
    try:
        os.chmod(dest, 0o700)
    except OSError:
        pass
    skip = set(skip_dirs or ())
    entries: list[dict[str, Any]] = []
    skipped_dirs: list[str] = []

    def charge(field: str, amount: int = 1, scope: str = ""):
        if budget is None:
            return
        if field in budget.limits:
            budget.charge(field, amount, scope=scope)
        else:
            budget.count(field, amount)

    def walk(dirpath: Path, relbase: str):
        try:
            names = sorted(os.listdir(dirpath))
        except OSError as ex:
            entries.append(
                {
                    "path": relbase or ".",
                    "type": "dir",
                    "status": "unreadable",
                    "gaps": [{"code": "unreadable_directory", "reason": str(ex)}],
                }
            )
            return
        for name in names:
            if name in skip:
                skipped_dirs.append(f"{relbase}/{name}".lstrip("/"))
                continue
            srcp = dirpath / name
            relp = f"{relbase}/{name}".lstrip("/")
            try:
                st = srcp.lstat()
            except OSError as ex:
                charge("entry_count", 1, relp)
                entries.append(
                    {
                        "path": relp,
                        "type": "file",
                        "status": "unreadable",
                        "gaps": [{"code": "unreadable", "reason": str(ex)}],
                    }
                )
                continue
            if stat.S_ISLNK(st.st_mode):
                charge("entry_count", 1, relp)
                try:
                    target = os.readlink(srcp)
                except OSError:
                    target = ""
                entries.append(
                    {
                        "path": relp,
                        "type": "symlink",
                        "size": len(target),
                        "mode": int(st.st_mode & 0o7777),
                        "status": "link",
                        "target": target,
                        "gaps": [
                            {
                                "code": "symlink_not_followed",
                                "reason": "links are inventory records only",
                            }
                        ],
                    }
                )
                continue
            if stat.S_ISDIR(st.st_mode):
                (dest / relp).mkdir(parents=True, exist_ok=True, mode=0o700)
                walk(srcp, relp)
                continue
            if not stat.S_ISREG(st.st_mode):
                charge("entry_count", 1, relp)
                entries.append(
                    {
                        "path": relp,
                        "type": "special",
                        "mode": int(st.st_mode & 0o7777),
                        "status": "special",
                        "gaps": [{"code": "special_file_not_processed"}],
                    }
                )
                continue
            charge("entry_count", 1, relp)
            _copy_regular(srcp, dest / relp, relp, st, entries, charge, max_retries)

    def _copy_regular(srcp, dstp, relp, st, entries, charge, max_retries):
        for attempt in range(max_retries + 1):
            dstp.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            ranges = _materialized_ranges(srcp, st.st_size) if st.st_size > 0 else []
            sparse = _is_sparse(st, ranges)
            huge_sparse = sparse and st.st_size > SPARSE_HUGE_BYTES
            h = hashlib.sha256()
            copied = 0
            try:
                if huge_sparse:
                    # Copy only data ranges into a sparse destination file.
                    with open(srcp, "rb") as fin, open(dstp, "wb") as fout:
                        for r in ranges:
                            fin.seek(r["start"])
                            fout.seek(r["start"])
                            remaining = r["end"] - r["start"]
                            while remaining > 0:
                                chunk = fin.read(min(COPY_CHUNK, remaining))
                                if not chunk:
                                    break
                                fout.write(chunk)
                                charge("bytes_read", len(chunk), relp)
                                charge("bytes_written", len(chunk), relp)
                                copied += len(chunk)
                                remaining -= len(chunk)
                        fout.truncate(st.st_size)
                    digest = None
                else:
                    fd = os.open(
                        str(dstp),
                        os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0),
                        0o600,
                    )
                    with open(srcp, "rb") as fin, os.fdopen(fd, "wb") as fout:
                        while True:
                            chunk = fin.read(COPY_CHUNK)
                            if not chunk:
                                break
                            fout.write(chunk)
                            h.update(chunk)
                            charge("bytes_read", len(chunk), relp)
                            charge("bytes_written", len(chunk), relp)
                            copied += len(chunk)
                        fout.flush()
                        try:
                            os.fsync(fout.fileno())
                        except OSError:
                            pass
                    digest = "sha256:" + h.hexdigest()
                os.chmod(dstp, 0o400)
            except BudgetExceeded as ex:
                try:
                    dstp.unlink()
                except OSError:
                    pass
                entries.append(
                    {
                        "path": relp,
                        "type": "file",
                        "size": st.st_size,
                        "mode": int(st.st_mode & 0o7777),
                        "status": "budget_exhausted",
                        "gaps": [
                            {"code": "budget_exhausted", "field": ex.field, "limit": ex.limit}
                        ],
                    }
                )
                return
            except OSError as ex:
                try:
                    dstp.unlink()
                except OSError:
                    pass
                entries.append(
                    {
                        "path": relp,
                        "type": "file",
                        "size": st.st_size,
                        "mode": int(st.st_mode & 0o7777),
                        "status": "unreadable",
                        "gaps": [{"code": "unreadable", "reason": str(ex)}],
                    }
                )
                return
            try:
                st2 = srcp.lstat()
            except OSError:
                st2 = None
            stable = (
                st2 is not None
                and st2.st_size == st.st_size
                and st2.st_mtime_ns == st.st_mtime_ns
                and st2.st_ino == st.st_ino
                and st2.st_dev == st.st_dev
            )
            if stable:
                gaps = []
                if huge_sparse:
                    gaps.append(
                        {
                            "code": "sparse_unmaterialized",
                            "reason": "holes are not read as payload",
                            "logical_size": st.st_size,
                            "materialized_bytes": copied,
                        }
                    )
                entries.append(
                    {
                        "path": relp,
                        "type": "file",
                        "size": st.st_size,
                        "mode": int(st.st_mode & 0o7777),
                        "digest": digest,
                        "materialized_ranges": ranges
                        if huge_sparse
                        else [{"start": 0, "end": st.st_size}],
                        "status": "partial" if huge_sparse else "present",
                        "gaps": gaps,
                    }
                )
                return
            try:
                dstp.unlink()
            except OSError:
                pass
            if attempt >= max_retries:
                raise UnstableSource(f"source changed during snapshot: {relp}")
            try:
                st = srcp.lstat()
            except OSError as ex:
                raise UnstableSource(f"source disappeared during snapshot: {relp}: {ex}") from ex

    walk(source, "")
    snap = Snapshot(root=str(dest), source=str(source), entries=entries, skipped_dirs=skipped_dirs)
    snap.digest = snap.sealed_digest()
    return snap


def bounded_read(path: str | Path, max_bytes: int = READ_LIMIT, offset: int = 0) -> bytes:
    """Read at most `max_bytes` from a regular file without following a symlink."""
    p = Path(path)
    st = p.lstat()
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        raise OSError(f"not a regular file: {p}")
    if max_bytes < 0:
        raise ValueError("max_bytes must be non-negative")
    with open(p, "rb") as fh:
        if offset:
            fh.seek(offset)
        return fh.read(max_bytes)


def detect_signature(head: bytes) -> list[str]:
    found = []
    for magic, fmt in MAGIC_FORMATS:
        if head.startswith(magic) and fmt not in found:
            found.append(fmt)
    # tar: ustar magic at offset 257
    if len(head) > 262 and head[257:262] == b"ustar":
        found.append("tar")
    # safetensors: 8-byte little-endian header length followed by JSON object
    if len(head) >= 9:
        n = int.from_bytes(head[:8], "little")
        if 1 <= n <= 256 * 1024 * 1024 and head[8:9] == b"{":
            try:
                obj = strict_loads(head[8 : min(len(head), 8 + min(n, 1024 * 1024))])
                if isinstance(obj, dict):
                    found.append("safetensors")
            except ContractError:
                pass
    if head.startswith(b"#!"):
        found.append("script")
    return found


def classify_path(
    path: str,
    head: bytes,
    mode: int = 0o644,
    *,
    status: str = "present",
    gaps: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Classify one item by name, signature, shebang and structure.

    Returns declared_format, detected_formats, interpreters, executable,
    classification_confidence, rule_applicability, status and gaps.
    """
    p = Path(path)
    lower_name = p.name.lower()
    suffix = p.suffix.lower()
    declared = EXT_FORMATS.get(suffix)
    if (
        lower_name.endswith(".tar.gz")
        or lower_name.endswith(".tar.xz")
        or lower_name.endswith(".tar.bz2")
    ):
        declared = "tar"
    detected = detect_signature(head[:4096])
    formats: list[str] = []
    for f in detected:
        if f not in formats:
            formats.append(f)
    if declared and declared not in formats and (not formats or formats == ["script"]):
        # extension evidence is recorded separately, not hidden
        formats.append(declared)
    interpreters: list[str] = []
    if suffix in INTERPRETERS:
        interpreters.append(INTERPRETERS[suffix])
    if head.startswith(b"#!"):
        first = head.split(b"\n", 1)[0].decode("utf-8", "replace")[2:].strip()
        if first:
            interp = first.split()[0].rsplit("/", 1)[-1]
            if interp == "env" and len(first.split()) > 1:
                interp = first.split()[1]
            if interp and interp not in interpreters:
                interpreters.append(interp)
    executable = bool(mode & 0o111) or head.startswith(b"#!")
    conflicts = []
    if declared and detected and declared not in detected and "script" not in detected:
        # A .txt that is a ZIP or a .json that is ELF is a mismatch/polyglot signal.
        if declared in ("text", "markdown", "json", "yaml", "toml", "image", "html", "css") and any(
            d in ARCHIVE_FORMATS | NATIVE_FORMATS | WEIGHT_FORMATS for d in detected
        ):
            conflicts.append(f"declared {declared} but signature is {detected[0]}")
    if len([f for f in formats if f not in ("script",)]) > 1 and conflicts:
        confidence = "low"
    elif detected and declared and (declared in detected or "script" in detected):
        confidence = "high"
    elif detected:
        confidence = "high" if not declared else "medium"
    elif declared and (executable or interpreters):
        confidence = "medium"
    elif declared:
        confidence = "medium"
    else:
        confidence = "unknown"
    all_gaps = list(gaps or [])
    if conflicts:
        all_gaps.append({"code": "format_conflict", "reason": "; ".join(conflicts)})
    effective_status = status
    if conflicts:
        effective_status = "ambiguous"
    elif status == "present" and not declared and not detected:
        effective_status = "unsupported"
        all_gaps.append(
            {"code": "unknown_format", "reason": "no recognized extension or signature"}
        )
    primary = (
        declared
        if declared and (not detected or formats == ["script", declared])
        else (formats[0] if formats else (declared or "unknown"))
    )
    rule_applicability = {
        "text": primary in TEXT_FORMATS or bool(interpreters),
        "archive": primary in ARCHIVE_FORMATS,
        "model": primary in WEIGHT_FORMATS,
        "binary": primary in NATIVE_FORMATS or primary in ("binary", "sqlite", "pdf"),
        "native": primary in NATIVE_FORMATS,
        "format": primary,
    }
    return {
        "declared_format": declared,
        "detected_formats": sorted(set(formats)),
        "interpreters": sorted(set(interpreters)),
        "executable": executable,
        "classification_confidence": confidence,
        "rule_applicability": rule_applicability,
        "status": effective_status,
        "gaps": all_gaps,
    }


def _item_id(path: str, container_chain: list[str] | None = None) -> str:
    return "item:" + path


@dataclass
class Inventory:
    items: list[InventoryItem] = field(default_factory=list)
    unresolved: list[dict[str, Any]] = field(default_factory=list)
    totals: dict[str, Any] = field(default_factory=dict)
    schema: str = "inventory"
    schema_version: int = 1

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema": self.schema,
            "schema_version": self.schema_version,
            "items": [i.to_dict() for i in sorted(self.items, key=lambda i: i.path)],
            "unresolved": sorted(
                (dict(u) for u in self.unresolved), key=lambda u: canonical_json(u)
            ),
            "totals": dict(self.totals),
        }

    @classmethod
    def from_dict(cls, doc: Mapping[str, Any]) -> Inventory:
        check_schema("inventory", doc)
        extra = set(doc) - {"schema", "schema_version", "items", "unresolved", "totals"}
        if extra:
            raise ContractError(f"inventory: unknown field(s) {', '.join(sorted(extra))}")
        items = [InventoryItem.from_dict(i) for i in doc.get("items") or []]
        ids = [i.id for i in items]
        if len(set(ids)) != len(ids):
            raise ContractError("inventory has duplicate item ids")
        return cls(
            items=items,
            unresolved=[dict(u) for u in doc.get("unresolved") or []],
            totals=dict(doc.get("totals") or {}),
        )


def enumerate_items(
    snapshot: Snapshot,
    *,
    budget: Budget | None = None,
    container_chain: list[str] | None = None,
    parent_id: str | None = None,
) -> Inventory:
    """Build the logical inventory for a snapshot with classification and path-conflict checks."""
    root = Path(snapshot.root)
    items: list[InventoryItem] = []
    unresolved: list[dict[str, Any]] = []
    chain = list(container_chain or [])
    by_fold: dict[str, list[str]] = {}
    by_nfc: dict[str, list[str]] = {}
    for entry in sorted(snapshot.entries, key=lambda e: e["path"]):
        relp = str(entry["path"])
        if budget is not None:
            try:
                budget.check_deadline()
                budget.charge("entry_count", 1, relp)
            except (BudgetExceeded, Cancelled) as ex:
                unresolved.append({"reference": relp, "reason": str(ex)})
                break
        logical = f"{chain[0]}!/{relp}" if chain else relp
        path = root / relp
        etype = entry.get("type", "file")
        mode = int(entry.get("mode") or 0o644)
        size = entry.get("size")
        status = str(entry.get("status") or "present")
        gaps = [dict(g) for g in entry.get("gaps") or []]
        digest = entry.get("digest")
        materialized = list(entry.get("materialized_ranges") or [])
        declared = None
        detected: list[str] = []
        interpreters: list[str] = []
        executable = False
        confidence = "unknown"
        applicability: dict[str, Any] = {}
        if etype == "file" and status in ("present", "partial"):
            try:
                head = (
                    bounded_read(path, 4096) if path.exists() and path.stat().st_size > 0 else b""
                )
            except OSError as ex:
                head = b""
                gaps.append({"code": "unreadable", "reason": str(ex)})
                status = "unreadable"
            cls = classify_path(relp, head, mode, status=status, gaps=gaps)
            declared = cls["declared_format"]
            detected = cls["detected_formats"]
            interpreters = cls["interpreters"]
            executable = cls["executable"]
            confidence = cls["classification_confidence"]
            applicability = cls["rule_applicability"]
            status = cls["status"]
            gaps = cls["gaps"]
        elif etype == "symlink":
            status = "link"
            gaps.append({"code": "symlink_not_followed"})
        elif etype == "special":
            status = "special"
            gaps.append({"code": "special_file_not_processed"})
        item = InventoryItem(
            id=_item_id(logical),
            parent_id=parent_id,
            path=logical,
            original_path=logical,
            container_chain=list(chain),
            declared_format=declared,
            detected_formats=detected,
            interpreters=interpreters,
            executable=executable,
            logical_size=int(size) if isinstance(size, int) else None,
            materialized_ranges=materialized,
            full_digest=digest,
            classification_confidence=confidence,
            rule_applicability=applicability,
            status=status,
            gaps=gaps,
        )
        items.append(item)
        if etype == "file" and status in ("unsupported", "ambiguous", "unreadable", "partial"):
            unresolved.append(
                {
                    "reference": logical,
                    "reason": "; ".join(str(g.get("code")) for g in gaps) or status,
                }
            )
        by_fold.setdefault(relp.casefold(), []).append(logical)
        by_nfc.setdefault(unicodedata.normalize("NFC", relp), []).append(logical)
    # Case and Unicode normalization collisions: both records stay visible.
    conflicts: set[str] = set()
    for group in list(by_fold.values()) + list(by_nfc.values()):
        uniq = sorted(set(group))
        if len(uniq) > 1:
            conflicts.update(uniq)
    for item in items:
        if item.path in conflicts:
            item.status = "conflict"
            item.gaps.append(
                {
                    "code": "path_conflict",
                    "reason": "case or Unicode normalization collision with another logical path",
                }
            )
            unresolved.append(
                {
                    "reference": item.path,
                    "reason": "case or Unicode path conflict",
                }
            )
    totals = _inventory_totals(items)
    return Inventory(items=items, unresolved=unresolved, totals=totals)


def _inventory_totals(items: list[InventoryItem]) -> dict[str, Any]:
    by_status: dict[str, int] = {}
    by_format: dict[str, int] = {}
    by_type: dict[str, int] = {}
    for i in items:
        by_status[i.status] = by_status.get(i.status, 0) + 1
        fmt = (i.detected_formats or [i.declared_format or "unknown"])[0]
        by_format[fmt] = by_format.get(fmt, 0) + 1
        typ = i.rule_applicability.get("format") or fmt
        by_type[typ] = by_type.get(typ, 0) + 1
    return {
        "items": len(items),
        "by_status": dict(sorted(by_status.items())),
        "by_format": dict(sorted(by_format.items())),
        "by_type": dict(sorted(by_type.items())),
        "logical_bytes": sum(i.logical_size or 0 for i in items),
        "fully_hashed": sum(1 for i in items if i.full_digest),
    }


def add_archive_members(
    inventory: Inventory,
    archive_item: InventoryItem,
    members: list[dict[str, Any]],
    *,
    budget: Budget | None = None,
) -> list[InventoryItem]:
    """Record nested archive members as logical items under their container item."""
    out = []
    for m in sorted(members, key=lambda x: str(x.get("name") or "")):
        name = str(m.get("name") or "").lstrip("/")
        if not name:
            continue
        logical = f"{archive_item.path}!/{name}"
        if any(i.path == logical for i in inventory.items):
            continue
        if budget is not None:
            budget.check_deadline()
            budget.charge("entry_count", 1, logical)
        item = InventoryItem(
            id=_item_id(logical),
            parent_id=archive_item.id,
            path=logical,
            original_path=logical,
            container_chain=list(archive_item.container_chain) + [archive_item.path],
            declared_format=m.get("format"),
            detected_formats=list(m.get("detected_formats") or []),
            logical_size=m.get("size"),
            full_digest=m.get("digest"),
            classification_confidence=m.get("confidence", "low"),
            rule_applicability=m.get("rule_applicability") or {},
            status=m.get("status", "present"),
            gaps=list(m.get("gaps") or []),
        )
        inventory.items.append(item)
        out.append(item)
    inventory.totals = _inventory_totals(inventory.items)
    return out

"""Inspect and hash local model weight targets without loading or executing them.

`inspect_weight_target` handles a single weight file, a model directory (including a
Hugging Face snapshot directory) or a grouped set of files (Ollama blobs). It hashes
bounded bytes with `O_NOFOLLOW` and before/after `fstat`, reconciles shards, inspects
headers and payloads with the existing static inspectors, and classifies the result as
GREEN/YELLOW/RED plus ALLOW/REVIEW/BLOCK/INSUFFICIENT. It is pure offline: no sockets.
"""

from __future__ import annotations

import hashlib
import json
import os
import posixpath
import re
import stat as stat_module
from collections.abc import Callable, Iterable, Mapping, Sequence
from pathlib import Path
from typing import Any

from . import hdf5_inspect, keras_inspect, model_sources, modelmeta, onnx_inspect, weightpayload
from .receipts import canonical_json_bytes
from .weight_roots import DEFAULT_MAX_WEIGHT_BYTES, DEFAULT_MAX_WEIGHT_FILES

MAX_WALK_DEPTH = 8
UNKNOWN_LARGE_BYTES = 4096
STAT_KEYS = ("dev", "ino", "size", "mtime_ns", "ctime_ns")
# Payload scan limits that mean candidates were not fully checked (decoys can trigger them):
# these stay gaps, unlike normal bit-plane/byte-plane sampling limits.
_CRITICAL_PAYLOAD_LIMITS = (
    "candidate validation budget exhausted",
    "pickle candidate budget exhausted",
    "pickle opcode budget exhausted",
    "pickle opcode cap reached",
    "pickle window truncated",
    "decompression budget exhausted",
    "Mach-O command budget exhausted",
    "derived candidate budget exhausted",
    "decompressed candidate budget exhausted",
    "sparse payload:",
    "tensor limit exceeded",
    "payload read failed",
    "auxiliary read failed",
)

_FORMAT_BY_EXT = {
    ".safetensors": "safetensors",
    ".gguf": "gguf",
    ".onnx": "onnx",
    ".keras": "keras",
    ".h5": "opaque",
    ".hdf5": "opaque",
    ".pt": "opaque",
    ".pth": "opaque",
    ".bin": "opaque",
    ".ckpt": "opaque",
    ".pkl": "opaque",
    ".pickle": "opaque",
    ".joblib": "opaque",
    ".pb": "opaque",
    ".tflite": "opaque",
    ".npy": "opaque",
    ".npz": "opaque",
    ".msgpack": "opaque",
    ".ggml": "opaque",
    ".ot": "opaque",
    ".mlmodel": "opaque",
}
_PICKLE_CAPABLE = {".pt", ".pth", ".bin", ".ckpt", ".pkl", ".pickle", ".joblib"}
_HDF5_EXT = {".h5", ".hdf5"}
_CODE_EXT = {".py", ".pyc"}
_COMPANION_EXT = {
    ".json",
    ".txt",
    ".md",
    ".rst",
    ".jinja",
    ".jinja2",
    ".tmpl",
    ".yaml",
    ".yml",
    ".toml",
    ".cfg",
    ".ini",
    ".model",
    ".tiktoken",
    ".vocab",
    ".merges",
    ".metadata",
    ".gitattributes",
    ".license",
    ".patch",
    ".csv",
    ".tsv",
    ".xml",
    ".html",
    ".js",
    ".css",
}
_REVIEW_GAP_CODES = {"uninspected_file"}
_GGUF_SHARD_RE = re.compile(r"^(?P<prefix>.+)-(?P<no>\d{5})-of-(?P<total>\d{5})\.gguf$")
_SAFETENSORS_SHARD_RE = re.compile(
    r"^(?P<prefix>.+)-(?P<no>\d{5})-of-(?P<total>\d{5})\.safetensors$"
)
_COMMIT_RE = re.compile(r"^[0-9a-f]{40}([0-9a-f]{24})?$")
_MACHO_MAGICS = (
    b"\xfe\xed\xfa\xce",
    b"\xce\xfa\xed\xfe",
    b"\xfe\xed\xfa\xcf",
    b"\xcf\xfa\xed\xfe",
    b"\xca\xfe\xba\xbe",
    b"\xbe\xba\xfe\xca",
    b"\xca\xfe\xba\xbf",
    b"\xbf\xba\xfe\xca",
)


def _open_nofollow(path: Path) -> int:
    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
    return os.open(path, flags)


def _stat_dict(st: os.stat_result) -> dict[str, int]:
    return {
        "dev": int(st.st_dev),
        "ino": int(st.st_ino),
        "size": int(st.st_size),
        "mtime_ns": int(st.st_mtime_ns),
        "ctime_ns": int(st.st_ctime_ns),
    }


def _stat_tuple(st: os.stat_result) -> tuple[int, int, int, int, int]:
    return (
        int(st.st_dev),
        int(st.st_ino),
        int(st.st_size),
        int(st.st_mtime_ns),
        int(st.st_ctime_ns),
    )


def _inside_real(path: str, root: str) -> bool:
    try:
        return os.path.commonpath(
            [os.path.realpath(path), os.path.realpath(root)]
        ) == os.path.realpath(root)
    except ValueError:
        return False


_SHARED_BLOB_HASH_RE = re.compile(r"[0-9a-f]{64}")


def _hf_shared_allowed(link: str, root_real: str) -> bool:
    """True when `link` legitimately reaches a Hugging Face shared Xet blob.

    huggingface_hub >= 1.32 deduplicates files in `<hub>/blobs/<h[:2]>/<h>` (a 64-hex
    content id) and links `snapshots/<sha>/<file>` -> `models--X/blobs/<etag>` ->
    `../../blobs/<h[:2]>/<h>`. Accept that layout only: the link must pass through this
    model's own `blobs/` directory, the shared store must carry its marker, neither store
    directory may be a symlink, and the target must be a regular file. The blob name is
    never treated as a digest; content is hashed as usual.
    """
    model_real = os.path.realpath(root_real)
    if not os.path.basename(model_real).startswith("models--"):
        return False
    hub_real = os.path.dirname(model_real)
    shared_dir = os.path.join(hub_real, "blobs")
    marker = os.path.join(shared_dir, ".huggingface-shared-blobs")
    if os.path.islink(shared_dir) or not os.path.isdir(shared_dir):
        return False
    if os.path.islink(marker) or not os.path.isfile(marker):
        return False
    try:
        with open(marker, "rb") as fh:
            if fh.read(16) != b"1\n":
                return False
    except OSError:
        return False
    try:
        raw_target = os.readlink(link)
    except OSError:
        return False
    link_dir_real = os.path.realpath(os.path.dirname(os.path.abspath(link)))
    hop = os.path.normpath(os.path.join(link_dir_real, raw_target))
    model_blobs = os.path.join(model_real, "blobs")
    if os.path.realpath(os.path.dirname(hop)) != model_blobs:
        return False
    real = os.path.realpath(hop)
    if real != os.path.realpath(link):
        return False
    real_dir = os.path.dirname(real)
    name = os.path.basename(real)
    if os.path.dirname(real_dir) != shared_dir:
        return False
    if os.path.islink(real_dir) or not os.path.isdir(real_dir):
        return False
    if not _SHARED_BLOB_HASH_RE.fullmatch(name) or name[:2] != os.path.basename(real_dir):
        return False
    if os.path.islink(real):
        return False
    try:
        st = os.stat(real)
    except OSError:
        return False
    return stat_module.S_ISREG(st.st_mode)


def _hf_layout(path: Path) -> tuple[Path | None, str | None, str | None]:
    """(model_cache_dir, repo, commit) for a path inside an HF cache snapshot."""
    parts = path.parts
    for i, part in enumerate(parts):
        if part != "snapshots" or i < 2 or i + 1 >= len(parts):
            continue
        model_dir = Path(*parts[:i])
        if not model_dir.name.startswith("models--"):
            continue
        commit = parts[i + 1]
        if not _COMMIT_RE.fullmatch(commit):
            continue
        raw = model_dir.name[len("models--") :]
        if not raw:
            continue
        if "--" in raw:
            owner, name = raw.split("--", 1)
            if not owner or not name:
                continue
            repo = f"{owner}/{name}"
        else:
            repo = raw
        return model_dir, repo, commit
    return None, None, None


def _read_refs(model_dir: Path | None) -> dict[str, str]:
    if model_dir is None:
        return {}
    refs_dir = model_dir / "refs"
    try:
        names = sorted(os.listdir(refs_dir))
    except OSError:
        return {}
    refs: dict[str, str] = {}
    for name in names[:64]:
        p = refs_dir / name
        try:
            if p.is_symlink() or not p.is_file():
                continue
            value = p.read_bytes()[:128].decode("utf-8", "replace").strip()
        except OSError:
            continue
        if _COMMIT_RE.fullmatch(value):
            refs[name] = value
    return refs


def _sniff_format(path: Path) -> str | None:
    try:
        fd = _open_nofollow(path)
    except OSError:
        return None
    try:
        head = os.read(fd, 300)
    except OSError:
        return None
    finally:
        os.close(fd)
    if head.startswith(b"GGUF"):
        return "gguf"
    if len(head) >= 9:
        n = int.from_bytes(head[:8], "little")
        if 0 < n <= 100_000_000 and head[8:9] in b"{ \t\r\n":
            return "safetensors"
    if head.startswith((b"PK\x03\x04", b"PK\x05\x06")) or head[257:262] == b"ustar":
        # ZIP or tar content under an unknown extension: treat as an opaque weight container
        # so it cannot pass as an uninspected companion.
        return "opaque"
    if len(head) >= 2 and head[0] == 0x80 and head[1] in (2, 3, 4, 5):
        return "opaque"
    return None


def _format_for_name(rel: str) -> str | None:
    return _FORMAT_BY_EXT.get(Path(rel).suffix.lower())


def _classify(rel: str, resolved: Path, size: int) -> dict[str, Any]:
    ext = Path(rel).suffix.lower()
    fmt = _format_for_name(rel)
    if fmt is None and ext not in _CODE_EXT and ext not in _COMPANION_EXT:
        sniffed = _sniff_format(resolved)
        if sniffed is not None:
            fmt = sniffed
    if fmt is not None:
        return {"fmt": fmt, "role": "weights", "uninspected": False}
    if ext in _CODE_EXT:
        return {"fmt": None, "role": "code", "uninspected": False}
    if ext in _COMPANION_EXT:
        return {"fmt": None, "role": "companion", "uninspected": False}
    if size >= UNKNOWN_LARGE_BYTES:
        return {"fmt": None, "role": "companion", "uninspected": True}
    return {"fmt": None, "role": "companion", "uninspected": False}


def _hash_candidate(
    resolved: Path,
    rel: str,
    reuse_entry: Mapping[str, Any] | None,
    allow_stat_cache: bool,
) -> dict[str, Any]:
    try:
        fd = _open_nofollow(resolved)
    except OSError as ex:
        return {
            "ok": False,
            "gaps": [{"code": "unreadable", "path": rel, "reason": f"{type(ex).__name__}: {ex}"}],
        }
    try:
        try:
            st0 = os.fstat(fd)
        except OSError as ex:
            return {
                "ok": False,
                "gaps": [
                    {"code": "unreadable", "path": rel, "reason": f"{type(ex).__name__}: {ex}"}
                ],
            }
        if not stat_module.S_ISREG(st0.st_mode):
            return {"ok": False, "gaps": [{"code": "not_regular_file", "path": rel}]}
        stat_map = _stat_dict(st0)
        size = stat_map["size"]
        blocks = getattr(st0, "st_blocks", None)
        if isinstance(blocks, int) and size > 0 and blocks == 0:
            return {
                "ok": False,
                "gaps": [
                    {
                        "code": "sparse_file",
                        "path": rel,
                        "size": size,
                        "allocated": blocks * 512,
                    }
                ],
            }
        if allow_stat_cache and reuse_entry:
            if _reuse_matches(reuse_entry, stat_map):
                head_bytes = b""
                if size <= 1024:
                    try:
                        os.lseek(fd, 0, os.SEEK_SET)
                        head_bytes = os.read(fd, size)
                    except OSError:
                        head_bytes = b""
                return {
                    "ok": True,
                    "digest": str(reuse_entry["digest"]),
                    "size": size,
                    "stat": stat_map,
                    "head": head_bytes,
                    "source": "stat_cache",
                }
        hasher = hashlib.sha256()
        head = bytearray()
        total = 0
        while True:
            try:
                chunk = os.read(fd, 1024 * 1024)
            except OSError as ex:
                return {
                    "ok": False,
                    "gaps": [
                        {"code": "unreadable", "path": rel, "reason": f"{type(ex).__name__}: {ex}"}
                    ],
                }
            if not chunk:
                break
            if len(head) < 1024:
                head.extend(chunk[: 1024 - len(head)])
            hasher.update(chunk)
            total += len(chunk)
        try:
            st1 = os.fstat(fd)
        except OSError as ex:
            return {
                "ok": False,
                "gaps": [
                    {"code": "unreadable", "path": rel, "reason": f"{type(ex).__name__}: {ex}"}
                ],
            }
        if _stat_tuple(st1) != _stat_tuple(st0) or total != size:
            return {"ok": False, "gaps": [{"code": "changed_while_hashing", "path": rel}]}
        return {
            "ok": True,
            "digest": "sha256:" + hasher.hexdigest(),
            "size": size,
            "stat": stat_map,
            "head": bytes(head),
            "source": "full",
        }
    finally:
        try:
            os.close(fd)
        except OSError:
            pass


def _reuse_matches(entry: Mapping[str, Any], stat_map: Mapping[str, int]) -> bool:
    digest = str(entry.get("digest") or "")
    if not digest.startswith("sha256:"):
        return False
    if int(entry.get("size") or -1) != stat_map["size"]:
        return False
    raw = entry.get("stat")
    if not isinstance(raw, Mapping):
        return False
    for key in STAT_KEYS:
        try:
            if int(raw.get(key, -1)) != stat_map[key]:
                return False
        except (TypeError, ValueError):
            return False
    return True


def _read_exact(fd: int, count: int) -> bytes:
    out = bytearray()
    while len(out) < count:
        chunk = os.read(fd, count - len(out))
        if not chunk:
            break
        out.extend(chunk)
    return bytes(out)


def _read_at(fd: int, offset: int, count: int) -> bytes:
    try:
        return os.pread(fd, count, offset)
    except (AttributeError, OSError):
        try:
            os.lseek(fd, offset, os.SEEK_SET)
            return _read_exact(fd, count)
        except OSError:
            return b""


def _trailing_magic(data: bytes) -> str | None:
    stripped = data.lstrip(b"\x00")
    if stripped.startswith(b"\x7fELF"):
        return "ELF"
    if stripped.startswith(b"MZ"):
        return "PE"
    if len(stripped) >= 4 and stripped[:4] in _MACHO_MAGICS:
        return "Mach-O"
    if stripped.startswith(b"PK\x03\x04") or stripped.startswith(b"PK\x05\x06"):
        return "ZIP"
    if len(stripped) >= 2 and stripped[0] == 0x80 and stripped[1] in (2, 3, 4, 5):
        return "pickle"
    for magic, name in (
        (b"\x7fELF", "ELF"),
        (b"PK\x03\x04", "ZIP"),
        (b"\xfe\xed\xfa\xcf", "Mach-O"),
        (b"\xcf\xfa\xed\xfe", "Mach-O"),
        (b"\xca\xfe\xba\xbe", "Mach-O"),
    ):
        if magic in data:
            return name
    return None


def _map_rule_findings(
    raw: Sequence[Mapping[str, Any]], rel: str, *, skip_prefixes: Sequence[str] = ()
) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for f in raw:
        sev = str(f.get("severity") or "")
        if sev not in ("medium", "high", "critical"):
            continue
        rule = str(f.get("rule") or "agent-check")
        if any(rule.startswith(prefix) for prefix in skip_prefixes):
            continue
        detail = str(f.get("title") or "")
        snippet = str(f.get("snippet") or "")
        if snippet and snippet not in detail:
            detail = f"{detail}: {snippet}"
        out.append(
            {
                "code": rule,
                "rule": rule,
                "severity": sev,
                "detail": detail[:300],
                "path": rel,
                "meaning": str(f.get("meaning") or ""),
            }
        )
    return out


def _check_safetensors(
    resolved: Path, rel: str, size: int, stat_tuple: tuple[int, ...]
) -> dict[str, Any]:
    out: dict[str, Any] = {
        "gaps": [],
        "findings": [],
        "coverage": "sampled",
        "opaque": False,
        "split": None,
    }
    limit = model_sources.GGUF_MAX_BYTES
    try:
        fd = _open_nofollow(resolved)
    except OSError as ex:
        out["gaps"].append(
            {"code": "unreadable", "path": rel, "reason": f"{type(ex).__name__}: {ex}"}
        )
        return out
    try:
        head = _read_exact(fd, 8)
        if len(head) < 8:
            out["gaps"].append({"code": "safetensors_header_incomplete", "path": rel})
            return out
        n = int.from_bytes(head, "little")
        rest = _read_exact(fd, n) if 0 < n <= limit else b""
        buf = head + rest
    except OSError as ex:
        out["gaps"].append(
            {"code": "unreadable", "path": rel, "reason": f"{type(ex).__name__}: {ex}"}
        )
        return out
    finally:
        os.close(fd)
    if modelmeta.lfs_pointer(buf[:1024]):
        out["gaps"].append({"code": "lfs_pointer", "path": rel})
        return out
    try:
        from .rules import agent as agent_rules

        rule_raw: list[dict[str, Any]] = []
        agent_rules.check_safetensors(resolved.parent, resolved, rule_raw)
        out["findings"].extend(
            _map_rule_findings(rule_raw, rel, skip_prefixes=("safetensors-payload-",))
        )
    except Exception as ex:
        out["gaps"].append(
            {
                "code": "rule_check_failed",
                "path": rel,
                "reason": f"{type(ex).__name__}: {ex}"[:200],
            }
        )
    res = model_sources.inspect_safetensors_structure(buf, size, limit=limit)
    if not res.get("ok"):
        out["gaps"].extend(dict(g, path=rel) for g in res.get("gaps", []))
        return out
    header = res.get("header") or {}
    consumed = res.get("consumed")
    payload = res.get("payload_len")
    if not isinstance(consumed, int):
        consumed = len(buf)
    if not isinstance(payload, int):
        payload = max(0, size - consumed)
    info = {
        "size": size,
        "consumed": consumed,
        "payload": payload,
        "header_len": consumed,
        "duplicates": [],
        "nonstandard": [],
        "starts_with_brace": True,
        "identity": stat_tuple,
        "identity_changed": False,
    }
    payload_res = weightpayload.inspect_safetensors_payload(resolved, header, info)
    for f in payload_res.get("findings") or []:
        rule = str(f.get("rule") or "safetensors-payload")
        out["findings"].append(
            {
                "code": rule,
                "rule": rule,
                "severity": str(f.get("severity") or "medium"),
                "detail": str(f.get("detail") or ""),
                "path": rel,
            }
        )
    limits = [
        str(limit)
        for limit in (payload_res.get("detector_limits") or [])
        if "source too short" not in str(limit) and "phase too short" not in str(limit)
    ]
    # Sampling limits on large tensors are normal for a bounded payload scan: coverage is
    # already labelled "sampled". Budgets that mean a detector gave up on candidates, a
    # partial sparse payload or an unread payload are not sampling: keep them as gaps.
    critical_limits = [
        limit for limit in limits if any(key in limit for key in _CRITICAL_PAYLOAD_LIMITS)
    ]
    inspected = int(payload_res.get("inspected") or 0)
    status = str(payload_res.get("status") or "")
    if status != "ok" or not payload_res.get("materialized") or inspected <= 0 or critical_limits:
        out["gaps"].append(
            {
                "code": "payload_incomplete",
                "path": rel,
                "status": payload_res.get("status"),
                "limits": critical_limits or limits,
            }
        )
    elif limits:
        out["payload_limits"] = limits
    return out


def _check_gguf(resolved: Path, rel: str, size: int) -> dict[str, Any]:
    out: dict[str, Any] = {
        "gaps": [],
        "findings": [],
        "coverage": "header",
        "opaque": False,
        "split": None,
    }
    limit = model_sources.GGUF_MAX_BYTES
    cap = min(size, limit)
    if cap <= 0:
        out["gaps"].append({"code": "gguf_header_incomplete", "path": rel})
        return out
    try:
        fd = _open_nofollow(resolved)
    except OSError as ex:
        out["gaps"].append(
            {"code": "unreadable", "path": rel, "reason": f"{type(ex).__name__}: {ex}"}
        )
        return out
    try:
        chunk = min(cap, 262144)
        while True:
            try:
                os.lseek(fd, 0, os.SEEK_SET)
                buf = _read_exact(fd, chunk)
            except OSError as ex:
                out["gaps"].append(
                    {"code": "unreadable", "path": rel, "reason": f"{type(ex).__name__}: {ex}"}
                )
                return out
            if modelmeta.lfs_pointer(buf[:1024]):
                out["gaps"].append({"code": "lfs_pointer", "path": rel})
                return out
            res = model_sources.inspect_gguf_structure(buf, size, limit=limit)
            codes = {str(g.get("code") or "") for g in res.get("gaps", [])}
            if (
                not res.get("ok")
                and codes
                and codes <= {"gguf_header_incomplete", "gguf_tensor_info_truncated"}
                and chunk < cap
            ):
                chunk = min(cap, chunk * 4)
                continue
            break
        raw_metadata = res.get("metadata")
        metadata: Mapping[str, Any] = raw_metadata if isinstance(raw_metadata, Mapping) else {}
        split_no = metadata.get("split.no")
        split_count = metadata.get("split.count")
        if isinstance(split_no, int) and isinstance(split_count, int):
            out["split"] = (split_no, split_count)
        gaps = [dict(g, path=rel) for g in res.get("gaps", [])]
        trailing = [g for g in gaps if g.get("code") == "gguf_trailing_bytes"]
        if trailing:
            g = trailing[0]
            offset = int(g.get("offset") or 0)
            length = min(int(g.get("size") or 0), 4096)
            data = _read_at(fd, offset, length)
            magic = _trailing_magic(data)
            if magic:
                out["findings"].append(
                    {
                        "code": "gguf_trailing_executable",
                        "rule": "gguf-trailing-executable",
                        "severity": "critical",
                        "detail": f"{magic} magic in {g.get('size')} trailing byte(s) at offset {offset}",
                        "path": rel,
                    }
                )
                gaps = [x for x in gaps if x is not g]
        try:
            from .rules import agent as agent_rules

            rule_raw: list[dict[str, Any]] = []
            agent_rules.check_gguf(resolved.parent, resolved, rule_raw)
            out["findings"].extend(_map_rule_findings(rule_raw, rel))
        except Exception as ex:
            out["gaps"].append(
                {
                    "code": "rule_check_failed",
                    "path": rel,
                    "reason": f"{type(ex).__name__}: {ex}"[:200],
                }
            )
        out["gaps"].extend(gaps)
        return out
    finally:
        os.close(fd)


def _check_onnx(
    resolved: Path,
    rel: str,
    root_real: str,
    add_extra: Callable[..., dict[str, Any] | None],
    *,
    logical_dir: Path | None = None,
) -> dict[str, Any]:
    out: dict[str, Any] = {
        "gaps": [],
        "findings": [],
        "coverage": "full",
        "opaque": False,
        "split": None,
    }
    try:
        first = onnx_inspect.inspect_path(resolved)
    except Exception as ex:  # defensive: inspector must not crash the audit
        out["gaps"].append({"code": "onnx_inspect_error", "path": rel, "reason": str(ex)[:200]})
        return out
    locations = sorted(
        {
            str(e.get("location"))
            for e in first.get("external_data") or []
            if isinstance(e, Mapping) and isinstance(e.get("location"), str)
        }
    )
    manifest_paths: dict[str, Any] = {}
    external_files: dict[str, str] = {}
    base = resolved.parent
    logical_base = logical_dir if logical_dir is not None else base
    for loc in locations:
        if loc.startswith("/") or ".." in loc.split("/") or "://" in loc or "\\" in loc:
            continue
        logical_candidate = logical_base / loc
        rel_name: str | None = None
        if logical_candidate.exists():
            candidate = logical_candidate
            rel_name = posixpath.normpath(posixpath.join(posixpath.dirname(rel), loc))
        elif logical_dir is not None:
            continue
        else:
            candidate = base / loc
            if not candidate.exists():
                continue
        real = os.path.realpath(candidate)
        if not _inside_real(real, root_real) and not _hf_shared_allowed(str(candidate), root_real):
            out["gaps"].append({"code": "symlink_escape", "path": loc, "target": real})
            continue
        member = add_extra(Path(real), "weights", rel_name)
        if member is None:
            continue
        manifest_paths[loc] = {"size": member["size"], "digest": member["digest"]}
        external_files[loc] = real
    result = first
    if manifest_paths:
        try:
            result = onnx_inspect.inspect_path(
                resolved,
                {"manifest_paths": manifest_paths, "external_files": external_files},
            )
        except Exception as ex:
            out["gaps"].append({"code": "onnx_inspect_error", "path": rel, "reason": str(ex)[:200]})
            return out
    out["gaps"].extend(dict(g, path=rel) for g in result.get("gaps", []))
    return out


def _inspect_weight_file(
    fmt: str,
    rel: str,
    resolved: Path,
    size: int,
    stat_tuple: tuple[int, ...],
    root_real: str,
    add_extra: Callable[..., dict[str, Any] | None],
    *,
    logical_dir: Path | None = None,
) -> dict[str, Any]:
    if fmt == "safetensors":
        return _check_safetensors(resolved, rel, size, stat_tuple)
    if fmt == "gguf":
        return _check_gguf(resolved, rel, size)
    if fmt == "onnx":
        return _check_onnx(resolved, rel, root_real, add_extra, logical_dir=logical_dir)
    ext = Path(rel).suffix.lower()
    out: dict[str, Any] = {
        "gaps": [],
        "findings": [],
        "coverage": "opaque",
        "opaque": False,
        "split": None,
    }
    if fmt == "keras":
        out["coverage"] = "header"
        try:
            res = keras_inspect.inspect_path(resolved)
        except Exception as ex:
            out["gaps"].append(
                {"code": "keras_inspect_error", "path": rel, "reason": str(ex)[:200]}
            )
            return out
        out["gaps"].extend(dict(g, path=rel) for g in res.get("gaps", []))
        return out
    if ext in _HDF5_EXT:
        out["coverage"] = "sampled"
        out["opaque"] = True
        try:
            res = hdf5_inspect.inspect_path(resolved)
        except Exception as ex:
            out["gaps"].append({"code": "hdf5_inspect_error", "path": rel, "reason": str(ex)[:200]})
            return out
        out["gaps"].extend(dict(g, path=rel) for g in res.get("gaps", []))
        return out
    if fmt == "opaque" and ext in _PICKLE_CAPABLE:
        out["opaque"] = True
        return out
    out["gaps"].append({"code": "structure_not_inspected", "path": rel, "format": fmt})
    return out


def _walk_candidates(
    target_dir: Path,
    root_real: str,
    gaps: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    candidates: list[dict[str, Any]] = []
    visited: set[str] = set()

    def walk(directory: Path, prefix: str, depth: int) -> None:
        if depth > MAX_WALK_DEPTH:
            gaps.append({"code": "depth_limit", "path": prefix or "."})
            return
        try:
            entries = sorted(os.scandir(directory), key=lambda e: e.name)
        except OSError as ex:
            gaps.append(
                {
                    "code": "unreadable_directory",
                    "path": prefix or ".",
                    "reason": f"{type(ex).__name__}: {ex}",
                }
            )
            return
        for entry in entries:
            rel = f"{prefix}/{entry.name}" if prefix else entry.name
            rel = rel.replace(os.sep, "/")
            try:
                lst = entry.stat(follow_symlinks=False)
            except OSError as ex:
                gaps.append(
                    {"code": "unreadable", "path": rel, "reason": f"{type(ex).__name__}: {ex}"}
                )
                continue
            if stat_module.S_ISLNK(lst.st_mode):
                real = os.path.realpath(entry.path)
                if not _inside_real(real, root_real) and not _hf_shared_allowed(
                    entry.path, root_real
                ):
                    try:
                        target = os.readlink(entry.path)
                    except OSError:
                        target = real
                    gaps.append({"code": "symlink_escape", "path": rel, "target": target})
                    continue
                try:
                    st = os.stat(entry.path)
                except OSError as ex:
                    gaps.append(
                        {
                            "code": "unreadable",
                            "path": rel,
                            "reason": f"{type(ex).__name__}: {ex}",
                        }
                    )
                    continue
                if stat_module.S_ISDIR(st.st_mode):
                    if real in visited:
                        continue
                    visited.add(real)
                    walk(Path(entry.path), rel, depth + 1)
                elif stat_module.S_ISREG(st.st_mode):
                    resolved = Path(real)
                    info = _classify(rel, resolved, int(st.st_size))
                    candidates.append(
                        {"rel": rel, "resolved": resolved, "size": int(st.st_size), **info}
                    )
                continue
            if stat_module.S_ISDIR(lst.st_mode):
                if entry.name == ".git":
                    continue
                real = os.path.realpath(entry.path)
                if real in visited:
                    continue
                visited.add(real)
                walk(Path(entry.path), rel, depth + 1)
                continue
            if stat_module.S_ISREG(lst.st_mode):
                resolved = Path(entry.path)
                info = _classify(rel, resolved, int(lst.st_size))
                candidates.append(
                    {"rel": rel, "resolved": resolved, "size": int(lst.st_size), **info}
                )

    walk(target_dir, "", 0)
    return candidates


def _inspect_candidates(
    *,
    candidates: list[dict[str, Any]],
    locator: str,
    root: Path,
    root_real: str,
    rel_base: Path,
    root_kind: str,
    single_file: bool,
    max_files: int,
    max_bytes: int,
    reuse_members: Iterable[Mapping[str, Any]] | None,
    allow_stat_cache: bool,
    loader: str | None,
    repo: str | None,
    commit: str | None,
    hf_model_dir: Path | None,
    logical_dir: Path | None = None,
) -> dict[str, Any]:
    gaps: list[dict[str, Any]] = []
    findings: list[dict[str, Any]] = []
    candidates = sorted(candidates, key=lambda c: c["rel"])
    if len(candidates) > max_files:
        gaps.append(
            {
                "code": "cap_exceeded",
                "limit": "files",
                "max": int(max_files),
                "seen": len(candidates),
            }
        )
        candidates = candidates[:max_files]

    reuse_map: dict[str, Mapping[str, Any]] = {}
    for m in reuse_members or []:
        if isinstance(m, Mapping) and isinstance(m.get("path"), str):
            reuse_map[m["path"]] = m

    files: list[dict[str, Any]] = []
    files_by_path: dict[str, dict[str, Any]] = {}
    resolved_by_path: dict[str, Path] = {}
    custom_code: set[str] = set()
    total_bytes = 0
    sources: set[str] = set()
    opaque_present = False
    coverage_labels: list[str] = []
    payload_limits: list[str] = []
    weight_formats: list[str] = []
    split_info: dict[str, tuple[int, int]] = {}
    uninspected_gaps: list[dict[str, Any]] = []

    def add_extra(
        resolved_path: Path, role: str, rel_name: str | None = None
    ) -> dict[str, Any] | None:
        nonlocal total_bytes
        if rel_name is not None:
            rel = rel_name
        else:
            try:
                rel = os.path.relpath(str(resolved_path), str(rel_base)).replace(os.sep, "/")
            except ValueError:
                rel = resolved_path.name
            if rel.startswith("../") or rel == "..":
                # The target path may go through a symlinked parent; resolve both sides so
                # sub/w.safetensors cannot collapse to w.safetensors and collide with a root file.
                try:
                    rel2 = os.path.relpath(
                        str(os.path.realpath(resolved_path)), str(os.path.realpath(rel_base))
                    ).replace(os.sep, "/")
                except ValueError:
                    rel2 = ""
                rel = (
                    rel2
                    if rel2 and not rel2.startswith("../") and rel2 != ".."
                    else resolved_path.name
                )
        if rel in files_by_path:
            return files_by_path[rel]
        try:
            st = os.stat(resolved_path)
        except OSError as ex:
            gaps.append({"code": "unreadable", "path": rel, "reason": f"{type(ex).__name__}: {ex}"})
            return None
        if not stat_module.S_ISREG(st.st_mode):
            return None
        if total_bytes + int(st.st_size) > max_bytes:
            gaps.append(
                {
                    "code": "cap_exceeded",
                    "limit": "bytes",
                    "max_bytes": int(max_bytes),
                    "seen": total_bytes,
                }
            )
            return None
        result = _hash_candidate(resolved_path, rel, reuse_map.get(rel), allow_stat_cache)
        if not result.get("ok"):
            gaps.extend(result.get("gaps", []))
            return None
        total_bytes += int(result["size"])
        sources.add(str(result.get("source") or "full"))
        member = {
            "path": rel,
            "digest": result["digest"],
            "size": int(result["size"]),
            "role": role,
            "stat": result["stat"],
        }
        files.append(member)
        files_by_path[rel] = member
        resolved_by_path[rel] = resolved_path
        return member

    for cand in candidates:
        rel = cand["rel"]
        already = rel in files_by_path
        if not already:
            if total_bytes + int(cand["size"]) > max_bytes:
                gaps.append(
                    {
                        "code": "cap_exceeded",
                        "limit": "bytes",
                        "max_bytes": int(max_bytes),
                        "seen": total_bytes,
                    }
                )
                break
            result = _hash_candidate(cand["resolved"], rel, reuse_map.get(rel), allow_stat_cache)
            if not result.get("ok"):
                gaps.extend(result.get("gaps", []))
                if Path(rel).name in modelmeta.MODEL_CONFIG_FILES:
                    gaps.append(
                        {
                            "code": "config_unreadable",
                            "path": rel,
                            "reason": "config file could not be hashed/read",
                        }
                    )
                continue
            total_bytes += int(result["size"])
            sources.add(str(result.get("source") or "full"))
            member = {
                "path": rel,
                "digest": result["digest"],
                "size": int(result["size"]),
                "role": cand["role"],
                "stat": result["stat"],
            }
            files.append(member)
            files_by_path[rel] = member
            resolved_by_path[rel] = cand["resolved"]
            if cand["uninspected"]:
                uninspected_gaps.append(
                    {"code": "uninspected_file", "path": rel, "size": member["size"]}
                )
            head = result.get("head") or b""
        else:
            # The member was already added as ONNX external data. Reuse its digest and
            # still inspect it when it is itself a weight or code file: a decoy ONNX file
            # must not switch off inspection of another weight.
            member = files_by_path[rel]
            resolved_by_path.setdefault(rel, cand["resolved"])
            if cand["role"] == "companion":
                if cand["uninspected"]:
                    # Large unrecognized companions (including ONNX external data) stay a
                    # fail-closed gap: raw bytes cannot be proven free of a pickle, archive
                    # or executable without inspecting them.
                    uninspected_gaps.append(
                        {"code": "uninspected_file", "path": rel, "size": int(member["size"])}
                    )
                continue
            try:
                with open(cand["resolved"], "rb") as fh:
                    head = fh.read(1024)
            except OSError:
                head = b""
        if head and modelmeta.lfs_pointer(head):
            gaps.append({"code": "lfs_pointer", "path": rel})
            continue
        if cand["role"] == "code":
            custom_code.add(rel)
            continue
        if cand["role"] != "weights":
            continue
        fmt = str(cand["fmt"] or "unknown")
        weight_formats.append(fmt)
        stat_tuple = tuple(member["stat"][k] for k in STAT_KEYS)
        logical_base = logical_dir if logical_dir is not None else rel_base
        info = _inspect_weight_file(
            fmt,
            rel,
            cand["resolved"],
            int(member["size"]),
            stat_tuple,
            root_real,
            add_extra,
            logical_dir=logical_base / Path(rel).parent,
        )
        gaps.extend(info.get("gaps", []))
        findings.extend(info.get("findings", []))
        payload_limits.extend(str(x) for x in (info.get("payload_limits") or []))
        coverage_labels.append(str(info.get("coverage") or "opaque"))
        if info.get("opaque"):
            opaque_present = True
        split = info.get("split")
        if split is not None:
            split_info[rel] = split

    gaps.extend(uninspected_gaps)

    # Config files: auto_map, read/parse gaps and sidecar chat templates
    rel_set = set(files_by_path)
    for rel in sorted(rel_set):
        name = Path(rel).name
        suffix = Path(rel).suffix.lower()
        is_config = name in modelmeta.MODEL_CONFIG_FILES
        is_template_text = suffix in (".jinja", ".j2")
        is_template_json = name.lower() in ("chat_template.json", "chat_templates.json")
        is_json = suffix == ".json"
        if not (is_config or is_template_text or is_json):
            continue
        resolved = resolved_by_path.get(rel)
        if resolved is None:
            continue
        member_size = int(files_by_path[rel].get("size") or 0)
        if is_config and member_size > 4 * 1024 * 1024:
            gaps.append({"code": "config_oversized", "path": rel, "size": member_size})
            continue
        if (is_template_text or is_template_json) and member_size > 4 * 1024 * 1024:
            gaps.append({"code": "template_oversized", "path": rel, "size": member_size})
            continue
        try:
            with open(resolved, "rb") as fh:
                raw = fh.read(4 * 1024 * 1024)
        except OSError as ex:
            if is_config or is_template_json:
                gaps.append(
                    {
                        "code": "config_unreadable" if is_config else "template_unreadable",
                        "path": rel,
                        "reason": f"{type(ex).__name__}: {ex}",
                    }
                )
            continue
        if is_template_text:
            text = raw.decode("utf-8", "replace")
            try:
                from .rules import agent as agent_rules

                rule_raw: list[dict[str, Any]] = []
                # Pass the logical relative path: in a Hugging Face snapshot the file is a
                # symlink into blobs/<etag> with no suffix, which would skip the check.
                agent_rules.check_chat_template(Path("."), Path(rel), text, rule_raw)
                findings.extend(_map_rule_findings(rule_raw, rel))
            except Exception as ex:
                gaps.append(
                    {
                        "code": "template_check_failed",
                        "path": rel,
                        "reason": f"{type(ex).__name__}: {ex}"[:200],
                    }
                )
            continue
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError:
            if is_config or is_template_json:
                gaps.append(
                    {
                        "code": "config_unreadable" if is_config else "template_unreadable",
                        "path": rel,
                        "reason": "invalid UTF-8",
                    }
                )
            continue
        try:
            data = json.loads(text)
        except ValueError as ex:
            if is_config or is_template_json:
                gaps.append(
                    {
                        "code": "config_unreadable" if is_config else "template_unreadable",
                        "path": rel,
                        "reason": f"invalid JSON: {ex}"[:200],
                    }
                )
            continue
        if is_config:
            if not isinstance(data, dict):
                gaps.append(
                    {
                        "code": "config_unreadable",
                        "path": rel,
                        "reason": "config is not a JSON object",
                    }
                )
                continue
            for target, paths in modelmeta.auto_map_paths(data):
                matched = False
                for p in paths:
                    if p in rel_set:
                        custom_code.add(p)
                        matched = True
                if not matched:
                    custom_code.add(f"{rel}#auto_map={target}")
        # Normalize through json.dumps so escaped keys (e.g. "chat_\u0074emplate") are
        # checked, and template-only JSON files (chat_template.json) are covered too.
        normalized = json.dumps(data, ensure_ascii=False)
        if "chat_template" in normalized:
            try:
                from .rules import agent as agent_rules

                rule_raw = []
                agent_rules.check_chat_template(Path("."), Path(rel), normalized, rule_raw)
                findings.extend(_map_rule_findings(rule_raw, rel))
            except Exception as ex:
                gaps.append(
                    {
                        "code": "template_check_failed",
                        "path": rel,
                        "reason": f"{type(ex).__name__}: {ex}"[:200],
                    }
                )

    # Safetensors shard index reconciliation (shard paths are relative to the index)
    safetensors_present = sorted(
        rel for rel in rel_set if Path(rel).suffix.lower() == ".safetensors"
    )
    index_files = sorted(rel for rel in rel_set if rel.lower().endswith(".safetensors.index.json"))
    bound_all: set[str] = set()
    for rel in index_files:
        resolved = resolved_by_path.get(rel)
        if resolved is None:
            continue
        try:
            with open(resolved, "rb") as fh:
                raw = fh.read(16 * 1024 * 1024)
            index_doc = json.loads(raw.decode("utf-8"))
        except (OSError, ValueError, UnicodeDecodeError):
            gaps.append({"code": "shard_index_invalid", "index": rel})
            continue
        weight_map = index_doc.get("weight_map") if isinstance(index_doc, Mapping) else None
        if not isinstance(weight_map, Mapping):
            gaps.append({"code": "shard_index_invalid", "index": rel})
            continue
        index_dir = posixpath.dirname(rel)
        bound_list: list[str] = []
        for raw_shard in sorted({str(v) for v in weight_map.values()}):
            joined = (
                posixpath.normpath(posixpath.join(index_dir, raw_shard))
                if index_dir
                else posixpath.normpath(raw_shard)
            )
            if joined.startswith("../") or joined == ".." or joined.startswith("/"):
                gaps.append({"code": "shard_index_invalid", "index": rel, "shard": raw_shard})
                continue
            bound_list.append(joined)
        bound = sorted(set(bound_list))
        bound_set = set(bound)
        bound_all.update(bound)
        present_set = set(safetensors_present)
        present_in_dir = [p for p in safetensors_present if posixpath.dirname(p) == index_dir]
        missing = [s for s in bound if s not in present_set]
        unexpected = [p for p in present_in_dir if p not in bound_set]
        if missing:
            gaps.append({"code": "shard_missing", "index": rel, "shards": missing})
        if unexpected:
            gaps.append({"code": "shard_unexpected", "index": rel, "shards": unexpected})
    st_group_members: dict[tuple[str, str, int], list[str]] = {}
    for rel in safetensors_present:
        base = Path(rel).name
        match = _SAFETENSORS_SHARD_RE.match(base)
        if not match:
            continue
        parent = posixpath.dirname(rel)
        st_group_members.setdefault(
            (parent, match.group("prefix"), int(match.group("total"))), []
        ).append(rel)
    if st_group_members:
        st_groups: dict[tuple[str, str, int], list[int]] = {}
        for group_key, rels in st_group_members.items():
            if any(r in bound_all for r in rels):
                continue
            numbers: list[int] = []
            for rel in rels:
                shard_match = _SAFETENSORS_SHARD_RE.match(Path(rel).name)
                if shard_match is not None:
                    numbers.append(int(shard_match.group("no")))
            st_groups[group_key] = numbers
        for (parent, prefix, total), numbers in sorted(st_groups.items()):
            expected = set(range(1, total + 1))
            present = set(numbers)
            missing = [
                f"{prefix}-{n:05d}-of-{total:05d}.safetensors" for n in sorted(expected - present)
            ]
            unexpected_numbers = sorted(n for n in present if n < 1 or n > total)
            if missing:
                gaps.append(
                    {
                        "code": "shard_missing",
                        "shards": [f"{parent}/{n}" if parent else n for n in missing],
                    }
                )
            if unexpected_numbers:
                gaps.append(
                    {"code": "shard_unexpected", "prefix": prefix, "shards": unexpected_numbers}
                )

    # GGUF shard filename and split.count/split.no reconciliation
    groups: dict[tuple[str, str, int], list[int]] = {}
    for rel in rel_set:
        base = Path(rel).name
        if not base.lower().endswith(".gguf"):
            continue
        match = _GGUF_SHARD_RE.match(base)
        if not match:
            continue
        parent = str(Path(rel).parent)
        groups.setdefault((parent, match.group("prefix"), int(match.group("total"))), []).append(
            int(match.group("no"))
        )
    for (parent, prefix, total), numbers in sorted(groups.items()):
        expected = set(range(1, total + 1))
        present = set(numbers)
        missing = [f"{prefix}-{n:05d}-of-{total:05d}.gguf" for n in sorted(expected - present)]
        unexpected_numbers = sorted(n for n in present if n < 1 or n > total)
        if missing:
            gaps.append(
                {
                    "code": "shard_missing",
                    "shards": [f"{parent}/{n}" if parent != "." else n for n in missing],
                }
            )
        if unexpected_numbers:
            gaps.append(
                {"code": "shard_unexpected", "prefix": prefix, "shards": unexpected_numbers}
            )
    for rel, (split_no, split_count) in sorted(split_info.items()):
        if split_count <= 0 or not (0 <= split_no < split_count):
            gaps.append(
                {
                    "code": "shard_index_invalid",
                    "path": rel,
                    "split_no": split_no,
                    "split_count": split_count,
                }
            )
    if split_info:
        by_dir_count: dict[tuple[str, int], set[int]] = {}
        for rel, (split_no, split_count) in split_info.items():
            by_dir_count.setdefault((str(Path(rel).parent), split_count), set()).add(split_no)
        for (parent, split_count), seen in sorted(by_dir_count.items()):
            missing_no = sorted(set(range(split_count)) - seen)
            if missing_no and not any(
                g.get("code") == "shard_missing" and g.get("index") for g in gaps
            ):
                gaps.append(
                    {
                        "code": "shard_missing",
                        "split_count": split_count,
                        "missing_split_no": missing_no,
                        "directory": parent,
                    }
                )

    files.sort(key=lambda f: f["path"])
    if single_file and len(files) <= 1:
        digest_kind = "file"
        digest = files[0]["digest"] if len(files) == 1 else ""
    else:
        digest_kind = "weight-set"
        entries = [[m["path"], str(m["digest"]).split(":", 1)[-1], int(m["size"])] for m in files]
        digest = "sha256:" + hashlib.sha256(canonical_json_bytes(entries)).hexdigest()

    if not weight_formats and not single_file:
        gaps.append({"code": "no_weight_files"})
    fmt_set = sorted(set(weight_formats))
    format_name = fmt_set[0] if len(fmt_set) == 1 else "unknown"
    if loader:
        loader_norm = str(loader).strip().lower()
        expected_format = {
            "safetensors": "safetensors",
            "gguf": "gguf",
            "onnx": "onnx",
            "keras": "keras",
            "savedmodel": "opaque",
        }.get(loader_norm, loader_norm)
        if format_name != expected_format:
            gaps.append({"code": "loader_mismatch", "loader": loader_norm, "format": format_name})

    dedup_findings: list[dict[str, Any]] = []
    seen_findings: set[str] = set()
    for f in findings:
        finding_key = json.dumps(f, sort_keys=True, default=str)
        if finding_key in seen_findings:
            continue
        seen_findings.add(finding_key)
        dedup_findings.append(f)
    findings = dedup_findings

    rank = {"opaque": 0, "header": 1, "sampled": 2, "full": 3}
    coverage_label = (
        min(coverage_labels, key=lambda c: rank.get(c, 0)) if coverage_labels else "opaque"
    )
    incomplete = any(str(g.get("code") or "") not in _REVIEW_GAP_CODES for g in gaps)
    severe = [f for f in findings if str(f.get("severity")) in ("high", "critical")]
    medium_findings = [f for f in findings if str(f.get("severity")) == "medium"]
    review_gaps = [g for g in gaps if str(g.get("code") or "") in _REVIEW_GAP_CODES]
    if severe:
        verdict, outcome = "RED", "BLOCK"
    elif incomplete:
        verdict, outcome = "YELLOW", "INSUFFICIENT"
    elif custom_code or opaque_present or review_gaps or medium_findings:
        verdict, outcome = "YELLOW", "REVIEW"
    else:
        verdict, outcome = "GREEN", "ALLOW"
    complete = not incomplete
    reason_set: set[str] = set()
    for g in gaps:
        code = str(g.get("code") or "")
        if code:
            reason_set.add(code)
    for f in findings:
        code = str(f.get("code") or f.get("rule") or "")
        if code:
            reason_set.add(code)
    if custom_code:
        reason_set.add("custom_code")
    if opaque_present:
        reason_set.add("opaque_format")
    reasons = sorted(reason_set)

    gaps_sorted = sorted(gaps, key=lambda g: json.dumps(g, sort_keys=True, default=str))
    findings_sorted = sorted(findings, key=lambda f: json.dumps(f, sort_keys=True, default=str))
    refs = _read_refs(hf_model_dir)
    claims: dict[str, Any] = {
        "repo": repo or "",
        "commit": commit or "",
        "root_kind": root_kind,
        "files": [m["path"] for m in files],
    }
    if refs:
        claims["refs"] = refs
        if commit:
            matched_refs = sorted(name for name, sha in refs.items() if sha == commit)
            if matched_refs:
                claims["ref"] = matched_refs[0]
    coverage: dict[str, Any] = {
        "format": format_name,
        "coverage": coverage_label,
        "files": len(files),
        "bytes": total_bytes,
        "weights": sum(1 for m in files if m["role"] == "weights"),
        "companions": sum(1 for m in files if m["role"] == "companion"),
        "code": sum(1 for m in files if m["role"] == "code"),
    }
    if loader:
        coverage["loader"] = loader
    if payload_limits:
        coverage["payload_limits"] = sorted(set(payload_limits))[:20]
    out_files = [
        {
            "path": m["path"],
            "digest": m["digest"],
            "size": m["size"],
            "role": m["role"],
            "stat": m["stat"],
        }
        for m in files
    ]
    digest_source = "stat_cache" if files and sources == {"stat_cache"} else "full"
    return {
        "locator": locator,
        "digest": digest,
        "digest_kind": digest_kind,
        "digest_source": digest_source,
        "format": format_name,
        "verdict": verdict,
        "outcome": outcome,
        "complete": complete,
        "reasons": reasons,
        "gaps": gaps_sorted,
        "findings": findings_sorted,
        "coverage": coverage,
        "claims": claims,
        "custom_code": sorted(custom_code),
        "files": out_files,
    }


def _empty_result(locator: str, *, digest_kind: str, gap: dict[str, Any]) -> dict[str, Any]:
    return {
        "locator": locator,
        "digest": "",
        "digest_kind": digest_kind,
        "digest_source": "full",
        "format": "unknown",
        "verdict": "YELLOW",
        "outcome": "INSUFFICIENT",
        "complete": False,
        "reasons": [str(gap.get("code") or "missing_path")],
        "gaps": [gap],
        "findings": [],
        "coverage": {"format": "unknown", "coverage": "opaque", "files": 0, "bytes": 0},
        "claims": {"repo": "", "commit": "", "root_kind": "local", "files": []},
        "custom_code": [],
        "files": [],
    }


def inspect_weight_target(
    path: str | Path,
    *,
    loader: str | None = None,
    max_files: int = DEFAULT_MAX_WEIGHT_FILES,
    max_bytes: int = DEFAULT_MAX_WEIGHT_BYTES,
    reuse_members: Iterable[Mapping[str, Any]] | None = None,
    allow_stat_cache: bool = False,
    now: float | None = None,
) -> dict[str, Any]:
    """Inspect a weight file or model directory; see module docstring and contract."""
    del now  # output carries no wall-clock fields
    raw = os.path.abspath(os.path.expanduser(str(path)))
    target = Path(raw)
    is_dir = target.is_dir()
    locator = raw
    if not target.exists() and not target.is_symlink():
        return _empty_result(
            locator,
            digest_kind="weight-set" if is_dir else "file",
            gap={"code": "missing_path", "path": locator},
        )
    if is_dir:
        hf_model_dir, repo, commit = _hf_layout(target)
        root = hf_model_dir if hf_model_dir is not None else target
        root_real = os.path.realpath(root)
        gaps: list[dict[str, Any]] = []
        candidates = _walk_candidates(target, root_real, gaps)
        result = _inspect_candidates(
            candidates=candidates,
            locator=locator,
            root=root,
            root_real=root_real,
            rel_base=target,
            root_kind="hf" if hf_model_dir is not None else "local",
            single_file=False,
            max_files=int(max_files),
            max_bytes=int(max_bytes),
            reuse_members=reuse_members,
            allow_stat_cache=allow_stat_cache,
            loader=loader,
            repo=repo,
            commit=commit,
            hf_model_dir=hf_model_dir,
            logical_dir=target,
        )
        if gaps:
            merged = list(result["gaps"]) + gaps
            result["gaps"] = sorted(
                merged, key=lambda g: json.dumps(g, sort_keys=True, default=str)
            )
            # Recompute completeness/verdict if the walk added gaps.
            codes = {str(g.get("code") or "") for g in result["gaps"]}
            reasons = set(result["reasons"]) | {c for c in codes if c}
            result["reasons"] = sorted(reasons)
            incomplete = any(c not in _REVIEW_GAP_CODES for c in codes)
            severe = any(str(f.get("severity")) in ("high", "critical") for f in result["findings"])
            if severe:
                result["verdict"], result["outcome"] = "RED", "BLOCK"
            elif incomplete:
                result["verdict"], result["outcome"] = "YELLOW", "INSUFFICIENT"
                result["complete"] = False
            elif (
                result["custom_code"]
                or any(c in _REVIEW_GAP_CODES for c in codes)
                or "opaque_format" in reasons
                or any(str(f.get("severity")) == "medium" for f in result["findings"])
            ):
                result["verdict"], result["outcome"] = "YELLOW", "REVIEW"
            else:
                result["verdict"], result["outcome"] = "GREEN", "ALLOW"
        return result

    # Single file target (may be a symlink, e.g. inside an HF snapshot directory).
    hf_model_dir, repo, commit = _hf_layout(target)
    root = hf_model_dir if hf_model_dir is not None else target.parent
    root_real = os.path.realpath(root)
    gaps = []
    resolved = target
    if target.is_symlink():
        real = os.path.realpath(target)
        if not _inside_real(real, root_real) and not _hf_shared_allowed(str(target), root_real):
            try:
                target_link = os.readlink(target)
            except OSError:
                target_link = real
            return _empty_result(
                locator,
                digest_kind="file",
                gap={"code": "symlink_escape", "path": target.name, "target": target_link},
            )
        resolved = Path(real)
    try:
        st = os.stat(resolved)
    except OSError as ex:
        return _empty_result(
            locator,
            digest_kind="file",
            gap={"code": "unreadable", "path": target.name, "reason": f"{type(ex).__name__}: {ex}"},
        )
    fmt = _format_for_name(target.name) or _sniff_format(resolved)
    role = "weights"
    if fmt is None:
        fmt = "unknown"
    cand = {
        "rel": target.name,
        "resolved": resolved,
        "size": int(st.st_size),
        "fmt": fmt,
        "role": role,
        "uninspected": False,
    }
    return _inspect_candidates(
        candidates=[cand],
        locator=locator,
        root=root,
        root_real=root_real,
        rel_base=resolved.parent,
        root_kind="hf" if hf_model_dir is not None else "local",
        single_file=True,
        max_files=int(max_files),
        max_bytes=int(max_bytes),
        reuse_members=reuse_members,
        allow_stat_cache=allow_stat_cache,
        loader=loader,
        repo=repo,
        commit=commit,
        hf_model_dir=hf_model_dir,
        logical_dir=target.parent,
    )


def inspect_weight_group(
    paths: Sequence[str | Path],
    *,
    locator: str,
    root: str | Path,
    root_kind: str = "ollama",
    max_files: int = DEFAULT_MAX_WEIGHT_FILES,
    max_bytes: int = DEFAULT_MAX_WEIGHT_BYTES,
    reuse_members: Iterable[Mapping[str, Any]] | None = None,
    allow_stat_cache: bool = False,
    now: float | None = None,
) -> dict[str, Any]:
    """Inspect an explicit set of files (e.g. Ollama blobs) as one weight-set observation."""
    del now
    root_path = Path(os.path.abspath(os.path.expanduser(str(root))))
    root_real = os.path.realpath(root_path)
    gaps: list[dict[str, Any]] = []
    candidates: list[dict[str, Any]] = []
    seen_rel: set[str] = set()
    for raw in sorted(str(p) for p in paths):
        resolved = Path(os.path.abspath(os.path.expanduser(raw)))
        try:
            rel = os.path.relpath(str(resolved), str(root_path)).replace(os.sep, "/")
        except ValueError:
            rel = resolved.name
        if rel.startswith("../") or rel == "..":
            rel = resolved.name
        if rel in seen_rel:
            continue
        seen_rel.add(rel)
        if resolved.is_symlink() and not _inside_real(os.path.realpath(resolved), root_real):
            gaps.append({"code": "symlink_escape", "path": rel})
            continue
        if resolved.is_symlink():
            resolved = Path(os.path.realpath(resolved))
        try:
            st = os.stat(resolved)
        except OSError as ex:
            gaps.append({"code": "unreadable", "path": rel, "reason": f"{type(ex).__name__}: {ex}"})
            continue
        if not stat_module.S_ISREG(st.st_mode):
            continue
        info = _classify(rel, resolved, int(st.st_size))
        candidates.append({"rel": rel, "resolved": resolved, "size": int(st.st_size), **info})
    result = _inspect_candidates(
        candidates=candidates,
        locator=locator,
        root=root_path,
        root_real=root_real,
        rel_base=root_path,
        root_kind=root_kind,
        single_file=False,
        max_files=int(max_files),
        max_bytes=int(max_bytes),
        reuse_members=reuse_members,
        allow_stat_cache=allow_stat_cache,
        loader=None,
        repo=None,
        commit=None,
        hf_model_dir=None,
    )
    if gaps:
        result["gaps"] = sorted(
            list(result["gaps"]) + gaps,
            key=lambda g: json.dumps(g, sort_keys=True, default=str),
        )
        codes = {str(g.get("code") or "") for g in result["gaps"]}
        result["reasons"] = sorted(set(result["reasons"]) | {c for c in codes if c})
        severe = any(str(f.get("severity")) in ("high", "critical") for f in result["findings"])
        incomplete = any(c not in _REVIEW_GAP_CODES for c in codes)
        reasons_set = set(result["reasons"])
        if severe:
            result["verdict"], result["outcome"] = "RED", "BLOCK"
        elif incomplete:
            result["verdict"], result["outcome"] = "YELLOW", "INSUFFICIENT"
            result["complete"] = False
        elif (
            result.get("custom_code")
            or any(c in _REVIEW_GAP_CODES for c in codes)
            or "opaque_format" in reasons_set
            or any(str(f.get("severity")) == "medium" for f in result["findings"])
        ):
            result["verdict"], result["outcome"] = "YELLOW", "REVIEW"
    return result


__all__ = ["inspect_weight_group", "inspect_weight_target"]

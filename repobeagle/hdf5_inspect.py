"""Legacy HDF5 metadata, group, callable config and link inspection (T14b).

The stdlib path validates the HDF5 superblock and performs a bounded metadata
string scan without following external links or running dynamic filters. Deeper
group/dataset traversal requires the restricted optional HDF5 worker; when it is
unavailable the adapter is reported unavailable individually instead of claiming
full inspection.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from pathlib import Path
from typing import Any

HDF5_MAGIC = b"\x89HDF\r\n\x1a\n"
MAX_SCAN_BYTES = 4 * 1024 * 1024
MAX_STRINGS = 20_000
PRINTABLE_RE = re.compile(rb"[ -~]{4,512}")
CUSTOM_OBJECT_KEYS = (b"custom_objects", b"custom_object", b"registered_name", b"lambda")
EXTERNAL_MARKERS = (b"ExternalLink", b"ELINK", b"external_link")


def inspect_bytes(data: bytes, *, max_bytes: int = MAX_SCAN_BYTES) -> dict[str, Any]:
    gaps: list[dict[str, Any]] = []
    if len(data) < 16 or not data.startswith(HDF5_MAGIC):
        return {
            "ok": False,
            "format": "hdf5",
            "inspection_depth": "signature",
            "gaps": [{"code": "not_hdf5"}],
            "adapter_available": True,
        }
    superblock_version = data[8]
    if superblock_version > 3:
        gaps.append({"code": "unsupported_hdf5_superblock_version", "version": superblock_version})
    bounded = data[:max_bytes]
    strings: list[bytes] = []
    for m in PRINTABLE_RE.finditer(bounded):
        if len(strings) >= MAX_STRINGS:
            gaps.append({"code": "string_scan_limit", "limit": MAX_STRINGS})
            break
        strings.append(m.group(0))
    found_keys = []
    for key in (b"keras_version", b"model_config", b"training_config", b"custom_objects"):
        if any(key in s for s in strings):
            found_keys.append(key.decode())
    external_links = sorted(
        {m.decode("ascii", "replace") for m in EXTERNAL_MARKERS if m in bounded}
    )
    if external_links:
        gaps.append({"code": "hdf5_external_links", "markers": external_links})
    custom = [k.decode() for k in CUSTOM_OBJECT_KEYS if k in bounded]
    if custom:
        gaps.append({"code": "hdf5_custom_objects", "keys": custom})
    config_present = "model_config" in found_keys
    if not config_present:
        gaps.append({"code": "hdf5_model_config_missing"})
    # Legacy Keras HDF5: callable configuration is in model_config JSON when present.
    if config_present:
        idx = bounded.find(b"model_config")
        snippet = bounded[idx : idx + 4096].lower()
        if b"lambda" in snippet or b"function" in snippet:
            if not any(g["code"] == "hdf5_custom_objects" for g in gaps):
                gaps.append({"code": "hdf5_callable_configuration"})
    ok = not gaps
    return {
        "ok": ok,
        "format": "hdf5",
        "inspection_depth": "superblock+metadata-strings",
        "superblock_version": superblock_version,
        "metadata_keys": found_keys,
        "external_links": external_links,
        "custom_objects": custom,
        "data_only_guarantee": False if gaps else True,
        "adapter_available": True,
        "deeper_worker_required": True,
        "gaps": gaps,
    }


def inspect_path(path: str | Path, options: Mapping[str, Any] | None = None) -> dict[str, Any]:
    p = Path(path)
    try:
        if p.is_symlink() or not p.is_file():
            return {"ok": False, "format": "hdf5", "gaps": [{"code": "not_a_regular_file"}]}
        with open(p, "rb") as fh:
            data = fh.read(int((options or {}).get("max_bytes", MAX_SCAN_BYTES)))
    except OSError as ex:
        return {"ok": False, "format": "hdf5", "gaps": [{"code": "unreadable", "reason": str(ex)}]}
    return inspect_bytes(data)

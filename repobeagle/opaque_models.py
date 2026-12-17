"""Opaque model formats classified at their actual inspection depth (T14d).

TensorRT engines are identified by bounded provenance metadata only; never
instantiated. TFLite, Core ML, OpenVINO and remaining WEIGHT_EXT entries report
signature-only depth and cannot receive a data-only guarantee when internals are
unknown. Compatibility is derived from trusted metadata or reported unknown.
"""

from __future__ import annotations

import json
import re
from collections.abc import Mapping
from pathlib import Path
from typing import Any

OPAQUE_FORMATS = {
    ".tflite": "tflite",
    ".mlmodel": "coreml",
    ".mlpackage": "coreml",
    ".xml": "openvino",
    ".onnx": "onnx",
    ".plan": "tensorrt",
    ".engine": "tensorrt",
    ".ggml": "ggml",
    ".ot": "safetensors-other",
    ".npz": "numpy-zip",
}
TRT_STRINGS = re.compile(
    rb"TensorRT[ -]?[0-9][0-9A-Za-z._ -]{0,40}|[0-9]{2}\.[0-9]{1,2}\.[0-9]{1,3}\.[0-9]{1,3}"
)


def detect_opaque_format(path: str | Path, head: bytes = b"") -> str | None:
    name = str(path).lower()
    if name.endswith(".tflite") or (len(head) >= 8 and head[4:8] == b"TFL3"):
        return "tflite"
    if name.endswith((".mlmodel", ".mlpackage")):
        return "coreml"
    if name.endswith(".xml") and b"<net" in head[:4096]:
        return "openvino"
    for ext, fmt in OPAQUE_FORMATS.items():
        if name.endswith(ext):
            return fmt
    return None


def inspect_tensorrt(
    path: str | Path,
    *,
    head: bytes,
    trusted_metadata: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """TensorRT provenance and target compatibility from trusted metadata only."""
    gaps: list[dict[str, Any]] = []
    p = Path(path)
    strings = sorted(
        {m.group(0).decode("ascii", "replace") for m in TRT_STRINGS.finditer(head[:65536])}
    )
    meta: dict[str, Any] = dict(trusted_metadata or {})
    sidecar = p.with_suffix(p.suffix + ".metadata.json")
    if sidecar.is_file() and not sidecar.is_symlink():
        try:
            if sidecar.stat().st_size <= 64 * 1024:
                doc = json.loads(sidecar.read_text(encoding="utf-8"))
                if isinstance(doc, dict):
                    for k in (
                        "tensorrt_version",
                        "cuda_version",
                        "compute_capability",
                        "target_os",
                        "arch",
                    ):
                        if k in doc and k not in meta:
                            meta[k] = doc[k]
        except Exception:
            gaps.append({"code": "tensorrt_metadata_invalid"})
    if not strings and not meta.get("tensorrt_version"):
        gaps.append({"code": "tensorrt_provenance_unavailable"})
    if not meta.get("compute_capability") and not meta.get("target_os"):
        gaps.append({"code": "tensorrt_compatibility_unknown"})
    return {
        "ok": not gaps,
        "format": "tensorrt",
        "inspection_depth": "provenance-metadata",
        "opaque_engine": True,
        "data_only_guarantee": False,
        "detected_versions": strings[:10],
        "metadata": meta,
        "compatibility": {
            "known": bool(meta.get("compute_capability") or meta.get("target_os")),
            "compute_capability": meta.get("compute_capability"),
            "target_os": meta.get("target_os"),
            "arch": meta.get("arch"),
            "cuda_version": meta.get("cuda_version"),
            "tensorrt_version": meta.get("tensorrt_version") or (strings[0] if strings else None),
        },
        "gaps": gaps,
    }


def inspect_path(path: str | Path, options: Mapping[str, Any] | None = None) -> dict[str, Any]:
    opts = dict(options or {})
    p = Path(path)
    gaps: list[dict[str, Any]] = []
    try:
        if p.is_symlink() or not p.is_file():
            return {"ok": False, "format": "opaque", "gaps": [{"code": "not_a_regular_file"}]}
        with open(p, "rb") as fh:
            head = fh.read(65536)
        fmt = detect_opaque_format(p, head)
        if fmt == "tensorrt":
            return inspect_tensorrt(p, head=head, trusted_metadata=opts.get("trusted_metadata"))
        if fmt is None:
            return {
                "ok": False,
                "format": "unknown",
                "inspection_depth": "signature",
                "data_only_guarantee": False,
                "gaps": [{"code": "opaque_format_unknown"}],
            }
        if fmt == "tflite":
            if len(head) < 8 or head[4:8] != b"TFL3":
                gaps.append({"code": "tflite_magic_mismatch"})
            depth = "signature"
        elif fmt == "coreml":
            depth = "signature"
            if p.suffix.lower() == ".mlpackage" and p.is_dir():
                gaps.append({"code": "coreml_package_not_file"})
        elif fmt == "openvino":
            depth = "xml-header"
            if b"<net" not in head:
                gaps.append({"code": "openvino_header_missing"})
        else:
            depth = "signature"
        return {
            "ok": not gaps,
            "format": fmt,
            "inspection_depth": depth,
            "data_only_guarantee": False,
            "opaque_internals": True,
            "gaps": gaps
            + [
                {
                    "code": "opaque_internals_unavailable",
                    "reason": f"{fmt} internals are not parsed; no data-only guarantee",
                }
            ],
        }
    except OSError as ex:
        return {
            "ok": False,
            "format": "opaque",
            "gaps": [{"code": "unreadable", "reason": str(ex)}],
        }

"""Bounded schema-aware ONNX inspection without runtime libraries (T13).

Parses the protobuf wire format directly: model/opset versions, nested graphs,
functions, operators, custom domains, metadata, tensor declarations and external
data locations, sizes and offsets. External references resolve only through the
pinned manifest; paths outside the snapshot, missing files and unsupported
extensions are explicit gaps. No inference session, extension loading or network.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

MAX_BYTES = 64 * 1024 * 1024
MAX_FIELDS = 500_000
MAX_DEPTH = 32
MAX_STRING = 1_000_000
MAX_DIMS = 16
SUPPORTED_OPSET_MAX = 22
STANDARD_DOMAINS = frozenset(
    {"", "ai.onnx", "ai.onnx.ml", "ai.onnx.training", "ai.onnx.preview.training"}
)
SUPPORTED_EXTERNAL_EXT = frozenset({".bin", ".data", ".weights", ".raw", ".onnx"})


class OnnxError(ValueError):
    pass


@dataclass
class WireBudget:
    max_bytes: int = MAX_BYTES
    max_fields: int = MAX_FIELDS
    fields: int = 0

    def tick(self, n: int = 1) -> None:
        self.fields += n
        if self.fields > self.max_fields:
            raise OnnxError(f"field count exceeds {self.max_fields}")


def _varint(buf: bytes, off: int, end: int) -> tuple[int, int]:
    shift = 0
    value = 0
    for _ in range(10):
        if off >= end:
            raise OnnxError("truncated varint")
        b = buf[off]
        off += 1
        value |= (b & 0x7F) << shift
        if not (b & 0x80):
            return value, off
        shift += 7
    raise OnnxError("varint too long")


def _zigzag(value: int) -> int:
    return (value >> 1) ^ -(value & 1)


def _signed64(value: int) -> int:
    return value - (1 << 64) if value >= (1 << 63) else value


def _fields(buf: bytes, start: int, end: int, budget: WireBudget):
    """Yield (field_number, wire_type, value) for one message slice."""
    off = start
    while off < end:
        budget.tick()
        key, off = _varint(buf, off, end)
        field_no = key >> 3
        wire = key & 7
        if field_no == 0:
            raise OnnxError("invalid field number 0")
        val: int | bytes | tuple[int, int]
        if wire == 0:
            val, off = _varint(buf, off, end)
            yield field_no, wire, val
        elif wire == 1:
            if off + 8 > end:
                raise OnnxError("truncated fixed64")
            val = buf[off : off + 8]
            off += 8
            yield field_no, wire, val
        elif wire == 2:
            length, off = _varint(buf, off, end)
            if length > MAX_STRING and length > MAX_BYTES:
                raise OnnxError("length-delimited field too large")
            if off + length > end:
                raise OnnxError("truncated length-delimited field")
            val = (off, off + length)
            off += length
            yield field_no, wire, val
        elif wire == 5:
            if off + 4 > end:
                raise OnnxError("truncated fixed32")
            val = buf[off : off + 4]
            off += 4
            yield field_no, wire, val
        else:
            raise OnnxError(f"unsupported wire type {wire}")


def _text(buf: bytes, span: tuple[int, int]) -> str:
    s, e = span
    if e - s > MAX_STRING:
        raise OnnxError("string exceeds bound")
    return buf[s:e].decode("utf-8", "replace")


def _packed_varints(buf: bytes, span: tuple[int, int]) -> list[int]:
    s, e = span
    out = []
    off = s
    while off < e:
        val, off = _varint(buf, off, e)
        out.append(val)
        if len(out) > MAX_FIELDS:
            raise OnnxError("packed field exceeds bound")
    return out


def _string_entry(buf: bytes, span: tuple[int, int], budget: WireBudget) -> dict[str, str]:
    out = {"key": "", "value": ""}
    for fno, wire, val in _fields(buf, span[0], span[1], budget):
        if wire == 2 and fno in (1, 2):
            out["key" if fno == 1 else "value"] = _text(buf, val)
    return out


def _opset(buf: bytes, span: tuple[int, int], budget: WireBudget) -> dict[str, Any]:
    out: dict[str, Any] = {"domain": "", "version": 0}
    for fno, wire, val in _fields(buf, span[0], span[1], budget):
        if fno == 1 and wire == 2:
            out["domain"] = _text(buf, val)
        elif fno == 2 and wire == 0:
            out["version"] = val
    return out


def _tensor(buf: bytes, span: tuple[int, int], budget: WireBudget) -> dict[str, Any]:
    out: dict[str, Any] = {
        "name": "",
        "dims": [],
        "data_type": 0,
        "data_location": 0,
        "external_data": [],
        "raw_data_bytes": 0,
        "has_data": False,
    }
    for fno, wire, val in _fields(buf, span[0], span[1], budget):
        if fno == 1:
            if wire == 0:
                out["dims"].append(_signed64(val))
            elif wire == 2:
                out["dims"].extend(_signed64(v) for v in _packed_varints(buf, val))
            if len(out["dims"]) > MAX_DIMS:
                raise OnnxError("tensor rank exceeds bound")
        elif fno == 2 and wire == 0:
            out["data_type"] = val
        elif fno == 8 and wire == 2:
            out["name"] = _text(buf, val)
        elif fno == 9 and wire == 2:
            out["raw_data_bytes"] = val[1] - val[0]
            out["has_data"] = True
        elif fno in (4, 5, 6, 7) and wire == 2:
            out["has_data"] = True
        elif fno == 13 and wire == 2:
            out["external_data"].append(_string_entry(buf, val, budget))
        elif fno == 14 and wire == 0:
            out["data_location"] = val
    return out


def _value_info(buf: bytes, span: tuple[int, int], budget: WireBudget) -> dict[str, Any]:
    out: dict[str, Any] = {"name": "", "elem_type": None, "shape": [], "dynamic_shape": []}
    for fno, wire, val in _fields(buf, span[0], span[1], budget):
        if fno == 1 and wire == 2:
            out["name"] = _text(buf, val)
        elif fno == 2 and wire == 2:
            # TypeProto
            for tno, twire, tval in _fields(buf, val[0], val[1], budget):
                if tno == 1 and twire == 2:  # tensor_type
                    for xno, xwire, xval in _fields(buf, tval[0], tval[1], budget):
                        if xno == 1 and xwire == 0:
                            out["elem_type"] = xval
                        elif xno == 2 and xwire == 2:  # shape
                            for dno, dwire, dval in _fields(buf, xval[0], xval[1], budget):
                                if dno == 1 and dwire == 2:
                                    dim_val = None
                                    dim_param = None
                                    for vno, vwire, vval in _fields(buf, dval[0], dval[1], budget):
                                        if vno == 1 and vwire == 0:
                                            dim_val = _signed64(vval)
                                        elif vno == 2 and vwire == 2:
                                            dim_param = _text(buf, vval)
                                    if dim_val is not None:
                                        out["shape"].append(dim_val)
                                    else:
                                        out["shape"].append(None)
                                        out["dynamic_shape"].append(dim_param or "?")
    return out


def _attribute(buf: bytes, span: tuple[int, int], budget: WireBudget, depth: int) -> dict[str, Any]:
    out: dict[str, Any] = {
        "name": "",
        "type": None,
        "graph": None,
        "graphs": [],
        "ints": [],
        "strings": [],
    }
    for fno, wire, val in _fields(buf, span[0], span[1], budget):
        if fno == 1 and wire == 2:
            out["name"] = _text(buf, val)
        elif fno == 20 and wire == 0:
            out["type"] = val
        elif fno == 6 and wire == 2:
            out["graph"] = _graph(buf, val, budget, depth + 1)
        elif fno == 11 and wire == 2:
            out["graphs"].append(_graph(buf, val, budget, depth + 1))
        elif fno == 8 and wire == 0:
            out["ints"].append(_signed64(val))
        elif fno == 8 and wire == 2:
            out["ints"].extend(_signed64(v) for v in _packed_varints(buf, val))
        elif fno == 9 and wire == 2:
            out["strings"].append(_text(buf, val))
    return out


def _node(buf: bytes, span: tuple[int, int], budget: WireBudget, depth: int) -> dict[str, Any]:
    out: dict[str, Any] = {
        "op_type": "",
        "domain": "",
        "name": "",
        "inputs": [],
        "outputs": [],
        "attributes": [],
    }
    for fno, wire, val in _fields(buf, span[0], span[1], budget):
        if fno == 1 and wire == 2:
            out["inputs"].append(_text(buf, val))
        elif fno == 2 and wire == 2:
            out["outputs"].append(_text(buf, val))
        elif fno == 3 and wire == 2:
            out["name"] = _text(buf, val)
        elif fno == 4 and wire == 2:
            out["op_type"] = _text(buf, val)
        elif fno == 5 and wire == 2:
            out["attributes"].append(_attribute(buf, val, budget, depth + 1))
        elif fno == 7 and wire == 2:
            out["domain"] = _text(buf, val)
    return out


def _graph(buf: bytes, span: tuple[int, int], budget: WireBudget, depth: int) -> dict[str, Any]:
    if depth > MAX_DEPTH:
        raise OnnxError("graph nesting exceeds bound")
    out: dict[str, Any] = {
        "name": "",
        "nodes": [],
        "initializers": [],
        "inputs": [],
        "outputs": [],
        "value_info": [],
    }
    for fno, wire, val in _fields(buf, span[0], span[1], budget):
        if wire != 2:
            continue
        if fno == 1:
            out["nodes"].append(_node(buf, val, budget, depth))
        elif fno == 2:
            out["name"] = _text(buf, val)
        elif fno == 5:
            out["initializers"].append(_tensor(buf, val, budget))
        elif fno == 11:
            out["inputs"].append(_value_info(buf, val, budget))
        elif fno == 12:
            out["outputs"].append(_value_info(buf, val, budget))
        elif fno == 13:
            out["value_info"].append(_value_info(buf, val, budget))
        elif fno == 15:
            out["initializers"].append(_tensor(buf, val, budget))
    return out


def _function(buf: bytes, span: tuple[int, int], budget: WireBudget, depth: int) -> dict[str, Any]:
    out: dict[str, Any] = {
        "name": "",
        "domain": "",
        "inputs": [],
        "outputs": [],
        "nodes": [],
        "opset_import": [],
    }
    for fno, wire, val in _fields(buf, span[0], span[1], budget):
        if wire != 2:
            if fno in (4, 5, 7) and wire == 2:
                pass
            continue
        if fno == 1:
            out["name"] = _text(buf, val)
        elif fno == 4:
            out["inputs"].append(_text(buf, val))
        elif fno == 5:
            out["outputs"].append(_text(buf, val))
        elif fno == 7:
            out["nodes"].append(_node(buf, val, budget, depth + 1))
        elif fno == 9:
            out["opset_import"].append(_opset(buf, val, budget))
        elif fno == 10:
            out["domain"] = _text(buf, val)
    return out


def inspect_bytes(
    data: bytes,
    *,
    manifest_paths: Mapping[str, Any] | None = None,
    external_bytes: Mapping[str, bytes] | None = None,
    max_bytes: int = MAX_BYTES,
) -> dict[str, Any]:
    """Inspect ONNX ModelProto bytes without loading any runtime or extension."""
    gaps: list[dict[str, Any]] = []
    if len(data) > max_bytes:
        return {
            "ok": False,
            "gaps": [{"code": "onnx_too_large", "size": len(data), "limit": max_bytes}],
            "bytes_examined": 0,
        }
    budget = WireBudget(max_bytes=max_bytes)
    out: dict[str, Any] = {
        "ok": True,
        "bytes_examined": len(data),
        "ir_version": None,
        "producer_name": "",
        "producer_version": "",
        "domain": "",
        "model_version": None,
        "doc_string": "",
        "opsets": [],
        "metadata": {},
        "graph": None,
        "functions": [],
        "custom_domains": [],
        "custom_operators": [],
        "external_data": [],
        "gaps": gaps,
    }
    try:
        for fno, wire, val in _fields(data, 0, len(data), budget):
            if fno == 1 and wire == 0:
                out["ir_version"] = val
            elif fno == 2 and wire == 2:
                out["producer_name"] = _text(data, val)
            elif fno == 3 and wire == 2:
                out["producer_version"] = _text(data, val)
            elif fno == 4 and wire == 2:
                out["domain"] = _text(data, val)
            elif fno == 5 and wire == 0:
                out["model_version"] = val
            elif fno == 6 and wire == 2:
                out["doc_string"] = _text(data, val)
            elif fno == 7 and wire == 2:
                out["graph"] = _graph(data, val, budget, 1)
            elif fno == 8 and wire == 2:
                out["opsets"].append(_opset(data, val, budget))
            elif fno == 14 and wire == 2:
                ent = _string_entry(data, val, budget)
                if len(out["metadata"]) < 10_000:
                    out["metadata"][ent["key"]] = ent["value"]
            elif fno == 25 and wire == 2:
                out["functions"].append(_function(data, val, budget, 1))
    except OnnxError as ex:
        gaps.append({"code": "onnx_parse_error", "reason": str(ex)[:300]})
        out["ok"] = False
        return out
    if out["ir_version"] is None:
        gaps.append({"code": "onnx_ir_version_missing"})
    elif out["ir_version"] < 1 or out["ir_version"] > 11:
        gaps.append({"code": "onnx_ir_version_unsupported", "ir_version": out["ir_version"]})
    if not out["opsets"]:
        gaps.append({"code": "onnx_opset_missing"})
    for op in out["opsets"]:
        if op["domain"] not in STANDARD_DOMAINS:
            out["custom_domains"].append(op["domain"])
        if op["version"] > SUPPORTED_OPSET_MAX or op["version"] < 1:
            gaps.append(
                {
                    "code": "onnx_opset_version_unsupported",
                    "domain": op["domain"],
                    "version": op["version"],
                }
            )
    graph = out.get("graph")
    if graph is None:
        gaps.append({"code": "onnx_graph_missing"})
        out["ok"] = False
        return out
    node_count = 0
    for node in graph["nodes"]:
        node_count += 1
        if node["domain"] and node["domain"] not in STANDARD_DOMAINS:
            if node["domain"] not in out["custom_domains"]:
                out["custom_domains"].append(node["domain"])
            out["custom_operators"].append(
                {"domain": node["domain"], "op_type": node["op_type"], "name": node["name"]}
            )
            gaps.append(
                {
                    "code": "onnx_custom_domain",
                    "domain": node["domain"],
                    "op_type": node["op_type"],
                }
            )
        for attr in node.get("attributes") or []:
            for sub in ([attr["graph"]] if attr.get("graph") else []) + list(
                attr.get("graphs") or []
            ):
                if sub:
                    node_count += len(sub.get("nodes") or [])
    for fn in out["functions"]:
        if (
            fn["domain"]
            and fn["domain"] not in STANDARD_DOMAINS
            and fn["domain"] not in out["custom_domains"]
        ):
            out["custom_domains"].append(fn["domain"])
        node_count += len(fn.get("nodes") or [])
    # Tensor declarations and external data locations.
    manifest_paths = manifest_paths or {}
    for tensor in graph.get("initializers") or []:
        ext_entries = {e["key"]: e["value"] for e in tensor.get("external_data") or []}
        if tensor.get("data_location") == 1 or ext_entries:
            location = ext_entries.get("location")
            if not location:
                gaps.append(
                    {"code": "onnx_external_data_missing_location", "tensor": tensor.get("name")}
                )
                out["external_data"].append({"tensor": tensor.get("name"), "resolved": False})
                continue
            entry: dict[str, Any] = {
                "tensor": tensor.get("name"),
                "location": location,
                "offset": int(ext_entries.get("offset") or 0)
                if str(ext_entries.get("offset") or "0").isdigit()
                else 0,
                "length": int(ext_entries.get("length") or 0)
                if str(ext_entries.get("length") or "0").isdigit()
                else 0,
                "resolved": False,
            }
            if (
                location.startswith("/")
                or ".." in location.split("/")
                or "://" in location
                or "\\" in location
            ):
                entry["gap"] = "external_path_outside_snapshot"
                gaps.append({"code": "onnx_external_path_outside_snapshot", "location": location})
            else:
                ext = Path(location).suffix.lower()
                if ext and ext not in SUPPORTED_EXTERNAL_EXT:
                    entry["gap"] = "external_extension_unsupported"
                    gaps.append(
                        {"code": "onnx_external_extension_unsupported", "location": location}
                    )
                elif location not in manifest_paths:
                    entry["gap"] = "external_file_missing"
                    gaps.append({"code": "onnx_external_file_missing", "location": location})
                else:
                    expected = manifest_paths[location]
                    expected_size = (
                        expected.get("size") if isinstance(expected, Mapping) else expected
                    )
                    expected_digest = (
                        expected.get("digest") if isinstance(expected, Mapping) else None
                    )
                    if (
                        entry["length"]
                        and isinstance(expected_size, int)
                        and entry["offset"] + entry["length"] > expected_size
                    ):
                        entry["gap"] = "external_range_out_of_bounds"
                        gaps.append(
                            {"code": "onnx_external_range_out_of_bounds", "location": location}
                        )
                    elif (
                        expected_digest
                        and external_bytes is not None
                        and location in external_bytes
                    ):
                        import hashlib

                        observed = "sha256:" + hashlib.sha256(external_bytes[location]).hexdigest()
                        if observed != expected_digest:
                            entry["gap"] = "external_digest_mismatch"
                            gaps.append(
                                {
                                    "code": "onnx_external_digest_mismatch",
                                    "location": location,
                                    "expected": expected_digest,
                                    "observed": observed,
                                }
                            )
                        else:
                            entry["resolved"] = True
                    else:
                        entry["resolved"] = True
            out["external_data"].append(entry)
    out["node_count"] = node_count
    out["ok"] = not gaps
    return out


def inspect_path(path: str | Path, options: Mapping[str, Any] | None = None) -> dict[str, Any]:
    """Inspect one ONNX file from disk with bounded read and optional manifest binding."""
    opts = dict(options or {})
    p = Path(path)
    try:
        st = p.lstat()
        if p.is_symlink() or not p.is_file():
            return {"ok": False, "gaps": [{"code": "not_a_regular_file"}]}
        limit = int(opts.get("max_bytes", MAX_BYTES))
        if st.st_size > limit:
            return {
                "ok": False,
                "gaps": [{"code": "onnx_too_large", "size": st.st_size, "limit": limit}],
            }
        with open(p, "rb") as fh:
            data = fh.read(limit)
    except OSError as ex:
        return {"ok": False, "gaps": [{"code": "unreadable", "reason": str(ex)}]}
    ext_files = opts["external_files"] if isinstance(opts.get("external_files"), Mapping) else {}
    external_bytes = {}
    for loc, fp in ext_files.items():
        try:
            with open(fp, "rb") as fh:
                external_bytes[str(loc)] = fh.read(
                    int(opts.get("max_external_bytes", 64 * 1024 * 1024))
                )
        except OSError:
            continue
    return inspect_bytes(
        data,
        manifest_paths=opts.get("manifest_paths"),
        external_bytes=external_bytes or None,
    )

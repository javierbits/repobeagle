"""SavedModel signatures, graphs, functions, assets, variables and custom ops (T14c).

Parses saved_model.pb protobuf wire format statically without loading TensorFlow or
executing any graph. Missing assets/variables and custom operations are explicit gaps.
"""

from __future__ import annotations

from collections.abc import Mapping
from pathlib import Path
from typing import Any

MAX_BYTES = 32 * 1024 * 1024
MAX_FIELDS = 500_000
MAX_DEPTH = 32
MAX_STRING = 1_000_000

STANDARD_TF_OPS = frozenset(
    {
        "Const",
        "Placeholder",
        "PlaceholderWithDefault",
        "Identity",
        "IdentityN",
        "MatMul",
        "BatchMatMul",
        "BatchMatMulV2",
        "Add",
        "AddV2",
        "Sub",
        "Mul",
        "RealDiv",
        "Div",
        "FloorDiv",
        "Relu",
        "Relu6",
        "Sigmoid",
        "Tanh",
        "Softmax",
        "LogSoftmax",
        "Conv2D",
        "Conv3D",
        "DepthwiseConv2dNative",
        "MaxPool",
        "AvgPool",
        "BiasAdd",
        "Reshape",
        "Transpose",
        "Concat",
        "ConcatV2",
        "Split",
        "SplitV",
        "Slice",
        "StridedSlice",
        "Gather",
        "GatherV2",
        "Squeeze",
        "ExpandDims",
        "Pad",
        "Cast",
        "Shape",
        "Rank",
        "Size",
        "NoOp",
        "ReadVariableOp",
        "VarHandleOp",
        "AssignVariableOp",
        "AssignAddVariableOp",
        "AssignSubVariableOp",
        "ResourceRead",
        "RestoreV2",
        "SaveV2",
        "MergeV2Checkpoints",
        "ShardedFilename",
        "FusedBatchNorm",
        "FusedBatchNormV3",
        "LayerNormalization",
        "SparseSoftmaxCrossEntropyWithLogits",
        "SoftmaxCrossEntropyWithLogits",
        "ArgMax",
        "Equal",
        "NotEqual",
        "Greater",
        "GreaterEqual",
        "Less",
        "LessEqual",
        "Select",
        "SelectV2",
        "Where",
        "NonMaxSuppressionV4",
        "NonMaxSuppressionV5",
        "TopKV2",
        "Range",
        "Fill",
        "Tile",
        "ZerosLike",
        "OnesLike",
        "RandomUniform",
        "RandomStandardNormal",
        "StringFormat",
        "PrintV2",
    }
)


class SavedModelError(ValueError):
    pass


def _varint(buf: bytes, off: int, end: int) -> tuple[int, int]:
    shift = 0
    value = 0
    for _ in range(10):
        if off >= end:
            raise SavedModelError("truncated varint")
        b = buf[off]
        off += 1
        value |= (b & 0x7F) << shift
        if not (b & 0x80):
            return value, off
        shift += 7
    raise SavedModelError("varint too long")


def _fields(buf: bytes, start: int, end: int, state: dict[str, int], depth: int = 0):
    if depth > MAX_DEPTH:
        raise SavedModelError("nesting exceeds bound")
    off = start
    while off < end:
        state["fields"] += 1
        if state["fields"] > MAX_FIELDS:
            raise SavedModelError("field count exceeds bound")
        key, off = _varint(buf, off, end)
        fno = key >> 3
        wire = key & 7
        if wire == 0:
            val, off = _varint(buf, off, end)
            yield fno, wire, val
        elif wire == 1:
            if off + 8 > end:
                raise SavedModelError("truncated fixed64")
            yield fno, wire, buf[off : off + 8]
            off += 8
        elif wire == 2:
            length, off = _varint(buf, off, end)
            if off + length > end:
                raise SavedModelError("truncated length-delimited field")
            yield fno, wire, (off, off + length)
            off += length
        elif wire == 5:
            if off + 4 > end:
                raise SavedModelError("truncated fixed32")
            yield fno, wire, buf[off : off + 4]
            off += 4
        else:
            raise SavedModelError(f"unsupported wire type {wire}")


def _text(buf: bytes, span: tuple[int, int]) -> str:
    if span[1] - span[0] > MAX_STRING:
        raise SavedModelError("string exceeds bound")
    return buf[span[0] : span[1]].decode("utf-8", "replace")


def _parse_graph_def(
    buf: bytes,
    span: tuple[int, int],
    state: dict[str, int],
    ops: dict[str, int],
    nodes: list[dict[str, Any]],
) -> None:
    for fno, wire, val in _fields(buf, span[0], span[1], state):
        if fno == 1 and wire == 2:  # NodeDef
            node: dict[str, Any] = {"name": "", "op": "", "inputs": []}
            for nno, nwire, nval in _fields(buf, val[0], val[1], state):
                if nno == 1 and nwire == 2:
                    node["name"] = _text(buf, nval)
                elif nno == 2 and nwire == 2:
                    node["op"] = _text(buf, nval)
                    ops[node["op"]] = ops.get(node["op"], 0) + 1
                elif nno == 3 and nwire == 2:
                    node["inputs"].append(_text(buf, nval))
            nodes.append(node)


def _parse_signature_def(
    buf: bytes, span: tuple[int, int], state: dict[str, int]
) -> dict[str, Any]:
    out: dict[str, Any] = {"inputs": [], "outputs": [], "method_name": ""}
    for fno, wire, val in _fields(buf, span[0], span[1], state):
        if fno == 1 and wire == 2:  # inputs map
            for kno, kwire, kval in _fields(buf, val[0], val[1], state):
                if kno == 1 and kwire == 2:
                    out["inputs"].append(_text(buf, kval))
        elif fno == 2 and wire == 2:
            for kno, kwire, kval in _fields(buf, val[0], val[1], state):
                if kno == 1 and kwire == 2:
                    out["outputs"].append(_text(buf, kval))
        elif fno == 3 and wire == 2:
            out["method_name"] = _text(buf, val)
    return out


def _parse_meta_graph(buf: bytes, span: tuple[int, int], state: dict[str, int]) -> dict[str, Any]:
    out: dict[str, Any] = {
        "tags": [],
        "signatures": {},
        "collections": [],
        "assets": [],
        "nodes": [],
        "ops": {},
        "saver": False,
    }
    for fno, wire, val in _fields(buf, span[0], span[1], state):
        if fno == 1 and wire == 2:
            # meta_info_def tags (field 4 repeated string)
            for mno, mwire, mval in _fields(buf, val[0], val[1], state):
                if mno == 4 and mwire == 2:
                    out["tags"].append(_text(buf, mval))
        elif fno == 2 and wire == 2:
            _parse_graph_def(buf, val, state, out["ops"], out["nodes"])
        elif fno == 3 and wire == 2:
            out["saver"] = True
        elif fno == 4 and wire == 2:  # collection_def map
            for kno, kwire, kval in _fields(buf, val[0], val[1], state):
                if kno == 1 and kwire == 2:
                    out["collections"].append(_text(buf, kval))
        elif fno == 5 and wire == 2:  # signature_def map
            for kno, kwire, kval in _fields(buf, val[0], val[1], state):
                if kno == 1 and kwire == 2:
                    name = _text(buf, kval)
                elif kno == 2 and kwire == 2:
                    sig = _parse_signature_def(buf, kval, state)
                    out["signatures"][name if "name" in locals() else ""] = sig
        elif fno == 6 and wire == 2:  # asset_file_def
            asset = {"name": "", "tensor_info": {}}
            for ano, awire, aval in _fields(buf, val[0], val[1], state):
                if ano == 1 and awire == 2:
                    asset["name"] = _text(buf, aval)
            out["assets"].append(asset)
    return out


def inspect_savedmodel_proto(data: bytes, *, max_bytes: int = MAX_BYTES) -> dict[str, Any]:
    gaps: list[dict[str, Any]] = []
    if len(data) > max_bytes:
        return {"ok": False, "format": "savedmodel", "gaps": [{"code": "savedmodel_too_large"}]}
    state = {"fields": 0}
    out: dict[str, Any] = {
        "ok": True,
        "format": "savedmodel",
        "inspection_depth": "protobuf-graph",
        "schema_version": None,
        "meta_graphs": [],
        "signatures": {},
        "collections": [],
        "assets": [],
        "ops": {},
        "custom_operations": [],
        "gaps": gaps,
    }
    try:
        for fno, wire, val in _fields(data, 0, len(data), state):
            if fno == 1 and wire == 0:
                out["schema_version"] = val
            elif fno == 2 and wire == 2:
                mg = _parse_meta_graph(data, val, state)
                out["meta_graphs"].append(mg)
                out["signatures"].update(mg["signatures"])
                out["collections"].extend(mg["collections"])
                out["assets"].extend(mg["assets"])
                for op, n in mg["ops"].items():
                    out["ops"][op] = out["ops"].get(op, 0) + n
    except SavedModelError as ex:
        gaps.append({"code": "savedmodel_parse_error", "reason": str(ex)[:200]})
        out["ok"] = False
        return out
    if out["schema_version"] is not None and out["schema_version"] != 1:
        gaps.append({"code": "unsupported_savedmodel_version", "version": out["schema_version"]})
    if not out["meta_graphs"]:
        gaps.append({"code": "savedmodel_meta_graph_missing"})
    custom = sorted(op for op in out["ops"] if op not in STANDARD_TF_OPS)
    out["custom_operations"] = custom
    if custom:
        gaps.append({"code": "savedmodel_custom_operations", "operations": custom[:50]})
    out["ok"] = not gaps
    return out


def inspect_path(path: str | Path, options: Mapping[str, Any] | None = None) -> dict[str, Any]:
    p = Path(path)
    gaps: list[dict[str, Any]] = []
    try:
        if p.is_symlink():
            return {"ok": False, "format": "savedmodel", "gaps": [{"code": "symlink_not_followed"}]}
        if p.is_dir():
            proto = p / "saved_model.pb"
            if not proto.is_file() or proto.is_symlink():
                return {
                    "ok": False,
                    "format": "savedmodel",
                    "inspection_depth": "directory",
                    "gaps": [{"code": "saved_model_pb_missing"}],
                }
            data = proto.read_bytes()[:MAX_BYTES]
            res = inspect_savedmodel_proto(data)
            variables = p / "variables"
            has_vars = variables.is_dir() and (variables / "variables.index").is_file()
            if not has_vars:
                gaps.append({"code": "savedmodel_variables_missing"})
            assets_dir = p / "assets"
            assets = sorted(x.name for x in assets_dir.iterdir()) if assets_dir.is_dir() else []
            missing_assets = [
                a.get("name")
                for a in res.get("assets", [])
                if a.get("name") and a["name"] not in assets
            ]
            if missing_assets:
                gaps.append({"code": "savedmodel_assets_missing", "assets": missing_assets})
            res["variables_present"] = has_vars
            res["asset_files"] = assets
            res["gaps"] = list(res.get("gaps") or []) + gaps
            res["ok"] = not res["gaps"]
            return res
        if p.suffix.lower() == ".pb":
            data = p.read_bytes()[:MAX_BYTES]
            return inspect_savedmodel_proto(data)
        return {
            "ok": False,
            "format": "savedmodel",
            "inspection_depth": "signature",
            "gaps": [{"code": "not_a_savedmodel"}],
        }
    except OSError as ex:
        return {
            "ok": False,
            "format": "savedmodel",
            "gaps": [{"code": "unreadable", "reason": str(ex)}],
        }

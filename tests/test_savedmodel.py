#!/usr/bin/env python3
"""T14c: SavedModel signatures, graphs, assets, variables and custom ops."""

import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
import repobeagle.savedmodel as sm

fail = 0


def check(name, ok, detail=""):
    global fail
    print(("PASS " if ok else "FAIL ") + name + (f" — {detail}" if detail and not ok else ""))
    if not ok:
        fail = 1


def varint(n):
    out = bytearray()
    if n < 0:
        n &= (1 << 64) - 1
    while True:
        b = n & 0x7F
        n >>= 7
        out.append(b | (0x80 if n else 0))
        if not n:
            return bytes(out)


def tag(field, wire):
    return varint((field << 3) | wire)


def f_varint(field, n):
    return tag(field, 0) + varint(n)


def f_bytes(field, data):
    if isinstance(data, str):
        data = data.encode()
    return tag(field, 2) + varint(len(data)) + data


def node_def(name, op, inputs=()):
    b = f_bytes(1, name) + f_bytes(2, op)
    for i in inputs:
        b += f_bytes(3, i)
    return b


def graph_def(nodes):
    return b"".join(f_bytes(1, node_def(n, op)) for n, op in nodes)


def signature_def(name):
    return f_bytes(1, name)


def map_entry(key, value_bytes):
    return f_bytes(1, key) + f_bytes(2, value_bytes)


def meta_graph(
    tags=("serve",),
    nodes=(("x", "Placeholder"), ("y", "Const")),
    sig="serving_default",
    asset="vocab.txt",
    custom_op=None,
):
    b = f_bytes(1, b"".join(f_bytes(4, t) for t in tags))
    all_nodes = list(nodes) + ([(("custom", custom_op))] if custom_op else [])
    b += f_bytes(2, graph_def(all_nodes))
    sig_def = (
        f_bytes(1, map_entry("input", b""))
        + f_bytes(2, map_entry("output", b""))
        + f_bytes(3, "tensorflow/serving/predict")
    )
    b += f_bytes(5, map_entry(sig, sig_def))
    b += f_bytes(4, map_entry("train", b""))
    b += f_bytes(6, f_bytes(1, asset))
    return b


def saved_model(version=1, mg=None):
    b = f_varint(1, version) + f_bytes(2, mg if mg is not None else meta_graph())
    return b


with tempfile.TemporaryDirectory() as td:
    td = Path(td)
    d = td / "saved"
    d.mkdir()
    (d / "saved_model.pb").write_bytes(saved_model())
    (d / "variables").mkdir()
    (d / "variables" / "variables.index").write_bytes(b"idx")
    (d / "assets").mkdir()
    (d / "assets" / "vocab.txt").write_text("a\n")
    res = sm.inspect_path(d)
    check("SavedModel directory inspected", res["ok"], res)
    check(
        "signatures parsed",
        "serving_default" in res["signatures"]
        and res["signatures"]["serving_default"]["method_name"] == "tensorflow/serving/predict",
    )
    check(
        "graph ops and nodes parsed",
        res["ops"].get("Placeholder") == 1 and res["ops"].get("Const") == 1,
    )
    check(
        "assets and variables checked",
        res["variables_present"] and res["asset_files"] == ["vocab.txt"],
    )

    custom = td / "custom"
    custom.mkdir()
    (custom / "saved_model.pb").write_bytes(saved_model(mg=meta_graph(custom_op="MyCustomOp")))
    (custom / "variables").mkdir()
    (custom / "variables" / "variables.index").write_bytes(b"idx")
    res = sm.inspect_path(custom)
    check(
        "custom op detected and held",
        not res["ok"]
        and res["custom_operations"] == ["MyCustomOp"]
        and any(g["code"] == "savedmodel_custom_operations" for g in res["gaps"]),
    )

    unsupported = td / "unsupported"
    unsupported.mkdir()
    (unsupported / "saved_model.pb").write_bytes(saved_model(version=99))
    (unsupported / "variables").mkdir()
    (unsupported / "variables" / "variables.index").write_bytes(b"idx")
    res = sm.inspect_path(unsupported)
    check(
        "unsupported SavedModel version flagged",
        any(g["code"] == "unsupported_savedmodel_version" for g in res["gaps"]),
    )

    novars = td / "novars"
    novars.mkdir()
    (novars / "saved_model.pb").write_bytes(saved_model())
    res = sm.inspect_path(novars)
    check(
        "missing variables flagged",
        any(g["code"] == "savedmodel_variables_missing" for g in res["gaps"]),
    )

    missing_asset = td / "missing-asset"
    missing_asset.mkdir()
    (missing_asset / "saved_model.pb").write_bytes(saved_model())
    (missing_asset / "variables").mkdir()
    (missing_asset / "variables" / "variables.index").write_bytes(b"idx")
    res = sm.inspect_path(missing_asset)
    check(
        "missing assets flagged", any(g["code"] == "savedmodel_assets_missing" for g in res["gaps"])
    )

    empty = td / "empty"
    empty.mkdir()
    check(
        "missing saved_model.pb flagged",
        any(g["code"] == "saved_model_pb_missing" for g in sm.inspect_path(empty)["gaps"]),
    )

    misnamed = td / "misnamed.pb"
    misnamed.write_bytes(b"\xff\xff\xff\xffnot protobuf")
    res = sm.inspect_path(misnamed)
    check(
        "misnamed SavedModel fails closed",
        not res["ok"] and any(g["code"] == "savedmodel_parse_error" for g in res["gaps"]),
    )

sys.exit(fail)

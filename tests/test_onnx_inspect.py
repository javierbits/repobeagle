#!/usr/bin/env python3
"""T13: bounded ONNX graph and external data inspection."""

import hashlib
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
import repobeagle.onnx_inspect as onnx
from repobeagle.modelmeta import onnx_prefix_info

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
        if n:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


def tag(field, wire):
    return varint((field << 3) | wire)


def f_varint(field, n):
    return tag(field, 0) + varint(n)


def f_bytes(field, data):
    if isinstance(data, str):
        data = data.encode()
    return tag(field, 2) + varint(len(data)) + data


def node(op_type="MatMul", inputs=("A", "B"), outputs=("C",), domain="", name="n1"):
    b = b""
    for i in inputs:
        b += f_bytes(1, i)
    for o in outputs:
        b += f_bytes(2, o)
    b += f_bytes(3, name)
    b += f_bytes(4, op_type)
    if domain:
        b += f_bytes(7, domain)
    return b


def tensor(name="W", dims=(2, 2), data_type=1, raw=b"\x00\x01\x02\x03", external=None):
    b = b""
    for d in dims:
        b += f_varint(1, d)
    b += f_varint(2, data_type)
    b += f_bytes(8, name)
    if raw is not None:
        b += f_bytes(9, raw)
    if external:
        for k, v in external.items():
            b += f_bytes(13, f_bytes(1, k) + f_bytes(2, str(v)))
        b += f_varint(14, 1)
    return b


def value_info(name, elem_type=1, dims=(1, 4)):
    shape = b""
    for d in dims:
        if d is None:
            shape += f_bytes(1, f_bytes(2, "batch"))
        else:
            shape += f_bytes(1, f_varint(1, d))
    tensor_type = f_varint(1, elem_type) + f_bytes(2, shape)
    type_proto = f_bytes(1, tensor_type)
    return f_bytes(1, name) + f_bytes(2, type_proto)


def graph(name="g", nodes=None, initializers=None, inputs=None, outputs=None):
    b = b""
    for n in nodes or []:
        b += f_bytes(1, n)
    b += f_bytes(2, name)
    for t in initializers or []:
        b += f_bytes(5, t)
    for vi in inputs or []:
        b += f_bytes(11, vi)
    for vi in outputs or []:
        b += f_bytes(12, vi)
    return b


def model(
    ir=7, opsets=(("", 17),), g=None, producer="test-producer", metadata=None, functions=None
):
    b = f_varint(1, ir)
    b += f_bytes(2, producer)
    b += f_bytes(4, "test.domain")
    if g is not None:
        b += f_bytes(7, g)
    for domain, version in opsets:
        b += f_bytes(8, f_bytes(1, domain) + f_varint(2, version))
    for k, v in (metadata or {}).items():
        b += f_bytes(14, f_bytes(1, k) + f_bytes(2, v))
    for fn in functions or []:
        b += f_bytes(25, fn)
    return b


data = model(
    g=graph(
        nodes=[node()],
        initializers=[tensor("W")],
        inputs=[value_info("A")],
        outputs=[value_info("C")],
    ),
    metadata={"author": "test"},
)
res = onnx.inspect_bytes(data)
check(
    "standard ONNX graph parses",
    res["ok"] and res["ir_version"] == 7 and res["producer_name"] == "test-producer",
    res,
)
check("opsets recorded", res["opsets"] == [{"domain": "", "version": 17}])
check(
    "graph nodes and initializers inspected",
    res["node_count"] == 1
    and res["graph"]["nodes"][0]["op_type"] == "MatMul"
    and res["graph"]["initializers"][0]["name"] == "W",
)
check("dynamic and static shapes parsed", res["graph"]["inputs"][0]["shape"] == [1, 4])
check("metadata preserved", res["metadata"].get("author") == "test")

# Metadata-only prefix helper never implies graph inspection
pref = onnx_prefix_info(data)
check("prefix triage does not inspect the graph", "graph" not in pref and "node_count" not in pref)

# External data: resolved via pinned manifest, missing, traversal, unsupported extension, digest mismatch
ext_tensor = tensor(
    "E", raw=None, external={"location": "weights.bin", "offset": "0", "length": "4"}
)
ext_model = model(g=graph(initializers=[ext_tensor]))
res = onnx.inspect_bytes(ext_model, manifest_paths={"weights.bin": {"size": 8}})
check(
    "external data resolves through manifest",
    res["ok"] and res["external_data"][0]["resolved"] is True,
    res,
)
res = onnx.inspect_bytes(ext_model, manifest_paths={})
check(
    "missing external file is a gap",
    not res["ok"] and any(g["code"] == "onnx_external_file_missing" for g in res["gaps"]),
)
bad_path = tensor("E", raw=None, external={"location": "../weights.bin"})
res = onnx.inspect_bytes(
    model(g=graph(initializers=[bad_path])), manifest_paths={"../weights.bin": {"size": 8}}
)
check(
    "external path outside snapshot rejected",
    not res["ok"] and any(g["code"] == "onnx_external_path_outside_snapshot" for g in res["gaps"]),
)
bad_ext = tensor("E", raw=None, external={"location": "weights.zip"})
res = onnx.inspect_bytes(
    model(g=graph(initializers=[bad_ext])), manifest_paths={"weights.zip": {"size": 8}}
)
check(
    "unsupported external extension is a gap",
    not res["ok"] and any(g["code"] == "onnx_external_extension_unsupported" for g in res["gaps"]),
)
digest = "sha256:" + hashlib.sha256(b"abcd").hexdigest()
res = onnx.inspect_bytes(
    ext_model,
    manifest_paths={"weights.bin": {"size": 8, "digest": digest}},
    external_bytes={"weights.bin": b"abcd"},
)
check("external digest binding verifies", res["ok"] and res["external_data"][0]["resolved"])
res = onnx.inspect_bytes(
    ext_model,
    manifest_paths={"weights.bin": {"size": 8, "digest": digest}},
    external_bytes={"weights.bin": b"tampered"},
)
check(
    "external digest mismatch is a gap",
    not res["ok"] and any(g["code"] == "onnx_external_digest_mismatch" for g in res["gaps"]),
)
with tempfile.TemporaryDirectory() as td:
    p = Path(td) / "weights.bin"
    p.write_bytes(b"abcd")
    mp = Path(td) / "m.onnx"
    mp.write_bytes(ext_model)
    res = onnx.inspect_path(
        mp,
        {
            "manifest_paths": {"weights.bin": {"size": 8, "digest": digest}},
            "external_files": {"weights.bin": p},
        },
    )
    check("inspect_path binds external file digest", res["ok"], res)

# Custom domain and unknown opset versions
custom = model(g=graph(nodes=[node(domain="com.example", op_type="CustomOp")]))
res = onnx.inspect_bytes(custom)
check(
    "custom domain and operator are explicit",
    not res["ok"]
    and "com.example" in res["custom_domains"]
    and any(g["code"] == "onnx_custom_domain" for g in res["gaps"])
    and res["custom_operators"][0]["op_type"] == "CustomOp",
)
res = onnx.inspect_bytes(model(opsets=(("", 99),), g=graph()))
check(
    "unknown opset version is a gap",
    not res["ok"] and any(g["code"] == "onnx_opset_version_unsupported" for g in res["gaps"]),
)
res = onnx.inspect_bytes(model(ir=99, g=graph()))
check(
    "unsupported ir version is a gap",
    not res["ok"] and any(g["code"] == "onnx_ir_version_unsupported" for g in res["gaps"]),
)
res = onnx.inspect_bytes(model(g=None))
check(
    "missing graph is a gap",
    not res["ok"] and any(g["code"] == "onnx_graph_missing" for g in res["gaps"]),
)
res = onnx.inspect_bytes(data[: len(data) // 2])
check(
    "truncated model fails closed",
    not res["ok"] and any(g["code"] == "onnx_parse_error" for g in res["gaps"]),
)
res = onnx.inspect_bytes(data, max_bytes=10)
check(
    "oversize model rejected",
    not res["ok"] and any(g["code"] == "onnx_too_large" for g in res["gaps"]),
)

# Nested graph attribute is inspected
subgraph = graph(name="sub", nodes=[node(domain="", op_type="Add")])
attr = f_bytes(1, "body") + f_bytes(6, subgraph)
node_with_sub = node(op_type="If") + f_bytes(5, attr)
res = onnx.inspect_bytes(model(g=graph(nodes=[node_with_sub])))
check("nested graph nodes counted", res["node_count"] >= 2 and res["ok"], res)

sys.exit(fail)

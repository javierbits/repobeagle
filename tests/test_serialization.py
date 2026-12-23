#!/usr/bin/env python3
"""T12: static pickle/PyTorch inspection without deserialization or imports."""

import io
import pickle
import sys
import tempfile
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
import repobeagle.serialization as ser

fail = 0


def check(name, ok, detail=""):
    global fail
    print(("PASS " if ok else "FAIL ") + name + (f" — {detail}" if detail and not ok else ""))
    if not ok:
        fail = 1


def make_zip(members: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        for name, data in members.items():
            z.writestr(name, data)
    return buf.getvalue()


sample = {"a": 1, "b": [True, None, "x"], "c": {"nested": 3}}
data_only = pickle.dumps(sample, protocol=4)
res = ser.inspect_pickle_bytes(data_only)
check(
    "valid data-only pickle classified data_only",
    res["classification"] == "data_only" and res["safe_to_load"],
    res,
)
check("protocol 4 recorded", res["protocol"] == 4)
v5 = ser.inspect_pickle_bytes(pickle.dumps(sample, protocol=5))
check("protocol 5 recorded", v5["protocol"] == 5 and v5["classification"] == "data_only", v5)
check("symbol policy version recorded", res["symbol_policy_version"] == ser.SYMBOL_POLICY_VERSION)

# Execution-capable globals (GLOBAL and STACK_GLOBAL)
os_system = b"\x80\x02cos\nsystem\n(S'echo hi'\ntR."
res = ser.inspect_pickle_bytes(os_system)
check(
    "os.system reduce is execution-capable",
    res["classification"] == "execution_capable"
    and any(g["module"] == "os" and g["name"] == "system" for g in res["globals"])
    and not res["safe_to_load"],
    res,
)
stack_global = b"\x80\x04\x8c\x02os\x8c\x06system\x93."
res = ser.inspect_pickle_bytes(stack_global)
check(
    "STACK_GLOBAL os.system resolved execution-capable",
    res["classification"] == "execution_capable",
    res,
)
eval_global = b"\x80\x02cbuiltins\neval\n(S'1+1'\ntR."
check(
    "builtins.eval is execution-capable",
    ser.inspect_pickle_bytes(eval_global)["classification"] == "execution_capable",
)

# Recognized data-only globals
ordered = b"\x80\x02ccollections\nOrderedDict\n)R."
res = ser.inspect_pickle_bytes(ordered)
check("OrderedDict reducer is recognized data-only", res["classification"] == "data_only", res)
torch_tensor = b"\x80\x02ctorch._utils\n_rebuild_tensor_v2\n)R."
check(
    "torch tensor rebuild recognized data-only",
    ser.inspect_pickle_bytes(torch_tensor)["classification"] == "data_only",
)

# Unresolved dynamic behavior holds load
unknown = b"\x80\x02ccustommod\nThing\n)R."
res = ser.inspect_pickle_bytes(unknown)
check(
    "unknown global is unresolved and unsafe",
    res["classification"] == "unresolved" and not res["safe_to_load"],
)
ext = b"\x80\x02\x82\x01."
check(
    "extension registry reference is unresolved",
    ser.inspect_pickle_bytes(ext)["classification"] == "unresolved",
)
dynamic_sg = b"\x80\x04N\x8c\x02os\x93."
check(
    "dynamic STACK_GLOBAL unresolved",
    ser.inspect_pickle_bytes(dynamic_sg)["classification"] == "unresolved",
)

# Incomplete/truncated and unsupported
truncated = data_only[: len(data_only) // 2]
res = ser.inspect_pickle_bytes(truncated)
check(
    "incomplete stream is classified incomplete",
    res["classification"] == "incomplete" and not res["safe_to_load"],
    res,
)
res = ser.inspect_pickle_bytes(b"\x80\x09")
check(
    "unsupported protocol rejected", res["classification"] == "unsupported" and res["protocol"] == 9
)
res = ser.inspect_pickle_bytes(b"\xff\xff\xff")
check(
    "unknown/invalid pickle fails closed",
    res["classification"] in ("unsupported", "incomplete") and not res["safe_to_load"],
)
res = ser.inspect_pickle_bytes(data_only, max_ops=2)
check(
    "opcode resource limit produces gap",
    not res["ok"] and any(g["code"] == "pickle_opcode_limit" for g in res["gaps"]),
)
res = ser.inspect_pickle_bytes(b"x" * (ser.MAX_PICKLE_BYTES + 1))
check(
    "byte resource limit produces gap",
    not res["ok"] and any(g["code"] == "pickle_too_large" for g in res["gaps"]),
)

# Assert no deserialization/import calls during inspection
orig_load, orig_loads = pickle.load, pickle.loads
orig_import = (
    __builtins__["__import__"] if isinstance(__builtins__, dict) else __builtins__.__import__
)
try:

    def boom(*a, **k):
        raise AssertionError("deserialization attempted")

    pickle.load = boom
    pickle.loads = boom
    ser.inspect_pickle_bytes(os_system)
    ser.inspect_pickle_bytes(data_only)
    check("inspection never calls pickle.load/loads", True)
finally:
    pickle.load, pickle.loads = orig_load, orig_loads

# PyTorch ZIP layout and nested archives
pt_zip = make_zip(
    {
        "archive/data.pkl": data_only,
        "archive/version": b"3\n",
        "archive/data/0": b"\x00" * 16,
    }
)
with tempfile.TemporaryDirectory() as td:
    td = Path(td)
    p = td / "model.pt"
    p.write_bytes(pt_zip)
    res = ser.inspect_path(p)
    check(
        "PyTorch zip data-only accepted",
        res["classification"] == "data_only" and res["layout"] == "pytorch-zip" and res["ok"],
        res,
    )
    check(
        "archive members enumerated", any(m["path"] == "archive/data.pkl" for m in res["members"])
    )

    bad = td / "evil.pt"
    bad.write_bytes(make_zip({"archive/data.pkl": os_system, "archive/data/0": b"x"}))
    res = ser.inspect_path(bad)
    check(
        "PyTorch zip execution-capable rejected",
        res["classification"] == "execution_capable" and not res["safe_to_load"],
    )

    # Persistent reference without storage member is unresolved
    persid = b"\x80\x02}q\x00X\x07\x00\x00\x00storageq\x01K\x00sQ."
    pers = td / "pers.pt"
    pers.write_bytes(make_zip({"archive/data.pkl": persid}))
    res = ser.inspect_path(pers)
    check(
        "persistent reference without storage is unresolved",
        res["classification"] == "unresolved"
        and any(g["code"] == "persistent_reference_unresolved" for g in res["gaps"]),
        res,
    )

    # Nested archive inspected recursively with depth limit
    inner = make_zip({"data.pkl": data_only})
    outer = td / "outer.zip"
    outer.write_bytes(make_zip({"inner.zip": inner}))
    res = ser.inspect_path(outer)
    check(
        "nested archive pickle inspected",
        any("inner.zip!/data.pkl" == p.get("member") for p in res["pickles"]),
        res,
    )
    deep = td / "deep.zip"
    deep.write_bytes(
        make_zip(
            {"a.zip": make_zip({"b.zip": make_zip({"c.zip": make_zip({"data.pkl": data_only})})})}
        )
    )
    res = ser.inspect_path(deep, {"max_depth": 2})
    check(
        "nested archive depth limit is visible",
        any(g["code"] == "archive_depth_limit" for g in res["gaps"]),
    )

    # Unsafe member path rejected
    unsafe = td / "unsafe.zip"
    unsafe.write_bytes(make_zip({"../escape.pkl": data_only}))
    res = ser.inspect_path(unsafe)
    check(
        "unsafe archive member path rejected",
        any(g["code"] == "unsafe_member_path" for g in res["gaps"]),
    )

    # Standalone pickle path
    pk = td / "x.pkl"
    pk.write_bytes(data_only)
    check("standalone pickle path inspected", ser.inspect_path(pk)["classification"] == "data_only")

# Optional Fickling adapter comparison: never required, individually unavailable
cmp = ser.compare_adapters(data_only)
check("stdlib adapter result present", cmp["stdlib"]["classification"] == "data_only")
check(
    "Fickling adapter is optional and reported unavailable without dependency",
    cmp["fickling"]["available"] is False and cmp["agreement"] is None,
)

sys.exit(fail)

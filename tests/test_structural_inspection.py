#!/usr/bin/env python3
"""Issue #231: structural-inspection reads real model parser shapes and completeness."""

import struct
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
import repobeagle.workers as w
from repobeagle.modelmeta import GGUF_MAX_BYTES
from repobeagle.safety_report import _inspect_model_headers

fail = 0


def check(name, ok, detail=""):
    global fail
    print(("PASS " if ok else "FAIL ") + name + (f" — {detail}" if detail and not ok else ""))
    if not ok:
        fail = 1


def s(v):
    b = v.encode()
    return struct.pack("<Q", len(b)) + b


GOOD_GGUF = (
    b"GGUF"
    + struct.pack("<I", 3)
    + struct.pack("<Q", 0)
    + struct.pack("<Q", 1)
    + s("general.architecture")
    + struct.pack("<I", 8)
    + s("llama")
)
CUT_GGUF = GOOD_GGUF[:-3]
BAD_GGUF = b"NOPE" + GOOD_GGUF[4:]
LFS_POINTER = (
    b"version https://git-lfs.github.com/spec/v1\noid sha256:" + b"a" * 64 + b"\nsize 1234\n"
)
ST_HEADER = b'{"__metadata__":{"format":"pt"},"w":{"dtype":"F32","shape":[1],"data_offsets":[0,4]}}'
GOOD_ST = struct.pack("<Q", len(ST_HEADER)) + ST_HEADER + b"\x00" * 4
CUT_ST = struct.pack("<Q", len(ST_HEADER)) + ST_HEADER[:10]
BAD_ST = struct.pack("<Q", 5) + b"{bad}"[:5]
OVERSIZE_ST = struct.pack("<Q", GGUF_MAX_BYTES + 1)
NAN_ST = struct.pack("<Q", len(ST_HEADER) + 8) + ST_HEADER[:-1] + b',"x":NaN}' + b"\x00" * 4
SURROGATE_JSON = b'{"w":{"dtype":"F32","shape":[1],"data_offsets":[0,4]},"s":"\\ud800"}'
SURROGATE_ST = struct.pack("<Q", len(SURROGATE_JSON)) + SURROGATE_JSON + b"\x00" * 4
SURROGATE_KEY_JSON = b'{"\\ud800":{"dtype":"F32","shape":[1],"data_offsets":[0,4]}}'
SURROGATE_KEY_ST = struct.pack("<Q", len(SURROGATE_KEY_JSON)) + SURROGATE_KEY_JSON + b"\x00" * 4
NAN_GGUF = (
    b"GGUF"
    + struct.pack("<I", 3)
    + struct.pack("<Q", 0)
    + struct.pack("<Q", 1)
    + s("x")
    + struct.pack("<I", 6)
    + struct.pack("<f", float("nan"))
)

with tempfile.TemporaryDirectory() as td:
    root = Path(td)
    files = {}
    for name, data in (
        ("good.gguf", GOOD_GGUF),
        ("cut.gguf", CUT_GGUF),
        ("bad.gguf", BAD_GGUF),
        ("pointer.gguf", LFS_POINTER),
        ("good.safetensors", GOOD_ST),
        ("cut.safetensors", CUT_ST),
        ("bad.safetensors", BAD_ST),
        ("pointer.safetensors", LFS_POINTER),
        ("empty.gguf", b""),
        ("empty.safetensors", b""),
        ("short.safetensors", b"\x01\x00\x00\x00"),
        ("oversize.safetensors", OVERSIZE_ST),
        ("nan.safetensors", NAN_ST),
        ("surrogate.safetensors", SURROGATE_ST),
        ("surrogate-key.safetensors", SURROGATE_KEY_ST),
        ("nan.gguf", NAN_GGUF),
    ):
        p = root / name
        p.write_bytes(data)
        files[name] = p

    status, reason, fmts = _inspect_model_headers([files["good.gguf"]])
    check(
        "gguf good header is complete",
        status == "complete" and not reason and fmts == [".gguf"],
        f"{status} {reason}",
    )

    status, reason, _ = _inspect_model_headers([files["cut.gguf"]])
    check(
        "gguf cut header is partial",
        status == "partial" and "incomplete" in reason,
        f"{status} {reason}",
    )

    status, reason, _ = _inspect_model_headers([files["bad.gguf"]])
    check(
        "gguf unreadable is failed",
        status == "failed" and "unreadable" in reason,
        f"{status} {reason}",
    )

    status, reason, _ = _inspect_model_headers([files["pointer.gguf"]])
    check(
        "gguf lfs pointer is partial",
        status == "partial" and "incomplete" in reason,
        f"{status} {reason}",
    )

    status, reason, fmts = _inspect_model_headers([files["good.safetensors"]])
    check(
        "safetensors good header is complete",
        status == "complete" and not reason and fmts == [".safetensors"],
        f"{status} {reason}",
    )

    status, reason, _ = _inspect_model_headers([files["cut.safetensors"]])
    check(
        "safetensors cut header is partial",
        status == "partial" and "incomplete" in reason,
        f"{status} {reason}",
    )

    status, reason, _ = _inspect_model_headers([files["bad.safetensors"]])
    check(
        "safetensors unreadable is failed",
        status == "failed" and "unreadable" in reason,
        f"{status} {reason}",
    )

    status, reason, _ = _inspect_model_headers([files["pointer.safetensors"]])
    check(
        "safetensors lfs pointer is failed",
        status == "failed" and "unreadable" in reason,
        f"{status} {reason}",
    )

    status, reason, fmts = _inspect_model_headers([files["good.gguf"], files["good.safetensors"]])
    check(
        "mixed good set is complete",
        status == "complete" and not reason and fmts == [".gguf", ".safetensors"],
        f"{status} {reason} {fmts}",
    )

    status, reason, _ = _inspect_model_headers([files["good.gguf"], files["cut.safetensors"]])
    check(
        "mixed set with cut header is partial",
        status == "partial" and "incomplete" in reason,
        f"{status} {reason}",
    )

    status, reason, fmts = _inspect_model_headers([])
    check(
        "no model files is not_applicable",
        status == "not_applicable" and fmts == [],
        f"{status} {reason}",
    )

    status, reason, _ = _inspect_model_headers([files["empty.gguf"]])
    check(
        "empty gguf is partial",
        status == "partial" and "incomplete" in reason,
        f"{status} {reason}",
    )

    status, reason, _ = _inspect_model_headers([files["empty.safetensors"]])
    check(
        "empty safetensors is partial",
        status == "partial" and "incomplete" in reason,
        f"{status} {reason}",
    )

    status, reason, _ = _inspect_model_headers([files["short.safetensors"]])
    check(
        "safetensors under 8 bytes is partial",
        status == "partial" and "incomplete" in reason,
        f"{status} {reason}",
    )

    status, reason, _ = _inspect_model_headers([files["oversize.safetensors"]])
    check(
        "oversized safetensors header is failed",
        status == "failed" and "unreadable" in reason,
        f"{status} {reason}",
    )

    for missing in ("missing.gguf", "missing.safetensors"):
        status, reason, _ = _inspect_model_headers([root / missing])
        check(
            f"missing {missing} is failed",
            status == "failed" and "unreadable" in reason,
            f"{status} {reason}",
        )

    # workers safetensors parser must read parse_safetensors' four-value shape
    res = w.run_parser("safetensors-header", files["good.safetensors"], mode="lightweight")
    check(
        "worker safetensors parser succeeds",
        res.ok
        and res.output.get("complete") is True
        and res.output.get("consumed") == 8 + len(ST_HEADER)
        and res.output.get("error") is None
        and isinstance(res.output.get("diagnostics"), dict)
        and "w" in res.output.get("header", {}),
        f"ok={res.ok} err={res.error_code} {res.output}",
    )
    res = w.run_parser("safetensors-header", files["cut.safetensors"], mode="lightweight")
    check(
        "worker safetensors parser reports incomplete",
        res.ok and res.output.get("complete") is False,
        f"ok={res.ok} err={res.error_code} {res.output}",
    )
    res = w.run_parser(
        "safetensors-header",
        files["good.safetensors"],
        mode="lightweight",
        options={"max_bytes": len(ST_HEADER)},
    )
    check(
        "worker safetensors parser accepts header exactly at byte limit",
        res.ok and res.output.get("complete") is True,
        f"ok={res.ok} err={res.error_code} {res.output}",
    )
    res = w.run_parser("safetensors-header", files["nan.safetensors"], mode="lightweight")
    check(
        "worker safetensors parser sanitizes non-finite constants",
        res.ok
        and res.output.get("complete") is True
        and res.output.get("header", {}).get("x") == "NaN"
        and "NaN" in res.output.get("diagnostics", {}).get("nonstandard", []),
        f"ok={res.ok} err={res.error_code} {res.output}",
    )
    res = w.run_parser("safetensors-header", files["surrogate.safetensors"], mode="lightweight")
    check(
        "worker safetensors parser replaces lone surrogates",
        res.ok
        and res.output.get("complete") is True
        and res.output.get("header", {}).get("s") == "?",
        f"ok={res.ok} err={res.error_code} {res.output}",
    )
    res = w.run_parser("safetensors-header", files["surrogate-key.safetensors"], mode="lightweight")
    check(
        "worker safetensors parser replaces lone surrogates in keys",
        res.ok and res.output.get("complete") is True and "?" in res.output.get("header", {}),
        f"ok={res.ok} err={res.error_code} {res.output}",
    )
    res = w.run_parser("gguf-header", files["nan.gguf"], mode="lightweight")
    check(
        "worker gguf parser sanitizes non-finite floats",
        res.ok
        and res.output.get("complete") is True
        and res.output.get("info", {}).get("x") == "NaN",
        f"ok={res.ok} err={res.error_code} {res.output}",
    )
    res = w.run_parser("gguf-header", files["good.gguf"], mode="lightweight")
    check(
        "worker gguf parser succeeds",
        res.ok
        and res.output.get("complete") is True
        and res.output.get("error") is None
        and res.output.get("consumed", 0) > 0
        and res.output.get("info", {}).get("general.architecture") == "llama",
        f"ok={res.ok} err={res.error_code} {res.output}",
    )

sys.exit(1 if fail else 0)

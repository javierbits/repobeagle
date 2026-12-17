#!/usr/bin/env python3
"""T14d: opaque model formats classified at actual inspection depth; TensorRT provenance."""

import json
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
import repobeagle.opaque_models as om
import repobeagle.workers as workers

fail = 0


def check(name, ok, detail=""):
    global fail
    print(("PASS " if ok else "FAIL ") + name + (f" — {detail}" if detail and not ok else ""))
    if not ok:
        fail = 1


with tempfile.TemporaryDirectory() as td:
    td = Path(td)
    # TensorRT with provenance metadata sidecar
    trt = td / "model.plan"
    trt.write_bytes(b"\x00\x00\x00" + b"TensorRT 8.6.1.6 engine" + b"\x00" * 64)
    res = om.inspect_path(trt)
    check(
        "TensorRT opaque engine identified without instantiating",
        res["format"] == "tensorrt"
        and res["opaque_engine"]
        and res["data_only_guarantee"] is False,
    )
    check(
        "TensorRT without compatibility metadata is unknown",
        not res["ok"] and any(g["code"] == "tensorrt_compatibility_unknown" for g in res["gaps"]),
        res,
    )
    sidecar = trt.with_suffix(".plan.metadata.json")
    sidecar.write_text(
        json.dumps(
            {
                "tensorrt_version": "8.6.1.6",
                "cuda_version": "12.2",
                "compute_capability": "8.6",
                "target_os": "linux",
                "arch": "x86_64",
            }
        )
    )
    res = om.inspect_path(trt)
    check(
        "TensorRT trusted metadata yields compatibility",
        res["ok"]
        and res["compatibility"]["known"]
        and res["compatibility"]["compute_capability"] == "8.6",
        res,
    )
    res = om.inspect_path(
        trt, {"trusted_metadata": {"compute_capability": "8.6", "tensorrt_version": "8.6"}}
    )
    check("TensorRT caller trusted metadata accepted", res["ok"])

    # TFLite
    tfl = td / "model.tflite"
    tfl.write_bytes(b"\x00\x00\x00\x00TFL3" + b"\x00" * 32)
    res = om.inspect_path(tfl)
    check(
        "TFLite classified at signature depth without data-only guarantee",
        res["format"] == "tflite"
        and res["inspection_depth"] == "signature"
        and res["data_only_guarantee"] is False
        and any(g["code"] == "opaque_internals_unavailable" for g in res["gaps"]),
    )
    bad = td / "bad.tflite"
    bad.write_bytes(b"not tflite")
    res = om.inspect_path(bad)
    check(
        "misnamed TFLite magic mismatch flagged",
        any(g["code"] == "tflite_magic_mismatch" for g in res["gaps"]),
    )

    # Core ML / OpenVINO / unknown opaque
    ml = td / "model.mlmodel"
    ml.write_bytes(b"\x00" * 32)
    res = om.inspect_path(ml)
    check(
        "Core ML opaque classified",
        res["format"] == "coreml" and res["data_only_guarantee"] is False,
    )
    ov = td / "model.xml"
    ov.write_text("<net name='m' version='10'></net>")
    res = om.inspect_path(ov)
    check(
        "OpenVINO XML classified",
        res["format"] == "openvino" and res["inspection_depth"] == "xml-header",
    )
    unknown = td / "mystery.xyz"
    unknown.write_bytes(b"\x01\x02")
    res = om.inspect_path(unknown)
    check(
        "unknown opaque format fails closed",
        not res["ok"] and any(g["code"] == "opaque_format_unknown" for g in res["gaps"]),
    )

    # Absent worker dependency for HDF5 deeper parser is individually reported
    h5 = td / "model.h5"
    h5.write_bytes(b"\x89HDF\r\n\x1a\n" + bytes([0]) + b"\x00" * 64)
    r = workers.run_parser("hdf5-meta", h5, mode="lightweight")
    check(
        "high-risk HDF5 worker unavailable in lightweight mode",
        not r.ok and r.error_code == "sandbox_unavailable",
    )

sys.exit(fail)

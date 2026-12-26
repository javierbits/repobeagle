#!/usr/bin/env python3
"""T14a/b: Keras ZIP configs/assets/weights and legacy HDF5 metadata inspection."""

import io
import json
import sys
import tempfile
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
import repobeagle.hdf5_inspect as h5
import repobeagle.keras_inspect as keras

fail = 0


def check(name, ok, detail=""):
    global fail
    print(("PASS " if ok else "FAIL ") + name + (f" — {detail}" if detail and not ok else ""))
    if not ok:
        fail = 1


HDF5 = b"\x89HDF\r\n\x1a\n" + bytes([0]) + b"\x00" * 7


def keras_zip(config=None, weights=True, assets=True, manifest=None):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        if config is not None:
            z.writestr("config.json", json.dumps(config))
        if manifest is not None:
            z.writestr("model_manifest.json", json.dumps(manifest))
        if weights:
            z.writestr("model.weights.h5", HDF5 + b"\x00" * 100)
        if assets:
            z.writestr("assets/vocab.txt", "a\nb\n")
    return buf.getvalue()


benign_config = {
    "class_name": "Sequential",
    "keras_version": "3.1.0",
    "config": {
        "class_name": "Sequential",
        "config": [{"class_name": "Dense", "config": {"units": 2}}],
    },
}
with tempfile.TemporaryDirectory() as td:
    td = Path(td)
    p = td / "model.keras"
    p.write_bytes(keras_zip(benign_config, manifest={"keras_version": "3.1.0"}))
    res = keras.inspect_path(p)
    check(
        "benign Keras ZIP inspected",
        res["ok"] and res["keras_version"] == "3.1.0" and res["assets"] == ["assets/vocab.txt"],
        res,
    )
    check("benign Keras data-only enforceable", res["data_only_enforceable"] is True)

    custom_config = {
        "class_name": "Sequential",
        "keras_version": "3.1.0",
        "config": {"config": [{"class_name": "MyCustomLayer", "module": "custom_pkg"}]},
    }
    p2 = td / "custom.keras"
    p2.write_bytes(keras_zip(custom_config))
    res = keras.inspect_path(p2)
    check(
        "custom Keras object detected",
        not res["ok"]
        and any(g["code"] == "custom_objects" for g in res["gaps"])
        and res["data_only_enforceable"] is False,
        res,
    )

    p3 = td / "old.keras"
    p3.write_bytes(keras_zip({**benign_config, "keras_version": "1.0.0"}))
    check(
        "unsupported Keras version is a gap",
        any(g["code"] == "unsupported_keras_version" for g in keras.inspect_path(p3)["gaps"]),
    )

    p4 = td / "noweights.keras"
    p4.write_bytes(keras_zip(benign_config, weights=False))
    res = keras.inspect_path(p4)
    check(
        "missing Keras weights is a gap",
        not res["ok"] and any(g["code"] == "weights_missing" for g in res["gaps"]),
    )

    p5 = td / "noconfig.keras"
    p5.write_bytes(keras_zip(None))
    res = keras.inspect_path(p5)
    check(
        "missing Keras config is a gap",
        not res["ok"] and any(g["code"] == "config_missing" for g in res["gaps"]),
    )

    p6 = td / "misnamed.keras"
    p6.write_bytes(b"not a zip")
    res = keras.inspect_path(p6)
    check(
        "misnamed Keras file rejected",
        not res["ok"] and any(g["code"] == "not_a_keras_zip" for g in res["gaps"]),
    )

    # HDF5 fixtures
    hdata = (
        HDF5
        + b"\x00" * 16
        + b'keras_version\x003.0.0\x00model_config\x00{"class_name":"Sequential"}\x00training_config\x00{}\x00'
        + b"\x00" * 32
    )
    hp = td / "model.h5"
    hp.write_bytes(hdata)
    res = h5.inspect_path(hp)
    check(
        "benign HDF5 metadata inspected", res["ok"] and "model_config" in res["metadata_keys"], res
    )
    check(
        "HDF5 reports actual inspection depth",
        res["inspection_depth"] == "superblock+metadata-strings",
    )

    hcustom = HDF5 + b"model_config\x00" + b"custom_objects\x00lambda\x00"
    res = h5.inspect_bytes(hcustom)
    check(
        "HDF5 custom objects/callable config detected",
        not res["ok"] and any(g["code"] == "hdf5_custom_objects" for g in res["gaps"]),
    )
    hext = HDF5 + b"model_config\x00ExternalLink\x00"
    res = h5.inspect_bytes(hext)
    check(
        "HDF5 external links not followed and flagged",
        not res["ok"] and any(g["code"] == "hdf5_external_links" for g in res["gaps"]),
    )
    hver = b"\x89HDF\r\n\x1a\n" + bytes([9]) + b"model_config\x00"
    check(
        "unsupported HDF5 version flagged",
        any(
            g["code"] == "unsupported_hdf5_superblock_version"
            for g in h5.inspect_bytes(hver)["gaps"]
        ),
    )
    hpart = HDF5 + b"keras_version\x003\x00"
    res = h5.inspect_bytes(hpart)
    check(
        "partial HDF5 without model_config is a gap",
        not res["ok"] and any(g["code"] == "hdf5_model_config_missing" for g in res["gaps"]),
    )
    mis = td / "misnamed.h5"
    mis.write_bytes(b"not hdf5")
    check("misnamed HDF5 rejected", not h5.inspect_path(mis)["ok"])

# Review regressions: Lambda/TFSMLayer are unsafe and depth truncation is a gap
with tempfile.TemporaryDirectory() as td:
    td = Path(td)
    lambda_config = {
        "class_name": "Sequential",
        "keras_version": "3.1.0",
        "config": [
            {"class_name": "InputLayer", "config": {}},
            {"class_name": "Lambda", "config": {"function": "x * 2"}},
        ],
    }
    p_lambda = td / "lambda.keras"
    p_lambda.write_bytes(keras_zip(lambda_config))
    res = keras.inspect_path(p_lambda)
    check(
        "list-form Lambda is treated as unsafe custom code",
        not res["ok"]
        and any(
            g["code"] == "custom_objects" and "Lambda" in g.get("classes", []) for g in res["gaps"]
        ),
        res,
    )

    tfsm_config = {
        "class_name": "Sequential",
        "keras_version": "3.1.0",
        "config": [{"class_name": "TFSMLayer", "config": {"filepath": "/tmp/model"}}],
    }
    p_tfsm = td / "tfsm.keras"
    p_tfsm.write_bytes(keras_zip(tfsm_config))
    res = keras.inspect_path(p_tfsm)
    check(
        "TFSMLayer is treated as unsafe custom code",
        not res["ok"]
        and any(
            g["code"] == "custom_objects" and "TFSMLayer" in g.get("classes", [])
            for g in res["gaps"]
        ),
        res,
    )

    nested = {"class_name": "__lambda__", "config": {}}
    for _ in range(70):
        nested = {"config": [nested]}
    deep_config = {
        "class_name": "Sequential",
        "keras_version": "3.1.0",
        "config": nested,
    }
    p_deep = td / "deep.keras"
    p_deep.write_bytes(keras_zip(deep_config))
    res = keras.inspect_path(p_deep)
    check(
        "deeply nested __lambda__ hits the depth limit and reports a gap",
        not res["ok"] and any(g["code"] == "config_depth_limit" for g in res["gaps"]),
        res,
    )

    # a decoy assets/config.json must not stand in for the real root config.json
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("assets/config.json", json.dumps(benign_config))
        z.writestr(
            "config.json",
            json.dumps(
                {
                    "class_name": "Sequential",
                    "keras_version": "3.1.0",
                    "config": {
                        "class_name": "Sequential",
                        "config": [{"class_name": "Lambda", "config": {}}],
                    },
                }
            ),
        )
        z.writestr("model.weights.h5", HDF5 + b"\x00" * 100)
    p_decoy = td / "decoy.keras"
    p_decoy.write_bytes(buf.getvalue())
    res = keras.inspect_path(p_decoy)
    check(
        "decoy assets/config.json cannot hide the root Lambda config",
        not res["ok"]
        and any(
            g["code"] == "custom_objects" and "Lambda" in g.get("classes", []) for g in res["gaps"]
        ),
        res,
    )

    buf2 = io.BytesIO()
    with zipfile.ZipFile(buf2, "w") as z:
        z.writestr("assets/config.json", json.dumps(benign_config))
        z.writestr("model.weights.h5", HDF5 + b"\x00" * 100)
    p_no_root = td / "no-root-config.keras"
    p_no_root.write_bytes(buf2.getvalue())
    res = keras.inspect_path(p_no_root)
    check(
        "nested config.json without a root config.json is config_missing",
        not res["ok"] and any(g["code"] == "config_missing" for g in res["gaps"]),
        res,
    )

sys.exit(fail)

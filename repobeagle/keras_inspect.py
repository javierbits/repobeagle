"""Keras ZIP config, assets and weights inspection (T14a)."""

from __future__ import annotations

import json
import zipfile
from collections.abc import Mapping
from pathlib import Path
from typing import Any

MAX_MEMBERS = 5000
MAX_MEMBER_BYTES = 16 * 1024 * 1024
MAX_CONFIG_DEPTH = 64
KNOWN_KERAS_CLASSES = frozenset(
    {
        "Sequential",
        "Functional",
        "Model",
        "InputLayer",
        "Dense",
        "Conv1D",
        "Conv2D",
        "Conv3D",
        "MaxPooling1D",
        "MaxPooling2D",
        "AveragePooling1D",
        "AveragePooling2D",
        "Flatten",
        "Dropout",
        "BatchNormalization",
        "LayerNormalization",
        "Activation",
        "ReLU",
        "LeakyReLU",
        "Softmax",
        "Embedding",
        "LSTM",
        "GRU",
        "SimpleRNN",
        "Bidirectional",
        "Attention",
        "MultiHeadAttention",
        "Add",
        "Subtract",
        "Multiply",
        "Concatenate",
        "Reshape",
        "Permute",
        "GlobalAveragePooling1D",
        "GlobalAveragePooling2D",
        "GlobalMaxPooling2D",
        "ZeroPadding2D",
        "UpSampling2D",
        "TextVectorization",
        "Normalization",
        "StringLookup",
        "IntegerLookup",
        "CategoryEncoding",
        "Tokenizer",
        "TransformerEncoder",
        "TransformerDecoder",
    }
)


def _walk_config(
    obj: Any,
    custom: list[dict[str, Any]],
    unknown_modules: list[str],
    depth: int = 0,
    depth_limited: list[bool] | None = None,
) -> None:
    if depth > MAX_CONFIG_DEPTH:
        if depth_limited is not None and not depth_limited:
            depth_limited.append(True)
        return
    if isinstance(obj, dict):
        cls = obj.get("class_name")
        module = obj.get("module")
        registered = obj.get("registered_name")
        if isinstance(cls, str) and cls not in KNOWN_KERAS_CLASSES:
            custom.append({"class_name": cls, "module": module, "registered_name": registered})
        if (
            isinstance(module, str)
            and module
            and not module.startswith(("keras", "tensorflow.keras"))
        ):
            if module not in unknown_modules:
                unknown_modules.append(module)
        for v in obj.values():
            _walk_config(v, custom, unknown_modules, depth + 1, depth_limited)
    elif isinstance(obj, list):
        for v in obj:
            _walk_config(v, custom, unknown_modules, depth + 1, depth_limited)


def inspect_path(path: str | Path, options: Mapping[str, Any] | None = None) -> dict[str, Any]:
    p = Path(path)
    gaps: list[dict[str, Any]] = []
    try:
        if p.is_symlink() or not p.is_file():
            return {"ok": False, "format": "keras", "gaps": [{"code": "not_a_regular_file"}]}
        if not zipfile.is_zipfile(p):
            return {
                "ok": False,
                "format": "keras",
                "inspection_depth": "structure",
                "gaps": [{"code": "not_a_keras_zip"}],
            }
        with zipfile.ZipFile(p) as z:
            infos = z.infolist()
            if len(infos) > MAX_MEMBERS:
                gaps.append({"code": "member_limit", "limit": MAX_MEMBERS})
            names = [i.filename for i in infos if not i.is_dir()]
            if any(
                i.filename.startswith("/") or ".." in i.filename.split("/") or "\\" in i.filename
                for i in infos
            ):
                gaps.append({"code": "unsafe_member_path"})
            if any(i.flag_bits & 1 for i in infos):
                gaps.append({"code": "encrypted_member"})
            assets = [n for n in names if n.startswith("assets/")]
            # Keras 3 archives put these at the root. Nested decoys (e.g. assets/config.json)
            # must never stand in for the real root config or weights member.
            config_name = "config.json" if "config.json" in names else None
            manifest_name = "model_manifest.json" if "model_manifest.json" in names else None
            weights_name = next(
                (n for n in ("model.weights.h5", "model.h5") if n in names),
                None,
            )
            config: Any = None
            keras_version = None
            if config_name:
                info = z.getinfo(config_name)
                if info.file_size > MAX_MEMBER_BYTES:
                    gaps.append({"code": "config_too_large", "member": config_name})
                else:
                    try:
                        config = json.loads(z.read(info).decode("utf-8"))
                    except Exception as ex:
                        gaps.append({"code": "config_invalid", "reason": str(ex)[:200]})
            else:
                gaps.append({"code": "config_missing"})
            if manifest_name:
                try:
                    manifest = json.loads(z.read(z.getinfo(manifest_name)).decode("utf-8"))
                    keras_version = manifest.get("keras_version")
                except Exception as ex:
                    gaps.append({"code": "manifest_invalid", "reason": str(ex)[:200]})
            elif config and isinstance(config, dict):
                keras_version = config.get("keras_version")
            if not weights_name:
                gaps.append({"code": "weights_missing"})
            custom: list[dict[str, Any]] = []
            unknown_modules: list[str] = []
            depth_limited: list[bool] = []
            _walk_config(config, custom, unknown_modules, 0, depth_limited)
            if depth_limited:
                gaps.append({"code": "config_depth_limit", "limit": MAX_CONFIG_DEPTH})
            if custom:
                gaps.append(
                    {
                        "code": "custom_objects",
                        "classes": sorted({c["class_name"] for c in custom}),
                    }
                )
            if unknown_modules:
                gaps.append({"code": "custom_modules", "modules": unknown_modules[:10]})
            if keras_version and not str(keras_version).startswith(("2.", "3.")):
                gaps.append({"code": "unsupported_keras_version", "version": keras_version})
            # Weight container structure check (HDF5 signature).
            weights_info = None
            if weights_name:
                info = z.getinfo(weights_name)
                head = z.open(info).read(16)
                if not head.startswith(b"\x89HDF\r\n\x1a\n"):
                    gaps.append({"code": "weights_not_hdf5", "member": weights_name})
                else:
                    weights_info = {"member": weights_name, "size": info.file_size}
            ok = not gaps
            return {
                "ok": ok,
                "format": "keras",
                "inspection_depth": "config+weights-signature",
                "keras_version": keras_version,
                "config_present": config is not None,
                "assets": assets,
                "weights": weights_info,
                "custom_objects": custom,
                "unknown_modules": unknown_modules,
                "data_only_enforceable": not custom and not unknown_modules and bool(weights_info),
                "gaps": gaps,
            }
    except zipfile.BadZipFile as ex:
        return {
            "ok": False,
            "format": "keras",
            "gaps": [{"code": "not_a_keras_zip", "reason": str(ex)}],
        }
    except OSError as ex:
        return {"ok": False, "format": "keras", "gaps": [{"code": "unreadable", "reason": str(ex)}]}

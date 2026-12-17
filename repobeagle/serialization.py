"""Static pickle and PyTorch archive inspection (T12).

Uses `pickletools` to walk opcodes without calling `pickle.load`, `torch.load`, any
reducer, import or constructor. Recognized data-only globals are allowlisted by a
versioned policy; execution-capable references and unresolved dynamic behavior are
reported explicitly and automatic loading is held where behavior is unresolved.
"""

from __future__ import annotations

import io
import pickletools
import zipfile
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

SYMBOL_POLICY_VERSION = 1
MAX_PICKLE_BYTES = 16 * 1024 * 1024
MAX_OPCODES = 200_000
MAX_ZIP_MEMBERS = 5000
MAX_NESTING = 4
MAX_MEMBER_BYTES = 16 * 1024 * 1024

ALLOWED_GLOBALS: dict[str, frozenset[str]] = {
    "collections": frozenset({"OrderedDict", "defaultdict"}),
    "builtins": frozenset(
        {
            "set",
            "frozenset",
            "dict",
            "list",
            "tuple",
            "str",
            "int",
            "float",
            "bool",
            "bytes",
            "bytearray",
            "slice",
            "range",
            "complex",
        }
    ),
    "__builtin__": frozenset(
        {
            "set",
            "frozenset",
            "dict",
            "list",
            "tuple",
            "str",
            "int",
            "float",
            "bool",
            "bytes",
            "slice",
            "range",
            "complex",
        }
    ),
    "torch._utils": frozenset(
        {
            "_rebuild_tensor",
            "_rebuild_tensor_v2",
            "_rebuild_parameter",
            "_rebuild_parameter_with_state",
            "_rebuild_qtensor",
            "_rebuild_sparse_tensor",
            "_rebuild_device_tensor_from_numpy",
        }
    ),
    "torch": frozenset(
        {
            "Tensor",
            "Size",
            "device",
            "float32",
            "float16",
            "bfloat16",
            "int64",
            "int32",
            "int16",
            "int8",
            "uint8",
            "bool",
            "float64",
            "complex64",
            "complex128",
        }
    ),
    "torch.storage": frozenset({"_load_from_bytes"}),
    "torch.nn.parameter": frozenset({"Parameter"}),
    "numpy.core.multiarray": frozenset({"_reconstruct", "scalar"}),
    "numpy": frozenset({"ndarray", "dtype"}),
    "_codecs": frozenset({"encode"}),
}

DANGEROUS_GLOBALS: dict[str, frozenset[str]] = {
    "os": frozenset(
        {
            "system",
            "popen",
            "execv",
            "execve",
            "execl",
            "execlp",
            "execvp",
            "spawnv",
            "spawnl",
            "fork",
            "remove",
            "unlink",
            "rmdir",
            "chmod",
            "chown",
            "kill",
        }
    ),
    "posix": frozenset({"system", "popen", "execv", "execve", "fork", "kill"}),
    "subprocess": frozenset({"Popen", "run", "call", "check_call", "check_output", "getoutput"}),
    "builtins": frozenset(
        {
            "eval",
            "exec",
            "compile",
            "__import__",
            "open",
            "input",
            "breakpoint",
            "getattr",
            "setattr",
            "delattr",
            "globals",
            "locals",
            "vars",
        }
    ),
    "__builtin__": frozenset(
        {
            "eval",
            "exec",
            "compile",
            "__import__",
            "open",
            "input",
            "breakpoint",
            "getattr",
            "setattr",
            "delattr",
        }
    ),
    "importlib": frozenset({"import_module", "__import__"}),
    "ctypes": frozenset({"CDLL", "cdll", "windll", "PyDLL", "cast", "addressof"}),
    "socket": frozenset({"socket", "create_connection"}),
    "http.client": frozenset({"HTTPConnection", "HTTPSConnection"}),
    "urllib.request": frozenset({"urlopen", "urlretrieve"}),
    "shutil": frozenset({"rmtree", "move", "copy", "copyfile"}),
    "sys": frozenset({"exit", "modules", "path"}),
}

EXECUTION_CAPABLE_OPCODES = frozenset(
    {"REDUCE", "BUILD", "NEWOBJ", "NEWOBJ_EX", "INST", "OBJ", "EXT1", "EXT2", "EXT4"}
)


@dataclass
class GlobalRef:
    module: str
    name: str
    classification: str  # data_only | execution_capable | unresolved
    opcode: str = ""
    position: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "module": self.module,
            "name": self.name,
            "classification": self.classification,
            "opcode": self.opcode,
            "position": self.position,
        }


def classify_global(module: str, name: str) -> str:
    mod = str(module or "")
    nm = str(name or "")
    if nm in DANGEROUS_GLOBALS.get(mod, frozenset()):
        return "execution_capable"
    if nm in ALLOWED_GLOBALS.get(mod, frozenset()):
        return "data_only"
    # submodule paths of known dangerous modules
    for prefix, names in DANGEROUS_GLOBALS.items():
        if mod == prefix or mod.startswith(prefix + "."):
            if nm in names:
                return "execution_capable"
    return "unresolved"


def _is_unicode_op(opname: str) -> bool:
    return opname in (
        "SHORT_BINUNICODE",
        "BINUNICODE",
        "UNICODE",
        "BINUNICODE8",
        "SHORT_BINSTRING",
        "BINSTRING",
        "STRING",
    )


def _decode_arg(opname: str, arg: Any) -> Any:
    if _is_unicode_op(opname) and isinstance(arg, (bytes, bytearray)):
        return bytes(arg).decode("utf-8", "replace")
    return arg


def inspect_pickle_bytes(
    data: bytes,
    *,
    max_ops: int = MAX_OPCODES,
    max_bytes: int = MAX_PICKLE_BYTES,
) -> dict[str, Any]:
    """Statically inspect one pickle stream. Never deserializes or imports anything."""
    gaps: list[dict[str, Any]] = []
    if len(data) > max_bytes:
        return {
            "ok": False,
            "classification": "unsupported",
            "safe_to_load": False,
            "protocol": None,
            "globals": [],
            "persistent_refs": [],
            "opcode_count": 0,
            "gaps": [{"code": "pickle_too_large", "size": len(data), "limit": max_bytes}],
            "symbol_policy_version": SYMBOL_POLICY_VERSION,
        }
    protocol = data[0] - 0x80 if data and 0x80 <= data[0] <= 0x85 else None
    if data and data[0] == 0x80:
        if len(data) < 2:
            return {
                "ok": False,
                "classification": "incomplete",
                "safe_to_load": False,
                "protocol": None,
                "globals": [],
                "persistent_refs": [],
                "opcode_count": 0,
                "gaps": [{"code": "pickle_truncated_header"}],
                "symbol_policy_version": SYMBOL_POLICY_VERSION,
            }
        proto_ver = data[1]
        if proto_ver > 5:
            return {
                "ok": False,
                "classification": "unsupported",
                "safe_to_load": False,
                "protocol": proto_ver,
                "globals": [],
                "persistent_refs": [],
                "opcode_count": 0,
                "gaps": [{"code": "unsupported_pickle_protocol", "protocol": proto_ver}],
                "symbol_policy_version": SYMBOL_POLICY_VERSION,
            }
        protocol = proto_ver
    refs: list[GlobalRef] = []
    persistent_refs: list[dict[str, Any]] = []
    opcode_count = 0
    saw_stop = False
    stack: list[Any] = []
    marks: list[int] = []
    try:
        for op, arg, pos in pickletools.genops(io.BytesIO(data)):
            opcode_count += 1
            if opcode_count > max_ops:
                return {
                    "ok": False,
                    "classification": "incomplete",
                    "safe_to_load": False,
                    "protocol": protocol,
                    "globals": [r.to_dict() for r in refs],
                    "persistent_refs": persistent_refs,
                    "opcode_count": opcode_count,
                    "gaps": [{"code": "pickle_opcode_limit", "limit": max_ops}],
                    "symbol_policy_version": SYMBOL_POLICY_VERSION,
                }
            if pos is None:
                raise ValueError("missing pickle opcode offset")
            name = op.name
            if name == "GLOBAL":
                mod, _, nm = str(arg).partition(" ")
                if not nm:
                    # pickletools gives "module name" with a space
                    parts = str(arg).split()
                    mod = parts[0] if parts else ""
                    nm = parts[1] if len(parts) > 1 else ""
                refs.append(GlobalRef(mod, nm, classify_global(mod, nm), name, pos))
            elif name == "STACK_GLOBAL":
                if len(stack) >= 2 and isinstance(stack[-1], str) and isinstance(stack[-2], str):
                    mod, nm = stack[-2], stack[-1]
                    refs.append(GlobalRef(mod, nm, classify_global(mod, nm), name, pos))
                    stack = stack[:-2]
                else:
                    refs.append(GlobalRef("", "", "unresolved", name, pos))
                    gaps.append({"code": "stack_global_unresolved", "position": pos})
            elif name in ("EXT1", "EXT2", "EXT4"):
                refs.append(GlobalRef("extension-registry", str(arg), "unresolved", name, pos))
            elif name in ("PERSID", "BINPERSID"):
                val = arg if name == "PERSID" else (stack[-1] if stack else None)
                persistent_refs.append(
                    {
                        "opcode": name,
                        "position": pos,
                        "value": val
                        if isinstance(val, (str, int, tuple, list))
                        else str(type(val).__name__),
                    }
                )
            elif name == "STOP":
                saw_stop = True
            # Minimal symbolic stack for STACK_GLOBAL resolution.
            if _is_unicode_op(name):
                stack.append(_decode_arg(name, arg))
            elif name in ("NONE",):
                stack.append(None)
            elif name in ("NEWTRUE", "NEWFALSE"):
                stack.append(name == "NEWTRUE")
            elif name in ("BININT", "BININT1", "BININT2", "LONG", "LONG1", "LONG4", "INT"):
                stack.append(arg)
            elif name in ("MARK",):
                marks.append(len(stack))
            elif name in ("POP",):
                if stack:
                    stack.pop()
            elif name in (
                "TUPLE",
                "LIST",
                "DICT",
                "SET",
                "FROZENSET",
                "EMPTY_TUPLE",
                "EMPTY_LIST",
                "EMPTY_DICT",
                "EMPTY_SET",
            ):
                if name.startswith("EMPTY"):
                    stack.append(None)
                else:
                    start = marks.pop() if marks else 0
                    stack = stack[:start] + [None]
            elif name in ("APPEND", "APPENDS", "SETITEM", "SETITEMS", "ADDITEMS"):
                if name.endswith("S"):
                    start = marks.pop() if marks else len(stack)
                    stack = stack[:start]
                elif stack:
                    stack.pop()
                stack.append(None)
            elif name in ("STACK_GLOBAL",):
                stack.append(None)
            elif name in EXECUTION_CAPABLE_OPCODES:
                stack.append(None)
    except ValueError as ex:
        low = str(ex).lower()
        is_incomplete = any(
            word in low
            for word in (
                "truncated",
                "not enough",
                "exhausted",
                "before seeing stop",
                "unexpected end",
            )
        )
        return {
            "ok": False,
            "classification": "incomplete" if is_incomplete else "unsupported",
            "safe_to_load": False,
            "protocol": protocol,
            "globals": [r.to_dict() for r in refs],
            "persistent_refs": persistent_refs,
            "opcode_count": opcode_count,
            "gaps": [{"code": "pickle_parse_error", "reason": str(ex)[:200]}],
            "symbol_policy_version": SYMBOL_POLICY_VERSION,
        }
    except Exception as ex:
        return {
            "ok": False,
            "classification": "unsupported",
            "safe_to_load": False,
            "protocol": protocol,
            "globals": [r.to_dict() for r in refs],
            "persistent_refs": persistent_refs,
            "opcode_count": opcode_count,
            "gaps": [{"code": "pickle_parse_error", "reason": f"{type(ex).__name__}: {ex}"[:200]}],
            "symbol_policy_version": SYMBOL_POLICY_VERSION,
        }
    if not saw_stop:
        gaps.append({"code": "pickle_truncated_stream"})
    execution = [r for r in refs if r.classification == "execution_capable"]
    unresolved = [r for r in refs if r.classification == "unresolved"]
    if not saw_stop:
        classification = "incomplete"
    elif execution:
        classification = "execution_capable"
    elif unresolved:
        classification = "unresolved"
    else:
        classification = "data_only"
    for r in execution:
        gaps.append({"code": "execution_capable_global", "module": r.module, "name": r.name})
    for r in unresolved:
        gaps.append({"code": "unresolved_global", "module": r.module, "name": r.name})
    return {
        "ok": classification == "data_only",
        "classification": classification,
        "safe_to_load": classification == "data_only",
        "protocol": protocol,
        "globals": [r.to_dict() for r in refs],
        "persistent_refs": persistent_refs,
        "opcode_count": opcode_count,
        "gaps": gaps,
        "symbol_policy_version": SYMBOL_POLICY_VERSION,
    }


def _zip_member_names(z: zipfile.ZipFile, limit: int = MAX_ZIP_MEMBERS) -> list[dict[str, Any]]:
    out = []
    for info in z.infolist()[:limit]:
        out.append(
            {
                "name": info.filename,
                "size": info.file_size,
                "compressed": info.compress_size,
                "encrypted": bool(info.flag_bits & 1),
                "type": "dir" if info.is_dir() else "file",
            }
        )
    return out


def _safe_member_name(name: str) -> bool:
    if not name or name.startswith("/") or "\\" in name or ".." in name.split("/"):
        return False
    return True


def inspect_pytorch_zip(
    path: str | Path,
    *,
    max_depth: int = MAX_NESTING,
    max_members: int = MAX_ZIP_MEMBERS,
    max_member_bytes: int = MAX_MEMBER_BYTES,
) -> dict[str, Any]:
    """Inspect a ZIP/PyTorch archive statically with bounded nested enumeration."""
    gaps: list[dict[str, Any]] = []
    members_all: list[dict[str, Any]] = []
    pickle_results: list[dict[str, Any]] = []
    storage_members: list[str] = []
    persistent_missing: list[str] = []

    def walk(z: zipfile.ZipFile, prefix: str, depth: int):
        if depth > max_depth:
            gaps.append({"code": "archive_depth_limit", "prefix": prefix})
            return
        infos = z.infolist()
        if len(infos) > max_members:
            gaps.append({"code": "archive_member_limit", "limit": max_members})
        for info in infos[:max_members]:
            name = info.filename
            full = f"{prefix}!/{name}" if prefix else name
            members_all.append(
                {
                    "path": full,
                    "size": info.file_size,
                    "type": "dir" if info.is_dir() else "file",
                    "encrypted": bool(info.flag_bits & 1),
                }
            )
            if not _safe_member_name(name):
                gaps.append({"code": "unsafe_member_path", "path": full})
                continue
            if info.is_dir():
                continue
            if info.flag_bits & 1:
                gaps.append({"code": "encrypted_member", "path": full})
                continue
            low = name.lower()
            if low.endswith("data.pkl") or low.endswith(".pkl"):
                if info.file_size > max_member_bytes:
                    gaps.append({"code": "member_too_large", "path": full})
                    continue
                try:
                    raw = z.read(info)[: max_member_bytes + 1]
                except Exception as ex:
                    gaps.append({"code": "member_unreadable", "path": full, "reason": str(ex)})
                    continue
                res = inspect_pickle_bytes(raw)
                res["member"] = full
                pickle_results.append(res)
                if res.get("persistent_refs") and low.endswith("data.pkl"):
                    pass
            elif low.endswith((".safetensors", ".json", ".version")):
                continue
            else:
                if "/data/" in low or low.startswith("data/") or "storage" in low:
                    storage_members.append(name)
                if low.endswith((".zip", ".whl", ".jar")):
                    if info.file_size <= max_member_bytes:
                        try:
                            nested = zipfile.ZipFile(io.BytesIO(z.read(info)))
                            walk(nested, full, depth + 1)
                        except Exception as ex:
                            gaps.append(
                                {
                                    "code": "nested_archive_unreadable",
                                    "path": full,
                                    "reason": str(ex),
                                }
                            )
                    else:
                        gaps.append({"code": "member_too_large", "path": full})

    try:
        with zipfile.ZipFile(path) as z:
            walk(z, "", 1)
    except zipfile.BadZipFile as ex:
        return {
            "ok": False,
            "classification": "unsupported",
            "safe_to_load": False,
            "members": [],
            "pickles": [],
            "storage_members": [],
            "gaps": [{"code": "not_a_zip", "reason": str(ex)}],
        }
    has_pytorch_layout = any(str(p.get("member", "")).endswith("data.pkl") for p in pickle_results)
    if not pickle_results:
        gaps.append({"code": "no_pickle_member"})
        classification = "unsupported"
    else:
        classes = [p["classification"] for p in pickle_results]
        if any(c == "execution_capable" for c in classes):
            classification = "execution_capable"
        elif any(c == "unresolved" for c in classes):
            classification = "unresolved"
        elif any(c in ("incomplete", "unsupported") for c in classes):
            classification = "incomplete"
        else:
            classification = "data_only"
    # Persistent references should resolve to archive storage members.
    for p in pickle_results:
        for pref in p.get("persistent_refs") or []:
            val = str(pref.get("value") or pref.get("opcode") or "")
            if has_pytorch_layout and not storage_members:
                persistent_missing.append(val)
            elif has_pytorch_layout and storage_members:
                pass
    if persistent_missing:
        gaps.append({"code": "persistent_reference_unresolved", "refs": persistent_missing[:10]})
        classification = "unresolved"
    for p in pickle_results:
        for g in p.get("gaps") or []:
            gaps.append({**g, "member": p.get("member")})
    return {
        "ok": classification == "data_only" and not gaps,
        "classification": classification,
        "safe_to_load": classification == "data_only" and not gaps,
        "layout": "pytorch-zip" if has_pytorch_layout else "zip",
        "members": members_all[:max_members],
        "pickles": pickle_results,
        "storage_members": sorted(storage_members),
        "gaps": gaps,
        "symbol_policy_version": SYMBOL_POLICY_VERSION,
    }


def inspect_path(path: str | Path, options: Mapping[str, Any] | None = None) -> dict[str, Any]:
    """Inspect a standalone pickle or PyTorch/ZIP archive by structure."""
    opts = dict(options or {})
    p = Path(path)
    try:
        st = p.lstat()
        if p.is_symlink() or not p.is_file():
            return {
                "ok": False,
                "classification": "unsupported",
                "safe_to_load": False,
                "gaps": [{"code": "not_a_regular_file"}],
            }
        size = st.st_size
        if size > int(opts.get("max_bytes", MAX_PICKLE_BYTES)) and p.suffix.lower() not in (
            ".zip",
            ".pt",
            ".pth",
            ".ckpt",
            ".bin",
        ):
            return {
                "ok": False,
                "classification": "unsupported",
                "safe_to_load": False,
                "gaps": [{"code": "pickle_too_large", "size": size}],
            }
        with open(p, "rb") as fh:
            head = fh.read(8)
        if head[:4] == b"PK\x03\x04" or head[:4] == b"PK\x05\x06":
            return inspect_pytorch_zip(
                p,
                max_depth=int(opts.get("max_depth", MAX_NESTING)),
                max_members=int(opts.get("max_members", MAX_ZIP_MEMBERS)),
                max_member_bytes=int(opts.get("max_member_bytes", MAX_MEMBER_BYTES)),
            )
        with open(p, "rb") as fh:
            data = fh.read(MAX_PICKLE_BYTES + 1)
        return inspect_pickle_bytes(data)
    except OSError as ex:
        return {
            "ok": False,
            "classification": "unsupported",
            "safe_to_load": False,
            "gaps": [{"code": "unreadable", "reason": str(ex)}],
        }


def fickling_adapter(data: bytes) -> dict[str, Any]:
    """Optional isolated static Fickling adapter; never required on the host."""
    import importlib.util

    if importlib.util.find_spec("fickling") is None:
        return {"available": False, "reason": "fickling not installed (optional adapter)"}
    return {
        "available": False,
        "reason": "fickling adapter API not pinned in this environment; stdlib path is authoritative",
    }


def compare_adapters(data: bytes) -> dict[str, Any]:
    """Compare the minimal stdlib path with the optional Fickling adapter."""
    std = inspect_pickle_bytes(data)
    fick = fickling_adapter(data)
    return {
        "stdlib": {
            "classification": std.get("classification"),
            "globals": std.get("globals"),
            "opcode_count": std.get("opcode_count"),
            "symbol_policy_version": SYMBOL_POLICY_VERSION,
        },
        "fickling": fick,
        "agreement": None
        if not fick.get("available")
        else fick.get("classification") == std.get("classification"),
    }

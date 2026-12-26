"""Static inspection of safetensors tensor payload bytes.

`modelmeta.py` proves the header is structurally valid; this module reads the bytes
the header points at, as bounded deterministic windows, and never loads or executes
the model. It looks for four kinds of evidence:

- recognizable content: validated ELF/PE/Mach-O, archives, compressed streams,
  pickle streams, scripts and long text, in raw payload bytes, byte lanes and low
  element bit planes;
- numerical violations: NaN/Inf, invalid BOOL bytes, non-positive quant scales and
  NaN payload diversity;
- raw blobs that are statistically implausible as trained float weights, using the
  exponent-field distribution (not LSB entropy: real float weights have near-uniform
  low mantissa bits);
- file-level polyglots (ZIP/PDF/TAR tails) that leave the safetensors view valid.

Coverage is explicit and bounded by `BEAGLE_MODEL_PAYLOAD_MAX_BYTES` (default 8 MiB
per file; `0` disables payload inspection; a negative value or `full` reads every
payload byte). Pure stdlib, deterministic, no model execution.
"""

from __future__ import annotations

import bisect
import collections
import errno
import hashlib
import heapq
import io
import itertools
import json
import math
import os
import pickletools
import re
import stat
import struct
import zlib
from collections.abc import Callable
from pathlib import Path
from typing import Any

from .modelmeta import SAFETENSORS_BITS as _KNOWN_BITS

DEFAULT_PAYLOAD_BYTES = 8 << 20
SCAN_CHUNK = 1 << 20
MAX_TENSORS = 4096
MAX_ISSUES_PER_RULE = 6
MAX_SEEN = 4096
BITPLANE_GLOBAL_BUDGET = 128 << 10
BITPLANE_PER_TENSOR = 8 << 10
LANE_SOURCE_BYTES = 32 << 10
LANE_CARRY = 32 << 10
BUDGET_WINDOW = 1 << 20
ZIP_LOCAL_MAX = (1 << 20) + 4096
SCRIPT_LOOKAHEAD = 1024
EXPONENT_BLOCK = 4096
CONTENT_CARRY = (1 << 20) + 8192  # forward lookahead plus 4 KiB backward context
GZIP_HEADER_CAP = (1 << 20) + 4096 - 65536 - 8
_TEXT_LANES = {"F16": 0, "BF16": 0, "F32": 2, "F64": 6}
MAX_EXTENTS = 256
MAX_CENTRAL_DIR = 1 << 20
MAX_ZIP_ENTRIES = 256
LZMA_MEMLIMIT = 16 << 20

PRINTABLE_RE = re.compile(rb"[\x20-\x7e]{16,}")
NONPRINT_RE = re.compile(rb"[^\x20-\x7e]")
B64_RE = re.compile(rb"[A-Za-z0-9+/]{128,}={0,2}")
B64_RUN_RE = re.compile(rb"[A-Za-z0-9+/=]+")
B64_CHARS = frozenset(b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=")
SCRIPT_RE = re.compile(
    rb"(?i)(?:"
    rb"powershell(?:\.exe)?\s{1,16}(?:-\w{1,64}\s{1,16}){0,8}(?:-enc|-encodedcommand|-c|-command)\b|"
    rb"(?:/bin/|/usr/bin/)(?:ba|z|da|k)?sh\b|"
    rb"(?:^|[;&|]\s{0,16}|[\x00-\x1f\x7f-\xff])(?:ba|z|da|k)?sh\s{1,16}-c\b|"
    rb"cmd(?:\.exe)?\s{1,16}/[ck]\b|"
    rb"(?:curl|wget)\b[^\r\n]{0,120}?https?://|"
    rb"base64\s{1,16}(?:-d|--decode)\b|"
    rb"(?:python[0-9.]{0,8}|perl|ruby|node)\s{1,16}-[ce]\b|"
    rb"(?:eval|exec)\s{0,16}\(\s{0,16}[b'r\"]|"
    rb"os\.system\s{0,16}\(|subprocess\.(?:run|Popen|call|check_output)\s{0,16}\(|"
    rb"(?:chmod\s{1,16}\+x|mkfifo|nc\s{1,16}-e|ncat\s{1,16}-e)\b|"
    rb"(?<=[\x20-\x7e]{8})\|\s{1,16}(?:ba|z|da|k)?sh\b|"
    rb"/dev/tcp/|"
    rb"import\s{1,16}(?:os|subprocess|socket|ctypes)\b"
    rb")"
)
URL_SCRIPT_RE = re.compile(rb"(?i)https?://[^\s\"'<>]{1,512}?\.(?:sh|py|bin|exe)(?:\b|[?#])")
SHEBANG_RE = re.compile(
    rb"#!\s{0,16}/(?:usr/)?bin/(?:env\s{1,16})?(?:sh|bash|zsh|dash|python[0-9.]{0,8}|perl|ruby|node)\b"
)
PICKLE_TEXT_RE = re.compile(
    rb"[ci](?:__builtin__|os|posix|nt|subprocess|builtins|ctypes|socket|"
    rb"urllib\.request|urllib|http\.client|shutil|pty|commands|webbrowser|runpy|"
    rb"importlib|codecs)\n[a-zA-Z_][a-zA-Z0-9_]{0,511}\n"
)
MAGIC_RE = re.compile(
    rb"\x7fELF|PE\x00\x00|PK\x03\x04|PK\x05\x06|\x1f\x8b\x08|"
    rb"\xfd7zXZ\x00|\x28\xb5\x2f\xfd|7z\xbc\xaf\x27\x1c|"
    rb"%PDF-|\x89PNG\r\n\x1a\n|\x00asm\x01\x00\x00\x00|"
    rb"SQLite format 3\x00|\xcf\xfa\xed\xfe|\xce\xfa\xed\xfe|"
    rb"\xca\xfe\xba\xbe|\xfe\xed\xfa\xcf|\xfe\xed\xfa\xce|"
    rb"\x80\x02|\x80\x03|\x80\x04|\x80\x05"
)

# Multiplicative scale names only; zero points and codebooks may legitimately
# contain zero or negative values.
SCALE_NAME_RE = re.compile(
    r"(?:^|\.)(?:scales?|inv_scales?|weight_scale|input_scale|output_scale|"
    r"act_scale|absmax)(?:\.|$)|\.(?:scales?)$",
    re.IGNORECASE,
)

DANGEROUS_OS_CALLABLES = frozenset(
    {
        "system",
        "popen",
        "execv",
        "execve",
        "execl",
        "execlp",
        "execle",
        "execvp",
        "execvpe",
        "spawnl",
        "spawnle",
        "spawnlp",
        "spawnlpe",
        "spawnv",
        "spawnve",
        "spawnvp",
        "spawnvpe",
        "fork",
        "forkpty",
        "kill",
        "killpg",
        "remove",
        "unlink",
        "rmdir",
        "chmod",
        "chown",
        "lchown",
        "putenv",
        "open",
        "fdopen",
        "dup",
        "dup2",
        "write",
        "pwrite",
        "read",
        "pread",
        "truncate",
    }
)
DANGEROUS_CALLABLES = {
    "subprocess": {
        "run",
        "call",
        "check_call",
        "check_output",
        "getoutput",
        "getstatusoutput",
    },
    "ctypes": {
        "cast",
        "addressof",
        "memmove",
        "memset",
        "string_at",
        "wstring_at",
        "CFUNCTYPE",
        "WINFUNCTYPE",
    },
    "socket": {"create_connection", "create_server", "fromfd", "socketpair"},
    "shutil": {"rmtree", "move", "copy", "copyfile", "copytree"},
    "pty": {"spawn", "fork"},
    "commands": {"getoutput", "getstatusoutput"},
    "webbrowser": {"open", "open_new", "open_new_tab"},
    "runpy": {"run_module", "run_path"},
    "importlib": {"import_module", "reload"},
    "codecs": {"open"},
    "urllib.request": {"urlopen", "urlretrieve"},
    "urllib": {"urlopen", "urlretrieve"},
}
DANGEROUS_CLASSES = {
    ("subprocess", "Popen"),
    ("ctypes", "CDLL"),
    ("ctypes", "WinDLL"),
    ("ctypes", "PyDLL"),
    ("ctypes", "c_char_p"),
    ("ctypes", "c_void_p"),
    ("socket", "socket"),
    ("urllib.request", "Request"),
    ("http.client", "HTTPConnection"),
    ("http.client", "HTTPSConnection"),
}


def _dangerous_signature(
    module: str, symbol: str
) -> tuple[int, int | None, tuple[frozenset[str] | None, ...] | None]:
    num = frozenset({"int", "bool"})
    real = frozenset({"int", "bool", "float"})
    seqplus_code = frozenset({"seq+:code"})
    strb = frozenset({"str", "bytes"})
    code = frozenset({"str", "bytes", "bytearray", "buffer", "ro_buffer"})
    dctnone = frozenset({"dict", "none"})
    sized = frozenset(
        {
            "str",
            "bytes",
            "bytearray",
            "tuple",
            "list",
            "dict",
            "set",
            "frozenset",
            "buffer",
            "ro_buffer",
        }
    )
    byt = frozenset({"bytes", "bytearray", "buffer", "ro_buffer"})
    path = frozenset({"str", "bytes"})
    pathfd = frozenset({"str", "bytes", "int", "bool"})
    dct = frozenset({"dict"})
    if module in ("os", "posix", "nt"):
        os_sigs: dict[str, tuple[int, int | None, tuple[frozenset[str] | None, ...] | None]] = {
            "system": (1, 1, (strb,)),
            "popen": (1, 3, None),
            "execv": (2, 2, (path, seqplus_code)),
            "execve": (3, 3, (pathfd, seqplus_code, dct)),
            "execl": (2, None, (path, frozenset({"*strb"}))),
            "execlp": (2, None, (path, frozenset({"*strb"}))),
            "execle": (3, None, (path, frozenset({"*strb:env"}))),
            "execvp": (2, 2, (path, seqplus_code)),
            "execvpe": (3, 3, (path, seqplus_code, dct)),
            "spawnl": (3, None, (num, path, frozenset({"*strb"}))),
            "spawnle": (4, None, (num, path, frozenset({"*strb:env"}))),
            "spawnlp": (3, None, (num, path, frozenset({"*strb"}))),
            "spawnlpe": (4, None, (num, path, frozenset({"*strb:env"}))),
            "spawnv": (3, 3, (num, path, seqplus_code)),
            "spawnve": (4, 4, (num, path, seqplus_code, dct)),
            "spawnvp": (3, 3, (num, path, seqplus_code)),
            "spawnvpe": (4, 4, (num, path, seqplus_code, dct)),
            "kill": (2, 2, (num, num)),
            "killpg": (2, 2, (num, num)),
            "remove": (1, 1, (path,)),
            "unlink": (1, 1, (path,)),
            "rmdir": (1, 1, (path,)),
            "chmod": (2, 2, (pathfd, num)),
            "chown": (3, 3, (pathfd, num, num)),
            "lchown": (3, 3, (pathfd, num, num)),
            "putenv": (2, 2, (strb, strb)),
            "open": (2, 3, (path, num, num)),
            "fdopen": (1, None, (num, strb)),
            "dup": (1, 1, (num,)),
            "dup2": (2, 3, (num, num, num)),
            "write": (2, 2, (num, byt)),
            "pwrite": (3, 3, (num, byt, num)),
            "read": (2, 2, (num, num)),
            "pread": (3, 3, (num, num, num)),
            "truncate": (2, 2, (frozenset({"str", "bytes", "int", "bool"}), num)),
            "fork": (0, 0, None),
            "forkpty": (0, 0, None),
        }
        return os_sigs.get(symbol, (0, None, None))
    if module in ("builtins", "__builtin__"):
        b_sigs: dict[str, tuple[int, int | None, tuple[frozenset[str] | None, ...] | None]] = {
            "eval": (1, 3, (code, dctnone, dctnone)),
            "exec": (1, 3, (code, dctnone, dctnone)),
            "__import__": (1, 5, None),
            "open": (1, None, None),
            "compile": (3, 6, None),
            "getattr": (2, 3, None),
            "setattr": (3, 3, None),
            "delattr": (2, 2, (None, frozenset({"str"}))),
            "globals": (0, 0, None),
            "locals": (0, 0, None),
            "vars": (0, 1, None),
            "input": (0, 1, None),
            "breakpoint": (0, None, None),
            "len": (1, 1, (sized,)),
            "hasattr": (2, 2, None),
            "print": (0, None, None),
            "id": (1, 1, None),
            "repr": (1, 1, None),
            "hash": (1, 1, None),
            "iter": (1, 2, None),
            "next": (1, 2, None),
            "map": (2, None, None),
            "filter": (2, None, None),
            "zip": (0, None, None),
            "sum": (1, 2, None),
            "min": (1, None, None),
            "max": (1, None, None),
            "abs": (1, 1, (real,)),
            "round": (1, 2, None),
            "sorted": (1, None, None),
            "enumerate": (1, 2, None),
            "isinstance": (2, 2, None),
            "issubclass": (2, 2, None),
            "callable": (1, 1, None),
            "dir": (0, 1, None),
            "any": (1, 1, None),
            "all": (1, 1, None),
        }
        return b_sigs.get(symbol, (0, None, None))
    sigs: dict[
        tuple[str, str], tuple[int, int | None, tuple[frozenset[str] | None, ...] | None]
    ] = {
        ("subprocess", "run"): (1, None, None),
        ("subprocess", "call"): (1, None, None),
        ("subprocess", "check_call"): (1, None, None),
        ("subprocess", "check_output"): (1, None, None),
        ("subprocess", "getoutput"): (1, None, None),
        ("subprocess", "getstatusoutput"): (1, None, None),
        ("subprocess", "Popen"): (1, None, None),
        ("ctypes", "cast"): (2, 2, None),
        ("ctypes", "addressof"): (1, 1, None),
        ("ctypes", "memmove"): (3, 3, None),
        ("ctypes", "memset"): (3, 3, None),
        ("ctypes", "string_at"): (1, 2, None),
        ("ctypes", "wstring_at"): (1, 2, None),
        ("ctypes", "CFUNCTYPE"): (1, None, None),
        ("ctypes", "WINFUNCTYPE"): (1, None, None),
        ("ctypes", "CDLL"): (1, None, None),
        ("ctypes", "WinDLL"): (1, None, None),
        ("ctypes", "PyDLL"): (1, None, None),
        ("ctypes", "c_char_p"): (0, 1, None),
        ("ctypes", "c_void_p"): (0, 1, None),
        ("socket", "create_connection"): (1, None, None),
        ("socket", "create_server"): (1, None, None),
        ("socket", "fromfd"): (3, 4, (num, num, num, num)),
        ("socket", "socketpair"): (0, None, None),
        ("socket", "socket"): (0, None, None),
        ("shutil", "rmtree"): (1, None, None),
        ("shutil", "move"): (2, None, None),
        ("shutil", "copy"): (2, None, None),
        ("shutil", "copyfile"): (2, None, None),
        ("shutil", "copytree"): (2, None, None),
        ("pty", "spawn"): (1, None, None),
        ("pty", "fork"): (0, 0, None),
        ("commands", "getoutput"): (1, None, None),
        ("commands", "getstatusoutput"): (1, None, None),
        ("webbrowser", "open"): (1, None, None),
        ("webbrowser", "open_new"): (1, None, None),
        ("webbrowser", "open_new_tab"): (1, None, None),
        ("runpy", "run_module"): (1, None, None),
        ("runpy", "run_path"): (1, None, None),
        ("importlib", "import_module"): (1, None, None),
        ("importlib", "reload"): (1, 1, None),
        ("codecs", "open"): (1, None, None),
        ("urllib.request", "urlopen"): (1, None, None),
        ("urllib.request", "urlretrieve"): (1, None, None),
        ("urllib", "urlopen"): (1, None, None),
        ("urllib", "urlretrieve"): (1, None, None),
        ("urllib.request", "Request"): (1, None, None),
        ("http.client", "HTTPConnection"): (1, None, None),
        ("http.client", "HTTPSConnection"): (1, None, None),
    }
    return sigs.get((module, symbol), (0, None, None))


def _value_kind(value: tuple[Any, ...]) -> str:
    if value[0] == "prim" and len(value) > 1:
        return str(value[1])
    return str(value[0])


def _seq_info(value: tuple[Any, ...]) -> tuple[int, tuple[str, ...]]:
    if value[0] == "tuple" and len(value) > 4:
        children = value[4]
        return len(children), tuple(_value_kind(item) for item in children)
    if value[0] == "list" and len(value) > 1 and isinstance(value[1], dict):
        obj = value[1]
        return int(obj.get("count", 0)), tuple(obj.get("kinds", ()))
    return -1, ()


def _args_compatible(
    kinds: tuple[str, ...],
    sig_kinds: tuple[frozenset[str] | None, ...] | None,
    arg_values: tuple[tuple[Any, ...], ...] = (),
) -> bool:
    if sig_kinds is None:
        return True
    for idx, (kind, allowed) in enumerate(zip(kinds, sig_kinds, strict=False)):
        if allowed is None or kind in ("other", "mark", "missing", "global"):
            continue
        if "*strb" in allowed or "*strb:env" in allowed:
            tail = list(kinds[idx:])
            if not tail:
                return False
            if "*strb:env" in allowed:
                last = tail.pop()
                if last not in ("dict", "other", "mark", "missing", "global"):
                    return False
            for tk in tail:
                if tk in ("other", "mark", "missing", "global"):
                    continue
                if tk not in ("str", "bytes"):
                    return False
            continue
        if any(a.startswith("seq+") for a in allowed):
            if kind not in ("tuple", "list"):
                return False
            if idx < len(arg_values):
                count, nested_kinds = _seq_info(arg_values[idx])
                if count == 0:
                    return False
                if "seq+:code" in allowed:
                    for nk in nested_kinds:
                        if nk in ("other", "mark", "missing", "global"):
                            continue
                        if nk not in ("str", "bytes"):
                            return False
            continue
        if kind not in allowed:
            return False
    return True


DANGEROUS_BUILTINS = frozenset(
    {
        "eval",
        "exec",
        "__import__",
        "open",
        "compile",
        "getattr",
        "setattr",
        "delattr",
        "globals",
        "locals",
        "vars",
        "input",
        "breakpoint",
    }
)
FP8_NAN = {
    "F8_E5M2": frozenset({0x7D, 0x7E, 0x7F, 0xFD, 0xFE, 0xFF}),
    "F8_E4M3": frozenset({0x7F, 0xFF}),
    "F8_E4M3FNUZ": frozenset({0x80}),
    "F8_E5M2FNUZ": frozenset({0x80}),
    "F8_E8M0": frozenset({0xFF}),
}
FP8_INF = {
    "F8_E5M2": frozenset({0x7C, 0xFC}),
    "F8_E4M3": frozenset(),
    "F8_E4M3FNUZ": frozenset(),
    "F8_E5M2FNUZ": frozenset(),
    "F8_E8M0": frozenset(),
}

# Byte translation tables: drop the sign bit, predicate the coarse 7-bit exponent,
# and map F16 high bytes to their 5-bit exponent.
_EXP7F = bytes(b & 0x7F for b in range(256))
_IS_7F = bytes(1 if (b & 0x7F) == 0x7F else 0 for b in range(256))
_IS_64 = bytes(1 if (b & 0x7F) == 64 else 0 for b in range(256))
_HUGE_67 = bytes(1 if (b & 0x7F) >= 67 else 0 for b in range(256))
_HUGE_65 = bytes(1 if (b & 0x7F) >= 65 else 0 for b in range(256))
_HUGE_88 = bytes(1 if (b & 0x7F) >= 88 else 0 for b in range(256))
_F16_EXP = bytes((b & 0x7F) >> 2 for b in range(256))
_F16_SPECIAL = bytes(1 if (b & 0x7C) == 0x7C else 0 for b in range(256))
_BIT_TABLES = {
    0: bytes(1 if (b & 1) else 0 for b in range(256)),
    1: bytes(1 if (b & 2) else 0 for b in range(256)),
}
_TOPBIT = bytes(b >> 7 for b in range(256))
_MID_GE6 = bytes(1 if (b >> 4) >= 6 else 0 for b in range(256))

# dtype -> (elem_size, high_byte_index, coarse exponent table, huge predicate,
#           min_huge_fraction, min_entropy). Entropy is over the coarse 7-bit
#           exponent for 8-bit exponents (documented), the full 5-bit exponent
#           for F16. The huge threshold is exact for |w| >= 128.
_EXPONENT_PROFILES = {
    "BF16": (2, 1, _EXP7F, _HUGE_67, 0.15, 5.0),
    "F16": (2, 1, _F16_EXP, _HUGE_88, 0.12, 4.0),
    "F32": (4, 3, _EXP7F, _HUGE_67, 0.15, 5.0),
    "F64": (8, 7, _EXP7F, _HUGE_65, 0.15, 5.0),
}

FLOAT_DTYPES = frozenset({"F16", "BF16", "F32", "F64"})
FLOAT8_DTYPES = frozenset(FP8_NAN)
SEV_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


def payload_budget() -> int:
    """Bytes of payload to inspect per file. Negative/full = complete, 0 = disabled."""
    raw = os.environ.get("BEAGLE_MODEL_PAYLOAD_MAX_BYTES")
    if raw is None:
        return DEFAULT_PAYLOAD_BYTES
    text = str(raw).strip().lower()
    if text in ("full", "all", "-1", "true", "yes", "on"):
        return -1
    if text in ("off", "false", "no", "none", "disabled"):
        return 0
    try:
        return int(text)
    except ValueError:
        return DEFAULT_PAYLOAD_BYTES


class _Budget:
    """Per-logical-window and file-wide candidate budget."""

    def __init__(self, per_window: int, total: int) -> None:
        self.per_window = per_window
        self.total = total
        self.windows: dict[int, int] = {}
        self.exhausted = False

    def reset(self) -> None:
        # Logical windows are keyed by candidate offset; no physical reset needed.
        return None

    def take(self, epoch: int = 0) -> bool:
        if self.total <= 0:
            self.exhausted = True
            return False
        remaining = self.windows.get(epoch, self.per_window)
        if remaining <= 0:
            self.exhausted = True
            return False
        self.windows[epoch] = remaining - 1
        self.total -= 1
        return True


class _Issues:
    """Collect findings per rule with bounded memory and highest-severity retention."""

    def __init__(self) -> None:
        self._by_rule: dict[str, list[dict[str, str]]] = {}
        self._counts: dict[str, int] = {}
        self._seen: set[tuple[str, str, str]] = set()
        self._capped: set[str] = set()

    def add(self, rule: str, severity: str, detail: str, meaning: str) -> None:
        key = (rule, detail, severity)
        if key in self._seen:
            return
        if len(self._seen) < MAX_SEEN:
            self._seen.add(key)
        self._counts[rule] = self._counts.get(rule, 0) + 1
        items = self._by_rule.setdefault(rule, [])
        item = {"rule": rule, "severity": severity, "detail": detail, "meaning": meaning}
        if len(items) < MAX_ISSUES_PER_RULE:
            items.append(item)
            return
        worst_idx = min(
            range(len(items)),
            key=lambda i: (SEV_RANK[items[i]["severity"]], items[i]["detail"]),
        )
        worst_key = (SEV_RANK[items[worst_idx]["severity"]], items[worst_idx]["detail"])
        cand_key = (SEV_RANK[severity], detail)
        self._capped.add(rule)
        if cand_key > worst_key:
            items[worst_idx] = item

    def result(self) -> list[dict[str, str]]:
        out: list[dict[str, str]] = []
        for rule in sorted(self._by_rule):
            items = self._by_rule[rule]
            items = sorted(items, key=lambda x: (SEV_RANK[x["severity"]], x["detail"]))
            total = self._counts[rule]
            if total > len(items):
                last = dict(items[-1])
                last["detail"] = f"{last['detail']} (+{total - len(items)} more)"
                items = [*items[:-1], last]
            out.extend(items)
        return out


def _entropy(hist: dict[int, int], total: int) -> float:
    if total <= 0:
        return 0.0
    h = 0.0
    for count in hist.values():
        if count:
            p = count / total
            h -= p * math.log2(p)
    return h


def _clean(text: str, limit: int = 140) -> str:
    """Single-line, bounded, control-free evidence text."""
    chars = []
    for ch in str(text)[:limit]:
        chars.append(ch if 32 <= ord(ch) < 127 else " ")
    return " ".join("".join(chars).split())[:limit]


def _clean_bytes(data: bytes, limit: int = 80) -> str:
    return "".join(chr(b) if 32 <= b < 127 else "." for b in data[:limit])[:limit]


def _tensor_name(name: str) -> str:
    return _clean(name, 80)


def _dangerous_global(module: Any, name: Any) -> bool:
    mod = str(module)
    sym = str(name)
    if mod in ("os", "posix", "nt"):
        return sym in DANGEROUS_OS_CALLABLES
    if mod in ("builtins", "__builtin__"):
        return sym in DANGEROUS_BUILTINS
    return sym in DANGEROUS_CALLABLES.get(mod, set()) or (mod, sym) in DANGEROUS_CLASSES


def _global_value(module: Any, name: Any) -> tuple[str, str, str, bool, str, bool]:
    mod_raw = str(module)
    sym_raw = str(name)
    truncated = len(mod_raw) > 512 or len(sym_raw) > 512
    mod_sem = mod_raw[:512]
    sym_sem = sym_raw[:512]
    dangerous = _dangerous_global(mod_sem, sym_sem)
    display = f"{_clean(mod_raw, 48)}.{_clean(sym_raw, 48)}"
    return ("global", mod_sem, sym_sem, dangerous, display, truncated)


_MISSING = ("missing",)


class _PickleReader(io.BytesIO):
    """BytesIO that records short reads and unterminated line reads."""

    def __init__(self, data: bytes) -> None:
        super().__init__(data)
        self.short_read = False
        self.unterminated = False
        self.short_request = 0
        self.short_start = 0
        self.prev_start = 0
        self.prev_size = 0
        self.len_start = 0
        self.len_size = 0

    def read(self, n: int | None = -1) -> bytes:
        size = -1 if n is None else n
        start = self.tell()
        out = super().read(size)
        if size >= 0 and len(out) < size:
            self.short_read = True
            self.short_request = size
            self.short_start = start
            # The read immediately before a short string read is its length field
            # (1, 4 or 8 bytes), so the resume helper needs no opcode guessing.
            self.len_start = self.prev_start
            self.len_size = self.prev_size
        else:
            self.prev_start = start
            self.prev_size = size if size >= 0 else len(out)
        return out

    def readline(self, size: int | None = -1) -> bytes:
        start = self.tell()
        line = super().readline(-1 if size is None else size)
        self.prev_start = start
        self.prev_size = size if size is not None and size >= 0 else len(line)
        if not line or (not line.endswith(b"\n") and self.tell() >= len(self.getvalue())):
            self.unterminated = True
        return line


_IDENTIFIER_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_.]*$")


def _identifier_like(text: str | None) -> bool:
    if not text:
        return False
    return _IDENTIFIER_RE.match(text) is not None


def _pickle_ops(bio: _PickleReader, data: bytes) -> Any:
    """Yield pickletools ops, skipping CPython-accepted I/L numeric literals.

    `pickletools` raises on hex/binary/underscored INT/LONG text that CPython's
    unpickler accepts; the reader has already consumed the newline, so continue
    with a fresh iterator.
    """
    it = iter(pickletools.genops(bio))
    while True:
        start = bio.tell()
        try:
            op = next(it)
        except StopIteration:
            return
        except Exception:
            if (
                start < len(data)
                and data[start : start + 1] in (b"I", b"L", b"F", b"p", b"g", b"S", b"P")
                and bio.tell() > start
                and data[bio.tell() - 1 : bio.tell()] == b"\n"
            ):
                it = iter(pickletools.genops(bio))
                continue
            raise
        yield op


_PICKLE_CALL_OPS = frozenset(("REDUCE", "OBJ", "NEWOBJ", "NEWOBJ_EX", "BUILD"))
_PICKLE_STRING_OPS = frozenset(
    (
        "SHORT_BINUNICODE",
        "BINUNICODE",
        "BINUNICODE8",
        "UNICODE",
        "STRING",
        "SHORT_BINSTRING",
        "BINSTRING",
    )
)


def _pickle_fallback_call(
    data: bytes,
    op_budget: list[int] | None = None,
    limits: list[str] | None = None,
) -> tuple[str | None, _PickleReader]:
    """Stack-less call detector for streams the strict analyzer rejects.

    Returns `(result, reader)`: "call" when an identifier-like global is followed by
    (or INST is) a call opcode, "resource" when the opcode cap or budget ran out
    first, or None when the walk finished. The reader exposes any truncation.
    """
    bio = _PickleReader(data)
    saw_identifier = False
    saw_global = False
    op_count = 0
    try:
        it = _pickle_ops(bio, data)
        while True:
            if op_budget is not None and op_budget[0] <= 0:
                if limits is not None and "pickle opcode budget exhausted" not in limits:
                    limits.append("pickle opcode budget exhausted")
                return "resource", bio
            if op_count >= 4096:
                if limits is not None and "pickle opcode cap reached" not in limits:
                    limits.append("pickle opcode cap reached")
                return "resource", bio
            try:
                op = next(it)
            except StopIteration:
                return None, bio
            except Exception:
                return None, bio
            op_count += 1
            if op_budget is not None:
                op_budget[0] -= 1
            name = op[0].name
            arg = op[1]
            if name == "GLOBAL":
                text = str(arg or "")
                module, _, symbol = text.partition(" ")
                if _identifier_like(module) and _identifier_like(symbol):
                    saw_global = True
            elif name == "INST":
                text = str(arg or "")
                module, _, symbol = text.partition(" ")
                if _identifier_like(module) and _identifier_like(symbol):
                    return "call", bio
            elif name == "STACK_GLOBAL":
                if saw_identifier:
                    saw_global = True
            elif name in _PICKLE_CALL_OPS:
                if saw_global:
                    return "call", bio
            elif name in _PICKLE_STRING_OPS:
                if _identifier_like(str(arg or "")):
                    saw_identifier = True
    except Exception:
        return None, bio


def _pickle_analysis(
    ops: Any,
    target_pos: int | None = None,
    matched: list[bool] | None = None,
) -> tuple[bool, bool, bool, str]:
    """(has_call, dangerous_call, valid_stack, evidence) with fail-closed semantics."""
    stack: list[tuple[Any, ...]] = []
    memo: dict[int, tuple[Any, ...]] = {}
    has_call = False
    dangerous = False
    invalid = False
    ambiguous = False
    framing_bad = False
    evidence = ""
    frame_end: int | None = None
    non_callable = {
        "prim",
        "str",
        "bytes",
        "bytearray",
        "buffer",
        "ro_buffer",
        "tuple",
        "list",
        "dict",
        "set",
        "frozenset",
        "mark",
        "missing",
    }
    hashable_bad = {"list", "dict", "set", "bytearray"}
    known_classes = {
        ("collections", "OrderedDict"),
        ("collections", "defaultdict"),
        ("collections", "deque"),
        ("collections", "Counter"),
        ("datetime", "datetime"),
        ("datetime", "date"),
        ("datetime", "time"),
        ("datetime", "timedelta"),
        ("datetime", "timezone"),
        ("decimal", "Decimal"),
        ("fractions", "Fraction"),
        ("pathlib", "Path"),
        ("pathlib", "PurePath"),
        ("pathlib", "PosixPath"),
        ("pathlib", "WindowsPath"),
        ("pathlib", "PurePosixPath"),
        ("pathlib", "PureWindowsPath"),
        ("re", "Pattern"),
        ("re", "Match"),
        ("types", "SimpleNamespace"),
        ("types", "FunctionType"),
        ("types", "ModuleType"),
        ("types", "MappingProxyType"),
        ("enum", "Enum"),
        ("enum", "IntEnum"),
        ("enum", "Flag"),
        ("uuid", "UUID"),
        ("ipaddress", "IPv4Address"),
        ("ipaddress", "IPv6Address"),
        ("array", "array"),
        ("queue", "Queue"),
        ("queue", "LifoQueue"),
        ("queue", "PriorityQueue"),
        ("builtins", "dict"),
        ("builtins", "list"),
        ("builtins", "tuple"),
        ("builtins", "set"),
        ("builtins", "frozenset"),
        ("builtins", "bytes"),
        ("builtins", "bytearray"),
        ("builtins", "str"),
        ("builtins", "int"),
        ("builtins", "float"),
        ("builtins", "bool"),
        ("builtins", "complex"),
        ("builtins", "object"),
        ("builtins", "range"),
        ("builtins", "slice"),
        ("builtins", "type"),
        ("builtins", "Exception"),
        ("builtins", "ValueError"),
        ("builtins", "TypeError"),
        ("builtins", "RuntimeError"),
        ("builtins", "OSError"),
        ("builtins", "KeyError"),
        ("builtins", "IndexError"),
        ("builtins", "StopIteration"),
        ("builtins", "MemoryError"),
        ("builtins", "map"),
        ("builtins", "filter"),
        ("builtins", "zip"),
        ("builtins", "enumerate"),
        ("builtins", "super"),
        ("builtins", "property"),
        ("builtins", "staticmethod"),
        ("builtins", "classmethod"),
    }
    known_functions = {
        ("builtins", "len"),
        ("builtins", "eval"),
        ("builtins", "exec"),
        ("builtins", "open"),
        ("builtins", "getattr"),
        ("builtins", "setattr"),
        ("builtins", "delattr"),
        ("builtins", "hasattr"),
        ("builtins", "print"),
        ("builtins", "id"),
        ("builtins", "repr"),
        ("builtins", "hash"),
        ("builtins", "iter"),
        ("builtins", "next"),
        ("builtins", "map"),
        ("builtins", "filter"),
        ("builtins", "zip"),
        ("builtins", "sum"),
        ("builtins", "min"),
        ("builtins", "max"),
        ("builtins", "abs"),
        ("builtins", "round"),
        ("builtins", "sorted"),
        ("builtins", "enumerate"),
        ("builtins", "isinstance"),
        ("builtins", "issubclass"),
        ("builtins", "callable"),
        ("builtins", "vars"),
        ("builtins", "dir"),
        ("builtins", "compile"),
        ("builtins", "input"),
        ("builtins", "any"),
        ("builtins", "all"),
        ("builtins", "chr"),
        ("builtins", "ord"),
        ("builtins", "hex"),
        ("builtins", "bin"),
        ("builtins", "oct"),
        ("builtins", "format"),
    }

    known_noncallable = {
        ("subprocess", "PIPE"),
        ("subprocess", "STDOUT"),
        ("subprocess", "DEVNULL"),
        ("os", "environ"),
        ("os", "sep"),
        ("os", "pathsep"),
        ("os", "linesep"),
        ("os", "curdir"),
        ("os", "pardir"),
        ("os", "extsep"),
        ("os", "devnull"),
        ("socket", "AF_INET"),
        ("socket", "AF_INET6"),
        ("socket", "SOCK_STREAM"),
        ("socket", "SOCK_DGRAM"),
        ("sys", "stdout"),
        ("sys", "stderr"),
        ("sys", "stdin"),
        ("sys", "version"),
        ("sys", "platform"),
        ("sys", "maxsize"),
        ("builtins", "True"),
        ("builtins", "False"),
        ("builtins", "None"),
    }

    known_dangerous_classes = DANGEROUS_CLASSES

    def global_key(value: tuple[Any, ...]) -> tuple[str, str]:
        module = value[1]
        if module == "__builtin__":
            module = "builtins"
        return module, value[2]

    def global_callable(value: tuple[Any, ...]) -> str:
        if value[0] != "global":
            return "invalid"
        if value[3]:
            return "dangerous"
        key = global_key(value)
        if key in known_noncallable:
            return "invalid"
        if key in known_classes or key in known_functions:
            return "callable"
        return "ambiguous"

    def hash_state(value: tuple[Any, ...]) -> str:
        if value[0] in hashable_bad:
            return "bad"
        if value[0] in ("buffer", "ro_buffer"):
            if len(value) > 1 and value[1] == "mutable":
                return "bad"
            return "unknown"
        if value[0] == "other":
            return "unknown"
        if value[0] == "tuple":
            if len(value) < 2:
                return "unknown"
            if value[1] is False:
                return "bad"
            if value[1] is None:
                return "unknown"
            return "ok"
        return "ok"

    def check_hashables(items: list[tuple[Any, ...]]) -> None:
        nonlocal invalid, ambiguous
        states = [hash_state(item) for item in items]
        if "bad" in states:
            invalid = True
        elif "unknown" in states:
            ambiguous = True

    def class_state(value: tuple[Any, ...]) -> str:
        if value[0] == "global":
            key = global_key(value)
            if key in known_dangerous_classes:
                return "dangerous"
            if value[3] or key in known_functions or key in known_noncallable:
                return "invalid"
            if key in known_classes:
                return "ok"
            return "ambiguous"
        if value[0] == "other":
            return "ambiguous"
        return "invalid"

    def pop() -> tuple[Any, ...]:
        nonlocal invalid
        if not stack:
            invalid = True
            return _MISSING
        top = stack[-1]
        if top[0] == "mark":
            invalid = True
            return _MISSING
        return stack.pop()

    def pop_mark() -> list[tuple[Any, ...]]:
        nonlocal invalid
        idx = -1
        for i in range(len(stack) - 1, -1, -1):
            if stack[i][0] == "mark":
                idx = i
                break
        if idx < 0:
            invalid = True
            return []
        items = stack[idx + 1 :]
        del stack[idx:]
        return items

    def top_kind() -> str:
        return stack[-1][0] if stack else "missing"

    def check(value: tuple[Any, ...]) -> None:
        nonlocal dangerous, evidence
        if value and value[0] == "global" and value[3]:
            dangerous = True
            evidence = f"global {value[4]}"

    def global_from(module: Any, name: Any) -> tuple[Any, ...]:
        nonlocal ambiguous
        value = _global_value(module, name)
        if value[5]:
            ambiguous = True
        return value

    it = iter(ops)
    while True:
        if invalid or ambiguous:
            break
        try:
            item = next(it)
        except StopIteration:
            break
        if len(item) >= 4:
            op, arg, pos, end = item[0], item[1], item[2], item[3]
        else:
            op, arg, pos = item[0], item[1], item[2]
            end = None
        name = op.name
        if frame_end is not None:
            if pos > frame_end:
                framing_bad = True
                frame_end = None
            elif pos == frame_end:
                frame_end = None
        if frame_end is not None and end is not None and end > frame_end:
            framing_bad = True
        if name == "STOP":
            if frame_end is not None and frame_end != pos + 1:
                framing_bad = True
            if len(stack) != 1 or stack[0][0] in ("mark", "missing"):
                invalid = True
            break
        if name == "PROTO":
            try:
                proto = int(arg)
            except (TypeError, ValueError):
                invalid = True
            else:
                if pos != 0 or not (2 <= proto <= 5):
                    framing_bad = True
            continue
        if name == "FRAME":
            try:
                length = int(arg)
            except (TypeError, ValueError):
                invalid = True
                continue
            if frame_end is not None or length < 0:
                framing_bad = True
            else:
                frame_end = pos + 9 + length
            continue
        if name == "NEXT_BUFFER":
            stack.append(("buffer", "unknown"))
        elif name == "READONLY_BUFFER":
            if not stack or stack[-1][0] not in ("bytes", "bytearray", "buffer", "other"):
                invalid = True
            elif stack[-1][0] == "other":
                ambiguous = True
            elif stack[-1][0] == "bytes":
                stack[-1] = ("bytes",)
            elif stack[-1][0] == "bytearray":
                stack[-1] = ("ro_buffer", "mutable")
            else:
                stack[-1] = ("ro_buffer", "unknown")
        elif name == "PERSID":
            stack.append(("other",))
        elif name == "BINPERSID":
            pop()
            stack.append(("other",))
        elif name == "GLOBAL":
            text = str(arg or "")
            module, _, symbol = text.partition(" ")
            stack.append(global_from(module, symbol))
        elif name == "STACK_GLOBAL":
            sym_val = pop()
            mod_val = pop()
            if mod_val[0] == "str" and sym_val[0] == "str" and not mod_val[2] and not sym_val[2]:
                stack.append(global_from(mod_val[1], sym_val[1]))
            else:
                invalid = True
                stack.append(("other",))
        elif name == "REDUCE":
            args = pop()
            callable_ = pop()
            if args[0] != "tuple" or callable_[0] in non_callable:
                invalid = True
            elif callable_[0] == "other":
                ambiguous = True
                has_call = True
            elif callable_[0] == "global":
                cap = global_callable(callable_)
                if cap == "invalid":
                    invalid = True
                elif cap == "ambiguous":
                    ambiguous = True
                    has_call = True
                else:
                    has_call = True
                    key = global_key(callable_)
                    arg_count = args[2] if len(args) > 2 else 0
                    kinds = args[3] if len(args) > 3 else ()
                    arg_values = args[4] if len(args) > 4 else ()
                    min_a, max_a, sig_kinds = _dangerous_signature(*key)
                    if key in known_dangerous_classes and arg_count == 0 and min_a == 0:
                        pass
                    elif (
                        arg_count < min_a
                        or (max_a is not None and arg_count > max_a)
                        or not _args_compatible(kinds, sig_kinds, arg_values)
                    ):
                        invalid = True
                    else:
                        check(callable_)
            else:
                invalid = True
            stack.append(("other",))
        elif name == "BUILD":
            pop()  # state
            obj = pop()
            if obj[0] in non_callable:
                invalid = True
                stack.append(("other",))
            elif obj[0] in ("other", "global"):
                ambiguous = True
                has_call = True
                stack.append(obj)
            else:
                stack.append(obj)
        elif name == "INST":
            if target_pos is not None and pos == target_pos and matched is not None:
                matched.append(True)
            text = str(arg or "")
            module, _, symbol = text.partition(" ")
            gv = global_from(module, symbol)
            inst_args = pop_mark()
            if not invalid:
                cap = global_callable(gv)
                if cap == "invalid":
                    invalid = True
                elif cap == "ambiguous":
                    ambiguous = True
                    has_call = True
                else:
                    has_call = True
                    if gv[0] == "global":
                        key = global_key(gv)
                        min_a, max_a, sig_kinds = _dangerous_signature(*key)
                        inst_kinds = tuple(_value_kind(item) for item in inst_args)
                        inst_values = tuple(inst_args)
                        if key in known_dangerous_classes and not inst_args:
                            pass
                        elif (
                            len(inst_args) < min_a
                            or (max_a is not None and len(inst_args) > max_a)
                            or not _args_compatible(inst_kinds, sig_kinds, inst_values)
                        ):
                            invalid = True
                        else:
                            check(gv)
                    else:
                        check(gv)
            stack.append(("other",))
        elif name == "OBJ":
            values = pop_mark()
            if values:
                if values[0][0] in non_callable:
                    invalid = True
                elif values[0][0] == "other":
                    ambiguous = True
                    has_call = True
                elif values[0][0] == "global":
                    cap = global_callable(values[0])
                    if cap == "invalid":
                        invalid = True
                    elif cap == "ambiguous":
                        ambiguous = True
                        has_call = True
                    else:
                        has_call = True
                        key = global_key(values[0])
                        arg_items = values[1:]
                        arg_count = len(arg_items)
                        arg_kinds = tuple(_value_kind(item) for item in arg_items)
                        arg_values = tuple(arg_items)
                        min_a, max_a, sig_kinds = _dangerous_signature(*key)
                        if key in known_dangerous_classes and arg_count == 0:
                            pass
                        elif (
                            arg_count < min_a
                            or (max_a is not None and arg_count > max_a)
                            or not _args_compatible(arg_kinds, sig_kinds, arg_values)
                        ):
                            invalid = True
                        else:
                            check(values[0])
                else:
                    invalid = True
            else:
                invalid = True
            stack.append(("other",))
        elif name == "NEWOBJ":
            args = pop()
            cls = pop()
            if args[0] != "tuple":
                invalid = True
            else:
                state = class_state(cls)
                if state == "invalid":
                    invalid = True
                elif state == "ambiguous":
                    ambiguous = True
                    has_call = True
                elif state == "dangerous":
                    has_call = True
                else:
                    has_call = True
            stack.append(("other",))
        elif name == "NEWOBJ_EX":
            kwargs = pop()
            args = pop()
            cls = pop()
            if args[0] != "tuple" or kwargs[0] != "dict":
                invalid = True
            else:
                state = class_state(cls)
                if state == "invalid":
                    invalid = True
                elif state == "ambiguous":
                    ambiguous = True
                    has_call = True
                elif state == "dangerous":
                    has_call = True
                else:
                    has_call = True
            stack.append(("other",))
        elif name == "MARK":
            stack.append(("mark",))
        elif name == "POP":
            if not stack:
                invalid = True
            else:
                stack.pop()
        elif name == "POP_MARK":
            pop_mark()
        elif name == "DUP":
            if not stack or stack[-1][0] in ("mark", "missing"):
                invalid = True
            else:
                stack.append(stack[-1])
        elif name == "NONE":
            stack.append(("prim", "none"))
        elif name in ("NEWTRUE", "NEWFALSE"):
            stack.append(("prim", "bool"))
        elif name in (
            "INT",
            "BININT",
            "BININT1",
            "BININT2",
            "LONG",
            "LONG1",
            "LONG4",
        ):
            stack.append(("prim", "int"))
        elif name in ("FLOAT", "BINFLOAT"):
            stack.append(("prim", "float"))
        elif name in ("BINBYTES", "SHORT_BINBYTES", "BINBYTES8"):
            stack.append(("bytes",))
        elif name == "BYTEARRAY8":
            stack.append(("bytearray",))
        elif name in (
            "STRING",
            "BINSTRING",
            "SHORT_BINSTRING",
            "UNICODE",
            "BINUNICODE",
            "BINUNICODE8",
            "SHORT_BINUNICODE",
        ):
            text = str(arg) if arg is not None else ""
            if len(text) > 512:
                stack.append(("str", None, True))
            else:
                stack.append(("str", text, False))
        elif name in ("EMPTY_TUPLE", "TUPLE", "TUPLE1", "TUPLE2", "TUPLE3"):
            if name == "EMPTY_TUPLE":
                stack.append(("tuple", True, 0, (), ()))
            elif name == "TUPLE":
                items = pop_mark()
                states = [hash_state(item) for item in items]
                flag = False if "bad" in states else (None if "unknown" in states else True)
                stack.append(
                    (
                        "tuple",
                        flag,
                        len(items),
                        tuple(_value_kind(item) for item in items),
                        tuple(items),
                    )
                )
            else:
                count = int(name[-1])
                items = [pop() for _ in range(count)][::-1]
                states = [hash_state(item) for item in items]
                flag = False if "bad" in states else (None if "unknown" in states else True)
                stack.append(
                    (
                        "tuple",
                        flag,
                        count,
                        tuple(_value_kind(item) for item in items),
                        tuple(items),
                    )
                )
        elif name == "EMPTY_LIST":
            stack.append(("list", {"count": 0, "kinds": []}))
        elif name == "EMPTY_DICT":
            stack.append(("dict",))
        elif name == "EMPTY_SET":
            stack.append(("set",))
        elif name == "LIST":
            items = pop_mark()
            stack.append(
                ("list", {"count": len(items), "kinds": [_value_kind(item) for item in items]})
            )
        elif name == "DICT":
            items = pop_mark()
            if len(items) % 2:
                invalid = True
            else:
                check_hashables([items[i] for i in range(0, len(items), 2)])
            stack.append(("dict",))
        elif name == "FROZENSET":
            items = pop_mark()
            check_hashables(items)
            stack.append(("frozenset",))
        elif name == "APPEND":
            value = pop()
            if value[0] in ("missing", "mark") or top_kind() != "list":
                invalid = True
            else:
                obj = stack[-1][1]
                obj["count"] = int(obj.get("count", 0)) + 1
                obj["kinds"].append(_value_kind(value))
        elif name == "APPENDS":
            items = pop_mark()
            if top_kind() != "list":
                invalid = True
            else:
                obj = stack[-1][1]
                obj["count"] = int(obj.get("count", 0)) + len(items)
                obj["kinds"].extend(_value_kind(item) for item in items)
        elif name == "SETITEM":
            value = pop()
            key = pop()
            if (
                value[0] in ("missing", "mark")
                or key[0] in ("missing", "mark")
                or top_kind() != "dict"
            ):
                invalid = True
            else:
                check_hashables([key])
        elif name == "SETITEMS":
            items = pop_mark()
            if len(items) % 2 or top_kind() != "dict":
                invalid = True
            else:
                check_hashables([items[i] for i in range(0, len(items), 2)])
        elif name == "ADDITEMS":
            items = pop_mark()
            if top_kind() != "set":
                invalid = True
            else:
                check_hashables(items)
        elif name in ("GET", "BINGET", "LONG_BINGET"):
            try:
                idx = int(arg)
            except (TypeError, ValueError):
                invalid = True
                stack.append(("other",))
            else:
                if idx < 0:
                    invalid = True
                    stack.append(("other",))
                elif idx in memo:
                    stack.append(memo[idx])
                else:
                    invalid = True
                    stack.append(("other",))
        elif name in ("PUT", "BINPUT", "LONG_BINPUT"):
            try:
                idx = int(arg)
            except (TypeError, ValueError):
                invalid = True
            else:
                if idx < 0 or not stack or stack[-1][0] in ("mark", "missing"):
                    invalid = True
                else:
                    memo[idx] = stack[-1]
        elif name == "MEMOIZE":
            if not stack or stack[-1][0] in ("mark", "missing"):
                invalid = True
            else:
                memo[len(memo)] = stack[-1]
        elif name in ("EXT1", "EXT2", "EXT4"):
            stack.append(("other",))
            ambiguous = True
        else:
            stack.append(("other",))
            ambiguous = True
    valid = not invalid and not ambiguous and not framing_bad
    if invalid or ambiguous or framing_bad:
        dangerous = False
        evidence = "structurally invalid or ambiguous pickle stream"
    return has_call, dangerous, valid, evidence


def _patch_pickle_length_field(buf: bytes, len_start: int, len_size: int) -> bytes:
    """Replace a string/long payload field with a one-byte placeholder.

    Returns the prefix of `buf` up to and including the placeholder, with the recorded
    length field rewritten to 1. LONG1/LONG4 parse decimal digits, so they get b"0".
    """
    opcode = buf[len_start - 1] if len_start >= 1 else -1
    placeholder = b"0" if opcode in (0x8A, 0x8B) else b"X"
    return buf[:len_start] + len(placeholder).to_bytes(len_size, "little") + placeholder


def _pickle_resume_step(synth: bytes) -> tuple[str | None, str, dict[str, Any]]:
    """Parse one synthetic pickle stream for the continuation check.

    Returns `(kind, status, reader_info)`: status is one of dangerous, serialized,
    resource, rejected, valid or incomplete.
    """
    data = synth[:65536]
    bio = _PickleReader(data)
    status = ""
    op_count = 0

    def gen():
        nonlocal op_count, status
        it = iter(_pickle_ops(bio, data))
        while True:
            if op_count >= 4096:
                status = "resource"
                return
            try:
                op = next(it)
            except StopIteration:
                break
            except Exception:
                status = "incomplete" if (bio.short_read or bio.unterminated) else "rejected"
                return
            op_count += 1
            if op[0].name == "FRAME":
                # Frame lengths no longer match a shortened placeholder string; skip them
                # so the resume parse reaches the trailing call.
                continue
            yield (op[0], op[1], op[2], bio.tell())

    try:
        has_call, dangerous, valid, _evidence = _pickle_analysis(gen(), None, None)
    except Exception:
        has_call = dangerous = valid = False
    reader = bio
    if (
        not (dangerous or has_call)
        and status != "resource"
        and (status in ("rejected", "incomplete") or not valid)
    ):
        fb_result, fb_bio = _pickle_fallback_call(data)
        reader = fb_bio
        if fb_result == "call":
            has_call = True
            status = "serialized"
        elif fb_result == "resource":
            status = "resource"
        elif fb_bio.short_read or fb_bio.unterminated:
            status = "incomplete"
    if status != "resource" and (dangerous or has_call):
        # A call executes before any later decode failure, so it wins over rejected/incomplete.
        status = "dangerous" if dangerous else "serialized"
    if not status:
        if bio.short_read or bio.unterminated:
            status = "incomplete"
        elif valid:
            status = "valid"
        else:
            status = "rejected"
    info = {
        "short_read": reader.short_read,
        "short_request": reader.short_request,
        "short_start": reader.short_start,
        "len_start": reader.len_start,
        "len_size": reader.len_size,
        "unterminated": reader.unterminated,
    }
    kind = status if status in ("dangerous", "serialized") else None
    return kind, status, info


def _pickle_continuation_is_gap(
    data: bytes,
    bio: _PickleReader,
    pos: int,
    continuation: Callable[[int], bytes],
) -> bool:
    """Resume a pickle whose long string ran past the scan buffer (bounded resumes).

    The oversized string is replaced by a one-byte placeholder (patching the length field
    recorded by `_PickleReader`) and the bytes read at the declared end are appended. A
    call/dangerous parse, an opcode-resource cap, an unresumable layout or running out of
    resumes is a gap; a clean/rejected parse or an end past the payload is not.
    """
    len_start, len_size = bio.len_start, bio.len_size
    if (
        len_size not in (1, 4, 8)
        or len_start < 0
        or len_start + len_size != bio.short_start
        or bio.short_start > len(data)
    ):
        return False
    current = _patch_pickle_length_field(data, len_start, len_size)
    current_abs_end = pos + bio.short_start + bio.short_request
    for _ in range(8):
        tail = continuation(current_abs_end)
        if not tail:
            return False
        tail_start = len(current)
        current = current + tail
        kind, status, info = _pickle_resume_step(current)
        if kind in ("dangerous", "serialized"):
            return True
        if status == "resource":
            return True
        if status in ("rejected", "valid"):
            return False
        if not info.get("short_read") or not info.get("short_request"):
            # An unterminated text line cut by the 64 KiB window leaves bytes to inspect.
            return len(current) > 65536
        declared = int(info["short_start"]) + int(info["short_request"])
        if declared <= len(current):
            return True
        n_len_start = int(info["len_start"])
        n_len_size = int(info["len_size"])
        if (
            n_len_size not in (1, 4, 8)
            or n_len_start < 0
            or n_len_start + n_len_size != int(info["short_start"])
        ):
            return True
        new_abs_end = current_abs_end + (declared - tail_start)
        current = _patch_pickle_length_field(current, n_len_start, n_len_size)
        current_abs_end = new_abs_end
    return True


def _classify_pickle_detail(
    buf: bytes,
    pos: int,
    op_budget: list[int] | None = None,
    limits: list[str] | None = None,
    target_pos: int | None = None,
    status: list[str] | None = None,
    continuation: Callable[[int], bytes] | None = None,
) -> tuple[str | None, str, bool, int, bool, bool, bool]:
    """(kind, evidence, valid, consumed_end, rejected, stop_seen, target_matched)."""

    def mark(value: str) -> None:
        if status is not None:
            status.append(value)

    if op_budget is not None and op_budget[0] <= 0:
        mark("resource")
        if limits is not None and "pickle opcode budget exhausted" not in limits:
            limits.append("pickle opcode budget exhausted")
        return None, "", False, pos, False, False, False
    data = buf[pos : pos + 65536]
    bio = _PickleReader(data)
    last_name: str | None = None
    last_pos = 0
    op_count = 0
    budget_hit = False
    cap_hit = False
    exhausted = False
    decode_exc: Exception | None = None
    matched: list[bool] = []

    def gen():
        nonlocal last_name, last_pos, op_count, budget_hit, cap_hit, exhausted, decode_exc
        it = iter(_pickle_ops(bio, data))
        while True:
            if op_budget is not None and op_budget[0] <= 0:
                if limits is not None and "pickle opcode budget exhausted" not in limits:
                    limits.append("pickle opcode budget exhausted")
                budget_hit = True
                return
            if op_count >= 4096:
                if limits is not None and "pickle opcode cap reached" not in limits:
                    limits.append("pickle opcode cap reached")
                cap_hit = True
                return
            try:
                op = next(it)
            except StopIteration:
                break
            except Exception as ex:
                decode_exc = ex
                return
            if op_budget is not None:
                op_budget[0] -= 1
            op_count += 1
            last_name = op[0].name
            last_pos = int(op[2] or 0)
            yield (op[0], op[1], op[2], bio.tell())
        exhausted = True

    def note_truncation(reader: _PickleReader | None = None) -> None:
        if limits is None:
            return
        if "pickle input truncated" not in limits:
            limits.append("pickle input truncated")
        rb = reader if reader is not None else bio
        remaining = len(buf) - pos
        window_cut = False
        if rb.short_read and rb.short_request > 0:
            declared_end = rb.short_start + rb.short_request
            if remaining > len(data) and declared_end <= remaining:
                # The declared read fits in the scan buffer: the 64 KiB window cut it.
                window_cut = True
            elif continuation is not None and rb.short_request <= 8:
                # The cut landed on an opcode, a length field or a short string at the end.
                window_cut = bool(continuation(len(buf)))
            elif declared_end > remaining and continuation is not None:
                # The declared read extends past the scan buffer; resume the pickle at the
                # declared end (bounded resumes) and flag only a real continuation.
                if _pickle_continuation_is_gap(data, rb, pos, continuation):
                    window_cut = True
        elif rb.unterminated and (
            remaining > len(data) or (continuation is not None and bool(continuation(len(buf))))
        ):
            # A newline-terminated opcode was cut by the window while payload bytes remain.
            window_cut = True
        if window_cut and "pickle window truncated" not in limits:
            limits.append("pickle window truncated")

    try:
        has_call, dangerous, valid, evidence = _pickle_analysis(gen(), target_pos, matched)
    except Exception:
        truncated = bio.short_read or bio.unterminated
        mark("incomplete" if truncated else "rejected")
        if truncated:
            note_truncation()
        fb_result, fb_bio = _pickle_fallback_call(data, op_budget, limits)
        if fb_result == "call":
            return (
                "serialized",
                "call opcodes in a partially parsed pickle stream",
                False,
                pos + min(len(data), max(0, bio.tell())),
                True,
                False,
                bool(matched),
            )
        if fb_bio.short_read or fb_bio.unterminated:
            note_truncation(fb_bio)
        return None, "", False, pos + min(len(data), max(0, bio.tell())), True, False, False
    if (
        not has_call
        and not cap_hit
        and not budget_hit
        and (decode_exc is not None or not valid or last_name != "STOP")
    ):
        fb_result, fb_bio = _pickle_fallback_call(data, op_budget, limits)
        if fb_result == "call":
            has_call = True
            evidence = "call opcodes in a partially parsed pickle stream"
        elif fb_result == "resource":
            cap_hit = True
        if fb_bio.short_read or fb_bio.unterminated:
            note_truncation(fb_bio)
    consumed = pos + min(len(data), max(last_pos + 1, bio.tell()))
    if decode_exc is not None:
        truncated = bio.short_read or bio.unterminated
        mark("incomplete" if truncated else "rejected")
        if truncated:
            note_truncation()
        if has_call:
            return (
                "serialized",
                (evidence or "partially parsed pickle with call opcodes")[:120],
                False,
                consumed,
                True,
                False,
                bool(matched),
            )
        return None, "", False, consumed, True, False, bool(matched)
    if budget_hit or cap_hit:
        mark("resource")
        if has_call:
            return (
                "serialized",
                (evidence or "partially parsed pickle with call opcodes")[:120],
                False,
                consumed,
                False,
                False,
                bool(matched),
            )
        return None, "", False, consumed, False, False, bool(matched)
    if last_name != "STOP":
        if bio.short_read or bio.unterminated or exhausted:
            mark("incomplete")
        else:
            mark("rejected")
        if not exhausted:
            if has_call:
                return (
                    "serialized",
                    (evidence or "partially parsed pickle with call opcodes")[:120],
                    False,
                    consumed,
                    True,
                    False,
                    bool(matched),
                )
            return None, "", False, consumed, True, False, bool(matched)
        note_truncation()
        if has_call:
            return (
                "serialized",
                (evidence or "partially parsed pickle with call opcodes")[:120],
                False,
                pos + len(data),
                True,
                False,
                bool(matched),
            )
        return None, "", False, pos + len(data), True, False, bool(matched)
    if valid:
        mark("valid")
        if dangerous:
            return "dangerous", evidence[:120], True, consumed, False, True, bool(matched)
        if has_call:
            return "serialized", evidence[:120], True, consumed, False, True, bool(matched)
        return None, "", True, consumed, False, True, bool(matched)
    mark("rejected")
    if has_call:
        return "serialized", evidence[:120], False, consumed, True, True, bool(matched)
    return None, "", False, consumed, True, True, bool(matched)


def _classify_pickle(
    buf: bytes,
    pos: int,
    op_budget: list[int] | None = None,
    limits: list[str] | None = None,
) -> tuple[str, str] | None:
    """Return ('dangerous'|'serialized', evidence) for a bounded pickle at pos."""
    kind, evidence, _valid, _consumed, _rejected, _stop, _matched = _classify_pickle_detail(
        buf, pos, op_budget, limits
    )
    if kind is None:
        return None
    return kind, evidence


def _validate_elf(
    buf: bytes,
    pos: int,
    limits: list[str] | None = None,
    final_window: bool = True,
) -> bool:
    def window_limit() -> None:
        if final_window and limits is not None and "ELF validation window truncated" not in limits:
            limits.append("ELF validation window truncated")

    if pos + 5 > len(buf):
        window_limit()
        return False
    cls = buf[pos + 4]
    if cls not in (1, 2):
        return False
    if pos + 6 > len(buf):
        window_limit()
        return False
    data = buf[pos + 5]
    if data not in (1, 2):
        return False
    if pos + 7 > len(buf):
        window_limit()
        return False
    ver = buf[pos + 6]
    if ver != 1:
        return False
    if pos + 52 > len(buf):
        window_limit()
        return False
    hdr_size = 64 if cls == 2 else 52
    if pos + hdr_size > len(buf):
        window_limit()
        return False
    endian = "<" if data == 1 else ">"
    ehdr_off = 52 if cls == 2 else 40
    try:
        e_type, e_machine, e_version = struct.unpack_from(endian + "HHI", buf, pos + 16)
        e_phoff = struct.unpack_from(
            endian + ("Q" if cls == 2 else "I"), buf, pos + (32 if cls == 2 else 28)
        )[0]
        e_ehsize, e_phentsize, e_phnum = struct.unpack_from(endian + "HHH", buf, pos + ehdr_off)
    except struct.error:
        return False
    if e_type not in (1, 2, 3, 4) or e_machine == 0 or e_version != 1:
        return False
    if cls == 2:
        if e_ehsize != 64 or e_phentsize not in (0, 56):
            return False
    elif e_ehsize != 52 or e_phentsize not in (0, 32):
        return False
    if e_phnum > 4096:
        if limits is not None and "ELF program header count cap reached" not in limits:
            limits.append("ELF program header count cap reached")
        return False
    if e_phnum:
        if e_phentsize == 0 or e_phoff == 0:
            return False
        if e_phoff > (1 << 20) or e_phoff + e_phnum * e_phentsize > (1 << 20) + 4096:
            if limits is not None and "ELF program headers exceed validation cap" not in limits:
                limits.append("ELF program headers exceed validation cap")
            return False
        if pos + e_phoff + e_phnum * e_phentsize > len(buf):
            window_limit()
            return False
    return True


def _validate_pe_at(buf: bytes, pos: int, limits: list[str] | None = None) -> bool:
    """Validate the PE header at pos and its MZ/e_lfanew backlink."""
    if pos + 24 > len(buf):
        if limits is not None and "PE validation window truncated" not in limits:
            limits.append("PE validation window truncated")
        return False
    try:
        machine = struct.unpack_from("<H", buf, pos + 4)[0]
        nsections = struct.unpack_from("<H", buf, pos + 6)[0]
        opt_size = struct.unpack_from("<H", buf, pos + 20)[0]
    except struct.error:
        return False
    if machine in (0x8664, 0xAA64, 0x5064):
        expected_opt = 0x20B
        min_opt = 112
    elif machine in (0x14C, 0x1C0, 0x1C4, 0x1F0, 0x1F1, 0x5032):
        expected_opt = 0x10B
        min_opt = 96
    else:
        return False
    if opt_size < min_opt:
        return False
    if not (1 <= nsections <= 96):
        return False
    if pos + 26 > len(buf):
        if limits is not None and "PE validation window truncated" not in limits:
            limits.append("PE validation window truncated")
        return False
    opt_magic = struct.unpack_from("<H", buf, pos + 24)[0]
    if opt_magic != expected_opt:
        return False
    if pos + 24 + opt_size > len(buf):
        if limits is not None and "PE validation window truncated" not in limits:
            limits.append("PE validation window truncated")
        return False
    section_table = pos + 24 + opt_size
    if section_table + nsections * 40 > len(buf):
        if limits is not None and "PE validation window truncated" not in limits:
            limits.append("PE validation window truncated")
        return False
    search_end = pos
    for _ in range(64):
        mz = buf.rfind(b"MZ", max(0, pos - 4096), search_end)
        if mz < 0:
            return False
        if mz + 0x40 <= pos:
            try:
                lfanew = struct.unpack_from("<I", buf, mz + 0x3C)[0]
            except struct.error:
                lfanew = -1
            if lfanew == pos - mz:
                return True
        search_end = mz
    if limits is not None and "PE DOS header search cap reached" not in limits:
        limits.append("PE DOS header search cap reached")
    return False


def _validate_macho_thin(
    buf: bytes,
    pos: int,
    limit_end: int,
    limits: list[str] | None = None,
    final_window: bool = True,
    cmd_budget: list[int] | None = None,
) -> bool:
    if pos + 28 > limit_end or limit_end > len(buf):
        if (
            final_window
            and limit_end == len(buf)
            and limits is not None
            and "Mach-O header exceeds validation window" not in limits
        ):
            limits.append("Mach-O header exceeds validation window")
        return False
    magic = buf[pos : pos + 4]
    if magic not in (
        b"\xcf\xfa\xed\xfe",
        b"\xce\xfa\xed\xfe",
        b"\xfe\xed\xfa\xcf",
        b"\xfe\xed\xfa\xce",
    ):
        return False
    endian = ">" if magic in (b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf") else "<"
    hdr_size = 32 if magic in (b"\xcf\xfa\xed\xfe", b"\xfe\xed\xfa\xcf") else 28
    if pos + hdr_size > limit_end:
        if (
            final_window
            and limit_end == len(buf)
            and limits is not None
            and "Mach-O header exceeds validation window" not in limits
        ):
            limits.append("Mach-O header exceeds validation window")
        return False
    try:
        cputype = struct.unpack_from(endian + "I", buf, pos + 4)[0]
        filetype = struct.unpack_from(endian + "I", buf, pos + 12)[0]
        ncmds, sizeofcmds = struct.unpack_from(endian + "II", buf, pos + 16)
    except struct.error:
        return False
    if cputype == 0 or not (1 <= filetype <= 12):
        return False
    if ncmds > 4096:
        if limits is not None and "Mach-O command count cap reached" not in limits:
            limits.append("Mach-O command count cap reached")
        return False
    if ncmds < 1:
        return False
    if sizeofcmds < 8:
        return False
    if sizeofcmds > (1 << 20):
        if limits is not None and "Mach-O command table exceeds cap" not in limits:
            limits.append("Mach-O command table exceeds cap")
        return False
    if pos + hdr_size + sizeofcmds > limit_end:
        if (
            final_window
            and limit_end == len(buf)
            and limits is not None
            and "Mach-O command table exceeds validation window" not in limits
        ):
            limits.append("Mach-O command table exceeds validation window")
        return False
    cmd_min = {
        0x1: 56,
        0x2: 24,
        0x3: 16,
        0x4: 16,
        0x5: 16,
        0x6: 20,
        0x7: 20,
        0x8: 8,
        0x9: 16,
        0xA: 8,
        0xB: 80,
        0xC: 24,
        0xD: 24,
        0xE: 12,
        0xF: 12,
        0x10: 20,
        0x11: 40,
        0x12: 12,
        0x13: 12,
        0x14: 12,
        0x15: 12,
        0x16: 16,
        0x17: 12,
        0x18: 24,
        0x19: 72,
        0x1A: 72,
        0x1B: 24,
        0x1C: 12,
        0x1D: 16,
        0x1E: 16,
        0x1F: 24,
        0x20: 24,
        0x21: 20,
        0x22: 48,
        0x23: 24,
        0x24: 16,
        0x25: 16,
        0x26: 16,
        0x27: 12,
        0x28: 24,
        0x29: 16,
        0x2A: 16,
        0x2B: 16,
        0x2C: 24,
        0x2D: 12,
        0x2E: 16,
        0x2F: 16,
        0x30: 16,
        0x31: 40,
        0x32: 24,
        0x33: 16,
        0x34: 16,
        0x35: 32,
        0x36: 16,
        0x37: 16,
        0x38: 16,
        0x39: 12,
        0x3A: 12,
        0x80000018: 24,
        0x8000001C: 12,
        0x8000001F: 24,
        0x80000022: 48,
        0x80000023: 24,
        0x80000028: 24,
        0x80000033: 16,
        0x80000034: 16,
        0x80000035: 32,
        0x8000003A: 12,
    }
    is64 = magic in (b"\xcf\xfa\xed\xfe", b"\xfe\xed\xfa\xcf")
    cmd_align = 8 if is64 else 4
    off = pos + hdr_size
    end = off + sizeofcmds
    for _ in range(ncmds):
        if cmd_budget is not None:
            if cmd_budget[0] <= 0:
                if limits is not None and "Mach-O command budget exhausted" not in limits:
                    limits.append("Mach-O command budget exhausted")
                return False
            cmd_budget[0] -= 1
        if off + 8 > end:
            return False
        try:
            cmd, cmdsize = struct.unpack_from(endian + "II", buf, off)
        except struct.error:
            return False
        if cmd == 0 or cmdsize < 8 or cmdsize % cmd_align or off + cmdsize > end:
            return False
        minimum = cmd_min.get(cmd)
        if minimum is not None and cmdsize < minimum:
            return False
        if cmd == 0x1 and cmdsize >= 56:
            nsects = struct.unpack_from(endian + "I", buf, off + 48)[0]
            if cmdsize < 56 + nsects * 68:
                return False
        elif cmd == 0x19 and cmdsize >= 72:
            nsects = struct.unpack_from(endian + "I", buf, off + 64)[0]
            if cmdsize < 72 + nsects * 80:
                return False
        off += cmdsize
    return off == end


def _validate_macho(
    buf: bytes,
    pos: int,
    limits: list[str] | None = None,
    final_window: bool = True,
    cmd_budget: list[int] | None = None,
) -> bool:
    if pos + 28 > len(buf):
        if (
            final_window
            and limits is not None
            and "Mach-O header exceeds validation window" not in limits
        ):
            limits.append("Mach-O header exceeds validation window")
        return False
    magic = buf[pos : pos + 4]
    if magic == b"\xca\xfe\xba\xbe":
        try:
            nfat = struct.unpack_from(">I", buf, pos + 4)[0]
        except struct.error:
            return False
        if not (1 <= nfat <= 32):
            return False
        if pos + 8 + 20 * nfat > len(buf):
            if (
                final_window
                and limits is not None
                and "Mach-O fat header exceeds validation window" not in limits
            ):
                limits.append("Mach-O fat header exceeds validation window")
            return False
        known = {7, 12, 18, 0x01000007, 0x0100000C, 0x01000012}
        ranges: list[tuple[int, int]] = []
        slices: list[tuple[int, int]] = []
        for i in range(nfat):
            try:
                cputype, _sub, offset, size, align = struct.unpack_from(
                    ">IIIII", buf, pos + 8 + 20 * i
                )
            except struct.error:
                return False
            if cputype not in known or size < 28 or offset < 8 + 20 * nfat:
                return False
            if size > (1 << 20) or offset + size > (1 << 20) + 4096:
                if limits is not None and "Mach-O slice exceeds validation cap" not in limits:
                    limits.append("Mach-O slice exceeds validation cap")
                return False
            if align > 16 or offset % (1 << align):
                return False
            if pos + offset + size > len(buf):
                if (
                    final_window
                    and limits is not None
                    and "Mach-O slice exceeds validation window" not in limits
                ):
                    limits.append("Mach-O slice exceeds validation window")
                return False
            slice_magic = buf[pos + offset : pos + offset + 4]
            if slice_magic not in (
                b"\xcf\xfa\xed\xfe",
                b"\xce\xfa\xed\xfe",
                b"\xfe\xed\xfa\xcf",
                b"\xfe\xed\xfa\xce",
            ):
                return False
            slice_endian = ">" if slice_magic in (b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf") else "<"
            try:
                slice_cpu = struct.unpack_from(slice_endian + "I", buf, pos + offset + 4)[0]
            except struct.error:
                return False
            if slice_cpu != cputype:
                return False
            ranges.append((offset, offset + size))
            slices.append((offset, size))
        ranges.sort()
        for (_a_start, a_end), (b_start, _b_end) in itertools.pairwise(ranges):
            if b_start < a_end:
                return False
        for offset, size in slices:
            if not _validate_macho_thin(
                buf,
                pos + offset,
                pos + offset + size,
                limits,
                final_window,
                cmd_budget,
            ):
                return False
        return True
    return _validate_macho_thin(buf, pos, len(buf), limits, final_window, cmd_budget)


def _validate_zip_local(buf: bytes, pos: int, limits: list[str] | None = None) -> bool | None:
    if pos + 30 > len(buf):
        return None
    try:
        ver, flags, method, _mt, _md, crc, csize, usize, nlen, xlen = struct.unpack_from(
            "<HHHHHIIIHH", buf, pos + 4
        )
    except struct.error:
        return False
    if ver > 63 or method not in (0, 1, 6, 8, 9, 12, 14, 93, 95, 98):
        return False
    if nlen == 0 or nlen > 4096:
        return False
    if 30 + nlen + xlen > ZIP_LOCAL_MAX:
        if limits is not None and "ZIP local entry exceeds validation cap" not in limits:
            limits.append("ZIP local entry exceeds validation cap")
        return False
    if pos + 30 + nlen > len(buf):
        return None
    data_start = pos + 30 + nlen + xlen
    if data_start > len(buf):
        return None
    name = buf[pos + 30 : pos + 30 + nlen]
    if any(b < 0x20 for b in name):
        return False
    required_end = data_start + csize + (16 if flags & 0x08 else 0)
    if required_end - pos > ZIP_LOCAL_MAX:
        if limits is not None and "ZIP local entry exceeds validation cap" not in limits:
            limits.append("ZIP local entry exceeds validation cap")
        return False
    if flags & 0x08:
        if csize == 0 and usize == 0:
            # Inconclusive without the central directory; do not claim validation.
            return None
        if method == 0 and csize != usize:
            return False
        data_end = data_start + csize
        if data_end + 12 > len(buf):
            return None
        if data_end + 16 > len(buf) and buf[data_end : data_end + 4] == b"PK\x07\x08":
            return None
        if data_end + 16 <= len(buf) and buf[data_end : data_end + 4] == b"PK\x07\x08":
            try:
                dcrc, dcs, dus = struct.unpack_from("<III", buf, data_end + 4)
            except struct.error:
                return False
            if dcrc == crc and dcs == csize and dus == usize:
                return True
        try:
            dcrc, dcs, dus = struct.unpack_from("<III", buf, data_end)
        except struct.error:
            return False
        return dcrc == crc and dcs == csize and dus == usize
    if method == 0 and csize != usize:
        return False
    if data_start + csize > len(buf):
        return None
    return True


def _validate_gzip(
    buf: bytes,
    pos: int,
    status: list[str] | None = None,
    limits: list[str] | None = None,
) -> tuple[bytes | None, bool, bool, bool]:
    """(decoded prefix, resource_limited, output_truncated, input_truncated)."""

    def mark(value: str) -> None:
        if status is not None:
            status.append(value)

    def header_cap() -> None:
        if limits is not None and "gzip header cap exceeded" not in limits:
            limits.append("gzip header cap exceeded")

    if pos + 10 > len(buf):
        mark("incomplete")
        return None, False, False, True
    flags = buf[pos + 3]
    if flags & 0xE0:
        mark("invalid")
        return None, False, False, False
    header_limit = pos + GZIP_HEADER_CAP
    data_start = pos + 10
    if flags & 0x04:
        if data_start + 2 > len(buf):
            mark("incomplete")
            return None, False, False, True
        xlen = struct.unpack_from("<H", buf, data_start)[0]
        data_start += 2
        if data_start + xlen > header_limit:
            header_cap()
            mark("incomplete")
            return None, False, False, True
        if data_start + xlen > len(buf):
            mark("incomplete")
            return None, False, False, True
        data_start += xlen
    if flags & 0x08:
        end = buf.find(b"\0", data_start, min(len(buf), header_limit))
        if end < 0:
            if len(buf) >= header_limit:
                header_cap()
            mark("incomplete")
            return None, False, False, True
        data_start = end + 1
    if flags & 0x10:
        end = buf.find(b"\0", data_start, min(len(buf), header_limit))
        if end < 0:
            if len(buf) >= header_limit:
                header_cap()
            mark("incomplete")
            return None, False, False, True
        data_start = end + 1
    if flags & 0x02:
        if data_start + 2 > header_limit:
            header_cap()
            mark("incomplete")
            return None, False, False, True
        if data_start + 2 > len(buf):
            mark("incomplete")
            return None, False, False, True
        data_start += 2
    input_len = len(buf) - data_start
    data = buf[data_start : data_start + 65536]
    dec = zlib.decompressobj(-zlib.MAX_WBITS)
    try:
        out = dec.decompress(data, 65536)
    except MemoryError:
        mark("resource")
        return None, True, False, False
    except zlib.error:
        mark("invalid")
        return None, False, False, False
    truncated = len(out) >= 65536 and not dec.eof
    trailer_present = False
    trailer_valid = True
    if dec.eof:
        trailer_off = data_start + len(data) - len(dec.unused_data)
        trailer = buf[trailer_off : trailer_off + 8]
        if len(trailer) >= 8:
            trailer_present = True
            crc, isize = struct.unpack_from("<II", trailer, 0)
            if zlib.crc32(out) & 0xFFFFFFFF != crc or (len(out) & 0xFFFFFFFF) != isize:
                trailer_valid = False
    if dec.eof and trailer_present and trailer_valid:
        mark("valid")
    elif dec.eof and trailer_present and not trailer_valid:
        mark("trailer_invalid")
    elif dec.eof and not trailer_present:
        mark("incomplete")
    elif truncated:
        mark("output_limited")
    elif input_len > 65536:
        mark("input_limited")
    else:
        mark("incomplete")
    input_truncated = (not dec.eof) and not truncated
    if dec.eof and not trailer_present:
        input_truncated = True
    if len(out) >= 64 or (dec.eof and trailer_present) or input_truncated:
        return out, False, truncated, input_truncated
    return None, False, False, input_truncated


def _validate_xz(
    buf: bytes, pos: int, status: list[str] | None = None
) -> tuple[bytes | None, bool, bool, bool]:
    """(decoded prefix, resource_limited, output_truncated, input_truncated)."""

    def mark(value: str) -> None:
        if status is not None:
            status.append(value)

    if pos + 12 > len(buf):
        mark("incomplete")
        return None, False, False, True
    flags = buf[pos + 6 : pos + 8]
    crc = struct.unpack_from("<I", buf, pos + 8)[0]
    if zlib.crc32(flags) & 0xFFFFFFFF != crc:
        mark("invalid")
        return None, False, False, False
    try:
        import lzma
    except ImportError:
        mark("resource")
        return None, True, False, False
    input_len = len(buf) - pos
    data = buf[pos : pos + 65536]
    try:
        dec = lzma.LZMADecompressor(format=lzma.FORMAT_XZ, memlimit=LZMA_MEMLIMIT)
        out = dec.decompress(data, max_length=65536)
    except MemoryError:
        mark("resource")
        return None, True, False, False
    except lzma.LZMAError as ex:
        if "memory" in str(ex).lower():
            mark("resource")
            return None, True, False, False
        mark("invalid")
        return None, False, False, False
    except EOFError:
        mark("invalid")
        return None, False, False, False
    truncated = len(out) >= 65536 and not dec.eof
    if dec.eof:
        mark("valid")
    elif truncated:
        mark("output_limited")
    elif input_len > 65536:
        mark("input_limited")
    else:
        mark("incomplete")
    input_truncated = (not dec.eof) and not truncated
    if len(out) >= 64 or dec.eof or input_truncated:
        return out, False, truncated, input_truncated
    return None, False, False, input_truncated


def _validate_zstd(
    buf: bytes,
    pos: int,
    limits: list[str] | None = None,
    final_window: bool = True,
) -> bool:
    def window_limit() -> None:
        if (
            final_window
            and limits is not None
            and "zstandard frame exceeds validation window" not in limits
        ):
            limits.append("zstandard frame exceeds validation window")

    sig_pos = pos
    if pos + 5 <= len(buf):
        desc = buf[pos + 4]
        if desc & 0x08:
            return False
    if pos + 8 > len(buf):
        window_limit()
        return False
    desc = buf[pos + 4]
    if desc & 0x08:  # reserved bit must be zero
        return False
    single = (desc >> 5) & 1
    fcs_flag = desc >> 6
    dict_flag = desc & 3
    has_checksum = bool(desc & 0x04)
    off = pos + 5
    window_size = 0
    if not single:
        if off >= len(buf):
            window_limit()
            return False
        wd = buf[off]
        off += 1
        exp = wd >> 3
        mant = wd & 7
        base = 1 << (10 + exp)
        window_size = base + (base // 8) * mant
    off += (0, 1, 2, 4)[dict_flag]
    if single and fcs_flag == 0:
        fcs_size = 1
    else:
        fcs_size = (0, 2, 4, 8)[fcs_flag]
    if off + fcs_size + 3 > len(buf):
        window_limit()
        return False
    fcs = None
    if fcs_size:
        stored = int.from_bytes(buf[off : off + fcs_size], "little")
        fcs = stored + 256 if fcs_size == 2 else stored
    if single:
        window_size = fcs if fcs is not None else 0
    max_block = min(window_size, 1 << 17)
    pos = off + fcs_size
    total = 0
    all_known = True
    for _ in range(64):
        if pos + 3 > len(buf):
            window_limit()
            return False
        bh = int.from_bytes(buf[pos : pos + 3], "little")
        last = bh & 1
        btype = (bh >> 1) & 3
        bsize = bh >> 3
        if btype == 3 or bsize > (1 << 17):
            return False
        if btype == 2 and bsize < 2:
            return False
        if bsize > max_block:
            return False
        data_size = 1 if btype == 1 else bsize
        prospective_end = (
            pos + 3 + data_size + (0 if last else 3) + (4 if (last and has_checksum) else 0)
        )
        if prospective_end - sig_pos > (1 << 20) + 4096:
            if limits is not None and "zstandard frame exceeds validation cap" not in limits:
                limits.append("zstandard frame exceeds validation cap")
            return False
        if pos + 3 + data_size > len(buf):
            window_limit()
            return False
        pos += 3 + data_size
        if btype in (0, 1):
            total += bsize
            if fcs is not None and total > fcs:
                return False
        else:
            all_known = False
        if last:
            if fcs is not None and all_known and total != fcs:
                return False
            if has_checksum:
                if pos + 4 > len(buf):
                    window_limit()
                    return False
                pos += 4
            return True
    if limits is not None and "zstandard block cap reached" not in limits:
        limits.append("zstandard block cap reached")
    return False


def _validate_7z(
    buf: bytes,
    pos: int,
    limits: list[str] | None = None,
    final_window: bool = True,
) -> bool:
    if pos + 6 < len(buf) and buf[pos + 6] != 0:
        return False
    if pos + 32 > len(buf):
        if (
            final_window
            and limits is not None
            and "7z header exceeds validation window" not in limits
        ):
            limits.append("7z header exceeds validation window")
        return False
    if buf[pos + 6] != 0:
        return False
    stored = struct.unpack_from("<I", buf, pos + 8)[0]
    if stored != zlib.crc32(buf[pos + 12 : pos + 32]) & 0xFFFFFFFF:
        return False
    next_off, next_size, next_crc = struct.unpack_from("<QQI", buf, pos + 12)
    if next_size == 0:
        return next_off == 0
    if next_size > (1 << 20):
        if limits is not None and "7z next header exceeds validation cap" not in limits:
            limits.append("7z next header exceeds validation cap")
        return False
    if next_off > (1 << 20):
        if limits is not None and "7z next header offset exceeds validation cap" not in limits:
            limits.append("7z next header offset exceeds validation cap")
        return False
    if 32 + next_off + next_size > (1 << 20) + 4096:
        if limits is not None and "7z next header range exceeds validation cap" not in limits:
            limits.append("7z next header range exceeds validation cap")
        return False
    start = pos + 32 + next_off
    if start + next_size > len(buf):
        if (
            final_window
            and limits is not None
            and "7z next header exceeds validation window" not in limits
        ):
            limits.append("7z next header exceeds validation window")
        return False
    return zlib.crc32(buf[start : start + next_size]) & 0xFFFFFFFF == next_crc


def _validate_sqlite(
    buf: bytes,
    pos: int,
    limits: list[str] | None = None,
    final_window: bool = True,
) -> bool:
    if pos + 100 > len(buf):
        if (
            final_window
            and limits is not None
            and "SQLite page exceeds validation window" not in limits
        ):
            limits.append("SQLite page exceeds validation window")
        return False
    page_size = int.from_bytes(buf[pos + 16 : pos + 18], "big")
    if page_size == 1:
        page_size = 65536
    if page_size < 512 or page_size > 65536 or page_size & (page_size - 1):
        return False
    if buf[pos + 18] not in (1, 2) or buf[pos + 19] not in (1, 2):
        return False
    if buf[pos + 21] != 64 or buf[pos + 22] != 32 or buf[pos + 23] != 32:
        return False
    schema_format = int.from_bytes(buf[pos + 44 : pos + 48], "big")
    encoding = int.from_bytes(buf[pos + 56 : pos + 60], "big")
    if schema_format not in (1, 2, 3, 4) or encoding not in (0, 1, 2, 3):
        return False
    if any(buf[pos + 72 : pos + 92]):
        return False
    if pos + page_size > len(buf):
        if (
            final_window
            and limits is not None
            and "SQLite page exceeds validation window" not in limits
        ):
            limits.append("SQLite page exceeds validation window")
        return False
    return True


def _validate_pdf(buf: bytes, pos: int) -> bool:
    if pos + 8 > len(buf):
        return False
    return bool(re.match(rb"%PDF-[12]\.\d", buf[pos : pos + 8]))


def _validate_png(buf: bytes, pos: int) -> bool:
    return pos + 16 <= len(buf) and buf[pos + 8 : pos + 16] == b"\x00\x00\x00\rIHDR"


def _validate_tar(buf: bytes, pos: int = 0) -> bool:
    if pos + 512 > len(buf):
        return False
    block = buf[pos : pos + 512]
    if block[257:262] != b"ustar":
        return False
    try:
        stored = int(block[148:156].strip(b"\x00 ") or b"0", 8)
    except ValueError:
        return False
    calc = sum(block[:148]) + 8 * 32 + sum(block[156:])
    return stored == calc


class _ReadTracker:
    """Count every read and record short/failed reads per category."""

    def __init__(self) -> None:
        self.payload = 0
        self.aux = 0
        self.payload_errors: list[str] = []
        self.aux_errors: list[str] = []

    def read(
        self,
        fh: Any,
        offset: int,
        n: int,
        *,
        aux: bool,
        expected: int | None = None,
        label: str = "read",
    ) -> bytes | None:
        if n <= 0:
            return b""
        exp = n if expected is None else expected
        errors = self.aux_errors if aux else self.payload_errors
        try:
            fh.seek(offset)
            data = fh.read(n)
        except OSError as ex:
            errors.append(f"{label}: {type(ex).__name__}")
            return None
        if aux:
            self.aux += len(data)
        else:
            self.payload += len(data)
        if len(data) < exp:
            errors.append(f"{label}: short read {len(data)}/{exp}")
        return data


def _open_regular(path: Any) -> Any:
    flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0)
    fd = os.open(path, flags)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise OSError(errno.EINVAL, "not a regular file")
    except Exception:
        os.close(fd)
        raise
    return os.fdopen(fd, "rb", buffering=0)


def _identity_changed(fh: Any, path: Path, st0: Any) -> bool:
    try:
        st1 = os.fstat(fh.fileno())
        pst = os.stat(path, follow_symlinks=True)
    except OSError:
        return True
    return (
        st0.st_dev,
        st0.st_ino,
        st0.st_size,
        st0.st_mtime_ns,
        st0.st_ctime_ns,
    ) != (
        st1.st_dev,
        st1.st_ino,
        st1.st_size,
        st1.st_mtime_ns,
        st1.st_ctime_ns,
    ) or (pst.st_dev, pst.st_ino) != (st0.st_dev, st0.st_ino)


def _validate_zip_central(
    fh: Any,
    cd_off: int,
    cd_size: int,
    size: int,
    eocd_abs: int,
    prefix: int = 0,
    tracker: _ReadTracker | None = None,
    limits: list[str] | None = None,
    expected_entries: int | None = None,
) -> bool:
    """Validate a central directory ending at eocd_abs and every matching local entry."""
    if prefix < 0 or cd_off < 0 or cd_size <= 0:
        return False
    if cd_size > MAX_CENTRAL_DIR:
        if limits is not None and "ZIP central directory exceeds cap" not in limits:
            limits.append("ZIP central directory exceeds cap")
        return False
    if cd_off + cd_size > size or cd_off + cd_size != eocd_abs:
        return False
    if tracker is not None:
        data = tracker.read(
            fh, cd_off, cd_size, aux=True, expected=cd_size, label="zip central directory"
        )
    else:
        try:
            fh.seek(cd_off)
            data = fh.read(cd_size)
        except OSError:
            return False
    if data is None or len(data) != cd_size:
        return False
    pos = 0
    entries: list[tuple[int, int, int, int, int, int, bytes]] = []
    ranges: list[tuple[int, int]] = []
    while pos + 46 <= len(data) and data[pos : pos + 4] == b"PK\x01\x02":
        if len(entries) >= MAX_ZIP_ENTRIES:
            if limits is not None and "ZIP entry validation cap reached" not in limits:
                limits.append("ZIP entry validation cap reached")
            return False
        try:
            _vmade, _ver, flags, method, _mt, _md, crc, csize, usize, nlen, xlen, clen = (
                struct.unpack_from("<HHHHHHIIIHHH", data, pos + 4)
            )
            loff = struct.unpack_from("<I", data, pos + 42)[0]
        except struct.error:
            return False
        if method not in (0, 1, 6, 8, 9, 12, 14, 93, 95, 98):
            return False
        end = pos + 46 + nlen + xlen + clen
        if nlen == 0 or end > len(data):
            return False
        name = data[pos + 46 : pos + 46 + nlen]
        if any(b < 0x20 for b in name):
            return False
        entries.append((loff, method, csize, usize, flags, crc, name))
        pos = end
    if not entries or pos != len(data):
        return False
    if expected_entries is not None and len(entries) != expected_entries:
        return False
    for loff, method, csize, usize, flags, crc, name in entries:
        candidate = loff + prefix
        if candidate < 0 or candidate + 30 > cd_off or candidate + 30 > size:
            return False
        if tracker is not None:
            local = tracker.read(fh, candidate, 30, aux=True, expected=30, label="zip local header")
        else:
            try:
                fh.seek(candidate)
                local = fh.read(30)
            except OSError:
                return False
        if local is None or len(local) != 30 or local[:4] != b"PK\x03\x04":
            return False
        try:
            _lver, lflags, lmethod, _lmt, _lmd, lcrc, lcs, lus, nlen, xlen = struct.unpack_from(
                "<HHHHHIIIHH", local, 4
            )
        except struct.error:
            return False
        if lmethod != method or lflags != flags or nlen != len(name):
            return False
        if candidate + 30 + nlen + xlen > cd_off:
            return False
        if tracker is not None:
            lname = tracker.read(
                fh, candidate + 30, nlen, aux=True, expected=nlen, label="zip local name"
            )
        else:
            try:
                fh.seek(candidate + 30)
                lname = fh.read(nlen)
            except OSError:
                return False
        if lname != name:
            return False
        data_start = candidate + 30 + nlen + xlen
        data_end = data_start + csize
        if data_end > cd_off or data_end > size:
            return False
        if method == 0 and csize != usize:
            return False
        if not (lflags & 0x08):
            if lcs != csize or lus != usize or lcrc != crc:
                return False
        else:
            if lcs not in (0, csize) or lus not in (0, usize) or lcrc not in (0, crc):
                return False
            avail = min(16, cd_off - data_end)
            if avail < 12:
                return False
            if tracker is not None:
                desc = tracker.read(
                    fh, data_end, avail, aux=True, expected=avail, label="zip data descriptor"
                )
            else:
                try:
                    fh.seek(data_end)
                    desc = fh.read(avail)
                except OSError:
                    return False
            if desc is None or len(desc) != avail:
                return False
            matched = False
            if avail >= 16 and desc[:4] == b"PK\x07\x08":
                try:
                    dcrc, dcs, dus = struct.unpack_from("<III", desc, 4)
                except struct.error:
                    return False
                if dcrc == crc and dcs == csize and dus == usize:
                    data_end += 16
                    matched = True
            if not matched:
                try:
                    dcrc, dcs, dus = struct.unpack_from("<III", desc, 0)
                except struct.error:
                    return False
                if dcrc == crc and dcs == csize and dus == usize:
                    data_end += 12
                    matched = True
            if not matched:
                return False
        ranges.append((candidate, data_end))
    ranges.sort()
    for (_a_start, a_end), (b_start, _b_end) in itertools.pairwise(ranges):
        if b_start < a_end:
            return False
    return True


def magic_needs_validation(magic: bytes) -> bool:
    """Pickle has its own budget; every other validated magic shares the candidate budget."""
    return not (len(magic) == 2 and magic[0] == 0x80) and magic != b"PK\x05\x06"


def _report_pickle(
    got: tuple[str, str],
    where: str,
    offset_label: str,
    offset: int,
    issues: _Issues,
) -> None:
    kind, evidence = got
    if kind == "dangerous":
        issues.add(
            "safetensors-payload-pickle",
            "critical",
            f"{where}: validated dangerous pickle at {offset_label} {offset} ({evidence})",
            "A pickle stream inside weights is inert until a loader unpickles it; a dangerous global invoked by a call opcode is a code-execution payload.",
        )
    else:
        issues.add(
            "safetensors-payload-serialized",
            "medium",
            f"{where}: pickle stream at {offset_label} {offset} ({evidence})",
            "A serialized Python object stream inside weights is unusual; it becomes executable only if something unpickles it.",
        )


def _pending_limit(key: tuple[Any, ...]) -> str:
    kind = str(key[0]) if key else ""
    magic = key[2] if kind == "magic" and len(key) > 2 else None
    if kind in ("pickle", "text") or (kind == "magic" and magic == b"\x80\x04"):
        return "pickle input truncated"
    if magic == b"\x1f\x8b\x08":
        return "gzip input truncated"
    if magic == b"\xfd7zXZ\x00":
        return "xz input truncated"
    if magic == b"\x7fELF":
        return "ELF validation window truncated"
    return "lane candidate validation window truncated"


def _is_incomplete_limit(name: str) -> bool:
    low = name.lower()
    if "output truncated" in low or "cap" in low:
        return False
    return "truncat" in low or "window" in low or "needs more" in low or "inconclusive" in low


def _scan_signatures(
    buf: bytes,
    base_offset: int,
    where: str,
    issues: _Issues,
    budgets: dict[str, Any],
    offset_label: str = "payload offset",
    depth: int = 0,
    new_start: int | None = None,
    final_window: bool = True,
    budget_base: int = 0,
    ownership: dict[str, Any] | None = None,
    retry_tail: bool = False,
    evict_before: int | None = None,
    continuation: Callable[[int], bytes] | None = None,
) -> None:
    """Validate and report embedded format signatures in one byte window."""
    limits = budgets.get("limits")
    if not isinstance(limits, list):
        limits = []
        budgets["limits"] = limits
    pickle_exhausted = False
    validate_exhausted = False
    binary_intervals: list[tuple[int, int]] = []
    frontier_abs: int | None = None

    def budget_epoch(rel_pos: int) -> int:
        return (base_offset + rel_pos + budget_base) // BUDGET_WINDOW

    track_seen = new_start is not None
    if ownership is None:
        seen_magic = budgets.setdefault("seen_magic", set())
        seen_text = budgets.setdefault("seen_text", set())
        pickle_intervals = budgets.setdefault("pickle_intervals", [])
    else:
        seen_magic = ownership.setdefault("seen_magic", set())
        seen_text = ownership.setdefault("seen_text", set())
        pickle_intervals = ownership.setdefault("pickle_intervals", [])
    if track_seen:
        if seen_magic:
            seen_magic = {o for o in seen_magic if o >= base_offset}
            if ownership is None:
                budgets["seen_magic"] = seen_magic
            else:
                ownership["seen_magic"] = seen_magic
        if seen_text:
            seen_text = {o for o in seen_text if o >= base_offset}
            if ownership is None:
                budgets["seen_text"] = seen_text
            else:
                ownership["seen_text"] = seen_text
    if len(seen_magic) > 32768:
        seen_magic.clear()
    if len(seen_text) > 32768:
        seen_text.clear()
    if len(pickle_intervals) > 8192:
        pickle_intervals.clear()
    if track_seen:
        pickle_intervals[:] = [x for x in pickle_intervals if x[1] >= base_offset]
        pickle_intervals.sort()
        merged_p: list[tuple[int, int]] = []
        for a, b in pickle_intervals:
            if merged_p and a <= merged_p[-1][1]:
                if b > merged_p[-1][1]:
                    merged_p[-1] = (merged_p[-1][0], b)
            else:
                merged_p.append((a, b))
        pickle_intervals[:] = merged_p

    def in_sorted(intervals: list[tuple[int, int]], abs_pos: int) -> bool:
        idx = bisect.bisect_right(intervals, (abs_pos, 1 << 62)) - 1
        return idx >= 0 and abs_pos < intervals[idx][1]

    def remember(seen: set[int], offset: int) -> None:
        if track_seen:
            seen.add(offset)

    def budget_notice(name: str, message: str, meaning: str) -> None:
        if limits is not None and name not in limits:
            limits.append(name)
            canonical = message.rsplit(": ", 1)[-1] if ": " in message else message
            issues.add("safetensors-payload-budget", "info", f"payload: {canonical}", meaning)

    def lookahead_for(magic: bytes) -> int:
        if magic == b"\x1f\x8b\x08":
            return (1 << 20) + 4096
        if magic == b"\xfd7zXZ\x00":
            return 65537
        if (len(magic) == 2 and magic[0] == 0x80) or magic in (
            b"%PDF-",
            b"SQLite format 3\x00",
        ):
            return 65536
        if magic in (
            b"\xcf\xfa\xed\xfe",
            b"\xce\xfa\xed\xfe",
            b"\xca\xfe\xba\xbe",
            b"\xfe\xed\xfa\xcf",
            b"\xfe\xed\xfa\xce",
            b"7z\xbc\xaf\x27\x1c",
            b"PK\x03\x04",
            b"\x28\xb5\x2f\xfd",
        ):
            return (1 << 20) + 4096
        if magic == b"\x7fELF":
            return (1 << 20) + 4096
        if magic == b"PE\x00\x00":
            return (1 << 16) + 4096
        return 4096

    def _bin_pickle_events():
        for pm in MAGIC_RE.finditer(buf):
            pmagic = pm.group(0)
            if len(pmagic) == 2 and pmagic[0] == 0x80:
                yield (pm.start(), 0, None)

    def _text_pickle_events():
        for tm in PICKLE_TEXT_RE.finditer(buf):
            yield (tm.start(), 1, tm)

    pickle_events = heapq.merge(
        _bin_pickle_events(), _text_pickle_events(), key=lambda item: (item[0], item[1])
    )

    pending_map = ownership.setdefault("pending", {}) if ownership is not None else None
    if pending_map and limits is not None:
        for pkey in list(pending_map):
            if pkey[1] < base_offset:
                lim = _pending_limit(pkey)
                if lim not in limits:
                    limits.append(lim)
                del pending_map[pkey]

    for m in MAGIC_RE.finditer(buf):
        pos = m.start()
        magic = m.group(0)
        offset = base_offset + pos
        if len(magic) == 2 and magic[0] == 0x80:
            continue
        key = ("magic", offset, magic)
        is_pending = pending_map is not None and key in pending_map
        if track_seen and new_start is not None and offset < new_start and offset in seen_magic:
            continue
        magic_lookahead = lookahead_for(magic)
        magic_near_end = pos > len(buf) - magic_lookahead
        if track_seen and not final_window and magic_near_end:
            frontier_abs = offset
            break
        if magic == b"PK\x05\x06":
            continue
        if validate_exhausted and not is_pending:
            continue
        budget = budgets["validate"]
        epoch = budget_epoch(pos)
        if not is_pending and budget.total <= 0:
            validate_exhausted = True
            budget.exhausted = True
            budget_notice(
                "candidate validation budget exhausted",
                f"{where}: candidate validation budget exhausted; remaining magic matches were not validated",
                "A candidate flood is bounded to keep the scan deterministic and cheap; treat the payload as partially inspected.",
            )
            continue
        if not is_pending and budget.windows.get(epoch, budget.per_window) <= 0:
            budget.exhausted = True
            budget_notice(
                "candidate validation budget exhausted",
                f"{where}: candidate validation budget exhausted; remaining magic matches were not validated",
                "A candidate flood is bounded to keep the scan deterministic and cheap; treat the payload as partially inspected.",
            )
            continue
        if not is_pending and not budget.take(epoch):
            validate_exhausted = True
            budget_notice(
                "candidate validation budget exhausted",
                f"{where}: candidate validation budget exhausted; remaining magic matches were not validated",
                "A candidate flood is bounded to keep the scan deterministic and cheap; treat the payload as partially inspected.",
            )
            continue
        cand_limits: list[str] = []
        cand_status: list[str] = []
        incomplete = False
        evicted_input_limited = False
        if magic == b"\x7fELF":
            if _validate_elf(buf, pos, cand_limits, final_window):
                issues.add(
                    "safetensors-payload-executable",
                    "high",
                    f"{where}: validated ELF header at {offset_label} {offset}",
                    "An ELF executable header inside tensor bytes is a concealed payload; safetensors loaders never interpret weights as code, so something else must extract it.",
                )
        elif magic == b"PE\x00\x00":
            if _validate_pe_at(buf, pos, cand_limits):
                issues.add(
                    "safetensors-payload-executable",
                    "high",
                    f"{where}: validated PE header at {offset_label} {offset}",
                    "A PE executable header inside tensor bytes is a concealed payload; it requires an external extractor to run.",
                )
        elif magic in (
            b"\xcf\xfa\xed\xfe",
            b"\xce\xfa\xed\xfe",
            b"\xca\xfe\xba\xbe",
            b"\xfe\xed\xfa\xcf",
            b"\xfe\xed\xfa\xce",
        ):
            if _validate_macho(buf, pos, cand_limits, final_window, budgets.get("macho_cmds")):
                issues.add(
                    "safetensors-payload-executable",
                    "high",
                    f"{where}: validated Mach-O header at {offset_label} {offset}",
                    "A Mach-O executable header inside tensor bytes is a concealed payload.",
                )
        elif magic == b"PK\x03\x04":
            zip_local = _validate_zip_local(buf, pos, cand_limits)
            if zip_local is None:
                if "ZIP local validation inconclusive" not in cand_limits:
                    cand_limits.append("ZIP local validation inconclusive")
            elif zip_local:
                issues.add(
                    "safetensors-payload-archive",
                    "high",
                    f"{where}: validated ZIP local header at {offset_label} {offset}",
                    "An archive embedded in tensor bytes can carry executables or scripts; a loader that reads weights never needs it.",
                )
        elif magic == b"\x1f\x8b\x08":
            if is_pending or budgets["inflate"].take(budget_epoch(pos)):
                out, limited, truncated, input_truncated = _validate_gzip(
                    buf, pos, cand_status, cand_limits
                )
                if limited and "gzip decoder limit" not in cand_limits:
                    cand_limits.append("gzip decoder limit")
                if truncated and "gzip output truncated" not in cand_limits:
                    cand_limits.append("gzip output truncated")
                if input_truncated and "gzip input truncated" not in cand_limits:
                    cand_limits.append("gzip input truncated")
                status_val = cand_status[-1] if cand_status else ""
                if retry_tail and status_val == "incomplete":
                    if evict_before is not None and offset < evict_before:
                        status_val = "input_limited"
                        cand_status.append("input_limited")
                        evicted_input_limited = True
                    else:
                        incomplete = True
                if (
                    out is not None
                    and status_val not in ("incomplete", "trailer_invalid")
                    and (status_val != "input_limited" or len(out) >= 64)
                ):
                    issues.add(
                        "safetensors-payload-archive",
                        "high",
                        f"{where}: gzip stream at {offset_label} {offset} ({len(out)} bytes inflated)",
                        "A compressed stream embedded in tensor bytes can hide an executable or script.",
                    )
                if out is not None and status_val not in ("incomplete", "invalid") and depth < 1:
                    child_budgets = budgets.get("decomp_budgets")
                    if child_budgets is None:
                        child_budgets = {
                            "validate": _Budget(1024, 4096),
                            "pickle": _Budget(256, 4096),
                            "inflate": _Budget(8, 128),
                            "pickle_ops": [100000],
                            "macho_cmds": [50000],
                            "limits": limits,
                        }
                        budgets["decomp_budgets"] = child_budgets
                    _scan_signatures(
                        out[:65536],
                        0,
                        f"{where} (gzip from {offset_label} {offset})",
                        issues,
                        child_budgets,
                        "stream offset",
                        depth + 1,
                        budget_base=offset + budget_base,
                    )
                    _scan_text(
                        out[:65536],
                        0,
                        f"{where} (gzip from {offset_label} {offset})",
                        issues,
                        "F32",
                        "stream offset",
                    )
            else:
                budget_notice(
                    "decompression budget exhausted",
                    f"{where}: decompression candidate budget exhausted",
                    "A candidate flood is bounded; treat the payload as partially inspected.",
                )
        elif magic == b"\xfd7zXZ\x00":
            if is_pending or budgets["inflate"].take(budget_epoch(pos)):
                out, limited, truncated, input_truncated = _validate_xz(buf, pos, cand_status)
                if limited and "xz decoder limit" not in cand_limits:
                    cand_limits.append("xz decoder limit")
                if truncated and "xz output truncated" not in cand_limits:
                    cand_limits.append("xz output truncated")
                if input_truncated and "xz input truncated" not in cand_limits:
                    cand_limits.append("xz input truncated")
                status_val = cand_status[-1] if cand_status else ""
                if retry_tail and status_val == "incomplete":
                    if evict_before is not None and offset < evict_before:
                        status_val = "input_limited"
                        cand_status.append("input_limited")
                        evicted_input_limited = True
                    else:
                        incomplete = True
                if (
                    out is not None
                    and status_val != "incomplete"
                    and (status_val != "input_limited" or len(out) >= 64)
                ):
                    issues.add(
                        "safetensors-payload-archive",
                        "high",
                        f"{where}: validated XZ stream at {offset_label} {offset} ({len(out)} bytes decoded)",
                        "An XZ stream embedded in tensor bytes can hide an executable or script.",
                    )
                    if depth < 1 and out:
                        child_budgets = budgets.get("decomp_budgets")
                        if child_budgets is None:
                            child_budgets = {
                                "validate": _Budget(1024, 4096),
                                "pickle": _Budget(256, 4096),
                                "inflate": _Budget(8, 128),
                                "pickle_ops": [100000],
                                "macho_cmds": [50000],
                                "limits": limits,
                            }
                            budgets["decomp_budgets"] = child_budgets
                        _scan_signatures(
                            out[:65536],
                            0,
                            f"{where} (xz from {offset_label} {offset})",
                            issues,
                            child_budgets,
                            "stream offset",
                            depth + 1,
                            budget_base=offset + budget_base,
                        )
                        _scan_text(
                            out[:65536],
                            0,
                            f"{where} (xz from {offset_label} {offset})",
                            issues,
                            "F32",
                            "stream offset",
                        )
            else:
                budget_notice(
                    "decompression budget exhausted",
                    f"{where}: decompression candidate budget exhausted",
                    "A candidate flood is bounded; treat the payload as partially inspected.",
                )
        elif magic == b"\x28\xb5\x2f\xfd":
            if _validate_zstd(buf, pos, cand_limits, final_window):
                issues.add(
                    "safetensors-payload-archive",
                    "high",
                    f"{where}: validated Zstandard frame at {offset_label} {offset}",
                    "A Zstandard frame embedded in tensor bytes can hide an executable or script.",
                )
        elif magic == b"7z\xbc\xaf\x27\x1c":
            if _validate_7z(buf, pos, cand_limits, final_window):
                issues.add(
                    "safetensors-payload-archive",
                    "high",
                    f"{where}: 7-Zip header at {offset_label} {offset}",
                    "A 7-Zip archive embedded in tensor bytes can hide an executable or script.",
                )
        elif magic == b"%PDF-":
            if _validate_pdf(buf, pos):
                if b"%%EOF" in buf[pos : pos + 65536] or b"xref" in buf[pos : pos + 65536]:
                    issues.add(
                        "safetensors-payload-archive",
                        "high",
                        f"{where}: PDF header at {offset_label} {offset}",
                        "A PDF document embedded in tensor bytes is a polyglot/smuggling marker.",
                    )
                elif "PDF trailer exceeds validation window" not in cand_limits:
                    cand_limits.append("PDF trailer exceeds validation window")
        elif magic == b"\x89PNG\r\n\x1a\n":
            if _validate_png(buf, pos):
                issues.add(
                    "safetensors-payload-archive",
                    "high",
                    f"{where}: PNG image at {offset_label} {offset}",
                    "A PNG image embedded in tensor bytes is a concealed binary payload.",
                )
            elif (
                final_window
                and pos + 16 > len(buf)
                and "PNG header exceeds validation window" not in cand_limits
            ):
                cand_limits.append("PNG header exceeds validation window")
        elif magic == b"\x00asm\x01\x00\x00\x00":
            issues.add(
                "safetensors-payload-executable",
                "high",
                f"{where}: WebAssembly module header at {offset_label} {offset}",
                "A WebAssembly module embedded in tensor bytes is executable content.",
            )
        elif magic == b"SQLite format 3\x00":
            if _validate_sqlite(buf, pos, cand_limits, final_window):
                issues.add(
                    "safetensors-payload-archive",
                    "high",
                    f"{where}: validated SQLite database header at {offset_label} {offset}",
                    "A database file embedded in tensor bytes is a concealed payload.",
                )
        status_val = cand_status[-1] if cand_status else ""
        if (
            retry_tail
            and not evicted_input_limited
            and (
                incomplete
                or status_val == "incomplete"
                or any(_is_incomplete_limit(x) for x in cand_limits)
            )
        ):
            if pending_map is not None:
                pending_map[key] = True
            continue
        if limits is not None:
            for lim in cand_limits:
                if lim not in limits:
                    limits.append(lim)
        if pending_map is not None:
            pending_map.pop(key, None)
        remember(seen_magic, offset)
    for ev_pos, ev_kind, ev_payload in pickle_events:
        if pickle_exhausted:
            break
        offset = base_offset + ev_pos
        if frontier_abs is not None and offset >= frontier_abs:
            break
        if ev_kind == 0:
            pkey = ("pickle", offset)
            is_pending = pending_map is not None and pkey in pending_map
            if track_seen and new_start is not None and offset < new_start and offset in seen_magic:
                continue
            if in_sorted(binary_intervals, ev_pos) or (
                track_seen and in_sorted(pickle_intervals, offset)
            ):
                continue
            if track_seen and not final_window and ev_pos > len(buf) - 65536:
                frontier_abs = offset
                break
            if pickle_exhausted:
                continue
            budget = budgets["pickle"]
            epoch = budget_epoch(ev_pos)
            if not is_pending and budget.total <= 0:
                pickle_exhausted = True
                budget.exhausted = True
                budget_notice(
                    "pickle candidate budget exhausted",
                    f"{where}: pickle candidate budget exhausted; remaining candidates were not validated",
                    "A candidate flood is bounded to keep the scan deterministic and cheap; treat the payload as partially inspected.",
                )
                continue
            if not is_pending and budget.windows.get(epoch, budget.per_window) <= 0:
                budget.exhausted = True
                budget_notice(
                    "pickle candidate budget exhausted",
                    f"{where}: pickle candidate budget exhausted; remaining candidates were not validated",
                    "A candidate flood is bounded to keep the scan deterministic and cheap; treat the payload as partially inspected.",
                )
                continue
            if not is_pending and not budget.take(epoch):
                pickle_exhausted = True
                budget_notice(
                    "pickle candidate budget exhausted",
                    f"{where}: pickle candidate budget exhausted; remaining candidates were not validated",
                    "A candidate flood is bounded to keep the scan deterministic and cheap; treat the payload as partially inspected.",
                )
                continue
            p_limits: list[str] = []
            p_status: list[str] = []
            kind, evidence, valid, consumed, _rejected, _stop, _matched = _classify_pickle_detail(
                buf,
                ev_pos,
                budgets.get("pickle_ops"),
                p_limits,
                status=p_status,
                continuation=continuation,
            )
            status_val = p_status[-1] if p_status else ""
            if retry_tail and status_val == "incomplete":
                if evict_before is not None and offset < evict_before:
                    if kind is not None:
                        _report_pickle((kind, evidence), where, offset_label, offset, issues)
                    if limits is not None:
                        for lim in p_limits:
                            if lim not in limits:
                                limits.append(lim)
                    if pending_map is not None:
                        pending_map.pop(pkey, None)
                    remember(seen_magic, offset)
                    continue
                if pending_map is not None:
                    pending_map[pkey] = True
                frontier_abs = offset
                continue
            if limits is not None:
                for lim in p_limits:
                    if lim not in limits:
                        limits.append(lim)
            if pending_map is not None:
                pending_map.pop(pkey, None)
            rel_end = max(consumed, ev_pos + 1)
            if valid:
                binary_intervals.append((ev_pos, rel_end))
                if track_seen:
                    pickle_intervals.append((offset, base_offset + rel_end))
                    pickle_intervals.sort()
            if kind is not None:
                _report_pickle((kind, evidence), where, offset_label, offset, issues)
            remember(seen_magic, offset)
            continue
        m = ev_payload
        text_offset = offset
        tkey = ("text", text_offset)
        is_pending = pending_map is not None and tkey in pending_map
        if (
            track_seen
            and new_start is not None
            and text_offset < new_start
            and text_offset in seen_text
        ):
            continue
        if in_sorted(binary_intervals, m.start()) or (
            track_seen and in_sorted(pickle_intervals, text_offset)
        ):
            continue
        if track_seen and not final_window and m.start() > len(buf) - 65536:
            frontier_abs = text_offset
            break
        if pickle_exhausted:
            break
        pbudget = budgets["pickle"]
        pepoch = budget_epoch(m.start())
        if not is_pending and pbudget.total <= 0:
            pickle_exhausted = True
            pbudget.exhausted = True
            budget_notice(
                "pickle candidate budget exhausted",
                f"{where}: pickle candidate budget exhausted; remaining candidates were not validated",
                "A candidate flood is bounded to keep the scan deterministic and cheap; treat the payload as partially inspected.",
            )
            break
        if not is_pending and pbudget.windows.get(pepoch, pbudget.per_window) <= 0:
            pbudget.exhausted = True
            budget_notice(
                "pickle candidate budget exhausted",
                f"{where}: pickle candidate budget exhausted; remaining candidates were not validated",
                "A candidate flood is bounded to keep the scan deterministic and cheap; treat the payload as partially inspected.",
            )
            continue
        if not is_pending and not pbudget.take(pepoch):
            pickle_exhausted = True
            budget_notice(
                "pickle candidate budget exhausted",
                f"{where}: pickle candidate budget exhausted; remaining candidates were not validated",
                "A candidate flood is bounded to keep the scan deterministic and cheap; treat the payload as partially inspected.",
            )
            break
        is_inst = m.group(0).startswith(b"i")
        starts = [m.start()]
        if is_inst:
            pos_back = m.start()
            marks: list[int] = []
            for _ in range(8):
                mark_start = buf.rfind(b"(", max(0, m.start() - 4096), pos_back)
                if mark_start < 0:
                    break
                marks.append(mark_start)
                pos_back = mark_start
            if marks:
                earlier = buf.rfind(b"(", max(0, m.start() - 4096), pos_back)
                if (
                    earlier >= 0
                    and limits is not None
                    and "pickle INST mark search cap reached" not in limits
                ):
                    limits.append("pickle INST mark search cap reached")
            starts = marks + starts
        starts = [
            start
            for start in starts
            if not (
                in_sorted(binary_intervals, start)
                or (track_seen and in_sorted(pickle_intervals, base_offset + start))
            )
        ]
        fallback: tuple[int, str, str] | None = None
        accepted = False
        terminal_limits: list[str] = []
        incomplete_attempts: list[tuple[int, str | None, str, list[str]]] = []
        for start in starts:
            target_rel = (m.start() - start) if is_inst else None
            s_limits: list[str] = []
            s_status: list[str] = []
            kind, evidence, valid, consumed, _rejected, _stop, matched_target = (
                _classify_pickle_detail(
                    buf,
                    start,
                    budgets.get("pickle_ops"),
                    s_limits,
                    target_pos=target_rel,
                    status=s_status,
                    continuation=continuation,
                )
            )
            cstatus = s_status[-1] if s_status else ""
            if is_inst and not matched_target:
                continue
            if consumed <= m.start():
                continue
            if valid:
                rel_end = max(consumed, start + 1)
                binary_intervals.append((start, rel_end))
                binary_intervals.sort()
                if track_seen:
                    pickle_intervals.append((base_offset + start, base_offset + rel_end))
                    pickle_intervals.sort()
            if kind is not None and valid:
                _report_pickle((kind, evidence), where, offset_label, base_offset + start, issues)
                terminal_limits.extend(s_limits)
                accepted = True
                break
            if kind is None and valid:
                terminal_limits.extend(s_limits)
                accepted = True
                break
            if cstatus == "incomplete":
                incomplete_attempts.append((start, kind, evidence, s_limits))
                continue
            terminal_limits.extend(s_limits)
            if kind is not None and fallback is None:
                fallback = (start, kind, evidence)
        if accepted:
            if limits is not None:
                for lim in terminal_limits:
                    if lim not in limits:
                        limits.append(lim)
            if pending_map is not None:
                pending_map.pop(tkey, None)
            remember(seen_text, text_offset)
            continue
        if incomplete_attempts and retry_tail:
            if evict_before is not None and text_offset < evict_before:
                for start, kind, evidence, s_limits in incomplete_attempts:
                    terminal_limits.extend(s_limits)
                    if kind is not None:
                        _report_pickle(
                            (kind, evidence),
                            where,
                            offset_label,
                            base_offset + start,
                            issues,
                        )
                        break
                if limits is not None:
                    for lim in terminal_limits:
                        if lim not in limits:
                            limits.append(lim)
                if pending_map is not None:
                    pending_map.pop(tkey, None)
                remember(seen_text, text_offset)
                continue
            if pending_map is not None:
                pending_map[tkey] = True
            if limits is not None:
                for lim in terminal_limits:
                    if lim not in limits:
                        limits.append(lim)
            frontier_abs = text_offset
            continue
        if incomplete_attempts and not retry_tail:
            if fallback is None:
                for start, kind, evidence, _lim in incomplete_attempts:
                    if kind is not None:
                        fallback = (start, kind, evidence)
                        break
            for _start, _kind, _ev, s_limits in incomplete_attempts:
                terminal_limits.extend(s_limits)
        if fallback is not None:
            start, kind, evidence = fallback
            _report_pickle((kind, evidence), where, offset_label, base_offset + start, issues)
            accepted = True
        if (
            is_inst
            and not accepted
            and m.start() >= 4096
            and limits is not None
            and "pickle INST mark distance limit reached" not in limits
        ):
            limits.append("pickle INST mark distance limit reached")
        if limits is not None:
            for lim in terminal_limits:
                if lim not in limits:
                    limits.append(lim)
        if pending_map is not None:
            pending_map.pop(tkey, None)
        remember(seen_text, text_offset)


def _meaningful_text(run: bytes) -> bool:
    """Long printable/base64 runs need byte diversity and must not be periodic."""
    if len(run) < 64 or len(set(run)) < 8:
        return False
    n = len(run)
    for period in range(1, min(16, n // 2) + 1):
        if run[period:] == run[:-period]:
            return False
    nonneg = 0
    nonpos = 0
    for idx in range(1, n):
        if run[idx] >= run[idx - 1]:
            nonneg += 1
        if run[idx] <= run[idx - 1]:
            nonpos += 1
    if max(nonneg, nonpos) * 10 >= 9 * (n - 1):
        return False
    return True


def _scan_text(
    buf: bytes,
    base_offset: int,
    where: str,
    issues: _Issues,
    dtype: str,
    offset_label: str = "payload offset",
    *,
    include_script: bool = True,
    include_text: bool = True,
    new_start: int | None = None,
    final_window: bool = True,
    stream_base: int | None = None,
    carry_prev_printable: bool = False,
    seen_scripts: dict[Any, int] | None = None,
    physical_end: bool = True,
    following_context: bytes | None = None,
) -> None:
    """Report command/script text and long printable/base64 runs."""
    low_risk = dtype in ("U8", "I8", "BOOL")
    if include_script:
        # Short commands and shebangs are matched independently of the long-run floor.
        evidence_buf = buf
        if not physical_end and following_context:
            evidence_buf = buf + following_context
        for rx_index, rx in enumerate((SCRIPT_RE, SHEBANG_RE, URL_SCRIPT_RE)):
            consumed_end = (
                seen_scripts.get((where, rx_index), -1) if seen_scripts is not None else -1
            )
            search_pos = 0
            while True:
                m = rx.search(buf, search_pos)
                if m is None:
                    break
                script_look = min(SCRIPT_LOOKAHEAD, CONTENT_CARRY)
                if not final_window and (m.end() >= len(buf) or m.start() + script_look > len(buf)):
                    break
                if (
                    m.start() == 0
                    and stream_base is not None
                    and base_offset != stream_base
                    and rx is SCRIPT_RE
                    and carry_prev_printable
                    and re.match(rb"^(?:ba|z|da|k)?sh\s{1,16}-c\b", m.group(0), re.IGNORECASE)
                ):
                    search_pos = m.end()
                    continue
                cmd_pos = m.start()
                if rx is SCRIPT_RE and cmd_pos < len(buf) and not (0x20 <= buf[cmd_pos] <= 0x7E):
                    cmd_pos += 1
                cmd_abs = base_offset + cmd_pos
                if cmd_abs < consumed_end:
                    search_pos = m.end()
                    continue
                if m.end() == len(buf) and not physical_end:
                    if not following_context:
                        search_pos = m.end()
                        continue
                    fb = following_context[0]
                    fb_word = 48 <= fb <= 57 or 65 <= fb <= 90 or 97 <= fb <= 122 or fb == 95
                    if fb_word:
                        probe = buf + bytes((fb,))
                        pm = rx.search(probe, m.start())
                        if pm is None or pm.start() != m.start() or pm.end() > len(buf):
                            search_pos = m.end()
                            continue
                        m = pm
                if not final_window and CONTENT_CARRY >= 32 and m.end() + 32 > len(buf):
                    break
                match_end = base_offset + m.end()
                if seen_scripts is not None:
                    seen_scripts[(where, rx_index)] = max(consumed_end, match_end)
                start = cmd_pos
                issues.add(
                    "safetensors-payload-script",
                    "high",
                    f"{where}: command-like text at {offset_label} {base_offset + cmd_pos}: "
                    f"{_clean_bytes(evidence_buf[start : m.end() + 32])}",
                    "Weights are numbers; a shell/script command string embedded in tensor bytes is a concealed payload awaiting an extractor.",
                )
                search_pos = m.end() if m.end() > m.start() else m.start() + 1
    if include_script or include_text:
        for m in PRINTABLE_RE.finditer(buf):
            run = m.group(0)
            offset = base_offset + m.start()
            if not final_window and m.end() >= len(buf):
                continue
            if include_text and _meaningful_text(run):
                issues.add(
                    "safetensors-payload-text",
                    "low" if low_risk else "medium",
                    f"{where}: {len(run)}-byte printable run at {offset_label} {offset}: {_clean_bytes(run)}",
                    "A long text run inside numeric weights is unexpected; it may be an embedded script, prompt or encoded blob.",
                )
    if include_text:
        for m in B64_RE.finditer(buf):
            run = m.group(0)
            if not _meaningful_text(run):
                continue
            issues.add(
                "safetensors-payload-text",
                "low" if low_risk else "medium",
                f"{where}: {len(run)}-byte base64-like run at {offset_label} {base_offset + m.start()}",
                "A long base64 blob inside weights can carry an encoded executable or script.",
            )


def _scan_content(
    buf: bytes,
    base_offset: int,
    where: str,
    dtype: str,
    issues: _Issues,
    budgets: dict[str, Any],
    offset_label: str = "payload offset",
    *,
    include_script: bool = True,
    include_text: bool = True,
    new_start: int | None = None,
    final_window: bool = True,
    stream_base: int | None = None,
    budget_base: int = 0,
    carry_prev_printable: bool = False,
    physical_end: bool = True,
    following_context: bytes | None = None,
    signature_final: bool | None = None,
    ownership: dict[str, Any] | None = None,
    retry_tail: bool = False,
    evict_before: int | None = None,
    continuation: Callable[[int], bytes] | None = None,
) -> None:
    _scan_signatures(
        buf,
        base_offset,
        where,
        issues,
        budgets,
        offset_label,
        new_start=new_start,
        final_window=final_window if signature_final is None else signature_final,
        budget_base=budget_base,
        ownership=ownership,
        retry_tail=retry_tail,
        evict_before=evict_before,
        continuation=continuation,
    )
    _scan_text(
        buf,
        base_offset,
        where,
        issues,
        dtype,
        offset_label,
        include_script=include_script,
        include_text=include_text,
        new_start=new_start,
        final_window=final_window,
        stream_base=stream_base,
        carry_prev_printable=carry_prev_printable,
        physical_end=physical_end,
        following_context=following_context,
        seen_scripts=(
            (
                ownership.setdefault("seen_scripts", {})
                if ownership is not None
                else budgets.setdefault("seen_scripts", {})
            )
            if new_start is not None
            else None
        ),
    )


def _lane_views(buf: bytes, dtype: str) -> list[tuple[str, bytes]]:
    width = {"F16": 2, "BF16": 2, "F32": 4, "F64": 8}.get(dtype, 0)
    if width <= 1:
        return []
    return [(f"byte lane {lane}", buf[lane::width]) for lane in range(width)]


def _bitplane(buf: bytes, bit: int, phase: int, msb: bool) -> bytes:
    """Reconstruct one bit plane over a byte stream at a given phase and bit order."""
    bits = buf.translate(_BIT_TABLES[bit])
    n = (len(bits) - phase) // 8
    if n <= 0:
        return b""
    slices = [bits[phase + j : phase + 8 * n : 8] for j in range(8)]
    if msb:
        return bytes(
            (a << 7) | (b << 6) | (c << 5) | (d << 4) | (e << 3) | (f << 2) | (g << 1) | h
            for a, b, c, d, e, f, g, h in zip(*slices, strict=False)
        )
    return bytes(
        a | (b << 1) | (c << 2) | (d << 3) | (e << 4) | (f << 5) | (g << 6) | (h << 7)
        for a, b, c, d, e, f, g, h in zip(*slices, strict=False)
    )


def _scan_lanes_and_planes(
    buf: bytes,
    base_offset: int,
    tensor: str,
    dtype: str,
    issues: _Issues,
    plane_tensor: list[int],
    plane_global: list[int],
    budgets: dict[str, Any],
    *,
    align_start: int = 0,
    lane_state: dict[str, Any] | None = None,
    final: bool = False,
    fh: Any = None,
    payload_base: int = 0,
    tracker: Any = None,
    tensor_end: int | None = None,
    segment_end: bool = True,
) -> None:
    limits = budgets.get("limits")
    if not isinstance(limits, list):
        limits = []
        budgets["limits"] = limits

    def limit(name: str) -> None:
        if name not in limits:
            limits.append(name)

    small = buf[:LANE_SOURCE_BYTES]
    width = {"F16": 2, "BF16": 2, "F32": 4, "F64": 8}.get(dtype, 0)

    def lane_where(lane_name: str) -> str:
        return f"{tensor} [{lane_name}] (source payload offset {align_start})"

    def finalize_lanes() -> None:
        if lane_state is None:
            return
        lanes = lane_state.get("lanes")
        if not isinstance(lanes, dict):
            return
        for lane_name, ls in list(lanes.items()):
            carry = ls.get("carry", b"")
            if carry:
                cbase = int(ls.get("carry_base", 0))
                _scan_content(
                    carry,
                    cbase,
                    lane_where(lane_name),
                    dtype,
                    issues,
                    budgets,
                    "stream offset",
                    include_text=int(ls.get("lane_idx", 0)) < _TEXT_LANES.get(dtype, 0),
                    new_start=cbase + len(carry),
                    final_window=True,
                    stream_base=0,
                    carry_prev_printable=bool(ls.get("prev_printable", False)),
                    physical_end=bool(ls.get("physical_end", True)),
                    following_context=ls.get("following_context"),
                    ownership=ls.get("ownership"),
                )
                own = ls.get("ownership")
                if isinstance(own, dict):
                    own.get("pending", {}).clear()
        lanes.clear()
        lane_state["last_end"] = None

    if not buf:
        if width and lane_state is not None and final:
            finalize_lanes()
        return
    if width and lane_state is not None:
        last_end = lane_state.get("last_end")
        if last_end is not None and base_offset != last_end:
            finalize_lanes()
    if width and len(buf) > LANE_SOURCE_BYTES:
        limit("lane sample truncated")
    if width and lane_state is not None:
        lane_abs = max(0, (base_offset - align_start) // width)
        lanes = lane_state.setdefault("lanes", {})
        if tensor_end is not None:
            lane_physical_end = base_offset + len(small) >= tensor_end
        else:
            lane_physical_end = final and segment_end
        prev_block: bytes | None = None
        if (
            fh is not None
            and tracker is not None
            and base_offset > align_start
            and base_offset - align_start >= width
        ):
            pb = tracker.read(
                fh,
                payload_base + base_offset - width,
                width,
                aux=True,
                expected=width,
                label="lane preceding context",
            )
            if pb is not None and len(pb) == width:
                prev_block = pb
        follow_block: bytes | None = None
        if not lane_physical_end and fh is not None and tracker is not None:
            remaining = (
                tensor_end - (base_offset + len(small)) if tensor_end is not None else 32 * width
            )
            ctx_len = min(32 * width, max(0, remaining))
            if ctx_len > 0:
                nb = tracker.read(
                    fh,
                    payload_base + base_offset + len(small),
                    ctx_len,
                    aux=True,
                    expected=ctx_len,
                    label="lane following context",
                )
                if nb is not None and len(nb) == ctx_len:
                    follow_block = nb
        for lane_idx, (lane_name, lane) in enumerate(_lane_views(small, dtype)):
            if not lane:
                continue
            ls = lanes.get(lane_name)
            if ls is None:
                if prev_block is not None:
                    prev_ctx = 0x20 <= prev_block[lane_idx] <= 0x7E
                elif base_offset > align_start:
                    prev_ctx = True
                else:
                    prev_ctx = False
                ls = {
                    "carry": b"",
                    "carry_base": lane_abs,
                    "prev_printable": prev_ctx,
                    "ownership": {},
                    "lane_idx": lane_idx,
                }
                lanes[lane_name] = ls
            carry = ls["carry"]
            combined = carry + lane
            base = lane_abs - len(carry)
            prev_printable = bool(ls["prev_printable"])
            following_context: bytes | None = None
            if not lane_physical_end:
                if follow_block is not None:
                    lane_ctx = follow_block[lane_idx::width][:32]
                    if lane_ctx:
                        following_context = lane_ctx
            will_trim = len(combined) > LANE_CARRY
            evict_before = lane_abs + len(lane) - LANE_CARRY if will_trim else None
            if len(combined) < 16:
                limit("lane source too short")
            else:
                _scan_content(
                    combined,
                    base,
                    lane_where(lane_name),
                    dtype,
                    issues,
                    budgets,
                    "stream offset",
                    include_text=lane_idx < _TEXT_LANES.get(dtype, 0),
                    new_start=lane_abs,
                    final_window=False,
                    stream_base=0,
                    carry_prev_printable=prev_printable,
                    physical_end=lane_physical_end,
                    following_context=following_context,
                    signature_final=True,
                    ownership=ls.get("ownership"),
                    retry_tail=True,
                    evict_before=evict_before,
                )
            if will_trim:
                new_carry = combined[-LANE_CARRY:]
                prev_byte = combined[-LANE_CARRY - 1]
                new_prev = 0x20 <= prev_byte <= 0x7E
            else:
                new_carry = combined
                new_prev = prev_printable
            ls["carry"] = new_carry
            ls["carry_base"] = lane_abs + len(lane) - len(new_carry)
            ls["prev_printable"] = new_prev
            ls["physical_end"] = lane_physical_end
            ls["following_context"] = following_context
        lane_state["last_end"] = base_offset + len(small)
    else:
        for lane_idx, (lane_name, lane) in enumerate(_lane_views(small, dtype)):
            if len(lane) < 16:
                if lane:
                    limit("lane source too short")
                continue
            _scan_content(
                lane,
                0,
                lane_where(lane_name),
                dtype,
                issues,
                budgets,
                "stream offset",
                include_text=lane_idx < _TEXT_LANES.get(dtype, 0),
                budget_base=base_offset,
            )
    if width and lane_state is not None and final:
        finalize_lanes()
    if not width and dtype not in FLOAT8_DTYPES:
        return
    elem_width = width or 1
    element_lsb = small[0::elem_width]
    eligible = len(element_lsb)
    elem_cap = BITPLANE_PER_TENSOR // 2
    byte_cap = BITPLANE_PER_TENSOR // 2
    if plane_global[0] <= 0:
        limit("bit-plane global budget exhausted")
    elif plane_tensor[0] <= 0:
        limit("bit-plane per-tensor limit")
    else:
        if eligible > elem_cap:
            limit("bit-plane per-tensor sample")
        if eligible > plane_tensor[0]:
            limit("bit-plane per-tensor limit")
        if eligible > plane_global[0]:
            limit("bit-plane global budget exhausted")
        take = min(eligible, elem_cap, plane_tensor[0], plane_global[0])
        if take < min(eligible, elem_cap):
            limit("bit-plane sample budget exhausted")
        if take < 128:
            if eligible:
                limit("bit-plane source too short")
        else:
            plane_tensor[0] -= take
            plane_global[0] -= take
            src = element_lsb[:take]
            for bit in (0, 1):
                for phase in range(8):
                    for msb in (False, True):
                        stream = _bitplane(src, bit, phase, msb)
                        if len(stream) < 16:
                            limit("bit-plane phase too short")
                            continue
                        where = (
                            f"{tensor} [element bit plane {bit}, phase {phase}, "
                            f"{'msb' if msb else 'lsb'}, source payload offset {base_offset}]"
                        )
                        _scan_content(
                            stream,
                            0,
                            where,
                            dtype,
                            issues,
                            budgets,
                            "stream offset",
                            budget_base=base_offset,
                        )
    if elem_width > 1:
        if plane_global[1] <= 0:
            limit("bit-plane global budget exhausted")
        elif plane_tensor[1] <= 0:
            limit("bit-plane per-tensor limit")
        else:
            eligible2 = len(small)
            if eligible2 > byte_cap:
                limit("byte-plane sample truncated")
            if eligible2 > plane_tensor[1]:
                limit("bit-plane per-tensor limit")
            if eligible2 > plane_global[1]:
                limit("bit-plane global budget exhausted")
            take2 = min(eligible2, byte_cap, plane_tensor[1], plane_global[1])
            if take2 < min(eligible2, byte_cap):
                limit("byte-plane sample budget exhausted")
            if take2 < 128:
                if eligible2:
                    limit("byte-plane source too short")
            else:
                plane_tensor[1] -= take2
                plane_global[1] -= take2
                src2 = small[:take2]
                for phase in range(8):
                    for msb in (False, True):
                        stream = _bitplane(src2, 0, phase, msb)
                        if len(stream) < 16:
                            limit("byte-plane phase too short")
                            continue
                        where = (
                            f"{tensor} [byte bit plane 0, phase {phase}, "
                            f"{'msb' if msb else 'lsb'}, source payload offset {base_offset}]"
                        )
                        _scan_content(
                            stream,
                            0,
                            where,
                            dtype,
                            issues,
                            budgets,
                            "stream offset",
                            budget_base=base_offset,
                        )


def _special_count(buf: bytes, dtype: str) -> tuple[int, int, int, int, list[int], set[int]]:
    """(nan, inf, negative_inf, signaling_nan, sample, distinct) for one block."""
    nan = inf = inf_neg = snan = 0
    mantissas: list[int] = []
    mantissa_set: set[int] = set()
    if dtype in FP8_NAN:
        counts = collections.Counter(buf)
        for byte, count in counts.items():
            if byte in FP8_NAN[dtype]:
                nan += count
            elif byte in FP8_INF[dtype]:
                inf += count
                if byte & 0x80:
                    inf_neg += count
        return nan, inf, inf_neg, 0, mantissas, mantissa_set
    if dtype not in FLOAT_DTYPES:
        return 0, 0, 0, 0, mantissas, mantissa_set
    if dtype == "BF16":
        hi, lo = buf[1::2], buf[0::2]
        mask = hi.translate(_IS_7F)
        pos = mask.find(b"\x01")
        while pos >= 0:
            if pos < len(lo) and lo[pos] >= 0x80:
                mant = lo[pos] & 0x7F
                if mant:
                    nan += 1
                    if not (mant & 0x40):
                        snan += 1
                    if len(mantissa_set) < 64:
                        mantissa_set.add(mant)
                    if len(mantissas) < 256:
                        mantissas.append(mant)
                else:
                    inf += 1
                    if hi[pos] & 0x80:
                        inf_neg += 1
            pos = mask.find(b"\x01", pos + 1)
        return nan, inf, inf_neg, snan, mantissas, mantissa_set
    if dtype == "F16":
        hi, lo = buf[1::2], buf[0::2]
        mask = hi.translate(_F16_SPECIAL)
        pos = mask.find(b"\x01")
        while pos >= 0:
            if pos < len(lo):
                mant = ((hi[pos] & 3) << 8) | lo[pos]
                if mant:
                    nan += 1
                    if not (mant & 0x200):
                        snan += 1
                    if len(mantissa_set) < 64:
                        mantissa_set.add(mant)
                    if len(mantissas) < 256:
                        mantissas.append(mant)
                else:
                    inf += 1
                    if hi[pos] & 0x80:
                        inf_neg += 1
            pos = mask.find(b"\x01", pos + 1)
        return nan, inf, inf_neg, snan, mantissas, mantissa_set
    if dtype == "F32":
        b0, b1, b2, b3 = buf[0::4], buf[1::4], buf[2::4], buf[3::4]
        mask = b3.translate(_IS_7F)
        pos = mask.find(b"\x01")
        while pos >= 0:
            if pos < len(b2) and b2[pos] >= 0x80:
                mant = ((b2[pos] & 0x7F) << 16) | (b1[pos] << 8) | b0[pos]
                if mant:
                    nan += 1
                    if not (mant & 0x400000):
                        snan += 1
                    if len(mantissa_set) < 64:
                        mantissa_set.add(mant)
                    if len(mantissas) < 256:
                        mantissas.append(mant)
                else:
                    inf += 1
                    if b3[pos] & 0x80:
                        inf_neg += 1
            pos = mask.find(b"\x01", pos + 1)
        return nan, inf, inf_neg, snan, mantissas, mantissa_set
    # F64
    b6, b7 = buf[6::8], buf[7::8]
    mask = b7.translate(_IS_7F)
    pos = mask.find(b"\x01")
    while pos >= 0:
        if pos < len(b6) and (b6[pos] >> 4) == 0x0F:
            base = pos * 8
            mant = (
                ((b6[pos] & 0x0F) << 48)
                | (buf[base + 5] << 40)
                | (buf[base + 4] << 32)
                | (buf[base + 3] << 24)
                | (buf[base + 2] << 16)
                | (buf[base + 1] << 8)
                | buf[base]
            )
            if mant:
                nan += 1
                if not (mant & (1 << 51)):
                    snan += 1
                if len(mantissa_set) < 64:
                    mantissa_set.add(mant)
                if len(mantissas) < 256:
                    mantissas.append(mant)
            else:
                inf += 1
                if b7[pos] & 0x80:
                    inf_neg += 1
        pos = mask.find(b"\x01", pos + 1)
    return nan, inf, inf_neg, snan, mantissas, mantissa_set


def _exponent_blob(buf: bytes, dtype: str) -> tuple[bool, float, float]:
    """(hit, huge_fraction, coarse exponent entropy) for one aligned block."""
    profile = _EXPONENT_PROFILES.get(dtype)
    if profile is None or len(buf) < EXPONENT_BLOCK // 2:
        return False, 0.0, 0.0
    elem, hi_idx, hist_table, huge_table, min_f, min_h = profile
    hi = buf[hi_idx::elem]
    if not hi:
        return False, 0.0, 0.0
    exp = hi.translate(hist_table)
    counts = collections.Counter(exp)
    h = _entropy(counts, len(exp))
    if dtype == "F64":
        b6 = buf[6::8]
        count_gt = sum(hi.translate(huge_table))
        mask64 = hi.translate(_IS_64)
        count_eq = 0
        pos = mask64.find(b"\x01")
        while pos >= 0:
            if pos < len(b6) and b6[pos] >> 4 >= 6:
                count_eq += 1
            pos = mask64.find(b"\x01", pos + 1)
        huge = (count_gt + count_eq) / len(hi)
    else:
        huge = sum(hi.translate(huge_table)) / len(hi)
    return huge >= min_f and h >= min_h, huge, h


def _scan_numeric(
    buf: bytes,
    dtype: str,
    state: dict[str, Any],
    scale_tensor: bool,
) -> None:
    """Update per-tensor numerical state from one aligned block."""
    if dtype == "BOOL":
        counts = collections.Counter(buf)
        state["bool_bad"] += sum(v for k, v in counts.items() if k not in (0, 1))
        return
    if dtype in FLOAT_DTYPES or dtype in FP8_NAN:
        nan, inf, inf_neg, snan, mantissas, mantissa_set = _special_count(buf, dtype)
        state["nan"] += nan
        state["inf"] += inf
        state["inf_neg"] += inf_neg
        state["snan"] += snan
        for mant in mantissa_set:
            if len(state["mantissa_set"]) < 64:
                state["mantissa_set"].add(mant)
        for mant in mantissas:
            if len(state["mantissa_sample"]) < 256:
                state["mantissa_sample"].append(mant)
        if dtype in _EXPONENT_PROFILES:
            hit, huge, h = _exponent_blob(buf, dtype)
            if hit:
                state["blob_hits"] += 1
                state["blob_max"] = max(state["blob_max"], (huge, h))
        if scale_tensor and dtype in FLOAT_DTYPES and _check_scale(buf, dtype):
            state["scale_bad"] = True


def _check_scale(buf: bytes, dtype: str) -> bool:
    """True when a declared scale tensor holds a finite non-positive value."""
    vals: Any
    try:
        if dtype == "F32":
            n = len(buf) // 4
            vals = struct.unpack(f"<{n}f", buf[: n * 4])
        elif dtype == "F64":
            n = len(buf) // 8
            vals = struct.unpack(f"<{n}d", buf[: n * 8])
        elif dtype == "F16":
            n = len(buf) // 2
            vals = struct.unpack(f"<{n}e", buf[: n * 2])
        elif dtype == "BF16":
            n = len(buf) // 2
            raw = struct.unpack(f"<{n}H", buf[: n * 2])
            vals = [struct.unpack("<f", struct.pack("<I", x << 16))[0] for x in raw]
        else:
            return False
    except struct.error:
        return False
    return any(math.isfinite(v) and v <= 0 for v in vals)


def _polyglot_tail(
    fh: Any, size: int, issues: _Issues, limits: list[str] | None, tracker: _ReadTracker
) -> None:
    """Detect a second format sharing the same bytes, recording auxiliary reads."""
    head = tracker.read(
        fh, 0, min(1024, size), aux=True, expected=min(1024, size), label="polyglot head"
    )
    tail_len = min(65557, size)
    tail = tracker.read(
        fh, max(0, size - tail_len), tail_len, aux=True, expected=tail_len, label="polyglot tail"
    )
    if head is None or tail is None or len(head) < min(1024, size) or len(tail) < tail_len:
        if limits is not None and "auxiliary tail read failed" not in limits:
            limits.append("auxiliary tail read failed")
        if head is None or tail is None:
            return
    pdf_pos = head.find(b"%PDF-")
    if pdf_pos >= 0 and _validate_pdf(head, pdf_pos) and (b"%%EOF" in tail or b"startxref" in tail):
        issues.add(
            "safetensors-polyglot",
            "high",
            f"file header also matches a PDF document (%PDF- at byte {pdf_pos})",
            "Two parsers can read the same bytes as different formats; a PDF reader and a safetensors loader disagree on content.",
        )
    pos = tail.rfind(b"PK\x05\x06")
    if pos >= 0 and pos + 22 <= len(tail):
        try:
            disk, cd_disk, n_disk, n_total, cd_size, cd_off, comment = struct.unpack_from(
                "<HHHHIIH", tail, pos + 4
            )
        except struct.error:
            cd_size = cd_off = comment = n_total = n_disk = disk = cd_disk = -1
        if comment >= 0 and pos + 22 + comment == len(tail):
            if disk != 0 or cd_disk != 0 or n_disk != n_total:
                if limits is not None and "multi-disk ZIP unsupported" not in limits:
                    limits.append("multi-disk ZIP unsupported")
            elif (
                n_total in (0xFFFF, 0xFFFFFFFF)
                or cd_size in (0xFFFFFFFF,)
                or cd_off in (0xFFFFFFFF,)
            ):
                if limits is not None and "ZIP64 unsupported" not in limits:
                    limits.append("ZIP64 unsupported")
            else:
                eocd_abs = size - len(tail) + pos
                derived = eocd_abs - cd_size
                candidates = [(cd_off, 0)]
                if derived >= cd_off:
                    candidates.append((derived, derived - cd_off))
                seen: set[int] = set()
                for cand, prefix in candidates:
                    if cand in seen:
                        continue
                    seen.add(cand)
                    if _validate_zip_central(
                        fh,
                        cand,
                        cd_size,
                        size,
                        eocd_abs,
                        prefix,
                        tracker,
                        limits,
                        n_total,
                    ):
                        issues.add(
                            "safetensors-polyglot",
                            "high",
                            f"file is also a ZIP archive (EOCD at byte {eocd_abs}, central directory {cand}+{cd_size})",
                            "A ZIP parser reads the same bytes as an archive while the safetensors loader reads tensors; a polyglot can carry a second payload.",
                        )
                        break
    if size >= 512 and _validate_tar(head, 0):
        issues.add(
            "safetensors-polyglot",
            "high",
            "file also has a valid TAR header at byte 0",
            "A TAR parser reads the same bytes as an archive while the safetensors loader reads tensors.",
        )


def _allocated_ranges(fh: Any, start: int, size: int) -> tuple[list[tuple[int, int]] | None, str]:
    """(data extents in [start, size), reason). Reason is ok|unsupported|error|extent_limit."""
    if size <= start:
        return [], "ok"
    try:
        cur = os.lseek(fh.fileno(), start, os.SEEK_DATA)
    except OSError as ex:
        if ex.errno == errno.ENXIO:
            return [], "ok"
        return None, "error"
    except (AttributeError, ValueError):
        return None, "unsupported"
    ranges: list[tuple[int, int]] = []
    for _ in range(MAX_EXTENTS):
        if cur >= size:
            return ranges, "ok"
        try:
            hole = os.lseek(fh.fileno(), cur, os.SEEK_HOLE)
        except OSError:
            return None, "error"
        end = min(hole, size)
        if end > cur:
            ranges.append((cur, end))
        if hole >= size:
            return ranges, "ok"
        try:
            cur = os.lseek(fh.fileno(), hole, os.SEEK_DATA)
        except OSError as ex:
            if ex.errno == errno.ENXIO:
                return ranges, "ok"
            return None, "error"
    return None, "extent_limit"


def _collect_tensors(
    header: dict[str, Any], payload: int, info: dict[str, Any]
) -> tuple[list[dict[str, Any]], bool, bool]:
    """(tensors, descriptors_valid, tensor_limit) from the parsed header."""
    valid = True
    if info.get("duplicates") or info.get("nonstandard") or not info.get("starts_with_brace", True):
        valid = False
    if "__metadata__" in header:
        meta = header["__metadata__"]
        if not isinstance(meta, dict) or any(
            not isinstance(k, str) or not isinstance(v, str) for k, v in meta.items()
        ):
            valid = False
    entry_count = sum(1 for key in header if key != "__metadata__")
    if entry_count > MAX_TENSORS:
        return [], valid, True
    tensors: list[dict[str, Any]] = []
    for name, entry in header.items():
        if name == "__metadata__":
            continue
        if not isinstance(name, str) or not isinstance(entry, dict):
            valid = False
            continue
        dtype = entry.get("dtype")
        offsets = entry.get("data_offsets")
        shape = entry.get("shape")
        if not isinstance(dtype, str) or dtype not in _KNOWN_BITS:
            valid = False
            continue
        if (
            not isinstance(offsets, list)
            or len(offsets) != 2
            or not all(isinstance(x, int) and not isinstance(x, bool) for x in offsets)
        ):
            valid = False
            continue
        start, end = offsets
        if start < 0 or end < start or end > payload:
            valid = False
            continue
        if not isinstance(shape, list) or any(
            not isinstance(d, int) or isinstance(d, bool) or d < 0 for d in shape
        ):
            valid = False
            continue
        elements = 1
        for dim in shape:
            if dim > (1 << 63) - 1:
                valid = False
                break
            elements *= dim
            if elements > (1 << 63):
                break
        if elements > (1 << 63):
            valid = False
            continue
        bits = _KNOWN_BITS[dtype]
        nbits = elements * bits
        if nbits % 8:
            valid = False
            continue
        if end - start != nbits // 8:
            valid = False
            continue
        if set(entry) - {"dtype", "shape", "data_offsets"}:
            valid = False
        tensors.append(
            {
                "name": name,
                "dtype": dtype,
                "shape": shape,
                "start": start,
                "end": end,
            }
        )
    tensors.sort(key=lambda t: (t["start"], t["end"], t["name"]))
    return tensors, valid, False


def _tensor_partition(tensors: list[dict[str, Any]], payload: int) -> bool:
    if not tensors:
        return False
    prev = 0
    for t in tensors:
        if t["start"] != prev or t["end"] < t["start"] or t["end"] > payload:
            return False
        prev = t["end"]
    return prev == payload


def _segment_windows(
    start: int, end: int, take: int, elem: int, base: int
) -> list[tuple[int, int]]:
    """Head/middle/tail windows totalling at most take bytes, aligned to base."""
    span = end - start
    if span <= 0 or take <= 0:
        return []
    if elem <= 1:
        a_start, a_end = start, end
    else:
        a_start = start + ((base - start) % elem)
        a_end = end - ((end - base) % elem)
    if a_end <= a_start:
        return []
    if take >= span:
        return [(a_start, a_end)]
    total_e = (a_end - a_start) // elem
    take_e = min(total_e, take // elem)
    if take_e <= 0:
        return []
    head_e = max(1, take_e // 2)
    if head_e > total_e:
        head_e = total_e
    rest = take_e - head_e
    mid_e = rest // 2
    tail_e = rest - mid_e
    segs: list[tuple[int, int]] = []
    h_end = min(a_start + head_e * elem, a_end)
    if h_end > a_start:
        segs.append((a_start, h_end))
    tail_start = a_end - tail_e * elem if tail_e else a_end
    if mid_e:
        avail_span = tail_start - h_end
        if avail_span >= mid_e * elem:
            mstart = h_end + ((avail_span - mid_e * elem) // 2 // elem) * elem
            segs.append((mstart, mstart + mid_e * elem))
    if tail_e and tail_start > a_start:
        segs.append((tail_start, a_end))
    out: list[tuple[int, int]] = []
    seen: set[tuple[int, int]] = set()
    for s, e in segs:
        if e > s and (s, e) not in seen:
            seen.add((s, e))
            out.append((s, e))
    return out


def _partial_plan(
    tensors: list[dict[str, Any]], budget: int
) -> list[tuple[dict[str, Any], list[tuple[int, int]]]]:
    """Evenly spread a sampling budget across positive-span tensors in whole elements."""
    eligible: list[tuple[int, int, int]] = []
    for i, t in enumerate(tensors):
        span = t["end"] - t["start"]
        elem = max(1, _KNOWN_BITS.get(t["dtype"], 8) // 8)
        if span >= elem:
            eligible.append((i, span, elem))
    if not eligible or budget <= 0:
        return []
    meta = {i: (span, elem) for i, span, elem in eligible}
    n = len(eligible)
    if budget < 512:
        selected = []
        for i, _span, elem in eligible:
            if elem <= budget:
                selected = [i]
                break
        if not selected:
            return []
    else:
        k = min(n, max(1, budget // 512))
        candidates = sorted({eligible[(j * n) // k][0] for j in range(k)})
        selected = [i for i in candidates if meta[i][1] <= budget]
        if not selected:
            for i, _span, elem in eligible:
                if elem <= budget:
                    selected = [i]
                    break
        if not selected:
            return []
    alloc = {i: 0 for i in selected}
    per = budget // len(selected)
    remaining = budget
    for i in selected:
        span, elem = meta[i]
        target = min(span, (per // elem) * elem)
        if target < elem:
            target = 0
        alloc[i] = target
        remaining -= target
    for i in sorted(alloc, key=lambda idx: (-meta[idx][0], idx)):
        if remaining <= 0:
            break
        span, elem = meta[i]
        room = span - alloc[i]
        add = min(room, remaining)
        add = (add // elem) * elem
        if add > 0:
            alloc[i] += add
            remaining -= add
    if remaining > 0:
        for i, span, elem in sorted(eligible, key=lambda x: (-x[1], x[0])):
            if remaining <= 0:
                break
            if i in alloc:
                continue
            add = min(span, (remaining // elem) * elem)
            if add > 0:
                alloc[i] = add
                remaining -= add
    plan: list[tuple[dict[str, Any], list[tuple[int, int]]]] = []
    for i in sorted(alloc):
        take = alloc[i]
        if take <= 0:
            continue
        t = tensors[i]
        elem = meta[i][1]
        segs = _segment_windows(t["start"], t["end"], take, elem, t.get("align_start", t["start"]))
        if segs:
            plan.append((t, segs))
    return plan


class _TextStream:
    """Streaming long-run text attribution with logical state across chunks."""

    def __init__(self, segments: list[tuple[int, int, dict[str, Any]]]) -> None:
        self.segments = segments
        self.starts = [s for s, _e, _t in segments]
        self.active = False
        self.start = 0
        self.length = 0
        self.distinct: set[int] = set()
        self.evidence = bytearray()
        self.history = bytearray()
        self.period_sample = bytearray()
        self.period_mask = 0
        self.period_ready = False
        self.b64_active = False
        self.b64_start = 0
        self.b64_len = 0
        self.b64_distinct: set[int] = set()
        self.b64_evidence = bytearray()
        self.b64_history = bytearray()
        self.b64_period_sample = bytearray()
        self.b64_period_mask = 0
        self.b64_period_ready = False

    def _segment_at(self, offset: int) -> tuple[int, int, dict[str, Any]] | None:
        idx = bisect.bisect_right(self.starts, offset) - 1
        if idx >= 0:
            s, e, t = self.segments[idx]
            if s <= offset < e:
                return s, e, t
        return None

    def _dtype_at(self, offset: int) -> str:
        seg = self._segment_at(offset)
        if seg is not None:
            return str(seg[2].get("dtype") or "raw")
        return "raw"

    def _half_phase_ok(
        self, start: int, sample: bytes, seg: tuple[int, int, dict[str, Any]] | None
    ) -> bool:
        if seg is None or str(seg[2].get("dtype") or "raw") not in ("F16", "BF16"):
            return True
        seg_start = int(seg[2].get("align_start", seg[0]))
        high = set()
        for idx, byte in enumerate(sample):
            if ((start + idx - seg_start) & 1) == 1:
                high.add(byte)
        return len(high) >= 8

    def _reset(self) -> None:
        self.active = False
        self.length = 0
        self.distinct = set()
        self.evidence = bytearray()
        self.history = bytearray()
        self.period_sample = bytearray()
        self.period_mask = 0
        self.period_ready = False

    def _reset_b64(self) -> None:
        self.b64_active = False
        self.b64_len = 0
        self.b64_distinct = set()
        self.b64_evidence = bytearray()
        self.b64_history = bytearray()
        self.b64_period_sample = bytearray()
        self.b64_period_mask = 0
        self.b64_period_ready = False

    def _append_b64(self, run: bytes) -> None:
        base_len = self.b64_len
        consumed = 0
        if base_len < 64:
            take = min(len(run), 64 - base_len)
            self.b64_period_sample.extend(run[:take])
            consumed = take
            if base_len + take == 64:
                sample = bytes(self.b64_period_sample)
                mask = 0
                for period in range(1, 17):
                    if sample[period:] == sample[:-period]:
                        mask |= 1 << (period - 1)
                self.b64_period_mask = mask & -mask if mask else 0
                self.b64_history = bytearray(sample[-16:])
                self.b64_period_ready = True
        if consumed < len(run):
            for byte in run[consumed:]:
                mask = self.b64_period_mask
                if mask:
                    if self.b64_history[-mask.bit_length()] != byte:
                        mask = 0
                    self.b64_period_mask = mask
                    self.b64_history.append(byte)
                    if len(self.b64_history) > 16:
                        del self.b64_history[:-16]
                elif self.b64_period_ready:
                    break
        self.b64_len += len(run)
        self.b64_distinct.update(run)
        room = 4096 - len(self.b64_evidence)
        if room > 0:
            self.b64_evidence.extend(run[:room])

    def _feed_b64(self, chunk: bytes, offset: int, issues: _Issues) -> None:
        if not chunk:
            return
        if len(chunk) < 16:
            if self.b64_active:
                i = 0
                while i < len(chunk) and chunk[i] in B64_CHARS:
                    i += 1
                if i:
                    self._append_b64(chunk[:i])
                if i < len(chunk):
                    self._finalize_b64(offset + i, issues)
                    self._feed_b64(chunk[i:], offset + i, issues)
                return
            i = len(chunk)
            while i > 0 and chunk[i - 1] in B64_CHARS:
                i -= 1
            if i < len(chunk):
                self._reset_b64()
                self.b64_active = True
                self.b64_start = offset + i
                self._append_b64(chunk[i:])
            return
        cursor = 0
        for bm in B64_RUN_RE.finditer(chunk):
            if bm.start() > cursor:
                self._finalize_b64(offset + cursor, issues)
            if not self.b64_active or bm.start() != cursor:
                self._reset_b64()
                self.b64_active = True
                self.b64_start = offset + bm.start()
            self._append_b64(bm.group(0))
            cursor = bm.end()
            if cursor < len(chunk):
                self._finalize_b64(offset + cursor, issues)
        if cursor < len(chunk):
            self._finalize_b64(offset + cursor, issues)

    def _feed_printable(self, chunk: bytes, offset: int, issues: _Issues) -> None:
        if not chunk:
            return
        if not self.active:
            self.active = True
            self.start = offset
        base_len = self.length
        consumed = 0
        if base_len < 64:
            take = min(len(chunk), 64 - base_len)
            self.period_sample.extend(chunk[:take])
            consumed = take
            if base_len + take == 64:
                sample = bytes(self.period_sample)
                mask = 0
                for period in range(1, 17):
                    if sample[period:] == sample[:-period]:
                        mask |= 1 << (period - 1)
                self.period_mask = mask & -mask if mask else 0
                self.history = bytearray(sample[-16:])
                self.period_ready = True
        if consumed < len(chunk):
            for byte in chunk[consumed:]:
                mask = self.period_mask
                if mask:
                    if self.history[-mask.bit_length()] != byte:
                        mask = 0
                    self.period_mask = mask
                    self.history.append(byte)
                    if len(self.history) > 16:
                        del self.history[:-16]
                elif self.period_ready:
                    break
        self.length += len(chunk)
        self.distinct.update(chunk)
        room = 4096 - len(self.evidence)
        if room > 0:
            self.evidence.extend(chunk[:room])
        self._feed_b64(chunk, offset, issues)

    @staticmethod
    def _is_periodic(sample: bytes) -> bool:
        for period in range(1, min(16, len(sample) // 2) + 1):
            if sample[period:] == sample[:-period]:
                return True
        return False

    def _finalize_b64(self, _end: int, issues: _Issues | None) -> None:
        if not self.b64_active:
            return
        length = self.b64_len
        start = self.b64_start
        sample = bytes(self.b64_evidence)
        seg = self._segment_at(start)
        distinct = len(self.b64_distinct)
        periodic = self.b64_period_mask != 0
        self._reset_b64()
        if issues is None or length < 128 or distinct < 8 or periodic:
            return
        if not self._half_phase_ok(start, sample, seg):
            return
        dtype = self._dtype_at(start)
        severity = "low" if dtype in ("U8", "I8", "BOOL") else "medium"
        issues.add(
            "safetensors-payload-text",
            severity,
            f"<payload>: {length}-byte base64-like run at payload offset {start}",
            "A long base64 blob inside weights can carry an encoded executable or script.",
        )

    def _finalize(self, issues: _Issues) -> None:
        if not self.active:
            return
        length = self.length
        sample = bytes(self.evidence)
        distinct = len(self.distinct)
        start = self.start
        seg = self._segment_at(start)
        periodic = self.period_mask != 0
        self._reset()
        self._finalize_b64(0, issues)
        if length < 64 or distinct < 8 or periodic:
            return
        if not self._half_phase_ok(start, sample, seg):
            return
        dtype = self._dtype_at(start)
        severity = "low" if dtype in ("U8", "I8", "BOOL") else "medium"
        issues.add(
            "safetensors-payload-text",
            severity,
            f"<payload>: {length}-byte printable run at payload offset {start}: "
            f"{_clean_bytes(sample)}",
            "A long text run inside numeric weights is unexpected; it may be an embedded script, prompt or encoded blob.",
        )

    def feed(self, buf: bytes, pos: int, issues: _Issues) -> None:
        if not buf:
            return
        cursor = 0
        for m in NONPRINT_RE.finditer(buf):
            if m.start() > cursor:
                self._feed_printable(buf[cursor : m.start()], pos + cursor, issues)
            self._finalize(issues)
            cursor = m.end()
        if cursor < len(buf):
            self._feed_printable(buf[cursor:], pos + cursor, issues)

    def finish(self, issues: _Issues) -> None:
        self._finalize(issues)


def _clip_segments(
    segs: list[tuple[int, int]], ranges: list[tuple[int, int]]
) -> list[tuple[int, int]]:
    out: list[tuple[int, int]] = []
    for s, e in segs:
        for a, b in ranges:
            if b <= s:
                continue
            if a >= e:
                break
            cs, ce = max(s, a), min(e, b)
            if ce > cs:
                out.append((cs, ce))
    return out


def _allocated_plan(
    tensors: list[dict[str, Any]],
    allocated_rel: list[tuple[int, int]],
    budget: int,
    limits: list[str] | None = None,
) -> list[tuple[dict[str, Any], list[tuple[int, int]]]]:
    """Plan sampling windows over allocated payload extents, not logical holes."""
    entries: list[tuple[dict[str, Any], tuple[int, int]]] = []
    aligned_entries: list[tuple[dict[str, Any], tuple[int, int]]] = []
    raw_entries: list[tuple[dict[str, Any], tuple[int, int]]] = []
    trimmed = False
    for t in tensors:
        align = t.get("align_start", t["start"])
        elem = max(1, _KNOWN_BITS.get(t["dtype"], 8) // 8)
        for a, b in allocated_rel:
            cs, ce = max(t["start"], a), min(t["end"], b)
            if ce <= cs:
                continue
            a_start = cs + ((align - cs) % elem)
            a_end = ce - ((ce - align) % elem)
            if a_start != cs or a_end != ce:
                trimmed = True
            if a_end > a_start:
                vt = {
                    **t,
                    "start": a_start,
                    "end": a_end,
                    "orig": t,
                    "align_start": align,
                }
                entries.append((vt, (a_start, a_end)))
                aligned_entries.append((vt, (a_start, a_end)))
                if cs < a_start:
                    rvt = {
                        **t,
                        "dtype": "U8",
                        "start": cs,
                        "end": a_start,
                        "orig": t,
                        "align_start": align,
                    }
                    entries.append((rvt, (cs, a_start)))
                    raw_entries.append((rvt, (cs, a_start)))
                if a_end < ce:
                    rvt = {
                        **t,
                        "dtype": "U8",
                        "start": a_end,
                        "end": ce,
                        "orig": t,
                        "align_start": align,
                    }
                    entries.append((rvt, (a_end, ce)))
                    raw_entries.append((rvt, (a_end, ce)))
            else:
                rvt = {
                    **t,
                    "dtype": "U8",
                    "start": cs,
                    "end": ce,
                    "orig": t,
                    "align_start": align,
                }
                entries.append((rvt, (cs, ce)))
                raw_entries.append((rvt, (cs, ce)))
    if trimmed and limits is not None and "sparse element alignment trimmed" not in limits:
        limits.append("sparse element alignment trimmed")
    if not entries:
        return []
    alloc_total = sum(e - s for _vt, (s, e) in entries)
    grouped: dict[int, tuple[dict[str, Any], list[tuple[int, int]]]] = {}
    if alloc_total <= budget or budget <= 0:
        for vt, (s, e) in entries:
            orig = vt["orig"]
            grouped.setdefault(id(orig), (orig, []))[1].append((s, e))
    else:
        aplan = (
            _partial_plan([vt for vt, _segs in aligned_entries], budget) if aligned_entries else []
        )
        used = sum(e - s for _vt, segs in aplan for s, e in segs)
        rem = budget - used
        rplan = (
            _partial_plan([vt for vt, _segs in raw_entries], rem) if raw_entries and rem > 0 else []
        )
        for vt, segs in aplan + rplan:
            orig = vt["orig"]
            grouped.setdefault(id(orig), (orig, []))[1].extend(segs)
    return [(orig, sorted(segs)) for orig, segs in grouped.values() if segs]


def inspect_safetensors_payload(
    path: Path, header: dict[str, Any], info: dict[str, Any]
) -> dict[str, Any]:
    """Inspect tensor bytes of a local safetensors file without loading the model.

    Returns a dict with `status` (ok|unmaterialized|unavailable|disabled|changed),
    `materialized`, `inspected`, `payload`, `bytes_read`, `aux_bytes`, `complete`,
    `detector_complete`, `findings`, `manifest`, `tensors`, and `detector_limits`.
    """
    path = Path(path)
    payload = info.get("payload")
    header_len = info.get("consumed")
    size = info.get("size")
    result: dict[str, Any] = {
        "status": "ok",
        "materialized": False,
        "inspected": 0,
        "payload": int(payload) if isinstance(payload, int) else 0,
        "bytes_read": 0,
        "aux_bytes": 0,
        "complete": False,
        "detector_complete": False,
        "findings": [],
        "manifest": None,
        "tensors": 0,
        "detector_limits": [],
    }
    if (
        not isinstance(payload, int)
        or payload <= 0
        or not isinstance(header_len, int)
        or header_len <= 0
        or not isinstance(size, int)
        or size < header_len
    ):
        return result
    budget = payload_budget()
    if budget == 0:
        result["status"] = "disabled"
        return result
    issues = _Issues()
    limits: list[str] = []

    def limit(name: str) -> None:
        if name not in limits:
            limits.append(name)

    try:
        fh = _open_regular(path)
    except OSError:
        issues.add(
            "safetensors-payload-unavailable",
            "medium",
            "payload file could not be opened",
            "The file could not be read; payload coverage is incomplete.",
        )
        result["status"] = "unavailable"
        result["findings"] = issues.result()
        return result
    try:
        try:
            st0 = os.fstat(fh.fileno())
        except OSError:
            issues.add(
                "safetensors-payload-unavailable",
                "medium",
                "payload file could not be stat'ed",
                "The file could not be inspected; payload coverage is incomplete.",
            )
            result["status"] = "unavailable"
            result["findings"] = issues.result()
            return result
        ident = info.get("identity")
        actual_ident = (
            st0.st_dev,
            st0.st_ino,
            st0.st_size,
            st0.st_mtime_ns,
            st0.st_ctime_ns,
        )
        if info.get("identity_changed") or (
            isinstance(ident, tuple) and len(ident) == 5 and tuple(ident) != actual_ident
        ):
            issues.add(
                "safetensors-source-changed",
                "high",
                "file identity changed between header parsing and payload inspection",
                "The inspected bytes may not be the bytes a loader opens next.",
            )
            result["status"] = "changed"
            result["findings"] = issues.result()
            return result
        if st0.st_size != size:
            issues.add(
                "safetensors-source-changed",
                "high",
                "file size changed since the header was read",
                "The inspected bytes may not be the bytes a loader opens next.",
            )
            result["status"] = "changed"
            result["findings"] = issues.result()
            return result
        tracker = _ReadTracker()
        payload_base = header_len
        header_only = False
        try:
            from .fetch import is_header_only

            header_only = is_header_only(path, actual_ident)
        except Exception:
            header_only = False
        allocated, reason = _allocated_ranges(fh, payload_base, size)
        extent_unknown = False
        if reason != "ok":
            extent_unknown = True
            limit(f"extent map {reason}")
            allocated = None
        placeholder_unverified = False
        if header_only:
            # Markers are hints: require affirmative evidence that the payload is
            # absent (partial allocation and zero probes). An in-place
            # materialization, an unverifiable extent map, or a dense small file
            # is inspected normally.
            if allocated is None:
                header_only = False
            else:
                allocated_total = sum(e - s for s, e in allocated)
                header_limit = payload_base + 4096
                if allocated_total >= payload:
                    header_only = False
                    placeholder_unverified = True
                elif any(e > header_limit for _s, e in allocated):
                    header_only = False
                else:
                    probe_nonzero = False
                    probed = 0
                    for s, e in allocated:
                        ps = max(s, payload_base)
                        pe = min(e, header_limit)
                        take = pe - ps
                        if take <= 0:
                            continue
                        if probed + take > 4096:
                            probe_nonzero = True
                            break
                        probed += take
                        data = tracker.read(
                            fh, ps, take, aux=True, expected=take, label="placeholder probe"
                        )
                        if data is None or len(data) != take or any(data):
                            probe_nonzero = True
                            break
                    if probe_nonzero:
                        header_only = False
        if placeholder_unverified:
            limit("placeholder provenance unverified")
        partial_sparse = False
        allocated_rel: list[tuple[int, int]] = []
        unmaterialized = header_only
        if allocated is not None and not header_only:
            allocated_total = sum(e - s for s, e in allocated)
            if allocated_total < payload:
                partial_sparse = True
                allocated_rel = [
                    (max(0, s - payload_base), min(payload, e - payload_base))
                    for s, e in allocated
                    if e > payload_base and s < size
                ]
                allocated_rel = [(s, e) for s, e in allocated_rel if e > s]
                if allocated_rel:
                    limit("sparse payload: allocated extents only")
                else:
                    limit("sparse payload: no allocated payload bytes")
        if unmaterialized:
            changed = _identity_changed(fh, path, st0)
            if changed:
                issues.add(
                    "safetensors-source-changed",
                    "high",
                    "file identity changed during payload inspection",
                    "The inspected bytes may not be the bytes a loader opens next.",
                )
                result["status"] = "changed"
            else:
                result["status"] = "unmaterialized"
            result["aux_bytes"] = tracker.aux
            result["findings"] = issues.result()
            result["detector_limits"] = sorted(limits)
            result["detector_complete"] = False
            return result
        result["materialized"] = True
        budgets: dict[str, Any] = {
            "validate": _Budget(1024, 8192),
            "pickle": _Budget(256, 8192),
            "inflate": _Budget(16, 256),
            "pickle_ops": [200000],
            "macho_cmds": [100000],
            "limits": limits,
        }
        derived_budgets: dict[str, Any] = {
            "validate": _Budget(1024, 4096),
            "pickle": _Budget(512, 8192),
            "inflate": _Budget(16, 128),
            "pickle_ops": [100000],
            "macho_cmds": [50000],
            "limits": limits,
        }
        tensors, descriptors_valid, tensor_limit = _collect_tensors(header, payload, info)
        if tensor_limit:
            limit("tensor limit exceeded")
        if not tensors and payload > 0 and not tensor_limit:
            issues.add(
                "safetensors-payload-unreferenced",
                "high",
                f"{payload} payload byte(s) are not described by any valid tensor",
                "The header declares no usable tensors, yet the file carries bytes after it; a loader ignores them and another parser can read them.",
            )
        layout_valid = (
            descriptors_valid and not tensor_limit and _tensor_partition(tensors, payload)
        )
        result["tensors"] = min(len(tensors), MAX_TENSORS)
        if not layout_valid:
            if tensor_limit and descriptors_valid:
                detail = "tensor count exceeds the 4096-tensor cap; payload inspected as bounded raw bytes"
            else:
                detail = (
                    "tensor layout is not a valid contiguous partition of the payload; "
                    "payload inspected as bounded raw bytes"
                )
            issues.add(
                "safetensors-payload-layout",
                "info",
                detail,
                "The header structure check reports the layout error; payload analysis "
                "does not trust overlapping, incomplete or invalid tensor ranges.",
            )
            raw_tensor: dict[str, Any] = {
                "name": "<raw payload>",
                "dtype": "U8",
                "shape": [payload],
                "start": 0,
                "end": payload,
            }
            tensors = [raw_tensor]
            result["tensors"] = 1
            full = budget < 0 or payload <= budget
            if partial_sparse:
                plan = _allocated_plan(
                    [raw_tensor], allocated_rel, budget if budget >= 0 else payload, limits
                )
            else:
                if full:
                    raw_segs = [(0, payload)]
                else:
                    raw_segs = _segment_windows(0, payload, budget, 1, 0)
                plan = [(raw_tensor, raw_segs)]
        else:
            if budget < 0 or payload <= budget:
                full = True
                if partial_sparse:
                    plan = _allocated_plan(tensors, allocated_rel, payload, limits)
                else:
                    plan = [
                        (t, [] if t["end"] <= t["start"] else [(t["start"], t["end"])])
                        for t in tensors
                    ]
            else:
                full = False
                if partial_sparse:
                    plan = _allocated_plan(tensors, allocated_rel, budget, limits)
                else:
                    plan = _partial_plan(tensors, budget)
        sparse_partial = partial_sparse
        # Build merged physical runs so contiguous tensor segments are read and
        # raw-scanned once, while still attributing bytes to each tensor.
        segments: list[tuple[int, int, dict[str, Any]]] = []
        for t, segs in plan:
            for s, e in segs:
                if e > s:
                    segments.append((s, e, t))
        segments.sort(key=lambda item: (item[0], item[1]))
        runs: list[list[tuple[int, int, dict[str, Any]]]] = []
        for item in segments:
            if runs and item[0] <= runs[-1][-1][1]:
                runs[-1].append(item)
            else:
                runs.append([item])
        plane_global = [BITPLANE_GLOBAL_BUDGET // 2, BITPLANE_GLOBAL_BUDGET // 2]
        digests: dict[str, str] = {}
        states: dict[int, dict[str, Any]] = {}
        fully_hashed = 0
        for t, segs in plan:
            span = t["end"] - t["start"]
            elem = max(1, _KNOWN_BITS.get(t["dtype"], 8) // 8)
            whole = full and layout_valid and span > 0 and segs == [(t["start"], t["end"])]
            hasher = hashlib.sha256() if whole else None
            if full and layout_valid and span == 0:
                digests[t["name"]] = hashlib.sha256(b"").hexdigest()
                fully_hashed += 1
            states[id(t)] = {
                "t": t,
                "name": _tensor_name(t["name"]),
                "dtype": t["dtype"],
                "elem": elem,
                "hasher": hasher,
                "plane_tensor": [BITPLANE_PER_TENSOR // 2, BITPLANE_PER_TENSOR // 2],
                "parts_left": len(segs),
                "lane_eligible": t["dtype"] in FLOAT_DTYPES or t["dtype"] in FLOAT8_DTYPES,
                "scale_tensor": bool(SCALE_NAME_RE.search(t["name"]))
                and t["dtype"] in FLOAT_DTYPES,
                "state": {
                    "nan": 0,
                    "inf": 0,
                    "inf_neg": 0,
                    "snan": 0,
                    "mantissa_set": set(),
                    "mantissa_sample": [],
                    "bool_bad": 0,
                    "blob_hits": 0,
                    "blob_max": (0.0, 0.0),
                    "scale_bad": False,
                },
                "pending": b"",
                "exp_pending": bytearray(),
                "lane_pending": bytearray(),
                "lane_base": None,
                "lane_state": {},
                "last_end": -1,
            }
            if t["dtype"] in ("F16", "BF16", "F32", "F64") and span > LANE_SOURCE_BYTES:
                limit("lane sample truncated")
        covered_bytes = 0
        covered_end = -1
        short_read = False
        io_error = False
        changed = False
        for run in runs:
            run_end = run[-1][1]
            pos = run[0][0]
            physical_end = run_end >= payload
            run_start = pos
            if pos <= 0:
                prev_printable = False
            else:
                pb = tracker.read(
                    fh,
                    payload_base + pos - 1,
                    1,
                    aux=True,
                    expected=1,
                    label="script boundary preceding byte",
                )
                if pb is None or len(pb) < 1:
                    prev_printable = True
                else:
                    prev_printable = 0x20 <= pb[0] <= 0x7E
            following_context: bytes | None = None
            if not physical_end:
                ctx_len = min(32, payload - run_end)
                nb = tracker.read(
                    fh,
                    payload_base + run_end,
                    ctx_len,
                    aux=True,
                    expected=ctx_len,
                    label="script boundary following bytes",
                )
                if nb is not None and len(nb) == ctx_len:
                    following_context = nb
            raw_carry = b""
            carry_prev_printable = prev_printable
            text_stream = _TextStream(run)
            seg_idx = 0
            while pos < run_end:
                if not full and tracker.payload >= budget:
                    break
                n = min(SCAN_CHUNK, run_end - pos)
                if not full:
                    n = min(n, budget - tracker.payload)
                if n <= 0:
                    break
                buf = tracker.read(
                    fh, payload_base + pos, n, aux=False, expected=n, label=f"payload at {pos}"
                )
                if buf is None:
                    io_error = True
                    break
                if len(buf) < n:
                    short_read = True
                    break
                chunk_end = pos + len(buf)
                scan_buf = raw_carry + buf
                scan_base = pos - len(raw_carry)

                def _pickle_continuation(rel_off: int, _base: int = scan_base) -> bytes:
                    start = _base + rel_off
                    if start < 0 or start >= payload:
                        # Declared end at or past the payload end: the pickle cannot
                        # complete, and no read (or I/O error) is issued.
                        return b""
                    n = min(65536, payload - start)
                    probe = tracker.read(
                        fh,
                        payload_base + start,
                        n,
                        aux=True,
                        expected=n,
                        label="pickle continuation",
                    )
                    return probe or b""

                _scan_content(
                    scan_buf,
                    scan_base,
                    "<payload>",
                    "raw",
                    issues,
                    budgets,
                    "payload offset",
                    include_script=True,
                    include_text=False,
                    new_start=pos,
                    final_window=(chunk_end >= run_end or (not full and tracker.payload >= budget)),
                    stream_base=0,
                    carry_prev_printable=carry_prev_printable,
                    physical_end=physical_end,
                    following_context=following_context,
                    continuation=_pickle_continuation,
                )
                if len(scan_buf) > CONTENT_CARRY:
                    prev_byte = scan_buf[-CONTENT_CARRY - 1]
                    carry_prev_printable = 0x20 <= prev_byte <= 0x7E
                else:
                    carry_prev_printable = (
                        prev_printable if (pos - len(raw_carry)) == run_start else False
                    )
                raw_carry = scan_buf[-CONTENT_CARRY:]
                text_stream.feed(buf, pos, issues)
                while seg_idx < len(run) and run[seg_idx][1] <= pos:
                    seg_idx += 1
                j = seg_idx
                while j < len(run) and run[j][0] < chunk_end:
                    s, e, t = run[j]
                    a = max(s, pos) - pos
                    b = min(e, chunk_end) - pos
                    if b > a:
                        part = buf[a:b]
                        part_off = pos + a
                        st = states[id(t)]
                        if st["hasher"] is not None:
                            st["hasher"].update(part)
                        elem = st["elem"]
                        contiguous = st["last_end"] == part_off
                        if not contiguous:
                            if st["exp_pending"]:
                                _scan_numeric(
                                    bytes(st["exp_pending"]),
                                    st["dtype"],
                                    st["state"],
                                    st["scale_tensor"],
                                )
                                st["exp_pending"] = bytearray()
                            if st["lane_pending"]:
                                _scan_lanes_and_planes(
                                    bytes(st["lane_pending"]),
                                    int(st["lane_base"] or 0),
                                    st["name"],
                                    st["dtype"],
                                    issues,
                                    st["plane_tensor"],
                                    plane_global,
                                    derived_budgets,
                                    align_start=int(st["t"].get("align_start", st["t"]["start"])),
                                    lane_state=st["lane_state"],
                                    fh=fh,
                                    payload_base=payload_base,
                                    tracker=tracker,
                                    tensor_end=st["t"]["end"],
                                    final=True,
                                    segment_end=False,
                                )
                                st["lane_pending"] = bytearray()
                                st["lane_base"] = None
                            if st["lane_state"].get("lanes"):
                                _scan_lanes_and_planes(
                                    b"",
                                    0,
                                    st["name"],
                                    st["dtype"],
                                    issues,
                                    st["plane_tensor"],
                                    plane_global,
                                    derived_budgets,
                                    align_start=int(st["t"].get("align_start", st["t"]["start"])),
                                    lane_state=st["lane_state"],
                                    fh=fh,
                                    payload_base=payload_base,
                                    tracker=tracker,
                                    tensor_end=st["t"]["end"],
                                    final=True,
                                )
                            if st["pending"] and partial_sparse:
                                limit("sparse element alignment trimmed")
                            st["pending"] = b""
                            skip = (t["start"] - part_off) % elem
                        else:
                            skip = 0
                        num_start = part_off + skip
                        if partial_sparse and skip:
                            limit("sparse element alignment trimmed")
                        if num_start < part_off + len(part):
                            num_part = buf[num_start - pos : part_off + len(part) - pos]
                            pending_before = st["pending"]
                            combined = pending_before + num_part
                            aligned_len = len(combined) - (len(combined) % elem)
                            aligned = combined[:aligned_len]
                            st["pending"] = combined[aligned_len:]
                            st["last_end"] = part_off + len(part)
                            base = num_start - len(pending_before)
                            if aligned:
                                if st["lane_eligible"]:
                                    if st["lane_base"] is None:
                                        st["lane_base"] = base
                                    elif base != st["lane_base"] + len(st["lane_pending"]):
                                        if st["lane_pending"]:
                                            _scan_lanes_and_planes(
                                                bytes(st["lane_pending"]),
                                                int(st["lane_base"] or 0),
                                                st["name"],
                                                st["dtype"],
                                                issues,
                                                st["plane_tensor"],
                                                plane_global,
                                                derived_budgets,
                                                align_start=int(
                                                    st["t"].get("align_start", st["t"]["start"])
                                                ),
                                                lane_state=st["lane_state"],
                                                fh=fh,
                                                payload_base=payload_base,
                                                tracker=tracker,
                                                tensor_end=st["t"]["end"],
                                                final=True,
                                                segment_end=False,
                                            )
                                        if st["lane_state"].get("lanes"):
                                            _scan_lanes_and_planes(
                                                b"",
                                                0,
                                                st["name"],
                                                st["dtype"],
                                                issues,
                                                st["plane_tensor"],
                                                plane_global,
                                                derived_budgets,
                                                align_start=int(
                                                    st["t"].get("align_start", st["t"]["start"])
                                                ),
                                                lane_state=st["lane_state"],
                                                fh=fh,
                                                payload_base=payload_base,
                                                tracker=tracker,
                                                tensor_end=st["t"]["end"],
                                                final=True,
                                            )
                                        st["lane_pending"] = bytearray()
                                        st["lane_base"] = base
                                    st["lane_pending"].extend(aligned)
                                    while len(st["lane_pending"]) >= LANE_SOURCE_BYTES:
                                        window_bytes = bytes(st["lane_pending"][:LANE_SOURCE_BYTES])
                                        del st["lane_pending"][:LANE_SOURCE_BYTES]
                                        _scan_lanes_and_planes(
                                            window_bytes,
                                            int(st["lane_base"] or 0),
                                            st["name"],
                                            st["dtype"],
                                            issues,
                                            st["plane_tensor"],
                                            plane_global,
                                            derived_budgets,
                                            align_start=int(
                                                st["t"].get("align_start", st["t"]["start"])
                                            ),
                                            lane_state=st["lane_state"],
                                            fh=fh,
                                            payload_base=payload_base,
                                            tracker=tracker,
                                            tensor_end=st["t"]["end"],
                                            final=False,
                                        )
                                        st["lane_base"] = (
                                            int(st["lane_base"] or 0) + LANE_SOURCE_BYTES
                                        )
                                exp_data = bytes(st["exp_pending"]) + aligned
                                full_len = len(exp_data) - (len(exp_data) % EXPONENT_BLOCK)
                                for bstart in range(0, full_len, EXPONENT_BLOCK):
                                    _scan_numeric(
                                        exp_data[bstart : bstart + EXPONENT_BLOCK],
                                        st["dtype"],
                                        st["state"],
                                        st["scale_tensor"],
                                    )
                                st["exp_pending"] = bytearray(exp_data[full_len:])
                        else:
                            if partial_sparse:
                                limit("sparse element alignment trimmed")
                            st["pending"] = b""
                            st["last_end"] = -1
                        a = part_off
                        b = part_off + len(part)
                        if b > covered_end:
                            covered_bytes += b - max(a, covered_end)
                            covered_end = b
                        if b == e:
                            st["parts_left"] -= 1
                            if st["parts_left"] <= 0:
                                if st["exp_pending"]:
                                    _scan_numeric(
                                        bytes(st["exp_pending"]),
                                        st["dtype"],
                                        st["state"],
                                        st["scale_tensor"],
                                    )
                                    st["exp_pending"] = bytearray()
                                if st["lane_pending"]:
                                    _scan_lanes_and_planes(
                                        bytes(st["lane_pending"]),
                                        int(st["lane_base"] or 0),
                                        st["name"],
                                        st["dtype"],
                                        issues,
                                        st["plane_tensor"],
                                        plane_global,
                                        derived_budgets,
                                        align_start=int(
                                            st["t"].get("align_start", st["t"]["start"])
                                        ),
                                        lane_state=st["lane_state"],
                                        fh=fh,
                                        payload_base=payload_base,
                                        tracker=tracker,
                                        tensor_end=st["t"]["end"],
                                        final=True,
                                    )
                                    st["lane_pending"] = bytearray()
                                    st["lane_base"] = None
                                if st["lane_state"].get("lanes"):
                                    _scan_lanes_and_planes(
                                        b"",
                                        0,
                                        st["name"],
                                        st["dtype"],
                                        issues,
                                        st["plane_tensor"],
                                        plane_global,
                                        derived_budgets,
                                        align_start=int(
                                            st["t"].get("align_start", st["t"]["start"])
                                        ),
                                        lane_state=st["lane_state"],
                                        fh=fh,
                                        payload_base=payload_base,
                                        tracker=tracker,
                                        tensor_end=st["t"]["end"],
                                        final=True,
                                    )
                    j += 1
                while seg_idx < len(run) and run[seg_idx][1] <= chunk_end:
                    seg_idx += 1
                pos = chunk_end
            if short_read or io_error:
                break
            text_stream.finish(issues)
        for t, _segs in plan:
            st = states[id(t)]
            if st["exp_pending"]:
                _scan_numeric(
                    bytes(st["exp_pending"]),
                    st["dtype"],
                    st["state"],
                    st["scale_tensor"],
                )
                st["exp_pending"] = bytearray()
            if st["lane_pending"]:
                _scan_lanes_and_planes(
                    bytes(st["lane_pending"]),
                    int(st["lane_base"] or 0),
                    st["name"],
                    st["dtype"],
                    issues,
                    st["plane_tensor"],
                    plane_global,
                    derived_budgets,
                    align_start=int(st["t"].get("align_start", st["t"]["start"])),
                    lane_state=st["lane_state"],
                    fh=fh,
                    payload_base=payload_base,
                    tracker=tracker,
                    tensor_end=st["t"]["end"],
                    final=True,
                )
                st["lane_pending"] = bytearray()
                st["lane_base"] = None
            if st["lane_state"].get("lanes"):
                _scan_lanes_and_planes(
                    b"",
                    0,
                    st["name"],
                    st["dtype"],
                    issues,
                    st["plane_tensor"],
                    plane_global,
                    derived_budgets,
                    align_start=int(st["t"].get("align_start", st["t"]["start"])),
                    lane_state=st["lane_state"],
                    fh=fh,
                    payload_base=payload_base,
                    tracker=tracker,
                    tensor_end=st["t"]["end"],
                    final=True,
                )
            if partial_sparse and st["pending"]:
                limit("sparse element alignment trimmed")
            name = st["name"]
            state = st["state"]
            if st["hasher"] is not None:
                digests[t["name"]] = st["hasher"].hexdigest()
                fully_hashed += 1
            if state["nan"] or state["inf"]:
                mask_tensor = "mask" in t["name"].lower()
                all_inf_negative = state["inf"] > 0 and state["inf_neg"] == state["inf"]
                if not (mask_tensor and not state["nan"] and all_inf_negative):
                    detail = f"{name}: {state['nan']} NaN, {state['inf']} Inf"
                    if state["snan"]:
                        detail += f", {state['snan']} signaling NaN"
                    issues.add(
                        "safetensors-weight-nonfinite",
                        "medium",
                        detail,
                        "NaN/Inf in stored weights break arithmetic and can carry data in NaN mantissas; a healthy checkpoint has none outside masks.",
                    )
            if len(state["mantissa_set"]) >= 16:
                decoded = bytes(m & 0xFF for m in state["mantissa_sample"])
                text_hit = SCRIPT_RE.search(decoded) or SHEBANG_RE.search(decoded)
                issues.add(
                    "safetensors-nan-payload",
                    "high" if text_hit else "medium",
                    f"{name}: {len(state['mantissa_set'])} distinct NaN mantissa patterns",
                    "Many distinct NaN payloads are unusual in a numerical fault; they can encode arbitrary bytes that survive some conversions.",
                )
            if state["bool_bad"]:
                issues.add(
                    "safetensors-invalid-bool",
                    "medium",
                    f"{name}: {state['bool_bad']} BOOL byte(s) outside 0/1",
                    "The reference format stores BOOL as one byte per value; other values are malformed or hide data.",
                )
            if state["blob_hits"]:
                huge, h = state["blob_max"]
                issues.add(
                    "safetensors-payload-blob",
                    "high",
                    f"{name}: {state['blob_hits']} block(s) look like random bytes, not floats "
                    f"(max huge fraction {huge:.2f}, coarse exponent entropy {h:.2f})",
                    "Encrypted or compressed payloads have uniform exponent bytes; trained float weights concentrate exponents and rarely exceed |w|>=128.",
                )
            if state["scale_bad"]:
                issues.add(
                    "safetensors-quant-scale",
                    "medium",
                    f"{name}: scale tensor has a non-positive finite value",
                    "Quantization scales multiply weights; zero or negative scales silently corrupt or zero the layer.",
                )
        _polyglot_tail(fh, size, issues, limits, tracker)
        changed = changed or _identity_changed(fh, path, st0)
        if changed:
            issues.add(
                "safetensors-source-changed",
                "high",
                "file identity changed during payload inspection",
                "The inspected bytes may not be the bytes a loader opens next.",
            )
        payload_errors = tracker.payload_errors
        aux_errors = tracker.aux_errors
        all_errors = payload_errors + aux_errors
        short_err = any("short" in e for e in all_errors)
        hard_err = any("short" not in e for e in all_errors)
        if payload_errors:
            issues.add(
                "safetensors-payload-unavailable",
                "medium",
                f"payload read failed: {payload_errors[0]}",
                "The file could not be read completely; payload coverage is incomplete.",
            )
            limit("payload read failed")
        if aux_errors:
            issues.add(
                "safetensors-payload-unavailable",
                "medium",
                f"auxiliary read failed: {aux_errors[0]}",
                "An auxiliary read (polyglot tail or ZIP directory) failed; coverage is incomplete.",
            )
            limit("auxiliary read failed")
        if short_err or short_read:
            issues.add(
                "safetensors-source-changed",
                "high",
                "short read during payload inspection",
                "The file changed or was truncated during inspection; the scanned bytes no longer match the file on disk.",
            )
        inspected = covered_bytes
        result["inspected"] = inspected
        result["bytes_read"] = tracker.payload
        result["aux_bytes"] = tracker.aux
        result["complete"] = (
            full
            and layout_valid
            and not extent_unknown
            and not sparse_partial
            and not all_errors
            and not short_read
            and not io_error
            and not changed
            and len(tensors) <= MAX_TENSORS
            and fully_hashed == len(tensors)
            and inspected == payload
            and not placeholder_unverified
        )
        if budgets["validate"].exhausted:
            limit("candidate validation budget exhausted")
        if budgets["pickle"].exhausted:
            limit("pickle candidate budget exhausted")
        if budgets["inflate"].exhausted:
            limit("decompression budget exhausted")
        if budgets["pickle_ops"][0] <= 0 or derived_budgets["pickle_ops"][0] <= 0:
            limit("pickle opcode budget exhausted")
        if budgets["macho_cmds"][0] <= 0 or derived_budgets["macho_cmds"][0] <= 0:
            limit("Mach-O command budget exhausted")
        if derived_budgets["validate"].exhausted or derived_budgets["pickle"].exhausted:
            limit("derived candidate budget exhausted")
        for bset in (budgets, derived_budgets):
            child = bset.get("decomp_budgets")
            if isinstance(child, dict):
                if child["validate"].exhausted or child["pickle"].exhausted:
                    limit("decompressed candidate budget exhausted")
                if child["inflate"].exhausted:
                    limit("decompression budget exhausted")
                if child["pickle_ops"][0] <= 0:
                    limit("pickle opcode budget exhausted")
                if child["macho_cmds"][0] <= 0:
                    limit("Mach-O command budget exhausted")
        if derived_budgets["inflate"].exhausted:
            limit("decompression budget exhausted")
        if plane_global[0] <= 0 or plane_global[1] <= 0:
            limit("bit-plane global budget exhausted")
        result["detector_limits"] = sorted(limits)
        result["detector_complete"] = result["complete"] and not limits
        if io_error or hard_err:
            result["status"] = "unavailable"
        elif changed or short_read or short_err:
            result["status"] = "changed"
        else:
            result["status"] = "ok"
        result["findings"] = issues.result()
        if result["complete"] and digests:
            canonical = json.dumps(
                [
                    [name, t["dtype"], t["shape"], digests[name]]
                    for name, t in sorted(
                        ((t["name"], t) for t in tensors if t["name"] in digests),
                        key=lambda item: item[0],
                    )
                ],
                separators=(",", ":"),
            ).encode()
            result["manifest"] = hashlib.sha256(canonical).hexdigest()
        return result
    finally:
        fh.close()

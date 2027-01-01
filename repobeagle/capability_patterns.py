"""Shared, language-aware capability patterns.

The capability inventory (`scanners.scan_capabilities`) and the capability graph
(`capability_graph._capability_events`) must agree about what a call means. Keeping the
call tables here prevents the two consumers from drifting and lets language gating be
tested once.

These are static, bounded patterns. They model a call as ``inferred`` evidence; they never
claim execution or malicious intent.
"""

from __future__ import annotations

import re

# A network operation (a call/command that can transmit), not merely a URL literal.
NET_OP_RE = re.compile(
    r"(?i)(\bfetch\s*\(|\baxios(?:\.\w+)?\s*\(|\bXMLHttpRequest\b|\bhttps?\.request\b|"
    r"\brequests\.(?:get|post|put|patch|delete|request)\s*\(|\burlopen\s*\(|"
    r"\burlretrieve\s*\(|\bhttp\.Get\s*\(|\breqwest::get\s*\(|\bHttpService\b|"
    r"\b(?:GetAsync|PostAsync|RequestAsync)\b|\bcurl\b|\bwget\b|\bInvoke-WebRequest\b|"
    r"\btern\.http\.|\bnet\.connect\s*\(|\bsocket\.connect\s*\()"
)

# A read operation (a call/command that can load content), not merely a path literal.
READ_OP_RE = re.compile(
    r"(?i)(\bopen\s*\(|\breadFile(?:Sync)?\s*\(|\bread_text\s*\(|\bread_bytes\s*\(|"
    r"\bread_to_string\s*\(|\bread\s*\(|\bfs\.read(?:File|FileSync)?\s*\(|"
    r"\bio\.read\s*\(|\bstd::fs::read|\bFile\.read|\bPath\([^)]*\)\.read|"
    r"\bcat\s|\bcp\s|\bscp\b|\btar\s|\bzip\s|\bbase64\s|"
    r"\bhomedir\s*\(|\bexpanduser\s*\(|\bread\s+|\bsource\s+|\bget-content\b)"
)

DOWNLOAD_OP_RE = re.compile(
    r"(?i)(\burlretrieve\s*\(|\bwget\b|\bcurl\b|"
    r"\bInvoke-WebRequest\b|\bdownload(?:File|String)?\s*\()"
)

_SPAWN_COMMON = (
    r"\bsubprocess\.(?:run|Popen|call|check_output|check_call)\s*\(",
    r"\bos\.(?:system|popen)\s*\(",
    r"\bpty\.spawn\s*\(",
    r"\bmultiprocessing\.Process\b",
)

SPAWN_PATTERNS: dict[str, tuple[re.Pattern[str], ...]] = {
    "python": tuple(re.compile(p) for p in _SPAWN_COMMON),
    "javascript": (
        re.compile(r"\bchild_process\b"),
        re.compile(r"\bexecFile(?:Sync)?\s*\("),
        re.compile(r"\bexecSync\s*\("),
        re.compile(r"\bspawnSync\s*\("),
        re.compile(r"(?<!\.)\bspawn\s*\("),
        re.compile(r"(?<!\.)\bexec\s*\("),
    ),
    "typescript": (
        re.compile(r"\bchild_process\b"),
        re.compile(r"\bexecFile(?:Sync)?\s*\("),
        re.compile(r"\bexecSync\s*\("),
        re.compile(r"\bspawnSync\s*\("),
        re.compile(r"(?<!\.)\bspawn\s*\("),
        re.compile(r"(?<!\.)\bexec\s*\("),
    ),
    "lua": (
        re.compile(r"\bos\.execute\s*\("),
        re.compile(r"\bio\.popen\s*\("),
    ),
    "rust": (re.compile(r"\bCommand::new\s*\("),),
    "go": (
        re.compile(r"\bexec\.Command\s*\("),
        re.compile(r"""["']os/exec["']"""),
    ),
    "c": (re.compile(r"\b(?:system|popen|execv|execl|execve|execvp|execlp)\s*\("),),
    "cpp": (re.compile(r"\b(?:system|popen|execv|execl|execve|execvp|execlp)\s*\("),),
    # Blood runs children through std.sys; the C names are reachable through `extern service`.
    "blood": (
        re.compile(r"\bsys\.command\s*\("),
        re.compile(r"\bProcess\.run(?:_status)?\s*\("),
        re.compile(r"\bRawCommand\.new\s*\("),
        re.compile(r"\b(?:system|popen|execv|execl|execve|execvp|execlp)\s*\("),
    ),
    "java": (
        re.compile(r"Runtime\.getRuntime\(\)\.exec"),
        re.compile(r"\bProcessBuilder\b"),
    ),
    "csharp": (re.compile(r"\bProcess\.Start\s*\("),),
    "ruby": (re.compile(r"\b(?:system|exec|popen)\s*\("),),
    "perl": (re.compile(r"\b(?:system|exec|popen)\s*\("),),
    "php": (re.compile(r"\b(?:shell_exec|system|exec|passthru|proc_open|popen)\s*\("),),
}

_SPAWN_UNKNOWN = tuple(
    re.compile(p)
    for p in (
        *_SPAWN_COMMON,
        r"\bos\.execute\s*\(",
        r"\bio\.popen\s*\(",
        r"\bchild_process\b",
        r"\bCommand::new\s*\(",
        r"\bexec\.Command\s*\(",
        r"Runtime\.getRuntime\(\)\.exec",
        r"\bProcessBuilder\b",
        r"\bsystem\s*\(",
        r"\bpopen\s*\(",
    )
)

WRITE_PATTERNS: dict[str, tuple[re.Pattern[str], ...]] = {
    "python": (
        re.compile(r"""\bopen\s*\([^)]*['"][wa]b?\+?['"]"""),
        re.compile(r"\.write_text\s*\("),
        re.compile(r"\.write_bytes\s*\("),
        re.compile(r"\bshutil\.(?:copy|move)\s*\("),
        re.compile(r"\bos\.(?:remove|unlink|makedirs)\s*\("),
    ),
    "javascript": (
        re.compile(r"\bwriteFile(?:Sync)?\s*\("),
        re.compile(r"\bappendFile(?:Sync)?\s*\("),
        re.compile(r"\bfs\.(?:write|rm|unlink|mkdir|rename)\b"),
    ),
    "typescript": (
        re.compile(r"\bwriteFile(?:Sync)?\s*\("),
        re.compile(r"\bappendFile(?:Sync)?\s*\("),
        re.compile(r"\bfs\.(?:write|rm|unlink|mkdir|rename)\b"),
    ),
    "lua": (
        re.compile(r"""\bio\.open\s*\([^)]*['"][wa]"""),
        re.compile(r"\bio\.write\s*\("),
        re.compile(r":write\s*\("),
    ),
    "rust": (
        re.compile(r"\bstd::fs::write\b"),
        re.compile(r"\bFile::create\s*\("),
        re.compile(r"\bstd::fs::remove_file\b"),
    ),
    "go": (
        re.compile(r"\bos\.WriteFile\s*\("),
        re.compile(r"\bos\.Create\s*\("),
        re.compile(r"\bos\.Remove\s*\("),
    ),
    "java": (
        re.compile(r"\bFiles\.write\b"),
        re.compile(r"\bFile\.write\b"),
        re.compile(r"\bFiles\.(?:create|delete|move|copy)\b"),
    ),
    "csharp": (re.compile(r"\bFile\.(?:WriteAll\w*|Create|Delete|Move|Copy)\b"),),
    "c": (
        re.compile(r"""\bfopen\s*\([^)]*['"][wa]"""),
        re.compile(r"\bofstream\b"),
    ),
    "cpp": (
        re.compile(r"""\bfopen\s*\([^)]*['"][wa]"""),
        re.compile(r"\bofstream\b"),
    ),
    "blood": (
        re.compile(r"\bsys\.write_text\s*\("),
        re.compile(
            r"\bFs\.(?:write|remove|rename|copy_file|create_dir|make_dir|truncate|link|symlink)"
            r"(?:_\w+)?\s*\("
        ),
        re.compile(r"\bAtomicFile\.create(?:_os)?\s*\("),
    ),
    "ruby": (re.compile(r"\bFile\.write\b"),),
    "perl": (re.compile(r"\bopen\s*\([^)]*['\"]>"),),
    "php": (
        re.compile(r"\bfile_put_contents\s*\("),
        re.compile(r"\bfopen\s*\([^)]*['\"][wa]"),
    ),
    "shell": (
        re.compile(r"(?<![0-9])>{1,2}\s*[^\s|&;]+"),
        re.compile(r"\btee\s+"),
    ),
    "powershell": (re.compile(r"(?i)\bSet-Content\b|\bOut-File\b|\bAdd-Content\b"),),
}

DYNAMIC_PATTERNS: dict[str, tuple[re.Pattern[str], ...]] = {
    "python": (
        re.compile(r"\beval\s*\("),
        re.compile(r"\bexec\s*\("),
        re.compile(r"\bgetattr\s*\("),
        re.compile(r"importlib\.import_module"),
    ),
    "javascript": (
        re.compile(r"\beval\s*\("),
        re.compile(r"\bFunction\s*\("),
        re.compile(r"setTimeout\s*\(\s*[A-Za-z_]"),
        re.compile(r"\brequire\s*\(\s*[A-Za-z_]"),
    ),
    "typescript": (
        re.compile(r"\beval\s*\("),
        re.compile(r"\bFunction\s*\("),
        re.compile(r"setTimeout\s*\(\s*[A-Za-z_]"),
        re.compile(r"\brequire\s*\(\s*[A-Za-z_]"),
    ),
    "lua": (
        re.compile(r"\bloadstring\s*\("),
        re.compile(r"\bload\s*\("),
    ),
    # Blood compiles ahead of time and has no eval; `sql.exec(` is a library call.
    "blood": (),
}
_DYNAMIC_UNKNOWN = (
    re.compile(r"\beval\s*\("),
    re.compile(r"\bexec\s*\("),
    re.compile(r"\bgetattr\s*\("),
    re.compile(r"importlib\.import_module"),
    re.compile(r"\bFunction\s*\("),
    re.compile(r"setTimeout\s*\(\s*[A-Za-z_]"),
    re.compile(r"\bloadstring\s*\("),
)

# Host API models are deliberately explicit. A method is only classified after it is
# verified against the host's API; unknown `tern.*` calls remain unresolved/gaps.
HOST_API_MODELS: tuple[tuple[str, tuple[str, ...], str, str, str], ...] = (
    ("tern.process", ("run", "spawn", "exec"), "spawns", "action", "process"),
    (
        "tern.fs",
        ("readFile", "readText", "readBytes", "read", "open"),
        "reads",
        "resource",
        "filesystem",
    ),
    (
        "tern.fs",
        ("writeFile", "write", "appendFile", "remove", "rm", "mkdir", "rename", "copyFile"),
        "writes",
        "resource",
        "filesystem",
    ),
    (
        "tern.kv",
        ("get", "has", "keys", "list"),
        "reads",
        "resource",
        "storage",
    ),
    (
        "tern.kv",
        ("set", "delete", "remove", "clear"),
        "writes",
        "resource",
        "storage",
    ),
)

_HOST_RE = re.compile(
    r"\b(" + "|".join(re.escape(prefix) for prefix, *_ in HOST_API_MODELS) + r")\.([A-Za-z_]\w*)"
)


def spawn_matches(line: str, lang: str | None) -> list[str]:
    patterns = SPAWN_PATTERNS.get(lang or "", _SPAWN_UNKNOWN)
    return [m.group(0).strip() for p in patterns for m in p.finditer(line)]


def write_matches(line: str, lang: str | None) -> list[str]:
    patterns = WRITE_PATTERNS.get(lang or "", ())
    return [m.group(0).strip() for p in patterns for m in p.finditer(line)]


def dynamic_matches(line: str, lang: str | None) -> list[str]:
    patterns = DYNAMIC_PATTERNS.get(lang or "", _DYNAMIC_UNKNOWN)
    return [m.group(0).strip() for p in patterns for m in p.finditer(line)]


def host_api_matches(line: str, lang: str | None) -> list[dict[str, str]]:
    """Classify known host API calls. Returns [] for unknown methods."""
    if lang not in ("lua", None):
        return []
    out: list[dict[str, str]] = []
    for m in _HOST_RE.finditer(line):
        prefix, method = m.group(1), m.group(2)
        for p, methods, kind, node_type, resource in HOST_API_MODELS:
            if prefix == p and method in methods:
                out.append(
                    {
                        "api": f"{prefix}.{method}",
                        "kind": kind,
                        "node_type": node_type,
                        "resource": resource,
                    }
                )
                break
    return out


_UNKNOWN_HOST_RE = re.compile(r"\btern\.([A-Za-z_]\w*)\.([A-Za-z_]\w*)\s*\(")


def unknown_host_api_matches(line: str, lang: str | None) -> list[str]:
    """Host-namespace calls that are not in the verified model table."""
    if lang not in ("lua", None):
        return []
    out: list[str] = []
    for m in _UNKNOWN_HOST_RE.finditer(line):
        prefix, method = f"tern.{m.group(1)}", m.group(2)
        if not any(prefix == p and method in methods for p, methods, *_rest in HOST_API_MODELS):
            out.append(f"{prefix}.{method}")
    return out

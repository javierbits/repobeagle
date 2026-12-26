"""Classify one shimmed tool invocation into a `Request` (WP-A).

Pure and offline: no subprocesses, no network, no filesystem writes. The classifier
answers "is this invocation a fetch/install/execute that the guard should assess, or a
pass-through?" and extracts the canonical subject plus pinning metadata. It never
resolves versions; the guard does that with `get` and computes the pinned argv.

Reused parsers: `runners.parse_runner_invocation` (npx, bunx, pnpm/yarn dlx, uvx,
pipx run, cargo install, model downloaders) and `skills_cli.parse_skills_cli` (skills).
Both are imported lazily so pass-through checks stay fast.
"""

from __future__ import annotations

import json
import os
import re
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

from .shim_contracts import Request

# --- option vocabularies --------------------------------------------------------
_GIT_GLOBAL_VALUE = frozenset(
    {
        "-C",
        "-c",
        "--git-dir",
        "--work-tree",
        "--namespace",
        "--super-prefix",
        "--config-env",
        "--attr-source",
        "--list-cmds",
    }
)
_GIT_GLOBAL_BOOL = frozenset(
    {
        "-p",
        "-P",
        "--paginate",
        "--no-pager",
        "--bare",
        "--no-replace-objects",
        "--literal-pathspecs",
        "--glob-pathspecs",
        "--noglob-pathspecs",
        "--icase-pathspecs",
        "--no-optional-locks",
        "--no-advice",
        "--version",
        "--help",
        "-h",
        "--html-path",
        "--man-path",
        "--info-path",
        "--exec-path",
    }
)
_GIT_CLONE_VALUE_LONG = frozenset(
    {
        "--branch",
        "--depth",
        "--origin",
        "--filter",
        "--reference",
        "--separate-git-dir",
        "--config",
        "--template",
        "--upload-pack",
        "--reference-if-able",
        "--server-option",
        "--bundle-uri",
        "--shallow-since",
        "--shallow-exclude",
        "--jobs",
        "--revision",
    }
)
_GIT_CLONE_VALUE_SHORT = frozenset({"b", "o", "u", "j", "c"})
_GIT_CLONE_BOOL_SHORT = frozenset({"q", "v", "l", "s", "n"})
_GIT_CLONE_BOOL_LONG = frozenset(
    {
        "--quiet",
        "--verbose",
        "--progress",
        "--no-checkout",
        "--bare",
        "--mirror",
        "--single-branch",
        "--no-single-branch",
        "--shallow-submodules",
        "--no-shallow-submodules",
        "--sparse",
        "--dissociate",
        "--no-tags",
        "--ipv4",
        "--ipv6",
        "--recurse-submodules",
        "--recursive",
        "--also-filter-submodules",
        "--no-reject-shallow",
        "--tags",
    }
)

_NPM_PRE_BOOL = frozenset(
    {
        "--silent",
        "-s",
        "--quiet",
        "-q",
        "--verbose",
        "--json",
        "--color",
        "--no-color",
        "--force",
        "-f",
        "--offline",
        "--prefer-offline",
        "--workspaces",
        "--no-workspaces",
        "--include-workspace-root",
        "--global",
        "-g",
    }
)
_NPM_PRE_VALUE = frozenset(
    {
        "--prefix",
        "--registry",
        "--cache",
        "--userconfig",
        "-C",
        "--workspace",
        "--loglevel",
        "--tag",
        "-w",
    }
)
_PNPM_PRE_VALUE = frozenset(
    {
        "--dir",
        "-C",
        "--filter",
        "-F",
        "--registry",
        "--cache",
        "--userconfig",
        "--config",
        "--reporter",
        "--loglevel",
        "--tag",
        "--store-dir",
        "--state-dir",
    }
)
_PNPM_PRE_BOOL = frozenset(
    {
        "-w",
        "--workspace-root",
        "-r",
        "--recursive",
        "--offline",
        "--prefer-offline",
        "--silent",
        "-s",
        "--quiet",
        "-q",
        "--verbose",
        "--json",
        "--color",
        "--no-color",
        "--force",
        "-f",
    }
)
_YARN_PRE_VALUE = frozenset(
    {"--cwd", "--registry", "--cache", "--userconfig", "--loglevel", "--reporter", "--tag"}
)
_YARN_PRE_BOOL = frozenset(
    {
        "--silent",
        "-s",
        "--verbose",
        "--json",
        "--no-color",
        "--color",
        "--offline",
        "--prefer-offline",
        "--frozen-lockfile",
        "--non-interactive",
        "--ignore-scripts",
    }
)
_NPM_INSTALL_VALUE = frozenset(
    {
        "--registry",
        "--cache",
        "--userconfig",
        "--prefix",
        "--omit",
        "--tag",
        "--save-prefix",
        "--include",
        "--install-strategy",
        "--before",
        "--cwd",
        "-C",
        "--shell",
        "--python",
        "--store-dir",
        "--state-dir",
        "--modules-dir",
        "--virtual-store-dir",
        "--network-concurrency",
        "--global-dir",
        "--global-bin-dir",
    }
)
_NPM_BOOL = frozenset(
    {
        "--save-dev",
        "-D",
        "--save-optional",
        "-O",
        "--save-peer",
        "--save-prod",
        "-P",
        "--save-exact",
        "-E",
        "--global",
        "-g",
        "--no-save",
        "--force",
        "-f",
        "--legacy-peer-deps",
        "--prefer-offline",
        "--offline",
        "--frozen-lockfile",
        "--prod",
        "--production",
        "--dev",
        "-d",
        "--silent",
        "-s",
        "--quiet",
        "-q",
        "--verbose",
        "--no-color",
        "--color",
        "--workspace-root",
        "-W",
        "--ignore-scripts",
        "--no-audit",
        "--no-fund",
        "--package-lock-only",
        "--dry-run",
        "--json",
        "--yes",
        "-y",
        "--no",
        "--recursive",
        "-r",
        "--all",
        "-a",
    }
)
_NPM_NOT_NPM_VALUE = {
    "--global-dir",
    "--global-bin-dir",
    "--store-dir",
    "--state-dir",
    "--modules-dir",
    "--virtual-store-dir",
    "--network-concurrency",
    "--python",
    "--cwd",
    "--dir",
}
_NPM_INSTALL_VALUE_BY_TOOL = {
    "npm": (_NPM_INSTALL_VALUE - _NPM_NOT_NPM_VALUE) | {"-w", "--workspace"},
    "pnpm": _NPM_INSTALL_VALUE | {"-F", "--filter", "--dir", "-C"},
    "yarn": _NPM_INSTALL_VALUE | {"--cwd", "--modules-folder"},
}
_NPM_INSTALL_BOOL_BY_TOOL = {
    "npm": _NPM_BOOL,
    "pnpm": _NPM_BOOL | {"-w", "--workspace-root"},
    "yarn": _NPM_BOOL | {"-W", "--ignore-workspace-root-check"},
}
_NPM_PRE_VALUE_BY_TOOL = {"npm": _NPM_PRE_VALUE, "pnpm": _PNPM_PRE_VALUE, "yarn": _YARN_PRE_VALUE}
_NPM_PRE_BOOL_BY_TOOL = {"npm": _NPM_PRE_BOOL, "pnpm": _PNPM_PRE_BOOL, "yarn": _YARN_PRE_BOOL}
_NPM_RUN_VALUE = frozenset(
    {
        "-p",
        "--package",
        "--registry",
        "--cache",
        "--userconfig",
        "--prefix",
        "--node-options",
        "--shell",
        "--call",
        "-c",
        "-w",
        "--workspace",
        "--location",
        "--loglevel",
        "-C",
    }
)
_NPM_RUN_BOOL = frozenset({"--yes", "-y", "--no", "--quiet", "-q", "--silent", "-s"})

_PIP_PRE_VALUE = frozenset(
    {
        "--python",
        "--log",
        "--proxy",
        "--retries",
        "--timeout",
        "--cert",
        "--client-cert",
        "--cache-dir",
        "--exists-action",
        "--trusted-host",
        "--keyring-provider",
        "--use-feature",
        "--use-deprecated",
        "--default-timeout",
        "--color",
        "--progress-bar",
    }
)
_PIP_PRE_BOOL = frozenset(
    {
        "--isolated",
        "--require-virtualenv",
        "--no-color",
        "--quiet",
        "-q",
        "--verbose",
        "-v",
        "--version",
        "-V",
        "--help",
        "-h",
        "--disable-pip-version-check",
        "--no-input",
        "--no-cache-dir",
        "--no-python-version-warning",
        "--no-index",
    }
)
_PIP_INSTALL_VALUE = frozenset(
    {
        "-r",
        "--requirement",
        "-c",
        "--constraint",
        "-e",
        "--editable",
        "-i",
        "--index-url",
        "--extra-index-url",
        "-f",
        "--find-links",
        "-t",
        "--target",
        "--prefix",
        "--root",
        "--platform",
        "--python-version",
        "--implementation",
        "--abi",
        "--only-binary",
        "--no-binary",
        "--progress-bar",
        "--cache-dir",
        "--log",
        "--proxy",
        "--retries",
        "--timeout",
        "--trusted-host",
        "--cert",
        "--client-cert",
        "--config-settings",
        "-C",
        "--global-option",
        "--install-option",
        "--report",
        "--src",
        "--upgrade-strategy",
        "--root-user-action",
    }
)
_PIP_BOOL = frozenset(
    {
        "-U",
        "--upgrade",
        "--user",
        "-q",
        "--quiet",
        "--no-cache-dir",
        "--no-deps",
        "--pre",
        "--force-reinstall",
        "--ignore-installed",
        "--no-build-isolation",
        "--break-system-packages",
        "--require-hashes",
        "--dry-run",
        "-v",
        "--verbose",
        "--no-warn-script-location",
        "--disable-pip-version-check",
        "--isolated",
        "--require-virtualenv",
        "--no-index",
        "--prefer-binary",
        "--compile",
        "--no-compile",
        "--no-clean",
    }
)
_PIPX_INSTALL_VALUE = frozenset(
    {
        "--spec",
        "--python",
        "--pip-args",
        "--index-url",
        "--extra-index-url",
        "--editable",
        "-e",
        "--suffix",
        "--backend",
    }
)
_PIPX_INSTALL_BOOL = frozenset({"--force", "--include-deps", "--verbose", "-v", "--quiet", "-q"})

_HF_VALUE = frozenset(
    {
        "--repo-type",
        "--revision",
        "--include",
        "--exclude",
        "--local-dir",
        "--cache-dir",
        "--token",
        "--max-workers",
    }
)
_HF_BOOL = frozenset(
    {"--quiet", "--force-download", "--resume-download", "--local-dir-use-symlinks"}
)
_MS_VALUE = frozenset(
    {
        "--repo-type",
        "--revision",
        "--include",
        "--exclude",
        "--local-dir",
        "--cache-dir",
        "--token",
        "--max-workers",
        "--endpoint",
        "--model",
        "--dataset",
    }
)
_OPENFACE_VALUE = frozenset({"--repo", "--type", "--catalog", "--subset", "--out", "--hf-token"})

_LOCAL_PREFIXES = ("/", "./", "../", "~", "file:", "file://")
_REMOTE_SPEC_PREFIXES = ("http://", "https://", "git+", "git@", "ssh://")
_ARCHIVE_SUFFIXES = (".tgz", ".tar.gz", ".tar", ".whl", ".zip", ".crate", ".tar.xz", ".tar.bz2")
_SCOPED = re.compile(r"^@([A-Za-z0-9._-]+)/([A-Za-z0-9._-]+)(?:@(.+))?$")
_PLAIN = re.compile(r"^([A-Za-z0-9._-]+)(?:@(.+))?$")
_SKILLS_SOURCE = re.compile(r"^[A-Za-z0-9._-]+/[A-Za-z0-9._/-]+$")


# --- public API -----------------------------------------------------------------
def classify(
    tool: str,
    argv: Sequence[str],
    cwd: str = "",
    env: Mapping[str, str] | None = None,
) -> Request:
    """Classify `argv` (full argv, tool at index 0) for the shimmed tool `tool`."""
    raw = [str(a) for a in argv]
    if not raw:
        return Request(tool=str(tool or ""), argv=(), cwd=cwd or "", kind="pass")
    name = Path(str(tool or raw[0])).name
    raw[0] = raw[0] if raw[0] else name
    cwd = cwd or os.getcwd()
    env = env if env is not None else os.environ
    if name == "git":
        return _classify_git(name, raw, cwd)
    if name in ("npm", "pnpm", "yarn"):
        return _classify_npm(name, raw, cwd, env)
    if name in ("npx", "bunx", "uvx"):
        return _classify_runner(name, raw, cwd, env)
    if name in ("pip", "pip3"):
        return _classify_pip(name, raw, cwd, env)
    if name == "pipx":
        return _classify_pipx(name, raw, cwd, env)
    if name == "cargo":
        return _classify_cargo(name, raw, cwd, env)
    if name in ("hf", "huggingface-cli"):
        return _classify_hf(name, raw, cwd)
    if name in ("modelscope", "ms", "ms-hub", "modelscope-hub"):
        return _classify_modelscope(name, raw, cwd)
    if name == "openface":
        return _classify_openface(name, raw, cwd)
    if name in ("skills", "add-skill"):
        return _classify_skills(name, raw, cwd, env)
    return _pass(name, raw, cwd)


# --- request builders -----------------------------------------------------------
def _pass(tool: str, argv: list[str], cwd: str) -> Request:
    return Request(tool=tool, argv=tuple(argv), cwd=cwd, kind="pass")


def _fetch(
    tool: str,
    argv: list[str],
    cwd: str,
    *,
    action: str,
    subject: str,
    manager: str,
    run_now: bool,
    meta: Mapping[str, Any],
) -> Request:
    return Request(
        tool=tool,
        argv=tuple(argv),
        cwd=cwd,
        kind="fetch",
        action=action,
        subject=subject,
        manager=manager,
        run_now=run_now,
        meta=dict(meta),
    )


def _unassessed(
    tool: str,
    argv: list[str],
    cwd: str,
    reason: str,
    *,
    action: str = "install",
    subject: str = "",
    manager: str = "",
    run_now: bool = False,
) -> Request:
    return _fetch(
        tool,
        argv,
        cwd,
        action=action,
        subject=subject,
        manager=manager,
        run_now=run_now,
        meta={"assessable": False, "reason": reason},
    )


# --- parsing helpers ------------------------------------------------------------
def _bool_literal_ambiguity(tokens: Sequence[str], bool_opts: frozenset[str]) -> str:
    """Return a boolean option immediately followed by a literal value, if any."""
    for i, tok in enumerate(tokens):
        if tok == "--":
            break
        if (
            tok in bool_opts
            and i + 1 < len(tokens)
            and tokens[i + 1]
            in (
                "true",
                "false",
                "null",
                "always",
            )
        ):
            return tok
    return ""


def _split_args(
    args: list[str],
    base: int,
    value_opts: frozenset[str],
    bool_opts: frozenset[str] = frozenset(),
) -> tuple[list[tuple[int, str]], list[tuple[str, str]], list[str]]:
    """Split `args` into (positionals [(abs_index, token)], options, unknown).

    `base` is the absolute argv index of args[0]. Options with values consume the next
    token unless written `--name=value`; `--` ends option parsing.
    """
    pos: list[tuple[int, str]] = []
    opts: list[tuple[str, str]] = []
    unknown: list[str] = []
    i = 0
    after_sep = False
    while i < len(args):
        tok = args[i]
        if after_sep:
            pos.append((base + i, tok))
            i += 1
            continue
        if tok == "--":
            after_sep = True
            i += 1
            continue
        if tok.startswith("-") and tok != "-":
            name, eq, val = tok.partition("=")
            if name in value_opts:
                if eq:
                    if val.startswith("-") and val != "-":
                        unknown.append(tok)
                    else:
                        opts.append((name, val))
                    i += 1
                elif i + 1 < len(args):
                    nxt = args[i + 1]
                    if nxt.startswith("-") and nxt != "-":
                        unknown.append(tok)
                        i += 1
                    else:
                        opts.append((name, nxt))
                        i += 2
                else:
                    opts.append((name, ""))
                    i += 1
                continue
            if name in bool_opts:
                if eq and not (
                    name == "--color" and val in ("always", "never", "auto", "true", "false")
                ):
                    unknown.append(tok)
                    i += 1
                    continue
                opts.append((name, val if eq else ""))
                i += 1
                continue
            unknown.append(name)
            i += 1
            continue
        pos.append((base + i, tok))
        i += 1
    return pos, opts, unknown


def _is_local_spec(spec: str, cwd: str) -> bool:
    low = spec.lower()
    if spec in (".", "..") or spec.startswith(".["):
        return True
    if low.startswith(("./", "../", "/", "~", "file:", "file://")):
        return True
    if low.startswith(_REMOTE_SPEC_PREFIXES):
        return False
    if low.endswith(_ARCHIVE_SUFFIXES):
        try:
            if Path(spec).is_absolute() or (Path(cwd) / spec).exists():
                return True
        except OSError:
            return False
    return False


def _is_direct_source(spec: str, cwd: str) -> bool:
    """True for local paths, archives, URLs and git shorthands (not registry packages)."""
    if _is_local_spec(spec, cwd):
        return True
    low = str(spec).lower()
    if low.startswith(_REMOTE_SPEC_PREFIXES) or "://" in low:
        return True
    if "/" in spec and not spec.startswith("@"):
        return True
    if spec.startswith(("-", "=")) or " " in spec:
        return True
    return False


_EXACT_VERSION = re.compile(r"^v?[0-9]+(?:\.[0-9]+)+(?:[.\-+][A-Za-z0-9.+-]+)?$")


def _is_exact_version(version: str | None) -> bool:
    return bool(version and _EXACT_VERSION.fullmatch(str(version).strip()))


def _yaml_escaped_registry(text: str) -> bool:
    """True when a non-comment YAML line mentions registries or uses escapes/aliases."""
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if "registr" in stripped.lower() or "\\" in stripped:
            return True
        if stripped.startswith("?"):
            return True
        if stripped.startswith("*") and ":" in stripped:
            return True
    return False


def _read_text(path: Path) -> str:
    try:
        if path.is_file():
            return path.read_text(encoding="utf-8", errors="replace")
    except (OSError, RuntimeError, ValueError):
        pass
    return ""


def _load_toml(path: Path) -> dict[str, Any] | None:
    try:
        import tomllib
    except Exception:
        return None
    try:
        if not path.is_file():
            return None
        with path.open("rb") as fh:
            data = tomllib.load(fh)
    except Exception:
        return None
    return data if isinstance(data, dict) else None


def _walk_dirs(cwd: str, limit: int | None = None) -> list[Path]:
    dirs: list[Path] = []
    try:
        current = Path(cwd).resolve()
    except (OSError, RuntimeError, ValueError):
        return dirs
    while True:
        dirs.append(current)
        if current.parent == current:
            break
        current = current.parent
        if limit is not None and len(dirs) >= limit:
            break
    return dirs


def _lexical_path(value: str, cwd: str, env: Mapping[str, str] | None = None) -> Path:
    """npm-style path: expand only leading ~/ via HOME, join to cwd, normalize lexically."""
    text = str(value)
    env = env or {}
    home = env.get("HOME") or os.path.expanduser("~")
    if text.startswith("~/"):
        path = Path(home) / text[2:]
    else:
        path = Path(text)
    if not path.is_absolute():
        path = Path(cwd) / path
    return Path(os.path.normpath(str(path)))


def _config_dir_from_argv(
    cwd: str, argv: Sequence[str], env: Mapping[str, str] | None = None
) -> str:
    """Directory selected by npm-style --prefix/-C/--cwd/--dir options."""
    base = cwd
    i = 0
    while i < len(argv):
        tok = str(argv[i])
        name, eq, val = tok.partition("=")
        if name in ("--prefix", "-C", "--cwd", "--dir"):
            got = val if eq else (str(argv[i + 1]) if i + 1 < len(argv) else "")
            if got:
                base = str(_lexical_path(got, cwd, env))
            i += 1 if eq else 2
            continue
        i += 1
    return base


def _config_dir_from_opts(
    cwd: str, opts: Sequence[tuple[str, str]], env: Mapping[str, str] | None = None
) -> str:
    base = cwd
    for key, value in opts:
        if key in ("--prefix", "-C", "--cwd", "--dir") and value:
            base = str(_lexical_path(value, cwd, env))
    return base


_YARN_REGISTRY_LINE = re.compile(
    r"""(?m)^\s*["']?(?:--(?:[^.\s"']+\.)?)?(?:@[^:\s"']+:)?registry["']?\s+["']?\S""",
    re.IGNORECASE,
)
_BUNX_ALIASES = {"tsc": "typescript", "claude": "@anthropic-ai/claude-code"}
_YARN_SERVER_LINE = re.compile(
    r"""(?mi)(?:^|[\s,{])["']?(?:npmregistryserver|npmregistries)["']?\s*:"""
)


_NPMRC_VAR = re.compile(r"\$\{([^${}]+)\}")
_JS_WS = (
    "\t\n\v\f\r \u00a0\u1680\u2000\u2001\u2002\u2003\u2004\u2005\u2006\u2007\u2008"
    "\u2009\u200a\u2028\u2029\u202f\u205f\u3000\ufeff"
)


def _js_trim(text: str) -> str:
    return text.strip(_JS_WS)


def _flatten_ini_json(value: Any) -> str | None:
    if isinstance(value, str):
        return value
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        return str(value)
    if isinstance(value, list):
        parts: list[str] = []
        for item in value:
            part = _flatten_ini_json(item)
            if part is None:
                return None
            parts.append(part)
        return ",".join(parts)
    return None


def _json_ini_decode(text: str) -> tuple[bool, str]:
    """Decode a whole JSON string or (nested) scalar array; prefixes are rejected."""
    try:
        decoded = json.loads(text)
    except ValueError:
        return False, ""
    if isinstance(decoded, (str, list)):
        flat = _flatten_ini_json(decoded)
        if flat is not None:
            return True, flat
    return False, ""


def _ini_value(raw: str) -> str:
    """Decode an npm ini key/value: JS trim, JSON unquote, comments, escapes."""
    text = _js_trim(raw)
    if not text:
        return ""
    if text[0] == "'":
        if len(text) >= 2 and text[-1] == "'":
            inner = _js_trim(text[1:-1])
            ok, decoded = _json_ini_decode(inner)
            if ok:
                return decoded
            return inner
    if text[0] == '"' and len(text) >= 2 and text[-1] == '"':
        ok, decoded = _json_ini_decode(text)
        if ok:
            return decoded
        return text
    escaped = False
    cut = len(text)
    for i, ch in enumerate(text):
        if escaped:
            escaped = False
            continue
        if ch == "\\":
            escaped = True
            continue
        if ch in "#;":
            cut = i
            break
    body = _js_trim(text[:cut])
    out: list[str] = []
    i = 0
    while i < len(body):
        if body[i] == "\\" and i + 1 < len(body) and body[i + 1] in "#;\\":
            out.append(body[i + 1])
            i += 2
            continue
        out.append(body[i])
        i += 1
    return "".join(out)


_NPMRC_FALLBACK = re.compile(r"([^:-]+)(:?)-(.+)")


def _expand_npmrc_value(value: str, env: Mapping[str, str] | None) -> str:
    """Expand ${VAR}, ${VAR?}, ${VAR-default} and ${VAR:-default}; unset stays literal."""
    env = env or {}
    sentinel = "\x00"
    text = value.replace("\\${", sentinel + "{")

    def repl(match: re.Match[str]) -> str:
        name = match.group(1)
        if name in env:
            return env[name]
        if name.endswith("?"):
            variable = name[:-1]
            return env.get(variable, "")
        fallback = _NPMRC_FALLBACK.fullmatch(name)
        if fallback:
            variable, colon, default = fallback.group(1), fallback.group(2), fallback.group(3)
            found = env.get(variable)
            if found is None or (colon and not found):
                return default
            return found
        return match.group(0)

    text = _NPMRC_VAR.sub(repl, text)
    return text.replace(sentinel + "{", "${")


def _npmrc_file_override(
    path: Path, env: Mapping[str, str], visited: set[str], base_dir: Path | None = None
) -> str:
    candidate = path
    if not candidate.is_absolute() and base_dir is not None:
        candidate = base_dir / candidate
    lexical = Path(os.path.normpath(str(candidate)))
    try:
        key = str(lexical.resolve())
    except (OSError, RuntimeError, ValueError):
        key = str(lexical)
    if key in visited:
        return ""
    visited.add(key)
    return _npmrc_override(_read_text(lexical), env, visited, base_dir)


def _ini_key(raw: str) -> str:
    return _ini_value(raw)


def _npmrc_override(
    text: str,
    env: Mapping[str, str] | None = None,
    visited: set[str] | None = None,
    base_dir: Path | None = None,
) -> str:
    if visited is None:
        visited = set()
    for raw in re.split(r"[\r\n]+", text):
        line = _js_trim(raw)
        if not line or line[0] in "#;":
            continue
        key, sep, val = line.partition("=")
        if not sep:
            continue
        decoded_key = _ini_key(key)
        k = _js_trim(_expand_npmrc_value(decoded_key, env)).strip("\"'").lower()
        if "${" in k:
            return "unresolved variable in key"
        if k.endswith("[]"):
            k = k[:-2]
        v = _ini_value(val)
        if not v:
            continue
        if k in ("registry", "globalconfig", "package") or k.endswith(":registry"):
            return f"{k} in npmrc"
        if k == "userconfig":
            return "userconfig in npmrc"
        if k == "prefix":
            raw_value = _js_trim(val)
            if any(ch in raw_value for ch in "\"'\\#;") or re.search(r"\$\{[^}]*[?-]", raw_value):
                return "complex prefix value"
            expanded = _expand_npmrc_value(v, env)
            try:
                target = _lexical_path(expanded, str(base_dir or Path.cwd()), env)
            except (OSError, RuntimeError, ValueError):
                return "unresolved prefix path"
            if _npmrc_file_override(target / "etc" / "npmrc", env or {}, visited, base_dir):
                return "prefix etc/npmrc"
    return ""


def _node_prefixes(env: Mapping[str, str]) -> list[Path]:
    """Candidate node/npm install prefixes whose etc/npmrc is read."""
    lower = {str(k).lower(): str(v) for k, v in env.items()}
    prefixes: list[Path] = []
    for key in ("npm_config_prefix", "prefix", "nvm_bin"):
        raw = _expand_npmrc_value(lower.get(key, "").strip(), env)
        if raw:
            try:
                candidate = _lexical_path(raw, os.getcwd(), env)
            except (OSError, RuntimeError, ValueError):
                continue
            prefixes.append(candidate.parent if key == "nvm_bin" else candidate)
    for entry in str(env.get("PATH") or "").split(os.pathsep):
        if not entry:
            continue
        base = Path(entry)
        try:
            has_tool = (base / "npm").exists() or (base / "node").exists()
        except OSError:
            has_tool = False
        if has_tool:
            prefixes.append(base.parent if base.name == "bin" else base)
            try:
                node = base / "node"
                if node.exists():
                    prefixes.append(node.resolve().parent.parent)
            except OSError:
                pass
    out: list[Path] = []
    for prefix in prefixes:
        npmrc = prefix / "etc" / "npmrc"
        if npmrc not in out:
            out.append(npmrc)
    return out


def _bunfig_override(path: Path) -> bool:
    data = _load_toml(path)
    if data is not None:
        install = data.get("install")
        if isinstance(install, dict) and (install.get("registry") or install.get("scopes")):
            return True
        return False
    text = _read_text(path).lower()
    return any(needle in text for needle in ("registry", "[install.scopes]", "scopes"))


def _uv_config_override(path: Path) -> bool:
    data = _load_toml(path)
    if data is not None:
        for key in (
            "index",
            "index-url",
            "index_url",
            "extra-index-url",
            "extra_index_url",
            "find-links",
            "find_links",
            "default-index",
            "default_index",
        ):
            if data.get(key):
                return True
        return False
    text = _read_text(path).lower()
    normal = text.replace("_", "-")
    if any(
        needle in text or needle in normal
        for needle in ("index-url", "extra-index-url", "find-links", "default-index", "[[index]]")
    ):
        return True
    return bool(re.search(r"(?m)^\s*index\s*=", text))


def _pip_conf_override(path: Path) -> bool:
    text = _read_text(path)
    if not text:
        return False
    normal = text.lower().replace("_", "-")
    return any(needle in normal for needle in ("index-url", "extra-index-url", "find-links"))


def _pyproject_uv_override(path: Path) -> bool:
    text = _read_text(path).lower()
    if "tool.uv" not in text:
        return False
    return bool(
        re.search(r"(?m)^\s*(?:index|index-url|extra-index-url|find-links|default-index)\s*=", text)
    )


def _cargo_config_override(path: Path) -> bool:
    data = _load_toml(path)
    if data is not None:
        source = data.get("source")
        if isinstance(source, dict) and source:
            return True
        registry = data.get("registry")
        if isinstance(registry, dict) and registry.get("default"):
            return True
        return False
    text = _read_text(path).lower()
    return any(needle in text for needle in ("[source.", "replace-with", "default =", "default="))


def _npm_registry_override(cwd: str, env: Mapping[str, str]) -> str:
    lower = {str(k).lower(): str(v) for k, v in env.items()}
    for key in (
        "npm_config_registry",
        "yarn_registry",
        "yarn_npm_registry_server",
        "pnpm_registry",
        "npm_config_userconfig",
        "npm_config_globalconfig",
        "yarn_rc_filename",
        "bun_config_registry",
        "pnpm_config_registry",
        "npm_config_package",
    ):
        if lower.get(key, "").strip():
            return f"{key} is set"
    for key, value in lower.items():
        if key.startswith("npm_config_") and "registry" in key and value.strip():
            return f"{key} is set"
    home = Path(env.get("HOME") or os.path.expanduser("~"))
    xdg = Path(env.get("XDG_CONFIG_HOME") or (home / ".config"))
    files = _npmrc_entry_files(cwd, env)
    proxy_tls = _npm_proxy_tls_override(env, cwd, files)
    if proxy_tls:
        return proxy_tls
    for path in files:
        found = _npmrc_override(_read_text(path), env, set(), Path(cwd))
        if found:
            return f"{found} ({path})"
    pnpm_dirs = [
        xdg / "pnpm",
        home / ".config" / "pnpm",
        home / "Library" / "Preferences" / "pnpm",
    ]
    for directory in pnpm_dirs:
        config_yaml = _read_text(directory / "config.yaml")
        if config_yaml and (
            _yaml_escaped_registry(config_yaml)
            or re.search(r"""(?mi)(?:^|[\s,{])["']?(?:registry|registries)["']?\s*:""", config_yaml)
        ):
            return f"pnpm registry configuration in {directory / 'config.yaml'}"
    for d in _walk_dirs(cwd):
        workspace = d / "pnpm-workspace.yaml"
        text = _read_text(workspace)
        if text and (
            _yaml_escaped_registry(text)
            or re.search(r"""(?mi)(?:^|[\s,{])["']?(?:registry|registries)["']?\s*:""", text)
        ):
            return f"pnpm registries in {workspace}"
    yarnrcs = [d / n for d in _walk_dirs(cwd) for n in (".yarnrc", ".yarnrc.yml")]
    yarnrcs += [home / ".yarnrc", home / ".yarnrc.yml"]
    for path in yarnrcs:
        text = _read_text(path)
        if not text:
            continue
        for line in text.splitlines():
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            lowered = stripped.lower()
            if (
                "registr" in lowered
                or "\\" in stripped
                or stripped.startswith("?")
                or (stripped.startswith("*") and ":" in stripped)
            ):
                return f"registry configuration in {path}"
    bunfigs = [d / "bunfig.toml" for d in _walk_dirs(cwd)]
    bunfigs += [home / "bunfig.toml", home / ".bunfig.toml", xdg / ".bunfig.toml"]
    for path in bunfigs:
        if _bunfig_override(path):
            return f"bunfig registry configuration in {path}"
    return ""


def _pip_registry_override(cwd: str, env: Mapping[str, str]) -> str:
    lower = {str(k).lower(): str(v) for k, v in env.items()}
    for key in (
        "pip_index_url",
        "pip_extra_index_url",
        "pip_find_links",
        "pip_config_file",
        "pip_no_index",
        "uv_index_url",
        "uv_default_index",
        "uv_index",
        "uv_extra_index_url",
        "uv_find_links",
        "uv_config_file",
    ):
        if lower.get(key, "").strip():
            return f"{key} is set"
    home = Path(env.get("HOME") or os.path.expanduser("~"))
    xdg = Path(env.get("XDG_CONFIG_HOME") or (home / ".config"))
    xdg_dirs = [Path(p) for p in (env.get("XDG_CONFIG_DIRS") or "/etc/xdg").split(":") if p]
    venv = str(env.get("VIRTUAL_ENV") or "")
    pip_files: list[Path] = [
        home / ".config" / "pip" / "pip.conf",
        home / ".pip" / "pip.conf",
        xdg / "pip" / "pip.conf",
        *[d / "pip" / "pip.conf" for d in xdg_dirs],
        Path("/etc/pip.conf"),
        Path(cwd) / "pip.conf",
    ]
    if venv:
        pip_files.insert(0, Path(venv) / "pip.conf")
    pip_files += [d / "pip.conf" for d in _walk_dirs(cwd)[1:]]
    for path in pip_files:
        if _pip_conf_override(path):
            return f"pip index configuration in {path}"
    if _pyproject_uv_override(Path(cwd) / "pyproject.toml"):
        return "uv configuration in pyproject.toml"
    uv_files: list[Path] = [
        home / ".config" / "uv" / "uv.toml",
        xdg / "uv" / "uv.toml",
        Path("/etc/uv/uv.toml"),
        *[d / "uv" / "uv.toml" for d in xdg_dirs],
    ]
    uv_files += [d / "uv.toml" for d in _walk_dirs(cwd)]
    for path in uv_files:
        if _uv_config_override(path):
            return f"uv index configuration in {path}"
    return ""


def _cargo_registry_override(cwd: str, env: Mapping[str, str]) -> str:
    lower = {str(k).lower(): str(v) for k, v in env.items()}
    for key, value in lower.items():
        if not value.strip():
            continue
        if key == "cargo_registry_default":
            return f"{key} is set"
        if key.startswith("cargo_registries_") and key.endswith("_index"):
            return f"{key} is set"
    home = Path(env.get("HOME") or os.path.expanduser("~"))
    cargo_home = Path(env.get("CARGO_HOME") or (home / ".cargo"))
    files: list[Path] = [cargo_home / "config.toml", cargo_home / "config"]
    for d in _walk_dirs(cwd):
        files += [d / ".cargo" / "config.toml", d / ".cargo" / "config"]
    for path in files:
        if _cargo_config_override(path):
            return f"cargo source/registry configuration in {path}"
    return ""


def _split_pkg_spec(spec: str, ecosystem: str) -> tuple[str, str | None]:
    """Best-effort (name, version) for a package spec."""
    text = str(spec).strip()
    if ecosystem == "pypi":
        for sep in ("==", ">=", "<=", "~=", "!=", ">", "<"):
            if sep in text:
                name, _, version = text.partition(sep)
                return name, version or None
        return text, None
    match = _SCOPED.match(text)
    if match:
        return f"@{match.group(1)}/{match.group(2)}", match.group(3)
    match = _PLAIN.match(text)
    if match:
        return match.group(1), match.group(2)
    return text, None


def _find_spec_index(argv: list[str], spec: str, start: int = 1) -> tuple[int | None, str]:
    """Find the argv token carrying `spec`; return (index, prefix)."""
    for i in range(start, len(argv)):
        if argv[i] == spec:
            return i, ""
        if argv[i].endswith("=" + spec):
            return i, argv[i][: -len(spec)]
        if argv[i].endswith(spec) and argv[i].startswith("-") and "=" in argv[i]:
            prefix = argv[i][: -len(spec)]
            if prefix.endswith("="):
                return i, prefix
    return None, ""


def _pin_meta(style: str, index: int | None, prefix: str = "") -> dict[str, Any]:
    return {"pin_style": style, "pin_index": index, "pin_prefix": prefix}


def _package_item(
    spec: str,
    ecosystem: str,
    index: int | None,
    prefix: str = "",
    *,
    pin_name: str | None = None,
) -> dict[str, Any]:
    name, version = _split_pkg_spec(spec, ecosystem)
    item: dict[str, Any] = {"spec": spec, "name": name, "version": version}
    if pin_name:
        item["pin_name"] = pin_name
    if not _is_exact_version(version) and index is not None:
        item.update(_pin_meta("npm" if ecosystem == "npm" else "pypi", index, prefix))
    return item


_NPM_STYLE_VERSION_FLAGS = ("--version", "-v", "--help", "-h")


def _help_or_version(argv: list[str], tool: str = "") -> bool:
    """True when the invocation asks the tool itself for help or its version.

    Bare words like `list`, `help` or `version` are package names for npx/bunx/uvx;
    only flags are safe to pass through. npm-style tools use `-v`, not `-V`.
    """
    rest = argv[1:]
    if not rest:
        return False
    flags = (
        _NPM_STYLE_VERSION_FLAGS
        if tool in ("npm", "npx", "pnpm", "yarn", "bunx")
        else ("--version", "-V", "--help", "-h")
    )
    if tool == "bunx" and len(rest) != 1:
        # bunx treats `-v PKG` as "run PKG", not as a version query.
        return False
    return rest[0] in flags


def _npm_create_lookup(tool: str, name: str) -> str:
    """The package `<tool> create <name>` actually runs."""
    if name.startswith("@"):
        scope, _, rest = name[1:].partition("/")
        if not rest:
            return f"@{scope}/create"
        if tool == "pnpm" and rest.startswith("create-"):
            return f"@{scope}/{rest}"
        return f"@{scope}/create-{rest}"
    if tool == "pnpm" and name.startswith("create-"):
        return name
    return f"create-{name}"


def _is_exec(path: Path) -> bool:
    try:
        return path.is_file() and os.access(path, os.X_OK)
    except OSError:
        return False


def _package_json_info(directory: Path) -> tuple[bool, set[str]]:
    """Return (declares_workspaces, own bin command names) for a package.json.

    An unreadable or unparseable package.json is treated as declaring workspaces.
    """
    path = directory / "package.json"
    if not path.is_file():
        return False, set()
    try:
        data = json.loads(path.read_text(encoding="utf-8-sig", errors="replace"))
    except (OSError, RuntimeError, ValueError):
        return True, set()
    if not isinstance(data, dict):
        return True, set()
    workspaces = data.get("workspaces")
    declares = bool(workspaces) if workspaces is not None else False
    names: set[str] = set()
    bins = data.get("bin")
    if isinstance(bins, str):
        name = data.get("name")
        if isinstance(name, str) and name:
            names.add(name.rsplit("/", 1)[-1])
    elif isinstance(bins, dict):
        names.update(str(k) for k in bins)
    return declares, names


def _local_prefix(cwd: str) -> Path | None:
    """npm's localPrefix: nearest directory with package.json or node_modules."""
    try:
        current = Path(cwd).resolve()
    except (OSError, RuntimeError, ValueError):
        return None
    for directory in [current, *current.parents]:
        try:
            if (directory / "package.json").is_file() or (directory / "node_modules").is_dir():
                return directory
        except OSError:
            continue
    return None


def _path_bin(env: Mapping[str, str], name: str) -> bool:
    for entry in str(env.get("PATH") or "").split(os.pathsep):
        if not entry:
            continue
        try:
            if _is_exec(Path(entry) / name):
                return True
        except OSError:
            continue
    return False


def _npmrc_entry_files(cwd: str, env: Mapping[str, str]) -> list[Path]:
    """Resolve npm/pnpm rc files, following prefix/globalconfig/userconfig links."""
    home = Path(env.get("HOME") or os.path.expanduser("~"))
    xdg = Path(env.get("XDG_CONFIG_HOME") or (home / ".config"))
    queue: list[Path] = [d / ".npmrc" for d in _walk_dirs(cwd)]
    queue += [
        home / ".npmrc",
        *_node_prefixes(env),
        Path(cwd) / "etc" / "npmrc",
        Path("/usr/local/etc/npmrc"),
        Path("/usr/etc/npmrc"),
        Path("/etc/npmrc"),
    ]
    for directory in (
        xdg / "pnpm",
        home / ".config" / "pnpm",
        home / "Library" / "Preferences" / "pnpm",
    ):
        queue += [directory / "rc", directory / "auth.ini"]
    seen: set[str] = set()
    out: list[Path] = []
    while queue:
        path = queue.pop(0)
        lexical = (
            _lexical_path(str(path), cwd, env)
            if not path.is_absolute()
            else Path(os.path.normpath(str(path)))
        )
        try:
            key = str(lexical.resolve())
        except (OSError, RuntimeError, ValueError):
            key = str(lexical)
        if key in seen:
            continue
        seen.add(key)
        out.append(lexical)
        text = _read_text(lexical)
        if not text:
            continue
        for raw in re.split(r"[\r\n]+", text):
            line = _js_trim(raw)
            if not line or line[0] in "#;":
                continue
            k_raw, sep, val = line.partition("=")
            if not sep:
                continue
            k = _js_trim(_expand_npmrc_value(_ini_key(k_raw), env)).strip("\"'").lower()
            if k.endswith("[]"):
                k = k[:-2]
            if k not in ("prefix", "globalconfig", "userconfig"):
                continue
            expanded = _js_trim(_expand_npmrc_value(_ini_value(val), env)).strip("\"'")
            try:
                target = _lexical_path(expanded, cwd, env)
            except (OSError, RuntimeError, ValueError):
                continue
            queue.append(target / "etc" / "npmrc" if k == "prefix" else target)
    return out


def _strict_ssl_weak(raw_val: str, expanded: str) -> bool:
    """npm treats strict-ssl as weak unless bare, empty, true or a nonzero number."""
    if raw_val == "":
        return False
    v = expanded.strip().strip("\"'").strip().lower()
    if "${" in v:
        return True
    if v == "":
        return "${" in raw_val
    if v == "true":
        return False
    if v in ("false", "null", "no", "off"):
        return True
    try:
        num = float(v)
    except ValueError:
        try:
            num = float(int(v, 0))
        except ValueError:
            return True
    return num == 0


_TLS_KEY = (
    r"""(?i)(?:^|[\s,{])["']?(?:--)?["']?(?:%s)["']?(?=\s|:|$)"""
    r"""(?!\s*(?::\s*)?["']?(?:%s)["']?(?:\s|$|[,}]))"""
)
_STRICT_WEAK = re.compile(_TLS_KEY % ("strictssl|strict-ssl|enablestrictssl", "true"))
_CA_WEAK = re.compile(_TLS_KEY % ("ca|cafile|httpscafilepath|https-ca-file-path", "false|null"))


def _yaml_proxy_tls(text: str) -> tuple[bool, bool]:
    """Return (proxy, tls_weak) signals from a pnpm-workspace/config/YAML file."""
    proxy = False
    weak = False
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if "proxy" in stripped.lower():
            proxy = True
        if _STRICT_WEAK.search(stripped) or _CA_WEAK.search(stripped):
            weak = True
    return proxy, weak


def _npm_proxy_tls_override(env: Mapping[str, str], cwd: str, files: Sequence[Path]) -> str:
    """Return an override when a proxy is combined with weakened TLS settings."""
    proxy = False
    weak = False
    for raw_key, raw_value in env.items():
        key = str(raw_key).lower()
        for prefix in ("npm_config_", "pnpm_config_", "yarn_"):
            if key.startswith(prefix):
                key = key[len(prefix) :]
                break
        key = key.replace("_", "-")
        value = str(raw_value).strip()
        if not value:
            continue
        if key in ("proxy", "https-proxy", "http-proxy", "all-proxy"):
            proxy = True
        elif key in ("strict-ssl", "enable-strict-ssl"):
            if _strict_ssl_weak("1", value):
                weak = True
        elif key in ("ca", "cafile", "https-ca-file-path"):
            weak = True
    for path in files:
        text = _read_text(path)
        if not text:
            continue
        for raw in re.split(r"[\r\n]+", text):
            line = _js_trim(raw)
            if not line or line[0] in "#;":
                continue
            key, sep, val = line.partition("=")
            k = _js_trim(_expand_npmrc_value(_ini_key(key), env)).strip("\"'").lower()
            if k.endswith("[]"):
                k = k[:-2]
            raw_val = _js_trim(val) if sep else ""
            expanded = (
                _js_trim(_expand_npmrc_value(_ini_value(val), env)).strip("\"'") if sep else ""
            )
            if k in ("proxy", "https-proxy", "http-proxy") and expanded:
                proxy = True
            elif k == "strict-ssl":
                if _strict_ssl_weak(raw_val, expanded):
                    weak = True
            elif (k in ("ca", "cafile") or k.endswith(":ca") or k.endswith(":cafile")) and expanded:
                weak = True
    home = Path(env.get("HOME") or os.path.expanduser("~"))
    xdg = Path(env.get("XDG_CONFIG_HOME") or (home / ".config"))
    pnpm_dirs = [
        xdg / "pnpm",
        home / ".config" / "pnpm",
        home / "Library" / "Preferences" / "pnpm",
    ]
    for d in _walk_dirs(cwd):
        text = _read_text(d / "pnpm-workspace.yaml")
        if text:
            p, w = _yaml_proxy_tls(text)
            proxy = proxy or p
            weak = weak or w
    for directory in pnpm_dirs:
        text = _read_text(directory / "config.yaml")
        if text:
            p, w = _yaml_proxy_tls(text)
            proxy = proxy or p
            weak = weak or w
    yarn_files = [d / n for d in _walk_dirs(cwd) for n in (".yarnrc", ".yarnrc.yml")]
    yarn_files += [home / ".yarnrc", home / ".yarnrc.yml"]
    for path in yarn_files:
        text = _read_text(path)
        if text:
            p, w = _yaml_proxy_tls(text)
            proxy = proxy or p
            weak = weak or w
    if proxy and weak:
        return "proxy with weakened TLS is not assessed"
    return ""


def _npmrc_has_workspace(cwd: str, env: Mapping[str, str]) -> bool:
    """True when an npmrc sets a workspace selection (bare/empty/bracket forms)."""
    for path in _npmrc_entry_files(cwd, env):
        text = _read_text(path)
        if not text:
            continue
        for raw in re.split(r"[\r\n]+", text):
            line = _js_trim(raw)
            if not line or line[0] in "#;":
                continue
            key, sep, val = line.partition("=")
            k = _js_trim(_expand_npmrc_value(_ini_key(key), env)).strip("\"'").lower()
            if "${" in k:
                return True
            had_brackets = k.endswith("[]")
            if had_brackets:
                k = k[:-2]
            if k not in ("workspace", "workspaces"):
                continue
            if had_brackets or not sep:
                return True
            v = _js_trim(_ini_value(val)).strip("\"'").lower()
            if v == "" and k == "workspaces":
                return True
            if v and v not in ("false", "0"):
                return True
    return False


def _workspace_selection_active(cwd: str, env: Mapping[str, str]) -> bool:
    lower = {str(k).lower(): str(v) for k, v in env.items()}
    for key in ("npm_config_workspace", "npm_config_workspaces"):
        val = _js_trim(lower.get(key, "")).lower()
        if val and val not in ("false", "0"):
            return True
    return _npmrc_has_workspace(cwd, env)


def _installed_package(cwd: str, package: str) -> bool:
    """True when node_modules/<package>/package.json exists at cwd or an ancestor."""
    if not package or package.startswith(".") or "/" in package.split("/")[0]:
        return False
    parts = [p for p in package.split("/") if p]
    if not parts or any(p in (".", "..") for p in parts):
        return False
    try:
        current = Path(cwd).resolve()
    except (OSError, RuntimeError, ValueError):
        return False
    for directory in [current, *current.parents]:
        candidate = directory / "node_modules" / Path(*parts) / "package.json"
        try:
            if candidate.is_file():
                return True
        except OSError:
            continue
    return False


def _local_bin_lookup(
    cwd: str, package: str | None, env: Mapping[str, str], *, bunx: bool = False
) -> tuple[bool, bool]:
    """Return (found, nopin) for npm/bunx local bin resolution.

    npm: pass when the bin is at or above the topmost ancestor declaring workspaces
    (or when no ancestor declares them); nopin when the bin exists only below such an
    ancestor, for own-package bins (cwd through top), PATH bins, installed packages,
    or unparseable package.json files. bunx walks up from cwd without workspace mapping.
    """
    if not package or "/" in package:
        return False, False
    try:
        current = Path(cwd).resolve()
    except (OSError, RuntimeError, ValueError):
        return False, False
    top: Path | None = None
    if not bunx:
        for directory in [current, *current.parents]:
            declares, _names = _package_json_info(directory)
            if declares:
                top = directory
    for directory in [current, *current.parents]:
        _declares, own_names = _package_json_info(directory)
        if package in own_names:
            return False, True
        if top is not None and directory == top:
            break
    if _path_bin(env, package):
        return False, True
    if bunx:
        for directory in [current, *current.parents]:
            if _is_exec(directory / "node_modules" / ".bin" / package):
                return True, False
        return False, False
    if top is None:
        for directory in [current, *current.parents]:
            if _is_exec(directory / "node_modules" / ".bin" / package):
                return True, False
        return False, False
    for directory in [top, *top.parents]:
        if _is_exec(directory / "node_modules" / ".bin" / package):
            return True, False
    for directory in [current, *current.parents]:
        if directory == top:
            break
        if _is_exec(directory / "node_modules" / ".bin" / package):
            return False, True
    return False, False


def _local_bin_shortcut(
    tokens: Sequence[str],
    cwd: str,
    name: str,
    version: str | None,
    env: Mapping[str, str],
    *,
    packaged: bool = False,
    dlx: bool = False,
    bunx: bool = False,
) -> str:
    """Return "pass", "nopin" or "none" for the local bin shortcut."""
    if version is not None or packaged or dlx:
        return "none"
    installed = _installed_package(cwd, name)
    if _workspace_selection_active(cwd, env):
        return "nopin"
    if name.startswith("@") or "/" in name:
        return "nopin" if installed else "none"
    for tok in tokens:
        if tok.partition("=")[0] in (
            "--prefix",
            "-C",
            "--cwd",
            "--dir",
            "-w",
            "--workspace",
            "--workspaces",
        ):
            return "nopin"
    found, nopin = _local_bin_lookup(cwd, name, env, bunx=bunx)
    if found:
        return "pass"
    if nopin or installed:
        return "nopin"
    return "none"


def _find_package_opt_index(
    argv: Sequence[str], value: str, start: int = 1
) -> tuple[int | None, str]:
    """Locate the argv token that carries a -p/--package/--spec/--from value.

    Only options before the first positional (or `--`) are considered, so a command
    argument like `npx foo -p foo` never moves the pin.
    """
    k = start
    while k < len(argv):
        tok = argv[k]
        if tok == "--":
            break
        if tok.startswith("-") and tok != "-":
            name, eq, val = tok.partition("=")
            for opt in ("-p", "--package", "--spec", "--from"):
                if name == opt:
                    if eq and val == value:
                        return k, opt + "="
                    if not eq and k + 1 < len(argv) and argv[k + 1] == value:
                        return k + 1, ""
            if not eq and name in _RUNNER_PRE_VALUE:
                k += 2
                continue
            k += 1
            continue
        break
    return None, ""


def _positional_spec_index(argv: Sequence[str], start: int = 1) -> int | None:
    """Index of the first positional (package) token, skipping tool options/values."""
    k = start
    while k < len(argv):
        tok = argv[k]
        if tok == "--":
            return k + 1 if k + 1 < len(argv) else None
        if tok.startswith("-") and tok != "-":
            name, eq, _val = tok.partition("=")
            if name in _RUNNER_PRE_VALUE and not eq:
                k += 2
                continue
            k += 1
            continue
        return k
    return None


def _tool_option_tokens(argv: Sequence[str], spec_index: int | None) -> list[str]:
    if spec_index is None:
        return list(argv)
    return list(argv[: spec_index + 1])


# --- git ------------------------------------------------------------------------
def _classify_git(tool: str, argv: list[str], cwd: str) -> Request:
    args = argv[1:]
    i = 0
    cwd_override = ""
    while i < len(args):
        tok = args[i]
        if tok == "-C" and i + 1 < len(args):
            cwd_override = args[i + 1]
            i += 2
            continue
        if tok in _GIT_GLOBAL_VALUE:
            i += 2
            continue
        name = tok.partition("=")[0]
        if tok.startswith("-"):
            if name in _GIT_GLOBAL_VALUE and "=" in tok:
                i += 1
                continue
            if tok in _GIT_GLOBAL_BOOL:
                i += 1
                continue
            return _unassessed(
                tool, argv, cwd, f"unsupported git option {name}", manager="git", run_now=True
            )
        break
    if i >= len(args) or args[i] != "clone":
        return _pass(tool, argv, cwd)
    clone = args[i + 1 :]
    base = 1 + i + 1
    pos: list[tuple[int, str]] = []
    branch = ""
    bare = False
    j = 0
    after_sep = False
    while j < len(clone):
        tok = clone[j]
        if after_sep:
            pos.append((base + j, tok))
            j += 1
            continue
        if tok == "--":
            after_sep = True
            j += 1
            continue
        if tok.startswith("--"):
            name, eq, val = tok.partition("=")
            if name in _GIT_CLONE_VALUE_LONG:
                if eq:
                    if name == "--branch":
                        branch = val
                    j += 1
                elif j + 1 < len(clone):
                    if name == "--branch":
                        branch = clone[j + 1]
                    j += 2
                else:
                    j += 1
                continue
            if name in _GIT_CLONE_BOOL_LONG:
                if name in ("--bare", "--mirror"):
                    bare = True
                j += 1
                continue
            return _unassessed(
                tool,
                argv,
                cwd,
                f"unsupported git clone option {name}",
                action="open",
                manager="git",
            )
        if tok.startswith("-") and tok != "-":
            chars = tok[1:]
            k = 0
            while k < len(chars):
                ch = chars[k]
                if ch in _GIT_CLONE_VALUE_SHORT:
                    rest = chars[k + 1 :]
                    if rest:
                        val = rest
                    elif j + 1 < len(clone):
                        val = clone[j + 1]
                        j += 1
                    else:
                        val = ""
                    if ch == "b":
                        branch = val
                    k = len(chars)
                    break
                if ch in _GIT_CLONE_BOOL_SHORT:
                    k += 1
                    continue
                return _unassessed(
                    tool,
                    argv,
                    cwd,
                    f"unsupported git clone option -{ch}",
                    action="open",
                    manager="git",
                )
            j += 1
            continue
        pos.append((base + j, tok))
        j += 1
    if not pos:
        return _pass(tool, argv, cwd)
    origin = pos[0][1]
    dest = pos[1][1] if len(pos) > 1 else ""
    if _is_local_git_origin(origin, cwd):
        return _pass(tool, argv, cwd)
    effective_cwd = cwd
    if cwd_override:
        override = Path(cwd_override).expanduser()
        effective_cwd = str(override if override.is_absolute() else Path(cwd) / override)
    meta = {
        "assessable": True,
        "origin": origin,
        "ref": branch,
        "dir": dest,
        "bare": bare,
        "cwd": effective_cwd,
    }
    return _fetch(
        tool, argv, cwd, action="open", subject=origin, manager="git", run_now=False, meta=meta
    )


def _is_local_git_origin(origin: str, cwd: str) -> bool:
    if not origin or origin.startswith("-"):
        return True
    if "://" in origin:
        # file:// is assessed like any other origin (no network needed).
        return False
    if re.match(r"^[^/\\:\s]+@[^/\\:\s]+:", origin):
        return False  # scp-like user@host:path
    if re.match(r"^[^/\\:\s]+:(?!//)", origin):
        return False  # scp-like host:path
    if origin.startswith(("/", "./", "../", "~")):
        return True
    try:
        if (Path(cwd) / origin).exists():
            return True
    except OSError:
        pass
    # A bare relative path with no scheme or scp-like form is local.
    return True


# --- npm / pnpm / yarn ----------------------------------------------------------
def _pfx(word: str, start: str) -> tuple[str, ...]:
    return tuple(word[:n] for n in range(len(start), len(word) + 1))


_NPM_BASE_INSTALL = (
    "install",
    "i",
    "in",
    "ins",
    "inst",
    "insta",
    "instal",
    "isnt",
    "isnta",
    "isntal",
    "isntall",
    "add",
)


def _camel_aliases(words: Sequence[str]) -> tuple[str, ...]:
    """CamelCase prefixes npm accepts for hyphenated commands (`installTest`)."""
    out: list[str] = []
    for word in words:
        if "-" not in word:
            continue
        parts = word.split("-")
        camel = parts[0] + "".join(part.capitalize() for part in parts[1:])
        for n in range(len(parts[0]) + 1, len(camel) + 1):
            out.append(camel[:n])
    return tuple(dict.fromkeys(out))


_NPM_TEST_INSTALL_BASE = (
    "it",
    "install-test",
    *_pfx("install-test", "install-t"),
    *_pfx("isntall-test", "isntall-"),
)
_NPM_CI_BASE = (
    "ci",
    "cit",
    "ic",
    "si",
    "sit",
    "clean-install",
    "clean-install-test",
    "install-clean",
    "install-ci-test",
    "isntall-clean",
    *_pfx("install-ci-test", "install-ci"),
    *_pfx("install-clean", "install-cl"),
    *_pfx("clean-install", "clean-i"),
    *_pfx("clean-install-test", "clean-install-"),
    *_pfx("isntall-clean", "isntall-"),
    *_pfx("isntall-ci-test", "isntall-"),
)
_NPM_UPDATE_BASE = (
    "update",
    "up",
    "upgrade",
    *_pfx("update", "upd"),
    *_pfx("upgrade", "upg"),
    *_pfx("udpate", "ud"),
)
_NPM_CREATE_BASE = (
    "create",
    "init",
    *_pfx("create", "cr"),
    *_pfx("init", "ini"),
    *_pfx("innit", "inn"),
)
_NPM_TEST_INSTALL_SUBS = tuple(
    dict.fromkeys((*_NPM_TEST_INSTALL_BASE, *_camel_aliases(_NPM_TEST_INSTALL_BASE)))
)
_NPM_CI_SUBS = tuple(dict.fromkeys((*_NPM_CI_BASE, *_camel_aliases(_NPM_CI_BASE))))
_NPM_UPDATE_SUBS = tuple(dict.fromkeys((*_NPM_UPDATE_BASE, *_camel_aliases(_NPM_UPDATE_BASE))))
_NPM_CREATE_SUBS = tuple(dict.fromkeys((*_NPM_CREATE_BASE, *_camel_aliases(_NPM_CREATE_BASE))))
_NPM_LINK_SUBS = ("link", "ln", "lin")
_NPM_INSTALL_SUBS = tuple(
    dict.fromkeys(
        (
            *_NPM_BASE_INSTALL,
            *_NPM_TEST_INSTALL_SUBS,
            *_NPM_CI_SUBS,
            *_NPM_UPDATE_SUBS,
            *_NPM_LINK_SUBS,
        )
    )
)
# Subcommand words that make an npm-family shim invoke the guard.
NPM_TRIGGER_SUBS = tuple(
    dict.fromkeys(
        (
            *_NPM_INSTALL_SUBS,
            *_NPM_CREATE_SUBS,
            *_NPM_UPDATE_SUBS,
            *_NPM_LINK_SUBS,
            "dlx",
            "exec",
            "x",
            "exe",
        )
    )
)


def _classify_npm(tool: str, argv: list[str], cwd: str, env: Mapping[str, str]) -> Request:
    if _help_or_version(argv, tool):
        return _pass(tool, argv, cwd)
    args = argv[1:]
    i = 0
    custom_registry = ""
    config_cwd = cwd
    pre_value = _NPM_PRE_VALUE_BY_TOOL.get(tool, _NPM_PRE_VALUE)
    pre_bool = _NPM_PRE_BOOL_BY_TOOL.get(tool, _NPM_PRE_BOOL)
    while i < len(args):
        tok = args[i]
        name, eq, val = tok.partition("=")
        if name in pre_value:
            got = val if eq else (args[i + 1] if i + 1 < len(args) else "")
            if got.startswith("-") and got != "-":
                return _unassessed(
                    tool,
                    argv,
                    cwd,
                    f"missing value for {name}",
                    manager=tool,
                    run_now=True,
                )
            if name in ("--registry", "--userconfig"):
                custom_registry = f"{name} option"
            if name in ("--prefix", "-C", "--cwd", "--dir"):
                if got:
                    config_cwd = str(_lexical_path(got, cwd, env))
            i += 1 if eq else 2
            continue
        if name in pre_bool:
            if eq and not (
                name == "--color" and val in ("always", "never", "auto", "true", "false")
            ):
                return _unassessed(
                    tool,
                    argv,
                    cwd,
                    f"ambiguous boolean option {tok}",
                    manager=tool,
                    run_now=True,
                )
            nxt = args[i + 1] if i + 1 < len(args) else ""
            if name == "--color" and nxt in ("always", "never", "auto", "true", "false"):
                i += 2
                continue
            if nxt in ("true", "false", "null", "always"):
                return _unassessed(
                    tool,
                    argv,
                    cwd,
                    f"ambiguous boolean value for {name}",
                    manager=tool,
                    run_now=True,
                )
            i += 1
            continue
        if tok.startswith("-"):
            return _unassessed(
                tool,
                argv,
                cwd,
                f"unsupported option {name}",
                manager=tool,
                run_now=True,
            )
        break
    if i >= len(args):
        if tool == "yarn":
            return _unassessed(
                tool, argv, cwd, "bare yarn install is not assessed", manager=tool, run_now=True
            )
        return _pass(tool, argv, cwd)
    sub = args[i]
    if (
        tool == "yarn"
        and sub == "global"
        and i + 1 < len(args)
        and args[i + 1] in ("add", "upgrade")
    ):
        i += 1
        sub = args[i]
    if (
        tool == "yarn"
        and sub == "workspace"
        and i + 2 < len(args)
        and args[i + 2] in ("add", "upgrade")
    ):
        i += 2
        sub = args[i]
    sub_abs = 1 + i
    rest = args[i + 1 :]
    rest_base = sub_abs + 1
    if _help_or_version(argv, tool):
        return _pass(tool, argv, cwd)
    if sub == "dlx" and tool in ("pnpm", "yarn"):
        return _classify_runner(tool, argv, cwd, env)
    if sub == "dlx" or (tool == "npm" and sub in ("exec", "x", "exe")):
        return _classify_npm_exec(
            tool, argv, cwd, sub, rest, rest_base, env, custom_registry, config_cwd
        )
    if sub in _NPM_CREATE_SUBS and tool in ("npm", "pnpm", "yarn"):
        return _classify_npm_create(
            tool, argv, cwd, sub, rest, rest_base, env, custom_registry, config_cwd
        )
    if sub not in _NPM_INSTALL_SUBS:
        return _pass(tool, argv, cwd)
    if sub in _NPM_CI_SUBS:
        return _unassessed(
            tool, argv, cwd, "lockfile install (ci) is not assessed", manager=tool, run_now=True
        )
    if sub in _NPM_UPDATE_SUBS:
        return _unassessed(
            tool, argv, cwd, "dependency update is not assessed", manager=tool, run_now=True
        )
    pos, opts, unknown = _split_args(
        rest,
        rest_base,
        _NPM_INSTALL_VALUE_BY_TOOL.get(tool, _NPM_INSTALL_VALUE),
        _NPM_INSTALL_BOOL_BY_TOOL.get(tool, _NPM_BOOL),
    )
    if unknown:
        return _unassessed(
            tool,
            argv,
            cwd,
            f"unsupported option(s): {' '.join(unknown[:3])}",
            manager=tool,
            run_now=True,
        )
    override = (
        custom_registry
        or _npm_registry_override(config_cwd, env)
        or _npm_registry_override(_config_dir_from_opts(cwd, opts, env), env)
    )
    if override or any(k in ("--registry", "--userconfig") for k, _ in opts):
        return _unassessed(
            tool,
            argv,
            cwd,
            f"custom registry is not assessed ({override or 'registry option'})",
            manager=tool,
            run_now=True,
        )
    if not pos:
        return _unassessed(
            tool,
            argv,
            cwd,
            "bare install (lockfile/package.json) is not assessed",
            manager=tool,
            run_now=True,
        )
    if any(_is_direct_source(s, cwd) for _, s in pos):
        return _unassessed(
            tool, argv, cwd, "local or git source is not assessed", manager=tool, run_now=True
        )
    packages = [_package_item(spec, "npm", idx) for idx, spec in pos]
    first = packages[0]
    meta: dict[str, Any] = {
        "assessable": True,
        "package_spec": first["spec"],
        "package": first["name"],
        "version": first["version"],
        "ecosystem": "npm",
        "packages": packages,
    }
    return _fetch(
        tool,
        argv,
        cwd,
        action="install",
        subject=f"npm:{first['spec']}",
        manager=tool,
        run_now=True,
        meta=meta,
    )


def _npm_registry_option_token(tok: str) -> bool:
    """True for any-dash abbreviations of npm registry-affecting config options."""
    if not tok.startswith("-") or tok in ("-", "--"):
        return False
    name = tok.partition("=")[0]
    raw_key = name.lstrip("-")
    if raw_key == "C":
        return True
    if not name.startswith("--") and "C" in raw_key:
        return True
    key = raw_key.lower()
    if not key or key == "global":
        return False
    if ":" in key:
        key = key.rsplit(":", 1)[1]
    if len(key) < 3:
        return False
    return any(
        sensitive.startswith(key) or key.startswith(sensitive)
        for sensitive in ("registry", "userconfig", "globalconfig", "prefix")
    )


def _classify_npm_create(
    tool: str,
    argv: list[str],
    cwd: str,
    sub: str,
    rest: list[str],
    rest_base: int,
    env: Mapping[str, str],
    custom_registry: str = "",
    config_cwd: str = "",
) -> Request:
    override = (
        custom_registry
        or _npm_registry_override(config_cwd or cwd, env)
        or _npm_registry_override(cwd, env)
        or _npm_registry_override(_config_dir_from_argv(cwd, rest, env), env)
    )
    if override:
        return _unassessed(
            tool,
            argv,
            cwd,
            f"custom registry is not assessed ({override})",
            action="execute",
            manager=tool,
            run_now=True,
        )
    for tok in rest:
        if tok.partition("=")[0] in ("--registry", "--userconfig"):
            return _unassessed(
                tool,
                argv,
                cwd,
                "custom registry option is not assessed",
                action="execute",
                manager=tool,
                run_now=True,
            )
    if tool == "npm":
        for tok in rest:
            if tok == "--":
                break
            if _npm_registry_option_token(tok):
                return _unassessed(
                    tool,
                    argv,
                    cwd,
                    f"custom registry option is not assessed ({tok})",
                    action="execute",
                    manager=tool,
                    run_now=True,
                )
    spec = ""
    spec_idx: int | None = None
    create_value = _NPM_INSTALL_VALUE_BY_TOOL.get(tool, _NPM_INSTALL_VALUE)
    create_bool = _NPM_INSTALL_BOOL_BY_TOOL.get(tool, _NPM_BOOL)
    ambiguous = _bool_literal_ambiguity(rest, create_bool)
    if ambiguous:
        return _unassessed(
            tool,
            argv,
            cwd,
            f"ambiguous boolean value for {ambiguous}",
            action="execute",
            manager=tool,
            run_now=True,
        )
    i = 0
    while i < len(rest):
        tok = rest[i]
        name, eq, _val = tok.partition("=")
        if name in ("--registry", "--userconfig"):
            return _unassessed(
                tool,
                argv,
                cwd,
                f"custom registry is not assessed ({name} option)",
                action="execute",
                manager=tool,
                run_now=True,
            )
        if tok.startswith("-"):
            if name in create_value:
                got = _val if eq else (rest[i + 1] if i + 1 < len(rest) else "")
                if got.startswith("-") and got != "-":
                    return _unassessed(
                        tool,
                        argv,
                        cwd,
                        f"missing value for {name}",
                        action="execute",
                        manager=tool,
                        run_now=True,
                    )
                i += 1 if eq else 2
                continue
            if name in create_bool:
                if eq and not (
                    name == "--color" and _val in ("always", "never", "auto", "true", "false")
                ):
                    return _unassessed(
                        tool,
                        argv,
                        cwd,
                        f"ambiguous boolean option {tok}",
                        action="execute",
                        manager=tool,
                        run_now=True,
                    )
                i += 1
                continue
            return _unassessed(
                tool,
                argv,
                cwd,
                f"unsupported option {name}",
                action="execute",
                manager=tool,
                run_now=True,
            )
        spec = tok
        spec_idx = rest_base + i
        break
    if not spec or spec_idx is None:
        return _pass(tool, argv, cwd)
    if _is_direct_source(spec, cwd):
        return _unassessed(
            tool,
            argv,
            cwd,
            "local or git source is not assessed",
            action="execute",
            manager=tool,
            run_now=True,
        )
    name, version = _split_pkg_spec(spec, "npm")
    if spec.startswith("@") and "/" not in spec and "@" in spec[1:]:
        base, _, ver = spec[1:].rpartition("@")
        name, version = "@" + base, ver
    lookup = _npm_create_lookup(tool, name)
    item: dict[str, Any] = {
        "spec": f"{lookup}@{version}" if version else lookup,
        "name": lookup,
        "version": version,
        "pin_name": name,
    }
    if not _is_exact_version(version):
        item.update(_pin_meta("npm", spec_idx))
    meta: dict[str, Any] = {
        "assessable": True,
        "package_spec": item["spec"],
        "package": lookup,
        "version": version,
        "ecosystem": "npm",
        "packages": [item],
        "pin_name": name,
    }
    return _fetch(
        tool,
        argv,
        cwd,
        action="execute",
        subject=f"npm:{lookup}",
        manager=f"npm {sub}",
        run_now=True,
        meta=meta,
    )


def _classify_npm_exec(
    tool: str,
    argv: list[str],
    cwd: str,
    sub: str,
    rest: list[str],
    rest_base: int,
    env: Mapping[str, str],
    custom_registry: str = "",
    config_cwd: str = "",
) -> Request:
    if custom_registry:
        return _unassessed(
            tool,
            argv,
            cwd,
            f"custom registry is not assessed ({custom_registry})",
            action="execute",
            manager=tool,
            run_now=True,
        )
    skills_req = _runner_skills(tool, argv, cwd, env)
    if skills_req is not None:
        return skills_req
    ambiguous = _bool_literal_ambiguity(rest, _NPM_RUN_BOOL)
    if ambiguous:
        return _unassessed(
            tool,
            argv,
            cwd,
            f"ambiguous boolean value for {ambiguous}",
            action="execute",
            manager=tool,
            run_now=True,
        )
    pos, opts, unknown = _split_args(rest, rest_base, _NPM_RUN_VALUE, _NPM_RUN_BOOL)
    pkgs = [v for k, v in opts if k in ("-p", "--package") and v]
    if "--" in rest:
        sep_abs = rest_base + rest.index("--")
        before = [p for p in pos if p[0] < sep_abs]
        if pkgs or before:
            pos = before
    if unknown:
        return _unassessed(
            tool,
            argv,
            cwd,
            f"unsupported option(s): {' '.join(unknown[:3])}",
            action="execute",
            manager=tool,
            run_now=True,
        )
    config_dir = _config_dir_from_opts(cwd, opts, env)
    override = _npm_registry_override(config_dir, env) or _npm_registry_override(
        config_cwd or cwd, env
    )
    if override or any(k in ("--registry", "--userconfig") for k, _ in opts):
        return _unassessed(
            tool,
            argv,
            cwd,
            f"custom registry is not assessed ({override or 'registry option'})",
            action="execute",
            manager=tool,
            run_now=True,
        )
    if len(pkgs) > 1 or (pkgs and pos):
        return _unassessed(
            tool,
            argv,
            cwd,
            "multiple or ambiguous package selections",
            action="execute",
            manager=tool,
            run_now=True,
        )
    spec = pkgs[0] if pkgs else (pos[0][1] if pos else "")
    if not spec:
        return _unassessed(
            tool, argv, cwd, "no package named", action="execute", manager=tool, run_now=True
        )
    if _is_local_spec(spec, cwd):
        return _pass(tool, argv, cwd)
    if _is_direct_source(spec, cwd):
        return _unassessed(
            tool,
            argv,
            cwd,
            "direct URL or git source is not assessed",
            action="execute",
            manager=tool,
            run_now=True,
        )
    name, version = _split_pkg_spec(spec, "npm")
    exec_start = 1
    for i, tok in enumerate(argv):
        if i and tok == sub:
            exec_start = i + 1
            break
    if pkgs:
        idx, prefix = _find_package_opt_index(argv, spec, exec_start)
    else:
        idx, prefix = pos[0][0], ""
    exec_tokens = list(argv[: argv.index("--")]) if "--" in argv else list(argv)
    decision = _local_bin_shortcut(exec_tokens, cwd, name, version, env, packaged=bool(pkgs))
    if decision == "pass":
        return _pass(tool, argv, cwd)
    nopin = decision == "nopin"
    item = _package_item(spec, "npm", None if nopin else idx, prefix)
    meta: dict[str, Any] = {
        "assessable": True,
        "package_spec": spec,
        "package": name,
        "version": version,
        "ecosystem": "npm",
        "packages": [item],
    }
    return _fetch(
        tool,
        argv,
        cwd,
        action="execute",
        subject=f"npm:{spec}",
        manager=f"{tool} {sub}" if tool != "npm" else "npm exec",
        run_now=True,
        meta=meta,
    )


# --- runners (npx, bunx, pnpm/yarn dlx, uvx, pipx run, cargo install) -----------
def _bunx_package(argv: list[str]) -> tuple[str, int | None, str]:
    """Return (-p/--package spec, index, prefix) only before the command positional."""
    i = 1
    value_opts = {"--node-options", "--registry", "--cache", "--userconfig", "--prefix", "--shell"}
    while i < len(argv):
        tok = argv[i]
        if tok in ("-p", "--package") and i + 1 < len(argv):
            return argv[i + 1], i + 1, ""
        if tok.startswith("--package="):
            return tok.split("=", 1)[1], i, "--package="
        if tok.startswith("-p") and len(tok) > 2 and not tok.startswith("--"):
            return tok[2:], i, "-p"
        if tok.startswith("-"):
            name = tok.partition("=")[0]
            if name in value_opts and "=" not in tok:
                i += 2
            else:
                i += 1
            continue
        break
    return "", None, ""


def _classify_runner(tool: str, argv: list[str], cwd: str, env: Mapping[str, str]) -> Request:
    from .runners import parse_runner_invocation

    if _help_or_version(argv, tool):
        return _pass(tool, argv, cwd)
    skills_req = _runner_skills(tool, argv, cwd, env)
    if skills_req is not None:
        return skills_req
    inv = parse_runner_invocation(argv)
    if inv.is_model:
        return _classify_model_runner(tool, argv, cwd, env, inv)
    if inv.ambiguous or not inv.package_spec:
        return _unassessed(
            tool,
            argv,
            cwd,
            inv.reason or "ambiguous runner invocation",
            action="execute" if tool in ("npx", "bunx", "uvx") else "install",
            manager=inv.manager or tool,
            run_now=True,
        )
    if tool == "cargo" and "--" in argv:
        return _unassessed(
            tool,
            argv,
            cwd,
            "cargo -- arguments are not assessed",
            action="install",
            manager=inv.manager or tool,
            run_now=True,
        )
    registry_opts = {
        "--registry",
        "--userconfig",
        "--index",
        "--index-url",
        "--extra-index-url",
        "--find-links",
    }
    if any(k in registry_opts for k, _ in inv.options):
        return _unassessed(
            tool,
            argv,
            cwd,
            "custom registry option is not assessed",
            action="execute",
            manager=inv.manager or tool,
            run_now=True,
        )
    if tool in ("npx", "bunx") or (tool in ("pnpm", "yarn") and argv[1:2] == ["dlx"]):
        risky_runner_opts = {
            "--prefix",
            "-C",
            "--cache",
            "--shell",
            "--node-options",
            "--userconfig",
            "--dir",
            "--cwd",
        }
        for key, value in inv.options:
            if key in risky_runner_opts or (value and value.startswith("-")):
                return _unassessed(
                    tool,
                    argv,
                    cwd,
                    f"runner option is not assessed ({key})",
                    action="execute",
                    manager=inv.manager or tool,
                    run_now=True,
                )
    spec = inv.package_spec
    spec_idx: int | None = None
    spec_prefix = ""
    name = inv.package or ""
    version = inv.version
    pin_name: str | None = None
    if tool == "bunx":
        bspec, bidx, bprefix = _bunx_package(argv)
        if bspec:
            spec, spec_idx, spec_prefix = bspec, bidx, bprefix
            name, version = _split_pkg_spec(spec, inv.ecosystem or "npm")
    if _is_local_spec(spec, cwd):
        return _pass(tool, argv, cwd)
    if _is_direct_source(spec, cwd):
        return _unassessed(
            tool,
            argv,
            cwd,
            "direct URL or git source is not assessed",
            action="execute",
            manager=inv.manager or tool,
            run_now=True,
        )
    ecosystem = inv.ecosystem or "npm"
    if spec_idx is None:
        name = inv.package or _split_pkg_spec(spec, ecosystem)[0]
        version = inv.version
    if (
        tool == "bunx"
        and spec_idx is None
        and not any(k in ("-p", "--package") for k, _v in inv.options)
    ):
        raw_name, raw_version = _split_pkg_spec(spec, ecosystem)
        alias = _BUNX_ALIASES.get(raw_name)
        if alias:
            pin_name = raw_name
            name = alias
            version = raw_version
            spec = f"{alias}@{raw_version}" if raw_version else alias
    spec_for_get = spec
    if ecosystem == "pypi" and "@" in spec and "==" not in spec and not spec.startswith("@"):
        base, _, at_ver = spec.rpartition("@")
        if base and at_ver:
            name = base
            if at_ver.lower() == "latest":
                version = None
                spec_for_get = base
            else:
                version = at_ver
                spec_for_get = f"{base}=={at_ver}"
    if ecosystem == "npm" and _npm_registry_override(cwd, env):
        return _unassessed(
            tool,
            argv,
            cwd,
            f"custom registry is not assessed ({_npm_registry_override(cwd, env)})",
            action="execute",
            manager=inv.manager or tool,
            run_now=True,
        )
    if ecosystem == "pypi" and _pip_registry_override(cwd, env):
        return _unassessed(
            tool,
            argv,
            cwd,
            f"custom registry is not assessed ({_pip_registry_override(cwd, env)})",
            action="execute",
            manager=inv.manager or tool,
            run_now=True,
        )
    if ecosystem == "cargo" and _cargo_registry_override(cwd, env):
        return _unassessed(
            tool,
            argv,
            cwd,
            f"custom registry is not assessed ({_cargo_registry_override(cwd, env)})",
            action="install",
            manager=inv.manager or tool,
            run_now=True,
        )
    if ecosystem == "cargo" and version:
        if not _is_exact_version(version):
            return _unassessed(
                tool,
                argv,
                cwd,
                "cargo version range is not assessed",
                action="install",
                manager=inv.manager or tool,
                run_now=True,
            )
        spec_for_get = f"{name}@{version}"
    locator = spec if pin_name is None else pin_name
    sub_skip = (
        2
        if (
            (tool in ("pnpm", "yarn") and argv[1:2] == ["dlx"])
            or (tool == "pipx" and argv[1:2] == ["run"])
            or (tool == "cargo" and argv[1:2] == ["install"])
        )
        else 1
    )
    packaged_opt = any(k in ("-p", "--package", "--spec", "--from") for k, _v in inv.options)
    idx: int | None
    if spec_idx is not None:
        idx, prefix = spec_idx, spec_prefix
    elif packaged_opt:
        idx, prefix = _find_package_opt_index(argv, locator, sub_skip)
        if idx is None:
            idx, prefix = _positional_spec_index(argv, sub_skip), ""
    else:
        idx, prefix = _positional_spec_index(argv, sub_skip), ""
    decision = "none"
    if ecosystem == "npm":
        decision = _local_bin_shortcut(
            _tool_option_tokens(argv, idx),
            cwd,
            pin_name or name,
            version,
            env,
            packaged=spec_idx is not None or any(k in ("-p", "--package") for k, _v in inv.options),
            dlx=tool in ("pnpm", "yarn") and argv[1:2] == ["dlx"],
            bunx=tool == "bunx",
        )
    if decision == "pass":
        return _pass(tool, argv, cwd)
    nopin = decision == "nopin"
    style = "npm" if ecosystem == "npm" else "pypi" if ecosystem == "pypi" else "cargo_version"
    action = "install" if inv.manager == "cargo" else "execute"
    item = _package_item(spec_for_get, ecosystem, None if nopin else idx, prefix, pin_name=pin_name)
    if style == "cargo_version" and not version:
        item["pin_crate"] = name
        item["has_version"] = False
        item["pin_style"] = "cargo_version"
    meta: dict[str, Any] = {
        "assessable": True,
        "package_spec": spec_for_get,
        "package": name,
        "version": version,
        "ecosystem": ecosystem,
        "packages": [item],
    }
    return _fetch(
        tool,
        argv,
        cwd,
        action=action,
        subject=f"{ecosystem}:{spec_for_get}",
        manager=inv.manager or tool,
        run_now=True,
        meta=meta,
    )


def _classify_model_runner(
    tool: str, argv: list[str], cwd: str, env: Mapping[str, str], inv: Any
) -> Request:
    eco = inv.ecosystem or "huggingface"
    if eco == "huggingface":
        req = _classify_hf(tool, argv, cwd)
    elif eco == "modelscope":
        req = _classify_modelscope(tool, argv, cwd)
    else:
        req = _classify_openface(tool, argv, cwd)
    if req.kind == "fetch" and req.manager in (
        "hf",
        "huggingface-cli",
        "modelscope",
        "ms",
        "ms-hub",
        "modelscope-hub",
        "openface",
    ):
        return req
    return _unassessed(
        tool,
        argv,
        cwd,
        "model downloader invocation could not be parsed",
        action="download",
        manager=tool,
    )


# --- pip / pipx -----------------------------------------------------------------
def _classify_pip(tool: str, argv: list[str], cwd: str, env: Mapping[str, str]) -> Request:
    args = argv[1:]
    i = 0
    while i < len(args):
        tok = args[i]
        name, eq, _val = tok.partition("=")
        if name in _PIP_PRE_VALUE:
            i += 1 if eq else 2
            continue
        if name in _PIP_PRE_BOOL:
            i += 1
            continue
        if tok.startswith("-"):
            return _unassessed(
                tool, argv, cwd, f"unsupported pip option {name}", manager="pip", run_now=True
            )
        break
    if i >= len(args):
        return _pass(tool, argv, cwd)
    if args[i] in ("download", "wheel"):
        return _unassessed(
            tool,
            argv,
            cwd,
            f"pip {args[i]} is not assessed",
            manager="pip",
            run_now=True,
        )
    if args[i] != "install":
        return _pass(tool, argv, cwd)
    rest = args[i + 1 :]
    rest_base = 1 + i + 1
    pos, opts, unknown = _split_args(rest, rest_base, _PIP_INSTALL_VALUE, _PIP_BOOL)
    names = {k for k, _ in opts}
    if unknown:
        return _unassessed(
            tool,
            argv,
            cwd,
            f"unsupported option(s): {' '.join(unknown[:3])}",
            manager="pip",
            run_now=True,
        )
    if names & {"-r", "--requirement", "-c", "--constraint"}:
        return _unassessed(
            tool,
            argv,
            cwd,
            "requirements/constraints file is not assessed",
            manager="pip",
            run_now=True,
        )
    override = _pip_registry_override(cwd, env)
    if override or names & {
        "-i",
        "--index-url",
        "--extra-index-url",
        "-f",
        "--find-links",
        "--no-index",
    }:
        return _unassessed(
            tool,
            argv,
            cwd,
            f"custom registry is not assessed ({override or 'registry option'})",
            manager="pip",
            run_now=True,
        )
    if names & {"-e", "--editable"}:
        return _unassessed(
            tool, argv, cwd, "editable/local source is not assessed", manager="pip", run_now=True
        )
    if not pos:
        return _unassessed(
            tool,
            argv,
            cwd,
            "bare install (no package named) is not assessed",
            manager="pip",
            run_now=True,
        )
    if any(_is_direct_source(s, cwd) for _, s in pos):
        return _unassessed(
            tool, argv, cwd, "local or direct source is not assessed", manager="pip", run_now=True
        )
    packages = [_package_item(spec, "pypi", idx) for idx, spec in pos]
    first = packages[0]
    meta: dict[str, Any] = {
        "assessable": True,
        "package_spec": first["spec"],
        "package": first["name"],
        "version": first["version"],
        "ecosystem": "pypi",
        "packages": packages,
    }
    return _fetch(
        tool,
        argv,
        cwd,
        action="install",
        subject=f"pypi:{first['spec']}",
        manager="pip",
        run_now=True,
        meta=meta,
    )


def _classify_pipx(tool: str, argv: list[str], cwd: str, env: Mapping[str, str]) -> Request:
    args = argv[1:]
    i = 0
    while i < len(args):
        tok = args[i]
        if tok in ("--verbose", "-v", "--quiet", "-q"):
            i += 1
            continue
        if tok.startswith("-"):
            i += 1
            continue
        break
    if i >= len(args):
        return _pass(tool, argv, cwd)
    sub = args[i]
    if sub == "run":
        return _classify_runner(tool, argv, cwd, env)
    if sub in (
        "inject",
        "upgrade",
        "reinstall",
        "runpip",
        "upgrade-all",
        "reinstall-all",
        "install-all",
    ):
        return _unassessed(
            tool, argv, cwd, f"pipx {sub} is not assessed", manager="pipx", run_now=True
        )
    if sub != "install":
        return _pass(tool, argv, cwd)
    rest = args[i + 1 :]
    rest_base = 1 + i + 1
    pos, opts, unknown = _split_args(rest, rest_base, _PIPX_INSTALL_VALUE, _PIPX_INSTALL_BOOL)
    names = {k for k, _ in opts}
    if unknown:
        return _unassessed(
            tool,
            argv,
            cwd,
            f"unsupported option(s): {' '.join(unknown[:3])}",
            manager="pipx",
            run_now=True,
        )
    override = _pip_registry_override(cwd, env)
    if override or names & {"--index-url", "--extra-index-url", "--pip-args"}:
        return _unassessed(
            tool,
            argv,
            cwd,
            f"custom registry is not assessed ({override or 'registry option'})",
            manager="pipx",
            run_now=True,
        )
    if names & {"--editable", "-e"}:
        return _unassessed(
            tool, argv, cwd, "editable/local source is not assessed", manager="pipx", run_now=True
        )
    specs = [v for k, v in opts if k == "--spec" and v]
    if not pos and not specs:
        return _unassessed(tool, argv, cwd, "no package named", manager="pipx", run_now=True)
    all_specs: list[tuple[int | None, str, str]] = []
    for value in specs:
        found, prefix = _find_spec_index(argv, value)
        all_specs.append((found, prefix, value))
    for idx, value in pos:
        all_specs.append((idx, "", value))
    for _idx, _prefix, value in all_specs:
        if _is_direct_source(value, cwd):
            return _unassessed(
                tool,
                argv,
                cwd,
                "local or direct source is not assessed",
                manager="pipx",
                run_now=True,
            )
    packages = [_package_item(value, "pypi", idx, prefix) for idx, prefix, value in all_specs]
    first = packages[0]
    meta: dict[str, Any] = {
        "assessable": True,
        "package_spec": first["spec"],
        "package": first["name"],
        "version": first["version"],
        "ecosystem": "pypi",
        "packages": packages,
    }
    return _fetch(
        tool,
        argv,
        cwd,
        action="install",
        subject=f"pypi:{first['spec']}",
        manager="pipx",
        run_now=True,
        meta=meta,
    )


# --- cargo ----------------------------------------------------------------------
def _classify_cargo(tool: str, argv: list[str], cwd: str, env: Mapping[str, str]) -> Request:
    args = argv[1:]
    i = 0
    while i < len(args):
        tok = args[i]
        name, eq, _val = tok.partition("=")
        if tok in ("+stable", "+nightly", "+beta", "+nightly-2024-01-01") or tok.startswith("+"):
            i += 1
            continue
        if name in ("--color", "--config", "-C", "-Z"):
            i += 1 if eq else 2
            continue
        if tok.startswith("-Z") and len(tok) > 2:
            i += 1
            continue
        if name in (
            "--locked",
            "--offline",
            "--frozen",
            "-q",
            "--quiet",
            "-v",
            "--verbose",
            "--version",
            "-V",
            "--help",
            "-h",
        ):
            i += 1
            continue
        if tok.startswith("-"):
            return _unassessed(
                tool, argv, cwd, f"unsupported cargo option {name}", manager="cargo", run_now=True
            )
        break
    if i >= len(args) or args[i] != "install":
        return _pass(tool, argv, cwd)
    return _classify_runner(tool, argv, cwd, env)


# --- model downloaders ----------------------------------------------------------
def _classify_hf(tool: str, argv: list[str], cwd: str) -> Request:
    args = argv[1:]
    if not args or args[0] != "download":
        return _pass(tool, argv, cwd)
    repo = ""
    revision = ""
    repo_type = "model"
    i = 1
    while i < len(args):
        tok = args[i]
        if tok.startswith("-"):
            name, eq, val = tok.partition("=")
            if name in ("--repo-type", "--revision"):
                if eq:
                    got = val
                    i += 1
                elif i + 1 < len(args):
                    got = args[i + 1]
                    i += 2
                else:
                    got = ""
                    i += 1
                if name == "--repo-type":
                    repo_type = (got or "model").lower()
                else:
                    revision = got
                continue
            if name in _HF_BOOL:
                i += 1
                continue
            if name in _HF_VALUE and not eq:
                i += 2
                continue
            i += 1
            continue
        if not repo:
            repo = tok
        i += 1
    if not repo:
        return _pass(tool, argv, cwd)
    repo_id = _hf_repo_id(repo)
    if not repo_id:
        return _unassessed(
            tool, argv, cwd, "invalid Hugging Face repository", action="download", manager=tool
        )
    prefix = (
        "datasets/"
        if repo_type in ("dataset", "datasets")
        else "spaces/"
        if repo_type in ("space", "spaces")
        else ""
    )
    target = f"https://huggingface.co/{prefix}{repo_id}"
    meta = {
        "assessable": True,
        "repo_id": repo_id,
        "repo_type": repo_type,
        "revision": revision,
        "target": target,
    }
    return _fetch(
        tool, argv, cwd, action="download", subject=target, manager=tool, run_now=False, meta=meta
    )


def _hf_repo_id(repo: str) -> str:
    raw = str(repo or "").strip().rstrip("/")
    if raw.startswith(("http://", "https://")):
        try:
            from urllib.parse import urlsplit

            parts = [p for p in urlsplit(raw).path.split("/") if p]
        except ValueError:
            return ""
        if len(parts) == 3 and parts[0] in ("datasets", "spaces"):
            parts = parts[1:]
        return "/".join(parts) if len(parts) == 2 else ""
    if raw.lower().endswith(".git"):
        raw = raw[:-4]
    return raw if _SKILLS_SOURCE.fullmatch(raw) else ""


def _classify_modelscope(tool: str, argv: list[str], cwd: str) -> Request:
    args = argv[1:]
    if not args or args[0] != "download":
        return _pass(tool, argv, cwd)
    repo = ""
    revision = ""
    repo_type = "model"
    i = 1
    while i < len(args):
        tok = args[i]
        if tok.startswith("-"):
            name, eq, val = tok.partition("=")
            if name in ("--model", "--dataset", "--repo-type", "--revision"):
                if eq:
                    got = val
                    i += 1
                elif i + 1 < len(args):
                    got = args[i + 1]
                    i += 2
                else:
                    got = ""
                    i += 1
                if name in ("--model", "--dataset"):
                    repo = got
                    repo_type = "model" if name == "--model" else "dataset"
                elif name == "--repo-type":
                    repo_type = (got or "model").lower()
                else:
                    revision = got
                continue
            if name in _MS_VALUE and not eq:
                i += 2
                continue
            i += 1
            continue
        if not repo:
            repo = tok
        i += 1
    if not repo:
        return _pass(tool, argv, cwd)
    repo_id = _hf_repo_id(repo)
    if not repo_id:
        return _unassessed(
            tool, argv, cwd, "invalid ModelScope repository", action="download", manager=tool
        )
    prefix = "datasets/" if repo_type in ("dataset", "datasets") else ""
    target = f"https://www.modelscope.ai/{prefix}{repo_id}"
    meta = {
        "assessable": True,
        "repo_id": repo_id,
        "repo_type": repo_type,
        "revision": revision,
        "target": target,
    }
    return _fetch(
        tool, argv, cwd, action="download", subject=target, manager=tool, run_now=False, meta=meta
    )


def _classify_openface(tool: str, argv: list[str], cwd: str) -> Request:
    args = argv[1:]
    if not args or args[0] != "pull":
        return _pass(tool, argv, cwd)
    repo = ""
    repo_type = "model"
    i = 1
    while i < len(args):
        tok = args[i]
        if tok.startswith("-"):
            name, eq, val = tok.partition("=")
            if name in ("--repo", "--type"):
                if eq:
                    got = val
                    i += 1
                elif i + 1 < len(args):
                    got = args[i + 1]
                    i += 2
                else:
                    got = ""
                    i += 1
                if name == "--repo":
                    repo = got
                else:
                    repo_type = (got or "model").lower()
                continue
            if name in _OPENFACE_VALUE and not eq:
                i += 2
                continue
            i += 1
            continue
        if not repo:
            repo = tok
        i += 1
    if not repo:
        return _pass(tool, argv, cwd)
    repo_id = str(repo).strip().strip("/")
    if not _SKILLS_SOURCE.fullmatch(repo_id):
        return _unassessed(
            tool, argv, cwd, "invalid OpenFace repository", action="download", manager=tool
        )
    prefix = "datasets/" if repo_type == "dataset" else ""
    target = f"https://huggingface.co/{prefix}{repo_id}"
    meta = {
        "assessable": True,
        "repo_id": repo_id,
        "repo_type": repo_type,
        "revision": "",
        "target": target,
    }
    return _fetch(
        tool, argv, cwd, action="download", subject=target, manager=tool, run_now=False, meta=meta
    )


# --- skills ---------------------------------------------------------------------
_SKILLS_PACKAGES = ("skills", "add-skill")
_SKILLS_READ_ONLY_SUBS = frozenset(
    {"list", "ls", "find", "help", "version", "--help", "-h", "--version", "-v"}
)
_RUNNER_REGISTRY_OPTIONS = (
    "--registry",
    "--userconfig",
    "--index",
    "--index-url",
    "--extra-index-url",
    "--find-links",
)


def _skills_version_ok(version: str | None) -> bool:
    if not version or version == "latest":
        return True
    return version in ("1", "^1", "~1", "1.x") or version.startswith("1.")


_RUNNER_PRE_VALUE = (
    _NPM_PRE_VALUE
    | _NPM_RUN_VALUE
    | _PNPM_PRE_VALUE
    | _YARN_PRE_VALUE
    | {"--dir", "--config", "--node-options", "--shell", "--call", "--spec", "--from"}
)


def _runner_package_spec(argv: list[str]) -> str:
    """The npm package spec a runner invocation resolves (honors -p/--package).

    Only options before the first positional count; `-p` after a positional belongs
    to the command being run (for example `npx skills add SRC -p` is the skills CLI's
    own --project option).
    """
    from .runners import parse_runner_invocation

    inv = parse_runner_invocation(argv)
    head = Path(argv[0]).name
    rest: list[str] = []
    if head == "npm":
        for j, tok in enumerate(argv[1:], start=1):
            if tok in ("exec", "x", "exe"):
                rest = argv[j + 1 :]
                break
    else:
        rest = argv[1:]
    k = 0
    while k < len(rest):
        tok = rest[k]
        if tok == "--":
            break
        if tok in ("-p", "--package"):
            if k + 1 < len(rest):
                return rest[k + 1]
        if tok.startswith("--package="):
            return tok.partition("=")[2]
        if tok.startswith("-") and tok != "-":
            name, eq, _val = tok.partition("=")
            if name in _RUNNER_PRE_VALUE and not eq:
                k += 2
                continue
            k += 1
            continue
        break
    if inv.package_spec:
        return inv.package_spec
    if head == "npm" and rest:
        pos, _opts, _unknown = _split_args(rest, 0, _NPM_RUN_VALUE, _NPM_RUN_BOOL)
        if pos:
            return pos[0][1]
    return ""


def _runner_skills(tool: str, argv: list[str], cwd: str, env: Mapping[str, str]) -> Request | None:
    """Recognize `npx/pnpm dlx/yarn dlx/bunx/npm exec skills ...` before the runner path.

    Only when the runner actually resolves the exact `skills`/`add-skill` package (at an
    accepted version) without a custom registry; anything else falls through to the
    normal runner assessment.
    """
    from .skills_cli import parse_skills_cli

    if tool in ("pnpm", "yarn") and argv[1:2] != ["dlx"]:
        return None
    if _npm_registry_override(_config_dir_from_argv(cwd, argv, env), env):
        return None
    for tok in argv:
        if tok.partition("=")[0] in _RUNNER_REGISTRY_OPTIONS:
            return None
    call = parse_skills_cli(argv, cwd=cwd, env=dict(env) if env is not None else None)
    if call is None:
        return None
    spec = _runner_package_spec(argv)
    if not spec:
        return None
    name, version = _split_pkg_spec(spec, "npm")
    if name not in _SKILLS_PACKAGES:
        return None
    if not _skills_version_ok(version):
        if version and version.startswith("npm:"):
            return None
        return _unassessed(
            tool,
            argv,
            cwd,
            f"skills CLI version {version!r} is not assessed",
            action="execute" if tool in ("npx", "bunx") else "install",
            manager=tool,
            run_now=True,
        )
    return _skills_call_request(tool, argv, cwd, call)


def _classify_skills(tool: str, argv: list[str], cwd: str, env: Mapping[str, str]) -> Request:
    from .skills_cli import parse_skills_cli

    if _help_or_version(argv, tool) or argv[1:2] in (["list"], ["help"], ["version"]):
        return _pass(tool, argv, cwd)
    call = parse_skills_cli(argv, cwd=cwd, env=dict(env) if env is not None else None)
    if call is None:
        return _pass(tool, argv, cwd)
    return _skills_call_request(tool, argv, cwd, call)


def _skills_call_request(tool: str, argv: list[str], cwd: str, call: Any) -> Request:
    if call.action != "install" or call.source is None:
        sub = str(getattr(call, "subcommand", "") or "")
        if call.action == "unsupported" and sub in _SKILLS_READ_ONLY_SUBS:
            return _pass(tool, argv, cwd)
        return _unassessed(
            tool,
            argv,
            cwd,
            call.reason or f"unsupported skills invocation ({call.action})",
            action="install",
            manager=tool,
            run_now=True,
        )
    source = call.source
    selectors = list(
        dict.fromkeys([*(call.selectors or []), *([source.selector] if source.selector else [])])
    )
    selector = selectors[0] if selectors else ""
    meta = {
        "assessable": True,
        "source": source.target,
        "skill_selector": selector,
        "skill_selectors": selectors,
        "ref": source.ref or "",
        "original": source.original,
        "kind": "skills",
        "source_kind": source.kind,
    }
    manager = f"{tool} skills" if tool in ("npx", "bunx", "npm", "pnpm", "yarn") else tool
    return _fetch(
        tool,
        argv,
        cwd,
        action="install",
        subject=source.target,
        manager=manager,
        run_now=True,
        meta=meta,
    )

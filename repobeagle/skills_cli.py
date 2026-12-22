"""Parse the `skills` npm CLI invocations that fetch third-party skill content.

Mirrors the CLI grammar for `skills add|use|install <source>` closely enough to
identify the exact source, and fails closed on ambiguous flags, multiple sources,
lockfile commands, and unsupported source forms instead of scanning the CLI repo.
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass
from pathlib import Path

from .runners import NPM_BOOL, NPM_VALUE, _split_tokens, parse_runner_invocation
from .skills_source import SkillsSource, SkillsSourceError, resolve_skills_source

ADD_BOOL = {
    "-h",
    "--help",
    "-y",
    "--yes",
    "-g",
    "--global",
    "-p",
    "--project",
    "-l",
    "--list",
    "--all",
    "--copy",
    "--symlink",
    "--full-depth",
    "--no-full-depth",
    "--include-internal",
    "--no-include-internal",
    "--no-lockfile",
    "--no-telemetry",
    "--no-config",
    "--json",
    "-q",
    "--quiet",
    "--bypass-audit",
    "--audit",
    "--gitignore",
    "--no-gitignore",
    "--color",
    "--no-color",
}
ADD_VALUE = {"--metadata", "--rename"}
ADD_LIST = {"-a", "--agent", "-s", "--skill", "--exclude", "--subagent"}
USE_BOOL = {
    "-h",
    "--help",
    "--full-depth",
    "--no-full-depth",
    "--bypass-audit",
    "--audit",
    "--no-config",
    "--color",
    "--no-color",
}
USE_VALUE = {"-s", "--skill"}
USE_LIST = {"-a", "--agent"}
LOCKFILE_COMMANDS = {"update", "upgrade", "sync", "experimental_sync", "experimental_install"}
VERSION_RE = re.compile(r"^1\.\d+(?:\.\d+)?$")
ENV_BOOL = {"-i", "--ignore-environment", "-", "-0", "--null", "-v", "--debug"}
ENV_VALUE = {"-u", "--unset", "-C", "--chdir"}
ENV_SPLIT = {"-S", "--split-string"}
NPM_GLOBAL_VALUE = {
    "-p",
    "--package",
    "--prefix",
    "--registry",
    "--userconfig",
    "--cache",
    "--loglevel",
    "--workspace",
    "-w",
    "--location",
    "--tag",
}
NPM_DROP_BOOL = {
    "-y",
    "--yes",
    "-s",
    "--silent",
    "-q",
    "--quiet",
    "--color",
    "--no-color",
    "--ignore-scripts",
    "--no-audit",
    "--no-fund",
    "--global",
    "-g",
}
NPM_DROP_VALUE = {
    "--loglevel",
    "--userconfig",
    "--registry",
    "--cache",
    "--tag",
    "--location",
    "--workspace",
    "-w",
    "--prefix",
}
SOURCE_CHANGING_OPTIONS = {
    "npm": {"--prefix", "--workspace", "-w", "--location"},
    "pnpm": {"-C", "--dir", "--workspace-root", "-w", "--filter"},
    "yarn": {"--cwd"},
    "bun": {"--cwd", "--env-file"},
}
PNPM_GLOBAL_VALUE = NPM_GLOBAL_VALUE | {"-C", "--dir", "--filter"}
YARN_GLOBAL_VALUE = NPM_GLOBAL_VALUE | {"--cwd"}
WRAPPER_NAMES = {
    "env",
    "npx",
    "bunx",
    "pnpm",
    "yarn",
    "npm",
    "bun",
    "sh",
    "bash",
    "dash",
    "zsh",
    "node",
    "python",
    "python3",
    "perl",
    "ruby",
    "php",
    "timeout",
    "nice",
    "nohup",
    "setsid",
    "command",
    "exec",
    "stdbuf",
    "xargs",
}
BUN_GLOBAL_VALUE = {
    "--cwd",
    "--env-file",
    "--config",
    "-c",
    "--preload",
    "-r",
    "--conditions",
    "--define",
    "-d",
    "--tsconfig-override",
}


@dataclass(frozen=True)
class SkillsCliCall:
    action: str  # install | lockfile | unsupported
    subcommand: str = ""
    source: SkillsSource | None = None
    selectors: tuple[str, ...] = ()
    version: str | None = None
    reason: str = ""


def _package_token(argv: list[str]) -> str | None:
    """First package token after a known npm runner, ignoring known options."""
    head = Path(argv[0]).name
    rest = list(argv[1:])
    if head in ("pnpm", "yarn") and rest[:1] == ["dlx"]:
        rest = rest[1:]
    elif head not in ("npx", "bunx"):
        return None
    pos, _opts, _unknown, after_sep, _sep = _split_tokens(rest, NPM_BOOL, NPM_VALUE)
    if not pos and after_sep:
        pos = after_sep
    if not pos:
        return None
    spec = pos[0]
    if spec.startswith("@"):
        return None
    return Path(spec).name.split("@", 1)[0]


def _expanded_tokens(tokens: list[str]) -> list[str]:
    out = []
    for tok in tokens:
        if tok.startswith("-S") and len(tok) > 2:
            out.append(tok[2:])
        elif tok.startswith("--split-string="):
            out.append(tok.split("=", 1)[1])
        else:
            out.append(tok)
    return out


def _mentions_skills(tokens: list[str]) -> bool:
    joined = " ".join(_expanded_tokens(tokens))
    return bool(
        re.search(r"(?<![A-Za-z0-9_.-])(?:skills|add-skill)(?![A-Za-z0-9_.-])", joined)
    )


def _looks_like_skills_command(tokens: list[str]) -> bool:
    expanded = _expanded_tokens(tokens)
    subcommands = {
        "add",
        "a",
        "use",
        "install",
        "i",
        "update",
        "upgrade",
        "sync",
        "experimental_sync",
        "experimental_install",
        "list",
        "find",
        "init",
    }
    for i, tok in enumerate(expanded):
        name = Path(tok).name.split("@", 1)[0]
        if name in ("skills", "add-skill"):
            if i + 1 < len(expanded) and expanded[i + 1] in subcommands:
                return True
    joined = " ".join(expanded)
    subs = "|".join(sorted(subcommands))
    return bool(
        re.search(
            r"(?<![A-Za-z0-9_.-])(?:skills|add-skill)(?![A-Za-z0-9_.-])\s+"
            rf"(?:{subs})(?![A-Za-z0-9_.-])",
            joined,
        )
    )


def _is_env_assignment(token: str) -> bool:
    if "=" not in token or token.startswith("-"):
        return False
    name, _value = token.split("=", 1)
    return bool(name)


def _strip_env_prefix(
    argv: list[str], base_cwd: str | None, base_env: dict[str, str] | None
) -> tuple[list[str] | None, bool, dict[str, str] | None, str | None]:
    """Strip leading `env` options/assignments and apply their effects."""
    raw = list(argv)
    effective_env: dict[str, str] | None = None
    effective_cwd: str | None = None
    while raw and Path(raw[0]).name == "env":
        if effective_env is None:
            effective_env = dict(base_env if base_env is not None else os.environ)
        if effective_cwd is None:
            effective_cwd = base_cwd if base_cwd is not None else os.getcwd()
        rest = raw[1:]
        i = 0
        split_seen = False
        while i < len(rest):
            token = rest[i]
            if token == "--":
                i += 1
                break
            if token in ENV_BOOL:
                if token in ("-i", "--ignore-environment", "-"):
                    effective_env.clear()
                i += 1
                continue
            if token in ENV_VALUE:
                if i + 1 >= len(rest):
                    return None, True, None, None
                value = rest[i + 1]
                if token in ("-u", "--unset"):
                    effective_env.pop(value, None)
                else:
                    p = Path(value)
                    effective_cwd = str(
                        p if p.is_absolute() else Path(effective_cwd) / p
                    )
                i += 2
                continue
            if token.startswith("--unset="):
                effective_env.pop(token.split("=", 1)[1], None)
                i += 1
                continue
            if token.startswith("--chdir="):
                value = token.split("=", 1)[1]
                p = Path(value)
                effective_cwd = str(p if p.is_absolute() else Path(effective_cwd) / p)
                i += 1
                continue
            if token in ENV_SPLIT or token.startswith("--split-string=") or token.startswith("-S"):
                split_seen = True
                if token in ENV_SPLIT and i + 1 >= len(rest):
                    return None, True, None, None
                i += 2 if token in ENV_SPLIT else 1
                continue
            if token.startswith("-") and token != "-":
                return None, True, None, None
            if _is_env_assignment(token):
                name, value = token.split("=", 1)
                effective_env[name] = value
                i += 1
                continue
            break
        while i < len(rest):
            token = rest[i]
            if token in ENV_BOOL:
                if token in ("-i", "--ignore-environment", "-"):
                    effective_env.clear()
                i += 1
                continue
            if _is_env_assignment(token):
                name, value = token.split("=", 1)
                effective_env[name] = value
                i += 1
                continue
            break
        if split_seen:
            return None, True, None, None
        raw = rest[i:]
    return raw, False, effective_env, effective_cwd


def _alias_index(
    raw: list[str], names: set[str], value_opts: set[str] | None = None
) -> int | None:
    value_opts = NPM_GLOBAL_VALUE if value_opts is None else value_opts
    i = 1
    while i < len(raw):
        token = raw[i]
        if token == "--":
            return None
        if token in names:
            return i
        if token.startswith("-") and token != "-":
            name, eq, _value = token.partition("=")
            if not eq and name in value_opts:
                i += 2
            else:
                i += 1
            continue
        return None
    return None


def _option_name(token: str) -> str:
    return token.partition("=")[0]


def _is_sensitive_option(token: str, sensitive: set[str]) -> bool:
    if _option_name(token) in sensitive:
        return True
    if token.startswith("-") and not token.startswith("--") and len(token) > 2:
        return token[:2] in sensitive
    return False


def _filter_runner_options(
    tokens: list[str], sensitive: set[str]
) -> list[str] | None:
    out: list[str] = []
    i = 0
    while i < len(tokens):
        token = tokens[i]
        if token == "--":
            out.extend(tokens[i:])
            break
        if _is_sensitive_option(token, sensitive):
            return None
        name = _option_name(token)
        if name in NPM_DROP_BOOL:
            i += 1
            continue
        if name in NPM_DROP_VALUE:
            if "=" in token:
                i += 1
            elif i + 1 < len(tokens):
                i += 2
            else:
                return None
            continue
        out.append(token)
        i += 1
    return out


def _drop_separator_before_skills(raw: list[str]) -> list[str]:
    try:
        sep = raw.index("--", 1)
    except ValueError:
        return raw
    if sep + 1 >= len(raw) or raw[sep + 1] not in ("skills", "add-skill"):
        return raw
    prefix = raw[:sep]
    if any(
        tok in ("-p", "--package") or tok.startswith("--package=") for tok in prefix[1:]
    ):
        return raw
    return raw[:sep] + raw[sep + 1 :]


def _normalize_skills_argv(
    argv: list[str], base_cwd: str | None, base_env: dict[str, str] | None
) -> tuple[list[str] | None, bool, dict[str, str] | None, str | None]:
    """Canonicalize env/exec/bun-x/npx-- forms and return effective env/cwd."""
    raw, ambiguous, effective_env, effective_cwd = _strip_env_prefix(argv, base_cwd, base_env)
    if raw is None:
        return None, ambiguous, None, None
    if not raw:
        return raw, False, effective_env, effective_cwd
    head = Path(raw[0]).name
    if head in ("npm", "pnpm", "yarn"):
        value_opts = {"pnpm": PNPM_GLOBAL_VALUE, "yarn": YARN_GLOBAL_VALUE}.get(
            head, NPM_GLOBAL_VALUE
        )
        names = {"exec", "x"} if head == "npm" else {"exec", "x", "dlx"}
        idx = _alias_index(raw, names, value_opts)
        if idx is not None:
            sensitive = SOURCE_CHANGING_OPTIONS.get(head, set())
            prefix = raw[1:idx]
            if any(_is_sensitive_option(tok, sensitive) for tok in prefix):
                return None, True, None, None
            after = _filter_runner_options(raw[idx + 1 :], sensitive)
            if after is None:
                return None, True, None, None
            raw = ["npx", *after] if head == "npm" else [head, "dlx", *after]
            head = "npx" if head == "npm" else head
    elif head == "bun":
        idx = _alias_index(raw, {"x"}, BUN_GLOBAL_VALUE)
        if idx is not None:
            sensitive = SOURCE_CHANGING_OPTIONS["bun"]
            prefix = raw[1:idx]
            if any(_is_sensitive_option(tok, sensitive) for tok in prefix):
                return None, True, None, None
            raw = ["bunx", *raw[idx + 1 :]]
            head = "bunx"
    if head == "bunx" and any(
        tok in ("-p", "--package") or tok.startswith("--package=") for tok in raw[1:]
    ):
        raw = ["npx", *raw[1:]]
        head = "npx"
    if head == "npx":
        raw = _drop_separator_before_skills(raw)
    elif head in ("pnpm", "yarn") and raw[1:2] == ["dlx"]:
        rest = _drop_separator_before_skills(["npx", *raw[2:]])
        raw = [head, "dlx", *rest[1:]]
    return raw, False, effective_env, effective_cwd


def _parse_command_args(
    tokens: list[str],
    bool_opts: set[str],
    value_opts: set[str],
    list_opts: set[str],
) -> tuple[list[str], list[str]]:
    positionals: list[str] = []
    selectors: list[str] = []
    i = 0
    after_dash = False
    while i < len(tokens):
        token = tokens[i]
        if after_dash:
            positionals.append(token)
            i += 1
            continue
        if token == "--":
            after_dash = True
            i += 1
            continue
        if token.startswith("--"):
            name, eq, value = token.partition("=")
            if name in bool_opts:
                if eq:
                    raise SkillsSourceError(f"{name} takes no value")
                i += 1
                continue
            if name in value_opts:
                if not eq:
                    if i + 1 >= len(tokens) or tokens[i + 1].startswith("-"):
                        raise SkillsSourceError(f"{name} requires a value")
                    value = tokens[i + 1]
                    i += 2
                else:
                    if not value:
                        raise SkillsSourceError(f"{name} requires a value")
                    i += 1
                if name == "--skill":
                    selectors.append(value)
                continue
            if name in list_opts:
                if eq:
                    if not value:
                        raise SkillsSourceError(f"{name} requires a value")
                    values = [value]
                    i += 1
                else:
                    if i + 1 >= len(tokens) or tokens[i + 1].startswith("-"):
                        raise SkillsSourceError(f"{name} requires a value")
                    i += 1
                    values = []
                    while i < len(tokens) and tokens[i] != "--" and not tokens[i].startswith("-"):
                        values.append(tokens[i])
                        i += 1
                if name == "--skill":
                    selectors.extend(values)
                continue
            raise SkillsSourceError(f"unsupported skills CLI option {name}")
        if token.startswith("-") and token != "-":
            body = token[1:]
            j = 0
            while j < len(body):
                short = "-" + body[j]
                if short in bool_opts:
                    j += 1
                    continue
                if short in value_opts or short in list_opts:
                    rest = body[j + 1 :]
                    inline = bool(rest)
                    if rest.startswith("="):
                        rest = rest[1:]
                    if inline:
                        if not rest:
                            raise SkillsSourceError(f"{short} requires a value")
                        value = rest
                    else:
                        if i + 1 >= len(tokens) or tokens[i + 1].startswith("-"):
                            raise SkillsSourceError(f"{short} requires a value")
                        i += 1
                        value = tokens[i]
                    if short in value_opts:
                        if short == "-s":
                            selectors.append(value)
                        i += 1
                    else:
                        values = [value]
                        if not inline:
                            while (
                                i + 1 < len(tokens)
                                and tokens[i + 1] != "--"
                                and not tokens[i + 1].startswith("-")
                            ):
                                i += 1
                                values.append(tokens[i])
                        if short == "-s":
                            selectors.extend(values)
                        i += 1
                    break
                raise SkillsSourceError(f"unsupported skills CLI option {token}")
            else:
                i += 1
            continue
        positionals.append(token)
        i += 1
    return positionals, selectors


def _handle_skills_args(
    args: list[str],
    version: str | None,
    cwd: str | None,
    env: dict[str, str] | None,
) -> SkillsCliCall:
    if not args:
        return SkillsCliCall(
            "unsupported",
            "",
            None,
            (),
            version,
            "skills CLI invocation has no subcommand; use skills add|use|install <source>",
        )
    sub = args[0]
    rest = args[1:]
    if sub in ("add", "a", "install", "i"):
        if "-h" in rest or "--help" in rest:
            return SkillsCliCall(
                "unsupported",
                sub,
                None,
                (),
                version,
                f"skills {sub} --help is not an install; use skills {sub} <source>",
            )
        try:
            positionals, selectors = _parse_command_args(rest, ADD_BOOL, ADD_VALUE, ADD_LIST)
        except SkillsSourceError as ex:
            return SkillsCliCall("unsupported", sub, None, (), version, str(ex))
        if sub in ("install", "i") and not positionals:
            return SkillsCliCall(
                "lockfile",
                sub,
                None,
                tuple(selectors),
                version,
                "skills install without a source restores skills-lock.json; "
                "scan each locked source explicitly or pass the source",
            )
        return _install_call(sub, positionals, selectors, version, cwd, env)
    if sub == "use":
        if "-h" in rest or "--help" in rest:
            return SkillsCliCall(
                "unsupported",
                sub,
                None,
                (),
                version,
                "skills use --help is not an install; use skills use <source>",
            )
        try:
            positionals, selectors = _parse_command_args(rest, USE_BOOL, USE_VALUE, USE_LIST)
        except SkillsSourceError as ex:
            return SkillsCliCall("unsupported", sub, None, (), version, str(ex))
        return _install_call(sub, positionals, selectors, version, cwd, env)
    if sub in LOCKFILE_COMMANDS:
        return SkillsCliCall(
            "unsupported",
            sub,
            None,
            (),
            version,
            f"skills {sub} fetches skill content from skills-lock.json or package.json; "
            "scan each source explicitly instead",
        )
    return SkillsCliCall(
        "unsupported",
        sub,
        None,
        (),
        version,
        f"skills {sub} is not a supported install command; run only scans "
        "skills add|use|install <source>",
    )


def _install_call(
    sub: str,
    positionals: list[str],
    selectors: list[str],
    version: str | None,
    cwd: str | None,
    env: dict[str, str] | None,
) -> SkillsCliCall:
    if len(positionals) != 1:
        reason = (
            f"skills {sub} requires exactly one source argument"
            if not positionals
            else f"skills {sub} takes one source argument; got {len(positionals)}"
        )
        return SkillsCliCall("unsupported", sub, None, tuple(selectors), version, reason)
    try:
        source = resolve_skills_source(positionals[0], cwd=cwd, env=env)
    except SkillsSourceError as ex:
        return SkillsCliCall("unsupported", sub, None, tuple(selectors), version, str(ex))
    return SkillsCliCall("install", sub, source, tuple(selectors), version, "")


def parse_skills_cli(
    argv: list[str], *, cwd: str | None = None, env: dict[str, str] | None = None
) -> SkillsCliCall | None:
    """Return a skills CLI call when argv is an npm `skills` install; else None.

    Raises nothing: unsupported or ambiguous invocations return an `unsupported` call
    so `run` refuses instead of falling back to scanning the CLI package.
    """
    raw = [str(a) for a in argv]
    if not raw:
        return None
    if any(
        tok == "--call"
        or tok.startswith("--call=")
        or tok == "-c"
        or tok.startswith("-c=")
        for tok in raw
    ) and _mentions_skills(raw):
        return SkillsCliCall(
            "unsupported",
            "",
            None,
            (),
            None,
            "unsupported skills CLI invocation: --call shell commands are not parsed",
        )
    norm, ambiguous_env, effective_env, effective_cwd = _normalize_skills_argv(
        raw, cwd, env
    )
    if norm is None:
        if ambiguous_env:
            return SkillsCliCall(
                "unsupported",
                "",
                None,
                (),
                None,
                "ambiguous env invocation; run it without env options",
            )
        return None
    if not norm:
        return None
    cwd = effective_cwd if effective_cwd is not None else cwd
    env = effective_env if effective_env is not None else env
    head = Path(norm[0]).name
    if head in ("skills", "add-skill"):
        return _handle_skills_args(norm[1:], None, cwd, env)
    inv = parse_runner_invocation(norm)
    if inv.manager not in ("npx", "bunx", "pnpm", "yarn"):
        if _looks_like_skills_command(norm[1:]):
            return SkillsCliCall(
                "unsupported",
                "",
                None,
                (),
                None,
                f"unsupported skills CLI invocation: {inv.reason or 'unrecognized runner form'}",
            )
        return None
    if inv.manager in ("pnpm", "yarn") and inv.subcommand != "dlx":
        return None
    if inv.ambiguous:
        if _package_token(norm) in ("skills", "add-skill") or _mentions_skills(norm[1:]):
            return SkillsCliCall(
                "unsupported",
                "",
                None,
                (),
                None,
                f"unsupported skills CLI invocation: {inv.reason}",
            )
        return None
    package_name = Path(inv.package or "").name
    if package_name not in ("skills", "add-skill"):
        if package_name == "env":
            stripped, amb, _env, _cwd = _strip_env_prefix(
                ["env", *inv.args], None, None
            )
            if stripped is None and amb:
                return SkillsCliCall(
                    "unsupported",
                    "",
                    None,
                    (),
                    None,
                    "ambiguous env-wrapped skills CLI invocation",
                )
            if stripped and _mentions_skills(stripped):
                return SkillsCliCall(
                    "unsupported",
                    "",
                    None,
                    (),
                    None,
                    "unsupported skills CLI invocation wrapped by env",
                )
        if _mentions_skills(inv.args):
            return SkillsCliCall(
                "unsupported",
                "",
                None,
                (),
                None,
                f"unsupported skills CLI invocation wrapped by {package_name}",
            )
        return None
    version = inv.version
    if version and version != "latest" and not VERSION_RE.fullmatch(version):
        return SkillsCliCall(
            "unsupported",
            "",
            None,
            (),
            version,
            f"skills CLI version {version!r} is not verified by this parser; "
            "omit the pin or use 1.x",
        )
    args = list(inv.args)
    packaged = any(k in ("-p", "--package") for k, _v in inv.options)
    if packaged and args[:1] and args[0] in ("skills", "add-skill"):
        args = args[1:]
    return _handle_skills_args(args, version, cwd, env)

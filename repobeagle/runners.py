"""Enforced runner bindings, leases and optional isolated execution (T23).

Bindings consume only sealed distributions or prepared private environments. They
preserve argument boundaries, version selection and user arguments, reject ambiguous
invocations before execution, and never fall back to the original floating runner.
Execution requires a valid lease matching the final digest, action and policy.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .cargo_adapter import describe_cargo_binding
from .dependencies import Platform
from .npm_adapter import describe_npm_binding
from .pypi_adapter import describe_pypi_binding, normalize_name

SUPPORTED_RUNNER_PLATFORMS = {
    ("linux", "x86_64"),
    ("linux", "amd64"),
    ("linux", "aarch64"),
    ("linux", "arm64"),
    ("darwin", "x86_64"),
    ("darwin", "aarch64"),
    ("darwin", "arm64"),
    ("win32", "amd64"),
    ("win32", "x86_64"),
    ("windows", "amd64"),
    ("windows", "x86_64"),
}
MODEL_MANAGERS = {
    "hf": "huggingface",
    "huggingface-cli": "huggingface",
    "modelscope": "modelscope",
    "ms": "modelscope",
    "ms-hub": "modelscope",
    "openface": "openface",
}
NPM_BOOL = {
    "-y",
    "--yes",
    "-q",
    "--quiet",
    "--no-install",
    "--offline",
    "--prefer-offline",
    "--ignore-existing",
    "--always-spawn",
}
NPM_VALUE = {
    "-p",
    "--package",
    "--node-options",
    "--registry",
    "--cache",
    "--userconfig",
    "--prefix",
    "--shell",
}
PIPX_BOOL = {
    "-q",
    "--quiet",
    "--verbose",
    "-v",
    "--include-deps",
    "--no-cache",
    "--force",
    "--system-site-packages",
}
PIPX_VALUE = {"--spec", "--python", "--pip-args", "--index-url", "--extra-index-url"}
UVX_BOOL = {"--offline", "--no-index", "--no-cache", "-q", "--quiet", "--isolated", "--no-project"}
UVX_VALUE = {
    "--from",
    "--with",
    "--python",
    "--index",
    "--index-url",
    "--extra-index-url",
    "--cache-dir",
    "--directory",
    "--project",
    "--constraints",
}
CARGO_BOOL = {
    "--locked",
    "--offline",
    "-q",
    "--quiet",
    "--bins",
    "--no-default-features",
    "--force",
}
CARGO_VALUE = {
    "--version",
    "--features",
    "--target",
    "--root",
    "--git",
    "--branch",
    "--tag",
    "--rev",
    "--path",
    "--locked",
}
CARGO_DYNAMIC = {"--git", "--branch", "--tag", "--rev", "--path"}


@dataclass
class RunnerInvocation:
    raw_argv: list[str]
    manager: str | None = None
    ecosystem: str | None = None
    subcommand: str | None = None
    package: str | None = None
    package_spec: str | None = None
    version: str | None = None
    args: list[str] = field(default_factory=list)
    options: list[tuple[str, str | None]] = field(default_factory=list)
    ambiguous: bool = False
    reason: str = ""
    separator_index: int | None = None
    dynamic_source: bool = False

    @property
    def is_model(self) -> bool:
        return self.ecosystem in ("huggingface", "modelscope", "openface")

    def to_dict(self) -> dict[str, Any]:
        return {
            "manager": self.manager,
            "ecosystem": self.ecosystem,
            "subcommand": self.subcommand,
            "package": self.package,
            "package_spec": self.package_spec,
            "version": self.version,
            "args": list(self.args),
            "options": [list(o) for o in self.options],
            "ambiguous": self.ambiguous,
            "reason": self.reason,
            "separator_index": self.separator_index,
            "dynamic_source": self.dynamic_source,
        }


def _split_tokens(
    tokens: list[str],
    bool_opts: set[str],
    value_opts: set[str],
    separator_ends_options: bool = True,
    stop_at_positional: bool = True,
):
    positionals: list[str] = []
    opts: list[tuple[str, str | None]] = []
    unknown: list[str] = []
    after_sep: list[str] = []
    sep_idx = None
    i = 0
    while i < len(tokens):
        t = tokens[i]
        if stop_at_positional and positionals:
            if t == "--":
                sep_idx = i
                after_sep = tokens[i + 1 :]
                break
            after_sep = tokens[i:]
            break
        if t == "--" and separator_ends_options:
            sep_idx = i
            after_sep = tokens[i + 1 :]
            break
        if t.startswith("--") and "=" in t:
            name, value = t.split("=", 1)
            if name in value_opts:
                opts.append((name, value))
            elif name in bool_opts:
                unknown.append(t)
            else:
                unknown.append(name)
            i += 1
            continue
        if t in bool_opts:
            opts.append((t, None))
            i += 1
            continue
        if t in value_opts:
            if i + 1 >= len(tokens):
                unknown.append(t)
                i += 1
                continue
            opts.append((t, tokens[i + 1]))
            i += 2
            continue
        if t.startswith("-") and t != "-":
            # Short clusters like -yq
            if (
                t.startswith("-")
                and not t.startswith("--")
                and len(t) > 2
                and all("-" + c in bool_opts for c in t[1:])
            ):
                for c in t[1:]:
                    opts.append(("-" + c, None))
            else:
                unknown.append(t)
            i += 1
            continue
        positionals.append(t)
        i += 1
    return positionals, opts, unknown, after_sep, sep_idx


def _split_package_spec(spec: str, ecosystem: str | None) -> tuple[str, str | None]:
    s = str(spec or "").strip()
    version = None
    if ecosystem == "npm":
        if s.startswith("@"):
            parts = s.split("@")
            if len(parts) >= 3:
                version = parts[-1]
                s = "@" + parts[1]
        elif "@" in s:
            s, version = s.rsplit("@", 1)
    elif ecosystem == "pypi":
        if "==" in s:
            s, version = s.split("==", 1)
        elif "@" in s:
            s, version = s.split("@", 1)
        s = s.split("[", 1)[0]
    elif ecosystem == "cargo":
        if "@" in s:
            s, version = s.rsplit("@", 1)
    return s, version


def parse_runner_invocation(argv: list[str]) -> RunnerInvocation:
    raw = [str(a) for a in argv]
    inv = RunnerInvocation(raw_argv=raw)
    if not raw:
        inv.ambiguous = True
        inv.reason = "empty command"
        return inv
    head = Path(raw[0]).name
    rest = raw[1:]
    if head in MODEL_MANAGERS:
        if head in ("hf", "huggingface-cli", "modelscope", "ms", "ms-hub") and (
            not rest or rest[0] != "download"
        ):
            inv.manager = head
            inv.ecosystem = MODEL_MANAGERS[head]
            inv.ambiguous = True
            inv.reason = f"{head} only binds download commands"
            return inv
        if head == "openface" and (not rest or rest[0] != "pull"):
            inv.manager = head
            inv.ecosystem = MODEL_MANAGERS[head]
            inv.ambiguous = True
            inv.reason = "openface only binds pull commands"
            return inv
        inv.manager = head
        inv.ecosystem = MODEL_MANAGERS[head]
        inv.subcommand = rest[0] if rest else None
        return inv
    if head == "npx":
        inv.manager = "npx"
        inv.ecosystem = "npm"
        pos, opts, unknown, after_sep, sep = _split_tokens(rest, NPM_BOOL, NPM_VALUE)
        inv.options = opts
        inv.separator_index = (sep + 1) if sep is not None else None
        if unknown:
            inv.ambiguous = True
            inv.reason = f"unsupported or ambiguous npx option(s): {' '.join(unknown)}"
            return inv
        pkgs = [v for k, v in opts if k in ("-p", "--package")]
        if len(pkgs) > 1:
            inv.ambiguous = True
            inv.reason = "multiple --package selections are ambiguous"
            return inv
        if pkgs and pos:
            inv.ambiguous = True
            inv.reason = "both --package and a positional command are ambiguous"
            return inv
        for k, _v in opts:
            if k in (
                "--node-options",
                "--registry",
                "--cache",
                "--userconfig",
                "--prefix",
                "--shell",
            ):
                inv.ambiguous = True
                inv.reason = f"runner option {k} changes resolution or execution environment"
                return inv
        spec = pkgs[0] if pkgs else (pos[0] if pos else None)
        if not spec:
            inv.ambiguous = True
            inv.reason = "no package named"
            return inv
        inv.package_spec = spec
        inv.package, inv.version = _split_package_spec(spec, "npm")
        inv.args = (pos[1:] if not pkgs else pos) + after_sep
        return inv
    if head in ("pnpm", "yarn") and rest[:1] == ["dlx"]:
        inv.manager = head
        inv.subcommand = "dlx"
        inv.ecosystem = "npm"
        pos, opts, unknown, after_sep, sep = _split_tokens(rest[1:], NPM_BOOL, NPM_VALUE)
        inv.options = opts
        inv.separator_index = (sep + 2) if sep is not None else None
        if unknown:
            inv.ambiguous = True
            inv.reason = f"unsupported or ambiguous {head} dlx option(s): {' '.join(unknown)}"
            return inv
        pkgs = [v for k, v in opts if k in ("-p", "--package")]
        if len(pkgs) > 1 or (pkgs and pos):
            inv.ambiguous = True
            inv.reason = "multiple or ambiguous package selections"
            return inv
        spec = pkgs[0] if pkgs else (pos[0] if pos else None)
        if not spec:
            inv.ambiguous = True
            inv.reason = "no package named"
            return inv
        inv.package_spec = spec
        inv.package, inv.version = _split_package_spec(spec, "npm")
        inv.args = (pos[1:] if not pkgs else pos) + after_sep
        return inv
    if head == "bunx":
        inv.manager = "bunx"
        inv.ecosystem = "npm"
        pos, opts, unknown, after_sep, sep = _split_tokens(rest, NPM_BOOL, NPM_VALUE)
        inv.options = opts
        inv.separator_index = (sep + 1) if sep is not None else None
        if unknown:
            inv.ambiguous = True
            inv.reason = f"unsupported or ambiguous bunx option(s): {' '.join(unknown)}"
            return inv
        if not pos:
            inv.ambiguous = True
            inv.reason = "no package named"
            return inv
        inv.package_spec = pos[0]
        inv.package, inv.version = _split_package_spec(pos[0], "npm")
        inv.args = pos[1:] + after_sep
        return inv
    if head == "pipx" and rest[:1] == ["run"]:
        inv.manager = "pipx"
        inv.subcommand = "run"
        inv.ecosystem = "pypi"
        pos, opts, unknown, after_sep, sep = _split_tokens(rest[1:], PIPX_BOOL, PIPX_VALUE)
        inv.options = opts
        inv.separator_index = (sep + 2) if sep is not None else None
        if unknown:
            inv.ambiguous = True
            inv.reason = f"unsupported or ambiguous pipx option(s): {' '.join(unknown)}"
            return inv
        specs = [v for k, v in opts if k == "--spec"]
        if len(specs) > 1 or (specs and pos):
            inv.ambiguous = True
            inv.reason = "multiple or ambiguous pipx package selections"
            return inv
        for k, _v in opts:
            if k in ("--python", "--pip-args", "--index-url", "--extra-index-url"):
                inv.ambiguous = True
                inv.reason = f"runner option {k} changes interpreter or resolution"
                return inv
        spec = specs[0] if specs else (pos[0] if pos else None)
        if not spec:
            inv.ambiguous = True
            inv.reason = "no package named"
            return inv
        inv.package_spec = spec
        inv.package, inv.version = _split_package_spec(spec, "pypi")
        inv.package = normalize_name(inv.package)
        inv.args = (pos[1:] if not specs else pos) + after_sep
        return inv
    if head == "uvx":
        inv.manager = "uvx"
        inv.ecosystem = "pypi"
        pos, opts, unknown, after_sep, sep = _split_tokens(rest, UVX_BOOL, UVX_VALUE)
        inv.options = opts
        inv.separator_index = (sep + 1) if sep is not None else None
        if unknown:
            inv.ambiguous = True
            inv.reason = f"unsupported or ambiguous uvx option(s): {' '.join(unknown)}"
            return inv
        froms = [v for k, v in opts if k == "--from"]
        withs = [v for k, v in opts if k == "--with"]
        if len(froms) > 1 or withs or (froms and pos):
            inv.ambiguous = True
            inv.reason = "multiple or ambiguous uvx package selections"
            return inv
        for k, _v in opts:
            if k in (
                "--python",
                "--index",
                "--index-url",
                "--extra-index-url",
                "--cache-dir",
                "--directory",
                "--project",
                "--constraints",
            ):
                inv.ambiguous = True
                inv.reason = f"runner option {k} changes interpreter, resolution or environment"
                return inv
        spec = froms[0] if froms else (pos[0] if pos else None)
        if not spec:
            inv.ambiguous = True
            inv.reason = "no package named"
            return inv
        inv.package_spec = spec
        inv.package, inv.version = _split_package_spec(spec, "pypi")
        inv.package = normalize_name(inv.package)
        inv.args = (pos[1:] if not froms else pos) + after_sep
        return inv
    if head == "cargo" and rest[:1] == ["install"]:
        inv.manager = "cargo"
        inv.subcommand = "install"
        inv.ecosystem = "cargo"
        pos, opts, unknown, after_sep, sep = _split_tokens(
            rest[1:], CARGO_BOOL, CARGO_VALUE, stop_at_positional=False
        )
        inv.options = opts
        inv.separator_index = (sep + 2) if sep is not None else None
        if unknown:
            inv.ambiguous = True
            inv.reason = f"unsupported or ambiguous cargo option(s): {' '.join(unknown)}"
            return inv
        for k, _v in opts:
            if k in CARGO_DYNAMIC:
                inv.dynamic_source = True
                inv.ambiguous = True
                inv.reason = f"cargo option {k} selects a dynamic or local source; locked offline resolution required"
                return inv
            if k == "--root":
                inv.ambiguous = True
                inv.reason = "cargo --root would write outside the private install root"
                return inv
        if len(pos) > 1:
            inv.ambiguous = True
            inv.reason = "multiple crate names are ambiguous"
            return inv
        if not pos:
            inv.ambiguous = True
            inv.reason = "no crate named"
            return inv
        inv.package_spec = pos[0]
        inv.package, inv.version = _split_package_spec(pos[0], "cargo")
        vers = [v for k, v in opts if k == "--version"]
        if vers and len(vers) == 1:
            inv.version = vers[0]
        inv.args = pos[1:] + after_sep
        return inv
    return inv


def _platform_supported(platform: Platform | Mapping[str, Any] | str | None) -> bool:
    if platform is None:
        return True
    try:
        plat = platform if isinstance(platform, Platform) else Platform.parse(platform)
    except Exception:
        return False
    return (plat.os, plat.arch) in SUPPORTED_RUNNER_PLATFORMS


def _exact_version(value: str | None) -> str | None:
    if not value:
        return None
    v = str(value).strip()
    if v.startswith("="):
        v = v[1:]
    return v if re.fullmatch(r"v?\d+(?:\.\d+){0,2}(?:[-+][0-9A-Za-z.-]+)?", v) else None


def _offered_files(offline_set: Mapping[str, Any] | None) -> list[dict[str, Any]]:
    if not isinstance(offline_set, Mapping):
        return []
    out = []
    for d in offline_set.get("distributions") or []:
        if isinstance(d, Mapping):
            out.append(
                {
                    "name": d.get("name"),
                    "version": d.get("version"),
                    "digest": d.get("digest"),
                    "path": d.get("path"),
                    "ecosystem": d.get("ecosystem"),
                }
            )
    return out


def argv_digest(argv: list[str]) -> str:
    return (
        "sha256:"
        + hashlib.sha256(
            json.dumps([str(x) for x in argv], sort_keys=True, separators=(",", ":")).encode(
                "utf-8"
            )
        ).hexdigest()
    )


def environment_digest(env: Mapping[str, Any] | None) -> str:
    return (
        "sha256:"
        + hashlib.sha256(
            json.dumps(
                {str(k): str(v) for k, v in (env or {}).items()},
                sort_keys=True,
                separators=(",", ":"),
            ).encode("utf-8")
        ).hexdigest()
    )


def resolve_runtime(argv: list[str], env: Mapping[str, Any] | None = None) -> tuple[str, str]:
    """Resolve argv[0] using the final execution environment's PATH; return (path, identity)."""
    exe_path = str(argv[0]) if argv else ""
    if not exe_path:
        return "", ""
    if os.path.isabs(exe_path):
        resolved = exe_path
    else:
        if env is None:
            search_path = os.environ.get("PATH", "")
        elif "PATH" in env:
            search_path = str(env.get("PATH") or "")
        else:
            search_path = ""
        resolved = (shutil.which(exe_path, path=search_path) or "") if search_path else ""
    if not resolved:
        return "", ""
    try:
        rp = Path(resolved).resolve()
        st = rp.stat()
        if rp.is_file():
            return str(rp), f"{rp}:{st.st_size}:{st.st_mtime_ns}"
    except OSError:
        pass
    return "", ""


def runtime_identity_for_argv(argv: list[str], env: Mapping[str, Any] | None = None) -> str:
    _resolved, identity = resolve_runtime(argv, env)
    return identity


def make_lease(
    *,
    digest: str,
    action: str,
    policy_digest: str,
    argv_digest: str,
    environment_digest: str,
    runtime_identity: str,
    decision_outcome: str = "ALLOW",
    ttl_seconds: int = 300,
    now: float | None = None,
    extra: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    if not argv_digest or not environment_digest or not runtime_identity:
        raise ValueError(
            "execution lease requires argv_digest, environment_digest and runtime_identity"
        )
    issued = time.time() if now is None else float(now)
    lease = {
        "lease_id": "lease:"
        + hashlib.sha256(f"{digest}|{action}|{policy_digest}|{issued}".encode()).hexdigest()[:24],
        "subject_digest": digest,
        "action": action,
        "policy_digest": policy_digest,
        "argv_digest": argv_digest,
        "environment_digest": environment_digest,
        "runtime_identity": runtime_identity,
        "decision_outcome": decision_outcome,
        "issued_at": issued,
        "expires_at": issued + ttl_seconds,
    }
    if extra:
        for k, v in dict(extra).items():
            if k not in lease:
                lease[k] = v
    return lease


def verify_lease(
    lease: Mapping[str, Any] | None,
    *,
    digest: str,
    action: str,
    policy_digest: str | None = None,
    now: float | None = None,
) -> tuple[bool, str]:
    if not isinstance(lease, Mapping):
        return False, "missing execution lease"
    if lease.get("decision_outcome") != "ALLOW":
        return False, f"lease decision is {lease.get('decision_outcome')!r}, not ALLOW"
    if lease.get("subject_digest") != digest:
        return False, "lease subject digest does not match the verified artifact digest"
    if lease.get("action") != action:
        return False, f"lease action {lease.get('action')!r} does not match {action!r}"
    if policy_digest is not None and lease.get("policy_digest") != policy_digest:
        return False, "lease policy digest does not match current policy"
    if (
        not lease.get("argv_digest")
        or not lease.get("environment_digest")
        or not lease.get("runtime_identity")
    ):
        return False, "lease is missing required argv/environment/runtime bindings"
    t = time.time() if now is None else float(now)
    try:
        if t > float(lease.get("expires_at") or 0):
            return False, "execution lease expired"
        if t + 5 < float(lease.get("issued_at") or 0):
            return False, "execution lease issued in the future"
    except (TypeError, ValueError):
        return False, "execution lease has invalid timestamps"
    return True, "ok"


def bind_runner(
    argv: list[str],
    *,
    offline_set: Mapping[str, Any] | None = None,
    private_env: Mapping[str, Any] | None = None,
    vendor: Mapping[str, Any] | None = None,
    lockfile_text: str | None = None,
    resolution: Any = None,
    verified_snapshot: Mapping[str, Any] | None = None,
    cargo_available: bool | None = None,
    platform: Platform | Mapping[str, Any] | str | None = None,
    action: str = "execute",
    repo_override: str | None = None,
    decision: Mapping[str, Any] | None = None,
    lease: Mapping[str, Any] | None = None,
    digest: str | None = None,
    policy_digest: str | None = None,
    isolation: Mapping[str, Any] | None = None,
    now: float | None = None,
) -> dict[str, Any]:
    inv = parse_runner_invocation(argv)
    base: dict[str, Any] = {
        "invocation": inv.to_dict(),
        "action": action,
        "original_argv": list(argv),
        "allowed": False,
        "supported": False,
        "advisory": False,
        "offered_files": _offered_files(offline_set),
    }
    if inv.ambiguous:
        return {**base, "reason": inv.reason or "ambiguous invocation"}
    if not _platform_supported(platform):
        return {**base, "reason": "unsupported runner platform"}
    if decision is not None:
        outcome = str(decision.get("outcome") or "").upper()
        if outcome != "ALLOW":
            return {
                **base,
                "reason": f"policy decision {outcome or 'UNKNOWN'} does not allow execution",
                "decision": dict(decision),
            }
        if decision.get("action") and decision.get("action") != action:
            return {
                **base,
                "reason": f"policy decision action {decision.get('action')!r} does not match {action!r}",
            }
        if (
            decision.get("policy_digest")
            and policy_digest
            and decision.get("policy_digest") != policy_digest
        ):
            return {**base, "reason": "policy decision digest mismatch"}
        if decision.get("subject_digest") and digest and decision.get("subject_digest") != digest:
            return {**base, "reason": "policy decision subject digest mismatch"}
        if policy_digest is None:
            policy_digest = decision.get("policy_digest")
    if lease is not None and digest:
        ok, why = verify_lease(
            lease, digest=digest, action=action, policy_digest=policy_digest, now=now
        )
        if not ok:
            return {**base, "reason": why}
    if inv.manager is None:
        if repo_override:
            return {
                **base,
                "allowed": True,
                "supported": False,
                "advisory": True,
                "argv": list(argv),
                "env": None,
                "reason": "explicit --repo is advisory for an unrelated arbitrary command; command boundaries are not bound",
            }
        return {**base, "reason": "cannot bind arbitrary command without --repo"}
    if inv.is_model:
        if not verified_snapshot or not verified_snapshot.get("verified"):
            return {
                **base,
                "reason": "model download requires a verified acquisition snapshot; refusing to run the original downloader",
            }
        get_argv = verified_snapshot.get("get_argv")
        if not get_argv:
            return {**base, "reason": "verified acquisition snapshot has no handoff command"}
        return {
            **base,
            "allowed": True,
            "supported": True,
            "route": "verified-acquisition",
            "argv": list(get_argv),
            "env": None,
            "requires_private_env": True,
            "reason": "routed through verified acquisition; original downloader is not executed",
        }
    if isolation is not None and not isolation.get("supported"):
        return {**base, "reason": "requested isolation boundary is unavailable"}
    # npm family
    if inv.ecosystem == "npm":
        if inv.manager != "npx":
            res = describe_npm_binding(inv.manager, argv[1:], offline_set or {})
            return {
                **base,
                "advisory": bool(res.get("advisory")),
                "offered_files": _offered_files(offline_set),
                "reason": res.get("reason")
                or "manager can re-resolve dependencies; verified files are offered instead",
            }
        exact = _exact_version(inv.version)
        packages = (
            (offline_set or {}).get("distributions") if isinstance(offline_set, Mapping) else None
        )
        if not packages:
            return {**base, "reason": "no sealed offline npm artifacts"}
        match = next((p for p in packages if p.get("name") == inv.package), None)
        if match is None:
            return {**base, "reason": f"{inv.package} is not in the sealed offline set"}
        if exact and str(match.get("version")) != exact.lstrip("v"):
            return {
                **base,
                "reason": f"sealed npm distribution version {match.get('version')!r} does not match requested {exact!r}",
            }
        res = describe_npm_binding(
            "npx", [inv.package_spec or inv.package or "", *inv.args], offline_set or {}
        )
        if not res.get("supported"):
            return {
                **base,
                "reason": res.get("reason") or "npx binding unavailable",
                "advisory": bool(res.get("advisory")),
            }
        env = dict(res.get("env") or {})
        cache_dir = (offline_set or {}).get("cache_dir") or (offline_set or {}).get("private_dir")
        if cache_dir:
            env["npm_config_cache"] = str(cache_dir)
        return {
            **base,
            "allowed": True,
            "supported": True,
            "argv": res["argv"],
            "env": env,
            "requires_private_env": True,
            "distribution": res.get("distribution"),
            "selected_version": match.get("version"),
            "reason": "bound to sealed npm package bin",
        }
    # pypi family
    if inv.ecosystem == "pypi":
        exact = _exact_version(inv.version)
        dists = (
            (private_env or {}).get("distributions") if isinstance(private_env, Mapping) else None
        )
        if dists:
            match = next(
                (d for d in dists if normalize_name(str(d.get("name") or "")) == inv.package), None
            )
            if match is None:
                return {
                    **base,
                    "reason": f"{inv.package} is not in the prepared private environment",
                }
            if exact and str(match.get("version")) != exact:
                return {
                    **base,
                    "reason": f"sealed PyPI distribution version {match.get('version')!r} does not match requested {exact!r}",
                }
        if inv.manager == "pipx":
            binding_argv = ["run"] + list(argv[2:])
        else:
            binding_argv = list(argv[1:])
        res = describe_pypi_binding(inv.manager, binding_argv, private_env or {})
        if not res.get("supported"):
            return {
                **base,
                "reason": res.get("reason") or "pypi binding unavailable",
                "advisory": bool(res.get("advisory")),
            }
        env = dict(res.get("env") or {})
        if isinstance(private_env, Mapping) and private_env.get("home"):
            env["HOME"] = str(private_env["home"])
        if isinstance(private_env, Mapping) and private_env.get("cache_dir"):
            env["XDG_CACHE_HOME"] = str(private_env["cache_dir"])
        return {
            **base,
            "allowed": True,
            "supported": True,
            "argv": res["argv"],
            "env": env,
            "requires_private_env": True,
            "distribution": res.get("distribution"),
            "selected_version": exact
            or (
                next(
                    (
                        d.get("version")
                        for d in (dists or [])
                        if normalize_name(str(d.get("name") or "")) == inv.package
                    ),
                    None,
                )
            ),
            "reason": "bound to prepared private PyPI environment",
        }
    # cargo
    if inv.ecosystem == "cargo":
        res = describe_cargo_binding(
            "cargo",
            ["install", *argv[2:]],
            offline_set=offline_set,
            vendor=vendor,
            lockfile_text=lockfile_text,
            resolution=resolution,
            cargo_available=cargo_available,
        )
        if not res.get("supported"):
            return {
                **base,
                "reason": res.get("reason") or "cargo binding unavailable",
                "advisory": bool(res.get("advisory")),
            }
        exact = _exact_version(inv.version)
        dists = (
            (offline_set or {}).get("distributions") if isinstance(offline_set, Mapping) else None
        )
        if dists and inv.package:
            match = next((d for d in dists if d.get("name") == inv.package), None)
            if match is None:
                return {**base, "reason": f"{inv.package} is not in the sealed offline Cargo set"}
            if exact and str(match.get("version")) != exact:
                return {
                    **base,
                    "reason": f"sealed Cargo distribution version {match.get('version')!r} does not match requested {exact!r}",
                }
        return {
            **base,
            "allowed": True,
            "supported": True,
            "argv": res["argv"],
            "env": res.get("env") or {},
            "requires_private_env": True,
            "requires_reinspection": bool(res.get("requires_reinspection")),
            "compile_and_execute": bool(res.get("compile_and_execute")),
            "reason": "bound to locked offline Cargo vendor set",
        }
    return {**base, "reason": "unsupported runner manager"}


def execute_bound(
    binding: Mapping[str, Any],
    *,
    lease: Mapping[str, Any] | None,
    digest: str,
    action: str,
    policy_digest: str | None,
    launcher: Callable[..., Any],
    now: float | None = None,
    isolation: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Run a bound command only when binding, lease and isolation all permit it."""
    if not binding.get("allowed") or not binding.get("supported"):
        return {
            "ran": False,
            "reason": binding.get("reason") or "runner not bound",
            "advisory": bool(binding.get("advisory")),
            "offered_files": binding.get("offered_files") or [],
        }
    if binding.get("advisory"):
        return {
            "ran": False,
            "reason": "advisory bindings never execute",
            "advisory": True,
            "offered_files": binding.get("offered_files") or [],
        }
    if binding.get("action") and binding.get("action") != action:
        return {
            "ran": False,
            "reason": f"binding action {binding.get('action')!r} does not match {action!r}",
        }
    if binding.get("requires_isolation") and (not isolation or not isolation.get("supported")):
        return {"ran": False, "reason": "missing supported isolation boundary"}
    ok, why = verify_lease(
        lease, digest=digest, action=action, policy_digest=policy_digest, now=now
    )
    if not ok:
        return {"ran": False, "reason": why}
    argv = list(binding.get("argv") or [])
    if not argv:
        return {"ran": False, "reason": "binding produced no argv"}
    if "env" not in binding or not isinstance(binding.get("env"), Mapping):
        return {"ran": False, "reason": "binding has no prepared execution environment"}
    env = dict(binding["env"])
    if lease:
        if lease.get("argv_digest") != argv_digest(argv):
            return {"ran": False, "reason": "lease argv digest does not match the bound command"}
        if lease.get("environment_digest") != environment_digest(env):
            return {
                "ran": False,
                "reason": "lease environment digest does not match the final environment",
            }
    resolved_executable, computed_runtime = resolve_runtime(argv, env)
    if not resolved_executable or not computed_runtime:
        return {
            "ran": False,
            "reason": "runtime identity could not be resolved in the final environment",
        }
    launch_argv = [resolved_executable] + argv[1:]
    if lease and lease.get("runtime_identity") != computed_runtime:
        return {
            "ran": False,
            "reason": "lease runtime identity does not match the resolved runtime",
        }
    try:
        result = launcher(launch_argv, env=env)
    except TypeError as ex:
        return {
            "ran": False,
            "reason": f"launcher contract rejected the prepared environment: {ex}",
        }
    if isinstance(result, Mapping):
        code = result.get("returncode", result.get("exit_code"))
    else:
        code = result
    return {
        "ran": True,
        "exit_code": code,
        "argv": launch_argv,
        "env": env,
        "advisory": bool(binding.get("advisory")),
        "requires_reinspection": bool(binding.get("requires_reinspection")),
        "lease_id": (lease or {}).get("lease_id"),
    }

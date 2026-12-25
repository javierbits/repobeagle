"""Frozen contracts for the default-on shim gate (`repobeagle on`).

This module is the single shared interface between the classifier, the guard, the
shim installer, the CLI and the agent hooks. It contains only pure data, constants
and pure functions; it never runs a subprocess, reads the network or touches files
outside the manifest helpers.

Protocol (frozen):

    repobeagle _shim check <tool> [--real PATH] [--pid PID] [--tty] [--strict] -- <argv...>

writes exactly one tab-separated token line to stdout and any human notice to stderr:

    proceed              exec the real tool unchanged
    pin\\t<quoted argv>   exec the real tool with the shell-quoted full argv, dropping argv[0]
                         (the shim does `eval "set -- $A"; shift; exec "$REAL" "$@"`)
    verify\\t<id>         exec the real tool, then run `repobeagle _shim verify <id>`
    skip\\t<real path>    do not use that real binary; resolve the next one on PATH
    hold\\t<code>         exit with code (1 REVIEW, 2 BLOCK, 3 INSUFFICIENT, 4 ERROR)

    repobeagle _shim verify <id>

exits 0 when the post-check passed, 2 when it failed (e.g. clone HEAD moved) and 3
when verification was unavailable and should be reported without failing the command
(the shim exits 2 only on verify exit 2; otherwise it keeps the real tool's exit code).

The shim exports BEAGLE_SHIM_SEEN="<real>#<cwd-hash>:<argv-hash>;" before every exec
so a wrapper that re-enters the same tool with the same arguments in the same working
directory (same process or a child) is skipped instead of looping; a nested call with
different arguments or directory is still assessed. After 32 re-entries for one
real+cwd pair (a wrapper that rewrites arguments), that real binary is skipped too.
Non-trigger commands check the same key in the shell before exec.

The shim never trusts the exit code of `_shim check` alone: a traceback also exits 1,
so only a parsed token line can signal a hold. Missing/garbled output fails open with
a warning unless `BEAGLE_SHIM_STRICT=1` is exported, in which case the shim exits 4.

Module ownership (parallel work packages):

    shim_classify.py  classify(tool, argv, cwd, env) -> Request
    shim_guard.py     assess(request, budget) -> Assessment
                      dispose(assessment, strict, tty, run_now, approve) -> Disposition
                      shim_main(argv) -> int
    shims.py          turn_on(opts) -> int, turn_off(opts) -> int
                      coverage() -> dict, defers(segment) -> tuple[bool, str]
                      strip_path(env) -> None
"""

from __future__ import annotations

import json
import os
import shlex
import time
from collections.abc import Mapping, MutableMapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

# --- schema / protocol versions -------------------------------------------------
SCHEMA_VERSION = 1
MANIFEST_SCHEMA = "repobeagle-shim-manifest"
CHECK_SCHEMA = "repobeagle-shim-check"
STATUS_SCHEMA = "repobeagle-protection"

# --- exit codes (mirror the decision contract) ----------------------------------
EXIT_ALLOW = 0
EXIT_REVIEW = 1
EXIT_BLOCK = 2
EXIT_INSUFFICIENT = 3
EXIT_ERROR = 4
HOLD_CODES = frozenset({EXIT_REVIEW, EXIT_BLOCK, EXIT_INSUFFICIENT, EXIT_ERROR})

# --- outcomes -------------------------------------------------------------------
ALLOW = "ALLOW"
REVIEW = "REVIEW"
BLOCK = "BLOCK"
INSUFFICIENT = "INSUFFICIENT"
ERROR = "ERROR"
OUTCOMES = (ALLOW, REVIEW, BLOCK, INSUFFICIENT, ERROR)

# --- token kinds ----------------------------------------------------------------
PROCEED = "proceed"
PIN = "pin"
VERIFY = "verify"
SKIP = "skip"
HOLD = "hold"
TOKEN_KINDS = (PROCEED, PIN, VERIFY, SKIP, HOLD)
TAB = "\t"

# --- environment variables ------------------------------------------------------
ENV_STATE = "BEAGLE_STATE_HOME"
ENV_APPROVE = "BEAGLE_APPROVE"
ENV_STRICT = "BEAGLE_SHIM_STRICT"
ENV_SEEN = "BEAGLE_SHIM_SEEN"
ENV_CI = "CI"

# --- state layout (under <state_root>/shims) ------------------------------------
SHIMS_DIRNAME = "shims"
BIN_DIRNAME = "bin"
ENV_SH_NAME = "env.sh"
MANIFEST_NAME = "manifest.json"
LOG_NAME = "log.ndjson"
PENDING_DIRNAME = "pending"

# --- shell rc markers (modeled on hook.py) --------------------------------------
SHELL_START = "# >>> repobeagle shims >>>"
SHELL_END = "# <<< repobeagle shims <<<"

# --- tools and triggers ---------------------------------------------------------
# Tools that get a shim when present on PATH at `on` time. `uv`, `bun` and `docker`
# are deliberately NOT shimmed in v1 and are listed as uncovered.
SHIM_TOOLS = (
    "git",
    "npm",
    "pnpm",
    "yarn",
    "npx",
    "bunx",
    "pip",
    "pip3",
    "pipx",
    "uvx",
    "cargo",
    "hf",
    "huggingface-cli",
    "modelscope",
    "openface",
    "skills",
    "add-skill",
)

# Tools whose every invocation can fetch or execute something (no trigger word
# needed). The shim calls `_shim check` on every invocation for these.
ALWAYS_TRIGGER = frozenset({"npx", "bunx", "uvx", "pipx", "skills", "add-skill"})

# Honest, always-listed coverage gaps. The status output must print these; never
# claim the guard is a sandbox.
UNCOVERED = (
    "absolute paths to real tools",
    "reset or replaced PATH",
    "activated virtualenv pip",
    "python -m pip",
    "pip download and wheel",
    "later PATH prepends (nvm/pyenv switching)",
    "shell functions and aliases",
    "GUI-launched apps",
    "uv, bun and docker",
    "direct downloads (curl/wget/browser)",
)

# Local log caps: only non-ALLOW decisions are recorded, never sent anywhere.
LOG_MAX_BYTES = 256 * 1024
LOG_KEEP_LINES = 200
DEFAULT_BUDGET_SECONDS = 60.0

# --- binding vocabulary ---------------------------------------------------------
BINDING_UNBOUND = "unbound"
BINDING_PREFLIGHT = "preflight"
BINDING_PINNED = "pinned"
BINDING_HEAD = "head"
BINDING_VERIFIED = "verified"


# --- dataclasses ----------------------------------------------------------------
@dataclass(frozen=True)
class Request:
    """One classified tool invocation. `kind == "pass"` means exec unchanged."""

    tool: str
    argv: tuple[str, ...]
    cwd: str = ""
    kind: str = "pass"  # "fetch" | "pass"
    action: str = ""  # decision action: open|install|download|execute
    subject: str = ""  # canonical subject (URL/package/model/skill source)
    manager: str = ""  # npx|uvx|pip|hf|git|...
    run_now: bool = False  # executes code or install hooks during this command
    pin: tuple[int, str] | None = None  # (argv index, replacement arg)
    ref: str = ""  # immutable commit/revision when already known
    meta: Mapping[str, Any] = field(default_factory=dict)

    @property
    def is_pass(self) -> bool:
        return self.kind == "pass"

    @property
    def pin_argv(self) -> tuple[str, ...] | None:
        """Full pinned argv from meta['pin_argv'], else from (index, replacement)."""
        override = self.meta.get("pin_argv")
        if isinstance(override, (list, tuple)) and all(isinstance(x, str) for x in override):
            return tuple(override)
        if self.pin is not None:
            idx, value = self.pin
            argv = list(self.argv)
            if 0 <= idx < len(argv):
                argv[idx] = value
                return tuple(argv)
        return None


@dataclass(frozen=True)
class Assessment:
    """The guard's verdict for one Request. `outcome` uses the decision vocabulary."""

    outcome: str = ERROR
    reason: str = ""
    next_step: str = ""
    reason_codes: tuple[str, ...] = ()
    subject_digest: str = ""
    binding: str = BINDING_UNBOUND
    tool: str = ""
    subject: str = ""
    action: str = ""
    details: Mapping[str, Any] = field(default_factory=dict)

    @property
    def review_required(self) -> bool:
        return self.outcome == INSUFFICIENT and "REVIEW_REQUIRED" in self.reason_codes

    def to_dict(self) -> dict[str, Any]:
        return {
            "outcome": self.outcome,
            "reason": self.reason,
            "next_step": self.next_step,
            "reason_codes": sorted(set(self.reason_codes)),
            "subject_digest": self.subject_digest,
            "binding": self.binding,
            "tool": self.tool,
            "subject": self.subject,
            "action": self.action,
            "details": dict(self.details),
        }


@dataclass(frozen=True)
class Token:
    """One protocol token line. `arg` is the raw payload after the first tab."""

    kind: str = PROCEED
    arg: str = ""

    def line(self) -> str:
        return self.kind if not self.arg else f"{self.kind}{TAB}{self.arg}"

    @property
    def code(self) -> int:
        if self.kind == HOLD:
            return int(self.arg)
        return 0


@dataclass(frozen=True)
class Disposition:
    """What the handler should do with an Assessment, and what to tell the user."""

    token: Token = field(default_factory=Token)
    notice: str = ""
    log: bool = False
    ask: bool = False  # TTY REVIEW: prompt via /dev/tty; decline -> hold(ask_hold)
    ask_hold: int = EXIT_REVIEW
    binding: str = BINDING_UNBOUND
    uncovered: bool = False


# --- token helpers --------------------------------------------------------------
def make_token(kind: str, arg: str = "") -> Token:
    if kind not in TOKEN_KINDS:
        raise ValueError(f"unknown token kind: {kind!r}")
    if kind == HOLD:
        code = int(arg)
        if code not in HOLD_CODES:
            raise ValueError(f"hold code must be one of {sorted(HOLD_CODES)}")
        return Token(HOLD, str(code))
    if kind == PROCEED:
        return Token(PROCEED, "")
    if kind == SKIP and not arg:
        raise ValueError("skip token requires a real path")
    return Token(kind, arg)


def parse_token(line: str) -> Token | None:
    """Parse one stdout line; None when it is not a valid protocol token."""
    if not isinstance(line, str):
        return None
    text = line.rstrip("\r\n")
    if not text or "\n" in text:
        return None
    kind, _, arg = text.partition(TAB)
    try:
        return make_token(kind, arg)
    except (ValueError, TypeError):
        return None


def argv_token(argv: list[str] | tuple[str, ...]) -> Token:
    """Build a `pin` token carrying a shell-quoted full argv.

    Refuses control characters that would break the tab/newline protocol; the caller
    must fall back to a preflight (proceed) assessment in that case.
    """
    if any("\t" in str(a) or "\n" in str(a) or "\r" in str(a) for a in argv):
        raise ValueError("argv contains a tab or newline; cannot emit a pin token")
    return Token(PIN, shlex.join([str(a) for a in argv]))


# --- disposition (frozen table) -------------------------------------------------
def dispose(
    assessment: Assessment,
    *,
    strict: bool = False,
    tty: bool = False,
    run_now: bool = False,
    approve: bool = False,
) -> Disposition:
    """Apply the frozen disposition table.

    | outcome                     | run-now / install hooks   | other fetches          |
    | ALLOW                       | silent                    | silent                 |
    | REVIEW                      | TTY ask, else hold 1      | notice, log, proceed   |
    | INSUFFICIENT REVIEW_REQUIRED| as REVIEW, hold 3         | as REVIEW, notice      |
    | INSUFFICIENT                | NOT VERIFIED, log, proceed| same                   |
    | BLOCK                       | hold 2                    | hold 2                 |
    | ERROR / timeout             | warn, proceed             | warn, proceed          |

    `strict` holds INSUFFICIENT (3) and ERROR (4). BLOCK always holds. `approve`
    (BEAGLE_APPROVE matching the exact subject digest) only releases REVIEW and
    INSUFFICIENT-REVIEW_REQUIRED, is logged, and never releases BLOCK or strict holds.
    """
    outcome = assessment.outcome if assessment.outcome in OUTCOMES else ERROR
    binding = assessment.binding or BINDING_UNBOUND

    if outcome == ALLOW:
        return _disp(PROCEED, "", log=False, binding=binding)

    if outcome == BLOCK:
        notice = (
            "repobeagle: HELD BLOCK\n"
            f"  {assessment.reason or 'blocked by policy'}\n"
            + (f"  {assessment.next_step}\n" if assessment.next_step else "")
            + "  Use the trusted policy file, run `repobeagle off`, or invoke the real tool"
            " by absolute path."
        )
        return _disp(HOLD, EXIT_BLOCK, notice, binding=binding)

    if outcome == REVIEW or (outcome == INSUFFICIENT and assessment.review_required):
        hold_code = EXIT_REVIEW if outcome == REVIEW else EXIT_INSUFFICIENT
        label = "REVIEW" if outcome == REVIEW else "INSUFFICIENT (review required)"
        if strict and outcome == INSUFFICIENT:
            notice = _hold_notice(label, assessment, binding)
            return _disp(HOLD, EXIT_INSUFFICIENT, notice, binding=binding)
        if approve:
            subject = assessment.subject_digest or "this subject"
            notice = f"repobeagle: {label} approved via {ENV_APPROVE} for {subject}"
            return _disp(PROCEED, "", notice, binding=binding)
        if run_now:
            if tty:
                notice = (
                    f"repobeagle: {label}\n"
                    f"  {assessment.reason or 'review required'}\n"
                    + (f"  {assessment.next_step}\n" if assessment.next_step else "")
                    + "  Continue? [y/N] "
                )
                return _disp(PROCEED, "", notice, ask=True, ask_hold=hold_code, binding=binding)
            notice = _hold_notice(label, assessment, binding)
            return _disp(HOLD, hold_code, notice, binding=binding)
        notice = (
            f"repobeagle: {label} (continuing)\n"
            f"  {assessment.reason or 'review recommended'}\n"
            + (f"  {assessment.next_step}\n" if assessment.next_step else "")
        )
        return _disp(PROCEED, "", notice, binding=binding)

    if outcome == INSUFFICIENT:
        if strict:
            notice = _hold_notice("INSUFFICIENT", assessment, binding)
            return _disp(HOLD, EXIT_INSUFFICIENT, notice, binding=binding)
        notice = (
            "repobeagle: NOT VERIFIED (continuing)\n"
            f"  {assessment.reason or 'evidence is incomplete'}\n"
            + (f"  {assessment.next_step}\n" if assessment.next_step else "")
            + f"  Binding: {binding}. Transitive dependencies are not covered."
        )
        return _disp(PROCEED, "", notice, binding=binding)

    # ERROR: engine failure, timeout, malformed response.
    if strict:
        notice = _hold_notice("ERROR", assessment, binding)
        return _disp(HOLD, EXIT_ERROR, notice, binding=binding)
    notice = (
        f"repobeagle: check failed; proceeding unguarded\n  {assessment.reason or 'guard error'}"
    )
    return _disp(PROCEED, "", notice, binding=binding)


def _disp(
    kind: str,
    hold_code: int | str = "",
    notice: str = "",
    *,
    log: bool = True,
    ask: bool = False,
    ask_hold: int = EXIT_REVIEW,
    binding: str = BINDING_UNBOUND,
) -> Disposition:
    token = make_token(kind, str(hold_code)) if kind == HOLD else Token(kind, "")
    return Disposition(token, notice, log, ask, ask_hold, binding)


def _hold_notice(label: str, assessment: Assessment, binding: str) -> str:
    lines = [
        f"repobeagle: HELD {label}",
        f"  {assessment.reason or 'held'}",
    ]
    if assessment.next_step:
        lines.append(f"  {assessment.next_step}")
    if assessment.subject_digest:
        lines.append(f"  Approve this exact artifact: {ENV_APPROVE}={assessment.subject_digest}")
    lines.append(
        "  To bypass: run the real tool by absolute path, use `repobeagle off`,"
        " or change the trusted policy."
    )
    lines.append(f"  Binding: {binding}. Transitive dependencies are not covered.")
    return "\n".join(lines)


# --- manifest -------------------------------------------------------------------
@dataclass
class ShimManifest:
    """State written by `repobeagle on` and read by shims, status and hooks."""

    schema: str = MANIFEST_SCHEMA
    schema_version: int = SCHEMA_VERSION
    created_at: float = 0.0
    updated_at: float = 0.0
    strict: bool = False
    shim_dir: str = ""
    env_sh: str = ""
    state_root: str = ""
    shims: dict[str, str] = field(default_factory=dict)  # tool -> real path
    shells: list[dict[str, Any]] = field(default_factory=list)  # {shell, path, block_sha256}
    hooks: dict[str, Any] = field(default_factory=dict)  # {clients: [...], profile: "..."}
    client: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema": self.schema,
            "schema_version": self.schema_version,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
            "strict": self.strict,
            "shim_dir": self.shim_dir,
            "env_sh": self.env_sh,
            "state_root": self.state_root,
            "shims": dict(sorted(self.shims.items())),
            "shells": list(self.shells),
            "hooks": dict(self.hooks),
            "client": list(self.client),
        }

    @classmethod
    def from_dict(cls, doc: Mapping[str, Any]) -> ShimManifest:
        if not isinstance(doc, Mapping) or doc.get("schema") != MANIFEST_SCHEMA:
            raise ValueError("not a repobeagle shim manifest")
        if int(doc.get("schema_version") or 0) != SCHEMA_VERSION:
            raise ValueError(f"unsupported shim manifest version: {doc.get('schema_version')!r}")
        shims = doc.get("shims")
        shells = doc.get("shells")
        hooks = doc.get("hooks")
        return cls(
            created_at=float(doc.get("created_at") or 0.0),
            updated_at=float(doc.get("updated_at") or 0.0),
            strict=bool(doc.get("strict")),
            shim_dir=str(doc.get("shim_dir") or ""),
            env_sh=str(doc.get("env_sh") or ""),
            state_root=str(doc.get("state_root") or ""),
            shims={str(k): str(v) for k, v in shims.items()} if isinstance(shims, Mapping) else {},
            shells=[dict(s) for s in shells if isinstance(s, Mapping)]
            if isinstance(shells, list)
            else [],
            hooks=dict(hooks) if isinstance(hooks, Mapping) else {},
            client=[str(c) for c in doc.get("client") or []]
            if isinstance(doc.get("client"), list)
            else [],
        )


# --- state paths ----------------------------------------------------------------
def state_root(root: str | Path | None = None) -> Path:
    if root is not None:
        return Path(root)
    from .store import default_state_root

    return default_state_root()


def shim_root(root: str | Path | None = None) -> Path:
    return state_root(root) / SHIMS_DIRNAME


def shim_bin_dir(root: str | Path | None = None) -> Path:
    return shim_root(root) / BIN_DIRNAME


def env_sh_path(root: str | Path | None = None) -> Path:
    return shim_root(root) / ENV_SH_NAME


def manifest_path(root: str | Path | None = None) -> Path:
    return shim_root(root) / MANIFEST_NAME


def log_path(root: str | Path | None = None) -> Path:
    return shim_root(root) / LOG_NAME


def pending_dir(root: str | Path | None = None) -> Path:
    return shim_root(root) / PENDING_DIRNAME


def _ensure_dir(path: Path) -> Path:
    path.mkdir(parents=True, exist_ok=True, mode=0o700)
    try:
        os.chmod(path, 0o700)
    except OSError:
        pass
    return path


def load_manifest(root: str | Path | None = None) -> ShimManifest | None:
    path = manifest_path(root)
    try:
        doc = json.loads(path.read_text(encoding="utf-8"))
        return ShimManifest.from_dict(doc)
    except (OSError, ValueError, TypeError):
        return None


def save_manifest(manifest: ShimManifest, root: str | Path | None = None) -> Path:
    path = manifest_path(root)
    _ensure_dir(path.parent)
    manifest.state_root = str(state_root(root))
    manifest.updated_at = time.time()
    if not manifest.created_at:
        manifest.created_at = manifest.updated_at
    tmp = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    text = json.dumps(manifest.to_dict(), indent=2, sort_keys=True) + "\n"
    tmp.write_text(text, encoding="utf-8")
    try:
        os.chmod(tmp, 0o600)
    except OSError:
        pass
    os.replace(tmp, path)
    return path


# --- shared helpers -------------------------------------------------------------
def is_shim_active(root: str | Path | None = None) -> bool:
    return load_manifest(root) is not None


def env_approve_matches(assessment: Assessment, env: Mapping[str, str] | None = None) -> bool:
    digest = (assessment.subject_digest or "").strip()
    if not digest:
        return False
    value = str((env if env is not None else os.environ).get(ENV_APPROVE) or "").strip()
    return bool(value) and value == digest


def strict_enabled(manifest: ShimManifest | None, env: Mapping[str, str] | None = None) -> bool:
    source = env if env is not None else os.environ
    return bool(
        str(source.get(ENV_STRICT) or "") == "1" or (manifest is not None and manifest.strict)
    )


def strip_path_from(env: MutableMapping[str, str], shim_dir: str | Path) -> None:
    """Remove the shim directory from PATH in place (recursion guard)."""
    target = os.path.normpath(str(shim_dir))
    raw = env.get("PATH") or ""
    kept = [p for p in raw.split(os.pathsep) if p and os.path.normpath(p) != target]
    env["PATH"] = os.pathsep.join(kept)

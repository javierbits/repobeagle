#!/usr/bin/env python3
"""End-to-end tests for `repobeagle on`: shims, shell blocks, status and off.

Offline: fake real tools record their argv, and local bare Git repositories stand in
for remote origins. Covered here:

- `on`/`status`/`off` lifecycle, manifest, env.sh and idempotency
- exact argv pass-through (spaces, globs, empty arguments) with no notice
- a real BLOCK hold from scanning a local bare clone of tests/fixtures/trap-npm
- a clean local clone that proceeds (or emits a post-clone verify token)
- strict holds on an unresolvable origin and fail-open without strict
- a missing real tool exits 127
- garbled engine output fails open, and holds with BEAGLE_SHIM_STRICT=1
- shell rc blocks: add, idempotent, removed by off, byte-for-byte restore,
  user edits after the block survive, CI skips rc edits, drifted blocks preserved
"""

from __future__ import annotations

import json
import os
import shlex
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
REAL_GIT = shutil.which("git") or "/usr/bin/git"
SHELL_START = "# >>> repobeagle shims >>>"
SHELL_END = "# <<< repobeagle shims <<<"
fail = 0


def check(name, ok, detail=""):
    global fail
    print(("PASS " if ok else "FAIL ") + name + (f" — {detail}" if detail and not ok else ""))
    if not ok:
        fail = 1


def python_shebang():
    exe = sys.executable or ""
    return f"#!{exe}" if 0 < len(exe) < 110 else "#!/usr/bin/env python3"


def write_fake_tool(path: Path) -> None:
    """A fake real tool: records argv as JSON, optionally execs the real binary."""
    path.write_text(
        python_shebang() + "\n"
        "import json, os, sys\n"
        "log = os.environ.get('FAKE_TOOL_LOG')\n"
        "if log:\n"
        "    with open(log, 'a', encoding='utf-8') as fh:\n"
        "        fh.write(json.dumps(sys.argv[1:]) + '\\n')\n"
        "delegate = os.environ.get('FAKE_DELEGATE_TOOL')\n"
        "if delegate:\n"
        "    os.execv(delegate, [os.path.basename(delegate), *sys.argv[1:]])\n"
        "sys.exit(0)\n",
        encoding="utf-8",
    )
    path.chmod(0o755)


def write_rb_wrapper(path: Path) -> None:
    path.write_text(
        "#!/bin/sh\n"
        f'exec {shlex.quote(sys.executable)} {shlex.quote(str(ROOT / "repobeagle.py"))} "$@"\n',
        encoding="utf-8",
    )
    path.chmod(0o755)


def records(log: Path) -> list[list[str]]:
    if not log.exists():
        return []
    return [json.loads(line) for line in log.read_text(encoding="utf-8").splitlines() if line]


def garble_rb(text: str) -> str:
    """Replace the shim's `rb()` function body with a garbage-token emitter."""
    start = text.find("rb() {")
    if start == -1:
        start = text.find("rb(){")
    if start == -1:
        return text
    open_brace = text.find("{", start)
    depth = 0
    for i in range(open_brace, len(text)):
        if text[i] == "{":
            depth += 1
        elif text[i] == "}":
            depth -= 1
            if depth == 0:
                return text[:start] + "rb() { printf 'not-a-token\\n'; }" + text[i + 1 :]
    return text


def make_env(home, state, fakebin, rbdir, log, *, ci=False, extra=None):
    env = dict(os.environ)
    for key in ("CI", "BEAGLE_APPROVE", "BEAGLE_SHIM_STRICT"):
        env.pop(key, None)
    if ci:
        env["CI"] = "true"
    env["HOME"] = str(home)
    env["BEAGLE_STATE_HOME"] = str(state)
    env["XDG_CONFIG_HOME"] = str(home / ".config")
    env["XDG_CACHE_HOME"] = str(home / ".cache")
    env["XDG_STATE_HOME"] = str(home / ".local" / "state")
    env["BEAGLE_NO_UPDATE_CHECK"] = "1"
    env["BEAGLE_OFFLINE"] = "1"
    env["BEAGLE_NO_INDEX"] = "1"
    env["FAKE_TOOL_LOG"] = str(log)
    env["GIT_CONFIG_GLOBAL"] = os.devnull
    env["GIT_CONFIG_NOSYSTEM"] = "1"
    env["PATH"] = os.pathsep.join(
        [str(fakebin), str(rbdir), os.environ.get("PATH", "/usr/bin:/bin")]
    )
    if extra:
        env.update(extra)
    return env


def run_cli(args, env, cwd=None, timeout=120):
    return subprocess.run(
        [sys.executable, str(ROOT / "repobeagle.py"), *args],
        cwd=str(cwd or ROOT),
        env=env,
        capture_output=True,
        text=True,
        timeout=timeout,
    )


_pid_counter = 0


def direct_check(env, fake_git, tool_args, *, strict=False, cwd=None):
    """Invoke `_shim check` with a fresh PID so the loop guard never suppresses it."""
    global _pid_counter
    _pid_counter += 1
    argv = [
        "_shim",
        "check",
        "git",
        "--real",
        str(fake_git),
        "--pid",
        str(200000 + _pid_counter),
    ]
    if strict:
        argv.append("--strict")
    argv += ["--", *tool_args]
    return run_cli(argv, env, cwd=cwd)


def _git_env():
    return dict(os.environ, GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1")


def make_bare_repo(td: Path, name: str, fixture: Path | None) -> tuple[Path, str]:
    """Build a local bare Git repo (optionally seeded from a fixture directory)."""
    work = td / f"{name}-work"
    if fixture is not None:
        shutil.copytree(fixture, work)
    else:
        work.mkdir()
        (work / "README.md").write_text("hello\n", encoding="utf-8")
    base = [
        REAL_GIT,
        "-c",
        "core.hooksPath=/dev/null",
        "-c",
        "commit.gpgsign=false",
        "-c",
        "user.email=test@example.com",
        "-c",
        "user.name=test",
    ]
    env = _git_env()
    for args in (
        ["init", "-q", "-b", "main", str(work)],
        ["-C", str(work), "add", "-A"],
        ["-C", str(work), "commit", "-qm", "init"],
    ):
        subprocess.run([*base, *args], check=True, env=env, capture_output=True, timeout=60)
    sha = subprocess.run(
        [*base, "-C", str(work), "rev-parse", "HEAD"],
        check=True,
        env=env,
        capture_output=True,
        text=True,
        timeout=60,
    ).stdout.strip()
    bare = td / f"{name}.git"
    subprocess.run(
        [*base, "clone", "-q", "--bare", str(work), str(bare)],
        check=True,
        env=env,
        capture_output=True,
        timeout=60,
    )
    return bare, sha


def setup_dirs(td: Path, *tools: str):
    home, state, fakebin, rbdir = td / "home", td / "state", td / "fakebin", td / "rb"
    for d in (home, fakebin, rbdir):
        d.mkdir(parents=True, exist_ok=True)
    log = td / "tool.log"
    for tool in tools:
        write_fake_tool(fakebin / tool)
    write_rb_wrapper(rbdir / "repobeagle")
    return home, state, fakebin, rbdir, log


def test_lifecycle_and_shims():
    with tempfile.TemporaryDirectory() as raw:
        td = Path(raw)
        home, state, fakebin, rbdir, log = setup_dirs(td, "git", "npm", "pip", "pipx")
        env = make_env(home, state, fakebin, rbdir, log)

        r = run_cli(["on", "--no-hooks", "--no-shell", "--json"], env)
        shimdir = state / "shims" / "bin"
        env_sh = state / "shims" / "env.sh"
        manifest_p = state / "shims" / "manifest.json"
        check("on exits 0", r.returncode == 0, f"rc={r.returncode} {r.stderr[-300:]}")
        check("on creates shim scripts", (shimdir / "git").is_file())
        check("on creates env.sh", env_sh.is_file())
        check("on creates manifest", manifest_p.is_file())
        manifest = {}
        if manifest_p.is_file():
            manifest = json.loads(manifest_p.read_text(encoding="utf-8"))
        real_git = manifest.get("shims", {}).get("git") or ""
        check(
            "manifest schema and git real path",
            manifest.get("schema") == "repobeagle-shim-manifest"
            and bool(real_git)
            and Path(real_git).resolve() == (fakebin / "git").resolve(),
            str(manifest.get("shims")),
        )

        # env.sh puts the shim directory first on PATH.
        r_env = subprocess.run(
            ["/bin/sh", "-c", f". {shlex.quote(str(env_sh))}; command -v git"],
            env=env,
            capture_output=True,
            text=True,
            timeout=30,
        )
        check(
            "env.sh puts shims first on PATH",
            r_env.returncode == 0
            and Path(r_env.stdout.strip()).resolve() == (shimdir / "git").resolve(),
            f"rc={r_env.returncode} out={r_env.stdout!r} err={r_env.stderr[-200:]!r}",
        )

        r = run_cli(["status", "--json"], env)
        try:
            doc = json.loads(r.stdout)
        except ValueError:
            doc = {}
        prot = doc.get("protection") or {}
        check(
            "status JSON protection active",
            r.returncode == 0 and prot.get("active") is True,
            f"rc={r.returncode} out={r.stdout[:200]!r} err={r.stderr[-200:]!r}",
        )
        check(
            "status protection schema and paths",
            prot.get("schema") == "repobeagle-protection"
            and prot.get("schema_version") == 1
            and Path(prot.get("state_root") or "").resolve() == state.resolve()
            and Path(prot.get("shim_dir") or "").resolve() == shimdir.resolve(),
            str({k: prot.get(k) for k in ("schema", "schema_version", "state_root", "shim_dir")}),
        )
        entries = {s.get("tool"): s for s in prot.get("shims") or [] if isinstance(s, dict)}
        check(
            "status lists honest uncovered gaps",
            isinstance(prot.get("uncovered"), list)
            and any("docker" in str(item) for item in prot.get("uncovered") or [])
            and isinstance(prot.get("warnings"), list),
            str(prot.get("uncovered")),
        )
        git_entry = entries.get("git") or {}
        check(
            "status reports the shim dir is not on PATH yet",
            Path(git_entry.get("real") or "").resolve() == (fakebin / "git").resolve()
            and git_entry.get("first_on_path") is False
            and Path(git_entry.get("path") or "").resolve() == (shimdir / "git").resolve()
            and any("not on PATH" in w or "not first" in w for w in prot.get("warnings") or []),
            str(git_entry) + " warnings=" + str(prot.get("warnings")),
        )
        active_env = dict(env, PATH=os.pathsep.join([str(shimdir), env["PATH"]]))
        r_active = run_cli(["status", "--json"], active_env)
        try:
            adoc = json.loads(r_active.stdout)
        except ValueError:
            adoc = {}
        aprot = adoc.get("protection") or {}
        aentries = {s.get("tool"): s for s in aprot.get("shims") or [] if isinstance(s, dict)}
        check(
            "status lists git shim first when the shim dir is first on PATH",
            aentries.get("git", {}).get("first_on_path") is True,
            str(aentries.get("git")),
        )

        # Second `on` is idempotent.
        r2 = run_cli(["on", "--no-hooks", "--no-shell", "--json"], env)
        manifest2 = {}
        if manifest_p.is_file():
            manifest2 = json.loads(manifest_p.read_text(encoding="utf-8"))
        check(
            "on twice is idempotent",
            r2.returncode == 0
            and manifest2.get("shims") == manifest.get("shims")
            and (shimdir / "git").is_file(),
            f"rc={r2.returncode} err={r2.stderr[-200:]!r}",
        )

        # Pass-through preserves exact argv and prints nothing.
        log.unlink(missing_ok=True)
        args = ["status", "a b", "*", ""]
        r = subprocess.run(
            [str(shimdir / "git"), *args],
            env=env,
            cwd=str(td),
            capture_output=True,
            text=True,
            timeout=60,
        )
        recs = records(log)
        check(
            "pass-through exact argv (spaces, globs, empty)",
            r.returncode == 0 and recs == [args],
            f"rc={r.returncode} recs={recs!r} err={r.stderr[-200:]!r}",
        )
        check(
            "pass-through is silent",
            r.stdout == "" and "repobeagle" not in r.stderr.lower(),
            f"stdout={r.stdout!r} stderr={r.stderr[-200:]!r}",
        )

        # A real local clone scan of the trap fixture yields BLOCK -> hold 2.
        evil, _ = make_bare_repo(td, "evil", ROOT / "tests" / "fixtures" / "trap-npm")
        evil_url = evil.resolve().as_uri()
        gate_env = dict(env, FAKE_DELEGATE_TOOL=REAL_GIT)
        evil_dest = td / "evil-dest"
        log.unlink(missing_ok=True)
        r = direct_check(gate_env, fakebin / "git", ["clone", evil_url, str(evil_dest)], cwd=td)
        check(
            "_shim check emits hold BLOCK (2)",
            r.returncode == 0 and r.stdout.strip() == "hold\t2",
            f"rc={r.returncode} out={r.stdout!r} err={r.stderr[-300:]!r}",
        )
        check("BLOCK notice names HELD on stderr", "HELD" in r.stderr, r.stderr[-200:])
        check(
            "BLOCK does not execute the real tool",
            ["clone", evil_url, str(evil_dest)] not in records(log),
        )

        log.unlink(missing_ok=True)
        r = subprocess.run(
            [str(shimdir / "git"), "clone", evil_url, str(evil_dest)],
            env=gate_env,
            cwd=str(td),
            capture_output=True,
            text=True,
            timeout=120,
        )
        check(
            "shim holds BLOCK with exit 2",
            r.returncode == 2 and "HELD" in r.stderr,
            f"rc={r.returncode} out={r.stdout[-200:]!r} err={r.stderr[-300:]!r}",
        )
        check(
            "held shim did not clone",
            not evil_dest.exists() and ["clone", evil_url, str(evil_dest)] not in records(log),
        )

        # A clean local clone is allowed and actually executes.
        clean, _sha = make_bare_repo(td, "clean", None)
        clean_url = clean.resolve().as_uri()
        clean_dest = td / "clean-dest"
        log.unlink(missing_ok=True)
        r = subprocess.run(
            [str(shimdir / "git"), "clone", clean_url, str(clean_dest)],
            env=gate_env,
            cwd=str(td),
            capture_output=True,
            text=True,
            timeout=120,
        )
        recs = records(log)
        check(
            "clean clone is allowed and executed",
            r.returncode == 0
            and ["clone", clean_url, str(clean_dest)] in recs
            and (clean_dest / ".git").is_dir(),
            f"rc={r.returncode} err={r.stderr[-300:]!r} recs={recs[-3:]!r}",
        )

        # Direct check on the clean clone proceeds or asks for post-clone verification.
        r = direct_check(gate_env, fakebin / "git", ["clone", clean_url, str(td / "probe")], cwd=td)
        tok = r.stdout.strip()
        check(
            "_shim check clean clone proceeds or verifies",
            r.returncode == 0 and (tok == "proceed" or tok.startswith("verify\t")),
            f"rc={r.returncode} out={r.stdout!r} err={r.stderr[-300:]!r}",
        )

        # An unresolvable origin fails open normally and holds under --strict.
        bad_url = (td / "missing.git").resolve().as_uri()
        r = direct_check(
            gate_env, fakebin / "git", ["clone", bad_url, str(td / "bad-dest")], cwd=td
        )
        check(
            "unresolvable origin fails open without strict",
            r.returncode == 0 and r.stdout.strip() == "proceed" and r.stderr.strip() != "",
            f"rc={r.returncode} out={r.stdout!r} err={r.stderr[-300:]!r}",
        )
        r = direct_check(
            gate_env,
            fakebin / "git",
            ["clone", bad_url, str(td / "bad-dest")],
            strict=True,
            cwd=td,
        )
        tok = r.stdout.strip()
        code = tok.split("\t", 1)[1] if tok.startswith("hold\t") else ""
        check(
            "strict holds unresolvable origin as 3 or 4",
            r.returncode == 0 and code in ("3", "4"),
            f"rc={r.returncode} out={r.stdout!r} err={r.stderr[-300:]!r}",
        )

        # Garbled engine output: fail open normally, exit 4 under BEAGLE_SHIM_STRICT.
        # The generated shim is test state, so replace its RepoBeagle wrapper `rb()`
        # with a command that prints a non-token line and exits 0.
        shim_path = shimdir / "git"
        shim_text = shim_path.read_text(encoding="utf-8")
        garbled_text = garble_rb(shim_text)
        if garbled_text == shim_text:
            garbled_text = shim_text.replace("_shim check", "_shim not-a-subcommand")
        shim_path.write_text(garbled_text, encoding="utf-8")
        shim_path.chmod(0o755)
        try:
            garbled_dest = td / "garbled-dest"
            log.unlink(missing_ok=True)
            r = subprocess.run(
                [str(shim_path), "clone", clean_url, str(garbled_dest)],
                env=gate_env,
                cwd=str(td),
                capture_output=True,
                text=True,
                timeout=120,
            )
            check(
                "garbled engine response fails open",
                r.returncode == 0 and (garbled_dest / ".git").is_dir() and r.stderr.strip() != "",
                f"rc={r.returncode} err={r.stderr[-300:]!r}",
            )
            strict_dest = td / "garbled-strict-dest"
            r = subprocess.run(
                [str(shim_path), "clone", clean_url, str(strict_dest)],
                env=dict(gate_env, BEAGLE_SHIM_STRICT="1"),
                cwd=str(td),
                capture_output=True,
                text=True,
                timeout=120,
            )
            check(
                "garbled engine response holds with BEAGLE_SHIM_STRICT=1",
                r.returncode == 4 and not strict_dest.exists(),
                f"rc={r.returncode} err={r.stderr[-300:]!r}",
            )
        finally:
            shim_path.write_text(shim_text, encoding="utf-8")
            shim_path.chmod(0o755)

        # Missing real tool exits 127: restrict PATH to the fake dirs plus a minimal
        # sysbin so a host-installed pipx (common on CI) is never picked up.
        (fakebin / "pipx").unlink(missing_ok=True)
        sysbin = td / "sysbin"
        sysbin.mkdir(exist_ok=True)
        cksum = shutil.which("cksum") or "/usr/bin/cksum"
        if Path(cksum).is_file() and not (sysbin / "cksum").exists():
            (sysbin / "cksum").symlink_to(cksum)
        missing_env = dict(env)
        missing_env["PATH"] = os.pathsep.join([str(fakebin), str(rbdir), str(sysbin)])
        r = subprocess.run(
            [str(shimdir / "pipx"), "install", "pkg"],
            env=missing_env,
            cwd=str(td),
            capture_output=True,
            text=True,
            timeout=60,
        )
        check(
            "missing real tool exits 127",
            r.returncode == 127,
            f"rc={r.returncode} out={r.stdout!r} err={r.stderr[-200:]!r}",
        )

        # off removes shims and marks protection inactive.
        r = run_cli(["off", "--json"], env)
        check("off exits 0", r.returncode == 0, f"rc={r.returncode} err={r.stderr[-300:]!r}")
        check("off removes shim scripts", not (shimdir / "git").exists())
        r = run_cli(["status", "--json"], env)
        try:
            doc = json.loads(r.stdout)
        except ValueError:
            doc = {}
        prot = doc.get("protection") or {}
        check(
            "status after off is inactive",
            prot.get("active") is False,
            f"rc={r.returncode} protection={prot!r}",
        )


def test_dry_run():
    with tempfile.TemporaryDirectory() as raw:
        td = Path(raw)
        home, state, fakebin, rbdir, log = setup_dirs(td, "git", "npm")
        env = make_env(home, state, fakebin, rbdir, log)
        r = run_cli(["on", "--dry-run", "--no-hooks", "--no-shell", "--json"], env)
        check(
            "dry-run installs nothing",
            r.returncode == 0
            and not (state / "shims" / "manifest.json").exists()
            and not (state / "shims" / "bin" / "git").exists(),
            f"rc={r.returncode} err={r.stderr[-200:]!r}",
        )


def test_shell_blocks():
    with tempfile.TemporaryDirectory() as raw:
        td = Path(raw)
        home, state, fakebin, rbdir, log = setup_dirs(td, "git", "npm")
        bashrc = home / ".bashrc"
        profile = home / ".bash_profile"
        bashrc.write_text("# original bashrc\n", encoding="utf-8")
        profile.write_text("# original profile\n", encoding="utf-8")
        env = make_env(home, state, fakebin, rbdir, log, extra={"SHELL": "/bin/bash"})

        r = run_cli(["on", "--no-hooks", "--json"], env)
        rc_text = bashrc.read_text(encoding="utf-8")
        prof_text = profile.read_text(encoding="utf-8")
        check(
            "bashrc gets one shim block",
            r.returncode == 0
            and SHELL_START in rc_text
            and SHELL_END in rc_text
            and rc_text.count(SHELL_START) == 1
            and "# original bashrc" in rc_text,
            f"rc={r.returncode} text={rc_text[-300:]!r} err={r.stderr[-200:]!r}",
        )
        check(
            "bash_profile gets one shim block",
            SHELL_START in prof_text and prof_text.count(SHELL_START) == 1,
            prof_text[-300:],
        )
        check(
            "bash profile fallback not created when .bash_profile exists",
            not (home / ".profile").exists(),
        )

        r_status = run_cli(["status", "--json"], env)
        try:
            sdoc = json.loads(r_status.stdout)
        except ValueError:
            sdoc = {}
        sprot = sdoc.get("protection") or {}
        shell_entries = [
            s for s in sprot.get("shells") or [] if isinstance(s, dict) and s.get("shell") == "bash"
        ]
        check(
            "status reports bash shell block installed",
            sprot.get("active") is True
            and any(
                s.get("installed") is True and Path(s.get("path") or "").name == ".bashrc"
                for s in shell_entries
            ),
            str(shell_entries),
        )

        r2 = run_cli(["on", "--no-hooks", "--json"], env)
        rc_text2 = bashrc.read_text(encoding="utf-8")
        prof_text2 = profile.read_text(encoding="utf-8")
        check(
            "second on adds no duplicate blocks",
            r2.returncode == 0
            and rc_text2.count(SHELL_START) == 1
            and prof_text2.count(SHELL_START) == 1,
            f"rc={r2.returncode} count={rc_text2.count(SHELL_START)}",
        )

        # A user edit after the block survives off; untouched files restore byte-for-byte.
        with bashrc.open("a", encoding="utf-8") as fh:
            fh.write("export LATER=1\n")
        r = run_cli(["off", "--json"], env)
        rc_after = bashrc.read_text(encoding="utf-8")
        check(
            "off removes block and keeps later user edit",
            r.returncode == 0
            and SHELL_START not in rc_after
            and SHELL_END not in rc_after
            and "export LATER=1" in rc_after
            and rc_after.startswith("# original bashrc\n"),
            f"rc={r.returncode} text={rc_after!r} err={r.stderr[-200:]!r}",
        )
        check(
            "off restores untouched bash_profile byte-for-byte",
            profile.read_bytes() == b"# original profile\n",
            repr(profile.read_bytes()),
        )

    # Exact byte-for-byte restore and the hash -r hint.
    with tempfile.TemporaryDirectory() as raw:
        td = Path(raw)
        home, state, fakebin, rbdir, log = setup_dirs(td, "git", "npm")
        bashrc = home / ".bashrc"
        profile = home / ".bash_profile"
        bashrc.write_text("# two\n", encoding="utf-8")
        profile.write_text("# prof2\n", encoding="utf-8")
        env = make_env(home, state, fakebin, rbdir, log, extra={"SHELL": "/bin/bash"})
        r_on = run_cli(["on", "--no-hooks", "--json"], env)
        r_off = run_cli(["off"], env)
        check(
            "on then off restores rc files byte-for-byte",
            r_on.returncode == 0
            and r_off.returncode == 0
            and bashrc.read_bytes() == b"# two\n"
            and profile.read_bytes() == b"# prof2\n",
            f"on={r_on.returncode} off={r_off.returncode} rc={bashrc.read_bytes()!r}",
        )
        check(
            "off tells open shells to run hash -r",
            "hash -r" in (r_off.stdout + r_off.stderr),
            f"out={r_off.stdout[-200:]!r} err={r_off.stderr[-200:]!r}",
        )

    # CI skips rc edits but still installs shims.
    with tempfile.TemporaryDirectory() as raw:
        td = Path(raw)
        home, state, fakebin, rbdir, log = setup_dirs(td, "git", "npm")
        bashrc = home / ".bashrc"
        bashrc.write_text("# ci\n", encoding="utf-8")
        env = make_env(home, state, fakebin, rbdir, log, ci=True, extra={"SHELL": "/bin/bash"})
        r = run_cli(["on", "--no-hooks", "--json"], env)
        check(
            "CI skips rc edits",
            r.returncode == 0
            and bashrc.read_bytes() == b"# ci\n"
            and not (home / ".bash_profile").exists()
            and not (home / ".profile").exists(),
            f"rc={r.returncode} rc={bashrc.read_bytes()!r} err={r.stderr[-200:]!r}",
        )
        check(
            "CI still installs shims",
            (state / "shims" / "manifest.json").is_file()
            and (state / "shims" / "bin" / "git").is_file(),
        )
        r = run_cli(["off", "--json"], env)
        check(
            "off under CI leaves rc untouched",
            r.returncode == 0 and bashrc.read_bytes() == b"# ci\n",
            f"rc={r.returncode}",
        )

    # A drifted block is preserved and off exits 1.
    with tempfile.TemporaryDirectory() as raw:
        td = Path(raw)
        home, state, fakebin, rbdir, log = setup_dirs(td, "git", "npm")
        bashrc = home / ".bashrc"
        bashrc.write_text("# drift\n", encoding="utf-8")
        env = make_env(home, state, fakebin, rbdir, log, extra={"SHELL": "/bin/bash"})
        r_on = run_cli(["on", "--no-hooks", "--json"], env)
        text = bashrc.read_text(encoding="utf-8")
        if r_on.returncode == 0 and SHELL_START in text:
            drifted = text.replace(SHELL_START, SHELL_START + "\n# drift", 1)
            bashrc.write_text(drifted, encoding="utf-8")
            r_off = run_cli(["off", "--json"], env)
            after = bashrc.read_text(encoding="utf-8")
            check(
                "off preserves a drifted block and exits 1",
                r_off.returncode == 1 and SHELL_START in after and "# drift" in after,
                f"rc={r_off.returncode} text={after[-200:]!r}",
            )
        else:
            check(
                "off preserves a drifted block and exits 1",
                False,
                f"on failed: rc={r_on.returncode} {r_on.stderr[-200:]!r}",
            )


test_lifecycle_and_shims()
test_dry_run()
test_shell_blocks()
sys.exit(fail)

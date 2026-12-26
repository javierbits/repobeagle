#!/usr/bin/env python3
"""Installer tests for `repobeagle on`/`off`: rendering, rc blocks, coverage, defers."""

from __future__ import annotations

import contextlib
import io
import json
import os
import shlex
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from repobeagle import shim_contracts as C
from repobeagle import shims

fail = 0


def check(name, ok, detail=""):
    global fail
    print(("PASS " if ok else "FAIL ") + name + (f" — {detail}" if detail and not ok else ""))
    if not ok:
        fail = 1


class Env:
    """Temp HOME/state/PATH with fake tools; restores the environment on exit."""

    def __init__(self, td: Path, *tools: str, shell: str = "/bin/bash"):
        self.td = td
        self.home = td / "home"
        self.state = td / "state"
        self.bin = td / "bin"
        self.rb = td / "rb"
        for d in (self.home, self.state, self.bin, self.rb):
            d.mkdir(parents=True, exist_ok=True)
        self.log = td / "tool.log"
        for tool in tools:
            self._fake(tool, self.bin / tool)
        self._fake("repobeagle", self.rb / "repobeagle")
        self.shell = shell
        self.env = {
            "HOME": str(self.home),
            "BEAGLE_STATE_HOME": str(self.state),
            "SHELL": shell,
            "PATH": os.pathsep.join([str(self.bin), str(self.rb), "/usr/bin", "/bin"]),
            "FAKE_TOOL_LOG": str(self.log),
        }
        self._old: dict[str, str | None] = {}

    def _fake(self, name: str, path: Path) -> None:
        path.write_text(
            "#!/bin/sh\n"
            'if [ -n "$FAKE_TOOL_LOG" ]; then printf \'%s\\n\' "$*" >> "$FAKE_TOOL_LOG"; fi\n'
            "exit 0\n",
            encoding="utf-8",
        )
        path.chmod(0o755)

    def __enter__(self):
        for k in list(self.env) + [
            "CI",
            "BEAGLE_SHIM_STRICT",
            "BEAGLE_APPROVE",
            "BEAGLE_SHIM_SEEN",
        ]:
            self._old[k] = os.environ.get(k)
        for k, v in self.env.items():
            os.environ[k] = v
        for k in ("CI", "BEAGLE_SHIM_STRICT", "BEAGLE_APPROVE", "BEAGLE_SHIM_SEEN"):
            os.environ.pop(k, None)
        return self

    def activate_path(self):
        shim = str(C.shim_bin_dir())
        current = os.environ.get("PATH") or ""
        if shim not in current.split(os.pathsep):
            os.environ["PATH"] = shim + os.pathsep + current

    def __exit__(self, *exc):
        for k, v in self._old.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v


def run(fn, *args):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        rc = fn(*args)
    return rc, out.getvalue(), err.getvalue()


def seen_aware_rb() -> str:
    """A fake rb() that emulates the guard's keyed loop check."""
    return (
        "rb() { _k=; while [ $# -gt 0 ]; do "
        'case "$1" in --key) _k=$2; shift 2 ;; *) shift ;; esac; done; '
        'case ";${BEAGLE_SHIM_SEEN:-};" in '
        '*";$_k;"*) _r=${_k%%#*}; printf \'skip\\t%s\\n\' "$_r" ;; '
        "*) printf 'proceed\\n' ;; esac; }"
    )


def replace_rb(text: str, body: str) -> str:
    start = text.find("rb() {")
    open_brace = text.find("{", start)
    depth = 0
    end = open_brace
    for i in range(open_brace, len(text)):
        if text[i] == "{":
            depth += 1
        elif text[i] == "}":
            depth -= 1
            if depth == 0:
                end = i
                break
    return text[:start] + body + text[end + 1 :]


with tempfile.TemporaryDirectory() as raw:
    td = Path(raw)

    # --- render: syntax + contents ----------------------------------------------
    sh = shims.render_shim("npx", "/usr/bin/npx", "/state/shims/bin", "/state")
    check(
        "render_shim declares the tool and real path",
        "NAME=npx" in sh and "/usr/bin/npx" in sh,
        sh[:200],
    )
    check("render_shim always-triggers npx", "ALWAYS=1" in sh, sh[:400])
    check(
        "render_shim has rb() and token parser",
        "rb() {" in sh and "IFS=$_tab read" in sh,
        sh[-400:],
    )
    check(
        "render_shim handles all tokens",
        all(k in sh for k in ("proceed)", "pin)", "verify)", "hold)")),
    )
    git_sh = shims.render_shim("git", "/usr/bin/git", "/state/shims/bin", "/state")
    check(
        "render_shim triggers git only on clone",
        "ALWAYS=0" in git_sh and "clone) _trigger=1" in git_sh,
    )
    for name, text in (("npx", sh), ("git", git_sh)):
        proc = subprocess.run(["/bin/sh", "-n"], input=text, text=True, capture_output=True)
        check(f"render_shim {name} is valid POSIX sh", proc.returncode == 0, proc.stderr)
    env_sh = shims.render_env_sh("/state/shims/bin", "/state", strict=True)
    proc = subprocess.run(["/bin/sh", "-n"], input=env_sh, text=True, capture_output=True)
    check(
        "render_env_sh is valid POSIX sh",
        proc.returncode == 0 and "BEAGLE_SHIM_STRICT='1'" in env_sh,
        proc.stderr,
    )

    # --- turn_on lifecycle -------------------------------------------------------
    with Env(td / "on1", "git", "npm", "npx") as e:
        rc, out, err = run(shims.turn_on, {"dry_run": True, "no_hooks": True, "no_shell": True})
        check(
            "dry run writes nothing",
            rc == 0
            and not C.manifest_path().exists()
            and not C.shim_bin_dir().exists()
            and "dry run" in out,
            f"rc={rc} out={out!r}",
        )
        rc, out, err = run(shims.turn_on, {"no_hooks": True, "no_shell": True})
        manifest = C.load_manifest()
        check(
            "turn_on installs shims and manifest",
            rc == 0
            and manifest is not None
            and set(manifest.shims) >= {"git", "npm", "npx"}
            and (C.shim_bin_dir() / "git").is_file()
            and (C.shim_bin_dir() / "git").stat().st_mode & 0o111,
            f"rc={rc} out={out!r} err={err!r}",
        )
        check(
            "manifest records the resolved real tool",
            manifest is not None
            and Path(manifest.shims["git"]).resolve() == (e.bin / "git").resolve(),
            str(manifest.shims if manifest else None),
        )
        rc, out, err = run(shims.turn_on, {"no_hooks": True, "no_shell": True})
        manifest2 = C.load_manifest()
        check(
            "second turn_on is idempotent",
            rc == 0 and manifest2 is not None and manifest2.shims == manifest.shims,
            f"rc={rc}",
        )
        cov = shims.coverage()
        git_row = next((s for s in cov["shims"] if s["tool"] == "git"), {})
        check(
            "coverage active with shims",
            cov["active"] is True
            and cov["schema"] == "repobeagle-protection"
            and cov["state_root"] == str(C.state_root())
            and cov["shim_dir"] == str(C.shim_bin_dir())
            and git_row.get("first_on_path") is False
            and any("not on PATH" in w or "not first" in w for w in cov["warnings"]),
            json.dumps(cov)[:600],
        )
        e.activate_path()
        cov = shims.coverage()
        check(
            "coverage first_on_path true when shim dir is first",
            any(s["tool"] == "git" and s["first_on_path"] for s in cov["shims"]),
            json.dumps(cov)[:400],
        )
        check(
            "coverage lists uncovered gaps honestly",
            any("docker" in u for u in cov["uncovered"]) and isinstance(cov["warnings"], list),
            str(cov["uncovered"]),
        )
        text = shims.render_coverage(cov)
        check(
            "render_coverage mentions active and uncovered",
            "active" in text and "uncovered" in text,
            text,
        )
        rc, out, err = run(shims.turn_off, {"json": True})
        doc = json.loads(out)
        check(
            "turn_off removes state and reports",
            rc == 0
            and doc["removed"]["shims"] >= 3
            and not C.manifest_path().exists()
            and not C.shim_bin_dir().exists(),
            f"rc={rc} out={out!r} err={err!r}",
        )
        check("coverage inactive after off", shims.coverage()["active"] is False)
        rc, out, err = run(shims.turn_off, {"json": True})
        check("second turn_off is a no-op", rc == 0 and json.loads(out)["active"] is False, out)

    # --- shell rc editing --------------------------------------------------------
    with Env(td / "shell1", "git", shell="/bin/bash") as e:
        bashrc = e.home / ".bashrc"
        bash_profile = e.home / ".bash_profile"
        bashrc.write_text("# rc\n", encoding="utf-8")
        bash_profile.write_text("# profile\n", encoding="utf-8")
        rc, out, err = run(shims.turn_on, {"no_hooks": True})
        text = bashrc.read_text(encoding="utf-8")
        check(
            "bashrc block added once",
            rc == 0 and text.count(C.SHELL_START) == 1 and C.SHELL_END in text,
            text,
        )
        check("bash_profile block added", C.SHELL_START in bash_profile.read_text(encoding="utf-8"))
        check("profile fallback not created", not (e.home / ".profile").exists())
        cov = shims.coverage()
        check(
            "coverage reports bash installed",
            any(s["shell"] == "bash" and s["installed"] for s in cov["shells"]),
            json.dumps(cov["shells"]),
        )
        # Re-run: no duplicate blocks.
        run(shims.turn_on, {"no_hooks": True})
        check(
            "re-on does not duplicate blocks",
            bashrc.read_text(encoding="utf-8").count(C.SHELL_START) == 1,
        )
        # User edit after block survives off.
        with bashrc.open("a", encoding="utf-8") as fh:
            fh.write("export LATER=1\n")
        rc, out, err = run(shims.turn_off, {})
        after = bashrc.read_text(encoding="utf-8")
        check(
            "off removes block and keeps later edits",
            rc == 0
            and C.SHELL_START not in after
            and after.startswith("# rc\n")
            and "LATER=1" in after,
            after,
        )
        check(
            "off restores untouched bash_profile byte-for-byte",
            bash_profile.read_bytes() == b"# profile\n",
            repr(bash_profile.read_bytes()),
        )
        check("off prints hash -r hint", "hash -r" in out, out)

    # --- no trailing newline + created file restore ------------------------------
    with Env(td / "shell2", "git", shell="/bin/bash") as e:
        bashrc = e.home / ".bashrc"
        bashrc.write_text("# no newline", encoding="utf-8")
        run(shims.turn_on, {"no_hooks": True})
        check(
            "block padded after non-newline file",
            C.SHELL_START in bashrc.read_text(encoding="utf-8"),
        )
        rc, out, err = run(shims.turn_off, {})
        check(
            "off restores non-newline file byte-for-byte",
            rc == 0 and bashrc.read_bytes() == b"# no newline",
            repr(bashrc.read_bytes()),
        )
        check("created .profile removed on off", not (e.home / ".profile").exists())

    # --- drifted block preserved, exit 1 -----------------------------------------
    with Env(td / "shell3", "git", shell="/bin/bash") as e:
        bashrc = e.home / ".bashrc"
        bashrc.write_text("# drift\n", encoding="utf-8")
        run(shims.turn_on, {"no_hooks": True})
        text = bashrc.read_text(encoding="utf-8")
        bashrc.write_text(
            text.replace(C.SHELL_START, C.SHELL_START + "\n# drift", 1), encoding="utf-8"
        )
        rc, out, err = run(shims.turn_off, {"json": True})
        after = bashrc.read_text(encoding="utf-8")
        check(
            "drifted block preserved and off exits 1",
            rc == 1 and C.SHELL_START in after and "# drift" in after,
            f"rc={rc} out={out!r}",
        )

    # --- symlinked rc refused ----------------------------------------------------
    with Env(td / "shell4", "git", shell="/bin/bash") as e:
        target = e.td / "real-bashrc"
        target.write_text("# target\n", encoding="utf-8")
        (e.home / ".bashrc").symlink_to(target)
        rc, out, err = run(shims.turn_on, {"no_hooks": True})
        check(
            "symlinked rc refused with partial exit",
            rc == 1 and "symlink" in out and target.read_text(encoding="utf-8") == "# target\n",
            f"rc={rc} out={out!r} err={err!r}",
        )

    # --- CI skips rc edits -------------------------------------------------------
    with Env(td / "shell5", "git", shell="/bin/bash") as e:
        bashrc = e.home / ".bashrc"
        bashrc.write_text("# ci\n", encoding="utf-8")
        os.environ["CI"] = "true"
        rc, out, err = run(shims.turn_on, {"no_hooks": True})
        check(
            "CI skips rc edits and still installs shims",
            rc == 0
            and bashrc.read_bytes() == b"# ci\n"
            and (C.shim_bin_dir() / "git").is_file()
            and "CI" in out,
            f"rc={rc} out={out!r}",
        )

    # --- hooks install/rollback with a fake client ------------------------------
    with Env(td / "hooks1", "git") as e:
        claude_dir = e.home / ".claude"
        claude_dir.mkdir(parents=True)
        cfg = claude_dir / "settings.json"
        cfg.write_text(json.dumps({"theme": "dark"}), encoding="utf-8")
        rc, out, err = run(shims.turn_on, {"no_shell": True})
        manifest = C.load_manifest()
        check(
            "detected client hook installed",
            rc == 0
            and manifest is not None
            and "claude" in manifest.hooks.get("clients", [])
            and "repobeagle" in cfg.read_text(encoding="utf-8"),
            f"rc={rc} out={out!r} err={err!r} cfg={cfg.read_text(encoding='utf-8')[:200]}",
        )
        cov = shims.coverage()
        check(
            "coverage reports installed hook",
            any(h["client"] == "claude" and h["installed"] for h in cov["hooks"]["clients"]),
            json.dumps(cov["hooks"]),
        )
        rc, out, err = run(shims.turn_off, {"json": True})
        check(
            "off rolls back the client hook",
            rc == 0 and json.loads(cfg.read_text(encoding="utf-8")) == {"theme": "dark"},
            f"rc={rc} cfg={cfg.read_text(encoding='utf-8')} err={err!r}",
        )

    # --- hooks skipped when no client detected / --no-hooks ----------------------
    with Env(td / "hooks2", "git") as e:
        rc, out, err = run(shims.turn_on, {"no_shell": True})
        manifest = C.load_manifest()
        check(
            "no detected clients installs no hooks",
            rc == 0 and manifest is not None and manifest.hooks.get("clients") == [],
            f"rc={rc} out={out!r}",
        )

    # --- defers matrix -----------------------------------------------------------
    with Env(td / "defers", "git", "npx", "npm") as e:
        check(
            "defers without manifest keeps caller behavior", shims.defers("npx foo") == (True, "")
        )
        run(shims.turn_on, {"no_hooks": True, "no_shell": True})
        check(
            "defers denies when the shim dir is not on PATH",
            shims.defers("npx evil") == (False, "evasion"),
            repr(shims.defers("npx evil")),
        )
        e.activate_path()
        cases = [
            ("npx evil", (True, "shim")),
            ("npx -y evil@1", (True, "shim")),
            ("npm install left-pad", (True, "shim")),
            ("git clone https://x/y.git", (True, "shim")),
            ("command npx evil", (True, "shim")),
            ("env FOO=1 npx evil", (True, "shim")),
            ("/usr/bin/npx evil", (False, "evasion")),
            (str(C.shim_bin_dir() / "npx") + " evil", (True, "shim")),
            ("PATH=/usr/bin npx evil", (False, "evasion")),
            ("env PATH=/usr/bin npx evil", (False, "evasion")),
            ("export PATH=/usr/bin; npx evil", (False, "evasion")),
            ("PATH=/usr/bin; npx evil", (False, "evasion")),
            ("unset PATH; npx evil", (False, "evasion")),
            ("env -i npx evil", (False, "evasion")),
            ("env -vi npx evil", (False, "evasion")),
            ("exec -c npx evil", (False, "evasion")),
            ("command -p npx evil", (False, "evasion")),
            ("bash -c 'npx evil'", (False, "evasion")),
            ("docker pull alpine", (True, "uncovered")),
            ("uv run something", (True, "uncovered")),
            ("git status", (True, "")),
            ("rm -rf /", (True, "")),
        ]
        for segment, expected in cases:
            got = shims.defers(segment)
            check(f"defers {segment!r}", got == expected, f"got {got!r} want {expected!r}")
        # Malformed shell is treated as evasion.
        check(
            "defers malformed quote is evasion",
            shims.defers("npx 'unterminated") == (False, "evasion"),
        )

    # --- strip_path --------------------------------------------------------------
    with Env(td / "strip", "git") as e:
        run(shims.turn_on, {"no_hooks": True, "no_shell": True})
        env = {"PATH": os.pathsep.join([str(C.shim_bin_dir()), "/usr/bin", "/bin"])}
        shims.strip_path(env)
        check(
            "strip_path removes the shim dir",
            env["PATH"] == os.pathsep.join(["/usr/bin", "/bin"]),
            repr(env["PATH"]),
        )

    # --- CRLF and non-UTF-8 rc files round-trip exactly --------------------------
    with Env(td / "bytes1", "git", shell="/bin/bash") as e:
        bashrc = e.home / ".bashrc"
        original = b"# crlf\r\nexport A=1\r\n"
        bashrc.write_bytes(original)
        run(shims.turn_on, {"no_hooks": True})
        check("crlf block inserted", C.SHELL_START.encode() in bashrc.read_bytes())
        rc, out, err = run(shims.turn_off, {})
        check(
            "crlf rc restores byte-for-byte",
            rc == 0 and bashrc.read_bytes() == original,
            repr(bashrc.read_bytes()),
        )
    with Env(td / "bytes2", "git", shell="/bin/bash") as e:
        bashrc = e.home / ".bashrc"
        original = b"# \xff\xfe binary-ish\n"
        bashrc.write_bytes(original)
        rc, out, err = run(shims.turn_on, {"no_hooks": True})
        check(
            "non-utf8 rc does not crash on",
            rc == 0 and C.SHELL_START.encode() in bashrc.read_bytes(),
            f"rc={rc} err={err!r}",
        )
        rc, out, err = run(shims.turn_off, {})
        check(
            "non-utf8 rc restores byte-for-byte",
            rc == 0 and bashrc.read_bytes() == original,
            repr(bashrc.read_bytes()),
        )

    # --- off is retryable after drift is fixed -----------------------------------
    with Env(td / "retry", "git", shell="/bin/bash") as e:
        bashrc = e.home / ".bashrc"
        bashrc.write_text("# retry\n", encoding="utf-8")
        run(shims.turn_on, {"no_hooks": True})
        text = bashrc.read_text(encoding="utf-8")
        bashrc.write_text(
            text.replace(C.SHELL_START, C.SHELL_START + "\n# drift", 1), encoding="utf-8"
        )
        rc1, out1, err1 = run(shims.turn_off, {"json": True})
        check(
            "first off with drift exits 1 and keeps manifest",
            rc1 == 1 and C.load_manifest() is not None,
            f"rc={rc1} out={out1!r}",
        )
        bashrc.write_text(text, encoding="utf-8")
        rc2, out2, err2 = run(shims.turn_off, {"json": True})
        check(
            "second off removes the fixed block and clears state",
            rc2 == 0
            and C.SHELL_START not in bashrc.read_text(encoding="utf-8")
            and C.load_manifest() is None,
            f"rc={rc2} out={out2!r} err={err2!r}",
        )

    # --- protect hooks the user installed are not claimed by on ------------------
    with Env(td / "hooks3", "git") as e:
        from repobeagle import product

        (e.home / ".claude").mkdir(parents=True)
        cfg = e.home / ".claude" / "settings.json"
        cfg.write_text(json.dumps({"theme": "dark"}), encoding="utf-8")
        exe = str(e.rb / "repobeagle")
        manifest = product._load_manifest(e.home) or {"clients": {}}
        entry = product.install_client(e.home, "claude", exe, manifest)
        manifest.setdefault("clients", {})["claude"] = entry
        product._save_manifest(e.home, manifest)
        before = cfg.read_text(encoding="utf-8")
        rc, out, err = run(shims.turn_on, {"no_shell": True})
        check(
            "pre-existing protect hook is left unchanged by on",
            rc == 0
            and cfg.read_text(encoding="utf-8") == before
            and "already has a protect hook" in out,
            f"rc={rc} out={out!r}",
        )
        rc, out, err = run(shims.turn_off, {"json": True})
        check(
            "off does not remove a protect hook it did not install",
            rc == 0 and cfg.read_text(encoding="utf-8") == before,
            f"rc={rc} cfg={cfg.read_text(encoding='utf-8')[:200]}",
        )

    # --- dry run reports the planned shells and hooks ----------------------------
    with Env(td / "dry2", "git", shell="/bin/bash") as e:
        (e.home / ".claude").mkdir(parents=True)
        rc, out, err = run(shims.turn_on, {"dry_run": True, "json": True})
        doc = json.loads(out)
        check(
            "dry run JSON includes planned shells and hooks",
            rc == 0
            and any(s.get("shell") == "bash" for s in doc.get("shells") or [])
            and any(
                h.get("client") == "claude" for h in (doc.get("hooks") or {}).get("clients") or []
            )
            and not C.manifest_path().exists(),
            out,
        )

    # --- rendered shim: pin drops the tool name, skip moves to the next real ----
    with tempfile.TemporaryDirectory() as raw2:
        td2 = Path(raw2)
        d1, d2 = td2 / "d1", td2 / "d2"
        d1.mkdir()
        d2.mkdir()
        fake1 = d1 / "npx"
        fake2 = d2 / "npx"
        fake1.write_text("#!/bin/sh\nprintf 'first:%s\\n' \"$*\"\n", encoding="utf-8")
        fake2.write_text("#!/bin/sh\nprintf 'second:%s\\n' \"$*\"\n", encoding="utf-8")
        fake1.chmod(0o755)
        fake2.chmod(0o755)
        shim_dir = td2 / "shimbin"
        shim_dir.mkdir()
        shim_path = shim_dir / "npx"
        test_path = os.pathsep.join([str(shim_dir), str(d1), str(d2)])
        text = shims.render_shim("npx", str(fake1), str(shim_dir), str(td2 / "state"))
        # Replace rb() so the shim receives a deterministic token.
        start = text.find("rb() {")
        open_brace = text.find("{", start)
        depth = 0
        end = open_brace
        for i in range(open_brace, len(text)):
            if text[i] == "{":
                depth += 1
            elif text[i] == "}":
                depth -= 1
                if depth == 0:
                    end = i
                    break
        pinned = text[:start] + "rb() { printf 'pin\\tnpx -y cowsay@1.6.0\\n'; }" + text[end + 1 :]
        shim_path.write_text(pinned, encoding="utf-8")
        shim_path.chmod(0o755)
        proc = subprocess.run(
            [str(shim_path), "-y", "cowsay"],
            capture_output=True,
            text=True,
            timeout=30,
            env=dict(os.environ, PATH=test_path),
        )
        check(
            "rendered shim pin drops the tool name",
            proc.returncode == 0 and proc.stdout.strip() == "first:-y cowsay@1.6.0",
            f"rc={proc.returncode} out={proc.stdout!r} err={proc.stderr!r}",
        )
        # Skip token: first real is skipped, the next one runs.
        skipping = (
            text[:start]
            + f'rb() {{ case "$*" in *"{fake1}"*) printf \'skip\\t{fake1}\\n\' ;; '
            + "*) printf 'proceed\\n' ;; esac; }"
            + text[end + 1 :]
        )
        shim_path.write_text(skipping, encoding="utf-8")
        shim_path.chmod(0o755)
        proc = subprocess.run(
            [str(shim_path), "-y", "cowsay"],
            capture_output=True,
            text=True,
            timeout=30,
            env=dict(os.environ, PATH=test_path),
        )
        check(
            "rendered shim skip moves to the next real binary",
            proc.returncode == 0 and proc.stdout.strip() == "second:-y cowsay",
            f"rc={proc.returncode} out={proc.stdout!r} err={proc.stderr!r}",
        )
        # Verify token: verify exit 3 must not fail the command; exit 2 must.
        verify3 = (
            text[:start]
            + 'rb() { if [ "$1" = _shim ] && [ "$2" = verify ]; then return 3; fi; printf \'verify\\tdeadbeefdeadbeef\\n\'; }'
            + text[end + 1 :]
        )
        shim_path.write_text(verify3, encoding="utf-8")
        shim_path.chmod(0o755)
        proc = subprocess.run(
            [str(shim_path), "-y", "cowsay"],
            capture_output=True,
            text=True,
            timeout=30,
            env=dict(os.environ, PATH=test_path),
        )
        check(
            "verify exit 3 does not fail the real command",
            proc.returncode == 0 and proc.stdout.strip() == "first:-y cowsay",
            f"rc={proc.returncode} out={proc.stdout!r} err={proc.stderr!r}",
        )

    # --- wrapper loop guard: same-PID wrapper re-entering the shim is skipped ---
    with tempfile.TemporaryDirectory() as raw3:
        td3 = Path(raw3)
        shim_dir = td3 / "shimbin"
        wdir = td3 / "wrapper"
        rdir = td3 / "real"
        for d in (shim_dir, wdir, rdir):
            d.mkdir()
        real = rdir / "git"
        real.write_text("#!/bin/sh\nprintf 'real:%s\\n' \"$*\"\n", encoding="utf-8")
        real.chmod(0o755)
        shim_path = shim_dir / "git"
        text = shims.render_shim("git", str(wdir / "git"), str(shim_dir), str(td3 / "state"))
        start = text.find("rb() {")
        open_brace = text.find("{", start)
        depth = 0
        end = open_brace
        for i in range(open_brace, len(text)):
            if text[i] == "{":
                depth += 1
            elif text[i] == "}":
                depth -= 1
                if depth == 0:
                    end = i
                    break
        shim_path.write_text(replace_rb(text, seen_aware_rb()), encoding="utf-8")
        shim_path.chmod(0o755)
        wrapper = wdir / "git"
        wrapper.write_text(
            "#!/bin/sh\nexec " + shlex.quote(str(shim_path)) + ' "$@"\n', encoding="utf-8"
        )
        wrapper.chmod(0o755)
        proc = subprocess.run(
            [str(shim_path), "clone", "x"],
            capture_output=True,
            text=True,
            timeout=15,
            env=dict(
                os.environ,
                PATH=os.pathsep.join([str(shim_dir), str(wdir), str(rdir), "/usr/bin", "/bin"]),
            ),
        )
        check(
            "same-PID wrapper loop is broken and the next real binary runs",
            proc.returncode == 0 and proc.stdout.strip() == "real:clone x",
            f"rc={proc.returncode} out={proc.stdout!r} err={proc.stderr!r}",
        )

    # --- round 2: PATH evasion without spaces, manual delete, boundary newline ---
    with Env(td / "defers2", "npm") as e:
        run(shims.turn_on, {"no_hooks": True, "no_shell": True})
        e.activate_path()
        for segment in (
            "true;PATH=/usr/bin;npm install x",
            "cd /tmp&&PATH=/usr/bin;npm install x",
            "(PATH=/usr/bin; npm install x)",
            "command -pp npm install x",
            "PATH+=/tmp npm install x",
        ):
            got = shims.defers(segment)
            check(f"defers evasion {segment!r}", got == (False, "evasion"), repr(got))
        check(
            "path_mutation sees punctuation-separated PATH changes",
            shims.path_mutation("true;PATH=/usr/bin;npm install x")
            and shims.path_mutation("export PATH=/x")
            and shims.path_mutation("unset PATH")
            and not shims.path_mutation("env FOO=1 npm install x"),
        )

    with Env(td / "manual", "git", shell="/bin/bash") as e:
        bashrc = e.home / ".bashrc"
        bashrc.write_text("# manual\n", encoding="utf-8")
        run(shims.turn_on, {"no_hooks": True})
        # User removes the block by hand; off must treat it as resolved.
        text = bashrc.read_text(encoding="utf-8")
        start = text.find(C.SHELL_START)
        end = text.find(C.SHELL_END) + len(C.SHELL_END)
        bashrc.write_text(text[:start] + text[end:], encoding="utf-8")
        rc, out, err = run(shims.turn_off, {"json": True})
        check(
            "off resolves a block the user already deleted",
            rc == 0 and C.load_manifest() is None,
            f"rc={rc} out={out!r} err={err!r}",
        )

    with Env(td / "boundary", "git", shell="/bin/bash") as e:
        bashrc = e.home / ".bashrc"
        bashrc.write_bytes(b"abc")
        run(shims.turn_on, {"no_hooks": True})
        with bashrc.open("ab") as fh:
            fh.write(b"user\n")
        rc, out, err = run(shims.turn_off, {})
        check(
            "off keeps the padding newline when user text follows the block",
            rc == 0 and bashrc.read_bytes() == b"abc\nuser\n",
            repr(bashrc.read_bytes()),
        )

    with Env(td / "profileleft", "git", shell="/bin/bash") as e:
        bashrc = e.home / ".bashrc"
        bashrc.write_text("# rc\n", encoding="utf-8")
        run(shims.turn_on, {"no_hooks": True})
        check(
            "first on writes profile block",
            C.SHELL_START in (e.home / ".profile").read_text(encoding="utf-8"),
        )
        (e.home / ".bash_profile").write_text("# profile\n", encoding="utf-8")
        run(shims.turn_on, {"no_hooks": True})
        rc, out, err = run(shims.turn_off, {"json": True})
        profile = e.home / ".profile"
        check(
            "off removes blocks from every recorded path, not just the current shell target",
            rc == 0
            and C.SHELL_START not in bashrc.read_text(encoding="utf-8")
            and C.SHELL_START not in (e.home / ".bash_profile").read_text(encoding="utf-8")
            and (not profile.exists() or C.SHELL_START not in profile.read_text(encoding="utf-8")),
            f"rc={rc} out={out!r}",
        )

    # --- fork wrapper: child process re-enters the shim and still breaks the loop -
    with tempfile.TemporaryDirectory() as raw4:
        td4 = Path(raw4)
        shim_dir = td4 / "shimbin"
        wdir = td4 / "wrapper"
        rdir = td4 / "real"
        for d in (shim_dir, wdir, rdir):
            d.mkdir()
        real = rdir / "git"
        real.write_text("#!/bin/sh\nprintf 'real:%s\\n' \"$*\"\n", encoding="utf-8")
        real.chmod(0o755)
        shim_path = shim_dir / "git"
        text = shims.render_shim("git", str(wdir / "git"), str(shim_dir), str(td4 / "state"))
        start = text.find("rb() {")
        open_brace = text.find("{", start)
        depth = 0
        end = open_brace
        for i in range(open_brace, len(text)):
            if text[i] == "{":
                depth += 1
            elif text[i] == "}":
                depth -= 1
                if depth == 0:
                    end = i
                    break
        shim_path.write_text(replace_rb(text, seen_aware_rb()), encoding="utf-8")
        shim_path.chmod(0o755)
        wrapper = wdir / "git"
        wrapper.write_text(
            "#!/bin/sh\n" + shlex.quote(str(shim_path)) + ' "$@"\nexit $?\n', encoding="utf-8"
        )
        wrapper.chmod(0o755)
        proc = subprocess.run(
            [str(shim_path), "clone", "x"],
            capture_output=True,
            text=True,
            timeout=15,
            env=dict(
                os.environ,
                PATH=os.pathsep.join([str(shim_dir), str(wdir), str(rdir), "/usr/bin", "/bin"]),
            ),
        )
        check(
            "fork wrapper loop is broken across processes",
            proc.returncode == 0 and proc.stdout.strip() == "real:clone x",
            f"rc={proc.returncode} out={proc.stdout!r} err={proc.stderr!r}",
        )

    # --- trigger-0 wrapper: a non-trigger command still breaks the loop ---------
    with tempfile.TemporaryDirectory() as raw6:
        td6 = Path(raw6)
        shim_dir = td6 / "shimbin"
        wdir = td6 / "wrapper"
        rdir = td6 / "real"
        for d in (shim_dir, wdir, rdir):
            d.mkdir()
        real = rdir / "git"
        real.write_text("#!/bin/sh\nprintf 'real:%s\\n' \"$*\"\n", encoding="utf-8")
        real.chmod(0o755)
        shim_path = shim_dir / "git"
        text = shims.render_shim("git", str(wdir / "git"), str(shim_dir), str(td6 / "state"))
        shim_path.write_text(text, encoding="utf-8")
        shim_path.chmod(0o755)
        wrapper = wdir / "git"
        wrapper.write_text(
            "#!/bin/sh\nexec " + shlex.quote(str(shim_path)) + ' "$@"\n', encoding="utf-8"
        )
        wrapper.chmod(0o755)
        proc = subprocess.run(
            [str(shim_path), "status"],
            cwd=str(td6),
            capture_output=True,
            text=True,
            timeout=15,
            env=dict(
                os.environ,
                PATH=os.pathsep.join([str(shim_dir), str(wdir), str(rdir), "/usr/bin", "/bin"]),
            ),
        )
        check(
            "trigger-0 wrapper loop is broken in the shell",
            proc.returncode == 0 and proc.stdout.strip() == "real:status",
            f"rc={proc.returncode} out={proc.stdout!r} err={proc.stderr!r}",
        )

    # --- nested commands with different arguments are not skipped ----------------
    with tempfile.TemporaryDirectory() as raw5:
        td5 = Path(raw5)
        shim_dir = td5 / "shimbin"
        rdir = td5 / "real"
        shim_dir.mkdir()
        rdir.mkdir()
        shim_path = shim_dir / "npm"
        text = shims.render_shim("npm", str(rdir / "npm"), str(shim_dir), str(td5 / "state"))
        shim_path.write_text(replace_rb(text, seen_aware_rb()), encoding="utf-8")
        shim_path.chmod(0o755)
        real_npm = rdir / "npm"
        real_npm.write_text(
            "#!/bin/sh\n"
            'if [ "$1" = "install" ] && [ "$2" = "build" ]; then\n'
            "  " + shlex.quote(str(shim_path)) + " install inner\n"
            "  exit $?\n"
            "fi\n"
            "printf 'inner:%s\\n' \"$*\"\n",
            encoding="utf-8",
        )
        real_npm.chmod(0o755)
        proc = subprocess.run(
            [str(shim_path), "install", "build"],
            cwd=str(td5),
            capture_output=True,
            text=True,
            timeout=15,
            env=dict(
                os.environ,
                PATH=os.pathsep.join([str(shim_dir), str(rdir), "/usr/bin", "/bin"]),
            ),
        )
        check(
            "nested same-tool command with different args still runs the real binary",
            proc.returncode == 0 and proc.stdout.strip() == "inner:install inner",
            f"rc={proc.returncode} out={proc.stdout!r} err={proc.stderr!r}",
        )

    # --- bare yarn reaches the guard; yarn --version does not --------------------
    with tempfile.TemporaryDirectory() as raw7:
        td7 = Path(raw7)
        shim_dir = td7 / "shimbin"
        rdir = td7 / "real"
        fakebin = td7 / "fakebin"
        for d in (shim_dir, rdir, fakebin):
            d.mkdir()
        real_yarn = rdir / "yarn"
        real_yarn.write_text("#!/bin/sh\nprintf 'real:%s\\n' \"$*\"\n", encoding="utf-8")
        real_yarn.chmod(0o755)
        shim_path = shim_dir / "yarn"
        shim_path.write_text(
            replace_rb(
                shims.render_shim("yarn", str(real_yarn), str(shim_dir), str(td7 / "state")),
                "rb() { printf 'guard:%s\\n' \"$*\" >&2; printf 'proceed\\n'; }",
            ),
            encoding="utf-8",
        )
        shim_path.chmod(0o755)
        env = dict(
            os.environ,
            PATH=os.pathsep.join([str(shim_dir), str(fakebin), str(rdir), "/usr/bin", "/bin"]),
        )
        proc = subprocess.run(
            [str(shim_path)], cwd=str(td7), capture_output=True, text=True, timeout=15, env=env
        )
        check(
            "bare yarn triggers the guard",
            proc.returncode == 0 and "guard:" in proc.stderr and proc.stdout.strip() == "real:",
            f"rc={proc.returncode} out={proc.stdout!r} err={proc.stderr!r}",
        )
        proc = subprocess.run(
            [str(shim_path), "--version"],
            cwd=str(td7),
            capture_output=True,
            text=True,
            timeout=15,
            env=env,
        )
        check(
            "yarn --version bypasses the guard",
            proc.returncode == 0
            and "guard:" not in proc.stderr
            and proc.stdout.strip() == "real:--version",
            f"rc={proc.returncode} out={proc.stdout!r} err={proc.stderr!r}",
        )
        for args, label, want_guard in (
            (["-v"], "yarn -v bypasses the guard", False),
            (["build"], "yarn build bypasses the guard", False),
            (
                ["--cwd", "sub", "--frozen-lockfile"],
                "yarn --cwd sub --frozen-lockfile hits the guard",
                True,
            ),
            (["--network-concurrency", "1"], "yarn --network-concurrency 1 hits the guard", True),
            (["--production", "true"], "yarn --production true hits the guard", True),
            (["--production"], "yarn --production hits the guard", True),
            (["--prod", "build"], "yarn --prod build hits the guard", True),
            (["--emoji", "build"], "yarn --emoji build hits the guard", True),
            (
                ["--scripts-prepend-node-path", "build"],
                "yarn --scripts-prepend-node-path build hits the guard",
                True,
            ),
        ):
            proc = subprocess.run(
                [str(shim_path), *args],
                cwd=str(td7),
                capture_output=True,
                text=True,
                timeout=15,
                env=env,
            )
            check(
                label,
                proc.returncode == 0
                and ("guard:" in proc.stderr) == want_guard
                and proc.stdout.strip() == "real:" + " ".join(args),
                f"rc={proc.returncode} out={proc.stdout!r} err={proc.stderr!r}",
            )
        real_npm = rdir / "npm"
        real_npm.write_text("#!/bin/sh\nprintf 'real:%s\\n' \"$*\"\n", encoding="utf-8")
        real_npm.chmod(0o755)
        npm_shim = shim_dir / "npm"
        npm_shim.write_text(
            replace_rb(
                shims.render_shim("npm", str(real_npm), str(shim_dir), str(td7 / "state")),
                "rb() { printf 'guard:%s\\n' \"$*\" >&2; printf 'proceed\\n'; }",
            ),
            encoding="utf-8",
        )
        npm_shim.chmod(0o755)
        for args, label, want_guard in (
            (["link", "foo"], "npm link foo hits the guard", True),
            (["crea", "foo"], "npm crea foo hits the guard", True),
            (["install-t", "foo"], "npm install-t foo hits the guard", True),
            (["--silent=install", "evilpkg"], "npm --silent=install hits the guard", True),
            (["run", "build"], "npm run build bypasses the guard", False),
        ):
            proc = subprocess.run(
                [str(npm_shim), *args],
                cwd=str(td7),
                capture_output=True,
                text=True,
                timeout=15,
                env=env,
            )
            check(
                label,
                proc.returncode == 0 and ("guard:" in proc.stderr) == want_guard,
                f"rc={proc.returncode} out={proc.stdout!r} err={proc.stderr!r}",
            )

    # --- interactive shells drop the inherited loop guard ------------------------
    env_sh = shims.render_env_sh("/tmp/s", "/tmp/state")
    check(
        "env.sh unsets the loop guard in interactive shells",
        'case "$-" in *i*) unset BEAGLE_SHIM_SEEN ;; esac' in env_sh,
        env_sh,
    )
    fish_block = shims._shell_block("fish", "/tmp/env.sh", "/tmp/s", "/tmp/state", False)
    check(
        "fish block unsets the loop guard when interactive",
        "status is-interactive" in fish_block and "set -e BEAGLE_SHIM_SEEN" in fish_block,
        fish_block,
    )

print("shims tests " + ("FAILED" if fail else "passed"))
sys.exit(fail)

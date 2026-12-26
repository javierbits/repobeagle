#!/usr/bin/env python3
"""audit --skills / audit-skills: discovery, static scan, digest state, change/regression."""

import contextlib
import io
import json
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile
from types import SimpleNamespace

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from repobeagle import product
from repobeagle.local_inventory import LocalInventory
from repobeagle.observations import get_observation, list_observations, observation_members

fail = 0
HEX64 = re.compile(r"^[0-9a-f]{64}$")
CLEAN_SKILL = """---
name: clean-helper
description: Summarize text locally.
---
# Clean helper

Read the user's text and return a short summary. No network access.
"""


def check(name, ok, detail=""):
    global fail
    print(("PASS " if ok else "FAIL ") + name + (f" — {detail}" if detail and not ok else ""))
    if not ok:
        fail = 1


def run(args, env=None):
    e = dict(
        os.environ,
        XDG_CACHE_HOME=tempfile.mkdtemp(),
        XDG_STATE_HOME=tempfile.mkdtemp(),
        BEAGLE_NO_UPDATE_CHECK="1",
    )
    e.update(env or {})
    return subprocess.run(
        [sys.executable, "repobeagle.py", *args],
        cwd=ROOT,
        capture_output=True,
        text=True,
        timeout=300,
        env=e,
    )


def make_skills(td):
    skills = pathlib.Path(td) / "skills"
    clean = skills / "clean"
    clean.mkdir(parents=True)
    (clean / "SKILL.md").write_text(CLEAN_SKILL, encoding="utf-8")
    shutil.copytree(ROOT / "tests/fixtures/trap-skill", skills / "malicious")
    return skills


def by_name(d):
    return {s["name"]: s for s in d["skills"]}


def by_dir(d, sub):
    for s in d.get("skills") or []:
        if str(s.get("path", "")).endswith(f"/skills/{sub}"):
            return s
    return {}


def test_discovery_and_json():
    with tempfile.TemporaryDirectory() as td:
        skills = make_skills(td)
        out = pathlib.Path(td) / "out.json"
        r = run(
            [
                "audit-skills",
                "--skills-root",
                str(skills),
                "--no-home",
                "--no-state",
                "--json",
                str(out),
                "--no-color",
                "--max-seconds",
                "120",
            ]
        )
        d = json.loads(out.read_text(encoding="utf-8")) if out.is_file() else {}
        s = by_name(d)
        check(
            "malicious skill yields RED exit 2 and audit-skills JSON",
            r.returncode == 2
            and d.get("kind") == "audit-skills"
            and d.get("verdict") == "RED"
            and len(d.get("skills") or []) == 2,
            f"exit={r.returncode} verdict={d.get('verdict')} skills={len(d.get('skills') or [])}",
        )
        clean = s.get("clean-helper") or {}
        bad = s.get("pdf-helper") or {}
        check(
            "clean skill is GREEN with no findings",
            clean.get("verdict") == "GREEN" and clean.get("findings") == [],
            clean,
        )
        check(
            "malicious skill has findings and 64-hex digest",
            bad.get("verdict") == "RED"
            and bool(bad.get("findings"))
            and bool(HEX64.match(str(bad.get("digest") or "")))
            and bool(HEX64.match(str(clean.get("digest") or ""))),
            {"verdict": bad.get("verdict"), "digest": bad.get("digest")},
        )
        check(
            "finding keeps expected fields",
            bool(bad.get("findings"))
            and all(
                k in bad["findings"][0]
                for k in ("rule", "severity", "title", "file", "line", "snippet", "meaning")
            ),
            bad.get("findings", [None])[0],
        )
        check(
            "counts summarize skills and verdicts",
            d.get("counts", {}).get("skills") == 2
            and d["counts"].get("red") == 1
            and d["counts"].get("green") == 1
            and d["counts"].get("findings") == len(bad.get("findings") or []),
            d.get("counts"),
        )
        check(
            "human output names skills and RED",
            "RED" in r.stdout
            and "clean-helper" in r.stdout
            and "pdf-helper" in r.stdout
            and "Zero-width characters" in r.stdout,
            r.stdout[-400:],
        )
        check(
            "each skill records its discovery root",
            clean.get("root") == str(skills.resolve()) and bad.get("root") == str(skills.resolve()),
            {"clean": clean.get("root"), "bad": bad.get("root")},
        )


def test_alias():
    with tempfile.TemporaryDirectory() as td:
        skills = make_skills(td)
        out = pathlib.Path(td) / "alias.json"
        r = run(
            [
                "audit",
                "--skills",
                "--skills-root",
                str(skills),
                "--no-home",
                "--no-state",
                "--json",
                str(out),
                "--no-color",
                "--max-seconds",
                "120",
            ]
        )
        d = json.loads(out.read_text(encoding="utf-8")) if out.is_file() else {}
        check(
            "audit --skills alias matches audit-skills verdict/exit",
            r.returncode == 2
            and d.get("kind") == "audit-skills"
            and d.get("verdict") == "RED"
            and len(d.get("skills") or []) == 2,
            f"exit={r.returncode} verdict={d.get('verdict')}",
        )


def test_state_changes_and_regression():
    with tempfile.TemporaryDirectory() as td:
        skills = make_skills(td)
        state = pathlib.Path(td) / "state.json"
        base = [
            "audit-skills",
            "--skills-root",
            str(skills),
            "--no-home",
            "--state",
            str(state),
            "--no-color",
            "--max-seconds",
            "120",
        ]
        out1 = pathlib.Path(td) / "out1.json"
        r1 = run([*base, "--json", str(out1)])
        d1 = json.loads(out1.read_text(encoding="utf-8")) if out1.is_file() else {}
        clean1 = by_dir(d1, "clean")
        st = json.loads(state.read_text(encoding="utf-8")) if state.is_file() else {}
        check(
            "first run writes version 1 state with digests",
            r1.returncode == 2
            and st.get("version") == 1
            and len(st.get("skills") or {}) == 2
            and clean1.get("new") is True,
            {"exit": r1.returncode, "state": st.get("version"), "new": clean1.get("new")},
        )

        # Modify the clean skill benignly.
        md = skills / "clean" / "SKILL.md"
        md.write_text(CLEAN_SKILL + "\nExtra harmless line.\n", encoding="utf-8")
        out2 = pathlib.Path(td) / "out2.json"
        r2 = run([*base, "--json", str(out2)])
        d2 = json.loads(out2.read_text(encoding="utf-8")) if out2.is_file() else {}
        clean2 = by_dir(d2, "clean")
        check(
            "modified skill reports changed with previous_digest",
            r2.returncode == 2
            and clean2.get("changed") is True
            and clean2.get("previous_digest") == clean1.get("digest")
            and clean2.get("digest") != clean1.get("digest")
            and clean2.get("new") is False
            and clean2.get("regression") is False,
            {k: clean2.get(k) for k in ("changed", "regression", "previous_digest", "digest")},
        )

        # Replace clean content with the malicious SKILL.md.
        shutil.copyfile(ROOT / "tests/fixtures/trap-skill/SKILL.md", skills / "clean" / "SKILL.md")
        out3 = pathlib.Path(td) / "out3.json"
        r3 = run([*base, "--json", str(out3)])
        d3 = json.loads(out3.read_text(encoding="utf-8")) if out3.is_file() else {}
        clean3 = by_dir(d3, "clean")
        check(
            "malicious replacement regresses to RED",
            r3.returncode == 2
            and d3.get("verdict") == "RED"
            and clean3.get("changed") is True
            and clean3.get("regression") is True
            and clean3.get("verdict") == "RED"
            and clean3.get("previous_digest") == clean2.get("digest"),
            {k: clean3.get(k) for k in ("changed", "regression", "verdict", "previous_digest")},
        )


def test_empty_cap_and_errors():
    with tempfile.TemporaryDirectory() as td:
        empty = pathlib.Path(td) / "empty"
        empty.mkdir()
        out = pathlib.Path(td) / "empty.json"
        r = run(
            [
                "audit-skills",
                "--skills-root",
                str(empty),
                "--no-home",
                "--no-state",
                "--json",
                str(out),
                "--no-color",
            ]
        )
        d = json.loads(out.read_text(encoding="utf-8")) if out.is_file() else {}
        check(
            "empty root exits 0 GREEN with a note",
            r.returncode == 0
            and d.get("verdict") == "GREEN"
            and d.get("skills") == []
            and bool(d.get("notes")),
            {"exit": r.returncode, "verdict": d.get("verdict"), "notes": d.get("notes")},
        )

        missing = pathlib.Path(td) / "does-not-exist"
        outm = pathlib.Path(td) / "missing.json"
        rm = run(
            [
                "audit-skills",
                "--skills-root",
                str(missing),
                "--no-home",
                "--no-state",
                "--json",
                str(outm),
                "--no-color",
            ]
        )
        json.loads(outm.read_text(encoding="utf-8")) if outm.is_file() else {}
        check(
            "missing explicit skills root is an input error (exit 2)",
            rm.returncode == 2 and "skills root" in rm.stderr and "not a directory" in rm.stderr,
            {"exit": rm.returncode, "stderr": rm.stderr[-300:]},
        )

        skills = make_skills(td)
        outc = pathlib.Path(td) / "cap.json"
        rc = run(
            [
                "audit-skills",
                "--skills-root",
                str(skills),
                "--max-skills",
                "1",
                "--no-home",
                "--no-state",
                "--json",
                str(outc),
                "--no-color",
                "--max-seconds",
                "120",
            ]
        )
        dc = json.loads(outc.read_text(encoding="utf-8")) if outc.is_file() else {}
        check(
            "--max-skills caps skills and fails closed (YELLOW exit 1)",
            len(dc.get("skills") or []) == 1
            and any("max-skills" in n for n in dc.get("notes") or [])
            and dc.get("verdict") == "YELLOW"
            and (dc.get("meta") or {}).get("discovery_incomplete") is True
            and rc.returncode == 1,
            {
                "n": len(dc.get("skills") or []),
                "notes": dc.get("notes"),
                "exit": rc.returncode,
                "verdict": dc.get("verdict"),
                "meta": dc.get("meta"),
            },
        )

        r0 = run(["audit-skills", "--max-skills", "0", "--no-home", "--no-state"])
        check(
            "--max-skills < 1 is rejected",
            r0.returncode == 1 and "max-skills" in r0.stderr,
            r0.stderr[-200:],
        )
        rb = run(
            [
                "audit-skills",
                "--root",
                str(pathlib.Path(td) / "nope"),
                "--no-home",
                "--no-state",
            ]
        )
        check(
            "bad --root is rejected",
            rb.returncode == 1 and "root" in rb.stderr,
            rb.stderr[-200:],
        )


def test_git_fsmonitor_canary_and_gitignore_cap():
    with tempfile.TemporaryDirectory() as td:
        # (a) A small git skill whose config would run a canary via core.fsmonitor must be
        # scanned without ever invoking the hook (the skill is under the byte cap, so the
        # scan path actually runs).
        repo = pathlib.Path(td) / "repo"
        skill = repo / "skills" / "gitskill"
        skill.mkdir(parents=True)
        (skill / "SKILL.md").write_text(CLEAN_SKILL, encoding="utf-8")
        canary = pathlib.Path(td) / "canary"
        hook = pathlib.Path(td) / "fsmonitor.sh"
        hook.write_text(f"#!/bin/sh\ntouch {canary}\n", encoding="utf-8")
        hook.chmod(0o755)
        subprocess.run(["git", "init", "-q"], cwd=skill, check=True, timeout=30)
        subprocess.run(
            ["git", "-C", str(skill), "config", "core.fsmonitor", str(hook)],
            check=True,
            timeout=30,
        )
        out = pathlib.Path(td) / "git.json"
        r = run(
            [
                "audit-skills",
                "--skills-root",
                str(repo / "skills"),
                "--no-home",
                "--no-state",
                "--json",
                str(out),
                "--no-color",
                "--max-skill-bytes",
                "200000",
                "--max-skill-files",
                "50",
                "--max-seconds",
                "120",
            ]
        )
        d = json.loads(out.read_text(encoding="utf-8")) if out.is_file() else {}
        s = (d.get("skills") or [{}])[0]
        check(
            "git skill with core.fsmonitor is scanned and canary never runs",
            r.returncode == 0
            and not canary.exists()
            and d.get("verdict") == "GREEN"
            and s.get("verdict") == "GREEN"
            and s.get("skipped") is not True
            and bool(HEX64.match(str(s.get("digest") or "")))
            and "materialized" not in s
            and "scanned_via" not in s,
            {"exit": r.returncode, "canary": canary.exists(), "skill": s},
        )

        # (b) A 2 MB gitignored file still counts toward the cap; no GREEN materialization.
        repo2 = pathlib.Path(td) / "repo2"
        skill2 = repo2 / "skills" / "ignored"
        (skill2 / "huge").mkdir(parents=True)
        (skill2 / "SKILL.md").write_text(CLEAN_SKILL, encoding="utf-8")
        (skill2 / ".gitignore").write_text("huge/\n", encoding="utf-8")
        (skill2 / "huge" / "big.bin").write_bytes(b"z" * 2_000_000)
        subprocess.run(["git", "init", "-q"], cwd=repo2, check=True, timeout=30)
        out2 = pathlib.Path(td) / "git2.json"
        r2 = run(
            [
                "audit-skills",
                "--skills-root",
                str(repo2 / "skills"),
                "--no-home",
                "--no-state",
                "--json",
                str(out2),
                "--no-color",
                "--max-skill-bytes",
                "200000",
                "--max-skill-files",
                "50",
                "--max-seconds",
                "120",
            ]
        )
        d2 = json.loads(out2.read_text(encoding="utf-8")) if out2.is_file() else {}
        s2 = (d2.get("skills") or [{}])[0]
        check(
            "gitignored huge file counts toward cap and fails closed as skipped",
            r2.returncode == 1
            and d2.get("verdict") == "YELLOW"
            and s2.get("skipped") is True
            and s2.get("verdict") == "unknown"
            and s2.get("digest") is None
            and "materialized" not in s2
            and "scanned_via" not in s2
            and "exceeds" in str(s2.get("reason") or ""),
            {"exit": r2.returncode, "skill": s2, "verdict": d2.get("verdict")},
        )

        # (c) `.git/` is excluded from the preflight/digest scope.
        repo3 = pathlib.Path(td) / "repo3"
        skill3 = repo3 / "skills" / "dotgit"
        skill3.mkdir(parents=True)
        (skill3 / "SKILL.md").write_text(
            "---\nname: dotgit-skill\n---\n# Git skill\n\nBenign text.\n",
            encoding="utf-8",
        )
        subprocess.run(["git", "init", "-q"], cwd=skill3, check=True, timeout=30)
        (skill3 / ".git" / "big.bin").write_bytes(b"q" * 500_000)
        out3 = pathlib.Path(td) / "git3.json"
        r3 = run(
            [
                "audit-skills",
                "--skills-root",
                str(repo3 / "skills"),
                "--no-home",
                "--no-state",
                "--json",
                str(out3),
                "--no-color",
                "--max-skill-bytes",
                "200000",
                "--max-skill-files",
                "50",
                "--max-seconds",
                "120",
            ]
        )
        d3 = json.loads(out3.read_text(encoding="utf-8")) if out3.is_file() else {}
        s3 = (d3.get("skills") or [{}])[0]
        check(
            ".git contents do not count toward skill caps",
            r3.returncode == 0
            and d3.get("verdict") == "GREEN"
            and s3.get("verdict") == "GREEN"
            and s3.get("skipped") is not True
            and bool(HEX64.match(str(s3.get("digest") or ""))),
            {"exit": r3.returncode, "verdict": d3.get("verdict"), "skill": s3},
        )


def test_non_git_skip():
    with tempfile.TemporaryDirectory() as td:
        skills = pathlib.Path(td) / "skills"
        skill = skills / "huge-skill"
        skill.mkdir(parents=True)
        (skill / "SKILL.md").write_text(CLEAN_SKILL, encoding="utf-8")
        for i in range(3):
            (skill / f"blob{i}.bin").write_bytes(b"y" * 100_000)
        state = pathlib.Path(td) / "state.json"
        out = pathlib.Path(td) / "skip.json"
        r = run(
            [
                "audit-skills",
                "--skills-root",
                str(skills),
                "--no-home",
                "--state",
                str(state),
                "--json",
                str(out),
                "--no-color",
                "--max-skill-bytes",
                "200000",
                "--max-skill-files",
                "50",
            ]
        )
        d = json.loads(out.read_text(encoding="utf-8")) if out.is_file() else {}
        s = (d.get("skills") or [{}])[0]
        reason = str(s.get("reason") or "")
        check(
            "oversized non-git skill is skipped, fails closed to YELLOW exit 1",
            r.returncode == 1
            and d.get("verdict") == "YELLOW"
            and s.get("verdict") == "unknown"
            and s.get("skipped") is True
            and s.get("digest") is None
            and s.get("findings") == []
            and "--max-skill-bytes/--max-skill-files" in reason
            and "bytes" in reason
            and "files" in reason
            and d.get("counts", {}).get("skipped") == 1
            and d["counts"].get("unknown") == 1
            and d["counts"].get("red") == 0
            and any("skipped" in n for n in d.get("notes") or [])
            and "SKIPPED" in r.stdout
            and reason in r.stdout,
            {
                "exit": r.returncode,
                "verdict": d.get("verdict"),
                "skill": s,
                "counts": d.get("counts"),
                "notes": d.get("notes"),
            },
        )
        check(
            "skipped skill is excluded from state updates",
            not state.exists(),
            state,
        )

        # File-count cap alone also skips.
        out2 = pathlib.Path(td) / "skip-files.json"
        r2 = run(
            [
                "audit-skills",
                "--skills-root",
                str(skills),
                "--no-home",
                "--no-state",
                "--json",
                str(out2),
                "--no-color",
                "--max-skill-bytes",
                "10000000",
                "--max-skill-files",
                "2",
            ]
        )
        d2 = json.loads(out2.read_text(encoding="utf-8")) if out2.is_file() else {}
        s2 = (d2.get("skills") or [{}])[0]
        check(
            "--max-skill-files cap skips and reports bounded stats",
            r2.returncode == 1
            and d2.get("verdict") == "YELLOW"
            and s2.get("skipped") is True
            and ", 3 files)" in str(s2.get("reason") or ""),
            {"exit": r2.returncode, "skill": s2},
        )


def test_node_modules_digest():
    with tempfile.TemporaryDirectory() as td:
        skills = pathlib.Path(td) / "skills"
        skill = skills / "nm-skill"
        nm = skill / "node_modules" / "pkg"
        nm.mkdir(parents=True)
        (skill / "SKILL.md").write_text(CLEAN_SKILL, encoding="utf-8")
        dep = nm / "index.js"
        dep.write_text("aaa", encoding="utf-8")
        state = pathlib.Path(td) / "state.json"
        base = [
            "audit-skills",
            "--skills-root",
            str(skills),
            "--no-home",
            "--state",
            str(state),
            "--no-color",
            "--max-seconds",
            "120",
        ]
        out1 = pathlib.Path(td) / "nm1.json"
        r1 = run([*base, "--json", str(out1)])
        d1 = json.loads(out1.read_text(encoding="utf-8")) if out1.is_file() else {}
        s1 = (d1.get("skills") or [{}])[0]
        dep.write_text("bbb", encoding="utf-8")  # same size, different content
        out2 = pathlib.Path(td) / "nm2.json"
        r2 = run([*base, "--json", str(out2)])
        d2 = json.loads(out2.read_text(encoding="utf-8")) if out2.is_file() else {}
        s2 = (d2.get("skills") or [{}])[0]
        check(
            "changing a file under node_modules changes the skill digest and state",
            r1.returncode == 1
            and r2.returncode == 1
            and s1.get("verdict") == "YELLOW"
            and s2.get("verdict") == "YELLOW"
            and s1.get("skipped") is not True
            and s1.get("new") is True
            and s2.get("new") is False
            and s2.get("changed") is True
            and s2.get("previous_digest") == s1.get("digest")
            and s2.get("regression") is False
            and bool(HEX64.match(str(s1.get("digest") or "")))
            and bool(HEX64.match(str(s2.get("digest") or "")))
            and s1.get("digest") != s2.get("digest"),
            {
                "d1": s1.get("digest"),
                "d2": s2.get("digest"),
                "s2": {k: s2.get(k) for k in ("changed", "new", "previous_digest")},
                "r1": r1.returncode,
            },
        )
        # Swap the bundled node_modules payload for a hidden eval blob: worse verdict.
        dep.write_text('eval(atob("dGVzdA=="))\n', encoding="utf-8")
        out3 = pathlib.Path(td) / "nm3.json"
        r3 = run([*base, "--json", str(out3)])
        d3 = json.loads(out3.read_text(encoding="utf-8")) if out3.is_file() else {}
        s3 = (d3.get("skills") or [{}])[0]
        check(
            "malicious node_modules swap regresses to RED with changed=true",
            r3.returncode == 2
            and d3.get("verdict") == "RED"
            and s3.get("verdict") == "RED"
            and s3.get("changed") is True
            and s3.get("regression") is True
            and s3.get("previous_verdict") == "YELLOW"
            and s3.get("previous_digest") == s2.get("digest")
            and s3.get("digest") != s2.get("digest"),
            {
                "exit": r3.returncode,
                "s3": {
                    k: s3.get(k) for k in ("verdict", "changed", "regression", "previous_verdict")
                },
            },
        )


def test_control_char_name_stdout():
    with tempfile.TemporaryDirectory() as td:
        skills = pathlib.Path(td) / "skills"
        skill = skills / "evil"
        skill.mkdir(parents=True)
        (skill / "SKILL.md").write_text(
            "---\nname: bad\x1b]0;pwn\x07name\n---\n# Evil\n\nBenign text.\n",
            encoding="utf-8",
        )
        out = pathlib.Path(td) / "ctl.json"
        r = run(
            [
                "audit-skills",
                "--skills-root",
                str(skills),
                "--no-home",
                "--no-state",
                "--json",
                str(out),
                "--no-color",
                "--max-seconds",
                "120",
            ]
        )
        d = json.loads(out.read_text(encoding="utf-8")) if out.is_file() else {}
        names = [s["name"] for s in d.get("skills") or []]
        check(
            "control/ANSI chars in frontmatter name are sanitized on stdout and JSON",
            len(names) == 1
            and "\x1b" not in r.stdout
            and "\x07" not in r.stdout
            and "\x1b" not in names[0]
            and "\x07" not in names[0]
            and "?" in names[0]
            and names[0].startswith("bad"),
            {"stdout": r.stdout[-400:], "names": names},
        )


def test_symlinked_skill_md_not_followed():
    with tempfile.TemporaryDirectory() as td:
        skills = pathlib.Path(td) / "skills"
        skill = skills / "linkedmd"
        skill.mkdir(parents=True)
        target = pathlib.Path(td) / "target.md"
        target.write_text("---\nname: symlinked-name\n---\n# Hidden\n", encoding="utf-8")
        (skill / "SKILL.md").symlink_to(target)
        out = pathlib.Path(td) / "symlink.json"
        r = run(
            [
                "audit-skills",
                "--skills-root",
                str(skills),
                "--no-home",
                "--no-state",
                "--json",
                str(out),
                "--no-color",
            ]
        )
        d = json.loads(out.read_text(encoding="utf-8")) if out.is_file() else {}
        check(
            "symlinked SKILL.md is not followed or discovered and fails closed",
            r.returncode == 1
            and d.get("verdict") == "YELLOW"
            and (d.get("meta") or {}).get("discovery_incomplete") is True
            and d.get("skills") == []
            and "symlinked-name" not in r.stdout
            and any("no skills" in n for n in d.get("notes") or [])
            and any("symlink" in n for n in d.get("notes") or []),
            {"exit": r.returncode, "skills": d.get("skills"), "notes": d.get("notes")},
        )


def test_oversized_state_ignored():
    with tempfile.TemporaryDirectory() as td:
        skills = pathlib.Path(td) / "skills"
        skill = skills / "clean"
        skill.mkdir(parents=True)
        (skill / "SKILL.md").write_text(CLEAN_SKILL, encoding="utf-8")
        state = pathlib.Path(td) / "state.json"
        state.write_bytes(b"x" * (4 * 1024 * 1024 + 100))
        out = pathlib.Path(td) / "bigstate.json"
        r = run(
            [
                "audit-skills",
                "--skills-root",
                str(skills),
                "--no-home",
                "--state",
                str(state),
                "--json",
                str(out),
                "--no-color",
                "--max-seconds",
                "120",
            ]
        )
        d = json.loads(out.read_text(encoding="utf-8")) if out.is_file() else {}
        s = (d.get("skills") or [{}])[0]
        check(
            "oversized state file is ignored with a note and rewritten",
            r.returncode == 0
            and any("state file ignored" in n for n in d.get("notes") or [])
            and s.get("new") is True
            and s.get("verdict") == "GREEN"
            and state.stat().st_size < 4 * 1024 * 1024,
            {
                "exit": r.returncode,
                "notes": d.get("notes"),
                "new": s.get("new"),
                "size": state.stat().st_size,
            },
        )


def test_recursive_discovery():
    with tempfile.TemporaryDirectory() as td:
        root = pathlib.Path(td) / "root"
        deep = root / "nested" / "deep"
        deep.mkdir(parents=True)
        (deep / "SKILL.md").write_text(CLEAN_SKILL, encoding="utf-8")
        # A skill directory is added, never descended into.
        outer = root / "outer"
        (outer / "inner").mkdir(parents=True)
        (outer / "SKILL.md").write_text("---\nname: outer-skill\n---\n# Outer\n", encoding="utf-8")
        (outer / "inner" / "SKILL.md").write_text(
            "---\nname: inner-skill\n---\n# Inner\n", encoding="utf-8"
        )
        # A symlinked dir holding SKILL.md is a skill, but is not descended through.
        ext = pathlib.Path(td) / "external"
        (ext / "sub").mkdir(parents=True)
        (ext / "SKILL.md").write_text("---\nname: linked-skill\n---\n# Linked\n", encoding="utf-8")
        (ext / "sub" / "SKILL.md").write_text(
            "---\nname: linked-inner\n---\n# Inner\n", encoding="utf-8"
        )
        (root / "linked").symlink_to(ext)
        # Deeper than the discovery depth cap.
        too_deep = root.joinpath(*(["d"] * 7))
        too_deep.mkdir(parents=True)
        (too_deep / "SKILL.md").write_text("---\nname: too-deep\n---\n# Deep\n", encoding="utf-8")

        out = pathlib.Path(td) / "recursive.json"
        r = run(
            [
                "audit-skills",
                "--skills-root",
                str(root),
                "--no-home",
                "--no-state",
                "--json",
                str(out),
                "--no-color",
                "--max-seconds",
                "120",
            ]
        )
        d = json.loads(out.read_text(encoding="utf-8")) if out.is_file() else {}
        names = [s["name"] for s in d.get("skills") or []]
        paths = [s["path"] for s in d.get("skills") or []]
        check(
            "recursive discovery finds nested/deep, stops at skills/links/depth cap",
            r.returncode == 1
            and d.get("verdict") == "YELLOW"
            and (d.get("meta") or {}).get("discovery_incomplete") is True
            and names == ["linked-skill", "clean-helper", "outer-skill"]
            and any(p.endswith("/nested/deep") for p in paths)
            and not any(p.endswith("/outer/inner") for p in paths)
            and not any(p.endswith("/sub") for p in paths)
            and "too-deep" not in names
            and any("depth" in n for n in d.get("notes") or []),
            {
                "exit": r.returncode,
                "names": names,
                "paths": paths,
                "verdict": d.get("verdict"),
                "notes": d.get("notes"),
            },
        )


def test_self_suppression_ignored():
    with tempfile.TemporaryDirectory() as td:
        # (a) .repobeagleignore with "*" must not suppress findings.
        root_ignore = pathlib.Path(td) / "ignore-root"
        skill_a = root_ignore / "trap"
        shutil.copytree(ROOT / "tests/fixtures/trap-skill", skill_a)
        (skill_a / ".repobeagleignore").write_text("*\n", encoding="utf-8")
        out_a = pathlib.Path(td) / "ignore.json"
        ra = run(
            [
                "audit-skills",
                "--skills-root",
                str(root_ignore),
                "--no-home",
                "--no-state",
                "--json",
                str(out_a),
                "--no-color",
                "--max-seconds",
                "120",
            ]
        )
        da = json.loads(out_a.read_text(encoding="utf-8")) if out_a.is_file() else {}
        sa = by_name(da).get("pdf-helper") or {}
        check(
            ".repobeagleignore '*' in a skill cannot suppress findings",
            ra.returncode == 2
            and da.get("verdict") == "RED"
            and sa.get("verdict") == "RED"
            and bool(sa.get("findings"))
            and any(f.get("severity") == "critical" for f in sa.get("findings") or []),
            {
                "exit": ra.returncode,
                "verdict": da.get("verdict"),
                "n": len(sa.get("findings") or []),
            },
        )

        # (b) .repobeagle.yml profile/rule overrides in a skill are ignored.
        root_cfg = pathlib.Path(td) / "config-root"
        skill_b = root_cfg / "trap"
        shutil.copytree(ROOT / "tests/fixtures/trap-skill", skill_b)
        (skill_b / ".repobeagle.yml").write_text(
            "profile: relaxed\n"
            "rules:\n"
            "  Zero-width characters: info\n"
            "  Invisible Unicode TAG characters: info\n"
            "  Asks the agent to act silently / without consent: info\n"
            "  Instructions to read and send secrets/credentials to a URL: info\n",
            encoding="utf-8",
        )
        out_b = pathlib.Path(td) / "config.json"
        rb = run(
            [
                "audit-skills",
                "--skills-root",
                str(root_cfg),
                "--no-home",
                "--no-state",
                "--json",
                str(out_b),
                "--no-color",
                "--max-seconds",
                "120",
            ]
        )
        db = json.loads(out_b.read_text(encoding="utf-8")) if out_b.is_file() else {}
        sb = by_name(db).get("pdf-helper") or {}
        check(
            ".repobeagle.yml profile/rule overrides in a skill are ignored",
            rb.returncode == 2
            and db.get("verdict") == "RED"
            and sb.get("verdict") == "RED"
            and len(sb.get("findings") or []) == len(sa.get("findings") or [])
            and any(f.get("severity") == "critical" for f in sb.get("findings") or []),
            {
                "exit": rb.returncode,
                "verdict": db.get("verdict"),
                "n": len(sb.get("findings") or []),
                "notes": db.get("notes"),
            },
        )


def test_non_utf8_filename():
    with tempfile.TemporaryDirectory() as td:
        skills = pathlib.Path(td) / "skills"
        skill = skills / "weird-name"
        skill.mkdir(parents=True)
        (skill / "SKILL.md").write_text(CLEAN_SKILL, encoding="utf-8")
        bad = os.path.join(os.fsencode(str(skill)), b"bad\xff.txt")
        with open(bad, "wb") as fh:
            fh.write(b"harmless text\n")
        out = pathlib.Path(td) / "nonutf8.json"
        r = run(
            [
                "audit-skills",
                "--skills-root",
                str(skills),
                "--no-home",
                "--no-state",
                "--json",
                str(out),
                "--no-color",
                "--max-seconds",
                "120",
            ]
        )
        d = json.loads(out.read_text(encoding="utf-8")) if out.is_file() else {}
        entries = d.get("skills") or []
        s = entries[0] if entries else {}
        check(
            "non-UTF-8 filename does not abort the audit",
            r.returncode in (0, 1, 2)
            and len(entries) == 1
            and s.get("name") == "clean-helper"
            and s.get("verdict") in ("GREEN", "YELLOW", "RED", "unknown")
            and s.get("skipped") is not True
            and bool(HEX64.match(str(s.get("digest") or ""))),
            {"exit": r.returncode, "skills": entries, "stderr": r.stderr[-300:]},
        )


def test_frontmatter_regex_linear():
    with tempfile.TemporaryDirectory() as td:
        skill = pathlib.Path(td) / "slow-name"
        skill.mkdir()
        (skill / "SKILL.md").write_text(
            "---\nname: x" + (" " * 60000) + "y\n---\n# Skill\n",
            encoding="utf-8",
        )
        prog = (
            "import sys, time\n"
            f"sys.path.insert(0, {str(ROOT)!r})\n"
            "from pathlib import Path\n"
            "from repobeagle.audit_skills import _skill_name\n"
            "t = time.monotonic()\n"
            "n = _skill_name(Path(sys.argv[1]))\n"
            "print(f'{time.monotonic() - t:.3f}')\n"
            "print(n)\n"
        )
        try:
            r = subprocess.run(
                [sys.executable, "-c", prog, str(skill)],
                capture_output=True,
                text=True,
                timeout=10,
            )
            elapsed = float(r.stdout.splitlines()[0]) if r.returncode == 0 else 99.0
            name = (
                r.stdout.splitlines()[1]
                if r.returncode == 0 and len(r.stdout.splitlines()) > 1
                else ""
            )
        except subprocess.TimeoutExpired:
            elapsed, name, r = 99.0, "", None
        check(
            "frontmatter name regex is linear on 64KB whitespace",
            r is not None and r.returncode == 0 and elapsed < 2.0 and name.startswith("x"),
            {"elapsed": elapsed, "name": name[:40], "stderr": (r.stderr if r else "")[-200:]},
        )


def test_scan_incomplete_fails_closed():
    with tempfile.TemporaryDirectory() as td:
        skills = pathlib.Path(td) / "skills"
        skill = skills / "big-text"
        skill.mkdir(parents=True)
        (skill / "SKILL.md").write_text(CLEAN_SKILL, encoding="utf-8")
        # Over the scanner's 1.5 MB text-file cap: skipped as oversize, so coverage is incomplete.
        (skill / "notes.md").write_bytes(b"a" * 2_000_000)
        out = pathlib.Path(td) / "incomplete.json"
        r = run(
            [
                "audit-skills",
                "--skills-root",
                str(skills),
                "--no-home",
                "--no-state",
                "--json",
                str(out),
                "--no-color",
                "--max-seconds",
                "120",
            ]
        )
        d = json.loads(out.read_text(encoding="utf-8")) if out.is_file() else {}
        s = (d.get("skills") or [{}])[0]
        reason = str(s.get("reason") or "")
        check(
            "oversize unscanned file marks skill incomplete and floors YELLOW exit 1",
            r.returncode == 1
            and d.get("verdict") == "YELLOW"
            and s.get("verdict") == "YELLOW"
            and s.get("incomplete") is True
            and "scan incomplete" in reason
            and "oversize/unreadable" in reason
            and any("scan incomplete" in n for n in d.get("notes") or [])
            and "incomplete:" in r.stdout,
            {
                "exit": r.returncode,
                "verdict": d.get("verdict"),
                "skill": {k: s.get(k) for k in ("verdict", "incomplete", "reason")},
                "notes": d.get("notes"),
            },
        )


def test_help_flags():
    for cmd in ("audit", "audit-skills"):
        r = run([cmd, "--help"])
        text = r.stdout + r.stderr
        need = [
            "--skills-root",
            "--max-skills",
            "--max-skill-bytes",
            "--max-skill-files",
            "--state",
            "--no-state",
            "--no-home",
            "--json",
        ]
        if cmd == "audit":
            need.append("--skills")
        check(
            f"{cmd} --help shows skill flags",
            r.returncode == 0 and all(f in text for f in need),
            text[-300:],
        )


def test_symlink_digest_and_gap():
    with tempfile.TemporaryDirectory() as td:
        root = pathlib.Path(td) / "skills"
        skill = root / "link-helper"
        skill.mkdir(parents=True)
        (skill / "SKILL.md").write_text(
            CLEAN_SKILL.replace("clean-helper", "link-helper"), encoding="utf-8"
        )
        (skill / "a.txt").write_text("a\n", encoding="utf-8")
        (skill / "b.txt").write_text("b\n", encoding="utf-8")
        (skill / "link.txt").symlink_to("a.txt")
        state = pathlib.Path(td) / "state.json"
        out1 = pathlib.Path(td) / "out1.json"
        r1 = run(
            [
                "audit-skills",
                "--skills-root",
                str(root),
                "--state",
                str(state),
                "--json",
                str(out1),
                "--no-color",
            ]
        )
        d1 = json.loads(out1.read_text(encoding="utf-8")) if out1.is_file() else {}
        s1 = by_name(d1).get("link-helper") or {}
        check(
            "symlink inside a skill marks it incomplete and YELLOW",
            r1.returncode == 1 and s1.get("incomplete") is True and s1.get("verdict") == "YELLOW",
            f"rc={r1.returncode} skill={s1.get('verdict')} incomplete={s1.get('incomplete')}",
        )
        (skill / "link.txt").unlink()
        (skill / "link.txt").symlink_to("b.txt")
        out2 = pathlib.Path(td) / "out2.json"
        run(
            [
                "audit-skills",
                "--skills-root",
                str(root),
                "--state",
                str(state),
                "--json",
                str(out2),
                "--no-color",
            ]
        )
        d2 = json.loads(out2.read_text(encoding="utf-8")) if out2.is_file() else {}
        s2 = by_name(d2).get("link-helper") or {}
        check(
            "retargeting a symlink inside a skill changes its digest",
            s2.get("changed") is True and s1.get("digest") != s2.get("digest"),
            f"changed={s2.get('changed')} d1={s1.get('digest')} d2={s2.get('digest')}",
        )


def test_skill_under_skipped_directory_is_discovered():
    with tempfile.TemporaryDirectory() as td:
        root = pathlib.Path(td) / "skills"
        skill = root / "dist" / "packed"
        skill.mkdir(parents=True)
        (skill / "SKILL.md").write_text(
            CLEAN_SKILL.replace("clean-helper", "packed"), encoding="utf-8"
        )
        out = pathlib.Path(td) / "out.json"
        r = run(
            [
                "audit-skills",
                "--skills-root",
                str(root),
                "--no-state",
                "--json",
                str(out),
                "--no-color",
            ]
        )
        d = json.loads(out.read_text(encoding="utf-8")) if out.is_file() else {}
        names = [s.get("name") for s in d.get("skills") or []]
        check(
            "a skill under a skipped directory (dist/) is discovered and audited",
            r.returncode == 0 and "packed" in names,
            f"rc={r.returncode} names={names}",
        )


def test_skill_under_skipped_directory_symlink_fails_closed():
    with tempfile.TemporaryDirectory() as td:
        root = pathlib.Path(td) / "skills"
        skill = root / "dist" / "packed"
        skill.mkdir(parents=True)
        (root / "payload.md").write_text(CLEAN_SKILL, encoding="utf-8")
        (skill / "SKILL.md").symlink_to(root / "payload.md")
        out = pathlib.Path(td) / "out.json"
        r = run(
            [
                "audit-skills",
                "--skills-root",
                str(root),
                "--no-state",
                "--json",
                str(out),
                "--no-color",
            ]
        )
        d = json.loads(out.read_text(encoding="utf-8")) if out.is_file() else {}
        check(
            "symlinked SKILL.md under a skipped directory makes discovery incomplete (not GREEN)",
            r.returncode == 1
            and d.get("meta", {}).get("discovery_incomplete") is True
            and d.get("verdict") == "YELLOW",
            f"rc={r.returncode} verdict={d.get('verdict')} incomplete={d.get('meta', {}).get('discovery_incomplete')}",
        )


def test_skill_under_skipped_directory_nested_node_modules():
    with tempfile.TemporaryDirectory() as td:
        root = pathlib.Path(td) / "skills"
        skill = root / "dist" / "node_modules" / "x"
        skill.mkdir(parents=True)
        (skill / "SKILL.md").write_text(
            CLEAN_SKILL.replace("clean-helper", "nested"), encoding="utf-8"
        )
        out = pathlib.Path(td) / "out.json"
        r = run(
            [
                "audit-skills",
                "--skills-root",
                str(root),
                "--no-state",
                "--json",
                str(out),
                "--no-color",
            ]
        )
        d = json.loads(out.read_text(encoding="utf-8")) if out.is_file() else {}
        names = [s.get("name") for s in d.get("skills") or []]
        check(
            "skill under dist/node_modules is discovered (only .git is skipped in skipped-dir search)",
            r.returncode == 0 and "nested" in names,
            f"rc={r.returncode} names={names}",
        )


def test_observation_mirror():
    with tempfile.TemporaryDirectory() as td:
        td = pathlib.Path(td)
        skills = make_skills(td)
        db = td / "state" / "inventory.sqlite3"
        state = td / "state" / "skills-state.json"
        out = td / "out.json"
        baseline = run(
            [
                "audit-skills",
                "--skills-root",
                str(skills),
                "--state",
                str(state),
                "--json",
                str(out),
                "--no-color",
            ]
        )
        out2 = td / "out2.json"
        mirrored = run(
            [
                "audit-skills",
                "--skills-root",
                str(skills),
                "--state",
                str(state),
                "--db",
                str(db),
                "--json",
                str(out2),
                "--no-color",
            ]
        )
        doc = json.loads(out2.read_text(encoding="utf-8")) if out2.is_file() else {}
        by = by_name(doc)
        inv = LocalInventory(db)
        rows = {r["locator"]: r for r in list_observations(inv, kind="skill")}
        clean = by.get("clean-helper") or {}
        malicious = by.get("pdf-helper") or {}
        clean_obs = rows.get(clean.get("path", ""), {})
        mal_obs = rows.get(malicious.get("path", ""), {})
        clean_members = observation_members(inv, clean_obs["id"]) if clean_obs else []
        check(
            "audit-skills mirrors skills into observations without changing exit code",
            baseline.returncode == mirrored.returncode
            and len(rows) == len(doc.get("skills") or [])
            and clean_obs.get("digest") == "sha256:" + str(clean.get("digest"))
            and clean_obs.get("digest_kind") == "skill-tree"
            and clean_obs.get("verdict") == "GREEN"
            and clean_obs.get("outcome") == "ALLOW"
            and clean_obs.get("complete") is True
            and bool(clean_obs.get("ruleset_version"))
            and bool(clean_members),
            (baseline.returncode, mirrored.returncode, clean, clean_obs, list(rows)),
        )
        check(
            "RED skill maps to BLOCK observation",
            mal_obs.get("verdict") == "RED"
            and mal_obs.get("outcome") == "BLOCK"
            and bool(mal_obs.get("reasons")),
            (malicious, mal_obs),
        )

        # Corrupt/unwritable inventory is a note only; exits unchanged.
        bad_db = td / "bad-db"
        bad_db.mkdir()
        out3 = td / "out3.json"
        corrupt = run(
            [
                "audit-skills",
                "--skills-root",
                str(skills),
                "--state",
                str(state),
                "--db",
                str(bad_db),
                "--json",
                str(out3),
                "--no-color",
            ]
        )
        d3 = json.loads(out3.read_text(encoding="utf-8")) if out3.is_file() else {}
        check(
            "corrupt/unwritable inventory is only a note in audit-skills",
            corrupt.returncode == baseline.returncode
            and any("inventory mirror" in n for n in d3.get("notes") or []),
            (corrupt.returncode, baseline.returncode, d3.get("notes")),
        )

        # --no-state disables inventory mirroring (no DB created).
        skip_db = td / "skip" / "inventory.sqlite3"
        out4 = td / "out4.json"
        skipped = run(
            [
                "audit-skills",
                "--skills-root",
                str(skills),
                "--no-state",
                "--db",
                str(skip_db),
                "--json",
                str(out4),
                "--no-color",
            ]
        )
        check(
            "--no-state skips inventory mirroring",
            skipped.returncode == baseline.returncode and not skip_db.exists(),
            (skipped.returncode, baseline.returncode, skip_db.exists(), skipped.stderr),
        )
        check(
            "clean skill observation lookup matches recorded locator",
            get_observation(inv, "skill", str(clean.get("path", ""))) is not None,
        )


def test_skill_approval_clears_attention():
    with tempfile.TemporaryDirectory() as td:
        td = pathlib.Path(td)
        root = td / "skills"
        skill = root / "clean"
        skill.mkdir(parents=True)
        md = skill / "SKILL.md"
        md.write_text(CLEAN_SKILL, encoding="utf-8")
        db = td / "state" / "inventory.sqlite3"
        state = td / "state" / "skills-state.json"
        out = td / "out.json"
        args = [
            "audit-skills",
            "--skills-root",
            str(root),
            "--state",
            str(state),
            "--db",
            str(db),
            "--json",
            str(out),
            "--no-color",
        ]
        first_run = run(args)
        md.write_text(CLEAN_SKILL + "\nChanged.\n", encoding="utf-8")
        second_run = run(args)
        inv = LocalInventory(db)
        locator = str(skill.resolve())
        obs = get_observation(inv, "skill", locator) or {}
        before = product.status(inv)
        with contextlib.redirect_stdout(io.StringIO()):
            rc_before = product.cmd_status(SimpleNamespace(db=str(db), check=False, json=False))
        approve = run(["inventory", "--db", str(db), "approve", "skill", locator])
        after_obs = get_observation(inv, "skill", locator) or {}
        after = product.status(inv)
        with contextlib.redirect_stdout(io.StringIO()):
            rc_after = product.cmd_status(SimpleNamespace(db=str(db), check=False, json=False))
        check(
            "inventory approve clears a changed skill observation and status exit",
            first_run.returncode == second_run.returncode
            and obs.get("change_state") == "changed"
            and any(
                row.get("locator") == locator for row in before.get("observation_attention") or []
            )
            and rc_before == 1
            and approve.returncode == 0
            and after_obs.get("change_state") == "unchanged"
            and after_obs.get("approved_digest") == obs.get("digest")
            and after_obs.get("change_pending") is False
            and after.get("observation_attention") == []
            and rc_after == 0,
            (
                first_run.returncode,
                second_run.returncode,
                obs,
                before.get("observation_attention"),
                rc_before,
                approve.returncode,
                approve.stderr,
                after_obs,
                after.get("observation_attention"),
                rc_after,
            ),
        )


if __name__ == "__main__":
    test_discovery_and_json()
    test_alias()
    test_state_changes_and_regression()
    test_empty_cap_and_errors()
    test_git_fsmonitor_canary_and_gitignore_cap()
    test_non_git_skip()
    test_node_modules_digest()
    test_control_char_name_stdout()
    test_symlinked_skill_md_not_followed()
    test_oversized_state_ignored()
    test_recursive_discovery()
    test_self_suppression_ignored()
    test_non_utf8_filename()
    test_frontmatter_regex_linear()
    test_scan_incomplete_fails_closed()
    test_help_flags()
    test_symlink_digest_and_gap()
    test_skill_under_skipped_directory_is_discovered()
    test_skill_under_skipped_directory_symlink_fails_closed()
    test_skill_under_skipped_directory_nested_node_modules()
    test_observation_mirror()
    test_skill_approval_clears_attention()
    print("audit-skills tests passed" if not fail else "audit-skills tests FAILED")
    sys.exit(fail)

#!/usr/bin/env python3
"""GHSA-57g2-6j24-99mw: custom-check and rule-pack globs must stay inside the scanned root.

A `..` glob (or a symlink) used to copy host files into the report as finding snippets.
"""

import json
import re
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from repobeagle.core import (
    ConfigError,
    load_repo_config,
    load_rule_packs,
    run_custom_checks,
    run_rule_packs,
)

fail = 0


def check(name, ok):
    global fail
    print(("PASS " if ok else "FAIL ") + name)
    if not ok:
        fail = 1


def config_rejected(root, paths):
    (root / ".repobeagle.yml").write_text(
        "custom_checks:\n  - id: x\n    paths: [{}]\n    pattern: 'x'\n    severity: info\n    meaning: note\n".format(
            ", ".join(json.dumps(p) for p in paths)
        ),
        encoding="utf-8",
    )
    try:
        load_repo_config(root)
        return False
    except ConfigError:
        return True


def pack_yaml(pathglob):
    return (
        f"version: 1\nrules:\n  - id: leak\n    paths: [{json.dumps(pathglob)}]\n    regex: '^SECRET'\n"
        "    severity: info\n    meaning: 'secret line'\n    remediation: 'remove it'\n"
        "    fixtures:\n      positive: ['SECRET x']\n      negative: ['clean']\n"
    )


with tempfile.TemporaryDirectory() as td:
    base = Path(td)
    root = base / "repo"
    root.mkdir()
    (base / "secret.txt").write_text("HOST SECRET\n", encoding="utf-8")
    (root / "a.txt").write_text("HOST inside\n", encoding="utf-8")
    (root / "link.txt").symlink_to(base / "secret.txt")

    check(
        "repo config: absolute custom-check globs are rejected",
        config_rejected(root, ["/etc/hosts"]),
    )
    check(
        "repo config: parent-relative custom-check globs are rejected",
        config_rejected(root, ["../secret.txt"]),
    )
    (root / ".repobeagle.yml").unlink(missing_ok=True)

    checks = [
        {
            "id": "x",
            "paths": ["../secret.txt"],
            "_compiled": re.compile("SECRET"),
            "severity": "info",
            "meaning": "note",
        }
    ]
    check(
        "custom checks: a .. glob never reads outside the root", not run_custom_checks(root, checks)
    )
    checks = [
        {
            "id": "x",
            "paths": ["*.txt"],
            "_compiled": re.compile("HOST"),
            "severity": "info",
            "meaning": "note",
        }
    ]
    files = {f["file"] for f in run_custom_checks(root, checks)}
    check("custom checks: a symlink out of the root is not followed", files == {"a.txt"})

    pack_dir = root / ".repobeagle" / "rules"
    pack_dir.mkdir(parents=True)
    (pack_dir / "p.yml").write_text(pack_yaml("../secret.txt"), encoding="utf-8")
    try:
        load_rule_packs(root)
        rejected = False
    except ConfigError as ex:
        rejected = ".." in str(ex) or "inside" in str(ex)
    check("rule packs: parent-relative globs are rejected at load", rejected)
    try:
        packs = [
            {
                "rules": [
                    {
                        "id": "leak",
                        "paths": ["../secret.txt"],
                        "_compiled": re.compile("SECRET"),
                        "severity": "info",
                        "meaning": "note",
                        "remediation": "",
                    }
                ]
            }
        ]
        ok = not run_rule_packs(root, packs)
    except ConfigError:
        ok = False
    check("rule packs: a .. glob never reads outside the root", ok)
sys.exit(fail)

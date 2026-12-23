#!/usr/bin/env python3
"""R19 ruleset versioning: generated manifest/docs, bump policy, and verify major compatibility."""

import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tools"))
import ruleset as rs

import repobeagle as rb

fail = 0


def check(name, ok, detail=""):
    global fail
    print(("PASS " if ok else "FAIL ") + name + (f" — {detail}" if detail and not ok else ""))
    if not ok:
        fail = 1


def test_manifest():
    m = rs.load_manifest()
    check(
        "the ruleset manifest exists and is semver",
        m is not None and rb.parse_semver(m["version"]) is not None,
        str(m and m.get("version")),
    )
    check(
        "the manifest covers the generated rule registry exactly",
        set(m["rules"]) == set(rb.RULES)
        and all(
            m["rules"][r]["severity"] == rb.RULES[r].severity
            and m["rules"][r]["meaning_sha"] == rs.fingerprint(rb.RULES[r].meaning)
            for r in rb.RULES
        ),
        "run tools/ruleset.py --write",
    )
    check(
        "history ends at the declared version",
        m["history"] and m["history"][-1]["version"] == m["version"],
        str(m["history"][-1:]),
    )
    r = subprocess.run(
        [sys.executable, "tools/ruleset.py", "--check"],
        cwd=ROOT,
        capture_output=True,
        text=True,
        timeout=120,
    )
    check(
        "tools/ruleset.py --check is the CI lint and passes",
        r.returncode == 0 and "PASS ruleset" in r.stdout,
        (r.returncode, r.stderr[-300:]),
    )
    rules_md = (ROOT / "RULES.md").read_text(encoding="utf-8")
    check(
        "RULES.md is generated with id/severity/since/changed for every rule",
        f"Ruleset version **{m['version']}**" in rules_md
        and all(f"| `{rid}` |" in rules_md for rid in m["rules"]),
    )
    change = (ROOT / "CHANGELOG-rules.md").read_text(encoding="utf-8")
    check(
        "CHANGELOG-rules.md documents the release",
        f"## {m['version']}" in change and "initial versioned ruleset" in change,
    )


def test_bump_policy():
    base = {
        "a": {"severity": "low", "meaning_sha": "same"},
        "b": {"severity": "high", "meaning_sha": "bee"},
    }
    renamed = {
        "a2": {"severity": "low", "meaning_sha": "same"},
        "b": {"severity": "high", "meaning_sha": "bee"},
    }
    req, changes = rs.diff_rules(base, renamed)
    check(
        "renaming a rule id requires a major bump and names the rename",
        req == "major" and any("renamed rule `a` to `a2`" in c for c in changes),
        (req, changes),
    )
    m = {
        "version": "1.0.1",
        "rules": renamed,
        "previous": {"version": "1.0.0", "rules": base},
        "history": [
            {"version": "1.0.0", "changes": ["init"]},
            {"version": "1.0.1", "changes": ["renamed rule `a` to `a2`"]},
        ],
    }
    errors = rs.policy_errors(m, renamed)
    check(
        "a patch bump on a rename fails the policy",
        errors and "requires major" in errors[0] and "renamed rule `a` to `a2`" in errors[0],
        str(errors),
    )
    m["version"] = "2.0.0"
    m["history"][-1]["version"] = "2.0.0"
    check(
        "a major bump on a rename passes",
        rs.policy_errors(m, renamed) == [],
        str(rs.policy_errors(m, renamed)),
    )

    sev = {
        "a": {"severity": "medium", "meaning_sha": "same"},
        "b": {"severity": "high", "meaning_sha": "bee"},
    }
    check("a severity change requires a major bump", rs.diff_rules(base, sev)[0] == "major")
    added = dict(base)
    added["c"] = {"severity": "info", "meaning_sha": "see"}
    check("an added rule requires a minor bump", rs.diff_rules(base, added)[0] == "minor")
    worded = dict(base)
    worded["a"] = {"severity": "low", "meaning_sha": "changed"}
    check("a reworded meaning requires a minor bump", rs.diff_rules(base, worded)[0] == "minor")
    check("an unchanged registry needs no bump", rs.diff_rules(base, base)[0] == "none")
    check(
        "bump_version follows semver",
        (
            rs.bump_version("1.2.3", "major"),
            rs.bump_version("1.2.3", "minor"),
            rs.bump_version("1.2.3", "patch"),
        )
        == ("2.0.0", "1.3.0", "1.2.4"),
    )


def test_report_and_verify():
    with tempfile.TemporaryDirectory() as td:
        report = Path(td) / "report.json"
        scan = subprocess.run(
            [
                sys.executable,
                "repobeagle.py",
                "scan",
                "tests/fixtures/trap-npm",
                "--no-docker",
                "--no-osv",
                "--no-trust",
                "--no-cache",
                "--no-color",
                "--json",
                str(report),
            ],
            cwd=ROOT,
            capture_output=True,
            text=True,
            timeout=300,
        )
        d = json.loads(report.read_text(encoding="utf-8"))
        check(
            "reports carry the semver ruleset version",
            scan.returncode == 2
            and d["meta"].get("ruleset_version") == (rs.load_manifest() or {}).get("version"),
            d["meta"].get("ruleset_version"),
        )
    cosign = shutil.which("cosign")
    if not cosign:
        print("SKIP verify ruleset rejection (cosign is not installed)")
        return
    work, keys = Path(tempfile.mkdtemp()), Path(tempfile.mkdtemp())
    try:
        subprocess.run(
            [cosign, "generate-key-pair"],
            cwd=keys,
            capture_output=True,
            text=True,
            check=True,
            env=dict(os.environ, COSIGN_PASSWORD=""),
        )
        current = work / "current.json"
        subprocess.run(
            [
                sys.executable,
                "repobeagle.py",
                "scan",
                "tests/fixtures/trap-npm",
                "--no-docker",
                "--no-osv",
                "--no-trust",
                "--no-cache",
                "--json",
                str(current),
            ],
            cwd=ROOT,
            capture_output=True,
            text=True,
            timeout=300,
        )
        doc = json.loads(current.read_text(encoding="utf-8"))
        old = work / "old.json"
        doc_old = json.loads(json.dumps(doc))
        doc_old["meta"]["ruleset_version"] = "0.9.0"
        old.write_text(json.dumps(doc_old), encoding="utf-8")
        legacy = work / "legacy.json"
        doc_legacy = json.loads(json.dumps(doc))
        doc_legacy["meta"].pop("ruleset_version")
        legacy.write_text(json.dumps(doc_legacy), encoding="utf-8")
        for p in (current, old, legacy):
            subprocess.run(
                [
                    cosign,
                    "sign-blob",
                    "--yes",
                    "--key",
                    str(keys / "cosign.key"),
                    "--bundle",
                    str(p.with_suffix(".sig")),
                    str(p),
                ],
                capture_output=True,
                text=True,
                check=True,
                env=dict(os.environ, COSIGN_PASSWORD=""),
            )
        base = [
            sys.executable,
            "repobeagle.py",
            "verify",
            "--key",
            str(keys / "cosign.pub"),
            "--no-color",
        ]
        run = lambda p: subprocess.run(
            base + ["--report", str(p), "--bundle", str(p.with_suffix(".sig"))],
            cwd=ROOT,
            capture_output=True,
            text=True,
            timeout=120,
        )
        r = run(current)
        check(
            "verify accepts a report from the current ruleset major",
            r.returncode == 0 and "ruleset:" in r.stdout,
            (r.returncode, r.stdout[-300:], r.stderr[-300:]),
        )
        r = run(old)
        check(
            "verify rejects an incompatible major and names the change",
            r.returncode == 1
            and "incompatible" in r.stderr
            and "initial versioned ruleset" in r.stderr,
            (r.returncode, r.stderr[-400:]),
        )
        r = run(legacy)
        check(
            "a report from before versioning stays valid with a warning",
            r.returncode == 0 and "predates versioning" in r.stdout,
            (r.returncode, r.stdout[-300:]),
        )
    finally:
        shutil.rmtree(work, ignore_errors=True)
        shutil.rmtree(keys, ignore_errors=True)


if __name__ == "__main__":
    test_manifest()
    test_bump_policy()
    test_report_and_verify()
    print("ruleset-version tests passed" if not fail else "ruleset-version tests FAILED")
    sys.exit(fail)

#!/usr/bin/env python3
"""R18 owner routing: CODEOWNERS subset, last-match-wins, unowned fallback, filters/grouping."""

import json
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import repobeagle as rb

fail = 0


def check(name, ok, detail=""):
    global fail
    print(("PASS " if ok else "FAIL ") + name + (f" — {detail}" if detail and not ok else ""))
    if not ok:
        fail = 1


def scan(*args):
    with tempfile.TemporaryDirectory() as td:
        out = Path(td) / "r.json"
        r = subprocess.run(
            [
                sys.executable,
                "repobeagle.py",
                "scan",
                "tests/fixtures/trap-owners",
                "--no-docker",
                "--no-osv",
                "--no-trust",
                "--no-cache",
                "--no-color",
                "--json",
                str(out),
                *args,
            ],
            cwd=ROOT,
            capture_output=True,
            text=True,
            timeout=300,
        )
        try:
            return r, json.loads(out.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return r, {}


def test_parser_and_patterns():
    text = """# comment
/src/ @web-team
*.md @docs-team
/src/*.sh @build-team @ops-team
docs/**/*.rst someone@example.com
bad-pattern
"""
    rules, warnings = rb.parse_codeowners(text)
    check(
        "malformed lines become warnings, not exceptions",
        len(warnings) == 1 and "pattern without" in warnings[0],
        warnings,
    )
    owner, owners = rb.owner_for("src/build.sh", rules)
    check(
        "last matching pattern wins and keeps every owner",
        owner == "@build-team" and owners == ["@build-team", "@ops-team"],
        (owner, owners),
    )
    check(
        "/src/ matches nested files", rb.owner_for("src/nested/deploy.sh", rules)[0] == "@web-team"
    )
    check(
        "/src/*.sh does not cross a directory",
        rb.owner_for("src/nested/deploy.sh", rules)[0] != "@build-team",
    )
    check(
        "a bare glob matches at any depth", rb.owner_for("docs/guide.md", rules)[0] == "@docs-team"
    )
    check(
        "** and email owners work",
        rb.owner_for("docs/a/b/c.rst", rules)[0] == "someone@example.com",
    )
    check("unmatched files are unowned", rb.owner_for("package.json", rules)[0] == "unowned")
    check("comments and blank lines do not route", rb.owner_for("# comment", rules)[0] == "unowned")


def test_fixture_routing():
    _r, d = scan()
    by_file = {f["file"]: f for f in d.get("findings") or [] if f.get("file")}
    check(
        "a fixture finding is routed by its pattern",
        by_file.get("src/build.sh", {}).get("owner") == "@build-team",
        by_file.get("src/build.sh"),
    )
    check(
        "a nested file uses the directory pattern",
        by_file.get("src/nested/deploy.sh", {}).get("owner") == "@web-team",
        by_file.get("src/nested/deploy.sh"),
    )
    check(
        "markdown routes by the any-depth glob",
        by_file.get("docs/guide.md", {}).get("owner") == "@docs-team",
        by_file.get("docs/guide.md"),
    )
    check(
        "an unmatched file is explicitly unowned",
        by_file.get("package.json", {}).get("owner") == "unowned",
        by_file.get("package.json"),
    )
    check(
        "multiple owners are preserved",
        by_file.get("src/build.sh", {}).get("owners") == ["@build-team", "@ops-team"],
        by_file.get("src/build.sh"),
    )
    owners = d.get("meta", {}).get("owners") or {}
    check(
        "meta.owners has per-owner severity counts",
        owners.get("@build-team", {}).get("high") == 1
        and owners.get("unowned", {}).get("critical") == 1,
        owners,
    )
    check(
        "the malformed CODEOWNERS line is a note, not a crash",
        any("CODEOWNERS:5" in n for n in d.get("notes") or []),
        d.get("notes"),
    )
    check(
        "the report counts routed and unowned findings",
        any("3 finding(s) routed" in n for n in d.get("notes") or []),
        d.get("notes"),
    )


def test_group_and_filter():
    r, d = scan("--group-by", "owner", "--only-owner", "@build-team")
    check(
        "--only-owner filters findings and recomputes the verdict",
        r.returncode == 1
        and d.get("verdict") == "YELLOW"
        and d.get("counts", {}).get("high") == 1
        and all(f.get("owner") == "@build-team" for f in d.get("findings") or []),
        d.get("counts"),
    )
    check(
        "the filtered report says so in signed meta",
        d.get("meta", {}).get("owner_filter") == "@build-team"
        and any("owner filter" in n for n in d.get("notes") or []),
        d.get("meta", {}).get("owner_filter"),
    )
    check("the filtered report stays self-consistent", rb.verdict_consistent(d))
    check(
        "--group-by owner prints owner sections",
        "Owner @build-team" in r.stdout and "Findings (" in r.stdout,
        r.stdout[-600:],
    )

    r, d = scan("--only-owner", "ops-team")
    check(
        "a secondary owner matches without the @",
        len(d.get("findings") or []) == 1 and d["findings"][0]["file"] == "src/build.sh",
        d.get("findings"),
    )

    r, d = scan("--only-owner", "unowned")
    check(
        "unowned is a valid filter",
        d.get("findings") and all(f.get("owner") == "unowned" for f in d["findings"]),
        d.get("findings"),
    )

    r, d = scan("--only-owner", "nobody")
    check(
        "an owner with no findings yields a clean GREEN",
        r.returncode == 0
        and d.get("verdict") == "GREEN"
        and not d.get("findings")
        and d.get("meta", {}).get("owners") == {},
        (r.returncode, d.get("verdict"), d.get("meta", {}).get("owners")),
    )


def test_no_and_broken_codeowners():
    with tempfile.TemporaryDirectory() as td:
        out = Path(td) / "owners-no.json"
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
                "--no-color",
                "--json",
                str(out),
            ],
            cwd=ROOT,
            capture_output=True,
            text=True,
            timeout=300,
        )
        d = json.loads(out.read_text(encoding="utf-8"))
    check(
        "no CODEOWNERS means every finding is unowned with a note",
        all(f.get("owner") == "unowned" for f in d["findings"])
        and any("no CODEOWNERS" in n for n in d.get("notes") or []),
        d.get("notes"),
    )

    with tempfile.TemporaryDirectory() as td:
        p = Path(td) / "CODEOWNERS"
        p.write_text("[z-a] @team\n/src/ @team\n*.md @docs\n", encoding="utf-8")
        rules, warnings = rb.parse_codeowners(p.read_text())
        check(
            "an unusable pattern degrades to a warning",
            len(warnings) == 1 and "unusable pattern" in warnings[0],
            warnings,
        )
        fs = [{"file": "src/x.py", "severity": "low"}, {"file": "README.md", "severity": "low"}]
        rb.route(fs, rules)
        check(
            "routing continues around the malformed line",
            fs[0]["owner"] == "@team" and fs[1]["owner"] == "@docs",
            fs,
        )


if __name__ == "__main__":
    test_parser_and_patterns()
    test_fixture_routing()
    test_group_and_filter()
    test_no_and_broken_codeowners()
    print("owner-routing tests passed" if not fail else "owner-routing tests FAILED")
    sys.exit(fail)

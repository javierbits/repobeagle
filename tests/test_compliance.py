#!/usr/bin/env python3
"""T14 compliance mapping: every control has an honest state + real citation; unmapped rules listed."""

import json
import re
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


def test_mapping():
    m = rb.load_mapping()
    check(
        "the mapping parses and is versioned",
        int(m["version"]) == 1
        and m["frameworks"]
        and "not legal advice" in m["disclaimer"].lower(),
        m["frameworks"],
    )
    check(
        "every mapped rule id is a known scanner rule",
        set(m["rules"]) <= rb.known_rule_ids(),
        sorted(set(m["rules"]) - rb.known_rule_ids()),
    )
    for rule, entries in m["rules"].items():
        if any(
            e["framework"] not in m["frameworks"] or e["signal"] not in rb.SIGNALS for e in entries
        ):
            check(f"mapping entry for {rule} is valid", False, entries)
            break
    else:
        check("every mapping entry names a framework and a met/unmet signal", True)


def scan_privacy(td):
    out = Path(td) / "privacy.json"
    subprocess.run(
        [
            sys.executable,
            "repobeagle.py",
            "scan",
            "tests/fixtures/trap-privacy",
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
    return json.loads(out.read_text(encoding="utf-8"))


def test_states_and_citations():
    m = rb.load_mapping()
    with tempfile.TemporaryDirectory() as td:
        report = scan_privacy(td)
        result, _ = rb.build(report, m)
        controls = result["controls"]
        check(
            "mapped controls are rendered with a state",
            bool(controls) and all(c["state"] in rb.STATES for c in controls),
            [c.get("state") for c in controls],
        )
        check(
            "every mapped control for trap-privacy cites a file:line",
            all(
                any(e["line"] > 0 for e in c["evidence"]["met"] + c["evidence"]["unmet"])
                for c in controls
            ),
            [
                (c["control"], c["state"])
                for c in controls
                if not any(e["line"] > 0 for e in c["evidence"]["met"] + c["evidence"]["unmet"])
            ],
        )
        check(
            "states come from real signals (met evidence is a met entry)",
            all(
                all(e["rule"] in m["rules"] for e in c["evidence"]["met"] + c["evidence"]["unmet"])
                for c in controls
            ),
        )
        check(
            "unmapped rules are listed, not dropped",
            bool(result["unmapped"]) and any(r["rule"] == "pii-email" for r in result["unmapped"]),
            [r["rule"] for r in result["unmapped"][:8]],
        )
        row = next(r for r in result["unmapped"] if r["rule"] == "pii-email")
        check(
            "an unmapped rule keeps its count and citation",
            row["count"] >= 1 and row["example"]["file"] and row["example"]["line"] >= 0,
            row,
        )
        check(
            "the disclaimer and mapping version travel in the JSON",
            "not legal advice" in result["disclaimer"].lower() and result["version"] == 1,
            (result["version"], result["disclaimer"][:80]),
        )

        # A rule mapped only for a positive title must not be marked met by its negative variant.
        synthetic = {
            "findings": [
                {
                    "tool": "privacy",
                    "rule": "privacy-doc",
                    "severity": "low",
                    "file": "(repo)",
                    "line": 0,
                    "title": "privacy-doc: no privacy policy file",
                    "snippet": "",
                    "meaning": "",
                }
            ]
        }
        r2, _ = rb.build(synthetic, m)
        transparency = next(c for c in r2["controls"] if c["control"].startswith("Art. 12-13"))
        check(
            "a title-narrowed mapping does not count the negative variant",
            transparency["state"] == "unknown",
            transparency["state"],
        )

        # Non-privacy findings and suppressed findings do not influence controls.
        mixed = {
            "findings": [
                {
                    "tool": "agent-checks",
                    "rule": "consent-manager",
                    "severity": "info",
                    "file": "x",
                    "line": 1,
                    "title": "consent-manager: fake",
                    "snippet": "",
                    "meaning": "",
                },
                {
                    "tool": "privacy",
                    "rule": "consent-manager",
                    "severity": "info",
                    "file": "y",
                    "line": 2,
                    "title": "consent-manager: cookiebot",
                    "snippet": "",
                    "meaning": "",
                    "suppressed": True,
                },
            ]
        }
        r3, _ = rb.build(mixed, m)
        consent = next(c for c in r3["controls"] if c["control"].startswith("Art. 7"))
        check(
            "non-privacy and suppressed findings are not counted",
            consent["state"] == "unknown",
            consent["state"],
        )


def test_cli():
    with tempfile.TemporaryDirectory() as td:
        report = scan_privacy(td)
        rp = Path(td) / "privacy.json"
        rp.write_text(json.dumps(report), encoding="utf-8")
        out = Path(td) / "compliance.json"
        r = subprocess.run(
            [
                sys.executable,
                "repobeagle.py",
                "compliance",
                str(rp),
                "--json",
                str(out),
                "--no-color",
            ],
            cwd=ROOT,
            capture_output=True,
            text=True,
            timeout=120,
        )
        d = json.loads(out.read_text(encoding="utf-8"))
        check(
            "the command renders the report and writes JSON",
            r.returncode == 0 and "not legal advice" in r.stdout.lower() and d["controls"],
            (r.returncode, r.stderr[-400:]),
        )
        check(
            "the console cites file:line for states",
            any(re.search(r"\[(MET|PARTIAL|UNMET|UNKNOWN)\]", ln) for ln in r.stdout.splitlines())
            and any(re.search(r"\.(md|js|html|json|c|py):\d+", ln) for ln in r.stdout.splitlines()),
            r.stdout[-500:],
        )
        check(
            "the console lists unmapped rules", "Unmapped" in r.stdout and "pii-email" in r.stdout
        )

        r = subprocess.run(
            [
                sys.executable,
                "repobeagle.py",
                "compliance",
                str(rp),
                "--framework",
                "GDPR",
                "--json",
                str(out),
                "--no-color",
            ],
            cwd=ROOT,
            capture_output=True,
            text=True,
            timeout=120,
        )
        d = json.loads(out.read_text(encoding="utf-8"))
        check(
            "--framework filters case-insensitively",
            r.returncode == 0
            and d["framework"] == "gdpr"
            and {c["framework"] for c in d["controls"]} == {"gdpr"},
            d.get("framework"),
        )

        r = subprocess.run(
            [sys.executable, "repobeagle.py", "compliance", str(rp), "--framework", "hipaa"],
            cwd=ROOT,
            capture_output=True,
            text=True,
            timeout=120,
        )
        check(
            "an unknown framework is a clear error",
            r.returncode == 2 and "available:" in r.stderr,
            (r.returncode, r.stderr[-300:]),
        )

        bad = Path(td) / "bad.yml"
        bad.write_text(
            "version: 1\nframeworks:\n  gdpr: GDPR\nrules:\n  privacy-doc:\n    - framework: gdpr\n"
            '      control: "Art. 13"\n      signal: maybe\n',
            encoding="utf-8",
        )
        r = subprocess.run(
            [sys.executable, "repobeagle.py", "compliance", str(rp), "--mapping", str(bad)],
            cwd=ROOT,
            capture_output=True,
            text=True,
            timeout=120,
        )
        check(
            "an invalid mapping fails loudly",
            r.returncode == 1 and "signal must be" in r.stderr,
            (r.returncode, r.stderr[-300:]),
        )


if __name__ == "__main__":
    test_mapping()
    test_states_and_citations()
    test_cli()
    print("compliance tests passed" if not fail else "compliance tests FAILED")
    sys.exit(fail)

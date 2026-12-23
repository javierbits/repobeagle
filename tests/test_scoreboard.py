#!/usr/bin/env python3
"""R7 scoreboard: baseline gate, median/rule regression detection, detection cohort, verdict labels."""

import json
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TOOL = ROOT / "tools" / "scoreboard.py"
FIXTURES = ROOT / "tests" / "fixtures"
fail = 0


def check(name, ok, detail=""):
    global fail
    print(("PASS " if ok else "FAIL ") + name + (f" — {detail}" if detail and not ok else ""))
    if not ok:
        fail = 1


def run(corpus, baseline, *extra):
    return subprocess.run(
        [
            sys.executable,
            str(TOOL),
            "--corpus",
            str(corpus),
            "--baseline",
            str(baseline),
            "--jobs",
            "2",
            "--no-docker",
            "--out",
            str(Path(baseline).with_suffix(".md")),
            *extra,
        ],
        cwd=ROOT,
        capture_output=True,
        text=True,
        timeout=900,
        env=dict(__import__("os").environ, BEAGLE_NO_UPDATE_CHECK="1"),
    )


with tempfile.TemporaryDirectory() as td:
    td = Path(td)
    corpus, baseline = td / "corpus.yml", td / "baseline.json"
    corpus.write_text(
        f"""# local fixtures: honest = a repo with findings but no criticals; detection = labeled trap
honest:
  - path: {FIXTURES / "trap-markdown"}
    sha: local
malicious:
  - path: {FIXTURES / "trap-gha"}
    expect:
      - gha-curl-pipe-shell
      - gha-unpinned-action
      - rule: gha-secret-echo
        file: .github/workflows/ci.yml
        line: 13
    locations:
      - rule: gha-curl-pipe-shell
        file: .github/workflows/ci.yml
        line: 14
    verdict: YELLOW|RED
""",
        encoding="utf-8",
    )
    r = run(corpus, baseline, "--update-baseline", "--json", str(td / "score.json"))
    base = json.loads(baseline.read_text(encoding="utf-8")) if baseline.exists() else {}
    check(
        "baseline builds from a local corpus",
        r.returncode == 0
        and base.get("honest")
        and base.get("detection")
        and base["detection"][0]["missing"] == []
        and base["detection"][0]["missing_locations"] == [],
        (r.stderr or r.stdout)[-500:],
    )
    check(
        "the baseline records a median and per-rule totals",
        base.get("median_findings", 0) >= 1
        and base.get("totals_by_rule", {}).get("md-css-hidden", 0) >= 1,
        json.dumps(base.get("totals_by_rule", {}))[:300],
    )

    r = run(corpus, baseline)
    check(
        "an unchanged run passes the committed baseline",
        r.returncode == 0
        and "**Result:** PASS" in (td / "baseline.md").read_text(encoding="utf-8"),
        (r.stderr or r.stdout)[-400:],
    )

    # A rule that now fires on the honest cohort must be a regression.
    tampered = json.loads(baseline.read_text(encoding="utf-8"))
    tampered["totals_by_rule"]["md-css-hidden"] = 0
    (td / "tampered-rules.json").write_text(json.dumps(tampered), encoding="utf-8")
    r = run(corpus, td / "tampered-rules.json")
    check(
        "a rule's honest hits cannot increase",
        r.returncode == 1 and "md-css-hidden" in r.stderr,
        (r.stderr or r.stdout)[-400:],
    )

    # Median findings are the acceptance budget.
    tampered = json.loads(baseline.read_text(encoding="utf-8"))
    tampered["median_findings"] = float(tampered["median_findings"]) - 1
    (td / "tampered-median.json").write_text(json.dumps(tampered), encoding="utf-8")
    r = run(corpus, td / "tampered-median.json")
    check(
        "the honest median finding count cannot increase",
        r.returncode == 1 and "median" in r.stderr,
        (r.stderr or r.stdout)[-400:],
    )

    # Detection: every expected rule must fire, and the verdict must match the label.
    lost = td / "corpus-lost-rule.yml"
    lost.write_text(
        corpus.read_text(encoding="utf-8").replace("gha-unpinned-action", "not-a-real-rule"),
        encoding="utf-8",
    )
    r = run(lost, baseline)
    check(
        "a lost detection fails the scoreboard",
        r.returncode == 1 and "not-a-real-rule" in r.stderr,
        (r.stderr or r.stdout)[-400:],
    )

    # Location assertions: the finding must be at the declared file:line.
    wrong_loc = td / "corpus-wrong-location.yml"
    wrong_loc.write_text(
        corpus.read_text(encoding="utf-8").replace("line: 13", "line: 99"),
        encoding="utf-8",
    )
    r = run(wrong_loc, baseline)
    check(
        "a wrong expected location fails the scoreboard",
        r.returncode == 1
        and "expected locations missing" in r.stderr
        and "gha-secret-echo@.github/workflows/ci.yml:99" in r.stderr,
        (r.stderr or r.stdout)[-400:],
    )

    # Negative expectations: a look-alike fixture must not fire a rule.
    forbidden = td / "corpus-forbid.yml"
    forbidden.write_text(
        corpus.read_text(encoding="utf-8") + "    forbid:\n      - gha-curl-pipe-shell\n",
        encoding="utf-8",
    )
    r = run(forbidden, baseline)
    check(
        "a forbidden rule firing fails the scoreboard",
        r.returncode == 1 and "forbidden rule" in r.stderr and "gha-curl-pipe-shell" in r.stderr,
        (r.stderr or r.stdout)[-400:],
    )

    wrong = td / "corpus-wrong-verdict.yml"
    wrong.write_text(
        corpus.read_text(encoding="utf-8").replace("verdict: YELLOW|RED", "verdict: GREEN"),
        encoding="utf-8",
    )
    r = run(wrong, baseline)
    check(
        "a verdict label mismatch fails the scoreboard",
        r.returncode == 1 and "verdict" in r.stderr,
        (r.stderr or r.stdout)[-400:],
    )

    # The baseline gate must not hide a scan failure.
    broken = td / "corpus-broken.yml"
    broken.write_text(
        corpus.read_text(encoding="utf-8").replace(
            str(FIXTURES / "trap-markdown"), str(td / "no-such-directory")
        ),
        encoding="utf-8",
    )
    r = run(broken, baseline)
    check(
        "a failed honest scan fails the scoreboard",
        r.returncode == 1 and "failed" in r.stderr,
        (r.stderr or r.stdout)[-400:],
    )

sys.exit(fail)

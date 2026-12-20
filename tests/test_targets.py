#!/usr/bin/env python3
"""Target shorthand, ambiguity/option protections and plain-English report output."""

import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from repobeagle import report as rp
from repobeagle import targets

fail = 0


def check(name, ok, detail=""):
    global fail
    print(("PASS " if ok else "FAIL ") + name + (f" — {detail}" if detail and not ok else ""))
    if not ok:
        fail = 1


def raises(fn, *args, contains="", **kwargs):
    try:
        fn(*args, **kwargs)
    except targets.TargetError as ex:
        return not contains or contains in str(ex)
    return False


# Explicit URIs stay unchanged; shorthand resolves to the same explicit target.
get_cases = {
    "npm:pkg@1.0.0": "npm://pkg@1.0.0",
    "pypi:pkg==1.0.0": "pypi://pkg==1.0.0",
    "hf:owner/model": "hf://owner/model",
    "hf:datasets/owner/model": "hf://datasets/owner/model",
    "github:owner/repo": "git://github.com/owner/repo",
    "gh:owner/repo": "git://github.com/owner/repo",
    "docker:ghcr.io/owner/repo:1.2.3": "oci://ghcr.io/owner/repo:1.2.3",
    "docker:alpine:3.19": "oci://docker.io/library/alpine:3.19",
    "docker:owner/repo": "oci://docker.io/owner/repo:latest",
    "oci:ghcr.io/owner/repo@sha256:" + "a" * 64: "oci://ghcr.io/owner/repo@sha256:" + "a" * 64,
}
for raw, expected in get_cases.items():
    check(
        f"get shorthand {raw}",
        targets.normalize_get_target(raw) == expected,
        targets.normalize_get_target(raw),
    )
for explicit in (
    "npm://pkg@1.0.0",
    "pypi://pkg==1.0.0",
    "hf://owner/model",
    "git://github.com/owner/repo",
    "git+https://example.test/o/r",
    "oci://ghcr.io/owner/repo:1",
):
    check(f"get explicit {explicit}", targets.normalize_get_target(explicit) == explicit)
check(
    "get github URL parity",
    targets.normalize_get_target("https://github.com/owner/repo")
    == targets.normalize_get_target("github:owner/repo")
    == "git://github.com/owner/repo",
)
check(
    "get huggingface URL normalizes to hf",
    targets.normalize_get_target("huggingface://owner/model") == "hf://owner/model",
)
check(
    "get rejects ambiguous bare slug",
    raises(targets.normalize_get_target, "owner/repo", contains="ambiguous"),
)
check(
    "get rejects ambiguous bare package",
    raises(targets.normalize_get_target, "pkg@1.0.0", contains="explicit artifact target"),
)
check(
    "get rejects whitespace",
    raises(targets.normalize_get_target, "npm:pkg @1.0.0", contains="whitespace"),
)
check(
    "get rejects option-shaped target",
    raises(targets.normalize_get_target, "-pkg", contains="option"),
)
check(
    "get rejects traversal in docker tag",
    raises(targets.normalize_get_target, "docker:owner/../repo", contains="invalid"),
)
check(
    "get rejects unsupported scheme",
    raises(targets.normalize_get_target, "ftp://host/x", contains="unsupported scheme"),
)

# Scan shorthand parity and local-path handling.
with tempfile.TemporaryDirectory() as td:
    base = Path(td)
    local = base / "repo"
    local.mkdir()
    (local / "README.md").write_text("hello\n")
    check(
        "scan local path stays local",
        targets.resolve_scan_target(str(local), cwd=base).value == str(local),
    )
    check(
        "scan GitHub shorthand",
        targets.resolve_scan_target("owner/repo", cwd=base).value
        == "https://github.com/owner/repo.git",
    )
    check(
        "scan github: forces GitHub over a local slug path",
        targets.resolve_scan_target("github:owner/repo", cwd=base).value
        == "https://github.com/owner/repo.git",
    )
    check(
        "scan Hugging Face shorthand maps to repository URL",
        targets.resolve_scan_target("hf:datasets/owner/model", cwd=base).value
        == "https://huggingface.co/datasets/owner/model",
    )
    check(
        "scan rejects artifact shorthand with get hint",
        raises(targets.resolve_scan_target, "npm:pkg@1", cwd=base, contains="repobeagle get npm:"),
    )
    check(
        "scan rejects option-shaped target",
        raises(targets.resolve_scan_target, "--json", cwd=base, contains="option"),
    )
    check(
        "scan rejects control characters",
        raises(targets.resolve_scan_target, "repo\nx", cwd=base, contains="control"),
    )
    # A bare owner/repo that exists locally is ambiguous, not silently local or GitHub.
    (base / "owner" / "repo").mkdir(parents=True)
    check(
        "scan bare owner/repo with a local directory is ambiguous",
        raises(targets.resolve_scan_target, "owner/repo", cwd=base, contains="ambiguous"),
    )
    check(
        "scan ./owner/repo selects the local path",
        targets.resolve_scan_target("./owner/repo", cwd=base).kind == "local",
    )
    check(
        "head ambiguity matches scan",
        raises(targets.resolve_head_target, "owner/repo", cwd=base, contains="ambiguous"),
    )
    check(
        "head github: forces GitHub",
        targets.resolve_head_target("github:owner/repo", cwd=base).value == "owner/repo",
    )
    check(
        "head local path stays local",
        targets.resolve_head_target(str(local), cwd=base).kind == "local",
    )
    check(
        "head rejects Hugging Face shorthand",
        raises(targets.resolve_head_target, "hf:owner/model", cwd=base, contains="scan"),
    )
    check(
        "scan local path with spaces is allowed when it exists",
        targets.resolve_scan_target(str(local), cwd=base).kind == "local",
    )


def run_cli(args, cwd=ROOT):
    return subprocess.run(
        [sys.executable, str(ROOT / "repobeagle.py"), *args],
        cwd=cwd,
        capture_output=True,
        text=True,
        timeout=120,
        env=dict(os.environ, BEAGLE_NO_UPDATE_CHECK="1", XDG_CACHE_HOME=tempfile.mkdtemp()),
    )


with tempfile.TemporaryDirectory() as td:
    (Path(td) / "owner" / "repo").mkdir(parents=True)
    r = run_cli(["scan", "owner/repo", "--no-docker", "--no-osv", "--no-trust"], cwd=td)
    check(
        "CLI rejects ambiguous scan shorthand before fetching",
        r.returncode != 0 and "ambiguous target" in r.stderr,
        (r.returncode, r.stderr[-300:]),
    )
r = run_cli(["scan", "npm:pkg@1", "--no-docker", "--no-osv", "--no-trust"])
check(
    "CLI scan artifact shorthand explains get",
    r.returncode != 0 and "repobeagle get npm:" in r.stderr,
    (r.returncode, r.stderr[-300:]),
)
r = run_cli(["get", "owner/repo", "--dry-run"])
check(
    "CLI get rejects ambiguous bare slug",
    r.returncode == 4 and "ambiguous target" in r.stderr,
    (r.returncode, r.stderr[-300:]),
)
r = run_cli(["head", "hf:owner/model", "--no-color"])
check(
    "CLI head rejects Hugging Face shorthand",
    r.returncode != 0 and "scan for Hugging Face" in r.stderr,
    (r.returncode, r.stderr[-300:]),
)

# Plain-English output: summary, decisive evidence, confidence and remediation.
with tempfile.TemporaryDirectory() as td:
    out = Path(td) / "report.json"
    r = run_cli(
        [
            "scan",
            "tests/fixtures/trap-npm",
            "--no-docker",
            "--no-osv",
            "--no-trust",
            "--no-cache",
            "--no-color",
            "--json",
            str(out),
        ]
    )
    text = r.stdout
    check(
        "console shows compact action, evidence, risk and remediation",
        all(
            token in text
            for token in (
                "WHAT HAPPENS",
                "RISK",
                "RECOMMENDATION",
                "Coverage:",
            )
        ),
        text[:600],
    )
    check(
        "plain summary leads with risk for advisory reports",
        "critical findings were confirmed" in text and "VERDICT: RED" in text,
        text[:600],
    )
    doc = json.loads(out.read_text())
    check(
        "JSON contract remains compatible",
        doc.get("verdict") == "RED"
        and isinstance(doc.get("meta", {}).get("safety"), dict)
        and "findings" in doc,
    )
    html = rp.html_report(doc)
    check(
        "HTML carries summary, confidence and remediation",
        "Summary" in html
        and "Confidence:" in html
        and "What to do:" in html
        and "&lt;" not in html.split("Summary", 1)[0],
    )
    # Consumer report with missing evidence leads with the action decision.
    c_out = Path(td) / "consumer.json"
    rc = run_cli(
        [
            "scan",
            "tests/fixtures/control-oversize-only",
            "--consumer",
            "--action",
            "install",
            "--no-docker",
            "--no-osv",
            "--no-trust",
            "--no-cache",
            "--no-color",
            "--json",
            str(c_out),
        ]
    )
    check(
        "consumer plain summary explains the missing evidence",
        "Cannot confirm it is safe to install" in rc.stdout
        and "INSUFFICIENT EVIDENCE FOR INSTALLATION" in rc.stdout
        and "Provide the missing required evidence" in rc.stdout,
        rc.stdout[:800],
    )

# Pure assessment edge cases.
meta = {
    "target": "demo",
    "complete": False,
    "coverage": {"files_scanned": 0, "files_total": 0, "bytes_scanned_pct": 0},
    "tools": {"semgrep": {"ok": False}},
    "tiers": {"mode": "fast"},
}
plain = rp.plain_assessment(meta, [], "GREEN", "", {"critical": 0})
check(
    "zero-coverage incomplete fast scan has low confidence",
    plain["confidence"] == "low"
    and "no source files inspected" in plain["confidence_reason"]
    and "scan incomplete" in plain["confidence_reason"]
    and "fast tier" in plain["confidence_reason"],
    plain,
)
check(
    "zero-coverage report-only summary warns it does not cover source",
    "does not cover source" in plain["summary"],
    plain["summary"],
)
meta2 = {
    "target": "demo",
    "complete": True,
    "coverage": {"files_scanned": 10, "files_total": 10, "bytes_scanned_pct": 100},
    "tools": {"semgrep": {"ok": True}},
    "safety": {
        "schema": "report-safety",
        "schema_version": 1,
        "enforcement": "enforced",
        "requested_action": "install",
        "decisions": {
            "install": {
                "outcome": "BLOCK",
                "reason_codes": ["CRITICAL_FINDING"],
                "decisive_evidence_ids": ["rule-a@package.json:1#0"],
                "missing_checks": [],
                "next_step": "Remove the lifecycle script and rescan.",
            }
        },
    },
}
finding = {
    "tool": "agent-checks",
    "severity": "critical",
    "rule": "rule-a",
    "file": "package.json",
    "line": 1,
    "title": "rule-a: runs a script",
    "evidence": "static",
    "remediation": "Remove the script.",
}
plain2 = rp.plain_assessment(meta2, [finding], "RED", "", {"critical": 1})
check(
    "enforced block summary names action and decisive evidence",
    plain2["summary"].startswith("Do not install:")
    and plain2["decisive"]
    and "rule-a: runs a script" in plain2["decisive"][0]
    and plain2["remediation"] == "Remove the lifecycle script and rescan."
    and plain2["confidence"] == "high",
    plain2,
)

sys.exit(fail)

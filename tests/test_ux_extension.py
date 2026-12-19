#!/usr/bin/env python3
"""Explanation JSON, reviewable fix patches, terminal navigation, supply-chain summary and extension gating."""

import hashlib
import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

fail = 0


def check(name, ok, detail=""):
    global fail
    print(("PASS " if ok else "FAIL ") + name + (f" - {detail}" if detail and not ok else ""))
    if not ok:
        fail = 1


def run(args, stdin=None, timeout=120):
    return subprocess.run(
        [sys.executable, str(ROOT / "repobeagle.py")] + list(args),
        input=stdin,
        capture_output=True,
        text=True,
        timeout=timeout,
    )


PINS = {
    "actions/checkout@v4": "0123456789abcdef0123456789abcdef01234567",
    "actions/github-script@v7": "89abcdef0123456789abcdef0123456789abcdef",
}


def snapshot(repo):
    return {
        p.relative_to(repo).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest()
        for p in sorted((repo / ".github" / "workflows").glob("*.yml"))
    }


def test_explain():
    report = {
        "version": "1.206.0",
        "verdict": "RED",
        "meta": {
            "profile": "balanced",
            "complete": True,
            "scope": {"mode": "full", "partial": False},
        },
        "decision": {
            "outcome": "BLOCK",
            "action": "install",
            "missing_checks": [],
            "decisive_evidence_ids": ["Download-and-execute@package.json:8#2"],
            "next_step": "Resolve the blocking finding(s).",
        },
        "counts": {"critical": 1, "high": 1, "medium": 0, "low": 0},
        "findings": [
            {
                "tool": "agent-checks",
                "severity": "critical",
                "rule": "critical-rule",
                "file": "a.js",
                "line": 4,
                "title": "critical-rule: executes download",
                "remediation": "pin the version and verify the checksum",
                "evidence_ids": ["ev-1"],
            },
            {
                "tool": "agent-checks",
                "severity": "high",
                "rule": "high-rule",
                "file": "b.js",
                "line": 2,
                "title": "high-rule: reads a secret",
            },
        ],
    }
    with tempfile.TemporaryDirectory() as td:
        td = Path(td)
        report_path = td / "report.json"
        report_path.write_text(json.dumps(report), encoding="utf-8")
        out = td / "explain.json"
        r = run(["explain", str(report_path), "--json", str(out)])
        doc = json.loads(out.read_text()) if out.exists() else {}
        check(
            "explain --json writes structured explanation",
            r.returncode == 0
            and doc.get("schema") == "repobeagle-explanation"
            and doc.get("profile") == "balanced"
            and doc.get("verdict", {}).get("recomputed") == "RED"
            and doc.get("confidence") == "medium",
            (r.returncode, r.stderr, doc),
        )
        check(
            "explanation includes decisive evidence, coverage and remediation",
            doc.get("decision", {}).get("decisive_evidence_ids")
            == ["Download-and-execute@package.json:8#2"]
            and doc.get("coverage", {}).get("complete") is True
            and any(f.get("remediation") for f in doc.get("findings") or []),
            doc,
        )
        check(
            "explain console prints confidence, evidence and consumer decision",
            "confidence:" in r.stdout
            and "decisive evidence:" in r.stdout
            and "consumer decision: BLOCK" in r.stdout,
            r.stdout,
        )
        rule_out = td / "rule.json"
        r2 = run(["explain", "cookie-flags", "--json", str(rule_out)])
        rule_doc = json.loads(rule_out.read_text()) if rule_out.exists() else {}
        check(
            "explain rule --json writes rule metadata",
            r2.returncode == 0
            and rule_doc.get("rule") == "cookie-flags"
            and rule_doc.get("severity"),
            (r2.returncode, rule_doc, r2.stderr),
        )


def test_fix_patch():
    with tempfile.TemporaryDirectory() as td:
        td = Path(td)
        repo = td / "trap-gha"
        shutil.copytree(ROOT / "tests" / "fixtures" / "trap-gha", repo)
        pins = td / "pins.json"
        pins.write_text(json.dumps(PINS))
        before = snapshot(repo)
        patch = td / "fix.patch"
        out = td / "dry.json"
        r = run(
            [
                "fix",
                str(repo),
                "--dry-run",
                "--patch",
                str(patch),
                "--pins",
                str(pins),
                "--json",
                str(out),
            ]
        )
        doc = json.loads(out.read_text()) if out.exists() else {}
        check(
            "fix --dry-run --patch writes a reviewable patch and leaves the checkout untouched",
            r.returncode == 0
            and patch.exists()
            and "--- a/.github/workflows/ci.yml" in patch.read_text()
            and snapshot(repo) == before
            and doc.get("patch") == str(patch),
            (r.returncode, r.stderr, doc.get("patch")),
        )
        check(
            "fix JSON includes non-mechanical remediation suggestions",
            any(s.get("remediation") for s in doc.get("suggested") or []),
            doc.get("suggested"),
        )
        applied = td / "applied.patch"
        r2 = run(["fix", str(repo), "--patch", str(applied), "--pins", str(pins)])
        check(
            "fix --patch applies the mechanical edits and writes the same diff",
            r2.returncode == 0
            and applied.read_text() == patch.read_text()
            and snapshot(repo) != before,
            (r2.returncode, r2.stderr),
        )
        bad = run(["fix", str(repo), "--dry-run", "--patch", str(td / "missing" / "p.patch")])
        check(
            "fix rejects a missing patch directory",
            bad.returncode == 1 and "patch directory" in bad.stderr,
            bad.stderr,
        )


def test_navigate():
    r = run(["navigate", "--list"])
    check(
        "navigate --list prints numbered command entries",
        r.returncode == 0 and " 1. scan" in r.stdout and "supply-chain" in r.stdout,
        r.stdout,
    )
    with tempfile.TemporaryDirectory() as td:
        out = Path(td) / "nav.json"
        r2 = run(["navigate", "--list", "--json", str(out)])
        doc = json.loads(out.read_text()) if out.exists() else {}
        check(
            "navigate --json writes entries",
            r2.returncode == 0
            and doc.get("schema") == "repobeagle-navigation"
            and doc.get("items"),
            doc,
        )
    piped = run(["navigate", "--once"], stdin="explain\n")
    check(
        "navigate executes a selected help page without running the command",
        piped.returncode == 0 and "usage: repobeagle explain" in piped.stdout,
        (piped.returncode, piped.stdout[:200], piped.stderr),
    )
    helped = run(["navigate", "--once"], stdin="help\n")
    check(
        "navigate help shows the grouped menu",
        helped.returncode == 0
        and "RepoBeagle" in helped.stdout
        and "Scan & assess" in helped.stdout,
        helped.stdout[:200],
    )
    bad = run(["navigate", "--once"], stdin="not-a-command\n")
    check(
        "navigate rejects unknown choices without crashing",
        bad.returncode == 0 and "Unknown choice" in bad.stderr,
        (bad.returncode, bad.stderr),
    )
    menu = run(["--help"])
    check(
        "grouped help includes supply-chain and navigate",
        menu.returncode == 0 and "supply-chain" in menu.stdout and "navigate" in menu.stdout,
        menu.stdout[:300],
    )


def test_supply_chain():
    report = {
        "version": "1.206.0",
        "verdict": "RED",
        "meta": {
            "complete": True,
            "scope": {"mode": "full", "partial": False},
            "suppressed": 1,
            "dependency_manifests": ["package.json", "requirements.txt"],
            "attestation": [
                {
                    "source": "openssf-scorecard",
                    "score": 8.1,
                    "date": "2026-12-01",
                    "retrieved_at": "2026-12-19T00:00:00Z",
                    "stale": False,
                }
            ],
            "osv_db": {"ecosystems": [{"ecosystem": "npm", "stale": False}]},
            "offline_vulnerabilities": True,
        },
        "decision": {
            "outcome": "BLOCK",
            "action": "install",
            "next_step": "Resolve the blocking finding(s).",
        },
        "findings": [
            {
                "tool": "agent-checks",
                "severity": "high",
                "rule": "submodule-unpinned",
                "file": ".gitmodules",
                "line": 3,
                "title": "submodule-unpinned: tracks branch main",
            },
            {
                "tool": "osv-scanner",
                "severity": "high",
                "rule": "osv-cve-2026-0001",
                "file": "package-lock.json",
                "line": 0,
                "title": "osv-cve-2026-0001: vulnerable dependency",
                "remediation": "upgrade left-pad to 1.4.0",
            },
            {
                "tool": "agent-checks",
                "severity": "low",
                "rule": "dockerfile-base-unpinned",
                "file": "Dockerfile",
                "line": 1,
                "title": "dockerfile-base-unpinned: base image not pinned",
            },
            {
                "tool": "agent-checks",
                "severity": "critical",
                "rule": "submodule-host",
                "file": ".gitmodules",
                "line": 8,
                "title": "suppressed finding",
                "suppressed": True,
            },
        ],
    }
    with tempfile.TemporaryDirectory() as td:
        td = Path(td)
        path = td / "report.json"
        path.write_text(json.dumps(report), encoding="utf-8")
        out = td / "supply.json"
        r = run(["supply-chain", str(path), "--json", str(out)])
        doc = json.loads(out.read_text()) if out.exists() else {}
        check(
            "supply-chain summarizes source, vulnerability and provenance evidence",
            r.returncode == 0
            and doc.get("risk") == "high"
            and doc.get("counts", {}).get("total") == 3
            and doc.get("counts", {}).get("by_category", {}).get("source_integrity") == 2
            and doc.get("counts", {}).get("by_category", {}).get("vulnerability") == 1
            and doc.get("provenance", {}).get("sources") == ["openssf-scorecard"]
            and doc.get("vulnerabilities", {}).get("count") == 1
            and doc.get("dependencies", {}).get("count") == 2
            and doc.get("decision", {}).get("outcome") == "BLOCK",
            (r.returncode, r.stderr, doc),
        )
        check(
            "supply-chain console is actionable",
            "supply chain: risk high" in r.stdout
            and "provenance: 1 source(s): openssf-scorecard" in r.stdout
            and "upgrade left-pad to 1.4.0" in r.stdout
            and "recommendations:" in r.stdout,
            r.stdout,
        )
        bad = td / "bad.json"
        bad.write_text("{")
        r2 = run(["supply-chain", str(bad)])
        r3 = run(["supply-chain", str(td / "missing.json")])
        badroot = td / "root.json"
        badroot.write_text("[]")
        r4 = run(["supply-chain", str(badroot)])
        check(
            "supply-chain rejects invalid input with exit 2",
            r2.returncode == 2 and r3.returncode == 2 and r4.returncode == 2,
            (r2.returncode, r3.returncode, r4.returncode),
        )


def test_extension():
    ext = ROOT / "extension"
    manifest = json.loads((ext / "manifest.json").read_text(encoding="utf-8"))
    check(
        "extension manifest is minimal and gated",
        manifest.get("manifest_version") == 3
        and manifest.get("permissions") == ["storage"]
        and "host_permissions" not in manifest
        and "content_scripts" not in manifest
        and "background" not in manifest
        and "web_accessible_resources" not in manifest
        and manifest.get("action", {}).get("default_popup") == "popup.html",
        manifest,
    )
    html = (ext / "popup.html").read_text(encoding="utf-8")
    check(
        "popup uses external local assets and no inline script",
        'src="popup.js"' in html
        and 'href="popup.css"' in html
        and "<script>" not in html
        and "onclick=" not in html,
        html,
    )
    js = (ext / "popup.js").read_text(encoding="utf-8")
    forbidden = (
        "eval(",
        "fetch(",
        "XMLHttpRequest",
        "importScripts",
        "document.cookie",
        "chrome.tabs.query",
    )
    check(
        "popup never inspects pages, runs remote code or fetches",
        not any(token in js for token in forbidden)
        and "LOOPBACK_HOSTS" in js
        and "validateLocalUrl" in js
        and "chrome.tabs.create" in js,
        js,
    )
    readme = (ext / "README.md").read_text(encoding="utf-8")
    check(
        "extension README documents gating and manual loading",
        "No content scripts" in readme
        and "Explicit user action only" in readme
        and "Load unpacked" in readme
        and "Unsupported integrations stay gated" in readme,
        readme,
    )


test_explain()
test_fix_patch()
test_navigate()
test_supply_chain()
test_extension()
sys.exit(fail)

#!/usr/bin/env python3
"""Qualification tests: stronger isolation, no weaker fallback, dependency environments, CLI qualify."""

import io
import json
import subprocess
import sys
import tempfile
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from repobeagle import cli, qualification

fail = 0


def check(name, ok, detail=""):
    global fail
    print(("PASS " if ok else "FAIL ") + name + (f" - {detail}" if detail and not ok else ""))
    if not ok:
        fail = 1


PINNED = "ghcr.io/javierbits/repobeagle@sha256:" + "a" * 64
ISO_GOOD = {
    "supported": True,
    "runtime": "runsc",
    "image": PINNED,
    "image_digest": "sha256:" + "a" * 64,
    "network": "none",
    "reason": "ok",
}
STATES_GOOD = {
    "runtime_started": True,
    "instrumentation_ready": True,
    "target_executed": True,
    "observation_complete": True,
    "cleanup_verified": True,
}
EVIDENCE = {
    "network": ["tcp:203.0.113.10:443"],
    "processes": ["npm install", "node postinstall.js"],
    "filesystem": ["/home/user/.ssh/id_rsa"],
    "environment": ["AWS_SECRET_ACCESS_KEY"],
}


def test_isolation():
    good = qualification.qualify_isolation(ISO_GOOD)
    check(
        "pinned runsc isolation qualifies",
        good["qualified"] and good["boundary"] == "gVisor" and good["fallback"] is False,
        good,
    )
    runc = qualification.qualify_isolation({**ISO_GOOD, "supported": True, "runtime": "runc"})
    check(
        "runc never qualifies and no fallback is permitted",
        not runc["qualified"] and runc["checks"]["stronger_runtime"]["status"] == "missing",
        runc,
    )
    unpinned = qualification.qualify_isolation(
        {**ISO_GOOD, "image": "repo:latest", "image_digest": ""}
    )
    check("unpinned worker image does not qualify", not unpinned["qualified"], unpinned)
    egress = qualification.qualify_isolation({**ISO_GOOD, "network": "bridge"})
    check("bridge egress does not qualify", not egress["qualified"], egress)
    missing_egress = qualification.qualify_isolation(
        {k: v for k, v in ISO_GOOD.items() if k != "network"}
    )
    check(
        "missing network evidence does not default to none",
        not missing_egress["qualified"]
        and missing_egress["checks"]["egress_denied"]["status"] == "missing"
        and missing_egress["egress"] != "none",
        missing_egress,
    )
    conflict = qualification.qualify_isolation({**ISO_GOOD, "image_digest": "sha256:" + "b" * 64})
    check(
        "conflicting image and image_digest values do not qualify",
        not conflict["qualified"]
        and conflict["checks"]["pinned_image"]["status"] == "missing"
        and "conflict" in conflict["checks"]["pinned_image"]["reason"],
        conflict,
    )
    malformed_pin = qualification.qualify_isolation(
        {**ISO_GOOD, "image": "repo@sha256:short", "image_digest": ""}
    )
    check("malformed image digest does not qualify", not malformed_pin["qualified"], malformed_pin)
    fallback_iso = qualification.qualify_isolation({**ISO_GOOD, "fallback": True})
    check(
        "isolation fallback is reported truthfully and rejected",
        not fallback_iso["qualified"]
        and fallback_iso["fallback"] is True
        and fallback_iso["checks"]["no_weaker_fallback"]["status"] == "missing",
        fallback_iso,
    )
    unavailable = qualification.qualify_isolation({"supported": False, "reason": "no docker"})
    check(
        "unavailable isolation carries the reason",
        not unavailable["qualified"] and any("no docker" in r for r in unavailable["reasons"]),
        unavailable,
    )


def test_observation():
    good = qualification.qualify_observation(
        {
            "schema": "inspect",
            "status": "completed",
            "executed": True,
            "isolation": ISO_GOOD,
            "states": STATES_GOOD,
            "evidence": EVIDENCE,
            "blocked_attempts": {"network": ["connect 203.0.113.10:443 denied"]},
        }
    )
    check(
        "confirmed isolated observation qualifies",
        good["qualified"] and good["confidence"] == "confirmed",
        good,
    )
    check(
        "behavior counts observed capabilities and blocked attempts",
        good["observed"]["network"] == 1
        and good["observed"]["processes"] == 2
        and good["blocked"]["network"] == ["connect 203.0.113.10:443 denied"],
        good,
    )
    no_cleanup = qualification.qualify_observation(
        {
            "status": "completed",
            "executed": True,
            "isolation": ISO_GOOD,
            "states": {**STATES_GOOD, "cleanup_verified": False},
        }
    )
    check(
        "missing cleanup verification prevents qualification",
        not no_cleanup["qualified"]
        and no_cleanup["checks"]["cleanup_verified"]["status"] == "missing",
        no_cleanup,
    )
    quiet = qualification.qualify_observation(
        {
            "status": "completed",
            "executed": True,
            "isolation": ISO_GOOD,
            "states": {**STATES_GOOD, "target_executed": False},
        }
    )
    check(
        "a quiet run without confirmed target execution is not qualified",
        not quiet["qualified"] and quiet["confidence"] == "not_executed",
        quiet,
    )
    fallback = qualification.qualify_observation(
        {
            "status": "completed",
            "executed": True,
            "fallback": True,
            "isolation": ISO_GOOD,
            "states": STATES_GOOD,
        }
    )
    check(
        "explicit weaker fallback is rejected and reported truthfully",
        not fallback["qualified"] and fallback["fallback"] is True,
        fallback,
    )
    fallback_iso_obs = qualification.qualify_observation(
        {
            "status": "completed",
            "executed": True,
            "isolation": {**ISO_GOOD, "fallback": True},
            "states": STATES_GOOD,
        }
    )
    check(
        "observation inherits a reported isolation fallback",
        not fallback_iso_obs["qualified"] and fallback_iso_obs["fallback"] is True,
        fallback_iso_obs,
    )
    weak = qualification.qualify_observation(
        {
            "status": "completed",
            "executed": True,
            "isolation": {**ISO_GOOD, "runtime": "runc"},
            "states": STATES_GOOD,
        }
    )
    check("observation under weaker runtime is not qualified", not weak["qualified"], weak)


def test_dependency_environment():
    graph = {
        "platform": "linux/x86_64/glibc/glibc",
        "distributions": [
            {"ecosystem": "npm", "name": "left-pad", "version": "1.3.0"},
            {"ecosystem": "npm", "name": "dep", "version": "2.0.0"},
            {"ecosystem": "pypi", "name": "requests", "version": "2.31.0"},
        ],
        "edges": [{"from": "root", "to": "left-pad"}],
        "unresolved": [],
        "conflicts": [],
        "stale": False,
        "digest": "sha256:" + "b" * 64,
    }
    good = qualification.qualify_dependency_environment(graph)
    check(
        "complete dependency environment qualifies",
        good["qualified"]
        and good["distributions"] == 3
        and good["ecosystems"] == {"npm": 2, "pypi": 1},
        good,
    )
    for field, reason in (
        ("unresolved", "unresolved"),
        ("conflicts", "conflict"),
        ("stale", "stale"),
    ):
        bad = dict(graph)
        bad[field] = [{"name": "x"}] if field != "stale" else True
        res = qualification.qualify_dependency_environment(bad)
        check(
            f"{field} dependency environment is unqualified",
            not res["qualified"] and any(reason in r for r in res["reasons"]),
            res,
        )
    empty = qualification.qualify_dependency_environment({**graph, "distributions": []})
    check("empty resolution is unqualified", not empty["qualified"], empty)
    no_platform = qualification.qualify_dependency_environment({**graph, "platform": ""})
    check("missing platform is unqualified", not no_platform["qualified"], no_platform)

    class Resolution:
        def to_dict(self):
            return graph

    obj = qualification.qualify_dependency_environment(Resolution())
    check("resolution object is accepted via to_dict", obj["qualified"], obj)


def test_scan_and_report():
    scan = {
        "verdict": "GREEN",
        "findings": [],
        "counts": {"critical": 0, "high": 0, "medium": 0, "low": 0},
        "meta": {"complete": True, "scope": {"mode": "full", "partial": False}},
    }
    good = qualification.qualify_scan_report(scan)
    check("complete full scan report qualifies", good["qualified"], good)
    partial = {**scan, "meta": {"complete": True, "scope": {"mode": "partial", "partial": True}}}
    check(
        "partial scan scope is unqualified",
        not qualification.qualify_scan_report(partial)["qualified"],
    )
    insufficient = {
        **scan,
        "decision": {"outcome": "INSUFFICIENT", "missing_checks": ["coverage"]},
    }
    res = qualification.qualify_scan_report(insufficient)
    check(
        "insufficient consumer decision is unqualified with reasons",
        not res["qualified"] and res["missing_checks"] == ["coverage"],
        res,
    )
    with_manifests = {
        **scan,
        "meta": {
            "complete": True,
            "scope": {"mode": "full"},
            "dependency_manifests": ["package.json"],
        },
    }
    check(
        "scan report notes unresolved dependency manifests without claiming qualification",
        qualification.qualify_scan_report(with_manifests)["notes"],
    )
    combined = qualification.qualify_report(
        {
            "schema": "run-result",
            "status": "completed",
            "executed": True,
            "isolation": ISO_GOOD,
            "states": STATES_GOOD,
            "resolution": {
                "platform": "linux/x86_64",
                "distributions": [{"ecosystem": "npm"}],
                "edges": [],
            },
        }
    )
    check(
        "combined report qualifies both observation and dependency environment",
        combined["qualified"]
        and set(combined["components"]) == {"observation", "dependency_environment"},
        combined,
    )
    unknown = qualification.qualify_report({"hello": "world"})
    check(
        "unrecognized report is unqualified",
        not unknown["qualified"] and unknown["kind"] == "unknown",
        unknown,
    )


def test_inspect_and_cli():
    with tempfile.TemporaryDirectory() as td:
        td = Path(td)
        report = td / "inspect.json"
        args = SimpleNamespace(
            target=str(td),
            isolated=True,
            dry_run=True,
            json=str(report),
            no_color=True,
            timeout=None,
        )
        with (
            patch.object(cli, "detect_isolation_runtime", return_value=ISO_GOOD),
            patch.object(
                cli, "detect_install_commands", return_value=[("npm install", "npm install")]
            ),
        ):
            rc = cli.cmd_inspect(args)
        doc = json.loads(report.read_text())
        check(
            "inspect dry-run still reports plan without executing",
            rc == 0 and doc["executed"] is False,
            doc,
        )
        check(
            "inspect dry-run is not qualified as executed behavior",
            doc["qualification"]["qualified"] is False
            and doc["qualification"]["confidence"] == "not_executed"
            and doc["behavior"]["isolation_fallback"] is False,
            doc,
        )
        qualified = td / "qualified.json"
        qualified.write_text(
            json.dumps(
                {
                    "schema": "inspect",
                    "status": "completed",
                    "executed": True,
                    "isolation": ISO_GOOD,
                    "states": STATES_GOOD,
                    "evidence": EVIDENCE,
                    "blocked_attempts": {"network": ["denied"]},
                }
            )
        )
        out_json = td / "qual.json"
        r = subprocess.run(
            [
                sys.executable,
                str(ROOT / "repobeagle.py"),
                "qualify",
                str(qualified),
                "--json",
                str(out_json),
            ],
            capture_output=True,
            text=True,
            timeout=60,
        )
        summary = json.loads(out_json.read_text())
        check(
            "CLI qualify exits 0 for a qualified observation",
            r.returncode == 0 and summary["qualified"] and "qualification: qualified" in r.stdout,
            (r.returncode, r.stdout, r.stderr),
        )
        bad = td / "bad.json"
        bad.write_text(json.dumps({"hello": "world"}))
        r2 = subprocess.run(
            [sys.executable, str(ROOT / "repobeagle.py"), "qualify", str(bad)],
            capture_output=True,
            text=True,
            timeout=60,
        )
        check(
            "CLI qualify exits 1 and explains unqualified reports",
            r2.returncode == 1 and "reason:" in r2.stdout,
            (r2.returncode, r2.stdout),
        )
        broken = td / "broken.json"
        broken.write_text("{")
        r3 = subprocess.run(
            [sys.executable, str(ROOT / "repobeagle.py"), "qualify", str(broken)],
            capture_output=True,
            text=True,
            timeout=60,
        )
        check("CLI qualify exits 2 for invalid JSON", r3.returncode == 2, r3.returncode)

        # direct command output for JSON shape
        with redirect_stdout(io.StringIO()) as out, redirect_stderr(io.StringIO()):
            rc = cli.cmd_qualify(SimpleNamespace(report=str(qualified), json=None))
        check(
            "cmd_qualify prints component status",
            rc == 0 and "observation: qualified" in out.getvalue(),
        )


test_isolation()
test_observation()
test_dependency_environment()
test_scan_and_report()
test_inspect_and_cli()
sys.exit(fail)

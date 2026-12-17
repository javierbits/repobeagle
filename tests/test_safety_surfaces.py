#!/usr/bin/env python3
"""T05: decisions propagate consistently across CLI, report formats, badge and MCP."""

import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from repobeagle import cli as cli_mod
from repobeagle import contracts as c
from repobeagle import report as rp

fail = 0


def check(name, ok, detail=""):
    global fail
    print(("PASS " if ok else "FAIL ") + name + (f" — {detail}" if detail and not ok else ""))
    if not ok:
        fail = 1


FLAGS = ["--no-docker", "--no-osv", "--no-trust", "--no-cache", "--no-color"]


def scan(target, *extra, env=None):
    with tempfile.TemporaryDirectory() as td:
        out = Path(td) / "report.json"
        e = dict(os.environ, XDG_CACHE_HOME=str(Path(td) / "cache"), BEAGLE_NO_UPDATE_CHECK="1")
        if env:
            e.update(env)
        r = subprocess.run(
            [
                sys.executable,
                "repobeagle.py",
                "scan",
                str(target),
                *FLAGS,
                *extra,
                "--json",
                str(out),
            ],
            cwd=ROOT,
            capture_output=True,
            text=True,
            timeout=600,
            env=e,
        )
        d = json.loads(out.read_text()) if out.exists() else {}
        return d, r


# Consumer report schema v2 and four-state decision
d, r = scan("tests/fixtures/control-clean", "--consumer", "--action", "execute")
check(
    "consumer report uses schema v2", d.get("schema") == "report" and d.get("schema_version") == 2
)
check("consumer report has requested action decision", isinstance(d.get("decision"), dict))
check(
    "consumer decision exit matches outcome",
    r.returncode == c.exit_for_outcome(d["decision"]["outcome"]),
)
check("consumer report safety block consistent", c.safety_consistent(d))
check(
    "consumer report text shows action decisions",
    "Action decisions" in r.stdout and "execute" in r.stdout and "INSUFFICIENT" in r.stdout,
)
check("consumer default action execute", d.get("action") == "execute")

# Legacy v1 retains documented risk color, adds advisory safety block and warning
legacy, lr = scan("tests/fixtures/control-clean")
check("legacy report keeps v1 shape", "schema" not in legacy and legacy.get("verdict") == "GREEN")
check("legacy exit preserves risk codes", lr.returncode == 0)
check("legacy safety is advisory", legacy["meta"]["safety"]["enforcement"] == "advisory")
check("legacy warning printed", "limited evidence" in lr.stderr)
check("legacy safety block consistent", c.safety_consistent(legacy))

# A02: target preferences cannot lower consumer decision
with tempfile.TemporaryDirectory() as td:
    clean = Path(td) / "clean"
    pref = Path(td) / "pref"
    shutil.copytree(ROOT / "tests/fixtures/trap-privacy", clean)
    shutil.copytree(ROOT / "tests/fixtures/trap-privacy", pref)
    (pref / ".repobeagle.yml").write_text(
        "profile: relaxed\nrules:\n  third-party-script: info\n  pii-email: info\nhosts:\n  - cdn.example.com\n"
        "custom_checks:\n  - id: x\n    paths: ['**/*']\n    pattern: 'module.exports'\n    severity: high\n    meaning: always hits\n",
        encoding="utf-8",
    )
    (pref / ".repobeagleignore").write_text("third-party-script: repo says ok\n", encoding="utf-8")
    (pref / ".repobeagle-policy.json").write_text(
        json.dumps({"version": 1, "waivers": [{"rule": "*", "reason": "repo trusts itself"}]}),
        encoding="utf-8",
    )
    cd, _ = scan(clean, "--consumer", "--action", "execute")
    pd, _ = scan(pref, "--consumer", "--action", "execute")

    def _semantic(dec):
        return {
            "action": dec.get("action"),
            "outcome": dec.get("outcome"),
            "reason_codes": dec.get("reason_codes"),
            "missing_checks": dec.get("missing_checks"),
            "risk": dec.get("risk"),
            "next_step": dec.get("next_step"),
        }

    check(
        "target preferences cannot lower consumer decision",
        _semantic(cd["decision"]) == _semantic(pd["decision"]),
        json.dumps({"clean": _semantic(cd["decision"]), "pref": _semantic(pd["decision"])}),
    )
    check(
        "target preferences cannot lower consumer risk color",
        cd["verdict"] == pd["verdict"],
    )
    check("consumer ignores target custom checks", cd["counts"] == pd["counts"])
    check(
        "consumer records untrusted annotations separately",
        bool(pd["meta"]["safety"].get("maintainer_annotations")),
    )
    md, _ = scan(pref, "--maintainer", "--action", "execute")
    check("maintainer mode applies target preferences", md["counts"] != cd["counts"])
    check(
        "maintainer mode reports suppressions",
        any(f.get("suppressed") for f in md["findings"]),
    )

# Report formats carry the same decisions
consumer, _ = scan("tests/fixtures/control-clean", "--consumer", "--action", "execute")
md = rp.markdown_report(consumer)
html = rp.html_report(consumer)
sarif = rp.sarif_report(consumer)
check("markdown includes action decisions", "| Action | Outcome |" in md and "INSUFFICIENT" in md)
check("html includes action decisions", "Action decisions" in html and "INSUFFICIENT" in html)
props = sarif["runs"][0]["properties"]
check(
    "sarif carries decisions and reason codes",
    props.get("requested_action") == "execute"
    and props.get("decisions", {}).get("execute", {}).get("outcome") == "INSUFFICIENT"
    and "CHECK_MISSING" in props["decisions"]["execute"]["reason_codes"],
)

# Badge never renders unqualified GREEN when enforced decision is not ALLOW
with tempfile.TemporaryDirectory() as td:
    rpth = Path(td) / "report.json"
    rpth.write_text(json.dumps(consumer))
    ep = Path(td) / "badge.json"
    r = subprocess.run(
        [sys.executable, "tools/make_badge.py", str(rpth), "--endpoint", str(ep)],
        cwd=ROOT,
        capture_output=True,
        text=True,
        timeout=60,
    )
    badge = json.loads(ep.read_text()) if ep.exists() else {}
    check("consumer badge generated", r.returncode == 0)
    check(
        "consumer badge does not show unqualified GREEN",
        badge.get("message") != "GREEN" and badge.get("color") != "brightgreen",
        json.dumps(badge),
    )
    check(
        "consumer badge carries safety outcome",
        (badge.get("safety") or {}).get("outcome") == "INSUFFICIENT",
    )
    # Unknown schema never becomes GREEN
    unknown = json.loads(json.dumps(consumer))
    unknown["meta"]["safety"]["schema_version"] = 99
    up = Path(td) / "unknown.json"
    up.write_text(json.dumps(unknown))
    uep = Path(td) / "unknown.badge.json"
    r2 = subprocess.run(
        [sys.executable, "tools/make_badge.py", str(up), "--endpoint", str(uep)],
        cwd=ROOT,
        capture_output=True,
        text=True,
        timeout=60,
    )
    ubadge = json.loads(uep.read_text()) if uep.exists() else {}
    check(
        "unknown schema badge is neutral UNKNOWN",
        r2.returncode == 0
        and ubadge.get("message") == "UNKNOWN"
        and ubadge.get("color") == "lightgrey",
        json.dumps(ubadge),
    )
    check("unknown schema never authorizes", not c.verify_report_identity(unknown)["ok"])
    # Report renderers do not crash on unknown verdict
    weird = json.loads(json.dumps(consumer))
    weird["verdict"] = "FUTURE"
    check("markdown neutralizes unknown verdict", "UNKNOWN" in rp.markdown_report(weird))
    check("html neutralizes unknown verdict", "UNKNOWN" in rp.html_report(weird))

# MCP read-only scan returns structured decision, not only a verdict
with tempfile.TemporaryDirectory() as td:
    orig = cli_mod._mcp_exec

    def fake_exec(args, timeout=1800):
        cmd = [
            sys.executable,
            "repobeagle.py",
            *args,
            "--no-docker",
            "--no-osv",
            "--no-trust",
            "--no-cache",
        ]
        return subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True, timeout=timeout)

    cli_mod._mcp_exec = fake_exec
    try:
        payload = cli_mod.mcp_scan(
            {
                "target": str(ROOT / "tests/fixtures/control-clean"),
                "action": "execute",
                "network": False,
            }
        )
    finally:
        cli_mod._mcp_exec = orig
    check(
        "MCP returns requested action and decision",
        payload.get("requested_action") == "execute" and isinstance(payload.get("decision"), dict),
    )
    check(
        "MCP decision has outcome and next step",
        payload["decision"]["outcome"] in c.OUTCOMES and bool(payload["decision"].get("next_step")),
    )
    check("MCP returns all action decisions", set(payload.get("decisions", {})) == set(c.ACTIONS))

sys.exit(fail)

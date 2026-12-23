#!/usr/bin/env python3
"""T15 evidence tiers: every finding declares how it was confirmed, and --require-evidence gates.

The gate must be a refusal, not a verdict: exit 3 with an explicit message, while the JSON
still records the scanner verdict and meta.evidence so a consumer can see why it was refused.
"""

import json
import os
import shutil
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


def scan(fixture, *args, env=None):
    e = dict(os.environ, XDG_CACHE_HOME=tempfile.mkdtemp(), **(env or {}))
    return subprocess.run(
        [
            sys.executable,
            "repobeagle.py",
            "scan",
            fixture,
            "--no-docker",
            "--no-osv",
            "--no-trust",
            "--no-cache",
            "--no-color",
            *args,
        ],
        cwd=ROOT,
        capture_output=True,
        text=True,
        timeout=300,
        env=e,
    )


def tier_defaults():
    check(
        "agent/privacy findings default to static",
        {
            rb.finding("agent-checks", "low", "a", 1, "x: y")["evidence"],
            rb.finding("privacy", "low", "a", 1, "x: y")["evidence"],
        }
        == {"static"},
    )
    check(
        "dependency scanners map to dependency",
        {rb.finding(t, "low", "a", 1, "x: y")["evidence"] for t in ("osv-scanner", "guarddog")}
        == {"dependency"},
    )
    check(
        "trust and registry lookups map to api",
        {rb.finding(t, "low", "a", 1, "x: y")["evidence"] for t in ("trust", "release")} == {"api"},
    )
    f = rb.finding("telemetry", "low", "package-lock.json", 1, "x: y", evidence="manifest")
    check("an explicit tier overrides the tool default", f["evidence"] == "manifest")
    check(
        "a bogus tier cannot be stored",
        rb.finding("agent-checks", "low", "a", 1, "x", evidence="vibes")["evidence"] == "static",
    )


def tiers_in_reports():
    with tempfile.TemporaryDirectory() as td:
        out = Path(td) / "npm.json"
        r = scan("tests/fixtures/trap-npm", "--json", str(out), "--verbose")
        d = json.loads(out.read_text(encoding="utf-8"))
        check(
            "JSON findings carry an evidence tier",
            r.returncode == 2
            and d["findings"]
            and all(f.get("evidence") in rb.EVIDENCE_TIERS for f in d["findings"]),
            [(f.get("tool"), f.get("evidence")) for f in d["findings"][:3]],
        )
        ev = d["meta"]["evidence"]
        check(
            "meta.evidence counts the findings and is consistent",
            ev["counts"] == rb.evidence_counts(d["findings"]) and rb.evidence_consistent(d),
            ev,
        )
        check("printed findings show the tier", "evidence: static" in r.stdout, r.stdout[-400:])

        priv = Path(td) / "privacy.json"
        scan("tests/fixtures/trap-privacy", "--json", str(priv))
        pd = json.loads(priv.read_text(encoding="utf-8"))
        transitive = [f for f in pd["findings"] if "(transitive)" in f["title"]]
        check(
            "lockfile-derived telemetry is manifest evidence",
            bool(transitive)
            and all(f["evidence"] == "manifest" for f in transitive)
            and pd["meta"]["evidence"]["strongest"] == "manifest",
            (transitive[:2], pd["meta"]["evidence"]),
        )


def evidence_gate():
    with tempfile.TemporaryDirectory() as td:
        out = Path(td) / "static.json"
        r = scan("tests/fixtures/trap-npm", "--require-evidence", "trace", "--json", str(out))
        d = json.loads(out.read_text(encoding="utf-8"))
        ev = d["meta"]["evidence"]
        check(
            "--require-evidence trace refuses the verdict with exit 3",
            r.returncode == 3 and "insufficient evidence" in r.stderr,
            (r.returncode, r.stderr[-300:]),
        )
        check(
            "the refusal names strongest and required tiers",
            "strongest static" in r.stderr and "required trace" in r.stderr,
            r.stderr[-300:],
        )
        check(
            "the report is still written and labels the insufficient gate",
            ev["required"] == "trace"
            and ev["sufficient"] is False
            and d["verdict"] == "RED"
            and rb.evidence_consistent(d),
            ev,
        )
        check(
            "the gate did not turn RED into something else in JSON",
            d["verdict"] == "RED",
            d["verdict"],
        )

        out2 = Path(td) / "suff.json"
        r = scan("tests/fixtures/trap-npm", "--require-evidence", "static", "--json", str(out2))
        d2 = json.loads(out2.read_text(encoding="utf-8"))
        check(
            "--require-evidence static passes and returns the verdict exit code",
            r.returncode == 2 and d2["meta"]["evidence"]["sufficient"] is True,
            (r.returncode, r.stderr[-200:]),
        )

        out3 = Path(td) / "dep.json"
        r = scan(
            "tests/fixtures/trap-privacy", "--require-evidence", "dependency", "--json", str(out3)
        )
        d3 = json.loads(out3.read_text(encoding="utf-8"))
        check(
            "a report can be insufficient without being RED",
            r.returncode == 3
            and d3["verdict"] in ("GREEN", "YELLOW", "RED")
            and d3["meta"]["evidence"]["strongest"] == "manifest",
            (r.returncode, d3["verdict"]),
        )


def consistency_checks():
    base = {
        "verdict": "YELLOW",
        "counts": {"medium": 1},
        "findings": [
            {
                "tool": "agent-checks",
                "severity": "medium",
                "evidence": "static",
                "file": "a",
                "line": 1,
                "title": "x: y",
            }
        ],
        "meta": {
            "evidence": {
                "counts": {t: (1 if t == "static" else 0) for t in rb.EVIDENCE_TIERS},
                "strongest": "static",
                "required": None,
                "sufficient": True,
            }
        },
    }
    check("a well-formed evidence block is consistent", rb.evidence_consistent(base))
    check(
        "an unknown declared tier is rejected",
        rb.evidence_consistent(
            {**base, "findings": [{**base["findings"][0], "evidence": "quantum"}]}
        )
        is False,
    )
    bad = json.loads(json.dumps(base))
    bad["meta"]["evidence"]["counts"]["static"] = 2
    check("mismatched counts are rejected", rb.evidence_consistent(bad) is False)
    bad = json.loads(json.dumps(base))
    bad["meta"]["evidence"]["strongest"] = "trace"
    check("an overstated strongest tier is rejected", rb.evidence_consistent(bad) is False)
    bad = json.loads(json.dumps(base))
    bad["meta"]["evidence"]["required"] = "vibes"
    check("an unknown required tier is rejected", rb.evidence_consistent(bad) is False)
    traced = json.loads(json.dumps(base))
    traced["meta"]["trace"] = {"commands": [], "syscalls": {"connect": 0, "execve": 0, "openat": 0}}
    traced["meta"]["evidence"].update(strongest="trace", required="trace", sufficient=True)
    check(
        "a traced report reaches the trace tier",
        rb.evidence_consistent(traced) and rb.evidence_strength({}, traced=True) == "trace",
    )
    check(
        "old reports without evidence fields are accepted",
        rb.evidence_consistent({"findings": [{"severity": "low"}]}),
    )


def verify_gate():
    cosign = shutil.which("cosign")
    if not cosign:
        print("SKIP verify evidence rejection (cosign is not installed)")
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
        report = work / "report.json"
        scan("tests/fixtures/trap-npm", "--json", str(report))
        bad = work / "bad.json"
        doc = json.loads(report.read_text(encoding="utf-8"))
        doc["findings"][0]["evidence"] = "quantum"
        bad.write_text(json.dumps(doc), encoding="utf-8")
        for p in (report, bad):
            subprocess.run(
                [
                    cosign,
                    "sign-blob",
                    "--yes",
                    "--key",
                    str(keys / "cosign.key"),
                    "--bundle",
                    str(p.with_suffix(".sigstore.json")),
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
        r = subprocess.run(
            base + ["--report", str(report), "--bundle", str(report.with_suffix(".sigstore.json"))],
            cwd=ROOT,
            capture_output=True,
            text=True,
            timeout=120,
        )
        check(
            "verify prints the evidence tier and accepts the report",
            r.returncode == 0 and "evidence:  strongest static" in r.stdout,
            (r.returncode, r.stdout[-400:]),
        )
        r = subprocess.run(
            base + ["--report", str(bad), "--bundle", str(bad.with_suffix(".sigstore.json"))],
            cwd=ROOT,
            capture_output=True,
            text=True,
            timeout=120,
        )
        check(
            "verify rejects an unsupported declared tier",
            r.returncode == 1 and "REJECTED" in r.stderr,
            (r.returncode, r.stderr[-300:]),
        )
    finally:
        shutil.rmtree(work, ignore_errors=True)
        shutil.rmtree(keys, ignore_errors=True)


if __name__ == "__main__":
    tier_defaults()
    tiers_in_reports()
    evidence_gate()
    consistency_checks()
    verify_gate()
    print("evidence-tier tests passed" if not fail else "evidence-tier tests FAILED")
    sys.exit(fail)

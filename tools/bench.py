"""Offline, end-to-end benchmark of the consumer CLI. Never runs fixture code."""

import argparse
import hashlib
import json
import math
import os
import platform
import statistics
import subprocess
import sys
import tempfile
import time
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
# Fixture, required rule, expected class. Classification is independent of observed output.
CASES = [
    ("control-clean", None, "clean"),
    ("control-doc-hosts", None, "clean"),
    ("control-model-templates", None, "clean"),
    ("control-oversize-only", None, "gap"),
    ("trap-npm", "Download-and-execute", "critical"),
    ("trap-model-template", "gguf-chat-template-command", "critical"),
    ("trap-skill", "Invisible Unicode TAG characters", "critical"),
    ("trap-gha", "gha-pwn-request", "alert"),
    ("trap-build", "install-time-fetch", "alert"),
    ("trap-supply", "dependency-confusion", "alert"),
]


def clusters(root):
    counts = Counter()
    for path in sorted(root.glob("*/*@*.json")):
        if path.name.endswith(".sigstore.json"):
            continue
        data = json.loads(path.read_bytes())
        hits = set()
        for f in data.get("findings", []):
            if f.get("suppressed") or f.get("severity") not in ("critical", "high"):
                continue
            key = [f.get("rule"), f.get("file"), " ".join(str(f.get("snippet", "")).split())]
            fingerprint = hashlib.sha256(json.dumps(key).encode()).hexdigest()
            hits.add((fingerprint, key[0], key[1]))
        counts.update(sorted(hits))
    return [
        {"fingerprint": key[0], "rule": key[1], "file": key[2], "reports": n}
        for key, n in counts.most_common()
        if n > 1
    ]


def sample(name, folder):
    report = folder / "report.json"
    report.unlink(missing_ok=True)
    start = time.perf_counter()
    result = subprocess.run(
        [
            sys.executable,
            "-m",
            "repobeagle",
            "scan",
            f"tests/fixtures/{name}",
            "--consumer",
            "--action",
            "install",
            "--no-trust",
            "--no-osv",
            "--no-docker",
            "--no-color",
            "--json",
            str(report),
        ],
        cwd=ROOT,
        env=dict(os.environ, XDG_CACHE_HOME=str(folder), BEAGLE_NO_UPDATE_CHECK="1"),
        capture_output=True,
        timeout=120,
    )
    ms = round((time.perf_counter() - start) * 1000, 2)
    if not report.exists():
        raise RuntimeError(f"{name} produced no report (exit {result.returncode})")
    doc = json.loads(report.read_bytes())
    return ms, doc, result.returncode


def decision_signature(report):
    """Compare every action and decisive evidence while ignoring timestamps."""
    return {
        action: {
            k: decision.get(k)
            for k in (
                "outcome",
                "reason_codes",
                "missing_checks",
                "decisive_evidence_ids",
                "policy_digest",
                "subject_digest",
            )
        }
        for action, decision in report["decisions"].items()
    }


def bench(repeats):
    results = []
    for name, rule, category in CASES:
        with tempfile.TemporaryDirectory() as tmp:
            cold, d, code = sample(name, Path(tmp))
            rules = {f["rule"] for f in d["findings"] if not f.get("suppressed")}
            outcome = d["decision"]["outcome"]
            ok = code == {"ALLOW": 0, "REVIEW": 1, "BLOCK": 2, "INSUFFICIENT": 3}.get(outcome)
            ok &= not rule or rule in rules
            if category == "clean":
                ok &= d["verdict"] == "GREEN"
            elif category == "critical":
                ok &= outcome == "BLOCK"
            elif category == "gap":
                ok &= outcome in ("BLOCK", "INSUFFICIENT")
            else:
                ok &= outcome != "ALLOW"
            signatures = decision_signature(d)
            parity = True
            warm = []
            for _ in range(repeats):
                elapsed, other, other_code = sample(name, Path(tmp))
                ok &= (
                    other_code == code
                    and other["decision"]["outcome"] == outcome
                    and other["verdict"] == d["verdict"]
                )
                parity &= decision_signature(other) == signatures
                ok &= other["meta"]["cache"] == "hit" and parity
                warm.append(elapsed)
            results.append(
                dict(
                    fixture=name,
                    category=category,
                    passed=ok,
                    cold_ms=cold,
                    cold_warm_parity=parity,
                    warm_median_ms=round(statistics.median(warm), 2),
                    warm_p95_ms=sorted(warm)[math.ceil(0.95 * repeats) - 1],
                    decision=outcome,
                    risk=d["verdict"],
                    expected_rule=rule,
                    rule_found=rule in rules if rule else None,
                    tools={
                        k: v.get("version") or v.get("status")
                        for k, v in d["meta"]["tools"].items()
                    },
                )
            )
    critical = [x for x in results if x["category"] == "critical"]
    clean = [x for x in results if x["category"] == "clean"]
    return dict(
        schema_version=1,
        platform=platform.platform(),
        python=platform.python_version(),
        version=d["version"],
        ruleset=d["meta"].get("ruleset_version"),
        warm_repeats=repeats,
        critical_detected=sum(x["rule_found"] and x["decision"] == "BLOCK" for x in critical),
        critical_total=len(critical),
        clean_alerts=sum(x["risk"] != "GREEN" for x in clean),
        clean_total=len(clean),
        gap_allows=sum(x["decision"] == "ALLOW" for x in results if x["category"] == "gap"),
        parity_failures=sum(not x["cold_warm_parity"] for x in results),
        cases=results,
    )


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--repeats", type=int, default=2)
    ap.add_argument(
        "--clusters",
        type=Path,
        help="group repeated high and critical evidence in an index results directory",
    )
    args = ap.parse_args()
    if args.repeats < 1:
        ap.error("repeats must be positive")
    if args.clusters:
        print(json.dumps(clusters(args.clusters), indent=2))
    else:
        report = bench(args.repeats)
        print(json.dumps(report, indent=2))
        sys.exit(int(any(not row["passed"] for row in report["cases"])))

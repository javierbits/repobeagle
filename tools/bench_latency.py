#!/usr/bin/env python3
"""Measure cold/warm CLI latency and verify decision parity.

Offline by default: OSV, trust lookups, Docker and update checks are disabled.
Measures CLI --version, first/warm cached scans, a consumer decision cold vs warm,
policy invalidation, and the opt-in persistent scan-worker.
"""

from __future__ import annotations

import argparse
import json
import math
import os
import platform
import shutil
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
ENTRY = ROOT / "repobeagle.py"
VERSION = (ROOT / "VERSION").read_text(encoding="utf-8").strip()
OFFLINE = ["--no-docker", "--no-osv", "--no-trust", "--no-color"]


def stats(samples):
    values = sorted(float(x) for x in samples)
    if not values:
        return {"samples": 0}
    idx = min(len(values) - 1, max(0, math.ceil(0.95 * len(values)) - 1))
    return {
        "samples": len(values),
        "min_ms": round(values[0], 2),
        "median_ms": round(statistics.median(values), 2),
        "p95_ms": round(values[idx], 2),
        "max_ms": round(values[-1], 2),
    }


def env_for(cache: Path) -> dict[str, str]:
    return dict(
        os.environ,
        XDG_CACHE_HOME=str(cache),
        BEAGLE_NO_UPDATE_CHECK="1",
    )


def scan(
    target: Path | str, cache: Path, *extra: str, report: Path | None = None
) -> tuple[float, dict]:
    out = report or (cache.parent / f"report-{time.time_ns()}.json")
    cmd = [sys.executable, str(ENTRY), "scan", str(target), *OFFLINE, *extra, "--json", str(out)]
    t0 = time.perf_counter()
    r = subprocess.run(
        cmd, cwd=ROOT, capture_output=True, text=True, timeout=300, env=env_for(cache)
    )
    elapsed = (time.perf_counter() - t0) * 1000.0
    doc = json.loads(out.read_text(encoding="utf-8")) if out.is_file() else {}
    if report is None:
        out.unlink(missing_ok=True)
    if not doc:
        raise RuntimeError(f"scan produced no report (rc={r.returncode}): {r.stderr[-400:]}")
    return elapsed, doc


def decision_view(doc: dict) -> dict:
    dec = doc.get("decision") or {}
    return {
        "verdict": doc.get("verdict"),
        "outcome": dec.get("outcome"),
        "reason_codes": dec.get("reason_codes"),
        "missing_checks": dec.get("missing_checks"),
        "next_step": dec.get("next_step"),
        "action": dec.get("action"),
    }


def bench_version(repeats: int, cache: Path) -> list[float]:
    samples = []
    for _ in range(repeats):
        t0 = time.perf_counter()
        subprocess.run(
            [sys.executable, str(ENTRY), "--version"],
            cwd=ROOT,
            capture_output=True,
            timeout=60,
            env=env_for(cache),
        )
        samples.append((time.perf_counter() - t0) * 1000.0)
    return samples


def bench_cached_scan(repeats: int, cache: Path) -> dict:
    target = ROOT / "tests" / "fixtures" / "control-clean"
    cold_ms, cold_doc = scan(target, cache)
    warm_samples = []
    warm_docs = []
    for _ in range(repeats):
        ms, doc = scan(target, cache)
        warm_samples.append(ms)
        warm_docs.append(doc)
    return {
        "cold": {"ms": round(cold_ms, 2), "cache": cold_doc.get("meta", {}).get("cache")},
        "warm": stats(warm_samples),
        "warm_cache_states": sorted({str(d.get("meta", {}).get("cache")) for d in warm_docs}),
        "warm_verdicts": sorted({str(d.get("verdict")) for d in warm_docs}),
        "verdict_match": {d.get("verdict") for d in warm_docs} == {cold_doc.get("verdict")},
    }


def bench_decision(repeats: int, td: Path) -> dict:
    target = ROOT / "tests" / "fixtures" / "trap-npm"
    cache = td / "decision-cache"
    cold_ms, cold_doc = scan(target, cache, "--consumer", "--action", "install")
    warm_samples = []
    warm_docs = []
    for _ in range(repeats):
        ms, doc = scan(target, cache, "--consumer", "--action", "install")
        warm_samples.append(ms)
        warm_docs.append(doc)
    parity = all(decision_view(d) == decision_view(cold_doc) for d in warm_docs)
    return {
        "cold_ms": round(cold_ms, 2),
        "warm": stats(warm_samples),
        "cold_decision": decision_view(cold_doc),
        "warm_decision": decision_view(warm_docs[-1]) if warm_docs else {},
        "parity": parity,
        "warm_cache_states": sorted({str(d.get("meta", {}).get("cache")) for d in warm_docs}),
    }


def bench_policy(td: Path) -> dict:
    target = td / "policy-target"
    shutil.copytree(ROOT / "tests" / "fixtures" / "control-clean", target)
    policy = td / "policy.json"
    cache = td / "policy-cache"
    doc_a = {
        "schema": "policy",
        "schema_version": 1,
        "policy_id": "bench-allow",
        "organization": "Bench",
        "issued_at": "2026-01-01T00:00:00Z",
        "expires_at": "2030-01-01T00:00:00Z",
    }
    doc_b = dict(doc_a, policy_id="bench-deny", actions={"execute": {"deny": True}})
    policy.write_text(json.dumps(doc_a), encoding="utf-8")
    ms_a, report_a = scan(
        target, cache, "--consumer", "--action", "execute", "--policy-file", str(policy)
    )
    policy.write_text(json.dumps(doc_b), encoding="utf-8")
    ms_b, report_b = scan(
        target, cache, "--consumer", "--action", "execute", "--policy-file", str(policy)
    )
    return {
        "allow_ms": round(ms_a, 2),
        "deny_ms": round(ms_b, 2),
        "allow_cache": report_a.get("meta", {}).get("cache"),
        "deny_cache": report_b.get("meta", {}).get("cache"),
        "allow_decision": decision_view(report_a),
        "deny_decision": decision_view(report_b),
        "invalidated": report_b.get("meta", {}).get("cache") == "miss"
        and report_a.get("decision", {}).get("outcome")
        != report_b.get("decision", {}).get("outcome"),
    }


def bench_worker(requests: int, td: Path) -> dict:
    cache = td / "worker-cache"
    target = ROOT / "tests" / "fixtures" / "control-clean"
    proc = subprocess.Popen(
        [sys.executable, str(ENTRY), "scan-worker"],
        cwd=ROOT,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        env=env_for(cache),
    )
    samples = []
    verdicts = []
    errors = []
    try:
        for i in range(requests):
            req = {"id": i, "target": str(target), "args": OFFLINE}
            t0 = time.perf_counter()
            proc.stdin.write(json.dumps(req) + "\n")
            proc.stdin.flush()
            line = proc.stdout.readline()
            samples.append((time.perf_counter() - t0) * 1000.0)
            try:
                resp = json.loads(line)
            except ValueError:
                errors.append("worker returned invalid JSON")
                break
            if not resp.get("ok"):
                errors.append(str(resp.get("error") or resp.get("stderr") or "worker failed"))
                break
            verdicts.append(resp["report"].get("verdict"))
    finally:
        if proc.stdin:
            proc.stdin.close()
        try:
            proc.wait(timeout=30)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=10)
    return {
        "requests": len(samples),
        "per_request": stats(samples),
        "verdicts": sorted(set(verdicts)),
        "errors": errors,
    }


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument(
        "--repeats", type=int, default=30, help="warm samples per scenario (default 30)"
    )
    ap.add_argument("--worker-requests", type=int, default=10, help="persistent worker requests")
    ap.add_argument("--out", metavar="FILE", help="also write the JSON result to FILE")
    args = ap.parse_args()
    repeats = max(1, args.repeats)
    worker_requests = max(1, args.worker_requests)
    with tempfile.TemporaryDirectory(prefix="repobeagle-bench-") as raw_td:
        td = Path(raw_td)
        version_samples = bench_version(repeats, td / "version-cache")
        cached = bench_cached_scan(repeats, td / "cached-cache")
        decision = bench_decision(repeats, td)
        policy = bench_policy(td)
        worker = bench_worker(worker_requests, td)
    decisions_parity = bool(
        cached.get("verdict_match")
        and decision.get("parity")
        and policy.get("invalidated")
        and worker.get("requests") == worker_requests
        and not worker.get("errors")
        and worker.get("verdicts") == ["GREEN"]
        and cached.get("warm_cache_states") == ["hit"]
        and decision.get("warm_cache_states") == ["hit"]
    )
    result = {
        "version": VERSION,
        "python": sys.version.split()[0],
        "platform": platform.platform(),
        "machine": platform.machine(),
        "offline_flags": OFFLINE,
        "repeats": repeats,
        "results": {
            "version": stats(version_samples),
            "cached_scan": cached,
            "consumer_decision": decision,
            "policy_invalidation": policy,
            "scan_worker": worker,
        },
        "decisions_parity": decisions_parity,
    }
    text = json.dumps(result, indent=2, sort_keys=True)
    print(text)
    if args.out:
        Path(args.out).write_text(text + "\n", encoding="utf-8")
    return 0 if decisions_parity else 1


if __name__ == "__main__":
    sys.exit(main())

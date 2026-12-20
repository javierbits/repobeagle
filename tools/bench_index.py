#!/usr/bin/env python3
"""Offline benchmark: live fixture scan vs verified local index-cache lookup.

The cache-hit path uses a synthetic verifier so the benchmark needs no official
signing identity or network. It measures lookup/verification plumbing only, not
the cost of a real cosign signature check.
"""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from repobeagle import index_lookup
from repobeagle.core import VERSION


def run_live(fixture: str, report_path: Path) -> float:
    env = dict(os.environ, BEAGLE_NO_UPDATE_CHECK="1")
    start = time.perf_counter()
    subprocess.run(
        [
            sys.executable,
            str(ROOT / "repobeagle.py"),
            "scan",
            fixture,
            "--no-docker",
            "--no-osv",
            "--no-trust",
            "--no-cache",
            "--no-color",
            "--json",
            str(report_path),
        ],
        cwd=ROOT,
        capture_output=True,
        text=True,
        env=env,
        timeout=120,
        check=False,
    )
    return (time.perf_counter() - start) * 1000.0


def main() -> int:
    fixture = "tests/fixtures/trap-npm"
    iterations = 20
    with tempfile.TemporaryDirectory() as td:
        tdp = Path(td)
        os.environ["XDG_CACHE_HOME"] = str(tdp / "cache")
        live_report = tdp / "live.json"
        live_samples = [run_live(fixture, live_report) for _ in range(3)]
        report = json.loads(live_report.read_text(encoding="utf-8"))
        sha = "a" * 40
        meta = report.setdefault("meta", {})
        meta.update(
            {
                "target": "https://github.com/bench/repo.git",
                "ref": sha,
                "commit": sha,
                "scanned_repo": "bench/repo",
                "scanned_sha": sha,
                "index": {"name": "repobeagle", "version": VERSION, "mode": "github"},
            }
        )
        report_bytes = json.dumps(report, indent=2).encode("utf-8")
        bundle_bytes = b'{"synthetic":"benchmark-bundle"}'
        expected = index_lookup.Expected(
            slug="bench/repo",
            sha=sha,
            profile=str(meta.get("profile") or "balanced"),
            privacy_mode=str(meta.get("privacy_mode") or "full"),
            use_docker=False,
            image_identity={"image_digest": None},
            scan_options=dict(meta.get("scan_options") or {}),
            max_age_seconds=index_lookup.index_max_age_seconds(),
        )
        seeded = index_lookup.lookup_public_index(
            expected,
            use_public=True,
            timeout=5.0,
            fetch_bytes=lambda url, **kw: (
                bundle_bytes if url.endswith(".sigstore.json") else report_bytes
            ),
            verify_fn=lambda *a, **k: (True, ""),
        )
        if not seeded.get("ok"):
            print(json.dumps({"error": "cache seed failed", "detail": seeded}), file=sys.stderr)
            return 1
        start = time.perf_counter()
        for _ in range(iterations):
            hit = index_lookup.lookup_public_index(
                expected,
                use_cache=True,
                use_public=False,
                timeout=5.0,
                verify_fn=lambda *a, **k: (True, ""),
            )
            if not hit.get("ok") or hit.get("provenance", {}).get("source") != "local-cache":
                print(json.dumps({"error": "cache hit failed", "detail": hit}), file=sys.stderr)
                return 1
        index_ms = (time.perf_counter() - start) * 1000.0 / iterations
        live_ms = sum(live_samples) / len(live_samples)
        result = {
            "schema": "repobeagle-index-benchmark",
            "schema_version": 1,
            "fixture": fixture,
            "mode": "offline-synthetic-verifier",
            "synthetic_verifier": True,
            "iterations": iterations,
            "live_scan_ms": round(live_ms, 2),
            "index_cache_hit_ms": round(index_ms, 2),
            "speedup": round(live_ms / index_ms, 2) if index_ms > 0 else None,
            "report_sha256": hashlib.sha256(report_bytes).hexdigest(),
            "note": "Local cache hits still re-verify exact bytes with cosign in normal scans; this offline benchmark substitutes a synthetic verifier.",
        }
        print(json.dumps(result, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

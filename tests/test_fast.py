#!/usr/bin/env python3
"""U21 --fast: a declared reduced tier must be labeled on every surface and never silent.

The tier runs agent/privacy checks only (plus gitleaks with --secrets); semgrep, guarddog,
bandit, OSV and trust signals are skipped and named in meta.tiers/notes. A badge that drops
the FAST label for a fast report is rejected by `verify`.
"""

import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import repobeagle as rb

FIXTURE = "tests/fixtures/trap-npm"
fail = 0


def check(name, ok, detail=""):
    global fail
    print(("PASS " if ok else "FAIL ") + name + (f" — {detail}" if detail and not ok else ""))
    if not ok:
        fail = 1


def scan(*args):
    return subprocess.run(
        [sys.executable, "repobeagle.py", "scan", FIXTURE, *args],
        cwd=ROOT,
        capture_output=True,
        text=True,
        timeout=300,
        env=dict(os.environ, XDG_CACHE_HOME=tempfile.mkdtemp()),
    )


def test_declared_tier():
    with tempfile.TemporaryDirectory() as td:
        out = Path(td) / "fast.json"
        t0 = time.time()
        r = scan("--fast", "--no-docker", "--no-cache", "--no-color", "--json", str(out))
        took = time.time() - t0
        d = json.loads(out.read_text(encoding="utf-8"))
        tiers = (d.get("meta") or {}).get("tiers") or {}
        want = set(rb.FAST_SKIPPED_STAGES)
        tools = set((d.get("meta") or {}).get("tools") or {})
        notes = "\n".join(d.get("notes") or [])
        check(
            "fast scan keeps the agent-check verdict (RED fixture)",
            d.get("verdict") == "RED" and r.returncode == 2,
            (d.get("verdict"), r.returncode, r.stderr[-300:]),
        )
        check("fast scan finishes in seconds", took < 30, f"{took:.1f}s")
        check(
            "fast scan declares meta.tiers",
            tiers.get("mode") == "fast" and want <= set(tiers.get("skipped") or []),
            json.dumps(tiers),
        )
        check(
            "fast scan names every skipped stage in notes",
            all(stage in notes for stage in want),
            notes[-500:],
        )
        check(
            "fast scan runs no heavy scanner",
            not (tools & {"semgrep", "guarddog", "bandit"}),
            str(tools),
        )
        check(
            "fast scan runs the agent checks and skips gitleaks by default",
            "agent-checks" in tools and "gitleaks" not in tools,
            str(tools),
        )
        out2 = Path(td) / "fast-secrets.json"
        r2 = scan(
            "--fast", "--secrets", "--no-docker", "--no-cache", "--no-color", "--json", str(out2)
        )
        tools2 = set(
            (json.loads(out2.read_text(encoding="utf-8")).get("meta") or {}).get("tools") or {}
        )
        check(
            "fast scan with --secrets runs gitleaks and agent checks",
            r2.returncode in (0, 1, 2) and {"gitleaks", "agent-checks"} <= tools2,
            str(tools2),
        )
        check(
            "printed report labels the verdict FAST",
            "VERDICT: FAST · RED" in r.stdout and "tier: FAST" in r.stdout,
            r.stdout[-400:],
        )
        check(
            "JSON verdict stays machine-readable", d.get("verdict") == "RED", str(d.get("verdict"))
        )


def test_badge_label():
    with tempfile.TemporaryDirectory() as td:
        fast = Path(td) / "fast.json"
        full = Path(td) / "full.json"
        scan("--fast", "--no-docker", "--no-cache", "--json", str(fast))
        scan("--no-docker", "--no-cache", "--json", str(full))
        ep_f, svg_f = Path(td) / "fast.badge.json", Path(td) / "fast.badge.svg"
        ep_n, svg_n = Path(td) / "full.badge.json", Path(td) / "full.badge.svg"
        for rep, ep, svg in ((fast, ep_f, svg_f), (full, ep_n, svg_n)):
            b = subprocess.run(
                [
                    sys.executable,
                    "tools/make_badge.py",
                    str(rep),
                    "--endpoint",
                    str(ep),
                    "--svg",
                    str(svg),
                ],
                cwd=ROOT,
                capture_output=True,
                text=True,
                timeout=60,
            )
            assert b.returncode == 0, b.stderr
        badge = json.loads(ep_f.read_text(encoding="utf-8"))
        check(
            "fast badge labels FAST",
            badge.get("fast") is True and badge.get("message", "").startswith("FAST · RED"),
            json.dumps(badge),
        )
        check("fast SVG labels FAST", "FAST · RED" in svg_f.read_text(encoding="utf-8"))
        plain = json.loads(ep_n.read_text(encoding="utf-8"))
        check(
            "full badge is unchanged",
            "fast" not in plain and plain.get("message") == "RED",
            json.dumps(plain),
        )
        check("full SVG has no FAST", "FAST" not in svg_n.read_text(encoding="utf-8"))

        meta = json.loads(fast.read_text(encoding="utf-8"))["meta"]
        check(
            "an unlabeled fast badge is a problem",
            "FAST" in (rb.fast_badge_problem(meta, {"message": "RED"}) or ""),
        )
        check("a labeled fast badge passes", rb.fast_badge_problem(meta, badge) is None)
        check(
            "a non-fast report with a non-fast badge passes",
            rb.fast_badge_problem({}, plain) is None,
        )
        check(
            "a badge that claims FAST without a fast report is a problem",
            rb.fast_badge_problem({}, badge) is not None,
        )


def test_inner_env_wiring():
    with tempfile.TemporaryDirectory() as td:
        res = rb.inner(ROOT / FIXTURE, td, fast=True)
        check(
            "inner(fast=True) records the tier",
            (res.get("tiers") or {}).get("mode") == "fast"
            and "semgrep" not in res.get("tools", {}),
            json.dumps(res.get("tiers")),
        )
    with tempfile.TemporaryDirectory() as td:
        old = os.environ.get("BEAGLE_FAST")
        os.environ["BEAGLE_FAST"] = "1"
        try:
            res = rb.inner(ROOT / FIXTURE, td)
        finally:
            if old is None:
                os.environ.pop("BEAGLE_FAST", None)
            else:
                os.environ["BEAGLE_FAST"] = old
        check(
            "the container entry env selects the fast tier",
            (res.get("tiers") or {}).get("mode") == "fast",
            json.dumps(res.get("tiers")),
        )
    with tempfile.TemporaryDirectory() as td:
        res = rb.inner(ROOT / FIXTURE, td, fast=True, secrets=True)
        check(
            "inner(fast=True, secrets=True) runs gitleaks",
            "gitleaks" in (res.get("tools") or {}),
            json.dumps(list(res.get("tools") or {})),
        )
    with tempfile.TemporaryDirectory() as td:
        old = os.environ.get("BEAGLE_SECRETS")
        os.environ["BEAGLE_SECRETS"] = "1"
        try:
            res = rb.inner(ROOT / FIXTURE, td, fast=True)
        finally:
            if old is None:
                os.environ.pop("BEAGLE_SECRETS", None)
            else:
                os.environ["BEAGLE_SECRETS"] = old
        check(
            "the container entry env selects the secrets stage",
            "gitleaks" in (res.get("tools") or {}),
            json.dumps(list(res.get("tools") or {})),
        )


def test_verify_rejects_unlabeled_badge():
    cosign = shutil.which("cosign")
    if not cosign:
        print("SKIP verify --badge rejection (cosign is not installed)")
        return
    work = Path(tempfile.mkdtemp())
    keys = Path(tempfile.mkdtemp())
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
        scan("--fast", "--no-docker", "--no-cache", "--json", str(report))
        bundle = work / "report.sigstore.json"
        subprocess.run(
            [
                cosign,
                "sign-blob",
                "--yes",
                "--key",
                str(keys / "cosign.key"),
                "--bundle",
                str(bundle),
                str(report),
            ],
            capture_output=True,
            text=True,
            check=True,
            env=dict(os.environ, COSIGN_PASSWORD=""),
        )
        bad = work / "badge.json"
        bad.write_text(
            json.dumps(
                {"schemaVersion": 1, "label": "repobeagle", "message": "RED", "color": "red"}
            )
        )
        good = work / "badge-fast.json"
        good.write_text(
            json.dumps(
                {
                    "schemaVersion": 1,
                    "label": "repobeagle",
                    "message": "FAST · RED",
                    "color": "red",
                    "fast": True,
                }
            )
        )
        base = [
            sys.executable,
            "repobeagle.py",
            "verify",
            "--report",
            str(report),
            "--bundle",
            str(bundle),
            "--key",
            str(keys / "cosign.pub"),
            "--no-color",
        ]
        r = subprocess.run(
            base + ["--badge", str(bad)], cwd=ROOT, capture_output=True, text=True, timeout=120
        )
        check(
            "verify rejects a fast report whose badge lacks FAST",
            r.returncode == 1 and "REJECTED" in r.stderr,
            (r.returncode, r.stdout[-300:], r.stderr[-300:]),
        )
        r = subprocess.run(
            base + ["--badge", str(good)], cwd=ROOT, capture_output=True, text=True, timeout=120
        )
        check(
            "verify accepts a correctly labeled fast report",
            r.returncode == 0 and "FAST label present" in r.stdout,
            (r.returncode, r.stdout[-300:], r.stderr[-300:]),
        )
    finally:
        shutil.rmtree(work, ignore_errors=True)
        shutil.rmtree(keys, ignore_errors=True)


if __name__ == "__main__":
    test_declared_tier()
    test_badge_label()
    test_inner_env_wiring()
    test_verify_rejects_unlabeled_badge()
    print("fast-tier tests passed" if not fail else "fast-tier tests FAILED")
    sys.exit(fail)

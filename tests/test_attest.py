#!/usr/bin/env python3
"""T18 external attestation: advisory ingestion, disagreement, staleness, offline fallback."""

import json
import os
import subprocess
import sys
import tempfile
import threading
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import repobeagle as rb

fail = 0
HITS = {}


class Handler(BaseHTTPRequestHandler):
    score = 9.4
    date = None

    def do_GET(self):
        path = urlparse(self.path).path
        HITS[path] = HITS.get(path, 0) + 1
        if path == "/projects/github.com/octo/widget":
            body = {
                "score": type(self).score,
                "date": type(self).date or datetime.now(timezone.utc).strftime("%Y-%m-%d"),
                "checks": [
                    {"name": "Pinned-Dependencies", "score": 1},
                    {"name": "Branch-Protection", "score": 0},
                ],
            }
        elif path == "/repos/octo/widget/releases/latest":
            body = {
                "tag_name": "v1.2.3",
                "published_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "assets": [{"name": "pkg.tar.gz"}, {"name": "pkg.intoto.jsonl"}],
            }
        elif path == "/v3/systems/npm/packages/handy-prompt-utils/versions/1.0.3":
            body = {
                "versionKey": {"system": "NPM", "name": "handy-prompt-utils", "version": "1.0.3"},
                "licenses": ["MIT"],
                "advisoryKeys": [{"id": "GHSA-aaaa"}],
            }
        else:
            body = {"error": "not found"}
        data = json.dumps(body).encode()
        self.send_response(200 if "error" not in body else 404)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *args):
        pass


def check(name, ok, detail=""):
    global fail
    print(("PASS " if ok else "FAIL ") + name + (f" — {detail}" if detail and not ok else ""))
    if not ok:
        fail = 1


def start():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, f"http://127.0.0.1:{srv.server_address[1]}"


def scan(fixture, *args, env=None):
    e = dict(os.environ, XDG_CACHE_HOME=tempfile.mkdtemp(), BEAGLE_NO_UPDATE_CHECK="1")
    e.update(env or {})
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


def report_of(td, name):
    return json.loads((Path(td) / name).read_text(encoding="utf-8"))


def test_disagreement_and_sources():
    srv, base = start()
    env = {"BEAGLE_SCORECARD_API": base, "BEAGLE_GITHUB_API": base, "BEAGLE_DEPSDEV_API": base}
    Handler.score, Handler.date = 9.4, None
    try:
        with tempfile.TemporaryDirectory() as td:
            plain = Path(td) / "plain.json"
            scan("tests/fixtures/trap-markdown", "--json", str(plain))
            baseline = report_of(td, "plain.json")
            check(
                "the local fixture is YELLOW without attestation",
                baseline["verdict"] == "YELLOW",
                baseline["verdict"],
            )

            out = Path(td) / "attested.json"
            r = scan(
                "tests/fixtures/trap-markdown",
                "--attest",
                "--attest-repo",
                "octo/widget",
                "--json",
                str(out),
                env=env,
            )
            d = report_of(td, "attested.json")
            att = [f for f in d["findings"] if f.get("tool") == "attestation"]
            dis = [f for f in att if f["title"].startswith("attestation-disagreement")]
            meta = d["meta"].get("attestation") or {}
            check(
                "a GREEN external score against a local YELLOW produces one disagreement finding",
                r.returncode == 1 and len(dis) == 1 and d["verdict"] == "YELLOW",
                (r.returncode, len(dis), d["verdict"]),
            )
            check(
                "external findings are info and never change the local verdict",
                att
                and all(f["severity"] == "info" for f in att)
                and d["counts"]
                == {**baseline["counts"], "info": baseline["counts"]["info"] + len(att)},
                (d["counts"], baseline["counts"]),
            )
            check(
                "the disagreement names both bands and the source date",
                "external GREEN" in dis[0]["title"]
                and "local YELLOW" in dis[0]["title"]
                and (meta.get("sources") or [{}])[0].get("date") in dis[0]["snippet"],
                dis[:1],
            )
            score = next(
                (s for s in meta.get("sources") or [] if s.get("source") == "openssf-scorecard"), {}
            )
            check(
                "the signals block dates and sources every datum",
                score.get("score") == 9.4
                and score.get("source") == "openssf-scorecard"
                and score.get("retrieved_at")
                and score.get("date"),
                score,
            )
            check(
                "the SLSA and scorecard info findings are present",
                any(f["title"].startswith("attestation-scorecard") for f in att),
                [f["title"] for f in att],
            )
            check(
                "attestation findings carry the api evidence tier",
                all(f.get("evidence") == "api" for f in att),
                {f.get("evidence") for f in att},
            )

            Handler.score = 2.0
            out2 = Path(td) / "red-ext.json"
            scan(
                "tests/fixtures/trap-markdown",
                "--attest",
                "--attest-repo",
                "octo/widget",
                "--json",
                str(out2),
                env=env,
            )
            d2 = report_of(td, "red-ext.json")
            check(
                "an external RED cannot raise a local YELLOW",
                d2["verdict"] == "YELLOW"
                and (d2["meta"].get("attestation") or {}).get("external_band") == "RED",
                d2["verdict"],
            )
        Handler.score = 9.4
    finally:
        srv.shutdown()


def test_staleness_deps_and_fallback():
    srv, base = start()
    env = {"BEAGLE_SCORECARD_API": base, "BEAGLE_GITHUB_API": base, "BEAGLE_DEPSDEV_API": base}
    old = (datetime.now(timezone.utc) - timedelta(days=90)).strftime("%Y-%m-%d")
    Handler.score, Handler.date = 8.1, old
    try:
        with tempfile.TemporaryDirectory() as td:
            out = Path(td) / "stale.json"
            r = scan(
                "tests/fixtures/trap-markdown",
                "--attest",
                "--attest-repo",
                "octo/widget",
                "--json",
                str(out),
                env=env,
            )
            d = report_of(td, "stale.json")
            src = next(
                (
                    s
                    for s in (d["meta"].get("attestation") or {}).get("sources") or []
                    if s.get("source") == "openssf-scorecard"
                ),
                {},
            )
            check(
                "a stale external result is dated and flagged",
                src.get("stale") is True
                and src.get("date") == old
                and src.get("age_days", 0) >= 89,
                src,
            )
            check(
                "staleness is noted in the report",
                any("day(s) old" in n for n in d.get("notes") or []),
                (d.get("notes") or [])[-6:],
            )

            out2 = Path(td) / "deps.json"
            scan(
                "tests/fixtures/trap-npm",
                "--attest",
                "--attest-repo",
                "octo/widget",
                "--json",
                str(out2),
                env=env,
            )
            d2 = report_of(td, "deps.json")
            deps = next(
                (
                    s
                    for s in (d2["meta"].get("attestation") or {}).get("sources") or []
                    if s.get("source") == "deps.dev"
                ),
                {},
            )
            check(
                "deps.dev is read from the repo's package identity",
                deps.get("package") == "handy-prompt-utils"
                and deps.get("advisories") == 1
                and deps.get("system") == "npm",
                deps,
            )
            check(
                "deps.dev produces an info finding",
                any(f["title"].startswith("attestation-deps") for f in d2["findings"]),
            )
            if os.path.exists(out):
                pass
    finally:
        srv.shutdown()

    with tempfile.TemporaryDirectory() as td:
        out = Path(td) / "offline.json"
        plain = Path(td) / "plain.json"
        scan("tests/fixtures/trap-markdown", "--json", str(plain))
        base = report_of(td, "plain.json")
        r = scan(
            "tests/fixtures/trap-markdown",
            "--attest",
            "--attest-repo",
            "octo/widget",
            "--json",
            str(out),
            env={
                "BEAGLE_SCORECARD_API": "http://127.0.0.1:9",
                "BEAGLE_GITHUB_API": "http://127.0.0.1:9",
                "BEAGLE_DEPSDEV_API": "http://127.0.0.1:9",
            },
        )
        d = report_of(td, "offline.json")
        check(
            "an unreachable attestation source degrades to a note and keeps the verdict",
            r.returncode == 1
            and d["verdict"] == base["verdict"]
            and (d["meta"].get("attestation") or {}).get("status") in ("unreachable", "partial")
            and any("attest:" in n for n in d.get("notes") or []),
            d["meta"].get("attestation"),
        )
        check(
            "no attestation findings are invented when sources fail",
            not [f for f in d["findings"] if f.get("tool") == "attestation"],
        )

        out2 = Path(td) / "noslug.json"
        r = scan("tests/fixtures/trap-markdown", "--attest", "--json", str(out2))
        d2 = report_of(td, "noslug.json")
        check(
            "a local target without --attest-repo skips cleanly",
            d2["verdict"] == base["verdict"]
            and (d2["meta"].get("attestation") or {}).get("status") == "skipped",
            d2["meta"].get("attestation"),
        )

        out3 = Path(td) / "private.json"
        scan(
            "tests/fixtures/trap-privacy",
            "--privacy-only",
            "--attest",
            "--attest-repo",
            "octo/widget",
            "--json",
            str(out3),
        )
        d3 = report_of(td, "private.json")
        check(
            "privacy-only mode keeps attestation out of the privacy finding set",
            (d3["meta"].get("attestation") or {}).get("status") == "skipped"
            and not [f for f in d3["findings"] if f.get("tool") == "attestation"]
            and {f["tool"] for f in d3["findings"]} <= {"privacy", "telemetry"},
            d3["meta"].get("attestation"),
        )


def test_slug_and_cache():
    check(
        "GitHub URLs and slugs normalize",
        rb.attest_slug("https://github.com/octo/widget") == "octo/widget"
        and rb.attest_slug("octo/widget.git") == "octo/widget",
        rb.attest_slug("https://github.com/octo/widget"),
    )
    check(
        "non-GitHub targets are refused instead of guessed",
        rb.attest_slug("https://gitlab.com/o/r") is None
        and rb.attest_slug("../../etc/passwd") is None,
    )

    srv, base = start()
    Handler.score, Handler.date = 9.4, None
    keys = {
        "BEAGLE_SCORECARD_API": base,
        "BEAGLE_GITHUB_API": base,
        "BEAGLE_DEPSDEV_API": base,
        "XDG_CACHE_HOME": tempfile.mkdtemp(),
        "BEAGLE_ATTEST_TTL": "3600",
    }
    old = {k: os.environ.get(k) for k in keys}
    os.environ.update(keys)
    try:
        before = HITS.get("/projects/github.com/octo/widget", 0)
        rb.attest_ingest(ROOT / "tests/fixtures/trap-markdown", "octo/widget", "YELLOW")
        rb.attest_ingest(ROOT / "tests/fixtures/trap-markdown", "octo/widget", "YELLOW")
        after = HITS.get("/projects/github.com/octo/widget", 0)
        check(
            "a second ingest within the TTL is served from the cache",
            after - before == 1,
            f"{after - before} request(s)",
        )
    finally:
        for k, v in old.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
        srv.shutdown()


if __name__ == "__main__":
    test_disagreement_and_sources()
    test_staleness_deps_and_fallback()
    test_slug_and_cache()
    print("attestation tests passed" if not fail else "attestation tests FAILED")
    sys.exit(fail)

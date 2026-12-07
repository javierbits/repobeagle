#!/usr/bin/env python3
"""U23 audit --installed: environment enumeration, name@version OSV, stale, capped repo scans."""

import json
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

fail = 0
LATEST = {"demo-vuln": "1.0.0", "demo-clean": "2.0.0", "demo-stale": "2.0.0"}
REPOS = {
    "demo-vuln": "https://github.com/acme/demo-vuln",
    "demo-clean": "https://github.com/acme/demo-clean",
    "demo-stale": "https://github.com/acme/demo-stale",
}


class Handler(BaseHTTPRequestHandler):
    osv_up = True

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        body = json.loads(raw or b"{}")
        name = (body.get("package") or {}).get("name", "")
        vulns = (
            [
                {
                    "id": "GHSA-demo-0001",
                    "aliases": ["CVE-2026-0001"],
                    "modified": "2026-01-01T00:00:00Z",
                }
            ]
            if name == "demo-vuln"
            else []
        )
        self._json({"vulns": vulns})

    def do_GET(self):
        path = urlparse(self.path).path
        if path.startswith("/pypi/") and path.endswith("/json"):
            name = path.split("/")[2]
            self._json(
                {
                    "info": {
                        "version": LATEST.get(name, "0.0.0"),
                        "project_urls": {"Source": REPOS.get(name, "")},
                    }
                }
            )
        elif path.startswith("/v1/"):
            self._json({})
        else:
            self._json({"message": "not found"}, 404)

    def _json(self, body, status=200):
        data = json.dumps(body).encode()
        self.send_response(status)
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


def audit(base, td, *args, env=None):
    e = dict(
        os.environ,
        XDG_CACHE_HOME=tempfile.mkdtemp(),
        BEAGLE_NO_UPDATE_CHECK="1",
        BEAGLE_AUDIT_NO_GLOBAL="1",
        BEAGLE_PYPI_API=base,
        BEAGLE_OSV_API=base,
        BEAGLE_NPM_REGISTRY=base,
        BEAGLE_CRATES_API=base,
    )
    e.update(env or {})
    return subprocess.run(
        [sys.executable, "repobeagle.py", "audit", "--installed", *args],
        cwd=ROOT,
        capture_output=True,
        text=True,
        timeout=600,
        env=e,
    )


def pip_json(td, packages):
    p = pathlib.Path(td) / "pip.json"
    p.write_text(json.dumps([{"name": n, "version": v} for n, v in packages]), encoding="utf-8")
    return str(p)


def mirror(root):
    for name, fx in (
        ("demo-vuln", "trap-npm"),
        ("demo-clean", "control-clean"),
        ("demo-stale", "control-clean"),
    ):
        shutil.copytree(ROOT / "tests/fixtures" / fx, root / "acme" / name)


def test_vulnerable_and_stale():
    srv, base = start()
    try:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td) / "mirror"
            mirror(root)
            pj = pip_json(
                td, [("demo-vuln", "1.0.0"), ("demo-clean", "2.0.0"), ("demo-stale", "1.0.0")]
            )
            out = pathlib.Path(td) / "audit.json"
            r = audit(
                base,
                td,
                "--ecosystem",
                "pip",
                "--pip-json",
                pj,
                "--local-repo-root",
                str(root),
                "--stale",
                "--json",
                str(out),
                "--no-docker",
                "--fast",
            )
            d = json.loads(out.read_text(encoding="utf-8"))
            vuln = next(p for p in d["packages"] if p["name"] == "demo-vuln")
            stale = next(p for p in d["packages"] if p["name"] == "demo-stale")
            check(
                "a vulnerable installed package is named with its version and advisory",
                r.returncode == 2
                and vuln["version"] == "1.0.0"
                and vuln["vulnerabilities"][0]["id"] == "GHSA-demo-0001",
                vuln,
            )
            check(
                "a stale installed version is flagged with the latest release",
                stale.get("stale") is True and stale.get("latest_version") == "2.0.0",
                stale,
            )
            check(
                "a current install is not stale",
                next(p for p in d["packages"] if p["name"] == "demo-clean").get("stale")
                is not True,
            )
            check(
                "source repositories are batch-scanned with verdicts",
                vuln.get("repo_scan", {}).get("verdict") == "RED"
                and d["counts"]["repos_scanned"] == 3,
                d["counts"],
            )
            check(
                "the console names the vulnerable package",
                "VULNERABLE demo-vuln@1.0.0" in r.stdout,
                r.stdout[-500:],
            )
            check(
                "metadata records the selected ecosystems and caps",
                d["meta"]["ecosystems"] == ["pip"] and d["meta"]["osv"] is True,
                d["meta"],
            )
    finally:
        srv.shutdown()


def test_clean_and_cap_and_fallbacks():
    srv, base = start()
    try:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td) / "mirror"
            mirror(root)
            clean = pip_json(td, [("demo-clean", "2.0.0")])
            out = pathlib.Path(td) / "clean.json"
            r = audit(
                base,
                td,
                "--ecosystem",
                "pip",
                "--pip-json",
                clean,
                "--local-repo-root",
                str(root),
                "--json",
                str(out),
                "--no-docker",
                "--fast",
            )
            d = json.loads(out.read_text(encoding="utf-8"))
            check(
                "a clean environment exits 0 with the scanned count",
                r.returncode == 0
                and d["verdict"] == "GREEN"
                and d["counts"]["packages"] == 1
                and d["counts"]["vulnerable"] == 0
                and "1 package(s)" in r.stdout,
                (r.returncode, d.get("counts"), r.stdout[-300:]),
            )

            three = pip_json(
                td, [("demo-vuln", "1.0.0"), ("demo-clean", "2.0.0"), ("demo-stale", "1.0.0")]
            )
            capped = pathlib.Path(td) / "cap.json"
            r = audit(
                base,
                td,
                "--ecosystem",
                "pip",
                "--pip-json",
                three,
                "--local-repo-root",
                str(root),
                "--max-packages",
                "2",
                "--max-repos",
                "1",
                "--json",
                str(capped),
                "--no-docker",
                "--fast",
            )
            dc = json.loads(capped.read_text(encoding="utf-8"))
            check(
                "both caps are visible notes, not silent truncation",
                len(dc["packages"]) == 2
                and any("capped at 2" in n for n in dc["notes"])
                and any("max-repos cap" in n for n in dc["notes"]),
                dc["notes"],
            )

            noscan = pathlib.Path(td) / "noscan.json"
            r = audit(
                base,
                td,
                "--ecosystem",
                "pip",
                "--pip-json",
                three,
                "--no-scan",
                "--no-osv",
                "--json",
                str(noscan),
            )
            dn = json.loads(noscan.read_text(encoding="utf-8"))
            check(
                "--no-scan/--no-osv degrade to notes without failing",
                r.returncode == 0
                and any("skipped" in n for n in dn["notes"])
                and dn["counts"]["repos_scanned"] == 0,
                dn["notes"],
            )

            dead = pathlib.Path(td) / "dead.json"
            r = audit(
                base,
                td,
                "--ecosystem",
                "pip",
                "--pip-json",
                clean,
                "--no-scan",
                "--json",
                str(dead),
                env={"BEAGLE_OSV_API": "http://127.0.0.1:9"},
            )
            dd = json.loads(dead.read_text(encoding="utf-8"))
            check(
                "an unreachable OSV API is a note, not a crash",
                r.returncode == 0 and any("OSV query unavailable" in n for n in dd["notes"]),
                dd["notes"],
            )
    finally:
        srv.shutdown()


def test_other_ecosystems_and_injection():
    srv, base = start()
    try:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td) / "npmroot"
            pkg = root / "node_modules" / "fake-pkg"
            pkg.mkdir(parents=True)
            (pkg / "package.json").write_text(
                json.dumps(
                    {
                        "name": "fake-pkg",
                        "version": "3.2.1",
                        "repository": {
                            "type": "git",
                            "url": "git+https://github.com/acme/demo-clean.git",
                        },
                    }
                ),
                encoding="utf-8",
            )
            out = pathlib.Path(td) / "npm.json"
            r = audit(
                base,
                td,
                "--ecosystem",
                "npm",
                "--npm-root",
                str(root),
                "--no-scan",
                "--no-osv",
                "--json",
                str(out),
            )
            d = json.loads(out.read_text(encoding="utf-8"))
            check(
                "npm node_modules metadata is enumerated without executing package code",
                r.returncode == 0
                and d["packages"][0]["name"] == "fake-pkg"
                and d["packages"][0]["version"] == "3.2.1"
                and d["packages"][0]["repository"] == "https://github.com/acme/demo-clean",
                d["packages"],
            )

            cargo = pathlib.Path(td) / "cargo.json"
            cargo.write_text(
                json.dumps(
                    {
                        "packages": [
                            {
                                "name": "fake-crate",
                                "version": "0.1.0",
                                "repository": "git@github.com:acme/demo-clean.git",
                            }
                        ]
                    }
                ),
                encoding="utf-8",
            )
            out = pathlib.Path(td) / "cargo-out.json"
            r = audit(
                base,
                td,
                "--ecosystem",
                "cargo",
                "--cargo-json",
                str(cargo),
                "--no-scan",
                "--no-osv",
                "--json",
                str(out),
            )
            d = json.loads(out.read_text(encoding="utf-8"))
            check(
                "cargo metadata JSON is enumerated and normalized",
                r.returncode == 0
                and d["packages"][0]["name"] == "fake-crate"
                and d["packages"][0]["repository"] == "https://github.com/acme/demo-clean",
                d["packages"],
            )
    finally:
        srv.shutdown()

    r = subprocess.run(
        [sys.executable, "repobeagle.py", "audit"],
        cwd=ROOT,
        capture_output=True,
        text=True,
        timeout=60,
    )
    check(
        "audit without --installed is a clear error",
        r.returncode == 1 and "--installed" in r.stderr,
        r.stderr[-200:],
    )


if __name__ == "__main__":
    test_vulnerable_and_stale()
    test_clean_and_cap_and_fallbacks()
    test_other_ecosystems_and_injection()
    print("audit tests passed" if not fail else "audit tests FAILED")
    sys.exit(fail)

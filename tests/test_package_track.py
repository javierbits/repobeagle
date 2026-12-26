#!/usr/bin/env python3
"""Phase 4: tracked package digests, observations and `audit --installed --track`."""

import contextlib
import io
import json
import os
import pathlib
import subprocess
import sys
import tempfile
from types import SimpleNamespace

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from repobeagle import product
from repobeagle.local_inventory import LocalInventory
from repobeagle.observations import get_observation
from repobeagle.package_track import track_installed_packages

os.environ["BEAGLE_AUDIT_NO_GLOBAL"] = "1"

fail = 0


def check(name, ok, detail=""):
    global fail
    print(("PASS " if ok else "FAIL ") + name + (f" — {detail}" if detail and not ok else ""))
    if not ok:
        fail = 1


def args_for(td, **overrides):
    base = dict(
        root=str(td),
        ecosystem=None,
        npm_root=None,
        pip_json=None,
        cargo_json=None,
        pip_site_dirs=None,
        max_packages=100,
        no_scan=True,
        no_osv=True,
        no_state=False,
        db=None,
    )
    base.update(overrides)
    return SimpleNamespace(**base)


def make_npm(td):
    root = pathlib.Path(td) / "npmroot"
    pkg = root / "node_modules" / "demo-pkg"
    (pkg / "__pycache__").mkdir(parents=True)
    (pkg / "package.json").write_text(
        json.dumps({"name": "demo-pkg", "version": "1.0.0"}), encoding="utf-8"
    )
    (pkg / "index.js").write_text("console.log(1)\n", encoding="utf-8")
    (pkg / "__pycache__" / "junk.pyc").write_bytes(b"pyc")
    (pkg / "stray.pyc").write_bytes(b"pyc")
    return root, pkg


def make_pip(td):
    site = pathlib.Path(td) / "site"
    pkg = site / "demo_pkg"
    pkg.mkdir(parents=True)
    (pkg / "__init__.py").write_text("VALUE = 1\n", encoding="utf-8")
    (pkg / "mod.py").write_text("def f():\n    return 2\n", encoding="utf-8")
    (pkg / "__pycache__").mkdir()
    (pkg / "__pycache__" / "mod.cpython-312.pyc").write_bytes(b"pyc")
    di = site / "demo_pkg-2.0.0.dist-info"
    di.mkdir()
    (di / "METADATA").write_text(
        "Metadata-Version: 2.1\nName: demo-pkg\nVersion: 2.0.0\n", encoding="utf-8"
    )
    (di / "RECORD").write_text(
        "\n".join(
            [
                "demo_pkg/__init__.py,,",
                "demo_pkg/mod.py,,",
                "demo_pkg/__pycache__/mod.cpython-312.pyc,,",
                "demo_pkg-2.0.0.dist-info/METADATA,,",
                "demo_pkg-2.0.0.dist-info/RECORD,,",
                "../../../bin/demo-script,,",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    # A dist-info without RECORD must be incomplete/YELLOW.
    nr = site / "norecord-1.0.0.dist-info"
    nr.mkdir()
    (nr / "METADATA").write_text(
        "Metadata-Version: 2.1\nName: norecord\nVersion: 1.0.0\n", encoding="utf-8"
    )
    pip_json = pathlib.Path(td) / "pip.json"
    pip_json.write_text(
        json.dumps(
            [
                {"name": "demo-pkg", "version": "2.0.0"},
                {"name": "norecord", "version": "1.0.0"},
                {"name": "absent-pkg", "version": "9.9.9"},
            ]
        ),
        encoding="utf-8",
    )
    return site, pip_json


def make_cargo(td):
    crate = pathlib.Path(td) / "crate"
    (crate / "src").mkdir(parents=True)
    (crate / "target" / "debug").mkdir(parents=True)
    (crate / ".git").mkdir()
    (crate / "Cargo.toml").write_text("[package]\nname='demo-crate'\n", encoding="utf-8")
    (crate / "src" / "lib.rs").write_text("pub fn x() {}\n", encoding="utf-8")
    (crate / "target" / "debug" / "out.bin").write_bytes(b"target")
    (crate / ".git" / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
    cargo_json = pathlib.Path(td) / "cargo.json"
    cargo_json.write_text(
        json.dumps(
            {
                "packages": [
                    {
                        "name": "demo-crate",
                        "version": "0.1.0",
                        "manifest_path": str(crate / "Cargo.toml"),
                    },
                    {
                        "name": "missing-crate",
                        "version": "0.2.0",
                        "manifest_path": str(pathlib.Path(td) / "gone" / "Cargo.toml"),
                    },
                ]
            }
        ),
        encoding="utf-8",
    )
    return crate, cargo_json


def test_npm_and_tamper_and_pyc():
    with tempfile.TemporaryDirectory() as td:
        td = pathlib.Path(td)
        root, pkg = make_npm(td)
        db = td / "state" / "inventory.sqlite3"
        inv = LocalInventory(db)
        a = args_for(td, ecosystem=["npm"], npm_root=str(root), db=str(db))
        first = track_installed_packages(a, inventory=inv, now=1000.0)
        pkg_rec = first["packages"][0] if first["packages"] else {}
        obs = get_observation(inv, "package", "npm:demo-pkg@1.0.0") or {}
        check(
            "npm package is hashed from record source and recorded as a YELLOW observation",
            first["count"] == 1
            and pkg_rec.get("complete") is True
            and str(pkg_rec.get("digest", "")).startswith("sha256:")
            and pkg_rec.get("verdict") == "YELLOW"
            and pkg_rec.get("outcome") == "INSUFFICIENT"
            and obs.get("digest") == pkg_rec.get("digest")
            and obs.get("digest_kind") == "package-tree"
            and obs.get("outcome") == "INSUFFICIENT"
            and obs.get("verdict") == "YELLOW"
            and obs.get("claims", {}).get("version") == "1.0.0",
            (pkg_rec, obs),
        )
        member_paths = [m["path"] for m in pkg_rec.get("members") or []]
        check(
            "__pycache__ and .pyc files are ignored and recorded in coverage",
            all("__pycache__" not in p and not p.endswith(".pyc") for p in member_paths)
            and pkg_rec.get("coverage", {}).get("excluded", {}).get("pyc", 0) >= 1
            and pkg_rec.get("coverage", {}).get("excluded", {}).get("dirs", 0) >= 1
            and "*.pyc" in (pkg_rec.get("coverage", {}).get("skipped_patterns") or []),
            pkg_rec.get("coverage"),
        )
        # Changing ignored files does not change the digest.
        (pkg / "stray.pyc").write_bytes(b"other pyc")
        (pkg / "__pycache__" / "new.pyc").write_bytes(b"new")
        again = track_installed_packages(a, inventory=inv, now=1100.0)
        check(
            "ignored .pyc changes leave the package digest unchanged",
            again["packages"][0]["digest"] == pkg_rec["digest"]
            and "changed_same_version" not in again["packages"][0]["reasons"],
            again["packages"][0],
        )
        # Same-version tamper is flagged.
        (pkg / "index.js").write_text("console.log(2)\n", encoding="utf-8")
        tampered = track_installed_packages(a, inventory=inv, now=1200.0)
        t_pkg = tampered["packages"][0]
        t_obs = get_observation(inv, "package", "npm:demo-pkg@1.0.0") or {}
        check(
            "same-version tamper is flagged changed_same_version and changes state",
            t_pkg["digest"] != pkg_rec["digest"]
            and "changed_same_version" in t_pkg["reasons"]
            and t_obs.get("change_state") == "changed"
            and t_obs.get("digest") == t_pkg["digest"],
            (t_pkg, t_obs),
        )
        before_doc = product.status(inv)
        with contextlib.redirect_stdout(io.StringIO()):
            rc_before = product.cmd_status(SimpleNamespace(db=str(db), check=False, json=False))
        approve = subprocess.run(
            [
                sys.executable,
                "repobeagle.py",
                "inventory",
                "--db",
                str(db),
                "approve",
                "package",
                "npm:demo-pkg@1.0.0",
            ],
            cwd=ROOT,
            capture_output=True,
            text=True,
            timeout=120,
            env={
                **os.environ,
                "XDG_STATE_HOME": str(td / "statehome"),
                "BEAGLE_NO_UPDATE_CHECK": "1",
            },
        )
        approved_obs = get_observation(inv, "package", "npm:demo-pkg@1.0.0") or {}
        after_doc = product.status(inv)
        with contextlib.redirect_stdout(io.StringIO()):
            rc_after = product.cmd_status(SimpleNamespace(db=str(db), check=False, json=False))
        check(
            "inventory approve resolves package observation_attention and status exit",
            approve.returncode == 0
            and bool(before_doc.get("observation_attention"))
            and rc_before == 1
            and approved_obs.get("change_state") == "unchanged"
            and approved_obs.get("approved_digest") == t_obs.get("digest")
            and approved_obs.get("change_pending") is False
            and after_doc.get("observation_attention") == []
            and rc_after == 0,
            (
                approve.returncode,
                approve.stderr,
                before_doc.get("observation_attention"),
                rc_before,
                approved_obs,
                after_doc.get("observation_attention"),
                rc_after,
            ),
        )
        # Deterministic return dict for identical inputs/now.
        r1 = track_installed_packages(a, inventory=inv, now=1300.0)
        r2 = track_installed_packages(a, inventory=inv, now=1300.0)
        check("package tracking output is deterministic", r1 == r2, (r1, r2))


def test_pip_and_cargo():
    with tempfile.TemporaryDirectory() as td:
        td = pathlib.Path(td)
        site, pip_json = make_pip(td)
        db = td / "state" / "inventory.sqlite3"
        inv = LocalInventory(db)
        a = args_for(
            td,
            ecosystem=["pip"],
            pip_json=str(pip_json),
            pip_site_dirs=[str(site)],
            db=str(db),
        )
        res = track_installed_packages(a, inventory=inv, now=1000.0)
        by_name = {p["name"]: p for p in res["packages"]}
        good = by_name.get("demo-pkg") or {}
        norecord = by_name.get("norecord") or {}
        absent = by_name.get("absent-pkg") or {}
        check(
            "pip dist-info RECORD files are hashed with .pyc skipped",
            good.get("complete") is True
            and any(m["path"] == "demo_pkg/mod.py" for m in good.get("members") or [])
            and all(
                "__pycache__" not in m["path"] and not m["path"].endswith(".pyc")
                for m in good.get("members") or []
            )
            and (get_observation(inv, "package", "pip:demo-pkg@2.0.0") or {}).get("digest")
            == good.get("digest"),
            good,
        )
        check(
            "pip console-script RECORD entries outside site root are skipped, not incomplete",
            good.get("complete") is True
            and good.get("coverage", {}).get("outside_root") == 1
            and not any(
                "outside_root" in r or "record_path" in r for r in good.get("reasons") or []
            ),
            (good.get("reasons"), good.get("coverage")),
        )
        # A file added under the package dir that RECORD does not list changes the digest.
        (site / "demo_pkg" / "extra.py").write_text("EXTRA = 1\n", encoding="utf-8")
        res_extra = track_installed_packages(a, inventory=inv, now=1100.0)
        extra_pkg = {p["name"]: p for p in res_extra["packages"]}.get("demo-pkg") or {}
        check(
            "unlisted files under the package dir are hashed and reported in coverage",
            extra_pkg.get("complete") is True
            and extra_pkg.get("digest") != good.get("digest")
            and "demo_pkg/extra.py" in (extra_pkg.get("coverage", {}).get("unlisted_files") or [])
            and any(m["path"] == "demo_pkg/extra.py" for m in extra_pkg.get("members") or [])
            and "changed_same_version" in (extra_pkg.get("reasons") or []),
            (extra_pkg.get("coverage"), extra_pkg.get("reasons")),
        )
        check(
            "missing RECORD and missing dist-info are incomplete YELLOW",
            norecord.get("complete") is False
            and "missing_record" in (norecord.get("reasons") or [])
            and norecord.get("verdict") == "YELLOW"
            and absent.get("complete") is False
            and "missing_dist_info" in (absent.get("reasons") or [])
            and absent.get("verdict") == "YELLOW"
            and res["incomplete"] == 2,
            (norecord, absent, res["incomplete"]),
        )

    with tempfile.TemporaryDirectory() as td:
        td = pathlib.Path(td)
        _crate, cargo_json = make_cargo(td)
        db = td / "state" / "inventory.sqlite3"
        inv = LocalInventory(db)
        a = args_for(td, ecosystem=["cargo"], cargo_json=str(cargo_json), db=str(db))
        res = track_installed_packages(a, inventory=inv, now=1000.0)
        by_name = {p["name"]: p for p in res["packages"]}
        good = by_name.get("demo-crate") or {}
        missing = by_name.get("missing-crate") or {}
        paths = [m["path"] for m in good.get("members") or []]
        check(
            "cargo hashes dirname(manifest_path) excluding target/ and .git/",
            good.get("complete") is True
            and "Cargo.toml" in paths
            and "src/lib.rs" in paths
            and all(not p.startswith("target/") and not p.startswith(".git/") for p in paths)
            and sorted(good.get("coverage", {}).get("skipped_dirs") or [])
            == [".git", "__pycache__", "target"],
            good,
        )
        check(
            "missing cargo package path is incomplete YELLOW",
            missing.get("complete") is False
            and "missing_path" in (missing.get("reasons") or [])
            and missing.get("verdict") == "YELLOW",
            missing,
        )


def test_audit_cli_track():
    with tempfile.TemporaryDirectory() as td:
        td = pathlib.Path(td)
        root, _pkg = make_npm(td)
        env = dict(
            os.environ,
            XDG_CACHE_HOME=str(td / "cache"),
            XDG_STATE_HOME=str(td / "statehome"),
            BEAGLE_NO_UPDATE_CHECK="1",
            BEAGLE_AUDIT_NO_GLOBAL="1",
        )
        db = td / "state" / "inventory.sqlite3"
        out = td / "audit.json"
        base_cmd = [
            sys.executable,
            "repobeagle.py",
            "audit",
            "--installed",
            "--ecosystem",
            "npm",
            "--npm-root",
            str(root),
            "--no-scan",
            "--no-osv",
            "--no-color",
        ]
        plain = subprocess.run(
            base_cmd + ["--json", str(td / "plain.json")],
            cwd=ROOT,
            capture_output=True,
            text=True,
            timeout=120,
            env=env,
        )
        tracked = subprocess.run(
            base_cmd + ["--track", "--db", str(db), "--json", str(out)],
            cwd=ROOT,
            capture_output=True,
            text=True,
            timeout=120,
            env=env,
        )
        doc = json.loads(out.read_text(encoding="utf-8")) if out.is_file() else {}
        tracked_doc = doc.get("tracked") or {}
        check(
            "audit --installed --track adds tracked summary and keeps exit code",
            plain.returncode == 0
            and tracked.returncode == plain.returncode
            and "tracked" not in json.loads((td / "plain.json").read_text(encoding="utf-8"))
            and tracked_doc.get("count") == 1
            and tracked_doc.get("packages", [{}])[0].get("locator") == "npm:demo-pkg@1.0.0"
            and "tracked 1 package(s)" in tracked.stdout,
            (plain.returncode, tracked.returncode, tracked.stdout, doc.get("tracked")),
        )
        inv = LocalInventory(db)
        obs = get_observation(inv, "package", "npm:demo-pkg@1.0.0")
        check(
            "audit --installed --track records a package observation",
            obs is not None
            and obs.get("digest") == tracked_doc.get("packages", [{}])[0].get("digest"),
            obs,
        )


if __name__ == "__main__":
    test_npm_and_tamper_and_pyc()
    test_pip_and_cargo()
    test_audit_cli_track()
    print("package-track tests passed" if not fail else "package-track tests FAILED")
    sys.exit(fail)

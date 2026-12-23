#!/usr/bin/env python3
"""T26: private local SQLite inventory, copies, verification, migration, forget and prune."""

import hashlib
import json
import os
import subprocess
import sys
import tempfile
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
import repobeagle.local_inventory as invmod
from repobeagle.local_inventory import InventoryError, LocalInventory, default_inventory_path

fail = 0


def check(name, ok, detail=""):
    global fail
    print(("PASS " if ok else "FAIL ") + name + (f" — {detail}" if detail and not ok else ""))
    if not ok:
        fail = 1


def sha(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


# default paths respect XDG roots and documented macOS location
p_linux = default_inventory_path(
    platform="linux", env={"XDG_STATE_HOME": "/tmp/state", "HOME": "/home/u"}
)
p_fallback = default_inventory_path(platform="linux", env={"HOME": "/home/u"})
p_mac = default_inventory_path(platform="darwin", env={"HOME": "/Users/u"})
check(
    "XDG_STATE_HOME used for Linux inventory",
    str(p_linux) == "/tmp/state/repobeagle/inventory.sqlite3",
    p_linux,
)
check(
    "Linux fallback state path documented",
    str(p_fallback) == "/home/u/.local/state/repobeagle/inventory.sqlite3",
    p_fallback,
)
check(
    "macOS documented Application Support location",
    str(p_mac) == "/Users/u/Library/Application Support/Repobeagle/inventory.sqlite3",
    p_mac,
)
check("inventory path distinct from results cache", "cache" not in str(p_linux).lower())

with tempfile.TemporaryDirectory() as td:
    td = Path(td)
    db = td / "state" / "repobeagle" / "inventory.sqlite3"
    inv = LocalInventory(db)
    check(
        "inventory creates private state directory and database",
        oct(db.parent.stat().st_mode & 0o777) == "0o700"
        and oct(db.stat().st_mode & 0o777) == "0o600",
    )
    check(
        "schema version and integrity recorded",
        inv.schema_version_now() == invmod.SCHEMA_VERSION and inv.integrity_check()["ok"],
    )

    # three copies of one digest: one shared fact set and three verified location checks
    data = b"shared artifact bytes\n"
    digest = sha(data)
    copies = []
    for i in range(3):
        p = td / "copies" / f"copy-{i}.bin"
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(data)
        copies.append(p)
    reg = inv.register_artifact(
        digest,
        size=len(data),
        facts={"model_family": "test", "shared": True},
        ecosystem="hf",
        package_name="owner/model",
        package_version="1.0",
        origin="hf://owner/model",
        resolved_revision="a" * 40,
        source_versions={"repobeagle": "1.205.1"},
        ruleset_version="r1",
        policy_version="p1",
        findings_summary={"critical": 0, "result": "ALLOW"},
        findings=[{"rule_id": "r1", "rule_family": "privacy", "severity": "low", "count": 2}],
        current_action="ALLOW",
        dependencies=[
            {"name": "dep", "ecosystem": "pypi", "constraint": "==1.0", "kind": "runtime"}
        ],
        receipt={
            "digest": digest,
            "receipt_sha256": "sha256:" + "a" * 64,
            "bundle_sha256": "sha256:" + "b" * 64,
            "signer_reference": "issuer/key",
            "issued_at": "2026-01-01T00:00:00Z",
            "expires_at": "2026-01-02T00:00:00Z",
            "status": "valid",
            "json": {"schema": "repobeagle-receipt"},
        },
        locations=[{"path": str(p)} for p in copies],
    )
    art_id = reg["artifact_id"]
    detail = inv.show(art_id)
    conn = inv._connect()
    try:
        blob_count = conn.execute(
            "SELECT COUNT(*) AS c FROM blobs WHERE digest=?", (digest,)
        ).fetchone()["c"]
        loc_count = conn.execute(
            "SELECT COUNT(*) AS c FROM locations WHERE artifact_id=?", (art_id,)
        ).fetchone()["c"]
        art_count = conn.execute(
            "SELECT COUNT(*) AS c FROM artifact_versions WHERE digest=?", (digest,)
        ).fetchone()["c"]
    finally:
        conn.close()
    check(
        "three copies share one blob fact set and one artifact version",
        blob_count == 1 and art_count == 1 and loc_count == 3,
        (blob_count, art_count, loc_count),
    )
    check(
        "each copy is verified before asserting a match",
        all(
            loc["status"] == "match" and loc["observed_digest"] == digest
            for loc in detail["locations"]
        ),
        detail["locations"],
    )
    check(
        "dependencies, receipts, inspections and findings stored",
        len(detail["dependencies"]) == 1
        and len(detail["receipts"]) == 1
        and len(detail["inspections"]) == 1
        and len(detail["findings"]) == 1
        and detail["blob"]["facts"]["shared"] is True,
    )
    check(
        "indexes by rule family and digest work",
        len(inv.list_artifacts(rule_family="privacy")) == 1
        and len(inv.list_artifacts(digest=digest)) == 1,
    )

    # moved, deleted, modified and inaccessible copies
    locs = {loc["path"]: loc for loc in detail["locations"]}
    loc0 = locs[str(copies[0])]
    moved_path = td / "copies" / "moved.bin"
    copies[0].rename(moved_path)
    moved = inv.move_location(loc0["id"], moved_path)
    check(
        "moved path verified and history recorded",
        moved["path"] == str(moved_path)
        and moved["status"] == "match"
        and moved["moved_from"] == str(copies[0])
        and any(
            h["old_path"] == str(copies[0]) and h["new_path"] == str(moved_path)
            for h in inv.show(art_id)["location_history"]
        ),
    )
    copies[1].unlink()
    copies[2].write_bytes(b"modified bytes")
    inaccessible_dir = td / "copies" / "directory-not-file"
    inaccessible_dir.mkdir()
    inv.add_location(art_id, inaccessible_dir)
    check_res = inv.check_locations(art_id)
    by_path = {loc["path"]: loc for loc in check_res["locations"]}
    check("deleted copy marked missing", by_path[str(copies[1])]["status"] == "missing")
    check(
        "modified copy marked modified with observed digest",
        by_path[str(copies[2])]["status"] == "modified"
        and by_path[str(copies[2])]["observed_digest"] == sha(b"modified bytes"),
    )
    check(
        "inaccessible copy marked inaccessible",
        by_path[str(inaccessible_dir)]["status"] == "inaccessible",
    )
    check("moved copy still matches", by_path[str(moved_path)]["status"] == "match")
    check(
        "missing-files filter finds artifact",
        any(a["id"] == art_id for a in inv.list_artifacts(missing_files=True)),
    )
    check("import verifies supplied digest before asserting match", end="") if False else None
    wrong_file = td / "wrong.bin"
    wrong_file.write_bytes(b"different")
    try:
        inv.import_file(wrong_file, digest=digest)
        check("import with mismatched digest refused", False)
    except InventoryError as ex:
        check("import with mismatched digest refused", ex.code == "digest_mismatch")
    imported = inv.import_file(wrong_file, ecosystem="file", current_action="REVIEW")
    check(
        "explicit import verifies actual digest and records location",
        imported["digest"] == sha(b"different")
        and inv.show(imported["artifact_id"])["locations"][0]["status"] == "match",
    )

    # redacted export excludes private paths and raw snippets
    redacted = inv.export_redacted()
    red_text = json.dumps(redacted)
    check(
        "redacted export omits private paths",
        str(td) not in red_text and "copies/" not in red_text and redacted["redacted"] is True,
    )
    check(
        "redacted export keeps digests, actions, statuses and receipts",
        digest in red_text
        and "ALLOW" in red_text
        and "match" in red_text
        and "receipt_sha256" in red_text,
    )

    # forget without deleting files; shared blob survives while another artifact references it
    other = inv.register_artifact(
        digest,
        ecosystem="oci",
        package_name="img",
        origin="oci://reg/img",
        locations=[{"path": str(copies[2])}],
        facts={"shared": True},
    )
    forgotten = inv.forget(art_id)
    check(
        "forget removes records only and never deletes files",
        forgotten["files_deleted"] == 0
        and copies[2].exists()
        and moved_path.exists()
        and inv.show(art_id) is None,
    )
    check(
        "shared blob retained while another artifact references digest",
        not forgotten["blob_removed"] and inv.show(other["artifact_id"])["digest"] == digest,
    )
    forgotten2 = inv.forget(other["artifact_id"])
    check(
        "orphan blob fact row removed after last artifact forgotten",
        forgotten2["blob_removed"] and copies[2].exists(),
    )

    # prune missing locations, dry run, purge staged blobs with reference checks
    p_keep = td / "prune" / "keep.bin"
    p_keep.parent.mkdir(parents=True)
    p_keep.write_bytes(b"prune bytes")
    d_prune = sha(b"prune bytes")
    a_prune = inv.register_artifact(
        d_prune, ecosystem="file", current_action="ALLOW", locations=[{"path": str(p_keep)}]
    )
    p_gone = td / "prune" / "gone.bin"
    p_gone.write_bytes(b"gone bytes")
    d_gone = sha(b"gone bytes")
    a_gone = inv.register_artifact(
        d_gone, ecosystem="file", current_action="ALLOW", locations=[{"path": str(p_gone)}]
    )
    p_gone.unlink()
    inv.check_locations(a_gone["artifact_id"])
    dry = inv.prune(missing_files=True, dry_run=True)
    check(
        "prune --dry-run reports without changing records",
        dry["dry_run"]
        and a_gone["artifact_id"] in dry["artifacts_removed"]
        and inv.show(a_gone["artifact_id"]) is not None,
        dry,
    )
    pruned = inv.prune(missing_files=True)
    check(
        "prune removes missing location and empty artifact records only",
        a_gone["artifact_id"] in pruned["artifacts_removed"]
        and inv.show(a_gone["artifact_id"]) is None
        and p_keep.exists(),
    )
    # staged blob files: referenced kept, unreferenced removed only with confirm
    store_dir = td / "store"

    def staged_file(digest):
        algo, hexpart = digest.split(":", 1)
        p = store_dir / "blobs" / algo / hexpart[:2] / hexpart
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(b"staged")
        return p

    staged_ref = staged_file(d_prune)
    orphan_digest = sha(b"orphan staged blob")
    staged_orphan = staged_file(orphan_digest)
    try:
        inv.purge_staged_blobs(store_dir=store_dir, confirm=False)
        check("purge staged blobs requires distinct confirmation", False)
    except InventoryError as ex:
        check(
            "purge staged blobs requires distinct confirmation",
            ex.code == "purge_requires_confirmation",
        )
    purge_dry = inv.purge_staged_blobs(store_dir=store_dir, confirm=False, dry_run=True)
    check(
        "purge dry-run reports without deleting",
        staged_orphan.exists() and orphan_digest in purge_dry["removed"],
    )
    purge = inv.purge_staged_blobs(store_dir=store_dir, confirm=True)
    check(
        "purge removes only unreferenced staged blobs inside store",
        not staged_orphan.exists()
        and staged_ref.exists()
        and d_prune in purge["referenced"]
        and orphan_digest in purge["removed"],
        purge,
    )

    # reassessment history, job log, date/action filters, backup/restore, disk usage
    re1 = inv.record_reassessment(
        a_prune["artifact_id"],
        old_action="ALLOW",
        new_action="REVIEW",
        reason="advisory",
        policy_version="p2",
        ruleset_version="r2",
        details={"advisory": "x"},
    )
    re2 = inv.record_reassessment(
        a_prune["artifact_id"],
        old_action="ALLOW",
        new_action="REVIEW",
        reason="advisory",
        policy_version="p2",
    )
    check(
        "reassessment persisted and duplicate alert deduplicated",
        re1["inserted"]
        and not re2["inserted"]
        and len(inv.show(a_prune["artifact_id"])["reassessments"]) == 1,
    )
    check(
        "current action and filters updated",
        inv.show(a_prune["artifact_id"])["current_action"] == "REVIEW"
        and len(inv.list_artifacts(current_action="REVIEW", digest=d_prune)) == 1
        and len(inv.list_artifacts(ecosystem="file", digest=d_prune)) == 1,
    )
    today = datetime.fromtimestamp(time.time(), tz=timezone.utc).strftime("%Y-%m-%d")
    check("date filter works", len(inv.list_artifacts(date=today)) >= 1)
    job_id = inv.record_job(
        "inventory-test",
        artifact_id=a_prune["artifact_id"],
        status="completed",
        details={"ok": True},
    )
    check("job recorded", job_id > 0)
    usage = inv.disk_usage()
    check(
        "disk usage reports database files and counts",
        usage["total_bytes"] > 0 and usage["counts"]["artifacts"] >= 1,
    )
    backup_path = td / "backup" / "inventory.sqlite3"
    backup = inv.backup_to(backup_path)
    check(
        "backup produces private consistent copy",
        backup["integrity"]["ok"] and oct(backup_path.stat().st_mode & 0o777) == "0o600",
    )
    restored = LocalInventory(backup_path)
    check(
        "restored backup preserves artifacts and reassessments",
        restored.show(a_prune["artifact_id"]) is not None
        and len(restored.show(a_prune["artifact_id"])["reassessments"]) == 1,
    )

# interrupted migration rolls back that migration and recovers
with tempfile.TemporaryDirectory() as td:
    db = Path(td) / "mig" / "inventory.sqlite3"
    bad_migrations = list(invmod.MIGRATIONS) + [
        (
            invmod.SCHEMA_VERSION + 1,
            ["CREATE TABLE interrupted_table (x INTEGER)", "THIS IS NOT VALID SQL"],
        )
    ]
    try:
        LocalInventory(db, migrations=bad_migrations)
        check("interrupted migration raises", False)
    except Exception:
        check("interrupted migration raises", True)
    partial = LocalInventory(db)
    check(
        "failed migration rolled back and prior schema intact",
        partial.schema_version_now() == invmod.SCHEMA_VERSION and partial.integrity_check()["ok"],
    )
    conn = partial._connect()
    try:
        tables = {
            r[0]
            for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
        }
    finally:
        conn.close()
    check("no partial migration table remains", "interrupted_table" not in tables)

# concurrent acquisition/writers stay consistent
with tempfile.TemporaryDirectory() as td:
    td = Path(td)
    inv = LocalInventory(td / "state" / "inventory.sqlite3")
    errors = []

    def worker(i):
        try:
            p = td / f"w{i}.bin"
            data = f"worker {i}".encode()
            p.write_bytes(data)
            inv.register_artifact(
                sha(data),
                ecosystem="file",
                package_name=f"w{i}",
                locations=[{"path": str(p)}],
                facts={"i": i},
            )
            if i % 3 == 0:
                inv.add_location(1, td / f"extra{i}.bin", verify=False)
        except Exception as ex:
            errors.append(ex)

    threads = [threading.Thread(target=worker, args=(i,)) for i in range(10)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    check(
        "concurrent acquisition is consistent under single-writer coordination",
        not errors and inv.integrity_check()["ok"] and len(inv.list_artifacts()) >= 10,
        errors[:1],
    )


# CLI inventory import/list/show/forget/prune with XDG_STATE_HOME
def run_cli(*args, env=None):
    e = dict(os.environ)
    if env:
        e.update(env)
    return subprocess.run(
        [sys.executable, "repobeagle.py", "inventory", *args],
        cwd=ROOT,
        capture_output=True,
        text=True,
        timeout=120,
        env=e,
    )


with tempfile.TemporaryDirectory() as td:
    td = Path(td)
    env = {"XDG_STATE_HOME": str(td / "state"), "XDG_CACHE_HOME": str(td / "cache")}
    f = td / "import-me.bin"
    f.write_bytes(b"cli import bytes")
    digest = sha(b"cli import bytes")
    r = run_cli(
        "import",
        str(f),
        "--ecosystem",
        "pypi",
        "--name",
        "pkg",
        "--version",
        "1.0",
        "--action",
        "ALLOW",
        "--digest",
        digest,
        "--json",
        str(td / "import.json"),
        env=env,
    )
    check(
        "inventory CLI import verifies and records",
        r.returncode == 0
        and json.loads((td / "import.json").read_text())["imported"][0]["digest"] == digest,
        (r.returncode, r.stderr),
    )
    r_bad = run_cli("import", str(f), "--digest", "sha256:" + "0" * 64, env=env)
    check(
        "inventory CLI import rejects digest mismatch",
        r_bad.returncode == 1 and "does not match" in r_bad.stderr,
        r_bad.stderr,
    )
    r = run_cli(
        "list", "--ecosystem", "pypi", "--action", "ALLOW", "--json", str(td / "list.json"), env=env
    )
    listed = json.loads((td / "list.json").read_text())["artifacts"]
    check(
        "inventory CLI list filters by ecosystem and action",
        r.returncode == 0 and len(listed) == 1 and listed[0]["package_name"] == "pkg",
        (r.returncode, r.stderr, listed),
    )
    art_id = listed[0]["id"]
    r = run_cli("show", str(art_id), "--json", str(td / "show.json"), env=env)
    shown = json.loads((td / "show.json").read_text())
    check(
        "inventory CLI show includes locations and facts",
        r.returncode == 0
        and shown["locations"][0]["status"] == "match"
        and shown["blob"]["facts"] is not None,
    )
    r = run_cli("list", "--redacted", env=env)
    check(
        "inventory CLI redacted export omits paths",
        r.returncode == 0 and str(f) not in r.stdout and digest in r.stdout,
    )
    r = run_cli("forget", str(art_id), "--json", str(td / "forget.json"), env=env)
    check(
        "inventory CLI forget removes records without deleting file",
        r.returncode == 0
        and f.exists()
        and json.loads((td / "forget.json").read_text())["files_deleted"] == 0,
    )
    r = run_cli("prune", "--missing-files", "--dry-run", env=env)
    check(
        "inventory CLI prune dry-run works",
        r.returncode == 0 and json.loads(r.stdout)["dry_run"] is True,
        r.stderr,
    )

# no automatic home-directory crawl or upload
orig_socket = __import__("socket").socket
orig_urlopen = __import__("urllib.request", fromlist=["urlopen"]).urlopen
try:

    def forbidden(*a, **k):
        raise AssertionError("inventory attempted network access")

    __import__("socket").socket = forbidden
    __import__("urllib.request", fromlist=["urlopen"]).urlopen = forbidden
    with tempfile.TemporaryDirectory() as td:
        inv = LocalInventory(Path(td) / "state" / "inventory.sqlite3")
        p = Path(td) / "explicit.bin"
        p.write_bytes(b"explicit")
        inv.import_file(p)
        check("inventory never crawls home or uploads", len(inv.list_artifacts()) == 1)
finally:
    __import__("socket").socket = orig_socket
    __import__("urllib.request", fromlist=["urlopen"]).urlopen = orig_urlopen

sys.exit(fail)

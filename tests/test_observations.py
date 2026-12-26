#!/usr/bin/env python3
"""Local artifact observations: schema v5, read-only open, change state and digest evidence."""

import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from repobeagle import observations as obs
from repobeagle.local_inventory import (
    MIGRATIONS,
    SCHEMA_VERSION,
    InventoryError,
    LocalInventory,
)

fail = 0


def check(name, ok, detail=""):
    global fail
    print(("PASS " if ok else "FAIL ") + name + (f" — {detail}" if detail and not ok else ""))
    if not ok:
        fail = 1


# --- v4 -> v5 migration keeps existing rows ---
with tempfile.TemporaryDirectory() as td:
    db = Path(td) / "inventory.sqlite3"
    old = LocalInventory(db, migrations=MIGRATIONS[:4])
    old.register_artifact(
        "sha256:" + "a" * 64,
        ecosystem="pypi",
        package_name="demo",
        package_version="1.0",
        current_action="ALLOW",
    )
    old_rows = len(old.list_artifacts())
    new = LocalInventory(db)
    check("schema migrates to v5", new.schema_version_now() == 5 == SCHEMA_VERSION)
    check("existing artifacts survive the migration", len(new.list_artifacts()) == old_rows)

# --- read-only open ---
with tempfile.TemporaryDirectory() as td:
    db = Path(td) / "inventory.sqlite3"
    try:
        LocalInventory.open_readonly(db)
        check("read-only open of a missing database raises", False)
    except InventoryError as ex:
        check("read-only open of a missing database raises", ex.code == "missing", ex)
    check("read-only open does not create the database", not db.exists())
    check(
        "read-only open does not create the lock file",
        not (Path(td) / "inventory.sqlite3.lock").exists(),
    )

    rw = LocalInventory(db)
    ro = LocalInventory.open_readonly(db)
    check("read-only open reports schema current", ro.schema_outdated is False)
    try:
        obs.record_observation(ro, kind="weight", locator="/x.gguf")
        check("writes are rejected on a read-only inventory", False)
    except InventoryError as ex:
        check("writes are rejected on a read-only inventory", ex.code == "readonly", ex)
    check("read-only reads on empty tables are empty", obs.list_observations(ro) == [])
    check(
        "read-only summary reports zero observations",
        obs.observation_summary(ro)["total"] == 0,
    )

    # an older schema is readable and flagged as outdated, not migrated
    db2 = Path(td) / "old.sqlite3"
    LocalInventory(db2, migrations=MIGRATIONS[:4])
    ro2 = LocalInventory.open_readonly(db2)
    check("older schema opens read-only", ro2.schema_outdated is True)
    check("older schema has no observations table", obs.list_observations(ro2) == [])
    check(
        "older schema summary flags outdated",
        obs.observation_summary(ro2)["schema_outdated"] is True,
    )

# --- observation lifecycle: new -> unchanged -> changed (sticky) -> approval resolves ---
with tempfile.TemporaryDirectory() as td:
    db = Path(td) / "inventory.sqlite3"
    inv = LocalInventory(db)
    first = obs.record_observation(
        inv,
        kind="weight",
        locator="/models/m.gguf",
        root="/models",
        root_kind="user",
        digest="sha256:" + "1" * 64,
        digest_kind="file",
        verdict="YELLOW",
        outcome="INSUFFICIENT",
        complete=False,
        reasons=["no_trusted_evidence"],
        claims={"repo": "owner/name"},
        coverage={"format": "gguf", "coverage": "header"},
        ruleset_version="1.3.0",
        members=[
            {
                "path": "m.gguf",
                "role": "weights",
                "digest": "sha256:" + "1" * 64,
                "size": 123,
                "stat": {"mtime_ns": 5},
            }
        ],
        now=1000.0,
    )
    check("first observation is new", first["change_state"] == "new")
    check("observation members are stored", len(obs.observation_members(inv, first["id"])) == 1)
    check(
        "observations_for_digest finds a member digest",
        len(obs.observations_for_digest(inv, "sha256:" + "1" * 64)) == 1,
    )
    second = obs.record_observation(
        inv,
        kind="weight",
        locator="/models/m.gguf",
        digest="sha256:" + "1" * 64,
        digest_kind="file",
        now=2000.0,
    )
    check("same digest is unchanged", second["change_state"] == "unchanged")
    check(
        "first_seen is preserved", second["first_seen"] == 1000.0 and second["last_seen"] == 2000.0
    )
    third = obs.record_observation(
        inv,
        kind="weight",
        locator="/models/m.gguf",
        digest="sha256:" + "2" * 64,
        digest_kind="file",
        now=3000.0,
    )
    check(
        "a different digest is changed",
        third["change_state"] == "changed" and third["previous_digest"] == "sha256:" + "1" * 64,
    )
    fourth = obs.record_observation(
        inv,
        kind="weight",
        locator="/models/m.gguf",
        digest="sha256:" + "2" * 64,
        digest_kind="file",
        now=4000.0,
    )
    check("changed stays sticky until approved", fourth["change_state"] == "changed")
    approved = obs.record_approval(
        inv,
        kind="weight",
        locator="/models/m.gguf",
        digest="sha256:" + "2" * 64,
        basis="pin",
        now=5000.0,
    )
    check(
        "approval resolves the change",
        approved is not None
        and approved["change_state"] == "unchanged"
        and approved["approval_basis"] == "pin",
    )
    fifth = obs.record_observation(
        inv,
        kind="weight",
        locator="/models/m.gguf",
        digest="sha256:" + "3" * 64,
        digest_kind="file",
        now=6000.0,
    )
    check("a new digest after approval is changed again", fifth["change_state"] == "changed")
    check(
        "mark_missing flags a vanished locator",
        obs.mark_missing(inv, kind="weight", locator="/models/m.gguf"),
    )
    check(
        "missing is visible in the listing",
        [o["change_state"] for o in obs.list_observations(inv, kind="weight")] == ["missing"],
    )
    # a pending change survives missing and a reappearing digest that differs from the
    # approved one is still changed (not unchanged).
    reappears = obs.record_observation(
        inv,
        kind="weight",
        locator="/models/m.gguf",
        digest="sha256:" + "3" * 64,
        digest_kind="file",
        now=7000.0,
    )
    check(
        "pending change survives missing",
        reappears["change_state"] == "changed" and reappears["change_pending"] is True,
    )
    # an empty digest (unknown/incomplete) never turns an existing row into changed
    unknown = obs.record_observation(
        inv,
        kind="weight",
        locator="/models/m.gguf",
        digest="",
        digest_kind="file",
        now=8000.0,
    )
    check(
        "empty digest preserves the change state and last known digest",
        unknown["change_state"] == "changed" and unknown["digest"] == "sha256:" + "3" * 64,
    )
    # approving a digest different from the current one stays changed
    other = obs.record_approval(
        inv,
        kind="weight",
        locator="/models/m.gguf",
        digest="sha256:" + "4" * 64,
        basis="operator",
        now=9000.0,
    )
    check(
        "approving a different digest stays changed",
        other is not None and other["change_state"] == "changed",
    )
    approved_current = obs.record_approval(
        inv,
        kind="weight",
        locator="/models/m.gguf",
        digest="sha256:" + "3" * 64,
        basis="operator",
        now=9500.0,
    )
    check(
        "approving the current digest clears the pending change",
        approved_current is not None
        and approved_current["change_state"] == "unchanged"
        and approved_current["change_pending"] is False,
    )

    summary = obs.observation_summary(inv)
    check(
        "summary counts kinds and outcomes",
        summary["total"] == 1 and summary["by_kind"] == {"weight": 1},
        summary,
    )

    # unchanged -> missing -> same digest reappears -> unchanged (no pending change)
    check(
        "unchanged row stays unchanged across missing",
        obs.record_observation(
            inv, kind="skill", locator="/skills/a", digest="sha256:" + "5" * 64, now=1000.0
        )["change_state"]
        == "new",
    )
    check(
        "same digest is unchanged before missing",
        obs.record_observation(
            inv, kind="skill", locator="/skills/a", digest="sha256:" + "5" * 64, now=2000.0
        )["change_state"]
        == "unchanged",
    )
    obs.mark_missing(inv, kind="skill", locator="/skills/a")
    back = obs.record_observation(
        inv, kind="skill", locator="/skills/a", digest="sha256:" + "5" * 64, now=3000.0
    )
    check("same digest after missing is unchanged", back["change_state"] == "unchanged")

    # digest evidence + expiry + revocation
    ev = obs.record_digest_evidence(
        inv,
        digest="sha256:" + "2" * 64,
        basis="feed",
        outcome="ALLOW",
        source="feed-1",
        revision="42",
        coverage="header",
        expires_at=2000.0,
        now=1000.0,
    )
    check("digest evidence is recorded", ev["outcome"] == "ALLOW")
    check(
        "fresh evidence is active",
        len(obs.active_digest_evidence(inv, "sha256:" + "2" * 64, now=1500.0)) == 1,
    )
    check(
        "expired evidence is not active",
        len(obs.active_digest_evidence(inv, "sha256:" + "2" * 64, now=2500.0)) == 0,
    )
    rev = obs.record_revocation(inv, digest="sha256:" + "2" * 64, reason="malicious", now=1000.0)
    check(
        "revocation is BLOCK evidence",
        rev["basis"] == "revocation" and rev["outcome"] == "BLOCK",
    )
    rows = obs.digest_evidence_for(inv, "sha256:" + "2" * 64, now=1500.0)
    check(
        "evidence listing includes feed and revocation",
        {r["basis"] for r in rows} == {"feed", "revocation"},
    )

    # observations_for_digest matches the own digest
    check(
        "observations_for_digest finds the own digest",
        len(obs.observations_for_digest(inv, "sha256:" + "3" * 64)) == 1,
    )

# --- inventory approve CLI resolves a pending change ---
import subprocess

with tempfile.TemporaryDirectory() as td:
    db = Path(td) / "inventory.sqlite3"
    inv = LocalInventory(db)
    loc = "/models/cli.gguf"
    obs.record_observation(inv, kind="weight", locator=loc, digest="sha256:" + "a" * 64, now=1000.0)
    obs.record_observation(inv, kind="weight", locator=loc, digest="sha256:" + "b" * 64, now=2000.0)
    before = obs.get_observation(inv, "weight", loc)
    r = subprocess.run(
        [
            sys.executable,
            str(ROOT / "repobeagle.py"),
            "inventory",
            "--db",
            str(db),
            "approve",
            "weight",
            loc,
        ],
        cwd=ROOT,
        capture_output=True,
        text=True,
        timeout=120,
    )
    after = obs.get_observation(inv, "weight", loc)
    check(
        "inventory approve resolves the pending change",
        before["change_state"] == "changed"
        and r.returncode == 0
        and after["change_state"] == "unchanged"
        and after["approval_basis"] == "operator",
        r.stderr[-300:],
    )

print("observations tests passed" if not fail else "observations tests FAILED")
sys.exit(fail)

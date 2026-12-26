#!/usr/bin/env python3
"""T27: local reassessment, advisories, snapshots, rollback, dedupe and offline mode."""

import hashlib
import json
import socket
import subprocess
import sys
import tempfile
import time
import urllib.request
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
import repobeagle.recheck as recheck_mod
from repobeagle.intelligence import IntelligenceStore, build_snapshot, sign_snapshot
from repobeagle.local_inventory import MIGRATIONS, InventoryError, LocalInventory
from repobeagle.observations import record_observation, record_revocation
from repobeagle.receipts import LocalKeySigner, TrustStore

fail = 0


def check(name, ok, detail=""):
    global fail
    print(("PASS " if ok else "FAIL ") + name + (f" — {detail}" if detail and not ok else ""))
    if not ok:
        fail = 1


def sha(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def iso(ts: float) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(ts))


SEED = bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
signer = LocalKeySigner(SEED, issuer="intel-issuer")
trust = TrustStore(
    [{"key_id": signer.key_id, "public_key": signer.public_key.hex(), "status": "active"}]
)
BASE = 1767225600.0  # 2026-01-01
ACQ = BASE - 30 * 86400
NOW = BASE
DAY = 86400.0


def make_inventory(
    td: Path,
    *,
    action="ALLOW",
    ruleset="r1",
    policy="p1",
    parsers=None,
    receipt_expires=None,
    copies=3,
    inspected_at=ACQ,
    name="pkg",
    version="1.0",
    ecosystem="hf",
):
    inv = LocalInventory(td / "state" / "inventory.sqlite3")
    data = f"artifact {name} {version}".encode()
    digest = sha(data)
    paths = []
    for i in range(copies):
        p = td / f"copies-{name}-{version}" / f"copy-{i}.bin"
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(data)
        paths.append(p)
    receipt = None
    if receipt_expires is not None:
        receipt = {
            "digest": digest,
            "receipt_sha256": "sha256:" + "a" * 64,
            "signer_reference": signer.reference,
            "issued_at": iso(ACQ),
            "expires_at": iso(receipt_expires),
            "status": "valid",
            "json": {},
        }
    reg = inv.register_artifact(
        digest,
        size=len(data),
        facts={"family": "test"},
        ecosystem=ecosystem,
        package_name=name,
        package_version=version,
        origin=f"{ecosystem}://{name}",
        resolved_revision="a" * 40,
        source_versions=parsers or {"gguf": "1"},
        ruleset_version=ruleset,
        policy_version=policy,
        findings_summary={"critical": 0, "high": 0, "result": action},
        current_action=action,
        receipt=receipt,
        locations=[{"path": str(p)} for p in paths],
        inspected_at=inspected_at,
    )
    return inv, reg["artifact_id"], digest, paths


def snap(
    sequence,
    *,
    advisories=None,
    ruleset="r1",
    policy="p1",
    parsers=None,
    advisory_db=None,
    rules=None,
    issued=NOW,
    expires=None,
    ttl=86400,
    trust_roots_digest="",
):
    payload = build_snapshot(
        sequence=sequence,
        advisories=advisories or [],
        ruleset_version=ruleset,
        rules=rules or [],
        policy_digest=policy,
        trust_roots_digest=trust_roots_digest,
        parser_versions=parsers or {"gguf": "1"},
        advisory_db=advisory_db or {"stale": False, "age_days": 0},
        issued_at=iso(issued),
        expires_at=iso(expires if expires is not None else issued + ttl),
        issuer="intel-issuer",
    )
    return sign_snapshot(payload, signer)


advisory = {
    "id": "ADV-1",
    "ecosystem": "hf",
    "package": "pkg",
    "versions": ["1.0"],
    "action": "REVIEW",
    "reason": "synthetic advisory",
    "remediation": "upgrade to 1.1",
}

# replay synthetic advisory 30 days after acquisition; 3 copies -> one grouped alert
with tempfile.TemporaryDirectory() as td:
    td = Path(td)
    inv, aid, digest, paths = make_inventory(td)
    s1 = snap(1, advisories=[advisory])
    res = recheck_mod.recheck(inv, snapshot=s1, trust=trust, now=NOW)
    check(
        "advisory 30 days after acquisition produces one grouped alert",
        res["checked"] == 1 and len(res["alerts"]) == 1 and res["alerts_created"] == 1,
        res,
    )
    alert = res["alerts"][0]
    check(
        "grouped alert has digest, transition and reason",
        alert["digest"] == digest
        and alert["old_action"] == "ALLOW"
        and alert["new_action"] == "REVIEW"
        and "ADV-1" in alert["reason"]
        and "upgrade to 1.1" in alert["remediation"],
        alert,
    )
    check(
        "grouped alert lists all three affected local copies (private output)",
        len(alert["locations"]) == 3
        and all(loc["path"] in [str(p) for p in paths] for loc in alert["locations"]),
        alert["locations"],
    )
    check(
        "managed launch held and prior approval revoked",
        alert["managed_launch"]["held"] is True
        and any(r["digest"] == digest for r in res["revoked_approvals"])
        and len(res["held_launches"]) == 1,
        res,
    )
    check(
        "old and new decisions persisted with reason/remediation",
        inv.show(aid)["current_action"] == "REVIEW"
        and len(inv.show(aid)["reassessments"]) == 1
        and "ADV-1" in inv.show(aid)["reassessments"][0]["reason"],
    )
    check(
        "reassessment never deletes local files and disclaims direct loaders",
        all(p.exists() for p in paths)
        and res["files_deleted"] == 0
        and "not controlled" in res["direct_external_loaders"],
    )
    # replay same snapshot -> no duplicate
    res_replay = recheck_mod.recheck(inv, snapshot=s1, trust=trust, now=NOW + 60)
    check(
        "replaying same snapshot creates no duplicate alert",
        res_replay["alerts"] == []
        and res_replay["alerts_created"] == 0
        and len(inv.show(aid)["reassessments"]) == 1,
        res_replay,
    )
    # advisory withdrawal
    withdrawn = dict(advisory, withdrawn=True, withdrawn_at=iso(NOW + 120))
    s2 = snap(2, advisories=[withdrawn], issued=NOW + 120)
    res_w = recheck_mod.recheck(inv, snapshot=s2, trust=trust, now=NOW + 180)
    check(
        "advisory withdrawal restores ALLOW with reason and transition",
        res_w["deltas"][0]["new_action"] == "ALLOW"
        and "advisory_withdrawn" in res_w["deltas"][0]["reason_codes"]
        and "withdrawn" in res_w["deltas"][0]["reason"]
        and len(res_w["alerts"]) == 1
        and res_w["alerts"][0]["old_action"] == "REVIEW"
        and res_w["alerts"][0]["new_action"] == "ALLOW",
        res_w,
    )
    check(
        "withdrawn advisory lifts managed launch hold",
        res_w["alerts"][0]["managed_launch"]["held"] is False
        and inv.show(aid)["current_action"] == "ALLOW",
    )
    check(
        "reassessment history persists both transitions", len(inv.show(aid)["reassessments"]) == 2
    )
    # restart: reopen and replay -> still no duplicates
    del inv
    inv2 = LocalInventory(td / "state" / "inventory.sqlite3")
    res_restart = recheck_mod.recheck(inv2, snapshot=s2, trust=trust, now=NOW + 240)
    check(
        "restart preserves persisted history and deduplicates replay",
        len(inv2.show(aid)["reassessments"]) == 2
        and res_restart["alerts"] == []
        and res_restart["alerts_created"] == 0,
        res_restart,
    )

# rule update, policy update, parser update, expiring/expired receipts, stale DB, changed file
with tempfile.TemporaryDirectory() as td:
    td = Path(td)
    inv, aid, digest, paths = make_inventory(td)
    rule_snap = snap(1, ruleset="r2")
    res_rule = recheck_mod.recheck(inv, snapshot=rule_snap, trust=trust, now=NOW)
    check(
        "rule update forces REVIEW",
        res_rule["deltas"][0]["new_action"] == "REVIEW"
        and "rule_updated" in res_rule["deltas"][0]["reason_codes"],
        res_rule["deltas"][0],
    )
with tempfile.TemporaryDirectory() as td:
    td = Path(td)
    inv, aid, digest, paths = make_inventory(td)
    pol_snap = snap(1, policy="p2")
    res_pol = recheck_mod.recheck(inv, snapshot=pol_snap, trust=trust, now=NOW)
    check(
        "policy update forces REVIEW",
        res_pol["deltas"][0]["new_action"] == "REVIEW"
        and "policy_changed" in res_pol["deltas"][0]["reason_codes"],
        res_pol["deltas"][0],
    )
with tempfile.TemporaryDirectory() as td:
    td = Path(td)
    inv, aid, digest, paths = make_inventory(td)
    parser_snap = snap(1, parsers={"gguf": "2"})
    res_par = recheck_mod.recheck(inv, snapshot=parser_snap, trust=trust, now=NOW)
    check(
        "parser version update forces REVIEW",
        res_par["deltas"][0]["new_action"] == "REVIEW"
        and "parser_updated:gguf" in res_par["deltas"][0]["reason_codes"],
        res_par["deltas"][0],
    )
with tempfile.TemporaryDirectory() as td:
    td = Path(td)
    inv, aid, digest, paths = make_inventory(td, receipt_expires=NOW + 3600)
    s = snap(1)
    res_exp = recheck_mod.recheck(inv, snapshot=s, trust=trust, now=NOW)
    check(
        "expiring receipt forces REVIEW",
        res_exp["deltas"][0]["new_action"] == "REVIEW"
        and "receipt_expiring" in res_exp["deltas"][0]["reason_codes"],
        res_exp["deltas"][0],
    )
with tempfile.TemporaryDirectory() as td:
    td = Path(td)
    inv, aid, digest, paths = make_inventory(td, receipt_expires=NOW - 10)
    s = snap(1)
    res_expired = recheck_mod.recheck(inv, snapshot=s, trust=trust, now=NOW)
    check(
        "expired receipt forces REVIEW",
        res_expired["deltas"][0]["new_action"] == "REVIEW"
        and "receipt_expired" in res_expired["deltas"][0]["reason_codes"],
        res_expired["deltas"][0],
    )
with tempfile.TemporaryDirectory() as td:
    td = Path(td)
    inv, aid, digest, paths = make_inventory(td)
    stale_snap = snap(1, advisories=[advisory], advisory_db={"stale": True, "age_days": 45})
    res_stale = recheck_mod.recheck(inv, snapshot=stale_snap, trust=trust, now=NOW)
    check(
        "stale advisory DB remains visible and flagged",
        res_stale["stale"] is True
        and any("stale" in w for w in res_stale["warnings"])
        and res_stale["snapshot_data"]["advisory_db"]["age_days"] == 45
        and res_stale["snapshot_data"]["advisories"][0]["id"] == "ADV-1",
        res_stale,
    )
    check(
        "stale data holds managed launch",
        "stale_intelligence" in res_stale["deltas"][0]["reason_codes"]
        and res_stale["deltas"][0]["new_action"] == "REVIEW",
    )
with tempfile.TemporaryDirectory() as td:
    td = Path(td)
    inv, aid, digest, paths = make_inventory(td)
    paths[0].write_bytes(b"tampered local copy")
    s = snap(1)
    res_changed = recheck_mod.recheck(inv, snapshot=s, trust=trust, now=NOW)
    delta = res_changed["deltas"][0]
    check(
        "changed file forces REVIEW with affected location status",
        delta["new_action"] == "REVIEW"
        and "changed_file" in delta["reason_codes"]
        and any(loc["status"] == "modified" for loc in delta["locations"]),
        delta,
    )
    check(
        "changed file alert grouped and managed launch held",
        len(res_changed["alerts"]) == 1
        and res_changed["alerts"][0]["managed_launch"]["held"] is True,
    )

# offline mode and network prohibition
with tempfile.TemporaryDirectory() as td:
    td = Path(td)
    inv, aid, digest, paths = make_inventory(td)
    store = IntelligenceStore(td / "intel")
    s1 = snap(1, advisories=[advisory])
    pub = store.publish(s1, trust, now=NOW)
    check("signed snapshot published to store", pub["accepted"] and pub["sequence"] == 1)
    orig = {
        "socket": socket.socket,
        "urlopen": urllib.request.urlopen,
        "run": subprocess.run,
        "popen": subprocess.Popen,
    }
    try:

        def forbidden(*a, **k):
            raise AssertionError("offline recheck attempted network/process access")

        socket.socket = forbidden
        urllib.request.urlopen = forbidden
        subprocess.run = forbidden
        subprocess.Popen = forbidden
        res_off = recheck_mod.recheck(
            inv, snapshot_store=store, trust=trust, now=NOW + 60, offline=True
        )
        check(
            "offline mode uses local authenticated snapshot without network",
            res_off["offline"]
            and res_off["checked"] == 1
            and len(res_off["alerts"]) == 1
            and res_off["alerts"][0]["new_action"] == "REVIEW",
            res_off,
        )
    finally:
        socket.socket = orig["socket"]
        urllib.request.urlopen = orig["urlopen"]
        subprocess.run = orig["run"]
        subprocess.Popen = orig["popen"]
with tempfile.TemporaryDirectory() as td:
    td = Path(td)
    inv, aid, digest, paths = make_inventory(td)
    res_no = recheck_mod.recheck(
        inv, snapshot_store=IntelligenceStore(td / "empty"), trust=trust, now=NOW, offline=True
    )
    check(
        "offline without snapshot holds action with explicit reason",
        res_no["offline"]
        and res_no["deltas"][0]["new_action"] == "REVIEW"
        and "offline_no_intelligence" in res_no["deltas"][0]["reason_codes"],
        res_no["deltas"][0],
    )

# bad signature, rollback, replay and atomic/corrupt store recovery
with tempfile.TemporaryDirectory() as td:
    td = Path(td)
    store = IntelligenceStore(td / "intel")
    s1 = snap(1)
    check("valid snapshot accepted", store.publish(s1, trust, now=NOW)["accepted"])
    bad = dict(s1)
    bad["advisories"] = [{"id": "tampered"}]
    res_bad_pub = store.publish(bad, trust, now=NOW + 10)
    check(
        "bad signature snapshot rejected and current unchanged",
        not res_bad_pub["accepted"] and store.meta()["sequence"] == 1,
        res_bad_pub,
    )
    s2 = snap(2, issued=NOW + 20)
    check(
        "higher sequence accepted",
        store.publish(s2, trust, now=NOW + 20)["accepted"] and store.meta()["sequence"] == 2,
    )
    s_old = snap(1, issued=NOW + 30)
    rb = store.publish(s_old, trust, now=NOW + 30)
    check(
        "rollback to older sequence rejected",
        not rb["accepted"]
        and rb["reason"] == "snapshot_rollback"
        and store.meta()["sequence"] == 2,
        rb,
    )
    replay = store.publish(s2, trust, now=NOW + 40)
    check(
        "replaying identical current snapshot is idempotent",
        replay["accepted"] and replay.get("replay") is True and store.meta()["sequence"] == 2,
    )
    conflict = dict(s2, policy_digest="other")
    conflict = sign_snapshot(conflict, signer)
    cf = store.publish(conflict, trust, now=NOW + 50)
    check(
        "same-sequence different content rejected",
        not cf["accepted"] and cf["reason"] == "snapshot_sequence_conflict",
        cf,
    )
    # corrupt current falls back to last known good; stale data remains visible
    store.current_path.write_text("{broken", encoding="utf-8")
    loaded = store.load(trust=trust, now=NOW + 60)
    check(
        "corrupt current falls back to last known good",
        loaded["available"]
        and loaded["degraded"]
        and loaded["source"] == "last_good"
        and loaded["sequence"] == 2,
        loaded,
    )
    # stale snapshot still visible
    stale = snap(3, issued=NOW, expires=NOW + 10)
    store.publish(stale, trust, now=NOW)
    loaded_stale = store.load(trust=trust, now=NOW + 100)
    check(
        "stale snapshot remains visible with stale flag",
        loaded_stale["available"]
        and loaded_stale["stale"]
        and loaded_stale["snapshot"]["sequence"] == 3,
        loaded_stale,
    )
    # recheck with bad snapshot and store falls back to last good
    inv, aid, digest, paths = make_inventory(td)
    bad_for_recheck = dict(snap(4, advisories=[advisory]))
    bad_for_recheck["signature"] = dict(bad_for_recheck["signature"], signature="AAAA")
    res_fallback = recheck_mod.recheck(
        inv, snapshot=bad_for_recheck, snapshot_store=store, trust=trust, now=NOW + 100
    )
    check(
        "invalid provided snapshot rejected and last good used",
        any("failed verification" in w for w in res_fallback["warnings"])
        and res_fallback["snapshot"]["source"] in ("current", "last_good"),
        res_fallback["snapshot"],
    )
    res_only_bad = recheck_mod.recheck(inv, snapshot=bad_for_recheck, trust=trust, now=NOW + 100)
    check(
        "bad signature snapshot alone cannot authorize intelligence",
        res_only_bad["snapshot"]["valid"] is False
        and res_only_bad["deltas"][0]["new_action"] == "REVIEW"
        and any("failed verification" in w for w in res_only_bad["warnings"]),
        res_only_bad["snapshot"],
    )

# dry-run, filters, CLI machine-readable deltas
with tempfile.TemporaryDirectory() as td:
    td = Path(td)
    inv, aid, digest, paths = make_inventory(td)
    inv2, aid2, digest2, paths2 = make_inventory(
        td, name="other", version="2.0", inspected_at=NOW - 100
    )
    s = snap(1, advisories=[advisory])
    dry = recheck_mod.recheck(inv, snapshot=s, trust=trust, now=NOW, dry_run=True)
    check(
        "dry-run reports delta without persisting reassessment",
        dry["dry_run"]
        and dry["deltas"][0]["changed"]
        and dry["deltas"][0].get("would_record")
        and inv.show(aid)["current_action"] == "ALLOW"
        and len(inv.show(aid)["reassessments"]) == 0,
        dry,
    )
    only = recheck_mod.recheck(inv, snapshot=s, trust=trust, now=NOW, ids=[aid], dry_run=True)
    check(
        "--id selects only requested artifact",
        only["checked"] == 1 and only["deltas"][0]["artifact_id"] == aid,
    )
    since = recheck_mod.recheck(
        inv, snapshot=s, trust=trust, now=NOW, since=NOW - 10 * 86400, dry_run=True
    )
    check(
        "--since selects recent artifacts",
        since["checked"] == 1 and since["deltas"][0]["artifact_id"] == aid2,
        since["checked"],
    )
    # CLI with snapshot file, trust, offline and --json
    snap_file = td / "snapshot.json"
    snap_file.write_text(json.dumps(s))
    trust_file = td / "trust.json"
    trust_file.write_text(json.dumps(trust.to_dict()))

    def run_cli(*args):
        return subprocess.run(
            [sys.executable, "repobeagle.py", "recheck", *args],
            cwd=ROOT,
            capture_output=True,
            text=True,
            timeout=120,
        )

    out1 = td / "recheck1.json"
    r1 = run_cli(
        "--id",
        str(aid),
        "--offline",
        "--snapshot",
        str(snap_file),
        "--trust",
        str(trust_file),
        "--inventory-db",
        str(td / "state" / "inventory.sqlite3"),
        "--now",
        str(NOW),
        "--json",
        str(out1),
    )
    doc1 = json.loads(out1.read_text())
    check(
        "recheck CLI emits machine-readable deltas and alerts",
        r1.returncode == 1
        and doc1["schema"] == "recheck-result"
        and len(doc1["alerts"]) == 1
        and doc1["alerts"][0]["new_action"] == "REVIEW",
        (r1.returncode, r1.stderr),
    )
    r2 = run_cli(
        "--id",
        str(aid),
        "--offline",
        "--snapshot",
        str(snap_file),
        "--trust",
        str(trust_file),
        "--inventory-db",
        str(td / "state" / "inventory.sqlite3"),
        "--now",
        str(NOW + 60),
        "--json",
        str(td / "recheck2.json"),
    )
    doc2 = json.loads((td / "recheck2.json").read_text())
    check(
        "recheck CLI replay exits 0 with no duplicate alerts",
        r2.returncode == 0 and doc2["alerts"] == [] and doc2["alerts_created"] == 0,
        (r2.returncode, doc2),
    )

# advisory matching versions / wildcard
check(
    "advisory version matching supports exact/wildcard/ranges",
    recheck_mod._version_matches("1.0", ["1.0"])
    and recheck_mod._version_matches("2.3.4", "*")
    and recheck_mod._version_matches("1.5.0", ">=1.0.0 <2.0.0")
    and not recheck_mod._version_matches("2.0.0", ">=1.0.0 <2.0.0"),
)


# G1-G4: exercise committed inventory state, including two independent writers.
def register_again(db, digest, action, scope, when):
    return db.register_artifact(
        digest,
        ecosystem="hf",
        package_name="pkg",
        package_version="1.0",
        origin="hf://pkg",
        current_action=action,
        requested_action=scope,
        inspected_at=when,
    )["artifact_id"]


def reassess(db, sequence, advisories=(), inspections=()):
    return recheck_mod.recheck(
        db,
        snapshot=snap(sequence, advisories=list(advisories)),
        trust=trust,
        now=NOW + 100,
        policy_digest="p1",
        fresh_inspections=list(inspections),
    )["deltas"][0]


for writer in ("record_reassessment", "sync_restrictions"):
    with tempfile.TemporaryDirectory() as td:
        inv, aid, digest, _ = make_inventory(Path(td))
        other = LocalInventory(inv.path)
        block = dict(advisory, action="BLOCK")
        reassess(inv, 1, [block])
        withdrawal = dict(block, withdrawn=True, withdrawn_at=iso(NOW + 50))
        updates = (
            [withdrawal] if writer == "record_reassessment" else [block, dict(advisory, id="B")]
        )
        original = getattr(inv, writer)
        commits = []

        def interleave(
            *args, commits=commits, other=other, digest=digest, original=original, **kwargs
        ):
            if not commits:
                commits.append(register_again(other, digest, "BLOCK", "execute", NOW + 80))
            return original(*args, **kwargs)

        with patch.object(inv, writer, interleave):
            delta = reassess(inv, 2, updates)
        codes = {r["code"] for r in other.active_restrictions(aid)}
        expected = {"restriction_unresolved"}
        if writer == "sync_restrictions":
            expected.update({"advisory:ADV-1", "advisory:B"})
        check(
            f"G1: {writer} retries against the latest committed restrictions",
            commits == [aid]
            and codes == expected
            and delta["new_action"] == "BLOCK"
            and other.show(aid)["current_action"] == "BLOCK",
            (codes, delta),
        )


with tempfile.TemporaryDirectory() as td:
    inv, aid, digest, _ = make_inventory(Path(td), action="BLOCK")
    candidate = {
        "artifact_id": aid,
        "action": "execute",
        "inspection_id": inv.record_inspection(
            aid, action="execute", result="ALLOW", inspected_at=NOW + 20, policy_version="p1"
        ),
    }
    with patch.object(inv, "record_reassessment", return_value={"conflict": True}):
        try:
            reassess(inv, 1, inspections=[candidate])
        except InventoryError as exc:
            check(
                "G1: persistent contention fails closed",
                exc.code == "reassessment_conflict" and inv.show(aid)["current_action"] == "BLOCK",
            )
        else:
            check("G1: persistent contention fails closed", False)


for action in ("BLOCK", "INSUFFICIENT", "REVIEW"):
    with tempfile.TemporaryDirectory() as td:
        inv, aid, digest, _ = make_inventory(Path(td))
        register_again(inv, digest, action, "execute", NOW)

        def inspection(scope, when, inv=inv, aid=aid):
            iid = inv.record_inspection(
                aid, action=scope, result="ALLOW", inspected_at=when, policy_version="p1"
            )
            return {"artifact_id": aid, "inspection_id": iid, "action": scope}

        old = inspection("execute", NOW + 20)
        register_again(inv, digest, action, "execute", NOW + 40)
        check(
            f"G2: older inspection cannot clear repeated {action}",
            reassess(inv, 1, inspections=[old])["new_action"] == action,
        )
        fresh = inspection("execute", NOW + 50)
        register_again(inv, digest, action, "execute", NOW + 40)
        register_again(inv, digest, action, "download", NOW + 60)
        download = inspection("download", NOW + 70)
        result = reassess(inv, 2, inspections=[download])
        active = inv.active_restrictions(aid)
        check(
            f"G3: download evidence preserves execution {action}",
            result["new_action"] == action
            and [r["requested_action"] for r in active] == ["execute"],
            active,
        )
        check(
            f"G2/G3: replay does not invalidate fresh matching evidence for {action}",
            reassess(inv, 3, inspections=[fresh])["new_action"] == "ALLOW",
        )


for version in (2, 3):
    with tempfile.TemporaryDirectory() as td:
        db = Path(td) / "legacy.sqlite3"
        old = LocalInventory(db, schema_version=version, migrations=MIGRATIONS[:version])
        digest = sha(b"legacy")
        conn = old._connect()
        try:
            conn.execute(
                "INSERT INTO blobs(digest,created_at,updated_at) VALUES(?,?,?)", (digest, NOW, NOW)
            )
            conn.execute(
                """INSERT INTO artifact_versions(digest, ecosystem, package_name, package_version,
                origin, current_action, requested_action, created_at, updated_at)
                VALUES(?, 'hf', 'pkg', '1.0', 'hf://pkg', 'BLOCK', 'execute', ?, ?)""",
                (digest, NOW, NOW),
            )
            conn.commit()
        finally:
            conn.close()
        inv = LocalInventory(db)
        before = inv.active_restrictions(1)
        aid = register_again(inv, digest, "REVIEW", "download", NOW + 10)
        reopened = LocalInventory(db)
        check(
            f"G4: schema {version} backfills before weaker registration without recheck",
            len(before) == 1
            and before[0]["action"] == "BLOCK"
            and aid == 1
            and reopened.show(aid)["current_action"] == "BLOCK"
            and reopened.show(aid)["requested_action"] == "execute"
            and len(reopened.active_restrictions(aid)) == 1,
        )


def test_observations_section():
    with tempfile.TemporaryDirectory() as td:
        td = Path(td)
        inv = LocalInventory(td / "state" / "inventory.sqlite3")
        pkg_dir = td / "pkg"
        pkg_dir.mkdir()
        mod = pkg_dir / "mod.py"
        mod.write_bytes(b"bbbb")
        st = mod.stat()
        member_stat = {
            "dev": st.st_dev,
            "ino": st.st_ino,
            "size": st.st_size,
            "mtime_ns": st.st_mtime_ns,
            "ctime_ns": st.st_ctime_ns,
        }
        old_digest = "sha256:" + "0" * 64
        record_observation(
            inv,
            kind="package",
            locator="npm:pkg@1.0.0",
            root=str(pkg_dir),
            root_kind="npm",
            digest=old_digest,
            digest_kind="package-tree",
            verdict="YELLOW",
            outcome="INSUFFICIENT",
            complete=True,
            reasons=["old"],
            claims={"ecosystem": "npm", "name": "pkg", "version": "1.0.0"},
            coverage={"ecosystem": "npm", "skipped_dirs": ["__pycache__"]},
            members=[
                {
                    "path": "mod.py",
                    "role": "file",
                    "digest": sha(b"aaaa"),
                    "size": 4,
                    "stat": member_stat,
                }
            ],
            now=NOW,
        )
        revoked_digest = "sha256:" + "1" * 64
        record_observation(
            inv,
            kind="skill",
            locator="/tmp/revoked-skill",
            digest=revoked_digest,
            digest_kind="skill-tree",
            verdict="YELLOW",
            outcome="INSUFFICIENT",
            complete=False,
            now=NOW,
        )
        record_revocation(inv, digest=revoked_digest, reason="malicious skill", now=NOW)

        skill_dir = td / "skill"
        skill_dir.mkdir()
        skill_md = skill_dir / "SKILL.md"
        skill_md.write_text("hello\n", encoding="utf-8")
        from repobeagle.audit_skills import (
            DEFAULT_MAX_SKILL_BYTES,
            DEFAULT_MAX_SKILL_FILES,
            _skill_digest,
        )

        skill_hex = _skill_digest(skill_dir, DEFAULT_MAX_SKILL_BYTES, DEFAULT_MAX_SKILL_FILES)
        sst = skill_md.stat()
        record_observation(
            inv,
            kind="skill",
            locator=str(skill_dir),
            root=str(td),
            root_kind="skill",
            digest="sha256:" + str(skill_hex),
            digest_kind="skill-tree",
            verdict="GREEN",
            outcome="ALLOW",
            complete=True,
            members=[
                {
                    "path": "SKILL.md",
                    "role": "file",
                    "digest": "",
                    "size": sst.st_size,
                    "stat": {
                        "dev": sst.st_dev,
                        "ino": sst.st_ino,
                        "size": sst.st_size,
                        "mtime_ns": sst.st_mtime_ns,
                        "ctime_ns": sst.st_ctime_ns,
                    },
                }
            ],
            now=NOW,
        )

        res = recheck_mod.recheck(inv, now=NOW, snapshot=None, snapshot_store=None)
        rows = {r["locator"]: r for r in res.get("observations") or []}
        pkg_row = rows.get("npm:pkg@1.0.0") or {}
        rev_row = rows.get("/tmp/revoked-skill") or {}
        check(
            "recheck includes an observations section with stat comparison",
            len(res.get("observations") or []) == 3
            and pkg_row.get("stat_changed") is False
            and pkg_row.get("rehash_requested") is False
            and pkg_row.get("rehash_changed") is False
            and pkg_row.get("outcome") == "INSUFFICIENT"
            and pkg_row.get("verdict") == "YELLOW",
            (res.get("observations"),),
        )
        check(
            "missing intelligence is a note on observation rows, not a demotion",
            "no_intelligence" in (pkg_row.get("notes") or [])
            and pkg_row.get("outcome") == "INSUFFICIENT"
            and pkg_row.get("verdict") == "YELLOW"
            and rev_row.get("outcome") == "INSUFFICIENT",
            (pkg_row.get("notes"), pkg_row.get("outcome")),
        )
        check(
            "active digest revocation is reported on the observation row",
            rev_row.get("revoked") is True
            and "malicious skill" in (rev_row.get("revocation_reasons") or [])
            and rev_row.get("outcome") == "INSUFFICIENT",
            rev_row,
        )

        # Default recheck does not rehash even when a member digest is stale.
        res_rehash = recheck_mod.recheck(
            inv, now=NOW, snapshot=None, snapshot_store=None, rehash_observations=True
        )
        rows_rehash = {r["locator"]: r for r in res_rehash.get("observations") or []}
        pkg_rh = rows_rehash.get("npm:pkg@1.0.0") or {}
        check(
            "rehash_observations detects stale member/tree digests",
            pkg_rh.get("rehash_requested") is True
            and pkg_rh.get("rehash_changed") is True
            and any(
                c.get("reason") in ("digest_changed", "tree_digest_changed")
                for c in pkg_rh.get("rehash_changes") or []
            ),
            pkg_rh.get("rehash_changes"),
        )

        # Stat change is detected without rehashing.
        mod.write_bytes(b"bbbbbb")
        res_stat = recheck_mod.recheck(inv, now=NOW, snapshot=None, snapshot_store=None)
        pkg_stat = {r["locator"]: r for r in res_stat.get("observations") or []}.get(
            "npm:pkg@1.0.0"
        ) or {}
        check(
            "cheap stat compare flags size/mtime/ctime changes without rehash",
            pkg_stat.get("stat_changed") is True
            and pkg_stat.get("rehash_changed") is False
            and any(c.get("reason") == "stat_changed" for c in pkg_stat.get("stat_changes") or []),
            pkg_stat.get("stat_changes"),
        )

        # Missing member is reported.
        mod.unlink()
        res_missing = recheck_mod.recheck(inv, now=NOW, snapshot=None, snapshot_store=None)
        pkg_missing = {r["locator"]: r for r in res_missing.get("observations") or []}.get(
            "npm:pkg@1.0.0"
        ) or {}
        check(
            "missing observation member is reported in stat_changes",
            any(c.get("reason") == "missing" for c in pkg_missing.get("stat_changes") or []),
            pkg_missing.get("stat_changes"),
        )

        # Skill tree rehash detects content changes even when the member has no digest.
        skill_md.write_text("hello world\n", encoding="utf-8")
        res_skill = recheck_mod.recheck(
            inv, now=NOW, snapshot=None, snapshot_store=None, rehash_observations=True
        )
        skill_row = {r["locator"]: r for r in res_skill.get("observations") or []}.get(
            str(skill_dir)
        ) or {}
        check(
            "rehash_observations recomputes a skill tree digest",
            skill_row.get("rehash_changed") is True
            and any(
                c.get("reason") == "tree_digest_changed"
                for c in skill_row.get("rehash_changes") or []
            ),
            skill_row.get("rehash_changes"),
        )


def test_symlinked_hf_snapshot_member_unchanged():
    with tempfile.TemporaryDirectory() as td:
        td = Path(td)
        inv = LocalInventory(td / "state" / "inventory.sqlite3")
        blob = td / "models--org--model" / "blobs" / "abc123"
        blob.parent.mkdir(parents=True)
        blob.write_bytes(b"weight bytes")
        snapshot = td / "models--org--model" / "snapshots" / ("a" * 40)
        snapshot.mkdir(parents=True)
        link = snapshot / "model.safetensors"
        link.symlink_to(blob)
        st = blob.stat()
        digest = sha(b"weight bytes")
        record_observation(
            inv,
            kind="weight",
            locator=str(snapshot),
            root=str(snapshot),
            root_kind="hf",
            digest=digest,
            digest_kind="weight-set",
            verdict="YELLOW",
            outcome="INSUFFICIENT",
            complete=True,
            claims={"repo": "org/model", "commit": "a" * 40},
            members=[
                {
                    "path": "model.safetensors",
                    "role": "weights",
                    "digest": digest,
                    "size": st.st_size,
                    "stat": {
                        "dev": st.st_dev,
                        "ino": st.st_ino,
                        "size": st.st_size,
                        "mtime_ns": st.st_mtime_ns,
                        "ctime_ns": st.st_ctime_ns,
                    },
                }
            ],
            now=NOW,
        )
        res = recheck_mod.recheck(inv, now=NOW, snapshot=None, snapshot_store=None)
        row = (res.get("observations") or [{}])[0]
        check(
            "symlinked HF snapshot member follows the symlink and is reported unchanged",
            row.get("stat_changed") is False
            and row.get("stat_changes") == []
            and row.get("rehash_changed") is False,
            row,
        )


def test_member_revocation_marks_observation_revoked():
    with tempfile.TemporaryDirectory() as td:
        inv = LocalInventory(Path(td) / "inventory.sqlite3")
        member_digest = "sha256:" + "c" * 64
        set_digest = "sha256:" + "d" * 64
        record_observation(
            inv,
            kind="weight",
            locator="/models/m",
            digest=set_digest,
            digest_kind="weight-set",
            members=[
                {
                    "path": "model.safetensors",
                    "role": "weights",
                    "digest": member_digest,
                    "size": 1,
                    "stat": {},
                }
            ],
            now=NOW,
        )
        record_revocation(inv, digest=member_digest, reason="member revoked", now=NOW)
        res = recheck_mod.recheck(inv, now=NOW, snapshot=None, snapshot_store=None)
        row = (res.get("observations") or [{}])[0]
        check(
            "member revocation marks the observation revoked",
            row.get("revoked") is True
            and "member revoked" in (row.get("revocation_reasons") or []),
            row,
        )


test_observations_section()
test_symlinked_hf_snapshot_member_unchanged()
test_member_revocation_marks_observation_revoked()
sys.exit(fail)

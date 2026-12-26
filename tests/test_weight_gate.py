#!/usr/bin/env python3
"""Offline loader gate tests: evidence, decisions, pins, feed, exit codes and JSON."""

import argparse
import base64
import contextlib
import hashlib
import io
import json
import sqlite3
import sys
import tempfile
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from repobeagle import cli, receipts
from repobeagle import observations as obs
from repobeagle import weight_feed as wf
from repobeagle import weight_gate as wg
from repobeagle.local_inventory import LocalInventory

fail = 0


def check(name, ok, detail=""):
    global fail
    print(("PASS " if ok else "FAIL ") + name + (f" — {detail}" if detail and not ok else ""))
    if not ok:
        fail = 1


DIGEST_A = "sha256:" + "a" * 64
DIGEST_B = "sha256:" + "b" * 64
DIGEST_C = "sha256:" + "c" * 64
DIGEST_M1 = "sha256:" + "d" * 64
DIGEST_M2 = "sha256:" + "e" * 64
SET_DIGEST = "sha256:" + "9" * 64
REPO = "owner/model"
COMMIT = "1" * 40


def make_inspection(path, digest=DIGEST_A, **overrides):
    base = {
        "locator": str(Path(path).resolve()),
        "digest": digest,
        "digest_kind": "file",
        "digest_source": "full",
        "format": "gguf",
        "verdict": "GREEN",
        "outcome": "ALLOW",
        "complete": True,
        "reasons": [],
        "gaps": [],
        "findings": [],
        "coverage": {"format": "gguf", "coverage": "header"},
        "claims": {"repo": REPO, "commit": COMMIT},
        "custom_code": [],
        "files": [
            {
                "path": Path(path).name,
                "digest": digest,
                "size": 4,
                "role": "weights",
                "stat": {"dev": 1, "ino": 2, "size": 4, "mtime_ns": 3, "ctime_ns": 4},
            }
        ],
    }
    base.update(overrides)
    return base


class FakeInspector:
    def __init__(self):
        self.responses = {}
        self.calls = []

    def set(self, path, inspection):
        self.responses[str(Path(path).resolve())] = inspection

    def __call__(self, path, *, loader=None, reuse_members=None, allow_stat_cache=False, now=None):
        key = str(Path(path).resolve())
        self.calls.append(
            {
                "path": key,
                "loader": loader,
                "reuse_members": reuse_members,
                "allow_stat_cache": allow_stat_cache,
                "now": now,
            }
        )
        response = self.responses.get(key)
        if response is None:
            raise FileNotFoundError(key)
        if isinstance(response, Exception):
            raise response
        return dict(response)


def ns(**kwargs):
    base = {
        "path": None,
        "loader": None,
        "expect_repo": None,
        "expect_commit": None,
        "expect_digest": None,
        "feed": None,
        "feed_key": None,
        "feed_min_sequence": None,
        "receipt": None,
        "trust": None,
        "bundle": None,
        "pin": False,
        "allow_pinned": False,
        "allow_stat_cache": False,
        "no_remote_code": False,
        "db": None,
        "json": False,
        "no_color": True,
        "now": None,
    }
    base.update(kwargs)
    return SimpleNamespace(**base)


def run_cmd(a):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = wg.cmd_verify_weight(a)
    return code, out.getvalue(), err.getvalue()


with tempfile.TemporaryDirectory() as td_name:
    td = Path(td_name)
    target = td / "model.gguf"
    target.write_bytes(b"gguf")
    inspector = FakeInspector()
    inspector.set(target, make_inspection(target, DIGEST_A))
    missing_db = td / "missing.sqlite3"

    with mock.patch.object(wg, "_inspect_weight_target", inspector):
        # unknown -> INSUFFICIENT, missing DB is not created
        res = wg.verify_weight(target, inventory_path=missing_db)
        check("unknown weight is INSUFFICIENT", res.outcome == "INSUFFICIENT", res)
        check("unknown weight state is NOT_MANAGED", res.state == "NOT_MANAGED", res.state)
        check("unknown weight holds", res.hold is True, res)
        check("gate does not create a missing inventory", not missing_db.exists())
        code, _, _ = run_cmd(ns(path=target, db=missing_db))
        check("unknown weight exits 3", code == 3, code)

        # feed ALLOW -> ALLOW / 0
        feed_allow = [{"digest": DIGEST_A, "outcome": "ALLOW", "basis": "publisher_lfs"}]
        res = wg.verify_weight(target, inventory_path=missing_db, feed_entries=feed_allow)
        check("feed ALLOW allows", res.outcome == "ALLOW" and res.hold is False, res)
        check("feed ALLOW basis is feed", res.basis == "feed", res.basis)
        check("feed ALLOW carries digest and files", res.digest == DIGEST_A and len(res.files) == 1)
    with (
        mock.patch.object(wg, "_inspect_weight_target", inspector),
        mock.patch.object(wg, "_load_feed_entries", lambda *a, **k: (feed_allow, [])),
    ):
        code, out, _ = run_cmd(ns(path=target, db=missing_db, feed="f.json", feed_key="k.json"))
        check("feed ALLOW exits 0", code == 0, code)
        code, out, _ = run_cmd(
            ns(path=target, db=missing_db, feed="f.json", feed_key="k.json", json=True)
        )
        doc = json.loads(out)
        expected_keys = {
            "schema",
            "schema_version",
            "outcome",
            "state",
            "hold",
            "reasons",
            "digest",
            "digest_source",
            "basis",
            "verdict",
            "change_state",
            "locator",
            "files",
        }
        check("JSON result has expected shape", set(doc) == expected_keys, sorted(doc))
        check(
            "JSON result fields are populated",
            doc["schema"] == "repobeagle-weight-gate"
            and doc["schema_version"] == 1
            and doc["outcome"] == "ALLOW"
            and doc["hold"] is False
            and doc["digest"] == DIGEST_A
            and isinstance(doc["reasons"], list)
            and isinstance(doc["files"], list),
            doc,
        )
        code, _, err = run_cmd(ns(path=target, feed="f.json"))
        check("--feed without --feed-key exits 4", code == 4 and "feed-key" in err, (code, err))

    with (
        mock.patch.object(wg, "_inspect_weight_target", inspector),
        mock.patch.object(
            wg, "_load_feed_entries", mock.Mock(side_effect=wg.WeightGateError("feed tampered"))
        ),
    ):
        code, _, err = run_cmd(ns(path=target, feed="f.json", feed_key="k.json"))
        check("invalid feed exits 4", code == 4 and "feed" in err.lower(), (code, err))

    # --- changed state, feed clears, publisher_match does not ---
    with tempfile.TemporaryDirectory() as td2:
        db = Path(td2) / "inventory.sqlite3"
        inv = LocalInventory(db)
        obs.record_observation(inv, kind="weight", locator=str(target), digest=DIGEST_A)
        obs.record_observation(inv, kind="weight", locator=str(target), digest=DIGEST_B)
        row = obs.get_observation(inv, "weight", str(target))
        check(
            "observation records changed state",
            row is not None and row["change_state"] == "changed",
            row,
        )
        inspector2 = FakeInspector()
        inspector2.set(target, make_inspection(target, DIGEST_B))
        with mock.patch.object(wg, "_inspect_weight_target", inspector2):
            res = wg.verify_weight(target, inventory_path=db)
            check(
                "changed digest without evidence is INSUFFICIENT",
                res.outcome == "INSUFFICIENT" and res.state == "CHANGED",
                res,
            )
            res = wg.verify_weight(
                target,
                inventory_path=db,
                feed_entries=[{"digest": DIGEST_B, "outcome": "ALLOW"}],
            )
            check(
                "feed ALLOW clears changed",
                res.outcome == "ALLOW" and res.change_state == "unchanged",
                res,
            )
            obs.record_digest_evidence(
                inv,
                digest=DIGEST_B,
                basis="publisher_match",
                outcome="ALLOW",
                source="huggingface",
            )
            res = wg.verify_weight(target, inventory_path=db)
            check(
                "publisher_match alone does not clear changed",
                res.outcome == "INSUFFICIENT" and res.state == "CHANGED",
                res,
            )

        db2 = Path(td2) / "fresh.sqlite3"
        inv2 = LocalInventory(db2)
        obs.record_observation(inv2, kind="weight", locator=str(target), digest=DIGEST_B)
        obs.record_digest_evidence(
            inv2,
            digest=DIGEST_B,
            basis="publisher_match",
            outcome="ALLOW",
            source="huggingface",
        )
        with mock.patch.object(wg, "_inspect_weight_target", inspector2):
            res = wg.verify_weight(target, inventory_path=db2)
            check(
                "publisher_match allows an unchanged observation",
                res.outcome == "ALLOW" and res.basis == "publisher_match",
                res,
            )

        # --- revocation / digest evidence BLOCK ---
        obs.record_revocation(inv, digest=DIGEST_B, reason="malicious payload")
        with mock.patch.object(wg, "_inspect_weight_target", inspector2):
            res = wg.verify_weight(target, inventory_path=db)
            check(
                "revocation blocks",
                res.outcome == "BLOCK" and res.state == "REVOKED" and res.basis == "revocation",
                res,
            )
            code, _, _ = run_cmd(ns(path=target, db=db))
            check("revoked weight exits 2", code == 2, code)
            res = wg.verify_weight(
                target,
                inventory_path=missing_db,
                revocations=[{"digest": DIGEST_B, "reason": "feed revocation"}],
            )
            check("feed revocation blocks", res.outcome == "BLOCK", res)
            res = wg.verify_weight(
                target,
                inventory_path=missing_db,
                feed_entries=[{"digest": DIGEST_B, "outcome": "BLOCK", "basis": "revocation"}],
            )
            check("feed BLOCK entry blocks", res.outcome == "BLOCK", res)

        # --- observation outcome BLOCK is digest-level ---
        db3 = Path(td2) / "obsblock.sqlite3"
        inv3 = LocalInventory(db3)
        obs.record_observation(
            inv3, kind="weight", locator="/elsewhere/model.gguf", digest=DIGEST_B, outcome="BLOCK"
        )
        with mock.patch.object(wg, "_inspect_weight_target", inspector2):
            res = wg.verify_weight(target, inventory_path=db3)
            check(
                "BLOCK observation for the same digest blocks",
                res.outcome == "BLOCK" and res.basis == "observation",
                res,
            )

        # --- receipt evidence allows ---
        db4 = Path(td2) / "receipt.sqlite3"
        inv4 = LocalInventory(db4)
        obs.record_digest_evidence(
            inv4, digest=DIGEST_B, basis="receipt", outcome="ALLOW", source="local-receipt"
        )
        with mock.patch.object(wg, "_inspect_weight_target", inspector2):
            res = wg.verify_weight(target, inventory_path=db4)
            check(
                "receipt ALLOW allows",
                res.outcome == "ALLOW" and res.basis == "receipt",
                res,
            )

    # --- custom code REVIEW and --no-remote-code ---
    with tempfile.TemporaryDirectory() as td3:
        target3 = Path(td3) / "model.gguf"
        target3.write_bytes(b"gguf")
        inspector3 = FakeInspector()
        inspector3.set(
            target3,
            make_inspection(
                target3,
                DIGEST_C,
                verdict="YELLOW",
                outcome="REVIEW",
                custom_code=["modeling.py"],
                reasons=["custom_code"],
            ),
        )
        with mock.patch.object(wg, "_inspect_weight_target", inspector3):
            res = wg.verify_weight(target3)
            check(
                "custom code without evidence is REVIEW",
                res.outcome == "REVIEW" and res.basis == "custom_code",
                res,
            )
            code, _, _ = run_cmd(ns(path=target3))
            check("custom code exits 1", code == 1, code)
            feed3 = [{"digest": DIGEST_C, "outcome": "ALLOW"}]
            res = wg.verify_weight(target3, feed_entries=feed3)
            check("custom code still REVIEW with evidence", res.outcome == "REVIEW", res)
            res = wg.verify_weight(target3, feed_entries=feed3, no_remote_code=True)
            check(
                "--no-remote-code allows custom code with evidence",
                res.outcome == "ALLOW",
                res,
            )
            code, _, _ = run_cmd(ns(path=target3, no_remote_code=True))
            check("--no-remote-code without evidence still INSUFFICIENT", code == 3, code)
            wg.verify_weight(target3, loader="gguf")
            check(
                "--loader is forwarded to weight_trust",
                inspector3.calls[-1]["loader"] == "gguf",
                inspector3.calls[-1],
            )

            # MUST-FIX 3: --no-remote-code does not clear other REVIEW causes.
            inspector3.set(
                target3,
                make_inspection(
                    target3,
                    DIGEST_C,
                    format="opaque",
                    verdict="YELLOW",
                    outcome="REVIEW",
                    custom_code=["x.py"],
                    reasons=["custom_code", "opaque_format"],
                ),
            )
            res = wg.verify_weight(target3, feed_entries=feed3, no_remote_code=True)
            check(
                "opaque/pickle plus custom code still REVIEW with --no-remote-code",
                res.outcome == "REVIEW",
                res,
            )
            inspector3.set(
                target3,
                make_inspection(
                    target3,
                    DIGEST_C,
                    verdict="YELLOW",
                    outcome="REVIEW",
                    custom_code=["modeling.py"],
                    reasons=["custom_code"],
                ),
            )
            res = wg.verify_weight(
                target3,
                feed_entries=[{"digest": DIGEST_C, "outcome": "REVIEW"}],
                no_remote_code=True,
            )
            check(
                "feed REVIEW evidence still REVIEW with --no-remote-code",
                res.outcome == "REVIEW",
                res,
            )

    # --- corrupt / newer schema databases ---
    with tempfile.TemporaryDirectory() as td4:
        target4 = Path(td4) / "model.gguf"
        target4.write_bytes(b"gguf")
        inspector4 = FakeInspector()
        inspector4.set(target4, make_inspection(target4, DIGEST_A))
        corrupt = Path(td4) / "corrupt.sqlite3"
        corrupt.write_bytes(b"not a sqlite database")
        with mock.patch.object(wg, "_inspect_weight_target", inspector4):
            try:
                wg.verify_weight(target4, inventory_path=corrupt)
                check("corrupt database raises WeightGateError", False)
            except wg.WeightGateError:
                check("corrupt database raises WeightGateError", True)
            code, _, err = run_cmd(ns(path=target4, db=corrupt))
            check("corrupt database exits 4", code == 4 and "inventory" in err, (code, err))

            newer = Path(td4) / "newer.sqlite3"
            LocalInventory(newer)
            conn = sqlite3.connect(newer)
            conn.execute(
                "INSERT INTO schema_migrations(version, applied_at) VALUES(?, ?)", (99, 0.0)
            )
            conn.commit()
            conn.close()
            try:
                wg.verify_weight(target4, inventory_path=newer)
                check("newer schema raises WeightGateError", False)
            except wg.WeightGateError:
                check("newer schema raises WeightGateError", True)
            code, _, _ = run_cmd(ns(path=target4, db=newer))
            check("newer schema exits 4", code == 4, code)

    # --- no_intelligence restriction satisfied by trusted evidence ---
    with tempfile.TemporaryDirectory() as td5:
        target5 = Path(td5) / "model.gguf"
        target5.write_bytes(b"gguf")
        db5 = Path(td5) / "inventory.sqlite3"
        inv5 = LocalInventory(db5)
        art = inv5.register_artifact(
            DIGEST_A,
            ecosystem="hf",
            package_name="model",
            package_version="1",
            current_action="REVIEW",
            requested_action="load",
        )
        inv5.sync_restrictions(
            art["artifact_id"],
            [{"code": "no_intelligence", "action": "REVIEW", "reason": "no snapshot"}],
        )
        inspector5 = FakeInspector()
        inspector5.set(target5, make_inspection(target5, DIGEST_A))
        with mock.patch.object(wg, "_inspect_weight_target", inspector5):
            res = wg.verify_weight(target5, inventory_path=db5)
            check(
                "no_intelligence restriction holds without evidence",
                res.outcome == "BLOCK" and res.state == "REVOKED",
                res,
            )
            res = wg.verify_weight(
                target5,
                inventory_path=db5,
                feed_entries=[{"digest": DIGEST_A, "outcome": "ALLOW"}],
            )
            check(
                "no_intelligence restriction satisfied by trusted evidence",
                res.outcome == "ALLOW",
                res,
            )
        # Another active restriction cannot be satisfied by evidence.
        inv5.sync_restrictions(
            art["artifact_id"],
            [
                {"code": "no_intelligence", "action": "REVIEW"},
                {"code": "advisory:malicious", "action": "REVIEW"},
            ],
        )
        with mock.patch.object(wg, "_inspect_weight_target", inspector5):
            res = wg.verify_weight(
                target5,
                inventory_path=db5,
                feed_entries=[{"digest": DIGEST_A, "outcome": "ALLOW"}],
            )
            check(
                "non-intelligence restriction still holds with evidence",
                res.outcome == "BLOCK",
                res,
            )

    # --- pin and --allow-pinned ---
    with tempfile.TemporaryDirectory() as td6:
        target6 = Path(td6) / "model.gguf"
        target6.write_bytes(b"gguf")
        db6 = Path(td6) / "inventory.sqlite3"
        inspector6 = FakeInspector()
        inspector6.set(target6, make_inspection(target6, DIGEST_A))
        with mock.patch.object(wg, "_inspect_weight_target", inspector6):
            code, out, _ = run_cmd(ns(path=target6, db=db6, pin=True, allow_pinned=True))
            check("pin + --allow-pinned exits 0", code == 0 and "ALLOW" in out, (code, out))
            check("pin prints pin basis", "basis=pin" in out, out)
            inv6 = LocalInventory.open_readonly(db6)
            row = obs.get_observation(inv6, "weight", str(target6.resolve()))
            check(
                "pin records observation and approval",
                row is not None
                and row["approved_digest"] == DIGEST_A
                and row["approval_basis"] == "pin"
                and row["change_state"] == "unchanged",
                row,
            )
            code, out, _ = run_cmd(ns(path=target6, db=db6))
            check(
                "pin alone without --allow-pinned is INSUFFICIENT",
                code == 3 and "INSUFFICIENT" in out,
                (code, out),
            )
            code, out, _ = run_cmd(ns(path=target6, db=db6, allow_pinned=True))
            check(
                "pin with --allow-pinned allows",
                code == 0 and "ALLOW" in out,
                (code, out),
            )
            code, out, _ = run_cmd(ns(path=target6, db=db6, feed="f.json", feed_key="k.json"))
            # feed is patched below; here it exits 4 because weight_feed is not used.
            check("pin with unpatched feed is operational error", code == 4, code)

        # pin never overrides BLOCK
        inspector6.set(
            target6,
            make_inspection(
                target6,
                DIGEST_A,
                verdict="RED",
                outcome="BLOCK",
                findings=[{"code": "payload", "severity": "high", "detail": "bad"}],
            ),
        )
        with mock.patch.object(wg, "_inspect_weight_target", inspector6):
            code, out, _ = run_cmd(ns(path=target6, db=db6, pin=True, allow_pinned=True))
            check("pin never overrides BLOCK", code == 2 and "BLOCK" in out, (code, out))

        # pin + feed evidence (without --allow-pinned) allows via feed
        db6b = Path(td6) / "pinned-feed.sqlite3"
        inspector6.set(target6, make_inspection(target6, DIGEST_A))
        with (
            mock.patch.object(wg, "_inspect_weight_target", inspector6),
            mock.patch.object(wg, "_load_feed_entries", lambda *a, **k: (feed_allow, [])),
        ):
            code, out, _ = run_cmd(ns(path=target6, db=db6b, pin=True))
            check("pin without --allow-pinned exits 3", code == 3, code)
            code, out, _ = run_cmd(ns(path=target6, db=db6b, feed="f.json", feed_key="k.json"))
            check("pin with feed evidence allows", code == 0, code)

    # --- expected identity mismatches ---
    with tempfile.TemporaryDirectory() as td7:
        target7 = Path(td7) / "model.gguf"
        target7.write_bytes(b"gguf")
        inspector7 = FakeInspector()
        inspector7.set(
            target7,
            make_inspection(target7, DIGEST_A, claims={"repo": REPO, "commit": COMMIT}),
        )
        with mock.patch.object(wg, "_inspect_weight_target", inspector7):
            res = wg.verify_weight(target7, expected_digest=DIGEST_B)
            check(
                "expected digest mismatch blocks",
                res.outcome == "BLOCK" and res.state == "MISMATCH",
                res,
            )
            res = wg.verify_weight(target7, expected_repo="other/model")
            check("expected repo mismatch blocks", res.outcome == "BLOCK", res)
            res = wg.verify_weight(target7, expected_commit="2" * 40)
            check("expected commit mismatch blocks", res.outcome == "BLOCK", res)
            res = wg.verify_weight(
                target7,
                expected_digest=DIGEST_A,
                expected_repo=REPO,
                expected_commit=COMMIT,
                feed_entries=feed_allow,
            )
            check(
                "matching expectations allow with evidence",
                res.outcome == "ALLOW",
                res,
            )
            code, _, _ = run_cmd(ns(path=target7, expect_digest=DIGEST_B))
            check("expect mismatch exits 2", code == 2, code)

    # --- inspection findings / incomplete ---
    with tempfile.TemporaryDirectory() as td8:
        target8 = Path(td8) / "model.gguf"
        target8.write_bytes(b"gguf")
        inspector8 = FakeInspector()
        with mock.patch.object(wg, "_inspect_weight_target", inspector8):
            inspector8.set(
                target8,
                make_inspection(
                    target8,
                    DIGEST_A,
                    verdict="RED",
                    outcome="BLOCK",
                    findings=[{"code": "gguf_trailing_bytes", "severity": "critical"}],
                ),
            )
            res = wg.verify_weight(target8)
            check(
                "inspection findings block",
                res.outcome == "BLOCK" and res.state == "BLOCKED",
                res,
            )
            code, _, _ = run_cmd(ns(path=target8))
            check("findings exit 2", code == 2, code)

            # BLOCK only on verdict RED / outcome BLOCK; medium findings -> REVIEW.
            inspector8.set(
                target8,
                make_inspection(
                    target8,
                    DIGEST_A,
                    verdict="YELLOW",
                    outcome="REVIEW",
                    findings=[{"code": "medium_issue", "severity": "medium"}],
                ),
            )
            res = wg.verify_weight(target8)
            check(
                "medium-only findings are REVIEW",
                res.outcome == "REVIEW" and res.state == "REVIEW",
                res,
            )
            inspector8.set(
                target8,
                make_inspection(
                    target8,
                    DIGEST_A,
                    verdict="GREEN",
                    outcome="ALLOW",
                    findings=[{"code": "odd_finding", "severity": "high"}],
                ),
            )
            res = wg.verify_weight(target8)
            check(
                "findings without RED/BLOCK verdict do not BLOCK",
                res.outcome == "REVIEW",
                res,
            )
            inspector8.set(
                target8,
                make_inspection(target8, DIGEST_A, verdict="RED", outcome="ALLOW"),
            )
            res = wg.verify_weight(target8)
            check("verdict RED blocks even without findings", res.outcome == "BLOCK", res)
            inspector8.set(
                target8,
                make_inspection(target8, DIGEST_A, verdict="YELLOW", outcome="BLOCK"),
            )
            res = wg.verify_weight(target8)
            check("outcome BLOCK blocks even without findings", res.outcome == "BLOCK", res)
            inspector8.set(
                target8,
                make_inspection(
                    target8,
                    DIGEST_A,
                    verdict="YELLOW",
                    outcome="REVIEW",
                    gaps=[{"code": "uninspected_file", "path": "notes.bin"}],
                ),
            )
            res = wg.verify_weight(target8)
            check(
                "review gap (uninspected_file) is REVIEW, not incomplete",
                res.outcome == "REVIEW",
                res,
            )

            inspector8.set(
                target8,
                make_inspection(
                    target8,
                    DIGEST_A,
                    verdict="YELLOW",
                    outcome="INSUFFICIENT",
                    complete=False,
                    gaps=[{"code": "missing_shard", "detail": "00002"}],
                ),
            )
            res = wg.verify_weight(target8)
            check(
                "incomplete inspection is INSUFFICIENT",
                res.outcome == "INSUFFICIENT" and res.state == "INCOMPLETE",
                res,
            )
            code, _, _ = run_cmd(ns(path=target8))
            check("incomplete exits 3", code == 3, code)

            # operational error from inspection
            inspector8.set(target8, FileNotFoundError("gone"))
            try:
                wg.verify_weight(target8)
                check("inspection exception raises WeightGateError", False)
            except wg.WeightGateError:
                check("inspection exception raises WeightGateError", True)
            code, _, err = run_cmd(ns(path=target8))
            check("inspection exception exits 4", code == 4 and "inspection" in err, (code, err))

    # --- managed artifact approvals ---
    with tempfile.TemporaryDirectory() as td9:
        target9 = Path(td9) / "model.gguf"
        target9.write_bytes(b"gguf")
        db9 = Path(td9) / "inventory.sqlite3"
        inv9 = LocalInventory(db9)
        inv9.register_artifact(
            DIGEST_A,
            ecosystem="hf",
            package_name="model",
            package_version="1",
            current_action="ALLOW",
            requested_action="load",
        )
        inspector9 = FakeInspector()
        inspector9.set(target9, make_inspection(target9, DIGEST_A))
        with mock.patch.object(wg, "_inspect_weight_target", inspector9):
            res = wg.verify_weight(target9, inventory_path=db9)
            check(
                "managed ALLOW covering load allows",
                res.outcome == "ALLOW" and res.basis == "managed",
                res,
            )
        db9b = Path(td9) / "download-only.sqlite3"
        inv9b = LocalInventory(db9b)
        inv9b.register_artifact(
            DIGEST_A,
            ecosystem="hf",
            package_name="model",
            package_version="1",
            current_action="ALLOW",
            requested_action="download",
        )
        with mock.patch.object(wg, "_inspect_weight_target", inspector9):
            res = wg.verify_weight(target9, inventory_path=db9b)
            check(
                "managed approval for download is INSUFFICIENT",
                res.outcome == "INSUFFICIENT" and res.state == "INVALID",
                res,
            )
        db9c = Path(td9) / "blocked.sqlite3"
        inv9c = LocalInventory(db9c)
        inv9c.register_artifact(
            DIGEST_A,
            ecosystem="hf",
            package_name="model",
            package_version="1",
            current_action="BLOCK",
            requested_action="load",
        )
        with mock.patch.object(wg, "_inspect_weight_target", inspector9):
            res = wg.verify_weight(target9, inventory_path=db9c)
            check(
                "managed BLOCK record blocks",
                res.outcome == "BLOCK" and res.state == "REVOKED",
                res,
            )

    # --- stat cache reuse passes existing observation members ---
    with tempfile.TemporaryDirectory() as td10:
        target10 = Path(td10) / "model.gguf"
        target10.write_bytes(b"gguf")
        db10 = Path(td10) / "inventory.sqlite3"
        inv10 = LocalInventory(db10)
        obs.record_observation(
            inv10,
            kind="weight",
            locator=str(target10.resolve()),
            digest=DIGEST_A,
            members=make_inspection(target10, DIGEST_A)["files"],
        )
        inspector10 = FakeInspector()
        inspector10.set(target10, make_inspection(target10, DIGEST_A))
        with mock.patch.object(wg, "_inspect_weight_target", inspector10):
            wg.verify_weight(target10, inventory_path=db10, allow_stat_cache=False)
            check(
                "stat cache disabled passes no reuse_members",
                inspector10.calls[-1]["reuse_members"] is None,
                inspector10.calls[-1],
            )
            wg.verify_weight(target10, inventory_path=db10, allow_stat_cache=True)
            reused = inspector10.calls[-1]["reuse_members"]
            check(
                "stat cache enabled passes stored members",
                isinstance(reused, list) and len(reused) == 1,
                reused,
            )

    # --- real signed feed: trust store, public key, tamper, expiry ---
    with tempfile.TemporaryDirectory() as td11:
        target11 = Path(td11) / "model.gguf"
        target11.write_bytes(b"gguf")
        inspector11 = FakeInspector()
        inspector11.set(target11, make_inspection(target11, DIGEST_A))
        seed = hashlib.sha256(b"weight-gate-feed-seed").digest()
        signer = receipts.LocalKeySigner(seed)
        issued = "2023-11-14T22:13:20Z"
        expires = "2023-11-15T22:13:20Z"
        feed_doc = wf.build_feed(
            [
                {
                    "digest": DIGEST_A,
                    "size": 4,
                    "format": "gguf",
                    "repo": REPO,
                    "commit": COMMIT,
                    "path": target11.name,
                    "outcome": "ALLOW",
                    "basis": "publisher_lfs",
                    "coverage": "header",
                    "report_sha256": "c" * 64,
                    "ruleset_version": "1.3.0",
                }
            ],
            signer=signer,
            sequence=1,
            issued_at=issued,
            expires_at=expires,
        )
        feed_path = Path(td11) / "verdicts.json"
        feed_path.write_text(json.dumps(feed_doc), encoding="utf-8")
        trust = receipts.TrustStore(
            [
                {
                    "key_id": signer.key_id,
                    "public_key": base64.b64encode(signer.public_key).decode("ascii"),
                }
            ]
        )
        trust_path = Path(td11) / "trust.json"
        trust_path.write_text(json.dumps(trust.to_dict()), encoding="utf-8")
        pub_path = Path(td11) / "pub.key"
        pub_path.write_text(base64.b64encode(signer.public_key).decode("ascii"), encoding="utf-8")
        feed_now = 1_700_000_000.0
        with mock.patch.object(wg, "_inspect_weight_target", inspector11):
            code, out, err = run_cmd(
                ns(
                    path=target11,
                    feed=str(feed_path),
                    feed_key=str(trust_path),
                    now=feed_now,
                )
            )
            check(
                "real signed feed with trust store allows",
                code == 0 and "ALLOW" in out,
                (code, out, err),
            )
            code, out, err = run_cmd(
                ns(path=target11, feed=str(feed_path), feed_key=str(pub_path), now=feed_now)
            )
            check("real signed feed with public key allows", code == 0, (code, out, err))
            bad_doc = dict(feed_doc)
            bad_doc["entries"] = [dict(e, outcome="BLOCK") for e in feed_doc.get("entries") or []]
            bad_path = Path(td11) / "tampered.json"
            bad_path.write_text(json.dumps(bad_doc), encoding="utf-8")
            code, out, err = run_cmd(
                ns(path=target11, feed=str(bad_path), feed_key=str(trust_path), now=feed_now)
            )
            check("tampered real feed exits 4", code == 4, (code, out, err))
            code, out, err = run_cmd(
                ns(
                    path=target11,
                    feed=str(feed_path),
                    feed_key=str(trust_path),
                    now=feed_now + 90000,
                )
            )
            check("expired feed does not allow", code == 3, (code, out, err))
            code, out, err = run_cmd(
                ns(
                    path=target11,
                    feed=str(feed_path),
                    feed_key=str(trust_path),
                    now=feed_now,
                    feed_min_sequence=2,
                )
            )
            check("feed below --feed-min-sequence exits 4", code == 4, (code, out, err))
            code, out, err = run_cmd(
                ns(
                    path=target11,
                    feed=str(feed_path),
                    feed_key=str(trust_path),
                    now=feed_now,
                    feed_min_sequence=1,
                )
            )
            check("feed at --feed-min-sequence allows", code == 0, (code, out, err))

    sp = argparse.ArgumentParser()
    subs = sp.add_subparsers(dest="cmd")
    wg.configure(subs)
    parsed = sp.parse_args(
        [
            "verify-weight",
            "x",
            "--feed-min-sequence",
            "7",
            "--receipt",
            "r.json",
            "--trust",
            "t.json",
        ]
    )
    check(
        "verify-weight parser exposes feed-min-sequence and receipt flags",
        parsed.feed_min_sequence == 7 and parsed.receipt == "r.json" and parsed.trust == "t.json",
        parsed,
    )

    # --- MUST-FIX 8: changed content at a known path and publisher revision ---
    with tempfile.TemporaryDirectory() as td12:
        target12 = Path(td12) / "model.gguf"
        target12.write_bytes(b"gguf")
        locator12 = str(target12.resolve())
        db12 = Path(td12) / "inventory.sqlite3"
        inv12 = LocalInventory(db12)
        obs.record_observation(inv12, kind="weight", locator=locator12, digest=DIGEST_A)
        obs.record_approval(
            inv12, kind="weight", locator=locator12, digest=DIGEST_A, basis="operator"
        )
        row12 = obs.get_observation(inv12, "weight", locator12)
        check(
            "observation is stored unchanged with old digest",
            row12 is not None
            and row12["digest"] == DIGEST_A
            and row12["change_state"] == "unchanged",
            row12,
        )
        inspector12 = FakeInspector()
        inspector12.set(target12, make_inspection(target12, DIGEST_B))
        with mock.patch.object(wg, "_inspect_weight_target", inspector12):
            res = wg.verify_weight(target12, inventory_path=db12)
            check(
                "replaced content at a known path is treated as CHANGED",
                res.outcome == "INSUFFICIENT" and res.state == "CHANGED",
                res,
            )

        db12b = Path(td12) / "publisher.sqlite3"
        inv12b = LocalInventory(db12b)
        obs.record_observation(inv12b, kind="weight", locator=locator12, digest=DIGEST_B)
        obs.record_digest_evidence(
            inv12b,
            digest=DIGEST_B,
            basis="publisher_match",
            outcome="ALLOW",
            source="huggingface",
            revision="d" * 40,
        )
        with mock.patch.object(wg, "_inspect_weight_target", inspector12):
            res = wg.verify_weight(target12, inventory_path=db12b, expected_commit=COMMIT)
            check(
                "publisher_match revision differing from commit is not ALLOW",
                res.outcome == "INSUFFICIENT",
                res,
            )
        db12c = Path(td12) / "publisher-ok.sqlite3"
        inv12c = LocalInventory(db12c)
        obs.record_observation(inv12c, kind="weight", locator=locator12, digest=DIGEST_B)
        obs.record_digest_evidence(
            inv12c,
            digest=DIGEST_B,
            basis="publisher_match",
            outcome="ALLOW",
            source="huggingface",
            revision=COMMIT,
        )
        with mock.patch.object(wg, "_inspect_weight_target", inspector12):
            res = wg.verify_weight(target12, inventory_path=db12c, expected_commit=COMMIT)
            check(
                "publisher_match revision matching commit allows",
                res.outcome == "ALLOW" and res.basis == "publisher_match",
                res,
            )

    # --- MUST-FIX 1: directory targets check every weight member digest ---
    with tempfile.TemporaryDirectory() as td13:
        target13 = Path(td13) / "snapshot"
        target13.mkdir()
        (target13 / "a.safetensors").write_bytes(b"a")
        (target13 / "b.safetensors").write_bytes(b"b")
        member_files = [
            {
                "path": "a.safetensors",
                "digest": DIGEST_M1,
                "size": 1,
                "role": "weights",
                "stat": {},
            },
            {
                "path": "b.safetensors",
                "digest": DIGEST_M2,
                "size": 1,
                "role": "weights",
                "stat": {},
            },
        ]
        inspector13 = FakeInspector()
        inspector13.set(
            target13,
            make_inspection(
                target13,
                SET_DIGEST,
                digest_kind="weight-set",
                files=member_files,
            ),
        )
        feed_all = [
            {"digest": DIGEST_M1, "outcome": "ALLOW"},
            {"digest": DIGEST_M2, "outcome": "ALLOW"},
        ]
        feed_partial = [{"digest": DIGEST_M1, "outcome": "ALLOW"}]
        with mock.patch.object(wg, "_inspect_weight_target", inspector13):
            res = wg.verify_weight(target13, feed_entries=feed_all)
            check(
                "directory with all member digests allowed",
                res.outcome == "ALLOW" and res.basis == "feed",
                res,
            )
            res = wg.verify_weight(target13, feed_entries=feed_partial)
            check(
                "partial member feed coverage is INSUFFICIENT",
                res.outcome == "INSUFFICIENT" and res.state == "PARTIAL_COVERAGE",
                res,
            )
            res = wg.verify_weight(
                target13, feed_entries=[{"digest": SET_DIGEST, "outcome": "ALLOW"}]
            )
            check(
                "set digest feed ALLOW without member coverage is INSUFFICIENT",
                res.outcome == "INSUFFICIENT" and res.state == "PARTIAL_COVERAGE",
                res,
            )
            res = wg.verify_weight(
                target13, revocations=[{"digest": DIGEST_M1, "reason": "bad shard"}]
            )
            check(
                "revoked member digest blocks directory",
                res.outcome == "BLOCK" and res.basis == "revocation",
                res,
            )
            res = wg.verify_weight(
                target13,
                feed_entries=feed_all + [{"digest": DIGEST_M1, "outcome": "BLOCK"}],
            )
            check("feed BLOCK for a member blocks directory", res.outcome == "BLOCK", res)
        db13 = Path(td13) / "inventory.sqlite3"
        inv13 = LocalInventory(db13)
        obs.record_revocation(inv13, digest=DIGEST_M1, reason="bad member")
        with mock.patch.object(wg, "_inspect_weight_target", inspector13):
            res = wg.verify_weight(target13, inventory_path=db13, feed_entries=feed_all)
            check(
                "active BLOCK digest evidence on member blocks directory",
                res.outcome == "BLOCK",
                res,
            )
        db13b = Path(td13) / "managed.sqlite3"
        inv13b = LocalInventory(db13b)
        inv13b.register_artifact(
            DIGEST_M1,
            ecosystem="hf",
            package_name="model",
            package_version="1",
            current_action="BLOCK",
            requested_action="load",
        )
        with mock.patch.object(wg, "_inspect_weight_target", inspector13):
            res = wg.verify_weight(target13, inventory_path=db13b, feed_entries=feed_all)
            check(
                "managed non-ALLOW record on member blocks directory",
                res.outcome == "BLOCK" and res.basis == "managed",
                res,
            )
        db13c = Path(td13) / "shared.sqlite3"
        inv13c = LocalInventory(db13c)
        obs.record_observation(
            inv13c,
            kind="weight",
            locator="/other/model.safetensors",
            digest=DIGEST_M1,
            outcome="BLOCK",
        )
        with mock.patch.object(wg, "_inspect_weight_target", inspector13):
            res = wg.verify_weight(target13, inventory_path=db13c, feed_entries=feed_all)
            check(
                "member observation BLOCK is not looped for shared files",
                res.outcome == "ALLOW",
                res,
            )

    # --- MUST-FIX 10: --pin never pins a BLOCK expectation mismatch ---
    with tempfile.TemporaryDirectory() as td14:
        target14 = Path(td14) / "model.gguf"
        target14.write_bytes(b"gguf")
        locator14 = str(target14.resolve())
        db14 = Path(td14) / "inventory.sqlite3"
        LocalInventory(db14)
        inspector14 = FakeInspector()
        inspector14.set(target14, make_inspection(target14, DIGEST_A))
        with mock.patch.object(wg, "_inspect_weight_target", inspector14):
            code, out, _ = run_cmd(ns(path=target14, db=db14, pin=True, expect_digest=DIGEST_B))
            check(
                "--pin with failed expectation exits 2 without pinning",
                code == 2 and "MISMATCH" in out,
                (code, out),
            )
            inv14 = LocalInventory.open_readonly(db14)
            check(
                "failed --expect-digest does not record a pin",
                obs.get_observation(inv14, "weight", locator14) is None,
            )
            code, out, _ = run_cmd(ns(path=target14, db=db14, allow_pinned=True))
            check(
                "later --allow-pinned is still INSUFFICIENT after refused pin",
                code == 3 and "INSUFFICIENT" in out,
                (code, out),
            )

    # --- SHOULD-FIX: signed receipt evidence ---
    with tempfile.TemporaryDirectory() as td15:
        target15 = Path(td15) / "model.gguf"
        target15.write_bytes(b"gguf")
        inspector15 = FakeInspector()
        inspector15.set(target15, make_inspection(target15, DIGEST_A))
        seed15 = hashlib.sha256(b"weight-gate-receipt-seed").digest()
        signer15 = receipts.LocalKeySigner(seed15)
        trust15 = receipts.TrustStore(
            [
                {
                    "key_id": signer15.key_id,
                    "public_key": base64.b64encode(signer15.public_key).decode("ascii"),
                }
            ]
        )
        trust_path15 = Path(td15) / "trust.json"
        trust_path15.write_text(json.dumps(trust15.to_dict()), encoding="utf-8")
        receipt_now = 1_700_000_000.0
        issued_at15 = "2023-11-14T22:13:20Z"
        expires_at15 = "2023-11-15T22:13:20Z"

        def make_receipt(digest, action="load", result="ALLOW"):
            payload = receipts.build_receipt_payload(
                canonical_origin="https://huggingface.co/owner/model",
                resolved_revision=COMMIT,
                artifact_digest=digest,
                action=action,
                result=result,
                enforcement_state="enforced",
                issued_at=issued_at15,
                expires_at=expires_at15,
                signer_reference=signer15.reference,
                extra={
                    "receipt_source": "scanner_report",
                    "authoritative_decision": True,
                },
            )
            return receipts.issue_receipt(payload, signer15)

        issued15 = make_receipt(DIGEST_A)
        receipt_path15 = Path(td15) / "receipt.json"
        receipt_path15.write_bytes(issued15["receipt_bytes"])
        (Path(td15) / "receipt.bundle.json").write_text(
            json.dumps(issued15["bundle"]), encoding="utf-8"
        )
        export_path15 = Path(td15) / "export.json"
        export_path15.write_text(
            json.dumps({"receipt": issued15["payload"], "bundle": issued15["bundle"]}),
            encoding="utf-8",
        )
        with mock.patch.object(wg, "_inspect_weight_target", inspector15):
            code, out, err = run_cmd(
                ns(
                    path=target15,
                    receipt=str(receipt_path15),
                    trust=str(trust_path15),
                    now=receipt_now,
                )
            )
            check(
                "authorized receipt allows via sibling bundle",
                code == 0 and "basis=receipt" in out,
                (code, out, err),
            )
            code, out, err = run_cmd(
                ns(
                    path=target15,
                    receipt=str(export_path15),
                    trust=str(trust_path15),
                    now=receipt_now,
                )
            )
            check("authorized receipt allows via embedded bundle", code == 0, (code, out, err))

            issued_wrong = make_receipt(DIGEST_B)
            wrong_path = Path(td15) / "wrong.json"
            wrong_path.write_bytes(issued_wrong["receipt_bytes"])
            (Path(td15) / "wrong.bundle.json").write_text(
                json.dumps(issued_wrong["bundle"]), encoding="utf-8"
            )
            code, out, err = run_cmd(
                ns(
                    path=target15,
                    receipt=str(wrong_path),
                    trust=str(trust_path15),
                    now=receipt_now,
                )
            )
            check("receipt for another digest is not ALLOW", code == 3, (code, out, err))

            issued_download = make_receipt(DIGEST_A, action="download")
            download_path = Path(td15) / "download.json"
            download_path.write_bytes(issued_download["receipt_bytes"])
            (Path(td15) / "download.bundle.json").write_text(
                json.dumps(issued_download["bundle"]), encoding="utf-8"
            )
            code, out, err = run_cmd(
                ns(
                    path=target15,
                    receipt=str(download_path),
                    trust=str(trust_path15),
                    now=receipt_now,
                )
            )
            check("receipt for download is not ALLOW for load", code == 3, (code, out, err))

            tampered = Path(td15) / "tampered.json"
            tampered.write_bytes(issued15["receipt_bytes"].replace(b'"load"', b'"execute"'))
            (Path(td15) / "tampered.bundle.json").write_text(
                json.dumps(issued15["bundle"]), encoding="utf-8"
            )
            code, out, err = run_cmd(
                ns(
                    path=target15,
                    receipt=str(tampered),
                    trust=str(trust_path15),
                    now=receipt_now,
                )
            )
            check("tampered receipt exits 4", code == 4, (code, out, err))
            code, out, err = run_cmd(ns(path=target15, receipt=str(receipt_path15)))
            check("--receipt without --trust exits 4", code == 4, (code, out, err))

    # --- managed_action_state semantics and H3 unchanged ---
    check(
        "managed_action_state strict unknown holds",
        wg.managed_action_state([], DIGEST_A, "load", strict=True)["hold"] is True,
    )
    check(
        "managed_action_state non-strict unknown does not hold",
        wg.managed_action_state([], DIGEST_A, "load")["hold"] is False,
    )
    check(
        "managed_action_state revoked holds",
        wg.managed_action_state(
            [{"current_action": "BLOCK", "requested_action": "load"}], DIGEST_A, "load"
        )["state"]
        == "REVOKED",
    )
    orig_inv_cls = cli.LocalInventory

    def broken_inv(*a, **k):
        raise RuntimeError("database locked")

    cli.LocalInventory = broken_inv  # type: ignore[misc, assignment]
    try:
        st = cli._managed_launch_state(DIGEST_A, "execute")
    finally:
        cli.LocalInventory = orig_inv_cls  # type: ignore[misc]
    check(
        "H3: cli._managed_launch_state unchanged and fails closed",
        st["state"] == "UNAVAILABLE" and st["hold"] is True and "database locked" in st["reason"],
        st,
    )

# --- round 2: a feed REVIEW is not overridden by publisher_match ALLOW ---
with tempfile.TemporaryDirectory() as td3:
    db3 = Path(td3) / "inventory.sqlite3"
    inv3 = LocalInventory(db3)
    obs.record_observation(inv3, kind="weight", locator=str(target), digest=DIGEST_A)
    obs.record_digest_evidence(
        inv3,
        digest=DIGEST_A,
        basis="publisher_match",
        outcome="ALLOW",
        source="huggingface",
    )
    inspector3 = FakeInspector()
    inspector3.set(target, make_inspection(target, DIGEST_A))
    with mock.patch.object(wg, "_inspect_weight_target", inspector3):
        res = wg.verify_weight(target, inventory_path=db3)
        check("publisher_match alone allows", res.outcome == "ALLOW", res)
        review = [{"digest": DIGEST_A, "outcome": "REVIEW", "basis": "feed"}]
        res = wg.verify_weight(target, inventory_path=db3, feed_entries=review)
        check(
            "feed REVIEW beats publisher_match ALLOW",
            res.outcome == "REVIEW" and res.hold is True,
            res,
        )
        both = [
            {"digest": DIGEST_A, "outcome": "ALLOW", "basis": "feed"},
            {"digest": DIGEST_A, "outcome": "REVIEW", "basis": "feed"},
        ]
        res = wg.verify_weight(target, inventory_path=db3, feed_entries=both)
        check("duplicate feed ALLOW+REVIEW resolves to REVIEW", res.outcome == "REVIEW", res)

# --- round 4: a revoked companion file blocks the whole directory ---
with tempfile.TemporaryDirectory() as td4:
    db4 = Path(td4) / "inventory.sqlite3"
    inv4 = LocalInventory(db4)
    comp_digest = "sha256:" + "f" * 64
    files4 = [
        {
            "path": "model.safetensors",
            "digest": DIGEST_A,
            "size": 4,
            "role": "weights",
            "stat": {"dev": 1, "ino": 2, "size": 4, "mtime_ns": 3, "ctime_ns": 4},
        },
        {
            "path": "chat_template.jinja",
            "digest": comp_digest,
            "size": 4,
            "role": "companion",
            "stat": {"dev": 1, "ino": 3, "size": 4, "mtime_ns": 3, "ctime_ns": 4},
        },
    ]
    inspector4 = FakeInspector()
    inspector4.set(
        target,
        make_inspection(target, digest=SET_DIGEST, digest_kind="weight-set", files=files4),
    )
    feed4 = [{"digest": DIGEST_A, "outcome": "ALLOW", "basis": "publisher_lfs"}]
    with mock.patch.object(wg, "_inspect_weight_target", inspector4):
        res = wg.verify_weight(target, inventory_path=db4, feed_entries=feed4)
        check(
            "directory with covered weights allows without revocation",
            res.outcome == "ALLOW",
            res,
        )
        obs.record_revocation(inv4, digest=comp_digest, reason="revoked template")
        res = wg.verify_weight(target, inventory_path=db4, feed_entries=feed4)
        check(
            "revoked companion blocks the directory",
            res.outcome == "BLOCK" and res.hold is True,
            res,
        )

print("weight gate tests done")
sys.exit(fail)

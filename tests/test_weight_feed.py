#!/usr/bin/env python3
"""Signed weight verdict feed: build, verify, local load and index command."""

import base64
import hashlib
import json
import socket
import sys
import tempfile
import time
from pathlib import Path
from types import SimpleNamespace
from typing import ClassVar

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from repobeagle import receipts
from repobeagle import weight_feed as wf

fail = 0


def check(name, ok, detail=""):
    global fail
    print(("PASS " if ok else "FAIL ") + name + (f" — {detail}" if detail and not ok else ""))
    if not ok:
        fail = 1


def make_trust(seed):
    signer = receipts.LocalKeySigner(seed)
    trust = receipts.TrustStore(
        [
            {
                "key_id": signer.key_id,
                "public_key": base64.b64encode(signer.public_key).decode("ascii"),
            }
        ]
    )
    return signer, trust


def sample_entry(digest=None, path="model.safetensors", outcome="ALLOW"):
    return {
        "digest": digest or "sha256:" + "a" * 64,
        "size": 123,
        "format": "safetensors",
        "repo": "owner/model",
        "commit": "b" * 40,
        "path": path,
        "outcome": outcome,
        "basis": "publisher_lfs",
        "coverage": "header",
        "report_sha256": "c" * 64,
        "ruleset_version": "1.3.0",
    }


NOW = 1_700_000_000.0
ISSUED = "2023-11-14T22:13:20Z"  # == NOW
EXPIRES = "2023-11-15T22:13:20Z"  # == NOW + 24h

seed = hashlib.sha256(b"weight-feed-test-seed").digest()
signer, trust = make_trust(seed)
rev_digest = "sha256:" + "e" * 64
entry = sample_entry()

# --- build / verify roundtrip ---
feed = wf.build_feed(
    [entry],
    signer=signer,
    sequence=5,
    issued_at=ISSUED,
    expires_at=EXPIRES,
    revocations=[{"digest": rev_digest, "reason": "malicious payload"}],
)
check(
    "feed schema is weight verdicts v1",
    feed.get("schema") == wf.SCHEMA and feed.get("schema_version") == 1,
)
check(
    "feed signature is ed25519 with key id",
    feed["signature"].get("algorithm") == "ed25519"
    and feed["signature"].get("key_id") == signer.key_id
    and len(base64.b64decode(feed["signature"]["signature_b64"])) == 64,
)
check(
    "feed entry has all schema fields",
    set(feed["entries"][0])
    == {
        "digest",
        "size",
        "format",
        "repo",
        "commit",
        "path",
        "outcome",
        "basis",
        "coverage",
        "report_sha256",
        "ruleset_version",
    },
)

result = wf.verify_feed(feed, trust, now=NOW)
check("valid feed verifies", result["valid"] is True, repr(result))
check(
    "valid feed integrity/authentic/trust/fresh",
    result["integrity"] and result["authentic"] and result["trust"] and result["fresh"],
)
check(
    "valid feed not expired or rollback", result["expired"] is False and result["rollback"] is False
)
check(
    "verify reports sequence and doc digest",
    result["sequence"] == 5 and str(result["doc_sha256"]).startswith("sha256:"),
)
check("active entries returned", result["entries"] == feed["entries"], repr(result["entries"]))
check(
    "revocations returned",
    result["revocations"] == [{"digest": rev_digest, "reason": "malicious payload"}],
)
check("verify reasons empty on valid feed", result["reasons"] == [], repr(result["reasons"]))

raw_feed = json.dumps(feed).encode("utf-8")
result_bytes = wf.verify_feed(raw_feed, trust, now=NOW)
check(
    "bytes feed verifies",
    result_bytes["valid"] is True and result_bytes["entries"] == feed["entries"],
)

# --- wrong key ---
_other_signer, other_trust = make_trust(hashlib.sha256(b"other-key").digest())
wrong = wf.verify_feed(feed, other_trust, now=NOW)
check(
    "wrong key is not authentic",
    wrong["valid"] is False
    and wrong["authentic"] is False
    and wrong["trust"] is False
    and wrong["entries"] == [],
)
check("wrong key reason recorded", "unknown_signer" in wrong["reasons"], repr(wrong["reasons"]))

# --- tamper ---
tampered = json.loads(json.dumps(feed))
tampered["entries"][0]["outcome"] = "BLOCK"
tamper_result = wf.verify_feed(tampered, trust, now=NOW)
check(
    "tampered feed fails signature",
    tamper_result["valid"] is False
    and tamper_result["authentic"] is False
    and tamper_result["entries"] == [],
)
check(
    "tampered feed reason signature_invalid",
    "signature_invalid" in tamper_result["reasons"],
    repr(tamper_result["reasons"]),
)

# --- rollback ---
rollback = wf.verify_feed(feed, trust, now=NOW, current_sequence=6)
check(
    "older sequence is rollback",
    rollback["valid"] is False and rollback["rollback"] is True and rollback["entries"] == [],
)
check("rollback reason recorded", "sequence_rollback" in rollback["reasons"])
same_seq = wf.verify_feed(feed, trust, now=NOW, current_sequence=5)
check("same sequence is accepted", same_seq["valid"] is True and same_seq["rollback"] is False)

# --- expiry: entries inactive, revocations remain effective ---
expired_feed = wf.build_feed(
    [entry],
    signer=signer,
    sequence=7,
    issued_at="2023-11-13T00:00:00Z",
    expires_at="2023-11-14T00:00:00Z",
    revocations=[{"digest": rev_digest, "reason": "revoked"}],
)
expired = wf.verify_feed(expired_feed, trust, now=NOW)
check(
    "expired feed is expired and not fresh",
    expired["expired"] is True and expired["fresh"] is False,
)
check(
    "expired feed signature remains valid",
    expired["valid"] is True and expired["authentic"] is True and expired["trust"] is True,
)
check("expired feed ALLOW entries are inactive", expired["entries"] == [])
check(
    "expired feed revocations remain effective",
    expired["revocations"] == [{"digest": rev_digest, "reason": "revoked"}],
)
check("expired reason recorded", "feed_expired" in expired["reasons"])

# --- revocation blocks (fresh feed) ---
revoked = wf.verify_feed(feed, trust, now=NOW)
check(
    "fresh feed carries revocation for digest",
    any(r["digest"] == rev_digest for r in revoked["revocations"]),
)


# --- missing/invalid expires_at and future issued_at: entries inactive, revocations stay ---
def resign(doc, signer):
    payload = {k: v for k, v in doc.items() if k != "signature"}
    signature = signer.sign(receipts.canonical_json_bytes(payload))
    doc["signature"] = {
        "algorithm": "ed25519",
        "key_id": signer.key_id,
        "signature_b64": base64.b64encode(signature).decode("ascii"),
    }
    return doc


def expired_shape_check(label, doc):
    res = wf.verify_feed(doc, trust, now=NOW)
    check(
        f"{label}: signature remains valid but fresh is false",
        res["valid"] is True and res["fresh"] is False,
        repr(res),
    )
    check(f"{label}: ALLOW entries are inactive", res["entries"] == [], repr(res["entries"]))
    check(
        f"{label}: revocations remain effective",
        res["revocations"] == [{"digest": rev_digest, "reason": "malicious payload"}],
        repr(res["revocations"]),
    )


missing_expiry = json.loads(json.dumps(feed))
missing_expiry.pop("expires_at")
resign(missing_expiry, signer)
expired_shape_check("missing expires_at", missing_expiry)

invalid_expiry = json.loads(json.dumps(feed))
invalid_expiry["expires_at"] = "not-a-date"
resign(invalid_expiry, signer)
expired_shape_check("invalid expires_at", invalid_expiry)

future_issued = wf.build_feed(
    [entry],
    signer=signer,
    sequence=8,
    issued_at=wf._iso(NOW + 3600),
    expires_at=wf._iso(NOW + 7200),
    revocations=[{"digest": rev_digest, "reason": "malicious payload"}],
)
expired_shape_check("future issued_at", future_issued)
future_res = wf.verify_feed(future_issued, trust, now=NOW)
check(
    "future issued_at reason recorded",
    "feed_not_yet_valid" in future_res["reasons"],
    repr(future_res["reasons"]),
)

# --- default expiry and deterministic ordering ---
built = wf.build_feed(
    [sample_entry("sha256:" + "2" * 64), sample_entry("sha256:" + "1" * 64)],
    signer=signer,
    sequence=1,
)
check(
    "build_feed defaults an expiry",
    bool(built.get("expires_at")) and wf._parse_iso(built["expires_at"]) is not None,
)
check(
    "build_feed sorts entries by digest",
    [e["digest"] for e in built["entries"]] == ["sha256:" + "1" * 64, "sha256:" + "2" * 64],
)
check("default feed verifies fresh", wf.verify_feed(built, trust)["valid"] is True)

# --- load_feed is local only ---
with tempfile.TemporaryDirectory() as td:
    tdp = Path(td)
    feed_path = tdp / "verdicts.json"
    feed_path.write_text(json.dumps(feed), encoding="utf-8")
    trust_path = tdp / "trust.json"
    trust_path.write_text(json.dumps(trust.to_dict()), encoding="utf-8")
    pub_path = tdp / "pub.hex"
    pub_path.write_text(signer.public_key.hex(), encoding="utf-8")

    real_socket = socket.socket

    def _deny_socket(*args, **kwargs):
        raise AssertionError("load_feed must not open sockets")

    socket.socket = _deny_socket
    try:
        loaded = wf.load_feed(feed_path, trust, now=NOW)
        loaded_trust_file = wf.load_feed(feed_path, str(trust_path), now=NOW)
        loaded_pub_file = wf.load_feed(feed_path, str(pub_path), now=NOW)
        missing = wf.load_feed(tdp / "missing.json", trust, now=NOW)
    finally:
        socket.socket = real_socket
    check(
        "load_feed verifies local file",
        loaded["valid"] is True and loaded["entries"] == feed["entries"],
    )
    check("load_feed accepts trust store path", loaded_trust_file["valid"] is True)
    check("load_feed accepts public key path", loaded_pub_file["valid"] is True)
    check(
        "load_feed missing file is invalid",
        missing["valid"] is False and "feed_unreadable" in missing["reasons"],
    )


# --- cmd_index_weights_feed ---
class FakeFile:
    def __init__(self, path, size, digest, lfs):
        self.path = path
        self.size = size
        self.digest = digest
        self.lfs = lfs


class FakeHF:
    calls: ClassVar[list[tuple[str, str | None]]] = []

    def resolve(self, repo, revision=None):
        FakeHF.calls.append((repo, revision))
        if repo == "owner/model":
            return SimpleNamespace(
                files=[
                    FakeFile("model-00001-of-00002.safetensors", 100, "sha256:" + "1" * 64, True),
                    FakeFile("config.json", 20, "git-sha1:" + "2" * 40, False),
                ]
            )
        return SimpleNamespace(files=[FakeFile("evil.gguf", 50, "sha256:" + "3" * 64, True)])


class RefHF:
    def resolve(self, ref, budget=None):
        return SimpleNamespace(files=[], ref=ref, budget=budget)


with tempfile.TemporaryDirectory() as td:
    tdp = Path(td)
    out = tdp / "public"
    sha = "b" * 40
    sha2 = "d" * 40
    green_report = out / "results" / "owner" / f"model@{sha}.json"
    red_report = out / "results" / "owner" / f"badmodel@{sha2}.json"
    existing = out / "results" / "owner" / f"other@{sha}.json"
    for p in (green_report, red_report, existing):
        p.parent.mkdir(parents=True, exist_ok=True)
    green_doc = {
        "verdict": "GREEN",
        "meta": {
            "scanned_repo": "owner/model",
            "scanned_sha": sha,
            "commit": sha,
            "ruleset_version": "1.3.0",
            "target": "https://huggingface.co/owner/model",
            "index": {"name": "repobeagle", "version": "1.0.0", "mode": "huggingface"},
        },
    }
    red_doc = {
        "verdict": "RED",
        "meta": {
            "scanned_repo": "owner/badmodel",
            "scanned_sha": sha2,
            "commit": sha2,
            "ruleset_version": "1.3.0",
            "target": "https://huggingface.co/owner/badmodel",
            "index": {"name": "repobeagle", "version": "1.0.0", "mode": "huggingface"},
        },
    }
    green_report.write_text(json.dumps(green_doc), encoding="utf-8")
    red_report.write_text(json.dumps(red_doc), encoding="utf-8")
    existing_bytes = b'{"verdict": "YELLOW", "meta": {}}\n'
    existing.write_bytes(existing_bytes)
    index_json = out / "index.json"
    index_doc = {
        "schema_version": 1,
        "entries": [
            {
                "slug": "owner/model",
                "revision": sha,
                "report": f"results/owner/model@{sha}.json",
            },
            {
                "slug": "owner/badmodel",
                "revision": sha2,
                "report": f"results/owner/badmodel@{sha2}.json",
            },
        ],
    }
    index_json.write_text(json.dumps(index_doc), encoding="utf-8")
    index_bytes = index_json.read_bytes()
    key_file = tdp / "feed.key"
    key_file.write_text(seed.hex(), encoding="utf-8")

    old_provider = wf.HFProvider
    wf.HFProvider = FakeHF
    try:
        args = SimpleNamespace(out=str(out), feed_key=str(key_file), feed_days=7, feed_sequence=42)
        rc = wf.cmd_index_weights_feed(args)
        verdicts_path = out / "weights" / "v1" / "verdicts.json"
        check("cmd_index_weights_feed returns 0", rc == 0, f"rc={rc}")
        check("verdicts.json written", verdicts_path.is_file())
        check(
            "fake provider called with repo and commit",
            ("owner/model", sha) in FakeHF.calls and ("owner/badmodel", sha2) in FakeHF.calls,
        )
        doc = json.loads(verdicts_path.read_text(encoding="utf-8"))
        loaded_feed = wf.load_feed(verdicts_path, trust)
        check("written feed verifies", loaded_feed["valid"] is True, repr(loaded_feed["reasons"]))
        check("written feed has requested sequence", loaded_feed["sequence"] == 42)
        check(
            "written feed expires after feed-days",
            abs((wf._parse_iso(doc["expires_at"]) or 0) - (time.time() + 7 * 86400)) < 120,
        )
        entries_by_path = {e["path"]: e for e in loaded_feed["entries"]}
        check(
            "LFS weight entry built",
            "model-00001-of-00002.safetensors" in entries_by_path,
            repr(entries_by_path),
        )
        e = entries_by_path.get("model-00001-of-00002.safetensors", {})
        check(
            "entry fields match report and provider",
            e.get("digest") == "sha256:" + "1" * 64
            and e.get("size") == 100
            and e.get("format") == "safetensors"
            and e.get("repo") == "owner/model"
            and e.get("commit") == sha
            and e.get("outcome") == "ALLOW"
            and e.get("basis") == "publisher_lfs"
            and e.get("coverage") == "header"
            and e.get("report_sha256") == hashlib.sha256(green_report.read_bytes()).hexdigest()
            and e.get("ruleset_version") == "1.3.0",
            repr(e),
        )
        check("non-LFS companion skipped", "config.json" not in entries_by_path)
        red_entries = [e for e in loaded_feed["entries"] if e["repo"] == "owner/badmodel"]
        check(
            "RED report entry is BLOCK",
            len(red_entries) == 1
            and red_entries[0]["outcome"] == "BLOCK"
            and red_entries[0]["format"] == "gguf",
        )
        check(
            "RED report produces revocation",
            any(r["digest"] == "sha256:" + "3" * 64 for r in loaded_feed["revocations"]),
            repr(loaded_feed["revocations"]),
        )
        check("existing results file left byte-identical", existing.read_bytes() == existing_bytes)
        check("index.json left byte-identical", index_json.read_bytes() == index_bytes)

        # missing feed key is an error
        bad_args = SimpleNamespace(out=str(out), feed_key=None, feed_days=30, feed_sequence=1)
        check("missing --feed-key returns 1", wf.cmd_index_weights_feed(bad_args) == 1)
        # empty directory is an error
        empty = tdp / "empty"
        empty.mkdir()
        empty_args = SimpleNamespace(
            out=str(empty), feed_key=str(key_file), feed_days=30, feed_sequence=1
        )
        check("missing index reports returns 1", wf.cmd_index_weights_feed(empty_args) == 1)

        # ref-style provider is called with a parsed ModelRef
        wf.HFProvider = RefHF
        snap = wf._resolve_hf("owner/model", sha)
        check(
            "real-style HFProvider receives ModelRef with commit revision",
            snap.ref.repo_id == "owner/model" and snap.ref.revision == sha,
        )
    finally:
        wf.HFProvider = old_provider

print("FAILED" if fail else "ALL PASS")
sys.exit(fail)

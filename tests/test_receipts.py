#!/usr/bin/env python3
"""T25: signed receipts, canonicalization, trust, rotation and offline verification."""

import base64
import hashlib
import json
import os
import socket
import subprocess
import sys
import tempfile
import time
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
import repobeagle.receipts as rc

fail = 0


def check(name, ok, detail=""):
    global fail
    print(("PASS " if ok else "FAIL ") + name + (f" — {detail}" if detail and not ok else ""))
    if not ok:
        fail = 1


SEED1 = bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
SEED2 = bytes.fromhex("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb")
NOW = 1767225600.0  # 2026-01-01T00:00:00Z
DAY = 86400.0

# RFC 8032 test vector 1
pub1 = rc.ed25519_public_key(SEED1)
sig1 = rc.ed25519_sign(SEED1, b"")
check(
    "Ed25519 matches RFC 8032 vector 1",
    pub1.hex() == "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
    and sig1.hex()
    == "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
)
check("Ed25519 rejects altered message", not rc.ed25519_verify(pub1, b"x", sig1))

# canonicalization
c1 = rc.canonical_json_bytes({"b": 1, "a": "é", "nested": {"z": True, "y": None}})
c2 = rc.canonical_json_bytes({"nested": {"y": None, "z": True}, "a": "é", "b": 1})
check(
    "canonical JSON deterministic and sorted",
    c1 == c2 and c1 == '{"a":"é","b":1,"nested":{"y":null,"z":true}}'.encode(),
    c1,
)
try:
    rc.canonical_json_bytes({"x": 1.5})
    check("floats rejected by canonicalization", False)
except rc.CanonicalizationError:
    check("floats rejected by canonicalization", True)
# UTF-16 code unit ordering for keys
utf16 = rc.canonical_json_bytes({"\uffff": 1, "\U0001f600": 2})
check(
    "keys sorted by UTF-16 code units",
    utf16 == '{"\U0001f600":2,"\uffff":1}'.encode("utf-8"),
    utf16,
)

# sanitization excludes credentials, transient URLs, personal paths and raw snippets
dirty = {
    "token": "secret",
    "authorization": "Bearer x",
    "snippet": "raw code",
    "url": "https://example.test/x?token=abc",
    "origin": "https://example.test/repo?x=1",
    "path": "/home/alice/project/file",
    "nested": {"api_key": "k", "note": "see https://example.test/x?secret=1"},
    "ok": "value",
}
clean = rc.sanitize_value(dirty)
check(
    "sanitizer drops credentials, transient URLs, snippets and personal paths",
    "token" not in clean
    and "authorization" not in clean
    and "snippet" not in clean
    and "url" not in clean
    and clean["path"] == "<redacted-home>/project/file"
    and clean["origin"] == "https://example.test/repo"
    and clean["nested"]["note"] == "see https://example.test/x"
    and clean["nested"].get("api_key") is None
    and clean["ok"] == "value",
    clean,
)

# payload + issue + verify success
signer = rc.LocalKeySigner(SEED1, issuer="test-issuer")
payload = rc.build_receipt_payload(
    canonical_origin="hf://example/model",
    resolved_revision="a" * 40,
    artifact_digest="sha256:" + "1" * 64,
    manifest_digest="sha256:" + "2" * 64,
    component_graph_digest="sha256:" + "3" * 64,
    dependency_graph_digest="sha256:" + "4" * 64,
    report_fingerprint="sha256:" + "5" * 64,
    scanner_versions={"repobeagle": "1.205.1"},
    image="ghcr.io/javierbits/repobeagle@sha256:" + "6" * 64,
    parser_versions={"gguf": "1"},
    ruleset="r1",
    policy_digest="sha256:" + "7" * 64,
    action="download",
    result="ALLOW",
    observed_integrity={"verified": True},
    issued_at="2026-01-01T00:00:00Z",
    expires_at="2026-01-02T00:00:00Z",
    signer_reference=signer.reference,
)
issued = rc.issue_receipt(payload, signer)
issued_again = rc.issue_receipt(payload, signer)
check(
    "issue signs exact deterministic bytes with separate bundle",
    issued["receipt_bytes"] == issued_again["receipt_bytes"]
    and issued["bundle"] == issued_again["bundle"]
    and b"signature" not in issued["receipt_bytes"]
    and issued["bundle"]["alg"] == "ed25519",
)
check(
    "issued receipt bytes are canonical",
    rc.canonical_json_bytes(json.loads(issued["receipt_bytes"])) == issued["receipt_bytes"],
)

trust = rc.TrustStore(
    [
        {
            "key_id": signer.key_id,
            "public_key": pub1.hex(),
            "status": "active",
            "issuer": "test-issuer",
        }
    ]
)
v = rc.verify_offline(
    issued["receipt_bytes"],
    issued["bundle"],
    trust=trust,
    now=NOW + 60,
    expected_origin="hf://example/model",
    expected_action="download",
    expected_digest="sha256:" + "1" * 64,
    expected_revision="a" * 40,
    current_policy_digest="sha256:" + "7" * 64,
    parser_versions={"gguf": "1"},
)
check(
    "signed receipt verifies offline with all dimensions",
    v["valid"]
    and v["cryptographic_valid"]
    and v["trust"]["valid"]
    and v["bytes_match"]
    and v["policy_compatible"]
    and v["parser_compatible"]
    and v["freshness"]["status"] == "fresh"
    and v["offline"],
    v,
)

# canonical published vector
vector_doc = json.loads((ROOT / "docs" / "receipt-test-vectors.json").read_text(encoding="utf-8"))
vec = vector_doc["vectors"][0]
vec_bytes = rc.canonical_json_bytes(vec["payload"])
check(
    "published canonical vector matches canonical bytes and signature",
    "sha256:" + hashlib.sha256(vec_bytes).hexdigest() == vec["canonical_sha256"]
    and rc.ed25519_verify(
        bytes.fromhex(vec["public_key_hex"]), vec_bytes, base64.b64decode(vec["signature_base64"])
    ),
)
vec_trust = rc.TrustStore(
    [{"key_id": vec["key_id"], "public_key": vec["public_key_hex"], "status": "active"}]
)
vec_res = rc.verify_offline(vec_bytes, vec["bundle"], trust=vec_trust, now=NOW + 60)
check("published canonical vector verifies offline", vec_res["valid"], vec_res)

# modified content / altered metadata / missing sidecar
tampered = issued["receipt_bytes"].replace(b'"result":"ALLOW"', b'"result":"BLOCK"')
vt = rc.verify_offline(tampered, issued["bundle"], trust=trust, now=NOW + 60)
check(
    "modified receipt content fails signature and bundle digest checks",
    not vt["valid"]
    and not vt["cryptographic_valid"]
    and not vt["bundle_consistent"]
    and "bundle_receipt_digest_mismatch" in vt["reasons"]
    and "signature_invalid" in vt["reasons"],
    vt,
)
spaced = b" " + issued["receipt_bytes"]
vs = rc.verify_offline(spaced, issued["bundle"], trust=trust, now=NOW + 60)
check("non-canonical receipt bytes rejected", not vs["valid"] and not vs["canonical"], vs)
bad_bundle = dict(issued["bundle"])
bad_bundle["signature"] = base64.b64encode(b"\x00" * 64).decode()
vbs = rc.verify_offline(issued["receipt_bytes"], bad_bundle, trust=trust, now=NOW + 60)
check("invalid signature rejected", not vbs["valid"] and not vbs["cryptographic_valid"], vbs)
missing = rc.verify_offline(issued["receipt_bytes"], None, trust=trust, now=NOW + 60)
check(
    "missing signature sidecar reported",
    not missing["valid"]
    and "missing_bundle" in missing["reasons"]
    and missing["trust"]["status"] == "missing",
    missing,
)
sha_bad = dict(issued["bundle"], receipt_sha256="sha256:" + "0" * 64)
vsha = rc.verify_offline(issued["receipt_bytes"], sha_bad, trust=trust, now=NOW + 60)
check(
    "bundle receipt digest mismatch rejected",
    not vsha["valid"] and "bundle_receipt_digest_mismatch" in vsha["reasons"],
    vsha,
)
ref_bad = dict(issued["bundle"], signer_reference="other/ed25519:xx")
vref = rc.verify_offline(issued["receipt_bytes"], ref_bad, trust=trust, now=NOW + 60)
check(
    "bundle signer reference mismatch rejected",
    not vref["valid"] and "signer_reference_mismatch" in vref["reasons"],
    vref,
)

# wrong origin/action/digest/revision
for field, kwargs, key in [
    ("origin", {"expected_origin": "hf://example/other"}, "origin_match"),
    ("action", {"expected_action": "execute"}, "action_match"),
    ("digest", {"expected_digest": "sha256:" + "9" * 64}, "digest_match"),
    ("revision", {"expected_revision": "b" * 40}, "revision_match"),
]:
    res = rc.verify_offline(
        issued["receipt_bytes"], issued["bundle"], trust=trust, now=NOW + 60, **kwargs
    )
    check(
        f"wrong {field} rejected",
        not res["valid"] and res[key] is False and not res["bytes_match"],
        res,
    )

# stale policy, expired receipt/key, obsolete parser, expired waiver
stale_policy = rc.verify_offline(
    issued["receipt_bytes"],
    issued["bundle"],
    trust=trust,
    now=NOW + 60,
    current_policy_digest="sha256:" + "8" * 64,
)
check(
    "superseded policy rejected",
    not stale_policy["valid"]
    and not stale_policy["policy_compatible"]
    and "policy_superseded" in stale_policy["reasons"],
)
expired = rc.verify_offline(
    issued["receipt_bytes"], issued["bundle"], trust=trust, now=NOW + 2 * DAY
)
check(
    "expired receipt rejected with freshness reason",
    not expired["valid"]
    and expired["freshness"]["status"] == "expired"
    and "receipt_expired" in expired["reasons"],
)
old = rc.verify_offline(
    issued["receipt_bytes"], issued["bundle"], trust=trust, now=NOW + 120, max_age_seconds=60
)
check("max age freshness enforced", not old["valid"] and old["freshness"]["status"] == "stale")
future = rc.verify_offline(issued["receipt_bytes"], issued["bundle"], trust=trust, now=NOW - DAY)
check(
    "future-issued receipt rejected",
    not future["valid"] and future["freshness"]["status"] == "not_yet_valid",
)
expired_key_trust = rc.TrustStore(
    [
        {
            "key_id": signer.key_id,
            "public_key": pub1.hex(),
            "status": "active",
            "not_after": "2025-12-31T00:00:00Z",
        }
    ]
)
vk = rc.verify_offline(
    issued["receipt_bytes"], issued["bundle"], trust=expired_key_trust, now=NOW + 60
)
check(
    "expired signing certificate/key rejected",
    not vk["valid"] and not vk["trust"]["valid"] and vk["trust"]["reason"] == "expired_signing_key",
    vk["trust"],
)
future_key_trust = rc.TrustStore(
    [
        {
            "key_id": signer.key_id,
            "public_key": pub1.hex(),
            "status": "active",
            "not_before": "2027-01-01T00:00:00Z",
        }
    ]
)
vfk = rc.verify_offline(
    issued["receipt_bytes"], issued["bundle"], trust=future_key_trust, now=NOW + 60
)
check(
    "not-yet-valid signing key rejected",
    not vfk["valid"] and vfk["trust"]["status"] == "not_yet_valid",
)
obsolete = rc.verify_offline(
    issued["receipt_bytes"],
    issued["bundle"],
    trust=trust,
    now=NOW + 60,
    parser_versions={"gguf": "2"},
)
check(
    "obsolete parser rejected",
    not obsolete["valid"]
    and not obsolete["parser_compatible"]
    and "obsolete_parser:gguf" in obsolete["reasons"],
)
payload_waiver = dict(
    payload,
    exceptions=[{"id": "ex-1", "expires_at": "2025-12-31T00:00:00Z", "reason": "temporary"}],
)
issued_waiver = rc.issue_receipt(payload_waiver, signer)
vwaiver = rc.verify_offline(
    issued_waiver["receipt_bytes"], issued_waiver["bundle"], trust=trust, now=NOW + 60
)
check(
    "expired exception/waiver rejected",
    not vwaiver["valid"]
    and not vwaiver["exceptions_valid"]
    and "expired_exception" in vwaiver["reasons"],
    vwaiver,
)

# unknown signer and unavailable verifier
signer2 = rc.LocalKeySigner(SEED2, issuer="other-issuer")
other_trust = rc.TrustStore(
    [{"key_id": signer2.key_id, "public_key": signer2.public_key.hex(), "status": "active"}]
)
unknown = rc.verify_offline(
    issued["receipt_bytes"], issued["bundle"], trust=other_trust, now=NOW + 60
)
check(
    "unknown signer rejected",
    not unknown["valid"]
    and not unknown["trust"]["valid"]
    and unknown["trust"]["reason"] == "unknown_signer",
)
unavail = rc.verify_offline(
    issued["receipt_bytes"], dict(issued["bundle"], alg="cosign"), trust=trust, now=NOW + 60
)
check(
    "unavailable verifier distinguished",
    not unavail["valid"]
    and not unavail["verifier_available"]
    and "verifier_unavailable" in unavail["reasons"],
    unavail,
)

# rotation and revocation
old_sign = rc.LocalKeySigner(SEED1, issuer="org")
new_sign = rc.LocalKeySigner(SEED2, issuer="org")
rot_trust = rc.TrustStore(
    [
        {"key_id": old_sign.key_id, "public_key": old_sign.public_key.hex(), "status": "active"},
        {"key_id": new_sign.key_id, "public_key": new_sign.public_key.hex(), "status": "active"},
    ]
)
p_old = rc.build_receipt_payload(
    canonical_origin="hf://example/model",
    resolved_revision="a" * 40,
    artifact_digest="sha256:" + "1" * 64,
    issued_at="2026-01-01T00:00:00Z",
    expires_at="2026-01-03T00:00:00Z",
    signer_reference=old_sign.reference,
)
r_old = rc.issue_receipt(p_old, old_sign)
rot_trust.rotate(old_sign.key_id, new_sign.key_id, at="2026-01-01T12:00:00Z")
v_old_before = rc.verify_offline(
    r_old["receipt_bytes"], r_old["bundle"], trust=rot_trust, now=NOW + 2 * 3600
)
check(
    "receipt issued before rotation remains valid under rotated key",
    v_old_before["valid"],
    v_old_before,
)
p_old_after = rc.build_receipt_payload(
    canonical_origin="hf://example/model",
    resolved_revision="a" * 40,
    artifact_digest="sha256:" + "1" * 64,
    issued_at="2026-01-02T00:00:00Z",
    expires_at="2026-01-04T00:00:00Z",
    signer_reference=old_sign.reference,
)
r_old_after = rc.issue_receipt(p_old_after, old_sign)
v_old_after = rc.verify_offline(
    r_old_after["receipt_bytes"], r_old_after["bundle"], trust=rot_trust, now=NOW + DAY + 60
)
check(
    "old key after rotation rejected",
    not v_old_after["valid"]
    and v_old_after["trust"]["reason"] == "rotated_key_used_after_rotation",
    v_old_after["trust"],
)
p_new = rc.build_receipt_payload(
    canonical_origin="hf://example/model",
    resolved_revision="a" * 40,
    artifact_digest="sha256:" + "1" * 64,
    issued_at="2026-01-02T00:00:00Z",
    expires_at="2026-01-04T00:00:00Z",
    signer_reference=new_sign.reference,
)
r_new = rc.issue_receipt(p_new, new_sign)
v_new = rc.verify_offline(
    r_new["receipt_bytes"], r_new["bundle"], trust=rot_trust, now=NOW + DAY + 60
)
check("new key after rotation accepted", v_new["valid"], v_new)
revoked_trust = rc.TrustStore(
    [{"key_id": old_sign.key_id, "public_key": old_sign.public_key.hex(), "status": "revoked"}]
)
v_revoked = rc.verify_offline(
    r_old["receipt_bytes"], r_old["bundle"], trust=revoked_trust, now=NOW + 2 * 3600
)
check(
    "revoked trust root rejected",
    not v_revoked["valid"] and v_revoked["trust"]["reason"] == "revoked_trust_root",
)

# mutable files rehashed before use
with tempfile.TemporaryDirectory() as td:
    f = Path(td) / "artifact.bin"
    data = b"artifact bytes"
    f.write_bytes(data)
    digest = "sha256:" + hashlib.sha256(data).hexdigest()
    p_file = rc.build_receipt_payload(
        canonical_origin="file://artifact.bin",
        resolved_revision="r1",
        artifact_digest=digest,
        issued_at="2026-01-01T00:00:00Z",
        expires_at="2026-01-02T00:00:00Z",
        signer_reference=signer.reference,
    )
    r_file = rc.issue_receipt(p_file, signer)
    ok = rc.verify_offline(
        r_file["receipt_bytes"],
        r_file["bundle"],
        trust=trust,
        now=NOW + 60,
        mutable_files=[f],
        expected_digest=digest,
    )
    check("mutable file rehash matches", ok["valid"] and ok["bytes_match"], ok)
    f.write_bytes(b"changed bytes")
    changed = rc.verify_offline(
        r_file["receipt_bytes"],
        r_file["bundle"],
        trust=trust,
        now=NOW + 60,
        mutable_files=[f],
        expected_digest=digest,
    )
    check(
        "modified mutable file rejected",
        not changed["valid"]
        and not changed["bytes_match"]
        and "mutable_file_changed" in changed["reasons"],
        changed,
    )
    f.unlink()
    missing_file = rc.verify_offline(
        r_file["receipt_bytes"],
        r_file["bundle"],
        trust=trust,
        now=NOW + 60,
        mutable_files=[f],
        expected_digest=digest,
    )
    check(
        "missing mutable file rejected",
        not missing_file["valid"] and "mutable_file_missing" in missing_file["reasons"],
    )

# offline freshness cannot be established
p_no_exp = dict(payload)
p_no_exp["expires_at"] = ""
p_no_exp["signer_reference"] = signer.reference
r_no_exp = rc.issue_receipt(p_no_exp, signer)
v_unknown = rc.verify_offline(
    r_no_exp["receipt_bytes"], r_no_exp["bundle"], trust=trust, now=NOW + 60
)
check(
    "offline freshness unknown is reported explicitly",
    v_unknown["freshness"]["status"] == "unknown" and "freshness_unknown" in v_unknown["reasons"],
    v_unknown["freshness"],
)

# unsigned local history is informational only
unsigned = rc.issue_unsigned_history(payload)
vu = rc.verify_offline(unsigned["receipt_bytes"], unsigned["bundle"], trust=trust, now=NOW + 60)
check(
    "unsigned local history is informational and not valid",
    unsigned["informational"] and not vu["valid"] and "missing_bundle" in vu["reasons"],
)

# offline verification never invokes subprocess, cosign install, sockets or network
orig = {
    "run": subprocess.run,
    "popen": subprocess.Popen,
    "socket": socket.socket,
    "urlopen": urllib.request.urlopen,
}
try:

    def forbidden(*a, **k):
        raise AssertionError("offline verification attempted process/network access")

    subprocess.run = forbidden
    subprocess.Popen = forbidden
    socket.socket = forbidden
    urllib.request.urlopen = forbidden
    res_offline = rc.verify_offline(
        issued["receipt_bytes"], issued["bundle"], trust=trust, now=NOW + 60
    )
    check(
        "offline verification prohibits process/network access",
        res_offline["valid"] and res_offline["offline"],
        res_offline,
    )
finally:
    subprocess.run = orig["run"]
    subprocess.Popen = orig["popen"]
    socket.socket = orig["socket"]
    urllib.request.urlopen = orig["urlopen"]


# CLI issue/show/export/verify --offline
def run_cli(*args, env=None):
    e = dict(os.environ)
    for k in (
        "BEAGLE_RECEIPT_PRIVATE_KEY_HEX",
        "BEAGLE_RECEIPT_PRIVATE_KEY_FILE",
        "BEAGLE_RECEIPT_KEY_ID",
        "BEAGLE_RECEIPT_ISSUER",
    ):
        e.pop(k, None)
    if env:
        e.update(env)
    return subprocess.run(
        [sys.executable, "repobeagle.py", "receipt", *args],
        cwd=ROOT,
        capture_output=True,
        text=True,
        timeout=120,
        env=e,
    )


with tempfile.TemporaryDirectory() as td:
    td = Path(td)
    key_file = td / "key.hex"
    key_file.write_text(SEED1.hex())
    trust_file = td / "trust.json"
    trust_file.write_text(
        json.dumps(
            {
                "schema": "repobeagle-receipt-trust",
                "schema_version": 1,
                "keys": [{"key_id": signer.key_id, "public_key": pub1.hex(), "status": "active"}],
            }
        )
    )
    report = td / "report.json"
    report.write_text(
        json.dumps(
            {
                "schema": "report",
                "schema_version": 2,
                "verdict": "GREEN",
                "decision": {
                    "outcome": "ALLOW",
                    "action": "download",
                    "policy_digest": "sha256:" + "b" * 64,
                    "enforcement": "enforced",
                    "subject_digest": "sha256:" + "a" * 64,
                    "missing_checks": [],
                },
                "meta": {
                    "origin": "local://repo",
                    "resolved_revision": "abc",
                    "artifact_digest": "sha256:" + "a" * 64,
                    "tools": {"repobeagle": "1.205.1"},
                    "policy_digest": "sha256:" + "b" * 64,
                },
            }
        )
    )
    receipt_path = td / "receipt.json"
    bundle_path = td / "receipt.bundle.json"
    r_issue = run_cli(
        "issue",
        "--report",
        str(report),
        "--origin",
        "local://repo",
        "--revision",
        "abc",
        "--artifact-digest",
        "sha256:" + "a" * 64,
        "--policy-digest",
        "sha256:" + "b" * 64,
        "--key",
        str(key_file),
        "--issuer",
        "test-issuer",
        "--out",
        str(receipt_path),
        "--bundle",
        str(bundle_path),
        "--json",
        str(td / "issue.json"),
    )
    check(
        "receipt issue CLI writes canonical receipt and separate bundle",
        r_issue.returncode == 0
        and receipt_path.is_file()
        and bundle_path.is_file()
        and receipt_path.read_bytes()
        == rc.canonical_json_bytes(json.loads(receipt_path.read_text())),
        (r_issue.returncode, r_issue.stderr),
    )
    check(
        "receipt issue excludes signer private key from outputs",
        SEED1.hex() not in receipt_path.read_text() and SEED1.hex() not in bundle_path.read_text(),
    )
    r_no_signer = run_cli(
        "issue",
        "--origin",
        "local://repo",
        "--revision",
        "abc",
        "--artifact-digest",
        "sha256:" + "a" * 64,
    )
    check(
        "receipt issue without configured signer refused",
        r_no_signer.returncode == 1 and "no externally configured signer" in r_no_signer.stderr,
        r_no_signer.stderr,
    )
    r_show = run_cli(
        "show", str(receipt_path), "--bundle", str(bundle_path), "--json", str(td / "show.json")
    )
    show_doc = json.loads((td / "show.json").read_text())
    check(
        "receipt show reports payload and bundle without network",
        r_show.returncode == 0 and show_doc["canonical"] and show_doc["bundle"]["alg"] == "ed25519",
    )
    r_export = run_cli(
        "export", str(receipt_path), "--bundle", str(bundle_path), "--out-dir", str(td / "export")
    )
    check(
        "receipt export writes canonical receipt and bundle",
        r_export.returncode == 0
        and (td / "export" / "receipt.json").read_bytes() == receipt_path.read_bytes()
        and (td / "export" / "receipt.bundle.json").is_file(),
    )
    r_verify = run_cli(
        "verify",
        str(receipt_path),
        "--bundle",
        str(bundle_path),
        "--trust",
        str(trust_file),
        "--offline",
        "--origin",
        "local://repo",
        "--action",
        "download",
        "--digest",
        "sha256:" + "a" * 64,
        "--policy-digest",
        "sha256:" + "b" * 64,
        "--now",
        str(time.time() + 60),
        "--json",
        str(td / "verify.json"),
    )
    vdoc = json.loads((td / "verify.json").read_text())
    check(
        "receipt verify --offline succeeds locally",
        r_verify.returncode == 0 and vdoc["valid"] and vdoc["offline"],
        (r_verify.returncode, r_verify.stderr, vdoc),
    )
    r_verify_wrong = run_cli(
        "verify",
        str(receipt_path),
        "--bundle",
        str(bundle_path),
        "--trust",
        str(trust_file),
        "--offline",
        "--action",
        "execute",
        "--now",
        str(time.time() + 60),
    )
    check(
        "receipt verify wrong action exits 1",
        r_verify_wrong.returncode == 1,
        r_verify_wrong.returncode,
    )
    r_missing_bundle = run_cli(
        "verify",
        str(receipt_path),
        "--trust",
        str(trust_file),
        "--offline",
        "--now",
        str(time.time() + 60),
    )
    check(
        "receipt verify missing sidecar exits 1",
        r_missing_bundle.returncode == 1 and "missing_bundle" in r_missing_bundle.stdout,
        (r_missing_bundle.returncode, r_missing_bundle.stdout[:200]),
    )
    r_missing_trust = run_cli(
        "verify", str(receipt_path), "--bundle", str(bundle_path), "--offline"
    )
    check(
        "receipt verify missing trust store exits 2",
        r_missing_trust.returncode == 2,
        r_missing_trust.returncode,
    )
    tampered_receipt = td / "tampered.json"
    tampered_receipt.write_bytes(
        receipt_path.read_bytes().replace(b'"result":"ALLOW"', b'"result":"BLOCK"')
    )
    r_tampered = run_cli(
        "verify",
        str(tampered_receipt),
        "--bundle",
        str(bundle_path),
        "--trust",
        str(trust_file),
        "--offline",
        "--now",
        str(time.time() + 60),
    )
    check("receipt verify tampered content exits 1", r_tampered.returncode == 1)
    unsupported_bundle = td / "unsupported.json"
    bdoc = json.loads(bundle_path.read_text())
    bdoc["alg"] = "rsa-pss"
    unsupported_bundle.write_text(json.dumps(bdoc))
    r_unsupported = run_cli(
        "verify",
        str(receipt_path),
        "--bundle",
        str(unsupported_bundle),
        "--trust",
        str(trust_file),
        "--offline",
        "--now",
        str(time.time() + 60),
    )
    check(
        "receipt verify unavailable verifier exits 2",
        r_unsupported.returncode == 2,
        r_unsupported.returncode,
    )

# transfer between machines requires revalidation under destination policy
dest_res = rc.verify_offline(
    issued["receipt_bytes"],
    issued["bundle"],
    trust=trust,
    now=NOW + 60,
    current_policy_digest="sha256:" + "f" * 64,
)
check(
    "transfer to destination with different policy requires revalidation",
    not dest_res["valid"] and not dest_res["policy_compatible"],
)

# key loading formats: hex, base64, PEM, signer config/env
with tempfile.TemporaryDirectory() as td:
    td = Path(td)
    pem_priv = (
        "-----BEGIN PRIVATE KEY-----\n"
        + base64.b64encode(rc._PKCS8_PREFIX + SEED1).decode()
        + "\n-----END PRIVATE KEY-----\n"
    )
    pem_pub = (
        "-----BEGIN PUBLIC KEY-----\n"
        + base64.b64encode(rc._SPKI_PREFIX + pub1).decode()
        + "\n-----END PUBLIC KEY-----\n"
    )
    (td / "priv.pem").write_text(pem_priv)
    (td / "pub.pem").write_text(pem_pub)
    s_pem = rc.LocalKeySigner.from_file(td / "priv.pem")
    check(
        "PEM private/public keys load and match",
        s_pem.public_key == pub1 and rc.load_public_key((td / "pub.pem").read_text()) == pub1,
    )
    cfg = td / "signer.json"
    cfg.write_text(
        json.dumps({"private_key_hex": SEED1.hex(), "key_id": "k1", "issuer": "cfg-issuer"})
    )
    s_cfg = rc.load_signer(cfg)
    check(
        "signer config JSON loads externally configured signer",
        s_cfg is not None and s_cfg.key_id == "k1" and s_cfg.issuer == "cfg-issuer",
    )
    env_signer = rc.load_signer(
        env={
            "BEAGLE_RECEIPT_PRIVATE_KEY_HEX": SEED1.hex(),
            "BEAGLE_RECEIPT_KEY_ID": "envkey",
            "BEAGLE_RECEIPT_ISSUER": "env-issuer",
        }
    )
    check(
        "environment configured signer loads",
        env_signer is not None and env_signer.key_id == "envkey",
    )

sys.exit(fail)

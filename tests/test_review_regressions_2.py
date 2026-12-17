#!/usr/bin/env python3
"""Regression tests for the second independent review (B1-B11)."""

import builtins
import contextlib
import hashlib
import io
import json
import os
import subprocess
import sys
import tempfile
import time
import unittest.mock as mock
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import repobeagle.cli as cli
import repobeagle.intelligence as intel
import repobeagle.local_inventory as invmod
import repobeagle.oci_adapter as oci
import repobeagle.receipts as rc
import repobeagle.recheck as recheck_mod
import repobeagle.runners as runners
import repobeagle.scanners as scanners
from repobeagle.acquire import AcquireRequest, stage_manifest
from repobeagle.contracts import Manifest, ManifestEntry
from repobeagle.decisions import decide
from repobeagle.policy_context import PolicyContext
from repobeagle.store import Store
from repobeagle.transport import FetchPolicy, Response, Transport

fail = 0


def check(name, ok, detail=""):
    global fail
    print(("PASS " if ok else "FAIL ") + name + (f" — {detail}" if detail and not ok else ""))
    if not ok:
        fail = 1


def sha(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def run_cli(*args, env=None):
    e = dict(os.environ)
    if env:
        e.update(env)
    return subprocess.run(
        [sys.executable, "repobeagle.py", *args],
        cwd=ROOT,
        capture_output=True,
        text=True,
        timeout=240,
        env=e,
    )


_CURRENT_SELECTION: list[str] = []


def make_get_report(policy_digest, **kw):
    origin = kw.get("origin", "https://huggingface.co/owner/model")
    target_id = kw.get("target_id", "owner/model")
    repo_type = kw.get("repo_type", "model")
    resolved = kw.get("resolved", "r1")
    requested_ref = kw.get("requested_ref")
    entries = kw.get("entries", ("weights.safetensors",))
    state = kw.get("state", "verified")
    enforcement = kw.get("enforcement", "enforced")
    outcome = kw.get("outcome", "ALLOW")
    missing_checks = kw.get("missing_checks", [])
    requested_action = kw.get("requested_action", "download")
    decision_action = kw.get("decision_action", "download")
    request_action = kw.get("request_action", "download")
    request_dry_run = kw.get("request_dry_run", False)
    selection = (
        list(kw["selection"]) if kw.get("selection") is not None else list(_CURRENT_SELECTION)
    )
    manifest = Manifest(
        origin=origin,
        target_id=target_id,
        requested_ref=requested_ref,
        resolved_revision=resolved,
        resolver=kw.get("resolver", "huggingface"),
        resolver_version="1",
        platform={"repo_type": repo_type},
        selection={"include": selection, "exclude": [], "custom_code": False},
        entries=[ManifestEntry(path=p, digest="sha256:" + "5" * 64, size=1) for p in entries],
    )
    subj = manifest.digest()
    ident = {
        "origin": origin,
        "target_id": target_id,
        "repo_type": repo_type,
        "requested_ref": requested_ref,
        "resolved_revision": resolved,
        "manifest_digest": subj,
        "subject_digest": subj,
    }
    ident.update(kw.get("identity_overrides") or {})
    if kw.get("manifest_override") is not None:
        ident["manifest_digest"] = kw["manifest_override"]
    if kw.get("subject_override") is not None:
        ident["subject_digest"] = kw["subject_override"]
    decision_subject = kw.get("subject_override") or subj
    request_scheme = kw.get("request_scheme", "hf")
    request = {
        "scheme": request_scheme,
        "origin": origin,
        "target_id": target_id,
        "repo_type": repo_type,
        "ref": requested_ref,
        "paths": selection,
        "action": request_action,
        "dry_run": request_dry_run,
        "offline": False,
        "selection": {"include": selection},
    }
    request.update(kw.get("request_overrides") or {})
    result_state = kw.get("result_state") or state
    if "result_blobs" in kw:
        blobs = kw["result_blobs"]
    else:
        blobs = []
        for entry in manifest.entries:
            blobs.append(
                {
                    "blob_id": entry.digest,
                    "digest": entry.digest,
                    "size": entry.size,
                    "expected_digest": entry.digest,
                    "verified": True,
                    "observed_digest": entry.digest,
                    "path": "",
                    "mode": 0o600,
                    "path_in_manifest": entry.path,
                }
            )
    return {
        "schema": "get-result",
        "schema_version": 1,
        "state": state,
        "requested_action": requested_action,
        "request": request,
        "identity": ident,
        "result": {
            "state": result_state,
            "manifest_digest": ident["manifest_digest"],
            "manifest": manifest.to_dict(),
            "blobs": blobs,
            "gaps": kw.get("result_gaps", []),
        },
        "decision": {
            "outcome": outcome,
            "action": decision_action,
            "policy_digest": policy_digest,
            "enforcement": enforcement,
            "subject_digest": decision_subject,
            "reason_codes": [],
            "missing_checks": missing_checks,
        },
    }


SEED = bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
signer = rc.LocalKeySigner(SEED, issuer="intel-issuer")
trust = rc.TrustStore(
    [
        {
            "key_id": signer.key_id,
            "public_key": signer.public_key.hex(),
            "status": "active",
            "issuer": "intel-issuer",
        }
    ]
)
NOW = 1767225600.0

# B1/B6: consumer runner action matching, advisory binding refusal and dry-run parity
with tempfile.TemporaryDirectory() as td:
    td = Path(td)
    common = [
        "--consumer",
        "--repo",
        "tests/fixtures/control-clean",
        "--no-docker",
        "--no-osv",
        "--no-trust",
        "--no-cache",
        "--no-color",
    ]
    cmd = ["--", sys.executable, "-c", "print('SHOULD-NOT-RUN')"]
    r_dl = run_cli(
        "run", *common, "--action", "download", "--dry-run", "--json", str(td / "dl.json"), *cmd
    )
    doc_dl = json.loads((td / "dl.json").read_text()) if (td / "dl.json").exists() else {}
    check(
        "B1: download authorization cannot execute arbitrary command",
        r_dl.returncode == 3
        and "SHOULD-NOT-RUN" not in [ln.strip() for ln in r_dl.stdout.splitlines()]
        and doc_dl.get("executed") is False
        and "ACTION_MISMATCH" in (doc_dl.get("reason_codes") or []),
        (r_dl.returncode, r_dl.stdout, doc_dl),
    )
    r_dry = run_cli(
        "run", *common, "--action", "execute", "--dry-run", "--json", str(td / "dry.json"), *cmd
    )
    doc_dry = json.loads((td / "dry.json").read_text()) if (td / "dry.json").exists() else {}
    r_real = run_cli("run", *common, "--action", "execute", "--json", str(td / "real.json"), *cmd)
    doc_real = json.loads((td / "real.json").read_text()) if (td / "real.json").exists() else {}
    check(
        "B1/B6: arbitrary command has no supported non-advisory binding and never executes",
        r_real.returncode == 3
        and "SHOULD-NOT-RUN" not in [ln.strip() for ln in r_real.stdout.splitlines()]
        and doc_real.get("executed") is False
        and "BINDING_UNAVAILABLE" in (doc_real.get("reason_codes") or []),
        (r_real.returncode, r_real.stdout, doc_real),
    )
    check(
        "B6: consumer dry-run matches real authorization (both would_execute False, exit 3)",
        r_dry.returncode == 3
        and doc_dry.get("status") == "dry_run"
        and doc_dry.get("would_execute") is False
        and doc_real.get("would_execute") is False
        and doc_dry.get("would_execute") == doc_real.get("would_execute"),
        (r_dry.returncode, doc_dry, doc_real),
    )

# B2: reassessment preserves BLOCK/REVIEW/INSUFFICIENT/UNKNOWN without fresh inspection evidence
with tempfile.TemporaryDirectory() as td:
    td = Path(td)
    inv = invmod.LocalInventory(td / "inventory.sqlite3")
    snap = intel.sign_snapshot(
        intel.build_snapshot(
            sequence=1,
            advisories=[],
            issued_at="2026-01-01T00:00:00Z",
            expires_at="2026-01-02T00:00:00Z",
            issuer="intel-issuer",
        ),
        signer,
    )
    ids = {}
    for action in ("BLOCK", "REVIEW", "INSUFFICIENT", "UNKNOWN"):
        data = f"artifact-{action}".encode()
        p = td / f"{action}.bin"
        p.write_bytes(data)
        rec = inv.register_artifact(
            sha(data), ecosystem="file", current_action=action, locations=[str(p)], inspected_at=NOW
        )
        ids[action] = rec["artifact_id"]
    res = recheck_mod.recheck(inv, snapshot=snap, trust=trust, now=NOW + 60)
    by_id = {d["artifact_id"]: d for d in res["deltas"]}
    check(
        "B2: BLOCK preserved during empty-advisory reassessment",
        by_id[ids["BLOCK"]]["new_action"] == "BLOCK"
        and "restriction_unresolved" in by_id[ids["BLOCK"]]["reason_codes"],
        by_id[ids["BLOCK"]],
    )
    check(
        "B2: REVIEW preserved during empty-advisory reassessment",
        by_id[ids["REVIEW"]]["new_action"] == "REVIEW"
        and "restriction_unresolved" in by_id[ids["REVIEW"]]["reason_codes"],
        by_id[ids["REVIEW"]],
    )
    check(
        "B2: INSUFFICIENT preserved during reassessment",
        by_id[ids["INSUFFICIENT"]]["new_action"] == "INSUFFICIENT",
        by_id[ids["INSUFFICIENT"]],
    )
    check(
        "B2: legacy UNKNOWN becomes INSUFFICIENT, never ALLOW",
        by_id[ids["UNKNOWN"]]["new_action"] == "INSUFFICIENT",
        by_id[ids["UNKNOWN"]],
    )
    res_ids = recheck_mod.recheck(
        inv,
        snapshot=snap,
        trust=trust,
        now=NOW + 60,
        ids=[ids["REVIEW"]],
        fresh_inspections=[ids["REVIEW"]],
    )
    check(
        "B2/C3: artifact ids alone are not validated fresh-inspection evidence",
        res_ids["deltas"][0]["new_action"] == "REVIEW",
        res_ids["deltas"],
    )
    pol_ok = "sha256:" + "1" * 64
    iid = inv.record_inspection(
        ids["REVIEW"],
        action="execute",
        result="ALLOW",
        policy_version=pol_ok,
        inspected_at=NOW + 70,
    )
    res_fresh = recheck_mod.recheck(
        inv,
        snapshot=snap,
        trust=trust,
        now=NOW + 120,
        policy_digest=pol_ok,
        ids=[ids["REVIEW"]],
        fresh_inspections=[
            {
                "artifact_id": ids["REVIEW"],
                "inspection_id": iid,
                "action": "execute",
                "digest": sha(b"artifact-REVIEW"),
            }
        ],
    )
    check(
        "B2: validated inventory inspection record can resolve a prior restriction",
        res_fresh["deltas"][0]["new_action"] == "ALLOW"
        and "fresh_inspection_resolved" in res_fresh["deltas"][0]["reason_codes"],
        res_fresh["deltas"],
    )
    # incompatible inspection records (wrong result/action/digest) never clear restrictions
    bad_iid = inv.record_inspection(
        ids["BLOCK"], action="download", result="BLOCK", inspected_at=NOW + 50
    )
    res_bad = recheck_mod.recheck(
        inv,
        snapshot=snap,
        trust=trust,
        now=NOW + 60,
        ids=[ids["BLOCK"]],
        fresh_inspections=[
            {
                "artifact_id": ids["BLOCK"],
                "inspection_id": bad_iid,
                "action": "execute",
                "digest": sha(b"artifact-BLOCK"),
            }
        ],
    )
    check(
        "R2: incompatible inspection record cannot clear BLOCK",
        res_bad["deltas"][0]["new_action"] == "BLOCK",
        res_bad["deltas"],
    )

# B2/H6: managed launch revocation is consulted before package execution
with tempfile.TemporaryDirectory() as td:
    td = Path(td)
    inv = invmod.LocalInventory(td / "inventory.sqlite3")
    data = b"revoked-package"
    p = td / "pkg.tgz"
    p.write_bytes(data)
    art = inv.register_artifact(
        sha(data),
        ecosystem="npm",
        current_action="REVIEW",
        requested_action="execute",
        locations=[str(p)],
    )
    orig_inv = cli.LocalInventory
    cli.LocalInventory = lambda *a, **k: invmod.LocalInventory(td / "inventory.sqlite3")
    try:
        reason = cli._managed_launch_revocation(sha(data))
    finally:
        cli.LocalInventory = orig_inv
    check(
        "B2/H6: managed launch revocation blocks a digest reassessed to REVIEW",
        bool(reason) and "REVIEW" in reason,
        reason,
    )

# B3: multi-component inventory protects referenced shards and rehashes each component
with tempfile.TemporaryDirectory() as td:
    td = Path(td)
    store = Store(td / "state")
    data_a, data_b, data_c = b"shard-a", b"shard-b", b"shard-c"
    rec_a, rec_b, rec_c = store.put_bytes(data_a), store.put_bytes(data_b), store.put_bytes(data_c)

    def make_manifest(name, entries):
        return Manifest(
            origin="hf://example/model",
            target_id=name,
            requested_ref="main",
            resolved_revision="r1",
            resolver="hf",
            resolver_version="1",
            entries=[ManifestEntry(path=p, digest=d, size=len(b)) for p, d, b in entries],
        )

    m1 = make_manifest("m1", [("a.bin", rec_a.digest, data_a), ("b.bin", rec_b.digest, data_b)])
    m2 = make_manifest("m2", [("a.bin", rec_a.digest, data_a), ("c.bin", rec_c.digest, data_c)])
    inv = invmod.LocalInventory(td / "state" / "inventory.sqlite3")

    def register(manifest, entries):
        return inv.register_verified_acquisition(
            manifest,
            type(
                "R",
                (),
                {
                    "blobs": [
                        {"digest": d, "size": len(b), "verified": True, "path_in_manifest": p}
                        for p, d, b in entries
                    ]
                },
            )(),
            store,
            current_action="ALLOW",
            requested_action="install",
        )

    r1 = register(m1, [("a.bin", rec_a.digest, data_a), ("b.bin", rec_b.digest, data_b)])
    r2 = register(m2, [("a.bin", rec_a.digest, data_a), ("c.bin", rec_c.digest, data_c)])
    checked = inv.check_locations(r1["artifact_id"])
    check(
        "B3: registered component locations are rehashed and match",
        len(checked["components"]) == 2
        and all(c["status"] == "match" for c in checked["components"]),
        checked["components"],
    )
    purge0 = inv.purge_staged_blobs(store_dir=store.root, confirm=False, dry_run=True)
    check(
        "B3: active multi-component shards are referenced and never marked removable",
        rec_a.digest in purge0["referenced"]
        and rec_b.digest in purge0["referenced"]
        and rec_c.digest in purge0["referenced"]
        and not purge0["removed"],
        purge0,
    )
    # shared shard A survives forgetting one of its two referencing artifacts
    inv.forget(r1["artifact_id"])
    purge1 = inv.purge_staged_blobs(store_dir=store.root, confirm=False, dry_run=True)
    check(
        "B3: shared shard retained after forgetting one referencing artifact",
        rec_a.digest in purge1["referenced"]
        and rec_b.digest in purge1["removed"]
        and rec_c.digest in purge1["referenced"],
        purge1,
    )
    # modifying a component shard is detected by check_locations and reassessment
    shard_b = store.blob_path(rec_b.digest)
    os.chmod(shard_b, 0o600)
    shard_b.write_bytes(b"tampered-b")
    # register r1 again to make B active, then tamper
    r1b = register(m1, [("a.bin", rec_a.digest, data_a), ("b.bin", rec_b.digest, data_b)])
    checked2 = inv.check_locations(r1b["artifact_id"])
    b_status = next(c["status"] for c in checked2["components"] if c["digest"] == rec_b.digest)
    check(
        "B3: modified component is detected against its own digest",
        b_status == "modified",
        checked2["components"],
    )
    snap = intel.sign_snapshot(
        intel.build_snapshot(
            sequence=1,
            advisories=[],
            issued_at="2026-01-01T00:00:00Z",
            expires_at="2026-01-02T00:00:00Z",
            issuer="intel-issuer",
        ),
        signer,
    )
    rr = recheck_mod.recheck(
        inv, snapshot=snap, trust=trust, now=NOW + 60, ids=[r1b["artifact_id"]]
    )
    check(
        "B3: reassessment reports modified registered component",
        rr["deltas"][0]["new_action"] == "REVIEW"
        and "changed_component" in rr["deltas"][0]["reason_codes"],
        rr["deltas"],
    )

# B4: receipt issuance rejects conflicting identities and invalid digest lengths; unknown freshness is not authorization
with tempfile.TemporaryDirectory() as td:
    td = Path(td)
    key_file = td / "key.hex"
    key_file.write_text(SEED.hex())
    scan_report = td / "scan.json"
    run_cli(
        "scan",
        "tests/fixtures/trap-npm",
        "--consumer",
        "--action",
        "execute",
        "--json",
        str(scan_report),
        "--no-docker",
        "--no-osv",
        "--no-trust",
        "--no-cache",
        "--no-color",
    )
    out_receipt = td / "r.json"
    r_conf_art = run_cli(
        "receipt",
        "issue",
        "--report",
        str(scan_report),
        "--key",
        str(key_file),
        "--artifact-digest",
        "sha256:" + "f" * 64,
        "--out",
        str(out_receipt),
        "--bundle",
        str(td / "b.json"),
    )
    check(
        "B4: conflicting artifact identity rejected",
        r_conf_art.returncode != 0
        and not out_receipt.exists()
        and "conflicts" in (r_conf_art.stderr or ""),
        (r_conf_art.returncode, r_conf_art.stderr),
    )
    r_conf_pol = run_cli(
        "receipt",
        "issue",
        "--report",
        str(scan_report),
        "--key",
        str(key_file),
        "--policy-digest",
        "sha256:" + "e" * 64,
        "--out",
        str(out_receipt),
        "--bundle",
        str(td / "b.json"),
    )
    check(
        "B4: conflicting policy identity rejected",
        r_conf_pol.returncode != 0
        and not out_receipt.exists()
        and "conflicts" in (r_conf_pol.stderr or ""),
        (r_conf_pol.returncode, r_conf_pol.stderr),
    )
    r_conf_man = run_cli(
        "receipt",
        "issue",
        "--report",
        str(scan_report),
        "--key",
        str(key_file),
        "--manifest-digest",
        "sha256:" + "d" * 64,
        "--out",
        str(out_receipt),
        "--bundle",
        str(td / "b.json"),
    )
    check(
        "B4: conflicting manifest identity rejected",
        r_conf_man.returncode != 0
        and not out_receipt.exists()
        and "conflicts" in (r_conf_man.stderr or ""),
        (r_conf_man.returncode, r_conf_man.stderr),
    )
    r_bad_len = run_cli(
        "receipt",
        "issue",
        "--report",
        str(scan_report),
        "--key",
        str(key_file),
        "--artifact-digest",
        "sha256:" + "a" * 65,
        "--out",
        str(out_receipt),
        "--bundle",
        str(td / "b.json"),
    )
    check(
        "B4: digest length must match its algorithm",
        r_bad_len.returncode != 0 and not out_receipt.exists(),
        (r_bad_len.returncode, r_bad_len.stderr),
    )
    p = rc.build_receipt_payload(
        canonical_origin="hf://example/model",
        resolved_revision="a" * 40,
        artifact_digest="sha256:" + "1" * 64,
        issued_at="2026-01-01T00:00:00Z",
        expires_at="2026-01-02T00:00:00Z",
        signer_reference=signer.reference,
    )
    p["expires_at"] = ""
    issued = rc.issue_receipt(p, signer)
    v_unknown = rc.verify_offline(
        issued["receipt_bytes"], issued["bundle"], trust=trust, now=NOW + 60
    )
    check(
        "B4: unknown freshness does not satisfy offline authorization",
        v_unknown["freshness"]["status"] == "unknown"
        and v_unknown["valid"] is False
        and v_unknown["authorized"] is False,
        v_unknown,
    )


# B5: production Transport + OCIRegistry handles 401 bearer challenge, token scoping and retry
class FakeResp:
    def __init__(self, status, headers, body=b""):
        self.status = status
        self.headers = headers
        self._body = body

    def read(self, n=-1):
        data = self._body
        self._body = b""
        return data

    def close(self):
        pass


seen_auth = []
manifest_body = json.dumps(
    {
        "schemaVersion": 2,
        "mediaType": oci.MEDIA_MANIFEST,
        "config": {"mediaType": oci.MEDIA_CONFIG, "digest": sha(b"cfg"), "size": 3},
        "layers": [],
    }
).encode()


def fake_opener(req, timeout=None):
    url = req.full_url
    auth = req.get_header("Authorization") or ""
    seen_auth.append((url, auth))
    if url.startswith("https://auth.test/token"):
        return FakeResp(
            200,
            {"Content-Type": "application/json"},
            json.dumps({"token": "tok:repo/app"}).encode(),
        )
    if url.startswith("https://registry.test/v2/repo/app/manifests/latest"):
        if auth != "Bearer tok:repo/app":
            raise urllib.error.HTTPError(
                url,
                401,
                "Unauthorized",
                {
                    "WWW-Authenticate": 'Bearer realm="https://auth.test/token",service="registry.test",scope="repository:repo/app:pull"'
                },
                io.BytesIO(b""),
            )
        return FakeResp(200, {"Content-Type": oci.MEDIA_MANIFEST}, manifest_body)
    raise urllib.error.HTTPError(url, 404, "Not Found", {}, io.BytesIO(b""))


tr = Transport(FetchPolicy(allowed_schemes=("https",), deny_private=False), opener=fake_opener)
reg = oci.OCIRegistry(tr)
doc, raw, digest = reg.fetch_manifest(oci.OCIRef("registry.test", "repo/app"), "latest")
check(
    "B5: production transport completes OCI 401 bearer challenge and retry",
    doc.get("schemaVersion") == 2
    and raw == manifest_body
    and digest == sha(manifest_body)
    and len(reg.token_requests) == 1,
    (doc, reg.token_requests, seen_auth),
)
check(
    "B5: registry bearer token is sent only to the registry origin, not the auth service",
    any("auth.test" in u and not a.startswith("Bearer tok:repo/app") for u, a in seen_auth)
    and any("registry.test" in u and a == "Bearer tok:repo/app" for u, a in seen_auth),
    seen_auth,
)

# B7: sealed package runtime inspection records independent static and capability events
with tempfile.TemporaryDirectory() as td:
    td = Path(td)
    store = Store(td / "state")
    pkg = td / "site" / "node_modules" / "pkg"
    pkg.mkdir(parents=True)
    (pkg / "package.json").write_text(
        json.dumps({"name": "pkg", "version": "1.0.0", "bin": {"pkg": "bin.js"}})
    )
    (pkg / "bin.js").write_text("#!/usr/bin/env node\nconsole.log('ok')\n")
    digest = "sha256:" + "a" * 64
    from repobeagle.acquire import AcquireResult

    staged = AcquireResult(
        state="verified",
        job_id="j",
        manifest={},
        manifest_digest="",
        blobs=[{"digest": digest, "verified": True}],
    )
    cli._inspect_package_runtime(
        staged,
        "npm",
        {"site_dir": str(td / "site"), "distributions": [{"path": str(pkg)}]},
        None,
        digest,
    )
    kinds = {e.get("kind") for e in staged.events}
    static_ev = next(e for e in staged.events if e.get("kind") == "static_scan")
    cap_ev = next(e for e in staged.events if e.get("kind") == "capability_analysis")
    check(
        "B7: package static and capability events are recorded separately with artifact digest",
        "static_scan" in kinds
        and "capability_analysis" in kinds
        and static_ev["details"]["artifact_digest"] == digest
        and cap_ev["details"]["complete"] is True,
        staged.events,
    )

# B8: advisory bindings never execute, env fallback removed, minimal env excludes host secrets
_env_b8 = {"X": "1", "PATH": os.environ.get("PATH", "/usr/bin:/bin")}
lease = runners.make_lease(
    digest="sha256:" + "a" * 64,
    action="execute",
    policy_digest="sha256:" + "b" * 64,
    argv_digest=runners.argv_digest(["echo", "ok"]),
    environment_digest=runners.environment_digest(_env_b8),
    runtime_identity=runners.runtime_identity_for_argv(["echo", "ok"], _env_b8),
    decision_outcome="ALLOW",
)
called = []


def launcher(cmd, env=None):
    called.append((cmd, env))
    if env is None:
        raise TypeError("env required")
    return 0


adv = {"allowed": True, "supported": True, "advisory": True, "argv": ["x"], "env": {}}
r_adv = runners.execute_bound(
    adv,
    lease=lease,
    digest="sha256:" + "a" * 64,
    action="execute",
    policy_digest="sha256:" + "b" * 64,
    launcher=launcher,
)
check(
    "B8: advisory binding is refused before launch",
    r_adv.get("ran") is False and called == [],
    r_adv,
)
good = {
    "allowed": True,
    "supported": True,
    "advisory": False,
    "argv": ["echo", "ok"],
    "env": _env_b8,
    "environment_digest": runners.environment_digest(_env_b8),
    "runtime_identity": runners.runtime_identity_for_argv(["echo", "ok"], _env_b8),
}
r_good = runners.execute_bound(
    good,
    lease=lease,
    digest="sha256:" + "a" * 64,
    action="execute",
    policy_digest="sha256:" + "b" * 64,
    launcher=launcher,
)
check(
    "B8: prepared env is passed exactly once without env-dropping retry",
    r_good.get("ran") is True and len(called) == 1 and called[0][1] == good["env"],
    (r_good, called),
)


def bad_launcher(cmd, env=None):
    called.append((cmd, env))
    raise TypeError("launcher does not accept env")


called.clear()
r_type = runners.execute_bound(
    good,
    lease=lease,
    digest="sha256:" + "a" * 64,
    action="execute",
    policy_digest="sha256:" + "b" * 64,
    launcher=bad_launcher,
)
check(
    "B8: launcher TypeError is not retried without the prepared environment",
    r_type.get("ran") is False and len(called) == 1,
    (r_type, called),
)
os.environ["BEAGLE_RECEIPT_PRIVATE_KEY_TEST"] = "secret"
min_env = cli._minimal_runner_env(
    {"BEAGLE_RECEIPT_PRIVATE_KEY": "should-not-pass", "CUSTOM": "ok"}, "/tmp/work"
)
check(
    "B8: minimal runner environment excludes host secrets",
    "BEAGLE_RECEIPT_PRIVATE_KEY" not in min_env
    and min_env.get("CUSTOM") == "ok"
    and min_env.get("HOME") == "/tmp/work"
    and "PATH" in min_env,
    min_env,
)

# B9: model runner preserves selected paths and rejects destination flags explicitly
get_argv, err = cli._model_get_argv(
    "huggingface",
    ["hf", "download", "owner/model", "model.safetensors", "--revision", "abc"],
    ("https://huggingface.co/owner/model", "abc"),
)
check(
    "B9: model runner preserves selected file and revision",
    get_argv is not None
    and "--select" in get_argv
    and "model.safetensors" in get_argv
    and "--revision" in get_argv
    and "abc" in get_argv,
    (get_argv, err),
)
bad_get, bad_err = cli._model_get_argv(
    "huggingface",
    ["hf", "download", "--local-dir", "/tmp/out", "owner/model"],
    ("https://huggingface.co/owner/model", None),
)
check(
    "B9: model runner rejects destination flag instead of dropping it",
    bad_get is None and "promotion" in (bad_err or ""),
    (bad_get, bad_err),
)
ms_argv, ms_err = cli._model_get_argv(
    "modelscope",
    ["modelscope", "download", "owner/model", "weights.safetensors"],
    ("https://www.modelscope.ai/owner/model", None),
)
check(
    "B9: modelscope selection is preserved",
    ms_argv is not None and "--select" in ms_argv and "weights.safetensors" in ms_argv,
    (ms_argv, ms_err),
)


# B10: observed-only acquisition is not reported as independently verified
class OneBlobTransport:
    def fetch(self, url, **kwargs):
        return Response(200, {}, b"observed-bytes", url, len(b"observed-bytes"))


with tempfile.TemporaryDirectory() as td:
    td = Path(td)
    store = Store(td / "state")
    manifest = Manifest(
        origin="https://example.test",
        target_id="x",
        requested_ref="r1",
        resolved_revision="r1",
        resolver="git",
        resolver_version="1",
        entries=[
            ManifestEntry(
                path="archive.tar.gz",
                role="content",
                source="git",
                verification_scope="none",
                origin="https://example.test/archive.tar.gz",
                object_ref="https://example.test/archive.tar.gz",
            )
        ],
    )
    res = stage_manifest(
        manifest,
        OneBlobTransport(),
        store,
        AcquireRequest(
            scheme="git",
            origin=manifest.origin,
            target_id="x",
            action="download",
            policy=PolicyContext(),
        ),
    )
    check(
        "B10: observed-only content stays staged, not verified, with explicit gap",
        res.state == "staged" and any(g.get("code") == "observed_only" for g in res.gaps),
        (res.state, res.gaps),
    )

# B11: isolated observation separates target execution and independently verifies cleanup
with tempfile.TemporaryDirectory() as td:
    td = Path(td)
    src = td / "src"
    src.mkdir()
    (src / "package.json").write_text(
        json.dumps({"name": "x", "scripts": {"postinstall": "echo hi"}})
    )
    orig = scanners.subprocess.run

    def fake_trace(cmd, **kwargs):
        if cmd[:2] == ["docker", "ps"]:
            return subprocess.CompletedProcess(cmd, 0, "", "")
        if cmd[:2] == ["docker", "rm"]:
            return subprocess.CompletedProcess(cmd, 0, "", "")
        return subprocess.CompletedProcess(
            cmd, 0, "", '111 execve("/usr/bin/echo", ["echo", "hi"], 0x0) = 0\n'
        )

    scanners.subprocess.run = fake_trace
    try:
        evidence, info = scanners.run_trace(
            src,
            td / "out",
            isolation={"supported": True, "runtime": "runsc", "image": "img@sha256:" + "a" * 64},
        )
    finally:
        scanners.subprocess.run = orig
    check(
        "B11: target execution requires intended execve and cleanup absence is verified",
        info["states"]["target_executed"] is True
        and info["states"]["cleanup_verified"] is True
        and info["instrumentation_complete"] is True,
        info,
    )

    def fake_leftover(cmd, **kwargs):
        if cmd[:2] == ["docker", "ps"]:
            return subprocess.CompletedProcess(cmd, 0, "rb-trace-leftover\n", "")
        if cmd[:2] == ["docker", "rm"]:
            return subprocess.CompletedProcess(cmd, 0, "", "")
        return subprocess.CompletedProcess(cmd, 0, "", "no execve here\n")

    scanners.subprocess.run = fake_leftover
    try:
        evidence2, info2 = scanners.run_trace(
            src,
            td / "out2",
            isolation={"supported": True, "runtime": "runsc", "image": "img@sha256:" + "a" * 64},
        )
    finally:
        scanners.subprocess.run = orig
    check(
        "B11: missing target execution and leftover container are not complete",
        info2["states"]["target_executed"] is False
        and info2["states"]["cleanup_verified"] is False
        and info2["instrumentation_complete"] is False,
        info2,
    )


# C1: signed outcomes and manual attestations cannot authorize unless enforced scanner ALLOW
with tempfile.TemporaryDirectory() as td:
    td = Path(td)
    base = dict(
        canonical_origin="hf://example/model",
        resolved_revision="a" * 40,
        artifact_digest="sha256:" + "1" * 64,
        policy_digest="sha256:" + "7" * 64,
        issued_at="2026-01-01T00:00:00Z",
        expires_at="2026-01-02T00:00:00Z",
        signer_reference=signer.reference,
    )

    def auth_for(result, enforcement="enforced", extra=None):
        payload = rc.build_receipt_payload(
            **base, result=result, enforcement_state=enforcement, extra=extra or {}
        )
        issued = rc.issue_receipt(payload, signer)
        return rc.verify_offline(
            issued["receipt_bytes"], issued["bundle"], trust=trust, now=NOW + 60
        )

    scanner_extra = {"receipt_source": "scanner_report", "authoritative_decision": True}
    for outcome in ("BLOCK", "REVIEW", "INSUFFICIENT"):
        v = auth_for(outcome, extra=scanner_extra)
        check(
            f"C1: signed {outcome} receipt is valid but not authorized",
            v["valid"] is True and v["authorized"] is False and v["decision_outcome"] == outcome,
            v,
        )
    v_adv = auth_for("ALLOW", enforcement="advisory", extra=scanner_extra)
    check(
        "C1: advisory ALLOW receipt is not authorized",
        v_adv["valid"] is True and v_adv["authorized"] is False,
        v_adv,
    )
    v_manual = auth_for(
        "ALLOW", extra={"receipt_source": "manual_attestation", "authoritative_decision": False}
    )
    check(
        "C1: manual attestation is not authorized by signing",
        v_manual["valid"] is True and v_manual["authorized"] is False,
        v_manual,
    )
    v_allow = auth_for("ALLOW", extra=scanner_extra)
    check(
        "C1: fully validated enforced scanner ALLOW is authorized",
        v_allow["valid"] is True and v_allow["authorized"] is True,
        v_allow,
    )

# C2: missing roots and failed structural reconciliation cannot produce ALLOW
with tempfile.TemporaryDirectory() as td:
    td = Path(td)
    from repobeagle.acquire import AcquireResult

    digest = "sha256:" + "a" * 64
    staged = AcquireResult(
        state="verified",
        job_id="j",
        manifest={},
        manifest_digest="",
        blobs=[{"digest": digest, "verified": True}],
    )
    det = cli._inspect_package_runtime(
        staged, "npm", {"site_dir": str(td / "missing"), "distributions": []}, None, digest
    )
    static_ev = next(e for e in staged.events if e.get("kind") == "static_scan")
    cap_ev = next(e for e in staged.events if e.get("kind") == "capability_analysis")
    check(
        "C2: missing inspection roots produce incomplete zero-file evidence",
        det["complete"] is False
        and static_ev["ok"] is False
        and cap_ev["ok"] is False
        and det["inspected"] == 0,
        staged.events,
    )
    manifest = Manifest(
        origin="https://example.test/a",
        target_id="pkg",
        requested_ref="1",
        resolved_revision="r1",
        resolver="npm",
        resolver_version="1",
        entries=[ManifestEntry(path="pkg.tgz", digest=digest, size=1)],
    )
    sealed = {
        "staged": staged,
        "manifest": manifest,
        "digest": digest,
        "dependencies_resolved": True,
    }
    binding = {"supported": True, "argv": ["node", "/bin/x"], "advisory": False}
    doc = {
        "verdict": "GREEN",
        "findings": [],
        "meta": {"profile": "balanced", "complete": True, "scope": {"mode": "full"}},
    }
    d = decide(
        "execute",
        {"digest": digest},
        cli._runner_decision_facts(sealed, binding, doc),
        PolicyContext(),
    )
    check(
        "C2: zero-file/failed inspection cannot authorize execute",
        d.outcome == "INSUFFICIENT"
        and ("static-checks" in d.missing_checks or "capabilities" in d.missing_checks),
        d.to_dict(),
    )

# C3: weaker new findings cannot downgrade an existing BLOCK; unrelated withdrawn advisory cannot lift REVIEW
with tempfile.TemporaryDirectory() as td:
    td = Path(td)
    inv = invmod.LocalInventory(td / "inventory.sqlite3")
    d1 = b"blocked-artifact"
    p1 = td / "blocked.bin"
    p1.write_bytes(d1)
    blocked = inv.register_artifact(
        sha(d1),
        ecosystem="hf",
        package_name="pkg",
        package_version="1.0",
        current_action="BLOCK",
        requested_action="install",
        locations=[str(p1)],
    )
    d2 = b"review-artifact"
    p2 = td / "review.bin"
    p2.write_bytes(d2)
    reviewed = inv.register_artifact(
        sha(d2),
        ecosystem="hf",
        package_name="pkg",
        package_version="1.0",
        current_action="REVIEW",
        requested_action="install",
        locations=[str(p2)],
    )
    # no authenticated intelligence: new issue is REVIEW, but prior BLOCK must remain BLOCK
    res_none = recheck_mod.recheck(
        inv,
        snapshot=None,
        snapshot_store=None,
        trust=None,
        now=NOW + 60,
        ids=[blocked["artifact_id"]],
    )
    check(
        "C3: intelligence unavailability cannot downgrade prior BLOCK",
        res_none["deltas"][0]["new_action"] == "BLOCK",
        res_none["deltas"],
    )
    # matching package advisory withdrawn, but prior REVIEW was never attributed to that advisory
    withdrawn_adv = {
        "id": "ADV-UNRELATED",
        "ecosystem": "hf",
        "package": "pkg",
        "versions": ["1.0"],
        "action": "REVIEW",
        "withdrawn": True,
        "withdrawn_at": "2026-01-01T00:00:30Z",
    }
    snap_w = intel.sign_snapshot(
        intel.build_snapshot(
            sequence=2,
            advisories=[withdrawn_adv],
            issued_at="2026-01-01T00:00:00Z",
            expires_at="2026-01-02T00:00:00Z",
            issuer="intel-issuer",
        ),
        signer,
    )
    res_unrel = recheck_mod.recheck(
        inv, snapshot=snap_w, trust=trust, now=NOW + 60, ids=[reviewed["artifact_id"]]
    )
    check(
        "C3: unrelated withdrawn advisory cannot lift prior REVIEW",
        res_unrel["deltas"][0]["new_action"] == "REVIEW",
        res_unrel["deltas"],
    )

# H1/H2: model acquisition report directory stays alive, policy file propagates, decision validated
with tempfile.TemporaryDirectory() as td:
    td = Path(td)
    parser = cli.build_parser()
    ns = parser.parse_args(
        [
            "run",
            "--consumer",
            "--repo",
            "tests/fixtures/control-clean",
            "--policy-file",
            "dummy-policy.json",
            "--",
            "hf",
            "download",
            "owner/model",
            "weights.safetensors",
        ]
    )
    expected_policy = cli.resolve_policy_context(consumer=True).digest
    seen = []
    orig_sub = cli.subprocess.run
    orig_resolve = cli.resolve_policy_context

    def fake_run(cmd, **kwargs):
        seen.append(list(cmd))
        if "scan" in cmd:
            jp = Path(cmd[cmd.index("--json") + 1])
            jp.write_text(
                json.dumps(
                    {
                        "verdict": "GREEN",
                        "findings": [],
                        "meta": {
                            "profile": "balanced",
                            "complete": True,
                            "scope": {"mode": "full"},
                            "evidence": {},
                            "safety": {"identity": {"subject_digest": "sha256:" + "c" * 64}},
                        },
                    }
                )
            )
            return subprocess.CompletedProcess(cmd, 0, "", "")
        if "get" in cmd:
            jp = Path(cmd[cmd.index("--json") + 1])
            report_parent_exists = jp.parent.is_dir()
            jp.write_text(
                json.dumps(make_get_report(expected_policy, selection=["weights.safetensors"]))
            )
            seen[-1].append(f"REPORT_PARENT_EXISTS={report_parent_exists}")
            return subprocess.CompletedProcess(cmd, 0, "", "")
        return subprocess.CompletedProcess(cmd, 0, "", "")

    cli.subprocess.run = fake_run
    cli.resolve_policy_context = lambda **kw: PolicyContext()
    try:
        with tempfile.TemporaryDirectory() as out_td:
            ns.json = str(Path(out_td) / "run.json")
            rc_code = cli.cmd_run(ns)
            run_doc = json.loads(Path(ns.json).read_text()) if Path(ns.json).exists() else {}
    finally:
        cli.subprocess.run = orig_sub
        cli.resolve_policy_context = orig_resolve
    get_cmd = next((c for c in seen if "get" in c), [])
    check(
        "H1: model acquisition report directory exists during subprocess",
        any(str(x).startswith("REPORT_PARENT_EXISTS=True") for x in get_cmd),
        seen,
    )
    check(
        "H2: model acquisition receives --policy-file and structured authorization",
        "--policy-file" in get_cmd
        and rc_code == 0
        and run_doc.get("executed") is True
        and run_doc.get("decision", {}).get("outcome") == "ALLOW",
        (rc_code, get_cmd, run_doc),
    )
    check(
        "B9: model acquisition command preserves selected file",
        "--select" in get_cmd and "weights.safetensors" in get_cmd,
        get_cmd,
    )

# H3: managed revocation lookup fails closed when inventory is unavailable
orig_inv_cls = cli.LocalInventory


def broken_inv(*a, **k):
    raise RuntimeError("database locked")


cli.LocalInventory = broken_inv
try:
    st = cli._managed_launch_state("sha256:" + "a" * 64, "execute")
finally:
    cli.LocalInventory = orig_inv_cls
check(
    "H3: managed revocation lookup returns UNAVAILABLE and holds on operational error",
    st["state"] == "UNAVAILABLE" and st["hold"] is True and "database locked" in st["reason"],
    st,
)

# H4: lease is bound to exact argv/environment/runtime identity
_env_h4 = {"Y": "mismatch", "PATH": os.environ.get("PATH", "/usr/bin:/bin")}
lease_bound = runners.make_lease(
    digest="sha256:" + "a" * 64,
    action="execute",
    policy_digest="sha256:" + "b" * 64,
    decision_outcome="ALLOW",
    argv_digest=runners.argv_digest(["echo", "ok"]),
    environment_digest=runners.environment_digest(_env_h4),
    runtime_identity=runners.runtime_identity_for_argv(["echo", "ok"], _env_h4),
)
binding_bound = {
    "allowed": True,
    "supported": True,
    "advisory": False,
    "argv": ["echo", "ok"],
    "env": {},
}
called4 = []
r_env = runners.execute_bound(
    binding_bound,
    lease=lease_bound,
    digest="sha256:" + "a" * 64,
    action="execute",
    policy_digest="sha256:" + "b" * 64,
    launcher=lambda cmd, env=None: called4.append(cmd) or 0,
)
check(
    "H4: lease environment digest mismatch refuses execution",
    r_env.get("ran") is False and "environment digest" in r_env.get("reason", "") and called4 == [],
    r_env,
)
binding_bound["env"] = _env_h4
r_ok_bound = runners.execute_bound(
    binding_bound,
    lease=lease_bound,
    digest="sha256:" + "a" * 64,
    action="execute",
    policy_digest="sha256:" + "b" * 64,
    launcher=lambda cmd, env=None: called4.append(cmd) or 0,
)
check(
    "H4: matching argv/env/runtime lease executes once",
    r_ok_bound.get("ran") is True and len(called4) == 1,
    r_ok_bound,
)

# H5: no target commands means unrelated process is not target execution; timeout cleanup verified
with tempfile.TemporaryDirectory() as td:
    td = Path(td)
    src = td / "src"
    src.mkdir()
    (src / "README.md").write_text("no install commands here\n")
    orig = scanners.subprocess.run

    def fake_no_cmd(cmd, **kwargs):
        if cmd[:2] == ["docker", "ps"]:
            return subprocess.CompletedProcess(cmd, 0, "", "")
        return subprocess.CompletedProcess(
            cmd, 0, "", '111 execve("/usr/bin/prepare", ["prepare"], 0x0) = 0\n'
        )

    scanners.subprocess.run = fake_no_cmd
    try:
        ev, info = scanners.run_trace(
            src,
            td / "out",
            isolation={"supported": True, "runtime": "runsc", "image": "img@sha256:" + "a" * 64},
        )
    finally:
        scanners.subprocess.run = orig
    check(
        "H5: unrelated preparation process without target commands is not target execution",
        info["states"]["target_executed"] is False and info["instrumentation_complete"] is False,
        info,
    )

    (src / "package.json").write_text(
        json.dumps({"name": "x", "scripts": {"postinstall": "echo hi"}})
    )

    def fake_timeout(cmd, **kwargs):
        if cmd[:2] == ["docker", "ps"]:
            return subprocess.CompletedProcess(cmd, 0, "", "")
        if cmd[:2] == ["docker", "rm"]:
            return subprocess.CompletedProcess(cmd, 0, "", "")
        raise subprocess.TimeoutExpired(cmd, kwargs.get("timeout") or 1)

    scanners.subprocess.run = fake_timeout
    try:
        ev2, info2 = scanners.run_trace(
            src,
            td / "out2",
            timeout=1,
            isolation={"supported": True, "runtime": "runsc", "image": "img@sha256:" + "a" * 64},
        )
    finally:
        scanners.subprocess.run = orig
    check(
        "H5: timeout still runs cleanup finalization and reports incomplete observation",
        info2.get("timed_out") is True
        and info2["states"]["cleanup_verified"] is True
        and info2["instrumentation_complete"] is False,
        info2,
    )


# Transport redirect handling: production default opener must not auto-follow; app-level redirect scopes credentials
class RedirectResp:
    def __init__(self, status, headers, body=b""):
        self.status = status
        self.headers = headers
        self._body = body

    def read(self, n=-1):
        data = self._body
        self._body = b""
        return data

    def close(self):
        pass


req_auth = []


def redirect_opener(req, timeout=None):
    url = req.full_url
    req_auth.append((url, req.get_header("Authorization") or ""))
    if url.startswith("https://a.test/"):
        raise urllib.error.HTTPError(
            url, 302, "Found", {"Location": "https://b.test/final"}, io.BytesIO(b"")
        )
    if url.startswith("https://b.test/"):
        return RedirectResp(200, {}, b"ok")
    raise urllib.error.HTTPError(url, 404, "Not Found", {}, io.BytesIO(b""))


tr2 = Transport(
    FetchPolicy(allowed_schemes=("https",), deny_private=False),
    opener=redirect_opener,
    credential_for=lambda host, scheme: "secret-a" if host == "a.test" else None,
)
resp2 = tr2.fetch("https://a.test/start", allow_statuses=())
check(
    "Transport redirect: cross-origin redirect strips origin credentials and validates each hop",
    resp2.body == b"ok"
    and len(req_auth) == 2
    and req_auth[0][1] == "Bearer secret-a"
    and req_auth[1][1] == "",
    (resp2.status, req_auth),
)


# R1: refused operation report cannot become an authorized scanner receipt
with tempfile.TemporaryDirectory() as td:
    td = Path(td)
    key_file = td / "key.hex"
    key_file.write_text(SEED.hex())
    refused = td / "refused.json"
    refused.write_text(
        json.dumps(
            {
                "schema": "report",
                "schema_version": 2,
                "action": "execute",
                "status": "refused",
                "executed": False,
                "decision": {
                    "outcome": "ALLOW",
                    "action": "execute",
                    "policy_digest": "sha256:" + "b" * 64,
                    "enforcement": "enforced",
                    "subject_digest": "sha256:" + "a" * 64,
                    "missing_checks": [],
                },
                "meta": {
                    "origin": "local://repo",
                    "resolved_revision": "abc",
                    "artifact_digest": "sha256:" + "a" * 64,
                    "policy_digest": "sha256:" + "b" * 64,
                },
            }
        )
    )
    out_r = td / "refused.receipt.json"
    r_ref = run_cli(
        "receipt",
        "issue",
        "--report",
        str(refused),
        "--key",
        str(key_file),
        "--out",
        str(out_r),
        "--bundle",
        str(td / "b.json"),
    )
    check(
        "R1: refused operation report is rejected for scanner receipt issuance",
        r_ref.returncode != 0 and not out_r.exists(),
        (r_ref.returncode, r_ref.stderr),
    )

# R3: original INSUFFICIENT restriction survives advisory introduction and withdrawal; contract precedence
with tempfile.TemporaryDirectory() as td:
    td = Path(td)
    inv = invmod.LocalInventory(td / "inventory.sqlite3")
    data = b"deficit-artifact"
    p = td / "deficit.bin"
    p.write_bytes(data)
    art = inv.register_artifact(
        sha(data),
        ecosystem="hf",
        package_name="pkg",
        package_version="1.0",
        current_action="INSUFFICIENT",
        requested_action="install",
        locations=[str(p)],
    )
    adv = {
        "id": "ADV-DEF",
        "ecosystem": "hf",
        "package": "pkg",
        "versions": ["1.0"],
        "action": "REVIEW",
        "reason": "advisory",
    }
    snap_a = intel.sign_snapshot(
        intel.build_snapshot(
            sequence=1,
            advisories=[adv],
            issued_at="2026-01-01T00:00:00Z",
            expires_at="2026-01-02T00:00:00Z",
            issuer="intel-issuer",
        ),
        signer,
    )
    res_a = recheck_mod.recheck(
        inv, snapshot=snap_a, trust=trust, now=NOW + 60, ids=[art["artifact_id"]]
    )
    check(
        "R3: contract precedence keeps INSUFFICIENT above advisory REVIEW",
        res_a["deltas"][0]["new_action"] == "INSUFFICIENT"
        and recheck_mod.ACTION_RANK["INSUFFICIENT"] > recheck_mod.ACTION_RANK["REVIEW"],
        res_a["deltas"],
    )
    withdrawn = dict(adv, withdrawn=True, withdrawn_at="2026-01-01T00:00:30Z")
    snap_w2 = intel.sign_snapshot(
        intel.build_snapshot(
            sequence=2,
            advisories=[withdrawn],
            issued_at="2026-01-01T00:00:00Z",
            expires_at="2026-01-02T00:00:00Z",
            issuer="intel-issuer",
        ),
        signer,
    )
    res_w2 = recheck_mod.recheck(
        inv, snapshot=snap_w2, trust=trust, now=NOW + 120, ids=[art["artifact_id"]]
    )
    check(
        "R3: original evidence deficit remains after advisory withdrawal",
        res_w2["deltas"][0]["new_action"] == "INSUFFICIENT",
        res_w2["deltas"],
    )

# R5: invalid model acquisition report is rejected and cannot be reported executed
with tempfile.TemporaryDirectory() as td:
    td = Path(td)
    ns = cli.build_parser().parse_args(
        [
            "run",
            "--consumer",
            "--repo",
            "tests/fixtures/control-clean",
            "--",
            "hf",
            "download",
            "owner/model",
            "weights.safetensors",
        ]
    )
    expected_policy = PolicyContext().digest
    orig_sub = cli.subprocess.run
    orig_resolve = cli.resolve_policy_context

    def fake_run_invalid(cmd, **kwargs):
        if "scan" in cmd:
            jp = Path(cmd[cmd.index("--json") + 1])
            jp.write_text(
                json.dumps(
                    {
                        "schema": "report",
                        "schema_version": 2,
                        "verdict": "GREEN",
                        "findings": [],
                        "meta": {
                            "profile": "balanced",
                            "complete": True,
                            "scope": {"mode": "full"},
                            "evidence": {},
                            "safety": {"identity": {"subject_digest": "sha256:" + "c" * 64}},
                        },
                    }
                )
            )
            return subprocess.CompletedProcess(cmd, 0, "", "")
        if "get" in cmd:
            jp = Path(cmd[cmd.index("--json") + 1])
            jp.write_text(
                json.dumps(
                    {
                        "schema": "get-result",
                        "schema_version": 1,
                        "state": "failed",
                        "requested_action": "download",
                        "identity": {"resolved_revision": "r1"},
                        "decision": {
                            "outcome": "ALLOW",
                            "action": "download",
                            "policy_digest": expected_policy,
                            "enforcement": "advisory",
                            "subject_digest": "sha256:" + "c" * 64,
                            "missing_checks": [],
                        },
                    }
                )
            )
            return subprocess.CompletedProcess(cmd, 0, "", "")
        return subprocess.CompletedProcess(cmd, 0, "", "")

    cli.subprocess.run = fake_run_invalid
    cli.resolve_policy_context = lambda **kw: PolicyContext()
    try:
        with tempfile.TemporaryDirectory() as out_td:
            ns.json = str(Path(out_td) / "run.json")
            rc_bad = cli.cmd_run(ns)
            bad_doc = json.loads(Path(ns.json).read_text()) if Path(ns.json).exists() else {}
    finally:
        cli.subprocess.run = orig_sub
        cli.resolve_policy_context = orig_resolve
    check(
        "R5: invalid model acquisition report is refused, not executed",
        rc_bad != 0 and bad_doc.get("executed") is False and bad_doc.get("status") == "refused",
        (rc_bad, bad_doc),
    )

# R6: failed target execve is not successful target execution
with tempfile.TemporaryDirectory() as td:
    td = Path(td)
    src = td / "src"
    src.mkdir()
    (src / "package.json").write_text(
        json.dumps({"name": "x", "scripts": {"postinstall": "echo hi"}})
    )
    orig = scanners.subprocess.run

    def fake_failed_exec(cmd, **kwargs):
        if cmd[:2] == ["docker", "ps"]:
            return subprocess.CompletedProcess(cmd, 0, "", "")
        return subprocess.CompletedProcess(
            cmd,
            1,
            "",
            '111 execve("/usr/bin/echo", ["echo", "hi"], 0x0) = -1 ENOENT (No such file or directory)\n',
        )

    scanners.subprocess.run = fake_failed_exec
    try:
        ev, info = scanners.run_trace(
            src,
            td / "out",
            isolation={"supported": True, "runtime": "runsc", "image": "img@sha256:" + "a" * 64},
        )
    finally:
        scanners.subprocess.run = orig
    check(
        "R6: failed execve startup is not target execution",
        info["states"]["target_executed"] is False and info["instrumentation_complete"] is False,
        info,
    )

# R7: enforced leases require argv/environment/runtime bindings
try:
    runners.make_lease(
        digest="sha256:" + "a" * 64, action="execute", policy_digest="sha256:" + "b" * 64
    )
    made_missing = True
except TypeError:
    made_missing = False
except ValueError:
    made_missing = False
check("R7: lease constructor requires argv/environment/runtime bindings", made_missing is False)
incomplete_lease = {
    "decision_outcome": "ALLOW",
    "subject_digest": "sha256:" + "a" * 64,
    "action": "execute",
    "policy_digest": "sha256:" + "b" * 64,
    "issued_at": time.time(),
    "expires_at": time.time() + 60,
}
ok_inc, why_inc = runners.verify_lease(
    incomplete_lease,
    digest="sha256:" + "a" * 64,
    action="execute",
    policy_digest="sha256:" + "b" * 64,
)
check(
    "R7: incomplete lease fails closed", ok_inc is False and "missing required" in why_inc, why_inc
)

# R8: redirect to same hostname with different effective port strips caller authorization
origin_auth = []


def origin_opener(req, timeout=None):
    url = req.full_url
    origin_auth.append((url, req.get_header("Authorization") or ""))
    if url.startswith("https://a.test:443/start") or url == "https://a.test/start":
        raise urllib.error.HTTPError(
            url, 302, "Found", {"Location": "https://a.test:8443/final"}, io.BytesIO(b"")
        )
    if url.startswith("https://a.test:8443/"):
        return RedirectResp(200, {}, b"ok-port")
    raise urllib.error.HTTPError(url, 404, "Not Found", {}, io.BytesIO(b""))


tr3 = Transport(FetchPolicy(allowed_schemes=("https",), deny_private=False), opener=origin_opener)
resp3 = tr3.fetch(
    "https://a.test:443/start",
    headers={"Authorization": "Bearer caller-secret"},
    allow_authorization=True,
)
check(
    "R8: same-host different-port redirect does not carry caller authorization",
    resp3.body == b"ok-port"
    and origin_auth[0][1] == "Bearer caller-secret"
    and origin_auth[1][1] == "",
    origin_auth,
)


# F1: explicit result cannot supplement missing authoritative decision outcome on a report
with tempfile.TemporaryDirectory() as td:
    td = Path(td)
    key_file = td / "key.hex"
    key_file.write_text(SEED.hex())
    incomplete = td / "incomplete.json"
    incomplete.write_text(
        json.dumps(
            {
                "schema": "report",
                "schema_version": 2,
                "action": "execute",
                "decision": {
                    "action": "execute",
                    "policy_digest": "sha256:" + "b" * 64,
                    "enforcement": "enforced",
                    "subject_digest": "sha256:" + "a" * 64,
                    "missing_checks": [],
                },
                "meta": {
                    "origin": "local://repo",
                    "resolved_revision": "abc",
                    "artifact_digest": "sha256:" + "a" * 64,
                    "manifest_digest": "sha256:" + "a" * 64,
                    "policy_digest": "sha256:" + "b" * 64,
                },
            }
        )
    )
    out_i = td / "incomplete.receipt.json"
    r_inc = run_cli(
        "receipt",
        "issue",
        "--report",
        str(incomplete),
        "--result",
        "ALLOW",
        "--key",
        str(key_file),
        "--out",
        str(out_i),
        "--bundle",
        str(td / "b.json"),
    )
    check(
        "F1: missing authoritative decision outcome cannot be supplied by --result",
        r_inc.returncode != 0 and not out_i.exists(),
        (r_inc.returncode, r_inc.stderr),
    )

# F2: get-result top-level acquisition identity is used by receipt issuance and conflicts are rejected
with tempfile.TemporaryDirectory() as td:
    td = Path(td)
    key_file = td / "key.hex"
    key_file.write_text(SEED.hex())
    subj = "sha256:" + "c" * 64
    man = "sha256:" + "d" * 64
    pol = "sha256:" + "e" * 64
    get_rep = td / "get.json"
    f2_report = make_get_report(
        pol, origin="hf://owner/model", target_id="owner/model", resolved="rev1"
    )
    subj = f2_report["identity"]["subject_digest"]
    man = f2_report["identity"]["manifest_digest"]
    get_rep.write_text(json.dumps(f2_report))
    out_g = td / "get.receipt.json"
    r_g = run_cli(
        "receipt",
        "issue",
        "--report",
        str(get_rep),
        "--key",
        str(key_file),
        "--out",
        str(out_g),
        "--bundle",
        str(td / "gb.json"),
    )
    payload_g = json.loads(out_g.read_text()) if out_g.exists() else {}
    check(
        "F2: get-result receipt uses acquisition origin/revision/manifest/subject identity",
        r_g.returncode == 0
        and payload_g.get("canonical_origin") == "hf://owner/model"
        and payload_g.get("resolved_revision") == "rev1"
        and payload_g.get("manifest_digest") == man
        and payload_g.get("artifact_digest") == subj
        and payload_g.get("receipt_source") == "scanner_report",
        (r_g.returncode, r_g.stderr, payload_g),
    )
    r_g_conf = run_cli(
        "receipt",
        "issue",
        "--report",
        str(get_rep),
        "--key",
        str(key_file),
        "--origin",
        "local://repobeagle",
        "--revision",
        "different",
        "--out",
        str(td / "gc.json"),
        "--bundle",
        str(td / "gb.json"),
    )
    check(
        "F2: conflicting get-result identity assertion rejected",
        r_g_conf.returncode != 0 and not (td / "gc.json").exists(),
        (r_g_conf.returncode, r_g_conf.stderr),
    )

# F3: older inspection cannot clear a newer restriction
with tempfile.TemporaryDirectory() as td:
    td = Path(td)
    inv = invmod.LocalInventory(td / "inventory.sqlite3")
    data = b"newer-restriction"
    p = td / "f.bin"
    p.write_bytes(data)
    art = inv.register_artifact(
        sha(data),
        ecosystem="hf",
        package_name="pkg",
        package_version="1.0",
        current_action="ALLOW",
        requested_action="install",
        locations=[str(p)],
        inspected_at=NOW,
    )
    old_iid = inv.record_inspection(
        art["artifact_id"], action="install", result="ALLOW", inspected_at=NOW + 10
    )
    block_adv = {
        "id": "ADV-BLOCK",
        "ecosystem": "hf",
        "package": "pkg",
        "versions": ["1.0"],
        "action": "BLOCK",
        "reason": "blocking advisory",
    }
    snap_b = intel.sign_snapshot(
        intel.build_snapshot(
            sequence=1,
            advisories=[block_adv],
            issued_at="2026-01-01T00:00:00Z",
            expires_at="2026-01-02T00:00:00Z",
            issuer="intel-issuer",
        ),
        signer,
    )
    res_b = recheck_mod.recheck(
        inv, snapshot=snap_b, trust=trust, now=NOW + 60, ids=[art["artifact_id"]]
    )
    snap_omit = intel.sign_snapshot(
        intel.build_snapshot(
            sequence=2,
            advisories=[],
            issued_at="2026-01-01T00:00:00Z",
            expires_at="2026-01-02T00:00:00Z",
            issuer="intel-issuer",
        ),
        signer,
    )
    res_o = recheck_mod.recheck(
        inv, snapshot=snap_omit, trust=trust, now=NOW + 120, ids=[art["artifact_id"]]
    )
    res_old = recheck_mod.recheck(
        inv,
        snapshot=snap_omit,
        trust=trust,
        now=NOW + 180,
        ids=[art["artifact_id"]],
        fresh_inspections=[
            {
                "artifact_id": art["artifact_id"],
                "inspection_id": old_iid,
                "action": "install",
                "digest": sha(data),
            }
        ],
    )
    check(
        "F3: restriction remains without withdrawal and older inspection cannot clear it",
        res_b["deltas"][0]["new_action"] == "BLOCK"
        and res_o["deltas"][0]["new_action"] == "BLOCK"
        and res_old["deltas"][0]["new_action"] == "BLOCK",
        (res_b["deltas"], res_o["deltas"], res_old["deltas"]),
    )

# F4: model acquisition rejects wrong model identity, inconsistent digests and missing mandatory checks
with tempfile.TemporaryDirectory() as td:
    td = Path(td)
    ns = cli.build_parser().parse_args(
        [
            "run",
            "--consumer",
            "--repo",
            "tests/fixtures/control-clean",
            "--",
            "hf",
            "download",
            "owner/model",
            "weights.safetensors",
        ]
    )
    expected_policy = PolicyContext().digest
    orig_sub = cli.subprocess.run
    orig_resolve = cli.resolve_policy_context

    def fake_run_mismatch(cmd, **kwargs):
        if "scan" in cmd:
            jp = Path(cmd[cmd.index("--json") + 1])
            jp.write_text(
                json.dumps(
                    {
                        "schema": "report",
                        "schema_version": 2,
                        "verdict": "GREEN",
                        "findings": [],
                        "meta": {
                            "profile": "balanced",
                            "complete": True,
                            "scope": {"mode": "full"},
                            "evidence": {},
                            "safety": {"identity": {"subject_digest": "sha256:" + "c" * 64}},
                        },
                    }
                )
            )
            return subprocess.CompletedProcess(cmd, 0, "", "")
        if "get" in cmd:
            jp = Path(cmd[cmd.index("--json") + 1])
            jp.write_text(
                json.dumps(
                    {
                        "schema": "get-result",
                        "schema_version": 1,
                        "state": "verified",
                        "requested_action": "download",
                        "identity": {
                            "origin": "https://huggingface.co/other/model",
                            "target_id": "other/model",
                            "resolved_revision": "r1",
                            "manifest_digest": "sha256:" + "d" * 64,
                            "subject_digest": "sha256:" + "c" * 64,
                        },
                        "result": {"manifest": {"entries": [{"path": "weights.safetensors"}]}},
                        "decision": {
                            "outcome": "ALLOW",
                            "action": "download",
                            "policy_digest": expected_policy,
                            "enforcement": "enforced",
                            "subject_digest": "sha256:" + "e" * 64,
                            "reason_codes": [],
                            "missing_checks": ["static-checks"],
                        },
                    }
                )
            )
            return subprocess.CompletedProcess(cmd, 0, "", "")
        return subprocess.CompletedProcess(cmd, 0, "", "")

    cli.subprocess.run = fake_run_mismatch
    cli.resolve_policy_context = lambda **kw: PolicyContext()
    try:
        with tempfile.TemporaryDirectory() as out_td:
            ns.json = str(Path(out_td) / "run.json")
            rc_m = cli.cmd_run(ns)
            doc_m = json.loads(Path(ns.json).read_text()) if Path(ns.json).exists() else {}
    finally:
        cli.subprocess.run = orig_sub
        cli.resolve_policy_context = orig_resolve
    check(
        "F4: inconsistent model acquisition evidence is refused",
        rc_m != 0 and doc_m.get("executed") is False and doc_m.get("status") == "refused",
        (rc_m, doc_m),
    )

# F5: credential callback is origin-scoped across redirects
cred_calls = []


def cred_opener(req, timeout=None):
    url = req.full_url
    cred_calls.append((url, req.get_header("Authorization") or ""))
    if url.startswith("https://a.test:443/"):
        raise urllib.error.HTTPError(
            url, 302, "Found", {"Location": "https://a.test:8443/final"}, io.BytesIO(b"")
        )
    if url.startswith("https://a.test:8443/"):
        return RedirectResp(200, {}, b"ok")
    raise urllib.error.HTTPError(url, 404, "Not Found", {}, io.BytesIO(b""))


tr5 = Transport(
    FetchPolicy(allowed_schemes=("https",), deny_private=False),
    opener=cred_opener,
    credential_for=lambda host, scheme: "callback-secret",
)
resp5 = tr5.fetch("https://a.test:443/start")
check(
    "F5: two-arg credential callback is not reacquired on different-port redirect",
    resp5.body == b"ok" and cred_calls[0][1] == "Bearer callback-secret" and cred_calls[1][1] == "",
    cred_calls,
)
cred3 = []


def cred3_opener(req, timeout=None):
    url = req.full_url
    cred3.append((url, req.get_header("Authorization") or ""))
    if url.startswith("https://b.test:443/"):
        raise urllib.error.HTTPError(
            url, 302, "Found", {"Location": "https://b.test:8443/final"}, io.BytesIO(b"")
        )
    if url.startswith("https://b.test:8443/"):
        return RedirectResp(200, {}, b"ok")
    raise urllib.error.HTTPError(url, 404, "Not Found", {}, io.BytesIO(b""))


tr5b = Transport(
    FetchPolicy(allowed_schemes=("https",), deny_private=False),
    opener=cred3_opener,
    credential_for=lambda host, scheme, port: "port-secret" if port == 443 else None,
)
resp5b = tr5b.fetch("https://b.test:443/start")
check(
    "F5: three-arg credential callback receives effective port",
    resp5b.body == b"ok" and cred3[0][1] == "Bearer port-secret" and cred3[1][1] == "",
    cred3,
)

# F6: expected executable with different arguments is not target execution
with tempfile.TemporaryDirectory() as td:
    td = Path(td)
    src = td / "src"
    src.mkdir()
    (src / "package.json").write_text(
        json.dumps({"name": "x", "scripts": {"postinstall": "echo hi"}})
    )
    orig = scanners.subprocess.run

    def fake_wrong_args(cmd, **kwargs):
        if cmd[:2] == ["docker", "ps"]:
            return subprocess.CompletedProcess(cmd, 0, "", "")
        return subprocess.CompletedProcess(
            cmd, 0, "", '111 execve("/usr/bin/echo", ["echo", "bye"], 0x0) = 0\n'
        )

    scanners.subprocess.run = fake_wrong_args
    try:
        ev, info = scanners.run_trace(
            src,
            td / "out",
            isolation={"supported": True, "runtime": "runsc", "image": "img@sha256:" + "a" * 64},
        )
    finally:
        scanners.subprocess.run = orig
    check(
        "F6: expected executable with different arguments is not target execution",
        info["states"]["target_executed"] is False and info["instrumentation_complete"] is False,
        info,
    )

# F7: final environment digest is recomputed at handoff and extra cannot overwrite mandatory lease fields
_env_f7 = {"X": "1", "PATH": os.environ.get("PATH", "/usr/bin:/bin")}
lease7 = runners.make_lease(
    digest="sha256:" + "a" * 64,
    action="execute",
    policy_digest="sha256:" + "b" * 64,
    argv_digest=runners.argv_digest(["echo", "ok"]),
    environment_digest=runners.environment_digest(_env_f7),
    runtime_identity=runners.runtime_identity_for_argv(["echo", "ok"], _env_f7),
    decision_outcome="ALLOW",
    extra={"argv_digest": "sha256:" + "f" * 64, "forced": True},
)
check(
    "F7: extra cannot overwrite mandatory lease bindings",
    lease7.get("argv_digest") == runners.argv_digest(["echo", "ok"])
    and lease7.get("forced") is True,
    lease7,
)
changed_binding = {
    "allowed": True,
    "supported": True,
    "advisory": False,
    "argv": ["echo", "ok"],
    "env": {"X": "2", "PATH": os.environ.get("PATH", "/usr/bin:/bin")},
}
called7 = []
r7 = runners.execute_bound(
    changed_binding,
    lease=lease7,
    digest="sha256:" + "a" * 64,
    action="execute",
    policy_digest="sha256:" + "b" * 64,
    launcher=lambda cmd, env=None: called7.append(cmd) or 0,
)
check(
    "F7: changed final environment is rejected at handoff",
    r7.get("ran") is False and "environment digest" in r7.get("reason", "") and called7 == [],
    r7,
)


# S1: conflicting artifact/subject identity and requested_action/action are rejected for receipts
with tempfile.TemporaryDirectory() as td:
    td = Path(td)
    key_file = td / "key.hex"
    key_file.write_text(SEED.hex())
    subj = "sha256:" + "a" * 64
    other = "sha256:" + "b" * 64
    pol = "sha256:" + "c" * 64
    conflict = td / "conflict.json"
    conflict.write_text(
        json.dumps(
            {
                "schema": "report",
                "schema_version": 2,
                "action": "execute",
                "verdict": "GREEN",
                "decision": {
                    "outcome": "ALLOW",
                    "action": "execute",
                    "policy_digest": pol,
                    "enforcement": "enforced",
                    "subject_digest": subj,
                    "missing_checks": [],
                },
                "meta": {
                    "origin": "local://repo",
                    "resolved_revision": "abc",
                    "artifact_digest": other,
                    "manifest_digest": other,
                    "policy_digest": pol,
                },
            }
        )
    )
    r_s1 = run_cli(
        "receipt",
        "issue",
        "--report",
        str(conflict),
        "--key",
        str(key_file),
        "--out",
        str(td / "s1.json"),
        "--bundle",
        str(td / "s1b.json"),
    )
    check(
        "S1: conflicting scan artifact digest and decision subject rejected",
        r_s1.returncode != 0 and not (td / "s1.json").exists(),
        (r_s1.returncode, r_s1.stderr),
    )
    get_conf = td / "get-conflict.json"
    get_conf.write_text(
        json.dumps(
            make_get_report(
                pol,
                origin="hf://owner/model",
                target_id="owner/model",
                resolved="rev1",
                decision_action="execute",
            )
        )
    )
    r_s1b = run_cli(
        "receipt",
        "issue",
        "--report",
        str(get_conf),
        "--key",
        str(key_file),
        "--out",
        str(td / "s1b.json"),
        "--bundle",
        str(td / "s1bb.json"),
    )
    check(
        "S1: get-result requested_action/decision action conflict rejected",
        r_s1b.returncode != 0 and not (td / "s1b.json").exists(),
        (r_s1b.returncode, r_s1b.stderr),
    )


# S2: each individual model identity/revision/manifest mutation is independently refused
def run_model_case(argv_tail, builder):
    ns = cli.build_parser().parse_args(
        ["run", "--consumer", "--repo", "tests/fixtures/control-clean", "--", *argv_tail]
    )
    expected_policy = PolicyContext().digest
    orig_sub = cli.subprocess.run
    orig_resolve = cli.resolve_policy_context

    def fake_run(cmd, **kwargs):
        if "scan" in cmd:
            jp = Path(cmd[cmd.index("--json") + 1])
            jp.write_text(
                json.dumps(
                    {
                        "schema": "report",
                        "schema_version": 2,
                        "verdict": "GREEN",
                        "findings": [],
                        "meta": {
                            "profile": "balanced",
                            "complete": True,
                            "scope": {"mode": "full"},
                            "evidence": {},
                            "safety": {"identity": {"subject_digest": "sha256:" + "9" * 64}},
                        },
                    }
                )
            )
            return subprocess.CompletedProcess(cmd, 0, "", "")
        if "get" in cmd:
            jp = Path(cmd[cmd.index("--json") + 1])
            # derive selected file patterns from argv for positive/negative selection cases
            sel = []
            toks = list(argv_tail[2:]) if len(argv_tail) > 2 else []
            seen_repo = False
            skip_next = False
            for tok in toks:
                if skip_next:
                    skip_next = False
                    continue
                if tok in (
                    "--revision",
                    "--repo-type",
                    "--include",
                    "--exclude",
                    "--local-dir",
                    "--cache-dir",
                    "--token",
                    "--max-workers",
                    "--endpoint",
                ):
                    skip_next = True
                    continue
                if tok.startswith("-"):
                    continue
                if not seen_repo:
                    seen_repo = True
                else:
                    sel.append(tok)
            global _CURRENT_SELECTION
            old_sel = _CURRENT_SELECTION
            _CURRENT_SELECTION = sel
            try:
                report = builder(expected_policy)
            finally:
                _CURRENT_SELECTION = old_sel
            jp.write_text(json.dumps(report))
            return subprocess.CompletedProcess(cmd, 0, "", "")
        return subprocess.CompletedProcess(cmd, 0, "", "")

    cli.subprocess.run = fake_run
    cli.resolve_policy_context = lambda **kw: PolicyContext()
    try:
        with tempfile.TemporaryDirectory() as out_td:
            ns.json = str(Path(out_td) / "run.json")
            rc = cli.cmd_run(ns)
            doc = json.loads(Path(ns.json).read_text()) if Path(ns.json).exists() else {}
    finally:
        cli.subprocess.run = orig_sub
        cli.resolve_policy_context = orig_resolve
    return rc, doc


def valid_get_doc(pol, **kw):
    return make_get_report(pol, **kw)


rc_ctrl, doc_ctrl = run_model_case(
    ["hf", "download", "owner/model", "weights.safetensors"], lambda pol: valid_get_doc(pol)
)
check(
    "S2: valid model control report accepted",
    rc_ctrl == 0 and doc_ctrl.get("executed") is True,
    (rc_ctrl, doc_ctrl),
)
rc_owner, doc_owner = run_model_case(
    ["hf", "download", "owner/model", "weights.safetensors"],
    lambda pol: valid_get_doc(
        pol, origin="https://huggingface.co/other/model", target_id="other/model"
    ),
)
check(
    "S2: different repository owner is refused",
    rc_owner != 0 and doc_owner.get("executed") is False,
    (rc_owner, doc_owner),
)
rc_manifest, doc_manifest = run_model_case(
    ["hf", "download", "owner/model", "weights.safetensors"],
    lambda pol: valid_get_doc(pol, manifest_override="sha256:" + "8" * 64),
)
check(
    "S2: manifest digest differing from subject is refused",
    rc_manifest != 0 and doc_manifest.get("executed") is False,
    (rc_manifest, doc_manifest),
)
pinned = "a" * 40
rc_rev, doc_rev = run_model_case(
    ["hf", "download", "owner/model", "weights.safetensors", "--revision", pinned],
    lambda pol: valid_get_doc(pol, resolved="r1", requested_ref=pinned),
)
check(
    "S2: pinned revision differing from resolved revision is refused",
    rc_rev != 0 and doc_rev.get("executed") is False,
    (rc_rev, doc_rev),
)

# S3: inspection policy compatibility is derived only from trusted current policy
with tempfile.TemporaryDirectory() as td:
    td = Path(td)
    inv = invmod.LocalInventory(td / "inventory.sqlite3")
    data = b"policy-artifact"
    p = td / "p.bin"
    p.write_bytes(data)
    art = inv.register_artifact(
        sha(data),
        ecosystem="file",
        current_action="BLOCK",
        requested_action="execute",
        locations=[str(p)],
        inspected_at=NOW,
    )
    iid_empty = inv.record_inspection(
        art["artifact_id"],
        action="execute",
        result="ALLOW",
        policy_version="",
        inspected_at=NOW + 70,
    )
    iid_old = inv.record_inspection(
        art["artifact_id"],
        action="execute",
        result="ALLOW",
        policy_version="sha256:" + "1" * 64,
        inspected_at=NOW + 70,
    )
    snap = intel.sign_snapshot(
        intel.build_snapshot(
            sequence=1,
            advisories=[],
            issued_at="2026-01-01T00:00:00Z",
            expires_at="2026-01-02T00:00:00Z",
            issuer="intel-issuer",
        ),
        signer,
    )
    current_pol = "sha256:" + "2" * 64
    r_empty = recheck_mod.recheck(
        inv,
        snapshot=snap,
        trust=trust,
        now=NOW + 120,
        policy_digest=current_pol,
        ids=[art["artifact_id"]],
        fresh_inspections=[
            {
                "artifact_id": art["artifact_id"],
                "inspection_id": iid_empty,
                "action": "execute",
                "digest": sha(data),
            }
        ],
    )
    r_old = recheck_mod.recheck(
        inv,
        snapshot=snap,
        trust=trust,
        now=NOW + 120,
        policy_digest=current_pol,
        ids=[art["artifact_id"]],
        fresh_inspections=[
            {
                "artifact_id": art["artifact_id"],
                "inspection_id": iid_old,
                "action": "execute",
                "digest": sha(data),
            }
        ],
    )
    check(
        "S3: missing or obsolete inspection policy cannot clear BLOCK",
        r_empty["deltas"][0]["new_action"] == "BLOCK"
        and r_old["deltas"][0]["new_action"] == "BLOCK",
        (r_empty["deltas"], r_old["deltas"]),
    )

# S4: sensitive header capitalization is normalized across origin changes
hdr_auth = []


def hdr_opener(req, timeout=None):
    url = req.full_url
    hdr_auth.append((url, req.get_header("Authorization") or req.get_header("authorization") or ""))
    if url.startswith("https://c.test:443/"):
        raise urllib.error.HTTPError(
            url, 302, "Found", {"Location": "https://c.test:8443/final"}, io.BytesIO(b"")
        )
    if url.startswith("https://c.test:8443/"):
        return RedirectResp(200, {}, b"ok")
    raise urllib.error.HTTPError(url, 404, "Not Found", {}, io.BytesIO(b""))


tr_h = Transport(FetchPolicy(allowed_schemes=("https",), deny_private=False), opener=hdr_opener)
resp_h = tr_h.fetch(
    "https://c.test:443/start",
    headers={"authorization": "Bearer lower-secret"},
    allow_authorization=True,
)
check(
    "S4: lowercase authorization header is stripped on origin change",
    resp_h.body == b"ok" and hdr_auth[0][1] == "Bearer lower-secret" and hdr_auth[1][1] == "",
    hdr_auth,
)

# S5: unresolved runtime identity cannot satisfy a lease
try:
    runners.make_lease(
        digest="sha256:" + "a" * 64,
        action="execute",
        policy_digest="sha256:" + "b" * 64,
        argv_digest=runners.argv_digest(["definitely-not-real-xyz"]),
        environment_digest=runners.environment_digest({}),
        runtime_identity=runners.runtime_identity_for_argv(["definitely-not-real-xyz"]),
        decision_outcome="ALLOW",
    )
    unresolved_made = True
except ValueError:
    unresolved_made = False
check("S5: lease cannot be created with unresolved runtime identity", unresolved_made is False)
lease_s5 = runners.make_lease(
    digest="sha256:" + "a" * 64,
    action="execute",
    policy_digest="sha256:" + "b" * 64,
    argv_digest=runners.argv_digest(["definitely-not-real-xyz"]),
    environment_digest=runners.environment_digest({}),
    runtime_identity="runtime:fake-nonempty",
    decision_outcome="ALLOW",
)
called_s5 = []
res_s5 = runners.execute_bound(
    {
        "allowed": True,
        "supported": True,
        "advisory": False,
        "argv": ["definitely-not-real-xyz"],
        "env": {},
    },
    lease=lease_s5,
    digest="sha256:" + "a" * 64,
    action="execute",
    policy_digest="sha256:" + "b" * 64,
    launcher=lambda cmd, env=None: called_s5.append(cmd) or 0,
)
check(
    "S5: unresolved runtime is refused at handoff",
    res_s5.get("ran") is False
    and "runtime identity" in res_s5.get("reason", "")
    and called_s5 == [],
    res_s5,
)

# S6: successful model run-result propagates identity and can produce an authorized receipt
rc_s6, doc_s6 = run_model_case(
    ["hf", "download", "owner/model", "weights.safetensors"], lambda pol: valid_get_doc(pol)
)
with tempfile.TemporaryDirectory() as td:
    td = Path(td)
    key_file = td / "key.hex"
    key_file.write_text(SEED.hex())
    trust_file = td / "trust.json"
    trust_file.write_text(
        json.dumps(
            {
                "schema": "repobeagle-receipt-trust",
                "schema_version": 1,
                "keys": [
                    {
                        "key_id": signer.key_id,
                        "public_key": signer.public_key.hex(),
                        "status": "active",
                    }
                ],
            }
        )
    )
    run_rep = td / "run.json"
    run_rep.write_text(json.dumps(doc_s6))
    receipt_s6 = td / "s6.receipt.json"
    bundle_s6 = td / "s6.bundle.json"
    r_s6 = run_cli(
        "receipt",
        "issue",
        "--report",
        str(run_rep),
        "--key",
        str(key_file),
        "--out",
        str(receipt_s6),
        "--bundle",
        str(bundle_s6),
    )
    payload_s6 = json.loads(receipt_s6.read_text()) if receipt_s6.exists() else {}
    v_s6_path = td / "s6.verify.json"
    rv_s6 = run_cli(
        "receipt",
        "verify",
        str(receipt_s6),
        "--bundle",
        str(bundle_s6),
        "--trust",
        str(trust_file),
        "--offline",
        "--now",
        str(time.time() + 60),
        "--json",
        str(v_s6_path),
    )
    v_s6 = json.loads(v_s6_path.read_text()) if v_s6_path.exists() else {}
    expected_subj = (doc_s6.get("identity") or {}).get("manifest_digest")
    check(
        "S6: run-result carries acquisition identity and yields authorized receipt",
        rc_s6 == 0
        and r_s6.returncode == 0
        and payload_s6.get("canonical_origin") == "https://huggingface.co/owner/model"
        and payload_s6.get("resolved_revision") == "r1"
        and payload_s6.get("manifest_digest") == expected_subj
        and payload_s6.get("artifact_digest") == expected_subj
        and rv_s6.returncode == 0
        and v_s6.get("authorized") is True,
        (rc_s6, r_s6.returncode, r_s6.stderr, payload_s6, rv_s6.returncode, v_s6),
    )


# V1: nested run-result identity conflicts are rejected for receipts
with tempfile.TemporaryDirectory() as td:
    td = Path(td)
    key_file = td / "key.hex"
    key_file.write_text(SEED.hex())
    subj_a = "sha256:" + "a" * 64
    subj_b = "sha256:" + "b" * 64
    pol = "sha256:" + "c" * 64
    nested_bad = td / "nested.json"
    nested_bad.write_text(
        json.dumps(
            {
                "schema": "run-result",
                "schema_version": 1,
                "status": "executed",
                "executed": True,
                "action": "download",
                "policy_digest": pol,
                "origin": "https://huggingface.co/owner/model",
                "resolved_revision": "rev1",
                "manifest_digest": subj_a,
                "identity": {
                    "origin": "https://huggingface.co/owner/model",
                    "resolved_revision": "rev1",
                    "manifest_digest": subj_a,
                    "subject_digest": subj_b,
                },
                "decision": {
                    "outcome": "ALLOW",
                    "action": "download",
                    "policy_digest": pol,
                    "enforcement": "enforced",
                    "subject_digest": subj_a,
                    "missing_checks": [],
                    "reason_codes": [],
                },
            }
        )
    )
    r_v1 = run_cli(
        "receipt",
        "issue",
        "--report",
        str(nested_bad),
        "--key",
        str(key_file),
        "--out",
        str(td / "v1.json"),
        "--bundle",
        str(td / "v1b.json"),
    )
    check(
        "V1: conflicting nested subject without top digest rejected",
        r_v1.returncode != 0 and not (td / "v1.json").exists(),
        (r_v1.returncode, r_v1.stderr),
    )
    origin_bad = td / "origin-conflict.json"
    origin_bad.write_text(
        json.dumps(
            {
                "schema": "run-result",
                "schema_version": 1,
                "status": "executed",
                "executed": True,
                "action": "download",
                "policy_digest": pol,
                "origin": "https://huggingface.co/other/model",
                "resolved_revision": "rev1",
                "manifest_digest": subj_a,
                "digest": subj_a,
                "identity": {
                    "origin": "https://huggingface.co/owner/model",
                    "resolved_revision": "rev1",
                    "manifest_digest": subj_a,
                    "subject_digest": subj_a,
                },
                "decision": {
                    "outcome": "ALLOW",
                    "action": "download",
                    "policy_digest": pol,
                    "enforcement": "enforced",
                    "subject_digest": subj_a,
                    "missing_checks": [],
                    "reason_codes": [],
                },
            }
        )
    )
    r_v1b = run_cli(
        "receipt",
        "issue",
        "--report",
        str(origin_bad),
        "--key",
        str(key_file),
        "--out",
        str(td / "v1b.json"),
        "--bundle",
        str(td / "v1bb.json"),
    )
    check(
        "V1: conflicting top-level and nested origin rejected",
        r_v1b.returncode != 0 and not (td / "v1b.json").exists(),
        (r_v1b.returncode, r_v1b.stderr),
    )


# V2: individual mutations of underlying acquisition evidence are refused
def mutate_report(mutator):
    def build(pol):
        d = make_get_report(pol)
        mutator(d)
        return d

    return build


rc_v2a, doc_v2a = run_model_case(
    ["hf", "download", "owner/model", "weights.safetensors"],
    mutate_report(lambda d: d.__setitem__("requested_action", "execute")),
)
check(
    "V2: conflicting requested_action refused",
    rc_v2a != 0 and doc_v2a.get("executed") is False,
    (rc_v2a, doc_v2a),
)
rc_v2b, doc_v2b = run_model_case(
    ["hf", "download", "owner/model", "weights.safetensors"],
    mutate_report(lambda d: d["decision"].pop("action", None)),
)
check(
    "V2: missing decision action refused",
    rc_v2b != 0 and doc_v2b.get("executed") is False,
    (rc_v2b, doc_v2b),
)
rc_v2c, doc_v2c = run_model_case(
    ["hf", "download", "owner/model", "weights.safetensors"],
    mutate_report(lambda d: d["result"].__setitem__("manifest_digest", "sha256:" + "8" * 64)),
)
check(
    "V2: conflicting result.manifest_digest refused",
    rc_v2c != 0 and doc_v2c.get("executed") is False,
    (rc_v2c, doc_v2c),
)
rc_v2d, doc_v2d = run_model_case(
    ["hf", "download", "owner/model", "weights.safetensors"],
    mutate_report(lambda d: d["result"]["manifest"].__setitem__("resolved_revision", "other")),
)
check(
    "V2: conflicting underlying manifest revision refused",
    rc_v2d != 0 and doc_v2d.get("executed") is False,
    (rc_v2d, doc_v2d),
)
rc_v2e, doc_v2e = run_model_case(
    ["hf", "download", "owner/model", "weights.safetensors"],
    mutate_report(lambda d: d["result"].__setitem__("state", "held")),
)
check(
    "V2: underlying acquisition held state refused",
    rc_v2e != 0 and doc_v2e.get("executed") is False,
    (rc_v2e, doc_v2e),
)

# V4: datasets and Spaces route correctly with typed identity
rc_ds, doc_ds = run_model_case(
    ["hf", "download", "--repo-type", "dataset", "owner/data"],
    lambda pol: make_get_report(
        pol, origin="https://huggingface.co/owner/data", target_id="owner/data", repo_type="dataset"
    ),
)
check(
    "V4: Hugging Face dataset download accepted",
    rc_ds == 0
    and doc_ds.get("executed") is True
    and (doc_ds.get("identity") or {}).get("repo_type") == "dataset",
    (rc_ds, doc_ds),
)
rc_sp, doc_sp = run_model_case(
    ["hf", "download", "--repo-type", "space", "owner/space"],
    lambda pol: make_get_report(
        pol, origin="https://huggingface.co/owner/space", target_id="owner/space", repo_type="space"
    ),
)
check(
    "V4: Hugging Face Space download accepted",
    rc_sp == 0
    and doc_sp.get("executed") is True
    and (doc_sp.get("identity") or {}).get("repo_type") == "space",
    (rc_sp, doc_sp),
)

# V5: directory selection is bounded and accepted consistently
rc_dir, doc_dir = run_model_case(
    ["hf", "download", "owner/model", "weights/"],
    lambda pol: make_get_report(pol, entries=("weights/model.safetensors",)),
)
check(
    "V5: directory-prefix selection accepted",
    rc_dir == 0 and doc_dir.get("executed") is True,
    (rc_dir, doc_dir),
)
rc_dir_bad, doc_dir_bad = run_model_case(
    ["hf", "download", "owner/model", "weights/"],
    lambda pol: make_get_report(pol, entries=("other.bin",)),
)
check(
    "V5: entries outside selected directory refused",
    rc_dir_bad != 0 and doc_dir_bad.get("executed") is False,
    (rc_dir_bad, doc_dir_bad),
)

# V3: missing/None environment never falls back to ambient environment; empty PATH is distinct
lease_v3 = runners.make_lease(
    digest="sha256:" + "a" * 64,
    action="execute",
    policy_digest="sha256:" + "b" * 64,
    argv_digest=runners.argv_digest(["echo", "ok"]),
    environment_digest=runners.environment_digest({}),
    runtime_identity="runtime:fake",
    decision_outcome="ALLOW",
)
called_v3 = []
r_v3 = runners.execute_bound(
    {"allowed": True, "supported": True, "advisory": False, "argv": ["echo", "ok"]},
    lease=lease_v3,
    digest="sha256:" + "a" * 64,
    action="execute",
    policy_digest="sha256:" + "b" * 64,
    launcher=lambda cmd, env=None: called_v3.append((cmd, env)) or 0,
)
check(
    "V3: binding without prepared env is refused",
    r_v3.get("ran") is False and called_v3 == [],
    r_v3,
)
empty_path_env = {"PATH": ""}
lease_v3b = runners.make_lease(
    digest="sha256:" + "a" * 64,
    action="execute",
    policy_digest="sha256:" + "b" * 64,
    argv_digest=runners.argv_digest(["echo", "ok"]),
    environment_digest=runners.environment_digest(empty_path_env),
    runtime_identity="runtime:fake",
    decision_outcome="ALLOW",
)
r_v3b = runners.execute_bound(
    {
        "allowed": True,
        "supported": True,
        "advisory": False,
        "argv": ["echo", "ok"],
        "env": empty_path_env,
    },
    lease=lease_v3b,
    digest="sha256:" + "a" * 64,
    action="execute",
    policy_digest="sha256:" + "b" * 64,
    launcher=lambda cmd, env=None: called_v3.append((cmd, env)) or 0,
)
check(
    "V3: explicitly empty PATH does not fall back to host PATH",
    r_v3b.get("ran") is False and "runtime identity" in r_v3b.get("reason", "") and called_v3 == [],
    r_v3b,
)


# E1: direct receipt issuance validates underlying acquisition evidence and decision table
with tempfile.TemporaryDirectory() as td:
    td = Path(td)
    key_file = td / "key.hex"
    key_file.write_text(SEED.hex())
    pol_e = "sha256:" + "e" * 64
    cases = []
    d1 = make_get_report(pol_e)
    d1["result"]["state"] = "held"
    cases.append(("underlying state held", d1))
    d2 = make_get_report(pol_e)
    d2["result"]["manifest_digest"] = "sha256:" + "8" * 64
    cases.append(("result manifest digest conflict", d2))
    d3 = make_get_report(pol_e)
    d3["decisions"] = {
        "download": {
            "outcome": "BLOCK",
            "action": "download",
            "policy_digest": pol_e,
            "subject_digest": d3["decision"]["subject_digest"],
            "enforcement": "enforced",
            "missing_checks": [],
        }
    }
    cases.append(("decision table conflict", d3))
    d4 = make_get_report(pol_e)
    d4["request"]["action"] = "execute"
    cases.append(("request action execute", d4))
    for idx, (label, doc) in enumerate(cases):
        rp = td / f"e1-{idx}.json"
        rp.write_text(json.dumps(doc))
        outp = td / f"e1-{idx}.receipt.json"
        rr = run_cli(
            "receipt",
            "issue",
            "--report",
            str(rp),
            "--key",
            str(key_file),
            "--out",
            str(outp),
            "--bundle",
            str(td / f"e1-{idx}.bundle.json"),
        )
        check(
            f"E1: direct receipt rejects {label}",
            rr.returncode != 0 and not outp.exists(),
            (rr.returncode, rr.stderr),
        )


# E2: manifest/request must belong to the exact requested repository and selection
def e2_other_manifest(pol):
    d = make_get_report(pol, selection=["weights.safetensors"])
    m = Manifest(
        origin="https://huggingface.co/other/model",
        target_id="other/model",
        requested_ref=None,
        resolved_revision="r1",
        resolver="huggingface",
        resolver_version="1",
        platform={"repo_type": "model"},
        entries=[ManifestEntry(path="weights.safetensors", digest="sha256:" + "5" * 64, size=1)],
    )
    subj = m.digest()
    d["result"]["manifest"] = m.to_dict()
    d["result"]["manifest_digest"] = subj
    d["identity"]["manifest_digest"] = subj
    d["identity"]["subject_digest"] = subj
    d["decision"]["subject_digest"] = subj
    return d


rc_e2a, doc_e2a = run_model_case(
    ["hf", "download", "owner/model", "weights.safetensors"], e2_other_manifest
)
check(
    "E2: manifest belonging to another repository refused",
    rc_e2a != 0 and doc_e2a.get("executed") is False,
    (rc_e2a, doc_e2a),
)
rc_e2b, doc_e2b = run_model_case(
    ["hf", "download", "owner/model", "weights.safetensors"],
    mutate_report(lambda d: d["request"].__setitem__("origin", "https://evil.example/owner/model")),
)
check(
    "E2: request provider/origin mismatch refused",
    rc_e2b != 0 and doc_e2b.get("executed") is False,
    (rc_e2b, doc_e2b),
)
rc_e2c, doc_e2c = run_model_case(
    ["hf", "download", "owner/model", "weights.safetensors"],
    mutate_report(lambda d: d["request"].__setitem__("ref", "other-ref")),
)
check(
    "E2: request reference mismatch refused",
    rc_e2c != 0 and doc_e2c.get("executed") is False,
    (rc_e2c, doc_e2c),
)


def e2_selection_mutation(d):
    d["request"]["paths"] = ["other.bin"]
    d["request"]["selection"] = {"include": ["other.bin"]}


rc_e2d, doc_e2d = run_model_case(
    ["hf", "download", "owner/model", "weights.safetensors"], mutate_report(e2_selection_mutation)
)
check(
    "E2: request selection mismatch refused",
    rc_e2d != 0 and doc_e2d.get("executed") is False,
    (rc_e2d, doc_e2d),
)

# E3: validated environment snapshot is the exact environment passed to the launcher
base_env = {"LANG": "C", "PATH": os.environ.get("PATH", "/usr/bin:/bin")}
lease_e3 = runners.make_lease(
    digest="sha256:" + "a" * 64,
    action="execute",
    policy_digest="sha256:" + "b" * 64,
    argv_digest=runners.argv_digest(["echo", "ok"]),
    environment_digest=runners.environment_digest(base_env),
    runtime_identity=runners.runtime_identity_for_argv(["echo", "ok"], base_env),
    decision_outcome="ALLOW",
)
binding_e3 = {
    "allowed": True,
    "supported": True,
    "advisory": False,
    "argv": ["echo", "ok"],
    "env": dict(base_env),
}
seen_env = []
orig_resolve = runners.resolve_runtime


def mutating_resolve(argv, env):
    binding_e3["env"]["LANG"] = "different"
    return orig_resolve(argv, env)


runners.resolve_runtime = mutating_resolve
try:
    res_e3 = runners.execute_bound(
        binding_e3,
        lease=lease_e3,
        digest="sha256:" + "a" * 64,
        action="execute",
        policy_digest="sha256:" + "b" * 64,
        launcher=lambda cmd, env=None: seen_env.append(env) or 0,
    )
finally:
    runners.resolve_runtime = orig_resolve
check(
    "E3: launcher receives validated environment snapshot, not mutated binding env",
    res_e3.get("ran") is True and len(seen_env) == 1 and seen_env[0] == base_env,
    (res_e3, seen_env),
)


# N1: consumer wrapper never executes advisory/unavailable enforcement
rc_n1a, doc_n1a = run_model_case(
    ["hf", "download", "owner/model", "weights.safetensors"],
    lambda pol: make_get_report(pol, enforcement="advisory"),
)
rc_n1b, doc_n1b = run_model_case(
    ["hf", "download", "owner/model", "weights.safetensors"],
    lambda pol: make_get_report(pol, enforcement="unavailable"),
)
check(
    "N1: advisory enforcement refused by consumer",
    rc_n1a != 0 and doc_n1a.get("executed") is False and doc_n1a.get("status") == "refused",
    (rc_n1a, doc_n1a),
)
check(
    "N1: unavailable enforcement refused by consumer",
    rc_n1b != 0 and doc_n1b.get("executed") is False and doc_n1b.get("status") == "refused",
    (rc_n1b, doc_n1b),
)

# N2: OpenFace upstream identity must match requested catalog repository
pinned_of = "b" * 40
orig_entry = cli._openface_entry
cli._openface_entry = lambda *a, **k: pinned_of
try:
    rc_n2_ok, doc_n2_ok = run_model_case(
        ["openface", "pull", "owner/model"],
        lambda pol: make_get_report(
            pol,
            origin="https://huggingface.co/owner/model",
            target_id="owner/model",
            repo_type="model",
            requested_ref=pinned_of,
            resolved=pinned_of,
            request_scheme="openface",
            resolver="openface",
        ),
    )
    rc_n2_bad, doc_n2_bad = run_model_case(
        ["openface", "pull", "owner/model"],
        lambda pol: make_get_report(
            pol,
            origin="https://huggingface.co/other/model",
            target_id="other/model",
            repo_type="model",
            requested_ref=pinned_of,
            resolved=pinned_of,
            request_scheme="openface",
            resolver="openface",
        ),
    )
finally:
    cli._openface_entry = orig_entry
check(
    "N2: matching OpenFace upstream repository accepted",
    rc_n2_ok == 0 and doc_n2_ok.get("executed") is True,
    (rc_n2_ok, doc_n2_ok),
)
check(
    "N2: OpenFace returned repository mismatch refused",
    rc_n2_bad != 0 and doc_n2_bad.get("executed") is False,
    (rc_n2_bad, doc_n2_bad),
)


# N3: decision_table conflicts are rejected by consumer and receipt issuance
def decision_table_conflict(pol):
    d = make_get_report(pol)
    d["decision_table"] = [{"action": "download", "outcome": "BLOCK", "reason_codes": []}]
    return d


rc_n3, doc_n3 = run_model_case(
    ["hf", "download", "owner/model", "weights.safetensors"], decision_table_conflict
)
check(
    "N3: consumer refuses conflicting decision_table",
    rc_n3 != 0 and doc_n3.get("executed") is False,
    (rc_n3, doc_n3),
)
with tempfile.TemporaryDirectory() as td:
    td = Path(td)
    key_file = td / "key.hex"
    key_file.write_text(SEED.hex())
    pol_n3 = "sha256:" + "3" * 64
    rp = td / "n3.json"
    rp.write_text(json.dumps(decision_table_conflict(pol_n3)))
    outp = td / "n3.receipt.json"
    rr = run_cli(
        "receipt",
        "issue",
        "--report",
        str(rp),
        "--key",
        str(key_file),
        "--out",
        str(outp),
        "--bundle",
        str(td / "n3b.json"),
    )
    check(
        "N3: receipt issuance rejects conflicting decision_table",
        rr.returncode != 0 and not outp.exists(),
        (rr.returncode, rr.stderr),
    )

# N4: contradictory normalization, scheme and selection evidence rejected
rc_n4a, doc_n4a = run_model_case(
    ["hf", "download", "owner/model", "weights.safetensors"],
    lambda pol: make_get_report(
        pol,
        origin="https://huggingface.co/datasets/owner/model",
        target_id="owner/model",
        repo_type="model",
    ),
)
check(
    "N4: dataset-prefixed origin with explicit model type refused",
    rc_n4a != 0 and doc_n4a.get("executed") is False,
    (rc_n4a, doc_n4a),
)
rc_n4b, doc_n4b = run_model_case(
    ["hf", "download", "owner/model", "weights.safetensors"],
    lambda pol: make_get_report(pol, request_scheme="modelscope"),
)
check(
    "N4: ModelScope request scheme on Hugging Face acquisition refused",
    rc_n4b != 0 and doc_n4b.get("executed") is False,
    (rc_n4b, doc_n4b),
)


def selection_removed(d):
    d["request"]["paths"] = []
    d["request"]["selection"] = {"include": []}


rc_n4c, doc_n4c = run_model_case(
    ["hf", "download", "owner/model", "weights.safetensors"], mutate_report(selection_removed)
)
check(
    "N4: removed request selection vs manifest selection refused by consumer",
    rc_n4c != 0 and doc_n4c.get("executed") is False,
    (rc_n4c, doc_n4c),
)
with tempfile.TemporaryDirectory() as td:
    td = Path(td)
    key_file = td / "key.hex"
    key_file.write_text(SEED.hex())
    pol_n4 = "sha256:" + "4" * 64
    d = make_get_report(pol_n4, selection=["weights.safetensors"])
    selection_removed(d)
    rp = td / "n4.json"
    rp.write_text(json.dumps(d))
    outp = td / "n4.receipt.json"
    rr = run_cli(
        "receipt",
        "issue",
        "--report",
        str(rp),
        "--key",
        str(key_file),
        "--out",
        str(outp),
        "--bundle",
        str(td / "n4b.json"),
    )
    check(
        "N4: removed request selection vs manifest selection refused by receipt issuance",
        rr.returncode != 0 and not outp.exists(),
        (rr.returncode, rr.stderr),
    )

# N5: legitimate npm acquisition reports can be issued and authorized as receipts
with tempfile.TemporaryDirectory() as td:
    td = Path(td)
    key_file = td / "key.hex"
    key_file.write_text(SEED.hex())
    trust_file = td / "trust.json"
    trust_file.write_text(
        json.dumps(
            {
                "schema": "repobeagle-receipt-trust",
                "schema_version": 1,
                "keys": [
                    {
                        "key_id": signer.key_id,
                        "public_key": signer.public_key.hex(),
                        "status": "active",
                    }
                ],
            }
        )
    )
    pol_npm = "sha256:" + "5" * 64
    npm_manifest = Manifest(
        origin="https://registry.npmjs.org",
        target_id="pkg",
        requested_ref="1.0.0",
        requested_identity="pkg@1.0.0",
        resolved_revision="pkg@1.0.0",
        resolver="npm",
        resolver_version="1",
        platform={"os": "linux", "arch": "x86_64"},
        selection={
            "integrity": "sha512-test",
            "lifecycle_hooks": [],
            "bin": {},
            "bundled": [],
            "peer": {},
        },
        entries=[
            ManifestEntry(
                path="pkg-1.0.0.tgz",
                role="package",
                digest="sha512:" + "6" * 128,
                digest_algorithm="sha512",
                size=3,
            )
        ],
    )
    subj_npm = npm_manifest.digest()
    npm_report = {
        "schema": "get-result",
        "schema_version": 1,
        "state": "verified",
        "requested_action": "download",
        "request": {
            "scheme": "npm",
            "origin": "https://registry.npmjs.org",
            "target_id": "pkg",
            "repo_type": "",
            "ref": "1.0.0",
            "paths": [],
            "action": "download",
            "dry_run": False,
            "offline": False,
            "selection": {"include": []},
        },
        "identity": {
            "origin": "https://registry.npmjs.org",
            "target_id": "pkg",
            "repo_type": "",
            "requested_ref": "1.0.0",
            "resolved_revision": "pkg@1.0.0",
            "manifest_digest": subj_npm,
            "subject_digest": subj_npm,
        },
        "result": {
            "state": "verified",
            "manifest_digest": subj_npm,
            "manifest": npm_manifest.to_dict(),
            "blobs": [
                {
                    "blob_id": "sha512:" + "6" * 128,
                    "digest": "sha512:" + "6" * 128,
                    "size": 3,
                    "expected_digest": "sha512:" + "6" * 128,
                    "verified": True,
                    "observed_digest": "sha512:" + "6" * 128,
                    "path_in_manifest": "pkg-1.0.0.tgz",
                }
            ],
            "gaps": [],
        },
        "decision": {
            "outcome": "ALLOW",
            "action": "download",
            "policy_digest": pol_npm,
            "enforcement": "enforced",
            "subject_digest": subj_npm,
            "reason_codes": [],
            "missing_checks": [],
        },
    }
    rp = td / "npm.json"
    rp.write_text(json.dumps(npm_report))
    outp = td / "npm.receipt.json"
    bundlep = td / "npm.bundle.json"
    rr = run_cli(
        "receipt",
        "issue",
        "--report",
        str(rp),
        "--key",
        str(key_file),
        "--out",
        str(outp),
        "--bundle",
        str(bundlep),
    )
    vp = td / "npm.verify.json"
    rv = run_cli(
        "receipt",
        "verify",
        str(outp),
        "--bundle",
        str(bundlep),
        "--trust",
        str(trust_file),
        "--offline",
        "--now",
        str(time.time() + 60),
        "--json",
        str(vp),
    )
    vdoc = json.loads(vp.read_text()) if vp.exists() else {}
    check(
        "N5: legitimate npm get-result issues and authorizes receipt",
        rr.returncode == 0 and rv.returncode == 0 and vdoc.get("authorized") is True,
        (rr.returncode, rr.stderr, rv.returncode, vdoc),
    )


# A1: cross-ecosystem acquisition reports cannot authorize a model request
def make_npm_report(policy_digest):
    m = Manifest(
        origin="https://registry.npmjs.org",
        target_id="pkg",
        requested_ref="1.0.0",
        requested_identity="pkg@1.0.0",
        resolved_revision="pkg@1.0.0",
        resolver="npm",
        resolver_version="1",
        platform={"os": "linux", "arch": "x86_64"},
        selection={
            "integrity": "sha512-test",
            "lifecycle_hooks": [],
            "bin": {},
            "bundled": [],
            "peer": {},
        },
        entries=[
            ManifestEntry(
                path="pkg-1.0.0.tgz",
                role="package",
                digest="sha512:" + "6" * 128,
                digest_algorithm="sha512",
                size=3,
            )
        ],
    )
    subj = m.digest()
    return {
        "schema": "get-result",
        "schema_version": 1,
        "state": "verified",
        "requested_action": "download",
        "request": {
            "scheme": "npm",
            "origin": "https://registry.npmjs.org",
            "target_id": "pkg",
            "repo_type": "",
            "ref": "1.0.0",
            "paths": [],
            "action": "download",
            "dry_run": False,
            "offline": False,
            "selection": {"include": []},
        },
        "identity": {
            "origin": "https://registry.npmjs.org",
            "target_id": "pkg",
            "repo_type": "",
            "requested_ref": "1.0.0",
            "resolved_revision": "pkg@1.0.0",
            "manifest_digest": subj,
            "subject_digest": subj,
        },
        "result": {
            "state": "verified",
            "manifest_digest": subj,
            "manifest": m.to_dict(),
            "blobs": [
                {
                    "blob_id": "sha512:" + "6" * 128,
                    "digest": "sha512:" + "6" * 128,
                    "size": 3,
                    "expected_digest": "sha512:" + "6" * 128,
                    "verified": True,
                    "observed_digest": "sha512:" + "6" * 128,
                    "path_in_manifest": "pkg-1.0.0.tgz",
                }
            ],
            "gaps": [],
        },
        "decision": {
            "outcome": "ALLOW",
            "action": "download",
            "policy_digest": policy_digest,
            "enforcement": "enforced",
            "subject_digest": subj,
            "reason_codes": [],
            "missing_checks": [],
        },
    }


rc_a1, doc_a1 = run_model_case(
    ["hf", "download", "owner/model", "weights.safetensors"], lambda pol: make_npm_report(pol)
)
check(
    "A1: model consumer refuses npm acquisition report",
    rc_a1 != 0
    and doc_a1.get("executed") is False
    and "ECOSYSTEM_MISMATCH" in (doc_a1.get("reason_codes") or []),
    (rc_a1, doc_a1),
)
with tempfile.TemporaryDirectory() as td:
    td = Path(td)
    key_file = td / "key.hex"
    key_file.write_text(SEED.hex())
    d = make_get_report("sha256:" + "7" * 64)
    d["request"]["scheme"] = "unknown"
    d["result"]["manifest"]["resolver"] = "unknown"
    rp = td / "a1.json"
    rp.write_text(json.dumps(d))
    outp = td / "a1.receipt.json"
    rr = run_cli(
        "receipt",
        "issue",
        "--report",
        str(rp),
        "--key",
        str(key_file),
        "--out",
        str(outp),
        "--bundle",
        str(td / "a1b.json"),
    )
    check(
        "A1: receipt issuance rejects unknown ecosystem",
        rr.returncode != 0 and not outp.exists() and "ECOSYSTEM_INVALID" in (rr.stderr or ""),
        (rr.returncode, rr.stderr),
    )


# A2: acquired blob evidence must reconcile with manifest expectations
def blob_mutator(fn):
    def builder(pol):
        d = make_get_report(pol)
        d["result"]["blobs"] = fn(list(d["result"]["blobs"]))
        return d

    return builder


rc_a2_unv, doc_a2_unv = run_model_case(
    ["hf", "download", "owner/model", "weights.safetensors"],
    blob_mutator(lambda bs: [{**bs[0], "verified": False}]),
)
check(
    "A2: unverified blob refused by consumer",
    rc_a2_unv != 0 and "CONTENT_BLOB_UNVERIFIED" in (doc_a2_unv.get("reason_codes") or []),
    (rc_a2_unv, doc_a2_unv),
)
rc_a2_empty, doc_a2_empty = run_model_case(
    ["hf", "download", "owner/model", "weights.safetensors"],
    lambda pol: make_get_report(pol, result_blobs=[]),
)
check(
    "A2: empty blob list refused by consumer",
    rc_a2_empty != 0 and "CONTENT_EVIDENCE_MISSING" in (doc_a2_empty.get("reason_codes") or []),
    (rc_a2_empty, doc_a2_empty),
)
rc_a2_obs, doc_a2_obs = run_model_case(
    ["hf", "download", "owner/model", "weights.safetensors"],
    blob_mutator(lambda bs: [{**bs[0], "observed_digest": "sha256:" + "4" * 64}]),
)
check(
    "A2: conflicting observed blob digest refused by consumer",
    rc_a2_obs != 0 and "CONTENT_OBSERVED_DIGEST_MISMATCH" in (doc_a2_obs.get("reason_codes") or []),
    (rc_a2_obs, doc_a2_obs),
)
rc_a2_missing, doc_a2_missing = run_model_case(
    ["hf", "download", "owner/model", "weights.safetensors"],
    lambda pol: make_get_report(
        pol,
        entries=("weights.safetensors", "other.bin"),
        result_blobs=[
            {
                "blob_id": "sha256:" + "5" * 64,
                "digest": "sha256:" + "5" * 64,
                "size": 1,
                "expected_digest": "sha256:" + "5" * 64,
                "verified": True,
                "observed_digest": "sha256:" + "5" * 64,
                "path_in_manifest": "weights.safetensors",
            }
        ],
    ),
)
check(
    "A2: missing required manifest blob refused",
    rc_a2_missing != 0 and "CONTENT_BLOB_MISSING" in (doc_a2_missing.get("reason_codes") or []),
    (rc_a2_missing, doc_a2_missing),
)
rc_a2_dup, doc_a2_dup = run_model_case(
    ["hf", "download", "owner/model", "weights.safetensors"],
    blob_mutator(lambda bs: [bs[0], {**bs[0]}]),
)
check(
    "A2: duplicate ambiguous blob path refused",
    rc_a2_dup != 0 and "CONTENT_BLOB_AMBIGUOUS" in (doc_a2_dup.get("reason_codes") or []),
    (rc_a2_dup, doc_a2_dup),
)
rc_a2_size, doc_a2_size = run_model_case(
    ["hf", "download", "owner/model", "weights.safetensors"],
    blob_mutator(lambda bs: [{**bs[0], "size": 2}]),
)
check(
    "A2: blob size mismatch refused",
    rc_a2_size != 0 and "CONTENT_SIZE_MISMATCH" in (doc_a2_size.get("reason_codes") or []),
    (rc_a2_size, doc_a2_size),
)
rc_a2_gap, doc_a2_gap = run_model_case(
    ["hf", "download", "owner/model", "weights.safetensors"],
    lambda pol: make_get_report(pol, result_gaps=[{"code": "observed_only"}]),
)
check(
    "A2: unresolved integrity gap refused",
    rc_a2_gap != 0 and "CONTENT_GAPS_UNRESOLVED" in (doc_a2_gap.get("reason_codes") or []),
    (rc_a2_gap, doc_a2_gap),
)
with tempfile.TemporaryDirectory() as td:
    td = Path(td)
    key_file = td / "key.hex"
    key_file.write_text(SEED.hex())
    pol_a2 = "sha256:" + "8" * 64
    d_unv = blob_mutator(lambda bs: [{**bs[0], "verified": False}])(pol_a2)
    rp = td / "unv.json"
    rp.write_text(json.dumps(d_unv))
    outp = td / "unv.receipt.json"
    rr = run_cli(
        "receipt",
        "issue",
        "--report",
        str(rp),
        "--key",
        str(key_file),
        "--out",
        str(outp),
        "--bundle",
        str(td / "unvb.json"),
    )
    check(
        "A2: receipt issuance rejects unverified blob",
        rr.returncode != 0 and not outp.exists() and "CONTENT_BLOB_UNVERIFIED" in (rr.stderr or ""),
        (rr.returncode, rr.stderr),
    )
    d_empty = make_get_report(pol_a2, result_blobs=[])
    rp2 = td / "empty.json"
    rp2.write_text(json.dumps(d_empty))
    outp2 = td / "empty.receipt.json"
    rr2 = run_cli(
        "receipt",
        "issue",
        "--report",
        str(rp2),
        "--key",
        str(key_file),
        "--out",
        str(outp2),
        "--bundle",
        str(td / "emptyb.json"),
    )
    check(
        "A2: receipt issuance rejects empty blob evidence",
        rr2.returncode != 0
        and not outp2.exists()
        and "CONTENT_EVIDENCE_MISSING" in (rr2.stderr or ""),
        (rr2.returncode, rr2.stderr),
    )
# dry-run preflight remains valid without payload blobs, but cannot issue a completed receipt
preflight = make_get_report(
    "sha256:" + "9" * 64,
    state="preflight",
    result_state="preflight",
    request_dry_run=True,
    result_blobs=[],
)
v_pre = cli.validate_get_result(
    preflight,
    expected_action="download",
    expected_policy="sha256:" + "9" * 64,
    expected_dry_run=True,
    expected_ecosystem="huggingface",
    expected_scheme="hf",
)
check(
    "A2: preflight dry-run report valid without blobs",
    v_pre.get("ok") is True and v_pre.get("content_valid") is True,
    v_pre,
)
with tempfile.TemporaryDirectory() as td:
    td = Path(td)
    key_file = td / "key.hex"
    key_file.write_text(SEED.hex())
    rp = td / "pre.json"
    rp.write_text(json.dumps(preflight))
    outp = td / "pre.receipt.json"
    rr = run_cli(
        "receipt",
        "issue",
        "--report",
        str(rp),
        "--key",
        str(key_file),
        "--out",
        str(outp),
        "--bundle",
        str(td / "preb.json"),
    )
    check(
        "A2: completed receipt cannot be issued from preflight report",
        rr.returncode != 0 and not outp.exists(),
        (rr.returncode, rr.stderr),
    )


# A3: contradictory typed identity in request/manifest targets and schemes
def mutate_request(fn):
    def builder(pol):
        d = make_get_report(pol)
        fn(d)
        return d

    return builder


rc_a3_target, doc_a3_target = run_model_case(
    ["hf", "download", "owner/model", "weights.safetensors"],
    mutate_request(lambda d: d["request"].__setitem__("target_id", "datasets/owner/model")),
)
check(
    "A3: request target dataset-prefixed on model refused",
    rc_a3_target != 0
    and (
        "REQUEST_REPO_TYPE_CONFLICT" in (doc_a3_target.get("reason_codes") or [])
        or "REQUEST_IDENTITY_MISMATCH" in (doc_a3_target.get("reason_codes") or [])
    ),
    (rc_a3_target, doc_a3_target),
)
rc_a3_scheme, doc_a3_scheme = run_model_case(
    ["hf", "download", "owner/model", "weights.safetensors"],
    mutate_request(lambda d: d["request"].__setitem__("scheme", "openface")),
)
check(
    "A3: request scheme changed HF to OpenFace refused",
    rc_a3_scheme != 0 and "REQUEST_SCHEME_MISMATCH" in (doc_a3_scheme.get("reason_codes") or []),
    (rc_a3_scheme, doc_a3_scheme),
)


def recompute_report_manifest(d):
    m = Manifest.from_dict(d["result"]["manifest"])
    subj = m.digest()
    d["identity"]["manifest_digest"] = subj
    d["identity"]["subject_digest"] = subj
    d["result"]["manifest_digest"] = subj
    d["decision"]["subject_digest"] = subj
    if isinstance(d.get("decisions"), dict) and isinstance(d["decisions"].get("download"), dict):
        d["decisions"]["download"]["subject_digest"] = subj


def manifest_target_conflict(d):
    d["result"]["manifest"]["target_id"] = "datasets/owner/model"
    recompute_report_manifest(d)


rc_a3_manifest, doc_a3_manifest = run_model_case(
    ["hf", "download", "owner/model", "weights.safetensors"],
    mutate_request(manifest_target_conflict),
)
check(
    "A3: manifest target dataset-prefixed on model refused",
    rc_a3_manifest != 0
    and "MANIFEST_REPO_TYPE_CONFLICT" in (doc_a3_manifest.get("reason_codes") or []),
    (rc_a3_manifest, doc_a3_manifest),
)

# A4: malformed nested evidence yields structured refusal, never an exception
malformed_cases = [
    (
        "request selection string",
        lambda d: d["request"].__setitem__("selection", "bad"),
        "REQUEST_SELECTION_INVALID",
    ),
    (
        "request paths string",
        lambda d: d["request"].__setitem__("paths", "bad"),
        "REQUEST_PATHS_INVALID",
    ),
    ("decisions string", lambda d: d.__setitem__("decisions", "bad"), "DECISIONS_INVALID"),
    (
        "decision table row string",
        lambda d: d.__setitem__("decision_table", ["bad"]),
        "DECISION_TABLE_MISMATCH",
    ),
    ("blobs string", lambda d: d["result"].__setitem__("blobs", "bad"), "CONTENT_EVIDENCE_INVALID"),
    (
        "missing checks string",
        lambda d: d["decision"].__setitem__("missing_checks", "bad"),
        "DECISION_MISSING_CHECKS_INVALID",
    ),
]
for label, mutate, expected_code in malformed_cases:
    try:
        rc_m, doc_m = run_model_case(
            ["hf", "download", "owner/model", "weights.safetensors"], mutate_request(mutate)
        )
        ok_m = (
            rc_m != 0
            and doc_m.get("executed") is False
            and expected_code in (doc_m.get("reason_codes") or [])
        )
        check(f"A4: malformed {label} refused with {expected_code}", ok_m, (rc_m, doc_m))
    except Exception as ex:
        check(f"A4: malformed {label} refused with {expected_code}", False, repr(ex))
with tempfile.TemporaryDirectory() as td:
    td = Path(td)
    key_file = td / "key.hex"
    key_file.write_text(SEED.hex())
    pol_a4 = "sha256:" + "a" * 64
    d_bad = make_get_report(pol_a4)
    d_bad["request"]["selection"] = "bad"
    rp = td / "bad.json"
    rp.write_text(json.dumps(d_bad))
    outp = td / "bad.receipt.json"
    try:
        rr = run_cli(
            "receipt",
            "issue",
            "--report",
            str(rp),
            "--key",
            str(key_file),
            "--out",
            str(outp),
            "--bundle",
            str(td / "badb.json"),
        )
        check(
            "A4: receipt issuance refuses malformed report without traceback",
            rr.returncode != 0
            and not outp.exists()
            and "REQUEST_SELECTION_INVALID" in (rr.stderr or "")
            and "Traceback" not in (rr.stderr or ""),
            (rr.returncode, rr.stderr),
        )
    except Exception as ex:
        check("A4: receipt issuance refuses malformed report without traceback", False, repr(ex))


# B1: provisional receipt artifact digest and mandatory fields must agree with acquired content
from repobeagle.contracts import Manifest as _Manifest
from repobeagle.contracts import ManifestEntry as _ManifestEntry
from repobeagle.contracts import acquired_content_digest
from repobeagle.model_sources import ModelFile as _ModelFile
from repobeagle.model_sources import ResolvedSnapshot as _ResolvedSnapshot
from repobeagle.transport import Response as _Response


def add_valid_provisional(d):
    res = d["result"]
    blobs = res["blobs"]
    res["provisional_receipt"] = {
        "schema": "receipt-provisional",
        "schema_version": 1,
        "origin": res["manifest"]["origin"],
        "resolved_revision": res["manifest"]["resolved_revision"],
        "manifest_digest": res["manifest_digest"],
        "artifact_digest": acquired_content_digest(blobs),
        "action": "download",
        "state": "verified",
        "blobs": [
            {"path": b["path_in_manifest"], "digest": b["digest"], "verified": b["verified"]}
            for b in blobs
        ],
    }
    return d


rc_b1_ok, doc_b1_ok = run_model_case(
    ["hf", "download", "owner/model", "weights.safetensors"],
    lambda pol: add_valid_provisional(make_get_report(pol)),
)
check(
    "B1: valid provisional receipt accepted",
    rc_b1_ok == 0 and doc_b1_ok.get("executed") is True,
    (rc_b1_ok, doc_b1_ok),
)


def prov_mut(fn):
    def builder(pol):
        d = add_valid_provisional(make_get_report(pol))
        fn(d["result"]["provisional_receipt"])
        return d

    return builder


rc_b1_dig, doc_b1_dig = run_model_case(
    ["hf", "download", "owner/model", "weights.safetensors"],
    prov_mut(lambda p: p.__setitem__("artifact_digest", "sha256:" + "0" * 64)),
)
check(
    "B1: wrong provisional artifact digest refused",
    rc_b1_dig != 0
    and "PROVISIONAL_ARTIFACT_DIGEST_MISMATCH" in (doc_b1_dig.get("reason_codes") or []),
    (rc_b1_dig, doc_b1_dig),
)
rc_b1_missing_dig, doc_b1_missing_dig = run_model_case(
    ["hf", "download", "owner/model", "weights.safetensors"],
    prov_mut(lambda p: p.pop("artifact_digest", None)),
)
check(
    "B1: missing provisional artifact digest refused",
    rc_b1_missing_dig != 0
    and "PROVISIONAL_ARTIFACT_DIGEST_MISSING" in (doc_b1_missing_dig.get("reason_codes") or []),
    (rc_b1_missing_dig, doc_b1_missing_dig),
)
rc_b1_missing_blobs, doc_b1_missing_blobs = run_model_case(
    ["hf", "download", "owner/model", "weights.safetensors"],
    prov_mut(lambda p: p.pop("blobs", None)),
)
check(
    "B1: missing provisional blob inventory refused",
    rc_b1_missing_blobs != 0
    and "PROVISIONAL_BLOBS_MISSING" in (doc_b1_missing_blobs.get("reason_codes") or []),
    (rc_b1_missing_blobs, doc_b1_missing_blobs),
)
rc_b1_schema, doc_b1_schema = run_model_case(
    ["hf", "download", "owner/model", "weights.safetensors"],
    prov_mut(lambda p: p.__setitem__("schema_version", 2)),
)
check(
    "B1: wrong provisional schema version refused",
    rc_b1_schema != 0
    and "PROVISIONAL_RECEIPT_MISMATCH" in (doc_b1_schema.get("reason_codes") or []),
    (rc_b1_schema, doc_b1_schema),
)
rc_b1_action, doc_b1_action = run_model_case(
    ["hf", "download", "owner/model", "weights.safetensors"],
    prov_mut(lambda p: p.__setitem__("action", "execute")),
)
check(
    "B1: conflicting provisional action refused",
    rc_b1_action != 0
    and "PROVISIONAL_RECEIPT_MISMATCH" in (doc_b1_action.get("reason_codes") or []),
    (rc_b1_action, doc_b1_action),
)
# genuine production stage_manifest provisional accepted
with tempfile.TemporaryDirectory() as td:
    td = Path(td)
    data = b"weights-bytes"
    store_b1 = Store(td / "state")
    m_b1 = _Manifest(
        origin="https://huggingface.co/owner/model",
        target_id="owner/model",
        requested_ref="r1",
        resolved_revision="r1",
        resolver="hf",
        resolver_version="1",
        platform={"repo_type": "model"},
        selection={"include": ["weights.safetensors"], "exclude": []},
        entries=[
            _ManifestEntry(
                path="weights.safetensors",
                digest=sha(data),
                size=len(data),
                verification_scope="full",
                digest_algorithm="sha256",
                origin="https://huggingface.co/owner/model",
                object_ref="https://cdn.example.test/weights.safetensors",
            )
        ],
    )
    req_b1 = AcquireRequest(
        scheme="hf",
        origin=m_b1.origin,
        target_id=m_b1.target_id,
        repo_type="model",
        ref="r1",
        paths=["weights.safetensors"],
        action="download",
        selection={"include": ["weights.safetensors"], "exclude": []},
    )

    class _T:
        def fetch(self, url, **kwargs):
            br = kwargs.get("byte_range")
            if br:
                start, end = br
                chunk = data[start : end + 1]
                return _Response(
                    206,
                    {"Content-Range": f"bytes {start}-{end}/{len(data)}"},
                    chunk,
                    url,
                    len(chunk),
                    content_range=(start, end, len(data)),
                )
            return _Response(200, {}, data, url, len(data))

    res_b1 = stage_manifest(m_b1, _T(), store_b1, req_b1)
    prod_report = {
        "schema": "get-result",
        "schema_version": 1,
        "state": res_b1.state,
        "requested_action": "download",
        "request": req_b1.to_dict(),
        "identity": {
            "origin": m_b1.origin,
            "target_id": m_b1.target_id,
            "repo_type": "model",
            "requested_ref": "r1",
            "resolved_revision": "r1",
            "manifest_digest": m_b1.digest(),
            "subject_digest": m_b1.digest(),
        },
        "result": res_b1.to_dict(),
        "decision": {
            "outcome": "ALLOW",
            "action": "download",
            "policy_digest": "sha256:" + "b" * 64,
            "enforcement": "enforced",
            "subject_digest": m_b1.digest(),
            "reason_codes": [],
            "missing_checks": [],
        },
    }
    v_b1 = cli.validate_get_result(
        prod_report,
        expected_action="download",
        expected_policy="sha256:" + "b" * 64,
        expected_ecosystem="huggingface",
        expected_scheme="hf",
    )
    check("B1: genuine production provisional receipt accepted", v_b1.get("ok") is True, v_b1)
with tempfile.TemporaryDirectory() as td:
    td = Path(td)
    key_file = td / "key.hex"
    key_file.write_text(SEED.hex())
    d_bad = prov_mut(lambda p: p.__setitem__("artifact_digest", "sha256:" + "0" * 64))(
        "sha256:" + "c" * 64
    )
    rp = td / "b1.json"
    rp.write_text(json.dumps(d_bad))
    outp = td / "b1.receipt.json"
    rr = run_cli(
        "receipt",
        "issue",
        "--report",
        str(rp),
        "--key",
        str(key_file),
        "--out",
        str(outp),
        "--bundle",
        str(td / "b1b.json"),
    )
    check(
        "B1: receipt issuance rejects wrong provisional artifact digest",
        rr.returncode != 0
        and not outp.exists()
        and "PROVISIONAL_ARTIFACT_DIGEST_MISMATCH" in (rr.stderr or ""),
        (rr.returncode, rr.stderr),
    )


# B2: exclusions are enforced and must agree between request and manifest
def exclusion_builder(entries, exclude, request_exclude=None, manifest_exclude=None):
    def builder(pol):
        d = make_get_report(pol, entries=entries, selection=list(entries))
        req_ex = exclude if request_exclude is None else request_exclude
        man_ex = exclude if manifest_exclude is None else manifest_exclude
        d["request"]["selection"]["exclude"] = list(req_ex)
        d["result"]["manifest"]["selection"]["exclude"] = list(man_ex)
        recompute_report_manifest(d)
        return d

    return builder


rc_b2_exact, doc_b2_exact = run_model_case(
    ["hf", "download", "owner/model", "weights.safetensors", "model.safetensors"],
    exclusion_builder(("weights.safetensors", "model.safetensors"), ["model.safetensors"]),
)
check(
    "B2: exact exclusion still present in acquired entries refused",
    rc_b2_exact != 0 and "SELECTION_MISMATCH" in (doc_b2_exact.get("reason_codes") or []),
    (rc_b2_exact, doc_b2_exact),
)
rc_b2_glob, doc_b2_glob = run_model_case(
    ["hf", "download", "owner/model", "weights.safetensors", "tokenizer.json"],
    exclusion_builder(("weights.safetensors", "tokenizer.json"), ["*.json"]),
)
check(
    "B2: glob exclusion still present in acquired entries refused",
    rc_b2_glob != 0 and "SELECTION_MISMATCH" in (doc_b2_glob.get("reason_codes") or []),
    (rc_b2_glob, doc_b2_glob),
)
rc_b2_dir, doc_b2_dir = run_model_case(
    ["hf", "download", "owner/model", "weights.safetensors", "sub/a.bin"],
    exclusion_builder(("weights.safetensors", "sub/a.bin"), ["sub/"]),
)
check(
    "B2: directory exclusion still present in acquired entries refused",
    rc_b2_dir != 0 and "SELECTION_MISMATCH" in (doc_b2_dir.get("reason_codes") or []),
    (rc_b2_dir, doc_b2_dir),
)
rc_b2_overlap, doc_b2_overlap = run_model_case(
    ["hf", "download", "owner/model", "weights.safetensors"],
    exclusion_builder(("weights.safetensors",), ["weights.safetensors"]),
)
check(
    "B2: overlapping include/exclude refusing acquired entry",
    rc_b2_overlap != 0 and "SELECTION_MISMATCH" in (doc_b2_overlap.get("reason_codes") or []),
    (rc_b2_overlap, doc_b2_overlap),
)
rc_b2_conflict, doc_b2_conflict = run_model_case(
    ["hf", "download", "owner/model", "weights.safetensors", "model.safetensors"],
    exclusion_builder(
        ("weights.safetensors", "model.safetensors"),
        ["model.safetensors"],
        request_exclude=["model.safetensors"],
        manifest_exclude=[],
    ),
)
check(
    "B2: conflicting request/manifest exclusion metadata refused",
    rc_b2_conflict != 0
    and "MANIFEST_SELECTION_MISMATCH" in (doc_b2_conflict.get("reason_codes") or []),
    (rc_b2_conflict, doc_b2_conflict),
)


# positive: excluded file is absent from manifest entries, request paths still list it
def positive_exclusion(pol):
    d = make_get_report(
        pol,
        entries=("weights.safetensors",),
        selection=["weights.safetensors", "model.safetensors"],
    )
    d["request"]["paths"] = ["model.safetensors", "weights.safetensors"]
    d["request"]["selection"]["include"] = ["model.safetensors", "weights.safetensors"]
    d["request"]["selection"]["exclude"] = ["model.safetensors"]
    d["result"]["manifest"]["selection"]["include"] = ["model.safetensors", "weights.safetensors"]
    d["result"]["manifest"]["selection"]["exclude"] = ["model.safetensors"]
    recompute_report_manifest(d)
    return d


rc_b2_pos, doc_b2_pos = run_model_case(
    ["hf", "download", "owner/model", "model.safetensors", "weights.safetensors"],
    positive_exclusion,
)
check(
    "B2: valid exclusion with excluded entry absent accepted",
    rc_b2_pos == 0 and doc_b2_pos.get("executed") is True,
    (rc_b2_pos, doc_b2_pos),
)

# B3: completed blob identifiers are required and canonical
rc_b3_missing, doc_b3_missing = run_model_case(
    ["hf", "download", "owner/model", "weights.safetensors"],
    blob_mutator(lambda bs: [{k: v for k, v in bs[0].items() if k != "blob_id"}]),
)
check(
    "B3: missing blob_id refused",
    rc_b3_missing != 0 and "CONTENT_BLOB_ID_MISSING" in (doc_b3_missing.get("reason_codes") or []),
    (rc_b3_missing, doc_b3_missing),
)
rc_b3_invalid, doc_b3_invalid = run_model_case(
    ["hf", "download", "owner/model", "weights.safetensors"],
    blob_mutator(lambda bs: [{**bs[0], "blob_id": "bad"}]),
)
check(
    "B3: invalid blob_id format refused",
    rc_b3_invalid != 0 and "CONTENT_BLOB_ID_INVALID" in (doc_b3_invalid.get("reason_codes") or []),
    (rc_b3_invalid, doc_b3_invalid),
)
rc_b3_conflict, doc_b3_conflict = run_model_case(
    ["hf", "download", "owner/model", "weights.safetensors"],
    blob_mutator(lambda bs: [{**bs[0], "blob_id": "sha256:" + "0" * 64}]),
)
check(
    "B3: conflicting blob_id refused",
    rc_b3_conflict != 0
    and "CONTENT_BLOB_ID_MISMATCH" in (doc_b3_conflict.get("reason_codes") or []),
    (rc_b3_conflict, doc_b3_conflict),
)


def dedup_blobs(pol):
    d = make_get_report(pol, entries=("a.bin", "b.bin"))
    d["result"]["blobs"] = [
        {**d["result"]["blobs"][0], "path_in_manifest": "a.bin"},
        {**d["result"]["blobs"][0], "path_in_manifest": "b.bin"},
    ]
    return d


rc_b3_dedup, doc_b3_dedup = run_model_case(
    ["hf", "download", "owner/model", "a.bin", "b.bin"], dedup_blobs
)
check(
    "B3: content dedup across distinct paths allowed",
    rc_b3_dedup == 0 and doc_b3_dedup.get("executed") is True,
    (rc_b3_dedup, doc_b3_dedup),
)


# B4: malformed URL and reason codes never crash either consumer
def malformed_origin(pol):
    return make_get_report(pol, origin="https://[::1", target_id="owner/model")


try:
    rc_b4_origin, doc_b4_origin = run_model_case(
        ["hf", "download", "owner/model", "weights.safetensors"], malformed_origin
    )
    check(
        "B4: malformed origin URL refused without traceback",
        rc_b4_origin != 0
        and doc_b4_origin.get("executed") is False
        and any(
            "IDENTITY" in r or "ORIGIN" in r for r in (doc_b4_origin.get("reason_codes") or [])
        ),
        (rc_b4_origin, doc_b4_origin),
    )
except Exception as ex:
    check("B4: malformed origin URL refused without traceback", False, repr(ex))


def malformed_reasons(pol):
    d = make_get_report(pol)
    d["decision"]["reason_codes"] = 5
    return d


try:
    rc_b4_reasons, doc_b4_reasons = run_model_case(
        ["hf", "download", "owner/model", "weights.safetensors"], malformed_reasons
    )
    check(
        "B4: malformed decision reason_codes refused without TypeError",
        rc_b4_reasons != 0
        and doc_b4_reasons.get("executed") is False
        and "DECISION_REASON_CODES_INVALID" in (doc_b4_reasons.get("reason_codes") or []),
        (rc_b4_reasons, doc_b4_reasons),
    )
except Exception as ex:
    check("B4: malformed decision reason_codes refused without TypeError", False, repr(ex))
try:
    rc_b4_elems, doc_b4_elems = run_model_case(
        ["hf", "download", "owner/model", "weights.safetensors"],
        lambda pol: {
            **make_get_report(pol),
            "decision": {**make_get_report(pol)["decision"], "reason_codes": [1]},
        },
    )
    check(
        "B4: non-string reason code element refused",
        rc_b4_elems != 0
        and "DECISION_REASON_CODES_INVALID" in (doc_b4_elems.get("reason_codes") or []),
        (rc_b4_elems, doc_b4_elems),
    )
except Exception as ex:
    check("B4: non-string reason code element refused", False, repr(ex))
with tempfile.TemporaryDirectory() as td:
    td = Path(td)
    key_file = td / "key.hex"
    key_file.write_text(SEED.hex())
    for label, builder in (("origin", malformed_origin), ("reasons", malformed_reasons)):
        d = builder("sha256:" + "d" * 64)
        rp = td / f"{label}.json"
        rp.write_text(json.dumps(d))
        outp = td / f"{label}.receipt.json"
        try:
            rr = run_cli(
                "receipt",
                "issue",
                "--report",
                str(rp),
                "--key",
                str(key_file),
                "--out",
                str(outp),
                "--bundle",
                str(td / f"{label}b.json"),
            )
            check(
                f"B4: receipt issuance malformed {label} refuses without traceback",
                rr.returncode != 0 and not outp.exists() and "Traceback" not in (rr.stderr or ""),
                (rr.returncode, rr.stderr),
            )
        except Exception as ex:
            check(
                f"B4: receipt issuance malformed {label} refuses without traceback", False, repr(ex)
            )

# B5: production staged retrieval preserves provenance and issues an authorized receipt
with tempfile.TemporaryDirectory() as td:
    td = Path(td)
    state_home = td / "state"
    old_state = os.environ.get("BEAGLE_STATE_HOME")
    old_xdg = os.environ.get("XDG_CONFIG_HOME")
    os.environ["BEAGLE_STATE_HOME"] = str(state_home)
    os.environ["XDG_CONFIG_HOME"] = str(td / "config")
    b5_data = b'{"model_type":"llama"}'
    b5_files = {"model.safetensors": b5_data}
    commit_b5 = "e" * 40

    class _B5Provider:
        def __init__(self, transport=None):
            self.transport = self

        def resolve(self, ref, budget=None):
            return _ResolvedSnapshot(
                ref=ref,
                commit=commit_b5,
                files=[
                    _ModelFile(
                        path=p, size=len(b), digest=sha(b), identity_kind="lfs-sha256", lfs=True
                    )
                    for p, b in sorted(b5_files.items())
                ],
                catalog_identity=commit_b5,
                provider="hf",
            )

        def file_url(self, snap, f):
            return f"https://cdn.example.test/{snap.commit}/{f.path}"

        def fetch(self, url, **kwargs):
            path = url.rsplit("/", 1)[-1]
            data = b5_files[path]
            br = kwargs.get("byte_range")
            if br:
                start, end = br
                chunk = data[start : end + 1]
                return _Response(
                    206,
                    {"Content-Range": f"bytes {start}-{end}/{len(data)}"},
                    chunk,
                    url,
                    len(chunk),
                    content_range=(start, end, len(data)),
                )
            return _Response(200, {}, data, url, len(data))

    orig_hf = cli.HFProvider
    cli.HFProvider = _B5Provider
    try:
        parser_b5 = cli.build_parser()
        report1 = td / "get1.json"
        a1 = parser_b5.parse_args(
            [
                "get",
                "hf://owner/model",
                "--revision",
                "main",
                "--select",
                "model.safetensors",
                "--json",
                str(report1),
            ]
        )
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            rc1 = cli.cmd_get(a1)
        doc1 = json.loads(report1.read_text()) if report1.exists() else {}
        job = doc1.get("storage_id")
        report2 = td / "get2.json"
        a2 = parser_b5.parse_args(["get", "--from-id", str(job), "--json", str(report2)])
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            rc2 = cli.cmd_get(a2)
        doc2 = json.loads(report2.read_text()) if report2.exists() else {}
        check(
            "B5: staged retrieval succeeds and preserves provenance",
            rc1 == 0
            and rc2 == 0
            and doc2.get("request", {}).get("scheme") == "hf"
            and doc2.get("request", {}).get("retrieval_mode") == "staged"
            and doc2.get("request", {}).get("repo_type") == "model"
            and doc2.get("request", {}).get("paths") == ["model.safetensors"],
            (rc1, rc2, doc2.get("request"), doc1),
        )
        key_file = td / "key.hex"
        key_file.write_text(SEED.hex())
        trust_file = td / "trust.json"
        trust_file.write_text(
            json.dumps(
                {
                    "schema": "repobeagle-receipt-trust",
                    "schema_version": 1,
                    "keys": [
                        {
                            "key_id": signer.key_id,
                            "public_key": signer.public_key.hex(),
                            "status": "active",
                        }
                    ],
                }
            )
        )
        outp = td / "staged.receipt.json"
        bundlep = td / "staged.bundle.json"
        vp = td / "staged.verify.json"
        rr = run_cli(
            "receipt",
            "issue",
            "--report",
            str(report2),
            "--key",
            str(key_file),
            "--out",
            str(outp),
            "--bundle",
            str(bundlep),
        )
        rv = (
            run_cli(
                "receipt",
                "verify",
                str(outp),
                "--bundle",
                str(bundlep),
                "--trust",
                str(trust_file),
                "--offline",
                "--now",
                str(time.time() + 60),
                "--json",
                str(vp),
            )
            if outp.exists()
            else subprocess.CompletedProcess([], 1, "", "no receipt")
        )
        vdoc = json.loads(vp.read_text()) if vp.exists() else {}
        check(
            "B5: staged acquisition report issues and authorizes offline receipt",
            rr.returncode == 0 and rv.returncode == 0 and vdoc.get("authorized") is True,
            (rr.returncode, rr.stderr, rv.returncode, rv.stderr, vdoc),
        )
    finally:
        cli.HFProvider = orig_hf
        if old_state is None:
            os.environ.pop("BEAGLE_STATE_HOME", None)
        else:
            os.environ["BEAGLE_STATE_HOME"] = old_state
        if old_xdg is None:
            os.environ.pop("XDG_CONFIG_HOME", None)
        else:
            os.environ["XDG_CONFIG_HOME"] = old_xdg


# C1-C4: staged integrity, operational flags, selection completeness and absent refs
def safetensors_fixture():
    header = {"t0": {"dtype": "F32", "shape": [1], "data_offsets": [0, 4]}}
    raw = json.dumps(header).encode()
    return len(raw).to_bytes(8, "little") + raw + b"\x00" * 4


def staged_env(td, files, commit="f" * 40, provider_name="hf", git_paths=()):
    state_home = td / "state"
    old_state = os.environ.get("BEAGLE_STATE_HOME")
    old_xdg = os.environ.get("XDG_CONFIG_HOME")
    old_xdg_state = os.environ.get("XDG_STATE_HOME")
    os.environ["BEAGLE_STATE_HOME"] = str(state_home)
    os.environ["XDG_CONFIG_HOME"] = str(td / "config")
    os.environ["XDG_STATE_HOME"] = str(td / "xdgstate")

    class _P:
        def __init__(self, transport=None):
            self.transport = self

        def resolve(self, ref, budget=None):
            return _ResolvedSnapshot(
                ref=ref,
                commit=commit,
                files=[
                    _ModelFile(
                        path=p,
                        size=len(b),
                        digest="git-sha1:"
                        + hashlib.sha1(f"blob {len(b)}\0".encode() + b).hexdigest(),
                        identity_kind="git-object",
                        lfs=False,
                    )
                    if p in git_paths
                    else _ModelFile(
                        path=p, size=len(b), digest=sha(b), identity_kind="lfs-sha256", lfs=True
                    )
                    for p, b in sorted(files.items())
                ],
                catalog_identity=commit,
                provider=provider_name,
            )

        def file_url(self, snap, f):
            return f"https://cdn.example.test/{snap.commit}/{f.path}"

        def fetch(self, url, **kwargs):
            path = url.rsplit("/", 1)[-1]
            data = files[path]
            br = kwargs.get("byte_range")
            if br:
                start, end = br
                chunk = data[start : end + 1]
                return _Response(
                    206,
                    {"Content-Range": f"bytes {start}-{end}/{len(data)}"},
                    chunk,
                    url,
                    len(chunk),
                    content_range=(start, end, len(data)),
                )
            return _Response(200, {}, data, url, len(data))

    orig_hf = cli.HFProvider
    cli.HFProvider = _P

    def run_args(args):
        out = td / f"out-{time.time_ns()}.json"
        argv = [a if a != "@JSON" else str(out) for a in args]
        parser = cli.build_parser()
        a = parser.parse_args(["get", *argv])
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            rc = cli.cmd_get(a)
        doc = json.loads(out.read_text()) if out.exists() else {}
        return rc, doc, out

    def restore():
        cli.HFProvider = orig_hf
        if old_state is None:
            os.environ.pop("BEAGLE_STATE_HOME", None)
        else:
            os.environ["BEAGLE_STATE_HOME"] = old_state
        if old_xdg is None:
            os.environ.pop("XDG_CONFIG_HOME", None)
        else:
            os.environ["XDG_CONFIG_HOME"] = old_xdg
        if old_xdg_state is None:
            os.environ.pop("XDG_STATE_HOME", None)
        else:
            os.environ["XDG_STATE_HOME"] = old_xdg_state

    return state_home, run_args, restore


def blob_path_for(state_home, data):
    d = sha(data)
    hexpart = d.split(":", 1)[1]
    return state_home / "blobs" / "sha256" / hexpart[:2] / hexpart


def receipt_issue_verify(td, report_path):
    key_file = td / "key.hex"
    key_file.write_text(SEED.hex())
    trust_file = td / "trust.json"
    trust_file.write_text(
        json.dumps(
            {
                "schema": "repobeagle-receipt-trust",
                "schema_version": 1,
                "keys": [
                    {
                        "key_id": signer.key_id,
                        "public_key": signer.public_key.hex(),
                        "status": "active",
                    }
                ],
            }
        )
    )
    outp = td / f"r-{time.time_ns()}.receipt.json"
    bundlep = td / f"r-{time.time_ns()}.bundle.json"
    vp = td / f"r-{time.time_ns()}.verify.json"
    rr = run_cli(
        "receipt",
        "issue",
        "--report",
        str(report_path),
        "--key",
        str(key_file),
        "--out",
        str(outp),
        "--bundle",
        str(bundlep),
    )
    if rr.returncode != 0 or not outp.exists():
        return rr, None, {}
    rv = run_cli(
        "receipt",
        "verify",
        str(outp),
        "--bundle",
        str(bundlep),
        "--trust",
        str(trust_file),
        "--offline",
        "--now",
        str(time.time() + 60),
        "--json",
        str(vp),
    )
    vdoc = json.loads(vp.read_text()) if vp.exists() else {}
    return rr, rv, vdoc


def git_inventory_report(policy, scenario):
    paths = ["a.bin", "b.bin"]
    doc = make_get_report(policy, entries=paths, selection=paths, resolved="a" * 40)
    result = doc["result"]
    for i, (entry, blob) in enumerate(
        zip(result["manifest"]["entries"], result["blobs"], strict=True)
    ):
        git_data = b"y" if i and scenario in ("different_git", "case_variant") else b"x"
        raw_data = b"y" if i and scenario == "different_storage" else b"x"
        oid = "git-sha1:" + hashlib.sha1(b"blob 1\0" + git_data, usedforsecurity=False).hexdigest()
        digest = sha(raw_data)
        if i and scenario == "case_variant":
            digest = "sha256:" + digest[7:].upper()
        entry.update(digest=oid, digest_algorithm="git-sha1")
        blob.update(expected_digest=oid, observed_digest=oid, digest=digest, blob_id=digest)
    recompute_report_manifest(doc)
    return add_valid_provisional(doc)


for git_case in ("different_git", "different_storage", "case_variant", "dedup"):
    rc, run_doc = run_model_case(
        ["hf", "download", "owner/model", "a.bin", "b.bin"],
        lambda policy, case=git_case: git_inventory_report(policy, case),
    )
    with tempfile.TemporaryDirectory() as tmp:
        td = Path(tmp)
        report = td / "git.json"
        report.write_text(json.dumps(git_inventory_report(PolicyContext().digest, git_case)))
        issued, _, verified = receipt_issue_verify(td, report)
        if git_case == "dedup":
            check(
                "Git dedup accepted by consumer",
                rc == 0 and run_doc.get("executed") is True,
                run_doc,
            )
            check(
                "Git dedup receipt authorized offline",
                issued.returncode == 0 and verified.get("authorized") is True,
                (issued.stderr, verified),
            )
        else:
            reason = "CONTENT_GIT_IDENTITY_CONFLICT"
            check(
                f"Git {git_case} refused by consumer",
                rc != 0
                and run_doc.get("executed") is False
                and reason in run_doc.get("reason_codes", []),
                run_doc,
            )
            check(
                f"Git {git_case} refused by receipt issuer",
                issued.returncode != 0
                and reason in issued.stderr
                and not list(td.glob("*.receipt.json")),
                issued.stderr,
            )

# C1: modified/missing/symlinked stored blobs are re-verified before fresh staged decisions
c1_files = {
    "config.json": b'{"model_type":"llama"}',
    "tokenizer.json": b'{"version":"1.0"}',
    "model.safetensors": safetensors_fixture(),
}
for scenario in ("same_size", "size_changed", "missing", "symlink", "multifile"):
    with tempfile.TemporaryDirectory() as td:
        td = Path(td)
        files = dict(c1_files)
        if scenario == "multifile":
            files["extra.safetensors"] = b"other-weights"
        state_home, run_args, restore = staged_env(td, files, commit="1" * 40)
        try:
            rc1, doc1, rep1 = run_args(
                ["hf://owner/model", "--revision", "main", "--json", "@JSON"]
            )
            job = doc1.get("storage_id")
            target_data = files["model.safetensors"]
            bp = blob_path_for(state_home, target_data)
            if scenario == "same_size":
                bp.write_bytes(target_data[:-1] + bytes([target_data[-1] ^ 0x01]))
            elif scenario == "size_changed":
                bp.write_bytes(target_data + b"x")
            elif scenario == "missing":
                bp.unlink()
            elif scenario == "symlink":
                other = td / "other.bin"
                other.write_bytes(target_data)
                bp.unlink()
                bp.symlink_to(other)
            elif scenario == "multifile":
                bp.write_bytes(target_data[:-1] + bytes([target_data[-1] ^ 0x01]))
            rc2, doc2, rep2 = run_args(["--from-id", str(job), "--json", "@JSON"])
            gaps_codes = [
                g.get("code")
                for g in ((doc2.get("result") or {}).get("gaps") or [])
                if isinstance(g, dict)
            ]
            check(
                f"C1: staged {scenario} modified artifact refused with integrity evidence",
                rc1 == 0
                and rc2 != 0
                and doc2.get("state") != "verified"
                and "INTEGRITY_MISMATCH" in gaps_codes
                and (doc2.get("decision") or {}).get("outcome") != "ALLOW",
                (rc1, rc2, doc2.get("state"), gaps_codes, doc2.get("decision")),
            )
            rr, _, _ = receipt_issue_verify(td, rep2)
            check(
                f"C1: staged {scenario} modified artifact never issues receipt",
                rr.returncode != 0,
                (rr.returncode, rr.stderr),
            )
            if scenario in ("same_size", "missing"):
                dest = td / "dest"
                rc3, doc3, rep3 = run_args(
                    [
                        "--from-id",
                        str(job),
                        "--action",
                        "load",
                        "--loader",
                        "safetensors",
                        "--offline",
                        "--dest",
                        str(dest),
                        "--json",
                        "@JSON",
                    ]
                )
                check(
                    f"C1: staged {scenario} modified artifact offline load refused and not promoted",
                    rc3 != 0 and not dest.exists() and doc3.get("state") != "verified",
                    (rc3, doc3.get("state"), list(dest.glob("*")) if dest.exists() else []),
                )
        finally:
            restore()
# unchanged staged control
with tempfile.TemporaryDirectory() as td:
    td = Path(td)
    state_home, run_args, restore = staged_env(td, c1_files, commit="2" * 40)
    try:
        rc1, doc1, rep1 = run_args(["hf://owner/model", "--revision", "main", "--json", "@JSON"])
        job = doc1.get("storage_id")
        rc2, doc2, rep2 = run_args(["--from-id", str(job), "--json", "@JSON"])
        check(
            "C1: unchanged staged artifact remains ALLOW",
            rc1 == 0
            and rc2 == 0
            and doc2.get("state") == "verified"
            and (doc2.get("decision") or {}).get("outcome") == "ALLOW",
            (rc1, rc2, doc2.get("state"), doc2.get("decision")),
        )
    finally:
        restore()

# C2: staged dry-run/offline flags are preserved and dry-run reports never authorize receipts
with tempfile.TemporaryDirectory() as td:
    td = Path(td)
    state_home, run_args, restore = staged_env(td, c1_files, commit="3" * 40)
    try:
        rc1, doc1, rep1 = run_args(["hf://owner/model", "--revision", "main", "--json", "@JSON"])
        job = doc1.get("storage_id")
        for label, extra in (
            ("download", ["--dry-run"]),
            ("load", ["--action", "load", "--loader", "safetensors", "--dry-run"]),
            ("offline_retrieval", ["--offline"]),
            ("offline_load", ["--action", "load", "--loader", "safetensors", "--offline"]),
            ("dry_offline", ["--dry-run", "--offline"]),
        ):
            rc, doc, rep = run_args(["--from-id", str(job), *extra, "--json", "@JSON"])
            req = doc.get("request") or {}
            if "--dry-run" in extra:
                check(
                    f"C2: staged {label} serializes dry_run and offline flags",
                    req.get("dry_run") is True and req.get("offline") == ("--offline" in extra),
                    (rc, req, doc.get("state")),
                )
                rr, _, _ = receipt_issue_verify(td, rep)
                check(
                    f"C2: staged {label} dry-run report cannot issue receipt",
                    rr.returncode != 0,
                    (rr.returncode, rr.stderr),
                )
            elif label == "offline_retrieval":
                check(
                    "C2: staged offline retrieval serializes offline flag",
                    req.get("offline") is True
                    and req.get("dry_run") is False
                    and rc == 0
                    and doc.get("state") == "verified",
                    (rc, req, doc.get("state")),
                )
            else:
                check(
                    "C2: staged offline load serializes offline flag",
                    req.get("offline") is True
                    and req.get("dry_run") is False
                    and rc == 0
                    and doc.get("state") == "verified",
                    (rc, req, doc.get("state")),
                )
    finally:
        restore()

# C3: requested selection completeness is enforced by producer and validator
with tempfile.TemporaryDirectory() as td:
    td = Path(td)
    state_home, run_args, restore = staged_env(td, c1_files, commit="4" * 40)
    try:
        rc_missing, doc_missing, rep_missing = run_args(
            [
                "hf://owner/model",
                "--revision",
                "main",
                "--select",
                "model.safetensors",
                "--select",
                "missing.safetensors",
                "--json",
                "@JSON",
            ]
        )
        gaps = [
            g.get("code")
            for g in ((doc_missing.get("result") or {}).get("gaps") or [])
            if isinstance(g, dict)
        ]
        check(
            "C3: production acquisition with missing explicit file refused",
            rc_missing != 0
            and doc_missing.get("state") != "verified"
            and "REQUESTED_FILE_MISSING" in gaps
            and (doc_missing.get("decision") or {}).get("outcome") != "ALLOW",
            (rc_missing, doc_missing.get("state"), gaps, doc_missing.get("decision")),
        )
        check(
            "C3: missing explicit file reason persisted in decision codes",
            "REQUESTED_FILE_MISSING"
            in ((doc_missing.get("decision") or {}).get("reason_codes") or []),
            (doc_missing.get("decision") or {}).get("reason_codes"),
        )
        rr, _, _ = receipt_issue_verify(td, rep_missing)
        check(
            "C3: missing explicit file report cannot issue receipt",
            rr.returncode != 0,
            (rr.returncode, rr.stderr),
        )
        rc_glob, doc_glob, rep_glob = run_args(
            [
                "hf://owner/model",
                "--revision",
                "main",
                "--select",
                "model.safetensors",
                "--select",
                "*.nomatch",
                "--json",
                "@JSON",
            ]
        )
        gaps_g = [
            g.get("code")
            for g in ((doc_glob.get("result") or {}).get("gaps") or [])
            if isinstance(g, dict)
        ]
        check(
            "C3: production acquisition with unmatched glob refused",
            rc_glob != 0
            and "SELECTION_PATTERN_UNMATCHED" in gaps_g
            and (doc_glob.get("decision") or {}).get("outcome") != "ALLOW",
            (rc_glob, doc_glob.get("state"), gaps_g, doc_glob.get("decision")),
        )
        rc_dir, doc_dir, _ = run_args(
            [
                "hf://owner/model",
                "--revision",
                "main",
                "--select",
                "model.safetensors",
                "--select",
                "nope/",
                "--json",
                "@JSON",
            ]
        )
        gaps_d = [
            g.get("code")
            for g in ((doc_dir.get("result") or {}).get("gaps") or [])
            if isinstance(g, dict)
        ]
        check(
            "C3: production acquisition with unmatched directory selection refused",
            rc_dir != 0
            and "SELECTION_PATTERN_UNMATCHED" in gaps_d
            and (doc_dir.get("decision") or {}).get("outcome") != "ALLOW",
            (rc_dir, doc_dir.get("state"), gaps_d),
        )
        rc_pos, doc_pos, _ = run_args(
            [
                "hf://owner/model",
                "--revision",
                "main",
                "--select",
                "*.safetensors",
                "--json",
                "@JSON",
            ]
        )
        check(
            "C3: production acquisition with matched glob accepted",
            rc_pos == 0
            and doc_pos.get("state") == "verified"
            and (doc_pos.get("decision") or {}).get("outcome") == "ALLOW",
            (rc_pos, doc_pos.get("state"), doc_pos.get("decision")),
        )
    finally:
        restore()


def incomplete_selection(pol):
    d = make_get_report(
        pol,
        entries=("weights.safetensors",),
        selection=["weights.safetensors", "missing.safetensors"],
    )
    return d


rc_c3_syn, doc_c3_syn = run_model_case(
    ["hf", "download", "owner/model", "weights.safetensors", "missing.safetensors"],
    incomplete_selection,
)
check(
    "C3: validator refuses incomplete synthetic selection",
    rc_c3_syn != 0 and "REQUESTED_FILE_MISSING" in (doc_c3_syn.get("reason_codes") or []),
    (rc_c3_syn, doc_c3_syn),
)
with tempfile.TemporaryDirectory() as td:
    td = Path(td)
    d = incomplete_selection("sha256:" + "e" * 64)
    rp = td / "c3.json"
    rp.write_text(json.dumps(d))
    rr, _, _ = receipt_issue_verify(td, rp)
    check(
        "C3: receipt issuance refuses incomplete selection",
        rr.returncode != 0 and "REQUESTED_FILE_MISSING" in (rr.stderr or ""),
        (rr.returncode, rr.stderr),
    )

# C4: staged acquisitions without explicit revision preserve requested_ref=None
with tempfile.TemporaryDirectory() as td:
    td = Path(td)
    state_home, run_args, restore = staged_env(td, c1_files, commit="5" * 40)
    try:
        rc1, doc1, rep1 = run_args(["hf://owner/model", "--json", "@JSON"])
        job = doc1.get("storage_id")
        rc2, doc2, rep2 = run_args(["--from-id", str(job), "--json", "@JSON"])
        req2 = doc2.get("request") or {}
        ident2 = doc2.get("identity") or {}
        check(
            "C4: staged acquisition without revision preserves absent requested ref",
            rc1 == 0
            and rc2 == 0
            and req2.get("ref") is None
            and ident2.get("requested_ref") is None
            and ident2.get("resolved_revision") == "5" * 40,
            (rc1, rc2, req2, ident2),
        )
        rr, rv, vdoc = receipt_issue_verify(td, rep2)
        check(
            "C4: staged no-revision report issues and authorizes receipt",
            rr.returncode == 0
            and rv is not None
            and rv.returncode == 0
            and vdoc.get("authorized") is True,
            (
                rr.returncode,
                rr.stderr,
                rv.returncode if rv else None,
                rv.stderr if rv else None,
                vdoc,
            ),
        )
        rc3, doc3, rep3 = run_args(
            [
                "--from-id",
                str(job),
                "--action",
                "load",
                "--loader",
                "safetensors",
                "--offline",
                "--json",
                "@JSON",
            ]
        )
        rr3, rv3, vdoc3 = receipt_issue_verify(td, rep3)
        check(
            "C4: staged no-revision offline load report authorizes receipt",
            rc3 == 0
            and (doc3.get("decision") or {}).get("outcome") == "ALLOW"
            and rr3.returncode == 0
            and rv3 is not None
            and rv3.returncode == 0
            and vdoc3.get("authorized") is True,
            (rc3, doc3.get("decision"), rr3.returncode, rr3.stderr, vdoc3),
        )
    finally:
        restore()


# D1: dry runs never mutate inventory; registration preserves existing restrictions
with tempfile.TemporaryDirectory() as td:
    td = Path(td)
    state_home, run_args, restore = staged_env(td, c1_files, commit="6" * 40)
    try:
        inv_path = td / "xdgstate" / "repobeagle" / "inventory.sqlite3"
        rc_dry0, doc_dry0, rep_dry0 = run_args(
            [
                "hf://owner/model",
                "--revision",
                "main",
                "--dry-run",
                "--inventory",
                "--json",
                "@JSON",
            ]
        )
        has_reg = inv_path.exists() and len(invmod.LocalInventory(inv_path).list_artifacts()) > 0
        check(
            "D1: dry run with empty inventory creates no authoritative registration",
            rc_dry0 == 0 and doc_dry0.get("state") == "preflight" and not has_reg,
            (rc_dry0, doc_dry0.get("state"), inv_path.exists()),
        )
        rc1, doc1, rep1 = run_args(
            ["hf://owner/model", "--revision", "main", "--inventory", "--json", "@JSON"]
        )
        job = doc1.get("storage_id")
        inv = invmod.LocalInventory(inv_path)
        arts = inv.list_artifacts()
        art_id = int(arts[0]["id"]) if arts else None
        check(
            "D1: verified acquisition with inventory registers artifact",
            rc1 == 0 and art_id is not None and inv.show(art_id)["current_action"] == "ALLOW",
            (rc1, arts),
        )
        for action in ("BLOCK", "REVIEW", "INSUFFICIENT"):
            before = inv.show(art_id)
            inv.record_reassessment(
                art_id,
                old_action=before["current_action"],
                new_action=action,
                reason=f"fixture {action}",
            )
            before = inv.show(art_id)
            rc_d, doc_d, _ = run_args(
                [
                    "--from-id",
                    str(job),
                    "--action",
                    "load",
                    "--loader",
                    "safetensors",
                    "--offline",
                    "--dry-run",
                    "--inventory",
                    "--json",
                    "@JSON",
                ]
            )
            after = inv.show(art_id)
            check(
                f"D1: staged offline dry-run load preserves inventory {action}",
                rc_d in (0, 3)
                and (doc_d.get("request") or {}).get("dry_run") is True
                and after["current_action"] == action
                and after["requested_action"] == before["requested_action"]
                and len(after.get("inspections") or []) == len(before.get("inspections") or []),
                (
                    rc_d,
                    action,
                    after["current_action"],
                    after["requested_action"],
                    len(after.get("inspections") or []),
                    len(before.get("inspections") or []),
                ),
            )
    finally:
        restore()
with tempfile.TemporaryDirectory() as td:
    td = Path(td)
    state_home, run_args, restore = staged_env(td, c1_files, commit="7" * 40)
    try:
        rc1, doc1, rep1 = run_args(["hf://owner/model", "--revision", "main", "--json", "@JSON"])
        job = doc1.get("storage_id")
        inv_path = td / "xdgstate" / "repobeagle" / "inventory.sqlite3"
        rc_d, doc_d, _ = run_args(
            [
                "--from-id",
                str(job),
                "--action",
                "load",
                "--loader",
                "safetensors",
                "--offline",
                "--dry-run",
                "--inventory",
                "--json",
                "@JSON",
            ]
        )
        has_reg = inv_path.exists() and len(invmod.LocalInventory(inv_path).list_artifacts()) > 0
        check(
            "D1: staged dry run against empty inventory creates no registration",
            rc_d in (0, 3) and (doc_d.get("request") or {}).get("dry_run") is True and not has_reg,
            (rc_d, doc_d.get("state"), has_reg),
        )
    finally:
        restore()
with tempfile.TemporaryDirectory() as td:
    td = Path(td)
    inv = invmod.LocalInventory(td / "inventory.sqlite3")
    data = b"inventory-restriction"
    p = td / "artifact.bin"
    p.write_bytes(data)
    reg = inv.register_artifact(
        sha(data),
        ecosystem="file",
        current_action="BLOCK",
        requested_action="execute",
        policy_version="p1",
        ruleset_version="r1",
        findings_summary={"result": "BLOCK", "critical": 1},
        locations=[str(p)],
    )
    aid = int(reg["artifact_id"])
    reg2 = inv.register_artifact(
        sha(data),
        ecosystem="file",
        current_action="ALLOW",
        requested_action="download",
        policy_version="p2",
        ruleset_version="r2",
        findings_summary={"result": "ALLOW", "critical": 0},
        locations=[str(p)],
    )
    shown = inv.show(aid)
    check(
        "D1: ordinary re-registration cannot relax BLOCK restriction",
        reg2["artifact_id"] == aid
        and shown["current_action"] == "BLOCK"
        and shown["policy_version"] == "p1"
        and shown["ruleset_version"] == "r1"
        and shown["findings_summary"].get("result") == "BLOCK",
        shown,
    )
    # stricter registration may tighten
    data2 = b"inventory-tighten"
    p2 = td / "artifact2.bin"
    p2.write_bytes(data2)
    r2 = inv.register_artifact(
        sha(data2),
        ecosystem="file",
        current_action="REVIEW",
        requested_action="install",
        locations=[str(p2)],
    )
    inv.register_artifact(
        sha(data2),
        ecosystem="file",
        current_action="BLOCK",
        requested_action="install",
        locations=[str(p2)],
    )
    check(
        "D1: ordinary registration may tighten REVIEW to BLOCK",
        inv.show(int(r2["artifact_id"]))["current_action"] == "BLOCK",
        inv.show(int(r2["artifact_id"]))["current_action"],
    )
    # explicit validated reassessment can resolve
    inv.record_reassessment(
        aid,
        old_action="BLOCK",
        new_action="ALLOW",
        reason="validated resolution",
        policy_version="p3",
    )
    check(
        "D1: explicit validated reassessment can resolve restriction",
        inv.show(aid)["current_action"] == "ALLOW",
        inv.show(aid)["current_action"],
    )


# D2: contradictory historical provisional evidence is refused before fresh reconstruction
def mutate_stored_result(state_home, job, fn):
    path = state_home / "results" / f"{job}.json"
    doc = json.loads(path.read_text())
    fn(doc)
    path.write_text(json.dumps(doc))


d2_mutations = [
    (
        "provisional artifact digest",
        lambda d: d["provisional_receipt"].__setitem__("artifact_digest", "sha256:" + "0" * 64),
        "PROVENANCE_MISMATCH",
    ),
    (
        "provisional blob inventory",
        lambda d: d["provisional_receipt"].__setitem__(
            "blobs",
            [{"path": "model.safetensors", "digest": "sha256:" + "0" * 64, "verified": True}],
        ),
        "PROVENANCE_MISMATCH",
    ),
    (
        "provisional action",
        lambda d: d["provisional_receipt"].__setitem__("action", "not-an-action"),
        "PROVENANCE_MISMATCH",
    ),
    (
        "provisional evidence missing",
        lambda d: d.pop("provisional_receipt", None),
        "PROVENANCE_MISMATCH",
    ),
]
for label, mutation, expected_code in d2_mutations:
    with tempfile.TemporaryDirectory() as td:
        td = Path(td)
        state_home, run_args, restore = staged_env(td, c1_files, commit="8" * 40)
        try:
            rc1, doc1, rep1 = run_args(
                ["hf://owner/model", "--revision", "main", "--json", "@JSON"]
            )
            job = doc1.get("storage_id")
            mutate_stored_result(state_home, job, mutation)
            rc2, doc2, rep2 = run_args(["--from-id", str(job), "--json", "@JSON"])
            gaps = [
                g.get("code")
                for g in ((doc2.get("result") or {}).get("gaps") or [])
                if isinstance(g, dict)
            ]
            codes = (doc2.get("decision") or {}).get("reason_codes") or []
            check(
                f"D2: contradictory historical {label} refused",
                rc1 == 0
                and rc2 != 0
                and doc2.get("state") != "verified"
                and expected_code in gaps
                and expected_code in codes,
                (rc1, rc2, doc2.get("state"), gaps, codes),
            )
            rr, _, _ = receipt_issue_verify(td, rep2)
            check(
                f"D2: contradictory historical {label} never authorizes receipt",
                rr.returncode != 0,
                (rr.returncode, rr.stderr),
            )
        finally:
            restore()
# valid historical evidence with changed content fails current integrity (C1 control retained)
with tempfile.TemporaryDirectory() as td:
    td = Path(td)
    state_home, run_args, restore = staged_env(td, c1_files, commit="9" * 40)
    try:
        rc1, doc1, rep1 = run_args(["hf://owner/model", "--revision", "main", "--json", "@JSON"])
        job = doc1.get("storage_id")
        bp = blob_path_for(state_home, c1_files["model.safetensors"])
        bp.write_bytes(bp.read_bytes()[:-1] + b"X")
        rc2, doc2, rep2 = run_args(["--from-id", str(job), "--json", "@JSON"])
        gaps = [
            g.get("code")
            for g in ((doc2.get("result") or {}).get("gaps") or [])
            if isinstance(g, dict)
        ]
        check(
            "D2: valid historical evidence with changed content fails integrity",
            rc2 != 0 and doc2.get("state") != "verified" and "INTEGRITY_MISMATCH" in gaps,
            (rc2, doc2.get("state"), gaps),
        )
    finally:
        restore()

# D3: staged validation reconciles manifest digest, identity and selection completeness
d3_mutations = [
    (
        "conflicting manifest digest",
        lambda d: d.__setitem__("manifest_digest", "sha256:" + "0" * 64),
        "PROVENANCE_MISMATCH",
    ),
    ("missing manifest digest", lambda d: d.pop("manifest_digest", None), "PROVENANCE_MISMATCH"),
    (
        "unsupported manifest resolver",
        lambda d: (
            d["manifest"].__setitem__("resolver", "unknown"),
            d["manifest"].__setitem__("selection", {"include": [], "exclude": []}),
            d.__setitem__("manifest_digest", _Manifest.from_dict(d["manifest"]).digest()),
            d["provisional_receipt"].__setitem__("manifest_digest", d["manifest_digest"]),
        ),
        "PROVENANCE_MISMATCH",
    ),
]
for label, mutation, expected_code in d3_mutations:
    with tempfile.TemporaryDirectory() as td:
        td = Path(td)
        state_home, run_args, restore = staged_env(td, c1_files, commit="a" * 40)
        try:
            rc1, doc1, rep1 = run_args(
                ["hf://owner/model", "--revision", "main", "--json", "@JSON"]
            )
            job = doc1.get("storage_id")
            mutate_stored_result(state_home, job, mutation)
            rc2, doc2, rep2 = run_args(["--from-id", str(job), "--json", "@JSON"])
            gaps = [
                g.get("code")
                for g in ((doc2.get("result") or {}).get("gaps") or [])
                if isinstance(g, dict)
            ]
            codes = (doc2.get("decision") or {}).get("reason_codes") or []
            check(
                f"D3: staged {label} refused before decision",
                rc1 == 0
                and rc2 != 0
                and doc2.get("state") != "verified"
                and expected_code in gaps
                and expected_code in codes,
                (rc1, rc2, doc2.get("state"), gaps, codes),
            )
            rr, _, _ = receipt_issue_verify(td, rep2)
            check(
                f"D3: staged {label} cannot issue receipt",
                rr.returncode != 0,
                (rr.returncode, rr.stderr),
            )
        finally:
            restore()
# additional unfulfilled mandatory selection in stored manifest
with tempfile.TemporaryDirectory() as td:
    td = Path(td)
    state_home, run_args, restore = staged_env(td, c1_files, commit="b" * 40)
    try:
        rc1, doc1, rep1 = run_args(["hf://owner/model", "--revision", "main", "--json", "@JSON"])
        job = doc1.get("storage_id")

        def add_missing_selection(d):
            sel = d["manifest"]["selection"]
            sel["include"] = list(sel.get("include") or []) + ["missing.safetensors"]
            new_md = _Manifest.from_dict(d["manifest"]).digest()
            d["manifest_digest"] = new_md
            d["provisional_receipt"]["manifest_digest"] = new_md

        mutate_stored_result(state_home, job, add_missing_selection)
        rc2, doc2, rep2 = run_args(["--from-id", str(job), "--json", "@JSON"])
        gaps = [
            g.get("code")
            for g in ((doc2.get("result") or {}).get("gaps") or [])
            if isinstance(g, dict)
        ]
        codes = (doc2.get("decision") or {}).get("reason_codes") or []
        check(
            "D3: staged additional unfulfilled selection refused",
            rc2 != 0
            and doc2.get("state") != "verified"
            and "REQUESTED_FILE_MISSING" in gaps
            and "REQUESTED_FILE_MISSING" in codes,
            (rc2, doc2.get("state"), gaps, codes),
        )
        rr, _, _ = receipt_issue_verify(td, rep2)
        check(
            "D3: staged unfulfilled selection cannot issue receipt",
            rr.returncode != 0,
            (rr.returncode, rr.stderr),
        )
    finally:
        restore()

# D4: storage failures become structured unavailable-verification refusals
with tempfile.TemporaryDirectory() as td:
    td = Path(td)
    store_d4 = Store(td / "state")
    rec_d4 = store_d4.put_bytes(b"storage-d4")
    bp_d4 = store_d4.blob_path(rec_d4.digest)
    orig_open = builtins.open

    def failing_open(file, *a, **k):
        if Path(file) == bp_d4:
            raise OSError("fixture read failure")
        return orig_open(file, *a, **k)

    builtins.open = failing_open
    try:
        try:
            store_d4.verify_blob(rec_d4.digest)
            check("D4: read failure converts to typed storage error", False, "no error")
        except Exception as ex:
            check(
                "D4: read failure converts to typed storage error",
                getattr(ex, "code", "") == "storage_unavailable"
                and isinstance(ex.__cause__, OSError),
                (type(ex).__name__, getattr(ex, "code", ""), repr(ex.__cause__)),
            )
    finally:
        builtins.open = orig_open
    with mock.patch.object(Path, "lstat", side_effect=OSError("fixture stat failure")):
        try:
            store_d4._hash_file(bp_d4)
            check("D4: metadata failure converts to typed storage error", False, "no error")
        except Exception as ex:
            check(
                "D4: metadata failure converts to typed storage error",
                getattr(ex, "code", "") == "storage_unavailable"
                and isinstance(ex.__cause__, OSError),
                (type(ex).__name__, getattr(ex, "code", "")),
            )
    try:
        store_d4.verify_blob(rec_d4.digest)
        check("D4: ordinary successful verification still works", True)
    except Exception as ex:
        check("D4: ordinary successful verification still works", False, repr(ex))

with tempfile.TemporaryDirectory() as td:
    td = Path(td)
    state_home, run_args, restore = staged_env(td, c1_files, commit="c" * 40)
    try:
        rc1, doc1, rep1 = run_args(["hf://owner/model", "--revision", "main", "--json", "@JSON"])
        job = doc1.get("storage_id")
        orig_verify = Store.verify_blob
        Store.verify_blob = lambda self, digest: (_ for _ in ()).throw(
            OSError("fixture read failure")
        )
        try:
            rc2, doc2, rep2 = run_args(["--from-id", str(job), "--json", "@JSON"])
        finally:
            Store.verify_blob = orig_verify
        gaps = [
            g.get("code")
            for g in ((doc2.get("result") or {}).get("gaps") or [])
            if isinstance(g, dict)
        ]
        codes = (doc2.get("decision") or {}).get("reason_codes") or []
        check(
            "D4: staged OSError read failure yields structured refusal",
            rc2 != 0
            and doc2.get("state") != "verified"
            and "STORAGE_UNAVAILABLE" in gaps
            and "STORAGE_UNAVAILABLE" in codes,
            (rc2, doc2.get("state"), gaps, codes),
        )
        rr, _, _ = receipt_issue_verify(td, rep2)
        check(
            "D4: staged OSError read failure cannot issue receipt",
            rr.returncode != 0,
            (rr.returncode, rr.stderr),
        )
        # storage unavailable typed error
        Store.verify_blob = lambda self, digest: (_ for _ in ()).throw(
            __import__("repobeagle.store", fromlist=["StoreError"]).StoreError(
                "storage_unavailable", "mount unavailable"
            )
        )
        try:
            rc3, doc3, rep3 = run_args(["--from-id", str(job), "--json", "@JSON"])
        finally:
            Store.verify_blob = orig_verify
        gaps3 = [
            g.get("code")
            for g in ((doc3.get("result") or {}).get("gaps") or [])
            if isinstance(g, dict)
        ]
        check(
            "D4: unavailable storage mount yields structured refusal",
            rc3 != 0 and doc3.get("state") != "verified" and "STORAGE_UNAVAILABLE" in gaps3,
            (rc3, doc3.get("state"), gaps3),
        )
        # file disappears during verification
        bp = blob_path_for(state_home, c1_files["model.safetensors"])

        def vanish(self, digest):
            try:
                bp.unlink()
            except OSError:
                pass
            return orig_verify(self, digest)

        Store.verify_blob = vanish
        try:
            rc4, doc4, rep4 = run_args(["--from-id", str(job), "--json", "@JSON"])
        finally:
            Store.verify_blob = orig_verify
        gaps4 = [
            g.get("code")
            for g in ((doc4.get("result") or {}).get("gaps") or [])
            if isinstance(g, dict)
        ]
        check(
            "D4: disappearing stored file yields structured integrity refusal",
            rc4 != 0 and doc4.get("state") != "verified" and "INTEGRITY_MISMATCH" in gaps4,
            (rc4, doc4.get("state"), gaps4),
        )
    finally:
        restore()

# Observation: preflight-only staged retrieval must not present a completed acquisition
with tempfile.TemporaryDirectory() as td:
    td = Path(td)
    state_home, run_args, restore = staged_env(td, c1_files, commit="d" * 40)
    try:
        rc0, doc0, rep0 = run_args(
            ["hf://owner/model", "--revision", "main", "--dry-run", "--json", "@JSON"]
        )
        job = doc0.get("storage_id")
        rc1, doc1, rep1 = run_args(["--from-id", str(job), "--json", "@JSON"])
        gaps = [
            g.get("code")
            for g in ((doc1.get("result") or {}).get("gaps") or [])
            if isinstance(g, dict)
        ]
        codes = (doc1.get("decision") or {}).get("reason_codes") or []
        check(
            "observation: preflight-only record cannot be retrieved as completed acquisition",
            rc0 == 0
            and doc0.get("state") == "preflight"
            and rc1 != 0
            and doc1.get("state") == "refused"
            and "PREFLIGHT_ONLY" in gaps
            and "PREFLIGHT_ONLY" in codes
            and (doc1.get("decision") or {}).get("outcome") != "ALLOW",
            (rc0, doc0.get("state"), rc1, doc1.get("state"), gaps, codes),
        )
        rr, _, _ = receipt_issue_verify(td, rep1)
        check(
            "observation: preflight-only staged report cannot issue receipt",
            rr.returncode != 0,
            (rr.returncode, rr.stderr),
        )
    finally:
        restore()


# F1-F6: persistent restriction lifecycle, staged identity/gaps, precedence, malformed records
def iso_utc(ts):
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(ts))


def snap_r(sequence, advisories, issued=None):
    issued = NOW if issued is None else issued
    payload = intel.build_snapshot(
        sequence=sequence,
        advisories=advisories or [],
        ruleset_version="r1",
        rules=[],
        policy_digest="p1",
        parser_versions={"gguf": "1"},
        advisory_db={"stale": False, "age_days": 0},
        issued_at=iso_utc(issued),
        expires_at=iso_utc(issued + 86400),
        issuer="intel-issuer",
    )
    return intel.sign_snapshot(payload, signer)


def make_recheck_artifact(
    td,
    inv,
    data,
    *,
    action="ALLOW",
    name="pkg",
    version="1.0",
    ecosystem="hf",
    origin=None,
    inspected_at=None,
    requested_action="",
    policy="p1",
    ruleset="r1",
    findings_summary=None,
    resolved_revision="r" * 40,
):
    p = td / f"artifact-{name}-{version}-{ecosystem}.bin"
    p.write_bytes(data)
    reg = inv.register_artifact(
        sha(data),
        size=len(data),
        ecosystem=ecosystem,
        package_name=name,
        package_version=version,
        origin=origin or f"{ecosystem}://{name}",
        resolved_revision=resolved_revision,
        source_versions={"gguf": "1"},
        ruleset_version=ruleset,
        policy_version=policy,
        findings_summary=findings_summary
        if findings_summary is not None
        else {"critical": 0, "high": 0, "result": action},
        current_action=action,
        requested_action=requested_action,
        locations=[{"path": str(p)}],
        inspected_at=inspected_at if inspected_at is not None else NOW - 30 * 86400,
    )
    return int(reg["artifact_id"]), p


adv_block_a = {
    "id": "ADV-A",
    "ecosystem": "hf",
    "package": "pkg",
    "versions": ["1.0"],
    "action": "BLOCK",
    "reason": "blocking advisory A",
}
adv_block_b = {
    "id": "ADV-B",
    "ecosystem": "hf",
    "package": "pkg",
    "versions": ["1.0"],
    "action": "BLOCK",
    "reason": "blocking advisory B",
}
adv_review_a = {
    "id": "REV-A",
    "ecosystem": "hf",
    "package": "pkg",
    "versions": ["1.0"],
    "action": "REVIEW",
    "reason": "review advisory A",
}
adv_review_b = {
    "id": "REV-B",
    "ecosystem": "hf",
    "package": "pkg",
    "versions": ["1.0"],
    "action": "REVIEW",
    "reason": "review advisory B",
}

# F1: recurring transitions always update persisted state; alert dedup separate
with tempfile.TemporaryDirectory() as td:
    td = Path(td)
    inv = invmod.LocalInventory(td / "inventory.sqlite3")
    aid, pth = make_recheck_artifact(td, inv, b"f1-block-data")
    s1 = snap_r(1, [adv_block_a], issued=NOW)
    r1 = recheck_mod.recheck(inv, snapshot=s1, trust=trust, now=NOW + 60)
    s2 = snap_r(
        2,
        [{**adv_block_a, "withdrawn": True, "withdrawn_at": iso_utc(NOW + 120)}],
        issued=NOW + 120,
    )
    r2 = recheck_mod.recheck(inv, snapshot=s2, trust=trust, now=NOW + 180)
    s3 = snap_r(3, [adv_block_b], issued=NOW + 240)
    r3 = recheck_mod.recheck(inv, snapshot=s3, trust=trust, now=NOW + 300)
    check(
        "F1: ALLOW->BLOCK->ALLOW->BLOCK persists final BLOCK",
        inv.show(aid)["current_action"] == "BLOCK" and r3["deltas"][0]["new_action"] == "BLOCK",
        (
            r1["deltas"][0]["new_action"],
            r2["deltas"][0]["new_action"],
            r3["deltas"][0]["new_action"],
            inv.show(aid)["current_action"],
        ),
    )
    # previously withdrawn advisory reintroduced
    s4 = snap_r(4, [adv_block_a], issued=NOW + 360)
    r4 = recheck_mod.recheck(inv, snapshot=s4, trust=trust, now=NOW + 420)
    check(
        "F1: previously withdrawn advisory reintroduced persists BLOCK",
        inv.show(aid)["current_action"] == "BLOCK" and r4["deltas"][0]["new_action"] == "BLOCK",
        (r4["deltas"][0], inv.show(aid)["current_action"]),
    )
    # identical snapshot replay stable, no duplicate alert
    before_reass = len(inv.show(aid)["reassessments"])
    r5 = recheck_mod.recheck(inv, snapshot=s4, trust=trust, now=NOW + 480)
    check(
        "F1: identical snapshot replay stable without duplicate alert",
        inv.show(aid)["current_action"] == "BLOCK"
        and r5["alerts"] == []
        and r5["alerts_created"] == 0
        and len(inv.show(aid)["reassessments"]) == before_reass,
        (r5["alerts"], len(inv.show(aid)["reassessments"]), before_reass),
    )
    # two independent blocking advisories introduced sequentially both persisted
    s6 = snap_r(6, [adv_block_a, adv_block_b], issued=NOW + 540)
    r6 = recheck_mod.recheck(inv, snapshot=s6, trust=trust, now=NOW + 600)
    codes6 = {r.get("code") for r in inv.active_restrictions(aid)}
    check(
        "F1: sequential independent blocking advisories both active",
        inv.show(aid)["current_action"] == "BLOCK"
        and {"advisory:ADV-A", "advisory:ADV-B"} <= codes6,
        (codes6, inv.show(aid)["current_action"]),
    )
# F1 review transition recurrence
with tempfile.TemporaryDirectory() as td:
    td = Path(td)
    inv = invmod.LocalInventory(td / "inventory.sqlite3")
    aid, _ = make_recheck_artifact(td, inv, b"f1-review-data")
    s1 = snap_r(1, [adv_review_a], issued=NOW)
    recheck_mod.recheck(inv, snapshot=s1, trust=trust, now=NOW + 60)
    s2 = snap_r(
        2,
        [{**adv_review_a, "withdrawn": True, "withdrawn_at": iso_utc(NOW + 120)}],
        issued=NOW + 120,
    )
    recheck_mod.recheck(inv, snapshot=s2, trust=trust, now=NOW + 180)
    s3 = snap_r(3, [adv_review_b], issued=NOW + 240)
    recheck_mod.recheck(inv, snapshot=s3, trust=trust, now=NOW + 300)
    check(
        "F1: ALLOW->REVIEW->ALLOW->REVIEW persists final REVIEW",
        inv.show(aid)["current_action"] == "REVIEW",
        inv.show(aid)["current_action"],
    )
# F1 same digest distinct artifact identities independent decisions
with tempfile.TemporaryDirectory() as td:
    td = Path(td)
    inv = invmod.LocalInventory(td / "inventory.sqlite3")
    shared = b"f1-shared-digest"
    a1, _ = make_recheck_artifact(td, inv, shared, name="pkg", version="1.0", ecosystem="hf")
    a2, _ = make_recheck_artifact(td, inv, shared, name="other", version="1.0", ecosystem="file")
    s = snap_r(1, [adv_block_a], issued=NOW)
    recheck_mod.recheck(inv, snapshot=s, trust=trust, now=NOW + 60)
    check(
        "F1: same digest under distinct identities gets independent decisions",
        inv.show(a1)["current_action"] == "BLOCK" and inv.show(a2)["current_action"] == "ALLOW",
        (inv.show(a1)["current_action"], inv.show(a2)["current_action"]),
    )

# F2.1: newer registration restriction survives advisory reassessment/withdrawal
with tempfile.TemporaryDirectory() as td:
    td = Path(td)
    inv = invmod.LocalInventory(td / "inventory.sqlite3")
    aid, pth = make_recheck_artifact(td, inv, b"f2-reg-data")
    s1 = snap_r(1, [adv_review_a], issued=NOW)
    recheck_mod.recheck(inv, snapshot=s1, trust=trust, now=NOW + 60)
    inv.register_artifact(
        sha(b"f2-reg-data"),
        ecosystem="hf",
        package_name="pkg",
        package_version="1.0",
        origin="hf://pkg",
        current_action="BLOCK",
        requested_action="execute",
        locations=[{"path": str(pth)}],
        inspected_at=NOW - 30 * 86400,
    )
    check(
        "F2.1: ordinary registration introduces BLOCK over advisory REVIEW",
        inv.show(aid)["current_action"] == "BLOCK",
        inv.show(aid)["current_action"],
    )
    s2 = snap_r(2, [adv_review_a], issued=NOW + 120)
    r2 = recheck_mod.recheck(inv, snapshot=s2, trust=trust, now=NOW + 180)
    s3 = snap_r(
        3,
        [{**adv_review_a, "withdrawn": True, "withdrawn_at": iso_utc(NOW + 240)}],
        issued=NOW + 240,
    )
    r3 = recheck_mod.recheck(inv, snapshot=s3, trust=trust, now=NOW + 300)
    active_codes = {r.get("code") for r in inv.active_restrictions(aid)}
    check(
        "F2.1: registration BLOCK survives advisory reassessment and withdrawal",
        r2["deltas"][0]["new_action"] == "BLOCK"
        and r3["deltas"][0]["new_action"] == "BLOCK"
        and inv.show(aid)["current_action"] == "BLOCK"
        and "restriction_unresolved" in active_codes,
        (
            r2["deltas"][0]["new_action"],
            r3["deltas"][0]["new_action"],
            inv.show(aid)["current_action"],
            active_codes,
        ),
    )

# F2.2: restriction set changes persist even when aggregate action unchanged
with tempfile.TemporaryDirectory() as td:
    td = Path(td)
    inv = invmod.LocalInventory(td / "inventory.sqlite3")
    aid, _ = make_recheck_artifact(td, inv, b"f2-set-data")
    s1 = snap_r(1, [adv_review_a], issued=NOW)
    recheck_mod.recheck(inv, snapshot=s1, trust=trust, now=NOW + 60)
    s2 = snap_r(2, [adv_review_a, adv_review_b], issued=NOW + 120)
    r2 = recheck_mod.recheck(inv, snapshot=s2, trust=trust, now=NOW + 180)
    codes2 = {r.get("code") for r in inv.active_restrictions(aid)}
    s3 = snap_r(
        3,
        [{**adv_review_a, "withdrawn": True, "withdrawn_at": iso_utc(NOW + 240)}],
        issued=NOW + 240,
    )
    r3 = recheck_mod.recheck(inv, snapshot=s3, trust=trust, now=NOW + 300)
    codes3 = {r.get("code") for r in inv.active_restrictions(aid)}
    state_after_r3 = inv.show(aid)["current_action"]
    s4 = snap_r(
        4,
        [{**adv_review_b, "withdrawn": True, "withdrawn_at": iso_utc(NOW + 360)}],
        issued=NOW + 360,
    )
    r4 = recheck_mod.recheck(inv, snapshot=s4, trust=trust, now=NOW + 420)
    check(
        "F2.2: new restriction persisted despite unchanged aggregate REVIEW",
        r2["deltas"][0]["new_action"] == "REVIEW"
        and {"advisory:REV-A", "advisory:REV-B"} <= codes2,
        (r2["deltas"][0]["new_action"], codes2),
    )
    check(
        "F2.2: withdrawing A preserves B and aggregate REVIEW",
        r3["deltas"][0]["new_action"] == "REVIEW"
        and "advisory:REV-B" in codes3
        and "advisory:REV-A" not in codes3
        and state_after_r3 == "REVIEW",
        (r3["deltas"][0]["new_action"], codes3, state_after_r3),
    )
    check(
        "F2.2: withdrawing final B restores ALLOW",
        r4["deltas"][0]["new_action"] == "ALLOW"
        and inv.show(aid)["current_action"] == "ALLOW"
        and not inv.active_restrictions(aid),
        (
            r4["deltas"][0]["new_action"],
            inv.show(aid)["current_action"],
            inv.active_restrictions(aid),
        ),
    )

# F3: staged retrieval binds requested storage identifier to embedded job identifier
with tempfile.TemporaryDirectory() as td:
    td = Path(td)
    state_home, run_args, restore = staged_env(td, c1_files, commit="e1" + "0" * 38)
    try:
        rc_a, doc_a, _ = run_args(["hf://owner/modelA", "--revision", "main", "--json", "@JSON"])
        rc_b, doc_b, _ = run_args(["hf://owner/modelB", "--revision", "main", "--json", "@JSON"])
        job_a, job_b = doc_a.get("storage_id"), doc_b.get("storage_id")
        res_dir = state_home / "results"
        # swap valid acquisition record B under requested identifier A
        (res_dir / f"{job_a}.json").write_text((res_dir / f"{job_b}.json").read_text())
        rc_m, doc_m, rep_m = run_args(["--from-id", str(job_a), "--json", "@JSON"])
        gaps = [
            g.get("code")
            for g in ((doc_m.get("result") or {}).get("gaps") or [])
            if isinstance(g, dict)
        ]
        codes = (doc_m.get("decision") or {}).get("reason_codes") or []
        check(
            "F3: mismatched stored acquisition record refused",
            rc_a == 0
            and rc_b == 0
            and rc_m != 0
            and doc_m.get("state") == "held"
            and "STAGED_IDENTITY_MISMATCH" in gaps
            and "STAGED_IDENTITY_MISMATCH" in codes
            and doc_m.get("storage_id") == job_a,
            (rc_m, doc_m.get("state"), gaps, codes, doc_m.get("storage_id")),
        )
        dest = td / "mismatch-dest"
        rc_p, doc_p, _ = run_args(
            [
                "--from-id",
                str(job_a),
                "--action",
                "load",
                "--loader",
                "safetensors",
                "--offline",
                "--dest",
                str(dest),
                "--json",
                "@JSON",
            ]
        )
        check(
            "F3: mismatched staged acquisition cannot promote",
            rc_p != 0 and not dest.exists(),
            (rc_p, doc_p.get("state"), list(dest.glob("*")) if dest.exists() else []),
        )
        rr, _, _ = receipt_issue_verify(td, rep_m)
        check(
            "F3: mismatched staged acquisition cannot issue receipt",
            rr.returncode != 0,
            (rr.returncode, rr.stderr),
        )
        # missing embedded job identifier
        d_missing = json.loads((res_dir / f"{job_b}.json").read_text())
        d_missing.pop("job_id", None)
        (res_dir / f"{job_a}.json").write_text(json.dumps(d_missing))
        rc_miss, doc_miss, _ = run_args(["--from-id", str(job_a), "--json", "@JSON"])
        gaps_m = [
            g.get("code")
            for g in ((doc_miss.get("result") or {}).get("gaps") or [])
            if isinstance(g, dict)
        ]
        check(
            "F3: missing embedded job identifier refused",
            rc_miss != 0
            and doc_miss.get("state") == "held"
            and "STAGED_IDENTITY_MISMATCH" in gaps_m,
            (rc_miss, doc_miss.get("state"), gaps_m),
        )
        # conflicting embedded job identifier
        d_conf = json.loads((res_dir / f"{job_b}.json").read_text())
        d_conf["job_id"] = "other-job-id"
        (res_dir / f"{job_a}.json").write_text(json.dumps(d_conf))
        rc_conf, doc_conf, _ = run_args(["--from-id", str(job_a), "--json", "@JSON"])
        gaps_c = [
            g.get("code")
            for g in ((doc_conf.get("result") or {}).get("gaps") or [])
            if isinstance(g, dict)
        ]
        check(
            "F3: conflicting embedded job identifier refused",
            rc_conf != 0
            and doc_conf.get("state") == "held"
            and "STAGED_IDENTITY_MISMATCH" in gaps_c,
            (rc_conf, doc_conf.get("state"), gaps_c),
        )
        # correct record retrieved normally
        rc_ok, doc_ok, rep_ok = run_args(["--from-id", str(job_b), "--json", "@JSON"])
        check(
            "F3: correct staged record retrieved normally",
            rc_ok == 0
            and doc_ok.get("state") == "verified"
            and (doc_ok.get("decision") or {}).get("outcome") == "ALLOW",
            (rc_ok, doc_ok.get("state"), doc_ok.get("decision")),
        )
    finally:
        restore()

# F4: unresolved historical integrity gaps prevent staged decisions and promotion
with tempfile.TemporaryDirectory() as td:
    td = Path(td)
    state_home, run_args, restore = staged_env(td, c1_files, commit="e2" + "0" * 38)
    try:
        rc1, doc1, _ = run_args(["hf://owner/model", "--revision", "main", "--json", "@JSON"])
        job = doc1.get("storage_id")

        def add_gap(d):
            d["gaps"] = [
                {
                    "code": "observed_only",
                    "reason": "no independent expected digest",
                    "path": "model.safetensors",
                }
            ]

        mutate_stored_result(state_home, job, add_gap)
        rc2, doc2, rep2 = run_args(["--from-id", str(job), "--json", "@JSON"])
        gaps = [
            g.get("code")
            for g in ((doc2.get("result") or {}).get("gaps") or [])
            if isinstance(g, dict)
        ]
        codes = (doc2.get("decision") or {}).get("reason_codes") or []
        check(
            "F4: historical observed_only gap prevents staged ALLOW",
            rc1 == 0
            and rc2 != 0
            and doc2.get("state") != "verified"
            and "INTEGRITY_MISMATCH" in gaps
            and (doc2.get("decision") or {}).get("outcome") != "ALLOW",
            (rc2, doc2.get("state"), gaps, doc2.get("decision")),
        )
        dest = td / "gap-dest"
        rc3, doc3, _ = run_args(
            [
                "--from-id",
                str(job),
                "--action",
                "load",
                "--loader",
                "safetensors",
                "--offline",
                "--dest",
                str(dest),
                "--json",
                "@JSON",
            ]
        )
        check(
            "F4: historical gap blocks staged promotion",
            rc3 != 0 and not dest.exists(),
            (rc3, doc3.get("state"), list(dest.glob("*")) if dest.exists() else []),
        )
        rr, _, _ = receipt_issue_verify(td, rep2)
        check(
            "F4: historical gap cannot issue receipt",
            rr.returncode != 0,
            (rr.returncode, rr.stderr),
        )
    finally:
        restore()

# F5: shared action precedence and restriction metadata preservation
from repobeagle.contracts import ACTION_PRECEDENCE

check(
    "F5: reassessment uses shared action precedence",
    recheck_mod.ACTION_RANK == ACTION_PRECEDENCE
    and ACTION_PRECEDENCE["INSUFFICIENT"]
    > ACTION_PRECEDENCE["REVIEW"]
    > ACTION_PRECEDENCE["ALLOW"],
    (recheck_mod.ACTION_RANK, ACTION_PRECEDENCE),
)
with tempfile.TemporaryDirectory() as td:
    td = Path(td)
    inv = invmod.LocalInventory(td / "inventory.sqlite3")
    data = b"f5-precedence"
    aid, pth = make_recheck_artifact(
        td, inv, data, action="INSUFFICIENT", requested_action="install", inspected_at=NOW
    )
    inv.register_artifact(
        sha(data),
        ecosystem="hf",
        package_name="pkg",
        package_version="1.0",
        origin="hf://pkg",
        current_action="REVIEW",
        requested_action="install",
        locations=[{"path": str(pth)}],
        inspected_at=NOW + 10,
    )
    check(
        "F5: INSUFFICIENT is not relaxed to REVIEW by registration",
        inv.show(aid)["current_action"] == "INSUFFICIENT",
        inv.show(aid)["current_action"],
    )
    aid2, pth2 = make_recheck_artifact(
        td, inv, b"f5-review", action="REVIEW", requested_action="install", inspected_at=NOW
    )
    inv.register_artifact(
        sha(b"f5-review"),
        ecosystem="hf",
        package_name="pkg",
        package_version="1.0",
        origin="hf://pkg",
        current_action="INSUFFICIENT",
        requested_action="install",
        locations=[{"path": str(pth2)}],
        inspected_at=NOW + 10,
    )
    check(
        "F5: REVIEW tightens to INSUFFICIENT by registration",
        inv.show(aid2)["current_action"] == "INSUFFICIENT",
        inv.show(aid2)["current_action"],
    )
with tempfile.TemporaryDirectory() as td:
    td = Path(td)
    inv = invmod.LocalInventory(td / "inventory.sqlite3")
    data = b"f5-metadata"
    aid, pth = make_recheck_artifact(
        td,
        inv,
        data,
        action="BLOCK",
        requested_action="execute",
        inspected_at=NOW,
        policy="p1",
        ruleset="r1",
        findings_summary={"critical": 1, "result": "BLOCK"},
        resolved_revision="a" * 40,
    )
    inv.register_artifact(
        sha(data),
        ecosystem="hf",
        package_name="pkg",
        package_version="1.0",
        origin="hf://pkg",
        current_action="ALLOW",
        requested_action="download",
        policy_version="p2",
        ruleset_version="r2",
        resolved_revision="b" * 40,
        inspected_at=NOW + 100,
        findings_summary={"critical": 0, "result": "ALLOW"},
        next_review_at=NOW + 999,
        locations=[{"path": str(pth)}],
    )
    shown = inv.show(aid)
    check(
        "F5: attempted relaxation preserves restriction metadata",
        shown["current_action"] == "BLOCK"
        and shown["requested_action"] == "execute"
        and shown["inspected_at"] == NOW
        and shown["resolved_revision"] == "a" * 40
        and shown["policy_version"] == "p1"
        and shown["ruleset_version"] == "r1"
        and shown["findings_summary"].get("result") == "BLOCK"
        and shown["next_review_at"] is None,
        (
            shown["current_action"],
            shown["requested_action"],
            shown["inspected_at"],
            shown["resolved_revision"],
            shown["policy_version"],
            shown["ruleset_version"],
            shown["findings_summary"],
            shown["next_review_at"],
        ),
    )
    inv.register_artifact(
        sha(data),
        ecosystem="hf",
        package_name="pkg",
        package_version="1.0",
        origin="hf://pkg",
        current_action="INSUFFICIENT",
        requested_action="download",
        locations=[{"path": str(pth)}],
        inspected_at=NOW + 200,
    )
    shown2 = inv.show(aid)
    rest2 = inv.active_restrictions(aid)
    check(
        "F5: lower restricted registration preserves original requested action",
        shown2["current_action"] == "BLOCK"
        and shown2["requested_action"] == "execute"
        and rest2
        and all(r.get("requested_action") == "execute" for r in rest2),
        (shown2["current_action"], shown2["requested_action"], rest2),
    )

# F6: malformed staged records refuse structurally without tracebacks
f6_mutations = [
    (
        "provisional container",
        lambda d: d.__setitem__("provisional_receipt", "bad"),
        "PROVENANCE_MISMATCH",
    ),
    ("blob record", lambda d: d["blobs"].__setitem__(0, "bad"), "PROVENANCE_MISMATCH"),
    ("blob list container", lambda d: d.__setitem__("blobs", "bad"), "PROVENANCE_MISMATCH"),
    ("gap container", lambda d: d.__setitem__("gaps", "bad"), "PROVENANCE_MISMATCH"),
    ("gap record", lambda d: d.__setitem__("gaps", ["bad"]), "PROVENANCE_MISMATCH"),
    ("event record", lambda d: d.__setitem__("events", ["bad"]), "PROVENANCE_MISMATCH"),
    (
        "manifest digest type",
        lambda d: d.__setitem__("manifest_digest", {"bad": 1}),
        "PROVENANCE_MISMATCH",
    ),
]
for label, mutation, expected_code in f6_mutations:
    with tempfile.TemporaryDirectory() as td:
        td = Path(td)
        state_home, run_args, restore = staged_env(td, c1_files, commit="e3" + "0" * 38)
        try:
            rc1, doc1, _ = run_args(["hf://owner/model", "--revision", "main", "--json", "@JSON"])
            job = doc1.get("storage_id")
            mutate_stored_result(state_home, job, mutation)
            try:
                rc2, doc2, rep2 = run_args(["--from-id", str(job), "--json", "@JSON"])
                gaps = [
                    g.get("code")
                    for g in ((doc2.get("result") or {}).get("gaps") or [])
                    if isinstance(g, dict)
                ]
                codes = (doc2.get("decision") or {}).get("reason_codes") or []
                check(
                    f"F6: malformed staged {label} refused structurally",
                    rc2 != 0
                    and doc2.get("state") != "verified"
                    and expected_code in gaps
                    and expected_code in codes,
                    (rc2, doc2.get("state"), gaps, codes),
                )
                rr, _, _ = receipt_issue_verify(td, rep2)
                check(
                    f"F6: malformed staged {label} cannot issue receipt",
                    rr.returncode != 0,
                    (rr.returncode, rr.stderr),
                )
            except Exception as ex:
                check(f"F6: malformed staged {label} refused structurally", False, repr(ex))
        finally:
            restore()
# CLI boundary subprocess malformed provisional container
with tempfile.TemporaryDirectory() as td:
    td = Path(td)
    state_home, run_args, restore = staged_env(td, c1_files, commit="e4" + "0" * 38)
    try:
        rc1, doc1, _ = run_args(["hf://owner/model", "--revision", "main", "--json", "@JSON"])
        job = doc1.get("storage_id")
        mutate_stored_result(state_home, job, lambda d: d.__setitem__("provisional_receipt", "bad"))
        rep_path = td / "malformed-cli.json"
        rr = run_cli("get", "--from-id", str(job), "--json", str(rep_path))
        doc = json.loads(rep_path.read_text()) if rep_path.exists() else {}
        check(
            "F6: CLI --from-id malformed record refuses without traceback",
            rr.returncode != 0
            and "Traceback" not in (rr.stderr or "")
            and doc.get("state") == "held"
            and "PROVENANCE_MISMATCH" in ((doc.get("decision") or {}).get("reason_codes") or []),
            (
                rr.returncode,
                rr.stderr,
                doc.get("state"),
                (doc.get("decision") or {}).get("reason_codes"),
            ),
        )
    finally:
        restore()


# F follow-up: registration restrictions persist across stronger advisories, inspection timestamps and UNKNOWN metadata
for reg_action in ("INSUFFICIENT", "REVIEW"):
    with tempfile.TemporaryDirectory() as td:
        td = Path(td)
        inv = invmod.LocalInventory(td / "inventory.sqlite3")
        aid, pth = make_recheck_artifact(td, inv, f"f-reg-{reg_action}".encode())
        s1 = snap_r(1, [adv_block_a], issued=NOW)
        recheck_mod.recheck(inv, snapshot=s1, trust=trust, now=NOW + 60)
        inv.register_artifact(
            sha(f"f-reg-{reg_action}".encode()),
            ecosystem="hf",
            package_name="pkg",
            package_version="1.0",
            origin="hf://pkg",
            current_action=reg_action,
            requested_action="execute",
            locations=[{"path": str(pth)}],
            inspected_at=NOW + 70,
        )
        s2 = snap_r(
            2,
            [{**adv_block_a, "withdrawn": True, "withdrawn_at": iso_utc(NOW + 120)}],
            issued=NOW + 120,
        )
        r2 = recheck_mod.recheck(inv, snapshot=s2, trust=trust, now=NOW + 180)
        codes = {r.get("code") for r in inv.active_restrictions(aid)}
        check(
            f"F2: registration {reg_action} restriction survives advisory BLOCK withdrawal",
            r2["deltas"][0]["new_action"] == reg_action
            and inv.show(aid)["current_action"] == reg_action
            and "restriction_unresolved" in codes,
            (r2["deltas"][0]["new_action"], inv.show(aid)["current_action"], codes),
        )
with tempfile.TemporaryDirectory() as td:
    td = Path(td)
    inv = invmod.LocalInventory(td / "inventory.sqlite3")
    aid, pth = make_recheck_artifact(
        td,
        inv,
        b"f-inspection-before-block",
        action="REVIEW",
        requested_action="execute",
        inspected_at=NOW,
    )
    iid = inv.record_inspection(
        aid, action="execute", result="ALLOW", policy_version="p1", inspected_at=NOW + 20
    )
    inv.register_artifact(
        sha(b"f-inspection-before-block"),
        ecosystem="hf",
        package_name="pkg",
        package_version="1.0",
        origin="hf://pkg",
        current_action="BLOCK",
        requested_action="execute",
        locations=[{"path": str(pth)}],
        inspected_at=NOW + 40,
    )
    rest = inv.active_restrictions(aid)
    r = recheck_mod.recheck(
        inv,
        snapshot=snap_r(1, [], issued=NOW),
        trust=trust,
        now=NOW + 60,
        policy_digest="p1",
        fresh_inspections=[
            {
                "artifact_id": aid,
                "inspection_id": iid,
                "action": "execute",
                "digest": sha(b"f-inspection-before-block"),
            }
        ],
    )
    check(
        "F2: inspection predating BLOCK cannot clear newer restriction",
        bool(rest)
        and rest[0]["created_at"] >= NOW + 40
        and r["deltas"][0]["new_action"] == "BLOCK"
        and inv.show(aid)["current_action"] == "BLOCK",
        (rest, r["deltas"][0], inv.show(aid)["current_action"]),
    )
with tempfile.TemporaryDirectory() as td:
    td = Path(td)
    inv = invmod.LocalInventory(td / "inventory.sqlite3")
    aid, pth = make_recheck_artifact(
        td, inv, b"f-unknown-reg", action="BLOCK", requested_action="execute", inspected_at=NOW
    )
    inv.register_artifact(
        sha(b"f-unknown-reg"),
        ecosystem="hf",
        package_name="pkg",
        package_version="1.0",
        origin="hf://pkg",
        current_action="UNKNOWN",
        requested_action="download",
        locations=[{"path": str(pth)}],
        inspected_at=NOW + 20,
    )
    shown = inv.show(aid)
    rest = inv.active_restrictions(aid)
    iid = inv.record_inspection(
        aid, action="download", result="ALLOW", policy_version="p1", inspected_at=NOW + 40
    )
    r = recheck_mod.recheck(
        inv,
        snapshot=snap_r(1, [], issued=NOW),
        trust=trust,
        now=NOW + 60,
        policy_digest="p1",
        fresh_inspections=[
            {
                "artifact_id": aid,
                "inspection_id": iid,
                "action": "download",
                "digest": sha(b"f-unknown-reg"),
            }
        ],
    )
    check(
        "F5: UNKNOWN registration preserves restriction metadata",
        shown["requested_action"] == "execute"
        and rest
        and rest[0]["requested_action"] == "execute"
        and r["deltas"][0]["new_action"] == "BLOCK"
        and inv.show(aid)["current_action"] == "BLOCK",
        (shown["requested_action"], rest, r["deltas"][0], inv.show(aid)["current_action"]),
    )

# F6 follow-up: malformed gap code list does not raise TypeError
with tempfile.TemporaryDirectory() as td:
    td = Path(td)
    state_home, run_args, restore = staged_env(td, c1_files, commit="e5" + "0" * 38)
    try:
        rc1, doc1, _ = run_args(["hf://owner/model", "--revision", "main", "--json", "@JSON"])
        job = doc1.get("storage_id")
        mutate_stored_result(state_home, job, lambda d: d.__setitem__("gaps", [{"code": ["bad"]}]))
        try:
            rc2, doc2, rep2 = run_args(["--from-id", str(job), "--json", "@JSON"])
            gaps = [
                g.get("code")
                for g in ((doc2.get("result") or {}).get("gaps") or [])
                if isinstance(g, dict)
            ]
            codes = (doc2.get("decision") or {}).get("reason_codes") or []
            check(
                "F6: malformed gap code list refused without TypeError",
                rc2 != 0
                and doc2.get("state") != "verified"
                and "PROVENANCE_MISMATCH" in gaps
                and "PROVENANCE_MISMATCH" in codes,
                (rc2, doc2.get("state"), gaps, codes),
            )
            rr, _, _ = receipt_issue_verify(td, rep2)
            check(
                "F6: malformed gap code list cannot issue receipt",
                rr.returncode != 0,
                (rr.returncode, rr.stderr),
            )
        except Exception as ex:
            check("F6: malformed gap code list refused without TypeError", False, repr(ex))
    finally:
        restore()

# Migration upgrade: schema 2 inventory upgrades to restriction state and preserves legacy REVIEW
with tempfile.TemporaryDirectory() as td:
    td = Path(td)
    db = td / "old.sqlite3"
    old_inv = invmod.LocalInventory(db, schema_version=2, migrations=invmod.MIGRATIONS[:2])
    data = b"legacy-upgrade"
    pth = td / "legacy.bin"
    pth.write_bytes(data)
    now_legacy = time.time()
    conn = old_inv._connect()
    try:
        conn.execute(
            "INSERT INTO blobs(digest, size, media_type, facts_json, created_at, updated_at) VALUES(?,?,?,?,?,?)",
            (sha(data), len(data), "", "{}", now_legacy, now_legacy),
        )
        conn.execute(
            "INSERT INTO artifact_versions(digest, ecosystem, package_name, package_version, origin, resolved_revision, source_versions_json, ruleset_version, policy_version, inspected_at, findings_summary_json, current_action, requested_action, next_review_at, created_at, updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (
                sha(data),
                "hf",
                "pkg",
                "1.0",
                "hf://pkg",
                "r" * 40,
                "{}",
                "r1",
                "p1",
                now_legacy - 100,
                "{}",
                "REVIEW",
                "execute",
                None,
                now_legacy - 100,
                now_legacy - 100,
            ),
        )
        aid_legacy = int(conn.execute("SELECT id FROM artifact_versions").fetchone()["id"])
        conn.commit()
    finally:
        conn.close()
    upgraded = invmod.LocalInventory(db)
    r_up = recheck_mod.recheck(
        upgraded, snapshot=snap_r(1, [], issued=NOW), trust=trust, now=NOW + 60
    )
    rest_up = upgraded.active_restrictions(aid_legacy)
    check(
        "migration: schema 2 inventory upgrades and preserves legacy restriction",
        upgraded.schema_version_now() == invmod.SCHEMA_VERSION
        and r_up["deltas"][0]["new_action"] == "REVIEW"
        and upgraded.show(aid_legacy)["current_action"] == "REVIEW"
        and rest_up
        and rest_up[0]["code"] == "restriction_unresolved",
        (
            upgraded.schema_version_now(),
            r_up["deltas"],
            upgraded.show(aid_legacy)["current_action"],
            rest_up,
        ),
    )


with tempfile.TemporaryDirectory() as td:
    td = Path(td)
    home, get, restore = staged_env(td, c1_files, git_paths={"config.json"})
    try:
        rc, doc, report = get(["hf://owner/model", "--json", "@JSON"])
        check("mixed Git/LFS verified", rc == 0, doc.get("result", {}).get("gaps"))
        job = doc["storage_id"]
        rc, doc, report = get(["--from-id", job, "--offline", "--json", "@JSON"])
        rr, rv, verified = receipt_issue_verify(td, report)
        check(
            "mixed staged offline receipt",
            rc == 0 and verified.get("authorized"),
            (rr.stderr, verified),
        )
        bp = blob_path_for(home, c1_files["config.json"])
        bp.chmod(0o600)
        bp.write_bytes(b"x" * bp.stat().st_size)
        rc, doc, _ = get(["--from-id", job, "--offline", "--json", "@JSON"])
        check("modified Git blob held", rc != 0 and "INTEGRITY_MISMATCH" in json.dumps(doc))
    finally:
        restore()

sys.exit(fail)

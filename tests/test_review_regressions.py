#!/usr/bin/env python3
"""Regression tests for independent review findings (P0/P1)."""

import base64
import hashlib
import io
import json
import os
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import repobeagle.cli as cli
import repobeagle.intelligence as intel
import repobeagle.local_inventory as invmod
import repobeagle.oci_adapter as oci
import repobeagle.org_policy as orgp
import repobeagle.receipts as rc
import repobeagle.recheck as recheck_mod
import repobeagle.scanners as scanners
from repobeagle.acquire import AcquireRequest, AcquireResult
from repobeagle.contracts import Manifest, ManifestEntry
from repobeagle.decisions import decide
from repobeagle.policy_context import PolicyContext
from repobeagle.store import Store
from repobeagle.transport import Response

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


# C2: checks require actual inspection events, not integrity verification alone
with tempfile.TemporaryDirectory() as td:
    td = Path(td)
    store = Store(td / "state")
    data = b"artifact-bytes"
    rec = store.put_bytes(data)
    digest = rec.digest
    manifest = Manifest(
        origin="https://example.test/a",
        target_id="pkg",
        requested_ref="1.0",
        resolved_revision="rev1",
        resolver="test",
        resolver_version="1",
        entries=[ManifestEntry(path="pkg.tgz", digest=digest, size=len(data))],
    )
    result = AcquireResult(
        state="verified",
        job_id="job1",
        manifest=manifest.to_dict(),
        manifest_digest=manifest.digest(),
        blobs=[
            {"digest": digest, "size": len(data), "verified": True, "path_in_manifest": "pkg.tgz"}
        ],
        estimate={"files": 1, "bytes": len(data)},
    )
    req = AcquireRequest(
        scheme="test", origin=manifest.origin, target_id="pkg", policy=PolicyContext()
    )
    facts, _ = cli._model_get_facts(manifest, result, None, None, store, req)
    check(
        "C2: integrity alone does not complete static-scanners",
        facts["checks"]["static-scanners"]["status"] != "complete",
        facts["checks"]["static-scanners"],
    )
    check(
        "C2: integrity alone does not complete offline-consumption",
        facts["checks"]["offline-consumption"]["status"] != "complete",
        facts["checks"]["offline-consumption"],
    )
    cli._record_inspection(result, "npm", True, container=True, members=True, extract_plan=True)
    cli._record_offline_consumption(result, True)
    facts2, _ = cli._model_get_facts(manifest, result, None, None, store, req)
    check(
        "C2: completed inspection events complete checks",
        facts2["checks"]["static-scanners"]["status"] == "complete"
        and facts2["checks"]["offline-consumption"]["status"] == "complete"
        and facts2["checks"]["container-supported"]["status"] == "complete",
        facts2["checks"],
    )

# C1: runner decision facts require bound entry point, inspection and offline consumption
with tempfile.TemporaryDirectory() as td:
    td = Path(td)
    manifest = Manifest(
        origin="https://example.test/a",
        target_id="pkg",
        requested_ref="1",
        resolved_revision="r1",
        resolver="npm",
        resolver_version="1",
        entries=[ManifestEntry(path="pkg.tgz", digest=sha(b"x"), size=1)],
    )
    staged = AcquireResult(
        state="verified",
        job_id="j",
        manifest=manifest.to_dict(),
        manifest_digest=manifest.digest(),
        blobs=[{"digest": sha(b"x"), "verified": True}],
    )
    doc = {
        "verdict": "GREEN",
        "findings": [],
        "meta": {"profile": "balanced", "complete": True, "scope": {"mode": "full"}},
    }
    sealed = {"staged": staged, "manifest": manifest, "dependencies_resolved": True}
    bad_binding = {"supported": False, "argv": [], "advisory": False}
    d0 = decide(
        "execute",
        {"digest": sha(b"x")},
        cli._runner_decision_facts(sealed, bad_binding, doc),
        PolicyContext(),
    )
    check(
        "C1: missing sealed binding yields INSUFFICIENT, never ALLOW",
        d0.outcome == "INSUFFICIENT" and "entry-point" in d0.missing_checks,
        d0.to_dict(),
    )
    cli._record_inspection(
        staged,
        "npm",
        True,
        container=True,
        members=True,
        extract_plan=True,
        details={"artifact_digest": sha(b"x")},
    )
    cli._record_offline_consumption(staged, True, {"artifact_digest": sha(b"x")})
    good_binding = {"supported": True, "argv": ["node", "/private/bin"], "advisory": False}
    d_partial = decide(
        "execute",
        {"digest": sha(b"x")},
        cli._runner_decision_facts(sealed, good_binding, doc),
        PolicyContext(),
    )
    check(
        "C1: generic inspection does not satisfy static/capability/runtime binding evidence",
        d_partial.outcome == "INSUFFICIENT"
        and "static-checks" in d_partial.missing_checks
        and "capabilities" in d_partial.missing_checks,
        d_partial.to_dict(),
    )
    env_digest = "sha256:" + "e" * 64
    cli._record_event(
        staged,
        "static_scan",
        True,
        {
            "artifact_digest": sha(b"x"),
            "files_scanned": 1,
            "inspected": 1,
            "skipped": 0,
            "failed": 0,
            "complete": True,
            "environment_digest": env_digest,
            "findings": [],
        },
    )
    cli._record_event(
        staged,
        "capability_analysis",
        True,
        {
            "artifact_digest": sha(b"x"),
            "complete": True,
            "environment_digest": env_digest,
            "capabilities": [],
        },
    )
    cli._record_event(
        staged,
        "runtime_binding",
        True,
        {
            "artifact_digest": sha(b"x"),
            "action": "execute",
            "argv": ["node", "/private/bin"],
            "supported": True,
            "advisory": False,
            "runtime_identity": "node:/private/bin:123:456",
            "environment_digest": env_digest,
        },
    )
    d1 = decide(
        "execute",
        {"digest": sha(b"x")},
        cli._runner_decision_facts(sealed, good_binding, doc),
        PolicyContext(),
    )
    check(
        "C1: authentic decision ALLOW requires independent inspection, capability, static and runtime binding evidence",
        d1.outcome == "ALLOW",
        d1.to_dict(),
    )

# C3: cached org policy is revalidated against current scope and trust
SEED = bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
signer = rc.LocalKeySigner(SEED, issuer="org-issuer")
trust = rc.TrustStore(
    [
        {
            "key_id": signer.key_id,
            "public_key": signer.public_key.hex(),
            "status": "active",
            "issuer": "org-issuer",
        }
    ]
)
NOW = 1767225600.0
bundle = orgp.sign_bundle(
    orgp.build_bundle(
        bundle_id="b1",
        organization="org-a",
        tenant="org-a",
        issuer="org-issuer",
        audience="ci",
        platform="linux/amd64",
        project="proj",
        sequence=1,
        now=NOW,
        ttl_seconds=86400,
    ),
    signer,
)
with tempfile.TemporaryDirectory() as td:
    td = Path(td)
    cache_root = td / "cache"
    trust_file = td / "trust.json"
    trust_file.write_text(json.dumps(trust.to_dict()))
    bundle_file = td / "bundle.json"
    bundle_file.write_text(json.dumps(bundle))
    ok_load = orgp.load_org_policy(
        bundle_path=bundle_file,
        trust_path=trust_file,
        cache_root=cache_root,
        tenant="org-a",
        audience="ci",
        platform="linux/amd64",
        project="proj",
        required=True,
        now=NOW + 60,
    )
    check(
        "C3: trusted in-scope bundle accepted and cached",
        ok_load["available"] and not ok_load["hold"],
        ok_load,
    )
    wrong_project = orgp.load_org_policy(
        cache_root=cache_root,
        trust_path=trust_file,
        tenant="org-a",
        audience="ci",
        platform="linux/amd64",
        project="other",
        required=True,
        now=NOW + 60,
    )
    check(
        "C3: cached policy rejected for changed project scope",
        not wrong_project["available"] and wrong_project["hold"],
        wrong_project,
    )
    other_signer = rc.LocalKeySigner(bytes.fromhex("11" * 32), issuer="org-issuer")
    other_trust = rc.TrustStore(
        [
            {
                "key_id": other_signer.key_id,
                "public_key": other_signer.public_key.hex(),
                "status": "active",
                "issuer": "org-issuer",
            }
        ]
    )
    other_trust_file = td / "other-trust.json"
    other_trust_file.write_text(json.dumps(other_trust.to_dict()))
    wrong_trust = orgp.load_org_policy(
        cache_root=cache_root,
        trust_path=other_trust_file,
        tenant="org-a",
        audience="ci",
        platform="linux/amd64",
        project="proj",
        required=True,
        now=NOW + 60,
    )
    check(
        "C3: cached policy rejected for unrecognized signer",
        not wrong_trust["available"] and wrong_trust["hold"],
        wrong_trust,
    )
    no_trust = orgp.load_org_policy(
        cache_root=cache_root,
        tenant="org-a",
        audience="ci",
        platform="linux/amd64",
        project="proj",
        required=True,
        now=NOW + 60,
    )
    check(
        "C3: cached policy without pinned trust is held",
        not no_trust["available"] and no_trust["hold"],
        no_trust,
    )

# C4: batch aggregates consumer decisions and exits non-zero on insufficient policy
with tempfile.TemporaryDirectory() as td:
    td = Path(td)
    entries = td / "entries.txt"
    entries.write_text("tests/fixtures/control-clean\n")
    outdir = td / "out"
    r = run_cli(
        "batch",
        str(entries),
        "--json",
        str(outdir),
        "--org-policy-cache",
        str(td / "empty-cache"),
        "--org-tenant",
        "org-a",
        "--org-require-policy",
        "--no-docker",
        "--no-osv",
        "--no-trust",
        "--no-cache",
        "--no-color",
    )
    batch_doc = json.loads((outdir / "batch.json").read_text())
    check(
        "C4: batch with mandatory missing policy does not report ALLOW/GREEN success",
        r.returncode != 0
        and batch_doc.get("decision") == "INSUFFICIENT"
        and batch_doc["entries"][0]["decision"]["outcome"] == "INSUFFICIENT",
        (r.returncode, batch_doc.get("decision"), batch_doc["entries"][0].get("decision")),
    )

# C5: receipts derive BLOCK from report and handle real consumer report without float crash
with tempfile.TemporaryDirectory() as td:
    td = Path(td)
    key_file = td / "key.hex"
    key_file.write_text(SEED.hex())
    subject = "sha256:" + "a" * 64
    blocked_report = td / "blocked.json"
    blocked_report.write_text(
        json.dumps(
            {
                "schema": "report",
                "schema_version": 2,
                "action": "execute",
                "verdict": "RED",
                "decision": {
                    "outcome": "BLOCK",
                    "action": "execute",
                    "policy_digest": "sha256:" + "b" * 64,
                    "enforcement": "enforced",
                    "subject_digest": subject,
                    "missing_checks": [],
                },
                "meta": {
                    "origin": "local://repo",
                    "resolved_revision": "abc",
                    "artifact_digest": subject,
                    "policy_digest": "sha256:" + "b" * 64,
                    "tools": {"gitleaks": {"seconds": 0.3, "version": "8.30.1"}},
                },
            }
        )
    )
    receipt_path = td / "blocked.receipt.json"
    r = run_cli(
        "receipt",
        "issue",
        "--report",
        str(blocked_report),
        "--key",
        str(key_file),
        "--out",
        str(receipt_path),
        "--bundle",
        str(td / "b.json"),
    )
    payload = json.loads(receipt_path.read_text()) if receipt_path.exists() else {}
    check(
        "C5: receipt derives BLOCK from report decision",
        r.returncode == 0
        and payload.get("result") == "BLOCK"
        and payload.get("enforcement_state") == "enforced"
        and payload["scanner_versions"]["gitleaks"] == "8.30.1",
        (r.returncode, r.stderr, payload.get("result")),
    )
    scan_report = td / "scan.json"
    rs = run_cli(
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
    scan_doc = json.loads(scan_report.read_text())
    receipt2 = td / "scan.receipt.json"
    r2 = run_cli(
        "receipt",
        "issue",
        "--report",
        str(scan_report),
        "--key",
        str(key_file),
        "--out",
        str(receipt2),
        "--bundle",
        str(td / "b2.json"),
    )
    payload2 = json.loads(receipt2.read_text()) if receipt2.exists() else {}
    check(
        "C5: genuine consumer scan issues receipt without float canonicalization crash",
        r2.returncode == 0
        and payload2.get("result") == "BLOCK"
        and isinstance(payload2.get("scanner_versions"), dict)
        and payload2["scanner_versions"].get("repobeagle") == scan_doc["version"]
        and "gitleaks" not in payload2["scanner_versions"],
        (r2.returncode, r2.stderr, payload2.get("result")),
    )

# H1: package sealing entry point has required imports and uses NpmRef.spec
with tempfile.TemporaryDirectory() as td:
    td = Path(td)
    pkg_json = {"name": "pkg", "version": "1.0.0", "bin": {"pkg": "bin/pkg.js"}}

    def make_tgz(files):
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w:gz") as tf:
            for name, content in files.items():
                data = content if isinstance(content, bytes) else content.encode()
                info = tarfile.TarInfo("package/" + name)
                info.size = len(data)
                tf.addfile(info, io.BytesIO(data))
        return buf.getvalue()

    tarball = make_tgz(
        {"package.json": json.dumps(pkg_json), "bin/pkg.js": "#!/usr/bin/env node\n"}
    )
    sri = "sha512-" + base64.b64encode(hashlib.sha512(tarball).digest()).decode()
    packument = {
        "name": "pkg",
        "dist-tags": {"latest": "1.0.0"},
        "versions": {
            "1.0.0": {
                "name": "pkg",
                "version": "1.0.0",
                "dist": {
                    "tarball": "https://registry.npmjs.org/pkg/-/pkg-1.0.0.tgz",
                    "integrity": sri,
                },
                "bin": {"pkg": "bin/pkg.js"},
            }
        },
    }

    class FakeNpmTransport:
        def fetch_json(self, url, max_bytes=0):
            return packument

        def fetch(self, url, **kwargs):
            return Response(200, {}, tarball, url, len(tarball))

    orig_transport = cli.Transport
    cli.Transport = lambda **kw: FakeNpmTransport()
    try:
        store = Store(td / "state")
        sealed, err = cli._seal_runner_package(
            "npm", ["npx", "-y", "pkg@1.0.0"], store, td / "work"
        )
    finally:
        cli.Transport = orig_transport
    insp_ev, insp_details = (
        cli._last_event_details(sealed["staged"], "inspection", sealed.get("digest") or "")
        if sealed
        else (None, {})
    )
    check(
        "H1: real package sealing resolves, stages, inspects and seals npm package",
        sealed is not None
        and sealed.get("manifest") is not None
        and sealed.get("staged") is not None
        and any(e.get("kind") == "inspection" for e in sealed["staged"].events)
        and insp_ev is not None
        and insp_details.get("artifact_digest") == sealed.get("digest"),
        (err, insp_ev),
    )


# H2: OCI registry uses the shared fetch transport contract (no request method)
class FetchOnlyTransport:
    def __init__(self):
        self.calls = 0

    def fetch(self, url, *, headers=None, timeout=30, max_bytes=None, **kwargs):
        self.calls += 1
        if "auth.test" in url:
            body = json.dumps({"token": "tok:repo/app"}).encode()
            return Response(200, {"Content-Type": "application/json"}, body, url, len(body))
        auth = (headers or {}).get("Authorization")
        if auth != "Bearer tok:repo/app":
            challenge = 'Bearer realm="https://auth.test/token",service="registry.test",scope="repository:repo/app:pull"'
            return Response(401, {"WWW-Authenticate": challenge}, b"", url, 0)
        return Response(404, {}, b"", url, 0)


transport_fetch = FetchOnlyTransport()
reg = oci.OCIRegistry(transport_fetch)
try:
    reg.fetch_manifest(oci.OCIRef("registry.test", "repo/app"), "latest")
    check("H2: fetch-only transport reaches registry", False)
except Exception as ex:
    check(
        "H2: OCI uses fetch() rather than nonexistent request()",
        transport_fetch.calls >= 1 and "request" not in str(ex).lower(),
        (transport_fetch.calls, ex),
    )

# H3: failed container startup is not reported as complete instrumentation
with tempfile.TemporaryDirectory() as td:
    td = Path(td)
    src = td / "src"
    src.mkdir()
    (src / "package.json").write_text(
        json.dumps({"name": "x", "scripts": {"postinstall": "echo hi"}})
    )
    orig_run = scanners.subprocess.run
    scanners.subprocess.run = lambda *a, **k: subprocess.CompletedProcess(a[0], 125, "", "")
    try:
        evidence, info = scanners.run_trace(
            src,
            td / "out",
            isolation={"supported": True, "runtime": "runsc", "image": "img@sha256:" + "a" * 64},
        )
    finally:
        scanners.subprocess.run = orig_run
    check(
        "H3: exit 125 startup failure reports incomplete instrumentation and failed runtime state",
        info["instrumentation_complete"] is False
        and info["states"]["runtime_started"] is False
        and "failed to start" in info["cleanup"],
        info,
    )

# H4: documented git acquisition target forms resolve
check(
    "H4: github.com target normalized to git scheme",
    cli._normalize_get_target("github.com/owner/project") == "git://github.com/owner/project",
)
origin, target_id = cli._git_origin_from_target("git://github.com/owner/project")
check(
    "H4: github target maps to immutable git origin",
    origin == "https://github.com/owner/project.git" and target_id == "github.com/owner/project",
    (origin, target_id),
)
if subprocess.run(["git", "--version"], capture_output=True).returncode == 0:
    with tempfile.TemporaryDirectory() as td:
        td = Path(td)
        repo = td / "repo"
        repo.mkdir()
        subprocess.run(["git", "init", "-q"], cwd=repo, check=True)
        subprocess.run(["git", "config", "user.email", "t@example.test"], cwd=repo, check=True)
        subprocess.run(["git", "config", "user.name", "t"], cwd=repo, check=True)
        (repo / "README.md").write_text("hello\n")
        subprocess.run(["git", "add", "."], cwd=repo, check=True)
        subprocess.run(["git", "commit", "-qm", "init"], cwd=repo, check=True)
        out = td / "get.json"
        r = run_cli("get", "git+file://" + str(repo), "--dry-run", "--json", str(out), "--no-color")
        doc = json.loads(out.read_text()) if out.exists() else {}
        check(
            "H4: get git URL resolves immutable commit and dry-run preflight",
            r.returncode == 0
            and doc.get("state") == "preflight"
            and len(doc.get("identity", {}).get("resolved_revision") or "") == 40,
            (r.returncode, r.stderr, doc.get("identity")),
        )

# H5: run --consumer is accepted and returns structured would-execute information; force cannot override
p = cli.build_parser().parse_args(["run", "--consumer", "--", "hf", "download", "owner/model"])
check(
    "H5: run --consumer accepted for model downloader",
    p.consumer is True and p.command[-3:] == ["hf", "download", "owner/model"],
    p.command,
)
with tempfile.TemporaryDirectory() as td:
    td = Path(td)
    out = td / "run.json"
    r = run_cli(
        "run",
        "--consumer",
        "--dry-run",
        "--repo",
        "tests/fixtures/control-clean",
        "--no-docker",
        "--no-osv",
        "--no-trust",
        "--no-cache",
        "--json",
        str(out),
        "--",
        sys.executable,
        "-c",
        "print('SHOULD-NOT-RUN')",
    )
    doc = json.loads(out.read_text()) if out.exists() else {}
    stdout_doc = json.loads(r.stdout.strip().splitlines()[-1]) if r.stdout.strip() else {}
    check(
        "H5: consumer dry-run emits structured would-execute result",
        r.returncode in (0, 1, 3)
        and doc.get("schema") == "run-result"
        and doc.get("executed") is False
        and "would_execute" in doc
        and stdout_doc.get("status") == "dry_run"
        and stdout_doc.get("executed") is False,
        (r.returncode, r.stdout, r.stderr, doc),
    )

# T26: multi-component inventory identity and requested/outcome separation
with tempfile.TemporaryDirectory() as td:
    td = Path(td)
    store = Store(td / "state")
    a, b = b"component-a", b"component-b"
    rec_a, rec_b = store.put_bytes(a), store.put_bytes(b)
    manifest = Manifest(
        origin="hf://example/model",
        target_id="model",
        requested_ref="main",
        resolved_revision="r1",
        resolver="hf",
        resolver_version="1",
        entries=[
            ManifestEntry(path="a.bin", digest=rec_a.digest, size=len(a)),
            ManifestEntry(path="b.bin", digest=rec_b.digest, size=len(b)),
        ],
    )
    result = AcquireResult(
        state="verified",
        job_id="j",
        manifest=manifest.to_dict(),
        manifest_digest=manifest.digest(),
        blobs=[
            {"digest": rec_a.digest, "size": len(a), "verified": True, "path_in_manifest": "a.bin"},
            {"digest": rec_b.digest, "size": len(b), "verified": True, "path_in_manifest": "b.bin"},
        ],
    )
    inv = invmod.LocalInventory(td / "state" / "inventory.sqlite3")
    regd = inv.register_verified_acquisition(
        manifest, result, store, current_action="ALLOW", requested_action="install"
    )
    shown = inv.show(regd["artifact_id"])
    comps = shown["components"]
    check(
        "T26: multi-component artifact has manifest identity and distinct component digests",
        len(comps) == 2
        and {c["digest"] for c in comps} == {rec_a.digest, rec_b.digest}
        and shown["digest"] == manifest.digest()
        and shown["requested_action"] == "install"
        and shown["current_action"] == "ALLOW",
        shown,
    )

# T27: reassessment cannot restore ALLOW from INSUFFICIENT without new evidence; unauthenticated intelligence rejected
with tempfile.TemporaryDirectory() as td:
    td = Path(td)
    inv = invmod.LocalInventory(td / "state" / "inventory.sqlite3")
    data = b"insufficient"
    p = td / "f.bin"
    p.write_bytes(data)
    art = inv.register_artifact(
        sha(data),
        ecosystem="file",
        current_action="INSUFFICIENT",
        requested_action="install",
        locations=[str(p)],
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
    res = recheck_mod.recheck(inv, snapshot=snap, trust=trust, now=NOW + 60)
    check(
        "T27: insufficient action stays INSUFFICIENT after reassessment",
        inv.show(art["artifact_id"])["current_action"] == "INSUFFICIENT"
        and res["deltas"][0]["new_action"] == "INSUFFICIENT",
        (res["deltas"], inv.show(art["artifact_id"])["current_action"]),
    )
    istore = intel.IntelligenceStore(td / "intel")
    istore.publish(snap, trust, now=NOW + 60)
    loaded = istore.load(trust=None, now=NOW + 60)
    check(
        "T27: cached intelligence without trust is not authenticated",
        loaded.get("valid") is False and loaded.get("authenticated") is False,
        loaded.get("verification"),
    )

sys.exit(fail)

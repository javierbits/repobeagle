#!/usr/bin/env python3
"""T28: signed organization policy bundles, tenant isolation, cache, decisions and MCP contract."""

import json
import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from repobeagle.decisions import decide
from repobeagle.org_policy import (
    OrgPolicyCache,
    build_bundle,
    load_org_policy,
    sign_bundle,
    validate_exception,
    verify_bundle,
)
from repobeagle.policy_context import (
    PolicyContext,
    apply_trusted_exceptions,
    resolve_policy_context,
    target_annotations,
)
from repobeagle.receipts import LocalKeySigner, TrustStore

fail = 0


def check(name, ok, detail=""):
    global fail
    print(("PASS " if ok else "FAIL ") + name + (f" — {detail}" if detail and not ok else ""))
    if not ok:
        fail = 1


def iso(ts: float) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(ts))


SEED_A = bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
SEED_B = bytes.fromhex("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb")
signer_a = LocalKeySigner(SEED_A, issuer="org-a-issuer")
signer_b = LocalKeySigner(SEED_B, issuer="org-b-issuer")
NOW = 1767225600.0
DAY = 86400.0
DIGEST = "sha256:" + "a" * 64
ALL_CHECKS = {
    c: {"status": "complete"}
    for c in ("origin-transfer-policy", "safe-staging", "resource-budget", "bounded-selection")
}
FACTS = {"checks": ALL_CHECKS, "risk_verdict": "GREEN", "findings": []}


def make_bundle(
    org="org-a",
    signer=signer_a,
    *,
    sequence=1,
    tenant=None,
    audience="ci",
    platform="linux/amd64",
    project="proj",
    expires=None,
    min_scanner="",
    min_ruleset="",
    actions=None,
    rules=None,
    registries=None,
    signer_ids=None,
    exception_issuers=None,
    max_exception_lifetime=3600,
    offline_grace=0,
    revoked=False,
    issued=None,
):
    doc = build_bundle(
        bundle_id=f"{org}-policy-{sequence}",
        organization=org,
        tenant=tenant or org,
        issuer=signer.issuer,
        audience=audience,
        platform=platform,
        project=project,
        sequence=sequence,
        issued_at=iso(issued if issued is not None else NOW),
        expires_at=iso(expires if expires is not None else NOW + DAY),
        min_scanner_version=min_scanner,
        min_ruleset_version=min_ruleset,
        approved_registries=registries or ["registry.example.test"],
        signer_identities=signer_ids or [signer.key_id],
        action_requirements=actions
        or {"download": {"deny": True, "reason": "org policy denies download"}},
        permitted_exception_issuers=exception_issuers or ["security@org.example"],
        max_exception_lifetime_seconds=max_exception_lifetime,
        rules=rules or {"some-rule": "high"},
        offline_grace_seconds=offline_grace,
        revoked=revoked,
        now=NOW,
    )
    return sign_bundle(doc, signer)


def trust_for(*signers):
    return TrustStore(
        [
            {
                "key_id": s.key_id,
                "public_key": s.public_key.hex(),
                "status": "active",
                "issuer": s.issuer,
            }
            for s in signers
        ]
    )


trust_a = trust_for(signer_a)
trust_b = trust_for(signer_b)

# bundle verification: signature, scope, validity, min versions
bundle_a = make_bundle()
v = verify_bundle(
    bundle_a,
    trust_a,
    audience="ci",
    platform="linux/amd64",
    project="proj",
    tenant="org-a",
    now=NOW + 60,
    client_version="1.205.1",
    ruleset_version="r1",
)
check(
    "signed org bundle verifies with scope and issuer",
    v["valid"] and v["authentic"] and v["trust"] and v["scope_ok"] and v["fresh"],
    v,
)
for label, kwargs, reason in [
    ("audience mismatch", {"audience": "other"}, "audience_mismatch"),
    ("platform mismatch", {"platform": "darwin/arm64"}, "platform_mismatch"),
    ("project mismatch", {"project": "other"}, "project_mismatch"),
    ("tenant mismatch", {"tenant": "org-b"}, "tenant_mismatch"),
    ("old client", {"client_version": "1.0.0"}, "unsupported_old_client"),
]:
    if label == "old client":
        b_old = make_bundle(min_scanner="9.0.0")
        res = verify_bundle(
            b_old,
            trust_a,
            audience="ci",
            platform="linux/amd64",
            project="proj",
            tenant="org-a",
            now=NOW + 60,
            client_version="1.205.1",
        )
    else:
        res = verify_bundle(
            bundle_a,
            trust_a,
            now=NOW + 60,
            **{
                k: (
                    kwargs[k]
                    if k in kwargs
                    else {
                        "audience": "ci",
                        "platform": "linux/amd64",
                        "project": "proj",
                        "tenant": "org-a",
                    }[k]
                )
                for k in ("audience", "platform", "project", "tenant")
            },
        )
    check(f"{label} rejected", not res["valid"] and reason in res["reasons"], res)
b_rs = make_bundle(min_ruleset="2.0")
res_rs = verify_bundle(
    b_rs,
    trust_a,
    audience="ci",
    platform="linux/amd64",
    project="proj",
    tenant="org-a",
    now=NOW + 60,
    ruleset_version="1.0",
)
check(
    "minimum ruleset version enforced",
    not res_rs["valid"] and "ruleset_too_old" in res_rs["reasons"],
    res_rs,
)
b_revoked = make_bundle(revoked=True)
res_rev = verify_bundle(
    b_revoked,
    trust_a,
    audience="ci",
    platform="linux/amd64",
    project="proj",
    tenant="org-a",
    now=NOW + 60,
)
check(
    "revoked policy rejected",
    not res_rev["valid"] and "policy_revoked" in res_rev["reasons"],
    res_rev,
)
res_unknown = verify_bundle(
    bundle_a,
    trust_b,
    audience="ci",
    platform="linux/amd64",
    project="proj",
    tenant="org-a",
    now=NOW + 60,
)
check(
    "unknown signer / cross-org trust rejected",
    not res_unknown["valid"] and "unknown_signer" in res_unknown["reasons"],
    res_unknown,
)
b_ids = make_bundle(signer_ids=[signer_b.key_id])
res_ids = verify_bundle(
    b_ids,
    trust_a,
    audience="ci",
    platform="linux/amd64",
    project="proj",
    tenant="org-a",
    now=NOW + 60,
)
check(
    "signer identity not permitted rejected",
    not res_ids["valid"] and "signer_identity_not_permitted" in res_ids["reasons"],
    res_ids,
)
# tampered payload invalidates signature
tampered = dict(bundle_a, action_requirements={"download": {"deny": False}})
res_tamper = verify_bundle(
    tampered,
    trust_a,
    audience="ci",
    platform="linux/amd64",
    project="proj",
    tenant="org-a",
    now=NOW + 60,
)
check(
    "tampered bundle fails signature",
    not res_tamper["valid"] and "signature_invalid" in res_tamper["reasons"],
    res_tamper,
)

# rotation and revocation of trust roots
rot_trust = trust_for(signer_a, signer_b)
b1 = make_bundle(
    org="org-r", signer=signer_a, sequence=1, tenant="org-r", issued=NOW, expires=NOW + 3 * DAY
)
check(
    "old key bundle before rotation valid",
    verify_bundle(
        b1,
        rot_trust,
        audience="ci",
        platform="linux/amd64",
        project="proj",
        tenant="org-r",
        now=NOW + 60,
    )["valid"],
)
rot_trust.rotate(signer_a.key_id, signer_b.key_id, at=iso(NOW + 3600))
check(
    "old key bundle issued before rotation remains valid",
    verify_bundle(
        b1,
        rot_trust,
        audience="ci",
        platform="linux/amd64",
        project="proj",
        tenant="org-r",
        now=NOW + 7200,
    )["valid"],
)
b1_late = make_bundle(
    org="org-r",
    signer=signer_a,
    sequence=2,
    tenant="org-r",
    issued=NOW + 7200,
    expires=NOW + 3 * DAY,
)
res_late = verify_bundle(
    b1_late,
    rot_trust,
    audience="ci",
    platform="linux/amd64",
    project="proj",
    tenant="org-r",
    now=NOW + 7300,
)
check(
    "old key after rotation rejected",
    not res_late["valid"] and "rotated_key_used_after_rotation" in res_late["reasons"],
    res_late,
)
b2 = make_bundle(
    org="org-r",
    signer=signer_b,
    sequence=3,
    tenant="org-r",
    issued=NOW + 7200,
    expires=NOW + 3 * DAY,
)
check(
    "new key after rotation accepted",
    verify_bundle(
        b2,
        rot_trust,
        audience="ci",
        platform="linux/amd64",
        project="proj",
        tenant="org-r",
        now=NOW + 7300,
    )["valid"],
)
revoked_trust = TrustStore(
    [
        {
            "key_id": signer_a.key_id,
            "public_key": signer_a.public_key.hex(),
            "status": "revoked",
            "issuer": signer_a.issuer,
        }
    ]
)
res_rk = verify_bundle(
    bundle_a,
    revoked_trust,
    audience="ci",
    platform="linux/amd64",
    project="proj",
    tenant="org-a",
    now=NOW + 60,
)
check(
    "revoked trust root rejected",
    not res_rk["valid"] and "revoked_trust_root" in res_rk["reasons"],
    res_rk,
)

# exception validation: issuer, expiry, max lifetime
bundle_exc = make_bundle(exception_issuers=["security@org.example"], max_exception_lifetime=3600)
ok_exc = {
    "issuer": "security@org.example",
    "issued_at": iso(NOW),
    "expires_at": iso(NOW + 1800),
    "digest": DIGEST,
    "action": "download",
    "tenant": "org-a",
}
check(
    "valid scoped exception accepted", validate_exception(ok_exc, bundle_exc, now=NOW + 60)["valid"]
)
for label, exc, code in [
    ("expired exception", {**ok_exc, "expires_at": iso(NOW - 10)}, "exception_expired"),
    (
        "unpermitted issuer",
        {**ok_exc, "issuer": "attacker@evil.example"},
        "exception_issuer_not_permitted",
    ),
    (
        "lifetime too long",
        {**ok_exc, "expires_at": iso(NOW + 7200)},
        "exception_lifetime_exceeds_policy",
    ),
]:
    r = validate_exception(exc, bundle_exc, now=NOW + 60)
    check(f"{label} rejected", not r["valid"] and code in r["reasons"], r)
# apply_trusted_exceptions enforces permitted issuer and max lifetime
ctx = PolicyContext(
    permitted_exception_issuers=["security@org.example"], max_exception_lifetime_seconds=3600
)
ctx.suppressions = [
    {
        "rule": "bad-rule-ok",
        "reason": "ok",
        "expires_at": iso(NOW + 1800),
        "issued_at": iso(NOW),
        "issuer": "security@org.example",
    },
    {
        "rule": "bad-rule-issuer",
        "reason": "bad issuer",
        "expires_at": iso(NOW + 1800),
        "issued_at": iso(NOW),
        "issuer": "attacker",
    },
    {
        "rule": "bad-rule-long",
        "reason": "too long",
        "expires_at": iso(NOW + 7200),
        "issued_at": iso(NOW),
        "issuer": "security@org.example",
    },
]
findings = [
    {"rule": "bad-rule-ok", "severity": "high", "title": "bad-rule-ok: x", "file": "a", "line": 1},
    {
        "rule": "bad-rule-issuer",
        "severity": "high",
        "title": "bad-rule-issuer: x",
        "file": "b",
        "line": 1,
    },
    {
        "rule": "bad-rule-long",
        "severity": "high",
        "title": "bad-rule-long: x",
        "file": "c",
        "line": 1,
    },
]
active, suppressed, expired, notes = apply_trusted_exceptions(
    findings, ctx, clock=NOW + 60, subject_digest=DIGEST, action="download"
)
check(
    "only permitted, bounded, unexpired exception applies",
    len(active) == 2
    and len(suppressed) == 1
    and any("issuer" in n for n in notes)
    and any("lifetime" in n for n in notes),
    (len(active), len(suppressed), notes),
)

# cache: tenant isolation, replay, rollback, freshness, offline grace, missing mandatory hold
with tempfile.TemporaryDirectory() as td:
    td = Path(td)
    cache_root = td / "cache"
    cache_a = OrgPolicyCache(cache_root, tenant="org-a")
    cache_b = OrgPolicyCache(cache_root, tenant="org-b")
    check(
        "per-tenant caches use separate private paths",
        cache_a.dir != cache_b.dir and oct(cache_a.dir.stat().st_mode & 0o777) == "0o700",
    )
    acc1 = cache_a.accept(
        bundle_a,
        trust_a,
        audience="ci",
        platform="linux/amd64",
        project="proj",
        tenant="org-a",
        now=NOW,
    )
    check(
        "bundle accepted into tenant A cache with private file",
        acc1["accepted"]
        and cache_a.path.is_file()
        and oct(cache_a.path.stat().st_mode & 0o777) == "0o600"
        and not cache_b.path.exists(),
        acc1,
    )
    check("tenant B cache is empty", not cache_b.load(now=NOW)["available"])
    cross = cache_b.accept(
        bundle_a,
        trust_a,
        audience="ci",
        platform="linux/amd64",
        project="proj",
        tenant="org-b",
        now=NOW,
    )
    check(
        "cross-tenant bundle rejected",
        not cross["accepted"]
        and cross["reason"] == "tenant_mismatch"
        and not cache_b.path.exists(),
        cross,
    )
    replay = cache_a.accept(
        bundle_a,
        trust_a,
        audience="ci",
        platform="linux/amd64",
        project="proj",
        tenant="org-a",
        now=NOW + 10,
    )
    check(
        "replaying same bundle is idempotent",
        replay["accepted"] and replay.get("replay") is True and cache_a.meta()["sequence"] == 1,
        replay,
    )
    conflict_b = sign_bundle(
        build_bundle(
            bundle_id="org-a-policy-1",
            organization="org-a",
            tenant="org-a",
            issuer=signer_a.issuer,
            audience="ci",
            platform="linux/amd64",
            project="proj",
            sequence=1,
            issued_at=iso(NOW),
            expires_at=iso(NOW + DAY),
            action_requirements={"download": {"deny": False}},
            now=NOW,
        ),
        signer_a,
    )
    conflict = cache_a.accept(
        conflict_b,
        trust_a,
        audience="ci",
        platform="linux/amd64",
        project="proj",
        tenant="org-a",
        now=NOW + 20,
    )
    check(
        "same-sequence different content rejected",
        not conflict["accepted"] and conflict["reason"] == "policy_sequence_conflict",
        conflict,
    )
    b2a = make_bundle(sequence=2, actions={"download": {"deny": False}})
    acc2 = cache_a.accept(
        b2a,
        trust_a,
        audience="ci",
        platform="linux/amd64",
        project="proj",
        tenant="org-a",
        now=NOW + 30,
    )
    check("higher sequence accepted", acc2["accepted"] and cache_a.meta()["sequence"] == 2)
    old = cache_a.accept(
        bundle_a,
        trust_a,
        audience="ci",
        platform="linux/amd64",
        project="proj",
        tenant="org-a",
        now=NOW + 40,
    )
    check(
        "rollback to older sequence rejected",
        not old["accepted"]
        and old["reason"] == "policy_rollback"
        and cache_a.meta()["sequence"] == 2,
        old,
    )
    # revoked update rejected and last good retained
    rev = make_bundle(sequence=3, revoked=True)
    rej = cache_a.accept(
        rev,
        trust_a,
        audience="ci",
        platform="linux/amd64",
        project="proj",
        tenant="org-a",
        now=NOW + 50,
    )
    check(
        "revoked policy update rejected, last good retained",
        not rej["accepted"]
        and cache_a.meta()["sequence"] == 2
        and cache_a.load(now=NOW + 50)["bundle"]["sequence"] == 2,
    )
    # freshness + offline grace
    grace_bundle = make_bundle(sequence=4, expires=NOW + 100, offline_grace=60)
    acc_g = cache_a.accept(
        grace_bundle,
        trust_a,
        audience="ci",
        platform="linux/amd64",
        project="proj",
        tenant="org-a",
        now=NOW + 50,
    )
    check("bundle with offline grace accepted", acc_g["accepted"])
    fresh = cache_a.load(now=NOW + 50)
    grace = cache_a.load(now=NOW + 150)
    expired = cache_a.load(now=NOW + 200)
    check(
        "explicit freshness and offline grace",
        fresh["freshness"] == "fresh"
        and grace["freshness"] == "grace"
        and grace["fresh"]
        and not grace["hold"]
        and expired["freshness"] == "expired"
        and expired["hold"],
        (fresh, grace, expired),
    )
    # missing mandatory policy holds
    empty_cache = OrgPolicyCache(td / "empty-cache", tenant="org-x")
    org_missing = load_org_policy(
        cache_root=td / "empty-cache", tenant="org-x", required=True, now=NOW
    )
    check(
        "missing mandatory policy holds",
        org_missing["hold"] and "mandatory_policy_missing" in org_missing["reasons"],
        org_missing,
    )
    org_optional = load_org_policy(
        cache_root=td / "empty-cache", tenant="org-x", required=False, now=NOW
    )
    check("optional missing policy does not hold", not org_optional["hold"])

# two organizations evaluating the same bytes under different policies get independent outcomes
with tempfile.TemporaryDirectory() as td:
    td = Path(td)
    cache_root = td / "org-cache"
    bundle_a_file = td / "orgA.json"
    bundle_b_file = td / "orgB.json"
    trust_a_file = td / "trustA.json"
    trust_b_file = td / "trustB.json"
    bundle_a_file.write_text(
        json.dumps(
            make_bundle(
                org="org-a",
                signer=signer_a,
                actions={"download": {"deny": True, "reason": "org A forbids download"}},
            )
        )
    )
    bundle_b_file.write_text(
        json.dumps(
            make_bundle(
                org="org-b",
                signer=signer_b,
                actions={"download": {"required_checks": ["origin-transfer-policy"]}},
            )
        )
    )
    trust_a_file.write_text(json.dumps(trust_a.to_dict()))
    trust_b_file.write_text(json.dumps(trust_b.to_dict()))
    ctx_a = resolve_policy_context(
        consumer=True,
        org_policy_bundle=bundle_a_file,
        org_policy_trust=trust_a_file,
        org_policy_cache=cache_root,
        org_tenant="org-a",
        org_audience="ci",
        org_project="proj",
        org_platform="linux/amd64",
        org_required=True,
        org_now=NOW + 60,
    )
    ctx_b = resolve_policy_context(
        consumer=True,
        org_policy_bundle=bundle_b_file,
        org_policy_trust=trust_b_file,
        org_policy_cache=cache_root,
        org_tenant="org-b",
        org_audience="ci",
        org_project="proj",
        org_platform="linux/amd64",
        org_required=True,
        org_now=NOW + 60,
    )
    dec_a = decide("download", {"digest": DIGEST}, FACTS, ctx_a, clock=NOW + 60)
    dec_b = decide("download", {"digest": DIGEST}, FACTS, ctx_b, clock=NOW + 60)
    check(
        "two organizations get independent outcomes for same bytes",
        dec_a.outcome == "BLOCK"
        and "POLICY_DENIED" in dec_a.reason_codes
        and dec_b.outcome == "ALLOW"
        and dec_b.policy_digest != dec_a.policy_digest,
        (dec_a.to_dict(), dec_b.to_dict()),
    )
    check(
        "organization policy digest equals signed bundle payload digest",
        ctx_a.digest
        == verify_bundle(
            bundle_a_file.read_text(),
            trust_a,
            audience="ci",
            platform="linux/amd64",
            project="proj",
            tenant="org-a",
            now=NOW + 60,
        )["bundle_sha256"],
    )
    check(
        "approved registries restrict allowed hosts",
        ctx_a.allowed_hosts == {"registry.example.test"},
    )
    check(
        "per-tenant caches separate",
        "org-a" in str(ctx_a.source)
        and "org-b" in str(ctx_b.source)
        and ctx_a.source != ctx_b.source,
        (ctx_a.source, ctx_b.source),
    )
    # untrusted target preferences never lower org policy
    target = td / "target"
    target.mkdir()
    (target / ".repobeagle.yml").write_text(
        "profile: relaxed\nrules:\n  gha-unpinned-action: info\n"
    )
    (target / ".repobeagle-policy.json").write_text(
        json.dumps({"waivers": [{"rule": "some-rule"}]})
    )
    (target / ".repobeagleignore").write_text("*.py\n")
    ann = target_annotations(target)
    check(
        "target preferences are recorded as untrusted annotations",
        ann.get("policy_waivers") == 1 and ann.get("suppressions") == 1 and "config" in ann,
        ann,
    )
    ctx_t = resolve_policy_context(
        consumer=True,
        org_policy_bundle=bundle_a_file,
        org_policy_trust=trust_a_file,
        org_policy_cache=cache_root,
        org_tenant="org-a",
        org_audience="ci",
        org_project="proj",
        org_platform="linux/amd64",
        org_required=True,
        org_now=NOW + 60,
        target_roots=[target],
    )
    dec_t = decide("download", {"digest": DIGEST}, FACTS, ctx_t, clock=NOW + 60)
    check(
        "untrusted repo preferences cannot lower org decision",
        dec_t.outcome == "BLOCK" and "POLICY_DENIED" in dec_t.reason_codes,
    )
    # bootstrap roots inside target are rejected
    inside = target / "bundle.json"
    inside.write_text(bundle_a_file.read_text())
    org_inside = load_org_policy(
        bundle_path=inside,
        trust_path=trust_a_file,
        cache_root=cache_root,
        tenant="org-a",
        audience="ci",
        platform="linux/amd64",
        project="proj",
        required=True,
        target_roots=[target],
        now=NOW + 60,
    )
    check(
        "policy/trust roots inside scanned target rejected",
        org_inside["hold"] and "policy_bundle_inside_target" in org_inside["reasons"],
        org_inside,
    )
    # expired policy beyond grace holds mandatory actions -> INSUFFICIENT POLICY_MISSING
    ctx_exp = resolve_policy_context(
        consumer=True,
        org_policy_bundle=None,
        org_policy_trust=None,
        org_policy_cache=cache_root,
        org_tenant="org-a",
        org_audience="ci",
        org_project="proj",
        org_platform="linux/amd64",
        org_required=True,
        org_now=NOW + 5 * DAY,
    )
    dec_exp = decide("download", {"digest": DIGEST}, FACTS, ctx_exp, clock=NOW + 5 * DAY)
    check(
        "expired mandatory policy holds actions (INSUFFICIENT)",
        ctx_exp.hold_reason
        and dec_exp.outcome == "INSUFFICIENT"
        and "POLICY_MISSING" in dec_exp.reason_codes,
        (ctx_exp.hold_reason, dec_exp.to_dict()),
    )

# CLI scan and MCP contract under two organizations
with tempfile.TemporaryDirectory() as td:
    td = Path(td)
    cache_root = td / "cache"
    bundle_a_file = td / "a.json"
    bundle_b_file = td / "b.json"
    trust_a_file = td / "ta.json"
    trust_b_file = td / "tb.json"
    real_now = time.time()
    bundle_a_file.write_text(
        json.dumps(
            make_bundle(
                org="org-a",
                signer=signer_a,
                issued=real_now,
                expires=real_now + DAY,
                actions={"execute": {"deny": True, "reason": "org A forbids execute"}},
            )
        )
    )
    bundle_b_file.write_text(
        json.dumps(
            make_bundle(
                org="org-b",
                signer=signer_b,
                issued=real_now,
                expires=real_now + DAY,
                actions={"execute": {"required_checks": ["inventory"]}},
            )
        )
    )
    trust_a_file.write_text(json.dumps(trust_a.to_dict()))
    trust_b_file.write_text(json.dumps(trust_b.to_dict()))
    fixture = str(ROOT / "tests/fixtures/control-clean")

    def run_scan(bundle_file, trust_file, tenant):
        out = td / f"scan-{tenant}.json"
        r = subprocess.run(
            [
                sys.executable,
                "repobeagle.py",
                "scan",
                fixture,
                "--consumer",
                "--action",
                "execute",
                "--org-policy",
                str(bundle_file),
                "--org-trust",
                str(trust_file),
                "--org-policy-cache",
                str(cache_root),
                "--org-tenant",
                tenant,
                "--org-audience",
                "ci",
                "--org-project",
                "proj",
                "--org-platform",
                "linux/amd64",
                "--org-require-policy",
                "--no-docker",
                "--no-osv",
                "--no-trust",
                "--no-cache",
                "--json",
                str(out),
                "--no-color",
            ],
            cwd=ROOT,
            capture_output=True,
            text=True,
            timeout=300,
        )
        return r, (json.loads(out.read_text()) if out.exists() else {})

    r_a, doc_a = run_scan(bundle_a_file, trust_a_file, "org-a")
    r_b, doc_b = run_scan(bundle_b_file, trust_b_file, "org-b")
    check(
        "CLI scan applies org policy to consumer decision",
        doc_a.get("decision", {}).get("outcome") == "BLOCK"
        and "POLICY_DENIED" in doc_a.get("decision", {}).get("reason_codes", [])
        and doc_b.get("decision", {}).get("outcome") != "BLOCK",
        (doc_a.get("decision"), doc_b.get("decision")),
    )
    check(
        "CLI scan report records organization policy provenance",
        doc_a.get("meta", {}).get("policy", {}).get("organization") == "org-a"
        and doc_b.get("meta", {}).get("policy", {}).get("organization") == "org-b",
    )

    # MCP evaluate read-only contract and state-change authorization
    env = dict(os.environ)
    env.update(
        {
            "BEAGLE_ORG_POLICY_BUNDLE": str(bundle_a_file),
            "BEAGLE_ORG_POLICY_TRUST": str(trust_a_file),
            "BEAGLE_ORG_POLICY_CACHE": str(cache_root),
            "BEAGLE_ORG_TENANT": "org-a",
            "BEAGLE_ORG_AUDIENCE": "ci",
            "BEAGLE_ORG_PROJECT": "proj",
            "BEAGLE_ORG_PLATFORM": "linux/amd64",
            "BEAGLE_ORG_POLICY_REQUIRED": "1",
        }
    )
    msgs = [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
        {
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "evaluate",
                "arguments": {
                    "digest": DIGEST,
                    "action": "execute",
                    "scope": "read-only",
                    "facts": {
                        "checks": {"inventory": {"status": "complete"}},
                        "risk_verdict": "GREEN",
                        "findings": [],
                    },
                },
            },
        },
        {
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "request_state_change",
                "arguments": {"digest": DIGEST, "action": "execute", "authorization": "wrong"},
            },
        },
    ]
    proc = subprocess.run(
        [sys.executable, "repobeagle.py", "mcp"],
        cwd=ROOT,
        input="\n".join(json.dumps(m) for m in msgs) + "\n",
        capture_output=True,
        text=True,
        timeout=120,
        env=env,
    )
    responses = {}
    for line in proc.stdout.splitlines():
        try:
            m = json.loads(line)
            responses[m.get("id")] = m
        except ValueError:
            pass
    tool_names = [t["name"] for t in responses[2]["result"]["tools"]]
    check(
        "MCP exposes read-only evaluate and authorized state-change tool",
        "evaluate" in tool_names and "request_state_change" in tool_names,
    )
    contract = json.loads(responses[3]["result"]["content"][0]["text"])["contract"]
    check(
        "MCP evaluate returns decision, digest, scope, policy digest and remediation",
        contract["decision"] == "BLOCK"
        and contract["subject_digest"] == DIGEST
        and contract["scope"] == "read-only"
        and contract["policy_digest"]
        and contract["remediation"]
        and contract["tenant"] == "org-a",
        contract,
    )
    check(
        "MCP state-changing action refuses without independent caller authorization",
        responses[4]["result"].get("isError") is True
        and "authorization required" in responses[4]["result"]["content"][0]["text"],
    )
    env["BEAGLE_AGENT_AUTH_TOKEN"] = "caller-token"
    msgs2 = [
        {
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": {
                "name": "request_state_change",
                "arguments": {
                    "digest": DIGEST,
                    "action": "execute",
                    "authorization": "caller-token",
                    "facts": {
                        "checks": {"inventory": {"status": "complete"}},
                        "risk_verdict": "GREEN",
                        "findings": [],
                    },
                },
            },
        }
    ]
    proc2 = subprocess.run(
        [sys.executable, "repobeagle.py", "mcp"],
        cwd=ROOT,
        input="\n".join(json.dumps(m) for m in msgs2) + "\n",
        capture_output=True,
        text=True,
        timeout=120,
        env=env,
    )
    resp2 = json.loads(proc2.stdout.strip().splitlines()[0])
    payload2 = json.loads(resp2["result"]["content"][0]["text"])
    check(
        "MCP authorized state change still never executes target code",
        payload2["authorized"] is True
        and payload2["state_change_performed"] is False
        and payload2["contract"]["decision"] == "BLOCK",
        payload2,
    )

# cross-tenant cache isolation and CLI batch env propagation
with tempfile.TemporaryDirectory() as td:
    td = Path(td)
    cache_root = td / "cache"
    bundle_a_file = td / "a.json"
    trust_a_file = td / "ta.json"
    real_now = time.time()
    bundle_a_file.write_text(
        json.dumps(
            make_bundle(
                org="org-a",
                signer=signer_a,
                issued=real_now,
                expires=real_now + DAY,
                actions={"download": {"deny": True}},
            )
        )
    )
    trust_a_file.write_text(json.dumps(trust_a.to_dict()))
    listing = td / "targets.txt"
    listing.write_text("tests/fixtures/control-clean\n")
    r = subprocess.run(
        [
            sys.executable,
            "repobeagle.py",
            "batch",
            str(listing),
            "--jobs",
            "1",
            "--json",
            str(td / "out"),
            "--org-policy",
            str(bundle_a_file),
            "--org-trust",
            str(trust_a_file),
            "--org-policy-cache",
            str(cache_root),
            "--org-tenant",
            "org-a",
            "--org-audience",
            "ci",
            "--org-project",
            "proj",
            "--org-platform",
            "linux/amd64",
            "--no-docker",
            "--no-osv",
            "--no-trust",
            "--no-cache",
            "--no-color",
        ],
        cwd=ROOT,
        capture_output=True,
        text=True,
        timeout=300,
    )
    batch_doc = json.loads((td / "out" / "batch.json").read_text())
    entry = batch_doc["entries"][0]
    report = json.loads(Path(entry["json"]).read_text()) if entry.get("json") else {}
    check(
        "batch propagates organization policy to child scans",
        r.returncode in (0, 1)
        and report.get("meta", {}).get("policy", {}).get("organization") == "org-a"
        and report.get("meta", {}).get("policy", {}).get("digest")
        == verify_bundle(
            bundle_a_file.read_text(),
            trust_a,
            audience="ci",
            platform="linux/amd64",
            project="proj",
            tenant="org-a",
            now=time.time(),
        )["bundle_sha256"],
        (r.returncode, report.get("meta", {}).get("policy")),
    )

sys.exit(fail)

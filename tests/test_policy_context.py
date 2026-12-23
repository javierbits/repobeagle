#!/usr/bin/env python3
"""T02: consumer policy isolation, trusted precedence, signatures, waivers and expiry."""

import json
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from repobeagle import policy_context as pc

fail = 0


def check(name, ok, detail=""):
    global fail
    print(("PASS " if ok else "FAIL ") + name + (f" — {detail}" if detail and not ok else ""))
    if not ok:
        fail = 1


def write_policy(path, doc, key=None, signer="org"):
    if key:
        doc = pc.sign_policy(doc, key, signer)
    Path(path).write_text(json.dumps(doc), encoding="utf-8")
    return doc


def raises(fn, exc=pc.PolicyError):
    try:
        fn()
    except exc:
        return True
    except Exception:
        return False
    return False


with tempfile.TemporaryDirectory() as td:
    td = Path(td)
    target = td / "target"
    target.mkdir()
    (target / ".repobeagle.yml").write_text(
        "profile: relaxed\nrules:\n  gha-unpinned-action: info\nhosts:\n  - evil.example\ncustom_checks: []\n",
        encoding="utf-8",
    )
    (target / ".repobeagleignore").write_text(
        "telemetry-analytics: Sentry # because\n", encoding="utf-8"
    )
    (target / ".repobeagle-policy.json").write_text(
        json.dumps({"version": 1, "waivers": [{"rule": "*", "reason": "repo trusts itself"}]}),
        encoding="utf-8",
    )
    ann = pc.target_annotations(target)
    check("target annotations record config", ann.get("config", {}).get("profile") == "relaxed")
    check("target annotations record suppressions", ann.get("suppressions") == 1)
    check("target annotations record policy waivers", ann.get("policy_waivers") == 1)

    # Invalid target settings generate a diagnostic without suppressing analysis
    (target / ".repobeagle.yml").write_text("profile: nope\n", encoding="utf-8")
    ann = pc.target_annotations(target)
    check(
        "invalid target config becomes diagnostic", any("invalid" in d for d in ann["diagnostics"])
    )
    (target / ".repobeagle.yml").write_text("profile: relaxed\n", encoding="utf-8")

    # Builtin policy context
    ctx = pc.resolve_policy_context(consumer=True, target_roots=[target])
    check("consumer mode is enforced", ctx.enforcement == "enforced" and ctx.consumer)
    check("builtin requires identity for load", "identity" in ctx.required_checks("load"))

    # Trusted policy file inside the target is rejected
    inside = target / "policy.json"
    write_policy(inside, {"schema": "policy", "schema_version": 1, "policy_id": "x"})
    check(
        "policy inside target rejected",
        raises(lambda: pc.load_trusted_policy(inside, target_roots=[target])),
    )

    # Signed policy and verification
    key = b"test-org-key"
    good = {
        "schema": "policy",
        "schema_version": 1,
        "policy_id": "org-1",
        "organization": "Example Org",
        "issued_at": "2026-01-01T00:00:00Z",
        "expires_at": "2030-01-01T00:00:00Z",
        "actions": {"execute": {"required_checks": ["org-extra-check"]}, "install": {"deny": True}},
        "rules": {"some-rule": "high"},
        "allowed_hosts": ["example.com", "cdn.example.com"],
        "limits": {"max_bytes": 1000},
        "min_required_checks": ["inventory"],
    }
    pfile = td / "org-policy.json"
    write_policy(pfile, good, key=key, signer="org-signer")
    ctx = pc.resolve_policy_context(
        consumer=True, policy_file=pfile, key=key, clock=1_700_000_000.0
    )
    check("signed policy resolves", ctx.policy_id == "org-1" and ctx.organization == "Example Org")
    check("org required checks unioned", "org-extra-check" in ctx.required_checks("execute"))
    check("min_required_checks unioned", "inventory" in ctx.required_checks("download"))
    check("org denial recorded", ctx.action_denied("install"))
    check(
        "allowed hosts intersection",
        ctx.host_allowed("cdn.example.com") and not ctx.host_allowed("evil.example"),
    )
    check("limits applied", ctx.limits["max_bytes"] == 1000)
    check("signed policy records signer", ctx.signer == "org-signer")

    # Wrong key fails
    check(
        "wrong key rejected",
        raises(
            lambda: pc.resolve_policy_context(
                consumer=True, policy_file=pfile, key=b"wrong", clock=1_700_000_000.0
            )
        ),
    )
    # Tampered policy fails
    tampered = json.loads(pfile.read_text())
    tampered["limits"]["max_bytes"] = 10**9
    tp = td / "tampered.json"
    tp.write_text(json.dumps(tampered), encoding="utf-8")
    check("tampered signed policy rejected", raises(lambda: pc.load_trusted_policy(tp, key=key)))
    # Expired policy fails
    check(
        "expired policy rejected",
        raises(lambda: pc.load_trusted_policy(pfile, key=key, clock=2_000_000_000.0)),
    )
    # Unknown field rejected
    bad = dict(good)
    bad["weird_security_field"] = True
    bp = td / "bad.json"
    bp.write_text(json.dumps(bad), encoding="utf-8")
    check("unknown policy field rejected", raises(lambda: pc.load_trusted_policy(bp)))

    # Local refinements may only tighten
    local = td / "local.json"
    write_policy(
        local,
        {
            "schema": "policy",
            "schema_version": 1,
            "policy_id": "local",
            "rules": {"some-rule": "low", "new-rule": "high"},
            "limits": {"max_bytes": 500, "max_depth": 2},
            "allowed_hosts": ["cdn.example.com", "other.example.com"],
        },
    )
    ctx = pc.resolve_policy_context(
        consumer=True,
        policy_file=pfile,
        key=key,
        local_policy_file=local,
        clock=1_700_000_000.0,
    )
    check("local refinement cannot lower severity", ctx.rule_overrides.get("some-rule") == "high")
    check("local refinement can add stricter rule", ctx.rule_overrides.get("new-rule") == "high")
    check(
        "local limit takes minimum", ctx.limits["max_bytes"] == 500 and ctx.limits["max_depth"] == 2
    )
    check("local hosts cannot widen", not ctx.host_allowed("other.example.com"))

    # Caller options are stricter-only
    ctx2 = pc.resolve_policy_context(
        consumer=True,
        policy_file=pfile,
        key=key,
        caller_limits={"max_bytes": 100},
        clock=1_700_000_000.0,
    )
    check("caller limit takes minimum", ctx2.limits["max_bytes"] == 100)

    # Consumer vs maintainer mutual exclusion
    check(
        "consumer and maintainer exclusive",
        raises(lambda: pc.resolve_policy_context(consumer=True, maintainer=True)),
    )

    # Trusted exceptions: expiry, action scope, digest binding
    pctx = pc.PolicyContext(
        consumer=True,
        enforcement="enforced",
        suppressions=[
            {
                "rule": "w",
                "reason": "ok",
                "expires_at": "2030-01-01T00:00:00Z",
                "actions": ["load"],
            },
            {"rule": "old", "reason": "ok", "expires_at": "2020-01-01T00:00:00Z"},
            {"rule": "dig", "reason": "ok", "digest": "sha256:" + "b" * 64},
        ],
    )
    findings = [
        {"rule": "w", "title": "w", "severity": "medium", "file": "a", "line": 1},
        {"rule": "old", "title": "old", "severity": "medium", "file": "a", "line": 2},
        {"rule": "dig", "title": "dig", "severity": "medium", "file": "a", "line": 3},
    ]
    active, suppressed, expired, notes = pc.apply_trusted_exceptions(
        findings, pctx, clock=1_700_000_000.0, subject_digest="sha256:" + "a" * 64, action="load"
    )
    check(
        "valid scoped exception suppresses", len(suppressed) == 1 and suppressed[0]["rule"] == "w"
    )
    check(
        "expired exception reactivates",
        any(f["rule"] == "old" for f in active) and len(expired) == 1,
    )
    check("digest mismatch exception not applied", any(f["rule"] == "dig" for f in active))
    active_exec, _, _, _ = pc.apply_trusted_exceptions(
        findings, pctx, clock=1_700_000_000.0, subject_digest="sha256:" + "a" * 64, action="execute"
    )
    check("action scope respected", any(f["rule"] == "w" for f in active_exec))

sys.exit(fail)

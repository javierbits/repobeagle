"""Central four-outcome action decision engine (T04).

`decide(action, subject, facts, policy, clock)` is pure, deterministic and versioned:
it performs no scanner I/O, no prompts and no side effects. Evaluation order is fixed:

1. BLOCK when a relevant non-waivable failure, integrity mismatch, prohibited
   capability, policy denial or effective RED finding applies. Blocks are preserved
   even when other required checks failed.
2. INSUFFICIENT when a required input, inspector, reference, digest, sandbox, freshness
   check, supported action or binding is missing (including review reasons).
3. REVIEW for remaining applicable warnings.
4. ALLOW only with complete required evidence for that action and no restrictions.

Risk (GREEN/YELLOW/RED) and evidence coverage are separate dimensions; no single
numeric ordering is used. The strongest evidence tier stays descriptive metadata only.
"""

from __future__ import annotations

import time
from collections.abc import Mapping
from dataclasses import replace
from typing import Any

from .contracts import (
    ACTION_SET,
    ACTIONS,
    Decision,
    digest_of,
)
from .policy_context import BUILTIN_ACTION_CHECKS, PolicyContext

DECISION_VERSION = 1

# Checks whose failure is a non-waivable block.
NON_WAIVABLE_CHECKS = frozenset(
    {"identity", "verified-snapshot", "bytes-verified", "digest-reconciliation"}
)

# Checks required per action when the caller only supplies a policy dict.
DEFAULT_REQUIRED_CHECKS = BUILTIN_ACTION_CHECKS

_NEXT_STEP_ALLOW = {
    "download": "Download only into private quarantine staging; revalidate identity before any promotion.",
    "extract": "Extract into a fresh private root under the bounded extraction plan.",
    "open": "Open the verified snapshot in the editor with the assessed workspace settings.",
    "install": "Install from the sealed, verified dependency set with fresh resolution disabled.",
    "load": "Load through the named loader and data-only path with every selected asset verified.",
    "execute": "Execute the exact entry point under the constrained handoff and current policy.",
    "inspect-isolated": "Run the bounded observation in the approved disposable sandbox with egress denied.",
}

_REQUIRED_ENV_DEFAULT: dict[str, dict[str, Any]] = {
    "download": {"quarantine_only": True, "network": "restricted"},
    "extract": {"private_root": True},
    "open": {"editor_checks": True},
    "install": {"offline_consumption": True, "fresh_resolution": False},
    "load": {"loader": None, "data_only": True},
    "execute": {"constrained_handoff": True},
    "inspect-isolated": {"sandbox": "required", "network": "denied", "disposable": True},
}


def _as_policy_dict(policy: Any) -> tuple[dict[str, Any], str, str]:
    """Return (policy view, digest, enforcement) from a PolicyContext or dict."""
    if isinstance(policy, PolicyContext):
        view = {
            "action_checks": {a: sorted(v) for a, v in policy.action_checks.items()},
            "denied_actions": sorted(policy.denied_actions),
            "allowed_capabilities": (
                sorted(policy.allowed_capabilities)
                if policy.allowed_capabilities is not None
                else None
            ),
            "rule_overrides": dict(policy.rule_overrides),
            "policy_id": policy.policy_id,
            "hold_reason": policy.hold_reason,
            "permitted_exception_issuers": list(policy.permitted_exception_issuers),
            "max_exception_lifetime_seconds": policy.max_exception_lifetime_seconds,
            "validity": dict(policy.validity),
        }
        return view, policy.digest, policy.enforcement
    if isinstance(policy, Mapping):
        view = dict(policy)
        digest = str(view.get("digest") or view.get("policy_digest") or "")
        if not digest:
            digest = digest_of({k: v for k, v in view.items() if k != "digest"})
        enforcement = str(view.get("enforcement") or "advisory")
        return view, digest, enforcement
    return {}, digest_of({}), "unavailable"


def _now(clock: Any) -> float:
    if clock is None:
        return time.time()
    if callable(clock):
        return float(clock())
    if hasattr(clock, "time"):
        return float(clock.time())
    if isinstance(clock, (int, float)):
        return float(clock)
    return time.time()


def _iso(epoch: float) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(epoch))


def _required_checks(view: Mapping[str, Any], action: str) -> list[str]:
    per_action = view.get("action_checks") or view.get("required_checks")
    if isinstance(per_action, Mapping) and action in per_action:
        checks = per_action[action]
        if isinstance(checks, (list, tuple, set)):
            return sorted(str(c) for c in checks)
    return sorted(DEFAULT_REQUIRED_CHECKS.get(action, ()))


def _policy_denied(view: Mapping[str, Any], action: str) -> bool:
    denied = view.get("denied_actions") or []
    if action in denied:
        return True
    actions = view.get("actions")
    if isinstance(actions, Mapping):
        spec = actions.get(action)
        if isinstance(spec, Mapping) and spec.get("deny"):
            return True
    return False


def _finding_rule(f: Mapping[str, Any]) -> str:
    return str(f.get("rule") or str(f.get("title") or "?").split(":")[0].split(" (")[0])


def _finding_id(f: Mapping[str, Any], index: int) -> str:
    if f.get("evidence_id"):
        return str(f["evidence_id"])
    return f"{_finding_rule(f)}@{f.get('file', '?')}:{f.get('line', 0)}#{index}"


def _finding_relevant(f: Mapping[str, Any], action: str) -> bool:
    acts = f.get("affected_actions")
    if not isinstance(acts, (list, tuple, set)):
        return True
    return action in acts


def _compute_risk(findings: list[dict[str, Any]], profile: str, ai: Any) -> str:
    """Risk color from the same profile logic as core.verdict (kept pure)."""
    try:
        from .core import PROFILES, SEV_ORDER

        prof = PROFILES.get(profile) or PROFILES["balanced"]
        counts = {s: 0 for s in SEV_ORDER}
        for f in findings:
            sev = f.get("severity")
            if sev in counts:
                counts[sev] += 1

        def at_least(sev: str) -> int:
            return sum(c for k, c in counts.items() if SEV_ORDER[k] >= SEV_ORDER[sev])

        v = "GREEN"
        if at_least(prof["yellow"]):
            v = "YELLOW"
        for sev, n in prof["red"]:
            if at_least(sev) >= n:
                v = "RED"
        if isinstance(ai, Mapping):
            if ai.get("intent") == "malicious" and float(ai.get("confidence", 0) or 0) >= 0.6:
                v = "RED"
            elif ai.get("intent") == "suspicious" and v == "GREEN":
                v = "YELLOW"
        return v
    except Exception:
        return "RED"


def _scope_partial(facts: Mapping[str, Any], action: str) -> tuple[bool, str]:
    scope = facts.get("scope")
    if isinstance(scope, Mapping):
        mode = str(scope.get("mode") or scope.get("scan_mode") or "full")
        if mode in ("fast", "privacy-only", "metadata", "metadata-only", "changed"):
            if mode == "changed":
                return True, "changed-file scope cannot assert full-tree evidence"
            return True, f"{mode} scope cannot assert {action} authorization"
        if scope.get("partial") is True:
            return True, str(scope.get("reason") or "partial scope")
    if facts.get("complete") is False:
        return True, "scan did not complete"
    return False, ""


def _check_status(facts: Mapping[str, Any], check: str) -> dict[str, Any]:
    checks = facts.get("checks")
    if isinstance(checks, Mapping):
        raw = checks.get(check)
        if isinstance(raw, Mapping):
            status = str(raw.get("status") or ("complete" if raw.get("evaluated") else "missing"))
            if raw.get("evaluated") is True and status in ("missing", ""):
                status = "complete"
            return {
                "status": status,
                "reason": str(raw.get("reason") or ""),
                "evidence_ids": list(raw.get("evidence_ids") or []),
            }
        if raw is True:
            return {"status": "complete", "reason": "", "evidence_ids": []}
        if raw is False:
            return {"status": "missing", "reason": "reported false", "evidence_ids": []}
        return {"status": "missing", "reason": "not reported", "evidence_ids": []}
    return {"status": "missing", "reason": "not reported", "evidence_ids": []}


def _accepted_exception(
    f: Mapping[str, Any],
    action: str,
    subject_digest: str,
    now_iso: str,
    policy_digest: str,
) -> dict[str, Any] | None:
    sup = f.get("suppression")
    if not isinstance(sup, Mapping):
        return None
    if sup.get("source") not in ("trusted-policy", "policy"):
        return None
    until = sup.get("until")
    if isinstance(until, str) and until and now_iso[:10] > until:
        return None
    acts = sup.get("actions")
    if isinstance(acts, (list, tuple, set)) and action not in acts:
        return None
    bound = sup.get("digest")
    if bound and subject_digest and bound != subject_digest:
        return None
    return {
        "rule": sup.get("rule"),
        "reason": sup.get("reason"),
        "until": until,
        "signer": sup.get("signer"),
        "policy_digest": policy_digest,
    }


def decide(
    action: str,
    subject: Mapping[str, Any] | None,
    facts: Mapping[str, Any] | None,
    policy: Any = None,
    clock: Any = None,
) -> Decision:
    """Pure, deterministic decision for one action. Never raises on malformed facts."""
    subject = dict(subject) if isinstance(subject, Mapping) else {}
    facts = dict(facts) if isinstance(facts, Mapping) else {}
    view, policy_digest, enforcement = _as_policy_dict(policy)
    now = _now(clock)
    now_iso = _iso(now)
    subject_digest = str(subject.get("digest") or facts.get("subject_digest") or digest_of(subject))
    risk = "RED"
    if not isinstance(action, str) or action not in ACTION_SET:
        return Decision(
            action=action if action in ACTION_SET else "execute",
            outcome="INSUFFICIENT",
            reason_codes=["ACTION_UNSUPPORTED"],
            missing_checks=["action-supported"],
            next_step="Request one of the supported actions: " + ", ".join(ACTIONS) + ".",
            policy_digest=policy_digest,
            subject_digest=subject_digest,
            required_environment={},
            validity={"evaluated_at": now_iso, "not_after": None},
            enforcement=enforcement
            if enforcement in ("enforced", "advisory", "unavailable")
            else "unavailable",
            risk="RED",
            details=[{"code": "ACTION_UNSUPPORTED", "action": str(action)}],
        )

    block_codes: set[str] = set()
    insufficient_codes: set[str] = set()
    review_codes: set[str] = set()
    decisive: set[str] = set()
    missing_checks: set[str] = set()
    details: list[dict[str, Any]] = []
    exceptions: list[dict[str, Any]] = []
    required = _required_checks(view, action)

    # --- Effective findings (underlying set; suppressed only via trusted exceptions) ---
    raw_findings = facts.get("findings")
    findings: list[dict[str, Any]] = []
    if isinstance(raw_findings, list):
        for _idx, f in enumerate(raw_findings):
            if not isinstance(f, Mapping):
                continue
            if not _finding_relevant(f, action):
                continue
            if f.get("suppressed") is True:
                exc = _accepted_exception(f, action, subject_digest, now_iso, policy_digest)
                if exc:
                    exceptions.append(exc)
                    continue
                # A suppressed finding without a valid trusted exception stays active:
                # target-supplied suppressions never lower a consumer decision.
                active_copy = dict(f)
                active_copy["suppressed"] = False
                active_copy.pop("suppression", None)
                findings.append(active_copy)
                continue
            findings.append(dict(f))
    active_for_risk = [f for f in findings if not f.get("suppressed")]
    profile = str(facts.get("profile") or "balanced")
    risk = _compute_risk(active_for_risk, profile, facts.get("ai_review"))
    if not active_for_risk and facts.get("risk_verdict") in ("GREEN", "YELLOW", "RED"):
        risk = str(facts["risk_verdict"])

    # --- Identity and integrity ---------------------------------------------------
    identity = facts.get("identity")
    if isinstance(identity, Mapping):
        if identity.get("mismatch") is True:
            block_codes.add("IDENTITY_MISMATCH")
            decisive.add("identity")
        elif identity.get("verified") is False and "identity" in required:
            insufficient_codes.add("CHECK_MISSING")
            missing_checks.add("identity")
    integrity = facts.get("integrity")
    if isinstance(integrity, Mapping):
        if integrity.get("status") in ("mismatch", "failed", "invalid"):
            block_codes.add("INTEGRITY_MISMATCH")
            decisive.add("integrity")
        elif (
            integrity.get("status") in ("pending", "partial", "unverified")
            and "bytes-verified" in required
        ):
            insufficient_codes.add("CHECK_MISSING")
            missing_checks.add("bytes-verified")
    if facts.get("identity_mismatch") is True:
        block_codes.add("IDENTITY_MISMATCH")
        decisive.add("identity")
    if facts.get("integrity_mismatch") is True:
        block_codes.add("INTEGRITY_MISMATCH")
        decisive.add("integrity")

    # --- Policy, capabilities, prohibitions --------------------------------------
    if _policy_denied(view, action):
        block_codes.add("POLICY_DENIED")
        details.append({"code": "POLICY_DENIED", "policy_id": view.get("policy_id")})
    if facts.get("prohibited") is True or facts.get("prohibited_capability"):
        block_codes.add("PROHIBITED_CAPABILITY")
        for cap in facts.get("prohibited_capabilities") or []:
            decisive.add(str(cap))
    allowed_caps = view.get("allowed_capabilities")
    if isinstance(allowed_caps, (list, tuple, set)):
        caps = facts.get("capabilities")
        if isinstance(caps, (list, tuple, set)):
            for cap in sorted(set(str(c) for c in caps) - set(str(a) for a in allowed_caps)):
                block_codes.add("PROHIBITED_CAPABILITY")
                decisive.add(f"capability:{cap}")
    if facts.get("policy_invalid") is True:
        insufficient_codes.add("POLICY_INVALID")
    if facts.get("policy_expired") is True:
        insufficient_codes.add("POLICY_EXPIRED")
    if view.get("hold_reason"):
        insufficient_codes.add("POLICY_MISSING")
        details.append({"code": "POLICY_MISSING", "reason": str(view["hold_reason"])})
    pol_exp = view.get("expires_at") or (view.get("validity") or {}).get("expires_at")
    if isinstance(pol_exp, str) and pol_exp and now_iso >= pol_exp:
        insufficient_codes.add("POLICY_EXPIRED")

    # --- Explicitly prohibited capabilities block regardless of profile thresholds ---
    for idx, f in enumerate(active_for_risk):
        if _finding_rule(f) in ("model-custom-code", "prohibited-capability"):
            block_codes.add("PROHIBITED_CAPABILITY")
            decisive.add(_finding_id(f, idx))
    # --- RED findings block -------------------------------------------------------
    if risk == "RED":
        block_codes.add(
            "PROHIBITED_CAPABILITY"
            if any(
                _finding_rule(f) in ("model-custom-code", "prohibited-capability")
                for f in active_for_risk
            )
            else "REQUIRED_CHECK_FAILED"
        )
        for idx, f in enumerate(active_for_risk):
            sev = str(f.get("severity") or "")
            if sev in ("critical", "high"):
                decisive.add(_finding_id(f, idx))

    # --- Required checks ----------------------------------------------------------
    for check in required:
        info = _check_status(facts, check)
        status = info["status"]
        if status == "complete":
            for eid in info.get("evidence_ids") or []:
                decisive.add(str(eid))
            continue
        if status in ("failed",):
            if check in NON_WAIVABLE_CHECKS:
                block_codes.add("REQUIRED_CHECK_FAILED")
            else:
                insufficient_codes.add("REQUIRED_CHECK_FAILED")
            missing_checks.add(check)
            details.append(
                {"code": "REQUIRED_CHECK_FAILED", "check": check, "reason": info["reason"]}
            )
            continue
        if status in ("not_applicable", "skipped") and check not in required:
            continue
        if status in ("unavailable", "missing", "partial", "timed_out", "skipped"):
            insufficient_codes.add("CHECK_MISSING")
            missing_checks.add(check)
            details.append(
                {
                    "code": "CHECK_MISSING",
                    "check": check,
                    "status": status,
                    "reason": info["reason"],
                }
            )
            continue
        insufficient_codes.add("CHECK_MISSING")
        missing_checks.add(check)

    # --- Scope, format, references, budgets, binding, freshness ------------------
    partial, why = _scope_partial(facts, action)
    if partial:
        insufficient_codes.add("PARTIAL_SCOPE")
        details.append({"code": "PARTIAL_SCOPE", "reason": why})
    unresolved = facts.get("unresolved")
    if isinstance(unresolved, list):
        for ref in unresolved:
            if not isinstance(ref, Mapping):
                continue
            acts = ref.get("affected_actions")
            if isinstance(acts, (list, tuple, set)) and action not in acts:
                continue
            insufficient_codes.add("REFERENCE_UNRESOLVED")
            details.append(
                {
                    "code": "REFERENCE_UNRESOLVED",
                    "reference": str(ref.get("reference") or "")[:200],
                    "reason": str(ref.get("reason") or "")[:200],
                }
            )
    selection_issues = facts.get("selection_issues")
    if isinstance(selection_issues, list):
        for issue in selection_issues:
            if not isinstance(issue, Mapping):
                continue
            code = str(issue.get("code") or "")
            if code in (
                "REQUESTED_FILE_MISSING",
                "REQUESTED_SELECTION_INCOMPLETE",
                "SELECTION_PATTERN_UNMATCHED",
                "SELECTION_CONFLICT",
            ):
                insufficient_codes.add(code)
                details.append(
                    {
                        "code": code,
                        "pattern": str(issue.get("pattern") or "")[:200],
                        "reason": str(issue.get("reason") or "")[:200],
                    }
                )
    if facts.get("provenance_mismatch") is True:
        block_codes.add("PROVENANCE_MISMATCH")
        decisive.add("provenance")
        details.append(
            {
                "code": "PROVENANCE_MISMATCH",
                "reason": "stored historical acquisition evidence is contradictory",
            }
        )
    if facts.get("storage_unavailable") is True:
        insufficient_codes.add("STORAGE_UNAVAILABLE")
        details.append(
            {
                "code": "STORAGE_UNAVAILABLE",
                "reason": "stored content integrity could not be verified",
            }
        )
    if facts.get("preflight_only") is True:
        insufficient_codes.add("PREFLIGHT_ONLY")
        details.append(
            {
                "code": "PREFLIGHT_ONLY",
                "reason": "stored record is a preflight assessment, not verified content",
            }
        )
    if facts.get("staged_identity_mismatch") is True:
        block_codes.add("STAGED_IDENTITY_MISMATCH")
        decisive.add("staged-identity")
        details.append(
            {
                "code": "STAGED_IDENTITY_MISMATCH",
                "reason": "stored acquisition identifier differs from requested storage identifier",
            }
        )
    if facts.get("unsupported_format") is True or facts.get("format_supported") is False:
        insufficient_codes.add("FORMAT_UNSUPPORTED")
    if facts.get("budget_exhausted") is True:
        insufficient_codes.add("BUDGET_EXHAUSTED")
    binding = facts.get("binding")
    if isinstance(binding, Mapping) and binding.get("available") is False:
        insufficient_codes.add("BINDING_UNAVAILABLE")
        details.append(
            {"code": "BINDING_UNAVAILABLE", "reason": str(binding.get("reason") or "")[:200]}
        )
    if facts.get("stale") is True or facts.get("stale_evidence") is True:
        insufficient_codes.add("STALE_EVIDENCE")
    if facts.get("sandbox_available") is False or facts.get("sandbox_unavailable") is True:
        insufficient_codes.add("SANDBOX_UNAVAILABLE")
    if facts.get("binding_unavailable") is True:
        insufficient_codes.add("BINDING_UNAVAILABLE")
    if facts.get("truncated_inputs") is True:
        insufficient_codes.add("INSPECTION_INCOMPLETE")

    # --- Coverage dimension -------------------------------------------------------
    cov = facts.get("coverage")
    if isinstance(cov, Mapping):
        dim = "text"
        if action in ("load",):
            dim = "model"
        elif action in ("download",):
            dim = "manifest"
        elif action in ("extract",):
            dim = "archive"
        elif action in ("install", "execute"):
            dim = "dependency"
        d = cov.get(dim)
        if isinstance(d, Mapping) and isinstance(d.get("eligible"), int):
            if d["eligible"] > 0 and d.get("inspected", 0) == 0 and d.get("partial", 0) == 0:
                insufficient_codes.add("NO_APPLICABLE_EVIDENCE")
        if cov.get("unknown_totals"):
            insufficient_codes.add("INSPECTION_INCOMPLETE")
    if facts.get("no_applicable_evidence") is True:
        insufficient_codes.add("NO_APPLICABLE_EVIDENCE")

    # --- Warnings require review ------------------------------------------------
    if risk == "YELLOW":
        review_codes.add("REVIEW_REQUIRED")
        for idx, f in enumerate(active_for_risk):
            sev = str(f.get("severity") or "")
            if sev in ("medium", "low"):
                decisive.add(_finding_id(f, idx))
    if facts.get("review_required") is True:
        review_codes.add("REVIEW_REQUIRED")

    # --- Outcome ordering --------------------------------------------------------
    reason_codes: set[str] = set()
    if block_codes:
        outcome = "BLOCK"
        reason_codes |= block_codes
        if risk == "YELLOW":
            reason_codes.add("REVIEW_REQUIRED")
        next_step = (
            "Resolve the blocking finding(s) or change the requested action; "
            "mandatory integrity and policy failures cannot be waived."
        )
    elif insufficient_codes or (review_codes and insufficient_codes):
        outcome = "INSUFFICIENT"
        reason_codes |= insufficient_codes
        if review_codes:
            reason_codes.add("REVIEW_REQUIRED")
        if missing_checks:
            next_step = (
                "Provide the missing required evidence for "
                f"{action}: {', '.join(sorted(missing_checks))}."
            )
        elif "REFERENCE_UNRESOLVED" in reason_codes:
            next_step = "Resolve every referenced input for this action and rerun inspection."
        elif "PARTIAL_SCOPE" in reason_codes:
            next_step = "Run a full-scope inspection that covers this action's required evidence."
        elif "BUDGET_EXHAUSTED" in reason_codes:
            next_step = "Increase the trusted budget or narrow the selection, then re-inspect."
        elif "SANDBOX_UNAVAILABLE" in reason_codes:
            next_step = "Enable an approved isolated sandbox; no host fallback is permitted."
        elif "FORMAT_UNSUPPORTED" in reason_codes:
            next_step = (
                "Use an action supported for this format or add an approved isolated parser."
            )
        else:
            next_step = "Complete the required inspection and freshness checks for this action."
    elif review_codes:
        outcome = "REVIEW"
        reason_codes |= review_codes
        next_step = (
            "Review the remaining warnings and explicitly accept them for this exact digest, "
            "action and policy."
        )
    else:
        outcome = "ALLOW"
        reason_codes.add("EVIDENCE_SUFFICIENT")
        if action == "download":
            reason_codes.add("QUARANTINE_ONLY")
        next_step = _NEXT_STEP_ALLOW[action]

    # ALLOW requires complete required checks even if the caller passed no checks dict:
    # required checks default to missing, so this is enforced above.

    if outcome == "INSUFFICIENT" and review_codes:
        reason_codes.add("REVIEW_REQUIRED")

    env = dict(_REQUIRED_ENV_DEFAULT.get(action, {}))
    if isinstance(facts.get("required_environment"), Mapping):
        env.update(dict(facts["required_environment"]))
    validity = {"evaluated_at": now_iso, "not_after": None}
    if isinstance(facts.get("validity"), Mapping):
        validity.update(dict(facts["validity"]))

    return Decision(
        action=action,
        outcome=outcome,
        reason_codes=sorted(reason_codes),
        decisive_evidence_ids=sorted(decisive),
        missing_checks=sorted(missing_checks),
        next_step=next_step,
        policy_digest=policy_digest,
        subject_digest=subject_digest,
        required_environment=env,
        validity=validity,
        enforcement=enforcement
        if enforcement in ("enforced", "advisory", "unavailable")
        else "unavailable",
        risk=risk,
        details=sorted(details, key=lambda d: digest_of(d)),
    )


def decide_all_actions(
    subject: Mapping[str, Any] | None,
    facts: Mapping[str, Any] | None,
    policy: Any = None,
    clock: Any = None,
) -> dict[str, Decision]:
    """Decide every supported action independently from the same facts."""
    return {action: decide(action, subject, facts, policy, clock) for action in ACTIONS}


def apply_rule_overrides_to_findings(
    findings: list[dict[str, Any]], rule_overrides: Mapping[str, str]
) -> list[dict[str, Any]]:
    """Apply trusted policy rule severity overrides without mutating the input."""
    import fnmatch

    out = []
    for f in findings:
        g = dict(f)
        rule = _finding_rule(g)
        for pattern, sev in rule_overrides.items():
            if fnmatch.fnmatchcase(rule, pattern) or fnmatch.fnmatchcase(
                rule.split(" (")[0], pattern
            ):
                g["severity"] = sev
                break
        out.append(g)
    return out


def decision_summary(decisions: Mapping[str, Decision]) -> dict[str, dict[str, Any]]:
    """Serializable sorted summary of every action decision."""
    return {a: decisions[a].to_dict() for a in sorted(decisions)}


def apply_judge(decision: Decision, status: str) -> Decision:
    """The optional judge can only strengthen a pending human review."""
    if decision.outcome != "REVIEW" or status != "block":
        return decision
    return replace(
        decision,
        outcome="BLOCK",
        reason_codes=sorted({*decision.reason_codes, "JUDGE_BLOCK"}),
        next_step="The optional judge blocked this action. Inspect the reported rules before proceeding.",
    )

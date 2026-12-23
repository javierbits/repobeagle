#!/usr/bin/env python3
"""T04: central action decision engine — matrix, ordering, purity and properties."""

import copy
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from repobeagle import contracts as c
from repobeagle import decisions as d
from repobeagle.policy_context import BUILTIN_ACTION_CHECKS, PolicyContext

fail = 0


def check(name, ok, detail=""):
    global fail
    print(("PASS " if ok else "FAIL ") + name + (f" — {detail}" if detail and not ok else ""))
    if not ok:
        fail = 1


def complete_checks(action):
    return {
        check: {"status": "complete", "evidence_ids": [f"ev:{check}"]}
        for check in BUILTIN_ACTION_CHECKS[action]
    }


def base_facts(action):
    return {
        "checks": complete_checks(action),
        "findings": [],
        "identity": {"verified": True},
        "integrity": {"status": "complete"},
        "profile": "balanced",
        "coverage": {
            dim: {"eligible": 1, "inspected": 1, "partial": 0, "skipped": 0, "failed": 0}
            for dim in ("manifest", "text", "archive", "model", "payload", "dependency")
        },
    }


SUBJECT = {"digest": "sha256:" + "a" * 64}
CLOCK = 1_700_000_000.0
POLICY = PolicyContext(consumer=True, enforcement="enforced")


# Every action x outcome
for action in c.ACTIONS:
    facts = base_facts(action)
    dec = d.decide(action, SUBJECT, facts, POLICY, CLOCK)
    check(f"{action}: complete evidence ALLOW", dec.outcome == "ALLOW", dec.to_dict())
    # block
    facts_b = base_facts(action)
    facts_b["integrity_mismatch"] = True
    dec_b = d.decide(action, SUBJECT, facts_b, POLICY, CLOCK)
    check(f"{action}: integrity mismatch BLOCK", dec_b.outcome == "BLOCK")
    check(f"{action}: block reason code", "INTEGRITY_MISMATCH" in dec_b.reason_codes)
    # insufficient
    facts_i = base_facts(action)
    first = BUILTIN_ACTION_CHECKS[action][0]
    facts_i["checks"].pop(first)
    dec_i = d.decide(action, SUBJECT, facts_i, POLICY, CLOCK)
    check(f"{action}: missing required check INSUFFICIENT", dec_i.outcome == "INSUFFICIENT")
    check(f"{action}: missing check named", first in dec_i.missing_checks)
    # review
    facts_r = base_facts(action)
    facts_r["findings"] = [
        {
            "rule": "some-warning",
            "severity": "medium",
            "file": "a.py",
            "line": 1,
            "tool": "agent-checks",
        }
    ]
    dec_r = d.decide(action, SUBJECT, facts_r, POLICY, CLOCK)
    check(f"{action}: warning REVIEW", dec_r.outcome == "REVIEW")
    check(f"{action}: review reason", "REVIEW_REQUIRED" in dec_r.reason_codes)

# Mixed failure: block preserved when other required checks failed
facts = base_facts("execute")
facts["checks"] = {}
facts["prohibited_capability"] = True
dec = d.decide("execute", SUBJECT, facts, POLICY, CLOCK)
check(
    "block preserved with missing checks",
    dec.outcome == "BLOCK" and "PROHIBITED_CAPABILITY" in dec.reason_codes,
)

# Block + review includes review reason
facts = base_facts("load")
facts["integrity_mismatch"] = True
facts["findings"] = [{"rule": "w", "severity": "medium", "file": "a", "line": 1}]
dec = d.decide("load", SUBJECT, facts, POLICY, CLOCK)
check(
    "block includes review reason", dec.outcome == "BLOCK" and "REVIEW_REQUIRED" in dec.reason_codes
)

# Unknown action and malformed inputs never allow
dec = d.decide("teleport", SUBJECT, {}, POLICY, CLOCK)
check(
    "unknown action is insufficient",
    dec.outcome == "INSUFFICIENT" and "ACTION_UNSUPPORTED" in dec.reason_codes,
)
dec = d.decide("load", None, None, None, CLOCK)
check("malformed inputs are insufficient", dec.outcome == "INSUFFICIENT")
dec = d.decide("load", SUBJECT, {"checks": {"x": "bad"}, "findings": "bad"}, POLICY, CLOCK)
check("malformed facts never allow", dec.outcome != "ALLOW")

# Partial scope and metadata-only never allow
for scope in (
    {"mode": "fast"},
    {"mode": "privacy-only"},
    {"mode": "metadata"},
    {"mode": "changed"},
):
    facts = base_facts("execute")
    facts["scope"] = scope
    dec = d.decide("execute", SUBJECT, facts, POLICY, CLOCK)
    check(
        f"scope {scope['mode']} cannot allow",
        dec.outcome == "INSUFFICIENT" and "PARTIAL_SCOPE" in dec.reason_codes,
    )

# Scoped evidence: warning on open does not affect independently verified load
facts = base_facts("load")
facts["findings"] = [
    {
        "rule": "editor-warning",
        "severity": "medium",
        "file": "README.md",
        "line": 1,
        "affected_actions": ["open"],
    }
]
dec = d.decide("load", SUBJECT, facts, POLICY, CLOCK)
check("scoped warning does not block separate verified load", dec.outcome == "ALLOW")
facts_open = base_facts("open")
facts_open["findings"] = copy.deepcopy(facts["findings"])
check(
    "scoped warning still reviews open",
    d.decide("open", SUBJECT, facts_open, POLICY, CLOCK).outcome == "REVIEW",
)

# Policy denial and denied action
pol = PolicyContext(consumer=True, enforcement="enforced", denied_actions={"execute"})
dec = d.decide("execute", SUBJECT, base_facts("execute"), pol, CLOCK)
check("policy denial blocks", dec.outcome == "BLOCK" and "POLICY_DENIED" in dec.reason_codes)

# Trusted suppression with expiry: valid suppresses warning, expired does not
facts = base_facts("load")
facts["findings"] = [
    {
        "rule": "w",
        "severity": "medium",
        "file": "a",
        "line": 1,
        "suppressed": True,
        "suppression": {
            "rule": "w",
            "reason": "accepted",
            "until": "2030-01-01",
            "source": "trusted-policy",
            "signer": "org",
        },
    }
]
check(
    "valid trusted exception reviews? no, allows",
    d.decide("load", SUBJECT, facts, POLICY, CLOCK).outcome == "ALLOW",
)
facts["findings"][0]["suppression"]["until"] = "2020-01-01"
dec = d.decide("load", SUBJECT, facts, POLICY, CLOCK)
check("expired trusted exception does not suppress", dec.outcome == "REVIEW")
# Untrusted target suppression never lowers
facts = base_facts("load")
facts["findings"] = [
    {
        "rule": "w",
        "severity": "medium",
        "file": "a",
        "line": 1,
        "suppressed": True,
        "suppression": {"rule": "w", "reason": "repo says ok", "source": "ignore"},
    }
]
check(
    "target suppression never lowers consumer decision",
    d.decide("load", SUBJECT, facts, POLICY, CLOCK).outcome == "REVIEW",
)

# Identity mismatch blocks; unknown format insufficient
facts = base_facts("load")
facts["identity"] = {"verified": True, "mismatch": True}
check(
    "identity mismatch blocks", d.decide("load", SUBJECT, facts, POLICY, CLOCK).outcome == "BLOCK"
)
facts = base_facts("load")
facts["unsupported_format"] = True
check(
    "unsupported format insufficient",
    d.decide("load", SUBJECT, facts, POLICY, CLOCK).outcome == "INSUFFICIENT",
)

# Required environment and validity
dec = d.decide("download", SUBJECT, base_facts("download"), POLICY, CLOCK)
check(
    "download allow is quarantine only",
    "QUARANTINE_ONLY" in dec.reason_codes and dec.required_environment.get("quarantine_only"),
)
check("decision records policy digest", dec.policy_digest == POLICY.digest)
check("decision records subject digest", dec.subject_digest == SUBJECT["digest"])

# Determinism and ordering
facts1 = base_facts("execute")
facts1["findings"] = [
    {"rule": "b", "severity": "high", "file": "b", "line": 2},
    {"rule": "a", "severity": "high", "file": "a", "line": 1},
]
facts2 = copy.deepcopy(facts1)
facts2["findings"].reverse()
d1 = d.decide("execute", SUBJECT, facts1, POLICY, CLOCK)
d2 = d.decide("execute", SUBJECT, facts2, POLICY, CLOCK)
check("reordering facts leaves output unchanged", d1.to_dict() == d2.to_dict())

# Property: removing required evidence never produces ALLOW
for action in c.ACTIONS:
    facts = base_facts(action)
    check(
        f"{action}: control allows",
        d.decide(action, SUBJECT, facts, POLICY, CLOCK).outcome == "ALLOW",
    )
    for req in BUILTIN_ACTION_CHECKS[action]:
        f = copy.deepcopy(facts)
        f["checks"].pop(req, None)
        if d.decide(action, SUBJECT, f, POLICY, CLOCK).outcome == "ALLOW":
            check(f"{action}: removing {req} still allows", False)
            break
    else:
        check(f"{action}: removing any required check prevents ALLOW", True)

# Property: adding a block never lowers restrictions
for action in c.ACTIONS:
    base = d.decide(action, SUBJECT, base_facts(action), POLICY, CLOCK)
    f = base_facts(action)
    f["integrity_mismatch"] = True
    blocked = d.decide(action, SUBJECT, f, POLICY, CLOCK)
    check(
        f"{action}: adding a block never lowers",
        blocked.outcome == "BLOCK" and base.outcome != "BLOCK",
    )

# decide_all_actions covers every action deterministically
all_d = d.decide_all_actions(SUBJECT, base_facts("execute"), POLICY, CLOCK)
check("decide_all_actions covers every action", set(all_d) == set(c.ACTIONS))
check(
    "all decisions serialize and parse",
    all(c.Decision.from_dict(v.to_dict()).to_dict() == v.to_dict() for v in all_d.values()),
)

sys.exit(fail)

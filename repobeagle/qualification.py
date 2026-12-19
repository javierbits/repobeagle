"""Qualification summaries for isolated observations, dependency environments and reports.

Pure functions only: no execution, no network, no mutation. A qualification never
upgrades an incomplete observation or an unresolved dependency graph, and no
weaker isolation runtime can qualify as a stronger boundary.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from typing import Any

STRONGER_RUNTIMES = {
    "runsc": "gVisor",
    "kata": "VM (Kata)",
    "kata-runtime": "VM (Kata)",
}
PINNED_IMAGE_RE = re.compile(r"@sha256:[0-9a-f]{64}$")
DIGEST_RE = re.compile(r"sha256:[0-9a-f]{64}$")
SCHEMA = "repobeagle-qualification"
SCHEMA_VERSION = 1


def _check(ok: bool, reason: str = "") -> dict[str, Any]:
    return {"status": "complete" if ok else "missing", "reason": "" if ok else reason}


def _as_mapping(value: Any) -> Mapping[str, Any]:
    if isinstance(value, Mapping):
        return value
    to_dict = getattr(value, "to_dict", None)
    if callable(to_dict):
        result = to_dict()
        if isinstance(result, Mapping):
            return result
    return {}


def _mapping(value: Any) -> dict[str, Any]:
    return dict(value) if isinstance(value, Mapping) else {}


def _list(value: Any) -> list[Any]:
    return list(value) if isinstance(value, list) else []


def _pinned_image(image: str, digest: str) -> tuple[bool, str]:
    """Require a full sha256 pin and reject conflicting image/digest values."""
    embedded: str | None = None
    if "@" in image:
        name, _, suffix = image.rpartition("@")
        if not name or "@" in name or not DIGEST_RE.fullmatch(suffix):
            return False, "worker image digest is malformed"
        embedded = suffix
    field = digest.strip() if isinstance(digest, str) else ""
    if field and not DIGEST_RE.fullmatch(field):
        return False, "image_digest is malformed"
    if embedded and field and embedded != field:
        return False, "image digest conflicts with image_digest"
    if embedded or field:
        return True, ""
    return False, "worker image is not pinned by sha256 digest"


def qualify_isolation(isolation: Any) -> dict[str, Any]:
    """Qualify the isolation boundary itself: stronger runtime, pinned image, explicit egress denied."""
    iso = dict(_as_mapping(isolation))
    runtime = str(iso.get("runtime") or "")
    image = str(iso.get("image") or "")
    digest = str(iso.get("image_digest") or "")
    pinned, pin_reason = _pinned_image(image, digest)
    raw_network = iso.get("network")
    egress = raw_network.strip() if isinstance(raw_network, str) and raw_network.strip() else None
    fallback = iso.get("fallback") is True
    checks = {
        "supported": _check(
            iso.get("supported") is True,
            str(iso.get("reason") or "isolation runtime is not available"),
        ),
        "stronger_runtime": _check(
            runtime in STRONGER_RUNTIMES,
            f"runtime {runtime or 'none'!r} is not a stronger isolation runtime (gVisor/VM required)",
        ),
        "pinned_image": _check(pinned, pin_reason),
        "egress_denied": _check(
            egress == "none",
            f"network policy is {egress!r}; explicit 'none' egress evidence is required",
        ),
        "no_weaker_fallback": _check(
            not fallback,
            "a weaker isolation fallback is never permitted",
        ),
    }
    reasons = [c["reason"] for c in checks.values() if c["reason"]]
    qualified = all(c["status"] == "complete" for c in checks.values())
    return {
        "qualified": qualified,
        "boundary": STRONGER_RUNTIMES.get(runtime, "none"),
        "runtime": runtime or None,
        "image": image or None,
        "egress": egress,
        "fallback": fallback,
        "checks": checks,
        "reasons": reasons,
    }


def qualify_observation(result: Any) -> dict[str, Any]:
    """Qualify isolated behavior reporting from explicit observation states.

    A quiet or partial run is never promoted to qualified: every state must be
    confirmed and cleanup must be independently verified.
    """
    doc = dict(_as_mapping(result))
    states = _mapping(doc.get("states"))
    isolation = qualify_isolation(doc.get("isolation") or doc.get("runtime") or {})
    fallback = doc.get("fallback") is True or bool(isolation.get("fallback"))
    status = str(doc.get("status") or "")
    evidence = _mapping(doc.get("evidence"))
    blocked = _mapping(doc.get("blocked_attempts"))
    blocked_net = _list(blocked.get("network"))

    def state(name: str, fallback: bool = False) -> bool:
        value = states.get(name)
        return bool(value) if isinstance(value, bool) else bool(fallback)

    runtime_started = state("runtime_started", status == "completed")
    instrumentation_ready = state(
        "instrumentation_ready",
        doc.get("instrumentation_complete") is True,
    )
    target_executed = state("target_executed", doc.get("executed") is True)
    observation_complete = state(
        "observation_complete",
        status == "completed" and runtime_started and target_executed and instrumentation_ready,
    )
    cleanup_verified = state(
        "cleanup_verified",
        doc.get("cleanup_verified") is True,
    )
    checks = {
        "isolation": _check(
            bool(isolation["qualified"]),
            "; ".join(isolation["reasons"]) or "isolation boundary is not qualified",
        ),
        "runtime_started": _check(runtime_started, "isolated runtime did not start"),
        "instrumentation_ready": _check(
            instrumentation_ready, "instrumentation did not establish an observation baseline"
        ),
        "target_executed": _check(target_executed, "target execution was not confirmed"),
        "observation_complete": _check(
            observation_complete, "observation did not complete with confirmed target execution"
        ),
        "cleanup_verified": _check(
            cleanup_verified, "disposable environment cleanup was not independently verified"
        ),
        "no_weaker_fallback": _check(
            not fallback,
            "a weaker isolation fallback is never permitted",
        ),
    }
    qualified = all(c["status"] == "complete" for c in checks.values())
    reasons = list(dict.fromkeys(r for c in checks.values() if (r := c["reason"])))
    observed = {
        key: len(value) if isinstance(value, list) else 0 for key, value in sorted(evidence.items())
    }
    return {
        "schema": SCHEMA,
        "schema_version": SCHEMA_VERSION,
        "kind": "observation",
        "qualified": qualified,
        "status": "qualified" if qualified else "unqualified",
        "confidence": "confirmed"
        if qualified
        else ("unconfirmed" if target_executed else "not_executed"),
        "boundary": isolation["boundary"],
        "runtime": isolation["runtime"],
        "image": isolation["image"],
        "fallback": fallback,
        "executed": target_executed,
        "observed": observed,
        "blocked": {"network": [str(x)[:300] for x in blocked_net[:50]]},
        "checks": checks,
        "isolation": isolation,
        "reasons": reasons,
    }


def qualify_dependency_environment(resolution: Any) -> dict[str, Any]:
    """Qualify a resolved dependency environment from its resolution graph."""
    graph = dict(_as_mapping(resolution))
    if isinstance(graph.get("resolution"), Mapping):
        graph = _mapping(graph["resolution"])
    dists = _list(graph.get("distributions"))
    unresolved_list = _list(graph.get("unresolved"))
    conflicts_list = _list(graph.get("conflicts"))
    edges_list = _list(graph.get("edges"))
    stale = graph.get("stale") is True
    ecosystems: dict[str, int] = {}
    for dist in dists:
        if isinstance(dist, Mapping):
            eco = str(dist.get("ecosystem") or "unknown")
            ecosystems[eco] = ecosystems.get(eco, 0) + 1
    checks = {
        "resolved": _check(
            bool(dists),
            "no resolved distributions (dependency environment is empty)",
        ),
        "unresolved": _check(
            not unresolved_list,
            f"{len(unresolved_list)} unresolved dependency requirement(s)",
        ),
        "conflicts": _check(
            not conflicts_list,
            f"{len(conflicts_list)} dependency conflict(s)",
        ),
        "fresh": _check(
            not stale,
            "dependency resolution is marked stale",
        ),
        "platform": _check(
            bool(str(graph.get("platform") or "")),
            "dependency resolution does not name a target platform",
        ),
    }
    qualified = all(c["status"] == "complete" for c in checks.values())
    reasons = [c["reason"] for c in checks.values() if c["reason"]]
    return {
        "schema": SCHEMA,
        "schema_version": SCHEMA_VERSION,
        "kind": "dependency_environment",
        "qualified": qualified,
        "status": "qualified" if qualified else "unqualified",
        "platform": str(graph.get("platform") or ""),
        "digest": str(graph.get("digest") or ""),
        "distributions": len(dists),
        "edges": len(edges_list),
        "ecosystems": dict(sorted(ecosystems.items())),
        "unresolved": len(unresolved_list),
        "conflicts": len(conflicts_list),
        "stale": stale,
        "checks": checks,
        "reasons": reasons,
    }


def qualify_scan_report(report: Any) -> dict[str, Any]:
    """Qualify a scan report's coverage and decision completeness."""
    doc = dict(_as_mapping(report))
    meta = _mapping(doc.get("meta"))
    scope = _mapping(meta.get("scope"))
    decision = _mapping(doc.get("decision"))
    complete = meta.get("complete") is True
    partial = scope.get("partial") is True or str(scope.get("mode") or "full") not in (
        "full",
        "privacy-excluded",
    )
    decision_outcome = str(decision.get("outcome") or "")
    missing = decision.get("missing_checks")
    missing_checks = missing if isinstance(missing, list) else []
    checks = {
        "complete": _check(complete, "scan did not complete"),
        "scope": _check(not partial, "scan scope is partial"),
        "decision": _check(
            not decision or (decision_outcome not in ("", "INSUFFICIENT") and not missing_checks),
            "consumer decision is insufficient or missing checks",
        ),
    }
    qualified = all(c["status"] == "complete" for c in checks.values())
    reasons = [c["reason"] for c in checks.values() if c["reason"]]
    manifests = meta.get("dependency_manifests")
    notes = []
    if isinstance(manifests, list) and manifests:
        notes.append(
            "dependency manifests are present; use a resolved dependency environment for qualification"
        )
    return {
        "schema": SCHEMA,
        "schema_version": SCHEMA_VERSION,
        "kind": "scan",
        "qualified": qualified,
        "status": "qualified" if qualified else "unqualified",
        "complete": complete,
        "scope_mode": str(scope.get("mode") or "full"),
        "decision_outcome": decision_outcome or None,
        "missing_checks": [str(x) for x in missing_checks],
        "checks": checks,
        "notes": notes,
        "reasons": reasons,
    }


def qualify_report(doc: Any) -> dict[str, Any]:
    """Qualify any stored report shape (inspect/run result, get resolution, scan report)."""
    report = dict(_as_mapping(doc))
    components: dict[str, dict[str, Any]] = {}
    schema = str(report.get("schema") or "")
    if (
        schema in ("inspect", "run-result")
        or "states" in report
        or ("isolation" in report and "findings" not in report)
    ):
        components["observation"] = qualify_observation(report)
    if "resolution" in report or "distributions" in report:
        components["dependency_environment"] = qualify_dependency_environment(report)
    if report.get("meta") is not None and (
        "verdict" in report or "findings" in report or "counts" in report
    ):
        components["scan"] = qualify_scan_report(report)
    kinds = sorted(components)
    if not kinds:
        return {
            "schema": SCHEMA,
            "schema_version": SCHEMA_VERSION,
            "kind": "unknown",
            "qualified": False,
            "status": "unqualified",
            "components": {},
            "reasons": ["unrecognized report shape (expected inspect, run, get or scan JSON)"],
        }
    qualified = all(component.get("qualified") is True for component in components.values())
    reasons = list(
        dict.fromkeys(
            reason
            for component in components.values()
            for reason in (component.get("reasons") or [])
        )
    )
    return {
        "schema": SCHEMA,
        "schema_version": SCHEMA_VERSION,
        "kind": kinds[0] if len(kinds) == 1 else "combined",
        "qualified": qualified,
        "status": "qualified" if qualified else "unqualified",
        "components": components,
        "reasons": reasons,
    }

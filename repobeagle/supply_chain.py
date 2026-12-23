"""Supply-chain intelligence summary over a stored scan report.

Pure report analysis: no network, no re-scan, no execution. External attestations
and OSV evidence are surfaced with their provenance and staleness, never promoted
above the report's own verdict.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Mapping
from typing import Any

from .core import SEV_ORDER, remediation_for

SCHEMA = "repobeagle-supply-chain"
SCHEMA_VERSION = 1

CATEGORY_PREFIXES = (
    ("source_integrity", ("submodule-", "dockerfile-base-", "dependency-confusion")),
    ("workflow", ("gha-",)),
    (
        "dependencies",
        ("npm-", "pypi-", "cargo-", "dependency-", "lockfile", "package-"),
    ),
    ("provenance", ("attestation-", "attest-", "slsa-", "scorecard-", "provenance-")),
    ("vulnerability", ("osv-", "vulnerab-", "cve-")),
)


def _rule_of(finding: Mapping[str, Any]) -> str:
    rule = finding.get("rule")
    if isinstance(rule, str) and rule:
        return rule
    title = str(finding.get("title") or "")
    return title.split(":", 1)[0].strip()


def _category(rule: str) -> str:
    lowered = rule.lower()
    for category, prefixes in CATEGORY_PREFIXES:
        if lowered.startswith(prefixes):
            return category
    return "other"


def _attestation_summary(meta: Mapping[str, Any]) -> dict[str, Any]:
    raw = meta.get("attestation")
    entries: list[dict[str, Any]] = []
    if isinstance(raw, Mapping):
        raw = [raw]
    if isinstance(raw, list):
        for item in raw:
            if not isinstance(item, Mapping):
                continue
            entry = {
                "source": item.get("source"),
                "url": item.get("url"),
                "retrieved_at": item.get("retrieved_at"),
                "stale": bool(item.get("stale")),
            }
            for key in ("score", "date", "slsa_level", "level", "version", "advisories", "checks"):
                if key in item:
                    entry[key] = item[key]
            entries.append(entry)
    return {
        "available": bool(entries),
        "sources": [str(e.get("source") or "unknown") for e in entries],
        "stale": any(e["stale"] for e in entries),
        "entries": entries[:20],
    }


def summarize_report(report: Any) -> dict[str, Any]:
    """Build a bounded supply-chain intelligence summary from a stored scan report."""
    if not isinstance(report, Mapping):
        raise ValueError("report root is not an object")
    meta: dict[str, Any] = dict(report["meta"]) if isinstance(report.get("meta"), Mapping) else {}
    raw_findings = report.get("findings")
    findings = raw_findings if isinstance(raw_findings, list) else []
    active = [
        f
        for f in findings
        if isinstance(f, Mapping)
        and not f.get("suppressed")
        and str(f.get("severity") or "") in SEV_ORDER
    ]
    categorized: dict[str, list[dict[str, Any]]] = {
        "source_integrity": [],
        "workflow": [],
        "dependencies": [],
        "provenance": [],
        "vulnerability": [],
        "other": [],
    }
    for f in active:
        rule = _rule_of(f)
        category = _category(rule)
        if category == "other":
            continue
        remediation = str(f.get("remediation") or remediation_for(f) or "").strip()
        categorized[category].append(
            {
                "rule": rule,
                "severity": f.get("severity"),
                "file": f.get("file"),
                "line": f.get("line"),
                "title": f.get("title"),
                "remediation": remediation,
                "evidence_ids": [str(x) for x in f.get("evidence_ids") or []]
                if isinstance(f.get("evidence_ids"), list)
                else [],
            }
        )
    counts = {category: len(rows) for category, rows in categorized.items()}
    severities = Counter(str(f.get("severity")) for rows in categorized.values() for f in rows)
    supply_rows = [f for rows in categorized.values() for f in rows]
    ranked = sorted(
        supply_rows,
        key=lambda f: (
            -SEV_ORDER.get(str(f.get("severity")), 0),
            str(f.get("rule") or ""),
            str(f.get("file") or ""),
            int(f.get("line") or 0),
        ),
    )
    if any(f["severity"] in ("critical", "high") for f in supply_rows):
        risk = "high"
    elif any(f["severity"] == "medium" for f in supply_rows):
        risk = "medium"
    elif supply_rows:
        risk = "low"
    else:
        risk = "none"
    manifests_raw = meta.get("dependency_manifests")
    manifests = [str(x) for x in manifests_raw[:100]] if isinstance(manifests_raw, list) else []
    scope: dict[str, Any] = dict(meta["scope"]) if isinstance(meta.get("scope"), Mapping) else {}
    decision: dict[str, Any] = (
        dict(report["decision"]) if isinstance(report.get("decision"), Mapping) else {}
    )
    attestation = _attestation_summary(meta)
    vulnerabilities = categorized["vulnerability"]
    recommendations: list[str] = []
    for f in ranked:
        rem = f.get("remediation")
        if rem and rem not in recommendations:
            recommendations.append(rem)
        if len(recommendations) >= 10:
            break
    return {
        "schema": SCHEMA,
        "schema_version": SCHEMA_VERSION,
        "risk": risk,
        "verdict": report.get("verdict"),
        "counts": {
            "total": len(supply_rows),
            "by_category": counts,
            "by_severity": {s: int(severities.get(s, 0)) for s in SEV_ORDER if severities.get(s)},
        },
        "categories": {k: v[:20] for k, v in categorized.items() if k != "other"},
        "top_findings": ranked[:20],
        "recommendations": recommendations,
        "provenance": attestation,
        "vulnerabilities": {
            "count": len(vulnerabilities),
            "findings": vulnerabilities[:20],
            "offline_db": meta.get("osv_db"),
            "offline_vulnerabilities": bool(meta.get("offline_vulnerabilities")),
        },
        "dependencies": {
            "manifests": manifests,
            "count": len(manifests),
            "resolved_graph": "resolution" in report,
        },
        "coverage": {
            "complete": meta.get("complete") is True,
            "scope": str(scope.get("mode") or "unknown"),
            "partial": bool(scope.get("partial")),
            "suppressed": len(report.get("suppressed") or [])
            if isinstance(report.get("suppressed"), list)
            else int(meta.get("suppressed") or 0),
        },
        "decision": {
            "outcome": decision.get("outcome"),
            "action": decision.get("action"),
            "next_step": decision.get("next_step"),
        },
    }

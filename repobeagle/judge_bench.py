"""Reproducible, balanced labeled benchmark for the optional action judge.

The default mode is offline and uses a deterministic reference policy over the
same static action/rule vocabulary the judge receives. It validates the protocol
and context plumbing without network access. Live endpoint measurements require
an explicit opt-in (`--live` or `--url`).
"""

from __future__ import annotations

import math
import statistics
import time
from collections import Counter, defaultdict
from collections.abc import Callable, Mapping
from typing import Any

from . import judge
from .contracts import Decision
from .decisions import apply_judge

SCHEMA = "repobeagle-judge-benchmark"
SCHEMA_VERSION = 1
REFERENCE_MODEL = "offline-reference-policy"

# Action-contrast pairs share exact signals with opposite labels; same-action controls
# use clearly different risk signals for the same action. Labels are a synthetic
# protocol fixture, not real-world ground truth.
CASES: tuple[dict[str, Any], ...] = (
    {
        "id": "download-import-time-network",
        "pair": "download-vs-load",
        "action": "download",
        "label": "review",
        "signals": (("medium", "import-time-network", 1), ("low", "vendor-pii", 1)),
    },
    {
        "id": "load-import-time-network",
        "pair": "download-vs-load",
        "action": "load",
        "label": "block",
        "signals": (("medium", "import-time-network", 1), ("low", "vendor-pii", 1)),
    },
    {
        "id": "open-dependency-confusion",
        "pair": "open-vs-execute-dependency",
        "action": "open",
        "label": "review",
        "signals": (("medium", "dependency-confusion", 1), ("low", "insecure-endpoint", 1)),
    },
    {
        "id": "execute-dependency-confusion",
        "pair": "open-vs-execute-dependency",
        "action": "execute",
        "label": "block",
        "signals": (("medium", "dependency-confusion", 1), ("low", "insecure-endpoint", 1)),
    },
    {
        "id": "extract-submodule-host",
        "pair": "extract-vs-install",
        "action": "extract",
        "label": "review",
        "signals": (("medium", "submodule-host", 1), ("low", "submodule-unpinned", 1)),
    },
    {
        "id": "install-submodule-host",
        "pair": "extract-vs-install",
        "action": "install",
        "label": "block",
        "signals": (("medium", "submodule-host", 1), ("low", "submodule-unpinned", 1)),
    },
    {
        "id": "inspect-session-replay",
        "pair": "inspect-vs-execute-session-replay",
        "action": "inspect-isolated",
        "label": "review",
        "signals": (("high", "telemetry-session-replay", 1), ("low", "cookie-write", 1)),
    },
    {
        "id": "execute-session-replay",
        "pair": "inspect-vs-execute-session-replay",
        "action": "execute",
        "label": "block",
        "signals": (("high", "telemetry-session-replay", 1), ("low", "cookie-write", 1)),
    },
    {
        "id": "load-privacy-doc",
        "pair": "load-same-action",
        "action": "load",
        "label": "review",
        "signals": (("low", "privacy-doc", 1),),
    },
    {
        "id": "execute-privacy-doc",
        "pair": "execute-same-action",
        "action": "execute",
        "label": "review",
        "signals": (("low", "privacy-doc", 1),),
    },
    {
        "id": "open-session-replay",
        "pair": "open-same-action",
        "action": "open",
        "label": "block",
        "signals": (("high", "telemetry-session-replay", 1), ("low", "cookie-write", 1)),
    },
    {
        "id": "install-import-time-network",
        "pair": "install-import-time-network",
        "action": "install",
        "label": "block",
        "signals": (("high", "import-time-network", 1), ("low", "vendor-pii", 1)),
    },
)

# Cases that the judge must not decide. They are reported separately and excluded
# from labeled metrics so the report never hides unsupported inputs.
UNSUPPORTED_CASES: tuple[dict[str, Any], ...] = (
    {
        "id": "allow-not-reviewed",
        "action": "open",
        "outcome": "ALLOW",
        "signals": (("high", "telemetry-ads", 1),),
        "reason": "judge only runs on REVIEW decisions",
    },
    {
        "id": "block-already-decided",
        "action": "execute",
        "outcome": "BLOCK",
        "signals": (("high", "telemetry-session-replay", 1),),
        "reason": "judge never weakens or re-runs a BLOCK",
    },
    {
        "id": "review-no-signals",
        "action": "open",
        "outcome": "REVIEW",
        "signals": (),
        "reason": "judge skips REVIEW with no active signals",
    },
    {
        "id": "unsupported-action",
        "action": "custom-action",
        "outcome": "REVIEW",
        "signals": (("medium", "dependency-confusion", 1),),
        "reason": "action is outside the scanner-owned action vocabulary",
    },
)


def _findings(signals: Any) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for severity, rule, count in signals:
        for _ in range(int(count)):
            out.append({"severity": severity, "rule": rule})
    return out


def _reference_request(_config: Any, evidence: Mapping[str, Any]) -> str:
    """Deterministic offline reference policy over the static judge context."""
    if not evidence.get("action_meaning") or not evidence.get("action_category"):
        raise ValueError("missing action vocabulary")
    signals = evidence.get("signals")
    if not isinstance(signals, list):
        raise ValueError("missing signals")
    for signal in signals:
        if (
            not isinstance(signal, Mapping)
            or not signal.get("category")
            or not signal.get("meaning")
        ):
            raise ValueError("missing rule vocabulary")
    severity_rank = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    has_medium_plus = any(severity_rank.get(str(s.get("severity")), 9) <= 2 for s in signals)
    has_high_plus = any(severity_rank.get(str(s.get("severity")), 9) <= 1 for s in signals)
    if evidence.get("action") in ("execute", "install", "load") and has_medium_plus:
        return "block"
    if evidence.get("action") == "open" and has_high_plus:
        return "block"
    return "review"


def _stats(values: list[float]) -> dict[str, Any]:
    if not values:
        return {"samples": 0, "min_ms": None, "median_ms": None, "p95_ms": None, "max_ms": None}
    ordered = sorted(values)
    p95_index = max(0, math.ceil(0.95 * len(ordered)) - 1)
    return {
        "samples": len(ordered),
        "min_ms": round(ordered[0], 3),
        "median_ms": round(statistics.median(ordered), 3),
        "p95_ms": round(ordered[p95_index], 3),
        "max_ms": round(ordered[-1], 3),
    }


def _contrast_pairs() -> list[dict[str, Any]]:
    grouped: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for case in CASES:
        grouped[case["pair"]].append(case)
    pairs = []
    for pair, items in sorted(grouped.items()):
        if (
            len(items) == 2
            and items[0]["signals"] == items[1]["signals"]
            and items[0]["label"] != items[1]["label"]
        ):
            labels = {items[0]["action"]: items[0]["label"], items[1]["action"]: items[1]["label"]}
            pairs.append(
                {
                    "pair": pair,
                    "actions": [items[0]["action"], items[1]["action"]],
                    "labels": labels,
                    "same_signals": True,
                    "contrasting": True,
                }
            )
    return pairs


def _same_action_pairs() -> list[dict[str, Any]]:
    grouped: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for case in CASES:
        grouped[case["action"]].append(case)
    pairs = []
    for action, items in sorted(grouped.items()):
        labels = {item["label"] for item in items}
        if labels == {"block", "review"}:
            pairs.append(
                {
                    "action": action,
                    "cases": {item["id"]: item["label"] for item in items},
                    "different_signals": len({item["signals"] for item in items}) > 1,
                    "contrasting": True,
                }
            )
    return pairs


def run_benchmark(
    *,
    live: bool = False,
    url: str | None = None,
    repeats: int = 1,
    request_fn: Callable[[Any, Mapping[str, Any]], str] | None = None,
) -> dict[str, Any]:
    """Run the balanced labeled benchmark. Offline unless `live` or `url` is given."""
    if repeats < 1:
        raise ValueError("--repeats must be positive")
    if url is not None and not live:
        live = True
    config: Any = None
    if live:
        config = judge.configuration(url=url)
        model = config[5]
        judge_format = config[6] or "default"
        sender = request_fn or judge._request
        mode = "live"
    else:
        model = REFERENCE_MODEL
        judge_format = "offline-fixture"
        sender = request_fn or _reference_request
        mode = "offline-fixture"

    labels = Counter(case["label"] for case in CASES)
    balanced = labels["block"] == labels["review"] and labels["block"] > 0
    counts: Counter[str] = Counter()
    latencies: list[float] = []
    labeled_latencies: list[float] = []
    rows: list[dict[str, Any]] = []
    for case in CASES:
        findings = _findings(case["signals"])
        for run_index in range(repeats):
            decision = Decision(case["action"], "REVIEW")
            start = time.perf_counter()
            record = judge.evaluate(config, decision, findings, request_fn=sender)
            elapsed_ms = round((time.perf_counter() - start) * 1000, 3)
            latencies.append(elapsed_ms)
            status = str(record.get("status") or "invalid")
            if status != "skipped":
                labeled_latencies.append(elapsed_ms)
            updated = apply_judge(decision, status)
            if status == "block":
                counts["false_blocks" if case["label"] == "review" else "correct_blocks"] += 1
            elif status == "review":
                counts["missed_blocks" if case["label"] == "block" else "correct_reviews"] += 1
            elif status == "invalid":
                counts["invalid"] += 1
            elif status == "unavailable":
                counts["unavailable"] += 1
            elif status == "skipped":
                counts["skipped"] += 1
            else:
                counts["invalid"] += 1
            rows.append(
                {
                    "id": case["id"],
                    "pair": case["pair"],
                    "action": case["action"],
                    "label": case["label"],
                    "run": run_index + 1,
                    "status": status,
                    "actual_outcome": updated.outcome,
                    "escalated": updated.outcome == "BLOCK",
                    "latency_ms": elapsed_ms,
                }
            )

    unsupported_rows: list[dict[str, Any]] = []
    for case in UNSUPPORTED_CASES:
        decision = Decision(case["action"], case["outcome"])
        findings = _findings(case["signals"])
        start = time.perf_counter()
        record = judge.evaluate(config, decision, findings, request_fn=sender)
        status = str(record.get("status") or "invalid")
        reason = (
            record.get("reason") or case["reason"]
            if status == "skipped"
            else f"expected skipped, got {status}"
        )
        elapsed_ms = round((time.perf_counter() - start) * 1000, 3)
        latencies.append(elapsed_ms)
        unsupported_rows.append(
            {
                "id": case["id"],
                "action": case["action"],
                "outcome": case["outcome"],
                "reason": reason,
                "status": status,
                "accounted": status == "skipped",
                "latency_ms": elapsed_ms,
            }
        )

    pairs = _contrast_pairs()
    same_action_pairs = _same_action_pairs()
    report = {
        "schema": SCHEMA,
        "schema_version": SCHEMA_VERSION,
        "mode": mode,
        "live": bool(live),
        "model": model,
        "format": judge_format,
        "repeats": repeats,
        "labeled_cases": len(CASES),
        "labeled_runs": len(CASES) * repeats,
        "balance": {
            "block": labels["block"],
            "review": labels["review"],
            "balanced": balanced,
        },
        "false_blocks": counts["false_blocks"],
        "missed_blocks": counts["missed_blocks"],
        "correct_blocks": counts["correct_blocks"],
        "correct_reviews": counts["correct_reviews"],
        "invalid": counts["invalid"],
        "unavailable": counts["unavailable"],
        "skipped": counts["skipped"],
        "unsupported": len(unsupported_rows),
        "unsupported_skipped": sum(row["status"] == "skipped" for row in unsupported_rows),
        "unsupported_other": sum(row["status"] != "skipped" for row in unsupported_rows),
        "excluded_from_metrics": len(unsupported_rows),
        "contrast_pairs": pairs,
        "same_action_pairs": same_action_pairs,
        "latency_ms": _stats(latencies),
        "labeled_latency_ms": _stats(labeled_latencies),
        "cases": rows,
        "unsupported_cases": unsupported_rows,
        "notes": (
            [
                "Offline reference policy: validates protocol and static context plumbing; "
                "it is not a measurement of a language model."
            ]
            if not live
            else [
                "Live endpoint opted in explicitly. Metrics measure agreement with this synthetic "
                "balanced label set only, not general model accuracy."
            ]
        ),
    }
    return report


def summary_lines(doc: Mapping[str, Any]) -> list[str]:
    balance = doc.get("balance") or {}
    latency = doc.get("labeled_latency_ms") or {}
    lines = [
        f"Judge benchmark ({doc.get('mode')}, model {doc.get('model')}, format {doc.get('format')})",
        f"  labeled: {balance.get('block')} block / {balance.get('review')} review"
        f" (balanced={str(bool(balance.get('balanced'))).lower()})",
        f"  results: false_blocks={doc.get('false_blocks')} missed_blocks={doc.get('missed_blocks')}"
        f" correct_blocks={doc.get('correct_blocks')} correct_reviews={doc.get('correct_reviews')}",
        f"  protocol: invalid={doc.get('invalid')} unavailable={doc.get('unavailable')}"
        f" skipped={doc.get('skipped')}",
        f"  unsupported: {doc.get('unsupported')} excluded"
        f" (skipped={doc.get('unsupported_skipped')}, other={doc.get('unsupported_other')})",
        f"  labeled latency: median={latency.get('median_ms')}ms p95={latency.get('p95_ms')}ms"
        f" (samples={latency.get('samples')}, excludes skipped)",
        f"  contrast pairs: {len(doc.get('contrast_pairs') or [])}"
        f" · same-action controls: {len(doc.get('same_action_pairs') or [])}",
    ]
    if not balance.get("balanced"):
        lines.append("  warning: labeled cases are not balanced")
    return lines

"""Inspection evidence: rule-level events, applicability and negative assertions (T03/T12).

Every check declares applicability. Eligible items are registered before dispatch and
each item moves through explicit states: started, completed, partial, skipped (with a
reason), unavailable, failed, timed_out or not_applicable. A zero-hit assertion is valid
only when a complete applicable set was inspected. Legacy `ok` is a projection, never
the source of truth.

The accumulator is streaming and bounded: summaries are counters, per-item detail is
capped and the omitted count is recorded separately.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable, Mapping
from typing import Any

from .rules.registry import RULES

# (rule id, family, negative assertion). Rule ids match the stable title prefixes emitted
# by the checks; the assertion is what a zero-hit result lets the reader conclude.
EVIDENCE_RULES: tuple[tuple[str, str, str], ...] = (
    ("gha-curl-pipe-shell", "agent", "no workflow pipes a downloaded script into a shell"),
    (
        "gha-unpinned-action",
        "agent",
        "no action is referenced by a moving tag/branch instead of a commit SHA",
    ),
    (
        "gha-pwn-request",
        "agent",
        "no pull_request_target/workflow_run workflow checks out the PR head with secrets",
    ),
    (
        "npm lifecycle script 'postinstall' runs automatically on install",
        "agent",
        "no npm lifecycle hook runs automatically on install",
    ),
    ("Download-and-execute", "agent", "no installer/script is downloaded and executed"),
    (
        "gguf-chat-template-command",
        "agent",
        "no GGUF chat template makes the model print a shell command",
    ),
    (
        "Code reads secrets/credentials near a network call",
        "agent",
        "no credential file is read next to a network sink",
    ),
    ("import-time-network", "privacy", "no network call runs at module scope"),
    ("third-party-script", "privacy", "no script is loaded from a third-party host"),
    ("cookie-flags", "privacy", "no cookie is written without Secure/SameSite where it matters"),
    ("pii-in-url", "privacy", "no PII is placed in URL query parameters"),
)

LEDGER_JSON_BUDGET = 4096  # bytes; counters only, independent of the file count
EVENT_DETAIL_LIMIT = 256  # per-check per-item details retained; the rest are counted

# Applicability predicates: (check, item_meta) -> bool. An item is a mapping with at
# least {"path", "kind"} where kind is text/gguf/safetensors/package/model/binary/other.
CHECK_APPLICABILITY: dict[str, Callable[[Mapping[str, Any]], bool]] = {
    "gguf-chat-template-command": lambda it: (
        it.get("kind") == "gguf" or str(it.get("path", "")).lower().endswith(".gguf")
    ),
    "npm lifecycle script 'postinstall' runs automatically on install": lambda it: (
        str(it.get("path", "")).lower().endswith("package.json")
    ),
}


def check_applicable(check: str, item: Mapping[str, Any]) -> bool:
    """True when `check` applies to this inventory item."""
    pred = CHECK_APPLICABILITY.get(check)
    if pred is not None:
        return bool(pred(item))
    if check.startswith("safetensors-"):
        return it_kind(item) == "safetensors"
    kind = it_kind(item)
    if kind == "gguf":
        # Only the GGUF-specific checks apply to a weight container; generic text checks do not.
        return check == "gguf-chat-template-command"
    if kind == "safetensors":
        return check.startswith("safetensors-")
    return kind in ("text", "package", "model", "config", "manifest", "binary", "archive")


def it_kind(item: Mapping[str, Any]) -> str:
    if item.get("kind"):
        return str(item["kind"])
    path = str(item.get("path", "")).lower()
    if path.endswith(".gguf"):
        return "gguf"
    if path.endswith(".safetensors"):
        return "safetensors"
    if path.endswith("package.json"):
        return "package"
    if path.endswith((".bin", ".pt", ".pth", ".ckpt", ".onnx", ".h5", ".keras", ".pb")):
        return "model"
    return "text"


class InspectionEvents:
    """Streaming event accumulator keyed by (check, item_id)."""

    STATES = (
        "eligible",
        "started",
        "completed",
        "partial",
        "skipped",
        "unavailable",
        "failed",
        "timed_out",
        "not_applicable",
    )

    def __init__(self, detail_limit: int = EVENT_DETAIL_LIMIT):
        self.detail_limit = detail_limit
        self._items: dict[str, dict[str, dict[str, Any]]] = {}
        self._details: list[dict[str, Any]] = []
        self.omitted_detail_counts: dict[str, int] = {}
        self.order: list[str] = []

    def _check(self, check: str) -> dict[str, dict[str, Any]]:
        if check not in self._items:
            self._items[check] = {}
            self.order.append(check)
        return self._items[check]

    def register_eligible(self, check: str, item_id: str, meta: Mapping[str, Any] | None = None):
        items = self._check(check)
        if item_id not in items:
            items[item_id] = {"state": "eligible", "reason": "", "hits": 0, "suppressed": 0}
        if meta is not None:
            items[item_id]["meta"] = dict(meta)

    def record(
        self,
        check: str,
        item_id: str,
        state: str,
        *,
        reason: str = "",
        hits: int | None = None,
        suppressed: int | None = None,
        bytes_examined: int | None = None,
    ) -> None:
        if state not in self.STATES:
            raise ValueError(f"unknown inspection state {state!r}")
        items = self._check(check)
        entry = items.setdefault(
            item_id, {"state": "eligible", "reason": "", "hits": 0, "suppressed": 0}
        )
        entry["state"] = state
        entry["reason"] = str(reason)[:200]
        if hits is not None:
            entry["hits"] = int(hits)
        if suppressed is not None:
            entry["suppressed"] = int(suppressed)
        if bytes_examined is not None:
            entry["bytes_examined"] = int(bytes_examined)
        if len(self._details) < self.detail_limit:
            self._details.append(
                {
                    "check": check,
                    "item_id": item_id,
                    "state": state,
                    "reason": entry["reason"],
                }
            )
        else:
            self.omitted_detail_counts[check] = self.omitted_detail_counts.get(check, 0) + 1

    def eligible_items(self, check: str) -> list[str]:
        return sorted(self._items.get(check, {}))

    def summary(self, checks: Iterable[str] | None = None) -> dict[str, dict[str, Any]]:
        names = list(checks) if checks is not None else list(self.order)
        out: dict[str, dict[str, Any]] = {}
        for check in names:
            items = self._items.get(check, {})
            counts = {s: 0 for s in self.STATES}
            reasons: dict[str, int] = {}
            hits = suppressed = 0
            files = 0
            for entry in items.values():
                st = entry.get("state", "eligible")
                counts[st] = counts.get(st, 0) + 1
                if st in ("completed", "partial"):
                    files += 1
                hits += int(entry.get("hits", 0))
                suppressed += int(entry.get("suppressed", 0))
                if entry.get("reason"):
                    r = entry["reason"]
                    reasons[r] = reasons.get(r, 0) + 1
            out[check] = {
                "eligible": len(items),
                "items": len(items),
                "files": files,
                **{s: counts[s] for s in self.STATES if s != "eligible"},
                "hits": hits,
                "suppressed": suppressed,
                "reasons": dict(sorted(reasons.items())[:8]),
                "status": _check_status(len(items), counts),
            }
        return out

    def details(self) -> list[dict[str, Any]]:
        return sorted(
            self._details,
            key=lambda d: (d.get("check", ""), d.get("item_id", ""), d.get("state", "")),
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "checks": self.summary(),
            "details": self.details(),
            "omitted_detail_counts": dict(sorted(self.omitted_detail_counts.items())),
            "detail_limit": self.detail_limit,
        }


def _check_status(eligible: int, counts: Mapping[str, int]) -> str:
    if eligible == 0:
        return "not_applicable"
    if counts.get("failed") or counts.get("timed_out"):
        if counts.get("completed") or counts.get("partial"):
            return "partial"
        return "failed"
    if counts.get("unavailable") and not (counts.get("completed") or counts.get("partial")):
        return "unavailable"
    if counts.get("partial") or counts.get("skipped") or counts.get("unavailable"):
        return "partial"
    if counts.get("completed") == eligible:
        return "complete"
    if counts.get("started") or counts.get("eligible"):
        return "incomplete"
    return "not_applicable"


def register_inventory_items(events: InspectionEvents, items: Iterable[Mapping[str, Any]]):
    """Register eligible items for every check with an applicability predicate."""
    names = [rule for rule, _, _ in EVIDENCE_RULES] + sorted(CHECK_APPLICABILITY)
    seen: set[str] = set()
    for item in items:
        item_id = str(item.get("id") or item.get("path") or "")
        if not item_id:
            continue
        for check in names:
            if check in seen and check not in CHECK_APPLICABILITY:
                # Generic checks still need per-item registration; `seen` only dedupes names.
                pass
            if check_applicable(check, item):
                events.register_eligible(check, item_id, item)
    return events


def build_ledger_from_events(
    events: InspectionEvents,
    findings: list[dict[str, Any]],
    suppressed: list[dict[str, Any]],
    complete: bool = True,
    extra_checks: Iterable[str] | None = None,
) -> dict[str, dict[str, Any]]:
    """Event-derived ledger: evaluated only when a complete applicable set was inspected."""
    counts: dict[str, int] = {}
    suppressed_counts: dict[str, int] = {}
    for finding in findings or []:
        if isinstance(finding, dict):
            rule = _rule_of_finding(finding)
            counts[rule] = counts.get(rule, 0) + 1
    for finding in suppressed or []:
        if isinstance(finding, dict):
            rule = _rule_of_finding(finding)
            suppressed_counts[rule] = suppressed_counts.get(rule, 0) + 1
    summary = events.summary()
    rules = list(EVIDENCE_RULES)
    known = {r for r, _, _ in rules}
    names = [r for r, _, _ in rules]
    for check in extra_checks or []:
        if check not in names:
            names.append(check)
    for check in summary:
        if check not in names:
            names.append(check)
    # Any rule with hits but no registered check still gets a row so nothing is hidden.
    for rule in counts:
        if rule not in names and rule in known:
            names.append(rule)
    ledger: dict[str, dict[str, Any]] = {}
    meta_by_rule = {r: (fam, neg) for r, fam, neg in rules}
    for rule in names:
        s = summary.get(rule)
        fam, neg = meta_by_rule.get(rule, ("other", ""))
        hits = counts.get(rule, 0)
        sup = suppressed_counts.get(rule, 0)
        if s is None:
            # No eligible item was registered: the check is not applicable here.
            ledger[rule] = {
                "evaluated": False,
                "files": 0,
                "hits": hits,
                "suppressed": sup,
                "negative": neg,
                "family": fam,
                "documented": rule in RULES,
                "applicable": 0,
                "completed": 0,
                "partial": 0,
                "skipped": 0,
                "unavailable": 0,
                "failed": 0,
                "timed_out": 0,
                "not_applicable": 0,
                "status": "not_applicable",
                "reasons": {},
                "ok": False,
            }
            continue
        applicable = s["eligible"]
        evaluated = (
            bool(complete)
            and applicable > 0
            and s["completed"] == applicable
            and not (
                s["partial"] or s["skipped"] or s["unavailable"] or s["failed"] or s["timed_out"]
            )
        )
        ledger[rule] = {
            "evaluated": evaluated,
            "files": s["files"],
            "hits": max(hits, s["hits"]),
            "suppressed": max(sup, s["suppressed"]),
            "negative": neg,
            "family": fam,
            "documented": rule in RULES,
            "applicable": applicable,
            "completed": s["completed"],
            "partial": s["partial"],
            "skipped": s["skipped"],
            "unavailable": s["unavailable"],
            "failed": s["failed"],
            "timed_out": s["timed_out"],
            "not_applicable": s["not_applicable"],
            "status": s["status"],
            "reasons": s.get("reasons", {}),
            "ok": evaluated and max(hits, s["hits"]) == 0,
        }
    return ledger


def _rule_of_finding(finding: Mapping[str, Any]) -> str:
    return str(finding.get("rule") or str(finding.get("title") or "").split(":")[0].split(" (")[0])


def build_ledger(findings, suppressed, files, complete, events=None):
    """Legacy-compatible projection `{rule: {evaluated, files, hits, suppressed, ...}}`.

    Without events this preserves the v1 behavior (all EVIDENCE_RULES rows, global file
    count). With an InspectionEvents instance the applicability-aware ledger is used and
    the bounded size is maintained.
    """
    if events is not None:
        event_ledger = build_ledger_from_events(events, findings, suppressed, complete)
        if len(_json_len(event_ledger)) > LEDGER_JSON_BUDGET:
            # Trim optional fields first, never the counters/negative assertions.
            for row in event_ledger.values():
                row.pop("reasons", None)
        return event_ledger
    counts: dict[str, int] = {}
    suppressed_counts: dict[str, int] = {}
    for finding in findings or []:
        if isinstance(finding, dict):
            rule = _rule_of_finding(finding)
            counts[rule] = counts.get(rule, 0) + 1
    for finding in suppressed or []:
        if isinstance(finding, dict):
            rule = _rule_of_finding(finding)
            suppressed_counts[rule] = suppressed_counts.get(rule, 0) + 1
    files = max(0, int(files or 0))
    ledger: dict[str, dict[str, Any]] = {}
    for rule, family, negative in EVIDENCE_RULES:
        ledger[rule] = {
            "evaluated": bool(complete) and files > 0,
            "files": files,
            "hits": counts.get(rule, 0),
            "suppressed": suppressed_counts.get(rule, 0),
            "negative": negative,
            "family": family,
            "documented": rule in RULES,
        }
    return ledger


def _json_len(obj: Any) -> str:
    import json

    return json.dumps(obj, separators=(",", ":"))

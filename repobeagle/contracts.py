"""Versioned safety contracts and strict report readers (T01).

Every retained object has a schema id and an integer version. Parsing is strict:
duplicate JSON keys, non-finite numbers, excessive nesting, wrong types and unknown
security-critical fields or versions are rejected. Unknown schema versions are
display-only: authorization is always unavailable for them.

The module is stdlib-only and has no imports from other scanner modules so it can be
used by decisions, receipts, policy and the CLI without cycles.
"""

from __future__ import annotations

import fnmatch
import hashlib
import json
import math
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any

ACTION_PRECEDENCE: dict[str, int] = {
    "UNKNOWN": 0,
    "ALLOW": 0,
    "REVIEW": 1,
    "INSUFFICIENT": 2,
    "BLOCK": 3,
}


def action_rank(action: Any) -> int:
    return ACTION_PRECEDENCE.get(str(action or "UNKNOWN").upper(), 0)


def strongest_action(actions: Iterable[str]) -> str:
    best = "ALLOW"
    best_rank = 0
    for value in actions:
        candidate = str(value or "UNKNOWN").upper()
        rank = action_rank(candidate)
        if rank > best_rank:
            best, best_rank = candidate, rank
    return best


# --- Centralized display/exit tables (T01) -----------------------------------------
SCHEMA_VERSION = 2

# The four outcomes for each action. They are deliberately not a single numeric ordering
# across risk and coverage: BLOCK outranks INSUFFICIENT in the decision order, but the
# two dimensions (risk findings and evidence coverage) are kept separately.
OUTCOMES = ("ALLOW", "REVIEW", "BLOCK", "INSUFFICIENT")
OUTCOME_RANK = {"ALLOW": 0, "REVIEW": 1, "BLOCK": 2, "INSUFFICIENT": 2}
OUTCOME_COLOR = {
    "ALLOW": "green",
    "REVIEW": "yellow",
    "BLOCK": "red",
    "INSUFFICIENT": "unknown",
}
OUTCOME_EXIT = {"ALLOW": 0, "REVIEW": 1, "BLOCK": 2, "INSUFFICIENT": 3}
OPERATIONAL_ERROR_EXIT = 4

RISK_COLORS = ("GREEN", "YELLOW", "RED")
RISK_EXIT = {"GREEN": 0, "YELLOW": 1, "RED": 2}

ACTIONS = ("download", "extract", "open", "install", "load", "execute", "inspect-isolated")
ACTION_SET = frozenset(ACTIONS)

ENFORCEMENT_STATES = ("enforced", "advisory", "unavailable")

REASON_CODES = (
    "IDENTITY_MISMATCH",
    "POLICY_DENIED",
    "CHECK_MISSING",
    "PARTIAL_SCOPE",
    "FORMAT_UNSUPPORTED",
    "REFERENCE_UNRESOLVED",
    "BUDGET_EXHAUSTED",
    "REVIEW_REQUIRED",
    "JUDGE_BLOCK",
    "BINDING_UNAVAILABLE",
    "STALE_EVIDENCE",
    "INTEGRITY_MISMATCH",
    "PROHIBITED_CAPABILITY",
    "REQUIRED_CHECK_FAILED",
    "POLICY_INVALID",
    "POLICY_EXPIRED",
    "INSPECTION_INCOMPLETE",
    "NO_APPLICABLE_EVIDENCE",
    "EVIDENCE_SUFFICIENT",
    "QUARANTINE_ONLY",
    "SANDBOX_UNAVAILABLE",
    "UNKNOWN_SCHEMA",
    "ACTION_UNSUPPORTED",
)

SEVERITIES = ("critical", "high", "medium", "low", "info")
SEVERITY_RANK = {s: i for i, s in enumerate(SEVERITIES)}

MAX_DEPTH = 64
MAX_STRING = 1_000_000


class ContractError(ValueError):
    """A retained object failed strict validation."""


class UnknownSchema(ContractError):
    """A schema id/version this reader does not understand (display-only, no authority)."""

    def __init__(self, kind: str, version: Any):
        self.kind = kind
        self.version = version
        self.display_only = True
        super().__init__(f"unknown schema {kind!r} version {version!r}: display-only")


# --- Strict JSON helpers -----------------------------------------------------------
def _reject_constant(token: str):
    raise ContractError(f"non-finite number {token!r} is not allowed")


def _no_duplicate_pairs(pairs):
    out: dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise ContractError(f"duplicate JSON key {key!r}")
        out[key] = value
    return out


def strict_loads(text: str | bytes) -> Any:
    """Parse strict JSON: UTF-8, no duplicate keys, no NaN/Infinity, bounded nesting."""
    if isinstance(text, bytes):
        try:
            text = text.decode("utf-8", errors="strict")
        except UnicodeDecodeError as ex:
            raise ContractError(f"invalid UTF-8: {ex}") from ex
    if not isinstance(text, str):
        raise ContractError("JSON input must be str or bytes")
    try:
        obj = json.loads(
            text,
            object_pairs_hook=_no_duplicate_pairs,
            parse_constant=_reject_constant,
        )
    except ContractError:
        raise
    except (ValueError, TypeError) as ex:
        raise ContractError(f"invalid JSON: {ex}") from ex
    _check_depth(obj)
    return obj


def _check_depth(obj: Any, depth: int = 0) -> None:
    if depth > MAX_DEPTH:
        raise ContractError(f"JSON nesting exceeds {MAX_DEPTH}")
    if isinstance(obj, dict):
        for k, v in obj.items():
            if not isinstance(k, str):
                raise ContractError("JSON object keys must be strings")
            _check_depth(v, depth + 1)
    elif isinstance(obj, list):
        for v in obj:
            _check_depth(v, depth + 1)
    elif isinstance(obj, float) and not math.isfinite(obj):
        raise ContractError("non-finite number is not allowed")
    elif isinstance(obj, str) and len(obj) > MAX_STRING:
        raise ContractError("string exceeds maximum length")


def canonical_json(obj: Any) -> str:
    """Deterministic UTF-8 JSON: sorted keys, no whitespace, no NaN."""
    _check_depth(obj)
    return json.dumps(
        obj,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    )


def canonical_bytes(obj: Any) -> bytes:
    return canonical_json(obj).encode("utf-8")


def digest_of(obj: Any) -> str:
    return "sha256:" + hashlib.sha256(canonical_bytes(obj)).hexdigest()


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def selection_match(path: str, patterns: Sequence[str]) -> bool:
    """Shared selection semantics: exact path, directory prefix, or explicit glob."""
    p = str(path)
    for raw in patterns or ():
        pat = str(raw)
        if not pat:
            continue
        if p == pat or fnmatch.fnmatchcase(p, pat) or p.startswith(pat.rstrip("/") + "/"):
            return True
    return False


def resolve_selected_paths(
    paths: Sequence[str],
    include: Sequence[str] | None = None,
    exclude: Sequence[str] | None = None,
) -> list[str]:
    """Apply the single include/exclude selection algorithm used by producer and validator."""
    inc = [str(x) for x in (include or ())]
    selected = list(paths)
    if inc:
        selected = [p for p in selected if selection_match(p, inc)]
    exc = [str(x) for x in (exclude or ())]
    if exc:
        selected = [p for p in selected if not selection_match(p, exc)]
    return sorted(selected)


SELECTION_ISSUE_CODES = {
    "REQUESTED_FILE_MISSING",
    "REQUESTED_SELECTION_INCOMPLETE",
    "SELECTION_PATTERN_UNMATCHED",
    "SELECTION_CONFLICT",
}


def selection_issues(
    entry_paths: Sequence[str],
    requested_paths: Sequence[str] | None = None,
    include: Sequence[str] | None = None,
    exclude: Sequence[str] | None = None,
) -> list[dict[str, str]]:
    """Report requested selection patterns that are not fulfilled by acquired entries.

    Semantics: explicitly named files and unmatched wildcard/directory patterns are
    mandatory; a pattern explicitly covered by an exclusion is treated as intentionally
    excluded rather than missing.
    """
    entries = list(entry_paths)
    excludes = [str(x) for x in (exclude or ())]
    patterns: list[str] = []
    for raw in list(requested_paths or ()) + list(include or ()):
        pat = str(raw)
        if pat and pat not in patterns:
            patterns.append(pat)
    issues: list[dict[str, str]] = []
    for pat in patterns:
        if any(selection_match(ep, [pat]) for ep in entries):
            continue
        if selection_match(pat, excludes):
            continue
        code = (
            "SELECTION_PATTERN_UNMATCHED"
            if any(ch in pat for ch in "*?[") or pat.endswith("/")
            else "REQUESTED_FILE_MISSING"
        )
        issues.append({"code": code, "pattern": pat})
    return issues


def acquired_content_digest(blobs: Sequence[Mapping[str, Any]]) -> str:
    """Canonical aggregate digest of acquired content inventory (path + digest pairs)."""
    items = sorted(
        (
            {
                "path": b.get("path_in_manifest")
                if b.get("path_in_manifest") is not None
                else b.get("path"),
                "digest": b.get("digest"),
            }
            for b in blobs
        ),
        key=lambda x: str(x["path"]),
    )
    return digest_of(items)


# --- Schema registry ---------------------------------------------------------------
SCHEMAS: dict[str, int] = {
    "request": 1,
    "manifest": 1,
    "inventory": 1,
    "inspection": 1,
    "coverage": 1,
    "decision": 1,
    "report-safety": 1,
    "receipt": 1,
    "policy": 1,
    "intelligence": 1,
}


def check_schema(kind: str, doc: Mapping[str, Any]) -> None:
    if not isinstance(doc, Mapping):
        raise ContractError(f"{kind}: expected object")
    if doc.get("schema") != kind:
        raise ContractError(f"{kind}: schema id must be {kind!r}")
    ver = doc.get("schema_version")
    if not isinstance(ver, int) or isinstance(ver, bool) or ver < 1:
        raise ContractError(f"{kind}: schema_version must be a positive integer")
    want = SCHEMAS.get(kind)
    if want is not None and ver != want:
        raise UnknownSchema(kind, ver)


def _require(obj: Mapping[str, Any], key: str, typ, *, allow_none: bool = False):
    if key not in obj:
        raise ContractError(f"missing field {key!r}")
    val = obj[key]
    if val is None and allow_none:
        return None
    if typ is int:
        if not isinstance(val, int) or isinstance(val, bool):
            raise ContractError(f"{key!r} must be an integer")
    elif not isinstance(val, typ):
        raise ContractError(f"{key!r} must be {getattr(typ, '__name__', typ)}")
    return val


def _require_str(obj, key, allow_none=False):
    return _require(obj, key, str, allow_none=allow_none)


def _require_int(obj, key, *, minimum: int | None = None, allow_none=False):
    v = _require(obj, key, int, allow_none=allow_none)
    if v is not None and minimum is not None and v < minimum:
        raise ContractError(f"{key!r} must be >= {minimum}")
    return v


def _require_bool(obj, key):
    if key not in obj or not isinstance(obj[key], bool):
        raise ContractError(f"{key!r} must be a boolean")
    return obj[key]


def _require_list(obj, key):
    v = _require(obj, key, list)
    return v


def _require_dict(obj, key):
    v = _require(obj, key, dict)
    return v


def _reject_unknown(obj: Mapping[str, Any], allowed: set[str], where: str) -> None:
    extra = set(obj) - allowed
    if extra:
        raise ContractError(f"{where}: unknown field(s) {', '.join(sorted(extra))}")


def _valid_digest(value: Any) -> bool:
    if not isinstance(value, str) or ":" not in value:
        return False
    algo, _, hexpart = value.partition(":")
    if algo not in ("sha256", "sha512", "git-sha1"):
        return False
    if algo == "git-sha1":
        return len(hexpart) in (40, 64) and all(c in "0123456789abcdef" for c in hexpart)
    size = 64 if algo == "sha256" else 128
    return len(hexpart) == size and all(c in "0123456789abcdef" for c in hexpart)


def _valid_timestamp(value: Any) -> bool:
    if not isinstance(value, str) or len(value) != 20 or not value.endswith("Z"):
        return False
    try:
        import time as _time

        _time.strptime(value, "%Y-%m-%dT%H:%M:%SZ")
        return True
    except ValueError:
        return False


# --- Typed objects -----------------------------------------------------------------
@dataclass
class Request:
    scheme: str
    origin: str
    target_id: str
    ref: str | None = None
    paths: list[str] = field(default_factory=list)
    action: str = "download"
    loader: str | None = None
    runner: str | None = None
    target_os: str | None = None
    arch: str | None = None
    abi: str | None = None
    features: list[str] = field(default_factory=list)
    extras: list[str] = field(default_factory=list)
    network: str = "denied"
    policy_id: str | None = None
    budget: dict[str, Any] = field(default_factory=dict)
    report_mode: str = "consumer"
    schema: str = "request"
    schema_version: int = 1

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema": self.schema,
            "schema_version": self.schema_version,
            "scheme": self.scheme,
            "origin": self.origin,
            "target_id": self.target_id,
            "ref": self.ref,
            "paths": sorted(self.paths),
            "action": self.action,
            "loader": self.loader,
            "runner": self.runner,
            "target_os": self.target_os,
            "arch": self.arch,
            "abi": self.abi,
            "features": sorted(self.features),
            "extras": sorted(self.extras),
            "network": self.network,
            "policy_id": self.policy_id,
            "budget": self.budget,
            "report_mode": self.report_mode,
        }

    @classmethod
    def from_dict(cls, doc: Mapping[str, Any]) -> Request:
        check_schema("request", doc)
        _reject_unknown(
            doc,
            {
                "schema",
                "schema_version",
                "scheme",
                "origin",
                "target_id",
                "ref",
                "paths",
                "action",
                "loader",
                "runner",
                "target_os",
                "arch",
                "abi",
                "features",
                "extras",
                "network",
                "policy_id",
                "budget",
                "report_mode",
            },
            "request",
        )
        action = _require_str(doc, "action")
        if action not in ACTION_SET:
            raise ContractError(f"unknown action {action!r}")
        return cls(
            scheme=_require_str(doc, "scheme"),
            origin=_require_str(doc, "origin"),
            target_id=_require_str(doc, "target_id"),
            ref=_require_str(doc, "ref", allow_none=True),
            paths=[str(x) for x in _require_list(doc, "paths")],
            action=action,
            loader=_require_str(doc, "loader", allow_none=True),
            runner=_require_str(doc, "runner", allow_none=True),
            target_os=_require_str(doc, "target_os", allow_none=True),
            arch=_require_str(doc, "arch", allow_none=True),
            abi=_require_str(doc, "abi", allow_none=True),
            features=[str(x) for x in _require_list(doc, "features")],
            extras=[str(x) for x in _require_list(doc, "extras")],
            network=_require_str(doc, "network"),
            policy_id=_require_str(doc, "policy_id", allow_none=True),
            budget=_require_dict(doc, "budget"),
            report_mode=_require_str(doc, "report_mode"),
        )

    def digest(self) -> str:
        return digest_of(self.to_dict())


@dataclass
class ManifestEntry:
    path: str
    type: str = "file"
    role: str = "content"
    size: int | None = None
    mode: int | None = None
    digest: str | None = None
    digest_algorithm: str = "sha256"
    source: str = "local"
    verification_scope: str = "full"
    origin: str = ""
    object_ref: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "path": self.path,
            "type": self.type,
            "role": self.role,
            "size": self.size,
            "mode": self.mode,
            "digest": self.digest,
            "digest_algorithm": self.digest_algorithm,
            "source": self.source,
            "verification_scope": self.verification_scope,
            "origin": self.origin,
            "object_ref": self.object_ref,
        }

    @classmethod
    def from_dict(cls, doc: Mapping[str, Any]) -> ManifestEntry:
        if not isinstance(doc, Mapping):
            raise ContractError("manifest entry must be an object")
        allowed = {
            "path",
            "type",
            "role",
            "size",
            "mode",
            "digest",
            "digest_algorithm",
            "source",
            "verification_scope",
            "origin",
            "object_ref",
        }
        _reject_unknown(doc, allowed, "manifest entry")
        path = _require_str(doc, "path")
        if not path or path.startswith("/") or ".." in path.split("/"):
            raise ContractError(f"invalid manifest path {path!r}")
        size = _require_int(doc, "size", minimum=0, allow_none=True)
        digest = _require_str(doc, "digest", allow_none=True)
        if digest is not None and not _valid_digest(digest):
            raise ContractError(f"invalid digest {digest!r}")
        return cls(
            path=path,
            type=_require_str(doc, "type"),
            role=_require_str(doc, "role"),
            size=size,
            mode=_require_int(doc, "mode", minimum=0, allow_none=True),
            digest=digest,
            digest_algorithm=_require_str(doc, "digest_algorithm"),
            source=_require_str(doc, "source"),
            verification_scope=_require_str(doc, "verification_scope"),
            origin=_require_str(doc, "origin"),
            object_ref=_require_str(doc, "object_ref", allow_none=True),
        )


@dataclass
class UnresolvedReference:
    reference: str
    reason: str
    affected_actions: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "reference": self.reference,
            "reason": self.reason,
            "affected_actions": sorted(self.affected_actions),
        }

    @classmethod
    def from_dict(cls, doc: Mapping[str, Any]) -> UnresolvedReference:
        if not isinstance(doc, Mapping):
            raise ContractError("unresolved reference must be an object")
        _reject_unknown(doc, {"reference", "reason", "affected_actions"}, "unresolved reference")
        acts = [str(a) for a in _require_list(doc, "affected_actions")]
        for a in acts:
            if a not in ACTION_SET:
                raise ContractError(f"unknown affected action {a!r}")
        return cls(
            reference=_require_str(doc, "reference"),
            reason=_require_str(doc, "reason"),
            affected_actions=acts,
        )


@dataclass
class Manifest:
    origin: str
    target_id: str
    resolved_revision: str
    resolver: str
    resolver_version: str
    platform: dict[str, Any] = field(default_factory=dict)
    selection: dict[str, Any] = field(default_factory=dict)
    entries: list[ManifestEntry] = field(default_factory=list)
    dependencies: list[dict[str, Any]] = field(default_factory=list)
    unresolved: list[UnresolvedReference] = field(default_factory=list)
    requested_ref: str | None = None
    requested_identity: str | None = None
    schema: str = "manifest"
    schema_version: int = 1

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema": self.schema,
            "schema_version": self.schema_version,
            "origin": self.origin,
            "target_id": self.target_id,
            "requested_ref": self.requested_ref,
            "requested_identity": self.requested_identity,
            "resolved_revision": self.resolved_revision,
            "resolver": self.resolver,
            "resolver_version": self.resolver_version,
            "platform": self.platform,
            "selection": self.selection,
            "entries": [e.to_dict() for e in sorted(self.entries, key=lambda e: e.path)],
            "dependencies": sorted(self.dependencies, key=lambda d: canonical_json(d)),
            "unresolved": sorted(
                (u.to_dict() for u in self.unresolved), key=lambda u: u["reference"]
            ),
        }

    @classmethod
    def from_dict(cls, doc: Mapping[str, Any]) -> Manifest:
        check_schema("manifest", doc)
        allowed = {
            "schema",
            "schema_version",
            "origin",
            "target_id",
            "requested_ref",
            "requested_identity",
            "resolved_revision",
            "resolver",
            "resolver_version",
            "platform",
            "selection",
            "entries",
            "dependencies",
            "unresolved",
        }
        _reject_unknown(doc, allowed, "manifest")
        entries = [ManifestEntry.from_dict(e) for e in _require_list(doc, "entries")]
        paths = [e.path for e in entries]
        if len(set(paths)) != len(paths):
            raise ContractError("manifest has duplicate paths")
        return cls(
            origin=_require_str(doc, "origin"),
            target_id=_require_str(doc, "target_id"),
            requested_ref=_require_str(doc, "requested_ref", allow_none=True),
            requested_identity=_require_str(doc, "requested_identity", allow_none=True),
            resolved_revision=_require_str(doc, "resolved_revision"),
            resolver=_require_str(doc, "resolver"),
            resolver_version=_require_str(doc, "resolver_version"),
            platform=_require_dict(doc, "platform"),
            selection=_require_dict(doc, "selection"),
            entries=entries,
            dependencies=[dict(d) for d in _require_list(doc, "dependencies")],
            unresolved=[UnresolvedReference.from_dict(u) for u in _require_list(doc, "unresolved")],
        )

    def digest(self) -> str:
        return digest_of(self.to_dict())


@dataclass
class InventoryItem:
    id: str
    path: str
    parent_id: str | None = None
    original_path: str = ""
    container_chain: list[str] = field(default_factory=list)
    declared_format: str | None = None
    detected_formats: list[str] = field(default_factory=list)
    interpreters: list[str] = field(default_factory=list)
    executable: bool = False
    logical_size: int | None = None
    materialized_ranges: list[dict[str, Any]] = field(default_factory=list)
    full_digest: str | None = None
    classification_confidence: str = "unknown"
    rule_applicability: dict[str, Any] = field(default_factory=dict)
    status: str = "present"
    gaps: list[dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "parent_id": self.parent_id,
            "path": self.path,
            "original_path": self.original_path,
            "container_chain": list(self.container_chain),
            "declared_format": self.declared_format,
            "detected_formats": sorted(set(self.detected_formats)),
            "interpreters": sorted(set(self.interpreters)),
            "executable": bool(self.executable),
            "logical_size": self.logical_size,
            "materialized_ranges": sorted(
                (dict(r) for r in self.materialized_ranges),
                key=lambda r: (r.get("start", 0), r.get("end", 0)),
            ),
            "full_digest": self.full_digest,
            "classification_confidence": self.classification_confidence,
            "rule_applicability": dict(self.rule_applicability),
            "status": self.status,
            "gaps": sorted((dict(g) for g in self.gaps), key=lambda g: canonical_json(g)),
        }

    @classmethod
    def from_dict(cls, doc: Mapping[str, Any]) -> InventoryItem:
        allowed = {
            "id",
            "parent_id",
            "path",
            "original_path",
            "container_chain",
            "declared_format",
            "detected_formats",
            "interpreters",
            "executable",
            "logical_size",
            "materialized_ranges",
            "full_digest",
            "classification_confidence",
            "rule_applicability",
            "status",
            "gaps",
        }
        if not isinstance(doc, Mapping):
            raise ContractError("inventory item must be an object")
        _reject_unknown(doc, allowed, "inventory item")
        conf = _require_str(doc, "classification_confidence")
        if conf not in ("high", "medium", "low", "unknown"):
            raise ContractError(f"invalid classification_confidence {conf!r}")
        digest = _require_str(doc, "full_digest", allow_none=True)
        if digest is not None and not _valid_digest(digest):
            raise ContractError(f"invalid full_digest {digest!r}")
        return cls(
            id=_require_str(doc, "id"),
            parent_id=_require_str(doc, "parent_id", allow_none=True),
            path=_require_str(doc, "path"),
            original_path=_require_str(doc, "original_path"),
            container_chain=[str(x) for x in _require_list(doc, "container_chain")],
            declared_format=_require_str(doc, "declared_format", allow_none=True),
            detected_formats=[str(x) for x in _require_list(doc, "detected_formats")],
            interpreters=[str(x) for x in _require_list(doc, "interpreters")],
            executable=_require_bool(doc, "executable"),
            logical_size=_require_int(doc, "logical_size", minimum=0, allow_none=True),
            materialized_ranges=[dict(r) for r in _require_list(doc, "materialized_ranges")],
            full_digest=digest,
            classification_confidence=conf,
            rule_applicability=dict(_require_dict(doc, "rule_applicability")),
            status=_require_str(doc, "status"),
            gaps=[dict(g) for g in _require_list(doc, "gaps")],
        )


@dataclass
class Coverage:
    """Separated coverage dimensions. A missing value is never a successful check."""

    manifest: dict[str, Any] = field(
        default_factory=lambda: {
            "eligible": 0,
            "inspected": 0,
            "partial": 0,
            "skipped": 0,
            "failed": 0,
        }
    )
    text: dict[str, Any] = field(
        default_factory=lambda: {
            "eligible": 0,
            "inspected": 0,
            "partial": 0,
            "skipped": 0,
            "failed": 0,
        }
    )
    archive: dict[str, Any] = field(
        default_factory=lambda: {
            "eligible": 0,
            "inspected": 0,
            "partial": 0,
            "skipped": 0,
            "failed": 0,
        }
    )
    model: dict[str, Any] = field(
        default_factory=lambda: {
            "eligible": 0,
            "inspected": 0,
            "partial": 0,
            "skipped": 0,
            "failed": 0,
        }
    )
    payload: dict[str, Any] = field(
        default_factory=lambda: {
            "eligible": 0,
            "inspected": 0,
            "partial": 0,
            "skipped": 0,
            "failed": 0,
        }
    )
    dependency: dict[str, Any] = field(
        default_factory=lambda: {
            "eligible": 0,
            "inspected": 0,
            "partial": 0,
            "skipped": 0,
            "failed": 0,
        }
    )
    bytes_inspected: int = 0
    bytes_eligible: int = 0
    ranges: list[dict[str, Any]] = field(default_factory=list)
    omitted_detail_counts: dict[str, int] = field(default_factory=dict)
    unknown_totals: list[str] = field(default_factory=list)
    schema: str = "coverage"
    schema_version: int = 1

    DIMENSIONS = ("manifest", "text", "archive", "model", "payload", "dependency")
    COUNTERS = ("eligible", "inspected", "partial", "skipped", "failed")

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "schema": self.schema,
            "schema_version": self.schema_version,
            "bytes_inspected": self.bytes_inspected,
            "bytes_eligible": self.bytes_eligible,
            "ranges": sorted(
                (dict(r) for r in self.ranges), key=lambda r: (r.get("start", 0), r.get("end", 0))
            ),
            "omitted_detail_counts": dict(sorted(self.omitted_detail_counts.items())),
            "unknown_totals": sorted(self.unknown_totals),
        }
        for dim in self.DIMENSIONS:
            out[dim] = dict(getattr(self, dim))
        return out

    @classmethod
    def from_dict(cls, doc: Mapping[str, Any]) -> Coverage:
        check_schema("coverage", doc)
        _reject_unknown(
            doc,
            {
                "schema",
                "schema_version",
                "bytes_inspected",
                "bytes_eligible",
                "ranges",
                "omitted_detail_counts",
                "unknown_totals",
                *cls.DIMENSIONS,
            },
            "coverage",
        )
        obj = cls(
            bytes_inspected=_require_int(doc, "bytes_inspected", minimum=0),
            bytes_eligible=_require_int(doc, "bytes_eligible", minimum=0),
            ranges=[dict(r) for r in _require_list(doc, "ranges")],
            omitted_detail_counts={
                str(k): int(v) for k, v in _require_dict(doc, "omitted_detail_counts").items()
            },
            unknown_totals=[str(x) for x in _require_list(doc, "unknown_totals")],
        )
        for dim in cls.DIMENSIONS:
            raw = _require_dict(doc, dim)
            if set(raw) != set(cls.COUNTERS):
                raise ContractError(f"coverage.{dim} must have counters {cls.COUNTERS}")
            vals = {}
            for c in cls.COUNTERS:
                v = raw[c]
                if not isinstance(v, int) or isinstance(v, bool) or v < 0:
                    raise ContractError(f"coverage.{dim}.{c} must be a non-negative integer")
                vals[c] = v
            if (
                vals["inspected"] + vals["partial"] + vals["skipped"] + vals["failed"]
                > vals["eligible"]
            ):
                raise ContractError(f"coverage.{dim} counters exceed eligible")
            setattr(obj, dim, vals)
        return obj

    def dimension_state(self, dim: str) -> str:
        """'complete' | 'partial' | 'failed' | 'not-applicable' | 'none'."""
        d = getattr(self, dim)
        if d["eligible"] == 0:
            return "not-applicable"
        if d["failed"] and not (d["inspected"] or d["partial"]):
            return "failed"
        if d["inspected"] == d["eligible"] and not d["partial"] and not d["failed"]:
            return "complete"
        if d["inspected"] == 0 and d["partial"] == 0:
            return "none"
        return "partial"


@dataclass
class Inspection:
    parser: str
    parser_version: str
    ruleset: str
    input_digest: str
    bytes_examined: int = 0
    ranges: list[dict[str, Any]] = field(default_factory=list)
    structural_checks: list[dict[str, Any]] = field(default_factory=list)
    evidence_counters: dict[str, Any] = field(default_factory=dict)
    findings: list[dict[str, Any]] = field(default_factory=list)
    references: list[dict[str, Any]] = field(default_factory=list)
    edges: list[dict[str, Any]] = field(default_factory=list)
    duration_ms: int = 0
    termination_reason: str = "complete"
    item_id: str = ""
    evidence_ids: list[str] = field(default_factory=list)
    affected_actions: list[str] = field(default_factory=list)
    stage: str = "static"
    gaps: list[dict[str, Any]] = field(default_factory=list)
    schema: str = "inspection"
    schema_version: int = 1

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema": self.schema,
            "schema_version": self.schema_version,
            "parser": self.parser,
            "parser_version": self.parser_version,
            "ruleset": self.ruleset,
            "input_digest": self.input_digest,
            "bytes_examined": self.bytes_examined,
            "ranges": self.ranges,
            "structural_checks": self.structural_checks,
            "evidence_counters": self.evidence_counters,
            "findings": self.findings,
            "references": self.references,
            "edges": self.edges,
            "duration_ms": self.duration_ms,
            "termination_reason": self.termination_reason,
            "item_id": self.item_id,
            "evidence_ids": sorted(self.evidence_ids),
            "affected_actions": sorted(self.affected_actions),
            "stage": self.stage,
            "gaps": self.gaps,
        }

    @classmethod
    def from_dict(cls, doc: Mapping[str, Any]) -> Inspection:
        check_schema("inspection", doc)
        allowed = {
            "schema",
            "schema_version",
            "parser",
            "parser_version",
            "ruleset",
            "input_digest",
            "bytes_examined",
            "ranges",
            "structural_checks",
            "evidence_counters",
            "findings",
            "references",
            "edges",
            "duration_ms",
            "termination_reason",
            "item_id",
            "evidence_ids",
            "affected_actions",
            "stage",
            "gaps",
        }
        _reject_unknown(doc, allowed, "inspection")
        actions = [str(a) for a in _require_list(doc, "affected_actions")]
        for a in actions:
            if a not in ACTION_SET:
                raise ContractError(f"unknown affected action {a!r}")
        return cls(
            parser=_require_str(doc, "parser"),
            parser_version=_require_str(doc, "parser_version"),
            ruleset=_require_str(doc, "ruleset"),
            input_digest=_require_str(doc, "input_digest"),
            bytes_examined=_require_int(doc, "bytes_examined", minimum=0),
            ranges=[dict(r) for r in _require_list(doc, "ranges")],
            structural_checks=[dict(r) for r in _require_list(doc, "structural_checks")],
            evidence_counters=dict(_require_dict(doc, "evidence_counters")),
            findings=[dict(f) for f in _require_list(doc, "findings")],
            references=[dict(r) for r in _require_list(doc, "references")],
            edges=[dict(e) for e in _require_list(doc, "edges")],
            duration_ms=_require_int(doc, "duration_ms", minimum=0),
            termination_reason=_require_str(doc, "termination_reason"),
            item_id=_require_str(doc, "item_id"),
            evidence_ids=[str(x) for x in _require_list(doc, "evidence_ids")],
            affected_actions=actions,
            stage=_require_str(doc, "stage"),
            gaps=[dict(g) for g in _require_list(doc, "gaps")],
        )


@dataclass
class Decision:
    action: str
    outcome: str
    reason_codes: list[str] = field(default_factory=list)
    decisive_evidence_ids: list[str] = field(default_factory=list)
    missing_checks: list[str] = field(default_factory=list)
    next_step: str = ""
    policy_digest: str = ""
    subject_digest: str = ""
    required_environment: dict[str, Any] = field(default_factory=dict)
    validity: dict[str, Any] = field(default_factory=dict)
    enforcement: str = "advisory"
    risk: str = "GREEN"
    details: list[dict[str, Any]] = field(default_factory=list)
    schema: str = "decision"
    schema_version: int = 1

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema": self.schema,
            "schema_version": self.schema_version,
            "action": self.action,
            "outcome": self.outcome,
            "reason_codes": sorted(set(self.reason_codes)),
            "decisive_evidence_ids": sorted(set(self.decisive_evidence_ids)),
            "missing_checks": sorted(set(self.missing_checks)),
            "next_step": self.next_step,
            "policy_digest": self.policy_digest,
            "subject_digest": self.subject_digest,
            "required_environment": self.required_environment,
            "validity": self.validity,
            "enforcement": self.enforcement,
            "risk": self.risk,
            "details": sorted(self.details, key=lambda d: canonical_json(d)),
        }

    @classmethod
    def from_dict(cls, doc: Mapping[str, Any]) -> Decision:
        check_schema("decision", doc)
        allowed = {
            "schema",
            "schema_version",
            "action",
            "outcome",
            "reason_codes",
            "decisive_evidence_ids",
            "missing_checks",
            "next_step",
            "policy_digest",
            "subject_digest",
            "required_environment",
            "validity",
            "enforcement",
            "risk",
            "details",
        }
        _reject_unknown(doc, allowed, "decision")
        action = _require_str(doc, "action")
        if action not in ACTION_SET:
            raise ContractError(f"unknown action {action!r}")
        outcome = _require_str(doc, "outcome")
        if outcome not in OUTCOMES:
            raise ContractError(f"unknown outcome {outcome!r}")
        enforcement = _require_str(doc, "enforcement")
        if enforcement not in ENFORCEMENT_STATES:
            raise ContractError(f"unknown enforcement state {enforcement!r}")
        risk = _require_str(doc, "risk")
        if risk not in RISK_COLORS:
            raise ContractError(f"unknown risk color {risk!r}")
        codes = [str(c) for c in _require_list(doc, "reason_codes")]
        for c in codes:
            if c not in REASON_CODES:
                raise ContractError(f"unknown reason code {c!r}")
        if codes != sorted(set(codes)):
            raise ContractError("reason_codes must be sorted and deduplicated")
        return cls(
            action=action,
            outcome=outcome,
            reason_codes=codes,
            decisive_evidence_ids=[str(x) for x in _require_list(doc, "decisive_evidence_ids")],
            missing_checks=[str(x) for x in _require_list(doc, "missing_checks")],
            next_step=_require_str(doc, "next_step"),
            policy_digest=_require_str(doc, "policy_digest"),
            subject_digest=_require_str(doc, "subject_digest"),
            required_environment=dict(_require_dict(doc, "required_environment")),
            validity=dict(_require_dict(doc, "validity")),
            enforcement=enforcement,
            risk=risk,
            details=[dict(d) for d in _require_list(doc, "details")],
        )

    def exit_code(self) -> int:
        return OUTCOME_EXIT[self.outcome]


# --- Report safety block and readers ------------------------------------------------
def report_fingerprint(report: Mapping[str, Any]) -> str:
    """Deterministic fingerprint over safety-significant report inputs.

    Excludes timings, display strings, personal paths, notes and cache state. Findings
    are reduced to their security-relevant fields.
    """
    meta = report["meta"] if isinstance(report.get("meta"), Mapping) else {}
    findings = []
    for f in report.get("findings") or []:
        if not isinstance(f, Mapping):
            continue
        findings.append(
            {
                "rule": f.get("rule") or f.get("title"),
                "tool": f.get("tool"),
                "severity": f.get("severity"),
                "file": f.get("file"),
                "line": f.get("line"),
                "evidence": f.get("evidence"),
                "suppressed": bool(f.get("suppressed")),
            }
        )
    findings.sort(key=lambda f: canonical_json(f))
    tools = {}
    for name, entry in sorted((meta.get("tools") or {}).items()):
        if isinstance(entry, Mapping):
            tools[name] = {
                "findings": entry.get("findings"),
                "ok": entry.get("ok"),
                "version": entry.get("version"),
            }
    safety = meta["safety"] if isinstance(meta.get("safety"), Mapping) else {}
    material = {
        "version": report.get("version"),
        "schema_version": safety.get("schema_version", SCHEMA_VERSION),
        "verdict": report.get("verdict"),
        "counts": report.get("counts"),
        "target": meta.get("target"),
        "ref": meta.get("ref"),
        "commit": meta.get("commit"),
        "profile": meta.get("profile"),
        "ruleset": meta.get("ruleset"),
        "coverage": meta.get("coverage"),
        "tools": tools,
        "findings": findings,
        "policy_digest": (safety.get("policy") or {}).get("digest")
        if isinstance(safety.get("policy"), Mapping)
        else None,
        "identity": safety.get("identity"),
        "decisions": safety.get("decisions"),
    }
    return digest_of(material)


def safety_consistent(report: Mapping[str, Any]) -> bool:
    """True when meta.safety is internally consistent and its decisions match its facts."""
    if not isinstance(report, Mapping):
        return False
    meta = report.get("meta")
    if not isinstance(meta, Mapping):
        return False
    safety = meta.get("safety")
    if safety is None:
        return True  # legacy v1 report: no safety block to verify
    if not isinstance(safety, Mapping):
        return False
    try:
        if safety.get("schema") != "report-safety":
            return False
        if safety.get("schema_version") != SCHEMAS["report-safety"]:
            # Unknown versions are display-only, never consistent for authorization.
            return False
        if not isinstance(safety.get("request"), Mapping):
            return False
        cov = safety.get("coverage")
        if cov is not None:
            Coverage.from_dict(cov)
        enforcement = safety.get("enforcement")
        if enforcement not in ENFORCEMENT_STATES:
            return False
        decisions = safety.get("decisions")
        if not isinstance(decisions, Mapping) or not decisions:
            return False
        actions = safety.get("actions")
        if actions is not None:
            if set(actions) != set(decisions):
                return False
        for action, raw in decisions.items():
            if action not in ACTION_SET:
                return False
            dec = Decision.from_dict(raw)
            if dec.action != action:
                return False
            if enforcement == "unavailable" and dec.outcome == "ALLOW":
                return False
        requested = safety.get("requested_action")
        if requested is not None and requested not in decisions:
            return False
        if safety.get("policy") is not None:
            pol = safety["policy"]
            if not isinstance(pol, Mapping) or not isinstance(pol.get("digest"), str):
                return False
        # Risk color is separate from action decisions; it must match the stored verdict.
        risk = safety.get("risk")
        if risk is not None and risk != report.get("verdict"):
            return False
        # Decision inputs must not be silently truncated.
        if safety.get("truncated_inputs") not in (None, False):
            return False
        return True
    except ContractError:
        return False


def verify_report_identity(
    report: Mapping[str, Any], expected_digest: str | None = None
) -> dict[str, Any]:
    """Reader-level verification of claimed identity and derived safety consistency.

    Returns {ok, problems, fingerprint, display_only}. It never grants authorization
    on its own; callers re-run the decision engine under current policy.
    """
    problems: list[str] = []
    if not isinstance(report, Mapping):
        return {
            "ok": False,
            "problems": ["report is not an object"],
            "fingerprint": None,
            "display_only": True,
        }
    safety = (report.get("meta") or {}).get("safety")
    display_only = False
    if isinstance(safety, Mapping):
        try:
            check_schema("report-safety", safety)
        except UnknownSchema:
            display_only = True
            problems.append(
                "unknown safety schema version: display-only, authorization unavailable"
            )
        except ContractError as ex:
            problems.append(str(ex))
    if safety is not None and not display_only and not safety_consistent(report):
        problems.append("safety block is inconsistent with its facts")
    fp = report_fingerprint(report)
    if expected_digest is not None:
        want = expected_digest
        if not want.startswith("sha256:"):
            want = "sha256:" + want
        if fp != want:
            problems.append("report fingerprint mismatch")
    # Claimed identity in meta must agree with the safety block identity.
    if isinstance(safety, Mapping) and isinstance(safety.get("identity"), Mapping):
        ident = safety["identity"]
        meta = report.get("meta") or {}
        for field_name in ("commit", "ref", "target"):
            claimed = ident.get(field_name)
            if claimed is not None and meta.get(field_name) is not None:
                if str(claimed) != str(meta.get(field_name)):
                    problems.append(f"identity mismatch on {field_name}")
    return {
        "ok": not problems,
        "problems": problems,
        "fingerprint": fp,
        "display_only": display_only,
    }


def display_outcome(outcome: str) -> str:
    """Neutral display label; unknown values never render as success."""
    if outcome == "ALLOW":
        return "ALLOW"
    if outcome == "REVIEW":
        return "REVIEW"
    if outcome == "BLOCK":
        return "BLOCK"
    if outcome == "INSUFFICIENT":
        return "INSUFFICIENT"
    return "UNKNOWN"


def exit_for_outcome(outcome: str) -> int:
    return OUTCOME_EXIT.get(outcome, OPERATIONAL_ERROR_EXIT)


def parse_report(text: str | bytes) -> dict[str, Any]:
    """Strict report parse preserving unknown schema reports as display-only objects."""
    doc = strict_loads(text)
    if not isinstance(doc, dict):
        raise ContractError("report must be a JSON object")
    return doc

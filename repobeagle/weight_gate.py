"""Offline loader gate for local model weights (`repobeagle verify-weight PATH`).

The gate hashes the target, inspects it statically, checks the local inventory read-only
and decides ALLOW / REVIEW / BLOCK / INSUFFICIENT. It never loads a model and never
creates or migrates the inventory.
"""

from __future__ import annotations

import json
import os
import re
import sqlite3
import sys
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .local_inventory import InventoryError, LocalInventory
from .observations import (
    active_digest_evidence,
    get_observation,
    observation_members,
    observations_for_digest,
    record_approval,
    record_observation,
)
from .rules.version import RULESET_VERSION

OUTCOME_EXIT = {"ALLOW": 0, "REVIEW": 1, "BLOCK": 2, "INSUFFICIENT": 3}
_HEX = frozenset("0123456789abcdefABCDEF")
_NO_INTELLIGENCE_CODES = frozenset({"no_intelligence", "offline_no_intelligence"})
_COMMIT_RE = re.compile(r"^[0-9a-f]{40}([0-9a-f]{24})?$")


class WeightGateError(RuntimeError):
    """Operational error: the gate cannot decide (exit 4)."""


@dataclass(frozen=True)
class WeightGateResult:
    outcome: str  # ALLOW | REVIEW | BLOCK | INSUFFICIENT
    state: str  # CURRENTLY_APPROVED | NOT_MANAGED | REVOKED | CHANGED | ...
    hold: bool
    reasons: tuple[str, ...] = ()
    digest: str = ""
    digest_source: str = ""
    basis: str = ""
    verdict: str = ""
    change_state: str = ""
    locator: str = ""
    files: tuple[dict[str, Any], ...] = field(default_factory=tuple)

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema": "repobeagle-weight-gate",
            "schema_version": 1,
            "outcome": self.outcome,
            "state": self.state,
            "hold": self.hold,
            "reasons": list(self.reasons),
            "digest": self.digest,
            "digest_source": self.digest_source,
            "basis": self.basis,
            "verdict": self.verdict,
            "change_state": self.change_state,
            "locator": self.locator,
            "files": list(self.files),
        }


def managed_action_state(
    records: Iterable[Mapping[str, Any]],
    digest: str,
    action: str = "execute",
    *,
    strict: bool = False,
) -> dict[str, Any]:
    """Pure managed-launch state, matching `cli._managed_launch_state` semantics.

    With strict=False an unknown digest is NOT_MANAGED without a hold (the `run` path).
    With strict=True an unknown digest holds (the loader gate requires evidence).
    """
    recs = list(records)
    if not recs:
        if strict:
            return {
                "state": "NOT_MANAGED",
                "hold": True,
                "reason": f"digest {digest} is not managed by this inventory",
            }
        return {"state": "NOT_MANAGED", "hold": False, "reason": ""}
    for rec in recs:
        current = str(rec.get("current_action") or "UNKNOWN").upper()
        if current != "ALLOW":
            return {
                "state": "REVOKED",
                "hold": True,
                "reason": f"managed launch held by inventory action {current} for {digest}",
            }
    for rec in recs:
        requested = str(rec.get("requested_action") or "")
        if requested and requested != action:
            return {
                "state": "INVALID",
                "hold": True,
                "reason": f"inventory approval covers {requested}, not {action}",
            }
    return {"state": "CURRENTLY_APPROVED", "hold": False, "reason": ""}


def _normalize_digest(value: Any) -> str:
    text = str(value or "").strip()
    if not text:
        return ""
    if text.lower().startswith("sha256:"):
        return "sha256:" + text.split(":", 1)[1].lower()
    if len(text) == 64 and all(c in _HEX for c in text):
        return "sha256:" + text.lower()
    return text


def _is_commit(value: str) -> bool:
    return bool(_COMMIT_RE.match(value.strip().lower()))


def _unique(items: Iterable[Any]) -> tuple[str, ...]:
    seen: set[str] = set()
    out: list[str] = []
    for item in items:
        text = str(item)
        if text and text not in seen:
            seen.add(text)
            out.append(text)
    return tuple(out)


def _finding_text(finding: Any) -> str:
    if isinstance(finding, Mapping):
        code = finding.get("code") or finding.get("rule") or finding.get("severity") or "finding"
        detail = finding.get("detail") or finding.get("message") or ""
        return f"{code}: {detail}" if detail else str(code)
    return str(finding)


def _gap_text(gap: Any) -> str:
    if isinstance(gap, Mapping):
        code = gap.get("code") or gap.get("rule") or "gap"
        detail = gap.get("detail") or gap.get("message") or ""
        return f"{code}: {detail}" if detail else str(code)
    return str(gap)


def _publisher_revision_matches(
    entry: Mapping[str, Any],
    claims: Mapping[str, Any],
    expected_commit: str | None,
) -> bool:
    revision = str(entry.get("revision") or "").strip()
    if not revision or not _is_commit(revision):
        return True
    actual_commit = str(claims.get("commit") or "").strip()
    if not actual_commit or actual_commit.lower() != revision.lower():
        return False
    if expected_commit is not None and revision.lower() != str(expected_commit).strip().lower():
        return False
    return True


def _inspect_weight_target(
    path: str | Path,
    *,
    loader: str | None = None,
    reuse_members: Iterable[Mapping[str, Any]] | None = None,
    allow_stat_cache: bool = False,
    now: float | None = None,
) -> dict[str, Any]:
    """Lazily call `weight_trust.inspect_weight_target` (keeps this module importable)."""
    from .weight_trust import inspect_weight_target

    return inspect_weight_target(
        path,
        loader=loader,
        reuse_members=reuse_members,
        allow_stat_cache=allow_stat_cache,
        now=now,
    )


def _open_inventory_readonly(inventory: Any, inventory_path: str | Path | None) -> Any | None:
    if inventory is not None:
        return inventory
    try:
        return LocalInventory.open_readonly(inventory_path)
    except InventoryError as ex:
        if ex.code == "missing":
            return None
        raise WeightGateError(f"inventory unavailable: {ex}") from ex
    except Exception as ex:
        raise WeightGateError(f"inventory unavailable: {type(ex).__name__}: {ex}") from ex


def _open_inventory_writable(path: str | Path | None) -> LocalInventory:
    try:
        return LocalInventory(path)
    except Exception as ex:
        raise WeightGateError(f"inventory unavailable: {type(ex).__name__}: {ex}") from ex


def _trust_for_feed(key_path: str | Path) -> Any:
    """Validate the key file and return it for `weight_feed` trust coercion."""
    key_file = Path(key_path)
    try:
        key_file.read_text(encoding="utf-8")
    except OSError as ex:
        raise WeightGateError(f"cannot read feed key file: {ex}") from ex
    return str(key_file)


def _load_feed_entries(
    feed_path: str | Path,
    key_path: str | Path,
    *,
    now: float | None = None,
    current_sequence: int | None = None,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Verify a signed feed locally and return (active entries, revocations)."""
    try:
        from .weight_feed import load_feed
    except Exception as ex:
        raise WeightGateError(f"weight feed support unavailable: {ex}") from ex
    trust = _trust_for_feed(key_path)
    try:
        result = load_feed(
            feed_path,
            trust,
            now=now,
            current_sequence=current_sequence,
        )
    except WeightGateError:
        raise
    except Exception as ex:
        raise WeightGateError(f"feed verification failed: {ex}") from ex
    if not isinstance(result, Mapping) or not result.get("valid"):
        detail = ""
        if isinstance(result, Mapping):
            reasons = result.get("reasons")
            if isinstance(reasons, (list, tuple)) and reasons:
                detail = ": " + ", ".join(str(r) for r in reasons)
            else:
                detail = f" ({result.get('integrity') or result.get('authentic') or 'invalid'})"
        raise WeightGateError("feed is invalid, untrusted or tampered" + detail)
    entries = [dict(e) for e in (result.get("entries") or []) if isinstance(e, Mapping)]
    revocations = [dict(r) for r in (result.get("revocations") or []) if isinstance(r, Mapping)]
    return entries, revocations


def _verify_receipt_authorized(
    receipt_path: str | Path,
    trust_path: str | Path,
    bundle_path: str | Path | None,
    digest: str,
    *,
    now: float | None = None,
) -> bool:
    """Verify a signed receipt offline for load of `digest`; True only when authorized."""
    from .receipts import TrustStore, canonical_json_bytes, verify_offline

    receipt_file = Path(receipt_path)
    try:
        raw = receipt_file.read_bytes()
    except OSError as ex:
        raise WeightGateError(f"cannot read receipt: {ex}") from ex
    receipt_bytes = raw
    bundle: Any = None
    try:
        doc = json.loads(raw.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        doc = None
    if isinstance(doc, dict) and isinstance(doc.get("receipt"), dict):
        try:
            receipt_bytes = canonical_json_bytes(doc["receipt"])
        except Exception as ex:
            raise WeightGateError(f"invalid receipt payload: {ex}") from ex
        if isinstance(doc.get("bundle"), dict):
            bundle = doc["bundle"]
    if bundle is None and bundle_path:
        try:
            bundle = json.loads(Path(bundle_path).read_text(encoding="utf-8"))
        except (OSError, ValueError) as ex:
            raise WeightGateError(f"cannot read receipt bundle: {ex}") from ex
    if bundle is None:
        for candidate in (
            receipt_file.with_name(receipt_file.stem + ".bundle.json"),
            receipt_file.with_name(receipt_file.name + ".bundle.json"),
        ):
            if candidate.is_file():
                try:
                    bundle = json.loads(candidate.read_text(encoding="utf-8"))
                except (OSError, ValueError) as ex:
                    raise WeightGateError(f"cannot read receipt bundle: {ex}") from ex
                break
    try:
        trust = TrustStore.from_file(trust_path)
    except Exception as ex:
        raise WeightGateError(f"invalid receipt trust store: {ex}") from ex
    try:
        result = verify_offline(
            receipt_bytes,
            bundle,
            trust=trust,
            expected_digest=digest or None,
            expected_action="load",
            now=now,
        )
    except Exception as ex:
        raise WeightGateError(f"receipt verification failed: {ex}") from ex
    payload = result.get("payload")
    core_ok = bool(
        isinstance(payload, dict)
        and result.get("canonical")
        and result.get("cryptographic_valid")
        and result.get("bundle_consistent")
        and (result.get("trust") or {}).get("valid")
    )
    if not core_ok:
        reasons = result.get("reasons") or []
        detail = ", ".join(str(r) for r in reasons) if reasons else "invalid"
        raise WeightGateError(f"receipt is invalid or untrusted: {detail}")
    return bool(result.get("authorized"))


def _record_pin(
    inv: LocalInventory,
    path: str | Path,
    inspection: Mapping[str, Any],
    *,
    now: float | None = None,
) -> None:
    locator = str(inspection.get("locator") or Path(path).resolve())
    digest = str(inspection.get("digest") or "")
    if not digest:
        raise WeightGateError("cannot pin: inspection produced no digest")
    claims = inspection.get("claims")
    claims_map = dict(claims) if isinstance(claims, Mapping) else {}
    coverage = inspection.get("coverage")
    coverage_map = dict(coverage) if isinstance(coverage, Mapping) else {}
    reasons = inspection.get("reasons")
    reason_list = list(reasons) if isinstance(reasons, (list, tuple)) else []
    files = inspection.get("files")
    members = (
        [dict(f) for f in files if isinstance(f, Mapping)]
        if isinstance(files, (list, tuple))
        else []
    )
    try:
        record_observation(
            inv,
            kind="weight",
            locator=locator,
            root="",
            root_kind=str(claims_map.get("root_kind") or ""),
            digest=digest,
            digest_kind=str(inspection.get("digest_kind") or ""),
            verdict=str(inspection.get("verdict") or "YELLOW"),
            outcome=str(inspection.get("outcome") or "INSUFFICIENT"),
            complete=bool(inspection.get("complete")),
            reasons=reason_list,
            claims=claims_map,
            coverage=coverage_map,
            ruleset_version=RULESET_VERSION,
            members=members,
            inspected_at=now,
            now=now,
        )
        record_approval(
            inv,
            kind="weight",
            locator=locator,
            digest=digest,
            basis="pin",
            now=now,
        )
    except WeightGateError:
        raise
    except Exception as ex:
        raise WeightGateError(f"cannot record pin: {ex}") from ex


def _managed_state_for(
    inv: Any, digest: str, independent_allow: bool
) -> tuple[dict[str, Any], str]:
    if inv is None or not digest:
        return {"state": "NOT_MANAGED", "hold": False, "reason": ""}, ""
    records = list(inv.artifacts_for_digest(digest))
    if not records:
        return {"state": "NOT_MANAGED", "hold": False, "reason": ""}, ""
    effective: list[dict[str, Any]] = []
    for rec in records:
        current = str(rec.get("current_action") or "").upper()
        if current == "ALLOW":
            effective.append(rec)
            continue
        restrictions = inv.active_restrictions(int(rec["id"]))
        codes = {
            str(r.get("code") or "")
            for r in restrictions
            if str(r.get("status") or "active") == "active"
        }
        if codes and codes <= _NO_INTELLIGENCE_CODES and independent_allow:
            patched = dict(rec)
            patched["current_action"] = "ALLOW"
            effective.append(patched)
        else:
            effective.append(rec)
    state = managed_action_state(effective, digest, "load")
    invalid_reason = ""
    if state.get("hold") and state.get("state") == "INVALID":
        invalid_reason = str(state.get("reason") or "managed approval does not cover load")
    return state, invalid_reason


def verify_weight(
    path: str | Path,
    *,
    loader: str | None = None,
    inventory: Any = None,
    inventory_path: str | Path | None = None,
    feed_entries: Iterable[Mapping[str, Any]] | None = None,
    revocations: Iterable[Mapping[str, Any]] | None = None,
    expected_digest: str | None = None,
    expected_repo: str | None = None,
    expected_commit: str | None = None,
    allow_pinned: bool = False,
    allow_stat_cache: bool = False,
    no_remote_code: bool = False,
    now: float | None = None,
    _inspection: Mapping[str, Any] | None = None,
    _receipt_path: str | Path | None = None,
    _receipt_trust: str | Path | None = None,
    _receipt_bundle: str | Path | None = None,
) -> WeightGateResult:
    inv = _open_inventory_readonly(inventory, inventory_path)
    locator = os.path.abspath(os.path.expanduser(str(path)))
    obs: dict[str, Any] | None = None
    reuse_members: list[dict[str, Any]] | None = None
    if inv is not None:
        try:
            obs = get_observation(inv, "weight", locator)
            if allow_stat_cache and obs is not None:
                reuse_members = observation_members(inv, int(obs["id"]))
        except Exception as ex:
            raise WeightGateError(f"inventory read failed: {type(ex).__name__}: {ex}") from ex

    if _inspection is not None:
        insp: dict[str, Any] = dict(_inspection)
    else:
        try:
            insp = dict(
                _inspect_weight_target(
                    path,
                    loader=loader,
                    reuse_members=reuse_members,
                    allow_stat_cache=allow_stat_cache,
                    now=now,
                )
            )
        except WeightGateError:
            raise
        except Exception as ex:
            raise WeightGateError(f"weight inspection failed: {type(ex).__name__}: {ex}") from ex

    final_locator = str(insp.get("locator") or locator)
    if inv is not None and final_locator != locator:
        try:
            alternate = get_observation(inv, "weight", final_locator)
        except Exception as ex:
            raise WeightGateError(f"inventory read failed: {type(ex).__name__}: {ex}") from ex
        if alternate is not None:
            obs = alternate
    locator = final_locator

    digest = str(insp.get("digest") or "")
    digest_source = str(insp.get("digest_source") or "full")
    verdict = str(insp.get("verdict") or "YELLOW")
    insp_outcome = str(insp.get("outcome") or "").upper()
    change_state = str(obs.get("change_state") or "") if obs else ""
    stored_digest = str(obs.get("digest") or "") if obs else ""
    approved_digest = str(obs.get("approved_digest") or "") if obs else ""
    effective_changed = (
        change_state == "changed"
        or bool(digest and obs and stored_digest and stored_digest != digest)
        or bool(digest and obs and approved_digest and approved_digest != digest)
    )
    effective_change_state = "changed" if effective_changed else change_state
    claims = insp.get("claims")
    claims_map: Mapping[str, Any] = claims if isinstance(claims, Mapping) else {}
    raw_files = insp.get("files")
    files: tuple[dict[str, Any], ...] = (
        tuple(dict(f) for f in raw_files if isinstance(f, Mapping))
        if isinstance(raw_files, (list, tuple))
        else ()
    )
    raw_reasons = insp.get("reasons")
    insp_reasons = [str(r) for r in raw_reasons] if isinstance(raw_reasons, (list, tuple)) else []

    receipt_authorized = False
    if _receipt_path is not None:
        if _receipt_trust is None:
            raise WeightGateError("--receipt requires --trust")
        receipt_authorized = _verify_receipt_authorized(
            _receipt_path,
            _receipt_trust,
            _receipt_bundle,
            digest,
            now=now,
        )

    def _result(
        outcome: str,
        state: str,
        basis: str = "",
        extra_reasons: Iterable[Any] = (),
        *,
        result_change_state: str | None = None,
    ) -> WeightGateResult:
        return WeightGateResult(
            outcome=outcome,
            state=state,
            hold=outcome != "ALLOW",
            reasons=_unique([*insp_reasons, *extra_reasons]),
            digest=digest,
            digest_source=digest_source,
            basis=basis,
            verdict=verdict,
            change_state=(
                effective_change_state if result_change_state is None else result_change_state
            ),
            locator=locator,
            files=files,
        )

    # --- gather digest-level evidence (read-only) ---
    feed_allow_by_digest: dict[str, dict[str, Any]] = {}
    feed_review_by_digest: dict[str, dict[str, Any]] = {}
    feed_block_by_digest: dict[str, str] = {}
    revocation_by_digest: dict[str, str] = {}
    for raw in feed_entries or ():
        if not isinstance(raw, Mapping):
            continue
        entry_digest = _normalize_digest(raw.get("digest"))
        if not entry_digest:
            continue
        outcome = str(raw.get("outcome") or "ALLOW").upper()
        entry_basis = str(raw.get("basis") or "")
        source = str(raw.get("source") or "feed")
        if outcome == "BLOCK":
            feed_block_by_digest.setdefault(
                entry_digest,
                f"feed entry blocks digest {entry_digest}: {entry_basis or 'blocked'}",
            )
        elif outcome == "ALLOW":
            feed_allow_by_digest.setdefault(
                entry_digest,
                {
                    "basis": "feed",
                    "source": source,
                    "entry_basis": entry_basis,
                    "outcome": outcome,
                    "digest": entry_digest,
                },
            )
        elif outcome == "REVIEW":
            feed_review_by_digest.setdefault(
                entry_digest,
                {
                    "basis": "feed",
                    "source": source,
                    "outcome": outcome,
                    "digest": entry_digest,
                },
            )
    for raw in revocations or ():
        if not isinstance(raw, Mapping):
            continue
        rev_digest = _normalize_digest(raw.get("digest"))
        if rev_digest:
            revocation_by_digest.setdefault(rev_digest, str(raw.get("reason") or "revoked"))

    digest_kind = str(insp.get("digest_kind") or "")
    weight_member_digests = sorted(
        {
            _normalize_digest(f.get("digest"))
            for f in files
            if str(f.get("role") or "") == "weights" and _normalize_digest(f.get("digest"))
        }
    )
    is_weight_set = digest_kind == "weight-set" and bool(weight_member_digests)
    checked_digests: list[str] = []
    if digest:
        checked_digests.append(digest)
    # Check every member digest (weights, code and companions) for blocks/revocations: a
    # revoked chat template or tokenizer config must hold the whole directory. Feed ALLOW
    # coverage below still requires every weight member.
    for f in files:
        member_digest = _normalize_digest(f.get("digest"))
        if member_digest and member_digest not in checked_digests:
            checked_digests.append(member_digest)

    allow_evidence: list[dict[str, Any]] = []
    review_evidence: list[dict[str, Any]] = []
    block_reasons: list[str] = []
    block_basis = ""

    def _add_block(basis: str, reason: str) -> None:
        nonlocal block_basis
        if not block_basis:
            block_basis = basis
        block_reasons.append(reason)

    if receipt_authorized:
        allow_evidence.append(
            {"basis": "receipt", "source": "receipt", "outcome": "ALLOW", "digest": digest}
        )
    for checked in checked_digests:
        if checked in feed_block_by_digest:
            _add_block("feed", feed_block_by_digest[checked])
        if checked in revocation_by_digest:
            _add_block(
                "revocation",
                f"digest {checked} is revoked: {revocation_by_digest[checked]}",
            )
        if checked in feed_review_by_digest:
            review_evidence.append(feed_review_by_digest[checked])
    if digest in feed_allow_by_digest:
        allow_evidence.append(feed_allow_by_digest[digest])

    feed_allow_digests: set[str] = set(feed_allow_by_digest)
    trusted_allow_digests: set[str] = set(feed_allow_by_digest)

    managed_state: dict[str, Any] = {
        "state": "NOT_MANAGED",
        "hold": False,
        "reason": "",
    }
    managed_invalid_reason = ""
    member_invalid_reasons: list[str] = []
    if inv is not None:
        try:
            for checked in checked_digests:
                for row in active_digest_evidence(inv, checked, now=now):
                    basis = str(row.get("basis") or "")
                    outcome = str(row.get("outcome") or "").upper()
                    source = str(row.get("source") or "")
                    revision = str(row.get("revision") or "")
                    if basis == "revocation":
                        _add_block(
                            "revocation",
                            f"digest {checked} is revoked: {revision or source or 'revoked'}",
                        )
                    elif outcome == "BLOCK":
                        _add_block(
                            "digest_evidence",
                            f"digest {checked} has {basis or 'local'} BLOCK evidence ({source})",
                        )
                    elif outcome == "ALLOW" and basis in (
                        "feed",
                        "receipt",
                        "publisher_match",
                    ):
                        evidence = {
                            "basis": basis,
                            "source": source,
                            "revision": revision,
                            "outcome": outcome,
                            "digest": checked,
                        }
                        if checked == digest:
                            allow_evidence.append(evidence)
                        if basis == "feed":
                            feed_allow_digests.add(checked)
                        trusted_allow_digests.add(checked)
                    elif outcome == "REVIEW":
                        review_evidence.append(
                            {"basis": basis or "digest_evidence", "source": source}
                        )
            if digest:
                for obs_row in observations_for_digest(inv, digest):
                    if str(obs_row.get("outcome") or "").upper() == "BLOCK":
                        _add_block(
                            "observation",
                            f"digest {digest} has a BLOCK observation at {obs_row.get('locator')}",
                        )
                independent_set_allow = any(
                    e.get("basis") in ("feed", "receipt", "publisher_match")
                    and e.get("digest") == digest
                    for e in allow_evidence
                )
                managed_state, managed_invalid_reason = _managed_state_for(
                    inv, digest, independent_set_allow
                )
                if managed_state.get("hold"):
                    if managed_state.get("state") == "REVOKED":
                        _add_block(
                            "managed",
                            str(managed_state.get("reason") or "managed artifact is not ALLOW"),
                        )
                    elif managed_state.get("state") == "INVALID":
                        managed_invalid_reason = str(
                            managed_state.get("reason") or "managed approval does not cover load"
                        )
            if is_weight_set:
                for member_digest in weight_member_digests:
                    if member_digest == digest:
                        continue
                    mstate, invalid_reason = _managed_state_for(
                        inv,
                        member_digest,
                        member_digest in trusted_allow_digests,
                    )
                    if mstate.get("hold"):
                        if mstate.get("state") == "REVOKED":
                            _add_block(
                                "managed",
                                f"member digest {member_digest}: "
                                f"{mstate.get('reason') or 'managed artifact is not ALLOW'}",
                            )
                        elif mstate.get("state") == "INVALID" and invalid_reason:
                            member_invalid_reasons.append(
                                f"member digest {member_digest}: {invalid_reason}"
                            )
        except WeightGateError:
            raise
        except (InventoryError, sqlite3.DatabaseError) as ex:
            raise WeightGateError(f"inventory read failed: {type(ex).__name__}: {ex}") from ex

    if block_reasons:
        return _result("BLOCK", "REVOKED", block_basis, block_reasons)

    # --- expected identity checks ---
    mismatch_reasons: list[str] = []
    if expected_digest is not None:
        wanted = _normalize_digest(expected_digest)
        if not digest or wanted != digest:
            mismatch_reasons.append(f"digest mismatch: expected {wanted}, got {digest or '(none)'}")
    if expected_repo is not None:
        actual_repo = str(claims_map.get("repo") or "")
        if actual_repo.lower() != str(expected_repo).strip().lower():
            mismatch_reasons.append(
                f"repo mismatch: expected {expected_repo}, got {actual_repo or '(none)'}"
            )
    if expected_commit is not None:
        actual_commit = str(claims_map.get("commit") or "")
        if actual_commit.lower() != str(expected_commit).strip().lower():
            mismatch_reasons.append(
                f"commit mismatch: expected {expected_commit}, got {actual_commit or '(none)'}"
            )
    if mismatch_reasons:
        return _result("BLOCK", "MISMATCH", "expected", mismatch_reasons)

    # --- inspection findings: only RED/BLOCK blocks; other findings review ---
    findings = insp.get("findings")
    finding_list = list(findings) if isinstance(findings, (list, tuple)) else []
    if verdict.upper() == "RED" or insp_outcome == "BLOCK":
        details = [_finding_text(f) for f in finding_list]
        if not details:
            details = ["inspection reported a blocking finding"]
        return _result("BLOCK", "BLOCKED", "inspection", details)

    # --- incomplete inspection ---
    gaps = insp.get("gaps")
    gap_list = list(gaps) if isinstance(gaps, (list, tuple)) else []
    complete = bool(insp.get("complete", True))
    if not complete:
        details = [_gap_text(g) for g in gap_list]
        if not details:
            details = ["inspection incomplete"]
        return _result("INSUFFICIENT", "INCOMPLETE", "inspection", details)

    # --- custom code / other review causes ---
    custom_code = insp.get("custom_code")
    custom_list = [str(c) for c in custom_code] if isinstance(custom_code, (list, tuple)) else []
    if custom_list and not no_remote_code:
        return _result(
            "REVIEW",
            "REVIEW",
            "custom_code",
            [f"custom code present: {p}" for p in custom_list],
        )
    review_findings = [
        f
        for f in finding_list
        if str(f.get("severity") or "medium").lower() in ("medium", "high", "critical")
    ]
    if review_findings:
        return _result(
            "REVIEW",
            "REVIEW",
            "inspection",
            [_finding_text(f) for f in review_findings],
        )
    if gap_list:
        return _result(
            "REVIEW",
            "REVIEW",
            "inspection",
            [_gap_text(g) for g in gap_list],
        )
    if insp_outcome == "REVIEW":
        custom_only = bool(custom_list) and not any(r != "custom_code" for r in insp_reasons)
        if not (custom_list and no_remote_code and custom_only):
            return _result(
                "REVIEW",
                "REVIEW",
                "inspection",
                ["inspection requires review"],
            )

    # --- feed coverage for weight-set (directory) targets ---
    set_feed_allow = any(
        e.get("basis") == "feed" and e.get("digest", digest) == digest for e in allow_evidence
    )
    set_receipt_allow = any(
        e.get("basis") == "receipt" and e.get("digest", digest) == digest for e in allow_evidence
    )
    feed_partial_coverage = False
    feed_member_allowed = False
    if is_weight_set:
        any_member_feed_allow = any(d in feed_allow_digests for d in weight_member_digests)
        members_covered = all(d in feed_allow_digests for d in weight_member_digests)
        if (set_feed_allow or any_member_feed_allow) and not members_covered:
            feed_partial_coverage = True
        if members_covered and (set_feed_allow or any_member_feed_allow):
            feed_member_allowed = True
    else:
        feed_member_allowed = set_feed_allow

    # --- trusted evidence ---
    # Strictest wins: REVIEW evidence (e.g. a feed REVIEW entry) is never overridden by an
    # ALLOW from a receipt, feed, publisher match, managed approval or operator pin.
    if review_evidence:
        basis = str(review_evidence[0].get("basis") or "feed")
        return _result(
            "REVIEW",
            "REVIEW",
            basis,
            [f"{basis} evidence requires review for digest {digest}"],
        )
    if set_receipt_allow:
        return _result(
            "ALLOW",
            "CURRENTLY_APPROVED",
            "receipt",
            [f"trusted receipt evidence allows digest {digest}"],
            result_change_state="unchanged",
        )
    if feed_partial_coverage:
        return _result(
            "INSUFFICIENT",
            "PARTIAL_COVERAGE",
            "feed",
            ["feed ALLOW does not cover every weight member digest"],
        )
    if feed_member_allowed:
        return _result(
            "ALLOW",
            "CURRENTLY_APPROVED",
            "feed",
            [f"trusted feed evidence allows digest {digest}"],
            result_change_state="unchanged",
        )

    publisher_evidence = [e for e in allow_evidence if e.get("basis") == "publisher_match"]
    matching_publisher = [
        e for e in publisher_evidence if _publisher_revision_matches(e, claims_map, expected_commit)
    ]
    publisher_rejected = bool(publisher_evidence) and not matching_publisher
    if matching_publisher:
        approved_for_digest = bool(obs and str(obs.get("approved_digest") or "") == digest)
        if effective_change_state == "changed" and not approved_for_digest:
            return _result(
                "INSUFFICIENT",
                "CHANGED",
                "publisher_match",
                [
                    "publisher match alone does not clear a changed digest; "
                    "pin it or supply feed/receipt evidence"
                ],
            )
        return _result(
            "ALLOW",
            "CURRENTLY_APPROVED",
            "publisher_match",
            [f"publisher match evidence allows digest {digest}"],
        )

    if managed_state.get("state") == "CURRENTLY_APPROVED" and not managed_state.get("hold"):
        return _result(
            "ALLOW",
            "CURRENTLY_APPROVED",
            "managed",
            [f"managed artifact approval covers load for digest {digest}"],
        )

    pin_approved = bool(
        obs
        and str(obs.get("approved_digest") or "") == digest
        and str(obs.get("approval_basis") or "") == "pin"
    )
    if pin_approved:
        if allow_pinned:
            return _result(
                "ALLOW",
                "PINNED",
                "pin",
                ["operator pin accepted with --allow-pinned"],
            )
        return _result(
            "INSUFFICIENT",
            "PINNED",
            "pin",
            ["operator pin requires --allow-pinned or trusted evidence"],
        )

    if managed_invalid_reason:
        return _result("INSUFFICIENT", "INVALID", "managed", [managed_invalid_reason])
    if member_invalid_reasons:
        return _result("INSUFFICIENT", "INVALID", "managed", member_invalid_reasons)

    if effective_change_state == "changed":
        return _result(
            "INSUFFICIENT",
            "CHANGED",
            "",
            [f"digest {digest} changed since the last observation and has no trusted evidence"],
        )
    final_reasons: list[str] = []
    if publisher_rejected:
        final_reasons.append("publisher_match revision does not match the inspected commit")
    final_reasons.append(f"no trusted evidence for digest {digest or '(none)'} (not managed)")
    return _result("INSUFFICIENT", "NOT_MANAGED", "", final_reasons)


def configure(sp: Any) -> None:
    p = sp.add_parser(
        "verify-weight",
        help="offline loader gate for a local weight file or model directory",
    )
    p.add_argument("path", help="weight file or model directory to verify")
    p.add_argument(
        "--loader",
        choices=["safetensors", "gguf", "onnx", "keras", "savedmodel"],
        help="expected loader (default: detected from the file)",
    )
    p.add_argument("--expect-repo", metavar="OWNER/NAME", help="expected source repository")
    p.add_argument("--expect-commit", metavar="SHA", help="expected source commit")
    p.add_argument("--expect-digest", metavar="DIGEST", help="expected sha256 digest")
    p.add_argument("--feed", metavar="FILE", help="signed weight verdict feed JSON")
    p.add_argument(
        "--feed-key",
        metavar="FILE",
        help="trusted Ed25519 public key or trust store JSON for the feed",
    )
    p.add_argument(
        "--feed-min-sequence",
        type=int,
        metavar="N",
        help="reject feeds whose sequence is lower than N (rollback protection)",
    )
    p.add_argument("--receipt", metavar="FILE", help="signed receipt JSON for a load ALLOW")
    p.add_argument("--trust", metavar="FILE", help="trust store JSON for --receipt")
    p.add_argument(
        "--bundle",
        metavar="FILE",
        help="receipt signature bundle JSON (default: embedded or sibling bundle)",
    )
    p.add_argument(
        "--pin",
        action="store_true",
        help="record operator acceptance of the exact current digest in the inventory",
    )
    p.add_argument(
        "--allow-pinned",
        action="store_true",
        help="allow a weight whose only evidence is an operator pin",
    )
    p.add_argument(
        "--allow-stat-cache",
        action="store_true",
        help="reuse a stored digest when size/mtime/ctime/inode are unchanged",
    )
    p.add_argument(
        "--no-remote-code",
        action="store_true",
        help="assert that repository custom code will not be executed",
    )
    p.add_argument("--db", metavar="FILE", help="inventory SQLite path (default: private state)")
    p.add_argument("--json", action="store_true", help="print the gate result as JSON")
    p.add_argument("--no-color", action="store_true")
    p.set_defaults(product_command=cmd_verify_weight)


def cmd_verify_weight(a: Any) -> int:
    path = getattr(a, "path", None)
    if not path:
        print("verify-weight: path is required", file=sys.stderr)
        return 4
    loader = getattr(a, "loader", None)
    allow_stat_cache = bool(getattr(a, "allow_stat_cache", False))
    now = getattr(a, "now", None)
    feed_entries: list[dict[str, Any]] | None = None
    revocations: list[dict[str, Any]] | None = None
    feed = getattr(a, "feed", None)
    if feed:
        feed_key = getattr(a, "feed_key", None)
        if not feed_key:
            print("verify-weight: --feed requires --feed-key", file=sys.stderr)
            return 4
        try:
            feed_entries, revocations = _load_feed_entries(
                feed,
                feed_key,
                now=now,
                current_sequence=getattr(a, "feed_min_sequence", None),
            )
        except WeightGateError as ex:
            print(f"verify-weight: {ex}", file=sys.stderr)
            return 4
    receipt_path = getattr(a, "receipt", None)
    receipt_trust = getattr(a, "trust", None)
    receipt_bundle = getattr(a, "bundle", None)
    if receipt_path and not receipt_trust:
        print("verify-weight: --receipt requires --trust", file=sys.stderr)
        return 4
    try:
        if getattr(a, "pin", False):
            try:
                inspection = _inspect_weight_target(
                    path,
                    loader=loader,
                    allow_stat_cache=allow_stat_cache,
                    now=now,
                )
            except WeightGateError:
                raise
            except Exception as ex:
                raise WeightGateError(
                    f"weight inspection failed: {type(ex).__name__}: {ex}"
                ) from ex
            # Never pin a BLOCK (expectation mismatch, revocation, finding, managed REVOKED).
            preliminary = verify_weight(
                path,
                loader=loader,
                inventory_path=getattr(a, "db", None),
                feed_entries=feed_entries,
                revocations=revocations,
                expected_digest=getattr(a, "expect_digest", None),
                expected_repo=getattr(a, "expect_repo", None),
                expected_commit=getattr(a, "expect_commit", None),
                allow_pinned=False,
                allow_stat_cache=allow_stat_cache,
                no_remote_code=bool(getattr(a, "no_remote_code", False)),
                now=now,
                _inspection=inspection,
                _receipt_path=receipt_path,
                _receipt_trust=receipt_trust,
                _receipt_bundle=receipt_bundle,
            )
            if preliminary.outcome == "BLOCK":
                _print_result(preliminary, as_json=bool(getattr(a, "json", False)))
                return 2
            inv = _open_inventory_writable(getattr(a, "db", None))
            _record_pin(inv, path, inspection, now=now)
            result = verify_weight(
                path,
                loader=loader,
                inventory=inv,
                feed_entries=feed_entries,
                revocations=revocations,
                expected_digest=getattr(a, "expect_digest", None),
                expected_repo=getattr(a, "expect_repo", None),
                expected_commit=getattr(a, "expect_commit", None),
                allow_pinned=bool(getattr(a, "allow_pinned", False)),
                allow_stat_cache=allow_stat_cache,
                no_remote_code=bool(getattr(a, "no_remote_code", False)),
                now=now,
                _inspection=inspection,
                _receipt_path=receipt_path,
                _receipt_trust=receipt_trust,
                _receipt_bundle=receipt_bundle,
            )
        else:
            result = verify_weight(
                path,
                loader=loader,
                inventory_path=getattr(a, "db", None),
                feed_entries=feed_entries,
                revocations=revocations,
                expected_digest=getattr(a, "expect_digest", None),
                expected_repo=getattr(a, "expect_repo", None),
                expected_commit=getattr(a, "expect_commit", None),
                allow_pinned=bool(getattr(a, "allow_pinned", False)),
                allow_stat_cache=allow_stat_cache,
                no_remote_code=bool(getattr(a, "no_remote_code", False)),
                now=now,
                _receipt_path=receipt_path,
                _receipt_trust=receipt_trust,
                _receipt_bundle=receipt_bundle,
            )
    except WeightGateError as ex:
        print(f"verify-weight: {ex}", file=sys.stderr)
        return 4
    _print_result(result, as_json=bool(getattr(a, "json", False)))
    return OUTCOME_EXIT.get(result.outcome, 4)


def _print_result(result: WeightGateResult, *, as_json: bool) -> None:
    if as_json:
        print(json.dumps(result.to_dict(), indent=2, sort_keys=True))
        return
    print(
        f"{result.outcome} {result.locator} · {result.digest[:23]} · state={result.state}"
        + (f" · basis={result.basis}" if result.basis else "")
    )
    for reason in result.reasons:
        print(f"  - {reason}")


if __name__ == "__main__":  # pragma: no cover
    sys.exit(4)

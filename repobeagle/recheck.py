"""Local reassessment and machine-readable deltas (T27).

Maps changed files, rules, policy, trust roots, parser versions, advisory databases
and expiring receipts to stored components; reuses valid facts; persists old/new
decisions with reason/date/remediation; deduplicates alerts by digest/action
transition; holds managed launches when an artifact previously allowed now needs
review. Never deletes local files, never uploads the inventory, and never claims
control of direct external loaders.
"""

from __future__ import annotations

import hashlib
import os
import re
import time
from collections.abc import Iterable, Mapping
from pathlib import Path
from typing import Any

from .contracts import ACTION_PRECEDENCE, action_rank, strongest_action
from .intelligence import IntelligenceStore, verify_snapshot
from .local_inventory import InventoryError, LocalInventory

ACTION_RANK = ACTION_PRECEDENCE


def _restriction_signature(
    items: Iterable[Mapping[str, Any]],
) -> tuple[tuple[str, str, str, str], ...]:
    rows = []
    for item in items or ():
        if not isinstance(item, Mapping):
            continue
        rows.append(
            (
                str(item.get("restriction_key") or item.get("id") or item.get("code") or ""),
                str(item.get("code") or ""),
                str(item.get("action") or "").upper(),
                str(item.get("reason") or ""),
            )
        )
    return tuple(sorted(rows))


def _parse_iso(value: Any) -> float | None:
    if not isinstance(value, str) or not value:
        return None
    try:
        from datetime import datetime, timezone

        dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.timestamp()
    except Exception:
        return None


def _vt(v: str) -> tuple[int, ...]:
    return tuple(int(x) for x in re.findall(r"\d+", str(v))[:4] or [0])


def _version_matches(version: str, spec: Any) -> bool:
    if spec is None:
        return False
    specs = spec if isinstance(spec, list) else [spec]
    if not specs:
        return False
    for item in specs:
        s = str(item).strip()
        if s in ("", "*", "all"):
            return True
        if "," in s and not s.startswith((">", "<", "=", "^", "~")):
            if any(_version_matches(version, part) for part in s.split(",")):
                return True
            continue
        parts = s.split()
        ok = True
        for part in parts:
            op = "=="
            for cand in ("==", ">=", "<=", "!=", ">", "<", "^", "~"):
                if part.startswith(cand):
                    op = cand
                    part = part[len(cand) :]
                    break
            if not part or part == "*":
                continue
            v = _vt(version)
            t = _vt(part)
            n = max(len(v), len(t))
            vv = v + (0,) * (n - len(v))
            tt = t + (0,) * (n - len(t))
            if op == "==":
                ok = ok and vv == tt
            elif op == "!=":
                ok = ok and vv != tt
            elif op == ">=":
                ok = ok and vv >= tt
            elif op == "<=":
                ok = ok and vv <= tt
            elif op == ">":
                ok = ok and vv > tt
            elif op == "<":
                ok = ok and vv < tt
            elif op == "^":
                ok = (
                    ok
                    and vv >= tt
                    and (
                        vv[0] == tt[0]
                        if tt[0] > 0
                        else (vv[1] == tt[1] if tt[1] > 0 else vv[:3] == tt[:3])
                    )
                )
            elif op == "~":
                ok = ok and vv >= tt and vv[:2] == tt[:2]
            if not ok:
                break
        if ok:
            return True
    return False


def _advisory_applies(adv: Mapping[str, Any], artifact: Mapping[str, Any]) -> bool:
    if adv.get("withdrawn"):
        return False
    ecosystem = str(adv.get("ecosystem") or "").lower()
    if ecosystem and ecosystem != str(artifact.get("ecosystem") or "").lower():
        return False
    package = adv.get("package") or adv.get("package_name")
    if package and str(package) != str(artifact.get("package_name") or ""):
        return False
    versions = adv.get("versions", adv.get("version", "*"))
    return _version_matches(str(artifact.get("package_version") or ""), versions)


def _resolve_member_path(obs: Mapping[str, Any], raw_path: str) -> Path | None:
    p = Path(raw_path)
    if p.is_absolute():
        return p
    locator = str(obs.get("locator") or "")
    root = str(obs.get("root") or "")
    candidates: list[Path] = []
    if locator:
        lp = Path(locator)
        if lp.is_dir():
            candidates.append(lp / p)
        elif locator.startswith("/") and lp.parent.is_dir():
            candidates.append(lp.parent / p)
    if root and Path(root).is_dir():
        candidates.append(Path(root) / p)
    if not candidates:
        return None
    for candidate in candidates:
        if candidate.exists() or candidate.is_symlink():
            return candidate
    return candidates[0]


def _observation_stat_check(
    inventory: LocalInventory,
    obs: Mapping[str, Any],
    *,
    rehash_observations: bool,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[str]]:
    from .observations import observation_members

    stat_changes: list[dict[str, Any]] = []
    rehash_changes: list[dict[str, Any]] = []
    notes: list[str] = []
    raw_id = obs.get("id")
    if raw_id is None:
        return stat_changes, rehash_changes, notes
    try:
        members = observation_members(inventory, int(raw_id))
    except Exception:
        members = []
    for member in members:
        raw = str(member.get("path") or "")
        if not raw:
            continue
        resolved = _resolve_member_path(obs, raw)
        if resolved is None:
            continue
        try:
            st = os.lstat(resolved) if member.get("role") == "link" else os.stat(resolved)
        except OSError:
            stat_changes.append({"path": raw, "reason": "missing"})
            continue
        raw_stat = member.get("stat")
        stored: Mapping[str, Any] = raw_stat if isinstance(raw_stat, Mapping) else {}
        changed_fields = []
        for key, attr in (
            ("size", "st_size"),
            ("mtime_ns", "st_mtime_ns"),
            ("ctime_ns", "st_ctime_ns"),
            ("ino", "st_ino"),
        ):
            if key in stored:
                try:
                    if int(stored[key]) != int(getattr(st, attr)):
                        changed_fields.append(key)
                except (TypeError, ValueError):
                    changed_fields.append(key)
        if changed_fields:
            stat_changes.append({"path": raw, "reason": "stat_changed", "fields": changed_fields})
        if rehash_observations and member.get("role") != "link":
            try:
                h = hashlib.sha256()
                with resolved.open("rb") as fh:
                    while True:
                        chunk = fh.read(1024 * 1024)
                        if not chunk:
                            break
                        h.update(chunk)
                current = "sha256:" + h.hexdigest()
            except OSError:
                rehash_changes.append({"path": raw, "reason": "unreadable"})
                continue
            stored_digest = str(member.get("digest") or "")
            if stored_digest and stored_digest != current:
                rehash_changes.append({"path": raw, "reason": "digest_changed"})
    if rehash_observations and obs.get("digest"):
        locator = str(obs.get("locator") or "")
        kind = str(obs.get("kind") or "")
        expected = str(obs.get("digest"))
        current_tree = ""
        if kind == "skill" and locator and Path(locator).is_dir():
            try:
                from .audit_skills import (
                    DEFAULT_MAX_SKILL_BYTES,
                    DEFAULT_MAX_SKILL_FILES,
                    _skill_digest,
                )

                raw = _skill_digest(Path(locator), DEFAULT_MAX_SKILL_BYTES, DEFAULT_MAX_SKILL_FILES)
                current_tree = "sha256:" + raw if raw else ""
            except Exception:
                notes.append("rehash_unavailable")
        elif kind == "package":
            try:
                from .package_track import rehash_package_tree

                current_tree = rehash_package_tree(dict(obs))
            except Exception:
                notes.append("rehash_unavailable")
        if current_tree and current_tree != expected:
            rehash_changes.append({"path": locator or kind, "reason": "tree_digest_changed"})
    return stat_changes, rehash_changes, notes


def _check_observations(
    inventory: LocalInventory,
    *,
    now: float,
    rehash_observations: bool,
    snapshot_available: bool,
    offline: bool,
) -> list[dict[str, Any]]:
    from .observations import active_digest_evidence, list_observations, observation_members

    rows: list[dict[str, Any]] = []
    try:
        observations = list_observations(inventory)
    except Exception:
        return []
    for obs in observations:
        stat_changes, rehash_changes, notes = _observation_stat_check(
            inventory, obs, rehash_observations=rehash_observations
        )
        revoked = False
        revocation_reasons: list[str] = []
        digest = str(obs.get("digest") or "")
        digests_to_check = [digest] if digest else []
        try:
            for member in observation_members(inventory, int(obs.get("id") or 0)):
                member_digest = str(member.get("digest") or "")
                if member_digest and member_digest not in digests_to_check:
                    digests_to_check.append(member_digest)
        except Exception:
            pass
        for check_digest in digests_to_check:
            try:
                evidence = active_digest_evidence(inventory, check_digest, now=now)
            except Exception:
                evidence = []
            for item in evidence:
                if item.get("basis") == "revocation" and item.get("outcome") == "BLOCK":
                    revoked = True
                    reason = str(item.get("revision") or item.get("source") or "revoked")
                    if reason not in revocation_reasons:
                        revocation_reasons.append(reason)
        if not snapshot_available:
            note = "offline_no_intelligence" if offline else "no_intelligence"
            if note not in notes:
                notes.append(note)
        rows.append(
            {
                "id": obs.get("id"),
                "kind": obs.get("kind"),
                "locator": obs.get("locator"),
                "root": obs.get("root"),
                "digest": digest,
                "digest_kind": obs.get("digest_kind"),
                "verdict": obs.get("verdict"),
                "outcome": obs.get("outcome"),
                "change_state": obs.get("change_state"),
                "change_pending": bool(obs.get("change_pending")),
                "approved_digest": obs.get("approved_digest"),
                "complete": bool(obs.get("complete")),
                "reasons": list(obs.get("reasons") or []),
                "members": len(observation_members_safe(inventory, obs)),
                "stat_changed": bool(stat_changes),
                "stat_changes": stat_changes,
                "rehash_requested": bool(rehash_observations),
                "rehash_changed": bool(rehash_changes),
                "rehash_changes": rehash_changes,
                "revoked": revoked,
                "revocation_reasons": revocation_reasons,
                "notes": notes,
            }
        )
    return rows


def observation_members_safe(inventory: LocalInventory, obs: Mapping[str, Any]) -> list[Any]:
    from .observations import observation_members

    raw_id = obs.get("id")
    if raw_id is None:
        return []
    try:
        return observation_members(inventory, int(raw_id))
    except Exception:
        return []


def _select_artifacts(
    inv: LocalInventory, *, ids: Iterable[int] | None, since: float | None, all_artifacts: bool
) -> list[dict[str, Any]]:
    if ids:
        out = []
        for aid in ids:
            art = inv.show(int(aid))
            if art is not None:
                out.append(art)
        return out
    if since is not None:
        return inv.list_artifacts(since=since)
    if all_artifacts or True:
        return inv.list_artifacts()
    return []


def recheck(
    inventory: LocalInventory,
    *,
    snapshot: Mapping[str, Any] | None = None,
    snapshot_store: IntelligenceStore | None = None,
    trust: Any = None,
    now: float | None = None,
    ids: Iterable[int] | None = None,
    since: float | None = None,
    all_artifacts: bool = False,
    offline: bool = False,
    dry_run: bool = False,
    policy_digest: str | None = None,
    ruleset_version: str | None = None,
    parser_versions: Mapping[str, Any] | None = None,
    trust_roots_digest: str | None = None,
    receipt_warn_seconds: int = 7 * 86400,
    fresh_inspections: Iterable[Mapping[str, Any]] | None = None,
    rehash_observations: bool = False,
) -> dict[str, Any]:
    t = float(now) if now is not None else time.time()
    warnings: list[str] = []
    snapshot_state: dict[str, Any] = {
        "available": False,
        "valid": False,
        "sequence": None,
        "snapshot_sha256": None,
        "freshness": "unknown",
        "stale": True,
        "reasons": [],
        "source": None,
    }
    effective_snapshot: dict[str, Any] | None = None
    current_meta = snapshot_store.meta() if snapshot_store is not None else {}
    if snapshot is not None:
        if trust is None:
            snapshot_state["reasons"] = ["trust_required_to_authenticate_snapshot"]
            warnings.append("snapshot provided without pinned trust roots; not trusted")
        else:
            verify = verify_snapshot(
                snapshot,
                trust,
                now=t,
                current_sequence=int(current_meta["sequence"])
                if current_meta.get("sequence") is not None
                else None,
                current_sha256=current_meta.get("snapshot_sha256"),
            )
            snapshot_state.update(
                {
                    "available": True,
                    "valid": verify["valid"],
                    "sequence": verify["sequence"],
                    "snapshot_sha256": verify["snapshot_sha256"],
                    "freshness": verify["freshness"],
                    "stale": not verify["fresh"],
                    "reasons": list(verify["reasons"]),
                    "source": "provided",
                }
            )
            if verify["valid"]:
                effective_snapshot = verify["payload"]
                if snapshot_store is not None and not dry_run:
                    published = snapshot_store.publish(snapshot, trust, now=t)
                    snapshot_state["published"] = published
            else:
                warnings.append(
                    "provided snapshot failed verification: " + ", ".join(verify["reasons"])
                )
    if effective_snapshot is None and snapshot_store is not None:
        loaded = snapshot_store.load(trust=trust, now=t)
        if loaded.get("available"):
            loaded_valid = bool(loaded.get("valid", False))
            if trust is None:
                loaded_valid = False
            if loaded_valid:
                effective_snapshot = loaded["snapshot"]
            snapshot_state.update(
                {
                    "available": True,
                    "valid": loaded_valid,
                    "sequence": loaded.get("sequence"),
                    "snapshot_sha256": loaded.get("meta", {}).get("snapshot_sha256")
                    or snapshot_store.meta().get("snapshot_sha256"),
                    "freshness": loaded.get("freshness"),
                    "stale": bool(loaded.get("stale")),
                    "source": loaded.get("source"),
                    "degraded": loaded.get("degraded", False),
                    "reasons": list((loaded.get("verification") or {}).get("reasons") or [])
                    or (["trust_required_to_authenticate_snapshot"] if trust is None else []),
                }
            )
            if loaded.get("degraded"):
                warnings.append("current snapshot unreadable; using last known good snapshot")
            if loaded.get("stale"):
                warnings.append("intelligence snapshot is stale; data remains visible but flagged")
        else:
            snapshot_state["reasons"] = ["no_snapshot"]
    snapshot_available = effective_snapshot is not None and snapshot_state["valid"]
    snapshot_stale = bool(snapshot_state["stale"]) or (not snapshot_available)
    advisory_db = (
        effective_snapshot.get("advisory_db") if isinstance(effective_snapshot, Mapping) else {}
    )
    advisory_db_stale = (
        bool((advisory_db or {}).get("stale")) if isinstance(advisory_db, Mapping) else False
    )
    if advisory_db_stale:
        warnings.append(
            f"advisory database is stale (age {(advisory_db or {}).get('age_days', 'unknown')} day(s)); stale data remains visible"
        )

    fresh_candidates: dict[int, list[Mapping[str, Any]]] = {}
    for item in fresh_inspections or ():
        if not isinstance(item, Mapping):
            continue
        try:
            aid_val = int(item.get("artifact_id", ""))
        except (TypeError, ValueError):
            continue
        fresh_candidates.setdefault(aid_val, []).append(item)
    artifacts = _select_artifacts(inventory, ids=ids, since=since, all_artifacts=all_artifacts)
    deltas: list[dict[str, Any]] = []
    grouped: dict[tuple[str, str, str], dict[str, Any]] = {}
    unchanged = 0
    created_alerts = 0
    revoked: list[dict[str, Any]] = []
    held: list[dict[str, Any]] = []

    # Recompute only the conflicting artifact. Never replay a stale replacement set.
    pending = [(art["id"], 0) for art in reversed(artifacts)]
    while pending:
        aid, retries = pending.pop()
        if retries > 3:
            raise InventoryError(
                "reassessment_conflict", f"artifact {aid} kept changing during reassessment"
            )
        art, active_restrictions, version = inventory.reassessment_snapshot(aid)
        digest = art["digest"]
        old_action = str(art.get("current_action") or "UNKNOWN")
        detail = art
        initial_active_signature = _restriction_signature(active_restrictions)
        if not active_restrictions and old_action != "ALLOW":
            base_action = (
                old_action if old_action in ("BLOCK", "REVIEW", "INSUFFICIENT") else "INSUFFICIENT"
            )
            active_restrictions = [
                {
                    "id": f"initial:{old_action}",
                    "restriction_key": f"initial:{old_action}",
                    "code": "restriction_unresolved",
                    "action": base_action,
                    "reason": f"prior {old_action} restriction not resolved by specific evidence",
                    "source_type": "registration",
                    "source_id": f"initial:{old_action}",
                    "requested_action": str(art.get("requested_action") or "execute"),
                    "causal_evidence": f"initial:{old_action}",
                    "resolution_requirement": "explicit validated reassessment or fresh inspection",
                    "created_at": float(art.get("inspected_at") or t),
                }
            ]
        fresh_validated = False
        inspected_by_action: dict[str, float] = {}
        requested_action_for_artifact = str(art.get("requested_action") or "execute")
        expected_policy = str(
            policy_digest
            or (
                effective_snapshot.get("policy_digest")
                if snapshot_available and isinstance(effective_snapshot, Mapping)
                else ""
            )
            or ""
        )
        for candidate in fresh_candidates.get(aid, []):
            try:
                inspection_id = int(candidate.get("inspection_id", ""))
            except (TypeError, ValueError):
                continue
            cand_action = str(candidate.get("action") or requested_action_for_artifact)
            if not expected_policy:
                continue
            cand_policy = str(candidate.get("policy_digest") or "")
            if cand_policy and cand_policy != expected_policy:
                continue
            ok_fresh, _why, inspected_at = inventory.validated_fresh_inspection(
                aid,
                inspection_id,
                action=cand_action,
                digest=str(candidate.get("digest") or digest),
                policy_digest=expected_policy,
                now=t,
            )
            if ok_fresh and inspected_at is not None:
                inspected_by_action[cand_action] = max(
                    inspected_at, inspected_by_action.get(cand_action, 0.0)
                )
        issues: list[dict[str, Any]] = []
        remediations: list[str] = []
        # changed files / local copies and registered components (rehash each against its own digest)
        if dry_run:
            locs = []
            for loc in art.get("locations") or []:
                check = inventory._verify_path(loc["path"], digest)
                locs.append({**loc, **check})
            comps = []
            for comp in art.get("components") or []:
                cpath = comp.get("location_path") or ""
                check = (
                    inventory._verify_path(cpath, str(comp.get("digest") or ""))
                    if cpath
                    else {"status": "inaccessible"}
                )
                comps.append({**comp, **check})
        else:
            checked = inventory.check_locations(aid)
            locs = checked["locations"]
            comps = checked.get("components") or []
        bad_locs = [
            loc for loc in locs if loc.get("status") in ("missing", "modified", "inaccessible")
        ]
        bad_comps = [c for c in comps if c.get("status") in ("missing", "modified", "inaccessible")]
        if any(loc.get("status") == "modified" for loc in bad_locs):
            issues.append(
                {
                    "code": "changed_file",
                    "action": "REVIEW",
                    "reason": "local copy content changed (digest mismatch)",
                }
            )
            remediations.append("re-verify or replace modified local copies before use")
        if any(loc.get("status") == "missing" for loc in bad_locs):
            issues.append(
                {"code": "missing_file", "action": "REVIEW", "reason": "local copy is missing"}
            )
        if any(loc.get("status") == "inaccessible" for loc in bad_locs):
            issues.append(
                {
                    "code": "inaccessible_file",
                    "action": "REVIEW",
                    "reason": "local copy is inaccessible",
                }
            )
        if any(c.get("status") == "modified" for c in bad_comps):
            issues.append(
                {
                    "code": "changed_component",
                    "action": "REVIEW",
                    "reason": "registered component content changed (digest mismatch)",
                }
            )
            remediations.append("re-verify or replace modified components before use")
        if any(c.get("status") == "missing" for c in bad_comps):
            issues.append(
                {
                    "code": "missing_component",
                    "action": "REVIEW",
                    "reason": "registered component is missing",
                }
            )
        if any(c.get("status") == "inaccessible" for c in bad_comps):
            issues.append(
                {
                    "code": "inaccessible_component",
                    "action": "REVIEW",
                    "reason": "registered component is inaccessible",
                }
            )
        # intelligence snapshot issues
        withdrawn_match = False
        withdrawn_ids: set[str] = set()
        if not snapshot_available:
            if offline:
                issues.append(
                    {
                        "code": "offline_no_intelligence",
                        "action": "REVIEW",
                        "reason": "offline mode has no authenticated intelligence snapshot",
                    }
                )
            else:
                issues.append(
                    {
                        "code": "no_intelligence",
                        "action": "REVIEW",
                        "reason": "no authenticated intelligence snapshot available",
                    }
                )
        else:
            advisories = (
                effective_snapshot.get("advisories")
                if isinstance(effective_snapshot, Mapping)
                else []
            )
            for adv in advisories or []:
                if not isinstance(adv, Mapping):
                    continue
                if adv.get("withdrawn"):
                    if _advisory_matches_ignoring_withdrawn(adv, art):
                        withdrawn_match = True
                        withdrawn_ids.add(str(adv.get("id") or "advisory"))
                    continue
                if _advisory_applies(adv, art):
                    adv_action = str(adv.get("action") or "REVIEW").upper()
                    if adv_action not in ACTION_RANK:
                        adv_action = "REVIEW"
                    adv_id = str(adv.get("id") or "advisory")
                    issues.append(
                        {
                            "code": f"advisory:{adv_id}",
                            "action": adv_action,
                            "reason": f"advisory {adv_id}: {adv.get('reason') or 'affects this artifact'}",
                        }
                    )
                    if adv.get("remediation"):
                        remediations.append(str(adv["remediation"]))
            if old_action != "ALLOW" and not issues and withdrawn_match:
                remediations.append("advisory withdrawn; prior restriction lifted")
            snap_ruleset = (
                str(effective_snapshot.get("ruleset_version") or "")
                if isinstance(effective_snapshot, Mapping)
                else ""
            )
            art_ruleset = str(art.get("ruleset_version") or "")
            effective_ruleset = ruleset_version or snap_ruleset
            if effective_ruleset and art_ruleset and effective_ruleset != art_ruleset:
                issues.append(
                    {
                        "code": "rule_updated",
                        "action": "REVIEW",
                        "reason": f"ruleset changed {art_ruleset} -> {effective_ruleset}",
                    }
                )
                remediations.append("re-run inspection under the updated ruleset")
            for rule in (
                (effective_snapshot.get("rules") or [])
                if isinstance(effective_snapshot, Mapping)
                else []
            ):
                if not isinstance(rule, Mapping):
                    continue
                if rule.get("rule_id") or rule.get("rule_family"):
                    issues.append(
                        {
                            "code": f"rule_update:{rule.get('rule_id') or rule.get('rule_family')}",
                            "action": str(rule.get("action") or "REVIEW").upper(),
                            "reason": str(rule.get("reason") or "rule updated"),
                        }
                    )
            eff_policy = policy_digest or (
                str(effective_snapshot.get("policy_digest") or "")
                if isinstance(effective_snapshot, Mapping)
                else ""
            )
            art_policy = str(art.get("policy_version") or "")
            if eff_policy and art_policy and eff_policy != art_policy:
                issues.append(
                    {
                        "code": "policy_changed",
                        "action": "REVIEW",
                        "reason": f"policy changed {art_policy} -> {eff_policy}",
                    }
                )
                remediations.append("re-evaluate under current policy")
            eff_trust = trust_roots_digest or (
                str(effective_snapshot.get("trust_roots_digest") or "")
                if isinstance(effective_snapshot, Mapping)
                else ""
            )
            if (
                trust_roots_digest
                and eff_trust
                and isinstance(effective_snapshot, Mapping)
                and effective_snapshot.get("trust_roots_digest")
                and trust_roots_digest != effective_snapshot.get("trust_roots_digest")
            ):
                issues.append(
                    {
                        "code": "trust_roots_changed",
                        "action": "REVIEW",
                        "reason": "trust roots changed",
                    }
                )
            eff_parsers = parser_versions or (
                dict(effective_snapshot.get("parser_versions") or {})
                if isinstance(effective_snapshot, Mapping)
                else {}
            )
            art_parsers = art.get("source_versions") or {}
            for pname, pver in (eff_parsers or {}).items():
                have = art_parsers.get(pname) if isinstance(art_parsers, Mapping) else None
                if have is not None and str(have) != str(pver):
                    issues.append(
                        {
                            "code": f"parser_updated:{pname}",
                            "action": "REVIEW",
                            "reason": f"parser {pname} changed {have} -> {pver}",
                        }
                    )
            if snapshot_stale or advisory_db_stale:
                issues.append(
                    {
                        "code": "stale_intelligence",
                        "action": "REVIEW",
                        "reason": "intelligence snapshot or advisory database is stale",
                    }
                )
                remediations.append("refresh the authenticated intelligence snapshot")
        # expiring receipts
        for rec in detail.get("receipts") or []:
            exp = _parse_iso(rec.get("expires_at"))
            if exp is None:
                continue
            if t > exp:
                issues.append(
                    {"code": "receipt_expired", "action": "REVIEW", "reason": "receipt expired"}
                )
                remediations.append("reissue the receipt")
            elif exp - t <= receipt_warn_seconds:
                issues.append(
                    {
                        "code": "receipt_expiring",
                        "action": "REVIEW",
                        "reason": "receipt expires soon",
                    }
                )
                remediations.append("reissue the receipt before expiry")
        # existing critical/high findings keep BLOCK
        summary = art.get("findings_summary") or {}
        if isinstance(summary, Mapping) and (
            int(summary.get("critical") or 0) > 0 or int(summary.get("high") or 0) > 0
        ):
            issues.append(
                {
                    "code": "existing_findings",
                    "action": "BLOCK",
                    "reason": "existing critical/high findings",
                }
            )
        # persist independent active restrictions and recalculate the aggregate decision
        removed_advisory = False
        kept_restrictions: list[dict[str, Any]] = []
        for restriction in active_restrictions:
            code = str(restriction.get("code") or "")
            if code.startswith("advisory:"):
                if code.split(":", 1)[1] in withdrawn_ids:
                    removed_advisory = True
                    continue
                kept_restrictions.append(restriction)
                continue
            scope = restriction.get("requested_action") or "execute"
            threshold = float(
                restriction.get("evidence_at") or restriction.get("created_at") or 0.0
            )
            if inspected_by_action.get(scope, 0.0) > threshold:
                fresh_validated = True
                continue
            kept_restrictions.append(restriction)
        active_restrictions = kept_restrictions
        by_code = {str(r.get("code") or ""): i for i, r in enumerate(active_restrictions)}
        for issue in issues:
            code = str(issue.get("code") or "")
            action_value = str(issue.get("action") or "REVIEW").upper()
            if action_value not in ACTION_RANK:
                action_value = "REVIEW"
            prior = active_restrictions[by_code[code]] if code in by_code else {}
            source_type = str(
                prior.get("source_type")
                or ("advisory" if code.startswith("advisory:") else "reassessment")
            )
            source_id = str(
                prior.get("source_id")
                or (code.split(":", 1)[1] if code.startswith("advisory:") else code)
            )
            rec = {
                "id": str(prior.get("id") or code),
                "restriction_key": str(prior.get("restriction_key") or prior.get("id") or code),
                "code": code,
                "action": action_value,
                "reason": str(issue.get("reason") or code),
                "source_type": source_type,
                "source_id": source_id,
                "requested_action": str(
                    prior.get("requested_action") or requested_action_for_artifact
                ),
                "severity": action_rank(action_value),
                "causal_evidence": str(prior.get("causal_evidence") or source_id),
                "resolution_requirement": str(
                    prior.get("resolution_requirement")
                    or (
                        "advisory withdrawn or fresh validated inspection"
                        if source_type == "advisory"
                        else "explicit validated reassessment or fresh inspection"
                    )
                ),
                "created_at": float(prior.get("created_at") or t),
                "last_observed_at": t,
            }
            if code in by_code:
                active_restrictions[by_code[code]] = rec
            else:
                by_code[code] = len(active_restrictions)
                active_restrictions.append(rec)
        if active_restrictions:
            new_action = strongest_action(
                str(r.get("action") or "REVIEW").upper() for r in active_restrictions
            )
            if new_action not in ACTION_RANK:
                new_action = "REVIEW"
        else:
            new_action = "ALLOW"
        issues = [
            {
                "code": str(r.get("code") or "restriction"),
                "action": str(r.get("action") or "REVIEW"),
                "reason": str(r.get("reason") or "active restriction"),
            }
            for r in active_restrictions
        ]
        reasons = []
        for i in issues:
            if i["reason"] not in reasons:
                reasons.append(i["reason"])
        reason_codes = [str(i["code"]) for i in issues]
        if not reasons:
            if old_action != new_action and new_action == "ALLOW":
                if fresh_validated:
                    reasons.append("fresh validated inspection resolved prior restriction")
                    reason_codes.append("fresh_inspection_resolved")
                elif removed_advisory:
                    reasons.append("matching prior advisory withdrawn")
                    reason_codes.append("advisory_withdrawn")
                else:
                    reasons.append("no issues")
            else:
                reasons.append("no change")
        reason_text = "; ".join(reasons)
        remediation_text = "; ".join(dict.fromkeys(remediations)) or (
            "none" if new_action == "ALLOW" else "review the artifact"
        )
        changed = old_action != new_action
        delta = {
            "artifact_id": aid,
            "digest": digest,
            "ecosystem": art.get("ecosystem"),
            "package_name": art.get("package_name"),
            "package_version": art.get("package_version"),
            "old_action": old_action,
            "new_action": new_action,
            "changed": changed,
            "reasons": reasons,
            "reason_codes": reason_codes,
            "active_restrictions": active_restrictions,
            "reason": reason_text,
            "remediation": remediation_text,
            "locations": [
                {"id": loc.get("id"), "path": loc.get("path"), "status": loc.get("status")}
                for loc in locs
            ],
            "components": [
                {
                    "id": c.get("id"),
                    "path": c.get("path"),
                    "digest": c.get("digest"),
                    "status": c.get("status"),
                }
                for c in comps
            ],
            "managed_launch": {
                "held": new_action != "ALLOW",
                "reason": reason_text if new_action != "ALLOW" else "",
            },
            "revoked_approval": old_action == "ALLOW" and new_action != "ALLOW",
            "direct_external_loaders": "not controlled by RepoBeagle",
            "stale": snapshot_stale or advisory_db_stale,
        }
        restrictions_changed = (
            _restriction_signature(active_restrictions) != initial_active_signature
        )
        recorded = {"inserted": False, "alert_key": f"{digest}|{old_action}->{new_action}"}
        if changed or restrictions_changed:
            if dry_run:
                delta["would_record"] = True
            elif changed:
                recorded = inventory.record_reassessment(
                    aid,
                    expected_version=version,
                    old_action=old_action,
                    new_action=new_action,
                    reason=reason_text,
                    assessed_at=t,
                    policy_version=(
                        policy_digest
                        or (
                            str(effective_snapshot.get("policy_digest") or "")
                            if isinstance(effective_snapshot, Mapping)
                            else ""
                        )
                    ),
                    ruleset_version=(
                        ruleset_version
                        or (
                            str(effective_snapshot.get("ruleset_version") or "")
                            if isinstance(effective_snapshot, Mapping)
                            else ""
                        )
                    ),
                    snapshot_id=str(snapshot_state.get("snapshot_sha256") or ""),
                    details={
                        "reasons": reasons,
                        "reason_codes": reason_codes,
                        "active_restrictions": active_restrictions,
                        "remediation": remediation_text,
                        "old_action": old_action,
                        "new_action": new_action,
                        "locations": [{"status": loc.get("status")} for loc in locs],
                    },
                    next_review_at=t + 30 * 86400,
                )
                if recorded.get("conflict"):
                    pending.append((aid, retries + 1))
                    continue
                delta["recorded"] = recorded
                if recorded.get("new_action") and recorded["new_action"] != new_action:
                    new_action = str(recorded["new_action"])
                    delta["new_action"] = new_action
                    delta["changed"] = old_action != new_action
                    changed = old_action != new_action
            else:
                synced = inventory.sync_restrictions(
                    aid,
                    active_restrictions,
                    expected_version=version,
                    observed_at=t,
                    resolution_evidence={
                        "reason": reason_text,
                        "snapshot_id": str(snapshot_state.get("snapshot_sha256") or ""),
                    },
                )
                if synced.get("conflict"):
                    pending.append((aid, retries + 1))
                    continue
                recorded = {
                    "inserted": False,
                    "alert_key": f"{digest}|{old_action}->{new_action}",
                    "restrictions_updated": True,
                    "current_action": synced.get("current_action"),
                }
                delta["recorded"] = recorded
                if synced.get("current_action") and synced["current_action"] != new_action:
                    new_action = str(synced["current_action"])
                    delta["new_action"] = new_action
                    delta["changed"] = old_action != new_action
                    changed = old_action != new_action
            if recorded.get("inserted"):
                created_alerts += 1
            key = (digest, old_action, new_action)
            group = grouped.get(key)
            if group is None:
                group = {
                    "digest": digest,
                    "old_action": old_action,
                    "new_action": new_action,
                    "reason": reason_text,
                    "reason_codes": list(reason_codes),
                    "remediation": remediation_text,
                    "artifact_ids": [],
                    "locations": [],
                    "managed_launch": {
                        "held": new_action != "ALLOW",
                        "reason": reason_text if new_action != "ALLOW" else "",
                    },
                    "created": bool(recorded["inserted"]),
                    "alert_key": recorded["alert_key"],
                    "stale": delta["stale"],
                }
                grouped[key] = group
            group["artifact_ids"].append(aid)
            group["locations"].extend(delta["locations"])
            group["created"] = group["created"] or bool(recorded["inserted"])
            if delta["revoked_approval"]:
                revoked.append(
                    {
                        "artifact_id": aid,
                        "digest": digest,
                        "from": old_action,
                        "to": new_action,
                        "reason": reason_text,
                    }
                )
            if delta["managed_launch"]["held"]:
                held.append(
                    {
                        "artifact_id": aid,
                        "digest": digest,
                        "action": new_action,
                        "reason": reason_text,
                    }
                )
        else:
            unchanged += 1
        deltas.append(delta)
    alerts = list(grouped.values())
    snapshot_data = None
    if isinstance(effective_snapshot, Mapping):
        snapshot_data = {
            "sequence": effective_snapshot.get("sequence"),
            "issued_at": effective_snapshot.get("issued_at"),
            "expires_at": effective_snapshot.get("expires_at"),
            "advisories": list(effective_snapshot.get("advisories") or []),
            "ruleset_version": effective_snapshot.get("ruleset_version"),
            "policy_digest": effective_snapshot.get("policy_digest"),
            "parser_versions": dict(effective_snapshot.get("parser_versions") or {}),
            "advisory_db": dict(effective_snapshot.get("advisory_db") or {}),
            "stale": bool(snapshot_state.get("stale")) or advisory_db_stale,
        }
    observation_rows = _check_observations(
        inventory,
        now=t,
        rehash_observations=bool(rehash_observations),
        snapshot_available=bool(snapshot_available),
        offline=bool(offline),
    )
    return {
        "schema": "recheck-result",
        "schema_version": 1,
        "checked": len(artifacts),
        "deltas": deltas,
        "alerts": alerts,
        "alerts_created": created_alerts,
        "unchanged": unchanged,
        "revoked_approvals": revoked,
        "held_launches": held,
        "stale": snapshot_stale or advisory_db_stale,
        "warnings": warnings,
        "snapshot": snapshot_state,
        "snapshot_data": snapshot_data,
        "observations": observation_rows,
        "offline": bool(offline),
        "dry_run": bool(dry_run),
        "local_only": True,
        "external_notifications": "disabled by default",
        "files_deleted": 0,
        "direct_external_loaders": "not controlled by RepoBeagle",
        "note": "An observation can increase risk; reassessment never deletes local files or claims control of direct external loaders.",
    }


def _advisory_matches_ignoring_withdrawn(
    adv: Mapping[str, Any], artifact: Mapping[str, Any]
) -> bool:
    probe = dict(adv)
    probe["withdrawn"] = False
    return _advisory_applies(probe, artifact)

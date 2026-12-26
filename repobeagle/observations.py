"""Local artifact observations: what RepoBeagle last saw on this machine.

An observation is a path-addressed record (weight, skill or package) with its digest,
verdict/outcome, coverage and change state. Observations are kept apart from
`artifact_versions` so an unverified local file can never tighten or revoke a managed
`get` approval. `digest_evidence` holds signed/receipt/feed/publisher evidence and
revocations keyed by digest.

Reads tolerate an older inventory schema (missing tables read as empty); writes require
the current schema and are rejected on a read-only inventory.
"""

from __future__ import annotations

import json
import time
from collections.abc import Iterable, Mapping
from typing import Any

from .local_inventory import InventoryError, LocalInventory

KINDS = ("weight", "skill", "package")
CHANGE_STATES = ("new", "unchanged", "changed", "missing")
OUTCOMES = ("ALLOW", "REVIEW", "BLOCK", "INSUFFICIENT")
VERDICTS = ("GREEN", "YELLOW", "RED")


def _now(value: float | None = None) -> float:
    return float(value) if value is not None else time.time()


def _loads(raw: Any, default: Any) -> Any:
    if not isinstance(raw, str) or not raw:
        return default
    try:
        value = json.loads(raw)
    except ValueError:
        return default
    return value if isinstance(value, type(default)) else default


def _row_dict(row: Any) -> dict[str, Any]:
    d = dict(row)
    d["reasons"] = _loads(d.pop("reasons_json", "[]"), [])
    d["claims"] = _loads(d.pop("claims_json", "{}"), {})
    d["coverage"] = _loads(d.pop("coverage_json", "{}"), {})
    d["complete"] = bool(d.get("complete"))
    d["change_pending"] = bool(d.get("change_pending"))
    return d


def _has_table(conn: Any, name: str) -> bool:
    row = conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (name,)
    ).fetchone()
    return row is not None


def _change_state(prev: Mapping[str, Any] | None, digest: str) -> tuple[str, int]:
    """Sticky change state: visible until the digest is approved (or matches approval).

    Returns `(change_state, change_pending)`. A pending change survives `missing` and an
    observation with an empty digest (unknown) never turns an existing row into `changed`.
    """
    if prev is None:
        return "new", 0
    prev_state = str(prev.get("change_state") or "unchanged")
    if not digest:
        return prev_state, int(prev.get("change_pending") or 0)
    approved = str(prev.get("approved_digest") or "")
    if approved:
        return ("unchanged", 0) if digest == approved else ("changed", 1)
    if int(prev.get("change_pending") or 0):
        return "changed", 1
    prev_digest = str(prev.get("digest") or "")
    if not prev_digest:
        return ("unchanged" if prev_state in ("new", "unchanged") else prev_state), 0
    if digest == prev_digest:
        return "unchanged", 0
    return "changed", 1


def record_observation(
    inv: LocalInventory,
    *,
    kind: str,
    locator: str,
    root: str = "",
    root_kind: str = "",
    digest: str = "",
    digest_kind: str = "",
    verdict: str = "YELLOW",
    outcome: str = "INSUFFICIENT",
    complete: bool = False,
    reasons: Iterable[Any] = (),
    claims: Mapping[str, Any] | None = None,
    coverage: Mapping[str, Any] | None = None,
    ruleset_version: str = "",
    members: Iterable[Mapping[str, Any]] = (),
    artifact_id: int | None = None,
    inspected_at: float | None = None,
    now: float | None = None,
) -> dict[str, Any]:
    """Insert or update one observation, returning the stored row with decoded fields."""
    if kind not in KINDS:
        raise InventoryError("invalid_kind", f"unknown observation kind {kind!r}")
    if not isinstance(locator, str) or not locator:
        raise InventoryError("invalid_locator", "observation locator must be non-empty")
    if verdict not in VERDICTS:
        raise InventoryError("invalid_verdict", f"unknown verdict {verdict!r}")
    if outcome not in OUTCOMES:
        raise InventoryError("invalid_outcome", f"unknown outcome {outcome!r}")
    t = _now(now)
    reasons_list = list(reasons)
    claims_map = dict(claims or {})
    coverage_map = dict(coverage or {})
    member_rows = []
    for m in members:
        path = str(m.get("path") or "")
        if not path:
            continue
        raw_stat = m.get("stat")
        stat: Mapping[str, Any] = raw_stat if isinstance(raw_stat, Mapping) else {}
        member_rows.append(
            {
                "path": path,
                "role": str(m.get("role") or ""),
                "digest": str(m.get("digest") or ""),
                "size": int(m.get("size") or 0),
                "stat_json": json.dumps(dict(stat), sort_keys=True),
            }
        )
    with inv._write_lock():
        conn = inv._connect()
        try:
            prev_row = conn.execute(
                "SELECT * FROM observations WHERE kind=? AND locator=?", (kind, locator)
            ).fetchone()
            prev = dict(prev_row) if prev_row is not None else None
            prev_digest = str(prev.get("digest") or "") if prev else ""
            # An unknown (empty) digest never erases the last known digest or flips state.
            effective_digest = digest if digest else prev_digest
            change, pending = _change_state(prev, effective_digest)
            prev_verdict = str(prev.get("verdict") or "") if prev else ""
            aid = (
                artifact_id
                if artifact_id is not None
                else (prev.get("artifact_id") if prev else None)
            )
            conn.execute("BEGIN IMMEDIATE")
            try:
                conn.execute(
                    """INSERT INTO observations(
                        kind, locator, root, root_kind, digest, digest_kind,
                        approved_digest, approval_basis, previous_digest,
                        verdict, previous_verdict, outcome, change_state, change_pending,
                        complete, reasons_json, claims_json, coverage_json, ruleset_version,
                        artifact_id, first_seen, last_seen, inspected_at
                    ) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
                    ON CONFLICT(kind, locator) DO UPDATE SET
                        root=excluded.root,
                        root_kind=excluded.root_kind,
                        digest=excluded.digest,
                        digest_kind=excluded.digest_kind,
                        previous_digest=excluded.previous_digest,
                        verdict=excluded.verdict,
                        previous_verdict=excluded.previous_verdict,
                        outcome=excluded.outcome,
                        change_state=excluded.change_state,
                        change_pending=excluded.change_pending,
                        complete=excluded.complete,
                        reasons_json=excluded.reasons_json,
                        claims_json=excluded.claims_json,
                        coverage_json=excluded.coverage_json,
                        ruleset_version=excluded.ruleset_version,
                        artifact_id=COALESCE(excluded.artifact_id, observations.artifact_id),
                        last_seen=excluded.last_seen,
                        inspected_at=excluded.inspected_at""",
                    (
                        kind,
                        locator,
                        root,
                        root_kind,
                        effective_digest,
                        digest_kind,
                        str(prev.get("approved_digest") or "") if prev else "",
                        str(prev.get("approval_basis") or "") if prev else "",
                        prev_digest,
                        verdict,
                        prev_verdict,
                        outcome,
                        change,
                        pending,
                        1 if complete else 0,
                        json.dumps(reasons_list, sort_keys=True),
                        json.dumps(claims_map, sort_keys=True),
                        json.dumps(coverage_map, sort_keys=True),
                        ruleset_version,
                        aid,
                        float(prev.get("first_seen") or t) if prev else t,
                        t,
                        inspected_at if inspected_at is not None else t,
                    ),
                )
                obs_id = conn.execute(
                    "SELECT id FROM observations WHERE kind=? AND locator=?", (kind, locator)
                ).fetchone()["id"]
                conn.execute("DELETE FROM observation_members WHERE observation_id=?", (obs_id,))
                if member_rows:
                    conn.executemany(
                        """INSERT OR REPLACE INTO observation_members(
                            observation_id, path, role, digest, size, stat_json
                        ) VALUES(?,?,?,?,?,?)""",
                        [
                            (
                                obs_id,
                                m["path"],
                                m["role"],
                                m["digest"],
                                m["size"],
                                m["stat_json"],
                            )
                            for m in member_rows
                        ],
                    )
                conn.execute("COMMIT")
            except Exception:
                try:
                    conn.execute("ROLLBACK")
                except Exception:
                    pass
                raise
            row = conn.execute("SELECT * FROM observations WHERE id=?", (obs_id,)).fetchone()
            return _row_dict(row)
        finally:
            conn.close()


def record_approval(
    inv: LocalInventory,
    *,
    kind: str,
    locator: str,
    digest: str,
    basis: str,
    now: float | None = None,
) -> dict[str, Any] | None:
    """Record operator acceptance of a digest; resolves a pending change for that digest."""
    if kind not in KINDS:
        raise InventoryError("invalid_kind", f"unknown observation kind {kind!r}")
    if not digest:
        raise InventoryError("no_digest", "approval requires a digest")
    t = _now(now)
    with inv._write_lock():
        conn = inv._connect()
        try:
            row = conn.execute(
                "SELECT * FROM observations WHERE kind=? AND locator=?", (kind, locator)
            ).fetchone()
            if row is None:
                return None
            current = str(row["digest"] or "")
            change = "unchanged" if digest == current else "changed"
            pending = 0 if digest == current else 1
            conn.execute("BEGIN IMMEDIATE")
            try:
                conn.execute(
                    "UPDATE observations SET approved_digest=?, approval_basis=?, "
                    "change_state=?, change_pending=?, last_seen=MAX(last_seen, ?) WHERE id=?",
                    (digest, basis, change, pending, t, row["id"]),
                )
                conn.execute("COMMIT")
            except Exception:
                try:
                    conn.execute("ROLLBACK")
                except Exception:
                    pass
                raise
            updated = conn.execute("SELECT * FROM observations WHERE id=?", (row["id"],)).fetchone()
            return _row_dict(updated)
        finally:
            conn.close()


def get_observation(inv: LocalInventory, kind: str, locator: str) -> dict[str, Any] | None:
    conn = inv._connect()
    try:
        if not _has_table(conn, "observations"):
            return None
        row = conn.execute(
            "SELECT * FROM observations WHERE kind=? AND locator=?", (kind, locator)
        ).fetchone()
        return _row_dict(row) if row is not None else None
    finally:
        conn.close()


def list_observations(
    inv: LocalInventory,
    *,
    kind: str | None = None,
    change_state: str | None = None,
    outcome: str | None = None,
) -> list[dict[str, Any]]:
    conn = inv._connect()
    try:
        if not _has_table(conn, "observations"):
            return []
        clauses = []
        params: list[Any] = []
        if kind:
            clauses.append("kind=?")
            params.append(kind)
        if change_state:
            clauses.append("change_state=?")
            params.append(change_state)
        if outcome:
            clauses.append("outcome=?")
            params.append(outcome)
        where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
        rows = conn.execute(
            f"SELECT * FROM observations{where} ORDER BY kind, locator", params
        ).fetchall()
        return [_row_dict(r) for r in rows]
    finally:
        conn.close()


def observation_members(inv: LocalInventory, observation_id: int) -> list[dict[str, Any]]:
    conn = inv._connect()
    try:
        if not _has_table(conn, "observation_members"):
            return []
        rows = conn.execute(
            "SELECT * FROM observation_members WHERE observation_id=? ORDER BY path",
            (observation_id,),
        ).fetchall()
        out = []
        for r in rows:
            d = dict(r)
            d["stat"] = _loads(d.pop("stat_json", "{}"), {})
            out.append(d)
        return out
    finally:
        conn.close()


def observations_for_digest(inv: LocalInventory, digest: str) -> list[dict[str, Any]]:
    """Observations whose own digest or a member digest matches."""
    if not digest:
        return []
    conn = inv._connect()
    try:
        if not _has_table(conn, "observations"):
            return []
        ids = [
            r["id"]
            for r in conn.execute(
                "SELECT id FROM observations WHERE digest=? ORDER BY id", (digest,)
            ).fetchall()
        ]
        if _has_table(conn, "observation_members"):
            ids += [
                r["observation_id"]
                for r in conn.execute(
                    "SELECT DISTINCT observation_id FROM observation_members "
                    "WHERE digest=? ORDER BY observation_id",
                    (digest,),
                ).fetchall()
            ]
        seen: list[int] = []
        for i in ids:
            if i not in seen:
                seen.append(i)
        rows = [
            conn.execute("SELECT * FROM observations WHERE id=?", (i,)).fetchone() for i in seen
        ]
        return [_row_dict(r) for r in rows if r is not None]
    finally:
        conn.close()


def observation_summary(inv: LocalInventory) -> dict[str, Any]:
    """Counts used by `status` and the audit commands."""
    conn = inv._connect()
    try:
        if not _has_table(conn, "observations"):
            return {
                "total": 0,
                "by_kind": {},
                "change_state": {},
                "outcome": {},
                "schema_outdated": True,
            }
        total = conn.execute("SELECT COUNT(*) AS n FROM observations").fetchone()["n"]
        by_kind = {
            r["kind"]: r["n"]
            for r in conn.execute(
                "SELECT kind, COUNT(*) AS n FROM observations GROUP BY kind"
            ).fetchall()
        }
        changes = {
            r["change_state"]: r["n"]
            for r in conn.execute(
                "SELECT change_state, COUNT(*) AS n FROM observations GROUP BY change_state"
            ).fetchall()
        }
        outcomes = {
            r["outcome"]: r["n"]
            for r in conn.execute(
                "SELECT outcome, COUNT(*) AS n FROM observations GROUP BY outcome"
            ).fetchall()
        }
        return {
            "total": int(total),
            "by_kind": by_kind,
            "change_state": changes,
            "outcome": outcomes,
            "schema_outdated": bool(getattr(inv, "schema_outdated", False)),
        }
    finally:
        conn.close()


def mark_missing(inv: LocalInventory, *, kind: str, locator: str) -> bool:
    """Mark a previously seen observation as missing; returns True when a row changed."""
    with inv._write_lock():
        conn = inv._connect()
        try:
            cur = conn.execute(
                "UPDATE observations SET change_state='missing' WHERE kind=? AND locator=?",
                (kind, locator),
            )
            return bool(cur.rowcount)
        finally:
            conn.close()


def record_digest_evidence(
    inv: LocalInventory,
    *,
    digest: str,
    basis: str,
    outcome: str,
    source: str,
    revision: str = "",
    coverage: str = "",
    evidence_digest: str = "",
    expires_at: float | None = None,
    now: float | None = None,
) -> dict[str, Any]:
    """Record digest-level evidence or a revocation (basis=revocation, outcome=BLOCK)."""
    if not digest:
        raise InventoryError("no_digest", "evidence requires a digest")
    if not basis or not source:
        raise InventoryError("invalid_evidence", "evidence requires basis and source")
    if outcome not in OUTCOMES:
        raise InventoryError("invalid_outcome", f"unknown outcome {outcome!r}")
    t = _now(now)
    with inv._write_lock():
        conn = inv._connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            try:
                conn.execute(
                    """INSERT INTO digest_evidence(
                        digest, basis, outcome, source, revision, coverage,
                        evidence_digest, recorded_at, expires_at
                    ) VALUES(?,?,?,?,?,?,?,?,?)
                    ON CONFLICT(digest, basis, source, revision) DO UPDATE SET
                        outcome=excluded.outcome,
                        coverage=excluded.coverage,
                        evidence_digest=excluded.evidence_digest,
                        recorded_at=excluded.recorded_at,
                        expires_at=excluded.expires_at""",
                    (
                        digest,
                        basis,
                        outcome,
                        source,
                        revision,
                        coverage,
                        evidence_digest,
                        t,
                        expires_at,
                    ),
                )
                conn.execute("COMMIT")
            except Exception:
                try:
                    conn.execute("ROLLBACK")
                except Exception:
                    pass
                raise
            row = conn.execute(
                "SELECT * FROM digest_evidence WHERE digest=? AND basis=? AND source=? AND revision=?",
                (digest, basis, source, revision),
            ).fetchone()
            return dict(row)
        finally:
            conn.close()


def digest_evidence_for(
    inv: LocalInventory, digest: str, *, now: float | None = None
) -> list[dict[str, Any]]:
    """All digest evidence rows, with an `expired` flag computed against `now`."""
    if not digest:
        return []
    t = _now(now)
    conn = inv._connect()
    try:
        if not _has_table(conn, "digest_evidence"):
            return []
        rows = conn.execute(
            "SELECT * FROM digest_evidence WHERE digest=? ORDER BY recorded_at DESC", (digest,)
        ).fetchall()
        out = []
        for r in rows:
            d = dict(r)
            expires = d.get("expires_at")
            d["expired"] = bool(expires is not None and float(expires) <= t)
            out.append(d)
        return out
    finally:
        conn.close()


def active_digest_evidence(
    inv: LocalInventory, digest: str, *, now: float | None = None
) -> list[dict[str, Any]]:
    return [r for r in digest_evidence_for(inv, digest, now=now) if not r.get("expired")]


def record_revocation(
    inv: LocalInventory,
    *,
    digest: str,
    reason: str,
    source: str = "local",
    expires_at: float | None = None,
    now: float | None = None,
) -> dict[str, Any]:
    """Record a digest-level revocation (basis=revocation, outcome=BLOCK)."""
    return record_digest_evidence(
        inv,
        digest=digest,
        basis="revocation",
        outcome="BLOCK",
        source=source,
        revision=str(reason or "")[:500],
        coverage="revocation",
        expires_at=expires_at,
        now=now,
    )

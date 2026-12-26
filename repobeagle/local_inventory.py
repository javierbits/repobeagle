"""Private local inventory backed by SQLite (T26).

Persistent state lives in a private state directory distinct from the disposable
results cache: ``$XDG_STATE_HOME/repobeagle/inventory.sqlite3`` (fallback
``~/.local/state/repobeagle/inventory.sqlite3``) on Linux and
``~/Library/Application Support/Repobeagle/inventory.sqlite3`` on macOS.

Retention, disk usage, backup/restore and privacy:
- Blobs are keyed by digest; one shared fact set is reused by every copy/version.
- Locations are private local paths with per-copy verification state. The
  inventory never crawls the home directory and never uploads anything.
- ``forget`` removes database records only; files are never deleted.
- ``purge_staged_blobs`` requires explicit confirmation and reference checks and
  only deletes unreferenced staged blobs inside the given store directory.
- Use ``backup_to(dest)`` for a private consistent backup; restore by copying the
  backup over a closed database path. Disk usage is reported by ``disk_usage()``.
"""

from __future__ import annotations

import fcntl
import hashlib
import json
import os
import sqlite3
import sys
import threading
import time
from collections.abc import Iterable, Mapping
from contextlib import contextmanager
from pathlib import Path
from typing import Any

from .contracts import ACTION_PRECEDENCE, action_rank, strongest_action

SCHEMA_VERSION = 5


class InventoryError(Exception):
    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code


def default_inventory_path(
    *, platform: str | None = None, env: Mapping[str, str] | None = None
) -> Path:
    platform = platform or sys.platform
    env = env if env is not None else os.environ
    if platform == "darwin":
        home = Path(env.get("HOME") or str(Path.home()))
        return home / "Library" / "Application Support" / "Repobeagle" / "inventory.sqlite3"
    state = env.get("XDG_STATE_HOME")
    if state:
        return Path(state) / "repobeagle" / "inventory.sqlite3"
    home = Path(env.get("HOME") or str(Path.home()))
    return home / ".local" / "state" / "repobeagle" / "inventory.sqlite3"


MIGRATIONS: list[tuple[int, list[str]]] = [
    (
        1,
        [
            """CREATE TABLE blobs (
                digest TEXT PRIMARY KEY,
                size INTEGER NOT NULL DEFAULT 0,
                media_type TEXT NOT NULL DEFAULT '',
                facts_json TEXT NOT NULL DEFAULT '{}',
                created_at REAL NOT NULL,
                updated_at REAL NOT NULL
            )""",
            """CREATE TABLE artifact_versions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                digest TEXT NOT NULL REFERENCES blobs(digest) ON DELETE RESTRICT,
                ecosystem TEXT NOT NULL DEFAULT '',
                package_name TEXT,
                package_version TEXT,
                origin TEXT NOT NULL DEFAULT '',
                resolved_revision TEXT NOT NULL DEFAULT '',
                source_versions_json TEXT NOT NULL DEFAULT '{}',
                ruleset_version TEXT NOT NULL DEFAULT '',
                policy_version TEXT NOT NULL DEFAULT '',
                inspected_at REAL,
                findings_summary_json TEXT NOT NULL DEFAULT '{}',
                current_action TEXT NOT NULL DEFAULT 'UNKNOWN',
                next_review_at REAL,
                created_at REAL NOT NULL,
                updated_at REAL NOT NULL
            )""",
            "CREATE INDEX artifact_versions_digest ON artifact_versions(digest)",
            "CREATE INDEX artifact_versions_package ON artifact_versions(ecosystem, package_name, package_version)",
            "CREATE INDEX artifact_versions_action ON artifact_versions(current_action)",
            "CREATE INDEX artifact_versions_review ON artifact_versions(next_review_at)",
            """CREATE TABLE locations (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                artifact_id INTEGER NOT NULL REFERENCES artifact_versions(id) ON DELETE CASCADE,
                path TEXT NOT NULL,
                kind TEXT NOT NULL DEFAULT 'copy',
                status TEXT NOT NULL DEFAULT 'unverified',
                observed_digest TEXT,
                size INTEGER,
                mtime REAL,
                last_checked_at REAL,
                receipt_ref TEXT,
                moved_from TEXT,
                created_at REAL NOT NULL,
                updated_at REAL NOT NULL,
                UNIQUE(artifact_id, path)
            )""",
            "CREATE INDEX locations_status ON locations(status)",
            "CREATE INDEX locations_path ON locations(path)",
            """CREATE TABLE location_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                location_id INTEGER NOT NULL REFERENCES locations(id) ON DELETE CASCADE,
                old_path TEXT NOT NULL,
                new_path TEXT NOT NULL,
                moved_at REAL NOT NULL
            )""",
            """CREATE TABLE dependencies (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                artifact_id INTEGER NOT NULL REFERENCES artifact_versions(id) ON DELETE CASCADE,
                name TEXT NOT NULL,
                ecosystem TEXT NOT NULL DEFAULT '',
                constraint_expr TEXT NOT NULL DEFAULT '',
                kind TEXT NOT NULL DEFAULT '',
                digest TEXT
            )""",
            """CREATE TABLE receipts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                artifact_id INTEGER REFERENCES artifact_versions(id) ON DELETE CASCADE,
                digest TEXT NOT NULL DEFAULT '',
                receipt_sha256 TEXT NOT NULL DEFAULT '',
                bundle_sha256 TEXT NOT NULL DEFAULT '',
                signer_reference TEXT NOT NULL DEFAULT '',
                issued_at TEXT NOT NULL DEFAULT '',
                expires_at TEXT NOT NULL DEFAULT '',
                status TEXT NOT NULL DEFAULT '',
                json TEXT NOT NULL DEFAULT '{}'
            )""",
            "CREATE INDEX receipts_digest ON receipts(digest)",
            """CREATE TABLE inspections (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                artifact_id INTEGER NOT NULL REFERENCES artifact_versions(id) ON DELETE CASCADE,
                inspected_at REAL NOT NULL,
                source_versions_json TEXT NOT NULL DEFAULT '{}',
                ruleset_version TEXT NOT NULL DEFAULT '',
                policy_version TEXT NOT NULL DEFAULT '',
                findings_summary_json TEXT NOT NULL DEFAULT '{}',
                action TEXT NOT NULL DEFAULT '',
                result TEXT NOT NULL DEFAULT '',
                depth TEXT NOT NULL DEFAULT '',
                report_fingerprint TEXT NOT NULL DEFAULT ''
            )""",
            """CREATE TABLE findings (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                artifact_id INTEGER NOT NULL REFERENCES artifact_versions(id) ON DELETE CASCADE,
                rule_id TEXT NOT NULL,
                rule_family TEXT NOT NULL DEFAULT '',
                severity TEXT NOT NULL DEFAULT '',
                count INTEGER NOT NULL DEFAULT 1
            )""",
            "CREATE INDEX findings_family ON findings(rule_family)",
            "CREATE INDEX findings_artifact ON findings(artifact_id)",
            """CREATE TABLE reassessments (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                artifact_id INTEGER NOT NULL REFERENCES artifact_versions(id) ON DELETE CASCADE,
                assessed_at REAL NOT NULL,
                old_action TEXT NOT NULL DEFAULT '',
                new_action TEXT NOT NULL DEFAULT '',
                reason TEXT NOT NULL DEFAULT '',
                policy_version TEXT NOT NULL DEFAULT '',
                ruleset_version TEXT NOT NULL DEFAULT '',
                snapshot_id TEXT NOT NULL DEFAULT '',
                details_json TEXT NOT NULL DEFAULT '{}',
                alert_key TEXT NOT NULL DEFAULT ''
            )""",
            "CREATE INDEX reassessments_artifact ON reassessments(artifact_id)",
            "CREATE INDEX reassessments_alert ON reassessments(alert_key)",
            """CREATE TABLE jobs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                kind TEXT NOT NULL,
                artifact_id INTEGER REFERENCES artifact_versions(id) ON DELETE SET NULL,
                started_at REAL NOT NULL,
                finished_at REAL,
                status TEXT NOT NULL DEFAULT 'running',
                details_json TEXT NOT NULL DEFAULT '{}'
            )""",
        ],
    ),
    (
        2,
        [
            "ALTER TABLE artifact_versions ADD COLUMN requested_action TEXT NOT NULL DEFAULT ''",
            """CREATE TABLE components (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                artifact_id INTEGER NOT NULL REFERENCES artifact_versions(id) ON DELETE CASCADE,
                path TEXT NOT NULL DEFAULT '',
                role TEXT NOT NULL DEFAULT '',
                digest TEXT NOT NULL,
                size INTEGER NOT NULL DEFAULT 0,
                location_path TEXT NOT NULL DEFAULT '',
                status TEXT NOT NULL DEFAULT 'unverified',
                facts_json TEXT NOT NULL DEFAULT '{}',
                UNIQUE(artifact_id, path, digest)
            )""",
            "CREATE INDEX components_artifact ON components(artifact_id)",
            "CREATE INDEX components_digest ON components(digest)",
        ],
    ),
    (
        3,
        [
            """CREATE TABLE restrictions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                restriction_key TEXT NOT NULL,
                artifact_id INTEGER NOT NULL REFERENCES artifact_versions(id) ON DELETE CASCADE,
                source_type TEXT NOT NULL DEFAULT '',
                source_id TEXT NOT NULL DEFAULT '',
                code TEXT NOT NULL DEFAULT '',
                action TEXT NOT NULL DEFAULT 'REVIEW',
                reason TEXT NOT NULL DEFAULT '',
                requested_action TEXT NOT NULL DEFAULT '',
                severity INTEGER NOT NULL DEFAULT 1,
                causal_evidence TEXT NOT NULL DEFAULT '',
                resolution_requirement TEXT NOT NULL DEFAULT '',
                status TEXT NOT NULL DEFAULT 'active',
                created_at REAL NOT NULL,
                last_observed_at REAL NOT NULL,
                resolved_at REAL,
                resolution_evidence_json TEXT NOT NULL DEFAULT '{}',
                UNIQUE(artifact_id, restriction_key)
            )""",
            "CREATE INDEX restrictions_artifact ON restrictions(artifact_id)",
            "CREATE INDEX restrictions_status ON restrictions(status)",
        ],
    ),
    (
        4,
        [
            "ALTER TABLE artifact_versions ADD COLUMN restriction_version INTEGER NOT NULL DEFAULT 0",
            "ALTER TABLE restrictions ADD COLUMN evidence_at REAL",
            # Existing schema 3 registrations may have retained an older creation time.
            """UPDATE restrictions SET evidence_at = MAX(created_at, COALESCE(
                (SELECT inspected_at FROM artifact_versions WHERE id=restrictions.artifact_id),
                created_at)) WHERE source_type='registration' AND status='active'""",
            # Preserve the legacy floor before any registration can recompute it.
            """INSERT INTO restrictions(
                restriction_key, artifact_id, source_type, source_id, code, action, reason,
                requested_action, severity, causal_evidence, resolution_requirement,
                status, created_at, last_observed_at, evidence_at)
            SELECT 'registration', a.id, 'registration', a.digest, 'restriction_unresolved',
                a.current_action, 'Migrated inventory restriction', a.requested_action,
                CASE a.current_action WHEN 'BLOCK' THEN 3 WHEN 'INSUFFICIENT' THEN 2 ELSE 1 END,
                a.digest, 'Validated reassessment required', 'active', a.created_at, a.updated_at,
                MAX(a.updated_at, COALESCE(a.inspected_at, a.created_at))
            FROM artifact_versions a
            WHERE a.current_action IN ('BLOCK','INSUFFICIENT','REVIEW')
              AND NOT EXISTS (SELECT 1 FROM restrictions r WHERE r.artifact_id=a.id AND r.status='active')
            ON CONFLICT(artifact_id, restriction_key) DO UPDATE SET
                action=excluded.action, severity=excluded.severity, requested_action=excluded.requested_action,
                status='active', resolved_at=NULL, resolution_evidence_json='{}',
                evidence_at=excluded.evidence_at, last_observed_at=excluded.last_observed_at""",
        ],
    ),
    (
        5,
        [
            """CREATE TABLE observations (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                kind TEXT NOT NULL,
                locator TEXT NOT NULL,
                root TEXT NOT NULL DEFAULT '',
                root_kind TEXT NOT NULL DEFAULT '',
                digest TEXT NOT NULL DEFAULT '',
                digest_kind TEXT NOT NULL DEFAULT '',
                approved_digest TEXT NOT NULL DEFAULT '',
                approval_basis TEXT NOT NULL DEFAULT '',
                previous_digest TEXT NOT NULL DEFAULT '',
                verdict TEXT NOT NULL DEFAULT 'YELLOW',
                previous_verdict TEXT NOT NULL DEFAULT '',
                outcome TEXT NOT NULL DEFAULT 'INSUFFICIENT',
                change_state TEXT NOT NULL DEFAULT 'new',
                change_pending INTEGER NOT NULL DEFAULT 0,
                complete INTEGER NOT NULL DEFAULT 0,
                reasons_json TEXT NOT NULL DEFAULT '[]',
                claims_json TEXT NOT NULL DEFAULT '{}',
                coverage_json TEXT NOT NULL DEFAULT '{}',
                ruleset_version TEXT NOT NULL DEFAULT '',
                artifact_id INTEGER REFERENCES artifact_versions(id) ON DELETE SET NULL,
                first_seen REAL NOT NULL,
                last_seen REAL NOT NULL,
                inspected_at REAL,
                UNIQUE(kind, locator)
            )""",
            "CREATE INDEX observations_digest ON observations(digest)",
            "CREATE INDEX observations_kind_state ON observations(kind, change_state)",
            """CREATE TABLE observation_members (
                observation_id INTEGER NOT NULL REFERENCES observations(id) ON DELETE CASCADE,
                path TEXT NOT NULL,
                role TEXT NOT NULL,
                digest TEXT NOT NULL,
                size INTEGER NOT NULL,
                stat_json TEXT NOT NULL,
                PRIMARY KEY(observation_id, path)
            )""",
            "CREATE INDEX observation_members_digest ON observation_members(digest)",
            """CREATE TABLE digest_evidence (
                digest TEXT NOT NULL,
                basis TEXT NOT NULL,
                outcome TEXT NOT NULL,
                source TEXT NOT NULL,
                revision TEXT NOT NULL DEFAULT '',
                coverage TEXT NOT NULL DEFAULT '',
                evidence_digest TEXT NOT NULL DEFAULT '',
                recorded_at REAL NOT NULL,
                expires_at REAL,
                PRIMARY KEY(digest, basis, source, revision)
            )""",
            "CREATE INDEX digest_evidence_digest ON digest_evidence(digest)",
        ],
    ),
]


def _digest_file(path: Path, algorithm: str = "sha256") -> str:
    h = hashlib.new(algorithm)
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return algorithm + ":" + h.hexdigest()


def _algorithm(digest: str) -> str:
    algo = digest.split(":", 1)[0] if ":" in digest else "sha256"
    return algo if algo in ("sha256", "sha512") else "sha256"


_ACTION_RANK = ACTION_PRECEDENCE
_RESTRICTED_ACTIONS = frozenset({"BLOCK", "REVIEW", "INSUFFICIENT"})


def _merge_current_action(existing: Any, incoming: Any) -> tuple[str, bool]:
    """Return (effective_action, relaxation_attempt).

    Ordinary artifact registration may tighten but never relax a persisted restriction.
    Explicit validated reassessment uses record_reassessment instead.
    """
    ex = str(existing or "UNKNOWN").upper()
    inc = str(incoming or "UNKNOWN").upper()
    if inc == "UNKNOWN":
        return ex, bool(ex != "UNKNOWN")
    if ex in _RESTRICTED_ACTIONS:
        if action_rank(inc) < action_rank(ex):
            return ex, True
        if action_rank(inc) == action_rank(ex) and inc != ex:
            return ex, True
        return inc, False
    return inc, False


def _insert_id(cursor: sqlite3.Cursor) -> int:
    if cursor.lastrowid is None:
        raise sqlite3.DatabaseError("insert did not return a row ID")
    return cursor.lastrowid


class LocalInventory:
    def __init__(
        self,
        path: str | Path | None = None,
        *,
        schema_version: int = SCHEMA_VERSION,
        migrations: list[tuple[int, list[str]]] | None = None,
        readonly: bool = False,
    ):
        self.path = Path(path) if path is not None else default_inventory_path()
        self.root = self.path.parent
        self.lock_path = self.root / (self.path.name + ".lock")
        self.db_path = self.path
        self.schema_version = schema_version
        self.readonly = bool(readonly)
        self.schema_outdated = False
        self._thread_lock = threading.RLock()
        if self.readonly:
            if not self.db_path.is_file():
                raise InventoryError("missing", f"inventory database not found: {self.db_path}")
            conn = self._connect_readonly()
            try:
                row = conn.execute(
                    "SELECT COALESCE(MAX(version), 0) AS v FROM schema_migrations"
                ).fetchone()
                version = int(row["v"])
            except sqlite3.DatabaseError as ex:
                raise InventoryError("corrupt", f"inventory schema unreadable: {ex}") from ex
            finally:
                conn.close()
            if version > self.schema_version:
                raise InventoryError(
                    "newer_schema",
                    f"inventory schema {version} is newer than this build ({self.schema_version})",
                )
            self.schema_outdated = version < self.schema_version
            return
        self.root.mkdir(parents=True, exist_ok=True, mode=0o700)
        try:
            os.chmod(self.root, 0o700)
        except OSError:
            pass
        self._ensure_private_files()
        self.migrate(migrations)

    @classmethod
    def open_readonly(cls, path: str | Path | None = None) -> LocalInventory:
        """Open an existing inventory without creating, migrating or writing it."""
        return cls(path, readonly=True)

    def _ensure_private_files(self) -> None:
        for p in (
            self.lock_path,
            self.db_path,
            Path(str(self.db_path) + "-wal"),
            Path(str(self.db_path) + "-shm"),
        ):
            if p.exists():
                try:
                    os.chmod(p, 0o600)
                except OSError:
                    pass

    def _connect(self) -> sqlite3.Connection:
        if self.readonly:
            return self._connect_readonly()
        conn = sqlite3.connect(self.db_path, timeout=15.0, isolation_level=None)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA busy_timeout = 15000")
        conn.execute("PRAGMA foreign_keys = ON")
        conn.execute("PRAGMA journal_mode = WAL")
        conn.execute("PRAGMA synchronous = NORMAL")
        conn.execute("PRAGMA temp_store = MEMORY")
        self._ensure_private_files()
        return conn

    def _connect_readonly(self) -> sqlite3.Connection:
        uri = self.db_path.resolve().as_uri() + "?mode=ro"
        conn = sqlite3.connect(uri, uri=True, timeout=15.0, isolation_level=None)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA busy_timeout = 15000")
        conn.execute("PRAGMA foreign_keys = ON")
        conn.execute("PRAGMA query_only = ON")
        return conn

    @contextmanager
    def _write_lock(self):
        if self.readonly:
            raise InventoryError("readonly", "inventory was opened read-only")
        with self._thread_lock:
            lock_fd = os.open(self.lock_path, os.O_CREAT | os.O_RDWR, 0o600)
            try:
                try:
                    os.chmod(self.lock_path, 0o600)
                except OSError:
                    pass
                fcntl.flock(lock_fd, fcntl.LOCK_EX)
                yield
            finally:
                try:
                    fcntl.flock(lock_fd, fcntl.LOCK_UN)
                finally:
                    os.close(lock_fd)

    def _migrations(self) -> list[tuple[int, list[str]]]:
        return MIGRATIONS

    def migrate(self, migrations: list[tuple[int, list[str]]] | None = None) -> int:
        """Apply pending migrations transactionally; an interrupted migration rolls back."""
        migrations = migrations if migrations is not None else self._migrations()
        with self._write_lock():
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE")
                conn.execute(
                    "CREATE TABLE IF NOT EXISTS schema_migrations (version INTEGER PRIMARY KEY, applied_at REAL NOT NULL)"
                )
                conn.execute("COMMIT")
                applied = {
                    int(r["version"])
                    for r in conn.execute("SELECT version FROM schema_migrations").fetchall()
                }
                for version, statements in migrations:
                    if version in applied:
                        continue
                    conn.execute("BEGIN IMMEDIATE")
                    try:
                        for stmt in statements:
                            conn.execute(stmt)
                        conn.execute(
                            "INSERT INTO schema_migrations(version, applied_at) VALUES(?,?)",
                            (version, time.time()),
                        )
                        conn.execute("COMMIT")
                    except Exception:
                        try:
                            conn.execute("ROLLBACK")
                        except sqlite3.Error:
                            pass
                        raise
                current = conn.execute(
                    "SELECT COALESCE(MAX(version), 0) AS v FROM schema_migrations"
                ).fetchone()["v"]
            finally:
                conn.close()
                self._ensure_private_files()
        return int(current)

    def schema_version_now(self) -> int:
        conn = self._connect()
        try:
            row = conn.execute(
                "SELECT COALESCE(MAX(version), 0) AS v FROM schema_migrations"
            ).fetchone()
            return int(row["v"])
        finally:
            conn.close()

    def integrity_check(self) -> dict[str, Any]:
        conn = self._connect()
        try:
            ok = conn.execute("PRAGMA integrity_check").fetchone()[0]
            fk = conn.execute("PRAGMA foreign_key_check").fetchall()
        finally:
            conn.close()
        return {"ok": ok == "ok" and not fk, "integrity": ok, "foreign_key_violations": len(fk)}

    def _verify_path(self, path: str | Path, expected_digest: str) -> dict[str, Any]:
        p = Path(path)
        try:
            if not p.exists():
                return {"status": "missing", "observed_digest": None, "size": None, "mtime": None}
            if not p.is_file():
                return {
                    "status": "inaccessible",
                    "observed_digest": None,
                    "size": None,
                    "mtime": None,
                }
            st = p.stat()
            observed = _digest_file(p, _algorithm(expected_digest))
            status = "match" if observed == expected_digest else "modified"
            return {
                "status": status,
                "observed_digest": observed,
                "size": st.st_size,
                "mtime": st.st_mtime,
            }
        except (OSError, PermissionError):
            return {"status": "inaccessible", "observed_digest": None, "size": None, "mtime": None}

    def _insert_location_tx(
        self,
        conn: sqlite3.Connection,
        artifact_id: int,
        path: str,
        digest: str,
        *,
        kind: str = "copy",
        receipt_ref: str | None = None,
        moved_from: str | None = None,
        verify: bool = True,
    ) -> int:
        now = time.time()
        check = (
            self._verify_path(path, digest)
            if verify
            else {"status": "unverified", "observed_digest": None, "size": None, "mtime": None}
        )
        existing = conn.execute(
            "SELECT id FROM locations WHERE artifact_id=? AND path=?", (artifact_id, path)
        ).fetchone()
        if existing:
            conn.execute(
                "UPDATE locations SET status=?, observed_digest=?, size=?, mtime=?, last_checked_at=?, receipt_ref=COALESCE(?, receipt_ref), updated_at=? WHERE id=?",
                (
                    check["status"],
                    check["observed_digest"],
                    check["size"],
                    check["mtime"],
                    now if verify else None,
                    receipt_ref,
                    now,
                    existing["id"],
                ),
            )
            return int(existing["id"])
        cur = conn.execute(
            "INSERT INTO locations(artifact_id, path, kind, status, observed_digest, size, mtime, last_checked_at, receipt_ref, moved_from, created_at, updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
            (
                artifact_id,
                path,
                kind,
                check["status"],
                check["observed_digest"],
                check["size"],
                check["mtime"],
                now if verify else None,
                receipt_ref,
                moved_from,
                now,
                now,
            ),
        )
        return _insert_id(cur)

    def register_artifact(
        self,
        digest: str,
        *,
        size: int = 0,
        media_type: str = "",
        facts: Mapping[str, Any] | None = None,
        ecosystem: str = "",
        package_name: str | None = None,
        package_version: str | None = None,
        origin: str = "",
        resolved_revision: str = "",
        source_versions: Mapping[str, Any] | None = None,
        ruleset_version: str = "",
        policy_version: str = "",
        findings_summary: Mapping[str, Any] | None = None,
        findings: Iterable[Mapping[str, Any]] | None = None,
        current_action: str = "UNKNOWN",
        requested_action: str = "",
        next_review_at: float | None = None,
        dependencies: Iterable[Mapping[str, Any]] | None = None,
        receipt: Mapping[str, Any] | None = None,
        locations: Iterable[str | Mapping[str, Any]] | None = None,
        inspected_at: float | None = None,
    ) -> dict[str, Any]:
        now = time.time()
        facts_json = json.dumps(dict(facts or {}), sort_keys=True)
        summary_json = json.dumps(dict(findings_summary or {}), sort_keys=True)
        source_json = json.dumps(dict(source_versions or {}), sort_keys=True)
        with self._write_lock():
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE")
                blob_row = conn.execute(
                    "SELECT digest FROM blobs WHERE digest=?", (digest,)
                ).fetchone()
                if blob_row is None:
                    conn.execute(
                        "INSERT INTO blobs(digest, size, media_type, facts_json, created_at, updated_at) VALUES(?,?,?,?,?,?)",
                        (digest, int(size), media_type, facts_json, now, now),
                    )
                    blob_created = True
                else:
                    blob_created = False
                    # Shared fact set: one fact row per digest; fill if previously empty.
                    existing_facts = conn.execute(
                        "SELECT facts_json FROM blobs WHERE digest=?", (digest,)
                    ).fetchone()["facts_json"]
                    if facts and existing_facts in ("{}", ""):
                        conn.execute(
                            "UPDATE blobs SET facts_json=?, updated_at=? WHERE digest=?",
                            (facts_json, now, digest),
                        )
                art = conn.execute(
                    "SELECT id FROM artifact_versions WHERE digest=? AND ecosystem=? AND COALESCE(package_name,'')=? AND COALESCE(package_version,'')=? AND origin=?",
                    (digest, ecosystem, package_name or "", package_version or "", origin),
                ).fetchone()
                effective_action = current_action
                relaxation_attempt = False
                effective_summary = summary_json
                effective_source = source_json
                effective_ruleset = ruleset_version
                effective_policy = policy_version
                if art is None:
                    cur = conn.execute(
                        """INSERT INTO artifact_versions(digest, ecosystem, package_name, package_version, origin, resolved_revision, source_versions_json, ruleset_version, policy_version, inspected_at, findings_summary_json, current_action, requested_action, next_review_at, created_at, updated_at)
                        VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                        (
                            digest,
                            ecosystem,
                            package_name,
                            package_version,
                            origin,
                            resolved_revision,
                            source_json,
                            ruleset_version,
                            policy_version,
                            inspected_at or now,
                            summary_json,
                            current_action,
                            requested_action,
                            next_review_at,
                            now,
                            now,
                        ),
                    )
                    artifact_id = _insert_id(cur)
                    created = True
                else:
                    artifact_id = int(art["id"])
                    created = False
                    current_row = conn.execute(
                        "SELECT current_action, findings_summary_json, source_versions_json, policy_version, ruleset_version, requested_action, inspected_at, resolved_revision, next_review_at FROM artifact_versions WHERE id=?",
                        (artifact_id,),
                    ).fetchone()
                    prior_active = self._restrictions_tx(conn, artifact_id, active_only=True)
                    existing_effective = (
                        strongest_action(
                            [str(current_row["current_action"] or "UNKNOWN")]
                            + [str(r.get("action") or "REVIEW") for r in prior_active]
                        )
                        if current_row
                        else "UNKNOWN"
                    )
                    effective_action, relaxation_attempt = _merge_current_action(
                        existing_effective,
                        current_action,
                    )
                    effective_summary = summary_json
                    if relaxation_attempt or (
                        summary_json == "{}"
                        and current_row is not None
                        and current_row["findings_summary_json"] not in ("{}", "", None)
                    ):
                        effective_summary = (
                            current_row["findings_summary_json"] if current_row else summary_json
                        )
                    effective_source = source_json
                    if relaxation_attempt or (
                        source_json == "{}"
                        and current_row is not None
                        and current_row["source_versions_json"] not in ("{}", "", None)
                    ):
                        effective_source = (
                            current_row["source_versions_json"] if current_row else source_json
                        )
                    effective_ruleset = "" if relaxation_attempt else ruleset_version
                    effective_policy = "" if relaxation_attempt else policy_version
                    update_revision = "" if relaxation_attempt else resolved_revision
                    update_inspected = None if relaxation_attempt else inspected_at
                    update_requested = "" if relaxation_attempt else requested_action
                    update_next_review = None if relaxation_attempt else next_review_at
                    conn.execute(
                        """UPDATE artifact_versions SET restriction_version=restriction_version+1, resolved_revision=CASE WHEN ?!='' THEN ? ELSE resolved_revision END,
                        source_versions_json=?, ruleset_version=CASE WHEN ?!='' THEN ? ELSE ruleset_version END,
                        policy_version=CASE WHEN ?!='' THEN ? ELSE policy_version END,
                        inspected_at=COALESCE(?, inspected_at), findings_summary_json=?, current_action=?,
                        requested_action=CASE WHEN ?!='' THEN ? ELSE requested_action END,
                        next_review_at=COALESCE(?, next_review_at), updated_at=? WHERE id=?""",
                        (
                            update_revision,
                            update_revision,
                            effective_source,
                            effective_ruleset,
                            effective_ruleset,
                            effective_policy,
                            effective_policy,
                            update_inspected,
                            effective_summary,
                            effective_action,
                            update_requested,
                            update_requested,
                            update_next_review,
                            now,
                            artifact_id,
                        ),
                    )
                active_now = self._restrictions_tx(conn, artifact_id, active_only=True)
                incoming_action = str(current_action or "").upper()
                registration_applies = incoming_action in _RESTRICTED_ACTIONS
                if registration_applies:
                    # Each action has its own evidence lifetime. Keep legacy keys stable.
                    registrations = [r for r in active_now if r["source_type"] == "registration"]
                    scope = requested_action or "execute"
                    prior = next(
                        (r for r in registrations if (r["requested_action"] or "execute") == scope),
                        None,
                    )
                    stronger = any(
                        action_rank(r["action"]) > action_rank(incoming_action)
                        for r in registrations
                    )
                    if not stronger or prior is not None:
                        key = prior["restriction_key"] if prior else f"registration:{scope}"
                        evidence_at = float(inspected_at) if inspected_at is not None else now
                        if prior and action_rank(prior["action"]) > action_rank(incoming_action):
                            # A weaker report cannot refresh or replace stronger evidence.
                            incoming_action = prior["action"]
                            evidence_at = prior["evidence_at"]
                        desired = [r for r in active_now if r["restriction_key"] != key]
                        desired.append(
                            {
                                "restriction_key": key,
                                "code": "restriction_unresolved",
                                "action": incoming_action,
                                "reason": f"registration action {incoming_action}",
                                "source_type": "registration",
                                "source_id": digest,
                                "requested_action": scope,
                                "causal_evidence": digest,
                                "resolution_requirement": "explicit validated reassessment required",
                                "created_at": evidence_at,
                                "evidence_at": evidence_at,
                            }
                        )
                        effective_action = self._sync_restrictions_tx(
                            conn, artifact_id, desired, observed_at=now
                        )
                elif not created and active_now:
                    invariant_action = strongest_action(
                        [str(r.get("action") or "REVIEW") for r in active_now]
                    )
                    if action_rank(invariant_action) > action_rank(effective_action):
                        effective_action = invariant_action
                        conn.execute(
                            "UPDATE artifact_versions SET restriction_version=restriction_version+1, current_action=?, updated_at=? WHERE id=?",
                            (effective_action, now, artifact_id),
                        )
                for dep in dependencies or []:
                    conn.execute(
                        "INSERT INTO dependencies(artifact_id, name, ecosystem, constraint_expr, kind, digest) VALUES(?,?,?,?,?,?)",
                        (
                            artifact_id,
                            str(dep.get("name") or ""),
                            str(dep.get("ecosystem") or ""),
                            str(dep.get("constraint") or ""),
                            str(dep.get("kind") or ""),
                            dep.get("digest"),
                        ),
                    )
                if not (not created and relaxation_attempt):
                    for f in findings or []:
                        conn.execute(
                            "INSERT INTO findings(artifact_id, rule_id, rule_family, severity, count) VALUES(?,?,?,?,?)",
                            (
                                artifact_id,
                                str(f.get("rule_id") or f.get("rule") or ""),
                                str(f.get("rule_family") or f.get("family") or ""),
                                str(f.get("severity") or ""),
                                int(f.get("count") or 1),
                            ),
                        )
                if not (not created and relaxation_attempt):
                    conn.execute(
                        "INSERT INTO inspections(artifact_id, inspected_at, source_versions_json, ruleset_version, policy_version, findings_summary_json, action, result, depth, report_fingerprint) VALUES(?,?,?,?,?,?,?,?,?,?)",
                        (
                            artifact_id,
                            inspected_at or now,
                            effective_source,
                            effective_ruleset or ruleset_version,
                            effective_policy or policy_version,
                            effective_summary,
                            requested_action or effective_action,
                            str((findings_summary or {}).get("result") or ""),
                            str((findings_summary or {}).get("inspection_depth") or "static"),
                            str((findings_summary or {}).get("report_fingerprint") or ""),
                        ),
                    )
                if receipt:
                    conn.execute(
                        "INSERT INTO receipts(artifact_id, digest, receipt_sha256, bundle_sha256, signer_reference, issued_at, expires_at, status, json) VALUES(?,?,?,?,?,?,?,?,?)",
                        (
                            artifact_id,
                            str(receipt.get("digest") or digest),
                            str(receipt.get("receipt_sha256") or ""),
                            str(receipt.get("bundle_sha256") or ""),
                            str(receipt.get("signer_reference") or ""),
                            str(receipt.get("issued_at") or ""),
                            str(receipt.get("expires_at") or ""),
                            str(receipt.get("status") or "recorded"),
                            json.dumps(dict(receipt.get("json") or receipt), sort_keys=True),
                        ),
                    )
                loc_ids = []
                for loc in locations or []:
                    if isinstance(loc, Mapping):
                        path = str(loc.get("path") or "")
                        kind = str(loc.get("kind") or "copy")
                        receipt_ref = loc.get("receipt_ref")
                        verify = bool(loc.get("verify", True))
                    else:
                        path, kind, receipt_ref, verify = str(loc), "copy", None, True
                    if not path:
                        continue
                    loc_ids.append(
                        self._insert_location_tx(
                            conn,
                            artifact_id,
                            path,
                            digest,
                            kind=kind,
                            receipt_ref=receipt_ref,
                            verify=verify,
                        )
                    )
                conn.execute("COMMIT")
                rows = [
                    dict(conn.execute("SELECT * FROM locations WHERE id=?", (lid,)).fetchone())
                    for lid in loc_ids
                ]
            except Exception:
                try:
                    conn.execute("ROLLBACK")
                except sqlite3.Error:
                    pass
                raise
            finally:
                conn.close()
                self._ensure_private_files()
        return {
            "artifact_id": artifact_id,
            "created": created,
            "blob_created": blob_created,
            "digest": digest,
            "locations": rows,
        }

    def register_verified_acquisition(
        self,
        manifest: Any,
        result: Any,
        store: Any,
        *,
        locations: Iterable[str] | None = None,
        **kwargs: Any,
    ) -> dict[str, Any]:
        """Register a verified acquisition: one artifact version per manifest, with per-component digests and locations."""
        blobs = list(getattr(result, "blobs", None) or [])
        if not blobs:
            raise InventoryError("no_digest", "verified result has no digest to register")
        component_rows: list[dict[str, Any]] = []
        manifest_entries = {
            getattr(e, "path", ""): e for e in getattr(manifest, "entries", None) or []
        }
        for b in blobs:
            d = str(b.get("digest") or "")
            if not d:
                continue
            rel = str(b.get("path_in_manifest") or b.get("path") or "")
            entry = manifest_entries.get(rel)
            loc_path = ""
            status = "unverified"
            if store is not None:
                try:
                    blob_path = store.blob_path(d)
                    loc_path = str(blob_path)
                    status = "match" if store.verify_blob(d).verified else "modified"
                except Exception:
                    status = "inaccessible"
            component_rows.append(
                {
                    "path": rel,
                    "role": str(
                        getattr(entry, "role", "") if entry is not None else b.get("role") or ""
                    ),
                    "digest": d,
                    "size": int(b.get("size") or 0),
                    "location_path": loc_path,
                    "status": status,
                    "facts": {"verified": bool(b.get("verified"))},
                }
            )
        if not component_rows:
            raise InventoryError("no_digest", "verified result has no component digests")
        manifest_digest = ""
        if hasattr(manifest, "digest"):
            try:
                manifest_digest = str(manifest.digest())
            except Exception:
                manifest_digest = ""
        multi = len(component_rows) > 1
        artifact_digest = (
            manifest_digest if (multi and manifest_digest) else component_rows[0]["digest"]
        )
        locs = list(locations or [])
        if not multi:
            for c in component_rows:
                if c["location_path"]:
                    locs.append(c["location_path"])
        facts = {
            "manifest_digest": manifest_digest,
            "resolved_revision": getattr(manifest, "resolved_revision", ""),
            "entries": [getattr(e, "path", "") for e in getattr(manifest, "entries", None) or []],
            "components": [
                {"path": c["path"], "digest": c["digest"], "role": c["role"], "size": c["size"]}
                for c in component_rows
            ],
        }
        registered = self.register_artifact(
            artifact_digest,
            size=sum(c["size"] for c in component_rows),
            facts=facts,
            ecosystem=str(getattr(manifest, "resolver", "") or ""),
            package_name=str(getattr(manifest, "target_id", "") or ""),
            package_version=str(getattr(manifest, "requested_ref", "") or ""),
            origin=str(getattr(manifest, "origin", "") or ""),
            resolved_revision=str(getattr(manifest, "resolved_revision", "") or ""),
            locations=locs,
            **kwargs,
        )
        artifact_id = int(registered["artifact_id"])
        with self._write_lock():
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE")
                conn.execute("DELETE FROM components WHERE artifact_id=?", (artifact_id,))
                for c in component_rows:
                    conn.execute(
                        "INSERT OR REPLACE INTO components(artifact_id, path, role, digest, size, location_path, status, facts_json) VALUES(?,?,?,?,?,?,?,?)",
                        (
                            artifact_id,
                            c["path"],
                            c["role"],
                            c["digest"],
                            c["size"],
                            c["location_path"],
                            c["status"],
                            json.dumps(c["facts"], sort_keys=True),
                        ),
                    )
                    if multi and c["digest"]:
                        blob_row = conn.execute(
                            "SELECT digest FROM blobs WHERE digest=?", (c["digest"],)
                        ).fetchone()
                        if blob_row is None:
                            now = time.time()
                            conn.execute(
                                "INSERT INTO blobs(digest, size, media_type, facts_json, created_at, updated_at) VALUES(?,?,?,?,?,?)",
                                (
                                    c["digest"],
                                    c["size"],
                                    "",
                                    json.dumps({"component": c["path"]}, sort_keys=True),
                                    now,
                                    now,
                                ),
                            )
                conn.execute("COMMIT")
            except Exception:
                try:
                    conn.execute("ROLLBACK")
                except sqlite3.Error:
                    pass
                raise
            finally:
                conn.close()
        registered["components"] = component_rows
        registered["manifest_digest"] = manifest_digest
        return registered

    def add_location(
        self,
        artifact_id: int,
        path: str | Path,
        *,
        kind: str = "copy",
        receipt_ref: str | None = None,
        moved_from: str | None = None,
        verify: bool = True,
    ) -> dict[str, Any]:
        with self._write_lock():
            conn = self._connect()
            try:
                art = conn.execute(
                    "SELECT digest FROM artifact_versions WHERE id=?", (artifact_id,)
                ).fetchone()
                if art is None:
                    raise InventoryError("not_found", f"artifact {artifact_id} not found")
                conn.execute("BEGIN IMMEDIATE")
                loc_id = self._insert_location_tx(
                    conn,
                    artifact_id,
                    str(path),
                    art["digest"],
                    kind=kind,
                    receipt_ref=receipt_ref,
                    moved_from=moved_from,
                    verify=verify,
                )
                conn.execute("COMMIT")
                return dict(
                    conn.execute("SELECT * FROM locations WHERE id=?", (loc_id,)).fetchone()
                )
            except Exception:
                try:
                    conn.execute("ROLLBACK")
                except sqlite3.Error:
                    pass
                raise
            finally:
                conn.close()

    def verify_location(self, location_id: int) -> dict[str, Any]:
        with self._write_lock():
            conn = self._connect()
            try:
                row = conn.execute(
                    "SELECT l.*, a.digest AS digest FROM locations l JOIN artifact_versions a ON a.id=l.artifact_id WHERE l.id=?",
                    (location_id,),
                ).fetchone()
                if row is None:
                    raise InventoryError("not_found", f"location {location_id} not found")
                check = self._verify_path(row["path"], row["digest"])
                now = time.time()
                conn.execute("BEGIN IMMEDIATE")
                conn.execute(
                    "UPDATE locations SET status=?, observed_digest=?, size=?, mtime=?, last_checked_at=?, updated_at=? WHERE id=?",
                    (
                        check["status"],
                        check["observed_digest"],
                        check["size"],
                        check["mtime"],
                        now,
                        now,
                        location_id,
                    ),
                )
                conn.execute("COMMIT")
                out = dict(
                    conn.execute("SELECT * FROM locations WHERE id=?", (location_id,)).fetchone()
                )
                out["artifact_digest"] = row["digest"]
                return out
            finally:
                conn.close()
                self._ensure_private_files()

    def check_components(self, artifact_id: int | None = None) -> dict[str, Any]:
        """Rehash every registered component location against its own digest and update status."""
        with self._write_lock():
            conn = self._connect()
            try:
                if artifact_id is None:
                    rows = conn.execute("SELECT * FROM components ORDER BY id").fetchall()
                else:
                    rows = conn.execute(
                        "SELECT * FROM components WHERE artifact_id=? ORDER BY id", (artifact_id,)
                    ).fetchall()
                results: list[dict[str, Any]] = []
                updates: list[tuple[str, int]] = []
                for row in rows:
                    rec = dict(row)
                    path = rec.get("location_path") or ""
                    if path:
                        check = self._verify_path(path, str(rec.get("digest") or ""))
                        rec["status"] = check["status"]
                        rec["observed_digest"] = check["observed_digest"]
                        rec["size_observed"] = check["size"]
                        updates.append((rec["status"], int(rec["id"])))
                    else:
                        rec["status"] = "inaccessible"
                        rec["observed_digest"] = None
                        rec["size_observed"] = None
                        updates.append(("inaccessible", int(rec["id"])))
                    results.append(rec)
                if updates:
                    conn.execute("BEGIN IMMEDIATE")
                    try:
                        for status, cid in updates:
                            conn.execute("UPDATE components SET status=? WHERE id=?", (status, cid))
                        conn.execute("COMMIT")
                    except Exception:
                        try:
                            conn.execute("ROLLBACK")
                        except sqlite3.Error:
                            pass
                        raise
                counts: dict[str, int] = {}
                for r in results:
                    counts[r["status"]] = counts.get(r["status"], 0) + 1
                return {"components": results, "counts": counts, "total": len(results)}
            finally:
                conn.close()
                self._ensure_private_files()

    def check_locations(self, artifact_id: int | None = None) -> dict[str, Any]:
        conn = self._connect()
        try:
            if artifact_id is None:
                rows = conn.execute(
                    "SELECT l.id, l.path, a.digest FROM locations l JOIN artifact_versions a ON a.id=l.artifact_id"
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT l.id, l.path, a.digest FROM locations l JOIN artifact_versions a ON a.id=l.artifact_id WHERE l.artifact_id=?",
                    (artifact_id,),
                ).fetchall()
        finally:
            conn.close()
        results = [self.verify_location(int(r["id"])) for r in rows]
        counts: dict[str, int] = {}
        for r in results:
            counts[r["status"]] = counts.get(r["status"], 0) + 1
        component_check = self.check_components(artifact_id)
        combined_counts = dict(counts)
        for k, v in component_check["counts"].items():
            combined_counts[k] = combined_counts.get(k, 0) + v
        return {
            "locations": results,
            "counts": combined_counts,
            "location_counts": counts,
            "components": component_check["components"],
            "component_counts": component_check["counts"],
            "total": len(results) + len(component_check["components"]),
        }

    def move_location(self, location_id: int, new_path: str | Path) -> dict[str, Any]:
        new_path = str(new_path)
        with self._write_lock():
            conn = self._connect()
            try:
                row = conn.execute(
                    "SELECT l.*, a.digest AS digest FROM locations l JOIN artifact_versions a ON a.id=l.artifact_id WHERE l.id=?",
                    (location_id,),
                ).fetchone()
                if row is None:
                    raise InventoryError("not_found", f"location {location_id} not found")
                check = self._verify_path(new_path, row["digest"])
                if check["status"] != "match":
                    raise InventoryError(
                        "digest_mismatch",
                        f"new path {new_path!r} does not match digest ({check['status']})",
                    )
                dup = conn.execute(
                    "SELECT id FROM locations WHERE artifact_id=? AND path=? AND id!=?",
                    (row["artifact_id"], new_path, location_id),
                ).fetchone()
                if dup is not None:
                    raise InventoryError(
                        "duplicate_location",
                        f"path {new_path!r} already recorded for this artifact",
                    )
                now = time.time()
                conn.execute("BEGIN IMMEDIATE")
                conn.execute(
                    "UPDATE locations SET path=?, moved_from=?, status='match', observed_digest=?, size=?, mtime=?, last_checked_at=?, updated_at=? WHERE id=?",
                    (
                        new_path,
                        row["path"],
                        check["observed_digest"],
                        check["size"],
                        check["mtime"],
                        now,
                        now,
                        location_id,
                    ),
                )
                conn.execute(
                    "INSERT INTO location_history(location_id, old_path, new_path, moved_at) VALUES(?,?,?,?)",
                    (location_id, row["path"], new_path, now),
                )
                conn.execute("COMMIT")
                return dict(
                    conn.execute("SELECT * FROM locations WHERE id=?", (location_id,)).fetchone()
                )
            except Exception:
                try:
                    conn.execute("ROLLBACK")
                except sqlite3.Error:
                    pass
                raise
            finally:
                conn.close()

    def import_file(
        self,
        path: str | Path,
        *,
        digest: str | None = None,
        ecosystem: str = "file",
        package_name: str | None = None,
        package_version: str | None = None,
        origin: str = "",
        resolved_revision: str = "",
        current_action: str = "UNKNOWN",
        facts: Mapping[str, Any] | None = None,
        source_versions: Mapping[str, Any] | None = None,
        ruleset_version: str = "",
        policy_version: str = "",
        findings_summary: Mapping[str, Any] | None = None,
        findings: Iterable[Mapping[str, Any]] | None = None,
        dependencies: Iterable[Mapping[str, Any]] | None = None,
        receipt: Mapping[str, Any] | None = None,
        next_review_at: float | None = None,
    ) -> dict[str, Any]:
        p = Path(path)
        if not p.is_file():
            raise InventoryError("missing_file", f"cannot import missing or non-file path {path!r}")
        algo = _algorithm(digest) if digest else "sha256"
        observed = _digest_file(p, algo)
        if digest and observed != digest:
            raise InventoryError(
                "digest_mismatch",
                f"imported file digest {observed} does not match supplied {digest}",
            )
        st = p.stat()
        return self.register_artifact(
            observed,
            size=st.st_size,
            facts=facts or {},
            ecosystem=ecosystem,
            package_name=package_name or p.name,
            package_version=package_version,
            origin=origin or str(p.parent),
            resolved_revision=resolved_revision,
            source_versions=source_versions,
            ruleset_version=ruleset_version,
            policy_version=policy_version,
            findings_summary=findings_summary,
            findings=findings,
            current_action=current_action,
            next_review_at=next_review_at,
            dependencies=dependencies,
            receipt=receipt,
            locations=[{"path": str(p), "kind": "imported"}],
        )

    def _artifact_dict(
        self, conn: sqlite3.Connection, row: sqlite3.Row, *, include_details: bool = False
    ) -> dict[str, Any]:
        locs = [
            dict(r)
            for r in conn.execute(
                "SELECT * FROM locations WHERE artifact_id=? ORDER BY id", (row["id"],)
            ).fetchall()
        ]
        comps = [
            dict(r)
            for r in conn.execute(
                "SELECT * FROM components WHERE artifact_id=? ORDER BY id", (row["id"],)
            ).fetchall()
        ]
        status_counts: dict[str, int] = {}
        for loc in locs:
            status_counts[loc["status"]] = status_counts.get(loc["status"], 0) + 1
        comp_status_counts: dict[str, int] = {}
        for comp in comps:
            comp_status_counts[comp["status"]] = comp_status_counts.get(comp["status"], 0) + 1
        out: dict[str, Any] = {
            "id": row["id"],
            "digest": row["digest"],
            "ecosystem": row["ecosystem"],
            "package_name": row["package_name"],
            "package_version": row["package_version"],
            "origin": row["origin"],
            "resolved_revision": row["resolved_revision"],
            "source_versions": json.loads(row["source_versions_json"] or "{}"),
            "ruleset_version": row["ruleset_version"],
            "policy_version": row["policy_version"],
            "inspected_at": row["inspected_at"],
            "findings_summary": json.loads(row["findings_summary_json"] or "{}"),
            "current_action": row["current_action"],
            "requested_action": row["requested_action"] if "requested_action" in row.keys() else "",
            "next_review_at": row["next_review_at"],
            "locations": locs
            if include_details
            else [
                {"id": loc["id"], "path": loc["path"], "status": loc["status"], "kind": loc["kind"]}
                for loc in locs
            ],
            "location_status_counts": status_counts,
            "component_status_counts": comp_status_counts,
            "components": comps
            if include_details
            else [
                {
                    "id": c["id"],
                    "path": c["path"],
                    "role": c["role"],
                    "digest": c["digest"],
                    "status": c["status"],
                }
                for c in comps
            ],
            "missing_files": any(
                loc["status"] in ("missing", "modified", "inaccessible") for loc in locs
            )
            or any(c["status"] in ("missing", "modified", "inaccessible") for c in comps),
            "location_count": len(locs),
            "component_count": len(comps),
        }
        if include_details:
            blob = conn.execute("SELECT * FROM blobs WHERE digest=?", (row["digest"],)).fetchone()
            out["blob"] = dict(blob) if blob else None
            if blob:
                out["blob"]["facts"] = json.loads(blob["facts_json"] or "{}")
            out["components"] = [
                dict(r)
                for r in conn.execute(
                    "SELECT * FROM components WHERE artifact_id=? ORDER BY id", (row["id"],)
                ).fetchall()
            ]
            out["dependencies"] = [
                dict(r)
                for r in conn.execute(
                    "SELECT * FROM dependencies WHERE artifact_id=? ORDER BY id", (row["id"],)
                ).fetchall()
            ]
            out["receipts"] = [
                dict(r)
                for r in conn.execute(
                    "SELECT * FROM receipts WHERE artifact_id=? ORDER BY id", (row["id"],)
                ).fetchall()
            ]
            out["inspections"] = [
                dict(r)
                for r in conn.execute(
                    "SELECT * FROM inspections WHERE artifact_id=? ORDER BY id", (row["id"],)
                ).fetchall()
            ]
            out["findings"] = [
                dict(r)
                for r in conn.execute(
                    "SELECT * FROM findings WHERE artifact_id=? ORDER BY id", (row["id"],)
                ).fetchall()
            ]
            out["reassessments"] = [
                dict(r)
                for r in conn.execute(
                    "SELECT * FROM reassessments WHERE artifact_id=? ORDER BY id", (row["id"],)
                ).fetchall()
            ]
            out["location_history"] = [
                dict(r)
                for r in conn.execute(
                    "SELECT h.* FROM location_history h JOIN locations l ON l.id=h.location_id WHERE l.artifact_id=? ORDER BY h.id",
                    (row["id"],),
                ).fetchall()
            ]
        return out

    def _restriction_dict(self, row: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": str(row["restriction_key"]),
            "restriction_key": str(row["restriction_key"]),
            "db_id": int(row["id"]),
            "evidence_at": float(row["evidence_at"] or row["created_at"]),
            "artifact_id": int(row["artifact_id"]),
            "source_type": str(row["source_type"] or ""),
            "source_id": str(row["source_id"] or ""),
            "code": str(row["code"] or ""),
            "action": str(row["action"] or "REVIEW"),
            "reason": str(row["reason"] or ""),
            "requested_action": str(row["requested_action"] or ""),
            "severity": int(row["severity"] or action_rank(row["action"] or "REVIEW")),
            "causal_evidence": str(row["causal_evidence"] or ""),
            "resolution_requirement": str(row["resolution_requirement"] or ""),
            "status": str(row["status"] or "active"),
            "created_at": float(row["created_at"] or 0.0),
            "last_observed_at": float(row["last_observed_at"] or 0.0),
            "resolved_at": float(row["resolved_at"]) if row["resolved_at"] is not None else None,
            "resolution_evidence": json.loads(row["resolution_evidence_json"] or "{}"),
        }

    def _restrictions_tx(
        self, conn: sqlite3.Connection, artifact_id: int, *, active_only: bool = False
    ) -> list[dict[str, Any]]:
        sql = "SELECT * FROM restrictions WHERE artifact_id=?"
        if active_only:
            sql += " AND status='active'"
        sql += " ORDER BY id"
        return [self._restriction_dict(row) for row in conn.execute(sql, (artifact_id,)).fetchall()]

    def _sync_restrictions_tx(
        self,
        conn: sqlite3.Connection,
        artifact_id: int,
        active_restrictions: Iterable[Mapping[str, Any]],
        *,
        observed_at: float,
        resolution_evidence: Mapping[str, Any] | None = None,
    ) -> str:
        desired: dict[str, Mapping[str, Any]] = {}
        for raw in active_restrictions or ():
            if not isinstance(raw, Mapping):
                continue
            key = str(
                raw.get("restriction_key") or raw.get("id") or raw.get("code") or "restriction"
            )
            desired[key] = raw
        existing_rows = conn.execute(
            "SELECT * FROM restrictions WHERE artifact_id=? ORDER BY id", (artifact_id,)
        ).fetchall()
        existing = {str(row["restriction_key"]): row for row in existing_rows}
        resolution_json = json.dumps(dict(resolution_evidence or {}), sort_keys=True)
        for key, raw in desired.items():
            action = str(raw.get("action") or "REVIEW").upper()
            if action not in _ACTION_RANK:
                action = "REVIEW"
            code = str(raw.get("code") or key)
            source_type = str(
                raw.get("source_type")
                or ("advisory" if code.startswith("advisory:") else "reassessment")
            )
            source_id = str(
                raw.get("source_id")
                or (code.split(":", 1)[1] if code.startswith("advisory:") else code)
            )
            causal = str(raw.get("causal_evidence") or source_id)
            requirement = str(raw.get("resolution_requirement") or "")
            requested_action = str(raw.get("requested_action") or "")
            reason = str(raw.get("reason") or code)
            severity = int(
                raw["severity"] if isinstance(raw.get("severity"), int) else action_rank(action)
            )
            created_at = float(raw.get("created_at") or observed_at)
            evidence_at = float(raw.get("evidence_at") or created_at)
            prior = existing.get(key)
            if prior is None:
                conn.execute(
                    """INSERT INTO restrictions(restriction_key, artifact_id, source_type, source_id, code, action, reason, requested_action, severity, causal_evidence, resolution_requirement, status, created_at, last_observed_at, resolved_at, resolution_evidence_json, evidence_at)
                    VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                    (
                        key,
                        artifact_id,
                        source_type,
                        source_id,
                        code,
                        action,
                        reason,
                        requested_action,
                        severity,
                        causal,
                        requirement,
                        "active",
                        created_at,
                        observed_at,
                        None,
                        "{}",
                        evidence_at,
                    ),
                )
            else:
                prior_action = str(prior["action"] or "REVIEW").upper()
                if str(prior["status"] or "") != "active":
                    created_at = float(raw.get("created_at") or observed_at)
                elif prior_action != action:
                    created_at = float(raw.get("created_at") or observed_at)
                else:
                    created_at = float(prior["created_at"] or created_at)
                if prior["status"] == "active":
                    evidence_at = max(
                        evidence_at, float(prior["evidence_at"] or prior["created_at"])
                    )
                keep_requested = requested_action or str(prior["requested_action"] or "")
                conn.execute(
                    """UPDATE restrictions SET source_type=?, source_id=?, code=?, action=?, reason=?, requested_action=?, severity=?, causal_evidence=?, resolution_requirement=?, status='active', created_at=?, last_observed_at=?, resolved_at=NULL, resolution_evidence_json='{}', evidence_at=? WHERE id=?""",
                    (
                        source_type,
                        source_id,
                        code,
                        action,
                        reason,
                        keep_requested,
                        severity,
                        causal,
                        requirement,
                        created_at,
                        observed_at,
                        evidence_at,
                        int(prior["id"]),
                    ),
                )
        for key, prior in existing.items():
            if key in desired:
                continue
            if str(prior["status"] or "") == "active":
                conn.execute(
                    "UPDATE restrictions SET status='resolved', resolved_at=?, last_observed_at=?, resolution_evidence_json=? WHERE id=?",
                    (observed_at, observed_at, resolution_json, int(prior["id"])),
                )
        effective = (
            strongest_action(str(raw.get("action") or "REVIEW").upper() for raw in desired.values())
            if desired
            else "ALLOW"
        )
        if effective not in _ACTION_RANK:
            effective = "REVIEW"
        conn.execute(
            "UPDATE artifact_versions SET restriction_version=restriction_version+1, current_action=?, updated_at=? WHERE id=?",
            (effective, observed_at, artifact_id),
        )
        return effective

    def reassessment_snapshot(
        self, artifact_id: int
    ) -> tuple[dict[str, Any], list[dict[str, Any]], int]:
        """Read the decision inputs and their concurrency token in one SQLite snapshot."""
        conn = self._connect()
        try:
            conn.execute("BEGIN")
            row = conn.execute(
                "SELECT * FROM artifact_versions WHERE id=?", (artifact_id,)
            ).fetchone()
            if row is None:
                raise InventoryError("not_found", f"artifact {artifact_id} not found")
            return (
                self._artifact_dict(conn, row, include_details=True),
                self._restrictions_tx(conn, artifact_id, active_only=True),
                row["restriction_version"],
            )
        finally:
            conn.close()

    def active_restrictions(self, artifact_id: int) -> list[dict[str, Any]]:
        conn = self._connect()
        try:
            return self._restrictions_tx(conn, int(artifact_id), active_only=True)
        finally:
            conn.close()

    def sync_restrictions(
        self,
        artifact_id: int,
        active_restrictions: Iterable[Mapping[str, Any]],
        *,
        observed_at: float | None = None,
        resolution_evidence: Mapping[str, Any] | None = None,
        expected_version: int | None = None,
    ) -> dict[str, Any]:
        now = time.time() if observed_at is None else float(observed_at)
        with self._write_lock():
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE")
                art = conn.execute(
                    "SELECT id, restriction_version FROM artifact_versions WHERE id=?",
                    (int(artifact_id),),
                ).fetchone()
                if art is None:
                    raise InventoryError("not_found", f"artifact {artifact_id} not found")
                if expected_version is not None and art["restriction_version"] != expected_version:
                    conn.execute("ROLLBACK")
                    return {"conflict": True, "inserted": False, "artifact_id": artifact_id}
                effective = self._sync_restrictions_tx(
                    conn,
                    int(artifact_id),
                    active_restrictions,
                    observed_at=now,
                    resolution_evidence=resolution_evidence,
                )
                conn.execute("COMMIT")
                return {
                    "artifact_id": int(artifact_id),
                    "current_action": effective,
                    "restrictions": self._restrictions_tx(conn, int(artifact_id), active_only=True),
                }
            except Exception:
                try:
                    conn.execute("ROLLBACK")
                except sqlite3.Error:
                    pass
                raise
            finally:
                conn.close()

    def artifacts_for_digest(self, digest: str) -> list[dict[str, Any]]:
        """Return artifact versions whose manifest or any registered component matches digest."""
        conn = self._connect()
        try:
            ids = [
                r["id"]
                for r in conn.execute(
                    "SELECT id FROM artifact_versions WHERE digest=? ORDER BY id", (digest,)
                ).fetchall()
            ]
            ids += [
                r["artifact_id"]
                for r in conn.execute(
                    "SELECT DISTINCT artifact_id FROM components WHERE digest=? ORDER BY artifact_id",
                    (digest,),
                ).fetchall()
            ]
            seen = []
            for aid in ids:
                if aid not in seen:
                    seen.append(aid)
            rows = [
                conn.execute("SELECT * FROM artifact_versions WHERE id=?", (aid,)).fetchone()
                for aid in seen
            ]
            return [self._artifact_dict(conn, r) for r in rows if r is not None]
        finally:
            conn.close()

    def status_rows(self) -> list[dict[str, Any]]:
        """One consistent inventory view with no file paths, source URLs or raw findings."""
        conn = self._connect()
        try:
            conn.execute("BEGIN")
            records = {
                row["id"]: dict(row, states=set(), codes=set())
                for row in conn.execute(
                    """SELECT id, digest, ecosystem, package_name, package_version, current_action,
                   requested_action, next_review_at FROM artifact_versions ORDER BY id"""
                )
            }
            for row in conn.execute(
                """SELECT artifact_id, status FROM locations
                   UNION ALL SELECT artifact_id, status FROM components"""
            ):
                records[row["artifact_id"]]["states"].add(row["status"])
            for row in conn.execute(
                "SELECT artifact_id,code FROM restrictions WHERE status='active'"
            ):
                records[row["artifact_id"]]["codes"].add(row["code"] or "restriction_unresolved")
            return list(records.values())
        finally:
            conn.close()

    def dependency_edges(self) -> list[dict[str, Any]]:
        """Registered dependency edges without local file paths."""
        conn = self._connect()
        try:
            rows = conn.execute(
                """SELECT d.id, d.artifact_id, d.name, d.ecosystem, d.constraint_expr, d.kind,
                          d.digest AS dependency_digest, a.digest AS parent_digest,
                          a.package_name, a.package_version
                   FROM dependencies d JOIN artifact_versions a ON a.id = d.artifact_id
                   ORDER BY d.artifact_id, d.id"""
            ).fetchall()
        finally:
            conn.close()
        return [dict(r) for r in rows]

    def dependency_monitor(self) -> dict[str, Any]:
        """Stable digest and summary of registered dependency edges for change monitoring."""
        edges = self.dependency_edges()
        canonical = json.dumps(edges, sort_keys=True, separators=(",", ":"))
        ecosystems: dict[str, int] = {}
        for edge in edges:
            key = str(edge.get("ecosystem") or "unknown")
            ecosystems[key] = ecosystems.get(key, 0) + 1
        return {
            "schema": "repobeagle-dependency-monitor",
            "schema_version": 1,
            "digest": "sha256:" + hashlib.sha256(canonical.encode("utf-8")).hexdigest(),
            "count": len(edges),
            "ecosystems": dict(sorted(ecosystems.items())),
            "edges": edges[:500],
            "truncated": len(edges) > 500,
        }

    def history(
        self,
        *,
        limit: int = 100,
        since: float | None = None,
        artifact_id: int | None = None,
    ) -> list[dict[str, Any]]:
        """Local timeline of reassessments, jobs and location moves (newest first)."""
        limit = max(1, min(int(limit), 1000))
        conn = self._connect()
        events: list[dict[str, Any]] = []
        try:
            clauses = []
            params: list[Any] = []
            if artifact_id is not None:
                clauses.append("r.artifact_id=?")
                params.append(int(artifact_id))
            if since is not None:
                clauses.append("r.assessed_at>=?")
                params.append(float(since))
            where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
            rows = conn.execute(
                """SELECT r.*, a.digest AS artifact_digest, a.package_name, a.package_version
                   FROM reassessments r JOIN artifact_versions a ON a.id = r.artifact_id"""
                + where
                + " ORDER BY r.id",
                params,
            ).fetchall()
            for row in rows:
                try:
                    details = json.loads(row["details_json"] or "{}")
                except ValueError:
                    details = {}
                events.append(
                    {
                        "kind": "reassessment",
                        "id": row["id"],
                        "at": row["assessed_at"],
                        "artifact_id": row["artifact_id"],
                        "digest": row["artifact_digest"],
                        "package_name": row["package_name"],
                        "package_version": row["package_version"],
                        "old_action": row["old_action"],
                        "new_action": row["new_action"],
                        "reason": row["reason"],
                        "reason_codes": details.get("reason_codes") or [],
                        "remediation": details.get("remediation") or "",
                        "policy_version": row["policy_version"],
                        "ruleset_version": row["ruleset_version"],
                        "snapshot_id": row["snapshot_id"],
                        "alert_key": row["alert_key"],
                    }
                )
            jclauses = []
            jparams: list[Any] = []
            if artifact_id is not None:
                jclauses.append("j.artifact_id=?")
                jparams.append(int(artifact_id))
            if since is not None:
                jclauses.append("COALESCE(j.finished_at, j.started_at)>=?")
                jparams.append(float(since))
            jwhere = (" WHERE " + " AND ".join(jclauses)) if jclauses else ""
            for row in conn.execute(
                "SELECT j.* FROM jobs j" + jwhere + " ORDER BY j.id", jparams
            ).fetchall():
                try:
                    details = json.loads(row["details_json"] or "{}")
                except ValueError:
                    details = {}
                events.append(
                    {
                        "kind": "job",
                        "id": row["id"],
                        "at": row["finished_at"]
                        if row["finished_at"] is not None
                        else row["started_at"],
                        "artifact_id": row["artifact_id"],
                        "job_kind": row["kind"],
                        "status": row["status"],
                        "details": details,
                    }
                )
            lclauses = []
            lparams: list[Any] = []
            if artifact_id is not None:
                lclauses.append("l.artifact_id=?")
                lparams.append(int(artifact_id))
            if since is not None:
                lclauses.append("h.moved_at>=?")
                lparams.append(float(since))
            lwhere = (" WHERE " + " AND ".join(lclauses)) if lclauses else ""
            for row in conn.execute(
                """SELECT h.id, l.artifact_id, h.old_path, h.new_path, h.moved_at
                   FROM location_history h JOIN locations l ON l.id = h.location_id"""
                + lwhere
                + " ORDER BY h.id",
                lparams,
            ).fetchall():
                events.append(
                    {
                        "kind": "location_moved",
                        "id": row["id"],
                        "at": row["moved_at"],
                        "artifact_id": row["artifact_id"],
                        "old_path": row["old_path"],
                        "new_path": row["new_path"],
                    }
                )
        finally:
            conn.close()
        events.sort(
            key=lambda e: (
                float(e.get("at") or 0),
                str(e.get("kind") or ""),
                int(e.get("id") or 0),
            ),
            reverse=True,
        )
        return events[:limit]

    def list_artifacts(
        self,
        *,
        ecosystem: str | None = None,
        date: str | None = None,
        since: float | None = None,
        until: float | None = None,
        missing_files: bool | None = None,
        current_action: str | None = None,
        digest: str | None = None,
        package: str | None = None,
        rule_family: str | None = None,
    ) -> list[dict[str, Any]]:
        conn = self._connect()
        try:
            clauses = []
            params: list[Any] = []
            if ecosystem:
                clauses.append("a.ecosystem=?")
                params.append(ecosystem)
            if digest:
                clauses.append("a.digest=?")
                params.append(digest)
            if current_action:
                clauses.append("a.current_action=?")
                params.append(current_action)
            if package:
                clauses.append("(a.package_name=? OR a.package_name LIKE ?)")
                params += [package, f"%{package}%"]
            if date:
                clauses.append("date(COALESCE(a.inspected_at, a.created_at), 'unixepoch')=?")
                params.append(date)
            if since is not None:
                clauses.append("COALESCE(a.inspected_at, a.created_at)>=?")
                params.append(float(since))
            if until is not None:
                clauses.append("COALESCE(a.inspected_at, a.created_at)<=?")
                params.append(float(until))
            if rule_family:
                clauses.append(
                    "EXISTS (SELECT 1 FROM findings f WHERE f.artifact_id=a.id AND f.rule_family=?)"
                )
                params.append(rule_family)
            sql = "SELECT a.* FROM artifact_versions a"
            if clauses:
                sql += " WHERE " + " AND ".join(clauses)
            sql += " ORDER BY a.id"
            rows = conn.execute(sql, params).fetchall()
            out = [self._artifact_dict(conn, r) for r in rows]
        finally:
            conn.close()
        if missing_files is not None:
            out = [a for a in out if bool(a["missing_files"]) == bool(missing_files)]
        return out

    def show(
        self, artifact_id: int | None = None, *, digest: str | None = None
    ) -> dict[str, Any] | None:
        conn = self._connect()
        try:
            if artifact_id is not None:
                row = conn.execute(
                    "SELECT * FROM artifact_versions WHERE id=?", (artifact_id,)
                ).fetchone()
            elif digest:
                row = conn.execute(
                    "SELECT * FROM artifact_versions WHERE digest=? ORDER BY id LIMIT 1", (digest,)
                ).fetchone()
            else:
                return None
            return self._artifact_dict(conn, row, include_details=True) if row is not None else None
        finally:
            conn.close()

    def forget(self, artifact_id: int) -> dict[str, Any]:
        """Remove inventory records only; never deletes local files."""
        with self._write_lock():
            conn = self._connect()
            try:
                row = conn.execute(
                    "SELECT * FROM artifact_versions WHERE id=?", (artifact_id,)
                ).fetchone()
                if row is None:
                    raise InventoryError("not_found", f"artifact {artifact_id} not found")
                digest = row["digest"]
                conn.execute("BEGIN IMMEDIATE")
                component_digests = [
                    r["digest"]
                    for r in conn.execute(
                        "SELECT DISTINCT digest FROM components WHERE artifact_id=?", (artifact_id,)
                    ).fetchall()
                    if r["digest"]
                ]
                conn.execute("DELETE FROM artifact_versions WHERE id=?", (artifact_id,))
                refs = conn.execute(
                    "SELECT COUNT(*) AS c FROM artifact_versions WHERE digest=?", (digest,)
                ).fetchone()["c"]
                blob_removed = False
                if refs == 0:
                    comp_refs = conn.execute(
                        "SELECT COUNT(*) AS c FROM components WHERE digest=?", (digest,)
                    ).fetchone()["c"]
                    if comp_refs == 0:
                        conn.execute("DELETE FROM blobs WHERE digest=?", (digest,))
                        blob_removed = True
                for cd in component_digests:
                    if (
                        conn.execute(
                            "SELECT COUNT(*) AS c FROM artifact_versions WHERE digest=?", (cd,)
                        ).fetchone()["c"]
                        == 0
                        and conn.execute(
                            "SELECT COUNT(*) AS c FROM components WHERE digest=?", (cd,)
                        ).fetchone()["c"]
                        == 0
                    ):
                        conn.execute("DELETE FROM blobs WHERE digest=?", (cd,))
                conn.execute("COMMIT")
                return {
                    "forgotten": artifact_id,
                    "digest": digest,
                    "blob_removed": blob_removed,
                    "files_deleted": 0,
                }
            except Exception:
                try:
                    conn.execute("ROLLBACK")
                except sqlite3.Error:
                    pass
                raise
            finally:
                conn.close()

    def prune(
        self,
        *,
        older_than_days: float | None = None,
        missing_files: bool = False,
        dry_run: bool = False,
        purge_staged: bool = False,
        confirm_purge: bool = False,
        store_dir: str | Path | None = None,
    ) -> dict[str, Any]:
        cutoff = (
            (time.time() - float(older_than_days) * 86400) if older_than_days is not None else None
        )
        report: dict[str, Any] = {
            "locations_removed": [],
            "artifacts_removed": [],
            "staged_blobs_removed": [],
            "staged_blobs_kept": [],
            "dry_run": dry_run,
            "files_deleted": 0,
        }
        with self._write_lock():
            conn = self._connect()
            try:
                locs = conn.execute(
                    "SELECT l.*, a.digest AS digest FROM locations l JOIN artifact_versions a ON a.id=l.artifact_id"
                ).fetchall()
                remove_loc_ids = []
                for loc in locs:
                    if cutoff is not None:
                        ref_time = loc["last_checked_at"] or loc["updated_at"] or loc["created_at"]
                        if ref_time > cutoff:
                            continue
                    if missing_files and loc["status"] not in (
                        "missing",
                        "modified",
                        "inaccessible",
                    ):
                        continue
                    if not missing_files and cutoff is None:
                        continue
                    remove_loc_ids.append(int(loc["id"]))
                art_rows = conn.execute("SELECT * FROM artifact_versions").fetchall()
                remove_art_ids = []
                for art in art_rows:
                    remaining = conn.execute(
                        "SELECT COUNT(*) AS c FROM locations WHERE artifact_id=?", (art["id"],)
                    ).fetchone()["c"]
                    remaining -= sum(
                        1
                        for loc in locs
                        if loc["artifact_id"] == art["id"] and loc["id"] in remove_loc_ids
                    )
                    ref_time = art["inspected_at"] or art["updated_at"] or art["created_at"]
                    if remaining == 0 and (cutoff is None or ref_time <= cutoff):
                        remove_art_ids.append(int(art["id"]))
                report["locations_removed"] = sorted(remove_loc_ids)
                report["artifacts_removed"] = sorted(remove_art_ids)
                if not dry_run:
                    conn.execute("BEGIN IMMEDIATE")
                    try:
                        for lid in remove_loc_ids:
                            conn.execute("DELETE FROM locations WHERE id=?", (lid,))
                        for aid in remove_art_ids:
                            conn.execute("DELETE FROM artifact_versions WHERE id=?", (aid,))
                        # Remove orphan blob fact rows only when no artifact references them.
                        for r in conn.execute("SELECT digest FROM blobs").fetchall():
                            art_refs = conn.execute(
                                "SELECT COUNT(*) AS c FROM artifact_versions WHERE digest=?",
                                (r["digest"],),
                            ).fetchone()["c"]
                            comp_refs = conn.execute(
                                "SELECT COUNT(*) AS c FROM components WHERE digest=?",
                                (r["digest"],),
                            ).fetchone()["c"]
                            if art_refs == 0 and comp_refs == 0:
                                conn.execute("DELETE FROM blobs WHERE digest=?", (r["digest"],))
                        conn.execute("COMMIT")
                    except Exception:
                        try:
                            conn.execute("ROLLBACK")
                        except sqlite3.Error:
                            pass
                        raise
            finally:
                conn.close()
        if purge_staged:
            report["purge"] = self.purge_staged_blobs(
                confirm=confirm_purge, store_dir=store_dir, dry_run=dry_run
            )
            report["staged_blobs_removed"] = report["purge"]["removed"]
            report["staged_blobs_kept"] = report["purge"]["kept"]
            report["files_deleted"] = report["purge"]["files_deleted"]
        return report

    def purge_staged_blobs(
        self,
        *,
        confirm: bool = False,
        store_dir: str | Path | None = None,
        dry_run: bool = False,
    ) -> dict[str, Any]:
        """Delete unreferenced staged blob files with distinct intent and reference checks."""
        if not confirm and not dry_run:
            raise InventoryError(
                "purge_requires_confirmation",
                "purging staged blobs requires explicit confirmation (--yes)",
            )
        store = Path(store_dir).resolve() if store_dir is not None else None
        report: dict[str, Any] = {
            "removed": [],
            "kept": [],
            "referenced": [],
            "files_deleted": 0,
            "dry_run": dry_run,
        }
        with self._write_lock():
            conn = self._connect()
            try:
                blobs = conn.execute("SELECT digest FROM blobs").fetchall()
                artifact_digests = {
                    r["digest"]
                    for r in conn.execute(
                        "SELECT DISTINCT digest FROM artifact_versions"
                    ).fetchall()
                }
                artifact_digests.update(
                    r["digest"]
                    for r in conn.execute("SELECT DISTINCT digest FROM components").fetchall()
                    if r["digest"]
                )
            finally:
                conn.close()
            digests = {r["digest"] for r in blobs}
            staged_files: dict[str, Path] = {}
            if store is not None and store.is_dir():
                for candidate in (store / "blobs").glob("*/*/*"):
                    if not candidate.is_file():
                        continue
                    digest = f"{candidate.parent.parent.name}:{candidate.name}"
                    digests.add(digest)
                    staged_files[digest] = candidate
            for digest in sorted(digests):
                if digest in artifact_digests:
                    report["referenced"].append(digest)
                    report["kept"].append(digest)
                    continue
                if store is None:
                    report["kept"].append(digest)
                    continue
                algo = _algorithm(digest)
                hexpart = digest.split(":", 1)[1]
                candidate = staged_files.get(digest) or (
                    store / "blobs" / algo / hexpart[:2] / hexpart
                )
                try:
                    resolved = candidate.resolve()
                    inside = store in resolved.parents
                except OSError:
                    inside = False
                if not inside or not candidate.is_file():
                    report["kept"].append(digest)
                    continue
                if dry_run:
                    report["removed"].append(digest)
                    continue
                # Revalidate references inside the same write lock immediately before unlink.
                conn = self._connect()
                try:
                    ref_art = conn.execute(
                        "SELECT COUNT(*) AS c FROM artifact_versions WHERE digest=?", (digest,)
                    ).fetchone()["c"]
                    ref_comp = conn.execute(
                        "SELECT COUNT(*) AS c FROM components WHERE digest=?", (digest,)
                    ).fetchone()["c"]
                finally:
                    conn.close()
                if ref_art or ref_comp:
                    report["referenced"].append(digest)
                    report["kept"].append(digest)
                    continue
                try:
                    candidate.unlink()
                    report["removed"].append(digest)
                    report["files_deleted"] += 1
                except OSError:
                    report["kept"].append(digest)
        return report

    def record_inspection(
        self,
        artifact_id: int,
        *,
        action: str,
        result: str,
        policy_version: str = "",
        ruleset_version: str = "",
        findings_summary: Mapping[str, Any] | None = None,
        source_versions: Mapping[str, Any] | None = None,
        inspected_at: float | None = None,
        depth: str = "static",
        report_fingerprint: str = "",
    ) -> int:
        now = time.time()
        inspected = float(inspected_at) if inspected_at is not None else now
        with self._write_lock():
            conn = self._connect()
            try:
                art = conn.execute(
                    "SELECT id FROM artifact_versions WHERE id=?", (artifact_id,)
                ).fetchone()
                if art is None:
                    raise InventoryError("not_found", f"artifact {artifact_id} not found")
                conn.execute("BEGIN IMMEDIATE")
                cur = conn.execute(
                    "INSERT INTO inspections(artifact_id, inspected_at, source_versions_json, ruleset_version, policy_version, findings_summary_json, action, result, depth, report_fingerprint) VALUES(?,?,?,?,?,?,?,?,?,?)",
                    (
                        artifact_id,
                        inspected,
                        json.dumps(dict(source_versions or {}), sort_keys=True),
                        ruleset_version,
                        policy_version,
                        json.dumps(dict(findings_summary or {}), sort_keys=True),
                        action,
                        result,
                        depth,
                        report_fingerprint,
                    ),
                )
                conn.execute("COMMIT")
                return _insert_id(cur)
            except Exception:
                try:
                    conn.execute("ROLLBACK")
                except sqlite3.Error:
                    pass
                raise
            finally:
                conn.close()

    def validated_fresh_inspection(
        self,
        artifact_id: int,
        inspection_id: int,
        *,
        action: str,
        digest: str | None = None,
        policy_digest: str | None = None,
        now: float | None = None,
        max_age_seconds: float = 7 * 86400,
        after: float | None = None,
    ) -> tuple[bool, str, float | None]:
        """Validate an inventory inspection row as evidence for clearing a restriction."""
        t = time.time() if now is None else float(now)
        conn = self._connect()
        try:
            row = conn.execute(
                "SELECT i.*, a.digest AS artifact_digest FROM inspections i JOIN artifact_versions a ON a.id=i.artifact_id WHERE i.id=? AND i.artifact_id=?",
                (inspection_id, artifact_id),
            ).fetchone()
        finally:
            conn.close()
        if row is None:
            return False, "inspection_record_missing", None
        if digest and str(row["artifact_digest"]) != str(digest):
            return False, "inspection_artifact_digest_mismatch", None
        if str(row["result"] or "").upper() != "ALLOW":
            return False, "inspection_result_not_allow", None
        if str(row["action"] or "") != str(action):
            return False, "inspection_action_mismatch", None
        if not policy_digest:
            return False, "inspection_policy_required", None
        if not str(row["policy_version"] or "") or str(row["policy_version"]) != str(policy_digest):
            return False, "inspection_policy_mismatch", None
        try:
            inspected = float(row["inspected_at"])
        except (TypeError, ValueError):
            return False, "inspection_timestamp_invalid", None
        if inspected > t + 300:
            return False, "inspection_timestamp_in_future", inspected
        if t - inspected > float(max_age_seconds):
            return False, "inspection_too_old", inspected
        if after is not None and inspected <= float(after):
            return False, "inspection_not_newer_than_restriction", inspected
        return True, "ok", inspected

    def record_reassessment(
        self,
        artifact_id: int,
        *,
        old_action: str,
        new_action: str,
        reason: str,
        assessed_at: float | None = None,
        policy_version: str = "",
        ruleset_version: str = "",
        snapshot_id: str = "",
        details: Mapping[str, Any] | None = None,
        next_review_at: float | None = None,
        expected_version: int | None = None,
    ) -> dict[str, Any]:
        now = time.time()
        assessed = float(assessed_at) if assessed_at is not None else now
        details_dict = dict(details) if isinstance(details, Mapping) else {}
        raw_active = details_dict.get("active_restrictions")
        if isinstance(raw_active, list):
            desired = [dict(r) for r in raw_active if isinstance(r, Mapping)]
        elif str(new_action).upper() == "ALLOW":
            desired = []
        elif str(new_action).upper() in _RESTRICTED_ACTIONS:
            desired = [
                {
                    "id": "reassessment",
                    "restriction_key": "reassessment",
                    "code": "reassessment",
                    "action": str(new_action).upper(),
                    "reason": reason,
                    "source_type": "reassessment",
                    "source_id": reason[:120],
                    "requested_action": "",
                    "created_at": assessed,
                }
            ]
        else:
            desired = []
        codes = ",".join(sorted(str(r.get("code") or r.get("id") or "") for r in desired))
        causal = str(
            snapshot_id
            or details_dict.get("evidence_id")
            or details_dict.get("causal_evidence")
            or ""
        )
        inserted = False
        alert_key = ""
        persisted_new = str(new_action).upper()
        with self._write_lock():
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE")
                art = conn.execute(
                    "SELECT digest, restriction_version FROM artifact_versions WHERE id=?",
                    (artifact_id,),
                ).fetchone()
                if art is None:
                    raise InventoryError("not_found", f"artifact {artifact_id} not found")
                if expected_version is not None and art["restriction_version"] != expected_version:
                    conn.execute("ROLLBACK")
                    return {"conflict": True, "inserted": False, "artifact_id": artifact_id}
                alert_key = (
                    f"{art['digest']}|{old_action}->{persisted_new}|{causal}|{reason}|{codes}"
                )
                existing = conn.execute(
                    "SELECT id FROM reassessments WHERE alert_key=?", (alert_key,)
                ).fetchone()
                effective = self._sync_restrictions_tx(
                    conn,
                    artifact_id,
                    desired,
                    observed_at=assessed,
                    resolution_evidence=details_dict,
                )
                persisted_new = effective
                stored_details = dict(details_dict)
                stored_details["active_restrictions"] = desired
                if existing is None:
                    conn.execute(
                        "INSERT INTO reassessments(artifact_id, assessed_at, old_action, new_action, reason, policy_version, ruleset_version, snapshot_id, details_json, alert_key) VALUES(?,?,?,?,?,?,?,?,?,?)",
                        (
                            artifact_id,
                            assessed,
                            old_action,
                            persisted_new,
                            reason,
                            policy_version,
                            ruleset_version,
                            snapshot_id,
                            json.dumps(stored_details, sort_keys=True),
                            alert_key,
                        ),
                    )
                    inserted = True
                conn.execute(
                    "UPDATE artifact_versions SET current_action=?, policy_version=CASE WHEN ?!='' THEN ? ELSE policy_version END, ruleset_version=CASE WHEN ?!='' THEN ? ELSE ruleset_version END, next_review_at=COALESCE(?, next_review_at), updated_at=? WHERE id=?",
                    (
                        persisted_new,
                        policy_version,
                        policy_version,
                        ruleset_version,
                        ruleset_version,
                        next_review_at,
                        now,
                        artifact_id,
                    ),
                )
                conn.execute("COMMIT")
            except Exception:
                try:
                    conn.execute("ROLLBACK")
                except sqlite3.Error:
                    pass
                raise
            finally:
                conn.close()
        return {
            "inserted": inserted,
            "alert_key": alert_key,
            "artifact_id": artifact_id,
            "old_action": old_action,
            "new_action": persisted_new,
            "reason": reason,
        }

    def record_job(
        self,
        kind: str,
        *,
        artifact_id: int | None = None,
        status: str = "completed",
        started_at: float | None = None,
        finished_at: float | None = None,
        details: Mapping[str, Any] | None = None,
    ) -> int:
        now = time.time()
        with self._write_lock():
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE")
                cur = conn.execute(
                    "INSERT INTO jobs(kind, artifact_id, started_at, finished_at, status, details_json) VALUES(?,?,?,?,?,?)",
                    (
                        kind,
                        artifact_id,
                        started_at or now,
                        finished_at if finished_at is not None else now,
                        status,
                        json.dumps(dict(details or {}), sort_keys=True),
                    ),
                )
                conn.execute("COMMIT")
                return _insert_id(cur)
            finally:
                conn.close()

    def export_redacted(self, **filters: Any) -> dict[str, Any]:
        artifacts = self.list_artifacts(**filters)
        out_artifacts = []
        for a in artifacts:
            detail = self.show(a["id"]) or {}
            out_artifacts.append(
                {
                    "digest": a["digest"],
                    "ecosystem": a["ecosystem"],
                    "package_name": a["package_name"],
                    "package_version": a["package_version"],
                    "current_action": a["current_action"],
                    "inspected_at": a["inspected_at"],
                    "next_review_at": a["next_review_at"],
                    "findings_summary": a["findings_summary"],
                    "locations": [
                        {
                            "id": loc["id"],
                            "status": loc["status"],
                            "kind": loc["kind"],
                            "observed_digest": loc.get("observed_digest"),
                        }
                        for loc in detail.get("locations", [])
                    ],
                    "receipts": [
                        {
                            "digest": r.get("digest"),
                            "receipt_sha256": r.get("receipt_sha256"),
                            "bundle_sha256": r.get("bundle_sha256"),
                            "signer_reference": r.get("signer_reference"),
                            "issued_at": r.get("issued_at"),
                            "expires_at": r.get("expires_at"),
                            "status": r.get("status"),
                        }
                        for r in detail.get("receipts", [])
                    ],
                    "reassessments": [
                        {
                            "assessed_at": r["assessed_at"],
                            "old_action": r["old_action"],
                            "new_action": r["new_action"],
                            "reason": r["reason"],
                        }
                        for r in detail.get("reassessments", [])
                    ],
                }
            )
        return {
            "schema": "repobeagle-inventory-export",
            "schema_version": 1,
            "redacted": True,
            "artifacts": out_artifacts,
        }

    def disk_usage(self) -> dict[str, Any]:
        paths = [
            self.db_path,
            Path(str(self.db_path) + "-wal"),
            Path(str(self.db_path) + "-shm"),
            self.lock_path,
        ]
        files = []
        total = 0
        for p in paths:
            if p.exists():
                size = p.stat().st_size
                total += size
                files.append({"name": p.name, "bytes": size})
        conn = self._connect()
        try:
            counts = {
                "blobs": conn.execute("SELECT COUNT(*) AS c FROM blobs").fetchone()["c"],
                "artifacts": conn.execute("SELECT COUNT(*) AS c FROM artifact_versions").fetchone()[
                    "c"
                ],
                "locations": conn.execute("SELECT COUNT(*) AS c FROM locations").fetchone()["c"],
                "reassessments": conn.execute("SELECT COUNT(*) AS c FROM reassessments").fetchone()[
                    "c"
                ],
            }
        finally:
            conn.close()
        return {"path": str(self.db_path), "total_bytes": total, "files": files, "counts": counts}

    def backup_to(self, dest: str | Path) -> dict[str, Any]:
        dest = Path(dest)
        dest.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        if dest.exists():
            dest.unlink()
        src = self._connect()
        dst = sqlite3.connect(dest)
        try:
            src.backup(dst)
            os.chmod(dest, 0o600)
        finally:
            dst.close()
            src.close()
        return {
            "backup": str(dest),
            "bytes": dest.stat().st_size,
            "integrity": self.integrity_check(),
        }

    def log_job(self, kind: str, **kwargs: Any) -> int:
        return self.record_job(kind, **kwargs)

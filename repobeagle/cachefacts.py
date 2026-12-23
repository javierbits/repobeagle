"""Incremental cache of immutable blob facts and path-sensitive facts (T24).

Facts are keyed by exact inspected bytes (or ranges), parser version, settings and
environment. Path-dependent facts are indexed by workspace, path role, applicable
configuration and referenced context, with reverse dependencies for changed
lockfiles, inherited configs, startup edges, shard maps and submodules. Uncertain
dependencies fall back to full recomputation. Local only; never shared cross-tenant.
"""

from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import threading
import time
from collections.abc import Callable, Iterable, Mapping
from pathlib import Path
from typing import Any

SCHEMA_VERSION = 1


def digest_bytes(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def digest_json(value: Any) -> str:
    canonical = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return "sha256:" + hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def default_cache_root() -> Path:
    base = Path(
        os.environ.get("XDG_CACHE_HOME") or (Path(os.environ.get("HOME") or "/tmp") / ".cache")
    )
    return base / "repobeagle" / "incremental"


class FactCache:
    """SQLite-backed incremental fact cache with private permissions and atomic transactions."""

    def __init__(self, root: str | Path | None = None, *, schema_version: int = SCHEMA_VERSION):
        self.root = Path(root) if root is not None else default_cache_root()
        self.root.mkdir(parents=True, exist_ok=True, mode=0o700)
        try:
            os.chmod(self.root, 0o700)
        except OSError:
            pass
        self._scan_conn: sqlite3.Connection | None = None
        self.db_path = self.root / "facts.sqlite3"
        self._lock = threading.RLock()
        self._init_schema()
        self.stats: dict[str, Any] = {
            "hits": 0,
            "misses": 0,
            "hit_reasons": {},
            "miss_reasons": {},
            "bytes_avoided": 0,
            "time_by_stage": {},
            "paths_removed": 0,
        }

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path, timeout=10.0, isolation_level=None)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA busy_timeout = 10000")
        conn.execute("PRAGMA foreign_keys = ON")
        try:
            conn.execute("PRAGMA journal_mode = WAL")
            conn.execute("PRAGMA synchronous = NORMAL")
            conn.execute("PRAGMA temp_store = MEMORY")
        except sqlite3.DatabaseError:
            pass
        for suffix in ("", "-wal", "-shm"):
            p = Path(str(self.db_path) + suffix)
            if p.exists():
                try:
                    os.chmod(p, 0o600)
                except OSError:
                    pass
        return conn

    def _init_schema(self) -> None:
        with self._lock:
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE")
                conn.execute(
                    "CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)"
                )
                conn.execute(
                    """CREATE TABLE IF NOT EXISTS blob_facts (
                        blob_digest TEXT NOT NULL,
                        kind TEXT NOT NULL,
                        parser_version TEXT NOT NULL,
                        settings_digest TEXT NOT NULL,
                        env_digest TEXT NOT NULL,
                        fact_json TEXT NOT NULL,
                        size INTEGER NOT NULL,
                        created_at REAL NOT NULL,
                        PRIMARY KEY (blob_digest, kind, parser_version, settings_digest, env_digest)
                    )"""
                )
                conn.execute(
                    """CREATE TABLE IF NOT EXISTS path_facts (
                        workspace TEXT NOT NULL,
                        path TEXT NOT NULL,
                        role TEXT NOT NULL,
                        config_digest TEXT NOT NULL,
                        context_digest TEXT NOT NULL,
                        blob_digest TEXT NOT NULL,
                        kind TEXT NOT NULL,
                        parser_version TEXT NOT NULL,
                        settings_digest TEXT NOT NULL,
                        env_digest TEXT NOT NULL,
                        fact_json TEXT NOT NULL,
                        size INTEGER NOT NULL,
                        updated_at REAL NOT NULL,
                        PRIMARY KEY (workspace, path, role)
                    )"""
                )
                conn.execute(
                    "CREATE INDEX IF NOT EXISTS path_facts_blob ON path_facts(blob_digest)"
                )
                conn.execute(
                    """CREATE TABLE IF NOT EXISTS deps (
                        workspace TEXT NOT NULL,
                        owner TEXT NOT NULL,
                        dependency TEXT NOT NULL,
                        kind TEXT NOT NULL,
                        PRIMARY KEY (workspace, owner, dependency)
                    )"""
                )
                conn.execute(
                    "CREATE INDEX IF NOT EXISTS deps_dependency ON deps(workspace, dependency)"
                )
                conn.execute(
                    """CREATE TABLE IF NOT EXISTS invalidations (
                        workspace TEXT NOT NULL,
                        path TEXT NOT NULL,
                        reason TEXT NOT NULL,
                        created_at REAL NOT NULL,
                        PRIMARY KEY (workspace, path)
                    )"""
                )
                row = conn.execute("SELECT value FROM meta WHERE key='schema_version'").fetchone()
                if row is None:
                    conn.execute(
                        "INSERT INTO meta(key, value) VALUES('schema_version', ?)",
                        (str(SCHEMA_VERSION),),
                    )
                elif int(row["value"]) != SCHEMA_VERSION:
                    raise RuntimeError(
                        f"incremental fact cache schema {row['value']} != supported {SCHEMA_VERSION}"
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
            for suffix in ("", "-wal", "-shm"):
                p = Path(str(self.db_path) + suffix)
                if p.exists():
                    try:
                        os.chmod(p, 0o600)
                    except OSError:
                        pass

    # --- fact storage -------------------------------------------------------------------
    def start_scan(self):
        # Dedicated to one synchronous rule pass. Avoid opening SQLite per file.
        self._scan_conn = self._connect()
        self._scan_conn.execute("PRAGMA busy_timeout = 25")

    def end_scan(self):
        if self._scan_conn is not None:
            self._scan_conn.close()
            self._scan_conn = None

    def put_blob_fact(
        self,
        blob_digest: str,
        kind: str,
        parser_version: str,
        settings_digest: str,
        env_digest: str,
        fact: Any,
        *,
        size: int = 0,
    ) -> None:
        text = json.dumps(fact, sort_keys=True, separators=(",", ":"))
        with self._lock:
            conn = getattr(self, "_scan_conn", None) or self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE")
                conn.execute(
                    "INSERT OR REPLACE INTO blob_facts(blob_digest, kind, parser_version, settings_digest, env_digest, fact_json, size, created_at) VALUES(?,?,?,?,?,?,?,?)",
                    (
                        blob_digest,
                        kind,
                        parser_version,
                        settings_digest,
                        env_digest,
                        text,
                        int(size),
                        time.time(),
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
                if conn is not getattr(self, "_scan_conn", None):
                    conn.close()

    def get_blob_fact(
        self,
        blob_digest: str,
        kind: str,
        parser_version: str,
        settings_digest: str,
        env_digest: str,
    ) -> tuple[Any | None, str]:
        conn = getattr(self, "_scan_conn", None) or self._connect()
        try:
            row = conn.execute(
                "SELECT fact_json FROM blob_facts WHERE blob_digest=? AND kind=? AND parser_version=? AND settings_digest=? AND env_digest=?",
                (blob_digest, kind, parser_version, settings_digest, env_digest),
            ).fetchone()
        finally:
            if conn is not getattr(self, "_scan_conn", None):
                conn.close()
        if row is None:
            return None, "no_blob_fact"
        try:
            return json.loads(row["fact_json"]), "ok"
        except ValueError:
            return None, "corrupt_fact"

    def put_path_fact(
        self,
        workspace: str,
        path: str,
        role: str,
        *,
        config_digest: str,
        context_digest: str,
        blob_digest: str,
        kind: str,
        parser_version: str,
        settings_digest: str,
        env_digest: str,
        fact: Any,
        size: int,
    ) -> None:
        text = json.dumps(fact, sort_keys=True, separators=(",", ":"))
        with self._lock:
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE")
                conn.execute(
                    """INSERT OR REPLACE INTO path_facts(workspace, path, role, config_digest, context_digest, blob_digest, kind, parser_version, settings_digest, env_digest, fact_json, size, updated_at)
                    VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                    (
                        workspace,
                        path,
                        role,
                        config_digest,
                        context_digest,
                        blob_digest,
                        kind,
                        parser_version,
                        settings_digest,
                        env_digest,
                        text,
                        int(size),
                        time.time(),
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

    def get_path_fact(self, workspace: str, path: str, role: str) -> dict[str, Any] | None:
        conn = self._connect()
        try:
            row = conn.execute(
                "SELECT * FROM path_facts WHERE workspace=? AND path=? AND role=?",
                (workspace, path, role),
            ).fetchone()
        finally:
            conn.close()
        return dict(row) if row is not None else None

    def list_paths(self, workspace: str, role: str | None = None) -> dict[str, dict[str, Any]]:
        conn = self._connect()
        try:
            if role is None:
                rows = conn.execute(
                    "SELECT * FROM path_facts WHERE workspace=?", (workspace,)
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM path_facts WHERE workspace=? AND role=?", (workspace, role)
                ).fetchall()
        finally:
            conn.close()
        return {r["path"]: dict(r) for r in rows}

    def delete_path_fact(self, workspace: str, path: str, role: str | None = None) -> int:
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            if role is None:
                cur = conn.execute(
                    "DELETE FROM path_facts WHERE workspace=? AND path=?", (workspace, path)
                )
            else:
                cur = conn.execute(
                    "DELETE FROM path_facts WHERE workspace=? AND path=? AND role=?",
                    (workspace, path, role),
                )
            conn.execute("COMMIT")
            return cur.rowcount
        except Exception:
            try:
                conn.execute("ROLLBACK")
            except sqlite3.Error:
                pass
            raise
        finally:
            conn.close()

    def clear_workspace(self, workspace: str) -> None:
        with self._lock:
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE")
                conn.execute("DELETE FROM path_facts WHERE workspace=?", (workspace,))
                conn.execute("DELETE FROM deps WHERE workspace=?", (workspace,))
                conn.execute("COMMIT")
            except Exception:
                try:
                    conn.execute("ROLLBACK")
                except sqlite3.Error:
                    pass
                raise
            finally:
                conn.close()

    # --- reverse dependencies -----------------------------------------------------------
    def add_dependency(self, workspace: str, owner: str, dependency: str, kind: str) -> None:
        with self._lock:
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE")
                conn.execute(
                    "INSERT OR REPLACE INTO deps(workspace, owner, dependency, kind) VALUES(?,?,?,?)",
                    (workspace, owner, dependency, kind),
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

    def dependencies(self, workspace: str) -> list[dict[str, Any]]:
        conn = self._connect()
        try:
            rows = conn.execute(
                "SELECT owner, dependency, kind FROM deps WHERE workspace=?", (workspace,)
            ).fetchall()
        finally:
            conn.close()
        return [dict(r) for r in rows]

    def affected(self, workspace: str, changed: Iterable[str]) -> dict[str, Any]:
        """Transitive reverse-dependency closure for changed config/lockfile/startup/shard/submodule keys."""
        changed_set = set(str(c) for c in changed)
        conn = self._connect()
        try:
            rows = conn.execute(
                "SELECT owner, dependency, kind FROM deps WHERE workspace=?", (workspace,)
            ).fetchall()
        finally:
            conn.close()
        reverse: dict[str, list[dict[str, str]]] = {}
        for r in rows:
            reverse.setdefault(r["dependency"], []).append({"owner": r["owner"], "kind": r["kind"]})
        affected: set[str] = set()
        queue = list(changed_set)
        kinds: set[str] = set()
        uncertain = False
        while queue:
            dep = queue.pop()
            for edge in reverse.get(dep, []):
                kinds.add(edge["kind"])
                if edge["kind"] not in ("config", "lockfile", "startup", "shard", "submodule"):
                    uncertain = True
                owner = edge["owner"]
                if owner not in affected:
                    affected.add(owner)
                    queue.append(owner)
        return {
            "changed": sorted(changed_set),
            "affected": sorted(affected),
            "dependency_kinds": sorted(kinds),
            "full_recompute": uncertain,
        }

    def invalidate_dependency(self, workspace: str, dependency: str) -> dict[str, Any]:
        closure = self.affected(workspace, [dependency])
        kinds = set(closure.get("dependency_kinds") or [])
        reason = (
            "config_changed"
            if "config" in kinds
            else ("context_changed" if kinds else "dependency_changed")
        )
        path_owners = [
            owner[len("path:") :] for owner in closure["affected"] if owner.startswith("path:")
        ]
        for path in path_owners:
            self.delete_path_fact(workspace, path)
        if path_owners:
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE")
                for path in path_owners:
                    conn.execute(
                        "INSERT OR REPLACE INTO invalidations(workspace, path, reason, created_at) VALUES(?,?,?,?)",
                        (workspace, path, reason, time.time()),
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
        return closure

    def _get_invalidation(self, conn: sqlite3.Connection, workspace: str, path: str) -> str | None:
        try:
            row = conn.execute(
                "SELECT reason FROM invalidations WHERE workspace=? AND path=?", (workspace, path)
            ).fetchone()
        except sqlite3.Error:
            return None
        return row["reason"] if row is not None else None

    def _clear_invalidation(self, conn: sqlite3.Connection, workspace: str, path: str) -> None:
        try:
            conn.execute(
                "DELETE FROM invalidations WHERE workspace=? AND path=?", (workspace, path)
            )
        except sqlite3.Error:
            pass

    # --- path-sensitive analysis --------------------------------------------------------
    def analyze_path(
        self,
        workspace: str,
        path: str,
        data: bytes,
        *,
        role: str = "source",
        config_digest: str = "",
        context_digest: str = "",
        parser: str = "generic",
        parser_version: str = "1",
        settings: Any = None,
        env: Any = None,
        analyze: Callable[[bytes], Any] | None = None,
    ) -> dict[str, Any]:
        blob_digest = digest_bytes(data)
        settings_digest = digest_json(settings if settings is not None else {})
        env_digest = digest_json(env if env is not None else {})
        kind = parser or role
        existing = self.get_path_fact(workspace, path, role)
        reason = "new_path"
        invalidated_reason = None
        if existing is None:
            conn_inv = self._connect()
            try:
                invalidated_reason = self._get_invalidation(conn_inv, workspace, path)
            finally:
                conn_inv.close()
            if invalidated_reason:
                reason = invalidated_reason
        if existing is not None:
            if existing["blob_digest"] != blob_digest:
                reason = "content_changed"
            elif existing["parser_version"] != parser_version or existing["kind"] != kind:
                reason = "parser_upgrade"
            elif existing["settings_digest"] != settings_digest:
                reason = "settings_changed"
            elif existing["env_digest"] != env_digest:
                reason = "env_changed"
            elif existing["config_digest"] != config_digest:
                reason = "config_changed"
            elif existing["context_digest"] != context_digest:
                reason = "context_changed"
            else:
                try:
                    fact = json.loads(existing["fact_json"])
                except ValueError:
                    reason = "corrupt_fact"
                else:
                    self.stats["hits"] += 1
                    self.stats["hit_reasons"]["path_unchanged"] = (
                        self.stats["hit_reasons"].get("path_unchanged", 0) + 1
                    )
                    self.stats["bytes_avoided"] += len(data)
                    return {
                        "fact": fact,
                        "hit": True,
                        "reason": "path_unchanged",
                        "blob_digest": blob_digest,
                        "bytes_avoided": len(data),
                    }
        # Path-only move or shared bytes with unchanged configuration/context can reuse
        # the immutable blob fact. A changed shared config/context forces recomputation.
        can_reuse_blob = existing is None or reason in ("new_path", "content_changed")
        if invalidated_reason:
            can_reuse_blob = False
        if existing is not None and reason in (
            "config_changed",
            "context_changed",
            "parser_upgrade",
            "settings_changed",
            "env_changed",
        ):
            can_reuse_blob = False
        if can_reuse_blob:
            blob_fact, _blob_reason = self.get_blob_fact(
                blob_digest, kind, parser_version, settings_digest, env_digest
            )
            if blob_fact is not None:
                self.put_path_fact(
                    workspace,
                    path,
                    role,
                    config_digest=config_digest,
                    context_digest=context_digest,
                    blob_digest=blob_digest,
                    kind=kind,
                    parser_version=parser_version,
                    settings_digest=settings_digest,
                    env_digest=env_digest,
                    fact=blob_fact,
                    size=len(data),
                )
                reuse_reason = "path_moved_blob_reused" if existing is None else "blob_reused"
                self.stats["hits"] += 1
                self.stats["hit_reasons"][reuse_reason] = (
                    self.stats["hit_reasons"].get(reuse_reason, 0) + 1
                )
                self.stats["bytes_avoided"] += len(data)
                return {
                    "fact": blob_fact,
                    "hit": True,
                    "reason": reuse_reason,
                    "blob_digest": blob_digest,
                    "bytes_avoided": len(data),
                }
        fn = analyze or (lambda b: {"sha256": digest_bytes(b), "size": len(b)})
        t0 = time.perf_counter()
        fact = fn(data)
        elapsed = time.perf_counter() - t0
        self.stats["time_by_stage"][parser] = self.stats["time_by_stage"].get(parser, 0.0) + elapsed
        self.put_blob_fact(
            blob_digest, kind, parser_version, settings_digest, env_digest, fact, size=len(data)
        )
        self.put_path_fact(
            workspace,
            path,
            role,
            config_digest=config_digest,
            context_digest=context_digest,
            blob_digest=blob_digest,
            kind=kind,
            parser_version=parser_version,
            settings_digest=settings_digest,
            env_digest=env_digest,
            fact=fact,
            size=len(data),
        )
        if invalidated_reason:
            conn_clear = self._connect()
            try:
                conn_clear.execute("BEGIN IMMEDIATE")
                self._clear_invalidation(conn_clear, workspace, path)
                conn_clear.execute("COMMIT")
            except Exception:
                try:
                    conn_clear.execute("ROLLBACK")
                except sqlite3.Error:
                    pass
            finally:
                conn_clear.close()
        self.stats["misses"] += 1
        self.stats["miss_reasons"][reason] = self.stats["miss_reasons"].get(reason, 0) + 1
        return {
            "fact": fact,
            "hit": False,
            "reason": reason,
            "blob_digest": blob_digest,
            "bytes_avoided": 0,
        }

    def analyze_many(
        self,
        workspace: str,
        items: Iterable[Mapping[str, Any]],
        *,
        role: str = "source",
        parser: str = "generic",
        parser_version: str = "1",
        settings: Any = None,
        env: Any = None,
        analyze: Callable[[bytes], Any] | None = None,
    ) -> list[dict[str, Any]]:
        """Bulk variant of analyze_path using one transaction (for large repositories)."""
        settings_digest = digest_json(settings if settings is not None else {})
        env_digest = digest_json(env if env is not None else {})
        fn = analyze or (lambda b: {"sha256": digest_bytes(b), "size": len(b)})
        results: list[dict[str, Any]] = []
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            for item in items:
                path = str(item["path"])
                data = bytes(item["data"])
                item_role = item.get("role", role)
                item_parser = item.get("parser", parser)
                item_pver = str(item.get("parser_version", parser_version))
                item_settings_digest = (
                    digest_json(item["settings"]) if "settings" in item else settings_digest
                )
                item_env_digest = digest_json(item["env"]) if "env" in item else env_digest
                item_config = str(item.get("config_digest", ""))
                item_context = str(item.get("context_digest", ""))
                kind = item_parser or item_role
                blob_digest = digest_bytes(data)
                existing = conn.execute(
                    "SELECT * FROM path_facts WHERE workspace=? AND path=? AND role=?",
                    (workspace, path, item_role),
                ).fetchone()
                reason = "new_path"
                invalidated_reason = None
                if existing is None:
                    invalidated_reason = self._get_invalidation(conn, workspace, path)
                    if invalidated_reason:
                        reason = invalidated_reason
                if existing is not None:
                    if existing["blob_digest"] != blob_digest:
                        reason = "content_changed"
                    elif existing["parser_version"] != item_pver or existing["kind"] != kind:
                        reason = "parser_upgrade"
                    elif existing["settings_digest"] != item_settings_digest:
                        reason = "settings_changed"
                    elif existing["env_digest"] != item_env_digest:
                        reason = "env_changed"
                    elif existing["config_digest"] != item_config:
                        reason = "config_changed"
                    elif existing["context_digest"] != item_context:
                        reason = "context_changed"
                    else:
                        try:
                            fact = json.loads(existing["fact_json"])
                        except ValueError:
                            reason = "corrupt_fact"
                        else:
                            self.stats["hits"] += 1
                            self.stats["hit_reasons"]["path_unchanged"] = (
                                self.stats["hit_reasons"].get("path_unchanged", 0) + 1
                            )
                            self.stats["bytes_avoided"] += len(data)
                            results.append(
                                {
                                    "path": path,
                                    "fact": fact,
                                    "hit": True,
                                    "reason": "path_unchanged",
                                    "blob_digest": blob_digest,
                                    "bytes_avoided": len(data),
                                }
                            )
                            continue
                can_reuse_blob = existing is None or reason in ("new_path", "content_changed")
                if invalidated_reason:
                    can_reuse_blob = False
                if existing is not None and reason in (
                    "config_changed",
                    "context_changed",
                    "parser_upgrade",
                    "settings_changed",
                    "env_changed",
                ):
                    can_reuse_blob = False
                if can_reuse_blob:
                    brow = conn.execute(
                        "SELECT fact_json FROM blob_facts WHERE blob_digest=? AND kind=? AND parser_version=? AND settings_digest=? AND env_digest=?",
                        (blob_digest, kind, item_pver, item_settings_digest, item_env_digest),
                    ).fetchone()
                    if brow is not None:
                        try:
                            blob_fact = json.loads(brow["fact_json"])
                        except ValueError:
                            blob_fact = None
                        if blob_fact is not None:
                            text = json.dumps(blob_fact, sort_keys=True, separators=(",", ":"))
                            conn.execute(
                                """INSERT OR REPLACE INTO path_facts(workspace, path, role, config_digest, context_digest, blob_digest, kind, parser_version, settings_digest, env_digest, fact_json, size, updated_at)
                                VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                                (
                                    workspace,
                                    path,
                                    item_role,
                                    item_config,
                                    item_context,
                                    blob_digest,
                                    kind,
                                    item_pver,
                                    item_settings_digest,
                                    item_env_digest,
                                    text,
                                    len(data),
                                    time.time(),
                                ),
                            )
                            reuse_reason = (
                                "path_moved_blob_reused" if existing is None else "blob_reused"
                            )
                            self.stats["hits"] += 1
                            self.stats["hit_reasons"][reuse_reason] = (
                                self.stats["hit_reasons"].get(reuse_reason, 0) + 1
                            )
                            self.stats["bytes_avoided"] += len(data)
                            results.append(
                                {
                                    "path": path,
                                    "fact": blob_fact,
                                    "hit": True,
                                    "reason": reuse_reason,
                                    "blob_digest": blob_digest,
                                    "bytes_avoided": len(data),
                                }
                            )
                            continue
                conn.execute("SAVEPOINT item")
                try:
                    t0 = time.perf_counter()
                    fact = fn(data)
                    elapsed = time.perf_counter() - t0
                    self.stats["time_by_stage"][item_parser] = (
                        self.stats["time_by_stage"].get(item_parser, 0.0) + elapsed
                    )
                    text = json.dumps(fact, sort_keys=True, separators=(",", ":"))
                    conn.execute(
                        "INSERT OR REPLACE INTO blob_facts(blob_digest, kind, parser_version, settings_digest, env_digest, fact_json, size, created_at) VALUES(?,?,?,?,?,?,?,?)",
                        (
                            blob_digest,
                            kind,
                            item_pver,
                            item_settings_digest,
                            item_env_digest,
                            text,
                            len(data),
                            time.time(),
                        ),
                    )
                    conn.execute(
                        """INSERT OR REPLACE INTO path_facts(workspace, path, role, config_digest, context_digest, blob_digest, kind, parser_version, settings_digest, env_digest, fact_json, size, updated_at)
                        VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                        (
                            workspace,
                            path,
                            item_role,
                            item_config,
                            item_context,
                            blob_digest,
                            kind,
                            item_pver,
                            item_settings_digest,
                            item_env_digest,
                            text,
                            len(data),
                            time.time(),
                        ),
                    )
                    if invalidated_reason:
                        self._clear_invalidation(conn, workspace, path)
                    conn.execute("RELEASE SAVEPOINT item")
                except Exception:
                    conn.execute("ROLLBACK TO SAVEPOINT item")
                    conn.execute("RELEASE SAVEPOINT item")
                    raise
                self.stats["misses"] += 1
                self.stats["miss_reasons"][reason] = self.stats["miss_reasons"].get(reason, 0) + 1
                results.append(
                    {
                        "path": path,
                        "fact": fact,
                        "hit": False,
                        "reason": reason,
                        "blob_digest": blob_digest,
                        "bytes_avoided": 0,
                    }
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
        return results

    def reconcile(
        self, workspace: str, present_paths: Iterable[str], role: str | None = None
    ) -> dict[str, Any]:
        present = set(str(p) for p in present_paths)
        stored = self.list_paths(workspace, role=role)
        removed = sorted(set(stored) - present)
        for path in removed:
            self.delete_path_fact(workspace, path, role=role)
        self.stats["paths_removed"] += len(removed)
        return {
            "removed": removed,
            "present": sorted(present & set(stored)),
            "added": sorted(present - set(stored)),
        }

    def integrity_check(self) -> bool:
        conn = self._connect()
        try:
            row = conn.execute("PRAGMA integrity_check").fetchone()
        finally:
            conn.close()
        return bool(row and row[0] == "ok")

    def stats_snapshot(self) -> dict[str, Any]:
        return json.loads(json.dumps(self.stats))

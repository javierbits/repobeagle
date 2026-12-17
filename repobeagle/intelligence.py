"""Authenticated, versioned intelligence snapshots with rollback protection (T27).

Snapshots are canonical JSON signed with Ed25519 using the same trust roots as
receipts. The local store keeps a last-known-good snapshot and history, verifies
freshness, rejects rollback and conflicting same-sequence replays, and updates
atomically with private 0600 files. Stale snapshots remain visible and flagged.
"""

from __future__ import annotations

import hashlib
import json
import os
import tempfile
import time
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from .receipts import (
    CanonicalizationError,
    LocalKeySigner,
    TrustStore,
    canonical_json_bytes,
    ed25519_verify,
)

SNAPSHOT_SCHEMA = "repobeagle-intelligence-snapshot"
SNAPSHOT_VERSION = 1


class IntelligenceError(Exception):
    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code


def _iso(ts: float) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(ts))


def _parse_iso(value: Any) -> float | None:
    if not isinstance(value, str) or not value:
        return None
    try:
        return time.mktime(time.strptime(value, "%Y-%m-%dT%H:%M:%SZ")) - time.timezone
    except Exception:
        try:
            from datetime import datetime, timezone

            dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            return dt.timestamp()
        except Exception:
            return None


def build_snapshot(
    *,
    sequence: int,
    advisories: list[Mapping[str, Any]] | None = None,
    ruleset_version: str = "",
    rules: list[Mapping[str, Any]] | None = None,
    policy_digest: str = "",
    trust_roots_digest: str = "",
    parser_versions: Mapping[str, Any] | None = None,
    advisory_db: Mapping[str, Any] | None = None,
    issued_at: str | None = None,
    expires_at: str | None = None,
    ttl_seconds: int = 7 * 86400,
    now: float | None = None,
    issuer: str = "intelligence",
) -> dict[str, Any]:
    t = float(now) if now is not None else time.time()
    payload = {
        "schema": SNAPSHOT_SCHEMA,
        "schema_version": SNAPSHOT_VERSION,
        "sequence": int(sequence),
        "issuer": issuer,
        "issued_at": issued_at or _iso(t),
        "expires_at": expires_at or _iso(t + ttl_seconds),
        "advisories": [dict(a) for a in (advisories or [])],
        "ruleset_version": ruleset_version,
        "rules": [dict(r) for r in (rules or [])],
        "policy_digest": policy_digest,
        "trust_roots_digest": trust_roots_digest,
        "parser_versions": dict(parser_versions or {}),
        "advisory_db": dict(advisory_db or {}),
    }
    return payload


def snapshot_payload_bytes(snapshot: Mapping[str, Any]) -> bytes:
    payload = {k: v for k, v in snapshot.items() if k != "signature"}
    return canonical_json_bytes(payload)


def sign_snapshot(snapshot: Mapping[str, Any], signer: LocalKeySigner) -> dict[str, Any]:
    payload = {k: v for k, v in snapshot.items() if k != "signature"}
    payload_bytes = canonical_json_bytes(payload)
    sig = signer.sign(payload_bytes)
    payload["signature"] = {
        "alg": "ed25519",
        "key_id": signer.key_id,
        "signer_reference": signer.reference,
        "payload_sha256": "sha256:" + hashlib.sha256(payload_bytes).hexdigest(),
        "signature": __import__("base64").b64encode(sig).decode("ascii"),
    }
    return payload


def verify_snapshot(
    doc: Mapping[str, Any] | bytes | str,
    trust: TrustStore,
    *,
    now: float | None = None,
    current_sequence: int | None = None,
    current_sha256: str | None = None,
) -> dict[str, Any]:
    t = float(now) if now is not None else time.time()
    result: dict[str, Any] = {
        "valid": False,
        "integrity": False,
        "authentic": False,
        "trust": False,
        "fresh": False,
        "freshness": "unknown",
        "rollback": False,
        "replay": False,
        "sequence": None,
        "snapshot_sha256": None,
        "reasons": [],
        "payload": None,
    }
    reasons = result["reasons"]
    if isinstance(doc, (bytes, str)):
        raw = doc.encode("utf-8") if isinstance(doc, str) else bytes(doc)
        try:
            snapshot = json.loads(raw.decode("utf-8"))
        except Exception:
            reasons.append("snapshot_not_json")
            return result
    elif isinstance(doc, Mapping):
        snapshot = dict(doc)
    else:
        reasons.append("snapshot_invalid")
        return result
    if not isinstance(snapshot, dict):
        reasons.append("snapshot_not_object")
        return result
    if (
        snapshot.get("schema") != SNAPSHOT_SCHEMA
        or snapshot.get("schema_version") != SNAPSHOT_VERSION
    ):
        reasons.append("unsupported_snapshot_schema")
        return result
    result["payload"] = snapshot
    try:
        seq = int(snapshot.get("sequence"))
    except (TypeError, ValueError):
        reasons.append("invalid_sequence")
        return result
    result["sequence"] = seq
    signature = snapshot.get("signature") if isinstance(snapshot.get("signature"), Mapping) else {}
    try:
        payload_bytes = canonical_json_bytes(
            {k: v for k, v in snapshot.items() if k != "signature"}
        )
    except CanonicalizationError as ex:
        reasons.append(f"canonicalization_error:{ex}")
        return result
    sha = "sha256:" + hashlib.sha256(payload_bytes).hexdigest()
    result["snapshot_sha256"] = sha
    if signature.get("payload_sha256") and signature.get("payload_sha256") != sha:
        reasons.append("snapshot_integrity_mismatch")
    else:
        result["integrity"] = True
    if signature.get("alg") != "ed25519":
        reasons.append("unsupported_signature_algorithm")
        return result
    key_id = str(signature.get("key_id") or "")
    import base64

    try:
        sig = base64.b64decode(str(signature.get("signature") or ""), validate=True)
    except Exception:
        sig = b""
    rec = trust.keys.get(key_id)
    if rec is None:
        reasons.append("unknown_signer")
        result["trust"] = False
    else:
        result["authentic"] = len(sig) == 64 and ed25519_verify(
            rec["public_key"], payload_bytes, sig
        )
        if not result["authentic"]:
            reasons.append("signature_invalid")
        trust_ok, status, why = trust.check(
            key_id, now=t, issued_at=_parse_iso(snapshot.get("issued_at"))
        )
        result["trust"] = trust_ok
        if not trust_ok:
            reasons.append(why)
    # freshness
    issued_at = _parse_iso(snapshot.get("issued_at"))
    expires_at = _parse_iso(snapshot.get("expires_at"))
    if expires_at is None:
        result["freshness"] = "unknown"
        result["fresh"] = False
        reasons.append("snapshot_freshness_unknown")
    elif t > expires_at:
        result["freshness"] = "stale"
        result["fresh"] = False
        reasons.append("snapshot_stale")
    elif issued_at is not None and issued_at > t + 300:
        result["freshness"] = "not_yet_valid"
        result["fresh"] = False
        reasons.append("snapshot_not_yet_valid")
    else:
        result["freshness"] = "fresh"
        result["fresh"] = True
    # rollback / replay checks
    if current_sequence is not None:
        if seq < int(current_sequence):
            result["rollback"] = True
            reasons.append("snapshot_rollback")
        elif seq == int(current_sequence):
            if current_sha256 and sha == current_sha256:
                result["replay"] = True
            elif current_sha256 and sha != current_sha256:
                result["rollback"] = True
                reasons.append("snapshot_sequence_conflict")
    result["valid"] = bool(
        result["integrity"] and result["authentic"] and result["trust"] and not result["rollback"]
    )
    return result


def default_store_root() -> Path:
    state = os.environ.get("XDG_STATE_HOME")
    if state:
        return Path(state) / "repobeagle" / "intelligence"
    return (
        Path(os.environ.get("HOME") or "/tmp") / ".local" / "state" / "repobeagle" / "intelligence"
    )


class IntelligenceStore:
    def __init__(self, root: str | Path | None = None):
        self.root = Path(root) if root is not None else default_store_root()
        self.root.mkdir(parents=True, exist_ok=True, mode=0o700)
        try:
            os.chmod(self.root, 0o700)
        except OSError:
            pass
        self.current_path = self.root / "current.json"
        self.last_good_path = self.root / "last-good.json"
        self.meta_path = self.root / "meta.json"
        self.history_dir = self.root / "history"
        self.history_dir.mkdir(exist_ok=True, mode=0o700)
        try:
            os.chmod(self.history_dir, 0o700)
        except OSError:
            pass

    def _atomic_write(self, path: Path, data: bytes) -> None:
        fd, tmp = tempfile.mkstemp(prefix=".tmp-", dir=str(self.root))
        try:
            os.fchmod(fd, 0o600)
            with os.fdopen(fd, "wb") as fh:
                fh.write(data)
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp, path)
            os.chmod(path, 0o600)
        except Exception:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise

    def _read_json(self, path: Path) -> dict[str, Any] | None:
        try:
            if not path.is_file() or path.is_symlink():
                return None
            doc = json.loads(path.read_text(encoding="utf-8"))
            return doc if isinstance(doc, dict) else None
        except (OSError, ValueError):
            return None

    def meta(self) -> dict[str, Any]:
        return self._read_json(self.meta_path) or {}

    def load(self, *, trust: TrustStore | None = None, now: float | None = None) -> dict[str, Any]:
        """Load the current snapshot, falling back to last-known-good if current is corrupt."""
        t = float(now) if now is not None else time.time()
        meta = self.meta()
        current = self._read_json(self.current_path)
        source = "current"
        if current is None:
            current = self._read_json(self.last_good_path)
            source = "last_good"
        if current is None:
            return {
                "available": False,
                "stale": True,
                "source": None,
                "reason": "no intelligence snapshot",
                "snapshot": None,
                "meta": meta,
            }
        expires_at = _parse_iso(current.get("expires_at"))
        stale = expires_at is None or t > expires_at
        out = {
            "available": True,
            "source": source,
            "degraded": source != "current",
            "stale": stale,
            "freshness": "stale" if stale else "fresh",
            "age_seconds": (t - expires_at) if expires_at is not None else None,
            "sequence": current.get("sequence"),
            "snapshot": current,
            "meta": meta,
        }
        out["valid"] = False
        if trust is None:
            out["authenticated"] = False
            out["verification"] = {
                "valid": False,
                "reasons": ["trust_required_to_authenticate_snapshot"],
            }
        else:
            verify = verify_snapshot(current, trust, now=t)
            out["verification"] = {k: v for k, v in verify.items() if k != "payload"}
            out["valid"] = bool(verify["valid"])
            out["authenticated"] = bool(verify["valid"])
            if not verify["fresh"]:
                out["stale"] = True
        return out

    def last_good(self) -> dict[str, Any] | None:
        return self._read_json(self.last_good_path)

    def publish(
        self,
        doc: Mapping[str, Any] | bytes | str,
        trust: TrustStore,
        *,
        now: float | None = None,
    ) -> dict[str, Any]:
        t = float(now) if now is not None else time.time()
        meta = self.meta()
        current_seq = meta.get("sequence")
        current_sha = meta.get("snapshot_sha256")
        verify = verify_snapshot(
            doc,
            trust,
            now=t,
            current_sequence=int(current_seq) if current_seq is not None else None,
            current_sha256=current_sha,
        )
        if not verify["valid"]:
            return {
                "accepted": False,
                "reason": verify["reasons"][0] if verify["reasons"] else "invalid snapshot",
                "verification": {k: v for k, v in verify.items() if k != "payload"},
                "last_good_sequence": current_seq,
            }
        if verify.get("replay"):
            return {
                "accepted": True,
                "replay": True,
                "sequence": verify["sequence"],
                "snapshot_sha256": verify["snapshot_sha256"],
                "stale": not verify["fresh"],
            }
        snapshot = verify["payload"]
        data = canonical_json_bytes({k: v for k, v in snapshot.items() if k != "signature"})
        stored = dict(snapshot)
        stored["signature"] = dict(snapshot.get("signature") or {})
        stored_bytes = json.dumps(stored, sort_keys=True, separators=(",", ":")).encode("utf-8")
        self._atomic_write(self.current_path, stored_bytes)
        self._atomic_write(self.last_good_path, stored_bytes)
        history_name = f"seq-{int(snapshot['sequence']):010d}-{verify['snapshot_sha256'].split(':', 1)[1][:12]}.json"
        self._atomic_write(self.history_dir / history_name, stored_bytes)
        new_meta = {
            "sequence": int(snapshot["sequence"]),
            "snapshot_sha256": verify["snapshot_sha256"],
            "updated_at": t,
            "freshness": verify["freshness"],
            "stale": not verify["fresh"],
            "history": history_name,
        }
        self._atomic_write(
            self.meta_path, json.dumps(new_meta, sort_keys=True, indent=2).encode("utf-8")
        )
        return {
            "accepted": True,
            "replay": False,
            "sequence": int(snapshot["sequence"]),
            "snapshot_sha256": verify["snapshot_sha256"],
            "freshness": verify["freshness"],
            "stale": not verify["fresh"],
            "history": history_name,
        }

    def publish_file(
        self, path: str | Path, trust: TrustStore, *, now: float | None = None
    ) -> dict[str, Any]:
        try:
            raw = Path(path).read_bytes()
        except OSError as ex:
            return {"accepted": False, "reason": f"cannot read snapshot: {ex}"}
        return self.publish(raw, trust, now=now)

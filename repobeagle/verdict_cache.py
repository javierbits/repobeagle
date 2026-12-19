"""Signed verdict reuse with strict binding and expiry.

A signed verdict record binds a decision to its exact subject digest, policy digest,
action, scope and scope digest (for example the analysis key / facts digest). Reuse
verifies the Ed25519 signature and every binding before returning the stored decision.
Expired, tampered, mismatched or advisory records are rejected so a cached decision can
never become stale authorization.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import time
from collections.abc import Mapping
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .receipts import (
    LocalKeySigner,
    canonical_json_bytes,
    ed25519_public_key,
    ed25519_verify,
    load_private_seed,
)

SCHEMA = "repobeagle-verdict"
SCHEMA_VERSION = 1
DEFAULT_TTL = 300
MAX_TTL = 24 * 3600
OUTCOMES = ("ALLOW", "REVIEW", "BLOCK", "INSUFFICIENT")


class VerdictError(ValueError):
    """Invalid verdict record or key material."""


def _decision_not_after(decision: Mapping[str, Any]) -> tuple[bool, float | None]:
    """Parse decision.validity.not_after as an epoch timestamp; reject malformed values."""
    validity = decision.get("validity")
    if not isinstance(validity, Mapping):
        return True, None
    raw = validity.get("not_after")
    if raw is None or raw == "":
        return True, None
    if isinstance(raw, bool) or not isinstance(raw, (int, float, str)):
        return False, None
    if isinstance(raw, (int, float)):
        return True, float(raw)
    try:
        parsed = datetime.fromisoformat(str(raw).replace("Z", "+00:00"))
    except ValueError:
        return False, None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return True, parsed.timestamp()


def _decision_dict(decision: Any) -> dict[str, Any]:
    if isinstance(decision, Mapping):
        return dict(decision)
    if hasattr(decision, "to_dict"):
        return dict(decision.to_dict())
    raise VerdictError("decision must be a mapping or expose to_dict()")


def _cache_key(
    *, subject_digest: str, policy_digest: str, action: str, scope: str, scope_digest: str
) -> str:
    doc = {
        "subject_digest": subject_digest,
        "policy_digest": policy_digest,
        "action": action,
        "scope": scope,
        "scope_digest": scope_digest,
    }
    return hashlib.sha256(canonical_json_bytes(doc)).hexdigest()


def sign_verdict(
    decision: Any,
    *,
    signer: LocalKeySigner,
    subject_digest: str,
    policy_digest: str,
    action: str,
    scope: str = "full",
    scope_digest: str = "",
    ttl_seconds: int = DEFAULT_TTL,
    now: float | None = None,
) -> dict[str, Any]:
    """Return a signed verdict record bound to the exact decision inputs."""
    if not isinstance(signer, LocalKeySigner):
        raise VerdictError("sign_verdict requires a LocalKeySigner")
    if not subject_digest or not policy_digest or not action:
        raise VerdictError("subject_digest, policy_digest and action are required")
    if isinstance(ttl_seconds, bool) or not isinstance(ttl_seconds, int):
        raise VerdictError("ttl_seconds must be an integer")
    if not 1 <= ttl_seconds <= MAX_TTL:
        raise VerdictError(f"ttl_seconds must be between 1 and {MAX_TTL}")
    dec = _decision_dict(decision)
    if dec.get("action") not in (None, action):
        raise VerdictError("decision action does not match the requested action")
    if dec.get("subject_digest") not in (None, subject_digest):
        raise VerdictError("decision subject_digest does not match")
    if dec.get("policy_digest") not in (None, policy_digest):
        raise VerdictError("decision policy_digest does not match")
    issued = int(now) if now is not None else int(time.time())
    payload = {
        "schema": SCHEMA,
        "schema_version": SCHEMA_VERSION,
        "decision": dec,
        "subject_digest": subject_digest,
        "policy_digest": policy_digest,
        "action": action,
        "scope": scope,
        "scope_digest": scope_digest,
        "issued_at": issued,
        "not_after": issued + ttl_seconds,
    }
    try:
        signature = signer.sign(canonical_json_bytes(payload))
    except ValueError as ex:
        raise VerdictError(f"verdict payload is not canonicalizable: {ex}") from ex
    return {
        "schema": SCHEMA,
        "schema_version": SCHEMA_VERSION,
        "key_id": signer.key_id,
        "payload": payload,
        "signature": base64.b64encode(signature).decode("ascii"),
    }


def verify_verdict(
    record: Any,
    *,
    public_key: bytes,
    subject_digest: str,
    policy_digest: str,
    action: str,
    scope: str = "full",
    scope_digest: str = "",
    now: float | None = None,
    require_enforced: bool = True,
) -> dict[str, Any]:
    """Verify signature, binding and expiry; return {ok, reason, decision?}."""
    if not isinstance(record, Mapping):
        return {"ok": False, "reason": "record_not_object"}
    if record.get("schema") != SCHEMA or record.get("schema_version") != SCHEMA_VERSION:
        return {"ok": False, "reason": "unsupported_schema"}
    payload = record.get("payload")
    if not isinstance(payload, Mapping):
        return {"ok": False, "reason": "missing_payload"}
    try:
        sig = base64.b64decode(str(record.get("signature") or ""), validate=True)
    except (ValueError, TypeError):
        return {"ok": False, "reason": "signature_invalid"}
    try:
        payload_bytes = canonical_json_bytes(dict(payload))
    except (TypeError, ValueError):
        return {"ok": False, "reason": "payload_invalid"}
    if not ed25519_verify(bytes(public_key), payload_bytes, sig):
        return {"ok": False, "reason": "signature_invalid"}
    if payload.get("action") != action:
        return {"ok": False, "reason": "action_mismatch"}
    if payload.get("subject_digest") != subject_digest:
        return {"ok": False, "reason": "subject_mismatch"}
    if payload.get("policy_digest") != policy_digest:
        return {"ok": False, "reason": "policy_mismatch"}
    if payload.get("scope") != scope:
        return {"ok": False, "reason": "scope_mismatch"}
    if str(payload.get("scope_digest") or "") != str(scope_digest or ""):
        return {"ok": False, "reason": "scope_digest_mismatch"}
    issued = payload.get("issued_at")
    not_after = payload.get("not_after")
    if (
        isinstance(issued, bool)
        or not isinstance(issued, (int, float))
        or isinstance(not_after, bool)
        or not isinstance(not_after, (int, float))
    ):
        return {"ok": False, "reason": "validity_invalid"}
    clock = float(now) if now is not None else time.time()
    if clock + 60 < float(issued):
        return {"ok": False, "reason": "not_yet_valid"}
    if clock >= float(not_after):
        return {"ok": False, "reason": "expired"}
    decision = payload.get("decision")
    if not isinstance(decision, Mapping):
        return {"ok": False, "reason": "decision_invalid"}
    if decision.get("action") not in (None, action):
        return {"ok": False, "reason": "decision_action_mismatch"}
    if decision.get("subject_digest") != subject_digest:
        return {"ok": False, "reason": "decision_subject_mismatch"}
    if decision.get("policy_digest") != policy_digest:
        return {"ok": False, "reason": "decision_policy_mismatch"}
    if decision.get("outcome") not in OUTCOMES:
        return {"ok": False, "reason": "decision_outcome_invalid"}
    if require_enforced and decision.get("enforcement") != "enforced":
        return {"ok": False, "reason": "not_enforced"}
    valid_expiry, decision_not_after = _decision_not_after(decision)
    if not valid_expiry:
        return {"ok": False, "reason": "validity_invalid"}
    if decision_not_after is not None and clock >= decision_not_after:
        return {"ok": False, "reason": "expired", "expired_by": "decision"}
    return {
        "ok": True,
        "reason": "verified",
        "decision": dict(decision),
        "key_id": record.get("key_id"),
        "not_after": int(not_after),
    }


def public_key_for_key_file(path: str | Path) -> bytes:
    """Derive the Ed25519 public key from a local private-key file."""
    try:
        seed = load_private_seed(Path(path).read_text(encoding="utf-8"))
    except Exception as ex:
        raise VerdictError(f"cannot load verdict key: {ex}") from ex
    return ed25519_public_key(seed)


def signer_for_key_file(path: str | Path, *, issuer: str = "local") -> LocalKeySigner:
    try:
        return LocalKeySigner(
            load_private_seed(Path(path).read_text(encoding="utf-8")), issuer=issuer
        )
    except Exception as ex:
        raise VerdictError(f"cannot load verdict key: {ex}") from ex


class SignedVerdictCache:
    """Private local directory of signed verdict records keyed by exact decision inputs."""

    def __init__(self, root: str | Path):
        self.root = Path(root)
        self.root.mkdir(parents=True, exist_ok=True, mode=0o700)
        try:
            os.chmod(self.root, 0o700)
        except OSError:
            pass

    def _path(
        self,
        *,
        subject_digest: str,
        policy_digest: str,
        action: str,
        scope: str,
        scope_digest: str,
    ) -> Path:
        key = _cache_key(
            subject_digest=subject_digest,
            policy_digest=policy_digest,
            action=action,
            scope=scope,
            scope_digest=scope_digest,
        )
        return self.root / f"{key}.json"

    def put(
        self,
        decision: Any,
        *,
        signer: LocalKeySigner,
        subject_digest: str,
        policy_digest: str,
        action: str,
        scope: str = "full",
        scope_digest: str = "",
        ttl_seconds: int = DEFAULT_TTL,
        now: float | None = None,
    ) -> dict[str, Any]:
        record = sign_verdict(
            decision,
            signer=signer,
            subject_digest=subject_digest,
            policy_digest=policy_digest,
            action=action,
            scope=scope,
            scope_digest=scope_digest,
            ttl_seconds=ttl_seconds,
            now=now,
        )
        path = self._path(
            subject_digest=subject_digest,
            policy_digest=policy_digest,
            action=action,
            scope=scope,
            scope_digest=scope_digest,
        )
        tmp = path.with_name(path.name + ".tmp")
        tmp.write_text(json.dumps(record, sort_keys=True), encoding="utf-8")
        try:
            os.chmod(tmp, 0o600)
        except OSError:
            pass
        os.replace(tmp, path)
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass
        return record

    def get(
        self,
        *,
        public_key: bytes,
        subject_digest: str,
        policy_digest: str,
        action: str,
        scope: str = "full",
        scope_digest: str = "",
        now: float | None = None,
        require_enforced: bool = True,
    ) -> dict[str, Any]:
        path = self._path(
            subject_digest=subject_digest,
            policy_digest=policy_digest,
            action=action,
            scope=scope,
            scope_digest=scope_digest,
        )
        try:
            record = json.loads(path.read_text(encoding="utf-8"))
        except FileNotFoundError:
            return {"ok": False, "reason": "missing"}
        except (OSError, ValueError):
            return {"ok": False, "reason": "unreadable"}
        return verify_verdict(
            record,
            public_key=public_key,
            subject_digest=subject_digest,
            policy_digest=policy_digest,
            action=action,
            scope=scope,
            scope_digest=scope_digest,
            now=now,
            require_enforced=require_enforced,
        )

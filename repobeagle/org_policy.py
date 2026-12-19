"""Signed, versioned organization policy bundles, tenant isolation and policy cache (T28).

Bundles are canonical JSON signed with Ed25519 against pinned trust roots that must
be bootstrapped outside scanned targets. Verification enforces issuer, audience,
platform/project/tenant scope, validity, minimum scanner/ruleset, signer identities,
approved registries, action requirements, permitted exception issuers, maximum
exception lifetime, key rotation, revocation and rollback protection. The cache keeps
the last acceptable policy per tenant with explicit freshness and optional offline
grace. Missing mandatory policy holds actions instead of silently allowing them.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import tempfile
import time
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from .core import VERSION
from .receipts import (
    CanonicalizationError,
    LocalKeySigner,
    TrustStore,
    canonical_json_bytes,
    ed25519_verify,
)

BUNDLE_SCHEMA = "repobeagle-org-policy-bundle"
BUNDLE_VERSION = 1
MAX_BUNDLE_BYTES = 2_000_000


class OrgPolicyError(Exception):
    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code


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


def _vt(v: Any) -> tuple[int, ...]:
    return tuple(int(x) for x in re.findall(r"\d+", str(v))[:4] or [0])


def _compare_versions(have: Any, need: Any) -> bool:
    h, n = _vt(have), _vt(need)
    ln = max(len(h), len(n))
    return h + (0,) * (ln - len(h)) >= n + (0,) * (ln - len(n))


def _scope_matches(value: Any, requested: Any) -> bool:
    if value is None or value == "*" or value == ["*"]:
        return True
    if isinstance(value, str):
        return requested is not None and str(requested) == value
    if isinstance(value, (list, tuple)):
        return requested is not None and str(requested) in [str(v) for v in value]
    return False


def build_bundle(
    *,
    bundle_id: str,
    organization: str,
    tenant: str | None = None,
    issuer: str,
    audience: str | list[str] = "*",
    platform: str | list[str] = "*",
    project: str | list[str] = "*",
    sequence: int = 1,
    issued_at: str | None = None,
    expires_at: str | None = None,
    ttl_seconds: int = 86400,
    min_scanner_version: str = "",
    min_ruleset_version: str = "",
    approved_registries: list[str] | None = None,
    signer_identities: list[str] | None = None,
    action_requirements: Mapping[str, Any] | None = None,
    permitted_exception_issuers: list[str] | None = None,
    max_exception_lifetime_seconds: int = 86400,
    rules: Mapping[str, str] | None = None,
    allowed_hosts: list[str] | None = None,
    allow_local_refinements: bool = False,
    offline_grace_seconds: int = 0,
    revoked: bool = False,
    now: float | None = None,
) -> dict[str, Any]:
    t = float(now) if now is not None else time.time()
    issued = issued_at or time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(t))
    expires = expires_at or time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(t + ttl_seconds))
    doc: dict[str, Any] = {
        "schema": BUNDLE_SCHEMA,
        "schema_version": BUNDLE_VERSION,
        "bundle_id": bundle_id,
        "organization": organization,
        "tenant": tenant or organization,
        "issuer": issuer,
        "audience": audience,
        "platform": platform,
        "project": project,
        "sequence": int(sequence),
        "issued_at": issued,
        "expires_at": expires,
        "min_scanner_version": min_scanner_version,
        "min_ruleset_version": min_ruleset_version,
        "approved_registries": list(approved_registries or []),
        "signer_identities": list(signer_identities or []),
        "action_requirements": {str(k): dict(v) for k, v in (action_requirements or {}).items()},
        "permitted_exception_issuers": list(permitted_exception_issuers or []),
        "max_exception_lifetime_seconds": int(max_exception_lifetime_seconds),
        "rules": dict(rules or {}),
        "allowed_hosts": list(allowed_hosts or []),
        "allow_local_refinements": bool(allow_local_refinements),
        "offline_grace_seconds": int(offline_grace_seconds),
        "revoked": bool(revoked),
    }
    return doc


def bundle_payload_bytes(doc: Mapping[str, Any]) -> bytes:
    return canonical_json_bytes({k: v for k, v in doc.items() if k != "signature"})


def sign_bundle(doc: Mapping[str, Any], signer: LocalKeySigner) -> dict[str, Any]:
    out = {k: v for k, v in doc.items() if k != "signature"}
    payload = canonical_json_bytes(out)
    sig = signer.sign(payload)
    out["signature"] = {
        "alg": "ed25519",
        "key_id": signer.key_id,
        "issuer": signer.issuer,
        "payload_sha256": "sha256:" + hashlib.sha256(payload).hexdigest(),
        "signature": __import__("base64").b64encode(sig).decode("ascii"),
    }
    return out


def verify_bundle(
    doc: Mapping[str, Any] | bytes | str,
    trust: TrustStore,
    *,
    audience: str | None = None,
    platform: str | None = None,
    project: str | None = None,
    tenant: str | None = None,
    now: float | None = None,
    current_sequence: int | None = None,
    current_sha256: str | None = None,
    client_version: str = VERSION,
    ruleset_version: str | None = None,
    offline_grace_seconds: int | None = None,
) -> dict[str, Any]:
    t = float(now) if now is not None else time.time()
    result: dict[str, Any] = {
        "valid": False,
        "authentic": False,
        "trust": False,
        "scope_ok": False,
        "fresh": False,
        "freshness": "unknown",
        "rollback": False,
        "replay": False,
        "revoked": False,
        "grace": False,
        "sequence": None,
        "bundle_sha256": None,
        "reasons": [],
        "payload": None,
    }
    reasons: list[str] = result["reasons"]
    if isinstance(doc, (bytes, str)):
        raw = doc.encode("utf-8") if isinstance(doc, str) else bytes(doc)
        if len(raw) > MAX_BUNDLE_BYTES:
            reasons.append("bundle_too_large")
            return result
        try:
            bundle = json.loads(raw.decode("utf-8"))
        except Exception:
            reasons.append("bundle_not_json")
            return result
    elif isinstance(doc, Mapping):
        bundle = dict(doc)
    else:
        reasons.append("bundle_invalid")
        return result
    if (
        not isinstance(bundle, dict)
        or bundle.get("schema") != BUNDLE_SCHEMA
        or bundle.get("schema_version") != BUNDLE_VERSION
    ):
        reasons.append("unsupported_bundle_schema")
        return result
    result["payload"] = bundle
    try:
        seq = int(bundle.get("sequence", ""))
    except (TypeError, ValueError):
        reasons.append("invalid_sequence")
        return result
    result["sequence"] = seq
    try:
        payload_bytes = bundle_payload_bytes(bundle)
    except CanonicalizationError as ex:
        reasons.append(f"canonicalization_error:{ex}")
        return result
    sha = "sha256:" + hashlib.sha256(payload_bytes).hexdigest()
    result["bundle_sha256"] = sha
    signature = bundle["signature"] if isinstance(bundle.get("signature"), Mapping) else {}
    if signature.get("payload_sha256") and signature.get("payload_sha256") != sha:
        reasons.append("bundle_integrity_mismatch")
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
    else:
        result["authentic"] = len(sig) == 64 and ed25519_verify(
            rec["public_key"], payload_bytes, sig
        )
        if not result["authentic"]:
            reasons.append("signature_invalid")
        trust_ok, _status, why = trust.check(
            key_id, now=t, issued_at=_parse_iso(bundle.get("issued_at"))
        )
        result["trust"] = trust_ok
        if not trust_ok:
            reasons.append(why)
        # issuer and signer identity bindings
        if rec.get("issuer") and str(rec["issuer"]) != str(bundle.get("issuer") or ""):
            result["trust"] = False
            reasons.append("issuer_mismatch")
        identities = bundle.get("signer_identities") or []
        if (
            identities
            and key_id not in identities
            and str(signature.get("issuer") or bundle.get("issuer")) not in identities
        ):
            result["trust"] = False
            reasons.append("signer_identity_not_permitted")
    if bundle.get("revoked") is True:
        result["revoked"] = True
        reasons.append("policy_revoked")
    # scope checks
    scope_ok = True
    if not _scope_matches(bundle.get("audience"), audience):
        scope_ok = False
        reasons.append("audience_mismatch")
    if not _scope_matches(bundle.get("platform"), platform):
        scope_ok = False
        reasons.append("platform_mismatch")
    if not _scope_matches(bundle.get("project"), project):
        scope_ok = False
        reasons.append("project_mismatch")
    bundle_tenant = bundle.get("tenant") or bundle.get("organization")
    if not _scope_matches(bundle_tenant, tenant):
        scope_ok = False
        reasons.append("tenant_mismatch")
    result["scope_ok"] = scope_ok
    # minimum client/ruleset
    min_scanner = bundle.get("min_scanner_version")
    if min_scanner and not _compare_versions(client_version, min_scanner):
        reasons.append("unsupported_old_client")
    min_ruleset = bundle.get("min_ruleset_version")
    if (
        min_ruleset
        and ruleset_version is not None
        and not _compare_versions(ruleset_version, min_ruleset)
    ):
        reasons.append("ruleset_too_old")
    # validity and offline grace
    issued_at = _parse_iso(bundle.get("issued_at"))
    expires_at = _parse_iso(bundle.get("expires_at"))
    grace = int(
        offline_grace_seconds
        if offline_grace_seconds is not None
        else (bundle.get("offline_grace_seconds") or 0)
    )
    if issued_at is None or expires_at is None:
        result["freshness"] = "unknown"
        reasons.append("policy_freshness_unknown")
    elif t < issued_at - 300:
        result["freshness"] = "not_yet_valid"
        reasons.append("policy_not_yet_valid")
    elif t > expires_at:
        if grace > 0 and t <= expires_at + grace:
            result["freshness"] = "grace"
            result["grace"] = True
            result["fresh"] = True
        else:
            result["freshness"] = "expired"
            reasons.append("policy_expired")
    else:
        result["freshness"] = "fresh"
        result["fresh"] = True
    # rollback / replay
    if current_sequence is not None:
        if seq < int(current_sequence):
            result["rollback"] = True
            reasons.append("policy_rollback")
        elif seq == int(current_sequence):
            if current_sha256 and sha == current_sha256:
                result["replay"] = True
            elif current_sha256 and sha != current_sha256:
                result["rollback"] = True
                reasons.append("policy_sequence_conflict")
    result["valid"] = bool(
        result["authentic"]
        and result["trust"]
        and result["scope_ok"]
        and not result["revoked"]
        and result["fresh"]
        and not result["rollback"]
        and "unsupported_old_client" not in reasons
        and "ruleset_too_old" not in reasons
    )
    return result


def validate_exception(
    exception: Mapping[str, Any], bundle: Mapping[str, Any], *, now: float | None = None
) -> dict[str, Any]:
    t = float(now) if now is not None else time.time()
    reasons: list[str] = []
    issuer = str(exception.get("issuer") or "")
    permitted = bundle.get("permitted_exception_issuers") or []
    if permitted and issuer not in [str(p) for p in permitted]:
        reasons.append("exception_issuer_not_permitted")
    if not issuer:
        reasons.append("exception_issuer_missing")
    issued = _parse_iso(exception.get("issued_at"))
    expires = _parse_iso(exception.get("expires_at"))
    if expires is None:
        reasons.append("exception_expiry_missing")
    elif t > expires:
        reasons.append("exception_expired")
    max_life = int(bundle.get("max_exception_lifetime_seconds") or 0)
    if (
        issued is not None
        and expires is not None
        and max_life > 0
        and (expires - issued) > max_life
    ):
        reasons.append("exception_lifetime_exceeds_policy")
    for field in ("digest", "action", "tenant"):
        if bundle.get(f"require_exception_{field}") and not exception.get(field):
            reasons.append(f"exception_{field}_missing")
    return {"valid": not reasons, "reasons": reasons, "issuer": issuer}


def default_cache_root() -> Path:
    state = os.environ.get("XDG_STATE_HOME")
    if state:
        return Path(state) / "repobeagle" / "org-policy"
    return Path(os.environ.get("HOME") or "/tmp") / ".local" / "state" / "repobeagle" / "org-policy"


class OrgPolicyCache:
    """Per-tenant last-acceptable policy cache with explicit freshness and rollback checks."""

    def __init__(self, root: str | Path | None = None, *, tenant: str = "default"):
        self.root = Path(root) if root is not None else default_cache_root()
        self.tenant = re.sub(r"[^A-Za-z0-9_.-]+", "_", tenant or "default") or "default"
        self.dir = self.root / self.tenant
        self.dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        try:
            os.chmod(self.root, 0o700)
            os.chmod(self.dir, 0o700)
        except OSError:
            pass
        self.path = self.dir / "policy.json"
        self.meta_path = self.dir / "meta.json"

    def _atomic_write(self, path: Path, data: bytes) -> None:
        fd, tmp = tempfile.mkstemp(prefix=".tmp-", dir=str(self.dir))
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

    def meta(self) -> dict[str, Any]:
        try:
            doc = json.loads(self.meta_path.read_text(encoding="utf-8"))
            return doc if isinstance(doc, dict) else {}
        except (OSError, ValueError):
            return {}

    def load(
        self, *, now: float | None = None, offline_grace_seconds: int | None = None
    ) -> dict[str, Any]:
        t = float(now) if now is not None else time.time()
        meta = self.meta()
        try:
            bundle = (
                json.loads(self.path.read_text(encoding="utf-8")) if self.path.is_file() else None
            )
        except (OSError, ValueError):
            bundle = None
        if not isinstance(bundle, dict):
            return {
                "available": False,
                "fresh": False,
                "stale": True,
                "hold": True,
                "reason": "mandatory_policy_missing",
                "bundle": None,
                "meta": meta,
            }
        expires = _parse_iso(bundle.get("expires_at"))
        grace = int(
            offline_grace_seconds
            if offline_grace_seconds is not None
            else (bundle.get("offline_grace_seconds") or 0)
        )
        if expires is None:
            freshness = "unknown"
            fresh = False
        elif t > expires:
            if grace > 0 and t <= expires + grace:
                freshness = "grace"
                fresh = True
            else:
                freshness = "expired"
                fresh = False
        else:
            freshness = "fresh"
            fresh = True
        return {
            "available": True,
            "fresh": fresh,
            "stale": freshness in ("expired", "unknown"),
            "freshness": freshness,
            "age_seconds": (t - expires) if expires is not None else None,
            "hold": not fresh,
            "reason": ""
            if fresh
            else ("policy_expired" if freshness == "expired" else "policy_freshness_unknown"),
            "bundle": bundle,
            "meta": meta,
        }

    def accept(
        self,
        doc: Mapping[str, Any] | bytes | str,
        trust: TrustStore,
        *,
        audience: str | None = None,
        platform: str | None = None,
        project: str | None = None,
        tenant: str | None = None,
        now: float | None = None,
        client_version: str = VERSION,
        ruleset_version: str | None = None,
        offline_grace_seconds: int | None = None,
    ) -> dict[str, Any]:
        t = float(now) if now is not None else time.time()
        meta = self.meta()
        current_seq = meta.get("sequence")
        current_sha = meta.get("bundle_sha256")
        verify = verify_bundle(
            doc,
            trust,
            audience=audience,
            platform=platform,
            project=project,
            tenant=tenant or self.tenant,
            now=t,
            current_sequence=int(current_seq) if current_seq is not None else None,
            current_sha256=current_sha,
            client_version=client_version,
            ruleset_version=ruleset_version,
            offline_grace_seconds=offline_grace_seconds,
        )
        if not verify["valid"]:
            return {
                "accepted": False,
                "reason": verify["reasons"][0] if verify["reasons"] else "invalid_policy",
                "verification": {k: v for k, v in verify.items() if k != "payload"},
            }
        if verify.get("replay"):
            return {
                "accepted": True,
                "replay": True,
                "sequence": verify["sequence"],
                "bundle_sha256": verify["bundle_sha256"],
                "freshness": verify["freshness"],
            }
        bundle = verify["payload"]
        # ensure cached payload remains canonical/signed bytes
        stored = json.dumps(bundle, sort_keys=True, separators=(",", ":")).encode("utf-8")
        self._atomic_write(self.path, stored)
        new_meta = {
            "tenant": self.tenant,
            "sequence": verify["sequence"],
            "bundle_sha256": verify["bundle_sha256"],
            "accepted_at": t,
            "freshness": verify["freshness"],
            "expires_at": bundle.get("expires_at"),
            "bundle_id": bundle.get("bundle_id"),
        }
        self._atomic_write(
            self.meta_path, json.dumps(new_meta, sort_keys=True, indent=2).encode("utf-8")
        )
        return {
            "accepted": True,
            "replay": False,
            "sequence": verify["sequence"],
            "bundle_sha256": verify["bundle_sha256"],
            "freshness": verify["freshness"],
            "grace": verify["grace"],
        }


def _path_inside_target(path: Path, target_roots: list[str | Path] | None) -> bool:
    try:
        real = path.resolve(strict=True)
    except OSError:
        return False
    for root in target_roots or []:
        try:
            rp = Path(root).resolve(strict=True)
        except OSError:
            continue
        if real == rp or rp in real.parents:
            return True
    return False


def load_org_policy(
    *,
    bundle_path: str | Path | None = None,
    trust_path: str | Path | None = None,
    cache_root: str | Path | None = None,
    tenant: str | None = None,
    audience: str | None = None,
    platform: str | None = None,
    project: str | None = None,
    now: float | None = None,
    client_version: str = VERSION,
    ruleset_version: str | None = None,
    required: bool | None = None,
    offline_grace_seconds: int | None = None,
    target_roots: list[str | Path] | None = None,
    env: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    """Resolve an organization policy from a signed bundle and/or per-tenant cache."""
    env = env if env is not None else os.environ
    bundle_path = bundle_path or env.get("BEAGLE_ORG_POLICY_BUNDLE")
    trust_path = trust_path or env.get("BEAGLE_ORG_POLICY_TRUST")
    cache_root = cache_root or env.get("BEAGLE_ORG_POLICY_CACHE")
    tenant = (
        tenant or env.get("BEAGLE_ORG_TENANT") or env.get("BEAGLE_ORG_POLICY_TENANT") or "default"
    )
    audience = audience or env.get("BEAGLE_ORG_AUDIENCE")
    platform = platform or env.get("BEAGLE_ORG_PLATFORM")
    project = project or env.get("BEAGLE_ORG_PROJECT")
    if required is None:
        required = str(env.get("BEAGLE_ORG_POLICY_REQUIRED", "")).lower() in (
            "1",
            "true",
            "yes",
            "on",
        )
    if offline_grace_seconds is None and env.get("BEAGLE_ORG_OFFLINE_GRACE"):
        try:
            offline_grace_seconds = int(env["BEAGLE_ORG_OFFLINE_GRACE"])
        except ValueError:
            offline_grace_seconds = None
    if (
        not bundle_path
        and not trust_path
        and not cache_root
        and not required
        and not env.get("BEAGLE_ORG_POLICY_BUNDLE")
    ):
        return {
            "configured": False,
            "hold": False,
            "available": False,
            "context_doc": None,
            "freshness": None,
            "bundle": None,
            "reasons": [],
        }
    if bundle_path and target_roots and _path_inside_target(Path(bundle_path), target_roots):
        return {
            "configured": True,
            "hold": True,
            "available": False,
            "context_doc": None,
            "freshness": None,
            "bundle": None,
            "reasons": ["policy_bundle_inside_target"],
            "reason": "policy_bundle_inside_target",
        }
    if trust_path and target_roots and _path_inside_target(Path(trust_path), target_roots):
        return {
            "configured": True,
            "hold": True,
            "available": False,
            "context_doc": None,
            "freshness": None,
            "bundle": None,
            "reasons": ["trust_roots_inside_target"],
            "reason": "trust_roots_inside_target",
        }
    trust = None
    if trust_path:
        try:
            trust = TrustStore.from_file(trust_path)
        except Exception as ex:
            return {
                "configured": True,
                "hold": True,
                "available": False,
                "context_doc": None,
                "freshness": None,
                "bundle": None,
                "reasons": [f"trust_store_error:{ex}"],
                "reason": "trust_store_error",
            }
    cache = OrgPolicyCache(cache_root, tenant=tenant)
    accepted = None
    if bundle_path and trust is not None:
        try:
            raw = Path(bundle_path).read_bytes()
        except OSError as ex:
            accepted = {"accepted": False, "reason": f"bundle_read_error:{ex}"}
        else:
            accepted = cache.accept(
                raw,
                trust,
                audience=audience,
                platform=platform,
                project=project,
                tenant=tenant,
                now=now,
                client_version=client_version,
                ruleset_version=ruleset_version,
                offline_grace_seconds=offline_grace_seconds,
            )
    loaded = cache.load(now=now, offline_grace_seconds=offline_grace_seconds)
    hold = bool(loaded.get("hold"))
    had_cache = bool(loaded.get("available"))
    reasons = list(loaded.get("reasons") or [])
    available = bool(loaded.get("available"))
    bundle_for_use = loaded.get("bundle")
    freshness = loaded.get("freshness")
    stale = bool(loaded.get("stale"))
    grace = freshness == "grace"
    cache_meta = loaded["meta"] if isinstance(loaded.get("meta"), dict) else {}
    # A cached policy is never trusted on freshness alone: revalidate its signature, current
    # trust roots, revocation/rotation, audience/platform/project/tenant scope, versions and
    # replay/rollback identity against the current context on every read.
    if available:
        if trust is None:
            available = False
            hold = True
            reasons.append("trust_store_missing_for_cached_policy")
            bundle_for_use = None
        else:
            try:
                cache_verify = verify_bundle(
                    bundle_for_use if bundle_for_use is not None else {},
                    trust,
                    audience=audience,
                    platform=platform,
                    project=project,
                    tenant=tenant,
                    now=now,
                    current_sequence=cache_meta.get("sequence"),
                    current_sha256=cache_meta.get("bundle_sha256"),
                    client_version=client_version,
                    ruleset_version=ruleset_version,
                    offline_grace_seconds=offline_grace_seconds,
                )
            except Exception as ex:
                cache_verify = {"valid": False, "reasons": [f"cache_verification_error:{ex}"]}
            if not cache_verify.get("valid"):
                available = False
                hold = True
                bundle_for_use = None
                for why in cache_verify.get("reasons") or ["cached_policy_invalid"]:
                    if why not in reasons:
                        reasons.append(f"cached_policy:{why}")
            else:
                freshness = cache_verify.get("freshness") or freshness
                grace = bool(cache_verify.get("grace"))
                stale = freshness in ("expired", "unknown", "not_yet_valid")
                if not cache_verify.get("fresh"):
                    hold = True
    if accepted is not None and not accepted.get("accepted"):
        reason = str(accepted.get("reason") or "bundle_rejected")
        reasons.append(reason)
        # A temporary read failure may fall back to an authenticated, fresh cache; an explicit
        # verification/scope/trust/rollback failure must hold instead of keeping stale authority.
        if not reason.startswith("bundle_read_error:"):
            available = False
            bundle_for_use = None
            hold = True
    explicit_failure = bool(
        accepted is not None
        and not accepted.get("accepted")
        and not str(accepted.get("reason") or "").startswith("bundle_read_error:")
    )
    if not available and required:
        hold = True
        reasons.append("mandatory_policy_missing")
    elif not available:
        hold = explicit_failure or (had_cache and hold)
    return {
        "configured": True,
        "hold": hold,
        "available": available,
        "freshness": freshness,
        "stale": stale,
        "grace": grace,
        "bundle": bundle_for_use if available else None,
        "meta": loaded.get("meta"),
        "accepted": accepted,
        "reasons": reasons,
        "reason": (reasons[0] if reasons else "") or loaded.get("reason") or "",
        "cache_path": str(cache.path),
        "tenant": tenant,
    }


def bundle_to_policy_doc(
    bundle: Mapping[str, Any], *, organization: str | None = None, digest: str | None = None
) -> dict[str, Any]:
    """Convert a verified bundle into the PolicyContext document shape."""
    actions: dict[str, Any] = {}
    for action, spec in (bundle.get("action_requirements") or {}).items():
        if not isinstance(spec, Mapping):
            continue
        entry: dict[str, Any] = {}
        if spec.get("deny") is True:
            entry["deny"] = True
        if spec.get("required_checks"):
            entry["required_checks"] = list(spec["required_checks"])
        if spec.get("allowed_loader"):
            entry["allowed_loader"] = spec["allowed_loader"]
        if spec.get("reason"):
            entry["reason"] = spec["reason"]
        actions[str(action)] = entry
    payload_digest = digest or (
        "sha256:" + hashlib.sha256(bundle_payload_bytes(bundle)).hexdigest()
    )
    return {
        "policy_id": bundle.get("bundle_id") or "org-policy",
        "organization": organization or bundle.get("organization") or bundle.get("tenant") or "",
        "issued_at": bundle.get("issued_at"),
        "expires_at": bundle.get("expires_at"),
        "actions": actions,
        "rules": dict(bundle.get("rules") or {}),
        "suppressions": [],
        "allowed_hosts": list(bundle.get("approved_registries") or []) or None,
        "allowed_capabilities": None,
        "limits": {},
        "min_required_checks": [],
        "allow_target_waivers": False,
        "allow_local_refinements": bool(bundle.get("allow_local_refinements", False)),
        "require_signature": True,
        "signer": str((bundle.get("signature") or {}).get("key_id") or ""),
        "digest": payload_digest,
        "offline_grace_seconds": bundle.get("offline_grace_seconds", 0),
        "permitted_exception_issuers": list(bundle.get("permitted_exception_issuers") or []),
        "max_exception_lifetime_seconds": int(bundle.get("max_exception_lifetime_seconds") or 0),
        "annotations": {
            "org_bundle": True,
            "bundle_id": bundle.get("bundle_id"),
            "tenant": bundle.get("tenant"),
        },
    }

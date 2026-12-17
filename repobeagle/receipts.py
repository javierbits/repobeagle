"""Signed receipts and offline verification (T25).

A receipt payload is distinct from signed reports/badges. It is serialized with a
reviewed canonical JSON implementation (RFC 8785-style key ordering, UTF-8, no
floats), signed as exact deterministic bytes (Ed25519), and carried with a separate
bundle. Offline verification is pure local code: it never installs cosign, invokes
a subprocess or contacts the network. Cryptographic validity, trust, byte match,
policy compatibility and freshness are reported separately.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import os
import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

SCHEMA = "repobeagle-receipt"
SCHEMA_VERSION = 1
BUNDLE_SCHEMA = "repobeagle-receipt-bundle"
BUNDLE_VERSION = 1
SIGNATURE_ALG = "ed25519"
MAX_SAFE_INT = 2**53 - 1

# --- Ed25519 (RFC 8032) pure stdlib implementation ------------------------------------
_P = 2**255 - 19
_L = 2**252 + 27742317777372353535851937790883648493
_D = (-121665 * pow(121666, _P - 2, _P)) % _P
_I = pow(2, (_P - 1) // 4, _P)


def _xrecover(y: int) -> int:
    xx = (y * y - 1) * pow(_D * y * y + 1, _P - 2, _P) % _P
    x = pow(xx, (_P + 3) // 8, _P)
    if (x * x - xx) % _P != 0:
        x = x * _I % _P
    if x % 2:
        x = _P - x
    return x


_BY = 4 * pow(5, _P - 2, _P) % _P
_B = (_xrecover(_BY), _BY)


def _edwards(P: tuple[int, int], Q: tuple[int, int]) -> tuple[int, int]:
    x1, y1 = P
    x2, y2 = Q
    inv1 = pow((1 + _D * x1 * x2 * y1 * y2) % _P, _P - 2, _P)
    inv2 = pow((1 - _D * x1 * x2 * y1 * y2) % _P, _P - 2, _P)
    return ((x1 * y2 + x2 * y1) * inv1 % _P, (y1 * y2 + x1 * x2) * inv2 % _P)


def _scalarmult(P: tuple[int, int], e: int) -> tuple[int, int]:
    Q = (0, 1)
    R = P
    while e > 0:
        if e & 1:
            Q = _edwards(Q, R)
        R = _edwards(R, R)
        e >>= 1
    return Q


def _encodepoint(P: tuple[int, int]) -> bytes:
    x, y = P
    bits = [(y >> i) & 1 for i in range(255)] + [x & 1]
    return bytes(sum(bits[8 * i + j] << j for j in range(8)) for i in range(32))


def _decodepoint(s: bytes) -> tuple[int, int]:
    if len(s) != 32:
        raise ValueError("point must be 32 bytes")
    y = int.from_bytes(s, "little") & ((1 << 255) - 1)
    if y >= _P:
        raise ValueError("invalid point encoding")
    x = _xrecover(y)
    if (x & 1) != (s[31] >> 7):
        x = _P - x
    if x == _P:
        raise ValueError("noncanonical sign of zero")
    P = (x, y)
    if (-x * x + y * y - 1 - _D * x * x * y * y) % _P != 0:
        raise ValueError("point not on curve")
    return P


def _h(m: bytes) -> bytes:
    return hashlib.sha512(m).digest()


def ed25519_public_key(seed: bytes) -> bytes:
    if len(seed) != 32:
        raise ValueError("Ed25519 seed must be 32 bytes")
    h = _h(seed)
    a = int.from_bytes(h[:32], "little")
    a &= (1 << 254) - 8
    a |= 1 << 254
    return _encodepoint(_scalarmult(_B, a))


def ed25519_sign(seed: bytes, message: bytes) -> bytes:
    if len(seed) != 32:
        raise ValueError("Ed25519 seed must be 32 bytes")
    h = _h(seed)
    a = int.from_bytes(h[:32], "little")
    a &= (1 << 254) - 8
    a |= 1 << 254
    prefix = h[32:]
    A = _encodepoint(_scalarmult(_B, a))
    r = int.from_bytes(_h(prefix + message), "little") % _L
    R = _encodepoint(_scalarmult(_B, r))
    k = int.from_bytes(_h(R + A + message), "little") % _L
    S = (r + k * a) % _L
    return R + S.to_bytes(32, "little")


def ed25519_verify(public_key: bytes, message: bytes, signature: bytes) -> bool:
    if not all(isinstance(v, bytes) for v in (public_key, message, signature)):
        return False
    if len(public_key) != 32 or len(signature) != 64:
        return False
    try:
        A = _decodepoint(public_key)
        R = _decodepoint(signature[:32])
    except ValueError:
        return False
    S = int.from_bytes(signature[32:], "little")
    if S >= _L:
        return False
    for point in (A, R):
        if point == (0, 1) or _scalarmult(point, _L) != (0, 1):
            return False
    k = int.from_bytes(_h(signature[:32] + public_key + message), "little") % _L
    return _encodepoint(_scalarmult(_B, S)) == _encodepoint(_edwards(R, _scalarmult(A, k)))


# --- key encoding ---------------------------------------------------------------------
_PKCS8_PREFIX = bytes.fromhex("302e020100300506032b657004220420")
_SPKI_PREFIX = bytes.fromhex("302a300506032b6570032100")


def _pem_body(text: str) -> bytes:
    lines = [
        ln.strip() for ln in text.strip().splitlines() if ln.strip() and not ln.startswith("-----")
    ]
    return base64.b64decode("".join(lines))


def load_private_seed(source: str | Path | bytes) -> bytes:
    if isinstance(source, (bytes, bytearray)):
        raw = bytes(source)
    else:
        text = str(source)
        if "BEGIN" in text:
            der = _pem_body(text)
            if der.startswith(_PKCS8_PREFIX) and len(der) == len(_PKCS8_PREFIX) + 32:
                return der[len(_PKCS8_PREFIX) :]
            if len(der) == 32:
                return der
            raise ValueError("unsupported Ed25519 private key PEM")
        path = Path(text)
        if path.is_file():
            return load_private_seed(path.read_text(encoding="utf-8"))
        try:
            raw = bytes.fromhex(text)
        except ValueError:
            raw = base64.b64decode(text)
    if len(raw) != 32:
        raise ValueError("Ed25519 private key must be a 32-byte seed")
    return raw


def load_public_key(source: str | Path | bytes) -> bytes:
    if isinstance(source, (bytes, bytearray)):
        raw = bytes(source)
    else:
        text = str(source)
        if "BEGIN" in text:
            der = _pem_body(text)
            if der.startswith(_SPKI_PREFIX) and len(der) == len(_SPKI_PREFIX) + 32:
                return der[len(_SPKI_PREFIX) :]
            if len(der) == 32:
                return der
            raise ValueError("unsupported Ed25519 public key PEM")
        path = Path(text)
        if path.is_file():
            return load_public_key(path.read_text(encoding="utf-8"))
        try:
            raw = bytes.fromhex(text)
        except ValueError:
            raw = base64.b64decode(text)
    if len(raw) != 32:
        raise ValueError("Ed25519 public key must be 32 bytes")
    return raw


def key_id_for(public_key: bytes) -> str:
    return "ed25519:" + hashlib.sha256(public_key).hexdigest()[:16]


# --- canonicalization and sanitization ------------------------------------------------
class CanonicalizationError(ValueError):
    pass


def _utf16_key(key: str) -> bytes:
    if not isinstance(key, str):
        raise CanonicalizationError("object keys must be strings")
    try:
        return key.encode("utf-16-be")
    except UnicodeEncodeError as exc:
        raise CanonicalizationError("invalid unicode key") from exc


def canonical_json_bytes(value: Any) -> bytes:
    """Deterministic canonical JSON (RFC 8785-style): UTF-16 key order, UTF-8, no floats."""

    def check(v: Any, depth: int = 0) -> Any:
        if depth > 64:
            raise CanonicalizationError("canonical JSON nesting too deep")
        if v is None or isinstance(v, bool):
            return v
        if isinstance(v, int):
            if abs(v) > MAX_SAFE_INT:
                raise CanonicalizationError("integer outside IEEE-754 safe range")
            return v
        if isinstance(v, float):
            raise CanonicalizationError("floats are not allowed in canonical receipts")
        if isinstance(v, str):
            try:
                v.encode("utf-8")
            except UnicodeEncodeError as ex:
                raise CanonicalizationError("invalid unicode string") from ex
            return v
        if isinstance(v, (list, tuple)):
            return [check(x, depth + 1) for x in v]
        if isinstance(v, dict):
            out = {}
            for k in sorted(v.keys(), key=_utf16_key):
                if not isinstance(k, str):
                    raise CanonicalizationError("object keys must be strings")
                out[k] = check(v[k], depth + 1)
            return out
        raise CanonicalizationError(f"unsupported type {type(v).__name__}")

    checked = check(value)
    # json.dumps with sort_keys=False preserves the UTF-16 ordering inserted above.
    return json.dumps(
        checked,
        sort_keys=False,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")


SENSITIVE_KEY_RE = re.compile(
    r"(?i)(token|secret|password|passwd|credential|authorization|cookie|api[_-]?key|private[_-]?key|^snippet$|^snippets$|^raw$|^content$|^url$|^urls$|transient[_-]?url|download[_-]?url)"
)
HOME_PATH_RE = re.compile(r"(?:(?:/home|/Users)/[^/\s\"']+|[A-Za-z]:\\Users\\[^\\\s\"']+)")
URL_QUERY_RE = re.compile(r"(https?://[^\s?#\"']+)[?#][^\s\"']*")


def sanitize_value(value: Any) -> Any:
    if isinstance(value, dict):
        out = {}
        for k, v in value.items():
            if not isinstance(k, str) or SENSITIVE_KEY_RE.search(k):
                continue
            out[k] = sanitize_value(v)
        return out
    if isinstance(value, list):
        return [sanitize_value(x) for x in value]
    if isinstance(value, str):
        text = HOME_PATH_RE.sub("<redacted-home>", value)
        text = URL_QUERY_RE.sub(r"\1", text)
        return text
    return value


REQUIRED_PAYLOAD_FIELDS = (
    "canonical_origin",
    "resolved_revision",
    "artifact_digest",
    "manifest_digest",
    "component_graph_digest",
    "dependency_graph_digest",
    "report_fingerprint",
    "scanner_versions",
    "image",
    "parser_versions",
    "ruleset",
    "inspection_depth",
    "policy_digest",
    "action",
    "result",
    "enforcement_state",
    "observed_integrity",
    "exceptions",
    "issued_at",
    "expires_at",
    "signer_reference",
)


def _iso(ts: float) -> str:
    return datetime.fromtimestamp(float(ts), tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _parse_iso(value: str | None) -> float | None:
    if not isinstance(value, str) or not value:
        return None
    try:
        dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.timestamp()
    except ValueError:
        return None


DIGEST_RE = re.compile(r"^(sha256:[0-9a-f]{64}|sha512:[0-9a-f]{128})$")


def validate_digest(value: Any, *, required: bool = False, field: str = "digest") -> str:
    text = str(value or "")
    if not text:
        if required:
            raise ValueError(f"{field} is required")
        return ""
    if not DIGEST_RE.fullmatch(text):
        raise ValueError(f"{field} must be sha256:<64 hex> or sha512:<128 hex>")
    return text


def build_receipt_payload(
    *,
    canonical_origin: str,
    resolved_revision: str,
    artifact_digest: str,
    manifest_digest: str = "",
    component_graph_digest: str = "",
    dependency_graph_digest: str = "",
    report_fingerprint: str = "",
    scanner_versions: Mapping[str, Any] | None = None,
    image: str = "",
    parser_versions: Mapping[str, Any] | None = None,
    ruleset: str = "",
    inspection_depth: str = "static",
    policy_digest: str = "",
    action: str = "download",
    result: str = "ALLOW",
    enforcement_state: str = "enforced",
    observed_integrity: Mapping[str, Any] | None = None,
    exceptions: Iterable[Mapping[str, Any]] | None = None,
    issued_at: str | None = None,
    expires_at: str | None = None,
    ttl_seconds: int = 86400,
    now: float | None = None,
    signer_reference: str = "",
    extra: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    t = time_now = float(now) if now is not None else __import__("time").time()
    issued = issued_at or _iso(t)
    expires = expires_at or _iso(t + ttl_seconds)
    if not canonical_origin or not resolved_revision or not artifact_digest:
        raise ValueError("canonical_origin, resolved_revision and artifact_digest are required")
    if not re.match(r"^[a-z][a-z0-9+.-]*://", canonical_origin) and "/" not in canonical_origin:
        raise ValueError("canonical_origin must be a canonical origin/identifier")
    if "?" in canonical_origin or "#" in canonical_origin or "@" in canonical_origin:
        raise ValueError("canonical_origin must not include credentials, query or fragment")
    artifact_digest = validate_digest(artifact_digest, required=True, field="artifact_digest")
    manifest_digest = validate_digest(manifest_digest, field="manifest_digest")
    component_graph_digest = validate_digest(component_graph_digest, field="component_graph_digest")
    dependency_graph_digest = validate_digest(
        dependency_graph_digest, field="dependency_graph_digest"
    )
    policy_digest = validate_digest(policy_digest, field="policy_digest")
    report_fingerprint = validate_digest(report_fingerprint, field="report_fingerprint")
    payload: dict[str, Any] = {
        "schema": SCHEMA,
        "schema_version": SCHEMA_VERSION,
        "canonical_origin": canonical_origin,
        "resolved_revision": resolved_revision,
        "artifact_digest": artifact_digest,
        "manifest_digest": manifest_digest,
        "component_graph_digest": component_graph_digest,
        "dependency_graph_digest": dependency_graph_digest,
        "report_fingerprint": report_fingerprint,
        "scanner_versions": dict(scanner_versions or {}),
        "image": image,
        "parser_versions": dict(parser_versions or {}),
        "ruleset": ruleset,
        "inspection_depth": inspection_depth,
        "policy_digest": policy_digest,
        "action": action,
        "result": result,
        "enforcement_state": enforcement_state,
        "observed_integrity": dict(observed_integrity or {}),
        "exceptions": [dict(e) for e in (exceptions or [])],
        "issued_at": issued,
        "expires_at": expires,
        "signer_reference": signer_reference,
    }
    if extra:
        for k, v in extra.items():
            if k not in payload and not SENSITIVE_KEY_RE.search(str(k)):
                payload[k] = v
    payload = sanitize_value(payload)
    return payload


# --- signer and trust store -----------------------------------------------------------
@dataclass
class LocalKeySigner:
    seed: bytes
    key_id: str | None = None
    issuer: str = "local"

    def __post_init__(self):
        if len(self.seed) != 32:
            raise ValueError("signer seed must be 32 bytes")
        self.public_key = ed25519_public_key(self.seed)
        self.key_id = self.key_id or key_id_for(self.public_key)

    @property
    def reference(self) -> str:
        return f"{self.issuer}/{self.key_id}"

    def sign(self, message: bytes) -> bytes:
        return ed25519_sign(self.seed, message)

    @classmethod
    def from_file(
        cls, path: str | Path, *, key_id: str | None = None, issuer: str = "local"
    ) -> LocalKeySigner:
        return cls(
            load_private_seed(Path(path).read_text(encoding="utf-8")), key_id=key_id, issuer=issuer
        )


def load_signer(
    config_path: str | Path | None = None, *, env: Mapping[str, str] | None = None
) -> LocalKeySigner | None:
    env = env if env is not None else os.environ
    if config_path:
        doc = json.loads(Path(config_path).read_text(encoding="utf-8"))
        key_src = (
            doc.get("private_key_hex") or doc.get("private_key_file") or doc.get("private_key")
        )
        if not key_src:
            return None
        seed = load_private_seed(key_src)
        return LocalKeySigner(
            seed, key_id=doc.get("key_id"), issuer=str(doc.get("issuer") or "local")
        )
    if env.get("BEAGLE_RECEIPT_PRIVATE_KEY_HEX"):
        return LocalKeySigner(
            load_private_seed(env["BEAGLE_RECEIPT_PRIVATE_KEY_HEX"]),
            key_id=env.get("BEAGLE_RECEIPT_KEY_ID"),
            issuer=env.get("BEAGLE_RECEIPT_ISSUER", "local"),
        )
    if env.get("BEAGLE_RECEIPT_PRIVATE_KEY_FILE"):
        return LocalKeySigner(
            load_private_seed(
                Path(env["BEAGLE_RECEIPT_PRIVATE_KEY_FILE"]).read_text(encoding="utf-8")
            ),
            key_id=env.get("BEAGLE_RECEIPT_KEY_ID"),
            issuer=env.get("BEAGLE_RECEIPT_ISSUER", "local"),
        )
    return None


class TrustStore:
    def __init__(self, keys: Iterable[Mapping[str, Any]], *, freshness_source: str | None = None):
        self.keys: dict[str, dict[str, Any]] = {}
        self.freshness_source = freshness_source
        for rec in keys:
            key_id = str(rec.get("key_id") or "")
            pub_src = rec.get("public_key")
            if not key_id or not pub_src:
                raise ValueError("trust key requires key_id and public_key")
            pub = load_public_key(pub_src)
            self.keys[key_id] = {
                "key_id": key_id,
                "public_key": pub,
                "public_key_b64": base64.b64encode(pub).decode(),
                "status": str(rec.get("status") or "active"),
                "issuer": rec.get("issuer"),
                "not_before": rec.get("not_before"),
                "not_after": rec.get("not_after"),
                "rotated_at": rec.get("rotated_at"),
                "rotation_grace_seconds": int(rec.get("rotation_grace_seconds") or 0),
                "revoked_at": rec.get("revoked_at"),
            }

    @classmethod
    def from_file(cls, path: str | Path) -> TrustStore:
        doc = json.loads(Path(path).read_text(encoding="utf-8"))
        if not isinstance(doc, dict) or not isinstance(doc.get("keys"), list):
            raise ValueError("trust store must be an object with a keys list")
        return cls(doc["keys"], freshness_source=doc.get("freshness_source"))

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema": "repobeagle-receipt-trust",
            "schema_version": 1,
            "freshness_source": self.freshness_source,
            "keys": [
                {
                    "key_id": k["key_id"],
                    "public_key": k["public_key_b64"],
                    "status": k["status"],
                    "issuer": k["issuer"],
                    "not_before": k["not_before"],
                    "not_after": k["not_after"],
                    "rotated_at": k["rotated_at"],
                    "rotation_grace_seconds": k["rotation_grace_seconds"],
                    "revoked_at": k["revoked_at"],
                }
                for k in self.keys.values()
            ],
        }

    def check(
        self, key_id: str, *, now: float, issued_at: float | None = None
    ) -> tuple[bool, str, str]:
        rec = self.keys.get(key_id)
        if rec is None:
            return False, "unknown", "unknown_signer"
        if rec["status"] == "revoked":
            return False, "revoked", "revoked_trust_root"
        if rec.get("revoked_at"):
            revoked_at = _parse_iso(str(rec["revoked_at"]))
            if revoked_at is not None and now >= revoked_at:
                return False, "revoked", "revoked_trust_root"
        not_before = _parse_iso(str(rec["not_before"])) if rec.get("not_before") else None
        not_after = _parse_iso(str(rec["not_after"])) if rec.get("not_after") else None
        if not_before is not None and now < not_before:
            return False, "not_yet_valid", "key_not_yet_valid"
        if not_after is not None and now > not_after:
            return False, "expired", "expired_signing_key"
        if rec["status"] in ("retired", "rotated"):
            rotated_at = _parse_iso(str(rec["rotated_at"])) if rec.get("rotated_at") else None
            if rotated_at is not None:
                grace = int(rec.get("rotation_grace_seconds") or 0)
                if issued_at is None or issued_at > rotated_at + grace:
                    return False, rec["status"], "rotated_key_used_after_rotation"
        return True, rec["status"], "trusted"

    def rotate(self, old_key_id: str, new_key_id: str, *, at: str, grace_seconds: int = 0) -> None:
        if old_key_id not in self.keys or new_key_id not in self.keys:
            raise ValueError("rotation requires existing old and new keys")
        self.keys[old_key_id]["status"] = "rotated"
        self.keys[old_key_id]["rotated_at"] = at
        self.keys[old_key_id]["rotation_grace_seconds"] = int(grace_seconds)
        self.keys[new_key_id]["status"] = "active"


# --- issue and verify -----------------------------------------------------------------
def issue_receipt(payload: Mapping[str, Any], signer: LocalKeySigner) -> dict[str, Any]:
    if not isinstance(signer, LocalKeySigner):
        raise ValueError("an externally configured signer is required to issue a signed receipt")
    p = dict(payload)
    p.setdefault("schema", SCHEMA)
    p.setdefault("schema_version", SCHEMA_VERSION)
    if not p.get("signer_reference"):
        p["signer_reference"] = signer.reference
    p = sanitize_value(p)
    missing = [f for f in REQUIRED_PAYLOAD_FIELDS if f not in p]
    if missing:
        raise ValueError("receipt payload missing required fields: " + ", ".join(missing))
    receipt_bytes = canonical_json_bytes(p)
    signature = signer.sign(receipt_bytes)
    bundle = {
        "schema": BUNDLE_SCHEMA,
        "schema_version": BUNDLE_VERSION,
        "alg": SIGNATURE_ALG,
        "key_id": signer.key_id,
        "signer_reference": p["signer_reference"],
        "issuer": signer.issuer,
        "receipt_sha256": "sha256:" + hashlib.sha256(receipt_bytes).hexdigest(),
        "signature": base64.b64encode(signature).decode("ascii"),
    }
    return {"receipt_bytes": receipt_bytes, "bundle": bundle, "payload": p}


def issue_unsigned_history(payload: Mapping[str, Any]) -> dict[str, Any]:
    """Unsigned local history is informational only and never verifies as authentic."""
    p = sanitize_value(dict(payload))
    receipt_bytes = canonical_json_bytes(p)
    return {
        "receipt_bytes": receipt_bytes,
        "bundle": None,
        "payload": p,
        "informational": True,
        "note": "unsigned local history is informational and not proof of authenticity",
    }


def _version_tuple(value: Any) -> tuple[int, ...]:
    return tuple(int(x) for x in re.findall(r"\d+", str(value)))


def verify_offline(
    receipt_bytes: bytes | str,
    bundle: Mapping[str, Any] | None,
    *,
    trust: TrustStore,
    now: float | None = None,
    expected_origin: str | None = None,
    expected_action: str | None = None,
    expected_digest: str | None = None,
    expected_revision: str | None = None,
    current_policy_digest: str | None = None,
    parser_versions: Mapping[str, Any] | None = None,
    mutable_files: Iterable[str | Path] | None = None,
    max_age_seconds: int | None = None,
) -> dict[str, Any]:
    """Pure local verification. Never installs cosign, spawns a process or touches the network."""
    t = float(now) if now is not None else __import__("time").time()
    raw = receipt_bytes.encode("utf-8") if isinstance(receipt_bytes, str) else bytes(receipt_bytes)
    result: dict[str, Any] = {
        "valid": False,
        "offline": True,
        "cryptographic_valid": False,
        "canonical": False,
        "verifier_available": True,
        "bundle_consistent": True,
        "trust": {"valid": False, "key_id": None, "status": "unknown", "reason": ""},
        "bytes_match": False,
        "origin_match": None,
        "action_match": None,
        "digest_match": None,
        "revision_match": None,
        "policy_compatible": True,
        "parser_compatible": True,
        "exceptions_valid": True,
        "freshness": {"status": "unknown", "valid": None, "reason": ""},
        "reasons": [],
        "payload": None,
    }
    reasons: list[str] = result["reasons"]
    try:
        payload = json.loads(raw.decode("utf-8"))
    except Exception:
        reasons.append("receipt_not_json")
        return result
    if not isinstance(payload, dict):
        reasons.append("receipt_not_object")
        return result
    result["payload"] = payload
    if payload.get("schema") != SCHEMA or payload.get("schema_version") != SCHEMA_VERSION:
        reasons.append("unsupported_receipt_schema")
        return result
    try:
        canonical = canonical_json_bytes(payload)
    except CanonicalizationError as ex:
        reasons.append(f"canonicalization_error:{ex}")
        return result
    result["canonical"] = canonical == raw
    if canonical != raw:
        reasons.append("receipt_bytes_not_canonical")
    issued_at = _parse_iso(payload.get("issued_at"))
    expires_at = _parse_iso(payload.get("expires_at"))
    # freshness
    if expires_at is None:
        result["freshness"] = {
            "status": "unknown",
            "valid": None,
            "reason": "offline freshness cannot be established: receipt has no valid expiry",
        }
        reasons.append("freshness_unknown")
    elif issued_at is not None and t + 300 < issued_at:
        result["freshness"] = {
            "status": "not_yet_valid",
            "valid": False,
            "reason": "receipt issued in the future",
        }
        reasons.append("receipt_not_yet_valid")
    elif t > expires_at:
        result["freshness"] = {"status": "expired", "valid": False, "reason": "receipt expired"}
        reasons.append("receipt_expired")
    elif (
        max_age_seconds is not None
        and issued_at is not None
        and t - issued_at > int(max_age_seconds)
    ):
        result["freshness"] = {
            "status": "stale",
            "valid": False,
            "reason": "receipt older than max_age_seconds",
        }
        reasons.append("receipt_too_old")
    else:
        result["freshness"] = {
            "status": "fresh",
            "valid": True,
            "reason": "within receipt validity window",
        }
    # bundle and signature
    if bundle is None:
        reasons.append("missing_bundle")
        result["trust"] = {
            "valid": False,
            "key_id": None,
            "status": "missing",
            "reason": "missing_signature_sidecar",
        }
    elif not isinstance(bundle, Mapping):
        reasons.append("bundle_invalid")
    elif bundle.get("alg") != SIGNATURE_ALG:
        result["verifier_available"] = False
        reasons.append("verifier_unavailable")
        result["trust"] = {
            "valid": False,
            "key_id": bundle.get("key_id"),
            "status": "unavailable",
            "reason": f"unsupported signature algorithm {bundle.get('alg')!r}",
        }
    else:
        key_id = str(bundle.get("key_id") or "")
        sig_b64 = str(bundle.get("signature") or "")
        try:
            signature = base64.b64decode(sig_b64, validate=True)
        except (binascii.Error, ValueError):
            signature = b""
        expected_sha = bundle.get("receipt_sha256")
        if expected_sha and expected_sha != "sha256:" + hashlib.sha256(raw).hexdigest():
            reasons.append("bundle_receipt_digest_mismatch")
            result["bundle_consistent"] = False
        if (
            bundle.get("signer_reference")
            and payload.get("signer_reference")
            and bundle.get("signer_reference") != payload.get("signer_reference")
        ):
            reasons.append("signer_reference_mismatch")
            result["bundle_consistent"] = False
        trust_ok, trust_status, trust_reason = trust.check(key_id, now=t, issued_at=issued_at)
        result["trust"] = {
            "valid": trust_ok,
            "key_id": key_id,
            "status": trust_status,
            "reason": trust_reason,
        }
        if not trust_ok:
            reasons.append(trust_reason)
        rec = trust.keys.get(key_id)
        if rec is not None and len(signature) == 64:
            result["cryptographic_valid"] = ed25519_verify(rec["public_key"], raw, signature)
            if not result["cryptographic_valid"]:
                reasons.append("signature_invalid")
        elif rec is None:
            result["cryptographic_valid"] = False
        else:
            result["cryptographic_valid"] = False
            reasons.append("signature_invalid")
    # matching bytes, origin, action, revision
    mismatches = []
    if expected_origin is not None:
        result["origin_match"] = payload.get("canonical_origin") == expected_origin
        if not result["origin_match"]:
            mismatches.append("origin_mismatch")
    if expected_action is not None:
        result["action_match"] = payload.get("action") == expected_action
        if not result["action_match"]:
            mismatches.append("action_mismatch")
    if expected_revision is not None:
        result["revision_match"] = payload.get("resolved_revision") == expected_revision
        if not result["revision_match"]:
            mismatches.append("revision_mismatch")
    if expected_digest is not None:
        result["digest_match"] = payload.get("artifact_digest") == expected_digest
        if not result["digest_match"]:
            mismatches.append("digest_mismatch")
    if mutable_files:
        file_ok = True
        checked = 0
        for path in mutable_files:
            p = Path(path)
            if not p.is_file():
                file_ok = False
                mismatches.append("mutable_file_missing")
                break
            h = hashlib.sha256()
            with open(p, "rb") as fh:
                for chunk in iter(lambda: fh.read(1024 * 1024), b""):
                    h.update(chunk)
            observed = "sha256:" + h.hexdigest()
            checked += 1
            if expected_digest is not None:
                if observed != expected_digest:
                    file_ok = False
                    mismatches.append("mutable_file_changed")
                    break
            elif observed not in (payload.get("artifact_digest"), payload.get("manifest_digest")):
                file_ok = False
                mismatches.append("mutable_file_changed")
                break
        if expected_digest is None and checked == 0:
            file_ok = False
            mismatches.append("no_mutable_files_checked")
        result["bytes_match"] = file_ok and not [
            m
            for m in mismatches
            if m in ("origin_mismatch", "action_mismatch", "digest_mismatch", "revision_mismatch")
        ]
    else:
        result["bytes_match"] = not [
            m
            for m in mismatches
            if m in ("origin_mismatch", "action_mismatch", "digest_mismatch", "revision_mismatch")
        ]
    reasons.extend(mismatches)
    # current policy compatibility
    if current_policy_digest is not None:
        result["policy_compatible"] = payload.get("policy_digest") == current_policy_digest
        if not result["policy_compatible"]:
            reasons.append("policy_superseded")
    # parser obsolescence
    if parser_versions:
        rpv = (
            payload.get("parser_versions")
            if isinstance(payload.get("parser_versions"), dict)
            else {}
        )
        for name, current in parser_versions.items():
            have = rpv.get(name)
            if have is None or _version_tuple(have) < _version_tuple(current):
                result["parser_compatible"] = False
                reasons.append(f"obsolete_parser:{name}")
    # expired exceptions/waivers
    exceptions = payload.get("exceptions") if isinstance(payload.get("exceptions"), list) else []
    for ex in exceptions:
        if not isinstance(ex, Mapping):
            result["exceptions_valid"] = False
            reasons.append("invalid_exception")
            continue
        exp = _parse_iso(ex.get("expires_at"))
        if exp is not None and t > exp:
            result["exceptions_valid"] = False
            reasons.append("expired_exception")
    freshness_ok = result["freshness"]["status"] == "fresh"
    result["valid"] = bool(
        result["canonical"]
        and result["cryptographic_valid"]
        and result["bundle_consistent"]
        and result["trust"]["valid"]
        and result["bytes_match"]
        and result["policy_compatible"]
        and result["parser_compatible"]
        and result["exceptions_valid"]
        and freshness_ok
    )
    signed_outcome = str(payload.get("result") or "")
    signed_enforcement = str(payload.get("enforcement_state") or "")
    receipt_source = str(payload.get("receipt_source") or "")
    authoritative = bool(payload.get("authoritative_decision"))
    result["decision_outcome"] = signed_outcome
    result["enforcement_state"] = signed_enforcement
    result["receipt_source"] = receipt_source
    result["authoritative_decision"] = authoritative
    result["freshness_established"] = result["freshness"]["status"] == "fresh"
    # Cryptographic validity, evidence compatibility, freshness and authorization are distinct.
    # A signed refusal, advisory statement or manual attestation never becomes authorization.
    result["authorized"] = bool(
        result["valid"]
        and result["freshness"]["status"] == "fresh"
        and signed_outcome == "ALLOW"
        and signed_enforcement == "enforced"
        and authoritative
        and receipt_source == "scanner_report"
    )
    return result


def verify_bundle_file(
    receipt_path: str | Path,
    bundle_path: str | Path | None,
    *,
    trust_path: str | Path,
    **kwargs: Any,
) -> dict[str, Any]:
    raw = Path(receipt_path).read_bytes()
    trust = TrustStore.from_file(trust_path)
    bundle = None
    if bundle_path is not None and Path(bundle_path).is_file():
        try:
            bundle = json.loads(Path(bundle_path).read_text(encoding="utf-8"))
        except Exception:
            bundle = None
    return verify_offline(raw, bundle, trust=trust, **kwargs)


def receipt_fingerprint(receipt_bytes: bytes) -> str:
    return "sha256:" + hashlib.sha256(receipt_bytes).hexdigest()

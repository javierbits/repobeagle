"""Consumer and organization policy isolation (T02).

Policy precedence: built-in mandatory constraints > trusted organization policy >
permitted local refinements > explicit stricter caller options. Target-supplied
configuration (`.repobeagle.yml`, `.repobeagleignore`, `.repobeagle-policy.json`,
rule packs, scanner ignore files) is untrusted annotation in consumer mode and never
lowers the consumer decision. Trusted policy must resolve outside the scanned roots.
"""

from __future__ import annotations

import base64
import fnmatch
import hashlib
import hmac
import json
import os
import time
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .contracts import (
    ACTION_SET,
    ACTIONS,
    ContractError,
    canonical_bytes,
    canonical_json,
    check_schema,
    digest_of,
    strict_loads,
)
from .core import VERSION

POLICY_SCHEMA_VERSION = 1
POLICY_MAX_BYTES = 1_000_000
BUILTIN_POLICY_VERSION = "builtin-1"

# Versioned required-check matrix (T04/T02). Applicability is scoped per action; an
# unrelated inert asset need not block an independently verified action.
BUILTIN_ACTION_CHECKS: dict[str, tuple[str, ...]] = {
    "download": (
        "origin-transfer-policy",
        "safe-staging",
        "resource-budget",
        "bounded-selection",
    ),
    "extract": ("container-supported", "member-inventory", "extract-plan"),
    "open": ("inventory", "identity", "verified-snapshot", "editor-surface"),
    "install": (
        "inventory",
        "identity",
        "dependency-closure",
        "bytes-verified",
        "hooks-resolved",
        "static-scanners",
        "offline-consumption",
    ),
    "load": (
        "inventory",
        "identity",
        "loader-config",
        "model-assets",
        "digest-reconciliation",
        "structural-inspection",
        "external-data-resolved",
    ),
    "execute": (
        "inventory",
        "identity",
        "entry-point",
        "runtime-identity",
        "dependency-closure",
        "static-checks",
        "constrained-handoff",
        "capabilities",
    ),
    "inspect-isolated": (
        "isolation-opt-in",
        "sandbox-available",
        "pinned-environment",
        "bounded-inputs",
        "network-policy",
        "disposable-state",
    ),
}

NON_WAIVABLE_CODES = frozenset(
    {
        "IDENTITY_MISMATCH",
        "INTEGRITY_MISMATCH",
        "CHECK_MISSING",
        "POLICY_INVALID",
        "POLICY_EXPIRED",
        "PROHIBITED_CAPABILITY",
        "POLICY_DENIED",
    }
)

_POLICY_KEYS = {
    "schema",
    "schema_version",
    "policy_id",
    "organization",
    "issued_at",
    "expires_at",
    "actions",
    "rules",
    "suppressions",
    "allowed_hosts",
    "allowed_capabilities",
    "limits",
    "min_required_checks",
    "allow_target_waivers",
    "allow_local_refinements",
    "require_signature",
    "signer",
    "signature",
    "notes",
}

_SUPPRESSION_KEYS = {"rule", "file", "reason", "expires_at", "digest", "actions", "issuer"}


class PolicyError(ValueError):
    """Invalid, contradictory, expired or untrusted policy."""


@dataclass
class PolicyContext:
    policy_id: str = "builtin"
    organization: str = ""
    digest: str = ""
    source: str = "builtin"
    trusted: bool = True
    consumer: bool = True
    enforcement: str = "advisory"
    action_checks: dict[str, set[str]] = field(default_factory=dict)
    denied_actions: set[str] = field(default_factory=set)
    allowed_capabilities: set[str] | None = None
    allowed_hosts: set[str] | None = None
    limits: dict[str, int] = field(default_factory=dict)
    rule_overrides: dict[str, str] = field(default_factory=dict)
    suppressions: list[dict[str, Any]] = field(default_factory=list)
    allow_target_waivers: bool = False
    validity: dict[str, Any] = field(default_factory=dict)
    signer: str = ""
    annotations: dict[str, Any] = field(default_factory=dict)
    diagnostics: list[str] = field(default_factory=list)
    required_evidence: str | None = None
    hold_reason: str = ""
    permitted_exception_issuers: list[str] = field(default_factory=list)
    max_exception_lifetime_seconds: int = 0

    def __post_init__(self):
        if not self.action_checks:
            self.action_checks = {a: set(BUILTIN_ACTION_CHECKS[a]) for a in ACTIONS}
        if not self.digest:
            self.digest = digest_of(self._identity_doc())

    def _identity_doc(self) -> dict[str, Any]:
        return {
            "builtin": BUILTIN_POLICY_VERSION,
            "policy_id": self.policy_id,
            "organization": self.organization,
            "action_checks": {k: sorted(v) for k, v in sorted(self.action_checks.items())},
            "denied_actions": sorted(self.denied_actions),
            "allowed_capabilities": sorted(self.allowed_capabilities)
            if self.allowed_capabilities is not None
            else None,
            "allowed_hosts": sorted(self.allowed_hosts) if self.allowed_hosts is not None else None,
            "limits": dict(sorted(self.limits.items())),
            "rule_overrides": dict(sorted(self.rule_overrides.items())),
            "suppressions": sorted(canonical_json(s) for s in self.suppressions),
            "allow_target_waivers": self.allow_target_waivers,
            "hold_reason": self.hold_reason,
        }

    def recompute_digest(self) -> str:
        self.digest = digest_of(self._identity_doc())
        return self.digest

    def required_checks(self, action: str) -> list[str]:
        if action not in ACTION_SET:
            raise PolicyError(f"unknown action {action!r}")
        return sorted(self.action_checks.get(action, set(BUILTIN_ACTION_CHECKS[action])))

    def action_denied(self, action: str) -> bool:
        return action in self.denied_actions

    def host_allowed(self, host: str) -> bool:
        if self.allowed_hosts is None:
            return True
        h = (host or "").lower().rstrip(".")
        return any(h == d or h.endswith("." + d) for d in self.allowed_hosts)

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.policy_id,
            "organization": self.organization,
            "digest": self.digest,
            "source": self.source,
            "trusted": self.trusted,
            "consumer": self.consumer,
            "enforcement": self.enforcement,
            "required_checks": {a: sorted(v) for a, v in sorted(self.action_checks.items())},
            "denied_actions": sorted(self.denied_actions),
            "allowed_capabilities": sorted(self.allowed_capabilities)
            if self.allowed_capabilities is not None
            else None,
            "allowed_hosts": sorted(self.allowed_hosts) if self.allowed_hosts is not None else None,
            "limits": dict(sorted(self.limits.items())),
            "rule_overrides": dict(sorted(self.rule_overrides.items())),
            "suppressions": len(self.suppressions),
            "allow_target_waivers": self.allow_target_waivers,
            "validity": self.validity,
            "signer": self.signer,
            "annotations": self.annotations,
            "diagnostics": self.diagnostics,
            "hold_reason": self.hold_reason,
            "permitted_exception_issuers": list(self.permitted_exception_issuers),
            "max_exception_lifetime_seconds": self.max_exception_lifetime_seconds,
        }


def _check_iso_time(value: Any, where: str) -> None:
    if not isinstance(value, str) or len(value) != 20 or not value.endswith("Z"):
        raise PolicyError(f"{where} must be a UTC timestamp YYYY-MM-DDTHH:MM:SSZ")
    try:
        time.strptime(value, "%Y-%m-%dT%H:%M:%SZ")
    except ValueError as ex:
        raise PolicyError(f"{where}: {ex}") from ex


def _now_iso(clock: float | None) -> str:
    return time.strftime(
        "%Y-%m-%dT%H:%M:%SZ", time.gmtime(clock if clock is not None else time.time())
    )


def verify_policy_signature(doc: Mapping[str, Any], key: str | bytes | None) -> str:
    """Verify an HMAC-SHA256 policy signature; returns the signer reference or raises PolicyError."""
    sig = doc.get("signature")
    if not isinstance(sig, str) or not sig.startswith("hmac-sha256:"):
        raise PolicyError("policy signature must be 'hmac-sha256:<hex>'")
    if not key:
        raise PolicyError("policy is signed but no trusted key was configured (BEAGLE_POLICY_KEY)")
    secret = key.encode() if isinstance(key, str) else bytes(key)
    payload = {k: v for k, v in doc.items() if k != "signature"}
    want = hmac.new(secret, canonical_bytes(payload), hashlib.sha256).hexdigest()
    got = sig.split(":", 1)[1]
    if not hmac.compare_digest(want, got):
        raise PolicyError("policy signature does not verify against the trusted key")
    signer = doc.get("signer")
    if not isinstance(signer, str) or not signer:
        raise PolicyError("signed policy must name its signer")
    return signer


def sign_policy(doc: Mapping[str, Any], key: str | bytes, signer: str) -> dict[str, Any]:
    """Return a copy of a policy document with an HMAC-SHA256 signature (for tooling/tests)."""
    out = {k: v for k, v in doc.items() if k != "signature"}
    out["signer"] = signer
    secret = key.encode() if isinstance(key, str) else bytes(key)
    out["signature"] = (
        "hmac-sha256:" + hmac.new(secret, canonical_bytes(out), hashlib.sha256).hexdigest()
    )
    return out


def parse_trusted_policy(
    text: str | bytes,
    *,
    source: str = "policy-file",
    key: str | bytes | None = None,
    clock: float | None = None,
) -> dict[str, Any]:
    """Strictly parse and validate one trusted organization policy document."""
    try:
        doc = strict_loads(text)
    except ContractError as ex:
        raise PolicyError(f"{source}: {ex}") from ex
    if not isinstance(doc, dict):
        raise PolicyError(f"{source}: policy must be a JSON object")
    try:
        check_schema("policy", doc)
    except ContractError as ex:
        raise PolicyError(f"{source}: {ex}") from ex
    extra = set(doc) - _POLICY_KEYS
    if extra:
        raise PolicyError(f"{source}: unknown field(s) {', '.join(sorted(extra))}")
    policy_id = doc.get("policy_id")
    if not isinstance(policy_id, str) or not policy_id.strip():
        raise PolicyError(f"{source}: policy_id must be a non-empty string")
    if "issued_at" in doc:
        _check_iso_time(doc["issued_at"], f"{source}: issued_at")
    if "expires_at" in doc:
        _check_iso_time(doc["expires_at"], f"{source}: expires_at")
        if clock is not None and _now_iso(clock) >= doc["expires_at"]:
            raise PolicyError(f"{source}: policy expired at {doc['expires_at']}")
    if doc.get("require_signature") or "signature" in doc:
        verify_policy_signature(doc, key)
    actions = doc.get("actions")
    if actions is not None:
        if not isinstance(actions, dict):
            raise PolicyError(f"{source}: actions must be an object")
        for action, spec in actions.items():
            if action not in ACTION_SET:
                raise PolicyError(f"{source}: unknown action {action!r}")
            if not isinstance(spec, dict):
                raise PolicyError(f"{source}: actions.{action} must be an object")
            unknown = set(spec) - {"deny", "required_checks", "allowed_loader", "reason"}
            if unknown:
                raise PolicyError(
                    f"{source}: actions.{action}: unknown field(s) {', '.join(sorted(unknown))}"
                )
            if "deny" in spec and not isinstance(spec["deny"], bool):
                raise PolicyError(f"{source}: actions.{action}.deny must be boolean")
            if "required_checks" in spec:
                checks = spec["required_checks"]
                if not isinstance(checks, list) or not all(
                    isinstance(c, str) and c.strip() for c in checks
                ):
                    raise PolicyError(
                        f"{source}: actions.{action}.required_checks must be a list of strings"
                    )
    rules = doc.get("rules")
    if rules is not None:
        if not isinstance(rules, dict):
            raise PolicyError(f"{source}: rules must map rule ids to severities")
        for rule, sev in rules.items():
            if not isinstance(rule, str) or not rule.strip():
                raise PolicyError(f"{source}: rule ids must be non-empty strings")
            if sev not in ("critical", "high", "medium", "low", "info"):
                raise PolicyError(f"{source}: rule {rule!r} has unknown severity {sev!r}")
    sups = doc.get("suppressions") or []
    if not isinstance(sups, list):
        raise PolicyError(f"{source}: suppressions must be a list")
    for idx, sup in enumerate(sups, 1):
        where = f"{source}: suppressions[{idx}]"
        if not isinstance(sup, dict):
            raise PolicyError(f"{where} must be an object")
        unknown = set(sup) - _SUPPRESSION_KEYS
        if unknown:
            raise PolicyError(f"{where}: unknown field(s) {', '.join(sorted(unknown))}")
        if not isinstance(sup.get("rule"), str) or not sup["rule"].strip():
            raise PolicyError(f"{where}.rule must be a non-empty string")
        if not isinstance(sup.get("reason"), str) or not sup["reason"].strip():
            raise PolicyError(f"{where}.reason must explain the accepted exception")
        if "expires_at" in sup:
            _check_iso_time(sup["expires_at"], f"{where}.expires_at")
        if "file" in sup:
            f = sup["file"]
            if not isinstance(f, str) or f.startswith("/") or ".." in f.split("/"):
                raise PolicyError(f"{where}.file must be a relative path inside the target")
        if "digest" in sup:
            d = sup["digest"]
            if not isinstance(d, str) or ":" not in d:
                raise PolicyError(f"{where}.digest must be typed (algo:hex)")
        if "actions" in sup:
            acts = sup["actions"]
            if not isinstance(acts, list) or any(a not in ACTION_SET for a in acts):
                raise PolicyError(f"{where}.actions must list known actions")
    hosts = doc.get("allowed_hosts")
    if hosts is not None:
        if not isinstance(hosts, list) or not all(isinstance(h, str) and h.strip() for h in hosts):
            raise PolicyError(f"{source}: allowed_hosts must be a list of host names")
    caps = doc.get("allowed_capabilities")
    if caps is not None:
        if not isinstance(caps, list) or not all(isinstance(c, str) for c in caps):
            raise PolicyError(f"{source}: allowed_capabilities must be a list of strings")
    limits = doc.get("limits")
    if limits is not None:
        if not isinstance(limits, dict):
            raise PolicyError(f"{source}: limits must be an object")
        for k, v in limits.items():
            if not isinstance(v, int) or isinstance(v, bool) or v < 0:
                raise PolicyError(f"{source}: limits.{k} must be a non-negative integer")
    return doc


def load_trusted_policy(
    path: str | Path,
    *,
    key: str | bytes | None = None,
    clock: float | None = None,
    target_roots: list[str | Path] | None = None,
) -> dict[str, Any]:
    """Load a trusted policy file; it must resolve outside every scanned target root."""
    p = Path(path)
    try:
        raw = p.read_bytes()
    except OSError as ex:
        raise PolicyError(f"policy file {p}: {ex}") from ex
    if len(raw) > POLICY_MAX_BYTES:
        raise PolicyError(f"policy file {p}: exceeds {POLICY_MAX_BYTES} bytes")
    try:
        real = p.resolve(strict=True)
    except OSError as ex:
        raise PolicyError(f"policy file {p}: {ex}") from ex
    for root in target_roots or []:
        try:
            rp = Path(root).resolve(strict=True)
        except OSError:
            continue
        if real == rp or rp in real.parents:
            raise PolicyError(f"policy file {p} resolves inside the scanned target")
    if key is None:
        env_key = os.environ.get("BEAGLE_POLICY_KEY")
        if env_key:
            key = _decode_key(env_key)
    return parse_trusted_policy(raw, source=str(p), key=key, clock=clock)


def _decode_key(value: str) -> bytes:
    v = value.strip()
    if v.startswith("base64:"):
        return base64.b64decode(v[len("base64:") :])
    return v.encode("utf-8")


def _builtin_context(consumer: bool, enforcement: str) -> PolicyContext:
    ctx = PolicyContext(
        policy_id="builtin",
        organization="",
        source="builtin",
        trusted=True,
        consumer=consumer,
        enforcement=enforcement,
    )
    ctx.recompute_digest()
    return ctx


def _apply_policy_doc(ctx: PolicyContext, doc: Mapping[str, Any], *, stricter_only: bool) -> None:
    """Merge one validated trusted policy into ctx."""
    if doc.get("policy_id") and not stricter_only:
        ctx.policy_id = str(doc["policy_id"])
        ctx.organization = str(doc.get("organization") or "")
    if not stricter_only:
        ctx.validity = {
            "issued_at": doc.get("issued_at"),
            "expires_at": doc.get("expires_at"),
        }
        ctx.signer = str(doc.get("signer") or "")
        ctx.allow_target_waivers = bool(doc.get("allow_target_waivers", False))
    for action, spec in (doc.get("actions") or {}).items():
        if spec.get("deny"):
            ctx.denied_actions.add(action)
        if spec.get("required_checks"):
            ctx.action_checks[action] = set(ctx.action_checks.get(action, set())) | set(
                spec["required_checks"]
            )
    order = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
    for rule, sev in (doc.get("rules") or {}).items():
        if stricter_only:
            prev = ctx.rule_overrides.get(rule)
            if prev is None or order[sev] >= order.get(prev, 0):
                ctx.rule_overrides[rule] = sev
        else:
            ctx.rule_overrides[rule] = sev
    hosts = doc.get("allowed_hosts")
    if hosts is not None:
        hs = {h.strip().lower() for h in hosts if h.strip()}
        ctx.allowed_hosts = hs if ctx.allowed_hosts is None else (ctx.allowed_hosts & hs)
    caps = doc.get("allowed_capabilities")
    if caps is not None:
        cs = set(caps)
        ctx.allowed_capabilities = (
            cs if ctx.allowed_capabilities is None else (ctx.allowed_capabilities & cs)
        )
    for k, v in (doc.get("limits") or {}).items():
        previous_limit = ctx.limits.get(k)
        ctx.limits[k] = v if previous_limit is None else min(previous_limit, v)
    if doc.get("min_required_checks"):
        if not isinstance(doc["min_required_checks"], list):
            raise PolicyError("min_required_checks must be a list")
        for action in ACTIONS:
            ctx.action_checks.setdefault(action, set()).update(
                str(c) for c in doc["min_required_checks"]
            )
    for sup in doc.get("suppressions") or []:
        ctx.suppressions.append(dict(sup))


def resolve_policy_context(
    *,
    consumer: bool = False,
    maintainer: bool = False,
    policy_file: str | Path | None = None,
    local_policy_file: str | Path | None = None,
    target_roots: list[str | Path] | None = None,
    clock: float | None = None,
    enforcement: str | None = None,
    caller_required_evidence: str | None = None,
    caller_limits: Mapping[str, int] | None = None,
    key: str | bytes | None = None,
    org_policy_bundle: str | Path | None = None,
    org_policy_trust: str | Path | None = None,
    org_policy_cache: str | Path | None = None,
    org_tenant: str | None = None,
    org_audience: str | None = None,
    org_project: str | None = None,
    org_platform: str | None = None,
    org_required: bool | None = None,
    org_offline_grace: int | None = None,
    org_now: float | None = None,
    org_client_version: str = VERSION,
    org_ruleset_version: str | None = None,
) -> PolicyContext:
    """Resolve trusted policy before any target configuration is read."""
    if consumer and maintainer:
        raise PolicyError("--consumer and --maintainer are mutually exclusive")
    if enforcement is None:
        enforcement = "enforced" if consumer else "advisory"
    ctx = _builtin_context(consumer=consumer, enforcement=enforcement)
    trusted_doc = None
    if policy_file:
        trusted_doc = load_trusted_policy(
            policy_file, key=key, clock=clock, target_roots=target_roots
        )
        ctx.source = str(policy_file)
    else:
        env_policy = os.environ.get("BEAGLE_POLICY_FILE")
        if env_policy:
            trusted_doc = load_trusted_policy(
                env_policy, key=key, clock=clock, target_roots=target_roots
            )
            ctx.source = env_policy
    if trusted_doc is not None:
        _apply_policy_doc(ctx, trusted_doc, stricter_only=False)
    if local_policy_file is None:
        xdg = os.environ.get("XDG_CONFIG_HOME") or os.path.join(os.path.expanduser("~"), ".config")
        candidate = Path(xdg) / "repobeagle" / "policy.json"
        if candidate.exists():
            local_policy_file = candidate
    if local_policy_file:
        allow_local = True
        if trusted_doc is not None and trusted_doc.get("allow_local_refinements") is False:
            allow_local = False
        if allow_local:
            ldoc = load_trusted_policy(
                local_policy_file, key=key, clock=clock, target_roots=target_roots
            )
            _apply_policy_doc(ctx, ldoc, stricter_only=True)
            ctx.diagnostics.append(f"local policy refinements applied from {local_policy_file}")
    if caller_limits:
        for k, v in caller_limits.items():
            if not isinstance(v, int) or isinstance(v, bool) or v < 0:
                raise PolicyError(f"caller limit {k!r} must be a non-negative integer")
            prev = ctx.limits.get(k)
            ctx.limits[k] = v if prev is None else min(prev, v)
    if caller_required_evidence:
        ctx.required_evidence = caller_required_evidence
    ctx.recompute_digest()
    # Organization policy bundle (T28): trusted issuer, audience/platform/project/tenant scope,
    # validity, rollback and offline grace. Missing mandatory policy holds actions.
    try:
        from .org_policy import bundle_to_policy_doc, load_org_policy
    except Exception:  # pragma: no cover - import cycle guard
        bundle_to_policy_doc = load_org_policy = None  # type: ignore[assignment]
    if load_org_policy is not None:
        org = load_org_policy(
            bundle_path=org_policy_bundle,
            trust_path=org_policy_trust,
            cache_root=org_policy_cache,
            tenant=org_tenant,
            audience=org_audience,
            platform=org_platform,
            project=org_project,
            now=org_now if org_now is not None else clock,
            client_version=org_client_version,
            ruleset_version=org_ruleset_version,
            required=org_required,
            offline_grace_seconds=org_offline_grace,
            target_roots=target_roots,
        )
        if org.get("configured"):
            ctx.annotations["org_policy"] = {
                "configured": True,
                "available": bool(org.get("available")),
                "freshness": org.get("freshness"),
                "stale": bool(org.get("stale")),
                "grace": bool(org.get("grace")),
                "tenant": org.get("tenant"),
                "reasons": list(org.get("reasons") or []),
                "cache_path": org.get("cache_path"),
            }
            if org.get("hold"):
                ctx.hold_reason = str(
                    org.get("reason") or (org.get("reasons") or ["policy_hold"])[0]
                )
                ctx.trusted = False
                ctx.diagnostics.append(f"organization policy hold: {ctx.hold_reason}")
            elif org.get("bundle"):
                bundle = org["bundle"]
                odoc = bundle_to_policy_doc(
                    bundle, organization=org.get("tenant") or bundle.get("organization")
                )
                _apply_policy_doc(ctx, odoc, stricter_only=False)
                ctx.policy_id = str(odoc["policy_id"])
                ctx.organization = str(odoc["organization"])
                ctx.validity = {
                    "issued_at": odoc.get("issued_at"),
                    "expires_at": odoc.get("expires_at"),
                }
                ctx.signer = str(odoc.get("signer") or "")
                ctx.permitted_exception_issuers = list(
                    bundle.get("permitted_exception_issuers") or []
                )
                ctx.max_exception_lifetime_seconds = int(
                    bundle.get("max_exception_lifetime_seconds") or 0
                )
                ctx.allow_target_waivers = False
                ctx.source = str(org.get("cache_path") or "org-policy")
                ctx.digest = str(odoc.get("digest") or "")
                if org.get("grace"):
                    ctx.diagnostics.append(
                        "organization policy is in offline grace period; explicit freshness warning"
                    )
                for r in org.get("reasons") or []:
                    ctx.diagnostics.append(f"organization policy: {r}")
            if org.get("reasons") and not org.get("hold"):
                for r in org["reasons"]:
                    if (
                        "rejected" in str(r)
                        or "error" in str(r)
                        or "mismatch" in str(r)
                        or "rollback" in str(r)
                    ):
                        ctx.diagnostics.append(f"organization policy rejected update: {r}")
    return ctx


def target_annotations(root: str | Path) -> dict[str, Any]:
    """Read target-supplied preferences without applying or executing them."""
    root = Path(root)
    out: dict[str, Any] = {"diagnostics": []}

    def read_json(path: Path):
        try:
            if path.stat().st_size > 1_000_000:
                out["diagnostics"].append(f"{path.name}: exceeds 1MB limit; ignored")
                return None
            return json.loads(path.read_text(encoding="utf-8"))
        except FileNotFoundError:
            return None
        except Exception as ex:
            out["diagnostics"].append(f"{path.name}: invalid ({type(ex).__name__}); ignored")
            return None

    cfg = root / ".repobeagle.yml"
    if cfg.exists():
        try:
            from .core import load_repo_config

            doc = load_repo_config(root)
            out["config"] = {
                "profile": (doc or {}).get("profile"),
                "rules": len((doc or {}).get("rules") or {}),
                "hosts": list((doc or {}).get("hosts") or []),
                "custom_checks": len((doc or {}).get("custom_checks") or []),
            }
        except Exception as ex:
            out["diagnostics"].append(f".repobeagle.yml: invalid ({ex}); ignored")
    ign = root / ".repobeagleignore"
    if ign.exists():
        try:
            lines = [
                ln.strip()
                for ln in ign.read_text(encoding="utf-8", errors="replace").splitlines()
                if ln.strip() and not ln.strip().startswith("#")
            ]
            out["suppressions"] = len(lines)
        except OSError:
            out["diagnostics"].append(".repobeagleignore: unreadable; ignored")
    pol = read_json(root / ".repobeagle-policy.json")
    if isinstance(pol, dict):
        out["policy_waivers"] = (
            len(pol.get("waivers") or []) if isinstance(pol.get("waivers"), list) else 0
        )
    elif pol is not None:
        out["diagnostics"].append(".repobeagle-policy.json: not an object; ignored")
    packs = [p.name for p in sorted(root.rglob("*rulepack*"))[:10] if p.is_file()]
    if packs:
        out["rule_packs"] = len(packs)
    for name in (
        ".semgrepignore",
        ".gitleaks.toml",
        ".gitleaksignore",
        ".bandit",
        "pyproject.toml",
    ):
        if (root / name).exists():
            out.setdefault("scanner_config_files", []).append(name)
    return out


def apply_trusted_exceptions(
    findings: list[dict[str, Any]],
    ctx: PolicyContext,
    *,
    clock: float | None = None,
    subject_digest: str | None = None,
    action: str | None = None,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]], list[str]]:
    """Apply only trusted-policy suppressions with valid expiry, scope and digest."""
    now = _now_iso(clock)
    notes: list[str] = []
    active_entries: list[dict[str, Any]] = []
    expired: list[dict[str, Any]] = []
    for idx, sup in enumerate(ctx.suppressions, 1):
        exp = sup.get("expires_at")
        entry: dict[str, Any] = {
            "rule": str(sup["rule"]),
            "reason": str(sup["reason"]),
            "until": exp[:10] if isinstance(exp, str) else None,
            "line": idx,
            "source": "trusted-policy",
            "attestation": "signed" if ctx.signer else "trusted",
            "signer": ctx.signer or None,
        }
        if exp and now >= exp:
            expired.append(entry)
            notes.append(f"trusted exception for {entry['rule']} expired at {exp}; re-activated")
            continue
        exc_issuer = sup.get("issuer")
        if (
            ctx.permitted_exception_issuers
            and str(exc_issuer or "") not in ctx.permitted_exception_issuers
        ):
            notes.append(
                f"trusted exception for {entry['rule']} issuer {exc_issuer!r} is not permitted by organization policy"
            )
            continue
        if ctx.max_exception_lifetime_seconds:
            issued = sup.get("issued_at")
            issued_ts = None
            if isinstance(issued, str):
                try:
                    issued_ts = (
                        time.mktime(time.strptime(issued, "%Y-%m-%dT%H:%M:%SZ")) - time.timezone
                    )
                except Exception:
                    issued_ts = None
            exp_ts = None
            if isinstance(exp, str):
                try:
                    exp_ts = time.mktime(time.strptime(exp, "%Y-%m-%dT%H:%M:%SZ")) - time.timezone
                except Exception:
                    exp_ts = None
            if (
                issued_ts is not None
                and exp_ts is not None
                and (exp_ts - issued_ts) > ctx.max_exception_lifetime_seconds
            ):
                notes.append(
                    f"trusted exception for {entry['rule']} lifetime exceeds organization policy maximum"
                )
                continue
        if sup.get("digest") and subject_digest and sup["digest"] != subject_digest:
            notes.append(
                f"trusted exception for {entry['rule']} is bound to a different digest; not applied"
            )
            continue
        if sup.get("actions") and action and action not in sup["actions"]:
            continue
        if sup.get("actions"):
            entry["actions"] = list(sup["actions"])
        if sup.get("file"):
            entry["file"] = sup["file"]
        active_entries.append(entry)

    def matches(f: dict[str, Any], entry: dict[str, Any]) -> bool:
        rule = str(f.get("rule") or str(f.get("title") or "").split(":")[0].split(" (")[0])
        short = rule.split(" (")[0]
        if not (
            fnmatch.fnmatchcase(rule, entry["rule"])
            or fnmatch.fnmatchcase(short, entry["rule"])
            or fnmatch.fnmatchcase(str(f.get("title") or ""), entry["rule"])
        ):
            return False
        if entry.get("file") and f.get("file") != entry["file"]:
            return False
        if entry.get("actions") and action and action not in entry["actions"]:
            return False
        return True

    active: list[dict[str, Any]] = []
    suppressed: list[dict[str, Any]] = []
    matched_expired: list[dict[str, Any]] = []
    for f in findings:
        match_entry = next((e for e in active_entries if matches(f, e)), None)
        if match_entry:
            g = dict(f)
            g["suppressed"] = True
            g["suppression"] = {
                "rule": match_entry["rule"],
                "reason": match_entry["reason"],
                "until": match_entry["until"],
                "line": match_entry["line"],
                "source": "trusted-policy",
                "attestation": match_entry["attestation"],
                "signer": match_entry.get("signer"),
            }
            if match_entry.get("actions"):
                g["suppression"]["actions"] = list(match_entry["actions"])
            suppressed.append(g)
            continue
        stale = next((e for e in expired if matches(f, e)), None)
        if stale:
            g = dict(f)
            g["suppression_expired"] = {
                "rule": stale["rule"],
                "reason": stale["reason"],
                "until": stale["until"],
                "line": stale["line"],
            }
            active.append(g)
            if stale not in matched_expired:
                matched_expired.append(stale)
            continue
        active.append(f)
    return active, suppressed, matched_expired, notes


def policy_annotations_for_report(
    ctx: PolicyContext, target_root: str | Path | None = None
) -> dict[str, Any]:
    """The report's trusted-policy provenance plus untrusted target annotations."""
    return {
        "policy": ctx.to_dict(),
        "target_annotations": target_annotations(target_root) if target_root else {},
    }

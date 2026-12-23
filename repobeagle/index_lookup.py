"""Read-only public index-first lookup for report-only scans.

This module never authorizes an action. It only reuses a report produced by the
official index workflow when the target is a public GitHub repository or a public
non-gated Hugging Face model repository, the exact commit SHA is known, the report
verifies with the official index signer, and every input that can change findings
matches the local scan. Anything uncertain falls back to the normal live scan.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import stat
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .core import VERSION, _atomic_write, _cache_root
from .fetch import VERIFY_ISSUER, _ensure_cosign, cosign_verify_blob
from .rules.privacy import RULESET
from .rules.version import RULESET_VERSION
from .targets import github_slug, huggingface_slug, valid_hf_model_slug

INDEX_BASE_URL = "https://repobeagle.javierbits.com"
INDEX_HOST = "repobeagle.javierbits.com"
PROVIDER_API = "https://api.github.com"
PROVIDER_HOST = "api.github.com"
HF_API_BASE = "https://huggingface.co/api/models"
HF_API_HOST = "huggingface.co"
INDEX_IDENTITY = (
    r"^https://github\.com/javierbits/repobeagle/\.github/workflows/index\.yml"
    r"@refs/(heads/main|tags/v[0-9]+\.[0-9]+\.[0-9]+)$"
)
INDEX_MAX_REPORT_BYTES = 8 * 1024 * 1024
INDEX_MAX_BUNDLE_BYTES = 2 * 1024 * 1024
INDEX_DEFAULT_TIMEOUT = 4.0
INDEX_DEFAULT_MAX_AGE = 7 * 24 * 3600
SHA_RE = re.compile(r"^[0-9a-f]{40}$")
SLUG_PART_RE = re.compile(r"^[A-Za-z0-9_.-]+$")

# Every analysis input that can change findings. Presentation options (--all,
# --min-severity, --group-by, --html) are deliberately not part of this identity.
SCAN_OPTION_KEYS = (
    "docker",
    "no_osv",
    "no_trust",
    "privacy_mode",
    "fast",
    "secrets",
    "verify_deps",
    "attest",
    "trace",
    "ai_demote",
    "judge",
    "since",
    "no_redact",
    "persona",
    "release_assets",
    "policy_file",
    "offline_vulnerabilities",
)


class IndexLookupError(ValueError):
    """A lookup could not be completed safely."""


@dataclass(frozen=True)
class Expected:
    """The exact local scan identity an index report must match."""

    slug: str
    sha: str
    profile: str
    privacy_mode: str
    use_docker: bool
    image_identity: Mapping[str, Any]
    scan_options: Mapping[str, Any]
    max_age_seconds: int
    provider: str = "github"


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _index_timeout(value: float | None = None) -> float:
    if value is not None:
        # A caller-supplied remaining budget is clamped, never reset to the default:
        # the provider stage may already have consumed most of the lookup timeout.
        try:
            raw = float(value)
        except (TypeError, ValueError):
            return INDEX_DEFAULT_TIMEOUT
        return min(60.0, max(0.25, raw))
    raw_text = os.environ.get("BEAGLE_INDEX_TIMEOUT", str(INDEX_DEFAULT_TIMEOUT))
    try:
        raw = float(raw_text)
    except (TypeError, ValueError):
        raw = INDEX_DEFAULT_TIMEOUT
    if not (0.25 <= raw <= 60):
        return INDEX_DEFAULT_TIMEOUT
    return raw


def index_max_age_seconds() -> int:
    raw = os.environ.get("BEAGLE_INDEX_MAX_AGE_SECONDS", str(INDEX_DEFAULT_MAX_AGE))
    try:
        value = int(raw)
    except (TypeError, ValueError):
        return INDEX_DEFAULT_MAX_AGE
    return value if value > 0 else INDEX_DEFAULT_MAX_AGE


def build_scan_options(
    args: Any,
    *,
    use_docker: bool,
    privacy_mode: str,
) -> dict[str, Any]:
    """Canonical analysis-option identity stored in every report and checked on reuse."""
    return {
        "docker": bool(use_docker),
        "no_osv": bool(getattr(args, "no_osv", False)),
        "no_trust": bool(getattr(args, "no_trust", False)),
        "privacy_mode": privacy_mode,
        "fast": bool(getattr(args, "fast", False)),
        "secrets": bool(getattr(args, "secrets", False)),
        "verify_deps": bool(getattr(args, "verify_deps", False)),
        "attest": bool(getattr(args, "attest", False)),
        "trace": bool(getattr(args, "trace", False)),
        "ai_demote": bool(getattr(args, "ai_demote", False)),
        "judge": bool(getattr(args, "judge", False)),
        "since": getattr(args, "since", None) or None,
        "no_redact": bool(getattr(args, "no_redact", False)),
        "persona": getattr(args, "as_persona", None) or None,
        "release_assets": getattr(args, "release_assets", None) or None,
        "policy_file": bool(getattr(args, "policy_file", None)),
        "offline_vulnerabilities": bool(getattr(args, "offline_vulnerabilities", False)),
    }


def _parse_iso(value: Any) -> float | None:
    if not isinstance(value, str) or not value.strip():
        return None
    try:
        parsed = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.timestamp()


def _iso_now(now: float | None = None) -> str:
    return datetime.fromtimestamp(now if now is not None else time.time(), timezone.utc).strftime(
        "%Y-%m-%dT%H:%M:%SZ"
    )


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _fetch_bytes(
    url: str,
    *,
    timeout: float,
    cap: int,
    allowed_host: str,
    accept: str = "application/json",
) -> bytes:
    """One bounded HTTPS GET with no redirects, cookies or credentials."""
    parsed = urllib.parse.urlsplit(url)
    if parsed.scheme != "https" or (parsed.hostname or "").lower() != allowed_host:
        raise IndexLookupError("refusing non-official HTTPS endpoint")
    if parsed.username or parsed.password:
        raise IndexLookupError("refusing credentials in URL")
    headers = {
        "User-Agent": f"repobeagle/{VERSION}",
        "Accept": accept,
    }
    opener = urllib.request.build_opener(_NoRedirect())
    req = urllib.request.Request(url, headers=headers)
    try:
        with opener.open(req, timeout=max(0.1, timeout)) as resp:
            final = urllib.parse.urlsplit(resp.geturl())
            if (
                final.scheme != "https"
                or (final.hostname or "").lower() != allowed_host
                or final.geturl() != url
            ):
                raise IndexLookupError("refusing redirected response")
            body = resp.read(cap + 1)
    except IndexLookupError:
        raise
    except urllib.error.HTTPError as ex:
        raise IndexLookupError(f"HTTP {ex.code}") from ex
    except Exception as ex:
        raise IndexLookupError(f"{type(ex).__name__}") from ex
    if len(body) > cap:
        raise IndexLookupError("response exceeds size limit")
    return body


def _provider_json(
    url: str,
    *,
    timeout: float,
    allowed_host: str = PROVIDER_HOST,
    accept: str = "application/vnd.github+json",
) -> Any:
    body = _fetch_bytes(
        url,
        timeout=timeout,
        cap=1 << 20,
        allowed_host=allowed_host,
        accept=accept,
    )
    try:
        return json.loads(body.decode("utf-8"))
    except ValueError as ex:
        raise IndexLookupError("provider returned invalid JSON") from ex


def confirm_public_and_resolve(
    slug: str,
    ref: str | None,
    *,
    timeout: float,
    fetch_json: Callable[..., Any] | None = None,
) -> tuple[str, str]:
    """Confirm GitHub public visibility WITHOUT credentials, then resolve one full SHA."""
    if not isinstance(slug, str) or slug.count("/") != 1:
        raise IndexLookupError("not a GitHub repository")
    owner, name = slug.split("/", 1)
    if not (SLUG_PART_RE.fullmatch(owner) and SLUG_PART_RE.fullmatch(name)):
        raise IndexLookupError("invalid GitHub repository name")
    requested_sha = None
    if ref:
        if not SHA_RE.fullmatch(str(ref).lower()):
            # Never send branch/tag names or arbitrary refs to the public index.
            raise IndexLookupError("only full commit SHAs are index-eligible refs")
        requested_sha = str(ref).lower()
    fetch = fetch_json or _provider_json
    deadline = time.monotonic() + max(0.1, timeout)
    repo = fetch(
        f"{PROVIDER_API}/repos/{urllib.parse.quote(owner)}/{urllib.parse.quote(name)}",
        timeout=max(0.1, deadline - time.monotonic()),
    )
    if not isinstance(repo, dict):
        raise IndexLookupError("provider repository response was not an object")
    full_name = str(repo.get("full_name") or "")
    if full_name.casefold() != slug.casefold():
        raise IndexLookupError("provider repository identity mismatch")
    if repo.get("private") is not False:
        raise IndexLookupError("repository is not confirmed public")
    if str(repo.get("visibility") or "public").lower() != "public":
        raise IndexLookupError("repository visibility is not public")
    if repo.get("disabled") is True:
        raise IndexLookupError("repository is disabled")
    ref_path = requested_sha or "HEAD"
    commit = fetch(
        f"{PROVIDER_API}/repos/{urllib.parse.quote(owner)}/{urllib.parse.quote(name)}"
        f"/commits/{urllib.parse.quote(ref_path, safe='')}",
        timeout=max(0.1, deadline - time.monotonic()),
    )
    if not isinstance(commit, dict):
        raise IndexLookupError("provider commit response was not an object")
    sha = str(commit.get("sha") or "").strip().lower()
    if not SHA_RE.fullmatch(sha):
        raise IndexLookupError("provider did not return a full commit SHA")
    if requested_sha and sha != requested_sha:
        raise IndexLookupError("provider commit SHA did not match the requested revision")
    return full_name, sha


def _hf_visibility_problem(repo: Mapping[str, Any], requested_slug: str) -> tuple[str, str]:
    """Return (canonical_slug, "") or ("", reason) for an anonymous HF model response."""
    raw_id = repo.get("id")
    raw_model_id = repo.get("modelId")
    if raw_id is not None and not isinstance(raw_id, str):
        return "", "provider model identity was not a string"
    if raw_model_id is not None and not isinstance(raw_model_id, str):
        return "", "provider model identity was not a string"
    identity = str(raw_id or raw_model_id or "").strip()
    if raw_id and raw_model_id and str(raw_id).casefold() != str(raw_model_id).casefold():
        return "", "provider model identities disagree"
    canonical = valid_hf_model_slug(identity)
    if not canonical:
        return "", "provider did not return a canonical model identity"
    if canonical.casefold() != requested_slug.casefold():
        return "", "provider model identity mismatch"
    if repo.get("private") is not False:
        return "", "model repository is not confirmed public"
    if repo.get("gated") is not False:
        return "", "model repository is gated"
    if repo.get("disabled") is True:
        return "", "model repository is disabled"
    visibility = repo.get("visibility")
    if visibility is not None and str(visibility).lower() != "public":
        return "", "model repository visibility is not public"
    return canonical, ""


def _hf_sha(repo: Mapping[str, Any], requested_sha: str | None = None) -> str:
    sha = str(repo.get("sha") or "").strip().lower()
    if not SHA_RE.fullmatch(sha):
        raise IndexLookupError("provider did not return a full commit SHA")
    if requested_sha and sha != requested_sha:
        raise IndexLookupError("provider commit SHA did not match the requested revision")
    return sha


def confirm_hf_public_and_resolve(
    slug: str,
    ref: str | None,
    *,
    timeout: float,
    fetch_json: Callable[..., Any] | None = None,
) -> tuple[str, str]:
    """Confirm anonymous public non-gated HF model visibility, then resolve one full SHA."""
    canonical = valid_hf_model_slug(slug)
    if not canonical:
        raise IndexLookupError("not a Hugging Face model repository")
    requested_sha = None
    if ref:
        if not SHA_RE.fullmatch(str(ref).lower()):
            # Never send branch/tag names or arbitrary refs to the public provider/index.
            raise IndexLookupError("only full commit SHAs are index-eligible refs")
        requested_sha = str(ref).lower()
    fetch = fetch_json or (
        lambda url, *, timeout: _provider_json(
            url, timeout=timeout, allowed_host=HF_API_HOST, accept="application/json"
        )
    )
    deadline = time.monotonic() + max(0.1, timeout)
    owner, name = canonical.split("/", 1)
    base = f"{HF_API_BASE}/{urllib.parse.quote(owner, safe='')}/{urllib.parse.quote(name, safe='')}"
    repo = fetch(base, timeout=max(0.1, deadline - time.monotonic()))
    if not isinstance(repo, Mapping):
        raise IndexLookupError("provider model response was not an object")
    canonical_id, problem = _hf_visibility_problem(repo, canonical)
    if problem:
        raise IndexLookupError(problem)
    base_sha = str(repo.get("sha") or "").strip().lower()
    if not SHA_RE.fullmatch(base_sha):
        base_sha = ""
    if requested_sha:
        if base_sha == requested_sha:
            sha = base_sha
        else:
            # A pinned full SHA may be an older revision than HEAD; confirm that
            # exact revision through the Hub API without credentials.
            rev_owner, rev_name = canonical_id.split("/", 1)
            revision = fetch(
                f"{HF_API_BASE}/{urllib.parse.quote(rev_owner, safe='')}/"
                f"{urllib.parse.quote(rev_name, safe='')}/revision/{requested_sha}",
                timeout=max(0.1, deadline - time.monotonic()),
            )
            if not isinstance(revision, Mapping):
                raise IndexLookupError("provider revision response was not an object")
            rev_id, problem = _hf_visibility_problem(revision, canonical)
            if problem:
                raise IndexLookupError(problem)
            if rev_id.casefold() != canonical_id.casefold():
                raise IndexLookupError("provider revision model identity mismatch")
            sha = _hf_sha(revision, requested_sha)
    else:
        if not base_sha:
            raise IndexLookupError("provider did not return a full commit SHA")
        sha = base_sha
    return canonical_id, sha


def index_urls(slug: str, sha: str) -> tuple[str, str]:
    owner, name = slug.split("/", 1)
    base = f"{INDEX_BASE_URL}/results/{urllib.parse.quote(owner)}/{urllib.parse.quote(name)}@{sha}"
    return base + ".json", base + ".sigstore.json"


def _cache_paths(slug: str, sha: str, provider: str = "github") -> tuple[Path, Path, Path]:
    if provider not in ("github", "huggingface"):
        raise ValueError("unsupported index cache provider")
    owner, name = slug.split("/", 1)
    root = _cache_root("index") / "v1" / provider / owner
    stem = f"{name}@{sha}"
    return (
        root / (stem + ".json"),
        root / (stem + ".sigstore.json"),
        root / (stem + ".provenance.json"),
    )


def _read_regular(path: Path, *, max_bytes: int) -> bytes | None:
    try:
        st = path.lstat()
    except OSError:
        return None
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode) or st.st_size > max_bytes:
        return None
    try:
        fd = os.open(str(path), os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
        with os.fdopen(fd, "rb") as fh:
            return fh.read(max_bytes + 1)
    except OSError:
        return None


def _write_private(path: Path, data: bytes) -> None:
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    _atomic_write(path, data, 0o600)


def _cache_load(
    expected: Expected,
    *,
    now: float,
    lookup_seconds: float,
    verify_fn: Callable[..., tuple[bool, str]] | None = None,
    ensure_install: bool = False,
    timeout: float = 1.0,
) -> dict[str, Any] | None:
    report_path, bundle_path, meta_path = _cache_paths(
        expected.slug, expected.sha, expected.provider
    )
    report_raw = _read_regular(report_path, max_bytes=INDEX_MAX_REPORT_BYTES)
    bundle_raw = _read_regular(bundle_path, max_bytes=INDEX_MAX_BUNDLE_BYTES)
    meta_raw = _read_regular(meta_path, max_bytes=1 << 20)
    if report_raw is None or bundle_raw is None or meta_raw is None:
        return None
    try:
        cache_meta = json.loads(meta_raw.decode("utf-8"))
        report = json.loads(report_raw.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        return None
    if not isinstance(cache_meta, dict) or not isinstance(report, dict):
        return None
    if (
        cache_meta.get("schema") != "repobeagle-index-cache"
        or cache_meta.get("schema_version") != 1
    ):
        return None
    # The cache is mutable local state: never trust its self-asserted hashes or
    # verified flag. Copy the bytes we already read into a private temp dir and
    # verify those exact bytes (never reread mutable cache paths).
    if timeout <= 0.05:
        return None
    work = Path(tempfile.mkdtemp(prefix="repobeagle-index-cache-"))
    try:
        verified_report = work / "report.json"
        verified_bundle = work / "report.sigstore.json"
        verified_report.write_bytes(report_raw)
        verified_bundle.write_bytes(bundle_raw)
        os.chmod(verified_report, 0o600)
        os.chmod(verified_bundle, 0o600)
        ok_sig, _detail = verify_index_report(
            verified_report,
            verified_bundle,
            timeout=max(0.1, timeout),
            verify_fn=verify_fn,
            ensure_install=ensure_install,
        )
        if not ok_sig:
            return None
        if _sha256(verified_report.read_bytes()) != _sha256(report_raw):
            return None
    finally:
        try:
            for p in work.iterdir():
                p.unlink(missing_ok=True)
            work.rmdir()
        except OSError:
            pass
    ok, _reason, age = compatible_report(report, expected, now=now)
    if not ok:
        return None
    report_url, bundle_url = index_urls(expected.slug, expected.sha)
    raw_meta = report.get("meta")
    meta: Mapping[str, Any] = raw_meta if isinstance(raw_meta, Mapping) else {}
    out = {
        "source": "local-cache",
        "verified": True,
        "verification": "cosign-keyless",
        "signer_identity": INDEX_IDENTITY,
        "issuer": VERIFY_ISSUER,
        "index_url": report_url,
        "bundle_url": bundle_url,
        "report_sha256": _sha256(report_raw),
        "bundle_sha256": _sha256(bundle_raw),
        "verified_at": _iso_now(now),
        "fetched_at": _iso_now(now),
        "cached": True,
        "cache": "hit",
        "scanned_at": meta.get("scanned_at"),
        "age_seconds": round(age, 3) if age is not None else None,
        "revision": expected.sha,
        "revision_kind": "commit",
        "lookup_seconds": round(lookup_seconds, 4),
        "scan_seconds": meta.get("seconds"),
        "fresh": True,
        "max_age_seconds": expected.max_age_seconds,
    }
    return {"report": report, "raw": report_raw, "provenance": out}


def _cache_store(
    expected: Expected,
    *,
    report_raw: bytes,
    bundle_raw: bytes,
    provenance: Mapping[str, Any],
    now: float,
) -> None:
    try:
        report_path, bundle_path, meta_path = _cache_paths(
            expected.slug, expected.sha, expected.provider
        )
        _write_private(report_path, report_raw)
        _write_private(bundle_path, bundle_raw)
        doc = {
            "schema": "repobeagle-index-cache",
            "schema_version": 1,
            "cached_at": _iso_now(now),
            "provenance": dict(provenance),
        }
        _write_private(meta_path, json.dumps(doc, indent=2, sort_keys=True).encode("utf-8"))
    except OSError:
        # A cache failure never fails the scan.
        pass


def _validate_image(report: Mapping[str, Any], expected: Expected) -> str | None:
    raw_meta = report.get("meta")
    meta: Mapping[str, Any] = raw_meta if isinstance(raw_meta, Mapping) else {}
    if expected.use_docker:
        image_digest = str(meta.get("image_digest") or "")
        image_ref = str(meta.get("image_ref") or "")
        if not image_ref:
            return "index report lacks image_ref"
        if not re.fullmatch(r"sha256:[0-9a-f]{64}", image_digest):
            return "index report lacks a full image_digest"
        local_digest = str(expected.image_identity.get("image_digest") or "")
        if not re.fullmatch(r"sha256:[0-9a-f]{64}", local_digest):
            return "local scanner image digest is unavailable"
        if image_digest != local_digest:
            return "index report image digest does not match the local image"
    else:
        if meta.get("mode") and not str(meta.get("mode")).startswith("local"):
            return "index report mode does not match local no-docker analysis"
    return None


def compatible_report(
    report: Mapping[str, Any],
    expected: Expected,
    *,
    now: float,
) -> tuple[bool, str, float | None]:
    """Return (compatible, reason, age_seconds) for a signed index report."""
    if not isinstance(report, Mapping):
        return False, "report is not an object", None
    if expected.provider not in ("github", "huggingface"):
        return False, "unsupported index provider", None
    if report.get("version") != VERSION:
        return False, "scanner version mismatch", None
    meta_raw = report.get("meta")
    if not isinstance(meta_raw, Mapping):
        return False, "report meta missing", None
    meta: Mapping[str, Any] = meta_raw
    if report.get("verdict") not in ("GREEN", "YELLOW", "RED"):
        return False, "invalid verdict", None
    if not isinstance(report.get("findings"), list) or not isinstance(report.get("counts"), dict):
        return False, "invalid findings/counts", None
    if meta.get("complete") is not True:
        return False, "index report is incomplete", None
    if (
        meta.get("scanned_repo")
        and str(meta.get("scanned_repo")).casefold() != expected.slug.casefold()
    ):
        return False, "repository binding mismatch", None
    if not meta.get("scanned_repo"):
        return False, "index report lacks repository binding", None
    target_slug = (
        huggingface_slug(str(meta.get("target") or ""))
        if expected.provider == "huggingface"
        else github_slug(str(meta.get("target") or ""))
    )
    if not target_slug or target_slug.casefold() != expected.slug.casefold():
        return False, "report target binding mismatch", None
    if str(meta.get("scanned_sha") or "").lower() != expected.sha:
        return False, "commit binding mismatch", None
    if str(meta.get("commit") or "").lower() != expected.sha:
        return False, "resolved commit mismatch", None
    index_meta = meta.get("index")
    if not isinstance(index_meta, Mapping):
        return False, "report is not from the official index", None
    if (
        index_meta.get("name") != "repobeagle"
        or index_meta.get("mode") != expected.provider
        or index_meta.get("version") != VERSION
    ):
        return False, "index metadata mismatch", None
    if meta.get("ruleset") != RULESET or meta.get("ruleset_version") != RULESET_VERSION:
        return False, "ruleset mismatch", None
    if meta.get("profile") != expected.profile:
        return False, "profile mismatch", None
    if meta.get("privacy_mode") != expected.privacy_mode:
        return False, "privacy mode mismatch", None
    if meta.get("pii_redacted") is not True:
        return False, "redaction mode mismatch", None
    if meta.get("scope") is not None:
        return False, "index report is not full scope", None
    for key in (
        "config",
        "rule_packs",
        "owner_filter",
        "trace",
        "ai_demoted",
        "judge",
        "attestation",
        "release_assets",
        "persona",
        "archive",
    ):
        if meta.get(key):
            return False, f"index report has local-only option {key}", None
    raw_tiers = meta.get("tiers")
    tiers: Mapping[str, Any] = raw_tiers if isinstance(raw_tiers, Mapping) else {}
    if tiers.get("mode") == "fast" and not expected.scan_options.get("fast"):
        return False, "index report is fast-tier", None
    if expected.scan_options.get("fast") and tiers.get("mode") != "fast":
        return False, "fast tier mismatch", None
    opts = meta.get("scan_options")
    if not isinstance(opts, Mapping):
        return False, "index report lacks scan_options evidence", None
    for key in SCAN_OPTION_KEYS:
        if opts.get(key) != expected.scan_options.get(key):
            return False, f"scan option mismatch: {key}", None
    if bool(meta.get("mode", "").startswith("docker")) != bool(expected.use_docker):
        return False, "analysis mode mismatch", None
    image_problem = _validate_image(report, expected)
    if image_problem:
        return False, image_problem, None
    raw_tools = meta.get("tools")
    tools: Mapping[str, Any] = raw_tools if isinstance(raw_tools, Mapping) else {}
    if not expected.scan_options.get("no_osv"):
        osv = tools.get("osv-scanner")
        if not isinstance(osv, Mapping) or osv.get("ok") is not True:
            return False, "index report lacks verified OSV evidence", None
    # The trust stage is GitHub-only, so Hugging Face reports legitimately lack tools.trust.
    if expected.provider == "github" and not expected.scan_options.get("no_trust"):
        trust = tools.get("trust")
        if not isinstance(trust, Mapping) or trust.get("ok") is not True:
            return False, "index report lacks verified trust evidence", None
    scanned_at = _parse_iso(meta.get("scanned_at"))
    if scanned_at is None:
        return False, "index report lacks scanned_at", None
    age = now - scanned_at
    if age < -300:
        return False, "index report timestamp is in the future", None
    if age > expected.max_age_seconds:
        return False, "index report is stale", age
    return True, "compatible", age


def verification_available(
    verify_fn: Callable[..., tuple[bool, str]] | None = None,
    *,
    ensure_install: bool = False,
) -> bool:
    """True only when the official signature can actually be verified right now."""
    if verify_fn is not None:
        return True
    try:
        return _ensure_cosign(install=ensure_install) is not None
    except Exception:
        return False


def verify_index_report(
    report_path: Path,
    bundle_path: Path,
    *,
    timeout: float,
    verify_fn: Callable[..., tuple[bool, str]] | None = None,
    ensure_install: bool = False,
) -> tuple[bool, str]:
    """Verify the exact report bytes with the official index workflow identity."""
    if verify_fn is not None:
        return verify_fn(
            report_path,
            bundle_path,
            identity_regexp=INDEX_IDENTITY,
            issuer=VERIFY_ISSUER,
            timeout=timeout,
        )
    return cosign_verify_blob(
        report_path,
        bundle_path,
        identity_regexp=INDEX_IDENTITY,
        issuer=VERIFY_ISSUER,
        timeout=timeout,
        ensure_install=ensure_install,
    )


def lookup_public_index(
    expected: Expected,
    *,
    use_cache: bool = True,
    use_public: bool = True,
    timeout: float | None = None,
    now: float | None = None,
    fetch_bytes: Callable[..., bytes] | None = None,
    verify_fn: Callable[..., tuple[bool, str]] | None = None,
    ensure_install: bool = False,
    cache_root: Path | None = None,
) -> dict[str, Any]:
    """Look up a compatible report in local verified cache, then the signed public index."""
    started = time.monotonic()
    now_ts = time.time() if now is None else float(now)
    budget = _index_timeout(timeout)
    deadline = started + budget
    if not verification_available(verify_fn, ensure_install=ensure_install):
        return {
            "ok": False,
            "reason": "cosign unavailable for index verification",
            "attempt": {
                "stage": "verify-unavailable",
                "seconds": round(time.monotonic() - started, 4),
            },
        }
    if use_cache:
        cached = _cache_load(
            expected,
            now=now_ts,
            lookup_seconds=time.monotonic() - started,
            verify_fn=verify_fn,
            ensure_install=ensure_install,
            timeout=deadline - time.monotonic(),
        )
        if cached is not None:
            return {
                "ok": True,
                **cached,
                "attempt": {
                    "stage": "local-cache",
                    "seconds": round(time.monotonic() - started, 4),
                },
            }
    if not use_public:
        return {
            "ok": False,
            "reason": "public index disabled",
            "attempt": {"stage": "disabled", "seconds": round(time.monotonic() - started, 4)},
        }
    report_url, bundle_url = index_urls(expected.slug, expected.sha)
    fetch = fetch_bytes or _fetch_bytes
    work = Path(tempfile.mkdtemp(prefix="repobeagle-index-"))
    try:
        remaining = deadline - time.monotonic()
        if remaining <= 0.05:
            raise IndexLookupError("lookup deadline exceeded")
        report_raw = fetch(
            report_url,
            timeout=max(0.1, remaining),
            cap=INDEX_MAX_REPORT_BYTES,
            allowed_host=INDEX_HOST,
            accept="application/json",
        )
        remaining = deadline - time.monotonic()
        if remaining <= 0.05:
            raise IndexLookupError("lookup deadline exceeded")
        bundle_raw = fetch(
            bundle_url,
            timeout=max(0.1, remaining),
            cap=INDEX_MAX_BUNDLE_BYTES,
            allowed_host=INDEX_HOST,
            accept="application/octet-stream",
        )
        report_path = work / "report.json"
        bundle_path = work / "report.sigstore.json"
        report_path.write_bytes(report_raw)
        bundle_path.write_bytes(bundle_raw)
        os.chmod(report_path, 0o600)
        os.chmod(bundle_path, 0o600)
        remaining = deadline - time.monotonic()
        if remaining <= 0.05:
            raise IndexLookupError("verification deadline exceeded")
        ok, detail = verify_index_report(
            report_path,
            bundle_path,
            timeout=max(0.1, remaining),
            verify_fn=verify_fn,
            ensure_install=ensure_install,
        )
        if not ok:
            raise IndexLookupError(
                "signature verification failed" + (f": {detail[:120]}" if detail else "")
            )
        try:
            report = json.loads(report_raw.decode("utf-8"))
        except (ValueError, UnicodeDecodeError) as ex:
            raise IndexLookupError("verified report is not valid JSON") from ex
        if not isinstance(report, dict):
            raise IndexLookupError("verified report is not an object")
        good, reason, age = compatible_report(report, expected, now=now_ts)
        if not good:
            raise IndexLookupError(reason)
        verified_at = _iso_now(now_ts)
        provenance: dict[str, Any] = {
            "source": "index",
            "verified": True,
            "verification": "cosign-keyless",
            "signer_identity": INDEX_IDENTITY,
            "issuer": VERIFY_ISSUER,
            "index_url": report_url,
            "bundle_url": bundle_url,
            "report_sha256": _sha256(report_raw),
            "bundle_sha256": _sha256(bundle_raw),
            "verified_at": verified_at,
            "fetched_at": verified_at,
            "scanned_at": (report.get("meta") or {}).get("scanned_at"),
            "age_seconds": round(age, 3) if age is not None else None,
            "revision": expected.sha,
            "revision_kind": "commit",
            "lookup_seconds": round(time.monotonic() - started, 4),
            "scan_seconds": (report.get("meta") or {}).get("seconds"),
            "cache": "miss",
            "fresh": True,
            "max_age_seconds": expected.max_age_seconds,
        }
        if use_cache:
            _cache_store(
                expected,
                report_raw=report_raw,
                bundle_raw=bundle_raw,
                provenance=provenance,
                now=now_ts,
            )
        return {
            "ok": True,
            "report": report,
            "raw": report_raw,
            "provenance": provenance,
            "attempt": {"stage": "index", "seconds": provenance["lookup_seconds"]},
        }
    except IndexLookupError as ex:
        return {
            "ok": False,
            "reason": str(ex),
            "attempt": {"stage": "index", "seconds": round(time.monotonic() - started, 4)},
        }
    finally:
        try:
            for p in work.iterdir():
                p.unlink(missing_ok=True)
            work.rmdir()
        except OSError:
            pass


def lookup_github_index(
    target: str,
    ref: str | None,
    *,
    profile: str,
    privacy_mode: str,
    use_docker: bool,
    image_identity: Mapping[str, Any],
    scan_options: Mapping[str, Any],
    use_cache: bool = True,
    use_public: bool = True,
    timeout: float | None = None,
    now: float | None = None,
    fetch_json: Callable[..., Any] | None = None,
    fetch_bytes: Callable[..., bytes] | None = None,
    verify_fn: Callable[..., tuple[bool, str]] | None = None,
    ensure_install: bool = False,
) -> dict[str, Any]:
    """Confirm public visibility at GitHub first, resolve SHA, then reuse a compatible index report."""
    started = time.monotonic()
    budget = _index_timeout(timeout)
    now_ts = time.time() if now is None else float(now)
    slug = github_slug(target)
    if not slug:
        return {
            "ok": False,
            "reason": "not a GitHub repository",
            "attempt": {"eligible": False, "stage": "target", "seconds": 0.0},
        }
    # Never forward credentials or non-GitHub targets to the public provider/index.
    parsed = urllib.parse.urlsplit(str(target))
    if parsed.username or parsed.password:
        return {
            "ok": False,
            "reason": "target contains credentials",
            "attempt": {"eligible": False, "stage": "target", "seconds": 0.0},
        }
    if "://" in str(target) and (parsed.hostname or "").lower() not in (
        "github.com",
        "www.github.com",
    ):
        return {
            "ok": False,
            "reason": "not a GitHub repository",
            "attempt": {"eligible": False, "stage": "target", "seconds": 0.0},
        }
    if not verification_available(verify_fn, ensure_install=ensure_install):
        return {
            "ok": False,
            "reason": "cosign unavailable for index verification",
            "attempt": {
                "eligible": True,
                "stage": "verify-unavailable",
                "public": False,
                "seconds": round(time.monotonic() - started, 4),
            },
        }
    deadline = started + budget
    try:
        canonical_slug, sha = confirm_public_and_resolve(
            slug,
            ref,
            timeout=max(0.1, deadline - time.monotonic()),
            fetch_json=fetch_json,
        )
    except IndexLookupError as ex:
        return {
            "ok": False,
            "reason": str(ex),
            "attempt": {
                "eligible": True,
                "stage": "provider",
                "public": False,
                "seconds": round(time.monotonic() - started, 4),
            },
        }
    remaining = deadline - time.monotonic()
    if remaining <= 0.05:
        return {
            "ok": False,
            "reason": "lookup deadline exceeded",
            "attempt": {
                "eligible": True,
                "stage": "provider",
                "public": True,
                "slug": canonical_slug,
                "sha": sha,
                "seconds": round(time.monotonic() - started, 4),
            },
        }
    expected = Expected(
        slug=canonical_slug,
        sha=sha,
        profile=profile,
        privacy_mode=privacy_mode,
        use_docker=use_docker,
        image_identity=dict(image_identity),
        scan_options=dict(scan_options),
        max_age_seconds=index_max_age_seconds(),
        provider="github",
    )
    result = lookup_public_index(
        expected,
        use_cache=use_cache,
        use_public=use_public,
        timeout=remaining,
        now=now_ts,
        fetch_bytes=fetch_bytes,
        verify_fn=verify_fn,
        ensure_install=ensure_install,
    )
    attempt = {
        "eligible": True,
        "stage": result.get("attempt", {}).get("stage", "index"),
        "public": True,
        "slug": canonical_slug,
        "sha": sha,
        "seconds": round(time.monotonic() - started, 4),
    }
    result["attempt"] = attempt
    result["resolved_sha"] = sha
    result["slug"] = canonical_slug
    return result


def lookup_huggingface_index(
    target: str,
    ref: str | None,
    *,
    profile: str,
    privacy_mode: str,
    use_docker: bool,
    image_identity: Mapping[str, Any],
    scan_options: Mapping[str, Any],
    use_cache: bool = True,
    use_public: bool = True,
    timeout: float | None = None,
    now: float | None = None,
    fetch_json: Callable[..., Any] | None = None,
    fetch_bytes: Callable[..., bytes] | None = None,
    verify_fn: Callable[..., tuple[bool, str]] | None = None,
    ensure_install: bool = False,
) -> dict[str, Any]:
    """Confirm anonymous HF model visibility, resolve SHA, then reuse a compatible index report."""
    started = time.monotonic()
    budget = _index_timeout(timeout)
    now_ts = time.time() if now is None else float(now)
    slug = huggingface_slug(target)
    if not slug:
        return {
            "ok": False,
            "reason": "not a Hugging Face model repository",
            "attempt": {"eligible": False, "stage": "target", "seconds": 0.0},
        }
    if not verification_available(verify_fn, ensure_install=ensure_install):
        return {
            "ok": False,
            "reason": "cosign unavailable for index verification",
            "attempt": {
                "eligible": True,
                "stage": "verify-unavailable",
                "public": False,
                "seconds": round(time.monotonic() - started, 4),
            },
        }
    deadline = started + budget
    try:
        canonical_slug, sha = confirm_hf_public_and_resolve(
            slug,
            ref,
            timeout=max(0.1, deadline - time.monotonic()),
            fetch_json=fetch_json,
        )
    except IndexLookupError as ex:
        return {
            "ok": False,
            "reason": str(ex),
            "attempt": {
                "eligible": True,
                "stage": "provider",
                "public": False,
                "seconds": round(time.monotonic() - started, 4),
            },
        }
    remaining = deadline - time.monotonic()
    if remaining <= 0.05:
        return {
            "ok": False,
            "reason": "lookup deadline exceeded",
            "attempt": {
                "eligible": True,
                "stage": "provider",
                "public": True,
                "slug": canonical_slug,
                "sha": sha,
                "seconds": round(time.monotonic() - started, 4),
            },
        }
    expected = Expected(
        slug=canonical_slug,
        sha=sha,
        profile=profile,
        privacy_mode=privacy_mode,
        use_docker=use_docker,
        image_identity=dict(image_identity),
        scan_options=dict(scan_options),
        max_age_seconds=index_max_age_seconds(),
        provider="huggingface",
    )
    result = lookup_public_index(
        expected,
        use_cache=use_cache,
        use_public=use_public,
        timeout=remaining,
        now=now_ts,
        fetch_bytes=fetch_bytes,
        verify_fn=verify_fn,
        ensure_install=ensure_install,
    )
    attempt = {
        "eligible": True,
        "stage": result.get("attempt", {}).get("stage", "index"),
        "public": True,
        "slug": canonical_slug,
        "sha": sha,
        "seconds": round(time.monotonic() - started, 4),
    }
    result["attempt"] = attempt
    result["resolved_sha"] = sha
    result["slug"] = canonical_slug
    return result

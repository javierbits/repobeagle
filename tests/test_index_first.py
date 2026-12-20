#!/usr/bin/env python3
"""Index-first scan lookup: public check, signatures, compatibility, cache, flags and output."""

from __future__ import annotations

import contextlib
import hashlib
import io
import json
import os
import subprocess
import sys
import tempfile
import time
import unicodedata
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from repobeagle import cli, index, index_lookup
from repobeagle.core import VERSION
from repobeagle.rules.privacy import RULESET
from repobeagle.rules.version import RULESET_VERSION
from repobeagle.targets import huggingface_slug, resolve_scan_target

fail = 0


def check(name, ok, detail=""):
    global fail
    print(("PASS " if ok else "FAIL ") + name + (f" — {detail}" if detail and not ok else ""))
    if not ok:
        fail = 1


def options(**overrides):
    values = {
        "no_osv": False,
        "no_trust": False,
        "fast": False,
        "secrets": False,
        "verify_deps": False,
        "attest": False,
        "trace": False,
        "ai_demote": False,
        "judge": False,
        "since": None,
        "no_redact": False,
        "as_persona": None,
        "release_assets": None,
        "policy_file": None,
        "offline_vulnerabilities": False,
    }
    values.update(overrides)
    return index_lookup.build_scan_options(
        SimpleNamespace(**values),
        use_docker=overrides.get("docker", False),
        privacy_mode=overrides.get("privacy_mode", "full"),
    )


def report_doc(
    slug="psf/requests",
    sha="a" * 40,
    *,
    use_docker=False,
    image_digest=None,
    scanned_at=None,
    opts=None,
    profile="balanced",
    privacy_mode="full",
    verdict="RED",
    provider="github",
):
    now = time.time() if scanned_at is None else scanned_at
    stamp = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now))
    target = (
        f"https://github.com/{slug}.git"
        if provider == "github"
        else f"https://huggingface.co/{slug}"
    )
    tools = {"osv-scanner": {"findings": 0, "seconds": 0.1, "ok": True}}
    if provider == "github":
        tools["trust"] = {"findings": 0, "seconds": 0.1, "ok": True}
    meta = {
        "target": target,
        "ref": sha,
        "commit": sha,
        "mode": "docker (--network none, read-only)" if use_docker else "local (no docker)",
        "profile": profile,
        "files": 1,
        "seconds": 1.5,
        "scanned_at": stamp,
        "tools": tools,
        "suppressed": 0,
        "pii_redacted": True,
        "privacy_mode": privacy_mode,
        "ruleset": RULESET,
        "ruleset_version": RULESET_VERSION,
        "complete": True,
        "cache": "miss",
        "scan_options": opts if opts is not None else options(docker=use_docker),
        "scanned_repo": slug,
        "scanned_sha": sha,
        "index": {"name": "repobeagle", "version": VERSION, "mode": provider},
        "coverage": {
            "bytes_scanned_pct": 100.0,
            "files_scanned": 1,
            "files_total": 1,
            "skipped": {},
            "languages": {"inspected": {"Python": 1}, "no_rules": {}},
        },
        "capabilities": {},
        "evidence": {
            "counts": {"static": 1},
            "strongest": "static",
            "required": None,
            "sufficient": True,
        },
    }
    if use_docker:
        meta["image_ref"] = "ghcr.io/javierbits/repobeagle:vtest"
        meta["image_digest"] = image_digest or ("sha256:" + "a" * 64)
    return {
        "version": VERSION,
        "verdict": verdict,
        "why": "blocking evidence",
        "counts": {"critical": 1, "high": 0, "medium": 0, "low": 0, "info": 0},
        "meta": meta,
        "findings": [
            {
                "rule": "lifecycle",
                "severity": "critical",
                "file": "package.json",
                "line": 1,
                "title": "install lifecycle script runs automatically",
                "meaning": "It runs automatically on install.",
                "snippet": "",
                "evidence": "static",
                "tool": "agent-checks",
            }
        ],
        "notes": [],
        "privacy_summary": {},
        "ai_review": None,
        "raw_findings_count": 1,
        "recommended_actions": [],
    }


def expected_for(slug="psf/requests", sha="a" * 40, **kwargs):
    use_docker = kwargs.pop("use_docker", False)
    image_digest = kwargs.pop("image_digest", "sha256:" + "a" * 64)
    opts = kwargs.pop("opts", None) or options(docker=use_docker)
    return index_lookup.Expected(
        slug=slug,
        sha=sha,
        profile=kwargs.pop("profile", "balanced"),
        privacy_mode=kwargs.pop("privacy_mode", "full"),
        use_docker=use_docker,
        image_identity={"image_digest": image_digest},
        scan_options=opts,
        max_age_seconds=kwargs.pop("max_age", 7 * 86400),
        provider=kwargs.pop("provider", "github"),
    )


# --- provider public check / request hygiene ------------------------------------------------
calls = []


def provider_json(url, *, timeout):
    calls.append((url, timeout))
    if url.endswith("/repos/psf/requests"):
        return {"full_name": "psf/requests", "private": False, "visibility": "public"}
    if url.endswith("/commits/HEAD"):
        return {"sha": "a" * 40}
    if url.endswith("/commits/" + "b" * 40):
        return {"sha": "b" * 40}
    raise AssertionError(url)


slug, sha = index_lookup.confirm_public_and_resolve(
    "psf/requests", None, timeout=2.0, fetch_json=provider_json
)
check("public provider check resolves exact SHA", slug == "psf/requests" and sha == "a" * 40)
check(
    "provider public check queries repository visibility then commit SHA",
    len(calls) == 2
    and calls[0][0].endswith("/repos/psf/requests")
    and calls[1][0].endswith("/commits/HEAD"),
)
check(
    "full SHA ref is accepted without branch disclosure",
    index_lookup.confirm_public_and_resolve(
        "psf/requests", "b" * 40, timeout=2.0, fetch_json=provider_json
    )[1]
    == "b" * 40,
)
try:
    index_lookup.confirm_public_and_resolve(
        "psf/requests",
        "feature/secret-branch",
        timeout=2.0,
        fetch_json=lambda *a, **k: (_ for _ in ()).throw(AssertionError("fetched")),
    )
    branch_rejected = False
except index_lookup.IndexLookupError:
    branch_rejected = True
check("non-SHA ref is rejected before provider fetch", branch_rejected)

private_calls = []


def private_json(url, *, timeout):
    private_calls.append(url)
    return {"full_name": "owner/private", "private": True, "visibility": "private"}


try:
    index_lookup.confirm_public_and_resolve(
        "owner/private", None, timeout=2.0, fetch_json=private_json
    )
    private_rejected = False
except index_lookup.IndexLookupError:
    private_rejected = True
check("private repository is rejected at provider", private_rejected and len(private_calls) == 1)

# No credentials, cookies or redirects in raw requests.
seen_requests = []


class _Response:
    def __init__(self, url, body=b"{}", final=None):
        self._url = url
        self._body = body
        self._final = final or url

    def geturl(self):
        return self._final

    def read(self, n=-1):
        return self._body[:n] if n is not None and n >= 0 else self._body

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False


class _Opener:
    def __init__(self, final=None):
        self.final = final

    def open(self, req, timeout=None):
        seen_requests.append((req.full_url, dict(req.header_items()), timeout))
        return _Response(req.full_url, b"{}", self.final)


with mock.patch("urllib.request.build_opener", return_value=_Opener()):
    index_lookup._fetch_bytes(
        "https://api.github.com/repos/psf/requests",
        timeout=1.0,
        cap=100,
        allowed_host="api.github.com",
    )
headers = {k.lower(): v for k, v in seen_requests[-1][1].items()}
check(
    "raw provider request carries no credentials or cookies",
    "authorization" not in headers
    and "cookie" not in headers
    and "repobeagle" in headers.get("user-agent", ""),
    headers,
)
try:
    with mock.patch(
        "urllib.request.build_opener", return_value=_Opener(final="https://evil.example/x")
    ):
        index_lookup._fetch_bytes(
            "https://api.github.com/repos/psf/requests",
            timeout=1.0,
            cap=100,
            allowed_host="api.github.com",
        )
    redirect_rejected = False
except index_lookup.IndexLookupError:
    redirect_rejected = True
check("redirected public response is rejected", redirect_rejected)

# --- Hugging Face model provider checks -----------------------------------------------------
def hf_payload(**overrides):
    doc = {
        "id": "owner/model",
        "modelId": "owner/model",
        "sha": "a" * 40,
        "private": False,
        "gated": False,
        "disabled": False,
    }
    doc.update(overrides)
    return doc


hf_calls = []


def hf_provider_json(url, *, timeout):
    hf_calls.append((url, timeout))
    if url == "https://huggingface.co/api/models/owner/model":
        return hf_payload()
    if url.endswith("/revision/" + "b" * 40):
        return hf_payload(sha="b" * 40)
    raise AssertionError(url)


hf_slug, hf_sha = index_lookup.confirm_hf_public_and_resolve(
    "owner/model", None, timeout=2.0, fetch_json=hf_provider_json
)
check(
    "HF public non-gated model resolves canonical identity and full SHA",
    hf_slug == "owner/model" and hf_sha == "a" * 40 and len(hf_calls) == 1,
    (hf_slug, hf_sha, hf_calls),
)
hf_calls.clear()
hf_slug, hf_sha = index_lookup.confirm_hf_public_and_resolve(
    "owner/model", "b" * 40, timeout=2.0, fetch_json=hf_provider_json
)
check(
    "HF pinned full SHA resolves through the anonymous revision endpoint",
    hf_slug == "owner/model"
    and hf_sha == "b" * 40
    and len(hf_calls) == 2
    and hf_calls[1][0].endswith("/api/models/owner/model/revision/" + "b" * 40),
    (hf_slug, hf_sha, hf_calls),
)
hf_slug, hf_sha = index_lookup.confirm_hf_public_and_resolve(
    "owner/model",
    None,
    timeout=2.0,
    fetch_json=lambda url, *, timeout: hf_payload(id="Owner/Model", modelId="Owner/Model"),
)
check(
    "HF canonical provider identity is returned for case-insensitive requests",
    hf_slug == "Owner/Model" and hf_sha == "a" * 40,
    (hf_slug, hf_sha),
)
try:
    index_lookup.confirm_hf_public_and_resolve(
        "owner/model",
        "feature/x",
        timeout=2.0,
        fetch_json=lambda *a, **k: (_ for _ in ()).throw(AssertionError("fetched")),
    )
    hf_branch_rejected = False
except index_lookup.IndexLookupError:
    hf_branch_rejected = True
check("HF non-SHA ref is rejected before provider fetch", hf_branch_rejected)
for bad_slug in ("datasets/owner/model", "spaces/owner/model", "owner/model/extra", "../model"):
    try:
        index_lookup.confirm_hf_public_and_resolve(
            bad_slug,
            None,
            timeout=2.0,
            fetch_json=lambda *a, **k: (_ for _ in ()).throw(AssertionError("fetched")),
        )
        hf_slug_rejected = False
    except index_lookup.IndexLookupError:
        hf_slug_rejected = True
    check(f"HF invalid model slug {bad_slug!r} is rejected before fetch", hf_slug_rejected)
for name, doc in (
    ("private", hf_payload(private=True)),
    ("missing private", {k: v for k, v in hf_payload().items() if k != "private"}),
    ("gated bool", hf_payload(gated=True)),
    ("gated manual", hf_payload(gated="manual")),
    ("gated auto", hf_payload(gated="auto")),
    ("missing gated", {k: v for k, v in hf_payload().items() if k != "gated"}),
    ("disabled", hf_payload(disabled=True)),
    ("non-public visibility", hf_payload(visibility="private")),
    ("identity mismatch", hf_payload(id="other/model", modelId="other/model")),
    ("identity disagreement", hf_payload(modelId="other/model")),
    ("missing identity", {k: v for k, v in hf_payload().items() if k not in ("id", "modelId")}),
    ("short SHA", hf_payload(sha="abc123")),
    ("missing SHA", {k: v for k, v in hf_payload().items() if k != "sha"}),
):
    try:
        index_lookup.confirm_hf_public_and_resolve(
            "owner/model", None, timeout=2.0, fetch_json=lambda url, *, timeout, doc=doc: doc
        )
        hf_rejected = False
    except index_lookup.IndexLookupError:
        hf_rejected = True
    check(f"HF provider rejects {name}", hf_rejected)
try:
    index_lookup.confirm_hf_public_and_resolve(
        "owner/model",
        "b" * 40,
        timeout=2.0,
        fetch_json=lambda url, *, timeout: (
            hf_payload()
            if url.endswith("/api/models/owner/model")
            else hf_payload(sha="c" * 40)
        ),
    )
    hf_revision_mismatch_rejected = False
except index_lookup.IndexLookupError:
    hf_revision_mismatch_rejected = True
check("HF pinned revision SHA mismatch is rejected", hf_revision_mismatch_rejected)
hf_slug, hf_sha = index_lookup.confirm_hf_public_and_resolve(
    "owner/model",
    "b" * 40,
    timeout=2.0,
    fetch_json=lambda url, *, timeout: (
        {k: v for k, v in hf_payload().items() if k != "sha"}
        if url.endswith("/api/models/owner/model")
        else hf_payload(sha="b" * 40)
    ),
)
check(
    "HF pinned revision resolves when HEAD response omits a SHA",
    hf_slug == "owner/model" and hf_sha == "b" * 40,
    (hf_slug, hf_sha),
)

seen_hf_requests = []


class _HFResponse:
    def __init__(self, url):
        self._url = url
        self._body = json.dumps(hf_payload()).encode()

    def geturl(self):
        return self._url

    def read(self, n=-1):
        return self._body[:n] if n is not None and n >= 0 else self._body

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False


class _HFOpen:
    def open(self, req, timeout=None):
        seen_hf_requests.append((req.full_url, dict(req.header_items()), timeout))
        return _HFResponse(req.full_url)


with mock.patch.dict(
    os.environ, {"HF_TOKEN": "hf_secret", "HUGGING_FACE_HUB_TOKEN": "hf_secret"}
):
    with mock.patch("urllib.request.build_opener", return_value=_HFOpen()):
        index_lookup.confirm_hf_public_and_resolve("owner/model", None, timeout=1.0)
hf_url, hf_headers, _ = seen_hf_requests[-1]
hf_headers = {k.lower(): v for k, v in hf_headers.items()}
check(
    "HF provider request is anonymous even when HF tokens are set",
    hf_url == "https://huggingface.co/api/models/owner/model"
    and "authorization" not in hf_headers
    and "cookie" not in hf_headers
    and hf_headers.get("accept") == "application/json"
    and "repobeagle" in hf_headers.get("user-agent", ""),
    hf_headers,
)

# --- compatibility / bypass matrix ---------------------------------------------------------
now = time.time()
valid = report_doc(use_docker=True)
expected = expected_for(use_docker=True)
good, reason, age = index_lookup.compatible_report(valid, expected, now=now)
check("compatible index report is accepted", good and age is not None and age >= 0, (good, reason))
for name, mutate in (
    ("repository binding", lambda d: d["meta"].update(scanned_repo="other/repo")),
    ("commit binding", lambda d: d["meta"].update(scanned_sha="b" * 40)),
    ("resolved commit", lambda d: d["meta"].update(commit="b" * 40)),
    ("ruleset", lambda d: d["meta"].update(ruleset_version="0.0.0")),
    ("profile", lambda d: d["meta"].update(profile="strict")),
    ("privacy mode", lambda d: d["meta"].update(privacy_mode="only")),
    ("scan options", lambda d: d["meta"]["scan_options"].update(no_osv=True)),
    ("missing scan options", lambda d: d["meta"].pop("scan_options")),
    ("incomplete report", lambda d: d["meta"].update(complete=False)),
    ("changed scope", lambda d: d["meta"].update(scope={"scope": "changed"})),
    ("local config", lambda d: d["meta"].update(config={"custom_checks": 1})),
    ("osv not verified", lambda d: d["meta"]["tools"].update({"osv-scanner": {"ok": False}})),
    ("trust not verified", lambda d: d["meta"]["tools"].pop("trust")),
    ("missing image fields", lambda d: (d["meta"].pop("image_ref"), d["meta"].pop("image_digest"))),
    ("image digest mismatch", lambda d: d["meta"].update(image_digest="sha256:" + "c" * 64)),
    ("stale report", lambda d: d["meta"].update(scanned_at="2020-01-01T00:00:00Z")),
    ("future timestamp", lambda d: d["meta"].update(scanned_at="2099-01-01T00:00:00Z")),
    ("index mode", lambda d: d["meta"]["index"].update(mode="huggingface")),
    ("scanner version", lambda d: d.update(version="0.0.0")),
):
    doc = json.loads(json.dumps(valid))
    mutate(doc)
    ok, why, _ = index_lookup.compatible_report(doc, expected, now=now)
    check(f"bypass rejected: {name}", not ok, why)

opts_with_path = index_lookup.build_scan_options(
    SimpleNamespace(policy_file="/home/alice/private/policy.json"),
    use_docker=False,
    privacy_mode="full",
)
check(
    "scan_options records policy_file presence only",
    opts_with_path["policy_file"] is True
    and "alice" not in json.dumps(opts_with_path)
    and "/home/" not in json.dumps(opts_with_path),
    opts_with_path,
)

# --- Hugging Face compatibility matrix ------------------------------------------------------
valid_hf = report_doc(slug="owner/model", sha="a" * 40, provider="huggingface")
expected_hf = expected_for(slug="owner/model", sha="a" * 40, provider="huggingface")
good, reason, age = index_lookup.compatible_report(valid_hf, expected_hf, now=now)
check(
    "compatible HF index report is accepted without GitHub trust evidence",
    good and age is not None and age >= 0 and "trust" not in valid_hf["meta"]["tools"],
    (good, reason),
)
for name, mutate in (
    ("HF index mode", lambda d: d["meta"]["index"].update(mode="github")),
    ("HF target host", lambda d: d["meta"].update(target="https://github.com/owner/model.git")),
    (
        "HF target dataset path",
        lambda d: d["meta"].update(target="https://huggingface.co/datasets/owner/model"),
    ),
    (
        "HF target extra path",
        lambda d: d["meta"].update(target="https://huggingface.co/owner/model/tree/main"),
    ),
    ("HF repository binding", lambda d: d["meta"].update(scanned_repo="other/model")),
    ("HF commit binding", lambda d: d["meta"].update(scanned_sha="b" * 40)),
    ("HF resolved commit", lambda d: d["meta"].update(commit="b" * 40)),
    ("HF scan options", lambda d: d["meta"]["scan_options"].update(no_osv=True)),
    ("HF osv not verified", lambda d: d["meta"]["tools"].update({"osv-scanner": {"ok": False}})),
    ("HF missing osv", lambda d: d["meta"]["tools"].pop("osv-scanner")),
    ("HF stale report", lambda d: d["meta"].update(scanned_at="2020-01-01T00:00:00Z")),
):
    doc = json.loads(json.dumps(valid_hf))
    mutate(doc)
    ok, why, _ = index_lookup.compatible_report(doc, expected_hf, now=now)
    check(f"HF bypass rejected: {name}", not ok, why)
ok, why, _ = index_lookup.compatible_report(valid, expected_hf, now=now)
check("GitHub index report is rejected for a Hugging Face target", not ok, why)
ok, why, _ = index_lookup.compatible_report(valid_hf, expected, now=now)
check("Hugging Face index report is rejected for a GitHub target", not ok, why)

# --- public fetch, signature verification and local cache re-verification ------------------
report_bytes = json.dumps(valid, indent=2).encode()
bundle_bytes = b'{"bundle":"synthetic"}'
fetched_urls = []
verify_calls = []


def fetch_bytes(url, *, timeout, cap, allowed_host, accept):
    fetched_urls.append(url)
    if url.endswith(".sigstore.json"):
        return bundle_bytes
    return report_bytes


def verify_true(report_path, bundle_path, *, identity_regexp, issuer, timeout):
    verify_calls.append(
        (Path(report_path).read_bytes(), Path(bundle_path).read_bytes(), identity_regexp, issuer)
    )
    return True, ""


with tempfile.TemporaryDirectory() as td:
    os.environ["XDG_CACHE_HOME"] = td
    result = index_lookup.lookup_public_index(
        expected,
        timeout=3.0,
        now=now,
        fetch_bytes=fetch_bytes,
        verify_fn=verify_true,
    )
    check(
        "signed public index happy path returns verified provenance",
        result.get("ok") is True
        and result["provenance"]["source"] == "index"
        and result["provenance"]["verified"] is True
        and result["provenance"]["report_sha256"] == hashlib.sha256(report_bytes).hexdigest()
        and result["provenance"]["bundle_sha256"] == hashlib.sha256(bundle_bytes).hexdigest()
        and result["provenance"]["revision"] == "a" * 40
        and result["provenance"]["age_seconds"] is not None,
        result,
    )
    check(
        "official index identity and issuer are passed to verifier",
        verify_calls
        and verify_calls[-1][2] == index_lookup.INDEX_IDENTITY
        and verify_calls[-1][3] == index_lookup.VERIFY_ISSUER
        and verify_calls[-1][0] == report_bytes
        and verify_calls[-1][1] == bundle_bytes,
    )
    check(
        "direct per-SHA index URLs are used (no catalog)",
        len(fetched_urls) == 2
        and all("@" + "a" * 40 in u for u in fetched_urls)
        and not any("catalog" in u for u in fetched_urls),
        fetched_urls,
    )
    before_cache_verify = len(verify_calls)
    fetched_urls.clear()
    cache_result = index_lookup.lookup_public_index(
        expected,
        use_public=False,
        timeout=3.0,
        now=now,
        fetch_bytes=lambda *a, **k: (_ for _ in ()).throw(AssertionError("public fetch used")),
        verify_fn=verify_true,
    )
    check(
        "local cache hit re-verifies exact bytes and reconstructs provenance",
        cache_result.get("ok") is True
        and cache_result["provenance"]["source"] == "local-cache"
        and cache_result["provenance"]["verified"] is True
        and len(verify_calls) == before_cache_verify + 1
        and verify_calls[-1][0] == report_bytes
        and verify_calls[-1][1] == bundle_bytes
        and not fetched_urls,
        (cache_result, fetched_urls),
    )
    # Replace cached report and self-assert matching checksums/verified flag: must still fail.
    report_path, bundle_path, meta_path = index_lookup._cache_paths(expected.slug, expected.sha)
    tampered = report_bytes + b" "
    report_path.write_bytes(tampered)
    meta_doc = json.loads(meta_path.read_text())
    meta_doc["provenance"]["report_sha256"] = hashlib.sha256(tampered).hexdigest()
    meta_doc["provenance"]["bundle_sha256"] = hashlib.sha256(bundle_bytes).hexdigest()
    meta_doc["provenance"]["verified"] = True
    meta_path.write_text(json.dumps(meta_doc))

    def verify_exact(report_path_arg, bundle_path_arg, *, identity_regexp, issuer, timeout):
        return (Path(report_path_arg).read_bytes() == report_bytes, "signature mismatch")

    tamper_result = index_lookup.lookup_public_index(
        expected,
        use_public=True,
        timeout=3.0,
        now=now,
        fetch_bytes=fetch_bytes,
        verify_fn=verify_exact,
    )
    check(
        "tampered cache with updated metadata is rejected and falls back to public verification",
        tamper_result.get("ok") is True
        and tamper_result.get("provenance", {}).get("source") == "index"
        and tamper_result.get("provenance", {}).get("report_sha256")
        == hashlib.sha256(report_bytes).hexdigest(),
        tamper_result,
    )
    # Verification unavailable must not fetch the index at all.
    with mock.patch.object(index_lookup, "_ensure_cosign", lambda install=False: None):
        no_verify = index_lookup.lookup_public_index(
            expected,
            use_public=True,
            timeout=3.0,
            now=now,
            fetch_bytes=lambda *a, **k: (_ for _ in ()).throw(
                AssertionError("fetched without verifier")
            ),
            verify_fn=None,
        )
        check(
            "no index fetch when cosign verification is unavailable",
            no_verify.get("ok") is False and "cosign unavailable" in str(no_verify.get("reason")),
            no_verify,
        )

# Provider-first, private target never hits index; public target hits provider before index.
private_fetch = []


def private_provider(url, *, timeout):
    if url.endswith("/repos/owner/private"):
        return {"full_name": "owner/private", "private": True, "visibility": "private"}
    raise AssertionError(url)


with mock.patch.object(index_lookup, "verification_available", lambda *a, **k: True):
    private_result = index_lookup.lookup_github_index(
        "https://github.com/owner/private",
        None,
        profile="balanced",
        privacy_mode="full",
        use_docker=False,
        image_identity={"image_digest": None},
        scan_options=options(),
        fetch_json=private_provider,
        fetch_bytes=lambda *a, **k: private_fetch.append(a) or b"{}",
        verify_fn=lambda *a, **k: (True, ""),
    )
    check(
        "private repository never fetches the public index",
        private_result.get("ok") is False and not private_fetch,
        private_result,
    )
    # Credentials in target are rejected before any provider/index call.
    creds_calls = []
    cred_result = index_lookup.lookup_github_index(
        "https://user:secret@github.com/psf/requests",
        None,
        profile="balanced",
        privacy_mode="full",
        use_docker=False,
        image_identity={"image_digest": None},
        scan_options=options(),
        fetch_json=lambda *a, **k: creds_calls.append(a) or {},
        fetch_bytes=lambda *a, **k: creds_calls.append(a) or b"{}",
        verify_fn=lambda *a, **k: (True, ""),
    )
    check(
        "credential-bearing target is rejected before lookup",
        cred_result.get("ok") is False and not creds_calls,
    )

# --- Hugging Face lookup, cache segregation and fallback pin evidence ------------------------
hf_report_bytes = json.dumps(valid_hf, indent=2).encode()
hf_bundle_bytes = b'{"hf_bundle":"synthetic"}'


def hf_fetch_bytes(url, *, timeout, cap, allowed_host, accept):
    if url.endswith(".sigstore.json"):
        return hf_bundle_bytes
    return hf_report_bytes


with tempfile.TemporaryDirectory() as td:
    with mock.patch.dict(os.environ, {"XDG_CACHE_HOME": td}):
        hf_paths = index_lookup._cache_paths("owner/model", "a" * 40, "huggingface")
        gh_paths = index_lookup._cache_paths("owner/model", "a" * 40, "github")
        check(
            "HF and GitHub index caches are segregated by provider",
            "/huggingface/" in str(hf_paths[0])
            and "/github/" in str(gh_paths[0])
            and hf_paths != gh_paths,
            (hf_paths, gh_paths),
        )
        with mock.patch.object(index_lookup, "verification_available", lambda *a, **k: True):
            hf_result = index_lookup.lookup_huggingface_index(
                "https://huggingface.co/owner/model",
                None,
                profile="balanced",
                privacy_mode="full",
                use_docker=False,
                image_identity={"image_digest": None},
                scan_options=options(),
                timeout=3.0,
                now=now,
                fetch_json=hf_provider_json,
                fetch_bytes=hf_fetch_bytes,
                verify_fn=verify_true,
            )
            check(
                "HF signed index happy path returns verified provenance and resolved SHA",
                hf_result.get("ok") is True
                and hf_result.get("resolved_sha") == "a" * 40
                and hf_result.get("slug") == "owner/model"
                and hf_result["attempt"]["eligible"] is True
                and hf_result["attempt"]["public"] is True
                and hf_result["attempt"]["slug"] == "owner/model"
                and hf_result["attempt"]["sha"] == "a" * 40
                and hf_result["provenance"]["source"] == "index"
                and hf_result["provenance"]["report_sha256"]
                == hashlib.sha256(hf_report_bytes).hexdigest()
                and "/results/owner/model@" + "a" * 40 in hf_result["provenance"]["index_url"]
                and verify_calls[-1][2] == index_lookup.INDEX_IDENTITY
                and verify_calls[-1][3] == index_lookup.VERIFY_ISSUER,
                hf_result,
            )
            check(
                "HF cache entry is stored only in the Hugging Face namespace",
                hf_paths[0].is_file() and hf_paths[1].is_file() and not gh_paths[0].exists(),
                (hf_paths, gh_paths),
            )
            gh_expected = expected_for(slug="owner/model", sha="a" * 40, provider="github")
            cross = index_lookup.lookup_public_index(
                gh_expected,
                use_public=False,
                timeout=3.0,
                now=now,
                verify_fn=verify_true,
            )
            check(
                "GitHub lookup does not reuse a Hugging Face cache entry for the same slug and SHA",
                cross.get("ok") is False
                and "public index disabled" in str(cross.get("reason")),
                cross,
            )
            before_hf_cache_verify = len(verify_calls)
            hf_cache_hit = index_lookup.lookup_huggingface_index(
                "https://huggingface.co/owner/model",
                None,
                profile="balanced",
                privacy_mode="full",
                use_docker=False,
                image_identity={"image_digest": None},
                scan_options=options(),
                use_public=False,
                timeout=3.0,
                now=now,
                fetch_json=hf_provider_json,
                fetch_bytes=lambda *a, **k: (_ for _ in ()).throw(
                    AssertionError("HF public index fetched on cache hit")
                ),
                verify_fn=verify_true,
            )
            check(
                "HF cache hit re-verifies exact bytes and reconstructs local-cache provenance",
                hf_cache_hit.get("ok") is True
                and hf_cache_hit["provenance"]["source"] == "local-cache"
                and hf_cache_hit["provenance"]["verified"] is True
                and hf_cache_hit["resolved_sha"] == "a" * 40
                and len(verify_calls) == before_hf_cache_verify + 1,
                hf_cache_hit,
            )
            for name, payload in (
                ("private", hf_payload(private=True)),
                ("gated", hf_payload(gated="manual")),
            ):
                hf_fetch = []
                denied = index_lookup.lookup_huggingface_index(
                    "hf:owner/model",
                    None,
                    profile="balanced",
                    privacy_mode="full",
                    use_docker=False,
                    image_identity={"image_digest": None},
                    scan_options=options(),
                    use_cache=False,
                    timeout=3.0,
                    now=now,
                    fetch_json=lambda url, *, timeout, payload=payload: payload,
                    fetch_bytes=lambda *a, **k: hf_fetch.append(a) or b"{}",
                    verify_fn=verify_true,
                )
                check(
                    f"HF {name} model never fetches the public index",
                    denied.get("ok") is False and not hf_fetch,
                    denied,
                )
            hf_unsupported_calls = []
            for target in (
                "https://huggingface.co/datasets/owner/model",
                "hf:spaces/owner/model",
                "https://user:secret@huggingface.co/owner/model",
                "https://huggingface.co/owner/model/tree/main",
                "https://huggingface.co.evil.com/owner/model",
            ):
                unsupported = index_lookup.lookup_huggingface_index(
                    target,
                    None,
                    profile="balanced",
                    privacy_mode="full",
                    use_docker=False,
                    image_identity={"image_digest": None},
                    scan_options=options(),
                    use_cache=False,
                    timeout=3.0,
                    now=now,
                    fetch_json=lambda *a, **k: hf_unsupported_calls.append("provider") or {},
                    fetch_bytes=lambda *a, **k: hf_unsupported_calls.append("index") or b"{}",
                    verify_fn=verify_true,
                )
                check(
                    f"HF unsupported target {target!r} is rejected before provider/index",
                    unsupported.get("ok") is False
                    and unsupported["attempt"]["eligible"] is False
                    and not hf_unsupported_calls,
                    unsupported,
                )
            index_miss = index_lookup.lookup_huggingface_index(
                "https://huggingface.co/owner/model",
                None,
                profile="balanced",
                privacy_mode="full",
                use_docker=False,
                image_identity={"image_digest": None},
                scan_options=options(),
                use_cache=False,
                timeout=3.0,
                now=now,
                fetch_json=hf_provider_json,
                fetch_bytes=lambda *a, **k: (_ for _ in ()).throw(
                    index_lookup.IndexLookupError("HTTP 404")
                ),
                verify_fn=verify_true,
            )
            check(
                "HF index miss still returns the provider-resolved SHA for pinned fallback",
                index_miss.get("ok") is False
                and index_miss.get("resolved_sha") == "a" * 40
                and index_miss["attempt"]["sha"] == "a" * 40
                and index_miss["attempt"]["public"] is True,
                index_miss,
            )
        with mock.patch.object(index_lookup, "_ensure_cosign", lambda install=False: None):
            hf_no_verify = index_lookup.lookup_huggingface_index(
                "https://huggingface.co/owner/model",
                None,
                profile="balanced",
                privacy_mode="full",
                use_docker=False,
                image_identity={"image_digest": None},
                scan_options=options(),
                timeout=3.0,
                now=now,
                fetch_json=lambda *a, **k: (_ for _ in ()).throw(
                    AssertionError("HF provider fetched without verifier")
                ),
                fetch_bytes=lambda *a, **k: (_ for _ in ()).throw(
                    AssertionError("HF index fetched without verifier")
                ),
                verify_fn=None,
            )
            check(
                "HF lookup does not fetch provider or index when cosign is unavailable",
                hf_no_verify.get("ok") is False
                and "cosign unavailable" in str(hf_no_verify.get("reason")),
                hf_no_verify,
            )

# --- producer freshness and signed-history preservation --------------------------------------
with tempfile.TemporaryDirectory() as td:
    tdp = Path(td)
    report_path = tdp / "psf__requests@a.json"
    bundle_path = tdp / "psf__requests@a.sigstore.json"
    args = SimpleNamespace(
        profile="balanced",
        sign=False,
        no_docker=False,
        no_osv=False,
        no_trust=False,
        privacy_only=False,
        timeout=60,
    )
    fresh_doc = report_doc(use_docker=True)
    report_path.write_text(json.dumps(fresh_doc))
    check(
        "new producer report is reusable",
        index._index_report_current(report_path, bundle_path, "a" * 40, False, args),
    )
    stale_doc = json.loads(json.dumps(fresh_doc))
    stale_doc["meta"]["scanned_at"] = "2020-01-01T00:00:00Z"
    report_path.write_text(json.dumps(stale_doc))
    check(
        "stale GitHub report is refreshed by producer",
        not index._index_report_current(report_path, bundle_path, "a" * 40, False, args),
    )
    model_doc = json.loads(json.dumps(stale_doc))
    model_doc["meta"]["index"]["mode"] = "huggingface"
    report_path.write_text(json.dumps(model_doc))
    check(
        "stale Hugging Face report is refreshed by producer",
        not index._index_report_current(report_path, bundle_path, "a" * 40, False, args),
    )
    modelscope_doc = json.loads(json.dumps(stale_doc))
    modelscope_doc["meta"]["index"]["mode"] = "modelscope"
    report_path.write_text(json.dumps(modelscope_doc))
    check(
        "stale ModelScope report is not unnecessarily rescanned",
        index._index_report_current(report_path, bundle_path, "a" * 40, False, args),
    )
    old_doc = json.loads(json.dumps(fresh_doc))
    old_doc["meta"].pop("scan_options")
    report_path.write_text(json.dumps(old_doc))
    check(
        "old report without scan_options is refreshed",
        not index._index_report_current(report_path, bundle_path, "a" * 40, False, args),
    )
    old_image = json.loads(json.dumps(fresh_doc))
    old_image["meta"].pop("image_ref")
    old_image["meta"].pop("image_digest")
    report_path.write_text(json.dumps(old_image))
    check(
        "old report without image identity is refreshed",
        not index._index_report_current(report_path, bundle_path, "a" * 40, False, args),
    )
    with mock.patch.object(index, "_hf_head", return_value="c" * 40):
        hf_slug, hf_target, hf_ref, hf_sha, hf_local = index._index_resolve(
            "https://huggingface.co/owner/model"
        )
    check(
        "HF producer resolves and pins the immutable model SHA",
        hf_slug == "owner/model"
        and hf_target == "https://huggingface.co/owner/model"
        and hf_ref == hf_sha == "c" * 40
        and hf_local is False,
        (hf_slug, hf_target, hf_ref, hf_sha, hf_local),
    )
    hf_raw = json.dumps(
        report_doc(slug="owner/model", sha="a" * 40, use_docker=True, provider="huggingface")
    )
    hf_doc, _ = index._index_report(hf_raw, "owner/model", "a" * 40, False)
    check(
        "HF producer records canonical identity, mode and full image evidence",
        hf_doc["meta"]["index"]["mode"] == "huggingface"
        and hf_doc["meta"]["scanned_repo"] == "owner/model"
        and hf_doc["meta"]["scanned_sha"] == "a" * 40
        and hf_doc["meta"]["commit"] == "a" * 40
        and hf_doc["meta"]["image_ref"]
        and hf_doc["meta"]["image_digest"],
        hf_doc.get("meta", {}).get("index"),
    )
    hf_expected = expected_for(
        slug="owner/model", sha="a" * 40, use_docker=True, provider="huggingface"
    )
    ok, why, _ = index_lookup.compatible_report(hf_doc, hf_expected, now=time.time())
    check("producer HF report is compatible with index-first reuse", ok, why)
    report_path.write_text(json.dumps(hf_doc))
    check(
        "producer reuses a current HF report for the same SHA",
        index._index_report_current(report_path, bundle_path, "a" * 40, False, args),
    )
    wrong_mode = json.loads(json.dumps(hf_doc))
    wrong_mode["meta"]["index"]["mode"] = "github"
    report_path.write_text(json.dumps(wrong_mode))
    check(
        "producer mode-aware reuse rejects a mismatched index mode",
        not index._index_report_current(
            report_path, bundle_path, "a" * 40, False, args, mode="huggingface"
        ),
    )

with tempfile.TemporaryDirectory() as td:
    src = Path(td) / "src"
    src.mkdir()
    (src / "README.md").write_text("hello\n")
    out = Path(td) / "out"
    slug, target, ref, sha, local = index._index_resolve(str(src))
    report_path, bundle_path, _page = index._index_paths(out, slug, sha)
    report_path.parent.mkdir(parents=True, exist_ok=True)
    old_report = b'{"old":true}'
    old_bundle = b'{"oldBundle":true}'
    report_path.write_bytes(old_report)
    bundle_path.write_bytes(old_bundle)
    args = SimpleNamespace(
        profile="balanced",
        no_docker=True,
        no_osv=True,
        no_trust=True,
        privacy_only=False,
        timeout=60,
        sign=True,
        key=None,
    )
    minimal = json.dumps(
        {
            "version": VERSION,
            "verdict": "GREEN",
            "why": "",
            "counts": {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0},
            "meta": {"scan_options": options(), "complete": True},
            "findings": [],
            "notes": [],
        }
    )
    with (
        mock.patch.object(index, "scan_json_report", return_value=minimal),
        mock.patch.object(index, "cosign_sign_blob", return_value=(False, "signing failed")),
    ):
        row = index._index_scan(str(src), out, args)
    check(
        "failed signed refresh preserves existing signed history",
        row.get("status") == "failed"
        and report_path.read_bytes() == old_report
        and bundle_path.read_bytes() == old_bundle,
        row,
    )


# --- CLI integration: eligibility, fresh/no-index, provenance, compact output ----------------
def scan_args(*extra):
    parser = cli.build_parser()
    return parser.parse_args(["scan", *extra])


with tempfile.TemporaryDirectory() as td:
    tdp = Path(td)
    # Actual GitHub target forms are eligible before fetch; local paths and opt-outs are not.
    for raw in (
        "psf/requests",
        "github:psf/requests",
        "https://github.com/psf/requests",
        "https://github.com/psf/requests.git",
    ):
        resolved = resolve_scan_target(raw, cwd=tdp).value
        a = scan_args(resolved, "--no-docker", "--no-osv", "--no-trust")
        eligible, why = cli._index_eligibility(
            a,
            resolved,
            consumer=False,
            maintainer=False,
            policy_ctx=SimpleNamespace(source="builtin"),
            offline_requested=False,
        )
        check(f"eligible GitHub syntax {raw}", eligible, why)
    for raw in (
        "hf:owner/model",
        "huggingface:owner/model",
        "https://huggingface.co/owner/model",
        "https://huggingface.co/owner/model.git",
    ):
        resolved = resolve_scan_target(raw, cwd=tdp).value
        a = scan_args(resolved, "--no-docker", "--no-osv", "--no-trust")
        eligible, why = cli._index_eligibility(
            a,
            resolved,
            consumer=False,
            maintainer=False,
            policy_ctx=SimpleNamespace(source="builtin"),
            offline_requested=False,
        )
        check(f"eligible Hugging Face syntax {raw}", eligible, why)
    for raw in (
        "hf:datasets/owner/model",
        "hf:spaces/owner/model",
        "https://huggingface.co/datasets/owner/model",
        "https://huggingface.co/owner/model/tree/main",
        "https://user:secret@huggingface.co/owner/model",
        "https://huggingface.co.evil.com/owner/model",
    ):
        resolved = resolve_scan_target(raw, cwd=tdp).value
        a = scan_args(resolved, "--no-docker", "--no-osv", "--no-trust")
        eligible, why = cli._index_eligibility(
            a,
            resolved,
            consumer=False,
            maintainer=False,
            policy_ctx=SimpleNamespace(source="builtin"),
            offline_requested=False,
        )
        check(f"unsupported Hugging Face target is not index-eligible: {raw}", not eligible, why)
    a = scan_args(
        "https://huggingface.co/owner/model",
        "--no-docker",
        "--no-osv",
        "--no-trust",
        "--ref",
        "feature/x",
    )
    check(
        "Hugging Face branch ref is not index-eligible",
        not cli._index_eligibility(
            a,
            "https://huggingface.co/owner/model",
            consumer=False,
            maintainer=False,
            policy_ctx=SimpleNamespace(source="builtin"),
            offline_requested=False,
        )[0],
    )
    a = scan_args(
        "https://huggingface.co/owner/model",
        "--no-docker",
        "--no-osv",
        "--no-trust",
        "--ref",
        "b" * 40,
    )
    check(
        "Hugging Face full SHA ref is index-eligible",
        cli._index_eligibility(
            a,
            "https://huggingface.co/owner/model",
            consumer=False,
            maintainer=False,
            policy_ctx=SimpleNamespace(source="builtin"),
            offline_requested=False,
        )[0],
    )
    local = tdp / "local"
    local.mkdir()
    a = scan_args(str(local), "--no-docker", "--no-osv", "--no-trust")
    check(
        "local target is not index-eligible",
        not cli._index_eligibility(
            a,
            str(local),
            consumer=False,
            maintainer=False,
            policy_ctx=SimpleNamespace(source="builtin"),
            offline_requested=False,
        )[0],
    )
    a = scan_args(
        "https://github.com/psf/requests",
        "--no-docker",
        "--no-osv",
        "--no-trust",
        "--ref",
        "feature/x",
    )
    check(
        "branch ref is not index-eligible",
        not cli._index_eligibility(
            a,
            "https://github.com/psf/requests.git",
            consumer=False,
            maintainer=False,
            policy_ctx=SimpleNamespace(source="builtin"),
            offline_requested=False,
        )[0],
    )
    a = scan_args(
        "https://github.com/psf/requests",
        "--no-docker",
        "--no-osv",
        "--no-trust",
        "--ref",
        "b" * 40,
    )
    check(
        "full SHA ref is index-eligible",
        cli._index_eligibility(
            a,
            "https://github.com/psf/requests.git",
            consumer=False,
            maintainer=False,
            policy_ctx=SimpleNamespace(source="builtin"),
            offline_requested=False,
        )[0],
    )
    for flag in ("--fresh", "--no-index"):
        a = scan_args(
            "https://github.com/psf/requests", "--no-docker", "--no-osv", "--no-trust", flag
        )
        check(
            f"{flag} disables index eligibility",
            not cli._index_eligibility(
                a,
                "https://github.com/psf/requests.git",
                consumer=False,
                maintainer=False,
                policy_ctx=SimpleNamespace(source="builtin"),
                offline_requested=False,
            )[0],
        )
    with mock.patch.dict(os.environ, {"BEAGLE_OFFLINE": "1"}):
        a = scan_args("https://github.com/psf/requests", "--no-docker", "--no-osv", "--no-trust")
        check(
            "BEAGLE_OFFLINE disables index eligibility",
            not cli._index_eligibility(
                a,
                "https://github.com/psf/requests.git",
                consumer=False,
                maintainer=False,
                policy_ctx=SimpleNamespace(source="builtin"),
                offline_requested=cli._scan_offline_requested(a),
            )[0],
        )
    a = scan_args(
        "https://github.com/psf/requests",
        "--consumer",
        "--action",
        "install",
        "--no-docker",
        "--no-osv",
        "--no-trust",
    )
    check(
        "consumer mode is not index-eligible",
        not cli._index_eligibility(
            a,
            "https://github.com/psf/requests.git",
            consumer=True,
            maintainer=False,
            policy_ctx=SimpleNamespace(source="builtin"),
            offline_requested=False,
        )[0],
    )
    with mock.patch.dict(os.environ, {"BEAGLE_LLM_URL": "http://127.0.0.1:9/v1"}):
        a = scan_args("https://github.com/psf/requests", "--no-docker", "--no-osv", "--no-trust")
        check(
            "BEAGLE_LLM_URL blocks index reuse",
            not cli._index_eligibility(
                a,
                "https://github.com/psf/requests.git",
                consumer=False,
                maintainer=False,
                policy_ctx=SimpleNamespace(source="builtin"),
                offline_requested=False,
            )[0],
        )
    with mock.patch.dict(os.environ, {"BEAGLE_NO_INDEX": "1"}):
        a = scan_args("https://github.com/psf/requests", "--no-docker", "--no-osv", "--no-trust")
        check(
            "BEAGLE_NO_INDEX blocks index reuse for older workflow refs",
            not cli._index_eligibility(
                a,
                "https://github.com/psf/requests.git",
                consumer=False,
                maintainer=False,
                policy_ctx=SimpleNamespace(source="builtin"),
                offline_requested=False,
            )[0],
        )

    # Index happy path in cmd_scan: no clone, provenance in JSON/stdout, exit code preserved.
    idx_report = report_doc(use_docker=False, opts=options(no_osv=True, no_trust=True))
    idx_report["meta"]["target"] = "https://github.com/psf/requests.git"
    idx_report["meta"]["capabilities"] = {}
    idx_result = {
        "ok": True,
        "report": idx_report,
        "provenance": {
            "source": "index",
            "verified": True,
            "verification": "cosign-keyless",
            "signer_identity": index_lookup.INDEX_IDENTITY,
            "issuer": index_lookup.VERIFY_ISSUER,
            "index_url": "https://repobeagle.javierbits.com/results/psf/requests@"
            + "a" * 40
            + ".json",
            "bundle_url": "https://repobeagle.javierbits.com/results/psf/requests@"
            + "a" * 40
            + ".sigstore.json",
            "report_sha256": "sha256:" + "1" * 64,
            "bundle_sha256": "sha256:" + "2" * 64,
            "verified_at": "2026-12-19T00:00:00Z",
            "fetched_at": "2026-12-19T00:00:00Z",
            "scanned_at": idx_report["meta"]["scanned_at"],
            "age_seconds": 10.0,
            "revision": "a" * 40,
            "revision_kind": "commit",
            "lookup_seconds": 0.01,
            "scan_seconds": 1.5,
            "cache": "miss",
            "fresh": True,
        },
        "attempt": {
            "eligible": True,
            "stage": "index",
            "public": True,
            "slug": "psf/requests",
            "sha": "a" * 40,
        },
    }
    out_json = tdp / "index-report.json"
    args = scan_args(
        "https://github.com/psf/requests",
        "--no-docker",
        "--no-osv",
        "--no-trust",
        "--no-cache",
        "--no-color",
        "--json",
        str(out_json),
    )
    seen_lookup = []

    def fake_lookup(target, ref, **kwargs):
        seen_lookup.append((target, ref, kwargs))
        return idx_result

    with (
        mock.patch("repobeagle.index_lookup.lookup_github_index", side_effect=fake_lookup),
        mock.patch.object(
            cli, "fetch_repo", side_effect=AssertionError("index reuse must not clone")
        ),
    ):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = cli.cmd_scan(args)
    stdout = out.getvalue()
    stderr = err.getvalue()
    doc = json.loads(out_json.read_text())
    check(
        "cmd_scan uses verified index without cloning and preserves exit code",
        rc == 2 and len(seen_lookup) == 1 and doc["meta"]["provenance"]["source"] == "index",
        (rc, seen_lookup, doc.get("meta", {}).get("provenance")),
    )
    check(
        "compact output shows index provenance and no fetch chatter",
        "signed public index (cosign verified)" in stdout
        and "RED — DO NOT RUN" in stdout
        and "limited evidence" in stderr
        and "[repobeagle] fetching" not in stderr
        and "Don't clone what you haven't sniffed" not in stderr,
        (stdout[:300], stderr[:300]),
    )

    # --verbose shows verification details and full technical findings.
    args_v = scan_args(
        "https://github.com/psf/requests",
        "--no-docker",
        "--no-osv",
        "--no-trust",
        "--no-cache",
        "--no-color",
        "--verbose",
    )
    with mock.patch("repobeagle.index_lookup.lookup_github_index", side_effect=fake_lookup):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc_v = cli.cmd_scan(args_v)
    check(
        "verbose scan shows verification details and full findings",
        rc_v == 2
        and "signer identity:" in out.getvalue()
        and "report sha256:" in out.getvalue()
        and "Findings (" in out.getvalue()
        and "Confidence —" in out.getvalue(),
        out.getvalue()[:800],
    )

    # --no-index, --fresh and consumer never invoke index lookup.
    for extra in (
        ["--no-index"],
        ["--fresh"],
        ["--consumer", "--action", "install"],
    ):
        args_skip = scan_args(
            "https://github.com/psf/requests",
            "--no-docker",
            "--no-osv",
            "--no-trust",
            "--no-cache",
            "--no-color",
            *extra,
        )
        with (
            mock.patch(
                "repobeagle.index_lookup.lookup_github_index",
                side_effect=AssertionError("lookup called"),
            ),
            mock.patch.object(cli, "fetch_repo", side_effect=RuntimeError("stop-before-fetch")),
        ):
            out, err = io.StringIO(), io.StringIO()
            skipped = False
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                try:
                    cli.cmd_scan(args_skip)
                except RuntimeError as ex:
                    skipped = str(ex) == "stop-before-fetch"
        check(f"{' '.join(extra)} skips index lookup", skipped)

    # HF index happy path in cmd_scan: lookup_huggingface_index, no clone, provenance preserved.
    idx_hf_report = report_doc(
        slug="owner/model",
        sha="a" * 40,
        provider="huggingface",
        opts=options(no_osv=True, no_trust=True),
    )
    idx_hf_result = {
        "ok": True,
        "report": idx_hf_report,
        "provenance": {
            "source": "index",
            "verified": True,
            "verification": "cosign-keyless",
            "signer_identity": index_lookup.INDEX_IDENTITY,
            "issuer": index_lookup.VERIFY_ISSUER,
            "index_url": "https://repobeagle.javierbits.com/results/owner/model@"
            + "a" * 40
            + ".json",
            "bundle_url": "https://repobeagle.javierbits.com/results/owner/model@"
            + "a" * 40
            + ".sigstore.json",
            "report_sha256": "sha256:" + "1" * 64,
            "bundle_sha256": "sha256:" + "2" * 64,
            "verified_at": "2026-12-19T00:00:00Z",
            "fetched_at": "2026-12-19T00:00:00Z",
            "scanned_at": idx_hf_report["meta"]["scanned_at"],
            "age_seconds": 10.0,
            "revision": "a" * 40,
            "revision_kind": "commit",
            "lookup_seconds": 0.01,
            "scan_seconds": 1.5,
            "cache": "miss",
            "fresh": True,
        },
        "attempt": {
            "eligible": True,
            "stage": "index",
            "public": True,
            "slug": "owner/model",
            "sha": "a" * 40,
        },
        "resolved_sha": "a" * 40,
        "slug": "owner/model",
    }
    hf_out_json = tdp / "hf-index-report.json"
    seen_hf_lookup = []

    def fake_hf_lookup(target, ref, **kwargs):
        seen_hf_lookup.append((target, ref, kwargs))
        return idx_hf_result

    args_hf = scan_args(
        "hf:owner/model",
        "--no-docker",
        "--no-osv",
        "--no-trust",
        "--no-cache",
        "--no-color",
        "--json",
        str(hf_out_json),
    )
    with (
        mock.patch(
            "repobeagle.index_lookup.lookup_huggingface_index", side_effect=fake_hf_lookup
        ),
        mock.patch(
            "repobeagle.index_lookup.lookup_github_index",
            side_effect=AssertionError("GitHub lookup called for HF target"),
        ),
        mock.patch.object(
            cli, "fetch_repo", side_effect=AssertionError("HF index reuse must not clone")
        ),
    ):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc_hf = cli.cmd_scan(args_hf)
    hf_doc_out = json.loads(hf_out_json.read_text())
    check(
        "cmd_scan reuses a verified HF index report without cloning and preserves exit code",
        rc_hf == 2
        and len(seen_hf_lookup) == 1
        and seen_hf_lookup[0][0] == "https://huggingface.co/owner/model"
        and hf_doc_out["meta"]["provenance"]["source"] == "index"
        and hf_doc_out["meta"]["provenance"]["revision"] == "a" * 40,
        (rc_hf, seen_hf_lookup, hf_doc_out.get("meta", {}).get("provenance")),
    )
    check(
        "HF compact output shows signed public index provenance",
        "signed public index (cosign verified)" in out.getvalue()
        and "RED — DO NOT RUN" in out.getvalue()
        and "limited evidence" in err.getvalue()
        and "[repobeagle] fetching" not in err.getvalue(),
        (out.getvalue()[:300], err.getvalue()[:300]),
    )

    # HF index miss after provider resolution pins the fallback fetch to that SHA.
    hf_miss = {
        "ok": False,
        "reason": "HTTP 404",
        "attempt": {
            "eligible": True,
            "stage": "index",
            "public": True,
            "slug": "owner/model",
            "sha": "b" * 40,
            "seconds": 0.01,
        },
        "resolved_sha": "b" * 40,
        "slug": "owner/model",
    }
    pinned_calls = []

    def fake_hf_fetch(target, work, ref=None, since=None):
        pinned_calls.append((target, ref, since))
        raise RuntimeError("stop-before-fetch")

    args_hf_fallback = scan_args(
        "hf:owner/model",
        "--no-docker",
        "--no-osv",
        "--no-trust",
        "--no-cache",
        "--no-color",
    )
    with (
        mock.patch("repobeagle.index_lookup.lookup_huggingface_index", return_value=hf_miss),
        mock.patch.object(cli, "fetch_repo", side_effect=fake_hf_fetch),
    ):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            try:
                cli.cmd_scan(args_hf_fallback)
                hf_fallback_stopped = False
            except RuntimeError as ex:
                hf_fallback_stopped = str(ex) == "stop-before-fetch"
    check(
        "HF index miss pins the fallback clone to the provider-resolved SHA",
        hf_fallback_stopped
        and pinned_calls == [("https://huggingface.co/owner/model", "b" * 40, None)],
        pinned_calls,
    )

    # HF consumer and opt-out flags never invoke index lookup.
    for extra in (
        ["--no-index"],
        ["--fresh"],
        ["--consumer", "--action", "install"],
    ):
        args_skip = scan_args(
            "hf:owner/model",
            "--no-docker",
            "--no-osv",
            "--no-trust",
            "--no-cache",
            "--no-color",
            *extra,
        )
        with (
            mock.patch(
                "repobeagle.index_lookup.lookup_huggingface_index",
                side_effect=AssertionError("HF lookup called"),
            ),
            mock.patch(
                "repobeagle.index_lookup.lookup_github_index",
                side_effect=AssertionError("GitHub lookup called"),
            ),
            mock.patch.object(cli, "fetch_repo", side_effect=RuntimeError("stop-before-fetch")),
        ):
            out, err = io.StringIO(), io.StringIO()
            hf_skipped = False
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                try:
                    cli.cmd_scan(args_skip)
                except RuntimeError as ex:
                    hf_skipped = str(ex) == "stop-before-fetch"
        check(f"HF {' '.join(extra)} skips index lookup", hf_skipped)

# Fresh ignores analysis cache and writes no cache entry.
with tempfile.TemporaryDirectory() as td:
    cache = Path(td) / "cache"
    env = dict(os.environ, XDG_CACHE_HOME=str(cache), BEAGLE_NO_UPDATE_CHECK="1")
    cmd = [
        sys.executable,
        "repobeagle.py",
        "scan",
        "tests/fixtures/trap-npm",
        "--no-docker",
        "--no-osv",
        "--no-trust",
        "--no-color",
        "--json",
        str(Path(td) / "r.json"),
    ]
    r1 = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True, env=env, timeout=120)
    d1 = json.loads((Path(td) / "r.json").read_text())
    files_after_miss = list((cache / "repobeagle" / "results").glob("*.json"))
    r2 = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True, env=env, timeout=120)
    d2 = json.loads((Path(td) / "r.json").read_text())
    r3 = subprocess.run(
        cmd + ["--fresh"], cwd=ROOT, capture_output=True, text=True, env=env, timeout=120
    )
    d3 = json.loads((Path(td) / "r.json").read_text())
    files_after_fresh = list((cache / "repobeagle" / "results").glob("*.json"))
    check(
        "cache miss/hit then --fresh disables cache and skips writing",
        d1["meta"]["cache"] == "miss"
        and d2["meta"]["cache"] == "hit"
        and d3["meta"]["cache"] == "disabled"
        and "analysis cache hit" in r2.stdout
        and any("fresh" in n for n in d3.get("notes") or [])
        and len(files_after_miss) == 1
        and files_after_fresh == files_after_miss
        and r1.returncode == r2.returncode == r3.returncode == 2,
        (
            d1["meta"].get("cache"),
            d2["meta"].get("cache"),
            d3["meta"].get("cache"),
            r2.stdout[:200],
            r3.returncode,
        ),
    )

# Compact output: narrow width, specific why/tree/recommendation, no verbose findings or banner.
env = dict(os.environ, BEAGLE_NO_UPDATE_CHECK="1", COLUMNS="38", XDG_CACHE_HOME=tempfile.mkdtemp())
compact = subprocess.run(
    [
        sys.executable,
        "repobeagle.py",
        "scan",
        "tests/fixtures/trap-npm",
        "--consumer",
        "--action",
        "install",
        "--no-docker",
        "--no-osv",
        "--no-trust",
        "--no-cache",
        "--no-color",
    ],
    cwd=ROOT,
    capture_output=True,
    text=True,
    env=env,
    timeout=120,
)
combined = compact.stdout + compact.stderr
widths = [
    sum(2 if unicodedata.east_asian_width(ch) in ("W", "F") else 1 for ch in line)
    for line in combined.splitlines()
]
check(
    "compact output stays within narrow width and hides chatter",
    compact.returncode == 2
    and max(widths or [0]) <= 38
    and "✗ BLOCK INSTALLATION" in combined
    and "The npm postinstall script" in combined
    and "credentials (.ssh/)" in combined
    and "Review the installation script" in combined
    and "Findings (" not in combined
    and "Summary —" not in combined
    and "Confidence —" not in combined
    and "Don't clone what you haven't sniffed" not in combined
    and "[repobeagle] fetching" not in combined
    and "[repobeagle] JSON written" not in combined,
    (compact.returncode, max(widths or [0]), combined[:1200]),
)
verbose = subprocess.run(
    [
        sys.executable,
        "repobeagle.py",
        "scan",
        "tests/fixtures/trap-npm",
        "--consumer",
        "--action",
        "install",
        "--no-docker",
        "--no-osv",
        "--no-trust",
        "--no-cache",
        "--no-color",
        "--verbose",
    ],
    cwd=ROOT,
    capture_output=True,
    text=True,
    env=env,
    timeout=120,
)
check(
    "verbose output restores technical findings and legacy summary",
    "Findings (" in verbose.stdout
    and "Summary —" in verbose.stdout
    and "Confidence —" in verbose.stdout
    and "Don't clone what you haven't sniffed" in verbose.stderr,
    (verbose.stdout[:300], verbose.stderr[:300]),
)
report_only = subprocess.run(
    [
        sys.executable,
        "repobeagle.py",
        "scan",
        "tests/fixtures/control-clean",
        "--no-docker",
        "--no-osv",
        "--no-trust",
        "--no-cache",
        "--no-color",
    ],
    cwd=ROOT,
    capture_output=True,
    text=True,
    env=env,
    timeout=120,
)
combined_report_only = report_only.stdout + report_only.stderr
report_only_widths = [
    sum(2 if unicodedata.east_asian_width(ch) in ("W", "F") else 1 for ch in line)
    for line in combined_report_only.splitlines()
]
check(
    "report-only advisory warning wraps to the terminal width",
    report_only.returncode == 0
    and "limited evidence" in report_only.stderr
    and max(report_only_widths or [0]) <= 38,
    (report_only.returncode, max(report_only_widths or [0]), report_only.stderr[:400]),
)

sys.exit(fail)

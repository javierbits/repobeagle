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
from repobeagle.targets import resolve_scan_target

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
):
    now = time.time() if scanned_at is None else scanned_at
    stamp = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now))
    meta = {
        "target": f"https://github.com/{slug}.git",
        "ref": sha,
        "commit": sha,
        "mode": "docker (--network none, read-only)" if use_docker else "local (no docker)",
        "profile": profile,
        "files": 1,
        "seconds": 1.5,
        "scanned_at": stamp,
        "tools": {
            "osv-scanner": {"findings": 0, "seconds": 0.1, "ok": True},
            "trust": {"findings": 0, "seconds": 0.1, "ok": True},
        },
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
        "index": {"name": "repobeagle", "version": VERSION, "mode": "github"},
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

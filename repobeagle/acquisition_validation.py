"""Shared authoritative validation for acquisition reports.

Used by the consumer `run` wrapper and direct receipt issuance so both consumers
reconcile the original request, acquisition identity, underlying result/manifest,
acquired content evidence, decision table and effective policy identically.
Report validity, identity/request compatibility, content integrity and authorization
eligibility are reported separately.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from typing import Any

from .contracts import (
    Manifest,
    acquired_content_digest,
    resolve_selected_paths,
    selection_issues,
    selection_match,
)

MODEL_SCHEMES = {"hf", "huggingface", "modelscope", "openface"}
PACKAGE_SCHEMES = {
    "npm": "npm",
    "pypi": "pypi",
    "cargo": "cargo",
    "oci": "oci",
    "git": "git",
    "git+https": "git",
    "git+file": "git",
}
PACKAGE_RESOLVERS = {"npm": "npm", "pypi": "pypi", "cargo": "cargo", "oci": "oci", "git": "git"}
RESOLVER_SCHEMES = {
    "hf": {"hf", "huggingface"},
    "huggingface": {"hf", "huggingface"},
    "modelscope": {"modelscope"},
    "openface": {"openface"},
    "npm": {"npm"},
    "pypi": {"pypi"},
    "cargo": {"cargo"},
    "oci": {"oci"},
    "git": {"git", "git+https", "git+file"},
}
PROVIDER_SCHEMES = {
    "huggingface": {"hf", "huggingface", "openface"},
    "modelscope": {"modelscope"},
    "openface": {"openface"},
}
EXPECTED_KINDS = {
    "model": "model",
    "hf": "model",
    "huggingface": "model",
    "modelscope": "model",
    "openface": "model",
    "npm": "npm",
    "pypi": "pypi",
    "cargo": "cargo",
    "oci": "oci",
    "git": "git",
}


def _identity_info(value: Any, repo_type_hint: str = "") -> dict[str, Any]:
    """Canonical provider/repository-type/path plus explicit URL-type conflict info."""
    if not value or not isinstance(value, str):
        return {
            "provider": "",
            "repo_type": repo_type_hint or "model",
            "path": "",
            "encoded_repo_type": "",
            "repo_type_conflict": False,
            "invalid": False,
        }
    raw = str(value).strip()
    provider = ""
    derived_type = "model"
    encoded_type = ""
    path_part = ""
    invalid = False
    if "://" in raw:
        from urllib.parse import urlsplit

        try:
            u = urlsplit(raw)
            scheme = u.scheme.lower()
            host = (u.hostname or "").lower()
            path_part = u.path.strip("/")
        except (ValueError, UnicodeError):
            return {
                "provider": "",
                "repo_type": repo_type_hint or "model",
                "path": "",
                "encoded_repo_type": "",
                "repo_type_conflict": False,
                "invalid": True,
            }
        if scheme in ("http", "https"):
            if host == "huggingface.co":
                provider = "huggingface"
                if path_part.startswith("datasets/"):
                    derived_type, encoded_type, path_part = (
                        "dataset",
                        "dataset",
                        path_part[len("datasets/") :],
                    )
                elif path_part.startswith("spaces/"):
                    derived_type, encoded_type, path_part = (
                        "space",
                        "space",
                        path_part[len("spaces/") :],
                    )
            elif host in (
                "modelscope.ai",
                "www.modelscope.ai",
                "modelscope.cn",
                "www.modelscope.cn",
            ):
                provider = "modelscope"
                if path_part.startswith("datasets/"):
                    derived_type, encoded_type, path_part = (
                        "dataset",
                        "dataset",
                        path_part[len("datasets/") :],
                    )
            elif host == "openface.co":
                provider = "openface"
            else:
                provider = host
        elif scheme in ("hf", "huggingface"):
            provider = "huggingface"
            combined = (u.netloc + "/" + path_part).strip("/")
            if combined.startswith("datasets/"):
                derived_type, encoded_type, combined = (
                    "dataset",
                    "dataset",
                    combined[len("datasets/") :],
                )
            elif combined.startswith("spaces/"):
                derived_type, encoded_type, combined = "space", "space", combined[len("spaces/") :]
            path_part = combined
        elif scheme == "modelscope":
            provider = "modelscope"
            combined = (u.netloc + "/" + path_part).strip("/")
            if combined.startswith("datasets/"):
                derived_type, encoded_type, combined = (
                    "dataset",
                    "dataset",
                    combined[len("datasets/") :],
                )
            path_part = combined
        elif scheme == "openface":
            provider = "openface"
            path_part = (u.netloc + "/" + path_part).strip("/")
        else:
            path_part = (u.netloc + "/" + path_part).strip("/")
    else:
        path_part = raw.strip("/")
        if path_part.startswith("datasets/"):
            derived_type, encoded_type, path_part = (
                "dataset",
                "dataset",
                path_part[len("datasets/") :],
            )
        elif path_part.startswith("spaces/"):
            derived_type, encoded_type, path_part = "space", "space", path_part[len("spaces/") :]
    repo_type = repo_type_hint or derived_type or "model"
    conflict = bool(repo_type_hint and encoded_type and repo_type_hint != encoded_type)
    return {
        "provider": provider,
        "repo_type": repo_type,
        "path": path_part.lower(),
        "encoded_repo_type": encoded_type,
        "repo_type_conflict": conflict,
        "invalid": invalid,
    }


def canonical_model_identity(value: Any, repo_type_hint: str = "") -> dict[str, str]:
    """Canonical provider/repository-type/owner-repo identity for model URLs and ids."""
    info = _identity_info(value, repo_type_hint)
    return {"provider": info["provider"], "repo_type": info["repo_type"], "path": info["path"]}


def _kind_for_scheme(scheme: str) -> str:
    if scheme in MODEL_SCHEMES:
        return "model"
    return PACKAGE_SCHEMES.get(scheme, "")


def _kind_for_resolver(resolver: str) -> str:
    if resolver in MODEL_SCHEMES:
        return "model"
    return PACKAGE_RESOLVERS.get(resolver, "")


def _str_list(value: Any) -> tuple[list[str], bool]:
    if value is None:
        return [], True
    if not isinstance(value, list) or not all(isinstance(x, str) for x in value):
        return [], False
    return list(value), True


def _digest_ok(value: str, expected_algo: str = "") -> bool:
    if not isinstance(value, str) or ":" not in value:
        return False
    algo, _, hexpart = value.partition(":")
    if algo not in ("sha256", "sha512"):
        return False
    if expected_algo and expected_algo != algo:
        return False
    need = 64 if algo == "sha256" else 128
    return bool(re.fullmatch(rf"[0-9a-fA-F]{{{need}}}", hexpart))


def _validate_content(
    *,
    manifest_obj: Manifest | None,
    result: Mapping[str, Any],
    request: Mapping[str, Any],
    expected_state: str,
    expected_action: str,
    expected_manifest_digest: str,
    bad,
) -> None:
    """Reconcile acquired blob evidence with manifest expectations."""
    raw_blobs = result.get("blobs")
    if expected_state == "preflight":
        if raw_blobs not in (None, []):
            bad("CONTENT_EVIDENCE_UNEXPECTED")
        return
    if raw_blobs is None:
        bad("CONTENT_EVIDENCE_MISSING")
        return
    if not isinstance(raw_blobs, list):
        bad("CONTENT_EVIDENCE_INVALID")
        return
    if not raw_blobs:
        bad("CONTENT_EVIDENCE_MISSING")
        return
    if manifest_obj is None:
        return
    from .git_content import reconciled_archive

    if manifest_obj.resolver == "git" and not reconciled_archive(manifest_obj):
        bad("GIT_ARCHIVE_PROVENANCE_MISMATCH")
    entries = list(manifest_obj.entries)
    if not entries:
        bad("CONTENT_MANIFEST_EMPTY")
        return
    by_path = {e.path: e for e in entries}
    if len(by_path) != len(entries):
        bad("CONTENT_MANIFEST_DUPLICATE")
    seen_paths: set[str] = set()
    blob_by_path: dict[str, Mapping[str, Any]] = {}
    blob_ids: dict[str, tuple[str, int | None]] = {}
    git_by_storage: dict[str, str] = {}
    storage_by_git: dict[str, str] = {}
    for raw in raw_blobs:
        if not isinstance(raw, Mapping):
            bad("CONTENT_EVIDENCE_INVALID")
            continue
        path = raw.get("path_in_manifest")
        if not isinstance(path, str) or not path:
            bad("CONTENT_EVIDENCE_INVALID")
            continue
        if path in seen_paths:
            bad("CONTENT_BLOB_AMBIGUOUS")
            continue
        seen_paths.add(path)
        if path not in by_path:
            bad("CONTENT_BLOB_UNEXPECTED")
            continue
        blob_by_path[path] = raw
        entry = by_path[path]
        expected_digest = entry.digest or ""
        expected_algo = entry.digest_algorithm or ""
        if not expected_digest or entry.verification_scope != "full":
            bad("CONTENT_EXPECTATION_MISSING")
            continue
        if ":" not in expected_digest:
            expected_digest = f"{expected_algo}:{expected_digest}"
        git = expected_algo == "git-sha1"
        if not (
            re.fullmatch(r"git-sha1:[0-9a-f]{40}", expected_digest)
            if git
            else _digest_ok(expected_digest, expected_algo)
        ):
            bad("CONTENT_EXPECTATION_INVALID")
            continue
        if raw.get("verified") is not True:
            bad("CONTENT_BLOB_UNVERIFIED")
        digest = raw.get("digest")
        expected_field = raw.get("expected_digest")
        observed = raw.get("observed_digest")
        blob_id = raw.get("blob_id")
        if not isinstance(digest, str) or not (
            _digest_ok(digest, "sha256") if git else digest == expected_digest
        ):
            bad("CONTENT_DIGEST_MISMATCH")
        elif git:
            # A deduplicated blob must have one consistent identity in both namespaces.
            storage = digest.lower()
            if (
                git_by_storage.setdefault(storage, expected_digest) != expected_digest
                or storage_by_git.setdefault(expected_digest, storage) != storage
            ):
                bad("CONTENT_GIT_IDENTITY_CONFLICT")
        if not isinstance(expected_field, str) or expected_field != expected_digest:
            bad("CONTENT_EXPECTED_DIGEST_MISMATCH")
        if not isinstance(observed, str) or observed != expected_digest:
            bad("CONTENT_OBSERVED_DIGEST_MISMATCH")
        if not isinstance(blob_id, str) or not blob_id:
            bad("CONTENT_BLOB_ID_MISSING")
        elif not _digest_ok(blob_id):
            bad("CONTENT_BLOB_ID_INVALID")
        elif blob_id != digest:
            bad("CONTENT_BLOB_ID_MISMATCH")
        if isinstance(digest, str):
            prev = blob_ids.get(digest)
            size_val = raw.get("size")
            if prev is not None and prev != (
                digest,
                size_val if isinstance(size_val, int) else None,
            ):
                bad("CONTENT_BLOB_CONTRADICTORY")
            blob_ids[digest] = (digest, size_val if isinstance(size_val, int) else None)
        size = raw.get("size")
        if entry.size is not None:
            if not isinstance(size, int) or isinstance(size, bool) or size != entry.size:
                bad("CONTENT_SIZE_MISMATCH")
        elif not isinstance(size, int) or isinstance(size, bool) or size < 0:
            bad("CONTENT_SIZE_INVALID")
    for path in by_path:
        if path not in blob_by_path:
            bad("CONTENT_BLOB_MISSING")
    gaps = result.get("gaps")
    if gaps is not None:
        if not isinstance(gaps, list):
            bad("CONTENT_GAPS_INVALID")
        else:
            for gap in gaps:
                if not isinstance(gap, Mapping):
                    bad("CONTENT_GAPS_INVALID")
                    break
                if "code" in gap and not isinstance(gap.get("code"), str):
                    bad("CONTENT_GAPS_INVALID")
                    break
            if gaps:
                bad("CONTENT_GAPS_UNRESOLVED")
    if "provisional_receipt" in result and result.get("provisional_receipt") is not None:
        provisional = result.get("provisional_receipt")
        if not isinstance(provisional, Mapping):
            bad("PROVISIONAL_RECEIPT_MISMATCH")
        else:
            if str(provisional.get("schema") or "") != "receipt-provisional":
                bad("PROVISIONAL_RECEIPT_MISMATCH")
            if provisional.get("schema_version") != 1:
                bad("PROVISIONAL_RECEIPT_MISMATCH")
            if str(provisional.get("state") or "") != "verified":
                bad("PROVISIONAL_RECEIPT_MISMATCH")
            if str(provisional.get("origin") or "") != manifest_obj.origin:
                bad("PROVISIONAL_RECEIPT_MISMATCH")
            if str(provisional.get("resolved_revision") or "") != manifest_obj.resolved_revision:
                bad("PROVISIONAL_RECEIPT_MISMATCH")
            if str(provisional.get("manifest_digest") or "") != expected_manifest_digest:
                bad("PROVISIONAL_RECEIPT_MISMATCH")
            acq_action = request.get("acquisition_action") if isinstance(request, Mapping) else ""
            wanted_action = (
                str(acq_action) if isinstance(acq_action, str) and acq_action else expected_action
            )
            if (
                not isinstance(provisional.get("action"), str)
                or str(provisional.get("action")) != wanted_action
            ):
                bad("PROVISIONAL_RECEIPT_MISMATCH")
            expected_artifact_digest = acquired_content_digest(
                [b for b in raw_blobs if isinstance(b, Mapping)]
            )
            artifact_digest = provisional.get("artifact_digest")
            if not isinstance(artifact_digest, str) or not artifact_digest:
                bad("PROVISIONAL_ARTIFACT_DIGEST_MISSING")
            elif not _digest_ok(artifact_digest):
                bad("PROVISIONAL_ARTIFACT_DIGEST_INVALID")
            elif artifact_digest != expected_artifact_digest:
                bad("PROVISIONAL_ARTIFACT_DIGEST_MISMATCH")
            if "blobs" not in provisional:
                bad("PROVISIONAL_BLOBS_MISSING")
            pblobs = provisional.get("blobs")
            if not isinstance(pblobs, list):
                bad("PROVISIONAL_RECEIPT_MISMATCH")
            else:
                got = []
                for pb in pblobs:
                    if not isinstance(pb, Mapping):
                        bad("PROVISIONAL_RECEIPT_MISMATCH")
                        continue
                    if (
                        not isinstance(pb.get("path"), str)
                        or not isinstance(pb.get("digest"), str)
                        or not isinstance(pb.get("verified"), bool)
                    ):
                        bad("PROVISIONAL_RECEIPT_MISMATCH")
                        continue
                    got.append((pb.get("path"), pb.get("digest"), pb.get("verified")))
                want = [
                    (b.get("path_in_manifest"), b.get("digest"), b.get("verified"))
                    for b in raw_blobs
                    if isinstance(b, Mapping)
                ]
                if sorted(got, key=lambda x: str(x[0])) != sorted(want, key=lambda x: str(x[0])):
                    bad("PROVISIONAL_RECEIPT_MISMATCH")


def validate_get_result(
    doc: Mapping[str, Any],
    *,
    expected_action: str = "download",
    expected_policy: str = "",
    expected_dry_run: bool = False,
    expected_identity: Mapping[str, str] | None = None,
    expected_revision: str = "",
    expected_selection: list[str] | None = None,
    expected_ecosystem: str = "",
    expected_scheme: str = "",
) -> dict[str, Any]:
    """Validate one get-result report end to end.

    Returns structural validity, identity/request compatibility, content/evidence
    completeness, enforcement availability and authorization eligibility separately.
    Malformed nested evidence yields structured rejection reasons, never exceptions.
    """
    reasons: list[str] = []

    def bad(code: str) -> None:
        if code not in reasons:
            reasons.append(code)

    if not isinstance(doc, Mapping):
        return {
            "ok": False,
            "reasons": ["REPORT_NOT_OBJECT"],
            "identity": {},
            "decision": None,
            "manifest": None,
            "structural_valid": False,
            "identity_valid": False,
            "evidence_complete": False,
            "content_valid": False,
            "enforcement_available": False,
            "authorization_eligible": False,
        }
    if str(doc.get("schema") or "") != "get-result" or doc.get("schema_version") != 1:
        bad("SCHEMA_INVALID")
    expected_state = "preflight" if expected_dry_run else "verified"
    if str(doc.get("state") or "") != expected_state:
        bad("STATE_MISMATCH")
    request = doc.get("request")
    if request is not None and not isinstance(request, Mapping):
        bad("REQUEST_INVALID")
    request = request if isinstance(request, Mapping) else {}
    result = doc.get("result")
    if result is not None and not isinstance(result, Mapping):
        bad("RESULT_INVALID")
    result = result if isinstance(result, Mapping) else {}
    decision = doc.get("decision")
    if decision is not None and not isinstance(decision, Mapping):
        bad("DECISION_INVALID")
    decision = decision if isinstance(decision, Mapping) else {}
    identity = doc.get("identity")
    if identity is not None and not isinstance(identity, Mapping):
        bad("IDENTITY_INVALID")
    identity = identity if isinstance(identity, Mapping) else {}
    if not request:
        bad("REQUEST_MISSING")
    if not result:
        bad("RESULT_MISSING")
    if not decision:
        bad("DECISION_MISSING")
    if not identity:
        bad("IDENTITY_MISSING")

    requested_action_top = doc.get("requested_action")
    if requested_action_top is not None and not isinstance(requested_action_top, str):
        bad("REQUESTED_ACTION_INVALID")
    decision_action = decision.get("action")
    if not isinstance(decision_action, str) or not decision_action:
        bad("DECISION_ACTION_MISSING")
        decision_action = ""
    if not isinstance(requested_action_top, str) or requested_action_top != expected_action:
        bad("REQUESTED_ACTION_MISMATCH")
    if decision_action and decision_action != expected_action:
        bad("ACTION_MISMATCH")
    req_action = request.get("action")
    if not isinstance(req_action, str) or req_action != expected_action:
        bad("REQUEST_ACTION_MISMATCH")
    if doc.get("action") is not None and str(doc.get("action")) != expected_action:
        bad("OPERATION_ACTION_MISMATCH")
    if request:
        dry_val = request.get("dry_run")
        if not isinstance(dry_val, bool):
            bad("REQUEST_DRY_RUN_INVALID")
        elif dry_val != bool(expected_dry_run):
            bad("REQUEST_DRY_RUN_MISMATCH")
        offline_val = request.get("offline")
        if offline_val is not None and not isinstance(offline_val, bool):
            bad("REQUEST_OFFLINE_INVALID")

    outcome = decision.get("outcome")
    if not isinstance(outcome, str) or outcome not in ("ALLOW", "REVIEW", "INSUFFICIENT", "BLOCK"):
        bad("DECISION_OUTCOME_INVALID")
        outcome = str(outcome or "")
    enforcement = decision.get("enforcement")
    if not isinstance(enforcement, str) or enforcement not in (
        "enforced",
        "advisory",
        "unavailable",
    ):
        bad("ENFORCEMENT_INVALID")
        enforcement = str(enforcement or "")
    policy_digest = decision.get("policy_digest")
    subject_digest = decision.get("subject_digest")
    if not isinstance(policy_digest, str) or not policy_digest:
        bad("DECISION_POLICY_MISSING")
        policy_digest = ""
    if not isinstance(subject_digest, str) or not subject_digest:
        bad("DECISION_SUBJECT_MISSING")
        subject_digest = ""
    if expected_policy and policy_digest != expected_policy:
        bad("POLICY_MISMATCH")
    missing_checks = decision.get("missing_checks")
    if not isinstance(missing_checks, list) or not all(isinstance(x, str) for x in missing_checks):
        bad("DECISION_MISSING_CHECKS_INVALID")
        missing_checks = []
    elif outcome == "ALLOW" and missing_checks:
        bad("MISSING_CHECKS")
    reason_codes = decision.get("reason_codes")
    if reason_codes is None:
        reason_codes = []
    elif not isinstance(reason_codes, list) or not all(isinstance(x, str) for x in reason_codes):
        bad("DECISION_REASON_CODES_INVALID")
        reason_codes = []

    # Reconcile every populated secondary decision representation.
    decisions_map = doc.get("decisions")
    if decisions_map is not None and not isinstance(decisions_map, Mapping):
        bad("DECISIONS_INVALID")
        decisions_map = {}
    if isinstance(decisions_map, Mapping):
        for dk, dv in decisions_map.items():
            if not isinstance(dk, str) or not isinstance(dv, Mapping):
                bad("DECISIONS_INVALID")
                break
        table_dec = decisions_map.get(expected_action)
        if table_dec is not None and not isinstance(table_dec, Mapping):
            bad("DECISION_TABLE_MISMATCH")
        elif isinstance(table_dec, Mapping):
            for key in ("action", "outcome", "policy_digest", "subject_digest", "enforcement"):
                if table_dec.get(key) != decision.get(key):
                    bad("DECISION_TABLE_MISMATCH")
                    break
            if (
                isinstance(table_dec.get("missing_checks"), list)
                and table_dec.get("missing_checks") != missing_checks
            ):
                bad("DECISION_TABLE_MISMATCH")
            if isinstance(table_dec.get("reason_codes"), list) and list(
                table_dec.get("reason_codes") or []
            ) != list(reason_codes):
                bad("DECISION_TABLE_MISMATCH")
    decision_rows = doc.get("decision_table")
    if decision_rows is not None and not isinstance(decision_rows, list):
        bad("DECISION_TABLE_INVALID")
        decision_rows = None
    if isinstance(decision_rows, list):
        seen_actions: set[str] = set()
        for row in decision_rows:
            if not isinstance(row, Mapping):
                bad("DECISION_TABLE_MISMATCH")
                continue
            row_action = row.get("action")
            if not isinstance(row_action, str) or not row_action or row_action in seen_actions:
                bad("DECISION_TABLE_MISMATCH")
                continue
            seen_actions.add(row_action)
            row_outcome = row.get("outcome")
            if not isinstance(row_outcome, str):
                bad("DECISION_TABLE_MISMATCH")
            row_reasons = row.get("reason_codes")
            if row_reasons is not None and (
                not isinstance(row_reasons, list)
                or not all(isinstance(x, str) for x in row_reasons)
            ):
                bad("DECISION_TABLE_MISMATCH")
                row_reasons = None
            if row_action == expected_action:
                if row_outcome != outcome:
                    bad("DECISION_TABLE_MISMATCH")
                if isinstance(row_reasons, list) and list(row_reasons) != list(reason_codes):
                    bad("DECISION_TABLE_MISMATCH")
            if isinstance(decisions_map, Mapping):
                mapped = decisions_map.get(row_action)
                if mapped is not None and not isinstance(mapped, Mapping):
                    bad("DECISION_TABLE_MISMATCH")
                elif isinstance(mapped, Mapping):
                    if row_outcome != mapped.get("outcome") or row_action != mapped.get("action"):
                        bad("DECISION_TABLE_MISMATCH")
                    if (
                        isinstance(row_reasons, list)
                        and isinstance(mapped.get("reason_codes"), list)
                        and list(row_reasons) != list(mapped.get("reason_codes") or [])
                    ):
                        bad("DECISION_TABLE_MISMATCH")

    # Strict request selection/path types.
    req_paths_raw, paths_ok = _str_list(request.get("paths"))
    if not paths_ok:
        bad("REQUEST_PATHS_INVALID")
    req_selection = request.get("selection")
    req_include: list[str] = []
    req_exclude: list[str] = []
    if req_selection is not None and not isinstance(req_selection, Mapping):
        bad("REQUEST_SELECTION_INVALID")
    elif isinstance(req_selection, Mapping):
        req_include, include_ok = _str_list(req_selection.get("include"))
        if not include_ok:
            bad("REQUEST_SELECTION_INVALID")
        if "exclude" in req_selection:
            req_exclude, exclude_ok = _str_list(req_selection.get("exclude"))
            if not exclude_ok:
                bad("REQUEST_SELECTION_INVALID")
    request_paths = sorted(req_paths_raw)
    req_include_sorted = sorted(req_include)
    if request and request_paths != req_include_sorted:
        bad("REQUEST_SELECTION_MISMATCH")
    retrieval_mode = request.get("retrieval_mode") if request else None
    if retrieval_mode is not None and (
        not isinstance(retrieval_mode, str) or retrieval_mode not in ("direct", "staged")
    ):
        bad("REQUEST_RETRIEVAL_MODE_INVALID")
    acquisition_action = request.get("acquisition_action") if request else None
    if acquisition_action is not None and not isinstance(acquisition_action, str):
        bad("REQUEST_ACQUISITION_ACTION_INVALID")
        acquisition_action = ""
    if acquisition_action and retrieval_mode != "staged" and acquisition_action != expected_action:
        bad("REQUEST_ACQUISITION_ACTION_MISMATCH")

    # Ecosystem classification must agree across scheme, resolver and caller expectation.
    raw_scheme = request.get("scheme") if request else ""
    if raw_scheme is not None and not isinstance(raw_scheme, str):
        bad("REQUEST_SCHEME_INVALID")
        raw_scheme = ""
    scheme = str(raw_scheme or "").lower()
    manifest_dict = result["manifest"] if isinstance(result.get("manifest"), Mapping) else {}
    if result.get("manifest") is not None and not isinstance(result.get("manifest"), Mapping):
        bad("MANIFEST_INVALID")
    raw_resolver = manifest_dict.get("resolver") if isinstance(manifest_dict, Mapping) else ""
    if raw_resolver is not None and not isinstance(raw_resolver, str):
        bad("MANIFEST_RESOLVER_INVALID")
        raw_resolver = ""
    resolver_hint = str(raw_resolver or "").lower()
    scheme_kind = _kind_for_scheme(scheme) if scheme else ""
    resolver_kind = _kind_for_resolver(resolver_hint) if resolver_hint else ""
    if not scheme:
        bad("REQUEST_SCHEME_MISSING")
    elif not scheme_kind:
        bad("ECOSYSTEM_INVALID")
    if not resolver_hint:
        bad("MANIFEST_RESOLVER_MISSING")
    elif not resolver_kind:
        bad("ECOSYSTEM_INVALID")
    if scheme_kind and resolver_kind and scheme_kind != resolver_kind:
        bad("ECOSYSTEM_MISMATCH")
    actual_kind = scheme_kind or resolver_kind
    expected_kind = EXPECTED_KINDS.get(str(expected_ecosystem or "").lower(), "")
    if expected_ecosystem and not expected_kind:
        bad("EXPECTED_ECOSYSTEM_INVALID")
    if expected_kind and actual_kind and expected_kind != actual_kind:
        bad("ECOSYSTEM_MISMATCH")
    is_model = actual_kind == "model"

    manifest_obj = None
    if manifest_dict:
        try:
            manifest_obj = Manifest.from_dict(manifest_dict)
        except Exception:
            manifest_obj = None
    if manifest_obj is None:
        bad("MANIFEST_INVALID")

    if is_model:
        repo_type = identity.get("repo_type")
        origin = identity.get("origin")
        target_id = identity.get("target_id")
        requested_ref = identity.get("requested_ref")
        resolved_revision = identity.get("resolved_revision")
        manifest_digest = identity.get("manifest_digest")
        identity_subject = identity.get("subject_digest")
        for val in (
            repo_type,
            origin,
            target_id,
            resolved_revision,
            manifest_digest,
            identity_subject,
        ):
            if not isinstance(val, str) or not val:
                bad("IDENTITY_INCOMPLETE")
        if requested_ref is not None and not isinstance(requested_ref, str):
            bad("IDENTITY_INVALID")
        repo_type = str(repo_type or "")
        origin = str(origin or "")
        target_id = str(target_id or "")
        resolved_revision = str(resolved_revision or "")
        manifest_digest = str(manifest_digest or "")
        identity_subject = str(identity_subject or "")
        if not repo_type:
            repo_type = "model"
        info = _identity_info(origin, repo_type_hint=repo_type)
        if info.get("invalid"):
            bad("IDENTITY_ORIGIN_INVALID")
        if info.get("repo_type_conflict"):
            bad("IDENTITY_REPO_TYPE_CONFLICT")
        canon = {"provider": info["provider"], "repo_type": info["repo_type"], "path": info["path"]}
        target_info = _identity_info(target_id, repo_type_hint=repo_type)
        if target_info.get("invalid"):
            bad("IDENTITY_INVALID")
        if target_info.get("repo_type_conflict"):
            bad("IDENTITY_REPO_TYPE_CONFLICT")
        if target_info.get("path") != canon.get("path"):
            bad("IDENTITY_INVALID")
        if target_info.get("provider") and target_info.get("provider") != canon.get("provider"):
            bad("IDENTITY_INVALID")
        if target_info.get("repo_type") != canon.get("repo_type"):
            bad("IDENTITY_INVALID")
        if not canon.get("provider") or not canon.get("path"):
            bad("IDENTITY_INVALID")
        if expected_identity:
            for key in ("provider", "repo_type", "path"):
                if str(expected_identity.get(key) or "") != str(canon.get(key) or ""):
                    bad("MODEL_IDENTITY_MISMATCH")
                    break
        if scheme and scheme not in RESOLVER_SCHEMES.get(resolver_hint, set()):
            bad("REQUEST_SCHEME_MISMATCH")
        if expected_scheme and scheme != str(expected_scheme).lower():
            bad("REQUEST_SCHEME_MISMATCH")
        allowed_schemes = PROVIDER_SCHEMES.get(str(canon.get("provider") or ""), set())
        if scheme and allowed_schemes and scheme not in allowed_schemes:
            bad("REQUEST_SCHEME_MISMATCH")
        if request:
            req_type = request.get("repo_type")
            if not isinstance(req_type, str) or req_type != repo_type:
                bad("REQUEST_REPO_TYPE_MISMATCH")
            req_origin = request.get("origin")
            if not isinstance(req_origin, str):
                bad("REQUEST_IDENTITY_MISMATCH")
                req_origin = ""
            req_info = _identity_info(req_origin, repo_type_hint=repo_type)
            if req_info.get("invalid"):
                bad("REQUEST_IDENTITY_INVALID")
            if req_info.get("repo_type_conflict"):
                bad("REQUEST_REPO_TYPE_CONFLICT")
            if {k: req_info.get(k) for k in ("provider", "repo_type", "path")} != canon:
                bad("REQUEST_IDENTITY_MISMATCH")
            req_target_raw = request.get("target_id")
            if not isinstance(req_target_raw, str):
                bad("REQUEST_IDENTITY_MISMATCH")
                req_target_raw = ""
            req_target = _identity_info(req_target_raw, repo_type_hint=repo_type)
            if req_target.get("invalid"):
                bad("REQUEST_IDENTITY_INVALID")
            if req_target.get("repo_type_conflict"):
                bad("REQUEST_REPO_TYPE_CONFLICT")
            if req_target.get("path") != canon.get("path"):
                bad("REQUEST_IDENTITY_MISMATCH")
            if req_target.get("provider") and req_target.get("provider") != canon.get("provider"):
                bad("REQUEST_IDENTITY_MISMATCH")
            if req_target.get("repo_type") != repo_type:
                bad("REQUEST_IDENTITY_MISMATCH")
            if request.get("ref") != requested_ref:
                bad("REQUEST_REF_MISMATCH")
            if (
                expected_selection is not None
                and sorted(str(x) for x in expected_selection) != request_paths
            ):
                bad("SELECTION_MISMATCH")
        if manifest_obj is not None:
            recomputed = manifest_obj.digest()
            if str(result.get("manifest_digest") or "") != recomputed:
                bad("MANIFEST_DIGEST_MISMATCH")
            if (
                manifest_digest != recomputed
                or identity_subject != recomputed
                or subject_digest != recomputed
            ):
                bad("SUBJECT_DIGEST_MISMATCH")
            if manifest_obj.resolved_revision != resolved_revision:
                bad("MANIFEST_REVISION_MISMATCH")
            if manifest_obj.requested_ref != requested_ref:
                bad("MANIFEST_REQUESTED_REF_MISMATCH")
            platform = manifest_obj.platform if isinstance(manifest_obj.platform, Mapping) else {}
            if not isinstance(manifest_obj.platform, Mapping):
                bad("MANIFEST_PLATFORM_INVALID")
            platform_type = platform.get("repo_type")
            if not isinstance(platform_type, str) or platform_type != repo_type:
                bad("MANIFEST_REPO_TYPE_MISMATCH")
            manifest_hint = (
                platform_type if isinstance(platform_type, str) and platform_type else repo_type
            )
            manifest_info = _identity_info(manifest_obj.origin, repo_type_hint=manifest_hint)
            if manifest_info.get("invalid"):
                bad("MANIFEST_IDENTITY_INVALID")
            if manifest_info.get("repo_type_conflict"):
                bad("MANIFEST_REPO_TYPE_CONFLICT")
            manifest_target = _identity_info(manifest_obj.target_id, repo_type_hint=manifest_hint)
            if manifest_target.get("invalid"):
                bad("MANIFEST_IDENTITY_INVALID")
            if manifest_target.get("repo_type_conflict"):
                bad("MANIFEST_REPO_TYPE_CONFLICT")
            if {k: manifest_info.get(k) for k in ("provider", "repo_type", "path")} != canon:
                bad("MANIFEST_IDENTITY_MISMATCH")
            if manifest_target.get("path") != canon.get("path"):
                bad("MANIFEST_IDENTITY_MISMATCH")
            if manifest_target.get("provider") and manifest_target.get("provider") != canon.get(
                "provider"
            ):
                bad("MANIFEST_IDENTITY_MISMATCH")
            if manifest_target.get("repo_type") != repo_type:
                bad("MANIFEST_IDENTITY_MISMATCH")
            selection_obj = (
                manifest_obj.selection if isinstance(manifest_obj.selection, Mapping) else {}
            )
            if not isinstance(manifest_obj.selection, Mapping):
                bad("MANIFEST_SELECTION_INVALID")
            manifest_include, m_ok = _str_list(selection_obj.get("include"))
            if not m_ok:
                bad("MANIFEST_SELECTION_INVALID")
            if "include" in selection_obj and sorted(manifest_include) != request_paths:
                bad("MANIFEST_SELECTION_MISMATCH")
            manifest_exclude: list[str] = []
            if "exclude" in selection_obj:
                manifest_exclude, ex_ok = _str_list(selection_obj.get("exclude"))
                if not ex_ok:
                    bad("MANIFEST_SELECTION_INVALID")
                elif sorted(manifest_exclude) != sorted(req_exclude):
                    bad("MANIFEST_SELECTION_MISMATCH")
            elif req_exclude:
                bad("MANIFEST_SELECTION_MISMATCH")
            entry_paths = [e.path for e in manifest_obj.entries]
            allowed = set(
                resolve_selected_paths(
                    entry_paths,
                    request_paths or req_include_sorted,
                    list(req_exclude) + list(manifest_exclude),
                )
            )
            if set(entry_paths) != allowed:
                bad("SELECTION_MISMATCH")
            if request_paths:
                if not entry_paths or not all(
                    selection_match(ep, request_paths) for ep in entry_paths
                ):
                    bad("SELECTION_MISMATCH")
            issues = selection_issues(
                entry_paths,
                request_paths,
                req_include_sorted,
                list(req_exclude) + list(manifest_exclude),
            )
            if issues:
                for issue in issues:
                    bad(issue["code"])
                bad("REQUESTED_SELECTION_INCOMPLETE")
        expected_revision = str(expected_revision or "")
        if expected_revision:
            if (
                str(requested_ref or "") != expected_revision
                or str(request.get("ref") or "") != expected_revision
            ):
                bad("REVISION_MISMATCH")
            if (
                re.fullmatch(r"[0-9a-fA-F]{40}|[0-9a-fA-F]{64}", expected_revision)
                and resolved_revision != expected_revision
            ):
                bad("REVISION_MISMATCH")
    elif actual_kind:
        # Package/ecosystem-specific identity: exact origin/target/revision/digest consistency.
        origin = identity.get("origin")
        target_id = identity.get("target_id")
        requested_ref = identity.get("requested_ref")
        resolved_revision = identity.get("resolved_revision")
        manifest_digest = identity.get("manifest_digest")
        identity_subject = identity.get("subject_digest")
        for val in (origin, target_id, resolved_revision, manifest_digest, identity_subject):
            if not isinstance(val, str) or not val:
                bad("IDENTITY_INCOMPLETE")
        if requested_ref is not None and not isinstance(requested_ref, str):
            bad("IDENTITY_INVALID")
        origin = str(origin or "")
        target_id = str(target_id or "")
        resolved_revision = str(resolved_revision or "")
        manifest_digest = str(manifest_digest or "")
        identity_subject = str(identity_subject or "")
        if scheme and scheme not in RESOLVER_SCHEMES.get(resolver_hint, set()):
            bad("REQUEST_SCHEME_MISMATCH")
        if expected_scheme and scheme != str(expected_scheme).lower():
            bad("REQUEST_SCHEME_MISMATCH")
        if request:
            if request.get("origin") != origin or request.get("target_id") != target_id:
                bad("REQUEST_IDENTITY_MISMATCH")
            if request.get("ref") != requested_ref:
                bad("REQUEST_REF_MISMATCH")
            if (
                expected_selection is not None
                and sorted(str(x) for x in expected_selection) != request_paths
            ):
                bad("SELECTION_MISMATCH")
        if manifest_obj is not None:
            recomputed = manifest_obj.digest()
            if str(result.get("manifest_digest") or "") != recomputed:
                bad("MANIFEST_DIGEST_MISMATCH")
            if (
                manifest_digest != recomputed
                or identity_subject != recomputed
                or subject_digest != recomputed
            ):
                bad("SUBJECT_DIGEST_MISMATCH")
            if manifest_obj.resolved_revision != resolved_revision:
                bad("MANIFEST_REVISION_MISMATCH")
            if manifest_obj.requested_ref != requested_ref:
                bad("MANIFEST_REQUESTED_REF_MISMATCH")
            if (
                str(manifest_obj.origin or "") != origin
                or str(manifest_obj.target_id or "") != target_id
            ):
                bad("MANIFEST_IDENTITY_MISMATCH")
            manifest_exclude_pkg: list[str] = []
            if not isinstance(manifest_obj.selection, Mapping):
                bad("MANIFEST_SELECTION_INVALID")
            else:
                sel_pkg = manifest_obj.selection
                if "include" in sel_pkg:
                    manifest_include, m_ok = _str_list(sel_pkg.get("include"))
                    if not m_ok:
                        bad("MANIFEST_SELECTION_INVALID")
                    elif sorted(manifest_include) != request_paths:
                        bad("MANIFEST_SELECTION_MISMATCH")
                if "exclude" in sel_pkg:
                    manifest_exclude_pkg, ex_ok = _str_list(sel_pkg.get("exclude"))
                    if not ex_ok:
                        bad("MANIFEST_SELECTION_INVALID")
                    elif sorted(manifest_exclude_pkg) != sorted(req_exclude):
                        bad("MANIFEST_SELECTION_MISMATCH")
                elif req_exclude:
                    bad("MANIFEST_SELECTION_MISMATCH")
            entry_paths = [e.path for e in manifest_obj.entries]
            allowed = set(
                resolve_selected_paths(
                    entry_paths,
                    request_paths or req_include_sorted,
                    list(req_exclude) + list(manifest_exclude_pkg),
                )
            )
            if set(entry_paths) != allowed:
                bad("SELECTION_MISMATCH")
            if request_paths:
                if not entry_paths or not all(
                    selection_match(ep, request_paths) for ep in entry_paths
                ):
                    bad("SELECTION_MISMATCH")
            issues = selection_issues(
                entry_paths,
                request_paths,
                req_include_sorted,
                list(req_exclude) + list(manifest_exclude_pkg),
            )
            if issues:
                for issue in issues:
                    bad(issue["code"])
                bad("REQUESTED_SELECTION_INCOMPLETE")
        expected_revision = str(expected_revision or "")
        if expected_revision:
            if (
                str(requested_ref or "") != expected_revision
                or str(request.get("ref") or "") != expected_revision
            ):
                bad("REVISION_MISMATCH")
            if (
                re.fullmatch(r"[0-9a-fA-F]{40}|[0-9a-fA-F]{64}", expected_revision)
                and resolved_revision != expected_revision
            ):
                bad("REVISION_MISMATCH")

    result_state = result.get("state")
    if not isinstance(result_state, str) or result_state != expected_state:
        bad("RESULT_STATE_MISMATCH")
    manifest_digest_value = str(identity.get("manifest_digest") or "")
    result_manifest_digest = result.get("manifest_digest")
    if not isinstance(result_manifest_digest, str):
        bad("RESULT_MANIFEST_DIGEST_MISSING")
    elif manifest_digest_value and result_manifest_digest != manifest_digest_value:
        bad("RESULT_MANIFEST_DIGEST_MISMATCH")

    _validate_content(
        manifest_obj=manifest_obj,
        result=result,
        request=request,
        expected_state=expected_state,
        expected_action=expected_action,
        expected_manifest_digest=str(identity.get("manifest_digest") or ""),
        bad=bad,
    )

    content_valid = not any(
        r.startswith("CONTENT_") or r.startswith("PROVISIONAL_") for r in reasons
    )
    structural_valid = not any(
        r
        in (
            "SCHEMA_INVALID",
            "STATE_MISMATCH",
            "REQUEST_MISSING",
            "RESULT_MISSING",
            "DECISION_MISSING",
            "IDENTITY_MISSING",
            "MANIFEST_INVALID",
            "RESULT_STATE_MISMATCH",
            "REQUEST_INVALID",
            "RESULT_INVALID",
            "DECISION_INVALID",
            "IDENTITY_INVALID",
        )
        for r in reasons
    )
    identity_valid = not any(
        "IDENTITY" in r
        or "SELECTION" in r
        or "REVISION" in r
        or "MANIFEST" in r
        or "REQUEST_" in r
        or "ECOSYSTEM" in r
        for r in reasons
    )
    evidence_complete = bool(
        isinstance(missing_checks, list) and not missing_checks and content_valid
    )
    enforcement_available = enforcement == "enforced"
    ok = not reasons
    request_is_dry_run = bool(request.get("dry_run")) if isinstance(request, Mapping) else False
    authorization_eligible = bool(
        ok
        and outcome == "ALLOW"
        and enforcement == "enforced"
        and evidence_complete
        and not request_is_dry_run
    )
    return {
        "ok": ok,
        "reasons": reasons,
        "identity": dict(identity),
        "decision": dict(decision) if decision else None,
        "manifest": manifest_obj,
        "canonical_identity": canonical_model_identity(
            identity.get("origin"), str(identity.get("repo_type") or "")
        )
        if is_model
        else {},
        "structural_valid": structural_valid,
        "identity_valid": identity_valid,
        "evidence_complete": evidence_complete,
        "content_valid": content_valid,
        "enforcement_available": enforcement_available,
        "authorization_eligible": authorization_eligible,
    }

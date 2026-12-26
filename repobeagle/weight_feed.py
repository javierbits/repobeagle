"""Signed weight verdict feed: build from index reports, verify offline, local reads only.

The feed lives at ``<out>/weights/v1/verdicts.json`` outside the index ``results/`` tree,
so building it never touches existing index outputs. One Ed25519 signature covers the
canonical JSON of the document without its ``signature`` member.
"""

from __future__ import annotations

import base64
import hashlib
import inspect
import json
import os
import re
import sys
import tempfile
import time
import urllib.parse
from collections.abc import Iterable, Mapping
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from . import receipts
from .model_sources import HFProvider, parse_model_uri

SCHEMA = "repobeagle-weight-verdicts"
SCHEMA_VERSION = 1
SIGNATURE_ALGORITHM = "ed25519"
DEFAULT_FEED_DAYS = 30
FEED_PATH = Path("weights") / "v1" / "verdicts.json"

_VERDICT_OUTCOME = {"GREEN": "ALLOW", "YELLOW": "REVIEW", "RED": "BLOCK"}
_COMMIT_RE = re.compile(r"^[0-9a-f]{40}([0-9a-f]{24})?$")
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_REPO_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,95}/[A-Za-z0-9][A-Za-z0-9._-]{0,95}$")


def _iso(ts: float) -> str:
    return datetime.fromtimestamp(float(ts), tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _parse_iso(value: Any) -> float | None:
    if not isinstance(value, str) or not value:
        return None
    try:
        dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.timestamp()


def _normalize_entry(entry: Mapping[str, Any]) -> dict[str, Any]:
    size = entry.get("size")
    try:
        size_int = int(size) if size is not None and not isinstance(size, bool) else 0
    except (TypeError, ValueError):
        size_int = 0
    return {
        "digest": str(entry.get("digest") or ""),
        "size": size_int,
        "format": str(entry.get("format") or ""),
        "repo": str(entry.get("repo") or ""),
        "commit": str(entry.get("commit") or ""),
        "path": str(entry.get("path") or ""),
        "outcome": str(entry.get("outcome") or ""),
        "basis": str(entry.get("basis") or ""),
        "coverage": str(entry.get("coverage") or ""),
        "report_sha256": str(entry.get("report_sha256") or ""),
        "ruleset_version": str(entry.get("ruleset_version") or ""),
    }


def _entry_sort_key(entry: Mapping[str, Any]) -> tuple[Any, ...]:
    return (
        str(entry.get("digest") or ""),
        str(entry.get("repo") or ""),
        str(entry.get("commit") or ""),
        str(entry.get("path") or ""),
        str(entry.get("format") or ""),
        str(entry.get("outcome") or ""),
    )


def _normalize_revocation(item: Any) -> dict[str, str] | None:
    if isinstance(item, Mapping):
        digest = str(item.get("digest") or "")
        if not digest:
            return None
        return {"digest": digest, "reason": str(item.get("reason") or "")}
    if isinstance(item, str) and item:
        return {"digest": item, "reason": "revoked"}
    return None


def _normalize_revocations(revocations: Iterable[Any]) -> list[dict[str, str]]:
    out: list[dict[str, str]] = []
    for item in revocations:
        norm = _normalize_revocation(item)
        if norm is not None:
            out.append(norm)
    out.sort(key=lambda r: (r["digest"], r["reason"]))
    return out


def _coerce_trust(trust: Any) -> receipts.TrustStore:
    if isinstance(trust, receipts.TrustStore):
        return trust
    if isinstance(trust, Mapping):
        keys = trust.get("keys")
        if isinstance(keys, list):
            return receipts.TrustStore(keys)
        if trust.get("key_id") and trust.get("public_key"):
            return receipts.TrustStore([trust])
        raise ValueError("trust object requires a keys list or key_id/public_key")
    if isinstance(trust, (str, Path)):
        p = Path(trust)
        text = p.read_text(encoding="utf-8") if p.is_file() else str(trust)
        stripped = text.strip()
        if stripped.startswith("{"):
            doc = json.loads(stripped)
            if isinstance(doc, Mapping) and isinstance(doc.get("keys"), list):
                return receipts.TrustStore(doc["keys"])
            if isinstance(doc, Mapping) and doc.get("public_key"):
                return receipts.TrustStore([doc])
            raise ValueError("invalid trust store")
        pub = receipts.load_public_key(stripped)
        return receipts.TrustStore(
            [
                {
                    "key_id": receipts.key_id_for(pub),
                    "public_key": base64.b64encode(pub).decode("ascii"),
                }
            ]
        )
    raise ValueError("unsupported trust store")


def _empty_verify_result() -> dict[str, Any]:
    return {
        "valid": False,
        "integrity": False,
        "authentic": False,
        "trust": False,
        "fresh": False,
        "expired": False,
        "rollback": False,
        "sequence": None,
        "doc_sha256": None,
        "entries": [],
        "revocations": [],
        "reasons": [],
    }


def build_feed(
    entries: Iterable[Mapping[str, Any]],
    *,
    signer: receipts.LocalKeySigner,
    sequence: int = 1,
    issued_at: str | float | int | None = None,
    expires_at: str | float | int | None = None,
    revocations: Iterable[Any] = (),
) -> dict[str, Any]:
    """Build and sign a weight verdict feed document."""
    normalized_entries = [_normalize_entry(e) for e in entries]
    normalized_entries.sort(key=_entry_sort_key)
    normalized_revocations = _normalize_revocations(revocations)

    now = time.time()
    if issued_at is None:
        issued_ts = now
        issued_text = _iso(issued_ts)
    elif isinstance(issued_at, (int, float)):
        issued_ts = float(issued_at)
        issued_text = _iso(issued_ts)
    else:
        issued_text = str(issued_at)
        issued_ts = _parse_iso(issued_text) or now
    if expires_at is None:
        expires_text = _iso(issued_ts + DEFAULT_FEED_DAYS * 86400)
    elif isinstance(expires_at, (int, float)):
        expires_text = _iso(float(expires_at))
    else:
        expires_text = str(expires_at)

    doc: dict[str, Any] = {
        "schema": SCHEMA,
        "schema_version": SCHEMA_VERSION,
        "sequence": int(sequence),
        "issued_at": issued_text,
        "expires_at": expires_text,
        "entries": normalized_entries,
        "revocations": normalized_revocations,
    }
    payload_bytes = receipts.canonical_json_bytes(doc)
    signature = signer.sign(payload_bytes)
    key_id = signer.key_id or receipts.key_id_for(signer.public_key)
    doc["signature"] = {
        "algorithm": SIGNATURE_ALGORITHM,
        "key_id": key_id,
        "signature_b64": base64.b64encode(signature).decode("ascii"),
    }
    return doc


def verify_feed(
    doc_or_bytes: Mapping[str, Any] | bytes | str,
    trust: Any,
    *,
    now: float | None = None,
    current_sequence: int | None = None,
) -> dict[str, Any]:
    """Verify a feed document offline: schema, signature, trust, expiry and rollback."""
    result = _empty_verify_result()
    reasons: list[str] = result["reasons"]
    t = float(now) if now is not None else time.time()

    try:
        trust_store = _coerce_trust(trust)
    except Exception:
        reasons.append("trust_invalid")
        return result

    if isinstance(doc_or_bytes, (bytes, bytearray)):
        try:
            doc = json.loads(bytes(doc_or_bytes).decode("utf-8"))
        except Exception:
            reasons.append("feed_not_json")
            return result
    elif isinstance(doc_or_bytes, str):
        try:
            doc = json.loads(doc_or_bytes)
        except Exception:
            reasons.append("feed_not_json")
            return result
    elif isinstance(doc_or_bytes, Mapping):
        doc = dict(doc_or_bytes)
    else:
        reasons.append("feed_invalid")
        return result
    if not isinstance(doc, dict):
        reasons.append("feed_not_object")
        return result
    if doc.get("schema") != SCHEMA or doc.get("schema_version") != SCHEMA_VERSION:
        reasons.append("unsupported_feed_schema")
        return result

    raw_seq = doc.get("sequence")
    if isinstance(raw_seq, bool) or not isinstance(raw_seq, (int, str)):
        reasons.append("invalid_sequence")
        return result
    try:
        seq = int(raw_seq)
    except (TypeError, ValueError):
        reasons.append("invalid_sequence")
        return result
    if seq < 0:
        reasons.append("invalid_sequence")
        return result
    result["sequence"] = seq

    integrity = True
    raw_entries = doc.get("entries")
    if not isinstance(raw_entries, list):
        reasons.append("invalid_entries")
        integrity = False
        raw_entries = []
    raw_revocations = doc.get("revocations")
    if not isinstance(raw_revocations, list):
        reasons.append("invalid_revocations")
        integrity = False
        raw_revocations = []

    try:
        payload_bytes = receipts.canonical_json_bytes(
            {k: v for k, v in doc.items() if k != "signature"}
        )
    except Exception as ex:
        reasons.append(f"canonicalization_error:{ex}")
        return result
    doc_sha = "sha256:" + hashlib.sha256(payload_bytes).hexdigest()
    result["doc_sha256"] = doc_sha

    raw_signature = doc.get("signature")
    signature: Mapping[str, Any] = raw_signature if isinstance(raw_signature, Mapping) else {}
    if not signature:
        reasons.append("missing_signature")
    if signature.get("payload_sha256") and signature.get("payload_sha256") != doc_sha:
        reasons.append("integrity_mismatch")
        integrity = False
    result["integrity"] = integrity

    algorithm = signature.get("algorithm") or signature.get("alg")
    if algorithm != SIGNATURE_ALGORITHM:
        reasons.append("unsupported_signature_algorithm")
    else:
        key_id = str(signature.get("key_id") or "")
        sig_b64 = signature.get("signature_b64") or signature.get("signature") or ""
        try:
            sig = base64.b64decode(str(sig_b64), validate=True)
        except Exception:
            sig = b""
        rec = trust_store.keys.get(key_id)
        if rec is None:
            reasons.append("unknown_signer")
        else:
            authentic = len(sig) == 64 and receipts.ed25519_verify(
                rec["public_key"], payload_bytes, sig
            )
            result["authentic"] = bool(authentic)
            if not authentic:
                reasons.append("signature_invalid")
            trust_ok, _status, why = trust_store.check(
                key_id, now=t, issued_at=_parse_iso(doc.get("issued_at"))
            )
            result["trust"] = bool(trust_ok)
            if not trust_ok:
                reasons.append(why)

    issued_ts = _parse_iso(doc.get("issued_at"))
    expires_ts = _parse_iso(doc.get("expires_at"))
    if expires_ts is None:
        result["fresh"] = False
        reasons.append("feed_expires_at_missing")
    elif t > expires_ts:
        result["expired"] = True
        result["fresh"] = False
        reasons.append("feed_expired")
    elif issued_ts is not None and issued_ts > t + 300:
        result["fresh"] = False
        reasons.append("feed_not_yet_valid")
    else:
        result["fresh"] = True

    if current_sequence is not None:
        try:
            current = int(current_sequence)
        except (TypeError, ValueError):
            current = None
        if current is not None and seq < current:
            result["rollback"] = True
            reasons.append("sequence_rollback")

    result["valid"] = bool(
        result["integrity"] and result["authentic"] and result["trust"] and not result["rollback"]
    )
    if result["valid"]:
        result["revocations"] = _normalize_revocations(raw_revocations)
        if result["fresh"]:
            result["entries"] = [_normalize_entry(e) for e in raw_entries if isinstance(e, Mapping)]
    return result


def load_feed(
    path: str | Path,
    trust: Any,
    *,
    now: float | None = None,
    current_sequence: int | None = None,
) -> dict[str, Any]:
    """Read a feed from a local file and verify it. Never touches the network."""
    try:
        raw = Path(path).read_bytes()
    except OSError:
        result = _empty_verify_result()
        result["reasons"].append("feed_unreadable")
        return result
    return verify_feed(raw, trust, now=now, current_sequence=current_sequence)


# --- index --weights-feed -------------------------------------------------------------


def _load_feed_signer(path: str | Path) -> receipts.LocalKeySigner:
    p = Path(path)
    text = p.read_text(encoding="utf-8")
    stripped = text.strip()
    if stripped.startswith("{"):
        doc = json.loads(stripped)
        if not isinstance(doc, Mapping):
            raise ValueError("invalid key file")
        key_src = (
            doc.get("private_key_hex") or doc.get("private_key_file") or doc.get("private_key")
        )
        if not key_src:
            raise ValueError("no private key in key file")
        seed = receipts.load_private_seed(str(key_src))
        return receipts.LocalKeySigner(
            seed, key_id=doc.get("key_id"), issuer=str(doc.get("issuer") or "local")
        )
    return receipts.LocalKeySigner(receipts.load_private_seed(stripped))


def _attr(obj: Any, name: str, default: Any = None) -> Any:
    if isinstance(obj, Mapping):
        return obj.get(name, default)
    return getattr(obj, name, default)


def _resolve_hf(repo: str, commit: str) -> Any:
    """Resolve a Hugging Face model snapshot, supporting both real and test providers."""
    provider: Any = HFProvider()
    resolver: Any = provider.resolve
    try:
        params = list(inspect.signature(resolver).parameters.values())
    except (TypeError, ValueError):
        params = []
    names = [p.name for p in params]
    if names and names[0] in ("ref", "model_ref", "req"):
        ref = parse_model_uri(f"hf://{repo}", revision=commit)
        return resolver(ref)
    return resolver(repo, revision=commit)


def _format_for_path(path: str) -> str:
    lower = path.lower()
    if lower.endswith(".safetensors"):
        return "safetensors"
    if lower.endswith(".gguf"):
        return "gguf"
    if lower.endswith(".onnx"):
        return "onnx"
    if lower.endswith((".keras", ".h5", ".hdf5")):
        return "keras"
    return "opaque"


def _index_items(doc: Any) -> list[Any]:
    if isinstance(doc, list):
        return doc
    if isinstance(doc, Mapping):
        for key in (
            "entries",
            "revisions",
            "results",
            "reports",
            "repositories",
            "models",
            "items",
        ):
            value = doc.get(key)
            if isinstance(value, list):
                return value
        items: list[Any] = []
        for key, value in doc.items():
            if isinstance(value, Mapping):
                item = dict(value)
                if isinstance(key, str) and "/" in key:
                    item.setdefault("slug", key)
                items.append(item)
        return items
    return []


def _latest_result_reports(out: Path) -> list[Path]:
    latest: dict[str, tuple[tuple[str, str], Path]] = {}
    results = out / "results"
    if not results.is_dir():
        return []
    for report in sorted(results.glob("*/*@*.json")):
        if report.name.endswith(".sigstore.json"):
            continue
        try:
            doc = json.loads(report.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        if not isinstance(doc, Mapping) or doc.get("verdict") not in _VERDICT_OUTCOME:
            continue
        owner = report.parent.name
        name, _, sha = report.name[: -len(".json")].partition("@")
        if not name or not sha:
            continue
        meta_raw = doc.get("meta")
        meta: Mapping[str, Any] = meta_raw if isinstance(meta_raw, Mapping) else {}
        key = (str(meta.get("scanned_at") or ""), sha)
        slug = f"{owner}/{name}"
        current = latest.get(slug)
        if current is None or key > current[0]:
            latest[slug] = (key, report)
    return [item[1] for item in sorted(latest.values(), key=lambda x: str(x[1]))]


def _report_paths(out: Path) -> list[Path]:
    paths: list[Path] = []
    seen: set[str] = set()

    def add(value: str | Path) -> None:
        p = Path(value)
        if not p.is_absolute():
            p = out / p
        key = str(p)
        if key not in seen:
            seen.add(key)
            paths.append(p)

    index_file = out / "index.json"
    if index_file.is_file():
        try:
            doc: Any = json.loads(index_file.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            doc = None
        for item in _index_items(doc):
            if not isinstance(item, Mapping) or item.get("latest") is False:
                continue
            report = item.get("report") or item.get("report_path") or item.get("path")
            if isinstance(report, str) and report and not report.endswith(".sigstore.json"):
                add(report)
                continue
            slug = item.get("slug") or item.get("repo")
            if not slug and item.get("owner") and item.get("name"):
                slug = f"{item['owner']}/{item['name']}"
            sha = item.get("sha") or item.get("revision") or item.get("commit")
            if isinstance(slug, str) and "/" in slug and isinstance(sha, str) and sha:
                owner, name = slug.split("/", 1)
                if _REPO_RE.fullmatch(f"{owner}/{name}"):
                    add(Path("results") / owner / f"{name}@{sha}.json")

    if not paths:
        catalog = out / "catalog.json"
        if catalog.is_file():
            try:
                cdoc: Any = json.loads(catalog.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                cdoc = None
            for item in _index_items(cdoc):
                if not isinstance(item, Mapping) or item.get("latest") is False:
                    continue
                report = item.get("report")
                if isinstance(report, str) and report:
                    add(report)
    if not paths:
        paths = _latest_result_reports(out)
    return paths


def _report_info(report_path: Path) -> dict[str, Any] | None:
    raw = report_path.read_bytes()
    report = json.loads(raw.decode("utf-8"))
    if not isinstance(report, Mapping):
        raise ValueError("report_not_object")
    meta_raw = report.get("meta")
    meta: Mapping[str, Any] = meta_raw if isinstance(meta_raw, Mapping) else {}
    target = str(meta.get("target") or "")
    host = (urllib.parse.urlsplit(target).hostname or "").lower()
    index_raw = meta.get("index")
    index_meta: Mapping[str, Any] = index_raw if isinstance(index_raw, Mapping) else {}
    mode = str(index_meta.get("mode") or "")
    is_hf = mode == "huggingface" or host == "huggingface.co" or host.endswith(".huggingface.co")
    if not is_hf:
        return None
    repo = str(meta.get("scanned_repo") or meta.get("repo") or "").strip("/")
    if not repo and host.endswith("huggingface.co"):
        repo_path = urllib.parse.urlsplit(target).path.strip("/")
        if repo_path.startswith("models/"):
            repo_path = repo_path[len("models/") :]
        repo = repo_path
    if repo.endswith(".git"):
        repo = repo[: -len(".git")]
    if not _REPO_RE.fullmatch(repo):
        raise ValueError("invalid_repo")
    commit = str(meta.get("scanned_sha") or meta.get("commit") or "")
    if not commit:
        stem = (
            report_path.name[: -len(".json")]
            if report_path.name.endswith(".json")
            else report_path.name
        )
        _name, _, maybe = stem.partition("@")
        commit = maybe
    commit = commit.strip().lower()
    if not _COMMIT_RE.fullmatch(commit):
        raise ValueError("invalid_commit")
    verdict = str(report.get("verdict") or "")
    outcome = _VERDICT_OUTCOME.get(verdict)
    if outcome is None:
        raise ValueError("invalid_verdict")
    return {
        "repo": repo,
        "commit": commit,
        "outcome": outcome,
        "report_sha256": hashlib.sha256(raw).hexdigest(),
        "ruleset_version": str(meta.get("ruleset_version") or ""),
    }


def _write_atomic(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".verdicts-", suffix=".tmp", dir=str(path.parent))
    tmp = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(tmp, 0o644)
        os.replace(tmp, path)
    except BaseException:
        try:
            tmp.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def cmd_index_weights_feed(a: Any) -> int:
    """Build ``<out>/weights/v1/verdicts.json`` from index reports and a signing key."""
    feed_key = getattr(a, "feed_key", None)
    if not feed_key:
        print("index: --weights-feed requires --feed-key FILE", file=sys.stderr)
        return 1
    out = Path(getattr(a, "out", None) or "public")
    try:
        signer = _load_feed_signer(feed_key)
    except Exception as ex:
        print(f"index: cannot load --feed-key {feed_key}: {ex}", file=sys.stderr)
        return 1
    feed_days = getattr(a, "feed_days", DEFAULT_FEED_DAYS)
    try:
        days = int(feed_days) if feed_days is not None else DEFAULT_FEED_DAYS
    except (TypeError, ValueError):
        print(f"index: invalid --feed-days {feed_days!r}", file=sys.stderr)
        return 1
    sequence_raw = getattr(a, "feed_sequence", 1)
    try:
        sequence = int(sequence_raw) if sequence_raw is not None else 1
    except (TypeError, ValueError):
        print(f"index: invalid --feed-sequence {sequence_raw!r}", file=sys.stderr)
        return 1

    report_paths = _report_paths(out)
    if not report_paths:
        print(f"index: no index reports found under {out}", file=sys.stderr)
        return 1

    entries: list[dict[str, Any]] = []
    revocations: list[dict[str, str]] = []
    seen_entries: set[tuple[str, str, str, str]] = set()
    seen_revocations: dict[str, str] = {}
    errors = 0
    hf_reports = 0
    for report_path in report_paths:
        try:
            info = _report_info(report_path)
        except Exception as ex:
            print(f"index: cannot read report {report_path}: {ex}", file=sys.stderr)
            errors += 1
            continue
        if info is None:
            continue
        hf_reports += 1
        try:
            snapshot = _resolve_hf(info["repo"], info["commit"])
        except Exception as ex:
            print(f"index: cannot resolve {info['repo']}@{info['commit']}: {ex}", file=sys.stderr)
            errors += 1
            continue
        files = _attr(snapshot, "files", []) or []
        for f in files:
            path = str(_attr(f, "path", "") or "")
            digest_raw = _attr(f, "digest", None)
            lfs = _attr(f, "lfs", None)
            if lfs is None:
                lfs = isinstance(digest_raw, str) and digest_raw.startswith("sha256:")
            if not lfs or not isinstance(digest_raw, str) or not digest_raw:
                continue
            digest = digest_raw.strip().lower()
            if not digest.startswith("sha256:"):
                if _SHA256_RE.fullmatch(digest):
                    digest = "sha256:" + digest
                else:
                    continue
            if not _SHA256_RE.fullmatch(digest[len("sha256:") :]):
                continue
            size_raw = _attr(f, "size", None)
            if isinstance(size_raw, bool) or not isinstance(size_raw, (int, float)):
                size = 0
            else:
                size = int(size_raw)
            key = (digest, info["repo"], info["commit"], path)
            if key not in seen_entries:
                seen_entries.add(key)
                entries.append(
                    {
                        "digest": digest,
                        "size": size,
                        "format": _format_for_path(path),
                        "repo": info["repo"],
                        "commit": info["commit"],
                        "path": path,
                        "outcome": info["outcome"],
                        "basis": "publisher_lfs",
                        "coverage": "header",
                        "report_sha256": info["report_sha256"],
                        "ruleset_version": info["ruleset_version"],
                    }
                )
            if info["outcome"] == "BLOCK":
                seen_revocations.setdefault(digest, f"red_report:{info['repo']}@{info['commit']}")

    if errors:
        return 1
    if not hf_reports:
        print(f"index: no huggingface model reports found under {out}", file=sys.stderr)
        return 1

    for digest, reason in sorted(seen_revocations.items()):
        revocations.append({"digest": digest, "reason": reason})

    now = time.time()
    try:
        doc = build_feed(
            entries,
            signer=signer,
            sequence=sequence,
            issued_at=_iso(now),
            expires_at=_iso(now + days * 86400),
            revocations=revocations,
        )
    except Exception as ex:
        print(f"index: cannot build weight feed: {ex}", file=sys.stderr)
        return 1
    target = out / FEED_PATH
    try:
        data = (json.dumps(doc, indent=2, sort_keys=True) + "\n").encode("utf-8")
        _write_atomic(target, data)
    except OSError as ex:
        print(f"index: cannot write {target}: {ex}", file=sys.stderr)
        return 1
    print(
        f"index: wrote {target} ({len(entries)} entries, {len(revocations)} revocations, "
        f"sequence {sequence})"
    )
    return 0

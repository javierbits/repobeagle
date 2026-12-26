"""Signed, SHA-pinned verdict index for agent skills.

Entries are local skill directories (containing SKILL.md) or skills.sh page URLs.
Each entry is scanned statically by re-entering the CLI (`scan`), the report is stored
under `<out>/skills/results/<owner>/<name>@<sha>.json`, and `index.json`/`index.html`
are derived from the stored reports.
"""

from __future__ import annotations

import concurrent.futures
import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import threading
import urllib.parse
from datetime import datetime, timezone
from html import escape
from pathlib import Path
from typing import Any

from .core import VERSION, entry_command
from .fetch import (
    VERIFY_IDENTITY,
    VERIFY_ISSUER,
    _ensure_cosign,
    cosign_sign_blob,
    cosign_verify_blob,
)
from .index import _git_head
from .rules.privacy import RULESET
from .rules.version import RULESET_VERSION
from .skills_source import SkillsSourceError, skills_sh_target

SKILLS_DIR = "skills"
SKILLS_RESULTS = "results"
SKILLS_INDEX_JSON = "index.json"
SKILLS_INDEX_HTML = "index.html"

_SIGN_LOCK = threading.Lock()
_VERIFY_LOCK = threading.Lock()
_VERIFY_CACHE: dict[tuple[Any, ...], bool] = {}
_SAFE_NAME_RE = re.compile(r"[^A-Za-z0-9_.-]+")
_PATH_NAME_RE = re.compile(r"^[A-Za-z0-9._-]+$")
_HEX40_RE = re.compile(r"^[0-9a-f]{40}$")
_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]")
_VERDICTS = ("GREEN", "YELLOW", "RED")
_KINDS = ("local", "github", "url")
_PROFILES = ("strict", "balanced", "relaxed")
_LOCAL_PIN_MAX_FILES = 20000
_LOCAL_PIN_MAX_BYTES = 512 * 1024 * 1024


def _clean_text(value: Any, limit: int = 200) -> str:
    """Untrusted display/progress text: strip control chars, collapse whitespace, cap length."""
    text = _CONTROL_RE.sub(" ", str(value or ""))
    text = " ".join(text.split())
    if len(text) > limit:
        text = text[: max(0, limit - 1)] + "…"
    return text


def _safe_name(value: str, fallback: str = "skill") -> str:
    name = _SAFE_NAME_RE.sub("-", str(value or "")).strip("-.")
    if not name or name in (".", ".."):
        return fallback
    return name[:100]


def _hex40(value: Any) -> str | None:
    text = str(value or "").strip().lower()
    for prefix in ("sha256:", "git-sha1:"):
        if text.startswith(prefix):
            text = text[len(prefix) :]
            break
    if _HEX40_RE.fullmatch(text):
        return text
    if re.fullmatch(r"[0-9a-f]{64}", text):
        return text[:40]
    return None


def _profile(a) -> str:
    profile = str(getattr(a, "profile", "balanced") or "balanced")
    if profile not in _PROFILES:
        raise ValueError(f"profile must be one of {list(_PROFILES)}")
    return profile


def _local_pin(path: Path) -> str:
    """40-hex pin over every regular file under `path` except `.git/`, bounded in size/count.

    Includes files that scanners may skip (e.g. node_modules) so changing any of them
    invalidates a stored local verdict. Symlinks are never followed; their paths and readlink
    targets are hashed instead.
    """
    root = Path(path)
    entries: list[tuple[str, Path, int]] = []
    links: list[tuple[str, str]] = []
    total = 0
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        keep_dirs = []
        for d in sorted(dirnames):
            if d == ".git":
                continue
            dp = Path(dirpath) / d
            if dp.is_symlink():
                try:
                    links.append((dp.relative_to(root).as_posix(), os.readlink(dp)))
                except OSError:
                    pass
                continue
            keep_dirs.append(d)
        dirnames[:] = keep_dirs
        for filename in sorted(filenames):
            file_path = Path(dirpath) / filename
            try:
                st = file_path.lstat()
            except OSError:
                continue
            if stat.S_ISLNK(st.st_mode):
                try:
                    links.append((file_path.relative_to(root).as_posix(), os.readlink(file_path)))
                except OSError:
                    pass
                continue
            if not stat.S_ISREG(st.st_mode):
                continue
            if len(entries) >= _LOCAL_PIN_MAX_FILES:
                raise ValueError(
                    f"skill directory has more than {_LOCAL_PIN_MAX_FILES} files to pin"
                )
            total += st.st_size
            if total > _LOCAL_PIN_MAX_BYTES:
                raise ValueError(
                    f"skill directory is larger than {_LOCAL_PIN_MAX_BYTES} bytes to pin"
                )
            entries.append((file_path.relative_to(root).as_posix(), file_path, st.st_size))
    entries.sort(key=lambda item: item[0])
    links.sort()
    h = hashlib.sha256()
    for rel, file_path, size in entries:
        h.update(os.fsencode(rel) + b"\0" + str(size).encode() + b"\0")
        try:
            with open(file_path, "rb") as fh:
                for chunk in iter(lambda: fh.read(1024 * 1024), b""):
                    h.update(chunk)
        except OSError:
            h.update(b"<unreadable>")
        h.update(b"\0")
    for rel, target in links:
        h.update(b"link\0" + os.fsencode(rel) + b"\0" + os.fsencode(target) + b"\0")
    return h.hexdigest()[:40]


# ---------------------------------------------------------------------------
# Safe filesystem writes (no symlink escapes, no predictable temp names)
# ---------------------------------------------------------------------------


def _safe_mkdir(directory: Path, root: Path) -> None:
    directory = Path(directory)
    root_r = Path(root).resolve()
    if directory.is_symlink():
        raise OSError(f"refusing symlink directory {directory}")
    try:
        directory.resolve(strict=False).relative_to(root_r)
    except (OSError, ValueError) as ex:
        raise OSError(f"refusing path outside {root}: {directory}") from ex
    directory.mkdir(parents=True, exist_ok=True)
    if directory.is_symlink() or not directory.resolve().is_relative_to(root_r):
        raise OSError(f"refusing path outside {root}: {directory}")


def _safe_write(path: Path, data: bytes, root: Path) -> None:
    path = Path(path)
    root_r = Path(root).resolve()
    if path.is_symlink():
        raise OSError(f"refusing symlink target {path}")
    parent = path.parent
    try:
        parent.resolve(strict=False).relative_to(root_r)
    except (OSError, ValueError) as ex:
        raise OSError(f"refusing path outside {root}: {path}") from ex
    _safe_mkdir(parent, root)
    if path.exists() and (path.is_symlink() or not path.resolve().is_relative_to(root_r)):
        raise OSError(f"refusing symlink target {path}")
    fd, tmp = tempfile.mkstemp(prefix=path.name + ".", suffix=".tmp", dir=str(parent))
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def _safe_replace(src: Path, dst: Path, root: Path) -> None:
    dst = Path(dst)
    root_r = Path(root).resolve()
    if dst.is_symlink():
        raise OSError(f"refusing symlink target {dst}")
    try:
        dst.parent.resolve().relative_to(root_r)
    except (OSError, ValueError) as ex:
        raise OSError(f"refusing path outside {root}: {dst}") from ex
    os.replace(src, dst)


def _remove_stale_bundle(bundle: Path, root: Path) -> None:
    """Remove an unsigned report's stale sibling bundle without following symlinks."""
    bundle = Path(bundle)
    try:
        if not bundle.is_symlink() and not bundle.exists():
            return
        bundle.parent.resolve().relative_to(Path(root).resolve())
        bundle.unlink()
    except (OSError, ValueError):
        pass


def _derive_public_key(private_key: str) -> tuple[str | None, str]:
    """Derive a public key file from `private_key` with `cosign public-key` (once per run)."""
    cosign = _ensure_cosign(install=False)
    if not cosign:
        return None, "cosign unavailable (install cosign or run ./install.sh)"
    try:
        r = subprocess.run(
            [cosign, "public-key", "--key", str(private_key)],
            capture_output=True,
            timeout=60,
        )
    except Exception as ex:
        return None, str(ex)[:200]
    if r.returncode != 0 or not (r.stdout or b"").strip():
        detail = (r.stderr or r.stdout or b"").decode("utf-8", "replace").strip().splitlines()
        return None, (detail[-1] if detail else f"cosign public-key exited {r.returncode}")[:300]
    try:
        fd, tmp = tempfile.mkstemp(prefix="repobeagle-skills-pub-", suffix=".pub")
        with os.fdopen(fd, "wb") as fh:
            fh.write(r.stdout)
        os.chmod(tmp, 0o600)
    except OSError as ex:
        try:
            os.unlink(tmp)
        except (OSError, UnboundLocalError):
            pass
        return None, str(ex)[:200]
    return tmp, ""


def _verify_signed(report: Path, bundle: Path, key: str | None = None) -> bool:
    """True only when the sibling bundle verifies against this report with cosign."""
    try:
        if bundle.is_symlink() or not bundle.is_file():
            return False
        if not bundle.resolve().is_relative_to(report.parent.resolve()):
            return False
        rst, bst = report.stat(), bundle.stat()
    except OSError:
        return False
    cache_key = (
        str(report.resolve()),
        rst.st_mtime_ns,
        rst.st_size,
        str(bundle.resolve()),
        bst.st_mtime_ns,
        bst.st_size,
        str(key or ""),
    )
    with _VERIFY_LOCK:
        cached = _VERIFY_CACHE.get(cache_key)
    if cached is not None:
        return cached
    if not _ensure_cosign(install=False):
        ok = False
    elif key:
        ok, _ = cosign_verify_blob(report, bundle, key=key, ensure_install=False)
    else:
        ok, _ = cosign_verify_blob(
            report,
            bundle,
            identity_regexp=VERIFY_IDENTITY,
            issuer=VERIFY_ISSUER,
            ensure_install=False,
        )
    with _VERIFY_LOCK:
        _VERIFY_CACHE[cache_key] = bool(ok)
    return bool(ok)


# ---------------------------------------------------------------------------
# Entry resolution
# ---------------------------------------------------------------------------


def resolve_entry(entry: str) -> dict[str, Any]:
    """Resolve one entry into its index metadata. Raises ValueError on invalid entries."""
    raw = str(entry).strip()
    if not raw:
        raise ValueError("empty entry")
    path = Path(raw)
    if path.is_dir():
        if not ((path / "SKILL.md").is_file() or (path / "skill.md").is_file()):
            raise ValueError(f"{_clean_text(raw)}: not a skill directory (missing SKILL.md)")
        name = _safe_name(path.name)
        abs_path = str(path.resolve())
        return {
            "entry": raw,
            "kind": "local",
            "slug": f"local/{name}",
            "owner": "local",
            "name": name,
            "selector": None,
            "target": abs_path,
            "scan_target": abs_path,
            "sha": _local_pin(path),
        }
    try:
        sh = skills_sh_target(raw)
    except SkillsSourceError as ex:
        raise ValueError(_clean_text(str(ex), 300)) from ex
    if sh is None:
        raise ValueError("not an existing skill directory or skills.sh URL")
    kind, value, selector = sh
    if kind == "github":
        owner, repo = value.split("/", 1)
        name = _safe_name(f"{repo}--{selector}" if selector else repo, "repo")
        return {
            "entry": raw,
            "kind": "github",
            "slug": f"{owner}/{name}",
            "owner": owner,
            "name": name,
            "selector": selector,
            "target": f"https://github.com/{owner}/{repo}.git",
            "scan_target": f"https://github.com/{owner}/{repo}.git",
            "sha": None,
        }
    # skills.sh site URL -> well-known skill URL.
    parsed = urllib.parse.urlsplit(value)
    host = _safe_name((parsed.hostname or "site").lower(), "site")
    skill = _safe_name(value.rstrip("/").rsplit("/", 1)[-1], "skill")
    return {
        "entry": raw,
        "kind": "url",
        "slug": f"{host}/{skill}",
        "owner": host,
        "name": skill,
        "selector": None,
        "target": value,
        "scan_target": value,
        "sha": None,
    }


def _entries_from_args(a) -> list[str]:
    lines = list(getattr(a, "entries", []) or [])
    repos = getattr(a, "repos", None)
    if repos:
        try:
            lines.extend(Path(repos).read_text(encoding="utf-8").splitlines())
        except OSError as ex:
            raise SystemExit(f"index: cannot read {repos}: {ex}")
    clean, seen = [], set()
    for line in lines:
        entry = line.split("#", 1)[0].strip()
        if entry and entry not in seen:
            seen.add(entry)
            clean.append(entry)
    return clean


# ---------------------------------------------------------------------------
# Scanning
# ---------------------------------------------------------------------------


def _scan_command(resolved: dict[str, Any], out_json: Path, a) -> list[str]:
    cmd = entry_command() + [
        "scan",
        resolved["scan_target"],
        "--json",
        str(out_json),
        "--no-color",
        "--no-osv",
        "--no-trust",
        "--no-index",
        "--consumer",
        "--no-cache",
        "--jobs",
        "1",
    ]
    cmd.append(f"--{_profile(a)}")
    if getattr(a, "no_docker", False):
        cmd.append("--no-docker")
    timeout = int(getattr(a, "timeout", 1800) or 0)
    if timeout > 0:
        cmd.extend(["--max-seconds", str(timeout)])
    if resolved["kind"] == "github" and resolved.get("selector"):
        cmd.extend(["--skill-selector", str(resolved["selector"])])
    return cmd


def _report_sha(resolved: dict[str, Any], report: dict[str, Any]) -> str:
    if resolved["kind"] == "local" and resolved.get("sha"):
        return str(resolved["sha"])
    raw_meta = report.get("meta")
    meta: dict[str, Any] = raw_meta if isinstance(raw_meta, dict) else {}
    if resolved["kind"] == "github":
        for candidate in (meta.get("scanned_sha"), meta.get("commit")):
            sha = _hex40(candidate)
            if sha:
                return sha
        sha = _hex40(_git_head(resolved["target"]))
        if sha:
            return sha
        raise ValueError("cannot resolve commit for scanned repository")
    for candidate in (
        meta.get("artifact_digest"),
        meta.get("resolved_revision"),
        meta.get("scanned_sha"),
        meta.get("commit"),
    ):
        sha = _hex40(candidate)
        if sha:
            return sha
    raise ValueError("cannot resolve artifact digest for scanned URL")


def _report_paths(base: Path, resolved: dict[str, Any], sha: str):
    owner = resolved["owner"]
    name = resolved["name"]
    report = base / SKILLS_RESULTS / owner / f"{name}@{sha}.json"
    bundle = report.with_name(report.name[: -len(".json")] + ".sigstore.json")
    return report, bundle


def _validate_report(
    report: Path,
    out: Path,
    base: Path,
    key: str | None = None,
    profile: str = "balanced",
    *,
    require_complete: bool = True,
) -> dict[str, Any] | None:
    """Parse and validate a stored report against its path and meta.index. None if untrusted.

    `require_complete=True` is for reuse (a partial scan must not be skipped as current);
    publishing (`_collect`) passes False so an incomplete RED/YELLOW report is still listed
    with `complete: false` instead of silently disappearing.
    """
    report = Path(report)
    try:
        out_r = Path(out).resolve(strict=True)
        base_r = Path(base).resolve(strict=True)
    except OSError:
        return None
    if report.is_symlink():
        return None
    try:
        resolved = report.resolve(strict=True)
    except OSError:
        return None
    if not resolved.is_relative_to(out_r) or not resolved.is_relative_to(base_r):
        return None
    if not report.is_file() or not report.name.endswith(".json"):
        return None
    stem = report.name[: -len(".json")]
    name, sep, file_sha = stem.partition("@")
    if not sep or "@" in file_sha or not _PATH_NAME_RE.fullmatch(name):
        return None
    if not _HEX40_RE.fullmatch(file_sha):
        return None
    owner = report.parent.name
    if not _PATH_NAME_RE.fullmatch(owner):
        return None
    try:
        results_r = (base / SKILLS_RESULTS).resolve(strict=True)
        if report.parent.parent.resolve(strict=True) != results_r:
            return None
    except OSError:
        return None
    try:
        d = json.loads(report.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if not isinstance(d, dict) or d.get("verdict") not in _VERDICTS:
        return None
    raw_meta = d.get("meta")
    meta: dict[str, Any] = raw_meta if isinstance(raw_meta, dict) else {}
    raw_idx = meta.get("index")
    idx: dict[str, Any] = raw_idx if isinstance(raw_idx, dict) else {}
    if idx.get("name") != "repobeagle-skills":
        return None
    if idx.get("version") != VERSION:
        return None
    if str(idx.get("sha") or "") != file_sha:
        return None
    if meta.get("ruleset") != RULESET or meta.get("ruleset_version") != RULESET_VERSION:
        return None
    if meta.get("profile") != profile:
        return None
    if not isinstance(meta.get("complete"), bool):
        return None
    if require_complete and meta.get("complete") is not True:
        return None
    slug = str(idx.get("slug") or "")
    if slug != f"{owner}/{name}":
        return None
    kind = str(idx.get("kind") or "")
    if kind not in _KINDS:
        return None
    if (kind == "local") != (owner == "local"):
        return None
    selector = idx.get("selector")
    if selector is not None and (
        not isinstance(selector, str) or not _PATH_NAME_RE.fullmatch(selector)
    ):
        return None
    entry = idx.get("entry")
    if not isinstance(entry, str) or not entry.strip():
        return None
    return _entry_row(report, d, out, key=key)


def _entry_row(
    report: Path, report_data: dict[str, Any], out: Path, key: str | None = None
) -> dict[str, Any]:
    raw_meta = report_data.get("meta")
    meta: dict[str, Any] = raw_meta if isinstance(raw_meta, dict) else {}
    raw_idx = meta.get("index")
    idx: dict[str, Any] = raw_idx if isinstance(raw_idx, dict) else {}
    owner = report.parent.name
    name, _, file_sha = report.name[: -len(".json")].partition("@")
    slug = str(idx.get("slug") or f"{owner}/{name}")
    sha = str(idx.get("sha") or file_sha)
    findings = report_data.get("findings")
    findings_list = findings if isinstance(findings, list) else []
    rules = sorted(
        {
            _clean_text(f.get("rule"), 200)
            for f in findings_list
            if isinstance(f, dict) and f.get("rule") and not f.get("suppressed")
        }
    )
    bundle = report.with_name(report.name[: -len(".json")] + ".sigstore.json")
    try:
        rel = report.relative_to(out).as_posix()
    except ValueError:
        rel = report.as_posix()
    counts = report_data.get("counts") if isinstance(report_data.get("counts"), dict) else {}
    return {
        "entry": _clean_text(idx.get("entry") or slug, 500),
        "slug": slug,
        "selector": _clean_text(idx.get("selector"), 200) if idx.get("selector") else None,
        "kind": str(idx.get("kind") or ("local" if slug.startswith("local/") else "github")),
        "target": _clean_text(meta.get("target") or idx.get("target") or "", 500),
        "sha": sha,
        "digest": _clean_text(
            meta.get("artifact_digest") or meta.get("resolved_revision") or sha, 200
        ),
        "verdict": str(report_data.get("verdict") or ""),
        "complete": meta.get("complete") is True,
        "counts": counts,
        "findings_count": len(findings_list),
        "rules": rules,
        "report": rel,
        "signed": _verify_signed(report, bundle, key=key),
        "scanned_at": _clean_text(meta.get("scanned_at"), 100),
    }


def _existing_for(
    out: Path,
    base: Path,
    resolved: dict[str, Any],
    *,
    sign: bool,
    key: str | None,
    profile: str = "balanced",
) -> dict[str, Any] | None:
    """A valid stored row for this entry; with --sign only a verified-signed row counts.

    Only reuses when the entry's identity is known up front: local pin digest or the
    pre-resolved GitHub commit. URL entries have no pre-scan digest and always rescan.
    """
    sha = resolved.get("sha")
    if not sha:
        return None
    report, _ = _report_paths(base, resolved, str(sha))
    if not (report.exists() or report.is_symlink()):
        return None
    row = _validate_report(report, out, base, key=key, profile=profile)
    if row is None:
        return None
    if sign and not row["signed"]:
        return None
    return row


def _scan_entry(
    entry: str, out: Path, base: Path, a, verify_key: str | None = None
) -> dict[str, Any]:
    """Resolve, scan and publish one entry. Returns a result row; never raises."""
    try:
        resolved = resolve_entry(entry)
    except (ValueError, OSError) as ex:
        return {
            "entry": _clean_text(entry, 500),
            "status": "failed",
            "reason": _clean_text(ex, 300),
        }
    sign = bool(getattr(a, "sign", False))
    key = getattr(a, "key", None)
    timeout = int(getattr(a, "timeout", 1800) or 0)
    try:
        profile = _profile(a)
    except ValueError as ex:
        return {
            "entry": _clean_text(entry, 500),
            "status": "failed",
            "reason": _clean_text(ex, 300),
        }
    try:
        if resolved["kind"] == "github" and not resolved.get("sha"):
            try:
                pre = _hex40(_git_head(resolved["target"]))
                if pre:
                    resolved["sha"] = pre
            except (ValueError, OSError):
                pass
        existing = _existing_for(out, base, resolved, sign=sign, key=verify_key, profile=profile)
        if existing is not None:
            return {
                "entry": _clean_text(entry, 500),
                "status": "skipped",
                "slug": existing["slug"],
                "sha": existing["sha"],
                "verdict": existing["verdict"],
                "counts": existing["counts"],
            }
        with tempfile.TemporaryDirectory(prefix="repobeagle-skills-scan-") as tmp:
            tmp_json = Path(tmp) / "report.json"
            cmd = _scan_command(resolved, tmp_json, a)
            try:
                proc = subprocess.run(
                    cmd,
                    capture_output=True,
                    text=True,
                    timeout=timeout if timeout > 0 else None,
                )
            except subprocess.TimeoutExpired:
                return {
                    "entry": _clean_text(entry, 500),
                    "status": "failed",
                    "slug": resolved["slug"],
                    "reason": f"scan timed out after {timeout}s",
                }
            except OSError as ex:
                return {
                    "entry": _clean_text(entry, 500),
                    "status": "failed",
                    "slug": resolved["slug"],
                    "reason": _clean_text(f"scan failed to start: {ex}", 300),
                }
            # `scan` exits 0/1/2 for GREEN/YELLOW/RED; only a missing/invalid report is a failure.
            try:
                report = json.loads(tmp_json.read_text(encoding="utf-8"))
            except (OSError, ValueError) as ex:
                if proc.returncode != 0:
                    detail = (proc.stderr or proc.stdout or "").strip().splitlines()
                    reason = detail[-1] if detail else f"scan exited {proc.returncode}"
                else:
                    reason = f"scan produced invalid JSON: {ex}"
                return {
                    "entry": _clean_text(entry, 500),
                    "status": "failed",
                    "slug": resolved["slug"],
                    "reason": _clean_text(reason, 300),
                }
        if not isinstance(report, dict) or report.get("verdict") not in _VERDICTS:
            return {
                "entry": _clean_text(entry, 500),
                "status": "failed",
                "slug": resolved["slug"],
                "reason": "scan report missing a GREEN/YELLOW/RED verdict",
            }
        try:
            sha = _report_sha(resolved, report)
        except (ValueError, OSError) as ex:
            return {
                "entry": _clean_text(entry, 500),
                "status": "failed",
                "slug": resolved["slug"],
                "reason": _clean_text(ex, 300),
            }
        raw_meta = report.get("meta")
        meta: dict[str, Any] = raw_meta if isinstance(raw_meta, dict) else {}
        meta["index"] = {
            "name": "repobeagle-skills",
            "version": VERSION,
            "kind": resolved["kind"],
            "slug": resolved["slug"],
            "sha": sha,
            "entry": entry,
            "selector": resolved.get("selector"),
            "target": resolved["target"],
        }
        report["meta"] = meta
        data = json.dumps(report, indent=2).encode()
        report_path, bundle_path = _report_paths(base, resolved, sha)
        _safe_mkdir(report_path.parent, out)
        if sign:
            work = Path(
                tempfile.mkdtemp(prefix="repobeagle-skills-sign-", dir=str(report_path.parent))
            )
            new_report = work / report_path.name
            new_bundle = work / bundle_path.name
            try:
                new_report.write_bytes(data)
                with _SIGN_LOCK:
                    ok, detail = cosign_sign_blob(new_report, new_bundle, key)
                if not ok:
                    return {
                        "entry": _clean_text(entry, 500),
                        "status": "failed",
                        "slug": resolved["slug"],
                        "sha": sha,
                        "reason": _clean_text(f"signing failed: {detail}", 300),
                    }
                _safe_replace(new_report, report_path, out)
                _safe_replace(new_bundle, bundle_path, out)
            finally:
                shutil.rmtree(work, ignore_errors=True)
        else:
            _safe_write(report_path, data, out)
            _remove_stale_bundle(bundle_path, out)
    except Exception as ex:  # never crash the whole run on one entry
        return {
            "entry": _clean_text(entry, 500),
            "status": "failed",
            "slug": resolved.get("slug") if "resolved" in locals() else None,
            "reason": _clean_text(f"{type(ex).__name__}: {ex}", 300),
        }
    return {
        "entry": _clean_text(entry, 500),
        "status": "scanned",
        "slug": resolved["slug"],
        "sha": sha,
        "verdict": report.get("verdict"),
        "counts": report.get("counts"),
    }


def _collect(
    out: Path, base: Path, key: str | None = None, profile: str = "balanced"
) -> list[dict[str, Any]]:
    """All validated stored skill reports, sorted deterministically by slug/sha."""
    rows: dict[tuple[str, str], dict[str, Any]] = {}
    results = base / SKILLS_RESULTS
    if results.is_symlink() or not results.is_dir():
        return []
    for report in sorted(results.glob("*/*@*.json")):
        if report.name.endswith(".sigstore.json"):
            continue
        row = _validate_report(report, out, base, key=key, profile=profile, require_complete=False)
        if row is None:
            continue
        rows[(row["slug"], row["sha"])] = row
    return [rows[key_] for key_ in sorted(rows)]


# ---------------------------------------------------------------------------
# Rendering
# ---------------------------------------------------------------------------


def _generated_at() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _index_doc(entries: list[dict[str, Any]], generated_at: str, failed: int) -> dict[str, Any]:
    verdicts = {"GREEN": 0, "YELLOW": 0, "RED": 0}
    for row in entries:
        if row["verdict"] in verdicts:
            verdicts[row["verdict"]] += 1
    return {
        "version": VERSION,
        "kind": "skills-index",
        "generated_at": generated_at,
        "entries": entries,
        "counts": {
            "entries": len(entries),
            "red": verdicts["RED"],
            "yellow": verdicts["YELLOW"],
            "green": verdicts["GREEN"],
            "incomplete": sum(1 for row in entries if not row.get("complete", True)),
            "failed": failed,
        },
    }


def _render_html(entries: list[dict[str, Any]], generated_at: str, base: Path, out: Path) -> str:
    rows = []
    for row in entries:
        verdict = row["verdict"]
        color = {"GREEN": "#1a7f37", "YELLOW": "#9a6700", "RED": "#cf222e"}.get(verdict, "#57606a")
        try:
            href = os.path.relpath(out / row["report"], base).replace(os.sep, "/")
        except ValueError:
            href = row["report"]
        label = "signed report.json" if row["signed"] else "report.json"
        selector = row.get("selector") or "—"
        if not row.get("complete", True):
            verdict = f"{verdict} (incomplete)"
        rows.append(
            "<tr>"
            f"<td><code>{escape(_clean_text(row['slug'], 200))}</code></td>"
            f"<td>{escape(_clean_text(row['entry'], 500))}</td>"
            f"<td>{escape(_clean_text(selector, 200))}</td>"
            f"<td><code>{escape(str(row['sha'])[:12])}</code></td>"
            f"<td><span style='background:{color};color:#fff;padding:1px 6px;border-radius:3px'>"
            f"{escape(verdict)}</span></td>"
            f"<td>{int(row['findings_count'])}</td>"
            f'<td><a href="{escape(href)}">{escape(label)}</a></td>'
            "</tr>"
        )
    return (
        '<!doctype html>\n<html lang="en"><head><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width, initial-scale=1">'
        "<title>RepoBeagle skills index</title>"
        "<style>body{font-family:system-ui,sans-serif;margin:2rem;color:#1f2328}"
        "table{border-collapse:collapse;width:100%}th,td{border:1px solid #d0d7de;"
        "padding:.4rem .6rem;text-align:left;font-size:.9rem}"
        "th{background:#f6f8fa}code{font-size:.85rem}"
        ".note{color:#57606a;font-size:.85rem}</style></head><body>"
        "<h1>RepoBeagle skills index</h1>"
        '<p class="note">Verdicts are static scans at a pinned revision; nothing from the '
        "scanned skill is executed. GREEN is evidence, not proof. Generated by RepoBeagle "
        f"{escape(VERSION)} at {escape(generated_at)}.</p>"
        "<table><thead><tr><th>skill</th><th>source</th><th>selector</th><th>sha</th>"
        "<th>verdict</th><th>findings</th><th>report</th></tr></thead><tbody>"
        + "".join(rows)
        + "</tbody></table></body></html>\n"
    )


def _write_index(out: Path, base: Path, entries: list[dict[str, Any]], failed: int) -> str:
    generated_at = _generated_at()
    _safe_mkdir(base, out)
    doc = _index_doc(entries, generated_at, failed)
    _safe_write(
        base / SKILLS_INDEX_JSON,
        (json.dumps(doc, indent=2, sort_keys=True) + "\n").encode(),
        out,
    )
    _safe_write(
        base / SKILLS_INDEX_HTML,
        _render_html(entries, generated_at, base, out).encode(),
        out,
    )
    return generated_at


def cmd_skills_index(a):
    """Build the signed, SHA-pinned skills index from skills.sh URLs or local directories."""
    if getattr(a, "privacy_only", False):
        print("index: --privacy-only is not supported with --skills", file=sys.stderr)
        return 2
    try:
        profile = _profile(a)
    except ValueError as ex:
        print(f"index: {_clean_text(ex, 200)}", file=sys.stderr)
        return 2
    out = Path(a.out)
    base = out / SKILLS_DIR
    try:
        _safe_mkdir(base, out)
    except OSError as ex:
        print(
            f"index: cannot create {_clean_text(base, 200)}: {_clean_text(ex, 200)}",
            file=sys.stderr,
        )
        return 1
    sign = bool(getattr(a, "sign", False))
    if sign and not _ensure_cosign(install=False):
        print("index: --sign needs cosign; install it or run ./install.sh", file=sys.stderr)
        return 1
    key = getattr(a, "key", None)
    pub_key_path = None
    verify_key = None
    if key:
        derived, err = _derive_public_key(key)
        if derived:
            pub_key_path = derived
            verify_key = derived
        elif sign:
            print(
                f"index: cannot derive a public key from --key {_clean_text(key, 200)}: "
                f"{_clean_text(err, 200)}",
                file=sys.stderr,
            )
            return 1
        else:
            verify_key = str(key)
    try:
        if getattr(a, "rebuild", False):
            entries = _entries_from_args(a)
            if entries or sign or getattr(a, "json", None):
                print("index: use --rebuild only with --out (and optional --key)", file=sys.stderr)
                return 1
            rows = _collect(out, base, key=verify_key, profile=profile)
            if not rows:
                print("index: no stored skill results to render", file=sys.stderr)
                return 1
            _write_index(out, base, rows, 0)
            print(f"index: rebuilt skills index with {len(rows)} entry(ies) from stored results.")
            return 0
        entries = _entries_from_args(a)
        if not entries:
            print(
                "index: no entries (give skills.sh URLs, skill directories, or --repos FILE)",
                file=sys.stderr,
            )
            return 1
        cap = int(getattr(a, "cap", 1000) or 0)
        limit = entries[:cap] if cap > 0 else entries
        results: list[dict[str, Any]] = []
        jobs = max(1, int(getattr(a, "jobs", 4) or 1))
        with concurrent.futures.ThreadPoolExecutor(max_workers=jobs) as pool:
            futures = {
                pool.submit(_scan_entry, entry, out, base, a, verify_key): entry for entry in limit
            }
            for future in concurrent.futures.as_completed(futures):
                try:
                    row = future.result()
                except Exception as ex:
                    row = {
                        "entry": _clean_text(futures[future], 500),
                        "status": "failed",
                        "reason": _clean_text(f"{type(ex).__name__}: {ex}", 300),
                    }
                results.append(row)
                label = _clean_text(row.get("slug") or row["entry"], 200)
                reason = _clean_text(row.get("reason"), 300)
                print(
                    f"index: {_clean_text(row['status'], 40)} {label}"
                    + (f" ({reason})" if reason else ""),
                    file=sys.stderr,
                )
        scanned = sum(1 for r in results if r["status"] == "scanned")
        skipped = sum(1 for r in results if r["status"] == "skipped")
        failed = sum(1 for r in results if r["status"] == "failed")
        rows = _collect(out, base, key=verify_key, profile=profile)
        if rows:
            _write_index(out, base, rows, failed)
        published = sorted({row["slug"] for row in rows})
        print(
            f"index: {scanned} scanned, {skipped} skipped (unchanged), {failed} failed; "
            f"{len(rows)} published skill entry(ies) in {base}"
        )
        if getattr(a, "json", None):
            summary = {
                "scanned": scanned,
                "skipped": skipped,
                "failed": failed,
                "published": published,
                "results": sorted(results, key=lambda r: r.get("entry", "")),
                "out": str(out),
            }
            Path(a.json).write_text(json.dumps(summary, indent=2), encoding="utf-8")
            print(f"[repobeagle] JSON written to {a.json}", file=sys.stderr)
        if scanned == 0 and failed > 0:
            return 1
        return 0 if rows else 1
    finally:
        if pub_key_path:
            try:
                os.unlink(pub_key_path)
            except OSError:
                pass

"""Fetch agent skills from RFC 8615 well-known endpoints without executing them.

Supports the v0.1 index (`files` list) and v0.2 index (`type: skill-md|archive`,
`url`, `sha256:` digest). Every request goes through the bounded Transport; files,
bytes and archive members are capped and any skipped/unmaterialized member fails
the fetch instead of producing a partial GREEN.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import urllib.parse
from pathlib import Path

from .budgets import Budget
from .core import ARCHIVE_EXT, BINARY_EXT, MAX_FILE, iter_files, read_text
from .modelmeta import WEIGHT_EXT
from .transport import FetchPolicy, Transport, TransportError

WELL_KNOWN_KINDS = ("agent-skills", "skills")
WELL_KNOWN_SCHEMA_V2 = "https://schemas.agentskills.io/discovery/0.2.0/schema.json"
SKILL_NAME_RE = re.compile(r"^(?!.*--)[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?$")
DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")

MAX_INDEX_BYTES = 2 * 1024 * 1024
MAX_FILES = 1000
# Fetched files must stay within what the scanner can read; anything larger is rejected
# rather than silently skipped.
MAX_FILE_BYTES = MAX_FILE
MAX_TOTAL_BYTES = 25 * 1024 * 1024
MAX_SKILL_MD_BYTES = MAX_FILE
SKILLS_SH_HOSTS = frozenset({"skills.sh", "www.skills.sh"})


class SkillsFetchError(RuntimeError):
    """A well-known skill source could not be fetched safely."""


def well_known_url(target: str) -> tuple[str, str, str] | None:
    """(base_url, kind, skill) for a well-known skills URL, else None.

    `base_url` is scheme://host plus any path prefix before /.well-known/. `skill`
    is empty for a root index URL. Extra path segments (file URLs) are rejected.
    """
    try:
        u = urllib.parse.urlsplit(str(target).strip())
        port = u.port
    except ValueError:
        return None
    if (
        u.scheme not in ("https", "http")
        or not u.hostname
        or u.username
        or u.password
        or u.query
        or u.fragment
    ):
        return None
    path = u.path
    marker = "/.well-known/"
    idx = path.find(marker)
    if idx < 0:
        return None
    prefix = path[:idx].rstrip("/")
    rest = path[idx + len(marker) :].strip("/")
    if not rest:
        return None
    parts = rest.split("/")
    kind = parts[0]
    if kind not in WELL_KNOWN_KINDS:
        return None
    if len(parts) == 1:
        skill = ""
    elif len(parts) == 2:
        skill = urllib.parse.unquote(parts[1])
        if not SKILL_NAME_RE.fullmatch(skill):
            return None
    else:
        return None
    netloc = u.hostname.lower()
    if port is not None:
        netloc = f"{netloc}:{port}"
    base = f"{u.scheme}://{netloc}{prefix}"
    return base, kind, skill


def is_well_known_url(target: str) -> bool:
    return well_known_url(target) is not None


def _default_transport(policy_ctx=None) -> Transport:
    allowed = getattr(policy_ctx, "allowed_hosts", None)
    policy = FetchPolicy(
        allowed_hosts=set(allowed) if allowed is not None else None,
        deny_private=True,
        allow_http=False,
        max_bytes=MAX_TOTAL_BYTES,
        timeout=30.0,
    )
    return Transport(policy=policy)


def _get(transport, url: str, *, max_bytes: int, accept: str = "*/*"):
    try:
        resp = transport.fetch(
            url,
            headers={"Accept": accept, "Accept-Encoding": "identity"},
            max_bytes=max_bytes,
            timeout=30.0,
        )
    except TransportError:
        raise
    if resp.status != 200:
        raise TransportError("http_error", f"HTTP {resp.status} for {url}", status=resp.status)
    if len(resp.body) > max_bytes:
        raise TransportError("response_too_large", f"body exceeds {max_bytes} bytes")
    return resp


def _same_origin(url: str, base: str) -> bool:
    try:
        a = urllib.parse.urlsplit(url)
        b = urllib.parse.urlsplit(base)
        return (a.scheme, (a.hostname or "").lower(), a.port) == (
            b.scheme,
            (b.hostname or "").lower(),
            b.port,
        )
    except ValueError:
        return False


def _safe_rel_path(value) -> str | None:
    if not isinstance(value, str) or not value or len(value) > 512:
        return None
    if "\\" in value or "\x00" in value or any(ch in value for ch in "?#%"):
        return None
    if value.startswith("/") or ":" in value:
        return None
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in value):
        return None
    parts = value.split("/")
    if any(part in ("", ".", "..") for part in parts):
        return None
    return "/".join(parts)


def _normalize_index(doc, index_url: str):
    if not isinstance(doc, dict) or not isinstance(doc.get("skills"), list):
        raise SkillsFetchError("skills index has no skills list")
    schema = doc.get("$schema")
    if schema is not None and schema != WELL_KNOWN_SCHEMA_V2:
        raise SkillsFetchError(f"unsupported skills index schema {schema!r}")
    v2 = schema == WELL_KNOWN_SCHEMA_V2
    entries = []
    names = set()
    for raw in doc["skills"]:
        if not isinstance(raw, dict):
            raise SkillsFetchError("skills index entry is not an object")
        name = raw.get("name")
        if not isinstance(name, str) or not SKILL_NAME_RE.fullmatch(name):
            raise SkillsFetchError(f"invalid skill name {name!r} in index")
        if name in names:
            raise SkillsFetchError(f"duplicate skill {name!r} in index")
        names.add(name)
        if v2:
            kind = raw.get("type")
            url = raw.get("url")
            digest = raw.get("digest")
            if kind not in ("skill-md", "archive"):
                raise SkillsFetchError(f"skill {name!r}: unsupported artifact type {kind!r}")
            if not isinstance(url, str) or not url:
                raise SkillsFetchError(f"skill {name!r}: missing artifact url")
            if not isinstance(digest, str) or not DIGEST_RE.fullmatch(digest):
                raise SkillsFetchError(f"skill {name!r}: missing or invalid sha256 digest")
            artifact = urllib.parse.urljoin(index_url, url)
            try:
                u = urllib.parse.urlsplit(artifact)
                _ = u.port
            except ValueError as ex:
                raise SkillsFetchError(f"skill {name!r}: invalid artifact URL {artifact!r}") from ex
            if u.username or u.password or u.scheme not in ("https", "http"):
                raise SkillsFetchError(f"skill {name!r}: unsupported artifact URL {artifact!r}")
            if u.scheme == "http" and urllib.parse.urlsplit(index_url).scheme != "http":
                raise SkillsFetchError(f"skill {name!r}: artifact URL must use https")
            entries.append(
                {"version": "0.2.0", "name": name, "type": kind, "url": artifact, "digest": digest}
            )
        else:
            files = raw.get("files")
            if (
                not isinstance(files, list)
                or not files
                or not all(isinstance(f, str) for f in files)
            ):
                raise SkillsFetchError(f"skill {name!r}: invalid files list")
            safe_files = []
            seen = set()
            for item in files:
                rel = _safe_rel_path(item)
                if rel is None:
                    raise SkillsFetchError(f"skill {name!r}: unsafe file path {item!r}")
                key = rel.casefold()
                if key in seen:
                    raise SkillsFetchError(f"skill {name!r}: duplicate file {item!r}")
                seen.add(key)
                safe_files.append(rel)
            entries.append({"version": "0.1.0", "name": name, "files": safe_files})
    if not entries:
        raise SkillsFetchError("skills index lists no skills")
    return v2, entries


def _select_entries(entries, skill: str):
    if skill:
        selected = [entry for entry in entries if entry["name"] == skill]
        if not selected:
            available = ", ".join(entry["name"] for entry in entries[:10])
            raise SkillsFetchError(
                f"skill {skill!r} is not listed in the index (available: {available})"
            )
        return selected
    return entries


class _Budget:
    """Cumulative download/file/extraction accounting shared by every skill artifact."""

    def __init__(self):
        self.downloaded_files = 0
        self.bytes = 0
        self.extract_budget = Budget.create(
            {
                "entry_count": MAX_FILES,
                "archive_entry_bytes": MAX_FILE_BYTES,
                "expanded_bytes": MAX_TOTAL_BYTES,
            }
        )

    @property
    def files(self) -> int:
        return self.downloaded_files + int(self.extract_budget.used.get("entry_count", 0))

    @property
    def extracted_bytes(self) -> int:
        return int(self.extract_budget.used.get("expanded_bytes", 0))

    def add_file(self):
        self.downloaded_files += 1
        self.check()

    def add_bytes(self, count: int):
        self.bytes += count
        if self.bytes > MAX_TOTAL_BYTES:
            raise SkillsFetchError(
                f"well-known skill exceeds the {MAX_TOTAL_BYTES}-byte download limit"
            )

    def check(self):
        if self.files > MAX_FILES:
            raise SkillsFetchError(f"well-known skill exceeds the {MAX_FILES}-file limit")
        if self.extracted_bytes > MAX_TOTAL_BYTES:
            raise SkillsFetchError(
                f"well-known skill exceeds the {MAX_TOTAL_BYTES}-byte extracted limit"
            )

    def remaining(self) -> int:
        return MAX_TOTAL_BYTES - self.bytes


def _archive_problem(res) -> str | None:
    if not isinstance(res, dict):
        return "invalid archive result"
    if res.get("format") is None:
        return "unsupported archive format"
    if res.get("encrypted"):
        return "encrypted archive"
    if res.get("truncated"):
        return "archive truncated by budget"
    if res.get("gaps"):
        return f"archive has {len(res['gaps'])} gap(s)"
    if res.get("unmaterialized"):
        return f"archive has {len(res['unmaterialized'])} unmaterialized member(s)"
    if int(res.get("extracted") or 0) == 0:
        return "archive has no extracted files"
    for nested in res.get("nested") or []:
        problem = _archive_problem(nested)
        if problem:
            return f"nested archive: {problem}"
    return None


def _validate_skill_tree(skill_dir: Path, name: str):
    """Reject content the scanner would skip or be unable to inspect."""
    manifest = skill_dir / "SKILL.md"
    if manifest.is_symlink() or not manifest.is_file():
        raise SkillsFetchError(f"skill {name!r}: SKILL.md missing")
    all_files = set()
    for dp, dns, fns in os.walk(skill_dir, followlinks=False):
        dp_path = Path(dp)
        for d in dns:
            p = dp_path / d
            if p.is_symlink():
                raise SkillsFetchError(
                    f"skill {name!r}: symlinked directory "
                    f"{p.relative_to(skill_dir).as_posix()} is not inspectable"
                )
        for fn in fns:
            p = dp_path / fn
            if p.is_symlink():
                raise SkillsFetchError(
                    f"skill {name!r}: symlink "
                    f"{p.relative_to(skill_dir).as_posix()} is not inspectable"
                )
            all_files.add(p)
    scanned = set(iter_files(skill_dir))
    hidden = sorted(p.relative_to(skill_dir).as_posix() for p in all_files - scanned)
    if hidden:
        raise SkillsFetchError(
            f"skill {name!r}: {len(hidden)} file(s) would be skipped by the scanner "
            f"(e.g. {hidden[0]})"
        )
    from .scanners import MEDIA_EXT

    for p in sorted(scanned):
        try:
            size = p.stat().st_size
        except OSError as ex:
            raise SkillsFetchError(f"skill {name!r}: unreadable file {p.name}: {ex}") from ex
        if size > MAX_FILE:
            raise SkillsFetchError(
                f"skill {name!r}: file {p.relative_to(skill_dir).as_posix()} exceeds the "
                f"{MAX_FILE}-byte scan limit"
            )
        ext = p.suffix.lower()
        if ext in BINARY_EXT or ext in MEDIA_EXT or ext in WEIGHT_EXT or ext in ARCHIVE_EXT:
            continue
        if read_text(p) is None:
            raise SkillsFetchError(
                f"skill {name!r}: supporting file {p.relative_to(skill_dir).as_posix()} "
                "is unreadable or too large"
            )
    if read_text(manifest) is None:
        raise SkillsFetchError(f"skill {name!r}: SKILL.md is unreadable or too large")


def _fetch_v1(transport, base: str, kind: str, entry, dest: Path, state: _Budget) -> int:
    name = entry["name"]
    skill_dir = dest / f"skill-{name}"
    skill_dir.mkdir(parents=True, exist_ok=True)
    skill_base = f"{base}/.well-known/{kind}/{urllib.parse.quote(name, safe='')}"
    listed = [item for item in entry["files"] if item.casefold() != "skill.md"]
    files = ["SKILL.md", *listed]
    written = 0
    for rel in files:
        key = rel.casefold()
        state.add_file()
        encoded = "/".join(urllib.parse.quote(seg, safe="") for seg in rel.split("/"))
        url = f"{skill_base}/{encoded}"
        cap = min(MAX_SKILL_MD_BYTES if key == "skill.md" else MAX_FILE_BYTES, state.remaining())
        if cap <= 0:
            raise SkillsFetchError("well-known skill exceeds the total byte limit")
        try:
            resp = _get(transport, url, max_bytes=cap)
        except TransportError as ex:
            raise SkillsFetchError(f"skill {name!r}: file {rel!r} failed: {ex}") from ex
        if not _same_origin(resp.url, base):
            raise SkillsFetchError(f"skill {name!r}: file {rel!r} redirected off the source origin")
        state.add_bytes(len(resp.body))
        out = skill_dir / Path(*rel.split("/"))
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_bytes(resp.body)
        written += 1
    _validate_skill_tree(skill_dir, name)
    return written


def _fetch_v2(transport, entry, dest: Path, state: _Budget, artifacts: list) -> int:
    name = entry["name"]
    skill_dir = dest / f"skill-{name}"
    skill_dir.mkdir(parents=True, exist_ok=True)
    cap = min(
        MAX_SKILL_MD_BYTES if entry["type"] == "skill-md" else MAX_TOTAL_BYTES,
        state.remaining(),
    )
    if cap <= 0:
        raise SkillsFetchError("well-known skill exceeds the total byte limit")
    try:
        resp = _get(transport, entry["url"], max_bytes=cap)
    except TransportError as ex:
        raise SkillsFetchError(f"skill {name!r}: artifact fetch failed: {ex}") from ex
    actual = "sha256:" + hashlib.sha256(resp.body).hexdigest()
    if actual != entry["digest"]:
        raise SkillsFetchError(
            f"skill {name!r}: artifact digest mismatch (expected {entry['digest']}, got {actual})"
        )
    state.add_bytes(len(resp.body))
    artifacts.append(
        {
            "name": name,
            "type": entry["type"],
            "url": entry["url"],
            "final_url": resp.url,
            "digest": actual,
        }
    )
    if entry["type"] == "skill-md":
        state.add_file()
        (skill_dir / "SKILL.md").write_bytes(resp.body)
        _validate_skill_tree(skill_dir, name)
        return 1
    tmp = Path(dest).parent / f".skills-{name}.download"
    try:
        tmp.write_bytes(resp.body)
        from .artifacts import extract_archive

        res = extract_archive(tmp, skill_dir, budget=state.extract_budget)
    finally:
        try:
            tmp.unlink()
        except OSError:
            pass
    problem = _archive_problem(res)
    if problem:
        raise SkillsFetchError(f"skill {name!r}: archive rejected ({problem})")
    state.check()
    _validate_skill_tree(skill_dir, name)
    return int(res.get("extracted") or 0)


def fetch_well_known(target: str, dest, *, transport=None, policy_ctx=None) -> tuple[str, dict]:
    """Fetch a well-known skills source into `dest`; returns (how, metadata)."""
    parsed = well_known_url(target)
    if parsed is None:
        raise SkillsFetchError(f"not a well-known skills URL: {target!r}")
    base, kind, skill = parsed
    base_u = urllib.parse.urlsplit(base)
    if base_u.hostname in SKILLS_SH_HOSTS and base_u.path.startswith("/p/"):
        raise SkillsFetchError(
            "skills.sh packs are not supported yet; scan the individual skill source"
        )
    transport = transport or _default_transport(policy_ctx)
    dest = Path(dest)
    dest.mkdir(parents=True, exist_ok=True)
    kinds = [kind] + [item for item in WELL_KNOWN_KINDS if item != kind]
    found = []
    for index_kind in kinds:
        url = f"{base}/.well-known/{index_kind}/index.json"
        try:
            resp = _get(transport, url, max_bytes=MAX_INDEX_BYTES, accept="application/json")
        except TransportError as ex:
            if ex.code == "http_error" and ex.status == 404:
                continue
            raise SkillsFetchError(f"skills index {url} failed: {ex}") from ex
        if not _same_origin(resp.url, base):
            raise SkillsFetchError(f"skills index {url} redirected off the source origin")
        try:
            doc = json.loads(resp.body.decode("utf-8"))
        except (UnicodeDecodeError, ValueError) as ex:
            raise SkillsFetchError(f"skills index {url} is not valid JSON: {ex}") from ex
        v2, entries = _normalize_index(doc, url)
        found.append((index_kind, url, v2, entries))
    if not found:
        raise SkillsFetchError(
            f"no well-known skills index at {base} "
            "(direct downloads are not scanned; download the skill and scan it directly)"
        )
    if len(found) > 1:
        keys = {json.dumps(entries, sort_keys=True) for _k, _u, _v, entries in found}
        if len(keys) > 1:
            raise SkillsFetchError(f"conflicting well-known skills indexes at {base}")
    index_kind, index_url, v2, entries = found[0]
    selected = _select_entries(entries, skill)
    state = _Budget()
    artifacts: list[dict] = []
    skill_names = []
    for entry in selected:
        skill_names.append(entry["name"])
        if v2:
            _fetch_v2(transport, entry, dest, state, artifacts)
        else:
            _fetch_v1(transport, base, index_kind, entry, dest, state)
    total_bytes = state.bytes + state.extracted_bytes
    how = (
        f"well-known skills ({base}, {index_kind} index v{'0.2.0' if v2 else '0.1.0'}: "
        f"{len(skill_names)} skill(s), {state.files} file(s), {total_bytes} bytes)"
    )
    meta = {
        "base": base,
        "index_url": index_url,
        "index_kind": index_kind,
        "schema": "0.2.0" if v2 else "0.1.0",
        "skills": skill_names,
        "files": state.files,
        "bytes": total_bytes,
        "artifacts": artifacts,
    }
    return how, meta

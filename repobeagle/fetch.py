import base64
import errno
import json
import os
import platform
import re
import shutil
import stat
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

# --- cross-module imports ---
from .core import (
    ARCHIVE_EXT,
    BINARY_EXT,
    IMAGE,
    VERSION,
    _atomic_write,
    iter_files,
)
from .modelmeta import (
    GGUF_MAX_BYTES,
    MODEL_CONFIG_FILES,
    WEIGHT_EXT,
    auto_map_paths,
    lfs_pointer,
    parse_header,
)

# --- revisions: a caller-supplied value must never be parsed by git as an option ---------------
REV_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/@^~+-]*$")


def check_rev(rev, flag):
    """Validate a branch/tag/commit before it reaches git (no leading `-`, no whitespace)."""
    if not isinstance(rev, str) or not REV_RE.match(rev):
        raise SystemExit(
            f"invalid {flag} {rev!r}: must start with a letter or digit and use only "
            f"A-Za-z0-9._/@^~+-"
        )
    return rev


# --- Safe archive extraction: scan archive targets without extracting on the host ---------------
ARCHIVE_MAX_ENTRIES = int(os.environ.get("BEAGLE_ARCHIVE_MAX_ENTRIES", "5000") or 5000)


ARCHIVE_MAX_ENTRY_BYTES = int(
    os.environ.get("BEAGLE_ARCHIVE_MAX_ENTRY_BYTES", str(64 * 1024 * 1024))
)


ARCHIVE_MAX_TOTAL_BYTES = int(
    os.environ.get("BEAGLE_ARCHIVE_MAX_TOTAL_BYTES", str(512 * 1024 * 1024))
)


TAR_EXTS = (".tar", ".tar.gz", ".tgz", ".tar.xz", ".tar.bz2")


SINGLE_COMPRESSION = {".gz": "gzip", ".xz": "xz", ".bz2": "bz2"}


def archive_kind(path):
    """'zip' | 'tar' | 'gzip' | 'xz' | 'bz2' | None via the shared artifact adapter registry."""
    from .artifacts import detect_format

    fmt = detect_format(path)
    return {
        "zip": "zip",
        "jar": "zip",
        "wheel": "zip",
        "keras": "zip",
        "tar": "tar",
        "crate": "tar",
        "npm-tarball": "tar",
        "gzip": "gzip",
        "xz": "xz",
        "bz2": "bz2",
    }.get(fmt or "")


def _safe_member_path(name):
    """A `..`-free relative Path for an archive member name, or None (absolute/traversal/empty)."""
    raw = str(name).replace("\\", "/")
    if not raw or raw.startswith("/") or re.match(r"^[A-Za-z]:/", raw):
        return None
    p = Path(raw)
    if not p.parts or any(part == ".." for part in p.parts):
        return None
    return p


def _copy_bounded(reader, out_path, limit):
    """Stream `reader` into out_path without exceeding `limit`; (written, complete)."""
    written = 0
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with open(out_path, "wb") as out:
        while True:
            chunk = reader.read(256 * 1024)
            if not chunk:
                return written, True
            if written + len(chunk) > limit:
                out.write(chunk[: limit - written])
                return limit, False
            out.write(chunk)
            written += len(chunk)


def safe_extract(archive, dest):
    """Extract an archive through the common adapter registry into a private destination.

    Keeps the legacy summary shape while sharing canonical path validation, conflict
    detection, nesting and budget accounting with the artifact adapters.
    """
    from .artifacts import archive_skill_summary, extract_archive
    from .budgets import Budget

    archive = Path(archive)
    dest = Path(dest)
    dest.mkdir(parents=True, exist_ok=True)
    budget = Budget.create(
        {
            "entry_count": int(ARCHIVE_MAX_ENTRIES),
            "archive_entry_bytes": int(ARCHIVE_MAX_ENTRY_BYTES),
            "expanded_bytes": int(ARCHIVE_MAX_TOTAL_BYTES),
        }
    )
    res = extract_archive(archive, dest, budget=budget)
    fmt = res.get("format")
    legacy_fmt = {
        "zip": "zip",
        "jar": "zip",
        "wheel": "zip",
        "keras": "zip",
        "tar": "tar",
        "crate": "tar",
        "npm-tarball": "tar",
        "gzip": "gzip",
        "xz": "xz",
        "bz2": "bz2",
    }.get(fmt or "")
    skills = archive_skill_summary(res)
    bad_codes = {
        "bad_zip",
        "bad_tar",
        "unreadable",
        "unsupported_archive",
        "unsupported_compression",
        "multi_volume_unsupported",
        "compressed_stream_error",
    }
    malformed = int(res.get("extracted") or 0) == 0 and any(
        str(g.get("code") or "") in bad_codes for g in (res.get("gaps") or [])
    )
    return {
        "archive": str(archive),
        "format": None if malformed else legacy_fmt,
        "encrypted": bool(skills["encrypted"]),
        "entries": int(res.get("entries") or 0),
        "extracted": int(res.get("extracted") or 0),
        "bytes": int(res.get("bytes") or 0),
        "truncated": bool(skills["truncated"]),
        "skipped_truncated": bool(skills["skipped_truncated"]),
        "skipped": skills["skipped"],
        "skill_dirs": skills["skill_dirs"],
    }


# ----------------------------------------------------------------------------
# Orchestration
# ----------------------------------------------------------------------------
CONTEXT_FILES = (
    "package.json",
    "package-lock.json",
    "pnpm-lock.yaml",
    "yarn.lock",
    "pyproject.toml",
    "setup.cfg",
    "requirements.txt",
    "poetry.lock",
    "Pipfile",
    "Cargo.toml",
    "Cargo.lock",
    "go.mod",
    "go.sum",
    "composer.json",
    "pubspec.yaml",
    "CNAME",
    ".repobeagleignore",
)


# --- Model headers: LFS weights stay undownloaded, their metadata prefix does not ----------------
MODEL_HEADER_MAX_FILES = int(
    os.environ.get("BEAGLE_MODEL_HEADER_MAX_FILES") or os.environ.get("BEAGLE_GGUF_MAX_FILES") or 8
)
# A split GGUF carries the chat template in its first shard; the remaining shards usually
# have a tiny header. Allow those small headers past the default cap, up to a hard bound.
MODEL_HEADER_SMALL_BYTES = 256 * 1024
MODEL_HEADER_HARD_MAX_FILES = 32


def _first_shard_key(p):
    """Sort key: first shard of a split (`*-00001-of-*`, `*-00001`) before the rest."""
    stem = p.name.rsplit(".", 1)[0]
    return 0 if re.search(r"(?:^|[-_.])0*1(?:[-_.]|$)", stem) else 1


def _modelscope_host(host):
    """True for modelscope.ai / modelscope.cn and their subdomains (cdn, lfs, ...)."""
    h = (host or "").strip().lower().rstrip(".")
    return h in ("modelscope.ai", "modelscope.cn") or h.endswith(
        (".modelscope.ai", ".modelscope.cn")
    )


def _lfs_base_url(target):
    """`https://host/owner/repo` for an http(s)/scp git URL, else ''."""
    t = (target or "").strip()
    if t.startswith("git@"):
        host, _, path = t[4:].partition(":")
        t = f"https://{host}/{path}"
    elif t.startswith("ssh://git@"):
        u = urllib.parse.urlsplit(t)
        t = urllib.parse.urlunsplit(("https", u.hostname or "", u.path, "", ""))
    if not t.startswith(("http://", "https://")):
        return ""
    u = urllib.parse.urlsplit(t)
    parts = [p for p in u.path.split("/") if p]
    # ModelScope serves the model page at /models/<owner>/<name>; the git remote is /<owner>/<name>.
    if _modelscope_host(u.hostname) and parts[:1] == ["models"]:
        parts = parts[1:]
    if len(parts) < 2:
        return ""
    repo = "/".join(
        parts[:3]
        if parts[0].lower() in ("datasets", "spaces", "studios") and len(parts) >= 3
        else parts[:2]
    )
    repo = repo.removesuffix(".git")
    return urllib.parse.urlunsplit((u.scheme, u.netloc, "/" + repo, "", ""))


def _lfs_token(host, scheme):
    """The token for a host, sent only over https and never to a lookalike suffix host."""
    if scheme != "https":
        return None
    h = (host or "").lower().rstrip(".")
    if h == "huggingface.co" or h.endswith(".huggingface.co"):
        return os.environ.get("HF_TOKEN") or os.environ.get("HUGGING_FACE_HUB_TOKEN")
    if _modelscope_host(h):
        return os.environ.get("MODELSCOPE_API_TOKEN")
    if h == "github.com" or h.endswith(".github.com"):
        return os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
    return None


def _git_auth(host, scheme):
    """(user, token) for an authenticated HTTPS clone of a model hub, or (None, None)."""
    token = _lfs_token(host, scheme)
    if not token:
        return None, None
    h = (host or "").lower().rstrip(".")
    if h == "huggingface.co" or h.endswith(".huggingface.co"):
        return "hf", token
    if _modelscope_host(h):
        # ModelScope documents https://oauth2:<token>@<host>/<owner>/<name>.git
        return "oauth2", token
    return None, None


def _lfs_download(base, oid, size, timeout=30):
    """(href, headers) for one LFS object from the Git LFS batch API."""
    parts = urllib.parse.urlsplit(base)
    if parts.scheme not in ("https", "http"):
        raise ValueError(f"LFS batch URL must be http(s): {base!r}")
    body = json.dumps(
        {"operation": "download", "transfers": ["basic"], "objects": [{"oid": oid, "size": size}]}
    ).encode()
    headers = {
        "Accept": "application/vnd.git-lfs+json",
        "Content-Type": "application/vnd.git-lfs+json",
        "User-Agent": f"repobeagle/{VERSION}",
    }
    token = _lfs_token(parts.hostname, parts.scheme)
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(base + ".git/info/lfs/objects/batch", data=body, headers=headers)
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        batch = json.loads(resp.read().decode("utf-8"))
    obj = (batch.get("objects") or [{}])[0]
    if obj.get("error"):
        raise ValueError(str(obj["error"].get("message") or obj["error"]))
    action = (obj.get("actions") or {}).get("download") or {}
    href = action.get("href")
    if not href:
        raise ValueError("LFS batch returned no download action")
    if urllib.parse.urlsplit(href).scheme not in ("https", "http"):
        raise ValueError(f"LFS download href must be http(s): {href!r}")
    return href, action.get("header") or {}


def _parse_content_range_local(value):
    if not value or not value.lower().startswith("bytes "):
        raise ValueError(f"unsupported Content-Range {value!r}")
    span, _, total_s = value[6:].strip().partition("/")
    start_s, _, end_s = span.partition("-")
    start, end = int(start_s), int(end_s)
    total = None if total_s in ("", "*") else int(total_s)
    if start < 0 or end < start or (total is not None and end >= total):
        raise ValueError(f"invalid Content-Range {value!r}")
    return start, end, total


_RANGE_CACHE: dict[tuple[str, int, int, str], bytes] = {}
_RANGE_CACHE_MAX = 64


def _lfs_range(href, headers, start, end, timeout=30, expected_total=None, validators=None):
    """Fetch a validated byte range. Returns (body, meta).

    A 206 must start at the requested start and not exceed the requested end, with a
    matching total when known. A 200 is accepted only for a prefix from zero (bounded);
    it is never appended as a suffix. ETag/Last-Modified changes are rejected.
    """
    if urllib.parse.urlsplit(href).scheme not in ("https", "http"):
        raise ValueError(f"LFS download href must be http(s): {href!r}")
    if start < 0 or end < start:
        raise ValueError(f"invalid byte range {start}-{end}")
    h = dict(headers or {})
    h.setdefault("User-Agent", f"repobeagle/{VERSION}")
    h["Range"] = f"bytes={start}-{end}"
    want = end - start + 1
    req = urllib.request.Request(href, headers=h)
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        status = int(getattr(resp, "status", None) or getattr(resp, "code", 200) or 200)
        rh = getattr(resp, "headers", None)
        hdrs = (
            {str(k): str(v) for k, v in rh.items()}
            if rh is not None and hasattr(rh, "items")
            else {}
        )
        # Read at most the bounded requested span (+1 to detect an over-long response).
        body = resp.read(want + 1) if status == 206 or start == 0 else resp.read(0)
    if status == 206:
        cr = _parse_content_range_local(
            next((v for k, v in hdrs.items() if k.lower() == "content-range"), "")
        )
        cr_start, cr_end, cr_total = cr
        if cr_start != start or cr_end > end:
            raise ValueError(f"range mismatch: requested {start}-{end}, got {cr_start}-{cr_end}")
        if expected_total is not None and cr_total is not None and cr_total != expected_total:
            raise ValueError(f"object total changed: {expected_total} -> {cr_total}")
        if len(body) != cr_end - cr_start + 1:
            raise ValueError(f"short read: got {len(body)} bytes for {cr_end - cr_start + 1}")
        meta = {
            "status": 206,
            "start": cr_start,
            "end": cr_end,
            "total": cr_total,
            "etag": next((v for k, v in hdrs.items() if k.lower() == "etag"), None),
            "last_modified": next(
                (v for k, v in hdrs.items() if k.lower() == "last-modified"), None
            ),
            "range_ignored": False,
        }
    elif status == 200:
        if start != 0:
            raise ValueError("server ignored a non-zero range; refusing to append as suffix")
        if len(body) > want:
            body = body[:want]  # bounded prefix from zero; never appended as a suffix
        meta = {
            "status": 200,
            "start": 0,
            "end": max(0, len(body) - 1),
            "total": len(body) if len(body) >= want else None,
            "etag": next((v for k, v in hdrs.items() if k.lower() == "etag"), None),
            "last_modified": next(
                (v for k, v in hdrs.items() if k.lower() == "last-modified"), None
            ),
            "range_ignored": True,
        }
    else:
        raise ValueError(f"unexpected HTTP status {status} for range request")
    if validators:
        for key, hdr in (("etag", "etag"), ("last_modified", "last-modified")):
            if validators.get(key) and meta.get(key) and validators[key] != meta[key]:
                raise ValueError(f"object changed during ranged read ({hdr})")
    return body, meta


def _lfs_prefix(href, headers, n, timeout=30):
    """Bounded prefix from zero (kept for existing callers/tests)."""
    if n <= 0:
        return b""
    body, _ = _lfs_range(href, headers, 0, n - 1, timeout=timeout)
    return body


# Identities of sparse files whose payload is a remote placeholder. The payload
# scanner consults this explicit provenance before falling back to extent maps.
# Keyed by (dev, ino, size, mtime_ns, ctime_ns) and mirrored in a user xattr so
# the marker survives a separate scan process and goes stale on in-place writes.
_HEADER_ONLY: dict[tuple[int, int, int, int, int], None] = {}
_HEADER_ONLY_MAX = 4096
_XATTR = b"user.repobeagle.header_only"


def _header_only_sidecar(p):
    return Path(p).with_name(Path(p).name + ".repobeagle-header-only")


def _write_sidecar(p, marker):
    sidecar = _header_only_sidecar(p)
    nofollow = getattr(os, "O_NOFOLLOW", 0)
    try:
        existing = os.lstat(sidecar)
    except FileNotFoundError:
        pass
    except OSError:
        return False
    else:
        if not stat.S_ISREG(existing.st_mode):
            return False
    data = marker.encode()[:128]
    tmp = sidecar.with_name(f".{sidecar.name}.{os.getpid()}.{os.urandom(4).hex()}.tmp")
    fd = None
    wrote = False
    try:
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | nofollow, 0o600)
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            return False
        written = os.write(fd, data)
        if written != len(data):
            return False
        os.fsync(fd)
        os.close(fd)
        fd = None
        os.replace(tmp, sidecar)
        wrote = True
    except OSError:
        wrote = False
    finally:
        if fd is not None:
            try:
                os.close(fd)
            except OSError:
                wrote = False
        try:
            os.unlink(tmp)
        except OSError:
            pass
    return wrote


def _read_sidecar(p):
    sidecar = _header_only_sidecar(p)
    nofollow = getattr(os, "O_NOFOLLOW", 0)
    if not nofollow:
        try:
            if not stat.S_ISREG(os.lstat(sidecar).st_mode):
                return None
        except OSError:
            return None
    fd = None
    try:
        fd = os.open(sidecar, os.O_RDONLY | nofollow | getattr(os, "O_NONBLOCK", 0))
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size > 128:
            return None
        data = os.read(fd, 129)
        if len(data) > 128:
            return None
        return data.decode("utf-8").strip()
    except (OSError, UnicodeDecodeError):
        return None
    finally:
        if fd is not None:
            try:
                os.close(fd)
            except OSError:
                pass


def _establish_provenance(marker_path, xattr_path, st):
    marker = f"{st.st_size}:{st.st_mtime_ns}"
    xattr_ok = False
    if hasattr(os, "setxattr"):
        try:
            os.setxattr(xattr_path, _XATTR, marker.encode())
            xattr_ok = True
        except (OSError, AttributeError):
            pass
    sidecar_ok = _write_sidecar(marker_path, marker)
    try:
        st = os.stat(xattr_path)
    except OSError:
        pass
    key = (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns)
    _HEADER_ONLY[key] = None
    while len(_HEADER_ONLY) > _HEADER_ONLY_MAX:
        _HEADER_ONLY.pop(next(iter(_HEADER_ONLY)))
    return (xattr_ok or sidecar_ok), sidecar_ok


def _mark_header_only(p, st):
    durable, _sidecar = _establish_provenance(p, p, st)
    return durable


def is_header_only(path, identity):
    """True when fetch materialized only the header of this file."""
    try:
        key = tuple(int(x) for x in identity[:5])
    except (TypeError, ValueError, IndexError):
        return False
    if len(key) != 5:
        return False
    if key in _HEADER_ONLY:
        return True
    expected = f"{key[2]}:{key[3]}"
    if hasattr(os, "getxattr"):
        try:
            if os.getxattr(path, _XATTR) == expected.encode():
                return True
        except (OSError, AttributeError):
            pass
    return _read_sidecar(path) == expected


def _sparse_size(p, size):
    """Give a materialized header prefix its declared length without writing the payload.

    Expansion and provenance are prepared on a temporary sibling; the original
    header-only file is replaced only after durable provenance exists. If any
    step fails, the original file remains intact and the temporary is removed.
    """
    p = Path(p)
    tmp = p.with_name(f".{p.name}.{os.getpid()}.{os.urandom(4).hex()}.repobeagle-expand")
    fd = None
    created = False
    sidecar_ok = False
    try:
        before = p.stat().st_size
        if before >= size:
            return
        with open(p, "rb") as src:
            header = src.read(before)
        fd = os.open(
            tmp,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0),
            0o600,
        )
        created = True
        pos = 0
        while pos < len(header):
            written = os.write(fd, header[pos:])
            if written <= 0:
                raise OSError(errno.EIO, "short header write")
            pos += written
        os.ftruncate(fd, size)
        os.fsync(fd)
        tmp_st = os.fstat(fd)
        os.close(fd)
        fd = None
        durable, sidecar_ok = _establish_provenance(p, tmp, tmp_st)
        if not durable:
            raise OSError(errno.EIO, "placeholder provenance unavailable")
        try:
            os.replace(tmp, p)
            created = False
        except OSError:
            if sidecar_ok:
                try:
                    os.unlink(_header_only_sidecar(p))
                except OSError:
                    pass
            raise
    except OSError:
        if fd is not None:
            try:
                os.close(fd)
            except OSError:
                pass
        if created:
            try:
                os.unlink(tmp)
            except OSError:
                pass
        raise


def _record_lfs_pointers(dest, work):
    """Record weight files that are still Git LFS pointers before header materialization.

    Header fetching replaces weight pointers with partial content (GGUF prefix, sparse
    safetensors), so the per-file check in the scanner can no longer tell the full file
    was never downloaded. Paths are recorded for the CLI to flag when inside a skill.
    """
    from .modelmeta import WEIGHT_EXT, lfs_pointer

    out = []
    dest = Path(dest)
    for dp, dns, fns in os.walk(dest, followlinks=False):
        dns[:] = [d for d in dns if d != ".git"]
        for fn in fns:
            p = Path(dp) / fn
            if p.suffix.lower() not in WEIGHT_EXT:
                continue
            try:
                with open(p, "rb") as fh:
                    head = fh.read(1024)
            except OSError:
                continue
            if lfs_pointer(head):
                out.append(p.relative_to(dest).as_posix())
    (Path(work) / "lfs.json").write_text(json.dumps(sorted(out)))


def materialize_model_headers(root, target):
    """Replace model-weight LFS pointers with their metadata prefix (HTTP range, weights stay remote).

    A GGUF's `tokenizer.chat_template` is metadata near the start but can sit tens of MiB in
    after the tokenizer arrays. Safetensors headers are a length-prefixed JSON map. Fetching
    a bounded prefix lets the static check read them without downloading a multi-GB model.
    Other weight containers get a smaller sample for format identification. Failures leave
    the pointer in place, and the check reports the metadata as uninspected instead of guessing.
    """
    if os.environ.get(
        "BEAGLE_MODEL_HEADERS", os.environ.get("BEAGLE_GGUF_HEADERS", "1")
    ).lower() in ("0", "false", "no", "off"):
        return 0
    base = _lfs_base_url(target)
    if not base:
        return 0
    done = 0
    small_streak = True
    files = sorted(
        (x for x in iter_files(root) if x.suffix.lower() in WEIGHT_EXT),
        key=lambda p: (_first_shard_key(p), str(p)),
    )
    for p in files:
        if done >= MODEL_HEADER_MAX_FILES and (
            not small_streak or done >= MODEL_HEADER_HARD_MAX_FILES
        ):
            break
        try:
            with open(p, "rb") as fh:
                pointer = lfs_pointer(fh.read(512))
        except OSError:
            continue
        if not pointer:
            continue
        oid, size = pointer
        if size <= 0:
            continue
        try:
            href, headers = _lfs_download(base, oid, size)
        except Exception:
            continue
        limit = max(1, min(size, GGUF_MAX_BYTES))
        suffix = p.suffix.lower()
        validators: dict[str, str] = {}
        # Only a successfully read small header can extend the normal file cap.
        small_streak = False
        try:
            if suffix == ".safetensors":
                # Read the 8-byte length first, then only the missing header bytes.
                first, meta = _lfs_range(href, headers, 0, min(7, limit - 1), expected_total=size)
                validators = {k: meta.get(k) for k in ("etag", "last_modified") if meta.get(k)}
                buf = bytearray(first)
                n = int.from_bytes(bytes(buf[:8]), "little") if len(buf) >= 8 else 0
                want = min(8 + n, limit) if n else min(16, limit)
                if len(buf) < want:
                    if meta.get("range_ignored") and len(buf) < want:
                        # Server ignored ranges and supplied only a bounded prefix; cannot
                        # append a second response from zero as a suffix.
                        _atomic_write(p, bytes(buf))
                        _sparse_size(p, size)
                        done += 1
                        continue
                    more, _ = _lfs_range(
                        href,
                        headers,
                        len(buf),
                        want - 1,
                        expected_total=size,
                        validators=validators,
                    )
                    buf.extend(more)
                _atomic_write(p, bytes(buf[:want]))
                _sparse_size(p, size)
                done += 1
                small_streak = want <= MODEL_HEADER_SMALL_BYTES
                continue
            if suffix != ".gguf":
                want = min(1 << 20, limit)
                buf, _ = _lfs_range(href, headers, 0, want - 1, expected_total=size)
                _atomic_write(p, buf[:want])
                done += 1
                small_streak = want <= MODEL_HEADER_SMALL_BYTES
                continue
        except Exception:
            continue
        # GGUF: disjoint growth steps 1/4/16/32 MiB; never re-fetch bytes already held.
        buf = bytearray()
        try:
            for target in (1 << 20, 4 << 20, 16 << 20, 32 << 20):
                target = min(target, limit)
                if len(buf) >= target:
                    break
                if len(buf) == 0:
                    body, meta = _lfs_range(href, headers, 0, target - 1, expected_total=size)
                    buf.extend(body)
                    validators = {k: meta.get(k) for k in ("etag", "last_modified") if meta.get(k)}
                    if meta.get("range_ignored"):
                        # One bounded prefix from zero; stop if it did not complete.
                        _, consumed, complete, error = parse_header(bytes(buf), GGUF_MAX_BYTES)
                        if complete or error or len(buf) < target:
                            _atomic_write(p, bytes(buf[:consumed]) if complete else bytes(buf))
                            small_streak = complete and consumed <= MODEL_HEADER_SMALL_BYTES
                            done += 1
                            break
                        continue
                else:
                    start = len(buf)
                    body, meta = _lfs_range(
                        href,
                        headers,
                        start,
                        target - 1,
                        expected_total=size,
                        validators=validators,
                    )
                    buf.extend(body)
                _, consumed, complete, error = parse_header(bytes(buf), GGUF_MAX_BYTES)
                if complete or error:
                    _atomic_write(p, bytes(buf[:consumed]) if complete else bytes(buf))
                    small_streak = complete and consumed <= MODEL_HEADER_SMALL_BYTES
                    done += 1
                    break
                if target >= limit:
                    _atomic_write(p, bytes(buf))
                    done += 1
                    break
            else:
                _atomic_write(p, bytes(buf))
                done += 1
        except Exception:
            if buf:
                _atomic_write(p, bytes(buf))
                done += 1
            continue
    return done


def fetch_repo(target, work, ref=None, since=None, *, policy_ctx=None, transport=None):
    from .targets import TargetError, resolve_scan_target

    try:
        target = resolve_scan_target(str(target)).value
    except TargetError as ex:
        raise SystemExit(str(ex))
    dest = Path(work) / "src"
    from .skills_wellknown import SkillsFetchError, fetch_well_known, is_well_known_url

    if is_well_known_url(target):
        for flag, value in (("--ref", ref), ("--since", since)):
            if value:
                raise SystemExit(
                    f"{flag} {value!r} needs a git URL; a well-known skill source is fetched as-is"
                )
        try:
            how, skills_meta = fetch_well_known(
                target, dest, policy_ctx=policy_ctx, transport=transport
            )
        except SkillsFetchError as ex:
            raise SystemExit(str(ex))
        (Path(work) / "skills-source.json").write_text(
            json.dumps(skills_meta, indent=2, sort_keys=True), encoding="utf-8"
        )
        return dest, how, None
    if (
        target.startswith(("http://", "https://"))
        and "/.well-known/" in urllib.parse.urlsplit(target).path
    ):
        raise SystemExit(
            "unsupported well-known skills URL: use https://<host>/.well-known/agent-skills/<skill>"
        )
    if os.path.isfile(target):
        for flag, value in (("--ref", ref), ("--since", since)):
            if value:
                raise SystemExit(
                    f"{flag} {value!r} needs a git URL; an archive target is scanned as-is"
                )
        if not str(target).lower().endswith(ARCHIVE_EXT):
            raise SystemExit(f"refusing target {target!r}: not a directory, archive or git URL")
        summary = safe_extract(target, dest)
        uninspectable = summary["format"] is None or summary["encrypted"]
        if uninspectable:  # keep the existing findings for what cannot be expanded
            dest.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(target, dest / Path(target).name)
            summary["note"] = (
                "encrypted zip: contents not inspected"
                if summary["encrypted"]
                else f"{summary['format'] or 'unsupported'} archive: contents not inspected"
            )
        summary["archive"] = Path(target).name
        (Path(work) / "archive.json").write_text(json.dumps(summary), encoding="utf-8")
        return (
            dest,
            f"archive ({summary['format'] or 'uninspectable'}, extracted under limits)",
            None,
        )
    if os.path.isdir(target):
        for flag, value in (("--ref", ref), ("--since", since)):
            if value:
                raise SystemExit(
                    f"{flag} {value!r} needs a git URL; a local directory is copied as-is"
                )
        shutil.copytree(target, dest, symlinks=True, ignore=shutil.ignore_patterns(".git"))
        return dest, "local path (copied)", None
    if not re.match(r"^(https?://|git@|ssh://|file://)", target):
        raise SystemExit(
            f"refusing target {target!r}: use an https/ssh/file git URL or an existing local directory"
        )
    ref = check_rev(ref, "--ref") if ref else None
    since = check_rev(since, "--since") if since else None
    env = dict(
        os.environ,
        GIT_TERMINAL_PROMPT="0",
        GIT_LFS_SKIP_SMUDGE="1",
        GIT_ALLOW_PROTOCOL="https:http:ssh:file",
        GIT_CONFIG_NOSYSTEM="1",
        GIT_ASKPASS="/bin/false",
        SSH_ASKPASS="/bin/false",
    )
    G = [
        "git",
        "-c",
        "core.hooksPath=/dev/null",
        "-c",
        "core.symlinks=false",
        "-c",
        "core.fsmonitor=false",
        "-c",
        "protocol.file.allow=never",
        "-c",
        "credential.helper=",
    ]
    scheme = urllib.parse.urlsplit(target).scheme
    host = (urllib.parse.urlsplit(target).hostname or "").lower()
    # The clone disables credential helpers: a gated/private model repo only authenticates through
    # this Basic header (HF reads `<user>:<token>`, and any non-empty user works; ModelScope
    # documents the `oauth2:<token>` user). It rides in the environment, not argv, so `ps` cannot
    # read it. GitHub git endpoints use the same shape but its token keeps flowing only to the
    # LFS batch API.
    user, token = _git_auth(host, scheme)
    if token:
        basic = base64.b64encode(f"{user}:{token}".encode()).decode()
        env.update(
            {
                "GIT_CONFIG_COUNT": "1",
                "GIT_CONFIG_KEY_0": "http.extraHeader",
                "GIT_CONFIG_VALUE_0": f"Authorization: Basic {basic}",
            }
        )
    tmo = int(os.environ.get("BEAGLE_CLONE_TIMEOUT", "1800"))

    def git_bytes(args, cwd=None, extra_env=None):
        """Run git and return raw bytes (no text newline translation, for -z name output)."""
        run_env = {**env, **extra_env} if extra_env else env
        try:
            r = subprocess.run(G + args, env=run_env, cwd=cwd, capture_output=True, timeout=tmo)
        except subprocess.TimeoutExpired:
            raise SystemExit("git timed out (set BEAGLE_CLONE_TIMEOUT to raise the limit)")
        if r.returncode != 0:
            err = r.stderr.decode("utf-8", "replace").strip()
            if re.search(
                r"(could not read username|authentication failed|repository not found|terminal prompts disabled)",
                err,
                re.IGNORECASE,
            ):
                err += (
                    " (the repository may be private, gated, disabled or renamed; set HF_TOKEN / "
                    "MODELSCOPE_API_TOKEN / GITHUB_TOKEN for an authenticated fetch, or check the URL)"
                )
            raise SystemExit("git failed: " + err[-500:])
        return r.stdout

    def git(args, cwd=None, extra_env=None):
        return os.fsdecode(git_bytes(args, cwd=cwd, extra_env=extra_env))

    # huggingface.co does not reliably serve promisor (partial-clone) lazy fetches; its trees
    # are small (weights stay LFS pointers), so clone without the blob filter there.
    partial = (
        []
        if host == "huggingface.co" or host.endswith(".huggingface.co")
        else ["--filter=blob:none"]
    )

    def resolve(rev):
        git(
            [
                "fetch",
                "--depth",
                "1",
                *partial,
                "--no-tags",
                "--end-of-options",
                "origin",
                rev,
            ],
            cwd=dest,
        )
        return git(["rev-parse", "--verify", "FETCH_HEAD^{commit}"], cwd=dest).strip()

    # 1) blobless shallow clone: commits + trees only, no file contents yet
    git(
        [
            "clone",
            "--depth",
            "1",
            *partial,
            "--no-checkout",
            "--no-recurse-submodules",
            "--single-branch",
            "--no-tags",
            "--",
            target,
            str(dest),
        ]
    )
    tip = git(["rev-parse", "HEAD"], cwd=dest).strip()
    if ref:
        # 2a) pin an exact branch/tag/commit: fetch just that object, then work from it
        tip = resolve(ref)
    base = resolve(since) if since else None
    # 3) list files from the tree (no blobs downloaded); archives/binaries are recorded but never fetched
    tree_raw = os.fsdecode(git_bytes(["ls-tree", "-r", "-z", tip], cwd=dest))
    names = []
    symlinks = []
    gitlinks = []
    for entry in tree_raw.split("\0"):
        if not entry:
            continue
        meta_part, _, path = entry.partition("\t")
        fields = meta_part.split()
        if len(fields) < 2 or not path:
            continue
        names.append(path)
        if fields[0] == "120000":
            symlinks.append(path)
        elif fields[0] == "160000":
            gitlinks.append(path)
    present = set(names)
    binary = lambda n: n.lower().endswith(ARCHIVE_EXT) or Path(n).suffix.lower() in BINARY_EXT
    skipped = [n for n in names if binary(n)]
    skipped_set = set(skipped)
    symlink_set = set(symlinks)
    gitlink_set = set(gitlinks)
    # Skill roots from the tree listing (a sparse checkout may omit their SKILL.md).
    skill_dirs = set()
    for n in names:
        parts = n.split("/")
        if parts and parts[-1] in ("SKILL.md", "skill.md"):
            skill_dirs.add("/".join(parts[:-1]))
    if base:
        # 4a) changed-files scope: materialize only what the diff touched, plus root manifests for context.
        # Renames are followed to their new path and counted; deletions have no content but are recorded.
        tokens = [
            t
            for t in os.fsdecode(
                git_bytes(
                    ["diff", "--name-status", "-z", "--diff-filter=AMRDT", base, tip], cwd=dest
                )
            ).split("\x00")
            if t
        ]
        changed, renamed, deleted = [], 0, 0
        i = 0
        while i < len(tokens):
            code = tokens[i]
            i += 1
            if code[:1] in ("R", "C"):
                if i + 1 >= len(tokens):
                    break
                new = tokens[i + 1]
                i += 2
                renamed += 1
                if new in present:
                    changed.append(new)
            elif code[:1] in ("A", "M", "T"):
                if i >= len(tokens):
                    break
                path = tokens[i]
                i += 1
                if path in present:
                    changed.append(path)
            elif code[:1] == "D":
                deleted += 1
                i += 1
        changed = list(dict.fromkeys(changed))

        def auto_map_modules():
            """Repo-root Python files a changed config's auto_map imports (changed-scope checkout)."""
            out: list[str] = []
            for rel in changed:
                if Path(rel).name.lower() not in MODEL_CONFIG_FILES:
                    continue
                try:
                    data = json.loads(git(["show", f"{tip}:{rel}"], cwd=dest))
                except (ValueError, OSError, SystemExit):
                    continue
                base = Path(rel).parent
                for _target, paths in auto_map_paths(data):
                    for path in paths:
                        local = (base / path).as_posix()
                        if local in present and local not in out:
                            out.append(local)
                if len(out) >= 64:
                    return out[:64]
            return out

        auto_map_files = auto_map_modules()
        skill_roots = [n for n in names if Path(n).name in ("SKILL.md", "skill.md")]
        keep = [
            p
            for p in dict.fromkeys(
                changed + [c for c in CONTEXT_FILES if c in present] + auto_map_files + skill_roots
            )
            if not binary(p)
        ]
        for i in range(0, len(keep), 100):
            git(
                ["checkout", "-q", tip, "--"] + keep[i : i + 100],
                cwd=dest,
                extra_env={"GIT_LITERAL_PATHSPECS": "1"},
            )
        missing_since = [n for n in keep if not (dest / n).exists() and not (dest / n).is_symlink()]
        (Path(work) / "unmaterialized.json").write_text(json.dumps(missing_since))
        _record_lfs_pointers(dest, work)
        headers = materialize_model_headers(dest, target)
        (Path(work) / "scope.json").write_text(
            json.dumps(
                {
                    "scope": "changed",
                    "since": since,
                    "changed_files": len(changed),
                    "renamed_files": renamed,
                    "deleted_files": deleted,
                    "listed_files": len(names),
                    "checked_out": len(keep),
                    "auto_map_files": len(auto_map_files),
                }
            )
        )
        how = (
            f"git clone --depth 1 --filter=blob:none @ {ref or 'HEAD'} + diff since {since} "
            f"({len(changed)} changed files, {renamed} renamed, {deleted} deleted, "
            f"{len(skipped)} archives/binaries listed, not downloaded)"
        )
        if headers:
            how += f" + {headers} model header(s) fetched"
        shutil.rmtree(dest / ".git", ignore_errors=True)
        (Path(work) / "skipped.json").write_text(json.dumps(skipped))
        (Path(work) / "symlinks.json").write_text(json.dumps(symlinks))
        (Path(work) / "gitlinks.json").write_text(json.dumps(gitlinks))
        (Path(work) / "skill_dirs.json").write_text(json.dumps(sorted(skill_dirs)))
        return dest, how, tip
    # 4b) full scope: sparse checkout that excludes archives/binaries -> only text/source blobs are downloaded
    pats = ["/*"] + [f"!*{e}" for e in ARCHIVE_EXT] + [f"!*{e}" for e in BINARY_EXT]
    git(["sparse-checkout", "set", "--no-cone"] + pats, cwd=dest)
    git(["checkout", "-q", tip], cwd=dest)
    commit = git(["rev-parse", "HEAD"], cwd=dest).strip()

    # Sparse patterns `!*.bin` also exclude DIRECTORIES whose name ends in a binary/archive
    # extension, which drops every non-binary file under them (e.g. skills/x/helpers.bin/run.js).
    # Restore any such file that lives under a skill tree from the object store.
    def _in_skill_path(n):
        if "" in skill_dirs or "." in skill_dirs:
            return True
        cur = n
        while True:
            if cur in skill_dirs:
                return True
            i = cur.rfind("/")
            if i < 0:
                return False
            cur = cur[:i]

    missing_skill = []
    if skill_dirs:
        restored = 0
        budget_left = 50 * 1024 * 1024
        restore_deadline = time.monotonic() + 60
        for n in names:
            if n in skipped_set or n in gitlink_set or n in symlink_set:
                continue
            if not _in_skill_path(n):
                continue
            out_path = dest / n
            if out_path.exists() or out_path.is_symlink():
                continue
            if restored >= 1000 or budget_left <= 0 or time.monotonic() > restore_deadline:
                missing_skill.append(n)
                continue
            try:
                r = subprocess.run(
                    G + ["show", f"{tip}:{n}"],
                    env={**env, "GIT_LITERAL_PATHSPECS": "1"},
                    cwd=dest,
                    capture_output=True,
                    timeout=max(1, min(60, restore_deadline - time.monotonic())),
                )
            except (OSError, subprocess.SubprocessError):
                missing_skill.append(n)
                continue
            if r.returncode != 0:
                missing_skill.append(n)
                continue
            data = r.stdout
            budget_left -= len(data)
            try:
                out_path.parent.mkdir(parents=True, exist_ok=True)
                out_path.write_bytes(data)
                restored += 1
            except OSError:
                missing_skill.append(n)
    (Path(work) / "unmaterialized.json").write_text(json.dumps(missing_skill))
    _record_lfs_pointers(dest, work)
    headers = materialize_model_headers(dest, target)
    shutil.rmtree(dest / ".git", ignore_errors=True)
    (Path(work) / "skipped.json").write_text(json.dumps(skipped))
    (Path(work) / "symlinks.json").write_text(json.dumps(symlinks))
    (Path(work) / "gitlinks.json").write_text(json.dumps(gitlinks))
    (Path(work) / "skill_dirs.json").write_text(json.dumps(sorted(skill_dirs)))
    how = f"git clone --depth 1 --filter=blob:none{f' @ {ref}' if ref else ''} + sparse checkout ({len(skipped)} archives/binaries listed, not downloaded)"
    if headers:
        how += f" + {headers} model header(s) fetched"
    return dest, how, commit


def docker_available():
    """True when the docker CLI can reach a daemon; no image required (pull/update paths)."""
    if not shutil.which("docker"):
        return False
    try:
        return subprocess.run(["docker", "info"], capture_output=True, timeout=30).returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def docker_ok():
    """True when the pinned scanner image is available to run (implies a reachable daemon)."""
    if not shutil.which("docker"):
        return False
    try:
        return (
            subprocess.run(
                ["docker", "image", "inspect", IMAGE], capture_output=True, timeout=30
            ).returncode
            == 0
        )
    except (OSError, subprocess.SubprocessError):
        return False


def run_in_docker(src, out, jobs=1, fast=False, secrets=False):
    uid = os.getuid() if os.getuid() != 0 else 65534
    gid = os.getgid() if os.getuid() != 0 else 65534
    os.chmod(out, 0o777)
    cmd = [
        "docker",
        "run",
        "--rm",
        "--network",
        "none",
        "--read-only",
        "--tmpfs",
        "/tmp:rw,exec,size=1g",
        "--user",
        f"{uid}:{gid}",
        "--cap-drop",
        "ALL",
        "--security-opt",
        "no-new-privileges",
        "--pids-limit",
        "512",
        "--memory",
        os.environ.get("BEAGLE_MEMORY", "6g"),
        "-e",
        "HOME=/tmp",
        "-e",
        f"BEAGLE_JOBS={jobs}",
    ]
    if fast:
        cmd += ["-e", "BEAGLE_FAST=1"]
    if secrets:
        cmd += ["-e", "BEAGLE_SECRETS=1"]
    if os.environ.get("BEAGLE_TRUSTED_SCANNER_CONFIG", "").lower() in ("1", "true", "yes"):
        cmd += ["-e", "BEAGLE_TRUSTED_SCANNER_CONFIG=1"]
    cmd += ["-v", f"{src}:/src:ro", "-v", f"{out}:/out:rw", IMAGE, "/src", "/out"]
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=3600)
    try:
        return json.loads((Path(out) / "inner.json").read_text())
    except Exception:
        raise SystemExit("container scan failed: " + (r.stderr or r.stdout)[-600:])


# ----------------------------------------------------------------------------
# Verify a published badge report: repobeagle verify <github-repo>
# ----------------------------------------------------------------------------
VERIFY_IDENTITY = (
    r"^https://github\.com/javierbits/repobeagle/\.github/workflows/(scan|service|index)\.yml"
    r"@refs/(heads/main|tags/v[0-9]+\.[0-9]+\.[0-9]+)$"
)


VERIFY_ISSUER = "https://token.actions.githubusercontent.com"


GITHUB_REPO_RE = re.compile(
    r"^(?:https?://|git@|ssh://git@)github\.com[/:]([^/]+)/([^/#?]+?)(?:\.git)?/?$"
)


def _fetch(url, dest):
    req = urllib.request.Request(url, headers={"User-Agent": "repobeagle"})
    with urllib.request.urlopen(req, timeout=30) as resp, open(dest, "wb") as fh:
        fh.write(resp.read())


def _fetch_badge_file(slug, branch, name, dest):
    """Fetch a badge-branch file via the GitHub contents API: no CDN cache, so no
    stale/negative-cached copies right after a push. Falls back to raw on 403 (rate limit)."""
    api = f"https://api.github.com/repos/{slug}/contents/{name}?ref={branch}"
    req = urllib.request.Request(
        api, headers={"User-Agent": "repobeagle", "Accept": "application/vnd.github.raw"}
    )
    try:
        with urllib.request.urlopen(req, timeout=30) as resp, open(dest, "wb") as fh:
            fh.write(resp.read())
        return
    except urllib.error.HTTPError as ex:
        if ex.code != 403:
            raise
    _fetch(f"https://raw.githubusercontent.com/{slug}/{branch}/{name}", dest)


COSIGN_FALLBACK = "3.1.3"  # pinned if the GitHub latest API is unreachable; any v3 works


def _cosign_arch():
    return {"aarch64": "arm64", "arm64": "arm64", "x86_64": "amd64", "amd64": "amd64"}.get(
        platform.machine().lower()
    )


def _ensure_cosign(install=True):
    """Returns a cosign executable path; installs to ~/.local/bin on first use unless install=False."""
    p = shutil.which("cosign")
    if p:
        return p
    dest = os.path.expanduser("~/.local/bin/cosign")
    if os.path.isfile(dest) and os.access(dest, os.X_OK):
        return dest
    if not install:
        return None
    arch = _cosign_arch()
    if not arch:
        return None
    v = os.environ.get("BEAGLE_COSIGN_VERSION", COSIGN_FALLBACK)
    url = f"https://github.com/sigstore/cosign/releases/download/v{v}/cosign-linux-{arch}"
    print(f"verify: installing cosign {v} ({arch}) to {dest}", file=sys.stderr)
    try:
        os.makedirs(os.path.dirname(dest), exist_ok=True)
        req = urllib.request.Request(url, headers={"User-Agent": "repobeagle"})
        with urllib.request.urlopen(req, timeout=600) as resp, open(dest + ".part", "wb") as fh:
            shutil.copyfileobj(resp, fh)
        os.chmod(dest + ".part", 0o755)
        os.replace(dest + ".part", dest)  # atomic: never leave a half-written binary on PATH
    except Exception as ex:
        print(f"verify: cosign install failed ({str(ex)[:140]})", file=sys.stderr)
        return None
    return dest


def rescan_image(meta):
    """(image, note) for a reproducible re-scan: the report's own image when recorded, else this install's."""
    img = str(meta.get("image_ref") or "")
    if img:
        return img, f"using the report's image {img}"
    return (
        IMAGE,
        f"the report records no image_ref; using this install's image {IMAGE}, findings may differ",
    )


def cosign_sign_blob(report_path, bundle_path, key=None, timeout=180):
    """Sign exactly the report file's bytes -> Sigstore bundle. (ok, detail); installs cosign on first use.

    A local `key` signs without a transparency-log entry (verification skips that check); keyless
    signatures are always logged.
    """
    cosign = _ensure_cosign()
    if not cosign:
        return False, "cosign unavailable (install cosign or run ./install.sh)"
    cmd = [cosign, "sign-blob", "--yes", "--bundle", str(bundle_path), str(report_path)]
    if key:
        cmd.extend(["--key", key, "--use-signing-config=false", "--tlog-upload=false"])
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    except Exception as ex:
        return False, str(ex)[:160]
    if r.returncode != 0:
        return False, (r.stderr or r.stdout).strip()[-300:]
    return True, ""


def cosign_verify_blob(
    blob_path,
    bundle_path,
    identity_regexp=None,
    issuer=None,
    key=None,
    timeout=180,
    ensure_install=True,
):
    """Verify a blob against a Sigstore bundle. Returns (ok, detail); installs cosign on first use.

    key -> local-key signature (tlog check skipped, as for a key-signed report); otherwise a keyless
    signature whose certificate identity must match `identity_regexp` and come from `issuer`.
    """
    cosign = _ensure_cosign(install=ensure_install)
    if not cosign:
        return False, "cosign unavailable (install cosign or run ./install.sh)"
    cmd = [cosign, "verify-blob", "--bundle", str(bundle_path)]
    if key:
        cmd.extend(["--key", str(key), "--insecure-ignore-tlog=true"])
    else:
        if not identity_regexp:
            return False, "keyless verification needs --certificate-identity-regexp"
        if not issuer:
            return False, "keyless verification needs an OIDC issuer"
        cmd.extend(
            ["--certificate-identity-regexp", identity_regexp, "--certificate-oidc-issuer", issuer]
        )
    cmd.append(str(blob_path))
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    except Exception as ex:
        return False, str(ex)[:160]
    if r.returncode != 0:
        detail = (r.stderr or r.stdout).strip().splitlines()
        return False, "\n".join(detail[-3:])[:500] or "cosign produced no error output"
    return True, ""


def _local_image_digest(image):
    """sha256 digest of an image present locally, or None (never pulls)."""
    if not shutil.which("docker"):
        return None
    try:
        r = subprocess.run(
            ["docker", "image", "inspect", image, "--format", "{{index .RepoDigests 0}}"],
            capture_output=True,
            text=True,
            timeout=30,
        )
    except Exception:
        return None
    out = (r.stdout or "").strip()
    return (
        "sha256:" + out.split("sha256:", 1)[1] if r.returncode == 0 and "sha256:" in out else None
    )


def _docker_image_id(image):
    """sha256 image ID of an image present locally, or None (never pulls)."""
    if not shutil.which("docker"):
        return None
    try:
        r = subprocess.run(
            ["docker", "image", "inspect", image, "--format", "{{.Id}}"],
            capture_output=True,
            text=True,
            timeout=30,
        )
    except Exception:
        return None
    out = (r.stdout or "").strip()
    return out if r.returncode == 0 and re.fullmatch(r"sha256:[0-9a-f]{64}", out) else None


def local_image_identity(image):
    """Stable local identity evidence for an image: repo digest when available, else image ID."""
    repo_digest = _local_image_digest(image)
    image_id = _docker_image_id(image)
    return {
        "image_ref": str(image),
        "image_digest": repo_digest or image_id,
        "image_id": image_id,
        "repo_digest": repo_digest,
    }


WEB_MAX_BYTES = 2_000_000

WEB_UA = f"repobeagle/{VERSION} (+https://github.com/javierbits/repobeagle)"


def _web_get(url, timeout=20, headers=None, accept="text/html,text/css,*/*", cap=WEB_MAX_BYTES):
    """(body, final_url) for one GET: repobeagle UA, explicit Accept, bounded body.

    `cap` bounds the read (one byte over, so a caller can detect an oversize response);
    `headers` adds auth or a narrower Accept without a second request helper.
    """
    h = {"User-Agent": WEB_UA, "Accept": accept}
    h.update(headers or {})
    req = urllib.request.Request(url, headers=h)
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.read(cap + 1), resp.geturl()

"""Private immutable blob store and quarantine staging (T10).

State root is private (0700 directories, 0600 files), outside workspaces and shared
caches. Transfers stage into per-transfer random directories with exclusive create,
streamed hashing, fsync, free-space preflight, locking and same-filesystem atomic
publish with no overwrite. Interrupted transfers never become consumable. Release
verifies bytes again and never overwrites an existing destination.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import os
import secrets
import shutil
import stat
import time
from collections.abc import Callable, Iterator, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .budgets import Budget
from .contracts import canonical_json

try:  # POSIX locking
    import fcntl
except ImportError:  # pragma: no cover - non-POSIX
    fcntl = None  # type: ignore[assignment]


class StoreError(RuntimeError):
    def __init__(self, code: str, message: str):
        self.code = code
        super().__init__(message)


class IntegrityError(StoreError):
    def __init__(self, message: str):
        super().__init__("integrity_mismatch", message)


def default_state_root() -> Path:
    """Private persistent state root (not the disposable cache and not a workspace)."""
    env = os.environ.get("BEAGLE_STATE_HOME")
    if env:
        return Path(env)
    import sys

    if sys.platform == "darwin":
        return Path(os.path.expanduser("~/Library/Application Support/repobeagle"))
    xdg = os.environ.get("XDG_STATE_HOME")
    if xdg:
        return Path(xdg) / "repobeagle"
    return Path(os.path.expanduser("~/.local/state/repobeagle"))


def ensure_private_dir(path: str | Path) -> Path:
    p = Path(path)
    p.mkdir(parents=True, exist_ok=True, mode=0o700)
    try:
        os.chmod(p, 0o700)
    except OSError:
        pass
    try:
        st = p.lstat()
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
            raise StoreError("unsafe_state_path", f"state path is not a private directory: {p}")
    except OSError as ex:
        raise StoreError("unsafe_state_path", str(ex)) from ex
    return p


def _fsync_dir(path: Path) -> None:
    try:
        fd = os.open(str(path), os.O_RDONLY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    except OSError:
        pass


@contextlib.contextmanager
def file_lock(path: Path) -> Iterator[None]:
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    fd = os.open(str(path), os.O_RDWR | os.O_CREAT, 0o600)
    try:
        if fcntl is not None:
            fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        try:
            if fcntl is not None:
                fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)


@dataclass
class BlobRecord:
    blob_id: str
    digest: str
    size: int
    expected_digest: str | None = None
    verified: bool = False
    observed_digest: str | None = None
    path: str = ""
    mode: int = 0o600

    def to_dict(self) -> dict[str, Any]:
        return {
            "blob_id": self.blob_id,
            "digest": self.digest,
            "size": self.size,
            "expected_digest": self.expected_digest,
            "verified": self.verified,
            "observed_digest": self.observed_digest,
            "path": self.path,
            "mode": self.mode,
        }


class Store:
    def __init__(self, root: str | Path | None = None, *, clock: Callable[[], float] | None = None):
        self.root = ensure_private_dir(root if root is not None else default_state_root())
        self.blobs = ensure_private_dir(self.root / "blobs")
        self.staging = ensure_private_dir(self.root / "staging")
        self.jobs = ensure_private_dir(self.root / "jobs")
        self.locks = ensure_private_dir(self.root / "locks")
        self.clock = clock or time.time

    # --- blob paths -----------------------------------------------------------
    def _blob_path(self, digest: str) -> Path:
        algo, _, hexpart = digest.partition(":")
        if (
            algo not in ("sha256", "sha512")
            or not hexpart
            or any(c not in "0123456789abcdef" for c in hexpart)
        ):
            raise StoreError("invalid_digest", f"invalid blob digest {digest!r}")
        return self.blobs / algo / hexpart[:2] / hexpart

    def blob_exists(self, digest: str) -> bool:
        p = self._blob_path(digest)
        return p.is_file() and not p.is_symlink()

    def blob_path(self, digest: str) -> Path:
        return self._blob_path(digest)

    # --- staging and publish --------------------------------------------------
    def new_staging(self, job_id: str | None = None) -> Path:
        name = f"{job_id or 'x'}-{secrets.token_hex(8)}"
        d = ensure_private_dir(self.staging / name)
        return d

    def _free_space_check(self, needed: int, target_dir: Path) -> None:
        try:
            usage = shutil.disk_usage(str(target_dir))
        except OSError as ex:
            raise StoreError("disk_check_failed", str(ex)) from ex
        if needed > usage.free:
            raise StoreError(
                "disk_full",
                f"need {needed} bytes but only {usage.free} available in {target_dir}",
            )

    def put_stream(
        self,
        reader: Any,
        *,
        expected_digest: str | None = None,
        expected_size: int | None = None,
        algorithm: str = "sha256",
        budget: Budget | None = None,
        job_id: str | None = None,
        max_bytes: int | None = None,
        chunk_size: int = 1024 * 1024,
    ) -> BlobRecord:
        """Stream into private staging, hash, verify and atomically publish (no overwrite)."""
        if algorithm not in ("sha256", "sha512"):
            raise StoreError("invalid_digest", f"unsupported digest algorithm {algorithm!r}")
        if expected_size is not None and expected_size < 0:
            raise StoreError("invalid_size", "expected size must be non-negative")
        self._free_space_check(expected_size or 0, self.staging)
        staging = self.new_staging(job_id)
        tmp = staging / "payload"
        h = hashlib.new(algorithm)
        size = 0
        try:
            fd = os.open(
                str(tmp),
                os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0),
                0o600,
            )
            with os.fdopen(fd, "wb") as fh:
                while True:
                    if budget is not None:
                        budget.check_deadline()
                    try:
                        chunk = reader.read(chunk_size)
                    except Exception as ex:
                        raise StoreError("read_failed", f"{type(ex).__name__}: {ex}") from ex
                    if not chunk:
                        break
                    if not isinstance(chunk, (bytes, bytearray)):
                        raise StoreError("read_failed", "stream returned non-bytes")
                    if max_bytes is not None and size + len(chunk) > max_bytes:
                        raise StoreError("response_too_large", f"stream exceeds {max_bytes} bytes")
                    if expected_size is not None and size + len(chunk) > expected_size:
                        raise StoreError(
                            "size_mismatch", f"stream exceeds expected size {expected_size}"
                        )
                    fh.write(chunk)
                    h.update(chunk)
                    size += len(chunk)
                    if budget is not None:
                        budget.count("bytes_written", len(chunk))
                        budget.count("bytes_read", len(chunk))
                fh.flush()
                try:
                    os.fsync(fh.fileno())
                except OSError:
                    pass
            if expected_size is not None and size != expected_size:
                raise IntegrityError(f"size mismatch: expected {expected_size}, got {size}")
            observed = f"{algorithm}:{h.hexdigest()}"
            if expected_digest is not None:
                want = expected_digest
                if ":" not in want:
                    want = f"{algorithm}:{want}"
                if want != observed:
                    raise IntegrityError(f"digest mismatch: expected {want}, got {observed}")
            return self._publish_staged(tmp, observed, size, expected_digest, staging)
        except BaseException:
            # Never leave a consumable or lingering partial staging payload.
            try:
                tmp.unlink()
            except OSError:
                pass
            try:
                staging.rmdir()
            except OSError:
                pass
            raise

    def _publish_staged(
        self,
        tmp: Path,
        digest: str,
        size: int,
        expected_digest: str | None,
        staging: Path,
    ) -> BlobRecord:
        dest = self._blob_path(digest)
        dest.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        try:
            os.chmod(dest.parent, 0o700)
        except OSError:
            pass
        with file_lock(self.locks / f"{digest.partition(':')[2][:32]}.lock"):
            if dest.exists():
                # Immutable content-addressed blob: never overwrite; verify existing bytes.
                existing = self._hash_file(dest, digest.partition(":")[0])
                if existing != digest:
                    raise IntegrityError(f"existing blob {digest} has mismatched bytes")
                try:
                    tmp.unlink()
                except OSError:
                    pass
            else:
                try:
                    os.link(tmp, dest)  # atomic, fails if dest exists, same filesystem
                except FileExistsError:
                    self.verify_blob(digest)
                except OSError:
                    # Fallback: exclusive copy into destination-side staging then rename.
                    dst_staging = dest.parent / f".tmp-{secrets.token_hex(8)}"
                    try:
                        with open(tmp, "rb") as src, open(dst_staging, "xb") as out:
                            shutil.copyfileobj(src, out)
                            out.flush()
                            os.fsync(out.fileno())
                        os.chmod(dst_staging, 0o600)
                        if self._hash_file(dst_staging, digest.partition(":")[0]) != digest:
                            raise IntegrityError("destination-side copy digest mismatch")
                        try:
                            os.link(dst_staging, dest)
                        except FileExistsError:
                            self.verify_blob(digest)
                    finally:
                        try:
                            dst_staging.unlink()
                        except OSError:
                            pass
                try:
                    tmp.unlink()
                except OSError:
                    pass
                os.chmod(dest, 0o600)
                _fsync_dir(dest.parent)
        try:
            staging.rmdir()
        except OSError:
            pass
        return BlobRecord(
            blob_id=digest,
            digest=digest,
            size=size,
            expected_digest=expected_digest,
            verified=bool(expected_digest),
            observed_digest=digest,
            path=str(dest),
            mode=0o600,
        )

    def _hash_file(self, path: Path, algorithm: str | None = None) -> str:
        p = Path(path)
        try:
            st = p.lstat()
        except OSError as ex:
            raise StoreError("storage_unavailable", f"cannot stat {p}: {ex}") from ex
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
            raise StoreError("unsafe_blob", f"not a regular file: {p}")
        if algorithm is None:
            algo = "sha256"
        else:
            algo = algorithm
        h = hashlib.new(algo)
        try:
            with open(p, "rb") as fh:
                for chunk in iter(lambda: fh.read(1024 * 1024), b""):
                    h.update(chunk)
        except OSError as ex:
            raise StoreError("storage_unavailable", f"cannot read {p}: {ex}") from ex
        return f"{algo}:{h.hexdigest()}"

    def publish_staged_file(
        self,
        staged_path: str | Path,
        *,
        expected_digest: str | None = None,
        expected_size: int | None = None,
        algorithm: str = "sha256",
        staging_dir: Path | None = None,
    ) -> BlobRecord:
        """Hash an already-staged regular file, verify expectations and atomically publish."""
        p = Path(staged_path)
        try:
            st = p.lstat()
        except OSError as ex:
            raise StoreError("storage_unavailable", f"cannot stat staged file {p}: {ex}") from ex
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
            raise StoreError("unsafe_blob", f"not a regular non-link file: {p}")
        size = st.st_size
        if expected_size is not None and size != expected_size:
            raise IntegrityError(f"size mismatch: expected {expected_size}, got {size}")
        digest = self._hash_file(p, algorithm)
        if expected_digest is not None:
            want = expected_digest if ":" in expected_digest else f"{algorithm}:{expected_digest}"
            if want != digest:
                raise IntegrityError(f"digest mismatch: expected {want}, got {digest}")
        sd = staging_dir or p.parent
        return self._publish_staged(p, digest, size, expected_digest, sd)

    def put_bytes(self, data: bytes, **kwargs) -> BlobRecord:
        import io

        return self.put_stream(io.BytesIO(data), **kwargs)

    def put_file(self, path: str | Path, **kwargs) -> BlobRecord:
        p = Path(path)
        st = p.lstat()
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
            raise StoreError("unsafe_input", f"not a regular non-link file: {p}")
        with open(p, "rb") as fh:
            return self.put_stream(fh, **kwargs)

    def verify_blob(self, digest: str) -> BlobRecord:
        p = self._blob_path(digest)
        try:
            try:
                lst = p.lstat()
            except FileNotFoundError as ex:
                raise StoreError("blob_missing", f"blob {digest} not found") from ex
            except OSError as ex:
                raise StoreError("storage_unavailable", f"cannot stat blob {digest}: {ex}") from ex
            if stat.S_ISLNK(lst.st_mode) or not stat.S_ISREG(lst.st_mode):
                raise StoreError("blob_missing", f"blob {digest} not found")
            algo = digest.split(":", 1)[0] if ":" in digest else "sha256"
            if algo not in ("sha256", "sha512"):
                algo = "sha256"
            observed = self._hash_file(p, algo)
            if observed != digest:
                raise IntegrityError(f"blob {digest} bytes changed (observed {observed})")
            st = p.stat()
        except StoreError:
            raise
        except OSError as ex:
            raise StoreError("storage_unavailable", f"cannot verify blob {digest}: {ex}") from ex
        return BlobRecord(
            blob_id=digest,
            digest=digest,
            size=st.st_size,
            verified=True,
            observed_digest=observed,
            path=str(p),
            mode=stat.S_IMODE(st.st_mode),
        )

    def promote(
        self,
        digest: str,
        destination: str | Path,
        *,
        mode: int = 0o400,
        executable: bool = False,
    ) -> Path:
        """Release verified blob bytes to an explicit destination without overwriting."""
        dest = Path(destination)
        if dest.exists() or dest.is_symlink():
            raise StoreError("destination_exists", f"destination already exists: {dest}")
        src = self._blob_path(digest)
        rec = self.verify_blob(digest)
        dest.parent.mkdir(parents=True, exist_ok=True)
        self._free_space_check(rec.size, dest.parent)
        staging = dest.parent / f".{dest.name}.repobeagle-{secrets.token_hex(6)}"
        try:
            fd = os.open(
                str(staging),
                os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0),
                0o600,
            )
            algo = digest.split(":", 1)[0] if ":" in digest else "sha256"
            if algo not in ("sha256", "sha512"):
                algo = "sha256"
            h = hashlib.new(algo)
            with open(src, "rb") as fin, os.fdopen(fd, "wb") as fout:
                for chunk in iter(lambda: fin.read(1024 * 1024), b""):
                    fout.write(chunk)
                    h.update(chunk)
                fout.flush()
                try:
                    os.fsync(fout.fileno())
                except OSError:
                    pass
            if f"{algo}:" + h.hexdigest() != digest:
                raise IntegrityError("destination-side staging digest mismatch")
            final_mode = (0o500 if executable else 0o400) if mode is None else mode
            if executable:
                final_mode = final_mode | 0o100
            os.chmod(staging, final_mode)
            try:
                os.link(staging, dest)  # atomic no-overwrite publish
            except FileExistsError as ex:
                raise StoreError(
                    "destination_exists", f"destination already exists: {dest}"
                ) from ex
            except OSError:
                # Cross-filesystem or link-unsupported: exclusive create then rename is unsafe
                # for overwrite; re-check then rename only if absent.
                if dest.exists():
                    raise StoreError("destination_exists", f"destination already exists: {dest}")
                os.replace(staging, dest)
                staging = Path()
        finally:
            if staging and staging.exists():
                try:
                    staging.unlink()
                except OSError:
                    pass
        return dest

    # --- job journal and lease cleanup ---------------------------------------
    def journal(self, job_id: str, event: Mapping[str, Any]) -> None:
        safe = "".join(c for c in str(job_id) if c.isalnum() or c in "-_.")[:80]
        if not safe:
            raise StoreError("invalid_job", "job id is empty")
        path = self.jobs / f"{safe}.jsonl"
        rec = dict(event)
        rec.setdefault("at", self.clock())
        line = canonical_json(rec) + "\n"
        with file_lock(self.locks / f"job-{safe}.lock"):
            fd = os.open(
                str(path),
                os.O_WRONLY | os.O_CREAT | os.O_APPEND | getattr(os, "O_NOFOLLOW", 0),
                0o600,
            )
            try:
                os.write(fd, line.encode("utf-8"))
                try:
                    os.fsync(fd)
                except OSError:
                    pass
            finally:
                os.close(fd)

    def job_events(self, job_id: str) -> list[dict[str, Any]]:
        safe = "".join(c for c in str(job_id) if c.isalnum() or c in "-_.")[:80]
        path = self.jobs / f"{safe}.jsonl"
        out = []
        try:
            for line in path.read_text(encoding="utf-8").splitlines():
                if line.strip():
                    try:
                        out.append(json.loads(line))
                    except ValueError:
                        continue
        except OSError:
            return []
        return out

    def list_jobs(self) -> list[dict[str, Any]]:
        out = []
        for p in sorted(self.jobs.glob("*.jsonl")):
            events = self.job_events(p.stem)
            state = "requested"
            for ev in events:
                if isinstance(ev.get("state"), str):
                    state = ev["state"]
            out.append(
                {
                    "job_id": p.stem,
                    "state": state,
                    "events": len(events),
                    "last_at": events[-1].get("at") if events else None,
                    "path": str(p),
                }
            )
        return out

    def cleanup_abandoned(self, max_age_seconds: float = 3600.0) -> dict[str, int]:
        """Remove expired staging directories; never garbage-collect referenced blobs."""
        removed = 0
        kept = 0
        now = self.clock()
        for d in sorted(self.staging.iterdir()):
            try:
                age = now - d.stat().st_mtime
            except OSError:
                continue
            if age >= max_age_seconds:
                shutil.rmtree(d, ignore_errors=True)
                removed += 1
            else:
                kept += 1
        return {"removed_staging": removed, "kept_staging": kept}

    def _result_path(self, job_id: str) -> Path:
        safe = "".join(c for c in str(job_id) if c.isalnum() or c in "-_.")[:80]
        if not safe:
            raise StoreError("invalid_job", "job id is empty")
        d = ensure_private_dir(self.root / "results")
        return d / f"{safe}.json"

    def save_result(self, job_id: str, result: Mapping[str, Any]) -> Path:
        path = self._result_path(job_id)
        tmp = path.parent / f".tmp-{secrets.token_hex(8)}"
        published = False
        try:
            fd = os.open(
                str(tmp),
                os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0),
                0o600,
            )
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(canonical_json(dict(result)))
                fh.flush()
                try:
                    os.fsync(fh.fileno())
                except OSError:
                    pass
            os.chmod(tmp, 0o600)
            os.replace(tmp, path)
            published = True
            return path
        finally:
            if not published:
                try:
                    tmp.unlink()
                except OSError:
                    pass

    def load_result(self, job_id: str) -> dict[str, Any] | None:
        path = self._result_path(job_id)
        try:
            if path.is_symlink() or not path.is_file():
                return None
            if path.stat().st_size > 64 * 1024 * 1024:
                return None
            doc = json.loads(path.read_text(encoding="utf-8"))
            return doc if isinstance(doc, dict) else None
        except (OSError, ValueError):
            return None

    def purge_job(self, job_id: str) -> bool:
        safe = "".join(c for c in str(job_id) if c.isalnum() or c in "-_.")[:80]
        p = self.jobs / f"{safe}.jsonl"
        if not p.exists():
            return False
        try:
            p.unlink()
        except OSError:
            return False
        return True

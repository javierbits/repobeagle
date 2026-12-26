"""`repobeagle audit --skills` / `audit-skills`: audit installed agent skills.

Enumerates skill directories (project roots under `--root` plus user-level roots unless
`--no-home`, or explicit `--skills-root` directories), hashes each tree, statically scans
each with the scanner subprocess (never executing skill code), tracks digest/verdict changes
in a state file, and reports RED/YELLOW/GREEN.
"""

import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path

from .core import SKIP_DIRS, VERSION, entry_command

PROJECT_ROOTS = (
    ".claude/skills",
    ".agents/skills",
    ".cursor/skills",
    ".codex/skills",
    ".gemini/skills",
    ".openclaw/skills",
    ".omp/skills",
)
HOME_ROOTS = (
    ".claude/skills",
    ".agents/skills",
    ".cursor/skills",
    ".codex/skills",
    ".gemini/skills",
    ".openclaw/skills",
    ".omp/skills",
    ".config/opencode/skills",
)
RANK = {"GREEN": 0, "YELLOW": 1, "RED": 2}
STATE_VERSION = 1
SCAN_TIMEOUT = 3600
DISCOVERY_MAX_DEPTH = 6
DEFAULT_MAX_SKILL_BYTES = 536870912
DEFAULT_MAX_SKILL_FILES = 20000
SKILL_NAME_PREFIX_BYTES = 65536
SKILL_NAME_MAX = 120
MAX_STATE_BYTES = 4 * 1024 * 1024
FINDING_KEYS = ("rule", "severity", "title", "file", "line", "snippet", "meaning")
FRONT_MATTER_NAME = re.compile(r"^name[ \t]*:[ \t]*(.+)$", re.MULTILINE)


def _now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _safe_text(value, limit=240):
    """Printable, length-capped text for terminal display (strips ANSI/OSC/control chars)."""
    s = "" if value is None else str(value)
    out = []
    for ch in s:
        if ch in "\r\n\t":
            out.append(" ")
        elif ch.isprintable():
            out.append(ch)
        else:
            out.append("?")
    s = "".join(out)
    if limit > 0 and len(s) > limit:
        s = s[: limit - 1] + "…"
    return s


def _skill_md(directory):
    """SKILL.md/skill.md only when it is a regular, non-symlink file."""
    for name in ("SKILL.md", "skill.md"):
        p = directory / name
        try:
            st = p.lstat()
        except OSError:
            continue
        if stat.S_ISREG(st.st_mode):
            return p
    return None


def _has_skill_md(directory):
    return _skill_md(directory) is not None


def _symlink_skill_md(directory):
    """A SKILL.md/skill.md symlink in `directory`, if any (never followed)."""
    for name in ("SKILL.md", "skill.md"):
        p = directory / name
        try:
            if p.is_symlink():
                return p
        except OSError:
            continue
    return None


def _read_prefix_regular(path, limit):
    """Read at most `limit` bytes from a regular, non-symlink file."""
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(path, flags)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            return b""
        chunks = []
        remaining = limit
        while remaining > 0:
            chunk = os.read(fd, min(remaining, 65536))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        return b"".join(chunks)
    finally:
        os.close(fd)


def _read_regular_bounded(path, max_bytes):
    """Read a regular, non-symlink file capped at max_bytes; raises OSError/ValueError."""
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        raise
    except OSError as ex:
        raise OSError(str(ex)) from ex
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        raise OSError("not a regular file")
    if st.st_size > max_bytes:
        raise ValueError(f"file exceeds {max_bytes} bytes")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(path, flags)
    try:
        fst = os.fstat(fd)
        if not stat.S_ISREG(fst.st_mode):
            raise OSError("not a regular file")
        chunks = []
        remaining = max_bytes + 1
        while remaining > 0:
            chunk = os.read(fd, min(remaining, 65536))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        data = b"".join(chunks)
        if len(data) > max_bytes:
            raise ValueError(f"file exceeds {max_bytes} bytes")
        return data
    finally:
        os.close(fd)


def _skill_name(skill_dir):
    md = _skill_md(skill_dir)
    if md is not None:
        try:
            text = _read_prefix_regular(md, SKILL_NAME_PREFIX_BYTES).decode(
                "utf-8", errors="replace"
            )
        except OSError:
            text = ""
        if text.startswith("---"):
            end = text.find("\n---", 3)
            if end != -1:
                m = FRONT_MATTER_NAME.search(text[3:end])
                if m:
                    name = _safe_text(m.group(1).strip().strip("'\""), SKILL_NAME_MAX)
                    if name:
                        return name
    return _safe_text(skill_dir.name, SKILL_NAME_MAX) or "skill"


def _default_state_path():
    cache = os.environ.get("XDG_CACHE_HOME")
    base = Path(cache) if cache else Path.home() / ".cache"
    return base / "repobeagle" / "skills-audit.json"


def _discover_roots(a, notes):
    """Return the roots to inspect. Explicit roots are used exclusively."""
    if a.skills_root:
        return [Path(raw) for raw in a.skills_root]
    root = Path(a.root)
    roots = [root / rel for rel in PROJECT_ROOTS]
    if not getattr(a, "no_home", False):
        home = Path.home()
        roots += [home / rel for rel in HOME_ROOTS]
    return roots


def _find_skills_under(directory, add, notes, limit=2000):
    """Bounded search for SKILL.md directories under a skipped directory (e.g. dist/).

    Fails closed like the main walker: symlinked SKILL.md, unreadable directories and the
    entry limit are recorded in `notes` and make discovery incomplete. Symlinked
    directories holding a regular SKILL.md are still skills (never descended into).
    Returns True when discovery was incomplete.
    """
    incomplete = False
    link = _symlink_skill_md(directory)
    if link is not None:
        notes.append(f"skill metadata is a symlink (not followed): {link}")
        incomplete = True
    if _has_skill_md(directory):
        add(directory)
        return incomplete
    seen = 0
    stack = [directory]
    while stack:
        cur = stack.pop()
        try:
            entries = sorted(cur.iterdir(), key=lambda p: p.name)
        except OSError as ex:
            notes.append(f"cannot inspect {cur}: {ex}")
            incomplete = True
            continue
        for entry in entries:
            seen += 1
            if seen > limit:
                notes.append(
                    f"skill discovery under skipped directory {directory} hit its entry limit ({limit})"
                )
                return True
            try:
                if not entry.is_dir():
                    continue
                is_link = entry.is_symlink()
                if _has_skill_md(entry):
                    add(entry)
                    continue
                link = _symlink_skill_md(entry)
                if link is not None:
                    notes.append(f"skill metadata is a symlink (not followed): {link}")
                    incomplete = True
                if is_link:
                    continue
            except OSError as ex:
                notes.append(f"cannot inspect {entry}: {ex}")
                incomplete = True
                continue
            if entry.name == ".git":
                continue
            stack.append(entry)
    return incomplete


def _walk_skill_root(root, add, notes):
    """Bounded recursive discovery under one root: add SKILL.md dirs, never descend into them.

    Returns True when discovery was incomplete (depth limit, unreadable directory, or a
    symlinked SKILL.md that was not followed).
    """
    incomplete = False
    link = _symlink_skill_md(root)
    if link is not None:
        notes.append(f"skill metadata is a symlink (not followed): {link}")
        incomplete = True
    if _has_skill_md(root):
        add(root)
        return incomplete

    def walk(directory, depth):
        nonlocal incomplete
        if depth >= DISCOVERY_MAX_DEPTH:
            try:
                has_entries = next(directory.iterdir(), None) is not None
            except OSError:
                has_entries = True
            if has_entries:
                notes.append(
                    f"skill discovery depth limit ({DISCOVERY_MAX_DEPTH}) reached at "
                    f"{directory}; deeper skills were not inspected"
                )
                incomplete = True
            return
        try:
            children = sorted(directory.iterdir(), key=lambda p: p.name)
        except OSError as ex:
            notes.append(f"cannot read skill directory {directory}: {ex}")
            incomplete = True
            return
        for child in children:
            try:
                if not child.is_dir():
                    continue
                # A symlinked directory that itself holds SKILL.md is still a skill, but
                # we never descend through symlinks.
                is_link = child.is_symlink()
                if _has_skill_md(child):
                    add(child)
                    continue
                link = _symlink_skill_md(child)
                if link is not None:
                    notes.append(f"skill metadata is a symlink (not followed): {link}")
                    incomplete = True
                if is_link:
                    continue
                if child.name in SKIP_DIRS:
                    # A skill can live under a skipped directory (e.g. dist/x/SKILL.md);
                    # search it boundedly so it is not silently missed.
                    if child.name != ".git" and _find_skills_under(child, add, notes):
                        incomplete = True
                    continue
                walk(child, depth + 1)
            except OSError as ex:
                notes.append(f"cannot inspect {child}: {ex}")
                incomplete = True
                continue

    walk(root, 0)
    return incomplete


def _enumerate_skills(roots, max_skills, notes):
    skills = []
    seen = set()
    discovery_incomplete = False

    def add(skill_dir, root):
        try:
            resolved = skill_dir.resolve()
        except OSError:
            resolved = skill_dir
        key = str(resolved)
        if key in seen:
            return
        seen.add(key)
        try:
            root_str = str(root.resolve())
        except OSError:
            root_str = str(root)
        skills.append({"dir": resolved, "path": key, "root": root_str})

    for root in roots:
        if not root.is_dir():
            continue
        if _walk_skill_root(root, lambda d, r=root: add(d, r), notes):
            discovery_incomplete = True

    if len(skills) > max_skills:
        skipped = len(skills) - max_skills
        notes.append(f"skills capped at --max-skills {max_skills} (skipped {skipped} more)")
        skills = skills[:max_skills]
        discovery_incomplete = True
    if not skills:
        notes.append("no skills discovered")
    for s in skills:
        s["name"] = _skill_name(s["dir"])
    return skills, discovery_incomplete


def _load_state(path, notes):
    try:
        raw = _read_regular_bounded(path, MAX_STATE_BYTES).decode("utf-8", errors="replace")
    except FileNotFoundError:
        return {"version": STATE_VERSION, "skills": {}}
    except (OSError, ValueError) as ex:
        notes.append(f"state file ignored ({path}): {ex}")
        return {"version": STATE_VERSION, "skills": {}}
    try:
        d = json.loads(raw)
    except ValueError:
        notes.append(f"state file is not valid JSON: {path}")
        return {"version": STATE_VERSION, "skills": {}}
    if not isinstance(d, dict) or not isinstance(d.get("skills"), dict):
        notes.append(f"state file has unexpected shape: {path}")
        return {"version": STATE_VERSION, "skills": {}}
    return {"version": STATE_VERSION, "skills": dict(d["skills"])}


def _write_state(path, state, notes):
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp = tempfile.mkstemp(prefix=".skills-audit-", dir=str(path.parent))
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump(state, fh, indent=2, sort_keys=True)
                fh.write("\n")
            os.replace(tmp, path)
        except BaseException:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise
    except OSError as ex:
        notes.append(f"could not write state {path}: {ex}")


def _extract_finding(f):
    if not isinstance(f, dict) or f.get("suppressed"):
        return None
    return {k: f.get(k) for k in FINDING_KEYS}


def _preflight_tree(root, max_bytes, max_files):
    """Bounded walk of a skill tree: count every regular file except `.git/`, skip symlinks.

    Includes node_modules, dist/build/target and hidden dirs. Stops as soon as either cap
    is exceeded. Returns (files, bytes, over_cap).
    """
    files = 0
    total = 0
    stack = [Path(root)]
    while stack:
        directory = stack.pop()
        try:
            with os.scandir(directory) as it:
                entries = list(it)
        except OSError:
            continue
        for entry in entries:
            try:
                if entry.is_symlink():
                    # Symlinks are not followed, but they are part of the skill (a link can
                    # point at a payload), so they count toward the digest and caps.
                    files += 1
                    if files > max_files:
                        return files, total, True
                    continue
                if entry.is_dir(follow_symlinks=False):
                    if entry.name == ".git":
                        continue
                    stack.append(Path(entry.path))
                    continue
                if not entry.is_file(follow_symlinks=False):
                    continue
                files += 1
                try:
                    total += entry.stat(follow_symlinks=False).st_size
                except OSError:
                    pass
                if files > max_files or total > max_bytes:
                    return files, total, True
            except OSError:
                continue
    return files, total, False


def _iter_skill_files(root):
    """Sorted (relative_posix_path, Path) for the digest set: regular files minus .git/, no links."""
    base = Path(root)
    found = []
    stack = [base]
    while stack:
        directory = stack.pop()
        try:
            with os.scandir(directory) as it:
                entries = list(it)
        except OSError:
            continue
        for entry in entries:
            try:
                if entry.is_symlink():
                    p = Path(entry.path)
                    found.append((p.relative_to(base).as_posix(), p))
                    continue
                if entry.is_dir(follow_symlinks=False):
                    if entry.name == ".git":
                        continue
                    stack.append(Path(entry.path))
                    continue
                if not entry.is_file(follow_symlinks=False):
                    continue
                p = Path(entry.path)
                found.append((p.relative_to(base).as_posix(), p))
            except (OSError, ValueError):
                continue
    found.sort(key=lambda item: item[0])
    return found


def _skill_digest(root, max_bytes, max_files):
    """Bounded sha256 over the same set as preflight (incl. node_modules, excl. .git/).

    Returns None when the file set or bytes exceed the caps (including a file growing
    while it is hashed).
    """
    files = _iter_skill_files(root)
    if len(files) > max_files:
        return None
    h = hashlib.sha256()
    total = 0
    for relpath, p in files:
        try:
            st = p.lstat()
        except OSError:
            continue
        if stat.S_ISLNK(st.st_mode):
            try:
                target = os.readlink(p)
            except OSError:
                target = ""
            h.update(os.fsencode(relpath) + b"\0link\0" + os.fsencode(target) + b"\0")
            continue
        if not stat.S_ISREG(st.st_mode):
            continue
        size = st.st_size
        prior = total
        total += size
        if total > max_bytes:
            return None
        h.update(os.fsencode(relpath) + b"\0" + str(size).encode() + b"\0")
        try:
            fd = os.open(p, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
        except OSError:
            h.update(b"<unreadable>")
            h.update(b"\0")
            continue
        try:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                h.update(b"<unreadable>")
                h.update(b"\0")
                continue
            read_here = 0
            while True:
                chunk = os.read(fd, 1024 * 1024)
                if not chunk:
                    break
                read_here += len(chunk)
                if prior + read_here > max_bytes:
                    return None
                h.update(chunk)
        finally:
            os.close(fd)
        h.update(b"\0")
    return h.hexdigest()


def _skill_members(root):
    """Cheap stat metadata for a skill tree, stored for recheck's stat comparison."""
    members = []
    for relpath, p in _iter_skill_files(root):
        try:
            st = p.lstat()
        except OSError:
            continue
        if stat.S_ISLNK(st.st_mode):
            role = "link"
        elif stat.S_ISREG(st.st_mode):
            role = "file"
        else:
            continue
        members.append(
            {
                "path": relpath,
                "role": role,
                "digest": "",
                "size": int(st.st_size),
                "stat": {
                    "dev": int(st.st_dev),
                    "ino": int(st.st_ino),
                    "size": int(st.st_size),
                    "mtime_ns": int(st.st_mtime_ns),
                    "ctime_ns": int(st.st_ctime_ns),
                },
            }
        )
    return members


def _mirror_skill_observations(a, out_skills, members_by_path, notes):
    """Mirror audited skills into the local inventory; failures are notes only."""
    if getattr(a, "no_state", False):
        return
    try:
        from .local_inventory import LocalInventory
        from .observations import record_observation
    except Exception as ex:
        notes.append(
            f"inventory mirror unavailable ({type(ex).__name__}); observations not recorded"
        )
        return
    try:
        inv = LocalInventory(getattr(a, "db", None) or None)
    except Exception as ex:
        notes.append(
            f"inventory mirror unavailable ({type(ex).__name__}); observations not recorded"
        )
        return
    try:
        from .rules.version import RULESET_VERSION
    except Exception:
        RULESET_VERSION = ""
    for s in out_skills:
        raw_verdict = s.get("verdict")
        if raw_verdict == "RED":
            verdict, outcome = "RED", "BLOCK"
        elif raw_verdict == "GREEN":
            verdict, outcome = "GREEN", "ALLOW"
        else:
            verdict, outcome = "YELLOW", "INSUFFICIENT"
        reasons = []
        for f in s.get("findings") or []:
            if isinstance(f, dict):
                rule = str(f.get("rule") or "")
                title = str(f.get("title") or "")
                text = f"{rule}: {title}".strip(": ") or "finding"
                if text not in reasons:
                    reasons.append(text)
        if s.get("reason"):
            reasons.append(str(s["reason"]))
        if s.get("error"):
            reasons.append(str(s["error"]))
        complete = not (
            s.get("incomplete") or s.get("skipped") or s.get("error") or raw_verdict not in RANK
        )
        digest = "sha256:" + str(s["digest"]) if s.get("digest") else ""
        locator = str(s.get("path") or "")
        if not locator:
            continue
        try:
            record_observation(
                inv,
                kind="skill",
                locator=locator,
                root=str(s.get("root") or ""),
                root_kind="skill",
                digest=digest,
                digest_kind="skill-tree",
                verdict=verdict,
                outcome=outcome,
                complete=complete,
                reasons=reasons[:100],
                claims={"name": str(s.get("name") or "")},
                coverage={
                    "incomplete": bool(s.get("incomplete")),
                    "skipped": bool(s.get("skipped")),
                    "error": bool(s.get("error")),
                },
                ruleset_version=str(RULESET_VERSION),
                members=members_by_path.get(locator) or [],
            )
        except Exception as ex:
            notes.append(f"inventory mirror failed ({type(ex).__name__}); observations incomplete")
            return


def _scan_incompleteness(d):
    """Reason the scan report is incomplete, or "" when coverage is complete."""
    meta = d.get("meta")
    if not isinstance(meta, dict):
        return "scan incomplete: report metadata missing"
    reasons = []
    if meta.get("complete") is not True:
        reasons.append("meta.complete is not true")
    cov = meta.get("coverage")
    skipped = None
    if isinstance(cov, dict):
        # Prefer the skill-tree-scoped counts; older reports only carry the global ones.
        skipped = cov.get("skill_skipped") or cov.get("skipped")
    total = 0
    if isinstance(skipped, dict):
        for key in ("oversize", "unreadable"):
            val = skipped.get(key)
            if isinstance(val, int) and not isinstance(val, bool) and val > 0:
                total += val
    if total:
        reasons.append(f"{total} oversize/unreadable file(s) inside the skill tree not inspected")
    return ("scan incomplete: " + "; ".join(reasons)) if reasons else ""


def _scan_skill(skill_dir, a):
    """Run the static scanner on one skill tree. Never executes skill code."""
    outdir = Path(tempfile.mkdtemp(prefix="repobeagle-audit-skills-"))
    try:
        report = outdir / "report.json"
        argv = entry_command() + [
            "scan",
            str(skill_dir),
            "--json",
            str(report),
            "--no-color",
            "--no-osv",
            "--no-trust",
            "--fast",
            "--no-docker",
            "--consumer",
            "--no-cache",
            "--jobs",
            "1",
        ]
        if getattr(a, "max_seconds", None) is not None:
            argv += ["--max-seconds", str(a.max_seconds)]
        try:
            r = subprocess.run(
                argv, capture_output=True, text=True, timeout=SCAN_TIMEOUT, env=os.environ.copy()
            )
        except subprocess.TimeoutExpired:
            return {"error": f"scan timed out after {SCAN_TIMEOUT} s"}
        except OSError as ex:
            return {"error": f"scan failed to start: {ex}"}
        try:
            d = json.loads(report.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            tail = ((r.stderr or "") + (r.stdout or "")).strip().splitlines()
            return {"error": (tail[-1] if tail else f"scan exited {r.returncode}")[:240]}
        if not isinstance(d, dict):
            return {"error": "scan report is not a JSON object"}
        findings = []
        for f in d.get("findings") or []:
            item = _extract_finding(f)
            if item is not None:
                findings.append(item)
        incomplete_reason = _scan_incompleteness(d)
        return {
            "verdict": d.get("verdict") or "unknown",
            "counts": d.get("counts") if isinstance(d.get("counts"), dict) else {},
            "findings": findings,
            "incomplete": bool(incomplete_reason),
            "reason": incomplete_reason,
        }
    finally:
        shutil.rmtree(outdir, ignore_errors=True)


def cmd_audit_skills(a):
    max_skills = int(getattr(a, "max_skills", 100))
    if max_skills < 1:
        print("audit-skills: --max-skills must be greater than 0", file=sys.stderr)
        return 1
    root = Path(getattr(a, "root", "."))
    if not getattr(a, "skills_root", None) and not root.is_dir():
        print(f"audit-skills: root is not a directory: {a.root}", file=sys.stderr)
        return 1
    for raw in getattr(a, "skills_root", None) or []:
        if not Path(raw).is_dir():
            print(f"audit-skills: skills root is not a directory: {raw}", file=sys.stderr)
            return 2

    notes: list[str] = []
    roots = _discover_roots(a, notes)
    skills, discovery_incomplete = _enumerate_skills(roots, max_skills, notes)

    no_state = bool(getattr(a, "no_state", False))
    state_path = None
    if not no_state:
        explicit = getattr(a, "state", None)
        state_path = Path(explicit) if explicit else _default_state_path()
        state = _load_state(state_path, notes)
    else:
        state = {"version": STATE_VERSION, "skills": {}}
    previous_skills = state.get("skills") or {}

    jobs = int(getattr(a, "jobs", 2) or 1)
    jobs = max(1, min(jobs, 8))
    max_skill_bytes = int(getattr(a, "max_skill_bytes", DEFAULT_MAX_SKILL_BYTES))
    max_skill_files = int(getattr(a, "max_skill_files", DEFAULT_MAX_SKILL_FILES))

    def work(skill):
        try:
            files, total, over = _preflight_tree(skill["dir"], max_skill_bytes, max_skill_files)
            reason = (
                "skill tree exceeds --max-skill-bytes/--max-skill-files "
                f"({total} bytes, {files} files)"
            )
            if over:
                return skill, None, {"skipped": True, "reason": reason}, []
            digest = _skill_digest(skill["dir"], max_skill_bytes, max_skill_files)
            if digest is None:
                return skill, None, {"skipped": True, "reason": reason}, []
            res = _scan_skill(skill["dir"], a)
            members = _skill_members(skill["dir"])
            return skill, digest, res, members
        except Exception as ex:
            return skill, None, {"error": _safe_text(f"{type(ex).__name__}: {ex}", 200)}, []

    results = []
    if skills:
        with ThreadPoolExecutor(max_workers=jobs) as pool:
            for skill, digest, res, members in pool.map(work, skills):
                results.append((skill, digest, res, members))

    scanned_at = _now()
    out_skills = []
    new_state_skills = {}
    members_by_path = {}
    for skill, digest, res, members in results:
        abs_path = skill["path"]
        members_by_path[abs_path] = members
        if res.get("skipped"):
            reason = res["reason"]
            out_skills.append(
                {
                    "name": skill["name"],
                    "path": abs_path,
                    "root": skill["root"],
                    "digest": None,
                    "verdict": "unknown",
                    "counts": {},
                    "findings": [],
                    "changed": False,
                    "new": False,
                    "regression": False,
                    "previous_digest": None,
                    "previous_verdict": None,
                    "skipped": True,
                    "reason": reason,
                }
            )
            notes.append(f"skipped {skill['name']} ({abs_path}): {reason}")
            continue
        prev = previous_skills.get(abs_path)
        prev = prev if isinstance(prev, dict) else None
        prev_digest = prev.get("digest") if prev else None
        prev_verdict = prev.get("verdict") if prev else None
        is_new = prev is None
        changed = bool(prev_digest is not None and prev_digest != digest)
        verdict = res.get("verdict") if not res.get("error") else "unknown"
        incomplete = bool(res.get("incomplete")) and not res.get("error")
        incomplete_reason = res.get("reason") if incomplete else None
        if incomplete and verdict != "RED":
            verdict = "YELLOW"
        regression = False
        if (
            changed
            and prev_verdict in RANK
            and verdict in RANK
            and RANK[verdict] > RANK[prev_verdict]
        ):
            regression = True
        entry = {
            "name": skill["name"],
            "path": abs_path,
            "root": skill["root"],
            "digest": digest,
            "verdict": verdict,
            "counts": res.get("counts") or {},
            "findings": res.get("findings") or [],
            "changed": changed,
            "new": is_new,
            "regression": regression,
            "previous_digest": prev_digest,
            "previous_verdict": prev_verdict,
        }
        if res.get("error"):
            entry["error"] = res["error"]
            notes.append(f"scan error for {skill['name']} ({abs_path}): {res['error']}")
        else:
            entry["incomplete"] = incomplete
            if incomplete:
                reason = incomplete_reason or "scan incomplete"
                entry["reason"] = reason
                notes.append(f"scan incomplete for {skill['name']} ({abs_path}): {reason}")
            new_state_skills[abs_path] = {
                "digest": digest,
                "verdict": verdict,
                "scanned_at": scanned_at,
            }
        out_skills.append(entry)

    if not no_state and state_path is not None and new_state_skills:
        merged = dict(previous_skills)
        merged.update(new_state_skills)
        _write_state(state_path, {"version": STATE_VERSION, "skills": merged}, notes)

    _mirror_skill_observations(a, out_skills, members_by_path, notes)

    known = [s["verdict"] for s in out_skills if s["verdict"] in RANK]
    if "RED" in known:
        worst = "RED"
    elif (
        "YELLOW" in known
        or discovery_incomplete
        or any(s.get("incomplete") for s in out_skills)
        or any(s["verdict"] == "unknown" for s in out_skills)
    ):
        # Fail closed: incomplete discovery, incomplete scans, skipped skills and scan
        # errors all mean coverage is unproven.
        worst = "YELLOW"
    else:
        worst = "GREEN"
    counts = {
        "skills": len(out_skills),
        "red": sum(1 for s in out_skills if s["verdict"] == "RED"),
        "yellow": sum(1 for s in out_skills if s["verdict"] == "YELLOW"),
        "green": sum(1 for s in out_skills if s["verdict"] == "GREEN"),
        "skipped": sum(1 for s in out_skills if s.get("skipped")),
        "unknown": sum(1 for s in out_skills if s["verdict"] == "unknown"),
        "changed": sum(1 for s in out_skills if s["changed"]),
        "regressions": sum(1 for s in out_skills if s["regression"]),
        "findings": sum(len(s["findings"]) for s in out_skills),
    }
    meta = {
        "root": str(getattr(a, "root", ".")),
        "roots": [str(p) for p in roots],
        "max_skills": max_skills,
        "max_skill_bytes": max_skill_bytes,
        "max_skill_files": max_skill_files,
        "state": str(state_path) if (not no_state and state_path is not None) else None,
        "scanned_at": scanned_at,
        "discovery_incomplete": discovery_incomplete,
    }
    summary = {
        "version": VERSION,
        "kind": "audit-skills",
        "verdict": worst,
        "skills": out_skills,
        "counts": counts,
        "notes": notes,
        "meta": meta,
    }
    if getattr(a, "json", None):
        Path(a.json).write_text(json.dumps(summary, indent=2), encoding="utf-8")

    use_color = not getattr(a, "no_color", False)
    C = (lambda code, s: f"\033[{code}m{s}\033[0m") if use_color else (lambda code, s: s)
    vc = {"RED": "1;41;97", "YELLOW": "1;43;30", "GREEN": "1;42;30"}.get(worst, "1")
    print(
        f"repobeagle audit-skills: {len(out_skills)} skill(s) — "
        f"{C(vc, worst)}  changed {counts['changed']}, regressions {counts['regressions']}, "
        f"skipped {counts['skipped']}"
    )
    for s in out_skills:
        tags = []
        if s["changed"]:
            tags.append("CHANGED")
        if s["regression"]:
            tags.append("REGRESSION")
        tag_s = ("  " + " ".join(tags)) if tags else ""
        if s.get("skipped"):
            label = "SKIPPED"
            svc = "1;43;30"
        else:
            label = s["verdict"]
            svc = {"RED": "1;41;97", "YELLOW": "1;43;30", "GREEN": "1;42;30"}.get(label, "1")
        digest_s = _safe_text(s.get("digest") or "-", 64)[:12]
        print(
            f"  {C(svc, label):<12} {_safe_text(s['name'], SKILL_NAME_MAX)}  "
            f"{_safe_text(s['path'], 400)}  {digest_s}  "
            f"{len(s['findings'])} finding(s){tag_s}"
        )
        if s.get("skipped"):
            print(f"      reason: {_safe_text(s['reason'], 400)}")
        if s.get("incomplete") and s.get("reason"):
            print(f"      incomplete: {_safe_text(s['reason'], 400)}")
        if s.get("error"):
            print(f"      scan? {_safe_text(s['error'], 400)}")
        if s["verdict"] != "GREEN" and s["findings"]:
            for f in s["findings"][:5]:
                sev = _safe_text(f.get("severity") or "?", 32)
                rule = _safe_text(f.get("rule") or "?", 120)
                title = _safe_text(f.get("title") or "", 240)
                line = f.get("line")
                loc = _safe_text(f"{f.get('file') or '?'}:{line if line is not None else '?'}", 300)
                print(f"      [{sev}] {rule} {title}  {loc}")
    for n in notes[:20]:
        print(f"  note: {_safe_text(n, 400)}")
    if len(notes) > 20:
        print(f"  note: ... {len(notes) - 20} more")
    return {"RED": 2, "YELLOW": 1, "GREEN": 0}.get(worst, 1)

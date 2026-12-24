"""Resolve skills.sh pages and skills CLI sources to scannable targets.

skills.sh is a directory: a page URL identifies the source a skill comes from.
The skills CLI (`npx skills add <source>`) has its own grammar; this module mirrors
the subset RepoBeagle can scan and refuses everything else instead of guessing.
"""

from __future__ import annotations

import os
import re
import urllib.parse
from dataclasses import dataclass
from pathlib import Path

SKILLS_SH_HOSTS = frozenset({"skills.sh", "www.skills.sh"})
SKILLS_SH_RESERVED = frozenset(
    {
        "about",
        "agent",
        "agents",
        "api",
        "audit",
        "audits",
        "b",
        "contact",
        "docs",
        "hot",
        "login",
        "new",
        "official",
        "p",
        "packs",
        "privacy",
        "search",
        "settings",
        "site",
        "terms",
        "topic",
        "topics",
        "trending",
    }
)
SKILLS_HOST_RE = re.compile(
    r"^(?=.{4,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+"
    r"(?:[a-z]{2,63}|xn--[a-z0-9-]{2,59})$"
)
SKILL_NAME_RE = re.compile(r"^(?!.*--)[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?$")
SKILL_SEGMENT_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,100}$")
GITHUB_OWNER_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9-]{0,38}$")
GITHUB_REPO_RE = re.compile(r"^[A-Za-z0-9._-]{1,100}$")
VERSION_PIN_RE = re.compile(r"^v?\d+(?:\.\d+)+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$")
COMMIT_SHA_RE = re.compile(r"^[0-9a-fA-F]{40}$")
REF_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/@^~+-]*$")
CONTROL_RE = re.compile(r"[\x00-\x1f\x7f]")
WELL_KNOWN_KINDS = ("agent-skills", "skills")
HOSTED_ARTIFACT_HOSTS = frozenset(
    {"raw.githubusercontent.com", "codeload.github.com", "objects.githubusercontent.com"}
)
ARTIFACT_SUFFIXES = (
    ".md",
    ".markdown",
    ".zip",
    ".tar",
    ".tar.gz",
    ".tgz",
    ".tar.bz2",
    ".tbz2",
    ".tar.xz",
    ".txz",
    ".gz",
    ".bz2",
    ".xz",
    ".7z",
    ".rar",
    ".skill",
    ".json",
    ".yaml",
    ".yml",
)
SOURCE_ALIASES = {
    "coinbase/agentWallet": "coinbase/agentic-wallet-skills",
    "vercel-labs/vercel-skills": "vercel-labs/agent-skills",
}


class SkillsSourceError(ValueError):
    """A skills.sh page or skills CLI source cannot be resolved safely."""


@dataclass(frozen=True)
class SkillsSource:
    original: str
    target: str
    kind: str
    ref: str | None = None
    selector: str | None = None


def _split_segments(path: str) -> list[str]:
    raw = path.strip("/")
    if not raw:
        return []
    parts = raw.split("/")
    if any(not p or p in (".", "..") or CONTROL_RE.search(p) for p in parts):
        raise SkillsSourceError(f"invalid path {path!r}")
    decoded = []
    for p in parts:
        try:
            value = urllib.parse.unquote(p, errors="strict")
        except (UnicodeDecodeError, ValueError) as ex:
            raise SkillsSourceError(f"invalid path segment {p!r}") from ex
        if (
            not value
            or value in (".", "..")
            or "/" in value
            or "\\" in value
            or CONTROL_RE.search(value)
        ):
            raise SkillsSourceError(f"invalid path segment {p!r}")
        decoded.append(value)
    return decoded


def skills_sh_target(value: str) -> tuple[str, str, str | None] | None:
    """Resolve a skills.sh page URL or shorthand to ('github', 'owner/repo', selector) or
    ('url', well-known skill URL, None).

    Returns None when the value is not a skills.sh target. Raises SkillsSourceError
    for a skills.sh URL that is not a supported skill or site page.
    """
    t = str(value).strip()
    if not t:
        return None
    low = t.lower()
    if low.startswith(("http://", "https://")):
        try:
            probe = urllib.parse.urlsplit(t)
            probe_host = (probe.hostname or "").lower().rstrip(".")
        except ValueError:
            probe_host = ""
        if probe_host not in SKILLS_SH_HOSTS:
            return None
        if probe.scheme.lower() != "https":
            raise SkillsSourceError(f"skills.sh target {value!r} must use https://")
        url = t
    elif low.startswith(("skills.sh/", "www.skills.sh/")):
        url = "https://" + t
    elif low.rstrip("/") in (
        "https://skills.sh",
        "https://www.skills.sh",
        "skills.sh",
        "www.skills.sh",
    ):
        raise SkillsSourceError(
            "skills.sh root is the skill directory, not a skill; use "
            "https://skills.sh/<owner>/<repo>[/<skill>] or https://skills.sh/site/<host>/<skill>"
        )
    else:
        return None
    if "?" in url or "#" in url:
        raise SkillsSourceError(f"skills.sh target {value!r} must not include a query or fragment")
    try:
        u = urllib.parse.urlsplit(url)
        port = u.port
    except ValueError as ex:
        raise SkillsSourceError(f"invalid skills.sh target {value!r}") from ex
    host = (u.hostname or "").lower()
    if (
        u.scheme.lower() != "https"
        or host not in SKILLS_SH_HOSTS
        or u.username
        or u.password
        or port is not None
        or u.netloc.lower() != host
    ):
        raise SkillsSourceError(f"invalid skills.sh target {value!r}")
    try:
        parts = _split_segments(u.path)
    except SkillsSourceError as ex:
        raise SkillsSourceError(f"invalid skills.sh target {value!r}: {ex}") from ex
    if not parts:
        raise SkillsSourceError(
            "skills.sh root is the skill directory, not a skill; use "
            "https://skills.sh/<owner>/<repo>[/<skill>] or https://skills.sh/site/<host>/<skill>"
        )
    first = parts[0].lower()
    if first == "site":
        if len(parts) != 3:
            raise SkillsSourceError(
                f"skills.sh site page {value!r} must be https://skills.sh/site/<host>/<skill>"
            )
        site_host = parts[1].lower()
        skill = parts[2]
        if not SKILLS_HOST_RE.fullmatch(site_host) or site_host.endswith(".local"):
            raise SkillsSourceError(f"invalid skills.sh site host {parts[1]!r}")
        if not SKILL_NAME_RE.fullmatch(skill):
            raise SkillsSourceError(f"invalid skills.sh skill name {skill!r}")
        return "url", f"https://{site_host}/.well-known/agent-skills/{skill}", None
    if first == "p":
        raise SkillsSourceError(
            "skills.sh packs are not supported yet; scan the individual skill source"
        )
    if len(parts) in (2, 3) and first not in SKILLS_SH_RESERVED:
        owner, repo = parts[0], parts[1]
        selector = parts[2] if len(parts) == 3 else None
        if selector is not None and not SKILL_SEGMENT_RE.fullmatch(selector):
            raise SkillsSourceError(f"invalid skills.sh skill name {selector!r}")
        if (
            GITHUB_OWNER_RE.fullmatch(owner)
            and GITHUB_REPO_RE.fullmatch(repo)
            and repo not in (".", "..")
        ):
            return "github", f"{owner}/{repo}", selector
    raise SkillsSourceError(
        f"skills.sh page {value!r} is not a skill or site skill; use "
        "https://skills.sh/<owner>/<repo>[/<skill>] or https://skills.sh/site/<host>/<skill>"
    )


_SKILL_SKIP_DIRS = {
    ".git",
    "node_modules",
    ".venv",
    "venv",
    "__pycache__",
    ".tox",
    "dist",
    "build",
    "target",
    ".mypy_cache",
}


def _frontmatter_name(manifest: Path) -> str | None:
    try:
        text = manifest.read_text(encoding="utf-8", errors="replace")[:4096]
    except OSError:
        return None
    if not text.startswith("---"):
        return None
    end = text.find("\n---", 3)
    head = text[3:end] if end != -1 else text[3:]
    for line in head.splitlines():
        if line.strip().lower().startswith("name:"):
            return line.split(":", 1)[1].strip().strip("\"'") or None
    return None


def _skill_dirs(root: Path) -> dict[str, str | None]:
    found: dict[str, str | None] = {}
    seen = 0
    for dp, dns, fns in os.walk(root):
        dns[:] = [d for d in dns if d not in _SKILL_SKIP_DIRS and not (Path(dp) / d).is_symlink()]
        seen += 1
        if seen > 20000:
            break
        if "SKILL.md" in fns or "skill.md" in fns:
            p = Path(dp)
            rel = "." if p == root else p.relative_to(root).as_posix()
            manifest = p / ("SKILL.md" if "SKILL.md" in fns else "skill.md")
            found[rel] = _frontmatter_name(manifest)
    return found


def resolve_skill_scope(root: str | Path, selectors: list[str]) -> dict:
    """Resolve skill selectors to directories; keeps the verdict repo-wide and tags findings."""
    root = Path(root)
    dirs = _skill_dirs(root)
    out: dict = {
        "selectors": [str(s) for s in selectors],
        "resolved": [],
        "ambiguous": [],
        "unresolved": [],
        "skill_dirs": sorted(dirs),
    }
    for sel in selectors:
        raw = str(sel).strip()
        norm = raw
        while norm.startswith("./"):
            norm = norm[2:]
        norm = norm.strip("/")
        if not norm or ".." in norm.split("/"):
            out["unresolved"].append({"selector": raw, "reason": "invalid selector"})
            continue
        direct = root / norm
        if direct.is_dir() and (direct / "SKILL.md").is_file():
            out["resolved"].append({"selector": raw, "path": norm})
            continue
        if direct.is_file() and direct.name.lower() == "skill.md":
            parent = direct.parent.relative_to(root).as_posix()
            out["resolved"].append({"selector": raw, "path": "." if parent == "." else parent})
            continue
        matches = []
        for rel, name in dirs.items():
            base = Path(rel).name if rel != "." else ""
            if rel == norm or base == norm or (name and name == norm):
                matches.append(rel)
        if len(matches) == 1:
            out["resolved"].append({"selector": raw, "path": matches[0]})
        elif len(matches) > 1:
            out["ambiguous"].append({"selector": raw, "matches": sorted(matches)[:10]})
        else:
            out["unresolved"].append({"selector": raw, "reason": "no skill directory matched"})
    return out


def _valid_ref(ref: str | None) -> str | None:
    if ref is None:
        return None
    if not REF_RE.fullmatch(ref):
        raise SkillsSourceError(f"invalid git revision {ref!r}")
    return ref


def _parse_fragment(fragment: str) -> tuple[str | None, str | None]:
    if not fragment:
        return None, None
    try:
        decoded = urllib.parse.unquote(fragment, errors="strict")
    except (UnicodeDecodeError, ValueError) as ex:
        raise SkillsSourceError("invalid source fragment") from ex
    if CONTROL_RE.search(decoded):
        raise SkillsSourceError("invalid source fragment")
    if "@" in decoded:
        ref, selector = decoded.split("@", 1)
        return _valid_ref(ref or None), selector or None
    return _valid_ref(decoded), None


def _is_version_pin(value: str) -> bool:
    return bool(VERSION_PIN_RE.fullmatch(value) or COMMIT_SHA_RE.fullmatch(value))


def _is_local_path(source: str) -> bool:
    return bool(
        os.path.isabs(source)
        or source in (".", "..")
        or source.startswith(("./", "../"))
        or re.match(r"^[A-Za-z]:[/\\]", source)
    )


def _looks_like_artifact(name: str) -> bool:
    low = name.lower().rstrip("/")
    return any(low.endswith(suffix) for suffix in ARTIFACT_SUFFIXES)


def _validate_selector(selector: str | None) -> str | None:
    if selector is None:
        return None
    if (
        not selector
        or CONTROL_RE.search(selector)
        or selector in (".", "..")
        or any(part in ("", ".", "..") for part in selector.split("/"))
    ):
        raise SkillsSourceError(f"invalid skill selector {selector!r}")
    return selector


def _resolve_local(source: str, cwd: str | None) -> SkillsSource:
    if CONTROL_RE.search(source):
        raise SkillsSourceError("local skill path contains a control character")
    path = Path(source)
    if not path.is_absolute():
        path = Path(cwd or os.getcwd()) / path
    if not path.exists():
        raise SkillsSourceError(f"local skill path not found: {source!r}")
    return SkillsSource(source, str(path.resolve()), "local")


def _resolve_github_shorthand(
    source: str,
    base: str,
    fragment_ref: str | None,
    fragment_selector: str | None,
    env: dict[str, str],
) -> SkillsSource:
    if "@" in base:
        before_at, suffix = base.split("@", 1)
    else:
        before_at, suffix = base, None
    owner, sep, rest = before_at.partition("/")
    if not sep or not rest:
        raise SkillsSourceError(f"invalid GitHub source {source!r}: use owner/repo")
    repo_part, slash, subpath = rest.partition("/")
    repo = repo_part[:-4] if repo_part.lower().endswith(".git") else repo_part
    if not GITHUB_OWNER_RE.fullmatch(owner) or not GITHUB_REPO_RE.fullmatch(repo):
        raise SkillsSourceError(f"invalid GitHub source {source!r}: use owner/repo")
    if repo in (".", ".."):
        raise SkillsSourceError(f"invalid GitHub source {source!r}: use owner/repo")
    if slash:
        _validate_selector(subpath)
    if suffix is not None:
        if not suffix:
            raise SkillsSourceError(f"empty @ suffix in source {source!r}")
        if _is_version_pin(suffix):
            ref = _valid_ref(suffix)
            selector = fragment_selector or (subpath if slash else None)
        else:
            ref = fragment_ref
            selector = suffix
    else:
        ref = fragment_ref
        selector = fragment_selector or (subpath if slash else None)
    if fragment_ref and suffix is not None and _is_version_pin(suffix) and fragment_ref != suffix:
        raise SkillsSourceError(f"conflicting revisions in source {source!r}")
    selector = _validate_selector(selector)
    gh_host = (env.get("GH_HOST") or "").strip().lower()
    if gh_host and gh_host != "github.com":
        raise SkillsSourceError(
            f"GH_HOST={gh_host!r} is set; pass the full repository URL instead of {source!r}"
        )
    return SkillsSource(
        source,
        f"https://github.com/{owner}/{repo}.git",
        "github",
        ref,
        selector,
    )


def _resolve_url(
    source: str,
    parsed: urllib.parse.SplitResult,
    fragment_ref: str | None,
    fragment_selector: str | None,
    env: dict[str, str],
) -> SkillsSource:
    scheme = parsed.scheme.lower()
    if scheme not in ("http", "https"):
        raise SkillsSourceError(f"unsupported source URL scheme {parsed.scheme!r}")
    try:
        host = (parsed.hostname or "").lower()
        port = parsed.port
    except ValueError as ex:
        raise SkillsSourceError(f"invalid source URL {source!r}") from ex
    if not host:
        raise SkillsSourceError(f"source URL {source!r} has no host")
    if parsed.username or parsed.password or port is not None:
        raise SkillsSourceError(f"source URL {source!r} must not include credentials or a port")
    if host in HOSTED_ARTIFACT_HOSTS:
        raise SkillsSourceError(
            f"{source!r} is a direct download URL; download it and scan the file or archive"
        )
    path = parsed.path or "/"
    try:
        segments = _split_segments(path)
    except SkillsSourceError as ex:
        raise SkillsSourceError(f"invalid source URL {source!r}: {ex}") from ex
    if host in ("github.com", "www.github.com"):
        if parsed.query:
            raise SkillsSourceError(f"GitHub source URL {source!r} must not include a query")
        if len(segments) < 2:
            raise SkillsSourceError(f"GitHub source URL {source!r} needs /owner/repo")
        owner, raw_repo = segments[0], segments[1]
        repo = raw_repo[:-4] if raw_repo.lower().endswith(".git") else raw_repo
        if not GITHUB_OWNER_RE.fullmatch(owner) or not GITHUB_REPO_RE.fullmatch(repo):
            raise SkillsSourceError(f"invalid GitHub source URL {source!r}")
        ref = fragment_ref
        selector = fragment_selector
        if len(segments) > 2:
            if segments[2] != "tree" or len(segments) < 4:
                raise SkillsSourceError(
                    f"{source!r} is a GitHub file/archive URL; "
                    "download and scan the file or archive"
                )
            tree_ref = segments[3]
            if tree_ref in (".", "..") or tree_ref.startswith("-"):
                raise SkillsSourceError(f"invalid GitHub tree ref in {source!r}")
            ref = _valid_ref(tree_ref)
            selector = "/".join(segments[4:]) or selector
        selector = _validate_selector(selector)
        return SkillsSource(
            source, f"https://github.com/{owner}/{repo}.git", "github", ref, selector
        )
    if host in ("gitlab.com", "www.gitlab.com"):
        if parsed.query:
            raise SkillsSourceError(f"GitLab source URL {source!r} must not include a query")
        dash = segments.index("-") if "-" in segments else -1
        repo_segments = segments if dash < 0 else segments[:dash]
        if len(repo_segments) < 2:
            raise SkillsSourceError(f"GitLab source URL {source!r} needs /owner/repo")
        ref = fragment_ref
        selector = fragment_selector
        if dash >= 0:
            if len(segments) < dash + 4 or segments[dash + 1] != "tree":
                raise SkillsSourceError(
                    f"{source!r} is a GitLab file/archive URL; "
                    "download and scan the file or archive"
                )
            ref = _valid_ref(segments[dash + 2])
            selector = "/".join(segments[dash + 3 :]) or selector
        repo_path = "/".join(repo_segments)
        if repo_path.lower().endswith(".git"):
            repo_path = repo_path[:-4]
        selector = _validate_selector(selector)
        return SkillsSource(source, f"https://gitlab.com/{repo_path}.git", "git", ref, selector)
    if host == "dev.azure.com":
        if "_git" not in segments:
            raise SkillsSourceError(f"Azure Repos source URL {source!r} needs /_git/<repo>")
        git_index = segments.index("_git")
        if git_index + 1 >= len(segments):
            raise SkillsSourceError(f"Azure Repos source URL {source!r} needs /_git/<repo>")
        repo = segments[git_index + 1]
        repo = repo[:-4] if repo.lower().endswith(".git") else repo
        clone_path = "/".join([*segments[:git_index], "_git", repo])
        query = urllib.parse.parse_qs(parsed.query, keep_blank_values=False)
        version = (query.get("version") or [""])[0]
        ref = fragment_ref
        if version[:2].upper() in ("GB", "GT") and len(version) > 2:
            ref = _valid_ref(version[2:])
        selector = fragment_selector
        path_param = (query.get("path") or [""])[0]
        if path_param:
            selector = path_param.lstrip("/")
        selector = _validate_selector(selector)
        return SkillsSource(source, f"https://dev.azure.com/{clone_path}", "git", ref, selector)
    clean = urllib.parse.urlunsplit((parsed.scheme, parsed.netloc, parsed.path, parsed.query, ""))
    if host in SKILLS_SH_HOSTS:
        if "/.well-known/" in path:
            well_known = well_known_target(clean)
            if well_known is not None:
                return SkillsSource(clean, well_known, "wellknown")
        raise SkillsSourceError(
            f"{source!r} is a skills.sh page, not an install source; use the install command "
            "shown on the page (e.g. npx skills add <owner/repo> or https://<host>)"
        )
    if "/.well-known/" in path:
        well_known = well_known_target(clean)
        if well_known is None:
            raise SkillsSourceError(
                f"unsupported well-known URL {source!r}: use "
                "https://<host>/.well-known/agent-skills/<skill>"
            )
        if scheme != "https":
            raise SkillsSourceError(f"well-known skill URL {source!r} must use https://")
        if fragment_ref or fragment_selector:
            raise SkillsSourceError(f"well-known skill URL {source!r} must not include a fragment")
        return SkillsSource(clean, well_known, "wellknown")
    if path.lower().endswith(".git"):
        if scheme != "https":
            raise SkillsSourceError(f"git source URL {source!r} must use https://")
        return SkillsSource(source, source.split("#", 1)[0], "git", fragment_ref, fragment_selector)
    if scheme != "https":
        raise SkillsSourceError(f"skills source URL {source!r} must use https://")
    if parsed.query:
        raise SkillsSourceError(
            f"skills source URL {source!r} with a query is a direct download; download and scan it"
        )
    if not SKILLS_HOST_RE.fullmatch(host):
        raise SkillsSourceError(f"invalid skills source host {host!r}")
    if path not in ("", "/"):
        if _looks_like_artifact(path):
            raise SkillsSourceError(
                f"{source!r} is a direct skill file or archive URL; "
                "download it and scan the file or archive"
            )
        raise SkillsSourceError(
            f"{source!r} is an ambiguous skill source URL; use a bare domain, "
            "https://<host>/.well-known/agent-skills/<skill>, or download and scan the file"
        )
    return SkillsSource(
        source,
        f"https://{host}/.well-known/agent-skills/",
        "wellknown",
        fragment_ref,
        fragment_selector,
    )


def well_known_target(value: str) -> str | None:
    """Canonical https well-known skill URL for an explicit /.well-known/ URL, else None."""
    try:
        u = urllib.parse.urlsplit(str(value).strip())
        port = u.port
    except ValueError:
        return None
    if (
        u.scheme not in ("https", "http")
        or not u.hostname
        or u.username
        or u.password
        or port is not None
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
    host = (u.hostname or "").lower()
    if u.scheme == "http":
        base = f"http://{host}{prefix}"
    else:
        base = f"https://{host}{prefix}"
    return f"{base}/.well-known/{kind}" + (f"/{skill}" if skill else "")


def resolve_skills_source(
    source: str, *, cwd: str | None = None, env: dict[str, str] | None = None
) -> SkillsSource:
    """Resolve one skills CLI source string to a scan target; raise on anything unsupported."""
    env = env if env is not None else dict(os.environ)
    raw = str(source).strip()
    if not raw:
        raise SkillsSourceError("empty skill source")
    if CONTROL_RE.search(raw):
        raise SkillsSourceError("skill source contains a control character")
    if _is_local_path(raw):
        return _resolve_local(raw, cwd)
    if any(ch.isspace() for ch in raw):
        raise SkillsSourceError(f"skill source {source!r} contains whitespace")
    base = raw
    fragment_ref = fragment_selector = None
    if "#" in raw:
        before, fragment = raw.split("#", 1)
        git_like = (
            "github:",
            "gitlab:",
            "git@",
            "ssh://",
            "git://",
            "http://",
            "https://",
        )
        if before.startswith(git_like) or ("/" in before and not before.startswith(("./", "../"))):
            base = before
            fragment_ref, fragment_selector = _parse_fragment(fragment)
        else:
            raise SkillsSourceError(f"source {source!r} does not accept a #fragment")
    base = SOURCE_ALIASES.get(base, base)
    low = base.lower()
    if low.startswith("github:"):
        return _resolve_github_shorthand(
            raw, base[len("github:") :], fragment_ref, fragment_selector, env
        )
    if low.startswith("gitlab:"):
        rest = base[len("gitlab:") :].strip("/")
        if not rest or any(p in ("", ".", "..") for p in rest.split("/")):
            raise SkillsSourceError(f"invalid GitLab source {source!r}")
        if rest.lower().endswith(".git"):
            rest = rest[:-4]
        return SkillsSource(
            raw,
            f"https://gitlab.com/{rest}.git",
            "git",
            fragment_ref,
            _validate_selector(fragment_selector),
        )
    if low.startswith(("git@", "ssh://", "git://", "file://")):
        return SkillsSource(raw, base, "git", fragment_ref, _validate_selector(fragment_selector))
    if low.startswith(("http://", "https://")):
        try:
            parsed = urllib.parse.urlsplit(base)
        except ValueError as ex:
            raise SkillsSourceError(f"invalid source URL {source!r}") from ex
        return _resolve_url(raw, parsed, fragment_ref, fragment_selector, env)
    if "/" not in base and SKILLS_HOST_RE.fullmatch(low) and not low.endswith(".git"):
        if _looks_like_artifact(low):
            raise SkillsSourceError(
                f"{source!r} is a direct skill file or archive; download it and scan it directly"
            )
        if fragment_ref or fragment_selector:
            raise SkillsSourceError(f"bare domain source {source!r} does not accept a fragment")
        return SkillsSource(raw, f"https://{low}/.well-known/agent-skills/", "wellknown")
    if "/" in base:
        return _resolve_github_shorthand(raw, base, fragment_ref, fragment_selector, env)
    raise SkillsSourceError(f"unsupported skill source {source!r}")

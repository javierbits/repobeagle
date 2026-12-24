"""Target shorthand resolution for CLI commands.

Shorthand is a convenience over the explicit forms, never a second meaning:

* ``owner/repo``, ``github:owner/repo`` and ``github.com/owner/repo`` are GitHub
  repositories (the explicit form is an https git URL).
* ``hf:owner/model`` (optionally ``datasets/`` or ``spaces/``) is a Hugging Face
  repository URL for ``scan`` and an ``hf://`` model URI for ``get``.
* ``npm:pkg@version``, ``pypi:pkg==version``, ``docker:registry/repo:tag`` and
  ``oci:registry/repo:tag`` are artifact URI shorthands for ``get``.
* Existing local paths stay local. A bare ``owner/repo`` that also exists on disk
  is rejected as ambiguous rather than silently choosing a target.

Every helper rejects option-shaped values, control characters and traversal
segments before a caller sees them.
"""

from __future__ import annotations

import os
import re
import urllib.parse
from dataclasses import dataclass

from .skills_source import SkillsSourceError, skills_sh_target

GITHUB_OWNER_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,38}$")
GITHUB_NAME_RE = re.compile(r"^[A-Za-z0-9_.-]{1,100}$")
SLUG_RE = re.compile(r"^([A-Za-z0-9][A-Za-z0-9_.-]{0,38})/([A-Za-z0-9_.-]{1,100})$")
HF_PART_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,95}$")
OCI_REGISTRY_RE = re.compile(r"^[A-Za-z0-9.-]+(?::\d+)?$")
OCI_REPO_RE = re.compile(r"^[a-z0-9]+(?:[._/-][a-z0-9]+)*$")
CONTROL_RE = re.compile(r"[\x00-\x1f\x7f]")
HF_TYPES = ("datasets", "dataset", "spaces", "space", "studios")

GET_SCHEMES = (
    "hf",
    "huggingface",
    "modelscope",
    "openface",
    "npm",
    "pypi",
    "cargo",
    "oci",
    "git",
)


class TargetError(ValueError):
    """A target cannot be resolved unambiguously."""


@dataclass(frozen=True)
class ResolvedTarget:
    value: str
    kind: str
    note: str = ""
    selector: str | None = None


def _clean(raw, *, allow_spaces: bool = False) -> str:
    if not isinstance(raw, str):
        raise TargetError("target must be a string")
    value = raw.strip()
    if not value:
        raise TargetError("target is empty")
    if CONTROL_RE.search(value):
        raise TargetError("target contains a control character")
    if not allow_spaces and any(ch.isspace() for ch in value):
        raise TargetError(f"target {raw!r} contains whitespace")
    if value.startswith("-"):
        raise TargetError(
            f"target {raw!r} starts with '-' and looks like an option; use ./{value} or the explicit scheme"
        )
    return value


def _valid_github(slug: str) -> str | None:
    slug = slug.rstrip("/")
    if slug.endswith(".git"):
        slug = slug[:-4]
    m = SLUG_RE.fullmatch(slug)
    if not m:
        return None
    owner, name = m.group(1), m.group(2)
    if owner in (".", "..") or name in (".", ".."):
        return None
    if not GITHUB_OWNER_RE.fullmatch(owner) or not GITHUB_NAME_RE.fullmatch(name):
        return None
    return f"{owner}/{name}"


def looks_like_github_slug(value: str) -> bool:
    try:
        cleaned = _clean(value, allow_spaces=True)
    except TargetError:
        return False
    return bool(SLUG_RE.fullmatch(cleaned) and _valid_github(cleaned))


def github_slug(value: str) -> str | None:
    """owner/repo for a GitHub shorthand or URL, else None."""
    try:
        t = _clean(value)
    except TargetError:
        return None
    try:
        sh = skills_sh_target(t)
    except SkillsSourceError:
        return None
    if sh is not None:
        kind, target, _selector = sh
        return target if kind == "github" else None
    for prefix in ("github://", "github:", "gh:"):
        if t.lower().startswith(prefix):
            return _valid_github(t[len(prefix) :])
    low = t.lower()
    for prefix in (
        "https://github.com/",
        "http://github.com/",
        "git+https://github.com/",
        "git@github.com:",
        "ssh://git@github.com/",
        "github.com/",
        "www.github.com/",
    ):
        if low.startswith(prefix):
            rest = t[len(prefix) :]
            rest = rest.split("#", 1)[0].split("?", 1)[0]
            if "/" not in rest:
                return None
            owner, _, name = rest.partition("/")
            if "/" in name:
                return None
            return _valid_github(f"{owner}/{name}")
    return _valid_github(t)


def _valid_hf_model_slug(slug: str) -> str | None:
    if not isinstance(slug, str) or slug.count("/") != 1:
        return None
    owner, name = slug.split("/", 1)
    if owner.lower() in HF_TYPES:
        return None
    if not (HF_PART_RE.fullmatch(owner) and HF_PART_RE.fullmatch(name)):
        return None
    return f"{owner}/{name}"


def valid_hf_model_slug(slug: str) -> str | None:
    """owner/model for an already-canonical Hugging Face model id, else None."""
    return _valid_hf_model_slug(slug)


def huggingface_slug(value: str) -> str | None:
    """owner/model for a Hugging Face model shorthand or canonical model URL, else None.

    Only model repositories are eligible: dataset/space/studio paths, extra path
    segments, credentials, query/fragment strings, plain HTTP and lookalike hosts
    return None rather than being guessed at.
    """
    try:
        t = _clean(value)
    except TargetError:
        return None
    low = t.lower()
    if low.startswith(("hf:", "huggingface:")):
        try:
            path = _hf_path(t)
        except TargetError:
            return None
        parts = path.split("/")
        if len(parts) == 2 and parts[1].lower().endswith(".git"):
            path = f"{parts[0]}/{parts[1][:-4]}"
        return _valid_hf_model_slug(path)
    if "://" not in t or "?" in t or "#" in t:
        return None
    try:
        u = urllib.parse.urlsplit(t)
        port = u.port
    except ValueError:
        return None
    host = (u.hostname or "").lower()
    if (
        u.scheme.lower() != "https"
        or host not in ("huggingface.co", "www.huggingface.co")
        or u.username
        or u.password
        or port is not None
        or u.netloc.lower() != host
    ):
        return None
    path = u.path
    if path.endswith("/"):
        path = path[:-1]
    if not path.startswith("/") or path.startswith("//"):
        return None
    parts = path[1:].split("/")
    if len(parts) != 2 or any(not p for p in parts):
        return None
    owner, name = parts
    if name.lower().endswith(".git"):
        name = name[:-4]
    return _valid_hf_model_slug(f"{owner}/{name}")


def _hf_path(value: str) -> str:
    t = _clean(value)
    low = t.lower()
    for prefix in ("hf://", "huggingface://", "hf:", "huggingface:"):
        if low.startswith(prefix):
            rest = t[len(prefix) :].strip("/")
            break
    else:
        raise TargetError(f"not a Hugging Face target: {value!r}")
    if not rest or ".." in rest.split("/") or "@" in rest or "?" in rest or "#" in rest:
        if "@" in rest:
            raise TargetError(
                "Hugging Face shorthand does not include a revision; use --revision (get) or --ref (scan)"
            )
        raise TargetError(f"invalid Hugging Face target {value!r}")
    parts = rest.split("/")
    if parts and parts[0].lower() in HF_TYPES:
        repo_type = parts.pop(0).lower()
        if repo_type in ("dataset", "datasets"):
            prefix = "datasets"
        elif repo_type in ("space", "spaces"):
            prefix = "spaces"
        else:
            prefix = "studios"
    else:
        prefix = ""
    if len(parts) != 2 or not all(HF_PART_RE.fullmatch(p) for p in parts):
        raise TargetError(
            f"invalid Hugging Face target {value!r}: use hf:owner/model or hf:datasets/owner/model"
        )
    return f"{prefix}/{'/'.join(parts)}" if prefix else "/".join(parts)


def _docker_to_oci(value: str, *, scheme: str) -> str:
    prefix = f"{scheme}://" if value.lower().startswith(f"{scheme}://") else f"{scheme}:"
    rest = value[len(prefix) :].strip()
    if not rest or rest.startswith("/") or ".." in rest.split("/") or CONTROL_RE.search(rest):
        raise TargetError(f"invalid {scheme} target {value!r}")
    if scheme == "oci":
        # OCI URIs require registry/repository; leave validation to the adapter.
        return "oci://" + rest
    if "@" in rest:
        name, digest = rest.rsplit("@", 1)
        if not re.fullmatch(r"sha256:[0-9a-f]{64}", digest):
            raise TargetError(f"invalid Docker digest {digest!r}")
        tag = None
    else:
        digest = None
        head, sep, tail = rest.rpartition("/")
        last = tail if sep else rest
        if ":" in last:
            name = (head + "/" if sep else "") + last.rsplit(":", 1)[0]
            tag = last.rsplit(":", 1)[1]
        else:
            name, tag = rest, "latest"
        if not tag:
            raise TargetError(f"invalid Docker tag in {value!r}")
    parts = name.split("/")
    if not name or any(p in ("", ".", "..") for p in parts):
        raise TargetError(f"invalid Docker reference {value!r}")
    first = parts[0]
    if "." in first or ":" in first or first == "localhost":
        if len(parts) < 2:
            raise TargetError(f"Docker reference {value!r} needs a repository after the registry")
        registry, repository = first, "/".join(parts[1:])
    else:
        registry = "docker.io"
        repository = "library/" + name if len(parts) == 1 else name
    if not OCI_REGISTRY_RE.fullmatch(registry) or not OCI_REPO_RE.fullmatch(repository):
        raise TargetError(f"invalid Docker reference {value!r}")
    suffix = f"@{digest}" if digest else f":{tag}"
    return f"oci://{registry}/{repository}{suffix}"


def normalize_get_target(raw) -> str:
    """Resolve an explicit URI or documented artifact shorthand for ``get``."""
    t = _clean(raw)
    low = t.lower()
    if "://" in t:
        scheme = low.split("://", 1)[0]
        if scheme == "docker":
            return _docker_to_oci(t, scheme="docker")
        if scheme == "huggingface":
            return "hf://" + _hf_path(t)
        if scheme == "oci":
            return _docker_to_oci(t, scheme="oci")
        if scheme in GET_SCHEMES or scheme.startswith("git+"):
            return t
        if scheme in ("http", "https"):
            slug = github_slug(t)
            if slug:
                return f"git://github.com/{slug}"
            raise TargetError(
                f"get does not fetch {scheme} URLs directly; use github:owner/repo, "
                "git+https://host/repo or an artifact scheme"
            )
        raise TargetError(
            f"unsupported scheme {scheme!r}; supported: {', '.join(GET_SCHEMES)} (or git+https://...)"
        )
    for prefix in ("github:", "gh:"):
        if low.startswith(prefix):
            slug = github_slug(t)
            if not slug:
                raise TargetError(f"invalid GitHub shorthand {raw!r}: use github:owner/repo")
            return f"git://github.com/{slug}"
    if low.startswith(("github.com/", "www.github.com/")):
        slug = github_slug(t)
        if not slug:
            raise TargetError(f"invalid GitHub target {raw!r}: use github:owner/repo")
        return f"git://github.com/{slug}"
    for prefix, scheme in (
        ("npm:", "npm"),
        ("pypi:", "pypi"),
        ("cargo:", "cargo"),
        ("modelscope:", "modelscope"),
        ("openface:", "openface"),
    ):
        if low.startswith(prefix):
            rest = t[len(prefix) :]
            if not rest or rest.startswith("/") or ".." in rest.split("/"):
                raise TargetError(f"invalid {scheme} target {raw!r}")
            if scheme in ("npm", "pypi") and (rest.startswith("-") or " " in rest):
                raise TargetError(f"invalid {scheme} target {raw!r}")
            return f"{scheme}://{rest}"
    if low.startswith(("hf:", "huggingface:")):
        return "hf://" + _hf_path(t)
    if low.startswith(("oci:", "docker:")):
        scheme = "oci" if low.startswith("oci:") else "docker"
        return _docker_to_oci(t, scheme=scheme)
    if low.startswith("git:"):
        rest = t[len("git:") :].lstrip("/")
        if not rest or ".." in rest.split("/") or any(ch.isspace() for ch in rest):
            raise TargetError(f"invalid git target {raw!r}")
        return "git://" + rest
    if looks_like_github_slug(t):
        raise TargetError(
            f"ambiguous target {raw!r}: it could be a GitHub repository or a model/package name; "
            "use github:owner/repo, hf:owner/model, npm:pkg@version or pypi:pkg==version"
        )
    raise TargetError(
        f"get needs an explicit artifact target; try npm:pkg@1.0.0, pypi:pkg==1.0.0, "
        f"hf:owner/model, docker:registry/repo:tag or github:owner/repo (got {raw!r})"
    )


def resolve_scan_target(raw, *, cwd=None) -> ResolvedTarget:
    """Resolve a ``scan``/``privacy``/``map``/``run --repo`` target."""
    t = _clean(raw, allow_spaces=True)
    low = t.lower()
    base = cwd if cwd is not None else os.getcwd()
    try:
        sh = skills_sh_target(t)
    except SkillsSourceError as ex:
        raise TargetError(str(ex)) from ex
    if sh is not None:
        kind, target, selector = sh
        if kind == "github":
            return ResolvedTarget(f"https://github.com/{target}.git", "github", selector=selector)
        return ResolvedTarget(target, "url")
    for prefix in ("github:", "gh:"):
        if low.startswith(prefix):
            slug = github_slug(t)
            if not slug:
                raise TargetError(f"invalid GitHub shorthand {raw!r}: use github:owner/repo")
            return ResolvedTarget(f"https://github.com/{slug}.git", "github")
    if low.startswith(("hf:", "huggingface:")):
        return ResolvedTarget(f"https://huggingface.co/{_hf_path(t)}", "huggingface")
    for prefix, hint in (
        ("npm:", "get npm:..."),
        ("pypi:", "get pypi:..."),
        ("cargo:", "get cargo:..."),
        ("docker:", "get docker:..."),
        ("oci:", "get oci:..."),
        ("modelscope:", "get modelscope:..."),
        ("openface:", "get openface:..."),
    ):
        if low.startswith(prefix):
            raise TargetError(
                f"scan inspects repositories, not {prefix[:-1]} artifacts; use 'repobeagle {hint}'"
            )
    if low.startswith(
        (
            "github.com/",
            "www.github.com/",
            "https://github.com/",
            "http://github.com/",
            "git+https://github.com/",
        )
    ):
        slug = github_slug(t)
        if not slug:
            raise TargetError(f"invalid GitHub target {raw!r}: use owner/repo or a repository URL")
        return ResolvedTarget(f"https://github.com/{slug}.git", "github")
    if re.match(r"^(https?://|git@|ssh://|file://)", t):
        return ResolvedTarget(t, "url")
    local = (
        os.path.exists(os.path.join(str(base), t)) if not os.path.isabs(t) else os.path.exists(t)
    )
    if local:
        if looks_like_github_slug(t):
            raise TargetError(
                f"ambiguous target {raw!r}: it is both a local path and a GitHub owner/repo; "
                f"use ./{t} for the local path or github:{t} for GitHub"
            )
        return ResolvedTarget(t, "local")
    if looks_like_github_slug(t):
        return ResolvedTarget(f"https://github.com/{t}.git", "github")
    raise TargetError(
        f"cannot resolve target {raw!r}: use an existing local path, owner/repo, "
        "github:owner/repo, hf:owner/model or an https/ssh/file git URL"
    )


def resolve_head_target(raw, *, cwd=None) -> ResolvedTarget:
    """Resolve a ``head``/``gate`` target to a local directory or GitHub owner/repo."""
    t = _clean(raw, allow_spaces=True)
    low = t.lower()
    base = cwd if cwd is not None else os.getcwd()
    try:
        sh = skills_sh_target(t)
    except SkillsSourceError as ex:
        raise TargetError(str(ex)) from ex
    if sh is not None:
        kind, target, selector = sh
        if kind == "github":
            return ResolvedTarget(target, "github", selector=selector)
        raise TargetError(
            "head reads GitHub metadata or a local directory; use scan for skills.sh site skills"
        )
    if low.startswith(("hf:", "huggingface:")):
        raise TargetError(
            "head reads GitHub metadata or a local directory; use scan for Hugging Face"
        )
    if low.startswith(("npm:", "pypi:", "cargo:", "docker:", "oci:", "modelscope:", "openface:")):
        raise TargetError(f"head reads GitHub metadata or a local directory, not {raw!r}")
    slug = github_slug(t)
    explicit_github = low.startswith(
        (
            "github:",
            "gh:",
            "github.com/",
            "www.github.com/",
            "https://github.com/",
            "http://github.com/",
            "git+https://github.com/",
        )
    )
    if explicit_github:
        if not slug:
            raise TargetError(f"invalid GitHub target {raw!r}: use owner/repo or a repository URL")
        return ResolvedTarget(slug, "github")
    local = (
        os.path.exists(os.path.join(str(base), t)) if not os.path.isabs(t) else os.path.exists(t)
    )
    if local:
        if looks_like_github_slug(t):
            raise TargetError(
                f"ambiguous target {raw!r}: it is both a local path and a GitHub owner/repo; "
                f"use ./{t} for the local path or github:{t} for GitHub"
            )
        return ResolvedTarget(t, "local")
    if slug:
        return ResolvedTarget(slug, "github")
    raise TargetError(
        f"cannot resolve target {raw!r}: use owner/repo, github:owner/repo, a GitHub URL or a local directory"
    )

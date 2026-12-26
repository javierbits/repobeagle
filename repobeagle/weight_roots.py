"""Discovery of local model weight roots (Hugging Face, Ollama, LM Studio, llama.cpp).

Default roots are conventional cache locations; a missing default root is normal. An
explicit ``--weights-root`` may be a file or directory and a missing one is reported as a
note so the caller can mark the audit incomplete.
"""

from __future__ import annotations

import os
from collections.abc import Mapping
from pathlib import Path
from typing import Any

DEFAULT_MAX_WEIGHT_FILES = 5000
DEFAULT_MAX_WEIGHT_BYTES = 1 << 40  # 1 TiB


def _home(env: Mapping[str, str], home: str | Path | None) -> Path:
    if home is not None:
        return Path(home).expanduser()
    raw = env.get("HOME")
    if raw:
        return Path(raw)
    return Path.home()


def default_weight_roots(
    *, env: Mapping[str, str] | None = None, home: str | Path | None = None
) -> list[dict[str, Any]]:
    """Return the conventional weight roots as ``[{"kind", "path"}]`` (existing or not)."""
    environment = os.environ if env is None else env
    base = _home(environment, home)
    candidates: list[tuple[str, Path]] = []

    hub = environment.get("HF_HUB_CACHE")
    if hub:
        candidates.append(("hf", Path(hub).expanduser()))
    hf_home = environment.get("HF_HOME")
    if hf_home:
        candidates.append(("hf", Path(hf_home).expanduser() / "hub"))
    candidates.append(("hf", base / ".cache" / "huggingface" / "hub"))

    ollama = environment.get("OLLAMA_MODELS")
    if ollama:
        candidates.append(("ollama", Path(ollama).expanduser()))
    candidates.append(("ollama", base / ".ollama" / "models"))

    candidates.append(("lmstudio", base / ".lmstudio" / "models"))
    candidates.append(("lmstudio", base / ".cache" / "lm-studio" / "models"))

    llama = environment.get("LLAMA_CACHE")
    if llama:
        candidates.append(("llamacpp", Path(llama).expanduser()))
    candidates.append(("llamacpp", base / ".cache" / "llama.cpp"))

    out: list[dict[str, Any]] = []
    seen: set[str] = set()
    for kind, path in candidates:
        absolute = os.path.abspath(os.path.expanduser(str(path)))
        if absolute in seen:
            continue
        seen.add(absolute)
        out.append({"kind": kind, "path": absolute})
    return out


def _inside(locator: str, root: str) -> bool:
    if locator == root:
        return True
    return locator.startswith(root.rstrip(os.sep) + os.sep)


def discover_weight_roots(
    weights_roots: list[str] | tuple[str, ...] | None = None,
    *,
    no_default_roots: bool = False,
    env: Mapping[str, str] | None = None,
    home: str | Path | None = None,
    notes: list[str] | None = None,
) -> list[dict[str, Any]]:
    """Resolve default and explicit roots, deduplicated by resolved path.

    Missing default roots are skipped silently. A missing explicit root is skipped and a
    note is appended to ``notes`` (when given) so the caller can treat the run incomplete.
    """
    out: list[dict[str, Any]] = []
    by_path: dict[str, dict[str, Any]] = {}

    def add(kind: str, path: Path, *, explicit: bool) -> None:
        absolute = os.path.abspath(os.path.expanduser(str(path)))
        resolved = os.path.realpath(absolute)
        key = resolved if resolved else absolute
        if key in by_path:
            if explicit:
                by_path[key]["explicit"] = True
            return
        entry = {"kind": kind, "path": absolute, "explicit": explicit}
        by_path[key] = entry
        out.append(entry)

    if not no_default_roots:
        for root in default_weight_roots(env=env, home=home):
            path = Path(root["path"])
            if not path.exists():
                continue
            add(root["kind"], path, explicit=False)

    for raw in weights_roots or []:
        if isinstance(raw, os.PathLike):
            raw = os.fspath(raw)
        if not isinstance(raw, str) or not raw:
            continue
        path = Path(raw).expanduser()
        if not path.exists():
            if notes is not None:
                notes.append(f"weights root does not exist: {raw}")
            continue
        add("user", path, explicit=True)

    return out


__all__ = [
    "DEFAULT_MAX_WEIGHT_BYTES",
    "DEFAULT_MAX_WEIGHT_FILES",
    "default_weight_roots",
    "discover_weight_roots",
]

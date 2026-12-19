"""RepoBeagle package.

The scanner lives in cohesive modules; this package lazily re-exports their public
surface so `import repobeagle` keeps working and CLI startup does not pay for every
command's dependencies. Attribute assignment (`repobeagle.SOMETHING = value`, used
by tests and embedders to tweak limits) is forwarded to every module that exposes
that name, because a plain package attribute would not affect the scanner's globals.
"""

import importlib
import sys
import types

_MODULE_NAMES = (
    "attest",
    "audit",
    "cli",
    "compliance",
    "contracts",
    "core",
    "evidence",
    "fetch",
    "freshness",
    "gha",
    "hook",
    "index",
    "org",
    "owners",
    "release",
    "report",
    "scanners",
)
_RULE_MODULE_NAMES = ("rules", "rules.agent", "rules.privacy")
_HTTP_MODULE_NAMES = ("app", "service", "watch")
_SEARCH_ORDER = _MODULE_NAMES + _RULE_MODULE_NAMES
_FORWARD_ORDER = _MODULE_NAMES + _RULE_MODULE_NAMES
_LOADED: dict[str, types.ModuleType] = {}
_SUBMODULES: list[types.ModuleType] = []
_ALIASES = {
    "rules": "rules",
    "rules_agent": "rules.agent",
    "rules_privacy": "rules.privacy",
}
# Names imported into the old eager package under an alias or through the HTTP
# submodules. Keep them resolvable without importing http.server at startup.
_ALIASED_ATTRS = {
    "attest_ingest": ("attest", "ingest"),
    "attest_slug": ("attest", "normalize_slug"),
}


def _load(name: str) -> types.ModuleType:
    module = _LOADED.get(name)
    if module is None:
        module = importlib.import_module(f"{__name__}.{name}")
        _LOADED[name] = module
        _SUBMODULES.append(module)
        if "." not in name:
            globals()[name] = module
    return module


def __getattr__(name):
    if name.startswith("__"):
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    if name in _ALIASES:
        return _load(_ALIASES[name])
    if name in _ALIASED_ATTRS:
        module_name, attr = _ALIASED_ATTRS[name]
        value = getattr(importlib.import_module(f"{__name__}.{module_name}"), attr)
        globals()[name] = value
        return value
    if name in _MODULE_NAMES or name in _HTTP_MODULE_NAMES:
        return _load(name)
    # Last import wins in the historical eager init; search in reverse.
    for module_name in reversed(_SEARCH_ORDER):
        module = _load(module_name)
        if hasattr(module, name):
            value = getattr(module, name)
            globals()[name] = value
            return value
    # HTTP-server modules stay lazy: only consult them for an attribute the
    # regular modules did not provide (for example WatchStore or _app_jwt).
    for module_name in _HTTP_MODULE_NAMES:
        module = _load(module_name)
        if hasattr(module, name):
            value = getattr(module, name)
            globals()[name] = value
            return value
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


class _RepobeagleModule(types.ModuleType):
    def __setattr__(self, name, value):
        # Import machinery assigns submodule objects onto the package; never fan those out.
        if isinstance(value, types.ModuleType) or name.startswith("__"):
            super().__setattr__(name, value)
            return
        for module_name in _FORWARD_ORDER:
            module = _LOADED.get(module_name)
            if module is None:
                try:
                    module = importlib.import_module(f"{__name__}.{module_name}")
                except Exception:
                    continue
                _LOADED[module_name] = module
                _SUBMODULES.append(module)
            if hasattr(module, name):
                setattr(module, name, value)
        super().__setattr__(name, value)


sys.modules[__name__].__class__ = _RepobeagleModule

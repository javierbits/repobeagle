"""RepoBeagle package.

The scanner lives in cohesive modules; this package re-exports the public surface and
submodules so `import repobeagle` keeps working, and `repobeagle.py` is a shim.

Attribute assignment (`repobeagle.SOMETHING = value`, used by the tests and by
embedders to tweak limits) is forwarded to every module that imported that name,
because a plain package attribute would not affect the scanner's globals.
"""

import sys
import types

from . import (
    attest,
    audit,
    cli,
    compliance,
    contracts,
    core,
    evidence,
    fetch,
    freshness,
    gha,
    hook,
    index,
    org,
    owners,
    release,
    report,
    scanners,
)
from . import rules as rules
from .attest import *
from .audit import *
from .cli import *
from .cli import (
    _disk_version,
    _feedback_body,
    _feedback_title,
    _finding_ref,
    _finding_rule,
    _gate_one,
    _gh_contents,
    _head_cache_path,
    _hf_download_spec,
    _mcp_exec,
    _mcp_workdir,
    _modelscope_download_spec,
    _openface_entry,
    _openface_pull_spec,
    _openface_upstream,
    _parse_ver,
    _print_run_report,
    _pull_image,
    _repo_slug,
    _repo_url,
    _retarget_wrapper,
    _trend_count,
    _trend_entry,
    _trend_get,
    _trend_headers,
    _trend_iso,
    _trend_local,
    _trend_published,
    _verify_rescan,
)
from .compliance import *
from .core import *

# Explicit re-exports: wildcard imports skip underscore helpers, and rule-module
# names are re-exported for tests/tools that reach into them.
from .core import (
    _NO_REMEDIATION_RE,
    _REMEDIATION_RE,
    _RULE_IDS,
    _atomic_write,
    _deadline_left,
    _endpoint_noise,
    _expiry_days,
    _explain_counts,
    _explain_rule,
    _file_seconds,
    _gitmodules_entries,
    _host_of,
    _iframe_allow_perms,
    _in_line_comment,
    _is_comment,
    _is_own,
    _json_file,
    _known_host,
    _line_of,
    _origin_host,
    _pack_fixture_path,
    _planner_pressure,
    _priv_add,
    _raise_scan_deadline,
    _read_version,
    _rule_of,
    _scan_alarm,
    _strip_yaml_comment,
    _today,
    _trend_epoch,
    _url_host,
    _yaml_inline,
    _yaml_scalar,
)
from .evidence import *
from .fetch import *
from .fetch import (
    _copy_bounded,
    _cosign_arch,
    _ensure_cosign,
    _fetch,
    _git_auth,
    _lfs_base_url,
    _local_image_digest,
    _modelscope_host,
    _safe_member_path,
    _web_get,
)
from .freshness import *
from .gha import *
from .hook import *
from .index import *
from .index import (
    _index_collect,
    _index_entries,
    _index_page_entries,
    _index_paths,
    _index_repo_page,
    _index_report,
    _index_resolve,
    _index_scan,
)
from .org import *
from .owners import *
from .release import *
from .release import (
    _artifact_url,
    _github_headers,
    _normalize_dep,
    _read_json,
    _release_version,
    _toml,
)
from .report import *
from .report import (
    _SARIF_LEVEL,
    _WORKDIRS,
    _cleanup_workdirs,
    _install_cleanup,
    _on_signal,
    _sbom_cargo,
    _sbom_npm,
    _sbom_purl,
    _sbom_requirements,
)
from .rules import RULES, Rule
from .rules import agent as rules_agent
from .rules import privacy as rules_privacy
from .rules.agent import *
from .rules.agent import (
    AG_RE,
    BUILD_FETCH_RE,
    DIST_RE,
    DOCKER_FROM_RE,
    MAGIC,
    MAX_WORKSPACE_PACKAGES,
    MCP_CODE_RE,
    MCP_NAME_RE,
    MD_EXT,
    MD_RULES,
    PIP_EXTRA_INDEX_RE,
    POISON_RE,
    POPULAR,
    STD_BACKENDS,
    _lev,
    _package_display_name,
    check_agent_text,
    check_build_hooks,
    check_exfil,
    check_install_hooks,
    check_magic,
    check_markdown_hidden,
    check_mcp,
    check_obfuscation_deps,
    check_patterns,
    check_supply_chain,
    check_tool_poisoning,
    check_unicode,
    check_workflows,
    dep_names,
    run_agent_checks,
    shannon,
    trust_findings,
    trust_provenance,
    trust_signals,
    typosquat_of,
    workspace_packages,
)
from .rules.privacy import *
from .rules.privacy import (
    ADDRESS_INTL_RE,
    ADDRESS_RE,
    BROWSER_CAPABILITIES,
    CARD_IIN_RE,
    CARD_RE,
    CLIENT_ID_CONTEXT_RE,
    CLIENT_ID_RE,
    CMP_LOAD_RE,
    CONSENT_MODE_RE,
    CONSENT_STATE_RE,
    COOKIE_API_RE,
    COOKIE_FLAG_WORDS,
    COOKIE_VAR_ARG_RE,
    DNT_RE,
    EMAIL_IGNORE,
    EMAIL_IGNORE_RE,
    EMAIL_RE,
    FINGERPRINT_MEANING,
    FINGERPRINT_RULES,
    HASHY_RE,
    IDENTIFY_RE,
    IMPORT_NET_JS,
    IMPORT_NET_PY,
    IOS_DATA_TYPE_NAMES,
    IOS_DATA_TYPE_RE,
    IP_LOG_RE,
    IP_LOG_SINK_RE,
    LOCKFILE_RE,
    MACOS_ENTITLEMENTS,
    MAILTO_RE,
    MASK_KEYS_RE,
    PHONE_CONTEXT_RE,
    PHONE_LOCAL_RE,
    PHONE_RE,
    PII_LOG_RE,
    PII_OBJECT_RE,
    PII_ROLE_RE,
    PII_SKIP_EXT,
    PII_URL_RE,
    PII_WORD_RE,
    PRIVACY_DOC_NAMES,
    PRIVACY_DOC_RE,
    PRIVACY_LINK_RE,
    PRIVACY_RULE_ORDER,
    PROTO_REL_RE,
    PURPOSE_STR_RE,
    RETENTION_RE,
    RULESET,
    SSN_RE,
    TEL_LINK_RE,
    TELEMETRY_MEANING,
    TELEMETRY_OPTOUT_RE,
    TELEMETRY_PACKAGES,
    TELEMETRY_RULES,
    TRACKER_INIT_RE,
    TRACKING_COOKIE_RE,
    TRACKING_COOKIE_VENDORS,
    TRACKING_PARAM_RE,
    UPLOAD_LIMIT_RE,
    UPLOAD_SINK_RE,
    VENDOR_PII_RE,
    VENDOR_PII_SAFE_RE,
    ZIP_CONTEXT_RE,
    ZIP_RE,
    _card_number_ok,
    _in_url_authority,
    _luhn_ok,
    _pkg_is,
    _telem_rx,
    _tracking_cookie_vendor,
    check_privacy,
    check_privacy_signals,
    check_telemetry,
    lockfile_packages,
    privacy_findings,
    telemetry_findings,
)
from .rules.registry import RULES
from .scanners import *
from .scanners import (
    _TOOL_VERSIONS,
    _cache_root,
    _cargo_direct_names,
    _dep_norm,
    _github_download,
    _int0,
    _npm_dep_graph,
    _pip_dep_graph,
    _registry_cache_path,
    _registry_fetch,
    _run,
    _version_sort_key,
)

# The HTTP-server submodules are imported on first use: a plain `scan` should not pay for
# `http.server`/`socketserver`. `__getattr__` keeps `repobeagle.app`, `repobeagle.cmd_app` etc.
# resolvable exactly as before (PEP 562).
_LAZY_SUBMODULES = ("app", "service", "watch")


def __getattr__(name):
    import importlib

    if name in _LAZY_SUBMODULES:
        module = importlib.import_module(f"{__name__}.{name}")
        globals()[name] = module
        return module
    for mod in _LAZY_SUBMODULES:
        module = importlib.import_module(f"{__name__}.{mod}")
        globals()[mod] = module
        if hasattr(module, name):
            return getattr(module, name)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


_SUBMODULES = (
    core,
    fetch,
    report,
    scanners,
    index,
    release,
    evidence,
    freshness,
    cli,
    rules_agent,
    rules_privacy,
)


class _RepobeagleModule(types.ModuleType):
    def __setattr__(self, name, value):
        for module in _SUBMODULES:
            if hasattr(module, name):
                setattr(module, name, value)
        super().__setattr__(name, value)


sys.modules[__name__].__class__ = _RepobeagleModule

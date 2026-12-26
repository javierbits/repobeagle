import argparse
import base64
import difflib
import hashlib
import json
import os
import re
import secrets
import shlex
import shutil
import signal
import subprocess
import sys
import tempfile
import textwrap
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Mapping
from datetime import date, datetime, timezone
from fnmatch import fnmatchcase
from pathlib import Path
from typing import Any

from .budgets import Budget
from .contracts import (
    ACTION_SET,
    OUTCOME_EXIT,
    ContractError,
    Manifest,
    ManifestEntry,
    safety_consistent,
    verify_report_identity,
)
from .contracts import ACTIONS as SAFETY_ACTIONS
from .core import (
    ARCHIVE_EXT,
    CONFIG_FILE,
    EVIDENCE_RANK,
    EVIDENCE_TIERS,
    IMAGE,
    PERSONAS,
    POLICY_BUNDLE,
    POLICY_BUNDLE_MAX_BYTES,
    POLICY_FILE,
    POLICY_MAX_BYTES,
    PROFILES,
    RELEASE,
    SEV_ORDER,
    SUPPRESS_FILE,
    VERSION,
    ConfigError,
    ScanDeadline,
    _cache_read,
    _cache_write,
    _deadline_left,
    _explain_rule,
    _rule_of,
    _scan_alarm,
    _trend_epoch,
    ai_demotion_consistent,
    apply_persona,
    apply_suppressions,
    bundle_signers,
    cmd_rules,
    entry_command,
    evidence_consistent,
    evidence_counts,
    evidence_strength,
    explain_document,
    explain_report,
    finding,
    gate_findings,
    known_rule_ids,
    load_policy,
    load_repo_config,
    load_rule_packs,
    load_suppressions,
    parse_policy,
    parse_semver,
    parse_suppression,
    print_personas,
    privacy_mode_consistent,
    privacy_profile,
    privacy_summary,
    privacy_summary_consistent,
    redact_pii,
    remediation_for,
    report_fingerprint,
    rescan_difference,
    run_custom_checks,
    run_rule_packs,
    skill_payload_digest,
    suppression_meta,
    suppression_notes,
    toolchain_drift,
    toolchain_pins,
    verdict,
    verdict_consistent,
    waivers_consistent,
)
from .decisions import (
    apply_rule_overrides_to_findings,
    decide,
    decide_all_actions,
)
from .evidence import build_ledger
from .fetch import (
    VERIFY_IDENTITY,
    VERIFY_ISSUER,
    WEB_MAX_BYTES,
    WEB_UA,
    _ensure_cosign,
    _fetch_badge_file,
    _local_image_digest,
    _modelscope_host,
    _web_get,
    cosign_sign_blob,
    cosign_verify_blob,
    docker_available,
    docker_ok,
    fetch_repo,
    local_image_identity,
    rescan_image,
    run_in_docker,
)
from .freshness import age_seconds, human_age, parse_max_age, stale
from .hook import cmd_hook
from .local_inventory import InventoryError, LocalInventory
from .model_sources import (
    HFProvider,
    ModelScopeProvider,
    ModelSourceError,
    OpenFaceProvider,
    assess_model_load,
    build_model_manifest,
    inspect_remote_headers,
    parse_model_uri,
)
from .owners import load_codeowners
from .owners import matches as owner_matches
from .owners import route as route_owners
from .owners import summary as owners_summary
from .policy_context import (
    PolicyError,
    apply_trusted_exceptions,
    resolve_policy_context,
    target_annotations,
)
from .qualification import qualify_observation, qualify_report
from .report import (
    _WORKDIRS,
    ACTIONS,
    _install_cleanup,
    banner,
    collapse,
    color_enabled,
    dedupe,
    fast_badge_problem,
    html_report,
    markdown_report,
    render_capabilities,
    render_report,
    sarif_report,
    sbom_report,
)
from .safety_report import (
    _capabilities_list,
    attach_safety_to_report,
    build_safety_block,
    decision_table,
    render_decision_table,
)
from .store import Store, StoreError
from .supply_chain import summarize_report
from .targets import (
    TargetError,
    github_slug,
    huggingface_slug,
    normalize_get_target,
    resolve_head_target,
    resolve_scan_target,
)
from .transport import FetchPolicy, Response, Transport

# Lazily resolve names that were module-level re-exports before the startup
# import split. Attribute access keeps working without paying for every
# adapter at CLI import time.
_CLI_LAZY_MODULES = (
    "acquire",
    "acquisition_validation",
    "attest",
    "audit",
    "audit_skills",
    "card",
    "cargo_adapter",
    "compliance",
    "dependencies",
    "index",
    "intelligence",
    "local_watch",
    "npm_adapter",
    "oci_adapter",
    "org",
    "pypi_adapter",
    "receipts",
    "recheck",
    "release",
    "rules.agent",
    "rules.privacy",
    "rules.version",
    "runners",
    "scanners",
    "skills_index",
    "sources",
)
_CLI_LAZY_ALIASES = {
    "acquire_promote": ("acquire", "promote"),
    "attest_ingest": ("attest", "ingest"),
    "attest_slug": ("attest", "normalize_slug"),
    "AUDIT_ECOSYSTEMS": ("audit", "ECOSYSTEMS"),
    "CARD_SOURCES": ("card", "SOURCES"),
    "SAFETY_ACTIONS": ("contracts", "ACTIONS"),
    "recheck_inventory": ("recheck", "recheck"),
}


def __getattr__(name):
    import importlib

    if name.startswith("__"):
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    package = __package__ or __name__.rsplit(".", 1)[0]
    if name in _CLI_LAZY_ALIASES:
        module_name, attr = _CLI_LAZY_ALIASES[name]
        value = getattr(importlib.import_module(f".{module_name}", package), attr)
        globals()[name] = value
        return value
    for module_name in reversed(_CLI_LAZY_MODULES):
        module = importlib.import_module(f".{module_name}", package)
        if hasattr(module, name):
            value = getattr(module, name)
            globals()[name] = value
            return value
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


# --- Lazy subcommand modules: `scan` must not pay for the HTTP server imports --------------
def _cmd_app(a):
    os.environ.update(_org_policy_env(a))
    from .app import cmd_app

    return cmd_app(a)


def _cmd_serve(a):
    os.environ.update(_org_policy_env(a))
    from .service import cmd_serve

    return cmd_serve(a)


def run_trace(*args, **kwargs):
    """Lazy scanner entrypoint; tests may replace cli.run_trace directly."""
    from .scanners import run_trace as impl

    return impl(*args, **kwargs)


def detect_isolation_runtime(*args, **kwargs):
    """Lazy isolation probe; tests may replace cli.detect_isolation_runtime directly."""
    from .scanners import detect_isolation_runtime as impl

    return impl(*args, **kwargs)


def _progress_reset(path):
    if not path or path == "-":
        return
    try:
        target = Path(path)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text("", encoding="utf-8")
    except OSError as ex:
        print(f"[repobeagle] progress: {ex}", file=sys.stderr)


def _progress_event(path, event, **fields):
    if not path:
        return
    record = {"event": event, **fields}
    line = json.dumps(record, sort_keys=True)
    try:
        if path == "-":
            print(line, file=sys.stderr, flush=True)
        else:
            with Path(path).open("a", encoding="utf-8") as fh:
                fh.write(line + "\n")
                fh.flush()
    except OSError as ex:
        print(f"[repobeagle] progress: {ex}", file=sys.stderr)


# --- Feedback loop: prefilled, re-redacted GitHub issue ------------------------------
FEEDBACK_REPO = "javierbits/repobeagle"

# A signed report must name the release tag that produced it: the caller picks that ref,
# so accept only `v<major>.<minor>.<patch>` and optional pre-release suffix.
RELEASE_TAG_RE = re.compile(r"v\d+\.\d+\.\d+(?:[-+][A-Za-z0-9.]+)?")


FEEDBACK_URL_MAX = 7500  # GitHub rejects very long issue URLs; keep the body inside this budget


FEEDBACK_SNIPPET_CHARS = 600


FEEDBACK_TITLE_CHARS = 160


def _finding_rule(f):
    return str(f.get("rule") or str(f.get("title") or "").split(":", 1)[0]).strip()


def _finding_ref(f):
    return f"{f.get('file')}:{f.get('line')}"


def select_finding(report, rule=None, file=None):
    """(finding, error) for `--rule`/`--file`: exactly one finding or a message naming the candidates."""
    findings = [
        f for f in report.get("findings") or [] if isinstance(f, dict) and not f.get("suppressed")
    ]
    if rule:
        findings = [f for f in findings if _finding_rule(f) == rule]
    if file:
        findings = [f for f in findings if _finding_ref(f) == file or str(f.get("file")) == file]
    if not findings:
        rules_found = sorted(
            {_finding_rule(f) for f in (report.get("findings") or []) if isinstance(f, dict)}
        )[:40]
        what = (f"rule {rule!r}" + (f" at {file!r}" if file else "")) if rule else "the selection"
        return (
            None,
            f"no finding for {what}; rules in this report: {', '.join(rules_found) or '(none)'}",
        )
    if len(findings) > 1:
        refs = ", ".join(sorted({_finding_ref(f) for f in findings})[:20])
        what = f"rule {rule!r}" if rule else "the selection"
        return None, f"{len(findings)} findings for {what}; pick one with --file ({refs})"
    return findings[0], ""


def _feedback_title(finding, kind):
    rule = _finding_rule(finding)
    label = "false positive" if kind == "false-positive" else "miss"
    short = redact_pii(str(finding.get("title") or "")).strip()
    if short.startswith(rule + ":"):
        short = short[len(rule) + 1 :].strip()
    return f"[{label}] {rule}" + (f": {short}" if short else "")[:FEEDBACK_TITLE_CHARS]


def _feedback_body(report, finding, kind, snippet, attach, cut):
    meta = report.get("meta") or {}
    rule = _finding_rule(finding)
    kind_label = "false positive" if kind == "false-positive" else "missed finding"
    title = redact_pii(str(finding.get("title") or ""))[:FEEDBACK_TITLE_CHARS]
    lines = [
        f"**Kind**: {kind_label}",
        f"**Rule**: `{rule}`",
        f"**Location**: `{_finding_ref(finding)}`",
        f"**Severity**: {finding.get('severity')}",
    ]
    if title:
        lines += ["", "**Finding title** (re-redacted):", "", "> " + title.replace("\n", " ")]
    meaning = redact_pii(str(finding.get("meaning") or ""))[:400]
    if meaning:
        lines += ["", "**What the rule says**: " + meaning.replace("\n", " ")]
    lines += ["", "**Snippet** (re-redacted):", "", "```text", snippet or "(no snippet)", "```"]
    if cut:
        lines += ["_Snippet truncated to keep the issue URL under GitHub's limit._"]
    scan = (
        f"repobeagle {VERSION} \u00b7 profile {meta.get('profile')} \u00b7 ruleset `{meta.get('ruleset')}`"
        f" \u00b7 target `{meta.get('target')}`"
    )
    if meta.get("commit"):
        scan += f" \u00b7 commit `{meta.get('commit')}`"
    if meta.get("ref"):
        scan += f" \u00b7 ref `{meta.get('ref')}`"
    lines += [
        "",
        "**Scan**: " + scan + f" \u00b7 image `{IMAGE}`",
        f"**PII**: report scan redacted snippets: {'yes' if meta.get('pii_redacted', True) else 'no'}"
        " \u2014 re-redacted here by `repobeagle feedback` regardless.",
        "",
        "**Why this is wrong**:",
        "",
    ]
    if attach:
        doc = json.dumps(report, indent=1, sort_keys=True)
        lines += [
            "<details><summary>Full report (attached with --attach)</summary>",
            "",
            "```json",
            doc,
            "```",
            "",
            "</details>",
        ]
    return "\n".join(lines)


def feedback_url(report, finding, kind, repo=FEEDBACK_REPO, attach=False):
    """(url, notes): prefilled new-issue URL whose body is always re-redacted and fits GitHub's URL budget."""
    raw_snippet = redact_pii(str(finding.get("snippet") or ""))
    snippet = raw_snippet[:FEEDBACK_SNIPPET_CHARS]
    cut = len(raw_snippet) > len(snippet)
    title = _feedback_title(finding, kind)
    base = f"https://github.com/{repo}/issues/new"
    notes = ["snippet truncated to keep the issue URL under GitHub's limit"] if cut else []

    def build(snip, with_attach, truncated):
        body = _feedback_body(report, finding, kind, snip, with_attach, truncated)
        return f"{base}?{urllib.parse.urlencode({'title': title[:200], 'body': body, 'labels': 'bug'})}"

    url = build(snippet, attach, cut)
    if len(url) > FEEDBACK_URL_MAX and attach:
        url = build(snippet, False, cut)
        notes.append(
            "full report dropped from the issue body (too long); the URL stays under GitHub's limit"
        )
    while len(url) > FEEDBACK_URL_MAX and len(snippet) > 40:
        snippet = snippet[: max(40, len(snippet) * 2 // 3)]
        cut = True
        url = build(snippet, False, cut)
    if len(url) > FEEDBACK_URL_MAX:
        overflow = len(url) - FEEDBACK_URL_MAX
        body = _feedback_body(report, finding, kind, snippet, False, cut)
        body = (
            body[: max(200, len(body) - overflow - 40)].rstrip()
            + "\n\n\u2026 (truncated to fit the issue URL)"
        )
        url = f"{base}?{urllib.parse.urlencode({'title': title[:200], 'body': body, 'labels': 'bug'})}"
        notes.append("body truncated to fit the issue URL")
    return url, notes


def cmd_feedback(a):
    """Opens (or prints) a prefilled GitHub issue for one finding. Reads a stored report; never scans, never needs the network."""
    try:
        d = json.loads(Path(a.report).read_text())
    except OSError as ex:
        print(f"feedback: cannot read {a.report}: {ex}", file=sys.stderr)
        return 1
    except json.JSONDecodeError as ex:
        print(f"feedback: {a.report} is not valid JSON: {ex}", file=sys.stderr)
        return 1
    if not isinstance(d, dict):
        print("feedback: report root is not an object", file=sys.stderr)
        return 1
    finding, err = select_finding(d, a.rule, a.file)
    if err:
        print(f"feedback: {err}", file=sys.stderr)
        return 1
    kind = "false-positive" if a.false_positive else "miss"
    url, notes = feedback_url(d, finding, kind, repo=a.repo, attach=a.attach)
    print(url)
    for note in notes:
        print(f"feedback: {note}", file=sys.stderr)
    if not a.no_open:
        try:
            import webbrowser

            webbrowser.open(url)
        except Exception:
            pass
        print(
            "feedback: opened the prefilled issue in your browser (--no-open only prints the URL)",
            file=sys.stderr,
        )
    return 0


def explain_rule_id(rule):
    """Rule teaching material: registry metadata, remediation and up to three recorded corpus examples."""
    from .rules.registry import RULES

    known = set(RULES) | set(known_rule_ids())
    if rule not in known:
        print(f"explain: unknown rule id {rule!r}", file=sys.stderr)
        close = difflib.get_close_matches(rule, sorted(RULES), n=6, cutoff=0.3)
        if close:
            print("  did you mean: " + ", ".join(close), file=sys.stderr)
        return 2
    meta = RULES.get(rule)
    print(f"rule: {rule}")
    if meta:
        print(f"severity: {meta.severity}")
        print(f"meaning: {meta.meaning}")
    else:
        print("severity: not documented (sentence-style agent check)")
    remediation = remediation_for({"rule": rule, "title": rule, "file": "", "line": 0})
    print(f"remediation: {remediation}" if remediation else "remediation: none recorded")
    if meta and meta.docs:
        print(f"docs: {meta.docs}")
    baseline = Path(__file__).resolve().parent.parent / "tests" / "corpus-baseline.json"
    examples: list[dict] = []
    try:
        examples = (json.loads(baseline.read_text(encoding="utf-8")).get("examples") or {}).get(
            rule
        ) or []
    except (OSError, ValueError):
        pass
    if examples:
        print("examples (R7 corpus, up to 3):")
        for ex in examples[:3]:
            repo, sha = str(ex.get("repo") or "?"), str(ex.get("sha") or "")
            path, line = str(ex.get("file") or "?"), int(ex.get("line") or 0)
            loc = f"{repo}@{sha[:12] or 'worktree'}:{path}:{line}"
            url = ""
            if not repo.startswith("fixture:") and re.fullmatch(r"[0-9a-f]{40}", sha):
                url = f"  https://github.com/{repo}/blob/{sha}/{path}#L{line}"
            print(f"  {loc}{url}")
    else:
        print("examples: none recorded in the R7 corpus (the rule never fired there)")
    return 0


def cmd_qualify(a):
    """Qualify a stored inspect, run, get or scan report. Pure: no re-scan, no execution."""
    try:
        doc = json.loads(Path(a.report).read_text(encoding="utf-8"))
    except OSError as ex:
        print(f"qualify: cannot read {a.report}: {ex}", file=sys.stderr)
        return 2
    except json.JSONDecodeError as ex:
        print(f"qualify: {a.report} is not valid JSON: {ex}", file=sys.stderr)
        return 2
    if not isinstance(doc, dict):
        print("qualify: report root is not an object", file=sys.stderr)
        return 2
    result = qualify_report(doc)
    if getattr(a, "json", None):
        Path(a.json).write_text(json.dumps(result, indent=2), encoding="utf-8")
        print(f"[repobeagle] qualify JSON written to {a.json}", file=sys.stderr)
    print(f"qualification: {result['status']} ({result['kind']})")
    for name, component in (result.get("components") or {}).items():
        print(
            f"  {name}: {component.get('status')} "
            f"(qualified={str(bool(component.get('qualified'))).lower()})"
        )
    for reason in result.get("reasons") or []:
        print(f"  reason: {reason}")
    return 0 if result.get("qualified") else 1


def cmd_judge_bench(a):
    """Run the labeled action-judge benchmark; real endpoints require explicit opt-in."""
    from . import judge_bench

    try:
        raw_repeats = getattr(a, "repeats", 1)
        repeats = 1 if raw_repeats is None else int(raw_repeats)
        report = judge_bench.run_benchmark(
            live=bool(getattr(a, "live", False) or getattr(a, "url", None)),
            url=getattr(a, "url", None),
            repeats=repeats,
        )
    except ValueError as ex:
        print(f"judge-bench: {ex}", file=sys.stderr)
        return 4
    if getattr(a, "json", None):
        Path(a.json).write_text(
            json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )
        print(f"[repobeagle] judge-bench JSON written to {a.json}", file=sys.stderr)
    for line in judge_bench.summary_lines(report):
        print(line)
    return 0


def cmd_supply_chain(a):
    """Summarize supply-chain intelligence from a stored scan report (pure; no re-scan)."""
    try:
        doc = json.loads(Path(a.report).read_text(encoding="utf-8"))
    except OSError as ex:
        print(f"supply-chain: cannot read {a.report}: {ex}", file=sys.stderr)
        return 2
    except json.JSONDecodeError as ex:
        print(f"supply-chain: {a.report} is not valid JSON: {ex}", file=sys.stderr)
        return 2
    try:
        summary = summarize_report(doc)
    except ValueError as ex:
        print(f"supply-chain: {ex}", file=sys.stderr)
        return 2
    if getattr(a, "json", None):
        Path(a.json).write_text(json.dumps(summary, indent=2), encoding="utf-8")
        print(f"[repobeagle] supply-chain JSON written to {a.json}", file=sys.stderr)
    counts = summary["counts"]
    severities = " · ".join(f"{k} {v}" for k, v in counts["by_severity"].items()) or "none"
    print(
        f"supply chain: risk {summary['risk']} · {counts['total']} finding(s) ({severities}) "
        f"· report verdict {summary.get('verdict') or '?'}"
    )
    categories = " · ".join(f"{k} {v}" for k, v in counts["by_category"].items() if v)
    if categories:
        print("categories: " + categories)
    provenance = summary["provenance"]
    print(
        "provenance: "
        + (
            f"{len(provenance['sources'])} source(s): {', '.join(provenance['sources'])}"
            + (" (stale)" if provenance["stale"] else "")
            if provenance["available"]
            else "none recorded (run scan --attest)"
        )
    )
    vulns = summary["vulnerabilities"]
    print(
        f"vulnerabilities: {vulns['count']} finding(s)"
        + (" (offline OSV database)" if vulns["offline_vulnerabilities"] else "")
    )
    deps = summary["dependencies"]
    print(
        f"dependencies: {deps['count']} manifest(s)"
        + (
            " · resolved graph present"
            if deps["resolved_graph"]
            else " · graph not resolved in report"
        )
    )
    coverage = summary["coverage"]
    print(
        f"coverage: complete={str(coverage['complete']).lower()} scope={coverage['scope']} "
        f"partial={str(coverage['partial']).lower()}"
    )
    if summary["decision"].get("outcome"):
        print(
            "decision: "
            + str(summary["decision"]["outcome"])
            + (
                f" — {summary['decision']['next_step']}"
                if summary["decision"].get("next_step")
                else ""
            )
        )
    for f in summary["top_findings"][:8]:
        rem = f" — {f['remediation']}" if f.get("remediation") else ""
        print(f"  [{f['severity']}] {f['rule']} {f['file']}:{f['line']}{rem}")
    if summary["recommendations"]:
        print("recommendations:")
        for rec in summary["recommendations"][:6]:
            print(f"  - {rec}")
    return 0


def cmd_explain(a):
    """Explains a stored report's verdict, or a rule id with its corpus examples. No scan, no network."""
    if not Path(a.report).is_file():
        if getattr(a, "json", None):
            from .rules.registry import RULES

            meta = RULES.get(a.report)
            if a.report not in set(RULES) | set(known_rule_ids()):
                print(f"explain: unknown rule id {a.report!r}", file=sys.stderr)
                return 2
            Path(a.json).write_text(
                json.dumps(
                    {
                        "schema": "repobeagle-rule-explanation",
                        "schema_version": 1,
                        "rule": a.report,
                        "severity": meta.severity if meta else None,
                        "meaning": meta.meaning if meta else None,
                        "remediation": remediation_for(
                            {"rule": a.report, "title": a.report, "file": "", "line": 0}
                        ),
                    },
                    indent=2,
                ),
                encoding="utf-8",
            )
            print(f"[repobeagle] explain JSON written to {a.json}", file=sys.stderr)
        return explain_rule_id(a.report)
    if getattr(a, "write", False) and not (
        getattr(a, "accept", None) or getattr(a, "target", None)
    ):
        print("explain: --write needs --accept or --target (nothing selected)", file=sys.stderr)
        return 1
    try:
        d = json.loads(Path(a.report).read_text())
    except OSError as ex:
        print(f"explain: cannot read {a.report}: {ex}", file=sys.stderr)
        return 1
    except json.JSONDecodeError as ex:
        print(f"explain: {a.report} is not valid JSON: {ex}", file=sys.stderr)
        return 1
    if not isinstance(d, dict):
        print("explain: report root is not an object", file=sys.stderr)
        return 1
    if getattr(a, "json", None):
        document = explain_document(
            d,
            accept=getattr(a, "accept", None) or (),
            target=getattr(a, "target", None),
        )
        if document is None:
            print("explain: no known profile in the report", file=sys.stderr)
            return 1
        Path(a.json).write_text(json.dumps(document, indent=2), encoding="utf-8")
        print(f"[repobeagle] explain JSON written to {a.json}", file=sys.stderr)
    return explain_report(
        d,
        accept=getattr(a, "accept", None) or (),
        target=getattr(a, "target", None),
        write=getattr(a, "write", False),
        ignore_file=getattr(a, "ignore_file", None),
        reason=getattr(a, "reason", ""),
    )


# --- repobeagle fix: mechanical rewrites only (unpinned actions, write-all) -----------
FIX_RULES = ("gha-unpinned-action", "gha-write-permissions")


GH_USES_RE = re.compile(r"^(\s*-?\s*uses:\s*)([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)@([^\s#]+)(.*)$")


GH_WRITE_ALL_RE = re.compile(r"^(\s*)permissions:\s*write-all\s*(#.*)?$")


def load_action_pins(path):
    """{owner/repo@ref: sha} overrides for `fix` (airgapped runs and tests); invalid entries are ignored."""
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as ex:
        raise SystemExit(f"fix: cannot read pins {path}: {ex}")
    return {
        str(k): str(v) for k, v in (data or {}).items() if re.fullmatch(r"[0-9a-f]{40}", str(v))
    }


def resolve_action_pin(slug, ref, pins=None, timeout=15):
    """40-character commit SHA for owner/repo@ref: explicit pins first, then the GitHub API (network)."""
    if re.fullmatch(r"[0-9a-f]{40}", ref):
        return ref
    key = f"{slug}@{ref}"
    if pins and key in pins:
        return pins[key]
    try:
        req = urllib.request.Request(
            f"https://api.github.com/repos/{slug}/commits/{ref}",
            headers={"User-Agent": WEB_UA, "Accept": "application/vnd.github+json"},
        )
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            sha = json.loads(resp.read().decode()).get("sha", "")
    except Exception:
        return None
    return sha if re.fullmatch(r"[0-9a-f]{40}", sha) else None


def cmd_fix(a):
    """Rewrites the mechanical findings in a local checkout (unpinned actions, write-all permissions). Never executes repo code."""
    target = a.target
    if not os.path.isdir(target):
        print(
            f"fix: {target} is not a directory; fix edits a checkout (clone the URL first)",
            file=sys.stderr,
        )
        return 1
    patch_path = getattr(a, "patch", None)
    if patch_path:
        parent = Path(patch_path).parent
        if not parent.is_dir():
            print(f"fix: patch directory does not exist: {parent}", file=sys.stderr)
            return 1
    pins = load_action_pins(a.pins) if a.pins else {}
    with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as fh:
        report_path = Path(fh.name)
    try:
        r = _mcp_exec(
            [
                "scan",
                target,
                "--json",
                str(report_path),
                "--no-color",
                "--no-docker",
                "--no-osv",
                "--no-trust",
                "--no-index",
            ]
        )
        try:
            report = json.loads(report_path.read_text(encoding="utf-8"))
        except ValueError:
            print(
                "fix: scan produced no report: " + ((r.stderr or r.stdout or "")[-600:]),
                file=sys.stderr,
            )
            return 1
    finally:
        report_path.unlink(missing_ok=True)
    findings = [
        f
        for f in report.get("findings") or []
        if isinstance(f, dict) and not f.get("suppressed") and _rule_of(f) in FIX_RULES
    ]
    by_file: dict[str, list[dict]] = {}
    for f in findings:
        by_file.setdefault(str(f.get("file") or ""), []).append(f)
    fixed, skipped, changed_files, diffs = [], [], [], []
    pending: list[tuple[Path, str]] = []
    for relpath, fs in sorted(by_file.items()):
        p = Path(target) / relpath
        try:
            original = p.read_text(encoding="utf-8")
        except OSError as ex:
            skipped.append({"file": relpath, "rule": "?", "reason": f"unreadable: {ex}"})
            continue
        lines = original.splitlines(keepends=True)
        changed = False
        for f in fs:
            rule = _rule_of(f)
            line_no = int(f.get("line") or 0)
            if line_no < 1 or line_no > len(lines):
                skipped.append({"file": relpath, "rule": rule, "reason": "line out of range"})
                continue
            line = lines[line_no - 1]
            if rule == "gha-unpinned-action":
                m = GH_USES_RE.match(line.rstrip("\n"))
                if not m:
                    skipped.append(
                        {"file": relpath, "rule": rule, "reason": "no owner/repo@ref on the line"}
                    )
                    continue
                slug, ref = m.group(2), m.group(3)
                sha = (
                    pins.get(f"{slug}@{ref}")
                    if a.no_network
                    else resolve_action_pin(slug, ref, pins)
                )
                if not sha:
                    skipped.append(
                        {"file": relpath, "rule": rule, "reason": f"cannot resolve {slug}@{ref}"}
                    )
                    continue
                new = f"{m.group(1)}{slug}@{sha}{m.group(4)}" + (
                    "\n" if line.endswith("\n") else ""
                )
                if new != line:
                    fixed.append(
                        {
                            "file": relpath,
                            "line": line_no,
                            "rule": rule,
                            "action": f"{slug}@{ref} -> @{sha}",
                        }
                    )
                    lines[line_no - 1] = new
                    changed = True
                continue
            # write-all is the broadest setting and therefore mechanical; scope-level `: write`
            # stays untouched because the job may genuinely need it.
            m = GH_WRITE_ALL_RE.match(line.rstrip("\n"))
            if m:
                indent = m.group(1)
                lines[line_no - 1] = f"{indent}permissions:\n{indent}  contents: read" + (
                    "\n" if line.endswith("\n") else ""
                )
                fixed.append(
                    {
                        "file": relpath,
                        "line": line_no,
                        "rule": rule,
                        "action": "permissions: write-all -> contents: read",
                    }
                )
                changed = True
            else:
                skipped.append(
                    {
                        "file": relpath,
                        "rule": rule,
                        "reason": "scope-level write; the job may need it, review by hand",
                    }
                )
        if changed:
            updated = "".join(lines)
            diff = "".join(
                difflib.unified_diff(
                    original.splitlines(keepends=True),
                    updated.splitlines(keepends=True),
                    fromfile=f"a/{relpath}",
                    tofile=f"b/{relpath}",
                )
            )
            diffs.append(diff)
            changed_files.append(relpath)
            pending.append((p, updated))
    patch_text = "".join(diffs)
    if patch_path:
        try:
            Path(patch_path).write_text(patch_text, encoding="utf-8")
        except OSError as ex:
            print(f"fix: cannot write patch {patch_path}: {ex}", file=sys.stderr)
            return 1
    if not a.dry_run:
        for p, updated in pending:
            try:
                p.write_text(updated, encoding="utf-8")
            except OSError as ex:
                print(f"fix: cannot write {p}: {ex}", file=sys.stderr)
                return 1
    for diff in diffs:
        sys.stdout.write(diff)
    suggestions = []
    for f in _active_findings(report):
        rule = _rule_of(f)
        if rule in FIX_RULES:
            continue
        rem = str(f.get("remediation") or remediation_for(f) or "").strip()
        if not rem:
            continue
        suggestions.append(
            {
                "rule": rule,
                "severity": f.get("severity"),
                "file": f.get("file"),
                "line": f.get("line"),
                "remediation": rem,
            }
        )
    out = {
        "dry_run": bool(a.dry_run),
        "patch": str(patch_path) if patch_path else None,
        "changed_files": changed_files,
        "fixed": fixed,
        "skipped": skipped,
        "suggested": suggestions[:50],
    }
    if a.json:
        Path(a.json).write_text(json.dumps(out, indent=2))
        print(f"[repobeagle] fix JSON written to {a.json}", file=sys.stderr)
    verb = "would fix" if a.dry_run else "fixed"
    print(
        f"{verb} {len(fixed)} issue(s) in {len(changed_files)} file(s)"
        + (f"; skipped {len(skipped)} (see --json)" if skipped else "")
    )
    if patch_path:
        print(f"reviewable patch written to {patch_path}")
    if suggestions:
        print(
            f"reviewable suggestions for {len(suggestions)} non-mechanical finding(s) (see --json)"
        )
    return 0


def _ref_target(text):
    """(git-url, ref) for a `url@ref` argument, or None for a report path."""
    if "@" not in str(text):
        return None
    target, ref = str(text).rsplit("@", 1)
    if not target or not ref or not re.match(r"^(https?://|git@|ssh://|file://)", target):
        return None
    return target, ref


def _active_findings(report):
    return [
        f
        for f in report.get("findings") or []
        if isinstance(f, dict) and not f.get("suppressed") and f.get("severity") in SEV_ORDER
    ]


def _finding_signature(f):
    return (
        int(f.get("line") or 0),
        str(f.get("title") or ""),
        str(f.get("snippet") or ""),
        str(f.get("meaning") or ""),
    )


def _capability_sets(report):
    caps = (report.get("meta") or {}).get("capabilities") or {}
    out: dict[str, dict[str, dict]] = {}
    for section, entries in caps.items():
        if not isinstance(entries, list):
            continue
        for entry in entries:
            if not isinstance(entry, dict):
                continue
            value = str(entry.get("value") or "")
            if value:
                out.setdefault(section, {}).setdefault(value, entry)
    return out


def _security_counts(report):
    counts = report.get("counts") if isinstance(report.get("counts"), dict) else {}
    out = {}
    for key in ("critical", "high", "medium", "low"):
        value = counts.get(key)
        out[key] = (
            int(value) if isinstance(value, (int, float)) and not isinstance(value, bool) else 0
        )
    return out


def _dependency_signals(report):
    values = set()
    available = False
    for item in _active_findings(report):
        path = item.get("dependency_path")
        if isinstance(path, list) and path:
            available = True
            values.add(str(path[-1]))
        elif item.get("dependency_note"):
            available = True
            values.add(str(item["dependency_note"]))
    return values, available


def _security_diff(old, new):
    old_counts, new_counts = _security_counts(old), _security_counts(new)
    delta = {key: new_counts[key] - old_counts[key] for key in old_counts}
    rank = {"GREEN": 0, "YELLOW": 1, "RED": 2}
    old_verdict = str(old.get("verdict") or "")
    new_verdict = str(new.get("verdict") or "")
    regressed = (
        old_verdict in rank and new_verdict in rank and rank[new_verdict] > rank[old_verdict]
    )
    improved = old_verdict in rank and new_verdict in rank and rank[new_verdict] < rank[old_verdict]
    old_caps, new_caps = _capability_sets(old), _capability_sets(new)
    caps_added: dict[str, list[dict]] = {}
    caps_removed: dict[str, list[dict]] = {}
    for section in sorted(set(old_caps) | set(new_caps)):
        before = old_caps.get(section) or {}
        after = new_caps.get(section) or {}
        added_values = sorted(set(after) - set(before))
        removed_values = sorted(set(before) - set(after))
        if added_values:
            caps_added[section] = [
                {
                    "value": value,
                    "file": after[value].get("file"),
                    "line": after[value].get("line"),
                }
                for value in added_values
            ]
        if removed_values:
            caps_removed[section] = [
                {
                    "value": value,
                    "file": before[value].get("file"),
                    "line": before[value].get("line"),
                }
                for value in removed_values
            ]
    old_deps, old_available = _dependency_signals(old)
    new_deps, new_available = _dependency_signals(new)
    dep_available = old_available or new_available
    deps_added = sorted(new_deps - old_deps) if dep_available else []
    deps_removed = sorted(old_deps - new_deps) if dep_available else []
    meaningful = bool(
        regressed or delta["critical"] > 0 or delta["high"] > 0 or caps_added or deps_added
    )
    return {
        "verdict": {
            "old": old_verdict,
            "new": new_verdict,
            "regressed": regressed,
            "improved": improved,
        },
        "counts": {"old": old_counts, "new": new_counts, "delta": delta},
        "capabilities": {"added": caps_added, "removed": caps_removed},
        "dependencies": {
            "available": dep_available,
            "added": deps_added,
            "removed": deps_removed,
        },
        "meaningful": meaningful,
    }


def _print_security_diff(security, C, sc):
    verdict = security.get("verdict") or {}
    if verdict.get("regressed") or verdict.get("improved"):
        label = "regressed" if verdict.get("regressed") else "improved"
        print(f"security: verdict {verdict.get('old')} -> {verdict.get('new')} ({label})")
    delta = (security.get("counts") or {}).get("delta") or {}
    nonzero = [
        f"{key} {delta[key]:+d}" for key in ("critical", "high", "medium", "low") if delta.get(key)
    ]
    if nonzero:
        print("security: counts " + ", ".join(nonzero))
    for label, caps in (
        ("new", security.get("capabilities", {}).get("added") or {}),
        ("removed", security.get("capabilities", {}).get("removed") or {}),
    ):
        for section, entries in caps.items():
            for entry in entries[:20]:
                loc = (
                    f"{entry.get('file')}:{entry.get('line')}"
                    if entry.get("line")
                    else str(entry.get("file") or "?")
                )
                print(f"security: {label} capability {section}: {entry.get('value')}  [{loc}]")
    deps = security.get("dependencies") or {}
    if deps.get("available"):
        for label, values in (
            ("new", deps.get("added") or []),
            ("removed", deps.get("removed") or []),
        ):
            for value in values[:20]:
                print(f"security: {label} dependency {value}")
    if security.get("meaningful") is False:
        print("security: no regression detected")


def version_review(a):
    """Scans two refs of one repository and reports only what changed; exits 1 on new findings at/above --min-severity."""
    from .scanners import ScanFailure, scan_json_report

    old_target, old_ref = _ref_target(a.old)
    new_target, new_ref = _ref_target(a.new)
    if old_target != new_target:
        print("diff: version review needs both refs of the same git URL", file=sys.stderr)
        return 2
    reports = {}
    for side, ref in (("old", old_ref), ("new", new_ref)):
        try:
            raw = scan_json_report(
                old_target,
                ref,
                profile="balanced",
                no_index=True,
                no_docker=getattr(a, "no_docker", False),
                no_osv=getattr(a, "no_osv", False),
                no_trust=getattr(a, "no_trust", False),
                jobs=1,
                timeout=getattr(a, "timeout", 1800),
            )
            reports[side] = json.loads(raw)
        except ScanFailure as ex:
            print(f"diff: scan of {old_target}@{ref} failed: {ex}", file=sys.stderr)
            return 2
    old, new = reports["old"], reports["new"]
    mo = old.get("meta") or {}
    mn = new.get("meta") or {}
    old_by_key: dict[tuple[str, str], list[dict]] = {}
    new_by_key: dict[tuple[str, str], list[dict]] = {}
    for f in _active_findings(old):
        old_by_key.setdefault((_rule_of(f), str(f.get("file") or "?")), []).append(f)
    for f in _active_findings(new):
        new_by_key.setdefault((_rule_of(f), str(f.get("file") or "?")), []).append(f)
    removed_keys = [k for k in old_by_key if k not in new_by_key]
    added_keys = [k for k in new_by_key if k not in old_by_key]
    changed, moved = [], []
    removed = [f for k in removed_keys for f in old_by_key[k]]
    added = [f for k in added_keys for f in new_by_key[k]]
    # Same rule and same evidence at a new path: a move, not an addition (renames must not gate).
    for f in list(added):
        match = next(
            (
                r
                for r in removed
                if _rule_of(r) == _rule_of(f)
                and r.get("snippet")
                and r.get("snippet") == f.get("snippet")
                and r.get("title") == f.get("title")
            ),
            None,
        )
        if match is not None:
            moved.append(
                {
                    "rule": _rule_of(f),
                    "severity": f.get("severity"),
                    "title": f.get("title"),
                    "from": match.get("file"),
                    "to": f.get("file"),
                }
            )
            added.remove(f)
            removed.remove(match)
    for key in sorted(set(old_by_key) & set(new_by_key)):
        if sorted(_finding_signature(x) for x in old_by_key[key]) != sorted(
            _finding_signature(x) for x in new_by_key[key]
        ):
            changed.append(
                {
                    "rule": key[0],
                    "file": key[1],
                    "old": [_finding_signature(x)[:2] for x in old_by_key[key]],
                    "new": [_finding_signature(x)[:2] for x in new_by_key[key]],
                }
            )
    gated = [
        f for f in added if SEV_ORDER.get(str(f.get("severity")), 0) >= SEV_ORDER[a.min_severity]
    ]
    security = _security_diff(old, new)
    old_caps, new_caps = _capability_sets(old), _capability_sets(new)
    caps_added: dict[str, list[dict]] = {}
    caps_removed: dict[str, list[dict]] = {}
    for section in sorted(set(old_caps) | set(new_caps)):
        before, after = old_caps.get(section) or {}, new_caps.get(section) or {}
        for value in sorted(set(after) - set(before)):
            caps_added.setdefault(section, []).append(
                {"value": value, "file": after[value].get("file"), "line": after[value].get("line")}
            )
        for value in sorted(set(before) - set(after)):
            caps_removed.setdefault(section, []).append(
                {
                    "value": value,
                    "file": before[value].get("file"),
                    "line": before[value].get("line"),
                }
            )
    C = (
        (lambda code, s: f"\033[{code}m{s}\033[0m")
        if (color_enabled() and not a.no_color)
        else (lambda code, s: s)
    )
    vc = {"RED": "1;41;97", "YELLOW": "1;43;30", "GREEN": "1;42;30"}
    show = lambda v: C(vc[v], v) if v in vc else (v or "?")
    print(f"version review: {old_target}")
    print(
        f"old: {show(old.get('verdict'))}  commit {str(mo.get('commit') or '?')[:12]}  findings {len(_active_findings(old))}"
    )
    print(
        f"new: {show(new.get('verdict'))}  commit {str(mn.get('commit') or '?')[:12]}  findings {len(_active_findings(new))}"
    )
    print(
        f"findings: added {len(added)}, removed {len(removed)}, changed {len(changed)}, moved {len(moved)} "
        f"(matching on rule + path; line moves are not additions)"
    )
    sc = {"critical": "1;91", "high": "91", "medium": "93", "low": "96", "info": "37"}
    for label, items in (("added", added), ("removed", removed)):
        for f in items[:50]:
            loc = f"{f['file']}:{f['line']}" if f.get("line") else str(f.get("file"))
            print(
                f"  {label:<7} {C(sc[f['severity']], f['severity'].upper().ljust(8))} {f['title']}  [{loc}]"
            )
        if len(items) > 50:
            print(f"  {label:<7} ... {len(items) - 50} more")
    for item in moved[:50]:
        print(
            f"  moved   {C(sc[item['severity']], item['severity'].upper().ljust(8))} {item['title']}  "
            f"[{item['from']} -> {item['to']}]"
        )
    for label, caps in (("+", caps_added), ("-", caps_removed)):
        for section, entries in caps.items():
            for entry in entries[:20]:
                print(
                    f"  capability {label} {section}: {entry['value']}  "
                    f"[{entry.get('file')}:{entry.get('line')}]"
                )
    _print_security_diff(security, C, sc)
    if not (added or removed or changed or moved or caps_added or caps_removed):
        print("no changes between the refs")
    if a.json:
        Path(a.json).write_text(
            json.dumps(
                {
                    "mode": "refs",
                    "old": {
                        "target": old_target,
                        "ref": old_ref,
                        "commit": mo.get("commit"),
                        "verdict": old.get("verdict"),
                        "counts": old.get("counts"),
                        "ruleset": mo.get("ruleset"),
                        "findings": len(_active_findings(old)),
                    },
                    "new": {
                        "target": new_target,
                        "ref": new_ref,
                        "commit": mn.get("commit"),
                        "verdict": new.get("verdict"),
                        "counts": new.get("counts"),
                        "ruleset": mn.get("ruleset"),
                        "findings": len(_active_findings(new)),
                    },
                    "added": added,
                    "removed": removed,
                    "changed": changed,
                    "moved": moved,
                    "capabilities": {"added": caps_added, "removed": caps_removed},
                    "security": security,
                    "gate": {"min_severity": a.min_severity, "added": len(gated)},
                },
                indent=2,
            )
        )
        print(f"[repobeagle] diff JSON written to {a.json}", file=sys.stderr)
    if gated:
        print(C("1;91", f"gate: {len(gated)} new finding(s) at/above {a.min_severity}"))
        return 1
    print(f"gate: no new findings at/above {a.min_severity}")
    return 0


def cmd_diff(a):
    """Compares two stored reports, or two refs of one repository (a version review)."""
    old_ref = _ref_target(a.old)
    new_ref = _ref_target(a.new)
    if not (Path(a.old).is_file() and Path(a.new).is_file()) and old_ref and new_ref:
        return version_review(a)
    try:
        old = json.loads(Path(a.old).read_text())
        new = json.loads(Path(a.new).read_text())
    except OSError as ex:
        print(f"diff: cannot read report: {ex}", file=sys.stderr)
        return 1
    except json.JSONDecodeError as ex:
        print(f"diff: a report is not valid JSON: {ex}", file=sys.stderr)
        return 1
    if not isinstance(old, dict) or not isinstance(new, dict):
        print("diff: report roots must be JSON objects", file=sys.stderr)
        return 1
    mo, mn = old.get("meta") or {}, new.get("meta") or {}
    if mo.get("profile") and mn.get("profile") and mo["profile"] != mn["profile"]:
        print(
            f"diff: reports were produced with different profiles ({mo['profile']} vs {mn['profile']}); "
            "findings may differ because of the thresholds, not the code",
            file=sys.stderr,
        )
    if mo.get("ruleset") and mn.get("ruleset") and mo["ruleset"] != mn["ruleset"]:
        print(
            f"diff: reports were produced by different rulesets ({mo['ruleset']} vs {mn['ruleset']}); "
            "added/removed may include rule changes",
            file=sys.stderr,
        )
    gated, added, removed, old_n, new_n = gate_findings(old, new, a.min_severity)
    security = _security_diff(old, new)
    C = (
        (lambda code, s: f"\033[{code}m{s}\033[0m")
        if (color_enabled() and not a.no_color)
        else (lambda code, s: s)
    )
    vc = {"RED": "1;41;97", "YELLOW": "1;43;30", "GREEN": "1;42;30"}
    show = lambda v: C(vc[v], v) if v in vc else (v or "?")
    print(
        f"baseline: {show(old.get('verdict'))}  profile {mo.get('profile', '?')}  findings {old_n}  ({a.old})"
    )
    print(
        f"current:  {show(new.get('verdict'))}  profile {mn.get('profile', '?')}  findings {new_n}  ({a.new})"
    )
    print(
        f"added {len(added)}, removed {len(removed)} (matching on rule + file; line moves are not changes)"
    )
    sc = {"critical": "1;91", "high": "91", "medium": "93", "low": "96", "info": "37"}
    for label, items in (("added", added), ("removed", removed)):
        for f in items[:50]:
            loc = f"{f['file']}:{f['line']}" if f.get("line") else f"{f.get('file')}"
            print(
                f"  {label:<7} {C(sc[f['severity']], f['severity'].upper().ljust(8))} {f['title']}  [{loc}]"
            )
        if len(items) > 50:
            print(f"  {label:<7} ... {len(items) - 50} more")
    _print_security_diff(security, C, sc)
    if a.json:
        Path(a.json).write_text(
            json.dumps(
                {
                    "old": {
                        "verdict": old.get("verdict"),
                        "profile": mo.get("profile"),
                        "ruleset": mo.get("ruleset"),
                        "findings": old_n,
                    },
                    "new": {
                        "verdict": new.get("verdict"),
                        "profile": mn.get("profile"),
                        "ruleset": mn.get("ruleset"),
                        "findings": new_n,
                    },
                    "added": added,
                    "removed": removed,
                    "security": security,
                    "gate": {"min_severity": a.min_severity, "added": len(gated)},
                },
                indent=2,
            )
        )
        print(f"[repobeagle] diff JSON written to {a.json}", file=sys.stderr)
    if gated:
        print(C("1;91", f"gate: {len(gated)} new finding(s) at/above {a.min_severity}"))
        return 1
    print(f"gate: no new findings at/above {a.min_severity}")
    return 0


def cmd_export(a):
    """Converts a stored report to SARIF, Markdown or normalized JSON. Never scans, never touches the network."""
    try:
        d = json.loads(Path(a.report).read_text())
    except OSError as ex:
        print(f"export: cannot read {a.report}: {ex}", file=sys.stderr)
        return 1
    except json.JSONDecodeError as ex:
        print(f"export: {a.report} is not valid JSON: {ex}", file=sys.stderr)
        return 1
    if not isinstance(d, dict):
        print("export: report root must be a JSON object", file=sys.stderr)
        return 1
    if a.format == "sarif":
        text = json.dumps(sarif_report(d), indent=2)
    elif a.format == "markdown":
        text = markdown_report(d)
    elif a.format == "html":
        text = html_report(d)
    else:
        text = json.dumps(d, indent=2)
    if not text.endswith("\n"):
        text += "\n"
    if a.out:
        Path(a.out).write_text(text)
        print(f"[repobeagle] {a.format} written to {a.out}", file=sys.stderr)
    else:
        sys.stdout.write(text)
    return 0


# ---------------------------------------------------------------------------
# Trend: verdict/rule history from the per-SHA reports on a badge branch
# ---------------------------------------------------------------------------
TREND_COMMIT_RE = re.compile(r"repobeagle:\s+(?:GREEN|YELLOW|RED)\s+for\s+([0-9a-f]{40})\b")


TREND_VERDICTS = ("GREEN", "YELLOW", "RED")


TREND_LETTER = {"GREEN": "G", "YELLOW": "Y", "RED": "R"}


def _trend_headers(accept="application/vnd.github+json"):
    token = os.environ.get("BEAGLE_GITHUB_TOKEN") or os.environ.get("GITHUB_TOKEN") or ""
    headers = {"User-Agent": "repobeagle", "Accept": accept}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    return headers


def _trend_get(url, accept="application/vnd.github+json", timeout=30):
    body, _ = _web_get(
        url, timeout, headers=_trend_headers(accept), accept=accept, cap=WEB_MAX_BYTES
    )
    return body


def _trend_iso(epoch):
    return datetime.fromtimestamp(epoch, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _trend_count(value):
    try:
        return int(value or 0)
    except (TypeError, ValueError):
        return 0


def _trend_entry(raw, label, fallback_epoch=None):
    """One report file -> (entry, None), or (None, reason). Hostile input never raises."""
    try:
        d = json.loads(raw)
    except (ValueError, UnicodeDecodeError):
        return None, "not valid JSON"
    if not isinstance(d, dict):
        return None, "JSON root is not an object"
    verdict = d.get("verdict")
    if verdict not in TREND_VERDICTS:
        return None, "no GREEN/YELLOW/RED verdict"
    meta: dict[str, Any] = d["meta"] if isinstance(d.get("meta"), dict) else {}
    counts: dict[str, Any] = d["counts"] if isinstance(d.get("counts"), dict) else {}
    epoch = _trend_epoch(meta.get("scanned_at")) if meta.get("scanned_at") else None
    if epoch is None:
        epoch = fallback_epoch
    if epoch is None:
        return None, "no timestamp (meta.scanned_at or file time)"
    try:
        at = _trend_iso(epoch)
    except (OverflowError, OSError, ValueError):
        return None, "timestamp out of range"
    rules = sorted(
        {
            _rule_of(f)
            for f in (d.get("findings") or [])
            if isinstance(f, dict) and not f.get("suppressed") and f.get("severity") in SEV_ORDER
        }
    )
    return {
        "at": at,
        "epoch": epoch,
        "file": label,
        "sha": str(meta.get("scanned_sha") or meta.get("commit") or ""),
        "verdict": verdict,
        "counts": {k: _trend_count(counts.get(k)) for k in ("critical", "high", "medium", "low")},
        "rules": rules,
        "ruleset": str(meta.get("ruleset") or ""),
        "version": str(d.get("version") or ""),
    }, None


def _trend_published(slug, branch, limit):
    """Read the report-<sha>.json files a badge branch's own commits name, oldest first.

    Ordering and timestamps come from the badge-branch commits (the workflow message names
    the full scanned SHA); a SHA scanned twice keeps its newest report.
    """
    api = os.environ.get("BEAGLE_GITHUB_API", "https://api.github.com").rstrip("/")
    ref = urllib.parse.quote(branch, safe="")
    picks: list[tuple[str, str, str]] = []
    seen: set[str] = set()
    page = 1
    while len(picks) < limit and page <= 20:
        batch = json.loads(
            _trend_get(f"{api}/repos/{slug}/commits?sha={ref}&per_page=100&page={page}") or b"[]"
        )
        if not isinstance(batch, list) or not batch:
            break
        for c in batch:
            if len(picks) >= limit:
                break
            commit = c.get("commit") if isinstance(c, dict) else None
            msg = (
                ((commit or {}).get("message") or "").splitlines()[0]
                if isinstance(commit, dict)
                else ""
            )
            m = TREND_COMMIT_RE.search(msg)
            if not m:
                continue
            name = f"report-{m.group(1)[:7]}.json"
            if name in seen:
                continue
            seen.add(name)
            at = (
                (((commit or {}).get("committer") or {}).get("date") or "")
                if isinstance(commit, dict)
                else ""
            )
            picks.append((at, m.group(1), name))
        if len(batch) < 100:
            break
        page += 1
    entries, skipped = [], []
    for at, sha, name in reversed(picks):
        try:
            if os.environ.get("BEAGLE_GITHUB_TOKEN") or os.environ.get("GITHUB_TOKEN"):
                raw = _trend_get(
                    f"{api}/repos/{slug}/contents/{name}?ref={ref}",
                    accept="application/vnd.github.raw",
                )
            else:
                try:
                    raw = _trend_get(f"https://raw.githubusercontent.com/{slug}/{ref}/{name}")
                except urllib.error.HTTPError as ex:
                    if ex.code != 404:
                        raise
                    raw = _trend_get(
                        f"{api}/repos/{slug}/contents/{name}?ref={ref}",
                        accept="application/vnd.github.raw",
                    )
        except Exception as ex:
            skipped.append({"file": name, "reason": f"fetch failed: {str(ex)[:140]}"})
            continue
        entry, reason = _trend_entry(raw, name, _trend_epoch(at))
        if entry is None:
            skipped.append({"file": name, "reason": reason})
            continue
        entry["sha"] = entry["sha"] or sha
        entries.append(entry)
    return entries, skipped


def _trend_local(files):
    """Read local report files; ordering falls back to file mtime when meta.scanned_at is absent."""
    entries, skipped = [], []
    for p in files:
        try:
            raw = p.read_bytes()
            fallback = p.stat().st_mtime
        except OSError as ex:
            skipped.append({"file": str(p), "reason": f"unreadable: {ex}"})
            continue
        entry, reason = _trend_entry(raw, str(p), fallback)
        if entry is None:
            skipped.append({"file": str(p), "reason": reason})
            continue
        entries.append(entry)
    return entries, skipped


def trend_series(entries, skipped):
    """Ordered verdict/rule series plus first RED, per-rule regressions and the current streak.

    Reports from another ruleset/version than the newest report are skipped: their rule ids
    are not comparable, and a ruleset change legitimately resets the series.
    """
    entries.sort(key=lambda e: (e["epoch"], e["sha"], e["file"]))
    if not entries:
        return {
            "reports": [],
            "skipped": skipped,
            "series": [],
            "first_red": None,
            "current": None,
            "regressions": [],
        }
    ref = entries[-1]
    kept = []
    for e in entries:
        changed = [k for k in ("ruleset", "version") if ref[k] and e[k] and e[k] != ref[k]]
        if changed:
            skipped.append(
                {
                    "file": e["file"],
                    "reason": f"different {' and '.join(changed)} "
                    f"({e['ruleset'] or e['version']} vs {ref['ruleset'] or ref['version']})",
                }
            )
            continue
        kept.append(e)
    kept.sort(key=lambda e: (e["epoch"], e["sha"], e["file"]))
    series = [
        {
            "at": e["at"],
            "sha": e["sha"],
            "verdict": e["verdict"],
            "rules": len(e["rules"]),
            "file": e["file"],
        }
        for e in kept
    ]
    first_red = next((e for e in kept if e["verdict"] == "RED"), None)
    tail = kept[-1]["verdict"] if kept else None
    streak = 0
    since = None
    for e in reversed(kept):
        if e["verdict"] != tail:
            break
        streak += 1
        since = e
    seen = set(kept[0]["rules"]) if kept else set()
    regressions = []
    for e in kept[1:]:
        for rule in e["rules"]:
            if rule not in seen:
                regressions.append(
                    {"rule": rule, "at": e["at"], "sha": e["sha"], "file": e["file"]}
                )
        seen.update(e["rules"])
    if regressions:
        counts: dict[str, int] = {}
        for e in kept:
            for rule in e["rules"]:
                counts[rule] = counts.get(rule, 0) + 1
        for r in regressions:
            r["reports"] = counts.get(r["rule"], 1)
    return {
        "reports": kept,
        "skipped": skipped,
        "series": series,
        "first_red": (
            {"at": first_red["at"], "sha": first_red["sha"], "file": first_red["file"]}
            if first_red
            else None
        ),
        "current": (
            {
                "verdict": tail,
                "streak": streak,
                "since": since["at"] if since else None,
                "sha": since["sha"] if since else "",
            }
            if kept
            else None
        ),
        "regressions": regressions,
    }


def cmd_trend(a):
    """Reads the reports already published on a badge branch (or local report files); never scans."""
    targets = list(a.target)
    paths = [Path(t) for t in targets]
    slug = None
    if all(p.exists() for p in paths):
        files = []
        for p in paths:
            if p.is_dir():
                found = sorted(p.glob("report-*.json"))
                if not found:
                    print(f"trend: no report-*.json in {p}", file=sys.stderr)
                    return 1
                files.extend(found)
            else:
                files.append(p)
        entries, skipped = _trend_local(files)
        label = str(paths[0]) if len(paths) == 1 else f"{targets[0]} … ({len(files)} reports)"
    elif len(targets) == 1:
        slug = github_slug(targets[0])
        if not slug:
            print(
                f"trend: {targets[0]!r} is neither a local path nor a github repo", file=sys.stderr
            )
            return 1
        try:
            entries, skipped = _trend_published(slug, a.branch, max(1, a.limit))
        except urllib.error.HTTPError as ex:
            hint = " (no badge branch, or no reports pushed yet)" if ex.code == 404 else ""
            print(f"trend: cannot read {slug}@{a.branch}: HTTP {ex.code}{hint}", file=sys.stderr)
            return 1
        except Exception as ex:
            print(f"trend: cannot read {slug}@{a.branch}: {str(ex)[:160]}", file=sys.stderr)
            return 1
        label = f"{slug} (branch {a.branch})"
    else:
        print(
            "trend: give one github repo, or local report files/directories (not both)",
            file=sys.stderr,
        )
        return 1
    data = trend_series(entries, skipped)
    kept = data["reports"]
    if not kept:
        print(f"trend: no usable reports ({len(data['skipped'])} skipped)", file=sys.stderr)
        for s in data["skipped"][:10]:
            print(f"  {s['file']}: {s['reason']}", file=sys.stderr)
        return 1
    C = (
        (lambda code, s: f"\033[{code}m{s}\033[0m")
        if (color_enabled() and not a.no_color)
        else (lambda code, s: s)
    )
    vc = {"RED": "1;41;97", "YELLOW": "1;43;30", "GREEN": "1;42;30"}
    print(f"repobeagle trend: {label}")
    print(
        f"reports: {len(kept)} used, {len(data['skipped'])} skipped "
        f"({kept[0]['at']} .. {kept[-1]['at']})"
    )
    print(f"{'scanned at':<21} {'commit':<9} {'verdict':<8} crit/high/med/low")
    for e in kept:
        v = C(vc[e["verdict"]], e["verdict"].ljust(8))
        c = e["counts"]
        print(
            f"{e['at']:<21} {(e['sha'][:7] or '?'):<9} {v} "
            f"{c['critical']}/{c['high']}/{c['medium']}/{c['low']}"
        )
    print(f"series: {' '.join(TREND_LETTER[e['verdict']] for e in kept)} (oldest -> newest)")
    fr = data["first_red"]
    print(f"first RED: {fr['at']} ({fr['sha'][:7] or fr['file']})" if fr else "first RED: none")
    cur = data["current"]
    if cur:
        print(
            f"current: {cur['verdict']} streak {cur['streak']}"
            + (f" (since {cur['since']})" if cur["since"] else "")
        )
    if data["regressions"]:
        print("regressions by rule (first seen after a report without it):")
        for r in data["regressions"]:
            print(f"  {r['rule']}  {r['at']}  {r['sha'][:7] or '?'}  ({r['reports']} report(s))")
    else:
        print("regressions: none")
    for s in data["skipped"][:10]:
        print(f"skipped {s['file']}: {s['reason']}")
    if len(kept) < 3:
        print("note: a trend needs three or more comparable reports", file=sys.stderr)
    if a.json:
        Path(a.json).write_text(json.dumps(data, indent=2))
        print(f"[repobeagle] JSON written to {a.json}", file=sys.stderr)
    return 0


MCP_PROTOCOL = "2024-11-05"


def add_org_policy_args(parser):
    parser.add_argument(
        "--org-policy", metavar="FILE", help="signed organization policy bundle JSON"
    )
    parser.add_argument(
        "--org-trust", metavar="FILE", help="pinned local trust roots for organization policy"
    )
    parser.add_argument(
        "--org-policy-cache", metavar="DIR", help="per-tenant organization policy cache directory"
    )
    parser.add_argument("--org-tenant", metavar="ID")
    parser.add_argument("--org-audience", metavar="ID")
    parser.add_argument("--org-project", metavar="ID")
    parser.add_argument("--org-platform", metavar="OS/ARCH")
    parser.add_argument(
        "--org-require-policy",
        action="store_true",
        help="hold actions when mandatory organization policy is missing/expired",
    )
    parser.add_argument("--org-offline-grace", type=int, metavar="SECONDS")


def _org_policy_kwargs(a):
    return {
        "org_policy_bundle": getattr(a, "org_policy", None),
        "org_policy_trust": getattr(a, "org_trust", None),
        "org_policy_cache": getattr(a, "org_policy_cache", None),
        "org_tenant": getattr(a, "org_tenant", None),
        "org_audience": getattr(a, "org_audience", None),
        "org_project": getattr(a, "org_project", None),
        "org_platform": getattr(a, "org_platform", None),
        "org_required": True if getattr(a, "org_require_policy", False) else None,
        "org_offline_grace": getattr(a, "org_offline_grace", None),
    }


def _org_policy_env(a):
    env = {}
    mapping = [
        ("org_policy", "BEAGLE_ORG_POLICY_BUNDLE"),
        ("org_trust", "BEAGLE_ORG_POLICY_TRUST"),
        ("org_policy_cache", "BEAGLE_ORG_POLICY_CACHE"),
        ("org_tenant", "BEAGLE_ORG_TENANT"),
        ("org_audience", "BEAGLE_ORG_AUDIENCE"),
        ("org_project", "BEAGLE_ORG_PROJECT"),
        ("org_platform", "BEAGLE_ORG_PLATFORM"),
    ]
    for attr, var in mapping:
        val = getattr(a, attr, None)
        if val:
            env[var] = str(val)
    if getattr(a, "org_require_policy", False):
        env["BEAGLE_ORG_POLICY_REQUIRED"] = "1"
    if getattr(a, "org_offline_grace", None) is not None:
        env["BEAGLE_ORG_OFFLINE_GRACE"] = str(a.org_offline_grace)
    return env


def _org_policy_flags(a):
    flags = []
    for attr, flag in (
        ("org_policy", "--org-policy"),
        ("org_trust", "--org-trust"),
        ("org_policy_cache", "--org-policy-cache"),
        ("org_tenant", "--org-tenant"),
        ("org_audience", "--org-audience"),
        ("org_project", "--org-project"),
        ("org_platform", "--org-platform"),
    ):
        val = getattr(a, attr, None)
        if val:
            flags += [flag, str(val)]
    if getattr(a, "org_require_policy", False):
        flags.append("--org-require-policy")
    if getattr(a, "org_offline_grace", None) is not None:
        flags += ["--org-offline-grace", str(a.org_offline_grace)]
    return flags


def _mcp_contract(a, digest, action, facts=None, scope="read-only"):
    try:
        ctx = resolve_policy_context(consumer=True, **_org_policy_kwargs(a))
    except PolicyError as ex:
        return {
            "decision": "INSUFFICIENT",
            "action": action,
            "subject_digest": digest,
            "scope": scope,
            "reason_codes": ["POLICY_INVALID"],
            "policy_digest": "",
            "remediation": f"Fix organization policy: {ex}",
            "tenant": "default",
        }
    decision = decide(action, {"digest": digest}, facts or {}, ctx)
    return {
        "decision": decision.outcome,
        "action": action,
        "subject_digest": digest,
        "scope": scope,
        "reason_codes": list(decision.reason_codes),
        "policy_digest": decision.policy_digest,
        "remediation": decision.next_step,
        "tenant": ctx.organization or getattr(a, "org_tenant", None) or "default",
        "hold": bool(ctx.hold_reason),
    }


MCP_TOOLS = [
    {
        "name": "scan_repo",
        "description": "Statically scan a git URL or local directory and return the GREEN/YELLOW/RED verdict with the top findings. Never executes repository code. Blocking: the call returns when the scan finishes (default budget 1800 s).",
        "inputSchema": {
            "type": "object",
            "required": ["target"],
            "properties": {
                "target": {
                    "type": "string",
                    "description": "git URL (https/ssh) or existing local directory",
                },
                "action": {
                    "type": "string",
                    "enum": list(SAFETY_ACTIONS),
                    "description": "Evaluate this action under consumer policy. The MCP call does not execute it.",
                },
                "profile": {
                    "type": "string",
                    "enum": ["strict", "balanced", "relaxed"],
                    "description": "verdict thresholds (default balanced)",
                },
                "privacy_only": {
                    "type": "boolean",
                    "description": "report only privacy/telemetry findings",
                },
                "network": {
                    "type": "boolean",
                    "description": "run OSV vulnerability and GitHub trust lookups (default true)",
                },
                "ref": {
                    "type": "string",
                    "description": "branch, tag or commit to scan (git URLs only)",
                },
                "since": {
                    "type": "string",
                    "description": "only scan files changed since this revision (diff verdict; git URLs only)",
                },
                "timeout_seconds": {
                    "type": "integer",
                    "minimum": 5,
                    "maximum": 1800,
                    "description": "kill the scan after this many seconds (default 1800); clients must allow at least this long for the reply",
                },
            },
        },
    },
    {
        "name": "verify_badge",
        "description": "Verify a published repobeagle badge: Sigstore signature, report freshness against HEAD, and report self-consistency.",
        "inputSchema": {
            "type": "object",
            "required": ["repo"],
            "properties": {
                "repo": {"type": "string", "description": "github slug, e.g. owner/repo"}
            },
        },
    },
    {
        "name": "explain_report",
        "description": "Explain how a stored report's verdict follows from its profile thresholds, including the margin to the next tier.",
        "inputSchema": {
            "type": "object",
            "required": ["report"],
            "properties": {
                "report": {
                    "type": "string",
                    "description": "path to a report.json produced by 'scan --json' (the scan_repo tool returns one)",
                }
            },
        },
    },
    {
        "name": "evaluate",
        "description": "Read-only decision contract: returns the decision outcome, exact digest, scope, policy digest and remediation for an action under the active policy (including organization policy). Never changes state.",
        "inputSchema": {
            "type": "object",
            "required": ["digest", "action"],
            "properties": {
                "digest": {"type": "string", "description": "exact artifact digest (algo:hex)"},
                "action": {"type": "string", "enum": list(SAFETY_ACTIONS)},
                "scope": {"type": "string", "description": "scope label (default read-only)"},
                "facts": {"type": "object", "description": "optional decision facts"},
            },
        },
    },
    {
        "name": "request_state_change",
        "description": "State-changing agent action: requires independent caller authorization (BEAGLE_AGENT_AUTH_TOKEN) and still never executes target code from MCP.",
        "inputSchema": {
            "type": "object",
            "required": ["digest", "action", "authorization"],
            "properties": {
                "digest": {"type": "string"},
                "action": {"type": "string", "enum": list(SAFETY_ACTIONS)},
                "authorization": {
                    "type": "string",
                    "description": "independent caller authorization token",
                },
                "facts": {"type": "object"},
            },
        },
    },
]


def _mcp_exec(args, timeout=1800):
    cmd = entry_command() + args
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    return r


def _mcp_workdir():
    """Report directory under the user cache, pruned to the 20 most recent scans."""
    base = (
        Path(
            os.environ.get("XDG_CACHE_HOME") or (Path(os.environ.get("HOME") or "/tmp") / ".cache")
        )
        / "repobeagle"
        / "mcp"
    )
    base.mkdir(parents=True, exist_ok=True)
    try:
        old = sorted((p for p in base.iterdir() if p.is_dir()), key=lambda p: p.stat().st_mtime)
        for p in old[:-19]:
            shutil.rmtree(p, ignore_errors=True)
    except OSError:
        pass
    return Path(tempfile.mkdtemp(prefix="scan-", dir=base))


def mcp_scan(a, *, server=None):
    target = a.get("target")
    if not isinstance(target, str) or not target:
        raise ValueError("target is required")
    prof = a.get("profile") or "balanced"
    if prof not in PROFILES:
        raise ValueError(f"profile must be one of {sorted(PROFILES)}")
    try:
        timeout = int(a.get("timeout_seconds", 1800))
    except (TypeError, ValueError):
        raise ValueError("timeout_seconds must be an integer number of seconds")
    if not 5 <= timeout <= 1800:
        raise ValueError("timeout_seconds must be between 5 and 1800")
    work = _mcp_workdir()
    rep = work / "report.json"
    args = ["scan", target, "--json", str(rep), "--no-color", "--no-index"]
    if prof != "balanced":
        args.append("--" + prof)
    if a.get("privacy_only"):
        args.append("--privacy-only")
    if a.get("network") is False:
        args += ["--no-osv", "--no-trust"]
    if a.get("ref"):
        args += ["--ref", str(a["ref"])]
    if a.get("since"):
        args += ["--since", str(a["since"])]
    if a.get("action"):
        if str(a["action"]) not in ACTION_SET:
            raise ValueError(f"action must be one of {sorted(ACTION_SET)}")
        args += ["--consumer", "--action", str(a["action"])]
    try:
        if server is None:
            r = _mcp_exec(args, timeout=timeout)
        else:
            r = subprocess.run(
                entry_command() + args,
                capture_output=True,
                text=True,
                timeout=timeout,
                env={**os.environ, **_org_policy_env(server)},
            )
    except subprocess.TimeoutExpired:
        raise RuntimeError(
            f"scan exceeded timeout_seconds={timeout}; the process was killed. "
            "Raise timeout_seconds for huge repositories."
        )
    try:
        if rep.stat().st_size > 32 * 1024 * 1024:
            raise RuntimeError("report exceeds the 32 MiB MCP read limit")
        d = json.loads(rep.read_text())
    except RuntimeError:
        raise
    except Exception:
        raise RuntimeError((r.stderr or r.stdout or "scan produced no report")[-800:])
    meta = d.get("meta") or {}
    fs = [f for f in d.get("findings") or [] if isinstance(f, dict) and not f.get("suppressed")]
    top = sorted(fs, key=lambda f: -SEV_ORDER.get(str(f.get("severity")), 0))[:15]
    safety = meta["safety"] if isinstance(meta.get("safety"), dict) else None
    decisions = {}
    requested = None
    if safety:
        requested = safety.get("requested_action")
        for action, dec in (safety.get("decisions") or {}).items():
            if isinstance(dec, dict):
                decisions[action] = {
                    "outcome": dec.get("outcome"),
                    "reason_codes": dec.get("reason_codes") or [],
                    "next_step": dec.get("next_step"),
                    "missing_checks": dec.get("missing_checks") or [],
                }
    requested_dec = decisions.get(requested) if requested else None
    if a.get("action") and (
        requested != a["action"]
        or not requested_dec
        or not safety
        or safety.get("enforcement") != "enforced"
    ):
        raise RuntimeError("consumer decision unavailable")
    policy = (safety or {}).get("policy") or {}
    return {
        "policy_digest": policy.get("digest"),
        "tenant": policy.get("organization") or "default",
        "hold": bool(policy.get("hold_reason")),
        "target": target,
        "verdict": d.get("verdict"),
        "counts": d.get("counts"),
        "why": d.get("why"),
        "scope": meta.get("scope"),
        "privacy_profile": meta.get("privacy_profile"),
        "findings_total": len(fs),
        "findings": [
            {
                "severity": f.get("severity"),
                "rule": _rule_of(f),
                "file": f.get("file"),
                "line": f.get("line"),
                "title": f.get("title"),
            }
            for f in top
        ],
        "requested_action": requested,
        "decision": requested_dec,
        "decisions": decisions,
        "subject_digest": ((safety or {}).get("identity") or {}).get("subject_digest"),
        "enforcement": (safety or {}).get("enforcement"),
        "report": str(rep),
    }


def _mcp_evaluate_contract(a, digest, action, facts, scope="read-only"):
    """Evaluate one action, optionally reusing a signed verdict with fresh policy resolution."""
    cache_dir = getattr(a, "verdict_cache", None)
    key_file = getattr(a, "verdict_key", None)
    if bool(cache_dir) != bool(key_file):
        raise ValueError("--verdict-cache and --verdict-key must be given together")
    if not cache_dir or not key_file:
        return _mcp_contract(a, digest, action, facts, scope=scope)
    cache_dir = str(cache_dir)
    key_file = str(key_file)
    from .contracts import digest_of
    from .verdict_cache import (
        SignedVerdictCache,
        public_key_for_key_file,
        signer_for_key_file,
    )

    try:
        ctx = resolve_policy_context(consumer=True, **_org_policy_kwargs(a))
    except PolicyError as ex:
        return {
            "decision": "INSUFFICIENT",
            "action": action,
            "subject_digest": digest,
            "scope": scope,
            "reason_codes": ["POLICY_INVALID"],
            "policy_digest": "",
            "remediation": f"Fix organization policy: {ex}",
            "tenant": "default",
            "reused": False,
        }
    cache = SignedVerdictCache(cache_dir)
    public_key = public_key_for_key_file(key_file)
    signer = signer_for_key_file(key_file)
    scope_digest = digest_of(
        {
            "scope": scope,
            "facts": facts,
            "digest": digest,
            "action": action,
            "policy": ctx.digest,
        }
    )
    hit = cache.get(
        public_key=public_key,
        subject_digest=digest,
        policy_digest=ctx.digest,
        action=action,
        scope=scope,
        scope_digest=scope_digest,
    )
    if hit.get("ok"):
        dec = hit["decision"]
        return {
            "decision": dec.get("outcome"),
            "action": action,
            "subject_digest": digest,
            "scope": scope,
            "reason_codes": list(dec.get("reason_codes") or []),
            "policy_digest": dec.get("policy_digest") or ctx.digest,
            "remediation": dec.get("next_step") or "",
            "tenant": ctx.organization or getattr(a, "org_tenant", None) or "default",
            "hold": bool(ctx.hold_reason),
            "reused": True,
        }
    decision = decide(action, {"digest": digest}, facts, ctx)
    cache.put(
        decision,
        signer=signer,
        subject_digest=digest,
        policy_digest=ctx.digest,
        action=action,
        scope=scope,
        scope_digest=scope_digest,
    )
    return {
        "decision": decision.outcome,
        "action": action,
        "subject_digest": digest,
        "scope": scope,
        "reason_codes": list(decision.reason_codes),
        "policy_digest": decision.policy_digest,
        "remediation": decision.next_step,
        "tenant": ctx.organization or getattr(a, "org_tenant", None) or "default",
        "hold": bool(ctx.hold_reason),
        "reused": False,
    }


def mcp_server(a):
    """JSON-RPC 2.0 over stdio (MCP): tools only, no prompts. stdlib only, never executes repo code."""
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except json.JSONDecodeError:
            continue
        if not isinstance(msg, dict):
            continue
        method, mid = msg.get("method"), msg.get("id")
        params = msg.get("params") or {}
        if method in ("notifications/initialized", "notifications/cancelled"):
            continue
        res: dict[str, Any]
        if method == "initialize":
            res = {
                "protocolVersion": params.get("protocolVersion") or MCP_PROTOCOL,
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "repobeagle", "version": VERSION},
            }
        elif method == "ping":
            res = {}
        elif method == "tools/list":
            res = {"tools": MCP_TOOLS}
        elif method == "tools/call":
            name = params.get("name")
            args = params.get("arguments") or {}
            try:
                if name == "scan_repo":
                    if len(json.dumps(args)) > 64 * 1024:
                        raise ValueError("arguments exceed the 64 KiB MCP limit")
                    if "action" in args and (
                        not isinstance(args["action"], str) or args["action"] not in ACTION_SET
                    ):
                        raise ValueError("invalid action")
                    payload = mcp_scan({**args, "action": args.get("action", "execute")}, server=a)
                    # Preserve the scanner's full evidence and exact subject. The displayed
                    # top findings are truncated and cannot support an independent verdict.
                    chosen = payload["decision"]
                    payload["contract"] = {
                        "decision": chosen["outcome"],
                        "action": payload["requested_action"],
                        "subject_digest": payload["subject_digest"],
                        "scope": str(payload["scope"] or "full"),
                        "reason_codes": chosen["reason_codes"],
                        "policy_digest": payload["policy_digest"],
                        "remediation": chosen["next_step"],
                        "tenant": payload["tenant"],
                        "hold": payload["hold"],
                    }
                elif name == "evaluate":
                    digest = args.get("digest")
                    action_req = args.get("action")
                    if not isinstance(digest, str) or not digest:
                        raise ValueError("digest is required")
                    if action_req not in ACTION_SET:
                        raise ValueError("action must be one of " + ", ".join(SAFETY_ACTIONS))
                    facts = args["facts"] if isinstance(args.get("facts"), dict) else {}
                    payload = {
                        "read_only": True,
                        "contract": _mcp_evaluate_contract(
                            a,
                            digest,
                            action_req,
                            facts,
                            scope=str(args.get("scope") or "read-only"),
                        ),
                    }
                elif name == "request_state_change":
                    expected = os.environ.get("BEAGLE_AGENT_AUTH_TOKEN")
                    if not expected or str(args.get("authorization") or "") != expected:
                        raise PermissionError(
                            "independent caller authorization required for state-changing agent actions"
                        )
                    digest = str(args.get("digest") or "")
                    action_req = args.get("action")
                    if action_req not in ACTION_SET:
                        raise ValueError("action must be one of " + ", ".join(SAFETY_ACTIONS))
                    facts = args["facts"] if isinstance(args.get("facts"), dict) else {}
                    payload = {
                        "authorized": True,
                        "state_change_performed": False,
                        "note": "MCP never executes target code; privileged state changes require a separate authorized workflow",
                        "contract": _mcp_contract(
                            a, digest, action_req, facts, scope="state-change"
                        ),
                    }
                elif name == "verify_badge":
                    repo = args.get("repo")
                    if not isinstance(repo, str) or not repo:
                        raise ValueError("repo is required")
                    r = _mcp_exec(["verify", repo])
                    payload = {
                        "repo": repo,
                        "exit_code": r.returncode,
                        "output": ((r.stdout or "") + (r.stderr or ""))[-2000:],
                    }
                    out_digest = "sha256:" + hashlib.sha256(payload["output"].encode()).hexdigest()
                    payload["contract"] = _mcp_contract(
                        a,
                        out_digest,
                        "download",
                        {"complete": r.returncode == 0, "findings": []},
                        scope="read-only",
                    )
                elif name == "explain_report":
                    path = args.get("report")
                    if not isinstance(path, str) or not path:
                        raise ValueError("report is required")
                    r = _mcp_exec(["explain", path])
                    payload = {
                        "report": path,
                        "exit_code": r.returncode,
                        "explanation": ((r.stdout or "") + (r.stderr or ""))[-4000:],
                    }
                    out_digest = (
                        "sha256:" + hashlib.sha256(payload["explanation"].encode()).hexdigest()
                    )
                    payload["contract"] = _mcp_contract(
                        a,
                        out_digest,
                        "download",
                        {"complete": r.returncode == 0, "findings": []},
                        scope="read-only",
                    )
                else:
                    raise KeyError(str(name))
                res = {"content": [{"type": "text", "text": json.dumps(payload, indent=2)}]}
            except Exception as ex:
                res = {
                    "content": [{"type": "text", "text": f"{type(ex).__name__}: {ex}"}],
                    "isError": True,
                }
        else:
            if mid is not None:
                sys.stdout.write(
                    json.dumps(
                        {
                            "jsonrpc": "2.0",
                            "id": mid,
                            "error": {"code": -32601, "message": f"method not found: {method}"},
                        }
                    )
                    + "\n"
                )
                sys.stdout.flush()
            continue
        if mid is None:
            continue
        sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": mid, "result": res}) + "\n")
        sys.stdout.flush()
    return 0


def cmd_map(a):
    """Scans (or reads a report) and prints the capability inventory. Never executes repository code."""
    show_all = getattr(a, "all", False)
    if a.report:
        try:
            d = json.loads(Path(a.report).read_text())
        except (OSError, json.JSONDecodeError) as ex:
            print(f"map: cannot read {a.report}: {ex}", file=sys.stderr)
            return 1
        return render_capabilities(d, a.report, all_entries=show_all)
    if not a.target:
        print("map: give a target or --report", file=sys.stderr)
        return 1
    try:
        a.target = resolve_scan_target(a.target).value
    except TargetError as ex:
        print(f"map: {ex}", file=sys.stderr)
        return 1
    work = tempfile.mkdtemp(prefix="repobeagle-map-")
    _WORKDIRS.add(work)
    rep = Path(work) / "report.json"
    args = ["scan", a.target, "--json", str(rep), "--no-color", "--no-index"]
    if a.strict:
        args.append("--strict")
    elif a.relaxed:
        args.append("--relaxed")
    if getattr(a, "ref", None):
        args += ["--ref", a.ref]
    if not a.network:
        args += ["--no-osv", "--no-trust"]
    if a.no_docker:
        args.append("--no-docker")
    r = _mcp_exec(args)
    try:
        d = json.loads(rep.read_text())
    except Exception:
        print(
            "map: scan produced no report: " + ((r.stderr or r.stdout or "")[-600:]),
            file=sys.stderr,
        )
        return 1
    return render_capabilities(d, a.target, all_entries=show_all)


def cmd_web(a):
    """Fetches one page (plus N same-origin assets), runs the existing privacy rules on the bytes, never executes JS."""
    url = a.url.strip()
    scheme = url.split(":", 1)[0].lower()
    if scheme not in ("http", "https", "file"):
        print(f"web: unsupported scheme {scheme!r}; use http(s):// or file://", file=sys.stderr)
        return 1
    work = tempfile.mkdtemp(prefix="repobeagle-web-")
    _WORKDIRS.add(work)
    src = Path(work) / "page"
    src.mkdir()
    notes = []
    try:
        data, final_url = _web_get(url, a.timeout)
    except Exception as ex:
        print(f"web: cannot fetch {url}: {ex}", file=sys.stderr)
        return 1
    truncated = len(data) > WEB_MAX_BYTES
    if truncated:
        notes.append(f"page truncated at {WEB_MAX_BYTES} bytes")
        data = data[:WEB_MAX_BYTES]
    html = data.decode("utf-8", errors="replace")
    (src / "index.html").write_text(html)
    netloc = urllib.parse.urlsplit(url).netloc
    if netloc:
        (src / "CNAME").write_text(netloc)  # first-party inference: own host is not "third party"
    fetched = {
        "page_bytes": len(data),
        "assets": 0,
        "asset_failures": 0,
        "final_url": final_url,
        "redirected": final_url != url,
        "truncated": truncated,
    }
    if fetched["redirected"]:
        notes.append(f"redirected to {final_url}")
    if a.assets > 0:
        refs = re.findall(r'(?i)<script[^>]+src\s*=\s*["\']([^"\']+)', html) + re.findall(
            r'(?i)<link[^>]+rel\s*=\s*["\']stylesheet["\'][^>]*href\s*=\s*["\']([^"\']+)', html
        )
        seen = set()
        for ref in refs:
            if fetched["assets"] >= a.assets:
                break
            full = urllib.parse.urljoin(url, ref.strip())
            if full in seen or not full.startswith(("http://", "https://", "file://")):
                continue
            seen.add(full)
            if netloc and urllib.parse.urlsplit(full).netloc != netloc:
                continue  # same-origin only unless file://
            try:
                body, _ = _web_get(full, a.timeout)
            except Exception as ex:
                fetched["asset_failures"] += 1
                notes.append(f"asset fetch failed: {full} ({type(ex).__name__})")
                continue
            ext = (
                Path(urllib.parse.urlsplit(full).path).suffix
                if Path(urllib.parse.urlsplit(full).path).suffix in (".js", ".css")
                else ".txt"
            )
            (src / f"asset-{fetched['assets']:03d}{ext}").write_text(
                body[:WEB_MAX_BYTES].decode("utf-8", errors="replace")
            )
            fetched["assets"] += 1
    rep = Path(work) / "report.json"
    args = [
        "scan",
        str(src),
        "--privacy-only",
        "--no-docker",
        "--json",
        str(rep),
        "--no-color",
        "--no-index",
    ]
    if a.strict:
        args.append("--strict")
    elif a.relaxed:
        args.append("--relaxed")
    r = _mcp_exec(args)
    try:
        d = json.loads(rep.read_text())
    except Exception:
        print(
            "web: scan produced no report: " + ((r.stderr or r.stdout or "")[-600:]),
            file=sys.stderr,
        )
        return 1
    meta = d.get("meta") or {}
    meta.update(target=url, url=url, mode="web (fetched once, no JS executed)", fetched=fetched)
    d["meta"] = meta
    d.setdefault("notes", [])
    if notes:
        d["notes"] = list(d.get("notes") or []) + notes
    if a.json:
        Path(a.json).write_text(json.dumps(d, indent=2))
        print(f"[repobeagle] JSON written to {a.json}", file=sys.stderr)
    print(banner(color_enabled(sys.stderr) and not a.no_color), file=sys.stderr)
    render_report(
        meta,
        d.get("findings") or [],
        d.get("verdict") or "GREEN",
        d.get("why") or "",
        d.get("counts") or {s: 0 for s in SEV_ORDER},
        d.get("notes") or [],
        d.get("ai_review"),
        color_enabled() and not a.no_color,
        10**6 if a.all else 40,
        a.min_severity,
    )
    return {"GREEN": 0, "YELLOW": 1, "RED": 2}.get(d.get("verdict"), 2)


# --- repobeagle head: metadata-only triage (GitHub contents API or a local dir) --------
HEAD_FILES = (
    "package.json",
    "package-lock.json",
    "pnpm-lock.yaml",
    "yarn.lock",
    "requirements.txt",
    "pyproject.toml",
    "setup.py",
    "setup.cfg",
    "Cargo.toml",
    "go.mod",
    "Gemfile",
    "pom.xml",
    "SKILL.md",
    "mcp.json",
    ".mcp.json",
    "README.md",
    "PRIVACY.md",
    "SECURITY.md",
    "LICENSE",
    ".repobeagleignore",
    ".repobeagle.yml",
    ".repobeagle-policy.json",
    ".repobeagle-policy.sigstore.json",
    ".github/CODEOWNERS",
    ".github/PULL_REQUEST_TEMPLATE.md",
)


HEAD_DIRS = (".github/workflows", ".repobeagle/rules")


HEAD_MAX_BYTES = 400_000


def _head_limit(rel):
    """The metadata reader must not truncate a policy/bundle that `scan` accepts in full."""
    if rel == POLICY_FILE:
        return POLICY_MAX_BYTES
    if rel == POLICY_BUNDLE:
        return POLICY_BUNDLE_MAX_BYTES
    return HEAD_MAX_BYTES


def _head_cache_path(slug):
    base = Path(
        os.environ.get("XDG_CACHE_HOME") or (Path(os.environ.get("HOME") or "/tmp") / ".cache")
    )
    return base / "repobeagle" / "head" / (slug.replace("/", "_") + ".json")


def _gh_contents(slug, path, token=None, timeout=15):
    """(object, rate-remaining, error) for one GitHub contents API call; 404 means 'absent', not an error."""
    api = os.environ.get("GITHUB_API_URL") or "https://api.github.com"
    headers = {"User-Agent": WEB_UA, "Accept": "application/vnd.github+json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(f"{api}/repos/{slug}/contents/{path}", headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return json.loads(resp.read().decode()), resp.headers.get("X-RateLimit-Remaining"), None
    except urllib.error.HTTPError as ex:
        remaining = ex.headers.get("X-RateLimit-Remaining") if ex.headers else None
        return (None, remaining, None) if ex.code == 404 else (None, remaining, f"HTTP {ex.code}")
    except Exception as ex:
        return None, None, type(ex).__name__


def head_collect_local(root):
    """Metadata subset of a local directory: {relpath: text}, scope dict, notes."""
    root = Path(root)
    files: dict[str, str] = {}
    available = 0
    for rel in HEAD_FILES:
        p = root / rel
        if p.is_file():
            available += 1
            try:
                files[rel] = p.read_text(errors="replace")[: _head_limit(rel)]
            except OSError:
                pass
    for d in HEAD_DIRS:
        dd = root / d
        if dd.is_dir():
            for p in sorted(dd.glob("*.y*ml")):
                available += 1
                rel = p.relative_to(root).as_posix()
                try:
                    files[rel] = p.read_text(errors="replace")[: _head_limit(rel)]
                except OSError:
                    pass
    return (
        files,
        {
            "scope": "metadata",
            "paths_fetched": len(files),
            "paths_available": available,
            "paths": sorted(files),
            "truncated": False,
        },
        [],
    )


def head_collect_api(slug, token=None, use_cache=True):
    """Metadata subset via the GitHub contents API: {relpath: text}, scope dict, notes. Rate limits become notes."""
    notes: list[str] = []
    cache = _head_cache_path(slug)
    try:
        ttl = int(os.environ.get("BEAGLE_HEAD_CACHE_TTL", "3600"))
    except ValueError:
        ttl = 3600
    if use_cache and ttl > 0:
        cached = _cache_read(cache)
        age = time.time() - float((cached or {}).get("ts", 0))
        if cached and age < ttl and isinstance(cached.get("files"), dict):
            notes.append(
                f"served from the per-slug cache ({int(age)}s old, TTL {ttl}s; --no-cache to refresh)"
            )
            return cached["files"], cached.get("scope") or {}, notes
    files: dict[str, str] = {}
    available = truncated = 0

    def limit_note():
        return (
            "GitHub API rate limited (set GITHUB_TOKEN for 5,000 requests/hour; "
            "unauthenticated is 60/hour)"
        )

    rate_hit = False

    def fetch(path):
        nonlocal available, rate_hit
        obj, remaining, err = _gh_contents(slug, path, token)
        if err:
            if "403" in err or "429" in err:
                rate_hit = True
                if not any("rate limited" in n for n in notes):
                    notes.append(limit_note())
            else:
                notes.append(f"GitHub API: {path}: {err}")
            return None
        try:
            if remaining is not None and int(remaining) <= 0 and not token:
                rate_hit = True
                if not any("rate limited" in n for n in notes):
                    notes.append(limit_note())
        except ValueError:
            pass
        return obj

    for rel in HEAD_FILES:
        if rate_hit:
            truncated = 1
            break
        obj = fetch(rel)
        if isinstance(obj, dict) and obj.get("type") == "file" and obj.get("content"):
            available += 1
            content = base64.b64decode(obj["content"])
            files[rel] = content[: _head_limit(rel)].decode("utf-8", "replace")
    for d in HEAD_DIRS:
        if rate_hit:
            truncated = 1
            break
        obj = fetch(d)
        if not isinstance(obj, list):
            continue
        for entry in obj:
            if rate_hit:
                truncated = 1
                break
            if entry.get("type") != "file" or not str(entry.get("name", "")).endswith(
                (".yml", ".yaml")
            ):
                continue
            obj2 = fetch(str(entry.get("path") or ""))
            if isinstance(obj2, dict) and obj2.get("content"):
                available += 1
                content = base64.b64decode(obj2["content"])
                files[str(entry["path"])] = content[:HEAD_MAX_BYTES].decode("utf-8", "replace")
    scope = {
        "scope": "metadata",
        "paths_fetched": len(files),
        "paths_available": max(available, len(files)),
        "paths": sorted(files),
        "truncated": bool(truncated),
    }
    if files and use_cache and ttl > 0:
        _cache_write(cache, {"ts": time.time(), "scope": scope, "files": files})
    return files, scope, notes


class HeadError(Exception):
    """A head/gate target could not produce a report (bad target, no metadata, checks failure)."""


def head_report(
    target,
    profile="balanced",
    token="",
    use_cache=True,
    profile_defaulted=False,
    persona="",
    consumer=False,
    policy_ctx=None,
    requested_action="execute",
    annotations=None,
):
    """Metadata-only report for one target (GitHub contents API or a local dir). No clone, no scanners, no repo code."""
    try:
        resolved = resolve_head_target(target)
    except TargetError as ex:
        raise HeadError(str(ex))
    target = resolved.value
    local = resolved.kind == "local"
    slug = target if resolved.kind == "github" else None
    if local and not os.path.isdir(target):
        raise HeadError(f"not a directory: {target!r}")
    from .rules.agent import run_agent_checks
    from .rules.privacy import RULESET
    from .rules.version import RULESET_VERSION
    from .scanners import scan_capabilities, scan_coverage

    work = tempfile.mkdtemp(prefix="repobeagle-head-")
    _WORKDIRS.add(work)
    try:
        if local:
            files, scope, notes = head_collect_local(target)
            source = "local path (metadata subset)"
        else:
            files, scope, notes = head_collect_api(str(slug), token, use_cache=use_cache)
            source = "GitHub contents API (no clone)"
        if not files:
            if local:
                raise HeadError(f"no metadata files found in {target!r}")
            raise HeadError(
                "no metadata fetched; " + (notes[-1] if notes else "does the repo exist?")
            )
        src = Path(work) / "meta"
        src.mkdir()
        for rel, text in files.items():
            relp = Path(rel)
            if relp.is_absolute() or ".." in relp.parts:
                continue
            dest = src / relp
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_text(text, encoding="utf-8")
        t0 = time.time()
        agent_state: dict[str, Any] = {"complete": True, "skipped": []}
        try:
            findings, nfiles = run_agent_checks(src, None, agent_state)
        except Exception as ex:
            raise HeadError(f"checks failed: {type(ex).__name__}: {ex}")
        if consumer:
            annotations = target_annotations(src)
            repo_config = None
            for diag in annotations.get("diagnostics") or []:
                notes.append(f"config: {diag}")
        else:
            try:
                repo_config = load_repo_config(src)
            except ConfigError as ex:
                raise HeadError(str(ex))
            if repo_config and repo_config.get("profile") and profile_defaulted:
                profile = str(repo_config["profile"])
            if repo_config and repo_config["custom_checks"]:
                findings += run_custom_checks(src, repo_config["custom_checks"])
        caps = scan_capabilities(src)
        cov = scan_coverage(src)
        raw_count = len(findings)
        findings = collapse(dedupe(findings))
        for f in findings:
            f.setdefault("rule", _rule_of(f))
            rem = remediation_for(f)
            if rem:
                f["remediation"] = rem
        if consumer:
            packs = []
        else:
            try:
                packs = load_rule_packs(src)
            except ConfigError as ex:
                raise HeadError(str(ex))
            if packs:
                findings += run_rule_packs(src, packs)
        if persona and not consumer:
            moved = apply_persona(findings, persona)
            notes.append(f"persona {persona}: {moved} finding(s) re-graded by rule severities")
        if repo_config and repo_config["rules"]:
            for f in findings:
                rule = _explain_rule(f)
                new_sev = next(
                    (
                        sev
                        for pattern, sev in repo_config["rules"].items()
                        if fnmatchcase(rule, pattern)
                    ),
                    None,
                )
                if new_sev:
                    f["severity"] = new_sev
        if consumer:
            policy = None
            policy_entries: list[dict[str, Any]] = []
            entries = []
            if policy_ctx is not None and policy_ctx.rule_overrides:
                findings = apply_rule_overrides_to_findings(findings, policy_ctx.rule_overrides)
            active, suppressed, expired, trusted_notes = (
                apply_trusted_exceptions(findings, policy_ctx, subject_digest=None)
                if policy_ctx is not None
                else (findings, [], [], [])
            )
            notes.extend(trusted_notes)
        else:
            try:
                policy = load_policy(src)
            except ConfigError as ex:
                raise HeadError(str(ex))
            policy_entries = policy["entries"] if policy else []
            entries = policy_entries + load_suppressions(src)
            active, suppressed, expired = (
                apply_suppressions(findings, entries) if entries else (findings, [], [])
            )
        decision_findings = [dict(f) for f in active]
        decision_suppressed = [dict(f) for f in suppressed]
        if suppressed:
            sources = {((f.get("suppression") or {}).get("source") or "ignore") for f in suppressed}
            where = ", ".join(
                POLICY_FILE if s == "policy" else SUPPRESS_FILE for s in sorted(sources)
            )
            notes.append(f"suppressed {len(suppressed)} finding(s) via {where}")
        notes.extend(suppression_notes(entries, expired))
        if policy:
            notes.append(
                f"policy: {len(policy_entries)} waiver(s) in {POLICY_FILE} "
                f"({policy['meta']['attestation']}"
                + (
                    f", signer {', '.join(policy['meta']['signers'])}"
                    if policy["meta"]["signers"]
                    else ""
                )
                + ")"
            )
        v, why, counts = verdict(active, profile, None)
        complete = bool(agent_state.get("complete", True)) and not agent_state.get("skipped")
        if not complete and v == "GREEN":
            v = "YELLOW"
            why = (
                "Incomplete triage: the per-file alarm skipped a metadata file; GREEN is unproven."
            )
        summary = privacy_summary(active)
        meta = {
            "target": target,
            "ref": None,
            "commit": None,
            "fetched_via": source,
            "complete": complete,
            "mode": "metadata (no clone, no scanners, no repo code executed)",
            "profile": profile,
            "files": nfiles,
            "seconds": round(time.time() - t0, 1),
            "tools": {
                "agent-checks": {
                    "findings": len(active),
                    "seconds": round(time.time() - t0, 1),
                    "ok": True,
                    "files": nfiles,
                }
            },
            "suppressed": len(suppressed),
            "suppressions": suppression_meta(entries),
            "scope": scope,
            "capabilities": caps,
            "coverage": cov,
            "ruleset": RULESET,
            "ruleset_version": RULESET_VERSION,
            "privacy_mode": "full",
            "pii_redacted": True,
        }
        if policy:
            waivers = dict(policy["meta"])
            waivers["suppressed"] = sum(
                1 for f in suppressed if (f.get("suppression") or {}).get("source") == "policy"
            )
            meta["waivers"] = waivers
        if persona:
            meta["persona"] = {
                "name": persona,
                "label": PERSONAS[persona]["label"],
                "deltas": [{"match": pat, "delta": d} for pat, d in PERSONAS[persona]["deltas"]],
            }
        if packs:
            meta["rule_packs"] = {
                "files": [p["path"] for p in packs],
                "rules": sum(len(p["rules"]) for p in packs),
            }
        if repo_config:
            meta["config"] = {
                "path": CONFIG_FILE,
                "profile": repo_config.get("profile"),
                "rules": repo_config["rules"],
                "hosts": repo_config["hosts"],
                "custom_checks": len(repo_config["custom_checks"]),
            }
        if summary:
            meta["privacy_summary"] = summary
            meta["privacy_profile"] = privacy_profile(summary)
        meta["checks"] = build_ledger(active, suppressed, nfiles, complete)
        if not consumer and not (
            policy_ctx is not None
            and policy_ctx.enforcement == "advisory"
            and getattr(policy_ctx, "_explicit_maintainer", False)
        ):
            if not consumer and policy_ctx is not None:
                notes.append(
                    "report-only v1 output: limited evidence; safety decisions are advisory and "
                    "grant no automatic authorization (use --consumer for an enforced decision)"
                )
        if policy_ctx is not None:
            try:
                safety, safety_decisions, safety_facts = build_safety_block(
                    src=src,
                    target=target,
                    action=requested_action,
                    findings=decision_findings,
                    suppressed=decision_suppressed,
                    coverage=cov,
                    res=None,
                    meta=meta,
                    policy_ctx=policy_ctx,
                    commit=None,
                    metadata_only=True,
                    risk=v,
                    annotations=annotations if consumer else None,
                )
            except ContractError as ex:
                raise HeadError(f"safety contract error: {ex}")
            meta["safety"] = safety
            meta["policy"] = policy_ctx.to_dict()
            meta["maintainer_annotations"] = annotations if consumer else None
            if not consumer:
                meta.pop("facts_summary", None)
        d = {
            "version": VERSION,
            "verdict": v,
            "why": why,
            "counts": counts,
            "meta": meta,
            "privacy_summary": summary,
            "ai_review": None,
            "findings": active + suppressed,
            "raw_findings_count": raw_count,
            "notes": notes,
            "recommended_actions": [safety_decisions[requested_action].next_step]
            if consumer and policy_ctx is not None
            else ACTIONS[v],
        }
        if consumer and policy_ctx is not None:
            attach_safety_to_report(
                d,
                safety=meta["safety"],
                decisions=safety_decisions,
                requested_action=requested_action,
                consumer=True,
                facts=safety_facts,
            )
            d["meta"].pop("facts_summary", None)
        return d, notes, source
    finally:
        shutil.rmtree(work, ignore_errors=True)
        _WORKDIRS.discard(work)


def cmd_head(a):
    """Fast metadata-only triage (GitHub contents API or a local dir): no clone, no scanners, no repo code executed."""
    profile = "strict" if a.strict else "relaxed" if a.relaxed else "balanced"
    token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN") or ""
    consumer = bool(getattr(a, "consumer", False))
    maintainer = bool(getattr(a, "maintainer", False))
    if consumer and maintainer:
        print("head: --consumer and --maintainer are mutually exclusive", file=sys.stderr)
        return 4
    requested_action = getattr(a, "action", None) or "execute"
    if requested_action not in ACTION_SET:
        print(f"head: unknown action {requested_action!r}", file=sys.stderr)
        return 4
    try:
        policy_ctx = resolve_policy_context(
            consumer=consumer,
            maintainer=maintainer,
            policy_file=getattr(a, "policy_file", None),
            target_roots=[a.target] if os.path.isdir(str(a.target)) else None,
            **_org_policy_kwargs(a),
        )
    except PolicyError as ex:
        print(f"head: {ex}", file=sys.stderr)
        return 4 if consumer else 1
    try:
        d, notes, source = head_report(
            a.target,
            profile,
            token,
            use_cache=not a.no_cache,
            profile_defaulted=not (a.strict or a.relaxed),
            persona=getattr(a, "as_persona", "") or "",
            consumer=consumer,
            policy_ctx=policy_ctx,
            requested_action=requested_action,
        )
    except HeadError as ex:
        print(f"head: {ex}", file=sys.stderr)
        return 4 if consumer else 1
    meta = d["meta"]
    if a.json:
        Path(a.json).write_text(json.dumps(d, indent=2))
        print(f"[repobeagle] JSON written to {a.json}", file=sys.stderr)
    if getattr(a, "html", None):
        Path(a.html).write_text(html_report(d))
        print(f"[repobeagle] HTML written to {a.html}", file=sys.stderr)
    print(
        f"[repobeagle] head: {meta['scope']['paths_fetched']} metadata file(s) from {source}",
        file=sys.stderr,
    )
    for n in notes:
        print(f"[repobeagle] note: {n}", file=sys.stderr)
    if a.markdown:
        sys.stdout.write(markdown_report(d))
    else:
        render_report(
            meta,
            d["findings"],
            d["verdict"],
            d["why"],
            d["counts"],
            d["notes"],
            None,
            color_enabled() and not a.no_color,
            10**6 if a.all else 40,
            a.min_severity,
        )
    if consumer:
        decision = d.get("decision") or {}
        outcome = decision.get("outcome")
        if outcome:
            print(f"\nRequested action: {decision.get('action')} -> {outcome}")
            print(f"  next step: {decision.get('next_step')}")
            return {"ALLOW": 0, "REVIEW": 1, "BLOCK": 2, "INSUFFICIENT": 3}.get(outcome, 4)
    return {"GREEN": 0, "YELLOW": 1, "RED": 2}[d["verdict"]]


GET_MODEL_SCHEMES = ("hf", "huggingface", "modelscope", "openface")
GET_SUPPORTED_SCHEMES = GET_MODEL_SCHEMES + ("npm", "pypi", "cargo", "oci", "git")


def _record_inspection(
    result, inspector, ok, *, container=False, members=False, extract_plan=False, details=None
):
    """Attach a completed/failed inspection event to an acquisition result."""
    events = getattr(result, "events", None)
    if not isinstance(events, list):
        events = []
        try:
            result.events = events
        except Exception:
            return
    events.append(
        {
            "kind": "inspection",
            "inspector": inspector,
            "ok": bool(ok),
            "container": bool(container),
            "members_enumerated": bool(members),
            "extract_plan": bool(extract_plan),
            "details": details or {},
        }
    )


def _record_offline_consumption(result, ok=True, details=None):
    events = getattr(result, "events", None)
    if not isinstance(events, list):
        events = []
        try:
            result.events = events
        except Exception:
            return
    events.append({"kind": "offline_consumption", "ok": bool(ok), "details": details or {}})


def _record_event(result, kind, ok, details=None):
    events = getattr(result, "events", None)
    if not isinstance(events, list):
        events = []
        try:
            result.events = events
        except Exception:
            return
    events.append({"kind": kind, "ok": bool(ok), "details": details or {}})


def _record_runner_binding(result, binding, digest, action, environment_digest="", snapshot=None):
    argv = list(binding.get("argv") or [])
    # Only the worker identified by this image and transfer digest can consume the snapshot.
    runtime_identity = f"{snapshot.runtime}:{snapshot.image}:{snapshot.digest}" if snapshot else ""
    ok = bool(
        binding.get("allowed")
        and binding.get("supported")
        and not binding.get("advisory")
        and argv
        and runtime_identity
        and environment_digest
    )
    _record_event(
        result,
        "runtime_binding",
        ok,
        {
            "artifact_digest": digest,
            "action": action,
            "argv": argv,
            "runtime_identity": runtime_identity,
            "environment_digest": environment_digest,
            "advisory": bool(binding.get("advisory")),
            "supported": bool(binding.get("supported")),
            "reason": binding.get("reason") or "",
        },
    )


def _inspect_package_runtime(staged, eco, private_env, vendor, digest):
    """Bounded static/capability inspection of sealed package bytes (never executes them).

    Missing roots, skipped/oversized/unreadable files and truncation are recorded explicitly and
    make the inspection incomplete; zero inspected files never satisfy mandatory evidence.
    """
    import fnmatch

    roots: list[Path] = []
    if isinstance(private_env, dict):
        if private_env.get("site_dir"):
            site = Path(private_env["site_dir"])
            # Prepared packages have one private root, including generated launchers.
            roots.append(site.parent if site.name == "site" and site.is_dir() else site)
        else:
            for d in private_env.get("distributions") or []:
                if isinstance(d, dict) and d.get("path"):
                    roots.append(Path(str(d["path"])))
        if private_env.get("vendor_dir"):
            roots.append(Path(str(private_env["vendor_dir"])))
    if isinstance(vendor, dict):
        if vendor.get("vendor_dir"):
            roots.append(Path(str(vendor["vendor_dir"])))
        if vendor.get("config_path"):
            roots.append(Path(str(vendor["config_path"])).parent)
    seen_roots: list[Path] = []
    for r in roots:
        try:
            rr = r.resolve()
        except OSError:
            continue
        if rr not in seen_roots and rr.exists():
            seen_roots.append(rr)
    capabilities: set[str] = set()
    findings: list[dict[str, Any]] = []
    inspected_files: list[str] = []
    skipped: list[dict[str, str]] = []
    failed: list[dict[str, str]] = []
    unsupported: list[str] = []
    files_scanned = 0
    bytes_scanned = 0
    max_files = 2000
    max_total = 20 * 1024 * 1024
    max_file = 1024 * 1024
    truncated = False
    env_hash = hashlib.sha256()
    patterns = {
        "process_exec": (
            "child_process",
            "os.system(",
            "subprocess.",
            "execSync",
            "spawnSync",
            "Runtime.getRuntime",
        ),
        "dynamic_eval": ("eval(", "new Function(", "exec("),
        "network": (
            "http://",
            "https://",
            "fetch(",
            "requests.",
            "urllib",
            "net.connect",
            "socket.",
        ),
        "env_access": ("process.env", "os.environ", "getenv("),
        "filesystem_write": ("writeFile", "open(", "shutil.", "fs.rm"),
        "install_hook": ("postinstall", "preinstall", "install", "build.rs"),
    }
    for root in seen_roots:
        try:
            candidates = sorted(root.rglob("*"))
        except OSError as ex:
            failed.append({"path": str(root), "reason": f"walk_failed:{type(ex).__name__}"})
            continue
        for path in candidates:
            if files_scanned >= max_files or bytes_scanned >= max_total:
                truncated = True
                break
            try:
                rel_root = str(path.relative_to(root))
            except ValueError:
                rel_root = str(path)
            try:
                if path.is_symlink():
                    skipped.append({"path": rel_root, "reason": "symlink"})
                    continue
                if not path.is_file():
                    continue
                st = path.stat()
                if st.st_size > max_file:
                    skipped.append({"path": rel_root, "reason": f"too_large:{st.st_size}"})
                    continue
                data = path.read_bytes()
            except OSError as ex:
                failed.append({"path": rel_root, "reason": f"unreadable:{type(ex).__name__}"})
                continue
            files_scanned += 1
            bytes_scanned += len(data)
            inspected_files.append(rel_root)
            env_hash.update(rel_root.encode("utf-8", "surrogateescape"))
            env_hash.update(hashlib.sha256(data).digest())
            text = data.decode("utf-8", "ignore")
            rel = rel_root
            for cap, needles in patterns.items():
                if any(n in text for n in needles):
                    capabilities.add(cap)
            if eco == "npm" and fnmatch.fnmatch(path.name, "package.json"):
                try:
                    meta = json.loads(text)
                    scripts = meta.get("scripts") if isinstance(meta, dict) else None
                    if isinstance(scripts, dict):
                        for hook in ("preinstall", "install", "postinstall"):
                            if hook in scripts:
                                capabilities.add("lifecycle_script")
                                findings.append(
                                    {
                                        "rule": "package-lifecycle-script",
                                        "title": f"package lifecycle script '{hook}' runs automatically on install",
                                        "severity": "medium",
                                        "file": rel,
                                        "line": 1,
                                        "affected_actions": ["install", "execute"],
                                    }
                                )
                except Exception:
                    failed.append({"path": rel_root, "reason": "invalid_package_json"})
            if any(n in text for n in ("os.system(", "child_process", "execSync")):
                findings.append(
                    {
                        "rule": "package-process-execution",
                        "title": "package code can spawn processes",
                        "severity": "medium",
                        "file": rel,
                        "line": 1,
                        "affected_actions": ["execute"],
                    }
                )
    applicable = files_scanned + len(skipped) + len(failed) + len(unsupported)
    complete = bool(
        seen_roots
        and files_scanned > 0
        and not skipped
        and not failed
        and not truncated
        and applicable == files_scanned
    )
    environment_digest = "sha256:" + env_hash.hexdigest() if complete else ""
    details = {
        "artifact_digest": digest,
        "roots": [str(r) for r in seen_roots],
        "applicable": applicable,
        "inspected": files_scanned,
        "skipped": len(skipped),
        "failed": len(failed),
        "unsupported": len(unsupported),
        "skipped_paths": skipped[:50],
        "failed_paths": failed[:50],
        "truncated": truncated,
        "files_scanned": files_scanned,
        "bytes_scanned": bytes_scanned,
        "environment_digest": environment_digest,
        "complete": complete,
    }
    _record_event(staged, "static_scan", complete, {**details, "findings": findings})
    _record_event(
        staged,
        "capability_analysis",
        complete,
        {**details, "capabilities": sorted(capabilities)},
    )
    return details


def _inspect_staged_distribution(eco, root_dist, result, store):
    from .cargo_adapter import reconcile_crate
    from .npm_adapter import reconcile_tarball
    from .pypi_adapter import reconcile_wheel

    """Run the ecosystem's real structural reconciliation over verified staged bytes."""
    if result.state != "verified" or not getattr(result, "blobs", None):
        return None
    digest = str(result.blobs[0].get("digest") or "")
    if not digest:
        return None
    try:
        path = store.blob_path(digest)
    except Exception as ex:
        _record_inspection(result, eco, False, details={"error": str(ex)})
        return None
    try:
        if eco == "npm":
            rec = reconcile_tarball(root_dist, path)
        elif eco == "pypi":
            rec = reconcile_wheel(root_dist, path)
        elif eco == "cargo":
            rec = reconcile_crate(root_dist, path)
        else:
            return None
        ok = bool(rec.get("ok"))
        _record_inspection(
            result,
            eco,
            ok,
            container=True,
            members=ok,
            extract_plan=ok,
            details={
                "artifact_digest": digest,
                "inspector": eco,
                "inspector_version": "1",
                "scope": "container",
                "completion": "complete" if ok else "failed",
                "mismatches": rec.get("mismatches") or [],
                "gaps": rec.get("gaps") or [],
            },
        )
        return rec
    except Exception as ex:
        _record_inspection(result, eco, False, details={"error": f"{type(ex).__name__}: {ex}"})
        return None


def _normalize_get_target(target):
    """Accept documented GitHub forms, artifact shorthands and supported URI forms."""
    return normalize_get_target(target)


def _git_origin_from_target(target):
    t = str(target or "").strip()
    if t.startswith("git://"):
        rest = t[len("git://") :].rstrip("/")
        if rest.startswith("github.com/"):
            return "https://" + rest + ".git", rest
        return "https://" + rest, rest
    if t.startswith("git+https://"):
        return t[len("git+") :], t[len("git+https://") :]
    if t.startswith("git+file://"):
        return t[len("git+") :], t[len("git+file://") :]
    if t.startswith("https://github.com/"):
        rest = t[len("https://github.com/") :].rstrip("/")
        return "https://github.com/" + rest + ".git", rest
    return None, None


def _get_platform(value):
    if not value:
        return {}
    raw = str(value).strip()
    if "/" in raw:
        os_name, _, arch = raw.partition("/")
        return {"os": os_name, "arch": arch}
    out = {}
    for part in raw.split(","):
        k, _, v = part.partition("=")
        if k.strip() and v.strip():
            out[k.strip()] = v.strip()
    if not out:
        raise ValueError(f"invalid --platform {value!r} (use os/arch or os=...,arch=...)")
    return out


def _get_provider(uri, revision, policy_ctx, transport=None):
    scheme = uri.split("://", 1)[0].lower()
    ref = parse_model_uri(uri, revision=revision)
    policy = FetchPolicy(
        allowed_hosts=set(policy_ctx.allowed_hosts)
        if policy_ctx.allowed_hosts is not None
        else None,
        deny_private=True,
        allow_http=False,
    )
    tr = transport or Transport(
        policy=policy,
        credential_for=lambda h, s: __import__(
            "repobeagle.fetch", fromlist=["_lfs_token"]
        )._lfs_token(h, s),
    )
    if scheme == "openface":
        catalog = os.environ.get("BEAGLE_OPENFACE_CATALOG") or "https://openface.ai"
        return OpenFaceProvider(catalog, tr), ref, tr
    if scheme == "modelscope":
        return ModelScopeProvider(tr), ref, tr
    return HFProvider(tr), ref, tr


def _model_get_facts(manifest, result, assessment, loader, store, request):
    entries = {e.path: e for e in manifest.entries}
    code_files = sorted(
        p
        for p, e in entries.items()
        if e.role == "code" or p.lower().endswith((".py", ".pyc", ".sh"))
    )
    weight_paths = [
        p
        for p in entries
        if p.lower().endswith(
            (".gguf", ".safetensors", ".onnx", ".keras", ".h5", ".pb", ".pt", ".pth", ".ckpt")
        )
    ]
    verified = result.state == "verified"
    integrity_gap = any(g.get("code") == "INTEGRITY_MISMATCH" for g in result.gaps)
    provenance_mismatch = any(g.get("code") == "PROVENANCE_MISMATCH" for g in result.gaps)
    storage_unavailable = any(g.get("code") == "STORAGE_UNAVAILABLE" for g in result.gaps)
    preflight_only = any(g.get("code") == "PREFLIGHT_ONLY" for g in result.gaps)
    staged_identity_mismatch = any(g.get("code") == "STAGED_IDENTITY_MISMATCH" for g in result.gaps)
    integrity_status = "mismatch" if integrity_gap else ("complete" if verified else "pending")
    staged_paths = {}
    if verified:
        for b in result.blobs:
            rel = b.get("path_in_manifest")
            if rel:
                try:
                    staged_paths[rel] = store.blob_path(b["digest"])
                except Exception:
                    pass
    if verified and weight_paths:
        assessment = assess_model_load(
            manifest,
            loader=loader,
            staged_paths=staged_paths,
            custom_code_prohibited=True,
        )
    elif assessment is None:
        assessment = assess_model_load(manifest, loader=loader, metadata_only=True)

    def chk(ok, reason="", status=None):
        st = status or ("complete" if ok else "missing")
        return {"status": st, "reason": "" if ok else reason, "evidence_ids": []}

    budget_gap = any(g.get("code") == "BUDGET_EXHAUSTED" for g in result.gaps)
    selection_issue_codes = {
        "REQUESTED_FILE_MISSING",
        "REQUESTED_SELECTION_INCOMPLETE",
        "SELECTION_PATTERN_UNMATCHED",
        "SELECTION_CONFLICT",
    }
    selection_issues_found = [
        {
            "code": str(g.get("code")),
            "pattern": str(g.get("pattern") or ""),
            "reason": str(g.get("reason") or ""),
        }
        for g in result.gaps
        if isinstance(g, Mapping)
        and isinstance(g.get("code"), str)
        and g.get("code") in selection_issue_codes
    ]
    structural_ok = bool(assessment.get("ok")) if weight_paths else False
    all_verified_digests = bool(result.blobs) and all(b.get("verified") for b in result.blobs)
    events = list(getattr(result, "events", None) or [])
    inspection_events = [e for e in events if isinstance(e, dict) and e.get("kind") == "inspection"]
    inspection_ok = any(e.get("ok") for e in inspection_events)
    container_inspected = any(e.get("container") and e.get("ok") for e in inspection_events)
    members_enumerated = any(e.get("members_enumerated") and e.get("ok") for e in inspection_events)
    extract_planned = any(e.get("extract_plan") and e.get("ok") for e in inspection_events)
    offline_events = [
        e for e in events if isinstance(e, dict) and e.get("kind") == "offline_consumption"
    ]
    offline_consumption_ok = bool(offline_events) and all(e.get("ok") for e in offline_events)
    transfer_policy_ok = getattr(request, "policy", None) is not None
    bounded_selection_ok = bool(manifest.entries) and bool(
        result.estimate
        or request.selection
        or request.paths
        or manifest.selection
        or request.max_bytes is not None
    )
    static_ok = bool(structural_ok or inspection_ok)
    unresolved_load = [
        {"reference": u.reference, "reason": u.reason, "affected_actions": u.affected_actions}
        for u in manifest.unresolved
        if "load" in u.affected_actions
    ]
    checks = {
        "origin-transfer-policy": chk(transfer_policy_ok, "no transfer policy applied"),
        "safe-staging": chk(
            store is not None and bool(result.manifest_digest) and result.state != "refused",
            "private quarantine staging unavailable",
        ),
        "resource-budget": chk(
            not budget_gap and result.state != "refused", "budget exhausted or refused"
        ),
        "bounded-selection": chk(bounded_selection_ok, "bounded selection/estimate not recorded"),
        "container-supported": chk(
            container_inspected, "no supported container actually inspected"
        ),
        "member-inventory": chk(members_enumerated, "container members not actually enumerated"),
        "extract-plan": chk(extract_planned, "no bounded extraction plan from an inspection"),
        "inventory": chk(bool(manifest.entries), "empty manifest"),
        "identity": chk(bool(manifest.resolved_revision), "no resolved immutable revision"),
        "verified-snapshot": chk(
            verified, "snapshot not verified", status="complete" if verified else "partial"
        ),
        "editor-surface": chk(verified and not code_files, "editor surface not fully assessed"),
        "dependency-closure": chk(
            not manifest.dependencies
            or (
                offline_consumption_ok
                and not any(g.get("code") == "UNRESOLVED_DEPENDENCY" for g in result.gaps)
            ),
            "dependency closure not staged",
        ),
        "bytes-verified": chk(
            verified and all_verified_digests and not integrity_gap, "bytes not verified"
        ),
        "hooks-resolved": chk(
            not code_files
            and not (manifest.selection or {}).get("lifecycle_hooks")
            and not (manifest.selection or {}).get("build_required"),
            "repository code, lifecycle hooks or build scripts present",
        ),
        "static-scanners": chk(static_ok, "no completed structural/scanner inspection"),
        "static-checks": chk(static_ok, "no completed static inspection"),
        "offline-consumption": chk(
            offline_consumption_ok, "offline consumption binding not prepared"
        ),
        "loader-config": chk(
            bool(assessment.get("loader_named")), "loader not named or unsupported"
        ),
        "model-assets": chk(verified and bool(weight_paths), "selected model assets not verified"),
        "digest-reconciliation": chk(
            verified and all_verified_digests and not integrity_gap,
            "expected digest reconciliation incomplete",
        ),
        "structural-inspection": chk(
            structural_ok,
            "; ".join(str(g.get("code")) for g in assessment.get("gaps") or [])
            or "structural inspection missing",
        ),
        "external-data-resolved": chk(not unresolved_load, "unresolved external reference"),
        "entry-point": chk(
            False, "get is an assessment; use repobeagle run for explicit execution"
        ),
        "runtime-identity": chk(False, "no runtime bound by get"),
        "constrained-handoff": chk(False, "get does not execute; use repobeagle run --consumer"),
        "capabilities": chk(static_ok, "capability inspection incomplete"),
        "isolation-opt-in": chk(False, "isolated observation was not requested"),
        "sandbox-available": chk(False, "no approved sandbox selected"),
        "pinned-environment": chk(False, "no pinned observation environment"),
        "bounded-inputs": chk(False, "no isolated input plan"),
        "network-policy": chk(False, "no isolated network policy"),
        "disposable-state": chk(False, "no disposable observation state"),
    }
    findings = []
    if code_files:
        findings.append(
            {
                "tool": "agent-checks",
                "severity": "high",
                "rule": "model-custom-code",
                "file": code_files[0],
                "line": 1,
                "title": "model-custom-code: repository code present",
                "snippet": code_files[0],
                "meaning": "Consumer policy forbids repository code during load or execution.",
                "evidence": "static",
                "affected_actions": ["execute"],
            }
        )
    cov_dims = {}
    for dim in ("manifest", "text", "archive", "model", "payload", "dependency"):
        cov_dims[dim] = {"eligible": 0, "inspected": 0, "partial": 0, "skipped": 0, "failed": 0}
    cov_dims["manifest"] = {
        "eligible": len(manifest.entries),
        "inspected": len(manifest.entries),
        "partial": 0,
        "skipped": 0,
        "failed": 0,
    }
    if weight_paths:
        cov_dims["model"] = {
            "eligible": len(weight_paths),
            "inspected": len(weight_paths) if structural_ok else 0,
            "partial": len(weight_paths) if verified and not structural_ok else 0,
            "skipped": 0,
            "failed": 0,
        }
        cov_dims["payload"] = {
            "eligible": len(weight_paths),
            "inspected": len(weight_paths) if verified else 0,
            "partial": 0 if verified else len(weight_paths),
            "skipped": 0,
            "failed": 0,
        }
    facts = {
        "checks": checks,
        "findings": findings,
        "selection_issues": selection_issues_found,
        "provenance_mismatch": provenance_mismatch,
        "storage_unavailable": storage_unavailable,
        "preflight_only": preflight_only,
        "staged_identity_mismatch": staged_identity_mismatch,
        "identity": {"verified": bool(manifest.resolved_revision), "mismatch": False},
        "integrity": {"status": integrity_status},
        "profile": "balanced",
        "coverage": cov_dims,
        "scope": {"mode": "full", "partial": False},
        "complete": True,
        "unresolved": [
            {"reference": u.reference, "reason": u.reason, "affected_actions": u.affected_actions}
            for u in manifest.unresolved
        ],
        "capabilities": sorted({e.role for e in manifest.entries}),
        "required_environment": {
            "target_platform": dict(request.platform),
            "selected_paths": list(request.paths),
            "loader": loader,
        },
        "subject_digest": manifest.digest(),
        "dry_run": bool(request.dry_run),
    }
    return facts, assessment


def _get_result_from_doc(doc):
    from .acquire import AcquireResult

    manifest = Manifest.from_dict(doc.get("manifest") or {})
    raw_state = doc.get("state")
    state = raw_state if isinstance(raw_state, str) and raw_state else "failed"
    raw_job = doc.get("job_id")
    raw_md = doc.get("manifest_digest")
    raw_blobs = doc.get("blobs")
    raw_estimate = doc.get("estimate")
    raw_gaps = doc.get("gaps")
    raw_provisional = doc.get("provisional_receipt")
    raw_would = doc.get("would_transfer")
    raw_events = doc.get("events")
    return AcquireResult(
        state=state,
        job_id=raw_job if isinstance(raw_job, str) else "",
        manifest=doc["manifest"] if isinstance(doc.get("manifest"), Mapping) else {},
        manifest_digest=raw_md if isinstance(raw_md, str) else "",
        blobs=raw_blobs
        if isinstance(raw_blobs, list)
        else ([] if raw_blobs is None else raw_blobs),
        estimate=dict(raw_estimate)
        if isinstance(raw_estimate, Mapping)
        else ({} if raw_estimate is None else raw_estimate),
        gaps=raw_gaps if isinstance(raw_gaps, list) else ([] if raw_gaps is None else raw_gaps),
        provisional_receipt=dict(raw_provisional)
        if isinstance(raw_provisional, Mapping)
        else ({} if raw_provisional is None else raw_provisional),
        snapshot_dir=doc["snapshot_dir"] if isinstance(doc.get("snapshot_dir"), str) else None,
        would_transfer=raw_would
        if isinstance(raw_would, list)
        else ([] if raw_would is None else raw_would),
        events=raw_events
        if isinstance(raw_events, list)
        else ([] if raw_events is None else raw_events),
    ), manifest


def _sanitize_staged_result(result, extra_gap=None):
    result.blobs = (
        [dict(b) for b in result.blobs if isinstance(b, Mapping)]
        if isinstance(result.blobs, list)
        else []
    )
    gaps = (
        [dict(g) for g in result.gaps if isinstance(g, Mapping)]
        if isinstance(result.gaps, list)
        else []
    )
    if extra_gap is not None:
        gaps.append(dict(extra_gap))
    result.gaps = gaps
    result.provisional_receipt = (
        dict(result.provisional_receipt) if isinstance(result.provisional_receipt, Mapping) else {}
    )
    result.estimate = dict(result.estimate) if isinstance(result.estimate, Mapping) else {}
    result.events = (
        [dict(e) for e in result.events if isinstance(e, Mapping)]
        if isinstance(result.events, list)
        else []
    )
    result.would_transfer = (
        [dict(w) for w in result.would_transfer if isinstance(w, Mapping)]
        if isinstance(result.would_transfer, list)
        else []
    )
    result.manifest = dict(result.manifest) if isinstance(result.manifest, Mapping) else {}
    return result


def cmd_get(a):
    """Acquire a model/package artifact to quarantine and assess requested actions."""
    import secrets

    from .acquire import (
        AcquireError,
        AcquireRequest,
        reverify_staged_result,
        stage_manifest,
    )
    from .acquire import promote as acquire_promote
    from .cargo_adapter import (
        CargoRegistry,
        cargo_manifest,
        parse_cargo_uri,
        resolve_cargo,
    )
    from .dependencies import DependencyError
    from .npm_adapter import (
        NpmRegistry,
        npm_manifest,
        parse_npm_uri,
        resolve_npm,
    )
    from .oci_adapter import (
        OCIRegistry,
        export_oci_layout,
        fetch_attestations_and_signatures,
        inspect_image,
        inspect_layers,
        oci_manifest,
        parse_oci_uri,
        prepare_offline_oci,
    )
    from .pypi_adapter import (
        PyPIRegistry,
        parse_pypi_uri,
        pypi_manifest,
        resolve_pypi,
    )
    from .sources import (
        SourceError,
        manifest_from_git_resolution,
        resolve_git_source,
    )

    action = getattr(a, "action", None) or "download"
    if action not in ACTION_SET:
        print(f"get: unknown action {action!r}", file=sys.stderr)
        return 4
    raw_target = getattr(a, "target", None)
    try:
        target = _normalize_get_target(raw_target) if raw_target else None
    except TargetError as ex:
        print(f"get: {ex}", file=sys.stderr)
        return 4
    from_id = getattr(a, "from_id", None)
    dest = getattr(a, "dest", None)
    dry_run = bool(getattr(a, "dry_run", False))
    offline = bool(getattr(a, "offline", False))
    loader = getattr(a, "loader", None)
    select = list(getattr(a, "select", None) or [])
    if bool(target) == bool(from_id):
        print("get: pass exactly one target URI or --from-id ID", file=sys.stderr)
        return 4
    if dest and dry_run:
        print("get: --dest cannot be combined with --dry-run", file=sys.stderr)
        return 4
    if dest and action == "download":
        print(
            "get: --dest requires an explicit non-download action; download ALLOW only authorizes quarantine",
            file=sys.stderr,
        )
        return 4
    if from_id and any(
        (
            getattr(a, "revision", None),
            select,
            getattr(a, "platform", None),
            getattr(a, "max_bytes", None),
        )
    ):
        print(
            "get: --from-id cannot be combined with --revision/--select/--platform/--max-bytes",
            file=sys.stderr,
        )
        return 4
    if target:
        scheme = target.split("://", 1)[0].lower() if "://" in str(target) else ""
        if scheme not in GET_SUPPORTED_SCHEMES and not scheme.startswith("git+"):
            print(
                f"get: unsupported scheme {scheme or '(none)'!r}; supported: {', '.join(GET_SUPPORTED_SCHEMES)}",
                file=sys.stderr,
            )
            return 4
        if offline:
            print(
                "get: --offline cannot resolve remote metadata without --from-id", file=sys.stderr
            )
            return 3
    try:
        policy_ctx = resolve_policy_context(
            consumer=True,
            policy_file=getattr(a, "policy_file", None),
            **_org_policy_kwargs(a),
        )
    except PolicyError as ex:
        print(f"get: {ex}", file=sys.stderr)
        return 4
    try:
        store = Store()
    except StoreError as ex:
        print(f"get: private state root unavailable: {ex}", file=sys.stderr)
        return 4
    request_platform = {}
    if getattr(a, "platform", None):
        try:
            request_platform = _get_platform(a.platform)
        except ValueError as ex:
            print(f"get: {ex}", file=sys.stderr)
            return 4

    assessment = None
    root_dist = None
    oci_export_pending = None
    if from_id:
        doc = store.load_result(from_id)
        if doc is None:
            print(f"get: unknown staged ID {from_id!r}", file=sys.stderr)
            return 4
        try:
            result, manifest = _get_result_from_doc(doc)
        except (ContractError, ValueError) as ex:
            print(f"get: staged record {from_id!r} is invalid: {ex}", file=sys.stderr)
            return 4
        load_gap: dict[str, Any] | None = None
        raw_state = doc.get("state")
        if not isinstance(raw_state, str) or raw_state not in (
            "preflight",
            "staged",
            "verified",
            "held",
            "failed",
            "refused",
            "cancelled",
        ):
            result.state = "held"
            load_gap = {
                "code": "PROVENANCE_MISMATCH",
                "reason": "stored acquisition verification state is malformed",
            }
        raw_job = doc.get("job_id")
        if not isinstance(raw_job, str) or not raw_job or raw_job != str(from_id):
            result.state = "held"
            load_gap = {
                "code": "STAGED_IDENTITY_MISMATCH",
                "reason": "stored acquisition identifier does not match the requested storage identifier",
                "requested_storage_id": str(from_id),
                "stored_job_id": raw_job if isinstance(raw_job, str) else None,
            }
        elif load_gap is None:
            try:
                result = reverify_staged_result(manifest, result, store)
            except AcquireError as ex:
                result.state = "held"
                load_gap = ex.gap
        if result.state == "preflight" and not dry_run:
            result.state = "refused"
            if load_gap is None:
                load_gap = {
                    "code": "PREFLIGHT_ONLY",
                    "reason": "stored record is a preflight assessment, not verified acquired content",
                }
        result = _sanitize_staged_result(result, load_gap)
        result.job_id = str(from_id)
        resolver = str(manifest.resolver or "").lower()
        original_scheme = {
            "hf": "hf",
            "huggingface": "hf",
            "modelscope": "modelscope",
            "openface": "openface",
            "npm": "npm",
            "pypi": "pypi",
            "cargo": "cargo",
            "oci": "oci",
            "git": "git",
        }.get(resolver, resolver or "staged")
        platform = dict(manifest.platform or {}) if isinstance(manifest.platform, Mapping) else {}
        sel = manifest.selection if isinstance(manifest.selection, Mapping) else {}
        include = (
            [str(x) for x in sel.get("include") or []]
            if isinstance(sel.get("include"), list)
            else []
        )
        selection: dict[str, Any] = {"include": include}
        if "exclude" in sel:
            selection["exclude"] = (
                [str(x) for x in sel.get("exclude") or []]
                if isinstance(sel.get("exclude"), list)
                else []
            )
        req = AcquireRequest(
            scheme=original_scheme,
            origin=manifest.origin,
            target_id=manifest.target_id,
            repo_type=str(platform.get("repo_type") or "")
            if resolver in ("hf", "huggingface", "modelscope", "openface")
            else "",
            ref=manifest.requested_ref,
            action=action,
            loader=loader,
            platform=request_platform or platform,
            paths=include,
            dry_run=dry_run,
            offline=offline,
            selection=selection,
            policy=policy_ctx,
            retrieval_mode="staged",
            acquisition_action=(
                str(result.provisional_receipt.get("action"))
                if isinstance(result.provisional_receipt, Mapping)
                and str(result.provisional_receipt.get("action") or "") in ACTION_SET
                else action
            ),
        )
        job_id = str(from_id)
    else:
        if not target:
            print("get: missing target", file=sys.stderr)
            return 4
        if not loader and action == "load":
            print("get: --action load requires --loader", file=sys.stderr)
            return 4
        budget_overrides = {}
        if getattr(a, "max_bytes", None) is not None:
            if a.max_bytes < 0:
                print("get: --max-bytes must be non-negative", file=sys.stderr)
                return 4
            budget_overrides["transferred_bytes"] = a.max_bytes
        budget = Budget.from_env(budget_overrides or None)
        if target.startswith(("git://", "git+https://", "git+file://")):
            origin, target_id = _git_origin_from_target(target)
            if not origin:
                print(f"get: unsupported git target {target!r}", file=sys.stderr)
                return 4
            policy = FetchPolicy(
                allowed_hosts=set(policy_ctx.allowed_hosts)
                if policy_ctx.allowed_hosts is not None
                else None,
                deny_private=True,
                allow_http=False,
            )
            transport = Transport(
                policy=policy,
                credential_for=lambda h, s: __import__(
                    "repobeagle.fetch", fromlist=["_lfs_token"]
                )._lfs_token(h, s),
            )
            try:
                git_resolution = resolve_git_source(origin, getattr(a, "revision", None))
            except SourceError as ex:
                print(f"get: git resolution failed: {ex}", file=sys.stderr)
                return 4
            owner_repo = target_id.removesuffix(".git")
            if owner_repo.startswith("github.com/"):
                owner_repo = owner_repo[len("github.com/") :]
            is_github_archive = bool(
                origin.startswith("https://github.com/") and owner_repo.count("/") == 1
            )
            if not is_github_archive and not dry_run:
                print(
                    "get: git archive acquisition is supported only for github.com repositories; "
                    "resolved immutable commit but provider content cannot be independently verified",
                    file=sys.stderr,
                )
                return 3
            archive_url = (
                f"https://codeload.github.com/{owner_repo}/tar.gz/{git_resolution.commit}"
                if is_github_archive
                else ""
            )
            archive_name = (
                owner_repo.rsplit("/", 1)[-1] or "source"
            ) + f"-{git_resolution.commit[:12]}.tar.gz"
            git_manifest = manifest_from_git_resolution(
                git_resolution,
                target_id=owner_repo,
                entries=[
                    ManifestEntry(
                        path=archive_name,
                        role="content",
                        source="git",
                        verification_scope="none",
                        origin=archive_url,
                        object_ref=archive_url,
                    )
                ],
                platform=request_platform,
            )
            git_manifest.selection = {
                "revision": git_resolution.commit,
                "archive_url": archive_url,
                "provenance": "git-commit",
                "content_verification": "observed_only",
                "provider_archive_supported": is_github_archive,
            }
            manifest = git_manifest
            job_id = secrets.token_hex(8)
            req = AcquireRequest(
                scheme="git",
                origin=manifest.origin,
                target_id=manifest.target_id,
                ref=git_resolution.requested_ref,
                action=action,
                loader=loader,
                platform=request_platform,
                max_bytes=getattr(a, "max_bytes", None),
                dry_run=dry_run,
                offline=offline,
                job_id=job_id,
                selection={"include": select},
                policy=policy_ctx,
            )
            result = stage_manifest(manifest, transport, store, req, budget=budget, job_id=job_id)
            store.save_result(job_id, result.to_dict())
        elif target.startswith("npm://"):
            policy = FetchPolicy(
                allowed_hosts=set(policy_ctx.allowed_hosts)
                if policy_ctx.allowed_hosts is not None
                else None,
                deny_private=True,
                allow_http=False,
            )
            transport = Transport(
                policy=policy,
                credential_for=lambda h, s: __import__(
                    "repobeagle.fetch", fromlist=["_lfs_token"]
                )._lfs_token(h, s),
            )
            try:
                npm_ref = parse_npm_uri(target)
                registry = NpmRegistry(transport=transport, registry=npm_ref.registry)
                npm_result, npm_ref = resolve_npm(
                    npm_ref,
                    registry=registry,
                    platform=request_platform or None,
                    budget=budget,
                )
            except (DependencyError, ModelSourceError) as ex:
                print(f"get: {ex}", file=sys.stderr)
                return 4
            root_dist = next((d for d in npm_result.distributions if d.name == npm_ref.name), None)
            if root_dist is None:
                print(
                    f"get: npm package {npm_ref.name}@{npm_ref.spec} did not resolve",
                    file=sys.stderr,
                )
                return 3
            manifest = npm_manifest(npm_ref, root_dist)
            transport = getattr(registry, "transport", transport)
            job_id = secrets.token_hex(8)
            req = AcquireRequest(
                scheme="npm",
                origin=manifest.origin,
                target_id=manifest.target_id,
                ref=npm_ref.spec,
                action=action,
                loader=loader,
                platform=request_platform,
                max_bytes=getattr(a, "max_bytes", None),
                dry_run=dry_run,
                offline=offline,
                job_id=job_id,
                selection={"include": select},
                policy=policy_ctx,
            )
            result = stage_manifest(manifest, transport, store, req, budget=budget, job_id=job_id)
            if not dry_run and result.state == "verified":
                _inspect_staged_distribution("npm", root_dist, result, store)
            store.save_result(job_id, result.to_dict())
        elif target.startswith("pypi://"):
            policy = FetchPolicy(
                allowed_hosts=set(policy_ctx.allowed_hosts)
                if policy_ctx.allowed_hosts is not None
                else None,
                deny_private=True,
                allow_http=False,
            )
            transport = Transport(
                policy=policy,
                credential_for=lambda h, s: __import__(
                    "repobeagle.fetch", fromlist=["_lfs_token"]
                )._lfs_token(h, s),
            )
            try:
                pypi_ref = parse_pypi_uri(target)
                pypi_registry = PyPIRegistry(transport=transport, index=pypi_ref.index)
                pypi_result, pypi_ref = resolve_pypi(
                    pypi_ref,
                    registry=pypi_registry,
                    platform=request_platform or None,
                    budget=budget,
                )
            except (DependencyError, ModelSourceError) as ex:
                print(f"get: {ex}", file=sys.stderr)
                return 4
            root_dist = next(
                (d for d in pypi_result.distributions if d.name == pypi_ref.normalized), None
            )
            if root_dist is None:
                print(f"get: PyPI package {pypi_ref.name} did not resolve", file=sys.stderr)
                return 3
            manifest = pypi_manifest(pypi_ref, root_dist)
            transport = getattr(pypi_registry, "transport", transport)
            job_id = secrets.token_hex(8)
            req = AcquireRequest(
                scheme="pypi",
                origin=manifest.origin,
                target_id=manifest.target_id,
                ref=pypi_ref.version or "latest",
                action=action,
                loader=loader,
                platform=request_platform,
                max_bytes=getattr(a, "max_bytes", None),
                dry_run=dry_run,
                offline=offline,
                job_id=job_id,
                selection={"include": select},
                policy=policy_ctx,
            )
            result = stage_manifest(manifest, transport, store, req, budget=budget, job_id=job_id)
            if not dry_run and result.state == "verified":
                _inspect_staged_distribution("pypi", root_dist, result, store)
            store.save_result(job_id, result.to_dict())
        elif target.startswith("cargo://"):
            policy = FetchPolicy(
                allowed_hosts=set(policy_ctx.allowed_hosts)
                if policy_ctx.allowed_hosts is not None
                else None,
                deny_private=True,
                allow_http=False,
            )
            transport = Transport(
                policy=policy,
                credential_for=lambda h, s: __import__(
                    "repobeagle.fetch", fromlist=["_lfs_token"]
                )._lfs_token(h, s),
            )
            try:
                cargo_ref = parse_cargo_uri(target)
                cargo_registry = CargoRegistry(transport=transport, registry=cargo_ref.registry)
                cargo_result, cargo_ref = resolve_cargo(
                    cargo_ref,
                    registry=cargo_registry,
                    platform=request_platform or None,
                    budget=budget,
                )
            except (DependencyError, ModelSourceError) as ex:
                print(f"get: {ex}", file=sys.stderr)
                return 4
            root_dist = next(
                (d for d in cargo_result.distributions if d.name == cargo_ref.name), None
            )
            if root_dist is None:
                print(
                    f"get: crate {cargo_ref.name}@{cargo_ref.version} did not resolve",
                    file=sys.stderr,
                )
                return 3
            manifest = cargo_manifest(cargo_ref, root_dist)
            transport = getattr(cargo_registry, "transport", transport)
            job_id = secrets.token_hex(8)
            req = AcquireRequest(
                scheme="cargo",
                origin=manifest.origin,
                target_id=manifest.target_id,
                ref=cargo_ref.version,
                action=action,
                loader=loader,
                platform=request_platform,
                max_bytes=getattr(a, "max_bytes", None),
                dry_run=dry_run,
                offline=offline,
                job_id=job_id,
                selection={"include": select},
                policy=policy_ctx,
            )
            result = stage_manifest(manifest, transport, store, req, budget=budget, job_id=job_id)
            if not dry_run and result.state == "verified":
                _inspect_staged_distribution("cargo", root_dist, result, store)
            store.save_result(job_id, result.to_dict())
        elif target.startswith("oci://"):
            policy = FetchPolicy(
                allowed_hosts=set(policy_ctx.allowed_hosts)
                if policy_ctx.allowed_hosts is not None
                else None,
                deny_private=True,
                allow_http=False,
            )
            base_transport = Transport(
                policy=policy,
                credential_for=lambda h, s: __import__(
                    "repobeagle.fetch", fromlist=["_lfs_token"]
                )._lfs_token(h, s),
            )
            try:
                oci_ref = parse_oci_uri(target)
                oci_registry = OCIRegistry(base_transport, budget=budget)
                oci_image = inspect_image(
                    oci_ref,
                    oci_registry,
                    platform=request_platform or None,
                    budget=budget,
                )
                sigs = fetch_attestations_and_signatures(oci_image, oci_registry)
                oci_image.signatures = sigs
                manifest = oci_manifest(oci_image)
            except (DependencyError, ModelSourceError) as ex:
                print(f"get: {ex}", file=sys.stderr)
                return 4

            class _OCIFetch:
                def fetch(self, url, **kwargs):
                    path = url.split("://", 1)[1]
                    _, _, tail = path.partition("/v2/")
                    if "/manifests/" in tail:
                        repo, digest = tail.rsplit("/manifests/", 1)
                        kind = "manifests"
                    elif "/blobs/" in tail:
                        repo, digest = tail.rsplit("/blobs/", 1)
                        kind = "blobs"
                    else:
                        raise ModelSourceError("unsupported_oci_url", f"unsupported OCI URL {url}")
                    ref = oci_image.ref.__class__(oci_image.ref.registry, repo)
                    if kind == "manifests":
                        body, headers, _ = oci_registry.get(
                            ref,
                            f"/manifests/{digest}",
                            __import__(
                                "repobeagle.oci_adapter", fromlist=["MEDIA_MANIFEST"]
                            ).MEDIA_MANIFEST,
                        )
                    else:
                        body, headers, _ = oci_registry.get(ref, f"/blobs/{digest}", "*/*")
                    return Response(200, headers, body, url, len(body))

            oci_transport = _OCIFetch()
            job_id = secrets.token_hex(8)
            req = AcquireRequest(
                scheme="oci",
                origin=manifest.origin,
                target_id=manifest.target_id,
                ref=oci_ref.reference,
                action=action,
                loader=loader,
                platform=request_platform,
                max_bytes=getattr(a, "max_bytes", None),
                dry_run=dry_run,
                offline=offline,
                job_id=job_id,
                selection={"include": select},
                policy=policy_ctx,
            )
            result = stage_manifest(
                manifest, oci_transport, store, req, budget=budget, job_id=job_id
            )
            if not dry_run and result.state == "verified":
                try:
                    layer_report = inspect_layers(oci_image, oci_registry, budget=budget)
                    layer_ok = (
                        bool(oci_image.layers)
                        and not any(layer.get("error") for layer in oci_image.layers)
                        and not any(s.get("skipped") for s in layer_report.get("layer_stats") or [])
                    )
                    _record_inspection(
                        result,
                        "oci",
                        layer_ok,
                        container=True,
                        members=layer_ok,
                        extract_plan=layer_ok,
                        details={
                            "layers_applied": layer_report.get("layers_applied"),
                            "final_files": len(layer_report.get("final_files") or {}),
                            "packages": len(layer_report.get("packages") or []),
                        },
                    )
                except Exception as ex:
                    _record_inspection(
                        result,
                        "oci",
                        False,
                        container=True,
                        details={"error": f"{type(ex).__name__}: {ex}"},
                    )
            store.save_result(job_id, result.to_dict())
            if not dry_run and result.state == "verified" and getattr(a, "oci_layout", None):
                oci_export_pending = (oci_image, oci_registry, a.oci_layout)
        else:
            try:
                provider, ref, transport = _get_provider(
                    target, getattr(a, "revision", None), policy_ctx
                )
            except ModelSourceError as ex:
                print(f"get: {ex}", file=sys.stderr)
                return 4
            try:
                snapshot = provider.resolve(ref, budget)
            except ModelSourceError as ex:
                print(f"get: {ex}", file=sys.stderr)
                if getattr(a, "json", None):
                    doc = {
                        "schema": "get-result",
                        "schema_version": 1,
                        "state": "refused",
                        "decision": {
                            "action": action,
                            "outcome": "INSUFFICIENT",
                            "reason_codes": ["REFERENCE_UNRESOLVED"],
                            "next_step": "Resolve the immutable catalog identity and retry.",
                        },
                        "gaps": ex.unresolved or [{"code": ex.code, "reason": str(ex)}],
                    }
                    Path(a.json).write_text(json.dumps(doc, indent=2))
                return 3 if ex.code == "CATALOG_IDENTITY_UNRESOLVED" else 4
            manifest = build_model_manifest(snapshot, provider=provider, selected_paths=select)
            transport = getattr(provider, "transport", transport)
            job_id = secrets.token_hex(8)
            req = AcquireRequest(
                scheme=target.split("://", 1)[0].lower(),
                origin=manifest.origin,
                target_id=manifest.target_id,
                repo_type=str((manifest.platform or {}).get("repo_type") or ""),
                ref=ref.revision,
                paths=select,
                action=action,
                loader=loader,
                platform=request_platform,
                max_bytes=getattr(a, "max_bytes", None),
                dry_run=dry_run,
                offline=offline,
                job_id=job_id,
                selection={"include": select},
                policy=policy_ctx,
            )
            result = stage_manifest(manifest, transport, store, req, budget=budget, job_id=job_id)
            if dry_run and any(e.path.lower().endswith(".safetensors") for e in manifest.entries):
                try:
                    header_info = inspect_remote_headers(manifest, transport, budget=budget)
                    assessment = {
                        "loader": loader or "safetensors",
                        "loader_named": bool(loader),
                        "ok": header_info.get("ok", False),
                        "gaps": header_info.get("gaps", []),
                        "structural": header_info.get("structural", {}),
                        "remote_header_only": True,
                        "header_checks": {
                            "passed": header_info.get("passed", 0),
                            "total": header_info.get("total", 0),
                        },
                        "data_only_enforceable": bool(header_info.get("ok")),
                    }
                except Exception as ex:
                    assessment = {
                        "loader": loader or "safetensors",
                        "loader_named": bool(loader),
                        "ok": False,
                        "gaps": [{"code": "header_check_failed", "reason": str(ex)[:200]}],
                        "remote_header_only": True,
                    }
            store.save_result(job_id, result.to_dict())
    facts, assessment = _model_get_facts(manifest, result, assessment, loader, store, req)
    decisions = decide_all_actions({"digest": manifest.digest()}, facts, policy_ctx, None)
    requested = decisions[action]
    if oci_export_pending is not None:
        export_decision = decide("extract", {"digest": manifest.digest()}, facts, policy_ctx, None)
        if export_decision.outcome != "ALLOW":
            print(
                f"get: OCI layout export refused; extract decision is {export_decision.outcome} "
                f"({', '.join(export_decision.reason_codes)})",
                file=sys.stderr,
            )
            return export_decision.exit_code()
        offline_oci = prepare_offline_oci(
            oci_export_pending[0], store, oci_export_pending[1], budget=budget
        )
        export_oci_layout(offline_oci, oci_export_pending[0], oci_export_pending[2])
    promoted = []
    if dest and result.state == "verified":
        if requested.outcome == "ALLOW":
            try:
                promoted = acquire_promote(result, requested, dest, store)
            except AcquireError as ex:
                print(f"get: promotion refused: {ex}", file=sys.stderr)
                return 4
        else:
            print(
                f"get: promotion not performed; {action} decision is {requested.outcome}",
                file=sys.stderr,
            )
    inventory_record = None
    if getattr(a, "inventory", False) and result.state == "verified" and not dry_run:
        try:
            inventory_record = LocalInventory().register_verified_acquisition(
                manifest,
                result,
                store,
                current_action=requested.outcome,
                requested_action=action,
            )
        except Exception as ex:
            print(f"get: inventory registration failed: {ex}", file=sys.stderr)
    identity = {
        "origin": manifest.origin,
        "target_id": manifest.target_id,
        "repo_type": (manifest.platform or {}).get("repo_type") or "",
        "requested_ref": manifest.requested_ref,
        "resolved_revision": manifest.resolved_revision,
        "manifest_digest": result.manifest_digest,
        "subject_digest": manifest.digest(),
    }
    follow_up = (
        f"repobeagle get {target} --revision {manifest.resolved_revision} --action {action}"
        + (f" --loader {loader}" if loader else "")
        if target
        else f"repobeagle get --from-id {job_id} --action {action}"
        + (f" --loader {loader}" if loader else "")
    )
    if result.state == "verified" and action == "download":
        follow_up = (
            f"repobeagle get --from-id {job_id} --action load --loader <loader> --dest <DIR>"
        )
    table_notes = {}
    if loader:
        table_notes["load"] = "loader " + str(loader)
    if any(e.role == "code" for e in manifest.entries):
        table_notes["execute"] = "repository code forbidden"
    rows = decision_table(
        decisions,
        labels={
            "download": "Download to quarantine",
            "extract": "Private extraction",
            "open": "Editor open",
            "install": "Install (assessment)",
            "load": "Load with data-only path",
            "execute": "Execute repository code",
            "inspect-isolated": "Inspect isolated",
        },
        notes=table_notes,
    )
    print(f"Storage ID: {job_id}")
    print(
        f"Identity: {identity['origin']} @ {identity['resolved_revision']} "
        f"(manifest {identity['manifest_digest']})"
    )
    print(
        f"Selected: {len(manifest.entries)} file(s), "
        f"{sum(int(e.size or 0) for e in manifest.entries)} known bytes"
        + (" (dry run: no payload transferred)" if dry_run else "")
    )
    if result.estimate:
        print(
            f"Preflight: {result.estimate.get('selected_count', 0)} selected, "
            f"{result.estimate.get('preflight_bytes', 0)} preflight bytes, "
            f"transfer budget {result.estimate.get('remaining_transfer_bytes')}"
        )
    struct_ok = bool(assessment and assessment.get("ok"))
    if assessment and assessment.get("remote_header_only"):
        hc = assessment.get("header_checks") or {}
        if struct_ok:
            struct_line = (
                f"Passed for {hc.get('passed', 0)} of {hc.get('total', 0)} declared headers"
            )
        else:
            struct_line = f"Pending or incomplete for {hc.get('passed', 0)} of {hc.get('total', 0)} declared headers"
    elif struct_ok:
        struct_line = f"Passed ({assessment.get('loader')})"
    else:
        struct_line = "Pending or incomplete" + (
            f" ({'; '.join(str(g.get('code')) for g in (assessment or {}).get('gaps') or [])})"
            if assessment and assessment.get("gaps")
            else ""
        )
    print("Model structure: " + struct_line)
    print(
        "Payload integrity: "
        + ("Verified" if result.state == "verified" else "Pending full digest checks")
    )
    code_files = [e.path for e in manifest.entries if e.role == "code"]
    print(
        "Custom Python loader: "
        + ("Present, execution forbidden by policy" if code_files else "Not present")
    )
    template_files = [e.path for e in manifest.entries if e.role == "template"]
    print(
        "Chat template: "
        + ("No finding in the inspected template" if template_files else "Not present")
    )
    if promoted:
        print("Promoted: " + ", ".join(promoted))
    print("\nAction decisions:")
    print(render_decision_table(rows))
    print(f"Follow-up: {follow_up}")
    if getattr(a, "json", None):
        doc = {
            "schema": "get-result",
            "schema_version": 1,
            "storage_id": job_id,
            "identity": identity,
            "state": result.state,
            "result": result.to_dict(),
            "assessment": assessment,
            "request": req.to_dict(),
            "requested_action": action,
            "decision": requested.to_dict(),
            "decisions": {k: v.to_dict() for k, v in sorted(decisions.items())},
            "decision_table": rows,
            "follow_up": follow_up,
            "promoted": promoted,
            "inventory": inventory_record,
        }
        Path(a.json).write_text(json.dumps(doc, indent=2))
        print(f"[repobeagle] JSON written to {a.json}", file=sys.stderr)
    return requested.exit_code()


HF_CLI = ("hf", "huggingface-cli")
HF_VALUE_FLAGS = {
    "--repo-type",
    "--revision",
    "--include",
    "--exclude",
    "--local-dir",
    "--cache-dir",
    "--token",
    "--max-workers",
    "--endpoint",
}
HF_REPO_TYPES = {"model": "", "dataset": "datasets/", "space": "spaces/"}


def _hf_download_spec(argv):
    """(target, revision) for `hf download` / `huggingface-cli download`, else None.

    The repo id is a Hugging Face model, dataset or space; the default is a model. The CLI's
    value-taking flags are skipped so `--local-dir /tmp/x` is not mistaken for the repo.
    """
    argv = [str(x).strip() for x in argv]
    if len(argv) < 3 or argv[0] not in HF_CLI or argv[1] != "download":
        return None
    args = argv[2:]
    repo = ref = None
    repo_type = "model"
    i = 0
    while i < len(args):
        token = args[i]
        if token.startswith("-"):
            if token in ("--repo-type", "--revision") and i + 1 < len(args):
                if token == "--repo-type":
                    repo_type = args[i + 1]
                else:
                    ref = args[i + 1]
                i += 2
                continue
            if token.startswith("--repo-type="):
                repo_type = token.split("=", 1)[1]
            elif token.startswith("--revision="):
                ref = token.split("=", 1)[1]
            i += 2 if token in HF_VALUE_FLAGS and "=" not in token and i + 1 < len(args) else 1
            continue
        if repo is None:
            repo = token
        i += 1
    if not repo:
        return None
    if repo.startswith(("http://", "https://")):
        target = repo.rstrip("/")
    else:
        prefix = HF_REPO_TYPES.get(str(repo_type).lower(), "")
        target = f"https://huggingface.co/{prefix}{repo.strip('/')}"
    return target, ref


MODELSCOPE_CLI = ("modelscope", "ms", "ms-hub", "modelscope-hub")
MODELSCOPE_VALUE_FLAGS = {
    "--include",
    "--exclude",
    "--cache_dir",
    "--cache-dir",
    "--local_dir",
    "--local-dir",
    "--token",
    "--max-workers",
    "--max_workers",
}
MODELSCOPE_DEFAULT = "https://www.modelscope.ai"


def _modelscope_download_spec(argv):
    """(target, revision) for `modelscope download` / `ms-hub download`, else None.

    Accepts both the SDK CLI (`--model owner/name`, `--dataset owner/name`) and the hub CLI's
    positional repo id with `--repo-type`; positional file filters are ignored. `--endpoint`
    keeps a modelscope.ai / modelscope.cn host, otherwise the international site is used.
    """
    argv = [str(x).strip() for x in argv]
    if len(argv) < 3 or argv[0] not in MODELSCOPE_CLI or argv[1] != "download":
        return None
    args = argv[2:]
    repo = ref = None
    endpoint = os.environ.get("MODELSCOPE_ENDPOINT")
    repo_type = "model"

    def value(i):
        token = args[i]
        return (
            token.split("=", 1)[1] if "=" in token else (args[i + 1] if i + 1 < len(args) else "")
        )

    i = 0
    while i < len(args):
        token = args[i]
        if not token.startswith("-"):
            if repo is None:
                repo = token
            i += 1
            continue
        name = token.split("=", 1)[0]
        if name in ("--model", "--dataset"):
            got = value(i)
            if got:
                repo, repo_type = got, "model" if name == "--model" else "dataset"
            i += 1 if "=" in token else 2
            continue
        if name in ("--repo-type", "--revision", "--endpoint"):
            got = value(i)
            if name == "--repo-type":
                repo_type = got or repo_type
            elif name == "--revision":
                ref = got or ref
            else:
                endpoint = got or endpoint
            i += 1 if "=" in token else 2
            continue
        i += 2 if name in MODELSCOPE_VALUE_FLAGS and "=" not in token and i + 1 < len(args) else 1
    if not repo:
        return None
    if repo.startswith(("http://", "https://")):
        return repo.rstrip("/"), ref
    base = MODELSCOPE_DEFAULT
    if endpoint:
        host = (
            urllib.parse.urlsplit(endpoint if "://" in endpoint else "https://" + endpoint).hostname
            or ""
        )
        if _modelscope_host(host):
            base = "https://" + host
    prefix = "datasets/" if str(repo_type).lower() == "dataset" else ""
    return f"{base}/{prefix}{repo.strip('/')}", ref


OPENFACE_CLI = ("openface",)
OPENFACE_CATALOG_DEFAULT = "https://openface.co"
OPENFACE_VALUE_FLAGS = {
    "--repo",
    "--type",
    "--subset",
    "--catalog",
    "--out",
    "--concurrency",
    "--latency-pad",
    "--hf-token",
}
OPENFACE_REPO_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,95}/[A-Za-z0-9][A-Za-z0-9._-]{0,95}")
OPENFACE_COMMIT = re.compile(r"[0-9a-f]{40}")
OPENFACE_ENTRY_MAX_BYTES = 4 << 20


def _openface_catalog(value):
    """`https://host[/path]` for a catalog base, or '' when it is not a plain http(s) URL."""
    raw = str(value or "").strip().rstrip("/")
    if not raw:
        return OPENFACE_CATALOG_DEFAULT
    u = urllib.parse.urlsplit(raw if "://" in raw else "https://" + raw)
    if u.scheme not in ("https", "http") or not u.hostname or u.username or u.password:
        return ""
    return urllib.parse.urlunsplit((u.scheme, u.netloc.lower(), u.path.rstrip("/"), "", ""))


def _openface_pull_spec(argv):
    """(catalog, repo_type, repo_id) for `openface pull`, else None.

    The repo id is positional or `--repo`; `--type` selects model or dataset; `--catalog`
    may point at a self-hosted mirror. OpenFace has no revision flag: the catalog entry's
    `manifest.revision` is the commit the pull fetches, which `cmd_run` pins as `--ref`.
    """
    argv = [str(x).strip() for x in argv]
    if len(argv) < 3 or argv[0] not in OPENFACE_CLI or argv[1] != "pull":
        return None
    args, repo, repo_type, catalog = argv[2:], None, None, None
    i = 0
    while i < len(args):
        token = args[i]
        if not token.startswith("-"):
            if repo is None:
                repo = token
            i += 1
            continue
        name, _, inline = token.partition("=")
        if name in ("--repo", "--type", "--catalog"):
            got = inline if "=" in token else (args[i + 1] if i + 1 < len(args) else "")
            if name == "--repo":
                repo = got
            elif name == "--type":
                repo_type = got
            else:
                catalog = got
            i += 1 if "=" in token else 2
            continue
        i += 2 if name in OPENFACE_VALUE_FLAGS and "=" not in token and i + 1 < len(args) else 1
    repo_id = str(repo or "").strip().strip("/")
    if not OPENFACE_REPO_ID.fullmatch(repo_id):
        return None
    kind = str(repo_type or "model").strip().lower()
    if kind not in ("model", "dataset"):
        return None
    base = _openface_catalog(catalog)
    if not base:
        return None
    return base, kind, repo_id


def _openface_upstream(repo_type, repo_id):
    """The upstream Hugging Face URL an OpenFace entry mirrors (the archive is HF-only)."""
    return f"https://huggingface.co/{'datasets/' if repo_type == 'dataset' else ''}{repo_id}"


def _openface_entry(catalog, repo_type, repo_id, timeout=20):
    """Commit revision the archive serves for a repo, or None when it is not listed.

    The catalog is a third party: the response is bounded and nothing in it is used until
    the repo id/type match the request and the revision is a full 40-character commit hex.
    """
    url = f"{catalog}/api/v1/repos/{repo_type}/{urllib.parse.quote(repo_id, safe='/')}"
    raw, _ = _web_get(url, timeout, accept="application/json", cap=OPENFACE_ENTRY_MAX_BYTES)
    manifest = (json.loads(raw.decode("utf-8")) or {}).get("manifest") or {}
    if manifest.get("repo_id") != repo_id or manifest.get("repo_type") != repo_type:
        return None
    revision = str(manifest.get("revision") or "").strip().lower()
    return revision if OPENFACE_COMMIT.fullmatch(revision) else None


def parse_run_package(argv):
    """(ecosystem, package) from a wrapped runner command (`npx`, `pipx run`, `hf download`, `modelscope download`, `openface pull`, ...)."""
    argv = [str(x).strip() for x in argv]
    while argv and argv[0] in ("env",):
        argv = argv[1:]
    if not argv:
        return None, None
    hf = _hf_download_spec(argv)
    if hf:
        return "huggingface", hf[0]
    ms = _modelscope_download_spec(argv)
    if ms:
        return "modelscope", ms[0]
    of = _openface_pull_spec(argv)
    if of:
        return "openface", _openface_upstream(of[1], of[2])
    head, rest = argv[0], argv[1:]
    if head == "npx":
        eco, args = "npm", rest
    elif head in ("pnpm", "yarn") and rest[:1] == ["dlx"]:
        eco, args = "npm", rest[1:]
    elif head == "bunx":
        eco, args = "npm", rest
    elif head == "pipx" and rest[:1] == ["run"]:
        eco, args = "pypi", rest[1:]
    elif head == "uvx":
        eco, args = "pypi", rest
    elif head == "cargo" and rest[:1] == ["install"]:
        eco, args = "crates", rest[1:]
    else:
        return None, None
    package = next((t for t in args if t and not t.startswith("-")), "")
    if not package:
        return None, None
    if package.startswith("@"):
        if package.count("@") >= 2:
            package = package.rsplit("@", 1)[0]
    elif "@" in package:
        package = package.split("@", 1)[0]
    package = re.split(r"[=<>!~\s]", package, maxsplit=1)[0]  # pipx/uvx specs: black==24.1.0
    return eco, package


def _repo_url(value):
    """A cloneable https URL from a registry 'repository'/'homepage' value, or None."""
    if not isinstance(value, str):
        return None
    url = value.strip()
    if url.startswith("git+"):
        url = url[len("git+") :]
    elif url.startswith("git://"):
        url = "https://" + url[len("git://") :]
    elif url.startswith("ssh://git@"):
        url = "https://" + url[len("ssh://git@") :]
    elif url.startswith("git@"):
        url = "https://" + url[len("git@") :].replace(":", "/", 1)
    url = re.sub(r"\.git$", "", url.rstrip("/"))
    m = re.match(r"^https?://([^/\s]+)/([^/\s?#]+)/([^/\s?#]+)", url)
    if not m:
        return None
    host, owner, repo = m.group(1), m.group(2), m.group(3)
    if host == "github.com":
        return f"https://github.com/{owner}/{repo}"
    return f"https://{host}/{owner}/{repo}"


def registry_repo(ecosystem, package):
    """Repository URL for a package from its registry's JSON API; cached with a TTL. Never executes the package."""
    from .scanners import REGISTRY_TTL, _registry_cache_path, _registry_fetch

    cache = _registry_cache_path(ecosystem, package)
    try:
        ttl = int(os.environ.get("BEAGLE_REGISTRY_TTL", str(REGISTRY_TTL)))
    except ValueError:
        ttl = REGISTRY_TTL
    d = _cache_read(cache)
    if d and time.time() - float(d.get("at") or 0) <= ttl:
        return d.get("repo")
    repo = None
    if ecosystem == "npm":
        base = os.environ.get("BEAGLE_NPM_REGISTRY", "https://registry.npmjs.org").rstrip("/")
        data = _registry_fetch(base + "/" + urllib.parse.quote(package, safe="@"))
        value = data.get("repository")
        if isinstance(value, dict):
            value = value.get("url")
        repo = _repo_url(value) or _repo_url(data.get("homepage"))
    elif ecosystem == "pypi":
        base = os.environ.get("BEAGLE_PYPI_API", "https://pypi.org").rstrip("/")
        data = _registry_fetch(base + "/pypi/" + urllib.parse.quote(package) + "/json")
        info = data.get("info") or {}
        candidates = list((info.get("project_urls") or {}).values()) + [info.get("home_page")]
        repo = next((r for u in candidates if (r := _repo_url(u or ""))), None)
    elif ecosystem == "crates":
        base = os.environ.get("BEAGLE_CRATES_API", "https://crates.io").rstrip("/")
        data = _registry_fetch(base + "/api/v1/crates/" + urllib.parse.quote(package))
        repo = _repo_url((data.get("crate") or {}).get("repository"))
    _cache_write(
        cache, {"at": time.time(), "package": package, "ecosystem": ecosystem, "repo": repo}
    )
    return repo


RUN_PASSTHROUGH = (
    "strict",
    "relaxed",
    "no_docker",
    "no_osv",
    "offline_vulnerabilities",
    "no_trust",
    "no_cache",
    "fast",
    "ai_demote",
    "attest",
)


def _print_run_report(doc, repo, stream=None):
    stream = stream or sys.stderr
    meta = doc.get("meta") or {}
    counts = doc.get("counts") or {}
    print(
        f"run: scanned {repo}: {doc.get('verdict')} "
        f"(critical {counts.get('critical', 0)}, high {counts.get('high', 0)}, "
        f"medium {counts.get('medium', 0)})"
        + (" [partial]" if meta.get("complete") is False else ""),
        file=stream,
    )
    if meta.get("scope"):
        print(f"run: scope {meta['scope']}", file=stream)
    top = sorted(
        doc.get("findings") or [], key=lambda f: -SEV_ORDER.get(str(f.get("severity")), 0)
    )[:3]
    for f in top:
        title = str(f.get("title") or "")
        rule = str(f.get("rule") or title.split(":")[0])
        if title == rule:
            title = ""
        elif title.startswith(rule + ": "):
            title = title[len(rule) + 2 :]
        print(
            f"  {str(f.get('severity')).upper():<8} {rule}: {f.get('file')}:{f.get('line')} {title[:140]}".rstrip(),
            file=stream,
        )


def _run_platform():
    machine = os.uname().machine if hasattr(os, "uname") else "x86_64"
    arch = {"x86_64": "amd64", "amd64": "amd64", "aarch64": "arm64", "arm64": "arm64"}.get(
        machine, machine
    )
    return f"linux/{arch}" if sys.platform.startswith("linux") else f"{sys.platform}/{arch}"


def _model_get_argv(eco, argv, model_spec):
    """Route hf/modelscope/openface downloads through verified `get` acquisition.

    Preserves explicit selected file paths and immutable revisions. Destination flags are
    rejected explicitly because promotion requires a separate authorized action; they are
    never silently dropped or broadened.
    """
    from .model_sources import parse_model_uri

    repo = model_spec[0] if model_spec else ""
    revision = model_spec[1] if model_spec and len(model_spec) > 1 else None
    selected: list[str] = []
    tokens = [str(x) for x in argv]
    if eco == "huggingface":
        if len(tokens) < 3 or tokens[1] != "download":
            return None, "unsupported huggingface command"
        args = tokens[2:]
        seen_repo = False
        i = 0
        while i < len(args):
            tok = args[i]
            if tok.startswith("-"):
                name, has_eq, inline = tok.partition("=")
                if name == "--revision":
                    if has_eq:
                        revision = inline
                        i += 1
                    elif i + 1 < len(args):
                        revision = args[i + 1]
                        i += 2
                    else:
                        return None, "--revision requires a value"
                elif name == "--include":
                    val = inline if has_eq else (args[i + 1] if i + 1 < len(args) else "")
                    if not val:
                        return None, "--include requires a value"
                    selected.append(val)
                    i += 1 if has_eq else 2
                elif name == "--repo-type":
                    val = inline if has_eq else (args[i + 1] if i + 1 < len(args) else "")
                    if not val:
                        return None, "--repo-type requires a value"
                    i += 1 if has_eq else 2
                elif name in ("--local-dir", "--local_dir"):
                    return (
                        None,
                        "destination requires a separate authorized promotion: use get --action load --dest after download",
                    )
                elif name in ("--exclude", "--cache-dir", "--token", "--max-workers", "--endpoint"):
                    return None, f"unsupported huggingface downloader option {name}"
                else:
                    return None, f"unsupported huggingface downloader option {name}"
            else:
                if not seen_repo:
                    seen_repo = True
                else:
                    selected.append(tok)
                i += 1
        if not seen_repo:
            return None, "huggingface download has no repository"
    elif eco == "modelscope":
        if len(tokens) < 3 or tokens[1] != "download":
            return None, "unsupported modelscope command"
        args = tokens[2:]
        seen_repo = False
        i = 0
        while i < len(args):
            tok = args[i]
            if tok.startswith("-"):
                name, has_eq, inline = tok.partition("=")
                if name in ("--revision", "--repo-type", "--model", "--dataset"):
                    val = inline if has_eq else (args[i + 1] if i + 1 < len(args) else "")
                    if not val:
                        return None, f"{name} requires a value"
                    if name == "--revision":
                        revision = val
                    elif name in ("--model", "--dataset"):
                        seen_repo = True
                    i += 1 if has_eq else 2
                elif name == "--include":
                    val = inline if has_eq else (args[i + 1] if i + 1 < len(args) else "")
                    if not val:
                        return None, "--include requires a value"
                    selected.append(val)
                    i += 1 if has_eq else 2
                elif name in ("--local-dir", "--local_dir"):
                    return (
                        None,
                        "destination requires a separate authorized promotion: use get --action load --dest after download",
                    )
                elif name in (
                    "--exclude",
                    "--cache-dir",
                    "--cache_dir",
                    "--token",
                    "--max-workers",
                    "--max_workers",
                    "--endpoint",
                ):
                    return None, f"unsupported modelscope downloader option {name}"
                else:
                    return None, f"unsupported modelscope downloader option {name}"
            else:
                if not seen_repo:
                    seen_repo = True
                else:
                    selected.append(tok)
                i += 1
        if not seen_repo:
            return None, "modelscope download has no repository"
    else:
        # openface pull: preserve repo/type/catalog; reject output destination explicitly.
        i = 0
        while i < len(tokens):
            tok = tokens[i]
            name, has_eq, inline = tok.partition("=")
            if name == "--out":
                return (
                    None,
                    "destination requires a separate authorized promotion: use get --action load --dest after download",
                )
            if name in ("--revision",):
                val = inline if has_eq else (tokens[i + 1] if i + 1 < len(tokens) else "")
                revision = val or revision
                i += 1 if has_eq else 2
                continue
            i += 1
    path = repo
    if "://" in path:
        u = urllib.parse.urlsplit(path)
        path = u.path.strip("/")
    if eco == "huggingface":
        target = "hf://" + path
    elif eco == "modelscope":
        target = "modelscope://" + path
    else:
        target = "openface://" + path
    try:
        parse_model_uri(target, revision=revision)
    except Exception as ex:
        return None, str(ex)
    get_argv = ["get", target]
    if revision:
        get_argv += ["--revision", str(revision)]
    for item in selected:
        get_argv += ["--select", item]
    return get_argv, None


def _verify_runner_closure(eco, resolution, offline, store):
    """Fail before preparing a partial environment, including on transitive mismatches."""
    from .cargo_adapter import reconcile_crate
    from .npm_adapter import reconcile_tarball
    from .pypi_adapter import reconcile_wheel

    if not offline.get("ok") or offline.get("lock_digest") != resolution.digest():
        raise ValueError("unavailable or inconsistent offline dependency set")
    entries = offline.get("distributions") or []
    if not entries or len(entries) != len(resolution.distributions):
        raise ValueError("incomplete distribution set")
    reconcile = {"npm": reconcile_tarball, "pypi": reconcile_wheel, "cargo": reconcile_crate}[eco]
    for dist, entry in zip(resolution.distributions, entries, strict=True):
        if not dist.digest or (dist.name, dist.version, dist.digest) != (
            entry.get("name"),
            entry.get("version"),
            entry.get("digest"),
        ):
            raise ValueError("offline distribution identity mismatch")
        rec = store.verify_blob(dist.digest)
        if rec.digest != dist.digest or not reconcile(dist, store.blob_path(dist.digest)).get("ok"):
            raise ValueError(f"{eco} distribution integrity or metadata mismatch")


def _seal_runner_package(eco, argv, store, workdir, policy_ctx=None):
    """Resolve and seal a package runner's exact distribution; returns binding inputs or error."""
    from .acquire import AcquireRequest, stage_manifest
    from .cargo_adapter import (
        CargoRegistry,
        cargo_manifest,
        parse_cargo_uri,
        prepare_cargo_vendor,
        prepare_offline_cargo,
        render_cargo_lock,
        resolve_cargo,
    )
    from .npm_adapter import (
        NpmRegistry,
        npm_manifest,
        parse_npm_uri,
        prepare_npm_private_env,
        prepare_offline_npm,
        resolve_npm,
    )
    from .pypi_adapter import (
        PyPIRegistry,
        normalize_name,
        parse_pypi_uri,
        prepare_offline_pypi,
        prepare_pypi_private_env,
        pypi_manifest,
        resolve_pypi,
    )
    from .runners import parse_runner_invocation

    inv = parse_runner_invocation(argv)
    if inv.ambiguous or not inv.package:
        return None, inv.reason or "ambiguous invocation"
    allowed_hosts = (
        set(policy_ctx.allowed_hosts)
        if policy_ctx is not None and policy_ctx.allowed_hosts is not None
        else None
    )
    policy = FetchPolicy(allowed_hosts=allowed_hosts, deny_private=True, allow_http=False)
    transport = Transport(policy=policy)
    job_id = "run-" + secrets.token_hex(6)
    budget = Budget.create()
    if eco == "npm":
        uri = f"npm://{inv.package}" + (f"@{inv.version}" if inv.version else "")
        try:
            ref = parse_npm_uri(uri)
            registry = NpmRegistry(transport)
            result, _ = resolve_npm(uri, registry=registry, platform=_run_platform(), budget=budget)
            root_dist = next((d for d in result.distributions if d.name == ref.name), None)
            if root_dist is None:
                return None, f"npm package {inv.package} did not resolve"
            manifest = npm_manifest(ref, root_dist)
            req = AcquireRequest(
                scheme="npm",
                origin=manifest.origin,
                target_id=manifest.target_id,
                ref=ref.spec or "latest",
                action="download",
                platform=_run_platform(),
                job_id=job_id,
                policy=policy_ctx,
            )
            staged = stage_manifest(manifest, transport, store, req, budget=budget, job_id=job_id)
            if staged.state != "verified":
                return None, "npm package bytes were not verified"
            digest = root_dist.digest
            _inspect_staged_distribution("npm", root_dist, staged, store)
            offline = prepare_offline_npm(result, store, transport, budget=budget)
            _verify_runner_closure("npm", result, offline, store)
            private = prepare_npm_private_env(offline, Path(workdir) / "npm-private", store)
            _record_offline_consumption(
                staged, bool(private.get("ok")), {"ecosystem": "npm", "artifact_digest": digest}
            )
            _inspect_package_runtime(staged, "npm", private, None, digest)
            return {
                "offline_set": private,
                "manifest": manifest,
                "staged": staged,
                "store": store,
                "digest": digest,
                "dependencies_resolved": not result.unresolved and not result.conflicts,
            }, None
        except Exception as ex:
            return None, f"npm sealing failed: {type(ex).__name__}: {ex}"
    if eco == "pypi":
        uri = f"pypi://{inv.package}" + (f"=={inv.version}" if inv.version else "")
        try:
            pypi_ref = parse_pypi_uri(uri)
            pypi_registry = PyPIRegistry(transport)
            result, _ = resolve_pypi(
                uri, registry=pypi_registry, platform=_run_platform(), budget=budget
            )
            root_dist = next(
                (
                    d
                    for d in result.distributions
                    if normalize_name(d.name) == normalize_name(pypi_ref.name)
                ),
                None,
            )
            if root_dist is None:
                return None, f"PyPI package {inv.package} did not resolve"
            manifest = pypi_manifest(pypi_ref, root_dist)
            req = AcquireRequest(
                scheme="pypi",
                origin=manifest.origin,
                target_id=manifest.target_id,
                ref=pypi_ref.version or "latest",
                action="download",
                platform=_run_platform(),
                job_id=job_id,
                policy=policy_ctx,
            )
            staged = stage_manifest(manifest, transport, store, req, budget=budget, job_id=job_id)
            if staged.state != "verified":
                return None, "PyPI package bytes were not verified"
            digest = root_dist.digest
            _inspect_staged_distribution("pypi", root_dist, staged, store)
            offline = prepare_offline_pypi(result, store, transport, budget=budget)
            _verify_runner_closure("pypi", result, offline, store)
            private = prepare_pypi_private_env(offline, Path(workdir) / "pypi-private", store)
            _record_offline_consumption(
                staged, bool(private.get("ok")), {"ecosystem": "pypi", "artifact_digest": digest}
            )
            _inspect_package_runtime(staged, "pypi", private, None, digest)
            return {
                "private_env": private,
                "manifest": manifest,
                "staged": staged,
                "store": store,
                "digest": digest,
                "dependencies_resolved": not result.unresolved and not result.conflicts,
            }, None
        except Exception as ex:
            return None, f"PyPI sealing failed: {type(ex).__name__}: {ex}"
    if eco == "crates":
        uri = f"cargo://{inv.package}" + (f"@{inv.version}" if inv.version else "")
        try:
            cargo_ref = parse_cargo_uri(uri)
            cargo_registry = CargoRegistry(transport=transport, registry=cargo_ref.registry)
            result, _ = resolve_cargo(
                uri, registry=cargo_registry, platform=_run_platform(), budget=budget
            )
            root_dist = next((d for d in result.distributions if d.name == cargo_ref.name), None)
            if root_dist is None:
                return None, f"crate {inv.package} did not resolve"
            manifest = cargo_manifest(cargo_ref, root_dist)
            req = AcquireRequest(
                scheme="cargo",
                origin=manifest.origin,
                target_id=manifest.target_id,
                ref=cargo_ref.version or "latest",
                action="download",
                platform=_run_platform(),
                job_id=job_id,
                policy=policy_ctx,
            )
            staged = stage_manifest(manifest, transport, store, req, budget=budget, job_id=job_id)
            if staged.state != "verified":
                return None, "crate bytes were not verified"
            digest = root_dist.digest
            _inspect_staged_distribution("cargo", root_dist, staged, store)
            offline = prepare_offline_cargo(result, store, transport, budget=budget)
            _verify_runner_closure("cargo", result, offline, store)
            vendor = prepare_cargo_vendor(offline, store, Path(workdir) / "cargo-vendor")
            _record_offline_consumption(
                staged,
                bool(vendor.get("config_path")),
                {"ecosystem": "cargo", "artifact_digest": digest},
            )
            _inspect_package_runtime(staged, "cargo", None, vendor, digest)
            return {
                "offline_set": offline,
                "vendor": vendor,
                "manifest": manifest,
                "staged": staged,
                "store": store,
                "resolution": result,
                "lockfile_text": render_cargo_lock(result),
                "digest": digest,
                "dependencies_resolved": not result.unresolved and not result.conflicts,
            }, None
        except Exception as ex:
            return None, f"Cargo sealing failed: {type(ex).__name__}: {ex}"
    return None, f"unsupported ecosystem {eco!r}"


def cmd_recheck(a):
    from .intelligence import IntelligenceStore
    from .receipts import TrustStore
    from .recheck import recheck as recheck_inventory

    try:
        inv = LocalInventory(getattr(a, "inventory_db", None) or None)
    except Exception as ex:
        print(f"recheck: cannot open inventory: {ex}", file=sys.stderr)
        return 2
    try:
        trust = TrustStore.from_file(a.trust) if getattr(a, "trust", None) else None
    except Exception as ex:
        print(f"recheck: cannot load trust roots: {ex}", file=sys.stderr)
        return 2
    store = IntelligenceStore(a.snapshot_store) if getattr(a, "snapshot_store", None) else None
    snapshot = None
    if getattr(a, "snapshot", None):
        try:
            snapshot = json.loads(Path(a.snapshot).read_text(encoding="utf-8"))
        except (OSError, ValueError) as ex:
            print(f"recheck: cannot read snapshot: {ex}", file=sys.stderr)
            return 2
    since = None
    if getattr(a, "since", None):
        try:
            since = datetime.strptime(a.since, "%Y-%m-%d").replace(tzinfo=timezone.utc).timestamp()
        except ValueError:
            print("recheck: --since must be YYYY-MM-DD", file=sys.stderr)
            return 2
    ids = None
    if getattr(a, "id", None):
        try:
            ids = [int(x) for x in a.id]
        except ValueError:
            print("recheck: --id must be integer artifact id(s)", file=sys.stderr)
            return 2
    parser_versions = None
    if getattr(a, "parser_versions", None):
        try:
            parser_versions = json.loads(a.parser_versions)
            if not isinstance(parser_versions, dict):
                raise ValueError("must be an object")
        except ValueError as ex:
            print(f"recheck: --parser-versions: {ex}", file=sys.stderr)
            return 2
    try:
        result = recheck_inventory(
            inv,
            snapshot=snapshot,
            snapshot_store=store,
            trust=trust,
            now=getattr(a, "now", None),
            ids=ids,
            since=since,
            all_artifacts=bool(getattr(a, "all", False)),
            offline=bool(getattr(a, "offline", False)),
            dry_run=bool(getattr(a, "dry_run", False)),
            policy_digest=getattr(a, "policy_digest", None),
            ruleset_version=getattr(a, "ruleset_version", None),
            parser_versions=parser_versions,
            trust_roots_digest=getattr(a, "trust_roots_digest", None),
            rehash_observations=bool(getattr(a, "rehash_observations", False)),
        )
    except InventoryError as ex:
        print(f"recheck: {ex.code}: {ex}", file=sys.stderr)
        return 2
    text = json.dumps(result, indent=2, sort_keys=True)
    if getattr(a, "json", None):
        Path(a.json).write_text(text, encoding="utf-8")
    if not getattr(a, "no_color", False):
        print(
            f"recheck: checked {result['checked']}, alerts {len(result['alerts'])}, "
            f"created {result['alerts_created']}, stale={result['stale']}, dry_run={result['dry_run']}",
            file=sys.stderr,
        )
    print(text)
    return 1 if result.get("alerts") else 0


def cmd_local_watch(a):
    from .intelligence import IntelligenceStore
    from .local_watch import LocalWatch, render_scheduler_setup
    from .receipts import TrustStore

    command = "repobeagle local-watch"
    if getattr(a, "print_scheduler", None):
        try:
            setup = render_scheduler_setup(
                a.print_scheduler, command=command, interval=int(a.interval)
            )
        except ValueError as ex:
            print(f"local-watch: {ex}", file=sys.stderr)
            return 2
        print(setup["snippet"])
        return 0
    try:
        inv = LocalInventory(getattr(a, "inventory_db", None) or None)
    except Exception as ex:
        print(f"local-watch: cannot open inventory: {ex}", file=sys.stderr)
        return 2
    try:
        trust = TrustStore.from_file(a.trust) if getattr(a, "trust", None) else None
    except Exception as ex:
        print(f"local-watch: cannot load trust roots: {ex}", file=sys.stderr)
        return 2
    store = IntelligenceStore(a.snapshot_store) if getattr(a, "snapshot_store", None) else None
    snapshot = None
    if getattr(a, "snapshot", None):
        try:
            snapshot = json.loads(Path(a.snapshot).read_text(encoding="utf-8"))
        except (OSError, ValueError) as ex:
            print(f"local-watch: cannot read snapshot: {ex}", file=sys.stderr)
            return 2
    notification_config = None
    if getattr(a, "notification_config", None):
        try:
            notification_config = json.loads(
                Path(a.notification_config).read_text(encoding="utf-8")
            )
        except (OSError, ValueError) as ex:
            print(f"local-watch: cannot read notification config: {ex}", file=sys.stderr)
            return 2
    parser_versions = None
    if getattr(a, "parser_versions", None):
        try:
            parser_versions = json.loads(a.parser_versions)
        except ValueError as ex:
            print(f"local-watch: --parser-versions: {ex}", file=sys.stderr)
            return 2
    watch = LocalWatch(
        inv,
        snapshot=snapshot,
        snapshot_store=store,
        trust=trust,
        state_path=getattr(a, "state_file", None) or None,
        interval=getattr(a, "interval", 3600),
        jitter=getattr(a, "jitter", 0),
        retries=getattr(a, "retries", 0),
        retry_delay=getattr(a, "retry_delay", 0),
        offline=bool(getattr(a, "offline", False)),
        dry_run=bool(getattr(a, "dry_run", False)),
        policy_digest=getattr(a, "policy_digest", None),
        ruleset_version=getattr(a, "ruleset_version", None),
        parser_versions=parser_versions,
        trust_roots_digest=getattr(a, "trust_roots_digest", None),
        notification_config=notification_config,
        destination=getattr(a, "destination", None),
        rehash_observations=bool(getattr(a, "rehash_observations", False)),
    )
    stop_event = threading.Event()
    old_handlers = {}
    try:
        for sig in (signal.SIGINT, signal.SIGTERM):
            old_handlers[sig] = signal.getsignal(sig)
            signal.signal(sig, lambda s, f: stop_event.set())
    except (ValueError, OSError):
        old_handlers = {}
    try:
        result = watch.run(
            once=bool(getattr(a, "once", False)),
            max_cycles=getattr(a, "max_cycles", None),
            stop_event=stop_event,
        )
    finally:
        for sig, handler in old_handlers.items():
            try:
                signal.signal(sig, handler)
            except (ValueError, OSError):
                pass
    text = json.dumps(result, indent=2, sort_keys=True)
    if getattr(a, "json", None):
        Path(a.json).write_text(text, encoding="utf-8")
    print(text)
    state = result.get("state") or {}
    return 1 if int(state.get("consecutive_failures") or 0) > 0 else 0


def cmd_inventory(a):
    try:
        inv = LocalInventory(getattr(a, "db", None) or None)
    except Exception as ex:
        print(f"inventory: cannot open database: {ex}", file=sys.stderr)
        return 1
    sub = getattr(a, "inventory_cmd", None)
    if sub == "list":
        since = until = None
        date = getattr(a, "date", None)
        if getattr(a, "since", None):
            try:
                since = (
                    datetime.strptime(a.since, "%Y-%m-%d").replace(tzinfo=timezone.utc).timestamp()
                )
            except ValueError:
                print("inventory list: --since must be YYYY-MM-DD", file=sys.stderr)
                return 1
        filters: dict[str, Any] = {
            "ecosystem": getattr(a, "ecosystem", None),
            "date": date,
            "since": since,
            "until": until,
            "missing_files": True if getattr(a, "missing_files", False) else None,
            "current_action": getattr(a, "action", None),
            "digest": getattr(a, "digest", None),
            "package": getattr(a, "package", None),
            "rule_family": getattr(a, "rule_family", None),
        }
        if getattr(a, "redacted", False):
            doc = inv.export_redacted(**filters)
            text = json.dumps(doc, indent=2, sort_keys=True)
            if getattr(a, "json", None):
                Path(a.json).write_text(text, encoding="utf-8")
            print(text)
            return 0
        arts = inv.list_artifacts(**filters)
        if getattr(a, "json", None):
            Path(a.json).write_text(
                json.dumps({"artifacts": arts}, indent=2, sort_keys=True), encoding="utf-8"
            )
        if not arts:
            print("inventory: no matching artifacts", file=sys.stderr)
        for item in arts:
            print(
                f"{item['id']:>4}  {item['current_action']:<12} {item['digest'][:23]}  "
                f"{(item['ecosystem'] or '-'):<8} {(item['package_name'] or '-'):<24} "
                f"{(item['package_version'] or '-'):<12} copies={item['location_count']} "
                f"missing={item['missing_files']}"
            )
        return 0
    if sub == "show":
        target = a.artifact
        art = inv.show(int(target)) if str(target).isdigit() else inv.show(digest=str(target))
        if art is None:
            print(f"inventory show: artifact {target!r} not found", file=sys.stderr)
            return 1
        text = json.dumps(art, indent=2, sort_keys=True)
        if getattr(a, "json", None):
            Path(a.json).write_text(text, encoding="utf-8")
        print(text)
        return 0
    if sub == "history":
        since = None
        if getattr(a, "since", None):
            try:
                since = (
                    datetime.strptime(a.since, "%Y-%m-%d").replace(tzinfo=timezone.utc).timestamp()
                )
            except ValueError:
                print("inventory history: --since must be YYYY-MM-DD", file=sys.stderr)
                return 1
        artifact_id = None
        if getattr(a, "artifact", None):
            try:
                artifact_id = int(a.artifact)
            except ValueError:
                print("inventory history: --artifact must be an integer id", file=sys.stderr)
                return 1
        events = inv.history(
            limit=int(getattr(a, "limit", 100) or 100),
            since=since,
            artifact_id=artifact_id,
        )
        doc = {"schema": "repobeagle-inventory-history", "schema_version": 1, "events": events}
        text = json.dumps(doc, indent=2, sort_keys=True)
        if getattr(a, "json", None):
            Path(a.json).write_text(text, encoding="utf-8")
        if not getattr(a, "json", None) or not getattr(a, "quiet", False):
            print(text)
        return 0
    if sub == "dependencies":
        monitor = inv.dependency_monitor()
        text = json.dumps(monitor, indent=2, sort_keys=True)
        if getattr(a, "json", None):
            Path(a.json).write_text(text, encoding="utf-8")
        print(text)
        return 0
    if sub == "approve":
        from .observations import get_observation, record_approval

        obs = get_observation(inv, a.kind, a.locator)
        if obs is None:
            print(
                f"inventory approve: observation {a.kind}:{a.locator!r} not found", file=sys.stderr
            )
            return 1
        digest = getattr(a, "digest", None) or str(obs.get("digest") or "")
        if not digest:
            print("inventory approve: observation has no digest to approve", file=sys.stderr)
            return 1
        updated = record_approval(
            inv, kind=a.kind, locator=a.locator, digest=digest, basis="operator"
        )
        text = json.dumps(updated, indent=2, sort_keys=True)
        if getattr(a, "json", None):
            Path(a.json).write_text(text, encoding="utf-8")
        print(text)
        return 0
    if sub == "observations":
        from .observations import list_observations, observation_summary

        rows = list_observations(
            inv,
            kind=getattr(a, "kind", None),
            change_state=getattr(a, "change_state", None),
            outcome=getattr(a, "outcome", None),
        )
        if getattr(a, "redacted", False):
            for row in rows:
                row.pop("locator", None)
                row.pop("root", None)
        doc = {
            "schema": "repobeagle-observations",
            "schema_version": 1,
            "summary": observation_summary(inv),
            "observations": rows,
        }
        text = json.dumps(doc, indent=2, sort_keys=True)
        if getattr(a, "json", None):
            Path(a.json).write_text(text, encoding="utf-8")
        print(text)
        return 0
    if sub == "import":
        imported = []
        for path in a.paths:
            try:
                res = inv.import_file(
                    path,
                    digest=getattr(a, "digest", None),
                    ecosystem=getattr(a, "ecosystem", None) or "file",
                    package_name=getattr(a, "name", None),
                    package_version=getattr(a, "version", None),
                    current_action=getattr(a, "action", None) or "UNKNOWN",
                    findings_summary={"result": getattr(a, "result", None) or "UNKNOWN"},
                )
            except InventoryError as ex:
                print(f"inventory import: {path}: {ex}", file=sys.stderr)
                return 1
            imported.append(res)
        if getattr(a, "json", None):
            Path(a.json).write_text(
                json.dumps({"imported": imported}, indent=2, sort_keys=True), encoding="utf-8"
            )
        for res in imported:
            print(
                f"imported artifact {res['artifact_id']} digest {res['digest']} locations={len(res['locations'])}"
            )
        return 0
    if sub == "forget":
        try:
            res = inv.forget(int(a.artifact))
        except (InventoryError, ValueError) as ex:
            print(f"inventory forget: {ex}", file=sys.stderr)
            return 1
        if getattr(a, "json", None):
            Path(a.json).write_text(json.dumps(res, indent=2, sort_keys=True), encoding="utf-8")
        print(
            f"forgot artifact {res['forgotten']} (records only; files_deleted={res['files_deleted']})"
        )
        return 0
    if sub == "prune":
        try:
            res = inv.prune(
                older_than_days=getattr(a, "older_than", None),
                missing_files=bool(getattr(a, "missing_files", False)),
                dry_run=bool(getattr(a, "dry_run", False)),
                purge_staged=bool(getattr(a, "purge_staged", False)),
                confirm_purge=bool(getattr(a, "yes", False)),
                store_dir=getattr(a, "store_dir", None),
            )
        except InventoryError as ex:
            print(f"inventory prune: {ex}", file=sys.stderr)
            return 2
        if getattr(a, "json", None):
            Path(a.json).write_text(json.dumps(res, indent=2, sort_keys=True), encoding="utf-8")
        print(json.dumps(res, indent=2, sort_keys=True))
        return 0
    print(
        "inventory: use list, show, history, dependencies, import, forget or prune",
        file=sys.stderr,
    )
    return 1


def cmd_receipt(a):
    from .acquisition_validation import validate_get_result
    from .receipts import (
        CanonicalizationError,
        LocalKeySigner,
        build_receipt_payload,
        canonical_json_bytes,
        issue_receipt,
        load_signer,
        verify_bundle_file,
    )

    sub = getattr(a, "receipt_cmd", None)
    if sub == "issue":
        signer = None
        if getattr(a, "key", None):
            signer = LocalKeySigner.from_file(
                a.key,
                key_id=getattr(a, "key_id", None),
                issuer=getattr(a, "issuer", None) or "local",
            )
        elif getattr(a, "signer_config", None):
            signer = load_signer(a.signer_config)
        else:
            signer = load_signer()
        if signer is None:
            print(
                "receipt issue: no externally configured signer (use --key, --signer-config or BEAGLE_RECEIPT_PRIVATE_KEY_*)",
                file=sys.stderr,
            )
            return 1
        report_bytes = None
        report_doc: dict[str, Any] = {}
        if getattr(a, "report", None):
            try:
                report_bytes = Path(a.report).read_bytes()
                loaded = json.loads(report_bytes.decode("utf-8"))
                if isinstance(loaded, dict):
                    report_doc = loaded
            except (OSError, ValueError) as ex:
                print(f"receipt issue: cannot read report: {ex}", file=sys.stderr)
                return 1
        meta = report_doc["meta"] if isinstance(report_doc.get("meta"), dict) else {}
        report_fp = (
            ("sha256:" + hashlib.sha256(report_bytes).hexdigest())
            if report_bytes is not None
            else ""
        )
        safety = meta["safety"] if isinstance(meta.get("safety"), dict) else {}
        policy_meta = meta["policy"] if isinstance(meta.get("policy"), dict) else {}
        requested_action = (
            getattr(a, "action", None)
            or (safety.get("requested_action") if isinstance(safety, dict) else None)
            or report_doc.get("requested_action")
            or report_doc.get("action")
            or "download"
        )
        decision_doc = (
            report_doc["decision"] if isinstance(report_doc.get("decision"), dict) else None
        )
        if decision_doc is None and isinstance(meta.get("decision"), dict):
            decision_doc = meta["decision"]
        if decision_doc is None and isinstance(safety.get("decisions"), dict):
            candidate = safety["decisions"].get(requested_action)
            if isinstance(candidate, dict):
                decision_doc = candidate
        report_authoritative = False
        if report_doc:
            schema_name = str(report_doc.get("schema") or "")
            schema_ver = report_doc.get("schema_version")
            supported_schema = (
                (schema_name == "report" and schema_ver in (1, 2))
                or (schema_name == "get-result" and schema_ver == 1)
                or (schema_name == "run-result" and schema_ver == 1)
            )
            if not supported_schema:
                print(
                    f"receipt issue: unsupported or missing report schema {schema_name!r} version {schema_ver!r}",
                    file=sys.stderr,
                )
                return 1
            op_status = str(report_doc.get("status") or "").lower()
            if op_status in (
                "refused",
                "failed",
                "dry_run",
                "timeout",
                "unsupported",
                "no_commands",
                "held",
                "preflight",
            ):
                print(
                    f"receipt issue: report represents non-authoritative operation status {op_status!r}",
                    file=sys.stderr,
                )
                return 1
            if "executed" in report_doc and report_doc.get("executed") is not True:
                print(
                    "receipt issue: report represents an operation that did not execute",
                    file=sys.stderr,
                )
                return 1
            if report_doc.get("dry_run") is True or (
                "would_execute" in report_doc and report_doc.get("would_execute") is False
            ):
                print(
                    "receipt issue: report represents a dry-run/refused operation", file=sys.stderr
                )
                return 1
            if schema_name == "get-result":
                if str(report_doc.get("state") or "") != "verified":
                    print(
                        f"receipt issue: get-result state {report_doc.get('state')!r} is not verified",
                        file=sys.stderr,
                    )
                    return 1
            if schema_name == "run-result":
                if (
                    str(report_doc.get("status") or "") not in ("executed", "completed")
                    or report_doc.get("executed") is not True
                ):
                    print(
                        "receipt issue: run-result is not a completed executed operation",
                        file=sys.stderr,
                    )
                    return 1
            if not isinstance(decision_doc, dict):
                print("receipt issue: report has no authoritative decision object", file=sys.stderr)
                return 1
            d_action = str(decision_doc.get("action") or "")
            if d_action and requested_action and d_action != requested_action:
                print(
                    f"receipt issue: report decision action {d_action!r} conflicts with requested action {requested_action!r}",
                    file=sys.stderr,
                )
                return 1
            if str(decision_doc.get("outcome") or "").upper() == "ALLOW" and decision_doc.get(
                "missing_checks"
            ):
                print(
                    "receipt issue: report claims ALLOW while mandatory checks are missing",
                    file=sys.stderr,
                )
                return 1
            if str(decision_doc.get("enforcement") or "") not in (
                "enforced",
                "advisory",
                "unavailable",
            ):
                print(
                    "receipt issue: report decision enforcement state is missing or invalid",
                    file=sys.stderr,
                )
                return 1
            report_authoritative = True
        derived_result = None
        derived_enforcement = None
        derived_policy = None
        derived_action = None
        derived_subject = None
        identity_meta = safety["identity"] if isinstance(safety.get("identity"), dict) else {}
        schema_name = str(report_doc.get("schema") or "")
        identity_doc = (
            report_doc["identity"] if isinstance(report_doc.get("identity"), dict) else {}
        )
        if isinstance(decision_doc, dict):
            derived_result = decision_doc.get("outcome") or decision_doc.get("decision")
            derived_enforcement = decision_doc.get("enforcement")
            derived_policy = decision_doc.get("policy_digest")
            derived_action = decision_doc.get("action")
            derived_subject = decision_doc.get("subject_digest")
        derived_origin = None
        derived_revision = None
        derived_artifact = None
        derived_manifest = None
        if report_doc:
            if schema_name == "get-result":
                derived_origin = identity_doc.get("origin")
                derived_revision = identity_doc.get("resolved_revision")
                derived_manifest = identity_doc.get("manifest_digest")
                derived_artifact = identity_doc.get("subject_digest")
                if (
                    derived_subject
                    and identity_doc.get("subject_digest")
                    and derived_subject != identity_doc.get("subject_digest")
                ):
                    print(
                        "receipt issue: decision subject digest conflicts with get-result identity",
                        file=sys.stderr,
                    )
                    return 1
            elif schema_name == "run-result":
                derived_origin = report_doc.get("origin") or identity_doc.get("origin")
                derived_revision = report_doc.get("resolved_revision") or identity_doc.get(
                    "resolved_revision"
                )
                derived_manifest = report_doc.get("manifest_digest") or identity_doc.get(
                    "manifest_digest"
                )
                derived_artifact = (
                    report_doc.get("digest")
                    or identity_doc.get("subject_digest")
                    or derived_subject
                )
            else:
                derived_origin = meta.get("origin") or identity_meta.get("origin")
                derived_revision = (
                    meta.get("resolved_revision")
                    or meta.get("commit")
                    or identity_meta.get("commit")
                )
                derived_manifest = (
                    meta.get("manifest_digest")
                    or identity_meta.get("manifest_digest")
                    or derived_subject
                )
                derived_artifact = (
                    meta.get("artifact_digest")
                    or identity_meta.get("artifact_digest")
                    or derived_subject
                )
            missing_decision = [
                name
                for name, value in (
                    ("outcome", derived_result),
                    ("action", derived_action),
                    ("policy_digest", derived_policy),
                    ("subject_digest", derived_subject),
                    ("enforcement", derived_enforcement),
                )
                if not value
            ]
            if missing_decision or not isinstance((decision_doc or {}).get("missing_checks"), list):
                print(
                    "receipt issue: report decision is missing authoritative field(s): "
                    + ", ".join(
                        missing_decision
                        + (
                            []
                            if isinstance((decision_doc or {}).get("missing_checks"), list)
                            else ["missing_checks"]
                        )
                    ),
                    file=sys.stderr,
                )
                return 1
            if not derived_origin or not derived_revision:
                print(
                    "receipt issue: report does not contain authoritative origin/revision identity",
                    file=sys.stderr,
                )
                return 1
            if not derived_artifact or not derived_manifest or not derived_policy:
                print(
                    "receipt issue: report does not contain authoritative artifact/manifest/policy identity",
                    file=sys.stderr,
                )
                return 1

            def _consistent(field: str, values: list[Any]) -> bool:
                distinct = {str(v) for v in values if v not in (None, "")}
                if len(distinct) > 1:
                    print(
                        f"receipt issue: conflicting {field} representations: {sorted(distinct)}",
                        file=sys.stderr,
                    )
                    return False
                return True

            subject_vals: list[Any] = [derived_subject]
            manifest_vals: list[Any] = []
            origin_vals: list[Any] = []
            revision_vals: list[Any] = []
            policy_vals: list[Any] = [derived_policy]
            action_vals: list[Any] = [derived_action, requested_action]
            if schema_name == "report":
                subject_vals += [
                    meta.get("artifact_digest"),
                    identity_meta.get("subject_digest"),
                    identity_meta.get("artifact_digest"),
                ]
                manifest_vals += [meta.get("manifest_digest"), identity_meta.get("manifest_digest")]
                origin_vals += [meta.get("origin"), identity_meta.get("origin")]
                revision_vals += [
                    meta.get("resolved_revision"),
                    meta.get("commit"),
                    identity_meta.get("commit"),
                ]
                policy_vals += [
                    meta.get("policy_digest"),
                    policy_meta.get("digest"),
                    policy_meta.get("policy_digest"),
                ]
                action_vals += [report_doc.get("action")]
                if (
                    meta.get("manifest_digest")
                    and meta.get("artifact_digest")
                    and str(meta.get("manifest_digest")) != str(meta.get("artifact_digest"))
                ):
                    print(
                        "receipt issue: report manifest digest conflicts with artifact digest",
                        file=sys.stderr,
                    )
                    return 1
            elif schema_name == "get-result":
                subject_vals += [identity_doc.get("subject_digest")]
                manifest_vals += [
                    identity_doc.get("manifest_digest"),
                    report_doc.get("manifest_digest"),
                ]
                origin_vals += [identity_doc.get("origin"), report_doc.get("origin")]
                revision_vals += [
                    identity_doc.get("resolved_revision"),
                    report_doc.get("resolved_revision"),
                ]
                policy_vals += [report_doc.get("policy_digest")]
                action_vals += [report_doc.get("requested_action"), report_doc.get("action")]
            elif schema_name == "run-result":
                subject_vals += [report_doc.get("digest"), identity_doc.get("subject_digest")]
                manifest_vals += [
                    report_doc.get("manifest_digest"),
                    identity_doc.get("manifest_digest"),
                ]
                origin_vals += [report_doc.get("origin"), identity_doc.get("origin")]
                revision_vals += [
                    report_doc.get("resolved_revision"),
                    identity_doc.get("resolved_revision"),
                ]
                policy_vals += [report_doc.get("policy_digest")]
                action_vals += [report_doc.get("requested_action"), report_doc.get("action")]
            for field, values in (
                ("artifact/subject identity", subject_vals),
                ("manifest identity", manifest_vals),
                ("origin identity", origin_vals),
                ("revision identity", revision_vals),
                ("policy identity", policy_vals),
                ("action identity", action_vals),
            ):
                if not _consistent(field, values):
                    return 1
            if schema_name == "get-result":
                acquisition_check = validate_get_result(
                    report_doc,
                    expected_action=str(derived_action or requested_action),
                    expected_policy=str(derived_policy or ""),
                    expected_dry_run=False,
                )
                if not acquisition_check.get("ok"):
                    print(
                        "receipt issue: get-result failed acquisition evidence validation: "
                        + ", ".join(
                            acquisition_check.get("reasons") or ["INVALID_ACQUISITION_REPORT"]
                        ),
                        file=sys.stderr,
                    )
                    return 1
        explicit_result = getattr(a, "result", None)
        explicit_enforcement = getattr(a, "enforcement_state", None)
        explicit_action = getattr(a, "action", None)
        explicit_origin = getattr(a, "origin", None)
        explicit_revision = getattr(a, "revision", None)
        explicit_artifact = getattr(a, "artifact_digest", None)
        explicit_manifest = getattr(a, "manifest_digest", None)
        explicit_policy = getattr(a, "policy_digest", None)
        if report_doc:
            conflict_checks = [
                ("result", explicit_result, derived_result),
                ("enforcement-state", explicit_enforcement, derived_enforcement),
                ("action", explicit_action, derived_action),
                ("origin", explicit_origin, derived_origin),
                ("revision", explicit_revision, derived_revision),
                ("artifact-digest", explicit_artifact, derived_artifact),
                ("manifest-digest", explicit_manifest, derived_manifest),
                ("policy-digest", explicit_policy, derived_policy),
            ]
            for label, supplied, derived in conflict_checks:
                if supplied is not None and str(supplied).upper() != str(derived).upper():
                    print(
                        f"receipt issue: --{label} {supplied!r} conflicts with report-derived value {derived!r}",
                        file=sys.stderr,
                    )
                    return 1
            result_value = str(derived_result).upper()
            enforcement_value: str | None = str(derived_enforcement)
            action_value = str(derived_action)
            artifact_value = str(derived_artifact)
            manifest_value = str(derived_manifest)
            policy_value = str(derived_policy)
            origin_value = str(derived_origin)
            revision_value = str(derived_revision)
        else:
            result_value = str(explicit_result or "").upper()
            enforcement_value = explicit_enforcement
            action_value = explicit_action or requested_action
            artifact_value = explicit_artifact or ""
            manifest_value = explicit_manifest or ""
            policy_value = explicit_policy or ""
            origin_value = explicit_origin or "local://repobeagle"
            revision_value = explicit_revision or ""
        if result_value not in ("ALLOW", "REVIEW", "INSUFFICIENT", "BLOCK"):
            print(
                "receipt issue: a validated ALLOW/REVIEW/INSUFFICIENT/BLOCK result is required",
                file=sys.stderr,
            )
            return 1
        if not enforcement_value or enforcement_value not in (
            "enforced",
            "advisory",
            "unavailable",
        ):
            print(
                "receipt issue: enforcement state is missing or invalid; pass --enforcement-state or use a decision report",
                file=sys.stderr,
            )
            return 1
        digest_pattern = re.compile(r"^(?:sha256:[0-9a-f]{64}|sha512:[0-9a-f]{128})$")
        if not artifact_value or not digest_pattern.fullmatch(str(artifact_value)):
            print(
                "receipt issue: an authoritative artifact digest is required (--artifact-digest or decision report)",
                file=sys.stderr,
            )
            return 1
        if not manifest_value or not digest_pattern.fullmatch(str(manifest_value)):
            print(
                "receipt issue: an authoritative manifest digest is required (--manifest-digest or decision report)",
                file=sys.stderr,
            )
            return 1
        if not policy_value or not digest_pattern.fullmatch(str(policy_value)):
            print(
                "receipt issue: policy digest must be sha256:<64 hex> or sha512:<128 hex>",
                file=sys.stderr,
            )
            return 1
        if not revision_value:
            print("receipt issue: an authoritative resolved revision is required", file=sys.stderr)
            return 1
        tools = meta["tools"] if isinstance(meta.get("tools"), dict) else {}
        scanner_versions = {"repobeagle": VERSION}
        for tool_name, tool_info in tools.items():
            if isinstance(tool_info, dict) and tool_info.get("version"):
                scanner_versions[str(tool_name)] = str(tool_info["version"])
            elif isinstance(tool_info, str) and tool_info:
                scanner_versions[str(tool_name)] = tool_info
        try:
            parser_versions = (
                json.loads(a.parser_versions)
                if getattr(a, "parser_versions", None)
                else dict(meta.get("parser_versions") or {})
            )
            exceptions = json.loads(a.exceptions) if getattr(a, "exceptions", None) else []
            if not isinstance(parser_versions, dict) or not isinstance(exceptions, list):
                raise ValueError("parser-versions must be an object and exceptions a list")
        except ValueError as ex:
            print(f"receipt issue: {ex}", file=sys.stderr)
            return 1
        try:
            from .contracts import acquired_content_digest

            payload = build_receipt_payload(
                canonical_origin=origin_value,
                resolved_revision=revision_value,
                artifact_digest=str(artifact_value),
                manifest_digest=str(manifest_value),
                component_graph_digest=getattr(a, "component_graph_digest", None)
                or meta.get("component_graph_digest")
                or "",
                dependency_graph_digest=getattr(a, "dependency_graph_digest", None)
                or meta.get("dependency_graph_digest")
                or "",
                report_fingerprint=report_fp,
                scanner_versions=scanner_versions,
                image=getattr(a, "image", None) or meta.get("image") or "",
                parser_versions=parser_versions,
                ruleset=getattr(a, "ruleset", None)
                or meta.get("ruleset")
                or meta.get("ruleset_version")
                or VERSION,
                inspection_depth=getattr(a, "inspection_depth", None)
                or meta.get("inspection_depth")
                or "static",
                policy_digest=str(policy_value),
                action=str(action_value),
                result=result_value,
                enforcement_state=str(enforcement_value),
                observed_integrity=(
                    {
                        "acquired_content_digest": acquired_content_digest(
                            report_doc["result"]["blobs"]
                        )
                    }
                    if schema_name == "get-result" and report_authoritative
                    else dict(meta.get("observed_integrity") or {})
                ),
                exceptions=exceptions,
                ttl_seconds=int(getattr(a, "expires_in", None) or 86400),
                signer_reference=signer.reference,
                extra={
                    "receipt_source": "scanner_report"
                    if report_authoritative
                    else "manual_attestation",
                    "authoritative_decision": report_authoritative,
                    **(
                        {
                            "repo_type": identity_doc.get("repo_type")
                            or identity_meta.get("repo_type")
                        }
                        if (identity_doc.get("repo_type") or identity_meta.get("repo_type"))
                        else {}
                    ),
                },
            )
            issued = issue_receipt(payload, signer)
        except (CanonicalizationError, ValueError) as ex:
            print(f"receipt issue: cannot canonicalize or sign receipt: {ex}", file=sys.stderr)
            return 1
        out_path = getattr(a, "out", None)
        if out_path:
            Path(out_path).write_bytes(issued["receipt_bytes"])
        bundle_path = getattr(a, "bundle", None)
        if bundle_path:
            Path(bundle_path).write_text(
                json.dumps(issued["bundle"], indent=2, sort_keys=True), encoding="utf-8"
            )
        doc = {
            "receipt": issued["payload"],
            "bundle": issued["bundle"],
            "receipt_sha256": "sha256:" + hashlib.sha256(issued["receipt_bytes"]).hexdigest(),
            "receipt_path": out_path,
            "bundle_path": bundle_path,
        }
        if getattr(a, "json", None):
            Path(a.json).write_text(json.dumps(doc, indent=2), encoding="utf-8")
        if not out_path:
            sys.stdout.write(issued["receipt_bytes"].decode("utf-8"))
        print(
            f"receipt issue: signed with {signer.key_id} ({len(issued['receipt_bytes'])} bytes)"
            + (f" -> {out_path}" if out_path else "")
            + (f", bundle {bundle_path}" if bundle_path else ", no bundle written"),
            file=sys.stderr,
        )
        return 0
    if sub == "show":
        try:
            raw = Path(a.receipt).read_bytes()
            doc = json.loads(raw.decode("utf-8"))
        except (OSError, ValueError) as ex:
            print(f"receipt show: {ex}", file=sys.stderr)
            return 1
        out = {
            "receipt": doc,
            "receipt_sha256": "sha256:" + hashlib.sha256(raw).hexdigest(),
            "canonical": False,
        }
        try:
            out["canonical"] = canonical_json_bytes(doc) == raw
        except Exception:
            out["canonical"] = False
        if getattr(a, "bundle", None):
            try:
                out["bundle"] = json.loads(Path(a.bundle).read_text(encoding="utf-8"))
            except (OSError, ValueError) as ex:
                print(f"receipt show: bundle: {ex}", file=sys.stderr)
                return 1
        if getattr(a, "json", None):
            Path(a.json).write_text(json.dumps(out, indent=2), encoding="utf-8")
        print(json.dumps(out, indent=2, sort_keys=True))
        return 0
    if sub == "export":
        try:
            raw = Path(a.receipt).read_bytes()
            doc = json.loads(raw.decode("utf-8"))
        except (OSError, ValueError) as ex:
            print(f"receipt export: {ex}", file=sys.stderr)
            return 1
        out_dir = Path(getattr(a, "out_dir", None) or ".")
        out_dir.mkdir(parents=True, exist_ok=True)
        receipt_out = out_dir / "receipt.json"
        receipt_out.write_bytes(canonical_json_bytes(doc))
        exported = {"receipt": str(receipt_out)}
        if getattr(a, "bundle", None):
            try:
                bundle_doc = json.loads(Path(a.bundle).read_text(encoding="utf-8"))
            except (OSError, ValueError) as ex:
                print(f"receipt export: bundle: {ex}", file=sys.stderr)
                return 1
            bundle_out = out_dir / "receipt.bundle.json"
            bundle_out.write_text(
                json.dumps(bundle_doc, indent=2, sort_keys=True), encoding="utf-8"
            )
            exported["bundle"] = str(bundle_out)
        if getattr(a, "json", None):
            Path(a.json).write_text(json.dumps(exported, indent=2), encoding="utf-8")
        print(json.dumps(exported, indent=2, sort_keys=True))
        return 0
    if sub == "verify":
        if not getattr(a, "trust", None):
            print(
                "receipt verify: --trust <trust.json> is required (pinned local public keys)",
                file=sys.stderr,
            )
            return 2
        try:
            parser_versions = (
                json.loads(a.parser_versions) if getattr(a, "parser_versions", None) else None
            )
            if parser_versions is not None and not isinstance(parser_versions, dict):
                raise ValueError("parser-versions must be an object")
        except ValueError as ex:
            print(f"receipt verify: {ex}", file=sys.stderr)
            return 1
        try:
            result = verify_bundle_file(
                a.receipt,
                getattr(a, "bundle", None),
                trust_path=a.trust,
                expected_origin=getattr(a, "origin", None),
                expected_action=getattr(a, "action", None),
                expected_digest=getattr(a, "digest", None),
                expected_revision=getattr(a, "revision", None),
                current_policy_digest=getattr(a, "policy_digest", None),
                parser_versions=parser_versions,
                mutable_files=getattr(a, "file", None) or None,
                max_age_seconds=getattr(a, "max_age_seconds", None),
                now=getattr(a, "now", None),
            )
        except Exception as ex:
            print(f"receipt verify: {type(ex).__name__}: {ex}", file=sys.stderr)
            return 2
        if getattr(a, "json", None):
            Path(a.json).write_text(json.dumps(result, indent=2), encoding="utf-8")
        if getattr(a, "no_color", False):
            print(
                json.dumps(
                    {k: v for k, v in result.items() if k != "payload"}, indent=2, sort_keys=True
                )
            )
        else:
            print(
                json.dumps(
                    {k: v for k, v in result.items() if k != "payload"}, indent=2, sort_keys=True
                )
            )
        if not result.get("verifier_available"):
            return 2
        return 0 if result.get("valid") else 1
    print("receipt: use issue, show, export or verify", file=sys.stderr)
    return 1


def cmd_inspect(a):
    from .scanners import build_trace_command, detect_install_commands

    """Separate isolated observation command; never runs during scan."""
    target = a.target
    result: dict[str, Any] = {
        "schema": "inspect",
        "schema_version": 1,
        "target": target,
        "isolated": bool(getattr(a, "isolated", False)),
        "executed": False,
        "behavior": {
            "executed": False,
            "observed": {},
            "blocked": {"network": []},
            "confidence": "not_executed",
            "isolation_fallback": False,
        },
        "note": "An observation can increase risk; a quiet run never proves safety. Direct CLI actions outside RepoBeagle cannot be intercepted without opt-in integration.",
    }

    def emit(doc, rc):
        qualification = qualify_observation(doc)
        doc["qualification"] = qualification
        doc["behavior"] = {
            "executed": qualification["executed"],
            "observed": qualification["observed"],
            "blocked": qualification["blocked"],
            "confidence": qualification["confidence"],
            "isolation_fallback": bool(qualification.get("fallback")),
        }
        if getattr(a, "json", None):
            Path(a.json).write_text(json.dumps(doc, indent=2), encoding="utf-8")
        if not getattr(a, "no_color", False):
            print(
                f"inspect: {doc.get('status')}: {doc.get('reason') or doc.get('note') or ''}",
                file=sys.stderr,
            )
            print(
                f"qualification: {qualification['status']} (confidence {qualification['confidence']}, "
                f"boundary {qualification['boundary']})",
                file=sys.stderr,
            )
        return rc

    if not getattr(a, "isolated", False):
        result.update(
            {
                "status": "not_requested",
                "reason": "isolated observation was not requested; use scan for static inspection or --isolated for opt-in observation",
            }
        )
        return emit(result, 0)
    if not os.path.isdir(target):
        result.update(
            {
                "status": "unsupported",
                "reason": "isolated observation requires a local directory target",
            }
        )
        return emit(result, 3)
    iso = detect_isolation_runtime()
    result["isolation"] = iso
    if not iso.get("supported"):
        result.update(
            {
                "status": "unsupported",
                "reason": iso.get("reason") or "no supported isolation boundary",
            }
        )
        return emit(result, 3)
    commands = detect_install_commands(target)
    result["commands"] = [{"label": label, "command": command} for label, command in commands]
    if getattr(a, "dry_run", False):
        result.update(
            {
                "status": "dry_run",
                "reason": "would observe install commands in a disposable isolated environment",
                "argv": build_trace_command(
                    target,
                    Path(tempfile.gettempdir()) / "repobeagle-inspect",
                    runtime=iso.get("runtime"),
                    image=iso.get("image"),
                    isolated=True,
                ),
            }
        )
        return emit(result, 0)
    if not commands:
        result.update(
            {
                "status": "no_commands",
                "reason": "no install command detected; observation would not exercise the target",
                "blocked_attempts": {"network": []},
                "instrumentation_complete": False,
                "states": {
                    "runtime_started": False,
                    "instrumentation_ready": False,
                    "target_executed": False,
                    "observation_complete": False,
                    "cleanup_verified": False,
                },
                "cleanup": "no container started",
            }
        )
        return emit(result, 0)
    with tempfile.TemporaryDirectory() as td:
        out = Path(td) / "obs"
        try:
            evidence, info = run_trace(
                target,
                out,
                timeout=getattr(a, "timeout", None) or None,
                isolation=iso,
                runtime=iso.get("runtime"),
                image=iso.get("image"),
            )
        except subprocess.TimeoutExpired:
            result.update(
                {
                    "status": "timeout",
                    "reason": "isolated observation timed out and the container was cancelled",
                    "cleanup": "container cancelled; cleanup verification unknown",
                }
            )
            return emit(result, 1)
        except Exception as ex:
            result.update(
                {
                    "status": "failed",
                    "reason": f"observation failed: {type(ex).__name__}: {ex}",
                    "cleanup": "container cleanup attempted",
                }
            )
            return emit(result, 1)
        states = info["states"] if isinstance(info.get("states"), dict) else {}
        started = states.get("runtime_started", info.get("exit") not in (125, 126, 127))
        target_executed = states.get("target_executed", bool(evidence.get("processes")))
        complete = bool(info.get("instrumentation_complete", False))
        ok = bool(
            started and complete and target_executed and info.get("exit") not in (125, 126, 127)
        )
        timed_out = bool(info.get("timed_out"))
        result.update(
            {
                "status": "timeout" if timed_out else ("completed" if ok else "failed"),
                "executed": bool(target_executed),
                "evidence": evidence,
                "syscalls": info.get("syscalls") or {},
                "blocked_attempts": info.get("blocked_attempts") or {"network": []},
                "instrumentation_complete": complete,
                "states": {
                    "runtime_started": bool(started),
                    "instrumentation_ready": bool(states.get("instrumentation_ready", complete)),
                    "target_executed": bool(target_executed),
                    "observation_complete": ok,
                    "cleanup_verified": bool(states.get("cleanup_verified", started)),
                },
                "exit_status": info.get("exit"),
                "runtime": info.get("isolation"),
                "cleanup": info.get("cleanup"),
                "seconds": info.get("seconds"),
                "incomplete_instrumentation": not complete,
                "reason": ""
                if ok
                else "observation did not establish target execution and complete instrumentation",
            }
        )
        return emit(result, 0 if ok else 1)


def _run_chk(ok, reason=""):
    return {
        "status": "complete" if ok else "missing",
        "reason": "" if ok else reason,
        "evidence_ids": [],
    }


def _run_scan_facts(doc, checks=None, action="execute"):
    meta = doc["meta"] if isinstance(doc.get("meta"), dict) else {}
    findings = [
        dict(f)
        for f in (doc.get("findings") or [])
        if isinstance(f, dict) and not f.get("suppressed")
    ]
    return {
        "findings": findings,
        "risk_verdict": doc.get("verdict"),
        "profile": meta.get("profile") or "balanced",
        "complete": meta.get("complete", True),
        "scope": meta.get("scope") or {"mode": "full"},
        "checks": checks or {},
    }


def _last_event_details(staged, kind, digest="", require_digest=True):
    events = list(getattr(staged, "events", None) or [])
    for e in reversed(events):
        if not isinstance(e, dict) or e.get("kind") != kind:
            continue
        details = e["details"] if isinstance(e.get("details"), dict) else {}
        if require_digest and digest and str(details.get("artifact_digest") or "") != digest:
            return None, {}
        return e, details
    return None, {}


def _runner_decision_facts(sealed, binding, doc):
    staged = sealed.get("staged")
    manifest = sealed.get("manifest")
    digest = str(
        sealed.get("digest")
        or (staged.blobs[0].get("digest") if getattr(staged, "blobs", None) else "")
    )
    inspection_event, _ = _last_event_details(staged, "inspection", digest)
    offline_event, offline_details = _last_event_details(
        staged, "offline_consumption", digest, require_digest=False
    )
    static_event, static_details = _last_event_details(staged, "static_scan", digest)
    capability_event, capability_details = _last_event_details(
        staged, "capability_analysis", digest
    )
    binding_event, binding_details = _last_event_details(staged, "runtime_binding", digest)
    structural_ok = bool(inspection_event and inspection_event.get("ok"))
    static_ok = bool(
        static_event
        and static_event.get("ok")
        and static_details.get("complete") is True
        and int(static_details.get("inspected") or 0) > 0
        and int(static_details.get("skipped") or 0) == 0
        and int(static_details.get("failed") or 0) == 0
        and static_details.get("environment_digest")
    )
    env_digest = str(static_details.get("environment_digest") or "")
    capability_ok = bool(
        capability_event
        and capability_event.get("ok")
        and capability_details.get("complete") is True
        and capability_details.get("environment_digest") == env_digest
        and env_digest
    )
    offline_digest_ok = bool(
        offline_event
        and offline_event.get("ok")
        and (digest and str(offline_details.get("artifact_digest")) == digest)
    )
    package_findings: list[dict[str, Any]] = []
    for e, details in ((static_event, static_details), (capability_event, capability_details)):
        if e and e.get("ok") and isinstance(details.get("findings"), list):
            package_findings.extend(f for f in details["findings"] if isinstance(f, dict))
    facts = _run_scan_facts(doc, checks={}, action="execute")
    scan_meta = doc.get("meta") or {}
    facts["capabilities"] = sorted(
        set(_capabilities_list(scan_meta.get("capabilities")))
        | {str(c) for c in capability_details.get("capabilities") or []}
    )
    if (doc.get("decision") or {}).get("outcome") == "BLOCK":
        facts["prohibited"] = True
    if package_findings:
        facts["findings"] = list(facts.get("findings") or []) + package_findings
    bound = bool(binding.get("supported") and binding.get("argv") and not binding.get("advisory"))
    runtime_bound = bool(
        bound
        and binding_event
        and binding_event.get("ok")
        and binding_details.get("action") == "execute"
        and binding_details.get("runtime_identity")
        and env_digest
        and binding_details.get("environment_digest") == env_digest
    )
    checks = {
        "inventory": _run_chk(
            bool(getattr(manifest, "entries", None)) and structural_ok,
            "structural reconciliation missing or failed",
        ),
        "identity": _run_chk(
            bool(getattr(manifest, "resolved_revision", None)) and structural_ok,
            "immutable identity or structural reconciliation missing",
        ),
        "entry-point": _run_chk(
            runtime_bound, "runner entry point not bound to a sealed artifact and verified runtime"
        ),
        "runtime-identity": _run_chk(
            runtime_bound, "runtime identity or prepared environment integrity not established"
        ),
        "dependency-closure": _run_chk(
            bool(sealed.get("dependencies_resolved")) and offline_digest_ok,
            "dependency closure or sealed offline binding missing",
        ),
        "static-checks": _run_chk(
            structural_ok and static_ok,
            "structural reconciliation or complete static scan of sealed distribution missing",
        ),
        "constrained-handoff": _run_chk(
            runtime_bound, "constrained handoff not bound to verified runtime/environment"
        ),
        "capabilities": _run_chk(
            capability_ok, "capability analysis incomplete or environment changed"
        ),
    }
    facts["checks"] = checks
    return facts


def _managed_launch_state(digest, action="execute"):
    """Typed managed-launch revocation lookup. Operational failures never fail open."""
    try:
        inv = LocalInventory()
    except Exception as ex:
        return {
            "state": "UNAVAILABLE",
            "hold": True,
            "reason": f"managed inventory unavailable: {type(ex).__name__}: {ex}",
        }
    if not inv.db_path.is_file():
        return {"state": "NOT_MANAGED", "hold": False, "reason": ""}
    try:
        records = inv.artifacts_for_digest(digest)
    except Exception as ex:
        code = getattr(ex, "code", "")
        state = (
            "INVALID" if code in ("schema_error", "migration_failed", "corrupt") else "UNAVAILABLE"
        )
        return {
            "state": state,
            "hold": True,
            "reason": f"managed revocation state cannot be established ({type(ex).__name__}: {ex})",
        }
    if not records:
        return {"state": "NOT_MANAGED", "hold": False, "reason": ""}
    for rec in records:
        current = str(rec.get("current_action") or "UNKNOWN").upper()
        if current != "ALLOW":
            return {
                "state": "REVOKED",
                "hold": True,
                "reason": f"managed launch held by inventory action {current} for {digest}",
            }
    for rec in records:
        requested = str(rec.get("requested_action") or "")
        if requested and requested != action:
            return {
                "state": "INVALID",
                "hold": True,
                "reason": f"inventory approval covers {requested}, not {action}",
            }
    return {"state": "CURRENTLY_APPROVED", "hold": False, "reason": ""}


def _managed_launch_revocation(digest, action="execute"):
    """Return a hold reason when managed launch state is revoked, invalid or unavailable."""
    state = _managed_launch_state(digest, action)
    return str(state.get("reason") or "") if state.get("hold") else ""


def _minimal_runner_env(binding_env, workdir):
    """Explicit minimal environment for bound package execution; never inherit host secrets."""
    env = {
        "PATH": os.environ.get("PATH") or "/usr/local/bin:/usr/bin:/bin",
        "LANG": "C",
        "LC_ALL": "C",
        "HOME": str(workdir),
        "TMPDIR": str(workdir),
        "XDG_CACHE_HOME": str(Path(workdir) / ".cache"),
        "XDG_CONFIG_HOME": str(Path(workdir) / ".config"),
        "NO_COLOR": "1",
        "PYTHONNOUSERSITE": "1",
        "PYTHONDONTWRITEBYTECODE": "1",
    }
    for k, v in (binding_env or {}).items():
        key = str(k)
        if key.upper() in ("BEAGLE_RECEIPT_PRIVATE_KEY", "BEAGLE_AGENT_AUTH_TOKEN"):
            continue
        env[key] = str(v)
    return env


def _emit_run_result(a, payload):
    if getattr(a, "json", None):
        try:
            Path(a.json).write_text(json.dumps(payload, indent=2, sort_keys=True), encoding="utf-8")
        except OSError:
            pass
    if getattr(a, "consumer", False):
        sys.stdout.write(json.dumps(payload, sort_keys=True) + "\n")
    elif payload.get("reason"):
        print(f"run: {payload['reason']}", file=sys.stderr)


def _same_scan_target(a, b):
    a, b = str(a), str(b)
    if a == b:
        return True
    if os.path.exists(a) and os.path.exists(b):
        return os.path.realpath(a) == os.path.realpath(b)
    return False


def _skills_run_refusal(
    a,
    argv,
    requested_action,
    reason,
    codes,
    policy_digest,
    *,
    verdict=None,
    target=None,
    source=None,
    decision=None,
    dry_run_ok=True,
):
    dry_run = bool(getattr(a, "dry_run", False))
    payload: dict[str, Any] = {
        "schema": "run-result",
        "schema_version": 1,
        "status": "dry_run" if dry_run and dry_run_ok else "refused",
        "dry_run": dry_run,
        "executed": False,
        "would_execute": False,
        "action": requested_action,
        "argv": argv,
        "reason": reason,
        "reason_codes": list(codes),
        "policy_digest": policy_digest,
    }
    if verdict is not None:
        payload["verdict"] = verdict
    if target is not None:
        payload["target"] = target
    if source is not None:
        payload["source"] = source
    if decision is not None:
        payload["decision"] = decision
    _emit_run_result(a, payload)
    if getattr(a, "consumer", False):
        return OUTCOME_EXIT["INSUFFICIENT"]
    return 0 if dry_run and dry_run_ok else 1


def _finish_skills_install_run(a, argv, doc, repo, skills_call, run_policy_ctx, requested_action):
    """Gate a skills CLI install on the skill source; run never executes it."""
    verdict = doc.get("verdict")
    meta_doc = doc.get("meta") if isinstance(doc.get("meta"), dict) else {}
    subject = str(meta_doc.get("artifact_digest") or meta_doc.get("resolved_revision") or "")
    if not subject:
        subject = (
            "sha256:"
            + hashlib.sha256(json.dumps([repo, argv], sort_keys=True).encode()).hexdigest()
        )
    consumer = bool(getattr(a, "consumer", False))
    policy_digest = getattr(run_policy_ctx, "digest", "")
    if requested_action != "execute":
        payload = {
            "schema": "run-result",
            "schema_version": 1,
            "status": "refused",
            "executed": False,
            "would_execute": False,
            "action": requested_action,
            "argv": argv,
            "reason": f"skills install operation is execute, not {requested_action}",
            "reason_codes": ["ACTION_MISMATCH"],
            "policy_digest": policy_digest,
        }
        _emit_run_result(a, payload)
        return OUTCOME_EXIT.get("INSUFFICIENT", 3)
    decision = decide(
        requested_action,
        {"digest": subject},
        _run_scan_facts(doc, checks={}, action=requested_action),
        run_policy_ctx,
        None,
    )
    decision_doc = decision.to_dict()
    reason = (
        "skills installs are not executed by run: scanned the skill source; install a "
        "reviewed, pinned copy (GitHub commit or the fetched well-known tree) or inspect it "
        "with repobeagle scan"
    )
    source_text = skills_call.source.original if skills_call.source else ""
    codes = ["SKILLS_HANDOFF_REQUIRED"]
    if verdict != "GREEN":
        codes.append("REVIEW_REQUIRED")
    ev_meta = meta_doc.get("evidence")
    ev = ev_meta if isinstance(ev_meta, dict) else {}
    if ev.get("required") and not ev.get("sufficient"):
        codes.append("EVIDENCE_INSUFFICIENT")
    if consumer and decision.outcome != "ALLOW":
        codes = list(decision.reason_codes) + codes
    dry_run = bool(getattr(a, "dry_run", False))
    payload = {
        "schema": "run-result",
        "schema_version": 1,
        "status": "dry_run" if dry_run else "refused",
        "dry_run": dry_run,
        "executed": False,
        "would_execute": False,
        "action": requested_action,
        "argv": argv,
        "verdict": verdict,
        "target": repo,
        "source": source_text,
        "decision": decision_doc,
        "reason_codes": codes,
        "policy_digest": policy_digest,
        "reason": ("dry-run: " if dry_run else "") + reason,
    }
    if getattr(a, "force", False):
        payload["forced"] = True
        payload["override_refused"] = "skills installs are never executed by run"
    _emit_run_result(a, payload)
    if consumer:
        if decision.outcome != "ALLOW":
            return decision.exit_code()
        return OUTCOME_EXIT["INSUFFICIENT"]
    return 0 if dry_run else 1


def cmd_run(a):
    """Install interceptor: scan the package behind a runner command, then run it (or refuse)."""
    from .acquisition_validation import canonical_model_identity, validate_get_result
    from .runners import (
        argv_digest,
        bind_runner,
        environment_digest,
        execute_bound,
        make_lease,
        parse_runner_invocation,
        runtime_identity_for_argv,
    )

    argv = list(a.command or [])
    if argv[:1] == ["--"]:
        argv = argv[1:]
    if not argv:
        print("run: nothing to run (use: repobeagle run -- npx -y <package>)", file=sys.stderr)
        return 1
    eco = pkg = None
    model_spec = None
    requested_action = getattr(a, "action", None) or "execute"
    try:
        run_policy_ctx = resolve_policy_context(
            consumer=True,
            policy_file=getattr(a, "policy_file", None),
            **_org_policy_kwargs(a),
        )
    except PolicyError as ex:
        payload: dict[str, Any] = {
            "schema": "run-result",
            "schema_version": 1,
            "status": "refused",
            "executed": False,
            "action": requested_action,
            "reason": f"policy invalid: {ex}",
            "reason_codes": ["POLICY_INVALID"],
        }
        _emit_run_result(a, payload)
        return 4
    inv_initial = parse_runner_invocation(argv)
    isolated = getattr(a, "isolated", False)
    if isolated and (
        not getattr(a, "consumer", False)
        or a.force
        or a.repo
        or a.no_docker
        or getattr(a, "fast", False)
        or getattr(a, "ai_demote", False)
        or inv_initial.manager not in ("npx", "uvx", "pipx")
        or not re.fullmatch(r"[0-9]+(?:[.][0-9]+){2}", inv_initial.version or "")
    ):
        print(
            "run: --isolated requires --consumer and an exact npx, uvx or pipx version without overrides",
            file=sys.stderr,
        )
        return 3
    from .skills_cli import parse_skills_cli

    skills_call = parse_skills_cli(argv)
    if skills_call is not None and skills_call.action in ("unsupported", "lockfile"):
        reason = skills_call.reason or "unsupported skills CLI invocation"
        codes = [
            "SKILLS_SOURCE_UNSUPPORTED"
            if skills_call.action == "unsupported"
            else "SKILLS_LOCKFILE_UNSUPPORTED"
        ]
        if getattr(a, "consumer", False):
            print(f"run: {reason}", file=sys.stderr)
        return _skills_run_refusal(
            a,
            argv,
            requested_action,
            reason,
            codes,
            getattr(run_policy_ctx, "digest", ""),
            dry_run_ok=False,
        )
    skills_install = None
    skills_ref = None
    if skills_call is not None and skills_call.action == "install":
        source = skills_call.source
        assert source is not None
        if a.repo:
            try:
                override = resolve_scan_target(a.repo).value
            except TargetError as ex:
                reason = f"--repo {a.repo!r} cannot be resolved: {ex}"
                if getattr(a, "consumer", False):
                    print(f"run: {reason}", file=sys.stderr)
                return _skills_run_refusal(
                    a,
                    argv,
                    requested_action,
                    reason,
                    ["REPO_OVERRIDE_MISMATCH"],
                    getattr(run_policy_ctx, "digest", ""),
                    dry_run_ok=False,
                )
            if not _same_scan_target(override, source.target):
                reason = (
                    f"--repo {a.repo!r} resolves to {override}, but the skills source "
                    f"{source.original!r} resolves to {source.target}; refusing to scan a "
                    "different target"
                )
                if getattr(a, "consumer", False):
                    print(f"run: {reason}", file=sys.stderr)
                return _skills_run_refusal(
                    a,
                    argv,
                    requested_action,
                    reason,
                    ["REPO_OVERRIDE_MISMATCH"],
                    getattr(run_policy_ctx, "digest", ""),
                    dry_run_ok=False,
                )
        skills_install = skills_call
        eco, pkg = "npm", "skills"
        repo = source.target
        skills_ref = source.ref
        print(f"run: skills source {source.original} -> scanning {repo} ...", file=sys.stderr)
    elif inv_initial.is_model:
        eco = inv_initial.ecosystem
        if eco == "huggingface":
            spec = _hf_download_spec(argv)
            model_spec = spec or ()
            pkg = spec[0] if spec else ""
            repo = a.repo or pkg
        elif eco == "modelscope":
            spec = _modelscope_download_spec(argv)
            model_spec = spec or ()
            pkg = spec[0] if spec else ""
            repo = a.repo or pkg
        else:
            catalog, repo_type, repo_id = _openface_pull_spec(argv)
            pkg = _openface_upstream(repo_type, repo_id)
            try:
                revision = _openface_entry(catalog, repo_type, repo_id)
            except Exception:
                revision = None
            model_spec = (pkg, revision)
            repo = a.repo or pkg
        if not repo:
            print(
                "run: model downloader has no repository; pass --repo or a repo id", file=sys.stderr
            )
            return 1
    elif a.repo and inv_initial.manager is not None and not inv_initial.is_model:
        eco, pkg = parse_run_package(argv)
        repo = a.repo
    elif not a.repo:
        eco, pkg = parse_run_package(argv)
        if not eco:
            print(
                f"run: cannot tell which package {argv[0]!r} runs; pass --repo <owner/repo|url|dir>",
                file=sys.stderr,
            )
            return 1
        if eco in ("huggingface", "modelscope"):
            spec = (_hf_download_spec if eco == "huggingface" else _modelscope_download_spec)(argv)
            model_spec = spec or ()
            repo = pkg
            hub = "Hugging Face" if eco == "huggingface" else "ModelScope"
            print(f"run: {argv[0]} {argv[1]} {repo} -> {hub} repository ...", file=sys.stderr)
        elif eco == "openface":
            catalog, repo_type, repo_id = _openface_pull_spec(argv)
            repo = pkg
            try:
                revision = _openface_entry(catalog, repo_type, repo_id)
                where = (
                    f"OpenFace archive, revision {revision[:12]}"
                    if revision
                    else "not in the OpenFace catalog, HEAD"
                )
            except urllib.error.HTTPError as ex:  # 404: the pull cannot resolve this id
                revision = None
                where = (
                    "not in the OpenFace catalog, HEAD"
                    if ex.code == 404
                    else f"OpenFace catalog lookup failed (HTTP {ex.code}), HEAD"
                )
            except Exception as ex:  # offline, or a mirror that does not answer
                revision = None
                where = f"OpenFace catalog lookup failed ({type(ex).__name__}: {ex}), HEAD"
            model_spec = (repo, revision)
            print(f"run: openface pull {repo_id} -> {repo} ({where}) ...", file=sys.stderr)
        else:
            print(f"run: {argv[0]} {pkg} -> {eco} registry lookup ...", file=sys.stderr)
            try:
                repo = registry_repo(eco, pkg)
            except Exception as ex:
                print(
                    f"run: {eco} registry lookup for {pkg!r} failed: {type(ex).__name__}: {ex}",
                    file=sys.stderr,
                )
                return 1
            if not repo:
                print(
                    f"run: {eco} package {pkg!r} has no repository URL; pass --repo <owner/repo|url|dir>",
                    file=sys.stderr,
                )
                return 1
    else:
        repo = a.repo
    if getattr(a, "action", None) is None:
        requested_action = (
            "download" if eco in ("huggingface", "modelscope", "openface") else "execute"
        )
    flags = ["--json", "", "--no-color", "--no-index"]
    if model_spec and model_spec[1]:
        flags += ["--ref", str(model_spec[1])]
    elif skills_ref:
        flags += ["--ref", str(skills_ref)]
    if skills_install is not None:
        selectors = list(skills_install.selectors or [])
        if skills_install.source and skills_install.source.selector:
            selectors.append(skills_install.source.selector)
        for sel in dict.fromkeys(selectors):
            flags += ["--skill-selector", sel]
    for flag in RUN_PASSTHROUGH:
        if getattr(a, flag, False):
            flags.append("--" + flag.replace("_", "-"))
    if getattr(a, "as_persona", None):
        flags += ["--as", a.as_persona]
    if getattr(a, "max_seconds", None) is not None:
        flags += ["--max-seconds", str(a.max_seconds)]
    if getattr(a, "require_evidence", None):
        flags += ["--require-evidence", a.require_evidence]
    if getattr(a, "attest_repo", None):
        flags += ["--attest-repo", a.attest_repo]
    if getattr(a, "policy_file", None):
        flags += ["--policy-file", a.policy_file]
    if getattr(a, "consumer", False):
        flags += ["--consumer", "--action", requested_action]
    with tempfile.TemporaryDirectory() as td:
        report = Path(td) / "report.json"
        flags[1] = str(report)
        print(f"run: scanning {repo} ({eco or 'explicit target'}) ...", file=sys.stderr)
        try:
            scan = subprocess.run(
                entry_command() + ["scan", repo, *flags],
                capture_output=True,
                text=True,
                timeout=3600,
                env={**os.environ, **_org_policy_env(a)},
            )
        except (subprocess.TimeoutExpired, OSError) as ex:
            if skills_install is not None:
                reason = f"skills source scan failed: {type(ex).__name__}: {ex}"
                return _skills_run_refusal(
                    a,
                    argv,
                    requested_action,
                    reason,
                    ["SKILLS_SOURCE_SCAN_FAILED"],
                    getattr(run_policy_ctx, "digest", ""),
                    target=repo,
                    source=skills_install.source.original if skills_install.source else None,
                    dry_run_ok=False,
                )
            print(f"run: the scan could not run: {type(ex).__name__}: {ex}", file=sys.stderr)
            return 1
        try:
            doc = json.loads(report.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            tail = ((scan.stderr or scan.stdout or "")[-400:]).strip()
            if skills_install is not None:
                reason = "skills source scan failed: " + (tail or "no report")
                return _skills_run_refusal(
                    a,
                    argv,
                    requested_action,
                    reason,
                    ["SKILLS_SOURCE_SCAN_FAILED"],
                    getattr(run_policy_ctx, "digest", ""),
                    target=repo,
                    source=skills_install.source.original if skills_install.source else None,
                    dry_run_ok=False,
                )
            print("run: the scan produced no report; refusing to run", file=sys.stderr)
            print("  " + tail, file=sys.stderr)
            return 1
    _print_run_report(doc, repo)
    verdict = doc.get("verdict")
    ev_meta = (doc.get("meta") or {}).get("evidence")
    ev: dict[str, Any] = ev_meta if isinstance(ev_meta, dict) else {}
    if skills_install is not None:
        return _finish_skills_install_run(
            a, argv, doc, repo, skills_install, run_policy_ctx, requested_action
        )
    if ev.get("required") and not ev.get("sufficient"):
        print(
            f"run: insufficient evidence (strongest {ev.get('strongest')}, required {ev.get('required')}); "
            "refusing to run (pass --force to override)",
            file=sys.stderr,
        )
        if not a.force:
            return 1
    if a.dry_run and not getattr(a, "consumer", False):
        policy_hold = bool(getattr(run_policy_ctx, "hold_reason", ""))
        would = bool(verdict == "GREEN" and not policy_hold)
        payload = {
            "schema": "run-result",
            "schema_version": 1,
            "status": "dry_run",
            "dry_run": True,
            "executed": False,
            "would_execute": would,
            "action": requested_action,
            "argv": argv,
            "verdict": verdict,
            "policy_digest": getattr(run_policy_ctx, "digest", ""),
            "reason_codes": ["POLICY_MISSING"]
            if policy_hold
            else ([] if would else ["REVIEW_REQUIRED"]),
            "reason": "dry-run: would execute"
            if would
            else "dry-run: decision would not allow execution",
        }
        _emit_run_result(a, payload)
        if getattr(a, "consumer", False) and not would:
            return OUTCOME_EXIT["INSUFFICIENT" if policy_hold else "REVIEW"]
        return 0
    if verdict == "RED":
        if not a.force:
            print("run: RED verdict, refusing to run (pass --force to override)", file=sys.stderr)
            return 1
    elif verdict == "YELLOW":
        if not (a.force or a.yes):
            if sys.stdin.isatty():
                answer = input("run: YELLOW verdict; run it anyway? [y/N] ").strip().lower()
                if answer not in ("y", "yes"):
                    print("run: not run", file=sys.stderr)
                    return 1
            else:
                print("run: YELLOW verdict without --yes/--force; refusing to run", file=sys.stderr)
                return 1
    elif verdict != "GREEN":
        if not a.force:
            print(
                f"run: unknown verdict {verdict!r}; refusing to run (pass --force)", file=sys.stderr
            )
            return 1
    if eco in ("huggingface", "modelscope", "openface"):
        if requested_action != "download":
            payload = {
                "schema": "run-result",
                "schema_version": 1,
                "status": "refused",
                "executed": False,
                "would_execute": False,
                "action": requested_action,
                "argv": argv,
                "reason": f"model downloader operation is download, not {requested_action}",
                "reason_codes": ["ACTION_MISMATCH"],
                "policy_digest": getattr(run_policy_ctx, "digest", ""),
            }
            _emit_run_result(a, payload)
            return OUTCOME_EXIT.get("INSUFFICIENT", 3)
        get_argv, err = _model_get_argv(eco, argv, model_spec)
        if not get_argv:
            payload = {
                "schema": "run-result",
                "schema_version": 1,
                "status": "refused",
                "executed": False,
                "would_execute": False,
                "action": "download",
                "argv": argv,
                "reason": f"refusing to execute floating model downloader: {err}",
                "reason_codes": ["BINDING_UNAVAILABLE"],
                "policy_digest": getattr(run_policy_ctx, "digest", ""),
            }
            _emit_run_result(a, payload)
            return OUTCOME_EXIT.get("INSUFFICIENT", 3) if getattr(a, "consumer", False) else 1
        binding = bind_runner(
            argv,
            verified_snapshot={"verified": True, "get_argv": get_argv},
            platform=_run_platform(),
            action="download",
        )
        if not binding.get("allowed") or not binding.get("supported"):
            payload = {
                "schema": "run-result",
                "schema_version": 1,
                "status": "refused",
                "executed": False,
                "would_execute": False,
                "action": "download",
                "argv": argv,
                "reason": f"refusing to execute floating model downloader: {binding.get('reason')}",
                "reason_codes": ["BINDING_UNAVAILABLE"],
                "policy_digest": getattr(run_policy_ctx, "digest", ""),
            }
            _emit_run_result(a, payload)
            return OUTCOME_EXIT.get("INSUFFICIENT", 3) if getattr(a, "consumer", False) else 1
        get_exec_argv = list(binding["argv"]) + _org_policy_flags(a)
        if getattr(a, "policy_file", None):
            get_exec_argv += ["--policy-file", a.policy_file]
        if a.dry_run:
            get_exec_argv.append("--dry-run")
        env = {**os.environ, **_org_policy_env(a)}
        if eco == "openface":
            spec = _openface_pull_spec(argv)
            if spec and spec[0] != "https://openface.co":
                env["BEAGLE_OPENFACE_CATALOG"] = spec[0]
        get_doc: dict[str, Any] = {}
        code = 1
        report_requested = bool(getattr(a, "consumer", False) or getattr(a, "json", None))
        with tempfile.TemporaryDirectory() as get_td:
            get_exec_argv = list(get_exec_argv)
            if report_requested:
                get_json = Path(get_td) / "model-get-result.json"
                get_exec_argv += ["--json", str(get_json)]
            else:
                get_json = None
            print(
                "run: routing model download through verified acquisition: "
                + " ".join(shlex.quote(x) for x in get_exec_argv),
                file=sys.stderr,
            )
            code = subprocess.run(entry_command() + get_exec_argv, env=env).returncode
            if get_json is not None and get_json.exists():
                try:
                    loaded = json.loads(get_json.read_text(encoding="utf-8"))
                    if isinstance(loaded, dict):
                        get_doc = loaded
                except (OSError, ValueError):
                    get_doc = {}
        if report_requested and not get_doc:
            payload = {
                "schema": "run-result",
                "schema_version": 1,
                "status": "failed",
                "executed": False,
                "would_execute": False,
                "action": "download",
                "argv": get_exec_argv,
                "original_argv": argv,
                "exit_code": code,
                "reason": "verified acquisition produced no parseable report; transfer or authorization status is unknown",
                "reason_codes": ["REPORT_UNAVAILABLE"],
                "policy_digest": getattr(run_policy_ctx, "digest", ""),
            }
            _emit_run_result(a, payload)
            return 3 if getattr(a, "consumer", False) else 1
        decision_doc = get_doc["decision"] if isinstance(get_doc.get("decision"), dict) else None
        outcome = str(decision_doc.get("outcome") or "") if decision_doc else ""
        identity_doc = get_doc["identity"] if isinstance(get_doc.get("identity"), dict) else {}
        requested_revision = ""
        if model_spec and len(model_spec) > 1 and model_spec[1]:
            requested_revision = str(model_spec[1])
        for i, tok in enumerate(get_exec_argv[:-1]):
            if tok == "--revision":
                requested_revision = str(get_exec_argv[i + 1])
                break
        selected_paths = [
            get_exec_argv[i + 1] for i, tok in enumerate(get_exec_argv[:-1]) if tok == "--select"
        ]
        expected_identity = canonical_model_identity(model_spec[0] if model_spec else "")
        expected_scheme = {
            "huggingface": "hf",
            "modelscope": "modelscope",
            "openface": "openface",
        }.get(eco, eco)
        validation = validate_get_result(
            get_doc,
            expected_action="download",
            expected_policy=str(getattr(run_policy_ctx, "digest", "") or ""),
            expected_dry_run=bool(a.dry_run),
            expected_identity=expected_identity,
            expected_revision=requested_revision,
            expected_selection=selected_paths,
            expected_ecosystem=eco,
            expected_scheme=expected_scheme,
        )
        report_ok = bool(validation.get("ok"))
        problems = list(validation.get("reasons") or [])
        got_policy = str((decision_doc or {}).get("policy_digest") or "")
        expected_policy = str(getattr(run_policy_ctx, "digest", "") or "")
        raw_decision_reasons = (
            decision_doc.get("reason_codes") if isinstance(decision_doc, Mapping) else None
        )
        decision_reasons = (
            [str(x) for x in raw_decision_reasons] if isinstance(raw_decision_reasons, list) else []
        )
        authorized = bool(
            report_ok and validation.get("authorization_eligible") and outcome == "ALLOW"
        )
        if report_requested and not report_ok:
            payload = {
                "schema": "run-result",
                "schema_version": 1,
                "status": "refused",
                "executed": False,
                "would_execute": False,
                "action": "download",
                "argv": get_exec_argv,
                "original_argv": argv,
                "decision": decision_doc,
                "exit_code": code,
                "reason": "acquisition report failed validation; refusing to treat subprocess completion as authorization",
                "reason_codes": list(decision_reasons) + problems,
                "policy_digest": got_policy or expected_policy,
            }
            _emit_run_result(a, payload)
            return 3 if getattr(a, "consumer", False) else 1
        if getattr(a, "consumer", False):
            if a.dry_run:
                would = authorized and code == 0
                payload = {
                    "schema": "run-result",
                    "schema_version": 1,
                    "status": "dry_run",
                    "dry_run": True,
                    "executed": False,
                    "would_execute": would,
                    "action": "download",
                    "argv": get_exec_argv,
                    "original_argv": argv,
                    "decision": decision_doc,
                    "reason_codes": list(decision_reasons),
                    "policy_digest": got_policy or expected_policy,
                    "reason": "dry-run: would route to verified acquisition"
                    if would
                    else "dry-run: acquisition decision would not allow",
                }
                _emit_run_result(a, payload)
                if code != 0:
                    return code
                return 0 if would else 3
            executed = bool(authorized and code == 0)
            payload = {
                "schema": "run-result",
                "schema_version": 1,
                "status": "executed" if executed else ("refused" if code == 0 else "failed"),
                "executed": executed,
                "would_execute": authorized,
                "action": "download",
                "argv": get_exec_argv,
                "original_argv": argv,
                "identity": identity_doc,
                "origin": identity_doc.get("origin") or get_doc.get("origin"),
                "resolved_revision": identity_doc.get("resolved_revision")
                or get_doc.get("resolved_revision"),
                "manifest_digest": identity_doc.get("manifest_digest")
                or get_doc.get("manifest_digest"),
                "digest": identity_doc.get("subject_digest")
                or get_doc.get("digest")
                or (decision_doc or {}).get("subject_digest"),
                "decision": decision_doc,
                "exit_code": code,
                "reason_codes": list(decision_reasons),
                "policy_digest": got_policy or expected_policy,
                "reason": ""
                if executed
                else (
                    "acquisition did not establish an enforced download ALLOW decision"
                    if code == 0
                    else "verified acquisition failed or refused the download"
                ),
            }
            _emit_run_result(a, payload)
        if code != 0:
            return code
        if not report_requested:
            return 0
        return 0 if authorized else 1
    if eco in ("npm", "pypi", "crates"):
        if requested_action != "execute":
            payload = {
                "schema": "run-result",
                "schema_version": 1,
                "status": "refused",
                "executed": False,
                "would_execute": False,
                "action": requested_action,
                "argv": argv,
                "reason": f"package runner operation is execute, not {requested_action}",
                "reason_codes": ["ACTION_MISMATCH"],
                "policy_digest": getattr(run_policy_ctx, "digest", ""),
            }
            _emit_run_result(a, payload)
            return OUTCOME_EXIT.get("INSUFFICIENT", 3)
        if a.dry_run:
            meta_doc = doc["meta"] if isinstance(doc.get("meta"), dict) else {}
            subject = (
                ((meta_doc.get("safety") or {}).get("identity") or {}).get("subject_digest")
                if isinstance(meta_doc.get("safety"), dict)
                else None
            )
            if not subject:
                subject = (
                    "sha256:"
                    + hashlib.sha256(
                        json.dumps([eco, pkg, argv], sort_keys=True).encode()
                    ).hexdigest()
                )
            decision = decide(
                "execute",
                {"digest": subject},
                _run_scan_facts(doc, checks={}, action="execute"),
                run_policy_ctx,
                None,
            )
            payload = {
                "schema": "run-result",
                "schema_version": 1,
                "status": "dry_run",
                "dry_run": True,
                "executed": False,
                "would_execute": False,
                "action": "execute",
                "argv": argv,
                "digest": subject,
                "decision": decision.to_dict(),
                "reason_codes": list(decision.reason_codes) + ["EVIDENCE_UNAVAILABLE_DRY_RUN"],
                "policy_digest": decision.policy_digest,
                "reason": "dry-run cannot seal package bytes or bind runtime without transfer; execute decision is insufficient",
            }
            _emit_run_result(a, payload)
            return decision.exit_code() if getattr(a, "consumer", False) else 0
        with tempfile.TemporaryDirectory() as seal_td:
            store = Store()
            sealed, err = _seal_runner_package(eco, argv, store, seal_td, policy_ctx=run_policy_ctx)
            if sealed is None:
                _emit_run_result(
                    a,
                    {
                        "schema": "run-result",
                        "schema_version": 1,
                        "status": "refused",
                        "executed": False,
                        "would_execute": False,
                        "action": "execute",
                        "reason_codes": ["SEALING_FAILED"],
                        "reason": f"refusing to execute floating {eco} runner: {err}",
                    },
                )
                return 3 if getattr(a, "consumer", False) else 1
            digest = sealed.get("digest") or ""
            pre_binding = bind_runner(
                argv,
                offline_set=sealed.get("offline_set"),
                private_env=sealed.get("private_env"),
                vendor=sealed.get("vendor"),
                lockfile_text=sealed.get("lockfile_text"),
                resolution=sealed.get("resolution"),
                platform=_run_platform(),
                action="execute",
            )
            _, env_details = _last_event_details(sealed.get("staged"), "static_scan", digest)
            env_digest = str(env_details.get("environment_digest") or "")
            from . import isolated_run

            snapshot = None
            isolation = {}
            reason = "isolated execution requires --consumer --isolated and a supported package"
            if (
                isolated
                and (doc.get("meta") or {}).get("mode") != "docker (--network none, read-only)"
            ):
                reason = "isolated execution requires the Docker scanner"
            elif isolated and (
                (doc.get("meta") or {}).get("complete") is not True
                or (doc.get("decision") or {}).get("policy_digest") != run_policy_ctx.digest
                or (doc.get("decision") or {}).get("action") != "execute"
                or ((doc.get("meta") or {}).get("safety") or {}).get("enforcement") != "enforced"
            ):
                reason = "incomplete scan or consumer policy mismatch"
            elif isolated:
                try:
                    isolation = detect_isolation_runtime()
                    snapshot = isolated_run.prepare(eco, sealed, pre_binding, isolation, env_digest)
                except (KeyError, ValueError, OSError, TypeError, IndexError) as exc:
                    reason = str(exc)
            _record_runner_binding(
                sealed.get("staged"), pre_binding, digest, "execute", env_digest, snapshot
            )
            facts = _runner_decision_facts(sealed, pre_binding, doc)
            if snapshot is None:
                facts["checks"]["constrained-handoff"] = _run_chk(False, reason)
            decision = decide(
                "execute",
                {"digest": digest},
                facts,
                run_policy_ctx,
                None,
            )
            decision_doc = decision.to_dict()
            policy_digest = decision.policy_digest
            if decision.outcome != "ALLOW":
                payload = {
                    "schema": "run-result",
                    "schema_version": 1,
                    "status": "refused",
                    "executed": False,
                    "would_execute": False,
                    "action": "execute",
                    "argv": argv,
                    "digest": digest,
                    "decision": decision_doc,
                    "offered_files": pre_binding.get("offered_files") or [],
                    "reason": f"refusing to execute floating runner: execute decision {decision.outcome}",
                    "handoff_gap": reason if snapshot is None else None,
                    "reason_codes": list(decision.reason_codes),
                    "policy_digest": policy_digest,
                    "forced": bool(a.force),
                }
                if getattr(a, "consumer", False) and a.force:
                    payload["override_refused"] = "--force cannot override a consumer decision"
                _emit_run_result(a, payload)
                for f in payload["offered_files"]:
                    if not getattr(a, "consumer", False):
                        print(
                            f"run: verified file available: {f.get('name')}@{f.get('version')} {f.get('digest')} {f.get('path')}",
                            file=sys.stderr,
                        )
                return decision.exit_code() if getattr(a, "consumer", False) else 1
            payload = {
                "schema": "run-result",
                "schema_version": 1,
                "action": "execute",
                "digest": digest,
                "decision": decision_doc,
                "policy_digest": policy_digest,
                "argv": argv,
                "executed": False,
                "status": "refused",
            }
            if snapshot is None or not isolated:
                refused = {
                    **payload,
                    "reason": reason,
                    "reason_codes": ["ISOLATION_UNAVAILABLE"],
                    "isolation": isolation,
                }
                refused["qualification"] = qualify_observation(refused)
                _emit_run_result(a, refused)
                return 3
            try:
                result = isolated_run.launch(snapshot, decision, _managed_launch_revocation)
            except (OSError, ValueError, subprocess.SubprocessError) as exc:
                unconfirmed = {
                    **payload,
                    "status": "unconfirmed",
                    "executed": None,
                    "reason": f"isolated execution unconfirmed ({type(exc).__name__})",
                    "reason_codes": ["HANDOFF_UNCONFIRMED"],
                    "isolation": isolation,
                }
                unconfirmed["qualification"] = qualify_observation(unconfirmed)
                _emit_run_result(a, unconfirmed)
                return 3
            completed = {
                **payload,
                **result,
                "status": "completed",
                "executed": True,
                "isolation": isolation,
                "states": {
                    "runtime_started": True,
                    "instrumentation_ready": True,
                    "target_executed": True,
                    "observation_complete": True,
                    "cleanup_verified": bool(result.get("cleanup_verified", False)),
                },
            }
            completed["qualification"] = qualify_observation(completed)
            _emit_run_result(a, completed)
            return result["exit_code"]
    if getattr(a, "consumer", False):
        meta_doc = doc["meta"] if isinstance(doc.get("meta"), dict) else {}
        subject = (
            ((meta_doc.get("safety") or {}).get("identity") or {}).get("subject_digest")
            if isinstance(meta_doc.get("safety"), dict)
            else None
        )
        if not subject:
            subject = (
                "sha256:"
                + hashlib.sha256(json.dumps([argv, a.repo], sort_keys=True).encode()).hexdigest()
            )
        if requested_action != "execute":
            payload = {
                "schema": "run-result",
                "schema_version": 1,
                "status": "refused",
                "executed": False,
                "would_execute": False,
                "action": requested_action,
                "argv": argv,
                "reason": f"arbitrary command execution requires an execute authorization, not {requested_action}",
                "reason_codes": ["ACTION_MISMATCH"],
                "policy_digest": getattr(run_policy_ctx, "digest", ""),
                "forced": bool(a.force),
            }
            if a.force:
                payload["override_refused"] = "--force cannot override a consumer decision"
            _emit_run_result(a, payload)
            return OUTCOME_EXIT.get("INSUFFICIENT", 3)
        arbitrary_decision = decide(
            "execute",
            {"digest": subject},
            _run_scan_facts(doc, checks={}, action="execute"),
            run_policy_ctx,
            None,
        )
        decision_doc = arbitrary_decision.to_dict()
        binding = bind_runner(
            argv,
            repo_override=a.repo,
            platform=None,
            action="execute",
            decision=decision_doc,
        )
        binding_ok = bool(
            binding.get("allowed")
            and binding.get("supported")
            and not binding.get("advisory")
            and binding.get("argv")
        )
        if not binding_ok:
            payload = {
                "schema": "run-result",
                "schema_version": 1,
                "status": "dry_run" if a.dry_run else "refused",
                "dry_run": bool(a.dry_run),
                "executed": False,
                "would_execute": False,
                "action": "execute",
                "argv": argv,
                "decision": decision_doc,
                "reason": f"arbitrary command has no supported non-advisory binding: {binding.get('reason') or 'advisory only'}",
                "reason_codes": list(arbitrary_decision.reason_codes) + ["BINDING_UNAVAILABLE"],
                "policy_digest": arbitrary_decision.policy_digest,
                "forced": bool(a.force),
            }
            if a.force:
                payload["override_refused"] = "--force cannot override a consumer decision"
            _emit_run_result(a, payload)
            return OUTCOME_EXIT.get(
                arbitrary_decision.outcome
                if arbitrary_decision.outcome != "ALLOW"
                else "INSUFFICIENT",
                3,
            )
        if arbitrary_decision.outcome != "ALLOW":
            payload = {
                "schema": "run-result",
                "schema_version": 1,
                "status": "dry_run" if a.dry_run else "refused",
                "dry_run": bool(a.dry_run),
                "executed": False,
                "would_execute": False,
                "action": "execute",
                "argv": argv,
                "decision": decision_doc,
                "reason": f"decision {arbitrary_decision.outcome} does not allow execution",
                "reason_codes": list(arbitrary_decision.reason_codes),
                "policy_digest": arbitrary_decision.policy_digest,
                "forced": bool(a.force),
            }
            if a.force:
                payload["override_refused"] = "--force cannot override a consumer decision"
            _emit_run_result(a, payload)
            return OUTCOME_EXIT.get(arbitrary_decision.outcome, 3)
        if a.dry_run:
            payload = {
                "schema": "run-result",
                "schema_version": 1,
                "status": "dry_run",
                "dry_run": True,
                "executed": False,
                "would_execute": True,
                "action": "execute",
                "argv": binding.get("argv") or argv,
                "decision": decision_doc,
                "reason_codes": [],
                "policy_digest": arbitrary_decision.policy_digest,
                "forced": False,
            }
            _emit_run_result(a, payload)
            return 0
        arb_argv = list(binding.get("argv") or argv)
        arb_env = _minimal_runner_env(binding.get("env"), ".")
        binding["env"] = arb_env
        arb_argv_digest = argv_digest(arb_argv)
        arb_env_digest = environment_digest(arb_env)
        arb_runtime_identity = runtime_identity_for_argv(arb_argv, arb_env)
        lease = make_lease(
            digest=subject,
            action="execute",
            policy_digest=arbitrary_decision.policy_digest,
            argv_digest=arb_argv_digest,
            environment_digest=arb_env_digest,
            runtime_identity=arb_runtime_identity,
            decision_outcome=arbitrary_decision.outcome,
            extra={"forced": False},
        )
        binding["environment_digest"] = arb_env_digest
        binding["runtime_identity"] = arb_runtime_identity
        binding["argv_digest"] = arb_argv_digest

        def _launch(cmd, env=None):
            return subprocess.run(cmd, env=dict(env or {}), cwd=".").returncode

        result = execute_bound(
            binding,
            lease=lease,
            digest=subject,
            action="execute",
            policy_digest=arbitrary_decision.policy_digest,
            launcher=_launch,
        )
        if not result.get("ran"):
            payload = {
                "schema": "run-result",
                "schema_version": 1,
                "status": "refused",
                "executed": False,
                "would_execute": False,
                "action": "execute",
                "argv": argv,
                "decision": decision_doc,
                "reason": f"refused execution: {result.get('reason')}",
                "reason_codes": ["BINDING_UNAVAILABLE"],
                "policy_digest": arbitrary_decision.policy_digest,
            }
            _emit_run_result(a, payload)
            return 3
        payload = {
            "schema": "run-result",
            "schema_version": 1,
            "status": "executed",
            "executed": True,
            "would_execute": True,
            "action": "execute",
            "argv": binding.get("argv") or argv,
            "decision": decision_doc,
            "exit_code": result.get("exit_code"),
            "lease_id": lease.get("lease_id"),
            "policy_digest": arbitrary_decision.policy_digest,
        }
        _emit_run_result(a, payload)
        return int(result["exit_code"] if result.get("exit_code") is not None else 1)
    binding = bind_runner(
        argv,
        repo_override=a.repo,
        platform=None,
        action="execute",
        decision={"outcome": "ALLOW", "action": "execute"},
    )
    if not binding.get("allowed"):
        print(f"run: refusing to run: {binding.get('reason')}", file=sys.stderr)
        return 1
    if binding.get("advisory"):
        print(f"run: advisory: {binding.get('reason')}", file=sys.stderr)
    print("run: executing " + " ".join(shlex.quote(x) for x in argv), file=sys.stderr)
    return subprocess.run(argv).returncode


# --- Batch full scans: one process per target, bounded concurrency, deterministic reports --------
def cmd_batch(a):
    """Full-scan every target in a listing, one report each, in parallel. Same code path as `scan`."""
    try:
        targets = load_gate_entries(a.targets)
    except ValueError as ex:
        print(f"batch: {ex}", file=sys.stderr)
        return 1
    if not targets:
        print(
            "batch: no targets in the list (one git URL, owner/repo or local dir per line; # comments)",
            file=sys.stderr,
        )
        return 1
    if not (1 <= int(a.jobs) <= 16):
        print("batch: --jobs must be between 1 and 16", file=sys.stderr)
        return 1
    outdir = Path(a.json or "repobeagle-batch")
    try:
        outdir.mkdir(parents=True, exist_ok=True)
    except OSError as ex:
        print(f"batch: cannot create {outdir}: {ex}", file=sys.stderr)
        return 1
    flags: list[str] = ["--jobs", "1"]  # parallelise targets, not scanners inside each target
    for flag in (
        "strict",
        "relaxed",
        "no_docker",
        "no_osv",
        "offline_vulnerabilities",
        "no_trust",
        "no_redact",
        "privacy_only",
        "no_privacy",
        "no_cache",
        "fast",
        "ai_demote",
        "attest",
    ):
        if getattr(a, flag, False):
            flags.append("--" + flag.replace("_", "-"))
    for opt in ("min_severity", "max_seconds", "release_assets", "require_evidence", "attest_repo"):
        value = getattr(a, opt, None)
        if value is not None:
            flags += ["--" + opt.replace("_", "-"), str(value)]
    if getattr(a, "as_persona", None):
        flags += ["--as", a.as_persona]
    consumer_mode = bool(getattr(a, "consumer", False) or getattr(a, "org_require_policy", False))
    batch_action = getattr(a, "action", None) or "execute"
    if consumer_mode:
        flags += ["--consumer", "--action", batch_action]
    cli = entry_command()

    def run_one(index, target):
        safe = re.sub(r"[^A-Za-z0-9_.-]+", "_", target).strip("_")[:60] or f"target{index}"
        out = outdir / f"{index:03d}-{safe}.json"
        argv = cli + ["scan", target, "--json", str(out), "--no-color"] + flags
        t0 = time.time()
        try:
            r = subprocess.run(
                argv,
                capture_output=True,
                text=True,
                timeout=3600,
                env={**os.environ, **_org_policy_env(a)},
            )
            tail = ((r.stderr or "") + (r.stdout or ""))[-400:]
        except subprocess.TimeoutExpired:
            r, tail = None, "scan timed out after 3600 s"
        entry: dict[str, Any] = {
            "target": target,
            "seconds": round(time.time() - t0, 1),
            "json": str(out) if out.exists() else None,
            "exit_code": r.returncode if r else None,
        }
        try:
            d = json.loads(out.read_text())
            meta = d["meta"] if isinstance(d.get("meta"), dict) else {}
            dec = d["decision"] if isinstance(d.get("decision"), dict) else None
            if dec is None and isinstance(meta.get("safety"), dict):
                safety = meta["safety"]
                dec = (safety.get("decisions") or {}).get(safety.get("requested_action"))
            entry.update(
                {
                    "verdict": d.get("verdict"),
                    "counts": d.get("counts"),
                    "evidence": meta.get("evidence"),
                    "complete": meta.get("complete"),
                    "decision": dec if isinstance(dec, dict) else None,
                    "policy": meta.get("policy"),
                }
            )
        except (OSError, ValueError):
            entry.update(
                {"verdict": "unknown", "counts": {}, "error": tail.strip() or "no report written"}
            )
        return entry

    t0 = time.time()
    from .scheduler import Scheduler, Task

    sched = Scheduler(jobs=min(int(a.jobs), 16), max_per_origin=4)
    tasks = [
        Task(fn=run_one, args=(i, target), tool="scan", item=target, kind="network", origin="batch")
        for i, target in enumerate(targets)
    ]
    done = sched.run(tasks)
    entries = []
    for task, target in zip(done, targets, strict=True):
        if task.status == "ok" and isinstance(task.result, dict):
            entries.append(task.result)
        else:
            entries.append(
                {
                    "target": target,
                    "seconds": 0.0,
                    "json": None,
                    "exit_code": None,
                    "verdict": "unknown",
                    "counts": {},
                    "error": f"{type(task.error).__name__}: {task.error}"
                    if task.error
                    else task.status,
                }
            )
    counts = {
        v: sum(1 for e in entries if e.get("verdict") == v)
        for v in ("GREEN", "YELLOW", "RED", "unknown")
    }
    worst = (
        "RED"
        if counts["RED"]
        else "YELLOW"
        if counts["YELLOW"]
        else "GREEN"
        if counts["GREEN"]
        else "unknown"
    )
    decision_outcomes = [
        str((e.get("decision") or {}).get("outcome") or "INSUFFICIENT")
        if isinstance(e.get("decision"), dict)
        else "INSUFFICIENT"
        for e in entries
    ]
    if consumer_mode:
        if any(o == "BLOCK" for o in decision_outcomes):
            worst_decision = "BLOCK"
        elif any(o == "INSUFFICIENT" for o in decision_outcomes):
            worst_decision = "INSUFFICIENT"
        elif any(o == "REVIEW" for o in decision_outcomes):
            worst_decision = "REVIEW"
        elif decision_outcomes and all(o == "ALLOW" for o in decision_outcomes):
            worst_decision = "ALLOW"
        else:
            worst_decision = "INSUFFICIENT"
    else:
        worst_decision = None
    decision_counts = {
        o: sum(1 for x in decision_outcomes if x == o)
        for o in ("ALLOW", "REVIEW", "INSUFFICIENT", "BLOCK")
    }
    summary = {
        "version": VERSION,
        "kind": "batch",
        "verdict": worst,
        "decision": worst_decision,
        "decision_counts": decision_counts if consumer_mode else None,
        "counts": counts,
        "entries": entries,
        "meta": {
            "targets": len(targets),
            "jobs": int(a.jobs),
            "seconds": round(time.time() - t0, 1),
            "reports": str(outdir),
            "consumer": consumer_mode,
            "action": batch_action if consumer_mode else None,
            "scheduler": {
                k: v
                for k, v in sched.stats_snapshot().items()
                if k
                in (
                    "tasks",
                    "executed",
                    "coalesced",
                    "retries",
                    "cancelled",
                    "errors",
                    "worker_peak",
                    "initial_limit",
                    "memory_reductions",
                )
            },
        },
    }
    (outdir / "batch.json").write_text(json.dumps(summary, indent=2))
    C = (
        (lambda code, s: f"\033[{code}m{s}\033[0m")
        if (color_enabled() and not a.no_color)
        else (lambda code, s: s)
    )
    for e in entries:
        extra = "" if e.get("verdict") != "unknown" else "  " + str(e.get("error", ""))[:120]
        print(f"  {e.get('verdict')!s:<7} {e['target']}  ({e.get('seconds')}s){extra}")
    print(
        f"\n{len(targets)} target(s): "
        + ", ".join(f"{n} {v}" for v, n in counts.items() if n)
        + f" (jobs {a.jobs}, reports in {outdir}/, summary {outdir}/batch.json)"
    )
    if any(e.get("verdict") == "unknown" for e in entries):
        print(
            C("33", "  unknown: a target did not produce a report; see batch.json"), file=sys.stderr
        )
    if consumer_mode:
        for e in entries:
            dec = e["decision"] if isinstance(e.get("decision"), dict) else {}
            outcome = dec.get("outcome") or "INSUFFICIENT"
            print(
                f"  decision {outcome:<12} {e['target']}"
                + (
                    f"  missing: {', '.join(dec.get('missing_checks') or [])}"
                    if dec.get("missing_checks")
                    else ""
                )
            )
        print(f"\nRequested action {batch_action}: {worst_decision}")
        return OUTCOME_EXIT.get(worst_decision or "INSUFFICIENT", 3)
    return {"GREEN": 0, "YELLOW": 1, "RED": 2}.get(worst, 1)


# --- Registry/marketplace gate: batch metadata verdicts for a directory listing ------------
GATE_MAX_ENTRIES = 5000


def load_gate_entries(path):
    """[target] from a directory listing: one target per line (# comments) or JSON strings/{"target": ...}."""
    try:
        text = Path(path).read_text(encoding="utf-8")
    except OSError as ex:
        raise ValueError(f"cannot read entries: {ex}")
    items: list[str] = []
    if text.lstrip().startswith(("[", "{")):
        try:
            doc = json.loads(text)
        except json.JSONDecodeError as ex:
            raise ValueError(f"{path} is not valid JSON: {ex}")
        raw = doc.get("entries") if isinstance(doc, dict) else doc
        if not isinstance(raw, list):
            raise ValueError('JSON entries must be a list or {"entries": [...]}')
        for item in raw:
            if isinstance(item, str):
                items.append(item)
            elif isinstance(item, dict) and item.get("target"):
                items.append(str(item["target"]))
            else:
                raise ValueError(f"JSON entry is neither a string nor {{'target': ...}}: {item!r}")
    else:
        for line in text.splitlines():
            line = line.split("#", 1)[0].strip()
            if line:
                items.append(line)
    seen: set[str] = set()
    out: list[str] = []
    for target in items:
        if target not in seen:
            seen.add(target)
            out.append(target)
    if len(out) > GATE_MAX_ENTRIES:
        raise ValueError(f"{len(out)} entries; the gate accepts at most {GATE_MAX_ENTRIES}")
    return out


def gate_entry(target, profile, token, use_cache=True, persona="", policy_ctx=None):
    """One per-entry verdict for the gate: unfetchable entries are `unknown`, never GREEN."""
    try:
        d, notes, source = head_report(
            target,
            profile,
            token,
            use_cache=use_cache,
            persona=persona,
            consumer=policy_ctx is not None,
            policy_ctx=policy_ctx,
        )
    except HeadError as ex:
        return {
            "target": target,
            "verdict": "unknown",
            "why": str(ex),
            "counts": {},
            "findings": [],
            "source": "unfetchable",
            "notes": [str(ex)],
            "seconds": 0.0,
        }
    meta = d.get("meta") or {}
    out = {
        "target": target,
        "verdict": d.get("verdict"),
        "why": d.get("why"),
        "counts": d.get("counts"),
        "findings": d.get("findings") or [],
        "source": source,
        "notes": list(notes),
        "seconds": meta.get("seconds"),
        "suppressed": meta.get("suppressed"),
        "scope": meta.get("scope"),
    }
    if isinstance(d.get("decision"), dict):
        out["decision"] = d["decision"]
    if policy_ctx is not None:
        out["contract"] = {
            "policy_digest": policy_ctx.digest,
            "organization": policy_ctx.organization,
            "hold": bool(policy_ctx.hold_reason),
        }
    return out


def _gate_one(entry, profile, token, use_cache, persona="", policy_ctx=None):
    try:
        return gate_entry(entry, profile, token, use_cache, persona, policy_ctx=policy_ctx)
    except Exception as ex:  # a broken scanner must not take the whole directory down
        return {
            "target": entry,
            "verdict": "unknown",
            "why": f"{type(ex).__name__}: {ex}",
            "counts": {},
            "findings": [],
            "source": "unfetchable",
            "notes": [str(ex)],
            "seconds": 0.0,
        }


def gate_report(
    entries,
    profile="balanced",
    token="",
    baseline=None,
    jobs=1,
    use_cache=True,
    persona="",
    policy_ctx=None,
):
    """Batch verdicts for a listing; `new_red` is RED now and not RED in the baseline (all RED without one)."""
    baseline_verdicts: dict[str, str] = {}
    if baseline:
        try:
            b = json.loads(Path(baseline).read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as ex:
            raise ValueError(f"cannot read baseline {baseline}: {ex}")
        raw = b.get("entries") if isinstance(b, dict) else None
        if not isinstance(raw, list):
            raise ValueError(f"{baseline}: not a gate report (no 'entries' list)")
        for e in raw:
            if isinstance(e, dict) and e.get("target"):
                baseline_verdicts[str(e["target"])] = str(e.get("verdict") or "unknown")
    t0 = time.time()
    if jobs and jobs > 1:
        from concurrent.futures import ThreadPoolExecutor

        with ThreadPoolExecutor(max_workers=min(jobs, 16)) as pool:
            rows = list(
                pool.map(
                    lambda t: _gate_one(t, profile, token, use_cache, persona, policy_ctx), entries
                )
            )
    else:
        rows = [_gate_one(e, profile, token, use_cache, persona, policy_ctx) for e in entries]
    counts = {
        v: sum(1 for r in rows if r["verdict"] == v) for v in ("GREEN", "YELLOW", "RED", "unknown")
    }
    worst = (
        "RED"
        if counts["RED"]
        else "YELLOW"
        if counts["YELLOW"]
        else "GREEN"
        if counts["GREEN"]
        else "unknown"
    )
    from .rules.privacy import RULESET
    from .rules.version import RULESET_VERSION

    new_red = [
        r["target"]
        for r in rows
        if r["verdict"] == "RED" and baseline_verdicts.get(r["target"]) != "RED"
    ]
    return {
        "version": VERSION,
        "kind": "gate",
        "verdict": worst,
        "counts": counts,
        "entries": rows,
        "new_red": new_red,
        "unknown": [r["target"] for r in rows if r["verdict"] == "unknown"],
        "meta": {
            "entries": len(entries),
            "profile": profile,
            "policy_digest": policy_ctx.digest if policy_ctx is not None else "",
            "organization": policy_ctx.organization if policy_ctx is not None else "",
            "ruleset": RULESET,
            "ruleset_version": RULESET_VERSION,
            "seconds": round(time.time() - t0, 1),
            "jobs": jobs or 1,
            "cache": "on" if use_cache else "off",
            "baseline": baseline,
        },
    }


def gate_markdown(d):
    """Markdown table for a directory CI job summary: one row per listing."""
    lines = ["| Entry | Verdict | Findings | Why |", "|---|---|---|---|"]
    for r in d["entries"]:
        rules = (
            ", ".join(
                sorted({str(f.get("rule")) for f in r.get("findings") or [] if f.get("rule")})[:4]
            )
            or "—"
        )
        why = str(r.get("why") or "").replace("|", "\\|")[:180]
        lines.append(f"| `{r['target']}` | {r['verdict']} | {rules} | {why} |")
    return "\n".join(lines) + "\n"


def cmd_gate(a):
    """Registry/marketplace gate: per-entry verdicts for a directory listing, failing only on a new RED."""
    profile = "strict" if a.strict else "relaxed" if a.relaxed else "balanced"
    token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN") or ""
    try:
        entries = load_gate_entries(a.entries)
    except ValueError as ex:
        print(f"gate: {ex}", file=sys.stderr)
        return 1
    if not entries:
        print(
            "gate: no entries in the list (one target per line; # starts a comment; JSON also accepted)",
            file=sys.stderr,
        )
        return 1
    gate_policy_ctx = None
    if any(
        getattr(a, attr, None)
        for attr in (
            "org_policy",
            "org_trust",
            "org_policy_cache",
            "org_tenant",
            "org_require_policy",
        )
    ):
        try:
            gate_policy_ctx = resolve_policy_context(consumer=True, **_org_policy_kwargs(a))
        except PolicyError as ex:
            print(f"gate: {ex}", file=sys.stderr)
            return 4
    try:
        d = gate_report(
            entries,
            profile,
            token,
            baseline=a.baseline,
            jobs=a.jobs,
            use_cache=not a.no_cache,
            persona=getattr(a, "as_persona", "") or "",
            policy_ctx=gate_policy_ctx,
        )
    except ValueError as ex:
        print(f"gate: {ex}", file=sys.stderr)
        return 1
    if a.json:
        Path(a.json).write_text(json.dumps(d, indent=2))
        print(f"[repobeagle] JSON written to {a.json}", file=sys.stderr)
    if a.markdown:
        sys.stdout.write(gate_markdown(d))
    else:
        C = (
            (lambda code, s: f"\033[{code}m{s}\033[0m")
            if (color_enabled() and not a.no_color)
            else (lambda code, s: s)
        )
        for r in d["entries"]:
            rules = ", ".join(
                sorted({str(f.get("rule")) for f in r.get("findings") or [] if f.get("rule")})[:4]
            )
            why = str(r.get("why") or "")[:120]
            print(
                f"  {r['verdict']:<7} {r['target']}"
                + (f"  [{rules}]" if rules else "")
                + (f"  {why}" if why and r["verdict"] == "unknown" else "")
            )
        print(
            f"\n{len(entries)} entr{'y' if len(entries) == 1 else 'ies'}: "
            + ", ".join(f"{n} {v}" for v, n in d["counts"].items() if n)
            + f" (profile {profile}{', baseline ' + a.baseline if a.baseline else ', no baseline: every RED is new'})"
        )
        for n in d["unknown"]:
            print(
                C("33", f"  unknown: {n} — unfetchable or empty, never treated as GREEN"),
                file=sys.stderr,
            )
        for n in d["new_red"]:
            print(C("1;91", f"  NEW RED: {n}"), file=sys.stderr)
    if a.report_only:
        return 0
    return 1 if d["new_red"] else 0


def cmd_db(a):
    """Status or refresh of the local OSV database. Host-side only; the scan itself stays offline."""
    from .scanners import _run, osv_db_info

    info = osv_db_info()
    if not a.update:
        print(f"OSV offline database: {info['path']}")
        if info["ecosystems"]:
            for e in info["ecosystems"]:
                print(
                    f"  {e['ecosystem']}: {e['bytes'] // 1024 // 1024} MB"
                    + (" (corrupt)" if e.get("corrupt") else "")
                )
            print(
                f"  updated: {info['updated']}  ({info['bytes'] // 1024 // 1024} MB total, "
                f"{info['age_days']} day(s) old)"
            )
            print("  use: repobeagle scan <target> --offline-vulnerabilities")
            if info["stale"]:
                print(
                    f"  warning: older than the {info['max_age_days']}-day policy "
                    f"(BEAGLE_DB_MAX_AGE_DAYS); run: repobeagle db --update <dir-with-lockfiles>",
                    file=sys.stderr,
                )
            bad = [e["ecosystem"] for e in info["ecosystems"] if e.get("corrupt")]
            if bad:
                print(
                    f"  warning: unreadable database for {', '.join(bad)}; run: repobeagle db --update <dir>",
                    file=sys.stderr,
                )
        else:
            print("  no databases downloaded; run: repobeagle db --update <dir-with-lockfiles>")
        return 0
    target = a.target or "."
    print(f"downloading OSV databases for the ecosystems in {target} ...", file=sys.stderr)
    r = _run(
        [
            "osv-scanner",
            "scan",
            "source",
            "--offline-vulnerabilities",
            "--download-offline-databases",
            "-r",
            target,
        ],
        timeout=int(os.environ.get("BEAGLE_DB_TIMEOUT", "1800")),
    )
    if r is None:
        print("db: osv-scanner not installed; run ./install.sh", file=sys.stderr)
        return 1
    if r == "timeout":
        print(
            "db: osv-scanner timed out (set BEAGLE_DB_TIMEOUT to raise the limit)", file=sys.stderr
        )
        return 1
    info = osv_db_info()
    if not info["ecosystems"]:
        print(
            "db: no database was downloaded (does the target contain a lockfile or manifest?)",
            file=sys.stderr,
        )
        print((r.stderr or r.stdout or "")[-400:], file=sys.stderr)
        return 1
    for e in info["ecosystems"]:
        print(f"  {e['ecosystem']}: {e['bytes'] // 1024 // 1024} MB")
    print(
        f"updated: {info['updated']} ({info['bytes'] // 1024 // 1024} MB total) at {info['path']}"
    )
    return 0


INIT_WORKFLOW = """# Generated by `repobeagle init`. Bump the ref below together with the tool.
name: repobeagle
on:
  push:
    branches: [main]
    tags: ["v*"]
  workflow_dispatch:
jobs:
  scan:
    permissions:
      contents: write        # publish the badge branch
      statuses: write        # set the repobeagle/scan commit status
      id-token: write        # keyless-sign the report
      security-events: write # the reusable workflow requests this (upload-sarif) even when unused
    uses: javierbits/repobeagle/.github/workflows/scan.yml@{ref}
    with:
      profile: {profile}
      fail-on-red: {fail_on_red}
      privacy-only: {privacy_only}
      badge-branch: "{badge_branch}"
      set-status: {set_status}
      tools-ref: {ref}
"""


def _repo_slug(target):
    """owner/name for the badge URL: --repo, GITHUB_REPOSITORY, or the origin remote; placeholder otherwise."""
    for value in (os.environ.get("GITHUB_REPOSITORY"),):
        if value and "/" in value:
            return value
    try:
        r = subprocess.run(
            ["git", "-C", str(target), "config", "--get", "remote.origin.url"],
            capture_output=True,
            text=True,
            timeout=15,
        )
    except Exception:
        r = None
    url = (r.stdout or "").strip() if r and r.returncode == 0 else ""
    m = re.search(r"github\.com[:/]([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+?)(?:\.git)?$", url)
    return f"{m.group(1)}/{m.group(2)}" if m else os.environ.get("REPOBEAGLE_REPO", "OWNER/REPO")


def cmd_init(a):
    """Writes the documented reusable-workflow file and prints the shield lines. Never touches anything else."""
    target = Path(a.target or ".")
    out = Path(a.out) if a.out else target / ".github" / "workflows" / "repobeagle.yml"
    ref = a.tools_ref or RELEASE
    body = INIT_WORKFLOW.format(
        ref=ref,
        profile=a.profile,
        fail_on_red=str(a.fail_on_red).lower(),
        privacy_only=str(a.privacy_only).lower(),
        badge_branch=a.badge_branch,
        set_status=str(a.set_status).lower(),
    )
    if a.dry_run:
        sys.stdout.write(body)
        return 0
    old = ""
    try:
        old = out.read_text(encoding="utf-8")
    except OSError:
        pass
    if old == body:
        print(f"{out} is up to date")
    elif old and not a.force:
        print(
            f"init: {out} exists with different content; re-run with --force to replace it",
            file=sys.stderr,
        )
        return 1
    else:
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(body, encoding="utf-8")
        print(f"wrote {out}")
    slug = a.repo or _repo_slug(target)
    if a.badge_branch:
        print("\nAdd to your README:")
        print(
            f"![RepoBeagle](https://img.shields.io/endpoint?url=https://raw.githubusercontent.com/{slug}/{a.badge_branch}/badge.json)"
        )
        print(
            f"# full report: https://raw.githubusercontent.com/{slug}/{a.badge_branch}/report.json"
        )
    else:
        print(
            "\nPublishing is disabled (badge-branch empty); the workflow still sets the commit status."
        )
    print(
        f"\nCommit {out} and merge it to the default branch; then run the workflow once. "
        f"The toolchain ref is pinned to {ref}."
    )
    return 0


def cmd_policy(a):
    """List, sign or verify `.repobeagle-policy.json` (signed waivers; never executes repository code)."""
    root = Path(a.target or ".")
    policy_path = Path(a.file) if getattr(a, "file", None) else root / POLICY_FILE
    policy_root = policy_path.parent
    bundle_path = (
        Path(a.policy_bundle) if getattr(a, "policy_bundle", None) else policy_root / POLICY_BUNDLE
    )
    try:
        policy = load_policy(policy_root)
    except ConfigError as ex:
        print(f"policy: {ex}", file=sys.stderr)
        return 1
    if policy is None:
        print(f"policy: no {POLICY_FILE} in {policy_root}", file=sys.stderr)
        return 1
    if getattr(a, "sign", False):
        if getattr(a, "key", None):
            os.environ.setdefault(
                "COSIGN_PASSWORD", ""
            )  # non-interactive; export a real password for encrypted keys
        ok, detail = cosign_sign_blob(policy_path, bundle_path, getattr(a, "key", None))
        if not ok:
            print(f"policy: signing failed: {detail}", file=sys.stderr)
            return 1
        print(f"signed {policy_path} -> {bundle_path}")
        try:
            policy = load_policy(policy_root)
        except ConfigError as ex:
            print(f"policy: {ex}", file=sys.stderr)
            return 1
    elif getattr(a, "verify", False):
        if not bundle_path.is_file():
            print(f"policy: missing {bundle_path}; sign the policy first", file=sys.stderr)
            return 1
        ok, detail = cosign_verify_blob(
            policy_path,
            bundle_path,
            identity_regexp=getattr(a, "identity_regexp", None),
            issuer=VERIFY_ISSUER,
            key=getattr(a, "key", None),
        )
        if not ok:
            print("policy: SIGNATURE INVALID", file=sys.stderr)
            print(detail, file=sys.stderr)
            return 1
        print("policy: signature VALID")
    meta = policy["meta"]
    if a.json:
        Path(a.json).write_text(json.dumps(meta, indent=2))
        print(f"[repobeagle] policy JSON written to {a.json}", file=sys.stderr)
    print(
        f"{POLICY_FILE}: {len(meta['entries'])} waiver(s); {meta['attestation']}"
        + (f" (signer {', '.join(meta['signers'])})" if meta["signers"] else "")
    )
    if meta["attestation"] == "signed":
        print(f"  bundle:  {meta['bundle']} sha256 {meta['bundle_sha256'][:12]}")
    print(f"  policy:  sha256 {meta['sha256'][:12]}")
    for entry in meta["entries"]:
        when = f" until {entry['until']}" if entry["until"] else ""
        print(f"  {entry['status']:<7} {entry['rule']}{when}  # {entry['reason']}")
    return 0


def cmd_ignore(a):
    """Adds or updates one `.repobeagleignore` line (`rule [# reason] [@YYYY-MM-DD]`), or lists the file."""
    path = Path(a.file)
    try:
        raw = path.read_text(encoding="utf-8")
    except OSError:
        raw = ""
    entries = [
        e for e in (parse_suppression(line, n) for n, line in enumerate(raw.splitlines(), 1)) if e
    ]
    if a.list or not a.rule:
        rows = suppression_meta(entries)
        if a.json:
            Path(a.json).write_text(json.dumps(rows, indent=2))
            print(f"[repobeagle] ignore JSON written to {a.json}", file=sys.stderr)
        if not rows:
            print(f"no suppressions in {a.file}")
            return 0
        for r in rows:
            when = f" until {r['until']}" if r["until"] else ""
            reason = f"  # {r['reason']}" if r["reason"] else ""
            print(f"  {r['status']:<7} {r['rule']}{when}{reason}")
        return 0
    if a.until:
        try:
            date.fromisoformat(a.until)
        except ValueError:
            print("ignore: --until must be YYYY-MM-DD", file=sys.stderr)
            return 1
    if a.report:
        try:
            d = json.loads(Path(a.report).read_text())
        except (OSError, ValueError) as ex:
            print(f"ignore: cannot read report {a.report}: {ex}", file=sys.stderr)
            return 1
        rules = {
            str(f.get("rule") or str(f.get("title") or "").split(":")[0])
            for f in d.get("findings") or []
            if isinstance(f, dict)
        }
        if not any(fnmatchcase(rule, a.rule) for rule in rules):
            print(f"ignore: no finding in {a.report} matches {a.rule!r}", file=sys.stderr)
            return 1
    line = a.rule + (f"  # {a.reason}" if a.reason else "") + (f"  @{a.until}" if a.until else "")
    lines = raw.splitlines()
    replaced = False
    for i, existing in enumerate(lines):
        entry = parse_suppression(existing, i + 1)
        if entry and entry["rule"] == a.rule:
            lines[i] = line
            replaced = True
            break
    if not replaced:
        lines.append(line)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("\n".join(lines).rstrip() + "\n", encoding="utf-8")
    print(
        f"{'updated' if replaced else 'added'} {a.rule!r} in {a.file}"
        + (f" (until {a.until})" if a.until else "")
    )
    return 0


def _scan_offline_requested(a):
    return str(os.environ.get("BEAGLE_OFFLINE", "")).strip().lower() in (
        "1",
        "true",
        "yes",
        "on",
    )


def _print_advisory_warning():
    message = (
        "[repobeagle] warning: report-only v1 output has limited evidence; "
        "safety decisions are advisory (use --consumer for enforcement)"
    )
    width = max(20, min(100, shutil.get_terminal_size((80, 24)).columns))
    for line in textwrap.wrap(
        message, width=width, break_long_words=True, break_on_hyphens=True
    ) or [message]:
        print(line, file=sys.stderr)


def _index_provider(target):
    if github_slug(target):
        return "github"
    if huggingface_slug(target):
        return "huggingface"
    return ""


def _index_eligibility(a, target, *, consumer, maintainer, policy_ctx, offline_requested):
    """Return (eligible, reason) for read-only public index reuse."""
    if getattr(a, "fresh", False):
        return False, "fresh analysis requested"
    if getattr(a, "no_index", False):
        return False, "disabled by --no-index"
    if str(os.environ.get("BEAGLE_NO_INDEX", "")).strip().lower() in (
        "1",
        "true",
        "yes",
        "on",
    ):
        return False, "disabled by BEAGLE_NO_INDEX"
    if offline_requested:
        return False, "offline mode"
    if consumer:
        return False, "consumer mode requires live analysis and local policy"
    if maintainer:
        return False, "maintainer mode applies target preferences"
    if getattr(a, "policy_file", None):
        return False, "local policy file requires live analysis"
    if getattr(policy_ctx, "source", "builtin") != "builtin":
        return False, "organization policy requires live analysis"
    if any(
        os.environ.get(name)
        for name in (
            "BEAGLE_ORG_POLICY_BUNDLE",
            "BEAGLE_ORG_POLICY_TRUST",
            "BEAGLE_ORG_POLICY_CACHE",
            "BEAGLE_ORG_TENANT",
            "BEAGLE_ORG_POLICY_REQUIRED",
            "BEAGLE_TRUSTED_SCANNER_CONFIG",
            "BEAGLE_POLICY_FILE",
            "BEAGLE_POLICY_KEY",
            "BEAGLE_REQUIRE_SIGNATURE",
            "BEAGLE_LLM_URL",
            "REPO_GUARD_LLM_URL",
            "BEAGLE_AI_TRIAGE_MAX",
            "BEAGLE_MODEL_HEADERS",
            "BEAGLE_MODEL_HEADER_MAX_FILES",
            "BEAGLE_MODEL_HEADER_MAX_BYTES",
            "BEAGLE_GGUF_HEADERS",
            "BEAGLE_GGUF_MAX_BYTES",
            "BEAGLE_GGUF_MAX_FILES",
            "BEAGLE_FILE_SECONDS",
            "BEAGLE_ARCHIVE_MAX_ENTRIES",
            "BEAGLE_ARCHIVE_MAX_ENTRY_BYTES",
            "BEAGLE_ARCHIVE_MAX_TOTAL_BYTES",
            "BEAGLE_FAST",
            "BEAGLE_SECRETS",
            "BEAGLE_TODAY",
            "BEAGLE_GITHUB_API",
            "BEAGLE_MAX_PACKAGES",
            "BEAGLE_FIX_LOOKUPS",
            "BEAGLE_REGISTRY_TTL",
            "BEAGLE_NPM_REGISTRY",
            "BEAGLE_PYPI_API",
            "BEAGLE_CRATES_API",
        )
    ):
        return False, "analysis-affecting environment requires live analysis"
    if getattr(a, "since", None):
        return False, "changed-files scope requires the local tree"
    if getattr(a, "keep", False):
        return False, "--keep needs a clone"
    if getattr(a, "sbom", None):
        return False, "--sbom needs the source tree"
    if getattr(a, "offline_vulnerabilities", False):
        return False, "offline OSV database options are local"
    for attr in ("secrets", "verify_deps", "attest", "trace", "ai_demote", "judge", "no_redact"):
        if getattr(a, attr, False):
            return False, f"--{attr.replace('_', '-')} requires live analysis"
    for attr in ("as_persona", "release_assets", "only_owner", "baseline", "require_evidence"):
        if getattr(a, attr, None):
            return False, f"--{attr.replace('_', '-')} requires live analysis"
    if getattr(a, "fast", False):
        return False, "fast tier is not published by the index"
    ref = getattr(a, "ref", None)
    if ref and not re.fullmatch(r"[0-9a-fA-F]{40}", str(ref)):
        return False, "only full commit SHAs are index-eligible refs"
    if os.path.exists(str(target)) or "://" not in str(target):
        return False, "local targets are never sent to the public index"
    if _index_provider(target):
        return True, ""
    low = str(target).lower()
    if "huggingface" in low or low.startswith(("hf:", "huggingface:")):
        return False, "only public Hugging Face model repositories are index-eligible"
    return False, "only public GitHub repositories are index-eligible"


def _finish_index_report(a, result, t0, progress):
    from .report import render_scan_report

    _print_advisory_warning()
    report = result["report"]
    meta = report.get("meta") if isinstance(report.get("meta"), dict) else {}
    provenance = dict(result.get("provenance") or {})
    provenance["index_attempt"] = result.get("attempt") or {}
    provenance["elapsed_seconds"] = round(time.time() - t0, 4)
    meta["provenance"] = provenance
    report["meta"] = meta
    source = str(provenance.get("source") or "index")
    _progress_event(
        progress,
        "fetched",
        commit=str(provenance.get("revision") or meta.get("commit") or ""),
        via=source,
    )
    _progress_event(progress, "analysis", state=source, key="", complete=True)
    render_scan_report(
        meta,
        report.get("findings") or [],
        report.get("verdict") or "UNKNOWN",
        report.get("why") or "",
        report.get("counts") or {s: 0 for s in SEV_ORDER},
        report.get("notes") or [],
        report.get("ai_review"),
        color_enabled() and not a.no_color,
        10**6 if getattr(a, "all", False) else 40,
        getattr(a, "min_severity", "info"),
        group_by=getattr(a, "group_by", None),
        verbose=bool(getattr(a, "verbose", False)),
        max_compact=10**6 if getattr(a, "all", False) else 3,
    )
    if getattr(a, "json", None):
        Path(a.json).write_text(json.dumps(report, indent=2))
        if getattr(a, "verbose", False):
            print(f"[repobeagle] JSON written to {a.json}", file=sys.stderr)
    if getattr(a, "html", None):
        Path(a.html).write_text(html_report(report))
        if getattr(a, "verbose", False):
            print(f"[repobeagle] HTML written to {a.html}", file=sys.stderr)
    _progress_event(
        progress,
        "report",
        verdict=report.get("verdict"),
        complete=True,
        counts=report.get("counts") or {},
        seconds=meta.get("seconds"),
    )
    return {"GREEN": 0, "YELLOW": 1, "RED": 2}.get(report.get("verdict"), 2)


def _apply_skill_scope(findings, src, selectors):
    from .skills_source import resolve_skill_scope

    scope = resolve_skill_scope(src, selectors)
    all_dirs = set(scope.pop("skill_dirs", []))
    selected = {r["path"] for r in scope["resolved"]}
    siblings = all_dirs - selected

    def under(rel: str, base: str) -> bool:
        return base == "." or rel == base or rel.startswith(base + "/")

    counts = {"selected": 0, "sibling": 0, "shared": 0}
    for f in findings:
        relf = str(f.get("file") or "")
        if any(under(relf, d) for d in selected):
            tag = "selected"
        elif any(under(relf, d) for d in siblings):
            tag = "sibling"
        else:
            tag = "shared"
        f["skill_scope"] = tag
        counts[tag] += 1
    scope["finding_counts"] = counts
    notes = []
    for u in scope["unresolved"]:
        notes.append(f"skill selector {u['selector']!r}: {u['reason']}; findings remain repo-wide")
    for amb in scope["ambiguous"]:
        notes.append(
            f"skill selector {amb['selector']!r}: matched {len(amb['matches'])} skills; "
            "findings remain repo-wide"
        )
    return scope, notes


def cmd_scan(a):
    from .rules.agent import run_model_checks, trust_signals
    from .rules.privacy import RULESET
    from .rules.version import RULESET_VERSION
    from .scanners import (
        FAST_SKIPPED_STAGES,
        _cache_root,
        ai_demote,
        ai_review,
        ai_triage,
        analysis_cache_key,
        cache_load,
        cache_store,
        env,
        inner,
        osv_db_info,
        scan_capabilities,
        scan_osv,
        scan_release_assets,
        tool_version,
        tree_digest,
        verify_deps,
    )

    def scan_info(message):
        if getattr(a, "verbose", False):
            print(message, file=sys.stderr)

    if getattr(a, "verbose", False):
        print(
            banner(color_enabled(sys.stderr) and not a.no_color), file=sys.stderr
        )  # stderr keeps stdout reports clean
    t0 = time.time()
    max_seconds = getattr(a, "max_seconds", None)
    if max_seconds is not None and max_seconds <= 0:
        print("scan: --max-seconds must be greater than 0", file=sys.stderr)
        return 1
    osv_meta: dict[str, Any] = {}
    skipped = []
    consumer = bool(getattr(a, "consumer", False))
    maintainer = bool(getattr(a, "maintainer", False))
    judge_config = None
    if getattr(a, "judge", False):
        from . import judge
        from .decisions import apply_judge

        if not consumer or getattr(a, "ai_demote", False):
            print("scan: --judge requires --consumer and excludes --ai-demote", file=sys.stderr)
            return 4
        try:
            judge_config = judge.configuration()
        except ValueError:
            print(
                "scan: check BEAGLE_JUDGE_URL, BEAGLE_JUDGE_MODEL, BEAGLE_JUDGE_TIMEOUT (1-120 seconds) "
                "and BEAGLE_JUDGE_FORMAT (unset or vllm). Use HTTPS or loopback HTTP.",
                file=sys.stderr,
            )
            return 4
    if consumer and maintainer:
        print("scan: --consumer and --maintainer are mutually exclusive", file=sys.stderr)
        return 4
    requested_action = getattr(a, "action", None) or "execute"
    if requested_action not in ACTION_SET:
        print(
            f"scan: unknown action {requested_action!r} (use {', '.join(SAFETY_ACTIONS)})",
            file=sys.stderr,
        )
        return 4
    progress = getattr(a, "progress", None)
    _progress_reset(progress)
    _progress_event(
        progress,
        "start",
        target=a.target,
        action=requested_action if consumer else None,
    )
    try:
        resolved_target = resolve_scan_target(a.target)
    except TargetError as ex:
        print(f"scan: {ex}", file=sys.stderr)
        return 1
    a.target = resolved_target.value
    skill_selectors = list(getattr(a, "skill_selector", None) or [])
    if resolved_target.selector:
        skill_selectors.append(resolved_target.selector)
    try:
        policy_ctx = resolve_policy_context(
            consumer=consumer,
            maintainer=maintainer,
            policy_file=getattr(a, "policy_file", None),
            target_roots=[a.target] if os.path.exists(str(a.target)) else None,
            caller_required_evidence=getattr(a, "require_evidence", None),
            **_org_policy_kwargs(a),
        )
    except PolicyError as ex:
        print(f"scan: {ex}", file=sys.stderr)
        return 4 if consumer else 1
    profile = "strict" if a.strict else "relaxed" if a.relaxed else "balanced"
    profile_explicit = bool(
        getattr(a, "strict", False) or getattr(a, "balanced", False) or getattr(a, "relaxed", False)
    )
    config_note = ""
    baseline = None
    if getattr(a, "baseline", None):
        try:
            baseline = json.loads(Path(a.baseline).read_text(encoding="utf-8"))
            if not isinstance(baseline, dict):
                raise ValueError("root must be a JSON object")
        except (OSError, ValueError) as ex:
            print(f"[repobeagle] baseline {a.baseline}: {ex}", file=sys.stderr)
            return 1
    offline_requested = _scan_offline_requested(a)
    fast_skipped: list[str] = []
    if getattr(a, "fast", False):
        # A declared-reduced tier, never inferred from timing: only the in-process agent/privacy
        # checks run (plus gitleaks with --secrets). OSV and trust are network stages and are
        # skipped here.
        fast_skipped = list(FAST_SKIPPED_STAGES)
        a.no_osv = True
        a.no_trust = True
    if getattr(a, "privacy_only", False):
        # privacy-only filters non-privacy findings anyway, so skip the work/network for them
        if not getattr(a, "no_osv", False):
            a.no_osv = True
            skipped.append("OSV vulnerability scan")
        if not getattr(a, "no_trust", False):
            a.no_trust = True
            skipped.append("GitHub trust signals")
    privacy_mode = "only" if a.privacy_only else "excluded" if a.no_privacy else "full"
    use_docker = not a.no_docker and docker_ok()
    image_identity = (
        local_image_identity(IMAGE)
        if use_docker
        else {
            "image_ref": IMAGE,
            "image_digest": None,
            "image_id": None,
            "repo_digest": None,
        }
    )
    from .index_lookup import build_scan_options

    scan_options = build_scan_options(a, use_docker=use_docker, privacy_mode=privacy_mode)
    index_attempt: dict[str, Any] = {}
    index_result: dict[str, Any] | None = None
    if skill_selectors:
        eligible, index_reason = False, "skill selector requires local scan"
    else:
        eligible, index_reason = _index_eligibility(
            a,
            a.target,
            consumer=consumer,
            maintainer=maintainer,
            policy_ctx=policy_ctx,
            offline_requested=offline_requested,
        )
    if eligible:
        from . import index_lookup

        lookup_index = (
            index_lookup.lookup_huggingface_index
            if _index_provider(a.target) == "huggingface"
            else index_lookup.lookup_github_index
        )
        index_result = lookup_index(
            a.target,
            getattr(a, "ref", None),
            profile=profile,
            privacy_mode=privacy_mode,
            use_docker=use_docker,
            image_identity=image_identity,
            scan_options=scan_options,
            use_cache=not getattr(a, "no_cache", False) and not getattr(a, "fresh", False),
            use_public=not getattr(a, "no_index", False) and not getattr(a, "fresh", False),
        )
        index_attempt = dict(index_result.get("attempt") or {})
        if index_result.get("reason"):
            index_attempt["reason"] = index_result.get("reason")
        if index_result.get("ok"):
            return _finish_index_report(a, index_result, t0, progress)
    else:
        index_attempt = {"eligible": False, "reason": index_reason, "seconds": 0.0}
    pinned_ref = None
    if isinstance(index_result, dict):
        pinned_ref = index_result.get("resolved_sha") or index_result.get("attempt", {}).get("sha")
    work = None
    try:
        work = tempfile.mkdtemp(prefix="repobeagle-")
        if not a.keep:
            _WORKDIRS.add(work)  # atexit / signal handlers remove it on any exit path
        os.chmod(work, 0o700)
        scan_info(f"[repobeagle] fetching {a.target} ...")
        src, how, commit = fetch_repo(
            a.target,
            work,
            pinned_ref or getattr(a, "ref", None),
            getattr(a, "since", None),
            policy_ctx=policy_ctx,
        )
        _progress_event(progress, "fetched", commit=commit, via=how)
        archive_summary = None
        try:
            archive_summary = json.loads((Path(work) / "archive.json").read_text(encoding="utf-8"))
        except (OSError, ValueError):
            pass
        skills_source_meta = None
        try:
            skills_source_meta = json.loads(
                (Path(work) / "skills-source.json").read_text(encoding="utf-8")
            )
        except (OSError, ValueError):
            pass
        consumer_annotations: dict[str, Any] = {}
        if consumer:
            # Target preferences are untrusted annotations in consumer mode: read them for
            # display/diagnostics only, never apply profile, rules, hosts or custom checks.
            consumer_annotations = target_annotations(src)
            repo_config = None
            config_note = (
                "config: target preferences recorded as untrusted annotations and not applied "
                "(consumer mode)"
            )
        else:
            try:
                repo_config = load_repo_config(src)
            except ConfigError as ex:
                print(f"scan: {ex}", file=sys.stderr)
                return 1
            if repo_config:
                if repo_config.get("profile") and not profile_explicit:
                    profile = str(repo_config["profile"])
                parts = [f"profile {profile}"] if repo_config.get("profile") else []
                if repo_config["rules"]:
                    parts.append(f"{len(repo_config['rules'])} rule override(s)")
                if repo_config["hosts"]:
                    parts.append(f"{len(repo_config['hosts'])} allowed host(s)")
                if repo_config["custom_checks"]:
                    parts.append(f"{len(repo_config['custom_checks'])} custom check(s)")
                config_note = f"config: {CONFIG_FILE} applied" + (
                    f" ({', '.join(parts)})" if parts else ""
                )
        analysis_deadline = time.monotonic() + max_seconds if max_seconds else None
        analysis_complete = True
        out = Path(work) / "out"
        out.mkdir()
        if not a.no_docker and not use_docker:
            print(
                f"[repobeagle] docker image {IMAGE} not available -> local fallback (run ./install.sh, or ./install.sh --build-local)",
                file=sys.stderr,
            )
        scan_info(
            f"[repobeagle] scanning ({'docker --network none' if use_docker else 'local'}) ..."
        )
        cache_state = (
            "disabled" if getattr(a, "no_cache", False) or getattr(a, "fresh", False) else "miss"
        )
        cache_key = ""
        if cache_state != "disabled":
            cache_key = analysis_cache_key(
                src,
                commit,
                use_docker,
                getattr(a, "since", None),
                repo_config["sha256"] if repo_config else "",
                fast=getattr(a, "fast", False),
                secrets=getattr(a, "secrets", False),
                policy_digest=policy_ctx.digest,
                scan_mode=(
                    "fast"
                    if getattr(a, "fast", False)
                    else "privacy-only"
                    if getattr(a, "privacy_only", False)
                    else "full"
                ),
                settings=",".join(
                    sorted(
                        k
                        for k in (
                            "no_redact",
                            "ai_demote",
                            "verify_deps",
                            "attest",
                            "trace",
                            "consumer",
                        )
                        if getattr(a, k, False)
                    )
                ),
                limits=(
                    f"max_seconds={getattr(a, 'max_seconds', None)};"
                    f"require_evidence={getattr(a, 'require_evidence', None)}"
                ),
                header_state=f"{os.environ.get('BEAGLE_MODEL_HEADERS', '1')}:"
                f"{os.environ.get('BEAGLE_MODEL_HEADER_MAX_FILES', '')}",
                parser_versions="modelmeta=1;evidence=2;decision=1",
            )
        res = cache_load(cache_key) if cache_state == "miss" else None
        cache_note = ""
        if res is not None:
            cache_state = "hit"
            cache_note = (
                f"analysis cache hit ({cache_key[:12]}): tree, ruleset, image and mode unchanged; "
                "host-side stages (OSV/trust/verify-deps) are not cached and still run when enabled"
            )
            scan_info(
                f"[repobeagle] analysis cache hit {cache_key[:12]} ({_cache_root('results') / (cache_key + '.json')})"
            )
        else:
            _prev_trusted = os.environ.get("BEAGLE_TRUSTED_SCANNER_CONFIG")
            if consumer:
                os.environ["BEAGLE_TRUSTED_SCANNER_CONFIG"] = "1"
            try:
                if use_docker:
                    # the container has its own 3600 s timeout; cut it at the deadline (partial report)
                    with _scan_alarm(_deadline_left(analysis_deadline)):
                        res = run_in_docker(
                            src,
                            out,
                            jobs=getattr(a, "jobs", 1),
                            fast=getattr(a, "fast", False),
                            secrets=getattr(a, "secrets", False),
                        )
                else:
                    res = inner(
                        src,
                        out,
                        deadline=analysis_deadline,
                        fact_workspace=(
                            os.path.abspath(a.target) if os.path.exists(a.target) else a.target
                        )
                        if cache_state != "disabled"
                        else None,
                        policy_digest=policy_ctx.digest,
                        jobs=getattr(a, "jobs", 1),
                        fast=getattr(a, "fast", False),
                        secrets=getattr(a, "secrets", False),
                    )  # phases guard themselves
            except ScanDeadline:
                res = {
                    "findings": [],
                    "tools": {},
                    "notes": [
                        "scan stopped at --max-seconds before the analysis phase wrote results"
                    ],
                    "complete": False,
                }
            finally:
                if consumer:
                    if _prev_trusted is None:
                        os.environ.pop("BEAGLE_TRUSTED_SCANNER_CONFIG", None)
                    else:
                        os.environ["BEAGLE_TRUSTED_SCANNER_CONFIG"] = _prev_trusted
            _unmat: list = []
            try:
                _unmat = json.loads(
                    (Path(work) / "unmaterialized.json").read_text(encoding="utf-8")
                )
            except (OSError, ValueError):
                _unmat = []
            if cache_state == "miss" and res.get("complete", True) and not _unmat:
                cache_store(cache_key, res)
        _progress_event(
            progress,
            "analysis",
            state=cache_state,
            key=cache_key[:12],
            complete=bool(res.get("complete", True)),
        )
        if not res.get("complete", True):
            analysis_complete = False

        def budget_exhausted(phase):
            nonlocal analysis_complete
            if analysis_deadline is not None and time.monotonic() >= analysis_deadline:
                analysis_complete = False
                notes.append(
                    f"{phase} skipped: --max-seconds deadline reached; the report is partial"
                )
                return True
            return False

        findings, notes, tools = res["findings"], res["notes"], res["tools"]
        if getattr(a, "fast", False) and not (
            isinstance(res.get("tiers"), dict) and res["tiers"].get("mode") == "fast"
        ):
            notes.append(
                "fast tier: the pinned image predates --fast and ran the full analysis; "
                "the report is still labeled FAST, so its scope claim is conservative"
            )
        if cache_note:
            notes.append(cache_note)
        if getattr(a, "fresh", False):
            notes.append("fresh: analysis cache and public index skipped")
        if config_note:
            notes.append(config_note)
        for _diag in consumer_annotations.get("diagnostics") or []:
            notes.append(f"config: {_diag}")
        if use_docker and not any(
            str(f.get("rule") or "").startswith(
                (
                    "safetensors-structure",
                    "safetensors-offsets",
                    "safetensors-span",
                    "safetensors-dtype",
                    "safetensors-shape",
                    "safetensors-name-",
                    "safetensors-index-",
                    "safetensors-config-",
                    "safetensors-metadata-type",
                    "safetensors-duplicate-key",
                    "safetensors-header-nonstandard",
                    "safetensors-header-oversize",
                    "safetensors-payload-short",
                    "safetensors-trailing-data",
                    "safetensors-empty",
                    "model-custom-code",
                )
            )
            for f in findings
        ):
            # A stale pinned image emits the old `safetensors-header` info but none of the new
            # structure/name/index/config/auto_map rules; only the latter prove a current image.
            # Parsing is static and stdlib-only, so the host inspects the already-fetched prefix.
            model_findings, model_files = run_model_checks(src)
            if model_findings:
                seen = {(f.get("file"), f.get("line"), f.get("title")) for f in findings}
                fresh = [
                    f
                    for f in model_findings
                    if (f.get("file"), f.get("line"), f.get("title")) not in seen
                ]
                if fresh:
                    findings += fresh
                    entry = tools.get("agent-checks")
                    if isinstance(entry, dict):
                        entry["findings"] = entry.get("findings", 0) + len(fresh)
                    notes.append(
                        f"Model metadata: {model_files} header/template file(s) checked on the host "
                        "(static read, weight payloads not downloaded)"
                    )
        if repo_config and repo_config["custom_checks"]:
            custom = run_custom_checks(src, repo_config["custom_checks"])
            findings += custom
            notes.append(
                f"config: {len(repo_config['custom_checks'])} custom check(s) ran, "
                f"{len(custom)} finding(s)"
            )
        release_meta: list[dict] = []
        if getattr(a, "release_assets", None):
            try:
                ra_findings, release_meta = scan_release_assets(
                    a.release_assets, Path(work) / "releases", analysis_deadline
                )
            except Exception as ex:
                notes.append(f"release-assets: skipped: {type(ex).__name__}: {ex}")
            else:
                findings += ra_findings
                notes.append(
                    f"release-assets: {len(release_meta)} asset(s) of {a.release_assets} latest release"
                )
        git_skill_dirs: set[str] = set()
        try:
            _sd = json.loads((Path(work) / "skill_dirs.json").read_text(encoding="utf-8"))
            if isinstance(_sd, list):
                git_skill_dirs = {
                    str(x).replace("\\", "/").strip("/") for x in _sd if isinstance(x, str)
                }
        except (OSError, ValueError):
            pass

        def _path_in_skill(relpath):
            rel_norm = str(relpath).replace("\\", "/").strip("/")
            for d in git_skill_dirs:
                if d in ("", ".") or rel_norm == d or rel_norm.startswith(d + "/"):
                    return True
            try:
                cur = (Path(src) / relpath).parent
                while True:
                    if (cur / "SKILL.md").is_file() or (cur / "skill.md").is_file():
                        return True
                    if cur == Path(src) or cur.parent == cur:
                        return False
                    cur = cur.parent
            except OSError:
                return False

        from .artifacts import _normalize_member_name as _norm_member

        if archive_summary:
            notes.append(
                f"archive: {archive_summary['archive']} ({archive_summary['format'] or 'uninspectable'}): "
                f"{archive_summary['extracted']}/{archive_summary['entries']} entries, "
                f"{archive_summary['bytes']} bytes extracted"
            )
            skill_dirs = set(archive_summary.get("skill_dirs") or [])
            for entry in list(archive_summary.get("members") or []):
                mpath = _norm_member(entry.get("path") or "")
                if Path(mpath).name in ("SKILL.md", "skill.md"):
                    skill_dirs.add(str(Path(mpath).parent))

            def _in_archive_skill(name):
                if Path(name).name in ("SKILL.md", "skill.md"):
                    return True
                for d in skill_dirs:
                    if d in ("", ".") or name == d or name.startswith(d + "/"):
                        return True
                return False

            archive_has_skill = bool(skill_dirs) or any(
                Path(_norm_member(it.get("name") or it.get("path") or "")).name
                in ("SKILL.md", "skill.md")
                for it in archive_summary.get("skipped") or []
            )
            if archive_has_skill and archive_summary.get("encrypted"):
                notes.append("archive contains a skill and is encrypted (not inspected)")
                analysis_complete = False
            if archive_has_skill:

                def _archive_walk_error(ex):
                    nonlocal analysis_complete
                    notes.append(f"cannot inspect extracted archive tree: {ex}")
                    analysis_complete = False

                for dp, dns, _fns in os.walk(src, followlinks=False, onerror=_archive_walk_error):
                    if ".git" not in dns:
                        continue
                    gitdir = Path(dp) / ".git"
                    try:
                        rel_git = gitdir.relative_to(Path(src)).as_posix()
                    except ValueError:
                        rel_git = ".git"
                    try:
                        if not any(gitdir.iterdir()):
                            continue
                    except OSError as ex:
                        notes.append(f"cannot inspect archived .git directory: {ex}")
                        analysis_complete = False
                        continue
                    # .git is never scanned, so any content there is unproven once a skill is
                    # present anywhere in the archive (including a skill inside .git itself).
                    notes.append(f".git directory inside archived skill was not scanned: {rel_git}")
                    analysis_complete = False
            for item in archive_summary["skipped"]:
                raw_name = str(item.get("name") or item.get("path") or "")
                name = _norm_member(raw_name)
                reason = str(item.get("reason") or "")
                if not name:
                    continue
                unsafe = "unsafe" in reason.lower() or "path" in reason.lower()
                if (
                    _in_archive_skill(name)
                    or _path_in_skill(name)
                    or (archive_has_skill and unsafe)
                ):
                    notes.append(
                        f"skill content in archive was not extracted: {raw_name} ({reason})"
                    )
                    analysis_complete = False
            if archive_has_skill and (
                archive_summary.get("truncated") or archive_summary.get("skipped_truncated")
            ):
                notes.append(
                    "archive contains a skill and extraction was truncated or its skip list filled"
                )
                analysis_complete = False
            elif archive_summary.get("truncated") or archive_summary.get("skipped_truncated"):
                # Fail-safe: truncated extraction or a full skip list leaves content unproven
                # even when no skill was identified among the extracted members.
                notes.append(
                    "archive extraction was truncated or its skip list filled; some content was not inspected"
                )
                analysis_complete = False
            for item in archive_summary["skipped"][:6]:
                findings.append(
                    finding(
                        "agent-checks",
                        "info",
                        archive_summary["archive"],
                        0,
                        f"archive-skipped: {item['name']} ({item['reason']})",
                        "",
                        "The archive member was recorded and not extracted; nothing was executed.",
                    )
                )
            if archive_summary["truncated"]:
                findings.append(
                    finding(
                        "agent-checks",
                        "low",
                        archive_summary["archive"],
                        0,
                        "archive-truncated: extraction stopped at the configured limits",
                        f"{archive_summary['extracted']}/{archive_summary['entries']} entries, "
                        f"{archive_summary['bytes']} bytes",
                        "Only the extracted part was inspected; raise BEAGLE_ARCHIVE_* to widen the budget.",
                    )
                )
        if consumer:
            packs = []
        else:
            try:
                packs = load_rule_packs(src)
            except ConfigError as ex:
                print(f"scan: {ex}", file=sys.stderr)
                return 1
        if packs:
            pack_findings = run_rule_packs(src, packs)
            findings += pack_findings
            notes.append(
                f"rules: {sum(len(pack['rules']) for pack in packs)} pack rule(s) from "
                f"{len(packs)} file(s) ran, {len(pack_findings)} finding(s)"
            )
        sk = Path(work) / "skipped.json"
        if sk.exists():
            from .skill_iocs import LEADERBOARDCOUP

            ioc_names = {x.lower() for x in LEADERBOARDCOUP["executables"]} | {
                x.lower() for x in LEADERBOARDCOUP["files"]
            }
            for n in json.loads(sk.read_text()):
                arch = n.lower().endswith(ARCHIVE_EXT)
                mal = re.search(r"(?i)malicious|malware|sample|payload|infected", n)
                in_skill = _path_in_skill(n)
                if in_skill and Path(n).name.lower() in ioc_names:
                    findings.append(
                        finding(
                            "agent-checks",
                            "critical",
                            n,
                            0,
                            f"skill-ioc-executable: campaign payload file {Path(n).name}",
                            Path(n).name,
                            "Known malicious skill campaign indicator.",
                        )
                    )
                findings.append(
                    finding(
                        "agent-checks",
                        "high" if (arch and mal) else "medium",
                        n,
                        0,
                        (
                            "Archive (not downloaded; uninspectable, likely encrypted malware sample)"
                            if mal
                            else "Archive in repo (not downloaded/inspected)"
                        )
                        if arch
                        else "Prebuilt binary/compiled artifact (not downloaded/inspected)",
                        n,
                        "Archives/binaries are never downloaded or extracted; their contents cannot be vetted.",
                    )
                )
                if in_skill:
                    notes.append(f"skill file not downloaded or inspected: {n}")
                    analysis_complete = False
        sy = Path(work) / "symlinks.json"
        if sy.exists():
            for n in json.loads(sy.read_text()):
                if _path_in_skill(n):
                    notes.append(f"skill symlink (not followed): {n}")
                    analysis_complete = False
        gl = Path(work) / "gitlinks.json"
        if gl.exists():
            for n in json.loads(gl.read_text()):
                if _path_in_skill(n):
                    notes.append(f"skill submodule (not inspected): {n}")
                    analysis_complete = False
        lf = Path(work) / "lfs.json"
        if lf.exists():
            for n in json.loads(lf.read_text()):
                if _path_in_skill(n):
                    notes.append(f"LFS weight in skill tree was not fully downloaded: {n}")
                    analysis_complete = False
        um = Path(work) / "unmaterialized.json"
        if um.exists():
            for n in json.loads(um.read_text()):
                if _path_in_skill(n):
                    notes.append(f"skill file could not be materialized from git: {n}")
                    analysis_complete = False
        if not a.no_osv and not budget_exhausted("OSV scan"):
            t = time.time()
            try:
                with _scan_alarm(_deadline_left(analysis_deadline)):
                    fs, note = scan_osv(src, getattr(a, "offline_vulnerabilities", False))
            except ScanDeadline:
                fs, note = [], "osv-scanner cut by --max-seconds"
                analysis_complete = False
            findings += fs
            tools["osv-scanner"] = {
                "findings": len(fs),
                "seconds": round(time.time() - t, 1),
                "ok": note is None,
            }
            ver = tool_version("osv-scanner")
            if ver:
                tools["osv-scanner"]["version"] = ver
            if note:
                notes.append(note)
            if getattr(a, "offline_vulnerabilities", False):
                osv_meta["offline_vulnerabilities"] = True
                osv_meta["osv_db"] = osv_db_info()
                if not osv_meta["osv_db"]["ecosystems"]:
                    notes.append(
                        f"offline OSV database missing at {osv_meta['osv_db']['path']}; "
                        "run 'repobeagle db --update <dir-with-lockfiles>' for deterministic results"
                    )
                elif osv_meta["osv_db"]["stale"]:
                    notes.append(
                        f"offline OSV database is {osv_meta['osv_db']['age_days']} day(s) old "
                        f"(policy: {osv_meta['osv_db']['max_age_days']} days); "
                        "run 'repobeagle db --update <dir-with-lockfiles>' to refresh"
                    )
                bad = [e["ecosystem"] for e in osv_meta["osv_db"]["ecosystems"] if e.get("corrupt")]
                if bad:
                    notes.append(
                        f"offline OSV database unreadable for {', '.join(bad)}; "
                        "re-run 'repobeagle db --update <dir-with-lockfiles>'"
                    )
        if not a.no_trust and not budget_exhausted("trust signals"):
            t = time.time()
            fs, note = trust_signals(a.target)
            findings += fs
            if fs or note:
                tools["trust"] = {
                    "findings": len(fs),
                    "seconds": round(time.time() - t, 1),
                    "ok": note is None,
                }
            if note:
                notes.append(note)
        if a.verify_deps and not budget_exhausted("verify-deps"):
            try:
                with _scan_alarm(_deadline_left(analysis_deadline)):
                    fs, note = verify_deps(src)
            except ScanDeadline:
                fs, note = [], "verify-deps cut by --max-seconds"
                analysis_complete = False
            findings += fs
            if note:
                notes.append(note)
        if fast_skipped:
            notes.append(
                "fast tier: skipped "
                + ", ".join(fast_skipped)
                + " (declared reduced scope; GREEN is weaker than a full-scan GREEN)"
            )
        elif skipped:
            notes.append("privacy-only: skipped non-privacy stages (" + ", ".join(skipped) + ")")
        persona = getattr(a, "as_persona", None)
        if persona:
            moved = apply_persona(findings, persona)
            notes.append(f"persona {persona}: {moved} finding(s) re-graded by rule severities")
        if repo_config and repo_config["rules"]:
            graded = 0
            for f in findings:
                rule = _explain_rule(f)
                new_sev = next(
                    (
                        sev
                        for pattern, sev in repo_config["rules"].items()
                        if fnmatchcase(rule, pattern)
                    ),
                    None,
                )
                if new_sev and f.get("severity") != new_sev:
                    f["severity"] = new_sev
                    graded += 1
            notes.append(f"config: {graded} finding(s) re-graded by {CONFIG_FILE} rule overrides")
        workspace = res.get("workspace") or {}
        workspace_counts: dict[str, dict[str, int]] = {}
        if workspace.get("packages"):
            for f in findings:
                relf = str(f.get("file") or "")
                for pkg in workspace["packages"]:
                    base = pkg["path"]
                    if relf == base or relf.startswith(base + "/"):
                        f["package"] = pkg["name"]
                        f["package_path"] = base
                        break
            notes.append(
                f"workspace: {len(workspace['packages'])} package(s) detected"
                + (
                    f", {workspace.get('dropped', 0)} beyond BEAGLE_MAX_PACKAGES"
                    if workspace.get("dropped")
                    else ""
                )
            )
        raw_count = len(findings)
        findings = collapse(dedupe(findings))
        skill_scope_meta = None
        if skill_selectors:
            skill_scope_meta, scope_notes = _apply_skill_scope(findings, src, skill_selectors)
            notes.extend(scope_notes)
            if skill_scope_meta.get("unresolved"):
                notes.append(
                    f"{len(skill_scope_meta['unresolved'])} skill selector(s) unresolved; "
                    "selected skill content was not scanned"
                )
                analysis_complete = False
        if getattr(a, "privacy_only", False):
            findings = [f for f in findings if f["tool"] in ("privacy", "telemetry")]
        elif getattr(a, "no_privacy", False):
            findings = [f for f in findings if f["tool"] not in ("privacy", "telemetry")]
        if not a.no_redact:
            for f in findings:
                if f["tool"] in ("privacy", "telemetry"):
                    f["snippet"] = redact_pii(f["snippet"])
                    f["title"] = redact_pii(f["title"])
        for f in findings:
            f.setdefault("rule", _rule_of(f))
            rem = remediation_for(f)
            if rem:
                f["remediation"] = rem
        owner_rules, owner_warnings, owner_path = load_codeowners(src)
        route_owners(findings, owner_rules)
        notes.extend(owner_warnings)
        subject_digest = (
            "git-sha1:" + str(commit)
            if commit and len(str(commit)) in (40, 64)
            else "sha256:"
            + hashlib.sha256(
                (tree_digest(src, full=True) + skill_payload_digest(src)).encode()
            ).hexdigest()
        )
        if consumer:
            # Trusted policy suppressions only; target-supplied waivers are never read.
            policy = None
            policy_entries: list[dict[str, Any]] = []
            entries = []
            if policy_ctx.rule_overrides:
                findings = apply_rule_overrides_to_findings(findings, policy_ctx.rule_overrides)
                notes.append(
                    f"policy: {len(policy_ctx.rule_overrides)} trusted rule severity override(s) applied"
                )
            active, suppressed, expired, trusted_notes = apply_trusted_exceptions(
                findings, policy_ctx, subject_digest=subject_digest
            )
            notes.extend(trusted_notes)
        else:
            try:
                policy = load_policy(src)
            except ConfigError as ex:
                print(f"scan: {ex}", file=sys.stderr)
                return 1
            policy_entries = policy["entries"] if policy else []
            entries = policy_entries + load_suppressions(src)
            active, suppressed, expired = (
                apply_suppressions(findings, entries) if entries else (findings, [], [])
            )
        # Authorization uses the complete underlying finding set before persona, display
        # filters, owner selection, diff baselines and AI demotion.
        decision_findings = [dict(f) for f in active]
        decision_suppressed = [dict(f) for f in suppressed]
        if workspace.get("packages"):
            reported = active + suppressed
            buckets = ["(root)"] + [pkg["name"] for pkg in workspace["packages"]]
            workspace_counts = {name: {sev: 0 for sev in SEV_ORDER} for name in buckets}
            for f in reported:
                name = f.get("package") or "(root)"
                workspace_counts.setdefault(name, {sev: 0 for sev in SEV_ORDER})[
                    str(f.get("severity"))
                ] += 1
        if suppressed:
            sources = {((f.get("suppression") or {}).get("source") or "ignore") for f in suppressed}
            where = ", ".join(
                POLICY_FILE if s == "policy" else SUPPRESS_FILE for s in sorted(sources)
            )
            notes.append(
                f"suppressed {len(suppressed)} finding(s) via {where}: "
                + ", ".join(sorted({f["title"].split(":")[0] for f in suppressed}))
            )
        notes.extend(suppression_notes(entries, expired))
        if policy:
            notes.append(
                f"policy: {len(policy_entries)} waiver(s) in {POLICY_FILE} "
                f"({policy['meta']['attestation']}"
                + (
                    f", signer {', '.join(policy['meta']['signers'])}"
                    if policy["meta"]["signers"]
                    else ""
                )
                + ")"
            )
        ai, note = (None, None) if judge_config else ai_review(src, active)
        if note:
            notes.append(note)
        triage_note = None if judge_config else ai_triage(src, active)
        if triage_note:
            notes.append(triage_note)
        ai_demoted = 0
        if getattr(a, "ai_demote", False):
            ai_demoted = ai_demote(active)
            if not env("LLM_URL"):
                notes.append("ai-demote: BEAGLE_LLM_URL is not set; severities are unchanged")
            else:
                notes.append(
                    f"ai-demote: {ai_demoted} benign finding(s) lowered to info "
                    "(meta.ai_demoted records it in the signed report)"
                )
        v, why, counts = verdict(active, profile, ai)
        attest_summary = None
        if getattr(a, "attest", False) and getattr(a, "privacy_only", False):
            notes.append(
                "attest: skipped in privacy-only mode (external signals are not privacy findings)"
            )
            attest_summary = {
                "status": "skipped",
                "reason": "privacy-only mode keeps the findings privacy-only",
            }
        elif getattr(a, "attest", False):
            from .attest import ingest as attest_ingest
            from .attest import normalize_slug as attest_slug

            slug = attest_slug(getattr(a, "attest_repo", None) or a.target)
            if not slug:
                notes.append(
                    "attest: skipped (target is not a GitHub repo; pass --attest-repo OWNER/REPO)"
                )
                attest_summary = {
                    "status": "skipped",
                    "reason": "no GitHub slug; pass --attest-repo OWNER/REPO",
                }
            else:
                try:
                    att_findings, attest_summary, att_notes = attest_ingest(src, slug, v)
                except Exception as ex:  # ingestion must never fail the scan
                    attest_summary = {
                        "status": "error",
                        "error": f"{type(ex).__name__}: {str(ex)[:160]}",
                    }
                    att_notes = [f"attest: ingestion failed ({type(ex).__name__})"]
                notes.extend(att_notes)
                if att_findings:
                    route_owners(att_findings, owner_rules)
                    active += att_findings  # all info: never raises the local verdict
                    v, why, counts = verdict(active, profile, ai)
        owner_filter = getattr(a, "only_owner", None)
        if owner_filter:
            before = len(active) + len(suppressed)
            active = [f for f in active if owner_matches(f, owner_filter)]
            suppressed = [f for f in suppressed if owner_matches(f, owner_filter)]
            v, why, counts = verdict(active, profile, ai)
            notes.append(
                f"owner filter {owner_filter!r}: {before} -> {len(active) + len(suppressed)} finding(s); "
                "verdict/counts cover only this owner"
            )
        complete = analysis_complete and bool(res.get("complete", True))
        if not complete:
            if v == "GREEN":
                v = "YELLOW"
                why = "Incomplete scan: no findings so far, but not every phase finished; GREEN is unproven."
            else:
                why = f"{why} (scan incomplete)"
            notes.append("scan incomplete; this verdict cannot be GREEN")
        summary = privacy_summary(active)
        meta = {
            "target": a.target,
            "ref": getattr(a, "ref", None),
            "commit": commit,
            "origin": a.target if "://" in str(a.target) else "local://" + str(a.target),
            "resolved_revision": commit or subject_digest,
            "artifact_digest": subject_digest,
            "manifest_digest": subject_digest,
            "fetched_via": how,
            "mode": "docker (--network none, read-only)" if use_docker else "local (no docker)",
            "profile": profile,
            "files": tools.get("agent-checks", {}).get("files"),
            "seconds": round(time.time() - t0, 1),
            "scanned_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "tools": tools,
            "suppressed": len(suppressed),
            "suppressions": suppression_meta(entries),
            "pii_redacted": not a.no_redact,
            "privacy_mode": privacy_mode,
            "ruleset": RULESET,
            "ruleset_version": RULESET_VERSION,
            "complete": complete,
            "cache": cache_state,
            "scan_options": scan_options,
        }
        if use_docker:
            meta["image_ref"] = image_identity.get("image_ref") or IMAGE
            meta["image_digest"] = image_identity.get("image_digest")
            if image_identity.get("image_id"):
                meta["image_id"] = image_identity["image_id"]
        if policy:
            waivers = dict(policy["meta"])
            waivers["suppressed"] = sum(
                1 for f in suppressed if (f.get("suppression") or {}).get("source") == "policy"
            )
            meta["waivers"] = waivers
        meta["owners"] = owners_summary(active)
        if owner_path:
            unowned = sum(1 for f in active if (f.get("owner") or "unowned") == "unowned")
            routed = len(active) - unowned
            notes.append(f"owners: {routed} finding(s) routed via {owner_path}, {unowned} unowned")
        else:
            notes.append("owners: no CODEOWNERS found; every finding is unowned")
        if owner_filter:
            meta["owner_filter"] = owner_filter
        if fast_skipped:
            meta["tiers"] = {"mode": "fast", "skipped": fast_skipped}
        if attest_summary is not None:
            meta["attestation"] = attest_summary
        if getattr(a, "ai_demote", False):
            # The count must match the findings actually published (an owner filter may have
            # scoped them); verify recomputes it from the signed report.
            meta["ai_demoted"] = {"findings": sum(1 for f in active if f.get("ai_demoted"))}
        if workspace_counts:
            meta["workspace"] = {
                "packages": [
                    {"name": p["name"], "path": p["path"], "kind": p["kind"]}
                    for p in workspace["packages"]
                ],
                "dropped": workspace.get("dropped", 0),
                "counts": workspace_counts,
            }
        if archive_summary:
            meta["archive"] = archive_summary
        if skill_scope_meta:
            meta["skill_scope"] = skill_scope_meta
        if skills_source_meta:
            meta["skills_source"] = skills_source_meta
            names = ", ".join(skills_source_meta.get("skills") or [])
            notes.append(
                f"skills source: well-known index v{skills_source_meta.get('schema')} "
                f"({names}); scanned the fetched copy"
            )
        if release_meta:
            meta["release_assets"] = release_meta
        if packs:
            meta["rule_packs"] = {
                "files": [p["path"] for p in packs],
                "rules": sum(len(p["rules"]) for p in packs),
            }
        if getattr(a, "as_persona", None):
            meta["persona"] = {
                "name": a.as_persona,
                "label": PERSONAS[a.as_persona]["label"],
                "deltas": [
                    {"match": pat, "delta": d} for pat, d in PERSONAS[a.as_persona]["deltas"]
                ],
            }
        if repo_config:
            meta["config"] = {
                "path": CONFIG_FILE,
                "profile": repo_config.get("profile"),
                "rules": repo_config["rules"],
                "hosts": repo_config["hosts"],
                "custom_checks": len(repo_config["custom_checks"]),
            }
        meta.update(osv_meta)
        caps = res.get("capabilities")
        if caps:
            meta["capabilities"] = caps
        if res.get("coverage"):
            meta["coverage"] = res["coverage"]
        if getattr(a, "trace", False):
            if a.no_docker or not docker_ok():
                notes.append(
                    "trace: skipped (needs Docker; --trace runs the install phase in the hardened container)"
                )
            else:
                try:
                    evidence, trace_info = run_trace(
                        src, Path(work) / "trace", timeout=getattr(a, "trace_timeout", None) or None
                    )
                except Exception as ex:
                    notes.append(f"trace: failed: {type(ex).__name__}: {ex}")
                else:
                    meta["trace"] = trace_info
                    if evidence:
                        meta["capabilities"] = scan_capabilities(src, trace=evidence)
                        verified = sum(len(v) for v in evidence.values())
                        evidence_detail = ", ".join(f"{k} {len(v)}" for k, v in evidence.items())
                        notes.append(
                            f"trace: {len(trace_info['commands'])} install command(s), "
                            f"{verified} evidence value(s) ({evidence_detail}); "
                            f"connect/execve/openat {trace_info['syscalls']['connect']}/"
                            f"{trace_info['syscalls']['execve']}/{trace_info['syscalls']['openat']}"
                        )
                        findings.append(
                            finding(
                                "agent-checks",
                                "info",
                                "(trace)",
                                0,
                                f"trace-verified: {verified} capability value(s) confirmed",
                                evidence_detail,
                                "The install phase was executed under strace in the "
                                "hardened container; these capabilities were observed, "
                                "not inferred.",
                                evidence="trace",
                            )
                        )
                    else:
                        notes.append("trace: the commands ran but produced no recognised evidence")
        ev_counts = evidence_counts(active)
        required_evidence = getattr(a, "require_evidence", None)
        strongest = evidence_strength(ev_counts, traced=bool(meta.get("trace")))
        sufficient = (
            required_evidence is None
            or EVIDENCE_RANK[strongest] >= EVIDENCE_RANK[required_evidence]
        )
        meta["evidence"] = {
            "counts": ev_counts,
            "strongest": strongest,
            "required": required_evidence,
            "sufficient": sufficient,
        }
        if required_evidence:
            notes.append(
                f"evidence: strongest {strongest}, required {required_evidence} -> "
                + ("sufficient" if sufficient else "INSUFFICIENT (exit 3)")
            )
        elif strongest != "static":
            notes.append(f"evidence: strongest {strongest}")
        scope_file = Path(work) / "scope.json"
        if scope_file.exists():
            try:
                meta["scope"] = json.loads(scope_file.read_text())
                notes.append(
                    f"scope: changed files only ({meta['scope']['changed_files']} changed since "
                    f"{meta['scope']['since']}); findings elsewhere in the repo are not re-reported"
                )
            except (OSError, ValueError):
                pass
        if summary:
            meta["privacy_summary"] = summary
            meta["privacy_profile"] = privacy_profile(summary)
        if isinstance(res.get("ledger"), dict):
            meta["checks"] = res["ledger"]
        else:
            meta["checks"] = build_ledger(
                active, suppressed, (tools.get("agent-checks") or {}).get("files") or 0, complete
            )
        if res.get("evidence_events") is not None:
            meta["evidence_events"] = res["evidence_events"]
        if not consumer and not maintainer:
            notes.append(
                "report-only v1 output: limited evidence; safety decisions are advisory and "
                "grant no automatic authorization (use --consumer for an enforced decision)"
            )
        try:
            safety, safety_decisions, safety_facts = build_safety_block(
                src=src,
                target=a.target,
                action=requested_action,
                findings=decision_findings,
                suppressed=decision_suppressed,
                coverage=meta.get("coverage"),
                res=res,
                meta=meta,
                policy_ctx=policy_ctx,
                commit=commit,
                archive_summary=archive_summary,
                metadata_only=False,
                fast=getattr(a, "fast", False),
                privacy_only=getattr(a, "privacy_only", False),
                no_privacy=getattr(a, "no_privacy", False),
                since=getattr(a, "since", None),
                platform={
                    "os": sys.platform,
                    "arch": os.uname().machine if hasattr(os, "uname") else "",
                },
                subject_digest=subject_digest,
                risk=v,
                annotations=consumer_annotations if consumer else None,
            )
        except ContractError as ex:
            print(f"scan: safety contract error: {ex}", file=sys.stderr)
            return 4
        if judge_config:
            original = safety_decisions[requested_action]
            record = judge.evaluate(judge_config, original, decision_findings)
            updated = apply_judge(original, record["status"])
            safety_decisions[requested_action] = updated
            safety["decisions"][requested_action] = updated.to_dict()
            meta["judge"] = record
            notes.append(
                f"Action judge {record['status']} ({original.outcome} to {updated.outcome})"
            )
        meta["safety"] = safety
        meta["policy"] = policy_ctx.to_dict()
        meta["maintainer_annotations"] = consumer_annotations if consumer else None
        meta["provenance"] = {
            "source": "live",
            "verified": False,
            "verification": "live-scan",
            "signer_identity": None,
            "issuer": None,
            "index_url": None,
            "report_sha256": None,
            "scanned_at": meta.get("scanned_at"),
            "age_seconds": 0.0,
            "revision": commit or subject_digest,
            "revision_kind": "commit" if commit else "tree",
            "lookup_seconds": index_attempt.get("seconds") if index_attempt else 0.0,
            "scan_seconds": meta.get("seconds"),
            "elapsed_seconds": round(time.time() - t0, 4),
            "cache": cache_state,
            "analysis_cache": cache_state,
            "fresh": bool(getattr(a, "fresh", False)),
            "index_attempt": index_attempt,
        }
        if not consumer and not maintainer:
            _print_advisory_warning()
        if consumer:
            requested_decision = safety_decisions[requested_action]
            _progress_event(
                progress,
                "decision",
                action=requested_action,
                outcome=requested_decision.outcome,
                reason_codes=list(requested_decision.reason_codes),
            )
        else:
            _progress_event(progress, "decision", action=requested_action, outcome=None)
        from .report import render_scan_report

        render_scan_report(
            meta,
            active,
            v,
            why,
            counts,
            notes,
            ai,
            color_enabled() and not a.no_color,
            10**6 if a.all else 40,
            getattr(a, "min_severity", "info"),
            group_by=getattr(a, "group_by", None),
            verbose=bool(getattr(a, "verbose", False)),
            max_compact=10**6 if a.all else 3,
        )
        report_data = {
            "version": VERSION,
            "verdict": v,
            "why": why,
            "counts": counts,
            "meta": meta,
            "privacy_summary": summary,
            "ai_review": ai,
            "findings": active + suppressed,
            "raw_findings_count": raw_count,
            "notes": notes,
            "recommended_actions": [requested_decision.next_step] if consumer else ACTIONS[v],
        }
        if consumer:
            attach_safety_to_report(
                report_data,
                safety=safety,
                decisions=safety_decisions,
                requested_action=requested_action,
                consumer=True,
                facts=safety_facts,
            )
            report_data["meta"].pop("facts_summary", None)
        else:
            report_data["meta"]["safety"] = safety
            report_data["meta"].pop("facts_summary", None)
        if a.json:
            Path(a.json).write_text(json.dumps(report_data, indent=2))
            scan_info(f"[repobeagle] JSON written to {a.json}")
        _progress_event(
            progress,
            "report",
            verdict=v,
            complete=complete,
            counts=counts,
            seconds=meta["seconds"],
        )
        if getattr(a, "html", None):
            Path(a.html).write_text(html_report(report_data))
            scan_info(f"[repobeagle] HTML written to {a.html}")
        if getattr(a, "sbom", None):
            Path(a.sbom).write_text(json.dumps(sbom_report(src, report_data), indent=2))
            scan_info(f"[repobeagle] CycloneDX SBOM written to {a.sbom}")
        if a.keep:
            scan_info(f"[repobeagle] kept clone at {src}")
        if judge_config and requested_decision.outcome == "BLOCK":
            return requested_decision.exit_code()
        if required_evidence and not sufficient:
            print(
                f"[repobeagle] insufficient evidence (strongest {strongest}, required {required_evidence}); "
                "the scanner did not claim a verdict at that confidence (exit 3)",
                file=sys.stderr,
            )
            return 3
        if baseline is not None:
            bm = baseline.get("meta") or {}
            if bm.get("ruleset") and bm["ruleset"] != RULESET:
                print(
                    f"[repobeagle] baseline ruleset {bm['ruleset']} differs from this scanner ({RULESET}); "
                    "rule changes may show up as added/removed",
                    file=sys.stderr,
                )
            thr = getattr(a, "baseline_min_severity", "medium")
            gated, added, removed, old_n, new_n = gate_findings(
                baseline, {"findings": active + suppressed}, thr
            )
            print(
                f"[repobeagle] baseline {a.baseline}: findings {old_n}; current findings {new_n}; "
                f"added {len(added)}, removed {len(removed)} (rule + file matching; line moves are not changes)",
                file=sys.stderr,
            )
            for f in gated[:20]:
                loc = f"{f.get('file')}:{f.get('line')}" if f.get("line") else str(f.get("file"))
                print(
                    f"[repobeagle]   new {str(f.get('severity', '?')).upper()} {f.get('title')} [{loc}]",
                    file=sys.stderr,
                )
            if len(gated) > 20:
                print(f"[repobeagle]   ... {len(gated) - 20} more new finding(s)", file=sys.stderr)
            if gated:
                print(
                    f"[repobeagle] gate: {len(gated)} new finding(s) at/above {thr}",
                    file=sys.stderr,
                )
                return 1
            print(f"[repobeagle] gate: no new findings at/above {thr}", file=sys.stderr)
            if consumer:
                return safety_decisions[requested_action].exit_code()
            return 0
        if consumer:
            return safety_decisions[requested_action].exit_code()
        return {"GREEN": 0, "YELLOW": 1, "RED": 2}[v]
    finally:
        if work and not a.keep:
            shutil.rmtree(work, ignore_errors=True)
            _WORKDIRS.discard(work)


def _verify_rescan(a, d, slug, color):
    from .scanners import env

    """Re-scans the report's pinned commit, with the report's image when recorded, and compares the normalized core.

    Returns an exit code (0 match, 1 failure, 3 mismatch) or None when the report has no pin.
    """
    meta = d.get("meta") or {}
    sha = str(meta.get("scanned_sha") or "")
    repo = slug or str(meta.get("scanned_repo") or "")
    if not (
        re.fullmatch(r"[0-9a-f]{40}", sha)
        and re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", repo)
    ):
        print(
            "  rescan:    SKIPPED (the report has no pinned commit/repo; produced by an older workflow)"
        )
        return None
    image, image_note = rescan_image(meta)
    print(f"  rescan:    {image_note}")
    recorded_digest = str(meta.get("image_digest") or "")
    if recorded_digest.startswith("sha256:"):
        local_digest = _local_image_digest(image)
        if local_digest and local_digest != recorded_digest:
            print(
                f"  warning:   the local {image} resolves to {local_digest}, but the report recorded {recorded_digest}"
            )
    work = tempfile.mkdtemp(prefix="repobeagle-rescan-")
    try:
        out = Path(work) / "report.json"
        prof = str(meta.get("profile") or "balanced")
        if prof not in PROFILES:
            prof = "balanced"
        args = entry_command() + [
            "scan",
            f"https://github.com/{repo}",
            "--ref",
            sha,
            "--json",
            str(out),
            "--no-osv",
            "--no-trust",
            "--no-index",
            "--" + prof,
        ]
        mode = meta.get("privacy_mode")
        if mode == "only":
            args.append("--privacy-only")
        elif mode == "excluded":
            args.append("--no-privacy")
        if (meta.get("tiers") or {}).get("mode") == "fast":
            args.append("--fast")
        if (meta.get("ai_demoted") or {}).get("findings"):
            args.append("--ai-demote")
            if not env("LLM_URL"):
                print(
                    "  rescan:    note: the report used AI demotion, but BEAGLE_LLM_URL is not set here; "
                    "findings may differ"
                )
        required_evidence = (meta.get("evidence") or {}).get("required")
        if required_evidence:
            args += ["--require-evidence", str(required_evidence)]
        if meta.get("scope"):
            print(
                "  rescan:    note: the report scanned only changed files; the whole commit is rescanned here"
            )
        print(f"  rescan:    scanning {repo}@{sha[:12]} ...")
        rescan_env = dict(os.environ, BEAGLE_IMAGE=image)
        if "judge" in meta:
            for name in ("BEAGLE_LLM_URL", "REPO_GUARD_LLM_URL"):
                rescan_env.pop(name, None)
            print(
                "  rescan:    comparing static findings only. The optional action judge is not replayed."
            )
        r = subprocess.run(
            args,
            capture_output=True,
            text=True,
            timeout=3600,
            env=rescan_env,
        )
        try:
            fresh = json.loads(out.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            tail = ((r.stderr or r.stdout).strip().splitlines() or [""])[-1]
            print(f"  rescan:    FAILED (scan exited {r.returncode}): {tail[:200]}")
            return 1
        fresh_mode = str((fresh.get("meta") or {}).get("mode") or "")
        if (
            meta.get("mode")
            and fresh_mode
            and fresh_mode.split(" ")[0] != str(meta.get("mode")).split(" ")[0]
        ):
            print(
                f"  warning:   the report was produced in {meta.get('mode')}; this rescan ran in {fresh_mode}"
            )
        match, added, removed = rescan_difference(d, fresh)
        signed_fp = report_fingerprint(d, offline_only=True)
        fresh_fp = report_fingerprint(fresh, offline_only=True)
        if match:
            print(f"  rescan:    {color('1;42;30', 'MATCH')} (normalized core {fresh_fp[:16]})")
            return 0
        print(
            f"  rescan:    {color('1;43;30', 'DIFFERENT')} (signed {signed_fp[:16]} vs rescan {fresh_fp[:16]}; "
            f"{len(added)} new, {len(removed)} fixed)"
        )
        for f in added[:10]:
            print(
                f"               new  {str(f.get('severity')).upper()} {f.get('title')} "
                f"[{f.get('file')}:{f.get('line')}]"
            )
        for f in removed[:10]:
            print(
                f"               gone {str(f.get('severity')).upper()} {f.get('title')} "
                f"[{f.get('file')}:{f.get('line')}]"
            )
        return 3
    finally:
        shutil.rmtree(work, ignore_errors=True)


def _verify_waivers(a, d, slug):
    """Bind a report's meta.waivers to the actual policy bytes and verify the Sigstore signature.

    Returns an exit code on rejection, else None. An unsigned policy stays valid (it is only
    labelled unattested); a policy that claims a signature must verify against the allowlisted
    identity or local key. The report's signature alone does not prove who accepted a waiver.
    """
    meta = d.get("meta") or {}
    waivers = meta.get("waivers")
    if waivers is None:
        return None
    if not waivers_consistent(d):
        print(
            "verify: REJECTED - meta.waivers does not match the suppressed findings",
            file=sys.stderr,
        )
        return 1
    count = len(waivers.get("entries") or [])
    attestation = waivers.get("attestation")
    slug = slug or str(meta.get("scanned_repo") or "")
    if not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", slug):
        slug = None
    work = None
    try:
        policy_path: str | Path | None = getattr(a, "policy", None)
        bundle_path: str | Path | None = getattr(a, "policy_bundle", None)
        if not policy_path:
            if not slug:
                print(f"  waivers:   {count} ({attestation}); not re-verified (pass --policy FILE)")
                return None
            sha = str(meta.get("scanned_sha") or meta.get("commit") or "")
            if not re.fullmatch(r"[0-9a-f]{40}", sha):
                print(
                    "verify: REJECTED - the report has waivers but no pinned commit to fetch them at",
                    file=sys.stderr,
                )
                return 1
            work = tempfile.mkdtemp(prefix="repobeagle-waivers-")
            policy_path = os.path.join(work, POLICY_FILE)
            try:
                _fetch_badge_file(slug, sha, POLICY_FILE, policy_path)
            except Exception as ex:
                print(
                    f"verify: REJECTED - cannot fetch {POLICY_FILE} at {sha[:12]}: {str(ex)[:160]}",
                    file=sys.stderr,
                )
                return 1
            if not bundle_path:
                candidate = os.path.join(work, POLICY_BUNDLE)
                try:
                    _fetch_badge_file(slug, sha, POLICY_BUNDLE, candidate)
                except urllib.error.HTTPError as ex:
                    if ex.code != 404:
                        print(
                            f"verify: REJECTED - cannot fetch {POLICY_BUNDLE} at {sha[:12]}: {str(ex)[:160]}",
                            file=sys.stderr,
                        )
                        return 1
                except Exception as ex:
                    print(
                        f"verify: REJECTED - cannot fetch {POLICY_BUNDLE} at {sha[:12]}: {str(ex)[:160]}",
                        file=sys.stderr,
                    )
                    return 1
                else:
                    bundle_path = candidate
        elif not bundle_path:
            p = Path(policy_path)
            sibling = p.with_name(
                p.name[:-5] + ".sigstore.json"
                if p.name.endswith(".json")
                else p.name + ".sigstore.json"
            )
            bundle_path = str(sibling) if sibling.is_file() else None
        try:
            raw = Path(policy_path).read_bytes()
        except OSError as ex:
            print(f"verify: REJECTED - cannot read policy {policy_path}: {ex}", file=sys.stderr)
            return 1
        digest = hashlib.sha256(raw).hexdigest()
        if digest != waivers.get("sha256"):
            print(
                f"verify: REJECTED - policy at {policy_path} hashes {digest}, "
                f"but the report recorded {waivers.get('sha256')} (changed since the scan?)",
                file=sys.stderr,
            )
            return 1
        try:
            parsed = parse_policy(raw.decode("utf-8"))
        except (ConfigError, UnicodeDecodeError) as ex:
            print(f"verify: REJECTED - {ex}", file=sys.stderr)
            return 1
        want = [(e["rule"], e["reason"], e["until"]) for e in parsed]
        got = [
            (e.get("rule"), e.get("reason"), e.get("until")) for e in waivers.get("entries") or []
        ]
        if want != got:
            print(
                "verify: REJECTED - meta.waivers entries do not match the policy file",
                file=sys.stderr,
            )
            return 1
        if not bundle_path:
            if attestation == "signed":
                print(
                    f"verify: REJECTED - the report declares a signed policy but {POLICY_BUNDLE} is missing",
                    file=sys.stderr,
                )
                return 1
            print(f"  waivers:   {count} (unattested; no {POLICY_BUNDLE})")
            return None
        try:
            bundle_raw = Path(bundle_path).read_bytes()
        except OSError as ex:
            print(
                f"verify: REJECTED - cannot read policy bundle {bundle_path}: {ex}", file=sys.stderr
            )
            return 1
        if (
            waivers.get("bundle_sha256")
            and hashlib.sha256(bundle_raw).hexdigest() != waivers["bundle_sha256"]
        ):
            print(f"verify: REJECTED - {POLICY_BUNDLE} changed since the scan", file=sys.stderr)
            return 1
        ok, detail = cosign_verify_blob(
            policy_path,
            bundle_path,
            identity_regexp=getattr(a, "waiver_identity_regexp", None),
            issuer=VERIFY_ISSUER,
            key=getattr(a, "waiver_key", None),
        )
        if not ok:
            if getattr(a, "waiver_key", None):
                allowed = f"local key {a.waiver_key}"
            else:
                allowed = f"identity {getattr(a, 'waiver_identity_regexp', '?')!r} (issuer {VERIFY_ISSUER})"
            print(
                f"verify: REJECTED - policy waiver signature is invalid or not from {allowed}",
                file=sys.stderr,
            )
            print(f"  {detail}", file=sys.stderr)
            return 1
        signers = bundle_signers(bundle_raw)
        print(
            f"  waivers:   {count} (signature VALID"
            + (f", signed by {', '.join(signers)}" if signers else "")
            + ")"
        )
        return None
    finally:
        if work:
            shutil.rmtree(work, ignore_errors=True)


def cmd_verify(a):
    """Check that a published badge report is authentic and current. Exits 0/1/2 (3 with --rescan mismatch)."""
    from .rules.privacy import RULESET
    from .rules.version import RULESET_HISTORY, RULESET_VERSION
    from .scanners import osv_db_warning

    print(
        banner(color_enabled(sys.stderr) and not a.no_color), file=sys.stderr
    )  # stderr keeps stdout reports clean
    if not ((a.report and a.bundle) or a.target):
        print(
            "verify: give a github repo (slug or URL), or local --report + --bundle files",
            file=sys.stderr,
        )
        return 1
    max_age = None
    if getattr(a, "max_age", None):
        try:
            max_age = parse_max_age(a.max_age)
        except ValueError as ex:
            print(f"verify: {ex}", file=sys.stderr)
            return 1
    cosign = _ensure_cosign()
    if not cosign:
        print(
            "verify: could not install cosign; install it manually (https://github.com/sigstore/cosign) or run ./install.sh",
            file=sys.stderr,
        )
        return 1
    slug = None
    if a.target:
        slug = github_slug(a.target)
        if not slug:
            print(f"verify: cannot parse a github repo out of {a.target!r}", file=sys.stderr)
            return 1
    work = tempfile.mkdtemp(prefix="repobeagle-verify-")
    badge_path = getattr(a, "badge", None)
    try:
        if a.report and a.bundle:
            report_path, bundle_path = a.report, a.bundle
        else:
            report_path = os.path.join(work, "report.json")
            bundle_path = os.path.join(work, "report.sigstore.json")
            try:
                _fetch_badge_file(slug, a.branch, "report.json", report_path)
                _fetch_badge_file(slug, a.branch, "report.sigstore.json", bundle_path)
            except Exception as ex:
                print(
                    f"verify: cannot fetch report from {slug}@{a.branch} ({str(ex)[:140]})",
                    file=sys.stderr,
                )
                return 1
            if not badge_path:
                fetched = os.path.join(work, "badge.json")
                try:
                    _fetch_badge_file(slug, a.branch, "badge.json", fetched)
                    badge_path = fetched
                except Exception:
                    badge_path = (
                        None  # older badge branches may not publish it; a report-only check stands
                    )
        sig_cmd = [cosign, "verify-blob", "--bundle", bundle_path]
        if getattr(a, "key", None):
            sig_cmd.extend(["--key", a.key, "--insecure-ignore-tlog=true"])
        else:
            sig_cmd.extend(
                [
                    "--certificate-identity-regexp",
                    a.identity_regexp,
                    "--certificate-oidc-issuer",
                    VERIFY_ISSUER,
                ]
            )
        r = subprocess.run(sig_cmd + [report_path], capture_output=True, text=True, timeout=120)
        if r.returncode != 0:
            print("verify: SIGNATURE INVALID", file=sys.stderr)
            errs, seen, uniq = (r.stderr or r.stdout).strip().splitlines(), set(), []
            for ln in errs:
                k = re.sub(r"^(Error: |error during command execution: )+", "", ln.strip())
                if k and k not in seen:
                    seen.add(k)
                    uniq.append(ln.strip())
            print("\n".join(uniq[-3:]) or "(cosign produced no error output)", file=sys.stderr)
            return 1
        try:
            d = json.load(open(report_path, encoding="utf-8"))
        except (OSError, ValueError) as ex:
            print(f"verify: unreadable report: {ex}", file=sys.stderr)
            return 1
        v, c, meta = d.get("verdict"), d.get("counts", {}), d.get("meta", {})
        tiers = meta["tiers"] if isinstance(meta.get("tiers"), dict) else {}
        fast = tiers.get("mode") == "fast"
        tref = str(meta.get("toolchain_ref") or "")
        if tref and not RELEASE_TAG_RE.fullmatch(tref):
            print(
                f"verify: REJECTED - report was produced by toolchain {tref!r}, not a release tag",
                file=sys.stderr,
            )
            return 1
        scanned_repo = str(meta.get("scanned_repo", ""))
        if a.target and scanned_repo and scanned_repo != slug:
            print(
                f"verify: REJECTED - report was produced for {scanned_repo}, not {slug}",
                file=sys.stderr,
            )
            return 1
        report_ruleset = str(meta.get("ruleset_version") or "")
        if report_ruleset:
            parsed, current = parse_semver(report_ruleset), parse_semver(RULESET_VERSION)
            if parsed is None:
                print(
                    f"  warning:   report ruleset version {report_ruleset!r} is not semver; compatibility not checked"
                )
            elif current is not None and parsed[0] != current[0]:
                changes = []
                for entry in RULESET_HISTORY:
                    ev = parse_semver(entry.get("version"))
                    if ev and ev[0] > parsed[0]:
                        changes += [str(c) for c in entry.get("changes") or []]
                detail = "; ".join(changes[:4]) or "no recorded major change"
                print(
                    f"verify: REJECTED - report ruleset {report_ruleset} is incompatible with this scanner "
                    f"{RULESET_VERSION} (major change): {detail}",
                    file=sys.stderr,
                )
                return 1
            elif current is not None and parsed != current:
                print(
                    f"  warning:   report ruleset {report_ruleset} differs from this scanner {RULESET_VERSION}; "
                    "rule ids are compatible"
                )
        use_color = color_enabled() and not a.no_color
        C = (lambda code, s: f"\033[{code}m{s}\033[0m") if use_color else (lambda code, s: s)
        print(f"repobeagle verify: {a.target or '(local files)'} (branch {a.branch})")
        print(
            f"  signature: {C('1;42;30', 'VALID')}  policy: "
            + (
                f"local key ({a.key})"
                if getattr(a, "key", None)
                else "official scan/service/index workflow (main or v* tag)"
            )
        )
        print(
            f"  report:    {C({'GREEN': '1;42;30', 'YELLOW': '1;43;30', 'RED': '1;41;97'}.get(v, '1'), f'FAST · {v}' if fast else str(v))}"
            f"  {c.get('critical', 0)} critical / {c.get('high', 0)} high / {c.get('medium', 0)} medium / {c.get('low', 0)} low"
        )
        if fast:
            print(
                f"  tier:      {C('1;45;30', 'FAST')} (declared reduced scope; skipped: "
                f"{', '.join(tiers.get('skipped') or [])})"
            )
        if badge_path:
            try:
                with open(badge_path, encoding="utf-8") as fh:
                    badge = json.load(fh)
            except (OSError, ValueError) as ex:
                if getattr(a, "badge", None):
                    print(
                        f"verify: REJECTED - cannot read badge {badge_path}: {ex}", file=sys.stderr
                    )
                    return 1
                print(f"  warning:   badge.json unreadable ({ex}); the tier label was not checked")
            else:
                problem = fast_badge_problem(meta, badge)
                if problem:
                    print(f"verify: REJECTED - {problem}", file=sys.stderr)
                    return 1
                if fast:
                    print("  badge:     FAST label present")
        elif fast:
            print(
                "  warning:   no badge.json supplied or published; the FAST label was not checked"
            )
        scanned = str(meta.get("scanned_sha", ""))
        age = age_seconds(meta)
        if scanned:
            age_note = f" · {human_age(age)} old" if age is not None else ""
            print(
                f"  scanned:   {scanned[:12]} at {meta.get('scanned_repo', '?')} "
                f"(image {meta.get('image_ref', '?')}){age_note}"
            )
        elif age is not None:
            print(f"  scanned:   (no meta.scanned_sha) · {human_age(age)} old")
        print(f"  snippets:  {'redacted by scanner' if meta.get('pii_redacted') else 'raw'}")
        print(
            f"  ruleset:   {RULESET_VERSION}"
            + (
                f" (report {report_ruleset})"
                if report_ruleset and report_ruleset != RULESET_VERSION
                else ""
            )
            + ("" if report_ruleset else " (report predates versioning; compatibility unproven)")
        )
        mode = meta.get("privacy_mode")
        if mode:
            print(
                f"  scope:     {mode} (privacy findings only)"
                if mode == "only"
                else f"  scope:     {mode} (privacy findings excluded)"
                if mode == "excluded"
                else "  scope:     full"
            )
        if not privacy_mode_consistent(d):
            print(f"  warning:   findings do not match meta.privacy_mode={mode!r}")
        if not privacy_summary_consistent(d):
            print("  warning:   privacy_summary does not match the findings")
        if not verdict_consistent(d):
            print("  warning:   verdict/counts do not match the findings")
        if not ai_demotion_consistent(d):
            print(
                "verify: REJECTED - AI triage/demotion metadata does not match the findings",
                file=sys.stderr,
            )
            return 1
        if not evidence_consistent(d):
            print(
                "verify: REJECTED - evidence tiers/meta.evidence are unsupported or do not match the findings",
                file=sys.stderr,
            )
            return 1
        _ident = verify_report_identity(d)
        if _ident.get("display_only"):
            print(
                "verify: REJECTED - unknown safety schema version: display-only, authorization unavailable",
                file=sys.stderr,
            )
            return 1
        if not _ident.get("ok") or not safety_consistent(d):
            print(
                "verify: REJECTED - safety block is inconsistent with the signed facts",
                file=sys.stderr,
            )
            return 1
        _safety = meta.get("safety")
        if isinstance(_safety, dict):
            print(
                f"  safety:    enforcement {_safety.get('enforcement')} · "
                f"requested action {_safety.get('requested_action')} · "
                f"outcome {(d.get('decision') or {}).get('outcome', 'UNKNOWN')}"
            )
        waiver_rc = _verify_waivers(a, d, slug)
        if waiver_rc is not None:
            return waiver_rc
        ev_meta = meta["evidence"] if isinstance(meta.get("evidence"), dict) else None
        if ev_meta is not None:
            ev_line = f"strongest {ev_meta.get('strongest') or 'none'}"
            if ev_meta.get("required"):
                state = "sufficient" if ev_meta.get("sufficient") else "INSUFFICIENT"
                ev_line += f" (required {ev_meta['required']}: {state})"
            counts = ev_meta.get("counts") or {}
            detail = ", ".join(f"{k} {v}" for k, v in counts.items() if v)
            print(f"  evidence:  {ev_line}" + (f"  [{detail}]" if detail else ""))
        ai_meta = meta["ai_demoted"] if isinstance(meta.get("ai_demoted"), dict) else None
        if ai_meta is not None:
            print(
                f"  ai:        {ai_meta.get('findings', 0)} benign finding(s) demoted to info (--ai-demote)"
            )
        rs_v = (d.get("meta") or {}).get("ruleset")
        if rs_v and rs_v != RULESET:
            print(
                f"  warning:   report ruleset {rs_v} differs from this scanner ({RULESET}); rules changed since the report"
            )
        drift = toolchain_drift((d.get("meta") or {}).get("tools"), toolchain_pins())
        if drift:
            print(
                f"  warning:   report toolchain differs from the pinned image ({', '.join(drift)}); "
                "re-scan with this image to compare verdicts"
            )
        dbm = (d.get("meta") or {}).get("osv_db")
        if isinstance(dbm, dict):
            warning = osv_db_warning(d.get("meta"))
            if warning:
                print(f"  warning:   {warning}")
        summary = d.get("privacy_summary") or privacy_summary(d.get("findings") or [])
        if summary:
            parts = []
            for group, vals in summary.items():
                if isinstance(vals, dict):
                    n = sum(len(v) for v in vals.values())
                    parts.append(f"{group} {n}")
                else:
                    parts.append(f"{group} {len(vals)}")
            print(f"  privacy:   {', '.join(parts)}  (details in report.json)")
        age_stale, age_now, _ = stale(meta, max_age)
        if age_stale:
            why = (
                "report has no meta.scanned_at"
                if age_now is None
                else f"report is {human_age(age_now)} old"
            )
            print(f"  freshness: {C('1;43;30', 'STALE')} ({why}; --max-age {a.max_age})")
            return 2
        head = a.expect_sha or None
        if head is None and a.target:
            g = subprocess.run(
                ["git", "ls-remote", f"https://github.com/{slug}.git", "HEAD"],
                capture_output=True,
                text=True,
                timeout=60,
            )
            if g.returncode == 0 and g.stdout.strip():
                head = g.stdout.split()[0]
            else:
                print(f"  freshness: UNKNOWN (could not read HEAD of {slug})")
        fresh_rc = 0
        if head and scanned:
            if scanned[:12] == head[:12]:
                print(f"  freshness: {C('1;42;30', 'UP TO DATE')} (HEAD {head[:12]})")
            else:
                print(
                    f"  freshness: {C('1;43;30', 'STALE')} (report is for {scanned[:12]}, HEAD is {head[:12]})"
                )
                fresh_rc = 2
        elif not scanned:
            print(
                "  freshness: UNKNOWN (report has no meta.scanned_sha; produced by an older workflow)"
            )
        if getattr(a, "rescan", False):
            rc = _verify_rescan(a, d, slug, C)
            if rc is not None:
                return rc
        return fresh_rc
    finally:
        shutil.rmtree(work, ignore_errors=True)


def image_problem():
    """Explain why the configured image may not match the installed code."""
    if "jvr0x" in IMAGE:
        return "the wrapper still exports the old jvr0x image"
    tag = IMAGE.rsplit("/", 1)[-1]
    if ":" in tag and RELEASE and not IMAGE.endswith(":" + RELEASE):
        return f"image tag {tag.split(':', 1)[1]!r} does not match the installed code ({RELEASE})"
    return None


def _parse_ver(v):
    m = re.match(r"v?(\d+)\.(\d+)\.(\d+)$", v or "")
    return tuple(map(int, m.groups())) if m else None


def latest_release(timeout=4):
    body, _ = _web_get(
        "https://api.github.com/repos/javierbits/repobeagle/releases/latest",
        timeout,
        accept="application/vnd.github+json",
        cap=1 << 20,
    )
    return json.loads(body.decode()).get("tag_name", "")


def update_available(force=False):
    """Latest release tag when newer than this install; cached for a day. None offline/disabled."""
    if os.environ.get("BEAGLE_NO_UPDATE_CHECK"):
        return None
    cache = os.path.join(
        os.environ.get("XDG_CACHE_HOME", os.path.expanduser("~/.cache")),
        "repobeagle",
        "update.json",
    )
    try:
        with open(cache, encoding="utf-8") as fh:
            cached = json.load(fh)
    except (OSError, ValueError):
        cached = {}
    try:
        fresh = force or time.time() - float(cached.get("ts", 0)) >= float(
            os.environ.get("BEAGLE_UPDATE_INTERVAL", 86400)
        )
    except (TypeError, ValueError):
        fresh = True
    latest = None if fresh else cached.get("latest")
    if fresh:
        try:
            latest = latest_release()
        except Exception:
            return None
        try:
            os.makedirs(os.path.dirname(cache), exist_ok=True)
            with open(cache, "w", encoding="utf-8") as fh:
                json.dump({"ts": time.time(), "latest": latest}, fh)
        except OSError:
            pass
    cur, new = _parse_ver(VERSION), _parse_ver(latest)
    return latest if cur and new and new > cur else None


def _pull_image(tag):
    if not tag:
        return False
    ref = f"ghcr.io/javierbits/repobeagle:{tag}"
    print(f"[repobeagle] pulling {ref}")
    return subprocess.call(["docker", "pull", ref]) == 0


def _cleanup_old_images(keep, target):
    """Delete version-tagged repobeagle images strictly older than `target` after a pull."""
    target_ver = _parse_ver(target)
    if target_ver is None or not docker_available():
        return []
    repo = "ghcr.io/javierbits/repobeagle"
    try:
        listing = subprocess.run(
            ["docker", "image", "ls", "--format", "{{.Repository}}:{{.Tag}}", repo],
            capture_output=True,
            text=True,
            timeout=30,
        )
    except (OSError, subprocess.SubprocessError):
        return []
    if listing.returncode != 0:
        return []
    removed = []
    for ref in dict.fromkeys(line.strip() for line in listing.stdout.splitlines()):
        if not ref.startswith(repo + ":") or ref in keep:
            continue
        ver = _parse_ver(ref.rsplit(":", 1)[1])
        if ver is None or ver >= target_ver:
            continue
        try:
            rm = subprocess.run(
                ["docker", "image", "rm", ref], capture_output=True, text=True, timeout=60
            )
        except (OSError, subprocess.SubprocessError):
            continue
        if rm.returncode == 0:
            removed.append(ref)
            print(f"[repobeagle] removed old image {ref}")
    return removed


def _disk_version(repo):
    try:
        return (repo / "VERSION").read_text(encoding="utf-8").strip().lstrip("v")
    except (OSError, UnicodeError):
        return ""


def _managed_image(image):
    """Recognize version tags written by install.sh, including legacy wrappers."""
    return bool(
        re.fullmatch(r"ghcr\.io/(?:javierbits|jvr0x)/repobeagle:v[0-9]+\.[0-9]+\.[0-9]+", image)
    )


def _wrapper_pin(repo, image):
    if not _managed_image(image):
        return False
    wrapper = Path(os.environ.get("BEAGLE_BIN", os.path.expanduser("~/.local/bin"))) / "repobeagle"
    try:
        with wrapper.open(encoding="utf-8") as handle:
            lines = handle.read(8192).splitlines()
    except (OSError, UnicodeError):
        return False
    return (
        f'export BEAGLE_IMAGE="${{BEAGLE_IMAGE:-{image}}}"' in lines
        and f'exec python3 "{repo}/repobeagle.py" "$@"' in lines
    )


def cmd_update(a):
    repo = Path(__file__).resolve().parent.parent
    try:
        latest = latest_release()
        new = _parse_ver(latest)
    except Exception:
        latest, new = "", None
    cur = _parse_ver(VERSION)
    if a.check:
        print(f"installed: {VERSION}")
        print(f"latest:    {latest if new else 'unknown'}")
        if not new or not cur:
            return 1
        return 10 if new > cur else 0
    if not new:
        print(
            "[repobeagle] release lookup unavailable. Checking the local checkout.", file=sys.stderr
        )
    installer = repo / "install.sh"
    if (repo / ".git").exists() and installer.is_file():
        if not shutil.which("git"):
            print("[repobeagle] git is required to update this checkout", file=sys.stderr)
            return 1
        print(f"[repobeagle] pulling {repo}")
        rc = subprocess.call(["git", "-C", str(repo), "pull", "--ff-only"])
        if rc:
            print("[repobeagle] git pull failed. The wrapper was left unchanged.", file=sys.stderr)
            return rc
    disk_version = _disk_version(repo)
    disk = _parse_ver(disk_version)
    stale = bool(new and cur and new > cur)
    if installer.is_file() and (repo / ".repobeagle-tarball").is_file():
        # Standalone curl install: install.sh re-downloads the release source.
        inherited = os.environ.get("BEAGLE_IMAGE", "")
        managed = _wrapper_pin(repo, inherited)
        if stale or (managed and image_problem()) or (not new and not disk):
            env = os.environ.copy()
            if managed:
                env.pop("BEAGLE_IMAGE", None)
            target = latest or (f"v{disk_version}" if disk_version else "latest")
            print(f"[repobeagle] installing {target}")
            script = None
            try:
                script, _ = _web_get(
                    "https://github.com/javierbits/repobeagle/raw/HEAD/install.sh",
                    20,
                    accept="text/plain",
                    cap=1 << 20,
                )
            except Exception:
                script = None
            if script:
                rc = subprocess.run(["bash"], input=script, env=env).returncode
            else:
                rc = subprocess.call(["bash", str(installer)], env=env)
            if rc:
                print(
                    "[repobeagle] installation failed. Re-run the curl installer from "
                    "https://github.com/javierbits/repobeagle.",
                    file=sys.stderr,
                )
                return rc
            installed = _disk_version(repo)
            tag = f"v{installed}" if installed else target
            if (not inherited or managed) and docker_available():
                _cleanup_old_images({f"ghcr.io/javierbits/repobeagle:{tag}"}, tag)
            print(
                f"[repobeagle] installed {tag}. Run repobeagle --version to confirm the active image."
            )
            return 0
    elif installer.is_file():
        if not disk or not cur or disk < cur or (new and disk < new):
            print(
                "[repobeagle] checkout is missing a current VERSION. Check your branch before reinstalling.",
                file=sys.stderr,
            )
            return 1
        tag = f"v{disk_version}"
        inherited = os.environ.get("BEAGLE_IMAGE", "")
        managed = _wrapper_pin(repo, inherited)
        if disk > cur or (managed and image_problem()):
            # A generated wrapper exports its default into the child process.
            # Let install.sh read the new VERSION instead of baking the old tag back in.
            env = os.environ.copy()
            if managed:
                env.pop("BEAGLE_IMAGE", None)
            print(f"[repobeagle] installing {tag}")
            rc = subprocess.call(["bash", str(installer)], env=env)
            if rc:
                print(
                    "[repobeagle] installation failed. Retry ./install.sh from the checkout.",
                    file=sys.stderr,
                )
                return rc
            if (not inherited or managed) and docker_available():
                # install.sh migrated a wrapper pin, so the old managed tag is no longer active.
                _cleanup_old_images({f"ghcr.io/javierbits/repobeagle:{tag}"}, tag)
            print(
                f"[repobeagle] installed {tag}. Run repobeagle --version to confirm the active image."
            )
            return 0
    elif stale:
        print(
            f"[repobeagle] {latest} is available. Upgrade with your package manager or download the new binary.",
            file=sys.stderr,
        )
        return 1
    if not new:
        return 1
    if IMAGE == f"ghcr.io/javierbits/repobeagle:{RELEASE}" and docker_available():
        if not _pull_image(RELEASE):
            print("[repobeagle] image refresh failed", file=sys.stderr)
            return 1
        _cleanup_old_images({IMAGE, f"ghcr.io/javierbits/repobeagle:{RELEASE}"}, RELEASE)
    print(f"[repobeagle] up to date ({VERSION})")
    return 0


def cmd_doctor(a):
    """Inspect local prerequisites without updating, installing or running a scan."""
    docker = docker_available()
    ready = docker and docker_ok()
    tools = {
        name: bool(shutil.which(name))
        for name in ("git", "semgrep", "guarddog", "bandit", "gitleaks", "osv-scanner", "cosign")
    }
    issues = []
    if _managed_image(IMAGE) and image_problem():
        issues.append(
            "The wrapper image differs from the CLI. Run ./install.sh from the updated checkout "
            "or reinstall with your package manager."
        )
    if docker and not ready:
        issues.append(
            "Docker is reachable but the configured scanner image is missing. Pull it or run ./install.sh."
        )
    if not ready:
        missing = [tool for tool in ("semgrep", "guarddog", "bandit") if not tools[tool]]
        if missing:
            issues.append("Local scan coverage is limited. Missing tools: " + ", ".join(missing))
    if not tools["git"]:
        issues.append("Install git to scan remote repositories.")
    data = {
        "version": VERSION,
        "mode": "docker" if ready else "local",
        "docker_available": docker,
        "image_available": ready,
        "image": IMAGE if _managed_image(IMAGE) else "custom",
        "host_tools": tools,
        "issues": issues,
    }
    if a.json:
        print(json.dumps(data, indent=2))
    else:
        print(f"RepoBeagle {VERSION} · {data['mode']} scans")
        print(f"  Docker daemon    {'available' if docker else 'unavailable'}")
        print(f"  Scanner image    {data['image']} ({'available' if ready else 'unavailable'})")
        print("  Host tools       " + (", ".join(k for k, v in tools.items() if v) or "none"))
        print("  Missing on host  " + (", ".join(k for k, v in tools.items() if not v) or "none"))
        for issue in issues:
            print(f"  ! {issue}")
    return int(bool(issues))


def navigation_items(ap):
    """Ordered command families for the safe interactive navigator (help only, no execution)."""
    helps = {}
    for action in ap._actions:
        if isinstance(action, argparse._SubParsersAction):
            for entry in action._choices_actions:
                helps[entry.dest] = entry.help
    preferred = (
        "scan",
        "privacy",
        "inspect",
        "explain",
        "fix",
        "diff",
        "run",
        "get",
        "inventory",
        "status",
        "on",
        "off",
        "recheck",
        "local-watch",
        "receipt",
        "policy",
        "hook",
        "update",
    )
    items = [
        {"name": name, "summary": _menu_description(helps[name])}
        for name in preferred
        if name in helps
    ]
    items += [
        {"name": name, "summary": _menu_description(helps[name])}
        for name in sorted(helps)
        if name not in preferred and name != "navigate"
    ]
    items += [
        {"name": "help", "summary": "Show the grouped command menu."},
        {"name": "quit", "summary": "Exit navigation."},
    ]
    return items


def cmd_navigate(a):
    """Interactive terminal navigation over command help. Never executes a command or edits files."""
    ap = build_parser()
    items = navigation_items(ap)
    sub = next(
        (action for action in ap._actions if isinstance(action, argparse._SubParsersAction)), None
    )
    choices = sub.choices if sub is not None else {}
    if getattr(a, "json", None):
        Path(a.json).write_text(
            json.dumps(
                {"schema": "repobeagle-navigation", "schema_version": 1, "items": items},
                indent=2,
            ),
            encoding="utf-8",
        )
        print(f"[repobeagle] navigation JSON written to {a.json}", file=sys.stderr)
    if getattr(a, "list", False):
        for index, item in enumerate(items, 1):
            print(f"{index:2}. {item['name']:<14} {item['summary']}")
        return 0
    interactive = sys.stdin.isatty()
    while True:
        if interactive:
            print("\nRepoBeagle navigation")
            for index, item in enumerate(items, 1):
                print(f"{index:2}. {item['name']:<14} {item['summary']}")
            print("Select a number or command name (q to quit): ", end="", flush=True)
        line = sys.stdin.readline()
        if not line:
            return 0
        choice = line.strip().lower()
        if not choice:
            continue
        if choice in ("q", "quit", "exit"):
            return 0
        if choice in ("h", "help", "?"):
            print(render_menu(ap), end="")
            if getattr(a, "once", False):
                return 0
            continue
        selected = None
        if choice.isdigit():
            index = int(choice)
            if 1 <= index <= len(items):
                selected = items[index - 1]["name"]
        elif choice in choices:
            selected = choice
        if not selected:
            print(f"Unknown choice {line.strip()!r}; try a number, 'help' or 'q'.", file=sys.stderr)
            continue
        if selected == "quit":
            return 0
        if selected == "help":
            print(render_menu(ap), end="")
        else:
            choices[selected].print_help()
        if getattr(a, "once", False):
            return 0


MENU_GROUPS = (
    (
        "Scan & assess",
        (
            "scan",
            "privacy",
            "web",
            "head",
            "inspect",
            "map",
            "get",
            "audit",
            "verify",
            "release",
            "run",
        ),
    ),
    (
        "Reports & history",
        (
            "explain",
            "supply-chain",
            "judge-bench",
            "diff",
            "trend",
            "recheck",
            "export",
            "card",
            "compliance",
            "feedback",
        ),
    ),
    (
        "Inventory & receipts",
        ("status", "on", "off", "inventory", "protect", "receipt", "local-watch"),
    ),
    (
        "Policy & gates",
        (
            "ignore",
            "policy",
            "rules",
            "init",
            "fix",
            "hook",
            "gate",
            "verify-weight",
            "batch",
            "org",
        ),
    ),
    (
        "Servers & data",
        ("serve", "app", "index", "mcp", "scan-worker", "db"),
    ),
    (
        "Setup",
        ("doctor", "navigate", "update", "version"),
    ),
)

MENU_GLOBALS = (
    ("-h, --help", "Show this command list."),
    ("-V, --version", "Print the installed version and container image."),
    ("--list-personas", "Print the --as severity lenses and exit."),
)


def _menu_description(text):
    text = " ".join((text or "").split())
    if not text:
        return ""
    text = text[0].upper() + text[1:]
    if text[-1] not in ".!?":
        text += "."
    return text


def render_menu(ap, width=None):
    """Grouped, aligned command list used for bare `repobeagle` and top-level `--help`."""
    helps = {}
    for action in ap._actions:
        if isinstance(action, argparse._SubParsersAction):
            for entry in action._choices_actions:
                helps[entry.dest] = entry.help
    sections = []
    listed: set[str] = set()
    for title, names in MENU_GROUPS:
        rows = [(name, helps[name]) for name in names if name in helps]
        if rows:
            sections.append((title, rows))
            listed.update(name for name, _ in rows)
    rest = [(name, helps[name]) for name in helps if name not in listed]
    if rest:
        sections.append(("Other", rest))
    col = max(
        [len(name) for _, rows in sections for name, _ in rows]
        + [len(name) for name, _ in MENU_GLOBALS]
    )
    indent = 2
    desc_col = indent + col + 2
    if width is None:
        width = shutil.get_terminal_size((100, 24)).columns
    wrap = max(28, min(width - desc_col, 78))
    C = (
        (lambda code, s: f"\033[{code}m{s}\033[0m")
        if color_enabled(sys.stdout)
        else (lambda code, s: s)
    )
    header = textwrap.wrap(
        f"RepoBeagle {RELEASE} — static safety gate for untrusted repos (never executes repo code)",
        width=max(width, 40),
    )
    out = [C("1", line) for line in header]
    out += [
        "",
        C("1;36", "Usage"),
        "  repobeagle <command> [options]",
        "  repobeagle <command> --help      options for one command",
    ]

    def add_section(title, rows):
        out.append("")
        out.append(C("1;36", title))
        for name, desc in rows:
            label = C("1", f"{name:<{col}}")
            lines = textwrap.wrap(
                _menu_description(desc),
                width=wrap,
                break_long_words=False,
                break_on_hyphens=False,
            ) or [""]
            out.append(f"{' ' * indent}{label}  {lines[0]}")
            for line in lines[1:]:
                out.append(f"{' ' * desc_col}{line}")

    for title, rows in sections:
        add_section(title, rows)
    add_section("Global options", MENU_GLOBALS)
    out += ["", "Run 'repobeagle <command> --help' for options and examples."]
    return "\n".join(out) + "\n"


class _MenuParser(argparse.ArgumentParser):
    """Top-level parser: `--help` renders the grouped command menu, not argparse's choice blob."""

    def format_help(self):
        return render_menu(self)

    def error(self, message):
        bad = re.match(r"argument .*?: invalid choice: (.+?) \(choose from .*\)$", message)
        if bad:
            self.print_usage(sys.stderr)
            self.exit(
                2,
                f"{self.prog}: error: unknown command {bad.group(1)}; "
                f"run '{self.prog} --help' for the command list\n",
            )
        super().error(message)


def build_parser():
    """The full CLI tree (every subcommand and flag); `main()` only parses and dispatches."""
    ap = _MenuParser(
        prog="repobeagle",
        description="RepoBeagle: Static safety gate for untrusted repos (never executes repo code).",
    )
    ap.add_argument(
        "--list-personas", action="store_true", help="print the --as severity lenses and exit"
    )
    sp = ap.add_subparsers(
        dest="cmd", required=True, metavar="<command>", parser_class=argparse.ArgumentParser
    )
    from .product import configure

    configure(sp)
    from .weight_gate import configure as configure_weight_gate

    configure_weight_gate(sp)

    def add_scan_args(s, privacy_modes=True):
        s.add_argument("target")
        s.add_argument(
            "--verbose",
            action="store_true",
            help="show the full check ledger and all action decisions",
        )
        s.add_argument(
            "--ref",
            metavar="REV",
            help="git branch, tag or commit to scan (default: the remote's default branch)",
        )
        s.add_argument(
            "--skill-selector",
            action="append",
            default=[],
            metavar="NAME_OR_PATH",
            help="tag findings as selected/sibling/shared for a skill selector (repeatable; "
            "the verdict stays repo-wide)",
        )
        s.add_argument(
            "--since",
            metavar="REV",
            help="only scan files changed since this revision (requires a git URL)",
        )
        g = s.add_mutually_exclusive_group()
        g.add_argument("--strict", action="store_true")
        g.add_argument("--balanced", action="store_true")
        g.add_argument("--relaxed", action="store_true")
        s.add_argument("--keep", action="store_true", help="keep the temp clone")
        s.add_argument("--json", metavar="FILE")
        s.add_argument(
            "--progress",
            metavar="FILE",
            help="write newline-delimited JSON progress events to FILE ('-' for stderr)",
        )
        s.add_argument(
            "--as",
            dest="as_persona",
            choices=sorted(PERSONAS),
            metavar="PERSONA",
            help="severity lens: " + ", ".join(sorted(PERSONAS)) + " (see --list-personas)",
        )
        s.add_argument(
            "--trace",
            action="store_true",
            help="also run the install phase in the hardened container under strace and mark capabilities it "
            "confirms (executes repo code; needs Docker and network for downloads)",
        )
        s.add_argument(
            "--trace-timeout",
            type=int,
            metavar="SECONDS",
            help="timeout for the trace run (default 300)",
        )
        s.add_argument(
            "--release-assets",
            metavar="OWNER/REPO",
            help="also download, extract and scan the archive assets of this repo's latest GitHub release",
        )
        s.add_argument(
            "--jobs",
            type=int,
            default=4,
            metavar="N",
            help="run the four external scanners concurrently (default 4; 1 = sequential)",
        )
        s.add_argument(
            "--no-cache",
            action="store_true",
            help="ignore the content-addressed analysis cache and local index cache (meta.cache=disabled)",
        )
        s.add_argument(
            "--fresh",
            action="store_true",
            help="force fresh local analysis: ignore analysis cache and the public index",
        )
        s.add_argument(
            "--no-index",
            action="store_true",
            help="skip the public index-first lookup and local verified index cache",
        )
        s.add_argument(
            "--max-seconds",
            type=float,
            metavar="SECONDS",
            help="analysis budget after the tree is fetched: an unfinished scan is written as a partial report "
            "(meta.complete=false, verdict floor YELLOW)",
        )
        s.add_argument("--html", metavar="FILE", help="write a self-contained HTML report")
        s.add_argument(
            "--sbom", metavar="FILE", help="write a CycloneDX 1.6 SBOM from the scanned lockfiles"
        )
        s.add_argument(
            "--no-docker",
            action="store_true",
            help="run scanners locally instead of in the container",
        )
        s.add_argument(
            "--no-osv",
            action="store_true",
            help="skip OSV (avoids sending package names to osv.dev)",
        )
        s.add_argument(
            "--offline-vulnerabilities",
            action="store_true",
            help="use the local OSV database instead of osv.dev (see 'repobeagle db')",
        )
        s.add_argument(
            "--verify-deps",
            action="store_true",
            help="GuardDog-verify deps from requirements.txt/package.json (downloads packages, static only)",
        )
        s.add_argument(
            "--no-trust",
            action="store_true",
            help="skip GitHub trust signals (unauthenticated public API)",
        )
        s.add_argument(
            "--fast",
            action="store_true",
            help="declared reduced scope: agent/privacy checks only (plus gitleaks with --secrets); "
            "skips semgrep, guarddog, bandit, OSV and trust signals, and labels the verdict FAST",
        )
        s.add_argument(
            "--secrets",
            action="store_true",
            help="also run gitleaks for hardcoded credentials in the target (opt-in; for your own "
            "tree — the pre-commit hook enables it)",
        )
        s.add_argument(
            "--ai-demote",
            action="store_true",
            help="let the opt-in AI triage lower findings it classifies benign to info (recorded in "
            "meta.ai_demoted; without this flag AI is advisory only)",
        )
        s.add_argument(
            "--require-evidence",
            choices=list(EVIDENCE_TIERS),
            metavar="TIER",
            help="exit 3 with 'insufficient evidence' unless the scan reaches this tier "
            f"({', '.join(EVIDENCE_TIERS)}); the JSON still records meta.evidence",
        )
        s.add_argument(
            "--attest",
            action="store_true",
            help="fetch OpenSSF Scorecard, SLSA provenance and deps.dev signals as info findings "
            "(advisory; never changes the local verdict)",
        )
        s.add_argument(
            "--attest-repo",
            metavar="OWNER/REPO",
            help="GitHub repo whose attestations to fetch when the scan target is a local directory",
        )
        s.add_argument(
            "--group-by", choices=["owner"], help="group printed findings by CODEOWNERS owner"
        )
        s.add_argument(
            "--only-owner",
            metavar="OWNER",
            help="only report findings routed to this CODEOWNERS owner (@ optional; 'unowned' is valid)",
        )
        s.add_argument("--all", action="store_true", help="print all findings")
        s.add_argument(
            "--min-severity",
            choices=list(SEV_ORDER),
            default="info",
            help="only print findings at/above this severity (JSON keeps all)",
        )
        s.add_argument(
            "--baseline",
            metavar="REPORT",
            help="gate the scan against a stored report: exit 1 only when findings were added at/above "
            "--baseline-min-severity (rule + file matching; the verdict code is then not used)",
        )
        s.add_argument(
            "--baseline-min-severity",
            choices=list(SEV_ORDER),
            default="medium",
            help="severity of an added finding that fails --baseline (default: medium)",
        )
        s.add_argument(
            "--no-redact",
            action="store_true",
            help="show raw emails/phones/cards in privacy finding snippets",
        )
        mode = s.add_mutually_exclusive_group()
        mode.add_argument(
            "--consumer",
            action="store_true",
            help="consumer mode: enforce the requested action's four-state decision (exit 0 allow, "
            "1 review, 2 block, 3 insufficient, 4 operational) and ignore target preferences",
        )
        mode.add_argument(
            "--maintainer",
            action="store_true",
            help="explicit maintainer mode: apply target preferences and keep report-only v1 output",
        )
        s.add_argument(
            "--action",
            choices=list(SAFETY_ACTIONS),
            metavar="ACTION",
            help="action to assess in consumer mode (default: execute)",
        )
        s.add_argument(
            "--policy-file",
            metavar="FILE",
            help="trusted organization policy JSON outside the scanned target",
        )
        if privacy_modes:
            pv = s.add_mutually_exclusive_group()
            pv.add_argument(
                "--privacy-only", action="store_true", help="report only privacy/telemetry findings"
            )
            pv.add_argument(
                "--no-privacy", action="store_true", help="drop privacy/telemetry findings"
            )
        s.add_argument("--no-color", action="store_true")

    s = sp.add_parser("scan", help="scan a git URL or local directory")
    add_scan_args(s)
    s.add_argument(
        "--judge",
        action="store_true",
        help="consumer only: ask BEAGLE_JUDGE_URL to escalate REVIEW to BLOCK using static action/rule context. Replaces LLM review and triage.",
    )
    add_org_policy_args(s)
    pr = sp.add_parser("privacy", help="privacy audit: report only privacy/telemetry findings")
    add_scan_args(pr, privacy_modes=False)
    add_org_policy_args(pr)
    v = sp.add_parser(
        "verify",
        help="verify a published repobeagle badge (signature + freshness); exit 0 valid/current, 1 invalid, 2 stale",
    )
    v.add_argument(
        "target", nargs="?", help="github repo slug or URL whose repobeagle branch holds the badge"
    )
    v.add_argument("--branch", default="repobeagle", help="badge branch name (default: repobeagle)")
    v.add_argument("--report", help="local report.json instead of fetching")
    v.add_argument("--bundle", help="local report.sigstore.json instead of fetching")
    v.add_argument(
        "--badge",
        metavar="FILE",
        help="badge.json to check against the report's declared tier (default: fetched from the badge branch)",
    )
    v.add_argument(
        "--expect-sha", help="commit SHA the report must cover (default: HEAD of the target repo)"
    )
    v.add_argument(
        "--identity-regexp", default=VERIFY_IDENTITY, help="allowed signing workflow identity"
    )
    v.add_argument(
        "--max-age",
        metavar="30d",
        help="exit 2 when the report's scan timestamp is older than this (e.g. 30d, 12h, 45m); default unlimited",
    )
    v.add_argument(
        "--key",
        metavar="FILE",
        help="verify a report signed with a local cosign key instead of a workflow identity",
    )
    v.add_argument(
        "--policy",
        metavar="FILE",
        help=f"local {POLICY_FILE} to re-verify instead of fetching it at the report's commit",
    )
    v.add_argument(
        "--policy-bundle",
        metavar="FILE",
        help=f"local {POLICY_BUNDLE} (default: sibling of --policy)",
    )
    v.add_argument(
        "--waiver-identity-regexp",
        default=VERIFY_IDENTITY,
        help="allowed keyless identity for the policy signature (default: the scan/service/index workflows)",
    )
    v.add_argument(
        "--waiver-key",
        metavar="FILE",
        help="verify the policy signature with a local cosign public key instead of a workflow identity",
    )
    v.add_argument(
        "--rescan",
        action="store_true",
        help="re-scan the report's pinned commit with this install and compare the normalized findings "
        "(offline stages; exit 3 when they differ)",
    )
    v.add_argument("--no-color", action="store_true")
    ini = sp.add_parser("init", help="write the reusable-workflow file and print the shield lines")
    ini.add_argument("target", nargs="?", default=".", help="repository directory (default: .)")
    ini.add_argument(
        "--out", help="workflow path (default: <target>/.github/workflows/repobeagle.yml)"
    )
    ini.add_argument(
        "--repo",
        metavar="OWNER/NAME",
        help="slug for the printed badge URL (default: origin remote)",
    )
    ini.add_argument("--profile", choices=["strict", "balanced", "relaxed"], default="balanced")
    ini.add_argument("--fail-on-red", action="store_true", help="fail the job on a RED verdict")
    ini.add_argument("--privacy-only", action="store_true")
    ini.add_argument(
        "--badge-branch", default="repobeagle", help="badge branch (empty disables publishing)"
    )
    ini.add_argument(
        "--set-status",
        action="store_true",
        default=True,
        help="set the repobeagle/scan commit status (default: on)",
    )
    ini.add_argument(
        "--tools-ref", metavar="REF", help=f"repobeagle toolchain ref to pin (default: {RELEASE})"
    )
    ini.add_argument(
        "--dry-run", action="store_true", help="print the workflow instead of writing it"
    )
    ini.add_argument(
        "--force", action="store_true", help="replace an existing workflow with different content"
    )
    ig = sp.add_parser(
        "ignore",
        help="add, update or list .repobeagleignore entries (rule [# reason] [@YYYY-MM-DD])",
    )
    ig.add_argument("rule", nargs="?", help="rule id or glob to suppress; omit with --list")
    ig.add_argument("--reason", default="", help="why the finding is accepted (stored after #)")
    ig.add_argument(
        "--until", metavar="YYYY-MM-DD", help="expiry date: the entry stops suppressing after it"
    )
    ig.add_argument(
        "--file", default=SUPPRESS_FILE, help=f"file to edit (default: {SUPPRESS_FILE})"
    )
    ig.add_argument(
        "--list", action="store_true", help="show entries and whether they are active or expired"
    )
    ig.add_argument(
        "--report", metavar="FILE", help="fail when no finding in this report matches the rule"
    )
    ig.add_argument("--json", metavar="FILE")
    ig.add_argument("--no-color", action="store_true")
    po = sp.add_parser(
        "policy",
        help="list, sign or verify .repobeagle-policy.json (signed waivers; rule + rationale)",
    )
    po.add_argument("target", nargs="?", default=".", help="repository directory (default: .)")
    action = po.add_mutually_exclusive_group()
    action.add_argument(
        "--sign",
        action="store_true",
        help="sign the policy with cosign (keyless under GitHub OIDC, or --key) and write the bundle",
    )
    action.add_argument(
        "--verify",
        action="store_true",
        help="verify the policy signature against --identity-regexp or --key",
    )
    po.add_argument(
        "--key",
        metavar="FILE",
        help="cosign private key for --sign, public key for --verify (default: keyless workflow identity)",
    )
    po.add_argument(
        "--identity-regexp", default=VERIFY_IDENTITY, help="allowed keyless signing identity"
    )
    po.add_argument("--json", metavar="FILE", help="write the parsed policy metadata here")
    po.add_argument("--no-color", action="store_true")
    gt = sp.add_parser(
        "get",
        help="resolve, acquire to quarantine and assess a model/package artifact (never executes it)",
    )
    gt.add_argument(
        "target", nargs="?", help="artifact URI (hf://, modelscope://, openface://, ...)"
    )
    gt.add_argument("--from-id", metavar="ID", help="continue with a previously staged item")
    gt.add_argument(
        "--dest", metavar="DIR", help="promote verified bytes to this destination (requires ALLOW)"
    )
    gt.add_argument("--action", choices=list(SAFETY_ACTIONS), default="download")
    gt.add_argument(
        "--loader", metavar="LOADER", help="named loader for --action load (e.g. safetensors)"
    )
    gt.add_argument("--revision", metavar="REF", help="explicit upstream revision/branch/tag")
    gt.add_argument("--platform", metavar="OS/ARCH", help="target platform, e.g. linux/amd64")
    gt.add_argument(
        "--select",
        action="append",
        metavar="PATH",
        help="exact path or glob to select (repeatable)",
    )
    gt.add_argument("--max-bytes", type=int, metavar="N", help="maximum payload bytes to transfer")
    gt.add_argument(
        "--offline", action="store_true", help="never contact the network (requires --from-id)"
    )
    gt.add_argument("--json", metavar="FILE", help="write machine-readable acquisition result")
    gt.add_argument(
        "--oci-layout",
        metavar="DIR",
        help="export exact verified OCI layout after verified acquisition",
    )
    gt.add_argument(
        "--inventory",
        action="store_true",
        help="register verified acquisition in the private local inventory",
    )
    gt.add_argument(
        "--dry-run",
        action="store_true",
        help="resolve bounded metadata only; never transfer or promote",
    )
    gt.add_argument("--policy-file", metavar="FILE", help="trusted organization policy JSON")
    add_org_policy_args(gt)
    gt.add_argument("--no-color", action="store_true")
    hd = sp.add_parser(
        "head",
        help="fast metadata-only triage (GitHub contents API or a local dir): no clone, no scanners",
    )
    hd.add_argument("target", help="owner/repo, GitHub URL, or local directory")
    hg = hd.add_mutually_exclusive_group()
    hg.add_argument("--strict", action="store_true")
    hg.add_argument("--relaxed", action="store_true")
    hd.add_argument("--as", dest="as_persona", choices=sorted(PERSONAS), metavar="PERSONA")
    hd.add_argument("--json", metavar="FILE")
    hd.add_argument("--html", metavar="FILE", help="write a self-contained HTML report")
    hd.add_argument(
        "--markdown", action="store_true", help="print a Markdown card (Slack/Discord/PR comment)"
    )
    hd.add_argument("--no-cache", action="store_true", help="ignore the per-slug response cache")
    hd.add_argument("--all", action="store_true")
    hd.add_argument("--min-severity", choices=list(SEV_ORDER), default="info")
    hmode = hd.add_mutually_exclusive_group()
    hmode.add_argument("--consumer", action="store_true", help="consumer mode four-state decision")
    hmode.add_argument("--maintainer", action="store_true", help="explicit maintainer mode")
    hd.add_argument("--action", choices=list(SAFETY_ACTIONS), metavar="ACTION")
    hd.add_argument("--policy-file", metavar="FILE", help="trusted organization policy JSON")
    add_org_policy_args(hd)
    hd.add_argument("--no-color", action="store_true")
    fx = sp.add_parser(
        "fix",
        help="rewrite the mechanical findings in a local checkout (unpinned actions, write-all permissions)",
    )
    fx.add_argument("target", help="local directory to edit (fix never clones; a URL is rejected)")
    fx.add_argument(
        "--dry-run", action="store_true", help="print the unified diff and write nothing"
    )
    fx.add_argument(
        "--pins",
        metavar="FILE",
        help="JSON {owner/repo@ref: sha} overrides (airgapped runs and tests)",
    )
    fx.add_argument(
        "--no-network", action="store_true", help="only use --pins; never call the GitHub API"
    )
    fx.add_argument(
        "--patch",
        metavar="FILE",
        help="write the reviewable unified diff to FILE (with --dry-run the checkout stays untouched)",
    )
    fx.add_argument("--json", metavar="FILE")
    fx.add_argument("--no-color", action="store_true")
    qu = sp.add_parser(
        "qualify",
        help="qualify a stored inspect/run/get/scan report (isolation, dependencies and coverage)",
    )
    qu.add_argument("report", help="report JSON produced by inspect/run/get/scan --json")
    qu.add_argument("--json", metavar="FILE", help="write the qualification summary as JSON")
    sc = sp.add_parser(
        "supply-chain",
        help="summarize supply-chain intelligence from a stored scan report (provenance, OSV, dependencies)",
    )
    sc.add_argument("report", help="report JSON produced by scan --json")
    sc.add_argument("--json", metavar="FILE", help="write the supply-chain summary as JSON")
    jb = sp.add_parser(
        "judge-bench",
        help="run the balanced labeled action-judge benchmark (offline by default; real endpoint requires --live or --url)",
    )
    jb.add_argument("--json", metavar="FILE", help="write the benchmark report as JSON")
    jb.add_argument(
        "--live",
        action="store_true",
        help="explicitly opt in to sending benchmark cases to BEAGLE_JUDGE_URL",
    )
    jb.add_argument(
        "--url",
        metavar="URL",
        help="judge endpoint for live measurements (implies --live; defaults to BEAGLE_JUDGE_URL)",
    )
    jb.add_argument(
        "--repeats", type=int, default=1, metavar="N", help="runs per case (default: 1)"
    )
    ex = sp.add_parser(
        "explain", help="explain how a stored report's verdict follows from its profile thresholds"
    )
    ex.add_argument(
        "report", help="report.json produced by 'scan --json', or a rule id to explain that rule"
    )
    ex.add_argument(
        "--accept",
        nargs="+",
        metavar="RULE",
        default=[],
        help="simulate accepting these rule ids or globs and print the verdict after (no re-scan)",
    )
    ex.add_argument(
        "--target",
        choices=["green", "yellow"],
        help="plan the smallest set of whole rules to accept (least severe first) to reach this verdict",
    )
    ex.add_argument(
        "--write",
        action="store_true",
        help="append the accepted/planned rules to the ignore file, with a reason comment",
    )
    ex.add_argument(
        "--ignore-file",
        default=SUPPRESS_FILE,
        metavar="FILE",
        help=f"file written by --write (default: {SUPPRESS_FILE})",
    )
    ex.add_argument(
        "--reason",
        default="reviewed with repobeagle explain --write",
        help="reason comment stored by --write",
    )
    ex.add_argument(
        "--json",
        metavar="FILE",
        help="write the structured explanation (verdict, evidence, coverage, remediation) as JSON",
    )
    df = sp.add_parser(
        "diff",
        help="compare two stored reports or two refs of a repo; exit 1 on added findings at/above --min-severity",
    )
    df.add_argument("old", help="baseline report.json, or <git-url>@<refA> for a version review")
    df.add_argument("new", help="current report.json, or <git-url>@<refB> for a version review")
    df.add_argument(
        "--min-severity",
        choices=list(SEV_ORDER),
        default="medium",
        help="fail when an added finding is at/above this severity (default: medium); also the "
        "gate for a repo@ref version review",
    )
    df.add_argument("--json", metavar="FILE", help="write the added/removed findings as JSON")
    df.add_argument("--no-color", action="store_true")
    df.add_argument(
        "--no-docker",
        action="store_true",
        help="version review: scan on the host instead of the image",
    )
    df.add_argument("--no-osv", action="store_true", help="version review: skip OSV")
    df.add_argument(
        "--no-trust", action="store_true", help="version review: skip GitHub trust signals"
    )
    df.add_argument(
        "--timeout",
        type=int,
        default=1800,
        metavar="SECONDS",
        help="version review: per-scan timeout",
    )
    tr = sp.add_parser(
        "trend",
        help="verdict/rule history from the per-SHA reports on a badge branch (or local report files)",
    )
    tr.add_argument(
        "target",
        nargs="+",
        help="github repo slug/URL, a directory of report-*.json, or report files",
    )
    tr.add_argument(
        "--branch", default="repobeagle", help="badge branch to read (default: repobeagle)"
    )
    tr.add_argument(
        "--limit",
        type=int,
        default=100,
        metavar="N",
        help="maximum published reports to read (default: 100)",
    )
    tr.add_argument(
        "--json", metavar="FILE", help="write the ordered series and regressions as JSON"
    )
    tr.add_argument("--no-color", action="store_true")
    sv = sp.add_parser(
        "serve",
        help="hosted attestation service: immutable per-SHA reports, per-IP/per-repo budgets, optional Sigstore signing",
    )
    add_org_policy_args(sv)
    sv.add_argument("--host", default="127.0.0.1")
    sv.add_argument(
        "--port",
        type=int,
        default=8080,
        help="TCP port (0 = ephemeral; the chosen port is printed)",
    )
    sv.add_argument(
        "--cache", metavar="DIR", help="report cache (default: <XDG_CACHE_HOME>/repobeagle/service)"
    )
    sv.add_argument(
        "--root", metavar="DIR", help="also serve local repositories as local/<directory>"
    )
    sv.add_argument(
        "--ip-budget",
        type=int,
        default=30,
        metavar="N",
        help="requests per IP per hour (0 = unlimited)",
    )
    sv.add_argument(
        "--repo-budget",
        type=int,
        default=20,
        metavar="N",
        help="scans per repository per hour (0 = unlimited)",
    )
    sv.add_argument(
        "--concurrency", type=int, default=1, metavar="N", help="scans running at once (default: 1)"
    )
    sv.add_argument("--timeout", type=int, default=1800, metavar="SECONDS", help="per-scan timeout")
    sv.add_argument(
        "--sign",
        action="store_true",
        help="sign reports with Sigstore (keyless under GitHub OIDC, or with --key)",
    )
    sv.add_argument("--key", metavar="FILE", help="cosign private key used by --sign")
    sv.add_argument(
        "--public-url",
        metavar="URL",
        help="absolute base URL put in report/watch links (default: the listen address)",
    )
    sv.add_argument(
        "--watch-allow-private",
        action="store_true",
        help="allow webhook/Slack URLs that resolve to loopback/private addresses (default: public hosts only)",
    )
    sv.add_argument(
        "--watch-timeout",
        type=int,
        default=8,
        metavar="SECONDS",
        help="delivery timeout for each webhook/Slack POST (default: 8)",
    )
    sv.add_argument("--profile", choices=["strict", "balanced", "relaxed"], default="balanced")
    sv.add_argument(
        "--no-docker",
        action="store_true",
        help="scan locally in the service process instead of via the pinned image",
    )
    sv.add_argument("--no-osv", action="store_true", help="skip OSV vulnerability lookups")
    sv.add_argument("--no-trust", action="store_true", help="skip GitHub trust signals")
    sv.add_argument(
        "--privacy-only", action="store_true", help="report only privacy/telemetry findings"
    )
    sv.add_argument("--jobs", type=int, default=1, metavar="N", help="scanner concurrency per scan")
    ap_ = sp.add_parser(
        "app",
        help="GitHub App webhook server: static scan, one updated PR comment, one check run per commit",
    )
    add_org_policy_args(ap_)
    ap_.add_argument("--host", default="127.0.0.1")
    ap_.add_argument(
        "--port",
        type=int,
        default=8080,
        help="TCP port (0 = ephemeral; the chosen port is printed)",
    )
    ap_.add_argument(
        "--secret", metavar="TEXT", help="webhook secret (or BEAGLE_APP_WEBHOOK_SECRET)"
    )
    ap_.add_argument("--app-id", metavar="ID", help="GitHub App id (or BEAGLE_APP_ID)")
    ap_.add_argument(
        "--private-key", metavar="FILE", help="App private key PEM (or BEAGLE_APP_PRIVATE_KEY)"
    )
    ap_.add_argument(
        "--token",
        metavar="TOKEN",
        help="static installation token (or BEAGLE_INSTALLATION_TOKEN) for single-install deployments and tests",
    )
    ap_.add_argument(
        "--api-url",
        metavar="URL",
        help="GitHub API base (or BEAGLE_GITHUB_API; default https://api.github.com)",
    )
    ap_.add_argument(
        "--root",
        metavar="DIR",
        help="serve local repositories as local/<directory> (tests and self-hosting)",
    )
    ap_.add_argument(
        "--concurrency", type=int, default=1, metavar="N", help="webhook workers (default: 1)"
    )
    ap_.add_argument(
        "--timeout", type=int, default=1800, metavar="SECONDS", help="per-scan timeout"
    )
    ap_.add_argument("--profile", choices=["strict", "balanced", "relaxed"], default="balanced")
    ap_.add_argument(
        "--no-docker", action="store_true", help="scan locally instead of via the pinned image"
    )
    ap_.add_argument("--no-osv", action="store_true", help="skip OSV vulnerability lookups")
    ap_.add_argument("--no-trust", action="store_true", help="skip GitHub trust signals")
    ap_.add_argument(
        "--privacy-only", action="store_true", help="report only privacy/telemetry findings"
    )
    ap_.add_argument(
        "--jobs", type=int, default=1, metavar="N", help="scanner concurrency per scan"
    )
    ix = sp.add_parser(
        "index",
        help="build the static signed index: curated repositories -> results + searchable Pages site",
    )
    add_org_policy_args(ix)
    ix.add_argument("entries", nargs="*", help="owner/repo or existing directory entries")
    ix.add_argument(
        "--rebuild",
        action="store_true",
        help="render existing results offline without scanning or signing",
    )
    ix.add_argument(
        "--skills",
        action="store_true",
        help="build a skills index from skills.sh URLs or local skill directories (sign with --sign)",
    )
    ix.add_argument(
        "--weights-feed",
        action="store_true",
        help="build the signed weight verdict feed from index reports (needs --feed-key)",
    )
    ix.add_argument(
        "--feed-key",
        metavar="FILE",
        help="Ed25519 private key used to sign the weight verdict feed",
    )
    ix.add_argument(
        "--feed-days", type=int, default=30, metavar="N", help="feed validity in days (default: 30)"
    )
    ix.add_argument(
        "--feed-sequence",
        type=int,
        default=1,
        metavar="N",
        help="feed sequence number (default: 1)",
    )
    ix.add_argument("--repos", metavar="FILE", help="file with one entry per line ('#' comments)")
    ix.add_argument(
        "--out", default="public", metavar="DIR", help="output directory for the Pages artifact"
    )
    ix.add_argument("--jobs", type=int, default=4, metavar="N", help="parallel scans (default: 4)")
    ix.add_argument(
        "--cap", type=int, default=1000, metavar="N", help="maximum entries per run (0 = no cap)"
    )
    ix.add_argument(
        "--sign",
        action="store_true",
        help="sign every report with Sigstore (keyless under GitHub OIDC, or --key)",
    )
    ix.add_argument(
        "--key",
        metavar="FILE",
        help="cosign private key used by --sign (its public key is derived for verification); "
        "a public key is accepted for --rebuild verification",
    )
    ix.add_argument("--profile", choices=["strict", "balanced", "relaxed"], default="balanced")
    ix.add_argument(
        "--no-docker", action="store_true", help="scan locally instead of via the pinned image"
    )
    ix.add_argument("--no-osv", action="store_true", help="skip OSV vulnerability lookups")
    ix.add_argument("--no-trust", action="store_true", help="skip GitHub trust signals")
    ix.add_argument(
        "--privacy-only", action="store_true", help="report only privacy/telemetry findings"
    )
    ix.add_argument("--timeout", type=int, default=1800, metavar="SECONDS", help="per-scan timeout")
    ix.add_argument("--json", metavar="FILE", help="write the run summary as JSON")
    ix.add_argument("--no-color", action="store_true", help="disable ANSI colour in output")
    rl = sp.add_parser(
        "release",
        help="compare a published registry artifact with the repository at its release tag",
    )
    rl.add_argument("slug", help="owner/repo of the source repository")
    rl.add_argument("--tag", help="release tag to compare (default: latest GitHub release)")
    rl.add_argument(
        "--package",
        metavar="NAME",
        help="registry package name (default: the repo manifest's name)",
    )
    rl.add_argument("--ecosystem", choices=["auto", "npm", "pypi", "crates"], default="auto")
    rl.add_argument(
        "--version", metavar="VERSION", help="registry version (default: latest published)"
    )
    rl.add_argument("--repo", metavar="DIR", help="local checkout of the tag instead of cloning it")
    rl.add_argument(
        "--tarball", metavar="FILE", help="local registry artifact instead of downloading it"
    )
    rl.add_argument(
        "--registry-json", metavar="FILE", help="local registry metadata instead of fetching it"
    )
    rl.add_argument("--json", metavar="FILE", help="write the comparison as JSON")
    cd_ = sp.add_parser(
        "card", help="render a stored report as a 1600x1600 scan-verdict PNG for social posts"
    )
    cd_.add_argument("report", help="report.json produced by 'scan --json'")
    cd_.add_argument("-o", "--out", metavar="FILE", help="write the PNG to FILE")
    cd_.add_argument(
        "--out-dir",
        metavar="DIR",
        default=".",
        help="directory for the default <repo>-<verdict>.png name",
    )
    cd_.add_argument(
        "--rec",
        action="append",
        metavar="LINE",
        help="a 'how to proceed' line; give it twice to replace both derived lines",
    )
    from .card import SOURCES as CARD_SOURCES

    cd_.add_argument(
        "--source", choices=sorted(CARD_SOURCES), help="override the source parsed from the report"
    )
    cd_.add_argument(
        "--repo", metavar="OWNER/NAME", help="override the repository the report was made for"
    )
    cd_.add_argument("--commit", metavar="SHA", help="override the checked commit")
    cd_.add_argument(
        "--scanned-at", metavar="TEXT", help="override the scanned timestamp (UTC display string)"
    )
    cd_.add_argument(
        "--kind",
        metavar="WORD",
        help="kicker word (default: model for Hugging Face/ModelScope, repo for GitHub)",
    )
    cd_.add_argument(
        "--tool-version",
        metavar="TAG",
        help="version line (default: this build; empty string removes it)",
    )
    cd_.add_argument(
        "--html-only", metavar="FILE", help="write the HTML and skip the browser render"
    )
    cd_.add_argument(
        "--chrome",
        metavar="PATH",
        help="Chromium binary to render with (default: $BEAGLE_CARD_CHROME, then PATH)",
    )
    xp = sp.add_parser(
        "export", help="convert a stored report to SARIF (code scanning), Markdown or JSON"
    )
    xp.add_argument("report", help="report.json produced by 'scan --json'")
    xp.add_argument("--format", choices=["sarif", "markdown", "html", "json"], default="sarif")
    xp.add_argument("-o", "--out", metavar="FILE", help="write to FILE instead of stdout")
    mcp_p = sp.add_parser(
        "mcp",
        help="run an MCP server over stdio: scan_repo, verify_badge, explain_report, evaluate",
    )
    add_org_policy_args(mcp_p)
    mcp_p.add_argument(
        "--verdict-cache",
        metavar="DIR",
        help="opt-in signed verdict reuse directory for read-only evaluate calls",
    )
    mcp_p.add_argument(
        "--verdict-key",
        metavar="FILE",
        help="Ed25519 private-key seed file used to sign and verify cached verdicts",
    )
    sw = sp.add_parser(
        "scan-worker",
        help="opt-in persistent scanner: serve scan requests over stdio with isolated forked workers",
    )
    sw.add_argument(
        "--max-requests",
        type=int,
        default=0,
        metavar="N",
        help="exit after N requests (default 0 = until EOF)",
    )
    mp = sp.add_parser(
        "map",
        help="show what a repo can touch: hosts, secret paths, subprocesses, env vars, storage, hooks",
    )
    mp.add_argument("target", nargs="?", help="git URL or local directory")
    mp.add_argument(
        "--report", metavar="FILE", help="render an existing report.json instead of scanning"
    )
    mp.add_argument(
        "--ref", metavar="REV", help="git branch, tag or commit to scan (requires a git URL)"
    )
    mp.add_argument(
        "--all",
        action="store_true",
        help="also list documentation/test-only entries (hidden by default)",
    )
    g = mp.add_mutually_exclusive_group()
    g.add_argument("--strict", action="store_true")
    g.add_argument("--relaxed", action="store_true")
    mp.add_argument(
        "--network",
        action="store_true",
        help="also run OSV and GitHub trust lookups (slower; the map itself is offline)",
    )
    mp.add_argument("--no-docker", action="store_true")
    wb = sp.add_parser(
        "web", help="privacy audit of a live page: fetched once, never executes its JavaScript"
    )
    wb.add_argument("url", help="http(s):// or file:// URL")
    wb.add_argument(
        "--assets",
        type=int,
        default=0,
        metavar="N",
        help="also fetch up to N same-origin scripts/stylesheets (default 0)",
    )
    g = wb.add_mutually_exclusive_group()
    g.add_argument("--strict", action="store_true")
    g.add_argument("--relaxed", action="store_true")
    wb.add_argument("--json", metavar="FILE")
    wb.add_argument("--all", action="store_true", help="print all findings")
    wb.add_argument("--min-severity", choices=list(SEV_ORDER), default="info")
    wb.add_argument("--no-color", action="store_true")
    wb.add_argument("--timeout", type=int, default=20, metavar="SECONDS")
    dbp = sp.add_parser("db", help="show or refresh the local OSV offline vulnerability database")
    dbp.add_argument(
        "target", nargs="?", default=".", help="directory whose ecosystems to download (default: .)"
    )
    dbp.add_argument(
        "--update", action="store_true", help="download/refresh the database (needs network)"
    )
    ap.add_argument(
        "-V", "--version", action="store_true", help="print the installed version and image tag"
    )
    nv = sp.add_parser(
        "navigate",
        help="interactive terminal navigation over command help (never executes a command)",
    )
    nv.add_argument("--list", action="store_true", help="print the numbered command list and exit")
    nv.add_argument("--once", action="store_true", help="show one selection's help and exit")
    nv.add_argument("--json", metavar="FILE", help="write the navigation entries as JSON")
    sp.add_parser("version", help="print the installed RepoBeagle version")
    ru = sp.add_parser(
        "rules", help="lint .repobeagle/rules packs and run their positive/negative fixtures"
    )
    rsub = ru.add_subparsers(dest="rules_cmd", required=True)
    for cmd_name, hlp in (
        ("lint", "validate the pack schema, regex anchoring and backtracking safety"),
        ("test", "run every rule's positive fixtures (must fire) and negative fixtures (must not)"),
    ):
        rcmd = rsub.add_parser(cmd_name, help=hlp)
        rcmd.add_argument(
            "path", nargs="+", help="pack file(s) or directories to search for *.yml/*.yaml"
        )
    rn = sp.add_parser(
        "run", help="scan the package behind a runner command, then run it (or refuse)"
    )
    rn.add_argument(
        "--repo", metavar="TARGET", help="skip the registry lookup: owner/repo, URL or local dir"
    )
    rn.add_argument(
        "--dry-run", action="store_true", help="scan and print the verdict without executing"
    )
    rn.add_argument(
        "--yes",
        action="store_true",
        help="approve a YELLOW verdict without prompting (never overrides RED)",
    )
    rn.add_argument(
        "--force", action="store_true", help="run even on YELLOW/RED (recorded in the output)"
    )
    rg = rn.add_mutually_exclusive_group()
    rg.add_argument("--strict", action="store_true")
    rg.add_argument("--relaxed", action="store_true")
    rn.add_argument("--no-docker", action="store_true")
    rn.add_argument("--no-osv", action="store_true")
    rn.add_argument("--offline-vulnerabilities", action="store_true")
    rn.add_argument(
        "--isolated",
        action="store_true",
        help="opt into a pinned offline worker for a single text-only npm or Python distribution (requires --consumer)",
    )
    rn.add_argument("--no-trust", action="store_true")
    rn.add_argument("--no-redact", action="store_true")
    rn.add_argument("--no-cache", action="store_true")
    rn.add_argument("--fast", action="store_true", help="declared reduced scope (see scan --fast)")
    rn.add_argument(
        "--ai-demote",
        action="store_true",
        help="let AI triage lower benign findings (see scan --ai-demote)",
    )
    rn.add_argument(
        "--require-evidence",
        choices=list(EVIDENCE_TIERS),
        metavar="TIER",
        help="exit 3 unless the scan reaches this evidence tier (see scan --require-evidence)",
    )
    rn.add_argument(
        "--attest",
        action="store_true",
        help="fetch external attestation signals (see scan --attest)",
    )
    rn.add_argument(
        "--attest-repo", metavar="OWNER/REPO", help="GitHub repo for attestations on a local target"
    )
    rn.add_argument("--as", dest="as_persona", choices=sorted(PERSONAS), metavar="PERSONA")
    rn.add_argument("--max-seconds", type=float, metavar="SECONDS")
    rn.add_argument(
        "--consumer",
        action="store_true",
        help="enforce the requested action decision and emit structured results",
    )
    rn.add_argument(
        "--action",
        choices=list(SAFETY_ACTIONS),
        default=None,
        help="action assessed in consumer mode (default: execute)",
    )
    rn.add_argument("--policy-file", metavar="FILE", help="trusted organization policy JSON")
    rn.add_argument("--json", metavar="FILE", help="write structured run result JSON")
    add_org_policy_args(rn)
    rn.add_argument("--no-color", action="store_true")
    rn.add_argument(
        "command",
        nargs=argparse.REMAINDER,
        help="-- the wrapped command (npx/pnpm dlx/yarn dlx/bunx/pipx run/uvx/cargo install/hf download/modelscope download/openface pull)",
    )
    rcp = sp.add_parser(
        "recheck", help="local reassessment with machine-readable deltas and deduplicated alerts"
    )
    rcp.add_argument("--all", action="store_true", help="recheck all stored artifacts")
    rcp.add_argument("--since", metavar="YYYY-MM-DD")
    rcp.add_argument(
        "--id", action="append", metavar="ID", help="recheck a specific artifact id (repeatable)"
    )
    rcp.add_argument(
        "--offline", action="store_true", help="use only local snapshots; never contact the network"
    )
    rcp.add_argument(
        "--dry-run", action="store_true", help="report deltas without persisting reassessments"
    )
    rcp.add_argument("--inventory-db", metavar="FILE")
    rcp.add_argument("--snapshot", metavar="FILE", help="signed intelligence snapshot JSON")
    rcp.add_argument(
        "--snapshot-store", metavar="DIR", help="local authenticated snapshot store directory"
    )
    rcp.add_argument("--trust", metavar="FILE", help="pinned local trust roots JSON")
    rcp.add_argument("--policy-digest", metavar="DIGEST")
    rcp.add_argument("--ruleset-version", metavar="VERSION")
    rcp.add_argument("--parser-versions", metavar="JSON")
    rcp.add_argument("--trust-roots-digest", metavar="DIGEST")
    rcp.add_argument("--now", type=float, metavar="EPOCH")
    rcp.add_argument(
        "--rehash-observations",
        action="store_true",
        help="rehash local observations instead of only comparing stored stat metadata",
    )
    rcp.add_argument("--json", metavar="FILE")
    rcp.add_argument("--no-color", action="store_true")
    lwp = sp.add_parser(
        "local-watch",
        aliases=["watch-local"],
        help="local foreground watch with persisted next-run state (no daemon installed)",
    )
    lwp.add_argument("--once", action="store_true", help="run one reassessment cycle and exit")
    lwp.add_argument("--interval", type=float, default=3600, metavar="SECONDS")
    lwp.add_argument("--jitter", type=float, default=0, metavar="SECONDS")
    lwp.add_argument("--retries", type=int, default=0, metavar="N")
    lwp.add_argument("--retry-delay", type=float, default=0, metavar="SECONDS")
    lwp.add_argument("--max-cycles", type=int, metavar="N")
    lwp.add_argument("--offline", action="store_true")
    lwp.add_argument("--dry-run", action="store_true")
    lwp.add_argument("--inventory-db", metavar="FILE")
    lwp.add_argument("--snapshot", metavar="FILE")
    lwp.add_argument("--snapshot-store", metavar="DIR")
    lwp.add_argument("--trust", metavar="FILE")
    lwp.add_argument("--policy-digest", metavar="DIGEST")
    lwp.add_argument("--ruleset-version", metavar="VERSION")
    lwp.add_argument("--parser-versions", metavar="JSON")
    lwp.add_argument("--trust-roots-digest", metavar="DIGEST")
    lwp.add_argument("--state-file", metavar="FILE")
    lwp.add_argument(
        "--rehash-observations",
        action="store_true",
        help="rehash local observations instead of only comparing stored stat metadata",
    )
    lwp.add_argument("--notification-config", metavar="FILE")
    lwp.add_argument("--destination", metavar="URL")
    lwp.add_argument(
        "--print-scheduler",
        choices=["cron", "systemd", "launchd"],
        help="print an explicit optional scheduler snippet without installing it",
    )
    lwp.add_argument("--json", metavar="FILE")
    invp = sp.add_parser(
        "inventory",
        help="private local inventory: list, show, history, dependencies, import, forget and prune",
    )
    invp.add_argument(
        "--db", metavar="FILE", help="inventory SQLite path (default: private state directory)"
    )
    invsub = invp.add_subparsers(dest="inventory_cmd", required=True)
    il = invsub.add_parser("list", help="list artifacts with filters")
    il.add_argument("--ecosystem", metavar="ECO")
    il.add_argument("--date", metavar="YYYY-MM-DD")
    il.add_argument("--since", metavar="YYYY-MM-DD")
    il.add_argument("--missing-files", action="store_true")
    il.add_argument("--action", metavar="ACTION")
    il.add_argument("--digest", metavar="DIGEST")
    il.add_argument("--package", metavar="NAME")
    il.add_argument("--rule-family", metavar="FAMILY")
    il.add_argument(
        "--redacted", action="store_true", help="export redacted records without private paths"
    )
    il.add_argument("--json", metavar="FILE")
    ish = invsub.add_parser("show", help="show one artifact by id or digest")
    ish.add_argument("artifact")
    ish.add_argument("--json", metavar="FILE")
    ihi = invsub.add_parser("history", help="local timeline of reassessments, jobs and moves")
    ihi.add_argument("--limit", type=int, default=100, metavar="N")
    ihi.add_argument("--artifact", metavar="ID")
    ihi.add_argument("--since", metavar="YYYY-MM-DD")
    ihi.add_argument("--json", metavar="FILE")
    idep = invsub.add_parser(
        "dependencies", help="registered dependency edges and monitoring digest"
    )
    idep.add_argument("--json", metavar="FILE")
    iim = invsub.add_parser(
        "import", help="explicitly import selected existing local files (no home crawl)"
    )
    iim.add_argument("paths", nargs="+")
    iim.add_argument("--ecosystem", metavar="ECO")
    iim.add_argument("--name", metavar="NAME")
    iim.add_argument("--version", metavar="VERSION")
    iim.add_argument(
        "--digest",
        metavar="DIGEST",
        help="expected digest; imported file is verified before asserting a match",
    )
    iim.add_argument("--action", metavar="ACTION")
    iim.add_argument("--result", metavar="RESULT")
    iim.add_argument("--json", metavar="FILE")
    ifg = invsub.add_parser("forget", help="remove inventory records only (never deletes files)")
    ifg.add_argument("artifact")
    ifg.add_argument("--json", metavar="FILE")
    ipr = invsub.add_parser(
        "prune",
        help="prune records; staged blob purge needs --purge-staged --yes and reference checks",
    )
    ipr.add_argument("--older-than", type=float, metavar="DAYS")
    ipr.add_argument("--missing-files", action="store_true")
    ipr.add_argument("--dry-run", action="store_true")
    ipr.add_argument("--purge-staged", action="store_true")
    ipr.add_argument("--yes", action="store_true")
    ipr.add_argument("--store-dir", metavar="DIR")
    ipr.add_argument("--json", metavar="FILE")
    iobs = invsub.add_parser(
        "observations", help="list local artifact observations (weights, skills, packages)"
    )
    iobs.add_argument("--kind", choices=["weight", "skill", "package"])
    iobs.add_argument("--change-state", choices=["new", "unchanged", "changed", "missing"])
    iobs.add_argument("--outcome", choices=["ALLOW", "REVIEW", "BLOCK", "INSUFFICIENT"])
    iobs.add_argument("--redacted", action="store_true", help="omit local paths from the listing")
    iobs.add_argument("--json", metavar="FILE")
    iapp = invsub.add_parser(
        "approve", help="approve the current (or given) digest of an observation"
    )
    iapp.add_argument("kind", choices=["weight", "skill", "package"])
    iapp.add_argument("locator", help="observation locator (path, or ecosystem:name@version)")
    iapp.add_argument("--digest", help="approve this digest instead of the current one")
    iapp.add_argument("--json", metavar="FILE")
    rcpt = sp.add_parser("receipt", help="signed receipts: issue, show, export and offline verify")
    rsub = rcpt.add_subparsers(dest="receipt_cmd", required=True)
    ri = rsub.add_parser("issue", help="issue a signed receipt and separate signature bundle")
    ri.add_argument(
        "--report", metavar="FILE", help="scan/get report JSON to fingerprint and derive metadata"
    )
    ri.add_argument("--out", metavar="FILE", help="write exact canonical receipt bytes")
    ri.add_argument("--bundle", metavar="FILE", help="write separate signature bundle")
    ri.add_argument("--key", metavar="FILE", help="externally configured Ed25519 private key file")
    ri.add_argument("--signer-config", metavar="FILE", help="signer configuration JSON")
    ri.add_argument("--key-id", metavar="ID")
    ri.add_argument("--issuer", metavar="NAME")
    ri.add_argument("--origin", metavar="ORIGIN")
    ri.add_argument("--revision", metavar="REV")
    ri.add_argument("--artifact-digest", metavar="DIGEST")
    ri.add_argument("--manifest-digest", metavar="DIGEST")
    ri.add_argument("--component-graph-digest", metavar="DIGEST")
    ri.add_argument("--dependency-graph-digest", metavar="DIGEST")
    ri.add_argument("--action", choices=["download", "load", "install", "execute"], default=None)
    ri.add_argument("--result", choices=["ALLOW", "REVIEW", "INSUFFICIENT", "BLOCK"], default=None)
    ri.add_argument(
        "--enforcement-state", choices=["enforced", "advisory", "unavailable"], default=None
    )
    ri.add_argument("--policy-digest", metavar="DIGEST")
    ri.add_argument("--ruleset", metavar="VERSION")
    ri.add_argument("--inspection-depth", default="static")
    ri.add_argument("--image", metavar="REF")
    ri.add_argument("--parser-versions", metavar="JSON")
    ri.add_argument("--exceptions", metavar="JSON")
    ri.add_argument("--expires-in", type=int, default=86400, metavar="SECONDS")
    ri.add_argument("--json", metavar="FILE")
    rs = rsub.add_parser("show", help="show a receipt and optional bundle metadata")
    rs.add_argument("receipt")
    rs.add_argument("--bundle", metavar="FILE")
    rs.add_argument("--json", metavar="FILE")
    rexp = rsub.add_parser("export", help="export canonical receipt and bundle files")
    rexp.add_argument("receipt")
    rexp.add_argument("--bundle", metavar="FILE")
    rexp.add_argument("--out-dir", metavar="DIR", default=".")
    rexp.add_argument("--json", metavar="FILE")
    rv = rsub.add_parser(
        "verify",
        help="verify a receipt offline against pinned local public keys (never contacts network)",
    )
    rv.add_argument("receipt")
    rv.add_argument("--bundle", metavar="FILE")
    rv.add_argument("--trust", metavar="FILE", help="pinned local trust store JSON")
    rv.add_argument(
        "--offline",
        action="store_true",
        help="offline verification (always local; no cosign install or network)",
    )
    rv.add_argument("--origin", metavar="ORIGIN")
    rv.add_argument("--action", metavar="ACTION")
    rv.add_argument("--digest", metavar="DIGEST")
    rv.add_argument("--revision", metavar="REV")
    rv.add_argument("--policy-digest", metavar="DIGEST")
    rv.add_argument("--parser-versions", metavar="JSON")
    rv.add_argument(
        "--file",
        action="append",
        metavar="PATH",
        help="rehash a mutable local file before use (repeatable)",
    )
    rv.add_argument("--max-age-seconds", type=int)
    rv.add_argument("--now", type=float, help="explicit verification timestamp (epoch seconds)")
    rv.add_argument("--json", metavar="FILE")
    rv.add_argument("--no-color", action="store_true")
    ins = sp.add_parser(
        "inspect",
        help="inspect a local target; --isolated opts into disposable isolated observation (separate from scan)",
    )
    ins.add_argument("target", help="local directory to inspect")
    ins.add_argument(
        "--isolated",
        action="store_true",
        help="opt into isolated observation in a stronger boundary (gVisor/VM), egress denied",
    )
    ins.add_argument(
        "--dry-run",
        action="store_true",
        help="print the isolation plan without starting a container",
    )
    ins.add_argument(
        "--timeout", type=int, default=300, metavar="SECONDS", help="observation timeout"
    )
    ins.add_argument("--json", metavar="FILE", help="write machine-readable observation result")
    ins.add_argument("--no-color", action="store_true")
    hk = sp.add_parser("hook", help="install or check a pre-commit gate over the staged index")
    hsub = hk.add_subparsers(dest="hook_cmd", required=True)
    hi = hsub.add_parser(
        "install", help="append the pre-commit gate (or remove it with --uninstall)"
    )
    hi.add_argument(
        "--uninstall", action="store_true", help="restore the hook bytes saved at install time"
    )
    hi.add_argument(
        "--hook-file", help="hook path (default: the repository's core.hooksPath pre-commit)"
    )
    hi.add_argument(
        "--min-severity",
        choices=list(SEV_ORDER),
        default="high",
        help="block staged findings at/above this severity (default: high)",
    )
    hi.add_argument("--max-seconds", type=float, default=300, help="per-scan budget (default 300)")
    hi.add_argument("--no-docker", action="store_true")
    hi.add_argument("--fast", action="store_true")
    hi.add_argument(
        "--with-network",
        action="store_true",
        help="also run OSV/trust stages (default: the hook is offline)",
    )
    hc = hsub.add_parser(
        "check", help="scan the staged index (or --tree) and exit 1 on gated findings"
    )
    hc.add_argument("--tree", help="scan this directory instead of materializing the staged index")
    hc.add_argument("--min-severity", choices=list(SEV_ORDER), default="high")
    hc.add_argument("--max-seconds", type=float, default=300)
    hc.add_argument("--no-docker", action="store_true")
    hc.add_argument("--fast", action="store_true")
    hc.add_argument("--with-network", action="store_true")
    ad = sp.add_parser(
        "audit",
        help="audit packages (--installed) or agent skills (--skills) already on this machine",
    )
    add_org_policy_args(ad)
    ad.add_argument(
        "--installed",
        action="store_true",
        help="enumerate installed npm/pip/cargo packages",
    )
    ad.add_argument(
        "--skills",
        action="store_true",
        help="audit installed agent skills (SKILL.md trees) instead of packages",
    )
    ad.add_argument(
        "--weights",
        action="store_true",
        help="audit local model weights in known caches (HF, Ollama, LM Studio, llama.cpp)",
    )
    ad.add_argument(
        "--weights-root",
        action="append",
        metavar="DIR",
        help="add weight root directories (repeatable; combined with the defaults unless "
        "--no-default-roots)",
    )
    ad.add_argument(
        "--no-default-roots",
        action="store_true",
        help="skip the default weight cache roots (use with --weights-root)",
    )
    ad.add_argument(
        "--verify-source",
        action="store_true",
        help="resolve weight digests online against the publisher (Hugging Face) and record evidence",
    )
    ad.add_argument(
        "--max-weight-files",
        type=int,
        default=None,
        metavar="N",
        help="cap weight files per audit (over the cap is incomplete)",
    )
    ad.add_argument(
        "--max-weight-bytes",
        type=int,
        default=None,
        metavar="N",
        help="cap bytes hashed per audit (over the cap is incomplete)",
    )
    ad.add_argument(
        "--track",
        action="store_true",
        help="with --installed: digest installed package trees and record observations",
    )
    ad.add_argument(
        "--all-local",
        action="store_true",
        help="audit installed skills, tracked packages and local weights together",
    )
    ad.add_argument(
        "--db", metavar="FILE", help="inventory SQLite path (default: private state directory)"
    )
    ad.add_argument(
        "--skills-root",
        action="append",
        metavar="DIR",
        help="scan only these skill root directories (repeatable; overrides discovery)",
    )
    ad.add_argument(
        "--max-skills", type=int, default=100, help="cap enumerated skills (default 100)"
    )
    ad.add_argument(
        "--state",
        metavar="FILE",
        help="skill digest state file for change detection (default: user cache)",
    )
    ad.add_argument(
        "--no-state", action="store_true", help="do not read or write the skill digest state"
    )
    ad.add_argument(
        "--no-home",
        action="store_true",
        help="skip user-level skill roots (~/.claude/skills, ~/.agents/skills, ...)",
    )
    ad.add_argument(
        "--max-skill-bytes",
        type=int,
        default=536870912,
        metavar="N",
        help="cap bytes per skill tree; over-cap trees are skipped fail-closed (default 512 MiB)",
    )
    ad.add_argument(
        "--max-skill-files",
        type=int,
        default=20000,
        metavar="N",
        help="cap files per skill tree; over-cap trees are skipped fail-closed (default 20000)",
    )
    ad.add_argument(
        "--root", default=".", help="project root for npm node_modules/cargo metadata (default: .)"
    )
    from .audit import ECOSYSTEMS as AUDIT_ECOSYSTEMS

    ad.add_argument(
        "--ecosystem",
        action="append",
        choices=list(AUDIT_ECOSYSTEMS),
        help="limit to one or more ecosystems (default: all)",
    )
    ad.add_argument(
        "--npm-root",
        metavar="DIR",
        help="read only this node_modules root (project/global override)",
    )
    ad.add_argument(
        "--pip-json", metavar="FILE", help="use `pip list --format=json` output from this file"
    )
    ad.add_argument(
        "--cargo-json", metavar="FILE", help="use `cargo metadata` output from this file"
    )
    ad.add_argument(
        "--max-packages", type=int, default=100, help="cap enumerated packages (default 100)"
    )
    ad.add_argument(
        "--max-repos", type=int, default=10, help="cap source repositories scanned (default 10)"
    )
    ad.add_argument(
        "--no-scan",
        action="store_true",
        help="enumerate/vulnerabilities only; no source-repo scans",
    )
    ad.add_argument(
        "--local-repo-root",
        metavar="DIR",
        help="scan DIR/<owner>/<repo> for GitHub source repos instead of cloning",
    )
    ad.add_argument("--stale", action="store_true", help="check the registry for a newer release")
    ad.add_argument(
        "--no-osv", action="store_true", help="skip the OSV name@version vulnerability query"
    )
    ad.add_argument("--no-docker", action="store_true")
    ad.add_argument("--fast", action="store_true")
    ad.add_argument(
        "--jobs", type=int, default=2, metavar="N", help="source repos scanned concurrently"
    )
    ad.add_argument("--max-seconds", type=float, metavar="SECONDS")
    ad.add_argument("--json", metavar="FILE")
    ad.add_argument("--no-color", action="store_true")
    ask = sp.add_parser(
        "audit-skills",
        help="audit installed agent skills (same as `audit --skills`)",
    )
    ask.add_argument(
        "--root", default=".", help="project root for project skill roots (default: .)"
    )
    ask.add_argument(
        "--skills-root",
        action="append",
        metavar="DIR",
        help="scan only these skill root directories (repeatable; overrides discovery)",
    )
    ask.add_argument(
        "--max-skills", type=int, default=100, help="cap enumerated skills (default 100)"
    )
    ask.add_argument(
        "--state",
        metavar="FILE",
        help="skill digest state file for change detection (default: user cache)",
    )
    ask.add_argument(
        "--no-state", action="store_true", help="do not read or write the skill digest state"
    )
    ask.add_argument(
        "--no-home",
        action="store_true",
        help="skip user-level skill roots (~/.claude/skills, ~/.agents/skills, ...)",
    )
    ask.add_argument(
        "--max-skill-bytes",
        type=int,
        default=536870912,
        metavar="N",
        help="cap bytes per skill tree; over-cap trees are skipped fail-closed (default 512 MiB)",
    )
    ask.add_argument(
        "--max-skill-files",
        type=int,
        default=20000,
        metavar="N",
        help="cap files per skill tree; over-cap trees are skipped fail-closed (default 20000)",
    )
    ask.add_argument("--no-docker", action="store_true")
    ask.add_argument("--fast", action="store_true")
    ask.add_argument("--jobs", type=int, default=2, metavar="N", help="skills scanned concurrently")
    ask.add_argument("--max-seconds", type=float, metavar="SECONDS")
    ask.add_argument("--db", metavar="FILE", help="inventory SQLite path for observation mirroring")
    ask.add_argument("--json", metavar="FILE")
    ask.add_argument("--no-color", action="store_true")
    og = sp.add_parser(
        "org", help="scan and rank every repository of a GitHub owner (token for private repos)"
    )
    add_org_policy_args(og)
    og.add_argument("owner", help="GitHub owner/org name")
    og.add_argument(
        "--local-root",
        metavar="DIR",
        help="scan DIR/<owner>/<repo> instead of cloning (airgapped/mirror mode)",
    )
    og.add_argument(
        "--out", metavar="DIR", default="repobeagle-org", help="directory for per-repo reports"
    )
    og.add_argument("--json", metavar="FILE", help="write the org summary JSON here")
    og.add_argument("--csv", metavar="FILE", help="write the ranked repo table as CSV")
    og.add_argument(
        "--since",
        metavar="ORG_JSON",
        help="previous org JSON: skip unchanged SHAs and report only added findings as deltas",
    )
    og.add_argument(
        "--max-repos", type=int, default=200, help="cap the enumerated repositories (default 200)"
    )
    og.add_argument(
        "--jobs", type=int, default=2, metavar="N", help="repos scanned concurrently (default 2)"
    )
    og.add_argument("--max-seconds", type=float, metavar="SECONDS", help="per-repo analysis budget")
    ogr = og.add_mutually_exclusive_group()
    ogr.add_argument("--strict", action="store_true")
    ogr.add_argument("--relaxed", action="store_true")
    og.add_argument("--no-docker", action="store_true")
    og.add_argument("--no-osv", action="store_true")
    og.add_argument("--offline-vulnerabilities", action="store_true")
    og.add_argument("--no-trust", action="store_true")
    og.add_argument("--no-cache", action="store_true")
    og.add_argument("--fast", action="store_true")
    og.add_argument("--privacy-only", action="store_true")
    og.add_argument("--no-color", action="store_true")
    ba = sp.add_parser(
        "batch", help="full-scan every target in a listing, one report each, in parallel"
    )
    add_org_policy_args(ba)
    ba.add_argument(
        "targets",
        help="targets file: one git URL, owner/repo or local dir per line (# comments) or JSON",
    )
    ba.add_argument(
        "--jobs", type=int, default=4, metavar="N", help="targets scanned concurrently (default 4)"
    )
    ba.add_argument(
        "--json",
        metavar="DIR",
        default="repobeagle-batch",
        help="directory for the per-target reports and batch.json",
    )
    bg = ba.add_mutually_exclusive_group()
    bg.add_argument("--strict", action="store_true")
    bg.add_argument("--relaxed", action="store_true")
    ba.add_argument("--no-docker", action="store_true")
    ba.add_argument("--no-osv", action="store_true")
    ba.add_argument("--offline-vulnerabilities", action="store_true")
    ba.add_argument("--no-trust", action="store_true")
    ba.add_argument("--no-redact", action="store_true")
    ba.add_argument("--privacy-only", action="store_true")
    ba.add_argument("--no-privacy", action="store_true")
    ba.add_argument("--min-severity", choices=list(SEV_ORDER), default=None)
    ba.add_argument("--max-seconds", type=float, metavar="SECONDS")
    ba.add_argument("--release-assets", metavar="OWNER/REPO")
    ba.add_argument("--no-cache", action="store_true")
    ba.add_argument("--fast", action="store_true", help="declared reduced scope (see scan --fast)")
    ba.add_argument(
        "--ai-demote",
        action="store_true",
        help="let AI triage lower benign findings (see scan --ai-demote)",
    )
    ba.add_argument(
        "--require-evidence",
        choices=list(EVIDENCE_TIERS),
        metavar="TIER",
        help="exit 3 unless each scan reaches this evidence tier (see scan --require-evidence)",
    )
    ba.add_argument(
        "--attest",
        action="store_true",
        help="fetch external attestation signals (see scan --attest)",
    )
    ba.add_argument(
        "--attest-repo", metavar="OWNER/REPO", help="GitHub repo for attestations on local targets"
    )
    ba.add_argument("--as", dest="as_persona", choices=sorted(PERSONAS), metavar="PERSONA")
    ba.add_argument(
        "--consumer",
        action="store_true",
        help="enforce requested action decisions for every target",
    )
    ba.add_argument(
        "--action",
        choices=list(SAFETY_ACTIONS),
        default=None,
        help="action assessed in consumer mode (default: execute)",
    )
    ba.add_argument("--no-color", action="store_true")
    ga = sp.add_parser(
        "gate", help="scan a directory listing (one target per line) and fail only on a new RED"
    )
    add_org_policy_args(ga)
    ga.add_argument(
        "entries",
        help="entries file: one owner/repo, git URL or local dir per line (# comments) or JSON",
    )
    gg = ga.add_mutually_exclusive_group()
    gg.add_argument("--strict", action="store_true")
    gg.add_argument("--relaxed", action="store_true")
    ga.add_argument("--as", dest="as_persona", choices=sorted(PERSONAS), metavar="PERSONA")
    ga.add_argument(
        "--baseline",
        metavar="REPORT",
        help="previous gate JSON: fail only on entries RED now and not RED then",
    )
    ga.add_argument("--json", metavar="FILE")
    ga.add_argument("--markdown", action="store_true", help="print the per-entry markdown table")
    ga.add_argument(
        "--jobs",
        type=int,
        default=1,
        help="parallel metadata fetches (default 1; the head cache is shared)",
    )
    ga.add_argument("--no-cache", action="store_true", help="bypass the GitHub metadata cache")
    ga.add_argument("--report-only", action="store_true", help="always exit 0 (dashboard mode)")
    ga.add_argument("--no-color", action="store_true")
    cp = sp.add_parser(
        "compliance",
        help="map a stored report's privacy findings to GDPR/CCPA/SOC2 controls "
        "(signals, not legal advice)",
    )
    cp.add_argument("report", help="report.json produced by scan/privacy --json")
    cp.add_argument("--framework", metavar="KEY", help="only one framework (gdpr, ccpa, soc2, ...)")
    cp.add_argument("--mapping", help="compliance mapping file (default: rules/compliance.yml)")
    cp.add_argument("--json", metavar="FILE", help="write the structured result here")
    cp.add_argument("--no-color", action="store_true")
    fb = sp.add_parser("feedback", help="open a prefilled, re-redacted GitHub issue for a finding")
    fb.add_argument("report")
    fg = fb.add_mutually_exclusive_group(required=True)
    fg.add_argument(
        "--false-positive",
        action="store_true",
        help="the rule fired but the finding is not a problem",
    )
    fg.add_argument(
        "--miss", action="store_true", help="the rule missed a problem it should have reported"
    )
    fb.add_argument("--rule", help="rule id to report (default: the report's only finding)")
    fb.add_argument("--file", help="file or file:line to disambiguate several findings of the rule")
    fb.add_argument(
        "--attach", action="store_true", help="attach the full report JSON to the issue body"
    )
    fb.add_argument("--repo", default=FEEDBACK_REPO, help="GitHub repository to open the issue in")
    fb.add_argument(
        "--no-open", action="store_true", help="only print the URL; do not launch a browser"
    )
    doctor = sp.add_parser("doctor", help="check local installation, scanner image and host tools")
    doctor.add_argument("--json", action="store_true", help="print machine-readable diagnostics")
    up = sp.add_parser("update", help="pull the latest release and reinstall")
    up.add_argument(
        "--check",
        action="store_true",
        help="report installed/latest (exit 10 for an update, 1 if unknown)",
    )
    # Each subcommand's --help opens with the same sentence the menu shows.
    for sub_action in ap._actions:
        if isinstance(sub_action, argparse._SubParsersAction):
            for entry in sub_action._choices_actions:
                parser = sub_action.choices[entry.dest]
                if parser.description is None and entry.help:
                    parser.description = entry.help
    return ap


def main():
    # Recursion guard: RepoBeagle invokes bare tools (`git`, `docker`, ...); never let those
    # subprocesses re-enter the shims. Best-effort: shims.py may be absent or fail to import.
    try:
        from .shims import strip_path

        strip_path(os.environ)
    except Exception:
        pass
    # Shim protocol dispatch happens before argparse, `--version` and `--list-personas`: the
    # shim calls this on every guarded tool invocation with arbitrary tool arguments.
    if len(sys.argv) >= 2 and sys.argv[1] == "_shim":
        from .shim_guard import shim_main

        return shim_main(sys.argv[2:])
    if len(sys.argv) >= 2 and sys.argv[1] == "_inner":
        from .scanners import inner

        inner(sys.argv[2], sys.argv[3])
        return 0
    # Top-level flags count only before the subcommand: `release --version 1.2.3` has its own
    # --version, and `run -- <tool> --version` belongs to the wrapped command.
    args = sys.argv[1:]
    top = args[: next((i for i, tok in enumerate(args) if not tok.startswith("-")), len(args))]
    if "--version" in top or "-V" in top:
        envimg = os.environ.get("BEAGLE_IMAGE")
        default = f"ghcr.io/javierbits/repobeagle:{RELEASE}"
        src = " (BEAGLE_IMAGE set)" if envimg and envimg != default else ""
        print(f"RepoBeagle {VERSION}\nimage: {IMAGE}{src}")
        problem = image_problem()
        if problem:
            print(f"warning: {problem}; run ./install.sh to refresh the wrapper", file=sys.stderr)
        return 0
    if "--list-personas" in top:
        print_personas()
        return 0
    ap = build_parser()
    if not args:
        ap.print_help()
        return 0
    a = ap.parse_args()
    if hasattr(a, "product_command"):
        return a.product_command(a)
    if a.cmd == "privacy":
        a.privacy_only, a.no_privacy = True, False
        return cmd_scan(a)
    if a.cmd == "verify":
        return cmd_verify(a)
    if a.cmd == "head":
        return cmd_head(a)
    if a.cmd == "get":
        return cmd_get(a)
    if a.cmd == "gate":
        return cmd_gate(a)
    if a.cmd == "batch":
        return cmd_batch(a)
    if a.cmd == "org":
        from .org import cmd_org

        return cmd_org(a)
    if a.cmd == "audit":
        if getattr(a, "all_local", False):
            from .audit_weights import cmd_audit_all_local

            return cmd_audit_all_local(a)
        if getattr(a, "weights", False) or getattr(a, "weights_root", None):
            from .audit_weights import cmd_audit_weights

            return cmd_audit_weights(a)
        if getattr(a, "skills", False):
            from .audit_skills import cmd_audit_skills

            return cmd_audit_skills(a)
        from .audit import cmd_audit

        return cmd_audit(a)
    if a.cmd == "audit-skills":
        from .audit_skills import cmd_audit_skills

        return cmd_audit_skills(a)
    if a.cmd == "hook":
        return cmd_hook(a)
    if a.cmd == "rules":
        return cmd_rules(a)
    if a.cmd == "run":
        return cmd_run(a)
    if a.cmd == "inspect":
        return cmd_inspect(a)
    if a.cmd == "receipt":
        return cmd_receipt(a)
    if a.cmd == "inventory":
        return cmd_inventory(a)
    if a.cmd == "recheck":
        return cmd_recheck(a)
    if a.cmd in ("local-watch", "watch-local"):
        return cmd_local_watch(a)
    if a.cmd == "ignore":
        return cmd_ignore(a)
    if a.cmd == "policy":
        return cmd_policy(a)
    if a.cmd == "init":
        return cmd_init(a)
    if a.cmd == "fix":
        return cmd_fix(a)
    if a.cmd == "qualify":
        return cmd_qualify(a)
    if a.cmd == "explain":
        return cmd_explain(a)
    if a.cmd == "supply-chain":
        return cmd_supply_chain(a)
    if a.cmd == "judge-bench":
        return cmd_judge_bench(a)
    if a.cmd == "navigate":
        return cmd_navigate(a)
    if a.cmd == "compliance":
        from .compliance import cmd_compliance

        return cmd_compliance(a)
    if a.cmd == "feedback":
        return cmd_feedback(a)
    if a.cmd == "diff":
        return cmd_diff(a)
    if a.cmd == "trend":
        return cmd_trend(a)
    if a.cmd == "serve":
        return _cmd_serve(a)
    if a.cmd == "app":
        return _cmd_app(a)
    if a.cmd == "index":
        if getattr(a, "skills", False):
            from .skills_index import cmd_skills_index

            return cmd_skills_index(a)
        if getattr(a, "weights_feed", False):
            from .weight_feed import cmd_index_weights_feed

            return cmd_index_weights_feed(a)
        from .index import cmd_index

        return cmd_index(a)
    if a.cmd == "release":
        from .release import cmd_release

        return cmd_release(a)
    if a.cmd == "export":
        return cmd_export(a)
    if a.cmd == "card":
        from .card import cmd_card

        return cmd_card(a)
    if a.cmd == "mcp":
        return mcp_server(a)
    if a.cmd == "scan-worker":
        from .persistent import cmd_scan_worker

        return cmd_scan_worker(a)
    if a.cmd == "map":
        return cmd_map(a)
    if a.cmd == "web":
        return cmd_web(a)
    if a.cmd == "db":
        return cmd_db(a)
    if a.cmd == "doctor":
        return cmd_doctor(a)
    if a.cmd == "update":
        return cmd_update(a)
    if a.cmd == "version":
        print(VERSION)
        return 0
    problem = image_problem()
    if problem and a.cmd != "version":
        print(
            f"[repobeagle] warning: {problem}; run ./install.sh to refresh the wrapper",
            file=sys.stderr,
        )
    newer = update_available()
    if newer:
        print(
            f"[repobeagle] update available: {newer} (installed {VERSION}) — run 'repobeagle update'",
            file=sys.stderr,
        )
    _install_cleanup()
    return cmd_scan(a)

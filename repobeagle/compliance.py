"""T14 compliance mapping: turn privacy findings into an audit appendix.

Signals, not legal advice. The mapping is a versioned data file (`rules/compliance.yml`);
a control is `met` only when the report contains the mapped positive signal, `unmet` when
the mapped risk signal fired without a positive one, `partial` when both did, and `unknown`
when neither did. Every state cites the finding's actual file:line. Rules absent from the
mapping are listed, never silently dropped.

Pure: reads a stored report and the mapping, never a repo, never the network.
"""

import json
import re
import sys
from pathlib import Path
from typing import Any

from .core import RULES_DIR, _rule_of, parse_yaml_subset

MAPPING_VERSION = 1
SIGNALS = ("met", "unmet")
STATES = ("met", "partial", "unmet", "unknown")
RULE_RE = re.compile(r"^[a-z][a-z0-9-]{1,}$")


def mapping_paths():
    """Checkout mapping first, then the wheel's share/repobeagle fallback."""
    return (
        RULES_DIR / "compliance.yml",
        Path(sys.prefix) / "share" / "repobeagle" / "compliance.yml",
    )


def load_mapping(path=None):
    """Validated mapping document, or ValueError with every problem found."""
    path = (
        Path(path)
        if path
        else next((p for p in mapping_paths() if p.is_file()), mapping_paths()[0])
    )
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as ex:
        raise ValueError(f"cannot read compliance mapping {path}: {ex}") from ex
    try:
        doc = json.loads(text)
    except ValueError:
        try:
            doc = parse_yaml_subset(text)
        except ValueError as ex:
            raise ValueError(f"{path}: {ex}") from ex
    errors = []
    if not isinstance(doc, dict):
        raise ValueError(f"{path}: top level must be a mapping")
    try:
        version = int(str(doc.get("version")))
    except (TypeError, ValueError):
        version = None
    if version != MAPPING_VERSION:
        errors.append(f"version must be {MAPPING_VERSION} (got {doc.get('version')!r})")
    frameworks = doc.get("frameworks")
    if not isinstance(frameworks, dict) or not frameworks:
        errors.append("frameworks must be a non-empty mapping")
        frameworks = {}
    for key, name in frameworks.items():
        if not isinstance(key, str) or not re.fullmatch(r"[a-z][a-z0-9]+", key):
            errors.append(f"framework key {key!r} must be lowercase [a-z][a-z0-9]+")
        if not isinstance(name, str) or not name.strip():
            errors.append(f"framework {key!r} needs a display name")
    rules = doc.get("rules")
    if not isinstance(rules, dict) or not rules:
        errors.append("rules must be a non-empty mapping")
        rules = {}
    for rule, entries in rules.items():
        if not isinstance(rule, str) or not RULE_RE.fullmatch(rule):
            errors.append(f"rule id {rule!r} must match [a-z][a-z0-9-]+")
            continue
        if not isinstance(entries, list) or not entries:
            errors.append(f"rule {rule!r} must map to a non-empty list")
            continue
        for i, entry in enumerate(entries, 1):
            where = f"rule {rule!r}[{i}]"
            if not isinstance(entry, dict):
                errors.append(f"{where} must be a mapping")
                continue
            if entry.get("framework") not in frameworks:
                errors.append(f"{where}.framework {entry.get('framework')!r} is not in frameworks")
            if not isinstance(entry.get("control"), str) or not entry["control"].strip():
                errors.append(f"{where}.control must be a non-empty string")
            if entry.get("signal") not in SIGNALS:
                errors.append(f"{where}.signal must be one of {SIGNALS}")
            if "match" in entry and (
                not isinstance(entry["match"], str) or not entry["match"].strip()
            ):
                errors.append(f"{where}.match must be a non-empty string when present")
            if "note" in entry and not isinstance(entry["note"], str):
                errors.append(f"{where}.note must be a string")
    if errors:
        raise ValueError(f"{path}: " + "; ".join(errors))
    doc["_path"] = str(path)
    return doc


def _evidence(f):
    line = f.get("line") or 0
    return {
        "rule": _rule_of(f),
        "file": str(f.get("file") or "?"),
        "line": int(line) if str(line).isdigit() else 0,
        "severity": f.get("severity"),
        "title": str(f.get("title") or ""),
    }


def _cite(e):
    return f"{e['file']}:{e['line']}" if e["line"] else e["file"]


def build(report, mapping, framework=None):
    """(result, filtered_controls) for a stored report; pure and deterministic."""
    findings = [
        f
        for f in report.get("findings") or []
        if isinstance(f, dict)
        and not f.get("suppressed")
        and f.get("tool") in ("privacy", "telemetry")
    ]
    controls: dict[tuple[str, str], dict[str, Any]] = {}
    for entries in mapping["rules"].values():
        for entry in entries:
            key = (str(entry["framework"]), str(entry["control"]))
            ctl = controls.setdefault(
                key,
                {
                    "framework": key[0],
                    "framework_name": mapping["frameworks"][key[0]],
                    "control": key[1],
                    "met": [],
                    "unmet": [],
                    "notes": [],
                },
            )
            note = str(entry.get("note") or "").strip()
            if note and note not in ctl["notes"]:
                ctl["notes"].append(note)
    mapped_rules = set(mapping["rules"])
    unmapped: dict[str, dict[str, Any]] = {}
    for f in findings:
        rule = _rule_of(f)
        entries = mapping["rules"].get(rule)
        if not entries:
            row = unmapped.setdefault(rule, {"rule": rule, "count": 0, "example": None})
            row["count"] += 1
            row["example"] = row["example"] or _evidence(f)
            continue
        for entry in entries:
            match = str(entry.get("match") or "").casefold()
            if match and match not in str(f.get("title") or "").casefold():
                continue
            key = (str(entry["framework"]), str(entry["control"]))
            ctl = controls[key]
            bucket = ctl["met"] if entry["signal"] == "met" else ctl["unmet"]
            ev = _evidence(f)
            if ev not in bucket:
                bucket.append(ev)
    out = []
    for ctl in controls.values():
        met, unmet = ctl["met"], ctl["unmet"]
        state = "partial" if met and unmet else "met" if met else "unmet" if unmet else "unknown"
        out.append(
            {
                "framework": ctl["framework"],
                "framework_name": ctl["framework_name"],
                "control": ctl["control"],
                "state": state,
                "notes": ctl["notes"],
                "evidence": {"met": met, "unmet": unmet},
            }
        )
    out.sort(key=lambda c: (c["framework"], c["control"]))
    if framework:
        fw = framework.lower()
        out = [c for c in out if c["framework"] == fw]
    summary = {s: sum(1 for c in out if c["state"] == s) for s in STATES}
    result = {
        "version": int(mapping["version"]),
        "mapping": mapping.get("_path"),
        "disclaimer": str(mapping.get("disclaimer") or "Signals, not legal advice."),
        "framework": framework.lower() if framework else None,
        "controls": out,
        "summary": summary,
        "unmapped": sorted(unmapped.values(), key=lambda r: (-r["count"], r["rule"])),
        "mapped_rules": len(mapped_rules),
        "privacy_findings": len(findings),
    }
    return result, out


def render(result, out=sys.stdout):
    print("RepoBeagle compliance signals (not legal advice)", file=out)
    print(result["disclaimer"], file=out)
    if result["framework"]:
        print(f"framework: {result['framework']}", file=out)
    current = None
    for ctl in result["controls"]:
        if ctl["framework"] != current:
            current = ctl["framework"]
            print(f"\n{ctl['framework_name']} ({current})", file=out)
        print(f"  [{ctl['state'].upper()}] {ctl['control']}", file=out)
        for note in ctl["notes"]:
            print(f"      {note}", file=out)
        for kind in ("met", "unmet"):
            for ev in ctl["evidence"][kind]:
                print(f"      {kind:<5} {ev['rule']}  {_cite(ev)}  {ev['title'][:100]}", file=out)
    if result["unmapped"]:
        print(
            "\nUnmapped privacy/telemetry rules (not in compliance.yml; listed, not dropped):",
            file=out,
        )
        for row in result["unmapped"][:60]:
            print(
                f"  {row['rule']} ({row['count']})  {_cite(row['example'])}  {row['example']['title'][:100]}",
                file=out,
            )
        if len(result["unmapped"]) > 60:
            print(f"  ... {len(result['unmapped']) - 60} more", file=out)
    s = result["summary"]
    print(
        f"\nSummary: met {s['met']}, partial {s['partial']}, unmet {s['unmet']}, unknown {s['unknown']}"
        f"  ({result['privacy_findings']} privacy/telemetry finding(s))",
        file=out,
    )


def cmd_compliance(a):
    try:
        report = json.loads(Path(a.report).read_text(encoding="utf-8"))
    except (OSError, ValueError) as ex:
        print(f"compliance: cannot read report {a.report}: {ex}", file=sys.stderr)
        return 1
    if not isinstance(report, dict):
        print("compliance: report must be a JSON object", file=sys.stderr)
        return 1
    try:
        mapping = load_mapping(getattr(a, "mapping", None))
    except ValueError as ex:
        print(f"compliance: {ex}", file=sys.stderr)
        return 1
    framework = getattr(a, "framework", None)
    if framework:
        framework = framework.lower()
        if framework not in mapping["frameworks"]:
            print(
                f"compliance: unknown framework {framework!r}; available: {', '.join(sorted(mapping['frameworks']))}",
                file=sys.stderr,
            )
            return 2
    result, _ = build(report, mapping, framework)
    if getattr(a, "json", None):
        Path(a.json).write_text(json.dumps(result, indent=2), encoding="utf-8")
    render(result)
    return 0

import hashlib
import json
import os
import re
import shutil
import signal
import sys
import textwrap
import urllib.error
import urllib.parse
import urllib.request
import uuid
from typing import Any

# --- cross-module imports ---
from .core import (
    POLICY_FILE,
    SEV_ORDER,
    SUPPRESS_FILE,
    VERSION,
    _rule_of,
    finding,
    iter_files,
    privacy_profile,
    read_text,
    rel,
)

_SARIF_LEVEL = {
    "critical": "error",
    "high": "error",
    "medium": "warning",
    "low": "note",
    "info": "note",
}


SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"


def safety_block(d):
    """meta.safety when present and readable; unknown schema versions stay display-only."""
    meta = d.get("meta") if isinstance(d, dict) else None
    safety = meta.get("safety") if isinstance(meta, dict) else None
    return safety if isinstance(safety, dict) else None


def safety_decisions(d):
    """Sorted (action, decision) pairs from meta.safety, or []."""
    safety = safety_block(d)
    if not safety:
        return []
    decisions = safety.get("decisions")
    if not isinstance(decisions, dict):
        return []
    out = []
    for action in sorted(decisions):
        dec = decisions[action]
        if isinstance(dec, dict):
            out.append((action, dec))
    return out


def _outcome_label(outcome):
    return outcome if outcome in ("ALLOW", "REVIEW", "BLOCK", "INSUFFICIENT") else "UNKNOWN"


def safety_schema_problem(d):
    safety = safety_block(d)
    if not safety:
        return None
    if safety.get("schema") != "report-safety":
        return "unknown safety schema id"
    ver = safety.get("schema_version")
    if ver != 1:
        return f"unknown safety schema version {ver!r}: display-only, authorization unavailable"
    return None


def _decision_heading(meta):
    safety = safety_block({"meta": meta})
    if not safety or safety_schema_problem({"meta": meta}):
        return ""
    action = safety.get("requested_action")
    if action not in (
        "download",
        "extract",
        "open",
        "install",
        "load",
        "execute",
        "inspect-isolated",
    ):
        return ""
    dec = dict(safety_decisions({"meta": meta})).get(action, {})
    mode = "" if safety.get("enforcement") == "enforced" else " (advisory)"
    return f"{action.upper()} · {_outcome_label(dec.get('outcome'))}{mode}"


def _plain_evidence_id(f, index):
    if isinstance(f, dict) and f.get("evidence_id"):
        return str(f["evidence_id"])
    return f"{_rule_of(f)}@{f.get('file', '?')}:{f.get('line', 0)}#{index}"


def _plain_decisive(meta, findings, decision, limit=3):
    """Human-readable decisive evidence: matched ids first, then the highest-severity findings."""
    active = [f for f in findings if isinstance(f, dict) and not f.get("suppressed")]
    by_id: dict[str, dict[str, Any]] = {}
    for idx, f in enumerate(active):
        by_id[_plain_evidence_id(f, idx)] = f
    chosen: list[dict[str, Any]] = []
    seen: set[int] = set()
    for eid in decision.get("decisive_evidence_ids") or []:
        found = by_id.get(str(eid))
        if found is not None and id(found) not in seen:
            chosen.append(found)
            seen.add(id(found))
    if not chosen:
        ranked = sorted(
            active,
            key=lambda f: (
                -SEV_ORDER.get(str(f.get("severity")), -1),
                str(f.get("file") or ""),
                int(f.get("line") or 0),
                str(f.get("title") or ""),
            ),
        )
        chosen = ranked[:limit]
    lines = []
    for f in chosen[:limit]:
        loc = (
            f"{f.get('file', '?')}:{f.get('line', 0)}"
            if f.get("line")
            else str(f.get("file") or "?")
        )
        tier = f" [{f['evidence']}]" if f.get("evidence") else ""
        lines.append(
            f"{str(f.get('severity', '?')).upper()} {f.get('title') or _rule_of(f)} ({loc}){tier}"
        )
    return lines


def _plain_confidence(meta, decision):
    """Deterministic confidence label from completeness, coverage, tools and required evidence."""
    level = "high"
    reasons = []

    def lower(to):
        nonlocal level
        order = {"low": 0, "medium": 1, "high": 2}
        if order[to] < order[level]:
            level = to

    if meta.get("complete") is False:
        lower("low")
        reasons.append("scan incomplete")
    tiers = meta.get("tiers") if isinstance(meta.get("tiers"), dict) else {}
    if tiers.get("mode") == "fast":
        lower("low")
        reasons.append("fast tier (reduced scope)")
    cov: dict[str, Any] = meta.get("coverage") if isinstance(meta.get("coverage"), dict) else {}
    files_scanned = cov.get("files_scanned")
    files_total = cov.get("files_total")
    pct = cov.get("bytes_scanned_pct")
    if files_scanned == 0:
        lower("low")
        reasons.append("no source files inspected")
    elif isinstance(pct, (int, float)):
        if pct < 75:
            lower("low")
        elif pct < 95:
            lower("medium")
        reasons.append(f"{pct}% of source bytes covered")
    elif cov:
        lower("medium")
        reasons.append("coverage unavailable")
    else:
        lower("medium")
        reasons.append("coverage not reported")
    if files_scanned is not None and files_total is not None:
        reasons.append(f"{files_scanned}/{files_total} files inspected")
    skipped_raw = cov.get("skipped")
    skipped: dict[str, Any] = skipped_raw if isinstance(skipped_raw, dict) else {}
    unread = sum(int(n) for k, n in skipped.items() if isinstance(n, int) and k != "unsupported")
    if unread:
        lower("medium")
        reasons.append(f"{unread} file(s) not read")
    tools = meta.get("tools") if isinstance(meta.get("tools"), dict) else {}
    degraded = sorted(
        str(k) for k, v in tools.items() if isinstance(v, dict) and v.get("ok") is False
    )
    if degraded:
        lower("medium")
        reasons.append("tool(s) unavailable or failed: " + ", ".join(degraded))
    ev = meta.get("evidence") if isinstance(meta.get("evidence"), dict) else {}
    if ev.get("required") and not ev.get("sufficient"):
        lower("low")
        reasons.append(f"required evidence tier {ev['required']} not reached")
    outcome = str((decision or {}).get("outcome") or "")
    if outcome == "INSUFFICIENT":
        lower("low")
        reasons.append("required evidence missing for the requested action")
    elif outcome == "REVIEW":
        lower("medium")
        reasons.append("warnings need explicit review")
    if ev.get("strongest"):
        reasons.append(f"strongest evidence: {ev['strongest']}")
    if not reasons:
        reasons.append("complete scan; tools ran normally")
    return level, "; ".join(reasons)


def plain_assessment(meta, findings, verdict, why, counts):
    """Plain-English summary shared by console and HTML output; pure and deterministic."""
    meta = meta if isinstance(meta, dict) else {}
    findings = [f for f in (findings or []) if isinstance(f, dict)]
    safety = safety_block({"meta": meta})
    problem = safety_schema_problem({"meta": meta}) if safety else None
    decision = None
    action = ""
    enforced = bool(safety and safety.get("enforcement") == "enforced")
    if safety and not problem:
        action = str(safety.get("requested_action") or "")
        if enforced:
            decision = dict(safety_decisions({"meta": meta})).get(action)
    outcome = str((decision or {}).get("outcome") or "")
    if decision and outcome in ("ALLOW", "REVIEW", "BLOCK", "INSUFFICIENT"):
        codes = ", ".join(str(x) for x in decision.get("reason_codes") or [])
        missing = ", ".join(str(x) for x in decision.get("missing_checks") or [])
        if outcome == "ALLOW":
            summary = (
                f"Allowed to {action}: required evidence passed for this exact subject and policy."
            )
        elif outcome == "REVIEW":
            summary = f"Review before you {action}: warnings need explicit acceptance for this exact subject."
        elif outcome == "BLOCK":
            summary = f"Do not {action}: blocking evidence or policy denied it" + (
                f" ({codes})." if codes else "."
            )
        else:
            summary = f"Cannot confirm it is safe to {action}: " + (
                f"missing {missing}." if missing else f"{codes or 'required evidence is missing'}."
            )
    else:
        label = str(verdict or "UNKNOWN")
        if label == "RED":
            summary = "Do not trust this target without review: critical findings were confirmed."
        elif label == "YELLOW":
            summary = "Review before use: warnings were found in the inspected scope."
        elif label == "GREEN":
            summary = "No blocking findings in the inspected scope."
        else:
            summary = "No verdict was produced for this target."
        if (meta.get("coverage") or {}).get("files_scanned") == 0:
            summary += " No source files were inspected, so this does not cover source."
        if problem:
            summary += f" ({problem})"
    decisive = _plain_decisive(meta, findings, decision or {})
    if not decisive:
        missing = ", ".join(str(x) for x in (decision or {}).get("missing_checks") or [])
        decisive_note = (
            f"none recorded; missing checks: {missing}"
            if missing
            else "no finding matched the decisive rules"
        )
    else:
        decisive_note = ""
    confidence, confidence_reason = _plain_confidence(meta, decision)
    remediation = str((decision or {}).get("next_step") or "")
    if not remediation:
        ranked = sorted(
            [f for f in findings if not f.get("suppressed") and f.get("remediation")],
            key=lambda f: (-SEV_ORDER.get(str(f.get("severity")), -1), str(f.get("file") or "")),
        )
        if ranked:
            remediation = str(ranked[0]["remediation"])
    if not remediation:
        remediation = str((meta.get("safety") or {}).get("next_step") or "")
    return {
        "summary": summary,
        "decisive": decisive,
        "decisive_note": decisive_note,
        "confidence": confidence,
        "confidence_reason": confidence_reason,
        "remediation": remediation,
    }


def _behaviour_lines(caps):
    """Bounded summaries of existing graph evidence. Never echo commands or resources."""
    explanations = caps.get("explanations") if isinstance(caps, dict) else None
    if not isinstance(explanations, dict):
        return
    seen = set()
    for kind, paths in explanations.items():
        if not isinstance(paths, list):
            continue
        for path in paths[:10]:
            if not isinstance(path, dict) or not isinstance(path.get("path"), list):
                continue
            steps = []
            strengths = []
            for part in path["path"][1:9]:
                if not isinstance(part, dict) or not isinstance(part.get("edge"), dict):
                    break
                edge = part["edge"]
                span = edge["span"] if isinstance(edge.get("span"), dict) else {}
                strengths.append(str(edge.get("confidence") or "unknown"))
                if edge.get("scope") in ("doc", "test"):
                    break
                loc = f"{span.get('file', '?')}:{span.get('line', '?')}"
                steps.append(f"{loc} {edge.get('type', kind)} [{edge.get('evidence', '?')}]")
            else:
                if steps:
                    line = " → ".join(steps)
                    if len(path["path"]) > 9:
                        line += " → …"
                    if all(s in ("low", "medium", "high") for s in strengths):
                        weakest = min(strengths, key=("low", "medium", "high").index)
                        line += f" · {weakest} confidence"
                    line = "".join(c if c.isprintable() else "?" for c in line)[:480]
                    if line not in seen:
                        yield line
                        seen.add(line)
                        if len(seen) == 6:
                            return


def _suppression_label(f):
    """Where a finding was accepted, why, and (for a policy waiver) who signed it."""
    sup = f.get("suppression") if isinstance(f.get("suppression"), dict) else {}
    where = POLICY_FILE if sup.get("source") == "policy" else SUPPRESS_FILE
    text = f"accepted via {where}"
    if sup.get("reason"):
        text += f": {sup['reason']}"
    if sup.get("signer"):
        text += f" (signed by {sup['signer']})"
    elif sup.get("source") == "policy" and sup.get("attestation") == "signed":
        text += " (signed policy)"
    elif sup.get("source") == "policy":
        text += " (unattested)"
    return text


def sarif_report(d):
    """Converts a stored report to SARIF 2.1.0 for GitHub code scanning and editors. Pure: never re-scans."""
    meta = d.get("meta") if isinstance(d.get("meta"), dict) else {}
    rules: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []
    fs = [
        f
        for f in (d.get("findings") or [])
        if isinstance(f, dict) and f.get("severity") in SEV_ORDER
    ]
    fs.sort(key=lambda f: (-SEV_ORDER[f["severity"]], f.get("file") or "", f.get("line") or 0))
    for f in fs:
        rule, sev = _rule_of(f), f["severity"]
        rules.setdefault(
            rule,
            {
                "id": rule,
                "name": rule,
                "shortDescription": {"text": rule},
                "defaultConfiguration": {"level": _SARIF_LEVEL[sev]},
                "properties": {"severity": sev},
            },
        )
        loc = {"artifactLocation": {"uri": f.get("file") or "."}}
        if f.get("line"):
            try:
                loc["region"] = {"startLine": max(1, int(f["line"]))}
            except (TypeError, ValueError):
                pass
        msg = f.get("title") or rule
        if f.get("snippet"):
            msg += " — " + str(f["snippet"])
        r = {
            "ruleId": rule,
            "level": _SARIF_LEVEL[sev],
            "message": {"text": msg[:1000]},
            "locations": [{"physicalLocation": loc}],
            "partialFingerprints": {
                "repobeagle/v1": hashlib.sha256(
                    f"{rule}|{f.get('file')}|{f.get('title')}|{f.get('snippet') or ''}".encode()
                ).hexdigest()
            },
            "properties": {
                "tool": f.get("tool"),
                "severity": sev,
                "line": f.get("line") or 0,
                "remediation": f.get("remediation"),
                "evidence": f.get("evidence"),
            },
        }
        if f.get("suppressed"):
            r["suppressions"] = [{"kind": "external", "justification": _suppression_label(f)}]
        results.append(r)
    run = {
        "tool": {
            "driver": {
                "name": "repobeagle",
                "version": VERSION,
                "informationUri": "https://github.com/javierbits/repobeagle",
                "rules": [rules[k] for k in sorted(rules)],
            }
        },
        "invocations": [{"executionSuccessful": True}],
        "results": results,
        "properties": {
            "verdict": d.get("verdict"),
            "profile": meta.get("profile"),
            "privacy_mode": meta.get("privacy_mode"),
            "ruleset": meta.get("ruleset"),
            **(
                {
                    "requested_action": meta["safety"].get("requested_action"),
                    "enforcement": meta["safety"].get("enforcement"),
                    "safety_schema_version": meta["safety"].get("schema_version"),
                    "decisions": {
                        a: {
                            "outcome": dec.get("outcome"),
                            "reason_codes": dec.get("reason_codes"),
                            "next_step": dec.get("next_step"),
                        }
                        for a, dec in safety_decisions(d)
                    },
                }
                if safety_block(d)
                else {}
            ),
        },
    }
    return {"$schema": SARIF_SCHEMA, "version": "2.1.0", "runs": [run]}


def markdown_report(d):
    """Renders a stored report as a Markdown table suitable for a PR comment. Pure."""
    meta = d.get("meta") if isinstance(d.get("meta"), dict) else {}
    c = d.get("counts") or {}
    raw_verdict = d.get("verdict")
    verdict_label = str(raw_verdict) if raw_verdict not in (None, "") else "?"
    if verdict_label not in ("GREEN", "YELLOW", "RED", "?"):
        verdict_label = "UNKNOWN"
    out = [
        f"## RepoBeagle: {verdict_label}",
        "",
        f"`{meta.get('target', '?')}` · profile `{meta.get('profile', '?')}` · "
        f"{c.get('critical', 0)} critical / {c.get('high', 0)} high / {c.get('medium', 0)} medium / {c.get('low', 0)} low",
        "",
    ]
    if heading := _decision_heading(meta):
        out[0] = f"## RepoBeagle: {heading} · risk {verdict_label}"
    problem = safety_schema_problem(d)
    if problem:
        out += [f"> {problem}", ""]
    decisions = safety_decisions(d)
    if decisions:
        requested = (safety_block(d) or {}).get("requested_action")
        out += ["| Action | Outcome | Reasons | Next step |", "|---|---|---|---|"]
        for action, dec in decisions:
            mark = "**" if action == requested else ""
            outcome = _outcome_label(dec.get("outcome"))
            reasons = ", ".join(str(x) for x in dec.get("reason_codes") or []) or "-"
            step = str(dec.get("next_step") or "").replace("|", "\\|")
            out.append(f"| {mark}{action}{mark} | {outcome} | `{reasons}` | {step} |")
        out.append("")
    fs = [
        f
        for f in (d.get("findings") or [])
        if isinstance(f, dict) and not f.get("suppressed") and f.get("severity") in SEV_ORDER
    ]
    fs.sort(key=lambda f: (-SEV_ORDER[f["severity"]], f.get("file") or "", f.get("line") or 0))
    if fs:
        out += ["| Severity | Rule | Location | Finding | Fix |", "|---|---|---|---|---|"]
        for f in fs[:200]:
            loc = f"{f.get('file')}:{f.get('line')}" if f.get("line") else (f.get("file") or "?")
            cell = lambda s: str(s).replace("|", "\\|").replace("\n", " ")[:200]
            out.append(
                f"| {f['severity']} | `{cell(_rule_of(f))}` | `{cell(loc)}` | {cell(f.get('title') or '')} | {cell(f.get('remediation') or '')} |"
            )
        if len(fs) > 200:
            out.append(f"| … | | | {len(fs) - 200} more (see the JSON report) | |")
    else:
        out.append("No findings.")
    if d.get("why"):
        out += ["", str(d["why"])]
    return "\n".join(out) + "\n"


def html_report(d):
    """Self-contained HTML report (inline CSS, no external assets); snippets stay exactly as stored (redacted)."""
    from html import escape

    meta = d.get("meta") if isinstance(d.get("meta"), dict) else {}
    c = d.get("counts") or {}
    verdict = str(d.get("verdict") or "UNKNOWN")
    if verdict not in ("GREEN", "YELLOW", "RED"):
        verdict = "UNKNOWN"
    color = {"GREEN": "#1a7f37", "YELLOW": "#9a6700", "RED": "#cf222e"}.get(verdict, "#57606a")
    fs = [
        f for f in d.get("findings") or [] if isinstance(f, dict) and f.get("severity") in SEV_ORDER
    ]
    fs.sort(key=lambda f: (-SEV_ORDER[f["severity"]], f.get("file") or "", f.get("line") or 0))
    rows = []
    for f in fs:
        loc = f"{f.get('file')}:{f.get('line')}" if f.get("line") else str(f.get("file") or "?")
        extra = ""
        if f.get("meaning"):
            extra += f"<div class='meta'>{escape(str(f['meaning']))}</div>"
        if f.get("snippet"):
            extra += f"<div class='snippet'>{escape(str(f['snippet'])[:400])}</div>"
        if f.get("remediation"):
            extra += f"<div class='fix'>fix: {escape(str(f['remediation']))}</div>"
        if f.get("suppressed"):
            extra += f"<div class='meta'>accepted: {escape(_suppression_label(f))}</div>"
        rows.append(
            f"<tr class='sev-{escape(str(f['severity']))}{' suppressed' if f.get('suppressed') else ''}'>"
            f"<td data-label='severity'>{escape(str(f['severity']))}</td>"
            f"<td data-label='rule'><code>{escape(_rule_of(f))}</code></td>"
            f"<td data-label='location'><code>{escape(loc)}</code></td>"
            f"<td data-label='finding'>{escape(str(f.get('title') or ''))}{extra}</td></tr>"
        )
    sc = meta.get("scope") or {}
    facts = [
        f"target: {meta.get('target', '?')}",
        f"mode: {meta.get('mode', '?')}",
        f"profile: {meta.get('profile', '?')}",
        f"ruleset: {meta.get('ruleset', '?')}",
    ]
    if sc:
        facts.append(
            "scope: " + ", ".join(f"{k} {v}" for k, v in sc.items() if not isinstance(v, list))
        )
    cov = meta.get("coverage")
    if isinstance(cov, dict) and cov.get("bytes_scanned_pct") is not None:
        facts.append(f"source coverage: {cov['bytes_scanned_pct']}%")
    plain = plain_assessment(meta, fs, verdict, d.get("why"), c)
    plain_rows = (
        "".join(f"<li>{escape(str(line))}</li>" for line in plain["decisive"])
        or f"<li>{escape(plain['decisive_note'])}</li>"
    )
    plain_html = (
        "<section class='plain'>"
        f"<h2>Summary</h2><p>{escape(plain['summary'])}</p>"
        f"<p><strong>Decisive evidence</strong></p><ul>{plain_rows}</ul>"
        f"<p><strong>Confidence:</strong> {escape(plain['confidence'])} — "
        f"{escape(plain['confidence_reason'])}</p>"
        + (
            f"<p><strong>What to do:</strong> {escape(plain['remediation'])}</p>"
            if plain["remediation"]
            else ""
        )
        + "</section>"
    )
    paths = "".join(
        f"<li><code>{escape(line)}</code></li>"
        for line in _behaviour_lines(meta.get("capabilities"))
    )
    paths_html = "<h2>Behaviour paths</h2><ul>" + paths + "</ul>" if paths else ""
    notes = "".join(f"<li>{escape(str(n))}</li>" for n in d.get("notes") or [])
    counts = " · ".join(f"{escape(s)} {escape(str(c.get(s, 0)))}" for s in SEV_ORDER)
    safety_rows = []
    for action, dec in safety_decisions(d):
        safety_rows.append(
            "<tr><td>"
            + escape(action)
            + "</td><td>"
            + escape(_outcome_label(dec.get("outcome")))
            + "</td><td><code>"
            + escape(", ".join(str(x) for x in dec.get("reason_codes") or []))
            + "</code></td><td>"
            + escape(str(dec.get("next_step") or ""))
            + "</td></tr>"
        )
    safety_html = (
        "<h2>Action decisions</h2><table><thead><tr><th>Action</th><th>Outcome</th>"
        "<th>Reasons</th><th>Next step</th></tr></thead><tbody>"
        + "".join(safety_rows)
        + "</tbody></table>"
        if safety_rows
        else ""
    )
    return (
        "<!doctype html><html lang='en'><head><meta charset='utf-8'>"
        "<meta name='viewport' content='width=device-width,initial-scale=1'>"
        "<title>RepoBeagle report</title>"
        "<style>"
        "body{font:14px/1.45 system-ui,sans-serif;margin:2rem;color:#1f2328;background:#fff}"
        "h1{font-size:1.3rem} .verdict{padding:.2rem .6rem;border-radius:6px;background:"
        + color
        + ";color:#fff}"
        "table{border-collapse:collapse;width:100%;margin-top:1rem}"
        "th,td{border-bottom:1px solid #d0d7de;padding:.35rem .5rem;vertical-align:top;text-align:left}"
        "tr.sev-critical td:first-child{color:#cf222e;font-weight:600}"
        "tr.sev-high td:first-child{color:#bc4c00} tr.sev-medium td:first-child{color:#9a6700}"
        "tr.suppressed{opacity:.65} .meta{color:#57606a;font-size:.92em}"
        ".snippet,.fix{font-family:ui-monospace,monospace;font-size:.85em;margin-top:.2rem;white-space:pre-wrap}"
        ".facts{color:#57606a;font-size:.92em}"
        "@media (max-width:720px){"
        "body{margin:1rem .9rem}"
        "h1{font-size:1.15rem}"
        "table,thead,tbody,tr,td{display:block}"
        "thead{display:none}"
        "tbody tr{background:#f6f8fa;border:1px solid #d0d7de;border-radius:8px;"
        "margin:.75rem 0;padding:.35rem 0}"
        "th,td{border:0;padding:.25rem .85rem;overflow-wrap:anywhere}"
        "td::before{content:attr(data-label);display:block;color:#57606a;font-size:.72em;"
        "text-transform:uppercase;letter-spacing:.04em}"
        "}"
        "</style></head><body>"
        + (f"<h1>{escape(heading)}</h1>" if (heading := _decision_heading(meta)) else "")
        + f"<h1>RepoBeagle: <span class='verdict'>{escape(verdict)}</span></h1>"
        f"<div class='facts'>{escape(' · '.join(facts))}</div>"
        f"<div class='facts'>{counts}</div>"
        + (
            f"<div class='facts'>{escape(safety_schema_problem(d))}</div>"
            if safety_schema_problem(d)
            else ""
        )
        + plain_html
        + paths_html
        + safety_html
        + (f"<h2>Notes</h2><ul>{notes}</ul>" if notes else "")
        + (
            "<table><thead><tr><th>Severity</th><th>Rule</th><th>Location</th><th>Finding</th></tr></thead><tbody>"
            + "".join(rows)
            + "</tbody></table>"
            if rows
            else "<p>No findings.</p>"
        )
        + "</body></html>\n"
    )


def render_capabilities(d, label, all_entries=False):
    """Prints what the target can touch. Documentation/test-only entries are collapsed unless all_entries."""
    meta = d.get("meta") if isinstance(d.get("meta"), dict) else {}
    caps = meta.get("capabilities") or {}
    print(f"RepoBeagle capabilities: {label}")
    if not caps:
        print("  (no capability data: report predates the map, or the pass failed)")
        return 0
    print(
        f"  scanned: {meta.get('files', '?')} file(s), profile {meta.get('profile', '?')}, verdict {d.get('verdict', '?')}"
    )
    names = {
        "network": "network hosts",
        "filesystem": "filesystem / secret paths",
        "processes": "subprocesses",
        "environment": "environment variables",
        "storage": "client storage",
    }

    def code_entries(items):
        return [e for e in items if not e.get("doc") and not e.get("test")]

    for key in ("network", "filesystem", "processes", "environment", "storage"):
        items = caps.get(key) or []
        if not items:
            continue
        code, hidden = code_entries(items), len(items) - len(code_entries(items))
        shown = items if all_entries else code
        print(f"  {names[key]} ({len(code)}{f' code, {hidden} docs/test' if hidden else ''}):")
        for e in shown[:8]:
            where = f"[{e.get('file')}:{e.get('line')}]"
            note = (
                (" traced" if e.get("verified") else "")
                + (" doc" if e.get("doc") else "")
                + (" test" if e.get("test") else "")
            )
            print(
                f"    {e.get('value')}  {where}"
                + (f" x{e['count']}" if (e.get("count") or 1) > 1 else "")
                + note
            )
        if len(shown) > 8:
            print(f"    ... {len(shown) - 8} more (see meta.capabilities in --json)")
        elif not shown and hidden:
            print("    (only documentation/test entries; --all to list)")
    fs = [f for f in (d.get("findings") or []) if isinstance(f, dict) and not f.get("suppressed")]

    def section(title, match):
        sel = [f for f in fs if match(_rule_of(f), f.get("title") or "")]
        if not sel:
            return
        print(f"  {title} ({len(sel)}):")
        for f in sel[:8]:
            print(f"    {f.get('severity')}: {f.get('title')}  [{f.get('file')}:{f.get('line')}]")
        if len(sel) > 8:
            print(f"    ... {len(sel) - 8} more")

    section(
        "install hooks",
        lambda r, t: (
            re.search(
                r"(?i)\b(postinstall|preinstall|prepare|lifecycle script|install hook|build hook)\b",
                t,
            )
            is not None
        ),
    )
    section(
        "permissions / capabilities",
        lambda r, t: r.startswith(
            (
                "android-permission",
                "android-feature",
                "extension-permission",
                "macos-entitlement",
                "browser-capability",
            )
        ),
    )
    section("telemetry vendors", lambda r, t: r.startswith("telemetry-"))
    return 0


ACTIONS = {
    "RED": [
        "Do NOT install, build, run, or point an AI agent at this repo.",
        "Review each critical/high finding at the file:line shown; if confirmed, report the repo/package to GitHub / npm / PyPI.",
        "If you already ran it: rotate SSH keys, API tokens and .env secrets, and check ~/.ssh, shell rc files and crontab for changes.",
    ],
    "YELLOW": [
        "Read the listed findings before trusting it; most may be benign, but confirm each.",
        "Install only in an isolated environment (container/VM/throwaway user) with no secrets present.",
        "Don't let an AI agent auto-run its install steps or MCP servers without reviewing them.",
    ],
    "GREEN": [
        "No red flags found by static analysis. Still pin versions and install in a venv/container.",
        "Static scanning can't prove safety; it does not observe runtime behavior.",
    ],
}


def color_enabled(stream=None):
    """Returns True if ANSI colors should be written to stream (default stdout)."""
    return (
        (stream or sys.stdout).isatty()
        and not os.environ.get("NO_COLOR")
        and os.environ.get("TERM") != "dumb"
    )


BANNER_DOG = [  # beagle face, front view: white blaze, floppy ears
    r"       .-'''''-.",
    r"     .'  |   |  '.",
    r"  .-/    |   |    \-.",
    r" /  |  _ |   | _  |  \ ",
    r"|   | (o)|   |(o) |   |",
    r"|   |    /   \    |   |",
    r"|   |   / .-. \   |   |",
    r"|   |  (  (_)  )  |   |",
    r" \  |   '-.|.-'   |  /",
    r"  \_|    \_^_/    |_/",
    r"     '-._______.-'",
]


BANNER_WORD = [
    r" ___                  ___                   _",
    r"| _ \ ___  _ __  ___ | _ ) ___  __ _  __ _ | | ___",
    r"|   // -_)| '_ \/ _ \| _ \/ -_)/ _` |/ _` || |/ -_)",
    r"|_|_\\___|| .__/\___/|___/\___|\__,_|\__, ||_|\___|",
    r"          |_|                        |___/",
]


BANNER_TAG = "> Don't clone what you haven't sniffed._"


def banner(use_color):
    """Returns the startup banner (beagle, wordmark, tagline), max 79 columns, ANSI-colored if use_color."""
    C = (
        (lambda code, s: f"\033[{code}m{s}\033[0m" if s else s)
        if use_color
        else (lambda code, s: s)
    )
    rows = []
    for i, dog in enumerate(BANNER_DOG):
        # Reason: wordmark sits on rows 3-7 and the tagline on row 9 so both stay centered beside the face.
        right = (
            C("1;96", BANNER_WORD[i - 3])
            if 3 <= i < 3 + len(BANNER_WORD)
            else C("95", BANNER_TAG)
            if i == 9
            else ""
        )
        dog = dog.rstrip()
        rows.append(C("36", dog) + (" " * (26 - len(dog)) + right if right else ""))
    return "\n".join(rows) + "\n"


def _use_unicode_output():
    if str(os.environ.get("BEAGLE_ASCII", "")).strip().lower() in ("1", "true", "yes", "on"):
        return False
    enc = (getattr(sys.stdout, "encoding", None) or "").lower()
    return "utf" in enc


def _duration_text(seconds):
    try:
        value = float(seconds)
    except (TypeError, ValueError):
        return ""
    if value < 0:
        return ""
    if value < 1:
        return f"{round(value * 1000)} ms"
    return f"{value:.1f} s"


def _age_text(seconds):
    if seconds is None:
        return "age unknown"
    try:
        value = float(seconds)
    except (TypeError, ValueError):
        return "age unknown"
    if value < 0:
        return "future timestamp"
    if value < 60:
        return "just now"
    if value < 3600:
        return f"{int(value // 60)}m old"
    if value < 86400:
        return f"{int(value // 3600)}h old"
    return f"{int(value // 86400)}d old"


def _short_revision(value):
    text = str(value or "")
    if text.startswith("sha256:"):
        return "sha256:" + text[7:19] + ("…" if len(text) > 19 else "")
    return text[:12] + ("…" if len(text) > 12 else "")


def _provenance_bits(meta):
    prov = meta.get("provenance") if isinstance(meta.get("provenance"), dict) else {}
    if not prov:
        return []
    source = str(prov.get("source") or "live")
    labels = {
        "index": "signed public index (cosign verified)",
        "local-cache": "local verified index cache (cosign verified)",
        "live": "live scan (not signed)",
    }
    bits = [labels.get(source, source)]
    if source in ("index", "local-cache"):
        if prov.get("scanned_at"):
            bits.append(f"scanned {_age_text(prov.get('age_seconds'))}")
        if prov.get("lookup_seconds") is not None:
            bits.append(f"lookup {_duration_text(prov.get('lookup_seconds'))}")
    if source == "live" and (prov.get("analysis_cache") or prov.get("cache")) == "hit":
        bits.append("analysis cache hit")
    revision = str(prov.get("revision") or "")
    if revision:
        bits.append("rev " + _short_revision(revision))
    if source == "live" and isinstance(prov.get("index_attempt"), dict):
        attempt = prov["index_attempt"]
        if attempt.get("eligible") is True and attempt.get("reason"):
            bits.append(f"index unavailable: {attempt['reason']}")
    return bits


def render_provenance(meta, use_color, *, verbose=False, width=None):
    C = (lambda code, s: f"\033[{code}m{s}\033[0m") if use_color else (lambda code, s: s)
    bits = _provenance_bits(meta)
    if not bits:
        return
    line = "Provenance · " + " · ".join(bits)
    if width:
        for part in textwrap.wrap(line, width=max(20, int(width)), break_long_words=False) or [
            line
        ]:
            print(C("2", part))
    else:
        print(C("2", line))
    if not verbose:
        return
    prov = meta.get("provenance") if isinstance(meta.get("provenance"), dict) else {}
    if not prov:
        return
    detail = [
        ("source", prov.get("source")),
        ("verification", prov.get("verification")),
        ("signer identity", prov.get("signer_identity")),
        ("issuer", prov.get("issuer")),
        ("index URL", prov.get("index_url")),
        ("report sha256", prov.get("report_sha256")),
        ("bundle sha256", prov.get("bundle_sha256")),
        ("verified at", prov.get("verified_at")),
        ("fetched at", prov.get("fetched_at")),
        ("scanned at", prov.get("scanned_at")),
        ("age", _age_text(prov.get("age_seconds")) if prov.get("scanned_at") else None),
        ("revision", prov.get("revision")),
        (
            "lookup",
            _duration_text(prov.get("lookup_seconds"))
            if prov.get("lookup_seconds") is not None
            else None,
        ),
        (
            "scan",
            _duration_text(prov.get("scan_seconds"))
            if prov.get("scan_seconds") is not None
            else None,
        ),
        (
            "elapsed",
            _duration_text(prov.get("elapsed_seconds"))
            if prov.get("elapsed_seconds") is not None
            else None,
        ),
        ("max age", f"{prov.get('max_age_seconds')}s" if prov.get("max_age_seconds") else None),
        ("fresh", prov.get("fresh")),
        ("cache", prov.get("cache")),
        ("analysis cache", prov.get("analysis_cache")),
    ]
    attempt = prov.get("index_attempt") if isinstance(prov.get("index_attempt"), dict) else {}
    if attempt:
        detail.append(("index attempt", json.dumps(attempt, sort_keys=True)))
    for label, value in detail:
        if value is not None and value != "":
            print(C("2", f"  {label}: {value}"))


def _finding_location(f):
    return (
        f"{f.get('file', '?')}:{f.get('line', 0)}" if f.get("line") else str(f.get("file") or "?")
    )


def _compact_why(meta, findings, plain, decision):
    active = [f for f in findings if isinstance(f, dict) and not f.get("suppressed")]
    ranked = sorted(
        active,
        key=lambda f: (
            -SEV_ORDER.get(str(f.get("severity")), -1),
            str(f.get("file") or ""),
            int(f.get("line") or 0),
        ),
    )
    top = ranked[0] if ranked else None
    outcome = str((decision or {}).get("outcome") or "")
    if top and outcome in ("BLOCK", "REVIEW"):
        context = " ".join(
            str(f.get(k) or "") for f in ranked[:5] for k in ("title", "meaning", "snippet")
        ).lower()
        lifecycle = any(
            k in context
            for k in (
                "postinstall",
                "preinstall",
                "lifecycle script",
                "install script",
                "install hook",
            )
        )
        remote_exec = any(
            k in context
            for k in (
                "download-and-execute",
                "pipe to shell",
                "| sh",
                "| bash",
                "remote script",
            )
        )
        if lifecycle and remote_exec:
            name = (
                "postinstall"
                if "postinstall" in context
                else ("preinstall" if "preinstall" in context else "install")
            )
            return f"The npm {name} script runs automatically on install and pipes a remote script to a shell."
        meaning = str(top.get("meaning") or "").strip()
        title = str(top.get("title") or "").strip()
        if meaning and not re.match(r"^(this|it|npm runs this|it runs)\b", meaning, re.I):
            return meaning
        if title:
            return title
    return str(plain.get("summary") or "")


def _recommendation(findings, decision, plain):
    outcome = str((decision or {}).get("outcome") or "")
    active = [f for f in findings if isinstance(f, dict) and not f.get("suppressed")]
    ranked = sorted(
        active,
        key=lambda f: (
            -SEV_ORDER.get(str(f.get("severity")), -1),
            str(f.get("file") or ""),
            int(f.get("line") or 0),
        ),
    )
    top_text = " ".join(
        str(f.get(k) or "") for f in ranked[:3] for k in ("title", "meaning")
    ).lower()
    top_rem = str(ranked[0].get("remediation") or "").strip() if ranked else ""
    if outcome == "BLOCK":
        if any(
            k in top_text for k in ("install", "postinstall", "preinstall", "lifecycle", "hook")
        ):
            return "Review the installation script before proceeding."
        return "Review the blocking findings before proceeding."
    if outcome in ("REVIEW", "INSUFFICIENT"):
        return str(
            (decision or {}).get("next_step") or plain.get("remediation") or top_rem or ""
        ).strip()
    return str(plain.get("remediation") or top_rem or "").strip()


def _object_label(node):
    if not isinstance(node, dict):
        return ""
    raw_attrs = node.get("attrs")
    attrs: dict[str, Any] = raw_attrs if isinstance(raw_attrs, dict) else {}
    value = str(attrs.get("value") or "").strip()
    label = str(node.get("label") or "").strip()
    typ = str(node.get("type") or "")
    if typ == "resource":
        if (
            value.startswith((".ssh", ".aws", ".gnupg", ".env", ".npmrc", ".netrc", ".pypirc"))
            or "id_rsa" in value
        ):
            return f"credentials ({value})" if value else "credentials"
        return value or label
    if typ == "external_destination":
        return value or label
    if typ == "action":
        return label or value
    return value or label


def _split_tree_segment(segment):
    segment = segment.strip()
    if " " not in segment:
        return segment, ""
    head, tail = segment.split(" ", 1)
    if re.match(r"^[^:]+:\d+$", head) or "/" in head or "." in head:
        return head, tail
    return "", segment


def _compact_tree(meta, findings, decision):
    """Return (depth, label) evidence tree entries from existing graph paths only."""
    raw_caps = meta.get("capabilities")
    caps: dict[str, Any] = raw_caps if isinstance(raw_caps, dict) else {}
    raw_explanations = caps.get("explanations")
    explanations: dict[str, Any] = raw_explanations if isinstance(raw_explanations, dict) else {}
    candidates = []
    for kind, paths in explanations.items():
        if not isinstance(paths, list):
            continue
        for path in paths:
            if (
                isinstance(path, dict)
                and isinstance(path.get("path"), list)
                and len(path["path"]) > 1
            ):
                candidates.append((len(path["path"]), str(kind), path))
    candidates.sort(key=lambda item: (-item[0], item[1]))
    entries = []
    if candidates:
        path = candidates[0][2]["path"]
        for i, part in enumerate(path[1:], 1):
            if not isinstance(part, dict):
                break
            raw_edge = part.get("edge")
            edge: dict[str, Any] = raw_edge if isinstance(raw_edge, dict) else {}
            raw_node = part.get("node")
            node: dict[str, Any] = raw_node if isinstance(raw_node, dict) else {}
            raw_span = edge.get("span")
            span: dict[str, Any] = raw_span if isinstance(raw_span, dict) else {}
            loc = (
                f"{span.get('file', '?')}:{span.get('line', '?')}"
                if span.get("line")
                else str(span.get("file") or "")
            )
            action = " ".join(
                x
                for x in (
                    str(edge.get("type") or ""),
                    f"[{edge.get('evidence')}]" if edge.get("evidence") else "",
                )
                if x
            )
            label = f"{loc} {action}".strip()
            if i == len(path) - 1:
                obj = _object_label(node)
                if obj and obj not in label:
                    label += f" {obj}"
                confidence = str(edge.get("confidence") or "")
                if confidence:
                    label += f" · {confidence} confidence"
            entries.append((i - 1, label))
        return entries
    lines = list(_behaviour_lines(caps))
    if lines:
        line = lines[0]
        confidence = ""
        if " · " in line:
            body, confidence = line.rsplit(" · ", 1)
            confidence = " · " + confidence
        else:
            body = line
        parts = [p.strip() for p in body.split(" → ") if p.strip()]
        for depth, part in enumerate(parts):
            loc, action = _split_tree_segment(part)
            label = f"{loc} {action}" if loc and action else (loc or action)
            if depth == len(parts) - 1 and confidence:
                label += confidence
            entries.append((depth, label))
        return entries
    active = [f for f in findings if isinstance(f, dict) and not f.get("suppressed")]
    chosen = []
    by_id = {_plain_evidence_id(f, i): f for i, f in enumerate(active)}
    for eid in (decision or {}).get("decisive_evidence_ids") or []:
        f = by_id.get(str(eid))
        if f is not None and f not in chosen:
            chosen.append(f)
    if not chosen:
        chosen = sorted(
            active,
            key=lambda f: (
                -SEV_ORDER.get(str(f.get("severity")), -1),
                str(f.get("file") or ""),
                int(f.get("line") or 0),
            ),
        )
    for f in chosen[:1]:
        loc = _finding_location(f)
        tier = f" [{f.get('evidence')}]" if f.get("evidence") else ""
        entries.append((0, loc))
        entries.append((1, f"{f.get('title') or _rule_of(f)}{tier}"))
    return entries


def _risk_categories(meta, findings):
    active = [
        f
        for f in findings
        if isinstance(f, dict)
        and not f.get("suppressed")
        and str(f.get("severity") or "") in ("critical", "high", "medium", "low")
    ]
    caps = meta.get("capabilities") if isinstance(meta.get("capabilities"), dict) else {}
    cats = []

    def add(label):
        if label not in cats:
            cats.append(label)

    for f in active:
        text = " ".join(str(f.get(k) or "") for k in ("rule", "title", "meaning")).lower()
        if any(
            k in text
            for k in (
                "secret",
                "credential",
                "ssh",
                "id_rsa",
                ".env",
                "wallet",
                "token",
                "password",
                "private key",
                "api key",
            )
        ):
            add("Credential access")
        if any(
            k in text
            for k in (
                "postinstall",
                "preinstall",
                "lifecycle",
                "install script",
                "install hook",
                "download-and-execute",
                "pipe to shell",
                "subprocess",
                "os.system",
                "child_process",
                "eval(",
                "exec(",
                "automatic",
            )
        ):
            add("Automatic execution")
        if any(
            k in text
            for k in (
                "network",
                "remote",
                "http://",
                "https://",
                "telemetry",
                "tracker",
                "upload",
                "exfil",
                "curl",
                "wget",
                "socket",
            )
        ):
            add("External communication")
        if any(
            k in text
            for k in (
                "privacy",
                "pii",
                "personal data",
                "cookie-write",
                "cookie-flags",
                "tracking",
                "analytics",
                "telemetry",
                "third-party",
                "data collection",
            )
        ):
            add("Data collection / privacy")
        if any(
            k in text
            for k in (
                "vulnerab",
                "dependency-confusion",
                "malicious package",
                "osv",
                "cve-",
                "dependency",
            )
        ):
            add("Dependency risk")
        if any(
            k in text
            for k in (
                "unpinned",
                "provenance",
                "attestation",
                "signature",
                "release-drift",
                "supply-chain",
            )
        ):
            add("Supply-chain integrity")
        if any(
            k in text for k in ("prompt", "instruction", "agent", "skill", "mcp", "tool poisoning")
        ):
            add("Agent instruction risk")
        if any(k in text for k in ("write", "delete", "overwrite", "filesystem", "file system")):
            add("Filesystem changes")
    network = [
        e
        for e in (caps.get("network") or [])
        if isinstance(e, dict) and not e.get("doc") and not e.get("test")
    ]
    if network:
        add("External communication")
    fs = [
        e
        for e in (caps.get("filesystem") or [])
        if isinstance(e, dict) and not e.get("doc") and not e.get("test")
    ]
    if fs:
        add("Credential access")
    procs = [
        e
        for e in (caps.get("processes") or [])
        if isinstance(e, dict) and not e.get("doc") and not e.get("test")
    ]
    if procs:
        add("Automatic execution")
    if not cats and active:
        add("Findings need review")
    return cats[:5]


def render_scan_report(
    meta,
    findings,
    v,
    why,
    counts,
    notes,
    ai,
    use_color,
    maxn=40,
    min_sev="info",
    group_by=None,
    verbose=False,
    max_compact=10,
):
    """Default scan console output: compact, task-oriented and phone-width friendly.

    ``verbose=True`` delegates to the full technical renderer. JSON, exit codes,
    findings and verdicts are unchanged.
    """
    if verbose:
        render_report(
            meta,
            findings,
            v,
            why,
            counts,
            notes,
            ai,
            use_color,
            maxn,
            min_sev,
            group_by=group_by,
            verbose=True,
        )
        return
    C = (lambda code, s: f"\033[{code}m{s}\033[0m") if use_color else (lambda code, s: s)
    unicode = _use_unicode_output()
    dog = "🐕" if unicode else "[dog]"
    sym = {
        "BLOCK": "✗",
        "REVIEW": "!",
        "ALLOW": "✓",
        "INSUFFICIENT": "?",
        "RED": "✗",
        "YELLOW": "!",
        "GREEN": "✓",
    }
    if not unicode:
        sym = {
            "BLOCK": "[x]",
            "REVIEW": "[!]",
            "ALLOW": "[ok]",
            "INSUFFICIENT": "[?]",
            "RED": "[x]",
            "YELLOW": "[!]",
            "GREEN": "[ok]",
        }
    bullet = "•" if unicode else "-"
    tree_mark = "└─" if unicode else "\\--"
    width = max(20, min(100, shutil.get_terminal_size((80, 24)).columns))

    def emit(text, indent=""):
        text = str(text or "").strip()
        if not text:
            return
        avail = max(8, width - len(indent))
        for part in textwrap.wrap(
            text, width=avail, break_long_words=True, break_on_hyphens=True
        ) or [""]:
            print(indent + part)

    def emit_tree(depth, label):
        base = "  " + "  " * depth
        marker = (tree_mark + " ") if depth > 0 else ""
        avail = max(8, width - len(base) - len(marker))
        parts = textwrap.wrap(
            str(label), width=avail, break_long_words=True, break_on_hyphens=True
        ) or [""]
        print(base + marker + parts[0])
        for part in parts[1:]:
            print(base + " " * len(marker) + part)

    safety = safety_block({"meta": meta})
    problem = safety_schema_problem({"meta": meta}) if safety else None
    enforced = bool(safety and not problem and safety.get("enforcement") == "enforced")
    action = str(safety.get("requested_action") or "") if safety else ""
    decisions = dict(safety_decisions({"meta": meta}))
    decision = decisions.get(action) if enforced else {}
    outcome = _outcome_label(decision.get("outcome")) if decision else ""
    plain = plain_assessment(meta, findings, v, why, counts)
    fast = (
        ((meta.get("tiers") or {}).get("mode") == "fast")
        if isinstance(meta.get("tiers"), dict)
        else False
    )
    label = f"FAST · {v}" if fast else str(v)
    partial = " (partial)" if meta.get("complete") is False else ""

    print()
    print(C("1", f"{dog} RepoBeagle {VERSION}"))
    emit(str(meta.get("target", "?")), "  ")
    render_provenance(meta, use_color, verbose=False, width=width)

    action_words = {
        "install": "INSTALLATION",
        "execute": "EXECUTION",
        "download": "DOWNLOAD",
        "extract": "EXTRACTION",
        "open": "OPENING",
        "load": "LOADING",
        "inspect-isolated": "ISOLATED INSPECTION",
    }
    if enforced and outcome in ("ALLOW", "REVIEW", "BLOCK", "INSUFFICIENT"):
        print()
        code = {"BLOCK": "1;31", "REVIEW": "1;33", "ALLOW": "1;32", "INSUFFICIENT": "1;33"}.get(
            outcome, "1"
        )
        word = action_words.get(action, action.upper())
        verdict_line = (
            f"{sym.get(outcome, '?')} {outcome} {word}"
            if outcome != "INSUFFICIENT"
            else f"{sym['INSUFFICIENT']} INSUFFICIENT EVIDENCE FOR {word}"
        )
        emit(C(code, verdict_line))
    else:
        code = {"RED": "1;31", "YELLOW": "1;33", "GREEN": "1;32"}.get(str(v), "1")
        phrase = {"RED": "DO NOT RUN", "YELLOW": "REVIEW", "GREEN": "NO BLOCKING FINDINGS"}.get(
            str(v), "UNKNOWN"
        )
        print()
        emit(C(code, f"{sym.get(str(v), '?')} {label} — {phrase}"))

    why_text = _compact_why(meta, findings, plain, decision)
    if why_text:
        emit(why_text, "  ")
    judge = meta.get("judge")
    if isinstance(judge, dict) and judge.get("status") in (
        "block",
        "review",
        "invalid",
        "unavailable",
        "skipped",
    ):
        reason_codes = {str(x) for x in (decision or {}).get("reason_codes") or []}
        suffix = " (JUDGE_BLOCK)" if "JUDGE_BLOCK" in reason_codes else ""
        emit(f"Action judge — {judge['status']}{suffix}", "  ")
    demoted_meta = meta.get("ai_demoted") if isinstance(meta.get("ai_demoted"), dict) else {}
    demoted_count = int(demoted_meta.get("findings") or 0)
    if demoted_count:
        demoted = next(
            (
                f
                for f in findings
                if isinstance(f, dict) and f.get("ai_demoted") and isinstance(f.get("ai"), dict)
            ),
            None,
        )
        detail = ""
        if demoted is not None:
            ai_meta = demoted.get("ai") or {}
            detail = (
                f" (ai: {ai_meta.get('classification', '?')} "
                f"(demoted from {ai_meta.get('original_severity', '?')}))"
            )
        emit(f"AI demotion: {demoted_count} finding(s) lowered to info{detail}", "  ")
    if meta.get("complete") is False:
        emit("Partial scan: incomplete analysis; GREEN is unproven.", "  ")
    tools = meta.get("tools") if isinstance(meta.get("tools"), dict) else {}
    failed_scanners = sorted(
        name
        for name, entry in tools.items()
        if isinstance(entry, dict) and entry.get("ok") is False
    )
    if failed_scanners:
        emit("Scanners unavailable/failed: " + ", ".join(failed_scanners), "  ")
    if (meta.get("coverage") or {}).get("files_scanned") == 0:
        emit("No source files inspected. Risk color alone cannot authorize use.", "  ")
    scope = meta.get("scope") if isinstance(meta.get("scope"), dict) else {}
    if scope.get("scope") == "changed":
        emit(
            f"scope: changed files only ({scope.get('changed_files')} since {scope.get('since')})",
            "  ",
        )
        emit("pre-existing findings elsewhere are not re-reported", "  ")

    print(C("1", "\nWHAT HAPPENS"))
    tree = _compact_tree(meta, findings, decision)
    if tree:
        for depth, line in tree:
            emit_tree(depth, line)
    else:
        emit("No behaviour path established from static evidence.", "  ")

    print(C("1", "\nRISK"))
    cats = _risk_categories(meta, findings)
    if cats:
        for cat in cats:
            emit(f"{bullet} {cat}", "  ")
    else:
        emit(f"{bullet} No blocking risk categories in the inspected scope", "  ")

    print(C("1", "\nRECOMMENDATION"))
    active = [
        f
        for f in findings
        if isinstance(f, dict) and not f.get("suppressed") and f.get("severity") in SEV_ORDER
    ]
    remediation = _recommendation(findings, decision, plain)
    if not remediation:
        remediation = (
            "No blocking action required; review the findings before relying on this scan."
        )
    emit(remediation, "  ")
    detail_requested = bool(group_by) or str(min_sev) != "info" or int(maxn or 40) >= 10**6
    if detail_requested:
        thr = SEV_ORDER.get(str(min_sev), 0)
        shown_findings = [f for f in active if SEV_ORDER.get(str(f.get("severity")), -1) >= thr]
        limit = int(maxn or 40) if int(maxn or 40) < 10**6 else 10**6
        if shown_findings:
            print()
            if str(min_sev) != "info":
                hidden = len(active) - len(shown_findings)
                emit(
                    f"printing findings at/above {min_sev} ({hidden} hidden; counts/verdict cover all)",
                    "  ",
                )
            if len(shown_findings) > limit:
                print(C("1", f"Findings ({len(shown_findings)}, top {limit}):"))
            else:
                print(C("1", f"Findings ({len(shown_findings)}):"))
            if group_by == "owner":
                groups: dict[str, list[dict[str, Any]]] = {}
                for f in shown_findings:
                    groups.setdefault(str(f.get("owner") or "unowned"), []).append(f)
                shown = 0
                for owner in sorted(groups, key=lambda o: (o == "unowned", o.lower())):
                    if shown >= limit:
                        break
                    group = groups[owner]
                    emit(f"Owner {owner} ({len(group)} finding(s))", "  ")
                    for f in group:
                        if shown >= limit:
                            break
                        emit(
                            f"{str(f.get('severity', '?')).upper():<8} {_finding_location(f)}  "
                            f"{f.get('title') or _rule_of(f)}",
                            "  ",
                        )
                        shown += 1
            else:
                for f in shown_findings[:limit]:
                    emit(
                        f"{str(f.get('severity', '?')).upper():<8} {_finding_location(f)}  "
                        f"{f.get('title') or _rule_of(f)}",
                        "  ",
                    )
            if len(shown_findings) > limit:
                emit(f"... {len(shown_findings) - limit} more (use --all or --verbose)", "  ")

    prov = meta.get("provenance") if isinstance(meta.get("provenance"), dict) else {}
    elapsed = prov.get("elapsed_seconds")
    if elapsed is None:
        elapsed = meta.get("seconds")
    cov = meta.get("coverage") if isinstance(meta.get("coverage"), dict) else {}
    if cov:
        emit(
            f"Coverage: {cov.get('bytes_scanned_pct', '?')}% source bytes "
            f"({cov.get('files_scanned', '?')}/{cov.get('files_total', '?')} files) · "
            f"{len(active)} findings · {_duration_text(elapsed)}"
        )
        skipped_cov = {
            k: n for k, n in (cov.get("skipped") or {}).items() if n and k != "unsupported"
        }
        unsupported = (cov.get("skipped") or {}).get("unsupported") or 0
        no_rules = (cov.get("languages") or {}).get("no_rules") or {}
        if skipped_cov:
            emit("not read: " + ", ".join(f"{n} {k}" for k, n in skipped_cov.items()), "  ")
        if unsupported or no_rules:
            bits = ([f"{unsupported} unsupported extension(s)"] if unsupported else []) + [
                f"{n} ({c})" for n, c in no_rules.items()
            ]
            emit("no language rules for: " + ", ".join(bits), "  ")
    else:
        emit(f"{len(active)} findings · {_duration_text(elapsed)}", "  ")
    if fast:
        tiers = meta.get("tiers") if isinstance(meta.get("tiers"), dict) else {}
        emit(f"tier: FAST ({', '.join(tiers.get('skipped') or [])} skipped)")
    if meta.get("persona"):
        emit(f"persona: {(meta.get('persona') or {}).get('name')}")
    vc = {"RED": "1;31", "YELLOW": "1;33", "GREEN": "1;32"}.get(str(v), "1")
    emit(C(vc, f"VERDICT: {label}{partial}"), "  ")


def render_report(
    meta,
    findings,
    v,
    why,
    counts,
    notes,
    ai,
    use_color,
    maxn=40,
    min_sev="info",
    group_by=None,
    verbose=True,
):
    C = (lambda code, s: f"\033[{code}m{s}\033[0m") if use_color else (lambda code, s: s)
    vc = {"RED": "1;41;97", "YELLOW": "1;43;30", "GREEN": "1;42;30"}.get(v, "1;47;30")
    if v not in ("RED", "YELLOW", "GREEN"):
        v = "UNKNOWN"
    sc = {"critical": "1;91", "high": "91", "medium": "93", "low": "96", "info": "37"}
    tiers = meta.get("tiers") if isinstance(meta.get("tiers"), dict) else {}
    fast = tiers.get("mode") == "fast"
    label = f"FAST · {v}" if fast else v
    print(C("1", f"\nRepoBeagle {VERSION}  |  {meta['target']}"))
    render_provenance(meta, use_color, verbose=verbose)
    heading = _decision_heading(meta)
    if heading:
        print(C("1", heading))
        judge = meta.get("judge")
        if isinstance(judge, dict) and judge.get("status") in (
            "block",
            "review",
            "invalid",
            "unavailable",
            "skipped",
        ):
            print(f"  Action judge — {judge['status']}")
    plain = plain_assessment(meta, findings, v, why, counts)
    print(C("1", f"  Summary — {plain['summary']}"))
    if plain["decisive"]:
        print("  Decisive evidence:")
        for line in plain["decisive"]:
            print(f"    - {line}")
    else:
        print(f"  Decisive evidence — {plain['decisive_note']}")
    print(f"  Confidence — {plain['confidence']}: {plain['confidence_reason']}")
    if plain["remediation"]:
        print(f"  What to do — {plain['remediation']}")
    if (meta.get("coverage") or {}).get("files_scanned") == 0:
        print(C("1", "  No source files inspected. Risk color alone cannot authorize use."))
    persona = (meta.get("persona") or {}).get("name")
    print(
        f"mode: {meta['mode']}   profile: {meta['profile']}"
        + (f"   persona: {persona}" if persona else "")
        + f"   files: {meta['files']}   time: {meta['seconds']}s"
        + (f"   tier: FAST ({', '.join(tiers.get('skipped') or [])} skipped)" if fast else "")
    )
    if (meta.get("scope") or {}).get("scope") == "changed":
        scp = meta["scope"]
        print(
            C(
                "1",
                f"  scope: changed files only ({scp.get('changed_files')} since {scp.get('since')}); "
                "pre-existing findings elsewhere are not re-reported",
            )
        )
    print(
        "tools: "
        + ", ".join(
            f"{k}({t['findings']}{'' if t['ok'] else ' !'})" for k, t in meta["tools"].items()
        )
    )
    partial = " (partial)" if meta.get("complete") is False else ""
    if fast:
        print(C("1", "  Tier: FAST — declared reduced scope; GREEN here is not a full-scan GREEN."))
    print("\n" + C(vc, f"  VERDICT: {label}{partial}  ") + "  " + why)
    print(
        f"  critical {counts['critical']}  high {counts['high']}  medium {counts['medium']}  low {counts['low']}\n"
    )
    if meta.get("suppressed"):
        print(
            C(
                "2",
                f"  suppressed {meta['suppressed']} finding(s) via {SUPPRESS_FILE} (kept in --json with suppressed=true)",
            )
        )
    caps = meta.get("capabilities") or {}
    code = lambda k: [e for e in (caps.get(k) or []) if not e.get("doc") and not e.get("test")]
    hidden = sum(
        len(caps.get(k) or []) - len(code(k))
        for k in ("network", "filesystem", "processes", "environment", "storage")
    )
    bits = [
        f"{len(code(k))} {label}"
        for k, label in (
            ("network", "host(s)"),
            ("filesystem", "secret path(s)"),
            ("processes", "subprocess(es)"),
            ("environment", "env var(s)"),
            ("storage", "storage use(s)"),
        )
        if code(k)
    ]
    if bits:
        print(
            C(
                "1",
                "  Capabilities: "
                + ", ".join(bits)
                + (f" (+{hidden} documentation/test hidden)" if hidden else "")
                + "  (repobeagle map for detail)",
            )
        )
    for line in _behaviour_lines(caps):
        print(f"  Path · {line}")
    graph = caps.get("graph") or {}
    if graph.get("gaps") or graph.get("error"):
        print("  Behaviour analysis incomplete. See the graph in the JSON report.")
    cov = meta.get("coverage") or {}
    if cov:
        unread = {k: n for k, n in (cov.get("skipped") or {}).items() if n and k != "unsupported"}
        unsupported = (cov.get("skipped") or {}).get("unsupported") or 0
        no_rules = (cov.get("languages") or {}).get("no_rules") or {}
        line = (
            f"  Coverage: {cov.get('bytes_scanned_pct', '?')}% of source bytes covered by language-aware rules "
            f"({cov.get('files_scanned', '?')}/{cov.get('files_total', '?')} files)"
        )
        if unread:
            line += "; not read: " + ", ".join(f"{n} {k}" for k, n in unread.items())
        if unsupported or no_rules:
            bits = ([f"{unsupported} unsupported extension(s)"] if unsupported else []) + [
                f"{n} ({c})" for n, c in no_rules.items()
            ]
            line += "; no language rules for: " + ", ".join(bits)
        print(line)
    if meta.get("privacy_summary"):
        prof = privacy_profile(meta["privacy_summary"])
        if prof:
            print(C("1", prof))
        if meta.get("pii_redacted") and any(
            f["tool"] in ("privacy", "telemetry") for f in findings
        ):
            print(
                C("2", "  PII in snippets/titles is redacted; use --no-redact to show raw values.")
            )
        print(C("1", "Privacy summary:"))
        for group, vals in meta["privacy_summary"].items():
            if isinstance(vals, dict):
                line = "; ".join(
                    f"{k}: {', '.join(v[:5])}" + (" …" if len(v) > 5 else "")
                    for k, v in vals.items()
                )
            else:
                line = ", ".join(vals[:8]) + (" …" if len(vals) > 8 else "")
            print(f"  {group}: {line}")
    if ai:
        print(
            C("1", "AI review: ")
            + f"intent={ai.get('intent')} confidence={ai.get('confidence')}\n  {ai.get('summary', '')}"
        )
        for k in ai.get("key_concerns", [])[:5]:
            print(f"   - {k}")
        print()
    total = len(findings)
    thr = SEV_ORDER.get(min_sev, 0)
    findings = [f for f in findings if SEV_ORDER[f["severity"]] >= thr]
    fs = sorted(findings, key=lambda f: (-SEV_ORDER[f["severity"]], f["file"], f["line"]))
    if min_sev != "info":
        print(
            C(
                "2",
                f"  printing findings at/above {min_sev} ({total - len(fs)} hidden; counts/verdict cover all)",
            )
        )

    if maxn == 40:
        unique = {json.dumps(f, sort_keys=True): f for f in fs}
        if len(unique) < len(fs):
            print(f"  {len(fs) - len(unique)} duplicate rows grouped (use --all for every row)")
            fs = list(unique.values())

    def show(f):
        loc = f"{f['file']}:{f['line']}" if f["line"] else f["file"]
        print(
            f"  {C(sc[f['severity']], f['severity'].upper().ljust(8))} [{f['tool']}] {C('1', loc)}"
            + (f"  package: {f['package']}" if f.get("package") else "")
            + (f"  evidence: {f['evidence']}" if f.get("evidence") else "")
            + (f"  owner: {f['owner']}" if f.get("owner") else "")
        )
        print(f"           {f['title']}")
        if f["snippet"]:
            print(f"           > {f['snippet'][:140]}")
        if f["meaning"]:
            print(f"           {C('2', f['meaning'][:200])}")
        if f.get("remediation"):
            print(f"           {C('2', 'fix: ' + f['remediation'][:180])}")
        ai_t = f.get("ai") if isinstance(f.get("ai"), dict) else {}
        if ai_t.get("classification"):
            demoted = (
                f" (demoted from {ai_t.get('original_severity', '?')})"
                if f.get("ai_demoted")
                else ""
            )
            cls, reason = str(ai_t.get("classification")), str(ai_t.get("reason") or "")[:180]
            print(f"           {C('2', f'ai: {cls}{demoted} — ' + reason)}")
        if f.get("dependency_path"):
            print(f"           {C('2', 'via: ' + ' → '.join(f['dependency_path']))}")
        elif f.get("dependency_note"):
            print(f"           {C('2', 'via: ' + f['dependency_note'])}")

    if fs:
        print(C("1", f"Findings ({len(fs)}, showing {min(len(fs), maxn)}):"))
    if group_by == "owner":
        groups: dict[str, list] = {}
        for f in fs:
            groups.setdefault(str(f.get("owner") or "unowned"), []).append(f)
        shown = 0
        for owner in sorted(groups, key=lambda o: (o == "unowned", o.lower())):
            group = groups[owner]
            print(C("1", f"\n  Owner {owner} ({len(group)} finding(s))"))
            for f in group:
                if shown >= maxn:
                    break
                show(f)
                shown += 1
    else:
        for f in fs[:maxn]:
            show(f)
    if len(fs) > maxn:
        print(f"  ... {len(fs) - maxn} more (use --json or --all)")
    checks = meta.get("checks")
    if verbose and isinstance(checks, dict) and checks:
        zero = [r for r, v in checks.items() if v.get("evaluated") and not v.get("hits")]
        with_hits = [r for r, v in checks.items() if v.get("evaluated") and v.get("hits")]
        not_evaluated = [r for r, v in checks.items() if not v.get("evaluated")]
        parts = [
            f"{len(checks)} rule(s): {len(with_hits)} with hits, {len(zero)} evaluated with zero hits"
        ]
        if zero:
            parts.append("no hits: " + ", ".join(zero[:10]))
        if with_hits:
            parts.append("with hits: " + ", ".join(with_hits[:10]))
        if not_evaluated:
            parts.append("not evaluated: " + ", ".join(not_evaluated[:10]))
        print(C("1", "\nChecks run: ") + "; ".join(parts))
    safety = meta.get("safety") if isinstance(meta.get("safety"), dict) else None
    if safety:
        problem = safety_schema_problem({"meta": meta})
        print(C("1", "\nAction decisions:"))
        if problem:
            print(f"  {problem}")
        requested = safety.get("requested_action")
        for action, dec in safety_decisions({"meta": meta}):
            if not verbose and action != requested:
                continue
            mark = "*" if action == requested else " "
            outcome = _outcome_label(dec.get("outcome"))
            codes = ", ".join(str(x) for x in dec.get("reason_codes") or []) or "-"
            print(f" {mark} {action:<16} {outcome:<12} {codes}")
    if not heading:
        print(C("1", "\nRecommended actions:"))
        for a in ACTIONS.get(v, ACTIONS["GREEN"]):
            print(f"  - {a}")
    if notes:
        print(C("2", "\nNotes:"))
        for n in notes:
            print(C("2", f"  - {n}"))
    print(
        "\n"
        + C(vc, f"  VERDICT: {label}  ")
        + f"  critical {counts['critical']}  high {counts['high']}  medium {counts['medium']}  low {counts['low']}"
    )
    if heading:
        print(C("1", heading))


def fast_badge_problem(meta, badge):
    """Why a published badge fails to carry the report's FAST tier, or None when consistent.

    The tier weakens the verdict, so the badge (the surface most readers see) must say so.
    A report that declares FAST without a labeled badge is rejected by `verify`.
    """
    fast = isinstance(meta, dict) and (meta.get("tiers") or {}).get("mode") == "fast"
    if fast:
        if not isinstance(badge, dict):
            return "report declares the FAST tier but no badge.json was supplied"
        message = str(badge.get("message") or "")
        if "FAST" not in message or badge.get("fast") is not True:
            return "report declares the FAST tier but badge.json does not label it FAST"
        return None
    if isinstance(badge, dict) and badge.get("fast") is True:
        return "badge.json claims the FAST tier but the report does not declare it"
    return None


def collapse(fs, limit=20):
    """Collapse floods of identical-title findings (e.g. 30k archives) into one summary each."""
    groups: dict[tuple[Any, ...], list[dict]] = {}
    for f in fs:
        groups.setdefault((f["tool"], f["severity"], f["title"]), []).append(f)
    out = []
    for (tool, sev, title), items in groups.items():
        if len(items) > limit and tool == "agent-checks" and items[0]["line"] == 0:
            out += items[:3]
            out.append(
                finding(
                    tool,
                    sev,
                    "(many files)",
                    0,
                    f"{title} x{len(items)} total",
                    ", ".join(i["file"] for i in items[3:6]) + ", ...",
                    f"{len(items) - 3} more files with the same finding (full list in --json raw_findings_count).",
                )
            )
        else:
            out += items
    return out


def dedupe(fs):
    seen, out = set(), []
    for f in sorted(fs, key=lambda f: -SEV_ORDER[f["severity"]]):
        k = (f["file"], f["line"], f["title"])
        if k in seen:
            continue
        seen.add(k)
        out.append(f)
    return out


_WORKDIRS: set[str] = set()


def _cleanup_workdirs():
    for w in list(_WORKDIRS):
        shutil.rmtree(w, ignore_errors=True)
        _WORKDIRS.discard(w)


def _on_signal(signum, frame):
    _cleanup_workdirs()
    raise SystemExit(128 + signum)


def _install_cleanup():
    import atexit

    atexit.register(_cleanup_workdirs)
    for sig in (signal.SIGINT, signal.SIGTERM, getattr(signal, "SIGHUP", None)):
        if sig is not None:
            try:
                signal.signal(sig, _on_signal)
            except (ValueError, OSError):
                pass  # not in main thread


# --- CycloneDX SBOM export (lockfiles -> purls; OSV findings -> vulnerabilities) ------
SBOM_SCHEMA_VERSION = "1.6"


SBOM_SCHEMA_URL = "http://cyclonedx.org/schema/bom-1.6.schema.json"


SBOM_MAX_COMPONENTS = 5000


def _sbom_purl(ecosystem, name, version):
    if ecosystem == "pypi":
        return f"pkg:pypi/{re.sub(r'[-_.]+', '-', name).lower()}@{version}"
    if ecosystem == "npm":
        return f"pkg:npm/{urllib.parse.quote(name, safe='/')}@{version}"
    return f"pkg:cargo/{name}@{version}"


def _sbom_npm(data):
    """[(name, version)] from package-lock.json v1 (nested dependencies) or v2/v3 (packages)."""
    out = []

    def walk(deps):
        for name, meta in (deps or {}).items():
            if not isinstance(meta, dict):
                continue
            if meta.get("version"):
                out.append((str(name), str(meta["version"])))
            walk(meta.get("dependencies"))

    for key, meta in (data.get("packages") or {}).items():
        if not isinstance(meta, dict) or not meta.get("version"):
            continue
        if not key:  # v3 lists the project itself under "" (it is metadata.component)
            continue
        name = str(meta.get("name") or str(key).split("node_modules/")[-1])
        out.append((name, str(meta["version"])))
    walk(data.get("dependencies"))
    return out


def _sbom_requirements(text):
    """[(name, version)] for pinned `name==version` lines; unpinned or ranged requirements are skipped."""
    out = []
    for line in text.splitlines():
        line = line.split("#", 1)[0].strip()
        if not line or line.startswith(("-", "--")):
            continue
        m = re.match(
            r"^([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]*\])?\s*==\s*([A-Za-z0-9][^\s;]*)", line
        )
        if m:
            out.append((m.group(1), m.group(2)))
    return out


def _sbom_cargo(text):
    """[(name, version)] from the `[[package]]` blocks of a Cargo.lock."""
    out, cur = [], {}  # type: list[tuple[str, str]], dict[str, str]

    def flush(block):
        if block.get("name") and block.get("version"):
            out.append((block["name"], block["version"]))

    for line in text.splitlines():
        line = line.strip()
        if line == "[[package]]":
            flush(cur)
            cur = {}
            continue
        m = re.match(r'^(name|version)\s*=\s*"([^"]+)"$', line)
        if m and m.group(1) not in cur:
            cur[m.group(1)] = m.group(2)
    flush(cur)
    return out


def sbom_components(root):
    """({purl: component}, [unparsed manifest paths]) from the lockfiles in the scanned tree."""
    comps: dict[str, dict[str, Any]] = {}
    unparsed: list[str] = []
    for p in iter_files(root):
        if len(comps) >= SBOM_MAX_COMPONENTS:
            break
        try:
            if p.name == "package-lock.json":
                ecosystem, pairs = "npm", _sbom_npm(json.loads(read_text(p) or ""))
            elif p.name == "requirements.txt":
                ecosystem, pairs = "pypi", _sbom_requirements(read_text(p) or "")
            elif p.name == "Cargo.lock":
                ecosystem, pairs = "cargo", _sbom_cargo(read_text(p) or "")
            else:
                continue
        except Exception:
            unparsed.append(rel(root, p))
            continue
        for name, version in pairs:
            purl = _sbom_purl(ecosystem, name, version)
            comps.setdefault(
                purl,
                {
                    "type": "library",
                    "name": name,
                    "version": version,
                    "purl": purl,
                    "bom-ref": purl,
                    "properties": [{"name": "repobeagle:manifest", "value": rel(root, p)}],
                },
            )
    return comps, unparsed


def sbom_report(root, report):
    """CycloneDX 1.6 document for the scanned tree: purls from lockfiles, OSV findings as vulnerabilities.

    Deterministic: components and vulnerabilities are sorted, the serial number is derived from the
    target and commit (no random uuid), and no wall-clock timestamp is written.
    """
    comps, unparsed = sbom_components(root)
    meta = report.get("meta") or {}
    target = str(meta.get("target") or "unknown")
    commit = str(meta.get("commit") or "")
    props = [
        {"name": "repobeagle:verdict", "value": str(report.get("verdict"))},
        {"name": "repobeagle:profile", "value": str(meta.get("profile"))},
        {"name": "repobeagle:ruleset", "value": str(meta.get("ruleset"))},
        {"name": "repobeagle:target", "value": target},
    ]
    if commit:
        props.append({"name": "repobeagle:commit", "value": commit})
    for sev, n in (report.get("counts") or {}).items():
        props.append({"name": f"repobeagle:counts.{sev}", "value": str(n)})
    if unparsed:
        props.append(
            {"name": "repobeagle:unparsed-manifests", "value": ", ".join(sorted(unparsed))}
        )
    if meta.get("complete") is False:
        props.append({"name": "repobeagle:complete", "value": "false"})
    vulns: dict[str, dict[str, Any]] = {}
    for f in report.get("findings") or []:
        if not isinstance(f, dict) or f.get("suppressed") or f.get("tool") != "osv-scanner":
            continue
        m = re.search(r": (\S+)@([^\s]+)$", str(f.get("title") or ""))
        if not m:
            continue
        ref = next(
            (
                purl
                for purl, c in comps.items()
                if c["name"] == m.group(1) and c["version"] == m.group(2)
            ),
            None,
        )
        if not ref:
            continue
        ids = [i.strip() for i in str(f.get("snippet") or "").split(",") if i.strip()]
        for vid in ids or ["unknown"]:
            entry = vulns.setdefault(
                vid,
                {
                    "id": vid,
                    "source": {"name": "OSV"},
                    "affects": [],
                    "ratings": [
                        {
                            "source": {"name": "OSV"},
                            "severity": str(f.get("severity")),
                            "method": "other",
                        }
                    ],
                },
            )
            if not any(aff.get("ref") == ref for aff in entry["affects"]):
                entry["affects"].append({"ref": ref})
            if f.get("remediation") and "recommendation" not in entry:
                entry["recommendation"] = str(f["remediation"])
    return {
        "$schema": SBOM_SCHEMA_URL,
        "bomFormat": "CycloneDX",
        "specVersion": SBOM_SCHEMA_VERSION,
        "serialNumber": "urn:uuid:"
        + str(uuid.uuid5(uuid.NAMESPACE_URL, f"{target}@{commit}#{SBOM_SCHEMA_VERSION}")),
        "version": 1,
        "metadata": {
            "tools": {
                "components": [{"type": "application", "name": "repobeagle", "version": VERSION}]
            },
            "component": {"type": "application", "name": target, "version": commit or "unknown"},
            "properties": props,
        },
        "components": [comps[p] for p in sorted(comps)],
        "vulnerabilities": sorted(
            vulns.values(),
            key=lambda v: (v["id"], v["affects"][0].get("ref", "") if v["affects"] else ""),
        ),
    }

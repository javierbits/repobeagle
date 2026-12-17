#!/usr/bin/env python3
"""Turn a repobeagle --json report into README badge files.

  python3 tools/make_badge.py beagle.json --endpoint badge.json --svg badge.svg --link URL

The endpoint JSON renders with shields.io:
  https://img.shields.io/endpoint?url=https://raw.githubusercontent.com/OWNER/REPO/repobeagle/badge.json
The SVG is a tiny self-hosted fallback for people who do not want shields.io.
Colors follow the verdict: GREEN brightgreen, YELLOW yellow, RED red.
Stdlib only.
"""

import argparse
import json
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from repobeagle.freshness import age_seconds, human_age

COLORS = {
    "GREEN": "brightgreen",
    "YELLOW": "yellow",
    "RED": "red",
    "ALLOW": "brightgreen",
    "REVIEW": "yellow",
    "BLOCK": "red",
    "INSUFFICIENT": "lightgrey",
    "UNKNOWN": "lightgrey",
}
HEXES = {
    "GREEN": "#4c1",
    "YELLOW": "#dfb317",
    "RED": "#cb2431",
    "ALLOW": "#4c1",
    "REVIEW": "#dfb317",
    "BLOCK": "#cb2431",
    "INSUFFICIENT": "#9f9f9f",
    "UNKNOWN": "#9f9f9f",
}
FALLBACK = ("lightgrey", "#9f9f9f")
CHAR_W = 6.5  # approx Verdana 11px advance width per char
PAD = 10  # horizontal padding per side, one side


def _text_w(s):
    return round(len(s) * CHAR_W) + PAD


def _color(verdict):
    return COLORS.get(verdict, FALLBACK[0]), HEXES.get(verdict, FALLBACK[1])


def safety_summary(report):
    """Action decision summary for the badge; unknown schemas never become authorization."""
    meta = report.get("meta") if isinstance(report, dict) else None
    safety = meta.get("safety") if isinstance(meta, dict) else None
    if not isinstance(safety, dict):
        return None
    if safety.get("schema") != "report-safety" or safety.get("schema_version") != 1:
        return {
            "requested_action": safety.get("requested_action"),
            "outcome": "UNKNOWN",
            "enforcement": "unavailable",
            "risk": report.get("verdict"),
            "display_only": True,
        }
    decisions = safety.get("decisions") if isinstance(safety.get("decisions"), dict) else {}
    requested = safety.get("requested_action") or report.get("action")
    dec = decisions.get(requested) if isinstance(decisions.get(requested), dict) else {}
    outcome = dec.get("outcome")
    if outcome not in ("ALLOW", "REVIEW", "BLOCK", "INSUFFICIENT"):
        outcome = "UNKNOWN"
    return {
        "requested_action": requested,
        "outcome": outcome,
        "enforcement": safety.get("enforcement"),
        "risk": report.get("verdict"),
        "reason_codes": list(dec.get("reason_codes") or []),
    }


def badge_verdict(report, verdict):
    """Display label for the badge: enforced decisions never render unqualified GREEN."""
    safety = safety_summary(report)
    if not safety:
        return verdict
    if safety.get("enforcement") != "enforced" and safety.get("display_only") is not True:
        return verdict
    if safety.get("display_only"):
        return "UNKNOWN"
    outcome = safety.get("outcome")
    if outcome == "ALLOW":
        return verdict
    if verdict == "GREEN":
        return outcome
    return verdict


def endpoint_json(
    verdict,
    label,
    link,
    privacy=None,
    privacy_only=False,
    scope=None,
    partial=False,
    age=None,
    fast=False,
    waivers=None,
    safety=None,
):
    color, _ = _color(verdict)
    message = f"FAST · {verdict}" if fast else verdict
    if partial:
        message += " (partial)"
    if age:
        message += f" · {age}"
    d = {"schemaVersion": 1, "label": label, "message": message, "color": color}
    if age:
        d["age"] = age
    if partial:
        d["complete"] = False
    if fast:
        d["fast"] = True  # declared reduced scope: the message says FAST
    if link:
        d["link"] = link
    if privacy_only:
        d["privacy_only"] = True  # verdict covers privacy/telemetry findings only
    if privacy:
        d["privacy"] = privacy
    if scope:
        d["scope"] = {
            "mode": "changed",
            "since": scope.get("since"),
            "changed_files": scope.get("changed_files"),
        }  # diff verdict, not a full-repo one
    if waivers:
        d["waivers"] = waivers  # signed policy waivers: attested or unattested, never implied
    if safety:
        d["safety"] = safety  # requested action outcome is separate from the risk color
    return json.dumps(d, indent=2) + "\n"


def waiver_summary(meta):
    """Badge field for .repobeagle-policy.json: attested only when a bundle was present at scan time."""
    w = meta.get("waivers") if isinstance(meta, dict) else None
    if not isinstance(w, dict):
        return None
    return {
        "attested": w.get("attestation") == "signed",
        "count": len(w.get("entries") or []),
        "suppressed": w.get("suppressed", 0),
    }


def privacy_counts(report):
    """Counts from the report's privacy_summary; extra keys are ignored by shields.io but useful to API consumers."""
    summary = report.get("privacy_summary") or {}
    out = {}
    for group, vals in summary.items():
        n = sum(len(v) for v in vals.values()) if isinstance(vals, dict) else len(vals)
        if n:
            out[group] = n
    return out


def svg(verdict, label, partial=False, age=None, fast=False):
    """Flat-style two-cell badge (label + verdict), no external deps."""
    if fast:
        verdict = f"FAST · {verdict}"
    if partial:
        verdict = f"{verdict} (partial)"
    if age:
        verdict = f"{verdict} · {age}"
    _color_name, hexcolor = _color(verdict)
    lw, vw = _text_w(label), _text_w(verdict)
    total = lw + vw
    mid = lw + vw / 2
    # Reason: text sits at the center of each cell, baseline y=14 for 11px type.
    parts = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{total}" height="20" role="img" aria-label="{label}: {verdict}">',
        f"<title>{label}: {verdict}</title>",
        f'<clipPath id="r"><rect width="{total}" height="20" rx="3" fill="#fff"/></clipPath>',
        '<g clip-path="url(#r)">',
        f'<rect width="{lw}" height="20" fill="#555"/>',
        f'<rect x="{lw}" width="{vw}" height="20" fill="{hexcolor}"/>',
        "</g>",
        '<g fill="#fff" text-anchor="middle" font-family="Verdana,Geneva,DejaVu Sans,sans-serif" font-size="11">',
        f'<text x="{lw // 2 + 1}" y="14" fill="#010101" fill-opacity=".3">{label}</text>',
        f'<text x="{lw // 2}" y="14">{label}</text>',
        f'<text x="{mid + 1}" y="14" fill="#010101" fill-opacity=".3">{verdict}</text>',
        f'<text x="{mid}" y="14">{verdict}</text>',
        "</g>",
        "</svg>",
    ]
    return "\n".join(parts) + "\n"


def main():
    ap = argparse.ArgumentParser(description="repobeagle report -> badge files")
    ap.add_argument("report", help="repobeagle --json output")
    ap.add_argument("--endpoint", help="write shields.io endpoint JSON here")
    ap.add_argument("--svg", help="write a self-hosted SVG badge here")
    ap.add_argument("--label", default="repobeagle")
    ap.add_argument("--link", default="", help="URL opened when the badge is clicked")
    ap.add_argument(
        "--now",
        metavar="ISO|EPOCH",
        help="reference time for the scan age (default: now; use for reproducible badges)",
    )
    a = ap.parse_args()
    try:
        with open(a.report, encoding="utf-8") as fh:
            report = json.load(fh)
    except (OSError, ValueError) as ex:
        print(f"make_badge: cannot read report {a.report}: {ex}", file=sys.stderr)
        return 1
    verdict = report.get("verdict")
    if verdict not in ("GREEN", "YELLOW", "RED"):
        print(f"make_badge: unexpected verdict {verdict!r} in {a.report}", file=sys.stderr)
        return 1
    safety = safety_summary(report)
    display_verdict = badge_verdict(report, verdict)
    partial = (report.get("meta") or {}).get("complete") is False
    meta = report.get("meta") or {}
    fast = isinstance(meta.get("tiers"), dict) and meta["tiers"].get("mode") == "fast"
    now = time.time()
    if a.now:
        try:
            now = float(a.now)
        except ValueError:
            from repobeagle.core import _trend_epoch

            epoch = _trend_epoch(a.now)
            if epoch is None:
                print(f"make_badge: cannot parse --now {a.now!r}", file=sys.stderr)
                return 1
            now = epoch
    age_value = age_seconds(meta, now)
    # Badges show the age from one hour on: "just now" is noise on a freshly published badge,
    # while a month-old claim is exactly what a reader must not miss.
    age = None if age_value is None or age_value < 3600 else human_age(age_value)
    out = False
    privacy = privacy_counts(report)
    privacy_only = (report.get("meta") or {}).get("privacy_mode") == "only"
    scope = (report.get("meta") or {}).get("scope")
    waivers = waiver_summary(report.get("meta") or {})
    if a.endpoint:
        with open(a.endpoint, "w", encoding="utf-8") as fh:
            fh.write(
                endpoint_json(
                    display_verdict,
                    a.label,
                    a.link,
                    privacy,
                    privacy_only,
                    scope,
                    partial,
                    age,
                    fast,
                    waivers,
                    safety,
                )
            )
        out = True
    if a.svg:
        with open(a.svg, "w", encoding="utf-8") as fh:
            fh.write(svg(display_verdict, a.label, partial, age, fast))
        out = True
    if not out:
        print(verdict)  # no files requested: print the verdict for scripts
    return 0


if __name__ == "__main__":
    sys.exit(main())

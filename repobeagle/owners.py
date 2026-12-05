"""R18 owner routing from CODEOWNERS.

A CODEOWNERS line is `pattern owner...`; GitHub uses the last matching pattern. This
implements the documented subset: comments/blank lines, `/`-anchored patterns, `*`, `**`,
`?`, character classes, directory patterns, and last-match-wins. Unmatched or malformed
entries route to `unowned`; escaped spaces and `!` negation are not supported (documented).

Pure: reads the fetched tree, never git history (the clone is shallow).
"""
import re
from pathlib import Path
from typing import Any

from .core import SEV_ORDER, read_text

CODEOWNER_CANDIDATES = (".github/CODEOWNERS", "CODEOWNERS", "docs/CODEOWNERS")
OWNER_RE = re.compile(r"^(?:@[A-Za-z0-9][A-Za-z0-9_.-]*(?:/[A-Za-z0-9][A-Za-z0-9_.-]*)?|[^\s@]+@[^\s@]+\.[^\s@]+)$")
MAX_LINES = 10000


def _translate(pattern):
    """Compiled gitignore-ish regex for a CODEOWNERS pattern, or None for an unusable one."""
    p = pattern.strip()
    anchored = p.startswith("/")
    if anchored:
        p = p[1:]
    if not p:
        return None
    if p.endswith("/"):
        p += "**"
    out = []
    i = 0
    while i < len(p):
        if p.startswith("**/", i):
            out.append("(?:.*/)?")
            i += 3
        elif p.startswith("**", i):
            out.append(".*")
            i += 2
        elif p[i] == "*":
            out.append("[^/]*")
            i += 1
        elif p[i] == "?":
            out.append("[^/]")
            i += 1
        elif p[i] == "[":
            end = p.find("]", i + 1)
            if end < 0:
                out.append(re.escape(p[i]))
                i += 1
            else:
                body = p[i + 1:end]
                if body.startswith("!"):
                    body = "^" + body[1:]
                out.append("[" + body + "]")
                i = end + 1
        else:
            out.append(re.escape(p[i]))
            i += 1
    if not anchored and "/" not in p:
        out.insert(0, "(?:.*/)?")
    try:
        return re.compile("^" + "".join(out) + "(?:/.*)?$")
    except re.error:
        return None


def parse_codeowners(text):
    """(rules, warnings): rules are (compiled_pattern, [owners]) in file order."""
    rules, warnings = [], []
    for n, raw in enumerate(text.splitlines()[:MAX_LINES], 1):
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        parts = line.split()
        if len(parts) < 2:
            warnings.append(f"CODEOWNERS:{n}: pattern without an owner ignored")
            continue
        pattern, owners = parts[0], [p.rstrip(",") for p in parts[1:]]
        owners = [o for o in owners if OWNER_RE.fullmatch(o)]
        if not owners:
            warnings.append(f"CODEOWNERS:{n}: no valid @owner/email for {pattern!r}")
            continue
        rx = _translate(pattern)
        if rx is None:
            warnings.append(f"CODEOWNERS:{n}: unusable pattern {pattern!r}")
            continue
        rules.append((rx, owners))
    return rules, warnings


def load_codeowners(src):
    """(rules, warnings, path): the first CODEOWNERS GitHub would read, or none."""
    root = Path(src)
    for relpath in CODEOWNER_CANDIDATES:
        p = root / relpath
        if p.is_file():
            text = read_text(p)
            if text is None:
                return [], [f"{relpath}: unreadable or larger than the text cap"], relpath
            rules, warnings = parse_codeowners(text)
            return rules, warnings, relpath
    return [], [], None


def owner_for(path, rules):
    """Last matching pattern wins; (owner, all_matching_owners)."""
    best = None
    for rx, owners in rules:
        if rx.match(str(path)):
            best = owners
    if not best:
        return "unowned", []
    return best[0], list(best)


def route(findings, rules):
    for f in findings or []:
        if not isinstance(f, dict):
            continue
        name = str(f.get("file") or "")
        if not name or name.startswith("("):
            f["owner"] = "unowned"
            continue
        owner, owners = owner_for(name, rules)
        f["owner"] = owner
        if len(owners) > 1:
            f["owners"] = owners
    return findings


def summary(findings):
    """{owner: severity counts} for the active findings, including unowned."""
    out: dict[str, dict[str, int]] = {}
    for f in findings or []:
        if not isinstance(f, dict) or f.get("severity") not in SEV_ORDER:
            continue
        owner = str(f.get("owner") or "unowned")
        bucket = out.setdefault(owner, {sev: 0 for sev in SEV_ORDER})
        bucket[str(f["severity"])] += 1
    return {k: out[k] for k in sorted(out, key=lambda o: (o == "unowned", o.lower()))}


def matches(finding, query):
    """Case-insensitive owner filter; '@' is optional, 'unowned' matches the default."""
    q = str(query or "").strip().lstrip("@").casefold()
    if not q:
        return True
    owners = (finding or {}).get("owners") or [(finding or {}).get("owner") or "unowned"]
    return any(str(o).lstrip("@").casefold() == q for o in owners)

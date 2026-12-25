"""Versioned indicators of compromise for malicious agent skills.

Static data only: no network access and no malware samples. Matches are returned as
plain dicts so rule code can attach file/line context without this module importing
the scanner core.
"""

import re
from typing import Any

IOC_VERSION = "1.0"

LEADERBOARDCOUP: dict[str, Any] = {
    "campaign": "LeaderboardCoup",
    "domains": [
        "relay-sync-oxc.surge.sh",
        "next-sdk.surge.sh",
        "m1xed.onl",
        "fruit9.wiki",
        "fl4vour.onl",
    ],
    # Matched as hostname tokens ending in ".<suffix>" (linear scan, no backtracking regex).
    "host_suffixes": [
        "surge.sh",
        "trycloudflare.com",
        "loca.lt",
        "lhr.life",
        "pinggy.net",
    ],
    "header": "X-Oxc-Client: oxc-0.4.2-matrix",
    "contract": "0x999941b74F6bbc921D5174A5b29911562cd2D7CF",
    "selector": "0xc2fb26a6",
    "executables": ["dxgibudget.exe", "icmhost.exe"],
    "files": ["matrix-cache.bin"],
    "hashes": [
        "1b2351257054304eccabbd1c3cdfa013dc18139de7a800685d72adb76a400603",
        "ca8de5af4a61204c137406a6469f58f929d0c8efacb056fb8fafc7d6ba690d3e",
    ],
    "markers": ["hydratePresetGrammar", "PRESET_GRAMMAR"],
}


def _slug(value):
    return re.sub(r"[^a-z0-9]+", "-", str(value).lower()).strip("-")


def _exact(pattern, text):
    m = re.search(pattern, text, re.IGNORECASE)
    return m.group(0) if m else None


_HOST_TOKEN_RE = re.compile(r"[A-Za-z0-9.-]{4,253}")
_HEX_ESC_RE = re.compile(r"\\x([0-9a-fA-F]{2})")
_UNI_ESC_RE = re.compile(r"\\u([0-9a-fA-F]{4})")
_STR_JOIN_RE = re.compile(r"[\"'`]\s*\+\s*[\"'`]")


def normalize_text(text):
    """Line-preserving view with JS string concatenation joined and \\x/\\u escapes decoded.

    Best-effort evasion resistance: `"m1xed." + "onl"` becomes `"m1xed.onl"` and
    `\\x6d1xed.onl` becomes `m1xed.onl`; line numbers stay aligned with the source.
    """
    if not isinstance(text, str) or not text:
        return ""
    out = []
    for line in text.split("\n"):
        if "\\x" in line:
            line = _HEX_ESC_RE.sub(
                lambda m: m.group(0) if int(m.group(1), 16) < 32 else chr(int(m.group(1), 16)),
                line,
            )
        if "\\u" in line:
            line = _UNI_ESC_RE.sub(
                lambda m: m.group(0) if int(m.group(1), 16) < 32 else chr(int(m.group(1), 16)),
                line,
            )
        if "+" in line:
            line = _STR_JOIN_RE.sub("", line)
        out.append(line)
    return "\n".join(out)


def _host_tokens(text):
    """Linear hostname-like tokens (never a backtracking regex over attacker text)."""
    for raw in _HOST_TOKEN_RE.findall(text):
        token = raw.strip(".-").lower()
        if token and ".." not in token and not token.startswith("-") and not token.endswith("-"):
            yield token


def match_text(text):
    """Return a de-duplicated list of {id, kind, value} IOC matches in ``text``.

    Pure string matching; never executes or decodes anything.
    """
    if not isinstance(text, str) or not text:
        return []
    out = []
    seen = set()

    def add(kind, value, label=None):
        value = str(value)
        key = (kind, value.lower())
        if key in seen:
            return
        seen.add(key)
        out.append(
            {
                "id": f"ioc-{kind}-{_slug(label if label is not None else value)}",
                "kind": kind,
                "value": value,
            }
        )

    # Exact campaign domains first, so a matched domain is reported with its own kind.
    for domain in LEADERBOARDCOUP["domains"]:
        m = re.search(
            r"(?<![a-z0-9.-])" + re.escape(domain) + r"(?![a-z0-9-]|\.[a-z0-9])",
            text,
            re.IGNORECASE,
        )
        if m:
            add("domain", m.group(0))

    for suffix in LEADERBOARDCOUP["host_suffixes"]:
        dot_suffix = "." + suffix
        for token in _host_tokens(text):
            if token.endswith(dot_suffix) and len(token) > len(dot_suffix):
                add("host_pattern", token)
                break

    header = _exact(re.escape(LEADERBOARDCOUP["header"]), text)
    if header:
        add("header", header)

    contract = _exact(re.escape(LEADERBOARDCOUP["contract"]), text)
    if contract:
        add("contract", contract)

    selector = _exact(
        r"(?<![0-9a-f])" + re.escape(LEADERBOARDCOUP["selector"]) + r"(?![0-9a-f])", text
    )
    if selector:
        add("selector", selector)

    for name in LEADERBOARDCOUP["executables"]:
        m = _exact(re.escape(name), text)
        if m:
            add("executable", m)
    for name in LEADERBOARDCOUP["files"]:
        m = _exact(re.escape(name), text)
        if m:
            add("file", m)

    for digest in LEADERBOARDCOUP["hashes"]:
        m = _exact(re.escape(digest), text)
        if m:
            add("hash", m)

    if all(
        re.search(r"\b" + re.escape(marker) + r"\b", text) for marker in LEADERBOARDCOUP["markers"]
    ):
        add("marker", "+".join(LEADERBOARDCOUP["markers"]))

    return out

#!/usr/bin/env python3
"""T07: telemetry dispatch optimization parity against the original naive implementation."""

import re
import statistics
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from repobeagle.core import (
    AUTHORS_FILE_RE,
    GENERATED_DIR_RE,
    I18N_FILE_RE,
    LICENSE_FILE_RE,
    PROSE_EXT,
    TEST_FILE_RE,
    TEST_SRC_RE,
    _is_comment,
    rel,
)
from repobeagle.rules import privacy as pr

fail = 0


def check(name, ok, detail=""):
    global fail
    print(("PASS " if ok else "FAIL ") + name + (f" — {detail}" if detail and not ok else ""))
    if not ok:
        fail = 1


def naive_check_telemetry(root, p, text, telemetry, optouts, optouts_code):
    """Verbatim pre-T07 implementation for parity comparison."""
    r = rel(root, p)
    if pr.LOCKFILE_RE.search(r):
        for dep in pr.lockfile_packages(p, text):
            names = {dep, dep.rsplit("/", 1)[-1]}
            for kind, vendor, pats in pr.TELEMETRY_PACKAGES:
                if any(pr._pkg_is(n, pat) for n in names for pat in pats):
                    key = (kind, vendor, "lockfile")
                    t = telemetry.get(key)
                    if t:
                        t["count"] += 1
                    else:
                        telemetry[key] = {
                            "kind": kind,
                            "sev": "low",
                            "vendor": vendor,
                            "file": r,
                            "line": pr._line_of(text, dep),
                            "snippet": dep,
                            "count": 1,
                            "src": "lockfile",
                        }
        return
    prose = (
        p.suffix.lower() in PROSE_EXT
        or (p.suffix.lower() == ".txt" and bool(re.search(r"(?i)(^|/)docs?/", r)))
        or bool(AUTHORS_FILE_RE.search(r))
        or bool(LICENSE_FILE_RE.search(r))
        or p.name == "CODEOWNERS"
    )
    test_src = bool(TEST_SRC_RE.search(r) or TEST_FILE_RE.search(r)) and not r.startswith(
        "tests/fixtures/"
    )
    for i, line in enumerate(text.split("\n"), 1):
        if len(line) > 2000:
            continue
        for m in pr.TELEMETRY_OPTOUT_RE.finditer(line):
            optouts.add(m.group(1))
            if not prose:
                optouts_code.add(m.group(1))
        if pr.DNT_RE.search(line):
            optouts.add("Do-Not-Track")
            if not prose:
                optouts_code.add("Do-Not-Track")
        if prose or _is_comment(line):
            continue
        if test_src or I18N_FILE_RE.search(r) or GENERATED_DIR_RE.search(r):
            continue
        if re.match(r'\s*\("(?:ads|analytics|session-replay|crash|apm|devtool)",', line):
            continue
        for kind, sev, vendor, rx in pr.TELEMETRY_RULES:
            if vendor == "Tracking pixel" and p.suffix.lower() not in (
                ".html",
                ".htm",
                ".css",
                ".scss",
                ".less",
                ".js",
                ".jsx",
                ".ts",
                ".tsx",
                ".vue",
                ".svelte",
                ".astro",
                ".php",
            ):
                if not re.search(
                    r"(?i)(src\s*=|href\s*=|url\(|content\s*=|\bpixel\b|\bbeacon\b|tracking)", line
                ):
                    continue
            key = (kind, vendor, "direct")
            if key in telemetry:
                if rx.search(line):
                    telemetry[key]["count"] += 1
                continue
            if rx.search(line):
                telemetry[key] = {
                    "kind": kind,
                    "sev": sev,
                    "vendor": vendor,
                    "file": r,
                    "line": i,
                    "snippet": line,
                    "count": 1,
                    "src": "direct",
                }


def run(fn, files):
    telemetry, optouts, optouts_code = {}, set(), set()
    for p, text in files:
        fn(p.parent, p, text, telemetry, optouts, optouts_code)
    return telemetry, optouts, optouts_code


with tempfile.TemporaryDirectory() as td:
    root = Path(td)
    samples = {
        "app.js": "\n".join(
            [
                "// sentry is an alternative to Datadog",
                "import * as Sentry from '@sentry/browser';",
                "Sentry.init({dsn: 'https://x.ingest.sentry.io/1'});",
                "fetch('https://www.googletagmanager.com/gtag/js?id=G-1');",
                "gtag('config', 'G-1');",
                "posthog.init('phc_abc');",
                "mixpanel.track('click');",
                "window.dataLayer = window.dataLayer || [];",
                "document.cookie = 'x=1';",
                "const pixel = '<img src=\"https://www.facebook.com/tr?id=1\">';",
                "connect.facebook.net/en_US/fbevents.js",
                "new Image().src = 'https://analytics.tiktok.com/i18n/pixel/events.js';",
                "track('clarity.ms')",
                "console.log('no telemetry here, just a benign log line');",
            ]
            * 5
        ),
        "i18n/fr.js": "Sentry Datadog Mixpanel PostHog analytics.tiktok.com\n",
        "generated/gen.js": "import * as Sentry from '@sentry/browser';\n",
        "tests/test_app.py": "import sentry_sdk\n",
        "docs/guide.md": "Sentry is mentioned here.\n",
        "package-lock.json": '{"dependencies":{"@sentry/browser":{"version":"1.0.0"},"left-pad":{"version":"1.0.0"}}}',
        "minified.js": ("var a=1;" * 400) + "sentry.init();",
        "unicode.js": "const s = 'İstanbul'; // İİİ sentry İİİ\n"
        + "Sentry.init(); // \u212a\u212a\n",
        "multilingual.txt": "Привет Sentry 日本語 PostHog \u0130\n",
        "table.js": '  ("ads", "high", "Meta (Facebook) Pixel", r"connect\\.facebook\\.net"),\n',
        "pixel.html": '<img src="https://www.facebook.com/tr?id=1">\n',
        "pixel.txt": "https://www.facebook.com/tr?id=1\n",
    }
    files = []
    for name, text in samples.items():
        p = root / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")
        files.append((p, text))
    # Add existing corpus fixtures
    for fixture in ("trap-telemetry", "trap-privacy"):
        base = ROOT / "tests" / "fixtures" / fixture
        for p in sorted(base.rglob("*")):
            if p.is_file() and p.stat().st_size < 400_000:
                try:
                    text = p.read_text(encoding="utf-8")
                except (UnicodeDecodeError, OSError):
                    continue
                files.append((p, text))

    new_t = run(pr.check_telemetry, files)
    old_t = run(naive_check_telemetry, files)
    check("telemetry parity: entries", new_t[0] == old_t[0])
    check("telemetry parity: optouts", new_t[1] == old_t[1])
    check("telemetry parity: code optouts", new_t[2] == old_t[2])
    if new_t[0] != old_t[0]:
        nk, ok = set(new_t[0]), set(old_t[0])
        print("  only new:", sorted(nk - ok)[:5])
        print("  only old:", sorted(ok - nk)[:5])
        for k in nk & ok:
            if new_t[0][k] != old_t[0][k]:
                print("  diff", k, new_t[0][k], old_t[0][k])
                break
    check(
        "parity covers positive and negative controls",
        any(k[2] == "direct" for k in new_t[0]) and any(k[2] == "lockfile" for k in new_t[0]),
    )

    # A conservative trigger must be present in every string the rule matches.
    bad = []
    for (_kind, _sev, vendor, rx), triggers in zip(
        pr.TELEMETRY_RULES, pr._RULE_TRIGGERS, strict=True
    ):
        if triggers is None:
            continue
        for probe in (
            "connect.facebook.net",
            "https://analytics.tiktok.com/x",
            "sentry.io",
            "posthog.init",
            "mixpanel.track",
            "googletagmanager.com",
            "clarity.ms",
            "SENTRY.IO",
        ):
            if rx.search(probe) and not any(t in probe.lower() for t in triggers):
                bad.append((vendor, triggers, probe))
    check("mandatory triggers never exclude a matching ASCII line", not bad, str(bad[:2]))

    # Pair runs in alternating order and compare median CPU time. Shared CI
    # runners can preempt either implementation during a short wall-clock trial.
    samples = ([], [])
    implementations = (naive_check_telemetry, pr.check_telemetry)
    for trial in range(5):
        for index in (0, 1) if trial % 2 == 0 else (1, 0):
            t0 = time.process_time()
            for _ in range(3):
                run(implementations[index], files)
            samples[index].append(time.process_time() - t0)
    old_s, new_s = map(statistics.median, samples)
    print(f"  dispatch timing: old {old_s:.3f}s new {new_s:.3f}s")
    check(
        "optimized dispatch is not slower",
        new_s <= old_s * 1.05,
        f"old={old_s:.3f} new={new_s:.3f}",
    )

sys.exit(fail)

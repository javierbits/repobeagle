#!/usr/bin/env python3
"""Card rendering: field derivation from a report, and the failure modes that matter.

No browser is required. The render smoke test is skipped when no Chromium is found,
because the command is documented to degrade to HTML instead of failing.
"""

import json
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from repobeagle import card

fail = 0


def check(name, ok, detail=""):
    global fail
    print(("PASS " if ok else "FAIL ") + name + (f" — {detail}" if detail and not ok else ""))
    if not ok:
        fail = 1


def raises(fn, *a, **kw):
    try:
        fn(*a, **kw)
    except ValueError as ex:
        return str(ex)
    return ""


GREEN = {
    "verdict": "GREEN",
    "counts": {"low": 1},
    "meta": {
        "target": "https://huggingface.co/owner/model",
        "scanned_sha": "a" * 40,
        "scanned_at": "2026-12-02T21:40:00Z",
        "profile": "balanced",
    },
    "findings": [
        {
            "tool": "privacy",
            "severity": "low",
            "file": "web/index.html",
            "line": 4,
            "title": "cookie-flags: cookie set without Secure",
        }
    ],
}
RED = json.loads(json.dumps(GREEN))
RED["verdict"] = "RED"
RED["findings"] = [
    {"tool": "privacy", "severity": "low", "file": "web/a.html", "line": 2, "title": "low thing"},
    {
        "tool": "agent",
        "severity": "critical",
        "file": "tokenizer_config.json",
        "line": 1,
        "title": "chat-template-command: the template prints a shell command",
        "remediation": "Read that template before loading the model.",
    },
]

check(
    "target: huggingface url",
    card.target_parts("https://huggingface.co/owner/model") == ("huggingface", "owner/model"),
)
check(
    "target: github url with .git",
    card.target_parts("https://github.com/owner/repo.git") == ("github", "owner/repo.git"),
)
check(
    "target: modelscope model page",
    card.target_parts("https://www.modelscope.ai/models/Qwen/Qwen3-0.6B")
    == ("modelscope", "Qwen/Qwen3-0.6B"),
)
check(
    "target: modelscope dataset page",
    card.target_parts("https://www.modelscope.cn/datasets/owner/data")
    == ("modelscope", "datasets/owner/data"),
)
check(
    "target: local dir is not a source", card.target_parts("/home/someone/checkout") == (None, None)
)
check("when: iso -> display", card.display_when("2026-12-02T21:40:00Z") == "02 Dec 2026, 21:40 UTC")
check("when: unparseable passes through", card.display_when("yesterday") == "yesterday")

recs = card.auto_recommendations(GREEN)
check("auto GREEN: two lines", len(recs) == 2 and all(r.strip() for r in recs), repr(recs))
check("auto GREEN: names the threshold", "balanced" in recs[0], recs[0])
recs = card.auto_recommendations(RED)
check("auto RED: worst finding first, not file order", "chat-template-command" in recs[0], recs[0])
check("auto RED: carries the remediation", "template" in recs[1].lower(), recs[1])
check(
    "auto: never longer than the fit budget",
    all(len(r) <= card.REC_MAX for r in card.auto_recommendations(RED)),
)

c = card.build_card(GREEN)
check(
    "build: derived source/repo/sha/when",
    (c["source"], c["repo"], c["commit"]) == ("huggingface", "owner/model", "a" * 40),
)
ms = json.loads(json.dumps(GREEN))
ms["meta"]["target"] = "https://www.modelscope.ai/models/Qwen/Qwen3-0.6B"
msc = card.build_card(ms)
check(
    "build: modelscope source/repo",
    (msc["source"], msc["repo"]) == ("modelscope", "Qwen/Qwen3-0.6B"),
)
check("build: modelscope card renders its own mark", "ModelScope" in card.build_html(msc))
check("build: two recommendation lines", len(c["recs"]) == 2)
check("build: version line by default", c["tool_version"] == card.VERSION)
check(
    "build: version line can be removed",
    card.build_card(GREEN, tool_version="")["tool_version"] == "",
)

local = json.loads(json.dumps(GREEN))
local["meta"]["target"] = "/home/someone/checkout"
check("build: local target asks for source+repo", "--source" in raises(card.build_card, local))
check(
    "build: local target accepts --source/--repo",
    card.build_card(local, source="github", repo="owner/repo")["repo"] == "owner/repo",
)
check(
    "build: missing sha needs --commit",
    "hex sha" in raises(card.build_card, {**GREEN, "meta": {**GREEN["meta"], "scanned_sha": None}}),
)
check(
    "build: bad verdict rejected",
    "verdict" in raises(card.build_card, {**GREEN, "verdict": "MAYBE"}),
)
check(
    "build: one --rec is rejected",
    "exactly two" in raises(card.build_card, GREEN, recs=["only one"]),
)

check("asset: template ships in the tree", (card.asset_dir() or Path("/nonexistent")).is_dir())

fixture = ROOT / "tests" / "fixtures" / "trend" / "report-1111111.json"
if fixture.is_file():
    with tempfile.TemporaryDirectory() as td:
        out = Path(td) / "card.html"
        r = subprocess.run(
            [
                sys.executable,
                str(ROOT / "repobeagle.py"),
                "card",
                str(fixture),
                "--html-only",
                str(out),
            ],
            capture_output=True,
            text=True,
        )
        body = out.read_text() if out.is_file() else ""
        check(
            "cli: --html-only writes the template",
            r.returncode == 0 and "GREEN" in body,
            r.stderr[-200:],
        )
        check(
            "cli: no placeholder survives",
            "{{" not in body,
            str([ln for ln in body.splitlines() if "{{" in ln][:2]),
        )
        check("cli: verdict class is set", 'class="card v-green"' in body)
if card.find_browser():
    with tempfile.TemporaryDirectory() as td:
        r = subprocess.run(
            [sys.executable, str(ROOT / "repobeagle.py"), "card", str(fixture), "--out-dir", td],
            capture_output=True,
            text=True,
        )
        png = sorted(Path(td).glob("*.png"))
        check("cli: renders a PNG", r.returncode == 0 and len(png) == 1, r.stderr[-300:])
        check("cli: prints the written path", str(png[0]) in r.stdout if png else False)
else:
    with tempfile.TemporaryDirectory() as td:
        r = subprocess.run(
            [sys.executable, str(ROOT / "repobeagle.py"), "card", str(fixture), "--out-dir", td],
            capture_output=True,
            text=True,
            env={"PATH": "/nonexistent", "HOME": td},
        )
        check(
            "cli: no browser degrades instead of failing",
            r.returncode == 0 and list(Path(td).glob("*.html")),
            r.stderr[-300:],
        )

sys.exit(fail)

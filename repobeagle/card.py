"""Square (1:1) scan-verdict card: render a stored report as a 1600x1600 PNG.

The card is the reply image for a scanned link: verdict, revision, timestamp and
two "how to proceed" lines. It reads a report.json the same way ``export`` and
``explain`` do, so it never scans and never touches the network.

The layout is HTML/CSS rendered by a headless Chromium; ``cards/`` holds the
template, its stylesheet and the marks. A missing browser is never fatal: the
HTML and the card JSON are written instead and the command still exits 0, so a
scan pipeline that only wants a report cannot be broken by a rendering engine.
"""

from __future__ import annotations

import html
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import urllib.parse
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .core import HERE, SEV_ORDER, VERSION

SIZE = 1600
VERDICTS = ("GREEN", "YELLOW", "RED")
SOURCES = {"huggingface": "Hugging Face", "github": "GitHub", "modelscope": "ModelScope"}
SHA_RE = re.compile(r"^[0-9a-f]{7,64}$")
TARGET_HOSTS = {
    "github.com": "github",
    "huggingface.co": "huggingface",
    "modelscope.ai": "modelscope",
    "modelscope.cn": "modelscope",
}
PREFIXED_PATHS = ("datasets", "spaces", "studios")
REC_MAX = 104  # keeps an auto line legible after the card's min-size fit
BROWSERS = ("google-chrome", "google-chrome-stable", "chromium", "chromium-browser", "chrome")


def _note(msg: str) -> None:
    print(f"[repobeagle] {msg}", file=sys.stderr)


def asset_dir() -> Path | None:
    """The template directory: the checkout's cards/ or the wheel's share/repobeagle/cards."""
    for cand in (HERE / "cards", Path(sys.prefix) / "share" / "repobeagle" / "cards"):
        if (cand / "card.html").is_file():
            return cand
    return None


def find_browser(explicit: str | None = None) -> str | None:
    """A Chromium binary able to render the card offline, or None."""
    for given in ([explicit] if explicit else []) + [os.environ.get("BEAGLE_CARD_CHROME")] + [None]:
        if given and Path(given).exists():
            return given
    for name in BROWSERS:
        found = shutil.which(name)
        if found:
            return found
    for base in ("/usr/bin", "/usr/local/bin", "/opt/google/chrome"):
        for name in ("google-chrome", "chromium", "chromium-browser"):
            cand = Path(base) / name
            if cand.is_file():
                return str(cand)
    return None


def _clip(text: str, limit: int = REC_MAX) -> str:
    """One line, no newlines, cut at a word boundary rather than mid-word."""
    text = " ".join(str(text or "").split())
    if len(text) <= limit:
        return text
    cut = text[: limit - 1]
    space = cut.rfind(" ")
    return (cut[:space] if space > limit // 2 else cut).rstrip(" ,.;:") + "…"


def target_parts(target: str) -> tuple[str | None, str | None]:
    """(source, owner/name) from a report's meta.target, or (None, None) for a local dir."""
    raw = str(target or "").strip()
    if "://" not in raw:
        raw = "https://" + raw
    u = urllib.parse.urlsplit(raw)
    host = (u.hostname or "").lower().removeprefix("www.")
    source = TARGET_HOSTS.get(host)
    if not source:
        return None, None
    parts = [p for p in u.path.split("/") if p]
    if source == "modelscope" and parts[:1] == ["models"]:
        parts = parts[1:]
    if len(parts) < 2:
        return None, None
    n = 3 if parts[0].lower() in PREFIXED_PATHS and len(parts) >= 3 else 2
    return source, "/".join(parts[:n])


def display_when(scanned_at: str) -> str:
    """An ISO-8601 UTC timestamp from a report as the card's display string."""
    raw = str(scanned_at or "").strip()
    if not raw:
        return ""
    try:
        dt = datetime.fromisoformat(raw.replace("Z", "+00:00"))
    except ValueError:
        return raw
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc).strftime("%d %b %Y, %H:%M UTC")


def auto_recommendations(d: dict) -> list[str]:
    """Two deterministic lines derived from the report alone, worst finding first.

    Both lines must say something true and specific; the card has no room for
    "review the findings". A report with no finding above the threshold says so.
    """
    findings = [f for f in (d.get("findings") or []) if isinstance(f, dict)]
    meta_obj = d.get("meta")
    meta: dict[str, Any] = meta_obj if isinstance(meta_obj, dict) else {}
    profile = meta.get("profile") or "scan"
    verdict = str(d.get("verdict") or "").upper()
    if verdict == "GREEN":
        n = len(findings)
        first = (
            f"Pin this revision. {n} finding{'s' if n != 1 else ''}, none above the {profile} threshold."
            if n
            else f"Pin this revision. Nothing above the {profile} threshold."
        )
        return [
            _clip(first),
            "The scan read code, metadata and weight headers only; nothing from the repo ran.",
        ]
    ranked = sorted(findings, key=lambda f: -SEV_ORDER.get(str(f.get("severity") or "info"), 0))
    top = ranked[0] if ranked else None
    if top is None:
        return [
            _clip(f"Do not pin yet: verdict {verdict} with no finding to point at."),
            "Re-run the scan with `--json`, the report and the verdict disagree.",
        ]
    where = str(top.get("file") or "")
    line = f"{where}:{top.get('line')}" if where and top.get("line") else where
    first = f"Fix first: {top.get('title') or 'finding'} ({top.get('severity') or 'info'})"
    if line:
        first += f" at {line}"
    second = top.get("remediation") or top.get("meaning") or ""
    rest = len(ranked) - 1
    if rest and len(second) < REC_MAX - 40:
        second = (
            f"{second} {rest} more finding{'s' if rest != 1 else ''} below it."
            if second
            else (f"{rest} more finding{'s' if rest != 1 else ''} below it.")
        )
    return [_clip(first), _clip(second or "Fix it, then re-scan and diff against this report.")]


def build_card(
    report: dict,
    *,
    source=None,
    repo=None,
    commit=None,
    scanned_at=None,
    recs=None,
    kind=None,
    tool_version=None,
) -> dict:
    """Report + overrides -> the card fields, validated. Raises ValueError with a usable reason."""
    meta_obj = report.get("meta")
    meta: dict[str, Any] = meta_obj if isinstance(meta_obj, dict) else {}
    src_guess, repo_guess = target_parts(meta.get("target") or "")
    src = str(source or src_guess or "").lower()
    if src not in SOURCES:
        choices = "|".join(SOURCES)
        if not repo_guess:
            raise ValueError(
                f"the report was made from a local directory; pass --source {choices} and --repo owner/name"
            )
        raise ValueError(f"cannot tell the source from the report; pass --source {choices}")
    verdict = str(report.get("verdict") or "").upper()
    if verdict not in VERDICTS:
        raise ValueError(f"verdict must be one of {sorted(VERDICTS)}")
    name = re.sub(
        r"^https?://(www\.)?(github\.com|huggingface\.co|modelscope\.(?:ai|cn))/(?:models/)?",
        "",
        str(repo or repo_guess or ""),
    ).strip("/")
    if not name or name.count("/") < 1:
        raise ValueError(
            "repo must be owner/name; pass --repo when the report's target is a local directory"
        )
    sha = str(commit or meta.get("scanned_sha") or "").strip().lower()
    if not SHA_RE.match(sha):
        raise ValueError("commit must be a hex sha; pass --commit when the scan had no commit")
    when = display_when(scanned_at or meta.get("scanned_at") or "")
    if not when:
        raise ValueError("scanned_at is required; pass --scanned-at")
    lines = [str(r) for r in recs if str(r).strip()] if recs else auto_recommendations(report)
    if len(lines) != 2:
        raise ValueError("--rec takes exactly two lines (or none, to derive them from the report)")
    return {
        "source": src,
        "verdict": verdict,
        "repo": name,
        "commit": sha,
        "recs": lines,
        "scanned_at": when,
        "tool_version": tool_version if tool_version is not None else VERSION,
        "kind": kind,
    }


def _svg(here: Path, source: str) -> str:
    svg = (here / "logos" / f"{source}.svg").read_text()
    svg = re.sub(r"<title>.*?</title>", "", svg)
    if source == "github":  # the official mark is near-black; invert it for the dark plate
        svg = svg.replace('fill="#181717"', 'fill="#F3F1EA"')
    return svg


def _rec_html(s: str) -> str:
    parts = str(s).split("`")
    out = []
    for i, p in enumerate(parts):
        e = html.escape(p)
        out.append(f"<code>{e}</code>" if i % 2 else e)
    return "".join(out)


def build_html(c: dict) -> str:
    here = asset_dir()
    if here is None:
        raise RuntimeError("card template not found (cards/card.html); reinstall repobeagle")
    tpl = (here / "card.html").read_text()
    sha = c["commit"]
    when = re.sub(r"\s(UTC)$", r' <span class="tz">\1</span>', html.escape(c["scanned_at"]))
    meta = (
        f'<div class="ft-meta">RepoBeagle {html.escape(str(c["tool_version"]))} · read-only scan</div>'
        if c.get("tool_version")
        else ""
    )
    kind = c.get("kind") or ("model" if c["source"] in ("huggingface", "modelscope") else "repo")
    repl = {
        "CSS": str(here / "style.css"),
        "BEAGLE": str(here / "assets" / "official-circuit-beagle-512.png"),
        "VCLASS": c["verdict"].lower(),
        "SOURCE": c["source"],
        "SOURCE_SVG": _svg(here, c["source"]),
        "HOST": SOURCES[c["source"]],
        "KIND": html.escape(kind),
        "REPO": html.escape(c["repo"]),
        "VERDICT": c["verdict"],
        "SHA": f"<b>{sha[:7]}</b>{sha[7:]}",
        "WHEN": when,
        "REC1": _rec_html(c["recs"][0]),
        "REC2": _rec_html(c["recs"][1]),
        "META": meta,
    }
    for k, v in repl.items():
        tpl = tpl.replace("{{" + k + "}}", v)
    return tpl


def slug(c: dict) -> str:
    return re.sub(r"[^a-z0-9]+", "-", f"{c['repo']}-{c['verdict']}".lower()).strip("-")


def _chrome_args(browser: str, scale: int) -> list[str]:
    return [
        browser,
        "--headless=new",
        "--disable-gpu",
        "--no-sandbox",
        "--hide-scrollbars",
        "--allow-file-access-from-files",
        f"--force-device-scale-factor={scale}",
        f"--window-size={SIZE},{SIZE}",
        "--virtual-time-budget=4000",
    ]


def render(c: dict, out: Path, *, browser=None, html_only=None) -> Path:
    """Write the card. Returns the PNG path; raises RuntimeError when nothing could render."""
    here = asset_dir()
    if here is None:
        raise RuntimeError("card template not found (cards/card.html); reinstall repobeagle")
    doc = build_html(c)
    out.parent.mkdir(parents=True, exist_ok=True)
    if html_only:
        Path(html_only).parent.mkdir(parents=True, exist_ok=True)
        Path(html_only).write_text(doc)
        return Path(html_only)
    exe = find_browser(browser)
    if not exe:
        fallback = out.with_suffix(".html")
        fallback.write_text(doc)
        out.with_suffix(".json").write_text(json.dumps(c, indent=2) + "\n")
        _note(
            f"no Chromium found; wrote {fallback} and {out.with_suffix('.json').name} instead "
            f"(set BEAGLE_CARD_CHROME or pass --chrome)"
        )
        return fallback
    with tempfile.TemporaryDirectory() as td:
        page = Path(td) / "card.html"
        page.write_text(doc)
        shot = Path(td) / "shot.png"
        # The template reports its own fit: a line that hit the minimum size means the
        # copy is too long for the card, so say which element rather than shipping it.
        dom = subprocess.run(
            _chrome_args(exe, 1) + ["--dump-dom", page.as_uri()],
            capture_output=True,
            text=True,
            timeout=120,
        )
        m = re.search(r"<title>(.*?)</title>", dom.stdout or "")
        status = m.group(1).strip() if m else ""
        if status and status != "FIT-OK":
            _note(f"layout {status}; shorten that text or it renders below the minimum size")
        scale = 2
        r = subprocess.run(
            _chrome_args(exe, scale) + [f"--screenshot={shot}", page.as_uri()],
            capture_output=True,
            text=True,
            timeout=120,
        )
        if not shot.is_file():
            raise RuntimeError(
                f"{Path(exe).name} failed to render: {(r.stderr or r.stdout)[-400:].strip()}"
            )
        try:  # 2x then downsample keeps the hairlines crisp; without Pillow, render at 1x instead
            from PIL import Image  # type: ignore[import-not-found]  # optional; the wheel is stdlib-only

            im = Image.open(shot).convert("RGB")
            if im.size != (SIZE, SIZE):
                im = im.crop((0, 0, SIZE * scale, SIZE * scale))
            im.resize((SIZE, SIZE), Image.Resampling.LANCZOS).save(out, "PNG", optimize=True)
            return out
        except ImportError:
            pass
        r = subprocess.run(
            _chrome_args(exe, 1) + [f"--screenshot={out}", page.as_uri()],
            capture_output=True,
            text=True,
            timeout=120,
        )
        if not out.is_file():
            raise RuntimeError(
                f"{Path(exe).name} failed to render: {(r.stderr or r.stdout)[-400:].strip()}"
            )
    return out


def cmd_card(a) -> int:
    """Render a stored report as the 1:1 scan-verdict card. Never scans, never touches the network."""
    try:
        d = json.loads(Path(a.report).read_text())
    except OSError as ex:
        _note(f"card: cannot read {a.report}: {ex}")
        return 1
    except json.JSONDecodeError as ex:
        _note(f"card: {a.report} is not valid JSON: {ex}")
        return 1
    if not isinstance(d, dict):
        _note("card: report root must be a JSON object")
        return 1
    try:
        c = build_card(
            d,
            source=a.source,
            repo=a.repo,
            commit=a.commit,
            scanned_at=a.scanned_at,
            recs=a.rec,
            kind=a.kind,
            tool_version=a.tool_version,
        )
    except ValueError as ex:
        _note(f"card: {ex}")
        return 1
    out = Path(a.out) if a.out else (Path(a.out_dir) / f"{slug(c)}.png")
    try:
        written = render(c, out, browser=a.chrome, html_only=a.html_only)
    except RuntimeError as ex:
        _note(f"card: {ex}")
        return 1
    print(written)
    return 0

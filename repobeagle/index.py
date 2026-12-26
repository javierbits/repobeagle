import base64
import concurrent.futures
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from html import escape
from pathlib import Path
from typing import Any

# --- cross-module imports ---
from .core import VERSION, _atomic_write
from .fetch import GITHUB_REPO_RE, _ensure_cosign, _web_get, cosign_sign_blob
from .report import html_report
from .rules.privacy import RULESET
from .rules.version import RULESET_VERSION
from .scanners import ScanFailure, scan_json_report, tree_digest

# ---------------------------------------------------------------------------
# Public precomputed index: curated repositories -> signed results + static pages
# ---------------------------------------------------------------------------
INDEX_RESULTS = "results"


INDEX_PAGES = "repo"


INDEX_HTML = "index.html"

# Canonical address of the published index, and the host of its social card (distinct from
# the main javierbits.com site's card).
INDEX_SITE_URL = "https://repobeagle.javierbits.com/"


INDEX_ENTRY_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")

# Model repositories on the Hugging Face Hub: a full URL or an explicit `hf:` prefix, so a
# bare `owner/repo` stays a GitHub slug.
HF_ENTRY_RE = re.compile(
    r"^(?:hf:|(?:https?://)?(?:www\.)?huggingface\.co/)"
    r"([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+?)(?:\.git)?/?$",
    re.I,
)

# ModelScope model repositories (`ms:` prefix, page URL or short git form). The slug carries
# `@<host>` after the owner because `owner/name` can exist on both hubs with different commits.
MODELSCOPE_ENTRY_RE = re.compile(
    r"^(?:ms:|(?:https?://)?(?:www\.)?(modelscope\.(?:ai|cn))/(?:models/)?)"
    r"([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+?)(?:\.git)?/?$",
    re.I,
)

# The Hub API rate-limits per identity/IP, and a fresh index build resolves every entry. Keep
# a few requests in flight regardless of --jobs, and honor Retry-After; Sigstore's keyless
# signer also shares a local store, so signing is serialized.
_HF_HEAD_SEMAPHORE = threading.Semaphore(4)
_SIGN_LOCK = threading.Lock()


def _index_entries(args):
    lines = list(getattr(args, "entries", []) or [])
    repos = getattr(args, "repos", None)
    if repos:
        try:
            lines.extend(Path(repos).read_text(encoding="utf-8").splitlines())
        except OSError as ex:
            raise SystemExit(f"index: cannot read {repos}: {ex}")
    clean, seen = [], set()
    for line in lines:
        entry = line.split("#", 1)[0].strip()
        if entry and entry not in seen:
            seen.add(entry)
            clean.append(entry)
    return clean


def _hf_head(slug):
    """The model repository's current main commit from the Hub API (git ls-remote rate-limits)."""
    headers = {"Accept": "application/json", "User-Agent": f"repobeagle/{VERSION}"}
    token = os.environ.get("HF_TOKEN") or os.environ.get("HUGGING_FACE_HUB_TOKEN")
    if token:
        headers["Authorization"] = f"Bearer {token}"
    for attempt in range(6):
        try:
            with _HF_HEAD_SEMAPHORE:
                body, _ = _web_get(
                    f"https://huggingface.co/api/models/{slug}",
                    60,
                    headers=headers,
                    accept="application/json",
                    cap=1 << 20,
                )
                sha = str(json.loads(body.decode()).get("sha") or "").strip().lower()
            break
        except urllib.error.HTTPError as ex:
            if ex.code == 404:
                raise ValueError(f"cannot resolve HEAD: {str(ex)[:120]}")
            if attempt == 5:
                raise ValueError(f"cannot resolve HEAD: {str(ex)[:120]}")
            retry_after = ex.headers.get("Retry-After") if ex.headers else None
            pause = (
                int(retry_after) if retry_after and retry_after.isdigit() else 2 ** (attempt + 1)
            )
            time.sleep(min(60, pause))
        except Exception as ex:
            if attempt == 5:
                raise ValueError(f"cannot resolve HEAD: {str(ex)[:120]}")
            time.sleep(min(60, 2 ** (attempt + 1)))
    if not re.fullmatch(r"[0-9a-f]{40}", sha):
        raise ValueError("cannot resolve HEAD")
    return sha


def _git_head(url):
    """HEAD commit of a git URL via `git ls-remote` (ModelScope/GitHub), or ValueError."""
    try:
        r = subprocess.run(
            ["git", "ls-remote", url, "HEAD"], capture_output=True, text=True, timeout=60
        )
    except Exception as ex:
        raise ValueError(f"cannot resolve HEAD: {str(ex)[:120]}")
    if r.returncode != 0 or not r.stdout.strip():
        raise ValueError("cannot resolve HEAD")
    sha = r.stdout.split()[0].lower()
    if not re.fullmatch(r"[0-9a-f]{40}", sha):
        raise ValueError("cannot resolve HEAD")
    return sha


def _index_resolve(entry):
    """(slug, scan target, ref, sha, local) or ValueError. Directories are local/<name>."""
    path = Path(entry)
    if path.is_dir():
        name = re.sub(r"[^A-Za-z0-9_.-]+", "-", path.name).strip("-") or "repo"
        return f"local/{name}", str(path.resolve()), None, tree_digest(path)[:40], True
    m = GITHUB_REPO_RE.match(entry)
    hf = HF_ENTRY_RE.match(entry)
    if hf:
        hf_slug = f"{hf.group(1)}/{hf.group(2)}"
        sha = _hf_head(hf_slug)
        # Pin the scan to the resolved commit: HEAD can move between resolve and clone.
        return hf_slug, f"https://huggingface.co/{hf_slug}", sha, sha, False
    ms = MODELSCOPE_ENTRY_RE.match(entry)
    if ms:
        host = (ms.group(1) or "modelscope.ai").lower()
        ms_slug = f"{ms.group(2)}@{host}/{ms.group(3)}"
        target = f"https://www.{host}/{ms.group(2)}/{ms.group(3)}"
        sha = _git_head(target)
        return ms_slug, target, sha, sha, False
    slug = (
        f"{m.group(1)}/{m.group(2)}" if m else (entry if INDEX_ENTRY_RE.fullmatch(entry) else None)
    )
    if not slug:
        raise ValueError("not an existing directory or owner/repo")
    url = f"https://github.com/{slug}.git"
    sha = _git_head(url)
    return slug, url, sha, sha, False


def _index_paths(out, slug, sha):
    owner, name = slug.split("/", 1)
    results = Path(out) / INDEX_RESULTS / owner
    pages = Path(out) / INDEX_PAGES / owner
    return (
        results / f"{name}@{sha}.json",
        results / f"{name}@{sha}.sigstore.json",
        pages / f"{name}.html",
    )


def _index_mode(target, local):
    if local:
        return "local"
    host = (urllib.parse.urlsplit(str(target or "")).hostname or "").lower()
    if host == "huggingface.co" or host.endswith(".huggingface.co"):
        return "huggingface"
    if host in ("modelscope.ai", "modelscope.cn") or host.endswith(
        (".modelscope.ai", ".modelscope.cn")
    ):
        return "modelscope"
    return "github"


def _index_report(raw, slug, sha, local):
    d = json.loads(raw)
    meta = d.get("meta") if isinstance(d.get("meta"), dict) else {}
    meta["scanned_repo"] = slug
    meta["scanned_sha"] = sha
    mode = _index_mode(meta.get("target"), local)
    meta["index"] = {
        "name": "repobeagle",
        "version": VERSION,
        "mode": mode,
    }
    d["meta"] = meta
    return d, json.dumps(d, indent=2).encode()


def _index_report_current(report, bundle, sha, local, args, *, mode=None):
    """True when an existing result is reusable for this ruleset/profile and commit."""
    try:
        d = json.loads(report.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return False
    if not isinstance(d, dict) or d.get("verdict") not in ("GREEN", "YELLOW", "RED"):
        return False
    if getattr(args, "sign", False) and not bundle.is_file():
        return False
    raw_meta = d.get("meta")
    meta: dict[str, Any] = raw_meta if isinstance(raw_meta, dict) else {}
    raw_index = meta.get("index")
    index_meta: dict[str, Any] = raw_index if isinstance(raw_index, dict) else {}
    if index_meta.get("version") != VERSION:
        return False
    if mode is not None and index_meta.get("mode") != mode:
        return False
    if meta.get("ruleset") != RULESET or meta.get("ruleset_version") != RULESET_VERSION:
        return False
    if meta.get("profile") != getattr(args, "profile", "balanced"):
        return False
    if meta.get("complete") is not True:
        return False
    if str(meta.get("scanned_sha") or "").strip().lower() != sha:
        return False
    if not local and str(meta.get("commit") or "").strip().lower() != sha:
        return False
    if not isinstance(meta.get("scan_options"), dict):
        return False
    if not local:
        if not str(meta.get("image_ref") or ""):
            return False
        recorded_digest = str(meta.get("image_digest") or "")
        if not re.fullmatch(r"sha256:[0-9a-f]{64}", recorded_digest):
            return False
        pinned = re.search(r"@(sha256:[0-9a-f]{64})$", os.environ.get("BEAGLE_IMAGE", "").strip())
        if pinned and recorded_digest.lower() != pinned.group(1):
            return False
    # GitHub and Hugging Face entries have dynamic host-side stages (OSV/trust):
    # a stale signed result for an unchanged commit must refresh on scheduled
    # builds. ModelScope entries are static and expensive to rescan, so they keep
    # the compatibility checks above without an age-based rescan.
    if index_meta.get("mode") in ("github", "huggingface"):
        from .index_lookup import index_max_age_seconds

        scanned = str(meta.get("scanned_at") or "")
        try:
            when = datetime.fromisoformat(scanned.replace("Z", "+00:00"))
        except ValueError:
            return False
        if when.tzinfo is None:
            when = when.replace(tzinfo=timezone.utc)
        if time.time() - when.timestamp() > index_max_age_seconds():
            return False
    return True


def _index_scan(entry, out, args):
    """Resolve, scan, sign and cache one entry. Returns a result row; never raises."""
    try:
        slug, target, ref, sha, local = _index_resolve(entry)
    except ValueError as ex:
        return {"entry": entry, "status": "failed", "reason": str(ex)}
    report, bundle, _page = _index_paths(out, slug, sha)
    if _index_report_current(report, bundle, sha, local, args, mode=_index_mode(target, local)):
        return {"entry": entry, "status": "skipped", "slug": slug, "sha": sha}
    try:
        raw = scan_json_report(
            target,
            ref,
            profile=getattr(args, "profile", "balanced"),
            no_index=True,
            no_docker=getattr(args, "no_docker", False),
            no_osv=getattr(args, "no_osv", False),
            no_trust=getattr(args, "no_trust", False),
            privacy_only=getattr(args, "privacy_only", False),
            jobs=1,
            timeout=getattr(args, "timeout", 1800),
        )
        try:
            scanned = json.loads(raw)
        except ValueError as ex:
            raise ScanFailure(f"scan of {target} produced invalid JSON: {ex}") from ex
        if not isinstance(scanned, dict):
            raise ScanFailure(f"scan of {target} produced a non-object report")
        if not local:
            raw_scanned_meta = scanned.get("meta")
            scanned_meta: dict[str, Any] = (
                raw_scanned_meta if isinstance(raw_scanned_meta, dict) else {}
            )
            got = str(scanned_meta.get("commit") or "").strip().lower()
            if got != sha:
                raise ScanFailure(
                    f"pinned revision mismatch for {slug}: expected {sha[:12]}, scanned {got[:12] or 'unknown'}"
                )
        d, data = _index_report(raw, slug, sha, local)
    except ScanFailure as ex:
        return {"entry": entry, "status": "failed", "reason": str(ex)[:300]}
    report.parent.mkdir(parents=True, exist_ok=True)
    # Never replace an existing signed report in place: a failed refresh or signing
    # attempt must leave the previously published signed bytes and history intact.
    if bundle.is_file() and not getattr(args, "sign", False):
        return {
            "entry": entry,
            "status": "skipped",
            "slug": slug,
            "sha": sha,
        }
    if getattr(args, "sign", False):
        work = Path(tempfile.mkdtemp(prefix="repobeagle-index-sign-", dir=str(report.parent)))
        new_report = work / report.name
        new_bundle = work / bundle.name
        try:
            new_report.write_bytes(data)
            with _SIGN_LOCK:
                ok, detail = cosign_sign_blob(new_report, new_bundle, getattr(args, "key", None))
            if not ok:
                return {
                    "entry": entry,
                    "status": "failed",
                    "slug": slug,
                    "sha": sha,
                    "reason": f"signing failed: {detail}",
                }
            os.replace(new_report, report)
            os.replace(new_bundle, bundle)
        finally:
            shutil.rmtree(work, ignore_errors=True)
    else:
        _atomic_write(report, data)
    return {
        "entry": entry,
        "status": "scanned",
        "slug": slug,
        "sha": sha,
        "verdict": d.get("verdict"),
        "counts": d.get("counts"),
    }


def _index_collect(out):
    """Latest valid report per slug from results/<owner>/<repo>@<sha>.json (all runs accumulate)."""
    latest: dict[str, dict[str, Any]] = {}
    history: dict[str, list[dict[str, Any]]] = {}
    for report in sorted((Path(out) / INDEX_RESULTS).glob("*/*@*.json")):
        if report.name.endswith(".sigstore.json"):
            continue
        try:
            d = json.loads(report.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        if not isinstance(d, dict) or d.get("verdict") not in ("GREEN", "YELLOW", "RED"):
            continue
        owner = report.parent.name
        name, _, sha = report.name[: -len(".json")].partition("@")
        if (
            not name
            or not sha
            or not re.fullmatch(r"[a-zA-Z0-9._@-]+", owner)
            or not re.fullmatch(r"[a-zA-Z0-9._-]+", name)
            or not re.fullmatch(r"[a-zA-Z0-9._-]+", sha)
        ):
            continue
        meta: dict[str, Any] = d["meta"] if isinstance(d.get("meta"), dict) else {}
        key: tuple[str, str] = (str(meta.get("scanned_at") or ""), sha)
        slug = f"{owner}/{name}"
        item = {
            "slug": slug,
            "name": name,
            "owner": owner,
            "sha": sha,
            "key": key,
            "report": report,
            "data": d,
            "bundle": report.with_name(report.name[: -len(".json")] + ".sigstore.json"),
        }
        history.setdefault(slug, []).append(item)
        previous = latest.get(slug)
        if previous is None or key > previous["key"]:
            latest[slug] = item
    for slug, items in history.items():
        items.sort(key=lambda e: e["key"], reverse=True)
        latest[slug]["history"] = items
    return latest


def _signals(report):
    """Only compare dimensions present in both revisions."""
    signals = {}
    if isinstance(report.get("findings"), list):
        signals["rules"] = {
            str(f["rule"])
            for f in report["findings"]
            if isinstance(f, dict) and f.get("rule") and not f.get("suppressed")
        }
    meta = report.get("meta") or {}
    caps = meta.get("capabilities") or {}
    if isinstance(caps.get("explanations"), dict):
        signals["capabilities"] = {k for k, v in caps["explanations"].items() if v}
    if isinstance(report.get("findings"), list):
        signals["affected dependencies"] = {
            str(f["dependency_path"][-1])
            for f in report["findings"]
            if isinstance(f, dict)
            and isinstance(f.get("dependency_path"), list)
            and f["dependency_path"]
            and not f.get("suppressed")
        }
    if isinstance(caps.get("network"), list):
        signals["destinations"] = {
            str(x["value"])
            for x in caps["network"]
            if isinstance(x, dict) and x.get("value") and not x.get("doc") and not x.get("test")
        }
    return signals


def _revision_summary(report, previous):
    coverage = ((report.get("meta") or {}).get("coverage") or {}).get("bytes_scanned_pct")
    lines = [
        f"Source coverage {coverage}%" if coverage is not None else "Source coverage unavailable"
    ]
    if previous is not None:
        before, after = _signals(previous), _signals(report)
        for key in ("rules", "capabilities", "destinations", "affected dependencies"):
            if key not in before or key not in after:
                lines.append(f"{key} comparison unavailable")
                continue
            for label, values in (
                ("New", after[key] - before[key]),
                ("No longer reported", before[key] - after[key]),
            ):
                if values:
                    lines.append(
                        f"{label} {key} ({len(values)}) · " + ", ".join(sorted(values)[:10])
                    )
    return "<br>".join(escape(line) for line in lines)


def _index_repo_page(out, entry):
    slug, sha, d = entry["slug"], entry["sha"], entry["data"]
    page = html_report(d)
    rel = f"../../{INDEX_RESULTS}/{entry['owner']}/{entry['name']}@{sha}.json"
    signed = entry["bundle"].is_file()
    links = f'<p><a href="{rel}">{"signed report.json" if signed else "report.json"}</a>'
    if signed:
        links += f' · <a href="{rel[: -len(".json")]}.sigstore.json">Sigstore bundle</a>'
    if not slug.startswith("local/"):
        meta = entry["data"].get("meta") if isinstance(entry["data"].get("meta"), dict) else {}
        target = re.sub(r"\.git$", "", str(meta.get("target") or ""))
        if target.startswith(("http://", "https://")):
            href = target
        else:
            href = f"https://github.com/{slug}"
        label = (
            "model page"
            if any(h in href for h in ("huggingface.co", "modelscope.ai", "modelscope.cn"))
            else "repository"
        )
        links += f' · <a href="{escape(href)}">{label}</a>'
    links += f' · <a href="../../{INDEX_HTML}">all results</a></p>'
    history = entry.get("history") or [entry]
    rows = []
    for pos, item in enumerate(history):
        previous = history[pos + 1]["data"] if pos + 1 < len(history) else None
        m = item["data"].get("meta") if isinstance(item["data"].get("meta"), dict) else {}
        counts = item["data"].get("counts") or {}
        verdict = str(item["data"].get("verdict") or "?")
        color = {"GREEN": "#1a7f37", "YELLOW": "#9a6700", "RED": "#cf222e"}.get(verdict, "#57606a")
        rel_rep = f"../../{INDEX_RESULTS}/{item['owner']}/{item['name']}@{item['sha']}.json"
        row_links = f'<a href="{rel_rep}">report.json</a>'
        if item["bundle"].is_file():
            row_links += f' · <a href="{rel_rep[: -len(".json")]}.sigstore.json">bundle</a>'
        rows.append(
            "<tr>"
            f"""<td><a href="{item["name"]}@{item["sha"]}.html"><code>{item["sha"][:12]}</code></a></td>"""
            f"<td>{escape(str(m.get('scanned_at') or ''))}</td>"
            f"<td><span class='verdict' style='background:{color}'>{escape(verdict)}</span></td>"
            f"<td>{counts.get('critical', 0)} / {counts.get('high', 0)} / "
            f"{counts.get('medium', 0)} / {counts.get('low', 0)}</td>"
            f"<td><code>{escape(str(m.get('ruleset_version') or '?'))}</code></td>"
            f"<td>{_revision_summary(item['data'], previous)}</td><td>{row_links}</td></tr>"
        )
    history_html = (
        "<h2>Scan history</h2>"
        "<p>Every scanned commit is kept; the newest scan is shown above. Changes can reflect differences in tools and coverage.</p>"
        "<table><thead><tr><th>commit</th><th>scanned (UTC)</th><th>verdict</th>"
        "<th>crit / high / med / low</th><th>ruleset</th><th>Changes since previous scan</th><th>report</th></tr></thead><tbody>"
        + "".join(rows)
        + "</tbody></table>"
    )
    return page.replace("</body>", links + history_html + "</body>", 1).encode()


def _index_logo():
    """Inline the repo logo so the published page stays a single self-contained file."""
    path = Path(__file__).resolve().parent.parent / "assets" / "icon.png"
    try:
        return "data:image/png;base64," + base64.b64encode(path.read_bytes()).decode()
    except OSError:
        return ""


def _llms_txt(entries):
    """Machine-readable orientation for agents reading the index (llmstxt.org convention)."""
    by_verdict = {"GREEN": 0, "YELLOW": 0, "RED": 0}
    totals = {"critical": 0, "high": 0}
    for entry in entries.values():
        verdict = str(entry["data"].get("verdict"))
        if verdict in by_verdict:
            by_verdict[verdict] += 1
        counts = entry["data"].get("counts") or {}
        for key in totals:
            totals[key] += int(counts.get(key) or 0)
    generated = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    return f"""# RepoBeagle index

> Static GREEN/YELLOW/RED safety verdicts for {len(entries)} repositories and model weights:
> {by_verdict["GREEN"]} GREEN, {by_verdict["YELLOW"]} YELLOW, {by_verdict["RED"]} RED. Generated by RepoBeagle {VERSION} at {generated}.
> A scan reads code, metadata and weight headers only; nothing from the scanned repository is executed.

RepoBeagle sniffs untrusted repositories, skills, plugins, MCP servers and model weights before you clone,
install or run them.

## What this site serves

- [Index](/): searchable table of every repository with its verdict and critical/high/medium/low counts.
- [Per-repository pages](/repo/): one page per repository, linked from the index, pointing at its latest report and per-revision views.
- [Reports](/results/): immutable JSON per repository and commit, published as
  `results/<owner>/<name>@<sha>.json` with an optional Sigstore bundle next to it (`...sigstore.json`).
- [Catalog](/catalog.json) lists revisions, risk, coverage and report URLs. Verify each signature separately.

## Reading a verdict

- GREEN: findings at or below the balanced profile threshold; proceed.
- YELLOW: findings worth reading; proceed only if you accept them.
- RED: at least one critical finding; do not run until it is fixed or the risk is accepted.
- GREEN is evidence, not proof: static analysis cannot see runtime-only behaviour, and a partial scan
  (`meta.complete: false`) is never GREEN.

## Install

```bash
curl -fsSL https://github.com/javierbits/repobeagle/raw/HEAD/install.sh | bash
```

The installer pulls the signed `ghcr.io/javierbits/repobeagle` image and writes the
`repobeagle` wrapper. Without Docker (macOS, CI, airgapped hosts) it installs host tools
automatically and scans run with `--no-docker`; light mode is
`pipx install git+https://github.com/javierbits/repobeagle` with `--no-docker`.

Agent setup prompt: `Set up RepoBeagle from https://github.com/javierbits/repobeagle and read its skill.`

```bash
repobeagle scan https://github.com/owner/repo --json report.json   # verdict + file:line evidence
repobeagle run -- npx -y some-package                              # scan before executing
repobeagle verify --report report.json --bundle report.sigstore.json
```

## Project

- Source and docs: https://github.com/javierbits/repobeagle
- Author: https://x.com/javierbits · support: https://ko-fi.com/javierbits
- License and security policy are in the repository; reports name their scanner versions in `meta.tools`.
"""


def _index_page_entries(entries):
    signed = any(entry["bundle"].is_file() for entry in entries.values())
    by_verdict = {"GREEN": 0, "YELLOW": 0, "RED": 0}
    totals = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    sources = {"Hugging Face": 0, "ModelScope": 0, "GitHub": 0, "Local": 0}
    rows = []
    for slug in sorted(entries):
        entry = entries[slug]
        counts = entry["data"].get("counts") or {}
        verdict = str(entry["data"].get("verdict"))
        if verdict in by_verdict:
            by_verdict[verdict] += 1
        for key in totals:
            totals[key] += int(counts.get(key) or 0)
        meta = entry["data"].get("meta") if isinstance(entry["data"].get("meta"), dict) else {}
        host = (urllib.parse.urlsplit(str(meta.get("target") or "")).hostname or "").lower()
        if host.endswith("huggingface.co"):
            source = "Hugging Face"
        elif host.endswith(("modelscope.ai", "modelscope.cn")):
            source = "ModelScope"
        elif host.endswith("github.com"):
            source = "GitHub"
        elif slug.startswith("local/"):
            source = "Local"
        else:
            source = host or "unknown"
        sources[source] = sources.get(source, 0) + 1
        scanned = escape(str(meta.get("scanned_at") or "")[:10])
        terms = " ".join(sorted(set().union(*_signals(entry["data"]).values())))
        search = escape(f"{slug} {verdict} {source} {entry['sha']} {terms}")
        slug, source = escape(slug), escape(source)
        rows.append(
            f'<tr data-v="{verdict}" data-text="{search}">'
            f'<td data-label="repository"><a href="{INDEX_PAGES}/{slug}.html">{slug}</a></td>'
            f'<td data-label="source"><span class="src">{source}</span></td>'
            f'<td data-label="verdict"><span class="pill {verdict}">{verdict}</span></td>'
            f'<td class="num" data-label="critical">{counts.get("critical", 0)}</td>'
            f'<td class="num" data-label="high">{counts.get("high", 0)}</td>'
            f'<td class="num" data-label="medium">{counts.get("medium", 0)}</td>'
            f'<td class="num" data-label="low">{counts.get("low", 0)}</td>'
            f'<td data-label="scanned"><code>{entry["sha"][:12]}</code><br>'
            f"<small>{scanned}</small></td></tr>"
        )
    logo = _index_logo()
    generated = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    source_line = " · ".join(f"{n} {escape(name)}" for name, n in sources.items() if n)
    signed_note = (
        "Some reports have bundles. Check each Sigstore-signed report independently. "
        "verify it with <code>repobeagle verify</code>."
        if signed
        else "This index was built without signing (local build)."
    )
    description = (
        f"Static safety verdicts for {len(entries)} repositories: "
        f"{by_verdict['GREEN']} GREEN, {by_verdict['YELLOW']} YELLOW, {by_verdict['RED']} RED."
    )
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>RepoBeagle index: repository and model verdicts</title>
<link rel="canonical" href="{INDEX_SITE_URL}">
<meta property="og:type" content="website">
<meta property="og:site_name" content="RepoBeagle">
<meta property="og:title" content="RepoBeagle index">
<meta property="og:description" content="{description}">
<meta property="og:url" content="{INDEX_SITE_URL}">
<meta property="og:image" content="{INDEX_SITE_URL}og.png">
<meta property="og:image:type" content="image/png">
<meta property="og:image:width" content="1200">
<meta property="og:image:height" content="630">
<meta property="og:image:alt" content="RepoBeagle: a neon circuit-board beagle">
<meta name="twitter:card" content="summary_large_image">
<meta name="twitter:title" content="RepoBeagle index">
<meta name="twitter:description" content="{description}">
<meta name="twitter:image" content="{INDEX_SITE_URL}og.png">
<style>
:root {{ color-scheme: light dark; --fg: #1f2328; --muted: #59636e; --bg: #ffffff;
  --surface: #f6f8fa; --border: #d1d9e0; --accent: #0969da; --green: #1a7f37;
  --yellow: #9a6700; --red: #cf222e; --radius: 10px; }}
@media (prefers-color-scheme: dark) {{ :root {{ --fg: #e6edf3; --muted: #9198a1;
  --bg: #0d1117; --surface: #161b22; --border: #30363d; --accent: #4493f8;
  --green: #3fb950; --yellow: #d29922; --red: #f85149; }} }}
* {{ box-sizing: border-box; }}
body {{ margin: 0; background: var(--bg); color: var(--fg);
  font-family: ui-sans-serif, system-ui, sans-serif; line-height: 1.5; }}
a {{ color: var(--accent); text-decoration: none; }}
a:hover {{ text-decoration: underline; }}
header {{ display: flex; gap: 1rem; align-items: center; max-width: 72rem;
  margin: 2rem auto 0; padding: 0 1.25rem; }}
.logo {{ width: 64px; height: 64px; border-radius: var(--radius); background: #000;
  flex: none; }}
h1 {{ margin: 0; font-size: 1.55rem; letter-spacing: -.02em; }}
.tag {{ margin: .15rem 0 0; color: var(--muted); font-size: .92rem; }}
header .actions {{ margin-left: auto; display: flex; align-items: center; }}
.install-btn {{ display: inline-flex; align-items: center; gap: .45rem; padding: .55rem 1rem;
  border-radius: 999px; font-weight: 650; font-size: .92rem; color: #061018; text-decoration: none;
  background: linear-gradient(135deg, #19d7c8, #7cfff5); border: 1px solid rgba(25, 215, 200, .9);
  box-shadow: 0 0 18px rgba(25, 215, 200, .3); }}
.install-btn:hover {{ text-decoration: none; filter: brightness(1.06); }}
.install-btn svg {{ width: 16px; height: 16px; flex: none; }}
.install {{ max-width: 72rem; margin: 1.25rem auto 0; padding: 0 1.25rem; }}
.install .panel {{ background: var(--surface); border: 1px solid var(--border); border-radius: var(--radius);
  padding: 1.05rem 1.25rem 1.2rem; }}
.install-head {{ display: flex; gap: 1rem; align-items: flex-start; justify-content: space-between; flex-wrap: wrap; }}
.install h2 {{ margin: 0; font-size: 1.12rem; letter-spacing: -.01em; }}
.install p {{ margin: .35rem 0 0; color: var(--muted); font-size: .9rem; }}
.install .docs {{ font-size: .85rem; flex: none; }}
.cmd {{ display: flex; align-items: stretch; margin-top: .85rem; background: #07090e;
  border: 1px solid #30363d; border-radius: 8px; overflow: hidden; }}
.cmd code {{ flex: 1 1 auto; padding: .7rem .9rem; color: #e6edf3; white-space: nowrap; overflow-x: auto;
  font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: .87rem; }}
.cmd .copy {{ flex: none; border: 0; border-left: 1px solid #30363d; background: transparent;
  color: #19d7c8; font: inherit; font-size: .78rem; font-weight: 650; letter-spacing: .06em;
  padding: 0 .95rem; cursor: pointer; }}
.cmd .copy:hover {{ background: rgba(25, 215, 200, .12); }}
.cmd[hidden] {{ display: none; }}
.install-tabs {{ display: flex; gap: 1.1rem; margin-top: .9rem;
  border-bottom: 1px solid var(--border); }}
.install-tabs .tab {{ border: 0; background: transparent; color: var(--muted);
  font: inherit; font-size: .72rem; font-weight: 700; letter-spacing: .1em;
  padding: .4rem .05rem .45rem; cursor: pointer; border-bottom: 2px solid transparent;
  margin-bottom: -1px; }}
.install-tabs .tab:hover {{ color: var(--fg); }}
.install-tabs .tab[aria-selected="true"] {{ color: var(--accent); border-bottom-color: var(--accent); }}
.install-tabs + .cmd {{ margin-top: .65rem; }}
.install .alt {{ font-size: .82rem; }}
.install .alt code {{ color: var(--fg); background: var(--bg); border: 1px solid var(--border);
  border-radius: 6px; padding: .1rem .35rem; font-size: .95em; }}
main {{ max-width: 72rem; margin: 1.5rem auto 3rem; padding: 0 1.25rem; }}
.stats {{ display: grid; gap: .75rem; grid-template-columns: repeat(auto-fit, minmax(9rem, 1fr));
  margin: 1.5rem 0; }}
.stat {{ background: var(--surface); border: 1px solid var(--border); border-radius: var(--radius);
  padding: .8rem 1rem; }}
.stat .n {{ display: block; font-size: 1.6rem; font-weight: 650; letter-spacing: -.02em; }}
.stat .l {{ color: var(--muted); font-size: .85rem; }}
.n.GREEN, td .GREEN {{ color: var(--green); }}
.n.YELLOW {{ color: var(--yellow); }}
.n.RED {{ color: var(--red); }}
.toolbar {{ display: flex; flex-wrap: wrap; gap: .5rem; align-items: center;
  justify-content: space-between; margin: 1rem 0; }}
.search {{ flex: 1 1 18rem; }}
input {{ width: 100%; padding: .55rem .7rem; font: inherit; color: var(--fg);
  background: var(--surface); border: 1px solid var(--border); border-radius: 8px; }}
.chips {{ display: flex; gap: .35rem; flex-wrap: wrap; }}
.chips button {{ font: inherit; font-size: .82rem; padding: .35rem .65rem; cursor: pointer;
  color: var(--fg); background: var(--surface); border: 1px solid var(--border);
  border-radius: 999px; }}
.chips button.on {{ border-color: var(--accent); color: var(--accent); }}
table {{ border-collapse: collapse; width: 100%; font-size: .92rem; }}
th, td {{ padding: .5rem .6rem; border-bottom: 1px solid var(--border); text-align: left;
  vertical-align: top; }}
th {{ color: var(--muted); font-size: .78rem; text-transform: uppercase; letter-spacing: .04em; }}
td.num {{ font-variant-numeric: tabular-nums; }}
.pill {{ display: inline-block; padding: .1rem .5rem; border-radius: 999px; font-size: .78rem;
  font-weight: 650; border: 1px solid currentColor; }}
.pill.GREEN {{ color: var(--green); }}
.pill.YELLOW {{ color: var(--yellow); }}
.pill.RED {{ color: var(--red); }}
.src {{ color: var(--muted); font-size: .82rem; }}
small {{ color: var(--muted); }}
.note {{ background: var(--surface); border: 1px solid var(--border); border-radius: var(--radius);
  padding: .75rem 1rem; color: var(--muted); font-size: .88rem; }}
footer {{ max-width: 72rem; margin: 0 auto 2.5rem; padding: 0 1.25rem; color: var(--muted);
  font-size: .85rem; }}
footer .links {{ display: flex; flex-wrap: wrap; align-items: center; gap: .35rem 1.25rem; margin-top: .6rem; }}
footer .links a {{ display: inline-flex; align-items: center; gap: .4rem; color: var(--muted); }}
footer .links a:hover {{ color: var(--accent); text-decoration: none; }}
footer .links svg {{ width: 16px; height: 16px; flex: none; fill: currentColor; }}
footer .links a.kofi svg {{ fill: none; }}
.pager {{ display: flex; flex-wrap: wrap; gap: .5rem; align-items: center;
  justify-content: space-between; margin: 1rem 0 2rem; }}
.pager button {{ font: inherit; font-size: .88rem; padding: .45rem .9rem; cursor: pointer;
  color: var(--fg); background: var(--surface); border: 1px solid var(--border);
  border-radius: 8px; }}
.pager button:disabled {{ opacity: .45; cursor: default; }}
.pager .info {{ color: var(--muted); font-size: .85rem; font-variant-numeric: tabular-nums; }}
.empty {{ display: none; color: var(--muted); padding: 1rem 0; }}
@media (max-width: 720px) {{
  header {{ margin-top: 1rem; padding: 0 .9rem; gap: .75rem; }}
  .logo {{ width: 48px; height: 48px; }}
  h1 {{ font-size: 1.3rem; }}
  .tag {{ font-size: .85rem; }}
  main {{ margin-top: 1rem; padding: 0 .9rem; }}
  footer {{ padding: 0 .9rem; }}
  .stats {{ grid-template-columns: repeat(2, minmax(0, 1fr)); margin: 1rem 0; }}
  .search {{ flex: 1 1 100%; }}
  table, thead, tbody, tr, td {{ display: block; }}
  thead {{ display: none; }}
  tbody tr {{ background: var(--surface); border: 1px solid var(--border);
    border-radius: var(--radius); margin: .75rem 0; padding: .35rem 0; }}
  td {{ display: flex; justify-content: space-between; gap: 1rem; border: 0;
    padding: .25rem .85rem; overflow-wrap: anywhere; }}
  td::before {{ content: attr(data-label); color: var(--muted); font-size: .72rem;
    text-transform: uppercase; letter-spacing: .04em; flex: none; padding-top: .15rem; }}
  td[data-label="repository"] {{ padding: .4rem .85rem; font-weight: 600; }}
  td[data-label="repository"]::before {{ content: none; }}
  td[data-label="scanned"] {{ align-items: center; }}
  .pager button {{ flex: 1 1 auto; }}
  .pager .info {{ order: -1; width: 100%; text-align: center; }}
}}
</style></head><body>
<header>
{f'<img class="logo" src="{logo}" width="64" height="64" alt="RepoBeagle logo">' if logo else ""}
<div><h1>RepoBeagle</h1><p class="tag">Static safety verdicts for untrusted repositories and model weights</p></div>
<div class="actions">
<a class="install-btn" href="#install"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 3v11"/><path d="M7.5 9.5 12 14l4.5-4.5"/><path d="M4 20h16"/></svg>Install RepoBeagle</a>
</div>
</header>
<section class="install" id="install" aria-labelledby="install-h">
<div class="panel">
<div class="install-head">
<div>
<h2 id="install-h">Install RepoBeagle</h2>
<p>Linux, macOS or a DGX Spark. The installer pulls the signed hardened image and writes the <code>repobeagle</code> wrapper; a scan never runs repository code.</p>
</div>
<a class="docs" href="https://github.com/javierbits/repobeagle#install">full instructions</a>
</div>
<div class="install-tabs" role="tablist" aria-label="Install RepoBeagle">
<button type="button" class="tab" id="install-tab-agent" role="tab" aria-selected="true" aria-controls="install-agent">AGENT</button>
<button type="button" class="tab" id="install-tab-terminal" role="tab" aria-selected="false" aria-controls="install-terminal" tabindex="-1">TERMINAL</button>
</div>
<div class="cmd" id="install-agent" role="tabpanel" aria-labelledby="install-tab-agent">
<code id="install-agent-cmd">Set up RepoBeagle from https://github.com/javierbits/repobeagle and read its skill.</code>
<button type="button" class="copy" onclick="navigator.clipboard.writeText(document.getElementById('install-agent-cmd').textContent);this.textContent='COPIED'">COPY</button>
</div>
<div class="cmd" id="install-terminal" role="tabpanel" aria-labelledby="install-tab-terminal" hidden>
<code id="install-cmd">curl -fsSL https://github.com/javierbits/repobeagle/raw/HEAD/install.sh | bash</code>
<button type="button" class="copy" onclick="navigator.clipboard.writeText(document.getElementById('install-cmd').textContent);this.textContent='COPIED'">COPY</button>
</div>
<p class="alt">No Docker? The installer falls back to host tools automatically; light mode is <code>pipx install git+https://github.com/javierbits/repobeagle</code> with <code>--no-docker</code> on every scan.</p>
</div>
</section>
<script>
(function () {{
  const tabs = Array.from(document.querySelectorAll('.install-tabs [role="tab"]'));
  const select = id => {{
    for (const tab of tabs) {{
      const on = tab.id === id;
      tab.setAttribute('aria-selected', on ? 'true' : 'false');
      tab.tabIndex = on ? 0 : -1;
      document.getElementById(tab.getAttribute('aria-controls')).hidden = !on;
    }}
  }};
  for (const tab of tabs) {{
    tab.addEventListener('click', () => select(tab.id));
    tab.addEventListener('keydown', e => {{
      if (e.key !== 'ArrowLeft' && e.key !== 'ArrowRight') return;
      e.preventDefault();
      const step = e.key === 'ArrowRight' ? 1 : -1;
      const next = tabs[(tabs.indexOf(tab) + step + tabs.length) % tabs.length];
      next.focus();
      select(next.id);
    }});
  }}
}})();
</script>
<main>
<section class="stats">
<div class="stat"><span class="n">{len(entries)}</span><span class="l">repositories</span></div>
<div class="stat"><span class="n GREEN">{by_verdict["GREEN"]}</span><span class="l">GREEN</span></div>
<div class="stat"><span class="n YELLOW">{by_verdict["YELLOW"]}</span><span class="l">YELLOW</span></div>
<div class="stat"><span class="n RED">{by_verdict["RED"]}</span><span class="l">RED</span></div>
<div class="stat"><span class="n">{totals["critical"]}</span><span class="l">critical findings</span></div>
</section>
<p class="note">{signed_note}<br>{source_line} · high {totals["high"]} · medium {totals["medium"]} · low {totals["low"]}</p>
<div class="toolbar">
<label class="search" for="q">Filter by repository or verdict, commit, rule, capability or destination
<input id="q" placeholder="e.g. LiquidAI, flask, RED, bge" autocomplete="off"></label>
<div class="chips" id="v">
<button data-v="" class="on">All</button><button data-v="GREEN">GREEN</button>
<button data-v="YELLOW">YELLOW</button><button data-v="RED">RED</button>
</div>
</div>
<table><thead><tr><th>repository</th><th>source</th><th>verdict</th><th>crit</th><th>high</th>
<th>med</th><th>low</th><th>scanned</th></tr></thead>
<tbody>
{chr(10).join(rows)}
</tbody></table>
<p class="empty" id="empty">No repositories match this filter.</p>
<nav class="pager" aria-label="Pagination">
<button type="button" id="prev" disabled>← Previous</button>
<span class="info" id="pageinfo" aria-live="polite"></span>
<button type="button" id="next" disabled>Next →</button>
</nav>
</main>
<footer>
Generated by RepoBeagle {VERSION} at {generated}. Static analysis only; no repository code is executed.
GREEN is evidence, not proof.
<nav class="links" aria-label="Project links">
<a href="https://github.com/javierbits/repobeagle" rel="noopener"><svg viewBox="0 0 24 24" aria-hidden="true"><path d="M12 .297c-6.63 0-12 5.373-12 12 0 5.303 3.438 9.8 8.205 11.385.6.113.82-.258.82-.577 0-.285-.01-1.04-.015-2.04-3.338.724-4.042-1.61-4.042-1.61C4.422 18.07 3.633 17.7 3.633 17.7c-1.087-.744.084-.729.084-.729 1.205.084 1.838 1.236 1.838 1.236 1.07 1.835 2.809 1.305 3.495.998.108-.776.417-1.305.76-1.605-2.665-.3-5.466-1.332-5.466-5.93 0-1.31.465-2.38 1.235-3.22-.135-.303-.54-1.523.105-3.176 0-.002.005-.003.005-.005 0 0 .68-.25 2.24.83.64-.17 1.32-.255 2-.255.68 0 1.36.085 2 .255 1.56-1.08 2.24-.83 2.24-.83.005 0 .005.003.005.005.645 1.653.24 2.873.12 3.176.765.84 1.23 1.91 1.23 3.22 0 4.61-2.805 5.625-5.475 5.92.42.36.81 1.096.81 2.22 0 1.606-.015 2.896-.015 3.286 0 .315.21.69.825.57C20.565 22.092 24 17.592 24 12.297c0-6.627-5.373-12-12-12"/></svg>github.com/javierbits/repobeagle</a>
<a href="https://x.com/javierbits" rel="noopener"><svg viewBox="0 0 24 24" aria-hidden="true"><path d="M18.901 1.153h3.68l-8.04 9.19L24 22.846h-3.68l-6.38-7.3-7.29 8.34H3.97l8.61-9.84L0 1.153h3.68l5.76 6.59 6.46-6.59z"/></svg>@javierbits</a>
<a href="catalog.json">JSON catalog</a>
<a href="llms.txt">llms.txt (for agents)</a>
<a class="kofi" href="https://ko-fi.com/javierbits" rel="noopener"><svg viewBox="0 0 24 24" aria-hidden="true" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"><path d="M6.2 9.4h11.6a1.4 1.4 0 0 1 1.4 1.4v5.1a2.9 2.9 0 0 1-2.9 2.9H7.7a1.5 1.5 0 0 1-1.5-1.5V9.4z"/><path d="M5.4 21.2h13.2"/><path d="M9.6 6.4c.4-1.4-.1-2.6-1.2-3.3"/><path d="M12.6 5.7c.8-2 .3-3.6-1.2-4.6"/></svg>support me</a>
</nav>
</footer>
<script>
(function () {{
  var PER_PAGE = 25, q = document.getElementById('q'), v = '',
      chips = document.getElementById('v'), prev = document.getElementById('prev'),
      next = document.getElementById('next'), info = document.getElementById('pageinfo'),
      empty = document.getElementById('empty'), page = 1, matched = [],
      rows = Array.prototype.slice.call(document.querySelectorAll('tbody tr'));
  function render() {{
    var pages = Math.max(1, Math.ceil(matched.length / PER_PAGE));
    if (page > pages) page = pages;
    var start = (page - 1) * PER_PAGE, end = Math.min(start + PER_PAGE, matched.length);
    rows.forEach(function (tr) {{ tr.style.display = 'none'; }});
    matched.slice(start, end).forEach(function (tr) {{ tr.style.display = ''; }});
    empty.style.display = matched.length ? 'none' : 'block';
    prev.disabled = page <= 1;
    next.disabled = page >= pages;
    info.textContent = matched.length
      ? 'Page ' + page + ' of ' + pages + ' · repositories ' + (start + 1) +
        '–' + end + ' of ' + matched.length
      : 'Page 1 of 1 · repositories 0 of 0';
  }}
  function apply(reset) {{
    var needle = q.value.toLowerCase();
    matched = rows.filter(function (tr) {{
      return (!v || tr.dataset.v === v) &&
        tr.dataset.text.toLowerCase().indexOf(needle) !== -1;
    }});
    if (reset) page = 1;
    render();
  }}
  q.addEventListener('input', function () {{ apply(true); }});
  chips.addEventListener('click', function (e) {{
    var b = e.target.closest('button'); if (!b) return;
    v = b.dataset.v || '';
    chips.querySelectorAll('button').forEach(function (x) {{ x.classList.toggle('on', x === b); }});
    apply(true);
  }});
  prev.addEventListener('click', function () {{ if (page > 1) {{ page--; render(); }} }});
  next.addEventListener('click', function () {{ page++; render(); }});
  apply(false);
}})();
</script>
</body></html>
"""


def _render_index(out, latest):
    """Derive pages and a discovery catalog without changing stored report bytes."""
    catalog = []
    for slug, entry in sorted(latest.items()):
        page = Path(out) / INDEX_PAGES / entry["owner"] / f"{entry['name']}.html"
        page.parent.mkdir(parents=True, exist_ok=True)
        _atomic_write(page, _index_repo_page(out, entry))
        for item in entry["history"]:
            report = item["data"]
            meta = report.get("meta") or {}
            rev = page.with_name(f"{entry['name']}@{item['sha']}.html")
            rel = item["report"].relative_to(out).as_posix()
            bundle = (
                item["bundle"].relative_to(out).as_posix() if item["bundle"].is_file() else None
            )
            links = (
                f'<p><a href="{page.name}">All revisions</a> · '
                f'<a href="../../{rel}">Report for {item["sha"]}</a>'
            )
            if bundle:
                links += f' · <a href="../../{bundle}">Sigstore bundle</a>'
            html = html_report(report).replace("<body>", "<body>" + links + "</p>", 1)
            _atomic_write(rev, html.encode())
            catalog.append(
                {
                    "slug": slug,
                    "revision": item["sha"],
                    "latest": item is entry,
                    "page": rev.relative_to(out).as_posix(),
                    "report": rel,
                    "bundle": bundle,
                    "scanned_at": meta.get("scanned_at"),
                    "version": report.get("version"),
                    "ruleset": meta.get("ruleset_version"),
                    "risk": report["verdict"],
                    "source_coverage_pct": (meta.get("coverage") or {}).get("bytes_scanned_pct"),
                    "complete": meta.get("complete"),
                    "rules": sorted(_signals(report).get("rules", set())),
                }
            )
    _atomic_write(
        out / "catalog.json",
        json.dumps({"schema_version": 1, "revisions": catalog}, sort_keys=True).encode(),
    )
    _atomic_write(out / INDEX_HTML, _index_page_entries(latest).encode())
    _atomic_write(out / "llms.txt", _llms_txt(latest).encode())


def cmd_index(a):
    """Builds the signed public index from a curated list: never executes repository code."""
    for attr, var in (
        ("org_policy", "BEAGLE_ORG_POLICY_BUNDLE"),
        ("org_trust", "BEAGLE_ORG_POLICY_TRUST"),
        ("org_policy_cache", "BEAGLE_ORG_POLICY_CACHE"),
        ("org_tenant", "BEAGLE_ORG_TENANT"),
        ("org_audience", "BEAGLE_ORG_AUDIENCE"),
        ("org_project", "BEAGLE_ORG_PROJECT"),
        ("org_platform", "BEAGLE_ORG_PLATFORM"),
    ):
        val = getattr(a, attr, None)
        if val:
            os.environ[var] = str(val)
    if getattr(a, "org_require_policy", False):
        os.environ["BEAGLE_ORG_POLICY_REQUIRED"] = "1"
    if getattr(a, "org_offline_grace", None) is not None:
        os.environ["BEAGLE_ORG_OFFLINE_GRACE"] = str(a.org_offline_grace)
    out = Path(a.out)
    try:
        out.mkdir(parents=True, exist_ok=True)
    except OSError as ex:
        print(f"index: cannot create {out}: {ex}", file=sys.stderr)
        return 1
    if getattr(a, "rebuild", False):
        if a.entries or a.repos or a.sign or a.key or a.json:
            print("index: use --rebuild only with --out", file=sys.stderr)
            return 1
        latest = _index_collect(out)
        if not latest:
            print("index: no stored results to render", file=sys.stderr)
            return 1
        _render_index(out, latest)
        print(
            f"index: rebuilt {len(latest)} repository pages from stored results. No verification performed."
        )
        return 0
    entries = _index_entries(a)
    if not entries:
        print("index: no entries (give owner/repo, directories, or --repos FILE)", file=sys.stderr)
        return 1
    if a.sign and not _ensure_cosign():
        print("index: --sign needs cosign; install it or run ./install.sh", file=sys.stderr)
        return 1
    limit = entries[: int(a.cap)] if int(a.cap) > 0 else entries
    results = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, int(a.jobs))) as pool:
        futures = {pool.submit(_index_scan, entry, out, a): entry for entry in limit}
        for future in concurrent.futures.as_completed(futures):
            try:
                row = future.result()
            except Exception as ex:
                row = {
                    "entry": futures[future],
                    "status": "failed",
                    "reason": f"{type(ex).__name__}: {ex}",
                }
            results.append(row)
            label = row.get("slug") or row["entry"]
            print(
                f"index: {row['status']} {label}"
                + (f" ({row['reason']})" if row.get("reason") else ""),
                file=sys.stderr,
            )
    latest = _index_collect(out)
    if latest:
        _render_index(out, latest)
    scanned = sum(1 for r in results if r["status"] == "scanned")
    skipped = sum(1 for r in results if r["status"] == "skipped")
    failed = sum(1 for r in results if r["status"] == "failed")
    print(
        f"index: {scanned} scanned, {skipped} skipped (unchanged SHA), {failed} failed; "
        f"{len(latest)} published page(s) in {out}"
    )
    if a.json:
        Path(a.json).write_text(
            json.dumps(
                {
                    "scanned": scanned,
                    "skipped": skipped,
                    "failed": failed,
                    "results": sorted(results, key=lambda r: r.get("entry", "")),
                    "published": sorted(latest),
                },
                indent=2,
            )
        )
        print(f"[repobeagle] JSON written to {a.json}", file=sys.stderr)
    return 0 if latest else 1

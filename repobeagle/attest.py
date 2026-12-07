"""T18 external attestation ingestion: OpenSSF Scorecard, SLSA provenance, deps.dev.

`scan --attest` aggregates independent signals into `meta.attestation` and info findings.
External data is advisory by construction: every finding is `info`, so it can never raise
the local verdict. Each datum carries its source, retrieval time and (when the source gives
one) the source's own date, plus a `stale` flag when that date is older than the policy.

Never executes repository code; only reads the fetched tree for the package identity.
"""

import hashlib
import json
import os
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .core import finding

SCORECARD_GREEN_MIN = 7.0  # 0-10 scale; documented bands, not a hidden weighting
SCORECARD_YELLOW_MIN = 4.0
GITHUB_SLUG_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
CACHE_VERSION = 1
DEFAULT_TTL = 6 * 3600
DEFAULT_TIMEOUT = 10
DEFAULT_MAX_AGE_DAYS = 30
MAX_BYTES = 2_000_000


def _env(key, default=None):
    return os.environ.get("BEAGLE_" + key) or os.environ.get("REPO_GUARD_" + key) or default


def _now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def normalize_slug(value):
    """owner/repo from a slug or GitHub URL, or None. Never guesses for other hosts."""
    text = str(value or "").strip().rstrip("/")
    m = re.match(
        r"^(?:https?://|git@|ssh://git@)github\.com[/:]([^/#?]+/[^/#?]+?)(?:\.git)?$", text
    )
    if m:
        text = m.group(1)
    text = re.sub(r"\.git$", "", text)
    return text if GITHUB_SLUG_RE.fullmatch(text) else None


def _age_days(value, now=None):
    """Whole days since an ISO-8601 date/timestamp, or None when unparsable."""
    try:
        dt = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except (TypeError, ValueError):
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    now = now or datetime.now(timezone.utc)
    return max(0, int((now - dt).total_seconds() // 86400))


def _get_json(url):
    timeout = int(_env("ATTEST_TIMEOUT", str(DEFAULT_TIMEOUT)) or DEFAULT_TIMEOUT)
    req = urllib.request.Request(
        url, headers={"User-Agent": "repobeagle", "Accept": "application/json"}
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        body = resp.read(MAX_BYTES + 1)
    if len(body) > MAX_BYTES:
        raise ValueError(f"response larger than {MAX_BYTES} bytes")
    return json.loads(body or b"null")


def _cache_dir():
    root = Path(os.environ.get("XDG_CACHE_HOME") or (Path.home() / ".cache"))
    d = root / "repobeagle" / "attest"
    d.mkdir(parents=True, exist_ok=True)
    os.chmod(d, 0o700)
    return d


def _cached(source, ident, fetch):
    """(datum, cached). A cache failure never fails the scan."""
    ttl = int(_env("ATTEST_TTL", str(DEFAULT_TTL)) or DEFAULT_TTL)
    key = hashlib.sha256(f"{source}\0{ident}".encode()).hexdigest()
    p = _cache_dir() / f"{key}.json"
    now = time.time()
    try:
        d = json.loads(p.read_text(encoding="utf-8"))
        if d.get("cache_version") == CACHE_VERSION and 0 <= now - float(d.get("fetched", 0)) <= ttl:
            return d["data"], True
    except (OSError, ValueError, KeyError, TypeError):
        pass
    data = fetch()
    try:
        tmp = p.with_name(p.name + ".tmp")
        tmp.write_text(
            json.dumps({"cache_version": CACHE_VERSION, "fetched": now, "data": data}),
            encoding="utf-8",
        )
        os.chmod(tmp, 0o600)
        os.replace(tmp, p)
    except OSError:
        pass
    return data, False


def _scorecard(slug):
    base = str(_env("SCORECARD_API", "https://api.securityscorecards.dev")).rstrip("/")
    url = f"{base}/projects/github.com/{slug}"
    data = _get_json(url)
    score = data.get("score") if isinstance(data, dict) else None
    if not isinstance(score, (int, float)) or not 0 <= float(score) <= 10:
        raise ValueError("no 0-10 score in the Scorecard response")
    raw_checks = data.get("checks")
    checks: list[Any] = raw_checks if isinstance(raw_checks, list) else []
    failed = [
        str(c.get("name")) for c in checks if isinstance(c, dict) and c.get("score") in (0, False)
    ]
    return {
        "source": "openssf-scorecard",
        "url": url,
        "retrieved_at": _now(),
        "score": round(float(score), 2),
        "date": str(data.get("date") or ""),
        "checks": len(checks),
        "failed_checks": failed[:12],
    }


def _slsa(slug):
    base = str(_env("GITHUB_API", "https://api.github.com")).rstrip("/")
    url = f"{base}/repos/{slug}/releases/latest"
    try:
        data = _get_json(url)
    except urllib.error.HTTPError as ex:
        if ex.code == 404:  # no releases is a datum, not a failure
            return {
                "source": "slsa",
                "url": url,
                "retrieved_at": _now(),
                "present": False,
                "tag": None,
                "provenance_assets": [],
            }
        raise
    raw_assets = data.get("assets") if isinstance(data, dict) else None
    assets: list[Any] = raw_assets if isinstance(raw_assets, list) else []
    names = [str(a.get("name") or "") for a in assets if isinstance(a, dict)]
    provenance = [
        n for n in names if n.lower().endswith(".intoto.jsonl") or "provenance" in n.lower()
    ]
    return {
        "source": "slsa",
        "url": url,
        "retrieved_at": _now(),
        "present": bool(provenance),
        "tag": data.get("tag_name") if isinstance(data, dict) else None,
        "published_at": data.get("published_at") if isinstance(data, dict) else None,
        "provenance_assets": provenance[:8],
    }


def _package_identity(src):
    """(system, name, version) from a root manifest, or None. Static reads only."""
    root = Path(src)
    pkg = root / "package.json"
    try:
        data = json.loads(pkg.read_text(encoding="utf-8")) if pkg.is_file() else None
    except (OSError, ValueError):
        data = None
    if isinstance(data, dict) and data.get("name") and data.get("version"):
        return "npm", str(data["name"]), str(data["version"])
    text = ""
    try:
        text = (root / "Cargo.toml").read_text(encoding="utf-8")
    except OSError:
        pass
    if text:
        name = re.search(r'(?m)^\s*name\s*=\s*"([^"]+)"', text)
        version = re.search(r'(?m)^\s*version\s*=\s*"([^"]+)"', text)
        if name and version:
            return "cargo", name.group(1), version.group(1)
    try:
        text = (root / "pyproject.toml").read_text(encoding="utf-8")
    except OSError:
        text = ""
    if text:
        name = re.search(r'(?m)^\s*name\s*=\s*"([^"]+)"', text)
        version = re.search(r'(?m)^\s*version\s*=\s*"([^"]+)"', text)
        if name and version:
            return "pypi", name.group(1), version.group(1)
    return None


def _depsdev(src):
    ident = _package_identity(src)
    if not ident:
        return None
    system, name, version = ident
    base = str(_env("DEPSDEV_API", "https://api.deps.dev")).rstrip("/")
    url = (
        f"{base}/v3/systems/{urllib.parse.quote(system)}/packages/{urllib.parse.quote(name, safe='')}"
        f"/versions/{urllib.parse.quote(version, safe='')}"
    )
    data = _get_json(url)
    raw_advisories = data.get("advisoryKeys") if isinstance(data, dict) else None
    advisories: list[Any] = raw_advisories if isinstance(raw_advisories, list) else []
    return {
        "source": "deps.dev",
        "url": url,
        "retrieved_at": _now(),
        "system": system,
        "package": name,
        "version": version,
        "advisories": len(advisories),
        "licenses": (data.get("licenses") or [])[:8],
    }


def _band(score):
    if score >= SCORECARD_GREEN_MIN:
        return "GREEN"
    if score >= SCORECARD_YELLOW_MIN:
        return "YELLOW"
    return "RED"


def _info_finding(title, snippet, meaning):
    return finding(
        "attestation", "info", "(attestation)", 0, title, snippet, meaning, evidence="api"
    )


def ingest(src, slug, local_verdict):
    """(findings, summary, notes): aggregate external signals; never raises for a source."""
    _now()
    summary: dict[str, Any] = {
        "status": "ok",
        "local_verdict": local_verdict,
        "disagreement": False,
        "sources": [],
        "bands": {"green_min": SCORECARD_GREEN_MIN, "yellow_min": SCORECARD_YELLOW_MIN},
    }
    notes, findings = [], []
    max_age = int(_env("ATTEST_MAX_AGE_DAYS", str(DEFAULT_MAX_AGE_DAYS)) or DEFAULT_MAX_AGE_DAYS)
    for fetch, label in (
        (lambda: _scorecard(slug), "openssf-scorecard"),
        (lambda: _slsa(slug), "slsa"),
        (lambda: _depsdev(src), "deps.dev"),
    ):
        ident = slug
        if label == "deps.dev":
            package = _package_identity(src)
            if not package:
                summary["sources"].append(
                    {
                        "source": label,
                        "status": "skipped",
                        "reason": "no npm/Cargo/pyproject identity at the repo root",
                    }
                )
                continue
            ident = f"{slug}:{package}"
        try:
            datum, cached = _cached(label, ident, fetch)
        except Exception as ex:
            summary["sources"].append(
                {
                    "source": label,
                    "status": "unreachable",
                    "error": f"{type(ex).__name__}: {str(ex)[:160]}",
                    "retrieved_at": _now(),
                }
            )
            notes.append(f"attest: {label} unavailable ({type(ex).__name__})")
            continue
        datum["cached"] = cached
        age = _age_days(datum.get("date") or datum.get("published_at"), None)
        if age is not None:
            datum["age_days"] = age
            datum["stale"] = age > max_age
            if datum["stale"]:
                notes.append(
                    f"attest: {label} result is {age} day(s) old (policy {max_age} days); it is dated"
                )
        summary["sources"].append(datum)
        if label == "openssf-scorecard":
            source = datum["date"] or "date unknown"
            findings.append(
                _info_finding(
                    f"attestation-scorecard: OpenSSF Scorecard {datum['score']}/10 ({_band(datum['score'])})",
                    f"{datum['checks']} checks; source date {source}",
                    f"Independent OpenSSF Scorecard result retrieved {datum['retrieved_at']} "
                    f"(source date {source}); advisory only, it never changes the local verdict.",
                )
            )
        elif label == "slsa":
            findings.append(
                _info_finding(
                    "attestation-slsa: "
                    + (
                        "provenance assets found"
                        if datum["present"]
                        else "no release provenance found"
                    ),
                    (
                        f"tag {datum.get('tag')}, {', '.join(datum['provenance_assets'])}"
                        if datum["present"]
                        else f"latest release {datum.get('tag') or '(none)'}"
                    ),
                    f"SLSA/provenance presence from the GitHub releases API, retrieved {datum['retrieved_at']}. "
                    "Presence is a signal, not proof of the build.",
                )
            )
        else:
            findings.append(
                _info_finding(
                    f"attestation-deps: {datum['system']} {datum['package']}@{datum['version']} — "
                    f"{datum['advisories']} deps.dev advisory key(s)",
                    f"licenses: {', '.join(datum['licenses']) or 'none listed'}",
                    f"deps.dev data retrieved {datum['retrieved_at']}; advisory keys are independent of the local OSV run.",
                )
            )
    score = next(
        (s for s in summary["sources"] if s.get("source") == "openssf-scorecard" and "score" in s),
        None,
    )
    if score:
        external = _band(score["score"])
        summary["external_band"] = external
        if external != local_verdict:
            summary["disagreement"] = True
            findings.append(
                _info_finding(
                    f"attestation-disagreement: external {external}, local {local_verdict}",
                    f"OpenSSF Scorecard {score['score']}/10, source date {score.get('date') or 'unknown'}",
                    f"An independent source materially disagrees with the local verdict (bands: "
                    f"GREEN ≥{SCORECARD_GREEN_MIN:g}, RED <{SCORECARD_YELLOW_MIN:g}). "
                    f"Retrieved {score.get('retrieved_at')}; the local verdict is unchanged.",
                )
            )
            notes.append(
                f"attest: disagreement — external {external}, local {local_verdict} "
                f"(Scorecard {score['score']}/10)"
            )
    ok = [s for s in summary["sources"] if s.get("status") not in ("unreachable", "skipped")]
    if not ok:
        summary["status"] = "unreachable"
    elif any(s.get("status") == "unreachable" or s.get("stale") for s in summary["sources"]):
        summary["status"] = "partial"
    notes.append(f"attest: {len(ok)}/{len(summary['sources'])} source(s) returned data")
    return findings, summary, notes

"""U19 `repobeagle org <owner>`: enumerate, scan and rank an owner's repositories.

Token-scoped through BEAGLE_GITHUB_TOKEN (GITHUB_TOKEN is also accepted); private repos
never leave the host except as the same OSV/GitHub calls a single scan makes. `--local-root`
scans a mirror (DIR/<owner>/<repo>) for airgapped or hermetic runs. `--since` takes a
previous org JSON: unchanged default-branch SHAs are not rescanned, changed/new repos are
scanned and only added findings are reported as deltas.
"""

import csv
import json
import os
import re
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

from .core import VERSION, entry_command, gate_findings
from .fetch import _web_get

MAX_BYTES = 4_000_000
WEIGHTS = {"critical": 8, "high": 4, "medium": 2, "low": 1, "info": 0}
VERDICT_RANK = {"RED": 3, "YELLOW": 2, "GREEN": 1, "unknown": 0}
STATUSES = ("scanned", "unchanged", "unknown")


class OrgError(Exception):
    pass


def _token():
    return os.environ.get("BEAGLE_GITHUB_TOKEN") or os.environ.get("GITHUB_TOKEN") or ""


def _api(path):
    base = (os.environ.get("BEAGLE_GITHUB_API") or "https://api.github.com").rstrip("/")
    headers = {"Accept": "application/vnd.github+json", "User-Agent": "repobeagle"}
    token = _token()
    if token:
        headers["Authorization"] = "Bearer " + token
    try:
        body, _ = _web_get(
            base + path, 30, headers=headers, accept="application/vnd.github+json", cap=MAX_BYTES
        )
    except urllib.error.HTTPError as ex:
        detail = ""
        try:
            detail = json.loads(ex.read() or b"{}").get("message") or ""
        except (ValueError, OSError):
            pass
        raise OrgError(
            f"GitHub API {ex.code} for {path}" + (f": {detail}" if detail else "")
        ) from ex
    if len(body) > MAX_BYTES:
        raise OrgError(f"GitHub API response larger than {MAX_BYTES} bytes for {path}")
    try:
        return json.loads(body or b"null")
    except ValueError as ex:
        raise OrgError(f"GitHub API returned unparsable JSON for {path}") from ex


def enumerate_repos(owner, max_repos):
    repos: list[dict[str, Any]] = []
    notes: list[str] = []
    page = 1
    while len(repos) < max_repos:
        data = _api(
            f"/orgs/{urllib.parse.quote(owner)}/repos?per_page=100&page={page}&type=all&sort=full_name"
        )
        if not isinstance(data, list):
            raise OrgError(f"GitHub API returned no repository list for {owner}")
        for row in data:
            if isinstance(row, dict) and isinstance(row.get("full_name"), str):
                if re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", row["full_name"]):
                    repos.append(row)
                else:
                    notes.append(f"ignored malformed repository name {row['full_name']!r}")
        if len(data) < 100:
            break
        page += 1
    if len(repos) > max_repos:
        notes.append(f"capped at {max_repos} repositories")
        repos = repos[:max_repos]
    repos.sort(key=lambda r: r["full_name"].lower())
    return repos, notes


def _sha(full_name, branch):
    if not branch:
        raise OrgError("no default branch")
    data = _api(f"/repos/{full_name}/commits/{urllib.parse.quote(branch, safe='')}")
    sha = data.get("sha") if isinstance(data, dict) else None
    if not isinstance(sha, str) or not re.fullmatch(r"[0-9a-f]{40}", sha):
        raise OrgError("no commit SHA for the default branch")
    return sha


def _weight(counts):
    return sum(WEIGHTS.get(k, 0) * int((counts or {}).get(k, 0) or 0) for k in WEIGHTS)


def _safe(name):
    return re.sub(r"[^A-Za-z0-9_.-]+", "_", name).strip("_") or "repo"


def _flags(a):
    flags = ["--jobs", "1", "--no-index"]
    if getattr(a, "strict", False):
        flags.append("--strict")
    elif getattr(a, "relaxed", False):
        flags.append("--relaxed")
    for flag in (
        "no_docker",
        "no_osv",
        "offline_vulnerabilities",
        "no_trust",
        "no_cache",
        "fast",
        "privacy_only",
    ):
        if getattr(a, flag, False):
            flags.append("--" + flag.replace("_", "-"))
    if getattr(a, "max_seconds", None) is not None:
        flags += ["--max-seconds", str(a.max_seconds)]
    return flags


def _policy_env(a):
    env = {}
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
            env[var] = str(val)
    if getattr(a, "org_require_policy", False):
        env["BEAGLE_ORG_POLICY_REQUIRED"] = "1"
    if getattr(a, "org_offline_grace", None) is not None:
        env["BEAGLE_ORG_OFFLINE_GRACE"] = str(a.org_offline_grace)
    return env


def _scan_one(repo, a, outdir):
    full_name = repo["full_name"]
    target = repo.get("clone_url") or f"https://github.com/{full_name}"
    if getattr(a, "local_root", None):
        target = str(Path(a.local_root) / full_name)
        if not Path(target).is_dir():
            return {"report": None, "error": f"local mirror missing: {target}"}
    report = outdir / f"{_safe(full_name)}.json"
    argv = entry_command() + ["scan", target, "--json", str(report), "--no-color"] + _flags(a)
    try:
        r = subprocess.run(
            argv, capture_output=True, text=True, timeout=3600, env={**os.environ, **_policy_env(a)}
        )
    except subprocess.TimeoutExpired:
        return {"report": None, "error": "scan timed out after 3600 s"}
    try:
        d = json.loads(report.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        tail = ((r.stderr or "") + (r.stdout or "")).strip().splitlines()
        return {
            "report": None,
            "error": (tail[-1] if tail else f"scan exited {r.returncode}")[:240],
        }
    if not isinstance(d, dict):
        return {"report": None, "error": "scan wrote a non-object report"}
    return {"report": d, "json": str(report)}


def _slim(f):
    return {k: f.get(k) for k in ("rule", "severity", "file", "line", "title")}


def load_baseline(path, owner):
    try:
        d = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError) as ex:
        raise OrgError(f"cannot read --since baseline {path}: {ex}") from ex
    if not isinstance(d, dict) or d.get("kind") != "org":
        raise OrgError(f"--since file {path} is not a repobeagle org JSON")
    if d.get("owner") and d["owner"] != owner:
        raise OrgError(f"--since file is for owner {d['owner']!r}, not {owner!r}")
    return {
        e["repo"]: e
        for e in d.get("entries") or []
        if isinstance(e, dict) and isinstance(e.get("repo"), str)
    }


def cmd_org(a):
    owner = str(a.owner).strip()
    if not re.fullmatch(r"[A-Za-z0-9_.-]+", owner):
        print(f"org: invalid owner {owner!r}", file=sys.stderr)
        return 1
    if not 1 <= int(a.jobs) <= 16:
        print("org: --jobs must be between 1 and 16", file=sys.stderr)
        return 1
    if int(a.max_repos) < 1:
        print("org: --max-repos must be greater than 0", file=sys.stderr)
        return 1
    try:
        baseline = load_baseline(a.since, owner) if getattr(a, "since", None) else {}
    except OrgError as ex:
        print(f"org: {ex}", file=sys.stderr)
        return 1
    outdir = Path(a.out or "repobeagle-org")
    try:
        outdir.mkdir(parents=True, exist_ok=True)
    except OSError as ex:
        print(f"org: cannot create {outdir}: {ex}", file=sys.stderr)
        return 1
    try:
        repos, notes = enumerate_repos(owner, int(a.max_repos))
    except OrgError as ex:
        print(f"org: {ex}", file=sys.stderr)
        return 1
    if not repos:
        print(f"org: {owner} has no repositories", file=sys.stderr)
        return 1
    if not _token():
        notes.append("no BEAGLE_GITHUB_TOKEN/GITHUB_TOKEN: private repositories may be missing")

    # Current default-branch SHA is needed to prove a repo unchanged; a failure is an
    # explicit unknown entry, never an omission.
    for repo in repos:
        full = repo["full_name"]
        try:
            repo["_sha"] = _sha(full, str(repo.get("default_branch") or ""))
            repo["_error"] = None
        except OrgError as ex:
            repo["_sha"] = None
            repo["_error"] = str(ex)

    entries: list[dict[str, Any]] = []
    to_scan = []
    for repo in repos:
        full = repo["full_name"]
        base: dict[str, Any] = baseline.get(full) or {}
        old_report = Path(base["report"]) if isinstance(base, dict) and base.get("report") else None
        unchanged = (
            bool(base)
            and repo.get("_sha")
            and base.get("sha") == repo["_sha"]
            and old_report is not None
            and old_report.is_file()
        )
        if repo.get("_error"):
            entries.append(
                {
                    "repo": full,
                    "private": bool(repo.get("private")),
                    "archived": bool(repo.get("archived")),
                    "default_branch": repo.get("default_branch"),
                    "sha": repo.get("_sha"),
                    "status": "unknown",
                    "verdict": "unknown",
                    "counts": {},
                    "weight": 0,
                    "error": repo["_error"],
                    "report": None,
                }
            )
        elif unchanged:
            entries.append(
                {
                    "repo": full,
                    "private": bool(repo.get("private")),
                    "archived": bool(repo.get("archived")),
                    "default_branch": repo.get("default_branch"),
                    "sha": repo["_sha"],
                    "status": "unchanged",
                    "verdict": base.get("verdict") or "unknown",
                    "counts": base.get("counts") or {},
                    "weight": _weight(base.get("counts")),
                    "error": None,
                    "report": base.get("report"),
                }
            )
        else:
            # The new report may overwrite the baseline report path; snapshot the baseline
            # bytes before scanning so the delta is computed against the previous run.
            repo["_old_report"] = None
            if isinstance(base, dict) and base.get("report") and Path(base["report"]).is_file():
                try:
                    repo["_old_report"] = json.loads(
                        Path(base["report"]).read_text(encoding="utf-8")
                    )
                except (OSError, ValueError):
                    pass
            to_scan.append(repo)
    if to_scan:

        def run(repo):
            got = _scan_one(repo, a, outdir)
            return repo, got

        with ThreadPoolExecutor(max_workers=min(int(a.jobs), 16)) as pool:
            results = list(pool.map(run, to_scan))
        for repo, got in results:
            full = repo["full_name"]
            d = got.get("report")
            if not isinstance(d, dict):
                entries.append(
                    {
                        "repo": full,
                        "private": bool(repo.get("private")),
                        "archived": bool(repo.get("archived")),
                        "default_branch": repo.get("default_branch"),
                        "sha": repo.get("_sha"),
                        "status": "unknown",
                        "verdict": "unknown",
                        "counts": {},
                        "weight": 0,
                        "error": got.get("error") or "no report",
                        "report": None,
                    }
                )
                continue
            counts = d.get("counts") or {}
            entry = {
                "repo": full,
                "private": bool(repo.get("private")),
                "archived": bool(repo.get("archived")),
                "default_branch": repo.get("default_branch"),
                "sha": repo["_sha"],
                "status": "scanned",
                "verdict": d.get("verdict") or "unknown",
                "counts": counts,
                "weight": _weight(counts),
                "error": None,
                "report": got["json"],
                "new": bool(baseline) and full not in baseline,
            }
            old = repo.get("_old_report")
            if isinstance(old, dict):
                try:
                    _, added, removed, _, _ = gate_findings(old, d, "info")
                except Exception:
                    added, removed = [], []
                entry["delta"] = {
                    "added_count": len(added),
                    "removed_count": len(removed),
                    "added": [_slim(f) for f in added[:100]],
                }
            entries.append(entry)
    entries.sort(
        key=lambda e: (-VERDICT_RANK.get(e["verdict"], 0), -e["weight"], e["repo"].lower())
    )
    removed = sorted(set(baseline) - {e["repo"] for e in entries})
    worst = (
        "RED"
        if any(e["verdict"] == "RED" for e in entries)
        else (
            "YELLOW"
            if any(e["verdict"] == "YELLOW" for e in entries)
            else (
                "GREEN" if entries and all(e["verdict"] == "GREEN" for e in entries) else "unknown"
            )
        )
    )
    counts = {
        v: sum(1 for e in entries if e["verdict"] == v)
        for v in ("GREEN", "YELLOW", "RED", "unknown")
    }
    summary = {
        "version": VERSION,
        "kind": "org",
        "owner": owner,
        "verdict": worst,
        "counts": counts,
        "entries": entries,
        "removed": removed,
        "notes": notes,
        "meta": {
            "repos": len(repos),
            "scanned": sum(1 for e in entries if e["status"] == "scanned"),
            "unchanged": sum(1 for e in entries if e["status"] == "unchanged"),
            "unknown": sum(1 for e in entries if e["status"] == "unknown"),
            "since": getattr(a, "since", None),
            "local_root": getattr(a, "local_root", None),
            "token": bool(_token()),
            "jobs": int(a.jobs),
            "reports": str(outdir),
            "weights": WEIGHTS,
        },
    }
    if getattr(a, "json", None):
        Path(a.json).write_text(json.dumps(summary, indent=2), encoding="utf-8")
    if getattr(a, "csv", None):
        with open(a.csv, "w", newline="", encoding="utf-8") as fh:
            w = csv.writer(fh)
            w.writerow(
                ["repo", "verdict", "weight", "status", "critical", "high", "medium", "low", "sha"]
            )
            for e in entries:
                c = e.get("counts") or {}
                w.writerow(
                    [
                        e["repo"],
                        e["verdict"],
                        e["weight"],
                        e["status"],
                        c.get("critical", 0),
                        c.get("high", 0),
                        c.get("medium", 0),
                        c.get("low", 0),
                        e.get("sha") or "",
                    ]
                )
    use_color = not getattr(a, "no_color", False)
    C = (lambda code, s: f"\033[{code}m{s}\033[0m") if use_color else (lambda code, s: s)
    print(
        f"repobeagle org {owner}: {len(entries)} repo(s) "
        f"({summary['meta']['scanned']} scanned, {summary['meta']['unchanged']} unchanged, "
        f"{summary['meta']['unknown']} unknown)" + (" [since baseline]" if a.since else "")
    )
    print(f"  {'VERDICT':<8} {'WEIGHT':>6}  {'REPO':<42} STATUS")
    for e in entries:
        vc = {"RED": "1;41;97", "YELLOW": "1;43;30", "GREEN": "1;42;30"}.get(e["verdict"], "1")
        label = e["verdict"].ljust(8)
        print(
            f"  {C(vc, label)} {e['weight']:>6}  {e['repo']:<42} {e['status']}"
            + ("  new" if e.get("new") else "")
            + (f"  ({e['error']})" if e.get("error") else "")
        )
    deltas = [e for e in entries if (e.get("delta") or {}).get("added_count")]
    if deltas:
        print("\nDeltas since the baseline (added findings only):")
        for e in deltas:
            print(f"  {e['repo']}: +{e['delta']['added_count']} finding(s)")
            for f in e["delta"]["added"][:10]:
                print(
                    f"    + {str(f.get('severity')).upper():<8} {f.get('rule')} {f.get('file')}:{f.get('line')}"
                )
            if e["delta"]["added_count"] > 10:
                print(f"    ... {e['delta']['added_count'] - 10} more (see --json)")
    if removed:
        print("\nRemoved since the baseline: " + ", ".join(removed))
    for note in notes:
        print(f"  note: {note}")
    print(
        f"\n{counts['RED']} RED / {counts['YELLOW']} YELLOW / {counts['GREEN']} GREEN / "
        f"{counts['unknown']} unknown; reports in {outdir}/"
    )
    return {"RED": 2, "YELLOW": 1, "GREEN": 0}.get(worst, 1)

"""U23 `repobeagle audit --installed`: what is actually installed on this machine.

Enumerates installed npm (project `node_modules`, plus global when npm is available), pip
(`pip list --format=json`, or an injected file) and cargo (`cargo metadata`, or an injected
file). It never imports or runs package code: only tooling JSON and file metadata are read.

For each installed package it can query OSV by name@version (so a vulnerable installed
package is named even when its source repo no longer pins it), check the registry for a
newer release with --stale, and batch-scan the known source repositories for context.
Everything is capped and per-ecosystem failures degrade to notes.
"""

import json
import os
import re
import subprocess
import sys
import tempfile
import urllib.parse
import urllib.request
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

from .core import VERSION, _env, entry_command

ECOSYSTEMS = ("npm", "pip", "cargo")
OSV_ECOSYSTEM = {"npm": "npm", "pip": "PyPI", "cargo": "crates.io"}
MAX_BYTES = 2_000_000
VERSION_RE = re.compile(r"^[vV]?(\d+)(?:\.(\d+))?(?:\.(\d+))?(?:[-+].*)?$")


def _now():
    from datetime import datetime, timezone

    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _http_json(url, body=None, timeout=15):
    headers = {"User-Agent": "repobeagle", "Accept": "application/json"}
    data = json.dumps(body).encode() if body is not None else None
    if data:
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=headers)
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        raw = resp.read(MAX_BYTES + 1)
    if len(raw) > MAX_BYTES:
        raise ValueError(f"response larger than {MAX_BYTES} bytes")
    return json.loads(raw or b"null")


def normalize_repo(value):
    """A usable https(git) URL from a package metadata repository/homepage value, or None."""
    if isinstance(value, dict):
        value = value.get("url")
    if not isinstance(value, str) or not value.strip():
        return None
    v = value.strip()
    v = re.sub(r"^git\+", "", v)
    v = re.sub(r"^github:", "https://github.com/", v)
    m = re.match(r"^git@([^:]+):(.+?)(?:\.git)?$", v)
    if m:
        v = f"https://{m.group(1)}/{m.group(2)}"
    v = re.sub(r"^git://", "https://", v)
    v = re.sub(r"\.git$", "", v)
    return v if re.match(r"^https?://|^ssh://", v) else None


def _npm_packages(root, notes):
    out = []
    bases = []
    nm = Path(root) / "node_modules"
    if nm.is_dir():
        bases.append(nm)
    if not os.environ.get("BEAGLE_AUDIT_NO_GLOBAL"):
        try:
            r = subprocess.run(["npm", "root", "-g"], capture_output=True, text=True, timeout=20)
            if r.returncode == 0 and r.stdout.strip():
                bases.append(Path(r.stdout.strip()))
        except (OSError, subprocess.TimeoutExpired):
            notes.append("audit: npm global root unavailable")
    seen = set()
    for base in bases:
        try:
            entries = sorted(base.iterdir())
        except OSError:
            continue
        candidates = []
        for entry in entries:
            if entry.name.startswith("@"):
                try:
                    candidates += sorted(entry.iterdir())
                except OSError:
                    pass
            else:
                candidates.append(entry)
        for pkg in candidates:
            manifest = pkg / "package.json"
            try:
                d = json.loads(manifest.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                continue
            if not isinstance(d, dict) or not d.get("name") or not d.get("version"):
                continue
            key = (str(d["name"]), str(d["version"]))
            if key in seen:
                continue
            seen.add(key)
            out.append(
                {
                    "ecosystem": "npm",
                    "name": str(d["name"]),
                    "version": str(d["version"]),
                    "repository": normalize_repo(d.get("repository") or d.get("homepage")),
                    "source": str(pkg),
                }
            )
    return out


def _pip_packages(text, notes):
    try:
        data = json.loads(text)
    except ValueError as ex:
        notes.append(f"audit: pip list output is not JSON ({ex})")
        return []
    out = []
    for row in data if isinstance(data, list) else []:
        if isinstance(row, dict) and row.get("name") and row.get("version"):
            out.append(
                {
                    "ecosystem": "pip",
                    "name": str(row["name"]),
                    "version": str(row["version"]),
                    "repository": None,
                    "source": "pip list",
                }
            )
    return out


def _cargo_packages(text, notes):
    try:
        data = json.loads(text)
    except ValueError as ex:
        notes.append(f"audit: cargo metadata is not JSON ({ex})")
        return []
    out = []
    for pkg in (data.get("packages") or []) if isinstance(data, dict) else []:
        if isinstance(pkg, dict) and pkg.get("name") and pkg.get("version"):
            out.append(
                {
                    "ecosystem": "cargo",
                    "name": str(pkg["name"]),
                    "version": str(pkg["version"]),
                    "repository": normalize_repo(pkg.get("repository")),
                    "source": "cargo metadata",
                    "manifest_path": str(pkg.get("manifest_path") or ""),
                }
            )
    return out


def collect(a, lookup: Callable[[str, str], str | None]):
    """(packages, notes): installed packages from the selected ecosystems, capped."""
    wanted = set(a.ecosystem or ECOSYSTEMS)
    packages: list[dict[str, Any]] = []
    notes: list[str] = []
    if "npm" in wanted:
        if getattr(a, "npm_root", None):
            packages += _npm_packages(Path(a.npm_root), notes)
        else:
            packages += _npm_packages(Path(a.root), notes)
    if "pip" in wanted:
        if getattr(a, "pip_json", None):
            try:
                packages += _pip_packages(Path(a.pip_json).read_text(encoding="utf-8"), notes)
            except OSError as ex:
                notes.append(f"audit: cannot read --pip-json: {ex}")
        else:
            try:
                r = subprocess.run(
                    [sys.executable, "-m", "pip", "list", "--format=json"],
                    capture_output=True,
                    text=True,
                    timeout=120,
                )
                if r.returncode == 0:
                    packages += _pip_packages(r.stdout, notes)
                else:
                    notes.append("audit: pip list failed; no pip packages enumerated")
            except (OSError, subprocess.TimeoutExpired) as ex:
                notes.append(f"audit: pip list unavailable ({type(ex).__name__})")
    if "cargo" in wanted:
        if getattr(a, "cargo_json", None):
            try:
                packages += _cargo_packages(Path(a.cargo_json).read_text(encoding="utf-8"), notes)
            except OSError as ex:
                notes.append(f"audit: cannot read --cargo-json: {ex}")
        else:
            try:
                r = subprocess.run(
                    ["cargo", "metadata", "--format-version", "1", "--no-deps"],
                    cwd=a.root,
                    capture_output=True,
                    text=True,
                    timeout=120,
                )
                if r.returncode == 0:
                    packages += _cargo_packages(r.stdout, notes)
                else:
                    notes.append("audit: cargo metadata failed; no cargo packages enumerated")
            except (OSError, subprocess.TimeoutExpired) as ex:
                notes.append(f"audit: cargo metadata unavailable ({type(ex).__name__})")
    # Deduplicate and resolve missing repositories through the registry (cached, no package code).
    unique: dict[tuple[str, str, str], dict] = {}
    for p in packages:
        unique.setdefault((p["ecosystem"], p["name"].lower(), p["version"]), p)
    packages = list(unique.values())
    packages.sort(key=lambda p: (ECOSYSTEMS.index(p["ecosystem"]), p["name"].lower(), p["version"]))
    if len(packages) > int(a.max_packages):
        notes.append(f"audit: capped at {int(a.max_packages)} package(s) (of {len(packages)})")
        packages = packages[: int(a.max_packages)]
    if not getattr(a, "no_scan", False):
        for p in packages:
            if not p.get("repository"):
                try:
                    ecosystem = "pypi" if p["ecosystem"] == "pip" else p["ecosystem"]
                    p["repository"] = normalize_repo(lookup(ecosystem, p["name"]))
                except Exception:
                    p["repository"] = None
    return packages, notes


def query_osv(packages, a, notes):
    if getattr(a, "no_osv", False):
        notes.append("audit: OSV query skipped (--no-osv)")
        return
    base = _env("OSV_API", "https://api.osv.dev").rstrip("/")
    for p in packages:
        try:
            data = _http_json(
                base + "/v1/query",
                {
                    "package": {"name": p["name"], "ecosystem": OSV_ECOSYSTEM[p["ecosystem"]]},
                    "version": p["version"],
                },
            )
        except Exception as ex:
            notes.append(
                f"audit: OSV query unavailable ({type(ex).__name__}); vulnerability results incomplete"
            )
            return
        vulns = data.get("vulns") if isinstance(data, dict) else None
        if isinstance(vulns, list) and vulns:
            p["vulnerabilities"] = [
                {
                    "id": str(v.get("id") or "?"),
                    "aliases": [str(x) for x in (v.get("aliases") or [])][:5],
                    "modified": v.get("modified"),
                }
                for v in vulns
                if isinstance(v, dict)
            ][:50]
            p["retrieved_at"] = _now()


def _ver(value):
    m = VERSION_RE.fullmatch(str(value or "").strip())
    return tuple(int(x or 0) for x in m.groups()) if m else None


def registry_latest(ecosystem, name):
    if ecosystem == "npm":
        base = _env("NPM_REGISTRY", "https://registry.npmjs.org").rstrip("/")
        d = _http_json(base + "/" + urllib.parse.quote(name, safe="@") + "/latest")
        return d.get("version") if isinstance(d, dict) else None
    if ecosystem == "pip":
        base = _env("PYPI_API", "https://pypi.org").rstrip("/")
        d = _http_json(base + "/pypi/" + urllib.parse.quote(name) + "/json")
        return (d.get("info") or {}).get("version") if isinstance(d, dict) else None
    if ecosystem == "cargo":
        base = _env("CRATES_API", "https://crates.io").rstrip("/")
        d = _http_json(base + "/api/v1/crates/" + urllib.parse.quote(name))
        return (d.get("crate") or {}).get("max_version") if isinstance(d, dict) else None
    return None


def check_stale(packages, notes):
    failed = False
    for p in packages:
        try:
            latest = registry_latest(p["ecosystem"], p["name"])
        except Exception as ex:
            if not failed:
                notes.append(
                    f"audit: registry latest-version lookup unavailable ({type(ex).__name__})"
                )
                failed = True
            continue
        if not latest:
            continue
        p["latest_version"] = str(latest)
        now, new = _ver(p["version"]), _ver(latest)
        p["stale"] = bool(now is not None and new is not None and now < new) or (
            (now is None or new is None) and str(p["version"]) != str(latest)
        )
        if p["stale"]:
            p["retrieved_at"] = _now()


def _github_slug(repo):
    m = re.match(r"^https?://github\.com/([^/]+)/([^/#?]+?)(?:\.git)?/?$", str(repo or ""))
    return f"{m.group(1)}/{m.group(2)}" if m else None


def scan_repositories(packages, a, notes):
    if getattr(a, "no_scan", False):
        notes.append("audit: source-repository scans skipped (--no-scan)")
        return {}
    repos = sorted({p["repository"] for p in packages if p.get("repository")})
    if len(repos) > int(a.max_repos):
        notes.append(
            f"audit: scanning {int(a.max_repos)} of {len(repos)} source repos (--max-repos cap)"
        )
        repos = repos[: int(a.max_repos)]
    results: dict[str, dict] = {}

    def scan(repo):
        target = repo
        if getattr(a, "local_repo_root", None):
            slug = _github_slug(repo)
            if slug:
                target = str(Path(a.local_repo_root) / slug)
                if not Path(target).is_dir():
                    return repo, {"error": f"local mirror missing: {target}"}
        outdir = Path(tempfile.mkdtemp(prefix="repobeagle-audit-"))
        try:
            report = outdir / "report.json"
            argv = entry_command() + [
                "scan",
                target,
                "--json",
                str(report),
                "--no-color",
                "--no-osv",
                "--no-trust",
                "--jobs",
                "1",
            ]
            for flag in ("no_docker", "fast"):
                if getattr(a, flag, False):
                    argv.append("--" + flag.replace("_", "-"))
            if getattr(a, "max_seconds", None) is not None:
                argv += ["--max-seconds", str(a.max_seconds)]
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
            try:
                r = subprocess.run(
                    argv, capture_output=True, text=True, timeout=3600, env={**os.environ, **env}
                )
            except subprocess.TimeoutExpired:
                return repo, {"error": "scan timed out after 3600 s"}
            try:
                d = json.loads(report.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                tail = ((r.stderr or "") + (r.stdout or "")).strip().splitlines()
                return repo, {"error": (tail[-1] if tail else f"scan exited {r.returncode}")[:240]}
            return repo, {"verdict": d.get("verdict") or "unknown", "counts": d.get("counts") or {}}
        finally:
            import shutil

            shutil.rmtree(outdir, ignore_errors=True)

    if repos:
        with ThreadPoolExecutor(max_workers=max(1, min(int(a.jobs), 8))) as pool:
            for repo, res in pool.map(scan, repos):
                results[repo] = res
    return results


def cmd_audit(a):
    if not getattr(a, "installed", False):
        print(
            "audit: only --installed is implemented (e.g. repobeagle audit --installed)",
            file=sys.stderr,
        )
        return 1
    if int(a.max_packages) < 1 or int(a.max_repos) < 1:
        print("audit: --max-packages/--max-repos must be greater than 0", file=sys.stderr)
        return 1
    # registry_repo lives in cli (shared with `run`); pass it in to avoid an import cycle.
    from .cli import registry_repo

    packages, notes = collect(a, registry_repo)
    query_osv(packages, a, notes)
    if getattr(a, "stale", False):
        check_stale(packages, notes)
    scans = scan_repositories(packages, a, notes)
    for p in packages:
        if p.get("repository") in scans:
            p["repo_scan"] = scans[p["repository"]]
    tracked = None
    if getattr(a, "track", False):
        from .package_track import track_installed_packages

        tracked = track_installed_packages(a)
        notes.extend(tracked.get("notes") or [])
    vulns = sum(1 for p in packages if p.get("vulnerabilities"))
    stale = sum(1 for p in packages if p.get("stale"))
    scan_verdicts = [s.get("verdict") or "unknown" for s in scans.values() if s.get("verdict")]
    rank = {"RED": 3, "YELLOW": 2, "GREEN": 1, "unknown": 0}
    worst = max(scan_verdicts, key=lambda v: rank.get(v, 0), default="GREEN")
    verdict = "RED" if vulns else worst
    counts = {eco: sum(1 for p in packages if p["ecosystem"] == eco) for eco in ECOSYSTEMS}
    summary = {
        "version": VERSION,
        "kind": "audit-installed",
        "verdict": verdict,
        "packages": packages,
        "counts": {
            "packages": len(packages),
            **counts,
            "vulnerable": vulns,
            "stale": stale,
            "repos_scanned": len(scans),
        },
        "notes": notes,
        "meta": {
            "root": str(a.root),
            "ecosystems": sorted(set(a.ecosystem or ECOSYSTEMS)),
            "max_packages": int(a.max_packages),
            "max_repos": int(a.max_repos),
            "stale_checked": bool(a.stale),
            "osv": not a.no_osv,
            "repo_scans": not a.no_scan,
        },
    }
    if tracked is not None:
        summary["tracked"] = tracked
    if getattr(a, "json", None):
        Path(a.json).write_text(json.dumps(summary, indent=2), encoding="utf-8")
    use_color = not getattr(a, "no_color", False)
    C = (lambda code, s: f"\033[{code}m{s}\033[0m") if use_color else (lambda code, s: s)
    vc = {"RED": "1;41;97", "YELLOW": "1;43;30", "GREEN": "1;42;30"}.get(verdict, "1")
    print(
        f"repobeagle audit --installed: {len(packages)} package(s) "
        f"({counts['npm']} npm, {counts['pip']} pip, {counts['cargo']} cargo)"
    )
    print(
        f"  {C(vc, verdict)}  vulnerable {vulns}, stale {stale}, source repos scanned {len(scans)}"
    )
    if tracked is not None:
        print(
            f"  tracked {tracked['count']} package(s), {tracked['incomplete']} incomplete "
            f"({sum(1 for p in tracked['packages'] if p.get('recorded'))} recorded)"
        )
    for p in packages:
        if p.get("vulnerabilities"):
            ids = ", ".join(v["id"] for v in p["vulnerabilities"][:4])
            print(f"  VULNERABLE {p['name']}@{p['version']} ({p['ecosystem']})  {ids}")
        if p.get("stale"):
            print(
                f"  STALE      {p['name']} {p['version']} -> {p.get('latest_version')} ({p['ecosystem']})"
            )
    for p in packages:
        if (p.get("repo_scan") or {}).get("error"):
            print(f"  scan?      {p['name']}@{p['version']}: {p['repo_scan']['error']}")
    if scans:
        worst_repo = max(
            scans.items(), key=lambda kv: rank.get((kv[1].get("verdict") or "unknown"), 0)
        )
        print(f"  repo scans: worst {worst_repo[1].get('verdict') or 'unknown'} ({worst_repo[0]})")
    for n in notes[:20]:
        print(f"  note: {n}")
    if len(notes) > 20:
        print(f"  note: ... {len(notes) - 20} more")
    return {"RED": 2, "YELLOW": 1, "GREEN": 0}.get(verdict, 1)

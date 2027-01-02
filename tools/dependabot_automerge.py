#!/usr/bin/env python3
"""Dependabot triage for the strict main ruleset.

Enable auto-merge on Dependabot PRs whose changes the required checks verify end to end
(dev tool pins in requirements-dev.txt, action SHA pins in .github/workflows/), and
rebase them onto main so strict required checks can pass. Dockerfile, constraints.txt
and requirements.lock bumps need a deliberate review (base image digest, lock hashes,
test pins) and stay open.

Run by .github/workflows/dependabot-auto-merge.yml with GH_TOKEN set to a PAT: a merge
enabled with GITHUB_TOKEN (github-actions[bot]) would not trigger the push workflows.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys

# Files whose effect the required checks exercise end to end. Anything else Dependabot
# can touch (Dockerfile, constraints.txt, requirements.lock, pyproject.toml, tests/) is
# a trust anchor bumped by hand.
AUTO_FILES = re.compile(r"^(?:requirements-dev\.txt|\.github/workflows/[^/]+\.ya?ml)$")
# Required status check contexts on main: keep in sync with the main ruleset and the
# header of .github/workflows/ci.yml.
REQUIRED_CHECKS = (
    "offline",
    "gate / gate",
    "packaging-macos",
    "workflow-lint",
    "shellcheck",
    "self-scan",
)
DEPENDABOT_LOGINS = {"app/dependabot", "dependabot[bot]"}


def classify(pr: dict, files: list[str]) -> tuple[bool, str]:
    """Return (auto_merge, reason) for one open Dependabot PR."""
    author = str((pr.get("author") or {}).get("login") or "").lower()
    if author not in DEPENDABOT_LOGINS:
        return False, "not opened by Dependabot"
    if pr.get("isDraft"):
        return False, "draft"
    if pr.get("baseRefName") != "main":
        return False, "base branch is not main"
    if not files:
        return False, "no changed files"
    manual = sorted(path for path in files if not AUTO_FILES.match(path))
    if manual:
        return False, "needs manual review: touches " + ", ".join(manual)
    return True, "CI-verified inputs only"


def _stamp(item: dict) -> str:
    return str(item.get("completedAt") or item.get("startedAt") or "")


def check_is_complete(item: dict) -> bool:
    """True when one statusCheckRollup entry has finished, whatever its conclusion."""
    if item.get("__typename") == "StatusContext" or "context" in item:
        return str(item.get("state") or "").upper() != "PENDING"
    return item.get("status") == "COMPLETED"


def required_pending(rollup: list[dict]) -> bool:
    """True when any required context has a run still in progress."""
    latest: dict[str, dict] = {}
    for item in rollup:
        name = item.get("name") or item.get("context")
        if name not in REQUIRED_CHECKS:
            continue
        if name not in latest or _stamp(item) >= _stamp(latest[name]):
            latest[name] = item
    return any(not check_is_complete(item) for item in latest.values())


def run(args: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(args, text=True, capture_output=True, check=False)


def gh_json(repo: str, args: list[str]) -> object:
    proc = run(["gh", *args, "--repo", repo])
    if proc.returncode != 0:
        raise RuntimeError(f"gh {' '.join(args)}: {proc.stderr.strip()}")
    return json.loads(proc.stdout)


def main(argv: list[str]) -> int:
    dry_run = "--dry-run" in argv
    repo = os.environ.get("GITHUB_REPOSITORY", "")
    if not repo:
        print("GITHUB_REPOSITORY is not set", file=sys.stderr)
        return 2
    try:
        prs = gh_json(
            repo,
            [
                "pr",
                "list",
                "--author",
                "app/dependabot",
                "--state",
                "open",
                "--limit",
                "50",
                "--json",
                "number,title,author,isDraft,baseRefName,headRefOid,"
                "mergeStateStatus,statusCheckRollup,autoMergeRequest,files",
            ],
        )
    except RuntimeError as exc:
        print(exc, file=sys.stderr)
        return 1
    assert isinstance(prs, list)
    failed = False
    for pr in prs:
        assert isinstance(pr, dict)
        number = pr["number"]
        files = [entry.get("path", "") for entry in (pr.get("files") or [])]
        eligible, reason = classify(pr, files)
        if not eligible:
            print(f"#{number} skip: {reason} — {pr.get('title', '')}")
            continue
        print(f"#{number} eligible: {reason} — {pr.get('title', '')}")
        if pr.get("autoMergeRequest") is None:
            if dry_run:
                print(f"#{number} would enable auto-merge (squash)")
            else:
                proc = run(["gh", "pr", "merge", str(number), "--auto", "--squash", "--repo", repo])
                if proc.returncode == 0:
                    print(f"#{number} auto-merge enabled: {proc.stdout.strip()}")
                else:
                    failed = True
                    print(
                        f"#{number} enable auto-merge failed: {proc.stderr.strip()}",
                        file=sys.stderr,
                    )
        if pr.get("mergeStateStatus") != "BEHIND":
            continue
        if required_pending(pr.get("statusCheckRollup") or []):
            print(f"#{number} behind main, required checks still running; not rebasing")
            continue
        head = str(pr.get("headRefOid") or "")
        if dry_run:
            print(f"#{number} would rebase onto main (head {head[:8]})")
            continue
        proc = run(
            [
                "gh",
                "api",
                "-X",
                "PUT",
                f"repos/{repo}/pulls/{number}/update-branch",
                "-f",
                f"expected_head_sha={head}",
            ]
        )
        if proc.returncode == 0:
            print(f"#{number} rebasing onto main (head {head[:8]})")
        else:
            failed = True
            print(f"#{number} update-branch failed: {proc.stderr.strip()}", file=sys.stderr)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

#!/usr/bin/env python3
"""dependabot-automerge: which Dependabot PRs auto-merge, and the rebase gate."""

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))
import dependabot_automerge as dam

fail = 0


def check(name, ok, detail=""):
    global fail
    print(("PASS " if ok else "FAIL ") + name + (f" — {detail}" if detail and not ok else ""))
    if not ok:
        fail = 1


def pr(**overrides):
    base = {
        "author": {"login": "app/dependabot"},
        "isDraft": False,
        "baseRefName": "main",
    }
    base.update(overrides)
    return base


def check_run(name, conclusion="SUCCESS", status="COMPLETED", at="2026-01-01T00:00:00Z"):
    return {
        "__typename": "CheckRun",
        "name": name,
        "status": status,
        "conclusion": conclusion,
        "startedAt": at,
        "completedAt": at if status == "COMPLETED" else None,
    }


def settled_rollup():
    return [check_run(name) for name in dam.REQUIRED_CHECKS]


def replace_required(rollup, index, item):
    out = list(rollup)
    out[index] = item
    return out


# classify: only CI-verified inputs auto-merge
check("pip dev pin auto-merges", dam.classify(pr(), ["requirements-dev.txt"])[0])
check("action pin auto-merges", dam.classify(pr(), [".github/workflows/ci.yml"])[0])
check("yaml workflow auto-merges", dam.classify(pr(), [".github/workflows/x.yaml"])[0])
check("Dockerfile stays manual", not dam.classify(pr(), ["Dockerfile"])[0])
check("constraints pin stays manual", not dam.classify(pr(), ["constraints.txt"])[0])
check("requirements.lock stays manual", not dam.classify(pr(), ["requirements.lock"])[0])
check(
    "mixed PR stays manual", not dam.classify(pr(), ["requirements-dev.txt", "constraints.txt"])[0]
)
check(
    "nested workflow path stays manual", not dam.classify(pr(), [".github/workflows/sub/x.yml"])[0]
)
check(
    "other author ignored",
    not dam.classify(pr(author={"login": "someone"}), ["requirements-dev.txt"])[0],
)
check(
    "dependabot[bot] login accepted",
    dam.classify(pr(author={"login": "dependabot[bot]"}), ["requirements-dev.txt"])[0],
)
check("draft ignored", not dam.classify(pr(isDraft=True), ["requirements-dev.txt"])[0])
check(
    "non-main base ignored",
    not dam.classify(pr(baseRefName="release"), ["requirements-dev.txt"])[0],
)
check("no changed files ignored", not dam.classify(pr(), [])[0])

# required_pending: rebase waits only while a required check is still running
roll = settled_rollup()
check("settled required checks allow rebase", not dam.required_pending(roll))
check(
    "pending required check blocks rebase",
    dam.required_pending(replace_required(roll, 0, check_run("offline", None, "IN_PROGRESS"))),
)
check(
    "failed required check still allows rebase",
    not dam.required_pending(replace_required(roll, 0, check_run("offline", "FAILURE"))),
)
check(
    "cancelled required check still allows rebase",
    not dam.required_pending(replace_required(roll, 0, check_run("packaging-macos", "CANCELLED"))),
)
check("missing required check allows rebase", not dam.required_pending(roll[1:]))
check(
    "pending optional check does not block rebase",
    not dam.required_pending([*roll, check_run("compare", None, "IN_PROGRESS")]),
)
check(
    "latest run wins over an older success",
    dam.required_pending(
        [
            check_run("offline", "SUCCESS", at="2026-01-01T00:00:00Z"),
            check_run("offline", None, "IN_PROGRESS", at="2026-01-02T00:00:00Z"),
            *roll[1:],
        ]
    ),
)
check(
    "latest run wins over an older pending run",
    not dam.required_pending(
        [
            check_run("offline", None, "IN_PROGRESS", at="2026-01-01T00:00:00Z"),
            check_run("offline", "SUCCESS", at="2026-01-02T00:00:00Z"),
            *roll[1:],
        ]
    ),
)
check(
    "StatusContext success is settled",
    not dam.required_pending(
        replace_required(
            roll, 0, {"__typename": "StatusContext", "context": "offline", "state": "SUCCESS"}
        )
    ),
)
check(
    "StatusContext pending blocks rebase",
    dam.required_pending(
        replace_required(
            roll, 0, {"__typename": "StatusContext", "context": "offline", "state": "PENDING"}
        )
    ),
)

sys.exit(1 if fail else 0)

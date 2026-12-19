"""Local inventory summary and opt-in guard configuration."""

import json
import re
import shlex
import shutil
import sys
import time
from collections import Counter
from pathlib import Path

from .local_inventory import LocalInventory

# Recognition is a convenience for common literal shell commands, never a sandbox.
DIRECT = re.compile(
    r"(?<![\w.-])(?:npx|bunx|uvx|pip[3]?\s+install|pipx\s+(?:run|install)|"
    r"(?:npm|pnpm|yarn|bun)\s+(?:i|install|add|ci|dlx|exec)|cargo\s+install|"
    r"uv\s+(?:run|add|sync)|git\s+clone|docker\s+pull|"
    r"(?:hf|huggingface-cli|modelscope)\s+download|openface\s+pull)(?=\s|$|[;&|])"
)
REASON = "Direct acquisition held. Use repobeagle get for quarantine or repobeagle run --consumer -- for a supported runner."


def status(inv, refresh=False):
    if refresh:
        inv.check_locations()
    artifacts = inv.status_rows()
    attention = []
    now = time.time()
    for item in artifacts:
        reasons = []
        if item["current_action"] != "ALLOW":
            reasons.append(item["current_action"])
        if item["next_review_at"] is not None and item["next_review_at"] <= now:
            reasons.append("review due")
        states = item["states"]
        reasons.extend(sorted(item["codes"]))
        reasons.extend(sorted(states - {"match"}))
        if not states:
            reasons.append("no local copy")
        if reasons:
            attention.append(
                {
                    "id": item["id"],
                    "name": item["package_name"] or item["digest"][:20],
                    "action": item["requested_action"] or "unspecified",
                    "outcome": item["current_action"],
                    "version": item["package_version"],
                    "next": f"repobeagle inventory show {item['id']}",
                    "reasons": reasons,
                }
            )
    dependencies = {"count": 0, "ecosystems": {}}
    if hasattr(inv, "dependency_monitor"):
        try:
            monitor = inv.dependency_monitor()
            dependencies = {
                "count": int(monitor.get("count") or 0),
                "ecosystems": dict(monitor.get("ecosystems") or {}),
            }
        except Exception:
            pass
    return {
        "schema_version": 1,
        "total": len(artifacts),
        "refreshed": refresh,
        "ecosystems": dict(Counter(a["ecosystem"] or "unknown" for a in artifacts)),
        "decisions": dict(Counter(a["current_action"] for a in artifacts)),
        "dependencies": dependencies,
        "attention": sorted(
            attention,
            key=lambda row: {"BLOCK": 0, "INSUFFICIENT": 1, "REVIEW": 2}.get(row["outcome"], 3),
        ),
    }


def cmd_status(args):
    try:
        doc = status(LocalInventory(args.db), args.check)
    except Exception as exc:
        print(f"status unavailable: {exc}", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(doc, sort_keys=True))
    else:
        print(
            f"Local inventory · {doc['total']} artifacts · {len(doc['attention'])} need attention"
        )
        print(
            "Integrity refreshed"
            if args.check
            else "Recorded state only. Use --check to rehash files."
        )
        for group in ("ecosystems", "decisions"):
            if doc[group]:
                counts = " · ".join(f"{k!a} {n}" for k, n in sorted(doc[group].items()))
                print(f"{group.title()} · {counts}")
        if doc.get("dependencies", {}).get("count"):
            deps = doc["dependencies"]
            counts = " · ".join(
                f"{k!a} {n}" for k, n in sorted((deps.get("ecosystems") or {}).items())
            )
            print(f"Dependencies · {deps['count']}" + (f" · {counts}" if counts else ""))
        for item in doc["attention"]:
            print(
                f"  #{item['id']} {item['name']!a} {item['version'] or ''!a} · {item['action']!a} · {', '.join(item['reasons'])!a}\n"
                f"    {item['next']}"
            )
    return int(bool(doc["attention"]))


def held(command):
    if not isinstance(command, str) or not command.strip():
        return True
    # Examine each literal statement independently, including chained commands.
    for segment in re.split(r"[;&|\n]", command):
        if not DIRECT.search(segment):
            continue
        try:
            tokens = shlex.split(segment)
        except ValueError:
            return True
        if tokens[:4] == ["repobeagle", "run", "--consumer", "--"] and not any(
            x in segment for x in ("$", "`", "<", ">")
        ):
            continue
        return True
    return False


def hook_response(host, event):
    data = event if isinstance(event, dict) else {}
    tool = data.get("tool_input")
    cmd = (
        data.get("command")
        if host in ("cursor", "openclaw")
        else (tool.get("command") if isinstance(tool, dict) else None)
    )
    deny = held(cmd)
    if host == "cursor":
        return (
            {"permission": "deny", "user_message": REASON, "agent_message": REASON}
            if deny
            else {"permission": "allow"}
        )
    if host == "openclaw":
        return {"block": True, "blockReason": REASON} if deny else {}
    return (
        {
            "hookSpecificOutput": {
                "hookEventName": "PreToolUse",
                "permissionDecision": "deny",
                "permissionDecisionReason": REASON,
            }
        }
        if deny
        else {}
    )


GITHUB_WORKFLOW = r"""# Copy to .github/workflows/repobeagle-consumer.yml after reviewing the pinned toolchain.
name: RepoBeagle consumer check
on: [pull_request, workflow_dispatch]
permissions:
  contents: read
jobs:
  assess:
    runs-on: ubuntu-latest
    timeout-minutes: 15
    steps:
      - name: Fetch trusted scanner
        uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1
        with:
          repository: javierbits/repobeagle
          ref: c547d849c6717f0850276010ac8112f368451dad
          persist-credentials: false
          path: scanner
      - name: Install trusted scanner
        working-directory: scanner
        env:
          BEAGLE_REQUIRE_SIGNATURE: "1"
        run: bash install.sh
      - name: Fetch proposed code without credentials or submodules
        uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1
        with:
          persist-credentials: false
          submodules: false
          path: candidate
      - name: Require ALLOW for the chosen action
        working-directory: scanner
        env:
          REQUESTED_ACTION: open
        run: |
          set -euo pipefail
          report="$RUNNER_TEMP/decision.json"
          rc=0
          python3 repobeagle.py scan "$GITHUB_WORKSPACE/candidate" --consumer \
            --action "$REQUESTED_ACTION" --json "$report" --no-color || rc=$?
          python3 -I - "$report" "$rc" <<'PY'
          import json, os, sys
          with open(sys.argv[1]) as f:
              report = json.load(f)
          decision = report["decision"]
          outcomes = {"ALLOW": 0, "REVIEW": 1, "BLOCK": 2, "INSUFFICIENT": 3}
          outcome = decision["outcome"]
          if outcomes[outcome] != int(sys.argv[2]) or decision["action"] != os.environ["REQUESTED_ACTION"]:
              sys.exit("Decision mismatch")
          if report["meta"]["safety"]["enforcement"] != "enforced":
              sys.exit("No enforced consumer decision")
          with open(os.environ["GITHUB_STEP_SUMMARY"], "a") as summary:
              print("### RepoBeagle", os.environ["REQUESTED_ACTION"], outcome, file=summary)
          if outcome != "ALLOW":
              sys.exit("Consumer decision held")
          PY
"""


def bundle(exe):
    quoted = shlex.quote(exe)
    files: dict[str, object] = {"repobeagle-consumer.yml": GITHUB_WORKFLOW}
    for name in ("claude", "codex"):
        files[name + ".json"] = {
            "hooks": {
                "PreToolUse": [
                    {
                        "matcher": "Bash",
                        "hooks": [
                            {"type": "command", "command": f"{quoted} protect --hook {name}"}
                        ],
                    }
                ]
            }
        }
    files["cursor.json"] = {
        "version": 1,
        "hooks": {
            "beforeShellExecution": [
                {"command": f"{quoted} protect --hook cursor", "failClosed": True}
            ]
        },
    }
    files["mcp.json"] = {"mcpServers": {"repobeagle": {"command": exe, "args": ["mcp"]}}}
    files["shell.sh"] = "".join(
        f'{cmd}() {{ {quoted} run --consumer -- {cmd} "$@"; }}\n' for cmd in ("npx", "bunx", "uvx")
    )
    files["openclaw.plugin.json"] = {
        "id": "repobeagle",
        "configSchema": {"type": "object", "properties": {}, "additionalProperties": False},
    }
    files["index.mjs"] = """import {spawnSync} from "node:child_process";
export default {id:"repobeagle",name:"RepoBeagle",register(api) {
  api.on("before_tool_call", (event) => {
    if (event.toolName !== "exec") return;
    const fail = {block:true,blockReason:"RepoBeagle guard unavailable"};
    const r = spawnSync(EXE, ["protect","--hook","openclaw"], {
      input:JSON.stringify({command:event.params?.command}),encoding:"utf8",timeout:5000
    });
    if (r.status !== 0) return fail;
    try {
      const result = JSON.parse(r.stdout);
      if (result.block === true) return result;
      if (JSON.stringify(result) !== "{}") return fail;
    } catch { return fail; }
  });
}};
""".replace("EXE", json.dumps(exe))
    return files


def cmd_protect(args):
    if args.hook:
        try:
            raw = sys.stdin.buffer.read(131073)
            event = json.loads(raw) if len(raw) <= 131072 else None
        except (ValueError, RecursionError):
            event = None
        print(json.dumps(hook_response(args.hook, event)))
        return 0
    exe = shutil.which("repobeagle")
    if args.out:
        if not exe:
            print("Install the repobeagle CLI on PATH before exporting hooks.", file=sys.stderr)
            return 1
        root = Path(args.out)
        try:
            root.mkdir(mode=0o700, parents=True, exist_ok=False)
            for name, obj in bundle(str(Path(exe).absolute())).items():
                (root / name).write_text(
                    obj if isinstance(obj, str) else json.dumps(obj, indent=2) + "\n",
                    encoding="utf-8",
                )
        except OSError as exc:
            print(f"protect: {exc}", file=sys.stderr)
            return 1
        print(f"Exported templates to {root}. No hooks activated.")
    for name in ("claude", "codex", "cursor", "openclaw", "npx", "bunx", "uvx"):
        print(f"{name:<12} {'on PATH' if shutil.which(name) else 'not found on PATH'}")
    print("Use protect --out NEW_DIR to export literal-command guards and advisory MCP config.")
    print(
        "GitHub Actions can use the exported consumer workflow. See docs/protection.md for setup and limits."
    )
    return 0


def configure(sp):
    p = sp.add_parser("status", help="summarize local inventory and outstanding reviews")
    p.add_argument("--db")
    p.add_argument(
        "--check", action="store_true", help="rehash registered files and update integrity state"
    )
    p.add_argument("--json", action="store_true")
    p.set_defaults(product_command=cmd_status)
    p = sp.add_parser("protect", help="discover clients and export optional guards")
    mode = p.add_mutually_exclusive_group()
    mode.add_argument("--out", metavar="NEW_DIR")
    mode.add_argument(
        "--hook",
        choices=("claude", "codex", "cursor", "openclaw"),
        help="read one hook event from stdin",
    )
    p.set_defaults(product_command=cmd_protect)

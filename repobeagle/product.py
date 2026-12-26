"""Local inventory summary and opt-in guard configuration."""

import copy
import hashlib
import json
import os
import re
import shlex
import shutil
import sys
import tempfile
import time
from collections import Counter
from pathlib import Path
from typing import Any

from .local_inventory import LocalInventory

# Recognition is a convenience for common literal shell commands, never a sandbox.
DIRECT = re.compile(
    r"(?<![\w.-])(?:npx|bunx|bun\s+x|uvx|pip[3]?\s+install|pipx\s+(?:run|install)|"
    r"(?:npm|pnpm|yarn|bun)\s+(?:i|install|add|ci|dlx|exec)|cargo\s+install|"
    r"uv\s+(?:run|add|sync)|git\s+clone|docker\s+pull|"
    r"(?:skills|add-skill)\s+(?:add|a|use|install|i|update|upgrade|sync)|"
    r"(?:hf|huggingface-cli|modelscope)\s+download|openface\s+pull)(?=\s|$|[;&|])"
)
REASON = "Direct acquisition held. Use repobeagle get for quarantine or repobeagle run --consumer -- for a supported runner."
EVASION_HINT = (
    "Use the RepoBeagle shim on PATH (bare tool name, shim directory first) instead of an "
    "absolute path, PATH=, env -i, command -p, or another PATH change."
)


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
    observations = {"total": 0, "by_kind": {}, "change_state": {}, "outcome": {}}
    observation_attention = []
    try:
        from .observations import list_observations, observation_summary

        observations = observation_summary(inv)
        for obs in list_observations(inv):
            reasons = []
            if obs.get("change_state") == "changed" or obs.get("change_pending"):
                reasons.append("changed")
            if obs.get("change_state") == "missing" and obs.get("approved_digest"):
                reasons.append("missing after approval")
            if obs.get("outcome") == "BLOCK":
                reasons.append("blocked")
            if reasons:
                observation_attention.append(
                    {
                        "id": obs.get("id"),
                        "kind": obs.get("kind"),
                        "locator": obs.get("locator"),
                        "digest": obs.get("digest"),
                        "change_state": obs.get("change_state"),
                        "outcome": obs.get("outcome"),
                        "verdict": obs.get("verdict"),
                        "reasons": reasons,
                    }
                )
    except Exception:
        observations = {"total": 0, "by_kind": {}, "change_state": {}, "outcome": {}}
        observation_attention = []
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
        "observations": observations,
        "observation_attention": observation_attention,
        "attention": sorted(
            attention,
            key=lambda row: {"BLOCK": 0, "INSUFFICIENT": 1, "REVIEW": 2}.get(row["outcome"], 3),
        ),
    }


def _shims_module():
    """Import the shims module by name so tests can substitute sys.modules."""
    import importlib

    return importlib.import_module(".shims", __package__)


def _protection_coverage():
    """Return the shim gate's coverage document; never raise."""
    try:
        shims = _shims_module()

        doc = shims.coverage()
        if not isinstance(doc, dict):
            raise TypeError("shims.coverage() did not return a mapping")
        return doc
    except Exception as exc:
        return {"active": False, "error": str(exc)}


def _render_protection(doc):
    """Render the protection coverage section, falling back when shims is unavailable."""
    try:
        return _shims_module().render_coverage(doc)
    except Exception as exc:
        state = "active" if doc.get("active") else "inactive"
        lines = [f"Protection · {state}"]
        error = doc.get("error") or str(exc)
        if error:
            lines.append(f"  {error}")
        return "\n".join(lines)


def cmd_status(args):
    inventory_error = ""
    try:
        doc = status(LocalInventory(args.db), args.check)
    except Exception as exc:
        inventory_error = str(exc)
        doc = None
    protection = _protection_coverage()
    if doc is None:
        print(f"status unavailable: {inventory_error}", file=sys.stderr)
        if args.json:
            print(json.dumps({"error": inventory_error, "protection": protection}, sort_keys=True))
        else:
            print(_render_protection(protection))
        return 2
    doc["protection"] = protection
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
        obs_summary = doc.get("observations") or {}
        obs_kinds = " · ".join(
            f"{k!a} {n}" for k, n in sorted((obs_summary.get("by_kind") or {}).items())
        )
        print(
            f"Observations · {obs_summary.get('total', 0)}"
            + (f" · {obs_kinds}" if obs_kinds else "")
            + f" · {len(doc.get('observation_attention') or [])} need attention"
        )
        for item in doc.get("observation_attention") or []:
            print(
                f"  observation {item['kind']!a} {item['locator']!a} · "
                f"{item['change_state']!a} · {item['outcome']!a} · "
                f"{', '.join(item['reasons'])!a}"
            )
        for item in doc["attention"]:
            print(
                f"  #{item['id']} {item['name']!a} {item['version'] or ''!a} · {item['action']!a} · {', '.join(item['reasons'])!a}\n"
                f"    {item['next']}"
            )
        print(_render_protection(protection))
    return int(bool(doc["attention"]) or bool(doc.get("observation_attention")))


def _consumer_exempt(segment):
    """True when a segment is the explicitly wrapped `repobeagle run --consumer --` form."""
    try:
        tokens = shlex.split(segment)
    except ValueError:
        return False
    return tokens[:4] == ["repobeagle", "run", "--consumer", "--"] and not any(
        x in segment for x in ("$", "`", "<", ">")
    )


def held(command):
    if not isinstance(command, str) or not command.strip():
        return True
    # Examine each literal statement independently, including chained commands.
    for segment in re.split(r"[;&|\n]", command):
        if not DIRECT.search(segment):
            continue
        try:
            shlex.split(segment)
        except ValueError:
            return True
        if _consumer_exempt(segment):
            continue
        return True
    return False


def _evasion_reason():
    hint = EVASION_HINT
    try:
        from . import shim_contracts

        bin_dir = str(shim_contracts.shim_bin_dir())
    except Exception:
        bin_dir = ""
    if bin_dir:
        hint = f"{hint} Shim directory: {bin_dir}; run `repobeagle on` to refresh it."
    return f"{REASON} {hint}"


def _shim_deferral(command):
    """Return (deferred, evasion) for a hook command while a shim manifest is active."""
    try:
        from . import shim_contracts

        if shim_contracts.load_manifest() is None:
            return False, False
    except Exception:
        return False, False
    if not isinstance(command, str) or not command.strip():
        return False, False
    try:
        shims = _shims_module()
    except Exception:
        return False, False
    matched = []
    for segment in re.split(r"[;&|\n]", command):
        if not DIRECT.search(segment):
            continue
        try:
            shlex.split(segment)
        except ValueError:
            return False, False
        if _consumer_exempt(segment):
            continue
        try:
            allowed, detail = shims.defers(segment)
        except Exception:
            return False, False
        detail = str(detail or "")
        if not allowed and detail == "evasion":
            return False, True
        matched.append((bool(allowed), detail))
    if matched:
        try:
            if shims.path_mutation(command):
                return False, True
        except Exception:
            return False, False
        if all(allowed and detail in ("shim", "uncovered") for allowed, detail in matched):
            return True, False
    return False, False


def _event_command(host, data):
    if host in ("cursor", "openclaw"):
        return data.get("command")
    if host in ("claude", "codex", "gemini"):
        tool = data.get("tool_input")
        return tool.get("command") if isinstance(tool, dict) else None
    tool = data.get("tool_input")
    if isinstance(tool, dict):
        return tool.get("command")
    nested = data.get("input")
    if isinstance(nested, dict):
        return nested.get("command")
    return data.get("command")


def hook_response(host, event):
    data = event if isinstance(event, dict) else {}
    tool_name = data.get("tool_name")
    if host == "gemini":
        if isinstance(tool_name, str) and tool_name and tool_name != "run_shell_command":
            return {"decision": "allow"}
    if host in ("omp", "pi"):
        if isinstance(tool_name, str) and tool_name and tool_name not in ("bash", "powershell"):
            return {}
    if host == "opencode":
        if isinstance(tool_name, str) and tool_name and tool_name not in ("shell", "bash"):
            return {}
    cmd = _event_command(host, data)
    deferred, evasion = _shim_deferral(cmd)
    if deferred:
        deny, reason = False, REASON
    elif evasion:
        deny, reason = True, _evasion_reason()
    else:
        deny, reason = held(cmd), REASON
    if host == "cursor":
        return (
            {"permission": "deny", "user_message": reason, "agent_message": reason}
            if deny
            else {"permission": "allow"}
        )
    if host == "openclaw":
        return {"block": True, "blockReason": reason} if deny else {}
    if host in ("gemini", "generic"):
        return {"decision": "deny", "reason": reason} if deny else {"decision": "allow"}
    if host in ("omp", "pi", "opencode"):
        return {"block": True, "reason": reason} if deny else {}
    return (
        {
            "hookSpecificOutput": {
                "hookEventName": "PreToolUse",
                "permissionDecision": "deny",
                "permissionDecisionReason": reason,
            }
        }
        if deny
        else {}
    )


NATIVE_CLIENTS = (
    "claude",
    "codex",
    "cursor",
    "openclaw",
    "omp",
    "opencode",
    "pi",
    "gemini",
)
ADAPTER_CLIENTS = ("omp", "opencode", "pi")
HOOK_CLIENTS = NATIVE_CLIENTS + ("generic",)
NATIVE_CONFIG_PATHS = {
    "claude": ".claude/settings.json",
    "codex": ".codex/hooks.json",
    "cursor": ".cursor/hooks.json",
    "openclaw": ".openclaw/openclaw.json",
    "omp": ".omp/agent/extensions/repobeagle.js",
    "opencode": ".config/opencode/plugins/repobeagle.js",
    "pi": ".pi/agent/extensions/repobeagle.js",
    "gemini": ".gemini/settings.json",
}
NATIVE_DETECT_PATHS = {
    "claude": ".claude",
    "codex": ".codex",
    "cursor": ".cursor",
    "openclaw": ".openclaw",
    "omp": ".omp",
    "opencode": ".config/opencode",
    "pi": ".pi",
    "gemini": ".gemini",
}
GROUPED_HOOKS = {
    "claude": ("PreToolUse", "Bash"),
    "codex": ("PreToolUse", "Bash"),
    "gemini": ("BeforeTool", "run_shell_command"),
}
OPENCLAW_PLUGIN_DIR = ".openclaw/plugins/repobeagle"
OPENCLAW_PLUGIN_FILES = ("index.mjs", "openclaw.plugin.json", "package.json")
MANIFEST_DIR = ".repobeagle-protect"
MANIFEST_FILE = "manifest.json"
BACKUP_DIR = "backups"


class ProtectError(ValueError):
    """A native protection install/status/rollback operation was refused."""


def _safe_profile_path(profile, rel, *, base=None):
    """Resolve a manifest-provided path and require it to stay inside the profile/base."""
    profile_path = Path(profile)
    root = profile_path.resolve()
    text = str(rel or "")
    if not text.strip():
        raise ProtectError("empty path in protection manifest")

    def _relative_under(path):
        if not path.is_absolute():
            return path
        for anchor in (profile_path, root):
            try:
                return path.relative_to(anchor)
            except ValueError:
                continue
        raise ProtectError(f"path escapes profile: {rel}")

    rel_part = _relative_under(Path(text))
    base_part = Path() if base is None else _relative_under(Path(base))
    current = root
    for part in (*base_part.parts, *rel_part.parts):
        if part in ("", "."):
            continue
        if part == "..":
            raise ProtectError(f"path escapes profile: {rel}")
        current = current / part
        if current.is_symlink():
            raise ProtectError(f"{rel}: refusing symlink path component")
    candidate = current.resolve()
    if candidate != root and root not in candidate.parents:
        raise ProtectError(f"path escapes profile: {rel}")
    return candidate


def _profile_root(profile):
    if not profile:
        raise ProtectError("--profile DIR is required for native install, status and rollback")
    root = Path(profile).expanduser()
    if not root.exists() or not root.is_dir():
        raise ProtectError(f"profile {root} is not an existing directory")
    resolved = root.resolve()
    if resolved == Path(resolved.anchor):
        raise ProtectError("refusing the filesystem root as a profile")
    return resolved


def _hook_command(exe, client):
    return f"{shlex.quote(str(exe))} protect --hook {client}"


def _is_our_handler(entry, client):
    if not isinstance(entry, dict):
        return False
    command = entry.get("command")
    if not isinstance(command, str):
        return False
    return re.search(rf"\bprotect\s+--hook\s+{re.escape(client)}(?:\s|$)", command) is not None


def _find_our_hook(doc, client):
    hooks = doc.get("hooks") if isinstance(doc, dict) else None
    if not isinstance(hooks, dict):
        return False, ""
    if client in GROUPED_HOOKS:
        event_name, _matcher = GROUPED_HOOKS[client]
        groups = hooks.get(event_name)
        if not isinstance(groups, list):
            return False, ""
        for group in groups:
            if not isinstance(group, dict) or not isinstance(group.get("hooks"), list):
                continue
            for handler in group["hooks"]:
                if _is_our_handler(handler, client):
                    return True, str(handler.get("command") or "")
        return False, ""
    entries = hooks.get("beforeShellExecution")
    if not isinstance(entries, list):
        return False, ""
    for entry in entries:
        if _is_our_handler(entry, client):
            return True, str(entry.get("command") or "")
    return False, ""


def _merge_our_hook(doc, client, exe):
    cmd = _hook_command(exe, client)
    hooks = doc.get("hooks")
    if hooks is None:
        hooks = doc["hooks"] = {}
    if not isinstance(hooks, dict):
        raise ProtectError(f"{client}: hooks must be a JSON object")
    if client in GROUPED_HOOKS:
        event_name, matcher = GROUPED_HOOKS[client]
        groups = hooks.get(event_name)
        if groups is None:
            groups = hooks[event_name] = []
        if not isinstance(groups, list):
            raise ProtectError(f"{client}: hooks.{event_name} must be a JSON array")
        replaced = False
        kept_groups = []
        for group in groups:
            if not isinstance(group, dict) or not isinstance(group.get("hooks"), list):
                kept_groups.append(group)
                continue
            kept_handlers = []
            for handler in group["hooks"]:
                if _is_our_handler(handler, client):
                    if not replaced:
                        updated = dict(handler)
                        updated["type"] = "command"
                        updated["command"] = cmd
                        kept_handlers.append(updated)
                        replaced = True
                else:
                    kept_handlers.append(handler)
            if kept_handlers:
                updated_group = dict(group)
                updated_group["hooks"] = kept_handlers
                kept_groups.append(updated_group)
        if not replaced:
            kept_groups.append({"matcher": matcher, "hooks": [{"type": "command", "command": cmd}]})
        hooks[event_name] = kept_groups
        return doc
    version = doc.get("version")
    if version is not None and version != 1:
        raise ProtectError(f"cursor: unsupported hooks.json version {version!r}")
    doc["version"] = 1
    entries = hooks.get("beforeShellExecution")
    if entries is None:
        entries = hooks["beforeShellExecution"] = []
    if not isinstance(entries, list):
        raise ProtectError("cursor: hooks.beforeShellExecution must be a JSON array")
    replaced = False
    kept = []
    for entry in entries:
        if _is_our_handler(entry, client):
            if not replaced:
                updated = dict(entry)
                updated["command"] = cmd
                updated["failClosed"] = True
                kept.append(updated)
                replaced = True
        else:
            kept.append(entry)
    if not replaced:
        kept.append({"command": cmd, "failClosed": True})
    hooks["beforeShellExecution"] = kept
    return doc


def _remove_our_hook(doc, client):
    hooks = doc.get("hooks") if isinstance(doc, dict) else None
    if not isinstance(hooks, dict):
        return doc
    if client in GROUPED_HOOKS:
        event_name, _matcher = GROUPED_HOOKS[client]
        groups = hooks.get(event_name)
        if isinstance(groups, list):
            kept_groups = []
            for group in groups:
                if not isinstance(group, dict) or not isinstance(group.get("hooks"), list):
                    kept_groups.append(group)
                    continue
                kept_handlers = [h for h in group["hooks"] if not _is_our_handler(h, client)]
                if kept_handlers:
                    updated = dict(group)
                    updated["hooks"] = kept_handlers
                    kept_groups.append(updated)
            if kept_groups:
                hooks[event_name] = kept_groups
            else:
                hooks.pop(event_name, None)
    else:
        entries = hooks.get("beforeShellExecution")
        if isinstance(entries, list):
            kept = [e for e in entries if not _is_our_handler(e, client)]
            if kept:
                hooks["beforeShellExecution"] = kept
            else:
                hooks.pop("beforeShellExecution", None)
    if not hooks:
        doc.pop("hooks", None)
    return doc


def _read_json_file(path):
    if not path.exists():
        return None, None
    try:
        raw = path.read_bytes()
    except OSError as ex:
        raise ProtectError(f"{path}: {ex}") from ex
    try:
        doc = json.loads(raw.decode("utf-8"))
    except (UnicodeError, ValueError) as ex:
        raise ProtectError(
            f"{path}: not strict JSON ({ex}); merge the template manually or fix the file first"
        ) from ex
    if not isinstance(doc, dict):
        raise ProtectError(f"{path}: expected a JSON object")
    return doc, raw


def _atomic_write(path, data, mode=0o600):
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".repobeagle-", dir=str(path.parent))
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp_name, mode)
        os.replace(tmp_name, path)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def _write_json(path, doc, mode=0o600):
    _atomic_write(path, (json.dumps(doc, indent=2, sort_keys=True) + "\n").encode("utf-8"), mode)


def _manifest_path(profile):
    return profile / MANIFEST_DIR / MANIFEST_FILE


def _load_manifest(profile):
    path = _manifest_path(profile)
    if not path.exists():
        return None
    try:
        doc = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if not isinstance(doc, dict) or doc.get("schema") != "repobeagle-protect":
        return None
    clients = doc.get("clients")
    if not isinstance(clients, dict):
        doc["clients"] = {}
    return doc


def _save_manifest(profile, manifest):
    manifest["schema"] = "repobeagle-protect"
    manifest["schema_version"] = 1
    manifest["profile"] = str(profile)
    root = profile / MANIFEST_DIR
    root.mkdir(parents=True, exist_ok=True, mode=0o700)
    try:
        os.chmod(root, 0o700)
    except OSError:
        pass
    backups = root / BACKUP_DIR
    backups.mkdir(parents=True, exist_ok=True, mode=0o700)
    _write_json(_manifest_path(profile), manifest, 0o600)


def openclaw_plugin_files(exe):
    return {
        "openclaw.plugin.json": {
            "id": "repobeagle",
            "name": "RepoBeagle",
            "version": "1.0.0",
            "activation": {"onStartup": False, "onCapabilities": ["hook"]},
            "configSchema": {"type": "object", "properties": {}, "additionalProperties": False},
        },
        "package.json": {
            "name": "repobeagle-protect",
            "version": "1.0.0",
            "private": True,
            "type": "module",
            "openclaw": {"extensions": ["./index.mjs"]},
        },
        "index.mjs": """import {spawnSync} from "node:child_process";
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
""".replace("EXE", json.dumps(str(exe))),
    }


def _adapter_source(client, exe):
    """Return a native JS adapter for OMP/Pi extensions or an OpenCode plugin."""
    marker = f"// repobeagle-protect-adapter: {client}"
    exe_json = json.dumps(str(exe))
    if client in ("omp", "pi"):
        return f"""{marker}
import {{ spawnSync }} from "node:child_process";

const EXE = {exe_json};
const FAIL = {{ block: true, reason: "RepoBeagle guard unavailable" }};

function decide(event) {{
  if (!event || typeof event !== "object" || typeof event.toolName !== "string" || !event.toolName) {{
    return FAIL;
  }}
  const name = event.toolName;
  if (name !== "bash" && name !== "powershell") return;
  const input = event && event.input;
  const command = input && typeof input === "object" ? input.command : undefined;
  let r;
  try {{
    r = spawnSync(EXE, ["protect", "--hook", "{client}"], {{
      input: JSON.stringify({{ tool_name: name, tool_input: {{ command }} }}),
      encoding: "utf8",
      timeout: 5000,
      maxBuffer: 65536,
    }});
  }} catch {{
    return FAIL;
  }}
  if (!r || r.status !== 0) return FAIL;
  let result;
  try {{
    result = JSON.parse(r.stdout);
  }} catch {{
    return FAIL;
  }}
  if (!result || typeof result !== "object" || Array.isArray(result)) return FAIL;
  if (result.block === true) {{
    return {{
      block: true,
      reason: typeof result.reason === "string" && result.reason
        ? result.reason
        : "RepoBeagle guard denied the request",
    }};
  }}
  if (Object.keys(result).length === 0) return;
  return FAIL;
}}

export default function (pi) {{
  pi.on("tool_call", (event) => decide(event));
}}
"""
    if client == "opencode":
        return f"""{marker}
import {{ spawnSync }} from "node:child_process";

const EXE = {exe_json};

function check(tool, input) {{
  if (typeof tool !== "string" || !tool) throw new Error("RepoBeagle guard unavailable");
  if (tool !== "shell" && tool !== "bash") return;
  const args = input && typeof input === "object" ? input : {{}};
  const command = args.command;
  let r;
  try {{
    r = spawnSync(EXE, ["protect", "--hook", "opencode"], {{
      input: JSON.stringify({{ tool_name: tool, tool_input: {{ command }} }}),
      encoding: "utf8",
      timeout: 5000,
      maxBuffer: 65536,
    }});
  }} catch {{
    throw new Error("RepoBeagle guard unavailable");
  }}
  if (!r || r.status !== 0) throw new Error("RepoBeagle guard unavailable");
  let result;
  try {{
    result = JSON.parse(r.stdout);
  }} catch {{
    throw new Error("RepoBeagle guard unavailable");
  }}
  if (!result || typeof result !== "object" || Array.isArray(result)) {{
    throw new Error("RepoBeagle guard unavailable");
  }}
  if (result.block === true) {{
    throw new Error(
      typeof result.reason === "string" && result.reason
        ? result.reason
        : "RepoBeagle guard denied the request",
    );
  }}
  if (Object.keys(result).length === 0) return;
  throw new Error("RepoBeagle guard unavailable");
}}

export default {{
  id: "repobeagle",
  async setup(ctx) {{
    await ctx.tool.hook("execute.before", (event) => {{
      check(event && event.tool, event && event.input);
    }});
  }},
  async server() {{
    return {{
      "tool.execute.before": async (input, output) => {{
        check(input && input.tool, output && output.args);
      }},
    }};
  }},
}};
"""
    raise ProtectError(f"{client}: no generated adapter")


def _install_adapter(profile, client, exe, manifest):
    rel = NATIVE_CONFIG_PATHS[client]
    path = _safe_profile_path(profile, rel)
    prior_client = manifest.get("clients", {}).get(client)
    prior_entry = prior_client if isinstance(prior_client, dict) else None
    if prior_entry is not None:
        prior_rel = prior_entry.get("config")
        if prior_rel not in (None, rel):
            raise ProtectError(
                f"{client}: manifest config {prior_rel!r} redirects to a different file"
            )
    existed = path.exists()
    if existed and not path.is_file():
        raise ProtectError(f"{rel} exists and is not a regular file")
    if existed and prior_entry is None:
        raise ProtectError(f"{rel} already exists; refusing to overwrite")
    if existed and prior_entry is not None:
        expected = prior_entry.get("file_sha256")
        if not isinstance(expected, str) or not expected:
            raise ProtectError(f"{rel} exists without a recorded checksum; refusing to overwrite")
        try:
            actual = hashlib.sha256(path.read_bytes()).hexdigest()
        except OSError as ex:
            raise ProtectError(f"{rel}: cannot read ({ex}); refusing to overwrite") from ex
        if actual != expected:
            raise ProtectError(f"{rel} was modified since install; refusing to overwrite")
    config_created = not existed
    if prior_entry is not None:
        config_created = bool(prior_entry.get("config_created", config_created))
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    data = _adapter_source(client, exe).encode("utf-8")
    _atomic_write(path, data, 0o600)
    return {
        "client": client,
        "config": rel,
        "config_created": config_created,
        "backup": None,
        "adapter": True,
        "file_sha256": hashlib.sha256(data).hexdigest(),
    }


def _rollback_adapter(profile, client, entry):
    expected_rel = NATIVE_CONFIG_PATHS.get(client)
    if not expected_rel:
        return [f"{client}: unknown client"]
    rel = entry.get("config") or expected_rel
    if rel != expected_rel:
        return [f"{client}: manifest config {rel!r} redirects to a different file; preserved"]
    try:
        path = _safe_profile_path(profile, expected_rel)
    except ProtectError as ex:
        return [str(ex)]
    if not path.exists():
        return []
    if not path.is_file():
        return [f"{rel} is not a regular file; preserved"]
    expected = entry.get("file_sha256")
    if not isinstance(expected, str) or not expected:
        return [f"{rel}: no recorded checksum (drift); preserved"]
    try:
        actual = hashlib.sha256(path.read_bytes()).hexdigest()
    except OSError as ex:
        return [f"{rel}: cannot read ({ex}); preserved"]
    if actual != expected:
        return [f"{rel} was modified since install (drift); preserved"]
    try:
        path.unlink()
    except OSError as ex:
        return [f"{rel}: cannot remove ({ex})"]
    return []


def _adapter_status(profile, client, exe):
    rel = NATIVE_CONFIG_PATHS[client]
    raw_path = Path(profile) / rel
    result = {
        "client": client,
        "config": rel,
        "config_exists": os.path.lexists(raw_path),
        "installed": False,
        "needs_update": False,
        "trust": "not_applicable",
        "issues": [],
    }
    try:
        path = _safe_profile_path(profile, rel)
    except ProtectError as ex:
        result["issues"].append(str(ex))
        return result
    manifest = _load_manifest(profile) or {}
    entry = (manifest.get("clients") or {}).get(client)
    entry = entry if isinstance(entry, dict) else None
    if entry is not None:
        recorded_rel = entry.get("config")
        if recorded_rel not in (None, rel):
            result["issues"].append(
                f"manifest config {recorded_rel!r} redirects to a different file"
            )
    result["config_exists"] = path.exists()
    if not path.exists():
        return result
    if not path.is_file():
        result["issues"].append(f"{rel} is not a regular file")
        return result
    try:
        raw_bytes = path.read_bytes()
    except OSError as ex:
        result["issues"].append(f"{rel}: cannot read ({ex})")
        return result
    try:
        text = raw_bytes.decode("utf-8")
    except UnicodeError as ex:
        result["issues"].append(f"{rel}: cannot read ({ex})")
        return result
    if f"// repobeagle-protect-adapter: {client}" not in text:
        result["issues"].append(f"{rel} is not a RepoBeagle adapter")
        return result
    result["installed"] = True
    recorded_hash = entry.get("file_sha256") if entry is not None else None
    if isinstance(recorded_hash, str) and recorded_hash:
        actual_hash = hashlib.sha256(raw_bytes).hexdigest()
        if actual_hash != recorded_hash:
            result["issues"].append(f"{rel} was modified since install (drift)")
            result["trust"] = "reload_or_restart"
            return result
    expected = _adapter_source(client, exe) if exe else ""
    if expected and text != expected:
        result["needs_update"] = True
        result["issues"].append("adapter points to a different executable")
    result["trust"] = "reload_or_restart"
    return result


def _install_openclaw(profile, exe, manifest):
    plugin_rel = OPENCLAW_PLUGIN_DIR
    plugin_dir = profile / plugin_rel
    files = openclaw_plugin_files(exe)
    prior_client = manifest.get("clients", {}).get("openclaw")
    prior_meta: dict[str, Any] = {}
    if isinstance(prior_client, dict):
        raw_prior_meta = prior_client.get("openclaw")
        if isinstance(raw_prior_meta, dict):
            prior_meta = raw_prior_meta
    dir_existed = plugin_dir.exists()
    if dir_existed and not plugin_dir.is_dir():
        raise ProtectError(f"{plugin_dir} exists and is not a directory")
    if dir_existed:
        unknown = [
            p.name
            for p in plugin_dir.iterdir()
            if p.name not in OPENCLAW_PLUGIN_FILES and p.name not in (".repobeagle-",)
        ]
        if unknown:
            raise ProtectError(
                f"{plugin_dir} contains unrelated files ({', '.join(sorted(unknown)[:5])}); refusing to overwrite"
            )
    plugin_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    plugin_hashes: dict[str, str] = {}
    for name, content in files.items():
        text = content if isinstance(content, str) else json.dumps(content, indent=2) + "\n"
        data = text.encode("utf-8")
        _atomic_write(plugin_dir / name, data, 0o600)
        plugin_hashes[name] = hashlib.sha256(data).hexdigest()
    cfg_rel = NATIVE_CONFIG_PATHS["openclaw"]
    cfg_path = profile / cfg_rel
    doc, raw = _read_json_file(cfg_path)
    config_created = doc is None
    doc = {} if doc is None else doc
    backup_rel = None
    if isinstance(prior_client, dict) and prior_client.get("backup"):
        backup_rel = prior_client["backup"]
        config_created = bool(prior_client.get("config_created", config_created))
    elif raw is not None:
        backup_rel = f"{BACKUP_DIR}/openclaw__{cfg_rel.replace('/', '__')}"
        _atomic_write(profile / MANIFEST_DIR / backup_rel, raw, 0o600)
    plugins = doc.get("plugins")
    plugins_created = plugins is None
    if plugins is None:
        plugins = doc["plugins"] = {}
    if not isinstance(plugins, dict):
        raise ProtectError("openclaw: plugins must be a JSON object")
    load = plugins.get("load")
    load_created = load is None
    if load is None:
        load = plugins["load"] = {}
    if not isinstance(load, dict):
        raise ProtectError("openclaw: plugins.load must be a JSON object")
    paths = load.get("paths")
    paths_created = paths is None
    if paths is None:
        paths = load["paths"] = []
    if not isinstance(paths, list):
        raise ProtectError("openclaw: plugins.load.paths must be a JSON array")
    path_value = str(plugin_dir)
    added_path = path_value not in paths
    if added_path:
        paths.append(path_value)
    entries = plugins.get("entries")
    entries_created = entries is None
    if entries is None:
        entries = plugins["entries"] = {}
    if not isinstance(entries, dict):
        raise ProtectError("openclaw: plugins.entries must be a JSON object")
    prior_entry = entries.get("repobeagle")
    entry_created = not isinstance(prior_entry, dict)
    if isinstance(prior_entry, dict):
        entry_copy = dict(prior_entry)
        entry_copy["enabled"] = True
        entries["repobeagle"] = entry_copy
    else:
        entries["repobeagle"] = {"enabled": True}
    allow = plugins.get("allow")
    added_allow = False
    if isinstance(allow, list) and "repobeagle" not in allow:
        allow.append("repobeagle")
        added_allow = True
    _write_json(cfg_path, doc, 0o600)
    return {
        "client": "openclaw",
        "config": cfg_rel,
        "config_created": config_created,
        "backup": backup_rel,
        "plugin_dir": plugin_rel,
        "plugin_dir_created": (
            bool(prior_client.get("plugin_dir_created", not dir_existed))
            if isinstance(prior_client, dict)
            else not dir_existed
        ),
        "plugin_files": plugin_hashes,
        "openclaw": {
            "created_plugins": prior_meta.get("created_plugins", plugins_created),
            "created_load": prior_meta.get("created_load", load_created),
            "created_paths": prior_meta.get("created_paths", paths_created),
            "created_entries": prior_meta.get("created_entries", entries_created),
            "created_entry": prior_meta.get("created_entry", entry_created),
            "prior_entry": prior_meta.get(
                "prior_entry", prior_entry if isinstance(prior_entry, dict) else None
            ),
            "added_path": prior_meta.get("added_path", added_path) or added_path,
            "path_value": path_value,
            "added_allow": prior_meta.get("added_allow", added_allow) or added_allow,
        },
    }


def install_client(profile, client, exe, manifest):
    if client in ADAPTER_CLIENTS:
        return _install_adapter(profile, client, exe, manifest)
    if client == "openclaw":
        return _install_openclaw(profile, exe, manifest)
    cfg_rel = NATIVE_CONFIG_PATHS[client]
    cfg_path = _safe_profile_path(profile, cfg_rel)
    doc, raw = _read_json_file(cfg_path)
    config_created = doc is None
    original_doc = doc
    existing = manifest.get("clients", {}).get(client)
    existing_entry = existing if isinstance(existing, dict) else None
    if existing_entry is not None:
        config_created = bool(existing_entry.get("config_created", config_created))
    added_version = False
    if client == "cursor":
        if existing_entry is not None and "added_version" in existing_entry:
            added_version = bool(existing_entry.get("added_version"))
        elif existing_entry is not None:
            # Legacy manifest: infer from the pristine state, never from the
            # already-installed file (which contains our version field).
            if config_created:
                added_version = True
            else:
                backup_ref = existing_entry.get("backup")
                if backup_ref:
                    try:
                        backup_doc, _backup_raw = _read_json_file(
                            _safe_profile_path(profile, backup_ref, base=profile / MANIFEST_DIR)
                        )
                    except (ProtectError, OSError):
                        backup_doc = None
                    added_version = backup_doc is not None and "version" not in backup_doc
        else:
            added_version = original_doc is None or "version" not in original_doc
    doc = {} if doc is None else doc
    backup_rel = None
    if client == "cursor":
        if existing_entry and existing_entry.get("backup"):
            # Keep legacy backup references for cleanup, but a created config never
            # treats its backup as an original user file.
            backup_rel = existing_entry["backup"]
        elif raw is not None and not config_created:
            backup_rel = f"{BACKUP_DIR}/{client}__{cfg_rel.replace('/', '__')}"
            _atomic_write(profile / MANIFEST_DIR / backup_rel, raw, 0o600)
    elif existing_entry and existing_entry.get("backup"):
        backup_rel = existing_entry["backup"]
    elif raw is not None:
        backup_rel = f"{BACKUP_DIR}/{client}__{cfg_rel.replace('/', '__')}"
        _atomic_write(profile / MANIFEST_DIR / backup_rel, raw, 0o600)
    _merge_our_hook(doc, client, exe)
    _write_json(cfg_path, doc, 0o600)
    entry = {
        "client": client,
        "config": cfg_rel,
        "config_created": config_created,
        "backup": backup_rel,
    }
    if client == "cursor":
        entry["added_version"] = added_version
        entry["installed_sha256"] = hashlib.sha256(cfg_path.read_bytes()).hexdigest()
    return entry


def _cursor_normalized(doc, added_version):
    """Compare Cursor configs ignoring only our own version/beforeShellExecution scaffolding."""
    value = copy.deepcopy(doc) if isinstance(doc, dict) else {}
    if added_version and value.get("version") == 1:
        value.pop("version", None)
    hooks = value.get("hooks")
    if isinstance(hooks, dict):
        if hooks.get("beforeShellExecution") == []:
            hooks.pop("beforeShellExecution", None)
        if not hooks:
            value.pop("hooks", None)
    return value


def _restore_or_write_cursor(profile, cfg_path, doc, raw, entry):
    backup_rel = entry.get("backup")
    backup_path = (
        _safe_profile_path(profile, backup_rel, base=profile / MANIFEST_DIR) if backup_rel else None
    )
    backup_doc = None
    backup_raw = None
    if backup_path and backup_path.is_file():
        try:
            backup_doc, backup_raw = _read_json_file(backup_path)
        except ProtectError:
            backup_doc, backup_raw = None, None
    config_created = entry.get("config_created") is True
    if "added_version" in entry:
        added_version = entry.get("added_version") is True
    else:
        # Legacy manifests predate added_version. A created config had no version
        # originally; an existing backup without version also received our version.
        added_version = config_created or (backup_doc is not None and "version" not in backup_doc)
    base_doc = {} if config_created or backup_doc is None else backup_doc
    expected_sha = entry.get("installed_sha256")
    current_sha = hashlib.sha256(raw).hexdigest() if isinstance(raw, (bytes, bytearray)) else None
    raw_matches = (
        None
        if not isinstance(expected_sha, str) or not expected_sha or current_sha is None
        else expected_sha == current_sha
    )
    unmodified = raw_matches is not False and _cursor_normalized(
        doc, added_version
    ) == _cursor_normalized(base_doc, added_version)
    if unmodified:
        if config_created:
            cfg_path.unlink()
            return "removed"
        if backup_doc is not None and backup_raw is not None:
            _atomic_write(cfg_path, backup_raw, 0o600)
            return "restored"
    _write_json(cfg_path, doc, 0o600)
    return "updated"


def _restore_or_write(profile, cfg_path, doc, backup_rel, config_created):
    backup_path = (
        _safe_profile_path(profile, backup_rel, base=profile / MANIFEST_DIR) if backup_rel else None
    )
    if backup_path and backup_path.is_file():
        try:
            base_doc, base_raw = _read_json_file(backup_path)
        except ProtectError:
            base_doc, base_raw = None, None
        if base_doc is not None and doc == base_doc:
            _atomic_write(cfg_path, base_raw, 0o600)
            return "restored"
    if config_created and not doc:
        try:
            cfg_path.unlink()
        except OSError:
            pass
        return "removed"
    _write_json(cfg_path, doc, 0o600)
    return "updated"


def rollback_client(profile, client, entry):
    issues = []
    if client in ADAPTER_CLIENTS:
        return _rollback_adapter(profile, client, entry)
    if client == "openclaw":
        cfg_rel = entry.get("config") or NATIVE_CONFIG_PATHS["openclaw"]
        plugin_rel = entry.get("plugin_dir") or OPENCLAW_PLUGIN_DIR
        meta = entry.get("openclaw") if isinstance(entry.get("openclaw"), dict) else {}
        try:
            cfg_path = _safe_profile_path(profile, cfg_rel)
            plugin_dir = _safe_profile_path(profile, plugin_rel)
            backup_path = (
                _safe_profile_path(profile, entry.get("backup"), base=profile / MANIFEST_DIR)
                if entry.get("backup")
                else None
            )
        except ProtectError as ex:
            issues.append(str(ex))
            return issues
        if cfg_path.exists():
            try:
                doc, _raw = _read_json_file(cfg_path)
            except ProtectError as ex:
                issues.append(str(ex))
            else:
                doc = {} if doc is None else doc
                plugins = doc.get("plugins") if isinstance(doc.get("plugins"), dict) else None
                if plugins is not None:
                    load = plugins.get("load") if isinstance(plugins.get("load"), dict) else None
                    if load is not None and isinstance(load.get("paths"), list):
                        value = meta.get("path_value") or str(plugin_dir)
                        if meta.get("added_path", True):
                            load["paths"] = [p for p in load["paths"] if p != value]
                        if meta.get("created_paths") and not load["paths"]:
                            load.pop("paths", None)
                        if meta.get("created_load") and not load:
                            plugins.pop("load", None)
                    entries = (
                        plugins.get("entries") if isinstance(plugins.get("entries"), dict) else None
                    )
                    if entries is not None:
                        if meta.get("created_entry"):
                            entries.pop("repobeagle", None)
                        else:
                            prior = meta.get("prior_entry")
                            current = entries.get("repobeagle")
                            if isinstance(prior, dict) and isinstance(current, dict):
                                expected = dict(prior)
                                expected["enabled"] = True
                                if current == expected:
                                    entries["repobeagle"] = prior
                        if meta.get("created_entries") and not entries:
                            plugins.pop("entries", None)
                    if meta.get("added_allow") and isinstance(plugins.get("allow"), list):
                        plugins["allow"] = [x for x in plugins["allow"] if x != "repobeagle"]
                    if meta.get("created_plugins") and not plugins:
                        doc.pop("plugins", None)
                try:
                    status = _restore_or_write(
                        profile, cfg_path, doc, entry.get("backup"), entry.get("config_created")
                    )
                except ProtectError as ex:
                    issues.append(str(ex))
                else:
                    if status == "restored":
                        pass
        if plugin_dir.exists():
            if not plugin_dir.is_dir():
                issues.append(f"{plugin_rel} is not a directory; preserved")
            else:
                expected_hashes: dict[str, Any] = (
                    dict(entry["plugin_files"])
                    if isinstance(entry.get("plugin_files"), dict)
                    else {}
                )
                for name in OPENCLAW_PLUGIN_FILES:
                    path = plugin_dir / name
                    if not path.exists() and not path.is_symlink():
                        continue
                    if path.is_symlink() or not path.is_file():
                        issues.append(f"{name}: not a regular plugin file; preserved")
                        continue
                    expected_hash = expected_hashes.get(name)
                    if not isinstance(expected_hash, str) or not expected_hash:
                        # Legacy manifest cannot prove ownership; preserve the file.
                        continue
                    try:
                        actual = hashlib.sha256(path.read_bytes()).hexdigest()
                    except OSError as ex:
                        issues.append(f"{name}: cannot read ({ex}); preserved")
                        continue
                    if actual != expected_hash:
                        # A later user edit belongs to the user; preserve it.
                        continue
                    try:
                        path.unlink()
                    except OSError as ex:
                        issues.append(f"{name}: cannot remove ({ex})")
                try:
                    if not any(plugin_dir.iterdir()):
                        plugin_dir.rmdir()
                except OSError:
                    pass
        if backup_path and not issues:
            try:
                backup_path.unlink()
            except OSError:
                pass
        return issues
    cfg_rel = entry.get("config") or NATIVE_CONFIG_PATHS.get(client)
    if not cfg_rel:
        return [f"{client}: unknown client"]
    try:
        cfg_path = _safe_profile_path(profile, cfg_rel)
        backup_path = (
            _safe_profile_path(profile, entry.get("backup"), base=profile / MANIFEST_DIR)
            if entry.get("backup")
            else None
        )
    except ProtectError as ex:
        return [str(ex)]
    if cfg_path.exists():
        try:
            doc, raw = _read_json_file(cfg_path)
        except ProtectError as ex:
            issues.append(str(ex))
        else:
            doc = {} if doc is None else doc
            _remove_our_hook(doc, client)
            try:
                if client == "cursor":
                    _restore_or_write_cursor(profile, cfg_path, doc, raw, entry)
                else:
                    _restore_or_write(
                        profile, cfg_path, doc, entry.get("backup"), entry.get("config_created")
                    )
            except (ProtectError, OSError) as ex:
                issues.append(str(ex))
    if backup_path and not issues:
        try:
            backup_path.unlink()
        except OSError:
            pass
    return issues


def client_status(profile, client, exe):
    if client in ADAPTER_CLIENTS:
        return _adapter_status(profile, client, exe)
    cfg_rel = NATIVE_CONFIG_PATHS[client]
    expected = _hook_command(exe, client) if exe else ""
    result = {
        "client": client,
        "config": cfg_rel,
        "config_exists": False,
        "installed": False,
        "needs_update": False,
        "trust": "not_applicable",
        "issues": [],
    }
    try:
        cfg_path = _safe_profile_path(profile, cfg_rel)
    except ProtectError as ex:
        result["issues"].append(str(ex))
        return result
    result["config_exists"] = cfg_path.exists()
    if client == "openclaw":
        try:
            plugin_dir = _safe_profile_path(profile, OPENCLAW_PLUGIN_DIR)
        except ProtectError as ex:
            result["issues"].append(str(ex))
            return result
        files_ok = all((plugin_dir / name).is_file() for name in OPENCLAW_PLUGIN_FILES)
        enabled = False
        loaded = False
        if cfg_path.exists():
            try:
                doc, _raw = _read_json_file(cfg_path)
            except ProtectError as ex:
                result["issues"].append(str(ex))
            else:
                plugins: dict[str, Any] = {}
                if isinstance(doc, dict) and isinstance(doc.get("plugins"), dict):
                    plugins = doc["plugins"]
                entries: dict[str, Any] = (
                    plugins["entries"] if isinstance(plugins.get("entries"), dict) else {}
                )
                entry = entries.get("repobeagle")
                if isinstance(entry, dict):
                    enabled = entry.get("enabled") is True
                load: dict[str, Any] = (
                    plugins["load"] if isinstance(plugins.get("load"), dict) else {}
                )
                paths: list[Any] = load["paths"] if isinstance(load.get("paths"), list) else []
                loaded = str(plugin_dir) in paths or OPENCLAW_PLUGIN_DIR in [str(p) for p in paths]
                allow = plugins.get("allow")
                if isinstance(allow, list) and allow and "repobeagle" not in allow:
                    result["issues"].append("openclaw plugins.allow does not include repobeagle")
        result["installed"] = bool(files_ok and enabled and loaded and not result["issues"])
        result["files_present"] = files_ok
        result["enabled"] = enabled
        result["load_path_present"] = loaded
        if result["installed"]:
            result["trust"] = "plugin_reload_or_restart"
        else:
            if not files_ok:
                result["issues"].append("openclaw plugin files missing")
            if not enabled:
                result["issues"].append("openclaw plugins.entries.repobeagle.enabled is not true")
            if not loaded:
                result["issues"].append("openclaw plugins.load.paths does not include the plugin")
        return result
    if not cfg_path.exists():
        return result
    try:
        doc, _raw = _read_json_file(cfg_path)
    except ProtectError as ex:
        result["issues"].append(str(ex))
        return result
    found, current = _find_our_hook(doc or {}, client)
    result["installed"] = found
    if found:
        result["hook_command"] = current
        result["needs_update"] = bool(expected and current != expected)
        if result["needs_update"]:
            result["issues"].append("hook command points to a different executable")
        result["trust"] = "host_trust_review_required" if client == "codex" else "restart_required"
    return result


def _selected_clients(args):
    raw = list(getattr(args, "client", None) or [])
    if "all" in raw:
        return list(NATIVE_CLIENTS)
    if raw:
        return [c for c in NATIVE_CLIENTS if c in raw]
    return []


def _detected_clients(profile):
    found = []
    for client in NATIVE_CLIENTS:
        rel = NATIVE_DETECT_PATHS[client]
        if (profile / rel).exists():
            found.append(client)
    return found


def _cmd_protect_install(args, exe):
    try:
        profile = _profile_root(getattr(args, "profile", None))
    except ProtectError as ex:
        print(f"protect: {ex}", file=sys.stderr)
        return 2
    if not exe:
        print("Install the repobeagle CLI on PATH before installing native hooks.", file=sys.stderr)
        return 1
    exe = str(Path(exe).absolute())
    clients = _selected_clients(args)
    wizard = bool(getattr(args, "wizard", False))
    if not clients:
        clients = _detected_clients(profile) or list(NATIVE_CLIENTS)
    if wizard and sys.stdin.isatty() and not _selected_clients(args):
        print("Disposable/user profile:", profile)
        for client in NATIVE_CLIENTS:
            mark = "detected" if client in _detected_clients(profile) else "new"
            print(f"  {client:<9} {mark:<8} {NATIVE_CONFIG_PATHS[client]}")
        try:
            answer = input(
                "Install RepoBeagle hooks for these clients? [all/clients/none] "
            ).strip()
        except EOFError:
            answer = ""
        if answer.lower() in ("n", "no", "none", "q", "quit"):
            print("No changes made.")
            return 0
        if answer and answer.lower() not in ("all", "y", "yes", ""):
            wanted = {x.strip() for x in re.split(r"[,\s]+", answer) if x.strip()}
            clients = [c for c in NATIVE_CLIENTS if c in wanted]
            if not clients:
                print("protect: no recognized clients selected", file=sys.stderr)
                return 2
    manifest = _load_manifest(profile) or {"clients": {}}
    installed = []
    failed = []
    for client in clients:
        try:
            entry = install_client(profile, client, exe, manifest)
        except ProtectError as ex:
            failed.append((client, str(ex)))
            continue
        manifest.setdefault("clients", {})[client] = entry
        installed.append(client)
    if installed:
        _save_manifest(profile, manifest)
    for client in installed:
        cfg = NATIVE_CONFIG_PATHS[client]
        print(f"installed {client:<9} -> {profile / cfg}")
    if "codex" in installed:
        print("codex: review and trust the hook in Codex with /hooks before it runs.")
    if "openclaw" in installed:
        print("openclaw: reload or restart the Gateway so the local plugin is loaded.")
    if "gemini" in installed:
        print("gemini: restart Gemini CLI so the BeforeTool hook is loaded.")
    for client in ADAPTER_CLIENTS:
        if client in installed:
            print(f"{client}: reload or restart the client so the local adapter is loaded.")
    if installed:
        print(f"Check with: repobeagle protect --status --profile {shlex.quote(str(profile))}")
        print(f"Roll back:  repobeagle protect --rollback --profile {shlex.quote(str(profile))}")
    for client, reason in failed:
        print(f"protect: {client}: {reason}", file=sys.stderr)
    return 1 if failed else 0


def _cmd_protect_status(args, exe):
    try:
        profile = _profile_root(getattr(args, "profile", None))
    except ProtectError as ex:
        print(f"protect: {ex}", file=sys.stderr)
        return 2
    clients = _selected_clients(args) or list(NATIVE_CLIENTS)
    manifest = _load_manifest(profile)
    rows = [client_status(profile, client, exe) for client in clients]
    issues = [f"{row['client']}: {issue}" for row in rows for issue in row["issues"]]
    doc = {
        "schema": "repobeagle-protect-status",
        "schema_version": 1,
        "profile": str(profile),
        "manifest": bool(manifest),
        "clients": rows,
        "issues": issues,
    }
    if getattr(args, "json", False):
        print(json.dumps(doc, indent=2, sort_keys=True))
    else:
        print(f"Protection profile: {profile}")
        for row in rows:
            state = "installed" if row["installed"] else "not installed"
            if row["needs_update"]:
                state += " (needs update)"
            print(
                f"  {row['client']:<9} {state:<24} {row['config']}"
                + (f" · {row['trust']}" if row["trust"] != "not_applicable" else "")
            )
            for issue in row["issues"]:
                print(f"    ! {issue}")
    installed = any(row["installed"] for row in rows)
    return 0 if installed and not issues else 1


def _cmd_protect_rollback(args, _exe):
    try:
        profile = _profile_root(getattr(args, "profile", None))
    except ProtectError as ex:
        print(f"protect: {ex}", file=sys.stderr)
        return 2
    clients = _selected_clients(args)
    manifest = _load_manifest(profile)
    entries = {}
    if manifest:
        entries = {
            client: entry
            for client, entry in (manifest.get("clients") or {}).items()
            if isinstance(entry, dict)
        }
    if clients:
        entries = {c: e for c, e in entries.items() if c in clients}
    elif not entries and not clients:
        # Without a manifest, still remove recognized hooks from known config files.
        entries = {client: {"client": client} for client in NATIVE_CLIENTS}
    issues: list[str] = []
    rolled: list[str] = []
    for client, entry in sorted(entries.items()):
        if client not in NATIVE_CLIENTS:
            continue
        if not manifest and client not in _detected_clients(profile):
            continue
        errs = rollback_client(profile, client, entry)
        issues.extend(f"{client}: {err}" for err in errs)
        if not errs:
            rolled.append(client)
            if manifest:
                manifest.get("clients", {}).pop(client, None)
    if manifest:
        if manifest.get("clients"):
            _save_manifest(profile, manifest)
        elif not issues:
            for name in (MANIFEST_FILE,):
                try:
                    (profile / MANIFEST_DIR / name).unlink()
                except OSError:
                    pass
            try:
                (profile / MANIFEST_DIR / BACKUP_DIR).rmdir()
            except OSError:
                pass
            try:
                (profile / MANIFEST_DIR).rmdir()
            except OSError:
                pass
        else:
            # Keep the manifest and backups when any rollback failed so recovery
            # can be retried without losing the original state.
            _save_manifest(profile, manifest)
    for client in rolled:
        print(f"rolled back {client:<9} in {profile}")
    if not rolled and not issues:
        print(f"Nothing to roll back in {profile}")
    for issue in issues:
        print(f"protect: {issue}", file=sys.stderr)
    return 1 if issues else 0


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
                        "hooks": [{"type": "command", "command": _hook_command(exe, name)}],
                    }
                ]
            }
        }
    files["cursor.json"] = {
        "version": 1,
        "hooks": {
            "beforeShellExecution": [{"command": _hook_command(exe, "cursor"), "failClosed": True}]
        },
    }
    files["gemini.json"] = {
        "hooks": {
            "BeforeTool": [
                {
                    "matcher": "run_shell_command",
                    "hooks": [{"type": "command", "command": _hook_command(exe, "gemini")}],
                }
            ]
        }
    }
    for client in ADAPTER_CLIENTS:
        files[f"{client}.js"] = _adapter_source(client, exe)
    files["mcp.json"] = {"mcpServers": {"repobeagle": {"command": exe, "args": ["mcp"]}}}
    files["shell.sh"] = "".join(
        f'{cmd}() {{ {quoted} run --consumer -- {cmd} "$@"; }}\n' for cmd in ("npx", "bunx", "uvx")
    )
    files.update(openclaw_plugin_files(exe))
    return files


def _shim_opts(args):
    return {
        "dry_run": bool(getattr(args, "dry_run", False)),
        "no_shell": bool(getattr(args, "no_shell", False)),
        "no_hooks": bool(getattr(args, "no_hooks", False)),
        "client": list(getattr(args, "client", None) or []),
        "strict": bool(getattr(args, "strict", False)),
        "json": bool(getattr(args, "json", False)),
    }


def cmd_on(args):
    return int(_shims_module().turn_on(_shim_opts(args)))


def cmd_off(args):
    return int(_shims_module().turn_off(_shim_opts(args)))


def cmd_protect(args):
    if getattr(args, "hook", None):
        try:
            raw = sys.stdin.buffer.read(131073)
            event = json.loads(raw) if len(raw) <= 131072 else None
        except (ValueError, RecursionError):
            event = None
        print(json.dumps(hook_response(args.hook, event)))
        return 0
    exe = shutil.which("repobeagle")
    if getattr(args, "wizard", False) or getattr(args, "install", False):
        return _cmd_protect_install(args, exe)
    if getattr(args, "status", False):
        return _cmd_protect_status(args, exe)
    if getattr(args, "rollback", False):
        return _cmd_protect_rollback(args, exe)
    if getattr(args, "out", None):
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
    for name in (*NATIVE_CLIENTS, "npx", "bunx", "uvx"):
        print(f"{name:<12} {'on PATH' if shutil.which(name) else 'not found on PATH'}")
    print(
        "Use protect --wizard --profile DIR or --install --profile DIR to add native hooks in a profile;"
    )
    print(
        "use protect --out NEW_DIR to export templates, --status/--rollback to inspect or remove."
    )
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
    p = sp.add_parser("on", help="install default-on shims, shell blocks and agent hooks")
    p.add_argument("--dry-run", action="store_true", help="report planned changes only")
    p.add_argument("--no-shell", action="store_true", help="skip shell rc edits")
    p.add_argument("--no-hooks", action="store_true", help="skip agent hook installation")
    p.add_argument(
        "--client",
        action="append",
        choices=("all",) + NATIVE_CLIENTS,
        help="agent client(s) to hook (repeatable; default: detected)",
    )
    p.add_argument(
        "--strict", action="store_true", help="hold on insufficient evidence and engine errors"
    )
    p.add_argument("--json", action="store_true", help="machine-readable output")
    p.set_defaults(product_command=cmd_on)
    p = sp.add_parser("off", help="remove RepoBeagle shims, shell blocks and agent hooks")
    p.add_argument("--json", action="store_true", help="machine-readable output")
    p.set_defaults(product_command=cmd_off)
    p = sp.add_parser("protect", help="discover clients and export optional guards")
    mode = p.add_mutually_exclusive_group()
    mode.add_argument("--out", metavar="NEW_DIR")
    mode.add_argument(
        "--hook",
        choices=HOOK_CLIENTS,
        help="read one hook event from stdin (CLIENT or generic)",
    )
    mode.add_argument(
        "--install", action="store_true", help="install native opt-in hooks into --profile DIR"
    )
    mode.add_argument(
        "--wizard",
        action="store_true",
        help="guided native hook installation into --profile DIR",
    )
    mode.add_argument(
        "--status", action="store_true", help="inspect native hooks installed in --profile DIR"
    )
    mode.add_argument(
        "--rollback",
        action="store_true",
        help="remove RepoBeagle hooks and restore backups in --profile DIR",
    )
    p.add_argument(
        "--profile",
        metavar="DIR",
        help="disposable or user profile root for --install/--wizard/--status/--rollback",
    )
    p.add_argument(
        "--client",
        action="append",
        choices=("all",) + NATIVE_CLIENTS,
        help="client(s) to target (repeatable; default: detected or all)",
    )
    p.add_argument("--json", action="store_true", help="machine-readable --status output")
    p.set_defaults(product_command=cmd_protect)

#!/usr/bin/env python3
"""Native opt-in protections: wizard, status, rollback and hook protocol in disposable profiles."""

import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from repobeagle import product

fail = 0


def check(name, ok, detail=""):
    global fail
    print(("PASS " if ok else "FAIL ") + name + (f" — {detail}" if detail and not ok else ""))
    if not ok:
        fail = 1


def run_cli(args, *, env=None, input_text=None, timeout=120):
    e = dict(os.environ, BEAGLE_NO_UPDATE_CHECK="1")
    if env:
        e.update(env)
    return subprocess.run(
        [sys.executable, str(ROOT / "repobeagle.py"), *args],
        cwd=ROOT,
        capture_output=True,
        text=True,
        input=input_text,
        timeout=timeout,
        env=e,
    )


with tempfile.TemporaryDirectory() as td:
    td = Path(td)
    # Isolate from a developer's real `repobeagle on` state and home dotfiles.
    home = td / "home"
    home.mkdir()
    os.environ["BEAGLE_STATE_HOME"] = str(td / "state")
    os.environ["HOME"] = str(home)
    profile = td / "profile"
    profile.mkdir()
    fake_bin = td / "bin"
    fake_bin.mkdir()
    fake_exe = fake_bin / "repobeagle"
    fake_exe.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    fake_exe.chmod(0o755)
    env = {"PATH": str(fake_bin) + os.pathsep + os.environ.get("PATH", "")}

    # Existing user configuration must be preserved and merged.
    claude_cfg = profile / ".claude" / "settings.json"
    claude_cfg.parent.mkdir(parents=True)
    claude_original = {
        "theme": "dark",
        "hooks": {
            "PreToolUse": [
                {"matcher": "Bash", "hooks": [{"type": "command", "command": "/usr/bin/other"}]}
            ]
        },
    }
    claude_bytes = (json.dumps(claude_original, indent=4) + "\n").encode()
    claude_cfg.write_bytes(claude_bytes)
    codex_cfg = profile / ".codex" / "hooks.json"
    codex_cfg.parent.mkdir(parents=True)
    codex_cfg.write_text(json.dumps({"description": "mine"}), encoding="utf-8")
    cursor_cfg = profile / ".cursor" / "hooks.json"
    cursor_cfg.parent.mkdir(parents=True)
    cursor_cfg.write_text(
        json.dumps({"version": 1, "hooks": {"beforeShellExecution": [{"command": "./keep.sh"}]}}),
        encoding="utf-8",
    )
    openclaw_cfg = profile / ".openclaw" / "openclaw.json"
    openclaw_cfg.parent.mkdir(parents=True)
    openclaw_cfg.write_text(
        json.dumps({"plugins": {"allow": ["other"], "entries": {"other": {"enabled": True}}}}),
        encoding="utf-8",
    )
    gemini_cfg = profile / ".gemini" / "settings.json"
    gemini_cfg.parent.mkdir(parents=True)
    gemini_original = {
        "theme": "dark",
        "hooks": {
            "BeforeTool": [
                {
                    "matcher": "write_file",
                    "hooks": [{"type": "command", "command": "/usr/bin/gemini-other"}],
                }
            ]
        },
    }
    gemini_bytes = (json.dumps(gemini_original, indent=4) + "\n").encode()
    gemini_cfg.write_bytes(gemini_bytes)

    r = run_cli(["protect", "--wizard", "--profile", str(profile), "--client", "all"], env=env)
    check(
        "wizard installs all native clients in a disposable profile",
        r.returncode == 0
        and all(
            (profile / rel).exists()
            for rel in (
                ".claude/settings.json",
                ".codex/hooks.json",
                ".cursor/hooks.json",
                ".openclaw/openclaw.json",
                ".omp/agent/extensions/repobeagle.js",
                ".config/opencode/plugins/repobeagle.js",
                ".pi/agent/extensions/repobeagle.js",
                ".gemini/settings.json",
            )
        ),
        (r.returncode, r.stdout, r.stderr),
    )
    check(
        "wizard prints next steps and rollback",
        "--rollback" in r.stdout and "codex" in r.stdout and "openclaw" in r.stdout,
        r.stdout,
    )
    claude_doc = json.loads(claude_cfg.read_text())
    pre = claude_doc["hooks"]["PreToolUse"]
    check(
        "claude merge preserves existing settings and hooks",
        claude_doc["theme"] == "dark"
        and any(
            g.get("matcher") == "Bash" and g["hooks"][0]["command"] == "/usr/bin/other" for g in pre
        )
        and any(product._is_our_handler(h, "claude") for g in pre for h in g.get("hooks", [])),
        claude_doc,
    )
    codex_doc = json.loads(codex_cfg.read_text())
    check(
        "codex merge preserves description and adds PreToolUse handler",
        codex_doc.get("description") == "mine"
        and any(
            product._is_our_handler(h, "codex")
            for g in codex_doc["hooks"]["PreToolUse"]
            for h in g["hooks"]
        ),
    )
    cursor_doc = json.loads(cursor_cfg.read_text())
    shell_hooks = cursor_doc["hooks"]["beforeShellExecution"]
    check(
        "cursor merge keeps existing hook and adds fail-closed guard",
        any(h.get("command") == "./keep.sh" for h in shell_hooks)
        and any(
            product._is_our_handler(h, "cursor") and h.get("failClosed") is True
            for h in shell_hooks
        ),
        cursor_doc,
    )
    openclaw_doc = json.loads(openclaw_cfg.read_text())
    plugin_dir = profile / ".openclaw" / "plugins" / "repobeagle"
    plugin_manifest = json.loads((plugin_dir / "openclaw.plugin.json").read_text())
    index_js = (plugin_dir / "index.mjs").read_text()
    gemini_doc = json.loads(gemini_cfg.read_text())
    gemini_groups = gemini_doc["hooks"]["BeforeTool"]
    check(
        "gemini merge preserves existing settings and hooks",
        gemini_doc["theme"] == "dark"
        and any(
            g.get("matcher") == "write_file" and g["hooks"][0]["command"] == "/usr/bin/gemini-other"
            for g in gemini_groups
        )
        and any(
            g.get("matcher") == "run_shell_command"
            and any(product._is_our_handler(h, "gemini") for h in g.get("hooks", []))
            for g in gemini_groups
        ),
        gemini_doc,
    )
    check(
        "openclaw plugin installs files, enables the entry and preserves existing plugins",
        (plugin_dir / "index.mjs").is_file()
        and plugin_manifest.get("activation", {}).get("onCapabilities") == ["hook"]
        and openclaw_doc["plugins"]["entries"]["repobeagle"]["enabled"] is True
        and openclaw_doc["plugins"]["entries"]["other"]["enabled"] is True
        and "other" in openclaw_doc["plugins"]["allow"]
        and "repobeagle" in openclaw_doc["plugins"]["allow"]
        and str(plugin_dir) in openclaw_doc["plugins"]["load"]["paths"]
        and '["protect","--hook","openclaw"]' in index_js
        and "eval(" not in index_js,
        openclaw_doc,
    )

    # Idempotent reinstall: no duplicate handlers.
    r2 = run_cli(["protect", "--install", "--profile", str(profile), "--client", "all"], env=env)
    claude_doc2 = json.loads(claude_cfg.read_text())
    ours = [
        h
        for g in claude_doc2["hooks"]["PreToolUse"]
        for h in g.get("hooks", [])
        if product._is_our_handler(h, "claude")
    ]
    check("reinstall is idempotent", r2.returncode == 0 and len(ours) == 1, ours)

    # Status reports native hooks and host-specific trust requirements.
    rs = run_cli(["protect", "--status", "--profile", str(profile), "--json"], env=env)
    status_doc = json.loads(rs.stdout) if rs.stdout.strip().startswith("{") else {}
    rows = {row["client"]: row for row in status_doc.get("clients", [])}
    check(
        "status reports all installed clients with trust notes",
        rs.returncode == 0
        and set(rows) == set(product.NATIVE_CLIENTS)
        and all(row["installed"] for row in rows.values())
        and rows["codex"]["trust"] == "host_trust_review_required"
        and rows["claude"]["trust"] == "restart_required"
        and rows["openclaw"]["trust"] == "plugin_reload_or_restart"
        and rows["gemini"]["trust"] == "restart_required"
        and all(rows[c]["trust"] == "reload_or_restart" for c in product.ADAPTER_CLIENTS),
        (rs.returncode, status_doc),
    )
    rs_text = run_cli(["protect", "--status", "--profile", str(profile)], env=env)
    check(
        "status text shows profile and installed state",
        rs_text.returncode == 0
        and "Protection profile:" in rs_text.stdout
        and "installed" in rs_text.stdout,
    )

    # A later user edit survives rollback; untouched files restore byte-for-byte.
    cursor_after = json.loads(cursor_cfg.read_text())
    cursor_after["hooks"]["afterFileEdit"] = [{"command": "./format.sh"}]
    cursor_cfg.write_text(json.dumps(cursor_after), encoding="utf-8")
    rb = run_cli(["protect", "--rollback", "--profile", str(profile)], env=env)
    check("rollback exits 0", rb.returncode == 0, (rb.returncode, rb.stderr))
    check(
        "claude rollback restores original bytes exactly",
        claude_cfg.read_bytes() == claude_bytes,
        claude_cfg.read_text(),
    )
    restored_codex = json.loads(codex_cfg.read_text())
    check(
        "codex rollback removes our hook and keeps description",
        restored_codex == {"description": "mine"},
        restored_codex,
    )
    restored_cursor = json.loads(cursor_cfg.read_text())
    check(
        "cursor rollback removes our hook and keeps later user edit",
        restored_cursor["hooks"]["afterFileEdit"] == [{"command": "./format.sh"}]
        and not any(
            product._is_our_handler(h, "cursor")
            for h in restored_cursor["hooks"].get("beforeShellExecution", [])
        ),
        restored_cursor,
    )
    restored_openclaw = json.loads(openclaw_cfg.read_text())
    check(
        "openclaw rollback removes plugin path, entry, allow entry and plugin directory",
        not plugin_dir.exists()
        and "repobeagle" not in restored_openclaw["plugins"].get("allow", [])
        and "repobeagle" not in restored_openclaw["plugins"].get("entries", {})
        and str(plugin_dir) not in (restored_openclaw["plugins"].get("load", {}).get("paths", []))
        and restored_openclaw["plugins"]["entries"]["other"]["enabled"] is True,
        restored_openclaw,
    )
    check(
        "gemini rollback restores original bytes exactly",
        gemini_cfg.read_bytes() == gemini_bytes,
        gemini_cfg.read_text(),
    )
    check(
        "rollback removes generated adapter files and manifest directory",
        not (profile / ".repobeagle-protect").exists()
        and not (profile / ".omp/agent/extensions/repobeagle.js").exists()
        and not (profile / ".config/opencode/plugins/repobeagle.js").exists()
        and not (profile / ".pi/agent/extensions/repobeagle.js").exists(),
        list(profile.iterdir()),
    )

    # Install into a clean profile creates files; rollback removes them.
    clean = td / "clean-profile"
    clean.mkdir()
    rc = run_cli(["protect", "--install", "--profile", str(clean), "--client", "claude"], env=env)
    check(
        "install creates a new client config",
        rc.returncode == 0 and (clean / ".claude" / "settings.json").is_file(),
    )
    rr = run_cli(["protect", "--rollback", "--profile", str(clean)], env=env)
    check(
        "rollback removes a config created by the installer",
        rr.returncode == 0 and not (clean / ".claude" / "settings.json").exists(),
    )

    # OpenClaw rollback must preserve later user files and edits in the plugin directory.
    preserve = td / "preserve-profile"
    preserve.mkdir()
    ri = run_cli(
        ["protect", "--install", "--profile", str(preserve), "--client", "openclaw"], env=env
    )
    preserve_plugin = preserve / ".openclaw" / "plugins" / "repobeagle"
    (preserve_plugin / "notes.txt").write_text("user notes\n", encoding="utf-8")
    (preserve_plugin / "package.json").write_text('{"user":"edit"}\n', encoding="utf-8")
    rp = run_cli(
        ["protect", "--rollback", "--profile", str(preserve), "--client", "openclaw"], env=env
    )
    check(
        "openclaw rollback preserves later user files and edits",
        ri.returncode == 0
        and rp.returncode == 0
        and (preserve_plugin / "notes.txt").read_text() == "user notes\n"
        and (preserve_plugin / "package.json").read_text() == '{"user":"edit"}\n'
        and not (preserve_plugin / "index.mjs").exists()
        and not (preserve_plugin / "openclaw.plugin.json").exists()
        and preserve_plugin.is_dir(),
        (ri.returncode, rp.returncode, rp.stderr, list(preserve_plugin.iterdir())),
    )

    # A failed rollback keeps the manifest entry and backup so it can be retried.
    recover = td / "recover-profile"
    recover.mkdir()
    recover_cfg = recover / ".claude" / "settings.json"
    recover_cfg.parent.mkdir(parents=True)
    original_recover = json.dumps({"hooks": {"PreToolUse": []}}, indent=2) + "\n"
    recover_cfg.write_text(original_recover, encoding="utf-8")
    rr_install = run_cli(
        ["protect", "--install", "--profile", str(recover), "--client", "claude"], env=env
    )
    manifest_path = recover / ".repobeagle-protect" / "manifest.json"
    manifest_before = json.loads(manifest_path.read_text())
    backup_rel = manifest_before["clients"]["claude"]["backup"]
    backup_path = recover / ".repobeagle-protect" / backup_rel
    recover_cfg.write_text("{broken", encoding="utf-8")
    rr_fail = run_cli(
        ["protect", "--rollback", "--profile", str(recover), "--client", "claude"], env=env
    )
    manifest_after = json.loads(manifest_path.read_text()) if manifest_path.is_file() else {}
    check(
        "failed rollback retains manifest entry and backup recovery state",
        rr_install.returncode == 0
        and rr_fail.returncode == 1
        and "claude" in manifest_after.get("clients", {})
        and backup_path.is_file()
        and recover_cfg.read_text() == "{broken",
        (rr_fail.returncode, rr_fail.stderr, manifest_after),
    )
    recover_cfg.write_text(original_recover, encoding="utf-8")
    rr_retry = run_cli(
        ["protect", "--rollback", "--profile", str(recover), "--client", "claude"], env=env
    )
    check(
        "retry succeeds after fixing the config and removes the hook",
        rr_retry.returncode == 0
        and json.loads(recover_cfg.read_text()) == {}
        and not manifest_path.exists(),
        (rr_retry.returncode, rr_retry.stderr, recover_cfg.read_text()),
    )

    # Manifest paths must stay inside the profile; traversal is refused and state retained.
    escape = td / "escape-profile"
    escape.mkdir()
    outside_cfg = td / "outside.json"
    outside_cfg.write_text('{"keep": true}\n', encoding="utf-8")
    outside_plugin = td / "outside-plugin"
    outside_plugin.mkdir()
    (outside_plugin / "keep.txt").write_text("keep\n", encoding="utf-8")
    product._save_manifest(
        escape,
        {
            "clients": {
                "claude": {"config": "../outside.json", "backup": "../outside-backup"},
                "openclaw": {"plugin_dir": "../outside-plugin"},
            }
        },
    )
    re_fail = run_cli(["protect", "--rollback", "--profile", str(escape)], env=env)
    escape_manifest = json.loads((escape / ".repobeagle-protect" / "manifest.json").read_text())
    check(
        "rollback rejects manifest paths escaping the profile and retains state",
        re_fail.returncode == 1
        and outside_cfg.read_text() == '{"keep": true}\n'
        and (outside_plugin / "keep.txt").read_text() == "keep\n"
        and set(escape_manifest.get("clients", {})) == {"claude", "openclaw"},
        (re_fail.returncode, re_fail.stderr, escape_manifest),
    )

    # Refuse to touch invalid JSON or a missing/root profile.
    bad = td / "bad-profile"
    (bad / ".claude").mkdir(parents=True)
    bad_cfg = bad / ".claude" / "settings.json"
    bad_cfg.write_text("{not json", encoding="utf-8")
    rbad = run_cli(["protect", "--install", "--profile", str(bad), "--client", "claude"], env=env)
    check(
        "invalid existing config is refused without modification",
        rbad.returncode != 0
        and bad_cfg.read_text() == "{not json"
        and "not strict JSON" in rbad.stderr,
        (rbad.returncode, rbad.stderr),
    )
    rmissing = run_cli(["protect", "--install", "--client", "claude"], env=env)
    check(
        "native install requires an explicit profile",
        rmissing.returncode != 0 and "--profile" in rmissing.stderr,
    )
    rroot = run_cli(["protect", "--status", "--profile", "/"], env=env)
    check("filesystem root profile is refused", rroot.returncode != 0 and "root" in rroot.stderr)

    # Hook protocol: deny direct acquisition, allow wrapped/benign, fail closed, never execute text.
    marker = td / "marker"
    deny_cmds = [
        "npx foo",
        "npm install x",
        "git clone https://example.invalid/x",
        "docker pull alpine",
        "hf download owner/model",
        f"npx foo; touch {marker}",
    ]
    for host in ("claude", "codex"):
        for cmd in deny_cmds:
            res = product.hook_response(host, {"tool_input": {"command": cmd}})
            decision = res.get("hookSpecificOutput", {}).get("permissionDecision")
            check(f"{host} denies {cmd[:24]}", decision == "deny", res)
        check(
            f"{host} allows wrapped and benign commands",
            product.hook_response(host, {"tool_input": {"command": "ls"}}) == {}
            and product.hook_response(
                host, {"tool_input": {"command": "repobeagle run --consumer -- npx foo"}}
            )
            == {},
        )
        check(
            f"{host} denies malformed/missing input",
            product.hook_response(host, {})["hookSpecificOutput"]["permissionDecision"] == "deny"
            and product.hook_response(host, {"tool_input": {"command": 123}})["hookSpecificOutput"][
                "permissionDecision"
            ]
            == "deny",
        )
    check(
        "cursor denies and allows with permission responses",
        product.hook_response("cursor", {"command": "npx foo"}).get("permission") == "deny"
        and product.hook_response("cursor", {"command": "ls"}).get("permission") == "allow"
        and product.hook_response("cursor", None).get("permission") == "deny",
    )
    check(
        "openclaw blocks direct and malformed exec requests",
        product.hook_response("openclaw", {"command": "npx foo"}).get("block") is True
        and product.hook_response("openclaw", {"command": "ls"}) == {}
        and product.hook_response("openclaw", {}).get("block") is True,
    )
    check(
        "hook matching never executes command text",
        not marker.exists()
        and product.hook_response("claude", {"tool_input": {"command": f"echo $(touch {marker})"}})
        == {},
    )
    rbad_hook = run_cli(
        ["protect", "--hook", "codex"],
        input_text='{"tool_input":{"command":"npx x"}}\n',
    )
    check(
        "hook CLI prints a deny JSON decision with exit 0",
        rbad_hook.returncode == 0
        and json.loads(rbad_hook.stdout)["hookSpecificOutput"]["permissionDecision"] == "deny",
        (rbad_hook.returncode, rbad_hook.stdout),
    )
    rmal = run_cli(["protect", "--hook", "cursor"], input_text="{broken")
    check(
        "malformed hook input fails closed",
        rmal.returncode == 0 and json.loads(rmal.stdout).get("permission") == "deny",
        rmal.stdout,
    )
    rstatus = run_cli(["status", "--json"], env=env)
    try:
        status_doc = json.loads(rstatus.stdout)
    except ValueError:
        status_doc = {}
    check(
        "status JSON includes the protection coverage section",
        rstatus.returncode == 0 and isinstance(status_doc.get("protection"), dict),
        (rstatus.returncode, rstatus.stdout, rstatus.stderr),
    )

    # Export templates still work and include the OpenClaw manifest metadata.
    out = td / "export"
    rex = run_cli(["protect", "--out", str(out)], env=env)
    exported_manifest = json.loads((out / "openclaw.plugin.json").read_text())
    check(
        "template export includes all clients and OpenClaw hook activation",
        rex.returncode == 0
        and (out / "claude.json").is_file()
        and (out / "codex.json").is_file()
        and (out / "cursor.json").is_file()
        and (out / "gemini.json").is_file()
        and (out / "omp.js").is_file()
        and (out / "opencode.js").is_file()
        and (out / "pi.js").is_file()
        and (out / "package.json").is_file()
        and exported_manifest.get("activation", {}).get("onCapabilities") == ["hook"],
        rex.stderr,
    )

    # Cursor rollback restores pristine bytes/absence, preserves user edits, and survives
    # repeated installs including legacy manifests and empty unrelated hook arrays.
    cursor_cases = (
        None,
        b"{}",
        b'{"version": 1}\n',
        b'{ "hooks" : {} }',
        b'{"hooks":{"beforeShellExecution":[]}}',
        b'{"hooks":{"beforeShellExecution":[{"command":"echo mine"}]}}',
        b'{"version":1,"hooks":{"beforeShellExecution":[{"command":"echo mine"}]}}',
    )
    cursor_failures = []
    for case_index, original in enumerate(cursor_cases):
        for count in (1, 2):
            for edited in (False, True):
                root = td / f"cursor-matrix-{case_index}-{count}-{int(edited)}"
                cfg = root / ".cursor" / "hooks.json"
                cfg.parent.mkdir(parents=True)
                if original is not None:
                    cfg.write_bytes(original)
                for _ in range(count):
                    run_cli(
                        ["protect", "--install", "--profile", str(root), "--client", "cursor"],
                        env=env,
                    )
                    if edited:
                        doc = json.loads(cfg.read_text())
                        doc["mine"] = 123
                        doc["hooks"]["beforeShellExecution"].append({"command": "echo added"})
                        cfg.write_text(json.dumps(doc))
                rolled = run_cli(
                    ["protect", "--rollback", "--profile", str(root), "--client", "cursor"],
                    env=env,
                )
                got = cfg.read_bytes() if cfg.exists() else None
                if edited:
                    text = got.decode() if got else ""
                    ok = (
                        rolled.returncode == 0
                        and '"mine": 123' in text
                        and "echo added" in text
                        and "protect --hook" not in text
                        and (not original or b"echo mine" not in original or "echo mine" in text)
                    )
                else:
                    ok = rolled.returncode == 0 and got == original
                if not ok:
                    cursor_failures.append((case_index, count, edited, rolled.returncode, got))
    check(
        "cursor rollback matrix restores or preserves every pristine/edited case",
        not cursor_failures,
        cursor_failures[:4],
    )

    empty_edit = td / "cursor-empty-edit"
    empty_cfg = empty_edit / ".cursor" / "hooks.json"
    empty_cfg.parent.mkdir(parents=True)
    for _ in range(2):
        run_cli(
            ["protect", "--install", "--profile", str(empty_edit), "--client", "cursor"], env=env
        )
        doc = json.loads(empty_cfg.read_text())
        doc.setdefault("hooks", {})["afterFileEdit"] = []
        empty_cfg.write_text(json.dumps(doc))
    rolled_empty = run_cli(
        ["protect", "--rollback", "--profile", str(empty_edit), "--client", "cursor"], env=env
    )
    empty_doc = json.loads(empty_cfg.read_text()) if empty_cfg.exists() else None
    check(
        "cursor rollback preserves user empty unrelated hook arrays across reinstall",
        rolled_empty.returncode == 0
        and empty_doc is not None
        and empty_doc.get("hooks", {}).get("afterFileEdit") == []
        and "protect --hook" not in empty_cfg.read_text(),
        (rolled_empty.returncode, empty_doc),
    )

    # Upgrade path: a legacy manifest lacks added_version/installed_sha256.
    legacy = td / "cursor-legacy"
    legacy_cfg = legacy / ".cursor" / "hooks.json"
    legacy_cfg.parent.mkdir(parents=True)
    run_cli(["protect", "--install", "--profile", str(legacy), "--client", "cursor"], env=env)
    manifest_path = legacy / ".repobeagle-protect" / "manifest.json"
    manifest = json.loads(manifest_path.read_text())
    entry = manifest["clients"]["cursor"]
    entry.pop("added_version", None)
    entry.pop("installed_sha256", None)
    entry["backup"] = None
    manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
    run_cli(["protect", "--install", "--profile", str(legacy), "--client", "cursor"], env=env)
    rolled_legacy = run_cli(
        ["protect", "--rollback", "--profile", str(legacy), "--client", "cursor"], env=env
    )
    check(
        "legacy manifest repeated install then rollback removes pristine version-only skeleton",
        rolled_legacy.returncode == 0 and not legacy_cfg.exists(),
        (rolled_legacy.returncode, legacy_cfg.read_text() if legacy_cfg.exists() else None),
    )

    legacy_existing = td / "cursor-legacy-existing"
    legacy_existing_cfg = legacy_existing / ".cursor" / "hooks.json"
    legacy_existing_cfg.parent.mkdir(parents=True)
    legacy_original = b'{"hooks":{"beforeShellExecution":[{"command":"echo mine"}]}}'
    legacy_existing_cfg.write_bytes(legacy_original)
    run_cli(
        ["protect", "--install", "--profile", str(legacy_existing), "--client", "cursor"], env=env
    )
    legacy_manifest_path = legacy_existing / ".repobeagle-protect" / "manifest.json"
    legacy_manifest = json.loads(legacy_manifest_path.read_text())
    legacy_entry = legacy_manifest["clients"]["cursor"]
    legacy_entry.pop("added_version", None)
    legacy_entry.pop("installed_sha256", None)
    legacy_manifest_path.write_text(json.dumps(legacy_manifest), encoding="utf-8")
    run_cli(
        ["protect", "--install", "--profile", str(legacy_existing), "--client", "cursor"], env=env
    )
    rolled_existing = run_cli(
        ["protect", "--rollback", "--profile", str(legacy_existing), "--client", "cursor"], env=env
    )
    check(
        "legacy manifest existing no-version hooks restore original bytes after reinstall",
        rolled_existing.returncode == 0 and legacy_existing_cfg.read_bytes() == legacy_original,
        (
            rolled_existing.returncode,
            legacy_existing_cfg.read_bytes() if legacy_existing_cfg.exists() else None,
        ),
    )

sys.exit(fail)

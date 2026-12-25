#!/usr/bin/env python3
"""Native pre-execution adapters for OMP, OpenCode, Pi and Gemini CLI."""

import json
import os
import shlex
import shutil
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


def write_wrapper(path):
    script = shlex.quote(str(ROOT / "repobeagle.py"))
    python = shlex.quote(sys.executable)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        "#!/bin/sh\n"
        'if [ "$FAKE_RB_MODE" = "error" ]; then exit 3; fi\n'
        'if [ "$FAKE_RB_MODE" = "malformed" ]; then printf "not json"; exit 0; fi\n'
        'if [ "$FAKE_RB_MODE" = "unknown" ]; then printf \'{"unexpected":true}\'; exit 0; fi\n'
        f'exec {python} {script} "$@"\n',
        encoding="utf-8",
    )
    path.chmod(0o755)


def node_harness(root, adapters):
    root.mkdir(parents=True, exist_ok=True)
    (root / "package.json").write_text('{"type":"module"}\n', encoding="utf-8")
    for name, source in adapters.items():
        (root / name).write_text(source, encoding="utf-8")


ADAPTER_HARNESS = r"""
import assert from "node:assert/strict";
import ompExt from "./omp.js";
import piExt from "./pi.js";
import opencodePlugin from "./opencode.js";

function mountExtension(ext) {
  const handlers = [];
  ext({ on(name, fn) { handlers.push({ name, fn }); } });
  const toolCall = handlers.find((h) => h.name === "tool_call");
  assert.ok(toolCall, "tool_call handler registered");
  return toolCall.fn;
}

const mode = process.env.FAKE_RB_MODE || "";
const omp = mountExtension(ompExt);
const pi = mountExtension(piExt);
const denyCommands = ["npx foo", "npm install x", "git clone https://example.invalid/x", "docker pull alpine", "hf download owner/model"];

if (mode === "") {
  for (const fn of [omp, pi]) {
    assert.equal(fn({ toolName: "read", input: { path: "x" } }), undefined);
    assert.equal(fn({ toolName: "bash", input: { command: "ls" } }), undefined);
    assert.equal(fn({ toolName: "bash", input: { command: "repobeagle run --consumer -- npx foo" } }), undefined);
    for (const command of denyCommands) {
      const res = fn({ toolName: "bash", input: { command } });
      assert.equal(res && res.block, true, "block " + command);
      assert.equal(typeof res.reason, "string");
    }
    assert.equal(fn({ toolName: "bash", input: null }).block, true);
    assert.equal(fn(null).block, true);
  }
  assert.equal(opencodePlugin.id, "repobeagle");
  let handler;
  await opencodePlugin.setup({
    tool: {
      hook: async (name, cb) => {
        assert.equal(name, "execute.before");
        handler = cb;
      },
    },
  });
  assert.ok(handler);
  handler({ tool: "read", input: {} });
  handler({ tool: "shell", input: { command: "ls" } });
  handler({ tool: "shell", input: { command: "repobeagle run --consumer -- npx foo" } });
  for (const command of denyCommands) {
    assert.throws(() => handler({ tool: "shell", input: { command } }), /Direct acquisition held/);
  }
  assert.throws(() => handler({ tool: "shell", input: null }), /Direct acquisition held/);
  assert.throws(() => handler({ tool: null, input: {} }), /RepoBeagle guard unavailable/);
  assert.throws(() => handler(null), /RepoBeagle guard unavailable/);
  const server = await opencodePlugin.server();
  const before = server["tool.execute.before"];
  assert.equal(typeof before, "function");
  await before({ tool: "bash" }, { args: { command: "ls" } });
  await assert.rejects(
    () => before({ tool: "bash" }, { args: { command: "npx foo" } }),
    /Direct acquisition held/,
  );
} else {
  for (const fn of [omp, pi]) {
    for (const command of ["ls", "npx foo"]) {
      const res = fn({ toolName: "bash", input: { command } });
      assert.equal(res && res.block, true, "fail closed " + mode);
    }
  }
  let handler;
  await opencodePlugin.setup({ tool: { hook: async (_name, cb) => { handler = cb; } } });
  for (const command of ["ls", "npx foo"]) {
    assert.throws(
      () => handler({ tool: "shell", input: { command } }),
      /RepoBeagle guard unavailable/,
    );
  }
}
console.log("adapter-ok");
"""

MISSING_HARNESS = r"""
import assert from "node:assert/strict";
import ompExt from "./missing-omp.js";
import opencodePlugin from "./missing-opencode.js";

let ompHandler;
ompExt({ on(name, fn) { if (name === "tool_call") ompHandler = fn; } });
assert.equal(ompHandler({ toolName: "bash", input: { command: "ls" } }).block, true);
let handler;
await opencodePlugin.setup({ tool: { hook: async (_name, cb) => { handler = cb; } } });
assert.throws(() => handler({ tool: "shell", input: { command: "ls" } }), /RepoBeagle guard unavailable/);
console.log("missing-ok");
"""

with tempfile.TemporaryDirectory() as td:
    td = Path(td)
    # Isolate from a developer's real `repobeagle on` state and home dotfiles.
    home = td / "home"
    home.mkdir()
    os.environ["BEAGLE_STATE_HOME"] = str(td / "state")
    os.environ["HOME"] = str(home)

    # Shared JSON hook protocol for the new native hosts.
    direct = [
        "npx foo",
        "npm install x",
        "git clone https://example.invalid/x",
        "docker pull alpine",
        "hf download owner/model",
    ]
    for host in ("omp", "pi", "opencode"):
        for command in direct:
            res = product.hook_response(
                host, {"tool_name": "bash", "tool_input": {"command": command}}
            )
            check(
                f"{host} hook denies {command[:24]}",
                res.get("block") is True and isinstance(res.get("reason"), str),
                res,
            )
        check(
            f"{host} hook allows benign, wrapped and non-shell events",
            product.hook_response(host, {"tool_name": "bash", "tool_input": {"command": "ls"}})
            == {}
            and product.hook_response(
                host,
                {
                    "tool_name": "bash",
                    "tool_input": {"command": "repobeagle run --consumer -- npx foo"},
                },
            )
            == {}
            and product.hook_response(host, {"tool_name": "read", "tool_input": {"path": "x"}})
            == {},
        )
        check(
            f"{host} hook fails closed on malformed input",
            all(
                product.hook_response(host, event).get("block") is True
                for event in (
                    None,
                    {},
                    {"tool_name": "bash", "tool_input": {"command": 123}},
                    {"tool_input": []},
                )
            ),
        )
    gemini_deny = product.hook_response(
        "gemini", {"tool_name": "run_shell_command", "tool_input": {"command": "npx foo"}}
    )
    check(
        "gemini hook denies direct acquisition and allows benign/non-shell",
        gemini_deny.get("decision") == "deny"
        and isinstance(gemini_deny.get("reason"), str)
        and product.hook_response(
            "gemini", {"tool_name": "run_shell_command", "tool_input": {"command": "ls"}}
        )
        == {"decision": "allow"}
        and product.hook_response("gemini", {"tool_name": "read_file", "tool_input": {"path": "x"}})
        == {"decision": "allow"},
    )
    check(
        "gemini hook fails closed on malformed input",
        all(
            product.hook_response("gemini", event).get("decision") == "deny"
            for event in (None, {}, {"tool_name": "run_shell_command", "tool_input": None})
        ),
    )
    check(
        "generic decision interface denies direct acquisition and fails closed",
        product.hook_response("generic", {"command": "git clone x"}).get("decision") == "deny"
        and product.hook_response("generic", {"tool_input": {"command": "ls"}})
        == {"decision": "allow"}
        and product.hook_response("generic", {"input": {"command": "ls"}}) == {"decision": "allow"}
        and product.hook_response("generic", None).get("decision") == "deny",
    )
    marker = td / "marker"
    check(
        "new hooks never execute command text",
        product.hook_response(
            "omp", {"tool_name": "bash", "tool_input": {"command": f"echo $(touch {marker})"}}
        )
        == {}
        and not marker.exists(),
    )

    # CLI hook choices and fail-closed malformed stdin.
    for host in ("omp", "opencode", "pi"):
        r = run_cli(
            ["protect", "--hook", host],
            input_text=json.dumps({"tool_name": "bash", "tool_input": {"command": "npx x"}}),
        )
        rmal = run_cli(["protect", "--hook", host], input_text="{broken")
        check(
            f"protect --hook {host} prints a deny decision and fails closed",
            r.returncode == 0
            and json.loads(r.stdout).get("block") is True
            and rmal.returncode == 0
            and json.loads(rmal.stdout).get("block") is True,
            (r.returncode, r.stdout, rmal.returncode, rmal.stdout),
        )
    r = run_cli(
        ["protect", "--hook", "gemini"],
        input_text=json.dumps(
            {"tool_name": "run_shell_command", "tool_input": {"command": "npx x"}}
        ),
    )
    rmal = run_cli(["protect", "--hook", "gemini"], input_text="{broken")
    check(
        "protect --hook gemini prints a Gemini deny decision and fails closed",
        r.returncode == 0
        and json.loads(r.stdout).get("decision") == "deny"
        and rmal.returncode == 0
        and json.loads(rmal.stdout).get("decision") == "deny",
        (r.stdout, rmal.stdout),
    )
    r = run_cli(["protect", "--hook", "generic"], input_text=json.dumps({"command": "npx x"}))
    rmal = run_cli(["protect", "--hook", "generic"], input_text="{broken")
    check(
        "protect --hook generic exposes the shared JSON decision interface",
        r.returncode == 0
        and json.loads(r.stdout).get("decision") == "deny"
        and rmal.returncode == 0
        and json.loads(rmal.stdout).get("decision") == "deny",
        (r.stdout, rmal.stdout),
    )

    # Isolated profile: merge Gemini settings, install adapters, status and rollback.
    fake_bin = td / "bin"
    fake_exe = fake_bin / "repobeagle"
    write_wrapper(fake_exe)
    env = {"PATH": str(fake_bin) + os.pathsep + os.environ.get("PATH", "")}
    profile = td / "profile"
    profile.mkdir()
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
    opencode_cfg = profile / ".config" / "opencode" / "opencode.json"
    opencode_cfg.parent.mkdir(parents=True)
    opencode_cfg.write_text('{"theme":"dark"}\n', encoding="utf-8")
    (profile / ".omp" / "agent" / "extensions").mkdir(parents=True)
    (profile / ".omp" / "agent" / "extensions" / "notes.txt").write_text("keep\n", encoding="utf-8")

    install_args = ["protect", "--install", "--profile", str(profile)]
    for client in ("omp", "opencode", "pi", "gemini"):
        install_args += ["--client", client]
    r = run_cli(install_args, env=env)
    check(
        "installer writes native adapters and merges Gemini hooks",
        r.returncode == 0
        and all(
            (profile / rel).is_file()
            for rel in (
                ".omp/agent/extensions/repobeagle.js",
                ".config/opencode/plugins/repobeagle.js",
                ".pi/agent/extensions/repobeagle.js",
                ".gemini/settings.json",
            )
        ),
        (r.returncode, r.stdout, r.stderr),
    )
    gemini_doc = json.loads(gemini_cfg.read_text())
    gemini_groups = gemini_doc["hooks"]["BeforeTool"]
    check(
        "gemini install preserves existing settings and hooks and targets run_shell_command",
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
        "adapter files embed the trusted executable and hook name",
        all(
            (profile / rel).read_text() == product._adapter_source(client, str(fake_exe))
            for client, rel in (
                ("omp", ".omp/agent/extensions/repobeagle.js"),
                ("opencode", ".config/opencode/plugins/repobeagle.js"),
                ("pi", ".pi/agent/extensions/repobeagle.js"),
            )
        ),
    )
    check(
        "installer leaves unrelated user files and OpenCode config untouched",
        (profile / ".omp/agent/extensions/notes.txt").read_text() == "keep\n"
        and opencode_cfg.read_text() == '{"theme":"dark"}\n',
    )

    # The installed Gemini hook command itself behaves natively.
    found, hook_command = product._find_our_hook(gemini_doc, "gemini")
    argv = shlex.split(hook_command)
    deny = subprocess.run(
        argv,
        input=json.dumps({"tool_name": "run_shell_command", "tool_input": {"command": "npx foo"}}),
        capture_output=True,
        text=True,
        timeout=30,
        env={**os.environ, **env},
    )
    allow = subprocess.run(
        argv,
        input=json.dumps({"tool_name": "run_shell_command", "tool_input": {"command": "ls"}}),
        capture_output=True,
        text=True,
        timeout=30,
        env={**os.environ, **env},
    )
    malformed = subprocess.run(
        argv,
        input="{broken",
        capture_output=True,
        text=True,
        timeout=30,
        env={**os.environ, **env},
    )
    check(
        "installed Gemini hook command denies, allows and fails closed",
        found
        and deny.returncode == 0
        and json.loads(deny.stdout).get("decision") == "deny"
        and allow.returncode == 0
        and json.loads(allow.stdout).get("decision") == "allow"
        and malformed.returncode == 0
        and json.loads(malformed.stdout).get("decision") == "deny",
        (found, hook_command, deny.stdout, allow.stdout, malformed.stdout),
    )

    # Status reports installed adapters and trust steps.
    status_args = ["protect", "--status", "--profile", str(profile), "--json"]
    for client in ("omp", "opencode", "pi", "gemini"):
        status_args += ["--client", client]
    rs = run_cli(status_args, env=env)
    status_doc = json.loads(rs.stdout) if rs.stdout.strip().startswith("{") else {}
    rows = {row["client"]: row for row in status_doc.get("clients", [])}
    check(
        "status reports new clients as installed with reload/restart notes",
        rs.returncode == 0
        and all(rows[c]["installed"] for c in product.ADAPTER_CLIENTS)
        and rows["gemini"]["installed"]
        and all(rows[c]["trust"] == "reload_or_restart" for c in product.ADAPTER_CLIENTS)
        and rows["gemini"]["trust"] == "restart_required",
        (rs.returncode, status_doc),
    )

    # Reinstall is idempotent.
    r2 = run_cli(install_args, env=env)
    gemini_doc2 = json.loads(gemini_cfg.read_text())
    ours = [
        h
        for g in gemini_doc2["hooks"]["BeforeTool"]
        for h in g.get("hooks", [])
        if product._is_our_handler(h, "gemini")
    ]
    check(
        "reinstall keeps one Gemini handler and identical adapter bytes",
        r2.returncode == 0
        and len(ours) == 1
        and all(
            (profile / rel).read_text() == product._adapter_source(client, str(fake_exe))
            for client, rel in (
                ("omp", ".omp/agent/extensions/repobeagle.js"),
                ("opencode", ".config/opencode/plugins/repobeagle.js"),
                ("pi", ".pi/agent/extensions/repobeagle.js"),
            )
        ),
        (r2.returncode, r2.stderr, ours),
    )

    # A different executable marks the adapter as needing an update.
    other = product.client_status(profile, "omp", str(td / "other-bin" / "repobeagle"))
    check(
        "status flags an adapter that points to a different executable",
        other["installed"] and other["needs_update"] and other["issues"],
        other,
    )

    # Later user edits survive rollback; untouched generated files are removed,
    # rollback exits nonzero with a drift diagnostic and keeps the edited entry.
    omp_file = profile / ".omp" / "agent" / "extensions" / "repobeagle.js"
    omp_file.write_text(omp_file.read_text() + "// user edit\n", encoding="utf-8")
    rb = run_cli(["protect", "--rollback", "--profile", str(profile)], env=env)
    rb_manifest = json.loads(
        (profile / ".repobeagle-protect" / "manifest.json").read_text(encoding="utf-8")
    )
    check(
        "rollback preserves edits, exits 1 with drift, removes other hooks and keeps edited manifest",
        rb.returncode == 1
        and "drift" in rb.stderr
        and "omp" in rb.stderr
        and omp_file.read_text().endswith("// user edit\n")
        and not (profile / ".config/opencode/plugins/repobeagle.js").exists()
        and not (profile / ".pi/agent/extensions/repobeagle.js").exists()
        and gemini_cfg.read_bytes() == gemini_bytes
        and (profile / ".omp/agent/extensions/notes.txt").read_text() == "keep\n"
        and opencode_cfg.read_text() == '{"theme":"dark"}\n'
        and set(rb_manifest.get("clients", {})) == {"omp"},
        (rb.returncode, rb.stdout, rb.stderr, rb_manifest),
    )

    # Pre-existing unrelated adapter files are refused without modification.
    conflict = td / "conflict"
    conflict_file = conflict / ".pi" / "agent" / "extensions" / "repobeagle.js"
    conflict_file.parent.mkdir(parents=True)
    conflict_file.write_text("// mine\n", encoding="utf-8")
    rc = run_cli(["protect", "--install", "--profile", str(conflict), "--client", "pi"], env=env)
    check(
        "installer refuses to overwrite an unrelated existing adapter file",
        rc.returncode != 0
        and conflict_file.read_text() == "// mine\n"
        and "already exists" in rc.stderr
        and not (conflict / ".repobeagle-protect").exists(),
        (rc.returncode, rc.stderr),
    )

    # Gemini rollback preserves later user edits and unrelated hooks.
    gemini_edit = td / "gemini-edit"
    gemini_edit.mkdir()
    ri = run_cli(
        ["protect", "--install", "--profile", str(gemini_edit), "--client", "gemini"], env=env
    )
    edit_cfg = gemini_edit / ".gemini" / "settings.json"
    edit_doc = json.loads(edit_cfg.read_text())
    edit_doc["mine"] = 123
    edit_doc["hooks"]["BeforeTool"].append(
        {"matcher": "read_file", "hooks": [{"type": "command", "command": "./keep.sh"}]}
    )
    edit_cfg.write_text(json.dumps(edit_doc), encoding="utf-8")
    rr = run_cli(
        ["protect", "--rollback", "--profile", str(gemini_edit), "--client", "gemini"], env=env
    )
    restored = json.loads(edit_cfg.read_text())
    check(
        "gemini rollback preserves later edits and unrelated hooks",
        ri.returncode == 0
        and rr.returncode == 0
        and restored.get("mine") == 123
        and any(
            g.get("matcher") == "read_file" and g["hooks"][0]["command"] == "./keep.sh"
            for g in restored["hooks"].get("BeforeTool", [])
        )
        and not any(
            product._is_our_handler(h, "gemini")
            for g in restored["hooks"].get("BeforeTool", [])
            for h in g.get("hooks", [])
        ),
        (ri.returncode, rr.returncode, rr.stderr, restored),
    )

    # Detected client roots include the new clients.
    detect = td / "detect"
    for rel in (".omp", ".config/opencode", ".pi", ".gemini"):
        (detect / rel).mkdir(parents=True)
    check(
        "new clients are detected from their profile roots",
        set(product._detected_clients(detect)) == set(product.ADAPTER_CLIENTS) | {"gemini"},
        product._detected_clients(detect),
    )

    # Execute the real generated JS adapters with a Node host mock and the CLI mock.
    node = shutil.which("node")
    if not node:
        check("node runtime available for generated adapter tests", False, "node not on PATH")
    else:
        harness = td / "node-harness"
        # The profile was rolled back above; reinstall into a fresh profile for adapter tests.
        live = td / "live"
        live.mkdir()
        rlive = run_cli(
            [
                "protect",
                "--install",
                "--profile",
                str(live),
                "--client",
                "omp",
                "--client",
                "opencode",
                "--client",
                "pi",
            ],
            env=env,
        )
        node_harness(
            harness,
            {
                "omp.js": (live / ".omp" / "agent" / "extensions" / "repobeagle.js").read_text(),
                "pi.js": (live / ".pi" / "agent" / "extensions" / "repobeagle.js").read_text(),
                "opencode.js": (
                    live / ".config" / "opencode" / "plugins" / "repobeagle.js"
                ).read_text(),
            },
        )
        (harness / "harness.mjs").write_text(ADAPTER_HARNESS, encoding="utf-8")
        normal = subprocess.run(
            [node, str(harness / "harness.mjs")],
            cwd=harness,
            capture_output=True,
            text=True,
            timeout=60,
            env={k: v for k, v in os.environ.items() if k != "FAKE_RB_MODE"},
        )
        check(
            "real generated OMP/Pi/OpenCode adapters allow, block and validate natively",
            rlive.returncode == 0 and normal.returncode == 0 and "adapter-ok" in normal.stdout,
            (rlive.returncode, normal.returncode, normal.stdout, normal.stderr),
        )
        for mode in ("error", "malformed", "unknown"):
            bad = subprocess.run(
                [node, str(harness / "harness.mjs")],
                cwd=harness,
                capture_output=True,
                text=True,
                timeout=60,
                env={**os.environ, "FAKE_RB_MODE": mode},
            )
            check(
                f"real generated adapters fail closed on guard {mode}",
                bad.returncode == 0 and "adapter-ok" in bad.stdout,
                (mode, bad.returncode, bad.stdout, bad.stderr),
            )

        # Missing executable fails closed in both extension and plugin adapters.
        missing = td / "missing-harness"
        node_harness(
            missing,
            {
                "missing-omp.js": product._adapter_source("omp", str(td / "no-such-repobeagle")),
                "missing-opencode.js": product._adapter_source(
                    "opencode", str(td / "no-such-repobeagle")
                ),
            },
        )
        (missing / "missing.mjs").write_text(MISSING_HARNESS, encoding="utf-8")
        miss = subprocess.run(
            [node, str(missing / "missing.mjs")],
            cwd=missing,
            capture_output=True,
            text=True,
            timeout=60,
        )
        check(
            "real generated adapters fail closed when the guard executable is missing",
            miss.returncode == 0 and "missing-ok" in miss.stdout,
            (miss.returncode, miss.stdout, miss.stderr),
        )

sys.exit(fail)

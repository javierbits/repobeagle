# Protecting a development environment

## Default-on gate (`repobeagle on`)

`repobeagle on` installs executable shims ahead of the real tools on `PATH`, shell
startup blocks and native hooks for detected agent clients. It is a **guardrail,
not a sandbox**: shims intercept commands that resolve through the shimmed `PATH`
entries, statically assess recognized fetches, and then exec the real tool. They do
not isolate processes, filesystems or networks, and they do not stop dynamic
commands, absolute paths or direct downloads. A clean run is evidence, not proof.

```bash
repobeagle on --dry-run
repobeagle on
repobeagle on --no-shell --no-hooks --client claude --strict --json
repobeagle status
repobeagle status --json
repobeagle off --json
```

- `on` is idempotent. Exit 0 means everything requested was installed, 1 means
  partial (for example a refused symlinked rc file or hook that needs review) and
  2 means usage error. `--dry-run` prints the plan without writing.
- `--no-shell` skips rc edits; `--no-hooks` skips agent client hooks; `--client C`
  (repeatable) restricts hooks to those clients; `--strict` records strict mode in
  the manifest; `--json` prints machine-readable output.
- `status` keeps its existing inventory meaning and exit codes, and adds a
  protection section and a JSON `protection` key (schema
  `repobeagle-protection`, version 1). The coverage report prints even when the
  inventory database fails.
- `off` removes our shell blocks and shims, then rolls back hooks. A drifted shell
  block is preserved and reported with exit 1.
- `protect` remains the low-level explicit-profile interface; `on` does not replace
  it.

Shims are created only for tools present on `PATH` at `on` time: `git`, `npm`,
`pnpm`, `yarn`, `npx`, `bunx`, `pip`, `pip3`, `pipx`, `uvx`, `cargo`, `hf`,
`huggingface-cli`, `modelscope`, `openface`, `skills` and `add-skill`. State lives
under `<state>/shims/` (`bin/`, `env.sh`, `manifest.json`, `log.ndjson`, `pending/`);
directories are `0700` and files `0600`. `main()` strips the shim directory from its
own `PATH` to avoid recursion. The shim exports
`BEAGLE_SHIM_SEEN="<real>#<cwd-hash>:<argv-hash>;"` before every `exec`; a wrapper
that re-enters the same tool with the same arguments in the same working directory
(same process or a child) is skipped in favour of the next real binary on `PATH`.
Nested calls with different arguments or directory are still assessed; a per-real+cwd
cap of 32 re-entries stops wrappers that rewrite arguments. Non-trigger commands
check the key in the shell before `exec`.

### Shell edits and markers

`on` appends one marker block to the current shell's configuration (`$SHELL`;
bash when unset or unknown; run it once under each shell you use):

| Shell | Files |
| --- | --- |
| bash | `~/.bashrc`, plus `~/.bash_profile` if present, else `~/.profile` |
| zsh | `~/.zshrc` and `~/.zprofile` |
| fish | `~/.config/fish/conf.d/repobeagle.fish` |

The block is delimited by `# >>> repobeagle shims >>>` and
`# <<< repobeagle shims <<<` and sources `env.sh` only when readable. Symlinked
dotfiles are refused and reported. When `CI` is set, no rc files are edited; use
`--no-shell` and add the printed shim directory to `PATH` explicitly. `off` removes
only our block (preserving later user edits) and tells open shells to run `hash -r`.
A block whose contents drifted from what was recorded is preserved, not removed,
and `off` exits 1.

### Agent hook deferral

While the manifest is active, existing client hooks defer to the shim gate instead
of denying every recognized fetch:

- Bare shimmed commands are **allowed** through the hook only when the shim
  directory is on `PATH` and precedes every real copy of that tool; paths inside
  the shim directory are also allowed so the shim can classify and assess them.
- Absolute paths to real tools, `PATH=` resets or `export`/`unset PATH`, `env -i`,
  `env -vi`, `exec -c`, `command -p`, shell wrappers (`bash -c`, `xargs`) and
  unknown `env`/`exec` options are **denied as evasion**, and the response names
  the exact shim path to run instead. Without the shim directory first on `PATH`,
  bare commands are denied again rather than allowed unprotected.
- Recognized but unshimmed fetches such as `docker pull` are **passed** through and
  listed as uncovered, because there is no shim evidence behind a blanket denial.

Without `on`, hook behavior and denials are unchanged. The JS adapters do not need
to change; deferral reads local state.

### Binding table

The shim always states what was actually bound. Transitive dependencies are never
bound.

| Tool | Assessed | Binding claimed |
| --- | --- | --- |
| `git clone` | Resolve the exact branch or tag (peeled commit) to an immutable SHA, then scan the URL at that SHA with action `open` | Post-clone `HEAD` must equal the scanned SHA. A mismatch exits 2 and says not to use the checkout; the checkout is not deleted. Submodules are not covered |
| `npx`, `bunx`, `pnpm dlx`, `yarn dlx`, `uvx`, `pipx run`, `cargo install` | `get` resolves the artifact, then the bytes are scanned with the matching action (`execute` for runners, `install` for cargo) | Root version pinned when `get` resolves it |
| `npm`/`pnpm`/`yarn` install/link, `pip install`, `pipx install PKG` | Same resolution and scan | Preflight only. Arguments that affect saved manifests are not rewritten |
| `hf download`, `modelscope download`, `openface pull` | Scan the resolved revision with action `download` | Re-resolve after download and report movement (exit 0 on movement, exit 3 if unavailable) |
| `skills add` | Scan the skill source with `--skill-selector` | Preflight only |

Bare or lockfile installs (`-r`, lockfiles), unknown options, local paths, git/URL
sources and custom registry configuration (`--registry`, `.npmrc`, `.yarnrc*`,
`bunfig.toml`, `uv.toml`, `.cargo/config*`, `NPM_CONFIG_REGISTRY`,
`BUN_CONFIG_REGISTRY`, `PIP_INDEX_URL`, `UV_INDEX_URL`, `CARGO_REGISTRIES_*`, pip
config files) are passed through with an explicit "not assessed" notice, so those
names are not sent to public registries. The same applies when a proxy is configured
together with weakened TLS (`strict-ssl=false`, `ca`, `cafile`, or the pnpm/yarn
equivalents such as `strictSsl`, `enableStrictSsl` and `httpsCaFilePath`; settings
may be split across files and environment variables).

### Failure model and escape hatches

| Outcome | Run-now (`npx`, `uvx`, `cargo`, `skills`) or install hooks | Other installs, clones, models |
| --- | --- | --- |
| ALLOW | Silent | Silent |
| REVIEW | TTY: ask; non-TTY: hold, exit 1 | Notice, log, proceed |
| INSUFFICIENT with `REVIEW_REQUIRED` | As REVIEW, hold exit 3 | As REVIEW (notice, proceed unless strict) |
| INSUFFICIENT | "NOT VERIFIED", log, proceed | Same |
| BLOCK | Hold, exit 2 | Hold, exit 2 |
| Engine error or timeout | Warn, proceed | Warn, proceed |

- Default is fail-open: an engine error, timeout (60 s overall), missing RepoBeagle
  or garbled token prints a warning and execs the real tool. With `--strict` (or
  `BEAGLE_SHIM_STRICT=1`), `INSUFFICIENT` holds with exit 3 and engine errors hold
  with exit 4. `BLOCK` always holds with exit 2.
- Holds print `repobeagle: HELD <outcome>` with the reason, next step and binding on
  stderr, because child exit codes can collide. The shim exits with the hold code
  without running the real tool.
- `BEAGLE_APPROVE=<subject digest>` releases `REVIEW` and
  `INSUFFICIENT` with `REVIEW_REQUIRED` for that exact artifact digest only. The
  approval is logged locally and never releases `BLOCK` or a strict hold. There is
  no environment override for `BLOCK`: use the trusted policy file, `repobeagle
  off`, or invoke the real binary by absolute path (which the hook will flag as
  evasion in agent sessions).
- Only non-ALLOW decisions are logged, locally, to `<state>/shims/log.ndjson`
  (tool, redacted subject, digest, outcome, binding, reason codes and token kind or
  hold code; capped, `0600`, never sent). The full argv is never logged. Full request
  logging is not part of v1.

### Uncovered

Always listed as uncovered by `status`:

- absolute paths to real tools
- reset or replaced `PATH`
- activated virtualenv `pip`, `python -m pip`, and `pip download`/`pip wheel`
- later `PATH` prepends (nvm/pyenv switching)
- shell functions and aliases
- GUI-launched apps
- `uv`, `bun` and `docker` (deliberately unshimmed in v1)
- direct downloads (`curl`, `wget`, browser)

Also outside coverage: transitive dependencies, install-time downloads, submodules,
custom registries, and hosts where the hook crashes, times out or is not invoked.

### Manual removal and platform scope

Prefer `repobeagle off --json`. If `off` is unavailable, delete the marker block
from each shell file, remove `<state>/shims/`, and roll back any installed hooks
with `repobeagle protect --rollback --profile DIR` (or remove the merged handler
manually). Run `hash -r` in open shells. Do not delete files you did not add.

Linux and macOS are supported. Windows is out of scope.

### Exported `shell.sh` wrappers versus `on`

`repobeagle protect --out` still exports a `shell.sh` template whose wrappers route
`npx`, `bunx` and `uvx` through `repobeagle run --consumer`. Those wrappers require
the sealed consumer path and refuse ordinary runs when it is not bound. The
`repobeagle on` gate supersedes that approach for shimmed tools: its shims
classify, assess and then exec the real tool, with preflight notices instead of
unconditional refusal. Remove or do not source exported `shell.sh` wrappers before
enabling `on`, otherwise both intercept the same commands.

## Start with a decision

Run `repobeagle scan PATH --consumer --action install --json report.json`. Read
`decision.outcome`, `missing_checks`, `decisive_evidence_ids` and `next_step`.
The other action decisions describe different operations. Download means acquisition
into private quarantine. Opening, installing, loading and executing each require their
own checks. A color or a cached historical report grants no permission.

The console shows up to six graph paths. Each edge carries its source position and
evidence type. An inferred read and a network call do not establish that data was
sent. Inspect `meta.capabilities.graph` for the full graph, gaps and unresolved edges.
Use `--all` for repeated rows. JSON retains the original findings.

## Client setup

Run `repobeagle protect` to see which executables are on PATH. Check the selected
RepoBeagle installation with `repobeagle protect --help` before exporting.
Run `repobeagle protect --out beagle-config` in a trusted directory. It requires a
new destination, uses the installed executable's absolute path and leaves clients
unchanged. Review and merge only the relevant entries. Keep a backup of each
configuration. Never source integration files from an untrusted repository.

| Template | How to use it | Scope |
| --- | --- | --- |
| claude.json | Merge the Bash PreToolUse handler into Claude Code settings | Deny recognized direct requests |
| codex.json | Merge the Bash PreToolUse handler into Codex hooks.json and review it in the host | Deny recognized direct requests |
| cursor.json | Merge beforeShellExecution into the client's hooks.json | Return a shell permission decision |
| index.mjs and openclaw.plugin.json | Install together as a local OpenClaw plugin in a dedicated directory and enable the plugin in a test profile | Block recognized exec requests |
| gemini.json | Merge the BeforeTool handler for run_shell_command into Gemini CLI settings.json | Return an allow/deny decision |
| omp.js | Install as an extension under .omp/agent/extensions/ (global) or .omp/extensions/ (project) | Block recognized bash/powershell tool calls |
| opencode.js | Install as a plugin under .config/opencode/plugins/ (global) or .opencode/plugins/ (project) | Block recognized shell/bash tool calls |
| pi.js | Install as an extension under .pi/agent/extensions/ (global) or .pi/extensions/ (project) | Block recognized bash/powershell tool calls |
| shell.sh | Source from a trusted interactive Bash or Zsh session with no existing functions or aliases for those commands | Route npx, bunx and uvx through consumer mode |
| mcp.json | Merge into a compatible MCP client's server list | Advisory tools invoked by the client |
| repobeagle-consumer.yml | Review the pinned scanner, then copy into .github/workflows for GitHub Actions | Read-only PR check. Requires ALLOW for opening the checkout by default |

The workflow assesses the checked out merge tree. Change REQUESTED_ACTION to match the
operation you intend to require. Make the job a required check in branch settings
for merge enforcement. The scanner pin points at the reviewed starting revision.
Advance it after these changes have been released and verified. `repobeagle init`
still generates the separate badge workflow.

Host references include [Claude Code](https://code.claude.com/docs/en/hooks),
[Codex](https://developers.openai.com/codex/hooks/), [Cursor](https://cursor.com/docs/hooks),
[OpenClaw](https://docs.openclaw.ai/plugins/hooks),
[OMP (oh-my-pi) extensions](https://github.com/can1357/oh-my-pi/blob/main/docs/extensions.md),
[OpenCode V2 plugins](https://opencode.ai/docs/build/plugins/server/),
[Pi extensions](https://github.com/badlogic/pi-mono/blob/main/packages/coding-agent/docs/extensions.md)
and [Gemini CLI hooks](https://github.com/google-gemini/gemini-cli/blob/main/docs/hooks/reference.md).
These generated templates have local protocol tests, including tests that execute
the real generated OMP, OpenCode and Pi JavaScript adapters against mocked host
APIs and fail-closed guard errors. Host schemas can vary; verify native loading,
trust, reload and failure behavior on each supported client version. The native
installer, status and rollback paths have local protocol tests as well.

### Native opt-in install, status and rollback

The wizard installs the same hooks natively into an explicit profile root without
touching any other profile. Use a disposable profile first:

```bash
repobeagle protect --wizard --profile /tmp/beagle-profile --client all
repobeagle protect --status --profile /tmp/beagle-profile --json
repobeagle protect --rollback --profile /tmp/beagle-profile
```

`--install` is the non-interactive form of `--wizard`; `--client` is repeatable
(`claude`, `codex`, `cursor`, `openclaw`, `omp`, `opencode`, `pi`, `gemini`, or
`all`). A profile must already exist and an explicit `--profile DIR` is always
required for mutation. The profile is treated as the client's user home/config
root; project-local paths can be populated manually from the exported templates.
Existing JSON is merged, never replaced; non-JSON (for example JSON5 comments in
OpenClaw config) is refused and left untouched. Generated adapter files are only
written when the destination does not exist or was previously installed by
RepoBeagle; an unrelated existing file is refused and left untouched. The
installer writes a private manifest and backups under
`<profile>/.repobeagle-protect/` (0700/0600).

| Client | Native path under the profile | Notes |
| --- | --- | --- |
| Claude Code | `.claude/settings.json` | `PreToolUse` matcher `Bash`; restart the client to load |
| Codex | `.codex/hooks.json` | `PreToolUse` matcher `Bash`; Codex requires `/hooks` review and trust of the exact hook before it runs |
| Cursor | `.cursor/hooks.json` | `version: 1`, `beforeShellExecution` with `failClosed: true` |
| OpenClaw | `.openclaw/plugins/repobeagle/` plus `.openclaw/openclaw.json` | Adds the plugin load path, enables `plugins.entries.repobeagle`, and appends to a non-empty `plugins.allow`; reload or restart the Gateway |
| OMP (oh-my-pi) | `.omp/agent/extensions/repobeagle.js` | Auto-discovered extension; `tool_call` handler guards `bash` and `powershell`; reload or restart |
| OpenCode | `.config/opencode/plugins/repobeagle.js` | Auto-discovered plugin; V2 `ctx.tool.hook("execute.before")` plus V1 `server()` compatibility; guards `shell` and `bash`; reload or restart |
| Pi | `.pi/agent/extensions/repobeagle.js` | Auto-discovered extension; `tool_call` handler guards `bash` and `powershell`; reload or restart |
| Gemini CLI | `.gemini/settings.json` | `BeforeTool` matcher `run_shell_command`; restart Gemini CLI |

`--status` reports installed state, whether the hook points to the current
executable, and the host-specific trust/restart step. `--rollback` removes only
RepoBeagle's hook entries, plugin files and generated adapter files, restores the
original bytes when no other edits happened, and preserves later user edits. An
edited adapter file is preserved; an unmodified generated adapter is removed.
When rollback preserves a drifted adapter, it reports the drift and exits nonzero
so the preserved file and remaining manifest entry can be reviewed or removed
manually; unrelated hooks and clients are still rolled back.
Commands wrapped as `repobeagle run --consumer -- <runner>` pass through so
developers can use the supported consumer path; direct literal acquisition
commands are denied. The hook handler reads JSON only and never executes or
evaluates the hook command text. Malformed hook input fails closed (deny/block).

The OMP, OpenCode and Pi installers write generated JavaScript adapters (also
valid TypeScript) that embed the absolute executable path and call
`repobeagle protect --hook <client>` with JSON on stdin. They never evaluate
command text and fail closed on spawn errors, non-zero exits, timeouts,
malformed or unknown output, and malformed host events. They only intercept the
shell tool names listed above; other tools pass through. Gemini CLI uses a
native command hook that prints exactly one JSON decision; malformed input is
denied. If the host itself crashes, times out or ignores a hook, it may proceed;
these guards are not isolation. Verify extension/plugin loading, trust and
reload behavior on the installed client version.

### Shared JSON decision interface for other clients

Other clients can integrate through the same guard without a generated adapter
by spawning the installed executable with `protect --hook generic`:

```bash
printf '%s\n' '{"command":"npx example"}' | repobeagle protect --hook generic
# {"decision": "deny", "reason": "..."}
printf '%s\n' '{"command":"ls"}' | repobeagle protect --hook generic
# {"decision": "allow"}
```

The input is one JSON object on stdin; `command` may be top-level or under
`tool_input` or `input`. The output is `{"decision":"deny","reason":"..."}` or
`{"decision":"allow"}` with exit code 0. Malformed, non-object, missing or
non-string command, oversized (over 128 KiB) input and handler errors deny. A
client should map `deny` to its pre-execution block/reject path and treat spawn
failure, timeout or invalid JSON as deny as well. Host-specific `--hook` choices
(`claude`, `codex`, `cursor`, `openclaw`, `omp`, `opencode`, `pi`, `gemini`)
return the native decision shapes used by the templates and adapters.

The shell-event guards **hold common literal requests** such as npm install, git
clone, docker pull and hf download. They never evaluate a shell string. They can
also match text inside comments or quotes. Dynamic commands, aliases, alternative
tools, subprocesses, non-shell downloads and missing hook invocations are outside
this coverage. A client may proceed after a hook crash or timeout. A pass-through
response means only that the guard did not match. These hooks are not isolation.
Use managed policy and restricted execution for mandatory controls.

Test a denial without executing the command.

```bash
printf '%s\n' '{"tool_input":{"command":"npx example"}}' | repobeagle protect --hook codex
printf '%s\n' '{"tool_name":"run_shell_command","tool_input":{"command":"npx example"}}' | repobeagle protect --hook gemini
printf '%s\n' '{"tool_name":"bash","tool_input":{"command":"npx example"}}' | repobeagle protect --hook omp
printf '%s\n' '{"command":"npx example"}' | repobeagle protect --hook generic
```

Expect a deny decision. Verify the same behavior in a disposable host profile.
For native installs, run `repobeagle protect --rollback --profile DIR` (add
`--client ...` if needed) and restart the host. For manually merged templates,
remove the handlers or restore the original config, disable the extension/plugin
and restart the host. End the shell session to unload shell functions.

## Package execution is experimental

A normal package runner preflight cannot authorize an arbitrary host command.
The isolated path requires `run --consumer --isolated`, an exact three-component
version and a single npm or PyPI distribution with one entry point. The supported
command forms are npx, uvx and pipx run. No repository override, force flag or
host-only scanner is accepted for the isolated request. Cargo compilation,
native modules and multi-package launches are outside this path. Conflicting
requirements and unverified package metadata stop preparation.

Use a separately trusted offline worker image with /usr/local/bin/python3 and
/usr/bin/node. Configure BEAGLE_ISOLATION_IMAGE and BEAGLE_ISOLATION_IMAGE_DIGEST
with its repository and sha256 digest. The image must already be present. Docker
must have runsc, kata or kata-runtime registered. The worker receives a bounded
snapshot over stdin, checks its transfer digest and writes it to disposable tmpfs.
It has no network or host bind mounts. It runs with dropped capabilities, a
read-only root and bounded time, memory, process count and CPU. The output field
is untrusted text, capped at 64 KiB by the worker. Never pass secrets as arguments.
A timeout or missing worker result means execution is unconfirmed. Do not retry
automatically. Review the worker and confirm cleanup before enabling this in production.

## Browser extension (gated)

The optional extension in `extension/` is a local-report opener, not a scanner.
It has no content scripts, background worker or host permissions and cannot read
pages, cookies or history. It accepts only explicit loopback URLs and opens them
after a click; remote report URLs and automatic page scanning stay gated. Load it
unpacked only if you want that shortcut; see `extension/README.md`.

## Gate local model weights

A downloaded weight file is not safe just because it has the right name. Before loading a
local weight or model directory in a runtime, call the offline gate:

```sh
repobeagle verify-weight ~/.cache/huggingface/hub/models--owner--name/snapshots/<sha> --json
```

Exit 0 ALLOW, 1 REVIEW (e.g. custom code), 2 BLOCK (revocation, malicious finding, identity
mismatch), 3 INSUFFICIENT (no trusted evidence or incomplete coverage) and 4 for an
operational error. `audit --weights` hashes and inspects what is already on disk; a local
digest proves identity, not safety, so clean weights without a signed feed entry, receipt,
publisher match or managed `get --action load` approval remain INSUFFICIENT. Run
`audit --weights --verify-source` once to resolve Hugging Face snapshots at their commit and
record `publisher_match` evidence, or build a signed feed with
`index --weights-feed --feed-key FILE` and pass `--feed FILE --feed-key FILE`. `--pin`
records your acceptance of an exact digest (pass `--allow-pinned` to let a pin-only file
pass). The gate never creates or migrates the inventory and never executes or loads the
model; a file can still change after the check, so loaders should compare the returned
file identities with the descriptor they load or use a read-only mount.

## Local history

Use `repobeagle get npm://is-number@7.0.0 --inventory` to record a verified
acquisition. `repobeagle status --json` reads recorded decisions, review deadlines
and integrity state. Add `--check` to rehash copies and components. Exit 0 means no
outstanding inventory items, 1 means attention required and 2 means unavailable.
Empty inventory does not imply full machine coverage. Package names and local IDs
can be private. Use `repobeagle inventory show ID`, `inventory history` or
`inventory dependencies` to investigate local records. `recheck` and `local-watch`
evaluate signed snapshots and run foreground monitoring; alerts stay local unless
notifications are explicitly configured with `notifications_enabled: true`,
`authorized: true`, a public HTTPS destination and an adapter. No daemon or remote
notifications are enabled by status.

## Grok Build support

Cursor has been renamed to Grok Build desktop. RepoBeagle keeps installing
`.cursor/hooks.json` via `--client cursor`; see
<https://forum.cursor.com/t/grok-build-cursor-folder/179689>. In a local
disposable Grok CLI 1.0.112 test, `grok inspect` reported `Hooks (None)` by
default. Enabling `cursor_hook_entries = true` under `[features]` in
`~/.grok/config.toml` detects one hook pending folder trust. That setting also
enables other Cursor entries, so review them first. Inspect output alone cannot
guarantee enforcement.

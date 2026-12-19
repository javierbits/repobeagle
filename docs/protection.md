# Protecting a development environment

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
| shell.sh | Source from a trusted interactive Bash or Zsh session with no existing functions or aliases for those commands | Route npx, bunx and uvx through consumer mode |
| mcp.json | Merge into a compatible MCP client's server list | Advisory tools invoked by the client |
| repobeagle-consumer.yml | Review the pinned scanner, then copy into .github/workflows for GitHub Actions | Read-only PR check. Requires ALLOW for opening the checkout by default |

The workflow assesses the checked out merge tree. Change REQUESTED_ACTION to match the
operation you intend to require. Make the job a required check in branch settings
for merge enforcement. The scanner pin points at the reviewed starting revision.
Advance it after these changes have been released and verified. `repobeagle init`
still generates the separate badge workflow.

Host references include [Claude Code](https://code.claude.com/docs/en/hooks),
[Codex](https://developers.openai.com/codex/hooks/), [Cursor](https://cursor.com/docs/hooks)
and [OpenClaw](https://docs.openclaw.ai/plugins/hooks). These generated templates
have local protocol tests. Host schemas can vary; verify native loading, trust and
failure behavior on each supported client version. The native installer, status
and rollback paths have local protocol tests as well.

### Native opt-in install, status and rollback

The wizard installs the same hooks natively into an explicit profile root without
touching any other profile. Use a disposable profile first:

```bash
repobeagle protect --wizard --profile /tmp/beagle-profile --client all
repobeagle protect --status --profile /tmp/beagle-profile --json
repobeagle protect --rollback --profile /tmp/beagle-profile
```

`--install` is the non-interactive form of `--wizard`; `--client` is repeatable
(`claude`, `codex`, `cursor`, `openclaw`, or `all`). A profile must already exist
and an explicit `--profile DIR` is always required for mutation. Existing JSON is
merged, never replaced; non-JSON (for example JSON5 comments in OpenClaw config)
is refused and left untouched. The installer writes a private manifest and
backups under `<profile>/.repobeagle-protect/` (0700/0600).

| Client | Native path under the profile | Notes |
| --- | --- | --- |
| Claude Code | `.claude/settings.json` | `PreToolUse` matcher `Bash`; restart the client to load |
| Codex | `.codex/hooks.json` | `PreToolUse` matcher `Bash`; Codex requires `/hooks` review and trust of the exact hook before it runs |
| Cursor | `.cursor/hooks.json` | `version: 1`, `beforeShellExecution` with `failClosed: true` |
| OpenClaw | `.openclaw/plugins/repobeagle/` plus `.openclaw/openclaw.json` | Adds the plugin load path, enables `plugins.entries.repobeagle`, and appends to a non-empty `plugins.allow`; reload or restart the Gateway |

`--status` reports installed state, whether the hook points to the current
executable, and the host-specific trust/restart step. `--rollback` removes only
RepoBeagle's hook entries and plugin files, restores the original bytes when no
other edits happened, and preserves later user edits. Commands wrapped as
`repobeagle run --consumer -- <runner>` pass through so developers can use the
supported consumer path; direct literal acquisition commands are denied. The hook
handler reads JSON only and never executes or evaluates the hook command text.
Malformed hook input fails closed (deny/block).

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
```

Expect a deny decision. Verify the same behavior in a disposable host profile.
For native installs, run `repobeagle protect --rollback --profile DIR` (add
`--client ...` if needed) and restart the host. For manually merged templates,
remove the handlers or restore the original config, disable the plugin and restart
the host. End the shell session to unload shell functions.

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

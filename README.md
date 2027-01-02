# RepoBeagle

![RepoBeagle: Don't clone what you haven't sniffed.](assets/banner.png)
![RepoBeagle](https://img.shields.io/endpoint?url=https://raw.githubusercontent.com/javierbits/repobeagle/repobeagle/badge.json) — this repository's own badge, published and signed by the `self-scan` workflow it ships (`.github/workflows/self-scan.yml`, generated with `repobeagle init`).

[![Agent skill](https://img.shields.io/badge/🤖_Agent_skill-SKILL.md_%C2%B7_MCP_server-007EC6)](skill/SKILL.md) [![Grok bot](https://img.shields.io/badge/🤗_Grok_bot-paste_a_repo_link-7867C7)](https://x.ai/bot/bTuuNK785OULBheQ5rPZ-) [![Live index](https://img.shields.io/badge/📊_Live_index-precomputed_verdicts-2EA44F)](https://repobeagle.javierbits.com/) [![License](https://img.shields.io/badge/⚖️_License-Apache--2.0-F5C2E7)](LICENSE) [![Follow @javierbits on X](https://img.shields.io/badge/𝕏_Follow_@javierbits-000000?logo=x&logoColor=white)](https://x.com/javierbits) [![Support on Ko-fi](https://img.shields.io/badge/☕_Support_on_Ko--fi-FF5E5B?logo=kofi&logoColor=white)](https://ko-fi.com/javierbits)

**Use it as a Grok Bot:** [Get the RepoBeagle bot](https://x.ai/bot/bTuuNK785OULBheQ5rPZ-) and paste any repo link to get a safety verdict.

**Check what a repository, package or model can do before you use it.** RepoBeagle
shows the decision for your requested action, the evidence behind it and any gaps.
Default scans are static; optional execution and tracing require separate consideration.
README tracks `main`; check `repobeagle --help` and `--version` for what your installed
release supports. Examples use `python3 -m repobeagle` from this checkout; replace it
with `repobeagle` when installed. If you installed with `install.sh`, use
`repobeagle update`; for other installations, use the original installation method.

## Quick start

From this checkout with Python 3.11 or newer, inspect a synthetic npm package.

```bash
python3 -m repobeagle scan tests/fixtures/trap-npm --consumer --action install --no-docker --no-trust --no-osv --no-color
```

Expect exit 2; the scanner reads files without running install scripts. Actual compact output (`COLUMNS=80`):

```text
🐕 RepoBeagle 1.208.0
  tests/fixtures/trap-npm
Provenance · live scan (not signed) · rev sha256:294acc665c67…
✗ BLOCK INSTALLATION
  The npm postinstall script runs automatically on install and pipes a remote
  script to a shell.
  Scanners unavailable/failed: guarddog, semgrep
WHAT HAPPENS
  package.json:8 invokes [declared]
    └─ scripts/setup.js:5 reads [inferred] credentials (.ssh/) · high confidence
RISK
  • Automatic execution
  • Credential access
  • External communication
RECOMMENDATION
  Review the installation script before proceeding.
Coverage: 100.0% source bytes (3/3 files) · 3 findings · 29 ms
  VERDICT: RED
```

`--verbose` restores the full technical report (ledger, all action decisions, detailed findings, confidence and `What to do`).

For consumer scans, **ALLOW** (0) applies only to the requested action and its conditions. **REVIEW** (1) requires a decision, **BLOCK** (2) stops the action, **INSUFFICIENT** (3) means evidence is missing, and exit 4 indicates an error. Treat risk colors as a separate summary; even a GREEN scan can lack installation evidence.

## Install

```bash
curl -fsSL https://github.com/javierbits/repobeagle/raw/HEAD/install.sh | bash
```

The installer pulls the signed Docker scanner image and writes the `repobeagle` wrapper on Linux or macOS. From a checkout, `./install.sh` installs the same way. Light mode uses `pipx install .` and host tools; offline builds use `tools/build_binary.sh` (CI checks `packaging-macos`). See the [installation guide](REFERENCE.md#install-dgx-spark--any-linux-arm64-or-x86_64).

Agent setup prompt: `Set up RepoBeagle from https://github.com/javierbits/repobeagle and read its skill.`

## Default-on gate (`repobeagle on`)

Installation never enables this for you. Opt in explicitly on Linux or macOS:

```bash
repobeagle on          # install shims, shell PATH blocks and detected agent hooks
repobeagle status      # show protection coverage, shadows and uncovered paths
repobeagle off         # remove shims, shell blocks and hooks
```

With `on` active, the shimmed tools (`git`, `npm`, `pnpm`, `yarn`, `npx`, `bunx`,
`pip`, `pip3`, `pipx`, `uvx`, `cargo`, `hf`, `huggingface-cli`, `modelscope`,
`openface`, `skills`, `add-skill`) run RepoBeagle before fetching, installing or
executing, then execute the real tool. This is a guardrail, not a sandbox:

- Static analysis cannot see runtime-only payloads or prove a package safe.
- Uncovered: absolute paths to real tools, reset or replaced `PATH`, activated
  virtualenv `pip`, `python -m pip`, `pip download`/`pip wheel`, later `PATH`
  prepends (nvm/pyenv switching), shell functions and aliases, GUI-launched apps,
  `uv`, `bun`, `docker`, and direct downloads (`curl`/`wget`/browser).
- Binding is limited: `npm`/`pnpm`/`yarn`/`pip`/`pipx` installs are preflight
  only, transitive dependencies are never bound, and model downloads re-resolve
  and report movement. A `git clone` checkout is checked against the scanned
  commit after it completes.
- Windows is unsupported. Failures of the scanner fail open with a warning
  unless `--strict` (or `BEAGLE_SHIM_STRICT=1`) is set.
- `repobeagle protect` remains the low-level explicit-profile interface; `on` is
  the opt-in convenience path that wires shims, shell blocks and detected hooks.
  See [protection](docs/protection.md) and [REFERENCE.md](REFERENCE.md#default-on-gate-repobeagle-on--off).

## Task shortcuts

| Task | Command |
| --- | --- |
| Assess opening a checkout | `repobeagle scan . --consumer --action open` |
| Scan a GitHub repo shorthand | `repobeagle scan owner/repo --json report.json` |
| Scan a skills.sh skill | `repobeagle scan https://skills.sh/<owner>/<repo>/<skill>` |
| Audit installed agent skills | `repobeagle audit-skills --no-color` |
| Build a skills index | `repobeagle index --skills https://skills.sh/<owner>/<repo>/<skill> --out public` |
| Audit local model weights | `repobeagle audit --weights --no-color` |
| Gate a weight before loading | `repobeagle verify-weight ~/.cache/huggingface/hub/models--<owner>--<name>/snapshots/<sha>` |
| Build a signed weight verdict feed | `repobeagle index --weights-feed --feed-key key.pem --out public` |
| Verify a distribution in quarantine | `repobeagle get npm:is-number@7.0.0 --inventory` |
| Preview a runner request | `repobeagle run --consumer --dry-run -- npx -y cowsay@1.6.0` |
| Rehash local inventory | `repobeagle status --check` |
| Turn on the default-on gate | `repobeagle on` |
| Show gate coverage and gaps | `repobeagle status` |
| Turn off the default-on gate | `repobeagle off` |
| Discover clients | `repobeagle protect` |
| Diagnose installation | `repobeagle doctor --json` |
| Check for an update | `repobeagle update --check` |
| Browse command help | `repobeagle navigate --list` |
| Explain a stored report | `repobeagle explain report.json --target yellow` |
| Summarize supply chain | `repobeagle supply-chain report.json --json supply-chain.json` |
| Compare stored reports | `repobeagle diff report.json report-next.json --min-severity medium` |
| Review mechanical fixes | `repobeagle fix ./tests/fixtures/trap-gha --dry-run --no-network --patch fix.patch` |
| Qualify stored evidence | `repobeagle qualify report.json --json qualification.json` |
| Run persistent scanner | `repobeagle scan-worker --max-requests 1` |
| Watch local alerts | `repobeagle local-watch --once --offline --state-file watch.json --json watch-result.json` |
| Run judge benchmark | `repobeagle judge-bench --json bench.json` |

## Local report workflow

```bash
python3 -m repobeagle scan ./tests/fixtures/trap-npm --consumer --action install \
  --no-docker --no-trust --no-osv --no-color --json report.json --progress progress.ndjson
python3 -m repobeagle scan ./tests/fixtures/trap-gha --no-docker --no-trust --no-osv --no-color --json report-next.json
python3 -m repobeagle explain report.json --target yellow --json explain.json
python3 -m repobeagle supply-chain report.json --json supply-chain.json
python3 -m repobeagle diff report.json report-next.json --min-severity medium --json diff.json
python3 -m repobeagle qualify report.json --json qualification.json
```

On these fixtures, the first scan exits 2, the second exits 1, `diff` exits 1 (added findings), and `qualify` exits 1 (unqualified); `explain` and `supply-chain` exit 0.

- Scan targets (`scan`, `privacy`, `map`, `run --repo`, `batch`): `owner/repo`, `github:owner/repo`, GitHub URLs, `https://skills.sh/<owner>/<repo>[/<skill>]` (GitHub-backed skill), `https://skills.sh/site/<host>/<skill>` (well-known index), `hf:owner/model`, or a local path. A local `owner/repo` is ambiguous; use `./owner/repo` or `github:owner/repo`. See [target shorthand](REFERENCE.md#target-shorthand-and-plain-english-output).
- Agent skills: `repobeagle run --dry-run -- npx skills add <source>` scans the resolved skill source (GitHub repo, git URL, local path, or well-known endpoint) and reports `would_execute: false` with `SKILLS_HANDOFF_REQUIRED`; `run` never executes skills installs, emits a structured refusal for every verdict, and refuses unsupported skills subcommands. It recognizes `npx`, `pnpm dlx`, `yarn dlx`, `bunx`, `bun x`, `npm exec`, bare `skills` and `env`-prefixed forms. `skills install` without a source, `update`/`sync`, direct download URLs and skills.sh packs are refused. `protect` hooks hold bare `skills add`/`bun x skills add`.
- Get targets (`get`): `npm:pkg@version`, `pypi:pkg==version`, `hf:owner/model`, `docker:registry/repo:tag`, `oci:registry/repo:tag` or `github:owner/repo`. Bare ambiguous names, option-like targets, control characters and traversal segments are rejected.
- Output: the default console view is compact and width-aware (`WHAT HAPPENS`, `RISK`, `RECOMMENDATION`, coverage and provenance); `--verbose` restores the full ledger, all action decisions, detailed findings, confidence and `What to do`; `--json FILE` keeps all findings; `--progress FILE` writes NDJSON events (`start`, `fetched`, `analysis`, `decision`, `report`; `-` for stderr) and resets each scan.
- Index-first: report-only `scan` of a public GitHub repository or public non-gated Hugging Face model repository confirms visibility anonymously (no tokens, cookies or redirects), resolves the canonical identity and exact immutable SHA, prefers a cosign-reverified local cache segregated by provider, then the official signed per-SHA index report; otherwise it falls back to a normal scan pinned to that SHA. Hugging Face datasets/spaces, private/gated/disabled models, credential-bearing or non-canonical/ambiguous targets, branch/tag refs and consumer/maintainer/policy contexts never query the index. `--fresh` skips cache and index, `--no-index` (or `BEAGLE_NO_INDEX=1` / `BEAGLE_OFFLINE=1`) skips the index, `--no-osv --no-trust` skips network-side stages, and `--verbose` shows verification details. Provenance is printed and stored in `meta.provenance` (`index`, `local-cache` or `live`). See [Signed index reports and reuse](#signed-index-reports-and-reuse) and [index-first lookup](REFERENCE.md#index-first-lookup-and-provenance).
- Skills firewall: `repobeagle audit --skills` (alias `repobeagle audit-skills`) statically audits installed agent skills (`SKILL.md`/`skill.md` trees) under project roots (`.claude/skills`, `.agents/skills`, `.cursor/skills`, `.codex/skills`, `.gemini/skills`, `.openclaw/skills`, `.omp/skills`) and user roots (`~/.claude/skills`, `~/.agents/skills`, `~/.cursor/skills`, `~/.codex/skills`, `~/.gemini/skills`, `~/.openclaw/skills`, `~/.omp/skills`, `~/.config/opencode/skills`) unless `--no-home`. It never executes skill code and ignores the skill's own `.repobeagleignore`/`.repobeagle.yml` (the scan runs in consumer mode). Exit 0 GREEN, 1 YELLOW, 2 RED; an oversized or unscannable skill (`skipped`), incomplete discovery (depth cap, unreadable directory, symlinked `SKILL.md`, `--max-skills` cap) or an incomplete scan (oversize/unreadable files, skill-payload scan gaps) fails closed to YELLOW. Digest state (default `~/.cache/repobeagle/skills-audit.json`) flags `changed`, `new` and `regression` (a changed skill whose verdict worsened, e.g. a clean skill turning malicious). `repobeagle index --skills` builds a SHA-pinned skills index from skills.sh URLs or local skill directories under `<out>/skills/` (`index.json`, `index.html`, `results/<owner>/<name>@<sha>.json`; add `--sign` to sign the reports with Sigstore); exit 0 if anything published, 1 otherwise. `scan`/`run --dry-run -- npx skills add <source>` continue to resolve skills.sh and skills CLI sources. See [skills firewall reference](REFERENCE.md#skills-firewall-installed-skills-and-index) and [rules](FEATURES.md#skills-firewall-rules-and-commands).
- Artifact firewall: `repobeagle audit --weights` enumerates local weight caches (Hugging Face, Ollama, LM Studio, llama.cpp, plus `--weights-root DIR`), hashes each weight set and inspects its structure statically. A local hash proves identity, not safety: clean weights without trusted evidence are YELLOW/INSUFFICIENT; `--verify-source` resolves Hugging Face snapshots online and records publisher evidence; malicious payload/template/trailing-executable findings are RED. Results are mirrored into the local inventory (`observations`) with `new`/`unchanged`/`changed`/`missing` change tracking. `repobeagle verify-weight PATH` is an offline loader gate (exit 0 ALLOW, 1 REVIEW, 2 BLOCK, 3 INSUFFICIENT, 4 error) that hashes the target, checks revocations/receipts/feeds/approvals and never creates or migrates the inventory; `--pin` records operator acceptance of the exact digest (`--allow-pinned` lets a pin-only file pass). `repobeagle index --weights-feed --feed-key FILE` builds an Ed25519-signed per-digest verdict feed (`weights/v1/verdicts.json`) that `verify-weight --feed FILE --feed-key FILE` verifies locally.
- `explain` shows thresholds, contributors, confidence, coverage and remediation without re-scanning; `--accept RULE...`, `--target green|yellow` and `--write` plan/write ignore entries; `explain RULE` teaches a rule. See [REFERENCE.md](REFERENCE.md).
- `supply-chain` summarizes provenance, OSV/offline state, dependency manifests, coverage and decision (invalid input exits 2). `diff` matches rule + file and exits 1 on added findings at/above `--min-severity` (default `medium`); the sample compares unrelated fixtures to show syntax, so diff snapshots of the same target for real use. Version review: `diff <git-url>@<refA> <git-url>@<refB> --min-severity high`.
- `fix` rewrites only mechanical findings (unpinned `uses:` to a SHA, top-level `permissions: write-all` to `contents: read`). The fixture command shows the permissions diff without external pins and leaves the checkout untouched (only the patch file is written). It never clones or runs code; `--pins FILE` resolves action pins airgapped; scope-level writes stay manual.
- `qualify` checks a stored report without re-scanning (exit 0 qualified, 1 unqualified, 2 bad input). It never upgrades claims: observation qualification requires stronger isolation (gVisor `runsc` or Kata VM), matching full sha256 image pins, explicit `network: none`, confirmed execution/observation/cleanup, and rejects fallback. See [REFERENCE.md](REFERENCE.md) for limits.

## Signed index reports and reuse

`repobeagle index` publishes immutable per-revision reports at `results/<owner>/<name>@<sha>.json` alongside optional Sigstore bundles (`<name>@<sha>.sigstore.json`), and index-first `repobeagle scan` reuses a signed report only when its revision and analysis inputs match.

### When an unchanged revision still needs a rescan

Matching `sha` (`meta.scanned_sha` and `meta.commit`) is necessary but not sufficient. Both `repobeagle index` (`_index_report_current`) and index-first `scan` discard a stored result and rescan the same commit when any of the following fail:

- **Completeness**: `meta.complete` is not `true` (partial or truncated scans are never reused) or `verdict` / `meta.scan_options` is missing.
- **Scanner version and image**: `meta.index.version` (or `version`) differs from the running RepoBeagle `VERSION`, or a non-local report lacks `meta.image_ref` / a full `sha256:` `meta.image_digest` (or disagrees with a digest-pinned `BEAGLE_IMAGE` / local scanner mode).
- **Ruleset**: `meta.ruleset` or `meta.ruleset_version` differs from the installed ruleset.
- **Profile and target mode**: `meta.profile` differs from the requested profile (`strict`, `balanced`, `relaxed`), `meta.index.mode` differs from the target source (`github`, `huggingface`, `modelscope`, `local`), or analysis options in `meta.scan_options` differ.
- **Signature bundle availability**: `--sign` (or verified index lookup) is active and the sibling `<name>@<sha>.sigstore.json` bundle is missing.
- **Evidence freshness**: for GitHub and Hugging Face entries (which include time-sensitive host-side OSV/trust checks), `meta.scanned_at` exceeds `BEAGLE_INDEX_MAX_AGE_SECONDS` regardless of how or when index builds are run.

### Checking the revision and verifying a report bundle

Read the report's recorded commit (`meta.scanned_sha` and `meta.commit`), resolve the current upstream commit (for example with `git ls-remote`, or the Hugging Face `/api/models/<owner>/<model>` `sha` field), and verify the report bytes with its sibling bundle:

```bash
sha=$(git ls-remote https://github.com/owner/repo.git HEAD | awk '{print $1}')
jq -r '.meta.scanned_sha' report.json
python3 -m repobeagle verify --report report.json --bundle report.sigstore.json \
  --expect-sha "$sha"
```

For a locally signed index (`repobeagle index --sign --key cosign.key`), pass `--key cosign.pub` instead of relying on the default workflow `--identity-regexp`; add `--max-age 7d` to fail with exit 2 when `meta.scanned_at` is older than your freshness window.

When the upstream repository or model advances to a new commit:

- Existing `<name>@<old-sha>.json` and `<name>@<old-sha>.sigstore.json` files stay valid for `<old-sha>` and are never overwritten in place; `repobeagle index` writes a separate `<name>@<new-sha>.json` (and bundle) on the next scan and preserves revision history.
- Verification against the new commit (`--expect-sha <new-sha>`, or `repobeagle verify owner/repo` when the published report still covers `<old-sha>`) exits 2 (`STALE`) even though the signature on the `<old-sha>` bytes remains valid; a tampered report or wrong bundle exits 1.
- Index-first `repobeagle scan` resolves the new upstream `HEAD` SHA first, ignores reports for `<old-sha>`, and falls back to a live scan pinned to `<new-sha>` until a matching signed report exists.

### What a signed report covers vs. local model safety

A passing `repobeagle verify` proves **report authenticity and integrity**: the exact `report.json` bytes were produced and signed by the expected identity for that immutable revision, ruleset, profile and static inspection scope, and internal report consistency checks passed.

It does **not** prove that a local model checkout or cache is safe to load:

- Index scans are static (repository files, manifests and bounded remote weight headers only); they never execute code or load tensors and cannot rule out runtime-only behavior (`GREEN` is evidence, not proof).
- A signature over `report.json` authenticates the report bytes, not the files on your disk—local weight shards, chat templates or custom Python loaders may come from another revision, be modified after download, or include uninspected payloads.
- Safe model loading depends on verified local artifact digests and a data-only loader path (such as `safetensors` rather than arbitrary pickle or `trust_remote_code` execution). Verify and stage bytes with `get` (or rehash tracked copies with `repobeagle status --check`) and assess local directories in consumer mode:

```bash
python3 -m repobeagle get hf:owner/model --action load --loader safetensors --dest ./local-model
python3 -m repobeagle scan ./local-model --consumer --action load --no-docker --no-osv --no-trust
```

## Operate and automate

- `audit --skills` / `audit-skills` audits installed agent skills (`--skills-root DIR` overrides discovery and a missing DIR exits 2, `--no-home` skips user roots, `--max-skills N`, `--max-skill-bytes N` (default 512 MiB) / `--max-skill-files N` (default 20000) cap each tree; over-cap trees are skipped fail-closed, `--state FILE`/`--no-state`, `--jobs N`, `--max-seconds S`, `--json FILE`, `--no-color`); `index --skills` builds the SHA-pinned skills index (`--profile`, `--sign`, `--key FILE` (private key; the public key is derived for verification), `--jobs`, `--cap`, `--rebuild`, `--repos FILE`, `--json`, `--no-docker`, `--no-osv`, `--no-trust`, `--timeout`, `--no-color`; `--privacy-only` is rejected). See [skills firewall reference](REFERENCE.md#skills-firewall-installed-skills-and-index) and [rules](FEATURES.md#skills-firewall-rules-and-commands).
- `doctor [--json]` reports Docker image, host tools and issues (exit 1 on issues) without pulling or scanning. `update --check` exits 10/0/1 for update/current/unknown; `navigate [--list] [--once] [--json FILE]` only shows help and never executes.
- `scan-worker [--max-requests N]` serves NDJSON scan requests over stdio in isolated forked children with fresh policy/environment. It rejects output flags, option-like targets and non-allowlisted `BEAGLE_*` overrides, and installs no daemon. See [REFERENCE.md](REFERENCE.md).
- `inventory [--db FILE] list|show ID|history|dependencies|observations|approve|import|forget|prune` uses private local SQLite; `get ... --inventory` records acquisitions, `status --check` rehashes copies, `observations` lists local weight/skill/package observations, `approve KIND LOCATOR` resolves a pending digest change, and `forget` removes records only. See [REFERENCE.md](REFERENCE.md).
- `audit --weights [--weights-root DIR ...] [--no-default-roots] [--verify-source] [--max-weight-files N] [--max-weight-bytes N] [--db FILE] [--no-state] [--json FILE]` audits local weights; `audit --installed --track` digests installed package trees into observations; `audit --all-local` runs skills, tracked packages and weights together (exit 0 GREEN, 1 YELLOW, 2 RED). `verify-weight PATH [--loader FORMAT] [--expect-repo OWNER/NAME] [--expect-commit SHA] [--expect-digest DIGEST] [--feed FILE --feed-key FILE] [--feed-min-sequence N] [--receipt FILE --trust FILE [--bundle FILE]] [--pin] [--allow-pinned] [--allow-stat-cache] [--no-remote-code] [--db FILE] [--json]` is the offline loader gate. `inventory observations [--kind weight|skill|package] [--change-state new|unchanged|changed|missing] [--outcome ALLOW|REVIEW|BLOCK|INSUFFICIENT] [--redacted]` lists observations. `index --weights-feed --feed-key FILE [--feed-days N] [--feed-sequence N] [--out DIR]` writes the signed weight verdict feed. `recheck` and `local-watch` include an `observations` section (cheap stat compare by default; `--rehash-observations` rehashes). See [artifact firewall reference](REFERENCE.md#artifact-firewall-local-weights-gate-and-verdict-feed).
- `recheck --all|--since|--id [--offline] [--dry-run] [--rehash-observations]` evaluates signed snapshots with deduplicated alerts. `local-watch [--once]` runs a foreground loop with persisted state/history and `dependency_change` alerts (no daemon). External notifications require boolean `true` for `notifications_enabled` and `authorized`, a public HTTPS destination and an adapter; redirects are refused and notes are redacted. See [REFERENCE.md](REFERENCE.md).
- Native `protect`: `--out DIR` writes templates for Claude Code, Codex, Cursor, OpenClaw, OMP (oh-my-pi), OpenCode, Pi and Gemini CLI; `--install`/`--wizard`, `--status` and `--rollback` require an explicit existing `--profile DIR`, merge JSON (refusing non-JSON), generate fail-closed JS adapters where needed and keep private backups/manifest under `.repobeagle-protect/`. Rollback removes only RepoBeagle entries/files and preserves user edits and unrelated empty arrays. `--hook generic` provides a shared JSON decision interface for other clients.
- Hooks hold common literal shell requests without evaluating command text, can match comments/quotes, miss dynamic/aliased/subprocess/non-shell paths, and are not isolation; malformed hook input fails closed. Test: `printf '%s\n' '{"tool_input":{"command":"npx example"}}' | repobeagle protect --hook codex`. Use a disposable profile:

  ```bash
  profile=$(mktemp -d)
  repobeagle protect --install --profile "$profile" --client cursor
  repobeagle protect --status --profile "$profile" --client cursor --json
  repobeagle protect --rollback --profile "$profile" --client cursor
  ```

  See [protection guide](docs/protection.md) for templates, host trust steps and limits. The optional [browser extension](extension/README.md) opens only local report URLs after a click (no page access, content scripts or network).
- Optional action judge: `scan --consumer --judge` can only escalate REVIEW to BLOCK using scanner-owned static action/rule meanings and categories, never raw commands, paths, input, finding text or secrets; invalid or timed-out replies retain REVIEW. Configure `BEAGLE_JUDGE_URL` (and optional key/model/timeout); `BEAGLE_JUDGE_FORMAT=vllm` opts into vLLM structured outputs. No model is downloaded or started. See [action judge](REFERENCE.md#optional-action-judge).
- `judge-bench [--json FILE] [--repeats N]` runs the balanced labeled benchmark (offline default; live only with `--live` or `--url`) and reports false/missed blocks, invalid/unavailable/skipped/unsupported counts, contrast/same-action pairs and labeled latency excluding skips. Offline exercises the harness only; live measures agreement with synthetic labels. See [action judge](REFERENCE.md#optional-action-judge).

### Monitoring and worker examples

```bash
state_dir=$(mktemp -d)
repobeagle inventory --db "$state_dir/inventory.sqlite3" list
repobeagle recheck --all --offline --dry-run --inventory-db "$state_dir/inventory.sqlite3" --json "$state_dir/recheck.json"
repobeagle local-watch --once --offline --inventory-db "$state_dir/inventory.sqlite3" --state-file "$state_dir/watch.json" --json "$state_dir/watch-result.json"
printf '%s\n' '{"id":1,"target":"./tests/fixtures/trap-npm","args":["--consumer","--action","install","--no-docker","--no-osv","--no-trust","--no-color"]}' | repobeagle scan-worker --max-requests 1
```

### Judge examples

```bash
export BEAGLE_JUDGE_URL=http://127.0.0.1:8000/v1
export BEAGLE_JUDGE_MODEL=your-model
export BEAGLE_JUDGE_FORMAT=vllm
repobeagle scan ./tests/fixtures/trap-supply --consumer --action open \
  --judge --no-docker --no-osv --no-trust --json report.json
repobeagle judge-bench --live --json bench.json
```

`BEAGLE_JUDGE_URL` and `BEAGLE_JUDGE_MODEL` apply to both commands; `BEAGLE_JUDGE_FORMAT=vllm` enables vLLM structured outputs for both (omit it for standard OpenAI-compatible endpoints). `judge-bench --live` requires the endpoint; the offline default makes no network calls.

## Use it as an agent skill

Read [skill/SKILL.md](skill/SKILL.md), review [client setup and enforcement limits](docs/protection.md) and use `repobeagle protect --out beagle-config` to generate templates in a fresh directory. Nothing is enabled by exporting templates. The [MCP configuration](skill/mcp.json) exposes tools agents can call. It does not intercept unrelated operations.

## More information

- [Command reference](REFERENCE.md) and [security policy](SECURITY.md)
- [Consumer decisions and enforcement limits](docs/protection.md)
- [Browser extension (gated)](extension/README.md)
- [Safety release notes](docs/safety-release-notes.md) and [privacy](PRIVACY.md)
- [Local benchmark results](docs/benchmark-linux-arm64.json)

## Privacy: telemetry and trackers

<details>
<summary>Show the full privacy rule table and examples</summary>

A repo that is safe to run is not necessarily safe to *use*. The `telemetry` check reports who a repo phones home to, statically, from code, manifests and configs (no network, no repo code executed). Each finding is one vendor/endpoint with the first `file:line`, the number of hits and the rule id naming the kind:

| Rule id | What it means | Severity |
|---|---|---|
| `telemetry-session-replay` | records what you do (clicks, keystrokes, forms, page content): Clarity, Hotjar, FullStory, LogRocket, Smartlook, Mouseflow, Lucky Orange, Highlight, OpenReplay, Datadog RUM, Contentsquare, Quantum Metric, Glassbox, Medallia, rrweb, Sentry Replay (`replaysSessionSampleRate`), PostHog Replay (`disable_session_recording: false`) | high/medium |
| `telemetry-ads` | advertising/attribution pixels and SDKs with per-device IDs: Meta, TikTok, LinkedIn, X/Twitter, Pinterest, Reddit, Microsoft UET, **Google AdSense/Ad Manager**, Criteo, Taboola, Outbrain, Amazon Ads, Snap, **AdRoll**, **Quora Pixel**, AppsFlyer, Adjust, Branch | high/medium |
| `telemetry-crash` | uploads stack traces and payloads, often file paths, env and request data: Sentry, Bugsnag, Rollbar, Raygun, Honeybadger, Airbrake, Exceptionless, Crashlytics, Application Insights, Backtrace, **Instabug**, **Embrace** | medium |
| `telemetry-analytics` | page views, events and persistent IDs: Google Tag Manager (`GTM-*`), Google Analytics/gtag, Firebase Analytics, tracking pixels (`1x1`, `width=1 height=1`), Plausible, Umami, Matomo/Piwik, Fathom, GoatCounter, Simple Analytics, Cloudflare/Vercel Analytics/Speed Insights, Segment, Mixpanel, Amplitude, PostHog, Heap, Countly, Adobe, Yandex Metrica, Baidu, WordPress Stats, Snowplow, RudderStack, Pendo, Optimizely, VWO, HubSpot, Klaviyo, Braze, OneSignal, Customer.io, Tealium, Mailchimp, Intercom, tracking pixels | medium/low |
| `telemetry-apm` | spans, logs or metrics are exported: **OpenTelemetry (OTEL/OTLP)**, Datadog APM (incl. `datadog*.yml`), New Relic, Elastic APM, Honeycomb, Dynatrace, Instana, AppSignal, Grafana Faro, **Sentry Tracing** (`tracesSampleRate`) | medium/low |
| `telemetry-devtool` | build/CLI tools that report usage: Next.js, Nuxt, Astro, Gatsby, Turbo, Angular CLI, .NET CLI, Homebrew, HashiCorp checkpoint, Scarf | low |
| `telemetry-identify` | SDK calls that attach a user identity/attributes: `.identify()`, `.alias()`, `setUserId`/`setUserEmail`/`setUserProperties` (and snake_case `set_user*`), `Sentry.setUser`/`sentry_sdk.set_user`; the vendor then links events to that person; only reported when a telemetry vendor is detected | low |

OTEL is reported at medium: the SDK alone sends nothing, but once an exporter endpoint (OTLP, HTTP, gRPC) is configured, traces/logs can leave the machine. Vendor names in code comments, test sources (`tests/`, `__tests__/`, `spec/`, `*.test.*`, `*.spec.*`), translation catalogs (`locales/`, `i18n/`), generated code (`generated/`, `gen/`), `CODEOWNERS`/`AUTHORS`/licence files and vendor-table definitions (tuples like `("analytics", "Plausible", …)`) are not counted as usage; prose is only scanned for opt-outs. Bare dependency names in manifests (`sentry = "0.31"` in `Cargo.toml`) are recognized. Each finding also distinguishes an opt-out **handled in code** from one only **documented** (which may be ignored) (`DO_NOT_TRACK`, `NEXT_TELEMETRY_DISABLED`, `TELEMETRY_OPTOUT`, `DISABLE_TELEMETRY`, `--no-telemetry`, `telemetry: false`, `navigator.doNotTrack`, `CHECKPOINT_DISABLE`, …) or nothing at all. Config files count too (`sentry.properties`, `datadog*.yml`). Lockfiles are read for **transitive** telemetry: a vendor pinned only as a dependency gets one `low` finding marked `(transitive)`, and is suppressed when the repo itself references it. Go module paths (`go.sum`), scoped npm names and composer paths are matched by their final path segment. Prose (`.md/.mdx/.rst/.adoc`) is only used to detect opt-outs, because "an alternative to Sentry" is not a dependency.

Severity follows privacy impact, so a default `balanced` scan goes YELLOW when a repo has analytics/crash reporting; session replay or ad pixels make a `strict` scan RED.

### Other privacy signals

| Rule id | What it flags | Severity |
|---|---|---|
| `android-cleartext` | `android:usesCleartextTraffic="true"` in `AndroidManifest.xml` or `cleartextTrafficPermitted="true"` in a network security config: the app permits plaintext HTTP | medium |
| `ios-cleartext` | `NSAllowsArbitraryLoads`/`NSExceptionAllowsInsecureHTTPLoads` enabled in a plist: App Transport Security permits plaintext HTTP | medium |
| `ios-tracking-declaration` | iOS privacy manifest plus ad/analytics SDKs: info when `NSPrivacyTracking` is declared, low when the manifest omits it | info/low |
| `android-permission` | `AndroidManifest.xml` permissions (`uses-permission` and `uses-permission-sdk-23`) that read user data: precise/background location, camera, microphone, contacts, SMS, call log, storage, ad ID (`AD_ID`/`AD_ADSERVICES_AD_ID`), Privacy Sandbox ad topics/attribution (`ACCESS_ADSERVICES_*`), nearby Wi-Fi devices, calendars, Bluetooth, all installed apps; Android 14 user-selected photo access is `info`, and permissions limited by `android:maxSdkVersion` are downgraded with a note. Benign ones (`INTERNET`, `VIBRATE`, …) are ignored | high/medium/low by data sensitivity |
| `android-feature` | `AndroidManifest.xml` `<uses-feature>` hardware declarations (`android.hardware.camera`, `microphone`, `location`, `bluetooth`, `nfc`, …) that imply the capability is used | info |
| `android-queries` | `AndroidManifest.xml` `<queries>` package visibility (Android 11+): other installed apps and `<intent>` handlers this app can discover | info |
| `extension-permission` | browser-extension `manifest.json`: `<all_urls>`/`*://*/*`/wildcard-host access, `optional_host_permissions`, `content_scripts` on every page, plus sensitive APIs (`cookies`, `history`, `tabs`, `webRequest`, `bookmarks`, `downloads`, `clipboardRead`, `geolocation`, …); benign `storage`/`alarms`/`contextMenus`/`activeTab` are `info` | high/medium/low |
| `extension-resource` | browser-extension `web_accessible_resources`: files exposed to `<all_urls>` (any site can load them and detect the extension) are `low`, site-scoped exposure `info` | low/info |
| `extension-connectable` | browser-extension `externally_connectable`: `<all_urls>` lets any website message the extension (`low`), listed sites only `info` | low/info |
| `insecure-endpoint` | `http://`/`ws://` requests to real remote hosts (plaintext), skipping local/LAN/CGNAT hosts, reference URLs in comments (line-leading or inline), XML namespace/schema identifiers, web.archive.org historical URLs, docs/test fixtures and translation catalogs (those are `info`); plaintext references that are not a request in that line are `low` | medium/low |
| `cookie-write`, `cookie-flags` | `document.cookie =` writes, the js-cookie `Cookies.set/remove` API (its `{secure, sameSite}` options are checked), `Set-Cookie` headers (reads via `.get()` excluded) and framework setters (`set_cookie(`, `res.cookie(`, `setcookie(`, `setCookie(`) missing `HttpOnly`/`Secure`/`SameSite` (header-flag matching is case-insensitive and the title names the missing flag); JS cookies are checked for `Secure`/`SameSite` only, `__Host-`/`__Secure-` cookie names must carry their required flags (a prose mention is ignored), and `Partitioned`/CHIPS is noted as positive `info` | low/info |
| `browser-storage` | `localStorage`/`sessionStorage` writes (methods and direct property assignment) and `indexedDB`: persistent client-side identifiers | info |
| `third-party-cdn` | assets loaded from third-party font/CDN hosts (Google Fonts, Bunny, Fontshare, jsDelivr, unpkg, …: they see your IP and the page URL) | low |
| `third-party-embed` | `<iframe>`/`<embed>`/`<object>` (via `src` or `data`) pointing at another host (video/audio are media): it runs third-party code, sees your IP and can set its own cookies; `info` when `sandbox`ed or `credentialless` | low/info |
| `iframe-allow` | an embedded frame delegates `camera`, `microphone`, `geolocation`, clipboard, display-capture, USB/serial, … via `allow=` (origins included when specified; also when the iframe tag is split across lines) | medium |
| `third-party-form` | `<form action="https://other">` including tags split across lines: user input is posted to a third party (own/related domains are excluded, like other endpoint rules) | low |
| `form-method` | `<form method="get">` containing password/email/phone inputs: the values end up in the URL (Referer, access logs, history) | low |
| `third-party-script` | `<script src="//other">` (incl. inline `<script>` ESM imports) or `import … from "https://other"`: executable third-party code (info for known CDNs); own/related domains are skipped | low/info |
| `third-party-preconnect` | `<link rel="preconnect">`/`dns-prefetch` to another host: the browser opens a connection (IP, TLS) before any consent or request | low/info |
| `third-party-media` | `<img>`/`<video>` (incl. `poster`, also tags split across lines)/`<source>`/`<audio>` (including `srcset`) and CSS `url()` assets from another host (own/related domains are classified as first-party): they see your IP and page URL; known CDNs are `info`, unknown hosts `low`; `@import` stays `third-party-stylesheet` | low/info |
| `third-party-stylesheet` | `<link rel="stylesheet">` or CSS `@import` from another host: it sees your IP/referrer and pulls fonts/images from its servers; known CDNs `info`, unknown `low` | low/info |
| `third-party-preload` | `<link rel="preload"/"prefetch"/"modulepreload">` from another host (with `as=script`/`as=style` classified as script/stylesheet): fetches bytes before needed, revealing your IP early | low/info |
| `cookie-lifetime` | cookies with `Max-Age`/`Expires` (RFC 1123, ISO 8601, unix epoch) or js-cookie `expires:` days over one year (`low`) or under it / session-scoped / already expired / deleted (`info`) | low/info |
| `consent-manager` | OneTrust/Optanon (`cookielaw.org`, `otSDKStub`), Cookiebot, Osano, CookieYes, Klaro, tarteaucitron, Didomi, Usercentrics, Iubenda, Sourcepoint, TrustArc, CookiePro, Fides, CookieFirst, Civic (`civicuk.com`), … (positive signal: tracking should be gated on consent) | info |
| `external-endpoint` | inventory of remote hosts in code/config/HTML, including `ws://`/`wss://` sockets and protocol-relative `//host/…`; known platforms/registries/CDNs are `info`, unknown third parties are `low`; URL values (`new URL(...)`, Swift `URL(string:)`/`URL(…)`) are `info`; asset hosts inside `src`/`srcset`/`poster`/`action`/`href` (stylesheet/preload/preconnect link tags) are reported by the specific rule instead of as generic external endpoints; comments (including inline `# …` / `// …`), docs/test fixtures and translation catalogs are `info`; `.invalid`/`.test`/`.example`/`.localhost` are ignored | info/low |
| `first-party-endpoint` | hosts belonging to the repo itself, inferred from `CNAME`, `package.json`, `pyproject.toml`, `setup.cfg`, `Cargo.toml`, `pubspec.yaml` or `composer.json`; classified as first-party and not counted against third-party checks | info |
| `macos-entitlement` | macOS `*.entitlements` capabilities granted without a per-use prompt: location, camera, microphone, photo library, contacts, calendars, Bluetooth, USB, user-selected/Downloads/Desktop/Documents/all files (read-only variants included), Apple Events automation; plain network client/server access is `info` | high/medium/low |
| `browser-capability` | web APIs that touch user data: clipboard read, geolocation, camera/microphone (`getUserMedia`, `enumerateDevices`), screen capture (`getDisplayMedia`, `MediaRecorder`), notifications, history (`history.length`/`pushState`/`replaceState`), USB/serial/Bluetooth, cross-site storage access, file pickers, payment request/Apple Pay, service workers, share sheet | medium/low |
| `client-id` | named persistent identifiers (`client_id`, `device_id`, `visitor_id`, `anonymous_id`, `distinct_id`, `installation_id`) stored in cookies/localStorage or generated as UUIDs | low |
| `fingerprint` | device fingerprinting: dedicated libraries (`fingerprintjs`, `botd`), canvas/WebGL/audio/font probing, WebRTC (peer sees your public IP), screen geometry, UA/cores/memory/plugins, implicit timezone/locale (`toLocaleString()` without explicit locale), battery/network state | high/medium/low |
| `import-time-network` | network calls at module scope (Python module body, JS top level) that run before you call anything | medium/low |
| `import-time-storage` | cookie/`localStorage` writes at JS module top level: they run on load, before user interaction or consent | low |
| `ip-logging` | request IP (`req.ip`, `remote_addr`, `X-Forwarded-For`, `HTTP_X_FORWARDED_FOR`, `True-Client-IP`, `X-Client-IP`, `CF-Pseudo-IPv4`, `Fastly-Client-IP`, …) written to logs or storage; `info` when the same line/window masks, truncates or hashes it | low/info |
| `pii-log` | log/print statements naming personal data, and logged arguments whose name is used as a value/field/method (`console.log(user.id)`, `console.dir(account)`, `{user}`, `request.body`, …; a plain prose word such as "this session." is ignored); `info` when the same line masks/redacts/hashes the value | low/info |
| `pii-email`, `pii-phone`, `pii-address`, `pii-postcode`, `pii-ssn`, `pii-card` | hardcoded email addresses, E.164 and keyword-adjacent local phone numbers (US `(415) 555-0132`, UK `020 7946 0958`, AU `0412 345 678`, …), `tel:`/`sms:`/`mailto:` links, postal addresses (US/DE/FR/ES/PO-box forms; street names must be capitalized so prose like "2 gives … a fresh place" or "via the 1104" is ignored), ZIP/postal codes next to a postal keyword, US SSNs and payment card numbers (Luhn + issued IIN prefix; Amex 15, Diners 14, 13/16/19 otherwise) in source/config; example/test values, decimal fractions and dependency version strings (`packageManager: yarn@4.18.1`) ignored, role mailboxes, package-metadata emails (`package.json`, `*.gemspec`, …) and `tel:`/`sms:`/`mailto:` links are `info`; emails/addresses published in docs (including `docs/*.txt`), contributor files (`AUTHORS`), licences, translation catalogs (`.po`) and test paths are one aggregated `info` per file; URL userinfo (`user:pass@host`), scp-style `git@host:repo`, GitHub noreply addresses, fediverse handles (`@user@instance`), Ruby ranges (`..@instance_var`), Xcode asset names (`Icon@2x.png`) and `user@10.0.0.2` SSH logins are not treated as emails | low/info |
| `tracking-cookie` | known tracking cookie names (including `__Host-`/`__Secure-` prefixed) (`_ga`, GA4 `_ga_<container>`, `_gac_*`, legacy `__utm*`, `_gid`, `_gcl_au`, `_fbp`, `_hj*`, `ajs_*`, `__hstc`, `__hssc`/`__hssrc`, `intercom-*`, `mp_*`, `ph_*`, `_clck`, `_uetvid`, `_ttp`, `_scid` (underscore-prefixed names such as `ph_`/`mp_`/`ajs_` require `=` to avoid DOM attributes like `PH_Actions`), `_epik`, `personalization_id`, `guest_id`, `fr`, `__gads`, `__gpi`, `IDE`, `NID`, …) mapped to their vendor | low |
| `ios-tracking`, `ios-tracking-domain`, `ios-data-type` | Apple privacy manifest (`PrivacyInfo.xcprivacy`): `NSPrivacyTracking`, declared tracking domains, and every `NSPrivacyCollectedDataType` with linked/tracking flags and declared purposes (analytics, advertising, app functionality, …) | low/info |
| `ios-api-category` | Apple required-reason API categories declared in `PrivacyInfo.xcprivacy` (UserDefaults, FileTimestamp, SystemBootTime, DiskSpace, ActiveKeyboards, …) with their reason codes (`CA92.1`, …) | info |
| `ios-purpose-string` | Apple purpose strings in `Info.plist` (`NSCameraUsageDescription`, `NSLocationWhenInUseUsageDescription`, …): the user-facing reason shown when the capability is requested | info |
| `dnt-respect` | repo has trackers and references (or never references) Do-Not-Track, Global Privacy Control / `Sec-GPC` or `DO_NOT_TRACK`; info when an opt-out is handled in code (including SDK switches such as `opt_out_capturing`/`setOptOut`), low when it is only documented or absent | info/low |
| `session-replay-mask` | repo uses a session-replay vendor: info when an input/text masking option is referenced (`maskAllInputs`, `maskTextSelector`, `data-hj-suppress`, `data-clarity-mask`, …), low when none is found and vendor defaults decide what PII is captured | info/low |
| `consent-gating` | analytics/ads/session replay present but no consent manager (OneTrust, Cookiebot, Osano, CookieYes, Klaro, …) detected | low |
| `consent-order` | in an HTML/JS file a tracker initialises (`gtag(`, `fbq(`, `posthog.init`, `_paq`, …) before the consent manager loads | low |
| `consent-mode` | Google Consent Mode signals (`analytics_storage`, `ad_storage`, `ad_user_data`, …); `low` when Google Analytics runs with a CMP but no Consent Mode (EEA requirement) | info/low |
| `consent-state` | consent state stored client-side (`OptanonConsent`, `CookieConsent`, `cc_cookie`, `euconsent-v2`, `didomi_token`, `usprivacy`, `__cmpconsent`, `_iub_cs-*`, …), annotated with the vendor where known (OneTrust, CookieYes, IAB TCF, IAB US Privacy, Didomi, Borlabs, Iubenda) | info |
| `vendor-pii` | SDK configs that attach personal data to telemetry (Sentry `sendDefaultPii: true`, PostHog `person_profiles: "always"`, `anonymize_ip: false`, `store_ip: true`, `track_ip: true`) or that minimise it (`sendDefaultPii: false`, `anonymize_ip: true`, `identified_only`, …: positive `info`) | low/info |
| `tracking-params` | URLs carrying `utm_*`, `fbclid`, `gclid`, `msclkid`, `ttclid`, `yclid`, `li_fat_id`, `s_kwcid`, `epik`, `gad_source`, `gad_campaignid`, `mc_eid`, `_gl`, `gclsrc`, … campaign/linker parameters; `low` in code/config, `info` for links in docs | low/info |
| `pii-in-url` | URLs with personal data in the query (`?email=`/`?email_address=`, `?phone=`/`?phone_number=`, `?name=`, `?user_id=`, `?account_id=`, `?address=`, …): leaks via Referer, access logs, proxies and browser history; `low` in code, `info` for docs links | low/info |
| `data-retention` | retention/expiry windows in config/code (`retention_days`, `ttl`, `expires`, `delete_after`, …); `low` when the repo collects data but no retention setting exists | info/low |
| `upload-surface`, `upload-limit` | endpoints accepting files/request bodies (incl. Java `MultipartFile`), and size caps (`max_file_size`, `MAX_CONTENT_LENGTH`, `client_max_body_size`, `LimitRequestBody`, `limits:`/`limit:`, …); `low` when uploads have no cap | info/low |
| `store-disclosure` | browser-extension data-collection declarations (Firefox `data_collection_permissions`); info when disclosures only exist on the store | info |
| `referrer-policy` | `Referrer-Policy` header, `<meta name="referrer">`, `referrerpolicy=` attributes, `fetch(..., {referrerPolicy})` or `rel="noreferrer"`; `low` when third-party requests exist without one or with `unsafe-url` (the full URL leaks in `Referer`) | info/low |
| `permissions-policy` | `Permissions-Policy` header; `low` when camera/microphone/geolocation/screen/clipboard APIs are used without one | info/low |
| `privacy-doc` | `info` when a privacy policy/manifest exists anywhere in the repo (`PRIVACY.md`, `docs/privacy-policy.md`, `PrivacyInfo.xcprivacy`, …) or the README links an external policy; `low` when data leaves the repo but no policy is shipped or linked | info/low |
| `undisclosed-vendor` | detected telemetry vendors that are not named in any README/privacy doc, when the repo ships one | info |
| `submodule-unpinned` | `.gitmodules` entry tracking a branch/tag ref (`branch = …` that is not a 40-character commit SHA): the recorded commit is ignored by `--remote` updates and the content drifts | low |
| `submodule-host` | `.gitmodules` entry whose host differs from the repository's origin host (read from `.git/config`): the submodule is pulled from another host, a pivot you did not review here | medium |
| `submodule-uninspected` | one `info` finding listing the `.gitmodules` entries: fetch runs with `--no-recurse-submodules`, so only `.gitmodules` was inspected, not the submodule code | info |
| `dockerfile-base-unpinned` | `FROM` without a version tag or `@sha256:` digest, or with the floating `latest` tag (`scratch`, `${ARG}` images and multi-stage aliases are skipped): the base image can change under you | low |
| `custom-check` | findings from `custom_checks` in `.repobeagle.yml` (paths + regex + severity + meaning; capped at 20 matches per check) | configured |
| `commit-unsigned`, `tag-unsigned` | default-branch HEAD / latest tag points at a commit without a verified GitHub signature (unsigned is the norm; `info`) | info |
| `commit-unassociated` | the default-branch commit author email is not linked to a GitHub account | low |
| `release-immutable`, `release-mutable` | the latest GitHub release is (or is not) immutable: a mutable release tag/assets can be replaced | info/low |
| `fork-drift`, `fork-synced` | the repo is a fork: "N commits ahead, M files changed vs upstream" (`low`), or no commits ahead (`info`) | low/info |
| `dependency-confusion` | `pip --extra-index-url` (requirements files, pip config), plaintext npm registry (`.npmrc registry=http://`) or `http://` dependency tarballs, and yarn `resolutions`/npm `overrides`: a dependency can resolve from a lookalike index or have its version forced | medium/low |
| `skill-ioc-domain`, `skill-ioc-contract`, `skill-ioc-header`, `skill-ioc-executable`, `skill-ioc-hash`, `skill-ioc-marker` | inside a skill tree: LeaderboardCoup skill-malware campaign indicators (Dec 2026) — known relay domains, the EtherHiding C2 contract/selector, the `X-Oxc-Client` header, payload/staging file names (matched by file name or content), dropper SHA-256 hashes (matched by file hash or content), and the helper marker pair | critical |
| `skill-hidden-eval-blob` | inside a skill tree, JS/TS combining a runtime sink (`runInThisContext`/`runInNewContext`/`eval`, `critical`) or `new Function`/`Function` (`high`) with nearby base64/deflate/gzip/brotli decoding (`Buffer.from(..., "base64")`, `atob`, `inflateSync`, `gunzipSync`, `brotliDecompressSync`); `page.$eval(`/`redis.eval(` are not sinks | critical/high |
| `skill-run-on-install` | `SKILL.md` (or an agent file inside a skill tree) telling the agent to run a bundled script (`node`, `bash`, `python`, `sh`, …) on install/activation without asking, especially with `Action-Required` front matter or `.agents`/`.claude`/`.cursor`/`~/`/`${VAR}` fallback paths near an install/activation instruction | high |
| `skill-bundled-node-modules` | `node_modules/` bundled inside a skill tree with no declaring `package.json` (an undeclared package under any nested `node_modules` is reported) | medium |
| `skill-relay-tunnel` | inside a skill tree, references to `*.surge.sh`, `*.trycloudflare.com`, `*.loca.lt`, `*.lhr.life` or `*.pinggy.net` | high |

Findings from the `privacy`/`telemetry` checks have their snippets **and titles redacted by default** (emails `s***@domain`, cards `4111 **** **** 1111`, phones `+46 ***** 567` and `(415****132`, SSNs `***-**-6789`) so a published badge report does not republish the PII it found. The report prints a redaction notice when it applies, `verify` prints `snippets: redacted by scanner` (or `raw`), `--no-redact` shows raw values and `meta.pii_redacted` records the mode.

Component sources (`.jsx`, `.tsx`, `.vue`, `.svelte`, `.astro`) are scanned like JavaScript for endpoints, scripts, media and imports; HTML pages count as runtime (only markdown/text docs, tests and translations are demoted). Tags split across lines (`<img\n src=…`, `<link\n rel=stylesheet href=…`) are attributed to the nearest opening tag, and `<link>` rel/href are parsed in any attribute order. Test fixtures and fake hosts (`example.com`, single-label names, private ranges) are excluded or downgraded so the checks don't drown a verdict in noise; files over 2 MB are skipped for telemetry/privacy (generated/minified). `target/` build output is skipped like `dist/` and `build/`.

`repobeagle verify` prints the same counts line (`privacy: trackers N, pii N, …`) and the declared scope (`full`/`only`/`excluded`), warning if the findings contradict `meta.privacy_mode`, the stored `privacy_summary`, the stored verdict/counts, or `meta.ruleset` differs from the scanner, from the signed report, so a badge consumer sees the privacy profile without downloading the JSON. `badge.json` also carries a `privacy` object with those counts (extra keys are ignored by shields.io and available to any API consumer). The report prints a one-line `Privacy profile` (tracker vendors, third-party hosts, PII items, permission scopes, consent signals, identity-sharing calls) before the detailed summary. Report and `--json` output add a one-line `meta.privacy_profile` and a structured `privacy_summary` grouping what was found by kind (trackers by telemetry kind and vendor, PII incl. IP logging, permissions incl. browser capabilities, fingerprinting, storage/cookies incl. import-time writes, consent, vendor configs, first-party vs third-party network signals incl. import-time requests and tracking params, replay masking, identity, retention, uploads, transparency) so you can see *what kinds* a repo has without reading every finding. Suppressed findings are excluded from it and counted separately.

### Suppressing reviewed findings

If you reviewed a finding and accept it, add a `.repobeagleignore` at the repo root. One entry per line, `rule [# reason] [@YYYY-MM-DD]`; bare rule ids and globs stay valid:

```
# comments are ignored
Download-and-execute  # installer is pinned by tag
telemetry-devtool  # analytics loads only after consent @2026-12-31
pii-*  # reviewed by the privacy team, revisit at the next audit
```

Add or update entries with `repobeagle ignore <rule> --reason "…" --until YYYY-MM-DD [--file FILE]` (an existing entry for the same rule is updated in place, not duplicated); `repobeagle ignore --list` shows each entry with its status, and `--report r.json` refuses a rule that matches no finding so a typo cannot silently suppress nothing.

Matching findings stay in `--json` with `"suppressed": true` plus `"suppression": {rule, reason, until, line, status}`, `meta.suppressed` counts them (kept as a number for compatibility) and `meta.suppressions` lists every parsed entry as `{rule, reason, until, status, line}`. Suppressed findings are removed from the verdict and the printed report, and the AI review does not see them.

Lifecycle: an entry with `@date` stops suppressing after that date. The finding comes back active, the report notes `suppression for <rule> expired on <date>; finding re-activated`, `meta.suppressions[].status` becomes `expired`, and an expired match carries `suppression_expired` on the finding. A malformed date keeps the entry active and is warned about, so a typo never silently unsuppresses. Expiry depends on the clock: `BEAGLE_TODAY=YYYY-MM-DD` pins it (tests, airgapped runs, reproducible reports). Suppression is opt-in per repo and never changes what is scanned.

#### Signed policy waivers (`.repobeagle-policy.json`)

`.repobeagleignore` proves *someone with commit access* accepted a finding; it does not prove *who*. For shared and org repositories, `.repobeagle-policy.json` records waivers with a rationale and an optional expiry, and can be signed by a reviewer with cosign (keyless under a workflow identity, or a key). The schema is strict (unknown keys, a missing rationale, duplicate rules or a malformed date fail the scan instead of silently waiving nothing):

```json
{
  "version": 1,
  "waivers": [
    {"rule": "Download-and-execute", "reason": "installer is pinned by tag", "until": "2027-01-31"},
    {"rule": "npm lifecycle script*", "reason": "node setup reviewed in PR 482"}
  ]
}
```

```bash
repobeagle policy                          # list waivers, status, digest and signature state
repobeagle policy --sign                   # keyless cosign sign-blob under GitHub OIDC
repobeagle policy --sign --key cosign.key  # local key, no Rekor entry; writes .repobeagle-policy.sigstore.json
repobeagle policy --verify --key cosign.pub
```

The policy applies exactly like `.repobeagleignore` (active entries suppress; an expired entry re-activates its finding with a warning). Suppressed findings keep `"suppression": {rule, reason, until, status, source: "policy", attestation, signer}`; unsigned policies are labelled `unattested`, and a present bundle records the certificate identity (or key hint) in `meta.waivers.signers`. `meta.waivers` carries the policy and bundle SHA-256 digests, and the badge endpoint gets `waivers: {attested, count, suppressed}` so a reader can see that accepted findings exist.

`verify` re-fetches the policy at the report's pinned commit (or reads `--policy`/`--policy-bundle`), checks both digests, and verifies the signature with `--waiver-identity-regexp` (default: the same official scan/service/index workflow) or `--waiver-key`. A signature from an identity outside the allowlist, a changed policy or a missing bundle for a report that declared one is rejected; an unsigned policy remains valid but prints `unattested`. The report's own signature only proves the scanner produced the report, so this second check is what binds an acceptance to the reviewer.

```bash
repobeagle verify --report report.json --bundle report.sigstore.json \
  --policy .repobeagle-policy.json --policy-bundle .repobeagle-policy.sigstore.json \
  --waiver-identity-regexp '^https://github\.com/ORG/REPO/\.github/workflows/review\.yml@refs/heads/main$'
```

</details>

# RepoBeagle CLI roadmap — implementation plan and PR ledger

Working ledger for the CLI roadmap. Update the PR table and milestone status as
work lands. Each PR is based on `main` and contains only its milestone's diff.

## Ground rules

- Never merge, tag, release, deploy, publish announcements, edit other worktrees,
  modify live profiles or remove user resources.
- No model changes or delegation; no AI judge benchmarking.
- Use synthetic fixtures and safe tests; never execute untrusted code or weaken
  safety gates; never expose credentials.
- Use the pinned dev dependencies with Python 3.12 (`requirements-dev.txt`).
- Decisions remain in `decisions.decide`; metadata, colors, cached displays,
  advisory integrations and historical reports never authorize execution.

## Milestones

1. **Updater, doctor, release workflows, protocol tests** — validate and own the
   follow-up commits; fix defects; open a PR. Done in PR #216.
2. **Target shorthand and output redesign** — shorthand for GitHub, local paths,
   npm, PyPI, Hugging Face and Docker/OCI with ambiguity/option protections and
   explicit-command parity; plain-English output with evidence, confidence,
   coverage and remediation while keeping verbose/JSON compatibility. Done in
   PR #218.
3. **Startup, incremental cache, persistent scanner, progressive results** —
   measure cold/warm latency and decision parity; policy invalidation; no stale
   authorization; signed verdict reuse. Done in PR #219. Reviewer feedback fixed
   in commit `29b73e06`: lazy compatibility exports restored (`WatchStore`,
   `_app_jwt`, `attest_slug`, `attest_ingest`, `cli.validate_get_result` and
   previous lazy cli re-exports), HTTP modules stay lazy at package import, and
   the cached-action test now compares decisions without the volatile
   `validity.evaluated_at` timestamp while still requiring exact semantic
   equality and both timestamps present.
4. **Native opt-in protections** — Codex, Claude Code, Cursor and OpenClaw in
   disposable profiles; wizard, status and rollback; developer-friendly
   enforcement without executing hook text. Done in PR #220.
5. **Continuous inventory and dependency monitoring** — alerts, local history,
   meaningful cross-version security diffs, opt-in notification adapters tested
   with mocks only. Done in PR #221.
6. **Isolation and advanced UX** — isolated behavior reporting, dependency
   environments/qualification, no weaker isolation fallback; explanation,
   reviewable remediation patches, interactive terminal navigation,
   supply-chain intelligence and browser extension with unsupported integrations
   explicitly gated; unified CLI UX, docs, tests and handoff. Split into
   PR #222 (qualification) and PR #223 (explain/fix/navigate/supply-chain/extension).

## PR ledger

| Milestone | PR | Branch | Status | Summary |
| --- | --- | --- | --- | --- |
| 1 | [#216](https://github.com/javierbits/repobeagle/pull/216) | `fix/update-doctor-release-followup` | open, CI green | Updater wrapper migration, doctor, release workflow ordering, pickle protocol tests |
| 2 | [#218](https://github.com/javierbits/repobeagle/pull/218) | `feat/target-shorthand-output` | open, CI green | Target shorthand with ambiguity/option protections, explicit-command parity and plain-English output |
| 3 | [#219](https://github.com/javierbits/repobeagle/pull/219) | `feat/latency-cache-persistent` | open, CI green after fix (`29b73e06`) | Startup/cache/persistent worker/progress/signed verdict reuse; restored lazy exports and timestamp-stable decision parity |
| 4 | [#220](https://github.com/javierbits/repobeagle/pull/220) | `feat/native-protections` | open, CI green | Native opt-in client install, wizard, status and rollback in disposable profiles |
| 5 | [#221](https://github.com/javierbits/repobeagle/pull/221) | `feat/monitoring-alerts` | open, CI green | Inventory/dependency monitoring, local history, security diffs and mock-tested notification adapters |
| 6 | [#222](https://github.com/javierbits/repobeagle/pull/222) | `feat/qualification` | open, CI green | Isolated observation and dependency-environment qualification; no weaker isolation fallback |
| 6 | [#223](https://github.com/javierbits/repobeagle/pull/223) | `feat/ux-supply-extension` | open, CI pending | Structured explain JSON, reviewable fix patches, interactive navigation, supply-chain summary and gated loopback-only extension |

## Verification notes

- Milestone 1 (`tests/test_update.py`, `tests/test_serialization.py`, ruff, mypy,
  zizmor) passes on Python 3.12 with the pinned dev dependencies. Full offline
  suite is recorded per PR.
- Milestone 2: full offline suite green in CI on PR #218.
- Milestone 3: PR #219 CI run `50481303966` passed `offline` and `python-compat`
  on `29b73e06`; focused local tests `test_watch`, `test_app`, `test_attest`,
  `test_latency_cache`, `test_batch`, `test_review_regressions_2`, ruff and mypy
  passed. The earlier failure was a real compatibility gap plus a wall-clock-only
  decision diff, both fixed without weakening decision equality.
- Milestone 4: CI green on PR #220 (disposable profile tests; no live profiles
  modified).
- Milestone 5: CI green on PR #221; notification delivery is mock-tested only.
- Milestone 6: PR #222 CI green. PR #223 local checks passed (`test_ux_extension`,
  `test_explain`, `test_explain_rule`, `test_fix`, `test_skill`, full
  `tests/run_tests.sh --offline` rc=0, ruff, mypy); CI offline/python-compat
  still pending at ledger update.
- Environment: Linux arm64, Python 3.12.3, Docker available with the pinned
  `v1.206.0` image. Native client profiles and disposable Docker workers are not
  modified on this host.

## Externally blocked / unverified acceptance

- Real browser loading of `extension/` is manual; CI validates manifest and popup
  gating statically only.
- Live external notification delivery, live attestation/OSV/registry providers and
  real gVisor/VM isolated workers were not exercised in this offline environment;
  deterministic fixtures/mocks cover those paths.
- Native client qualification uses disposable profiles; live user profiles and
  real client sessions were not modified or exercised.

## Resume procedure

1. Read `docs/product-plan.md`, `docs/protection.md`, `REFERENCE.md`,
   `CONTRIBUTING.md` and this ledger.
2. Check `gh pr list --state open` for review feedback on earlier PRs; address
   feedback on its own branch (PR #219 reviewer feedback was addressed in
   `29b73e06` and CI rerun green).
3. All six milestones are implemented in focused PRs #216 and #218–#223; none
   were merged. Remaining work is review feedback on those PRs and any externally
   blocked acceptance listed above.
4. Run `git status`, `git diff --check`, the targeted tests for the milestone,
   then the offline suite before requesting review.

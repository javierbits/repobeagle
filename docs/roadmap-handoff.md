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
   coverage and remediation while keeping verbose/JSON compatibility.
3. **Startup, incremental cache, persistent scanner, progressive results** —
   measure cold/warm latency and decision parity; policy invalidation; no stale
   authorization; signed verdict reuse.
4. **Native opt-in protections** — Codex, Claude Code, Cursor and OpenClaw in
   disposable profiles; wizard, status and rollback; developer-friendly
   enforcement without executing hook text.
5. **Continuous inventory and dependency monitoring** — alerts, local history,
   meaningful cross-version security diffs, opt-in notification adapters tested
   with mocks only.
6. **Isolation and advanced UX** — isolated behavior reporting, dependency
   environments/qualification, no weaker isolation fallback; explanation,
   reviewable remediation patches, interactive terminal navigation,
   supply-chain intelligence and browser extension with unsupported integrations
   explicitly gated; unified CLI UX, docs, tests and handoff.

## PR ledger

| Milestone | PR | Branch | Status | Summary |
| --- | --- | --- | --- | --- |
| 1 | [#216](https://github.com/javierbits/repobeagle/pull/216) | `fix/update-doctor-release-followup` | open | Updater wrapper migration, doctor, release workflow ordering, pickle protocol tests |
| 2 | — | — | planned | Target shorthand and plain-English output |
| 3 | — | — | planned | Startup/cache/persistent scanner/progressive results |
| 4 | — | — | planned | Native client protection qualification |
| 5 | — | — | planned | Inventory/dependency monitoring and diffs |
| 6 | — | — | planned | Isolation reporting, remediation, TUI, supply chain, extension |

## Verification notes

- Milestone 1 (`tests/test_update.py`, `tests/test_serialization.py`, ruff, mypy,
  zizmor) passes on Python 3.12 with the pinned dev dependencies. Full offline
  suite is recorded per PR.
- Environment: Linux arm64, Python 3.12.3, Docker available with the pinned
  `v1.206.0` image. Native client profiles and disposable Docker workers are not
  modified on this host.

## Resume procedure

1. Read `docs/product-plan.md`, `docs/protection.md`, `REFERENCE.md`,
   `CONTRIBUTING.md` and this ledger.
2. Check `gh pr list --state open` for review feedback on earlier PRs; address
   feedback on its own branch.
3. Continue the next planned milestone from updated `origin/main`, keeping PRs
   focused. Record tests, risks and externally blocked acceptance per PR.
4. Run `git status`, `git diff --check`, the targeted tests for the milestone,
   then the offline suite before requesting review.

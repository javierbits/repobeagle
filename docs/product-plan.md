# RepoBeagle product implementation and handoff

Work began at c547d84, v1.205.1, on 2026-12-18. See the completion log below
for the current status and remaining acceptance checks.

## Goal and invariants

A developer or agent can ask about one action, inspect decisive evidence, consume
only verified bytes through supported bindings and discover changes later. Measure
the fraction of requested actions with an enforceable decision and verified handoff.
Report review, insufficient evidence, blocks, overrides and unbound operations separately.
Use local opt-in aggregate counts only. Avoid collecting source, URLs, paths or prompts.
Never optimise for the number of ALLOW outcomes.

Keep decisions.decide as the authority. Preserve BLOCK even with coverage gaps.
Metadata, legacy colors, cached displays, advisory integrations and historical reports
cannot authorize execution. Keep target policy separate from consumer policy. Preserve
raw findings, redaction and signed report bytes. Never run fixture code for validation.

## Implementation order and acceptance criteria

1. **Decision UX** in cli.py and report.py. Run scan on control-clean,
   control-oversize-only and trap-npm with --no-docker --no-trust --no-osv --consumer
   --action install. Put requested outcome, gaps and recovery before the risk color.
   Make zero coverage visible on advisory scans too. Keep exit codes 0/1/2/3/4 and
   machine contracts. Exercise head, CLI, MCP, CI and HTML with the same evidence.
2. **Benchmark** in tools and tests. Freeze labelled benign, trap, model, agent,
   incomplete and artifact cases. Record environment, versions, per-case expectations,
   actual outcomes and cold/warm wall time. Fail on missed expected rules or wrong
   authorizations. Grow an independently reviewed holdout split by upstream family.
   Targets are >=99% critical recall, <1% clean false alerts, zero incorrect allows
   on incomplete or mismatched bytes and 100% decision parity. Publish denominators.
3. **Warning quality**. Cluster historical findings by rule, relative file and
   normalized evidence. Investigate modeling_lfm3.py line 836 against pinned source,
   including a true-positive neighbor. Avoid filename exemptions. Separate severity
   from evidence strength and distinguish docs, tests and entry points. Collapse
   repeated display rows without suppressing underlying findings. Record regression
   fixtures before changing detector thresholds.
4. **Behaviour chains**. Use capability_graph.py entry points and bounded paths.
   Render source locations, capability, declared/inferred/observed status and gaps.
   Test lifecycle script to file to network, disconnected docs, cycles and truncation.
   Preserve provenance in JSON. Do not infer transmission from co-occurrence.
5. **Status and watch**. Aggregate LocalInventory by ecosystem and decision, highlight
   missing, changed, restricted and due items. Provide machine output and explicit
   integrity refresh. Test empty DB, mutation, multiple copies and unknown state.
   Reuse recheck/local-watch for ongoing alerts. No background process by default.
6. **Protection**. Generate inspectable integrations with protect. Support shell,
   package runners, GitHub Actions and MCP. Verify current host configuration contracts
   before adding native Claude Code, Codex, Cursor and OpenClaw hooks. Distinguish
   advice from blocking. Use a static executable, structured input, no shell eval,
   deny malformed requests, preserve existing user config and provide rollback.
   Test missing binaries, nonzero exits, noninteractive clients and alternate commands.
7. **Artifact binding**. Recheck T18–23 in implementation-tracker.csv. Follow get
   and run through npm_adapter, pypi_adapter, cargo_adapter, oci_adapter and runners.
   Exercise lock, platform, integrity, reconciliation, lease expiry, environment and
   revocation checks. Refuse floating fallback. Verify handoff under isolation with
   synthetic inert packages before qualifying a platform. Test private registries
   separately using scoped test credentials. Confirm Cargo output inspection, OCI
   layer order and multi-platform selection. Never claim unsupported paths are covered.
8. **Latency**. Profile CLI startup and cache hits separately. Reuse immutable facts
   with invalidation on content, policy, tool, parser, budget or ruleset change.
   Measure 30 samples on named hardware. Target p95 cached <100 ms, metadata <2 s,
   small repo <5 s, PR <3 s, unchanged inventory <1 s. Verify equal decisions cold
   and warm. Keep deadlines and partial reports visible.
9. **Public intelligence**. Extend index.py search and per-revision history with
   rule and capability changes, coverage and immutable report links. Compare adjacent
   snapshots, distinguish absent evidence from zero, escape untrusted text and keep
   historical reports immutable. Render locally into a temporary directory, exercise
   filtering and compare against fixtures before any separate deployment.
10. **Onboarding**. Lead README with scan/get/run/protect/status and a local
    demonstration. Retain deep links and detailed reference, sync agent skill,
    packaging and CLI help. Validate recipes, links and safety claims against runtime.

## Resume procedure

Use python3 -m repobeagle from checkout. Tests generally run as standalone Python
scripts. Run the tests named in the log plus test_safety_surfaces.py if present,
test_review_regressions.py, test_run.py, test_index.py and adapter suites. Record
host limitations separately from failures. Inspect git diff --check and untracked
files. Append evidence and exact next action for each incomplete item. Complete
local independent tasks while waiting for external infrastructure. For release,
review the diff, run CI on Linux/macOS, qualify pinned isolated runtimes and verify
published artifacts independently. Never mark unsupported hosts as enforced.

## Completion log

### Handoff checkpoint for the next agent

The branch incorporates main through e9db8d8. The index schedule is documented
in REFERENCE.md and tests/test_index.py includes both the upstream signing checks
and the new offline rebuild checks. No deployment or machine configuration changed.

| Workstream | Implemented and exercised | Remaining acceptance work |
| --- | --- | --- |
| 1. Decisions | Requested action comes first in CLI, HTML and Markdown. Consumer scan has --verbose. MCP accepts action, enforces consumer policy and returns the original digest and decision instead of recalculating from truncated findings. | Confirm parity on deployed service, hosted badge and real PR clients with full, changed and incomplete scopes. |
| 2. Benchmark | tools/bench.py runs 10 labelled fixtures and compares all seven decision signatures across cold and warm runs. CI retains benchmark.json. | Add a larger independent holdout. Include real historical incidents, verified mismatch cases and larger projects with per-family counts. |
| 3. Warnings | Repeated report fingerprints, duplicate display grouping and an informational classification for a narrow Python doctest import. Reproduced the Gitleaks generic-api-key match with v8.30.1. | Review the next repeated families, including chat-template-injection. Test comments, multiple lines, actual assignments and changed evidence before any broader downgrade. |
| 4. Behaviour | Bounded paths from the existing graph on console and HTML. Labels reflect evidence type and the weakest recorded edge confidence. Corrected command locations and reviewed 15 line changes in the two snapshots. | Add language-specific path precision tests and evaluate inferred edges with independent reviewers. Confidence labels are heuristic. |
| 5. Status | status, status --json and status --check combine decisions, active restriction codes, missing/modified copies and review deadlines. status_rows reads one consistent SQLite snapshot with three queries. | Test sustained watch with signed advisory rollovers and multi-user datasets on Linux and macOS. Existing local-watch remains opt-in. |
| 6. Protection | protect --out produces separate Claude Code, Codex, Cursor, OpenClaw, shell, MCP and read-only GitHub Actions templates. No existing client configuration is rewritten. | Test native hook installation, missing binaries, timeout and rollback in disposable client profiles. Require the GitHub check in a test repository. Review and advance the toolchain SHA after release. |
| 7. Packages | All resolved npm, PyPI and Cargo distributions are rehashed and reconciled before private preparation. Fixed SHA-512 blob reuse and Cargo dev-only traversal. Isolated launch is opt-in for one text-only distribution. | Strong runtime unavailable locally. Qualify actual isolated launches before recommending them. Multi-version npm dependency trees, multi-package launch, Cargo compilation, native modules and private registries remain unqualified. |
| 8. Latency | Inactive Gitleaks no longer delays default cache lookup. Cache version advanced. Inventory avoids repeated per-artifact SQL. | Cached process startup remains over budget. Profile imports and parser construction separately. Benchmark a persistent isolated process with per-request policy refresh and no cross-tenant mutable globals. Do not skip digest checks. |
| 9. Index | Offline rebuild, catalog.json, per-revision pages, rule/capability/destination search, coverage and adjacent scan changes. All 926 copied reports had working page and report paths. | Run browser accessibility and performance tests, verify signature bundles against expected publishers, validate retention and rollback, then coordinate a separate deployment. |
| 10. Onboarding | README has a fixture walk-through and five primary commands. REFERENCE.md holds detailed usage. docs/protection.md covers setup, rollback and limitations. Updated skill/SKILL.md. | Build the matching release image and wrapper before expecting container-side scanner changes. Check tags, links and release examples on supported platforms. |

### How to reproduce

Use the repository's pinned development dependencies. The following commands run
from the repository root. The full offline suite takes several minutes and runs
local synthetic fixtures. The live public test downloads bounded public artifacts
in temporary directories, without installation.

```bash
uv run --no-project --with-requirements requirements-dev.txt bash tests/run_tests.sh --offline
uv run --no-project --with-requirements requirements-dev.txt ruff check .
uv run --no-project --with-requirements requirements-dev.txt ruff format --check .
uv run --no-project --with-requirements requirements-dev.txt mypy
uv run --no-project --with-requirements requirements-dev.txt python tests/test_product.py
uv run --no-project --with-requirements requirements-dev.txt python tests/test_mcp_interop.py
python3 tools/gen_rule_registry.py --check
python3 tools/ruleset.py --check
python3 tools/bench.py --repeats 30 > /tmp/repobeagle-benchmark.json
python3 tools/bench.py --clusters public/results > /tmp/repobeagle-clusters.json
BEAGLE_LIVE_PUBLIC=1 python3 tests/test_release_live.py -v
git diff --check
```

The [recorded run](benchmark-linux-arm64.json) used Linux arm64 and Python 3.12.3.
It includes CLI startup, a fresh cache per fixture and 30 warm subprocesses per
fixture. OSV, trust and Docker were disabled. Semgrep, GuardDog and Bandit were
unavailable. The three critical cases were blocked, three clean fixtures had no
risk alerts, the coverage gap did not allow installation, and 300 warm rescans
matched all seven action decisions. Clean control median 153.30 ms, p95 169.07 ms.
These are regression results only. The sample does not establish population recall,
precision or a tenfold speedup. Separately, a synthetic 10,000-record SQLite inventory
took 38.1 ms median across ten in-process status reads, excluding file rehashing.

The dominant warning cluster contained 84 reports. The pinned source spot check
was jk797/LFM3-1.7B-MLX-oQ8e at 655f3e2413e451f59db953732f7b8e75c171f71b,
modeling_lfm3.py line 836. It was an import in a Python example. Other members
shared a displayed redacted snippet. This is not a blanket exemption for that file.

### Next acceptance run

1. Start with tests/test_release_live.py on a disposable Docker host that already
   has the approved image and runsc or Kata. Set BEAGLE_ISOLATION_IMAGE and
   BEAGLE_ISOLATION_IMAGE_DIGEST to the trusted worker repository and digest.
   Run `BEAGLE_LIVE_ISOLATION=1 python3 tests/test_release_live.py -v`. A skipped
   worker is an unmet requirement. The protocol case uses synthetic local stubs only.
2. Before production, independently review isolated_run.py, package extraction
   budgets and handoff authorization. Test refusal on changed bytes, runtime/image
   drift, revoked inventory, changed policy, expired lease, unsupported ABI,
   interrupted transport and a worker emitting excessive or malformed output.
   Confirm no container remains after cancellation. Verify recorded environment
   and subject identities using the installed CLI, with real disposable registry fixtures.
3. Reproduce npm is-number@7.0.0, PyPI wheel==0.45.1 and Cargo itoa 1.0.15
   preparation without execution. npm cowsay@1.6.0 was held because incompatible
   string-width versions need distinct installation paths. Implement lock-directed
   nesting before extending runtime support. Keep the existing refusal until then.
4. Exercise each client in docs/protection.md. Verify the actual host denies the
   synthetic direct acquisition, retains normal prompts and handles missing hooks.
   Test setup and removal without touching the operator's active profile. Keep MCP
   advisory and never evaluate command text supplied by a hook.
5. Before recommending isolated package execution, require an independently reviewed diff, clean pinned CI, matching
   worker and scanner images, native runtime and host acceptance, and rollback
   documentation. Isolated package execution remains experimental in v1.206.0.

### Verification checkpoint

The full offline suite exited 0 during development. After later edits, focused
runs passed for product (11 tests), HTML, MCP interoperability, local inventory,
review regressions, safety surfaces, acquisition and release assurance. Ruff lint
and format, mypy, registry generation checks, ruleset checks and git diff --check
passed. A locally built wheel imported successfully outside the checkout.
Run the entire offline suite again on the final integrated revision.

All six public acquisitions verified on the first run. On the repeat, five
verified and GitHub exhausted its anonymous API quota. The last fix preserves
transport errors during Git tree verification. A live retry now reports HTTP 403
for api.github.com and withholds the archive. Offline tests distinguish that case
from a mismatched commit, which remains held. Repeat the public test after quota
reset. Neither opt-in isolation test has passed on this host. Docker only offered
runc and no approved worker digest was configured. No client profiles were changed.

### Optional action judge

The scan-only `--consumer --judge` extension is opt-in. See the [request and
response contract](../REFERENCE.md#optional-action-judge). The scanner and
decision engine run before any model request. The only possible change is
REVIEW to BLOCK for the requested action. The existing intent and triage
passes are skipped in this mode. No model is bundled.

Run `python3 tests/test_judge.py` for the local protocol, cache, exit code,
privacy and rescan checks. Before recommending a particular model, compare
judged and unjudged reports on labelled held-out examples with a pinned model.
Track additional correct blocks, erroneous blocks, invalid responses and
latency per action. The loopback protocol tests do not establish model accuracy.

### Follow-up 1 · Update reliability and diagnostics

The v1.206.0 installer could export the previous image tag into its own upgrade.
The fix belongs in both the CLI and install.sh because the first upgrade runs
the old CLI against a newly pulled installer. Keep the compatibility test in
tests/test_update.py until those wrappers are retired. A versioned wrapper
must match the checkout before the installer migrates its pin. If Git cannot
fast-forward, resolve the checkout first. For an older installation that has
already updated the checkout, rerun ./install.sh and compare both version lines.

Verification sequence for the next maintainer

1. Run python3 tests/test_update.py, python3 tests/test_privacy.py and the
   offline suite. Run doctor with and without Docker, and inspect its JSON.
2. In a disposable checkout, start from v1.206.0 with a private BEAGLE_BIN
   and BEAGLE_HOME. Test the old wrapper against the next release. Check that
   the new CLI and image versions agree. Confirm the original Docker image
   remains available on failure. Use a disposable daemon for cleanup checks.
3. Main's self-scan now resolves the published toolchain tag. The tag scan
   depends on image build, signature and smoke test by digest. During release,
   confirm the main scan uses an existing release and the tag scan runs only
   after the new image succeeds. Verify the signed report, binaries and Docker
   image before marking a draft as latest.
4. The next CLI milestone is shorthand targets. Keep explicit scan commands
   stable and require identical requested actions, findings and exit codes.
   Include ambiguous local paths, private repositories and registry references.

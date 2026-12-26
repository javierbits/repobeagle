# RepoBeagle safety program — release notes, matrices and reference

This document records the safety implementation on top of baseline v1.205.1
(commit `bba5a3d`). It is the migration guide, support matrix,
storage/privacy/network reference and troubleshooting guide.

## Intentional compatibility changes

- Consumer mode (`--consumer`) now returns the versioned decision contract for every action
  (`download`, `extract`, `open`, `install`, `load`, `execute`, `inspect-isolated`). Legacy
  report-only output remains advisory and warns.
- `get` never promotes without an `ALLOW` decision for the requested action; verified bytes
  stay in private quarantine staging (`0700` directories, `0600`/`0400` files) until promoted.
- Package runner bindings (`repobeagle run -- npx/pipx/uvx/cargo/...`) refuse to fall back to
  the original floating command when a sealed offline artifact, prepared private environment,
  lockfile or supported isolation boundary is missing. Verified files are offered instead.
- `--trace` now denies container egress (`--network none`), mounts host inputs read-only, runs
  with a private disposable `/src` tmpfs, and captures strace on host-captured stderr.
- `inspect --isolated` is separate from `scan`; it refuses without a pinned worker image digest
  and a registered stronger isolation runtime (gVisor `runsc` or a VM runtime such as
  `kata-runtime`).
- Organization policy bundles use Ed25519 signatures and pinned trust roots; the legacy HMAC
  policy path remains for single-file trusted policy. Missing mandatory policy holds actions
  (`INSUFFICIENT`, `POLICY_MISSING`).
- Receipts are a distinct schema and separate signature bundle from signed reports/badges.
  Unsigned local history is informational and never verifies as authentic.
- `repobeagle on` adds an explicit default-on shim gate: generated `PATH` shims, marked shell
  startup blocks and native client hooks that defer to the shims. It is a guardrail, not a
  sandbox, and fails open unless `--strict` is set. `repobeagle off` removes our blocks and
  shims and rolls back hooks; drifted blocks are preserved with exit 1.
- The local inventory schema moves to v5 (additive `observations`, `observation_members`,
  `digest_evidence`). `verify-weight` opens the inventory read-only and never migrates it;
  an older binary refuses a v5 database instead of writing to it. Back up the inventory
  (`LocalInventory.backup_to`) before upgrading if you need to roll back.
- `assess_model_load` now fixes GGUF structure parsing (tensor count, ggml block sizes,
  aligned data start, trailing bytes) and reports `structure_not_inspected` for
  ONNX/Keras/savedmodel instead of raising; `get` results for real GGUF files can change.

## Migration guide

1. **Existing reports and badges**: existing report/badge verification is unchanged. Old
   schema versions remain display-only; authorization is unavailable for unknown versions.
2. **Policy files**: existing trusted policy JSON (`--policy-file`) continues to work. To move
   to an organization policy bundle, create a trust store outside scanned targets, sign a
   bundle with `LocalKeySigner`/`sign_bundle`, and pass `--org-policy`, `--org-trust`,
   `--org-policy-cache`, `--org-tenant`, `--org-audience`, `--org-project`,
   `--org-platform` (or `BEAGLE_ORG_*` environment variables). Add `--org-require-policy` to
   hold actions when the policy is missing or expired.
3. **Runner interception**: run package runners through `repobeagle run -- <command>`, enable
   the default-on shim gate with `repobeagle on`, or use the exported `shell.sh` wrappers
   below. `on` is the recommended path: shims classify, assess and exec the real tool, and
   the exported `shell.sh` wrappers (which refuse ordinary runs) should be removed first.
   Absolute paths, reset `PATH`s and direct external loaders remain outside interception;
   RepoBeagle never claims control of them.
4. **Receipts**: issue with `repobeagle receipt issue --key <ed25519-key> --report ... --out
   receipt.json --bundle receipt.bundle.json`; verify offline with `repobeagle receipt verify
   --offline --trust trust.json --bundle ...`. Publish the trust store out-of-band.
5. **Inventory**: `repobeagle inventory import <explicit files>` or `get --inventory` registers
   verified acquisitions. Use `list`, `show`, `forget`, `prune`; `forget` removes records only
   and never deletes files.
6. **Reassessment**: publish signed intelligence snapshots to a per-tenant
   `IntelligenceStore`, then run `repobeagle recheck --all --offline --snapshot-store <dir>
   --trust trust.json` or the foreground `repobeagle local-watch --once`.
7. **Rollback**: revert code and restore private state directories from backups. Inventory has
   `LocalInventory.backup_to`; intelligence/policy caches are atomically replaced files that
   can be restored by copying the prior file. Rollback of a policy bundle sequence is rejected
   by design; use a new higher sequence or restore the cache directory explicitly.

## Action and outcome matrix

| Action | Required evidence (built-in minimum) | Enforcement boundary |
|---|---|---|
| `download` | origin-transfer-policy, safe-staging, resource-budget, bounded-selection | Private quarantine only; no promotion without ALLOW |
| `extract` | container-supported, member-inventory, extract-plan | Fresh private extraction root |
| `open` | inventory, identity, verified-snapshot, editor-surface | Assessed workspace; repository code not run |
| `install` | inventory, identity, dependency-closure, bytes-verified, hooks-resolved, static-scanners, offline-consumption | Sealed offline set/private environment; no fresh resolution |
| `load` | inventory, identity, loader-config, model-assets, digest-reconciliation, structural-inspection, external-data-resolved | Named data-only loader; custom code prohibited |
| `execute` | inventory, identity, entry-point, runtime-identity, dependency-closure, static-checks, constrained-handoff, capabilities | Enforced runner lease or opt-in isolated observation |
| `inspect-isolated` | isolation-opt-in, sandbox-available, pinned-environment, bounded-inputs, network-policy, disposable-state | gVisor/VM runtime, pinned image digest, egress denied |

Outcomes are ordered: `BLOCK` > `INSUFFICIENT` > `REVIEW` > `ALLOW`. Non-waivable failures
include identity/integrity mismatch, missing required checks, invalid/expired policy,
prohibited capability and policy denial.

## Ecosystem support matrix

| Ecosystem | Enumeration | Structural inspection | Full integrity | Provenance | Enforceable consumption | Unsupported / held |
|---|---|---|---|---|---|---|
| npm (T19) | Registry packuments, lockfile drift | Tarball metadata, lifecycle hooks, bins, bundled/peer/optional, platform | SHA-512 SRI verified in quarantine | Registry metadata | `npx` bound only to sealed extracted bin; private cache/offline env | `pnpm dlx`, `yarn dlx`, `bunx` advisory with verified files offered; fresh resolution refused |
| PyPI (T20) | Normalized names, extras, markers, wheels/sdists | Wheel tags/platform/ABI, RECORD, entry points, metadata | SHA-256 index digest verified | Attestations reported when present; verification separate | `pipx run`/`uvx` bound to prepared private env | sdist-only/build-required and dynamic requirements held; no build hooks run |
| Cargo (T21) | Crate metadata, features, targets, build deps, lockfile | `.crate` Cargo.toml, build scripts, proc-macros, bins | SHA-256 checksum verified | Registry/lockfile checksums | `cargo install` only offline+locked with vendored sources; requires native output reinspection | git/dynamic sources, missing lock, missing toolchain, feature/target mismatches held |
| OCI (T22) | Manifest/index selection by platform, immutable digest | Config, runtime, layers, whiteouts, packages, ELF NEEDED | Manifest/config/layer SHA-256 and size checks | Signatures/attestations via referrers (unverified unless trusted verifier supplied); base provenance labels | Exact verified OCI layout export for explicit offline use | zstd/unknown media, foreign layers, missing base recorded; containers/daemons never started |
| Models (T11–T15) | HF/ModelScope/OpenFace immutable refs | GGUF/safetensors/ONNX/Keras/HDF5/SavedModel/opaque | Full/remote-prefix integrity scoped | Provider/LFS/git identities | Named data-only loader; custom code prohibited | Opaque formats and missing external data held |
| Local inventory (T26) | Explicit imports and verified acquisitions | SQLite fact sets keyed by digest | Each copy rehashed before match assertion | Receipt references | Record-only management; staged blob purge needs confirmation + reference check | No home-directory crawl or upload |

## Runner support matrix

| Runner | Bound command | Requirements | Refusal behavior |
|---|---|---|---|
| `npx` | `node <sealed-bin> <user args>` | Sealed npm offline set with extracted bin; exact version match; options that change resolution rejected | Refuses with verified files offered; never runs original floating `npx` |
| `pnpm dlx` / `yarn dlx` / `bunx` | — | Manager can re-resolve dependencies | Advisory refusal; verified files offered |
| `pipx run` / `uvx` | `python <private-bin> <user args>` | Prepared private environment from sealed wheels; isolated HOME/cache; offline env | Refuses missing env/version mismatch/ambiguous options |
| `cargo install` | `cargo install --offline --locked --root <private> [--version/--features/--target] <crate>` | Supported toolchain, locked resolution, prepared vendor config, private root | Refuses missing lock/toolchain/vendor, dynamic sources; requires reinspection |
| `hf download` / `modelscope download` / `openface pull` | Routed to `repobeagle get` verified acquisition | Verified acquisition snapshot / signed metadata | Never runs original floating downloader |
| Arbitrary command with `--repo` | Original argv | Explicit `--repo` is advisory only | Scanned repo is advisory; command boundaries are not bound |

## Storage, retention, backup and privacy

- **Private state** (`$XDG_STATE_HOME/repobeagle`, fallback `~/.local/state/repobeagle`):
  acquisition `Store`, `local_inventory.py` SQLite database, `intelligence/` snapshots,
  `org-policy/<tenant>/policy.json`, `local-watch-state.json`, and `shims/` (manifest with
  paths only, capped `log.ndjson` of non-ALLOW decisions with redacted subjects, and
  pending verification records). Directories `0700`; database, WAL/SHM, lock, snapshot,
  policy, receipt, watch-state and shim files `0600`.
- **Disposable cache** (`$XDG_CACHE_HOME/repobeagle`): whole-tree scan results and
  `incremental/facts.sqlite3`. Safe to delete; never contains raw credential material beyond
  what the scan report already holds.
- **macOS inventory**: `~/Library/Application Support/Repobeagle/inventory.sqlite3` (documented
  and distinct from disposable cache).
- **Retention**: `inventory forget` removes records only; `prune` removes missing/stale records
  (and with `--purge-staged --yes` only unreferenced staged blobs inside `--store-dir`);
  files outside staged storage are never deleted. `disk_usage()` reports database/WAL sizes.
- **Backup/restore**: `LocalInventory.backup_to(path)` uses SQLite backup API; restore by
  copying the backup over a closed database path. Intelligence/policy/watch state are atomic
  JSON files; back up the state directory.
- **Privacy**: no telemetry; no automatic home-directory crawl; inventory is local-only and
  never uploaded. `export_redacted` omits private paths. Public reports stay redacted and
  external notifications are off by default. The shim gate logs only non-ALLOW decisions
  locally, never sends them, and reads `BEAGLE_APPROVE` from the local environment only.

## Network destinations

- Scan fetch: target git host; optional OSV (`osv.dev`) and GitHub trust metadata; explicitly
  disabled with `--no-osv`/`--no-trust`/`--offline-vulnerabilities`.
- Package/model/OCI acquisition: configured registry hosts through the validated transport
  policy; credentials are host-scoped; redirects are validated.
- `receipt verify --offline`, `recheck --offline` and `inspect` metadata paths perform no
  network access; offline receipt verification never installs cosign or invokes a subprocess.
- `local-watch` notifications are disabled by default; when enabled they require explicit
  configuration, an allowlisted public HTTPS destination and explicit authorization.
- Organization policy caches are local; policy bundles are read from paths outside scanned
  targets.

## Signed receipt trust and troubleshooting

- Trust roots must be pinned locally (`--trust`); unknown signer, revoked root, expired key,
  rotated key after rotation, expired receipt/key, stale policy, obsolete parser, expired
  waiver and modified mutable files are reported separately in the verification result.
- `receipt verify` exit codes: `0` valid, `1` invalid/not matching/expired/missing sidecar,
  `2` unavailable verifier or missing trust store.
- Offline freshness that cannot be established (missing expiry) is explicitly reported as
  `freshness.status = "unknown"` with `freshness_unknown`.
- Troubleshooting: if `get` returns `INSUFFICIENT`, read `missing_checks`; if `run` refuses,
  check offered verified files and missing sealed/lock/private-env inputs; if `inspect
  --isolated` is unsupported, register gVisor `runsc`/VM runtime and set
  `BEAGLE_ISOLATION_IMAGE_DIGEST`; if org policy holds, inspect `meta.policy.diagnostics` and
  cache freshness (`--org-offline-grace`).
- `repobeagle receipt verify --offline` never falls back to online verification; use pinned
  trust and reissue receipts before expiry.

## Shell edits, opt-in wrappers and CI templates

`repobeagle on` is the explicit way RepoBeagle edits shells. It appends one marker block
(`# >>> repobeagle shims >>>` / `# <<< repobeagle shims <<<`) to bash (`~/.bashrc` plus
`~/.bash_profile` if present, else `~/.profile`), zsh (`~/.zshrc`, `~/.zprofile`) and fish
(`~/.config/fish/conf.d/repobeagle.fish`). The block sources `env.sh` only when readable.
Symlinked dotfiles are refused, and no rc files are edited when `CI` is set. `repobeagle off`
removes only our block (preserving later user edits), tells open shells to run `hash -r`, and
preserves a drifted block with exit 1. Manual removal is deleting that block and
`<state>/shims/`; see `docs/protection.md`.

Exported `protect --out` `shell.sh` wrappers remain available, but they route runners through
consumer mode and refuse ordinary runs when the sealed path is not bound. Prefer `on` for
shimmed tools and remove exported wrappers before enabling it.

```sh
# Opt-in shell aliases (install explicitly; prefer `repobeagle on` over these)
alias npx='repobeagle run -- npx'
alias pipx='repobeagle run -- pipx'
alias uvx='repobeagle run -- uvx'
alias cargo='repobeagle run -- cargo'
alias hf='repobeagle run -- hf'
alias modelscope='repobeagle run -- modelscope'
```

```yaml
# CI template: consumer decision under a signed organization policy (pin your own refs)
- name: RepoBeagle consumer gate
  run: |
    repobeagle scan "$TARGET" --consumer --action install \
      --org-policy "$ORG_POLICY" --org-trust "$ORG_TRUST" \
      --org-policy-cache "$RUNNER_TEMP/org-policy" \
      --org-tenant "$ORG_TENANT" --org-audience ci --org-project "$PROJECT" \
      --org-platform linux/amd64 --org-require-policy \
      --json report.json
- name: Verify signed receipt offline
  run: |
    repobeagle receipt verify receipt.json --bundle receipt.bundle.json \
      --trust trust.json --offline --action install
```

`repobeagle init` still generates the reusable workflow; add the organization policy inputs
and receipt steps for your runner. MCP clients can call the read-only `evaluate` tool (returns
decision, exact digest, scope, policy digest and remediation); `request_state_change` requires
an independent `BEAGLE_AGENT_AUTH_TOKEN` and still never executes target code.

## Security hardening summary

- Execution authorization comes from the shared decision engine using sealed manifests,
  completed inspection events, offline consumption and current policy. `--force` cannot
  override consumer decisions, and consumer dry-run uses the same authorization plan as
  real execution.
- Acquisition checks require actual events/results (static scanners, offline consumption,
  container/member/extraction checks, bounded selection and transfer policy), not integrity
  verification alone. Package acquisition seals independent static-scan, capability,
  offline-consumption and runtime-binding events bound to the artifact digest.
- Cached organization policies revalidate signature, trust roots, revocation/rotation,
  scope, versions and freshness on every read; failed verification holds instead of keeping
  stale authority.
- `batch` propagates consumer mode/action, aggregates decision outcomes and returns the
  decision exit code (`BLOCK` 2, `INSUFFICIENT` 3, `REVIEW` 1).
- Receipt issuance validates report schema/version, operation status, cross-field identity
  consistency, action/artifact/manifest/policy agreement and acquired-blob evidence.
  Offline authorization requires fresh, valid, trusted, enforced scanner-report `ALLOW`
  with an authoritative decision; signatures alone do not authorize.
- Shared acquisition validation reconciles request, identity, manifest digest, selection,
  decision table and policy for model and package ecosystems, and rejects malformed or
  contradictory evidence before signing or execution.
- Staged retrieval rehashes every required blob against its immutable manifest digest,
  rejects unresolved gaps and identity mismatches, preserves operational flags and
  selection, and refuses promotion or receipts on integrity/provenance failures.
- Reassessment persists independent, action-scoped restrictions with optimistic concurrency
  and schema migration; registration may tighten but never relax restrictions. Fresh
  inspection evidence must match artifact/action/policy and be newer than the restriction.
- Git content uses streaming Git object hashes and raw SHA-256 storage IDs; GitHub archives
  are reconciled against the commit and recursive tree. Mixed Git/LFS, truncation, links,
  submodules, provider transformations and oversized expansions fail closed.
- Isolation qualification requires a stronger runtime (gVisor/Kata), a full matching sha256
  image pin, explicit `network: none` evidence, successful target execution and independently
  verified cleanup; weaker fallbacks are reported truthfully and never accepted.
- Shared transport disables automatic redirects, validates every hop, scopes credentials to
  the exact origin and strips authorization headers on origin transitions.
- Bound package/model runners require sealed artifacts, minimal environments, complete leases
  bound to argv/environment/runtime identity, and refuse floating fallbacks while offering
  verified files.
- MCP `evaluate` is read-only; `request_state_change` requires an independent
  `BEAGLE_AGENT_AUTH_TOKEN` and never executes target code.

## Follow-up qualification on Linux arm64

This section records packaging, cache, isolation and live-integration qualification results
on Linux arm64.

### Git and content identity

Ordinary Git blobs use a streaming Git object hash over the length-prefixed blob and a
separate raw SHA-256 storage ID. Staged verification checks both. Git SHA-1 identifies
the upstream object and inherits SHA-1 collision limitations. It is not a signature.
The get-result receipt binds the manifest and the aggregate path/raw-digest inventory
in observed_integrity.acquired_content_digest. Mixed Git/LFS, same-size mutation,
offline staged retrieval and receipt authorization passed.

GitHub archives are compared to the commit and recursive tree returned by GitHub over
HTTPS, including paths, regular file types, executable flags, sizes and blob IDs.
The finalized manifest records tree_oid and the raw archive digest. Trust in GitHub's
commit-to-tree mapping is required. This does not authenticate the publisher. Truncated
trees, links, submodules, extra or absent members, provider transformations and archives
expanding beyond the smaller of the requested limit and 256 MiB fail closed.
Non-GitHub archive downloads remain unsupported.

### Production scan cache

Local host scan uses FactCache on a whole-result miss for path/text-only agent rules.
Keys cover decoded input, relative path, stable workspace, policy, workspace packages,
file limit, Python and rule/core code. Findings may include snippets. The SQLite cache
is local under XDG_CACHE_HOME/repobeagle/incremental or ~/.cache/repobeagle/incremental.
Use separate private cache roots for tenants. --no-cache bypasses reuse. Project-level
checks and live policy/advisory stages remain separate. No SQLite mount is passed to
the untrusted container. Graph-level recomputation remains conservative.

Run `BEAGLE_BENCH_50K=1 python3 tests/test_scan_facts.py`. One Linux arm64 run
measured the production agent rule pass, excluding external tools and network work.

| Scenario | Seconds | Hits | Misses | Uncached seconds |
|---|---:|---:|---:|---:|
| Cold | 19.069 | 0 | 50,000 | — |
| Warm | 9.370 | 50,000 | 0 | — |
| 12 edits | 8.862 | 49,988 | 12 | 14.422 |
| Rename and deletion | 8.792 | 49,998 | 1 | 14.673 |
| Shared config change | 18.475 | 0 | 50,000 | 14.198 |

Cold and warm output matched. Edited, moved and config-changed outputs matched their
uncached controls. A two-file CLI scan also verified one hit after one edit and cache
bypass. Cold writes and broad invalidation have measurable overhead.

### Packaging and isolation qualification

| Check | Result |
|---|---|
| Linux arm64 Python source with -S | Fast local scan passed |
| uv build --wheel and fresh venv install | Fast scan passed outside checkout |
| PyInstaller one-file binary | Fast scan passed outside checkout |
| Dockerfile image | Built using local layer cache. Fast scan passed with read-only root, no network, dropped capabilities, no-new-privileges and tmpfs |
| CLI Docker scanner | Fast scan passed through the normal Docker path |
| Bubblewrap | Network namespace setup failed with RTM_NEWADDR permission denied |
| KVM | /dev/kvm exists, open denied |
| gVisor and Kata | No registered worker. Opt-in observation skipped. Explicit runc refused and configured digest bound to Docker image in simulated tests |
| macOS, Windows, other architectures | Unqualified here |

These smoke checks use an inert Python file. Full tool coverage, upgrade/rollback,
platform signing and isolated package execution are separate release checks.
Run `BEAGLE_LIVE_ISOLATION=1 python3 tests/test_release_live.py -v` with the
scanner image available via BEAGLE_IMAGE, a registered runsc/Kata worker and
BEAGLE_ISOLATION_IMAGE plus BEAGLE_ISOLATION_IMAGE_DIGEST set to a matching
registry digest. Treat a skipped worker as unqualified.

### Live integrations and audit

`BEAGLE_LIVE_PUBLIC=1 python3 tests/test_release_live.py -v` verified acquisition
into temporary quarantine from GitHub, Hugging Face, npm, PyPI, Cargo and Docker Hub.
No installation, promotion or target execution occurred. Live testing corrected the
Hugging Face model URL, OCI challenge header casing and omitted Git ref handling.
A GitHub get-result also issued a signed receipt. Private registries, ModelScope,
OpenFace and external notification destinations remain unqualified.
`python3 tests/test_release_assurance.py -v` exercised a controlled loopback HTTP
receiver with a substituted test destination, preserving production destination checks.
No external notification was sent.

The verifier rejects noncanonical sign bits and points outside the nonidentity
prime-order subgroup. RFC 8032 cases 1 and 2, malformed signatures and JSON, and
differential checks against cryptography 41.0.7 passed. See the
[cryptographic audit](crypto-audit.md). Independent cryptographic review is outstanding.

## Limitations and outstanding risks

- Runtime-only payloads, obfuscated logic, binary internals and weight tensor payloads remain
  outside static inspection. A quiet isolated observation never proves safety and can increase
  risk.
- Optional Fickling adapter, zstd OCI layers, foreign layers and restricted worker execution
  for deeper HDF5 traversal remain unsupported/held with explicit reasons.
- Org policy signatures use Ed25519 pure-stdlib implementation verified against RFC 8032 and
  canonical test vectors; an external review of the canonicalization/signing code is still
  recommended before high-assurance deployment.
- `ruff`, `mypy`, `shellcheck`, `semgrep`, `bandit` were not installed in this environment;
  checks relied on `py_compile`, `tools/ruleset.py --check`, generated registry check and the
  Python test suite.
- Gate/batch/org/audit/index/app/serve/MCP consume the same decision contract and org policy
  via shared resolution/environment propagation; deep per-request policy overrides for
  long-running service tenants require deploying separate processes/tenant state roots.

## Test coverage and evidence

Area-to-test map:

| Area | Module(s) | Test file(s) |
|---|---|---|
| Artifacts, capability graph, dependencies and sources | `artifacts.py`, `capability_graph.py`, `dependencies.py`, `sources.py`, `acquire.py`, `store.py` | `test_artifacts.py`, `test_capability_graph.py`, `test_dependency_graph.py`, `test_acquire.py`, `test_get_model.py` |
| npm | `npm_adapter.py` | `test_npm_acquire.py` |
| PyPI | `pypi_adapter.py` | `test_pypi_acquire.py` |
| Cargo | `cargo_adapter.py` | `test_cargo_acquire.py` |
| OCI | `oci_adapter.py` | `test_oci_acquire.py` |
| Enforced runners and isolated execution | `runners.py`, `scanners.py` trace, `cli.py` run/inspect | `test_runner_binding.py`, `test_run.py`, `test_trace.py`, `test_mcp_launchers.py` |
| Incremental cache and scheduler | `cachefacts.py`, `scheduler.py` | `test_incremental.py`, `test_cache.py`, `test_batch.py`, `test_deadline.py`, `test_determinism.py` |
| Receipts | `receipts.py`, `docs/receipt-test-vectors.json` | `test_receipts.py` |
| Local inventory | `local_inventory.py` | `test_local_inventory.py` |
| Reassessment and local watch | `intelligence.py`, `recheck.py`, `local_watch.py` | `test_recheck.py`, `test_local_watch.py` |
| Organization policy and MCP | `org_policy.py`, policy/decisions/CLI/MCP integration | `test_org_policy.py`, `test_policy_context.py`, `test_mcp_interop.py` |
| Release notes and support matrix | docs/release notes/support matrix | full affected suite + `py_compile` + ruleset/registry checks |

Generated examples and canonical vectors: `docs/receipt-test-vectors.json` (Ed25519 canonical
receipt vector), `schemas/*.json` (typed contracts/policy/report schemas), and the synthetic
fixtures built inside each new test (`test_npm_acquire.py`, `test_pypi_acquire.py`,
`test_cargo_acquire.py`, `test_oci_acquire.py`, `test_incremental.py`, `test_receipts.py`,
`test_local_inventory.py`, `test_recheck.py`, `test_local_watch.py`, `test_org_policy.py`).

Before/after benchmark samples (local, this machine): 50,000-file incremental synthetic pass
~1.25 s initial, 12 leaf edits reused 49,988 facts; batch scheduler starts at 2 concurrent
workers and adapts up to `--jobs`; OCI second image reused the unchanged base layer with one
cache hit and one changed-layer miss. Timings are environment-dependent and recorded in test
output only (no telemetry).

Covered here: Linux arm64 packaging (wheel, one-file binary, hardened image and normal Docker
scanner), Docker-backed fast scans, public acquisition from GitHub/Hugging Face/npm/PyPI/Cargo/
Docker Hub, the 50,000-file production rule-cache benchmark, and a controlled loopback
notification receiver. Remaining uncovered/limited branches: gVisor/Kata/VM isolation,
Bubblewrap/KVM (permission/runtime unavailable on this host), macOS/Windows/other architectures,
private registries and ModelScope/OpenFace, real external notification destinations, Cargo
compiler invocation (explicitly prohibited in static tests), real cosign/tlog verification
(distinct existing signed-report workflow retained), HDF5 deeper worker traversal, and
zstd/foreign OCI layers.

State which ecosystem paths actually enforce inspected bytes: `get` quarantine verification and
promotion decisions, sealed npm `npx` bin binding, prepared PyPI private environment binding,
offline+locked Cargo vendor binding with required native-output reinspection, verified OCI
layout export, verified model acquisition routing in `run`, receipt/offline verification,
local inventory copy verification and policy-gated consumer decisions. Advisory-only paths:
`pnpm dlx`/`yarn dlx`/`bunx`, arbitrary commands with `--repo`, static inspection of unsupported
formats, and direct external loaders outside opt-in wrappers.

Outstanding risks: independent external security review of the pure-Python Ed25519/
canonicalization implementation; stronger isolation runtimes and non-Linux hosts remain
unqualified; private/authenticated integrations and real external notifications remain
unqualified; and deployment-level tenant isolation is still required for long-running
multi-tenant services.

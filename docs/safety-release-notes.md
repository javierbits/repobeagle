# RepoBeagle safety program — release notes, matrices and review packet

This document records the T16–T29 safety implementation on top of baseline v1.205.1
(commit `bba5a3d` / working tree `04f5dff`). It is the migration guide, support matrix,
storage/privacy/network reference, troubleshooting guide and final independent-review packet.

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

## Migration guide

1. **Existing reports and badges**: existing report/badge verification is unchanged. Old
   schema versions remain display-only; authorization is unavailable for unknown versions.
2. **Policy files**: existing trusted policy JSON (`--policy-file`) continues to work. To move
   to an organization policy bundle, create a trust store outside scanned targets, sign a
   bundle with `LocalKeySigner`/`sign_bundle`, and pass `--org-policy`, `--org-trust`,
   `--org-policy-cache`, `--org-tenant`, `--org-audience`, `--org-project`,
   `--org-platform` (or `BEAGLE_ORG_*` environment variables). Add `--org-require-policy` to
   hold actions when the policy is missing or expired.
3. **Runner interception**: run package runners through `repobeagle run -- <command>` or the
   opt-in shell wrappers below. Direct CLI invocations outside RepoBeagle cannot be
   intercepted without an opt-in wrapper/alias; RepoBeagle never claims control of direct
   external loaders.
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
  `org-policy/<tenant>/policy.json`, `local-watch-state.json`. Directories `0700`; database,
  WAL/SHM, lock, snapshot, policy, receipt and watch-state files `0600`.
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
  external notifications are off by default.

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

## Opt-in shell wrappers and CI templates

```sh
# Opt-in shell aliases (the user must install these explicitly; RepoBeagle does not edit shells)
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

## Independent review remediation (post-review)

Codex review of the T16–T29 tree returned NO-GO and identified reproduced production failures. Fixed in this tree with `tests/test_review_regressions.py`:

- Execution authorization is derived by the shared decision engine from sealed manifest, completed inspection events, offline consumption and current policy; hardcoded ALLOW decisions/leases were removed from model and package runner paths. `run --consumer` is accepted and emits structured results/refusals; `--force` cannot override consumer decisions.
- Acquisition checks (`static-scanners`, `static-checks`, `offline-consumption`, container/member/extraction checks, bounded selection, transfer policy) now require actual events/results rather than integrity verification alone.
- Cached organization policies revalidate signature, current trust roots, revocation/rotation, scope, versions and freshness on every read; unauthenticated cache use is held. Explicit bundle verification failures hold instead of keeping stale authority.
- `batch` propagates consumer mode/action, aggregates decision outcomes and returns the decision exit code (BLOCK 2, INSUFFICIENT 3, REVIEW 1) instead of GREEN/0.
- Receipt issuance derives result/enforcement/policy from report decisions, rejects missing or conflicting evidence, extracts tool version strings separately from timing floats, and handles genuine consumer BLOCK reports.
- OCI registry now uses the shared `fetch()` transport contract; production acquisition runs `inspect_layers`; layout export is gated on an explicit `extract` ALLOW decision.
- npm/pypi/cargo production acquisition and sealing run `reconcile_tarball`/`reconcile_wheel`/`reconcile_crate`; sealing import/`NpmRef.spec` crashes fixed.
- `get` accepts documented `github.com/owner/project` and Git URL forms, resolves immutable commits and preflights archives.
- Failed isolated observation reports separate runtime-start, instrumentation-ready, target-executed, observation-complete and cleanup states; container startup failures are failed/incomplete.
- Inventory stores manifest identity plus per-component digests/locations, and separates `requested_action` from outcome `current_action`. Reassessment no longer restores ALLOW from INSUFFICIENT/unknown without new evidence; cached intelligence without pinned trust is unauthenticated; runner execution checks managed-launch revocations.
- All T16–T28 tests and the new review regression test are registered in `tests/run_tests.sh`.

Still open after this remediation: T24's `FactCache` remains a standalone/OCI/model cache and is not yet wired into ordinary `scan` rule execution (production cold/warm/edit benchmark outstanding), and supported-host isolation/packaging qualification (Docker/gVisor/VM, wheel/binary/image installs, live registries) has not been run. Tracker marks T24 and T29 as `partial` accordingly.

## Second independent review remediation (post-review pass 2)

Second Codex review returned NO-GO with B1-B11. Fixed and covered by `tests/test_review_regressions_2.py` (registered in `tests/run_tests.sh`):

- B1/B6: consumer `run` enforces action matching, refuses arbitrary commands without a supported non-advisory binding, requires execute authorization for host commands, and consumer dry-run uses the same authorization plan as real execution.
- B2/H6: reassessment preserves `BLOCK`, `REVIEW`, `INSUFFICIENT` and legacy `UNKNOWN` restrictions without fresh inspection evidence (only explicit fresh inspection or a matching withdrawn advisory can lift REVIEW); managed launch revocations are consulted before package execution.
- B3: multi-component inventory rehashes each component against its own digest during checks/reassessment; purge reference counting includes components, revalidates references under the write lock immediately before unlink, and protects shared shards.
- B4: receipt issuance rejects conflicting origin/revision/action/artifact/manifest/policy identities, enforces exact sha256/sha512 digest lengths, separates receipt source (`scanner_report` vs `manual_attestation`), and offline authorization requires established fresh validity (unknown freshness is not authorized).
- B5: shared transport supports explicit auth-challenge status handling and caller authorization scoped to the originating host; OCI bearer challenge/token retry is tested with the production `Transport`.
- B7: package sealing records independent `static_scan`, `capability_analysis`, `offline_consumption` and `runtime_binding` events bound to the artifact digest; execute decisions require each separately; model runner no longer fabricates unconditional download checks and delegates enforcement to `get`.
- B8: bound package execution uses an explicit minimal environment (host secrets excluded), advisory bindings never execute, `execute_bound` no longer retries without the prepared environment, and package acquisition propagates the effective policy.
- B9: model runner preserves selected files (`--select`) and revision; destination flags are rejected explicitly with separate-promotion guidance instead of being dropped.
- B10: observed-only content is returned in `staged` state with an explicit `observed_only` gap, not `verified`; non-GitHub Git archive acquisition is refused and GitHub archives remain explicitly observed-only (content reconciliation against the pinned Git tree remains outstanding).
- B11: isolated observation distinguishes runtime start, instrumentation readiness, intended target execution, observation completeness and independently verified container absence; cleanup is checked via post-run container lookup.

Remaining partial areas: T24 production scan FactCache wiring, Git archive content reconciliation against pinned Git tree, live supported-host Docker/gVisor/VM and packaging qualification, live registries/notifications, and independent review of the custom Ed25519 implementation. Tracker statuses reflect these limits.

## Third independent review remediation (post-review pass 3)

Third Codex review returned NO-GO with C1–C3, H1–H5 and an architectural transport concern. Fixed and covered by `tests/test_review_regressions_2.py`:

- C1: receipt authorization is now distinct from signature validity/trust/freshness/evidence; `authorized` requires fresh, valid, trusted, enforced scanner-report ALLOW with an authoritative decision. Fresh signed BLOCK, REVIEW, INSUFFICIENT, advisory ALLOW and manual attestations remain valid statements but are never authorized.
- C2: package inspection records applicable/inspected/skipped/failed/unsupported counts and environment digest; missing roots, zero inspected files, skipped/failed/truncated files or failed structural reconciliation make mandatory evidence missing. Runner facts require the last structural/static/capability/runtime-binding events to be successful, matching artifact/environment digests, independent runtime identity, and no conflicting later failure.
- C3: reassessment treats prior BLOCK/REVIEW/INSUFFICIENT as a floor; weaker new findings cannot downgrade them. Advisory withdrawal lifts REVIEW only when the withdrawn advisory ID was previously recorded as a restriction cause; fresh inspection resolution requires validated evidence records, not bare artifact IDs.
- H1/H2: model acquisition uses a temporary directory scoped to the acquisition subprocess, validates a present/parseable report, action, policy digest and ALLOW decision, distinguishes transfer failure from authorization failure, and forwards `--policy-file` plus organization policy flags.
- H3: managed revocation lookup returns typed `NOT_MANAGED`/`CURRENTLY_APPROVED`/`REVOKED`/`UNAVAILABLE`/`INVALID` states and fails closed on inventory/read/migration errors; it checks all versions/components and requested action coverage.
- H4: lease verification binds argv digest, prepared environment digest and runtime identity; package execution refuses host execution and offers verified files when the isolated environment handoff is unavailable.
- H5: isolated observation requires detected target commands and matching target execve evidence; cleanup is verified in a guaranteed finalization path including timeouts, and timeout/exception exits report incomplete observation.
- Transport: default transport disables urllib auto-redirects so every hop is validated by `Transport.fetch`; cross-origin redirect strips credentials; added controlled redirect test.

Still partial: T24 production scan FactCache wiring, Git archive content reconciliation against the pinned Git tree, supported-host isolation/packaging qualification, live registry/notification tests, and independent review of custom Ed25519/canonicalization.

## Fourth independent review remediation (post-review pass 4)

Fourth Codex review returned NO-GO with R1–R8. Fixed and covered by `tests/test_review_regressions_2.py`:

- R1: receipt issuance validates report schema/version and operation status; refused/failed/dry-run/preflight/unexecuted reports are rejected, ALLOW with missing checks or invalid enforcement is rejected, and scanner authority is not inferred from dictionary presence. Refused operations cannot produce authorized scanner receipts.
- R2: fresh inspection evidence must reference a stored inventory inspection row validated for artifact digest, action, ALLOW result, policy compatibility, timestamp and age; caller booleans or bare IDs are insufficient.
- R3: reassessment persists independent active restrictions across reassessments and recalculates the aggregate using contract precedence `BLOCK > INSUFFICIENT > REVIEW > ALLOW`; advisory withdrawal removes only its own restriction, so prior evidence deficits survive.
- R4: structural reconciliation events include the exact artifact digest, inspector identity/version, scope and completion state; production sealing regression verifies the runner recognizes the event.
- R5: model acquisition validates get-result schema/version, final state (preflight for dry-run, verified for execution), enforced decision, action, policy digest, repository identity, immutable revision and subject/manifest consistency; invalid reports are refused and operational failure takes precedence over exit code.
- R6: isolated observation requires successful execve (`= 0`) for every expected target command; failed process startup is not target execution; cleanup verification runs in a guaranteed `finally` finalization path.
- R7: enforced leases require argv digest, environment digest and runtime identity; incomplete leases fail closed in `verify_lease`; unreachable package host-execution code was removed.
- R8: caller authorization is scoped to exact normalized origin (scheme + host + effective port); same-host different-port/scheme redirects strip credentials; redirect regression covers this.

Remaining partial: T24 production scan FactCache wiring, Git archive content reconciliation against the pinned Git tree, supported-host isolation/packaging qualification, live registry/notification tests, and independent cryptographic review.

## Fifth independent review remediation (post-review pass 5)

Fifth Codex review returned release-blocked with F1–F7. Fixed and covered by `tests/test_review_regressions_2.py`:

- F1: authoritative report decisions must contain outcome, action, policy digest, subject digest, enforcement and missing_checks; CLI arguments are consistency assertions only and never supplement missing report fields.
- F2: receipt issuance extracts identity per report schema; `get-result` uses top-level acquisition identity (origin, revision, manifest digest, subject digest) and rejects conflicts; scan reports now include origin/resolved_revision/artifact_digest/manifest_digest in meta; local defaults are not substituted for authoritative reports.
- F3: restrictions persist creation timestamps; fresh inventory inspection records must be newer than the restriction they resolve, match artifact/action/policy and ALLOW result; advisory restrictions are resolved only by their own withdrawal.
- F4: model acquisition validates canonical requested model path, selected files against the returned manifest, requested revision, subject/manifest identity consistency and empty missing_checks, refusing inconsistent enforced ALLOW reports.
- F5: credential callbacks are origin-scoped; 3-arg callbacks receive effective port, 2-arg callbacks are not reacquired after origin changes, and same-host different-port redirects strip callback credentials.
- F6: observation matches expected command executable and argument vectors per occurrence; failed execve, wrong arguments, missing commands or nonzero exit do not establish successful target execution/completion.
- F7: execution handoff recomputes argv digest, final environment digest and runtime identity immediately before launch, rejects mismatches, and prevents lease extras from overwriting mandatory binding fields.

Remaining partial: T24 production scan FactCache wiring, Git archive content reconciliation, supported-host isolation/packaging qualification, live registry/notification tests, and independent cryptographic review.

## Sixth independent review remediation (post-review pass 6)

Sixth Codex review returned release-blocked with S1–S6. Fixed and covered by `tests/test_review_regressions_2.py`:

- S1: receipt issuance enforces schema-specific cross-field identity consistency: scan report artifact/manifest digests must match decision subject, get-result requested_action must match decision action, run-result action/digest must match decision; conflicting artifact identity cannot be authorized.
- S2: model acquisition uses exact canonical provider/owner/repo path equality (not substring matching), requires manifest digest == subject digest == decision subject, requires requested_ref to match requested revision, requires immutable pinned revisions to equal resolved_revision, and requires returned manifest entries to be exactly bounded by selected patterns.
- S3: fresh inspection policy compatibility is derived exclusively from trusted current policy context; candidate policy metadata is only a consistency assertion; missing/obsolete/conflicting inspection policy cannot clear restrictions.
- S4: Authorization headers are normalized case-insensitively and removed on every origin transition.
- S5: Unresolved runtime resolution returns unavailable evidence; leases cannot be created or accepted without a resolved runtime; execution resolves argv[0] using the final environment PATH and launches the resolved executable.
- S6: Successful model run-result reports propagate validated acquisition origin, resolved revision, manifest digest, subject digest and identity so `run → get-result → run-result → receipt issue → offline verification` yields an authorized receipt.

Remaining partial: T24 production scan FactCache wiring, Git archive content reconciliation, supported-host isolation/packaging qualification, live registry/notification tests, and independent cryptographic review.

## Seventh independent review remediation (post-review pass 7)

Seventh Codex review confirmed the positive acquisition-to-receipt workflow and found V1–V5. Fixed and covered by `tests/test_review_regressions_2.py`:

- V1: receipt issuance reconciles every populated identity representation (top-level, nested identity, meta, decision) for artifact/subject, manifest, origin, revision, policy and action; nested conflicts and missing top-level duplicates fail closed.
- V2: model acquisition validates the original request, requested/decision action, top-level and underlying result state, recomputes the serialized manifest digest, reconciles manifest revision/requested_ref, and rejects contradictory underlying evidence; decision action is mandatory.
- V3: execution handoff materializes the final environment exactly once and uses it for digest, executable resolution and launch; missing/None env refuses; explicitly empty PATH does not fall back to host PATH; unresolved runtime refuses.
- V4: canonical model identity now carries provider, repository type, owner/repo path separately; Hugging Face datasets and Spaces are accepted and preserved in get-result identity and receipt metadata.
- V5: shared selection matcher (`model_sources.match_selection`) supports exact paths, directory prefixes and globs consistently in acquisition and consumer validation, with bounded returned-entry checks.

Remaining partial: T24 production scan FactCache wiring, Git archive content reconciliation, supported-host isolation/packaging qualification, live registry/notification tests, and independent cryptographic review.

## Eighth independent review remediation (post-review pass 8)

Eighth Codex review found E1–E4. Fixed and covered by `tests/test_review_regressions_2.py`:

- Added shared `repobeagle/acquisition_validation.py` with canonical typed identity (`provider`, `repo_type`, owner/repo path) and `validate_get_result()` reconciling request, identity, underlying result/manifest digest, manifest source identity/type/revision, selected entries, decision, decision table and effective policy.
- E1: direct receipt issuance for `get-result` now invokes the same acquisition validator as the consumer wrapper; held underlying state, conflicting manifest digest, conflicting per-action decision table and changed request action are rejected before signing.
- E2: manifest origin/target/repository type, request provider/origin/reference/selection, recomputed manifest digest and identity are reconciled against the expected requested repository; manifests belonging to another repository or request mutations are refused.
- E3: execution handoff uses the single validated environment snapshot for digest, executable resolution and launch; no second binding-env lookup or post-verification reconstruction; regression mutates the binding during resolution and verifies the launcher receives the validated snapshot.
- E4: `AcquireRequest` and get-result identity preserve `repo_type`; production dataset/Space origin representation (without `/datasets/` prefix plus explicit `repo_type`) is accepted and validated across request, identity and manifest platform.

Remaining partial: T24 production scan FactCache wiring, Git archive content reconciliation, supported-host isolation/packaging qualification, live registry/notification tests, and independent cryptographic review.

## Ninth independent review remediation (post-review pass 9)

Ninth Codex review found N1–N5. Fixed and covered by `tests/test_review_regressions_2.py`:

- N1: shared validator now returns separate structural/identity/evidence/enforcement/authorization eligibility; consumer `run` requires enforced ALLOW with complete evidence, so advisory and unavailable enforcement are refused while historical receipts remain valid-but-unauthorized.
- N2: OpenFace now always resolves catalog/upstream identity into `model_spec`, sets expected identity and pinned revision for validation, and rejects returned repositories that differ from the requested catalog repository.
- N3: shared validator reconciles the full `decision_table` (action/outcome/reason codes, duplicate rows, cross-check with `decisions` map) in addition to the primary decision and per-action map.
- N4: canonical identity distinguishes explicit URL-encoded repository type from typed metadata, rejects conflicts, validates `request.scheme` against canonical provider, compares manifest selection include against request paths/selection, and rejects request selection removal against manifest selection.
- N5: ecosystem-specific acquisition validation separates model identity rules from package identity rules (npm/PyPI/Cargo/OCI/Git use exact origin/target/revision/manifest digest reconciliation without model repo-type/path requirements); legitimate npm get-result issuance and authorization pass.

Remaining partial: T24 production scan FactCache wiring, Git archive content reconciliation, supported-host isolation/packaging qualification, live registry/notification tests, and independent cryptographic review.

## Tenth independent review remediation (post-review pass 10)

Tenth Codex review found A1–A4. Fixed and covered by `tests/test_review_regressions_2.py`:

- A1: shared validator classifies ecosystem from both request scheme and manifest resolver, rejects unknown/contradictory ecosystems, and compares against the trusted `expected_ecosystem`/`expected_scheme` supplied by `run`; model consumers refuse npm/package and unknown reports while legitimate package receipts still issue.
- A2: completed verified acquisitions now require acquired blob evidence reconciled with every manifest entry: expected/observed digest equality, verified flag, blob IDs, sizes, duplicate/ambiguous/unknown/missing blob rejection, unresolved gap rejection, provisional receipt agreement, and preflight/dry-run separation. Both `run` and receipt issuance reject unverified, empty, missing, duplicate, size-mismatched or digest-conflicting content evidence.
- A3: repository-type conflicts are checked on request target and manifest target in addition to origins, manifest platform repo_type is required to match, request scheme is validated against resolver/provider mappings and the trusted expected scheme, and contradictory request scheme/target evidence is refused.
- A4: nested request/selection/path/decision/decision-table/manifest/platform/blob/gap types are validated before semantic access; malformed reports yield structured reason codes in both `run` and receipt issuance without uncaught exceptions.

Remaining partial: T24 production scan FactCache wiring, Git archive content reconciliation, supported-host isolation/packaging qualification, live registry/notification tests, and independent cryptographic review.

## Eleventh independent review remediation (post-review pass 11)

Eleventh Codex review found B1–B5 plus acknowledged Git-object reconciliation. Fixed and covered by `tests/test_review_regressions_2.py`:

- B1: canonical `acquired_content_digest` is shared by producer (`stage_manifest`, `acquire_local`) and validator; provisional receipts require schema/version/state/origin/revision/manifest digest/action/artifact digest/blob inventory, recompute and compare artifact digest, and reconcile provisional blobs with acquired blobs. Wrong digest, missing digest, missing blobs, wrong schema version and conflicting action are rejected by both consumers; genuine producer provisional receipt accepted.
- B2: one shared selection algorithm (`selection_match`, `resolve_selected_paths`) now drives model manifest construction, acquisition staging and validation, including exact, directory-prefix and glob exclusions; request and manifest exclusion metadata must agree and acquired entries must remain inside authorized include-minus-exclude selection. Exact, glob, directory, overlapping and metadata-conflict tests pass, plus valid excluded-absent control.
- B3: completed verified blob records require populated canonical `blob_id` matching the content-addressed digest; missing, invalid and conflicting IDs are rejected while legitimate dedup across paths remains accepted.
- B4: URL parsing failures are handled in shared identity parsing with structured invalid-origin reasons; decision/reason-code/missing-check/decision-table element types are validated; consumer refusal payloads use sanitized validator-derived reason lists, eliminating malformed-origin and malformed-reason-code exceptions in both `run` and receipt issuance.
- B5: staged retrieval preserves original acquisition scheme/ecosystem, repository type, requested revision, authorized include/exclude selection and acquisition action while recording `retrieval_mode: staged`; staged reports issue and authorize offline receipts. Ordinary Git-object (`git-sha1`) content reconciliation remains an acknowledged partial limitation and is not claimed complete.

Remaining partial: T24 production scan FactCache wiring, ordinary Git archive content reconciliation, supported-host isolation/packaging qualification, live registry/notification tests, and independent cryptographic review.

## Twelfth independent review remediation (post-review pass 12)

Twelfth Codex review found C1–C4. Fixed and covered by `tests/test_review_regressions_2.py`:

- C1: staged retrieval now rehashes every required stored blob against its immutable manifest digest before any fresh decision, rejecting missing, modified, size-changed, symlinked or otherwise invalid stored content with structured `INTEGRITY_MISMATCH` gaps; staged decisions become non-verified/refused, promotion stays guarded, and receipts cannot be issued. Multi-file acquisitions fail closed when one component changes. Promotion-time verification remains intact.
- C2: staged retrieval preserves current operational flags (`dry_run`, `offline`), current action/loader, original acquisition action and retrieval mode; dry-run reports are non-authorizing for both consumers and cannot issue completed-operation receipts, including dry-run+offline combinations. Offline staged retrieval/load flags are serialized accurately.
- C3: shared `selection_issues` enforces selection completeness across acquisition producer, consumer and receipt validator. Selection semantics are now explicit: explicitly named files and unmatched wildcard/directory patterns are mandatory; a pattern explicitly covered by an exclusion is treated as intentionally excluded. Structured codes `REQUESTED_FILE_MISSING`, `SELECTION_PATTERN_UNMATCHED`, `REQUESTED_SELECTION_INCOMPLETE` persist in acquisition gaps and decision reason codes; producer exits non-ALLOW and both consumers refuse receipts for incomplete selections.
- C4: staged retrieval preserves `requested_ref` as absent (`null`) when the original acquisition omitted `--revision`, while retaining the resolved immutable commit separately; staged no-revision download and offline-load reports issue and authorize offline receipts.

Remaining partial: T24 production scan FactCache wiring, ordinary Git-object (`git-sha1`) content reconciliation, supported-host isolation/packaging qualification, live registry/notification tests, and independent cryptographic review.

## Thirteenth independent review remediation (post-review pass 13)

Thirteenth Codex review found D1–D4 plus the preflight-only staged observation. Fixed and covered by `tests/test_review_regressions_2.py`:

- D1: `cmd_get` never registers inventory or inspection state for dry runs, including staged offline dry-run loads. `LocalInventory.register_artifact` now merges current actions safely: ordinary registration may tighten but never relaxes persisted BLOCK/REVIEW/INSUFFICIENT restrictions, preserves findings/policy/ruleset/source metadata on relaxation attempts, skips authoritative inspection insertion on attempted relaxation, and leaves explicit validated reassessment (`record_reassessment`) as the authorized resolution path.
- D2: staged retrieval validates historical provenance before reconstructing fresh verification evidence: manifest digest presence/match, provisional schema/version/state/origin/revision/manifest digest/action, artifact digest and provisional blob inventory are reconciled against stored manifest and blobs; contradictory historical evidence is preserved as structured `PROVENANCE_MISMATCH` and refuses fresh authorization. Fresh rehash evidence is produced separately without silently repairing contradictory historical fields.
- D3: staged record validation now rejects missing/conflicting stored manifest digests, unsupported or provider-mismatched resolvers, invalid repository types, selection conflicts and incomplete mandatory selections before decisions; no missing manifest digest is silently synthesized. Failed validation produces structured held/refused evidence and receipt refusal.
- D4: storage `_hash_file`/`verify_blob`/staging stat paths convert OSError into typed `storage_unavailable` errors preserving the original cause; staged verification maps storage-unavailable failures to structured `STORAGE_UNAVAILABLE` gaps (distinct from proven `INTEGRITY_MISMATCH`), while missing/symlinked/modified content remains an integrity failure. Both skip promotion/inventory and block receipt issuance.
- Observation: staged retrieval of a preflight-only stored record without `--dry-run` is marked `refused` with `PREFLIGHT_ONLY`, not presented as a completed acquisition, and cannot issue a receipt.

Remaining partial: T24 production scan FactCache wiring, ordinary Git-object (`git-sha1`) content reconciliation, supported-host isolation/packaging qualification, live registry/notification tests, and independent cryptographic review.

## Fourteenth independent review remediation (post-review pass 14)

Fourteenth Codex review found F1–F6. Fixed and covered by `tests/test_review_regressions_2.py`:

- F1: `record_reassessment` now always transactionally persists the current security decision even when an alert key was already seen; alert deduplication includes causal evidence identity (snapshot id, reason and active restriction codes) and only suppresses duplicate alert/history insertion, never state updates. Recurring ALLOW↔BLOCK and ALLOW↔REVIEW transitions, reintroduced withdrawn advisories, sequential independent advisories and repeated snapshots all persist the correct effective action; same digest under distinct identities remains independent.
- F2: active restrictions are now first-class persisted inventory state (`restrictions` table, migration 3) with stable key, source, severity, requested action, causal evidence, resolution requirement, created/last-observed timestamps, status and resolution evidence. Reassessment loads and syncs this table independently of aggregate action changes; advisory withdrawal resolves only the matching advisory restriction; registration restrictions survive advisory reassessment/withdrawal; fresh validated inspections and explicit reassessment remain the authorized resolution paths.
- F3: staged retrieval requires the embedded `job_id` to be a non-empty string equal to the requested storage id, preserves the requested storage id in the report, and refuses mismatches with `STAGED_IDENTITY_MISMATCH` before rehashing, decisions, promotion, inventory or receipt issuance.
- F4: historical staged validation rejects any unresolved stored acquisition gaps (observed-only, integrity, selection, transfer or incomplete evidence) before fresh decisions; observed-only/integrity gaps become `INTEGRITY_MISMATCH`, selection gaps preserve their codes, and staged ALLOW/promotion/receipts are refused.
- F5: action precedence is centralized in `contracts.ACTION_PRECEDENCE` (`BLOCK > INSUFFICIENT > REVIEW > ALLOW`) and shared by registration and reassessment. Ordinary registration may tighten but never relax; attempted relaxation preserves requested action, inspection timestamp, resolved revision, policy/ruleset, findings summary, next review and skips authoritative inspection/finding insertion.
- F6: staged record reconstruction validates/preserves container shapes without coercing arbitrary values; malformed provisional containers, blob/gap/event records and non-string manifest digests yield sanitized held reports with structured `PROVENANCE_MISMATCH` and no traceback at both in-process and CLI `--from-id` boundaries.

Remaining partial: T24 production scan FactCache wiring, ordinary Git-object (`git-sha1`) content reconciliation, supported-host isolation/packaging qualification, live registry/notification tests, and independent cryptographic review.

## Fifteenth independent review remediation and approval

Codex's fifteenth review found G1–G4 after the usage-limit retry. Codex then fixed the remaining issues directly in the working tree and approved the implementation within the reviewed scope.

| Finding | Fix |
|---|---|
| G1 — concurrent reassessment could erase independent restrictions | optimistic concurrency control with transactional version checks, snapshot reads and bounded retries; persistent contention fails closed |
| G2 — repeated same-severity restriction evidence did not advance freshness | restrictions track `evidence_at` separately from creation time; newer evidence advances the resolution threshold while exact replays remain idempotent |
| G3 — download inspection could clear execution restriction | registration restrictions are action-scoped and inspection evidence only resolves compatible action restrictions |
| G4 — schema-2 upgrade could lose a restriction before reassessment | schema-4 migration transactionally backfills missing legacy restrictions, with recovery during registration for already-upgraded schema-3 inventories |

Verification after Codex's changes: `py_compile` passed; `git diff --check` passed; all 20 targeted suites passed, including 14 new regression checks in `tests/test_recheck.py`; schema-2/schema-3 upgrades, concurrency, retry exhaustion, repeated-evidence freshness and cross-action resolution were independently reproduced.

## Follow-up qualification on Linux arm64

This section supersedes earlier open-item lists from the fifteen reviews. The earlier
approval covered those remediation passes only. The new changes remain uncommitted.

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

### T24 production cache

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

### T29 qualification matrix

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
[cryptographic review packet](crypto-audit.md). Independent review is outstanding.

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

## Test evidence and review packet

Base revision: `04f5dff` (baseline v1.205.1 in `VERSION`). Final revision: working tree
changes described in `docs/report-changes.md` and `docs/implementation-tracker.csv`.

Ticket-to-evidence map (tests added in this program):

| Ticket | Module(s) | Test file(s) |
|---|---|---|
| T16–T18 | `artifacts.py`, `capability_graph.py`, `dependencies.py`, `sources.py`, `acquire.py`, `store.py` | `test_artifacts.py`, `test_capability_graph.py`, `test_dependency_graph.py`, `test_acquire.py`, `test_get_model.py` |
| T19 | `npm_adapter.py` | `test_npm_acquire.py` |
| T20 | `pypi_adapter.py` | `test_pypi_acquire.py` |
| T21 | `cargo_adapter.py` | `test_cargo_acquire.py` |
| T22 | `oci_adapter.py` | `test_oci_acquire.py` |
| T23 | `runners.py`, `scanners.py` trace, `cli.py` run/inspect | `test_runner_binding.py`, `test_run.py`, `test_trace.py`, `test_mcp_launchers.py` |
| T24 | `cachefacts.py`, `scheduler.py` | `test_incremental.py`, `test_cache.py`, `test_batch.py`, `test_deadline.py`, `test_determinism.py` |
| T25 | `receipts.py`, `docs/receipt-test-vectors.json` | `test_receipts.py` |
| T26 | `local_inventory.py` | `test_local_inventory.py` |
| T27 | `intelligence.py`, `recheck.py`, `local_watch.py` | `test_recheck.py`, `test_local_watch.py` |
| T28 | `org_policy.py`, policy/decisions/CLI/MCP integration | `test_org_policy.py`, `test_policy_context.py`, `test_mcp_interop.py` |
| T29 | docs/release notes/support matrix | full affected suite + `py_compile` + ruleset/registry checks |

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

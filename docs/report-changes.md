# Intentional report changes (safety program)

Each change below is deliberate, covered by tests, and preserves legacy v1 top-level
fields so existing readers keep working.

## T01/T05 — `meta.safety` on every scan and head report

- Adds `meta.safety` (`schema: report-safety`, `schema_version: 1`) with request,
  identity, separated coverage dimensions, tool states, policy provenance, per-action
  decisions, accepted exceptions, enforcement state and the separate risk color.
- `--consumer` reports add `schema: "report"`, `schema_version: 2`, `action`,
  `decision`, `decisions` and `risk` alongside the legacy `verdict`/`counts`/`findings`.
- Legacy report-only scans keep v1 exit codes and risk colors, print a prominent
  limited-evidence warning on stderr, and record `meta.safety.enforcement = "advisory"`.
  No v1 report grants automatic authorization.
- Unknown safety schema versions are display-only; readers and badges render neutral
  `UNKNOWN` and authorization is unavailable.

## T02 — target preferences in consumer mode

- In consumer mode `.repobeagle.yml`, `.repobeagleignore`, `.repobeagle-policy.json`,
  rule packs and target scanner configuration are read only as
  `meta.safety.maintainer_annotations` / diagnostics. They never change counts, risk or
  decisions. `--maintainer` explicitly restores the legacy behavior.

## T03 — inspection events and ledger

- `meta.evidence_events` records per-check/per-item states (`eligible`, `started`,
  `completed`, `partial`, `skipped`, `unavailable`, `failed`, `timed_out`,
  `not_applicable`) with bounded details and omitted counts.
- `meta.checks` rows gain applicability counters (`applicable`, `completed`, `partial`,
  `skipped`, `unavailable`, `failed`, `timed_out`, `status`, `reasons`, `ok`).
  A check with zero eligible items is `not_applicable` and `evaluated: false`; zero-hit
  assertions are valid only for a complete applicable set.
- `meta.coverage` keeps the legacy keys and adds `dimensions`, `deferred`, `excluded`,
  `model_files` and `model_prefix_bytes`. Language counts occur only after successful
  text inspection; model containers no longer inflate text/payload coverage.

## T06 — cache identity

- Cache schema bumped (`CACHE_VERSION=2`, `CACHE_SCHEMA=2`). Keys now include full-content
  tree digest (no head/tail sampling), policy digest, scan mode, settings, limits,
  platform, header availability, parser versions and scanner availability/versions.
- Disabled cache (`--no-cache`) computes no cache key. Cache writes are unique-temp
  atomic 0600 files; reads reject symlinks and mismatched keys/schema.

## T07 — telemetry dispatch

- No report shape change. Findings, counts, locations, opt-outs and output order are
  byte-identical to the naive implementation on the parity corpus.

## T19–T28 — safety program report and command additions

- `get` adds npm://, pypi://, cargo:// and oci:// schemes with the same quarantine/decision
  contract; verified OCI layout export is opt-in via `--oci-layout`; `--inventory` registers
  verified acquisitions. Existing model schemes keep their report shape.
- `scan`/`get`/`head`/`gate`/`batch`/`org`/`audit`/`serve`/`app`/`index`/`mcp` accept optional
  signed organization policy flags (`--org-*`) and record organization policy provenance and
  holds. Missing mandatory policy yields `INSUFFICIENT` with `POLICY_MISSING`.
- `run` binds package/model runners to sealed offline artifacts/private environments or routes
  model downloads through verified `get`; refusals include offered verified files. `inspect`
  is a separate opt-in isolated observation command. Trace reports now declare egress denied,
  read-only host inputs and host-captured instrumentation.
- `receipt`, `inventory`, `recheck` and `local-watch` are additive commands with machine-readable
  JSON outputs; receipt/inventory/recheck never alter existing report v1 fields.
- MCP adds read-only `evaluate` (decision, exact digest, scope, policy digest, remediation) and
  authorized-only `request_state_change`; existing tool payloads include a `contract` summary.
- Artifact firewall additions: `audit --weights` emits `schema: "repobeagle-weight-audit"` JSON
  (`verdict`, `counts`, `roots`, `observations`, `notes`); `audit --all-local` emits one
  `schema: "repobeagle-all-local"` document; `verify-weight` emits
  `schema: "repobeagle-weight-gate"` (`outcome`, `state`, `hold`, `reasons`, `digest`,
  `digest_source`, `basis`, `verdict`, `change_state`, `locator`, `files`); `status` JSON
  gains `observations` and `observation_attention`; `recheck`/`local-watch` JSON gain an
  `observations` section; `inventory observations` emits `schema: "repobeagle-observations"`.
  Existing v1 report fields are unchanged and the ruleset stays 1.3.0 (gate reason codes are
  not registry rules).

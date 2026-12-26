# Privacy

RepoBeagle is a static scanner. It does not run repository code and does not send
telemetry about you.

## What leaves your machine

- For a local scan without AI, unset `BEAGLE_LLM_URL` and `REPO_GUARD_LLM_URL`
  and omit `--judge`. Disable trust and OSV with `--no-trust --no-osv`. OSV sends
  package names and versions to osv.dev. Dependency verification also uses the network.
- Configuring an LLM URL enables intent review of selected source text and findings,
  plus triage of redacted excerpts. Source text can contain sensitive data. Use a
  trusted endpoint. A local scan can still send data when this is configured.
- `scan --consumer --judge` replaces both AI passes. For eligible reviews it sends
  the action and grouped rule IDs, severity levels and counts to `BEAGLE_JUDGE_URL`.
  It excludes paths, source, snippets and target names. Reports include the configured
  model name and submitted signals. See [AI modes](REFERENCE.md#optional-action-judge).
- `scan` of a git URL: the repository is fetched from GitHub/your git host.
- `trust signals`: the scanned repo's public GitHub metadata is requested from
  `api.github.com` (no account, no token) unless `--no-trust` is passed.
- `verify`: fetches `report.json` and `report.sigstore.json` from the badge
  branch and verifies the Sigstore bundle locally (cosign is installed on first
  use).
- `install.sh`: pulls the container image from `ghcr.io` and downloads
  `osv-scanner`/`cosign`/`gitleaks` from GitHub releases.

There is no analytics, crash reporting, APM or OTEL exporter in RepoBeagle.
The `telemetry-*` findings describe the *scanned* repository, not the scanner.

## Privacy checks for scanned repos

`telemetry-*` (analytics incl. GTM/GA and marketing/engagement platforms,
session replay, ad pixels, crash reporting, APM/OTEL, dev-tool and transitive
dependency telemetry, vendor PII configs), `fingerprint`, `android-permission`,
`android-feature`, `extension-permission`, `extension-resource`,
`extension-connectable`, `macos-entitlement`, `ios-tracking`,
`ios-tracking-domain`, `ios-api-category`, `ios-data-type`, `ios-purpose-string`,
`cookie-write`, `cookie-flags`, `cookie-lifetime`, `browser-storage`,
`browser-capability`, `client-id`, `third-party-cdn`, `third-party-script`,
`third-party-stylesheet`, `third-party-media`, `third-party-preconnect`,
`third-party-preload`, `third-party-embed`, `third-party-form`, `iframe-allow`,
`consent-manager`, `consent-mode`, `consent-state`, `consent-gating`,
`consent-order`, `dnt-respect`, `insecure-endpoint`, `external-endpoint`,
`first-party-endpoint`, `ip-logging`, `pii-log`, `pii-email`, `pii-phone`,
`pii-address`, `pii-postcode`, `pii-ssn`, `pii-card`, `pii-in-url`,
`tracking-params`, `tracking-cookie`, `import-time-network`,
`import-time-storage`, `data-retention`, `upload-surface`, `upload-limit`,
`store-disclosure`, `undisclosed-vendor`, `privacy-doc`. See the README for what
each rule means and its severity, and `.repobeagleignore` for per-repo
suppression of reviewed findings.

## Report data

A published badge branch contains the scan report for a public repository:
findings, file paths, `file:line` locations, short snippets of the offending
lines, the scanned commit and image provenance. No source file content beyond
those snippets is published, and secrets reported by gitleaks are redacted
(`--redact=60`).

## Local safety state (T24–T28)

Private state lives under `$XDG_STATE_HOME/repobeagle` (fallback
`~/.local/state/repobeagle`; macOS inventory at
`~/Library/Application Support/Repobeagle/inventory.sqlite3`), separate from disposable
results cache under `$XDG_CACHE_HOME/repobeagle`. State directories are `0700` and
database/snapshot/policy/receipt/watch-state files are `0600`. Local inventory stores
digests, facts, private local paths and per-copy verification status; it never crawls the
home directory on its own and never uploads anything. Opt-in `audit --weights` and
`audit --skills` read only the named cache/skill roots when you run them, and
`audit --weights` makes no network call unless you pass `--verify-source`. `inventory forget` removes records only and never
deletes files; staged blob purge needs explicit `--purge-staged --yes` and reference checks.
`export_redacted` and `inventory list --redacted` omit private paths. Receipts exclude
credentials, transient URLs, personal paths and raw snippets. `local-watch` notifications are
off by default and require explicit configuration, an allowlisted public HTTPS destination and
explicit authorization. Recheck and offline receipt verification send no inventory or data to
any provider. See `docs/safety-release-notes.md` for retention, backup/restore and cleanup.

## Default-on shim gate (`repobeagle on`)

The shim gate is local-only and adds no telemetry. Its state lives under
`<state>/shims/` (`0700` directories, `0600` files):

- `manifest.json` contains paths and names only: the shim directory, `env.sh`, state root,
  tool-to-real-binary paths, edited shell file paths, detected client names and whether
  strict mode is set. It stores no command history, arguments or findings.
- `log.ndjson` records only non-ALLOW shim decisions: tool, redacted subject (URL
  credentials, query strings and fragments removed), subject digest, outcome, binding,
  reason codes and token kind or hold code. The full argv is never logged. It is capped
  (256 KiB, trimmed to the last 200 lines), `0600`, and never sent anywhere. ALLOW
  decisions are not logged, and there is no full request logging in v1.
- `pending/` holds short-lived post-verification records (for example clone `HEAD`
  checks); they are `0600` and removed after verification. The loop guard uses the
  inherited `BEAGLE_SHIM_SEEN` environment variable (real path plus working-directory
  and argument hashes, inherited by child processes of the command) and is never
  persisted or uploaded.

`BEAGLE_APPROVE` is read from the local environment for the current invocation only. It
releases `REVIEW` (and `INSUFFICIENT` with `REVIEW_REQUIRED`) for the exact subject digest,
is logged locally, and is never persisted or transmitted. There is no remote approval
channel and no override for `BLOCK`.

When a shim assesses a fetch it invokes local RepoBeagle commands (`get`, `scan`) that use
the network only as documented elsewhere in this file. Shell configuration edits write
only the marked RepoBeagle block; existing lines are left untouched.

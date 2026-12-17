# Security policy

## Reporting a vulnerability

Do not open a public issue. Use [private vulnerability
reporting](https://github.com/javierbits/repobeagle/security/advisories/new): only the maintainers
see the report until an advisory is published.

Include the version (`repobeagle --version` or the VERSION file), the target that triggers it, and
what you observed. Reproductions that use only a local `file://` git repository or a temp directory
are the easiest to act on.

## Fixed advisories

All five reports below were filed by [@joeynyc](https://github.com/joeynyc) and fixed in v1.201.1.

| Advisory | Severity | Fixed in | Issue |
|---|---|---|---|
| GHSA-5599-579j-7qqg | high | v1.201.1 | `scan.yml` ran `python3 -c` helpers with the scanned checkout as cwd, so a repository `json.py` could rewrite the report before it was signed |
| GHSA-qrgm-9w22-c7jm | high | v1.201.1 | `--ref`/`--since` reached `git fetch` unvalidated, so `--upload-pack=<cmd>` executed on the host (also reachable through the MCP `scan_repo` tool) |
| GHSA-vc5r-3hx8-49rp | high | v1.201.1 | Git LFS sent `GITHUB_TOKEN`/`HF_TOKEN` to the scanned host and followed a server-supplied `file://` href |
| GHSA-x3m8-xxcx-5hrv | high | v1.201.1 | wheel installs re-entered as `python -m repobeagle`, letting a module in the working directory shadow the stdlib and run repository code |
| GHSA-57g2-6j24-99mw | medium | v1.201.1 | `.repobeagle.yml` and rule-pack globs could reach outside the scanned tree and copy host files into the report |

Reports must now name a release tag as `meta.toolchain_ref` for `verify` to accept them.

## Supported versions

Only the latest release receives fixes. The scanner is distributed as a Docker image, a wheel and
a one-file binary, so upgrading is a version bump.

## Safety program trust boundaries (T16–T29)

- Target bytes, names, manifests, registry descriptions and cached files are untrusted data;
  trust roots, keys, policy, output destinations, worker images and budgets remain caller-controlled.
- Organization policy bundles, intelligence snapshots and receipts are Ed25519-signed canonical
  JSON verified against pinned local trust roots that must resolve outside scanned targets.
  Rotation, revocation, expiry, rollback and offline freshness/grace are explicit; missing
  mandatory policy holds actions. Offline receipt verification never installs cosign, invokes a
  subprocess or contacts the network.
- Package runners bind only sealed offline artifacts or prepared private environments; ambiguous
  invocations and manager-controlled re-resolution are refused. `inspect --isolated` requires a
  pinned worker image digest and a registered gVisor/VM runtime with egress denied; trace
  observation uses `--network none`, read-only host inputs and host-captured instrumentation.
- Direct CLI actions outside RepoBeagle cannot be intercepted without opt-in wrappers. See
  `docs/safety-release-notes.md` for security assumptions, supported matrices and outstanding risks.

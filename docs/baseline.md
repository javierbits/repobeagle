# T00 baseline record

Recorded 2026-12-16 before the safety program changes. Baseline revision `04f5dff`
(v1.205.1; handoff baseline `bba5a3d` plus the pinned index fix).

## Environment

| Item | Value |
|---|---|
| Python | 3.12.3 (`/usr/bin/python3`) |
| OS | Linux 7.0.0-1019-nvidia, aarch64 |
| RepoBeagle | `1.205.1` |
| Tools present | `gitleaks`, `cosign`, `docker` |
| Tools absent | `semgrep`, `bandit`, `trivy`, `ruff`, `mypy`, `shellcheck` |

The scanner stays stdlib-only. Development tools from `requirements-dev.txt` are not
installed in the base interpreter; tests that shell out to absent scanners must report
them as unavailable, never as a passing inspection.

## Baseline commands and results

```
python3 tests/test_coverage.py        PASS (all checks)
python3 tests/test_modelmeta.py       PASS (all checks)
python3 tests/test_run.py             PASS (all checks)
python3 tests/test_cache.py           PASS (all checks)
python3 -m py_compile ...             OK
python3 tools/ruleset.py --check      PASS ruleset 1.0.0: 84 rules
python3 tools/gen_rule_registry.py --check  PASS registry matches README
```

## Observations reproduced

1. **Oversize-only fixture (`tests/fixtures/control-oversize-only`)**: the report is
   `GREEN` and `meta.complete=true` while `meta.coverage.files_scanned=0`. A completed
   pass can therefore lack any relevant inspection. The safety contract now treats
   zero eligible inspected bytes as missing evidence for action authorization rather
   than as a benign result.
2. **Binary-only fixture (`tests/fixtures/control-binary-only`)**: the report is
   `YELLOW` and `meta.complete=true` with `files_scanned=0`. The GGUF template ledger
   entry reported one evaluated file because `evidence.build_ledger` used a global
   file count instead of per-check applicability. T03 replaces that with inspection
   events keyed by check and item.
3. **Package directory scan** (`repobeagle/` with `--no-docker --no-trust --no-osv`):
   cold 3.475 s, warm cache hits 0.139 s and 0.117 s; Semgrep and Bandit were
   unavailable. Whole-result caching is preserved for warm parity.
4. **Telemetry profile**: a no-cache profiled run took 5.515 s with 2.094 s cumulative
   in `rules/privacy.check_telemetry` and ~3.95M regex searches. T07 optimizes dispatch
   with a parity test.

## Baseline timing sample (this environment)

Raw benchmark metadata is stored separately from golden reports; see
`tools/benchmark_safety.py` for the reproducible harness. Volatile fields (seconds,
timestamps, cache paths) are normalized in golden fixtures.

## Fixtures and fakes

- `tests/safety_fakes.py` provides a deterministic fake clock, registry/HTTP
  transport, Git resolver, range server, credentials source and worker transport.
- `tests/fixtures/safety/` holds synthetic, inert, offline fixtures used by the
  safety scenario suite. No live samples, credentials or private reports are stored.
- `tests/test_safety_fixtures.py` asserts that default scan, head and acquisition
  paths make no network request or subprocess execution outside explicitly enabled
  phases.

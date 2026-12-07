"""Start coverage in every scanner subprocess the suite spawns.

`tests/run_tests.sh` drives the scanner as `python3 repobeagle.py ...`, so measuring the
scanner means measuring children. Python imports `sitecustomize` at interpreter startup;
with tests/ on PYTHONPATH and COVERAGE_PROCESS_START set (the coverage step in ci.yml),
each child records its own coverage segment. Without the env var this module is a no-op.
"""

import os

if os.environ.get("COVERAGE_PROCESS_START"):
    import coverage

    coverage.process_startup()

"""Start coverage in every scanner subprocess the suite spawns.

`tests/run_tests.sh` drives the scanner as `python3 repobeagle.py ...`, so measuring the
scanner means measuring children. Python imports `sitecustomize` at interpreter startup;
with tests/ on PYTHONPATH and COVERAGE_PROCESS_START set (the coverage step in ci.yml),
each child records its own coverage segment. Without the env var this module is a no-op.
"""

import os
import sys
from pathlib import Path


def _traced_process() -> bool:
    """Trace the scanner and the test modules, not `python -c`, stdin or tools/ scripts."""
    argv0 = sys.argv[0] if sys.argv else ""
    if argv0 in ("-c", "-", ""):
        return False
    return "tools" not in Path(argv0).parts


if os.environ.get("COVERAGE_PROCESS_START") and _traced_process():
    import coverage

    coverage.process_startup()

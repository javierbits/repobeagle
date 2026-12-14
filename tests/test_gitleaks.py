#!/usr/bin/env python3
"""gitleaks bounds materialized weight headers: a sparse file is read at its declared size."""

import json
import struct
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
import repobeagle.scanners as sc
from repobeagle.fetch import _sparse_size

fail = 0


def check(name, ok):
    global fail
    print(("PASS " if ok else "FAIL ") + name)
    if not ok:
        fail = 1


def sparse_header(root, size):
    p = root / "model.safetensors"
    raw = json.dumps({"a": {"dtype": "F16", "shape": [1], "data_offsets": [0, 2]}}).encode()
    p.write_bytes(struct.pack("<Q", len(raw)) + raw)
    _sparse_size(p, size)
    return p


with tempfile.TemporaryDirectory() as td:
    root = Path(td)
    (root / "app.py").write_text("print('hi')\n")
    sparse = sparse_header(root, 2 << 30)
    check(
        "a 2 GB sparse header over 12 dense bytes gets a 1 MB cap",
        sc._gitleaks_limits(root) == (1, 1),
    )

    (root / "huge.log").write_text("x" * 2_500_000)
    check(
        "the cap rounds up to 3 MB and still skips the sparse file",
        sc._gitleaks_limits(root) == (3, 1),
    )
    sparse.unlink()
    check("no holes means no cap", sc._gitleaks_limits(root) is None)

with tempfile.TemporaryDirectory() as td:
    root = Path(td)
    (root / "huge.log").write_text("x" * 2_500_000)
    sparse_header(root, 2_700_000)
    check(
        "a sparse file under the cap is not skipped",
        sc._gitleaks_limits(root) == (3, 0),
    )

with tempfile.TemporaryDirectory() as td:
    root = Path(td)
    sparse_header(root, 2 << 30)
    bundle = root / "dist" / "bundle.js"
    bundle.parent.mkdir()
    bundle.write_text("x" * 2_500_000)
    check(
        "the cap covers dense files gitleaks reads outside the checks' SKIP_DIRS",
        sc._gitleaks_limits(root) == (3, 1),
    )

with tempfile.TemporaryDirectory() as td:
    root = Path(td)
    (root / "app.py").write_text("print('hi')\n")
    sparse_header(root, 2 << 30)
    out = Path(td) / "out"
    out.mkdir()
    seen = []

    def fake_run(cmd, timeout=900, env=None):
        seen.append(list(cmd))
        return None

    orig = sc._run
    try:
        sc._run = fake_run
        fs, note = sc.scan_gitleaks(root, out)
    finally:
        sc._run = orig
    check(
        "scan_gitleaks passes the sparse cap to gitleaks",
        fs == []
        and seen
        and "--max-target-megabytes" in seen[0]
        and seen[0][seen[0].index("--max-target-megabytes") + 1].isdigit(),
    )

sys.exit(1 if fail else 0)

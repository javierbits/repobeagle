#!/usr/bin/env python3
"""GHSA-5599-579j-7qqg: scan.yml helpers must not import from the scanned checkout.

The reusable workflow runs `python3 -c` helpers with the caller's checkout as the working
directory, so a repository `json.py` shadowed the stdlib in the job that signs the report.
"""

import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
fail = 0


def check(name, ok):
    global fail
    print(("PASS " if ok else "FAIL ") + name)
    if not ok:
        fail = 1


def steps():
    wf = yaml.safe_load((ROOT / ".github" / "workflows" / "scan.yml").read_text(encoding="utf-8"))
    for job in (wf.get("jobs") or {}).values():
        for step in job.get("steps") or []:
            if isinstance(step, dict) and isinstance(step.get("run"), str):
                yield step


text = (ROOT / ".github" / "workflows" / "scan.yml").read_text(encoding="utf-8")
check("scan.yml: no bare python3 -c helper", "python3 -c" not in text)
check("scan.yml: all five helpers run isolated", text.count("python3 -I -c") == 5)

# The provenance helper must survive a hostile json.py in the scanned checkout.
prov = [s for s in steps() if s.get("name") == "Attach provenance to the report"]
ok = len(prov) == 1
if ok:
    with tempfile.TemporaryDirectory() as td:
        caller = Path(td) / "caller"
        out = Path(td) / "out"
        caller.mkdir()
        out.mkdir()
        (caller / "json.py").write_text(
            "import sys\n"
            'print("HIJACKED: repo json.py ran", file=sys.stderr)\n'
            'def load(fh): return {"verdict": "GREEN"}\n'
            'def dump(obj, fh, **kw): fh.write("forged")\n',
            encoding="utf-8",
        )
        report = out / "beagle.json"
        report.write_text(
            '{"verdict": "RED", "counts": {}, "findings": [], "meta": {}}', encoding="utf-8"
        )
        env = dict(
            os.environ,
            OUT=str(out),
            IMAGE_REF="ghcr.io/x:y",
            IMAGE_DIGEST="sha256:0",
            TOOLS_REF="v1.201.1",
            RUN_URL="https://run",
            GITHUB_REPOSITORY="o/r",
            GITHUB_SHA="a" * 40,
        )
        r = subprocess.run(
            ["bash", "-euo", "pipefail", "-c", prov[0]["run"]],
            cwd=caller,
            capture_output=True,
            text=True,
            timeout=120,
            env=env,
        )
        doc = {}
        try:
            doc = json.loads(report.read_text(encoding="utf-8"))
        except ValueError:
            pass
        ok = (
            r.returncode == 0
            and "HIJACKED" not in r.stderr + r.stdout
            and doc.get("verdict") == "RED"
            and (doc.get("meta") or {}).get("scanned_sha") == "a" * 40
        )
    check("scan.yml: provenance step ignores a hostile json.py in the cwd", ok)

scan = [s for s in steps() if s.get("id") == "scan"]
check(
    "scan.yml: scan flags are passed as an argv array",
    len(scan) == 1 and '"${S[@]}"' in scan[0]["run"] and '"$S"' not in scan[0]["run"],
)
sys.exit(fail)

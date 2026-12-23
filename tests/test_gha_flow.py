#!/usr/bin/env python3
"""T13 workflow data-flow: finite matrix/input/env expansion, secret flows, bounded fallback."""

import json
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import repobeagle as rb

SHA_A = "a" * 40
SHA_B = "b" * 40
fail = 0


def check(name, ok, detail=""):
    global fail
    print(("PASS " if ok else "FAIL ") + name + (f" — {detail}" if detail and not ok else ""))
    if not ok:
        fail = 1


def rules(findings):
    return {f["rule"] for f in findings}


def test_fixture_matrix():
    p = ROOT / "tests/fixtures/trap-gha-flow/.github/workflows/matrix.yml"
    text = p.read_text(encoding="utf-8")
    fs = rb.analyze_workflow(text, str(p))
    exp = [f for f in fs if f["rule"] == "gha-expression-unpinned"]
    sec = [f for f in fs if f["rule"] == "gha-secret-to-third-party"]
    run = [f for f in fs if f["rule"] == "gha-secret-in-run"]
    check(
        "a matrix-built uses with an unpinned entry fires",
        len(exp) == 1
        and "actions/checkout@v4" in exp[0]["snippet"]
        and "acme/deploy@v1" in exp[0]["snippet"],
        exp,
    )
    job_doc = rb.parse_yaml_subset(text)
    check(
        "the pinned matrix job does not fire",
        len(exp) == 1 and "acme/deploy@v1" in exp[0]["snippet"],
        exp,
    )
    check(
        "a secret passed to a third-party action fires once",
        len(sec) == 1 and "acme/deploy" in sec[0]["title"],
        sec,
    )
    check(
        "a secret passed to actions/checkout stays quiet",
        not any(
            "actions/checkout" in f["title"] and not f["title"].startswith("gha-expression")
            for f in sec
        ),
        sec,
    )
    check(
        "a secret interpolated into a shell command is info",
        len(run) == 1 and run[0]["severity"] == "info",
        run,
    )
    run_body = job_doc["jobs"]["deploy"]["steps"][2]["run"]
    check(
        "the block-scalar run body is parsed",
        "deploy.sh" in run_body and "${{ secrets.DEPLOY_KEY }}" in run_body,
        run_body,
    )


def test_pinned_and_inputs_env():
    pinned = f"""name: pinned
on: [workflow_dispatch]
jobs:
  build:
    runs-on: ubuntu-latest
    strategy:
      matrix:
        action:
          - actions/checkout@{SHA_A}
          - acme/tool@{SHA_B}
    steps:
      - uses: ${{{{ matrix.action }}}}
"""
    fs = rb.analyze_workflow(pinned, "pinned.yml")
    check(
        "a fully pinned matrix produces no expression finding",
        not [f for f in fs if f["rule"] == "gha-expression-unpinned"],
        fs,
    )

    call = """name: call
on:
  workflow_call:
    inputs:
      action:
        type: string
        default: acme/tool@v1
jobs:
  run:
    runs-on: ubuntu-latest
    env:
      ACTION: actions/checkout@v4
    steps:
      - uses: ${{ inputs.action }}
      - uses: ${{ env.ACTION }}
"""
    fs = rb.analyze_workflow(call, "call.yml")
    exp = [f for f in fs if f["rule"] == "gha-expression-unpinned"]
    check(
        "workflow_call input defaults resolve",
        any("acme/tool@v1" in f["snippet"] for f in exp),
        exp,
    )
    check("job env values resolve", any("actions/checkout@v4" in f["snippet"] for f in exp), exp)

    unknown = """name: unknown
on: [workflow_dispatch]
jobs:
  b:
    runs-on: ubuntu-latest
    steps:
      - uses: ${{ fromJSON(needs.pick.outputs.action) }}
"""
    fs = rb.analyze_workflow(unknown, "unknown.yml")
    check(
        "an unresolvable expression assumes worst and says so",
        any(
            f["rule"] == "gha-expression-unpinned" and "cannot be resolved" in f["title"]
            for f in fs
        ),
        fs,
    )

    big = "name: big\non: [workflow_dispatch]\njobs:\n  b:\n    runs-on: ubuntu-latest\n    strategy:\n"
    big += "      matrix:\n" + "".join(f"        k{i}: [a, b]\n" for i in range(10))
    big += "    steps:\n      - uses: ${{ matrix.k0 }}\n"
    fs = rb.analyze_workflow(big, "big.yml")
    check(
        "a matrix over the expansion cap assumes worst",
        any(f["rule"] == "gha-expression-unpinned" and "too large" in f["title"] for f in fs),
        fs,
    )


def test_parser_and_scan():
    doc = rb.parse_yaml_subset("steps:\n  - run: |\n      echo one\n      echo ${{ secrets.X }}\n")
    check(
        "YAML subset supports block scalars in list items",
        doc["steps"][0]["run"] == "echo one\necho ${{ secrets.X }}",
        doc,
    )

    with tempfile.TemporaryDirectory() as td:
        out = Path(td) / "flow.json"
        r = subprocess.run(
            [
                sys.executable,
                "repobeagle.py",
                "scan",
                "tests/fixtures/trap-gha-flow",
                "--no-docker",
                "--no-osv",
                "--no-trust",
                "--no-cache",
                "--no-color",
                "--json",
                str(out),
            ],
            cwd=ROOT,
            capture_output=True,
            text=True,
            timeout=300,
        )
        d = json.loads(out.read_text(encoding="utf-8"))
        rs = {f["rule"] for f in d["findings"]}
        check(
            "the scan integrates the data-flow findings",
            r.returncode in (0, 1, 2)
            and {"gha-expression-unpinned", "gha-secret-to-third-party", "gha-secret-in-run"} <= rs,
            sorted(rs),
        )
        check(
            "literal findings still fire alongside data-flow",
            "gha-unpinned-action" in rs,
            sorted(rs),
        )
        check(
            "the JSON stays consistent", rb.verdict_consistent(d) and rb.privacy_mode_consistent(d)
        )


if __name__ == "__main__":
    test_fixture_matrix()
    test_pinned_and_inputs_env()
    test_parser_and_scan()
    print("workflow data-flow tests passed" if not fail else "workflow data-flow tests FAILED")
    sys.exit(fail)

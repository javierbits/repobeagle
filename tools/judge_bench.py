#!/usr/bin/env python3
"""Run the balanced labeled action-judge benchmark and print JSON.

Offline by default. A real endpoint is used only with --live or --url.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from repobeagle import judge_bench


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--live", action="store_true", help="explicitly use BEAGLE_JUDGE_URL")
    parser.add_argument("--url", metavar="URL", help="judge endpoint (implies --live)")
    parser.add_argument("--repeats", type=int, default=1)
    parser.add_argument("--json", metavar="FILE", help="also write the report to FILE")
    args = parser.parse_args(argv)
    try:
        report = judge_bench.run_benchmark(
            live=bool(args.live or args.url),
            url=args.url,
            repeats=args.repeats,
        )
    except ValueError as exc:
        print(f"judge-bench: {exc}", file=sys.stderr)
        return 4
    text = json.dumps(report, indent=2, sort_keys=True)
    if args.json:
        Path(args.json).write_text(text + "\n", encoding="utf-8")
    print(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

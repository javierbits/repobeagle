#!/usr/bin/env python3
"""Select a timing-balanced shard of tests from tests/test_manifest.txt.

The assignment is deterministic longest-processing-time first: tests are sorted by
their measured weight (tests/shard_weights.txt) and placed into the currently lightest
shard.  Tests absent from the weights file default to 1.0 second.  Each shard is printed
longest first, so a parallel runner does not start its slowest test last.
"""

from __future__ import annotations

import argparse
import math
from pathlib import Path


def read_manifest(path: Path) -> list[str]:
    """Return the manifest entries in order, without comments and blank lines."""
    tests: list[str] = []
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if line and not line.startswith("#"):
            tests.append(line)
    return tests


def read_weights(path: Path | None) -> dict[str, float]:
    """Return test durations; raise when the file is missing, malformed or not finite."""
    if path is None:
        return {}
    weights: dict[str, float] = {}
    for lineno, raw in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split()
        if len(parts) != 2:
            raise ValueError(f"{path}:{lineno}: expected '<test> <seconds>'")
        test, seconds = parts
        try:
            value = float(seconds)
        except ValueError as exc:
            raise ValueError(f"{path}:{lineno}: invalid seconds {seconds!r}") from exc
        # Reason: float() accepts nan, inf and negatives, which silently wreck the balance.
        if not math.isfinite(value) or value < 0:
            raise ValueError(f"{path}:{lineno}: invalid seconds {seconds!r}")
        weights[test] = value
    return weights


def assign_shards(
    tests: list[str], weights: dict[str, float], count: int, first_shard_load: float = 0.0
) -> list[list[str]]:
    """Partition tests into count shards, each ordered longest first.

    first_shard_load is work shard 1 already carries outside the manifest.
    """
    if count < 1:
        raise ValueError("shard count must be positive")
    order = sorted(
        enumerate(tests),
        key=lambda item: (-weights.get(item[1], 1.0), item[0]),
    )
    loads = [first_shard_load] + [0.0] * (count - 1)
    buckets: list[list[str]] = [[] for _ in range(count)]
    for _index, test in order:
        shard = min(range(count), key=lambda i: (loads[i], i))
        loads[shard] += weights.get(test, 1.0)
        buckets[shard].append(test)
    return buckets


def parse_shard(value: str) -> tuple[int, int]:
    """Parse a 1-based K/N shard selector."""
    left, sep, right = value.partition("/")
    if not sep:
        raise ValueError("--shard must be K/N")
    try:
        shard, count = int(left), int(right)
    except ValueError as exc:
        raise ValueError("--shard must be K/N") from exc
    if shard < 1 or count < 1 or shard > count:
        raise ValueError("--shard needs 1 <= K <= N")
    return shard, count


def main(argv: list[str] | None = None) -> int:
    """Print the tests of the requested shard, one per line."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", type=Path, required=True)
    parser.add_argument("--weights", type=Path)
    parser.add_argument("--shard", required=True, help="K/N, 1-based")
    parser.add_argument(
        "--first-shard-load",
        type=float,
        default=0.0,
        help="weight shard 1 already carries outside the manifest, in seconds",
    )
    args = parser.parse_args(argv)
    if not math.isfinite(args.first_shard_load) or args.first_shard_load < 0:
        parser.error("--first-shard-load must be a finite, non-negative number")
    try:
        shard, count = parse_shard(args.shard)
        tests = read_manifest(args.manifest)
        weights = read_weights(args.weights)
    except (OSError, ValueError) as exc:
        parser.error(str(exc))
    selected = assign_shards(tests, weights, count, args.first_shard_load)[shard - 1]
    for test in selected:
        print(test)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

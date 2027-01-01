#!/usr/bin/env python3
"""Select a timing-balanced shard of tests from tests/test_manifest.txt.

The assignment is deterministic longest-processing-time first: tests are sorted by
their measured weight (tests/shard_weights.txt) and placed into the currently lightest
shard.  Tests absent from the weights file default to 1.0 second.
"""

from __future__ import annotations

import argparse
from pathlib import Path


def read_manifest(path: Path) -> list[str]:
    tests: list[str] = []
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if line and not line.startswith("#"):
            tests.append(line)
    return tests


def read_weights(path: Path | None) -> dict[str, float]:
    if path is None or not path.exists():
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
            weights[test] = float(seconds)
        except ValueError as exc:
            raise ValueError(f"{path}:{lineno}: invalid seconds {seconds!r}") from exc
    return weights


def assign_shards(tests: list[str], weights: dict[str, float], count: int) -> list[list[str]]:
    if count < 1:
        raise ValueError("shard count must be positive")
    positions = {test: index for index, test in enumerate(tests)}
    order = sorted(
        enumerate(tests),
        key=lambda item: (-weights.get(item[1], 1.0), item[0]),
    )
    loads = [0.0] * count
    buckets: list[list[str]] = [[] for _ in range(count)]
    for _index, test in order:
        shard = min(range(count), key=lambda i: (loads[i], i))
        loads[shard] += weights.get(test, 1.0)
        buckets[shard].append(test)
    return [sorted(bucket, key=positions.__getitem__) for bucket in buckets]


def parse_shard(value: str) -> tuple[int, int]:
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
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", type=Path, required=True)
    parser.add_argument("--weights", type=Path)
    parser.add_argument("--shard", required=True, help="K/N, 1-based")
    args = parser.parse_args(argv)
    try:
        shard, count = parse_shard(args.shard)
        tests = read_manifest(args.manifest)
        weights = read_weights(args.weights)
    except (OSError, ValueError) as exc:
        parser.error(str(exc))
    selected = assign_shards(tests, weights, count)[shard - 1]
    for test in selected:
        print(test)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

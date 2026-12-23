"""Isolated worker entry point: one JSON request on argv/stdin, bounded JSON on stdout."""

from __future__ import annotations

import json
import sys

from .contracts import canonical_json
from .workers import run_request


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    try:
        if argv:
            request = json.loads(argv[0])
        else:
            request = json.loads(sys.stdin.read(1024 * 1024))
        if not isinstance(request, dict):
            raise ValueError("request must be an object")
    except Exception as ex:
        sys.stdout.write(
            canonical_json(
                {
                    "protocol_version": 1,
                    "parser_id": "",
                    "ok": False,
                    "output": {},
                    "error_code": "malformed_request",
                    "error": str(ex)[:300],
                }
            )
        )
        return 2
    result = run_request(request)
    sys.stdout.write(canonical_json(result))
    return 0 if result.get("ok") else 1


if __name__ == "__main__":
    raise SystemExit(main())

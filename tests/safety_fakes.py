"""Deterministic test doubles for the safety program (T00).

Stdlib-only. Used by the scenario suite and unit tests so no test reaches the network,
runs a subprocess without an explicit opt-in, or depends on wall-clock time.
"""

from __future__ import annotations

import hashlib
import io
import json
import time
from dataclasses import dataclass, field
from typing import Any


class FakeClock:
    """Monotonic wall clock with explicit advance; never reads the system clock."""

    def __init__(self, start: float = 1_700_000_000.0):
        self.now = float(start)

    def time(self) -> float:
        return self.now

    def monotonic(self) -> float:
        return self.now

    def advance(self, seconds: float) -> float:
        self.now += float(seconds)
        return self.now

    def iso(self) -> str:
        return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(self.now))


@dataclass
class FakeResponse:
    status: int = 200
    body: bytes = b""
    headers: dict[str, str] = field(default_factory=dict)

    def read(self, n: int = -1) -> bytes:
        if n is None or n < 0:
            data, self.body = self.body, b""
            return data
        data, self.body = self.body[:n], self.body[n:]
        return data


class FakeTransport:
    """In-memory HTTP transport. Records every request; refuses unknown hosts."""

    def __init__(self, responses: dict[str, Any] | None = None, allow: set[str] | None = None):
        self.responses = responses or {}
        self.allow = allow if allow is not None else set()
        self.requests: list[dict[str, Any]] = []
        self.bytes_sent = 0

    def request(self, url: str, headers: dict[str, str] | None = None, timeout: float = 30):
        host = url.split("/")[2] if "://" in url else url.split("/")[0]
        self.requests.append({"url": url, "headers": dict(headers or {}), "timeout": timeout})
        if host not in self.allow:
            raise PermissionError(f"transport policy denied host {host!r}")
        spec = self.responses.get(url)
        if spec is None:
            return FakeResponse(404, b"not found")
        if callable(spec):
            spec = spec(url, dict(headers or {}))
        if isinstance(spec, FakeResponse):
            self.bytes_sent += len(spec.body)
            return FakeResponse(spec.status, spec.body, dict(spec.headers))
        if isinstance(spec, dict):
            body = spec.get("body", b"")
            if isinstance(body, str):
                body = body.encode()
            self.bytes_sent += len(body)
            return FakeResponse(spec.get("status", 200), body, spec.get("headers", {}))
        body = spec if isinstance(spec, bytes) else str(spec).encode()
        self.bytes_sent += len(body)
        return FakeResponse(200, body)


class FakeRangeServer:
    """Byte-range aware object server used to test incremental model header reads."""

    def __init__(self, objects: dict[str, bytes], ignore_ranges: bool = False):
        self.objects = dict(objects)
        self.ignore_ranges = ignore_ranges
        self.requests: list[tuple[str, str | None]] = []
        self.body_bytes = 0

    def fetch(self, url: str, headers: dict[str, str] | None = None) -> FakeResponse:
        h = headers or {}
        key = url.rsplit("/", 1)[-1]
        data = self.objects[key]
        rng = h.get("Range")
        self.requests.append((url, rng))
        if self.ignore_ranges or not rng:
            self.body_bytes += len(data)
            return FakeResponse(200, data, {"Content-Length": str(len(data))})
        start_s, _, end_s = rng.removeprefix("bytes=").partition("-")
        start = int(start_s)
        end = int(end_s) if end_s else len(data) - 1
        if start >= len(data):
            return FakeResponse(416, b"", {"Content-Range": f"bytes */{len(data)}"})
        end = min(end, len(data) - 1)
        chunk = data[start : end + 1]
        self.body_bytes += len(chunk)
        return FakeResponse(
            206,
            chunk,
            {
                "Content-Range": f"bytes {start}-{end}/{len(data)}",
                "Content-Length": str(len(chunk)),
                "ETag": hashlib.sha256(data).hexdigest(),
            },
        )


class FakeGit:
    """In-memory git resolver: immutable commit ids for refs, never shells out."""

    def __init__(self, refs: dict[str, str], commits: dict[str, dict[str, bytes]] | None = None):
        self.refs = dict(refs)
        self.commits = commits or {}
        self.calls: list[tuple[str, ...]] = []

    def resolve(self, origin: str, ref: str | None) -> str:
        self.calls.append(("resolve", origin, ref or "HEAD"))
        key = ref or "HEAD"
        if key not in self.refs:
            raise KeyError(f"unknown ref {key}")
        return self.refs[key]

    def files(self, commit: str) -> dict[str, bytes]:
        self.calls.append(("files", commit))
        return dict(self.commits.get(commit, {}))

    def clone(self, origin: str, ref: str | None, dest) -> str:
        self.calls.append(("clone", origin, ref or "HEAD"))
        commit = self.resolve(origin, ref)
        for name, data in self.files(commit).items():
            p = dest / name
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_bytes(data)
        return commit


class FakeCredentials:
    """Scoped credentials: host/scheme matching mirrors fetch._lfs_token."""

    def __init__(self, tokens: dict[str, str] | None = None):
        self.tokens = dict(tokens or {})
        self.used: list[str] = []

    def for_host(self, host: str, scheme: str) -> str | None:
        if scheme != "https":
            return None
        tok = self.tokens.get(host.lower())
        if tok:
            self.used.append(host.lower())
        return tok


@dataclass
class FakeWorkerResult:
    ok: bool = True
    output: dict[str, Any] = field(default_factory=dict)
    error: str | None = None
    duration: float = 0.0


class FakeWorker:
    """Programmable parser worker transport: timeout, crash, malformed output or valid JSON."""

    def __init__(self, result: Any = None, *, raises: Exception | None = None):
        self.result = result
        self.raises = raises
        self.calls: list[dict[str, Any]] = []

    def run(self, parser_id: str, input_path: str, budget: dict[str, Any]) -> dict[str, Any]:
        self.calls.append({"parser_id": parser_id, "input_path": input_path, "budget": budget})
        if self.raises is not None:
            raise self.raises
        if callable(self.result):
            return self.result(parser_id, input_path, budget)
        return self.result


class RecordingRunner:
    """Captures exact argv arrays instead of launching a process (T23)."""

    def __init__(self):
        self.launches: list[list[str]] = []

    def __call__(self, argv: list[str], **kwargs) -> int:
        self.launches.append(list(argv))
        return int(kwargs.get("returncode", 0))

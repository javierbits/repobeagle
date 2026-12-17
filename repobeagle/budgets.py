"""Parent-owned resource budgets with typed trusted overrides and hard ceilings (T08).

One Budget instance is shared by nested work (extraction, parsers, graph traversal,
downloads). Every charge is recorded, including failed attempts. Cancellation and
wall-clock deadlines propagate to all workers through the same object.
"""

from __future__ import annotations

import os
import threading
import time
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any

# Defaults preserve the existing archive limits and model preflight defaults.
DEFAULT_LIMITS: dict[str, int] = {
    "wall_seconds": 3600,
    "cpu_seconds": 3600,
    "peak_memory_bytes": 2 * 1024**3,
    "workers": 8,
    "open_files": 256,
    "remote_requests": 200,
    "transferred_bytes": 512 * 1024 * 1024,
    "expanded_bytes": 512 * 1024 * 1024,
    "depth": 4,
    "entry_count": 5000,
    "graph_nodes": 20000,
    "output_bytes": 16 * 1024 * 1024,
    "disk_bytes": 1024 * 1024 * 1024,
    "model_prefix_bytes": 32 * 1024 * 1024,
    "preflight_files": 8,
    "archive_entry_bytes": 64 * 1024 * 1024,
}

# Hard ceilings cannot be exceeded by any caller override (trusted or not).
HARD_CEILINGS: dict[str, int] = {
    "wall_seconds": 24 * 3600,
    "cpu_seconds": 24 * 3600,
    "peak_memory_bytes": 64 * 1024**3,
    "workers": 64,
    "open_files": 4096,
    "remote_requests": 10_000,
    "transferred_bytes": 1024**4,
    "expanded_bytes": 1024**4,
    "depth": 32,
    "entry_count": 1_000_000,
    "graph_nodes": 1_000_000,
    "output_bytes": 512 * 1024 * 1024,
    "disk_bytes": 1024**4,
    "model_prefix_bytes": 1024 * 1024 * 1024,
    "preflight_files": 10_000,
    "archive_entry_bytes": 1024**3,
}

# Counters that are measured but not enforced as a simple single limit.
USAGE_COUNTERS = (
    "bytes_read",
    "bytes_written",
    "network_body_bytes",
    "parser_calls",
    "cache_hits",
    "cache_misses",
    "expanded_members",
    "failed_attempts",
)


class BudgetExceeded(RuntimeError):
    """A budget limit was reached. Deterministic and typed for visible gaps."""

    def __init__(self, field: str, limit: int, used: int, scope: str = ""):
        self.field = field
        self.limit = limit
        self.used = used
        self.scope = scope
        super().__init__(f"budget exceeded for {field}: used {used} > limit {limit}")


class Cancelled(RuntimeError):
    """Cancellation requested; propagates through every nested worker."""


@dataclass
class Budget:
    limits: dict[str, int] = field(default_factory=lambda: dict(DEFAULT_LIMITS))
    used: dict[str, int] = field(default_factory=lambda: {k: 0 for k in DEFAULT_LIMITS})
    counters: dict[str, int] = field(default_factory=lambda: {k: 0 for k in USAGE_COUNTERS})
    started: float = field(default_factory=time.monotonic)
    _lock: threading.RLock = field(default_factory=threading.RLock, repr=False)
    _cancelled: bool = False
    _scope: str = "root"
    _clock: Any = None

    @classmethod
    def create(
        cls,
        overrides: Mapping[str, int] | None = None,
        *,
        clock: Any = None,
        scope: str = "root",
    ) -> Budget:
        limits = dict(DEFAULT_LIMITS)
        for key, value in (overrides or {}).items():
            if key not in HARD_CEILINGS:
                raise ValueError(f"unknown budget field {key!r}")
            if not isinstance(value, int) or isinstance(value, bool) or value < 0:
                raise ValueError(f"budget {key!r} must be a non-negative integer")
            if value > HARD_CEILINGS[key]:
                raise ValueError(
                    f"budget {key!r}={value} exceeds hard ceiling {HARD_CEILINGS[key]}"
                )
            limits[key] = value
        b = cls(limits=limits, _scope=scope)
        if clock is not None:
            b._clock = clock
            b.started = float(clock.time() if hasattr(clock, "time") else clock)
        return b

    @classmethod
    def from_env(cls, overrides: Mapping[str, int] | None = None) -> Budget:
        env_over = {}
        for key in HARD_CEILINGS:
            raw = os.environ.get(f"BEAGLE_BUDGET_{key.upper()}")
            if raw:
                try:
                    env_over[key] = int(raw)
                except ValueError:
                    pass
        merged = {**env_over, **(dict(overrides or {}))}
        return cls.create(merged)

    def now(self) -> float:
        if self._clock is not None:
            return float(self._clock.time() if hasattr(self._clock, "time") else self._clock())
        return time.monotonic()

    def elapsed(self) -> float:
        return max(0.0, self.now() - self.started)

    def remaining(self, field: str) -> int:
        if field not in self.limits:
            raise KeyError(field)
        if field == "wall_seconds":
            return max(0, int(self.limits[field] - self.elapsed()))
        return max(0, self.limits[field] - self.used.get(field, 0))

    def deadline(self) -> float:
        if self._clock is not None:
            return self.started + self.limits["wall_seconds"]
        return self.started + self.limits["wall_seconds"]

    def expired(self) -> bool:
        return self.elapsed() >= self.limits["wall_seconds"]

    def check_deadline(self) -> None:
        if self._cancelled:
            raise Cancelled("budget cancelled")
        if self.expired():
            raise BudgetExceeded("wall_seconds", self.limits["wall_seconds"], int(self.elapsed()))

    def charge(self, field: str, amount: int = 1, scope: str = "") -> None:
        """Charge `amount` against a limited field; raises BudgetExceeded on overflow."""
        if amount < 0:
            raise ValueError("charge amount must be non-negative")
        if field not in self.limits:
            raise KeyError(field)
        with self._lock:
            if self._cancelled:
                raise Cancelled("budget cancelled")
            if field == "wall_seconds":
                used = int(self.elapsed())
                if used + amount > self.limits[field]:
                    raise BudgetExceeded(
                        field, self.limits[field], used + amount, scope or self._scope
                    )
                return
            used = self.used.get(field, 0) + amount
            if used > self.limits[field]:
                self.counters["failed_attempts"] += 1
                raise BudgetExceeded(field, self.limits[field], used, scope or self._scope)
            self.used[field] = used

    def charge_failed_attempt(self, field: str, amount: int) -> None:
        """Charge actual bytes from a failed attempt without raising on overflow."""
        with self._lock:
            self.used[field] = self.used.get(field, 0) + max(0, int(amount))
            self.counters["failed_attempts"] += 1

    def count(self, name: str, amount: int = 1) -> None:
        with self._lock:
            if name not in self.counters:
                self.counters[name] = 0
            self.counters[name] += int(amount)

    def cancel(self) -> None:
        with self._lock:
            self._cancelled = True

    @property
    def cancelled(self) -> bool:
        return self._cancelled

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            return {
                "limits": dict(sorted(self.limits.items())),
                "used": dict(sorted(self.used.items())),
                "counters": dict(sorted(self.counters.items())),
                "elapsed_seconds": round(self.elapsed(), 3),
                "cancelled": self._cancelled,
            }

    def estimate(self, **needs: int) -> dict[str, Any]:
        """Show cost estimates first: compare requested amounts with remaining budget."""
        out = {}
        for resource, amount in needs.items():
            out[resource] = {
                "requested": int(amount),
                "remaining": self.remaining(resource),
                "within_budget": int(amount) <= self.remaining(resource),
            }
        return out

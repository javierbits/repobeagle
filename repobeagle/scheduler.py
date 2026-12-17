"""One adaptive scheduler for batch targets, tools, parsers and downloads (T24).

Separates CPU, disk and per-origin network queues, starts conservatively, reduces
concurrency under memory or rate pressure, bounds retries, coalesces concurrent
identical requests, cancels pending work on deadline, and merges results in stable
input order. Stats stay local; no telemetry is emitted.
"""

from __future__ import annotations

import os
import threading
import time
from collections import deque
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass, field
from typing import Any


@dataclass
class Task:
    fn: Callable[..., Any]
    args: tuple[Any, ...] = ()
    kwargs: dict[str, Any] = field(default_factory=dict)
    id: str | None = None
    tool: str = ""
    item: str = ""
    kind: str = "cpu"
    origin: str | None = None
    coalesce_key: str | None = None
    retries: int = 0
    order: int = 0
    cancel_event: threading.Event = field(default_factory=threading.Event)
    status: str = "pending"
    result: Any = None
    error: BaseException | None = None
    attempts: int = 0
    coalesced: bool = False
    started_at: float | None = None
    finished_at: float | None = None

    def run(self) -> Any:
        return self.fn(*self.args, **self.kwargs)


class _Group:
    def __init__(self, leader: Task):
        self.leader = leader
        self.followers: list[Task] = []
        self.done = False
        self.result: Any = None
        self.error: BaseException | None = None
        self.status = "pending"


class Scheduler:
    def __init__(
        self,
        *,
        max_workers: int | None = None,
        jobs: int | None = None,
        max_per_origin: int = 2,
        max_network: int | None = None,
        max_disk: int = 1,
        min_concurrency: int = 1,
        memory_limit_mb: float | None = None,
        memory_check: Callable[[], bool] | None = None,
        retry_delay: float = 0.0,
    ):
        cpu = os.cpu_count() or 1
        requested = jobs if jobs is not None else max_workers
        if requested is None:
            requested = min(cpu, 4)
        self.max_workers = max(1, min(int(requested), 32))
        self.min_concurrency = max(1, min(int(min_concurrency), self.max_workers))
        self.initial_limit = min(self.max_workers, max(self.min_concurrency, 2))
        self.limit = self.initial_limit
        self.max_per_origin = max(1, int(max_per_origin))
        self.max_network = max(1, int(max_network if max_network is not None else self.max_workers))
        self.max_disk = max(1, int(max_disk))
        self.memory_limit_mb = memory_limit_mb
        self.memory_check = memory_check
        self.retry_delay = max(0.0, float(retry_delay))
        self._lock = threading.RLock()
        self._cond = threading.Condition(self._lock)
        self.stats: dict[str, Any] = {
            "tasks": 0,
            "executed": 0,
            "coalesced": 0,
            "retries": 0,
            "cancelled": 0,
            "errors": 0,
            "worker_peak": 0,
            "initial_limit": self.initial_limit,
            "max_workers": self.max_workers,
            "limit_changes": 0,
            "memory_reductions": 0,
            "origin_peaks": {},
            "time_by_stage": {},
            "bytes_avoided": 0,
            "hit_reasons": {},
            "miss_reasons": {},
        }
        self._last_memory_pressure = False

    def _memory_pressure(self) -> bool:
        if self.memory_check is not None:
            try:
                return bool(self.memory_check())
            except Exception:
                return False
        if self.memory_limit_mb is not None:
            try:
                avail = None
                with open("/proc/meminfo", encoding="utf-8") as fh:
                    for line in fh:
                        if line.startswith("MemAvailable:"):
                            avail = float(line.split()[1]) / 1024.0
                            break
                if avail is not None:
                    return avail < self.memory_limit_mb
            except OSError:
                return False
        return False

    def _adjust_limit(self, success: bool):
        pressure = self._memory_pressure()
        old = self.limit
        if pressure:
            self.limit = self.min_concurrency
            if not self._last_memory_pressure:
                self.stats["memory_reductions"] += 1
        elif success:
            if self.limit < self.max_workers:
                self.limit = min(self.max_workers, self.limit + 1)
        else:
            if self.limit > self.min_concurrency:
                self.limit = max(self.min_concurrency, self.limit - 1)
        self._last_memory_pressure = pressure
        if self.limit != old:
            self.stats["limit_changes"] += 1

    def run(
        self,
        tasks: Iterable[Task],
        *,
        deadline: float | None = None,
        on_result: Callable[[Task], None] | None = None,
    ) -> list[Task]:
        """Run tasks; deadline is an absolute time.monotonic() value. Returns tasks in input order."""
        task_list = list(tasks)
        for idx, task in enumerate(task_list):
            task.order = idx
            task.status = "pending"
        self.stats["tasks"] += len(task_list)
        if not task_list:
            return []
        pending: deque[Task] = deque()
        groups: dict[str, _Group] = {}
        for task in task_list:
            if task.coalesce_key and task.coalesce_key in groups:
                group = groups[task.coalesce_key]
                group.followers.append(task)
                task.coalesced = True
                self.stats["coalesced"] += 1
            else:
                if task.coalesce_key:
                    groups[task.coalesce_key] = _Group(task)
                pending.append(task)
        active = {"total": 0, "cpu": 0, "disk": 0, "network": 0}
        origin_active: dict[str, int] = {}
        stop = threading.Event()
        worker_threads: list[threading.Thread] = []

        def finish_group(task: Task, status: str, result: Any, error: BaseException | None):
            group = groups.get(task.coalesce_key) if task.coalesce_key else None
            if group is None or group.leader is not task:
                return
            group.done = True
            group.status = status
            group.result = result
            group.error = error
            for follower in group.followers:
                follower.status = status
                follower.result = result
                follower.error = error
                follower.attempts = task.attempts
                follower.started_at = task.started_at
                follower.finished_at = task.finished_at
                if on_result:
                    on_result(follower)

        def runnable(task: Task) -> bool:
            if active["total"] >= self.limit or active["total"] >= self.max_workers:
                return False
            if task.kind == "disk" and active["disk"] >= self.max_disk:
                return False
            if task.kind == "network":
                if active["network"] >= self.max_network:
                    return False
                origin = task.origin or ""
                if origin_active.get(origin, 0) >= self.max_per_origin:
                    return False
            return True

        def take_runnable() -> Task | None:
            for i, task in enumerate(pending):
                if runnable(task):
                    del pending[i]
                    return task
            return None

        def mark_active(task: Task, delta: int):
            active["total"] += delta
            if task.kind == "disk":
                active["disk"] += delta
            elif task.kind == "network":
                active["network"] += delta
                origin = task.origin or ""
                origin_active[origin] = origin_active.get(origin, 0) + delta
                if delta > 0:
                    peak = self.stats["origin_peaks"].get(origin, 0)
                    if origin_active[origin] > peak:
                        self.stats["origin_peaks"][origin] = origin_active[origin]

        def cancel_task(task: Task, reason: str = "deadline"):
            task.cancel_event.set()
            if task.status == "pending":
                task.status = "cancelled"
                task.error = TimeoutError(reason)
                self.stats["cancelled"] += 1
                finish_group(task, "cancelled", None, task.error)
                if on_result:
                    on_result(task)

        def worker():
            while True:
                task = None
                with self._cond:
                    while True:
                        if deadline is not None and time.monotonic() >= deadline:
                            for p in list(pending):
                                pending.remove(p)
                                cancel_task(p, "deadline reached")
                            stop.set()
                            self._cond.notify_all()
                            return
                        if not pending and active["total"] == 0:
                            stop.set()
                            self._cond.notify_all()
                            return
                        if stop.is_set():
                            return
                        task = take_runnable()
                        if task is not None:
                            break
                        self._cond.wait(timeout=0.02)
                    task.status = "running"
                    task.started_at = time.monotonic()
                    task.attempts += 1
                    mark_active(task, +1)
                    if active["total"] > self.stats["worker_peak"]:
                        self.stats["worker_peak"] = active["total"]
                try:
                    result = task.run()
                    error = None
                except BaseException as ex:
                    result = None
                    error = ex
                with self._cond:
                    task.finished_at = time.monotonic()
                    mark_active(task, -1)
                    elapsed = task.finished_at - (task.started_at or task.finished_at)
                    stage = task.tool or task.kind
                    self.stats["time_by_stage"][stage] = (
                        self.stats["time_by_stage"].get(stage, 0.0) + elapsed
                    )
                    expired = deadline is not None and time.monotonic() >= deadline
                    if (
                        error is not None
                        and task.attempts <= task.retries
                        and not expired
                        and not task.cancel_event.is_set()
                    ):
                        self.stats["retries"] += 1
                        task.status = "pending"
                        pending.append(task)
                        self._adjust_limit(False)
                        if self.retry_delay:
                            self._cond.release()
                            try:
                                time.sleep(self.retry_delay)
                            finally:
                                self._cond.acquire()
                        self._cond.notify_all()
                        continue
                    if error is not None:
                        task.status = (
                            "cancelled" if (expired or task.cancel_event.is_set()) else "error"
                        )
                        task.error = error
                        if task.status == "cancelled":
                            self.stats["cancelled"] += 1
                        else:
                            self.stats["errors"] += 1
                        self._adjust_limit(False)
                    elif expired or task.cancel_event.is_set():
                        task.status = "cancelled"
                        task.error = TimeoutError("cancelled at deadline")
                        self.stats["cancelled"] += 1
                        self._adjust_limit(False)
                    else:
                        task.status = "ok"
                        task.result = result
                        self.stats["executed"] += 1
                        if isinstance(result, dict):
                            self.stats["bytes_avoided"] += int(result.get("bytes_avoided") or 0)
                            if result.get("hit_reason"):
                                key = str(result["hit_reason"])
                                self.stats["hit_reasons"][key] = (
                                    self.stats["hit_reasons"].get(key, 0) + 1
                                )
                            if result.get("miss_reason"):
                                key = str(result["miss_reason"])
                                self.stats["miss_reasons"][key] = (
                                    self.stats["miss_reasons"].get(key, 0) + 1
                                )
                        self._adjust_limit(True)
                    finish_group(task, task.status, task.result, task.error)
                    if on_result:
                        on_result(task)
                    self._cond.notify_all()

        n_threads = self.max_workers
        for _ in range(n_threads):
            t = threading.Thread(target=worker, name="repobeagle-scheduler", daemon=True)
            worker_threads.append(t)
            t.start()
        with self._cond:
            while True:
                if not pending and active["total"] == 0:
                    stop.set()
                    self._cond.notify_all()
                    break
                if deadline is not None and time.monotonic() >= deadline:
                    for p in list(pending):
                        pending.remove(p)
                        cancel_task(p, "deadline reached")
                    for task in task_list:
                        if task.status == "running":
                            task.cancel_event.set()
                    stop.set()
                    self._cond.notify_all()
                    break
                self._cond.wait(timeout=0.02)
        join_deadline = time.monotonic() + 1.0
        for t in worker_threads:
            remaining = max(0.0, join_deadline - time.monotonic())
            t.join(timeout=remaining)
        with self._lock:
            for task in task_list:
                if task.status == "running":
                    task.status = "cancelled"
                    task.error = TimeoutError("cancelled while running")
                    task.cancel_event.set()
                    self.stats["cancelled"] += 1
                    finish_group(task, "cancelled", None, task.error)
        return sorted(task_list, key=lambda t: t.order)

    def map_stream(
        self,
        items: Iterable[Any],
        fn: Callable[[Any], Any],
        *,
        max_pending: int = 8,
        deadline: float | None = None,
    ) -> Iterator[Any]:
        """Bounded streaming map with backpressure; preserves input order."""
        pending_items: deque[Any] = deque()
        it = iter(items)
        exhausted = False

        def fill():
            nonlocal exhausted
            while not exhausted and len(pending_items) < max(1, int(max_pending)):
                try:
                    pending_items.append(next(it))
                except StopIteration:
                    exhausted = True
                    break

        fill()
        while pending_items:
            batch = [pending_items.popleft() for _ in range(len(pending_items))]
            tasks = [
                Task(fn=fn, args=(item,), item=str(idx), order=idx)
                for idx, item in enumerate(batch)
            ]
            results = self.run(tasks, deadline=deadline)
            for task in results:
                if task.status == "ok":
                    yield task.result
                else:
                    raise task.error or RuntimeError(f"task {task.status}")
            fill()

    def run_values(self, tasks: Iterable[Task], *, deadline: float | None = None) -> list[Any]:
        results = self.run(tasks, deadline=deadline)
        for task in results:
            if task.status != "ok":
                raise task.error or RuntimeError(f"task {task.status}")
        return [task.result for task in results]

    def stats_snapshot(self) -> dict[str, Any]:
        with self._lock:
            import json

            return json.loads(json.dumps(self.stats))

"""Local foreground watch (T27), distinct from serve subscriptions in watch.py.

Runs local reassessment in the foreground. It never installs a daemon or scheduler
silently: ``render_scheduler_setup`` only prints an explicit optional snippet.
Supports --once, configurable intervals, bounded retries, jitter, cancellation via
a stop event/signal, and persisted next-run state with atomic private writes.
Default output is local; external notifications require explicit configuration,
an allowed destination with destination safeguards, and explicit authorization.
"""

from __future__ import annotations

import ipaddress
import json
import os
import random
import tempfile
import time
import urllib.parse
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any

from .intelligence import IntelligenceStore
from .local_inventory import LocalInventory
from .recheck import recheck as default_recheck

STATE_SCHEMA = "repobeagle-local-watch-state"
STATE_VERSION = 1


def default_state_path() -> Path:
    state = os.environ.get("XDG_STATE_HOME")
    if state:
        return Path(state) / "repobeagle" / "local-watch-state.json"
    return (
        Path(os.environ.get("HOME") or "/tmp")
        / ".local"
        / "state"
        / "repobeagle"
        / "local-watch-state.json"
    )


def render_scheduler_setup(kind: str, *, command: str, interval: int = 3600) -> dict[str, Any]:
    """Return an explicit scheduler snippet; never installs or modifies host schedulers."""
    kind = (kind or "").lower()
    minutes = max(1, int(interval) // 60)
    if kind == "cron":
        text = f"# optional explicit setup (not installed automatically)\n*/{minutes} * * * * {command}\n"
        return {"kind": "cron", "installed": False, "snippet": text, "path": None}
    if kind == "systemd":
        text = (
            "[Unit]\nDescription=RepoBeagle local watch (optional, explicit)\n\n"
            "[Service]\nType=oneshot\nExecStart=" + command + "\n\n"
            "[Install]\nWantedBy=default.target\n"
        )
        return {
            "kind": "systemd",
            "installed": False,
            "snippet": text,
            "path": "~/.config/systemd/user/repobeagle-local-watch.service",
        }
    if kind == "launchd":
        text = (
            '<?xml version="1.0" encoding="UTF-8"?>\n'
            '<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">\n'
            '<plist version="1.0"><dict><key>Label</key><string>com.repobeagle.localwatch</string>'
            "<key>ProgramArguments</key><array><string>sh</string><string>-c</string><string>"
            + command
            + "</string></array>"
            f"<key>StartInterval</key><integer>{int(interval)}</integer></dict></plist>\n"
        )
        return {
            "kind": "launchd",
            "installed": False,
            "snippet": text,
            "path": "~/Library/LaunchAgents/com.repobeagle.localwatch.plist",
        }
    raise ValueError(f"unsupported scheduler kind {kind!r} (use cron, systemd or launchd)")


def validate_notification_config(
    config: Mapping[str, Any] | None, destination: str | None
) -> dict[str, Any]:
    """Destination safeguards and explicit authorization for external notifications."""
    if not config:
        return {"allowed": False, "reason": "external notifications disabled by default"}
    if not config.get("notifications_enabled"):
        return {"allowed": False, "reason": "notifications not enabled"}
    if not config.get("authorized"):
        return {"allowed": False, "reason": "explicit notification authorization required"}
    if not destination:
        return {"allowed": False, "reason": "notification destination not configured"}
    try:
        u = urllib.parse.urlsplit(str(destination))
    except Exception:
        return {"allowed": False, "reason": "invalid notification destination"}
    if u.scheme != "https" or not u.hostname or u.username or u.password:
        return {
            "allowed": False,
            "reason": "notification destination must be https without credentials",
        }
    host = u.hostname.lower()
    if host in ("localhost",) or host.endswith(".localhost"):
        return {"allowed": False, "reason": "notification destination must not be loopback"}
    try:
        ip = ipaddress.ip_address(host)
        if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast:
            return {"allowed": False, "reason": "notification destination must be a public address"}
    except ValueError:
        pass
    allowed = config.get("allowed_destinations")
    if allowed:
        origins = {str(urllib.parse.urlsplit(str(d)).netloc.lower()) for d in allowed if d}
        if u.netloc.lower() not in origins:
            return {
                "allowed": False,
                "reason": "notification destination not in allowed_destinations",
            }
    return {"allowed": True, "reason": "authorized", "destination": destination}


class LocalWatch:
    def __init__(
        self,
        inventory: LocalInventory,
        *,
        snapshot: Mapping[str, Any] | None = None,
        snapshot_store: IntelligenceStore | None = None,
        trust: Any = None,
        state_path: str | Path | None = None,
        interval: float = 3600,
        jitter: float = 0,
        retries: int = 0,
        retry_delay: float = 0,
        offline: bool = False,
        dry_run: bool = False,
        policy_digest: str | None = None,
        ruleset_version: str | None = None,
        parser_versions: Mapping[str, Any] | None = None,
        trust_roots_digest: str | None = None,
        notification_config: Mapping[str, Any] | None = None,
        destination: str | None = None,
        rng: random.Random | None = None,
        clock: Callable[[], float] | None = None,
        sleep: Callable[[float, Any], bool] | None = None,
        recheck_fn: Callable[..., dict[str, Any]] | None = None,
        sender: Callable[[str, dict[str, Any]], int] | None = None,
    ):
        self.inventory = inventory
        self.snapshot = snapshot
        self.snapshot_store = snapshot_store
        self.trust = trust
        self.state_path = Path(state_path) if state_path is not None else default_state_path()
        self.interval = max(0.0, float(interval))
        self.jitter = max(0.0, float(jitter))
        self.retries = max(0, int(retries))
        self.retry_delay = max(0.0, float(retry_delay))
        self.offline = offline
        self.dry_run = dry_run
        self.policy_digest = policy_digest
        self.ruleset_version = ruleset_version
        self.parser_versions = parser_versions
        self.trust_roots_digest = trust_roots_digest
        self.notification_config = notification_config
        self.destination = destination
        self.rng = rng or random.Random()
        self.clock = clock or time.time
        self.sleep = sleep or (
            lambda seconds, stop_event: (
                bool(stop_event.wait(seconds))
                if hasattr(stop_event, "wait")
                else time.sleep(seconds)
            )
        )
        self.recheck_fn = recheck_fn or default_recheck
        self.sender = sender or self._default_send

    def _default_send(self, destination: str, payload: dict[str, Any]) -> int:
        import urllib.request

        data = json.dumps(payload, sort_keys=True).encode("utf-8")
        req = urllib.request.Request(
            destination, data=data, headers={"Content-Type": "application/json"}
        )
        with urllib.request.urlopen(req, timeout=10) as resp:
            return int(getattr(resp, "status", 200))

    def load_state(self) -> dict[str, Any]:
        try:
            if not self.state_path.is_file() or self.state_path.is_symlink():
                return {}
            doc = json.loads(self.state_path.read_text(encoding="utf-8"))
            return doc if isinstance(doc, dict) and doc.get("schema") == STATE_SCHEMA else {}
        except (OSError, ValueError):
            return {}

    def save_state(self, state: Mapping[str, Any]) -> None:
        self.state_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        try:
            os.chmod(self.state_path.parent, 0o700)
        except OSError:
            pass
        doc = dict(state)
        doc["schema"] = STATE_SCHEMA
        doc["version"] = STATE_VERSION
        fd, tmp = tempfile.mkstemp(prefix=".tmp-watch-", dir=str(self.state_path.parent))
        try:
            os.fchmod(fd, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump(doc, fh, sort_keys=True, indent=2)
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp, self.state_path)
            os.chmod(self.state_path, 0o600)
        except Exception:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise

    def _next_run(self, now: float) -> float:
        offset = self.rng.uniform(0, self.jitter) if self.jitter > 0 else 0.0
        return now + self.interval + offset

    def _run_cycle(self, state: dict[str, Any], stop_event: Any) -> dict[str, Any]:
        now = self.clock()
        attempts = 0
        last_error = None
        result = None
        while attempts <= self.retries:
            attempts += 1
            if stop_event is not None and getattr(stop_event, "is_set", lambda: False)():
                return {
                    "ok": False,
                    "cancelled": True,
                    "attempts": attempts - 1,
                    "result": None,
                    "error": "cancelled",
                }
            try:
                result = self.recheck_fn(
                    self.inventory,
                    snapshot=self.snapshot,
                    snapshot_store=self.snapshot_store,
                    trust=self.trust,
                    now=now,
                    offline=self.offline,
                    dry_run=self.dry_run,
                    policy_digest=self.policy_digest,
                    ruleset_version=self.ruleset_version,
                    parser_versions=self.parser_versions,
                    trust_roots_digest=self.trust_roots_digest,
                )
                last_error = None
                break
            except Exception as ex:
                last_error = f"{type(ex).__name__}: {ex}"
                if attempts <= self.retries and self.retry_delay > 0:
                    self.sleep(self.retry_delay, stop_event)
        ok = result is not None and last_error is None
        return {
            "ok": ok,
            "attempts": attempts,
            "result": result,
            "error": last_error,
            "cancelled": False,
        }

    def _deliver(self, result: Mapping[str, Any]) -> dict[str, Any]:
        alerts = result.get("alerts") or []
        created = result.get("alerts_created") or 0
        if not alerts or not created:
            return {"sent": False, "reason": "no new alerts"}
        check = validate_notification_config(self.notification_config, self.destination)
        if not check.get("allowed"):
            return {"sent": False, "reason": check.get("reason")}
        if self.dry_run:
            return {
                "sent": False,
                "reason": "dry-run does not send notifications",
                "would_send": True,
            }
        payload = {
            "schema": "repobeagle-local-watch-alert",
            "schema_version": 1,
            "alerts": alerts,
            "generated_at": self.clock(),
        }
        try:
            status = self.sender(str(self.destination), payload)
            return {"sent": 200 <= int(status) < 300, "status": int(status)}
        except Exception as ex:
            return {"sent": False, "reason": f"notification failed: {type(ex).__name__}: {ex}"}

    def run(
        self,
        *,
        once: bool = False,
        max_cycles: int | None = None,
        stop_event: Any = None,
    ) -> dict[str, Any]:
        state = self.load_state()
        state.setdefault("runs", 0)
        state.setdefault("consecutive_failures", 0)
        state.setdefault("alerts_created_total", 0)
        state["interval"] = self.interval
        state["jitter"] = self.jitter
        state["retries"] = self.retries
        cycles = 0
        cancelled = False
        notifications: list[dict[str, Any]] = []
        waits: list[float] = []
        while max_cycles is None or cycles < max_cycles:
            if stop_event is not None and getattr(stop_event, "is_set", lambda: False)():
                cancelled = True
                break
            now = self.clock()
            next_run = state.get("next_run_at")
            if not once and isinstance(next_run, (int, float)) and next_run > now:
                wait = float(next_run - now)
                waits.append(wait)
                stopped = self.sleep(wait, stop_event)
                if stopped or (
                    stop_event is not None and getattr(stop_event, "is_set", lambda: False)()
                ):
                    cancelled = True
                    break
                now = self.clock()
            cycle = self._run_cycle(state, stop_event)
            if cycle.get("cancelled"):
                cancelled = True
                break
            state["runs"] = int(state.get("runs", 0)) + 1
            state["last_run_at"] = now
            state["last_status"] = "ok" if cycle["ok"] else "error"
            state["last_error"] = cycle["error"]
            state["last_attempts"] = cycle["attempts"]
            if cycle["ok"]:
                state["consecutive_failures"] = 0
                result = cycle["result"] or {}
                state["last_alerts"] = len(result.get("alerts") or [])
                state["alerts_created_total"] = int(state.get("alerts_created_total", 0)) + int(
                    result.get("alerts_created") or 0
                )
                state["last_alerts_created"] = int(result.get("alerts_created") or 0)
                note = self._deliver(result)
                if note.get("sent") or note.get("reason") not in (None, "no new alerts"):
                    notifications.append(note)
                state["last_notification"] = note
            else:
                state["consecutive_failures"] = int(state.get("consecutive_failures", 0)) + 1
                state["last_result_error"] = cycle["error"]
            state["next_run_at"] = self._next_run(now)
            self.save_state(state)
            cycles += 1
            if once:
                break
        return {
            "schema": "local-watch-result",
            "schema_version": 1,
            "cycles": cycles,
            "cancelled": cancelled,
            "state": state,
            "state_path": str(self.state_path),
            "waits": waits,
            "notifications": notifications,
            "daemon_installed": False,
            "files_deleted": 0,
            "local_only": True,
            "direct_external_loaders": "not controlled by RepoBeagle",
        }

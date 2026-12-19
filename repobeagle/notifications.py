"""Opt-in notification adapters for local watch alerts.

External delivery is disabled by default. Every destination must be explicitly
authorized, use https without credentials, resolve syntactically to a public host
(no loopback/private/link-local literals) and pass the optional allowlist. Adapters
shape the payload for generic webhooks, Slack and Discord; tests inject a mock
sender and never touch the network.
"""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
import urllib.parse
import urllib.request
from collections.abc import Callable, Mapping
from typing import Any

ADAPTERS = ("webhook", "slack", "discord")
ALERT_SCHEMA = "repobeagle-local-watch-alert"
ALERT_VERSION = 1
MAX_ALERTS = 50
MAX_STRING = 500
PRIVATE_KEYS = frozenset({"path", "paths", "location", "locations", "file", "files"})


class NotificationError(ValueError):
    """An external notification request is invalid or not authorized."""


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Refuse redirects so webhook tokens are never forwarded to another host."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise NotificationError("notification redirects are refused")


def _redact_destination(destination: str | None) -> str:
    """Return scheme://host only; webhook paths/queries often embed secrets."""
    if not destination:
        return ""
    try:
        u = urllib.parse.urlsplit(str(destination))
        host = u.hostname or ""
        if u.port and u.port not in (80, 443):
            host = f"{host}:{u.port}"
        return f"{u.scheme}://{host}/…" if (u.path or u.query) else f"{u.scheme}://{host}"
    except Exception:
        return "[redacted]"


def validate_notification_config(
    config: Mapping[str, Any] | None, destination: str | None
) -> dict[str, Any]:
    """Destination safeguards and explicit authorization for external notifications."""
    if not isinstance(config, Mapping) or not config:
        return {"allowed": False, "reason": "external notifications disabled by default"}
    if config.get("notifications_enabled") is not True:
        return {"allowed": False, "reason": "notifications not enabled"}
    if config.get("authorized") is not True:
        return {"allowed": False, "reason": "explicit notification authorization required"}
    if not destination:
        return {"allowed": False, "reason": "notification destination not configured"}
    adapter = str(config.get("adapter") or "webhook").lower()
    if adapter not in ADAPTERS:
        return {"allowed": False, "reason": f"unsupported notification adapter {adapter!r}"}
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
    if adapter == "slack" and host != "hooks.slack.com":
        return {"allowed": False, "reason": "slack adapter requires hooks.slack.com"}
    if adapter == "discord" and (
        host not in ("discord.com", "discordapp.com") or not u.path.startswith("/api/webhooks/")
    ):
        return {"allowed": False, "reason": "discord adapter requires a discord webhook URL"}
    secret = config.get("secret")
    if secret is not None and (
        not isinstance(secret, str) or not secret or len(secret) > 1024 or "\n" in secret
    ):
        return {
            "allowed": False,
            "reason": "notification secret must be a short single-line string",
        }
    return {
        "allowed": True,
        "reason": "authorized",
        "destination": _redact_destination(destination),
        "adapter": adapter,
    }


def _sanitize(value: Any, depth: int = 0) -> Any:
    if depth > 4:
        return None
    if isinstance(value, str):
        return value[:MAX_STRING]
    if isinstance(value, (int, float, bool)) or value is None:
        return value
    if isinstance(value, list):
        return [_sanitize(v, depth + 1) for v in value[:MAX_ALERTS]]
    if isinstance(value, dict):
        return {
            str(k): _sanitize(v, depth + 1)
            for k, v in value.items()
            if str(k).lower() not in PRIVATE_KEYS
        }
    return str(value)[:MAX_STRING]


def build_alert_payload(result: Mapping[str, Any], now: float) -> dict[str, Any]:
    """Bounded alert payload with local paths and raw findings removed."""
    raw_alerts: list[Any] = result["alerts"] if isinstance(result.get("alerts"), list) else []
    alerts = [_sanitize(a) for a in raw_alerts[:MAX_ALERTS] if isinstance(a, Mapping)]
    try:
        created = int(result.get("alerts_created") or 0)
    except (TypeError, ValueError):
        created = len(alerts)
    return {
        "schema": ALERT_SCHEMA,
        "schema_version": ALERT_VERSION,
        "alerts": alerts,
        "alerts_created": created,
        "generated_at": int(now),
    }


def _summary_text(payload: Mapping[str, Any]) -> str:
    alerts = payload.get("alerts") or []
    lines = [f"RepoBeagle alert: {len(alerts)} item(s)"]
    for alert in alerts[:10]:
        if not isinstance(alert, Mapping):
            continue
        if alert.get("kind") == "dependency_change":
            lines.append(
                f"- dependency change: +{len(alert.get('added') or [])} / -{len(alert.get('removed') or [])}"
            )
            continue
        digest = str(alert.get("digest") or "")[:24]
        old = alert.get("old_action") or "?"
        new = alert.get("new_action") or alert.get("action") or "?"
        reason = str(alert.get("reason") or "")
        lines.append(f"- {digest} {old}->{new}: {reason[:160]}")
    return "\n".join(lines)


def _signature(secret: str, body: bytes) -> str:
    return "sha256=" + hmac.new(secret.encode("utf-8"), body, hashlib.sha256).hexdigest()


def build_request(
    adapter: str, payload: Mapping[str, Any], *, secret: str | None = None
) -> tuple[bytes, dict[str, str]]:
    """Return (body, headers) for one adapter; never performs I/O."""
    if adapter == "webhook":
        body = json.dumps(payload, sort_keys=True).encode("utf-8")
        headers = {"Content-Type": "application/json", "User-Agent": "repobeagle"}
        if secret:
            headers["X-Repobeagle-Signature"] = _signature(secret, body)
        return body, headers
    if adapter == "slack":
        body = json.dumps({"text": _summary_text(payload)}).encode("utf-8")
        return body, {"Content-Type": "application/json", "User-Agent": "repobeagle"}
    if adapter == "discord":
        body = json.dumps({"content": _summary_text(payload)[:1900]}).encode("utf-8")
        return body, {"Content-Type": "application/json", "User-Agent": "repobeagle"}
    raise NotificationError(f"unsupported notification adapter {adapter!r}")


def _default_send(destination: str, body: bytes, headers: dict[str, str], timeout: float) -> int:
    req = urllib.request.Request(destination, data=body, headers=headers)
    opener = urllib.request.build_opener(_NoRedirectHandler())
    with opener.open(req, timeout=timeout) as resp:
        return int(getattr(resp, "status", 200))


def deliver(
    config: Mapping[str, Any] | None,
    destination: str | None,
    result: Mapping[str, Any],
    *,
    now: float,
    sender: Callable[[str, bytes, dict[str, str]], int] | None = None,
    timeout: float = 8.0,
) -> dict[str, Any]:
    """Validate and deliver one alert payload. Returns a delivery note, never raises."""
    check = validate_notification_config(config, destination)
    if not check.get("allowed"):
        return {"sent": False, "reason": check.get("reason")}
    adapter = str(check["adapter"])
    payload = build_alert_payload(result, now)
    if not payload["alerts"]:
        return {"sent": False, "reason": "no alerts"}
    secret = config.get("secret") if config else None
    body, headers = build_request(adapter, payload, secret=str(secret) if secret else None)
    try:
        send = sender or (lambda dest, b, h: _default_send(dest, b, h, timeout))
        status = int(send(str(destination), body, headers))
        return {
            "sent": 200 <= status < 300,
            "status": status,
            "adapter": adapter,
            "destination": _redact_destination(destination),
        }
    except Exception as ex:
        return {"sent": False, "reason": f"notification failed: {type(ex).__name__}"}

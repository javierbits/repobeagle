"""U20 watch subscriptions: verdict-change events for a repository.

Subscriptions live in the serve cache and are keyed by (repo, channel). A change event is
built only when a new commit/tree report differs from the previous one for that repository
(or a previously unseen rule id appears), so re-serving an unchanged SHA emits nothing.

Push channels (webhook, Slack) receive an HMAC-SHA256 signature over the exact request body.
Feed channels (JSON, RSS) are pull-only and authenticated by the unguessable subscription id.
"""

import hashlib
import hmac
import ipaddress
import json
import os
import re
import secrets
import socket
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from datetime import datetime
from email.utils import format_datetime
from pathlib import Path
from xml.sax.saxutils import escape

from .core import SEV_ORDER, VERSION, _dict_field, _rule_of, diff_reports

CHANNELS = ("webhook", "slack", "json", "rss")
PUSH_CHANNELS = ("webhook", "slack")
FEED_CHANNELS = ("json", "rss")
WATCH_VERSION = 1
WATCH_MAX_BODY = 16_384
WATCH_MAX_EVENTS = 20
WATCH_MAX_URL = 2048
WATCH_MAX_PER_REPO = 20
WATCH_MAX_TOTAL = 1000
WATCH_ID_RE = re.compile(r"^[A-Za-z0-9_-]{16,64}$")
WATCH_REPO_RE = re.compile(r"^[A-Za-z0-9_.-]{1,100}/[A-Za-z0-9_.-]{1,100}$")

__all__ = [
    "CHANNELS",
    "FEED_CHANNELS",
    "PUSH_CHANNELS",
    "WATCH_MAX_BODY",
    "WATCH_VERSION",
    "WatchError",
    "WatchStore",
]


class WatchError(Exception):
    """A client-safe subscription error answered by `serve`."""

    def __init__(self, code, message):
        super().__init__(message)
        self.code = code
        self.message = message


def _now():
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def _signature(secret, body):
    return "sha256=" + hmac.new(secret.encode("utf-8"), body, hashlib.sha256).hexdigest()


class _GuardedRedirect(urllib.request.HTTPRedirectHandler):
    """Follow a webhook redirect only when the target still passes URL validation.

    Prevents a public receiver from bouncing delivery to loopback/link-local addresses
    (the initial URL was checked, but urllib otherwise follows redirects unchecked).

    A POST keeps its method and signed body: urllib turns 301/302/303 into a bodyless GET
    (the receiver loses the event and its signature) and refuses to follow 307/308 for a
    POST at all, so both cases are handled here.
    """

    def __init__(self, check):
        self.check = check

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if self.check(newurl):
            return None  # keep the 30x response, so _deliver records the delivery as failed
        if req.get_method() == "POST":
            new = urllib.request.Request(
                newurl,
                data=req.data,
                method="POST",
                origin_req_host=req.origin_req_host,
                unverifiable=True,
            )
            for name, value in req.headers.items():
                if name.lower() not in ("content-length", "host"):
                    new.add_header(name, value)
            return new
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _active_rules(report):
    return {
        (f.get("rule") or _rule_of(f))
        for f in report.get("findings") or []
        if isinstance(f, dict) and not f.get("suppressed") and f.get("severity") in SEV_ORDER
    }


def _change(previous, current):
    """The transition/new-rule payload for two reports of the same repository, or None.

    A profile, ruleset or privacy-mode change is a scanner change, not a repository change: it
    re-baselines silently so an upgrade cannot fire a notification per repository.
    """
    pm, cm = previous.get("meta") or {}, current.get("meta") or {}
    for key in ("profile", "ruleset", "ruleset_version", "privacy_mode"):
        if pm.get(key) != cm.get(key):
            return None
    # The ruleset digest covers only the privacy rule list; the tool version covers every
    # scanner change (agent/release/telemetry rules), so an upgrade must not page watchers.
    if previous.get("version") != current.get("version"):
        return None
    if _dict_field(pm, "service").get("version") != _dict_field(cm, "service").get("version"):
        return None
    before, after = str(previous.get("verdict") or ""), str(current.get("verdict") or "")
    prev_rules = _active_rules(previous)
    added, _, _, _ = diff_reports(previous, current)
    all_new_rules = sorted({(f.get("rule") or _rule_of(f)) for f in added} - prev_rules)
    transition = f"{before}->{after}" if before and after and before != after else ""
    if not transition and not all_new_rules:
        return None
    counts = current.get("counts") if isinstance(current.get("counts"), dict) else {}
    slim = []
    for f in added[:20]:
        slim.append(
            {
                "severity": f.get("severity"),
                "rule": f.get("rule") or _rule_of(f),
                "file": f.get("file"),
                "line": f.get("line"),
                "title": f.get("title"),
            }
        )
    return {
        "previous_verdict": before,
        "verdict": after,
        "transition": transition,
        "new_rules": all_new_rules[:50],
        "new_rules_total": len(all_new_rules),
        "added": slim,
        "counts": counts,
    }


def _rss(record, events):
    slug = record["repo"]
    title = f"RepoBeagle watch: {slug}"
    base = record.get("_base") or ""
    items = []
    for event in events:
        link = f"{base}/o/{slug}" if base else f"/o/{slug}"
        summary = event.get("transition") or "new findings"
        rules = ", ".join(event.get("new_rules") or []) or "no new rule ids"
        desc = f"{summary}; verdict {event.get('verdict')}; new rules: {rules}"
        try:
            when = format_datetime(
                datetime.fromisoformat(str(event.get("created_at")).replace("Z", "+00:00"))
            )
        except (TypeError, ValueError):
            when = ""
        items.append(
            "<item>"
            f"<title>{escape(f'{slug}: {summary}')}</title>"
            f"<link>{escape(link)}</link>"
            f'<guid isPermaLink="false">{escape(str(event.get("id") or ""))}</guid>'
            f"<pubDate>{escape(when)}</pubDate>"
            f"<description>{escape(desc)}</description>"
            "</item>"
        )
    return (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<rss version="2.0"><channel>'
        f"<title>{escape(title)}</title>"
        f"<link>{escape((base + '/o/' + slug) if base else '/o/' + slug)}</link>"
        "<description>Verdict-change events for this repository.</description>"
        + "".join(items)
        + "</channel></rss>\n"
    )


class WatchStore:
    """Persistent subscriptions and their bounded event history.

    The file lives under the serve cache, mode 0600. All mutation is lock-guarded and written
    atomically. Delivery never raises into a scan: a failing receiver is recorded and the next
    change still delivers.
    """

    def __init__(
        self,
        cache,
        public_url="",
        allow_private=False,
        timeout=8,
        max_per_repo=WATCH_MAX_PER_REPO,
        max_total=WATCH_MAX_TOTAL,
    ):
        self.base = Path(cache) / "_watch"
        self.file = self.base / "subscriptions.json"
        self.base.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(self.base, 0o700)
        except OSError:
            pass
        self.public_url = (public_url or "").rstrip("/")
        self.allow_private = bool(allow_private)
        self.timeout = max(1, int(timeout or 8))
        self.max_per_repo = int(max_per_repo)
        self.max_total = int(max_total)
        self._guard = threading.Lock()
        self.data = self._load()

    # --- persistence -------------------------------------------------------
    def _load(self):
        try:
            raw = self.file.read_text(encoding="utf-8")
            doc = json.loads(raw)
            if not (
                isinstance(doc, dict)
                and doc.get("version") == WATCH_VERSION
                and isinstance(doc.get("subscriptions"), dict)
            ):
                raise ValueError("unexpected document")
            clean = {}
            for sid, record in doc["subscriptions"].items():
                if not (
                    isinstance(record, dict) and isinstance(sid, str) and WATCH_ID_RE.fullmatch(sid)
                ):
                    continue
                if not (
                    WATCH_REPO_RE.fullmatch(str(record.get("repo") or ""))
                    and record.get("channel") in CHANNELS
                    and isinstance(record.get("secret"), str)
                    and record["secret"]
                ):
                    continue
                record.setdefault("events", [])
                record.setdefault("deliveries", {"ok": 0, "failed": 0})
                record.setdefault("created_at", _now())
                clean[sid] = record
            return {"version": WATCH_VERSION, "subscriptions": clean}
        except FileNotFoundError:
            return {"version": WATCH_VERSION, "subscriptions": {}}
        except (OSError, ValueError) as ex:
            print(f"watch: ignoring unreadable {self.file} ({ex})", file=sys.stderr)
            return {"version": WATCH_VERSION, "subscriptions": {}}

    def _save(self):
        tmp = self.file.with_name(self.file.name + ".tmp")
        tmp.write_text(json.dumps(self.data, indent=2, sort_keys=True), encoding="utf-8")
        os.chmod(tmp, 0o600)
        os.replace(tmp, self.file)

    # --- validation --------------------------------------------------------
    def _url_problem(self, url):
        if not isinstance(url, str) or not url.strip():
            return "url is required and must be a string"
        url = url.strip()
        if len(url) > WATCH_MAX_URL:
            return f"url must be at most {WATCH_MAX_URL} characters"
        try:
            parts = urllib.parse.urlsplit(url)
        except ValueError:
            return "url is malformed"
        if parts.scheme not in ("http", "https"):
            return "url must use http or https"
        if not parts.hostname:
            return "url must name a host"
        try:
            port = parts.port
        except ValueError:
            return "url has an invalid port"
        if not self.allow_private:
            try:
                infos = socket.getaddrinfo(
                    parts.hostname,
                    port or (443 if parts.scheme == "https" else 80),
                    type=socket.SOCK_STREAM,
                )
                addresses = {info[4][0] for info in infos}
            except OSError as ex:
                return f"cannot resolve {parts.hostname}: {ex}"
            if not addresses:
                return f"cannot resolve {parts.hostname}"
            if any(not ipaddress.ip_address(a).is_global for a in addresses):
                return "url host resolves to a private address (start serve with --watch-allow-private to permit it)"
        return None

    def _base_url(self):
        return self.public_url

    def _public(self, record, include_secret=False, include_url=False):
        base = self._base_url()
        out = {
            "id": record["id"],
            "repo": record["repo"],
            "channel": record["channel"],
            "created_at": record.get("created_at"),
            "last_event_at": record.get("last_event_at"),
            "last_error": record.get("last_error"),
            "deliveries": record.get("deliveries") or {"ok": 0, "failed": 0},
            "events": len(record.get("events") or []),
            "unsubscribe_url": f"{base}/v1/watch/{record['id']}/unsubscribe",
            "feeds": {
                "json": f"{base}/v1/watch/{record['id']}.json",
                "rss": f"{base}/v1/watch/{record['id']}.rss",
            },
        }
        # A webhook/Slack URL is a bearer credential (Slack's is a secret). Only the subscriber
        # that just created it sees it; the id-authenticated read paths omit it, so the public
        # listing cannot leak one.
        if include_url:
            out["url"] = record.get("url")
        if include_secret:
            out["secret"] = record["secret"]
            out["signature"] = "hmac-sha256"
        return out

    # --- API ---------------------------------------------------------------
    def subscribe(self, repo, channel, url=None):
        if not isinstance(repo, str) or not WATCH_REPO_RE.fullmatch(repo):
            raise WatchError(400, "repo must be owner/name (letters, digits, ._-; 1-100 per part)")
        if channel not in CHANNELS:
            raise WatchError(400, f"channel must be one of {', '.join(CHANNELS)}")
        url = None if url in (None, "") else str(url).strip()
        if channel in PUSH_CHANNELS:
            problem = self._url_problem(url)
            if problem:
                raise WatchError(400, problem)
        elif url:
            raise WatchError(400, f"{channel} is a pull feed; do not pass url")
        with self._guard:
            subs = self.data["subscriptions"]
            for rec in subs.values():
                if (rec.get("repo"), rec.get("channel"), rec.get("url")) == (repo, channel, url):
                    raise WatchError(409, f"already subscribed: {rec['id']}")
            if sum(1 for rec in subs.values() if rec.get("repo") == repo) >= self.max_per_repo:
                raise WatchError(429, f"at most {self.max_per_repo} subscriptions per repository")
            if len(subs) >= self.max_total:
                raise WatchError(429, f"at most {self.max_total} subscriptions")
            record = {
                "id": secrets.token_urlsafe(24),
                "repo": repo,
                "channel": channel,
                "url": url,
                "secret": secrets.token_urlsafe(32),
                "created_at": _now(),
                "last_event_at": None,
                "last_error": None,
                "deliveries": {"ok": 0, "failed": 0},
                "events": [],
            }
            subs[record["id"]] = record
            self._save()
            return self._public(record, include_secret=True, include_url=True)

    def get(self, sid):
        if not WATCH_ID_RE.fullmatch(str(sid or "")):
            raise WatchError(404, "no such subscription")
        with self._guard:
            rec = self.data["subscriptions"].get(sid)
            if rec is None:
                raise WatchError(404, "no such subscription")
            return self._public(rec)

    def list(self, repo=None):
        with self._guard:
            records = list(self.data["subscriptions"].values())
            if repo:
                if not WATCH_REPO_RE.fullmatch(str(repo)):
                    raise WatchError(400, "repo must be owner/name")
                records = [r for r in records if r.get("repo") == repo]
            return [
                self._public(r)
                for r in sorted(records, key=lambda r: (r.get("repo") or "", r["id"]))
            ]

    def count(self):
        with self._guard:
            return len(self.data["subscriptions"])

    def unsubscribe(self, sid):
        if not WATCH_ID_RE.fullmatch(str(sid or "")):
            raise WatchError(404, "no such subscription")
        with self._guard:
            rec = self.data["subscriptions"].pop(sid, None)
            if rec is None:
                raise WatchError(404, "no such subscription")
            self._save()
            return self._public(rec)

    def feed(self, sid, fmt):
        if fmt not in FEED_CHANNELS:
            raise WatchError(404, "feed must be .json or .rss")
        if not WATCH_ID_RE.fullmatch(str(sid or "")):
            raise WatchError(404, "no such subscription")
        with self._guard:
            rec = self.data["subscriptions"].get(sid)
            if rec is None:
                raise WatchError(404, "no such subscription")
            events = [dict(e) for e in rec.get("events") or []]
            record = dict(rec)
            record["_base"] = self._base_url()
        if fmt == "rss":
            return _rss(record, events).encode("utf-8"), "application/rss+xml; charset=utf-8"
        body = {
            "version": 1,
            "repo": rec["repo"],
            "channel": rec["channel"],
            "unsubscribe_url": f"{self._base_url()}/v1/watch/{sid}/unsubscribe",
            "events": events,
        }
        return json.dumps(body, indent=2, sort_keys=True).encode() + b"\n", "application/json"

    # --- change detection and delivery -------------------------------------
    def _deliver(self, record, event):
        if record["channel"] not in PUSH_CHANNELS:
            return True, ""
        if not self.allow_private:
            problem = self._url_problem(record["url"])
            if problem:
                return False, problem
        if record["channel"] == "slack":
            text = _summary(record["repo"], event)
            body = json.dumps(
                {"text": text, "unfurl_links": False}, sort_keys=True, separators=(",", ":")
            ).encode()
        else:
            body = json.dumps(event, sort_keys=True, separators=(",", ":")).encode()
        headers = {
            "Content-Type": "application/json",
            "User-Agent": f"repobeagle/{VERSION}",
            "X-Repobeagle-Event": "verdict-change",
            "X-Repobeagle-Delivery": event["id"],
            "X-Repobeagle-Signature": _signature(record["secret"], body),
        }
        req = urllib.request.Request(record["url"], data=body, headers=headers, method="POST")
        opener = urllib.request.build_opener(_GuardedRedirect(self._url_problem))
        try:
            with opener.open(req, timeout=self.timeout) as resp:
                if resp.status >= 300:
                    return False, f"receiver returned HTTP {resp.status}"
                resp.read(1024)
        except urllib.error.HTTPError as ex:
            return False, f"receiver returned HTTP {ex.code}"
        except Exception as ex:
            return False, f"{type(ex).__name__}: {str(ex)[:160]}"
        return True, ""

    def notify(self, repo, sha, current, previous):
        """Compare two reports for `repo` and fan out one event per subscription. Returns the count.

        `previous` is the most recently cached report for this repository before `sha`, so the
        first scan of a repository only establishes a baseline. Callers invoke this only on a
        cache miss; a re-scan of the same SHA never reaches it.
        """
        try:
            cur = json.loads(current) if isinstance(current, (bytes, bytearray, str)) else current
            prev = (
                json.loads(previous) if isinstance(previous, (bytes, bytearray, str)) else previous
            )
        except (TypeError, ValueError):
            return 0
        if not isinstance(cur, dict) or not isinstance(prev, dict):
            return 0
        change = _change(prev, cur)
        if change is None:
            return 0
        with self._guard:
            targets = [
                dict(r) for r in self.data["subscriptions"].values() if r.get("repo") == repo
            ]
            if not targets:
                return 0
            base = self._base_url()
            report_url = f"{base}/v1/scan/{repo}/{sha}"
            previous_sha = str(
                (prev.get("meta") or {}).get("scanned_sha")
                or (prev.get("meta") or {}).get("commit")
                or ""
            )
            event_id = uuid.uuid4().hex
            deliveries = []
            for record in targets:
                event = {
                    "id": event_id,
                    "type": "repobeagle.verdict-change",
                    "repo": repo,
                    "sha": sha,
                    "previous_sha": previous_sha,
                    "created_at": _now(),
                    "report_url": report_url,
                    "unsubscribe_url": f"{base}/v1/watch/{record['id']}/unsubscribe",
                    **change,
                }
                record["events"].append(event)
                if len(record["events"]) > WATCH_MAX_EVENTS:
                    del record["events"][:-WATCH_MAX_EVENTS]
                record["last_event_at"] = event["created_at"]
                deliveries.append((record, event))
            self._save()
        for record, event in deliveries:
            ok, detail = self._deliver(record, event)
            with self._guard:
                live = self.data["subscriptions"].get(record["id"])
                if live is None:
                    continue
                stats = live.setdefault("deliveries", {"ok": 0, "failed": 0})
                stats["ok" if ok else "failed"] += 1
                live["last_error"] = None if ok else str(detail)[:300]
                self._save()
        return len(targets)


def _summary(repo, event):
    transition = event.get("transition") or "new findings"
    rules = ", ".join(event.get("new_rules") or []) or "no new rule ids"
    return (
        f"RepoBeagle: {repo} {transition} (verdict {event.get('verdict')}) · "
        f"new rules: {rules} · {event.get('report_url')}"
    )

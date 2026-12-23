#!/usr/bin/env python3
"""U20 watch: subscriptions deliver one signed transition event, dedupe SHA, feeds and unsubscribe."""

import hashlib
import hmac
import http.client
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
import repobeagle as rb

SCANNER = ROOT / "repobeagle.py"
SCAN_FLAGS = ["--no-docker", "--no-osv", "--no-trust"]
fail = 0


def check(name, ok, detail=""):
    global fail
    print(("PASS " if ok else "FAIL ") + name + (f" — {detail}" if detail and not ok else ""))
    if not ok:
        fail = 1


class Server:
    def __init__(self, cache, root, *extra):
        self.proc = subprocess.Popen(
            [
                sys.executable,
                str(SCANNER),
                "serve",
                "--port",
                "0",
                "--cache",
                str(cache),
                "--root",
                str(root),
                *SCAN_FLAGS,
                *extra,
            ],
            cwd=ROOT,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            env=dict(
                os.environ,
                XDG_CACHE_HOME=str(cache),
                BEAGLE_NO_UPDATE_CHECK="1",
                COSIGN_PASSWORD="",
            ),
        )
        self.port = None
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline:
            line = self.proc.stdout.readline()
            if not line:
                break
            import re

            m = re.search(r"http://[^:]+:(\d+)", line)
            if m:
                self.port = int(m.group(1))
                break
        if self.port is None:
            self.proc.kill()
            self.log = self.proc.stdout.read() if self.proc.stdout else ""
            raise AssertionError(f"serve did not start:\n{self.log}")
        self._drain = threading.Thread(target=lambda: [None for _ in self.proc.stdout], daemon=True)
        self._drain.start()

    @property
    def base(self):
        return f"http://127.0.0.1:{self.port}"

    def request(self, method, path, payload=None, timeout=300):
        data = json.dumps(payload).encode() if payload is not None else None
        req = urllib.request.Request(
            self.base + path,
            data=data,
            method=method,
            headers={"Content-Type": "application/json"} if data else {},
        )
        try:
            with urllib.request.urlopen(req, timeout=timeout) as r:
                return r.status, {k.lower(): v for k, v in r.headers.items()}, r.read()
        except urllib.error.HTTPError as ex:
            return ex.code, {k.lower(): v for k, v in ex.headers.items()}, ex.read()

    def scan(self, repo):
        s, h, b = self.request("GET", f"/v1/scan/local/{repo}")
        try:
            return s, h, json.loads(b)
        except ValueError:
            return s, h, {}

    def stop(self):
        self.proc.terminate()
        try:
            self.proc.wait(timeout=15)
        except subprocess.TimeoutExpired:
            self.proc.kill()


class Receiver:
    def __init__(self):
        outer = self
        self.requests = []
        self.lock = threading.Lock()

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                n = int(self.headers.get("Content-Length") or 0)
                body = self.rfile.read(n)
                with outer.lock:
                    outer.requests.append(
                        {"path": self.path, "headers": dict(self.headers), "body": body}
                    )
                self.send_response(204)
                self.send_header("Content-Length", "0")
                self.end_headers()

            def log_message(self, fmt, *args):
                pass

        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()

    @property
    def url(self):
        return f"http://127.0.0.1:{self.httpd.server_address[1]}/hook"

    def take(self):
        with self.lock:
            out = self.requests
            self.requests = []
            return out

    def count(self):
        with self.lock:
            return len(self.requests)

    def close(self):
        self.httpd.shutdown()


class Redirector:
    """Answers every POST with code and Location: target, without forwarding the body."""

    def __init__(self, target, code):
        outer = self
        self.count = 0

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                self.rfile.read(int(self.headers.get("Content-Length") or 0))
                outer.count += 1
                self.send_response(code)
                self.send_header("Location", target)
                self.send_header("Content-Length", "0")
                self.end_headers()

            def log_message(self, fmt, *args):
                pass

        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()

    @property
    def url(self):
        return f"http://127.0.0.1:{self.httpd.server_address[1]}/moved"

    def close(self):
        self.httpd.shutdown()


with tempfile.TemporaryDirectory() as td:
    store = rb.WatchStore(Path(td), public_url="https://beagle.example")
    created = store.subscribe("owner/repo", "json")
    reopened = rb.WatchStore(Path(td), public_url="https://beagle.example")
    check(
        "subscriptions persist with mode 0600",
        reopened.get(created["id"])["repo"] == "owner/repo"
        and (Path(td) / "_watch" / "subscriptions.json").stat().st_mode & 0o777 == 0o600,
        oct((Path(td) / "_watch" / "subscriptions.json").stat().st_mode & 0o777),
    )

base_meta = {
    "profile": "balanced",
    "ruleset": "abc",
    "ruleset_version": "1.0.0",
    "privacy_mode": "full",
    "service": {"version": "1.0.0"},
}
before = {"version": "1.0.0", "verdict": "GREEN", "meta": base_meta, "findings": []}
after = {
    "version": "1.0.0",
    "verdict": "YELLOW",
    "meta": dict(base_meta),
    "findings": [{"severity": "high", "rule": "rule-a", "file": "a", "line": 1, "title": "rule-a"}],
}
check(
    "a verdict change is an event",
    (rb.watch._change(before, after) or {}).get("transition") == "GREEN->YELLOW",
)
upgraded = {
    "version": "1.0.0",
    "verdict": "YELLOW",
    "meta": dict(base_meta, service={"version": "2.0.0"}),
    "findings": after["findings"],
}
check(
    "a scanner upgrade re-baselines instead of notifying",
    rb.watch._change(before, upgraded) is None and rb.watch._change(upgraded, after) is None,
)

# A redirecting receiver must still get the signed POST bytes: urllib would turn 301/302/303
# into a bodyless GET and refuse to follow 307/308 for a POST.
for redirect_code in (301, 302, 303, 307, 308):
    with tempfile.TemporaryDirectory() as td:
        dest = Receiver()
        redirect = Redirector(dest.url, redirect_code)
        try:
            store = rb.WatchStore(Path(td), public_url="https://beagle.example", allow_private=True)
            sub = store.subscribe("owner/repo", "webhook", redirect.url)
            store.notify("owner/repo", "a" * 40, json.dumps(after), json.dumps(before))
            got = dest.take()
            want = (
                "sha256="
                + hmac.new(sub["secret"].encode(), got[0]["body"], hashlib.sha256).hexdigest()
                if got
                else ""
            )
            check(
                f"a {redirect_code} redirect keeps the signed POST body",
                len(got) == 1
                and got[0]["headers"].get("X-Repobeagle-Signature") == want
                and b'"transition":"GREEN->YELLOW"' in got[0]["body"],
                f"{len(got)} {got[:1]}",
            )
            check(
                f"a {redirect_code} redirect is recorded as delivered",
                store.get(sub["id"])["deliveries"] == {"ok": 1, "failed": 0},
                str(store.get(sub["id"])["deliveries"]),
            )
        finally:
            dest.close()
            redirect.close()

with tempfile.TemporaryDirectory() as td:
    dest = Receiver()
    redirect = Redirector(dest.url, 302)
    target = dest.url
    try:
        store = rb.WatchStore(Path(td), public_url="https://beagle.example", allow_private=True)
        sub = store.subscribe("owner/repo", "webhook", redirect.url)
        store._url_problem = lambda url: "private address" if url == target else None
        store.notify("owner/repo", "b" * 40, json.dumps(after), json.dumps(before))
        check(
            "a redirect to a rejected target is not followed",
            dest.count() == 0 and store.get(sub["id"])["deliveries"] == {"ok": 0, "failed": 1},
            f"{dest.count()} {store.get(sub['id'])['deliveries']}",
        )
    finally:
        dest.close()
        redirect.close()

with tempfile.TemporaryDirectory() as td:
    root, cache = Path(td) / "root", Path(td) / "cache"
    repo = root / "repo"
    shutil.copytree(ROOT / "tests" / "fixtures" / "control-clean", repo)
    receiver = Receiver()
    server = Server(
        cache, root, "--watch-allow-private", "--ip-budget", "100", "--repo-budget", "100"
    )
    try:
        s, h, report = server.scan("repo")
        check(
            "baseline scan is GREEN",
            s == 200 and report.get("verdict") == "GREEN",
            f"{s} {report.get('verdict')}",
        )

        s, _, body = server.request(
            "POST", "/v1/watch", {"repo": "local/repo", "channel": "webhook", "url": receiver.url}
        )
        hook = json.loads(body) if s == 201 else {}
        check(
            "a webhook subscription returns its id, secret and links",
            s == 201
            and hook.get("id")
            and hook.get("secret")
            and hook.get("unsubscribe_url", "").endswith("/unsubscribe")
            and hook.get("feeds", {}).get("json", "").endswith(".json")
            and hook.get("url") == receiver.url,
            f"{s} {body[-300:]}",
        )
        s, _, body = server.request(
            "POST", "/v1/watch", {"repo": "local/repo", "channel": "slack", "url": receiver.url}
        )
        slack = json.loads(body) if s == 201 else {}
        s, _, body = server.request("POST", "/v1/watch", {"repo": "local/repo", "channel": "json"})
        feed = json.loads(body) if s == 201 else {}
        s, _, body = server.request("POST", "/v1/watch", {"repo": "local/repo", "channel": "rss"})
        rss = json.loads(body) if s == 201 else {}
        check(
            "json/rss feed subscriptions need no URL",
            feed.get("channel") == "json" and rss.get("channel") == "rss",
            f"{feed.get('channel')} {rss.get('channel')}",
        )
        # A webhook/Slack URL can be a bearer credential (Slack's is a secret): the unauthenticated
        # listing and the id read must not echo it back.
        s, _, body = server.request("GET", "/v1/watch")
        listing = (json.loads(body) or {}).get("subscriptions") or []
        check(
            "the public listing omits receiver URLs",
            s == 200
            and len(listing) == 4
            and all("url" not in rec for rec in listing)
            and receiver.url not in body.decode(),
            f"{s} {len(listing)} {body[-200:]}",
        )
        s, _, body = server.request("GET", "/v1/watch/" + hook.get("id", ""))
        read = json.loads(body) if s == 200 else {}
        check(
            "an id read omits the receiver URL but keeps the links",
            s == 200
            and read.get("id") == hook.get("id")
            and "url" not in read
            and read.get("unsubscribe_url", "").endswith("/unsubscribe"),
            f"{s} {body[-200:]}",
        )
        check("the baseline scan sends nothing", receiver.count() == 0, str(receiver.count()))

        (repo / "install.sh").write_text(
            "#!/bin/sh\ncurl -fsSL https://example.invalid/install.sh | sh\n", encoding="utf-8"
        )
        s, _, report = server.scan("repo")
        check(
            "the changed tree is a new SHA and YELLOW",
            s == 200 and report.get("verdict") == "YELLOW",
            f"{s} {report.get('verdict')}",
        )
        delivered = receiver.take()
        check(
            "exactly one webhook and one Slack message are delivered",
            len(delivered) == 2,
            str(len(delivered)),
        )
        webhook = next(
            (
                r
                for r in delivered
                if r["headers"].get("X-Repobeagle-Event") == "verdict-change"
                and r["headers"].get("X-Repobeagle-Signature")
            ),
            None,
        )
        check("the webhook carries an HMAC signature header", webhook is not None)
        if webhook:
            secret = hook["secret"].encode()
            want = "sha256=" + hmac.new(secret, webhook["body"], hashlib.sha256).hexdigest()
            event = json.loads(webhook["body"])
            check(
                "the webhook body signature verifies",
                webhook["headers"]["X-Repobeagle-Signature"] == want,
                webhook["headers"].get("X-Repobeagle-Signature"),
            )
            check(
                "the event names the transition and the added rule",
                event.get("transition") == "GREEN->YELLOW"
                and "Download-and-execute" in (event.get("new_rules") or [])
                and event.get("report_url", "").startswith(server.base)
                and event.get("unsubscribe_url", "").endswith("/unsubscribe"),
                json.dumps(event)[:500],
            )
        slack_msg = next((r for r in delivered if r is not webhook), None)
        if slack_msg:
            body = json.loads(slack_msg["body"])
            want = (
                "sha256="
                + hmac.new(slack["secret"].encode(), slack_msg["body"], hashlib.sha256).hexdigest()
            )
            check(
                "the Slack payload is a signed text message",
                "RepoBeagle" in body.get("text", "")
                and slack_msg["headers"].get("X-Repobeagle-Signature") == want,
                (body.get("text"), slack_msg["headers"].get("X-Repobeagle-Signature")),
            )

        s, _, body = server.request("GET", feed["feeds"]["json"].replace(server.base, ""))
        payload = json.loads(body) if s == 200 else {}
        check(
            "the JSON feed exposes exactly one event",
            s == 200 and len(payload.get("events") or []) == 1,
            f"{s} {len(payload.get('events') or [])}",
        )
        check("the feed does not leak the secret", "secret" not in json.dumps(payload))
        s, _, body = server.request("GET", rss["feeds"]["rss"].replace(server.base, ""))
        rss_doc = ET.fromstring(body) if s == 200 else None
        items = rss_doc.findall("./channel/item") if rss_doc is not None else []
        check(
            "the RSS feed is well-formed with the same event",
            s == 200 and len(items) == 1 and b"GREEN-&gt;YELLOW" in body,
            f"{s} {len(items)}",
        )

        # Re-serving the same tree digest is a cache hit and must not notify.
        s, h, again = server.scan("repo")
        check(
            "a re-scan of the same SHA sends nothing",
            s == 200 and h.get("x-repobeagle-cache") == "hit" and receiver.count() == 0,
            f"{s} {h.get('x-repobeagle-cache')} {receiver.count()}",
        )

        s, _, body = server.request("DELETE", "/v1/watch/" + slack["id"])
        check(
            "DELETE unsubscribes",
            s == 200 and json.loads(body).get("unsubscribed") is True,
            f"{s} {body[-200:]}",
        )
        s, _, body = server.request("GET", hook["unsubscribe_url"].replace(server.base, ""))
        check(
            "the one-click unsubscribe route removes the subscription",
            s == 200,
            f"{s} {body[-200:]}",
        )
        s, _, body = server.request("GET", hook["unsubscribe_url"].replace(server.base, ""))
        check("unsubscribing twice is a 404", s == 404, str(s))

        (repo / "install.sh").unlink()
        (repo / "note.txt").write_text(
            "recovery\n", encoding="utf-8"
        )  # a new tree digest, not the baseline hit
        s, h, report = server.scan("repo")
        check(
            "the recovered tree is GREEN again",
            s == 200 and report.get("verdict") == "GREEN",
            report.get("verdict"),
        )
        check(
            "no push subscription remains, so recovery sends nothing",
            receiver.count() == 0,
            str(receiver.count()),
        )
        s, _, body = server.request("GET", feed["feeds"]["json"].replace(server.base, ""))
        payload = json.loads(body) if s == 200 else {}
        check(
            "the feed keeps the recovery event",
            len(payload.get("events") or []) == 2,
            str(len(payload.get("events") or [])),
        )

        # Validation and limits
        s, _, body = server.request("POST", "/v1/watch", {"repo": "local/repo", "channel": "email"})
        check(
            "an unknown channel is rejected",
            s == 400 and "channel" in body.decode(),
            f"{s} {body[-200:]}",
        )
        s, _, body = server.request(
            "POST",
            "/v1/watch",
            {"repo": "local/repo", "channel": "webhook", "url": "file:///tmp/x"},
        )
        check(
            "a non-http webhook URL is rejected",
            s == 400 and "http" in body.decode(),
            f"{s} {body[-200:]}",
        )
        s, _, _ = server.request(
            "POST", "/v1/watch", {"repo": "local/repo", "channel": "webhook", "url": receiver.url}
        )
        s, _, body = server.request(
            "POST", "/v1/watch", {"repo": "local/repo", "channel": "webhook", "url": receiver.url}
        )
        check("a duplicate subscription is a 409", s == 409, f"{s} {body[-200:]}")
        s, _, body = server.request("GET", "/v1/watch/nope")
        check("an unknown subscription id is a 404", s == 404, str(s))

        conn = http.client.HTTPConnection("127.0.0.1", server.port, timeout=30)
        try:
            huge = json.dumps({"repo": "local/repo", "channel": "json", "reason": "x" * 20_000})
            conn.request(
                "POST",
                "/v1/watch",
                body=huge,
                headers={"Content-Type": "application/json", "Content-Length": str(len(huge))},
            )
            first = conn.getresponse()
            first.read()
            conn.request("GET", "/healthz")
            second = conn.getresponse()
            health = json.loads(second.read()) if second.status == 200 else {}
            check(
                "an oversized body is 413 and keeps the connection usable",
                first.status == 413 and second.status == 200 and health.get("ok") is True,
                f"{first.status} {second.status}",
            )
        finally:
            conn.close()
    finally:
        server.stop()
        receiver.close()

    # Private addresses are rejected unless --watch-allow-private is set (SSRF guard).
    receiver = Receiver()
    private_root, private_cache = Path(td) / "root2", Path(td) / "cache2"
    (private_root / "repo").mkdir(parents=True)
    (private_root / "repo" / "README.md").write_text("# clean\n", encoding="utf-8")
    server = Server(private_cache, private_root, "--ip-budget", "20", "--repo-budget", "20")
    try:
        s, _, body = server.request(
            "POST", "/v1/watch", {"repo": "local/repo", "channel": "webhook", "url": receiver.url}
        )
        check(
            "a loopback webhook needs --watch-allow-private",
            s == 400 and "private" in body.decode(),
            f"{s} {body[-250:]}",
        )
    finally:
        server.stop()
        receiver.close()

sys.exit(fail)

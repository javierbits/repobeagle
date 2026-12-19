#!/usr/bin/env python3
"""Continuous inventory/dependency monitoring, local history, alerts, adapters and security diffs."""

import hashlib
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from repobeagle import notifications, product
from repobeagle.local_inventory import LocalInventory
from repobeagle.local_watch import LocalWatch, validate_notification_config

fail = 0


def check(name, ok, detail=""):
    global fail
    print(("PASS " if ok else "FAIL ") + name + (f" — {detail}" if detail and not ok else ""))
    if not ok:
        fail = 1


def sha(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def run_cli(args, timeout=120):
    return subprocess.run(
        [sys.executable, str(ROOT / "repobeagle.py"), *args],
        cwd=ROOT,
        capture_output=True,
        text=True,
        timeout=timeout,
        env=dict(os.environ, BEAGLE_NO_UPDATE_CHECK="1"),
    )


# --- notification adapters: validation, payload shaping, HMAC and mock delivery ---
base_cfg = {"notifications_enabled": True, "authorized": True}
check(
    "notifications require explicit boolean true for both opt-ins",
    not validate_notification_config(
        {"notifications_enabled": "yes", "authorized": True}, "https://alerts.example.test/hook"
    )["allowed"]
    and not validate_notification_config(
        {"notifications_enabled": True, "authorized": "yes"}, "https://alerts.example.test/hook"
    )["allowed"]
    and not validate_notification_config(
        {"notifications_enabled": 1, "authorized": True}, "https://alerts.example.test/hook"
    )["allowed"]
    and not validate_notification_config(
        {"notifications_enabled": True, "authorized": 1}, "https://alerts.example.test/hook"
    )["allowed"],
)
check(
    "notifications still disabled by default and require authorization",
    not validate_notification_config(None, "https://alerts.example.test/hook")["allowed"]
    and not validate_notification_config(
        {"notifications_enabled": True}, "https://alerts.example.test/hook"
    )["allowed"],
)
check(
    "webhook destination must be https public",
    not validate_notification_config(base_cfg, "http://alerts.example.test/hook")["allowed"]
    and not validate_notification_config(base_cfg, "https://127.0.0.1/hook")["allowed"]
    and not validate_notification_config(base_cfg, "https://10.0.0.5/hook")["allowed"],
)
check(
    "adapter host/path restrictions",
    validate_notification_config(
        {**base_cfg, "adapter": "slack"}, "https://hooks.slack.com/services/T/B/X"
    )["allowed"]
    and not validate_notification_config(
        {**base_cfg, "adapter": "slack"}, "https://evil.example.test/services/T/B/X"
    )["allowed"]
    and validate_notification_config(
        {**base_cfg, "adapter": "discord"}, "https://discord.com/api/webhooks/1/token"
    )["allowed"]
    and not validate_notification_config(
        {**base_cfg, "adapter": "discord"}, "https://discord.com/other/1"
    )["allowed"]
    and not validate_notification_config(
        {**base_cfg, "adapter": "unknown"}, "https://alerts.example.test/hook"
    )["allowed"],
)
try:
    notifications.build_request("carrier-pigeon", {"alerts": []})
    check("unsupported adapter rejected by build_request", False)
except notifications.NotificationError:
    check("unsupported adapter rejected by build_request", True)

result = {
    "alerts_created": 1,
    "alerts": [
        {
            "digest": "sha256:" + "a" * 64,
            "old_action": "ALLOW",
            "new_action": "REVIEW",
            "reason": "advisory",
            "reason_codes": ["advisory:ADV-1"],
            "remediation": "upgrade",
            "artifact_ids": [1],
            "locations": [{"id": 1, "path": "/home/user/private/copy.bin", "status": "match"}],
            "created": True,
        }
    ],
}
payload = notifications.build_alert_payload(result, 1700000000.9)
check(
    "alert payload is bounded, timestamped and strips local paths",
    payload["schema"] == "repobeagle-local-watch-alert"
    and payload["generated_at"] == 1700000000
    and payload["alerts"][0]["digest"] == result["alerts"][0]["digest"]
    and "locations" not in payload["alerts"][0]
    and "private/copy.bin" not in json.dumps(payload),
    payload,
)
body, headers = notifications.build_request("webhook", payload, secret="s3cret")
import hmac

expected_sig = "sha256=" + hmac.new(b"s3cret", body, hashlib.sha256).hexdigest()
check(
    "webhook request carries HMAC over exact bytes",
    headers.get("X-Repobeagle-Signature") == expected_sig
    and json.loads(body.decode())["alerts"][0]["digest"] == result["alerts"][0]["digest"],
)
slack_body, _ = notifications.build_request("slack", payload)
discord_body, _ = notifications.build_request("discord", payload)
check(
    "slack and discord requests shape text payloads",
    "RepoBeagle alert: 1 item(s)" in json.loads(slack_body.decode())["text"]
    and "RepoBeagle alert: 1 item(s)" in json.loads(discord_body.decode())["content"],
)
sent = []


def mock_sender(destination, body, headers):
    sent.append((destination, body, headers))
    return 204


note = notifications.deliver(
    {**base_cfg, "adapter": "webhook", "secret": "s3cret"},
    "https://alerts.example.test/hook",
    result,
    now=1700000000,
    sender=mock_sender,
)
check(
    "webhook delivery uses injected mock sender only",
    note["sent"] is True
    and note["status"] == 204
    and len(sent) == 1
    and sent[0][0] == "https://alerts.example.test/hook"
    and sent[0][2]["X-Repobeagle-Signature"].startswith("sha256="),
    note,
)
secret_dest = "https://hooks.slack.com/services/T000/B000/SECRET-TOKEN"
redacted_note = notifications.deliver(
    {**base_cfg, "adapter": "slack"},
    secret_dest,
    result,
    now=1700000000,
    sender=lambda dest, body, headers: 204,
)
check(
    "delivery notes redact webhook paths and tokens",
    redacted_note["sent"] is True
    and redacted_note["destination"] == "https://hooks.slack.com/…"
    and "SECRET-TOKEN" not in json.dumps(redacted_note),
    redacted_note,
)
check(
    "validation notes redact the destination",
    "SECRET-TOKEN"
    not in json.dumps(validate_notification_config({**base_cfg, "adapter": "slack"}, secret_dest)),
)
check(
    "delivery errors redact raw exception messages and URLs",
    (lambda failed: failed["sent"] is False and "SECRET-TOKEN" not in json.dumps(failed))(
        notifications.deliver(
            {**base_cfg, "adapter": "slack"},
            secret_dest,
            result,
            now=1700000000,
            sender=lambda *_: (_ for _ in ()).throw(
                RuntimeError("failed posting to " + secret_dest)
            ),
        )
    ),
)
try:
    notifications._NoRedirectHandler().redirect_request(
        None, None, 302, "Found", {}, "https://evil.example.test/hook"
    )
    redirect_refused = False
except notifications.NotificationError:
    redirect_refused = True
check("notification redirects are refused", redirect_refused)
check(
    "disabled config never calls the sender",
    notifications.deliver(
        None, "https://alerts.example.test/hook", result, now=1, sender=mock_sender
    )["sent"]
    is False
    and len(sent) == 1,
)

# LocalWatch default path uses the adapter module and preserves custom-sender payload compatibility.
with tempfile.TemporaryDirectory() as td:
    td = Path(td)
    captured = []
    original_send = notifications._default_send

    def fake_send(destination, body, headers, timeout):
        captured.append((destination, body, headers))
        return 202

    notifications._default_send = fake_send
    try:
        watch = LocalWatch(
            None,
            destination="https://alerts.example.test/hook",
            notification_config={
                **base_cfg,
                "adapter": "webhook",
                "secret": "s",
            },
            clock=lambda: 1700000000,
        )
        delivered = watch._deliver(result)
    finally:
        notifications._default_send = original_send
    check(
        "LocalWatch default delivery uses configured adapter and signature",
        delivered["sent"] is True
        and delivered["adapter"] == "webhook"
        and len(captured) == 1
        and "X-Repobeagle-Signature" in captured[0][2],
        delivered,
    )
    compat = []

    def legacy_sender(destination, payload):
        compat.append((destination, payload))
        return 204

    watch2 = LocalWatch(
        None,
        destination="https://alerts.example.test/hook",
        notification_config=base_cfg,
        clock=lambda: 1700000000,
        sender=legacy_sender,
    )
    delivered2 = watch2._deliver(result)
    check(
        "custom sender still receives the bounded alert payload",
        delivered2["sent"] is True
        and compat[0][1]["alerts"][0]["digest"] == result["alerts"][0]["digest"]
        and "locations" not in compat[0][1]["alerts"][0],
    )

# --- inventory history and dependency monitoring ---
with tempfile.TemporaryDirectory() as td:
    td = Path(td)
    db = td / "inventory.sqlite3"
    inv = LocalInventory(db)
    data = b"monitored artifact"
    digest = sha(data)
    path = td / "artifact.bin"
    path.write_bytes(data)
    reg = inv.register_artifact(
        digest,
        ecosystem="npm",
        package_name="demo",
        package_version="1.0.0",
        current_action="ALLOW",
        dependencies=[
            {"name": "left-pad", "ecosystem": "npm", "constraint": "^1.0.0", "kind": "runtime"},
            {"name": "typescript", "ecosystem": "npm", "constraint": "^5.0.0", "kind": "dev"},
        ],
        locations=[{"path": str(path)}],
        inspected_at=1000.0,
    )
    aid = reg["artifact_id"]
    mon1 = inv.dependency_monitor()
    check(
        "dependency monitor digests registered edges",
        mon1["count"] == 2
        and mon1["ecosystems"] == {"npm": 2}
        and mon1["digest"].startswith("sha256:")
        and mon1["edges"][0]["name"] == "left-pad",
        mon1,
    )
    inv.record_reassessment(
        aid,
        expected_version=inv.reassessment_snapshot(aid)[2],
        old_action="ALLOW",
        new_action="REVIEW",
        reason="advisory ADV-1",
        assessed_at=2000.0,
        details={"reason_codes": ["advisory:ADV-1"], "remediation": "upgrade"},
    )
    hist = inv.history(limit=10)
    check(
        "inventory history records reassessments",
        len(hist) == 1
        and hist[0]["kind"] == "reassessment"
        and hist[0]["artifact_id"] == aid
        and hist[0]["old_action"] == "ALLOW"
        and hist[0]["new_action"] == "REVIEW"
        and hist[0]["reason_codes"] == ["advisory:ADV-1"],
        hist,
    )
    r_hist = run_cli(
        ["inventory", "--db", str(db), "history", "--limit", "5", "--json", str(td / "h.json")]
    )
    hdoc = json.loads((td / "h.json").read_text()) if (td / "h.json").exists() else {}
    check(
        "inventory history CLI emits local timeline JSON",
        r_hist.returncode == 0
        and hdoc.get("schema") == "repobeagle-inventory-history"
        and hdoc["events"][0]["new_action"] == "REVIEW",
        (r_hist.returncode, r_hist.stderr),
    )
    r_dep = run_cli(["inventory", "--db", str(db), "dependencies"])
    ddoc = json.loads(r_dep.stdout) if r_dep.returncode == 0 else {}
    check(
        "inventory dependencies CLI reports edges and digest",
        r_dep.returncode == 0 and ddoc.get("count") == 2 and ddoc.get("digest") == mon1["digest"],
        (r_dep.returncode, r_dep.stdout[:200], r_dep.stderr),
    )
    status_doc = product.status(inv)
    check(
        "status includes dependency summary",
        status_doc.get("dependencies", {}).get("count") == 2
        and status_doc["dependencies"]["ecosystems"] == {"npm": 2},
        status_doc,
    )

    # Local watch records dependency changes, cycle history and creates an alert.
    state_path = td / "watch-state.json"
    watch = LocalWatch(
        inv,
        state_path=state_path,
        interval=60,
        clock=lambda: 3000.0,
        recheck_fn=lambda *a, **k: {
            "checked": 1,
            "alerts": [],
            "alerts_created": 0,
            "deltas": [],
            "stale": False,
        },
    )
    res1 = watch.run(once=True)
    check(
        "first watch cycle records dependency digest and history without false change",
        res1["state"]["last_dependency_change"] is False
        and res1["state"]["dependency_digest"] == mon1["digest"]
        and len(res1["state"]["history"]) == 1
        and res1["state"]["history"][0]["dependency_changed"] is False,
        res1["state"].get("history"),
    )
    inv.register_artifact(
        sha(b"second artifact"),
        ecosystem="npm",
        package_name="other",
        package_version="2.0.0",
        current_action="ALLOW",
        dependencies=[
            {"name": "left-pad", "ecosystem": "npm", "constraint": "^2.0.0", "kind": "runtime"}
        ],
        inspected_at=3001.0,
    )
    watch.clock = lambda: 3060.0
    res2 = watch.run(once=True)
    alerts = (res2["state"].get("last_alerts"), res2["state"].get("last_dependency_change"))
    change_alert = (res2["state"].get("history") or [])[-1]
    check(
        "second watch cycle alerts on dependency change and appends history",
        res2["state"]["last_dependency_change"] is True
        and res2["state"]["last_alerts"] >= 1
        and change_alert["dependency_changed"] is True
        and len(res2["state"]["history"]) == 2,
        (alerts, change_alert),
    )

# --- meaningful cross-version security diffs for stored reports ---
with tempfile.TemporaryDirectory() as td:
    td = Path(td)
    old = {
        "verdict": "GREEN",
        "counts": {"critical": 0, "high": 0, "medium": 0, "low": 1},
        "findings": [],
        "meta": {
            "profile": "balanced",
            "ruleset": "abc",
            "capabilities": {"network": [{"value": "cdn.example.com", "file": "a.js", "line": 1}]},
        },
    }
    new = {
        "verdict": "RED",
        "counts": {"critical": 1, "high": 0, "medium": 0, "low": 1},
        "findings": [
            {
                "tool": "agent-checks",
                "severity": "critical",
                "rule": "gha-curl-pipe-shell",
                "file": "ci.yml",
                "line": 4,
                "title": "gha-curl-pipe-shell: pipes to shell",
                "snippet": "curl x | sh",
                "meaning": "runs remote code",
                "dependency_path": ["root", "evil@1.0.0"],
            }
        ],
        "meta": {
            "profile": "balanced",
            "ruleset": "abc",
            "capabilities": {
                "network": [
                    {"value": "cdn.example.com", "file": "a.js", "line": 1},
                    {"value": "evil.example.test", "file": "ci.yml", "line": 4},
                ],
                "processes": [{"value": "sh", "file": "ci.yml", "line": 4}],
            },
        },
    }
    old_p, new_p, out = td / "old.json", td / "new.json", td / "diff.json"
    old_p.write_text(json.dumps(old), encoding="utf-8")
    new_p.write_text(json.dumps(new), encoding="utf-8")
    r = run_cli(["diff", str(old_p), str(new_p), "--min-severity", "high", "--json", str(out)])
    diff = json.loads(out.read_text()) if out.exists() else {}
    sec = diff.get("security") or {}
    check(
        "stored diff summarizes verdict regression, counts, capabilities and dependencies",
        r.returncode == 1
        and sec.get("meaningful") is True
        and sec["verdict"]["regressed"] is True
        and sec["counts"]["delta"]["critical"] == 1
        and any(
            e["value"] == "evil.example.test"
            for e in sec["capabilities"]["added"].get("network", [])
        )
        and "evil@1.0.0" in sec["dependencies"]["added"]
        and "security: verdict GREEN -> RED (regressed)" in r.stdout
        and "security: new dependency evil@1.0.0" in r.stdout,
        (r.returncode, sec, r.stdout[-400:]),
    )
    same = run_cli(["diff", str(new_p), str(new_p), "--json", str(td / "same.json")])
    same_doc = json.loads((td / "same.json").read_text()) if (td / "same.json").exists() else {}
    check(
        "unchanged stored reports are not a meaningful regression",
        same.returncode == 0
        and same_doc.get("security", {}).get("meaningful") is False
        and "security: no regression detected" in same.stdout,
        (same.returncode, same_doc.get("security")),
    )

sys.exit(fail)

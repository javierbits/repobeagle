#!/usr/bin/env python3
"""T27: local foreground watch: once, interval/jitter, retries, cancellation, state, scheduler setup."""

import hashlib
import json
import random
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from repobeagle.intelligence import build_snapshot, sign_snapshot
from repobeagle.local_inventory import LocalInventory
from repobeagle.local_watch import LocalWatch, render_scheduler_setup, validate_notification_config
from repobeagle.observations import record_observation
from repobeagle.receipts import LocalKeySigner, TrustStore

fail = 0


def check(name, ok, detail=""):
    global fail
    print(("PASS " if ok else "FAIL ") + name + (f" — {detail}" if detail and not ok else ""))
    if not ok:
        fail = 1


def sha(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def iso(ts: float) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(ts))


SEED = bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
signer = LocalKeySigner(SEED, issuer="intel-issuer")
trust = TrustStore(
    [{"key_id": signer.key_id, "public_key": signer.public_key.hex(), "status": "active"}]
)
BASE = 1767225600.0
DAY = 86400.0


def setup(td: Path):
    inv = LocalInventory(td / "state" / "inventory.sqlite3")
    data = b"watch artifact"
    digest = sha(data)
    p = td / "artifact.bin"
    p.write_bytes(data)
    reg = inv.register_artifact(
        digest,
        ecosystem="hf",
        package_name="pkg",
        package_version="1.0",
        origin="hf://pkg",
        resolved_revision="a" * 40,
        source_versions={"gguf": "1"},
        ruleset_version="r1",
        policy_version="p1",
        findings_summary={"critical": 0, "high": 0, "result": "ALLOW"},
        current_action="ALLOW",
        locations=[{"path": str(p)}],
        inspected_at=BASE - 30 * DAY,
    )
    snapshot = sign_snapshot(
        build_snapshot(
            sequence=1,
            advisories=[
                {
                    "id": "ADV-1",
                    "ecosystem": "hf",
                    "package": "pkg",
                    "versions": ["1.0"],
                    "action": "REVIEW",
                    "reason": "advisory",
                    "remediation": "upgrade",
                }
            ],
            ruleset_version="r1",
            policy_digest="p1",
            parser_versions={"gguf": "1"},
            advisory_db={"stale": False, "age_days": 0},
            issued_at=iso(BASE),
            expires_at=iso(BASE + DAY),
            issuer="intel-issuer",
        ),
        signer,
    )
    return inv, reg["artifact_id"], digest, p, snapshot


# --once runs one cycle and persists state; no daemon installed
with tempfile.TemporaryDirectory() as td:
    td = Path(td)
    inv, aid, digest, p, snapshot = setup(td)
    state_path = td / "state" / "local-watch-state.json"
    watch = LocalWatch(
        inv,
        snapshot=snapshot,
        trust=trust,
        state_path=state_path,
        interval=3600,
        clock=lambda: BASE,
    )
    res = watch.run(once=True)
    state = json.loads(state_path.read_text())
    check(
        "--once runs one cycle and persists next-run state",
        res["cycles"] == 1
        and state["runs"] == 1
        and state["last_run_at"] == BASE
        and state["next_run_at"] == BASE + 3600
        and state["last_status"] == "ok",
        res,
    )
    check(
        "watch records local alerts and never installs a daemon",
        state["last_alerts"] == 1
        and res["daemon_installed"] is False
        and res["local_only"] is True
        and res["files_deleted"] == 0,
    )
    check(
        "watch state file is private",
        oct(state_path.stat().st_mode & 0o777) == "0o600"
        and oct(state_path.parent.stat().st_mode & 0o777) == "0o700",
    )
    check(
        "recheck alert persisted in inventory by watch", inv.show(aid)["current_action"] == "REVIEW"
    )
    # second once replay creates no duplicate alert
    res2 = watch.run(once=True)
    check(
        "watch replay creates no duplicate alert",
        res2["state"]["last_alerts"] == 0 and len(inv.show(aid)["reassessments"]) == 1,
    )

# interval, jitter, persisted next-run across restart, max_cycles
with tempfile.TemporaryDirectory() as td:
    td = Path(td)
    inv, aid, digest, p, snapshot = setup(td)
    state_path = td / "state" / "watch-state.json"
    clock = {"t": BASE}
    sleeps: list[float] = []

    def fake_sleep(seconds, stop_event):
        sleeps.append(seconds)
        clock["t"] += seconds
        return False

    rng = random.Random(7)
    watch = LocalWatch(
        inv,
        snapshot=snapshot,
        trust=trust,
        state_path=state_path,
        interval=100,
        jitter=20,
        rng=rng,
        clock=lambda: clock["t"],
        sleep=fake_sleep,
    )
    res = watch.run(max_cycles=2)
    check(
        "watch runs configured cycles with jittered interval",
        res["cycles"] == 2 and len(sleeps) == 1 and 100 <= sleeps[0] <= 120,
        (res["cycles"], sleeps),
    )
    first_next = res["state"]["next_run_at"]
    check(
        "persisted next_run_at includes interval + jitter",
        BASE + 200 <= first_next <= BASE + 240,
        first_next,
    )
    # restart: state persists and next run waits until next_run_at
    clock["t"] = BASE + 10
    sleeps2: list[float] = []

    def fake_sleep2(seconds, stop_event):
        sleeps2.append(seconds)
        clock["t"] += seconds
        return False

    watch2 = LocalWatch(
        inv,
        snapshot=snapshot,
        trust=trust,
        state_path=state_path,
        interval=100,
        jitter=0,
        clock=lambda: clock["t"],
        sleep=fake_sleep2,
    )
    res2 = watch2.run(max_cycles=1)
    check(
        "restart honors persisted next-run time",
        res2["cycles"] == 1
        and len(sleeps2) == 1
        and abs(sleeps2[0] - (first_next - (BASE + 10))) < 1e-6
        and res2["state"]["runs"] == 3,
        (sleeps2, res2["state"]),
    )

# bounded retries and failure persistence
with tempfile.TemporaryDirectory() as td:
    td = Path(td)
    inv, aid, digest, p, snapshot = setup(td)
    state_path = td / "state" / "watch-retry.json"
    calls = {"n": 0}

    def flaky(*args, **kwargs):
        calls["n"] += 1
        if calls["n"] < 3:
            raise RuntimeError("transient")
        return {"checked": 1, "alerts": [], "alerts_created": 0, "deltas": [], "stale": False}

    clock = {"t": BASE}
    sleeps = []

    def fake_sleep(seconds, stop_event):
        sleeps.append(seconds)
        clock["t"] += seconds
        return False

    watch = LocalWatch(
        inv,
        snapshot=snapshot,
        trust=trust,
        state_path=state_path,
        retries=2,
        retry_delay=5,
        recheck_fn=flaky,
        clock=lambda: clock["t"],
        sleep=fake_sleep,
    )
    res = watch.run(once=True)
    check(
        "bounded retries recover transient failure",
        res["state"]["last_status"] == "ok"
        and res["state"]["last_attempts"] == 3
        and calls["n"] == 3
        and sleeps == [5, 5],
        (res["state"], sleeps),
    )
    calls["n"] = -10

    def always_fail(*args, **kwargs):
        calls["n"] += 1
        raise RuntimeError("persistent")

    watch_fail = LocalWatch(
        inv,
        snapshot=snapshot,
        trust=trust,
        state_path=state_path,
        retries=2,
        retry_delay=1,
        recheck_fn=always_fail,
        clock=lambda: BASE + 10,
        sleep=lambda s, e: False,
    )
    res_fail = watch_fail.run(once=True)
    check(
        "retries are bounded on persistent failure and state records failure",
        res_fail["state"]["last_status"] == "error"
        and res_fail["state"]["consecutive_failures"] == 1
        and res_fail["state"]["last_attempts"] == 3
        and "persistent" in res_fail["state"]["last_error"],
        res_fail["state"],
    )

# cancellation during wait and during cycle
with tempfile.TemporaryDirectory() as td:
    td = Path(td)
    inv, aid, digest, p, snapshot = setup(td)
    state_path = td / "state" / "watch-cancel.json"
    stop = threading.Event()
    started = threading.Event()

    def blocking_sleep(seconds, stop_event):
        started.set()
        stop_event.wait(5)
        return stop_event.is_set()

    watch = LocalWatch(
        inv,
        snapshot=snapshot,
        trust=trust,
        state_path=state_path,
        interval=1000,
        clock=lambda: BASE,
        sleep=blocking_sleep,
    )
    # seed state with future next_run_at
    watch.save_state(
        {
            "schema": "repobeagle-local-watch-state",
            "version": 1,
            "runs": 1,
            "next_run_at": BASE + 1000,
        }
    )
    t = threading.Thread(
        target=lambda: check_result.setdefault("res", watch.run(max_cycles=1, stop_event=stop))
    )
    check_result = {}
    t.start()
    started.wait(2)
    stop.set()
    t.join(2)
    check(
        "cancellation interrupts wait promptly",
        not t.is_alive()
        and check_result["res"]["cancelled"] is True
        and check_result["res"]["cycles"] == 0,
        check_result,
    )

# scheduler setup snippets are explicit and never installed
for kind, marker in (("cron", "*/30 * * * *"), ("systemd", "[Service]"), ("launchd", "<plist")):
    setup_doc = render_scheduler_setup(kind, command="repobeagle local-watch --once", interval=1800)
    check(
        f"{kind} scheduler setup is opt-in and not installed",
        setup_doc["installed"] is False and marker in setup_doc["snippet"],
        setup_doc,
    )
try:
    render_scheduler_setup("invalid", command="x")
    check("unsupported scheduler rejected", False)
except ValueError:
    check("unsupported scheduler rejected", True)

# external notifications disabled by default; require config, destination safeguards and authorization
check(
    "notifications disabled by default",
    validate_notification_config(None, "https://alerts.example.test/hook")["allowed"] is False,
)
check(
    "notification requires explicit authorization",
    validate_notification_config(
        {"notifications_enabled": True}, "https://alerts.example.test/hook"
    )["allowed"]
    is False,
)
check(
    "notification destination rejects http/loopback/private",
    not validate_notification_config(
        {"notifications_enabled": True, "authorized": True}, "http://alerts.example.test/hook"
    )["allowed"]
    and not validate_notification_config(
        {"notifications_enabled": True, "authorized": True}, "https://127.0.0.1/hook"
    )["allowed"]
    and not validate_notification_config(
        {"notifications_enabled": True, "authorized": True}, "https://192.168.1.5/hook"
    )["allowed"],
)
allowed_cfg = {
    "notifications_enabled": True,
    "authorized": True,
    "allowed_destinations": ["https://alerts.example.test"],
}
check(
    "authorized public destination with allowlist accepted",
    validate_notification_config(allowed_cfg, "https://alerts.example.test/hook")["allowed"]
    is True,
)
check(
    "destination outside allowlist refused",
    validate_notification_config(allowed_cfg, "https://other.example.test/hook")["allowed"]
    is False,
)
with tempfile.TemporaryDirectory() as td:
    td = Path(td)
    inv, aid, digest, p, snapshot = setup(td)
    state_path = td / "state" / "watch-notify.json"
    sent = []

    def fake_sender(destination, payload):
        sent.append((destination, payload))
        return 204

    watch_no = LocalWatch(
        inv,
        snapshot=snapshot,
        trust=trust,
        state_path=state_path,
        interval=10,
        clock=lambda: BASE,
        sender=fake_sender,
    )
    res_no = watch_no.run(once=True)
    check(
        "watch does not notify externally without configuration",
        sent == []
        and all(not n.get("sent") for n in res_no["notifications"])
        and any("disabled by default" in str(n.get("reason")) for n in res_no["notifications"]),
        (sent, res_no["notifications"]),
    )
    # fresh setup for authorized send
    inv2, aid2, digest2, p2, snapshot2 = setup(td / "second")
    state_path2 = td / "state" / "watch-notify2.json"
    watch_yes = LocalWatch(
        inv2,
        snapshot=snapshot2,
        trust=trust,
        state_path=state_path2,
        interval=10,
        clock=lambda: BASE,
        notification_config=allowed_cfg,
        destination="https://alerts.example.test/hook",
        sender=fake_sender,
    )
    res_yes = watch_yes.run(once=True)
    check(
        "explicitly authorized notification sends local alert payload",
        len(sent) == 1
        and sent[0][0] == "https://alerts.example.test/hook"
        and sent[0][1]["alerts"][0]["digest"] == digest2
        and res_yes["notifications"][0]["sent"] is True,
        res_yes["notifications"],
    )

# CLI local-watch --once and --print-scheduler
with tempfile.TemporaryDirectory() as td:
    td = Path(td)
    inv, aid, digest, p, snapshot = setup(td)
    snap_file = td / "snapshot.json"
    snap_file.write_text(json.dumps(snapshot))
    trust_file = td / "trust.json"
    trust_file.write_text(json.dumps(trust.to_dict()))
    state_file = td / "state" / "cli-watch-state.json"

    def run_cli(*args):
        return subprocess.run(
            [sys.executable, "repobeagle.py", "local-watch", *args],
            cwd=ROOT,
            capture_output=True,
            text=True,
            timeout=120,
        )

    r_print = run_cli("--print-scheduler", "cron", "--interval", "600")
    check(
        "CLI --print-scheduler prints snippet without installing",
        r_print.returncode == 0
        and "*/10 * * * *" in r_print.stdout
        and "not installed automatically" in r_print.stdout
        and not state_file.exists(),
        (r_print.returncode, r_print.stdout),
    )
    out = td / "watch.json"
    r_once = run_cli(
        "--once",
        "--interval",
        "300",
        "--inventory-db",
        str(td / "state" / "inventory.sqlite3"),
        "--snapshot",
        str(snap_file),
        "--trust",
        str(trust_file),
        "--state-file",
        str(state_file),
        "--json",
        str(out),
    )
    doc = json.loads(out.read_text())
    check(
        "CLI local-watch --once runs foreground cycle and writes JSON",
        r_once.returncode == 0
        and doc["cycles"] == 1
        and doc["state"]["runs"] == 1
        and state_file.is_file()
        and doc["daemon_installed"] is False,
        (r_once.returncode, r_once.stderr, doc),
    )
    check(
        "CLI local-watch state persists next run",
        json.loads(state_file.read_text())["next_run_at"] == doc["state"]["next_run_at"],
    )

# observations section and --rehash-observations pass-through
with tempfile.TemporaryDirectory() as td:
    td = Path(td)
    inv, aid, digest, p, snapshot = setup(td)
    pkg_dir = td / "pkg"
    pkg_dir.mkdir()
    mod = pkg_dir / "mod.py"
    mod.write_bytes(b"content")
    st = mod.stat()
    record_observation(
        inv,
        kind="package",
        locator="npm:watch-pkg@1.0.0",
        root=str(pkg_dir),
        root_kind="npm",
        digest="sha256:" + "0" * 64,
        digest_kind="package-tree",
        verdict="YELLOW",
        outcome="INSUFFICIENT",
        complete=True,
        claims={"ecosystem": "npm", "name": "watch-pkg", "version": "1.0.0"},
        coverage={"ecosystem": "npm", "skipped_dirs": ["__pycache__"]},
        members=[
            {
                "path": "mod.py",
                "role": "file",
                "digest": "sha256:" + "f" * 64,
                "size": st.st_size,
                "stat": {
                    "dev": st.st_dev,
                    "ino": st.st_ino,
                    "size": st.st_size,
                    "mtime_ns": st.st_mtime_ns,
                    "ctime_ns": st.st_ctime_ns,
                },
            }
        ],
        now=BASE,
    )
    watch = LocalWatch(
        inv,
        snapshot=snapshot,
        trust=trust,
        state_path=td / "state" / "watch-obs.json",
        clock=lambda: BASE,
    )
    res = watch.run(once=True)
    obs_rows = res.get("observations") or []
    row = obs_rows[0] if obs_rows else {}
    check(
        "local-watch includes observations section and does not rehash by default",
        res.get("rehash_observations") is False
        and row.get("locator") == "npm:watch-pkg@1.0.0"
        and row.get("rehash_requested") is False
        and row.get("rehash_changed") is False
        and row.get("outcome") == "INSUFFICIENT",
        (res.get("observations"), res.get("rehash_observations")),
    )
    watch_rehash = LocalWatch(
        inv,
        snapshot=snapshot,
        trust=trust,
        state_path=td / "state" / "watch-obs2.json",
        clock=lambda: BASE,
        rehash_observations=True,
    )
    res2 = watch_rehash.run(once=True)
    rows2 = res2.get("observations") or []
    row2 = rows2[0] if rows2 else {}
    check(
        "local-watch passes rehash_observations through to recheck",
        res2.get("rehash_observations") is True
        and row2.get("rehash_requested") is True
        and row2.get("rehash_changed") is True
        and any(
            c.get("reason") in ("digest_changed", "tree_digest_changed")
            for c in row2.get("rehash_changes") or []
        ),
        (res2.get("observations"), res2.get("rehash_observations")),
    )

sys.exit(fail)

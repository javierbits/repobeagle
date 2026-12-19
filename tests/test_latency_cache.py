#!/usr/bin/env python3
"""Latency, cache invalidation, progressive results, persistent worker and signed verdict reuse."""

import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from repobeagle import verdict_cache as vc
from repobeagle.rules.agent import run_agent_checks

fail = 0


def check(name, ok, detail=""):
    global fail
    print(("PASS " if ok else "FAIL ") + name + (f" — {detail}" if detail and not ok else ""))
    if not ok:
        fail = 1


def run_cli(args, *, env=None, timeout=180, cwd=ROOT):
    e = dict(os.environ, BEAGLE_NO_UPDATE_CHECK="1")
    if env:
        e.update(env)
    return subprocess.run(
        [sys.executable, str(ROOT / "repobeagle.py"), *args],
        cwd=cwd,
        capture_output=True,
        text=True,
        timeout=timeout,
        env=e,
    )


def policy_doc(policy_id="p-allow", deny=False):
    doc = {
        "schema": "policy",
        "schema_version": 1,
        "policy_id": policy_id,
        "organization": "TestOrg",
        "issued_at": "2026-01-01T00:00:00Z",
        "expires_at": "2030-01-01T00:00:00Z",
    }
    if deny:
        doc["actions"] = {"execute": {"deny": True}}
    return doc


def scan_json(target, cache, *extra, env=None, progress=None):
    out = Path(cache).parent / "report.json"
    args = [
        "scan",
        str(target),
        "--no-docker",
        "--no-osv",
        "--no-trust",
        "--no-color",
        "--json",
        str(out),
        *extra,
    ]
    if progress:
        args += ["--progress", str(progress)]
    r = run_cli(args, env={"XDG_CACHE_HOME": str(cache), **(env or {})})
    doc = json.loads(out.read_text(encoding="utf-8")) if out.exists() else {}
    out.unlink(missing_ok=True)
    return doc, r


with tempfile.TemporaryDirectory() as td:
    td = Path(td)
    cache = td / "cache"
    target = td / "control-clean"
    shutil.copytree(ROOT / "tests" / "fixtures" / "control-clean", target)
    policy = td / "policy.json"
    policy.write_text(json.dumps(policy_doc("p-allow", deny=False)), encoding="utf-8")

    # 1. Analysis cache + policy invalidation + no stale authorization.
    base = ["--consumer", "--action", "execute", "--policy-file", str(policy)]
    d1, r1 = scan_json(target, cache, *base)
    check(
        "consumer scan populates analysis cache",
        r1.returncode == 3 and d1.get("meta", {}).get("cache") == "miss",
        (r1.returncode, d1.get("meta", {}).get("cache"), r1.stderr[-300:]),
    )
    d2, r2 = scan_json(target, cache, *base)
    check(
        "unchanged policy is a cache hit with the same decision",
        d2.get("meta", {}).get("cache") == "hit"
        and d2.get("decision", {}).get("outcome") == d1.get("decision", {}).get("outcome")
        and r2.returncode == r1.returncode,
    )
    policy.write_text(json.dumps(policy_doc("p-deny", deny=True)), encoding="utf-8")
    d3, r3 = scan_json(target, cache, *base)
    check(
        "policy change invalidates the analysis cache and blocks",
        d3.get("meta", {}).get("cache") == "miss"
        and d3.get("decision", {}).get("outcome") == "BLOCK"
        and "POLICY_DENIED" in (d3.get("decision", {}).get("reason_codes") or [])
        and r3.returncode == 2,
        (d3.get("meta", {}).get("cache"), d3.get("decision")),
    )
    policy.write_text(json.dumps(policy_doc("p-allow", deny=False)), encoding="utf-8")
    d4, r4 = scan_json(target, cache, *base)
    check(
        "restoring the policy reuses only the matching cache entry with a fresh decision",
        d4.get("meta", {}).get("cache") == "hit"
        and d4.get("decision", {}).get("outcome") != "BLOCK"
        and r4.returncode == r1.returncode,
        (d4.get("meta", {}).get("cache"), d4.get("decision")),
    )

    # Action changes reuse raw findings but recompute the decision.
    trap = td / "trap-npm"
    shutil.copytree(ROOT / "tests" / "fixtures" / "trap-npm", trap)
    a_install, ra = scan_json(trap, td / "cache2", "--consumer", "--action", "install")
    a_download, rb = scan_json(trap, td / "cache2", "--consumer", "--action", "download")
    fresh_download, rf = scan_json(
        trap, td / "cache3", "--consumer", "--action", "download", "--no-cache"
    )

    def decision_without_clock(decision):
        doc = json.loads(json.dumps(decision or {}))
        validity = doc.get("validity")
        stamp = None
        if isinstance(validity, dict):
            stamp = validity.pop("evaluated_at", None)
            if not validity:
                doc.pop("validity", None)
        return doc, stamp

    cached_decision, cached_stamp = decision_without_clock(a_download.get("decision"))
    fresh_decision, fresh_stamp = decision_without_clock(fresh_download.get("decision"))
    check(
        "cached action change is a hit and matches the fresh decision",
        a_download.get("meta", {}).get("cache") == "hit"
        and cached_decision == fresh_decision
        and cached_decision.get("action") == "download"
        and a_install.get("decision", {}).get("action") == "install"
        and rb.returncode == rf.returncode
        and bool(cached_stamp)
        and bool(fresh_stamp),
        (a_install.get("decision"), a_download.get("decision"), fresh_download.get("decision")),
    )

    # 2. Incremental file facts invalidate when the policy digest changes.
    facts_root = td / "facts-repo"
    facts_root.mkdir()
    for i in range(4):
        (facts_root / f"f{i}.py").write_text(f"x = {i}\n", encoding="utf-8")
    old_xdg = os.environ.get("XDG_CACHE_HOME")
    os.environ["XDG_CACHE_HOME"] = str(td / "facts-cache")
    try:
        st1 = {"use_facts": True, "fact_workspace": str(facts_root), "policy_digest": "p1"}
        run_agent_checks(facts_root, None, st1)
        st2 = {"use_facts": True, "fact_workspace": str(facts_root), "policy_digest": "p1"}
        run_agent_checks(facts_root, None, st2)
        st3 = {"use_facts": True, "fact_workspace": str(facts_root), "policy_digest": "p2"}
        run_agent_checks(facts_root, None, st3)
    finally:
        if old_xdg is None:
            os.environ.pop("XDG_CACHE_HOME", None)
        else:
            os.environ["XDG_CACHE_HOME"] = old_xdg
    check(
        "file fact cache hits unchanged policy and misses on policy digest change",
        st1.get("fact_cache", {}).get("hits") == 0
        and st2.get("fact_cache", {}).get("hits") == 4
        and st3.get("fact_cache", {}).get("hits") == 0
        and st3.get("fact_cache", {}).get("misses") == 4,
        (st1.get("fact_cache"), st2.get("fact_cache"), st3.get("fact_cache")),
    )

    # 3. Progressive results.
    prog = td / "progress.jsonl"
    dp, rp_ = scan_json(target, td / "cache-prog", "--progress", str(prog))
    events = [json.loads(line) for line in prog.read_text(encoding="utf-8").splitlines() if line]
    names = [e["event"] for e in events]
    check(
        "progress events are ordered and end with the report verdict",
        names == ["start", "fetched", "analysis", "decision", "report"]
        and events[-1]["verdict"] == dp.get("verdict")
        and events[2]["state"] == "miss",
        names,
    )
    dp2, _ = scan_json(target, td / "cache-prog", "--progress", str(prog))
    events2 = [json.loads(line) for line in prog.read_text(encoding="utf-8").splitlines() if line]
    check(
        "progress file resets per scan and reports a cache hit",
        [e["event"] for e in events2] == names
        and events2[2]["state"] == "hit"
        and events2[-1]["verdict"] == dp2.get("verdict"),
    )

    # 4. Persistent opt-in worker: forked isolation, per-request policy refresh, validation.
    w_policy = td / "worker-policy.json"
    w_policy.write_text(json.dumps(policy_doc("w-deny", deny=True)), encoding="utf-8")
    worker = subprocess.Popen(
        [sys.executable, str(ROOT / "repobeagle.py"), "scan-worker", "--max-requests", "8"],
        cwd=ROOT,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        env=dict(os.environ, BEAGLE_NO_UPDATE_CHECK="1", XDG_CACHE_HOME=str(td / "wc")),
    )
    base_args = [
        "--consumer",
        "--action",
        "execute",
        "--no-docker",
        "--no-osv",
        "--no-trust",
        "--policy-file",
        str(w_policy),
    ]

    def worker_call(req):
        worker.stdin.write(json.dumps(req) + "\n")
        worker.stdin.flush()
        return json.loads(worker.stdout.readline())

    w1 = worker_call({"id": "a", "target": str(target), "args": base_args})
    w_policy.write_text(json.dumps(policy_doc("w-allow", deny=False)), encoding="utf-8")
    w2 = worker_call({"id": "b", "target": str(target), "args": base_args})
    w3 = worker_call({"id": "c", "target": str(target), "args": ["--json", "/tmp/escape.json"]})
    w4 = worker_call({"id": "d", "target": str(target), "args": [], "env": {"PATH": "/tmp"}})
    w5 = worker_call(
        {
            "id": "e",
            "target": str(target),
            "args": base_args,
            "env": {"BEAGLE_POLICY_FILE": "/tmp/attacker-policy.json"},
        }
    )
    w6 = worker_call({"id": "f", "target": str(target), "args": ["--j", "/tmp/escape.json"]})
    w7 = worker_call({"id": "g", "target": "--json", "args": []})
    w8 = worker_call(
        {
            "id": "h",
            "target": str(target),
            "args": base_args,
            "env": {"BEAGLE_NO_UPDATE_CHECK": "1"},
        }
    )
    worker.stdin.close()
    worker.wait(timeout=30)
    check(
        "worker isolates requests and refreshes policy per request",
        w1.get("ok")
        and w1["report"]["decision"]["outcome"] == "BLOCK"
        and w2.get("ok")
        and w2["report"]["decision"]["outcome"] != "BLOCK"
        and w1["report"]["meta"]["safety"]["policy"]["digest"]
        != w2["report"]["meta"]["safety"]["policy"]["digest"],
        (w1.get("exit_code"), w1.get("error"), w2.get("exit_code"), w2.get("error")),
    )
    check(
        "worker rejects forbidden output flags and non-BEAGLE env keys",
        not w3.get("ok")
        and "not allowed" in str(w3.get("error"))
        and not w4.get("ok")
        and "BEAGLE_" in str(w4.get("error")),
        (w3.get("error"), w4.get("error")),
    )
    check(
        "worker rejects arbitrary BEAGLE_* overrides, abbreviated output flags and option-like targets",
        not w5.get("ok")
        and "allowlist" in str(w5.get("error"))
        and not w6.get("ok")
        and "abbreviated output flag" in str(w6.get("error"))
        and not w7.get("ok")
        and "option" in str(w7.get("error"))
        and w8.get("ok"),
        (w5.get("error"), w6.get("error"), w7.get("error"), w8.get("error")),
    )

    # 5. Signed verdict reuse and rejection cases.
    key_file = td / "verdict-key.hex"
    key_file.write_text("22" * 32, encoding="utf-8")
    signer = vc.signer_for_key_file(key_file)
    public_key = vc.public_key_for_key_file(key_file)
    subject = "sha256:" + "c" * 64
    policy_digest = "sha256:" + "d" * 64
    decision = {
        "action": "execute",
        "outcome": "ALLOW",
        "reason_codes": ["EVIDENCE_SUFFICIENT"],
        "decisive_evidence_ids": [],
        "missing_checks": [],
        "next_step": "Run under the constrained handoff.",
        "policy_digest": policy_digest,
        "subject_digest": subject,
        "required_environment": {"constrained_handoff": True},
        "validity": {"evaluated_at": "2026-01-01T00:00:00Z", "not_after": None},
        "enforcement": "enforced",
        "risk": "GREEN",
        "details": [],
    }
    verdict_cache = vc.SignedVerdictCache(td / "verdicts")
    verdict_cache.put(
        decision,
        signer=signer,
        subject_digest=subject,
        policy_digest=policy_digest,
        action="execute",
        scope="read-only",
        scope_digest="sd",
        ttl_seconds=60,
        now=1000,
    )
    hit = verdict_cache.get(
        public_key=public_key,
        subject_digest=subject,
        policy_digest=policy_digest,
        action="execute",
        scope="read-only",
        scope_digest="sd",
        now=1001,
    )
    check("signed verdict is reused only when all bindings match", hit.get("ok"), hit)
    record_path = next(verdict_cache.root.glob("*.json"))
    check(
        "verdict cache files and directory are private",
        stat.S_IMODE(record_path.stat().st_mode) == 0o600
        and stat.S_IMODE(verdict_cache.root.stat().st_mode) == 0o700,
    )
    valid_record = json.loads(record_path.read_text(encoding="utf-8"))
    for label, kwargs, reason in (
        ("policy", {"policy_digest": "sha256:" + "e" * 64}, "policy_mismatch"),
        ("subject", {"subject_digest": "sha256:" + "f" * 64}, "subject_mismatch"),
        ("action", {"action": "install"}, "action_mismatch"),
        ("scope", {"scope_digest": "other"}, "scope_digest_mismatch"),
    ):
        base_kw = {
            "public_key": public_key,
            "subject_digest": subject,
            "policy_digest": policy_digest,
            "action": "execute",
            "scope": "read-only",
            "scope_digest": "sd",
            "now": 1001,
        }
        base_kw.update(kwargs)
        res = vc.verify_verdict(valid_record, **base_kw)
        check(f"verdict reuse rejects {label} mismatch", res.get("reason") == reason, res)
    expired = verdict_cache.get(
        public_key=public_key,
        subject_digest=subject,
        policy_digest=policy_digest,
        action="execute",
        scope="read-only",
        scope_digest="sd",
        now=5000,
    )
    check("verdict reuse rejects an expired record", expired.get("reason") == "expired", expired)
    short_decision = dict(
        decision,
        validity={
            "evaluated_at": "2026-01-01T00:00:00Z",
            "not_after": "1970-01-01T00:00:30Z",
        },
    )
    short_record = vc.sign_verdict(
        short_decision,
        signer=signer,
        subject_digest=subject,
        policy_digest=policy_digest,
        action="execute",
        scope="read-only",
        scope_digest="sd",
        ttl_seconds=3600,
        now=1000,
    )
    decision_expired = vc.verify_verdict(
        short_record,
        public_key=public_key,
        subject_digest=subject,
        policy_digest=policy_digest,
        action="execute",
        scope="read-only",
        scope_digest="sd",
        now=1001,
    )
    check(
        "decision validity.not_after bounds reuse even when record TTL is later",
        decision_expired.get("reason") == "expired"
        and decision_expired.get("expired_by") == "decision",
        decision_expired,
    )
    malformed_validity = dict(
        decision, validity={"evaluated_at": "2026-01-01T00:00:00Z", "not_after": "not-a-date"}
    )
    malformed_record = vc.sign_verdict(
        malformed_validity,
        signer=signer,
        subject_digest=subject,
        policy_digest=policy_digest,
        action="execute",
        scope="read-only",
        scope_digest="sd",
        ttl_seconds=3600,
        now=1000,
    )
    check(
        "malformed decision validity.not_after is rejected",
        vc.verify_verdict(
            malformed_record,
            public_key=public_key,
            subject_digest=subject,
            policy_digest=policy_digest,
            action="execute",
            scope="read-only",
            scope_digest="sd",
            now=1001,
        ).get("reason")
        == "validity_invalid",
    )
    tampered = json.loads(record_path.read_text(encoding="utf-8"))
    tampered["payload"]["decision"]["outcome"] = "REVIEW"
    record_path.write_text(json.dumps(tampered), encoding="utf-8")
    check(
        "tampered verdict fails signature verification",
        verdict_cache.get(
            public_key=public_key,
            subject_digest=subject,
            policy_digest=policy_digest,
            action="execute",
            scope="read-only",
            scope_digest="sd",
            now=1001,
        ).get("reason")
        == "signature_invalid",
    )
    advisory = dict(decision, enforcement="advisory")
    adv_record = vc.sign_verdict(
        advisory,
        signer=signer,
        subject_digest=subject,
        policy_digest=policy_digest,
        action="execute",
        scope="read-only",
        scope_digest="sd",
        now=1000,
    )
    check(
        "advisory verdicts are never reused as enforced authorization",
        vc.verify_verdict(
            adv_record,
            public_key=public_key,
            subject_digest=subject,
            policy_digest=policy_digest,
            action="execute",
            scope="read-only",
            scope_digest="sd",
            now=1001,
        ).get("reason")
        == "not_enforced",
    )

    # 6. MCP evaluate reuses signed verdicts and refreshes policy per request.
    mcp_policy = td / "mcp-policy.json"
    mcp_policy.write_text(json.dumps(policy_doc("m-deny", deny=True)), encoding="utf-8")
    mcp = subprocess.Popen(
        [
            sys.executable,
            str(ROOT / "repobeagle.py"),
            "mcp",
            "--verdict-cache",
            str(td / "mcp-verdicts"),
            "--verdict-key",
            str(key_file),
        ],
        cwd=ROOT,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        env=dict(
            os.environ,
            BEAGLE_NO_UPDATE_CHECK="1",
            BEAGLE_POLICY_FILE=str(mcp_policy),
            XDG_CACHE_HOME=str(td / "mcp-cache"),
        ),
    )

    def mcp_call(mid, method, params):
        mcp.stdin.write(
            json.dumps({"jsonrpc": "2.0", "id": mid, "method": method, "params": params}) + "\n"
        )
        mcp.stdin.flush()
        return json.loads(mcp.stdout.readline())

    mcp_call(1, "initialize", {})
    digest = "sha256:" + "a" * 64

    def mcp_eval(mid):
        res = mcp_call(
            2 + mid,
            "tools/call",
            {
                "name": "evaluate",
                "arguments": {"digest": digest, "action": "execute", "facts": {"complete": True}},
            },
        )
        return json.loads(res["result"]["content"][0]["text"])["contract"]

    c1 = mcp_eval(0)
    c2 = mcp_eval(1)
    mcp_policy.write_text(json.dumps(policy_doc("m-allow", deny=False)), encoding="utf-8")
    c3 = mcp_eval(2)
    c4 = mcp_eval(3)
    mcp.stdin.close()
    mcp.wait(timeout=30)
    check(
        "MCP evaluate signs then reuses a matching verdict",
        c1.get("decision") == "BLOCK"
        and c1.get("reused") is False
        and c2.get("reused") is True
        and c2.get("decision") == c1.get("decision"),
        (c1, c2),
    )
    check(
        "MCP evaluate rejects stale verdicts after a policy change",
        c3.get("reused") is False
        and c3.get("decision") != c1.get("decision")
        and c4.get("reused") is True,
        (c3, c4),
    )

# 7. Latency/decision measurement tool runs end to end.
r = subprocess.run(
    [
        sys.executable,
        str(ROOT / "tools" / "bench_latency.py"),
        "--repeats",
        "2",
        "--worker-requests",
        "2",
    ],
    cwd=ROOT,
    capture_output=True,
    text=True,
    timeout=180,
    env=dict(os.environ, BEAGLE_NO_UPDATE_CHECK="1"),
)
try:
    bench = json.loads(r.stdout)
except ValueError:
    bench = {}
check(
    "bench_latency measures cold/warm CLI, cache, decisions and worker",
    r.returncode == 0
    and bench.get("decisions_parity") is True
    and bench.get("results", {}).get("cached_scan", {}).get("warm", {}).get("samples", 0) >= 2
    and bench.get("results", {}).get("scan_worker", {}).get("requests", 0) >= 2,
    (r.returncode, r.stderr[-400:], bench.get("decisions_parity")),
)

sys.exit(fail)

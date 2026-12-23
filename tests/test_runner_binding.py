#!/usr/bin/env python3
"""T23: enforced runner bindings, leases, hardened trace and isolated inspect."""

import argparse
import contextlib
import hashlib
import io
import json
import os
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))
from safety_fakes import RecordingRunner

import repobeagle.cli as cli
import repobeagle.dependencies as dep
import repobeagle.npm_adapter as npm
import repobeagle.runners as runners
import repobeagle.scanners as scanners
from repobeagle.store import Store

fail = 0


def check(name, ok, detail=""):
    global fail
    print(("PASS " if ok else "FAIL ") + name + (f" — {detail}" if detail and not ok else ""))
    if not ok:
        fail = 1


# --- parsing and ambiguity ---------------------------------------------------------------
inv = runners.parse_runner_invocation(
    ["npx", "-y", "@scope/tool@1.2.3", "--", "arg with space", "--flag"]
)
check(
    "npx preserves package, version and argument boundaries",
    inv.package == "@scope/tool"
    and inv.version == "1.2.3"
    and inv.args == ["arg with space", "--flag"]
    and not inv.ambiguous,
    inv.to_dict(),
)
check("npx separator index preserved", inv.separator_index == 3, inv.separator_index)
for bad in (
    ["npx", "-p", "a", "-p", "b"],
    ["npx", "-p", "a", "cmd"],
    ["npx", "--node-options=--require=x", "pkg"],
    ["npx", "--registry", "https://evil.test", "pkg"],
    ["pnpm", "dlx", "-p", "a", "-p", "b"],
    ["pipx", "run", "--spec", "a", "b"],
    ["pipx", "run", "--python", "/usr/bin/python2", "pkg"],
    ["uvx", "--with", "extra", "pkg"],
    ["uvx", "--from", "a", "b"],
    ["cargo", "install", "a", "b"],
    ["cargo", "install", "--git", "https://evil.test/x", "crate"],
    ["cargo", "install", "--root", "/usr/local", "crate"],
    ["hf", "upload", "owner/model"],
):
    inv_bad = runners.parse_runner_invocation(bad)
    check(
        f"ambiguous/unsupported invocation rejected: {' '.join(bad)}",
        inv_bad.ambiguous,
        inv_bad.to_dict(),
    )
inv = runners.parse_runner_invocation(["pipx", "run", "pkg[x]==1.0.0", "--help"])
check(
    "pipx extras/version parsed with user args",
    inv.package == "pkg" and inv.version == "1.0.0" and inv.args == ["--help"],
    inv.to_dict(),
)
inv = runners.parse_runner_invocation(
    ["cargo", "install", "ripgrep", "--version", "14.0.0", "--features", "pcre2", "--locked"]
)
check(
    "cargo version/features options parsed",
    inv.package == "ripgrep" and inv.version == "14.0.0" and not inv.ambiguous,
    inv.to_dict(),
)


# --- npm binding ------------------------------------------------------------------------
def make_tar(files: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        for name, data in files.items():
            ti = tarfile.TarInfo("package/" + name)
            ti.size = len(data)
            tf.addfile(ti, io.BytesIO(data))
    return buf.getvalue()


with tempfile.TemporaryDirectory() as td:
    td = Path(td)
    store = Store(td / "state")
    tar = make_tar(
        {
            "package.json": json.dumps(
                {"name": "pkg", "version": "1.0.0", "bin": {"pkg": "cli.js"}}
            ).encode(),
            "cli.js": b"#!/usr/bin/env node\nconsole.log('ok')\n",
        }
    )
    digest = "sha512:" + hashlib.sha512(tar).hexdigest()
    rec = store.put_bytes(tar, expected_digest=digest, algorithm="sha512")
    offline = npm.prepare_offline_npm(
        dep.ResolutionResult(
            distributions=[
                dep.Distribution(
                    "npm",
                    "pkg",
                    "1.0.0",
                    "https://registry.npmjs.org",
                    digest=digest,
                    url="https://example.test/pkg.tgz",
                )
            ],
            edges={},
            platform=dep.Platform.parse("linux/amd64"),
        ),
        store,
        None,
    )
    # prepare_offline needs a downloader; replace distributions with sealed entry pointing at stored blob.
    sealed = {
        "ok": True,
        "distributions": [
            {
                "name": "pkg",
                "version": "1.0.0",
                "digest": digest,
                "path": str(store.blob_path(digest)),
            }
        ],
    }
    private = npm.prepare_npm_private_env(sealed, td / "npm-private", store)
    check(
        "npm private env extracts bin path",
        private["ok"] and private["distributions"][0]["bin_path"].endswith("cli.js"),
        private,
    )
    decision = {
        "outcome": "ALLOW",
        "action": "execute",
        "policy_digest": "p1",
        "subject_digest": digest,
    }
    lease = runners.make_lease(
        digest=digest,
        action="execute",
        policy_digest="p1",
        argv_digest=runners.argv_digest(
            ["node", private["distributions"][0]["bin_path"], "--flag", "value with space"]
        ),
        environment_digest=runners.environment_digest({}),
        runtime_identity=runners.runtime_identity_for_argv(
            ["node", private["distributions"][0]["bin_path"]]
        ),
        decision_outcome="ALLOW",
    )
    b = runners.bind_runner(
        ["npx", "-y", "pkg@1.0.0", "--flag", "value with space"],
        offline_set=private,
        platform="linux/amd64",
        action="execute",
        decision=decision,
        lease=lease,
        digest=digest,
        policy_digest="p1",
    )
    check(
        "npx bound to sealed bin and preserves args",
        b["allowed"]
        and b["argv"]
        == ["node", private["distributions"][0]["bin_path"], "--flag", "value with space"],
        b,
    )
    b["env"]["PATH"] = os.environ.get("PATH", "/usr/bin:/bin")
    lease["argv_digest"] = runners.argv_digest(b["argv"])
    lease["environment_digest"] = runners.environment_digest(b["env"])
    lease["runtime_identity"] = runners.runtime_identity_for_argv(b["argv"], b["env"])
    b["environment_digest"] = lease["environment_digest"]
    b["runtime_identity"] = lease["runtime_identity"]
    check(
        "npm binding disables offline/audit/fund and uses private cache",
        b["env"].get("npm_config_offline") == "true"
        and b["env"].get("npm_config_cache") == private["cache_dir"],
        b.get("env"),
    )
    b_ver = runners.bind_runner(["npx", "pkg@2.0.0"], offline_set=private, platform="linux/amd64")
    check(
        "npx version mismatch refused",
        not b_ver["allowed"] and "does not match" in b_ver["reason"],
        b_ver,
    )
    b_missing = runners.bind_runner(["npx", "other"], offline_set=private, platform="linux/amd64")
    check(
        "npx package outside sealed set refused",
        not b_missing["allowed"] and "not in the sealed" in b_missing["reason"],
        b_missing,
    )
    b_pnpm = runners.bind_runner(
        ["pnpm", "dlx", "pkg@1.0.0"], offline_set=private, platform="linux/amd64"
    )
    check(
        "pnpm dlx advisory refused with offered verified files",
        not b_pnpm["allowed"] and b_pnpm["advisory"] and b_pnpm["offered_files"],
        b_pnpm,
    )
    runner = RecordingRunner()
    res = runners.execute_bound(
        b_pnpm, lease=lease, digest=digest, action="execute", policy_digest="p1", launcher=runner
    )
    check("advisory binding never launches", not res["ran"] and runner.launches == [])
    res = runners.execute_bound(
        b, lease=lease, digest=digest, action="execute", policy_digest="p1", launcher=runner
    )
    resolved_b, _rid = runners.resolve_runtime(b["argv"], b["env"])
    check(
        "allowed binding launches exact resolved argv once",
        res["ran"] and res["exit_code"] == 0 and runner.launches == [[resolved_b] + b["argv"][1:]],
    )

# --- pypi binding -----------------------------------------------------------------------
with tempfile.TemporaryDirectory() as td:
    td = Path(td)
    site = td / "site"
    binp = td / "bin" / "pkg"
    binp.parent.mkdir(parents=True)
    binp.write_text("#!/bin/sh\necho ok\n")
    env = {
        "site_dir": str(site),
        "bins": {"pkg": str(binp)},
        "distributions": [{"name": "pkg", "version": "1.0.0"}],
        "home": str(td / "home"),
        "cache_dir": str(td / "cache"),
    }
    b = runners.bind_runner(
        ["pipx", "run", "pkg==1.0.0", "arg1", "arg2"], private_env=env, platform="linux/amd64"
    )
    check(
        "pipx bound to private env and preserves args",
        b["allowed"]
        and b["argv"][1:] == [str(binp), "arg1", "arg2"]
        and b["env"].get("PIP_NO_INDEX") == "1",
        b,
    )
    check(
        "pipx env isolates home and cache",
        b["env"].get("HOME") == str(td / "home")
        and b["env"].get("XDG_CACHE_HOME") == str(td / "cache"),
        b.get("env"),
    )
    b_uv = runners.bind_runner(
        ["uvx", "--offline", "pkg", "arg1"], private_env=env, platform="linux/amd64"
    )
    check(
        "uvx bound to private env preserving args",
        b_uv["allowed"] and b_uv["argv"][1:] == [str(binp), "arg1"],
        b_uv,
    )
    b_bad = runners.bind_runner(
        ["pipx", "run", "pkg==2.0.0"], private_env=env, platform="linux/amd64"
    )
    check(
        "pipx version mismatch refused",
        not b_bad["allowed"] and "does not match" in b_bad["reason"],
        b_bad,
    )
    b_none = runners.bind_runner(
        ["uvx", "pkg"], private_env={"bins": {}, "site_dir": ""}, platform="linux/amd64"
    )
    check("missing private environment refuses pypi binding", not b_none["allowed"], b_none)

# --- cargo binding ----------------------------------------------------------------------
with tempfile.TemporaryDirectory() as td:
    td = Path(td)
    config = td / "cargo" / "config.toml"
    config.parent.mkdir()
    config.write_text('[source.crates-io]\nreplace-with = "vendored-sources"\n')
    vendor = {"ok": True, "config_path": str(config), "vendor_dir": str(td / "cargo" / "vendor")}
    digest = "sha256:" + "a" * 64
    resolution = dep.ResolutionResult(
        distributions=[
            dep.Distribution("cargo", "ripgrep", "14.0.0", "https://crates.io", digest=digest)
        ],
        edges={},
        platform=dep.Platform.parse("linux/amd64"),
    )
    lock = (
        f'version = 3\n[[package]]\nname = "ripgrep"\nversion = "14.0.0"\nchecksum = "{"a" * 64}"\n'
    )
    offline = {
        "distributions": [
            {"name": "ripgrep", "version": "14.0.0", "digest": digest, "path": str(td / "blob")}
        ]
    }
    b = runners.bind_runner(
        [
            "cargo",
            "install",
            "ripgrep",
            "--version",
            "14.0.0",
            "--features",
            "pcre2",
            "--target",
            "x86_64-unknown-linux-gnu",
            "--locked",
        ],
        offline_set=offline,
        vendor=vendor,
        resolution=resolution,
        lockfile_text=lock,
        cargo_available=True,
        platform="linux/amd64",
    )
    check(
        "cargo install bound offline/locked preserving version/features/target",
        b["allowed"]
        and b["argv"][:4] == ["cargo", "install", "--offline", "--locked"]
        and "--version" in b["argv"]
        and "14.0.0" in b["argv"]
        and "--features" in b["argv"]
        and "pcre2" in b["argv"]
        and "--target" in b["argv"],
        b,
    )
    check(
        "cargo binding requires reinspection and offline env",
        b["requires_reinspection"]
        and b["env"].get("CARGO_NET_OFFLINE") == "true"
        and b["env"].get("CARGO_HOME") == str(config.parent),
        b,
    )
    b_nolock = runners.bind_runner(
        ["cargo", "install", "ripgrep"],
        offline_set=offline,
        vendor=vendor,
        resolution=resolution,
        lockfile_text=None,
        cargo_available=True,
        platform="linux/amd64",
    )
    check(
        "cargo missing lockfile refused",
        not b_nolock["allowed"] and "locked resolution" in b_nolock["reason"],
        b_nolock,
    )
    b_notool = runners.bind_runner(
        ["cargo", "install", "ripgrep"],
        offline_set=offline,
        vendor=vendor,
        resolution=resolution,
        lockfile_text=lock,
        cargo_available=False,
        platform="linux/amd64",
    )
    check("cargo unavailable toolchain refused", not b_notool["allowed"], b_notool)
    b_ver = runners.bind_runner(
        ["cargo", "install", "ripgrep", "--version", "15.0.0"],
        offline_set=offline,
        vendor=vendor,
        resolution=resolution,
        lockfile_text=lock,
        cargo_available=True,
        platform="linux/amd64",
    )
    check(
        "cargo version mismatch refused",
        not b_ver["allowed"] and "does not match" in b_ver["reason"],
        b_ver,
    )

# --- model routing and arbitrary commands ----------------------------------------------
b_model = runners.bind_runner(["hf", "download", "owner/model"])
check(
    "model download without verified snapshot refused",
    not b_model["allowed"] and "verified acquisition" in b_model["reason"],
    b_model,
)
b_model = runners.bind_runner(
    ["hf", "download", "--revision", "abc123", "owner/model", "--local-dir", "/tmp/out"],
    verified_snapshot={
        "verified": True,
        "get_argv": ["get", "hf://owner/model", "--revision", "abc123", "--dest", "/tmp/out"],
    },
    platform="linux/amd64",
    action="download",
    decision={"outcome": "ALLOW", "action": "download"},
)
check(
    "model download routed to verified get, never original downloader",
    b_model["allowed"]
    and b_model["route"] == "verified-acquisition"
    and b_model["argv"][0] == "get"
    and "hf" not in b_model["argv"],
    b_model,
)
b_arb = runners.bind_runner(
    ["python", "-c", "print(1)"], repo_override="tests/fixtures/control-clean"
)
check(
    "explicit --repo is advisory for arbitrary command",
    b_arb["allowed"] and b_arb["advisory"] and b_arb["argv"] == ["python", "-c", "print(1)"],
    b_arb,
)
b_arb2 = runners.bind_runner(["python", "-c", "print(1)"])
check("arbitrary command without --repo refused", not b_arb2["allowed"], b_arb2)

# --- decisions, leases, stale snapshot, unsupported platform, missing isolation ---------
digest = "sha256:" + "b" * 64
general_env = {"X": "1", "PATH": os.environ.get("PATH", "/usr/bin:/bin")}
env_digest = runners.environment_digest(general_env)
runtime_identity = runners.runtime_identity_for_argv(["echo", "ok"], general_env)
argv_digest = runners.argv_digest(["echo", "ok"])
lease = runners.make_lease(
    digest=digest,
    action="execute",
    policy_digest="p1",
    argv_digest=argv_digest,
    environment_digest=env_digest,
    runtime_identity=runtime_identity,
    decision_outcome="ALLOW",
    now=1000,
    ttl_seconds=60,
)
for label, kwargs in [
    ("disallowed decision", {"decision": {"outcome": "BLOCK", "action": "execute"}}),
    ("insufficient decision", {"decision": {"outcome": "INSUFFICIENT", "action": "execute"}}),
    ("action mismatch decision", {"decision": {"outcome": "ALLOW", "action": "download"}}),
    (
        "stale decision subject",
        {
            "decision": {
                "outcome": "ALLOW",
                "action": "execute",
                "subject_digest": "sha256:" + "c" * 64,
            }
        },
    ),
    (
        "policy mismatch decision",
        {
            "decision": {"outcome": "ALLOW", "action": "execute", "policy_digest": "p2"},
            "policy_digest": "p1",
        },
    ),
    ("expired lease", {"lease": lease, "now": 2000}),
    ("unsupported platform", {"platform": "plan9/mips"}),
]:
    base = {"offline_set": {"distributions": []}, "platform": "linux/amd64", "action": "execute"}
    base.update(kwargs)
    res = runners.bind_runner(["npx", "pkg"], **base)
    check(f"{label} refuses binding", not res["allowed"], res)

runner = RecordingRunner()
good_binding = {
    "allowed": True,
    "supported": True,
    "argv": ["echo", "ok"],
    "env": general_env,
    "environment_digest": env_digest,
    "runtime_identity": runtime_identity,
}
for label, kwargs in [
    (
        "missing lease",
        {"lease": None, "digest": digest, "action": "execute", "policy_digest": "p1"},
    ),
    (
        "stale lease digest",
        {
            "lease": lease,
            "digest": "sha256:" + "d" * 64,
            "action": "execute",
            "policy_digest": "p1",
        },
    ),
    (
        "lease action mismatch",
        {"lease": lease, "digest": digest, "action": "download", "policy_digest": "p1"},
    ),
    (
        "lease policy mismatch",
        {"lease": lease, "digest": digest, "action": "execute", "policy_digest": "p2"},
    ),
    (
        "lease expired",
        {"lease": lease, "digest": digest, "action": "execute", "policy_digest": "p1", "now": 2000},
    ),
    (
        "missing isolation",
        {
            "lease": lease,
            "digest": digest,
            "action": "execute",
            "policy_digest": "p1",
            "now": 1001,
            "binding": {**good_binding, "requires_isolation": True},
        },
    ),
]:
    binding = kwargs.pop("binding", good_binding)
    res = runners.execute_bound(binding, launcher=runner, **kwargs)
    check(f"{label} launches no subprocess", not res["ran"] and runner.launches == [], res)
res = runners.execute_bound(
    good_binding,
    lease=lease,
    digest=digest,
    action="execute",
    policy_digest="p1",
    now=1001,
    launcher=lambda argv, env=None: 7,
)
check("child exit code passed through", res["ran"] and res["exit_code"] == 7, res)
res = runners.execute_bound(
    {**good_binding, "requires_isolation": True},
    lease=lease,
    digest=digest,
    action="execute",
    policy_digest="p1",
    now=1001,
    launcher=runner,
    isolation={"supported": True, "runtime": "runsc"},
)
resolved_echo, _rid = runners.resolve_runtime(["echo", "ok"], general_env)
check(
    "supported isolation permits execution",
    res["ran"] and runner.launches == [[resolved_echo, "ok"]],
    res,
)

# --- hardened trace command ------------------------------------------------------------
cmd = scanners.build_trace_command(
    "/src", "/out", runtime="runsc", image="img@sha256:" + "e" * 64, isolated=True
)
check(
    "trace denies egress (--network none, never bridge)",
    "--network" in cmd and cmd[cmd.index("--network") + 1] == "none" and "bridge" not in cmd,
    cmd,
)
check("trace pins stronger isolation runtime", cmd[cmd.index("--runtime") + 1] == "runsc")
check("trace host inputs are read-only", any(str(a).endswith(":/host-src:ro") for a in cmd))
check(
    "trace has no writable shared output mount",
    not any(":/out:rw" in str(a) for a in cmd) and not any(":/out" in str(a) for a in cmd),
)
check(
    "trace isolates home/cache and drops capabilities",
    "HOME=/tmp" in cmd
    and "no-new-privileges" in cmd
    and "ALL" in cmd
    and "--pids-limit" in cmd
    and "--cpus" in cmd,
)
check(
    "trace captures observation on host stderr channel",
    cmd[cmd.index("-o") + 1] == "/dev/stderr" and cmd[cmd.index("--entrypoint") + 1] == "strace",
)
check("trace mounts disposable /src tmpfs", any(a.startswith("/src:rw") for a in cmd))

# isolation detection
orig_docker_ok = scanners.docker_ok
orig_sub_run = subprocess.run
try:
    scanners.docker_ok = lambda: False
    iso = scanners.detect_isolation_runtime()
    check(
        "missing docker refuses isolation", not iso["supported"] and "Docker" in iso["reason"], iso
    )
    scanners.docker_ok = lambda: True
    os.environ.pop("BEAGLE_ISOLATION_IMAGE_DIGEST", None)
    iso = scanners.detect_isolation_runtime()
    check(
        "unpinned worker image refuses isolation",
        not iso["supported"] and "digest" in iso["reason"],
        iso,
    )
    os.environ["BEAGLE_ISOLATION_IMAGE_DIGEST"] = "sha256:" + "f" * 64
    os.environ.pop("BEAGLE_ISOLATION_RUNTIME", None)
    scanners.subprocess.run = lambda *a, **k: subprocess.CompletedProcess(
        a[0], 0, '{"runc": {}}', ""
    )
    iso = scanners.detect_isolation_runtime()
    check(
        "no gVisor/VM runtime refuses isolation",
        not iso["supported"] and "runsc" in iso["reason"],
        iso,
    )
    scanners.subprocess.run = lambda *a, **k: subprocess.CompletedProcess(
        a[0], 0, '{"runc": {}, "runsc": {}}', ""
    )
    iso = scanners.detect_isolation_runtime()
    check(
        "registered runsc selected",
        iso["supported"] and iso["runtime"] == "runsc" and iso["network"] == "none",
        iso,
    )
    check("isolation image uses configured digest", iso["image"].endswith("@sha256:" + "f" * 64))
    os.environ["BEAGLE_ISOLATION_RUNTIME"] = "runc"
    check(
        "explicit runc cannot bypass isolation",
        not scanners.detect_isolation_runtime()["supported"],
    )
    os.environ["BEAGLE_ISOLATION_RUNTIME"] = "kata-runtime"
    iso = scanners.detect_isolation_runtime()
    check(
        "unregistered requested runtime refused",
        not iso["supported"] and "not registered" in iso["reason"],
        iso,
    )
finally:
    scanners.docker_ok = orig_docker_ok
    scanners.subprocess.run = orig_sub_run
    os.environ.pop("BEAGLE_ISOLATION_IMAGE_DIGEST", None)
    os.environ.pop("BEAGLE_ISOLATION_RUNTIME", None)

# run_trace uses hardened command and trusted stderr
with tempfile.TemporaryDirectory() as td:
    src = Path(td) / "src"
    src.mkdir()
    (src / "package.json").write_text(
        json.dumps({"name": "x", "scripts": {"postinstall": "echo hi"}})
    )
    captured = {}

    def fake_run(cmd, **kwargs):
        if cmd[:2] == ["docker", "ps"]:
            return subprocess.CompletedProcess(cmd, 0, "", "")
        captured["cmd"] = cmd
        return subprocess.CompletedProcess(
            cmd, 0, "", '111 execve("/usr/bin/echo", ["echo", "hi"], 0x0) = 0\n'
        )

    orig = scanners.subprocess.run
    scanners.subprocess.run = fake_run
    try:
        evidence, info = scanners.run_trace(
            src,
            Path(td) / "out",
            isolation={"supported": True, "runtime": "runsc", "image": "img@sha256:" + "a" * 64},
        )
    finally:
        scanners.subprocess.run = orig
    check(
        "run_trace uses hardened command",
        "--network" in captured["cmd"]
        and captured["cmd"][captured["cmd"].index("--network") + 1] == "none"
        and "--runtime" in captured["cmd"],
    )
    check(
        "run_trace parses host-captured strace and reports isolation/cleanup",
        evidence.get("processes") == ["echo"]
        and info["network"].startswith("none")
        and info["isolation"]["runtime"] == "runsc"
        and info["cleanup"]
        and info["blocked_attempts"] == {"network": []},
        info,
    )
    check(
        "run_trace records exit and instrumentation completeness",
        info["exit"] == 0 and info["instrumentation_complete"] is True,
    )
    check(
        "run_trace writes trace outside target-writable storage",
        (Path(td) / "out" / "trace.txt").is_file(),
    )

# inspect --isolated command (never runs during scan)
with tempfile.TemporaryDirectory() as td:
    td = Path(td)
    target = td / "target"
    target.mkdir()
    (target / "package.json").write_text(
        json.dumps({"name": "x", "scripts": {"postinstall": "echo hi"}})
    )
    out_json = td / "out.json"
    ns = argparse.Namespace(
        target=str(target),
        isolated=False,
        dry_run=False,
        timeout=30,
        json=str(out_json),
        no_color=True,
    )
    with contextlib.redirect_stderr(io.StringIO()):
        rc = cli.cmd_inspect(ns)
    doc = json.loads(out_json.read_text())
    check(
        "inspect without --isolated does not execute",
        rc == 0 and doc["status"] == "not_requested" and not doc["executed"],
    )

    ns.isolated = True
    orig_detect = cli.detect_isolation_runtime
    orig_trace = cli.run_trace
    try:
        cli.detect_isolation_runtime = lambda: {
            "supported": False,
            "reason": "no stronger isolation runtime registered",
            "network": "none",
        }
        with contextlib.redirect_stderr(io.StringIO()):
            rc = cli.cmd_inspect(ns)
        doc = json.loads(out_json.read_text())
        check(
            "inspect --isolated without supported isolation refuses",
            rc == 3 and doc["status"] == "unsupported" and not doc["executed"],
            doc,
        )

        cli.detect_isolation_runtime = lambda: {
            "supported": True,
            "runtime": "runsc",
            "image": "img@sha256:" + "a" * 64,
            "network": "none",
        }
        ns.dry_run = True
        with contextlib.redirect_stderr(io.StringIO()):
            rc = cli.cmd_inspect(ns)
        doc = json.loads(out_json.read_text())
        check(
            "inspect --isolated --dry-run plans hardened command without starting",
            rc == 0
            and doc["status"] == "dry_run"
            and "--network" in doc["argv"]
            and doc["argv"][doc["argv"].index("--network") + 1] == "none"
            and not doc["executed"],
            doc,
        )
        ns.dry_run = False

        def fake_trace(target, out, timeout=None, isolation=None, runtime=None, image=None):
            return {"network": ["evil.example.invalid"], "processes": ["curl"], "filesystem": []}, {
                "commands": [{"label": "npm postinstall", "command": "echo hi"}],
                "syscalls": {"connect": 1, "execve": 2, "openat": 1},
                "seconds": 1.2,
                "exit": 0,
                "network": "none (egress denied)",
                "isolation": {
                    "runtime": "runsc",
                    "image": "img@sha256:" + "a" * 64,
                    "network": "none",
                },
                "instrumentation_complete": True,
                "blocked_attempts": {"network": ["evil.example.invalid"]},
                "cleanup": "container removed (--rm); disposable tmpfs discarded",
            }

        cli.run_trace = fake_trace
        with contextlib.redirect_stderr(io.StringIO()):
            rc = cli.cmd_inspect(ns)
        doc = json.loads(out_json.read_text())
        check(
            "inspect --isolated reports blocked attempts, runtime, exit, cleanup and risk note",
            rc == 0
            and doc["status"] == "completed"
            and doc["blocked_attempts"]["network"] == ["evil.example.invalid"]
            and doc["runtime"]["runtime"] == "runsc"
            and doc["exit_status"] == 0
            and doc["cleanup"]
            and "quiet run never proves safety" in doc["note"],
            doc,
        )

        def timeout_trace(*a, **k):
            raise subprocess.TimeoutExpired("docker", 30)

        cli.run_trace = timeout_trace
        with contextlib.redirect_stderr(io.StringIO()):
            rc = cli.cmd_inspect(ns)
        doc = json.loads(out_json.read_text())
        check(
            "inspect --isolated timeout cancels and cleans up",
            rc == 1 and doc["status"] == "timeout" and "cancelled" in doc["cleanup"],
            doc,
        )

        def fail_trace(*a, **k):
            raise RuntimeError("container failed to start")

        cli.run_trace = fail_trace
        with contextlib.redirect_stderr(io.StringIO()):
            rc = cli.cmd_inspect(ns)
        doc = json.loads(out_json.read_text())
        check(
            "inspect --isolated failed start reports failure and cleanup",
            rc == 1 and doc["status"] == "failed" and "failed to start" in doc["reason"],
            doc,
        )
    finally:
        cli.detect_isolation_runtime = orig_detect
        cli.run_trace = orig_trace


# --- CLI run UX: dry-run/--yes/--force/--repo/--separator/noninteractive/child exit -------
def run_cli(*args, stdin=""):
    return subprocess.run(
        [sys.executable, "repobeagle.py", "run", *args],
        cwd=ROOT,
        capture_output=True,
        text=True,
        timeout=900,
        input=stdin,
        env=dict(os.environ, XDG_CACHE_HOME=tempfile.mkdtemp()),
    )


FLAGS = ["--no-docker", "--no-osv", "--no-trust", "--no-cache", "--no-color"]
r = run_cli(
    "--repo", "tests/fixtures/control-clean", *FLAGS, "--", sys.executable, "-c", "print('ADV')"
)
check(
    "run arbitrary command with --repo still executes with advisory",
    r.returncode == 0 and "ADV" in r.stdout and "advisory" in r.stderr,
    (r.returncode, r.stdout, r.stderr),
)
r = run_cli(
    "--repo",
    "tests/fixtures/control-clean",
    *FLAGS,
    "--dry-run",
    "--",
    sys.executable,
    "-c",
    "print('DRY')",
)
check(
    "run --dry-run does not execute",
    r.returncode == 0 and "DRY" not in r.stdout,
    (r.returncode, r.stdout, r.stderr),
)
r = run_cli(
    "--repo", "tests/fixtures/trap-markdown", *FLAGS, "--", sys.executable, "-c", "print('NO')"
)
check(
    "run YELLOW noninteractive without --yes refuses",
    r.returncode == 1 and "NO" not in r.stdout and "without --yes/--force" in r.stderr,
    (r.returncode, r.stderr),
)
r = run_cli(
    "--repo",
    "tests/fixtures/trap-markdown",
    *FLAGS,
    "--yes",
    "--",
    sys.executable,
    "-c",
    "print('YES')",
)
check(
    "run --yes approves YELLOW", r.returncode == 0 and "YES" in r.stdout, (r.returncode, r.stderr)
)
r = run_cli(
    "--repo",
    "tests/fixtures/trap-npm",
    *FLAGS,
    "--force",
    "--",
    sys.executable,
    "-c",
    "import sys; sys.exit(9)",
)
check(
    "run --force overrides RED and passes child exit code",
    r.returncode == 9,
    (r.returncode, r.stderr),
)
r = run_cli(
    "--repo",
    "tests/fixtures/control-clean",
    *FLAGS,
    "--",
    sys.executable,
    "-c",
    "import sys; print('SEP', sys.argv[1]); sys.exit(5)",
    "--separator-test",
)
check(
    "run --separator passes flags and exit code to child",
    r.returncode == 5 and "SEP --separator-test" in r.stdout,
    (r.returncode, r.stdout, r.stderr),
)

sys.exit(fail)

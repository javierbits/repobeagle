"""One-shot execution of bounded, already inspected package snapshots in a pinned worker."""

import base64
import hashlib
import json
import re
import secrets
import subprocess
from dataclasses import dataclass
from pathlib import Path

from .runners import argv_digest, make_lease, verify_lease

# Only stdin carries package data. No host paths, inherited credentials or docker socket.
# This program runs inside the pinned worker with isolated Python startup.
WORKER = """
import base64, hashlib, json, pathlib, subprocess, sys, tempfile
raw = sys.stdin.buffer.read(32*1024*1024+1)
if hashlib.sha256(raw).hexdigest() != sys.argv[1]:
    sys.exit(120)
bundle = json.loads(raw)
work = tempfile.TemporaryDirectory()
root = pathlib.Path(work.name) / "site"
root.mkdir(mode=0o700)
for name, data in bundle["files"]:
    path = root / name
    if not path.resolve().is_relative_to(root):
        sys.exit(121)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("xb") as f:
        f.write(base64.b64decode(data, validate=True))
env = {"HOME":"/tmp","PATH":"/usr/local/bin:/usr/bin:/bin","LANG":"C.UTF-8"}
if bundle["ecosystem"] == "npm":
    argv = ["/usr/bin/node", str(root / bundle["entry"])]
else:
    env["PYTHONPATH"] = str(root / "site")
    argv = [sys.executable, "-S", "-B", str(root / bundle["entry"])]
with tempfile.TemporaryFile() as log:
    code = subprocess.call(argv+bundle["args"], cwd=root, env=env, stdin=subprocess.DEVNULL,
                           stdout=log, stderr=subprocess.STDOUT, timeout=30)
    log.seek(0)
    data = log.read(65537)
print(json.dumps({"exit_code":code, "output":data[:65536].decode("utf-8","replace"),
                  "truncated":len(data)>65536}))
"""


@dataclass(frozen=True)
class Snapshot:
    payload: bytes
    image: str
    runtime: str
    subject: str

    @property
    def digest(self):
        return hashlib.sha256(self.payload).hexdigest()


def prepare(eco, sealed, binding, isolation, expected):
    if not isolation.get("supported") or isolation.get("runtime") not in (
        "runsc",
        "kata",
        "kata-runtime",
    ):
        raise ValueError("strong isolation unavailable")
    image = isolation["image"]
    if not re.fullmatch(r"[a-z0-9][a-z0-9./:_-]*@sha256:[a-f0-9]{64}", image):
        raise ValueError("worker image must be pinned")
    if (
        eco not in ("npm", "pypi")
        or not binding.get("allowed")
        or binding.get("advisory")
        or not binding.get("supported")
    ):
        raise ValueError("unsupported binding")
    private = sealed["offline_set" if eco == "npm" else "private_env"]
    dists = private["distributions"]
    if len(dists) != 1 or dists[0]["digest"] != sealed["digest"]:
        raise ValueError("isolated launch requires one sealed distribution")
    root = Path(private["site_dir"]).parent.resolve()
    argv = binding["argv"]
    entry = Path(argv[1]).resolve(strict=True).relative_to(root).as_posix()
    if eco == "npm":
        if len(dists[0]["bins"]) != 1 or not entry.startswith("site/node_modules/"):
            raise ValueError("ambiguous npm entry point")
    elif not entry.startswith("bin/") or len(private["bins"]) != 1:
        raise ValueError("ambiguous Python entry point")
    files: list[list[str]] = []
    digest = hashlib.sha256()
    size = 0
    for p in sorted(root.rglob("*")):
        if p.is_symlink() or (not p.is_dir() and not p.is_file()):
            raise ValueError("nonregular snapshot entry")
        if p.is_dir():
            continue
        name = p.relative_to(root).as_posix()
        if len(files) >= 2000 or p.stat().st_size > 1048576 or len(name) > 1024:
            raise ValueError("snapshot limit")
        data = p.read_bytes()
        size += len(data)
        if (
            size > 20 * 1024 * 1024
            or b"\0" in data
            or p.suffix.lower() in (".node", ".so", ".dll", ".pth", ".pyd")
        ):
            raise ValueError("snapshot exceeds text-only scope")
        digest.update(name.encode("utf-8", "surrogateescape"))
        digest.update(hashlib.sha256(data).digest())
        files.append([name, base64.b64encode(data).decode("ascii")])
    if expected != "sha256:" + digest.hexdigest() or entry not in {f[0] for f in files}:
        raise ValueError("prepared environment changed after inspection")
    payload = json.dumps(dict(files=files, entry=entry, args=argv[2:], ecosystem=eco)).encode()
    if len(payload) > 32 * 1024 * 1024:
        raise ValueError("transfer limit")
    return Snapshot(payload, image, isolation["runtime"], sealed["digest"])


def launch(snapshot, decision, revocation):
    if (
        decision.action != "execute"
        or decision.outcome != "ALLOW"
        or decision.subject_digest != snapshot.subject
    ):
        raise ValueError("execution decision mismatch")
    name = "repobeagle-" + secrets.token_hex(12)
    cmd = [
        "docker",
        "run",
        "--rm",
        "--pull=never",
        "--name",
        name,
        "-i",
        "--network=none",
        "--runtime",
        snapshot.runtime,
        "--read-only",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges",
        "--pids-limit=64",
        "--memory=512m",
        "--cpus=1",
        "--user=65534:65534",
        "--tmpfs=/tmp:rw,noexec,nosuid,nodev,size=64m,mode=1777",
        "--workdir=/tmp",
        "--entrypoint=/usr/local/bin/python3",
        snapshot.image,
        "-I",
        "-S",
        "-c",
        WORKER,
        snapshot.digest,
    ]
    lease = make_lease(
        digest=snapshot.subject,
        action="execute",
        policy_digest=decision.policy_digest,
        argv_digest=argv_digest(cmd),
        environment_digest=snapshot.digest,
        runtime_identity=snapshot.image,
    )
    if revocation(snapshot.subject, "execute"):
        raise ValueError("managed launch held")
    ok, reason = verify_lease(
        lease, digest=snapshot.subject, action="execute", policy_digest=decision.policy_digest
    )
    if (
        not ok
        or lease["argv_digest"] != argv_digest(cmd)
        or lease["environment_digest"] != snapshot.digest
    ):
        raise ValueError(reason or "lease mismatch")
    try:
        proc = subprocess.run(cmd, input=snapshot.payload, capture_output=True, timeout=45)
    except subprocess.TimeoutExpired:
        subprocess.run(["docker", "rm", "-f", name], capture_output=True, timeout=15)
        raise
    if proc.returncode:
        raise ValueError("worker did not return a confirmed result")
    result = json.loads(proc.stdout)
    if not isinstance(result, dict) or not isinstance(result.get("exit_code"), int):
        raise ValueError("invalid worker result")
    return {
        "exit_code": result["exit_code"],
        "output": result.get("output"),
        "truncated": result.get("truncated"),
        "lease_id": lease["lease_id"],
        "image": snapshot.image,
        "environment_digest": snapshot.digest,
    }

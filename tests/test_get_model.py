#!/usr/bin/env python3
"""T15: model acquisition vertical slice (`get`), dry-run, resume, promotion, UX fixtures."""

import hashlib
import io
import json
import os
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))
from safety_fakes import FakeTransport

import repobeagle.cli as cli
import repobeagle.model_sources as ms


def sha(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def safetensors_bytes(tensor_count=1):
    header = {}
    for i in range(tensor_count):
        header[f"t{i}"] = {"dtype": "F32", "shape": [1], "data_offsets": [4 * i, 4 * i + 4]}
    raw = json.dumps(header).encode()
    return len(raw).to_bytes(8, "little") + raw + b"\x00" * (4 * tensor_count)


fail = 0


def check(name, ok, detail=""):
    global fail
    print(("PASS " if ok else "FAIL ") + name + (f" — {detail}" if detail and not ok else ""))
    if not ok:
        fail = 1


class FakeProvider:
    """In-memory provider with deterministic immutable snapshot and byte-range transport."""

    instances = []

    def __init__(self, transport=None):
        self.files = FakeProvider.files
        self.commit = FakeProvider.commit
        self.transport = FakeProvider.transport
        FakeProvider.instances.append(self)

    def resolve(self, ref, budget=None):
        return ms.ResolvedSnapshot(
            ref=ref,
            commit=self.commit,
            files=list(self.files),
            catalog_identity=self.commit,
            provider="hf",
        )

    def file_url(self, snap, f):
        return f"https://cdn.example.test/{snap.commit}/{f.path}"


class RangeFakeTransport(FakeTransport):
    def __init__(self, blobs, commit="c" * 40):
        super().__init__(
            {f"https://cdn.example.test/{commit}/{p}": {"body": b} for p, b in blobs.items()},
            allow={"cdn.example.test"},
        )
        self.payload_requests = []

    def request(self, url, headers=None, timeout=30):
        headers = dict(headers or {})
        if "Range" in headers:
            key = url.split("/", 3)[-1]
            data = self.responses[url]["body"]
            start, _, end = headers["Range"].removeprefix("bytes=").partition("-")
            start = int(start)
            end = int(end) if end else len(data) - 1
            end = min(end, len(data) - 1)
            chunk = data[start : end + 1]
            self.payload_requests.append((url, headers["Range"]))
            return type(
                "R",
                (),
                {
                    "status": 206,
                    "body": chunk,
                    "headers": {"Content-Range": f"bytes {start}-{end}/{len(data)}"},
                },
            )()
        self.payload_requests.append((url, None))
        return super().request(url, headers, timeout)


def run_get(args, provider_files=None, commit="c" * 40, state_home=None):
    td = Path(tempfile.mkdtemp())
    if state_home is None:
        os.environ["BEAGLE_STATE_HOME"] = str(td / "state")
    else:
        os.environ["BEAGLE_STATE_HOME"] = str(state_home)
    os.environ["XDG_CONFIG_HOME"] = str(td / "config")
    files = provider_files or {}
    FakeProvider.files = [
        ms.ModelFile(path=p, size=len(b), digest=sha(b), identity_kind="lfs-sha256", lfs=True)
        for p, b in sorted(files.items())
    ]
    FakeProvider.commit = commit
    FakeProvider.transport = RangeFakeTransport(files, commit=commit)
    orig = cli.HFProvider
    cli.HFProvider = FakeProvider
    out_json = td / "out.json"
    argv = [a if a != "@JSON" else str(out_json) for a in args]
    try:
        parser = cli.build_parser()
        a = parser.parse_args(["get", *argv])
        import contextlib

        buf = io.StringIO()
        with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(io.StringIO()):
            rc = cli.cmd_get(a)
        doc = json.loads(out_json.read_text()) if out_json.exists() else {}
        return rc, buf.getvalue(), doc, td
    finally:
        cli.HFProvider = orig


base_files = {
    "config.json": b'{"model_type":"llama"}',
    "tokenizer.json": b'{"version":"1.0"}',
    "chat_template.jinja": b"{{ messages }}",
    "model.safetensors": safetensors_bytes(2),
}

# Dry run: resolves metadata, never transfers payload, download ALLOW
rc, out, doc, td = run_get(
    ["hf://owner/model", "--revision", "main", "--dry-run", "--json", "@JSON"], base_files
)
check("dry-run exits ALLOW for download", rc == 0, f"rc={rc}")
check(
    "dry-run transfers no payload",
    doc["result"]["state"] == "preflight"
    and all(r[1] is not None for r in FakeProvider.transport.payload_requests)
    and not any(r[1] is None for r in FakeProvider.transport.payload_requests),
    doc.get("result", {}).get("state"),
)
check(
    "dry-run output has storage ID, identity, follow-up",
    "Storage ID:" in out and "Identity:" in out and "Follow-up:" in out and "dry run" in out,
)
check(
    "dry-run model structure shows declared headers",
    "Passed for 1 of 1 declared headers" in out,
    out,
)
check("dry-run payload integrity pending", "Payload integrity: Pending full digest checks" in out)
check(
    "dry-run JSON has exact identity and decision",
    doc["decision"]["outcome"] == "ALLOW" and doc["identity"]["resolved_revision"] == "c" * 40,
)
check(
    "dry-run decisions include quarantine only",
    "QUARANTINE_ONLY" in doc["decision"]["reason_codes"],
)

# Fresh download: verified and stored in quarantine
rc, out, doc, td = run_get(
    ["hf://owner/model", "--revision", "main", "--json", "@JSON"], base_files
)
check("fresh download exits ALLOW", rc == 0, out)
check(
    "fresh download verified",
    doc["state"] == "verified" and doc["decision"]["outcome"] == "ALLOW",
    doc,
)
state_root = Path(os.environ["BEAGLE_STATE_HOME"])
blob_files = list((state_root / "blobs").rglob("*"))
blob_files = [p for p in blob_files if p.is_file()]
check(
    "blobs stored privately",
    len(blob_files) >= 4 and all(oct(p.stat().st_mode & 0o777) == "0o600" for p in blob_files),
)
job_id = doc["storage_id"]

# --from-id offline load + promotion
dest = Path(tempfile.mkdtemp()) / "promoted"
rc, out, doc2, _ = run_get(
    [
        "--from-id",
        job_id,
        "--action",
        "load",
        "--loader",
        "safetensors",
        "--offline",
        "--dest",
        str(dest),
        "--json",
        "@JSON",
    ],
    state_home=state_root,
)
check(
    "from-id offline load ALLOW promotes verified files",
    rc == 0 and (dest / "model.safetensors").is_file(),
    out,
)
check(
    "promoted file bytes match",
    (dest / "model.safetensors").read_bytes() == base_files["model.safetensors"],
)
check(
    "promoted bytes are read-only",
    oct((dest / "model.safetensors").stat().st_mode & 0o777) == "0o400",
)
# Download ALLOW never authorizes promotion
rc, out, _, _ = run_get(
    ["hf://owner/model", "--dest", str(Path(tempfile.mkdtemp()) / "x")], base_files
)
check("download ALLOW cannot promote via --dest", rc == 4)

# Interrupted transfer / changed shard holds and blocks
tampered = dict(base_files)
tampered["model.safetensors"] = b"tampered" + base_files["model.safetensors"][8:]
# manifest expects original digest but transport serves tampered bytes under original URL
FakeProvider_files = base_files
rc, out, doc3, td = run_get(["hf://owner/model", "--json", "@JSON"], base_files, commit="d" * 40)
# now simulate changed shard by serving different bytes than manifest digest
with tempfile.TemporaryDirectory() as td2:
    os.environ["BEAGLE_STATE_HOME"] = str(Path(td2) / "state")
    os.environ["XDG_CONFIG_HOME"] = str(Path(td2) / "config")
    FakeProvider.files = [
        ms.ModelFile(path=p, size=len(b), digest=sha(b), identity_kind="lfs-sha256", lfs=True)
        for p, b in sorted(base_files.items())
    ]
    FakeProvider.commit = "e" * 40
    FakeProvider.transport = RangeFakeTransport(tampered, commit="e" * 40)
    orig = cli.HFProvider
    cli.HFProvider = FakeProvider
    try:
        out_json = Path(td2) / "out.json"
        a = cli.build_parser().parse_args(["get", "hf://owner/model", "--json", str(out_json)])
        import contextlib

        buf = io.StringIO()
        with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(io.StringIO()):
            rc_changed = cli.cmd_get(a)
        changed_doc = json.loads(out_json.read_text())
    finally:
        cli.HFProvider = orig
check(
    "changed shard holds acquisition and blocks",
    rc_changed == 2
    and changed_doc["state"] == "held"
    and changed_doc["decision"]["outcome"] == "BLOCK",
    changed_doc.get("decision"),
)

# Custom code: execute blocked, data-only load allowed (A10)
custom_files = dict(base_files)
custom_files["custom.py"] = b"import os\nos.system('echo hi')\n"
rc, out, doc4, td = run_get(
    ["hf://owner/model", "--action", "load", "--loader", "safetensors", "--json", "@JSON"],
    custom_files,
)
check(
    "data-only load with prohibited custom code passes",
    rc == 0 and doc4["decision"]["outcome"] == "ALLOW",
    doc4.get("decision"),
)
check(
    "execute with custom code is blocked",
    doc4["decisions"]["execute"]["outcome"] == "BLOCK"
    and "PROHIBITED_CAPABILITY" in doc4["decisions"]["execute"]["reason_codes"],
)
check(
    "custom loader line present",
    "Custom Python loader: Present, execution forbidden by policy" in out,
)
# Dry-run load without verified payloads is INSUFFICIENT
rc, out, doc5, td = run_get(
    [
        "hf://owner/model",
        "--action",
        "load",
        "--loader",
        "safetensors",
        "--dry-run",
        "--json",
        "@JSON",
    ],
    custom_files,
)
check(
    "dry-run load is INSUFFICIENT pending full digest checks",
    rc == 3
    and doc5["decision"]["outcome"] == "INSUFFICIENT"
    and "Payload integrity: Pending full digest checks" in out,
    doc5.get("decision"),
)
check(
    "dry-run execute with custom code is BLOCK", doc5["decisions"]["execute"]["outcome"] == "BLOCK"
)
# UX table lines carry outcome and stable machine codes
check(
    "decision table carries outcome and machine codes",
    "Download to quarantine" in out
    and "ALLOW" in out
    and "Load with data-only path" in out
    and "INSUFFICIENT" in out
    and "Execute repository code" in out
    and "BLOCK" in out,
    out,
)

# Ambiguous combinations and unsupported schemes rejected before network
for args, name in (
    (["ftp://owner/model"], "unsupported scheme"),
    ([], "missing target and from-id"),
    (["hf://owner/model", "--from-id", "x"], "target and from-id together"),
    (["hf://owner/model", "--dest", "x", "--dry-run"], "dest with dry-run"),
    (["hf://owner/model", "--action", "load"], "load without loader"),
    (["--from-id", "x", "--revision", "main"], "from-id with revision"),
    (["hf://owner/model", "--offline"], "offline without from-id"),
):
    a = cli.build_parser().parse_args(["get", *args])
    import contextlib

    with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
        rc_bad = cli.cmd_get(a)
    check(f"get rejects {name} before network", rc_bad in (3, 4), str(rc_bad))

sys.exit(fail)

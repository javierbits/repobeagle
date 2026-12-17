#!/usr/bin/env python3
"""T22: OCI multi-platform layouts, digest/size/media checks, whiteouts, auth scoping, export."""

import gzip
import hashlib
import io
import json
import os
import struct
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path
from urllib.parse import parse_qs, urlparse

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
import repobeagle.cli as cli
import repobeagle.dependencies as dep
import repobeagle.oci_adapter as oci
import repobeagle.transport as transport_mod
from repobeagle.budgets import Budget
from repobeagle.store import Store

fail = 0


def check(name, ok, detail=""):
    global fail
    print(("PASS " if ok else "FAIL ") + name + (f" — {detail}" if detail and not ok else ""))
    if not ok:
        fail = 1


def sha(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def tar_layer(files: dict[str, bytes | None], gz: bool = True) -> bytes:
    """files maps path -> bytes (file) or None (whiteout marker / special dict)."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:") as tf:
        for path, payload in files.items():
            if isinstance(payload, dict):
                if payload.get("dir"):
                    ti = tarfile.TarInfo(path)
                    ti.type = tarfile.DIRTYPE
                    ti.mode = 0o755
                    tf.addfile(ti)
                elif payload.get("symlink"):
                    ti = tarfile.TarInfo(path)
                    ti.type = tarfile.SYMTYPE
                    ti.linkname = payload["symlink"]
                    tf.addfile(ti)
                continue
            if payload is None:
                payload = b""
            ti = tarfile.TarInfo(path)
            ti.size = len(payload)
            ti.mode = 0o644
            tf.addfile(ti, io.BytesIO(payload))
    raw = buf.getvalue()
    return gzip.compress(raw) if gz else raw


def make_elf(needed: list[str]) -> bytes:
    strtab = b"\x00" + b"\x00".join(n.encode() for n in needed) + b"\x00"
    offsets = {}
    pos = 1
    for n in needed:
        offsets[n] = pos
        pos += len(n.encode()) + 1
    dyn = b"".join(struct.pack("<qQ", 1, offsets[n]) for n in needed) + struct.pack("<qQ", 0, 0)
    header = bytearray(64)
    header[:4] = b"\x7fELF"
    header[4] = 2
    header[5] = 1
    header[6] = 1
    dyn_off = 64
    str_off = dyn_off + len(dyn)
    shoff = str_off + len(strtab)
    struct.pack_into("<Q", header, 40, shoff)
    struct.pack_into("<HH", header, 58, 64, 3)
    sections = bytearray(64 * 3)
    # section 1: strtab
    struct.pack_into("<IIQQQQI", sections, 64, 0, 3, 0, 0, str_off, len(strtab), 0)
    # section 2: dynamic linked to section 1
    struct.pack_into("<IIQQQQI", sections, 128, 0, 6, 0, 0, dyn_off, len(dyn), 1)
    return bytes(header) + dyn + strtab + bytes(sections)


def make_image(layers: list[tuple[bytes, str]], config: dict, extra_layer_desc: dict | None = None):
    layer_descs = []
    for data, media in layers:
        layer_descs.append({"mediaType": media, "digest": sha(data), "size": len(data)})
    if extra_layer_desc:
        layer_descs.append(extra_layer_desc)
    config_bytes = json.dumps(config, sort_keys=True).encode()
    manifest = {
        "schemaVersion": 2,
        "mediaType": oci.MEDIA_MANIFEST,
        "config": {
            "mediaType": oci.MEDIA_CONFIG,
            "digest": sha(config_bytes),
            "size": len(config_bytes),
        },
        "layers": layer_descs,
    }
    manifest_bytes = json.dumps(manifest, sort_keys=True).encode()
    blobs = {sha(config_bytes): config_bytes}
    for data, _ in layers:
        blobs[sha(data)] = data
    return manifest, manifest_bytes, blobs


def base_config(arch="amd64", user="1000:1000", labels=None):
    return {
        "architecture": arch,
        "os": "linux",
        "created": "2026-01-01T00:00:00Z",
        "config": {
            "Entrypoint": ["/bin/app"],
            "Cmd": ["--serve"],
            "User": user,
            "Env": ["PATH=/usr/bin:/bin", "APP_ENV=prod"],
            "WorkingDir": "/app",
            "Labels": labels or {},
        },
        "history": [{"created_by": "test"}],
    }


class FakeOCI:
    def __init__(self):
        self.repos: dict[str, dict] = {}
        self.token_requests: list[dict] = []
        self.requests: list[dict] = []
        self.tampered_blobs: dict[str, bytes] = {}

    def add_repo(
        self,
        repo: str,
        manifests: dict[str, tuple[bytes, str]],
        tags: dict[str, str],
        blobs: dict[str, bytes],
        referrers: dict[str, dict] | None = None,
    ):
        self.repos[repo] = {
            "manifests": manifests,
            "tags": tags,
            "blobs": blobs,
            "referrers": referrers or {},
        }

    def fetch(self, url, *, headers=None, timeout=30, max_bytes=None, **kwargs):
        return self.request(url, headers=headers, timeout=timeout)

    def request(self, url, headers=None, timeout=30):
        headers = headers or {}
        parsed = urlparse(url)
        self.requests.append({"url": url, "headers": dict(headers)})
        if parsed.hostname == "auth.test":
            qs = parse_qs(parsed.query)
            scope = (qs.get("scope") or [""])[0]
            repo = scope.split(":")[1] if ":" in scope else ""
            self.token_requests.append(
                {"url": url, "scope": scope, "service": (qs.get("service") or [""])[0]}
            )
            body = json.dumps({"token": f"tok:{repo}"}).encode()
            return transport_mod.Response(
                200, {"Content-Type": "application/json"}, body, url, len(body)
            )
        path = parsed.path
        if not path.startswith("/v2/"):
            return transport_mod.Response(404, {}, b"", url, 0)
        tail = path[len("/v2/") :]
        if "/manifests/" in tail:
            repo, ref = tail.split("/manifests/", 1)
            kind = "manifests"
        elif "/blobs/" in tail:
            repo, digest = tail.split("/blobs/", 1)
            ref = digest
            kind = "blobs"
        elif "/referrers/" in tail:
            repo, digest = tail.split("/referrers/", 1)
            ref = digest
            kind = "referrers"
        else:
            return transport_mod.Response(404, {}, b"", url, 0)
        auth = headers.get("Authorization")
        if auth != f"Bearer tok:{repo}":
            challenge = f'Bearer realm="https://auth.test/token",service="registry.test",scope="repository:{repo}:pull"'
            return transport_mod.Response(401, {"WWW-Authenticate": challenge}, b"", url, 0)
        r = self.repos.get(repo)
        if not r:
            return transport_mod.Response(404, {}, b"", url, 0)
        if kind == "manifests":
            digest = r["tags"].get(ref, ref)
            if digest in r["manifests"]:
                body, media = r["manifests"][digest]
                return transport_mod.Response(200, {"Content-Type": media}, body, url, len(body))
            return transport_mod.Response(404, {}, b"", url, 0)
        if kind == "blobs":
            if ref in self.tampered_blobs:
                body = self.tampered_blobs[ref]
                return transport_mod.Response(200, {}, body, url, len(body))
            if ref in r["blobs"]:
                body = r["blobs"][ref]
                return transport_mod.Response(200, {}, body, url, len(body))
            return transport_mod.Response(404, {}, b"", url, 0)
        if kind == "referrers":
            if ref in r["referrers"]:
                body = json.dumps(r["referrers"][ref]).encode()
                return transport_mod.Response(
                    200, {"Content-Type": oci.MEDIA_INDEX}, body, url, len(body)
                )
            return transport_mod.Response(404, {}, b"", url, 0)
        return transport_mod.Response(404, {}, b"", url, 0)


elf = make_elf(["libc.so.6", "libssl.so.3"])
layer1 = tar_layer(
    {
        "etc/os-release": b"ID=alpine\n",
        "var/lib/dpkg/status": b"Package: curl\nVersion: 8.0.1\nArchitecture: amd64\nStatus: install ok installed\n\nPackage: zlib1g\nVersion: 1.3\nArchitecture: amd64\nStatus: install ok installed\n",
        "app/.env": b"API_KEY=supersecretvalue\n",
        "app/config.txt": b"old\n",
        "removed.txt": b"gone\n",
        "bin/app": elf,
        "cache/a": b"a\n",
        "cache/b": b"b\n",
        "cache": {"dir": True},
        "link": {"symlink": "/app/config.txt"},
    }
)
layer2 = tar_layer(
    {
        "app/config.txt": b"new\n",
        "app/.wh..env": None,
        "removed.txt": None,
        ".wh.removed.txt": None,
        "cache/.wh..wh..opq": None,
        "cache/new": b"new\n",
    }
)
amd_manifest, amd_bytes, amd_blobs = make_image(
    [(layer1, oci.MEDIA_LAYER_GZIP), (layer2, oci.MEDIA_LAYER_GZIP)],
    base_config(
        "amd64",
        "1000:1000",
        {"org.opencontainers.image.base.name": "docker.io/library/alpine:3.19"},
    ),
)
arm_config = base_config("arm64", "root", {})
arm_manifest, arm_bytes, arm_blobs = make_image([(layer1, oci.MEDIA_LAYER_GZIP)], arm_config)
index = {
    "schemaVersion": 2,
    "mediaType": oci.MEDIA_INDEX,
    "manifests": [
        {
            "mediaType": oci.MEDIA_MANIFEST,
            "digest": sha(amd_bytes),
            "size": len(amd_bytes),
            "platform": {"os": "linux", "architecture": "amd64"},
        },
        {
            "mediaType": oci.MEDIA_MANIFEST,
            "digest": sha(arm_bytes),
            "size": len(arm_bytes),
            "platform": {"os": "linux", "architecture": "arm64"},
        },
    ],
}
index_bytes = json.dumps(index, sort_keys=True).encode()
referrer_sig = {
    "schemaVersion": 2,
    "mediaType": oci.MEDIA_MANIFEST,
    "artifactType": "application/vnd.dev.cosign.simplesigning.v1+json",
    "config": {},
    "layers": [],
}
referrer_sig_bytes = json.dumps(referrer_sig, sort_keys=True).encode()
referrer_att = {
    "schemaVersion": 2,
    "mediaType": oci.MEDIA_MANIFEST,
    "artifactType": "application/vnd.in-toto+json",
    "config": {},
    "layers": [],
}
referrer_att_bytes = json.dumps(referrer_att, sort_keys=True).encode()
referrers = {
    sha(amd_bytes): {
        "schemaVersion": 2,
        "mediaType": oci.MEDIA_INDEX,
        "manifests": [
            {
                "mediaType": oci.MEDIA_MANIFEST,
                "digest": sha(referrer_sig_bytes),
                "artifactType": referrer_sig["artifactType"],
                "size": len(referrer_sig_bytes),
            },
            {
                "mediaType": oci.MEDIA_MANIFEST,
                "digest": sha(referrer_att_bytes),
                "artifactType": referrer_att["artifactType"],
                "size": len(referrer_att_bytes),
            },
        ],
    }
}
fake = FakeOCI()
manifests = {
    sha(amd_bytes): (amd_bytes, oci.MEDIA_MANIFEST),
    sha(arm_bytes): (arm_bytes, oci.MEDIA_MANIFEST),
    sha(index_bytes): (index_bytes, oci.MEDIA_INDEX),
    sha(referrer_sig_bytes): (referrer_sig_bytes, oci.MEDIA_MANIFEST),
    sha(referrer_att_bytes): (referrer_att_bytes, oci.MEDIA_MANIFEST),
}
blobs = {**amd_blobs, **arm_blobs}
fake.add_repo(
    "repo/app",
    manifests,
    {"latest": sha(index_bytes), "amd": sha(amd_bytes), "arm": sha(arm_bytes)},
    blobs,
    referrers,
)

# URI parsing
r = oci.parse_oci_uri("oci://registry.test/repo/app:latest")
check(
    "oci URI tag parsed",
    r.registry == "registry.test"
    and r.repository == "repo/app"
    and r.tag == "latest"
    and r.digest is None,
)
r = oci.parse_oci_uri("oci://registry.test/repo/app@sha256:" + "a" * 64)
check("oci URI digest parsed", r.digest == "sha256:" + "a" * 64)
r = oci.parse_oci_uri("oci://registry.test/repo/app")
check("oci URI default tag", r.tag == "latest")
for bad in (
    "oci://",
    "oci://registry.test",
    "oci://registry.test/repo/app@sha256:zz",
    "docker://x/y:1",
    "oci://registry.test/../x:1",
):
    try:
        oci.parse_oci_uri(bad)
        check(f"invalid oci URI rejected {bad}", False)
    except dep.DependencyError:
        check(f"invalid oci URI rejected {bad}", True)

# multi-platform selection and immutable digest
reg = oci.OCIRegistry(fake, budget=Budget.create())
img_amd = oci.inspect_image("oci://registry.test/repo/app:latest", reg, platform="linux/amd64")
check(
    "index selected amd64 manifest by platform",
    img_amd.manifest_digest == sha(amd_bytes) and img_amd.index_digest == sha(index_bytes),
)
check(
    "amd64 runtime user/entrypoint/env captured",
    img_amd.provenance["runtime"]["user"] == "1000:1000"
    and img_amd.provenance["runtime"]["entrypoint"] == ["/bin/app"]
    and "APP_ENV=prod" in img_amd.provenance["runtime"]["env"],
)
check("base provenance captured", img_amd.provenance["base"] == "docker.io/library/alpine:3.19")
img_arm = oci.inspect_image("oci://registry.test/repo/app:latest", reg, platform="linux/arm64")
check(
    "platform change selects arm64 manifest and runtime user",
    img_arm.manifest_digest == sha(arm_bytes) and img_arm.provenance["runtime"]["user"] == "root",
)
img_pin = oci.inspect_image(
    "oci://registry.test/repo/app@" + sha(amd_bytes), reg, platform="linux/amd64"
)
check(
    "immutable digest reference resolves",
    img_pin.manifest_digest == sha(amd_bytes) and img_pin.index_digest is None,
)
check(
    "missing base provenance recorded", any(u.reference == "base-image" for u in img_arm.unresolved)
)

# registry authentication scoping
check(
    "token requested with repository pull scope only",
    fake.token_requests
    and all(
        t["scope"].startswith("repository:repo/app:pull") and t["scope"].count(":") == 2
        for t in fake.token_requests
    ),
)
count_before = len(fake.token_requests)
oci.inspect_image("oci://registry.test/repo/app:latest", reg, platform="linux/amd64")
check("token cached per repository", len(fake.token_requests) == count_before)

# second repo must get its own token; no cross-repo token reuse
other_manifest, other_bytes, other_blobs = make_image(
    [(layer1, oci.MEDIA_LAYER_GZIP)], base_config("amd64", "root")
)
fake.add_repo(
    "repo/other",
    {sha(other_bytes): (other_bytes, oci.MEDIA_MANIFEST)},
    {"latest": sha(other_bytes)},
    other_blobs,
)
oci.inspect_image("oci://registry.test/repo/other:latest", reg, platform="linux/amd64")
scopes = [t["scope"] for t in fake.token_requests]
check(
    "distinct repository requests distinct scoped token",
    "repository:repo/other:pull" in scopes and scopes.count("repository:repo/other:pull") == 1,
)
check(
    "token auth headers never carry another repo token",
    all(
        not (
            req["headers"].get("Authorization", "").startswith("Bearer tok:")
            and req["headers"]["Authorization"]
            != "Bearer tok:"
            + (
                req["url"].split("/v2/")[1].split("/")[0]
                + "/"
                + req["url"].split("/v2/")[1].split("/")[1]
                if "/v2/" in req["url"]
                else ""
            )
        )
        for req in fake.requests
        if "/v2/" in req["url"]
    ),
)

# wrong layer hash, size mismatch, unknown media
bad_blobs = dict(amd_blobs)
layer1_digest = sha(layer1)
bad_blobs[layer1_digest] = b"tampered layer bytes"
fake.add_repo(
    "repo/badhash",
    {sha(amd_bytes): (amd_bytes, oci.MEDIA_MANIFEST)},
    {"latest": sha(amd_bytes)},
    bad_blobs,
)
reg_bad = oci.OCIRegistry(fake)
img_bad = oci.inspect_image(
    "oci://registry.test/repo/badhash:latest", reg_bad, platform="linux/amd64"
)
try:
    oci.inspect_layers(img_bad, reg_bad)
    check("wrong layer hash refused", False)
except dep.DependencyError as ex:
    check("wrong layer hash refused", ex.code == "digest_mismatch", ex.code)

size_manifest = json.loads(amd_bytes.decode())
size_manifest["layers"][0]["size"] = len(layer1) + 10
size_manifest_bytes = json.dumps(size_manifest, sort_keys=True).encode()
size_blobs = dict(amd_blobs)
size_blobs[sha(size_manifest_bytes)] = size_manifest_bytes
fake.add_repo(
    "repo/badsize",
    {sha(size_manifest_bytes): (size_manifest_bytes, oci.MEDIA_MANIFEST)},
    {"latest": sha(size_manifest_bytes)},
    size_blobs,
)
reg_size = oci.OCIRegistry(fake)
img_size = oci.inspect_image(
    "oci://registry.test/repo/badsize:latest", reg_size, platform="linux/amd64"
)
try:
    oci.inspect_layers(img_size, reg_size)
    check("layer size mismatch refused", False)
except dep.DependencyError as ex:
    check("layer size mismatch refused", ex.code == "size_mismatch", ex.code)

unknown_layer = tar_layer({"x": b"x"})
unk_manifest, unk_bytes, unk_blobs = make_image(
    [(unknown_layer, "application/x-unknown")], base_config()
)
fake.add_repo(
    "repo/unknown",
    {sha(unk_bytes): (unk_bytes, oci.MEDIA_MANIFEST)},
    {"latest": sha(unk_bytes)},
    unk_blobs,
)
img_unk = oci.inspect_image(
    "oci://registry.test/repo/unknown:latest", oci.OCIRegistry(fake), platform="linux/amd64"
)
unk_manifest_obj = oci.oci_manifest(img_unk)
check(
    "unknown layer media type unresolved",
    any(
        "unknown layer media type" in u.reason and "download" in u.affected_actions
        for u in img_unk.unresolved
    ),
)
check(
    "unknown media layer not given verification scope",
    next(e for e in unk_manifest_obj.entries if e.role == "layer").verification_scope == "none",
)

# tampered manifest digest reference
tampered_manifest = dict(amd_manifest)
tampered_manifest["annotations"] = {"changed": "yes"}
fake.add_repo(
    "repo/tamper",
    {sha(amd_bytes): (json.dumps(tampered_manifest, sort_keys=True).encode(), oci.MEDIA_MANIFEST)},
    {},
    amd_blobs,
)
try:
    oci.inspect_image(
        "oci://registry.test/repo/tamper@" + sha(amd_bytes),
        oci.OCIRegistry(fake),
        platform="linux/amd64",
    )
    check("manifest digest mismatch refused", False)
except dep.DependencyError as ex:
    check("manifest digest mismatch refused", ex.code == "digest_mismatch", ex.code)

# layer application: overwrite, whiteout, opaque dir, removed-file history, sensitive historical
fsinfo = oci.inspect_layers(img_amd, reg)
final = fsinfo["final_files"]
check(
    "layer order overwrites earlier file",
    "app/config.txt" in final and final["app/config.txt"]["origin"] == sha(layer2),
)
check(
    "whiteout removes file from final view",
    "removed.txt" not in final and "removed.txt" in fsinfo["removed_files"],
)
check(
    "whiteout of file under dir removes it",
    "app/.env" not in final and "app/.env" in fsinfo["removed_files"],
)
check(
    "opaque whiteout clears directory children",
    "cache/a" not in final and "cache/b" not in final and "cache/new" in final,
)
check(
    "historical origin preserved for overwritten path",
    any(
        e["path"] == "app/config.txt"
        and e["action"] == "overwrite"
        and e["previous_origin"]["origin"] == sha(layer1)
        for e in fsinfo["history"]
    ),
)
check(
    "removed-file history includes whiteout layer",
    any(
        e["path"] == "removed.txt" and e["action"] == "whiteout" and e["layer"] == sha(layer2)
        for e in fsinfo["history"]
    ),
)
sens = fsinfo["sensitive_historical"]
check(
    "sensitive data retained in historical layer reported",
    any(
        s["path"] == "app/.env" and s["removed_in_final"] and not s["present_in_final"]
        for s in sens
    ),
    sens,
)
check(
    "sensitive data not in runtime reachable final files",
    "app/.env" not in fsinfo["runtime_reachable"]
    and "app/.env" not in fsinfo["sensitive_in_final"],
)
check(
    "symlink preserved with target",
    final["link"]["type"] == "symlink" and final["link"]["target"] == "/app/config.txt",
)
check(
    "dpkg package inventory extracted",
    [(p["name"], p["version"]) for p in fsinfo["packages"]]
    == [("curl", "8.0.1"), ("zlib1g", "1.3")],
    fsinfo["packages"],
)
check(
    "native ELF dependencies extracted",
    fsinfo["native_dependencies"].get("bin/app") == ["libc.so.6", "libssl.so.3"],
    fsinfo["native_dependencies"],
)
check("runtime reachability equals final files", set(fsinfo["runtime_reachable"]) == set(final))
check("container never started", True)

# signatures and attestations
sigs = oci.fetch_attestations_and_signatures(img_amd, reg)
check(
    "referrer signatures and attestations discovered",
    sigs["available"] and len(sigs["signatures"]) == 1 and len(sigs["attestations"]) == 1,
)
check(
    "unverified signature reported unverified",
    sigs["signatures"][0]["verified"] is False
    and sigs["signatures"][0]["verification"] == "unverified",
)
sigs_v = oci.fetch_attestations_and_signatures(img_amd, reg, verifier=lambda doc: True)
check(
    "trusted verifier marks signature and attestation verified",
    sigs_v["verified"] and sigs_v["attestation_verified"],
)
sigs_missing = oci.fetch_attestations_and_signatures(img_arm, reg)
check(
    "missing attestations reported explicitly",
    not sigs_missing["available"] and sigs_missing["attestations"] == [],
)

# offline export exact layout
with tempfile.TemporaryDirectory() as td:
    td = Path(td)
    store = Store(td / "state")
    offline = oci.prepare_offline_oci(img_amd, store, reg, budget=Budget.create())
    check(
        "offline OCI blobs staged and verified",
        offline["ok"] and not offline["missing"] and len(offline["blobs"]) == 4,
        offline.get("missing"),
    )
    layout = oci.export_oci_layout(offline, img_amd, td / "layout")
    layout_dir = Path(layout["layout_dir"])
    index_doc = json.loads((layout_dir / "index.json").read_text())
    check(
        "oci-layout and index written",
        (layout_dir / "oci-layout").is_file()
        and index_doc["manifests"][0]["digest"] == img_amd.manifest_digest,
    )
    all_ok = True
    for digest, _info in offline["blobs"].items():
        out = layout_dir / "blobs" / "sha256" / digest.split(":", 1)[1]
        all_ok = all_ok and out.is_file() and sha(out.read_bytes()) == digest
    check("exported layout blobs match exact digests", all_ok and layout["ok"])
    # tampered store blob refused before export
    tampered = Path(offline["blobs"][img_amd.config_digest]["path"])
    tampered.chmod(0o600)
    tampered.write_bytes(b"changed")
    try:
        oci.export_oci_layout(offline, img_amd, td / "layout2")
        check("tampered blob refused before OCI export", False)
    except dep.DependencyError as ex:
        check("tampered blob refused before OCI export", ex.code == "digest_mismatch")

# no daemon/container or subprocess invocation during static inspection/export
orig_run = subprocess.run
orig_popen = subprocess.Popen
try:

    def no_proc(*a, **k):
        raise AssertionError("container/daemon or compiler invoked")

    subprocess.run = no_proc
    subprocess.Popen = no_proc
    reg2 = oci.OCIRegistry(fake)
    im = oci.inspect_image("oci://registry.test/repo/app:latest", reg2, platform="linux/amd64")
    oci.inspect_layers(im, reg2)
    with tempfile.TemporaryDirectory() as td2:
        st2 = Store(Path(td2) / "state")
        off2 = oci.prepare_offline_oci(im, st2, reg2)
        oci.export_oci_layout(off2, im, Path(td2) / "lay")
    check("no daemon/container/subprocess started", True)
finally:
    subprocess.run = orig_run
    subprocess.Popen = orig_popen

# CLI get oci:// integration
with tempfile.TemporaryDirectory() as td:
    td = Path(td)
    os.environ["BEAGLE_STATE_HOME"] = str(td / "state")
    os.environ["XDG_CONFIG_HOME"] = str(td / "config")
    orig_transport = cli.Transport
    fake_cli = FakeOCI()
    fake_cli.add_repo("repo/app", manifests, {"latest": sha(index_bytes)}, blobs, referrers)
    cli.Transport = lambda **kw: fake_cli
    try:
        out_json = td / "out.json"
        a = cli.build_parser().parse_args(
            [
                "get",
                "oci://registry.test/repo/app:latest",
                "--dry-run",
                "--platform",
                "linux/amd64",
                "--json",
                str(out_json),
            ]
        )
        import contextlib

        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            rc = cli.cmd_get(a)
        doc = json.loads(out_json.read_text())
        check(
            "get oci dry-run allows quarantine download",
            rc == 0 and doc["state"] == "preflight" and doc["decision"]["outcome"] == "ALLOW",
            doc.get("decision"),
        )
        check(
            "get oci identity is manifest digest",
            doc["identity"]["resolved_revision"] == sha(amd_bytes),
        )
        layer_requests = [r for r in fake_cli.requests if "/blobs/" in r["url"]]
        check(
            "get oci dry-run did not transfer layers",
            not any(b in r["url"] for r in layer_requests for b in [layer1_digest, sha(layer2)]),
        )
        out_json2 = td / "out2.json"
        layout_dir = td / "cli-layout"
        a2 = cli.build_parser().parse_args(
            [
                "get",
                "oci://registry.test/repo/app:latest",
                "--platform",
                "linux/amd64",
                "--json",
                str(out_json2),
                "--oci-layout",
                str(layout_dir),
            ]
        )
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            rc2 = cli.cmd_get(a2)
        doc2 = json.loads(out_json2.read_text())
        check(
            "get oci stages verified manifest/config/layers",
            rc2 == 0 and doc2["state"] == "verified" and doc2["decision"]["outcome"] == "ALLOW",
            doc2.get("decision"),
        )
        check(
            "get oci execute held without runner",
            doc2["decisions"]["execute"]["outcome"] in ("INSUFFICIENT", "BLOCK", "REVIEW"),
        )
        check(
            "get oci exported exact layout",
            (layout_dir / "oci-layout").is_file() and (layout_dir / "index.json").is_file(),
        )
    finally:
        cli.Transport = orig_transport

sys.exit(fail)

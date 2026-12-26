#!/usr/bin/env python3
"""T11: model URI resolution, immutable manifests, shard reconciliation, GGUF/safetensors checks."""

import json
import struct
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
import repobeagle.model_sources as ms
from repobeagle.contracts import Manifest

fail = 0


def check(name, ok, detail=""):
    global fail
    print(("PASS " if ok else "FAIL ") + name + (f" — {detail}" if detail and not ok else ""))
    if not ok:
        fail = 1


# URI parsing
r = ms.parse_model_uri("hf://owner/model", revision="main")
check("hf URI parsed", r.scheme == "hf" and r.repo_id == "owner/model" and r.repo_type == "model")
r = ms.parse_model_uri("hf://datasets/owner/data")
check("dataset URI parsed", r.repo_type == "dataset")
r = ms.parse_model_uri("modelscope://owner/model")
check("modelscope URI parsed", r.scheme == "modelscope" and "modelscope" in r.endpoint)
r = ms.parse_model_uri("openface://owner/model")
check("openface URI parsed", r.scheme == "hf" and "openface://" in r.uri)
for bad in (
    "hf://onlyone",
    "hf://owner/name/extra",
    "ftp://owner/name",
    "hf://../x",
    "hf://owner/model?x=1",
):
    try:
        ms.parse_model_uri(bad)
        check(f"invalid URI rejected {bad}", False)
    except ms.ModelSourceError:
        check(f"invalid URI rejected {bad}", True)


# Fake provider: immutable commit, LFS vs git identities, roles, shards
class FakeProvider(ms.ModelProvider):
    name = "fake"

    def __init__(self, snap):
        self.snap = snap

    def resolve(self, ref, budget=None):
        return self.snap

    def file_url(self, snap, f):
        return f"https://cdn.example.test/{snap.commit}/{f.path}"


files = []
for i in range(12):
    files.append(
        ms.ModelFile(
            path=f"model-{i:05d}-of-00012.safetensors",
            size=100,
            digest="sha256:" + ("a" * 63) + str(i % 10),
            identity_kind="lfs-sha256",
            lfs=True,
        )
    )
files += [
    ms.ModelFile("config.json", 20, "git-sha1:" + "b" * 40, "git-object"),
    ms.ModelFile("tokenizer.json", 30, "git-sha1:" + "c" * 40, "git-object"),
    ms.ModelFile("model.safetensors.index.json", 50, "git-sha1:" + "d" * 40, "git-object"),
    ms.ModelFile("chat_template.jinja", 10, "git-sha1:" + "e" * 40, "git-object"),
    ms.ModelFile("custom.py", 40, "git-sha1:" + "f" * 40, "git-object"),
]
ref = ms.parse_model_uri("hf://owner/model", revision="main")
snap = ms.ResolvedSnapshot(ref=ref, commit="1" * 40, files=files, catalog_identity="1" * 40)
prov = FakeProvider(snap)
man = ms.build_model_manifest(snap, provider=prov)
check("manifest has all 17 selected files", len(man.entries) == 17)
roles = {e.path: e.role for e in man.entries}
check(
    "roles preserved (config/tokenizer/template/shard-map/code/weights)",
    roles["config.json"] == "config"
    and roles["tokenizer.json"] == "tokenizer"
    and roles["chat_template.jinja"] == "template"
    and roles["model.safetensors.index.json"] == "shard-map"
    and roles["custom.py"] == "code"
    and roles["model-00000-of-00012.safetensors"] == "weights",
)
check(
    "LFS SHA-256 and git object identities stay distinct",
    any(e.digest.startswith("sha256:") for e in man.entries)
    and any(e.digest.startswith("git-sha1:") for e in man.entries),
)
check(
    "more than eight shards supported",
    sum(1 for e in man.entries if e.path.endswith(".safetensors")) == 12,
)
check(
    "manifest validates against contract",
    Manifest.from_dict(man.to_dict()).to_dict() == man.to_dict(),
)
check("manifest records resolved immutable revision", man.resolved_revision == "1" * 40)
sel = ms.build_model_manifest(snap, provider=prov, selected_paths=["config.json", "tokenizer.json"])
check(
    "selected subset preserved exactly",
    sorted(e.path for e in sel.entries) == ["config.json", "tokenizer.json"],
)
exc = ms.build_model_manifest(snap, provider=prov, exclude=["*.safetensors"])
check("exclude filter applied", not any(e.path.endswith(".safetensors") for e in exc.entries))

# duplicate provider paths become unresolved, missing tokenizer is a gap
dup_snap = ms.ResolvedSnapshot(
    ref=ref,
    commit="2" * 40,
    files=[
        ms.ModelFile("config.json", 2, "git-sha1:" + "a" * 40, "git-object"),
        ms.ModelFile("config.json", 2, "git-sha1:" + "a" * 40, "git-object"),
        ms.ModelFile("w.safetensors", 2, "sha256:" + "b" * 64, "lfs-sha256"),
    ],
    catalog_identity="2" * 40,
)
dman = ms.build_model_manifest(dup_snap, provider=FakeProvider(dup_snap))
check(
    "duplicate paths recorded unresolved",
    any(u.reference == "config.json" and "duplicate" in u.reason for u in dman.unresolved),
)
check(
    "missing tokenizer recorded unresolved",
    any(u.reference == "tokenizer" for u in dman.unresolved),
)

# shard map reconciliation
idx = {"weight_map": {"a": "s1.safetensors", "b": "s1.safetensors", "c": "s2.safetensors"}}
rec = ms.reconcile_shard_map(man, idx, ["s1.safetensors"])
check("missing shard detected", rec["missing_shards"] == ["s2.safetensors"] and not rec["ok"])
rec2 = ms.reconcile_shard_map(man, idx, ["s1.safetensors", "s2.safetensors", "extra.safetensors"])
check("unexpected shard detected", rec2["unexpected_shards"] == ["extra.safetensors"])
check(
    "duplicate shard binding detected",
    rec2["duplicate_bindings"] == [{"shard": "s1.safetensors", "tensors": 2}],
)

# Catalog resolution failure leaves unresolved in enforcing mode
hf = ms.HFProvider(
    transport=ms.Transport(
        ms.FetchPolicy(deny_private=False),
        opener=lambda *a, **k: (_ for _ in ()).throw(OSError("offline")),
    )
)
try:
    hf.resolve(ref)
    check("missing catalog identity is unresolved", False)
except ms.ModelSourceError as ex:
    check(
        "missing catalog identity is unresolved",
        ex.code == "CATALOG_IDENTITY_UNRESOLVED" and ex.unresolved,
    )


# HF provider parsing with fake transport (model/dataset/space + LFS vs git)
class Resp:
    def __init__(self, body, status=200):
        self.body = body
        self.status = status
        self.headers = {}

    def read(self, n=-1):
        if n < 0:
            out, self.body = self.body, b""
            return out
        out, self.body = self.body[:n], self.body[n:]
        return out

    def close(self):
        pass


api_calls = []


def fake_opener(req, timeout=None):
    url = req.full_url
    api_calls.append(url)
    if "/revision/" in url:
        return Resp(json.dumps({"sha": "3" * 40}).encode())
    if "/tree/" in url:
        return Resp(
            json.dumps(
                [
                    {"type": "file", "path": "config.json", "size": 10, "oid": "4" * 40},
                    {
                        "type": "file",
                        "path": "model.safetensors",
                        "size": 999,
                        "lfs": {"oid": "5" * 64, "size": 999},
                    },
                ]
            ).encode()
        )
    return Resp(b"{}", 404)


hf2 = ms.HFProvider(transport=ms.Transport(ms.FetchPolicy(deny_private=False), opener=fake_opener))
snap2 = hf2.resolve(ref)
check(
    "HF resolve pins commit and distinguishes identities",
    snap2.commit == "3" * 40
    and {f.path: f.identity_kind for f in snap2.files}["model.safetensors"] == "lfs-sha256"
    and {f.path: f.identity_kind for f in snap2.files}["config.json"] == "git-object",
)
check(
    "HF file URL resolves pinned commit",
    "resolve/" + "3" * 40 in hf2.file_url(snap2, snap2.files[0]),
)


# --- GGUF structural checks ---
def gguf_bytes(version=3, kv=(), tensors=(), alignment=1):
    out = bytearray(b"GGUF")
    out += struct.pack("<I", version)
    out += struct.pack("<Q", len(tensors))
    kv_list = list(kv)
    if alignment is not None:
        kv_list.append(("general.alignment", 4, alignment))
    out += struct.pack("<Q", len(kv_list))
    for key, vtype, val in kv_list:
        kb = key.encode()
        out += struct.pack("<Q", len(kb)) + kb
        out += struct.pack("<I", vtype)
        if vtype == 4:
            out += struct.pack("<I", val)
        elif vtype == 8:
            vb = val.encode()
            out += struct.pack("<Q", len(vb)) + vb
    for name, dims, dtype, off in tensors:
        nb = name.encode()
        out += struct.pack("<Q", len(nb)) + nb
        out += struct.pack("<I", len(dims))
        for d in dims:
            out += struct.pack("<Q", d)
        out += struct.pack("<I", dtype) + struct.pack("<Q", off)
    data_start = len(out)
    if isinstance(alignment, int) and alignment > 1 and alignment & (alignment - 1) == 0:
        aligned = (data_start + alignment - 1) // alignment * alignment
        out += b"\x00" * (aligned - data_start)
        data_start = aligned
    return bytes(out), data_start


hdr, data_start = gguf_bytes(tensors=[("t", [4], 0, 0)])
res = ms.inspect_gguf_structure(hdr + b"x" * 16, data_start + 16)
check("valid GGUF structure passes", res["ok"] and res["tensor_count"] == 1, res)
res = ms.inspect_gguf_structure(hdr + b"x" * 4, data_start + 1)
check(
    "GGUF tensor out of bounds fails",
    not res["ok"] and any(g["code"] == "gguf_tensor_out_of_bounds" for g in res["gaps"]),
)
res = ms.inspect_gguf_structure(hdr[:12], data_start + 4)
check(
    "GGUF incomplete header is partial",
    not res["ok"] and any(g["code"] == "gguf_header_incomplete" for g in res["gaps"]),
)
bad_ver, _ = gguf_bytes(version=99)
check("unsupported GGUF version fails", not ms.inspect_gguf_structure(bad_ver, len(bad_ver))["ok"])
bad_align, _ = gguf_bytes(tensors=[("t", [1], 0, 0)], alignment=3)
check(
    "non-power-of-two alignment fails",
    not ms.inspect_gguf_structure(bad_align, len(bad_align))["ok"],
)
overlap, ds = gguf_bytes(tensors=[("a", [8], 0, 0), ("b", [8], 0, 4)])
check(
    "overlapping GGUF tensors fail",
    not ms.inspect_gguf_structure(overlap + b"x" * 36, ds + 36)["ok"],
)
q4, qds = gguf_bytes(tensors=[("q", [32], 2, 0)])
check(
    "quantized Q4_0 block size is computed in blocks",
    ms.inspect_gguf_structure(q4 + b"x" * 18, qds + 18)["ok"],
)
q4k, qkds = gguf_bytes(tensors=[("q", [256], 12, 0)])
check(
    "quantized Q4_K block size is computed in blocks",
    ms.inspect_gguf_structure(q4k + b"x" * 144, qkds + 144)["ok"],
)
bad_block, bds = gguf_bytes(tensors=[("q", [4], 2, 0)])
res = ms.inspect_gguf_structure(bad_block, bds)
check(
    "quantized dims not a multiple of the block are a gap",
    not res["ok"] and any(g["code"] == "gguf_tensor_size_mismatch" for g in res["gaps"]),
)
unknown_t, uds = gguf_bytes(tensors=[("t", [4], 99, 0)])
res = ms.inspect_gguf_structure(unknown_t, uds)
check(
    "unknown ggml tensor type is incomplete",
    not res["ok"] and any(g["code"] == "gguf_unsupported_tensor_type" for g in res["gaps"]),
)
trail, tds = gguf_bytes(tensors=[("t", [4], 0, 0)])
res = ms.inspect_gguf_structure(trail + b"x" * 32, tds + 32)
check(
    "trailing bytes after the last aligned tensor are a gap",
    not res["ok"] and any(g["code"] == "gguf_trailing_bytes" for g in res["gaps"]),
)


def gguf_double_count():
    out = bytearray(b"GGUF")
    out += struct.pack("<I", 3)
    out += struct.pack("<Q", 1)  # tensor count (once, per spec)
    out += struct.pack("<Q", 1)  # one KV
    kb = b"general.alignment"
    out += struct.pack("<Q", len(kb)) + kb + struct.pack("<I", 4) + struct.pack("<I", 1)
    out += struct.pack("<Q", 1)  # duplicated count written by the old fixture
    nb = b"t"
    out += struct.pack("<Q", len(nb)) + nb
    out += struct.pack("<I", 1) + struct.pack("<Q", 4)
    out += struct.pack("<I", 0) + struct.pack("<Q", 0)
    return bytes(out)


dup = gguf_double_count()
check(
    "a duplicated tensor count after the metadata section does not parse as valid",
    not ms.inspect_gguf_structure(dup, len(dup))["ok"],
)


# --- safetensors structural checks ---
def st_bytes(header_obj, payload=b"\x00" * 8, raw_header=None):
    raw = raw_header if raw_header is not None else json.dumps(header_obj).encode()
    return struct.pack("<Q", len(raw)) + raw + payload, 8 + len(raw) + len(payload)


good = {
    "__metadata__": {"format": "pt"},
    "a": {"dtype": "F32", "shape": [2], "data_offsets": [0, 8]},
}
buf, size = st_bytes(good)
res = ms.inspect_safetensors_structure(buf, size)
check("valid safetensors passes", res["ok"], res)
dup = b'{"a":{"dtype":"F32","shape":[2],"data_offsets":[0,8]},"a":{"dtype":"F32","shape":[2],"data_offsets":[0,8]}}'
buf, size = st_bytes(None, raw_header=dup)
check("duplicate safetensors key fails", not ms.inspect_safetensors_structure(buf, size)["ok"])
bad_dtype = {"a": {"dtype": "NOPE", "shape": [2], "data_offsets": [0, 8]}}
buf, size = st_bytes(bad_dtype)
check("unsupported safetensors dtype fails", not ms.inspect_safetensors_structure(buf, size)["ok"])
bad_shape = {"a": {"dtype": "F32", "shape": [-1], "data_offsets": [0, 8]}}
buf, size = st_bytes(bad_shape)
check("invalid safetensors shape fails", not ms.inspect_safetensors_structure(buf, size)["ok"])
bad_span = {"a": {"dtype": "F32", "shape": [3], "data_offsets": [0, 8]}}
buf, size = st_bytes(bad_span)
check("safetensors span mismatch fails", not ms.inspect_safetensors_structure(buf, size)["ok"])
oob = {"a": {"dtype": "F32", "shape": [2], "data_offsets": [0, 8]}}
buf, size = st_bytes(oob, payload=b"\x00" * 4)
check("safetensors out of bounds fails", not ms.inspect_safetensors_structure(buf, size)["ok"])
gap = {
    "a": {"dtype": "F32", "shape": [1], "data_offsets": [0, 4]},
    "b": {"dtype": "F32", "shape": [1], "data_offsets": [8, 12]},
}
buf, size = st_bytes(gap, payload=b"\x00" * 12)
check("safetensors ordering gap fails", not ms.inspect_safetensors_structure(buf, size)["ok"])
bad_meta = {"__metadata__": {"x": 1}, "a": {"dtype": "F32", "shape": [2], "data_offsets": [0, 8]}}
buf, size = st_bytes(bad_meta)
check("invalid safetensors metadata fails", not ms.inspect_safetensors_structure(buf, size)["ok"])

# --- load assessment: custom code, data-only enforcement, metadata-only ---
with tempfile.TemporaryDirectory() as td:
    td = Path(td)
    buf, size = st_bytes(good)
    wpath = td / "w.safetensors"
    wpath.write_bytes(buf)
    manifest = ms.build_model_manifest(snap, provider=prov, selected_paths=["custom.py"])
    # custom code + custom_code_prohibited: data-only path with recognized loader is enforceable
    m2 = Manifest(
        origin="https://example.test",
        target_id="o/m",
        resolved_revision="a" * 40,
        resolver="fake",
        resolver_version="1",
        entries=[
            ms.ManifestEntry(
                path="w.safetensors",
                type="file",
                role="weights",
                size=size,
                digest=None,
                source="fake",
                verification_scope="none",
                origin="https://example.test",
            ),
            ms.ManifestEntry(
                path="custom.py",
                type="file",
                role="code",
                size=10,
                digest=None,
                source="fake",
                verification_scope="none",
                origin="https://example.test",
            ),
        ],
    )
    assess = ms.assess_model_load(
        m2, loader="safetensors", staged_paths={"w.safetensors": wpath}, custom_code_prohibited=True
    )
    check(
        "data-only loader with prohibited custom code can pass load assessment",
        assess["ok"]
        and assess["data_only_enforceable"]
        and assess["custom_code_requires_execute_approval"],
        assess,
    )
    assess_exec = ms.assess_model_load(
        m2,
        loader="safetensors",
        staged_paths={"w.safetensors": wpath},
        custom_code_prohibited=False,
    )
    check(
        "custom code allowed but not approved holds load",
        not assess_exec["ok"]
        and any(g["code"] == "custom_code_present" for g in assess_exec["gaps"]),
    )
    assess_meta = ms.assess_model_load(m2, loader="safetensors", metadata_only=True)
    check(
        "metadata-only load assessment never implies structural inspection",
        not assess_meta["ok"] and any(g["code"] == "metadata_only" for g in assess_meta["gaps"]),
    )
    assess_named = ms.assess_model_load(m2, loader=None)
    check(
        "unnamed loader holds load",
        not assess_named["ok"]
        and any(g["code"] == "loader_not_named" for g in assess_named["gaps"]),
    )
    assess_missing = ms.assess_model_load(
        m2, loader="safetensors", staged_paths={"w.safetensors": td / "missing.safetensors"}
    )
    check("missing staged asset holds load", not assess_missing["ok"])

    onnx_path = td / "model.onnx"
    onnx_path.write_bytes(b"not really onnx")
    m3 = Manifest(
        origin="https://example.test",
        target_id="o/m",
        resolved_revision="a" * 40,
        resolver="fake",
        resolver_version="1",
        entries=[
            ms.ManifestEntry(
                path="model.onnx",
                type="file",
                role="weights",
                size=14,
                digest=None,
                source="fake",
                verification_scope="none",
                origin="https://example.test",
            ),
        ],
    )
    assess_onnx = ms.assess_model_load(
        m3, loader="onnx", staged_paths={"model.onnx": onnx_path}, custom_code_prohibited=True
    )
    check(
        "assess_model_load does not raise on ONNX and reports structure_not_inspected",
        not assess_onnx["ok"]
        and any(g["code"] == "structure_not_inspected" for g in assess_onnx["gaps"]),
        assess_onnx,
    )

sys.exit(fail)

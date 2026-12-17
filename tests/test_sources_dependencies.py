#!/usr/bin/env python3
"""T18: Git/release sources, verified dependency resolution and provenance."""

import hashlib
import json
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
import repobeagle.dependencies as dep
import repobeagle.release as rel
import repobeagle.sources as src
from repobeagle.store import Store

fail = 0


def check(name, ok, detail=""):
    global fail
    print(("PASS " if ok else "FAIL ") + name + (f" — {detail}" if detail and not ok else ""))
    if not ok:
        fail = 1


def sha(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


# --- Git sources ---
calls = []


def fake_git(origin, ref):
    calls.append((origin, ref))
    return "a" * 40


res = src.resolve_git_source("https://example.test/o/r.git", "main", resolver=fake_git)
check(
    "git ref resolves to immutable commit", res.commit == "a" * 40 and res.requested_ref == "main"
)
state = {"commit": "a" * 40}


def moving_git(origin, ref):
    return state["commit"]


pinned = src.resolve_git_source("https://example.test/o/r.git", "main", resolver=moving_git)
state["commit"] = "b" * 40
move = src.detect_ref_move(pinned, moving_git)
check(
    "moved branch detected while pinned commit stays unchanged",
    move["moved"] is True and pinned.commit == "a" * 40 and move["current_commit"] == "b" * 40,
)
try:
    src.resolve_git_source("https://example.test/o/r.git", "--upload-pack=evil", resolver=fake_git)
    check("option-shaped ref rejected before resolver", False)
except SystemExit:
    check("option-shaped ref rejected before resolver", True)
for bad in ("ftp://example.test/r", "http://example.test/r", "not a url"):
    try:
        src.resolve_git_source(bad, "main", resolver=fake_git)
        check(f"bad git origin rejected {bad}", False)
    except src.SourceError:
        check(f"bad git origin rejected {bad}", True)

with tempfile.TemporaryDirectory() as td:
    td = Path(td)
    local = td / "local"
    local.mkdir()
    (local / "a.txt").write_text("hi\n")
    man, meta = src.resolve_local_source(local, td / "snap")
    check(
        "local source snapshot manifest has immutable snapshot identity",
        man.resolved_revision.startswith("snapshot:") and man.entries[0].digest == sha(b"hi\n"),
    )


# --- Release assets ---
class FakeGH:
    def __init__(self, doc):
        self.doc = doc
        self.calls = []

    def fetch_json(self, url, max_bytes=0):
        self.calls.append(url)
        return self.doc


rel_doc = {
    "tag_name": "v1.0.0",
    "target_commitish": "c" * 40,
    "assets": [
        {
            "name": "app-linux.tar.gz",
            "size": 100,
            "digest": "sha256:" + "1" * 64,
            "browser_download_url": "https://github.com/o/r/releases/download/v1.0.0/app-linux.tar.gz",
        },
        {
            "name": "app-darwin.tar.gz",
            "size": 90,
            "browser_download_url": "https://github.com/o/r/releases/download/v1.0.0/app-darwin.tar.gz",
        },
    ],
}
gh = FakeGH(rel_doc)
rman = src.resolve_release_assets("o/r", transport=gh, select=["*linux*"])
check(
    "release asset selected by platform pattern",
    len(rman.entries) == 1 and rman.entries[0].path == "app-linux.tar.gz",
)
check(
    "release tag and commit identities kept separate",
    rman.selection.get("tag") == "v1.0.0" and rman.resolved_revision == "c" * 40,
)
check(
    "release asset digest recorded when provider supplies it",
    rman.entries[0].digest == "sha256:" + "1" * 64,
)
rel_doc2 = json.loads(json.dumps(rel_doc))
rel_doc2["tag_name"] = "v1.0.1"
rel_doc2["assets"][0]["digest"] = "sha256:" + "2" * 64
drift = src.detect_release_drift(
    rman, src.resolve_release_assets("o/r", transport=FakeGH(rel_doc2), select=["*linux*"])
)
check(
    "release drift detects moved tag and changed digest",
    drift["drift"] and drift["tag_moved"] and drift["changed"],
)
bad_doc = {
    "tag_name": "v1",
    "assets": [{"name": "x", "browser_download_url": "http://insecure.example/x", "size": 1}],
}
bad_man = src.resolve_release_assets("o/r", transport=FakeGH(bad_doc))
check(
    "non-https release asset URL unresolved",
    bad_man.unresolved and any("https" in u.reason for u in bad_man.unresolved),
)
bad_doc2 = {
    "tag_name": "v1",
    "assets": [{"name": "../x", "browser_download_url": "https://github.com/x", "size": 1}],
}
check(
    "unsafe release asset name unresolved",
    src.resolve_release_assets("o/r", transport=FakeGH(bad_doc2)).unresolved,
)


# --- Dependency resolution ---
class FakeRegistry(dep.Registry):
    def __init__(self, table, state=None):
        self.table = table
        self.state = state or {}
        self.resolve_calls = []

    def resolve(self, req, platform):
        self.resolve_calls.append(
            (req.ecosystem, req.name, req.constraint, req.source, platform.key())
        )
        key = (req.ecosystem, req.name, req.constraint, req.source, platform.key())
        if key in self.table:
            return self.table[key]
        key2 = (req.ecosystem, req.name, req.constraint, req.source)
        if key2 in self.table:
            return self.table[key2]
        return self.table.get((req.ecosystem, req.name, req.constraint)) or self.table.get(
            (req.ecosystem, req.name)
        )


linux = dep.Platform.parse("linux/amd64")
arm = dep.Platform.parse("linux/arm64")
a = dep.Distribution(
    "npm",
    "a",
    "1.0.0",
    "npmjs",
    digest=sha(b"a"),
    platform=linux,
    dependencies=[dep.Requirement("npm", "b", "^1")],
)
b = dep.Distribution(
    "npm",
    "b",
    "1.0.0",
    "npmjs",
    digest=sha(b"b"),
    platform=linux,
    dependencies=[dep.Requirement("npm", "a", "^1")],
)
reg = FakeRegistry({("npm", "a"): a, ("npm", "b"): b})
result = dep.resolve_dependencies([dep.Requirement("npm", "a", "^1")], reg, linux)
check(
    "recursive resolution finds transitive dependencies",
    {d.name for d in result.distributions} == {"a", "b"},
)
check(
    "dependency edges preserved",
    any(
        e["from"].endswith("a@1.0.0[npmjs]") and e["to"].endswith("b@1.0.0[npmjs]")
        for e in result.edges
    ),
)
check("cyclic dependencies detected and traversal terminates", result.cycles)
check(
    "resolution digest deterministic",
    result.digest()
    == dep.resolve_dependencies(
        [dep.Requirement("npm", "a", "^1")], FakeRegistry({("npm", "a"): a, ("npm", "b"): b}), linux
    ).digest(),
)

# missing transitive dependency
missing_dep = dep.Distribution(
    "npm", "a", "1.0.0", "npmjs", digest=sha(b"a"), dependencies=[dep.Requirement("npm", "missing")]
)
res_missing = dep.resolve_dependencies(
    [dep.Requirement("npm", "a")], FakeRegistry({("npm", "a"): missing_dep}), linux
)
check(
    "missing transitive dependency is unresolved",
    any(
        u["code"] == "missing_dependency" and u["requirement"]["name"] == "missing"
        for u in res_missing.unresolved
    ),
)

# same package name from distinct sources stays distinct
a_src1 = dep.Distribution("npm", "pkg", "1.0.0", "registry-a", digest=sha(b"one"), platform=linux)
a_src2 = dep.Distribution("npm", "pkg", "1.0.0", "registry-b", digest=sha(b"two"), platform=linux)
reg2 = FakeRegistry(
    {
        ("npm", "pkg", "*", "registry-a"): a_src1,
        ("npm", "pkg", "*", "registry-b"): a_src2,
    }
)
res_src = dep.resolve_dependencies(
    [
        dep.Requirement("npm", "pkg", source="registry-a"),
        dep.Requirement("npm", "pkg", source="registry-b"),
    ],
    reg2,
    linux,
)
check(
    "same package name from distinct sources not conflated",
    len(res_src.distributions) == 2
    and {d.source for d in res_src.distributions} == {"registry-a", "registry-b"},
)

# platform change selects different distribution
linux_wheel = dep.Distribution(
    "pypi", "pkg", "1.0", "pypi", digest=sha(b"linux"), platform=linux, filename="pkg-linux.whl"
)
arm_wheel = dep.Distribution(
    "pypi", "pkg", "1.0", "pypi", digest=sha(b"arm"), platform=arm, filename="pkg-arm.whl"
)
reg_plat = FakeRegistry(
    {
        ("pypi", "pkg", "*", None, linux.key()): linux_wheel,
        ("pypi", "pkg", "*", None, arm.key()): arm_wheel,
    }
)
rl = dep.resolve_dependencies([dep.Requirement("pypi", "pkg")], reg_plat, linux)
ra = dep.resolve_dependencies([dep.Requirement("pypi", "pkg")], reg_plat, arm)
check(
    "platform change selects different distribution/digest",
    rl.distributions[0].digest != ra.distributions[0].digest
    and rl.platform.key() != ra.platform.key(),
)

# conflicting requirements
v1 = dep.Distribution("npm", "c", "1.0.0", "npmjs", digest=sha(b"c1"), platform=linux)
v2 = dep.Distribution("npm", "c", "2.0.0", "npmjs", digest=sha(b"c2"), platform=linux)
reg_conf = FakeRegistry({("npm", "c", "^1"): v1, ("npm", "c", "^2"): v2})
res_conf = dep.resolve_dependencies(
    [dep.Requirement("npm", "c", "^1"), dep.Requirement("npm", "c", "^2")], reg_conf, linux
)
check(
    "conflicting requirements detected",
    any(c["code"] == "conflicting_requirement" for c in res_conf.conflicts),
)

# moved tag / stale manifest: pinning one resolution does not silently re-resolve
state_dist = dep.Distribution("npm", "m", "1.0.0", "npmjs", digest=sha(b"v1"), platform=linux)


class MovingRegistry(dep.Registry):
    def __init__(self):
        self.version = "1.0.0"
        self.data = b"v1"

    def resolve(self, req, platform):
        return dep.Distribution(
            "npm", "m", self.version, "npmjs", digest=sha(self.data), platform=platform
        )


mreg = MovingRegistry()
first = dep.resolve_dependencies([dep.Requirement("npm", "m", "latest")], mreg, linux)
mreg.version = "1.0.1"
mreg.data = b"v2"
second = dep.resolve_dependencies([dep.Requirement("npm", "m", "latest")], mreg, linux)
check(
    "moved tag changes fresh resolution digest (stale manifest detectable)",
    first.digest() != second.digest()
    and first.distributions[0].digest != second.distributions[0].digest,
)
check(
    "pinned distribution integrity still matches its own digest",
    dep.verify_integrity(first.distributions[0])["ok"],
)

# provenance statuses
base = dep.Distribution("npm", "p", "1.0.0", "npmjs", digest=sha(b"p"))
check("provenance absent", dep.verify_provenance(base)["status"] == "absent")
base.provenance = [{"type": "unknown-attestation"}]
check("provenance unsupported", dep.verify_provenance(base)["status"] == "unsupported")
base.provenance = [{"type": "slsa", "signature_valid": False, "signer": "s", "issuer": "i"}]
check("provenance invalid signature", dep.verify_provenance(base)["status"] == "invalid")
base.provenance = [
    {
        "type": "slsa",
        "signature_valid": True,
        "signer": "s",
        "issuer": "i",
        "subject_digest": sha(b"other"),
    }
]
check("provenance invalid subject digest", dep.verify_provenance(base)["status"] == "invalid")
base.provenance = [
    {
        "type": "slsa",
        "signature_valid": True,
        "signer": "s",
        "issuer": "i",
        "subject_digest": sha(b"p"),
        "source": "https://src.example/o/r",
    }
]
check(
    "provenance valid but untrusted",
    dep.verify_provenance(base, expected_source="https://src.example/o/r")["status"]
    == "valid_untrusted",
)
check(
    "provenance trusted with matching signer/issuer/source",
    dep.verify_provenance(
        base,
        trusted_signers={"s"},
        trusted_issuers={"i"},
        expected_source="https://src.example/o/r",
    )["status"]
    == "trusted",
)
check(
    "provenance source disagreement prevents trust",
    dep.verify_provenance(
        base,
        trusted_signers={"s"},
        trusted_issuers={"i"},
        expected_source="https://other.example/o/r",
    )["status"]
    == "valid_untrusted",
)

# offline preparation stages verified distributions with scripts disabled
with tempfile.TemporaryDirectory() as td:
    store = Store(Path(td) / "state")
    d1 = dep.Distribution("npm", "a", "1.0.0", "npmjs", digest=sha(b"payload-a"))
    d2 = dep.Distribution("npm", "b", "1.0.0", "npmjs", digest=None)
    res_off = dep.ResolutionResult(distributions=[d1, d2], platform=linux)

    def downloader(dist, store, budget):
        return store.put_bytes(b"payload-a", expected_digest=dist.digest)

    off = dep.prepare_offline(res_off, store, downloader=downloader)
    check(
        "offline set stages verified distributions",
        len(off["distributions"]) == 1 and off["missing"] and off["scripts_enabled"] is False,
    )
    check("offline blob verifies in private store", store.verify_blob(d1.digest).verified)

# source-to-distribution disagreement via release.py binding helper
s_id = rel.source_distribution_binding(
    source_commit="a" * 40,
    release_tag="v1",
    registry_version="1.0.0",
    distribution_digest=sha(b"x"),
    provenance_status="trusted",
)
d_id = rel.source_distribution_binding(
    source_commit="b" * 40,
    release_tag="v1",
    registry_version="1.0.0",
    distribution_digest=sha(b"x"),
    provenance_status="absent",
)
cmp = rel.compare_source_to_distribution(s_id, d_id)
check(
    "source-to-distribution disagreement detected",
    not cmp["agreement"] and cmp["disagreements"][0]["field"] == "source_commit",
)
check(
    "separate identities kept in binding",
    s_id["source_commit"] != s_id["registry_version"] and s_id["provenance"] == "trusted",
)

# describe_binding default and inspect_distribution basic
check(
    "describe_binding reports unsupported until adapter refines",
    dep.describe_binding(a, "npm")["supported"] is False,
)
ins = dep.inspect_distribution(a)
check(
    "inspect_distribution returns integrity/provenance structure",
    "integrity" in ins and "provenance" in ins,
)

sys.exit(fail)

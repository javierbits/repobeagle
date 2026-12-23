#!/usr/bin/env python3
"""T21: Cargo resolution, features/targets, lockfile, build scripts, offline vendor, binding."""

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

import repobeagle.cargo_adapter as cargo
import repobeagle.cli as cli
import repobeagle.dependencies as dep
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
    return hashlib.sha256(data).hexdigest()


def make_crate(name, version, cargo_toml: str, extra: dict[str, bytes] | None = None) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        root = f"{name}-{version}"
        data = cargo_toml.encode()
        ti = tarfile.TarInfo(f"{root}/Cargo.toml")
        ti.size = len(data)
        tf.addfile(ti, io.BytesIO(data))
        for fname, payload in (extra or {}).items():
            ti = tarfile.TarInfo(f"{root}/{fname}")
            ti.size = len(payload)
            tf.addfile(ti, io.BytesIO(payload))
    return buf.getvalue()


app_toml = '[package]\nname = "app"\nversion = "1.0.0"\nedition = "2021"\nbuild = "build.rs"\n\n[dependencies]\nlib = "^1.0.0"\n\n[build-dependencies]\nbuildtool = "1"\n\n[features]\ndefault = []\nfeat = ["extra-dep"]\n'
app_crate = make_crate(
    "app", "1.0.0", app_toml, {"build.rs": b"fn main(){}\n", "src/main.rs": b"fn main(){}\n"}
)
lib_crate = make_crate(
    "lib", "1.0.0", '[package]\nname = "lib"\nversion = "1.0.0"\nedition = "2021"\n'
)
buildtool_crate = make_crate(
    "buildtool", "1.0.0", '[package]\nname = "buildtool"\nversion = "1.0.0"\nedition = "2021"\n'
)
unixlib_crate = make_crate(
    "unixlib", "1.0.0", '[package]\nname = "unixlib"\nversion = "1.0.0"\nedition = "2021"\n'
)
winapi_crate = make_crate(
    "winapi", "1.0.0", '[package]\nname = "winapi"\nversion = "1.0.0"\nedition = "2021"\n'
)
extra_crate = make_crate(
    "extra-dep", "1.0.0", '[package]\nname = "extra-dep"\nversion = "1.0.0"\nedition = "2021"\n'
)
procmacro_crate = make_crate(
    "macro",
    "1.0.0",
    '[package]\nname = "macro"\nversion = "1.0.0"\nedition = "2021"\n\n[lib]\nproc-macro = true\n',
    {"src/lib.rs": b""},
)

crates = {
    "app": {
        "versions": [
            {
                "num": "1.0.0",
                "checksum": sha(app_crate),
                "features": {"default": [], "feat": ["extra-dep"]},
                "crate_size": len(app_crate),
            }
        ],
    },
    "lib": {"versions": [{"num": "1.0.0", "checksum": sha(lib_crate), "features": {}}]},
    "buildtool": {"versions": [{"num": "1.0.0", "checksum": sha(buildtool_crate), "features": {}}]},
    "unixlib": {"versions": [{"num": "1.0.0", "checksum": sha(unixlib_crate), "features": {}}]},
    "winapi": {"versions": [{"num": "1.0.0", "checksum": sha(winapi_crate), "features": {}}]},
    "extra-dep": {"versions": [{"num": "1.0.0", "checksum": sha(extra_crate), "features": {}}]},
    "macro": {"versions": [{"num": "1.0.0", "checksum": sha(procmacro_crate), "features": {}}]},
}
deps = {
    "app@1.0.0": [
        {"crate_id": "lib", "req": "^1.0.0", "kind": "normal", "optional": False, "features": []},
        {"crate_id": "buildtool", "req": "1", "kind": "build", "optional": False, "features": []},
        {"crate_id": "test_only", "req": "1", "kind": "dev", "optional": False},
        {
            "crate_id": "unixlib",
            "req": "^1.0.0",
            "kind": "normal",
            "optional": False,
            "features": [],
            "target": "x86_64-unknown-linux-gnu",
        },
        {
            "crate_id": "winapi",
            "req": "^1.0.0",
            "kind": "normal",
            "optional": False,
            "features": [],
            "target": "cfg(windows)",
        },
        {
            "crate_id": "extra-dep",
            "req": "^1.0.0",
            "kind": "normal",
            "optional": True,
            "features": [],
        },
        {
            "crate_id": "gitdep",
            "req": "main",
            "kind": "normal",
            "optional": False,
            "source": "git+https://example.test/repo.git",
        },
    ]
}
downloads = {
    "app": app_crate,
    "lib": lib_crate,
    "buildtool": buildtool_crate,
    "unixlib": unixlib_crate,
    "winapi": winapi_crate,
    "extra-dep": extra_crate,
    "macro": procmacro_crate,
}


class FakeHttp:
    def __init__(self, crates, deps, downloads):
        self.crates = crates
        self.deps = deps
        self.downloads = downloads
        self.payloads = []

    def fetch_json(self, url, max_bytes=0):
        if "/dependencies" in url:
            rest = url.split("/api/v1/crates/", 1)[1]
            parts = rest.split("/")
            name, ver = parts[0], parts[1]
            return {"dependencies": self.deps.get(f"{name}@{ver}", [])}
        if url.startswith("https://crates.io/api/v1/crates/"):
            name = url.rsplit("/", 1)[-1]
            if name in self.crates:
                return self.crates[name]
        raise transport_mod.TransportError("http_error", f"404 {url}", status=404)

    def fetch(self, url, **kwargs):
        self.payloads.append(url)
        if "/download" in url:
            name = url.split("/api/v1/crates/", 1)[1].split("/", 1)[0]
            if name in self.downloads:
                data = self.downloads[name]
                return transport_mod.Response(200, {}, data, url, len(data))
        raise transport_mod.TransportError("http_error", f"404 {url}", status=404)

    def request(self, url, headers=None, timeout=30):
        return self.fetch(url)


fake = FakeHttp(crates, deps, downloads)

# URI parsing
r = cargo.parse_cargo_uri("cargo://app@^1.0.0")
check("cargo URI parsed", r.name == "app" and r.version == "^1.0.0")
r = cargo.parse_cargo_uri("cargo://app[feat]@1.0.0")
check("cargo features parsed", r.features == ("feat",) and r.version == "1.0.0")
for bad in ("cargo://", "cargo://bad/name", "cargo://app@;rm", "npm://app"):
    try:
        cargo.parse_cargo_uri(bad)
        check(f"invalid cargo URI rejected {bad}", False)
    except dep.DependencyError:
        check(f"invalid cargo URI rejected {bad}", True)

# target and version matching
linux = dep.Platform.parse("linux/amd64")
windows = dep.Platform.parse("windows/x86_64")
check(
    "target cfg(windows) excludes linux",
    not cargo.target_applies("cfg(windows)", linux)
    and cargo.target_applies("cfg(windows)", windows),
)
check("target triple matches linux x86_64", cargo.target_applies("x86_64-unknown-linux-gnu", linux))
check(
    "cargo caret semver",
    cargo.cargo_req_matches("1.2.0", "^1.0.0") and not cargo.cargo_req_matches("2.0.0", "^1.0.0"),
)
check(
    "cargo exact semver",
    cargo.cargo_req_matches("1.0.0", "=1.0.0") and not cargo.cargo_req_matches("1.0.1", "=1.0.0"),
)

# resolution: features, targets, build deps, git dep unresolved
reg = cargo.CargoRegistry(fake)
res_linux, _ = cargo.resolve_cargo("cargo://app[feat]@^1.0.0", registry=reg, platform=linux)
names = {d.name for d in res_linux.distributions}
check(
    "normal, build and matching target dependencies resolved",
    {"app", "lib", "buildtool", "unixlib"} <= names,
    names,
)
check(
    "dev dependencies stay out of the installation graph",
    "test_only" not in names
    and not any(u.get("requirement", {}).get("name") == "test_only" for u in res_linux.unresolved),
)
check("non-matching target dependency excluded", "winapi" not in names)
check("optional feature dependency included with feature", "extra-dep" in names, names)
check(
    "git dependency remains unresolved/held",
    any(
        u["requirement"]["name"] == "gitdep" and str(u["requirement"]["source"]).startswith("git+")
        for u in res_linux.unresolved
    ),
)
app_dist = next(d for d in res_linux.distributions if d.name == "app")
check("build dependency recorded", app_dist.metadata["build_dependencies"] == ["buildtool"])
check(
    "features/target/checksum recorded",
    app_dist.digest == "sha256:" + sha(app_crate)
    and app_dist.metadata["requested_features"] == ["feat"],
)
res_win, _ = cargo.resolve_cargo("cargo://app@=1.0.0", registry=reg, platform=windows)
check(
    "target change includes windows dependency",
    "winapi" in {d.name for d in res_win.distributions}
    and "unixlib" not in {d.name for d in res_win.distributions},
)

# checksum mismatch, missing checksum, lockfile checks and drift
man = cargo.cargo_manifest(cargo.parse_cargo_uri("cargo://app@=1.0.0"), app_dist)
check("manifest carries registry checksum", man.entries[0].digest == app_dist.digest)
drift = cargo.cargo_manifest(
    cargo.parse_cargo_uri("cargo://app@=1.0.0"), app_dist, lockfile_checksum=sha(b"other")
)
check(
    "lockfile checksum mismatch unresolved",
    any("lockfile checksum" in u.reason for u in drift.unresolved),
)
no_checksum_crates = {"versions": [{"num": "1.0.0", "features": {}}]}
crates["nocsum"] = no_checksum_crates
res_nc, _ = cargo.resolve_cargo("cargo://nocsum@=1.0.0", registry=reg, platform=linux)
nc_dist = next(d for d in res_nc.distributions if d.name == "nocsum")
check(
    "missing crate checksum unresolved",
    any(
        "missing crate checksum" in u.reason
        for u in cargo.cargo_manifest(cargo.parse_cargo_uri("cargo://nocsum"), nc_dist).unresolved
    ),
)

lock_text = "\n".join(
    [
        "version = 3",
        "",
        *[
            f'[[package]]\nname = "{d.name}"\nversion = "{d.version}"\nsource = "registry+https://github.com/rust-lang/crates.io-index"\nchecksum = "{d.digest.split(":", 1)[1]}"\n'
            for d in res_linux.distributions
            if d.digest
        ],
    ]
)
check("matching Cargo.lock accepted", cargo.check_lockfile(lock_text, res_linux)["ok"])
check(
    "missing Cargo.lock detected", cargo.check_lockfile(None, res_linux)["code"] == "MISSING_LOCK"
)
drift_lock = lock_text.replace(app_dist.digest.split(":", 1)[1], "0" * 64)
check(
    "lockfile checksum drift detected",
    any(m["name"] == "app" for m in cargo.check_lockfile(drift_lock, res_linux)["mismatched"]),
)
extra_lock = lock_text + '\n[[package]]\nname = "extra"\nversion = "9.9.9"\n'
check(
    "extra locked package detected",
    cargo.check_lockfile(extra_lock, res_linux)["extra"] == ["extra@9.9.9"],
)

# crate reconciliation: build script/proc macro/mismatch, no compiler invoked
orig_run = subprocess.run
try:

    def no_run(*a, **k):
        raise AssertionError("compiler or subprocess invoked during static inspection")

    subprocess.run = no_run
    with tempfile.TemporaryDirectory() as td:
        td = Path(td)
        p = td / "app-1.0.0.crate"
        p.write_bytes(app_crate)
        rec = cargo.reconcile_crate(app_dist, p)
        check(
            "build script detected in crate",
            rec["ok"] and rec["build_script"] and rec["requires_reinspection"],
            rec,
        )
        pm_p = td / "macro-1.0.0.crate"
        pm_p.write_bytes(procmacro_crate)
        macro_dist = dep.Distribution(
            "cargo", "macro", "1.0.0", "crates.io", digest="sha256:" + sha(procmacro_crate)
        )
        rec_pm = cargo.reconcile_crate(macro_dist, pm_p)
        check("proc-macro crate flagged", rec_pm["proc_macro"] and rec_pm["requires_reinspection"])
        wrong_p = td / "wrong.crate"
        wrong_p.write_bytes(
            make_crate("other", "2.0.0", '[package]\nname = "other"\nversion = "2.0.0"\n')
        )
        rec_bad = cargo.reconcile_crate(app_dist, wrong_p)
        check(
            "crate metadata mismatch detected",
            not rec_bad["ok"] and any(m["field"] == "name" for m in rec_bad["mismatches"]),
        )
finally:
    subprocess.run = orig_run

# offline set, vendor directory and binding
with tempfile.TemporaryDirectory() as td:
    td = Path(td)
    store = Store(td / "state")
    res_no_git = dep.ResolutionResult(
        distributions=[d for d in res_linux.distributions if d.digest],
        edges=res_linux.edges,
        platform=linux,
    )
    off = cargo.prepare_offline_cargo(res_no_git, store, fake, budget=Budget.create())
    check(
        "offline Cargo set stages verified crates",
        off["ok"] and off["scripts_disabled"] and off["builds_run"] is False,
        off,
    )
    vendor = cargo.prepare_cargo_vendor(off, store, td / "vendor-root")
    check(
        "cargo vendor directory and config created",
        vendor["ok"]
        and Path(vendor["config_path"]).is_file()
        and (Path(vendor["vendor_dir"]) / "app-1.0.0" / ".cargo-checksum.json").is_file(),
    )
    b = cargo.describe_cargo_binding(
        "cargo",
        ["install", "ripgrep", "--locked"],
        offline_set=off,
        vendor=vendor,
        lockfile_text=lock_text,
        resolution=res_linux,
        cargo_available=True,
    )
    check(
        "cargo install bound only offline+locked with reinspection",
        b["supported"]
        and b["argv"]
        == [
            "cargo",
            "install",
            "--offline",
            "--locked",
            "--root",
            b["argv"][b["argv"].index("--root") + 1],
            "ripgrep",
        ]
        and b["requires_reinspection"]
        and b["env"]["CARGO_NET_OFFLINE"] == "true",
        b,
    )
    runner = RecordingRunner()
    runner(b["argv"])
    check("bound cargo argv captured exactly without launching", runner.launches == [b["argv"]])
    refusals = [
        cargo.describe_cargo_binding(
            "cargo",
            ["install", "ripgrep"],
            offline_set=off,
            vendor=vendor,
            lockfile_text=lock_text,
            resolution=res_linux,
            cargo_available=False,
        ),
        cargo.describe_cargo_binding(
            "cargo",
            ["install", "ripgrep"],
            offline_set=off,
            vendor={},
            lockfile_text=lock_text,
            resolution=res_linux,
            cargo_available=True,
        ),
        cargo.describe_cargo_binding(
            "cargo",
            ["install", "ripgrep"],
            offline_set=off,
            vendor=vendor,
            lockfile_text=None,
            resolution=res_linux,
            cargo_available=True,
        ),
        cargo.describe_cargo_binding(
            "cargo",
            ["install", "ripgrep"],
            offline_set=off,
            vendor=vendor,
            lockfile_text=drift_lock,
            resolution=res_linux,
            cargo_available=True,
        ),
    ]
    check(
        "unavailable toolchain/vendor/lock/drift refuse binding",
        all(not x["supported"] for x in refusals),
    )
    check("refused bindings expose no argv", all("argv" not in x for x in refusals))
    # tampered crate download refused in offline set
    bad_fake = FakeHttp(crates, deps, {**downloads, "app": b"tampered"})
    off_bad = cargo.prepare_offline_cargo(res_no_git, Store(td / "state2"), bad_fake)
    check("altered crate bytes refused in offline set", off_bad["missing"] and not off_bad["ok"])

# CLI get cargo:// integration
with tempfile.TemporaryDirectory() as td:
    os.environ["BEAGLE_STATE_HOME"] = str(Path(td) / "state")
    os.environ["XDG_CONFIG_HOME"] = str(Path(td) / "config")
    orig_transport = cli.Transport
    cli.Transport = lambda **kw: FakeHttp(crates, deps, downloads)
    try:
        out_json = Path(td) / "out.json"
        a = cli.build_parser().parse_args(
            [
                "get",
                "cargo://app@=1.0.0",
                "--dry-run",
                "--platform",
                "linux/amd64",
                "--json",
                str(out_json),
            ]
        )
        import contextlib

        buf = io.StringIO()
        with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(io.StringIO()):
            rc = cli.cmd_get(a)
        doc = json.loads(out_json.read_text())
        check(
            "get cargo dry-run resolves and allows quarantine download",
            rc == 0 and doc["state"] == "preflight" and doc["decision"]["outcome"] == "ALLOW",
            doc.get("decision"),
        )
        check(
            "get cargo identity is name@version",
            doc["identity"]["resolved_revision"] == "app@1.0.0",
        )
        out_json2 = Path(td) / "out2.json"
        a2 = cli.build_parser().parse_args(
            ["get", "cargo://app@=1.0.0", "--platform", "linux/amd64", "--json", str(out_json2)]
        )
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            rc2 = cli.cmd_get(a2)
        doc2 = json.loads(out_json2.read_text())
        check(
            "get cargo stages verified crate in quarantine",
            rc2 == 0 and doc2["state"] == "verified" and doc2["decision"]["outcome"] == "ALLOW",
            doc2.get("decision"),
        )
        check(
            "get cargo install decision held for build",
            doc2["decisions"]["install"]["outcome"] in ("INSUFFICIENT", "BLOCK", "REVIEW"),
        )
    finally:
        cli.Transport = orig_transport

sys.exit(fail)

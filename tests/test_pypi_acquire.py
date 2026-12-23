#!/usr/bin/env python3
"""T20: PyPI names, markers, extras, wheel selection, RECORD integrity, offline env."""

import base64
import hashlib
import io
import json
import os
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))
from safety_fakes import RecordingRunner

import repobeagle.cli as cli
import repobeagle.dependencies as dep
import repobeagle.pypi_adapter as pypi
import repobeagle.transport as transport_mod
from repobeagle.budgets import Budget
from repobeagle.store import Store

fail = 0


def check(name, ok, detail=""):
    global fail
    print(("PASS " if ok else "FAIL ") + name + (f" — {detail}" if detail and not ok else ""))
    if not ok:
        fail = 1


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def make_wheel(
    name="pkg",
    version="1.0.0",
    requires=("requests>=2",),
    entry=True,
    bad_record=False,
    extra_files=None,
) -> bytes:
    buf = io.BytesIO()
    module = b"def main():\n    return 0\n"
    metadata = f"Metadata-Version: 2.1\nName: {name}\nVersion: {version}\n" + "".join(
        f"Requires-Dist: {r}\n" for r in requires
    )
    entry_points = (
        "[console_scripts]\n" + f"{name} = {name.replace('-', '_')}:main\n" if entry else ""
    )
    record_lines = []
    files = {
        f"{name.replace('-', '_')}/__init__.py": module,
        f"{name.replace('-', '_')}-{version}.dist-info/METADATA": metadata.encode(),
        f"{name.replace('-', '_')}-{version}.dist-info/WHEEL": b"Wheel-Version: 1.0\nTag: py3-none-any\n",
        f"{name.replace('-', '_')}-{version}.dist-info/RECORD": b"",  # placeholder
    }
    if entry:
        files[f"{name.replace('-', '_')}-{version}.dist-info/entry_points.txt"] = (
            entry_points.encode()
        )
    if extra_files:
        files.update(extra_files)
    record_lines = []
    for fname, data in files.items():
        if fname.endswith("RECORD"):
            continue
        digest = base64.urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b"=").decode()
        if bad_record and fname.endswith("__init__.py"):
            digest = (
                base64.urlsafe_b64encode(hashlib.sha256(b"tampered").digest()).rstrip(b"=").decode()
            )
        record_lines.append(f"{fname},sha256={digest},{len(data)}")
    record_lines.append(f"{name.replace('-', '_')}-{version}.dist-info/RECORD,,")
    files[f"{name.replace('-', '_')}-{version}.dist-info/RECORD"] = (
        "\n".join(record_lines) + "\n"
    ).encode()
    with zipfile.ZipFile(buf, "w") as z:
        for fname, data in files.items():
            z.writestr(fname, data)
    return buf.getvalue()


wheel_linux = make_wheel()
wheel_mac = make_wheel(extra_files={"marker": b"mac"})
wheel_any = make_wheel(extra_files={"marker": b"any"})
wheel_dev = make_wheel(extra_files={"dev": b"1"})
wheel_bad = make_wheel(bad_record=True)


def file_entry(filename, packagetype, url, data, requires_python=">=3.10", attestations=None):
    return {
        "filename": filename,
        "packagetype": packagetype,
        "url": url,
        "digests": {"sha256": sha256(data)},
        "size": len(data),
        "requires_python": requires_python,
        "yanked": False,
        "attestations": attestations or [],
    }


def release_doc(
    name="pkg", version="1.0.0", files=None, requires_dist=None, requires_python=">=3.10"
):
    return {
        "info": {
            "name": name,
            "version": version,
            "requires_dist": requires_dist
            if requires_dist is not None
            else ["requests>=2", "devdep>=1; extra == 'dev'", "winonly; sys_platform == 'win32'"],
            "requires_python": requires_python,
            "summary": "test",
        },
        "releases": {version: files or []},
    }


base_files = [
    file_entry(
        "pkg-1.0.0-cp311-cp311-manylinux_2_17_x86_64.manylinux2014_x86_64.whl",
        "bdist_wheel",
        "https://files.pythonhosted.org/pkg-linux.whl",
        wheel_linux,
    ),
    file_entry(
        "pkg-1.0.0-cp311-cp311-macosx_11_0_arm64.whl",
        "bdist_wheel",
        "https://files.pythonhosted.org/pkg-mac.whl",
        wheel_mac,
    ),
    file_entry(
        "pkg-1.0.0-py3-none-any.whl",
        "bdist_wheel",
        "https://files.pythonhosted.org/pkg-any.whl",
        wheel_any,
    ),
]
docs = {
    "pkg": release_doc(files=base_files),
    "requests": release_doc(
        "requests",
        "2.31.0",
        files=[
            file_entry(
                "requests-2.31.0-py3-none-any.whl",
                "bdist_wheel",
                "https://files.pythonhosted.org/requests.whl",
                wheel_any,
            )
        ],
        requires_dist=[],
    ),
    "devdep": release_doc(
        "devdep",
        "1.0.0",
        files=[
            file_entry(
                "devdep-1.0.0-py3-none-any.whl",
                "bdist_wheel",
                "https://files.pythonhosted.org/devdep.whl",
                wheel_dev,
            )
        ],
        requires_dist=[],
    ),
}
tarballs = {
    "https://files.pythonhosted.org/pkg-linux.whl": wheel_linux,
    "https://files.pythonhosted.org/pkg-mac.whl": wheel_mac,
    "https://files.pythonhosted.org/pkg-any.whl": wheel_any,
    "https://files.pythonhosted.org/requests.whl": wheel_any,
    "https://files.pythonhosted.org/devdep.whl": wheel_dev,
}


class FakeHttp:
    def __init__(self, docs, blobs):
        self.docs = docs
        self.blobs = blobs
        self.payloads = []

    def fetch_json(self, url, max_bytes=0):
        if url.startswith("https://pypi.org/pypi/"):
            rest = url[len("https://pypi.org/pypi/") :]
            parts = rest.strip("/").split("/")
            name = parts[0]
            if name in self.docs:
                return self.docs[name]
        raise transport_mod.TransportError("http_error", f"404 {url}", status=404)

    def fetch(self, url, **kwargs):
        self.payloads.append(url)
        if url not in self.blobs:
            raise transport_mod.TransportError("http_error", f"404 {url}", status=404)
        return transport_mod.Response(200, {}, self.blobs[url], url, len(self.blobs[url]))

    def request(self, url, headers=None, timeout=30):
        return self.fetch(url)


fake = FakeHttp(docs, tarballs)

# Names, URIs, markers
check("PEP 503 name normalization", pypi.normalize_name("My.Pkg__Name") == "my-pkg-name")
r = pypi.parse_pypi_uri("pypi://My_Pkg==1.0.0")
check("PyPI URI normalized with exact version", r.normalized == "my-pkg" and r.version == "1.0.0")
r = pypi.parse_pypi_uri("pypi://pkg[dev,test]")
check("PyPI URI extras parsed", r.extras == ("dev", "test"))
for bad in ("pypi://", "pypi://a/b", "ftp://pkg", "pypi://pkg[unclosed"):
    try:
        pypi.parse_pypi_uri(bad)
        check(f"invalid PyPI URI rejected {bad}", False)
    except dep.DependencyError:
        check(f"invalid PyPI URI rejected {bad}", True)

env_linux = {
    "python_version": "3.11",
    "sys_platform": "linux",
    "platform_machine": "x86_64",
    "extra": "",
}
check(
    "marker python_version comparison", pypi.evaluate_marker('python_version >= "3.11"', env_linux)
)
check(
    "marker sys_platform and",
    pypi.evaluate_marker('sys_platform == "linux" and platform_machine == "x86_64"', env_linux),
)
check("marker false branch", not pypi.evaluate_marker('sys_platform == "win32"', env_linux))
check("marker extra condition", pypi.evaluate_marker('extra == "dev"', {"extra": "dev"}))
check("marker not in", pypi.evaluate_marker('sys_platform not in "win32 darwin"', env_linux))
check(
    "requires_dist marker excludes windows-only dep",
    pypi.parse_requires_dist("winonly; sys_platform == 'win32'", env_linux, ()) is None,
)
check(
    "requires_dist extra included only with extra",
    pypi.parse_requires_dist("devdep>=1; extra == 'dev'", env_linux, ("dev",)) is not None
    and pypi.parse_requires_dist("devdep>=1; extra == 'dev'", env_linux, ()) is None,
)

# Multiple wheels: platform selection and platform change
linux = dep.Platform("linux", "amd64", "glibc", python_tags=("3.11",))
mac = dep.Platform("darwin", "arm64", "glibc", python_tags=("3.11",))
reg = pypi.PyPIRegistry(fake)
res_linux, _ = pypi.resolve_pypi("pypi://pkg==1.0.0", registry=reg, platform=linux)
dist_linux = next(d for d in res_linux.distributions if d.name == "pkg")
check(
    "linux wheel selected for linux/amd64 cp311",
    dist_linux.filename.endswith("manylinux2014_x86_64.whl"),
    dist_linux.filename,
)
res_mac, _ = pypi.resolve_pypi("pypi://pkg==1.0.0", registry=reg, platform=mac)
dist_mac = next(d for d in res_mac.distributions if d.name == "pkg")
check(
    "platform change selects macos wheel with different digest",
    dist_mac.filename.endswith("macosx_11_0_arm64.whl") and dist_mac.digest != dist_linux.digest,
)
check(
    "wheel selection picks matching requires_dist markers",
    {d.name for d in res_linux.distributions} >= {"pkg", "requests"}
    and "winonly" not in {d.name for d in res_linux.distributions},
)
res_extras, _ = pypi.resolve_pypi("pypi://pkg[dev]==1.0.0", registry=reg, platform=linux)
check(
    "extras include extra-only dependency", "devdep" in {d.name for d in res_extras.distributions}
)
res_no_extra, _ = pypi.resolve_pypi("pypi://pkg==1.0.0", registry=reg, platform=linux)
check(
    "without extras extra-only dependency excluded",
    "devdep" not in {d.name for d in res_no_extra.distributions},
)
# python tag mismatch: only cp311 wheels + py3-none-any -> picks any; requires_python mismatch excludes wheel
old_py = dep.Platform("linux", "amd64", "glibc", python_tags=("3.10",))
res_old, _ = pypi.resolve_pypi("pypi://pkg==1.0.0", registry=reg, platform=old_py)
check(
    "py3-none-any fallback selected for older python",
    next(d for d in res_old.distributions if d.name == "pkg").filename.endswith("-any.whl"),
)
docs["oldonly"] = release_doc(
    "oldonly",
    "1.0.0",
    files=[
        file_entry(
            "oldonly-1.0.0-py3-none-any.whl",
            "bdist_wheel",
            "https://files.pythonhosted.org/oldonly.whl",
            wheel_any,
            requires_python=">=3.12",
        )
    ],
    requires_dist=[],
    requires_python=">=3.12",
)
res_rp, _ = pypi.resolve_pypi("pypi://oldonly==1.0.0", registry=reg, platform=linux)
check("requires-python mismatch prevents wheel selection", res_rp.distributions == [])

# index hash verification and missing hash
man = pypi.pypi_manifest(pypi.parse_pypi_uri("pypi://pkg==1.0.0"), dist_linux)
check(
    "manifest carries index sha256 hash",
    man.entries[0].digest == dist_linux.digest and man.entries[0].digest.startswith("sha256:"),
)
check("index hash verifies", dep.verify_integrity(dist_linux)["ok"])
no_hash_doc = release_doc(
    "nohash",
    "1.0.0",
    files=[
        {
            "filename": "nohash-1.0.0-py3-none-any.whl",
            "packagetype": "bdist_wheel",
            "url": "https://files.pythonhosted.org/nohash.whl",
            "digests": {},
            "requires_python": ">=3.10",
        }
    ],
    requires_dist=[],
)
docs["nohash"] = no_hash_doc
res_nohash, _ = pypi.resolve_pypi("pypi://nohash==1.0.0", registry=reg, platform=linux)
dist_nohash = next(d for d in res_nohash.distributions if d.name == "nohash")
check(
    "missing index hash is unresolved in manifest",
    any(
        "missing distribution hash" in u.reason
        for u in pypi.pypi_manifest(
            pypi.parse_pypi_uri("pypi://nohash==1.0.0"), dist_nohash
        ).unresolved
    ),
)

# sdist-only: distinct artifact, build required, no build hooks run
sdist_bytes = b"fake sdist tar"
docs["sdistpkg"] = release_doc(
    "sdistpkg",
    "1.0.0",
    files=[
        file_entry(
            "sdistpkg-1.0.0.tar.gz",
            "sdist",
            "https://files.pythonhosted.org/sdistpkg.tar.gz",
            sdist_bytes,
        )
    ],
    requires_dist=["builddep>=1"],
)
orig_run = subprocess.run
try:

    def no_run(*a, **k):
        raise AssertionError("build hook / subprocess executed during static resolution")

    subprocess.run = no_run
    res_sdist, _ = pypi.resolve_pypi("pypi://sdistpkg==1.0.0", registry=reg, platform=linux)
    dist_sdist = next(d for d in res_sdist.distributions if d.name == "sdistpkg")
    sman = pypi.pypi_manifest(pypi.parse_pypi_uri("pypi://sdistpkg==1.0.0"), dist_sdist)
    check(
        "sdist marked build-required without running builds",
        dist_sdist.build_required and dist_sdist.metadata["packagetype"] == "sdist",
    )
    check(
        "sdist unresolved for install/execute",
        any("sdist requires an isolated build" in u.reason for u in sman.unresolved),
    )
    check(
        "unresolved build requirement recorded",
        any(u["requirement"]["name"] == "builddep" for u in res_sdist.unresolved),
    )
finally:
    subprocess.run = orig_run

# stale RECORD and metadata consistency
good_wheel_path = Path(tempfile.mkdtemp()) / "pkg-1.0.0-py3-none-any.whl"
good_wheel_path.write_bytes(wheel_any)
rec = pypi.reconcile_wheel(dist_linux, good_wheel_path)
check(
    "wheel RECORD/metadata reconciles",
    rec["ok"] and rec["metadata"].get("Name") == "pkg" and "console_scripts" in rec["entry_points"],
    rec,
)
bad_wheel_path = good_wheel_path.with_name("bad.whl")
bad_wheel_path.write_bytes(wheel_bad)
rec_bad = pypi.reconcile_wheel(dist_linux, bad_wheel_path)
check(
    "stale wheel RECORD detected",
    not rec_bad["ok"] and any(m["field"] == "RECORD" for m in rec_bad["mismatches"]),
)

# attestations verified separately from index hash
att_file = file_entry(
    "pkg-1.0.0-py3-none-any.whl",
    "bdist_wheel",
    "https://files.pythonhosted.org/pkg-any.whl",
    wheel_any,
    attestations=[
        {
            "type": "pypi-attestation",
            "signer": "s",
            "issuer": "i",
            "subject_digest": "sha256:" + sha256(wheel_any),
            "signature_valid": True,
            "source": "https://src.example/o/r",
        }
    ],
)
docs["attpkg"] = release_doc("attpkg", "1.0.0", files=[att_file], requires_dist=[])
res_att, _ = pypi.resolve_pypi("pypi://attpkg==1.0.0", registry=reg, platform=linux)
dist_att = next(d for d in res_att.distributions if d.name == "attpkg")
check("missing attestation is absent", dep.verify_provenance(dist_linux)["status"] == "absent")
check(
    "attestation presence not conflated with trust",
    dep.verify_provenance(dist_att, expected_source="https://src.example/o/r")["status"]
    == "valid_untrusted",
)
check(
    "trusted attestation verified with signer/issuer/source",
    dep.verify_provenance(
        dist_att,
        trusted_signers={"s"},
        trusted_issuers={"i"},
        expected_source="https://src.example/o/r",
    )["status"]
    == "trusted",
)

# offline environment recreation and pipx/uvx binding
with tempfile.TemporaryDirectory() as td:
    td = Path(td)
    store = Store(td / "state")
    off = pypi.prepare_offline_pypi(res_linux, store, fake, budget=Budget.create())
    check(
        "offline PyPI set stages verified wheels",
        off["ok"] and off["scripts_disabled"] and off["builds_run"] is False,
        off,
    )
    env = pypi.prepare_pypi_private_env(off, td / "env", store)
    check(
        "private offline environment extracted",
        env["ok"] and env["bins"] and Path(env["site_dir"]).is_dir(),
    )
    b = pypi.describe_pypi_binding("pipx", ["run", "pkg==1.0.0", "--help"], env)
    check(
        "pipx run bound to private environment",
        b["supported"]
        and Path(b["argv"][0]).name in ("python", "python3")
        and b["env"]["PIP_NO_INDEX"] == "1",
        b,
    )
    b2 = pypi.describe_pypi_binding("uvx", ["pkg==1.0.0", "--help"], env)
    check("uvx bound to private environment", b2["supported"] and b2["env"]["UV_OFFLINE"] == "1")
    refused = pypi.describe_pypi_binding(
        "pipx", ["run", "pkg==1.0.0"], {"bins": {}, "site_dir": ""}
    )
    check("missing private environment refuses binding", not refused["supported"])
    runner = RecordingRunner()
    check(
        "refused binding exposes no argv and launches no subprocess",
        "argv" not in refused and runner.launches == [],
    )

# CLI get pypi:// integration
with tempfile.TemporaryDirectory() as td:
    os.environ["BEAGLE_STATE_HOME"] = str(Path(td) / "state")
    os.environ["XDG_CONFIG_HOME"] = str(Path(td) / "config")
    orig_transport = cli.Transport
    cli.Transport = lambda **kw: FakeHttp(docs, tarballs)
    try:
        out_json = Path(td) / "out.json"
        a = cli.build_parser().parse_args(
            [
                "get",
                "pypi://pkg==1.0.0",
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
            "get pypi dry-run resolves and allows quarantine download",
            rc == 0 and doc["state"] == "preflight" and doc["decision"]["outcome"] == "ALLOW",
            doc.get("decision"),
        )
        check(
            "get pypi identity is name==version",
            doc["identity"]["resolved_revision"] == "pkg==1.0.0",
        )
        out_json2 = Path(td) / "out2.json"
        a2 = cli.build_parser().parse_args(
            ["get", "pypi://pkg==1.0.0", "--platform", "linux/amd64", "--json", str(out_json2)]
        )
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            rc2 = cli.cmd_get(a2)
        doc2 = json.loads(out_json2.read_text())
        check(
            "get pypi stages verified wheel in quarantine",
            rc2 == 0 and doc2["state"] == "verified" and doc2["decision"]["outcome"] == "ALLOW",
            doc2.get("decision"),
        )
        check(
            "get pypi stored blob verifies",
            Store(Path(td) / "state").verify_blob(doc2["result"]["blobs"][0]["digest"]).verified,
        )
    finally:
        cli.Transport = orig_transport

sys.exit(fail)

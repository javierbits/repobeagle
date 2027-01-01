#!/usr/bin/env python3
"""T19: npm resolution, integrity, tarball reconciliation, offline set and runner binding."""

import base64
import hashlib
import io
import json
import os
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
import repobeagle.transport as transport_mod
from repobeagle.budgets import Budget
from repobeagle.store import Store

fail = 0


def check(name, ok, detail=""):
    global fail
    print(("PASS " if ok else "FAIL ") + name + (f" — {detail}" if detail and not ok else ""))
    if not ok:
        fail = 1


def sri(data: bytes) -> str:
    return "sha512-" + base64.b64encode(hashlib.sha512(data).digest()).decode()


def make_tgz(package_json: dict, extra: dict[str, bytes] | None = None) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        data = json.dumps(package_json).encode()
        ti = tarfile.TarInfo("package/package.json")
        ti.size = len(data)
        tf.addfile(ti, io.BytesIO(data))
        for name, payload in (extra or {}).items():
            ti = tarfile.TarInfo("package/" + name)
            ti.size = len(payload)
            tf.addfile(ti, io.BytesIO(payload))
    return buf.getvalue()


# URI parsing
ref = npm.parse_npm_uri("npm://cowsay@1.2.3")
check("unscoped npm URI parsed", ref.name == "cowsay" and ref.spec == "1.2.3")
ref = npm.parse_npm_uri("npm://@scope/pkg@^2.0.0")
check("scoped npm URI parsed", ref.name == "@scope/pkg" and ref.spec == "^2.0.0")
ref = npm.parse_npm_uri("npm://@scope/pkg")
check("scoped npm default tag", ref.name == "@scope/pkg" and ref.spec == "latest")
for bad in ("npm://", "npm://@scope", "npm://a/b/c", "pkg://x", "npm://../x"):
    try:
        npm.parse_npm_uri(bad)
        check(f"invalid npm URI rejected {bad}", False)
    except dep.DependencyError:
        check(f"invalid npm URI rejected {bad}", True)

# packument fixtures and SRI conversion
payload_1 = make_tgz(
    {
        "name": "pkg",
        "version": "1.0.0",
        "scripts": {"postinstall": "node x.js"},
        "bin": {"pkg": "bin/pkg.js"},
        "dependencies": {"left-pad": "^1.0.0"},
        "optionalDependencies": {"darwin-only": "^1.0.0"},
        "peerDependencies": {"react": ">=18"},
        "bundledDependencies": ["bundled-dep"],
    }
)
payload_11 = make_tgz({"name": "pkg", "version": "1.1.0", "dependencies": {"left-pad": "^1.0.0"}})
lp_payload = make_tgz({"name": "left-pad", "version": "1.3.0"})
pkg_1 = {
    "name": "pkg",
    "version": "1.0.0",
    "dist": {
        "tarball": "https://registry.npmjs.org/pkg/-/pkg-1.0.0.tgz",
        "integrity": sri(payload_1),
    },
    "scripts": {"postinstall": "node x.js"},
    "bin": {"pkg": "bin/pkg.js"},
    "dependencies": {"left-pad": "^1.0.0"},
    "optionalDependencies": {"darwin-only": "^1.0.0"},
    "peerDependencies": {"react": ">=18"},
    "bundledDependencies": ["bundled-dep"],
}
pkg_11 = {
    "name": "pkg",
    "version": "1.1.0",
    "dist": {
        "tarball": "https://registry.npmjs.org/pkg/-/pkg-1.1.0.tgz",
        "integrity": sri(payload_11),
    },
    "dependencies": {"left-pad": "^1.0.0"},
}
darwin_pkg = {
    "name": "darwin-only",
    "version": "1.0.0",
    "os": ["darwin"],
    "dist": {
        "tarball": "https://registry.npmjs.org/darwin-only/-/darwin-only-1.0.0.tgz",
        "integrity": sri(b"darwin"),
    },
}
left_pad = {
    "name": "left-pad",
    "version": "1.3.0",
    "dist": {
        "tarball": "https://registry.npmjs.org/left-pad/-/left-pad-1.3.0.tgz",
        "integrity": sri(lp_payload),
    },
}
react_pkg = {
    "name": "react",
    "version": "18.2.0",
    "dist": {
        "tarball": "https://registry.npmjs.org/react/-/react-18.2.0.tgz",
        "integrity": sri(b"react"),
    },
}
bundled_pkg = {
    "name": "bundled-dep",
    "version": "1.0.0",
    "dist": {
        "tarball": "https://registry.npmjs.org/bundled-dep/-/bundled-dep-1.0.0.tgz",
        "integrity": sri(b"bundled"),
    },
}
packuments = {
    "pkg": {
        "name": "pkg",
        "dist-tags": {"latest": "1.1.0"},
        "versions": {"1.0.0": pkg_1, "1.1.0": pkg_11},
    },
    "left-pad": {
        "name": "left-pad",
        "dist-tags": {"latest": "1.3.0"},
        "versions": {"1.3.0": left_pad},
    },
    "react": {
        "name": "react",
        "dist-tags": {"latest": "18.2.0"},
        "versions": {"18.2.0": react_pkg},
    },
    "darwin-only": {
        "name": "darwin-only",
        "dist-tags": {"latest": "1.0.0"},
        "versions": {"1.0.0": darwin_pkg},
    },
    "bundled-dep": {
        "name": "bundled-dep",
        "dist-tags": {"latest": "1.0.0"},
        "versions": {"1.0.0": bundled_pkg},
    },
}
tarballs = {
    "https://registry.npmjs.org/pkg/-/pkg-1.0.0.tgz": payload_1,
    "https://registry.npmjs.org/pkg/-/pkg-1.1.0.tgz": payload_11,
    "https://registry.npmjs.org/left-pad/-/left-pad-1.3.0.tgz": lp_payload,
    "https://registry.npmjs.org/react/-/react-18.2.0.tgz": b"react",
    "https://registry.npmjs.org/darwin-only/-/darwin-only-1.0.0.tgz": b"darwin",
    "https://registry.npmjs.org/bundled-dep/-/bundled-dep-1.0.0.tgz": b"bundled",
}


class FakeHttp:
    def __init__(self, packuments=None, tarballs=None):
        self.packuments = packuments or {}
        self.tarballs = tarballs or {}
        self.fetched = []
        self.payloads = []

    def fetch_json(self, url, max_bytes=0):
        name = url.rsplit("/", 1)[-1]
        if name in self.packuments:
            return self.packuments[name]
        raise transport_mod.TransportError("http_error", f"404 {url}", status=404)

    def fetch(self, url, **kwargs):
        self.payloads.append(url)
        if url not in self.tarballs:
            raise transport_mod.TransportError("http_error", f"404 {url}", status=404)
        data = self.tarballs[url]
        return transport_mod.Response(200, {}, data, url, len(data))

    def request(self, url, headers=None, timeout=30):
        return self.fetch(url)


fake_http = FakeHttp(packuments, tarballs)

# resolution: exact, tag, caret range; optional platform component skipped
res_exact, _ = npm.resolve_npm(
    "npm://pkg@1.0.0", registry=npm.NpmRegistry(fake_http), platform="linux/amd64"
)
root = next(d for d in res_exact.distributions if d.name == "pkg")
check("exact npm version resolved", root.version == "1.0.0")
check(
    "lifecycle hooks, bins, bundled and peer recorded",
    root.metadata["lifecycle_hooks"] == ["postinstall"]
    and root.metadata["bin"] == {"pkg": "bin/pkg.js"}
    and root.metadata["bundled"] == ["bundled-dep"]
    and any(d.peer for d in root.dependencies),
)
check(
    "npm digest converted from SRI to typed hex",
    root.digest.startswith("sha512:") and len(root.digest.split(":")[1]) == 128,
)
names = {d.name for d in res_exact.distributions}
check("transitive dependency resolved", "left-pad" in names)
check(
    "optional darwin-only component skipped on linux",
    "darwin-only" not in names
    and any(o["requirement"]["name"] == "darwin-only" for o in res_exact.optional_skipped),
)
res_tag, _ = npm.resolve_npm(
    "npm://pkg", registry=npm.NpmRegistry(fake_http), platform="linux/amd64"
)
check(
    "dist-tag latest resolved",
    next(d for d in res_tag.distributions if d.name == "pkg").version == "1.1.0",
)
res_caret, _ = npm.resolve_npm(
    "npm://pkg@^1.0.0", registry=npm.NpmRegistry(fake_http), platform="linux/amd64"
)
check(
    "semver caret selects highest matching",
    next(d for d in res_caret.distributions if d.name == "pkg").version == "1.1.0",
)

# lockfile integrity drift and missing integrity
ref_npm = npm.parse_npm_uri("npm://pkg@1.0.0")
dist1 = npm.distribution_from_packument(
    "pkg", "1.0.0", pkg_1, registry=npm.DEFAULT_REGISTRY, platform=dep.Platform.parse("linux/amd64")
)
man_ok = npm.npm_manifest(ref_npm, dist1, lockfile_integrity=sri(payload_1))
check(
    "matching lockfile integrity accepted",
    not man_ok.unresolved and man_ok.entries[0].digest == dist1.digest,
)
man_drift = npm.npm_manifest(ref_npm, dist1, lockfile_integrity=sri(b"different"))
check(
    "lockfile integrity drift unresolved",
    any("lockfile integrity" in u.reason for u in man_drift.unresolved),
)
no_integrity_pkg = {
    "name": "noint",
    "version": "1.0.0",
    "dist": {"tarball": "https://registry.npmjs.org/noint/-/noint-1.0.0.tgz"},
}
no_int = npm.distribution_from_packument("noint", "1.0.0", no_integrity_pkg)
check(
    "missing integrity is explicit",
    any(
        "missing distribution integrity" in u.reason
        for u in npm.npm_manifest(npm.parse_npm_uri("npm://noint"), no_int).unresolved
    ),
)

# tarball reconciliation: matching vs altered hook / undeclared dependency
with tempfile.TemporaryDirectory() as td:
    td = Path(td)
    good_tgz = td / "pkg-1.0.0.tgz"
    good_tgz.write_bytes(payload_1)
    rec = npm.reconcile_tarball(dist1, good_tgz)
    check("matching tarball reconciles with registry metadata", rec["ok"], rec)
    altered = dict(pkg_1)
    altered["scripts"] = {"postinstall": "node x.js", "preinstall": "curl evil"}
    altered["dependencies"] = {"left-pad": "^1.0.0", "undeclared": "^1"}
    bad_tgz = td / "pkg-bad.tgz"
    bad_tgz.write_bytes(make_tgz(altered))
    rec_bad = npm.reconcile_tarball(dist1, bad_tgz)
    check(
        "altered hook and undeclared dependency detected",
        not rec_bad["ok"]
        and any(m["field"] == "lifecycle_hooks" for m in rec_bad["mismatches"])
        and any(m["field"] == "dependencies" for m in rec_bad["mismatches"]),
    )

    # offline set stages verified tarballs with scripts disabled
    store = Store(td / "state")
    off = npm.prepare_offline_npm(res_exact, store, fake_http, budget=Budget.create())
    check(
        "offline set stages verified tarballs",
        off["ok"] and off["scripts_disabled"] is True and len(off["distributions"]) >= 2,
        off,
    )
    check(
        "offline blobs verify",
        all(store.verify_blob(x["digest"]).verified for x in off["distributions"]),
    )
    bad_http = FakeHttp(
        packuments, {**tarballs, "https://registry.npmjs.org/pkg/-/pkg-1.0.0.tgz": b"tampered"}
    )
    off_bad = npm.prepare_offline_npm(res_exact, Store(td / "state2"), bad_http)
    check("altered tarball bytes refused in offline set", off_bad["missing"] and not off_bad["ok"])

# runner bindings: named managers supported/refused without launching
offline_set = {
    "distributions": [
        {
            "name": "cowsay",
            "version": "1.0.0",
            "digest": "sha512:" + "a" * 128,
            "bin_path": "/state/pkg/bin/cowsay",
        }
    ]
}
b = npm.describe_npm_binding("npx", ["-y", "cowsay@1.0.0", "hello"], offline_set)
check(
    "npx binding supported with exact sealed bin argv",
    b["supported"]
    and b["argv"] == ["node", "/state/pkg/bin/cowsay", "hello"]
    and b["env"]["npm_config_offline"] == "true",
    b,
)
for cmd, argv in (("pnpm", ["dlx", "cowsay"]), ("yarn", ["dlx", "cowsay"]), ("bunx", ["cowsay"])):
    rb = npm.describe_npm_binding(cmd, argv, offline_set)
    check(
        f"{cmd} binding refused/advisory when it can re-resolve",
        not rb["supported"] and rb.get("advisory") is True,
    )
check(
    "npx refuses package not in sealed set",
    not npm.describe_npm_binding("npx", ["-y", "other"], offline_set)["supported"],
)
runner = RecordingRunner()
binding = npm.describe_npm_binding("npx", ["-y", "cowsay", "hi"], offline_set)
if not binding["supported"]:
    runner(binding.get("argv", []))
check("unsupported binding launches no subprocess", runner.launches == [])

# CLI get npm:// vertical integration with fake transport
with tempfile.TemporaryDirectory() as td:
    os.environ["BEAGLE_STATE_HOME"] = str(Path(td) / "state")
    os.environ["XDG_CONFIG_HOME"] = str(Path(td) / "config")
    orig_transport = cli.Transport
    dry_transport = FakeHttp(packuments, tarballs)
    cli.Transport = lambda **kw: dry_transport
    try:
        out_json = Path(td) / "out.json"
        a = cli.build_parser().parse_args(
            ["get", "npm://pkg@1.0.0", "--dry-run", "--json", str(out_json)]
        )
        import contextlib

        buf = io.StringIO()
        with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(io.StringIO()):
            rc = cli.cmd_get(a)
        doc = json.loads(out_json.read_text())
        check(
            "get npm dry-run resolves and allows quarantine download",
            rc == 0 and doc["decision"]["outcome"] == "ALLOW" and doc["state"] == "preflight",
            doc.get("decision"),
        )
        check(
            "get npm dry-run transfers no tarball payload",
            dry_transport.payloads == [],
            dry_transport.payloads,
        )
        check(
            "get npm identity is name@version", doc["identity"]["resolved_revision"] == "pkg@1.0.0"
        )
        out_json2 = Path(td) / "out2.json"
        a2 = cli.build_parser().parse_args(["get", "npm://pkg@1.0.0", "--json", str(out_json2)])
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            rc2 = cli.cmd_get(a2)
        doc2 = json.loads(out_json2.read_text())
        check(
            "get npm stages verified tarball in quarantine",
            rc2 == 0 and doc2["state"] == "verified" and doc2["decision"]["outcome"] == "ALLOW",
            doc2.get("decision"),
        )
        check(
            "get npm stored blob privately",
            Store(Path(td) / "state").verify_blob(doc2["result"]["blobs"][0]["digest"]).verified,
        )
    finally:
        cli.Transport = orig_transport

sys.exit(fail)

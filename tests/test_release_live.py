"""Opt-in public reads. No credentials, promotion, installation or execution."""

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


@unittest.skipUnless(os.getenv("BEAGLE_LIVE_PUBLIC") == "1", "public network opt-in")
class PublicAcquisition(unittest.TestCase):
    def test_public(self):
        for target in (
            "git://github.com/octocat/Hello-World",
            "hf://google-bert/bert-base-uncased",
            "npm://is-number@7.0.0",
            "pypi://idna==3.10",
            "cargo://itoa@=1.0.15",
            "oci://registry-1.docker.io/library/hello-world:latest",
        ):
            with self.subTest(target=target), tempfile.TemporaryDirectory() as home:
                report = Path(home) / "report.json"
                cmd = [
                    sys.executable,
                    str(ROOT / "repobeagle.py"),
                    "get",
                    target,
                    "--max-bytes",
                    "8388608",
                    "--json",
                    str(report),
                ]
                if target.startswith("hf:"):
                    cmd.extend(["--select", "config.json"])
                result = subprocess.run(
                    cmd,
                    cwd=home,
                    capture_output=True,
                    timeout=90,
                    env={"HOME": home, "PATH": os.defpath},
                )
                self.assertTrue(report.exists(), result.stderr[-500:])
                doc = json.loads(report.read_bytes())
                evidence = doc["result"]
                self.assertEqual(evidence["state"], "verified", evidence["gaps"])
                self.assertTrue(evidence["blobs"])
                self.assertTrue(all(b["verified"] for b in evidence["blobs"]))


@unittest.skipUnless(os.getenv("BEAGLE_LIVE_ISOLATION") == "1", "isolated worker opt-in")
class IsolatedWorker(unittest.TestCase):
    def test_isolated_package_protocol(self):
        """Use only the two literal, inert stubs below. No registry or project code."""
        import hashlib
        from types import SimpleNamespace

        sys.path.insert(0, str(ROOT))
        from repobeagle import cli, isolated_run
        from repobeagle.scanners import detect_isolation_runtime

        iso = detect_isolation_runtime()
        if not iso["supported"]:
            self.skipTest(iso["reason"])
        for ecosystem, source in (
            ("npm", b"console.log(process.argv[2])"),
            ("pypi", b"import sys;print(sys.argv[1])"),
        ):
            with self.subTest(ecosystem=ecosystem), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                site = root / "site"
                site.mkdir()
                entry = (
                    (site / "node_modules" / "demo" / "main.js")
                    if ecosystem == "npm"
                    else root / "bin" / "demo"
                )
                entry.parent.mkdir(parents=True)
                entry.write_bytes(source)
                digest = "sha256:" + hashlib.sha256(source).hexdigest()
                bins = {"demo": str(entry)}
                private = {
                    "site_dir": str(site),
                    "bins": bins,
                    "distributions": [{"digest": digest, "bins": bins}],
                }
                sealed = {"digest": digest, "private_env": private, "offline_set": private}
                binding = {
                    "argv": [
                        "node" if ecosystem == "npm" else "python3",
                        str(entry),
                        "worker test",
                    ],
                    "supported": True,
                    "allowed": True,
                }
                evidence = cli._inspect_package_runtime(
                    SimpleNamespace(events=[]), ecosystem, private, None, digest
                )
                snap = isolated_run.prepare(
                    ecosystem, sealed, binding, iso, evidence["environment_digest"]
                )
                decision = SimpleNamespace(
                    outcome="ALLOW",
                    subject_digest=digest,
                    action="execute",
                    policy_digest="fixture",
                )
                result = isolated_run.launch(snap, decision, lambda *_: "")
                self.assertEqual(result["exit_code"], 0)
                self.assertEqual(result["output"], "worker test\n")

    def test_worker(self):
        sys.path.insert(0, str(ROOT))
        from repobeagle.scanners import detect_isolation_runtime, run_trace

        iso = detect_isolation_runtime()
        if not iso["supported"]:
            self.skipTest(iso["reason"])
        self.assertTrue(iso["image"].endswith("@" + iso["image_digest"]))
        with tempfile.TemporaryDirectory() as tmp:
            src = Path(tmp) / "src"
            src.mkdir()
            (src / "package.json").write_text(json.dumps({"scripts": {"install": "/bin/true"}}))
            _, info = run_trace(src, Path(tmp) / "out", timeout=60, isolation=iso)
            self.assertTrue(info["instrumentation_complete"], info)
            self.assertTrue(info["states"]["cleanup_verified"])


if __name__ == "__main__":
    unittest.main()

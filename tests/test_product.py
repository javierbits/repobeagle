"""Offline product regressions. All package launches use mocked workers."""

import contextlib
import hashlib
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from repobeagle import cli, index, isolated_run, product, report, scanners
from repobeagle.local_inventory import LocalInventory
from repobeagle.store import IntegrityError, Store


class Product(unittest.TestCase):
    def setUp(self):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        self.root = Path(td.name)

    def test_inventory(self):
        inv = LocalInventory(self.root / "state" / "db")
        self.assertEqual(product.status(inv)["total"], 0)
        f = self.root / "data"
        f.write_bytes(b"a")
        inv.import_file(f, ecosystem="npm", current_action="ALLOW")
        self.assertEqual(product.status(inv, True)["attention"], [])
        f.write_bytes(b"b")
        self.assertIn("modified", product.status(inv, True)["attention"][0]["reasons"])
        f.unlink()
        self.assertIn("missing", product.status(inv, True)["attention"][0]["reasons"])

    def test_status_restrictions(self):
        inv = LocalInventory(self.root / "state" / "db")
        for action in ("REVIEW", "BLOCK", "ALLOW"):
            path = self.root / ("private-" + action)
            path.write_text(action)
            inv.import_file(path, current_action=action, package_name="demo", next_review_at=1)
        doc = product.status(inv)
        self.assertEqual(doc["attention"][0]["outcome"], "BLOCK")
        self.assertIn("review due", doc["attention"][2]["reasons"])
        self.assertNotIn(str(self.root), json.dumps(doc))
        self.assertTrue(
            all(x["next"].startswith("repobeagle inventory show") for x in doc["attention"])
        )

    def test_guard(self):
        for command in [
            "npx foo",
            "git clone url",
            "echo ok && uvx foo",
            "npm install a",
            "hf download a/b",
            "docker pull a",
            "repobeagle run --consumer -- npx a; pip install b",
        ]:
            self.assertTrue(product.held(command), command)
        self.assertFalse(product.held("repobeagle run --consumer -- npx foo"))
        self.assertFalse(product.held("git status"))
        for host in ("codex", "claude"):
            self.assertEqual(
                product.hook_response(host, {})["hookSpecificOutput"]["permissionDecision"], "deny"
            )
            self.assertEqual(product.hook_response(host, {"tool_input": {"command": "ls"}}), {})
        self.assertTrue(product.hook_response("openclaw", {"command": "npx test"})["block"])
        self.assertEqual(product.hook_response("cursor", None)["permission"], "deny")
        out = self.root / "out"
        a = SimpleNamespace(out=out, hook=None)
        with (
            patch.object(product.shutil, "which", return_value="/trusted path/bin"),
            contextlib.redirect_stdout(io.StringIO()),
            contextlib.redirect_stderr(io.StringIO()),
        ):
            self.assertEqual(product.cmd_protect(a), 0)
            self.assertEqual(product.cmd_protect(a), 1)
        self.assertIn("'/trusted path/bin'", (out / "codex.json").read_text())

    def test_github_template(self):
        try:
            import yaml
        except ImportError:
            self.skipTest("workflow validation needs PyYAML")
        workflow = yaml.safe_load(product.GITHUB_WORKFLOW)
        self.assertEqual(workflow["permissions"], {"contents": "read"})
        steps = workflow["jobs"]["assess"]["steps"]
        self.assertFalse(steps[0]["with"]["persist-credentials"])
        self.assertFalse(steps[2]["with"]["persist-credentials"])
        script = steps[-1]["run"].replace(
            "--no-color", "--no-color --no-docker --no-trust --no-osv"
        )
        env = dict(
            os.environ,
            GITHUB_WORKSPACE=str(self.root),
            RUNNER_TEMP=str(self.root),
            GITHUB_STEP_SUMMARY=str(self.root / "summary"),
        )
        candidate = self.root / "candidate"
        candidate.symlink_to(ROOT / "tests/fixtures/control-clean")
        for action, expected in (("open", 0), ("install", 1)):
            result = subprocess.run(
                ["bash", "-c", script],
                env={**env, "REQUESTED_ACTION": action},
                cwd=ROOT,
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(result.returncode, expected, result.stderr)
        self.assertIn("open ALLOW", (self.root / "summary").read_text())

    def test_package_capability_policy(self):
        digest = "sha256:" + "a" * 64
        staged = SimpleNamespace(events=[])
        cli._record_event(
            staged,
            "capability_analysis",
            True,
            {"artifact_digest": digest, "capabilities": ["process_exec"]},
        )
        facts = cli._runner_decision_facts(
            {"staged": staged, "digest": digest},
            {},
            {"meta": {"capabilities": {"network": [{"value": "sample.invalid"}]}}},
        )
        self.assertEqual(facts["capabilities"], ["network:sample.invalid", "process_exec"])
        outcome = cli.decide(
            "execute", {"digest": digest}, facts, {"allowed_capabilities": []}, None
        )
        self.assertEqual(outcome.outcome, "BLOCK")

    def test_import_context(self):
        hit = {"RuleID": "generic-api-key", "StartLine": 1, "EndLine": 1}
        f = self.root / "model.py"
        f.write_text("   >>> from transformers import AutoTokenizer, Lfm3ForCausalLM\n")
        self.assertTrue(scanners._import_example(self.root, f.name, hit))
        f.write_text('   >>> from transformers import AutoTokenizer, Example # token="example"\n')
        self.assertFalse(scanners._import_example(self.root, f.name, hit))
        f.write_text('token = "synthetic fixture"')
        self.assertFalse(scanners._import_example(self.root, f.name, hit))

    def test_sha512_reuse(self):
        store = Store(self.root / "store")
        blob = store.put_bytes(b"package", algorithm="sha512")
        self.assertEqual(store.put_bytes(b"package", algorithm="sha512").digest, blob.digest)
        store.blob_path(blob.digest).write_bytes(b"changed")
        with self.assertRaises(IntegrityError):
            store.put_bytes(b"package", algorithm="sha512")

    def test_offline_mismatch(self):
        resolution = SimpleNamespace(
            digest=lambda: "lock",
            distributions=[SimpleNamespace(name="x", version="1", digest="d")],
        )
        for rows in ([], [{"name": "x", "version": "2", "digest": "d"}]):
            with self.assertRaises(ValueError):
                cli._verify_runner_closure(
                    "npm",
                    resolution,
                    {"ok": True, "lock_digest": "lock", "distributions": rows},
                    None,
                )

    def test_worker(self):
        compile(isolated_run.WORKER, "worker", "exec")
        iso = {"supported": True, "image": "trusted@sha256:" + "a" * 64, "runtime": "runsc"}
        root = self.root / "private"
        site = root / "site"
        entry = site / "node_modules" / "test" / "cli.js"
        entry.parent.mkdir(parents=True)
        entry.write_bytes(b"// inert")
        digest = "sha256:" + hashlib.sha256(b"source").hexdigest()
        private = {
            "site_dir": str(site),
            "distributions": [{"digest": digest, "bins": {"test": str(entry)}}],
        }
        sealed = {"digest": digest, "offline_set": private}
        binding = {"argv": ["node", str(entry), "a b"], "allowed": True, "supported": True}
        ev = cli._inspect_package_runtime(SimpleNamespace(events=[]), "npm", private, None, digest)
        expected = ev["environment_digest"]
        snapshot = isolated_run.prepare("npm", sealed, binding, iso, expected)
        self.assertEqual(json.loads(snapshot.payload)["args"], ["a b"])
        decision = SimpleNamespace(
            outcome="ALLOW", subject_digest=digest, action="execute", policy_digest="p"
        )
        with patch.object(
            subprocess, "run", return_value=SimpleNamespace(returncode=0, stdout=b'{"exit_code":0}')
        ) as run:
            with self.assertRaises(ValueError):
                isolated_run.launch(snapshot, decision, lambda *_: "revoked")
            run.assert_not_called()
            result = isolated_run.launch(snapshot, decision, lambda *_: "")
            self.assertEqual(result["exit_code"], 0)
            cmd = run.call_args.args[0]
            self.assertIn("--network=none", cmd)
            self.assertIn("--pull=never", cmd)
            self.assertNotIn(str(entry), str(cmd))
            self.assertEqual(run.call_args.kwargs["input"], snapshot.payload)
        entry.write_bytes(b"changed")
        with self.assertRaises(ValueError):
            isolated_run.prepare("npm", sealed, binding, iso, expected)
        with self.assertRaises(ValueError):
            isolated_run.prepare("npm", sealed, binding, {**iso, "runtime": "runc"}, expected)

    def test_worker_protocol(self):
        # Exercise only our own constant Python stub, without a package or registry.
        import base64

        wire = json.dumps(
            {
                "files": [
                    ["bin/test", base64.b64encode(b"import sys; print(sys.argv[1])").decode()]
                ],
                "entry": "bin/test",
                "args": ["one argument"],
                "ecosystem": "pypi",
            }
        ).encode()
        cmd = [
            sys.executable,
            "-I",
            "-S",
            "-c",
            isolated_run.WORKER,
            hashlib.sha256(wire).hexdigest(),
        ]
        r = subprocess.run(cmd, input=wire, capture_output=True, timeout=10)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(json.loads(r.stdout)["output"], "one argument\n")
        r = subprocess.run(cmd, input=wire + b" ", capture_output=True, timeout=10)
        self.assertEqual(r.returncode, 120)

    def test_report_and_history(self):
        old = {"findings": []}
        new = {"findings": [{"rule": "<new>"}], "meta": {"coverage": {"bytes_scanned_pct": 0}}}
        summary = index._revision_summary(new, old)
        self.assertIn("&lt;new&gt;", summary)
        self.assertIn("coverage 0%", summary)
        self.assertIn("comparison unavailable", summary)
        for fixture, outcome in (("trap-npm", "BLOCK"), ("control-oversize-only", "INSUFFICIENT")):
            dest = self.root / "report.json"
            r = subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "repobeagle",
                    "scan",
                    "tests/fixtures/" + fixture,
                    "--consumer",
                    "--action",
                    "install",
                    "--no-osv",
                    "--no-trust",
                    "--no-color",
                    "--no-docker",
                    "--json",
                    str(dest),
                ],
                cwd=ROOT,
                text=True,
                capture_output=True,
                timeout=60,
            )
            doc = json.loads(dest.read_bytes())
            heading = "INSTALL · " + outcome
            marker = (
                "BLOCK INSTALLATION"
                if outcome == "BLOCK"
                else "INSUFFICIENT EVIDENCE FOR INSTALLATION"
            )
            self.assertLess(r.stdout.index(marker), r.stdout.index("VERDICT:"))
            self.assertIn(heading, report.html_report(doc))
            self.assertIn(heading, report.markdown_report(doc))
            if outcome == "BLOCK":
                self.assertIn("package.json:8 invokes [declared]", r.stdout)
                self.assertIn("scripts/setup.js:5 reads [inferred]", r.stdout)
            else:
                self.assertIn("No source files inspected", r.stdout)


if __name__ == "__main__":
    unittest.main()

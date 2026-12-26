"""Offline product regressions. All package launches use mocked workers."""

import contextlib
import hashlib
import io
import json
import os
import subprocess
import sys
import tempfile
import types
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
        home = self.root / "home"
        home.mkdir()
        # Never let a developer's own `repobeagle on` state or home config leak into tests.
        env = patch.dict(
            os.environ,
            {"BEAGLE_STATE_HOME": str(self.root / "beagle-state"), "HOME": str(home)},
        )
        env.start()
        self.addCleanup(env.stop)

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

    def test_status_observations(self):
        from repobeagle import observations as obsmod

        def exit_code(db):
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                rc = product.cmd_status(SimpleNamespace(db=str(db), check=False, json=False))
            return rc, out.getvalue()

        inv = LocalInventory(self.root / "state" / "obs1.sqlite3")
        obsmod.record_observation(
            inv,
            kind="package",
            locator="npm:demo@1.0.0",
            digest="sha256:" + "a" * 64,
            digest_kind="package-tree",
            verdict="YELLOW",
            outcome="INSUFFICIENT",
            complete=True,
            now=100.0,
        )
        doc = product.status(inv)
        rc, text = exit_code(inv.path)
        self.assertEqual(doc["observations"]["total"], 1)
        self.assertEqual(doc["observations"]["by_kind"], {"package": 1})
        self.assertEqual(doc["observation_attention"], [])
        self.assertEqual(rc, 0)
        self.assertIn("Observations · 1", text)

        # A new digest for the same locator is changed attention.
        obsmod.record_observation(
            inv,
            kind="package",
            locator="npm:demo@1.0.0",
            digest="sha256:" + "b" * 64,
            digest_kind="package-tree",
            verdict="YELLOW",
            outcome="INSUFFICIENT",
            complete=True,
            now=200.0,
        )
        doc = product.status(inv)
        rc, _ = exit_code(inv.path)
        self.assertEqual(rc, 1)
        self.assertTrue(
            any(
                row["locator"] == "npm:demo@1.0.0" and "changed" in row["reasons"]
                for row in doc["observation_attention"]
            )
        )

        # Approving the current digest resolves the attention and status exit.
        obsmod.record_approval(
            inv,
            kind="package",
            locator="npm:demo@1.0.0",
            digest="sha256:" + "b" * 64,
            basis="operator",
        )
        approved = obsmod.get_observation(inv, "package", "npm:demo@1.0.0") or {}
        doc = product.status(inv)
        rc, _ = exit_code(inv.path)
        self.assertEqual(approved.get("change_state"), "unchanged")
        self.assertEqual(doc["observation_attention"], [])
        self.assertEqual(rc, 0)

        # Missing after approval is attention; missing without approval is not.
        inv2 = LocalInventory(self.root / "state" / "obs2.sqlite3")
        obsmod.record_observation(
            inv2,
            kind="weight",
            locator="/tmp/model.gguf",
            digest="sha256:" + "c" * 64,
            digest_kind="file",
            verdict="YELLOW",
            outcome="INSUFFICIENT",
            complete=True,
            now=100.0,
        )
        obsmod.record_approval(
            inv2,
            kind="weight",
            locator="/tmp/model.gguf",
            digest="sha256:" + "c" * 64,
            basis="pin",
            now=110.0,
        )
        obsmod.mark_missing(inv2, kind="weight", locator="/tmp/model.gguf")
        doc2 = product.status(inv2)
        rc2, _ = exit_code(inv2.path)
        self.assertEqual(rc2, 1)
        self.assertEqual(doc2["observation_attention"][0]["reasons"], ["missing after approval"])

        inv_missing = LocalInventory(self.root / "state" / "obs4.sqlite3")
        obsmod.record_observation(
            inv_missing,
            kind="weight",
            locator="/tmp/unapproved.gguf",
            digest="sha256:" + "e" * 64,
            digest_kind="file",
            verdict="YELLOW",
            outcome="INSUFFICIENT",
            complete=True,
            now=100.0,
        )
        obsmod.mark_missing(inv_missing, kind="weight", locator="/tmp/unapproved.gguf")
        doc_missing = product.status(inv_missing)
        rc_missing, _ = exit_code(inv_missing.path)
        self.assertEqual(doc_missing["observation_attention"], [])
        self.assertEqual(rc_missing, 0)

        # BLOCK outcome is attention.
        inv3 = LocalInventory(self.root / "state" / "obs3.sqlite3")
        obsmod.record_observation(
            inv3,
            kind="skill",
            locator="/tmp/skill",
            digest="sha256:" + "d" * 64,
            digest_kind="skill-tree",
            verdict="RED",
            outcome="BLOCK",
            complete=True,
            now=100.0,
        )
        doc3 = product.status(inv3)
        rc3, _ = exit_code(inv3.path)
        self.assertEqual(rc3, 1)
        self.assertIn("blocked", doc3["observation_attention"][0]["reasons"])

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

    def _fake_shims(self, **attrs):
        module = types.ModuleType("repobeagle.shims")
        for key, value in attrs.items():
            setattr(module, key, value)
        return module

    def test_on_off_parsers(self):
        parser = cli.build_parser()
        args = parser.parse_args(
            [
                "on",
                "--dry-run",
                "--no-shell",
                "--no-hooks",
                "--client",
                "claude",
                "--client",
                "all",
                "--strict",
                "--json",
            ]
        )
        self.assertIs(args.product_command, product.cmd_on)
        on_opts = {
            "dry_run": True,
            "no_shell": True,
            "no_hooks": True,
            "client": ["claude", "all"],
            "strict": True,
            "json": True,
        }
        self.assertEqual(product._shim_opts(args), on_opts)
        calls = []
        fake = self._fake_shims(
            turn_on=lambda opts: calls.append(("on", opts)) or 1,
            turn_off=lambda opts: calls.append(("off", opts)) or 0,
        )
        with patch.dict(sys.modules, {"repobeagle.shims": fake}):
            self.assertEqual(args.product_command(args), 1)
            off = parser.parse_args(["off", "--json"])
            self.assertIs(off.product_command, product.cmd_off)
            self.assertEqual(off.product_command(off), 0)
        self.assertEqual(
            calls,
            [
                ("on", on_opts),
                (
                    "off",
                    {
                        "dry_run": False,
                        "no_shell": False,
                        "no_hooks": False,
                        "client": [],
                        "strict": False,
                        "json": True,
                    },
                ),
            ],
        )
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            parser.parse_args(["on", "--client", "bogus"])
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            parser.parse_args(["off", "--strict"])

    def test_status_protection(self):
        coverage = {
            "schema": "repobeagle-protection",
            "schema_version": 1,
            "active": True,
            "shims": [],
        }
        fake = self._fake_shims(
            coverage=lambda: coverage,
            render_coverage=lambda doc: f"Protection · active={doc['active']} (fake)",
        )
        args = SimpleNamespace(db=None, check=False, json=True)
        out = io.StringIO()
        with patch.dict(sys.modules, {"repobeagle.shims": fake}):
            with contextlib.redirect_stdout(out):
                self.assertEqual(product.cmd_status(args), 0)
        doc = json.loads(out.getvalue())
        self.assertEqual(doc["protection"], coverage)
        self.assertEqual(doc["total"], 0)
        args = SimpleNamespace(db=None, check=False, json=False)
        out = io.StringIO()
        with patch.dict(sys.modules, {"repobeagle.shims": fake}):
            with contextlib.redirect_stdout(out):
                self.assertEqual(product.cmd_status(args), 0)
        self.assertIn("Protection · active=True (fake)", out.getvalue())

    def test_status_protection_on_inventory_failure(self):
        coverage = {"schema": "repobeagle-protection", "schema_version": 1, "active": False}
        fake = self._fake_shims(
            coverage=lambda: coverage,
            render_coverage=lambda doc: f"Protection · active={doc['active']} (fake)",
        )
        for json_mode in (False, True):
            args = SimpleNamespace(db=None, check=False, json=json_mode)
            out, err = io.StringIO(), io.StringIO()
            with (
                patch.dict(sys.modules, {"repobeagle.shims": fake}),
                patch.object(
                    product, "LocalInventory", side_effect=RuntimeError("inventory exploded")
                ),
                contextlib.redirect_stdout(out),
                contextlib.redirect_stderr(err),
            ):
                self.assertEqual(product.cmd_status(args), 2)
            self.assertIn("inventory exploded", err.getvalue())
            if json_mode:
                doc = json.loads(out.getvalue())
                self.assertEqual(doc["protection"], coverage)
                self.assertIn("inventory exploded", doc["error"])
            else:
                self.assertIn("Protection · active=False (fake)", out.getvalue())

    def test_status_protection_error(self):
        def broken():
            raise RuntimeError("coverage broke")

        fake = self._fake_shims(
            coverage=broken, render_coverage=lambda doc: f"error={doc['error']}"
        )
        args = SimpleNamespace(db=None, check=False, json=True)
        out = io.StringIO()
        with patch.dict(sys.modules, {"repobeagle.shims": fake}):
            with contextlib.redirect_stdout(out):
                self.assertEqual(product.cmd_status(args), 0)
        doc = json.loads(out.getvalue())
        self.assertEqual(doc["protection"], {"active": False, "error": "coverage broke"})

    def _activate_manifest(self):
        from repobeagle import shim_contracts

        shim_contracts.save_manifest(
            shim_contracts.ShimManifest(
                shim_dir=str(shim_contracts.shim_bin_dir()),
                shims={
                    "npx": "/usr/bin/npx",
                    "npm": "/usr/bin/npm",
                    "pip": "/usr/bin/pip",
                    "git": "/usr/bin/git",
                },
            )
        )
        shim_dir = str(shim_contracts.shim_bin_dir())
        old_path = os.environ.get("PATH", "")
        self._path_without_shim = old_path
        if shim_dir not in old_path.split(os.pathsep):
            os.environ["PATH"] = shim_dir + os.pathsep + old_path
            self.addCleanup(os.environ.__setitem__, "PATH", old_path)
        return shim_contracts

    def test_hook_deferral_with_manifest(self):
        from repobeagle import shim_contracts

        self._activate_manifest()

        def claude(command):
            return product.hook_response("claude", {"tool_input": {"command": command}})

        def denied(res):
            return res.get("hookSpecificOutput", {}).get("permissionDecision") == "deny"

        for command in (
            "npx foo",
            "ls && npx foo",
            "docker pull alpine",
            "git status",
            "repobeagle run --consumer -- npx foo",
        ):
            self.assertEqual(claude(command), {}, command)
        self.assertEqual(
            product.hook_response("cursor", {"command": "npx foo"}), {"permission": "allow"}
        )
        self.assertEqual(
            product.hook_response(
                "gemini",
                {"tool_name": "run_shell_command", "tool_input": {"command": "npx foo"}},
            ),
            {"decision": "allow"},
        )
        self.assertEqual(product.hook_response("openclaw", {"command": "npx foo"}), {})
        self.assertEqual(
            product.hook_response(
                "omp", {"tool_name": "bash", "tool_input": {"command": "npx foo"}}
            ),
            {},
        )
        for command in (
            "/usr/bin/npx foo",
            "PATH=/x npx foo",
            "env PATH=/usr/bin npx foo",
            "export PATH=/usr/bin; npx foo",
            "PATH=/usr/bin; npx foo",
            "unset PATH; npx foo",
            "env -i npx foo",
            "env -vi npx foo",
            "exec -c npx foo",
            "command -p npx foo",
            "bash -c 'npx foo'",
            "docker pull x; /usr/bin/npx foo",
            'npx "unterminated',
            "",
        ):
            res = claude(command)
            self.assertTrue(denied(res), (command, res))
        evasion = claude("/usr/bin/npx foo")["hookSpecificOutput"]["permissionDecisionReason"]
        self.assertIn("Direct acquisition held", evasion)
        self.assertIn(str(shim_contracts.shim_bin_dir()), evasion)
        gemini_evasion = product.hook_response(
            "gemini",
            {"tool_name": "run_shell_command", "tool_input": {"command": "/usr/bin/npx foo"}},
        )
        self.assertEqual(gemini_evasion.get("decision"), "deny")
        self.assertIn(str(shim_contracts.shim_bin_dir()), gemini_evasion.get("reason", ""))
        # Without the shim directory first on PATH, bare commands are denied again.
        saved_path = os.environ.get("PATH", "")
        try:
            os.environ["PATH"] = self._path_without_shim
            self.assertTrue(denied(claude("npx foo")))
        finally:
            os.environ["PATH"] = saved_path
        # Removing the manifest restores the original unconditional denial.
        shim_contracts.manifest_path().unlink()
        self.assertTrue(denied(claude("npx foo")))
        self.assertNotIn(
            "Shim directory", claude("npx foo")["hookSpecificOutput"]["permissionDecisionReason"]
        )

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

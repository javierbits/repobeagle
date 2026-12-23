"""Opt-in judge protocol and CLI contract, with an inert loopback endpoint."""

import io
import json
import os
import subprocess
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from repobeagle import cli, judge
from repobeagle.contracts import Decision
from repobeagle.decisions import apply_judge


class JudgeTests(unittest.TestCase):
    def test_only_strengthens_review(self):
        for outcome in ("ALLOW", "BLOCK", "INSUFFICIENT", "REVIEW"):
            initial = Decision("open", outcome)
            if outcome != "REVIEW":
                self.assertEqual(
                    judge.evaluate(None, initial, [{"severity": "high"}])["status"], "skipped"
                )
                self.assertIs(apply_judge(initial, "block"), initial)
            for status in ("allow", "review", "unavailable", "invalid", "skipped"):
                self.assertIs(apply_judge(initial, status), initial)
        self.assertEqual(judge.evaluate(None, initial, [])["status"], "skipped")
        self.assertEqual(initial.outcome, "REVIEW")

    def test_private_input(self):
        findings = [
            {
                "severity": "medium",
                "file": "private",
                "title": "private",
                "snippet": "private",
                "meaning": "raw finding text",
                "command": "rm -rf /private",
                "rule": "private",
            },
            {"severity": "high", "rule": "dependency-confusion", "suppressed": True},
        ]
        evidence = judge._evidence("open", findings)
        self.assertEqual(
            evidence["signals"],
            [
                {
                    "rule": "other",
                    "severity": "medium",
                    "category": "other",
                    "meaning": "Unregistered rule identifier.",
                    "count": 1,
                }
            ],
        )
        self.assertEqual(evidence["action"], "open")
        self.assertEqual(evidence["action_category"], "workspace")
        self.assertIn("Intended action", evidence["action_meaning"])
        self.assertIn("REVIEW means", evidence["action_meaning"])
        self.assertNotIn("private", json.dumps(evidence))
        self.assertNotIn("rm -rf", json.dumps(evidence))
        self.assertNotIn("raw finding text", json.dumps(evidence))

    def test_static_rule_context_and_unknown_action(self):
        evidence = judge._evidence(
            "/private/secret-command",
            [{"severity": "medium", "rule": "dependency-confusion", "count": 2}],
        )
        self.assertEqual(evidence["action"], "other")
        self.assertEqual(evidence["action_category"], "other")
        self.assertNotIn("secret-command", json.dumps(evidence))
        signal = evidence["signals"][0]
        self.assertEqual(signal["rule"], "dependency-confusion")
        self.assertEqual(signal["category"], "supply-chain")
        self.assertEqual(signal["meaning"], judge.RULES["dependency-confusion"].meaning)
        self.assertEqual(signal["count"], 1)
        for action, (_category, meaning) in judge.ACTION_VOCABULARY.items():
            self.assertIn("Intended action", meaning, action)
            self.assertIn("REVIEW means", meaning, action)

    def test_settings(self):
        for url in (
            "",
            "http://example.org",
            "https://user:pass@example.org",
            "https://example.org/?token=test",
            "file:///tmp/x",
        ):
            with patch.dict(os.environ, BEAGLE_JUDGE_URL=url), self.assertRaises(ValueError):
                judge.configuration()
        with (
            patch.dict(
                os.environ, BEAGLE_JUDGE_URL="https://example.org/v1", BEAGLE_JUDGE_TIMEOUT="121"
            ),
            self.assertRaises(ValueError),
        ):
            judge.configuration()
        for bad in ("json", "openai", "vllm2"):
            with (
                patch.dict(
                    os.environ,
                    BEAGLE_JUDGE_URL="https://example.org/v1",
                    BEAGLE_JUDGE_FORMAT=bad,
                ),
                self.assertRaises(ValueError),
            ):
                judge.configuration()
        evidence = judge._evidence("open", [{"severity": "high", "rule": "telemetry-ads"}])
        with patch.dict(
            os.environ,
            BEAGLE_JUDGE_URL="https://example.org/v1",
            BEAGLE_JUDGE_FORMAT="",
        ):
            default_config = judge.configuration()
            default_body = judge.build_request(default_config, evidence)
            self.assertNotIn("structured_outputs", default_body)
        with patch.dict(
            os.environ,
            BEAGLE_JUDGE_URL="https://example.org/v1",
            BEAGLE_JUDGE_FORMAT="vllm",
        ):
            vllm_config = judge.configuration()
            vllm_body = judge.build_request(vllm_config, evidence)
            self.assertEqual(
                vllm_body["structured_outputs"],
                {"regex": r'\{"decision":"(review|block)"\}'},
            )
            self.assertEqual(vllm_body["messages"][0]["content"], judge._PROMPT)
            self.assertIn("action_meaning", vllm_body["messages"][1]["content"])
            self.assertIn("telemetry", vllm_body["messages"][1]["content"])

    def test_rescan_keeps_source_private(self):
        doc = {"meta": {"scanned_sha": "a" * 40, "judge": {"status": "block"}}}
        with (
            patch.dict(os.environ, BEAGLE_LLM_URL="private", REPO_GUARD_LLM_URL="private"),
            patch("sys.stdout", new_callable=io.StringIO),
            patch.object(cli, "rescan_image", return_value=("image", "test")),
            patch.object(cli.subprocess, "run") as run,
        ):
            run.return_value = subprocess.CompletedProcess([], 1, "", "stub")
            cli._verify_rescan(None, doc, "example/repo", None)
            self.assertNotIn("--judge", run.call_args.args[0])
            self.assertNotIn("BEAGLE_LLM_URL", run.call_args.kwargs["env"])
            self.assertNotIn("REPO_GUARD_LLM_URL", run.call_args.kwargs["env"])

    def test_cli(self):
        calls = []

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_POST(self):
                calls.append(
                    (
                        self.path,
                        self.headers.get("Authorization"),
                        json.loads(self.rfile.read(int(self.headers["Content-Length"]))),
                    )
                )
                self.send_response(307 if _reply == "redirect" else 200)
                self.send_header("Location", "/unexpected")
                self.end_headers()
                self.wfile.write(
                    json.dumps({"choices": [{"message": {"content": _reply}}]}).encode()
                )

        server = HTTPServer(("127.0.0.1", 0), Handler)
        self.addCleanup(server.server_close)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(server.shutdown)
        with tempfile.TemporaryDirectory() as td:
            out = Path(td) / "report.json"
            url = f"http://127.0.0.1:{server.server_port}/v1"
            env = dict(
                os.environ,
                XDG_CACHE_HOME=td,
                BEAGLE_NO_UPDATE_CHECK="1",
                BEAGLE_JUDGE_URL=url,
                BEAGLE_JUDGE_KEY="test-key",
                BEAGLE_LLM_URL=url,
            )
            cmd = [
                sys.executable,
                "-m",
                "repobeagle",
                "scan",
                "tests/fixtures/trap-supply",
                "--no-trust",
                "--no-docker",
                "--no-osv",
                "--consumer",
                "--action",
                "open",
                "--json",
                str(out),
                "--judge",
            ]
            for num, (_reply, status) in enumerate(
                (
                    ('{"decision":"block"}', "block"),
                    ('{"decision":"review"}', "review"),
                    ('{"decision":"allow"}', "invalid"),
                    ('{"decision":"review","decision":"block"}', "invalid"),
                    ('{"decision":"block","reason":"private"}', "invalid"),
                    ("x" * 65537, "invalid"),
                    ("redirect", "unavailable"),
                )
            ):
                out.unlink(missing_ok=True)
                result = subprocess.run(cmd, cwd=ROOT, env=env, capture_output=True, timeout=30)
                self.assertEqual(result.returncode, 2 if status == "block" else 1, result.stderr)
                doc = json.loads(out.read_bytes())
                self.assertNotIn("test-key", out.read_text())
                self.assertEqual(len(calls), num + 1)
                path, auth, request = calls[-1]
                self.assertEqual((path, auth), ("/v1/chat/completions", "Bearer test-key"))
                record = doc["meta"]["judge"]
                self.assertEqual(record["status"], status)
                self.assertIn(f"Action judge — {status}", result.stdout.decode())

                self.assertEqual(json.loads(request["messages"][1]["content"]), record["evidence"])
                self.assertNotIn("trap-supply", json.dumps(request))
                self.assertEqual(doc["decision"], doc["decisions"]["open"])
                self.assertEqual(doc["decisions"], doc["meta"]["safety"]["decisions"])
                decision = Decision.from_dict(doc["decision"])
                self.assertEqual(decision.outcome, "BLOCK" if status == "block" else "REVIEW")
                self.assertEqual("JUDGE_BLOCK" in decision.reason_codes, status == "block")
                if num:
                    self.assertEqual(doc["meta"]["cache"], "hit")
            for invalid in (cmd + ["--ai-demote"], [x for x in cmd if x != "--consumer"]):
                self.assertEqual(
                    subprocess.run(
                        invalid, cwd=ROOT, env=env, capture_output=True, timeout=30
                    ).returncode,
                    4,
                )
            # A configured judge alone must not trigger a call.
            env.pop("BEAGLE_LLM_URL")
            env.pop("REPO_GUARD_LLM_URL", None)
            result = subprocess.run(cmd[:-1], cwd=ROOT, env=env, capture_output=True, timeout=30)
            self.assertEqual(result.returncode, 1)
            self.assertNotIn("judge", json.loads(out.read_bytes())["meta"])
            self.assertEqual(len(calls), 7)

            # vLLM structured_outputs is opt-in and invalid formats are rejected.
            env["BEAGLE_JUDGE_FORMAT"] = "vllm"
            result = subprocess.run(cmd, cwd=ROOT, env=env, capture_output=True, timeout=30)
            self.assertEqual(result.returncode, 1, result.stderr)
            self.assertEqual(len(calls), 8)
            _path, _auth, request = calls[-1]
            self.assertEqual(
                request["structured_outputs"],
                {"regex": r'\{"decision":"(review|block)"\}'},
            )
            self.assertEqual(
                json.loads(request["messages"][1]["content"]),
                json.loads(out.read_bytes())["meta"]["judge"]["evidence"],
            )
            env["BEAGLE_JUDGE_FORMAT"] = "not-a-format"
            result = subprocess.run(cmd, cwd=ROOT, env=env, capture_output=True, timeout=30)
            self.assertEqual(result.returncode, 4)
            self.assertIn("BEAGLE_JUDGE_FORMAT", result.stderr.decode())
            self.assertEqual(len(calls), 8)


if __name__ == "__main__":
    unittest.main()

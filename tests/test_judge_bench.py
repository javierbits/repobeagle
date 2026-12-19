"""Balanced labeled action-judge benchmark: offline protocol, live opt-in and metrics."""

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
from repobeagle import judge, judge_bench
from repobeagle.contracts import ACTIONS, Decision


class JudgeBenchmarkTests(unittest.TestCase):
    def test_balanced_cases_include_contrasting_actions_same_signals(self):
        labels = [case["label"] for case in judge_bench.CASES]
        self.assertEqual(labels.count("block"), labels.count("review"))
        self.assertGreater(labels.count("block"), 0)
        self.assertEqual({case["action"] for case in judge_bench.CASES}, set(ACTIONS))
        pairs = judge_bench._contrast_pairs()
        self.assertEqual(len(pairs), 4)
        self.assertTrue(all(pair["same_signals"] and pair["contrasting"] for pair in pairs))
        for pair in pairs:
            self.assertEqual(set(pair["labels"].values()), {"block", "review"})
        same_action = judge_bench._same_action_pairs()
        self.assertEqual({pair["action"] for pair in same_action}, {"load", "open", "execute"})
        self.assertTrue(all(pair["different_signals"] for pair in same_action))
        load_cases = {
            case["id"]: (case["label"], case["signals"])
            for case in judge_bench.CASES
            if case["action"] == "load"
        }
        self.assertEqual({label for label, _signals in load_cases.values()}, {"block", "review"})
        self.assertIn("import-time-network", str(load_cases["load-import-time-network"][1]))
        self.assertEqual(load_cases["load-privacy-doc"][1], (("low", "privacy-doc", 1),))
        self.assertEqual(
            {case["id"] for case in judge_bench.UNSUPPORTED_CASES},
            {
                "allow-not-reviewed",
                "block-already-decided",
                "review-no-signals",
                "unsupported-action",
            },
        )

    def test_offline_benchmark_is_deterministic_and_never_uses_real_endpoint(self):
        with (
            patch.object(judge, "_request", side_effect=AssertionError("network used")),
            patch.dict(
                os.environ,
                BEAGLE_JUDGE_URL="http://127.0.0.1:9/v1",
                BEAGLE_JUDGE_FORMAT="vllm",
            ),
        ):
            report = judge_bench.run_benchmark()
        self.assertEqual(report["schema"], "repobeagle-judge-benchmark")
        self.assertEqual(report["mode"], "offline-fixture")
        self.assertFalse(report["live"])
        self.assertEqual(report["balance"], {"block": 6, "review": 6, "balanced": True})
        self.assertEqual(report["false_blocks"], 0)
        self.assertEqual(report["missed_blocks"], 0)
        self.assertEqual(report["correct_blocks"], 6)
        self.assertEqual(report["correct_reviews"], 6)
        self.assertEqual(report["invalid"], 0)
        self.assertEqual(report["unavailable"], 0)
        self.assertEqual(report["skipped"], 0)
        self.assertEqual(report["unsupported"], 4)
        self.assertEqual(report["unsupported_skipped"], 4)
        self.assertEqual(report["unsupported_other"], 0)
        self.assertEqual(report["excluded_from_metrics"], 4)
        self.assertEqual(len(report["contrast_pairs"]), 4)
        self.assertEqual(len(report["same_action_pairs"]), 3)
        self.assertEqual(report["latency_ms"]["samples"], 16)
        self.assertEqual(report["labeled_latency_ms"]["samples"], 12)
        self.assertEqual(len(report["cases"]), 12)
        self.assertTrue(all(row["status"] in ("block", "review") for row in report["cases"]))
        self.assertTrue(all(row["accounted"] for row in report["unsupported_cases"]))

    def test_metrics_account_for_false_blocks_missed_blocks_invalid_and_unavailable(self):
        def flaky(_config, evidence):
            action = evidence["action"]
            if action == "open":
                return "block"
            if action == "execute":
                return "review"
            if action == "extract":
                return "invalid"
            if action == "load":
                return "unavailable"
            return "block" if action in ("install",) else "review"

        report = judge_bench.run_benchmark(request_fn=flaky)
        self.assertEqual(report["false_blocks"], 1)
        self.assertEqual(report["missed_blocks"], 2)
        self.assertEqual(report["invalid"], 1)
        self.assertEqual(report["unavailable"], 2)
        self.assertEqual(report["correct_blocks"], 3)
        self.assertEqual(report["correct_reviews"], 3)
        self.assertEqual(report["skipped"], 0)
        self.assertEqual(report["unsupported"], 4)
        self.assertEqual(report["unsupported_skipped"], 4)
        self.assertEqual(report["balance"]["balanced"], True)
        self.assertEqual(report["latency_ms"]["samples"], 16)

    def test_reference_policy_requires_static_context(self):
        with self.assertRaises(ValueError):
            judge_bench._reference_request(None, {})
        evidence = judge._evidence(
            "execute", [{"severity": "medium", "rule": "dependency-confusion"}]
        )
        self.assertEqual(judge_bench._reference_request(None, evidence), "block")
        review_evidence = judge._evidence(
            "open", [{"severity": "medium", "rule": "dependency-confusion"}]
        )
        self.assertEqual(judge_bench._reference_request(None, review_evidence), "review")
        low_load = judge._evidence("load", [{"severity": "low", "rule": "privacy-doc"}])
        self.assertEqual(judge_bench._reference_request(None, low_load), "review")
        high_open = judge._evidence(
            "open", [{"severity": "high", "rule": "telemetry-session-replay"}]
        )
        self.assertEqual(judge_bench._reference_request(None, high_open), "block")

    def test_unsupported_action_is_skipped_before_dispatch(self):
        calls = []
        record = judge.evaluate(
            None,
            Decision("custom-action", "REVIEW"),
            [{"severity": "medium", "rule": "dependency-confusion"}],
            request_fn=lambda *_: calls.append(1) or "block",
        )
        self.assertEqual(record["status"], "skipped")
        self.assertEqual(record["reason"], "unsupported action")
        self.assertEqual(calls, [])
        self.assertEqual(
            judge.evaluate(None, Decision("custom-action", "ALLOW"), [])["status"], "skipped"
        )

    def test_cli_offline_default_and_explicit_live_opt_in_with_vllm_format(self):
        calls = []

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_POST(self):
                body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                evidence = json.loads(body["messages"][1]["content"])
                calls.append((self.path, body))
                action = evidence.get("action")
                signals = evidence.get("signals") or []
                rank = {"critical": 0, "high": 1, "medium": 2, "low": 3}
                medium_plus = any(rank.get(s.get("severity"), 9) <= 2 for s in signals)
                high_plus = any(rank.get(s.get("severity"), 9) <= 1 for s in signals)
                decision = (
                    "block"
                    if (action in ("execute", "install", "load") and medium_plus)
                    or (action == "open" and high_plus)
                    else "review"
                )
                payload = {
                    "choices": [{"message": {"content": json.dumps({"decision": decision})}}]
                }
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(json.dumps(payload).encode())

        server = HTTPServer(("127.0.0.1", 0), Handler)
        self.addCleanup(server.server_close)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(server.shutdown)
        url = f"http://127.0.0.1:{server.server_port}/v1"
        with tempfile.TemporaryDirectory() as td:
            out = Path(td) / "bench.json"
            env = dict(
                os.environ,
                BEAGLE_NO_UPDATE_CHECK="1",
                BEAGLE_JUDGE_URL=url,
                BEAGLE_JUDGE_FORMAT="vllm",
            )
            # Default is offline: setting BEAGLE_JUDGE_URL alone must not send requests.
            result = subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "repobeagle",
                    "judge-bench",
                    "--json",
                    str(out),
                ],
                cwd=ROOT,
                env=env,
                capture_output=True,
                timeout=30,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            offline = json.loads(out.read_bytes())
            self.assertEqual(offline["mode"], "offline-fixture")
            self.assertFalse(offline["live"])
            self.assertEqual(calls, [])
            self.assertIn("labeled latency", result.stdout.decode())
            self.assertIn("same-action controls", result.stdout.decode())
            # Explicit --live uses the configured endpoint and vLLM structured outputs.
            result = subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "repobeagle",
                    "judge-bench",
                    "--live",
                    "--json",
                    str(out),
                ],
                cwd=ROOT,
                env=env,
                capture_output=True,
                timeout=60,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            live = json.loads(out.read_bytes())
            self.assertEqual(live["mode"], "live")
            self.assertTrue(live["live"])
            self.assertEqual(live["model"], "local")
            self.assertEqual(live["format"], "vllm")
            self.assertEqual(live["false_blocks"], 0)
            self.assertEqual(live["missed_blocks"], 0)
            self.assertEqual(live["correct_blocks"], 6)
            self.assertEqual(live["correct_reviews"], 6)
            self.assertEqual(live["invalid"], 0)
            self.assertEqual(live["unavailable"], 0)
            self.assertEqual(live["skipped"], 0)
            self.assertEqual(live["unsupported"], 4)
            self.assertEqual(live["unsupported_skipped"], 4)
            self.assertEqual(len(calls), 12)
            for path, body in calls:
                self.assertEqual(path, "/v1/chat/completions")
                self.assertEqual(
                    body["structured_outputs"],
                    {"regex": r'\{"decision":"(review|block)"\}'},
                )
                evidence = json.loads(body["messages"][1]["content"])
                self.assertIn("action_meaning", evidence)
                self.assertIn("action_category", evidence)
                self.assertTrue(
                    all(
                        "meaning" in signal and "category" in signal
                        for signal in evidence["signals"]
                    )
                )
            # --url is also explicit opt-in.
            calls.clear()
            result = subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "repobeagle",
                    "judge-bench",
                    "--url",
                    url,
                    "--repeats",
                    "2",
                ],
                cwd=ROOT,
                env=dict(env, BEAGLE_JUDGE_FORMAT=""),
                capture_output=True,
                timeout=60,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(len(calls), 24)
            self.assertTrue(all("structured_outputs" not in body for _path, body in calls))
            # Invalid format is rejected for live runs.
            bad = subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "repobeagle",
                    "judge-bench",
                    "--url",
                    url,
                ],
                cwd=ROOT,
                env=dict(env, BEAGLE_JUDGE_FORMAT="bad-format"),
                capture_output=True,
                timeout=30,
            )
            self.assertEqual(bad.returncode, 4)
            self.assertIn("judge format", bad.stderr.decode())
            # --repeats 0 is rejected, not silently coerced to one.
            zero = subprocess.run(
                [sys.executable, "-m", "repobeagle", "judge-bench", "--repeats", "0"],
                cwd=ROOT,
                env=env,
                capture_output=True,
                timeout=30,
            )
            self.assertEqual(zero.returncode, 4)
            self.assertIn("repeats", zero.stderr.decode())
            with self.assertRaises(ValueError):
                judge_bench.run_benchmark(repeats=0)

    def test_standalone_tool_prints_json(self):
        with tempfile.TemporaryDirectory() as td:
            out = Path(td) / "bench.json"
            result = subprocess.run(
                [sys.executable, str(ROOT / "tools" / "judge_bench.py"), "--json", str(out)],
                cwd=ROOT,
                capture_output=True,
                timeout=30,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            stdout_doc = json.loads(result.stdout)
            file_doc = json.loads(out.read_bytes())
            self.assertEqual(stdout_doc, file_doc)
            self.assertEqual(stdout_doc["mode"], "offline-fixture")
            self.assertEqual(stdout_doc["balance"]["balanced"], True)


if __name__ == "__main__":
    unittest.main()

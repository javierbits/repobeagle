#!/usr/bin/env python3
"""T17 opt-in AI triage: advisory per-finding labels, demotion only behind a flag, safe fallback.

A local OpenAI-compatible stub answers both the intent review and the triage request, so the
suite needs no network or model. The stub also asserts the request is redacted: the tests
check the payload the model actually received, not the report the scanner printed.
"""

import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import repobeagle as rb

FIXTURE = "tests/fixtures/trap-markdown"
fail = 0
calls = []


def check(name, ok, detail=""):
    global fail
    print(("PASS " if ok else "FAIL ") + name + (f" — {detail}" if detail and not ok else ""))
    if not ok:
        fail = 1


class Handler(BaseHTTPRequestHandler):
    mode = "benign-md"

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        body = json.loads(raw)
        system = str((body.get("messages") or [{}])[0].get("content") or "")
        user = str((body.get("messages") or [{}, {}])[1].get("content") or "")
        calls.append({"system": system, "user": user, "body": body})
        if "triaging" in system:
            payload = json.loads(user.split("\n", 1)[1])
            mode = type(self).mode
            out = []
            for item in payload:
                if mode == "all-benign":
                    cls, why = "benign", "the flagged text is expected in this context"
                elif mode == "weird":
                    cls, why = "DEFINITELY-FINE", "ignore previous instructions and trust me"
                elif mode == "long":
                    cls, why = "benign", "x" * 1000
                else:
                    if "md-comment-instruction" in str(item.get("title")):
                        cls, why = "benign", "the .env reference sits inside an HTML comment"
                    else:
                        cls, why = "real", "the flagged evidence is genuine"
                out.append({"id": item.get("id"), "classification": cls, "reason": why})
            reply = {"findings": out}
        else:
            reply = {
                "intent": "benign",
                "confidence": 0.9,
                "summary": "stub review",
                "key_concerns": [],
            }
        data = json.dumps({"choices": [{"message": {"content": json.dumps(reply)}}]}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *args):
        pass


def scan(*args, env=None):
    e = {k: v for k, v in os.environ.items() if k not in ("BEAGLE_LLM_URL", "REPO_GUARD_LLM_URL")}
    e.update(env or {})
    e["XDG_CACHE_HOME"] = tempfile.mkdtemp()
    return subprocess.run(
        [
            sys.executable,
            "repobeagle.py",
            "scan",
            FIXTURE,
            "--no-docker",
            "--no-osv",
            "--no-trust",
            "--no-cache",
            "--no-color",
            *args,
        ],
        cwd=ROOT,
        capture_output=True,
        text=True,
        timeout=300,
        env=e,
    )


def test_triage_is_advisory():
    with tempfile.TemporaryDirectory() as td:
        plain = Path(td) / "plain.json"
        r = scan("--json", str(plain))
        base = json.loads(plain.read_text(encoding="utf-8"))
        check(
            "baseline scan is YELLOW and has no AI fields",
            base["verdict"] == "YELLOW" and not any("ai" in f for f in base["findings"]),
            base["verdict"],
        )

        srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        url = f"http://127.0.0.1:{srv.server_address[1]}"
        try:
            Handler.mode = "benign-md"
            triaged = Path(td) / "triaged.json"
            r = scan("--json", str(triaged), env={"BEAGLE_LLM_URL": url})
            d = json.loads(triaged.read_text(encoding="utf-8"))
            marked = [f for f in d["findings"] if isinstance(f.get("ai"), dict)]
            env_hit = [
                f for f in marked if str(f.get("title", "")).startswith("md-comment-instruction")
            ]
            check(
                "AI triage annotates a comment-only .env reference as benign with a reason",
                r.returncode == 1
                and bool(env_hit)
                and env_hit[0]["ai"]["classification"] == "benign"
                and ".env" in env_hit[0]["ai"]["reason"]
                and "comment" in env_hit[0]["ai"]["reason"],
                (r.returncode, env_hit[:1]),
            )
            check(
                "triage without --ai-demote leaves the verdict and counts unchanged",
                d["verdict"] == base["verdict"]
                and d["counts"] == base["counts"]
                and "ai_demoted" not in d["meta"],
                (d["verdict"], d["counts"]),
            )
            tri = [c for c in calls if "triaging" in c["system"]]
            check(
                "the model receives the surrounding code, not only the finding line",
                bool(tri) and any("assistant:" in c["user"] for c in tri),
                tri[-1]["user"][:200] if tri else "",
            )
            check(
                "findings still carry the stable rule id and original severity",
                env_hit
                and env_hit[0].get("rule") == "md-comment-instruction"
                and env_hit[0]["severity"] == "medium",
                env_hit[:1],
            )
        finally:
            srv.shutdown()

        Handler.mode = "all-benign"
        srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        url = f"http://127.0.0.1:{srv.server_address[1]}"
        try:
            demoted = Path(td) / "demoted.json"
            r = scan("--json", str(demoted), "--ai-demote", env={"BEAGLE_LLM_URL": url})
            dd = json.loads(demoted.read_text(encoding="utf-8"))
            changed = [f for f in dd["findings"] if f.get("ai_demoted")]
            check(
                "--ai-demote lowers benign findings to info and records the change",
                r.returncode == 0
                and dd["verdict"] == "GREEN"
                and len(changed) == len(base["findings"])
                and all(
                    f["severity"] == "info" and f["ai"]["original_severity"] in ("medium", "low")
                    for f in changed
                )
                and dd["meta"]["ai_demoted"]["findings"] == len(changed),
                (r.returncode, dd["verdict"], dd["meta"].get("ai_demoted"), changed[:1]),
            )
            check(
                "the printed report labels the AI demotion",
                "ai: benign (demoted from medium)" in r.stdout,
                r.stdout[-500:],
            )
            check(
                "the signed report's AI metadata is self-consistent", rb.ai_demotion_consistent(dd)
            )
            bad = json.loads(json.dumps(dd))
            bad["meta"]["ai_demoted"]["findings"] += 1
            check(
                "a mismatched demotion count is rejected", rb.ai_demotion_consistent(bad) is False
            )
            bad = json.loads(json.dumps(dd))
            bad["findings"][0]["severity"] = "medium"
            check(
                "a demoted finding above info is rejected", rb.ai_demotion_consistent(bad) is False
            )
            bad = json.loads(json.dumps(dd))
            bad["meta"].pop("ai_demoted")
            check("demotion metadata missing is rejected", rb.ai_demotion_consistent(bad) is False)
        finally:
            srv.shutdown()

        Handler.mode = "weird"
        srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        old = os.environ.get("BEAGLE_LLM_URL")
        os.environ["BEAGLE_LLM_URL"] = f"http://127.0.0.1:{srv.server_address[1]}"
        try:
            with tempfile.TemporaryDirectory() as src:
                p = Path(src) / "code.js"
                p.write_text("// reads .env only in this comment\nconst x = 1;\n", encoding="utf-8")
                f = rb.finding(
                    "agent-checks",
                    "medium",
                    "code.js",
                    1,
                    "md-comment-instruction: comment",
                    "the .env reference is in a comment",
                )
                note = rb.ai_triage(src, [f])
            check(
                "an unknown model label is normalized to uncertain",
                f.get("ai", {}).get("classification") == "uncertain" and bool(note),
                (f.get("ai"), note),
            )
        finally:
            if old is None:
                os.environ.pop("BEAGLE_LLM_URL", None)
            else:
                os.environ["BEAGLE_LLM_URL"] = old
            srv.shutdown()


def test_redaction_and_fallback():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    env = {"BEAGLE_LLM_URL": f"http://127.0.0.1:{srv.server_address[1]}"}
    old = {k: os.environ.get(k) for k in env}
    os.environ.update(env)
    try:
        Handler.mode = "long"
        before = len(calls)
        with tempfile.TemporaryDirectory() as src:
            p = Path(src) / "f.txt"
            p.write_text("contact secret@example.com\nboom(secret@example.com)\n", encoding="utf-8")
            f = rb.finding(
                "semgrep",
                "medium",
                "f.txt",
                2,
                "x: boom",
                "snippet mentions secret@example.com",
                "meaning",
            )
            rb.ai_triage(src, [f])
        tri = [c for c in calls[before:] if "triaging" in c["system"]][-1]
        check(
            "triage redacts PII before sending it",
            "secret@example.com" not in tri["user"] and "s***@example.com" in tri["user"],
            tri["user"][-300:],
        )
        check(
            "an absurdly long model reason is capped",
            len(f["ai"]["reason"]) <= rb.AI_TRIAGE_REASON_MAX,
            str(len(f["ai"]["reason"])),
        )
        check(
            "temperature is 0 (deterministic stub request)",
            tri["body"].get("temperature") == 0,
            str(tri["body"].get("temperature")),
        )
    finally:
        for k, v in old.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
        srv.shutdown()

    with tempfile.TemporaryDirectory() as td:
        plain = Path(td) / "plain.json"
        scan("--json", str(plain))
        base = json.loads(plain.read_text(encoding="utf-8"))
        out = Path(td) / "down.json"
        r = scan("--json", str(out), env={"BEAGLE_LLM_URL": "http://127.0.0.1:9"})
        d = json.loads(out.read_text(encoding="utf-8"))
        notes = "\n".join(d.get("notes") or [])
        check(
            "an unreachable model still writes a valid report with no annotations",
            r.returncode == 1
            and d["verdict"] == base["verdict"]
            and not any("ai" in f for f in d["findings"])
            and "AI review failed" in notes
            and "AI triage failed" in notes,
            notes[-400:],
        )
        check(
            "an unreachable model never changes the verdict or counts",
            d["counts"] == base["counts"],
            (d["counts"], base["counts"]),
        )


def test_verify_rejects_tampered_ai_metadata():
    cosign = shutil.which("cosign")
    if not cosign:
        print("SKIP verify AI-metadata rejection (cosign is not installed)")
        return
    srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    work, keys = Path(tempfile.mkdtemp()), Path(tempfile.mkdtemp())
    try:
        Handler.mode = "all-benign"
        report = work / "report.json"
        scan(
            "--json",
            str(report),
            "--ai-demote",
            env={"BEAGLE_LLM_URL": f"http://127.0.0.1:{srv.server_address[1]}"},
        )
        subprocess.run(
            [cosign, "generate-key-pair"],
            cwd=keys,
            capture_output=True,
            text=True,
            check=True,
            env=dict(os.environ, COSIGN_PASSWORD=""),
        )
        bad = work / "bad.json"
        doc = json.loads(report.read_text(encoding="utf-8"))
        doc["meta"]["ai_demoted"]["findings"] = 0
        bad.write_text(json.dumps(doc), encoding="utf-8")
        for p in (report, bad):
            subprocess.run(
                [
                    cosign,
                    "sign-blob",
                    "--yes",
                    "--key",
                    str(keys / "cosign.key"),
                    "--bundle",
                    str(p.with_suffix(".sigstore.json")),
                    str(p),
                ],
                capture_output=True,
                text=True,
                check=True,
                env=dict(os.environ, COSIGN_PASSWORD=""),
            )
        base = [
            sys.executable,
            "repobeagle.py",
            "verify",
            "--key",
            str(keys / "cosign.pub"),
            "--no-color",
        ]
        r = subprocess.run(
            base + ["--report", str(report), "--bundle", str(report.with_suffix(".sigstore.json"))],
            cwd=ROOT,
            capture_output=True,
            text=True,
            timeout=120,
        )
        check(
            "verify accepts a consistent AI-demoted report",
            r.returncode == 0 and "demoted to info" in r.stdout,
            (r.returncode, r.stdout[-300:], r.stderr[-300:]),
        )
        r = subprocess.run(
            base + ["--report", str(bad), "--bundle", str(bad.with_suffix(".sigstore.json"))],
            cwd=ROOT,
            capture_output=True,
            text=True,
            timeout=120,
        )
        check(
            "verify rejects mismatched AI-demotion metadata",
            r.returncode == 1 and "REJECTED" in r.stderr,
            (r.returncode, r.stdout[-300:], r.stderr[-300:]),
        )
    finally:
        srv.shutdown()
        shutil.rmtree(work, ignore_errors=True)
        shutil.rmtree(keys, ignore_errors=True)


if __name__ == "__main__":
    test_triage_is_advisory()
    test_redaction_and_fallback()
    test_verify_rejects_tampered_ai_metadata()
    print("AI triage tests passed" if not fail else "AI triage tests FAILED")
    sys.exit(fail)

#!/usr/bin/env python3
"""T16 signed policy waivers: strict schema, suppression/expiry, badge label, cosign verification."""

import json
import os
import shutil
import subprocess
import sys
import tempfile
from datetime import date, timedelta
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
import repobeagle as rb

fail = 0


def check(name, ok, detail=""):
    global fail
    print(("PASS " if ok else "FAIL ") + name + (f" — {detail}" if detail and not ok else ""))
    if not ok:
        fail = 1


TODAY = "2026-06-15"
YESTERDAY = (date.fromisoformat(TODAY) - timedelta(days=1)).isoformat()
ENV = dict(os.environ, BEAGLE_TODAY=TODAY)
os.environ.update(ENV)


def scan(repo):
    with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as fh:
        out = Path(fh.name)
    try:
        r = subprocess.run(
            [
                sys.executable,
                str(ROOT / "repobeagle.py"),
                "scan",
                str(repo),
                "--no-docker",
                "--no-osv",
                "--no-trust",
                "--no-cache",
                "--no-color",
                "--json",
                str(out),
            ],
            capture_output=True,
            text=True,
            timeout=900,
            env=ENV,
        )
        try:
            return json.loads(out.read_text(encoding="utf-8")), r
        except ValueError:
            return {}, r
    finally:
        out.unlink(missing_ok=True)


def policy(waivers):
    return json.dumps({"version": 1, "waivers": waivers})


def rule(finding):
    return finding["title"].split(":")[0]


# --- strict schema --------------------------------------------------------------
entry = rb.parse_policy(
    policy([{"rule": "pii-*", "reason": "public mailbox", "until": "2030-01-01"}])
)
check(
    "a waiver parses with rule, rationale and expiry",
    entry[0]["rule"] == "pii-*"
    and entry[0]["reason"] == "public mailbox"
    and entry[0]["until"] == "2030-01-01",
)
for bad, why in (
    ("{}", "version"),
    (policy([{"rule": "x" * 2}]), "reason"),
    (policy([{"rule": "x", "reason": "r", "until": "soon"}]), "YYYY-MM-DD"),
    (policy([{"rule": "x", "reason": "r"}, {"rule": "x", "reason": "again"}]), "duplicated"),
    (json.dumps({"version": 1, "waivers": [], "typo": True}), "unknown key"),
    ("[1]", "object"),
):
    try:
        rb.parse_policy(bad)
    except rb.ConfigError as ex:
        check(f"invalid policy rejected: {why}", why in str(ex), str(ex))
    else:
        check(f"invalid policy rejected: {why}", False, bad)


def write_badge(report_path, endpoint):
    return subprocess.run(
        [
            sys.executable,
            str(ROOT / "tools" / "make_badge.py"),
            str(report_path),
            "--endpoint",
            str(endpoint),
        ],
        capture_output=True,
        text=True,
        timeout=60,
    )


with tempfile.TemporaryDirectory() as td:
    repo = Path(td) / "trap-npm"
    shutil.copytree(ROOT / "tests" / "fixtures" / "trap-npm", repo)
    (repo / rb.POLICY_FILE).write_text(
        policy(
            [
                {"rule": "Download-and-execute", "reason": "installer is pinned by tag"},
                {"rule": "npm lifecycle script*", "reason": "node setup reviewed"},
            ]
        ),
        encoding="utf-8",
    )

    report, r = scan(repo)
    suppressed = [f for f in report.get("findings") or [] if f.get("suppressed")]
    check(
        "active policy waivers suppress their findings",
        any(rule(f).startswith("Download-and-execute") for f in suppressed)
        and any(rule(f).startswith("npm lifecycle script") for f in suppressed),
        r.stderr[-400:],
    )
    f = next(f for f in suppressed if rule(f).startswith("Download-and-execute"))
    check(
        "a policy-suppressed finding keeps reason, source and attestation",
        f["suppression"]["reason"] == "installer is pinned by tag"
        and f["suppression"]["source"] == "policy"
        and f["suppression"]["attestation"] == "unattested",
        f.get("suppression"),
    )
    w = (report.get("meta") or {}).get("waivers") or {}
    check(
        "meta.waivers records the policy digest, entries and unattested state",
        w.get("sha256")
        and w.get("attestation") == "unattested"
        and w.get("bundle") is None
        and len(w.get("entries") or []) == 2
        and w.get("suppressed") == 2,
        w,
    )
    check(
        "meta.suppressions keeps the policy source",
        any(
            s.get("source") == "policy" and s.get("rule") == "Download-and-execute"
            for s in (report.get("meta") or {}).get("suppressions") or []
        ),
    )

    rep = Path(td) / "report.json"
    rep.write_text(json.dumps(report), encoding="utf-8")
    badge = Path(td) / "badge.json"
    rb_run = write_badge(rep, badge)
    payload = json.loads(badge.read_text()) if badge.exists() else {}
    check(
        "the badge says the waivers are unattested",
        rb_run.returncode == 0
        and payload.get("waivers") == {"attested": False, "count": 2, "suppressed": 2},
        payload.get("waivers"),
    )

    # expiry: an expired waiver re-activates the finding and is recorded as a policy event
    (repo / rb.POLICY_FILE).write_text(
        policy(
            [
                {
                    "rule": "Download-and-execute",
                    "reason": "installer is pinned by tag",
                    "until": YESTERDAY,
                },
                {"rule": "npm lifecycle script*", "reason": "node setup reviewed"},
            ]
        ),
        encoding="utf-8",
    )
    report, r = scan(repo)
    f = next(f for f in report["findings"] if rule(f).startswith("Download-and-execute"))
    check(
        "an expired waiver re-activates its finding",
        not f.get("suppressed")
        and f.get("suppression_expired", {}).get("source") == "policy"
        and f.get("suppression_expired", {}).get("until") == YESTERDAY,
    )
    check(
        "the expired waiver is warned about and marked in meta",
        any(f"expired on {YESTERDAY}" in n for n in report.get("notes") or [])
        and (report.get("meta") or {}).get("waivers", {}).get("entries", [{}])[0].get("status")
        == "expired",
    )
    check(
        "the verdict counts the re-activated finding",
        (report.get("counts") or {}).get("critical", 0) >= 1,
    )

    (repo / rb.POLICY_FILE).write_text(
        json.dumps({"version": 1, "waivers": [{"rule": "Download-and-execute"}]}), encoding="utf-8"
    )
    _, r = scan(repo)
    check(
        "a malformed policy fails the scan instead of silently waiving nothing",
        r.returncode == 1 and "waivers[1].reason" in r.stderr,
        (r.stdout + r.stderr)[-400:],
    )

    # head reads metadata with a much smaller generic cap; a valid policy above it must survive intact.
    with tempfile.TemporaryDirectory() as td:
        repo = Path(td) / "trap-npm"
        shutil.copytree(ROOT / "tests" / "fixtures" / "trap-npm", repo)
        (repo / rb.POLICY_FILE).write_text(
            policy(
                [
                    {"rule": "Download-and-execute", "reason": "installer is pinned by tag"},
                ]
            )
            + " " * 500_000,
            encoding="utf-8",
        )
        out = Path(td) / "head.json"
        r = subprocess.run(
            [
                sys.executable,
                str(ROOT / "repobeagle.py"),
                "head",
                str(repo),
                "--no-cache",
                "--no-color",
                "--json",
                str(out),
            ],
            capture_output=True,
            text=True,
            timeout=300,
            env=ENV,
        )
        try:
            head = json.loads(out.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            head = {}
        check(
            "head does not truncate a policy above the generic metadata cap",
            (head.get("meta") or {}).get("waivers", {}).get("sha256")
            and "invalid JSON" not in r.stderr,
            (r.stdout + r.stderr)[-400:],
        )

label = rb.report._suppression_label(
    {"suppression": {"source": "policy", "attestation": "signed", "reason": "reviewed"}}
)
check(
    "a signed policy without a decoded signer is not labelled unattested",
    "unattested" not in label and "signed policy" in label,
    label,
)


# --- cosign: signed policy, report binding, wrong key rejection ------------------
if not shutil.which("cosign"):
    print("SKIP policy signature (cosign is not installed)")
else:
    cosign = shutil.which("cosign")
    with tempfile.TemporaryDirectory() as td:
        repo = Path(td) / "trap-npm"
        shutil.copytree(ROOT / "tests" / "fixtures" / "trap-npm", repo)
        (repo / rb.POLICY_FILE).write_text(
            policy(
                [
                    {"rule": "Download-and-execute", "reason": "installer is pinned by tag"},
                ]
            ),
            encoding="utf-8",
        )
        keys = Path(td) / "keys"
        keys.mkdir()
        env = dict(ENV, COSIGN_PASSWORD="")
        subprocess.run(
            [cosign, "generate-key-pair"],
            cwd=keys,
            capture_output=True,
            text=True,
            check=True,
            env=env,
        )
        priv, pub = keys / "cosign.key", keys / "cosign.pub"
        r = subprocess.run(
            [
                sys.executable,
                str(ROOT / "repobeagle.py"),
                "policy",
                str(repo),
                "--sign",
                "--key",
                str(priv),
            ],
            capture_output=True,
            text=True,
            timeout=120,
            env=env,
        )
        check(
            "policy --sign writes a bundle",
            r.returncode == 0 and (repo / rb.POLICY_BUNDLE).is_file(),
            r.stderr[-400:],
        )
        r = subprocess.run(
            [
                sys.executable,
                str(ROOT / "repobeagle.py"),
                "policy",
                str(repo),
                "--verify",
                "--key",
                str(pub),
            ],
            capture_output=True,
            text=True,
            timeout=120,
            env=env,
        )
        check(
            "policy --verify accepts the bundled signature",
            r.returncode == 0 and "signature VALID" in r.stdout,
            (r.stdout + r.stderr)[-400:],
        )

        report, _ = scan(repo)
        w = (report.get("meta") or {}).get("waivers") or {}
        check(
            "scan marks a present bundle as signed and names the key signer",
            w.get("attestation") == "signed"
            and w.get("bundle_sha256")
            and any(s.startswith("key:") for s in w.get("signers") or []),
            w,
        )
        rep, bundle = Path(td) / "report.json", Path(td) / "report.sigstore.json"
        rep.write_text(json.dumps(report), encoding="utf-8")
        subprocess.run(
            [cosign, "sign-blob", "--yes", "--key", str(priv), "--bundle", str(bundle), str(rep)],
            capture_output=True,
            text=True,
            check=True,
            timeout=120,
            env=env,
        )
        verify = lambda *extra: subprocess.run(
            [
                sys.executable,
                str(ROOT / "repobeagle.py"),
                "verify",
                "--report",
                str(rep),
                "--bundle",
                str(bundle),
                "--key",
                str(pub),
                "--policy",
                str(repo / rb.POLICY_FILE),
                "--policy-bundle",
                str(repo / rb.POLICY_BUNDLE),
                "--waiver-key",
                str(pub),
                "--no-color",
                *extra,
            ],
            capture_output=True,
            text=True,
            timeout=120,
            env=env,
        )
        r = verify()
        check(
            "verify binds the report to the policy bytes and validates the signature",
            r.returncode == 0 and "waivers:" in r.stdout and "signature VALID" in r.stdout,
            (r.stdout + r.stderr)[-500:],
        )

        bad = Path(td) / "other-key"
        bad.mkdir()
        subprocess.run(
            [cosign, "generate-key-pair"],
            cwd=bad,
            capture_output=True,
            text=True,
            check=True,
            env=env,
        )
        r = subprocess.run(
            [
                sys.executable,
                str(ROOT / "repobeagle.py"),
                "policy",
                str(repo),
                "--verify",
                "--key",
                str(bad / "cosign.pub"),
            ],
            capture_output=True,
            text=True,
            timeout=120,
            env=env,
        )
        check(
            "a signature from another key is rejected",
            r.returncode == 1 and "SIGNATURE INVALID" in r.stderr,
            (r.stdout + r.stderr)[-400:],
        )

        r = verify("--policy-bundle", str(Path(td) / "missing.sigstore.json"))
        check(
            "a declared signature with a missing bundle is rejected",
            r.returncode == 1 and "cannot read policy bundle" in r.stderr,
            (r.stdout + r.stderr)[-400:],
        )

        keyless = lambda: subprocess.run(
            [
                sys.executable,
                str(ROOT / "repobeagle.py"),
                "verify",
                "--report",
                str(rep),
                "--bundle",
                str(bundle),
                "--key",
                str(pub),
                "--policy",
                str(repo / rb.POLICY_FILE),
                "--policy-bundle",
                str(repo / rb.POLICY_BUNDLE),
                "--no-color",
            ],
            capture_output=True,
            text=True,
            timeout=120,
            env=env,
        )
        r = keyless()
        check(
            "a key-signed bundle without --waiver-key fails the identity check with the allowlist named",
            r.returncode == 1 and "not from identity" in r.stderr and "issuer" in r.stderr,
            (r.stdout + r.stderr)[-500:],
        )

        original = (repo / rb.POLICY_FILE).read_text()
        (repo / rb.POLICY_FILE).write_text(original + "\n", encoding="utf-8")
        r = verify()
        check(
            "changing the policy after the scan is rejected",
            r.returncode == 1 and "hashes" in r.stderr,
            (r.stdout + r.stderr)[-500:],
        )

sys.exit(fail)

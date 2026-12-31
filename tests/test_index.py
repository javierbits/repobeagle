#!/usr/bin/env python3
"""index: static signed results/pages, SHA refresh skip, --repos parsing, cap, failure isolation."""

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from html.parser import HTMLParser
from pathlib import Path
from types import SimpleNamespace
from urllib.parse import unquote, urlsplit

ROOT = Path(__file__).resolve().parent.parent
SCANNER = ROOT / "repobeagle.py"
FIXTURES = ROOT / "tests" / "fixtures"
fail = 0

sys.path.insert(0, str(ROOT))
from repobeagle import index
from repobeagle.core import VERSION
from repobeagle.fetch import VERIFY_IDENTITY
from repobeagle.rules.privacy import RULESET
from repobeagle.rules.version import RULESET_VERSION


def check(name, ok, detail=""):
    global fail
    print(("PASS " if ok else "FAIL ") + name + (f" — {detail}" if detail and not ok else ""))
    if not ok:
        fail = 1


def run(*args, timeout=900):
    return subprocess.run(
        [sys.executable, str(SCANNER), "index", *map(str, args)],
        cwd=ROOT,
        capture_output=True,
        text=True,
        timeout=timeout,
        env=dict(
            os.environ,
            XDG_CACHE_HOME=tempfile.mkdtemp(),
            BEAGLE_NO_UPDATE_CHECK="1",
            COSIGN_PASSWORD="",
        ),
    )


def build(out, *entries, summary=None, extra=()):
    args = [*entries, "--out", out, "--jobs", "2", "--no-docker", "--no-osv", "--no-trust", *extra]
    if summary:
        args += ["--json", summary]
    r = run(*args)
    doc = (
        json.loads(Path(summary).read_text(encoding="utf-8"))
        if summary and Path(summary).exists()
        else {}
    )
    return r, doc


def result_files(out):
    return sorted((Path(out) / "results").glob("*/*@*.json"))


def local_links(page):
    """Resolved targets of the page's relative links. External links are skipped, never requested."""
    hrefs = []
    parser = HTMLParser()
    parser.handle_starttag = lambda _tag, attrs: hrefs.extend(
        value for key, value in attrs if key in ("href", "src") and value
    )
    parser.feed(Path(page).read_text(encoding="utf-8"))
    parts = [urlsplit(href) for href in hrefs]
    return {
        (Path(page).parent / unquote(part.path)).resolve()
        for part in parts
        if part.path and not part.scheme and not part.netloc
    }


def broken_links(root):
    """Local links on any generated page that leave the output root or have no file."""
    root = Path(root).resolve()
    return sorted(
        f"{page.relative_to(root)} -> {target}"
        for page in root.rglob("*.html")
        for target in local_links(page)
        if not target.is_relative_to(root) or not target.is_file()
    )


def workflow_step_run(workflow, name):
    """The dedented run: script of the named workflow step, or None."""
    lines = workflow.splitlines()
    start = next(
        (i for i, line in enumerate(lines) if line.strip() == f"- name: {name}"),
        None,
    )
    if start is None:
        return None
    step_indent = len(lines[start]) - len(lines[start].lstrip())
    for i in range(start + 1, len(lines)):
        raw = lines[i]
        stripped = raw.strip()
        indent = len(raw) - len(raw.lstrip())
        if indent <= step_indent and stripped.startswith("- "):
            break
        if stripped != "run: |":
            continue
        body = []
        for nxt in lines[i + 1 :]:
            if nxt.strip() and len(nxt) - len(nxt.lstrip()) <= indent:
                break
            body.append(nxt)
        nonempty = [line for line in body if line.strip()]
        cut = min(len(line) - len(line.lstrip()) for line in nonempty) if nonempty else 0
        return "\n".join(line[cut:] if line.strip() else "" for line in body) + "\n"
    return None


signer = "https://github.com/javierbits/repobeagle/.github/workflows/index.yml@refs/heads/main"
check("historical index publisher is trusted", re.fullmatch(VERIFY_IDENTITY, signer))
for other in (
    signer.replace("/javierbits/", "/other/"),
    signer.replace("index.yml", "other.yml"),
    signer.replace("heads/main", "pull/1/merge"),
    signer.replace("heads/main", "heads/topic"),
):
    check(f"reject unexpected signer {other}", not re.fullmatch(VERIFY_IDENTITY, other))

workflow = (ROOT / ".github" / "workflows" / "index.yml").read_text(encoding="utf-8")
installer = (ROOT / "install.sh").read_text(encoding="utf-8")
identity_match = re.search(r"--certificate-identity-regexp\s+'([^']+)'", installer)
issuer_match = re.search(r"--certificate-oidc-issuer\s+'([^']+)'", installer)
check(
    "install.sh defines the trusted release-image workflow identity and issuer",
    identity_match is not None and issuer_match is not None,
)
trusted_identity = identity_match.group(1) if identity_match else ""
trusted_issuer = issuer_match.group(1) if issuer_match else ""
check(
    "index workflow scans with the official release image, never an independent local build",
    re.search(r"\bdocker build(?!x)", workflow) is None
    and "ghcr.io/javierbits/repobeagle:" in workflow
    and "BEAGLE_IMAGE: ${{ steps.scanner.outputs.ref }}" in workflow
    and "repobeagle:index" not in workflow,
)
check(
    "index workflow preserves restore, signing and persistence of signed history",
    all(
        marker in workflow
        for marker in (
            "Restore previous results (refresh by SHA only)",
            "--sign",
            "Persist results on the index branch",
            "git push -q origin HEAD:index",
        )
    ),
)
image_step = workflow_step_run(workflow, "Verify the pinned release scanner image")
check("index workflow has the release image verification step", image_step is not None)
if image_step:
    with tempfile.TemporaryDirectory() as td:
        tdp = Path(td)
        bin_dir = tdp / "bin"
        bin_dir.mkdir()
        calls = tdp / "calls.log"
        digest_hash = "sha256:" + "a" * 64
        digest = "ghcr.io/javierbits/repobeagle@" + digest_hash
        fake_docker = bin_dir / "docker"
        fake_docker.write_text(
            "#!/usr/bin/env bash\n"
            "set -euo pipefail\n"
            "printf 'docker' >> \"$CALLS_LOG\"\n"
            'printf \'\\t%s\' "$@" >> "$CALLS_LOG"\n'
            "printf '\\n' >> \"$CALLS_LOG\"\n"
            'if [[ "${1:-}" == "pull" ]]; then exit "${FAKE_PULL_RC:-0}"; fi\n'
            'if [[ "${1:-}" == "buildx" && "${2:-}" == "imagetools" && '
            '"${3:-}" == "inspect" ]]; then\n'
            "  printf '%s\\n' \"${FAKE_DIGEST:-}\"\n"
            "  exit 0\n"
            "fi\n"
            "exit 1\n",
            encoding="utf-8",
        )
        fake_cosign = bin_dir / "cosign"
        fake_cosign.write_text(
            "#!/usr/bin/env bash\n"
            "set -euo pipefail\n"
            "printf 'cosign' >> \"$CALLS_LOG\"\n"
            'printf \'\\t%s\' "$@" >> "$CALLS_LOG"\n'
            "printf '\\n' >> \"$CALLS_LOG\"\n"
            'exit "${FAKE_COSIGN_RC:-0}"\n',
            encoding="utf-8",
        )
        fake_docker.chmod(0o755)
        fake_cosign.chmod(0o755)
        (tdp / "VERSION").write_text("v1.2.3\n", encoding="utf-8")
        env = dict(
            os.environ,
            PATH=f"{bin_dir}{os.pathsep}{os.environ['PATH']}",
            CALLS_LOG=str(calls),
            FAKE_DIGEST=digest_hash,
            GITHUB_OUTPUT=str(tdp / "output"),
        )

        def run_image_step(extra_env=None):
            for path in (calls, tdp / "output"):
                path.unlink(missing_ok=True)
            run_env = dict(env, **(extra_env or {}))
            r = subprocess.run(
                ["bash", "-euo", "pipefail", "-c", image_step],
                cwd=tdp,
                capture_output=True,
                text=True,
                timeout=30,
                env=run_env,
            )
            call_rows = (
                [line.split("\t") for line in calls.read_text(encoding="utf-8").splitlines()]
                if calls.exists()
                else []
            )
            output_rows = (
                (tdp / "output").read_text(encoding="utf-8").splitlines()
                if (tdp / "output").exists()
                else []
            )
            return r, call_rows, output_rows

        inspect_call = [
            "docker",
            "buildx",
            "imagetools",
            "inspect",
            "ghcr.io/javierbits/repobeagle:v1.2.3",
            "--format",
            "{{.Manifest.Digest}}",
        ]
        verify_call = [
            "cosign",
            "verify",
            digest,
            "--certificate-identity-regexp",
            trusted_identity,
            "--certificate-oidc-issuer",
            trusted_issuer,
        ]
        r, call_rows, output_rows = run_image_step()
        check(
            "index workflow verifies the exact release digest before pulling it immutably",
            r.returncode == 0
            and output_rows == [f"ref={digest}"]
            and call_rows[0] == inspect_call
            and verify_call in call_rows
            and call_rows.index(verify_call) < call_rows.index(["docker", "pull", digest])
            and call_rows[-1] == ["docker", "pull", digest]
            and len(call_rows) == 3
            and not any(row[:2] == ["docker", "build"] for row in call_rows),
            repr(call_rows),
        )
        r, call_rows, output_rows = run_image_step({"FAKE_COSIGN_RC": "1"})
        check(
            "an unverified release image fails without fallback or an immutable pull",
            r.returncode != 0
            and output_rows == []
            and ["docker", "pull", digest] not in call_rows
            and not any(row[:2] == ["docker", "build"] for row in call_rows),
            repr(call_rows),
        )
        r, call_rows, output_rows = run_image_step(
            {"FAKE_DIGEST": "ghcr.io/javierbits/repobeagle:v1.2.3"}
        )
        check(
            "a release image without a digest pin fails before signature verification",
            r.returncode != 0
            and output_rows == []
            and not any(row and row[0] == "cosign" for row in call_rows),
            repr(call_rows),
        )


def producer_report(mode, scanned_at, *, image_digest="sha256:" + "a" * 64, local=False):
    sha = "b" * 40
    meta = {
        "scanned_repo": "owner/repo",
        "scanned_sha": sha,
        "commit": sha,
        "ruleset": RULESET,
        "ruleset_version": RULESET_VERSION,
        "profile": "balanced",
        "complete": True,
        "scan_options": {},
        "scanned_at": scanned_at,
        "index": {"name": "repobeagle", "version": VERSION, "mode": mode},
    }
    if not local:
        meta["image_ref"] = "ghcr.io/javierbits/repobeagle@" + image_digest
        meta["image_digest"] = image_digest
    return {"verdict": "GREEN", "meta": meta}


with tempfile.TemporaryDirectory() as td:
    tdp = Path(td)
    report = tdp / "report.json"
    bundle = tdp / "report.sigstore.json"
    args = SimpleNamespace(profile="balanced", sign=False)
    sha = "b" * 40
    now = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    old = "2020-01-01T00:00:00Z"
    saved_env = {
        key: os.environ.get(key) for key in ("BEAGLE_IMAGE", "BEAGLE_INDEX_MAX_AGE_SECONDS")
    }
    try:
        os.environ["BEAGLE_INDEX_MAX_AGE_SECONDS"] = str(7 * 86400)
        os.environ.pop("BEAGLE_IMAGE", None)

        def current(doc, *, local=False):
            report.write_text(json.dumps(doc), encoding="utf-8")
            return index._index_report_current(report, bundle, sha, local, args)

        check("producer reuses a fresh GitHub report", current(producer_report("github", now)))
        check(
            "producer refreshes a stale GitHub report",
            not current(producer_report("github", old)),
        )
        check(
            "producer reuses a fresh Hugging Face report",
            current(producer_report("huggingface", now)),
        )
        check(
            "producer refreshes a stale Hugging Face report",
            not current(producer_report("huggingface", old)),
        )
        check(
            "producer preserves a stale ModelScope report",
            current(producer_report("modelscope", old)),
        )

        os.environ["BEAGLE_IMAGE"] = "ghcr.io/javierbits/repobeagle@sha256:" + "c" * 64
        check(
            "producer refreshes when the pinned scanner image digest differs",
            not current(producer_report("github", now)),
        )
        matching = producer_report("github", now, image_digest="sha256:" + "c" * 64)
        check(
            "producer reuses a report from the pinned scanner image digest",
            current(matching),
        )
        check(
            "producer preserves a local build without an image digest",
            current(producer_report("local", now, local=True), local=True),
        )
    finally:
        for key, value in saved_env.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value

with tempfile.TemporaryDirectory() as td:
    tdp = Path(td)
    inputs = tdp / "input"
    shutil.copytree(FIXTURES / "control-clean", inputs / "clean")
    shutil.copytree(FIXTURES / "trap-gha", inputs / "gha")
    clean, gha = inputs / "clean", inputs / "gha"

    out1, summary1 = tdp / "public1", tdp / "summary1.json"
    r, doc = build(out1, clean, gha, summary=summary1)
    check(
        "a curated local set builds signed-report results and pages",
        r.returncode == 0 and doc.get("scanned") == 2 and len(result_files(out1)) == 2,
        (r.stderr or r.stdout)[-500:],
    )
    index = (out1 / "index.html").read_text(encoding="utf-8")
    check(
        "the index is searchable and lists both repositories",
        '<input id="q"' in index
        and "local/clean" in index
        and "local/gha" in index
        and "Filter by repository or verdict" in index,
        index[:300],
    )
    page = (out1 / "repo" / "local" / "clean.html").read_text(encoding="utf-8")
    check(
        "a repository page links its report and the index",
        "results/local/clean@" in page and "../../index.html" in page and "RepoBeagle" in page,
        page[-300:],
    )
    check("an unsigned local build says so", "built without signing" in index, index[:200])

    # SHA refresh skip: unchanged trees are not rescanned and the pages are regenerated.
    r2, doc2 = build(out1, clean, gha, summary=tdp / "summary2.json")
    check(
        "unchanged HEAD SHA is skipped",
        r2.returncode == 0 and doc2.get("skipped") == 2 and doc2.get("scanned") == 0,
        json.dumps(doc2)[:300],
    )

    time.sleep(1.1)
    (clean / "README.md").open("a").write("\nchanged\n")
    r3, doc3 = build(out1, clean, gha, summary=tdp / "summary3.json")
    shas = sorted(p.name.split("@")[1][:-5] for p in result_files(out1))
    check(
        "only the changed tree is rescanned and history accumulates",
        r3.returncode == 0
        and doc3.get("scanned") == 1
        and doc3.get("skipped") == 1
        and len(result_files(out1)) == 3,
        json.dumps(doc3)[:300],
    )
    original = {f: f.read_bytes() for f in result_files(out1)}
    (out1 / "catalog.json").unlink()
    rebuild = run("--out", out1, "--rebuild")
    revisions = json.loads((out1 / "catalog.json").read_bytes())["revisions"]
    check(
        "offline rebuild preserves exact report bytes and produces a page per revision",
        rebuild.returncode == 0
        and len(revisions) == 3
        and sum(r["latest"] for r in revisions) == 2
        and all((out1 / r["page"]).is_file() and (out1 / r["report"]).is_file() for r in revisions)
        and all(f.read_bytes() == b for f, b in original.items()),
    )
    check(
        "offline rebuild rejects signing or scan arguments",
        run("--rebuild", "--out", out1, "--sign").returncode == 1
        and run("--rebuild", "--out", out1, clean).returncode == 1,
    )
    index3 = (out1 / "index.html").read_text(encoding="utf-8")
    check(
        "the index points at the newest report for the changed repository",
        shas[-1][:12] in index3 and "local/clean" in index3,
        shas[-1],
    )
    page3 = (out1 / "repo" / "local" / "clean.html").read_text(encoding="utf-8")
    clean_shas = sorted(p.name.split("@")[1][:-5] for p in result_files(out1) if "clean@" in p.name)
    check(
        "a repository page lists every scanned commit in its history",
        "Scan history" in page3
        and all(s[:12] in page3 for s in clean_shas)
        and len(clean_shas) == 2,
        page3[-500:],
    )

    # Follow the generated links offline, across both revisions of the changed repository.
    clean_reports = {p.resolve() for p in result_files(out1) if "clean@" in p.name}
    clean_page = out1 / "repo" / "local" / "clean.html"
    links = local_links(clean_page)
    check(
        "a repository page links the report of both revisions and the index",
        len(clean_reports) == 2
        and clean_reports <= links
        and (out1 / "index.html").resolve() in links
        and clean_page.resolve() in local_links(out1 / "index.html"),
        str(sorted(map(str, links))),
    )
    broken = broken_links(out1)
    check("every local link stays in the output and has a file", not broken, str(broken))
    historical = next(
        out1 / r["report"] for r in revisions if not r["latest"] and "clean@" in r["report"]
    )
    moved = historical.rename(tdp / "missing-report.json")
    broken = broken_links(out1)
    moved.rename(historical)
    check(
        "a missing historical report is caught as a broken link",
        any(b.startswith("repo/local/clean.html") and historical.name in b for b in broken),
        str(broken),
    )

    # A result produced by an older ruleset/tool is not reusable: the same SHA is rescanned.
    stale = sorted((out1 / "results" / "local").glob("clean@*.json"))[-1]
    stale_doc = json.loads(stale.read_text(encoding="utf-8"))
    stale_doc["meta"]["ruleset_version"] = "0.0.0"
    stale.write_text(json.dumps(stale_doc), encoding="utf-8")
    r3b, doc3b = build(out1, clean, gha, summary=tdp / "summary3b.json")
    check(
        "a stale ruleset version forces a rescan of the same SHA",
        r3b.returncode == 0 and doc3b.get("scanned") == 1 and doc3b.get("skipped") == 1,
        json.dumps(doc3b)[:300],
    )

    # A result produced by an older scanner release is not reusable either.
    stale = sorted((out1 / "results" / "local").glob("clean@*.json"))[-1]
    stale_doc = json.loads(stale.read_text(encoding="utf-8"))
    stale_doc["meta"]["index"]["version"] = "0.0.0"
    stale.write_text(json.dumps(stale_doc), encoding="utf-8")
    r3c, doc3c = build(out1, clean, gha, summary=tdp / "summary3c.json")
    check(
        "a stale scanner version forces a rescan of the same SHA",
        r3c.returncode == 0 and doc3c.get("scanned") == 1 and doc3c.get("skipped") == 1,
        json.dumps(doc3c)[:300],
    )

    # --repos FILE parsing, comments, dedupe, and a bad entry that must not abort the run.
    repos = tdp / "repos.txt"
    repos.write_text(f"# curated\n{clean}\n\n{gha}\n{clean}\nnot-a-repo\n", encoding="utf-8")
    out2, summary4 = tdp / "public2", tdp / "summary4.json"
    r4, doc4 = build(out2, "--repos", repos, summary=summary4)
    check(
        "--repos parses comments/dedupe and isolates a bad entry",
        r4.returncode == 0 and doc4.get("scanned") == 2 and doc4.get("failed") == 1,
        json.dumps(doc4)[:400],
    )

    # Cap limits scans per run.
    out3, summary5 = tdp / "public3", tdp / "summary5.json"
    r5, doc5 = build(out3, clean, gha, summary=summary5, extra=("--cap", "1"))
    check(
        "--cap bounds the entries scanned in one run",
        r5.returncode == 0 and doc5.get("scanned") == 1 and len(result_files(out3)) == 1,
        json.dumps(doc5)[:300],
    )

    # Signing path: local cosign key (CI without cosign skips this block).
    if shutil.which("cosign"):
        keys = tdp / "keys"
        keys.mkdir()
        gen = subprocess.run(
            ["cosign", "generate-key-pair"],
            cwd=keys,
            capture_output=True,
            text=True,
            env=dict(os.environ, COSIGN_PASSWORD=""),
        )
        check(
            "cosign key pair generated",
            gen.returncode == 0 and (keys / "cosign.key").is_file(),
            gen.stderr[-300:],
        )
        # Ephemeral test signatures never need a public transparency log.
        os.environ["TEST_COSIGN"] = shutil.which("cosign")
        wrapper = keys / "cosign"
        wrapper.write_text(
            '#!/bin/sh\nif [ "$1" = sign-blob ]; then\n'
            '  set -- "$@" --use-signing-config=false --tlog-upload=false\nfi\n'
            'exec "$TEST_COSIGN" "$@"\n'
        )
        wrapper.chmod(0o700)
        os.environ["PATH"] = str(keys) + os.pathsep + os.environ["PATH"]
        out4 = tdp / "public4"
        r6, doc6 = build(
            out4, clean, "--sign", "--key", keys / "cosign.key", summary=tdp / "summary6.json"
        )
        reports = [p for p in result_files(out4) if not p.name.endswith(".sigstore.json")]
        bundles = [p for p in result_files(out4) if p.name.endswith(".sigstore.json")]
        check(
            "--sign publishes the bundle next to the report",
            r6.returncode == 0
            and len(reports) == 1
            and len(bundles) == 1
            and doc6.get("scanned") == 1,
            json.dumps(doc6)[:300],
        )
        ver = subprocess.run(
            [
                sys.executable,
                str(SCANNER),
                "verify",
                "--report",
                str(reports[0]),
                "--bundle",
                str(bundles[0]),
                "--key",
                str(keys / "cosign.pub"),
            ],
            cwd=ROOT,
            capture_output=True,
            text=True,
            timeout=120,
            env=dict(os.environ, XDG_CACHE_HOME=str(tdp / "verify"), BEAGLE_NO_UPDATE_CHECK="1"),
        )
        check(
            "a published page's signed report verifies",
            ver.returncode == 0,
            (ver.stdout + ver.stderr)[-400:],
        )
        # Pick a report with different bytes: out1 also contains a byte-identical report
        # for the signed tree, so sorting by name can otherwise select the same content.
        unrelated = next(p for p in result_files(out1) if p.read_bytes() != reports[0].read_bytes())
        tampered = tdp / "tampered-report.json"
        for payload in (reports[0].read_bytes() + b" ", unrelated.read_bytes()):
            tampered.write_bytes(payload)
            args = [str(tampered) if arg == str(reports[0]) else arg for arg in ver.args]
            rejected = subprocess.run(args, cwd=ROOT, capture_output=True, timeout=120)
            check(
                "reject changed bytes or unrelated report",
                rejected.returncode == 1 and b"SIGNATURE INVALID" in rejected.stderr,
            )
        index4 = (out4 / "index.html").read_text(encoding="utf-8")
        page4 = (out4 / "repo" / "local" / "clean.html").read_text(encoding="utf-8")
        check(
            "a signed build advertises signature and bundle",
            "Sigstore-signed" in index4 and "Sigstore bundle" in page4,
            index4[:200],
        )
    else:
        print("SKIP index signing (cosign is not installed)")

sys.exit(fail)

#!/usr/bin/env python3
"""index --skills: signed/SHA-pinned verdict index for local skills and skills.sh URLs."""

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parent.parent
SCANNER = ROOT / "repobeagle.py"
FIXTURES = ROOT / "tests" / "fixtures"
fail = 0

sys.path.insert(0, str(ROOT))
from repobeagle import skills_index
from repobeagle.core import VERSION
from repobeagle.rules.privacy import RULESET
from repobeagle.rules.version import RULESET_VERSION


def check(name, ok, detail=""):
    global fail
    print(("PASS " if ok else "FAIL ") + name + (f" — {detail}" if detail and not ok else ""))
    if not ok:
        fail = 1


def run(*args, env=None, timeout=900):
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
            **(env or {}),
        ),
    )


def test_resolution():
    tmp = Path(tempfile.mkdtemp())
    clean = tmp / "clean-skill"
    clean.mkdir()
    (clean / "SKILL.md").write_text(
        "---\nname: clean-skill\ndescription: A clean skill.\n---\n# Clean\nHello.\n",
        encoding="utf-8",
    )
    got = skills_index.resolve_entry(str(clean))
    check(
        "local skill resolves to kind local",
        got["kind"] == "local" and got["slug"] == "local/clean-skill",
        str(got),
    )
    check(
        "local skill pins a 40-hex tree digest",
        bool(re.fullmatch(r"[0-9a-f]{40}", got["sha"])),
        str(got.get("sha")),
    )

    got = skills_index.resolve_entry("https://skills.sh/vercel-labs/skills/find-skills")
    check(
        "skills.sh GitHub URL resolves to kind github + selector",
        got["kind"] == "github"
        and got["selector"] == "find-skills"
        and got["target"] == "https://github.com/vercel-labs/skills.git",
        str(got),
    )

    got = skills_index.resolve_entry("https://skills.sh/site/uizze.sh/ui-taste")
    check(
        "skills.sh site URL resolves to kind url",
        got["kind"] == "url"
        and got["target"] == "https://uizze.sh/.well-known/agent-skills/ui-taste"
        and got["selector"] is None,
        str(got),
    )

    # Invalid entries become failed rows instead of crashing the run.
    out = tmp / "public"
    args = SimpleNamespace(timeout=10, sign=False, key=None, no_docker=True)
    row = skills_index._scan_entry("https://skills.sh/trending", out, out / "skills", args)
    check(
        "invalid entry becomes a failed row",
        row["status"] == "failed" and bool(row.get("reason")),
        str(row),
    )
    print("PASS entry resolution")


def test_deterministic_ordering():
    tmp = Path(tempfile.mkdtemp())
    out = tmp / "public"
    base = out / "skills"
    results = base / "results"
    specs = [
        ("zeta/skill-b", "zeta", "skill-b", "b" * 40, "GREEN"),
        ("alpha/skill-a", "alpha", "skill-a", "a" * 40, "RED"),
        ("alpha/skill-a", "alpha", "skill-a", "c" * 40, "YELLOW"),
    ]
    for slug, owner, name, sha, verdict in specs:
        report = results / owner / f"{name}@{sha}.json"
        report.parent.mkdir(parents=True, exist_ok=True)
        report.write_text(
            json.dumps(
                {
                    "version": "test",
                    "verdict": verdict,
                    "counts": {"critical": 0, "high": 0, "medium": 0, "low": 0},
                    "findings": [],
                    "meta": {
                        "target": f"https://example.invalid/{slug}",
                        "scanned_at": "2026-01-01T00:00:00Z",
                        "ruleset": RULESET,
                        "ruleset_version": RULESET_VERSION,
                        "profile": "balanced",
                        "complete": True,
                        "index": {
                            "name": "repobeagle-skills",
                            "version": VERSION,
                            "kind": "url",
                            "slug": slug,
                            "sha": sha,
                            "entry": f"https://skills.sh/{slug}",
                            "selector": None,
                        },
                    },
                }
            ),
            encoding="utf-8",
        )
    rows = skills_index._collect(out, base)
    got = [(r["slug"], r["sha"]) for r in rows]
    expected = sorted((slug, sha) for slug, _, _, sha, _ in specs)
    check(
        "index entries sort deterministically by slug/sha", got == expected, f"{got} != {expected}"
    )
    print("PASS deterministic ordering")


def _write_report(
    base,
    owner,
    name,
    sha,
    *,
    meta_sha=None,
    slug=None,
    kind="url",
    verdict="GREEN",
    meta_extra=None,
    index_extra=None,
    entry="https://skills.sh/example/skill",
):
    report = base / "results" / owner / f"{name}@{sha}.json"
    report.parent.mkdir(parents=True, exist_ok=True)
    meta = {
        "target": "https://example.invalid/skill",
        "scanned_at": "2026-01-01T00:00:00Z",
        "ruleset": RULESET,
        "ruleset_version": RULESET_VERSION,
        "profile": "balanced",
        "complete": True,
        "index": {
            "name": "repobeagle-skills",
            "version": VERSION,
            "kind": kind,
            "slug": slug if slug is not None else f"{owner}/{name}",
            "sha": meta_sha if meta_sha is not None else sha,
            "entry": entry,
            "selector": None,
        },
    }
    if meta_extra:
        meta.update(meta_extra)
    if index_extra:
        meta["index"].update(index_extra)
    report.write_text(
        json.dumps(
            {
                "version": "test",
                "verdict": verdict,
                "counts": {"critical": 0, "high": 0, "medium": 0, "low": 0},
                "findings": [],
                "meta": meta,
            }
        ),
        encoding="utf-8",
    )
    return report


def test_forged_and_symlinked_reports():
    tmp = Path(tempfile.mkdtemp())
    out = tmp / "public"
    base = out / "skills"
    good = "a" * 40
    _write_report(base, "alpha", "skill-a", good)
    # Wrong sha in meta.index vs filename.
    _write_report(base, "alpha", "skill-badsha", good, meta_sha="b" * 40)
    # Wrong slug vs path.
    _write_report(base, "alpha", "skill-badslug", good, slug="other/skill-badslug")
    # Local kind outside local/ owner.
    _write_report(base, "alpha", "skill-badkind", good, kind="local")
    # Symlinked report pointing outside base.
    outside = tmp / "outside.json"
    outside.write_text(
        json.dumps(
            {
                "verdict": "GREEN",
                "counts": {},
                "findings": [],
                "meta": {
                    "index": {
                        "name": "repobeagle-skills",
                        "kind": "url",
                        "slug": "alpha/skill-link",
                        "sha": good,
                        "entry": "https://skills.sh/example/skill",
                        "selector": None,
                    }
                },
            }
        ),
        encoding="utf-8",
    )
    link = base / "results" / "alpha" / f"skill-link@{good}.json"
    link.parent.mkdir(parents=True, exist_ok=True)
    link.symlink_to(outside)
    rows = skills_index._collect(out, base)
    slugs = [r["slug"] for r in rows]
    check("only the valid stored report is collected", slugs == ["alpha/skill-a"], str(slugs))
    check(
        "forged sha report rejected",
        skills_index._validate_report(
            base / "results" / "alpha" / f"skill-badsha@{good}.json", out, base
        )
        is None,
    )
    check(
        "symlinked report rejected",
        skills_index._validate_report(link, out, base) is None,
    )
    # --rebuild renders only validated rows.
    r = run("--skills", "--rebuild", "--out", out)
    doc = json.loads((base / "index.json").read_text(encoding="utf-8"))
    check(
        "--rebuild renders only validated rows",
        r.returncode == 0 and [e["slug"] for e in doc["entries"]] == ["alpha/skill-a"],
        f"rc={r.returncode} entries={[e['slug'] for e in doc.get('entries', [])]}",
    )
    print("PASS forged and symlinked reports")


def test_build_and_html():
    tmp = Path(tempfile.mkdtemp())
    clean = tmp / "clean-skill"
    clean.mkdir()
    (clean / "SKILL.md").write_text(
        "---\nname: clean-skill\ndescription: A clean skill.\n---\n# Clean skill\nSummarize text.\n",
        encoding="utf-8",
    )
    trap = tmp / "trap-skill"
    shutil.copytree(FIXTURES / "trap-skill", trap)
    out = tmp / "public"
    summary_path = tmp / "summary.json"
    r = run(
        "--skills",
        clean,
        trap,
        "--out",
        out,
        "--no-docker",
        "--no-osv",
        "--no-trust",
        "--no-color",
        "--json",
        summary_path,
    )
    check("CLI exits 0 when entries are published", r.returncode == 0, r.stderr[-500:])
    index_path = out / "skills" / "index.json"
    html_path = out / "skills" / "index.html"
    check("skills index.json exists", index_path.is_file())
    check("skills index.html exists", html_path.is_file())
    doc = json.loads(index_path.read_text(encoding="utf-8")) if index_path.is_file() else {}
    entries = doc.get("entries") or []
    by_slug = {e["slug"]: e for e in entries}
    check(
        "index has 2 entries",
        len(entries) == 2 and set(by_slug) == {"local/clean-skill", "local/trap-skill"},
        str(sorted(by_slug)),
    )
    check(
        "clean skill is GREEN",
        by_slug.get("local/clean-skill", {}).get("verdict") == "GREEN",
        str(by_slug.get("local/clean-skill")),
    )
    check(
        "trap skill is RED",
        by_slug.get("local/trap-skill", {}).get("verdict") == "RED",
        str(by_slug.get("local/trap-skill")),
    )
    check(
        "entry shas are 40-hex",
        all(bool(re.fullmatch(r"[0-9a-f]{40}", str(e.get("sha")))) for e in entries),
        str([e.get("sha") for e in entries]),
    )
    for e in entries:
        report = out / e["report"]
        check(f"report exists for {e['slug']}", report.is_file(), str(report))
        data = json.loads(report.read_text(encoding="utf-8")) if report.is_file() else {}
        idx = (data.get("meta") or {}).get("index") or {}
        check(
            f"report meta.index fields for {e['slug']}",
            idx.get("name") == "repobeagle-skills"
            and idx.get("kind") == "local"
            and idx.get("slug") == e["slug"]
            and idx.get("sha") == e["sha"]
            and bool(idx.get("entry")),
            str(idx),
        )
    html = html_path.read_text(encoding="utf-8") if html_path.is_file() else ""
    check(
        "index.html contains both slugs",
        "local/clean-skill" in html and "local/trap-skill" in html,
    )
    check(
        "index.html states static pinned verdicts and has no script",
        "pinned revision" in html and "<script" not in html.lower(),
    )
    counts = doc.get("counts") or {}
    check(
        "index counts match verdicts",
        counts == {"entries": 2, "green": 1, "red": 1, "yellow": 0, "incomplete": 0, "failed": 0},
        str(counts),
    )
    summary = json.loads(summary_path.read_text(encoding="utf-8")) if summary_path.is_file() else {}
    check(
        "summary counts match",
        summary.get("scanned") == 2
        and summary.get("skipped") == 0
        and summary.get("failed") == 0
        and summary.get("published") == ["local/clean-skill", "local/trap-skill"]
        and summary.get("out") == str(out)
        and len(summary.get("results") or []) == 2,
        str(summary),
    )
    # Rebuild from stored results without scanning.
    r2 = run("--skills", "--rebuild", "--out", out)
    check("--rebuild exits 0", r2.returncode == 0, r2.stderr[-300:])
    doc2 = json.loads(index_path.read_text(encoding="utf-8"))
    check(
        "--rebuild reproduces the same entry ordering",
        [(e["slug"], e["sha"]) for e in doc2.get("entries") or []]
        == [(e["slug"], e["sha"]) for e in entries],
    )
    print("PASS build and html")


def test_skip_stale_bundle_and_symlink_output():
    tmp = Path(tempfile.mkdtemp())
    clean = tmp / "clean-skill"
    clean.mkdir()
    (clean / "SKILL.md").write_text(
        "---\nname: clean-skill\ndescription: A clean skill.\n---\n# Clean\n",
        encoding="utf-8",
    )
    out = tmp / "public"
    common = [
        "--skills",
        clean,
        "--out",
        out,
        "--no-docker",
        "--no-osv",
        "--no-trust",
        "--no-color",
    ]
    r1 = run(*common, "--json", tmp / "s1.json")
    check("first run scans and publishes", r1.returncode == 0, r1.stderr[-300:])
    s1 = json.loads((tmp / "s1.json").read_text(encoding="utf-8"))
    check("first run scanned 1", s1["scanned"] == 1 and s1["skipped"] == 0, str(s1))
    doc = json.loads((out / "skills" / "index.json").read_text(encoding="utf-8"))
    report = out / doc["entries"][0]["report"]
    original = report.read_bytes()
    # A valid existing report is skipped BEFORE scanning (not rescanned then discarded).
    r2 = run(*common, "--json", tmp / "s2.json")
    s2 = json.loads((tmp / "s2.json").read_text(encoding="utf-8"))
    check(
        "second run skips existing valid report before scanning",
        r2.returncode == 0
        and s2["scanned"] == 0
        and s2["skipped"] == 1
        and report.read_bytes() == original,
        f"rc={r2.returncode} summary={s2}",
    )
    # Stale sibling bundle must not claim signed, and an unsigned rewrite removes it.
    bundle = report.with_name(report.name[: -len(".json")] + ".sigstore.json")
    bundle.write_text("{}", encoding="utf-8")
    report.write_text("{}", encoding="utf-8")
    r3 = run(*common, "--json", tmp / "s3.json")
    doc3 = json.loads((out / "skills" / "index.json").read_text(encoding="utf-8"))
    html3 = (out / "skills" / "index.html").read_text(encoding="utf-8")
    check(
        "stale sigstore bundle is deleted on unsigned rewrite",
        r3.returncode == 0 and not bundle.exists() and doc3["entries"][0]["signed"] is False,
        f"rc={r3.returncode} bundle={bundle.exists()} signed={doc3.get('entries', [{}])[0].get('signed')}",
    )
    check("html does not claim signed report", "signed report.json" not in html3)

    # Symlinked output parent escaping `out` is rejected; nothing written outside.
    out2 = tmp / "public2"
    outside_dir = tmp / "outside"
    outside_dir.mkdir()
    results = out2 / "skills" / "results"
    results.mkdir(parents=True)
    (results / "local").symlink_to(outside_dir)
    r4 = run(
        "--skills",
        clean,
        "--out",
        out2,
        "--no-docker",
        "--no-osv",
        "--no-trust",
        "--no-color",
    )
    check(
        "symlinked output path is rejected",
        r4.returncode == 1 and not list(outside_dir.iterdir()),
        f"rc={r4.returncode} outside={list(outside_dir.iterdir())} stderr={r4.stderr[-300:]}",
    )
    print("PASS skip, stale bundle, symlink output")


def test_progress_sanitized():
    tmp = Path(tempfile.mkdtemp())
    hostile = "bad\x1b[31m\n" + ("x" * 400)
    r = run(
        "--skills",
        hostile,
        "--out",
        tmp / "public",
        "--no-docker",
        "--no-osv",
        "--no-trust",
        "--no-color",
        "--json",
        tmp / "summary.json",
    )
    summary = json.loads((tmp / "summary.json").read_text(encoding="utf-8"))
    result_entry = (summary.get("results") or [{}])[0].get("entry", "")
    check("hostile entry exits 1 (nothing published)", r.returncode == 1, str(r.returncode))
    check(
        "progress output has no control characters",
        "\x1b" not in r.stderr and all(ord(c) >= 32 or c == "\n" for c in r.stderr),
        repr(r.stderr[-300:]),
    )
    progress = [line for line in r.stderr.splitlines() if line.startswith("index: failed")]
    check(
        "progress entry is capped and sanitized",
        bool(progress)
        and len(progress[0]) <= 600
        and "\x1b" not in progress[0]
        and "bad" in progress[0],
        str(progress),
    )
    check(
        "summary entry is capped and sanitized",
        "\x1b" not in result_entry and "\n" not in result_entry and len(result_entry) <= 500,
        repr(result_entry),
    )
    print("PASS progress sanitized")


def test_sign_without_cosign():
    tmp = Path(tempfile.mkdtemp())
    clean = tmp / "clean-skill"
    clean.mkdir()
    (clean / "SKILL.md").write_text(
        "---\nname: clean-skill\ndescription: A clean skill.\n---\n# Clean\n",
        encoding="utf-8",
    )
    empty_bin = tmp / "empty-bin"
    empty_bin.mkdir()
    r = run(
        "--skills",
        clean,
        "--out",
        tmp / "public",
        "--no-docker",
        "--no-osv",
        "--no-trust",
        "--no-color",
        "--sign",
        env={"PATH": str(empty_bin), "HOME": str(tmp / "home")},
    )
    check(
        "--sign without cosign exits 1 with a clear error",
        r.returncode == 1 and "needs cosign" in r.stderr,
        f"rc={r.returncode} stderr={r.stderr[-300:]}",
    )
    print("PASS sign without cosign")


def test_local_pin_covers_node_modules():
    tmp = Path(tempfile.mkdtemp())
    clean = tmp / "clean-skill"
    (clean / "node_modules" / "pkg").mkdir(parents=True)
    (clean / "SKILL.md").write_text(
        "---\nname: clean-skill\ndescription: A clean skill.\n---\n# Clean\n",
        encoding="utf-8",
    )
    dep = clean / "node_modules" / "pkg" / "index.js"
    dep.write_text("module.exports = 1;\n", encoding="utf-8")
    (clean / ".git").mkdir()
    (clean / ".git" / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
    pin1 = skills_index.resolve_entry(str(clean))["sha"]
    (clean / ".git" / "HEAD").write_text("ref: refs/heads/other\n", encoding="utf-8")
    pin1b = skills_index.resolve_entry(str(clean))["sha"]
    check("local pin ignores .git", pin1 == pin1b, f"{pin1} != {pin1b}")
    dep.write_text("module.exports = 2;\n", encoding="utf-8")
    pin2 = skills_index.resolve_entry(str(clean))["sha"]
    check("changing node_modules changes the local pin", pin1 != pin2, f"{pin1} == {pin2}")
    shutil.rmtree(clean / ".git")

    old_files, old_bytes = skills_index._LOCAL_PIN_MAX_FILES, skills_index._LOCAL_PIN_MAX_BYTES
    try:
        skills_index._LOCAL_PIN_MAX_FILES = 1
        try:
            skills_index.resolve_entry(str(clean))
            raised = False
        except ValueError:
            raised = True
        check("local pin rejects too many files", raised)
        skills_index._LOCAL_PIN_MAX_FILES = old_files
        skills_index._LOCAL_PIN_MAX_BYTES = 1
        try:
            skills_index.resolve_entry(str(clean))
            raised = False
        except ValueError:
            raised = True
        check("local pin rejects oversized skill directories", raised)
    finally:
        skills_index._LOCAL_PIN_MAX_FILES, skills_index._LOCAL_PIN_MAX_BYTES = old_files, old_bytes

    out = tmp / "public"
    common = [
        "--skills",
        clean,
        "--out",
        out,
        "--no-docker",
        "--no-osv",
        "--no-trust",
        "--no-color",
    ]
    r1 = run(*common, "--json", tmp / "s1.json")
    s1 = (
        json.loads((tmp / "s1.json").read_text(encoding="utf-8"))
        if (tmp / "s1.json").is_file()
        else {}
    )
    dep.write_text("module.exports = 3;\n", encoding="utf-8")
    r2 = run(*common, "--json", tmp / "s2.json")
    s2 = (
        json.loads((tmp / "s2.json").read_text(encoding="utf-8"))
        if (tmp / "s2.json").is_file()
        else {}
    )
    check(
        "changing node_modules prevents skip and rescans",
        r1.returncode == 0
        and s1.get("scanned") == 1
        and r2.returncode == 0
        and s2.get("scanned") == 1
        and s2.get("skipped") == 0,
        f"r1={r1.returncode} s1={s1} r2={r2.returncode} s2={s2}",
    )
    print("PASS local pin covers node_modules and bounds")


def test_url_pinning_and_no_reuse():
    url = "https://skills.sh/site/uizze.sh/ui-taste"
    resolved = skills_index.resolve_entry(url)
    digest = "sha256:" + "ab" * 32
    base_report = {
        "verdict": "GREEN",
        "counts": {"critical": 0, "high": 0, "medium": 0, "low": 0},
        "findings": [],
        "meta": {
            "target": url,
            "artifact_digest": digest,
            "resolved_revision": digest,
            "scanned_at": "2026-01-01T00:00:00Z",
        },
    }
    sha = skills_index._report_sha(resolved, base_report)
    check("URL sha comes from artifact_digest", sha == "ab" * 20, sha)
    other = json.loads(json.dumps(base_report))
    other["meta"]["scanned_at"] = "2027-02-02T00:00:00Z"
    other["findings"] = [{"rule": "different", "severity": "high"}]
    check(
        "two scans of the same URL content yield the same sha",
        skills_index._report_sha(resolved, other) == sha,
    )
    rev_only = {"meta": {"resolved_revision": "sha256:" + "cd" * 32}}
    check(
        "URL sha falls back to resolved_revision",
        skills_index._report_sha(resolved, rev_only) == "cd" * 20,
    )
    try:
        skills_index._report_sha(resolved, {"meta": {}})
        raised = False
    except ValueError:
        raised = True
    check("URL report with no digest fails instead of inventing a sha", raised)

    tmp = Path(tempfile.mkdtemp())
    out = tmp / "public"
    base = out / "skills"
    _write_report(
        base,
        resolved["owner"],
        resolved["name"],
        sha,
        kind="url",
        entry=url,
        meta_extra={"artifact_digest": digest, "resolved_revision": digest},
    )
    check(
        "URL entries are never skipped from a stored report",
        skills_index._existing_for(out, base, resolved, sign=False, key=None) is None,
    )
    gh = skills_index.resolve_entry("https://skills.sh/vercel-labs/skills/find-skills")
    _write_report(base, gh["owner"], gh["name"], sha, kind="github", entry=gh["entry"])
    check(
        "github entry with no pre-resolved sha does not reuse an old report",
        skills_index._existing_for(out, base, gh, sign=False, key=None) is None,
    )

    writes = []
    original_run = skills_index.subprocess.run

    def fake_run(cmd, **kwargs):
        out_json = Path(cmd[cmd.index("--json") + 1])
        writes.append(list(cmd))
        out_json.write_text(json.dumps(base_report), encoding="utf-8")
        return SimpleNamespace(returncode=0, stdout="", stderr="")

    args = SimpleNamespace(timeout=10, sign=False, key=None, no_docker=True, profile="balanced")
    try:
        skills_index.subprocess.run = fake_run
        r1 = skills_index._scan_entry(url, out, base, args)
        r2 = skills_index._scan_entry(url, out, base, args)
    finally:
        skills_index.subprocess.run = original_run
    check(
        "URL entry rescans and pins artifact_digest deterministically",
        r1["status"] == "scanned"
        and r2["status"] == "scanned"
        and r1["sha"] == r2["sha"] == sha
        and "--consumer" in writes[0]
        and "--no-cache" in writes[0],
        f"r1={r1} r2={r2} cmd={writes[:1]}",
    )
    report_path = base / "results" / resolved["owner"] / f"{resolved['name']}@{sha}.json"
    doc = json.loads(report_path.read_text(encoding="utf-8"))
    check(
        "URL report meta.index.sha is the artifact digest",
        (doc.get("meta") or {}).get("index", {}).get("sha") == sha,
        str(doc.get("meta")),
    )
    print("PASS URL pinning and no stale reuse")


def test_validate_report_rejects_stale():
    tmp = Path(tempfile.mkdtemp())
    out = tmp / "public"
    base = out / "skills"
    good_sha = "e" * 40
    _write_report(base, "alpha", "fresh", good_sha)
    stale_specs = [
        ("oldversion", {"index_extra": {"version": "0.0.1"}}),
        ("oldruleset", {"meta_extra": {"ruleset": "other"}}),
        ("oldrulesetver", {"meta_extra": {"ruleset_version": "0"}}),
        ("strictprofile", {"meta_extra": {"profile": "strict"}}),
        ("incomplete", {"meta_extra": {"complete": False}}),
        ("missingcomplete", {"meta_extra": {"complete": None}}),
    ]
    rejected = True
    for idx, (name, kw) in enumerate(stale_specs):
        report = _write_report(base, "alpha", name, f"{idx:040x}", **kw)
        if skills_index._validate_report(report, out, base) is not None:
            rejected = False
    check("stale reports are rejected by validation", rejected)
    rows = skills_index._collect(out, base)
    check(
        "collect keeps current and incomplete reports, rejects stale/missing-complete",
        [r["slug"] for r in rows] == ["alpha/fresh", "alpha/incomplete"],
        str([r["slug"] for r in rows]),
    )
    inc = next((r for r in rows if r["slug"] == "alpha/incomplete"), {})
    check("incomplete report is published with complete=false", inc.get("complete") is False)
    inc_report = base / "results" / "alpha" / f"incomplete@{'2':0>40}.json"
    check(
        "incomplete report is never reused as current",
        skills_index._validate_report(inc_report, out, base) is None,
    )
    r = run("--skills", "--rebuild", "--out", out)
    doc = (
        json.loads((base / "index.json").read_text(encoding="utf-8"))
        if (base / "index.json").is_file()
        else {}
    )
    check(
        "--rebuild publishes current and incomplete, rejects stale/missing-complete",
        r.returncode == 0
        and [e["slug"] for e in doc.get("entries") or []] == ["alpha/fresh", "alpha/incomplete"]
        and any(
            e["slug"] == "alpha/incomplete" and e.get("complete") is False
            for e in doc.get("entries") or []
        ),
        f"rc={r.returncode} entries={[(e.get('slug'), e.get('complete')) for e in doc.get('entries', [])]}",
    )
    print("PASS stale report validation")


def test_all_failed_with_old_rows_exits_1():
    tmp = Path(tempfile.mkdtemp())
    out = tmp / "public"
    base = out / "skills"
    _write_report(base, "alpha", "old-skill", "f" * 40)
    r = run(
        "--skills",
        "https://skills.sh/trending",
        "--out",
        out,
        "--no-docker",
        "--no-osv",
        "--no-trust",
        "--no-color",
        "--json",
        tmp / "summary.json",
    )
    summary = (
        json.loads((tmp / "summary.json").read_text(encoding="utf-8"))
        if (tmp / "summary.json").is_file()
        else {}
    )
    doc = (
        json.loads((base / "index.json").read_text(encoding="utf-8"))
        if (base / "index.json").is_file()
        else {}
    )
    check(
        "all entries failed with old rows rendered still exits 1",
        r.returncode == 1
        and summary.get("scanned") == 0
        and summary.get("failed") == 1
        and [e["slug"] for e in doc.get("entries") or []] == ["alpha/old-skill"],
        f"rc={r.returncode} summary={summary} entries={[e.get('slug') for e in doc.get('entries', [])]}",
    )
    print("PASS all-failed exit code")


def test_scan_flags_profile_and_privacy():
    resolved = {"scan_target": "https://example.invalid/skill", "kind": "url"}
    a = SimpleNamespace(profile="strict", timeout=60, no_docker=True)
    cmd = skills_index._scan_command(resolved, Path("/tmp/r.json"), a)
    check(
        "scan command passes consumer, no-cache, and profile",
        "--consumer" in cmd and "--no-cache" in cmd and "--strict" in cmd,
        str(cmd),
    )
    a = SimpleNamespace(profile="relaxed", timeout=60, no_docker=False)
    check(
        "relaxed profile maps to --relaxed",
        "--relaxed" in skills_index._scan_command(resolved, Path("/tmp/r.json"), a),
    )
    try:
        skills_index._scan_command(resolved, Path("/tmp/r.json"), SimpleNamespace(profile="bogus"))
        raised = False
    except ValueError:
        raised = True
    check("invalid profile is rejected", raised)

    tmp = Path(tempfile.mkdtemp())
    clean = tmp / "clean-skill"
    clean.mkdir()
    (clean / "SKILL.md").write_text(
        "---\nname: clean-skill\ndescription: A clean skill.\n---\n# Clean\n",
        encoding="utf-8",
    )
    r = run(
        "--skills",
        clean,
        "--out",
        tmp / "public",
        "--no-docker",
        "--no-osv",
        "--no-trust",
        "--no-color",
        "--profile",
        "strict",
        "--json",
        tmp / "s.json",
    )
    s = (
        json.loads((tmp / "s.json").read_text(encoding="utf-8"))
        if (tmp / "s.json").is_file()
        else {}
    )
    index_path = tmp / "public" / "skills" / "index.json"
    doc = json.loads(index_path.read_text(encoding="utf-8")) if index_path.is_file() else {}
    entry = (doc.get("entries") or [{}])[0]
    report = tmp / "public" / entry.get("report", "") if entry.get("report") else None
    meta_profile = None
    if report and report.is_file():
        meta_profile = (json.loads(report.read_text(encoding="utf-8")).get("meta") or {}).get(
            "profile"
        )
    check(
        "--profile strict is forwarded and its report is published",
        r.returncode == 0
        and s.get("scanned") == 1
        and meta_profile == "strict"
        and len(doc.get("entries") or []) == 1,
        f"rc={r.returncode} s={s} meta_profile={meta_profile}",
    )
    r2 = run(
        "--skills",
        clean,
        "--out",
        tmp / "public",
        "--no-docker",
        "--no-osv",
        "--no-trust",
        "--no-color",
        "--privacy-only",
    )
    check(
        "--privacy-only is rejected for --skills with exit 2",
        r2.returncode == 2 and "privacy-only" in r2.stderr,
        f"rc={r2.returncode} stderr={r2.stderr[-300:]}",
    )
    print("PASS scan flags profile and privacy")


def test_sign_key_roundtrip():
    tmp = Path(tempfile.mkdtemp())
    clean = tmp / "clean-skill"
    clean.mkdir()
    (clean / "SKILL.md").write_text(
        "---\nname: clean-skill\ndescription: A clean skill.\n---\n# Clean\n",
        encoding="utf-8",
    )
    fake_bin = tmp / "bin"
    fake_bin.mkdir()
    cosign = fake_bin / "cosign"
    cosign.write_text(
        """#!/usr/bin/env python3
import hashlib, json, os, sys

args = sys.argv[1:]
cmd = args[0] if args else ""
opts = {"--bundle": None, "--key": None}
pos = []
i = 1
while i < len(args):
    tok = args[i]
    if tok in opts:
        opts[tok] = args[i + 1]
        i += 2
        continue
    if tok.startswith("-"):
        i += 1
        continue
    pos.append(tok)
    i += 1
blob = pos[0] if pos else None
key = opts["--key"]
bundle = opts["--bundle"]

if cmd == "public-key":
    if not key or not os.path.isfile(key):
        print("missing private key", file=sys.stderr)
        sys.exit(1)
    data = open(key, "rb").read()
    if not data.startswith(b"PRIVATE:"):
        print("not a private key", file=sys.stderr)
        sys.exit(1)
    sys.stdout.buffer.write(b"PUBLIC:" + data[len(b"PRIVATE:"):].strip() + b"\\n")
    sys.exit(0)

if cmd == "sign-blob":
    if not key or not os.path.isfile(key) or not bundle or not blob:
        print("bad sign-blob args", file=sys.stderr)
        sys.exit(1)
    kd = open(key, "rb").read()
    if not kd.startswith(b"PRIVATE:"):
        print("sign-blob needs a private key", file=sys.stderr)
        sys.exit(1)
    secret = kd[len(b"PRIVATE:"):].strip()
    sig = hashlib.sha256(open(blob, "rb").read() + b"|" + secret).hexdigest()
    open(bundle, "w").write(json.dumps({"sig": sig}))
    sys.exit(0)

if cmd == "verify-blob":
    if not key or not os.path.isfile(key) or not bundle or not blob:
        print("bad verify-blob args", file=sys.stderr)
        sys.exit(1)
    kd = open(key, "rb").read()
    if not kd.startswith(b"PUBLIC:"):
        print("verify-blob requires a public key", file=sys.stderr)
        sys.exit(1)
    secret = kd[len(b"PUBLIC:"):].strip()
    sig = hashlib.sha256(open(blob, "rb").read() + b"|" + secret).hexdigest()
    try:
        got = json.load(open(bundle)).get("sig")
    except Exception:
        got = None
    if got != sig:
        print("signature mismatch", file=sys.stderr)
        sys.exit(1)
    sys.exit(0)

print("unsupported command", file=sys.stderr)
sys.exit(1)
""",
        encoding="utf-8",
    )
    cosign.chmod(0o755)
    priv = tmp / "cosign.key"
    priv.write_bytes(b"PRIVATE:s3cret\n")
    pub = tmp / "cosign.pub"
    pub.write_bytes(b"PUBLIC:s3cret\n")
    env = {"PATH": f"{fake_bin}:{os.environ.get('PATH', '')}", "HOME": str(tmp / "home")}
    out = tmp / "public"
    common = [
        "--skills",
        clean,
        "--out",
        out,
        "--no-docker",
        "--no-osv",
        "--no-trust",
        "--no-color",
    ]
    r1 = run(*common, "--sign", "--key", priv, "--json", tmp / "s1.json", env=env)
    s1 = (
        json.loads((tmp / "s1.json").read_text(encoding="utf-8"))
        if (tmp / "s1.json").is_file()
        else {}
    )
    index_path = out / "skills" / "index.json"
    doc = json.loads(index_path.read_text(encoding="utf-8")) if index_path.is_file() else {}
    entry = (doc.get("entries") or [{}])[0]
    report = out / entry.get("report", "") if entry.get("report") else None
    bundle = (
        report.with_name(report.name[: -len(".json")] + ".sigstore.json")
        if report is not None
        else None
    )
    check(
        "--sign --key derives public key and publishes a signed report",
        r1.returncode == 0
        and s1.get("scanned") == 1
        and entry.get("signed") is True
        and report is not None
        and report.is_file()
        and bundle is not None
        and bundle.is_file(),
        f"rc={r1.returncode} s1={s1} entry={entry} stderr={r1.stderr[-300:]}",
    )
    r2 = run(*common, "--sign", "--key", priv, "--json", tmp / "s2.json", env=env)
    s2 = (
        json.loads((tmp / "s2.json").read_text(encoding="utf-8"))
        if (tmp / "s2.json").is_file()
        else {}
    )
    doc2 = json.loads(index_path.read_text(encoding="utf-8")) if index_path.is_file() else {}
    entry2 = (doc2.get("entries") or [{}])[0]
    check(
        "signed report verifies with derived public key and is skipped",
        r2.returncode == 0
        and s2.get("scanned") == 0
        and s2.get("skipped") == 1
        and entry2.get("signed") is True,
        f"rc={r2.returncode} s2={s2} entry={entry2} stderr={r2.stderr[-300:]}",
    )
    old_path = os.environ.get("PATH", "")
    os.environ["PATH"] = env["PATH"]
    try:
        with_private = skills_index._verify_signed(report, bundle, key=str(priv))
        with_public = skills_index._verify_signed(report, bundle, key=str(pub))
    finally:
        os.environ["PATH"] = old_path
    check(
        "cosign verify-blob rejects a private key and accepts the public key",
        with_private is False and with_public is True,
        f"private={with_private} public={with_public}",
    )
    r3 = run("--skills", "--rebuild", "--out", out, "--key", priv, env=env)
    doc3 = json.loads(index_path.read_text(encoding="utf-8")) if index_path.is_file() else {}
    check(
        "--rebuild --key private derives public key and verifies",
        r3.returncode == 0 and (doc3.get("entries") or [{}])[0].get("signed") is True,
        f"rc={r3.returncode} entries={doc3.get('entries')} stderr={r3.stderr[-300:]}",
    )
    r4 = run("--skills", "--rebuild", "--out", out, "--key", pub, env=env)
    doc4 = json.loads(index_path.read_text(encoding="utf-8")) if index_path.is_file() else {}
    check(
        "--rebuild --key public verifies",
        r4.returncode == 0 and (doc4.get("entries") or [{}])[0].get("signed") is True,
        f"rc={r4.returncode} entries={doc4.get('entries')} stderr={r4.stderr[-300:]}",
    )
    r5 = run(
        "--skills",
        clean,
        "--out",
        tmp / "out2",
        "--no-docker",
        "--no-osv",
        "--no-trust",
        "--no-color",
        "--sign",
        "--key",
        tmp / "missing.key",
        env=env,
    )
    check(
        "--sign with an underivable key fails clearly",
        r5.returncode == 1 and "derive a public key" in r5.stderr,
        f"rc={r5.returncode} stderr={r5.stderr[-300:]}",
    )
    print("PASS sign key roundtrip")


test_resolution()
test_deterministic_ordering()
test_forged_and_symlinked_reports()
test_build_and_html()
test_skip_stale_bundle_and_symlink_output()
test_progress_sanitized()
test_sign_without_cosign()
test_local_pin_covers_node_modules()
test_url_pinning_and_no_reuse()
test_validate_report_rejects_stale()
test_all_failed_with_old_rows_exits_1()
test_scan_flags_profile_and_privacy()
test_sign_key_roundtrip()
print("PASS test_skills_index" if not fail else "FAIL test_skills_index")
sys.exit(fail)

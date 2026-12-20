#!/usr/bin/env python3
"""Protect adapters: profile containment, symlink refusal, overwrite and rollback drift."""

import json
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from repobeagle import product

fail = 0


def check(name, ok, detail=""):
    global fail
    print(("PASS " if ok else "FAIL ") + name + (f" — {detail}" if detail and not ok else ""))
    if not ok:
        fail = 1


def raises_protect(fn):
    try:
        fn()
    except product.ProtectError:
        return True
    except Exception:
        return False
    return False


EXE = "/usr/bin/repobeagle"


with tempfile.TemporaryDirectory() as td:
    td = Path(td)

    # Install/status/rollback sanity, including unchanged reinstall.
    base = td / "base"
    base.mkdir()
    manifest = {"clients": {}}
    entry = product.install_client(base, "omp", EXE, manifest)
    manifest["clients"]["omp"] = entry
    adapter = base / product.NATIVE_CONFIG_PATHS["omp"]
    check("adapter installs under profile", adapter.is_file() and entry["config_created"])
    check(
        "adapter status reports installed",
        product.client_status(base, "omp", EXE)["installed"] is True,
    )
    entry2 = product.install_client(base, "omp", EXE, manifest)
    manifest["clients"]["omp"] = entry2
    check(
        "unchanged reinstall is allowed",
        adapter.is_file() and entry2["file_sha256"] == entry["file_sha256"],
    )
    check(
        "rollback removes untouched adapter",
        product.rollback_client(base, "omp", entry2) == [] and not adapter.exists(),
    )

    # Reinstall must not overwrite a user-modified generated adapter.
    modified = td / "modified"
    modified.mkdir()
    manifest = {"clients": {}}
    entry = product.install_client(modified, "omp", EXE, manifest)
    manifest["clients"]["omp"] = entry
    product._save_manifest(modified, manifest)
    adapter = modified / product.NATIVE_CONFIG_PATHS["omp"]
    user_text = adapter.read_text(encoding="utf-8") + "\n// user edit\n"
    adapter.write_text(user_text, encoding="utf-8")
    check(
        "reinstall refuses user-modified adapter even with manifest",
        raises_protect(lambda: product.install_client(modified, "omp", EXE, manifest))
        and adapter.read_text(encoding="utf-8") == user_text,
    )

    # Rollback preserves user edits and reports drift.
    issues = product.rollback_client(modified, "omp", entry)
    check(
        "rollback preserves user edit and reports drift",
        adapter.read_text(encoding="utf-8") == user_text
        and any("drift" in issue or "modified" in issue for issue in issues),
        issues,
    )

    # Status reports drift for a modified adapter.
    status = product.client_status(modified, "omp", EXE)
    check(
        "status reports adapter drift",
        status["installed"]
        and any("drift" in issue or "modified" in issue for issue in status["issues"]),
        status,
    )

    # Install refuses a symlink parent (pointing outside the profile).
    parent_link = td / "parent-link"
    parent_link.mkdir()
    outside = td / "outside-parent"
    outside.mkdir()
    (parent_link / ".omp").symlink_to(outside, target_is_directory=True)
    manifest = {"clients": {}}
    check(
        "install refuses symlink parent",
        raises_protect(lambda: product.install_client(parent_link, "omp", EXE, manifest))
        and not (outside / "agent" / "extensions" / "repobeagle.js").exists(),
    )

    # Install refuses a symlink leaf without touching its target.
    leaf_link = td / "leaf-link"
    leaf_link.mkdir()
    leaf_dir = leaf_link / ".omp" / "agent" / "extensions"
    leaf_dir.mkdir(parents=True)
    target = td / "outside-leaf.js"
    target.write_text("outside\n", encoding="utf-8")
    (leaf_dir / "repobeagle.js").symlink_to(target)
    manifest = {"clients": {}}
    check(
        "install refuses symlink leaf",
        raises_protect(lambda: product.install_client(leaf_link, "omp", EXE, manifest))
        and target.read_text(encoding="utf-8") == "outside\n",
    )

    # Rollback refuses symlink parents/leaf before resolution, even inside the profile.
    rollback_link = td / "rollback-link"
    rollback_link.mkdir()
    manifest = {"clients": {}}
    entry = product.install_client(rollback_link, "omp", EXE, manifest)
    manifest["clients"]["omp"] = entry
    adapter = rollback_link / product.NATIVE_CONFIG_PATHS["omp"]
    inside_target = rollback_link / "inside-target.js"
    inside_target.write_bytes(adapter.read_bytes())
    adapter.unlink()
    adapter.symlink_to(inside_target)
    issues = product.rollback_client(rollback_link, "omp", entry)
    check(
        "rollback refuses symlink leaf inside profile",
        inside_target.is_file() and issues and any("symlink" in issue for issue in issues),
        issues,
    )

    # Rollback refuses a manifest config redirect to a different file.
    redirect = td / "redirect"
    redirect.mkdir()
    manifest = {"clients": {}}
    entry = product.install_client(redirect, "omp", EXE, manifest)
    manifest["clients"]["omp"] = entry
    other = redirect / "victim.js"
    other.write_bytes((redirect / product.NATIVE_CONFIG_PATHS["omp"]).read_bytes())
    redirected = dict(entry, config="victim.js")
    issues = product.rollback_client(redirect, "omp", redirected)
    check(
        "rollback refuses manifest redirect to a different file",
        other.is_file() and issues and any("redirect" in issue for issue in issues),
        issues,
    )

    # Rollback refuses a manifest path escaping the profile.
    escape_target = td / "escape-victim.js"
    escape_target.write_bytes((redirect / product.NATIVE_CONFIG_PATHS["omp"]).read_bytes())
    escaped = dict(entry, config=str(escape_target))
    issues = product.rollback_client(redirect, "omp", escaped)
    check(
        "rollback refuses manifest path outside profile",
        escape_target.is_file() and issues and any("redirect" in issue for issue in issues),
        issues,
    )

    # Adapter status refuses symlink parents/leaf.
    status_link = td / "status-link"
    status_link.mkdir()
    (status_link / ".omp").symlink_to(outside, target_is_directory=True)
    status = product.client_status(status_link, "omp", EXE)
    check(
        "adapter status reports symlink path",
        not status["installed"] and any("symlink" in issue for issue in status["issues"]),
        status,
    )

    # Gemini installer refuses symlink parent and leaf.
    gemini_parent = td / "gemini-parent"
    gemini_parent.mkdir()
    gemini_outside = td / "gemini-outside"
    gemini_outside.mkdir()
    (gemini_outside / "settings.json").write_text('{"keep": true}\n', encoding="utf-8")
    (gemini_parent / ".gemini").symlink_to(gemini_outside, target_is_directory=True)
    check(
        "gemini install refuses symlink parent",
        raises_protect(
            lambda: product.install_client(gemini_parent, "gemini", EXE, {"clients": {}})
        )
        and (gemini_outside / "settings.json").read_text(encoding="utf-8") == '{"keep": true}\n',
    )

    gemini_leaf = td / "gemini-leaf"
    (gemini_leaf / ".gemini").mkdir(parents=True)
    gemini_target = td / "gemini-target.json"
    gemini_target.write_text('{"keep": true}\n', encoding="utf-8")
    (gemini_leaf / ".gemini" / "settings.json").symlink_to(gemini_target)
    check(
        "gemini install refuses symlink leaf",
        raises_protect(lambda: product.install_client(gemini_leaf, "gemini", EXE, {"clients": {}}))
        and gemini_target.read_text(encoding="utf-8") == '{"keep": true}\n',
    )

    # JSON client installers and status refuse symlink parents and leaves too.
    for client, rel in (
        ("claude", ".claude/settings.json"),
        ("codex", ".codex/hooks.json"),
        ("cursor", ".cursor/hooks.json"),
    ):
        parent = td / f"{client}-parent"
        parent.mkdir()
        outside_client = td / f"{client}-outside"
        outside_client.mkdir()
        (parent / rel.split("/", 1)[0]).symlink_to(outside_client, target_is_directory=True)
        check(
            f"{client} install refuses symlink parent",
            raises_protect(
                lambda p=parent, c=client: product.install_client(p, c, EXE, {"clients": {}})
            )
            and not (outside_client / rel.split("/", 1)[1]).exists(),
        )
        status = product.client_status(parent, client, EXE)
        check(
            f"{client} status reports symlink path",
            not status["installed"] and any("symlink" in issue for issue in status["issues"]),
            status,
        )
        leaf = td / f"{client}-leaf"
        leaf_path = leaf / rel
        leaf_path.parent.mkdir(parents=True)
        target_file = td / f"{client}-target.json"
        target_file.write_text('{"keep": true}\n', encoding="utf-8")
        leaf_path.symlink_to(target_file)
        check(
            f"{client} install refuses symlink leaf",
            raises_protect(
                lambda p=leaf, c=client: product.install_client(p, c, EXE, {"clients": {}})
            )
            and target_file.read_text(encoding="utf-8") == '{"keep": true}\n',
        )

    # Gemini normal install still works and preserves existing settings.
    gemini_ok = td / "gemini-ok"
    (gemini_ok / ".gemini").mkdir(parents=True)
    cfg = gemini_ok / ".gemini" / "settings.json"
    original = {"theme": "dark"}
    cfg.write_text(json.dumps(original), encoding="utf-8")
    manifest = {"clients": {}}
    entry = product.install_client(gemini_ok, "gemini", EXE, manifest)
    doc = json.loads(cfg.read_text(encoding="utf-8"))
    check(
        "gemini install still merges existing settings",
        entry["config"] == ".gemini/settings.json"
        and doc.get("theme") == "dark"
        and product._find_our_hook(doc, "gemini")[0],
        doc,
    )

sys.exit(fail)

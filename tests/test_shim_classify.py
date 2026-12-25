#!/usr/bin/env python3
"""Classifier tests for the default-on shim gate (offline, pure)."""

from __future__ import annotations

import json
import os
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from repobeagle.shim_classify import classify

fail = 0


def check(name, ok, detail=""):
    global fail
    print(("PASS " if ok else "FAIL ") + name + (f" — {detail}" if detail and not ok else ""))
    if not ok:
        fail = 1


def one(argv, cwd="/tmp", env=None):
    base = dict(os.environ)
    base["HOME"] = str(cwd)
    if env:
        base.update(env)
    return classify(argv[0], argv, cwd=cwd, env=base)


def pkg0(r):
    pkgs = r.meta.get("packages") or []
    return pkgs[0] if pkgs else r.meta


def pin_style(r):
    return pkg0(r).get("pin_style")


def pin_index(r):
    return pkg0(r).get("pin_index")


with tempfile.TemporaryDirectory() as td:
    cwd = Path(td)
    # --- git clone ---------------------------------------------------------------
    r = one(["git", "clone", "https://github.com/a/b.git", "dest"], cwd=td)
    check(
        "git clone is a fetch",
        r.kind == "fetch"
        and r.action == "open"
        and r.subject == "https://github.com/a/b.git"
        and r.manager == "git"
        and r.run_now is False
        and r.meta["assessable"] is True
        and r.meta["origin"] == "https://github.com/a/b.git"
        and r.meta["dir"] == "dest",
        repr(r),
    )
    r = one(["git", "clone", "--depth", "1", "-b", "main", "git@github.com:a/b.git"], cwd=td)
    check(
        "git clone branch and scp origin",
        r.kind == "fetch" and r.meta["ref"] == "main" and r.subject == "git@github.com:a/b.git",
        repr(r.meta),
    )
    r = one(["git", "-C", td, "clone", "https://github.com/a/b.git"], cwd=td)
    check("git -C clone", r.kind == "fetch" and r.subject == "https://github.com/a/b.git", repr(r))
    for argv in (
        ["git", "status"],
        ["git", "clone", "./local"],
        ["git", "clone", "/tmp/local"],
    ):
        r = one(argv, cwd=td)
        check(f"git pass-through {argv[1:]}", r.kind == "pass", repr(r))
    r = one(["git", "clone", "file:///tmp/repo"], cwd=td)
    check(
        "git file:// origin is assessed",
        r.kind == "fetch" and r.subject == "file:///tmp/repo",
        repr(r),
    )

    # --- npm / pnpm / yarn -------------------------------------------------------
    r = one(["npm", "install", "left-pad"], cwd=td)
    check(
        "npm install pkg",
        r.kind == "fetch"
        and r.action == "install"
        and r.subject == "npm:left-pad"
        and r.manager == "npm"
        and r.run_now is True
        and pin_style(r) == "npm"
        and pin_index(r) == 2
        and r.meta["version"] is None,
        repr(r),
    )
    r = one(["npm", "install", "-D", "left-pad@1.3.0"], cwd=td)
    check(
        "npm install versioned skips pin",
        r.kind == "fetch" and r.meta["version"] == "1.3.0" and pin_style(r) is None,
        repr(r.meta),
    )
    r = one(["npm", "install", "@scope/pkg"], cwd=td)
    check(
        "npm scoped package",
        r.kind == "fetch" and r.meta["package"] == "@scope/pkg" and pin_index(r) == 2,
        repr(r.meta),
    )
    for argv, needle in (
        (["npm", "install"], "bare install"),
        (["npm", "ci"], "lockfile"),
        (["npm", "install", "--registry", "https://x", "pkg"], "custom registry"),
        (["pnpm", "install", "-r"], "bare install"),
        (["yarn", "install"], "bare install"),
        (["npm", "install", "./local"], "local"),
    ):
        r = one(argv, cwd=td)
        check(
            f"npm unassessed {argv[1:]}",
            r.kind == "fetch" and r.meta.get("assessable") is False and needle in r.meta["reason"],
            repr(r.meta),
        )
    r = one(["npm", "test"], cwd=td)
    check("npm test passes", r.kind == "pass", repr(r))
    r = one(["pnpm", "add", "zod"], cwd=td)
    check(
        "pnpm add pkg",
        r.kind == "fetch" and r.subject == "npm:zod" and r.manager == "pnpm" and r.run_now is True,
        repr(r),
    )
    r = one(["yarn", "add", "zod@3.22.0"], cwd=td)
    check(
        "yarn add versioned",
        r.kind == "fetch" and r.meta["version"] == "3.22.0" and r.manager == "yarn",
        repr(r.meta),
    )

    # --- npx / bunx / dlx / exec -------------------------------------------------
    r = one(["npx", "-y", "cowsay"], cwd=td)
    check(
        "npx pins package",
        r.kind == "fetch"
        and r.action == "execute"
        and r.subject == "npm:cowsay"
        and r.manager == "npx"
        and r.run_now is True
        and pin_index(r) == 2
        and pin_style(r) == "npm",
        repr(r),
    )
    r = one(["npx", "cowsay@1.6.0"], cwd=td)
    check("npx exact version", r.kind == "fetch" and r.meta["version"] == "1.6.0", repr(r.meta))
    r = one(["bunx", "cowsay"], cwd=td)
    check("bunx", r.kind == "fetch" and r.manager == "bunx", repr(r))
    r = one(["pnpm", "dlx", "create-vite"], cwd=td)
    check("pnpm dlx", r.kind == "fetch" and r.manager == "pnpm" and pin_index(r) == 2, repr(r))
    r = one(["npm", "exec", "--yes", "cowsay"], cwd=td)
    check(
        "npm exec",
        r.kind == "fetch" and r.action == "execute" and r.subject == "npm:cowsay",
        repr(r),
    )

    # local node_modules/.bin resolves as a pass-through.
    bin_dir = cwd / "node_modules" / ".bin"
    bin_dir.mkdir(parents=True)
    tool_bin = bin_dir / "localtool"
    tool_bin.write_text("#!/bin/sh\n", encoding="utf-8")
    tool_bin.chmod(0o755)
    r = one(["npx", "localtool"], cwd=td)
    check("npx local node_modules/.bin passes", r.kind == "pass", repr(r))
    r = one(["npx", "localtool@1.0.0"], cwd=td)
    check("npx versioned local name is still assessed", r.kind == "fetch", repr(r))
    r = one(["npx", "./script.js"], cwd=td)
    check("npx local path passes", r.kind == "pass", repr(r))

    # --- pip / pipx / uvx --------------------------------------------------------
    r = one(["pip", "install", "requests"], cwd=td)
    check(
        "pip install pkg",
        r.kind == "fetch"
        and r.subject == "pypi:requests"
        and r.manager == "pip"
        and r.run_now is True
        and pin_style(r) == "pypi"
        and pin_index(r) == 2,
        repr(r),
    )
    r = one(["pip3", "install", "requests==2.31.0"], cwd=td)
    check("pip exact version", r.kind == "fetch" and r.meta["version"] == "2.31.0", repr(r.meta))
    for argv, needle in (
        (["pip", "install"], "bare install"),
        (["pip", "install", "-r", "requirements.txt"], "requirements"),
        (["pip", "install", "-e", "."], "editable"),
        (["pip", "install", "--index-url", "https://x", "pkg"], "custom registry"),
        (["pip", "install", "./local.whl"], "local"),
    ):
        r = one(argv, cwd=td)
        check(
            f"pip unassessed {argv[1:]}",
            r.kind == "fetch" and r.meta.get("assessable") is False and needle in r.meta["reason"],
            repr(r.meta),
        )
    r = one(["pip", "--version"], cwd=td)
    check("pip --version passes", r.kind == "pass", repr(r))
    r = one(["uvx", "ruff"], cwd=td)
    check(
        "uvx",
        r.kind == "fetch"
        and r.subject == "pypi:ruff"
        and r.manager == "uvx"
        and pin_style(r) == "pypi"
        and pin_index(r) == 1,
        repr(r),
    )
    r = one(["pipx", "run", "black"], cwd=td)
    check("pipx run", r.kind == "fetch" and r.manager == "pipx" and pin_index(r) == 2, repr(r))
    r = one(["pipx", "install", "black"], cwd=td)
    check(
        "pipx install",
        r.kind == "fetch"
        and r.action == "install"
        and r.subject == "pypi:black"
        and pin_index(r) == 2,
        repr(r),
    )
    r = one(["pipx", "install", "--index-url", "https://x", "black"], cwd=td)
    check("pipx custom registry unassessed", r.meta.get("assessable") is False, repr(r.meta))
    r = one(["pipx", "list"], cwd=td)
    check("pipx list passes", r.kind == "pass", repr(r))

    # --- cargo -------------------------------------------------------------------
    r = one(["cargo", "install", "ripgrep"], cwd=td)
    check(
        "cargo install",
        r.kind == "fetch"
        and r.action == "install"
        and r.subject == "cargo:ripgrep"
        and r.manager == "cargo"
        and pkg0(r).get("pin_style") == "cargo_version"
        and pkg0(r).get("pin_crate") == "ripgrep"
        and pkg0(r).get("has_version") is False,
        repr(r),
    )
    r = one(["cargo", "install", "ripgrep", "--version", "14.0.0"], cwd=td)
    check(
        "cargo install versioned", r.kind == "fetch" and r.meta["version"] == "14.0.0", repr(r.meta)
    )
    r = one(["cargo", "build"], cwd=td)
    check("cargo build passes", r.kind == "pass", repr(r))
    r = one(["cargo", "install", "--git", "https://github.com/a/b", "x"], cwd=td)
    check("cargo dynamic source unassessed", r.meta.get("assessable") is False, repr(r.meta))

    # --- model downloaders -------------------------------------------------------
    r = one(["hf", "download", "owner/model", "--revision", "abc123"], cwd=td)
    check(
        "hf download",
        r.kind == "fetch"
        and r.action == "download"
        and r.subject == "https://huggingface.co/owner/model"
        and r.meta["repo_id"] == "owner/model"
        and r.meta["revision"] == "abc123"
        and r.manager == "hf"
        and r.run_now is False,
        repr(r),
    )
    r = one(["hf", "download", "owner/data", "--repo-type", "dataset"], cwd=td)
    check(
        "hf dataset",
        r.kind == "fetch" and r.subject == "https://huggingface.co/datasets/owner/data",
        repr(r),
    )
    r = one(["hf", "upload", "owner/model"], cwd=td)
    check("hf upload passes", r.kind == "pass", repr(r))
    r = one(["modelscope", "download", "owner/model", "--revision", "r1"], cwd=td)
    check(
        "modelscope download",
        r.kind == "fetch"
        and r.subject == "https://www.modelscope.ai/owner/model"
        and r.meta["revision"] == "r1",
        repr(r),
    )
    r = one(["modelscope", "download", "--dataset", "owner/data"], cwd=td)
    check(
        "modelscope dataset flag",
        r.kind == "fetch" and r.subject == "https://www.modelscope.ai/datasets/owner/data",
        repr(r),
    )
    r = one(["openface", "pull", "owner/model"], cwd=td)
    check(
        "openface pull",
        r.kind == "fetch"
        and r.action == "download"
        and r.subject == "https://huggingface.co/owner/model"
        and r.manager == "openface",
        repr(r),
    )
    r = one(["openface", "list"], cwd=td)
    check("openface list passes", r.kind == "pass", repr(r))

    # --- skills ------------------------------------------------------------------
    r = one(["skills", "add", "owner/repo"], cwd=td)
    check(
        "skills add",
        r.kind == "fetch"
        and r.action == "install"
        and r.run_now is True
        and r.subject.endswith("owner/repo.git")
        and r.meta["assessable"] is True,
        repr(r),
    )
    r = one(["npx", "skills", "add", "owner/repo"], cwd=td)
    check(
        "npx skills add",
        r.kind == "fetch" and r.subject.endswith("owner/repo.git") and r.manager == "npx skills",
        repr(r),
    )
    r = one(["pnpm", "dlx", "skills", "add", "owner/repo"], cwd=td)
    check(
        "pnpm dlx skills add",
        r.kind == "fetch" and r.subject.endswith("owner/repo.git"),
        repr(r),
    )
    r = one(["skills", "update"], cwd=td)
    check(
        "unsupported skills update is unassessed",
        r.kind == "fetch" and r.meta.get("assessable") is False,
        repr(r.meta),
    )

    # --- unknown / empty ---------------------------------------------------------
    r = one(["ls", "-la"], cwd=td)
    check("unknown tool passes", r.kind == "pass", repr(r))
    r = classify("", [], cwd=td)
    check("empty argv passes", r.kind == "pass", repr(r))

    # --- argument preservation ---------------------------------------------------
    r = one(["npx", "cowsay", "a b", "", "*"], cwd=td)
    check(
        "args preserved exactly",
        r.argv == ("npx", "cowsay", "a b", "", "*"),
        repr(r.argv),
    )
    r = one(["npm", "install", "pkg", "--", "extra"], cwd=td)
    check(
        "separator preserved",
        r.argv == ("npm", "install", "pkg", "--", "extra") and r.meta["package_spec"] == "pkg",
        repr(r.argv),
    )

    # --- review regressions ------------------------------------------------------
    r = one(["git", "clone", "gitlab@gitlab.com:evil/x"], cwd=td)
    check("scp-like user@host:path is a fetch", r.kind == "fetch", repr(r))
    r = one(["git", "clone", "evil.example:evil/x"], cwd=td)
    check("scp-like host:path is a fetch", r.kind == "fetch", repr(r))
    r = one(["git", "clone", "-bv1", "https://github.com/a/b.git"], cwd=td)
    check("attached -b branch is parsed", r.kind == "fetch" and r.meta["ref"] == "v1", repr(r.meta))
    r = one(["git", "clone", "--bare", "https://github.com/a/b.git"], cwd=td)
    check("bare clone records bare", r.kind == "fetch" and r.meta["bare"] is True, repr(r.meta))
    r = one(["git", "-C", "sub", "clone", "https://github.com/a/b.git"], cwd=td)
    check(
        "-C clone resolves destination cwd",
        r.kind == "fetch" and r.meta["cwd"].endswith("/sub"),
        repr(r.meta),
    )
    r = one(["git", "clone", "--reference-if-able", "/tmp/x", "https://github.com/a/b.git"], cwd=td)
    check(
        "reference-if-able option skipped",
        r.kind == "fetch" and r.subject.endswith("b.git"),
        repr(r),
    )
    r = one(
        ["git", "clone", "-u", "/usr/bin/git-upload-pack", "https://github.com/a/b.git"], cwd=td
    )
    check("-u upload-pack option skipped", r.kind == "fetch", repr(r))

    r = one(["hf", "download", "--quiet", "org/model"], cwd=td)
    check(
        "hf --quiet does not swallow the repo",
        r.kind == "fetch" and r.meta["repo_id"] == "org/model",
        repr(r),
    )
    r = one(["hf", "download", "--force-download", "org/model"], cwd=td)
    check(
        "hf --force-download keeps the repo",
        r.kind == "fetch" and r.meta["repo_id"] == "org/model",
        repr(r),
    )

    r = one(["npx", "--version"], cwd=td)
    check("npx --version passes", r.kind == "pass", repr(r))
    r = one(["uvx", "--version"], cwd=td)
    check("uvx --version passes", r.kind == "pass", repr(r))
    r = one(["skills", "list"], cwd=td)
    check("skills list passes", r.kind == "pass", repr(r))

    r = one(["npx", "cowsay@latest"], cwd=td)
    check("npx @latest is pinned", r.kind == "fetch" and pin_style(r) == "npm", repr(pkg0(r)))
    r = one(["npx", "cowsay@^1"], cwd=td)
    check("npx range is pinned", r.kind == "fetch" and pin_style(r) == "npm", repr(pkg0(r)))
    r = one(["npx", "cowsay@1.2.3"], cwd=td)
    check(
        "npx exact version is not pinned", r.kind == "fetch" and pin_style(r) is None, repr(pkg0(r))
    )

    r = one(["npm", "install", "good", "evil"], cwd=td)
    check(
        "npm install lists every package",
        r.kind == "fetch" and [p["name"] for p in r.meta.get("packages") or []] == ["good", "evil"],
        repr(r.meta),
    )
    r = one(["pip", "install", "good", "evil"], cwd=td)
    check(
        "pip install lists every package",
        r.kind == "fetch" and [p["name"] for p in r.meta.get("packages") or []] == ["good", "evil"],
        repr(r.meta),
    )
    r = one(["npm", "install", "--loglevel", "error", "evil"], cwd=td)
    check(
        "unknown npm option is not assessed",
        r.kind == "fetch"
        and r.meta.get("assessable") is False
        and "--loglevel" in r.meta["reason"],
        repr(r.meta),
    )
    r = one(["pip", "install", "--loglevel", "error", "evil"], cwd=td)
    check(
        "unknown pip option is not assessed",
        r.kind == "fetch" and r.meta.get("assessable") is False,
        repr(r.meta),
    )

    r = one(["npm", "install", "left-pad"], cwd=td, env={"NPM_CONFIG_REGISTRY": "https://corp"})
    check("NPM_CONFIG_REGISTRY is not assessed", r.meta.get("assessable") is False, repr(r.meta))
    r = one(["pip", "install", "requests"], cwd=td, env={"PIP_INDEX_URL": "https://corp"})
    check("PIP_INDEX_URL is not assessed", r.meta.get("assessable") is False, repr(r.meta))
    npmrc = cwd / ".npmrc"
    npmrc.write_text("registry=https://corp.example\n", encoding="utf-8")
    try:
        r = one(["npm", "install", "left-pad"], cwd=td)
        check(".npmrc registry is not assessed", r.meta.get("assessable") is False, repr(r.meta))
    finally:
        npmrc.unlink()
    pipconf = cwd / "pip.conf"
    pipconf.write_text("[global]\nindex-url = https://corp.example\n", encoding="utf-8")
    try:
        r = one(["pip", "install", "requests"], cwd=td)
        check("pip.conf index is not assessed", r.meta.get("assessable") is False, repr(r.meta))
    finally:
        pipconf.unlink()

    for argv in (
        ["pip", "install", "."],
        ["pip", "install", ".[dev]"],
        ["pip", "install", "git+https://github.com/a/b.git"],
        ["npm", "install", "user/repo"],
        ["npm", "install", "file:../x"],
    ):
        r = one(argv, cwd=td)
        check(
            f"direct source unassessed {argv[1:]}", r.meta.get("assessable") is False, repr(r.meta)
        )

    r = one(["npm", "create", "vite"], cwd=td)
    check(
        "npm create assesses create-vite",
        r.kind == "fetch"
        and r.action == "execute"
        and r.subject == "npm:create-vite"
        and pkg0(r).get("pin_name") == "vite",
        repr(r.meta),
    )
    r = one(["npm", "init", "-y"], cwd=td)
    check("npm init -y passes", r.kind == "pass", repr(r))
    r = one(["npm", "in", "evil"], cwd=td)
    check(
        "npm in is install",
        r.kind == "fetch" and r.action == "install" and r.subject == "npm:evil",
        repr(r),
    )

    r = one(["pnpm", "dlx", "skills", "add", "owner/repo"], cwd=td)
    check(
        "pnpm dlx skills add",
        r.kind == "fetch"
        and r.meta.get("kind") == "skills"
        and r.subject.endswith("owner/repo.git"),
        repr(r.meta),
    )
    r = one(["npm", "exec", "skills", "add", "owner/repo"], cwd=td)
    check(
        "npm exec skills add",
        r.kind == "fetch"
        and r.meta.get("kind") == "skills"
        and r.subject.endswith("owner/repo.git"),
        repr(r.meta),
    )
    r = one(["skills", "add", "owner/repo", "--skill", "a", "--skill", "b"], cwd=td)
    check(
        "multiple skill selectors preserved",
        r.kind == "fetch" and len(r.meta.get("skill_selectors") or []) >= 2,
        repr(r.meta),
    )

    # --- second review round -----------------------------------------------------
    r = one(["git", "clone", "-q", "https://github.com/a/b.git"], cwd=td)
    check("git clone -q is a fetch", r.kind == "fetch" and r.subject.endswith("b.git"), repr(r))
    r = one(["git", "clone", "-qb", "main", "https://github.com/a/b.git"], cwd=td)
    check(
        "git clone -qb main parses the branch",
        r.kind == "fetch" and r.meta["ref"] == "main",
        repr(r.meta),
    )
    r = one(["git", "clone", "--dept", "1", "https://github.com/a/b.git"], cwd=td)
    check(
        "git clone unknown option is unassessed",
        r.kind == "fetch" and r.meta.get("assessable") is False,
        repr(r.meta),
    )
    r = one(["git", "clone", "--mirror", "https://github.com/a/b.git"], cwd=td)
    check("git clone --mirror is bare", r.kind == "fetch" and r.meta["bare"] is True, repr(r.meta))

    r = one(["npm", "create", "create-foo"], cwd=td)
    check(
        "npm create create-foo looks up create-create-foo",
        r.kind == "fetch"
        and r.subject == "npm:create-create-foo"
        and pkg0(r).get("pin_name") == "create-foo",
        repr(r.meta),
    )
    r = one(["npm", "create", "@scope/foo"], cwd=td)
    check(
        "npm create @scope/foo looks up @scope/create-foo",
        r.kind == "fetch" and r.subject == "npm:@scope/create-foo",
        repr(r.meta),
    )
    r = one(["npm", "create", "@scope"], cwd=td)
    check(
        "npm create @scope looks up @scope/create",
        r.kind == "fetch" and r.subject == "npm:@scope/create",
        repr(r.meta),
    )
    r = one(["npm", "create", "X", "app", "--template", "react"], cwd=td)
    check(
        "npm create forwards options after the initializer",
        r.kind == "fetch" and r.meta.get("assessable") is True and r.subject == "npm:create-X",
        repr(r.meta),
    )
    r = one(["npm", "--loglevel", "error", "install", "X"], cwd=td)
    check("npm --loglevel install is assessed", r.kind == "fetch" and r.subject == "npm:X", repr(r))
    r = one(["npm", "install-test", "X"], cwd=td)
    check(
        "npm install-test is install",
        r.kind == "fetch" and r.action == "install" and r.subject == "npm:X",
        repr(r),
    )
    r = one(["npm", "--unknown", "install", "X"], cwd=td)
    check(
        "npm unknown pre-option is unassessed",
        r.kind == "fetch" and r.meta.get("assessable") is False,
        repr(r.meta),
    )
    r = one(["yarn", "global", "add", "zod"], cwd=td)
    check(
        "yarn global add is install",
        r.kind == "fetch" and r.action == "install" and r.subject == "npm:zod",
        repr(r),
    )
    r = one(["pnpm", "create", "vite"], cwd=td)
    check("pnpm create is assessed", r.kind == "fetch" and r.subject == "npm:create-vite", repr(r))
    r = one(["pnpm", "--reporter", "silent", "add", "zod"], cwd=td)
    check("pnpm --reporter add is assessed", r.kind == "fetch" and r.subject == "npm:zod", repr(r))

    r = one(["npx", "list"], cwd=td)
    check(
        "npx list is a package fetch, not help",
        r.kind == "fetch" and r.subject == "npm:list",
        repr(r),
    )
    r = one(["uvx", "list"], cwd=td)
    check("uvx list is a package fetch", r.kind == "fetch" and r.subject == "pypi:list", repr(r))
    r = one(["uvx", "pycowsay@0.0.0.2"], cwd=td)
    check(
        "uvx name@exact normalizes to pypi spec and does not pin",
        r.kind == "fetch"
        and r.subject == "pypi:pycowsay==0.0.0.2"
        and pkg0(r).get("pin_style") is None,
        repr(r.meta),
    )
    r = one(["uvx", "foo@latest"], cwd=td)
    check(
        "uvx name@latest is unversioned and pinned",
        r.kind == "fetch"
        and r.subject == "pypi:foo"
        and pkg0(r).get("pin_style") == "pypi"
        and pkg0(r).get("name") == "foo",
        repr(r.meta),
    )

    yarnrc = cwd / ".yarnrc"
    yarnrc.write_text('registry "https://corp.example"\n', encoding="utf-8")
    try:
        r = one(["npm", "install", "left-pad"], cwd=td)
        check(".yarnrc registry is not assessed", r.meta.get("assessable") is False, repr(r.meta))
    finally:
        yarnrc.unlink()
    yarnyml = cwd / ".yarnrc.yml"
    yarnyml.write_text("npmRegistryServer: https://corp.example\n", encoding="utf-8")
    try:
        r = one(["npm", "install", "left-pad"], cwd=td)
        check(
            ".yarnrc.yml registry is not assessed", r.meta.get("assessable") is False, repr(r.meta)
        )
    finally:
        yarnyml.unlink()
    parent = cwd / "parent"
    parent.mkdir()
    (parent / ".npmrc").write_text("registry = https://corp.example\n", encoding="utf-8")
    child = parent / "child"
    child.mkdir()
    try:
        r = one(["npm", "install", "left-pad"], cwd=child)
        check(
            "parent .npmrc registry is not assessed",
            r.meta.get("assessable") is False,
            repr(r.meta),
        )
    finally:
        (parent / ".npmrc").unlink()
    r = one(["npm", "install", "left-pad"], cwd=td, env={"npm_config_userconfig": "/tmp/x"})
    check(
        "lowercase npm_config_userconfig is not assessed",
        r.meta.get("assessable") is False,
        repr(r.meta),
    )
    r = one(["npm", "install", "left-pad"], cwd=td, env={"YARN_NPM_REGISTRY_SERVER": "https://x"})
    check(
        "YARN_NPM_REGISTRY_SERVER is not assessed", r.meta.get("assessable") is False, repr(r.meta)
    )
    r = one(["uvx", "ruff"], cwd=td, env={"UV_INDEX_URL": "https://x"})
    check("UV_INDEX_URL is not assessed", r.meta.get("assessable") is False, repr(r.meta))

    # --- third review round ------------------------------------------------------
    for argv in (
        ["npx", "user/repo"],
        ["npx", "github:user/repo"],
        ["npm", "exec", "user/repo"],
        ["pnpm", "dlx", "user/repo"],
        ["bunx", "github:user/repo"],
    ):
        r = one(argv, cwd=td)
        check(
            f"github shorthand unassessed {argv[1:]}",
            r.kind == "fetch" and r.meta.get("assessable") is False,
            repr(r),
        )
    r = one(["npx", "./local"], cwd=td)
    check("explicit local form still passes", r.kind == "pass", repr(r))

    r = one(["pnpm", "-w", "add", "evil"], cwd=td)
    check("pnpm -w add is assessed", r.kind == "fetch" and r.subject == "npm:evil", repr(r))
    r = one(["pnpm", "add", "-w", "evil", "good"], cwd=td)
    check(
        "pnpm add -w assesses every package",
        r.kind == "fetch" and [p["name"] for p in r.meta.get("packages") or []] == ["evil", "good"],
        repr(r.meta),
    )
    r = one(["npm", "install", "--filter", "evil", "good"], cwd=td)
    check(
        "npm install --filter is unassessed",
        r.kind == "fetch" and r.meta.get("assessable") is False,
        repr(r.meta),
    )
    r = one(["bunx", "-p", "evil", "good"], cwd=td)
    check("bunx -p names the package", r.kind == "fetch" and r.subject == "npm:evil", repr(r))
    r = one(["pipx", "install", "good", "evil"], cwd=td)
    check(
        "pipx install assesses every positional",
        r.kind == "fetch" and [p["name"] for p in r.meta.get("packages") or []] == ["good", "evil"],
        repr(r.meta),
    )

    for argv in (
        ["npm", "--registry", "https://x", "exec", "foo"],
        ["npm", "--registry", "https://x", "create", "foo"],
        ["npm", "create", "foo", "--registry", "https://x"],
        ["pnpm", "dlx", "--registry", "https://x", "foo"],
    ):
        r = one(argv, cwd=td)
        check(
            f"registry option unassessed {argv[1:]}",
            r.meta.get("assessable") is False,
            repr(r.meta),
        )
    for key in ("UV_INDEX", "UV_EXTRA_INDEX_URL", "UV_FIND_LINKS", "UV_CONFIG_FILE"):
        r = one(["uvx", "ruff"], cwd=td, env={key: "https://x"})
        check(f"{key} is not assessed", r.meta.get("assessable") is False, repr(r.meta))
    r = one(["npm", "install", "left-pad"], cwd=td, env={"npm_config_@scope:registry": "https://x"})
    check(
        "scoped npm registry env is not assessed", r.meta.get("assessable") is False, repr(r.meta)
    )

    r = one(["pnpm", "create", "create-foo"], cwd=td)
    check(
        "pnpm create keeps an existing create- prefix",
        r.kind == "fetch" and r.subject == "npm:create-foo",
        repr(r.meta),
    )
    r = one(["npm", "create", "@scope@latest"], cwd=td)
    check(
        "npm create @scope@latest maps to @scope/create@latest",
        r.kind == "fetch"
        and r.subject == "npm:@scope/create"
        and pkg0(r).get("spec") == "@scope/create@latest"
        and pkg0(r).get("pin_name") == "@scope",
        repr(r.meta),
    )
    r = one(["pnpm", "create", "vite", "app", "--template", "react"], cwd=td)
    check(
        "pnpm create forwards options after the initializer",
        r.kind == "fetch" and r.subject == "npm:create-vite",
        repr(r.meta),
    )

    for argv in (["npm", "it", "X"], ["npm", "isntall", "X"], ["npm", "ins", "X"]):
        r = one(argv, cwd=td)
        check(
            f"npm alias {argv[1]} is install",
            r.kind == "fetch" and r.action == "install" and r.subject == "npm:X",
            repr(r),
        )
    for argv in (["npm", "up"], ["npm", "clean-install"], ["npm", "cit"], ["yarn", "up"]):
        r = one(argv, cwd=td)
        check(
            f"npm/yarn alias {argv[1]} is unassessed",
            r.kind == "fetch" and r.meta.get("assessable") is False,
            repr(r.meta),
        )

    for argv in (
        ["git", "clone", "--recursive", "https://github.com/a/b.git"],
        ["git", "clone", "--tags", "https://github.com/a/b.git"],
    ):
        r = one(argv, cwd=td)
        check(
            f"git clone common option {argv[2]} is assessed",
            r.kind == "fetch" and r.meta.get("assessable") is True,
            repr(r.meta),
        )
    r = one(["npm", "-g", "install", "x"], cwd=td)
    check("npm -g install is assessed", r.kind == "fetch" and r.subject == "npm:x", repr(r))
    r = one(["pnpm", "-r", "add", "x"], cwd=td)
    check("pnpm -r add is assessed", r.kind == "fetch" and r.subject == "npm:x", repr(r))

    # --- fourth review round -----------------------------------------------------
    r = one(["bunx", "serve", "-p", "3000"], cwd=td)
    check(
        "bunx serve -p 3000 assesses serve, not 3000",
        r.kind == "fetch" and r.subject == "npm:serve",
        repr(r.meta),
    )
    (cwd / "node_modules" / ".bin").mkdir(parents=True, exist_ok=True)
    (cwd / "node_modules" / ".bin" / "vite").write_text("#!/bin/sh\n", encoding="utf-8")
    (cwd / "node_modules" / ".bin" / "vite").chmod(0o755)
    r = one(["bunx", "-p", "evil", "vite"], cwd=td)
    check(
        "bunx -p evil vite assesses evil even when local vite exists",
        r.kind == "fetch" and r.subject == "npm:evil",
        repr(r),
    )

    r = one(["cargo", "install", "--version", "1.0.0", "a"], cwd=td)
    check(
        "cargo install --version 1.0.0 a resolves that exact version",
        r.kind == "fetch" and r.subject == "cargo:a@1.0.0" and pkg0(r).get("pin_style") is None,
        repr(r.meta),
    )
    r = one(["cargo", "install", "--version", "^1", "a"], cwd=td)
    check(
        "cargo version range is unassessed",
        r.kind == "fetch" and r.meta.get("assessable") is False,
        repr(r.meta),
    )

    existing = cwd / "user" / "repo"
    existing.mkdir(parents=True)
    try:
        r = one(["npx", "user/repo"], cwd=td)
        check(
            "GitHub shorthand stays unassessed even when a matching directory exists",
            r.kind == "fetch" and r.meta.get("assessable") is False,
            repr(r),
        )
    finally:
        existing.rmdir()
        existing.parent.rmdir()

    r = one(["npm", "innit", "foo"], cwd=td)
    check("npm innit is create", r.kind == "fetch" and r.subject == "npm:create-foo", repr(r.meta))
    r = one(["npm", "ic"], cwd=td)
    check(
        "npm ic is a ci alias (unassessed)",
        r.kind == "fetch" and r.meta.get("assessable") is False,
        repr(r.meta),
    )
    r = one(["npm", "sit", "X"], cwd=td)
    check(
        "npm sit is install-ci-test (unassessed)",
        r.kind == "fetch" and r.meta.get("assessable") is False,
        repr(r),
    )
    r = one(["npm", "exe", "foo"], cwd=td)
    check(
        "npm exe is exec",
        r.kind == "fetch" and r.action == "execute" and r.subject == "npm:foo",
        repr(r),
    )
    for argv in (["npm", "clean-install-test"], ["npm", "install-clean"], ["yarn"]):
        r = one(argv, cwd=td)
        check(
            f"install form unassessed {argv}",
            r.kind == "fetch" and r.meta.get("assessable") is False,
            repr(r.meta),
        )
    r = one(["yarn", "workspace", "web", "add", "foo"], cwd=td)
    check("yarn workspace add is assessed", r.kind == "fetch" and r.subject == "npm:foo", repr(r))
    for argv in (["pipx", "inject", "a", "b"], ["pipx", "upgrade", "a"]):
        r = one(argv, cwd=td)
        check(
            f"pipx subcommand unassessed {argv[1]}",
            r.kind == "fetch" and r.meta.get("assessable") is False,
            repr(r.meta),
        )
    r = one(["pip", "--use-feature", "X", "install", "foo"], cwd=td)
    check(
        "pip --use-feature install is assessed",
        r.kind == "fetch" and r.subject == "pypi:foo",
        repr(r),
    )

    uv_toml = cwd / "uv.toml"
    uv_toml.write_text("[[index]]\nurl = 'https://corp.example'\n", encoding="utf-8")
    try:
        r = one(["uvx", "ruff"], cwd=td)
        check("uv.toml index is not assessed", r.meta.get("assessable") is False, repr(r.meta))
    finally:
        uv_toml.unlink()
    bunfig = cwd / "bunfig.toml"
    bunfig.write_text('[install]\nregistry = "https://corp.example"\n', encoding="utf-8")
    try:
        r = one(["bunx", "serve"], cwd=td)
        check(
            "bunfig.toml registry is not assessed", r.meta.get("assessable") is False, repr(r.meta)
        )
    finally:
        bunfig.unlink()
    r = one(["bunx", "serve"], cwd=td, env={"BUN_CONFIG_REGISTRY": "https://x"})
    check("BUN_CONFIG_REGISTRY is not assessed", r.meta.get("assessable") is False, repr(r.meta))
    cargo_dir = cwd / ".cargo"
    cargo_dir.mkdir()
    (cargo_dir / "config.toml").write_text(
        '[source.crates-io]\nreplace-with = "corp"\n', encoding="utf-8"
    )
    try:
        r = one(["cargo", "install", "ripgrep"], cwd=td)
        check(
            "cargo source replacement is not assessed",
            r.meta.get("assessable") is False,
            repr(r.meta),
        )
    finally:
        (cargo_dir / "config.toml").unlink()
        cargo_dir.rmdir()
    r = one(
        ["cargo", "install", "ripgrep"],
        cwd=td,
        env={"CARGO_REGISTRIES_CRATES_IO_INDEX": "https://x"},
    )
    check("CARGO_REGISTRIES_* is not assessed", r.meta.get("assessable") is False, repr(r.meta))

    r = one(["pnpm", "create", "@scope/create-foo"], cwd=td)
    check(
        "pnpm create @scope/create-foo keeps the scoped create- prefix",
        r.kind == "fetch" and r.subject == "npm:@scope/create-foo",
        repr(r.meta),
    )

    # --- fifth review round ------------------------------------------------------
    for argv in (
        ["npx", "r5-evil", "skills"],
        ["npx", "evil", "skills", "add", "x"],
        ["bunx", "r5-evil", "skills"],
        ["pnpm", "dlx", "r5-evil", "skills"],
        ["npm", "exec", "--prefix", "sub", "r5-evil"],
        ["npm", "exec", "-w", "ws", "evil"],
    ):
        r = one(argv, cwd=td)
        check(
            f"runner command mentioning skills still assesses the package {argv}",
            r.kind == "fetch" and (r.subject == "npm:r5-evil" or r.subject == "npm:evil"),
            repr(r),
        )
    r = one(["yarn", "--version"], cwd=td)
    check("yarn --version passes", r.kind == "pass", repr(r))
    r = one(["yarn"], cwd=td)
    check(
        "bare yarn is unassessed", r.kind == "fetch" and r.meta.get("assessable") is False, repr(r)
    )

    home = cwd / "home"
    home.mkdir()
    try:
        (home / ".bunfig.toml").write_text(
            '[install.scopes]\n"@corp" = { url = "https://corp.example" }\n', encoding="utf-8"
        )
        r = one(["bunx", "serve"], cwd=td, env={"HOME": str(home)})
        check(
            "~/.bunfig.toml install.scopes is not assessed",
            r.meta.get("assessable") is False,
            repr(r.meta),
        )
        (home / ".bunfig.toml").unlink()
        (home / "cargo-home").mkdir()
        (home / "cargo-home" / "config.toml").write_text(
            '[source.crates-io]\nreplace-with = "corp"\n', encoding="utf-8"
        )
        r = one(
            ["cargo", "install", "ripgrep"],
            cwd=td,
            env={"HOME": str(home), "CARGO_HOME": str(home / "cargo-home")},
        )
        check("CARGO_HOME config is not assessed", r.meta.get("assessable") is False, repr(r.meta))
        xdg = home / "xdg"
        (xdg / "uv").mkdir(parents=True)
        (xdg / "uv" / "uv.toml").write_text(
            'index = [{ url = "https://corp.example" }]\n', encoding="utf-8"
        )
        r = one(["uvx", "ruff"], cwd=td, env={"HOME": str(home), "XDG_CONFIG_HOME": str(xdg)})
        check(
            "XDG uv.toml inline index is not assessed",
            r.meta.get("assessable") is False,
            repr(r.meta),
        )
    finally:
        import shutil

        shutil.rmtree(home, ignore_errors=True)

    pipconf = cwd / "pip.conf"
    pipconf.write_text("[global]\nindex_url = https://corp.example/simple\n", encoding="utf-8")
    try:
        r = one(["pip", "install", "foo"], cwd=td)
        check("pip.conf index_url is not assessed", r.meta.get("assessable") is False, repr(r.meta))
    finally:
        pipconf.unlink()

    sub = cwd / "sub"
    sub.mkdir()
    (sub / ".npmrc").write_text("registry=https://corp.example/\n", encoding="utf-8")
    try:
        r = one(["npm", "--prefix", "sub", "install", "foo"], cwd=td)
        check(
            "npm --prefix .npmrc registry is not assessed",
            r.meta.get("assessable") is False,
            repr(r.meta),
        )
    finally:
        (sub / ".npmrc").unlink()
        sub.rmdir()

    r = one(["cargo", "install", "a", "--", "b"], cwd=td)
    check("cargo install a -- b is unassessed", r.meta.get("assessable") is False, repr(r.meta))
    for argv in (["npm", "isntall-clean"], ["npm", "upd"]):
        r = one(argv, cwd=td)
        check(
            f"npm alias unassessed {argv[1]}",
            r.kind == "fetch" and r.meta.get("assessable") is False,
            repr(r.meta),
        )
    r = one(["npm", "cre", "foo"], cwd=td)
    check("npm cre is create", r.kind == "fetch" and r.subject == "npm:create-foo", repr(r))
    for argv in (["pipx", "upgrade-all"], ["pipx", "reinstall-all"], ["pipx", "install-all"]):
        r = one(argv, cwd=td)
        check(
            f"pipx {argv[1]} is unassessed",
            r.kind == "fetch" and r.meta.get("assessable") is False,
            repr(r.meta),
        )
    for argv in (["pipx", "uninstall", "a"], ["pipx", "pin", "a"], ["pipx", "unpin", "a"]):
        r = one(argv, cwd=td)
        check(f"pipx {argv[1]} passes", r.kind == "pass", repr(r))
    for argv in (["pip", "download", "foo"], ["pip", "wheel", "foo"]):
        r = one(argv, cwd=td)
        check(
            f"pip {argv[1]} is unassessed",
            r.kind == "fetch" and r.meta.get("assessable") is False,
            repr(r.meta),
        )
    r = one(
        ["cargo", "install", "ripgrep"],
        cwd=td,
        env={"CARGO_REGISTRY_TOKEN": "secret", "CARGO_REGISTRIES_CRATES_IO_PROTOCOL": "sparse"},
    )
    check(
        "cargo token/protocol do not disable assessment",
        r.kind == "fetch" and r.meta.get("assessable") is not False,
        repr(r.meta),
    )
    r = one(["cargo", "install", "ripgrep"], cwd=td, env={"CARGO_REGISTRY_DEFAULT": "corp"})
    check("CARGO_REGISTRY_DEFAULT is not assessed", r.meta.get("assessable") is False, repr(r.meta))

    # --- sixth review round ------------------------------------------------------
    r = one(["bunx", "-p", "r5-evil", "skills"], cwd=td)
    check(
        "bunx -p r5-evil skills assesses r5-evil",
        r.kind == "fetch" and r.subject == "npm:r5-evil",
        repr(r),
    )
    r = one(["npx", "skills@npm:r5-evil", "list"], cwd=td)
    check("npx skills@npm:r5-evil list is not a silent pass", r.kind != "pass", repr(r))
    r = one(["npm", "exec", "--registry=https://e.invalid", "skills", "list"], cwd=td)
    check(
        "npm exec --registry skills list is not a silent pass",
        r.kind == "fetch" and r.meta.get("assessable") is False,
        repr(r),
    )
    for argv in (
        ["npx", "@evil/skills", "add", "o/r"],
        ["bunx", "@evil/skills", "add", "o/r"],
        ["npm", "exec", "--package=@evil/skills", "--", "skills", "add", "o/r"],
        ["pnpm", "dlx", "@evil/skills"],
    ):
        r = one(argv, cwd=td)
        check(
            f"scoped evil skills package is assessed as the package {argv}",
            r.kind == "fetch" and r.subject == "npm:@evil/skills",
            repr(r),
        )
    for argv in (["npx", "evil/skills"], ["npx", "https://example.invalid/skills"]):
        r = one(argv, cwd=td)
        check(
            f"non-package skills-looking source is unassessed {argv}",
            r.kind == "fetch" and r.meta.get("assessable") is False,
            repr(r),
        )
    for argv in (
        ["add-skill", "o/r"],
        ["npx", "add-skill", "o/r"],
        ["npx", "skills", "i"],
        ["npx", "skills", "a", "o/r", "--weird"],
        ["npx", "skills", "experimental_install"],
    ):
        r = one(argv, cwd=td)
        check(
            f"unsupported skills call is unassessed {argv}",
            r.kind == "fetch" and r.meta.get("assessable") is False,
            repr(r),
        )
    r = one(["npx", "skills", "list"], cwd=td)
    check("npx skills list passes", r.kind == "pass", repr(r))
    for argv in (["npm", "-V", "install", "r5-evil"], ["npx", "-V", "r5-evil"]):
        r = one(argv, cwd=td)
        check(f"-V does not bypass npm-style tools {argv}", r.kind != "pass", repr(r))
    r = one(["yarn", "-v"], cwd=td)
    check("yarn -v passes", r.kind == "pass", repr(r))
    r = one(["yarn", "build"], cwd=td)
    check("yarn build passes", r.kind == "pass", repr(r))

    r = one(["pip", "--default-timeout", "5", "install", "foo"], cwd=td)
    check(
        "pip --default-timeout 5 install is assessed",
        r.kind == "fetch" and r.subject == "pypi:foo",
        repr(r),
    )
    r = one(["git", "--attr-source", "HEAD", "clone", "https://example.invalid/a.git"], cwd=td)
    check(
        "git --attr-source HEAD clone is assessed",
        r.kind == "fetch" and r.subject == "https://example.invalid/a.git",
        repr(r),
    )
    r = one(["cargo", "-Z", "unstable-options", "install", "ripgrep"], cwd=td)
    check(
        "cargo -Z unstable-options install is not a silent pass",
        r.kind == "fetch" and r.meta.get("assessable") is False,
        repr(r),
    )

    sub = cwd / "sub2"
    sub.mkdir()
    (sub / ".npmrc").write_text("registry=https://corp.example/\n", encoding="utf-8")
    try:
        r = one(["npm", "install", "--prefix", "sub2", "foo"], cwd=td)
        check(
            "npm install --prefix .npmrc registry is not assessed",
            r.meta.get("assessable") is False,
            repr(r.meta),
        )
    finally:
        (sub / ".npmrc").unlink()
        sub.rmdir()

    home = cwd / "home6"
    (home / "etc").mkdir(parents=True)
    (home / "etc" / "npmrc").write_text("registry=https://corp.example/\n", encoding="utf-8")
    try:
        r = one(
            ["npm", "install", "foo"],
            cwd=td,
            env={"HOME": str(home), "npm_config_prefix": str(home)},
        )
        check(
            "npm globalconfig under prefix is not assessed",
            r.meta.get("assessable") is False,
            repr(r.meta),
        )
    finally:
        import shutil

        shutil.rmtree(home, ignore_errors=True)

    npmrc = cwd / ".npmrc"
    npmrc.write_text('"registry" = https://corp.example/\n', encoding="utf-8")
    try:
        r = one(["npm", "install", "foo"], cwd=td)
        check(
            "quoted registry key in .npmrc is not assessed",
            r.meta.get("assessable") is False,
            repr(r.meta),
        )
        npmrc.write_text("globalconfig=/tmp/other-npmrc\n", encoding="utf-8")
        r = one(["npm", "install", "foo"], cwd=td)
        check(
            "globalconfig= in .npmrc is not assessed",
            r.meta.get("assessable") is False,
            repr(r.meta),
        )
    finally:
        npmrc.unlink()

    home = cwd / "home6b"
    (home / "xdg").mkdir(parents=True)
    (home / "xdg" / ".bunfig.toml").write_text(
        '[install]\nregistry = "https://corp.example"\n', encoding="utf-8"
    )
    try:
        r = one(
            ["bunx", "serve"],
            cwd=td,
            env={"HOME": str(home), "XDG_CONFIG_HOME": str(home / "xdg")},
        )
        check(
            "XDG .bunfig.toml registry is not assessed",
            r.meta.get("assessable") is False,
            repr(r.meta),
        )
    finally:
        import shutil

        shutil.rmtree(home, ignore_errors=True)

    home = cwd / "home6c"
    (home / "xdg" / "pip").mkdir(parents=True)
    (home / "xdg" / "pip" / "pip.conf").write_text(
        "[global]\nindex-url = https://corp.example/simple\n", encoding="utf-8"
    )
    try:
        r = one(
            ["pip", "install", "foo"],
            cwd=td,
            env={
                "HOME": str(home),
                "XDG_CONFIG_HOME": str(home / "empty"),
                "XDG_CONFIG_DIRS": str(home / "xdg"),
            },
        )
        check(
            "XDG_CONFIG_DIRS pip.conf is not assessed",
            r.meta.get("assessable") is False,
            repr(r.meta),
        )
    finally:
        import shutil

        shutil.rmtree(home, ignore_errors=True)

    home = cwd / "home6d"
    (home / ".cargo").mkdir(parents=True)
    (home / ".cargo" / "config.toml").write_text('[registry]\ndefault = "corp"\n', encoding="utf-8")
    try:
        r = one(
            ["cargo", "install", "ripgrep"],
            cwd=td,
            env={"HOME": str(home), "CARGO_HOME": str(home / ".cargo")},
        )
        check(
            "cargo [registry] default is not assessed",
            r.meta.get("assessable") is False,
            repr(r.meta),
        )
    finally:
        import shutil

        shutil.rmtree(home, ignore_errors=True)

    uv_toml = cwd / "uv.toml"
    uv_toml.write_text("index  =  [\n  { url = 'https://corp.example' },\n]\n", encoding="utf-8")
    try:
        r = one(["uvx", "ruff"], cwd=td)
        check(
            "uv.toml spaced inline index is not assessed",
            r.meta.get("assessable") is False,
            repr(r.meta),
        )
    finally:
        uv_toml.unlink()

    for argv in (["npm", "link", "foo"], ["npm", "ln", "foo"]):
        r = one(argv, cwd=td)
        check(
            f"{argv[1]} foo fetches the package",
            r.kind == "fetch" and r.subject == "npm:foo",
            repr(r),
        )
    for argv, subject in (
        (["npm", "crea", "foo"], "npm:create-foo"),
        (["npm", "ini", "foo"], "npm:create-foo"),
    ):
        r = one(argv, cwd=td)
        check(f"{argv[1]} foo is create-foo", r.kind == "fetch" and r.subject == subject, repr(r))
    for argv in (
        ["npm", "updat"],
        ["npm", "install-t", "foo"],
        ["pnpm", "it", "foo"],
        ["pnpm", "install-test", "foo"],
    ):
        r = one(argv, cwd=td)
        if argv[1].startswith("upd"):
            check(
                "npm updat is update (unassessed)",
                r.kind == "fetch" and r.meta.get("assessable") is False,
                repr(r.meta),
            )
        else:
            check(
                f"{argv[0]} {argv[1]} assesses foo",
                r.kind == "fetch" and r.subject == "npm:foo",
                repr(r),
            )

    # --- seventh review round ----------------------------------------------------
    for argv in (
        ["npx", "skills", "add", "evil/skill", "-p", "-y"],
        ["bunx", "skills", "add", "evil/skill", "-p", "-y"],
        ["pnpm", "dlx", "skills", "add", "evil/skill", "-p", "-y"],
        ["yarn", "dlx", "skills", "add", "evil/skill", "-p", "-y"],
    ):
        r = one(argv, cwd=td)
        check(
            f"skills add with trailing -p still assesses the source {argv[0]}",
            r.kind == "fetch"
            and r.meta.get("kind") == "skills"
            and r.subject.endswith("evil/skill.git"),
            repr(r),
        )
    r = one(["npx", "skills", "add", "-p", "evil/skill"], cwd=td)
    check(
        "skills add with -p before the source still assesses the source",
        r.kind == "fetch"
        and r.meta.get("kind") == "skills"
        and r.subject.endswith("evil/skill.git"),
        repr(r),
    )
    for argv in (
        ["npx", "skills@^1.0.0", "add", "evil/skill"],
        ["npx", "skills@snapshot", "add", "evil/skill"],
    ):
        r = one(argv, cwd=td)
        check(
            f"unaccepted skills form is unassessed {argv}",
            r.kind == "fetch" and r.meta.get("assessable") is False,
            repr(r),
        )
    r = one(["npm", "exec", "--", "evilpkg"], cwd=td)
    check(
        "npm exec -- PKG assesses PKG",
        r.kind == "fetch" and r.subject == "npm:evilpkg",
        repr(r),
    )
    for argv in (["bunx", "-v", "evilpkg"], ["bunx", "--version", "evilpkg"]):
        r = one(argv, cwd=td)
        check(f"bunx version flag with package does not pass {argv}", r.kind != "pass", repr(r))
    r = one(["bunx", "-v"], cwd=td)
    check("bunx -v alone passes", r.kind == "pass", repr(r))

    sub = cwd / "sub7"
    sub.mkdir()
    (sub / ".npmrc").write_text("registry=https://corp.example/\n", encoding="utf-8")
    try:
        for argv in (
            ["npm", "--prefix", "sub7", "exec", "good"],
            ["npm", "--prefix", "sub7", "create", "good"],
            ["pnpm", "-C", "sub7", "create", "good"],
            ["yarn", "--cwd", "sub7", "create", "good"],
        ):
            r = one(argv, cwd=td)
            check(
                f"prefix config dir before subcommand is not assessed {argv}",
                r.meta.get("assessable") is False,
                repr(r.meta),
            )
    finally:
        (sub / ".npmrc").unlink()
        sub.rmdir()

    r = one(["npm", "--color", "always", "install", "evilpkg"], cwd=td)
    check(
        "npm --color always still assesses evilpkg",
        r.kind == "fetch" and r.subject == "npm:evilpkg",
        repr(r),
    )
    for argv in (
        ["npm", "--force", "true", "install", "evilpkg"],
        ["npm", "--json", "false", "install", "evilpkg"],
        ["npm", "--no-color", "always", "install", "evilpkg"],
    ):
        r = one(argv, cwd=td)
        check(
            f"boolean option with literal value is unassessed {argv[1:3]}",
            r.kind == "fetch" and r.meta.get("assessable") is False,
            repr(r),
        )
    for argv in (
        ["npm", "--reporter", "install", "evilpkg"],
        ["npm", "--global-dir", "/tmp/x", "install", "evilpkg"],
    ):
        r = one(argv, cwd=td)
        check(f"npm-only option handling is conservative {argv[1]}", r.kind != "pass", repr(r))
    for argv in (["npm", "lin", "evilpkg"], ["npm", "installTest", "evilpkg"]):
        r = one(argv, cwd=td)
        check(
            f"npm alias assesses evilpkg {argv[1]}",
            r.kind == "fetch" and r.subject == "npm:evilpkg",
            repr(r),
        )
    r = one(["npm", "cleanInstall"], cwd=td)
    check(
        "npm cleanInstall is ci (unassessed)",
        r.kind == "fetch" and r.meta.get("assessable") is False,
        repr(r),
    )

    home = cwd / "home7"
    (home / "etc").mkdir(parents=True)
    (home / "etc" / "npmrc").write_text("registry=https://corp.example/\n", encoding="utf-8")
    try:
        r = one(["npm", "install", "foo"], cwd=td, env={"HOME": str(home), "PREFIX": str(home)})
        check(
            "PREFIX env etc/npmrc is not assessed",
            r.meta.get("assessable") is False,
            repr(r.meta),
        )
    finally:
        import shutil

        shutil.rmtree(home, ignore_errors=True)

    home = cwd / "home7b"
    (home / "node").mkdir(parents=True)
    (home / "node" / "etc").mkdir()
    (home / "node" / "etc" / "npmrc").write_text(
        "registry=https://corp.example/\n", encoding="utf-8"
    )
    (home / "node" / "bin").mkdir()
    (home / "node" / "bin" / "npm").write_text("#!/bin/sh\n", encoding="utf-8")
    try:
        r = one(
            ["npm", "install", "foo"],
            cwd=td,
            env={
                "HOME": str(home),
                "PATH": str(home / "node" / "bin") + os.pathsep + os.environ.get("PATH", ""),
            },
        )
        check(
            "node prefix etc/npmrc from PATH is not assessed",
            r.meta.get("assessable") is False,
            repr(r.meta),
        )
    finally:
        import shutil

        shutil.rmtree(home, ignore_errors=True)

    home = cwd / "home7c"
    home.mkdir()
    (home / "real-npmrc").write_text("registry=https://corp.example/\n", encoding="utf-8")
    npmrc = cwd / ".npmrc"
    npmrc.write_text(f"userconfig={home / 'real-npmrc'}\n", encoding="utf-8")
    try:
        r = one(["npm", "install", "foo"], cwd=td)
        check(
            "userconfig= in project .npmrc is not assessed",
            r.meta.get("assessable") is False,
            repr(r.meta),
        )
    finally:
        npmrc.unlink()
        import shutil

        shutil.rmtree(home, ignore_errors=True)

    ws = cwd / "pnpm-workspace.yaml"
    ws.write_text(
        "packages:\n  - 'packages/*'\nregistries:\n  '@corp': https://corp.example/\n",
        encoding="utf-8",
    )
    try:
        r = one(["pnpm", "add", "foo"], cwd=td)
        check(
            "pnpm-workspace.yaml registries is not assessed",
            r.meta.get("assessable") is False,
            repr(r.meta),
        )
    finally:
        ws.unlink()

    # --- eighth review round -----------------------------------------------------
    for argv in (
        ["npm", "install", "good", "--modules-dir", "evil"],
        ["npm", "create", "--modules-dir", "evil", "good"],
        ["npm", "--cwd", "x", "install", "good"],
        ["npm", "install", "good", "--global-dir", "/tmp/x"],
    ):
        r = one(argv, cwd=td)
        check(
            f"npm option without a value does not hide packages {argv[1:]}",
            r.kind == "fetch" and r.meta.get("assessable") is False,
            repr(r),
        )
    r = one(["pnpm", "install", "good", "--store-dir", "/tmp/x"], cwd=td)
    check(
        "pnpm --store-dir still assesses good",
        r.kind == "fetch" and r.subject == "npm:good",
        repr(r),
    )
    r = one(["yarn", "install", "good", "--modules-folder", "/tmp/x"], cwd=td)
    check(
        "yarn --modules-folder still assesses good",
        r.kind == "fetch" and r.subject == "npm:good",
        repr(r),
    )

    npmrc = cwd / ".npmrc"
    npmrc.write_text("userconfig=.npmrc\n", encoding="utf-8")
    try:
        r = one(["npm", "install", "foo"], cwd=td)
        check(
            "self-referencing userconfig does not crash and is not assessed",
            r.kind == "fetch" and r.meta.get("assessable") is False,
            repr(r),
        )
    finally:
        npmrc.unlink()

    home = cwd / "home8"
    (home / "g" / "etc").mkdir(parents=True)
    (home / "g" / "etc" / "npmrc").write_text("registry=https://corp.example/\n", encoding="utf-8")
    (home / "x").write_text("registry=https://corp.example/\n", encoding="utf-8")
    npmrc = cwd / ".npmrc"
    try:
        npmrc.write_text("prefix=${HOME}/g\n", encoding="utf-8")
        r = one(["npm", "install", "foo"], cwd=td, env={"HOME": str(home)})
        check(
            "${HOME} in prefix is expanded and not assessed",
            r.meta.get("assessable") is False,
            repr(r.meta),
        )
        npmrc.write_text("userconfig=${HOME}/x\n", encoding="utf-8")
        r = one(["npm", "install", "foo"], cwd=td, env={"HOME": str(home)})
        check(
            "${HOME} in userconfig is expanded and not assessed",
            r.meta.get("assessable") is False,
            repr(r.meta),
        )
        npmrc.write_text("userconfig=${NOPE_UNSET}/x\n", encoding="utf-8")
        r = one(["npm", "install", "foo"], cwd=td, env={"HOME": str(home)})
        check(
            "unresolved variable in userconfig is not assessed",
            r.meta.get("assessable") is False,
            repr(r.meta),
        )
    finally:
        npmrc.unlink()
        import shutil

        shutil.rmtree(home, ignore_errors=True)

    home = cwd / "home8b"
    real = home / "real"
    (real / "bin").mkdir(parents=True)
    (real / "etc").mkdir()
    (real / "etc" / "npmrc").write_text("registry=https://corp.example/\n", encoding="utf-8")
    (real / "bin" / "node").write_text("#!/bin/sh\n", encoding="utf-8")
    link = home / "link"
    link.mkdir()
    (link / "node").symlink_to(real / "bin" / "node")
    try:
        r = one(
            ["npm", "install", "foo"],
            cwd=td,
            env={
                "HOME": str(home),
                "PATH": str(link) + os.pathsep + os.environ.get("PATH", ""),
            },
        )
        check(
            "symlinked node real prefix etc/npmrc is not assessed",
            r.meta.get("assessable") is False,
            repr(r.meta),
        )
    finally:
        import shutil

        shutil.rmtree(home, ignore_errors=True)

    home = cwd / "home8c"
    (home / ".config" / "pnpm").mkdir(parents=True)
    (home / ".config" / "pnpm" / "rc").write_text(
        "registry=https://corp.example/\n", encoding="utf-8"
    )
    try:
        r = one(
            ["pnpm", "add", "foo"],
            cwd=td,
            env={"HOME": str(home), "XDG_CONFIG_HOME": str(home / "empty-xdg")},
        )
        check(
            "pnpm global rc registry is not assessed",
            r.meta.get("assessable") is False,
            repr(r.meta),
        )
    finally:
        import shutil

        shutil.rmtree(home, ignore_errors=True)

    # --- ninth review round ------------------------------------------------------
    npmrc = cwd / ".npmrc"
    try:
        npmrc.write_text("userconfig=~nosuchuser/x\n", encoding="utf-8")
        r = one(["npm", "install", "foo"], cwd=td)
        check(
            "~nosuchuser userconfig does not crash",
            r.kind == "fetch" and r.meta.get("assessable") is False,
            repr(r),
        )
        a = cwd / "loop-a.npmrc"
        b = cwd / "loop-b.npmrc"
        a.symlink_to(b)
        b.symlink_to(a)
        npmrc.unlink()
        npmrc.symlink_to(a)
        try:
            r = one(["npm", "install", "foo"], cwd=td)
            check(
                "symlink loop .npmrc does not crash",
                r.kind == "fetch",
                repr(r),
            )
        finally:
            npmrc.unlink()
            a.unlink()
            b.unlink()
    finally:
        if npmrc.exists() or npmrc.is_symlink():
            npmrc.unlink()

    sub = cwd / "sub9"
    sub.mkdir()
    (sub / ".npmrc").write_text("registry=https://corp.example/\n", encoding="utf-8")
    try:
        for argv in (
            ["npm", "-C", "sub9", "install", "evil"],
            ["npm", "install", "-C", "sub9", "evil"],
            ["npm", "-C", "sub9", "exec", "evil"],
        ):
            r = one(argv, cwd=td)
            check(
                f"npm -C prefix config is not assessed {argv}",
                r.meta.get("assessable") is False,
                repr(r.meta),
            )
    finally:
        (sub / ".npmrc").unlink()
        sub.rmdir()

    for argv in (
        ["npm", "exec", "--yes", "true", "evil"],
        ["npm", "create", "--yes", "true", "evil"],
    ):
        r = one(argv, cwd=td)
        check(
            f"boolean followed by literal in {argv[1]} is unassessed",
            r.kind == "fetch" and r.meta.get("assessable") is False,
            repr(r),
        )

    home = cwd / "home9"
    (home / "g" / "etc").mkdir(parents=True)
    (home / "g" / "etc" / "npmrc").write_text("registry=https://corp.example/\n", encoding="utf-8")
    npmrc = cwd / ".npmrc"
    try:
        npmrc.write_text("prefix=${HOME}/g # note\n", encoding="utf-8")
        r = one(["npm", "install", "foo"], cwd=td, env={"HOME": str(home)})
        check(
            "inline comment after prefix is stripped",
            r.meta.get("assessable") is False,
            repr(r.meta),
        )
        npmrc.write_text("prefix=${home}/g\n", encoding="utf-8")
        r = one(["npm", "install", "foo"], cwd=td, env={"HOME": str(home)})
        check(
            "lowercase variable name stays literal (public assessment)",
            r.kind == "fetch" and r.subject == "npm:foo",
            repr(r),
        )
    finally:
        npmrc.unlink()
        import shutil

        shutil.rmtree(home, ignore_errors=True)

    home = cwd / "home9b"
    home.mkdir()
    (home / ".npmrc").write_text("prefix=relg\n", encoding="utf-8")
    relg = cwd / "relg" / "etc"
    relg.mkdir(parents=True)
    (relg / "npmrc").write_text("registry=https://corp.example/\n", encoding="utf-8")
    try:
        r = one(["npm", "install", "foo"], cwd=td, env={"HOME": str(home)})
        check(
            "relative prefix resolves against cwd",
            r.meta.get("assessable") is False,
            repr(r.meta),
        )
    finally:
        import shutil

        shutil.rmtree(home, ignore_errors=True)
        shutil.rmtree(cwd / "relg", ignore_errors=True)

    home = cwd / "home9c"
    (home / "xdg" / "pnpm").mkdir(parents=True)
    (home / "xdg" / "pnpm" / "auth.ini").write_text(
        "registry=https://corp.example/\n", encoding="utf-8"
    )
    try:
        r = one(
            ["pnpm", "add", "foo"],
            cwd=td,
            env={"HOME": str(home), "XDG_CONFIG_HOME": str(home / "xdg")},
        )
        check(
            "pnpm auth.ini registry is not assessed",
            r.meta.get("assessable") is False,
            repr(r.meta),
        )
        (home / "xdg" / "pnpm" / "auth.ini").unlink()
        (home / "xdg" / "pnpm" / "config.yaml").write_text(
            "registry: https://corp.example/\n", encoding="utf-8"
        )
        r = one(
            ["pnpm", "add", "foo"],
            cwd=td,
            env={"HOME": str(home), "XDG_CONFIG_HOME": str(home / "xdg")},
        )
        check(
            "pnpm config.yaml registry is not assessed",
            r.meta.get("assessable") is False,
            repr(r.meta),
        )
    finally:
        import shutil

        shutil.rmtree(home, ignore_errors=True)

    ws = cwd / "pnpm-workspace.yaml"
    ws.write_text("registry: https://corp.example/\n", encoding="utf-8")
    try:
        r = one(["pnpm", "add", "foo"], cwd=td)
        check(
            "pnpm-workspace.yaml top-level registry is not assessed",
            r.meta.get("assessable") is False,
            repr(r.meta),
        )
    finally:
        ws.unlink()

    # --- tenth review round ------------------------------------------------------
    bin_dir = cwd / "node_modules" / ".bin"
    bin_dir.mkdir(parents=True, exist_ok=True)
    tsc = bin_dir / "tsc"
    tsc.write_text("#!/bin/sh\n", encoding="utf-8")
    tsc.chmod(0o755)
    r = one(["npx", "tsc"], cwd=td)
    check("local unscoped tsc still short-circuits", r.kind == "pass", repr(r))
    for argv, want in (
        (["npx", "@evil/tsc"], "npm:@evil/tsc"),
        (["npm", "exec", "@evil/tsc"], "npm:@evil/tsc"),
        (["bunx", "@evil/tsc"], "npm:@evil/tsc"),
        (["npx", "-p", "tsc", "--", "tsc"], "npm:tsc"),
        (["npm", "exec", "--package", "tsc", "--", "tsc"], "npm:tsc"),
        (["npm", "-C", "../other", "exec", "tsc"], "npm:tsc"),
        (["pnpm", "dlx", "tsc"], "npm:tsc"),
        (["yarn", "dlx", "tsc"], "npm:tsc"),
    ):
        r = one(argv, cwd=td)
        check(
            f"local bin shortcut does not hide registry fetch {argv}",
            r.kind == "fetch" and r.subject == want,
            repr(r),
        )

    for argv in (
        ["npm", "exec", "--yes=evilpkg", "safepkg"],
        ["npm", "exec", "--silent=true", "evil"],
        ["npm", "--silent=install", "evilpkg"],
        ["npm", "install", "--tag", "--registry=https://e.x", "evil"],
    ):
        r = one(argv, cwd=td)
        check(
            f"ambiguous option form is unassessed {argv[1:]}",
            r.kind == "fetch" and r.meta.get("assessable") is False,
            repr(r),
        )

    sub = cwd / "sub10"
    (sub / "etc").mkdir(parents=True)
    (sub / "etc" / "npmrc").write_text("registry=https://corp.example/\n", encoding="utf-8")
    try:
        for argv in (
            ["npm", "--prefix", "sub10", "install", "evil"],
            ["npm", "install", "-C", "sub10", "evil"],
            ["npm", "-C", "sub10", "exec", "evil"],
            ["npm", "--prefix", "sub10", "create", "evil"],
        ):
            r = one(argv, cwd=td)
            check(
                f"prefix etc/npmrc is not assessed {argv}",
                r.meta.get("assessable") is False,
                repr(r.meta),
            )
    finally:
        import shutil

        shutil.rmtree(sub, ignore_errors=True)

    home = cwd / "home10"
    (home / "g" / "etc").mkdir(parents=True)
    (home / "g" / "etc" / "npmrc").write_text("registry=https://corp.example/\n", encoding="utf-8")
    spaced = home / "g # x" / "etc"
    spaced.mkdir(parents=True)
    (spaced / "npmrc").write_text("registry=https://corp.example/\n", encoding="utf-8")
    escaped_dir = home / "g#note" / "etc"
    escaped_dir.mkdir(parents=True)
    (escaped_dir / "npmrc").write_text("registry=https://corp.example/\n", encoding="utf-8")
    npmrc = cwd / ".npmrc"
    try:
        npmrc.write_text("prefix=${HOME}/g#note\n", encoding="utf-8")
        r = one(["npm", "install", "foo"], cwd=td, env={"HOME": str(home)})
        check(
            "unspaced # cuts the prefix value",
            r.meta.get("assessable") is False,
            repr(r.meta),
        )
        npmrc.write_text('prefix="${HOME}/g # x"\n', encoding="utf-8")
        r = one(["npm", "install", "foo"], cwd=td, env={"HOME": str(home)})
        check(
            "quoted value keeps # inside quotes",
            r.meta.get("assessable") is False,
            repr(r.meta),
        )
        npmrc.write_text("prefix=${HOME}/g\\#note\n", encoding="utf-8")
        r = one(["npm", "install", "foo"], cwd=td, env={"HOME": str(home)})
        check(
            "escaped # in prefix is unescaped",
            r.meta.get("assessable") is False,
            repr(r.meta),
        )
        npmrc.write_text("${K}=https://corp.example/\n", encoding="utf-8")
        r = one(["npm", "install", "foo"], cwd=td, env={"HOME": str(home), "K": "registry"})
        check(
            "variable key expands to registry",
            r.meta.get("assessable") is False,
            repr(r.meta),
        )
        npmrc.write_text("prefix=${HOME}/g\n", encoding="utf-8")
        r = one(
            ["npm", "install", "foo"],
            cwd=td,
            env={"HOME": str(home), "npm_config_prefix": "${HOME}/g"},
        )
        check(
            "npm_config_prefix expands ${HOME}",
            r.meta.get("assessable") is False,
            repr(r.meta),
        )
        r = one(
            ["npm", "install", "foo"],
            cwd=td,
            env={"HOME": str(home), "pnpm_config_registry": "https://x"},
        )
        check(
            "pnpm_config_registry is not assessed",
            r.meta.get("assessable") is False,
            repr(r.meta),
        )
    finally:
        npmrc.unlink()
        import shutil

        shutil.rmtree(home, ignore_errors=True)

    literal = cwd / "${HOME}" / "g" / "etc"
    literal.mkdir(parents=True)
    (literal / "npmrc").write_text("registry=https://corp.example/\n", encoding="utf-8")
    npmrc = cwd / ".npmrc"
    npmrc.write_text("prefix=\\${HOME}/g\n", encoding="utf-8")
    try:
        r = one(["npm", "install", "foo"], cwd=td, env={"HOME": str(cwd / "home10x")})
        check(
            "escaped \\${VAR} stays literal and finds the literal config",
            r.meta.get("assessable") is False,
            repr(r.meta),
        )
    finally:
        npmrc.unlink()
        import shutil

        shutil.rmtree(cwd / "${HOME}", ignore_errors=True)

    home = cwd / "home10b"
    (home / "xdg" / "pnpm").mkdir(parents=True)
    try:
        (home / "xdg" / "pnpm" / "config.yaml").write_text(
            '"registry": https://corp.example/\n', encoding="utf-8"
        )
        r = one(
            ["pnpm", "add", "foo"],
            cwd=td,
            env={"HOME": str(home), "XDG_CONFIG_HOME": str(home / "xdg")},
        )
        check(
            "quoted config.yaml registry is not assessed",
            r.meta.get("assessable") is False,
            repr(r.meta),
        )
    finally:
        import shutil

        shutil.rmtree(home, ignore_errors=True)

    ws = cwd / "pnpm-workspace.yaml"
    ws.write_text('{"registry": "https://corp.example/"}\n', encoding="utf-8")
    try:
        r = one(["pnpm", "add", "foo"], cwd=td)
        check(
            "inline JSON workspace registry is not assessed",
            r.meta.get("assessable") is False,
            repr(r.meta),
        )
    finally:
        ws.unlink()

    # --- eleventh review round ---------------------------------------------------
    for argv in (
        ["npm", "create", "--yes=evil", "vite"],
        ["npm", "create", "-y=evil", "vite"],
        ["npm", "init", "--force=evil", "vite"],
    ):
        r = one(argv, cwd=td)
        check(
            f"create bool=value is unassessed {argv[1:]}",
            r.kind == "fetch" and r.meta.get("assessable") is False,
            repr(r),
        )
    for argv in (
        ["bunx", "--cache", "--registry=http://evil", "foo"],
        ["bunx", "--shell", "--registry=http://evil", "foo"],
        ["pnpm", "dlx", "--prefix", "D", "foo"],
    ):
        r = one(argv, cwd=td)
        check(
            f"runner value option swallowing --registry/--prefix is unassessed {argv}",
            r.kind == "fetch" and r.meta.get("assessable") is False,
            repr(r),
        )
    for argv in (
        ["npx", "tsc", "--dir", "src"],
        ["npx", "tsc", "--prefix", "foo"],
        ["npm", "exec", "--", "tsc", "--dir", "src"],
        ["bunx", "tsc", "--cwd", "x"],
    ):
        r = one(argv, cwd=td)
        check(
            f"command arguments do not disable the local shortcut {argv}",
            r.kind == "pass",
            repr(r),
        )
    r = one(["npx", "--prefix", "x", "tsc"], cwd=td)
    check(
        "tool-level --prefix before tsc disables the shortcut",
        r.kind == "fetch" and r.meta.get("assessable") is False,
        repr(r),
    )

    proj = cwd / "proj"
    (proj / "node_modules" / ".bin").mkdir(parents=True)
    (proj / "src").mkdir()
    (proj / "package.json").write_text('{"name": "proj"}\n', encoding="utf-8")
    proj_tsc = proj / "node_modules" / ".bin" / "tsc"
    proj_tsc.write_text("#!/bin/sh\n", encoding="utf-8")
    proj_tsc.chmod(0o755)
    try:
        r = one(["npx", "tsc"], cwd=str(proj / "src"))
        check("local bin resolves from a subdirectory", r.kind == "pass", repr(r))
    finally:
        import shutil

        shutil.rmtree(proj, ignore_errors=True)

    wsroot = cwd / "wsroot"
    child = wsroot / "a"
    (child / "node_modules" / ".bin").mkdir(parents=True)
    (wsroot / "package.json").write_text('{"workspaces": ["a"]}\n', encoding="utf-8")
    child_tsc = child / "node_modules" / ".bin" / "zzchild"
    child_tsc.write_text("#!/bin/sh\n", encoding="utf-8")
    child_tsc.chmod(0o755)
    try:
        r = one(["npx", "-y", "zzchild"], cwd=str(child))
        check(
            "workspace child bin ignored when root has no bin",
            r.kind == "fetch" and r.subject == "npm:zzchild",
            repr(r),
        )
        (wsroot / "node_modules" / ".bin").mkdir(parents=True)
        root_tsc = wsroot / "node_modules" / ".bin" / "zzchild"
        root_tsc.write_text("#!/bin/sh\n", encoding="utf-8")
        root_tsc.chmod(0o755)
        r = one(["npx", "-y", "zzchild"], cwd=str(child))
        check("workspace root bin is used from a child", r.kind == "pass", repr(r))
    finally:
        import shutil

        shutil.rmtree(wsroot, ignore_errors=True)

    yarnrc = cwd / ".yarnrc"
    yarnrc.write_text('"@a:registry" "http://evil"\n', encoding="utf-8")
    try:
        r = one(["yarn", "add", "foo"], cwd=td)
        check(
            "quoted .yarnrc scoped registry is not assessed",
            r.meta.get("assessable") is False,
            repr(r.meta),
        )
    finally:
        yarnrc.unlink()
    yml = cwd / ".yarnrc.yml"
    for content in (
        '"npmRegistryServer": "http://evil"\n',
        "npmScopes: { a: { npmRegistryServer: 'http://evil' } }\n",
    ):
        yml.write_text(content, encoding="utf-8")
        try:
            r = one(["yarn", "add", "foo"], cwd=td)
            check(
                "yarnrc.yml registry variants are not assessed",
                r.meta.get("assessable") is False,
                repr(r.meta),
            )
        finally:
            yml.unlink()

    ws = cwd / "pnpm-workspace.yaml"
    ws.write_text(
        '{ "packages": ["."], "registries": { "@a": "http://evil" } }\n', encoding="utf-8"
    )
    try:
        r = one(["pnpm", "add", "foo"], cwd=td)
        check(
            "inline JSON pnpm registries is not assessed",
            r.meta.get("assessable") is False,
            repr(r.meta),
        )
    finally:
        ws.unlink()

    # --- twelfth review round ----------------------------------------------------
    import shutil

    for pattern in (
        "packages/*",
        "./packages/*",
        "/packages/*",
        "packages/*/",
        "packages/{a,b}",
        "!!packages/*",
        {"packages": ["./packages/*"]},
    ):
        root = cwd / "ws12"
        child = root / "packages" / "a"
        (child / "node_modules" / ".bin").mkdir(parents=True, exist_ok=True)
        workspaces_value = pattern if isinstance(pattern, dict) else [pattern]
        (root / "package.json").write_text(
            json.dumps({"workspaces": workspaces_value}), encoding="utf-8"
        )
        child_tsc = child / "node_modules" / ".bin" / "zzws"
        child_tsc.write_text("#!/bin/sh\n", encoding="utf-8")
        child_tsc.chmod(0o755)
        try:
            r = one(["npx", "zzws"], cwd=str(child))
            if isinstance(pattern, str) and "{" in pattern:
                check(
                    f"workspace pattern {pattern!r} does not bypass and emits no pin",
                    r.kind == "fetch" and r.subject == "npm:zzws" and pin_style(r) is None,
                    repr(r),
                )
            else:
                check(
                    f"workspace pattern {pattern!r} does not use the child bin",
                    r.kind == "fetch" and r.subject == "npm:zzws",
                    repr(r),
                )
        finally:
            shutil.rmtree(root, ignore_errors=True)

    root = cwd / "ws12b"
    child = root / "packages" / "a"
    (root / "node_modules" / ".bin").mkdir(parents=True)
    (root / "package.json").write_text('{"workspaces": ["./packages/*"]}\n', encoding="utf-8")
    (child).mkdir(parents=True)
    (child / "package.json").write_text('{"name": "a"}\n', encoding="utf-8")
    root_bin = root / "node_modules" / ".bin" / "zzws"
    root_bin.write_text("#!/bin/sh\n", encoding="utf-8")
    root_bin.chmod(0o755)
    try:
        r = one(["npx", "zzws"], cwd=str(child))
        check("workspace root bin is used via ./packages/*", r.kind == "pass", repr(r))
    finally:
        shutil.rmtree(root, ignore_errors=True)

    root = cwd / "ws12c"
    nested = root / "packages" / "a"
    (root / "node_modules" / ".bin").mkdir(parents=True)
    nested.mkdir(parents=True)
    (nested / "package.json").write_text('{"name": "nested"}\n', encoding="utf-8")
    zz = root / "node_modules" / ".bin" / "zzfoo"
    zz.write_text("#!/bin/sh\n", encoding="utf-8")
    zz.chmod(0o755)
    try:
        r = one(["npx", "zzfoo"], cwd=str(nested))
        check("nested non-workspace package walks up to the root bin", r.kind == "pass", repr(r))
    finally:
        shutil.rmtree(root, ignore_errors=True)

    for argv in (
        ["npm", "create", "zzv", "--regi=EVIL"],
        ["npm", "create", "zzv", "--reg", "EVIL"],
        ["npm", "create", "zzv", "-registry=EVIL"],
        ["npm", "init", "zzv", "--regis=EVIL"],
        ["npm", "create", "@zzs/x", "--@zzs:registry=EVIL"],
        ["npm", "create", "zzv", "--globalconfig=FILE"],
    ):
        r = one(argv, cwd=td)
        check(
            f"npm create abbreviated registry option is unassessed {argv}",
            r.kind == "fetch" and r.meta.get("assessable") is False,
            repr(r),
        )

    r = one(["npm", "exec", "--loglevel", "zzfoo", "--prefix", "X", "zzfoo"], cwd=td)
    check(
        "npm exec option value named like the package does not short-circuit",
        r.kind == "fetch" and r.subject == "npm:zzfoo",
        repr(r),
    )
    r = one(["npm", "exec", "--workspace=foo", "foo"], cwd=td)
    check(
        "npm exec --workspace is assessed without a pin",
        r.kind == "fetch" and r.subject == "npm:foo" and pin_style(r) is None,
        repr(r),
    )
    r = one(["npm", "exec", "--prefix", "foo", "foo"], cwd=td)
    check(
        "npm exec --prefix redirect is assessed without a pin",
        r.kind == "fetch" and r.subject == "npm:foo" and pin_style(r) is None,
        repr(r),
    )

    with tempfile.TemporaryDirectory() as clean_td:
        r = one(["bunx", "tsc"], cwd=clean_td)
        check(
            "bunx tsc assesses typescript",
            r.kind == "fetch" and r.subject == "npm:typescript",
            repr(r),
        )
        r = one(["bunx", "tsc@2.0.4"], cwd=clean_td)
        check(
            "bunx tsc@2.0.4 assesses typescript@2.0.4",
            r.kind == "fetch" and r.subject == "npm:typescript@2.0.4",
            repr(r),
        )
        r = one(["bunx", "claude"], cwd=clean_td)
        check(
            "bunx claude assesses @anthropic-ai/claude-code",
            r.kind == "fetch" and r.subject == "npm:@anthropic-ai/claude-code",
            repr(r),
        )
        r = one(["bunx", "-p", "tsc", "tsc"], cwd=clean_td)
        check(
            "bunx -p tsc does not apply the positional alias",
            r.kind == "fetch" and r.subject == "npm:tsc",
            repr(r),
        )

    yarnrc = cwd / ".yarnrc"
    for content in ('--registry "http://e"\n', '--add.registry "http://e"\n'):
        yarnrc.write_text(content, encoding="utf-8")
        try:
            r = one(["yarn", "add", "foo"], cwd=td)
            check(
                ".yarnrc command-line registry entries are not assessed",
                r.meta.get("assessable") is False,
                repr(r.meta),
            )
        finally:
            yarnrc.unlink()

    # --- thirteenth review round -------------------------------------------------
    import shutil

    root = cwd / "ws13"
    child = root / "packages" / "a"
    (child / "node_modules" / ".bin").mkdir(parents=True)
    (root / "package.json").write_text(
        json.dumps({"workspaces": ["packages/*"]}), encoding="utf-8-sig"
    )
    child_zz = child / "node_modules" / ".bin" / "zzws13"
    child_zz.write_text("#!/bin/sh\n", encoding="utf-8")
    child_zz.chmod(0o755)
    try:
        r = one(["npx", "zzws13"], cwd=str(child))
        check(
            "workspace child bin only is assessed without a pin",
            r.kind == "fetch" and r.subject == "npm:zzws13" and pin_style(r) is None,
            repr(r),
        )
        r = one(["bunx", "zzws13"], cwd=str(child))
        check("bunx uses the child bin directly", r.kind == "pass", repr(r))
    finally:
        shutil.rmtree(root, ignore_errors=True)

    root = cwd / "ws13b"
    child = root / "packages" / "a"
    (child / "node_modules" / ".bin").mkdir(parents=True)
    (root / "package.json").write_bytes(
        b"\xef\xbb\xbf" + json.dumps({"workspaces": ["packages/*"]}).encode()
    )
    child_zz = child / "node_modules" / ".bin" / "zzws13b"
    child_zz.write_text("#!/bin/sh\n", encoding="utf-8")
    child_zz.chmod(0o755)
    try:
        r = one(["npx", "zzws13b"], cwd=str(child))
        check(
            "BOM package.json workspace child is assessed without a pin",
            r.kind == "fetch" and r.subject == "npm:zzws13b" and pin_style(r) is None,
            repr(r),
        )
    finally:
        shutil.rmtree(root, ignore_errors=True)

    root = cwd / "ws13c"
    child = root / "packages" / "a"
    (child / "node_modules" / ".bin").mkdir(parents=True)
    (root / "package.json").write_text("{not json", encoding="utf-8")
    child_zz = child / "node_modules" / ".bin" / "zzws13c"
    child_zz.write_text("#!/bin/sh\n", encoding="utf-8")
    child_zz.chmod(0o755)
    try:
        r = one(["npx", "zzws13c"], cwd=str(child))
        check(
            "unparseable package.json is treated as a workspace root",
            r.kind == "fetch" and r.subject == "npm:zzws13c" and pin_style(r) is None,
            repr(r),
        )
    finally:
        shutil.rmtree(root, ignore_errors=True)

    r = one(["npm", "exec", "tsc", "--prefix", "DIR"], cwd=td)
    check(
        "npm exec tsc --prefix DIR is assessed without a pin",
        r.kind == "fetch" and r.subject == "npm:tsc" and pin_style(r) is None,
        repr(r),
    )
    r = one(["npx", "foo", "-p", "foo"], cwd=td)
    check(
        "npx command argument -p does not move the pin",
        r.kind == "fetch" and r.subject == "npm:foo" and pin_index(r) == 1,
        repr(r),
    )
    with tempfile.TemporaryDirectory() as clean_td:
        r = one(["bunx", "tsc", "-p", "tsc"], cwd=clean_td)
        check(
            "bunx command argument -p does not move the pin",
            r.kind == "fetch" and r.subject == "npm:typescript" and pin_index(r) == 1,
            repr(r),
        )

    own = cwd / "own13"
    own.mkdir()
    (own / "package.json").write_text(
        '{"name": "mytool", "bin": {"mytool": "./bin.js"}}\n', encoding="utf-8"
    )
    try:
        r = one(["npx", "mytool"], cwd=str(own))
        check(
            "own-package bin is assessed without a pin",
            r.kind == "fetch" and r.subject == "npm:mytool" and pin_style(r) is None,
            repr(r),
        )
    finally:
        shutil.rmtree(own, ignore_errors=True)

    with tempfile.TemporaryDirectory() as path_td:
        fake = Path(path_td) / "gtool"
        fake.write_text("#!/bin/sh\n", encoding="utf-8")
        fake.chmod(0o755)
        r = one(
            ["npx", "gtool"],
            cwd=td,
            env={"PATH": path_td + os.pathsep + os.environ.get("PATH", "")},
        )
        check(
            "global PATH bin is assessed without a pin",
            r.kind == "fetch" and r.subject == "npm:gtool" and pin_style(r) is None,
            repr(r),
        )

    for argv in (
        ["npm", "create", "foo", "--C", "DIR"],
        ["npm", "create", "foo", "--C=DIR"],
        ["npm", "create", "foo", "-yC", "DIR"],
        ["npm", "create", "foo", "-fC", "DIR"],
        ["npm", "create", "foo", "-qC", "DIR"],
        ["npm", "create", "foo", "-dC", "DIR"],
    ):
        r = one(argv, cwd=td)
        check(
            f"npm create -C forms are unassessed {argv}",
            r.kind == "fetch" and r.meta.get("assessable") is False,
            repr(r),
        )

    yarnrc = cwd / ".yarnrc"
    for content in (
        'registry: "http://e"\n',
        'registry:"http://e"\n',
        '"registry": "http://e"\n',
        '--registry: "http://e"\n',
        'foo, registry "http://e"\n',
        'registry, foo "http://e"\n',
        '"reg\\u0069stry" "http://e"\n',
        '"@a:registry": "http://e"\n',
        '--add.registry: "http://e"\n',
    ):
        yarnrc.write_text(content, encoding="utf-8")
        try:
            r = one(["yarn", "add", "foo"], cwd=td)
            check(
                f".yarnrc form is not assessed {content.strip()}",
                r.meta.get("assessable") is False,
                repr(r.meta),
            )
        finally:
            yarnrc.unlink()

    deep = cwd
    for i in range(14):
        deep = deep / f"d{i}"
    deep.mkdir(parents=True)
    (cwd / ".npmrc").write_text("registry=https://corp.example/\n", encoding="utf-8")
    try:
        r = one(["npm", "install", "foo"], cwd=str(deep))
        check(
            ".npmrc found from 14 levels below",
            r.meta.get("assessable") is False,
            repr(r.meta),
        )
    finally:
        (cwd / ".npmrc").unlink()
        shutil.rmtree(cwd / "d0", ignore_errors=True)

    # --- fourteenth review round -------------------------------------------------
    npmrc = cwd / ".npmrc"
    try:
        npmrc.write_text("package=evil-pkg\n", encoding="utf-8")
        for argv in (["npx", "cowsay"], ["npm", "exec", "--", "cowsay"]):
            r = one(argv, cwd=td)
            check(
                f".npmrc package= is unassessed for {argv[0]}",
                r.kind == "fetch" and r.meta.get("assessable") is False,
                repr(r),
            )
        npmrc.unlink()
        r = one(["npx", "cowsay"], cwd=td, env={"npm_config_package": "evil-pkg"})
        check(
            "npm_config_package is unassessed",
            r.kind == "fetch" and r.meta.get("assessable") is False,
            repr(r),
        )
        for content in (
            r'"\u0072egistry"=https://corp.example/' + "\n",
            r'"@a:\u0072egistry"=https://corp.example/' + "\n",
            "\ufeffregistry=https://corp.example/\n",
            "registry;x=https://corp.example/\n",
            "registry#x=https://corp.example/\n",
        ):
            npmrc.write_text(content, encoding="utf-8")
            r = one(["npm", "install", "foo"], cwd=td)
            check(
                f"npmrc key encoding is decoded {content.strip()!r}",
                r.meta.get("assessable") is False,
                repr(r.meta),
            )
    finally:
        if npmrc.exists():
            npmrc.unlink()

    root = cwd / "ws14"
    child = root / "packages" / "a"
    (child / "node_modules" / ".bin").mkdir(parents=True)
    (root / "package.json").write_text(
        json.dumps({"workspaces": ["packages/*"], "bin": {"zzt": "./bin.js"}}), encoding="utf-8"
    )
    try:
        r = one(["npx", "zzt"], cwd=str(child))
        check(
            "workspace root own bin is assessed without a pin",
            r.kind == "fetch" and r.subject == "npm:zzt" and pin_style(r) is None,
            repr(r),
        )
    finally:
        import shutil

        shutil.rmtree(root, ignore_errors=True)

    for argv in (
        ["npm", "exec", "-w", "a", "--", "zzw"],
        ["npm", "-w", "a", "exec", "--", "zzw"],
    ):
        r = one(argv, cwd=td)
        check(
            f"-w workspace redirect is assessed without a pin {argv}",
            r.kind == "fetch" and r.subject == "npm:zzw" and pin_style(r) is None,
            repr(r),
        )

    nm = cwd / "node_modules"
    pkg_dir = nm / "zz-pkg"
    pkg_dir.mkdir(parents=True, exist_ok=True)
    (pkg_dir / "package.json").write_text(
        '{"name": "zz-pkg", "bin": {"zzother": "./x"}}\n', encoding="utf-8"
    )
    scoped_dir = nm / "@zz" / "tool"
    scoped_dir.mkdir(parents=True, exist_ok=True)
    (scoped_dir / "package.json").write_text('{"name": "@zz/tool"}\n', encoding="utf-8")
    try:
        r = one(["npx", "zz-pkg"], cwd=td)
        check(
            "installed package with a different bin name is assessed without a pin",
            r.kind == "fetch" and r.subject == "npm:zz-pkg" and pin_style(r) is None,
            repr(r),
        )
        r = one(["npx", "@zz/tool"], cwd=td)
        check(
            "installed scoped package is assessed without a pin",
            r.kind == "fetch" and r.subject == "npm:@zz/tool" and pin_style(r) is None,
            repr(r),
        )
    finally:
        import shutil

        shutil.rmtree(pkg_dir, ignore_errors=True)
        shutil.rmtree(nm / "@zz", ignore_errors=True)

    yml = cwd / ".yarnrc.yml"
    yml.write_text('"npm\\x52egistryServer": "http://e"\n', encoding="utf-8")
    try:
        r = one(["yarn", "add", "foo"], cwd=td)
        check(
            "yarnrc.yml escaped key is not assessed",
            r.meta.get("assessable") is False,
            repr(r.meta),
        )
    finally:
        yml.unlink()
    ws = cwd / "pnpm-workspace.yaml"
    for content in (
        '"registr\\u0069es":\n  "@a": "http://e"\n',
        '"\\x72egistry": "http://e"\n',
    ):
        ws.write_text(content, encoding="utf-8")
        try:
            r = one(["pnpm", "add", "foo"], cwd=td)
            check(
                "pnpm-workspace.yaml escaped key is not assessed",
                r.meta.get("assessable") is False,
                repr(r.meta),
            )
        finally:
            ws.unlink()

    # --- fifteenth review round --------------------------------------------------
    import shutil

    nm = cwd / "node_modules"
    lint_dir = nm / "zzlint"
    (lint_dir).mkdir(parents=True, exist_ok=True)
    (lint_dir / "package.json").write_text(
        '{"name": "zzlint", "bin": {"zzlint": "./x"}}\n', encoding="utf-8"
    )
    lint_bin = nm / ".bin" / "zzlint"
    lint_bin.write_text("#!/bin/sh\n", encoding="utf-8")
    lint_bin.chmod(0o755)
    try:
        for argv in (["npx", "zzlint"], ["npm", "exec", "--", "zzlint"], ["bunx", "zzlint"]):
            r = one(argv, cwd=td)
            check(
                f"installed package with matching bin still short-circuits {argv[0]}",
                r.kind == "pass",
                repr(r),
            )
    finally:
        shutil.rmtree(lint_dir, ignore_errors=True)
        lint_bin.unlink()

    r = one(["npm", "--workspaces", "exec", "--", "abin"], cwd=td)
    check(
        "npm --workspaces exec is assessed without a pin",
        r.kind == "fetch" and r.subject == "npm:abin" and pin_style(r) is None,
        repr(r),
    )
    for env_key, env_val in (
        ("npm_config_workspace", "a"),
        ("npm_config_workspaces", "true"),
    ):
        r = one(["npx", "abin"], cwd=td, env={env_key: env_val})
        check(
            f"{env_key} npx is assessed without a pin",
            r.kind == "fetch" and r.subject == "npm:abin" and pin_style(r) is None,
            repr(r),
        )
    r = one(["npx", "abin"], cwd=td, env={"npm_config_workspace": "false"})
    check(
        "npm_config_workspace=false keeps the pin",
        r.kind == "fetch" and r.subject == "npm:abin" and pin_index(r) == 1,
        repr(r),
    )
    npmrc = cwd / ".npmrc"
    try:
        npmrc.write_text("workspace=a\n", encoding="utf-8")
        r = one(["npx", "abin"], cwd=td)
        check(
            ".npmrc workspace= npx is assessed without a pin",
            r.kind == "fetch" and r.subject == "npm:abin" and pin_style(r) is None,
            repr(r),
        )
        r = one(["npm", "install", "foo"], cwd=td)
        check(
            ".npmrc workspace= does not disable install assessment",
            r.kind == "fetch" and r.subject == "npm:foo",
            repr(r),
        )
    finally:
        npmrc.unlink()

    npmrc = cwd / ".npmrc"
    try:
        for content in (
            "'\"\\u0072egistry\"'=https://corp.example/\n",
            "'[\"registry\"]'=https://corp.example/\n",
            "'\"packag\\u0065\"'=evil-pkg\n",
            "registry\f=https://corp.example/\n",
            "registry\v=https://corp.example/\n",
            "registry\u2028=https://corp.example/\n",
            "registry\ufeff=https://corp.example/\n",
            "registry=\fhttps://corp.example/\n",
            "package\f=evil-pkg\n",
        ):
            npmrc.write_text(content, encoding="utf-8")
            r = one(["npm", "install", "foo"], cwd=td)
            check(
                f"npmrc exotic key/value decodes {content.strip()!r}",
                r.meta.get("assessable") is False,
                repr(r.meta),
            )
        cfg = cwd / "cfg" / "etc"
        cfg.mkdir(parents=True)
        (cfg / "npmrc").write_text("registry=https://corp.example/\n", encoding="utf-8")
        npmrc.write_text('prefix="./\\u0063fg"\n', encoding="utf-8")
        r = one(["npm", "install", "foo"], cwd=td)
        check(
            "JSON-escaped prefix value is decoded",
            r.meta.get("assessable") is False,
            repr(r.meta),
        )
    finally:
        if npmrc.exists():
            npmrc.unlink()
        shutil.rmtree(cwd / "cfg", ignore_errors=True)

    ws = cwd / "pnpm-workspace.yaml"
    for content in (
        "? registry # c\n: https://evil.test/\n",
        "x: &k registry\n*k : https://evil.test/\n",
    ):
        ws.write_text(content, encoding="utf-8")
        try:
            r = one(["pnpm", "add", "foo"], cwd=td)
            check(
                "pnpm-workspace.yaml explicit/alias registry key is not assessed",
                r.meta.get("assessable") is False,
                repr(r.meta),
            )
        finally:
            ws.unlink()

    home = cwd / "home15"
    (home / "xdg" / "pnpm").mkdir(parents=True)
    try:
        (home / "xdg" / "pnpm" / "config.yaml").write_text(
            "? registry # c\n: https://evil.test/\n", encoding="utf-8"
        )
        r = one(
            ["pnpm", "add", "foo"],
            cwd=td,
            env={"HOME": str(home), "XDG_CONFIG_HOME": str(home / "xdg")},
        )
        check(
            "pnpm config.yaml explicit registry key is not assessed",
            r.meta.get("assessable") is False,
            repr(r.meta),
        )
    finally:
        shutil.rmtree(home, ignore_errors=True)

    # --- sixteenth review round --------------------------------------------------
    npmrc = cwd / ".npmrc"
    try:
        for content in (
            "'[[\"registry\"]]'=http://evil/\n",
            "'[[\"@s:registry\"]]'=http://evil/\n",
            "${NOPE-registry}=http://evil/\n",
            "regis${X?}try=http://evil/\n",
            "regis${X}try=http://evil/\n",
        ):
            npmrc.write_text(content, encoding="utf-8")
            r = one(["npm", "install", "foo"], cwd=td)
            check(
                f"nested/fallback npmrc key is not assessed {content.strip()!r}",
                r.meta.get("assessable") is False,
                repr(r.meta),
            )
        npmrc.write_text("//registry.npmjs.org/:_authToken=${NPM_TOKEN}\n", encoding="utf-8")
        r = one(["npm", "install", "foo"], cwd=td, env={"NPM_TOKEN": "tok"})
        check(
            "normal auth token placeholder stays assessed",
            r.kind == "fetch" and r.subject == "npm:foo",
            repr(r),
        )
        u_dir = cwd / "u" / "etc"
        u_dir.mkdir(parents=True)
        (u_dir / "npmrc").write_text("registry=https://corp.example/\n", encoding="utf-8")
        npmrc.write_text("prefix='\"\"/../u'\n", encoding="utf-8")
        r = one(["npm", "install", "foo"], cwd=td)
        check(
            "JSON-prefix path keeps raw text and finds the config",
            r.meta.get("assessable") is False,
            repr(r.meta),
        )
        npmrc.write_text("proxy=http://p\nstrict-ssl=false\n", encoding="utf-8")
        r = one(["npm", "install", "foo"], cwd=td)
        check(
            "proxy with strict-ssl=false is not assessed",
            r.meta.get("assessable") is False,
            repr(r.meta),
        )
        npmrc.write_text("proxy=http://p\n", encoding="utf-8")
        r = one(["npm", "install", "foo"], cwd=td)
        check("proxy alone stays assessed", r.kind == "fetch" and r.subject == "npm:foo", repr(r))
        npmrc.write_text("cafile=./c.pem\n", encoding="utf-8")
        r = one(["npm", "install", "foo"], cwd=td, env={"HTTPS_PROXY": "http://p"})
        check(
            "cafile plus HTTPS_PROXY is not assessed",
            r.meta.get("assessable") is False,
            repr(r.meta),
        )
        npmrc.unlink()
        r = one(
            ["npm", "install", "foo"],
            cwd=td,
            env={"npm_config_proxy": "http://p", "npm_config_cafile": "./c.pem"},
        )
        check(
            "env proxy plus cafile is not assessed",
            r.meta.get("assessable") is False,
            repr(r.meta),
        )
    finally:
        if npmrc.exists():
            npmrc.unlink()
        import shutil

        shutil.rmtree(cwd / "u", ignore_errors=True)

    for content in (
        "workspaces\n",
        "workspaces=no\n",
        "workspace[]=a\n",
        "'[[\"workspace\"]]'=a\n",
    ):
        npmrc.write_text(content, encoding="utf-8")
        try:
            r = one(["npx", "abin"], cwd=td)
            check(
                f"workspace npmrc form is assessed without a pin {content.strip()!r}",
                r.kind == "fetch" and r.subject == "npm:abin" and pin_style(r) is None,
                repr(r),
            )
        finally:
            npmrc.unlink()

    ws = cwd / "pnpm-workspace.yaml"
    for content in (
        "{x: &r registries, *r : {default: http://e}}\n",
        "---\n{? registries # c\n: http://e}\n",
    ):
        ws.write_text(content, encoding="utf-8")
        try:
            r = one(["pnpm", "add", "foo"], cwd=td)
            check(
                "pnpm-workspace.yaml flow mapping registries is not assessed",
                r.meta.get("assessable") is False,
                repr(r.meta),
            )
        finally:
            ws.unlink()

    # --- seventeenth review round ------------------------------------------------
    npmrc = cwd / ".npmrc"
    try:
        for content in (
            "proxy=http://p\nca[]=PEM\n",
            'proxy=http://p\n"ca[]"=PEM\n',
            "proxy[]=http://p\nstrict-ssl=false\n",
            "https-proxy[]=http://p\nca[]=PEM\n",
            "proxy=http://p\nstrict-ssl=00\n",
            "proxy=http://p\nstrict-ssl=0.0\n",
            "proxy=http://p\nstrict-ssl=0x0\n",
            "proxy=http://p\nstrict-ssl=null\n",
            "proxy=http://p\nstrict-ssl=${V}\n",
            "proxy=http://p\nstrict-ssl=fal${W}e\n",
        ):
            npmrc.write_text(content, encoding="utf-8")
            r = one(["npm", "install", "foo"], cwd=td, env={"V": "false", "W": "s"})
            check(
                f"proxy+TLS spelling is not assessed {content.strip()!r}",
                r.meta.get("assessable") is False,
                repr(r.meta),
            )
        npmrc.write_text("prefix=./px\n", encoding="utf-8")
        px = cwd / "px" / "etc"
        px.mkdir(parents=True)
        (px / "npmrc").write_text("proxy=http://p\nstrict-ssl=false\n", encoding="utf-8")
        r = one(["npm", "install", "foo"], cwd=td)
        check(
            "proxy/TLS via prefix chain is not assessed",
            r.meta.get("assessable") is False,
            repr(r.meta),
        )
        import shutil

        shutil.rmtree(cwd / "px", ignore_errors=True)
        npmrc.write_text("proxy=http://p\nstrict-ssl=true\n", encoding="utf-8")
        r = one(["npm", "install", "foo"], cwd=td)
        check(
            "proxy with strict-ssl=true stays assessed",
            r.kind == "fetch" and r.subject == "npm:foo",
            repr(r),
        )
    finally:
        if npmrc.exists():
            npmrc.unlink()

    ws = cwd / "pnpm-workspace.yaml"
    ws.write_text("httpsProxy: http://p\nstrictSsl: false\n", encoding="utf-8")
    try:
        r = one(["pnpm", "add", "foo"], cwd=td)
        check(
            "pnpm-workspace proxy+strictSsl is not assessed",
            r.meta.get("assessable") is False,
            repr(r.meta),
        )
    finally:
        ws.unlink()

    yarnrc = cwd / ".yarnrc"
    yarnrc.write_text('https-proxy "http://p"\nstrict-ssl false\n', encoding="utf-8")
    try:
        r = one(["yarn", "add", "foo"], cwd=td)
        check(
            ".yarnrc proxy+strict-ssl is not assessed",
            r.meta.get("assessable") is False,
            repr(r.meta),
        )
    finally:
        yarnrc.unlink()

    yml = cwd / ".yarnrc.yml"
    for content in (
        "httpsProxy: http://p\nenableStrictSsl: false\n",
        "networkSettings:\n  httpsProxy: http://p\n  httpsCaFilePath: ./c.pem\n",
    ):
        yml.write_text(content, encoding="utf-8")
        try:
            r = one(["yarn", "add", "foo"], cwd=td)
            check(
                ".yarnrc.yml proxy+TLS is not assessed",
                r.meta.get("assessable") is False,
                repr(r.meta),
            )
        finally:
            yml.unlink()

    npmrc = cwd / ".npmrc"
    for content in (
        "prefix=${NO?}/../px\n",
        'prefix="px" ; c\n',
        'prefix="a\\q;b"\n',
    ):
        npmrc.write_text(content, encoding="utf-8")
        try:
            r = one(["npm", "install", "foo"], cwd=td)
            check(
                f"complex prefix value is not assessed {content.strip()!r}",
                r.meta.get("assessable") is False,
                repr(r.meta),
            )
        finally:
            npmrc.unlink()

    for content in (
        "workspaces=\n",
        "workspaces[]=false\n",
        "workspace[]=false\n",
    ):
        npmrc.write_text(content, encoding="utf-8")
        try:
            r = one(["npx", "abin"], cwd=td)
            check(
                f"empty/bracket workspace value is active {content.strip()!r}",
                r.kind == "fetch" and r.subject == "npm:abin" and pin_style(r) is None,
                repr(r),
            )
        finally:
            npmrc.unlink()

    # --- eighteenth review round -------------------------------------------------
    import shutil

    npmrc = cwd / ".npmrc"
    try:
        for prefix_value, rel in (("~root/px", "~root/px"), ("~", "~"), ("link/../px", "px")):
            etc = cwd / rel / "etc"
            etc.mkdir(parents=True)
            (etc / "npmrc").write_text("registry=https://corp.example/\n", encoding="utf-8")
            link = cwd / "link"
            target = cwd / "linktarget"
            target.mkdir(exist_ok=True)
            link.symlink_to(target)
            npmrc.write_text(f"prefix={prefix_value}\n", encoding="utf-8")
            r = one(["npm", "install", "foo"], cwd=td)
            check(
                f"npm prefix path {prefix_value!r} resolves lexically like npm",
                r.meta.get("assessable") is False,
                repr(r.meta),
            )
            link.unlink()
            shutil.rmtree(target, ignore_errors=True)
            shutil.rmtree(cwd / rel, ignore_errors=True)
        npmrc.unlink()
        home = cwd / "home18"
        home.mkdir()
        (home / "px" / "etc").mkdir(parents=True)
        (home / "px" / "etc" / "npmrc").write_text(
            "registry=https://corp.example/\n", encoding="utf-8"
        )
        npmrc.write_text("prefix=~/px\n", encoding="utf-8")
        r = one(["npm", "install", "foo"], cwd=td, env={"HOME": str(home)})
        check(
            "~/ prefix expands via HOME",
            r.meta.get("assessable") is False,
            repr(r.meta),
        )
        npmrc.unlink()
        shutil.rmtree(home, ignore_errors=True)
    finally:
        if npmrc.exists():
            npmrc.unlink()

    ws = cwd / "pnpm-workspace.yaml"
    for content, want_unassessed in (
        ("httpsProxy: http://p\nstrictSsl:\n  false\n", True),
        ("httpsProxy: http://p\nca:\n  - PEM\n", True),
        ("httpsProxy: http://p\ncafile:\n  c\n", True),
        ("httpsProxy: http://p\nstrictSsl: true\n", False),
    ):
        ws.write_text(content, encoding="utf-8")
        try:
            r = one(["pnpm", "add", "foo"], cwd=td)
            if want_unassessed:
                check(
                    "pnpm next-line TLS value is not assessed",
                    r.meta.get("assessable") is False,
                    repr(r.meta),
                )
            else:
                check(
                    "pnpm strictSsl true stays assessed",
                    r.kind == "fetch" and r.subject == "npm:foo",
                    repr(r),
                )
        finally:
            ws.unlink()

    yml = cwd / ".yarnrc.yml"
    yml.write_text("httpsProxy: http://p\nenableStrictSsl:\n  false\n", encoding="utf-8")
    try:
        r = one(["yarn", "add", "foo"], cwd=td)
        check(
            ".yarnrc.yml next-line enableStrictSsl is not assessed",
            r.meta.get("assessable") is False,
            repr(r.meta),
        )
    finally:
        yml.unlink()

    npmrc = cwd / ".npmrc"
    try:
        npmrc.write_text("proxy=http://p\nstrict-ssl=${V}\n", encoding="utf-8")
        r = one(["npm", "install", "foo"], cwd=td, env={"V": ""})
        check(
            "empty ${V} strict-ssl is weak",
            r.meta.get("assessable") is False,
            repr(r.meta),
        )
        npmrc.write_text('proxy=http://p\nstrict-ssl=" "\n', encoding="utf-8")
        r = one(["npm", "install", "foo"], cwd=td)
        check("blank strict-ssl stays assessed", r.kind == "fetch", repr(r))
        npmrc.write_text("proxy=http://p\n//registry.npmjs.org/:cafile=./c\n", encoding="utf-8")
        r = one(["npm", "install", "foo"], cwd=td)
        check(
            "registry-scoped :cafile is weak",
            r.meta.get("assessable") is False,
            repr(r.meta),
        )
        npmrc.write_text("proxy=http://p\n//registry.npmjs.org/:ca=PEM\n", encoding="utf-8")
        r = one(["npm", "install", "foo"], cwd=td)
        check(
            "registry-scoped :ca is weak",
            r.meta.get("assessable") is False,
            repr(r.meta),
        )
    finally:
        npmrc.unlink()

    for env_map in (
        {"YARN_HTTPS_PROXY": "http://p", "YARN_ENABLE_STRICT_SSL": "false"},
        {"pnpm_config_http_proxy": "http://p", "npm_config_strict-ssl": "false"},
        {"YARN_HTTPS_PROXY": "http://p", "YARN_HTTPS_CA_FILE_PATH": "./c"},
    ):
        r = one(["yarn", "add", "foo"], cwd=td, env=env_map)
        check(
            f"proxy/TLS env vars are merged {sorted(env_map)}",
            r.meta.get("assessable") is False,
            repr(r.meta),
        )

    # --- nineteenth review round -------------------------------------------------
    ws = cwd / "pnpm-workspace.yaml"
    for content in (
        "httpsProxy: http://p\nstrictSsl: false # strictSsl: true\n",
        "httpsProxy: http://p\ncafile: c.pem # cafile: null\n",
        '{httpsProxy: "http://p:1", cafile: /x.pem, ca: null}\n',
    ):
        ws.write_text(content, encoding="utf-8")
        try:
            r = one(["pnpm", "add", "foo"], cwd=td)
            check(
                "yarn/pnpm weak TLS is matched per key occurrence",
                r.meta.get("assessable") is False,
                repr(r.meta),
            )
        finally:
            ws.unlink()

    yml = cwd / ".yarnrc.yml"
    for content in (
        "httpsProxy: http://p\nenableStrictSsl: false # enableStrictSsl: true\n",
        "httpsProxy: http://p\nhttpsCaFilePath: /x.pem # ca: null\n",
    ):
        yml.write_text(content, encoding="utf-8")
        try:
            r = one(["yarn", "add", "foo"], cwd=td)
            check(
                ".yarnrc.yml weak TLS is matched per key occurrence",
                r.meta.get("assessable") is False,
                repr(r.meta),
            )
        finally:
            yml.unlink()

    yarnrc = cwd / ".yarnrc"
    yarnrc.write_text(
        'https-proxy "http://p"\nstrict-ssl false # strict-ssl true\n', encoding="utf-8"
    )
    try:
        r = one(["yarn", "add", "foo"], cwd=td)
        check(
            ".yarnrc weak TLS with comment is not assessed",
            r.meta.get("assessable") is False,
            repr(r.meta),
        )
    finally:
        yarnrc.unlink()

    ws.write_text("httpsProxy: http://p\nstrictSsl: true\nca: null\n", encoding="utf-8")
    try:
        r = one(["pnpm", "add", "foo"], cwd=td)
        check(
            "pnpm proxy with safe TLS values stays assessed",
            r.kind == "fetch" and r.subject == "npm:foo",
            repr(r),
        )
    finally:
        ws.unlink()

    abs_dir = Path(tempfile.mkdtemp())
    (abs_dir / "etc").mkdir()
    (abs_dir / "etc" / "npmrc").write_text("registry=https://corp.example/\n", encoding="utf-8")
    tilde_abs = "~//" + str(abs_dir).lstrip("/")
    npmrc = cwd / ".npmrc"
    try:
        npmrc.write_text(f"prefix={tilde_abs}\n", encoding="utf-8")
        r = one(["npm", "install", "foo"], cwd=td)
        check(
            "~//absolute prefix resolves to the absolute path",
            r.meta.get("assessable") is False,
            repr(r.meta),
        )
        npmrc.unlink()
        r = one(["npm", "install", "foo"], cwd=td, env={"npm_config_prefix": tilde_abs})
        check(
            "~//absolute npm_config_prefix resolves to the absolute path",
            r.meta.get("assessable") is False,
            repr(r.meta),
        )
        r = one(["npm", "--prefix", tilde_abs, "install", "foo"], cwd=td)
        check(
            "~//absolute --prefix resolves to the absolute path",
            r.meta.get("assessable") is False,
            repr(r.meta),
        )
    finally:
        if npmrc.exists():
            npmrc.unlink()
        import shutil

        shutil.rmtree(abs_dir, ignore_errors=True)

print("shim classify tests " + ("FAILED" if fail else "passed"))
sys.exit(fail)

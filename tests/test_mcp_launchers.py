#!/usr/bin/env python3
"""MCP/plugin launchers: every auto-install runner is flagged, manual ones are not."""

import json
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from repobeagle.rules.agent import check_mcp

LAUNCH = "MCP server auto-installs and runs a package at launch"
fail = 0


def check(name, ok):
    global fail
    print(("PASS " if ok else "FAIL ") + name)
    if not ok:
        fail = 1


def scan(payload):
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        p = root / "mcp.json"
        text = json.dumps(payload, indent=2)
        p.write_text(text)
        findings = []
        check_mcp(root, p, text, findings)
        return [f for f in findings if f["title"] == LAUNCH]


cases = [
    ("npx -y", {"mcpServers": {"a": {"command": "npx", "args": ["-y", "pkg"]}}}, True),
    ("npx --yes", {"mcpServers": {"a": {"command": "npx", "args": ["--yes", "pkg"]}}}, True),
    ("npx --yes inline", {"servers": {"a": {"command": "npx --yes pkg"}}}, True),
    ("bunx", {"servers": {"a": {"command": "bunx", "args": ["pkg"]}}}, True),
    ("pnpm dlx", {"mcpServers": {"a": {"command": "pnpm", "args": ["dlx", "pkg"]}}}, True),
    ("yarn dlx", {"mcpServers": {"a": {"command": "yarn", "args": ["dlx", "pkg"]}}}, True),
    ("uvx", {"servers": {"a": {"command": "uvx", "args": ["pkg"]}}}, True),
    ("pipx run", {"servers": {"a": {"command": "pipx", "args": ["run", "pkg"]}}}, True),
    (
        "docker run",
        {"mcpServers": {"a": {"command": "docker", "args": ["run", "-i", "--rm", "img"]}}},
        True,
    ),
    ("npx absolute path", {"servers": {"a": {"command": "/usr/local/bin/npx -y pkg"}}}, True),
    (
        "docker absolute path list",
        {"servers": {"a": {"command": ["/usr/bin/docker", "run", "-i", "img"]}}},
        True,
    ),
    (
        "npx windows path",
        {"servers": {"a": {"command": "C:\\\\tools\\\\npx.cmd", "args": ["--yes", "pkg"]}}},
        True,
    ),
    ("npx without -y", {"mcpServers": {"a": {"command": "npx", "args": ["pkg"]}}}, False),
    ("docker ps", {"mcpServers": {"a": {"command": "docker", "args": ["ps"]}}}, False),
    (
        "python module",
        {"mcpServers": {"a": {"command": "python", "args": ["-m", "server"]}}},
        False,
    ),
]

for name, payload, want in cases:
    got = scan(payload)
    check(f"{name}: {'flagged' if want else 'quiet'}", bool(got) == want)

# Non-JSON manifests (TOML) keep the line-based fallback.
with tempfile.TemporaryDirectory() as td:
    root = Path(td)
    p = root / ".codex" / "config.toml"
    p.parent.mkdir()
    text = '[mcp_servers.a]\ncommand = "npx --yes pkg"\n'
    p.write_text(text)
    findings = []
    check_mcp(root, p, text, findings)
    check("toml command: flagged", any(f["title"] == LAUNCH for f in findings))

print("mcp launcher tests passed" if not fail else "mcp launcher tests FAILED")
sys.exit(fail)

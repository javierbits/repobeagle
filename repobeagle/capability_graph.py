"""Language-independent capability graph (T17).

Standardized nodes (artifact, package, entry_point, interpreter, action, resource,
external_destination) and edges (invokes, imports, reads, writes, contacts, downloads,
spawns, requests_privilege, registers_startup, depends_on). Edges carry declared,
inferred or observed evidence, rule ids, source spans, confidence, scope and resolution
status. Traversal is capped, cycles are detected, and shortest explanation paths use
deterministic tie breaks. Unresolved targets stay explicit.
"""

from __future__ import annotations

import json
import os
import re
from collections import deque
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .capability_patterns import (
    DOWNLOAD_OP_RE,
    NET_OP_RE,
    READ_OP_RE,
    dynamic_matches,
    host_api_matches,
    spawn_matches,
    unknown_host_api_matches,
    write_matches,
)
from .core import _line_segments
from .sourceviews import source_views

MAX_NODES = 20000
MAX_EDGES = 50000
MAX_DEPTH = 12

NODE_TYPES = (
    "artifact",
    "package",
    "entry_point",
    "interpreter",
    "action",
    "resource",
    "external_destination",
)
EDGE_TYPES = (
    "invokes",
    "imports",
    "reads",
    "writes",
    "contacts",
    "downloads",
    "spawns",
    "requests_privilege",
    "registers_startup",
    "depends_on",
)
EVIDENCE_KINDS = ("declared", "inferred", "observed")
CONFIDENCE = ("high", "medium", "low")

URL_RE = re.compile(r"https?://([A-Za-z0-9._-]+\.[A-Za-z]{2,})")
SENSITIVE_RE = re.compile(
    r"(?i)(~/\.ssh|\.ssh/|\bid_rsa\b|\bid_ed25519\b|(?<![\w.-])\.env\b(?!\.(?:example|sample|template))|\.aws/credentials|\.npmrc|\.netrc|\.pypirc|\.git-credentials|\.docker/config\.json|\.kube/config|\.gnupg|Login\s+Data|cookies\.sqlite|wallet\.dat|\.config/gh/hosts|\.claude\.json|\.cursor/mcp\.json)"
)
PRIV_RE = re.compile(
    r"(?i)(\bsudo\b|\bsetuid\b|chmod\s+[+]?[2467]|runas\b|requests_privilege|CAP_SYS_ADMIN|privileged\s*:\s*true)"
)
STARTUP_RE = re.compile(
    r"(?i)(crontab|systemctl\s+enable|launchctl\s+load|\.bashrc|\.zshrc|\.profile|startup\s+folder|CurrentVersion\\\\Run|autostart|/etc/rc\.local)"
)
IMPORT_PATTERNS = {
    "python": [
        re.compile(r"(?m)^\s*import\s+([A-Za-z_][A-Za-z0-9_.]*)"),
        re.compile(r"(?m)^\s*from\s+([A-Za-z_][A-Za-z0-9_.]*)\s+import\b"),
        re.compile(r"(?m)^\s*from\s+(\.+[A-Za-z0-9_.]*)\s+import\b"),
    ],
    "javascript": [
        re.compile(
            r"""(?m)(?:import[^'"\n]*from\s*|require\s*\(\s*|import\s*\(\s*)['"]([^'"]+)['"]"""
        ),
    ],
    "typescript": [
        re.compile(
            r"""(?m)(?:import[^'"\n]*from\s*|require\s*\(\s*|import\s*\(\s*)['"]([^'"]+)['"]"""
        ),
    ],
    "rust": [
        re.compile(r"(?m)^\s*use\s+([A-Za-z_][A-Za-z0-9_:]*)"),
        re.compile(r"(?m)^\s*extern\s+crate\s+([A-Za-z_][A-Za-z0-9_]*)"),
    ],
    "go": [
        re.compile(r"""(?m)^\s*(?:import\s+)?(?:[A-Za-z_.]+\s+)?"([^"]+)"\s*$"""),
        re.compile(r"""(?m)^\s*import\s+"([^"]+)" """),
    ],
    "c": [re.compile(r"""(?m)^\s*#include\s*[<"]([^>"]+)[>"]""")],
    "cpp": [re.compile(r"""(?m)^\s*#include\s*[<"]([^>"]+)[>"]""")],
    "zig": [re.compile(r"""@import\s*\(\s*"([^"]+)"\s*\)""")],
    "lua": [
        re.compile(r"""(?:require|dofile|loadfile)\s*\(?\s*['"]([^'"]+)['"]"""),
        re.compile(r"""\brequire\s*\(\s*(script(?:\.[A-Za-z_][A-Za-z0-9_]*)+)\s*\)"""),
    ],
}
LANG_BY_EXT = {
    ".py": "python",
    ".js": "javascript",
    ".mjs": "javascript",
    ".cjs": "javascript",
    ".jsx": "javascript",
    ".ts": "typescript",
    ".tsx": "typescript",
    ".rs": "rust",
    ".go": "go",
    ".c": "c",
    ".h": "c",
    ".cc": "cpp",
    ".cpp": "cpp",
    ".cxx": "cpp",
    ".hpp": "cpp",
    ".hh": "cpp",
    ".cu": "cpp",
    ".cuh": "cpp",
    ".blood": "blood",
    ".zig": "zig",
    ".lua": "lua",
    ".luau": "lua",
    ".sh": "shell",
    ".bash": "shell",
    ".zsh": "shell",
}
DOC_EXT = {".md", ".mdx", ".rst", ".txt", ".adoc"}
LIFECYCLE = (
    "preinstall",
    "install",
    "postinstall",
    "prepare",
    "prepublish",
    "prepublishOnly",
    "prepack",
)
CODE_LIKE = set(LANG_BY_EXT) | {".json", ".yaml", ".yml", ".toml"}


@dataclass
class GraphNode:
    id: str
    type: str
    label: str
    attrs: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {"id": self.id, "type": self.type, "label": self.label, "attrs": self.attrs}


@dataclass
class GraphEdge:
    src: str
    dst: str
    type: str
    evidence: str
    rule_id: str
    file: str = ""
    line: int = 0
    confidence: str = "medium"
    scope: str = "code"
    resolution: str = "resolved"

    def key(self) -> str:
        return f"{self.src}|{self.type}|{self.dst}|{self.file}:{self.line}|{self.evidence}"

    def to_dict(self) -> dict[str, Any]:
        return {
            "src": self.src,
            "dst": self.dst,
            "type": self.type,
            "evidence": self.evidence,
            "rule_id": self.rule_id,
            "span": {"file": self.file, "line": self.line},
            "confidence": self.confidence,
            "scope": self.scope,
            "resolution": self.resolution,
        }


class CapabilityGraph:
    def __init__(self, max_nodes: int = MAX_NODES, max_edges: int = MAX_EDGES):
        self.nodes: dict[str, GraphNode] = {}
        self.edges: list[GraphEdge] = []
        self._edge_keys: set[str] = set()
        self.unresolved: list[dict[str, Any]] = []
        self.entry_points: list[str] = []
        self.gaps: list[dict[str, Any]] = []
        self.max_nodes = max_nodes
        self.max_edges = max_edges

    def add_node(self, node_id: str, node_type: str, label: str, **attrs: Any) -> str:
        if node_type not in NODE_TYPES:
            raise ValueError(f"unknown node type {node_type!r}")
        if node_id in self.nodes:
            self.nodes[node_id].attrs.update({k: v for k, v in attrs.items() if v is not None})
            return node_id
        if len(self.nodes) >= self.max_nodes:
            if not any(g.get("code") == "graph_node_limit" for g in self.gaps):
                self.gaps.append({"code": "graph_node_limit", "limit": self.max_nodes})
            return node_id
        self.nodes[node_id] = GraphNode(id=node_id, type=node_type, label=label, attrs=attrs)
        return node_id

    def add_edge(
        self,
        src: str,
        dst: str,
        edge_type: str,
        *,
        evidence: str = "inferred",
        rule_id: str = "",
        file: str = "",
        line: int = 0,
        confidence: str = "medium",
        scope: str = "code",
        resolution: str = "resolved",
    ) -> None:
        if edge_type not in EDGE_TYPES:
            raise ValueError(f"unknown edge type {edge_type!r}")
        if evidence not in EVIDENCE_KINDS:
            evidence = "inferred"
        if confidence not in CONFIDENCE:
            confidence = "medium"
        if len(self.edges) >= self.max_edges:
            if not any(g.get("code") == "graph_edge_limit" for g in self.gaps):
                self.gaps.append({"code": "graph_edge_limit", "limit": self.max_edges})
            return
        e = GraphEdge(
            src=src,
            dst=dst,
            type=edge_type,
            evidence=evidence,
            rule_id=rule_id,
            file=file,
            line=int(line or 0),
            confidence=confidence,
            scope=scope,
            resolution=resolution,
        )
        k = e.key()
        if k in self._edge_keys:
            return
        self._edge_keys.add(k)
        self.edges.append(e)
        if resolution == "unresolved":
            self.unresolved.append(
                {
                    "src": src,
                    "edge": edge_type,
                    "target": dst,
                    "file": file,
                    "line": int(line or 0),
                    "reason": "unresolved dynamic target",
                }
            )

    def adjacency(self) -> dict[str, list[GraphEdge]]:
        adj: dict[str, list[GraphEdge]] = {}
        for e in self.edges:
            adj.setdefault(e.src, []).append(e)
        for src in adj:
            adj[src].sort(key=lambda e: (e.type, e.dst, e.file, e.line, e.evidence))
        return adj

    def shortest_path(
        self, start: str, goal_predicate, max_depth: int = MAX_DEPTH
    ) -> list[dict[str, Any]] | None:
        if start not in self.nodes:
            return None
        if goal_predicate(start, self.nodes[start]):
            return [{"node": self.nodes[start].to_dict(), "edge": None}]
        adj = self.adjacency()
        queue = deque([(start, [start], 0)])
        seen = {start}
        while queue:
            cur, path, depth = queue.popleft()
            if depth >= max_depth:
                continue
            for e in adj.get(cur, []):
                if e.dst in seen or e.dst not in self.nodes:
                    continue
                seen.add(e.dst)
                new_path = path + [e.dst]
                if goal_predicate(e.dst, self.nodes[e.dst]):
                    out = []
                    for i, nid in enumerate(new_path):
                        edge = None
                        if i > 0:
                            prev = new_path[i - 1]
                            edge = next(
                                (x.to_dict() for x in adj.get(prev, []) if x.dst == nid),
                                None,
                            )
                        out.append({"node": self.nodes[nid].to_dict(), "edge": edge})
                    return out
                queue.append((e.dst, new_path, depth + 1))
        return None

    def explain_capability(self, capability_type: str, max_paths: int = 10) -> list[dict[str, Any]]:
        """Shortest paths from entry points to capability edges of the requested type.

        The returned path always ends with an edge of ``capability_type``; a target that
        is reachable only through a different operation is not an explanation for this one.
        Reachability is checked before the ``max_paths`` cut so noisy sorted targets cannot
        hide reachable ones.
        """
        out: list[dict[str, Any]] = []
        seen: set[tuple[str, str]] = set()
        edges = sorted(
            (e for e in self.edges if e.type == capability_type),
            key=lambda e: (e.dst, e.src, e.file, e.line),
        )
        for edge in edges:
            if len(out) >= max_paths:
                break
            target_node = self.nodes.get(edge.dst)
            if target_node is None:
                continue
            for entry in sorted(self.entry_points):
                if entry not in self.nodes or (entry, edge.dst) in seen:
                    continue
                base = self.shortest_path(entry, lambda nid, node, s=edge.src: nid == s)
                if not base or base[-1]["node"]["id"] != edge.src:
                    continue
                path = list(base) + [{"node": target_node.to_dict(), "edge": edge.to_dict()}]
                seen.add((entry, edge.dst))
                out.append(
                    {
                        "capability": capability_type,
                        "entry_point": entry,
                        "target": edge.dst,
                        "path": path,
                    }
                )
                break
        return sorted(out, key=lambda p: (p["capability"], p["entry_point"], p["target"]))

    def detect_cycles(self) -> list[list[str]]:
        """Detect dependency/import cycles deterministically (bounded)."""
        graph: dict[str, list[str]] = {}
        for e in self.edges:
            if e.type in ("depends_on", "imports"):
                graph.setdefault(e.src, [])
                if e.dst not in graph[e.src]:
                    graph[e.src].append(e.dst)
        for k in graph:
            graph[k].sort()
        cycles: list[list[str]] = []
        state: dict[str, int] = {}
        stack: list[str] = []
        seen_cycles: set[tuple[str, ...]] = set()

        def dfs(node: str) -> None:
            if len(cycles) >= 100:
                return
            state[node] = 1
            stack.append(node)
            for nxt in graph.get(node, []):
                st = state.get(nxt, 0)
                if st == 0:
                    dfs(nxt)
                elif st == 1:
                    idx = stack.index(nxt)
                    cyc = stack[idx:] + [nxt]
                    canon = tuple(sorted(set(cyc)))
                    if canon not in seen_cycles:
                        seen_cycles.add(canon)
                        cycles.append(cyc)
            stack.pop()
            state[node] = 2

        for node in sorted(graph):
            if state.get(node, 0) == 0:
                dfs(node)
        return sorted(cycles)

    def to_dict(self) -> dict[str, Any]:
        cycles = self.detect_cycles()
        explanations = {
            et: self.explain_capability(et)
            for et in (
                "reads",
                "writes",
                "contacts",
                "downloads",
                "spawns",
                "requests_privilege",
                "registers_startup",
            )
        }
        explanations = {k: v for k, v in explanations.items() if v}
        return {
            "schema": "capability-graph",
            "schema_version": 1,
            "nodes": [self.nodes[k].to_dict() for k in sorted(self.nodes)],
            "edges": [e.to_dict() for e in sorted(self.edges, key=lambda e: e.key())],
            "entry_points": sorted(set(self.entry_points)),
            "unresolved": sorted(self.unresolved, key=lambda u: (u["src"], u["edge"], u["target"])),
            "cycles": cycles,
            "explanations": explanations,
            "gaps": self.gaps,
            "totals": {"nodes": len(self.nodes), "edges": len(self.edges), "cycles": len(cycles)},
        }


def _scope_of(relpath: str) -> str:
    low = relpath.lower()
    if low.endswith(tuple(DOC_EXT)) or low.startswith(("docs/", "doc/")):
        return "doc"
    if re.search(r"(^|/)(tests?|spec|__tests__|fixtures?)/", low) or re.search(
        r"(^|/)test_[^/]+$", low
    ):
        return "test"
    return "code"


def _lang_of(relpath: str) -> str | None:
    suffix = Path(relpath).suffix.lower()
    return LANG_BY_EXT.get(suffix)


def _line_of(text: str, needle: str) -> int:
    idx = text.find(needle)
    return text.count("\n", 0, idx) + 1 if idx >= 0 else 1


def _capability_events(text: str, lang: str | None, *, scope: str = "code") -> list[dict[str, Any]]:
    """Extract capability events from code without counting comments as behavior.

    A URL literal is a reference, not a contact; a sensitive path literal is a reference,
    not a read. Operation edges require a recognized call/command in code (strings and
    comments masked) next to the literal. Unresolved host calls stay explicit. Long lines
    are split into overlapping windows so trailing code is still inspected.
    """
    events: list[dict[str, Any]] = []
    raw_lines = text.splitlines()
    views = source_views(text, lang)
    if lang and views.complete:
        nc_lines = views.no_comments.splitlines()
        code_lines = views.code_only.splitlines()
    else:
        nc_lines = code_lines = raw_lines
    for idx, raw_line in enumerate(raw_lines):
        nc = nc_lines[idx] if idx < len(nc_lines) else raw_line
        code = code_lines[idx] if idx < len(code_lines) else raw_line
        if not nc.strip() and raw_line.strip():
            continue  # comment-only line
        line = idx + 1
        net_window = " ".join(code_lines[max(0, idx - 2) : idx + 3])
        same_shape = len(nc) == len(raw_line) and len(code) == len(raw_line)
        for off, raw_seg in _line_segments(raw_line, 4000, 500):
            nc_seg = nc[off : off + len(raw_seg)] if same_shape else raw_line
            code_seg = code[off : off + len(raw_seg)] if same_shape else raw_line
            urls = URL_RE.findall(nc_seg)
            if urls and NET_OP_RE.search(net_window):
                for host in sorted(set(urls)):
                    events.append(
                        {
                            "kind": "contacts",
                            "node_type": "external_destination",
                            "value": host.lower(),
                            "line": line,
                            "rule_id": "cap-network-host",
                            "confidence": "medium",
                        }
                    )
            if sensitive := SENSITIVE_RE.search(nc_seg):
                if READ_OP_RE.search(code_seg):
                    events.append(
                        {
                            "kind": "reads",
                            "node_type": "resource",
                            "value": sensitive.group(0),
                            "line": line,
                            "rule_id": "cap-sensitive-read",
                            "confidence": "high",
                        }
                    )
            if DOWNLOAD_OP_RE.search(code_seg):
                events.append(
                    {
                        "kind": "downloads",
                        "node_type": "action",
                        "value": "download",
                        "line": line,
                        "rule_id": "cap-download",
                        "confidence": "medium",
                    }
                )
            for value in sorted(set(spawn_matches(code_seg, lang))):
                events.append(
                    {
                        "kind": "spawns",
                        "node_type": "action",
                        "value": value,
                        "line": line,
                        "rule_id": "cap-spawn",
                        "confidence": "medium",
                    }
                )
            for host_api in host_api_matches(code_seg, lang):
                events.append(
                    {
                        "kind": host_api["kind"],
                        "node_type": host_api["node_type"],
                        "value": host_api["api"],
                        "line": line,
                        "rule_id": "cap-host-api",
                        "confidence": "medium",
                        "resource": host_api["resource"],
                    }
                )
            for _value in sorted(set(write_matches(code_seg, lang))):
                events.append(
                    {
                        "kind": "writes",
                        "node_type": "resource",
                        "value": "filesystem",
                        "line": line,
                        "rule_id": "cap-write",
                        "confidence": "low",
                    }
                )
            if PRIV_RE.search(code_seg):
                events.append(
                    {
                        "kind": "requests_privilege",
                        "node_type": "action",
                        "value": "privilege",
                        "line": line,
                        "rule_id": "cap-privilege",
                        "confidence": "medium",
                    }
                )
            if STARTUP_RE.search(code_seg):
                events.append(
                    {
                        "kind": "registers_startup",
                        "node_type": "action",
                        "value": "startup",
                        "line": line,
                        "rule_id": "cap-startup",
                        "confidence": "medium",
                    }
                )
            for value in sorted(set(dynamic_matches(code_seg, lang))):
                events.append(
                    {
                        "kind": "unresolved_call",
                        "node_type": "action",
                        "value": value,
                        "line": line,
                        "rule_id": "cap-unresolved-call",
                        "confidence": "low",
                    }
                )
            if (
                lang
                and lang in IMPORT_PATTERNS
                and re.search(r"\b(?:require|import|dofile|loadfile|from|use|include)\b", code_seg)
            ):
                for rx in IMPORT_PATTERNS[lang]:
                    for m in rx.finditer(nc_seg):
                        events.append(
                            {
                                "kind": "imports",
                                "node_type": "package",
                                "value": m.group(1),
                                "line": line,
                                "rule_id": "cap-import",
                                "confidence": "high",
                            }
                        )
    unique: list[dict[str, Any]] = []
    seen: set[tuple[Any, ...]] = set()
    for ev in events:
        key = (ev["kind"], str(ev["value"]), int(ev.get("line", 0)), ev.get("rule_id"))
        if key not in seen:
            seen.add(key)
            unique.append(ev)
    return unique


def _lua_module_candidates(base: Path) -> list[Path]:
    return [
        base,
        base.with_suffix(".lua"),
        base.with_suffix(".luau"),
        base / "init.lua",
        base / "init.luau",
    ]


def _resolve_local_import(root: Path, relpath: str, spec: str, lang: str | None) -> str | None:
    root = Path(root).resolve()
    base_file = root / relpath
    candidates: list[Path] = []
    if lang == "lua":
        if spec.startswith("script"):
            parts = spec.split(".")[1:]
            cur = base_file
            for part in parts:
                if part == "Parent":
                    cur = cur.parent
                else:
                    cur = cur / part
            candidates = _lua_module_candidates(cur)
        elif spec.startswith("."):
            base = base_file.parent / spec
            candidates = _lua_module_candidates(base)
        else:
            rel = spec.replace(".", "/")
            if rel.endswith((".lua", ".luau")):
                candidates = [base_file.parent / rel, root / rel]
            else:
                candidates = _lua_module_candidates(
                    base_file.parent / rel
                ) + _lua_module_candidates(root / rel)
    elif lang == "python":
        if spec.startswith("."):
            dots = len(spec) - len(spec.lstrip("."))
            rest = spec[dots:]
            base = base_file.parent
            for _ in range(max(0, dots - 1)):
                base = base.parent
            mod = base / rest.replace(".", "/") if rest else base
            candidates = [mod.with_suffix(".py"), mod / "__init__.py"]
        else:
            mod = root / spec.replace(".", "/")
            candidates = [mod.with_suffix(".py"), mod / "__init__.py"]
    elif lang in ("javascript", "typescript"):
        # Bare package specifiers stay external; only relative paths are local files.
        if not spec.startswith("."):
            return None
        base = base_file.parent / spec
        candidates = [base]
        if lang == "typescript" and base.suffix.lower() in (".js", ".jsx"):
            candidates.extend([base.with_suffix(".ts"), base.with_suffix(".tsx")])
        candidates.extend(
            [
                base.with_suffix(".js"),
                base.with_suffix(".jsx"),
                base.with_suffix(".mjs"),
                base.with_suffix(".cjs"),
                base.with_suffix(".ts"),
                base.with_suffix(".tsx"),
                base / "index.js",
                base / "index.ts",
                base / "index.tsx",
            ]
        )
    elif lang in ("c", "cpp"):
        candidates = [base_file.parent / spec, root / spec]
    elif spec.startswith("."):
        base = base_file.parent / spec
        candidates = [
            base,
            base.with_suffix(".py"),
            base.with_suffix(".js"),
            base.with_suffix(".ts"),
            base.with_suffix(".rs"),
            base.with_suffix(".go"),
            base / "__init__.py",
            base / "index.js",
            base / "mod.rs",
        ]
    else:
        return None
    found: list[str] = []
    for cand in candidates:
        try:
            resolved = cand.resolve()
            if not resolved.is_file():
                continue
            rel = resolved.relative_to(root).as_posix()
        except (OSError, ValueError):
            continue
        if lang in ("c", "cpp"):
            # The including file's directory wins over the repository root, as in a compiler.
            return rel
        if rel not in found:
            found.append(rel)
    if len(found) == 1:
        return found[0]
    return None


def _add_events(
    graph: CapabilityGraph,
    src_id: str,
    events: Iterable[dict[str, Any]],
    *,
    relpath: str,
    scope: str,
    evidence: str,
    root: Path,
    lang: str | None,
    entry: bool = False,
) -> None:
    for ev in events:
        kind = ev["kind"]
        line = ev.get("line", 0)
        if kind == "imports":
            spec = ev["value"]
            local = _resolve_local_import(root, relpath, spec, lang)
            if local:
                target = f"artifact:{local}"
                graph.add_node(target, "artifact", local, path=local)
                graph.add_edge(
                    src_id,
                    target,
                    "imports",
                    evidence=evidence,
                    rule_id=ev["rule_id"],
                    file=relpath,
                    line=line,
                    confidence=ev.get("confidence", "high"),
                    scope=scope,
                )
            elif lang in ("lua", "python", "javascript", "typescript") and spec.startswith(
                (".", "script")
            ):
                target = f"artifact:unresolved:{spec}"
                graph.add_node(target, "artifact", spec, unresolved=True)
                graph.add_edge(
                    src_id,
                    target,
                    "imports",
                    evidence=evidence,
                    rule_id=ev["rule_id"],
                    file=relpath,
                    line=line,
                    confidence="medium",
                    scope=scope,
                    resolution="unresolved",
                )
            else:
                target = f"package:external:{spec}"
                graph.add_node(target, "package", spec, external=True)
                graph.add_edge(
                    src_id,
                    target,
                    "imports",
                    evidence=evidence,
                    rule_id=ev["rule_id"],
                    file=relpath,
                    line=line,
                    confidence=ev.get("confidence", "medium"),
                    scope=scope,
                    resolution="external",
                )
            continue
        if kind == "unresolved_call":
            target = f"action:unresolved:{ev['value']}"
            graph.add_node(target, "action", ev["value"], unresolved=True)
            graph.add_edge(
                src_id,
                target,
                "invokes",
                evidence=evidence,
                rule_id=ev["rule_id"],
                file=relpath,
                line=line,
                confidence="low",
                scope=scope,
                resolution="unresolved",
            )
            continue
        node_type = ev["node_type"]
        value = str(ev["value"])
        if node_type == "external_destination":
            target = f"external:{value}"
        elif node_type == "resource":
            target = f"resource:{value}"
        else:
            target = f"action:{kind}:{value}"
        graph.add_node(target, node_type, value, value=value)
        graph.add_edge(
            src_id,
            target,
            kind,
            evidence=evidence,
            rule_id=ev["rule_id"],
            file=relpath,
            line=line,
            confidence=ev.get("confidence", "medium"),
            scope=scope,
        )


def _command_events(command: str, line: int = 1) -> list[dict[str, Any]]:
    """Capabilities from a shell/runner command string."""
    events = _capability_events(command, "shell")
    for e in events:
        e["line"] = line + int(e.get("line", 1)) - 1
    return events


def _referenced_file(command: str, root: Path, relbase: str) -> str | None:
    base = (root / relbase).parent
    tokens = re.split(r"[\s\"'();|&<>]+", command)
    for tok in tokens:
        if not tok or tok.startswith("-") or "://" in tok:
            continue
        tok = tok.lstrip("./")
        if not tok:
            continue
        for cand in (base / tok, root / tok):
            try:
                if cand.is_file():
                    return str(cand.relative_to(root))
            except ValueError:
                continue
    return None


def build_capability_graph(
    root: str | Path,
    *,
    trace: Mapping[str, Any] | None = None,
    max_nodes: int = MAX_NODES,
    max_edges: int = MAX_EDGES,
) -> CapabilityGraph:
    root = Path(root)
    graph = CapabilityGraph(max_nodes=max_nodes, max_edges=max_edges)
    try:
        from .rules.agent import workspace_packages

        packages, _ = workspace_packages(root)
    except Exception:
        packages = []
    if not packages:
        packages = [{"name": root.name or "root", "path": "", "kind": "package"}]
    for pkg in packages:
        pid = f"package:{pkg['path'] or '.'}"
        graph.add_node(
            pid, "package", pkg["name"], path=pkg["path"], kind=pkg.get("kind", "package")
        )
    graph.add_node("package:.", "package", root.name or "root", path="")

    files = []
    for p in sorted(root.rglob("*")):
        if not p.is_file() or p.is_symlink():
            continue
        if any(
            part in (".git", "node_modules", "__pycache__", ".venv", "venv") for part in p.parts
        ):
            continue
        files.append(p)
    text_cache: dict[str, str] = {}
    for p in files:
        relpath = p.relative_to(root).as_posix()
        try:
            if p.stat().st_size > 1_500_000:
                continue
            raw = p.read_bytes()
        except OSError:
            continue
        if b"\x00" in raw[:4096]:
            continue
        text = raw.decode("utf-8", "replace")
        text_cache[relpath] = text
        scope = _scope_of(relpath)
        lang = _lang_of(relpath)
        aid = f"artifact:{relpath}"
        graph.add_node(aid, "artifact", relpath, path=relpath, scope=scope, lang=lang)
        if lang:
            interp = {
                "python": "python",
                "javascript": "node",
                "typescript": "node",
                "rust": "rustc",
                "go": "go",
                "shell": "sh",
                "lua": "lua",
                "zig": "zig",
                "c": "cc",
                "cpp": "c++",
                "blood": "blood",
            }[lang]
            iid = f"interpreter:{interp}"
            graph.add_node(iid, "interpreter", interp)
            graph.add_edge(
                aid,
                iid,
                "invokes",
                evidence="declared",
                rule_id="cap-interpreter",
                file=relpath,
                line=1,
                confidence="high",
                scope=scope,
            )
        events = _capability_events(text, lang, scope=scope)
        if lang == "lua" and len(graph.gaps) < 100:
            code_text = source_views(text, "lua").code_only
            if any(unknown_host_api_matches(part, "lua") for part in code_text.splitlines()):
                graph.gaps.append({"code": "unmodeled_lua_host", "file": relpath})
        _add_events(
            graph,
            aid,
            events,
            relpath=relpath,
            scope=scope,
            evidence="inferred",
            root=root,
            lang=lang,
        )
        # Entry points from executable scripts with shebangs (code only), plus conventional
        # Lua/Luau entry files. Ordinary modules stay artifacts.
        lua_entry = (
            lang == "lua"
            and scope == "code"
            and (
                relpath in ("init.lua", "init.luau")
                or relpath.endswith((".server.lua", ".server.luau"))
            )
        )
        if scope == "code" and (text.startswith("#!") or lua_entry) and lang:
            eid = f"entry:script:{relpath}"
            graph.add_node(eid, "entry_point", relpath, kind="script")
            if eid not in graph.entry_points:
                graph.entry_points.append(eid)
            graph.add_edge(
                eid,
                aid,
                "invokes",
                evidence="declared",
                rule_id="cap-script-entry",
                file=relpath,
                line=1,
                confidence="high",
                scope="code",
            )

    # Package manifests: lifecycle scripts, bins, entry points
    for pkg in packages:
        base = root / pkg["path"] if pkg["path"] else root
        pj = base / "package.json"
        if pj.is_file() and "package.json" in text_cache:
            relp = str(pj.relative_to(root)).replace(os.sep, "/")
            text = text_cache[relp]
            try:
                doc = json.loads(text)
            except ValueError:
                doc = None
            if isinstance(doc, dict):
                scripts = doc["scripts"] if isinstance(doc.get("scripts"), dict) else {}
                for name in LIFECYCLE:
                    if name not in scripts:
                        continue
                    cmd = str(scripts[name])
                    line = _line_of(text, f'"{name}"')
                    eid = f"entry:lifecycle:{relp}:{name}"
                    graph.add_node(
                        eid, "entry_point", f"{name} script", kind="lifecycle", command=cmd
                    )
                    if eid not in graph.entry_points:
                        graph.entry_points.append(eid)
                    target = _referenced_file(cmd, root, relp)
                    if target:
                        graph.add_edge(
                            eid,
                            f"artifact:{target}",
                            "invokes",
                            evidence="declared",
                            rule_id="cap-lifecycle-script",
                            file=relp,
                            line=line,
                            confidence="high",
                            scope="code",
                        )
                    else:
                        act = f"action:command:{cmd[:80]}"
                        graph.add_node(act, "action", cmd[:160], command=cmd)
                        graph.add_edge(
                            eid,
                            act,
                            "spawns",
                            evidence="declared",
                            rule_id="cap-lifecycle-command",
                            file=relp,
                            line=line,
                            confidence="medium",
                            scope="code",
                        )
                    _add_events(
                        graph,
                        eid,
                        _command_events(cmd, line),
                        relpath=relp,
                        scope="code",
                        evidence="declared",
                        root=root,
                        lang=None,
                    )
                for bname, bpath in (
                    (doc.get("bin") or {}).items() if isinstance(doc.get("bin"), dict) else []
                ):
                    target = str(bpath)
                    eid = f"entry:bin:{relp}:{bname}"
                    graph.add_node(eid, "entry_point", f"bin {bname}", kind="bin", command=target)
                    if eid not in graph.entry_points:
                        graph.entry_points.append(eid)
                    if (base / target).is_file():
                        graph.add_edge(
                            eid,
                            f"artifact:{(base / target).relative_to(root)!s}",
                            "invokes",
                            evidence="declared",
                            rule_id="cap-bin",
                            file=relp,
                            line=1,
                            confidence="high",
                            scope="code",
                        )
                deps = {}
                for sec in ("dependencies", "devDependencies", "optionalDependencies"):
                    if isinstance(doc.get(sec), dict):
                        deps.update(doc[sec])
                pid = f"package:{pkg['path'] or '.'}"
                for dep in sorted(deps):
                    local_pkg = next(
                        (q for q in packages if q["name"] == dep and (q["path"] != pkg["path"])),
                        None,
                    )
                    if local_pkg:
                        graph.add_edge(
                            pid,
                            f"package:{local_pkg['path'] or '.'}",
                            "depends_on",
                            evidence="declared",
                            rule_id="cap-workspace-dep",
                            file=relp,
                            line=_line_of(text, f'"{dep}"'),
                            confidence="high",
                            scope="code",
                        )
                    else:
                        tid = f"package:external:{dep}"
                        graph.add_node(tid, "package", dep, external=True)
                        graph.add_edge(
                            pid,
                            tid,
                            "depends_on",
                            evidence="declared",
                            rule_id="cap-npm-dep",
                            file=relp,
                            line=_line_of(text, f'"{dep}"'),
                            confidence="high",
                            scope="code",
                            resolution="external",
                        )

    # Build systems and language manifests
    for relpath, text in sorted(text_cache.items()):
        low = relpath.lower()
        base_name = Path(relpath).name
        base_low = base_name.lower()
        if base_low in ("setup.py", "setup.cfg", "pyproject.toml"):
            eid = f"entry:build:{relpath}"
            graph.add_node(eid, "entry_point", f"build {base_name}", kind="build")
            if eid not in graph.entry_points:
                graph.entry_points.append(eid)
            graph.add_edge(
                eid,
                f"artifact:{relpath}",
                "invokes",
                evidence="declared",
                rule_id="cap-build-entry",
                file=relpath,
                line=1,
                confidence="high",
                scope="code",
            )
            for _m in re.finditer(r"(?m)^\s*([A-Za-z0-9_.-]+)\s*=\s*([A-Za-z0-9_.:]+)", text):
                if "console_scripts" in text or "scripts" in low or base_low == "pyproject.toml":
                    pass
            if base_low == "pyproject.toml" and "build-backend" in text:
                _add_events(
                    graph,
                    eid,
                    _capability_events(text, "python"),
                    relpath=relpath,
                    scope="code",
                    evidence="declared",
                    root=root,
                    lang="python",
                )
        if base_low == "cargo.toml":
            parent = Path(relpath).parent
            pid = f"package:{parent.as_posix() if str(parent) != '.' else '.'}"
            graph.add_node(
                pid,
                "package",
                parent.name or "crate",
                path="" if str(parent) == "." else str(parent),
            )
            if "build.rs" in text:
                build = (root / Path(relpath).parent / "build.rs").as_posix()
                if build in text_cache:
                    eid = f"entry:build:{build}"
                    graph.add_node(eid, "entry_point", "cargo build.rs", kind="build")
                    if eid not in graph.entry_points:
                        graph.entry_points.append(eid)
                    graph.add_edge(
                        eid,
                        f"artifact:{build}",
                        "invokes",
                        evidence="declared",
                        rule_id="cap-cargo-build",
                        file=relpath,
                        line=_line_of(text, "build.rs"),
                        confidence="high",
                        scope="code",
                    )
        if base_low in ("makefile", "justfile"):
            eid = f"entry:build:{relpath}"
            graph.add_node(eid, "entry_point", f"{base_low} build", kind="build")
            if eid not in graph.entry_points:
                graph.entry_points.append(eid)
            _add_events(
                graph,
                eid,
                _capability_events(text, "shell"),
                relpath=relpath,
                scope="code",
                evidence="declared",
                root=root,
                lang=None,
            )

    # IDE tasks, workspace settings, dev containers, notebooks
    for relpath, text in sorted(text_cache.items()):
        low = relpath.lower()
        if low.endswith(".ipynb"):
            try:
                nb = json.loads(text)
            except ValueError:
                continue
            for ci, cell in enumerate(nb.get("cells") or []):
                if not isinstance(cell, dict) or cell.get("cell_type") != "code":
                    continue
                src = "".join(cell.get("source") or [])
                eid = f"entry:notebook:{relpath}:{ci}"
                graph.add_node(eid, "entry_point", f"notebook cell {ci}", kind="notebook")
                if eid not in graph.entry_points:
                    graph.entry_points.append(eid)
                graph.add_edge(
                    eid,
                    f"artifact:{relpath}",
                    "invokes",
                    evidence="declared",
                    rule_id="cap-notebook-cell",
                    file=relpath,
                    line=1,
                    confidence="medium",
                    scope="code",
                )
                _add_events(
                    graph,
                    eid,
                    _capability_events(src, "python"),
                    relpath=relpath,
                    scope="code",
                    evidence="declared",
                    root=root,
                    lang="python",
                )
        if low == ".vscode/tasks.json" or low.endswith("/tasks.json"):
            try:
                doc = json.loads(text)
            except ValueError:
                continue
            for ti, task in enumerate(doc.get("tasks") or [] if isinstance(doc, dict) else []):
                if not isinstance(task, dict):
                    continue
                cmd = str(task.get("command"))
                args = task.get("args") or []
                cmdline = " ".join([str(cmd)] + [str(a) for a in args if isinstance(a, (str, int))])
                eid = f"entry:ide-task:{relpath}:{ti}"
                graph.add_node(
                    eid,
                    "entry_point",
                    task.get("label") or f"task {ti}",
                    kind="ide-task",
                    command=cmdline,
                )
                if eid not in graph.entry_points:
                    graph.entry_points.append(eid)
                _add_events(
                    graph,
                    eid,
                    _command_events(cmdline, _line_of(text, str(cmd) if cmd else "tasks")),
                    relpath=relpath,
                    scope="code",
                    evidence="declared",
                    root=root,
                    lang=None,
                )
        if low.endswith("devcontainer.json"):
            try:
                doc = json.loads(text)
            except ValueError:
                continue
            eid = f"entry:devcontainer:{relpath}"
            graph.add_node(eid, "entry_point", "devcontainer", kind="devcontainer")
            if eid not in graph.entry_points:
                graph.entry_points.append(eid)
            if isinstance(doc, dict):
                for key in ("postCreateCommand", "postStartCommand", "initializeCommand"):
                    val = doc.get(key)
                    if isinstance(val, str):
                        _add_events(
                            graph,
                            eid,
                            _command_events(val, _line_of(text, key)),
                            relpath=relpath,
                            scope="code",
                            evidence="declared",
                            root=root,
                            lang=None,
                        )
                if doc.get("privileged") or doc.get("capAdd"):
                    ev = {
                        "kind": "requests_privilege",
                        "node_type": "action",
                        "value": "privileged",
                        "line": _line_of(text, "privileged"),
                        "rule_id": "cap-devcontainer-privilege",
                        "confidence": "high",
                    }
                    _add_events(
                        graph,
                        eid,
                        [ev],
                        relpath=relpath,
                        scope="code",
                        evidence="declared",
                        root=root,
                        lang=None,
                    )
                mounts = doc.get("mounts")
                if mounts:
                    ev = {
                        "kind": "reads",
                        "node_type": "resource",
                        "value": "host-mount",
                        "line": _line_of(text, "mounts"),
                        "rule_id": "cap-devcontainer-mount",
                        "confidence": "medium",
                    }
                    _add_events(
                        graph,
                        eid,
                        [ev],
                        relpath=relpath,
                        scope="code",
                        evidence="declared",
                        root=root,
                        lang=None,
                    )
        if low in (".mcp.json", ".cursor/mcp.json", ".claude/settings.json", ".claude.json") or (
            "mcp" in low and low.endswith(".json")
        ):
            try:
                doc = json.loads(text)
            except ValueError:
                continue
            servers = doc.get("mcpServers") if isinstance(doc, dict) else None
            if not isinstance(servers, dict):
                servers = {}
            for name, spec in sorted(servers.items()):
                if not isinstance(spec, dict):
                    continue
                cmd = str(spec.get("command") or "")
                args = spec.get("args") or []
                cmdline = " ".join([cmd] + [str(a) for a in args if isinstance(a, (str, int))])
                eid = f"entry:mcp:{relpath}:{name}"
                graph.add_node(eid, "entry_point", f"MCP {name}", kind="mcp", command=cmdline)
                if eid not in graph.entry_points:
                    graph.entry_points.append(eid)
                _add_events(
                    graph,
                    eid,
                    _command_events(cmdline, _line_of(text, name)),
                    relpath=relpath,
                    scope="code",
                    evidence="declared",
                    root=root,
                    lang=None,
                )
                if isinstance(spec.get("url"), str):
                    ev = {
                        "kind": "contacts",
                        "node_type": "external_destination",
                        "value": spec["url"].split("://", 1)[-1].split("/", 1)[0].lower(),
                        "line": _line_of(text, "url"),
                        "rule_id": "cap-mcp-url",
                        "confidence": "high",
                    }
                    _add_events(
                        graph,
                        eid,
                        [ev],
                        relpath=relpath,
                        scope="code",
                        evidence="declared",
                        root=root,
                        lang=None,
                    )
        if low.startswith(".github/workflows/") and low.endswith((".yml", ".yaml")):
            lines = text.splitlines()
            eid = f"entry:workflow:{relpath}"
            graph.add_node(eid, "entry_point", f"workflow {Path(relpath).name}", kind="workflow")
            if eid not in graph.entry_points:
                graph.entry_points.append(eid)
            for i, workflow_line in enumerate(lines, 1):
                if "run:" in workflow_line:
                    cmd = workflow_line.split("run:", 1)[1].strip()
                    _add_events(
                        graph,
                        eid,
                        _command_events(cmd, i),
                        relpath=relpath,
                        scope="code",
                        evidence="declared",
                        root=root,
                        lang=None,
                    )
                    target = _referenced_file(cmd, root, relpath)
                    if target:
                        graph.add_edge(
                            eid,
                            f"artifact:{target}",
                            "invokes",
                            evidence="declared",
                            rule_id="cap-workflow-script",
                            file=relpath,
                            line=i,
                            confidence="high",
                            scope="code",
                        )
                if "uses:" in workflow_line:
                    action = workflow_line.split("uses:", 1)[1].strip().split()[0]
                    if action and not action.startswith("./"):
                        tid = f"package:external:action:{action}"
                        graph.add_node(tid, "package", action, external=True)
                        graph.add_edge(
                            eid,
                            tid,
                            "depends_on",
                            evidence="declared",
                            rule_id="cap-workflow-action",
                            file=relpath,
                            line=i,
                            confidence="high",
                            scope="code",
                            resolution="external",
                        )
                if "write-all" in workflow_line or "contents: write" in workflow_line:
                    ev = {
                        "kind": "requests_privilege",
                        "node_type": "action",
                        "value": "workflow-permissions",
                        "line": i,
                        "rule_id": "cap-workflow-permission",
                        "confidence": "high",
                    }
                    _add_events(
                        graph,
                        eid,
                        [ev],
                        relpath=relpath,
                        scope="code",
                        evidence="declared",
                        root=root,
                        lang=None,
                    )

    # Model loaders / templates
    for relpath, text in sorted(text_cache.items()):
        low = relpath.lower()
        if Path(relpath).name == "config.json":
            try:
                doc = json.loads(text)
            except ValueError:
                continue
            if isinstance(doc, dict) and (doc.get("auto_map") or doc.get("trust_remote_code")):
                eid = f"entry:model-loader:{relpath}"
                graph.add_node(eid, "entry_point", "model custom loader", kind="model-loader")
                if eid not in graph.entry_points:
                    graph.entry_points.append(eid)
                auto = doc.get("auto_map")
                if isinstance(auto, dict):
                    for val in auto.values():
                        vals = val if isinstance(val, list) else [val]
                        for v in vals:
                            if isinstance(v, str) and "--" in v:
                                mod = v.split("--", 1)[1].replace(".", "/") + ".py"
                                if mod in text_cache:
                                    graph.add_edge(
                                        eid,
                                        f"artifact:{mod}",
                                        "invokes",
                                        evidence="declared",
                                        rule_id="cap-auto-map",
                                        file=relpath,
                                        line=_line_of(text, str(v)),
                                        confidence="high",
                                        scope="code",
                                    )
                                else:
                                    graph.add_edge(
                                        eid,
                                        f"action:unresolved:model:{mod}",
                                        "invokes",
                                        evidence="declared",
                                        rule_id="cap-auto-map",
                                        file=relpath,
                                        line=_line_of(text, str(v)),
                                        confidence="low",
                                        scope="code",
                                        resolution="unresolved",
                                    )
        if low.endswith((".jinja", ".jinja2", ".tmpl")):
            eid = f"entry:template:{relpath}"
            graph.add_node(eid, "entry_point", "chat template", kind="template")
            if eid not in graph.entry_points:
                graph.entry_points.append(eid)
            _add_events(
                graph,
                eid,
                _capability_events(text, "shell"),
                relpath=relpath,
                scope="code",
                evidence="inferred",
                root=root,
                lang=None,
            )

    # Git submodules / LFS as unresolved or external dependencies
    if ".gitmodules" in text_cache:
        relp = ".gitmodules"
        text = text_cache[relp]
        for m in re.finditer(r"(?m)^\s*path\s*=\s*(.+)$", text):
            subpath = m.group(1).strip()
            tid = f"package:submodule:{subpath}"
            graph.add_node(tid, "package", subpath, submodule=True)
            graph.add_edge(
                "package:.",
                tid,
                "depends_on",
                evidence="declared",
                rule_id="cap-submodule",
                file=relp,
                line=_line_of(text, subpath),
                confidence="high",
                scope="code",
                resolution="external" if not (root / subpath).is_dir() else "resolved",
            )
    # Local cross-package dependency edges from workspace manifests
    for relpath, text in sorted(text_cache.items()):
        if Path(relpath).name == "package.json":
            try:
                doc = json.loads(text)
            except ValueError:
                continue
            if not isinstance(doc, dict):
                continue
            for dep in (
                (doc.get("dependencies") or {}) if isinstance(doc.get("dependencies"), dict) else {}
            ):
                local = next((q for q in packages if q["name"] == dep), None)
                if local:
                    srcp = Path(relpath).parent.as_posix()
                    srcp = "." if srcp == "." else srcp
                    graph.add_edge(
                        f"package:{srcp}",
                        f"package:{local['path'] or '.'}",
                        "depends_on",
                        evidence="declared",
                        rule_id="cap-workspace-dep",
                        file=relpath,
                        line=_line_of(text, dep),
                        confidence="high",
                        scope="code",
                    )

    # Observed trace edges (separate evidence kind)
    if trace:
        oid = "entry:observed:trace"
        graph.add_node(oid, "entry_point", "observed trace", kind="observed")
        if oid not in graph.entry_points:
            graph.entry_points.append(oid)
        mapping = {
            "network": ("contacts", "external_destination"),
            "processes": ("spawns", "action"),
            "filesystem": ("reads", "resource"),
            "environment": ("reads", "resource"),
            "storage": ("writes", "resource"),
        }
        for section, (etype, ntype) in mapping.items():
            for raw in trace.get(section) or []:
                value = str(raw.get("value") if isinstance(raw, dict) else raw)
                if section == "network":
                    value = value.lower()
                if ntype == "external_destination":
                    tid = f"external:{value}"
                elif ntype == "resource":
                    tid = f"resource:{value}"
                else:
                    tid = f"action:{etype}:{value}"
                graph.add_node(tid, ntype, value, value=value, observed=True)
                graph.add_edge(
                    oid,
                    tid,
                    etype,
                    evidence="observed",
                    rule_id="cap-observed-trace",
                    file="(trace)",
                    line=0,
                    confidence="high",
                    scope="code",
                )
    return graph

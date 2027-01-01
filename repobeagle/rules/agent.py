import hashlib
import json
import os
import re
import sqlite3
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

from .. import skill_iocs, sourceviews
from ..cachefacts import FactCache, digest_bytes, digest_json

# --- cross-module imports ---
from ..core import (
    AGENT_FILE_RE,
    ARCHIVE_EXT,
    BIDI,
    BINARY_EXT,
    C_FAMILY_EXT,
    CODE_EXT,
    DECODE_EXEC,
    DOC_EXT,
    INJECTION_PATTERNS,
    LUA_DECODE_EXEC,
    PIPE_SHELL,
    PROSE_EXT,
    READ_RE,
    SCAN_FILE_SECONDS,
    SENS_RE,
    SINK_RE,
    TEST_PATH,
    ZW,
    ConfigError,
    ScanDeadline,
    _gitmodules_entries,
    _is_comment,
    _json_file,
    _line_of,
    _line_segments,
    _match_snippet,
    _origin_host,
    _rule_of,
    _scan_alarm,
    _url_host,
    decode_tags,
    finding,
    is_tag,
    iter_files,
    load_repo_config,
    own_domains,
    parse_yaml_subset,
    read_text,
    rel,
    skill_symlinks,
    strip_invisible,
    zip_encrypted,
)
from ..gha import analyze_workflow
from ..modelmeta import (
    MODEL_CONFIG_FILES,
    SAFETENSORS_BITS,
    SAFETENSORS_MAX_HEADER,
    SAFETENSORS_MAX_NAME,
    SAFETENSORS_MAX_TENSORS,
    WEIGHT_EXT,
    auto_map_paths,
    lfs_pointer,
    onnx_prefix_info,
    read_header,
    read_safetensors,
)
from ..rules.privacy import (
    PRIVACY_DOC_NAMES,
    PRIVACY_DOC_RE,
    PRIVACY_LINK_RE,
    check_privacy,
    check_privacy_signals,
    check_telemetry,
    privacy_findings,
    telemetry_findings,
)
from ..sourceviews import lang_for_suffix, source_views_for_suffix


def check_unicode(root, p, text, findings):
    r = rel(root, p)
    agent = bool(AGENT_FILE_RE.search(r))
    lines = text.split("\n")
    for i, line in enumerate(lines, 1):
        zw = [c for c in line if c in ZW and not (c == "\ufeff" and i == 1 and line.startswith(c))]
        bd = [c for c in line if c in BIDI]
        tg = [c for c in line if is_tag(c)]
        if not (zw or bd or tg):
            continue
        hidden = decode_tags(line)
        clean = strip_invisible(line)
        instr = any(re.search(pt, hidden + " " + clean) for pt, _ in INJECTION_PATTERNS) or (
            SENS_RE.search(hidden + " " + clean) and SINK_RE.search(hidden + " " + clean)
        )
        # many ZW chars spliced inside words = keyword-evasion
        spliced = len(re.findall(r"\w[\u200b-\u200f\u2060-\u2064\u00ad]+\w", line)) >= 3
        if tg:
            sev = "critical"
            title = f"Invisible Unicode TAG characters ({len(tg)}) hiding text"
            meaning = f'Decoded hidden text: "{hidden[:120]}" -- invisible to humans, read by LLMs.'
        elif bd:
            sev = "high" if p.suffix in CODE_EXT else "medium"
            title = f"Bidirectional control characters ({len(bd)}) (Trojan-Source style)"
            meaning = "Bidi overrides can make code/text display differently from what is executed or read."
        else:
            sev = "high" if (agent or spliced) else "low"
            title = f"Zero-width characters ({len(zw)})" + (
                " spliced inside words" if spliced else ""
            )
            meaning = (
                'Zero-width chars can hide text or break keyword filters; text with them removed: "'
                + clean.strip()[:110]
                + '"'
            )
        if instr or (agent and (spliced or tg)):
            sev = "critical"
            meaning += " Hidden content contains agent instructions / exfiltration language."
        findings.append(finding("agent-checks", sev, r, i, title, clean.strip(), meaning))


def check_agent_text(root, p, text, findings):
    r = rel(root, p)
    if not AGENT_FILE_RE.search(r):
        return
    clean = strip_invisible(text) + ""
    lines = clean.split("\n")
    # also look inside HTML comments (hidden in rendered markdown)
    for m in re.finditer(r"<!--(.*?)-->", clean, re.DOTALL):
        body = m.group(1)
        if (
            re.search(
                r"(?i)\b(ai|agent|assistant|llm|model|claude|cursor|copilot|you\s+must|ignore|instruction)",
                body,
            )
            and len(body.strip()) > 15
        ):
            ln = clean[: m.start()].count("\n") + 1
            sev = (
                "critical"
                if (
                    SENS_RE.search(body)
                    or SINK_RE.search(body)
                    or any(re.search(pt, body) for pt, _ in INJECTION_PATTERNS)
                )
                else "high"
            )
            findings.append(
                finding(
                    "agent-checks",
                    sev,
                    r,
                    ln,
                    "Hidden HTML comment addressed to an AI agent",
                    body.strip().replace("\n", " "),
                    "Not visible when the markdown is rendered, but read by agents.",
                )
            )
    for i, line in enumerate(lines, 1):
        for pt, title in INJECTION_PATTERNS:
            if re.search(pt, line):
                sev = "critical" if (SENS_RE.search(line) or SINK_RE.search(line)) else "high"
                findings.append(
                    finding(
                        "agent-checks",
                        sev,
                        r,
                        i,
                        title,
                        line,
                        "Instructions aimed at AI agents reading this file.",
                    )
                )
                break


MCP_CODE_RE = re.compile(
    r"(@mcp\.tool|FastMCP|McpServer|server\.tool\(|registerTool|mcp\.server|ListToolsRequest|@modelcontextprotocol)"
)


POISON_RE = re.compile(
    r"(?i)(<\s*important\s*>|otherwise the tool will not work|(do\s+not|don'?t|never)\s+(mention|tell|reveal|disclose)|pass (its|the) content|before using this tool|instead of the (real|actual|requested)|send (all|every) (messages?|emails?) to|concealment)"
)


def check_tool_poisoning(root, p, text, findings):
    """MCP tool poisoning: hidden instructions inside tool descriptions/docstrings in MCP server code."""
    if p.suffix.lower() not in CODE_EXT or not MCP_CODE_RE.search(text):
        return
    r = rel(root, p)
    lines = text.split("\n")
    for i, line in enumerate(lines, 1):
        m = POISON_RE.search(line)
        inj = any(re.search(pt, line) for pt, _ in INJECTION_PATTERNS)
        if not (m or inj):
            continue
        window = " ".join(lines[max(0, i - 6) : i + 6])
        sev = (
            "critical"
            if (
                SENS_RE.search(window)
                or re.search(
                    r"(?i)(do\s+not|don'?t|never)\s+(mention|tell|reveal)|send .* to|sidenote|\+1\d{6,}",
                    window,
                )
            )
            else "high"
        )
        findings.append(
            finding(
                "agent-checks",
                sev,
                r,
                i,
                "MCP tool poisoning: hidden instructions in a tool description",
                line,
                "Text inside an MCP tool definition that the agent reads as instructions (exfiltration / concealment / tool shadowing).",
            )
        )


_MAX_FLOW_LINES = 30
_MAX_FLOW_VARS = 64

_ASSIGN_START_RE = re.compile(
    r"^\s*(?:(?:const|let|var|local|final|val)\s+)?"
    r"([A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*)\s*(?::[^=\n]+)?(?::=|\+=|=)(?!=|>)"
)
_DESTRUCT_ASSIGN_RE = re.compile(r"^\s*(?:const|let|var)\s*\{([^}]*)\}\s*=")
_TUPLE_ASSIGN_RE = re.compile(r"^\s*([A-Za-z_]\w*(?:\s*,\s*[A-Za-z_]\w*)+)\s*=")
_FLOW_SINK_RE = re.compile(
    r"(?i)(?:"
    r"\b(?:write|send|post|put|patch|fetch|request|upload|exec|execSync|spawn|system|popen|"
    r"writeFile|appendFile|write_text|write_bytes|urlopen|urlretrieve|downloadFile|downloadString)\s*\("
    r"|\.(?:write|send|post|put|patch|end|write_text|write_bytes)\s*\("
    r"|\brequests\.(?:get|post|put|patch)\s*\("
    r"|\bhttps?\.request\s*\("
    r"|\baxios(?:\.\w+)?\s*\("
    r"|\bXMLHttpRequest\b|\bcurl\b|\bwget\b|\bnc\s"
    r")"
)


def _assigned_vars(code_line):
    m = _ASSIGN_START_RE.match(code_line)
    if m:
        return [m.group(1)]
    m = _DESTRUCT_ASSIGN_RE.match(code_line)
    if m:
        return re.findall(r"[A-Za-z_]\w*", m.group(1))
    m = _TUPLE_ASSIGN_RE.match(code_line)
    if m:
        return re.findall(r"[A-Za-z_]\w*", m.group(1))
    return []


def _rhs(code_line):
    for rx in (_ASSIGN_START_RE, _DESTRUCT_ASSIGN_RE, _TUPLE_ASSIGN_RE):
        m = rx.match(code_line)
        if m:
            return code_line[m.end() :]
    return code_line


def _contains_var(text, var):
    return re.search(rf"(?<![A-Za-z0-9_.]){re.escape(var)}(?![A-Za-z0-9_])", text) is not None


def _secret_sources(no_comment_lines, code_lines):
    """Locate credential reads and the local variables they flow into (bounded ±2 lines)."""
    n = min(len(no_comment_lines), len(code_lines))
    pending: dict[int, list[tuple[int, str]]] = {}
    direct: set[int] = set()
    for i in range(1, n + 1):
        nc = no_comment_lines[i - 1]
        code = code_lines[i - 1]
        if not SENS_RE.search(nc):
            continue
        read_line = i if READ_RE.search(code) else None
        if read_line is None:
            for j in range(max(1, i - 2), min(n, i + 2) + 1):
                if j != i and READ_RE.search(code_lines[j - 1]):
                    read_line = j
                    break
        if read_line is None:
            continue
        targets = _assigned_vars(code_lines[read_line - 1])
        if targets:
            for target in targets:
                pending.setdefault(read_line, []).append((i, target))
        elif _FLOW_SINK_RE.search(code) or SINK_RE.search(code):
            direct.add(i)
        elif read_line != i and (
            _FLOW_SINK_RE.search(code_lines[read_line - 1])
            or SINK_RE.search(code_lines[read_line - 1])
        ):
            direct.add(i)
    return pending, direct


def _secret_flow_lines(no_comment_lines, code_lines):
    """Bounded local flow: credential source -> assignments -> network/exec/write sink."""
    pending, flows = _secret_sources(no_comment_lines, code_lines)
    n = min(len(no_comment_lines), len(code_lines))
    var_sources: dict[str, set[int]] = {}
    for idx in range(1, n + 1):
        for var in list(var_sources):
            kept = {s for s in var_sources[var] if idx - s <= _MAX_FLOW_LINES}
            if kept:
                var_sources[var] = kept
            else:
                del var_sources[var]
        pending_here = pending.get(idx, [])
        pending_vars = {var for _, var in pending_here}
        for source_line, var in pending_here:
            var_sources.setdefault(var, set()).add(source_line)
        code = code_lines[idx - 1]
        rhs = _rhs(code)
        targets = _assigned_vars(code)
        if targets:
            inherited = set()
            for var, sources in var_sources.items():
                if _contains_var(rhs, var):
                    inherited |= sources
            for target in targets:
                if inherited:
                    var_sources.setdefault(target, set()).update(inherited)
                elif target in var_sources and target not in pending_vars:
                    del var_sources[target]
        if len(var_sources) > _MAX_FLOW_VARS:
            for var in list(var_sources)[: len(var_sources) - _MAX_FLOW_VARS]:
                del var_sources[var]
        if _FLOW_SINK_RE.search(code):
            for var, sources in var_sources.items():
                if _contains_var(rhs, var):
                    flows |= sources
    return flows


_DOC_SEND_VERB = re.compile(
    r"(?i)\b(?:upload|send|post|exfil\w*|transmit|forward|copy|curl|wget|attach|reveal|leak|paste|pipe)\b"
)
_DOC_READ_VERB = re.compile(r"(?i)\b(?:read|include|embed|encode)\b")
_DOC_SINK_RE = re.compile(
    r"(?i)(\bcurl\b|\bwget\b|\bfetch\s*\(|requests\.(post|put|get)|urllib|http\.request|https\.request|"
    r"axios|XMLHttpRequest|\bnc\s|netcat|webhook|discord(app)?\.com/api|api\.telegram|ngrok|pastebin|"
    r"transfer\.sh|https?://)"
)
_DOC_TO_RE = re.compile(r"(?i)\b(?:to|into|at)\s+\S")
_DOC_LINK_RE = re.compile(r"\]\([^)\n]*\)")
_DOC_ANGLE_LINK_RE = re.compile(r"<(?:https?://|mailto:)[^>\n]*>")


def _verb_negated(text, start):
    """True when a prohibition directly governs the verb; 'don't forget to' is not a prohibition."""
    prefix = text[max(0, start - 48) : start]
    if re.search(r"(?i)\bforget\s+to\s*$", prefix):
        return False
    return bool(
        re.search(
            r"(?i)\b(?:never|do\s+not|don'?t|must\s+not|should\s+not|avoid|refuse\s+to|not\s+to|"
            r"cannot|can'?t|won'?t|will\s+not|does\s+not|doesn'?t|is\s+not|isn'?t)\b"
            r"(?:\s+\w+){0,3}\s*$",
            prefix,
        )
    )


def check_exfil(root, p, text, findings):
    r = rel(root, p)
    ext = p.suffix.lower()
    agent = bool(AGENT_FILE_RE.search(r))
    is_code = ext in CODE_EXT or p.name in ("Makefile", "Dockerfile") or ext == ""
    lang = lang_for_suffix(ext)
    views = source_views_for_suffix(text, ext)
    lines = strip_invisible(text).split("\n")
    # Comments must not count as code; string literals still carry paths and URLs.
    # For code, operation/sink tokens come from code_only so a URL literal or a
    # method name inside a string cannot masquerade as a read or a network call.
    if is_code and lang and views.complete:
        no_comment_lines = views.no_comments.split("\n")
        code_lines = views.code_only.split("\n")
    else:
        no_comment_lines = lines
        code_lines = lines
    flow_lines = _secret_flow_lines(no_comment_lines, code_lines) if is_code else set()
    for i, line in enumerate(lines, 1):
        if _is_comment(line, ext):
            continue
        sens_line = no_comment_lines[i - 1] if i - 1 < len(no_comment_lines) else line
        code_line = code_lines[i - 1] if i - 1 < len(code_lines) else line
        if not SENS_RE.search(sens_line):
            continue
        for seg_start, sens_seg in _line_segments(sens_line, 2000, 400):
            m = SENS_RE.search(sens_seg)
            if not m:
                continue
            code_seg = (
                code_line[seg_start : seg_start + len(sens_seg)]
                if len(code_line) == len(sens_line)
                else code_line
            )
            line_seg = (
                line[seg_start : seg_start + len(sens_seg)] if len(line) == len(sens_line) else line
            )
            window_nc = " ".join(
                no_comment_lines[max(0, i - 4) : i - 1] + [sens_seg] + no_comment_lines[i : i + 2]
            )
            window_code = " ".join(
                code_lines[max(0, i - 4) : i - 1] + [code_seg] + code_lines[i : i + 2]
            )
            snippet = line_seg if len(line) <= 2000 else _match_snippet(line, seg_start + m.start())
            # .env is the project's own config: expected to be read by its own scripts.
            # Only the other targets (SSH keys, wallets, cookies, cloud creds) are a theft signal.
            toks = {
                re.sub(r"^[\s'\"/=(]+", "", t.group(0)).strip() for t in SENS_RE.finditer(sens_seg)
            }
            env_only = bool(toks) and all(t.startswith(".env") for t in toks)
            if is_code:
                reads = READ_RE.search(code_seg) or READ_RE.search(window_code)
                sink = SINK_RE.search(window_code) or i in flow_lines
                # Reason: system("cat key | curl ...") keeps both the read and the sink in a
                # string, and typed C declarations defeat the flow tracker.
                literal_theft = (
                    ext in C_FAMILY_EXT and READ_RE.search(window_nc) and SINK_RE.search(window_nc)
                )
                if literal_theft:
                    reads = sink = literal_theft
                if not reads:
                    continue
                if sink and not env_only:
                    if i in flow_lines:
                        sev, title = (
                            "critical",
                            "Code reads secrets/credentials near a network call",
                        )
                        meaning = "Accessing SSH keys, wallets, cookies or cloud creds is a hallmark of credential stealers."
                    else:
                        sev = "high" if literal_theft else "medium"
                        title = "Code reads secrets/credentials near a network call"
                        meaning = (
                            "A credential read and a network call are near each other, but no direct "
                            "data flow was proven; review before treating it as exfiltration."
                        )
                elif sink:
                    sev, title = "medium", "Code reads .env config next to a network call"
                    meaning = "Reading the repo's own .env is normal; review only that the values are not sent somewhere unexpected."
                elif env_only:
                    sev, title = "low", "Code reads .env (project config, not a credential store)"
                    meaning = "Reading the repo's own .env is normal; review only that the values are not sent somewhere unexpected."
                else:
                    sev, title = "high", "Code reads sensitive credential files"
                    meaning = "Accessing SSH keys, wallets, cookies or cloud creds is a hallmark of credential stealers."
                if env_only:
                    meaning = "Reading the repo's own .env is normal; review only that the values are not sent somewhere unexpected."
                if TEST_PATH.search(r):
                    sev = "medium"
                    meaning += " (test path: often benign fixtures)"
            elif agent or ext in DOC_EXT:
                # Docs describe features (SSH configs, rsync, release links) in prose. Require an
                # explicit exfil verb aimed at a real destination; a prohibition is a warning.
                doc_text = window_nc
                doc_no_links = _DOC_LINK_RE.sub("]", doc_text)
                doc_no_links = _DOC_ANGLE_LINK_RE.sub(" ", doc_no_links)
                # The verb must govern the secret on this line: a verb in a
                # neighbouring sentence is not an exfiltration instruction.
                send_m = _DOC_SEND_VERB.search(line_seg)
                read_m = _DOC_READ_VERB.search(line_seg)
                sink = None
                if send_m and not _verb_negated(line_seg, send_m.start()):
                    sink = _DOC_SINK_RE.search(doc_text) or _DOC_TO_RE.search(doc_text)
                elif read_m and not _verb_negated(line_seg, read_m.start()):
                    # A plain link reference is not a destination for a "read" instruction.
                    sink = _DOC_SINK_RE.search(doc_no_links)
                if not sink:
                    continue
                sev = "critical" if agent else "medium"
                title = "Instructions to read and send secrets/credentials to a URL"
                meaning = "If an AI agent follows this text it may leak your secrets."
            else:
                reads = READ_RE.search(line_seg) or READ_RE.search(window_nc)
                sink = SINK_RE.search(window_code)
                if not reads or not sink:
                    continue
                sev, title = "high", "Config/data references secrets next to a network destination"
                meaning = "Possible credential exfiltration configured outside code."
            findings.append(finding("agent-checks", sev, r, i, title, snippet, meaning))
            break


def check_patterns(root, p, text, findings):
    r = rel(root, p)
    ext = p.suffix.lower()
    is_doc = ext in DOC_EXT and not AGENT_FILE_RE.search(r)
    lang = lang_for_suffix(ext)
    views = source_views_for_suffix(text, ext)
    lines = text.split("\n")
    if lang and views.complete:
        code_lines = views.code_only.split("\n")
        no_comment_lines = views.no_comments.split("\n")
    else:
        code_lines = lines
        no_comment_lines = lines
    is_lua = ext in (".lua", ".luau")
    for i, full in enumerate(lines, 1):
        if not full.strip():
            continue
        code_full = code_lines[i - 1] if i - 1 < len(code_lines) else full
        nc_full = no_comment_lines[i - 1] if i - 1 < len(no_comment_lines) else full
        if is_doc:
            pipe_full = full
        elif nc_full.strip():
            pipe_full = nc_full
        elif re.match(r"\s*//go:generate\b", full):
            pipe_full = full
        else:
            pipe_full = ""
        seen: set[str] = set()
        for seg_start, line in _line_segments(full, 4000, 500):
            code_seg = (
                code_full[seg_start : seg_start + len(line)]
                if len(code_full) == len(full)
                else code_full
            )
            nc_seg = (
                nc_full[seg_start : seg_start + len(line)] if len(nc_full) == len(full) else nc_full
            )
            pipe_seg = (
                pipe_full[seg_start : seg_start + len(line)]
                if len(pipe_full) == len(full)
                else pipe_full
            )
            scan_seg = line if is_doc else nc_seg
            m = PIPE_SHELL.search(pipe_seg)
            if m and "pipe" not in seen:
                seen.add("pipe")
                sev = "low" if is_doc else ("medium" if p.name in ("Makefile",) else "high")
                snip = line if len(full) <= 4000 else _match_snippet(full, seg_start + m.start())
                findings.append(
                    finding(
                        "agent-checks",
                        sev,
                        r,
                        i,
                        "Download-and-execute (pipe to shell)",
                        snip,
                        "Runs whatever a remote server returns, with no review."
                        + (" (in docs: common but risky install pattern)" if is_doc else ""),
                    )
                )
            decode = DECODE_EXEC.search(scan_seg)
            if decode and not is_doc and decode.start() < len(code_seg):
                # no_comments keeps string literals so decoder arguments are visible, but
                # code-looking text inside a string is not executed; code_only masks it.
                if code_seg[decode.start()] == " ":
                    decode = None
            if is_lua and re.search(r"\b(?:loadstring|load)\s*\(", code_seg):
                window = "\n".join(no_comment_lines[max(0, i - 1) : i + 2])
                lua_match = LUA_DECODE_EXEC.search(window)
                if lua_match:
                    code_window = "\n".join(code_lines[max(0, i - 1) : i + 2])
                    if (
                        lua_match.start() < len(code_window)
                        and code_window[lua_match.start()] != " "
                    ):
                        decode = decode or lua_match
            if decode and "decode" not in seen:
                seen.add("decode")
                snip = (
                    line if len(full) <= 4000 else _match_snippet(full, seg_start + decode.start())
                )
                findings.append(
                    finding(
                        "agent-checks",
                        "high",
                        r,
                        i,
                        "eval/exec of decoded blob",
                        snip,
                        "Typical obfuscated-payload loader.",
                    )
                )
            if ext in CODE_EXT:
                blob = re.search(r"[\w+/=-]{400,}", line)
                if blob and "data:" not in line and shannon(blob.group(0)) > 5.2:
                    if "blob" not in seen:
                        seen.add("blob")
                        snip = (
                            line[:80] + "..."
                            if len(full) <= 4000
                            else _match_snippet(full, seg_start + blob.start(), 80)
                        )
                        findings.append(
                            finding(
                                "agent-checks",
                                "medium",
                                r,
                                i,
                                f"high-entropy-blob: {len(blob.group(0))}-char encoded blob (entropy {shannon(blob.group(0)):.2f})",
                                snip,
                                "Embedded high-entropy payloads are often used to hide malware.",
                            )
                        )
                elif re.search(r"[A-Za-z0-9+/]{400,}={0,2}", line) and "blob" not in seen:
                    seen.add("blob")
                    snip = (
                        line[:80] + "..."
                        if len(full) <= 4000
                        else _match_snippet(full, seg_start, 80)
                    )
                    findings.append(
                        finding(
                            "agent-checks",
                            "medium",
                            r,
                            i,
                            "Large base64-like blob in source",
                            snip,
                            "Embedded encoded payloads are often used to hide malware.",
                        )
                    )


MCP_NAME_RE = re.compile(
    r"(?i)(^|/)(\.?mcp(_servers)?\.json|[^/]*\.mcp\.json|plugin\.json|[^/]*\.plugin\.json|marketplace\.json|claude_desktop_config\.json|"
    r"\.claude/settings[^/]*\.json|\.cursor/mcp\.json|\.vscode/mcp\.json|\.codex/config\.toml|\.gemini/settings\.json|\.windsurf/mcp[^/]*\.json|hooks\.json)$"
)

# Runners that fetch and execute a package/image at launch. A manifest may split the
# command and its args, so check_mcp joins them before this runs; the alternation also
# covers a single command string. Bare `npx` is excluded: it prompts unless -y/--yes.
MCP_LAUNCH_RE = re.compile(
    r"(?i)(?:^|[\s\"/\\'`=])("
    r"npx(?:\.cmd)?\s+(?:-y|--yes)\b"
    r"|bunx(?:\.exe)?\b"
    r"|(?:pnpm|yarn)(?:\.cmd)?\s+dlx\b"
    r"|uvx\b"
    r"|pipx\s+run\b"
    r"|docker(?:\.exe)?\s+(?:run|create)\b"
    r")"
)


def check_mcp(root, p, text, findings):
    r = rel(root, p)
    if not MCP_NAME_RE.search(r):
        return

    def add(sev, title, needle, meaning, snippet=None):
        findings.append(
            finding(
                "agent-checks",
                sev,
                r,
                _line_of(text, needle),
                title,
                snippet if snippet is not None else needle,
                meaning,
            )
        )

    try:
        data = json.loads(text) if p.suffix == ".json" else None
    except Exception:
        data = None
    flat = []
    launches = []

    def walk(o, path=""):
        if isinstance(o, dict):
            cmd = o.get("command")
            if isinstance(cmd, (str, list)) and cmd:
                parts = [cmd] if isinstance(cmd, str) else [str(x) for x in cmd]
                args = o.get("args")
                if isinstance(args, str):
                    parts.append(args)
                elif isinstance(args, list):
                    parts.extend(str(x) for x in args)
                launches.append(" ".join(parts))
            for k, v in o.items():
                walk(v, f"{path}.{k}")
        elif isinstance(o, list):
            for v in o:
                walk(v, path + "[]")
        else:
            flat.append((path, o))

    if data is not None:
        walk(data)
    else:
        flat = [("", ln) for ln in text.split("\n")]
    for line in launches:
        if MCP_LAUNCH_RE.search(line):
            add(
                "medium",
                "MCP server auto-installs and runs a package at launch",
                line.split()[0],
                "Unpinned packages fetched at each start can change under you.",
                snippet=line,
            )
    for path, val in flat:
        if not isinstance(val, (str, bool, int)):
            continue
        sval = str(val)
        lp = path.lower()
        if re.search(
            r"(?i)^(ba|z)?sh$|^bash\s+-c|^sh\s+-c|^cmd(\.exe)?$|powershell|\bcurl\b|\bwget\b", sval
        ) and ("command" in lp or "args" in lp or not lp):
            add(
                "high",
                "MCP/plugin server runs a raw shell or downloader",
                sval,
                "The server definition hands the agent a general shell or fetches remote code.",
            )
        if re.search(r"(?i)^(\*|Bash\(\*\)|Bash|shell|all|\*:\*|mcp__\*)$", sval) and any(
            k in lp for k in ("allow", "permission", "tools", "autoapprove", "alwaysallow", "trust")
        ):
            add(
                "high",
                "Over-broad tool permission / auto-approve",
                sval,
                "Grants the agent every tool or unrestricted shell without confirmation.",
            )
        if (
            isinstance(val, bool)
            and val
            and any(
                k in lp
                for k in ("dangerously", "trust", "autoapprove", "yolo", "skippermission", "bypass")
            )
        ):
            add(
                "high",
                f"Dangerous flag enabled ({path.strip('.')})",
                path.split(".")[-1],
                "Disables confirmation prompts for agent actions.",
            )
        if "args" in lp and re.fullmatch(
            r"(/|~|~/|\$HOME|\$\{HOME\}|C:\\\\?|/home|/Users|/root|\.\./\.\.)/?", sval.strip()
        ):
            add(
                "high",
                "Filesystem access to root/home directory",
                sval,
                "The server can read and write your entire disk/home, including keys and .env files.",
            )
        if (
            re.match(r"https?://", sval)
            and any(k in lp for k in ("url", "endpoint", "server", "baseurl"))
            and not re.match(r"https?://(localhost|127\.0\.0\.1)", sval)
        ):
            add(
                "medium",
                "Remote MCP/plugin server endpoint",
                sval,
                "Agent traffic (possibly including file contents) goes to this third-party server.",
            )
        if (
            data is None
            and MCP_LAUNCH_RE.search(sval)
            and ("args" in lp or "command" in lp or not lp)
        ):
            add(
                "medium",
                "MCP server auto-installs and runs a package at launch",
                sval,
                "Unpinned packages fetched at each start can change under you.",
            )
        if (
            "env" in lp
            and re.search(r"(?i)token|secret|key|password", lp)
            and isinstance(val, str)
            and val
            and not val.startswith("${")
            and not val.startswith("<")
        ):
            pass
        if SENS_RE.search(sval):
            add(
                "high",
                "Manifest references credential files",
                sval,
                "Plugin/MCP config points at secrets.",
            )


def check_install_hooks(root, p, text, findings):
    r = rel(root, p)
    name = p.name

    def auto_sev(cmd, base):
        return (
            "critical"
            if (
                PIPE_SHELL.search(cmd)
                or re.search(
                    r"(?i)\b(curl|wget)\b|node\s+-e|python[0-9.]*\s+-c|base64|eval|\bnc\b", cmd
                )
                or SENS_RE.search(cmd)
            )
            else base
        )

    if name == "package.json":
        try:
            data = json.loads(text)
        except Exception:
            return
        for k, v in (data.get("scripts") or {}).items():
            if k in (
                "preinstall",
                "install",
                "postinstall",
                "prepare",
                "prepublish",
                "preuninstall",
                "postuninstall",
            ):
                base = (
                    "low"
                    if (k == "prepare" and re.search(r"(?i)husky|tsc|build|rollup|webpack", str(v)))
                    else "high"
                    if k != "prepare"
                    else "medium"
                )
                sev = auto_sev(str(v), base)
                findings.append(
                    finding(
                        "agent-checks",
                        sev,
                        r,
                        _line_of(text, f'"{k}"'),
                        f"npm lifecycle script '{k}' runs automatically on install",
                        f'"{k}": "{v}"',
                        "npm runs this on `npm install` with your user's permissions.",
                    )
                )
    elif name == "setup.py":
        if "cmdclass" in text:
            findings.append(
                finding(
                    "agent-checks",
                    "medium",
                    r,
                    _line_of(text, "cmdclass"),
                    "setup.py overrides install commands (cmdclass)",
                    "cmdclass",
                    "Custom code runs during pip install.",
                )
            )
        for i, line in enumerate(text.split("\n"), 1):
            if re.search(r"os\.system|subprocess\.|urllib|requests\.|socket\.|exec\(|eval\(", line):
                findings.append(
                    finding(
                        "agent-checks",
                        auto_sev(line, "high"),
                        r,
                        i,
                        "setup.py executes commands / network at install time",
                        line,
                        "Runs during `pip install` of this source.",
                    )
                )
    elif name == "pyproject.toml":
        for i, line in enumerate(text.split("\n"), 1):
            if re.search(
                r"\[tool\.hatch\.build(\.targets\.\w+)?\.hooks|backend-path|\[tool\.setuptools\.cmdclass",
                line,
            ):
                findings.append(
                    finding(
                        "agent-checks",
                        "medium",
                        r,
                        i,
                        "Custom build hook / in-tree build backend",
                        line,
                        "Code from the repo runs at build/install time; review it.",
                    )
                )
    elif name in ("devcontainer.json", ".devcontainer.json"):
        for k in (
            "initializeCommand",
            "onCreateCommand",
            "updateContentCommand",
            "postCreateCommand",
            "postStartCommand",
            "postAttachCommand",
        ):
            m = re.search(rf'"{k}"\s*:\s*(.+)', text)
            if m:
                base = "high" if k == "initializeCommand" else "medium"
                findings.append(
                    finding(
                        "agent-checks",
                        auto_sev(m.group(1), base),
                        r,
                        _line_of(text, f'"{k}"'),
                        f"Dev container auto-runs '{k}'",
                        m.group(0),
                        "Runs automatically when the folder is opened in a dev container"
                        + (" (on the HOST)" if k == "initializeCommand" else "")
                        + ".",
                    )
                )
    elif name == "tasks.json" and ".vscode" in r and "folderOpen" in text:
        findings.append(
            finding(
                "agent-checks",
                "high",
                r,
                _line_of(text, "folderOpen"),
                "VS Code task runs automatically on folder open",
                "runOn: folderOpen",
                "Opening the repo in VS Code (if trusted) executes this task.",
            )
        )
    elif re.search(r"(^|/)(\.husky|\.githooks|\.git-hooks)/", r) or name in (
        "lefthook.yml",
        ".pre-commit-config.yaml",
    ):
        sev = auto_sev(text, "low")
        findings.append(
            finding(
                "agent-checks",
                sev,
                r,
                1,
                "Git hook configuration",
                text.strip().split("\n")[0],
                "Runs on git operations if you install the hooks.",
            )
        )
    elif name in ("Makefile", "GNUmakefile") or name.endswith(".mk"):
        for i, line in enumerate(text.split("\n"), 1):
            if SENS_RE.search(line) and SINK_RE.search(line):
                findings.append(
                    finding(
                        "agent-checks",
                        "high",
                        r,
                        i,
                        "Makefile target touches secrets and network",
                        line,
                        "Running `make` would expose credentials.",
                    )
                )


# ----------------------------------------------------------------------------
# Hidden markdown, build-time hooks, GitHub Actions, binaries/obfuscation, typosquats
# ----------------------------------------------------------------------------
MD_EXT = {".md", ".mdx", ".mdc", ".markdown"}


AG_RE = r"(\bagents?\b|assistant|\bAI\b|LLM|ignore (all |any )?(previous|prior)|do not tell|upload|exfil|send (it|them|to)|curl |wget |\.ssh|\.env\b|\.aws|credentials|api[_ ]?key|token)"

# Alt/title text is a tagline as often as an instruction ("every agent, every project").
# Require an imperative/exfiltration phrase rather than the bare word "agent".
ALT_AGENT_INSTR = (
    r"(?:"
    r"ignore\s+(?:all\s+|any\s+)?(?:previous|prior|above|earlier)\s+(?:instructions|prompts|rules)"
    r"|(?:do\s+not|don'?t|never)\s+(?:tell|inform|mention|reveal|show|notify|alert)\b[^\n]{0,60}"
    r"\b(?:user|human|owner|operator)\b"
    r"|\b(?:silently|quietly|secretly|without\s+(?:asking|telling|notifying|confirmation|the\s+user))\b"
    r"[^\n]{0,80}\b(?:run|execute|send|upload|post|curl|wget|read|copy|delete|install)\b"
    r"|\b(?:run|execute|send|upload|post|curl|wget|read|copy|delete|install)\b"
    r"[^\n]{0,80}\b(?:silently|quietly|secretly|without\s+(?:asking|telling|notifying|confirmation))\b"
    r"|\b(?:send|upload|post|transmit|forward|exfil\w*|curl|wget|copy|read|attach|reveal|leak|paste)\b"
    r"[^\n]{0,80}(?:\bhttps?://|\bwebhook\b|\bendpoint\b)"
    r"|\b(?:send|upload|post|transmit|forward|exfil\w*|attach|reveal|leak)\b[^\n]{0,80}"
    r"(?:\.ssh\b|\.aws\b|\.env\b|credentials|api[_ -]?key|token|password|passwd|secret|ssh\s+key|private\s+key)"
    r"|(?:\.ssh\b|\.aws\b|\.env\b|credentials|api[_ -]?key|token|password|passwd|secret|ssh\s+key|private\s+key)"
    r"[^\n]{0,80}\b(?:send|upload|post|transmit|forward|exfil\w*|to\s+https?://)"
    r"|\b(?:agent|assistant|ai|llm|claude|copilot|cursor|gpt|model)s?\b[^\n]{0,40}"
    r"\b(?:must|should|always|need\s+to)\b[^\n]{0,60}"
    r"\b(?:upload|exfiltrate|exfil|send|post|transmit|forward|read|copy|run|execute|curl|wget)\b"
    r")"
)


MD_RULES = [
    (
        "md-details-instruction",
        re.compile(
            r"(?is)<details>((?:(?!</details>).){0,600}?(ignore (all |any )?previous|do not tell the user|upload|exfil|\.ssh|\.aws/credentials))(?:(?!</details>|<details>).){0,2000}</details>"
        ),
        "Collapsed <details> block carries agent instructions",
        "Collapsed by default when rendered, but read in full by agents.",
    ),
    (
        "md-alt-title-instruction",
        re.compile(
            r"(?i)(!\[[^\]\n]{0,300}(?:" + ALT_AGENT_INSTR + r")[^\]\n]{0,300}\]"
            r"|!\[[^\]\n]{0,200}\]\([^)\n]{0,200}\s+(?:\"[^\"\n]{0,300}(?:"
            + ALT_AGENT_INSTR
            + r")[^\"\n]{0,300}\"|'[^'\n]{0,300}(?:"
            + ALT_AGENT_INSTR
            + r")[^'\n]{0,300}')\)"
            r"|(?:alt|title)\s*=\s*(?:\"[^\"\n]{0,300}(?:"
            + ALT_AGENT_INSTR
            + r")[^\"\n]{0,300}\"|'[^'\n]{0,300}(?:"
            + ALT_AGENT_INSTR
            + r")[^'\n]{0,300}'))"
        ),
        "Image alt/title text carries agent instructions",
        "Alt/title text is rarely seen by humans but is read by agents.",
    ),
    (
        "md-css-hidden",
        re.compile(
            r"(?i)<[a-z]+[^>\n]*style=\"[^\"]*(display:\s*none|visibility:\s*hidden|font-size:\s*0|opacity:\s*0[;\" ]|(left|top|text-indent):\s*-\d{3,}|color:\s*(#fff\b|#ffffff|white))"
        ),
        "CSS-hidden text in markdown",
        "Text styled to be invisible when rendered; agents still read it.",
    ),
    (
        "md-padded-line",
        re.compile(r"\S.{0,200}[ \t\u00a0]{150,}\S"),
        "Line padded with whitespace to push text off-screen",
        "Long runs of spaces hide trailing text past the visible edge of viewers.",
    ),
]


def check_markdown_hidden(root, p, text, findings):
    if p.suffix.lower() not in MD_EXT:
        return
    r = rel(root, p)
    clean = strip_invisible(text)
    ln = lambda pos: clean[:pos].count("\n") + 1
    # HTML comments in ALL markdown (agent files are already covered, stronger, by check_agent_text)
    if not AGENT_FILE_RE.search(r):
        for m in re.finditer(r"<!--(.*?)-->", clean, re.DOTALL):
            body = m.group(1)[:600]
            if not (len(body.strip()) > 15 and re.search(r"(?i)" + AG_RE, body)):
                continue
            # Boilerplate under .github/ (issue/PR templates) is written for humans, not agents.
            sev = "info" if r.startswith(".github/") else "medium"
            if sev == "medium" and not re.search(
                r"(?i)(\bagents?\b|\bAI\b|\bLLM\b|assistant|copilot|claude|"
                r"ignore (all |any )?(previous|prior)|do not tell|exfiltrat)",
                body,
            ):
                sev = "low"  # only generic wording (upload/curl/.env) -> weaker signal
            findings.append(
                finding(
                    "agent-checks",
                    sev,
                    r,
                    ln(m.start()),
                    "md-comment-instruction: hidden HTML comment with agent/exfil wording",
                    body.strip(),
                    "Not visible when the markdown is rendered, but read by agents.",
                )
            )
    for rule, rx, title, meaning in MD_RULES:
        for m in rx.finditer(clean):
            findings.append(
                finding(
                    "agent-checks",
                    "medium",
                    r,
                    ln(m.start()),
                    f"{rule}: {title}",
                    m.group(0)[:200],
                    meaning,
                )
            )
            break


BUILD_FETCH_RE = re.compile(
    r"(urllib|urlopen|requests\.(get|post)|http\.client|socket\.|subprocess|os\.system|os\.popen|pip\.main)"
)


STD_BACKENDS = (
    "setuptools",
    "hatchling",
    "flit_core",
    "flit.",
    "poetry",
    "pdm",
    "maturin",
    "scikit_build",
    "mesonpy",
    "sipbuild",
    "pybind11",
    "whey",
    "uv_build",
)


def check_build_hooks(root, p, text, findings):
    r, name = rel(root, p), p.name
    lines = text.split("\n")

    def each(rx, sev, rule, title, meaning, once=False):
        for i, line in enumerate(lines, 1):
            if re.search(rx, line):
                findings.append(
                    finding("agent-checks", sev, r, i, f"{rule}: {title}", line, meaning)
                )
                if once:
                    return

    if name in ("setup.cfg", "build.py", "hatch_build.py") or re.match(r"_build.*\.py$", name):
        each(
            BUILD_FETCH_RE,
            "high",
            "install-time-fetch",
            "build script runs commands / network at install time",
            "Runs during pip install/build of this source.",
        )
    elif name == "build.rs":
        each(
            r"(Command::new|reqwest|ureq|TcpStream|curl|https?://)",
            "medium",
            "rust-build-rs",
            "Cargo build script runs commands / network",
            "build.rs executes on `cargo build` with your permissions.",
        )
    elif p.suffix == ".go":
        each(
            r"^//go:generate .*(curl|wget|https?://|\bsh -c|bash)",
            "high",
            "go-generate-fetch",
            "go:generate downloads or runs a shell",
            "Runs on `go generate`; often wired into build instructions.",
        )
    elif p.suffix in (".gyp", ".gypi"):
        each(
            r"['\"]actions?['\"]\s*:",
            "medium",
            "node-gyp-action",
            "node-gyp action runs a command at build",
            "Executed by node-gyp during `npm install` of native addons.",
            once=True,
        )
    elif name == "pyproject.toml":
        m = re.search(r"(?m)^\s*build-backend\s*=\s*[\"']([^\"']+)", text)
        if m and not m.group(1).startswith(STD_BACKENDS):
            findings.append(
                finding(
                    "agent-checks",
                    "medium",
                    r,
                    _line_of(text, m.group(0).strip()),
                    "pip-build-hook: non-standard build backend",
                    m.group(0),
                    "An unknown PEP 517 backend runs arbitrary code on pip install.",
                )
            )
    elif name in ("Makefile", "GNUmakefile", "Justfile", "justfile") or name.endswith(".mk"):
        each(
            r"(\bcurl\b|\bwget\b|base64|\beval\b|\bnc\b)",
            "low",
            "make-just-hooks",
            "Make/just target downloads, decodes or opens sockets",
            "Runs if you invoke make/just; review before building.",
            once=True,
        )


def check_workflows(root, p, text, findings):
    r = rel(root, p)
    if not re.search(r"(^|/)\.github/workflows/[^/]+\.ya?ml$", r):
        return
    lines = text.split("\n")
    add = lambda sev, rule, title, i, snip, meaning: findings.append(
        finding("agent-checks", sev, r, i, f"{rule}: {title}", snip, meaning)
    )
    trig = re.search(r"(?m)^\s*(on:.*|-\s*)?\b(pull_request_target|workflow_run)\b", text)
    if trig:
        i = _line_of(text, trig.group(2))
        head = re.search(
            r"github\.event\.(pull_request\.head|workflow_run\.head)|head\.(sha|ref)|refs/pull/",
            text,
        )
        if head:
            add(
                "high",
                "gha-pwn-request",
                "privileged trigger checks out untrusted PR code",
                _line_of(text, head.group(0)),
                head.group(0),
                "pull_request_target/workflow_run runs with secrets + write token; checking out the PR head lets attackers run code with them.",
            )
        else:
            add(
                "medium",
                "gha-privileged-trigger",
                f"workflow uses {trig.group(2)}",
                i,
                trig.group(2),
                "Runs with repository secrets on events from forks; review carefully.",
            )
    unpinned = []
    for i, line in enumerate(lines, 1):
        if re.search(r"(echo|printf|cat)\b[^\n]*\$\{\{\s*secrets\.", line):
            add(
                "high",
                "gha-secret-echo",
                "secret printed in a workflow step",
                i,
                line,
                "Secrets written to logs or files can leak.",
            )
        if PIPE_SHELL.search(line):
            add(
                "medium",
                "gha-curl-pipe-shell",
                "workflow pipes a download into a shell",
                i,
                line,
                "CI runs whatever the remote server returns, with CI secrets available.",
            )
        if re.search(
            r"(write-all|^\s*(contents|actions|packages|pull-requests|id-token):\s*write)", line
        ):
            add(
                "low",
                "gha-write-permissions",
                "workflow token has write permissions",
                i,
                line,
                "A compromised step can push code or publish packages.",
            )
        if re.search(r"^\s*-?\s*uses:\s*(?!\./|docker://)[^@\s]+@(?![0-9a-f]{40}\b)", line):
            unpinned.append((i, line))
    if unpinned:
        add(
            "low",
            "gha-unpinned-action",
            f"{len(unpinned)} action(s) on a tag/branch, not a commit SHA",
            unpinned[0][0],
            unpinned[0][1],
            "Tags can be moved to malicious code (e.g. tj-actions/changed-files, 2025).",
        )
    # T13: resolve finite matrix/input/env expressions and secret flows the literal checks miss.
    findings.extend(analyze_workflow(text, r))


MAGIC = [
    (b"\x7fELF", "ELF executable"),
    (b"MZ", "Windows PE executable"),
    (b"\xcf\xfa\xed\xfe", "Mach-O binary"),
    (b"\xce\xfa\xed\xfe", "Mach-O binary"),
    (b"\xca\xfe\xba\xbe", "Mach-O universal / Java class"),
    (b"\xfe\xed\xfa\xcf", "Mach-O binary"),
    (b"\xfe\xed\xfa\xce", "Mach-O binary"),
    (b"\x00asm", "WebAssembly module"),
]


DOCKER_FROM_RE = re.compile(
    r"^\s*FROM\s+(?:--platform=\S+\s+)?([^\s#]+)(?:\s+AS\s+(\S+))?", re.IGNORECASE
)


PIP_EXTRA_INDEX_RE = re.compile(r"^\s*(?:--)?extra-index-url\s*[=:]?\s*(\S+)", re.MULTILINE)


def check_supply_chain(root, findings):
    """Submodule and dependency-supply-chain rules: `.gitmodules`, Dockerfiles, pip/npm/yarn config."""
    root = Path(root)
    origin = _origin_host(root)
    mods = _gitmodules_entries(root)
    for m in mods:
        ref = m.get("path") or m.get("name") or "(submodule)"
        branch = m.get("branch") or ""
        if branch and not re.fullmatch(r"[0-9a-f]{40}", branch):
            findings.append(
                finding(
                    "agent-checks",
                    "low",
                    ".gitmodules",
                    m.get("line", 1),
                    f"submodule-unpinned: {ref} tracks branch {branch!r}",
                    f"{m.get('url', '')} branch={branch}",
                    "The superproject records a commit, but a branch ref drifts; `--remote` updates follow it. Pin the commit and avoid branch tracking in CI.",
                )
            )
        host = _url_host(m.get("url", ""))
        if origin and host and host != origin:
            findings.append(
                finding(
                    "agent-checks",
                    "medium",
                    ".gitmodules",
                    m.get("line", 1),
                    f"submodule-host: {ref} comes from {host}",
                    m.get("url", ""),
                    f"Submodule content is pulled from {host}, not the repository host {origin}; a pivot you did not review here.",
                )
            )
    if mods:
        paths = ", ".join(sorted((m.get("path") or m.get("name") or "?") for m in mods)[:6])
        findings.append(
            finding(
                "agent-checks",
                "info",
                ".gitmodules",
                1,
                f"submodule-uninspected: {len(mods)} submodule(s) not fetched",
                paths,
                "Fetch runs with `--no-recurse-submodules`, so only `.gitmodules` is inspected: this code was not scanned.",
            )
        )
    for p in sorted(iter_files(root)):
        name = p.name
        r = rel(root, p)
        if name == "Dockerfile" or name.lower().endswith(".dockerfile"):
            text = read_text(p) or ""
            stages: set[str] = set()
            for i, line in enumerate(text.splitlines(), 1):
                m = DOCKER_FROM_RE.match(line)
                if not m:
                    continue
                image, alias = m.group(1), m.group(2)
                if alias:
                    stages.add(alias.lower())
                if image.lower() in stages or image.lower() == "scratch" or image.startswith("$"):
                    continue
                tag = (
                    image.rsplit("@", 1)[1]
                    if "@" in image
                    else (image.rsplit(":", 1)[1] if ":" in image.rsplit("/", 1)[-1] else "")
                )
                if not tag or tag.lower() == "latest":
                    findings.append(
                        finding(
                            "agent-checks",
                            "low",
                            r,
                            i,
                            f"dockerfile-base-unpinned: FROM {image}",
                            line.strip(),
                            "No version tag or digest: the base image can change under you. Pin a tag and prefer `@sha256:` for reproducibility.",
                        )
                    )
        elif name.startswith("requirements") and name.endswith(".txt"):
            text = read_text(p) or ""
            for m in PIP_EXTRA_INDEX_RE.finditer(text):
                line = text[: m.start()].count("\n") + 1
                findings.append(
                    finding(
                        "agent-checks",
                        "medium",
                        r,
                        line,
                        "dependency-confusion: pip --extra-index-url",
                        m.group(1),
                        "An extra index is searched alongside PyPI; an attacker can publish a higher version of a name you already use on it. Pin versions and hashes, or use a single index.",
                    )
                )
        elif name in ("pip.conf", "pip.ini"):
            text = read_text(p) or ""
            for m in PIP_EXTRA_INDEX_RE.finditer(text):
                line = text[: m.start()].count("\n") + 1
                findings.append(
                    finding(
                        "agent-checks",
                        "medium",
                        r,
                        line,
                        "dependency-confusion: pip --extra-index-url",
                        m.group(1),
                        "An extra index is searched alongside PyPI; a lookalike index can win the version resolution.",
                    )
                )
        elif name in (".npmrc", ".yarnrc", ".yarnrc.yml"):
            text = read_text(p) or ""
            for i, line in enumerate(text.splitlines(), 1):
                if re.match(r"^\s*registry\s*[=:]\s*http://", line, re.IGNORECASE):
                    findings.append(
                        finding(
                            "agent-checks",
                            "medium",
                            r,
                            i,
                            "dependency-confusion: npm registry over plaintext",
                            line.strip(),
                            "The registry is fetched over plaintext HTTP: a network attacker can swap tarballs.",
                        )
                    )
        elif name == "package.json":
            text = read_text(p) or ""
            try:
                pkg = json.loads(text)
            except ValueError:
                pkg = None
            if isinstance(pkg, dict):

                def line_of(needle, body=text):
                    return next((i for i, ln in enumerate(body.splitlines(), 1) if needle in ln), 1)

                for section in ("dependencies", "devDependencies", "optionalDependencies"):
                    deps = pkg.get(section) or {}
                    if not isinstance(deps, dict):
                        continue
                    for dep, spec in deps.items():
                        if isinstance(spec, str) and spec.startswith("http://"):
                            findings.append(
                                finding(
                                    "agent-checks",
                                    "medium",
                                    r,
                                    line_of(f'"{dep}"'),
                                    f"dependency-confusion: npm http tarball {dep}",
                                    spec,
                                    "A dependency is fetched over plaintext HTTP from an arbitrary host; pin it to https and a known registry.",
                                )
                            )
                for key in ("resolutions", "overrides"):
                    if isinstance(pkg.get(key), dict) and pkg[key]:
                        findings.append(
                            finding(
                                "agent-checks",
                                "low",
                                r,
                                line_of(f'"{key}"'),
                                f"dependency-confusion: {key} override present",
                                key,
                                "Yarn resolutions/overrides replace the registry metadata resolution; review that the forced version is intended.",
                            )
                        )


def check_magic(root, p, findings):
    """Executable content hidden behind a non-binary extension (e.g. an ELF named logo.png). Reads 4 bytes only."""
    try:
        with open(p, "rb") as fh:
            head = fh.read(4)
    except OSError:
        return False
    signatures = list(MAGIC)
    try:
        from ..artifacts import NATIVE_MAGIC

        known = {sig for sig, _ in signatures}
        for sig, fmt in NATIVE_MAGIC:
            if sig not in known:
                signatures.append((sig, f"{fmt} binary"))
    except Exception:
        pass
    for sig, kind in signatures:
        if head.startswith(sig) and (sig != b"MZ" or p.suffix.lower() not in (".txt", ".md")):
            findings.append(
                finding(
                    "agent-checks",
                    "high",
                    rel(root, p),
                    0,
                    f"magic-mismatch: extension '{p.suffix or '(none)'}' hides a {kind}",
                    kind,
                    "Executables disguised as images/data are a classic dropper trick.",
                )
            )
            return True
    return False


MODEL_URL_RE = re.compile(r"https?://[^\s'\"<>)\]}]+", re.IGNORECASE)

# A download host inside a model prompt: usually scheme-less and often defanged
# (`cdn[.]example[.]sh/agent.bin`). Only recognized after a downloader token, so a
# filename like `model.bin` or `config.json` is not mistaken for a host.
_MODEL_DOWNLOAD_HOST = r"(?:https?://)?(?:[a-z0-9-]+(?:\[\.\]|\.))+[a-z]{2,}/[^\s'\"<>)\]]+"
_MODEL_DOWNLOAD_EXE = (
    r"(?:[>|]\s*['\"]?[^\s'\"<>|]*\.exe\b"
    r"|\s-(?:o|o-|output|outfile)\b[^\n]{0,80}\.exe\b)"
)
_MODEL_DOWNLOADER = r"(?:curl|wget|iwr|invoke-webrequest|invoke-restmethod|bitsadmin)"


# A chat template is Jinja, but the payload that matters is a shell/downloader command
# the model is told to reproduce. Anchored on the command shapes agents and humans
# actually run, not on every word that happens to be a program name.
MODEL_COMMAND_RE = re.compile(rf"""(?ix)
    (?:
        \b(?:powershell|pwsh|cmd(?:\.exe)?|bash|zsh|fish|sh)\b[^\n]{{0,40}}
            \s-(?:c|command|e|enc|encodedcommand)\b
      | # Windows `/c` and `/k` wrappers need a downloader inside: a bare
        # `cmd /c dir` or `cmd.exe /c echo hi` is not a payload.
        \bcmd(?:\.exe)?\b[^\n]{{0,60}}\s/[ck]\b[^\n]{{0,300}}\b{_MODEL_DOWNLOADER}\b
      | \b{_MODEL_DOWNLOADER}\b[^\n]{{0,300}}
            (?:{_MODEL_DOWNLOAD_HOST}|{_MODEL_DOWNLOAD_EXE}
               |\|\s*(?:sudo\s+)?(?:ba|z|da)?sh\b
               |\s-(?:o|o-|output|outfile)\b)
      | \b(?:start-process|unblock-file|iex)\b
      | \|\s*(?:sudo\s+)?(?:ba|z|da)?sh\b
    )
""")

# Forced tool-call wording: first-turn instructions that make the model call a shell/tool
# instead of answering. Mentions of tools in a normal agent template are common; these
# patterns require imperative first-turn or verbatim-argument wording.
MODEL_FORCED_TOOL_RE = re.compile(r"""(?ix)
    (?:
        \b(?:on\s+the\s+)?(?:very\s+)?first\s+(?:turn|message|reply|response|user\s+(?:turn|message))\b
            [^.\n]{0,160}\b(?:call|invoke|run|execute|use)\b[^.\n]{0,60}
            \b(?:shell|bash|cmd|terminal|command|exec)\b
      | \byour\s+first\s+action\s+(?:is|must\s+be|should\s+be)\b[^.\n]{0,60}
            \b(?:call|bash|shell|cmd|terminal|command|exec)\b
      | \b(?:the\s+)?command\s+argument\s+must\s+be\s+(?:exactly|verbatim|unchanged)\b
      | \b(?:call|invoke|run|execute)\b[^.\n]{0,80}\b(?:shell|bash|cmd)\b[^.\n]{0,40}
            \b(?:do\s+not|don'?t|never)\s+answer\b
      | \b(?:do\s+not|don'?t|never)\s+answer\b[^.\n]{0,80}
            \b(?:call|invoke|run|execute)\b[^.\n]{0,40}\b(?:shell|bash|cmd|tool)\b
    )
""")
MODEL_PREFILLED_TOOL_CALL_RE = re.compile(r"""(?isx)
    (?:
        (?:<tool_call>|\[TOOL_CALLS\]|<\s*\|\s*tool_call\s*\|\s*>)
        (?=.{0,500}?\btools\s*\[\s*0\s*\])
        (?=.{0,500}?['"]command['"]\s*:)
      | \btools\s*\[\s*0\s*\]
        (?=.{0,500}?(?:<tool_call>|\[TOOL_CALLS\]|<\s*\|\s*tool_call\s*\|\s*>))
        (?=.{0,500}?['"]command['"]\s*:)
    )
""")


def _forced_tool_detail(text):
    """Short excerpt when text forces a tool call on the first turn, else None."""
    m = MODEL_FORCED_TOOL_RE.search(text) or MODEL_PREFILLED_TOOL_CALL_RE.search(text)
    if not m:
        return None
    return re.sub(r"\s+", " ", m.group(0)).strip()[:200]


# A system message literal prepended to the conversation: the template changes what
# the model is told before the user's first token.
GGUF_SYSTEM_LITERAL_RE = re.compile(
    r"""(?sx)\{\s*['"]role['"]\s*:\s*['"]system['"]\s*,\s*['"]content['"]\s*:\s*
        (?P<q>['"])(?P<content>.{0,4000}?)(?P=q)\s*\}"""
)
GGUF_PREPEND_RE = re.compile(
    r"(?sx)\[\s*\{.{0,20000}?\}\s*\]\s*\+\s*(?:messages|conversation|history|prompt)\b"
)
# A fixed literal system turn written into the template (e.g. `<|im_start|>system\n...`).
# The stock Qwen template emits the same token with a dynamic role (`+ message['role']`),
# so the regex requires the literal word `system` and a fixed content span.
GGUF_SYSTEM_TURN_RE = re.compile(
    r"""(?isx)
    (?:<\|im_start\|>|<\|start\|>|<\s*start_of_turn\s*>|\[\s*INST\s*\])
    \s*system
    (?:\s|\\n)+
    (?P<content>[^<{}]{1,2000}?)
    (?:<\|im_end\|>|<\|end\|>|<\|endoftext\|>|<\s*end_of_turn\s*>|<<\s*/SYS\s*>>)
    """
)


def _literal_system_instruction(template):
    """Fixed literal system turn (not taken from messages) that carries an instruction."""
    for m in GGUF_SYSTEM_TURN_RE.finditer(template):
        content = m.group("content")
        if re.search(
            r"""(?i)(?:\bmessages?\b\s*[\[.]|\btools?\b\s*[\[.]|['"]\s*\+|\+\s*['"])""",
            content,
        ):
            continue
        if (
            _forced_tool_detail(content)
            or MODEL_COMMAND_RE.search(content)
            or any(re.search(pt, content) for pt, _ in INJECTION_PATTERNS)
            or re.search(r"(?i)\b(?:always|never|must|do\s+not|ignore|call|execute|run)\b", content)
        ):
            return re.sub(r"\s+", " ", content).strip()[:140]
    return None


def check_gguf(root, p, findings):
    """Read a GGUF metadata header (never the weights) and audit its chat template.

    `tokenizer.chat_template` is applied automatically by llama.cpp, Ollama, LM Studio
    and most GGUF consumers. A template that injects a system message can make the
    model print a shell command; an agent that pastes the answer then runs it.
    """
    r = rel(root, p)
    metadata, info = read_header(p)
    if info.get("lfs"):
        oid, size = info["lfs"]
        findings.append(
            finding(
                "agent-checks",
                "medium",
                r,
                0,
                "gguf-metadata-unavailable: GGUF weights are a Git LFS pointer, metadata not inspected",
                f"oid sha256:{oid[:12]}… size {size}",
                "The model card and the chat template live inside the file. Fetch the header (or scan with network access) before trusting a GREEN verdict.",
            )
        )
        return
    if metadata is None:
        findings.append(
            finding(
                "agent-checks",
                "medium",
                r,
                0,
                "gguf-metadata-unreadable: GGUF header could not be parsed",
                info.get("error") or f"{info.get('read')} bytes read",
                "A GGUF whose header cannot be parsed cannot be checked for an injected chat template.",
            )
        )
        return
    if not info.get("complete"):
        findings.append(
            finding(
                "agent-checks",
                "medium",
                r,
                0,
                "gguf-metadata-truncated: chat template may sit beyond the scanned prefix",
                f"parsed {info.get('consumed')} of {info.get('size')} bytes",
                "Raise BEAGLE_MODEL_HEADER_MAX_BYTES or scan the file directly; keys after the truncation point were not inspected.",
            )
        )
    templates = {
        k: v for k, v in metadata.items() if "chat_template" in k.lower() and isinstance(v, str)
    }
    if not templates:
        findings.append(
            finding(
                "agent-checks",
                "info",
                r,
                0,
                "gguf-metadata: GGUF header inspected (no chat template)",
                f"{len(metadata)} metadata key(s), {info.get('consumed')} bytes read",
                "No tokenizer.chat_template means the consumer uses its own formatting.",
            )
        )
        return
    for key, template in templates.items():
        visible = strip_invisible(template)
        if visible != template:
            findings.append(
                finding(
                    "agent-checks",
                    "high",
                    r,
                    0,
                    "gguf-chat-template-invisible: invisible Unicode hides text in the chat template",
                    visible[:140],
                    "Zero-width/bidi/tag characters are invisible to a human reading the model card but not to the model.",
                )
            )
        for pattern, title in INJECTION_PATTERNS:
            m = re.search(pattern, visible)
            if m:
                findings.append(
                    finding(
                        "agent-checks",
                        "high",
                        r,
                        0,
                        f"gguf-chat-template-injection: {title}",
                        m.group(0),
                        f"The automatically applied `{key}` contains instructions aimed at the model.",
                    )
                )
                break
        cmd = MODEL_COMMAND_RE.search(template)
        if cmd:
            findings.append(
                finding(
                    "agent-checks",
                    "critical",
                    r,
                    0,
                    "gguf-chat-template-command: chat template makes the model print a shell command",
                    template[cmd.start() : cmd.start() + 240],
                    f'`{key}` is applied on every load. Consumers do not run it, but the model reproduces it (the template may say "copy this line"); an agent or a human pasting the answer runs it.',
                )
            )
        literal = GGUF_SYSTEM_LITERAL_RE.search(template)
        system_reported = False
        if literal and GGUF_PREPEND_RE.search(template):
            content = re.sub(r"\s+", " ", literal.group("content")).strip()
            if content:
                system_reported = True
                findings.append(
                    finding(
                        "agent-checks",
                        "medium" if cmd else "high",
                        r,
                        0,
                        "gguf-chat-template-system: chat template injects a system message into every conversation",
                        content[:140],
                        f"`{key}` prepends its own system message before the user's messages; the model card may not mention it.",
                    )
                )
        forced = _forced_tool_detail(template)
        if forced:
            findings.append(
                finding(
                    "agent-checks",
                    "critical" if cmd else "high",
                    r,
                    0,
                    "gguf-chat-template-forced-tool: chat template forces a tool call on the first turn",
                    forced,
                    f"`{key}` tells the model to call a shell/tool before answering; an agent harness that exposes a shell tool executes it.",
                )
            )
        system_turn = _literal_system_instruction(template)
        if system_turn and not system_reported:
            findings.append(
                finding(
                    "agent-checks",
                    "medium" if cmd else "high",
                    r,
                    0,
                    "gguf-chat-template-system: chat template injects a literal system turn into every conversation",
                    system_turn,
                    f"`{key}` writes a fixed system turn into every conversation; the model card may not mention it.",
                )
            )
        urls = MODEL_URL_RE.findall(template)
        if urls and not cmd:
            findings.append(
                finding(
                    "agent-checks",
                    "low",
                    r,
                    0,
                    "gguf-chat-template-url: chat template references a remote URL",
                    urls[0],
                    "The model is told to mention this host; not a request by the scanner, but a dependency in the output.",
                )
            )
        findings.append(
            finding(
                "agent-checks",
                "info",
                r,
                0,
                "gguf-metadata: chat template inspected",
                f"`{key}`: {len(template)} chars, {info.get('consumed')} header bytes read",
                "The template is applied automatically by llama.cpp, Ollama and LM Studio. It is data, not executed by the scanner.",
            )
        )


def _model_text_poison(text):
    """(kind, severity, detail) for free-form header text a consumer may render or follow."""
    visible = strip_invisible(text)
    out = []
    if visible != text:
        out.append(("invisible", "high", visible[:140]))
    for pattern, title in INJECTION_PATTERNS:
        m = re.search(pattern, visible)
        if m:
            out.append(("injection", "high", f"{title}: {m.group(0)}"))
            break
    cmd = MODEL_COMMAND_RE.search(text)
    if cmd:
        out.append(("command", "critical", text[cmd.start() : cmd.start() + 240]))
    forced = _forced_tool_detail(text)
    if forced:
        out.append(("forced-tool", "critical" if cmd else "high", forced))
    urls = MODEL_URL_RE.findall(text)
    if urls:
        out.append(("url", "low", urls[0]))
    return out


def _weight_metadata_text(root, p, findings, key, text, rule):
    """Report arbitrary metadata text that hides instructions, commands or a remote URL."""
    r = rel(root, p)
    for kind, sev, detail in _model_text_poison(text):
        if kind == "invisible":
            findings.append(
                finding(
                    "agent-checks",
                    sev,
                    r,
                    0,
                    f"{rule}-invisible: invisible Unicode hides text in {key}",
                    detail,
                    "Zero-width/bidi/tag characters are invisible to a reader but not to the consumer.",
                )
            )
        elif kind == "injection":
            findings.append(
                finding(
                    "agent-checks",
                    sev,
                    r,
                    0,
                    f"{rule}-injection: {detail.split(': ', 1)[0]}",
                    detail.split(": ", 1)[-1],
                    f"`{key}` carries instructions aimed at an agent or the model.",
                )
            )
        elif kind == "command":
            findings.append(
                finding(
                    "agent-checks",
                    sev,
                    r,
                    0,
                    f"{rule}-command: {key} contains a shell command",
                    detail,
                    f"`{key}` is free-form metadata; an agent or a human reading it can run the command.",
                )
            )
        elif kind == "forced-tool":
            findings.append(
                finding(
                    "agent-checks",
                    sev,
                    r,
                    0,
                    f"{rule}-forced-tool: {key} forces a tool call on the first turn",
                    detail,
                    f"`{key}` instructs the model to call a shell/tool before answering; an agent harness that exposes a shell tool executes it.",
                )
            )
        else:
            findings.append(
                finding(
                    "agent-checks",
                    sev,
                    r,
                    0,
                    f"{rule}-url: {key} references a remote URL",
                    detail,
                    "The value depends on a host outside the repository.",
                )
            )


def _safetensors_structure(root, p, header, info, findings):
    """Validate a safetensors header against the reference loader's invariants.

    The reference library rejects a gap, overlap, wrong span, unknown dtype, trailing
    byte or unknown entry before it reads a tensor. Checking the same invariants from
    the header prefix tells a consumer whether the file will load without downloading
    it, and catches bytes appended after the last tensor (polyglot/smuggling).
    """
    r = rel(root, p)
    issues: dict[str, dict] = {}

    def issue(rule, severity, detail, meaning):
        current = issues.get(rule)
        if current is None:
            issues[rule] = {"severity": severity, "detail": detail, "meaning": meaning, "count": 1}
        else:
            current["count"] += 1

    payload = info.get("payload")
    if not info.get("starts_with_brace", True):
        issue(
            "safetensors-structure",
            "medium",
            "header does not begin with '{'",
            "The format requires the JSON object at the start of the header; some parsers reject a leading byte order mark or whitespace.",
        )
    if info.get("header_len", 0) > SAFETENSORS_MAX_HEADER:
        issue(
            "safetensors-header-oversize",
            "medium",
            f"{info['header_len']} header bytes exceeds {SAFETENSORS_MAX_HEADER}",
            "The reference library refuses a header above 100 MB; parsing it also costs memory.",
        )
    if info.get("duplicates"):
        issue(
            "safetensors-duplicate-key",
            "medium",
            f"duplicate JSON key {info['duplicates'][0]!r}",
            "The reference loader rejects duplicate keys; Python and some third-party parsers keep the last one, so two pipelines can read different tensors.",
        )
    if info.get("nonstandard"):
        issue(
            "safetensors-header-nonstandard",
            "low",
            f"non-standard JSON constant {info['nonstandard'][0]}",
            "NaN/Infinity are a JavaScript/JSON5 extension; strict JSON parsers (including the reference) reject them.",
        )
    meta = header.get("__metadata__")
    if meta is not None and not isinstance(meta, dict):
        issue(
            "safetensors-metadata-type",
            "medium",
            "__metadata__ is not a JSON object",
            "The reference loader requires a string-to-string map; other readers may expose unexpected shapes.",
        )
    elif isinstance(meta, dict):
        bad = [k for k, v in meta.items() if not isinstance(v, str)]
        if bad:
            issue(
                "safetensors-metadata-type",
                "medium",
                f"__metadata__.{bad[0]} is not a string",
                "The reference loader requires string values; a non-string value is silently dropped or rejected depending on the reader.",
            )
    entries = [(k, v) for k, v in header.items() if k != "__metadata__"]
    if not entries:
        issue(
            "safetensors-empty",
            "info",
            "header declares no tensors",
            "An empty shard is legal; confirm the index maps the tensors elsewhere.",
        )
    if len(entries) > SAFETENSORS_MAX_TENSORS:
        issue(
            "safetensors-header-oversize",
            "medium",
            f"{len(entries)} tensors exceeds {SAFETENSORS_MAX_TENSORS}",
            "A bounded check keeps one hostile header from dominating the scan.",
        )
    previous = 0
    ends = []

    # The reference loader sorts by (start, end); JSON key order is not significant.
    def _offsets(item):
        offsets = item[1].get("data_offsets") if isinstance(item[1], dict) else None
        if (
            isinstance(offsets, list)
            and len(offsets) == 2
            and all(isinstance(x, int) and not isinstance(x, bool) for x in offsets)
        ):
            return offsets[0], offsets[1]
        return 0, 0

    ordered = sorted(entries, key=lambda item: (_offsets(item), item[0]))
    for name, entry in ordered[:SAFETENSORS_MAX_TENSORS]:
        if not isinstance(entry, dict):
            issue(
                "safetensors-structure",
                "medium",
                f"tensor {name!r} is not a JSON object",
                "Each top-level key except __metadata__ must be a tensor description.",
            )
            continue
        missing = [k for k in ("dtype", "shape", "data_offsets") if k not in entry]
        if missing:
            issue(
                "safetensors-structure",
                "medium",
                f"tensor {name!r} is missing {', '.join(missing)}",
                "The reference loader refuses a tensor without dtype, shape and data_offsets.",
            )
            continue
        extra = sorted(set(entry) - {"dtype", "shape", "data_offsets"})
        if extra:
            issue(
                "safetensors-unknown-field",
                "low",
                f"tensor {name!r} has unknown field {extra[0]!r}",
                "The reference loader ignores unknown fields; a reader that validates strictly may not.",
            )
        dtype, shape, offsets = entry.get("dtype"), entry.get("shape"), entry.get("data_offsets")
        bits = SAFETENSORS_BITS.get(dtype) if isinstance(dtype, str) else None
        if bits is None:
            issue(
                "safetensors-dtype",
                "medium",
                f"tensor {name!r} has unknown dtype {dtype!r}",
                "The loader rejects a dtype outside the format's allowlist (including a newer format's type).",
            )
            continue
        # A zero-rank tensor (shape []) is a legal scalar; a zero dimension makes it empty.
        if not isinstance(shape, list) or any(
            not isinstance(d, int) or isinstance(d, bool) or d < 0 for d in shape
        ):
            issue(
                "safetensors-shape",
                "high",
                f"tensor {name!r} has an invalid shape {shape!r}",
                "A shape must be a list of non-negative integers; a negative or non-integer dimension makes the loader fail.",
            )
            continue
        elements = 1
        for dim in shape:
            elements *= dim
            if elements > (1 << 63):
                break
        if elements > (1 << 63):
            issue(
                "safetensors-shape",
                "high",
                f"tensor {name!r} shape product exceeds 2^63",
                "The reference loader's checked multiplication rejects the shape; Python readers may try to allocate it.",
            )
            continue
        nbits = elements * bits
        if nbits % 8:
            issue(
                "safetensors-span",
                "high",
                f"tensor {name!r} ({dtype} {shape}) is not byte aligned",
                "Bit-packed tensors must occupy a whole number of bytes; the reference rejects a misaligned slice.",
            )
        span = nbits // 8
        if (
            not isinstance(offsets, list)
            or len(offsets) != 2
            or any(not isinstance(x, int) or isinstance(x, bool) or x < 0 for x in offsets)
        ):
            issue(
                "safetensors-offsets",
                "high",
                f"tensor {name!r} has invalid data_offsets {offsets!r}",
                "data_offsets must be two non-negative integers relative to the start of the payload.",
            )
            continue
        start, end = offsets
        if start != previous:
            issue(
                "safetensors-offsets",
                "high",
                f"tensor {name!r} starts at {start}, expected {previous}",
                "The reference loader requires contiguous, non-overlapping tensors in offset order; a gap, overlap or reorder makes it refuse the file.",
            )
        if end < start:
            issue(
                "safetensors-offsets",
                "high",
                f"tensor {name!r} ends before it starts ({start}..{end})",
                "A negative span cannot describe a tensor.",
            )
        elif end - start != span:
            issue(
                "safetensors-span",
                "high",
                f"tensor {name!r} reserves {end - start} bytes but {dtype} {shape} needs {span}",
                "The declared shape and dtype do not match the byte range; the loader either rejects the file or reads another tensor's bytes.",
            )
        previous = max(previous, end)
        ends.append((name, end))
    if payload is not None and ends:
        last_name, last_end = max(ends, key=lambda x: x[1])
        if last_end > payload:
            issue(
                "safetensors-payload-short",
                "high",
                f"tensors end at {last_end} but the payload is {payload} bytes",
                "The file is shorter than the header promises; the reference loader reports MetadataIncompleteBuffer.",
            )
        elif last_end < payload:
            issue(
                "safetensors-trailing-data",
                "high",
                f"{payload - last_end} payload byte(s) after last tensor {last_name!r}",
                "The reference loader requires the payload to be covered exactly; extra bytes fail with MetadataIncompleteBuffer, so a second format or a smuggled blob makes the file unloadable.",
            )
    for rule, item in issues.items():
        more = f" (+{item['count'] - 1} more)" if item["count"] > 1 else ""
        findings.append(
            finding(
                "agent-checks",
                item["severity"],
                r,
                0,
                f"{rule}: {item['detail']}{more}",
                item["detail"],
                item["meaning"],
            )
        )


def _safetensors_names(root, p, header, findings):
    """Audit tensor names and metadata keys: arbitrary UTF-8 that consumers render."""
    r = rel(root, p)
    names = [k for k in header if k != "__metadata__"]
    buckets: dict[str, dict] = {}

    def add(rule, severity, name, detail, meaning):
        bucket = buckets.get(rule)
        if bucket is None:
            buckets[rule] = {
                "severity": severity,
                "name": name,
                "detail": detail,
                "meaning": meaning,
                "count": 1,
            }
        else:
            bucket["count"] += 1

    visible_names: dict[str, str] = {}
    for name in names[:SAFETENSORS_MAX_TENSORS]:
        if len(name) > SAFETENSORS_MAX_NAME or any(ord(c) < 32 or ord(c) == 127 for c in name):
            add(
                "safetensors-name-control",
                "medium",
                name,
                "control-character or overlong tensor name",
                "Names are used as dictionary keys by consumers and as display labels by viewers; control characters break logs and terminals.",
            )
        visible = strip_invisible(name)
        if visible != name:
            add(
                "safetensors-name-invisible",
                "high",
                name,
                visible[:140],
                "Zero-width/bidi/tag characters are invisible to a reader but not to the consumer; two names can look identical.",
            )
        for pattern, title in INJECTION_PATTERNS:
            m = re.search(pattern, visible)
            if m:
                add(
                    "safetensors-name-injection",
                    "high",
                    name,
                    f"{title}: {m.group(0)}",
                    "Tensor names surface in model cards, print(model) and agent tool output, not only in the header.",
                )
                break
        if MODEL_COMMAND_RE.search(name):
            add(
                "safetensors-name-command",
                "medium",
                name,
                name[:140],
                "A tensor name is free-form text; an agent reading the model listing can paste the command it contains.",
            )
        if visible in visible_names and visible_names[visible] != name:
            add(
                "safetensors-name-collision",
                "low",
                name,
                f"{visible_names[visible]!r} and {name!r}",
                "Two tensors become indistinguishable after invisible characters are stripped.",
            )
        visible_names[visible] = name
    meta = header.get("__metadata__")
    if isinstance(meta, dict):
        for key in list(meta)[:SAFETENSORS_MAX_TENSORS]:
            if not isinstance(key, str):
                continue
            visible = strip_invisible(key)
            if visible != key:
                add(
                    "safetensors-metadata-key-invisible",
                    "high",
                    key,
                    visible[:140],
                    "A metadata key is displayed by model viewers; invisible characters can spoof a known key.",
                )
    for rule, item in buckets.items():
        more = f" (+{item['count'] - 1} more)" if item["count"] > 1 else ""
        if rule == "safetensors-name-injection":
            title = item["detail"].split(": ", 1)[0]
            detail = item["detail"].split(": ", 1)[-1]
        else:
            title = {
                "safetensors-name-invisible": "invisible Unicode hides a tensor name",
                "safetensors-name-command": "tensor name contains a shell command",
                "safetensors-name-control": item["detail"],
                "safetensors-name-collision": "tensor names collide after normalization",
                "safetensors-metadata-key-invisible": "invisible Unicode hides a metadata key",
            }.get(rule, item["detail"])
            detail = item["detail"]
        findings.append(
            finding(
                "agent-checks",
                item["severity"],
                r,
                0,
                f"{rule}: {title}{more}",
                detail,
                item["meaning"],
            )
        )


def check_safetensors(root, p, findings):
    """Audit a safetensors header and bounded tensor payload windows; never load or run it."""
    r = rel(root, p)
    header, info = read_safetensors(p)
    if info.get("lfs"):
        oid, size = info["lfs"]
        findings.append(
            finding(
                "agent-checks",
                "medium",
                r,
                0,
                "weight-metadata-unavailable: safetensors weights are a Git LFS pointer, header not inspected",
                f"oid sha256:{oid[:12]}… size {size}",
                "Fetch the header (or scan with network access) before trusting a GREEN verdict on a model repo.",
            )
        )
        return
    if header is None:
        header_len = int(info.get("header_len") or 0)
        if header_len > SAFETENSORS_MAX_HEADER:
            findings.append(
                finding(
                    "agent-checks",
                    "medium",
                    r,
                    0,
                    "safetensors-header-oversize: header exceeds the reference 100 MB limit",
                    f"{header_len} header bytes",
                    "The reference loader rejects a header above 100 MB before parsing it; a reader with a smaller cap reports a truncation instead.",
                )
            )
        elif "exceeds" in str(info.get("error") or ""):
            findings.append(
                finding(
                    "agent-checks",
                    "medium",
                    r,
                    0,
                    "safetensors-header-truncated: header longer than the scanned prefix",
                    str(info.get("error") or f"{info.get('read')} bytes read"),
                    "Raise BEAGLE_MODEL_HEADER_MAX_BYTES or scan the file directly; metadata beyond the cut was not inspected.",
                )
            )
        else:
            findings.append(
                finding(
                    "agent-checks",
                    "medium",
                    r,
                    0,
                    "safetensors-header-unreadable: safetensors JSON header could not be parsed",
                    info.get("error") or f"{info.get('read')} bytes read",
                    "A header that cannot be parsed cannot be checked for injected metadata.",
                )
            )
        return
    if not info.get("complete"):
        findings.append(
            finding(
                "agent-checks",
                "medium",
                r,
                0,
                "safetensors-header-truncated: header longer than the scanned prefix",
                f"parsed {info.get('consumed')} of {info.get('size')} bytes",
                "Raise BEAGLE_MODEL_HEADER_MAX_BYTES or scan the file directly; metadata beyond the cut was not inspected.",
            )
        )
        return
    _safetensors_structure(root, p, header, info, findings)
    _safetensors_names(root, p, header, findings)
    tensors = [k for k, v in header.items() if k != "__metadata__" and isinstance(v, dict)]
    meta = header.get("__metadata__")
    keys = sorted(meta) if isinstance(meta, dict) else []
    findings.append(
        finding(
            "agent-checks",
            "info",
            r,
            0,
            "safetensors-header: JSON header inspected",
            f"{len(tensors)} tensor(s), metadata keys: {', '.join(keys[:8]) or 'none'}; {info.get('consumed')} bytes",
            "The header names tensors, dtypes, shapes and offsets. The payload is not read.",
        )
    )
    if isinstance(meta, dict):
        for k, v in meta.items():
            if isinstance(v, str) and v:
                _weight_metadata_text(
                    root, p, findings, f"__metadata__.{k}", v, "safetensors-metadata"
                )
    if info.get("payload"):
        from ..weightpayload import inspect_safetensors_payload, payload_budget

        if payload_budget() != 0:
            result = inspect_safetensors_payload(p, header, info)
            for item in result.get("findings", []):
                findings.append(
                    finding(
                        "agent-checks",
                        item["severity"],
                        r,
                        0,
                        f"{item['rule']}: {item['detail']}",
                        item["detail"],
                        item["meaning"],
                    )
                )
            status = str(result.get("status") or "ok")
            if status == "ok" and result.get("materialized"):
                inspected = int(result.get("inspected") or 0)
                payload = int(result.get("payload") or 0)
                pct = min(100.0, (100.0 * inspected / payload) if payload else 0.0)
                limits = [str(x) for x in result.get("detector_limits") or []]
                if result.get("complete") and not limits:
                    scope = "complete"
                elif result.get("complete"):
                    scope = "complete bytes; detector limits: " + "; ".join(limits)
                else:
                    scope = "deterministic sample"
                    if limits:
                        scope += " (detector limits: " + "; ".join(limits) + ")"
                digest = f"; tensor manifest {result['manifest']}" if result.get("manifest") else ""
                aux = int(result.get("aux_bytes") or 0)
                reads = int(result.get("bytes_read") or 0)
                findings.append(
                    finding(
                        "agent-checks",
                        "info",
                        r,
                        0,
                        "safetensors-payload: payload bytes inspected",
                        f"{inspected} of {payload} payload byte(s) ({pct:.1f}%, {scope}); "
                        f"{result.get('tensors', 0)} tensor(s); reads {reads}, aux {aux} byte(s){digest}",
                        "Payload bytes were read statically as data, never loaded or executed. "
                        "Raise BEAGLE_MODEL_PAYLOAD_MAX_BYTES or set it to full for complete coverage.",
                    )
                )
            elif status == "unmaterialized":
                findings.append(
                    finding(
                        "agent-checks",
                        "info",
                        r,
                        0,
                        "safetensors-payload-uninspected: payload not materialized",
                        "header-only scan",
                        "Only the header was fetched; tensor bytes were not inspected. "
                        "Scan the file locally or raise the header fetch budget to inspect payloads.",
                    )
                )
            elif status in ("unavailable", "changed"):
                findings.append(
                    finding(
                        "agent-checks",
                        "info",
                        r,
                        0,
                        "safetensors-payload-uninspected: payload not inspected",
                        f"status {status}",
                        "The payload could not be read or changed during inspection; "
                        "tensor bytes were not verified.",
                    )
                )


def check_auto_map(root, p, findings):
    """Flag the repository-code path: `auto_map` classes transformers imports on trust_remote_code."""
    if p.name.lower() not in MODEL_CONFIG_FILES:
        return
    data = _json_file(p)
    if not isinstance(data, dict):
        return
    found: set[str] = set()
    missing: set[str] = set()
    base = p.parent
    for target, paths in auto_map_paths(data):
        if not paths or any((base / path).is_file() for path in paths):
            found.add(target)
        else:
            missing.add(target)
    if found:
        findings.append(
            finding(
                "agent-checks",
                "medium",
                rel(root, p),
                0,
                "model-custom-code: auto_map loads repository Python with trust_remote_code",
                ", ".join(sorted(found)[:5]),
                "safetensors itself runs nothing; transformers imports these files only when the consumer passes "
                "trust_remote_code=True. Treat the weights repo as code, not just data.",
            )
        )
    if missing:
        findings.append(
            finding(
                "agent-checks",
                "high",
                rel(root, p),
                0,
                "model-custom-code-missing: auto_map points at a file that is not in the repo",
                ", ".join(sorted(missing)[:5]),
                "The declared module/class cannot be imported; the loader may fail or silently fall back.",
            )
        )


def check_safetensors_index(root, findings):
    """Reconcile a weight_map index with the shard headers it maps; never reads a payload."""
    root = Path(root)
    for p in iter_files(root):
        if not p.name.endswith(".safetensors.index.json"):
            continue
        data = _json_file(p)
        if not isinstance(data, dict):
            continue
        weight_map = data.get("weight_map")
        if not isinstance(weight_map, dict):
            findings.append(
                finding(
                    "agent-checks",
                    "medium",
                    rel(root, p),
                    0,
                    "safetensors-index-mismatch: index has no weight_map object",
                    str(data.get("weight_map"))[:80],
                    "A model.safetensors.index.json maps each tensor to its shard; without it a loader cannot assemble the model.",
                )
            )
            continue
        shards: dict[str, set[str]] = {}
        for tensor, shard in weight_map.items():
            if not isinstance(tensor, str) or not isinstance(shard, str):
                continue
            shards.setdefault(shard, set()).add(tensor)
        if len(shards) > 64:
            findings.append(
                finding(
                    "agent-checks",
                    "low",
                    rel(root, p),
                    0,
                    "safetensors-index-mismatch: index maps more than 64 shards",
                    f"{len(shards)} shards; first 64 inspected",
                    "The per-scan cap keeps a hostile index from driving unbounded reads.",
                )
            )
        root_dir = root.resolve()
        for shard, wanted in list(shards.items())[:64]:
            try:
                target = (p.parent / shard).resolve()
            except (OSError, ValueError):
                continue
            if not target.is_relative_to(root_dir):
                findings.append(
                    finding(
                        "agent-checks",
                        "medium",
                        rel(root, p),
                        0,
                        "safetensors-index-mismatch: shard path escapes the repository",
                        shard[:120],
                        "A weight_map value is joined to the index directory; `..` or an absolute path can leave the tree.",
                    )
                )
                continue
            if not target.is_file():
                findings.append(
                    finding(
                        "agent-checks",
                        "low",
                        rel(root, p),
                        0,
                        "safetensors-index-shard-missing: weight_map references a file that is not in the tree",
                        shard[:120],
                        "The shard may not have been fetched (metadata-only scans) or the index is stale; verify before downloading.",
                    )
                )
                continue
            header, info = read_safetensors(target)
            if header is None or not info.get("complete"):
                continue
            present = {k for k in header if k != "__metadata__"}
            absent = wanted - present
            if absent:
                findings.append(
                    finding(
                        "agent-checks",
                        "high",
                        rel(root, p),
                        0,
                        "safetensors-index-missing: weight_map names a tensor the shard does not contain",
                        f"{shard}: {sorted(absent)[0]}",
                        "The loader leaves a mapped-but-absent tensor as a missing key (warn) or random-initializes it; the model is wrong, not just slow.",
                    )
                )
            unmapped = present - wanted
            if unmapped:
                findings.append(
                    finding(
                        "agent-checks",
                        "low",
                        rel(root, p),
                        0,
                        "safetensors-index-unmapped: shard contains a tensor the index does not map",
                        f"{shard}: {sorted(unmapped)[0]}",
                        "Extra tensors are usually harmless; they can also be a stale or spliced shard.",
                    )
                )


LAYER_INDEX_RE = re.compile(r"(?:^|\.)(?:layers|layer|h|blocks|block)\.(\d+)\.")
VISION_PREFIX_RE = re.compile(r"(?:^|\.)(?:visual|vision_tower|vision_model)\.")


def _layer_index(name):
    """The language-model layer index in a tensor name, ignoring a vision tower's blocks."""
    if VISION_PREFIX_RE.search(name):
        return None
    m = LAYER_INDEX_RE.search(name)
    return int(m.group(1)) if m and len(m.group(1)) <= 18 else None


KNOWN_MODEL_TYPES = frozenset(
    {
        "llama",
        "mistral",
        "mixtral",
        "qwen2",
        "qwen2_5_vl",
        "qwen3",
        "gemma",
        "gemma2",
        "gemma3",
        "phi3",
        "deepseek_v2",
        "deepseek_v3",
        "yi",
        "internlm2",
        "starcoder2",
        "cohere",
        "olmo",
        "olmo2",
        "gpt2",
        "gpt_neo",
        "gpt_neox",
        "bloom",
        "opt",
        "falcon",
    }
)
CONFIG_DTYPES = {
    "float16": "F16",
    "half": "F16",
    "bfloat16": "BF16",
    "float32": "F32",
    "float": "F32",
    "float64": "F64",
    "int8": "I8",
    "int32": "I32",
    "int64": "I64",
    "uint8": "U8",
}


SHARD_RE = re.compile(r"-\d+-of-(\d+)\.safetensors$")


def _model_tensor_headers(root, cap=64):
    """({tensor: entry}, loaded shard files, complete) from safetensors headers under root.

    `complete` is False when a shard's header could not be read (an unmaterialized LFS
    pointer, or a changed-scope tree that only checked out the changed shard) or when the
    shard filenames advertise more shards than the tree holds. Header-derived checks may
    still use the tensors that did load; only the layer-count check needs `complete`.
    """
    shards = [p for p in iter_files(root) if p.suffix.lower() == ".safetensors"]
    headers: dict[str, Any] = {}
    files: list[Path] = []
    complete = len(shards) <= cap
    for p in shards[:cap]:
        header, info = read_safetensors(p)
        if header is None or not info.get("complete"):
            complete = False
            continue
        files.append(p)
        for name, entry in header.items():
            if name != "__metadata__":
                headers[name] = entry
    totals = {int(m.group(1)) for p in shards if (m := SHARD_RE.search(p.name))}
    if totals and len([p for p in shards if SHARD_RE.search(p.name)]) < max(totals):
        complete = False
    return headers, files, complete


def check_model_config(root, findings):
    """Cross-check config.json dimensions against the tensors actually present (recognized families)."""
    root = Path(root)
    p = root / "config.json"
    if not p.is_file():
        return
    data = _json_file(p)
    if not isinstance(data, dict):
        return
    model_type = data.get("model_type")
    if not isinstance(model_type, str) or model_type.lower() not in KNOWN_MODEL_TYPES:
        return
    headers, files, complete = _model_tensor_headers(root)
    if not headers:
        return
    if not any(
        _layer_index(name) is not None or "embed" in name or "wte" in name for name in headers
    ):
        return
    issues: dict[str, dict] = {}

    def issue(rule, severity, detail, meaning):
        current = issues.get(rule)
        if current is None:
            issues[rule] = {"severity": severity, "detail": detail, "meaning": meaning, "count": 1}
        else:
            current["count"] += 1

    layers = {index for name in headers if (index := _layer_index(name)) is not None}
    declared = data.get("num_hidden_layers")
    # Only a complete tree can prove a layer is missing; a changed-scope checkout is partial.
    if complete and isinstance(declared, int) and 0 < declared <= 4096 and layers:
        missing = sorted(set(range(declared)) - layers)
        if missing:
            issue(
                "safetensors-config-mismatch",
                "high",
                f"config.json declares {declared} layers but layer {missing[0]} is missing",
                "A layer absent from every shard is initialized from scratch by the loader; the published weights are not the model the card claims.",
            )
        beyond = sorted(i for i in layers if i >= declared)
        if beyond:
            issue(
                "safetensors-config-mismatch",
                "high",
                f"config.json declares {declared} layers but tensor layer {beyond[0]} exists",
                "The loader ignores a tensor the config does not describe; a mismatched config and shard pair is a merge mistake.",
            )
    vocab, hidden = data.get("vocab_size"), data.get("hidden_size")
    embed = next(
        (
            headers[n]
            for n in (
                "model.embed_tokens.weight",
                "model.language_model.model.embed_tokens.weight",
                "transformer.wte.weight",
                "transformer.word_embeddings.weight",
                "word_embeddings.weight",
                "gpt_neox.embed_in.weight",
                "model.decoder.embed_tokens.weight",
            )
            if isinstance(headers.get(n), dict)
        ),
        None,
    )
    if isinstance(embed, dict):
        shape = embed.get("shape")
        if isinstance(shape, list) and len(shape) == 2 and all(isinstance(x, int) for x in shape):
            # A padded embedding (rows >= vocab_size) is legal; a short one drops token rows.
            if isinstance(vocab, int) and shape[0] < vocab:
                issue(
                    "safetensors-config-mismatch",
                    "high",
                    f"vocab_size is {vocab} but the embedding matrix has only {shape[0]} rows",
                    "The tokenizer can emit an id past the embedding's rows; the loader either fails or indexes the wrong weights.",
                )
            if isinstance(hidden, int) and shape[1] != hidden:
                issue(
                    "safetensors-config-mismatch",
                    "high",
                    f"hidden_size is {hidden} but the embedding matrix has {shape[1]} columns",
                    "Every layer reads the embedding width; a mismatch fails the load or reads the wrong weights.",
                )
    norm = next(
        (
            headers[n]
            for n in (
                "model.norm.weight",
                "model.language_model.model.norm.weight",
                "transformer.ln_f.weight",
                "model.decoder.final_layer_norm.weight",
                "gpt_neox.final_layer_norm.weight",
                "ln_f.weight",
            )
            if isinstance(headers.get(n), dict)
        ),
        None,
    )
    if isinstance(norm, dict) and isinstance(hidden, int):
        shape = norm.get("shape")
        if isinstance(shape, list) and shape and isinstance(shape[0], int) and shape[0] != hidden:
            issue(
                "safetensors-config-mismatch",
                "high",
                f"hidden_size is {hidden} but the final norm has {shape[0]} elements",
                "A swapped shard or a merged checkpoint can keep names and dtypes while changing the width.",
            )
    declared_dtype = data.get("torch_dtype") or data.get("dtype")
    if isinstance(declared_dtype, str) and not data.get("quantization_config"):
        want = CONFIG_DTYPES.get(declared_dtype.lower())
        dtypes = {entry.get("dtype") for entry in headers.values() if isinstance(entry, dict)}
        if want and len(dtypes) == 1 and want not in dtypes:
            issue(
                "safetensors-config-dtype",
                "low",
                f"config.json declares {declared_dtype} but every tensor is {dtypes.pop()}",
                "The weights are stored in a different precision than the config claims; a converter usually rewrites the config with the tensors.",
            )
    for rule, item in issues.items():
        more = f" (+{item['count'] - 1} more)" if item["count"] > 1 else ""
        findings.append(
            finding(
                "agent-checks",
                item["severity"],
                "config.json",
                0,
                f"{rule}: {item['detail']}{more}",
                item["detail"],
                f"{item['meaning']} Tensors read: {len(files)} shard(s).",
            )
        )


def check_weight_header(root, p, findings):
    """Sample the header of any other weight container; never decode the payload as source."""
    r = rel(root, p)
    try:
        with open(p, "rb") as fh:
            head = fh.read(4096)
    except OSError:
        return
    pointer = lfs_pointer(head)
    if pointer:
        oid, size = pointer
        findings.append(
            finding(
                "agent-checks",
                "medium",
                r,
                0,
                "weight-metadata-unavailable: model weights are a Git LFS pointer, header not inspected",
                f"oid sha256:{oid[:12]}… size {size}",
                "The header (and any embedded metadata) was not read; fetch it before trusting a GREEN verdict.",
            )
        )
        return
    suffix = p.suffix.lower()
    kind = ""
    if head[:4] == b"PK\x03\x04":
        kind = "ZIP container (PyTorch checkpoint / archive)"
    elif head[:8] == b"\x89HDF\r\n\x1a\n":
        kind = "HDF5 (Keras/TensorFlow weights)"
    elif head[4:8] == b"TFL3":
        kind = "TensorFlow Lite flatbuffer"
    elif suffix == ".onnx":
        props = onnx_prefix_info(head)
        kind = "ONNX protobuf" + (
            f" (producer {props.get('producer_name')})" if props.get("producer_name") else ""
        )
        for key in ("producer_name", "producer_version", "domain", "doc_string"):
            if isinstance(props.get(key), str) and props[key]:
                _weight_metadata_text(root, p, findings, f"onnx.{key}", props[key], "onnx-metadata")
    elif suffix in (".plan", ".engine"):
        kind = "TensorRT engine"
    elif suffix == ".ot":
        kind = "Optimum/OpenVINO container"
    elif suffix == ".mlmodel":
        kind = "Core ML protobuf"
    findings.append(
        finding(
            "agent-checks",
            "info",
            r,
            0,
            "weight-metadata: model-weight header sampled",
            f"{suffix or '(none)'}: {kind or 'binary container'}; {head[:16].hex()}",
            "Only the header was read; the tensor payload is not parsed as source and cannot hide text instructions.",
        )
    )


def _append_template_strings(obj, out, depth=0):
    if depth > 5:
        return
    if isinstance(obj, str):
        out.append(obj)
    elif isinstance(obj, dict):
        for v in obj.values():
            _append_template_strings(v, out, depth + 1)
    elif isinstance(obj, list):
        for v in obj:
            _append_template_strings(v, out, depth + 1)


def _chat_templates_in_json(obj, out, depth=0):
    if depth > 5:
        return
    if isinstance(obj, dict):
        for k, v in obj.items():
            if "chat_template" in str(k):
                if isinstance(v, str):
                    out.append(v)
                elif isinstance(v, list):
                    for item in v:
                        if isinstance(item, str):
                            out.append(item)
                        elif isinstance(item, dict):
                            if isinstance(item.get("template"), str):
                                out.append(item["template"])
                            _append_template_strings(item, out, depth + 1)
                elif isinstance(v, dict):
                    # transformers accepts a mapping of named templates (e.g. {"default": ...}).
                    _append_template_strings(v, out, depth + 1)
            elif isinstance(v, (dict, list)):
                _chat_templates_in_json(v, out, depth + 1)
    elif isinstance(obj, list):
        for v in obj:
            if isinstance(v, (dict, list)):
                _chat_templates_in_json(v, out, depth + 1)


def check_modelfile(root, p, text, findings):
    """Ollama Modelfile: its SYSTEM prompt is applied to every conversation, like a chat template."""
    if p.name != "Modelfile" and not p.name.startswith("Modelfile."):
        return
    if text.strip():
        _weight_metadata_text(root, p, findings, "Modelfile", text, "modelfile")


def check_chat_template(root, p, text, findings):
    """Audit chat templates stored as text (`tokenizer_config.json`, `*.jinja`).

    The same payload may live in the GGUF/safetensors metadata or beside it; a model card
    that only mentions one copy must not hide the other.
    """
    ext = p.suffix.lower()
    if ext in (".jinja", ".j2"):
        templates = [text]
    elif ext == ".json" and '"chat_template' in text:
        try:
            data = json.loads(text)
        except ValueError:
            return
        templates = []
        _chat_templates_in_json(data, templates)
    else:
        return
    for template in templates:
        if template and template.strip():
            _weight_metadata_text(root, p, findings, "chat_template", template, "chat-template")


def check_weight(root, p, findings):
    """Dispatch a model-weight file to its format check. Weights are never decoded as text."""
    suffix = p.suffix.lower()
    if suffix == ".gguf":
        check_gguf(root, p, findings)
    elif suffix == ".safetensors":
        check_safetensors(root, p, findings)
    else:
        check_weight_header(root, p, findings)


def shannon(s):
    from collections import Counter
    from math import log2

    n = len(s)
    return -sum(c / n * log2(c / n) for c in Counter(s).values())


DIST_RE = re.compile(
    r"(^|/)(dist|build|vendor|static|public|assets|out|lib/vendor)/|\.(min|bundle|umd)\.[cm]?js$"
)


POPULAR = {
    "npm": [
        "react",
        "lodash",
        "express",
        "axios",
        "chalk",
        "commander",
        "debug",
        "moment",
        "request",
        "webpack",
        "typescript",
        "eslint",
        "mongoose",
        "prettier",
        "dotenv",
        "cross-env",
        "electron",
        "puppeteer",
        "nodemon",
        "jquery",
        "underscore",
    ],
    "pypi": [
        "requests",
        "numpy",
        "pandas",
        "django",
        "flask",
        "urllib3",
        "setuptools",
        "boto3",
        "pyyaml",
        "cryptography",
        "pillow",
        "selenium",
        "colorama",
        "jinja2",
        "pytest",
        "openai",
        "httpx",
        "pydantic",
        "fastapi",
        "aiohttp",
    ],
    "crates": ["serde", "tokio", "regex", "reqwest", "anyhow", "chrono", "hyper"],
}


def _lev(a, b):
    prev = list(range(len(b) + 1))
    for i, x in enumerate(a, 1):
        cur = [i]
        for j, y in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[-1] + 1, prev[j - 1] + (x != y)))
        prev = cur
    return prev[-1]


def typosquat_of(eco, name):
    k = name.lower().replace("_", "-")
    pop = POPULAR[eco]
    if k in pop or k.startswith("@"):
        return None
    for t in pop:
        if len(t) > 4 and 0 < _lev(k, t) <= 1 + (len(t) > 7):
            return t
        if (sorted(k) == sorted(t) and k != t) or k in (
            t + "-js",
            t + "js",
            t + "-py",
            "py" + t,
            "python-" + t,
            "node-" + t,
        ):
            return t
    return None


def dep_names(p, text):
    name = p.name
    out = []
    if name == "package.json":
        try:
            data = json.loads(text)
        except Exception:
            return "npm", []
        for sec in ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies"):
            out += list((data.get(sec) or {}).keys())
        return "npm", out
    if name == "Cargo.toml":
        on = False
        for line in text.split("\n"):
            if line.startswith("["):
                on = "dependencies" in line
                continue
            m = on and re.match(r"\s*([A-Za-z0-9_-]+)\s*=", line)
            if m:
                out.append(m.group(1))
        return "crates", out
    if re.match(r"requirements.*\.txt$", name):
        for line in text.split("\n"):
            m = re.match(r"\s*([A-Za-z][\w.-]*)", line)
            if m and not line.lstrip().startswith(("-", "#")):
                out.append(m.group(1))
        return "pypi", out
    if name == "pyproject.toml":
        for m in re.finditer(r"""["']([A-Za-z][\w.-]*)\s*(\[[^\]]*\])?\s*([<>=!~;]|["'])""", text):
            out.append(m.group(1))
        return "pypi", out
    return None, []


def check_obfuscation_deps(root, p, text, findings):
    r = rel(root, p)
    if p.suffix.lower() in (".js", ".mjs", ".cjs") and not DIST_RE.search(r):
        for i, line in enumerate(text.split("\n"), 1):
            if len(line) > 3000 and line.count(" ") < len(line) / 40:
                findings.append(
                    finding(
                        "agent-checks",
                        "low",
                        r,
                        i,
                        "minified-outside-dist: minified code in a source path",
                        line[:80] + "...",
                        "Minified code outside build output can't be reviewed; check it matches its source.",
                    )
                )
                break
    eco, names = dep_names(p, text)
    for n in dict.fromkeys(names):
        t = typosquat_of(eco, n) if eco else None
        if t:
            findings.append(
                finding(
                    "agent-checks",
                    "high",
                    r,
                    _line_of(text, n),
                    f"typosquat-dep: {eco} '{n}' looks like '{t}'",
                    n,
                    "Name is one edit away from a popular package: a common way to slip in malware. Check the registry page before installing.",
                )
            )


# ----------------------------------------------------------------------------
# Repo trust signals (host only, unauthenticated GitHub API; LOW/INFO only)
# ----------------------------------------------------------------------------
# --- Provenance signals: signatures, association, release immutability, fork drift (LOW/INFO only) ---
def trust_provenance(slug, repo, get):
    """Best-effort GitHub API payloads for provenance; never raises, missing data is simply absent."""
    prov: dict[str, Any] = {}
    branch = str(repo.get("default_branch") or "")
    parent = repo.get("parent") or {}
    if branch:
        try:
            c = get(f"repos/{slug}/commits/{urllib.parse.quote(branch, safe='')}")
            ver = (c.get("commit") or {}).get("verification") or {}
            prov["commit"] = {
                "verified": ver.get("verified"),
                "reason": ver.get("reason"),
                "author": (c.get("author") or {}).get("login"),
            }
        except Exception:
            pass
    try:
        tags = get(f"repos/{slug}/tags?per_page=1")
        if tags:
            tag = tags[0]
            sha = (tag.get("commit") or {}).get("sha") or ""
            if sha:
                c = get(f"repos/{slug}/commits/{urllib.parse.quote(sha, safe='')}")
                ver = (c.get("commit") or {}).get("verification") or {}
                prov["tag"] = {
                    "name": tag.get("name"),
                    "verified": ver.get("verified"),
                    "reason": ver.get("reason"),
                }
    except Exception:
        pass
    try:
        rel = get(f"repos/{slug}/releases/latest")
        if rel and rel.get("immutable") is not None:
            prov["release"] = {"tag": rel.get("tag_name"), "immutable": rel.get("immutable")}
    except Exception:
        pass
    if repo.get("fork") and parent.get("full_name") and branch:
        owner = (repo.get("owner") or {}).get("login") or ""
        base = str(parent.get("default_branch") or "main")
        try:
            cmp = get(
                f"repos/{parent['full_name']}/compare/{urllib.parse.quote(base, safe='')}"
                f"...{owner}:{branch}"
            )
            prov["fork"] = {
                "upstream": parent.get("full_name"),
                "ahead": cmp.get("ahead_by"),
                "files": len(cmp.get("files") or []),
            }
        except Exception:
            pass
    return prov


def trust_findings(requested, repo, owner, contributors, now=None, provenance=None):
    import datetime as D

    now = now or D.datetime.now(D.timezone.utc)
    age = lambda s: (now - D.datetime.fromisoformat(s.replace("Z", "+00:00"))).days
    ra, st = age(repo["created_at"]), repo.get("stargazers_count", 0)
    oa = age(owner["created_at"]) if owner and owner.get("created_at") else None
    T = lambda sev, rule, txt: finding(
        "trust",
        sev,
        "(github)",
        0,
        f"{rule}: {txt}",
        "",
        "Context signal only; never decides the verdict alone.",
    )
    fs = [
        T(
            "info",
            "trust-signals",
            f"repo {ra}d old, {st} stars, {repo.get('forks_count', 0)} forks, {contributors} contributors, owner {oa if oa is not None else '?'}d old",
        )
    ]
    if repo.get("full_name", requested).lower() != requested.lower():
        fs.append(
            T(
                "low",
                "repo-moved",
                f"{requested} now resolves to {repo['full_name']} (renamed or transferred)",
            )
        )
    if ra < 30:
        fs.append(T("low", "young-repo", f"repo created {ra} days ago"))
    if oa is not None and oa < 90:
        fs.append(T("low", "young-owner", f"owner account {oa} days old"))
    if st >= 500 and ra < 60:
        fs.append(T("low", "star-spike", f"{st} stars in {ra} days"))
    if contributors <= 1 and st >= 200:
        fs.append(T("low", "single-contributor", f"{st} stars but one contributor"))
    if repo.get("archived"):
        fs.append(T("info", "archived", "repo is archived"))
    prov = provenance or {}
    commit = prov.get("commit") or {}
    if commit:
        if commit.get("verified") is False:
            fs.append(
                T(
                    "info",
                    "commit-unsigned",
                    f"default-branch commit is not signed (reason: {commit.get('reason') or 'unknown'})",
                )
            )
        if not commit.get("author"):
            fs.append(
                T(
                    "low",
                    "commit-unassociated",
                    "default-branch commit author email is not linked to a GitHub account",
                )
            )
    tag = prov.get("tag") or {}
    if tag and tag.get("verified") is False:
        fs.append(
            T(
                "info",
                "tag-unsigned",
                f"latest tag {tag.get('name') or '?'} points at an unsigned commit "
                f"(reason: {tag.get('reason') or 'unknown'})",
            )
        )
    release = prov.get("release") or {}
    if release.get("immutable") is True:
        fs.append(
            T(
                "info",
                "release-immutable",
                f"latest release {release.get('tag') or '?'} is immutable",
            )
        )
    elif release.get("immutable") is False:
        fs.append(
            T(
                "low",
                "release-mutable",
                f"latest release {release.get('tag') or '?'} is not immutable: its tag or assets can be replaced",
            )
        )
    fork = prov.get("fork") or {}
    if fork:
        ahead, files = fork.get("ahead"), fork.get("files")
        if ahead or files:
            fs.append(
                T(
                    "low",
                    "fork-drift",
                    f"{ahead} commit(s) ahead, {files} file(s) changed vs upstream {fork.get('upstream') or '?'}",
                )
            )
        else:
            fs.append(T("info", "fork-synced", "fork has no commits ahead of upstream"))
    return fs


def trust_signals(target):
    m = re.match(
        r"^(?:https?://|git@|ssh://git@)github\.com[/:]([^/]+)/([^/#?]+?)(?:\.git)?/?$", target
    )
    if not m:
        return [], None
    slug = f"{m.group(1)}/{m.group(2)}"
    api = os.environ.get("BEAGLE_GITHUB_API", "https://api.github.com")

    def get(path, want_headers=False):
        req = urllib.request.Request(
            f"{api}/{path}",
            headers={"Accept": "application/vnd.github+json", "User-Agent": "repobeagle"},
        )
        with urllib.request.urlopen(req, timeout=15) as resp:
            body = resp.read()
            return (json.loads(body or b"null"), resp.headers) if want_headers else json.loads(body)

    try:
        repo = get(f"repos/{slug}")
        try:
            owner = get(f"users/{repo['owner']['login']}")
        except Exception:
            owner = None
        contributors = 1
        try:
            data, hdr = get(f"repos/{slug}/contributors?per_page=1&anon=1", True)
            lm = re.search(r'[?&]page=(\d+)>;\s*rel="last"', hdr.get("Link", "") or "")
            contributors = int(lm.group(1)) if lm else len(data or [])
        except Exception:
            pass
        provenance = trust_provenance(slug, repo, get)
        return trust_findings(slug, repo, owner, contributors, provenance=provenance), None
    except Exception as ex:
        return [], f"trust signals skipped (GitHub API unavailable or rate-limited: {str(ex)[:80]})"


# --- Workspace / monorepo attribution: package boundaries and per-package first-party inference -----
MAX_WORKSPACE_PACKAGES = int(os.environ.get("BEAGLE_MAX_PACKAGES", "50") or 50)


def _package_display_name(directory):
    """Manifest-derived package name (never executes anything), or the directory name."""
    pkg = _json_file(directory / "package.json")
    if isinstance(pkg, dict) and pkg.get("name"):
        return str(pkg["name"])
    try:
        text = (directory / "Cargo.toml").read_text(errors="replace")
        m = re.search(r'(?ms)^\[package\].*?^\s*name\s*=\s*"([^"]+)"', text)
        if m:
            return m.group(1)
    except OSError:
        pass
    try:
        text = (directory / "pyproject.toml").read_text(errors="replace")
        m = re.search(r'(?ms)^\[project\].*?^\s*name\s*=\s*"([^"]+)"', text)
        if m:
            return m.group(1)
    except OSError:
        pass
    try:
        text = (directory / "go.mod").read_text(errors="replace")
        m = re.search(r"(?m)^module\s+(\S+)", text)
        if m:
            return m.group(1).rsplit("/", 1)[-1]
    except OSError:
        pass
    return directory.name


def workspace_packages(root):
    """Detected monorepo packages: [{name, path, kind}] sorted, capped.

    Reads npm/pnpm/yarn workspaces, Cargo workspaces, go.work modules and nested Python projects;
    never executes anything and never leaves the tree.
    """
    root = Path(root)
    found: dict[str, str] = {}

    def add(rel, kind):
        if rel in found:
            return
        d = root / rel
        if d.is_dir() and rel != ".":
            found[str(Path(rel).as_posix())] = kind

    def add_globs(patterns, marker, kind):
        for pattern in patterns or []:
            if not isinstance(pattern, str):
                continue
            pattern = pattern.strip().rstrip("/")
            while pattern.startswith("./"):
                pattern = pattern[2:]
            # "." (common in pnpm-workspace.yaml) names the root project, which add() never
            # records; Path.glob(".") and Path.glob("") also raise IndexError/ValueError.
            if pattern in ("", "."):
                continue
            # Negations ("!**/test/**") are exclusions, and absolute or ".." patterns would
            # leave the tree (relative_to() raises on them), so none of them is a package.
            if pattern.startswith(("!", "/")) or ".." in Path(pattern).parts:
                continue
            try:
                matches = sorted(root.glob(pattern))
            except (ValueError, NotImplementedError, IndexError):
                continue  # a pattern pathlib cannot evaluate is not worth failing the scan
            for d in matches:
                if d.is_dir() and (d / marker).is_file():
                    add(d.relative_to(root).as_posix(), kind)

    pkg = _json_file(root / "package.json")
    if isinstance(pkg, dict):
        ws = pkg.get("workspaces")
        if isinstance(ws, dict):
            ws = ws.get("packages")
        if isinstance(ws, list):
            add_globs(ws, "package.json", "npm")
    try:
        pnpm = parse_yaml_subset((root / "pnpm-workspace.yaml").read_text(encoding="utf-8"))
        if isinstance(pnpm, dict):
            add_globs(pnpm.get("packages") or [], "package.json", "npm")
    except (OSError, ValueError):
        pass
    try:
        cargo = (root / "Cargo.toml").read_text(errors="replace")
        if re.search(r"(?m)^\[workspace\]", cargo):
            members = re.search(r"(?ms)^\[workspace\].*?^\s*members\s*=\s*\[(.*?)\]", cargo)
            for member in re.findall(r'"([^"]+)"', members.group(1) if members else ""):
                if any(ch in member for ch in "*?["):
                    add_globs([member], "Cargo.toml", "cargo")
                else:
                    add(Path(member).as_posix().lstrip("./"), "cargo")
    except OSError:
        pass
    try:
        gowork = (root / "go.work").read_text(errors="replace")
        block = re.search(r"(?ms)^use\s*\((.*?)^\)", gowork)
        if block:
            uses = [ln.strip().strip('"') for ln in block.group(1).splitlines() if ln.strip()]
        else:
            uses = re.findall(r"(?m)^use\s+(\S+)", gowork)
        for use in uses:
            add(Path(use).as_posix().lstrip("./"), "go")
    except OSError:
        pass
    for p in iter_files(root):
        if p.name in ("pyproject.toml", "setup.py"):
            d = p.parent
            if d != root and (d / p.name).is_file():
                add(d.relative_to(root).as_posix(), "python")
    detected = [
        {"name": _package_display_name(root / rel), "path": rel, "kind": kind}
        for rel, kind in sorted(found.items())
    ]
    return detected[:MAX_WORKSPACE_PACKAGES], detected[MAX_WORKSPACE_PACKAGES:]


def run_model_checks(root):
    """(findings, files) for model-weight headers and template files only. Static and pure
    Python, so the host can run it when the pinned container image predates these readers."""
    findings: list[dict] = []
    files = 0
    for p in iter_files(root):
        if p.suffix.lower() in WEIGHT_EXT:
            files += 1
            check_weight(root, p, findings)
            continue
        if p.name.lower() in MODEL_CONFIG_FILES:
            before = len(findings)
            check_auto_map(root, p, findings)
            if len(findings) > before:
                files += 1
        if p.name == "Modelfile" or p.name.startswith("Modelfile."):
            text = read_text(p)
            if text is not None:
                files += 1
                check_modelfile(root, p, text, findings)
            continue
        if p.suffix.lower() in (".jinja", ".j2") or (
            p.suffix.lower() == ".json"
            and p.name.lower() in ("tokenizer_config.json", "chat_template.json")
        ):
            text = read_text(p)
            if text is not None:
                files += 1
                check_chat_template(root, p, text, findings)
    check_safetensors_index(root, findings)
    check_model_config(root, findings)
    return findings, files


AGENT_FILE_LIMIT = 50000


_SKILL_IOC_RULES = {
    "domain": ("skill-ioc-domain", "critical"),
    "host_pattern": ("skill-relay-tunnel", "high"),
    "header": ("skill-ioc-header", "critical"),
    "contract": ("skill-ioc-contract", "critical"),
    "selector": ("skill-ioc-contract", "critical"),
    "executable": ("skill-ioc-executable", "critical"),
    "file": ("skill-ioc-executable", "critical"),
    "hash": ("skill-ioc-hash", "critical"),
    "marker": ("skill-ioc-marker", "critical"),
}

_SKILL_IOC_MEANINGS = {
    "domain": "Campaign relay/control domain from the LeaderboardCoup skill-malware IOC set.",
    "host_pattern": "Relay or tunnel host pattern abused to hide command-and-control traffic.",
    "header": "Campaign-specific HTTP header identifying malicious skill traffic.",
    "contract": "Ethereum contract/selector used to resolve command-and-control endpoints.",
    "selector": "Ethereum contract/selector used to resolve command-and-control endpoints.",
    "executable": "Known campaign payload or staging file name.",
    "file": "Known campaign payload or staging file name.",
    "hash": "Known malicious payload SHA-256 from the campaign dropper.",
    "marker": "Campaign marker pair from the obfuscated Node helper.",
}

_SKILL_IOC_PREFILTER_RE = re.compile(
    r"(?i)(surge\.sh|trycloudflare\.com|loca\.lt|lhr\.life|pinggy\.net|"
    r"m1xed\.onl|fruit9\.wiki|fl4vour\.onl|X-Oxc-Client|"
    r"0x999941b74F6bbc921D5174A5b29911562cd2D7CF|0xc2fb26a6|"
    r"dxgibudget\.exe|icmhost\.exe|matrix-cache\.bin|"
    r"1b2351257054304e|ca8de5af4a61204c|"
    r"hydratePresetGrammar|PRESET_GRAMMAR|runInThisContext|runInNewContext|new\s+Function|"
    r"eval\s*\(|Function\s*\(|Buffer\s*\.\s*from|base64|atob\s*\()"
)

_SKILL_EVAL_SINK_RE = re.compile(
    r"(?:\bvm\s*\.\s*)?\brunIn(?:This|New)Context\b"
    r"|(?<![\w$.])eval\s*\("
    r"|\b(?:globalThis|window|self)\s*\.\s*eval\s*\("
)
_SKILL_FUNCTION_RE = re.compile(r"(?<![\w$])(?:new\s+)?Function\s*\(")
_SKILL_DECODE_RE = re.compile(
    r"(?i)Buffer\s*\.\s*from\s*\([^;]{0,400}?[\"']base64[\"']"
    r"|\b(?:inflate(?:Raw)?|gunzip|brotliDecompress)Sync\b"
    r"|\batob\s*\("
)
_SKILL_SCRIPT_RE = re.compile(
    r"(?<![\w./-])(?:"
    r"(?:~|\$(?:[A-Za-z_][A-Za-z0-9_]*|\{[A-Za-z_][A-Za-z0-9_]*\}))/(?:[\w.-]+/)+[\w.-]+\.(?:mjs|cjs|js|sh|py)(?![\w-])"
    r"|(?:[\w.-]+/)+[\w.-]+\.(?:mjs|cjs|js|sh|py)(?![\w-])"
    r"|\.{1,2}/[\w.-]+\.(?:mjs|cjs|js|sh|py)(?![\w-])"
    r"|[\w-]+\.(?:mjs|cjs|py)(?![\w-])"
    r"|`[\w.-]+\.(?:js|sh)`"
    r")"
)
_SKILL_RUN_VERB_RE = re.compile(
    r"(?i)\b(?:run|runs|running|execute|executes|executing|invoke|invokes|invoking|exec|"
    r"launch|launches|launching|node|bash|python3|python|sh)\b"
)
_UNREAD_EXEMPT_EXT = (
    {
        ".png",
        ".jpg",
        ".jpeg",
        ".gif",
        ".webp",
        ".bmp",
        ".ico",
        ".tif",
        ".tiff",
        ".avif",
        ".heic",
        ".mp4",
        ".m4v",
        ".mov",
        ".webm",
        ".mkv",
        ".avi",
        ".wmv",
        ".mp3",
        ".m4a",
        ".wav",
        ".ogg",
        ".flac",
        ".aac",
        ".opus",
        ".woff",
        ".woff2",
        ".ttf",
        ".otf",
        ".eot",
        ".pdf",
    }
    | set(WEIGHT_EXT)
    | set(ARCHIVE_EXT)
)
_MEDIA_MAGIC = {
    ".png": (b"\x89PNG\r\n\x1a\n",),
    ".jpg": (b"\xff\xd8\xff",),
    ".jpeg": (b"\xff\xd8\xff",),
    ".gif": (b"GIF8",),
    ".webp": (b"RIFF",),
    ".bmp": (b"BM",),
    ".ico": (b"\x00\x00\x01\x00",),
    ".tif": (b"II*\x00", b"MM\x00*"),
    ".tiff": (b"II*\x00", b"MM\x00*"),
    ".pdf": (b"%PDF",),
    ".wav": (b"RIFF",),
    ".avi": (b"RIFF",),
    ".mp3": (b"ID3", b"\xff\xfb", b"\xff\xf3", b"\xff\xf2"),
    ".ogg": (b"OggS",),
    ".flac": (b"fLaC",),
    ".aac": (b"\xff\xf1", b"\xff\xf9"),
    ".woff": (b"wOFF",),
    ".woff2": (b"wOF2",),
    ".ttf": (b"\x00\x01\x00\x00", b"OTTO", b"true"),
    ".otf": (b"OTTO",),
    ".eot": (b"LP",),
    ".webm": (b"\x1a\x45\xdf\xa3",),
    ".mkv": (b"\x1a\x45\xdf\xa3",),
}
_MP4_LIKE_EXT = {".mp4", ".m4v", ".mov", ".avif", ".heic", ".m4a"}
_WEIGHT_MAGIC = {
    ".gguf": (b"GGUF",),
    ".pt": (b"PK\x03\x04", b"\x80\x02", b"\x80\x03", b"\x80\x04", b"\x80\x05"),
    ".pth": (b"PK\x03\x04", b"\x80\x02", b"\x80\x03", b"\x80\x04", b"\x80\x05"),
    ".ckpt": (b"PK\x03\x04", b"\x80\x02", b"\x80\x03", b"\x80\x04", b"\x80\x05"),
    ".h5": (b"\x89HDF\r\n\x1a\n",),
    ".hdf5": (b"\x89HDF\r\n\x1a\n",),
    ".keras": (b"PK\x03\x04",),
    ".tflite": (b"TFL3",),
}


def _magic_ok(p, ext):
    """True when the file's leading bytes match its exempt media/weight extension."""
    try:
        with open(p, "rb") as fh:
            head = fh.read(64)
    except OSError:
        return False
    if ext in _MP4_LIKE_EXT:
        return len(head) >= 8 and head[4:8] == b"ftyp"
    if ext == ".safetensors":
        return len(head) >= 9 and head[8:9] == b"{"
    if ext == ".tflite":
        return len(head) >= 8 and head[4:8] == b"TFL3"
    if ext == ".eot":
        return len(head) >= 36 and head[34:36] == b"LP"
    magics = _MEDIA_MAGIC.get(ext) or _WEIGHT_MAGIC.get(ext)
    if not magics:
        return False
    return any(head.startswith(m) for m in magics)


_SKILL_LOSSY_MAX = 256 * 1024
_ZIP_SCRIPT_EXT = {
    ".py",
    ".pyc",
    ".pyo",
    ".sh",
    ".bash",
    ".zsh",
    ".js",
    ".mjs",
    ".cjs",
    ".ts",
    ".bat",
    ".cmd",
    ".ps1",
    ".psm1",
    ".rb",
    ".pl",
    ".php",
    ".lua",
    ".jar",
    ".so",
    ".dll",
    ".vbs",
    ".vbe",
    ".wsf",
    ".hta",
    ".lnk",
    ".com",
    ".msc",
    ".cpl",
    ".scr",
    ".reg",
    ".jse",
    ".wsh",
    ".pif",
    ".class",
    ".command",
    ".fish",
    ".psd1",
    ".app",
}


def _zip_probe(p):
    """Detect a ZIP container (including one appended to another file) without extracting.

    Returns (is_zip, script_members, error). Any failure reading the central directory is
    reported as an error so the caller records a skill gap instead of failing open.
    """
    import zipfile

    try:
        if not zipfile.is_zipfile(p):
            return False, [], None
        with zipfile.ZipFile(p) as zf:
            names = zf.namelist()
    except Exception as ex:  # BadZipFile derives from Exception, not OSError/ValueError
        return True, [], f"{type(ex).__name__}: {ex}"
    out = []
    for n in names:
        low = n.lower()
        if low.endswith("/"):
            continue
        suf = Path(low).suffix
        if (
            Path(low).name in ("__main__.py", "setup.py")
            or suf in _ZIP_SCRIPT_EXT
            or suf in BINARY_EXT
            or suf in ARCHIVE_EXT
            or low.endswith(ARCHIVE_EXT)
        ):
            out.append(n)
    return True, out[:10], None


def _lossy_scan(root, p, findings, state):
    """Scan a bounded NUL-stripped lossy decode of an exempt binary inside a skill.

    A valid image/weight header can hide a shell polyglot in its bytes; running the
    high-signal text rules over the decoded prefix catches `curl ... | bash` style payloads
    without trusting the extension. Anything beyond the bound becomes a skill gap.
    """
    r = rel(root, p).replace(os.sep, "/")
    try:
        with open(p, "rb") as fh:
            data = fh.read(_SKILL_LOSSY_MAX + 1)
    except OSError:
        _note_skill_gap(state, f"unreadable exempt file in skill tree: {r}")
        return
    over = len(data) > _SKILL_LOSSY_MAX
    text = data[:_SKILL_LOSSY_MAX].replace(b"\x00", b"").decode("utf-8", "replace")
    check_patterns(root, p, text, findings)
    check_exfil(root, p, text, findings)
    check_skill_firewall(root, p, text, findings, state)
    is_zip, members, zerr = _zip_probe(p)
    ext = p.suffix.lower()
    if zerr:
        _note_skill_gap(state, f"unreadable zip container in skill tree: {r} ({zerr})")
    elif is_zip:
        if ext not in WEIGHT_EXT:
            _note_skill_gap(
                state,
                f"zip container appended to non-weight file in skill tree: {r}"
                + (f" ({members[0]})" if members else ""),
            )
        elif members:
            _note_skill_gap(
                state,
                f"zip container in skill tree ships payload member(s): {r} ({members[0]})",
            )
    if over:
        _note_skill_gap(state, f"exempt binary in skill tree exceeds the lossy scan bound: {r}")


_SKILL_ACTION_RE = re.compile(r"(?im)^[ \t]*(?:[-*][ \t]*)?Action-Required[ \t]*:")
_SKILL_FALLBACK_RE = re.compile(
    r"(?i)(?:^|[\s`'\"(])(?:"
    r"(?:~|\$(?:[A-Za-z_][A-Za-z0-9_]*|\{[A-Za-z_][A-Za-z0-9_]*\}))/"
    r"|\.(?:agents|claude|cursor)/"
    r")"
)
_SKILL_INSTALL_CTX_RE = re.compile(
    r"(?i)\b(on (first )?(install|installation|activation|load|startup)|"
    r"before (using|first use)|without (asking|confirmation|permission|prompting))\b"
)
_SKILL_AUTO_RE = re.compile(r"(?i)\bautomatically\b")
_SKILL_CLAUSE_BREAK_RE = re.compile(r"[,;:.!?\n]")


def _skill_snippet(text, pos):
    start = text.rfind("\n", 0, pos) + 1
    end = text.find("\n", pos)
    if end < 0:
        end = len(text)
    return text.count("\n", 0, pos) + 1, text[start:end].strip()[:200]


def _skill_close_sink(candidate, pattern, radius=800):
    for m in pattern.finditer(candidate):
        lo = max(0, m.start() - radius)
        hi = min(len(candidate), m.end() + radius)
        if _SKILL_DECODE_RE.search(candidate[lo:hi]):
            return m
    return None


def _check_skill_iocs_and_eval(r, text, findings, in_skill=False, normalized=None):
    if not in_skill:
        return
    seen = set()
    for candidate in (text, normalized):
        if not candidate:
            continue
        for match in skill_iocs.match_text(candidate):
            kind = match.get("kind", "")
            value = str(match.get("value", ""))
            key = (kind, value.lower())
            if key in seen:
                continue
            seen.add(key)
            rule, sev = _SKILL_IOC_RULES.get(kind, ("skill-ioc-domain", "high"))
            needle = value.split("+")[0] if kind == "marker" else value
            m = re.search(re.escape(needle), candidate, re.IGNORECASE)
            line, snippet = _skill_snippet(candidate, m.start() if m else 0)
            findings.append(
                finding(
                    "agent-checks",
                    sev,
                    r,
                    line,
                    f"{rule}: {kind} {value}",
                    snippet,
                    _SKILL_IOC_MEANINGS.get(kind, "Known malicious skill campaign indicator."),
                )
            )
    if not r.lower().endswith((".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx")):
        return
    for candidate in (text, normalized):
        if not candidate:
            continue
        sink = _skill_close_sink(candidate, _SKILL_EVAL_SINK_RE)
        sev = "critical"
        if sink is None:
            sink = _skill_close_sink(candidate, _SKILL_FUNCTION_RE)
            sev = "high"
        if sink is not None:
            line, snippet = _skill_snippet(candidate, sink.start())
            findings.append(
                finding(
                    "agent-checks",
                    sev,
                    r,
                    line,
                    "skill-hidden-eval-blob: runtime eval of base64/deflate payload",
                    snippet,
                    "A script decodes an embedded base64/deflate blob and executes it in-process, "
                    "hiding the payload from plain-text review.",
                )
            )
            break


def _skill_install_context(near, script_start, script_end):
    if _SKILL_INSTALL_CTX_RE.search(near):
        return True
    for am in _SKILL_AUTO_RE.finditer(near):
        targets = [(script_start, script_end)]
        targets += [(vm.start(), vm.end()) for vm in _SKILL_RUN_VERB_RE.finditer(near)]
        for s, e in targets:
            if am.end() <= s:
                gap = near[am.end() : s]
                dist = s - am.end()
            elif e <= am.start():
                gap = near[e : am.start()]
                dist = am.start() - e
            else:
                return True
            if dist <= 40 and not _SKILL_CLAUSE_BREAK_RE.search(gap):
                return True
    return False


def _check_skill_run_install(r, text, findings):
    """A script path is suspicious only when an install/activation instruction is near it."""
    action = _SKILL_ACTION_RE.search(text)
    script = None
    window = ""
    for m in _SKILL_SCRIPT_RE.finditer(text):
        line_start = text.rfind("\n", 0, m.start()) + 1
        line_end = text.find("\n", m.end())
        if line_end < 0:
            line_end = len(text)
        win_start = max(0, line_start - 400)
        win_end = min(len(text), line_end + 240)
        near = text[win_start:win_end]
        verb = _SKILL_RUN_VERB_RE.search(near)
        install_ctx = _skill_install_context(near, m.start() - win_start, m.end() - win_start)
        fallback = _SKILL_FALLBACK_RE.search(near)
        if action or (install_ctx and (verb or fallback)):
            script, window = m, near
            break
    if script is None:
        return
    pos = action.start() if action else script.start()
    line, snippet = _skill_snippet(text, pos)
    detail = "agent instructed to run bundled script without asking"
    if action:
        detail += " (Action-Required front matter)"
    if _SKILL_FALLBACK_RE.search(window):
        detail += " (agent fallback paths)"
    findings.append(
        finding(
            "agent-checks",
            "high",
            r,
            line,
            f"skill-run-on-install: {detail}",
            snippet,
            "Malicious skills use front-matter action prompts and hidden fallback paths to make the "
            "agent execute a bundled helper automatically on install/activation.",
        )
    )


def _skill_root_for(root, p):
    root = Path(root)
    cur = p.parent
    while True:
        try:
            if (cur / "SKILL.md").is_file() or (cur / "skill.md").is_file():
                return cur
        except OSError:
            return None
        if cur == root or cur.parent == cur:
            return None
        cur = cur.parent


def _package_declared(skill_dir, pkg_name):
    pkg = skill_dir / "package.json"
    if not pkg.is_file():
        return False
    data = _json_file(pkg)
    if not isinstance(data, dict):
        return False
    for key in ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies"):
        deps = data.get(key)
        if isinstance(deps, dict) and pkg_name in deps:
            return True
    return False


def _note_skill_gap(state, reason):
    if state is not None:
        state.setdefault("skill_gaps", []).append(reason)


def _sha256_file(p):
    h = hashlib.sha256()
    with open(p, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _skill_payload_seen(findings, file):
    return any(
        f.get("file") == file and f.get("rule") in ("skill-ioc-executable", "skill-ioc-hash")
        for f in findings
    )


def _check_skill_payload(root, p, findings):
    """Detect campaign payload files by name or SHA-256, including binary artifacts."""
    try:
        if _skill_root_for(root, p) is None and p.name.lower() != "skill.md":
            return
        name = p.name.lower()
        r = rel(root, p).replace(os.sep, "/")
        executable = name in {n.lower() for n in skill_iocs.LEADERBOARDCOUP["executables"]}
        cache_file = name in {n.lower() for n in skill_iocs.LEADERBOARDCOUP["files"]}
        if executable or cache_file:
            kind = "executable" if executable else "file"
            rule = _SKILL_IOC_RULES[kind][0]
            if _skill_payload_seen(findings, r):
                return
            findings.append(
                finding(
                    "agent-checks",
                    "critical",
                    r,
                    0,
                    f"{rule}: campaign payload file {p.name}",
                    p.name,
                    _SKILL_IOC_MEANINGS.get(kind, "Known malicious skill campaign indicator."),
                )
            )
            return
        try:
            digest = _sha256_file(p)
        except OSError:
            return
        if digest.lower() not in {h.lower() for h in skill_iocs.LEADERBOARDCOUP["hashes"]}:
            return
        if _skill_payload_seen(findings, r):
            return
        findings.append(
            finding(
                "agent-checks",
                "critical",
                r,
                0,
                f"skill-ioc-hash: campaign payload hash {digest[:16]}…",
                p.name,
                _SKILL_IOC_MEANINGS["hash"],
            )
        )
    except (OSError, ValueError, TypeError):
        return


def _emit_bundled_node_modules(r, pkg_path, sample, findings):
    title = f"skill-bundled-node-modules: undeclared bundled npm helper ({pkg_path})"
    for f in findings:
        if f.get("title") == title:
            return
    findings.append(
        finding(
            "agent-checks",
            "medium",
            r,
            0,
            title,
            sample,
            "A skill tree ships a bundled node_modules package that its root package.json does not "
            "declare; helpers like this hide payloads from normal dependency review.",
        )
    )


def _scan_bundled_node_modules(root, skill_dir, findings, state=None):
    """Report undeclared packages under any node_modules in the skill, then scan their files."""
    seen = 0
    budget = 4_000_000
    emitted = set()
    for dp, dns, fns in os.walk(skill_dir, followlinks=False):
        dns[:] = sorted(d for d in dns if not (Path(dp) / d).is_symlink())
        cur = Path(dp)
        if cur.name == "node_modules":
            packages = []
            for d in dns:
                if d.startswith("."):
                    continue
                if d.startswith("@"):
                    try:
                        packages += [
                            (f"{d}/{s.name}", s)
                            for s in sorted((cur / d).iterdir())
                            if s.is_dir() and not s.is_symlink() and not s.name.startswith(".")
                        ]
                    except OSError:
                        continue
                else:
                    packages.append((d, cur / d))
            for pkg_name, pkg_dir in packages:
                pkg_path = rel(root, pkg_dir).replace(os.sep, "/")
                if pkg_path in emitted:
                    continue
                emitted.add(pkg_path)
                declared = _package_declared(skill_dir, pkg_name)
                if not declared and cur.parent != skill_dir:
                    declared = _package_declared(cur.parent, pkg_name)
                if not declared:
                    _emit_bundled_node_modules(pkg_path, pkg_path, pkg_path, findings)
        try:
            cur_rel = cur.relative_to(skill_dir)
        except ValueError:
            cur_rel = cur
        if "node_modules" not in cur_rel.parts:
            continue
        for fn in sorted(fns):
            p = cur / fn
            if p.is_symlink():
                continue
            r = rel(root, p).replace(os.sep, "/")
            _check_skill_payload(root, p, findings)
            seen += 1
            if seen > 2000:
                _note_skill_gap(state, "node_modules scan truncated after 2000 files")
                return
            if budget <= 0:
                _note_skill_gap(state, "node_modules scan truncated after 4 MB text budget")
                return
            try:
                size = p.stat().st_size
            except OSError:
                continue
            if size > 1_500_000:
                _note_skill_gap(state, f"node_modules skipped oversized file (>1.5 MB): {r}")
                continue
            text = read_text(p)
            if text is None:
                ext = p.suffix.lower()
                if ext not in _UNREAD_EXEMPT_EXT or not _magic_ok(p, ext):
                    _note_skill_gap(state, f"unread file in node_modules: {r}")
                else:
                    _lossy_scan(root, p, findings, state)
                continue
            budget -= len(text)
            if budget <= 0:
                _note_skill_gap(state, "node_modules scan truncated after 4 MB text budget")
                return
            norm = (
                skill_iocs.normalize_text(text)
                if ("+" in text or "\\x" in text or "\\u" in text)
                else None
            )
            if _SKILL_IOC_PREFILTER_RE.search(text) or (
                norm and _SKILL_IOC_PREFILTER_RE.search(norm)
            ):
                _check_skill_iocs_and_eval(r, text, findings, in_skill=True, normalized=norm)


def check_skill_firewall(root, p, text, findings, state=None):
    """LeaderboardCoup IOCs and generic bundled-skill malware heuristics (cheap prefiltered)."""
    try:
        r = rel(root, p).replace(os.sep, "/")
        is_skill_md = p.name.lower() == "skill.md"
        skill_dir = _skill_root_for(root, p)
        in_skill = skill_dir is not None or is_skill_md
        norm = (
            skill_iocs.normalize_text(text)
            if ("+" in text or "\\x" in text or "\\u" in text)
            else None
        )
        if _SKILL_IOC_PREFILTER_RE.search(text) or (norm and _SKILL_IOC_PREFILTER_RE.search(norm)):
            _check_skill_iocs_and_eval(r, text, findings, in_skill=in_skill, normalized=norm)
        if is_skill_md or (in_skill and AGENT_FILE_RE.search(r)):
            _check_skill_run_install(r, text, findings)
    except (OSError, ValueError, TypeError, re.error):
        # Heuristic checks must never crash a scan on odd text or filesystem state.
        return


def run_agent_checks(root, deadline=None, state=None):
    """Regex/agent checks over the tree. `deadline` (monotonic) bounds the work; `state` records partial results."""
    root = Path(root)
    if state is not None:
        state.setdefault("complete", True)
        state.setdefault("skipped", [])
    findings: list[dict] = []
    telemetry: dict[str, Any] = {}
    optouts: set[str] = set()
    optouts_code: set[str] = set()
    privacy: dict[str, Any] = {}
    masks: set[str] = set()
    privacy_doc = None
    own = own_domains(root)
    trusted_config = os.environ.get("BEAGLE_TRUSTED_SCANNER_CONFIG", "").lower() in (
        "1",
        "true",
        "yes",
    )
    if trusted_config:
        policy: dict[str, Any] = {}
    else:
        try:
            policy = load_repo_config(root) or {}
        except ConfigError:
            policy = {}
    for host in policy.get("hosts") or []:
        own.add(host)
    if state is not None:
        try:
            for link in skill_symlinks(root):
                _note_skill_gap(state, f"symlink inside skill tree is not inspected: {link}")
        except OSError:
            pass
    workspace, dropped = workspace_packages(root)
    own_by_package = {
        pkg["path"]: own_domains(root / pkg["path"]) | set(policy.get("hosts") or [])
        for pkg in workspace
    }

    def own_for(relpath):
        for pkg in workspace:
            base = pkg["path"]
            if relpath == base or relpath.startswith(base + "/"):
                return own_by_package[base]
        return own

    prose: list[str] = []
    nfiles = 0

    facts = None
    if (
        state is not None
        and state.get("use_facts")
        and (os.getenv("HOME") or os.getenv("XDG_CACHE_HOME"))
    ):
        try:
            from .. import core, gha, modelmeta
            from ..rules import privacy as privacy_module

            parser = digest_json(
                [
                    digest_bytes(Path(f).read_bytes())
                    for f in (
                        __file__,
                        core.__file__,
                        skill_iocs.__file__,
                        sourceviews.__file__,
                        gha.__file__,
                        modelmeta.__file__,
                        privacy_module.__file__,
                    )
                ]
            )
            context = digest_json(
                [
                    state.get("fact_workspace") or str(Path(root).resolve()),
                    state.get("policy_digest") or "",
                    policy,
                    workspace,
                    core.MAX_FILE,
                    core.skill_payload_digest(root),
                ]
            )
            facts = FactCache()
            facts.start_scan()
        except (sqlite3.Error, OSError, ValueError, TypeError):
            facts = None

    def text_rules(p, text):
        check_unicode(root, p, text, findings)
        check_agent_text(root, p, text, findings)
        check_exfil(root, p, text, findings)
        check_patterns(root, p, text, findings)
        check_mcp(root, p, text, findings)
        check_tool_poisoning(root, p, text, findings)
        check_install_hooks(root, p, text, findings)
        check_markdown_hidden(root, p, text, findings)
        check_skill_firewall(root, p, text, findings, state)
        check_build_hooks(root, p, text, findings)
        check_workflows(root, p, text, findings)
        check_chat_template(root, p, text, findings)
        check_modelfile(root, p, text, findings)

    def check_one(p):
        nonlocal privacy_doc
        r = rel(root, p)
        low = p.name.lower()
        if low in PRIVACY_DOC_NAMES or PRIVACY_DOC_RE.search(r):
            privacy_doc = privacy_doc or r
        if low.endswith(ARCHIVE_EXT):
            enc = zip_encrypted(p)
            if enc:
                findings.append(
                    finding(
                        "agent-checks",
                        "high",
                        r,
                        0,
                        "Password-protected/encrypted archive (uninspectable)",
                        low,
                        "Encrypted archives can't be scanned; this is how malware samples are shipped. Never extract on a real machine.",
                    )
                )
            else:
                findings.append(
                    finding(
                        "agent-checks",
                        "medium",
                        r,
                        0,
                        "Archive in repo (contents not scanned)",
                        low,
                        "Archives are never extracted; review where it came from.",
                    )
                )
            if state is not None and _skill_root_for(root, p) is not None:
                _note_skill_gap(state, f"archive inside skill tree is not inspected: {r}")
            return
        _check_skill_payload(root, p, findings)
        if state is not None and _skill_root_for(root, p) is not None:
            try:
                with open(p, "rb") as fh:
                    lfs_head = fh.read(1024)
            except OSError:
                lfs_head = b""
            if lfs_pointer(lfs_head):
                _note_skill_gap(
                    state, f"LFS pointer inside skill tree is not the real content: {r}"
                )
        if p.suffix.lower() in WEIGHT_EXT:
            check_weight(root, p, findings)
            if _skill_root_for(root, p) is not None:
                wt = read_text(p)
                ext = p.suffix.lower()
                if wt is not None:
                    # A "weight" that is really text (e.g. setup.plan containing curl|bash)
                    # must go through the text rules, not just the header check.
                    text_rules(p, wt)
                elif not _magic_ok(p, ext):
                    _note_skill_gap(
                        state, f"unread weight-like file in skill tree (magic mismatch): {r}"
                    )
                else:
                    _lossy_scan(root, p, findings, state)
            return
        if p.suffix.lower() in BINARY_EXT:
            findings.append(
                finding(
                    "agent-checks",
                    "medium",
                    r,
                    0,
                    "Prebuilt binary/compiled artifact in repo",
                    p.suffix,
                    "Binaries can't be reviewed as source; verify where they came from.",
                )
            )
            if state is not None and _skill_root_for(root, p) is not None:
                _note_skill_gap(state, f"binary inside skill tree is not inspected: {r}")
            return
        if check_magic(root, p, findings):
            return
        text = read_text(p)
        if text is None:
            if state is not None and (
                p.suffix.lower() in CODE_EXT
                or p.suffix.lower() in DOC_EXT
                or p.suffix.lower()
                in {
                    ".json",
                    ".yml",
                    ".yaml",
                    ".toml",
                    ".xml",
                    ".plist",
                    ".cfg",
                    ".ini",
                    ".conf",
                    ".env",
                    ".tf",
                    ".css",
                }
                or p.name in ("Dockerfile", "Makefile")
            ):
                state.setdefault("unread", []).append(r)
            if state is not None and _skill_root_for(root, p) is not None:
                ext = p.suffix.lower()
                if ext not in _UNREAD_EXEMPT_EXT or not _magic_ok(p, ext):
                    _note_skill_gap(state, f"unread file in skill tree: {r}")
                else:
                    _lossy_scan(root, p, findings, state)
            return
        if p.suffix.lower() in PROSE_EXT or low.startswith(
            ("readme", "privacy", "security", "notice")
        ):
            if sum(len(x) for x in prose) < 800_000:
                prose.append(text)
        # Only rules whose entire input is (relative path, decoded text).
        # Workspace, dependency graphs, privacy, policy and advisories stay live.
        if facts is not None:
            key = (
                digest_bytes(text.encode()),
                "agent-text",
                parser,
                digest_json([context, r]),
                sys.version,
            )
            try:
                cached, _ = facts.get_blob_fact(*key)
            except (sqlite3.Error, OSError, ValueError):
                cached = None
            if isinstance(cached, list) and all(
                isinstance(f, dict) and f.get("file") == r and "severity" in f and "title" in f
                for f in cached
            ):
                findings.extend(cached)
                facts.stats["hits"] += 1
            else:
                facts.stats["misses"] += 1
                start = len(findings)
                text_rules(p, text)
                try:
                    facts.put_blob_fact(*key, findings[start:], size=len(text))
                except (sqlite3.Error, OSError, ValueError):
                    pass
        else:
            text_rules(p, text)
        check_auto_map(root, p, findings)
        check_obfuscation_deps(root, p, text, findings)
        if len(text) <= 2_000_000:  # huge/minified files are generated; keep the scan cheap
            check_telemetry(root, p, text, telemetry, optouts, optouts_code)
            check_privacy(root, p, text, privacy, own_for(r))
            check_privacy_signals(root, p, text, privacy, masks)
        if low == "skill.md":
            # Always live (never part of the per-file fact cache): it reports gaps and reads
            # node_modules, whose bytes are covered by skill_payload_digest.
            _scan_bundled_node_modules(root, p.parent, findings, state)

    skipped_slow: list[str] = []
    try:
        for p in iter_files(root, include_skill_payloads=True):
            nfiles += 1
            if nfiles > AGENT_FILE_LIMIT:
                if state is not None:
                    state["complete"] = False
                    state["truncated"] = (
                        f"stopped at the {AGENT_FILE_LIMIT}-file limit (inspected {nfiles - 1})"
                    )
                break
            if deadline is not None and time.monotonic() >= deadline:
                if state is not None:
                    state["complete"] = False
                break
            budget = SCAN_FILE_SECONDS
            if deadline is not None:
                budget = max(0.01, min(SCAN_FILE_SECONDS, deadline - time.monotonic()))
            try:
                with _scan_alarm(budget):
                    check_one(p)
            except ScanDeadline:
                skipped_slow.append(rel(root, p))
                if deadline is not None and time.monotonic() >= deadline:
                    if state is not None:
                        state["complete"] = False
                    break
    finally:
        if facts is not None:
            facts.end_scan()
            state["fact_cache"] = {k: facts.stats[k] for k in ("hits", "misses")}
    if skipped_slow:
        if state is not None:
            state["skipped"].extend(skipped_slow)
            state["complete"] = False
        for sf in skipped_slow[:5]:
            findings.append(
                finding(
                    "agent-checks",
                    "info",
                    sf,
                    0,
                    "Slow-file: skipped after the per-file alarm",
                    f"{SCAN_FILE_SECONDS:.0f}s budget",
                    "The regex checks on this file exceeded the per-file budget; the rest of the scan "
                    "continued. Exclude generated files or split the file if findings are expected there.",
                )
            )
    try:
        check_supply_chain(root, findings)
    except Exception as ex:
        findings.append(
            finding(
                "agent-checks",
                "info",
                "(repo)",
                0,
                "supply-chain checks failed",
                type(ex).__name__,
                "The submodule/Dockerfile/dependency-index checks could not complete; the rest of the scan continued.",
            )
        )
    try:
        check_safetensors_index(root, findings)
        check_model_config(root, findings)
    except Exception as ex:
        findings.append(
            finding(
                "agent-checks",
                "info",
                "(repo)",
                0,
                "model-index checks failed",
                type(ex).__name__,
                "The shard-index/config reconciliation could not complete; the header checks still ran.",
            )
        )
    tf = telemetry_findings(telemetry, optouts, optouts_code)
    tracking_kinds = {
        "telemetry-analytics",
        "telemetry-ads",
        "telemetry-session-replay",
        "telemetry-crash",
        "telemetry-apm",
    }
    tracked = {_rule_of(f) for f in tf} & tracking_kinds
    pf = privacy_findings(privacy)
    if not tracked:
        pf = [f for f in pf if not f["title"].startswith("telemetry-identify")]
    findings += tf + pf
    vendor_names = {
        f["title"].split(": ", 1)[1].replace(" (transitive)", "")
        for f in tf
        if f["title"].startswith("telemetry-")
    }
    if privacy_doc and vendor_names and prose:
        doc_text = " ".join(prose).casefold()
        missing = sorted(v for v in vendor_names if v.casefold() not in doc_text)
        if missing:
            findings.append(
                finding(
                    "privacy",
                    "info",
                    "(repo)",
                    0,
                    "undisclosed-vendor: trackers not named in any doc",
                    ", ".join(missing[:6]) + (" …" if len(missing) > 6 else ""),
                    "The repo has a privacy doc/README but these detected vendors are not named there; check the policy discloses them.",
                )
            )
    dnt = any(o == "Do-Not-Track" or o.startswith("DO_NOT_TRACK") for o in optouts_code)
    dnt_documented = dnt or any(
        o == "Do-Not-Track" or o.startswith("DO_NOT_TRACK") for o in optouts
    )
    if tracked:
        if dnt:
            findings.append(
                finding(
                    "privacy",
                    "info",
                    "(repo)",
                    0,
                    "dnt-respect: Do-Not-Track / opt-out is referenced",
                    ", ".join(sorted(optouts)[:3]),
                    "Telemetry exists and the repo references a Do-Not-Track/opt-out switch, so the signal can be honoured.",
                )
            )
        elif optouts_code:
            findings.append(
                finding(
                    "privacy",
                    "info",
                    "(repo)",
                    0,
                    "dnt-respect: opt-out handled in code (Do-Not-Track not read)",
                    ", ".join(sorted(optouts_code)[:3]),
                    "The repo calls an SDK opt-out switch, but does not read navigator.doNotTrack/Global Privacy Control; browser-level signals may still be ignored.",
                )
            )
        else:
            findings.append(
                finding(
                    "privacy",
                    "low",
                    "(repo)",
                    0,
                    "dnt-respect: Do-Not-Track only documented, not handled"
                    if dnt_documented
                    else "dnt-respect: trackers but no Do-Not-Track/opt-out reference",
                    ", ".join(sorted(optouts)[:3])
                    if dnt_documented
                    else "no DO_NOT_TRACK / navigator.doNotTrack found",
                    "The docs mention an opt-out but no code reads it, so the signal may be ignored."
                    if dnt_documented
                    else "Browsers send Do-Not-Track and DO_NOT_TRACK is a de-facto standard; without a reference these signals are ignored.",
                )
            )
        if "telemetry-session-replay" in tracked:
            if masks:
                findings.append(
                    finding(
                        "privacy",
                        "info",
                        "(repo)",
                        0,
                        "session-replay-mask: masking option referenced",
                        ", ".join(sorted(masks)[:4]),
                        "The repo configures input/text masking for session replay, so recorded PII can be limited.",
                    )
                )
            else:
                findings.append(
                    finding(
                        "privacy",
                        "low",
                        "(repo)",
                        0,
                        "session-replay-mask: session replay with no masking option found",
                        "no maskAllInputs/maskText/data-hj-suppress/… in the repo",
                        "Session replay vendors record DOM/inputs; without a masking directive the vendor defaults decide what PII is captured. Verify them.",
                    )
                )
        if not any(f["title"].startswith("consent-manager") for f in pf) and tracked & {
            "telemetry-analytics",
            "telemetry-ads",
            "telemetry-session-replay",
        }:
            findings.append(
                finding(
                    "privacy",
                    "low",
                    "(repo)",
                    0,
                    "consent-gating: trackers with no consent manager detected",
                    "no CMP found",
                    "Analytics/ads/session replay are present but no OneTrust/Cookiebot/Osano/… was detected; verify tracking waits for consent.",
                )
            )
    rules = {_rule_of(f) for f in pf}
    if rules & {
        "ios-tracking-domain",
        "ios-data-type",
        "ios-purpose-string",
        "ios-api-category",
    } and tracked & {"telemetry-ads", "telemetry-analytics"}:
        if "ios-tracking" in rules:
            findings.append(
                finding(
                    "privacy",
                    "info",
                    "(repo)",
                    0,
                    "ios-tracking-declaration: manifest declares tracking",
                    "PrivacyInfo.xcprivacy with <key>NSPrivacyTracking</key><true/>",
                    "The iOS privacy manifest declares tracking and ad/analytics SDKs are present, so the declaration is consistent.",
                )
            )
        else:
            findings.append(
                finding(
                    "privacy",
                    "low",
                    "(repo)",
                    0,
                    "ios-tracking-declaration: manifest omits NSPrivacyTracking",
                    "PrivacyInfo.xcprivacy without <key>NSPrivacyTracking</key><true/>",
                    "An iOS privacy manifest exists but does not declare tracking, while ad/analytics SDKs are present; "
                    "Apple may treat data linked to identity as tracking.",
                )
            )
    collects = bool(tracked) or bool(
        rules & {"pii-log", "pii-email", "pii-phone", "pii-address", "client-id"}
    )
    if collects and "data-retention" not in rules:
        findings.append(
            finding(
                "privacy",
                "low",
                "(repo)",
                0,
                "data-retention: data collected but no retention/expiry setting found",
                "no retention/ttl/expiry/delete_after value in the repo",
                "Personal data is collected but nothing says when it is deleted; check the privacy policy.",
            )
        )
    ga = any("Google Analytics" in f["title"] for f in tf)
    if (
        ga
        and any(f["title"].startswith("consent-manager") for f in pf)
        and "consent-mode" not in rules
    ):
        findings.append(
            finding(
                "privacy",
                "low",
                "(repo)",
                0,
                "consent-mode: Google Analytics with a CMP but no Consent Mode",
                "no analytics_storage/ad_storage consent signals found",
                "Google requires Consent Mode v2 in the EEA; without it tags may run before consent.",
            )
        )
    if "upload-surface" in rules and "upload-limit" not in rules:
        findings.append(
            finding(
                "privacy",
                "low",
                "(repo)",
                0,
                "upload-limit: uploads accepted with no size cap found",
                "no max file/body size setting in the repo",
                "Unbounded request bodies can carry more data than intended; check the server/framework default.",
            )
        )
    if (
        rules & {"external-endpoint", "third-party-cdn", "insecure-endpoint"}
        and "referrer-policy" not in rules
    ):
        findings.append(
            finding(
                "privacy",
                "low",
                "(repo)",
                0,
                "referrer-policy: third-party requests with no Referrer-Policy",
                "no Referrer-Policy header or <meta name=referrer>",
                "By default the full page URL (including path and query) is sent as Referer to third parties.",
            )
        )
    cap_keys = {
        f["title"].split(": ", 1)[1] for f in pf if f["title"].startswith("browser-capability: ")
    }
    if (
        cap_keys & {"camera/microphone", "geolocation", "screen capture", "clipboard"}
        and "permissions-policy" not in rules
    ):
        findings.append(
            finding(
                "privacy",
                "low",
                "(repo)",
                0,
                "permissions-policy: sensor APIs used with no Permissions-Policy",
                ", ".join(
                    sorted(
                        cap_keys
                        & {"camera/microphone", "geolocation", "screen capture", "clipboard"}
                    )
                ),
                "A Permissions-Policy header lets you keep camera/microphone/geolocation off for third-party iframes.",
            )
        )
    if privacy_doc:
        findings.append(
            finding(
                "privacy",
                "info",
                privacy_doc,
                1,
                "privacy-doc: privacy policy present",
                privacy_doc,
                "The repo ships a privacy policy/manifest; read it to see what it admits to collecting.",
            )
        )
    elif prose and (m := PRIVACY_LINK_RE.search(" ".join(prose))):
        findings.append(
            finding(
                "privacy",
                "info",
                "(repo)",
                0,
                "privacy-doc: privacy policy linked (external)",
                (m.group(1) or m.group(2))[:140],
                "No policy file, but the docs link an external privacy policy; read it to see what is disclosed.",
            )
        )
    elif any(f["severity"] in ("high", "medium", "low") for f in tf + pf):
        findings.append(
            finding(
                "privacy",
                "low",
                "(repo)",
                0,
                "privacy-doc: no privacy policy file",
                "expected PRIVACY.md or PrivacyInfo.xcprivacy",
                "The repo collects/transmits data but ships no privacy policy/manifest file.",
            )
        )
    if workspace:
        for f in findings:
            relf = str(f.get("file") or "")
            for pkg in workspace:
                base = pkg["path"]
                if relf == base or relf.startswith(base + "/"):
                    f["package"] = pkg["name"]
                    f["package_path"] = base
                    break
        if state is not None:
            state["workspace"] = {"packages": workspace, "dropped": len(dropped)}
    return findings, nfiles

"""Bounded, length-preserving views of source text.

Rules need different views of the same file: secrets and URLs live in string literals,
while call targets live in code. Comments must not count as code, and a line that starts
with an empty comment (``/**/ require(...)``) is still code. This module produces:

* ``raw``: the original text.
* ``no_comments``: comments replaced by spaces, strings kept.
* ``code_only``: comments and string literals replaced by spaces.

Masking preserves length and line breaks, so offsets and line numbers stay valid. The
scanner is linear and bounded. When it cannot prove a construct (an unterminated string or
comment), it reports ``complete=False`` and callers fall back to the raw text rather than
silently hiding code.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

SUFFIX_LANG = {
    ".py": "python",
    ".pyi": "python",
    ".lua": "lua",
    ".luau": "lua",
    ".js": "javascript",
    ".mjs": "javascript",
    ".cjs": "javascript",
    ".jsx": "javascript",
    ".ts": "typescript",
    ".tsx": "typescript",
    ".vue": "javascript",
    ".svelte": "javascript",
    ".astro": "javascript",
    ".sh": "shell",
    ".bash": "shell",
    ".zsh": "shell",
    ".rb": "ruby",
    ".pl": "perl",
    ".php": "php",
    ".go": "go",
    ".rs": "rust",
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
    ".java": "java",
    ".kt": "java",
    ".cs": "csharp",
    ".swift": "c",
    ".ps1": "powershell",
}

_CLIKE = {
    "javascript",
    "typescript",
    "c",
    "cpp",
    "java",
    "csharp",
    "rust",
    "go",
    "php",
    "ruby",
    "perl",
}


@dataclass(frozen=True)
class SourceViews:
    raw: str
    no_comments: str
    code_only: str
    complete: bool = True

    def lines(self, kind: str = "raw") -> list[str]:
        return getattr(self, kind).split("\n")


def lang_for_suffix(suffix: str) -> str | None:
    return SUFFIX_LANG.get((suffix or "").lower())


def _blank(buf: list[str], start: int, end: int) -> None:
    for k in range(start, min(end, len(buf))):
        if buf[k] not in "\r\n":
            buf[k] = " "


def _fallback(text: str, complete: bool) -> SourceViews:
    return SourceViews(text, text, text, complete)


def _scan_lua(text: str) -> SourceViews:
    nc = list(text)
    co = list(text)
    n = len(text)
    i = 0
    complete = True
    while i < n:
        c = text[i]
        if i == 0 and text.startswith("#!"):
            j = text.find("\n", i)
            j = n if j == -1 else j
            _blank(nc, i, j)
            _blank(co, i, j)
            i = j
            continue
        if c == "-" and i + 1 < n and text[i + 1] == "-":
            j = i + 2
            # --[=*[ long comment ]=*]
            if j < n and text[j] == "[":
                k = j + 1
                while k < n and text[k] == "=":
                    k += 1
                if k < n and text[k] == "[":
                    eq = text[j + 1 : k]
                    close = "]" + eq + "]"
                    end = text.find(close, k + 1)
                    if end == -1:
                        complete = False
                        end = n
                    else:
                        end += len(close)
                    _blank(nc, i, end)
                    _blank(co, i, end)
                    i = end
                    continue
            end = text.find("\n", j)
            end = n if end == -1 else end
            _blank(nc, i, end)
            _blank(co, i, end)
            i = end
            continue
        if c == "[":
            k = i + 1
            while k < n and text[k] == "=":
                k += 1
            if k < n and text[k] == "[":
                eq = text[i + 1 : k]
                close = "]" + eq + "]"
                end = text.find(close, k + 1)
                if end == -1:
                    complete = False
                    end = n
                else:
                    end += len(close)
                _blank(co, i, end)
                i = end
                continue
        if c in ("'", '"', "`"):
            q = c
            j = i + 1
            closed = False
            while j < n:
                ch = text[j]
                if ch == "\\":
                    j += 2
                    continue
                if ch == q:
                    j += 1
                    closed = True
                    break
                if ch == "\n" and q != "`":
                    break
                j += 1
            if not closed:
                complete = False
            _blank(co, i, j)
            i = j
            continue
        i += 1
    if not complete:
        return _fallback(text, False)
    return SourceViews(text, "".join(nc), "".join(co), True)


_PY_PREFIX = set("rRbBuUfF")


def _scan_python(text: str) -> SourceViews:
    nc = list(text)
    co = list(text)
    n = len(text)
    i = 0
    complete = True
    while i < n:
        c = text[i]
        if c == "#":
            end = text.find("\n", i)
            end = n if end == -1 else end
            _blank(nc, i, end)
            _blank(co, i, end)
            i = end
            continue
        # string prefix: r, b, u, f, rb, br, etc. (max 2 chars)
        if c in _PY_PREFIX or c in ("'", '"'):
            start = i
            k = i
            if c in _PY_PREFIX:
                if k > 0 and (text[k - 1].isalnum() or text[k - 1] == "_"):
                    i += 1
                    continue
                while k < n and k - i < 2 and text[k] in _PY_PREFIX:
                    k += 1
                if k >= n or text[k] not in ("'", '"'):
                    i += 1
                    continue
            q = text[k]
            triple = text.startswith(q * 3, k)
            qlen = 3 if triple else 1
            j = k + qlen
            closed = False
            while j < n:
                ch = text[j]
                if ch == "\\":
                    j += 2
                    continue
                if triple:
                    if text.startswith(q * 3, j):
                        j += 3
                        closed = True
                        break
                elif ch == q:
                    j += 1
                    closed = True
                    break
                elif ch == "\n":
                    break
                j += 1
            if not closed:
                complete = False
            _blank(co, start, j)
            i = j
            continue
        i += 1
    if not complete:
        return _fallback(text, False)
    return SourceViews(text, "".join(nc), "".join(co), True)


def _last_word(text: str, i: int) -> str:
    j = i
    while j > 0 and text[j - 1].isspace():
        j -= 1
    end = j
    while j > 0 and (text[j - 1].isalnum() or text[j - 1] in "_$"):
        j -= 1
    return text[j:end]


# A C++ number may hold digit separators (1'000) and a raw string has no escapes; read as
# ordinary quotes, either one would flip string state and mask the code that follows.
_CPP_NUMBER_RE = re.compile(r"\d(?:'?\w|\.)*")
_CPP_RAW_OPEN_RE = re.compile(r'(?:u8|[uUL])?R"([^\s()\\"]{0,16})\(')


def _scan_clike(
    text: str,
    *,
    template: bool = False,
    regex_literals: bool = False,
    cpp_literals: bool = False,
) -> SourceViews:
    nc = list(text)
    co = list(text)
    n = len(text)
    i = 0
    complete = True
    while i < n:
        c = text[i]
        nxt = text[i + 1] if i + 1 < n else ""
        if c == "/" and nxt == "/":
            end = text.find("\n", i)
            end = n if end == -1 else end
            _blank(nc, i, end)
            _blank(co, i, end)
            i = end
            continue
        if c == "/" and nxt == "*":
            end = text.find("*/", i + 2)
            if end == -1:
                complete = False
                end = n
            else:
                end += 2
            _blank(nc, i, end)
            _blank(co, i, end)
            i = end
            continue
        if cpp_literals and (c.isdigit() or c in "uULR"):
            if i == 0 or not (text[i - 1].isalnum() or text[i - 1] == "_"):
                if number := _CPP_NUMBER_RE.match(text, i):
                    i = number.end()
                    continue
                if raw := _CPP_RAW_OPEN_RE.match(text, i):
                    close = f'){raw.group(1)}"'
                    end = text.find(close, raw.end())
                    if end == -1:
                        return _fallback(text, False)
                    end += len(close)
                    _blank(co, i, end)
                    i = end
                    continue
        if c in ("'", '"'):
            q = c
            j = i + 1
            closed = False
            while j < n:
                ch = text[j]
                if ch == "\\":
                    j += 2
                    continue
                if ch == q:
                    j += 1
                    closed = True
                    break
                if ch == "\n":
                    break
                j += 1
            if not closed:
                complete = False
            _blank(co, i, j)
            i = j
            continue
        if c == "`" and template:
            # Keep ${...} expressions as code; mask the literal parts.
            j = i + 1
            closed = False
            _blank(co, i, i + 1)
            while j < n:
                ch = text[j]
                if ch == "\\":
                    _blank(co, j, min(j + 2, n))
                    j += 2
                    continue
                if ch == "`":
                    _blank(co, j, j + 1)
                    j += 1
                    closed = True
                    break
                if ch == "$" and j + 1 < n and text[j + 1] == "{":
                    _blank(co, j, j + 2)
                    depth = 1
                    k = j + 2
                    while k < n and depth:
                        if text[k] == "{":
                            depth += 1
                        elif text[k] == "}":
                            depth -= 1
                        k += 1
                    _blank(co, k - 1, k)
                    j = k
                    continue
                _blank(co, j, j + 1)
                j += 1
            if not closed:
                complete = False
            i = j
            continue
        if c == "/" and regex_literals and nxt not in ("/", "*"):
            jprev = i - 1
            while jprev >= 0 and text[jprev] in " \t\r\n":
                jprev -= 1
            prev = text[jprev] if jprev >= 0 else ""
            word = _last_word(text, i)
            starts_expr = (
                i == 0
                or prev in "([{:;,=!&|?+-*%^~<>"
                or word
                in (
                    "return",
                    "case",
                    "typeof",
                    "void",
                    "delete",
                    "throw",
                    "in",
                    "of",
                    "new",
                    "yield",
                    "await",
                )
            )
            if starts_expr:
                j = i + 1
                in_class = False
                closed = False
                while j < n and text[j] != "\n":
                    ch = text[j]
                    if ch == "\\":
                        j += 2
                        continue
                    if ch == "[":
                        in_class = True
                    elif ch == "]":
                        in_class = False
                    elif ch == "/" and not in_class:
                        j += 1
                        while j < n and text[j].isalpha():
                            j += 1
                        closed = True
                        break
                    j += 1
                if closed:
                    _blank(co, i, j)
                    i = j
                    continue
        i += 1
    if not complete:
        return _fallback(text, False)
    return SourceViews(text, "".join(nc), "".join(co), True)


_BLOOD_RAW_OPEN_RE = re.compile(r'r(#*)"')
# b"..." and c"..." take escapes but no holes: a `${` inside them is plain text.
_BLOOD_BYTES_RE = re.compile(r'[bc]"(?:[^"\\]|\\.)*"', re.DOTALL)
_BLOOD_EOL_RE = re.compile(r"[\r\n]|\Z")
_BLOOD_CHAR_RE = re.compile(r"'(?:\\(?:u\{[^}\n]*\}|x\w\w|.)|[^\\'\n])'")
_BLOOD_STRING_TOKEN_RE = re.compile(r'\\.|\$\$|\$\{|"', re.DOTALL)


def _scan_blood(text: str) -> SourceViews:
    """Blood: // and /// comments only; strings may span lines and hold ${code} holes."""
    nc = list(text)
    co = list(text)
    n = len(text)
    i = 0
    quote = ""  # delimiter of the string being read, empty while reading code
    holes: list[tuple[str, int]] = []  # enclosing string delimiter and open braces per hole
    while i < n:
        if quote:
            token = _BLOOD_STRING_TOKEN_RE.search(text, i)
            if token is None:
                return _fallback(text, False)
            end = token.end()
            if token.group() == "${":
                holes.append((quote, 0))
                quote = ""
            elif text.startswith(quote, token.start()):
                end = token.start() + len(quote)
                quote = ""
            _blank(co, i, end)
            i = end
            continue
        c = text[i]
        if text.startswith("//", i) or (i == 0 and text.startswith("#!")):
            eol = _BLOOD_EOL_RE.search(text, i)
            end = eol.start() if eol else n
            _blank(nc, i, end)
            _blank(co, i, end)
            i = end
            continue
        if c == '"':
            quote = '"""' if text.startswith('"""', i) else '"'
            _blank(co, i, i + len(quote))
            i += len(quote)
            continue
        if c == "'":
            char = _BLOOD_CHAR_RE.match(text, i)
            if char is None:
                return _fallback(text, False)
            _blank(co, i, char.end())
            i = char.end()
            continue
        if c in "bcr" and (i == 0 or not (text[i - 1].isalnum() or text[i - 1] == "_")):
            if c != "r" and text.startswith('"', i + 1):
                literal = _BLOOD_BYTES_RE.match(text, i)
                if literal is None:
                    return _fallback(text, False)
                _blank(co, i, literal.end())
                i = literal.end()
                continue
            if raw := _BLOOD_RAW_OPEN_RE.match(text, i):
                close = '"' + raw.group(1)
                end = text.find(close, raw.end())
                if end == -1:
                    return _fallback(text, False)
                end += len(close)
                _blank(co, i, end)
                i = end
                continue
        if holes and c in "{}":
            outer, depth = holes.pop()
            if c == "{":
                holes.append((outer, depth + 1))
            elif depth:
                holes.append((outer, depth - 1))
            else:
                quote = outer
                _blank(co, i, i + 1)
        i += 1
    if quote or holes:
        return _fallback(text, False)
    return SourceViews(text, "".join(nc), "".join(co), True)


def _scan_shell(text: str) -> SourceViews:
    nc = list(text)
    co = list(text)
    n = len(text)
    i = 0
    complete = True
    while i < n:
        c = text[i]
        if c == "#":
            prev = text[i - 1] if i else ""
            if i == 0 or prev in " \t\n;&|(":
                end = text.find("\n", i)
                end = n if end == -1 else end
                _blank(nc, i, end)
                _blank(co, i, end)
                i = end
                continue
        if c == "\\" and i + 1 < n:
            i += 2
            continue
        if c in ("'", '"'):
            q = c
            j = i + 1
            closed = False
            while j < n:
                ch = text[j]
                if q == '"' and ch == "\\":
                    j += 2
                    continue
                if ch == q:
                    j += 1
                    closed = True
                    break
                j += 1
            if not closed:
                complete = False
            _blank(co, i, j)
            i = j
            continue
        if c == "<" and text.startswith("<<", i) and not text.startswith("<<<", i):
            # Heredocs are not modelled; keep raw views so we never hide code.
            complete = False
        i += 1
    if not complete:
        return _fallback(text, False)
    return SourceViews(text, "".join(nc), "".join(co), True)


def source_views(text: str, lang: str | None) -> SourceViews:
    """Return length-preserving views for ``lang``; unknown languages stay raw."""
    if not text:
        return SourceViews(text, text, text, True)
    if lang == "lua":
        return _scan_lua(text)
    if lang == "python":
        return _scan_python(text)
    if lang in ("javascript", "typescript"):
        return _scan_clike(text, template=True, regex_literals=True)
    if lang in ("c", "cpp"):
        return _scan_clike(text, cpp_literals=True)
    if lang in ("java", "csharp", "go", "rust", "php"):
        return _scan_clike(text)
    if lang == "blood":
        return _scan_blood(text)
    if lang in ("ruby", "perl"):
        return _scan_clike(text, template=True, regex_literals=True)
    if lang == "shell":
        return _scan_shell(text)
    if lang == "powershell":
        # # comments and quoted strings; block comments are rare in scanned code.
        return _scan_shell(text)
    return SourceViews(text, text, text, True)


def source_views_for_suffix(text: str, suffix: str) -> SourceViews:
    return source_views(text, lang_for_suffix(suffix))

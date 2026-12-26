#!/usr/bin/env python3
"""Frozen shim contract tests (repobeagle.shim_contracts).

Offline unit tests for the token protocol, the frozen disposition table, the shim
manifest and the shared path/environment helpers.
"""

import json
import os
import shlex
import stat
import sys
import tempfile
from contextlib import contextmanager
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from repobeagle import shim_contracts as sc

fail = 0


def check(name, ok, detail=""):
    global fail
    print(("PASS " if ok else "FAIL ") + name + (f" — {detail}" if detail and not ok else ""))
    if not ok:
        fail = 1


@contextmanager
def env_vars(**updates):
    """Temporarily set (str) or remove (None) environment variables."""
    saved = {}
    for key, value in updates.items():
        saved[key] = os.environ.get(key)
        if value is None:
            os.environ.pop(key, None)
        else:
            os.environ[key] = value
    try:
        yield
    finally:
        for key, value in saved.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value


def raises_value_error(fn):
    try:
        fn()
    except ValueError:
        return True
    return False


def assess(outcome, **kw):
    kw.setdefault("reason", "why")
    kw.setdefault("next_step", "do this")
    kw.setdefault("subject_digest", "sha256:abc")
    return sc.Assessment(outcome=outcome, **kw)


def make_manifest():
    return sc.ShimManifest(
        created_at=10.0,
        updated_at=11.0,
        strict=True,
        shim_dir="/tmp/x/bin",
        env_sh="/tmp/x/env.sh",
        state_root="/tmp/x",
        shims={"npm": "/usr/bin/npm", "git": "/usr/bin/git"},
        shells=[{"shell": "bash", "path": "/home/u/.bashrc", "block_sha256": "abc"}],
        hooks={"clients": [{"client": "claude", "installed": True}], "profile": "balanced"},
        client=["claude"],
    )


def test_constants():
    check("schema version", sc.SCHEMA_VERSION == 1)
    check(
        "schemas",
        (sc.MANIFEST_SCHEMA, sc.CHECK_SCHEMA, sc.STATUS_SCHEMA)
        == ("repobeagle-shim-manifest", "repobeagle-shim-check", "repobeagle-protection"),
    )
    check(
        "exit codes",
        (sc.EXIT_ALLOW, sc.EXIT_REVIEW, sc.EXIT_BLOCK, sc.EXIT_INSUFFICIENT, sc.EXIT_ERROR)
        == (0, 1, 2, 3, 4),
    )
    check("hold codes", sc.HOLD_CODES == frozenset({1, 2, 3, 4}))
    check("outcomes", sc.OUTCOMES == ("ALLOW", "REVIEW", "BLOCK", "INSUFFICIENT", "ERROR"))
    check("token kinds", sc.TOKEN_KINDS == ("proceed", "pin", "verify", "skip", "hold"))
    check(
        "env names",
        (sc.ENV_STATE, sc.ENV_APPROVE, sc.ENV_STRICT, sc.ENV_CI)
        == ("BEAGLE_STATE_HOME", "BEAGLE_APPROVE", "BEAGLE_SHIM_STRICT", "CI"),
    )
    check(
        "shell markers",
        sc.SHELL_START == "# >>> repobeagle shims >>>"
        and sc.SHELL_END == "# <<< repobeagle shims <<<",
    )
    check(
        "uncovered honest",
        "uv, bun and docker" in sc.UNCOVERED
        and "direct downloads (curl/wget/browser)" in sc.UNCOVERED
        and len(sc.UNCOVERED) >= 5,
    )
    check(
        "shim tools",
        {"git", "npm", "npx", "pip", "cargo", "hf"} <= set(sc.SHIM_TOOLS)
        and not ({"uv", "bun", "docker"} & set(sc.SHIM_TOOLS)),
    )
    check(
        "always trigger",
        sc.ALWAYS_TRIGGER == frozenset({"npx", "bunx", "uvx", "pipx", "skills", "add-skill"}),
    )
    check("loop-guard env name", sc.ENV_SEEN == "BEAGLE_SHIM_SEEN")
    check("log caps", sc.LOG_MAX_BYTES == 256 * 1024 and sc.LOG_KEEP_LINES == 200)


def test_tokens():
    p = sc.make_token(sc.PROCEED)
    check(
        "make proceed",
        p == sc.Token(sc.PROCEED, "") and p.line() == "proceed" and p.code == 0,
    )
    check(
        "make proceed drops payload",
        sc.make_token(sc.PROCEED, "ignored") == sc.Token(sc.PROCEED, ""),
    )
    pin = sc.make_token(sc.PIN, "npm install foo")
    check("make pin", pin == sc.Token(sc.PIN, "npm install foo"))
    check("pin line", pin.line() == "pin\tnpm install foo")
    check("pin code", pin.code == 0)
    ver = sc.make_token(sc.VERIFY, "abc123")
    check("make verify", ver == sc.Token(sc.VERIFY, "abc123"))
    check("verify line", ver.line() == "verify\tabc123")
    check("verify code", ver.code == 0)
    for code in (1, 2, 3, 4):
        h = sc.make_token(sc.HOLD, str(code))
        check(
            f"make hold {code}",
            h == sc.Token(sc.HOLD, str(code)) and h.line() == f"hold\t{code}" and h.code == code,
        )
    h_int = sc.make_token(sc.HOLD, 2)
    check(
        "make hold int arg normalized",
        h_int == sc.Token(sc.HOLD, "2") and h_int.code == 2,
    )

    for tok in (p, pin, ver, sc.make_token(sc.HOLD, "2")):
        check(f"parse roundtrip {tok.kind}", sc.parse_token(tok.line()) == tok)
        check(
            f"parse roundtrip {tok.kind} trailing newline",
            sc.parse_token(tok.line() + "\n") == tok,
        )
        check(
            f"parse roundtrip {tok.kind} crlf",
            sc.parse_token(tok.line() + "\r\n") == tok,
        )

    check("parse proceed ignores payload", sc.parse_token("proceed\textra") == p)

    for kind in ("", "bogus", "PROCEED", "Pin", "hold ", " hold", "verify\x00"):
        check(
            f"make_token rejects kind {kind!r}",
            raises_value_error(lambda k=kind: sc.make_token(k)),
        )
    for arg in ("", "0", "5", "-1", "abc", "1.0", "1x"):
        check(
            f"make_token rejects hold code {arg!r}",
            raises_value_error(lambda a=arg: sc.make_token(sc.HOLD, a)),
        )

    bad_lines = [
        "",
        "\n",
        "\r\n",
        "garbage",
        "unknown\tx",
        "proceed extra",
        "hold",
        "hold\t",
        "hold\t0",
        "hold\t5",
        "hold\t-1",
        "hold\tabc",
        "pin\ta\nb",
        "verify\ta\nb",
        "proceed\nhold\t2",
        "\nproceed",
        "hold\t2\nextra",
        " \tproceed",
    ]
    for line in bad_lines:
        check(f"parse_token rejects {line!r}", sc.parse_token(line) is None)
    for value in (None, 123, b"proceed"):
        check(f"parse_token rejects non-str {value!r}", sc.parse_token(value) is None)


def test_argv_token():
    cases = [
        ["npx", "pkg@1.2.3"],
        ["npm", "install", "foo bar"],
        ["npm", "i", "pkg*"],
        ["git", "clone", "", "--depth", "1"],
        ["npx", "café-π", "λ"],
        ["sh", "-c", "echo $HOME; rm -rf / 'x' \"y\""],
        ["pip", "install", "pkg>=1.0"],
        ["cargo", "install", "foo", "--version", "1.2.3"],
    ]
    for argv in cases:
        tok = sc.argv_token(argv)
        line = tok.line()
        check(
            f"argv_token roundtrip {argv!r}",
            tok.kind == sc.PIN
            and tok.code == 0
            and sc.parse_token(line) == tok
            and shlex.split(tok.arg) == argv
            and "\n" not in line
            and line.count("\t") == 1,
            repr(tok),
        )
    tup = sc.argv_token(("npx", "pkg@1"))
    check("argv_token accepts tuple", tup == sc.Token(sc.PIN, "npx pkg@1"))
    empty = sc.argv_token([])
    check(
        "argv_token empty argv",
        empty == sc.Token(sc.PIN, "") and sc.parse_token(empty.line()) == empty,
    )

    for bad in (
        ["npx", "a\tb"],
        ["npx", "a\nb"],
        ["npx", "a\rb"],
        ["\t"],
        ["ok", "fine", "trailing\n"],
    ):
        check(
            f"argv_token rejects control char {bad!r}",
            raises_value_error(lambda a=bad: sc.argv_token(a)),
        )


def test_dispose_allow():
    for label, kw in [
        ("default", {}),
        ("strict", {"strict": True}),
        (
            "tty run_now approve strict",
            {"strict": True, "tty": True, "run_now": True, "approve": True},
        ),
    ]:
        d = sc.dispose(assess(sc.ALLOW, binding=sc.BINDING_PINNED), **kw)
        check(
            f"ALLOW silent ({label})",
            d.token == sc.Token(sc.PROCEED, "")
            and d.notice == ""
            and d.log is False
            and d.ask is False
            and d.binding == sc.BINDING_PINNED
            and d.uncovered is False,
            repr(d),
        )


def test_dispose_block():
    for strict in (False, True):
        for approve in (False, True):
            for tty in (False, True):
                for run_now in (False, True):
                    d = sc.dispose(
                        assess(sc.BLOCK, binding=sc.BINDING_HEAD),
                        strict=strict,
                        approve=approve,
                        tty=tty,
                        run_now=run_now,
                    )
                    label = f"strict={strict} approve={approve} tty={tty} run_now={run_now}"
                    ok = (
                        d.token == sc.Token(sc.HOLD, "2")
                        and d.token.code == sc.EXIT_BLOCK
                        and d.token.line() == "hold\t2"
                        and d.log is True
                        and d.ask is False
                        and d.binding == sc.BINDING_HEAD
                        and "HELD BLOCK" in d.notice
                        and "why" in d.notice
                        and "do this" in d.notice
                        and "repobeagle off" in d.notice
                        and "absolute path" in d.notice
                        and "BEAGLE_APPROVE" not in d.notice
                    )
                    check(f"BLOCK holds 2 ({label})", ok, repr(d))


def test_dispose_review():
    for tty in (False, True):
        for strict in (False, True):
            d = sc.dispose(assess(sc.REVIEW), strict=strict, tty=tty, run_now=False)
            check(
                f"REVIEW non-run-now proceeds+notice (tty={tty}, strict={strict})",
                d.token == sc.Token(sc.PROCEED, "")
                and d.log is True
                and d.ask is False
                and "REVIEW" in d.notice
                and "continuing" in d.notice
                and "HELD" not in d.notice
                and "why" in d.notice
                and "do this" in d.notice,
                repr(d),
            )
    d = sc.dispose(assess(sc.REVIEW, binding=sc.BINDING_PREFLIGHT), run_now=True, tty=False)
    check(
        "REVIEW run-now non-tty holds 1",
        d.token == sc.Token(sc.HOLD, "1")
        and d.token.code == sc.EXIT_REVIEW
        and d.log is True
        and d.ask is False
        and d.binding == sc.BINDING_PREFLIGHT
        and "HELD REVIEW" in d.notice
        and "BEAGLE_APPROVE=sha256:abc" in d.notice
        and "Binding: preflight" in d.notice
        and "Transitive dependencies are not covered." in d.notice
        and "why" in d.notice
        and "do this" in d.notice,
        repr(d),
    )
    for strict in (False, True):
        d = sc.dispose(assess(sc.REVIEW), strict=strict, run_now=True, tty=True)
        check(
            f"REVIEW run-now tty asks (strict={strict})",
            d.token == sc.Token(sc.PROCEED, "")
            and d.log is True
            and d.ask is True
            and d.ask_hold == sc.EXIT_REVIEW
            and "Continue? [y/N]" in d.notice
            and "REVIEW" in d.notice
            and "why" in d.notice,
            repr(d),
        )
    for strict in (False, True):
        for tty in (False, True):
            for run_now in (False, True):
                d = sc.dispose(
                    assess(sc.REVIEW),
                    strict=strict,
                    tty=tty,
                    run_now=run_now,
                    approve=True,
                )
                check(
                    f"approve releases REVIEW (strict={strict}, tty={tty}, run_now={run_now})",
                    d.token == sc.Token(sc.PROCEED, "")
                    and d.log is True
                    and d.ask is False
                    and "approved via BEAGLE_APPROVE" in d.notice
                    and "sha256:abc" in d.notice
                    and "HELD" not in d.notice,
                    repr(d),
                )
    d = sc.dispose(assess(sc.REVIEW, subject_digest=""), run_now=True, tty=False, approve=True)
    check(
        "approve without digest names this subject",
        d.token == sc.Token(sc.PROCEED, "") and "this subject" in d.notice,
        repr(d),
    )


def test_dispose_review_required():
    def rr(**kw):
        kw.setdefault("reason_codes", ("REVIEW_REQUIRED",))
        return assess(sc.INSUFFICIENT, **kw)

    d = sc.dispose(rr(), run_now=True, tty=False)
    check(
        "REVIEW_REQUIRED run-now non-tty holds 3",
        d.token == sc.Token(sc.HOLD, "3")
        and d.token.code == sc.EXIT_INSUFFICIENT
        and d.log is True
        and d.ask is False
        and "HELD INSUFFICIENT (review required)" in d.notice
        and "BEAGLE_APPROVE=sha256:abc" in d.notice,
        repr(d),
    )
    d = sc.dispose(rr(binding=sc.BINDING_PINNED), run_now=True, tty=True)
    check(
        "REVIEW_REQUIRED run-now tty asks 3",
        d.token == sc.Token(sc.PROCEED, "")
        and d.ask is True
        and d.ask_hold == sc.EXIT_INSUFFICIENT
        and d.log is True
        and "INSUFFICIENT (review required)" in d.notice
        and "Continue? [y/N]" in d.notice,
        repr(d),
    )
    for tty in (False, True):
        d = sc.dispose(rr(), run_now=False, tty=tty)
        check(
            f"REVIEW_REQUIRED non-run-now proceeds+notice (tty={tty})",
            d.token == sc.Token(sc.PROCEED, "")
            and d.log is True
            and d.ask is False
            and "INSUFFICIENT (review required)" in d.notice
            and "continuing" in d.notice,
            repr(d),
        )
    for tty in (False, True):
        for run_now in (False, True):
            for approve in (False, True):
                d = sc.dispose(
                    rr(),
                    strict=True,
                    tty=tty,
                    run_now=run_now,
                    approve=approve,
                )
                check(
                    "strict holds REVIEW_REQUIRED at 3 "
                    f"(tty={tty}, run_now={run_now}, approve={approve})",
                    d.token == sc.Token(sc.HOLD, "3")
                    and d.token.code == sc.EXIT_INSUFFICIENT
                    and d.ask is False
                    and d.log is True
                    and "HELD INSUFFICIENT (review required)" in d.notice,
                    repr(d),
                )
    for tty in (False, True):
        for run_now in (False, True):
            d = sc.dispose(rr(), approve=True, tty=tty, run_now=run_now)
            check(
                f"approve releases REVIEW_REQUIRED (tty={tty}, run_now={run_now})",
                d.token == sc.Token(sc.PROCEED, "")
                and d.ask is False
                and d.log is True
                and "approved via BEAGLE_APPROVE" in d.notice,
                repr(d),
            )


def test_dispose_insufficient():
    for tty in (False, True):
        for run_now in (False, True):
            for approve in (False, True):
                d = sc.dispose(
                    assess(sc.INSUFFICIENT, binding=sc.BINDING_PREFLIGHT),
                    tty=tty,
                    run_now=run_now,
                    approve=approve,
                )
                check(
                    "INSUFFICIENT NOT VERIFIED proceeds "
                    f"(tty={tty}, run_now={run_now}, approve={approve})",
                    d.token == sc.Token(sc.PROCEED, "")
                    and d.log is True
                    and d.ask is False
                    and d.binding == sc.BINDING_PREFLIGHT
                    and "NOT VERIFIED" in d.notice
                    and "Binding: preflight" in d.notice
                    and "Transitive dependencies are not covered." in d.notice
                    and "approved" not in d.notice
                    and "HELD" not in d.notice,
                    repr(d),
                )
    for tty in (False, True):
        for run_now in (False, True):
            for approve in (False, True):
                d = sc.dispose(
                    assess(sc.INSUFFICIENT),
                    strict=True,
                    tty=tty,
                    run_now=run_now,
                    approve=approve,
                )
                check(
                    "strict holds INSUFFICIENT at 3 "
                    f"(tty={tty}, run_now={run_now}, approve={approve})",
                    d.token == sc.Token(sc.HOLD, "3")
                    and d.token.code == sc.EXIT_INSUFFICIENT
                    and d.log is True
                    and d.ask is False
                    and "HELD INSUFFICIENT" in d.notice
                    and "review required" not in d.notice
                    and "approved" not in d.notice,
                    repr(d),
                )


def test_dispose_error():
    for tty in (False, True):
        for run_now in (False, True):
            for approve in (False, True):
                d = sc.dispose(
                    assess(sc.ERROR),
                    tty=tty,
                    run_now=run_now,
                    approve=approve,
                )
                check(
                    f"ERROR warns+proceeds (tty={tty}, run_now={run_now}, approve={approve})",
                    d.token == sc.Token(sc.PROCEED, "")
                    and d.log is True
                    and d.ask is False
                    and "check failed" in d.notice
                    and "proceeding unguarded" in d.notice
                    and "why" in d.notice
                    and "HELD" not in d.notice,
                    repr(d),
                )
    for tty in (False, True):
        for run_now in (False, True):
            for approve in (False, True):
                d = sc.dispose(
                    assess(sc.ERROR),
                    strict=True,
                    tty=tty,
                    run_now=run_now,
                    approve=approve,
                )
                check(
                    f"strict holds ERROR at 4 (tty={tty}, run_now={run_now}, approve={approve})",
                    d.token == sc.Token(sc.HOLD, "4")
                    and d.token.code == sc.EXIT_ERROR
                    and d.log is True
                    and d.ask is False
                    and "HELD ERROR" in d.notice
                    and "approved" not in d.notice,
                    repr(d),
                )
    for bad in ("WAT", "", "allow", "error"):
        d = sc.dispose(assess(bad), strict=False)
        check(
            f"unknown outcome {bad!r} treated as ERROR",
            d.token == sc.Token(sc.PROCEED, "") and "check failed" in d.notice,
            repr(d),
        )
        d = sc.dispose(assess(bad), strict=True)
        check(
            f"unknown outcome {bad!r} strict holds 4",
            d.token == sc.Token(sc.HOLD, "4") and "HELD ERROR" in d.notice,
            repr(d),
        )


def test_dispose_binding():
    combos = (
        {},
        {"run_now": True, "tty": False},
        {"run_now": True, "tty": True},
        {"strict": True},
        {"approve": True},
    )
    for outcome in sc.OUTCOMES:
        for binding in (
            "",
            sc.BINDING_UNBOUND,
            sc.BINDING_PREFLIGHT,
            sc.BINDING_PINNED,
            sc.BINDING_HEAD,
            sc.BINDING_VERIFIED,
        ):
            expected = binding or sc.BINDING_UNBOUND
            results = [sc.dispose(assess(outcome, binding=binding), **kw) for kw in combos]
            check(
                f"binding propagates ({outcome}, {binding!r})",
                all(d.binding == expected and d.uncovered is False for d in results),
                repr(results),
            )


def test_dispose_notice_details():
    d = sc.dispose(
        assess(sc.REVIEW, reason="", next_step="", subject_digest=""),
        run_now=True,
        tty=False,
    )
    check(
        "hold notice fallback reason",
        "HELD REVIEW" in d.notice and "  held\n" in d.notice,
        repr(d.notice),
    )
    check("hold notice omits approve hint without digest", "BEAGLE_APPROVE" not in d.notice)
    check(
        "hold notice has bypass + binding",
        "repobeagle off" in d.notice and "Binding: unbound" in d.notice,
        repr(d.notice),
    )
    d = sc.dispose(
        assess(sc.REVIEW, reason="why", next_step="", subject_digest=""),
        run_now=True,
        tty=False,
    )
    check(
        "hold notice omits empty next step",
        "why" in d.notice and "  \n" not in d.notice and "do this" not in d.notice,
        repr(d.notice),
    )
    d = sc.dispose(assess(sc.BLOCK, reason="", next_step="", subject_digest=""))
    check("BLOCK fallback reason", "blocked by policy" in d.notice, repr(d.notice))
    d = sc.dispose(assess(sc.REVIEW, reason="", subject_digest=""), run_now=False)
    check("REVIEW proceed fallback reason", "review recommended" in d.notice, repr(d.notice))
    d = sc.dispose(assess(sc.INSUFFICIENT, reason="", subject_digest=""))
    check("INSUFFICIENT fallback reason", "evidence is incomplete" in d.notice, repr(d.notice))
    d = sc.dispose(assess(sc.ERROR, reason="", subject_digest=""))
    check("ERROR fallback reason", "guard error" in d.notice, repr(d.notice))

    d = sc.dispose(assess(sc.BLOCK))
    check(
        "hold token parses back",
        d.token.line() == "hold\t2" and sc.parse_token(d.token.line()) == d.token,
    )
    d = sc.dispose(assess(sc.REVIEW), run_now=True, tty=True)
    check(
        "ask token is proceed",
        d.token.line() == "proceed" and sc.parse_token(d.token.line()) == d.token,
    )


def test_request_assessment():
    r = sc.Request(tool="npx", argv=("npx", "pkg@1"), run_now=True)
    check("request is_pass", r.is_pass)
    check(
        "request fetch not pass",
        not sc.Request(tool="npx", argv=("npx", "x"), kind="fetch").is_pass,
    )
    check("pin_argv none", r.pin_argv is None)
    r2 = sc.Request(tool="npm", argv=("npm", "i", "pkg"), pin=(2, "pkg@1.2.3"))
    check("pin_argv from pin", r2.pin_argv == ("npm", "i", "pkg@1.2.3"))
    r3 = sc.Request(
        tool="npm",
        argv=("npm", "i", "pkg"),
        pin=(2, "x"),
        meta={"pin_argv": ["npm", "i", "pinned"]},
    )
    check("pin_argv meta override", r3.pin_argv == ("npm", "i", "pinned"))
    r4 = sc.Request(tool="npm", argv=("npm", "i", "pkg"), meta={"pin_argv": ["a", 1]})
    check("pin_argv invalid meta ignored", r4.pin_argv is None)
    r5 = sc.Request(tool="npm", argv=("npm",), pin=(5, "x"))
    check("pin_argv out of range ignored", r5.pin_argv is None)

    a = sc.Assessment(
        outcome=sc.INSUFFICIENT,
        reason_codes=("B", "A", "A"),
        subject_digest="d",
        details={"k": 1},
    )
    doc = a.to_dict()
    check("assessment to_dict codes sorted unique", doc["reason_codes"] == ["A", "B"])
    check(
        "assessment to_dict details copied",
        doc["details"] == {"k": 1} and doc["details"] is not a.details,
    )
    check(
        "review_required true",
        sc.Assessment(outcome=sc.INSUFFICIENT, reason_codes=("REVIEW_REQUIRED",)).review_required,
    )
    check(
        "review_required needs INSUFFICIENT",
        not sc.Assessment(outcome=sc.REVIEW, reason_codes=("REVIEW_REQUIRED",)).review_required,
    )
    check(
        "review_required other codes",
        not sc.Assessment(outcome=sc.INSUFFICIENT, reason_codes=("OTHER",)).review_required,
    )


def test_manifest_roundtrip():
    m = make_manifest()
    doc = m.to_dict()
    check(
        "to_dict keys",
        set(doc)
        == {
            "schema",
            "schema_version",
            "created_at",
            "updated_at",
            "strict",
            "shim_dir",
            "env_sh",
            "state_root",
            "shims",
            "shells",
            "hooks",
            "client",
        },
    )
    check(
        "to_dict shims sorted",
        list(doc["shims"]) == ["git", "npm"] and doc["shims"]["npm"] == "/usr/bin/npm",
    )
    doc["shims"]["evil"] = "/x"
    doc["shells"].append({"shell": "zsh"})
    doc["client"].append("codex")
    check(
        "to_dict copies mutable containers",
        "evil" not in m.shims and len(m.shells) == 1 and m.client == ["claude"],
    )
    m2 = sc.ShimManifest.from_dict(m.to_dict())
    check("manifest roundtrip equal", m2 == m)
    check(
        "manifest schema defaults",
        m2.schema == sc.MANIFEST_SCHEMA and m2.schema_version == sc.SCHEMA_VERSION,
    )

    for label, doc in [
        ("wrong schema", {"schema": "other", "schema_version": 1}),
        ("missing schema", {"schema_version": 1}),
        ("schema null", {"schema": None, "schema_version": 1}),
        ("wrong version", {"schema": sc.MANIFEST_SCHEMA, "schema_version": 2}),
        ("zero version", {"schema": sc.MANIFEST_SCHEMA, "schema_version": 0}),
        ("null version", {"schema": sc.MANIFEST_SCHEMA, "schema_version": None}),
        ("string version", {"schema": sc.MANIFEST_SCHEMA, "schema_version": "two"}),
        ("list doc", []),
        ("str doc", "x"),
        ("none doc", None),
        ("int doc", 3),
    ]:
        check(
            f"from_dict rejects {label}",
            raises_value_error(lambda d=doc: sc.ShimManifest.from_dict(d)),
        )

    minimal = sc.ShimManifest.from_dict({"schema": sc.MANIFEST_SCHEMA, "schema_version": 1})
    check(
        "from_dict minimal defaults",
        minimal.created_at == 0.0
        and minimal.updated_at == 0.0
        and minimal.strict is False
        and minimal.shim_dir == ""
        and minimal.env_sh == ""
        and minimal.state_root == ""
        and minimal.shims == {}
        and minimal.shells == []
        and minimal.hooks == {}
        and minimal.client == [],
    )
    loose = sc.ShimManifest.from_dict(
        {
            "schema": sc.MANIFEST_SCHEMA,
            "schema_version": "1",
            "created_at": "2.5",
            "updated_at": None,
            "strict": "yes",
            "shim_dir": 42,
            "shims": {"a": 1},
            "shells": ["bad", {"shell": "bash"}, 3],
            "hooks": "bad",
            "client": "claude",
        }
    )
    check("from_dict coerces version string", loose.schema_version == 1)
    check("from_dict coerces created_at", loose.created_at == 2.5)
    check("from_dict coerces updated_at", loose.updated_at == 0.0)
    check("from_dict coerces strict", loose.strict is True)
    check("from_dict coerces shim_dir", loose.shim_dir == "42")
    check("from_dict coerces shims", loose.shims == {"a": "1"})
    check("from_dict filters shells", loose.shells == [{"shell": "bash"}])
    check("from_dict coerces hooks", loose.hooks == {})
    check("from_dict ignores non-list client", loose.client == [])
    loose2 = sc.ShimManifest.from_dict(
        {
            "schema": sc.MANIFEST_SCHEMA,
            "schema_version": 1,
            "client": [1, "x"],
            "shims": [],
            "shells": {},
        }
    )
    check("from_dict coerces client items", loose2.client == ["1", "x"])
    check("from_dict ignores non-mapping shims", loose2.shims == {})
    check("from_dict ignores non-list shells", loose2.shells == [])


def test_manifest_files():
    with tempfile.TemporaryDirectory() as td:
        root = Path(td) / "state"
        m = make_manifest()
        path = sc.save_manifest(m, root)
        check(
            "save_manifest returns manifest path",
            path == sc.manifest_path(root) == root / "shims" / "manifest.json",
        )
        check("manifest written", path.is_file())
        check(
            "manifest mode 0600",
            stat.S_IMODE(path.stat().st_mode) == 0o600,
            oct(stat.S_IMODE(path.stat().st_mode)),
        )
        check(
            "shim dir mode 0700",
            stat.S_IMODE(sc.shim_root(root).stat().st_mode) == 0o700,
            oct(stat.S_IMODE(sc.shim_root(root).stat().st_mode)),
        )
        check("save records state_root", m.state_root == str(sc.state_root(root)))
        check("save preserves created_at", m.created_at == 10.0)
        check("save refreshes updated_at", m.updated_at > 0)
        check(
            "save leaves no temp files",
            sorted(p.name for p in sc.shim_root(root).iterdir()) == ["manifest.json"],
        )
        loaded = sc.load_manifest(root)
        check(
            "load_manifest roundtrip",
            loaded is not None and loaded.to_dict() == m.to_dict(),
        )
        check("is_shim_active true", sc.is_shim_active(root))

        old_text = path.read_text(encoding="utf-8")
        second = make_manifest()
        second.strict = False
        second.shims = {"npm": "/usr/bin/npm2"}
        seen = {}
        real_replace = os.replace

        def spy_replace(src, dst):
            seen["src"] = str(src)
            seen["dst"] = str(dst)
            seen["old_visible"] = path.read_text(encoding="utf-8") == old_text
            seen["src_exists"] = Path(src).is_file()
            seen["src_text"] = Path(src).read_text(encoding="utf-8")
            return real_replace(src, dst)

        with patch.object(sc.os, "replace", side_effect=spy_replace):
            sc.save_manifest(second, root)
        check(
            "save is write-then-replace",
            seen.get("dst") == str(path)
            and seen.get("src") != str(path)
            and Path(seen.get("src", "")).parent == path.parent
            and Path(seen.get("src", "")).name.startswith(".manifest.json.")
            and seen.get("src_exists") is True
            and seen.get("old_visible") is True
            and '"strict": false' in seen.get("src_text", ""),
            repr(seen),
        )
        check(
            "save leaves no temp files after replace",
            sorted(p.name for p in sc.shim_root(root).iterdir()) == ["manifest.json"],
        )
        reloaded = sc.load_manifest(root)
        check(
            "second save replaces content",
            reloaded is not None
            and reloaded.strict is False
            and reloaded.shims == {"npm": "/usr/bin/npm2"}
            and reloaded.created_at > 0
            and reloaded.updated_at >= reloaded.created_at,
        )
        created = m.created_at
        first_updated = m.updated_at
        sc.save_manifest(m, root)
        check("second save keeps created_at", m.created_at == created)
        check("second save updated_at monotonic", m.updated_at >= first_updated)

        third = make_manifest()
        third.strict = False
        with patch.object(sc.os, "replace", side_effect=OSError("boom")):
            check(
                "failed replace raises",
                not _no_raise(lambda: sc.save_manifest(third, root)),
            )
        after_fail = sc.load_manifest(root)
        check(
            "failed replace leaves old manifest intact",
            after_fail is not None and after_fail.shims == m.shims,
        )
        for leftover in sc.shim_root(root).glob(".*.tmp"):
            leftover.unlink()

    with tempfile.TemporaryDirectory() as td:
        nested = Path(td) / "a" / "b" / "state"
        m = make_manifest()
        p = sc.save_manifest(m, nested)
        check("save creates nested dirs", p.is_file() and m.state_root == str(nested))

    with tempfile.TemporaryDirectory() as td:
        with env_vars(BEAGLE_STATE_HOME=td):
            m = make_manifest()
            p = sc.save_manifest(m)
            check(
                "save_manifest honors BEAGLE_STATE_HOME",
                p == Path(td) / "shims" / "manifest.json" and m.state_root == str(Path(td)),
            )
            check(
                "load_manifest honors BEAGLE_STATE_HOME",
                sc.load_manifest() is not None and sc.is_shim_active(),
            )


def _no_raise(fn):
    """Return True when fn raises nothing; False when it raises."""
    try:
        fn()
    except OSError:
        return False
    return True


def test_load_manifest_none():
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        check("missing manifest -> None", sc.load_manifest(root) is None)
        check("missing manifest -> inactive", sc.is_shim_active(root) is False)
        path = sc.manifest_path(root)
        path.parent.mkdir(parents=True)
        bad_contents = [
            ("empty", ""),
            ("garbage", "not json"),
            ("json scalar", "42"),
            ("json list", "[]"),
            ("wrong schema", json.dumps({"schema": "other", "schema_version": 1})),
            ("missing schema", json.dumps({"schema_version": 1})),
            (
                "wrong version",
                json.dumps({"schema": sc.MANIFEST_SCHEMA, "schema_version": 2}),
            ),
            (
                "null version",
                json.dumps({"schema": sc.MANIFEST_SCHEMA, "schema_version": None}),
            ),
            (
                "bad version",
                json.dumps({"schema": sc.MANIFEST_SCHEMA, "schema_version": "x"}),
            ),
        ]
        for label, content in bad_contents:
            path.write_text(content, encoding="utf-8")
            check(
                f"load_manifest None on {label}",
                sc.load_manifest(root) is None,
                repr(sc.load_manifest(root)),
            )
            check(f"is_shim_active false on {label}", sc.is_shim_active(root) is False)
        path.unlink()
        path.mkdir()
        check("load_manifest None on directory", sc.load_manifest(root) is None)


def test_path_helpers():
    with tempfile.TemporaryDirectory() as td:
        with env_vars(BEAGLE_STATE_HOME=td):
            base = Path(td)
            check("state_root honors BEAGLE_STATE_HOME", sc.state_root() == base)
            check("shim_root", sc.shim_root() == base / "shims")
            check("shim_bin_dir", sc.shim_bin_dir() == base / "shims" / "bin")
            check("env_sh_path", sc.env_sh_path() == base / "shims" / "env.sh")
            check("manifest_path", sc.manifest_path() == base / "shims" / "manifest.json")
            check("log_path", sc.log_path() == base / "shims" / "log.ndjson")
            check("pending_dir", sc.pending_dir() == base / "shims" / "pending")
            check(
                "explicit root overrides env",
                sc.state_root("/elsewhere") == Path("/elsewhere"),
            )
            check(
                "explicit root helpers",
                sc.shim_root(Path("/elsewhere")) == Path("/elsewhere/shims")
                and sc.manifest_path("/r") == Path("/r/shims/manifest.json")
                and sc.log_path("/r") == Path("/r/shims/log.ndjson")
                and sc.pending_dir("/r") == Path("/r/shims/pending")
                and sc.env_sh_path("/r") == Path("/r/shims/env.sh")
                and sc.shim_bin_dir("/r") == Path("/r/shims/bin"),
            )
            check(
                "layout names",
                (sc.SHIMS_DIRNAME, sc.BIN_DIRNAME, sc.ENV_SH_NAME, sc.MANIFEST_NAME)
                == ("shims", "bin", "env.sh", "manifest.json")
                and (sc.LOG_NAME, sc.PENDING_DIRNAME) == ("log.ndjson", "pending"),
            )
    with tempfile.TemporaryDirectory() as td:
        if sys.platform != "darwin":
            with env_vars(BEAGLE_STATE_HOME=None, XDG_STATE_HOME=td):
                check("xdg fallback", sc.state_root() == Path(td) / "repobeagle")
            with env_vars(BEAGLE_STATE_HOME=None, XDG_STATE_HOME=None, HOME=td):
                check(
                    "home fallback",
                    sc.state_root() == Path(td) / ".local" / "state" / "repobeagle",
                )
        else:
            with env_vars(BEAGLE_STATE_HOME=None, XDG_STATE_HOME=None, HOME=td):
                check(
                    "darwin home fallback",
                    sc.state_root() == Path(td) / "Library" / "Application Support" / "repobeagle",
                )


def test_env_approve_matches():
    a = sc.Assessment(outcome=sc.REVIEW, subject_digest="sha256:abc")
    check("exact match", sc.env_approve_matches(a, {"BEAGLE_APPROVE": "sha256:abc"}))
    check(
        "whitespace trimmed both sides",
        sc.env_approve_matches(
            sc.Assessment(outcome=sc.REVIEW, subject_digest="  sha256:abc\n"),
            {"BEAGLE_APPROVE": "  sha256:abc  "},
        ),
    )
    check("prefix rejected", not sc.env_approve_matches(a, {"BEAGLE_APPROVE": "sha256:"}))
    check(
        "longer value rejected",
        not sc.env_approve_matches(a, {"BEAGLE_APPROVE": "sha256:abcd"}),
    )
    check(
        "case mismatch rejected",
        not sc.env_approve_matches(a, {"BEAGLE_APPROVE": "SHA256:ABC"}),
    )
    check(
        "different digest rejected",
        not sc.env_approve_matches(a, {"BEAGLE_APPROVE": "sha256:def"}),
    )
    check("missing env var rejected", not sc.env_approve_matches(a, {}))
    check("empty env var rejected", not sc.env_approve_matches(a, {"BEAGLE_APPROVE": ""}))
    check(
        "whitespace env var rejected",
        not sc.env_approve_matches(a, {"BEAGLE_APPROVE": "   "}),
    )
    check(
        "empty digest never matches",
        not sc.env_approve_matches(
            sc.Assessment(outcome=sc.REVIEW, subject_digest=""), {"BEAGLE_APPROVE": ""}
        ),
    )
    check(
        "whitespace digest never matches",
        not sc.env_approve_matches(
            sc.Assessment(outcome=sc.REVIEW, subject_digest="   "),
            {"BEAGLE_APPROVE": "x"},
        ),
    )
    with env_vars(BEAGLE_APPROVE="sha256:abc"):
        check("os.environ fallback matches", sc.env_approve_matches(a))
        check(
            "explicit empty mapping overrides os.environ",
            not sc.env_approve_matches(a, {}),
        )
    with env_vars(BEAGLE_APPROVE=None):
        check("os.environ fallback missing", not sc.env_approve_matches(a))


def test_strict_enabled():
    strict_m = sc.ShimManifest(strict=True)
    loose_m = sc.ShimManifest(strict=False)
    check("env 1", sc.strict_enabled(None, {"BEAGLE_SHIM_STRICT": "1"}))
    check(
        "env 1 with loose manifest",
        sc.strict_enabled(loose_m, {"BEAGLE_SHIM_STRICT": "1"}),
    )
    check("manifest strict", sc.strict_enabled(strict_m, {}))
    check(
        "manifest strict overrides env 0",
        sc.strict_enabled(strict_m, {"BEAGLE_SHIM_STRICT": "0"}),
    )
    for value in ("", "0", "true", "yes", "on", " 1", "1 "):
        check(
            f"env {value!r} not strict",
            not sc.strict_enabled(loose_m, {"BEAGLE_SHIM_STRICT": value}),
        )
    check("both false", not sc.strict_enabled(loose_m, {}))
    check("none manifest", not sc.strict_enabled(None, {}))
    with env_vars(BEAGLE_SHIM_STRICT="1"):
        check("os.environ fallback strict", sc.strict_enabled(loose_m))
        check("manifest strict from os.environ", sc.strict_enabled(strict_m))
        check(
            "explicit env mapping overrides os.environ",
            not sc.strict_enabled(loose_m, {}),
        )
    with env_vars(BEAGLE_SHIM_STRICT=None):
        check("os.environ unset loose", not sc.strict_enabled(loose_m))
        check("os.environ unset strict manifest", sc.strict_enabled(strict_m))


def test_strip_path_from():
    sep = os.pathsep
    cases = [
        ("middle", sep.join(["/a", "/shim", "/b"]), sep.join(["/a", "/b"])),
        ("first", sep.join(["/shim", "/a", "/b"]), sep.join(["/a", "/b"])),
        ("last", sep.join(["/a", "/b", "/shim"]), sep.join(["/a", "/b"])),
        ("only", "/shim", ""),
        ("duplicates", sep.join(["/a", "/shim", "/b", "/shim"]), sep.join(["/a", "/b"])),
        ("trailing slash target", sep.join(["/a", "/shim/", "/b"]), sep.join(["/a", "/b"])),
        (
            "similar names kept",
            sep.join(["/shims2", "/x/shim", "/shim"]),
            sep.join(["/shims2", "/x/shim"]),
        ),
        ("empty segments dropped", sep.join(["", "/a", "", "/b", ""]), sep.join(["/a", "/b"])),
        ("spaces preserved", sep.join(["/a b", "/shim", "/c d"]), sep.join(["/a b", "/c d"])),
        (
            "relative entries preserved",
            sep.join(["bin", "/shim", "sbin"]),
            sep.join(["bin", "sbin"]),
        ),
        ("absent unchanged", sep.join(["/a", "/b"]), sep.join(["/a", "/b"])),
    ]
    for label, raw, expected in cases:
        env = {"PATH": raw, "OTHER": "keep"}
        result = sc.strip_path_from(env, "/shim")
        check(
            f"strip_path_from {label}",
            result is None and env["PATH"] == expected and env["OTHER"] == "keep",
            repr(env.get("PATH")),
        )
    env = {}
    sc.strip_path_from(env, "/shim")
    check("strip_path_from missing PATH", env.get("PATH") == "")
    env = {"PATH": ""}
    sc.strip_path_from(env, "/shim")
    check("strip_path_from empty PATH", env["PATH"] == "")
    env = {"PATH": sep.join(["/a", "/shim", "/b"])}
    sc.strip_path_from(env, Path("/shim"))
    check("strip_path_from accepts Path", env["PATH"] == sep.join(["/a", "/b"]))
    env = {"PATH": sep.join(["/a", "/shim/", "/b"])}
    sc.strip_path_from(env, "/shim/")
    check("strip_path_from normpaths target", env["PATH"] == sep.join(["/a", "/b"]))


def main():
    test_constants()
    test_tokens()
    test_argv_token()
    test_dispose_allow()
    test_dispose_block()
    test_dispose_review()
    test_dispose_review_required()
    test_dispose_insufficient()
    test_dispose_error()
    test_dispose_binding()
    test_dispose_notice_details()
    test_request_assessment()
    test_manifest_roundtrip()
    test_manifest_files()
    test_load_manifest_none()
    test_path_helpers()
    test_env_approve_matches()
    test_strict_enabled()
    test_strip_path_from()
    sys.exit(fail)


if __name__ == "__main__":
    main()

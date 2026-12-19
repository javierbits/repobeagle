"""Optional action review using scanner-owned vocabulary only."""

from __future__ import annotations

import http.client
import json
import os
from collections import Counter
from urllib.parse import urlsplit

from .rules.registry import RULES

_LIMIT = 65536
_PROMPT = """Review a requested action flagged for human review by a static scanner.
Consider whether the reported patterns together pose a concrete risk for this action.
Return exactly {"decision":"block"} for such a risk, otherwise {"decision":"review"}.
Do not infer malicious intent from missing information."""


def configuration():
    url = os.environ.get("BEAGLE_JUDGE_URL", "")
    parsed = urlsplit(url)
    local = parsed.hostname in ("localhost", "127.0.0.1", "::1")
    if (
        not parsed.hostname
        or parsed.username is not None
        or parsed.query
        or parsed.fragment
        or "\\" in url
        or any(ord(c) <= 32 for c in url)
        or not (parsed.scheme == "https" or (local and parsed.scheme == "http"))
    ):
        raise ValueError("invalid judge endpoint")
    path = parsed.path.rstrip("/")
    if not path.endswith("/chat/completions"):
        path += "/chat/completions" if path.endswith("/v1") else "/v1/chat/completions"
    timeout = int(os.environ.get("BEAGLE_JUDGE_TIMEOUT", "15"))
    model = os.environ.get("BEAGLE_JUDGE_MODEL", "local")
    if not 1 <= timeout <= 120 or not model or len(model) > 160 or not model.isprintable():
        raise ValueError("invalid judge settings")
    return parsed.scheme, parsed.hostname, parsed.port, path, timeout, model


def _evidence(action, findings):
    levels = ("critical", "high", "medium", "low")
    counts = Counter(
        (f["severity"], f["rule"] if f.get("rule") in RULES else "other")
        for f in findings
        if f.get("severity") in levels and not f.get("suppressed")
    )
    ordered = sorted(counts, key=lambda pair: (levels.index(pair[0]), pair[1]))
    return {
        "action": action,
        "signals": [
            {"severity": level, "rule": rule, "count": counts[level, rule]}
            for level, rule in ordered[:32]
        ],
        "truncated": len(ordered) > 32,
    }


def _unique(items):
    if len(dict(items)) != len(items):
        raise ValueError("duplicate key")
    return dict(items)


def _request(config, evidence):
    scheme, host, port, path, timeout, model = config
    body = {
        "model": model,
        "temperature": 0,
        "max_tokens": 64,
        "messages": [
            {"role": "system", "content": _PROMPT},
            {"role": "user", "content": json.dumps(evidence)},
        ],
    }
    headers = {"Content-Type": "application/json"}
    if key := os.environ.get("BEAGLE_JUDGE_KEY"):
        headers["Authorization"] = "Bearer " + key
    # Direct connection. Never forward credentials through a redirect.
    connection = http.client.HTTPSConnection if scheme == "https" else http.client.HTTPConnection
    conn = connection(host, port, timeout=timeout)
    try:
        conn.request("POST", path, json.dumps(body).encode(), headers)
        with conn.getresponse() as response:
            if response.status != 200:
                return "unavailable"
            raw = response.read(_LIMIT + 1)
            if len(raw) > _LIMIT:
                return "invalid"
    finally:
        conn.close()
    content = json.loads(raw, object_pairs_hook=_unique)["choices"][0]["message"]["content"]
    reply = json.loads(content, object_pairs_hook=_unique)
    for label in ("block", "review"):
        if reply == {"decision": label}:
            return label
    return "invalid"


def evaluate(config, decision, findings):
    record = {"action": decision.action, "original": decision.outcome, "status": "skipped"}
    if decision.outcome != "REVIEW":
        return record
    evidence = _evidence(decision.action, findings)
    if not evidence["signals"]:
        return record
    record.update(model=config[-1], evidence=evidence)
    try:
        record["status"] = _request(config, evidence)
    except (OSError, http.client.HTTPException):
        record["status"] = "unavailable"
    except (ValueError, KeyError, TypeError, IndexError, RecursionError):
        record["status"] = "invalid"
    return record

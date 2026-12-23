"""Optional action review using scanner-owned vocabulary only."""

from __future__ import annotations

import http.client
import json
import os
from collections import Counter
from collections.abc import Callable, Mapping
from typing import Any
from urllib.parse import urlsplit

from .rules.registry import RULES

_LIMIT = 65536
_PROMPT = """Review a requested action flagged for human review by a static scanner.
Consider whether the reported patterns together pose a concrete risk for this action.
The evidence contains scanner-owned static vocabulary: the action meaning/category,
and registered rule ids, categories, meanings and counts. It contains no raw commands,
paths, source input, finding text or secrets.
Return exactly {"decision":"block"} for such a risk, otherwise {"decision":"review"}.
Do not infer malicious intent from missing information."""

# The validated vLLM structured-outputs constraint for the judge's two exact replies.
VLLM_DECISION_REGEX = r'\{"decision":"(review|block)"\}'
JUDGE_FORMATS = ("", "vllm")

# Static scanner-owned action vocabulary. Raw action strings from callers are never
# forwarded to the model; unknown values collapse to a static fallback.
ACTION_VOCABULARY = {
    "download": (
        "acquisition",
        "Intended action: fetch bytes for local use. REVIEW means quarantine or verification safeguards may not be established.",
    ),
    "extract": (
        "processing",
        "Intended action: unpack archive contents. REVIEW means the extraction root or parser safeguards may not be established.",
    ),
    "open": (
        "workspace",
        "Intended action: open a snapshot in an editor or workspace. REVIEW means editor isolation or workspace safeguards may not be established.",
    ),
    "install": (
        "installation",
        "Intended action: install dependencies. REVIEW means sealed, verified dependency safeguards may not be established.",
    ),
    "load": (
        "loading",
        "Intended action: load model or data assets. REVIEW means bounded loader or data-only safeguards may not be established.",
    ),
    "execute": (
        "execution",
        "Intended action: run the target's code or entry point. REVIEW means constrained execution safeguards may not be established.",
    ),
    "inspect-isolated": (
        "observation",
        "Intended action: observe behavior in an isolated sandbox. REVIEW means sandbox or egress safeguards may not be established.",
    ),
}
_UNKNOWN_ACTION = ("other", "Unsupported or unknown action.")

# Static rule categories derived from the scanner's rule-id vocabulary. The meaning
# comes from the generated rule registry, never from a finding's free-text fields.
_RULE_CATEGORY_PREFIXES = (
    ("telemetry", ("telemetry-",)),
    (
        "privacy",
        (
            "third-party-",
            "tracking-",
            "cookie-",
            "client-id",
            "fingerprint",
            "vendor-pii",
            "consent-",
            "dnt-respect",
            "session-replay-",
            "browser-",
            "ip-logging",
            "pii-",
            "external-endpoint",
            "first-party-endpoint",
            "insecure-endpoint",
            "import-time-",
            "iframe-allow",
            "form-method",
            "referrer-policy",
            "permissions-policy",
            "privacy-doc",
            "undisclosed-vendor",
            "data-retention",
            "upload-",
            "store-disclosure",
        ),
    ),
    ("platform", ("android-", "ios-", "macos-", "extension-")),
    (
        "supply-chain",
        (
            "dependency-",
            "submodule-",
            "dockerfile-base-",
            "commit-",
            "tag-",
            "release-",
            "fork-",
            "attestation-",
            "attest-",
            "slsa-",
            "scorecard-",
            "provenance-",
            "osv-",
            "vulnerab-",
            "cve-",
            "npm-",
            "pypi-",
            "cargo-",
            "lockfile",
            "package-",
        ),
    ),
    ("workflow", ("gha-",)),
    ("agent", ("agent-", "prompt-", "skill-", "model-", "gguf-", "install-time-")),
    ("custom", ("custom-check",)),
)


def _action_context(action: Any) -> tuple[str, str, str]:
    if isinstance(action, str) and action in ACTION_VOCABULARY:
        category, meaning = ACTION_VOCABULARY[action]
        return action, category, meaning
    category, meaning = _UNKNOWN_ACTION
    return "other", category, meaning


def _rule_category(rule: str) -> str:
    for category, prefixes in _RULE_CATEGORY_PREFIXES:
        if rule.startswith(prefixes):
            return category
    return "other"


def _rule_context(rule: str) -> tuple[str, str]:
    if rule == "other" or rule not in RULES:
        return "other", "Unregistered rule identifier."
    return _rule_category(rule), RULES[rule].meaning


def configuration(*, url=None, model=None, timeout=None, judge_format=None):
    url = os.environ.get("BEAGLE_JUDGE_URL", "") if url is None else url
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
    timeout_value = os.environ.get("BEAGLE_JUDGE_TIMEOUT", "15") if timeout is None else timeout
    timeout = int(timeout_value)
    model = os.environ.get("BEAGLE_JUDGE_MODEL", "local") if model is None else model
    raw_format = os.environ.get("BEAGLE_JUDGE_FORMAT", "") if judge_format is None else judge_format
    judge_format = str(raw_format).strip().lower()
    if judge_format not in JUDGE_FORMATS:
        raise ValueError("invalid judge format")
    if (
        not isinstance(model, str)
        or not 1 <= timeout <= 120
        or not model
        or len(model) > 160
        or not model.isprintable()
    ):
        raise ValueError("invalid judge settings")
    return parsed.scheme, parsed.hostname, parsed.port, path, timeout, model, judge_format


def _evidence(action, findings):
    levels = ("critical", "high", "medium", "low")
    safe_action, action_category, action_meaning = _action_context(action)
    counts = Counter(
        (f["severity"], f["rule"] if f.get("rule") in RULES else "other")
        for f in findings
        if f.get("severity") in levels and not f.get("suppressed")
    )
    ordered = sorted(counts, key=lambda pair: (levels.index(pair[0]), pair[1]))
    signals = []
    for level, rule in ordered[:32]:
        category, meaning = _rule_context(rule)
        signals.append(
            {
                "severity": level,
                "rule": rule,
                "category": category,
                "meaning": meaning,
                "count": counts[level, rule],
            }
        )
    return {
        "action": safe_action,
        "action_category": action_category,
        "action_meaning": action_meaning,
        "signals": signals,
        "truncated": len(ordered) > 32,
    }


def _unique(items):
    if len(dict(items)) != len(items):
        raise ValueError("duplicate key")
    return dict(items)


def build_request(config, evidence):
    _scheme, _host, _port, _path, _timeout, model, judge_format = config
    body = {
        "model": model,
        "temperature": 0,
        "max_tokens": 64,
        "messages": [
            {"role": "system", "content": _PROMPT},
            {"role": "user", "content": json.dumps(evidence)},
        ],
    }
    if judge_format == "vllm":
        body["structured_outputs"] = {"regex": VLLM_DECISION_REGEX}
    return body


def _request(config, evidence):
    scheme, host, port, path, timeout, _model, _judge_format = config
    body = build_request(config, evidence)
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


def evaluate(
    config: Any,
    decision: Any,
    findings: Any,
    *,
    request_fn: Callable[[Any, Mapping[str, Any]], str] | None = None,
) -> dict[str, Any]:
    safe_action = _action_context(decision.action)[0]
    record: dict[str, Any] = {
        "action": safe_action,
        "original": decision.outcome,
        "status": "skipped",
    }
    if decision.outcome != "REVIEW":
        return record
    if safe_action == "other":
        record["status"] = "skipped"
        record["reason"] = "unsupported action"
        return record
    evidence = _evidence(decision.action, findings)
    if not evidence["signals"]:
        return record
    model = config[5] if isinstance(config, tuple) and len(config) > 5 else "offline-fixture"
    judge_format = (
        config[6] if isinstance(config, tuple) and len(config) > 6 and config[6] else "default"
    )
    record.update(model=model, format=judge_format, evidence=evidence)
    sender = request_fn or _request
    try:
        record["status"] = sender(config, evidence)
    except (OSError, http.client.HTTPException):
        record["status"] = "unavailable"
    except (ValueError, KeyError, TypeError, IndexError, RecursionError):
        record["status"] = "invalid"
    return record

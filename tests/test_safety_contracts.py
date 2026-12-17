#!/usr/bin/env python3
"""T01: typed contracts, strict parsing, fingerprints, readers and schema examples."""

import copy
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from repobeagle import contracts as c

fail = 0


def check(name, ok, detail=""):
    global fail
    print(("PASS " if ok else "FAIL ") + name + (f" — {detail}" if detail and not ok else ""))
    if not ok:
        fail = 1


def raises(fn, exc):
    try:
        fn()
    except exc:
        return True
    except Exception:
        return False
    return False


# strict JSON: duplicate keys, non-finite, nesting, strict UTF-8
check("duplicate keys rejected", raises(lambda: c.strict_loads('{"a":1,"a":2}'), c.ContractError))
check("NaN rejected", raises(lambda: c.strict_loads('{"a":NaN}'), c.ContractError))
check("Infinity rejected", raises(lambda: c.strict_loads('{"a":Infinity}'), c.ContractError))
deep = "[" * 70 + "0" + "]" * 70
check("excessive nesting rejected", raises(lambda: c.strict_loads(deep), c.ContractError))
check("invalid UTF-8 rejected", raises(lambda: c.strict_loads(b'{"a":"\xff"}'), c.ContractError))

# canonical serialization and fingerprint
a = {"b": [1, 2], "a": {"z": 1, "y": 2}}
b = {"a": {"y": 2, "z": 1}, "b": [1, 2]}
check("canonical JSON is sorted and stable", c.canonical_json(a) == c.canonical_json(b))
check("canonical bytes hash deterministically", c.digest_of(a) == c.digest_of(b))
check("canonical rejects non-finite", raises(lambda: c.canonical_json({"x": float("nan")}), c.ContractError))

# Request round trip and validation
ex = Path(ROOT) / "schemas" / "examples"
req = c.Request.from_dict(c.strict_loads((ex / "request.valid.json").read_text()))
check("request round-trips", c.Request.from_dict(req.to_dict()).to_dict() == req.to_dict())
check(
    "request rejects unknown action",
    raises(
        lambda: c.Request.from_dict(
            c.strict_loads((ex / "request.invalid.json").read_text())
        ),
        c.ContractError,
    ),
)
req_bad = req.to_dict()
req_bad["extra"] = 1
check("request rejects unknown fields", raises(lambda: c.Request.from_dict(req_bad), c.ContractError))

# Manifest round trip and path safety
man = c.Manifest.from_dict(c.strict_loads((ex / "manifest.valid.json").read_text()))
check("manifest round-trips", c.Manifest.from_dict(man.to_dict()).to_dict() == man.to_dict())
check("manifest digest stable", man.digest() == c.Manifest.from_dict(man.to_dict()).digest())
check(
    "manifest rejects path traversal",
    raises(
        lambda: c.Manifest.from_dict(
            c.strict_loads((ex / "manifest.invalid.json").read_text())
        ),
        c.ContractError,
    ),
)
dup = man.to_dict()
dup["entries"].append(dict(dup["entries"][0]))
check("manifest rejects duplicate paths", raises(lambda: c.Manifest.from_dict(dup), c.ContractError))
bad_digest = man.to_dict()
bad_digest["entries"][0]["digest"] = "md5:abc"
check("manifest rejects invalid digest", raises(lambda: c.Manifest.from_dict(bad_digest), c.ContractError))

# Coverage counters and states
cov = c.Coverage.from_dict(c.strict_loads((ex / "coverage.valid.json").read_text()))
check("coverage round-trips", c.Coverage.from_dict(cov.to_dict()).to_dict() == cov.to_dict())
check(
    "coverage rejects counters exceeding eligible",
    raises(
        lambda: c.Coverage.from_dict(
            c.strict_loads((ex / "coverage.invalid.json").read_text())
        ),
        c.ContractError,
    ),
)
check("zero denominator is not-applicable", cov.dimension_state("archive") == "not-applicable")
check("complete dimension detected", cov.dimension_state("text") == "complete")
check("partial dimension detected", cov.dimension_state("model") == "partial")
check("none dimension detected", cov.dimension_state("payload") == "none")

# Decision round trip
dec = c.Decision.from_dict(c.strict_loads((ex / "decision.valid.json").read_text()))
check("decision round-trips", c.Decision.from_dict(dec.to_dict()).to_dict() == dec.to_dict())
check(
    "decision rejects unknown outcome",
    raises(
        lambda: c.Decision.from_dict(
            c.strict_loads((ex / "decision.invalid.json").read_text())
        ),
        c.ContractError,
    ),
)
check("decision exit codes centralized", [c.exit_for_outcome(o) for o in c.OUTCOMES] == [0, 1, 2, 3])
check("unknown outcome display is neutral", c.display_outcome("SOMETHING") == "UNKNOWN")

# Report safety reader: consistency, fingerprint, unknown schema, immutability
def sample_report():
    return {
        "version": "1.205.1",
        "verdict": "GREEN",
        "counts": {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0},
        "meta": {
            "target": "local/x",
            "ref": None,
            "commit": "0" * 40,
            "profile": "balanced",
            "ruleset": "1.0.0",
            "seconds": 1.2,
            "scanned_at": "2026-01-01T00:00:00Z",
            "tools": {"agent-checks": {"findings": 0, "ok": True, "version": "1"}},
            "coverage": cov.to_dict(),
            "safety": {
                "schema": "report-safety",
                "schema_version": 1,
                "request": req.to_dict(),
                "requested_action": "execute",
                "identity": {"commit": "0" * 40, "ref": None, "target": "local/x"},
                "coverage": cov.to_dict(),
                "tools": {"agent-checks": {"ok": True, "version": "1"}},
                "policy": {"digest": "sha256:" + "a" * 64, "id": "default"},
                "decisions": {"execute": {**dec.to_dict(), "action": "execute"}},
                "actions": ["execute"],
                "exceptions": [],
                "enforcement": "enforced",
                "risk": "GREEN",
            },
        },
        "findings": [],
        "notes": ["some note"],
    }


r1 = sample_report()
r2 = sample_report()
r2["meta"]["seconds"] = 99.0
r2["meta"]["scanned_at"] = "2027-01-01T00:00:00Z"
r2["notes"] = ["different"]
check("report fingerprint ignores timings and display strings", c.report_fingerprint(r1) == c.report_fingerprint(r2))
r3 = sample_report()
r3["findings"] = [
    {"rule": "x", "tool": "agent-checks", "severity": "high", "file": "a", "line": 1, "title": "x"}
]
check("report fingerprint changes with findings", c.report_fingerprint(r1) != c.report_fingerprint(r3))
check("consistent safety block accepted", c.safety_consistent(r1))
r_bad = copy.deepcopy(r1)
r_bad["meta"]["safety"]["decisions"]["execute"]["outcome"] = "ALLOW"
r_bad["meta"]["safety"]["enforcement"] = "unavailable"
check("unavailable enforcement cannot ALLOW", not c.safety_consistent(r_bad))
r_bad2 = copy.deepcopy(r1)
r_bad2["meta"]["safety"]["risk"] = "RED"
check("risk mismatch rejected", not c.safety_consistent(r_bad2))
r_unknown = copy.deepcopy(r1)
r_unknown["meta"]["safety"]["schema_version"] = 99
v = c.verify_report_identity(r_unknown)
check("unknown schema is display-only", v["display_only"] and not v["ok"])
r_mut = copy.deepcopy(r1)
before = json.dumps(r_mut, sort_keys=True)
c.verify_report_identity(r_mut)
check("reader does not mutate original report", json.dumps(r_mut, sort_keys=True) == before)
check(
    "fingerprint mismatch detected",
    not c.verify_report_identity(r1, expected_digest="sha256:" + "0" * 64)["ok"],
)
check(
    "identity mismatch detected",
    not c.verify_report_identity(
        {**r1, "meta": {**r1["meta"], "commit": "f" * 40}}
    )["ok"],
)
legacy = {"version": "1.0.0", "verdict": "GREEN", "meta": {}, "findings": []}
check("legacy v1 report remains readable", c.verify_report_identity(legacy)["ok"])

# Schema files parse and example coverage
for name in (
    "request",
    "manifest",
    "inventory",
    "inspection",
    "coverage",
    "decision",
    "report-safety",
    "receipt",
):
    p = ROOT / "schemas" / f"{name}.schema.json"
    doc = c.strict_loads(p.read_text(encoding="utf-8"))
    check(f"schema {name} parses", doc.get("type") == "object" and "properties" in doc)
for name in ("request", "manifest", "coverage", "decision"):
    check(f"golden valid example {name} exists", (ex / f"{name}.valid.json").exists())
    check(f"golden invalid example {name} exists", (ex / f"{name}.invalid.json").exists())

sys.exit(fail)

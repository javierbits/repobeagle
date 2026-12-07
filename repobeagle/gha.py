"""T13 GitHub Actions data-flow analysis.

The literal `gha-*` checks match text; this pass parses a workflow and resolves the finite
values behind `${{ matrix.* }}`, `${{ inputs.* }}` and `${{ env.* }}` in `uses:` and
`run:`/`with:`. It reports:

  gha-expression-unpinned  a matrix/input/env-built action with an unpinned entry
  gha-secret-to-third-party  a secret interpolated into a non-actions/* action
  gha-secret-in-run        a secret interpolated into a shell command

Only simple single-variable expressions are resolved, only finite sets, and only up to a
cap. Anything else degrades to the literal behavior (or "assume worst" for an expression
that names an unknown action) and says so in the finding.
"""

import re
from typing import Any

from .core import finding, parse_yaml_subset

MAX_EXPANSIONS = 256
SHA_PIN_RE = re.compile(r"@[0-9a-f]{40}$")
DOCKER_PIN_RE = re.compile(r"@sha256:[0-9a-f]{64}$")
FULL_EXPR_RE = re.compile(r"^\s*\$\{\{\s*([A-Za-z_]\w*(?:\.[A-Za-z_]\w*)+)\s*\}\}\s*$")
SECRET_RE = re.compile(r"\$\{\{\s*secrets\.[A-Za-z_]\w*\s*\}\}")
FIRST_PARTY_PREFIXES = ("actions/", "github/", "./", "docker://")


def _line_of(text, needle):
    for i, line in enumerate(text.splitlines(), 1):
        if needle and needle in line:
            return i
    return 0


def _pinned(ref):
    ref = str(ref).strip()
    if ref.startswith("./"):
        return True
    if ref.startswith("docker://"):
        return bool(DOCKER_PIN_RE.search(ref))
    return bool(SHA_PIN_RE.search(ref))


def _third_party(ref):
    return not str(ref).strip().startswith(FIRST_PARTY_PREFIXES)


def _values(value):
    """Finite list of string values for a matrix/env/input entry, or None when unknown."""
    if isinstance(value, list) and all(not isinstance(v, (dict, list)) for v in value):
        return [str(v) for v in value]
    if isinstance(value, (str, int, float, bool)):
        return [str(value)]
    return None


def _matrix_contexts(job):
    """[{key: value}] from strategy.matrix (lists + include), capped; None when unbounded."""
    matrix = (
        (job.get("strategy") or {}).get("matrix") if isinstance(job.get("strategy"), dict) else None
    )
    if not isinstance(matrix, dict):
        return [{}]
    keys = [k for k in matrix if k not in ("include", "exclude")]
    contexts: list[dict[str, Any]] = [{}]
    for key in keys:
        values = _values(matrix[key])
        if values is None:
            return None
        if len(contexts) * len(values) > MAX_EXPANSIONS:
            return None
        contexts = [{**ctx, key: value} for ctx in contexts for value in values]
    includes = matrix.get("include")
    if isinstance(includes, list):
        for inc in includes:
            if isinstance(inc, dict):
                contexts.append({str(k): str(v) for k, v in inc.items()})
                if len(contexts) > MAX_EXPANSIONS:
                    return None
    return contexts


def _inputs(doc):
    on = doc.get("on")
    call = (on.get("workflow_call") if isinstance(on, dict) else None) or {}
    inputs = call.get("inputs") if isinstance(call, dict) else None
    out: dict[str, Any] = {}
    if isinstance(inputs, dict):
        for key, spec in inputs.items():
            if isinstance(spec, dict) and "default" in spec:
                values = _values(spec.get("default"))
                if values:
                    out[str(key)] = values
    return out


def _resolve(ctx, path):
    """Finite values for a dotted context path, or None."""
    parts = path.split(".")
    if len(parts) != 2:
        return None
    namespace, key = parts
    source = ctx.get(namespace)
    if not isinstance(source, dict):
        return None
    return _values(source.get(key))


def _uses_refs(value, ctx):
    """(refs, expression, resolved). refs None means an expression we could not resolve."""
    text = str(value or "")
    m = FULL_EXPR_RE.match(text)
    if not m:
        if "${{" in text:
            return None, True, False
        return ([text], False, True) if text else ([], False, True)
    values = _resolve(ctx, m.group(1))
    if values is None:
        return None, True, False
    return values, True, True


def _step_contexts(job, inputs):
    contexts = _matrix_contexts(job)
    if contexts is None:
        return None
    raw_env = job.get("env")
    job_env: dict[str, Any] = raw_env if isinstance(raw_env, dict) else {}
    out = []
    for matrix in contexts:
        out.append(
            {
                "matrix": matrix,
                "inputs": inputs,
                "env": {str(k): str(v) for k, v in job_env.items()},
            }
        )
    return out


def analyze_workflow(text, relpath):
    """Findings for one workflow; [] when the YAML subset cannot parse it (literal checks remain)."""
    try:
        doc = parse_yaml_subset(text)
    except ValueError:
        return []
    if not isinstance(doc, dict):
        return []
    jobs = doc.get("jobs")
    if not isinstance(jobs, dict):
        return []
    inputs = _inputs(doc)
    found: list[dict] = []

    def add(sev, rule, line, title, snippet, meaning):
        found.append(
            finding("agent-checks", sev, relpath, line, f"{rule}: {title}", snippet, meaning)
        )

    for job_name in sorted(jobs):
        job = jobs[job_name]
        if not isinstance(job, dict):
            continue
        contexts = _step_contexts(job, inputs)
        if contexts is None:
            contexts = [{"matrix": {}, "inputs": inputs, "env": {}}]
            bounded = False
        else:
            bounded = True
        steps = job.get("steps")
        if not isinstance(steps, list):
            continue
        for step in steps:
            if not isinstance(step, dict):
                continue
            uses = step.get("uses")
            raw_step_env = step.get("env")
            step_env: dict[str, Any] = raw_step_env if isinstance(raw_step_env, dict) else {}
            step_ctx = [
                {
                    **ctx,
                    "env": {**ctx.get("env", {}), **{str(k): str(v) for k, v in step_env.items()}},
                }
                for ctx in contexts
            ]
            refs: list[str] | None = None
            expression = bool(uses) and "${{" in str(uses)
            resolved = True
            if uses:
                if expression:
                    union: set[str] = set()
                    for ctx in step_ctx:
                        got, _, _ok = _uses_refs(uses, ctx)
                        if got is None:
                            resolved = False
                            break
                        union.update(got)
                    refs = sorted(union) if resolved else None
                else:
                    refs = [str(uses)]
            if expression and not bounded:
                add(
                    "low",
                    "gha-expression-unpinned",
                    _line_of(text, str(uses)),
                    f"matrix in `{job_name}` is too large to expand; assuming worst",
                    str(uses),
                    "The matrix values exceed the expansion cap; the action reference is judged conservatively.",
                )
            elif expression and not resolved:
                add(
                    "low",
                    "gha-expression-unpinned",
                    _line_of(text, str(uses)),
                    "action reference cannot be resolved to a finite set; assuming worst",
                    str(uses),
                    "Only simple ${{ matrix.x }}/inputs.x/env.x expressions expand; review this reference.",
                )
            elif expression and refs:
                unpinned = [r for r in refs if not _pinned(r)]
                if unpinned:
                    third = any(_third_party(r) for r in unpinned)
                    add(
                        "medium" if third else "low",
                        "gha-expression-unpinned",
                        _line_of(text, str(uses)),
                        f"{len(unpinned)} unpinned action(s) built from an expression",
                        f"{uses} -> {', '.join(unpinned[:6])}",
                        "A matrix/input/env-built action name hides the tag behind an expression; pin every value to a "
                        "40-character commit SHA (or a sha256 digest for docker://).",
                    )
            # Secrets passed to a third-party action.
            with_ = step.get("with")
            if isinstance(with_, dict):
                secret_keys = [k for k, v in with_.items() if SECRET_RE.search(str(v))]
                if secret_keys:
                    if refs is None:
                        third = not str(uses).strip().startswith(FIRST_PARTY_PREFIXES)
                        shown = str(uses)
                    else:
                        third_refs = [r for r in refs if _third_party(r)]
                        third = bool(third_refs)
                        shown = ", ".join(third_refs[:4]) or (str(uses) if refs else "?")
                    if third:
                        add(
                            "medium",
                            "gha-secret-to-third-party",
                            _line_of(text, str(uses)),
                            f"secret passed to third-party action {shown}",
                            ", ".join(f"{k}: {with_.get(k)}" for k in secret_keys[:4]),
                            "The third-party action controls the process that receives the secret; prefer a first-party "
                            "action, or pass the minimum-scoped token. actions/* and github/* stay quiet.",
                        )
            # Secrets interpolated into a shell command.
            run = step.get("run")
            run_secret = SECRET_RE.search(run) if isinstance(run, str) else None
            if run_secret:
                secret = run_secret.group(0)
                add(
                    "info",
                    "gha-secret-in-run",
                    _line_of(text, secret),
                    "secret interpolated into a shell command",
                    secret,
                    "Shell interpolation is easy to leak (xtrace, logs, word-splitting into arguments); "
                    "pass it through env: and quote it.",
                )
    return found
